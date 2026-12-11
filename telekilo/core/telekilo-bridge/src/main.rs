use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use clap::Parser;
use telekilo_client::{FeatureConfig, Messenger};
use telekilo_protocol::now_unix;

#[derive(Parser, Debug)]
#[command(name = "telekilo-bridge", about = "Local companion bridge for constrained devices")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:7100")]
    listen: String,
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    relay: String,
    #[arg(long, default_value = "./bridge-state")]
    state: PathBuf,
    #[arg(long, env = "TELEKILO_BRIDGE_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,
}

struct Device {
    messenger: Messenger,
    out: Arc<Mutex<TcpStream>>,
    seen: Vec<String>,
}

type Devices = Arc<Mutex<HashMap<String, Arc<Mutex<Device>>>>>;

fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("http client")
}

fn publish(relay: &str, bundle: &[u8]) -> Result<(), String> {
    let response = http()
        .post(format!("{relay}/v1/bundle"))
        .header("content-type", "application/octet-stream")
        .body(bundle.to_vec())
        .send()
        .map_err(|e| e.to_string())?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(format!("relay returned {}", response.status()))
    }
}

fn poll(relay: &str, messenger: &mut Messenger) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (tag, _epoch) in messenger.poll_tags() {
        let url = format!("{relay}/v1/envelope/{}?wait_ms=0&max=16", hex::encode(tag));
        let response = match http().get(url).send() {
            Ok(response) => response,
            Err(_) => continue,
        };
        let items: Vec<String> = match response.json() {
            Ok(items) => items,
            Err(_) => continue,
        };
        for item in items {
            let bytes = match hex::decode(item) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            if let Ok(received) = messenger.receive(&bytes) {
                if received.duplicate {
                    continue;
                }
                let who = if received.peer_alias.is_empty() {
                    received.peer.clone()
                } else {
                    received.peer_alias.clone()
                };
                out.push((who, received.payload.summary()));
            }
        }
    }
    out
}

fn send_line(stream: &Arc<Mutex<TcpStream>>, line: &str) {
    if let Ok(mut guard) = stream.lock() {
        let _ = guard.write_all(line.as_bytes());
        let _ = guard.write_all(b"\n");
        let _ = guard.flush();
    }
}

fn sanitize(text: &str, max: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max)
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let passphrase = args
        .passphrase
        .clone()
        .unwrap_or_else(|| "telekilo-bridge".to_string());
    std::fs::create_dir_all(&args.state)?;
    let devices: Devices = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind(&args.listen)?;
    println!(
        "telekilo-bridge on {} -> relay {} (state {})",
        args.listen,
        args.relay,
        args.state.display()
    );

    let poll_devices = devices.clone();
    let poll_relay = args.relay.clone();
    thread::spawn(move || loop {
        let snapshot: Vec<(String, Arc<Mutex<Device>>)> = {
            let guard = poll_devices.lock().unwrap();
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        for (handle, device) in snapshot {
            let messages = {
                let mut guard = device.lock().unwrap();
                poll(&poll_relay, &mut guard.messenger)
            };
            for (peer, text) in messages {
                send_line(
                    &device.lock().unwrap().out,
                    &format!("MSG {} {}", peer, sanitize(&text, 480)),
                );
            }
            let _ = handle;
        }
        thread::sleep(Duration::from_millis(1500));
    });

    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let devices = devices.clone();
        let relay = args.relay.clone();
        let state = args.state.clone();
        let passphrase = passphrase.clone();
        thread::spawn(move || {
            let _ = handle_client(stream, devices, relay, state, passphrase);
        });
    }
    Ok(())
}

fn handle_client(
    stream: TcpStream,
    devices: Devices,
    relay: String,
    state: PathBuf,
    passphrase: String,
) -> std::io::Result<()> {
    let peer = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    if !peer.starts_with("127.") && peer != "::1" {
        let mut stream = stream;
        let _ = stream.write_all(b"ERR local connections only\n");
        return Ok(());
    }
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    let out = Arc::new(Mutex::new(stream.try_clone()?));
    let mut reader = BufReader::new(stream);

    let mut hello = String::new();
    reader.read_line(&mut hello)?;
    let mut parts = hello.split_whitespace();
    if parts.next() != Some("HELLO") {
        send_line(&out, "ERR expected HELLO <handle>");
        return Ok(());
    }
    let requested = parts.next().unwrap_or_default().to_string();
    let store_path = state.join(format!("{requested}.tkv"));
    let messenger = if store_path.exists() {
        match Messenger::open(&store_path, &passphrase) {
            Ok(messenger) => messenger,
            Err(_) => {
                send_line(&out, "ERR vault locked");
                return Ok(());
            }
        }
    } else {
        Messenger::create(&store_path, &passphrase, FeatureConfig::default())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?
    };
    let handle = messenger.handle();
    let _ = publish(&relay, &messenger.bundle_bytes());
    send_line(&out, &format!("READY {handle}"));

    let device = Arc::new(Mutex::new(Device {
        messenger,
        out: out.clone(),
        seen: Vec::new(),
    }));
    devices.lock().unwrap().insert(handle.clone(), device.clone());

    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end();
        let mut parts = trimmed.splitn(3, ' ');
        match parts.next() {
            Some("PING") => send_line(&out, "PONG"),
            Some("SEND") => {
                let peer = parts.next().unwrap_or_default();
                let text = sanitize(parts.next().unwrap_or_default(), 480);
                if peer.len() != 20 || text.is_empty() {
                    send_line(&out, "ERR SEND <20-char-handle> <text>");
                    continue;
                }
                let mut guard = device.lock().unwrap();
                let guard_ref = &mut *guard;
                let handle_owned = peer.to_string();
                let needs_bundle = guard_ref
                    .messenger
                    .store()
                    .contact(&handle_owned)
                    .map(|contact| contact.bundle.is_none())
                    .unwrap_or(true);
                if needs_bundle {
                    match http().get(format!("{relay}/v1/bundle/{handle_owned}")).send() {
                        Ok(response) if response.status().is_success() => {
                            let bytes = response.bytes().unwrap_or_default();
                            if let Err(error) = guard_ref.messenger.add_contact_bytes(&bytes, "") {
                                eprintln!("auto-add {handle_owned} failed: {error}");
                            }
                        }
                        Ok(response) => eprintln!("bundle fetch {handle_owned}: {}", response.status()),
                        Err(error) => eprintln!("bundle fetch {handle_owned}: {error}"),
                    }
                }
                let result = guard_ref
                    .messenger
                    .send_text(&handle_owned, &text)
                    .map(|outgoing| outgoing.envelope);
                match result {
                    Ok(envelope) => {
                        let response = http()
                            .post(format!("{relay}/v1/envelope"))
                            .header("content-type", "application/octet-stream")
                            .body(envelope)
                            .send();
                        let sent = response.map(|r| r.status().is_success()).unwrap_or(false);
                        guard_ref.messenger.mark_sent(&handle_owned);
                        let _ = guard_ref.messenger.save(&store_path, &passphrase);
                        send_line(&out, if sent { "OK" } else { "ERR relay rejected" });
                    }
                    Err(error) => send_line(&out, &format!("ERR {}", sanitize(&error.to_string(), 120))),
                }
            }
            Some("WHOAMI") => send_line(&out, &format!("HANDLE {}", handle)),
            Some("BYE") => break,
            Some(other) => send_line(&out, &format!("ERR unknown command {}", sanitize(other, 24))),
            None => {}
        }
    }
    devices.lock().unwrap().remove(&handle);
    let _ = now_unix();
    Ok(())
}
