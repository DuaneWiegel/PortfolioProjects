use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use telekilo_client::{FeatureConfig, Messenger};
use telekilo_crypto::prekey::PreKeyBundle;
use ed25519_dalek::Signer;
use telekilo_crypto::kdf::{kdf_ck, kdf_rk};
use telekilo_crypto::{
    aead, hkdf_sha256, hmac_sha256, pow, tag_for_epoch, IdentityPublic, IdentitySecret,
    PreKeyMessage,
};
use telekilo_protocol::sealed::SealedInner;
use telekilo_protocol::{now_unix, Envelope};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Parser, Debug)]
#[command(name = "telekilo", about = "Telekilo client: local vault, sealed sender, double ratchet")]
struct Cli {
    #[arg(long, global = true, default_value = "telekilo.tkv")]
    store: PathBuf,
    #[arg(long, global = true, env = "TELEKILO_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,
    #[arg(long, global = true, default_value = "http://127.0.0.1:8080")]
    relay: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Init {
        #[arg(long, default_value_t = 86400)]
        ttl: u32,
    },
    Whoami,
    Bundle {
        #[arg(long)]
        publish: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Add {
        #[arg(long, conflicts_with = "handle")]
        bundle_file: Option<PathBuf>,
        #[arg(long)]
        handle: Option<String>,
        #[arg(long, default_value = "")]
        alias: String,
    },
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        sticker: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        at: Option<u64>,
        #[arg(long)]
        dry_run: bool,
    },
    Poll {
        #[arg(long, default_value_t = 0)]
        wait_ms: u64,
    },
    Listen,
    History {
        #[arg(long)]
        with: String,
    },
    Verify {
        #[arg(long)]
        with: String,
        #[arg(long)]
        confirm: bool,
    },
    Privacy,
    Panic,
    Rotate,
    Features,
    Stickers {
        #[arg(long, default_value = "../web/stickers")]
        dir: PathBuf,
    },
    GenVectors {
        #[arg(long, default_value = "interop.json")]
        out: PathBuf,
    },
}

fn passphrase(cli: &Cli) -> String {
    cli.passphrase
        .clone()
        .or_else(|| std::env::var("TELEKILO_PASSPHRASE").ok())
        .unwrap_or_else(|| "telekilo-dev-passphrase".to_string())
}

fn open(cli: &Cli) -> Result<Messenger, String> {
    Messenger::open(&cli.store, &passphrase(cli)).map_err(|e| e.to_string())
}

fn save(messenger: &Messenger, cli: &Cli) -> Result<(), String> {
    messenger
        .save(&cli.store, &passphrase(cli))
        .map_err(|e| e.to_string())
}

fn http() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(40))
        .build()
        .expect("http client")
}

fn post_bytes(url: &str, body: Vec<u8>) -> Result<reqwest::blocking::Response, String> {
    http()
        .post(url)
        .header("content-type", "application/octet-stream")
        .body(body)
        .send()
        .map_err(|e| e.to_string())
}

fn publish_bundle(relay: &str, bytes: &[u8]) -> Result<String, String> {
    let response = post_bytes(&format!("{relay}/v1/bundle"), bytes.to_vec())?;
    if !response.status().is_success() {
        return Err(format!("bundle publish failed: {}", response.status()));
    }
    let json: serde_json::Value = response.json().map_err(|e| e.to_string())?;
    Ok(json["handle"].as_str().unwrap_or_default().to_string())
}

fn fetch_bundle(relay: &str, handle: &str) -> Result<Vec<u8>, String> {
    let response = http()
        .get(format!("{relay}/v1/bundle/{handle}"))
        .send()
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("bundle fetch failed: {}", response.status()));
    }
    Ok(response.bytes().map_err(|e| e.to_string())?.to_vec())
}

fn relay_difficulty(relay: &str) -> Result<(u8, usize), String> {
    let response = http()
        .get(format!("{relay}/v1/params"))
        .send()
        .map_err(|e| e.to_string())?;
    let json: serde_json::Value = response.json().map_err(|e| e.to_string())?;
    let difficulty = json["pow_difficulty"].as_u64().unwrap_or(12) as u8;
    let max_body = json["max_body"].as_u64().unwrap_or(262_144) as usize;
    Ok((difficulty, max_body))
}

fn align_with_relay(messenger: &mut Messenger, relay: &str) -> Result<(), String> {
    let (difficulty, _max_body) = relay_difficulty(relay)?;
    messenger.features_mut().pow_difficulty = difficulty;
    Ok(())
}

fn refresh_contact_bundles(messenger: &mut Messenger, relay: &str) {
    let handles: Vec<String> = messenger
        .store()
        .contacts
        .iter()
        .map(|contact| contact.handle.clone())
        .collect();
    for handle in handles {
        if let Ok(bytes) = fetch_bundle(relay, &handle) {
            let _ = messenger.refresh_bundle(&bytes);
        }
    }
}

fn push_envelope(relay: &str, envelope: &[u8]) -> Result<(), String> {
    let response = post_bytes(&format!("{relay}/v1/envelope"), envelope.to_vec())?;
    if !response.status().is_success() {
        return Err(format!("relay rejected envelope: {}", response.status()));
    }
    Ok(())
}

fn pull(relay: &str, messenger: &mut Messenger, wait_ms: u64) -> Result<usize, String> {
    let mut count = 0;
    for (tag, _epoch) in messenger.poll_tags() {
        let url = format!(
            "{relay}/v1/envelope/{}?wait_ms={wait_ms}&max=64",
            hex::encode(tag)
        );
        let response = http().get(url).send().map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            continue;
        }
        let items: Vec<String> = response.json().map_err(|e| e.to_string())?;
        for item in items {
            let bytes = hex::decode(item).map_err(|e| e.to_string())?;
            match messenger.receive(&bytes) {
                Ok(received) => {
                    if received.duplicate {
                        continue;
                    }
                    count += 1;
                    let who = if received.peer_alias.is_empty() {
                        received.peer.clone()
                    } else {
                        received.peer_alias.clone()
                    };
                    println!(
                        "{}  {}  {}",
                        who,
                        received.payload.summary(),
                        if received.expires_at > 0 {
                            format!("(expires in {}s)", received.expires_at.saturating_sub(now_unix()))
                        } else {
                            "(no expiry)".to_string()
                        }
                    );
                }
                Err(error) => eprintln!("dropped envelope: {error}"),
            }
        }
    }
    Ok(count)
}

fn flush(messenger: &mut Messenger, relay: &str) -> Result<usize, String> {
    let due = messenger.due();
    let mut sent = 0;
    for item in due {
        if let Some(envelope) = &item.envelope {
            match push_envelope(relay, envelope) {
                Ok(()) => {
                    messenger.mark_sent(&item.id);
                    sent += 1;
                }
                Err(error) => eprintln!("retry later ({}): {error}", item.id),
            }
        }
    }
    Ok(sent)
}

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(&cli) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn run(cli: &Cli) -> Result<(), String> {
    match &cli.command {
        Command::Init { ttl } => {
            let mut config = FeatureConfig::default();
            config.disappearing_default_secs = *ttl;
            if let Some(parent) = cli.store.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let messenger =
                Messenger::create(&cli.store, &passphrase(cli), config).map_err(|e| e.to_string())?;
            println!("vault created: {}", cli.store.display());
            println!("handle: {}", messenger.handle());
            println!("next step: telekilo bundle --publish");
        }
        Command::Whoami => {
            let messenger = open(cli)?;
            println!("handle:      {}", messenger.handle());
            println!("tag:         {}", hex::encode(messenger.current_tag()));
            println!("privacy:     {}/100", messenger.features().privacy_score());
            println!("contacts:    {}", messenger.store().contacts.len());
            println!("messages:    {}", messenger.store().messages.len());
            println!("outbox:      {}", messenger.store().outbox.len());
        }
        Command::Bundle { publish, out } => {
            let messenger = open(cli)?;
            let bytes = messenger.bundle_bytes();
            if let Some(path) = out {
                fs::write(path, &bytes).map_err(|e| e.to_string())?;
                println!("bundle written to {}", path.display());
            }
            if *publish {
                let handle = publish_bundle(&cli.relay, &bytes)?;
                println!("published bundle for {handle}");
            }
            println!("{}", hex::encode(&bytes));
        }
        Command::Add {
            bundle_file,
            handle,
            alias,
        } => {
            let mut messenger = open(cli)?;
            let bytes = match (bundle_file, handle) {
                (Some(path), _) => fs::read(path).map_err(|e| e.to_string())?,
                (None, Some(handle)) => fetch_bundle(&cli.relay, handle)?,
                _ => return Err("provide --bundle-file or --handle".into()),
            };
            let contact = messenger
                .add_contact_bytes(&bytes, alias)
                .map_err(|e| e.to_string())?;
            let number = messenger
                .safety_number(&contact.handle)
                .map_err(|e| e.to_string())?;
            save(&messenger, cli)?;
            println!("added {} ({})", contact.handle, alias);
            println!("safety number: {number}");
        }
        Command::Send {
            to,
            text,
            sticker,
            file,
            at,
            dry_run,
        } => {
            let mut messenger = open(cli)?;
            align_with_relay(&mut messenger, &cli.relay)?;
            refresh_contact_bundles(&mut messenger, &cli.relay);
            let outgoing = if let Some(path) = file {
                let data = fs::read(path).map_err(|e| e.to_string())?;
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file.bin".into());
                messenger
                    .file_attachment(to, &name, "application/octet-stream", &data)
                    .map_err(|e| e.to_string())?
                    .pop()
                    .ok_or("attachment produced no envelope")?
            } else if let Some(sticker_id) = sticker {
                messenger
                    .send_sticker(to, sticker_id)
                    .map_err(|e| e.to_string())?
            } else if let Some(at) = at {
                messenger
                    .schedule_text(to, text.as_deref().unwrap_or_default(), *at)
                    .map_err(|e| e.to_string())?
            } else {
                messenger
                    .send_text(to, text.as_deref().unwrap_or_default())
                    .map_err(|e| e.to_string())?
            };
            save(&messenger, cli)?;
            if *dry_run {
                println!("{}", hex::encode(&outgoing.envelope));
                return Ok(());
            }
            push_envelope(&cli.relay, &outgoing.envelope)?;
            messenger.mark_sent(&outgoing.message_id);
            save(&messenger, cli)?;
            println!(
                "sent {} -> {} (tag {}, {} bytes)",
                outgoing.message_id,
                to,
                hex::encode(outgoing.tag),
                outgoing.envelope.len()
            );
        }
        Command::Poll { wait_ms } => {
            let mut messenger = open(cli)?;
            flush(&mut messenger, &cli.relay)?;
            let count = pull(&cli.relay, &mut messenger, *wait_ms)?;
            messenger.sweep();
            save(&messenger, cli)?;
            println!("received {count} new message(s)");
        }
        Command::Listen => {
            let mut messenger = open(cli)?;
            println!("listening on {} as {}", cli.relay, messenger.handle());
            let mut last_publish = 0u64;
            loop {
                if now_unix().saturating_sub(last_publish) > 240 {
                    match publish_bundle(&cli.relay, &messenger.bundle_bytes()) {
                        Ok(_) => last_publish = now_unix(),
                        Err(error) => eprintln!("bundle publish: {error}"),
                    }
                }
                if let Err(error) = flush(&mut messenger, &cli.relay) {
                    eprintln!("outbox: {error}");
                }
                match pull(&cli.relay, &mut messenger, 20_000) {
                    Ok(_) => {
                        messenger.sweep();
                        let _ = save(&messenger, cli);
                    }
                    Err(error) => eprintln!("poll: {error}"),
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
        Command::History { with } => {
            let messenger = open(cli)?;
            for message in messenger.store().conversation(with) {
                let direction = if message.outgoing { "->" } else { "<-" };
                let edited = if message.edited { " (edited)" } else { "" };
                println!(
                    "{direction} [{}] {}{}",
                    message.state, message.summary, edited
                );
            }
        }
        Command::Verify { with, confirm } => {
            let mut messenger = open(cli)?;
            let number = messenger.safety_number(with).map_err(|e| e.to_string())?;
            println!("safety number for {with}:\n  {number}");
            if *confirm {
                messenger.verify_contact(with).map_err(|e| e.to_string())?;
                save(&messenger, cli)?;
                println!("marked verified");
            } else {
                println!("compare this out of band, then run again with --confirm");
            }
        }
        Command::Privacy => {
            let messenger = open(cli)?;
            for (key, value) in messenger.privacy_report() {
                println!("{key:22} {value}");
            }
            println!();
            for feature in telekilo_client::catalogue() {
                println!("{:<24} {:<6} {}", feature.id, feature.default_on, feature.note);
            }
        }
        Command::Panic => {
            let mut messenger = open(cli)?;
            messenger.panic_wipe(&cli.store).map_err(|e| e.to_string())?;
            println!("wiped {} and rotated identity", cli.store.display());
        }
        Command::Rotate => {
            let mut messenger = open(cli)?;
            messenger
                .rotate_burner(&cli.store, &passphrase(cli))
                .map_err(|e| e.to_string())?;
            println!("burner identity: {}", messenger.handle());
        }
        Command::Features => {
            let config = FeatureConfig::default();
            println!("privacy score: {}/100", config.privacy_score());
            for feature in telekilo_client::catalogue() {
                println!(
                    "{:<24} default={:<5} {}",
                    feature.id, feature.default_on, feature.note
                );
            }
        }
        Command::Stickers { dir } => {
            let mut total = 0;
            let mut packs = 0;
            for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
                let entry = entry.map_err(|e| e.to_string())?;
                let path = entry.path().join("pack.json");
                if !path.exists() {
                    continue;
                }
                let json = fs::read_to_string(&path).map_err(|e| e.to_string())?;
                let pack = telekilo_protocol::StickerPack::parse(&json)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                let base = entry.path();
                pack.validate(|file| base.join(file).exists())
                    .map_err(|e| format!("{}: {e}", pack.id))?;
                packs += 1;
                total += pack.stickers.len();
                println!(
                    "{} v{} by {} - {} stickers ({})",
                    pack.name,
                    pack.version,
                    pack.author,
                    pack.stickers.len(),
                    pack.license
                );
            }
            println!("{packs} pack(s), {total} sticker(s) validated");
        }
        Command::GenVectors { out } => {
            gen_vectors(out)?;
        }
    }
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn gen_vectors(out: &Path) -> Result<(), String> {
    let mut doc = serde_json::Map::new();
    doc.insert("protocol".into(), serde_json::json!(1));
    doc.insert("name".into(), serde_json::json!("telekilo/1 interop vectors"));

    let alice_secret = [0x11u8; 32];
    let bob_secret = [0x22u8; 32];
    let alice_public = PublicKey::from(&StaticSecret::from(alice_secret)).to_bytes();
    let bob_public = PublicKey::from(&StaticSecret::from(bob_secret)).to_bytes();
    let shared = StaticSecret::from(alice_secret).diffie_hellman(&PublicKey::from(bob_public));
    doc.insert(
        "x25519".into(),
        serde_json::json!({
            "alice_secret": hex::encode(alice_secret),
            "bob_secret": hex::encode(bob_secret),
            "alice_public": hex::encode(alice_public),
            "bob_public": hex::encode(bob_public),
            "shared": hex::encode(shared.as_bytes()),
        }),
    );

    let identity_seed = [0x33u8; 32];
    let identity = IdentitySecret::from_seed(&identity_seed);
    let public = identity.public();
    let message = b"telekilo vector message";
    let signature = identity.signing_key().sign(message);
    doc.insert(
        "ed25519".into(),
        serde_json::json!({
            "seed": hex::encode(identity_seed),
            "public": hex::encode(public.signing.as_bytes()),
            "message": hex::encode(message),
            "signature": hex::encode(signature.to_bytes()),
            "identity_public": hex::encode(public.to_bytes()),
            "handle": public.handle_hex(),
        }),
    );

    let aead_key = [0x44u8; 32];
    let nonce = [0x55u8; 24];
    let ad = b"telekilo-ad";
    let sealed_blob = aead::seal_with_nonce(&aead_key, &nonce, ad, b"secret payload")
        .map_err(|e| e.to_string())?;
    let ciphertext = &sealed_blob[aead::NONCE_LEN..];
    doc.insert(
        "xchacha20poly1305".into(),
        serde_json::json!({
            "key": hex::encode(aead_key),
            "nonce": hex::encode(nonce),
            "ad": hex::encode(ad),
            "plaintext": hex::encode(b"secret payload"),
            "nonce_len": aead::NONCE_LEN,
            "ciphertext": hex::encode(ciphertext),
            "sealed": hex::encode(&sealed_blob),
        }),
    );

    let mut hkdf_out = [0u8; 64];
    hkdf_sha256(&[0x66u8; 32], b"input key material", b"telekilo-info", &mut hkdf_out);
    doc.insert(
        "hkdf_sha256".into(),
        serde_json::json!({
            "salt": hex::encode([0x66u8; 32]),
            "ikm": hex::encode(b"input key material"),
            "info": hex::encode(b"telekilo-info"),
            "output": hex::encode(hkdf_out),
        }),
    );

    let (rk, ck) = kdf_rk(&[0x77u8; 32], &[0x88u8; 32]);
    doc.insert(
        "kdf_rk".into(),
        serde_json::json!({
            "root_key": hex::encode([0x77u8; 32]),
            "dh_out": hex::encode([0x88u8; 32]),
            "new_root": hex::encode(rk),
            "chain_key": hex::encode(ck),
        }),
    );

    let (mk, next_ck) = kdf_ck(&[0x99u8; 32]);
    doc.insert(
        "kdf_ck".into(),
        serde_json::json!({
            "chain_key": hex::encode([0x99u8; 32]),
            "message_key": hex::encode(mk),
            "next_chain_key": hex::encode(next_ck),
        }),
    );

    let hmac_out = hmac_sha256(b"telekilo-hmac-key", b"telekilo-hmac-data");
    doc.insert(
        "hmac_sha256".into(),
        serde_json::json!({
            "key": hex::encode(b"telekilo-hmac-key"),
            "data": hex::encode(b"telekilo-hmac-data"),
            "output": hex::encode(hmac_out),
        }),
    );

    let tag_key = [0xAAu8; 32];
    doc.insert(
        "delivery_tag".into(),
        serde_json::json!({
            "tag_key": hex::encode(tag_key),
            "epoch": 12345,
            "tag": hex::encode(tag_for_epoch(&tag_key, 12345)),
        }),
    );

    doc.insert(
        "safety_number".into(),
        serde_json::json!({
            "alice_seed": hex::encode([0x33u8; 32]),
            "bob_seed": hex::encode([0x44u8; 32]),
            "expected": telekilo_crypto::safety::safety_number(
                &IdentitySecret::from_seed(&[0x33u8; 32]).public(),
                &IdentitySecret::from_seed(&[0x44u8; 32]).public(),
            ),
        }),
    );

    let pow_seed = b"vector-envelope-id";
    let counter = pow::stamp(pow_seed, 12);
    doc.insert(
        "pow".into(),
        serde_json::json!({
            "seed": hex::encode(pow_seed),
            "difficulty": 12,
            "counter": counter,
            "valid": pow::verify(pow_seed, 12, counter),
        }),
    );

    let padded = telekilo_crypto::pad::pad(b"hello").map_err(|e| e.to_string())?;
    doc.insert(
        "padding".into(),
        serde_json::json!({
            "plaintext": hex::encode(b"hello"),
            "padded": hex::encode(&padded),
        }),
    );

    let sender_identity = IdentitySecret::from_seed(&[0x55u8; 32]);
    let recipient_identity = IdentitySecret::from_seed(&[0x66u8; 32]);
    let inner = SealedInner {
        sender: sender_identity.public(),
        bundle: None,
        ratchet_wire: b"telekilo-test-ratchet-wire".to_vec(),
    };
    let expires_at = 1_700_000_000u64;
    let sealed = telekilo_protocol::sealed::seal(&recipient_identity.public(), &inner, expires_at)
        .map_err(|e| e.to_string())?;
    doc.insert(
        "sealed_sender".into(),
        serde_json::json!({
            "recipient_seed": hex::encode([0x66u8; 32]),
            "ephemeral_public": hex::encode(&sealed.body[..32]),
            "envelope_key": hex::encode(sealed.envelope_key),
            "body": hex::encode(&sealed.body),
            "expires_at": expires_at,
            "inner_plaintext": hex::encode(inner.to_bytes()),
        }),
    );

    let prekey_identity = IdentitySecret::from_seed(&[0x77u8; 32]);
    let spk_secret = StaticSecret::from([0x88u8; 32]);
    let opk_secret = StaticSecret::from([0x99u8; 32]);
    let bundle = PreKeyBundle::create(
        &prekey_identity,
        &spk_secret,
        Some(&PublicKey::from(&opk_secret)),
        [0xABu8; 16],
        4242,
        unix_now(),
    );
    let initiator_identity = IdentitySecret::from_seed(&[0xCCu8; 32]);
    let ephemeral_secret = StaticSecret::from([0xDDu8; 32]);
    let (alice_shared, prekey_message) =
        telekilo_crypto::prekey::initiator_shared(&initiator_identity, &bundle, &ephemeral_secret)
            .map_err(|e| e.to_string())?;
    let responder_shared = telekilo_crypto::prekey::responder_shared(
        &prekey_identity,
        &spk_secret,
        Some(&opk_secret),
        &prekey_message,
    )
    .map_err(|e| e.to_string())?;
    doc.insert(
        "x3dh".into(),
        serde_json::json!({
            "bundle": hex::encode(bundle.to_bytes()),
            "initiator_identity_seed": hex::encode([0xCCu8; 32]),
            "ephemeral_secret": hex::encode([0xDDu8; 32]),
            "prekey_message": hex::encode(prekey_message.to_bytes()),
            "initiator_shared": hex::encode(alice_shared),
            "responder_shared": hex::encode(responder_shared),
        }),
    );

    let envelope = Envelope::new(
        telekilo_protocol::KIND_SEALED,
        [0xEEu8; 16],
        b"vector-literal-ciphertext".to_vec(),
        unix_now() + 3600,
        0,
    );
    doc.insert(
        "envelope".into(),
        serde_json::json!({
            "bytes": hex::encode(envelope.to_bytes()),
            "id": hex::encode(envelope.id),
            "tag": hex::encode(envelope.tag),
            "kind": envelope.kind,
        }),
    );

    doc.insert(
        "prekey_message_len".into(),
        serde_json::json!(PreKeyMessage::from_bytes(&prekey_message.to_bytes())
            .map(|m| m.to_bytes().len())
            .map_err(|e| e.to_string())?),
    );

    let features = FeatureConfig::default();
    doc.insert(
        "features".into(),
        serde_json::json!({
            "count": telekilo_client::catalogue().len(),
            "default_privacy_score": features.privacy_score(),
            "telemetry": features.telemetry,
        }),
    );

    let mut identities = HashMap::new();
    identities.insert("note".to_string(), "identities are seeded for reproducibility".to_string());
    doc.insert("meta".into(), serde_json::json!(identities));

    doc.insert(
        "identity_lookup".into(),
        serde_json::json!({
            "alice": IdentityPublic::from_bytes(&public.to_bytes()).map_err(|e| e.to_string())?.handle_hex(),
        }),
    );

    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::Value::Object(doc);
    fs::write(
        out,
        serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let flat = flatten_json(&json);
    let flat_path = out.with_extension("flat");
    fs::write(&flat_path, flat).map_err(|e| e.to_string())?;
    println!("vectors written to {} and {}", out.display(), flat_path.display());
    Ok(())
}



fn flatten_json(value: &serde_json::Value) -> String {
    fn walk(value: &serde_json::Value, prefix: &str, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    walk(child, &path, out);
                }
            }
            serde_json::Value::Array(items) => {
                for (index, child) in items.iter().enumerate() {
                    walk(child, &format!("{prefix}.{index}"), out);
                }
            }
            serde_json::Value::String(text) => out.push(format!("{prefix}={text}")),
            serde_json::Value::Number(number) => out.push(format!("{prefix}={number}")),
            serde_json::Value::Bool(flag) => out.push(format!("{prefix}={flag}")),
            serde_json::Value::Null => out.push(format!("{prefix}=")),
        }
    }
    let mut lines = Vec::new();
    walk(value, "", &mut lines);
    let mut text = lines.join("\n");
    text.push('\n');
    text
}
