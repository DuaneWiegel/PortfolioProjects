use std::collections::HashMap;

use clap::Parser;
use telekilo_relay::{bind_address, Relay, RelayConfig};
use tower_http::services::ServeDir;

#[derive(Parser, Debug)]
#[command(name = "telekilo-relay", about = "Telekilo relay: tag routing, no accounts, no IP logs")]
struct Args {
    #[arg(long, default_value_t = 8080)]
    port: u16,
    #[arg(long, default_value_t = 12)]
    pow_difficulty: u8,
    #[arg(long, default_value_t = 262_144)]
    max_body: usize,
    #[arg(long)]
    web_root: Option<String>,
    #[arg(long = "onion", value_name = "HEX16")]
    onion_addresses: Vec<String>,
    #[arg(long = "hop", value_name = "HEX16=URL")]
    hops: Vec<String>,
}

fn parse_address(text: &str) -> Result<[u8; 16], String> {
    let bytes = hex::decode(text).map_err(|_| format!("bad address {text}"))?;
    if bytes.len() != 16 {
        return Err(format!("address {text} must be 16 bytes"));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let mut hop_table = HashMap::new();
    for entry in &args.hops {
        let (address, url) = entry
            .split_once('=')
            .ok_or_else(|| format!("hop {entry} must be HEX16=URL"))?;
        hop_table.insert(parse_address(address)?, url.to_string());
    }
    let onion_addresses = if args.onion_addresses.is_empty() {
        vec![[1u8; 16]]
    } else {
        args.onion_addresses
            .iter()
            .map(|a| parse_address(a))
            .collect::<Result<Vec<_>, _>>()?
    };
    if args.pow_difficulty > 24 {
        return Err("pow difficulty capped at 24".into());
    }
    let config = RelayConfig {
        pow_difficulty: args.pow_difficulty,
        max_body: args.max_body.min(telekilo_protocol::MAX_BODY),
        onion_addresses,
        hop_table,
        public_url: format!("http://127.0.0.1:{}", args.port),
    };
    let relay = std::sync::Arc::new(Relay::new(config));
    let onion = relay.onion_public_keys();
    let mut router = relay.clone().router();
    if let Some(root) = &args.web_root {
        router = router.fallback_service(ServeDir::new(root).append_index_html_on_directories(true));
    }
    let address = bind_address(args.port);
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!(
        "telekilo-relay listening on http://{address} (pow {} bits, {} onion address(es))",
        args.pow_difficulty,
        onion.len()
    );
    for (addr, key) in onion {
        println!("  onion {} -> {}", hex::encode(addr), hex::encode(key));
    }
    axum::serve(listener, router).await?;
    Ok(())
}
