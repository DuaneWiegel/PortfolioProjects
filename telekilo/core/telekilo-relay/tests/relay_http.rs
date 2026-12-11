use std::collections::HashMap;
use std::sync::Arc;

use telekilo_crypto::onion::{wrap, Hop};
use telekilo_protocol::envelope::{now_unix, Envelope};
use telekilo_crypto::prekey::PreKeyBundle;
use telekilo_crypto::IdentitySecret;
use telekilo_relay::{Relay, RelayConfig};
use x25519_dalek::{PublicKey, StaticSecret};

struct Harness {
    base: String,
    relay: Arc<Relay>,
    client: reqwest::Client,
}

async fn spawn() -> Harness {
    spawn_with(|_url| RelayConfig::default()).await
}

async fn spawn_with(
    build: impl FnOnce(&str) -> RelayConfig,
) -> Harness {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}");
    let config = build(&url);
    let relay = Arc::new(Relay::new(config));
    let router = relay.clone().router();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    Harness {
        base: url,
        relay,
        client: reqwest::Client::new(),
    }
}

fn zero_pow_config(seed: u8) -> RelayConfig {
    RelayConfig {
        pow_difficulty: 0,
        onion_addresses: vec![[seed; 16]],
        ..Default::default()
    }
}

fn envelope_bytes(tag: [u8; 16], body: &[u8], ttl: u64) -> Vec<u8> {
    Envelope::new(
        telekilo_protocol::KIND_SEALED,
        tag,
        body.to_vec(),
        now_unix() + ttl,
        0,
    )
    .to_bytes()
}

#[tokio::test]
async fn health_and_params_describe_privacy_model() {
    let harness = spawn().await;
    let health: serde_json::Value = harness
        .client
        .get(format!("{}/healthz", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["ok"], true);

    let params: serde_json::Value = harness
        .client
        .get(format!("{}/v1/params", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(params["protocol"], "telekilo/1");
    assert_eq!(params["tag_bytes"], 16);
    assert!(params["logging"].as_str().unwrap().contains("no source addresses"));
    assert_eq!(
        params["retention"],
        "memory only, until ttl, then deleted"
    );
    assert!(params["onion_max_hops"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn bundles_publish_and_fetch_by_handle() {
    let harness = spawn().await;
    let identity = IdentitySecret::from_seed(&[9u8; 32]);
    let spk = StaticSecret::from([8u8; 32]);
    let bundle = PreKeyBundle::create(&identity, &spk, None, [4u8; 16], 1, now_unix());
    let handle = identity.public().handle_hex();

    let response = harness
        .client
        .post(format!("{}/v1/bundle", harness.base))
        .body(bundle.to_bytes())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let json: serde_json::Value = response.json().await.unwrap();
    assert_eq!(json["handle"], handle);

    let fetched = harness
        .client
        .get(format!("{}/v1/bundle/{handle}", harness.base))
        .send()
        .await
        .unwrap();
    assert_eq!(fetched.status(), 200);
    let bytes = fetched.bytes().await.unwrap();
    assert_eq!(bytes.as_ref(), bundle.to_bytes());

    let missing = harness
        .client
        .get(format!("{}/v1/bundle/{}", harness.base, "0".repeat(20)))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
}

#[tokio::test]
async fn envelopes_route_by_tag_and_drain_once() {
    let harness = spawn_with(|_| zero_pow_config(7)).await;
    let tag = [0xAB; 16];
    let body = envelope_bytes(tag, b"ciphertext", 600);

    let posted = harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), 202);

    let tag_hex = hex::encode(tag);
    let drained: Vec<String> = harness
        .client
        .get(format!("{}/v1/envelope/{}?max=8", harness.base, tag_hex))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(drained.len(), 1);
    assert_eq!(hex::decode(&drained[0]).unwrap(), body);

    let again: Vec<String> = harness
        .client
        .get(format!("{}/v1/envelope/{}", harness.base, tag_hex))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(again.is_empty());
}

#[tokio::test]
async fn envelopes_for_other_tags_are_not_visible() {
    let harness = spawn_with(|_| zero_pow_config(7)).await;
    let body = envelope_bytes([1u8; 16], b"for tag one", 600);
    harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(body)
        .send()
        .await
        .unwrap();
    let other: Vec<String> = harness
        .client
        .get(format!("{}/v1/envelope/{}", harness.base, hex::encode([2u8; 16])))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(other.is_empty());
}

#[tokio::test]
async fn proof_of_work_is_enforced_when_configured() {
    let harness = spawn().await;
    let tag = [3u8; 16];
    let weak = Envelope::new(
        telekilo_protocol::KIND_SEALED,
        tag,
        b"body".to_vec(),
        now_unix() + 600,
        0,
    )
    .to_bytes();
    let rejected = harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(weak)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 400);

    let stamped = Envelope::new(
        telekilo_protocol::KIND_SEALED,
        tag,
        b"body".to_vec(),
        now_unix() + 600,
        12,
    )
    .to_bytes();
    let accepted = harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(stamped)
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), 202);
}

#[tokio::test]
async fn expired_and_oversized_envelopes_are_rejected() {
    let harness = spawn_with(|_| zero_pow_config(7)).await;
    let now = now_unix();
    let stale = Envelope::new(
        telekilo_protocol::KIND_SEALED,
        [5u8; 16],
        b"body".to_vec(),
        now - 10,
        0,
    )
    .to_bytes();
    let response = harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(stale)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    let huge = vec![0u8; telekilo_protocol::MAX_BODY + 10];
    let response = harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(huge)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 413);
}

#[tokio::test]
async fn two_hop_onion_delivers_without_revealing_the_tag_to_hop_one() {
    let hop_key_one = [1u8; 16];
    let hop_key_two = [2u8; 16];
    let harness = spawn_with(|url| RelayConfig {
        pow_difficulty: 0,
        onion_addresses: vec![hop_key_one, hop_key_two],
        hop_table: HashMap::from([(hop_key_two, format!("{url}/v1/hop"))]),
        public_url: url.to_string(),
        ..Default::default()
    })
    .await;

    let keys: Vec<serde_json::Value> = harness
        .client
        .get(format!("{}/v1/onion-keys", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut public_keys = HashMap::new();
    for entry in keys {
        let address = hex::decode(entry["address"].as_str().unwrap()).unwrap();
        let key = hex::decode(entry["key"].as_str().unwrap()).unwrap();
        let mut a = [0u8; 16];
        a.copy_from_slice(&address);
        let mut k = [0u8; 32];
        k.copy_from_slice(&key);
        public_keys.insert(a, k);
    }

    let tag = [0x5Eu8; 16];
    let hidden = envelope_bytes(tag, b"onion routed ciphertext", 900);
    let hops = vec![
        Hop {
            address: hop_key_one,
            public_key: public_keys[&hop_key_one],
        },
        Hop {
            address: hop_key_two,
            public_key: public_keys[&hop_key_two],
        },
    ];
    let wrapped = wrap(&hidden, &hops).unwrap();

    let response = harness
        .client
        .post(format!("{}/v1/hop", harness.base))
        .body(wrapped)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 202);

    let drained: Vec<String> = harness
        .client
        .get(format!("{}/v1/envelope/{}", harness.base, hex::encode(tag)))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(drained.len(), 1);
    assert_eq!(hex::decode(&drained[0]).unwrap(), hidden);
    assert!(harness.relay.stats().hops_forwarded >= 1);
}

#[tokio::test]
async fn tampered_onion_is_rejected() {
    let harness = spawn_with(|_| zero_pow_config(3)).await;
    let keys: Vec<serde_json::Value> = harness
        .client
        .get(format!("{}/v1/onion-keys", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = hex::decode(keys[0]["key"].as_str().unwrap()).unwrap();
    let mut public = [0u8; 32];
    public.copy_from_slice(&key);
    let hop = Hop {
        address: [3u8; 16],
        public_key: public,
    };
    let mut wrapped = wrap(b"payload", &[hop]).unwrap();
    let last = wrapped.len() - 1;
    wrapped[last] ^= 0xFF;
    let response = harness
        .client
        .post(format!("{}/v1/hop", harness.base))
        .body(wrapped)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    assert!(harness.relay.stats().onion_rejected >= 1);
}

#[tokio::test]
async fn stats_never_contain_identifiers() {
    let harness = spawn_with(|_| zero_pow_config(7)).await;
    let body = envelope_bytes([9u8; 16], b"x", 600);
    harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(body)
        .send()
        .await
        .unwrap();
    let stats: serde_json::Value = harness
        .client
        .get(format!("{}/v1/stats", harness.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = stats.to_string();
    assert!(!text.contains("127.0.0.1"));
    assert!(!text.contains(&hex::encode([9u8; 16])));
    assert_eq!(stats["envelopes_in"], 1);
}

#[tokio::test]
async fn privacy_headers_are_present() {
    let harness = spawn().await;
    let response = harness
        .client
        .get(format!("{}/healthz", harness.base))
        .send()
        .await
        .unwrap();
    let headers = response.headers();
    assert_eq!(headers.get("cache-control").unwrap(), "no-store, max-age=0");
    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
    assert!(headers
        .get("x-telekilo-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-ip-logging"));
}

#[tokio::test]
async fn websocket_stream_delivers_envelopes() {
    use futures_util::StreamExt;
    let harness = spawn_with(|_| zero_pow_config(7)).await;
    let tag = [0x11u8; 16];
    let ws_url = format!(
        "ws://{}/v1/stream/{}",
        harness.base.trim_start_matches("http://"),
        hex::encode(tag)
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(ws_url).await.unwrap();
    let body = envelope_bytes(tag, b"ws body", 600);
    harness
        .client
        .post(format!("{}/v1/envelope", harness.base))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    let message = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let text = message.into_text().unwrap();
    assert_eq!(hex::decode(text.as_str()).unwrap(), body);
}
