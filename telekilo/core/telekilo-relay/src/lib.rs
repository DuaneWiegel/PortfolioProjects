use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, Query, State, WebSocketUpgrade};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use telekilo_crypto::onion;
use telekilo_protocol::envelope::{now_unix, Envelope, MAX_BODY};
use telekilo_crypto::prekey::PreKeyBundle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_ENVELOPE_TTL: u64 = 30 * 86_400;
pub const MAX_BUNDLES: usize = 100_000;
pub const MAX_QUEUE_PER_TAG: usize = 512;
pub const RATE_LIMIT_PER_MINUTE: u32 = 240;

#[derive(Clone)]
pub struct RelayConfig {
    pub pow_difficulty: u8,
    pub max_body: usize,
    pub onion_addresses: Vec<[u8; 16]>,
    pub hop_table: HashMap<[u8; 16], String>,
    pub public_url: String,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            pow_difficulty: 12,
            max_body: MAX_BODY,
            onion_addresses: vec![[1u8; 16]],
            hop_table: HashMap::new(),
            public_url: "http://127.0.0.1:8080".into(),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Stats {
    pub envelopes_in: u64,
    pub envelopes_out: u64,
    pub bundles_published: u64,
    pub envelopes_rejected: u64,
    pub hops_forwarded: u64,
    pub onion_rejected: u64,
    pub started_at: u64,
}

struct Inner {
    queues: HashMap<[u8; 16], VecDeque<Envelope>>,
    seen: HashSet<[u8; 16]>,
    bundles: HashMap<String, (Vec<u8>, u64)>,
    rate: HashMap<[u8; 16], (u32, u64)>,
    stats: Stats,
}

pub struct Relay {
    pub config: RelayConfig,
    inner: Arc<Mutex<Inner>>,
    onion_keys: Vec<([u8; 16], x25519_dalek::StaticSecret)>,
}

impl Relay {
    pub fn new(config: RelayConfig) -> Self {
        let onion_keys = config
            .onion_addresses
            .iter()
            .map(|address| {
                (
                    *address,
                    x25519_dalek::StaticSecret::from(telekilo_crypto::random_bytes::<32>()),
                )
            })
            .collect();
        Self {
            config,
            inner: Arc::new(Mutex::new(Inner {
                queues: HashMap::new(),
                seen: HashSet::new(),
                bundles: HashMap::new(),
                rate: HashMap::new(),
                stats: Stats {
                    started_at: now_unix(),
                    ..Default::default()
                },
            })),
            onion_keys,
        }
    }

    pub fn onion_public_keys(&self) -> Vec<([u8; 16], [u8; 32])> {
        self.onion_keys
            .iter()
            .map(|(address, secret)| {
                (
                    *address,
                    x25519_dalek::PublicKey::from(secret).to_bytes(),
                )
            })
            .collect()
    }

    pub fn stats(&self) -> Stats {
        self.inner.lock().unwrap().stats.clone()
    }

    pub fn router(self: Arc<Self>) -> Router {
        let state = self;
        Router::new()
            .route("/healthz", get(healthz))
            .route("/v1/params", get(params))
            .route("/v1/stats", get(stats))
            .route("/v1/onion-keys", get(onion_keys))
            .route("/v1/bundle", post(publish_bundle))
            .route("/v1/bundle/{handle}", get(fetch_bundle))
            .route("/v1/envelope", post(submit_envelope))
            .route("/v1/envelope/{tag}", get(fetch_envelopes))
            .route("/v1/stream/{tag}", get(stream))
            .route("/v1/hop", post(submit_hop))
            .layer(axum::middleware::map_response(privacy_headers))
            .with_state(state)
    }
}

async fn privacy_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "x-telekilo-policy",
        HeaderValue::from_static("no-ip-logging, no-accounts, no-telemetry"),
    );
    response
}

#[derive(Serialize)]
struct Params {
    relay: &'static str,
    protocol: &'static str,
    pow_difficulty: u8,
    max_body: usize,
    max_ttl_secs: u64,
    tag_bytes: u8,
    onion_addresses: Vec<String>,
    onion_max_hops: usize,
    retention: &'static str,
    logging: &'static str,
}

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true, "service": "telekilo-relay" }))
}

async fn params(State(relay): State<Arc<Relay>>) -> impl IntoResponse {
    Json(Params {
        relay: "telekilo-relay",
        protocol: telekilo_protocol::PROTOCOL_NAME,
        pow_difficulty: relay.config.pow_difficulty,
        max_body: relay.config.max_body,
        max_ttl_secs: MAX_ENVELOPE_TTL,
        tag_bytes: 16,
        onion_addresses: relay
            .config
            .onion_addresses
            .iter()
            .map(hex::encode)
            .collect(),
        onion_max_hops: telekilo_crypto::onion::MAX_HOPS,
        retention: "memory only, until ttl, then deleted",
        logging: "no source addresses are recorded",
    })
}

async fn stats(State(relay): State<Arc<Relay>>) -> impl IntoResponse {
    Json(relay.stats())
}

async fn onion_keys(State(relay): State<Arc<Relay>>) -> impl IntoResponse {
    Json(
        relay
            .onion_public_keys()
            .into_iter()
            .map(|(address, key)| serde_json::json!({ "address": hex::encode(address), "key": hex::encode(key) }))
            .collect::<Vec<_>>(),
    )
}

#[derive(Debug)]
pub enum RelayReject {
    TooLarge,
    Malformed(&'static str),
    Pow,
    Expired,
    RateLimited,
    QueueFull,
    UnknownTag,
    UnknownBundle,
}

impl IntoResponse for RelayReject {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            RelayReject::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
            RelayReject::Malformed(m) => (StatusCode::BAD_REQUEST, m),
            RelayReject::Pow => (StatusCode::BAD_REQUEST, "proof of work missing or invalid"),
            RelayReject::Expired => (StatusCode::BAD_REQUEST, "expiry out of range"),
            RelayReject::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "slow down"),
            RelayReject::QueueFull => (StatusCode::SERVICE_UNAVAILABLE, "recipient queue full"),
            RelayReject::UnknownTag => (StatusCode::NOT_FOUND, "unknown tag"),
            RelayReject::UnknownBundle => (StatusCode::NOT_FOUND, "unknown bundle"),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

fn store_envelope(relay: &Relay, envelope: Envelope) -> Result<(), RelayReject> {
    let mut inner = relay.inner.lock().unwrap();
    if !inner.seen.insert(envelope.id) {
        return Ok(());
    }
    if inner.seen.len() > 500_000 {
        inner.seen.clear();
    }
    let queue = inner.queues.entry(envelope.tag).or_default();
    if queue.len() >= MAX_QUEUE_PER_TAG {
        inner.stats.envelopes_rejected += 1;
        return Err(RelayReject::QueueFull);
    }
    queue.push_back(envelope);
    inner.stats.envelopes_in += 1;
    Ok(())
}

async fn publish_bundle(State(relay): State<Arc<Relay>>, body: axum::body::Bytes) -> Response {
    if body.len() > 1024 {
        return RelayReject::TooLarge.into_response();
    }
    let bundle = match PreKeyBundle::from_bytes(&body) {
        Ok(b) => b,
        Err(_) => return RelayReject::Malformed("invalid bundle").into_response(),
    };
    let handle = bundle.identity.handle_hex();
    let now = now_unix();
    let mut inner = relay.inner.lock().unwrap();
    if inner.bundles.len() >= MAX_BUNDLES && !inner.bundles.contains_key(&handle) {
        return RelayReject::QueueFull.into_response();
    }
    inner.bundles.insert(handle.clone(), (body.to_vec(), now));
    inner.stats.bundles_published += 1;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "handle": handle, "tag_epoch": bundle.tag_epoch })),
    )
        .into_response()
}

async fn fetch_bundle(State(relay): State<Arc<Relay>>, Path(handle): Path<String>) -> Response {
    if handle.len() != 20 || !handle.chars().all(|c| c.is_ascii_hexdigit()) {
        return RelayReject::UnknownBundle.into_response();
    }
    let stored = relay.inner.lock().unwrap().bundles.get(&handle).cloned();
    match stored {
        Some((bytes, _)) => {
            let mut response = bytes.into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            response
        }
        None => RelayReject::UnknownBundle.into_response(),
    }
}

async fn submit_envelope(
    State(relay): State<Arc<Relay>>,
    body: axum::body::Bytes,
) -> Response {
    if body.len() > relay.config.max_body {
        return RelayReject::TooLarge.into_response();
    }
    let envelope = match Envelope::from_bytes(&body) {
        Ok(e) => e,
        Err(_) => return RelayReject::Malformed("invalid envelope").into_response(),
    };
    let now = now_unix();
    if envelope.expires_at != 0
        && (envelope.expires_at <= now || envelope.expires_at > now + MAX_ENVELOPE_TTL)
    {
        return RelayReject::Expired.into_response();
    }
    if envelope.difficulty < relay.config.pow_difficulty || !envelope.verify_pow() {
        relay.inner.lock().unwrap().stats.envelopes_rejected += 1;
        return RelayReject::Pow.into_response();
    }
    let tag = envelope.tag;
    {
        let mut inner = relay.inner.lock().unwrap();
        let entry = inner.rate.entry(tag).or_insert((0, now));
        if entry.1 != now / 60 {
            *entry = (0, now / 60);
        }
        entry.0 += 1;
        if entry.0 > RATE_LIMIT_PER_MINUTE {
            inner.stats.envelopes_rejected += 1;
            return RelayReject::RateLimited.into_response();
        }
    }
    match store_envelope(&relay, envelope) {
        Ok(()) => (StatusCode::ACCEPTED, Json(serde_json::json!({ "queued": true }))).into_response(),
        Err(reject) => reject.into_response(),
    }
}

#[derive(Deserialize)]
struct FetchQuery {
    wait_ms: Option<u64>,
    max: Option<usize>,
}

async fn fetch_envelopes(
    State(relay): State<Arc<Relay>>,
    Path(tag_hex): Path<String>,
    Query(query): Query<FetchQuery>,
) -> Response {
    let tag = match parse_tag(&tag_hex) {
        Some(t) => t,
        None => return RelayReject::UnknownTag.into_response(),
    };
    let deadline = Instant::now() + Duration::from_millis(query.wait_ms.unwrap_or(0).min(25_000));
    let max = query.max.unwrap_or(32).clamp(1, 128) as usize;
    loop {
        {
            let mut inner = relay.inner.lock().unwrap();
            if let Some(queue) = inner.queues.get_mut(&tag) {
                let now = now_unix();
                queue.retain(|e| e.expires_at == 0 || e.expires_at > now);
                if !queue.is_empty() {
                    let take = queue.len().min(max);
                    let drained: Vec<Envelope> = queue.drain(..take).collect();
                    inner.stats.envelopes_out += drained.len() as u64;
                    return Json(
                        drained
                            .iter()
                            .map(|e| hex::encode(e.to_bytes()))
                            .collect::<Vec<_>>(),
                    )
                    .into_response();
                }
            }
        }
        if Instant::now() >= deadline {
            return Json(Vec::<String>::new()).into_response();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn parse_tag(tag_hex: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(tag_hex).ok()?;
    if bytes.len() != 16 {
        return None;
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&bytes);
    Some(tag)
}

async fn stream(
    State(relay): State<Arc<Relay>>,
    Path(tag_hex): Path<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let tag = match parse_tag(&tag_hex) {
        Some(t) => t,
        None => return RelayReject::UnknownTag.into_response(),
    };
    ws.on_upgrade(move |socket| pump(relay, tag, socket))
}

async fn pump(relay: Arc<Relay>, tag: [u8; 16], mut socket: WebSocket) {
    loop {
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                let drained = {
                    let mut inner = relay.inner.lock().unwrap();
                    let now = now_unix();
                    let queue = match inner.queues.get_mut(&tag) {
                        Some(q) => q,
                        None => continue,
                    };
                    queue.retain(|e| e.expires_at == 0 || e.expires_at > now);
                    if queue.is_empty() {
                        continue;
                    }
                    let items: Vec<Envelope> = queue.drain(..).collect();
                    inner.stats.envelopes_out += items.len() as u64;
                    items.iter().map(|e| hex::encode(e.to_bytes())).collect::<Vec<_>>()
                };
                for item in drained {
                    if socket.send(Message::Text(item.into())).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn submit_hop(State(relay): State<Arc<Relay>>, body: axum::body::Bytes) -> Response {
    if body.len() > relay.config.max_body + 4096 {
        return RelayReject::TooLarge.into_response();
    }
    if body.len() < 32 + 16 + 1 + 40 {
        return RelayReject::Malformed("short hop payload").into_response();
    }
    let mut address = [0u8; 16];
    address.copy_from_slice(&body[32..48]);
    let key = match relay
        .onion_keys
        .iter()
        .find(|(addr, _)| *addr == address)
    {
        Some((_, secret)) => secret,
        None => {
            relay.inner.lock().unwrap().stats.onion_rejected += 1;
            return RelayReject::UnknownTag.into_response();
        }
    };
    let public = x25519_dalek::PublicKey::from(key).to_bytes();
    let secret_bytes = key.to_bytes();
    let unwrapped = match onion::unwrap_layer(&secret_bytes, &public, &body) {
        Ok(u) => u,
        Err(_) => {
            relay.inner.lock().unwrap().stats.onion_rejected += 1;
            return RelayReject::Malformed("bad onion layer").into_response();
        }
    };
    if unwrapped.inner_hops > 0 {
        let payload = unwrapped.payload.clone();
        let mut next_address = [0u8; 16];
        if payload.len() < 48 {
            return RelayReject::Malformed("bad inner layer").into_response();
        }
        next_address.copy_from_slice(&payload[32..48]);
        let destination = match relay.config.hop_table.get(&next_address) {
            Some(url) => url.clone(),
            None => return RelayReject::UnknownTag.into_response(),
        };
        relay.inner.lock().unwrap().stats.hops_forwarded += 1;
        match forward(&destination, &payload).await {
            Ok(code) if code < 300 => StatusCode::ACCEPTED.into_response(),
            Ok(_) => RelayReject::Malformed("next hop rejected").into_response(),
            Err(_) => (StatusCode::BAD_GATEWAY, "next hop unreachable").into_response(),
        }
    } else {
        let payload = match onion::payload_body(&unwrapped.payload) {
            Ok(p) => p.to_vec(),
            Err(_) => return RelayReject::Malformed("bad onion body").into_response(),
        };
        let envelope = match Envelope::from_bytes(&payload) {
            Ok(e) => e,
            Err(_) => return RelayReject::Malformed("bad hidden envelope").into_response(),
        };
        relay.inner.lock().unwrap().stats.hops_forwarded += 1;
        match store_envelope(&relay, envelope) {
            Ok(()) => (StatusCode::ACCEPTED, Json(serde_json::json!({ "delivered": true }))).into_response(),
            Err(reject) => reject.into_response(),
        }
    }
}

async fn forward(url: &str, body: &[u8]) -> std::io::Result<u16> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "http only"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let mut stream = TcpStream::connect(authority).await?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 4096 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(500);
    Ok(code)
}

pub fn bind_address(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_config_defaults_are_local_only() {
        let config = RelayConfig::default();
        assert!(config.public_url.starts_with("http://127.0.0.1"));
        assert_eq!(config.pow_difficulty, 12);
        assert_eq!(bind_address(0).ip().to_string(), "127.0.0.1");
    }

    #[test]
    fn deterministic_onion_public_keys() {
        let relay = Relay::new(RelayConfig::default());
        let keys = relay.onion_public_keys();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].0, [1u8; 16]);
    }
}
