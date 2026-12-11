#include "kilo.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <random>
#include <fstream>
#include <sstream>

extern "C" {
#include "../third_party/monocypher.h"
#include "../third_party/monocypher-ed25519.h"
}

namespace kilo {

Bytes random_bytes(size_t count) {
    Bytes out(count);
    std::random_device device;
    for (size_t i = 0; i < count; i += 4) {
        uint32_t value = device();
        for (size_t j = 0; j < 4 && i + j < count; ++j) out[i + j] = uint8_t(value >> (8 * j));
    }
    return out;
}

std::string hex_encode(const Bytes &data) {
    static const char *digits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t byte : data) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0x0f]);
    }
    return out;
}

std::string hex_encode(const Key32 &data) { return hex_encode(to_bytes(data)); }

Bytes hex_decode(const std::string &text) {
    Bytes out;
    if (text.size() % 2) return out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = nibble(text[i]);
        int lo = nibble(text[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(uint8_t(hi << 4 | lo));
    }
    return out;
}

Bytes concat(const Bytes &a, const Bytes &b) {
    Bytes out;
    out.reserve(a.size() + b.size());
    out.insert(out.end(), a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

void append_u32(Bytes &out, uint32_t value) {
    for (int i = 0; i < 4; ++i) out.push_back(uint8_t(value >> (8 * i)));
}

void append_u64(Bytes &out, uint64_t value) {
    for (int i = 0; i < 8; ++i) out.push_back(uint8_t(value >> (8 * i)));
}

uint32_t read_u32(const Bytes &data, size_t offset) {
    uint32_t value = 0;
    for (int i = 0; i < 4; ++i) value |= uint32_t(data[offset + i]) << (8 * i);
    return value;
}

uint64_t read_u64(const Bytes &data, size_t offset) {
    uint64_t value = 0;
    for (int i = 0; i < 8; ++i) value |= uint64_t(data[offset + i]) << (8 * i);
    return value;
}

Key32 x25519_public(const Key32 &secret) {
    Key32 out{};
    crypto_x25519_public_key(out.data(), secret.data());
    return out;
}

bool x25519_shared(const Key32 &secret, const Key32 &public_key, Key32 &shared) {
    crypto_x25519(shared.data(), secret.data(), public_key.data());
    for (uint8_t byte : shared) {
        if (byte != 0) return true;
    }
    return false;
}

Bytes aead_seal(const Key32 &key, const Bytes &nonce, const Bytes &ad, const Bytes &plaintext) {
    Bytes out(plaintext.size() + 16);
    crypto_aead_lock(out.data(), out.data() + plaintext.size(), key.data(), nonce.data(), ad.data(),
                     ad.size(), plaintext.data(), plaintext.size());
    return out;
}

bool aead_open(const Key32 &key, const Bytes &nonce, const Bytes &ad, const Bytes &blob,
               Bytes &plaintext) {
    if (blob.size() < 16) return false;
    size_t length = blob.size() - 16;
    plaintext.assign(length, 0);
    int rc = crypto_aead_unlock(plaintext.data(), blob.data() + length, key.data(), nonce.data(),
                                ad.data(), ad.size(), blob.data(), length);
    return rc == 0;
}

Bytes seal_blob(const Key32 &key, const Bytes &ad, const Bytes &plaintext) {
    Bytes nonce = random_bytes(24);
    return concat(nonce, aead_seal(key, nonce, ad, plaintext));
}

bool ed25519_verify(const Key32 &public_key, const Bytes &message, const Bytes &signature) {
    if (signature.size() != 64) return false;
    return crypto_ed25519_check(signature.data(), public_key.data(), message.data(), message.size()) == 0;
}

static Bytes label(const char *text) {
    return Bytes(text, text + std::strlen(text));
}

Identity Identity::from_seed(const Key32 &seed) {
    Identity identity;
    identity.signing_secret = seed;
    uint8_t secret64[64];
    uint8_t public_key[32];
    uint8_t seed_copy[32];
    std::copy(seed.begin(), seed.end(), seed_copy);
    crypto_ed25519_key_pair(secret64, public_key, seed_copy);
    identity.signing_public.assign(public_key, public_key + 32);
    Bytes dh;
    hkdf_sha256(label("telekilo-identity-dh-v1"), to_bytes(seed), label("dh"), dh, 32);
    identity.dh_secret = to_key(dh);
    identity.dh_public = x25519_public(identity.dh_secret);
    Bytes message = concat(label("telekilo-bind-v1"), to_bytes(identity.dh_public));
    message = concat(message, identity.signing_public);
    uint8_t signature[64];
    crypto_ed25519_sign(signature, secret64, message.data(), message.size());
    identity.binding.assign(signature, signature + 64);
    crypto_wipe(secret64, sizeof(secret64));
    return identity;
}

Identity Identity::parse(const Bytes &public_bytes) {
    if (public_bytes.size() != IDENTITY_PUBLIC_LEN) return Identity{};
    Identity identity;
    identity.signing_public.assign(public_bytes.begin(), public_bytes.begin() + 32);
    identity.dh_public = to_key(Bytes(public_bytes.begin() + 32, public_bytes.begin() + 64));
    identity.binding.assign(public_bytes.begin() + 64, public_bytes.begin() + 128);
    Bytes message = concat(label("telekilo-bind-v1"), to_bytes(identity.dh_public));
    message = concat(message, identity.signing_public);
    if (!ed25519_verify(to_key(identity.signing_public), message, identity.binding)) return Identity{};
    return identity;
}

Bytes Identity::public_bytes() const {
    Bytes out;
    out.insert(out.end(), signing_public.begin(), signing_public.end());
    out = concat(out, to_bytes(dh_public));
    out = concat(out, binding);
    return out;
}

std::string Identity::handle() const {
    Bytes digest = sha256(concat(label("telekilo-fingerprint-v1"), public_bytes()));
    return hex_encode(Bytes(digest.begin(), digest.begin() + 10));
}

std::optional<Bundle> Bundle::parse(const Bytes &bytes) {
    if (bytes.size() != BUNDLE_LEN) return std::nullopt;
    Bundle bundle;
    bundle.identity = Identity::parse(Bytes(bytes.begin(), bytes.begin() + 128));
    if (!bundle.identity.valid()) return std::nullopt;
    bundle.signed_prekey = to_key(Bytes(bytes.begin() + 128, bytes.begin() + 160));
    bundle.signed_prekey_signature.assign(bytes.begin() + 160, bytes.begin() + 224);
    if (bytes[224] == 1) {
        bundle.one_time_prekey = to_key(Bytes(bytes.begin() + 225, bytes.begin() + 257));
    }
    std::copy(bytes.begin() + 257, bytes.begin() + 273, bundle.delivery_tag.begin());
    bundle.tag_epoch = read_u32(bytes, 273);
    bundle.published_at = read_u64(bytes, 277);
    Bytes message = concat(label("telekilo-signed-prekey-v1"), to_bytes(bundle.signed_prekey));
    if (!ed25519_verify(to_key(bundle.identity.signing_public), message,
                        bundle.signed_prekey_signature)) {
        return std::nullopt;
    }
    return bundle;
}

Bytes Bundle::serialize() const {
    Bytes out = identity.public_bytes();
    out = concat(out, to_bytes(signed_prekey));
    out = concat(out, signed_prekey_signature);
    out.push_back(one_time_prekey ? 1 : 0);
    out = concat(out, one_time_prekey ? to_bytes(*one_time_prekey) : Bytes(32, 0));
    out.insert(out.end(), delivery_tag.begin(), delivery_tag.end());
    append_u32(out, tag_epoch);
    append_u64(out, published_at);
    return out;
}

std::optional<PreKeyMessage> PreKeyMessage::parse(const Bytes &bytes) {
    if (bytes.size() != PREKEY_MESSAGE_LEN) return std::nullopt;
    PreKeyMessage message;
    message.sender = Identity::parse(Bytes(bytes.begin(), bytes.begin() + 128));
    if (!message.sender.valid()) return std::nullopt;
    message.ephemeral = to_key(Bytes(bytes.begin() + 128, bytes.begin() + 160));
    message.signed_prekey = to_key(Bytes(bytes.begin() + 160, bytes.begin() + 192));
    if (bytes[192] == 1) {
        message.one_time_prekey = to_key(Bytes(bytes.begin() + 193, bytes.begin() + 225));
    }
    return message;
}

Bytes PreKeyMessage::serialize() const {
    Bytes out = sender.public_bytes();
    out = concat(out, to_bytes(ephemeral));
    out = concat(out, to_bytes(signed_prekey));
    out.push_back(one_time_prekey ? 1 : 0);
    out = concat(out, one_time_prekey ? to_bytes(*one_time_prekey) : Bytes(32, 0));
    return out;
}

bool x3dh_initiator(const Identity &identity, const Bundle &bundle, const Key32 &ephemeral_secret,
                    Key32 &shared, PreKeyMessage &message) {
    Key32 dh1{}, dh2{}, dh3{}, dh4{};
    if (!x25519_shared(identity.dh_secret, bundle.signed_prekey, dh1)) return false;
    if (!x25519_shared(ephemeral_secret, bundle.identity.dh_public, dh2)) return false;
    if (!x25519_shared(ephemeral_secret, bundle.signed_prekey, dh3)) return false;
    Bytes ikm = concat(to_bytes(dh1), to_bytes(dh2));
    ikm = concat(ikm, to_bytes(dh3));
    if (bundle.one_time_prekey) {
        if (!x25519_shared(ephemeral_secret, *bundle.one_time_prekey, dh4)) return false;
        ikm = concat(ikm, to_bytes(dh4));
    }
    Bytes out;
    if (!hkdf_sha256(Bytes(32, 0), ikm, label("telekilo-x3dh-v1"), out, 32)) return false;
    shared = to_key(out);
    message.sender = identity;
    message.ephemeral = x25519_public(ephemeral_secret);
    message.signed_prekey = bundle.signed_prekey;
    message.one_time_prekey = bundle.one_time_prekey;
    return true;
}

bool x3dh_responder(const Identity &identity, const Key32 &signed_prekey_secret,
                    const std::optional<Key32> &one_time_prekey_secret, const PreKeyMessage &message,
                    Key32 &shared) {
    if (x25519_public(signed_prekey_secret) != message.signed_prekey) return false;
    Key32 dh1{}, dh2{}, dh3{}, dh4{};
    if (!x25519_shared(signed_prekey_secret, message.sender.dh_public, dh1)) return false;
    if (!x25519_shared(identity.dh_secret, message.ephemeral, dh2)) return false;
    if (!x25519_shared(signed_prekey_secret, message.ephemeral, dh3)) return false;
    Bytes ikm = concat(to_bytes(dh1), to_bytes(dh2));
    ikm = concat(ikm, to_bytes(dh3));
    if (message.one_time_prekey) {
        if (!one_time_prekey_secret) return false;
        if (x25519_public(*one_time_prekey_secret) != *message.one_time_prekey) return false;
        if (!x25519_shared(*one_time_prekey_secret, message.ephemeral, dh4)) return false;
        ikm = concat(ikm, to_bytes(dh4));
    }
    Bytes out;
    if (!hkdf_sha256(Bytes(32, 0), ikm, label("telekilo-x3dh-v1"), out, 32)) return false;
    shared = to_key(out);
    return true;
}

std::optional<MessageWire> MessageWire::parse(const Bytes &bytes) {
    if (bytes.size() < 2) return std::nullopt;
    MessageWire wire;
    if (bytes[0] != PROTOCOL_VERSION) return std::nullopt;
    wire.version = bytes[0];
    size_t offset = 2;
    if (bytes[1] == 0) {
        if (bytes.size() < 2 + PREKEY_MESSAGE_LEN) return std::nullopt;
        auto prekey =
            PreKeyMessage::parse(Bytes(bytes.begin() + 2, bytes.begin() + 2 + PREKEY_MESSAGE_LEN));
        if (!prekey) return std::nullopt;
        wire.prekey = *prekey;
        offset += PREKEY_MESSAGE_LEN;
    } else if (bytes[1] != 1) {
        return std::nullopt;
    }
    if (bytes.size() < offset + 44) return std::nullopt;
    wire.ratchet_public = to_key(Bytes(bytes.begin() + offset, bytes.begin() + offset + 32));
    offset += 32;
    wire.pn = read_u32(bytes, offset);
    offset += 4;
    wire.n = read_u32(bytes, offset);
    offset += 4;
    wire.header.assign(bytes.begin(), bytes.begin() + offset);
    uint32_t length = read_u32(bytes, offset);
    offset += 4;
    if (bytes.size() != offset + length) return std::nullopt;
    wire.ciphertext.assign(bytes.begin() + offset, bytes.end());
    return wire;
}

static Bytes header_for(const std::optional<PreKeyMessage> &prekey, const Key32 &ratchet_public,
                        uint32_t pn, uint32_t n) {
    Bytes header{PROTOCOL_VERSION, prekey ? uint8_t(0) : uint8_t(1)};
    if (prekey) header = concat(header, prekey->serialize());
    header = concat(header, to_bytes(ratchet_public));
    append_u32(header, pn);
    append_u32(header, n);
    return header;
}

Key32 Session::local_public() const { return x25519_public(dh_self_); }

bool Session::initiator(const Identity &identity, const Bundle &bundle, Session &out) {
    Key32 ephemeral_secret = to_key(random_bytes(32));
    Key32 shared{};
    PreKeyMessage message;
    if (!x3dh_initiator(identity, bundle, ephemeral_secret, shared, message)) return false;
    Key32 ratchet_secret = to_key(random_bytes(32));
    Key32 dh_out{};
    if (!x25519_shared(ratchet_secret, bundle.signed_prekey, dh_out)) return false;
    Key32 chain{};
    kdf_root(shared, dh_out, out.root_, chain);
    out.chain_send_ = chain;
    out.chain_recv_.reset();
    out.dh_self_ = ratchet_secret;
    out.dh_remote_ = bundle.signed_prekey;
    out.pending_ = message;
    out.n_send_ = out.n_recv_ = out.pn_ = 0;
    out.skipped_.clear();
    return true;
}

bool Session::responder(const Identity &identity, const Key32 &signed_prekey_secret,
                        const std::optional<Key32> &one_time_prekey_secret,
                        const PreKeyMessage &message, const Key32 &ratchet_public, Session &out) {
    Key32 shared{}, dh_out{};
    if (!x3dh_responder(identity, signed_prekey_secret, one_time_prekey_secret, message, shared)) {
        return false;
    }
    if (!x25519_shared(signed_prekey_secret, ratchet_public, dh_out)) return false;
    Key32 chain{};
    kdf_root(shared, dh_out, out.root_, chain);
    out.chain_recv_ = chain;
    out.chain_send_.reset();
    out.dh_self_ = signed_prekey_secret;
    out.dh_remote_ = ratchet_public;
    out.pending_.reset();
    out.n_send_ = out.n_recv_ = out.pn_ = 0;
    out.skipped_.clear();
    return true;
}

bool Session::skip_keys(uint32_t until) {
    if (!chain_recv_) return true;
    if (n_recv_ + 512 <= until) return false;
    Key32 chain = *chain_recv_;
    while (n_recv_ < until) {
        SkippedKey skipped;
        skipped.dh = dh_remote_;
        skipped.n = n_recv_;
        skipped.key = kdf_chain(chain, 0x01);
        skipped_.push_back(skipped);
        chain = kdf_chain(chain, 0x02);
        ++n_recv_;
    }
    chain_recv_ = chain;
    if (skipped_.size() > 1024) skipped_.erase(skipped_.begin(), skipped_.end() - 512);
    return true;
}

bool Session::dh_ratchet(const Key32 &remote) {
    pn_ = n_send_;
    n_send_ = n_recv_ = 0;
    dh_remote_ = remote;
    Key32 dh_out{};
    if (!x25519_shared(dh_self_, dh_remote_, dh_out)) return false;
    Key32 new_root{}, chain{};
    kdf_root(root_, dh_out, new_root, chain);
    root_ = new_root;
    chain_recv_ = chain;
    dh_self_ = to_key(random_bytes(32));
    if (!x25519_shared(dh_self_, dh_remote_, dh_out)) return false;
    kdf_root(root_, dh_out, new_root, chain);
    root_ = new_root;
    chain_send_ = chain;
    return true;
}

bool Session::encrypt(const Bytes &plaintext, const Bytes &ad, Bytes &wire) {
    if (!chain_send_) {
        dh_self_ = to_key(random_bytes(32));
        Key32 dh_out{}, chain{};
        if (!x25519_shared(dh_self_, dh_remote_, dh_out)) return false;
        kdf_root(root_, dh_out, root_, chain);
        chain_send_ = chain;
    }
    Key32 message_key = kdf_chain(*chain_send_, 0x01);
    *chain_send_ = kdf_chain(*chain_send_, 0x02);
    Bytes header = header_for(pending_, local_public(), pn_, n_send_);
    Bytes full_ad = concat(header, ad);
    Bytes ciphertext = seal_blob(message_key, full_ad, plaintext);
    ++n_send_;
    wire = header;
    append_u32(wire, uint32_t(ciphertext.size()));
    wire = concat(wire, ciphertext);
    return true;
}

bool Session::decrypt(const Bytes &wire, const Bytes &ad, Bytes &plaintext) {
    auto parsed = MessageWire::parse(wire);
    if (!parsed) return false;
    Bytes full_ad = concat(parsed->header, ad);
    if (std::memcmp(parsed->ratchet_public.data(), dh_remote_.data(), 32) != 0) {
        if (!skip_keys(parsed->pn)) return false;
        if (!dh_ratchet(parsed->ratchet_public)) return false;
    }
    pending_.reset();
    for (auto it = skipped_.begin(); it != skipped_.end(); ++it) {
        if (it->n == parsed->n && std::memcmp(it->dh.data(), parsed->ratchet_public.data(), 32) == 0) {
            Key32 key = it->key;
            skipped_.erase(it);
            return aead_open(key, Bytes(parsed->ciphertext.begin(), parsed->ciphertext.begin() + 24),
                             full_ad,
                             Bytes(parsed->ciphertext.begin() + 24, parsed->ciphertext.end()),
                             plaintext);
        }
    }
    if (parsed->n < n_recv_) return false;
    if (!skip_keys(parsed->n)) return false;
    if (!chain_recv_) return false;
    Key32 message_key = kdf_chain(*chain_recv_, 0x01);
    *chain_recv_ = kdf_chain(*chain_recv_, 0x02);
    n_recv_ = parsed->n + 1;
    return aead_open(message_key, Bytes(parsed->ciphertext.begin(), parsed->ciphertext.begin() + 24),
                     full_ad, Bytes(parsed->ciphertext.begin() + 24, parsed->ciphertext.end()),
                     plaintext);
}

std::vector<uint8_t> Session::serialize(const Session &session) {
    std::vector<uint8_t> out{1};
    out.insert(out.end(), session.root_.begin(), session.root_.end());
    out.insert(out.end(), session.dh_self_.begin(), session.dh_self_.end());
    out.insert(out.end(), session.dh_remote_.begin(), session.dh_remote_.end());
    out.push_back(session.chain_send_ ? 1 : 0);
    if (session.chain_send_) out.insert(out.end(), session.chain_send_->begin(), session.chain_send_->end());
    out.push_back(session.chain_recv_ ? 1 : 0);
    if (session.chain_recv_) out.insert(out.end(), session.chain_recv_->begin(), session.chain_recv_->end());
    append_u32(out, session.n_send_);
    append_u32(out, session.n_recv_);
    append_u32(out, session.pn_);
    append_u32(out, uint32_t(session.skipped_.size()));
    for (const auto &skipped : session.skipped_) {
        out.insert(out.end(), skipped.dh.begin(), skipped.dh.end());
        append_u32(out, skipped.n);
        out.insert(out.end(), skipped.key.begin(), skipped.key.end());
    }
    out.push_back(session.pending_ ? 1 : 0);
    if (session.pending_) {
        Bytes prekey = session.pending_->serialize();
        out.insert(out.end(), prekey.begin(), prekey.end());
    }
    return out;
}

std::optional<Session> Session::deserialize(const std::vector<uint8_t> &bytes) {
    if (bytes.size() < 1 + 96 + 2 + 12 + 4) return std::nullopt;
    size_t offset = 0;
    if (bytes[offset++] != 1) return std::nullopt;
    Session session;
    std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, session.root_.begin());
    offset += 32;
    std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, session.dh_self_.begin());
    offset += 32;
    std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, session.dh_remote_.begin());
    offset += 32;
    if (bytes[offset++] == 1) {
        Key32 chain{};
        std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, chain.begin());
        offset += 32;
        session.chain_send_ = chain;
    }
    if (bytes[offset++] == 1) {
        Key32 chain{};
        std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, chain.begin());
        offset += 32;
        session.chain_recv_ = chain;
    }
    session.n_send_ = read_u32(bytes, offset);
    offset += 4;
    session.n_recv_ = read_u32(bytes, offset);
    offset += 4;
    session.pn_ = read_u32(bytes, offset);
    offset += 4;
    uint32_t skipped = read_u32(bytes, offset);
    offset += 4;
    for (uint32_t i = 0; i < skipped && offset + 68 <= bytes.size(); ++i) {
        SkippedKey entry;
        std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, entry.dh.begin());
        offset += 32;
        entry.n = read_u32(bytes, offset);
        offset += 4;
        std::copy(bytes.begin() + offset, bytes.begin() + offset + 32, entry.key.begin());
        offset += 32;
        session.skipped_.push_back(entry);
    }
    if (offset < bytes.size() && bytes[offset++] == 1) {
        if (bytes.size() < offset + PREKEY_MESSAGE_LEN) return std::nullopt;
        auto prekey =
            PreKeyMessage::parse(Bytes(bytes.begin() + offset, bytes.begin() + offset + PREKEY_MESSAGE_LEN));
        if (!prekey) return std::nullopt;
        session.pending_ = *prekey;
    }
    return session;
}

Bytes pad(const Bytes &plaintext) {
    static const size_t buckets[] = {64, 256, 1024, 4096, 16384, 65536, 262144};
    size_t target = 0;
    for (size_t bucket : buckets) {
        if (plaintext.size() + 4 <= bucket) {
            target = bucket;
            break;
        }
    }
    if (!target) return {};
    Bytes out(target, 0);
    for (int i = 0; i < 4; ++i) out[size_t(i)] = uint8_t(plaintext.size() >> (8 * i));
    std::copy(plaintext.begin(), plaintext.end(), out.begin() + 4);
    return out;
}

bool unpad(const Bytes &padded, Bytes &plaintext) {
    if (padded.size() < 4) return false;
    uint32_t length = read_u32(padded, 0);
    if (length + 4 > padded.size()) return false;
    plaintext.assign(padded.begin() + 4, padded.begin() + 4 + length);
    return true;
}

std::array<uint8_t, TAG_LEN> tag_for_epoch(const Key32 &tag_key, uint32_t epoch) {
    Bytes message = label("telekilo-tag-v1");
    append_u32(message, epoch);
    Bytes mac = hmac_sha256(to_bytes(tag_key), message);
    std::array<uint8_t, TAG_LEN> out{};
    std::copy(mac.begin(), mac.begin() + TAG_LEN, out.begin());
    return out;
}

Bytes Envelope::pow_seed() const {
    Bytes seed(id.begin(), id.end());
    seed.insert(seed.end(), tag.begin(), tag.end());
    seed.push_back(kind);
    return seed;
}

bool Envelope::verify_pow() const {
    Bytes seed = label("telekilo-pow-v1");
    seed = concat(seed, pow_seed());
    append_u64(seed, counter);
    Bytes digest = sha256(seed);
    uint32_t bits = 0;
    for (uint8_t byte : digest) {
        if (byte == 0) {
            bits += 8;
            continue;
        }
        int leading = 0;
        for (int i = 7; i >= 0; --i) {
            if (byte & (1u << i)) break;
            ++leading;
        }
        bits += uint32_t(leading);
        break;
    }
    return bits >= difficulty;
}

uint64_t Envelope::stamp(uint8_t target) const {
    for (uint64_t counter = 0;; ++counter) {
        Envelope probe = *this;
        probe.counter = counter;
        probe.difficulty = target;
        if (probe.verify_pow()) return counter;
    }
}

std::optional<Envelope> Envelope::parse(const Bytes &bytes) {
    if (bytes.size() < 55) return std::nullopt;
    Envelope envelope;
    if (bytes[0] != PROTOCOL_VERSION) return std::nullopt;
    envelope.version = bytes[0];
    envelope.kind = bytes[1];
    if (envelope.kind > 2) return std::nullopt;
    std::copy(bytes.begin() + 2, bytes.begin() + 18, envelope.id.begin());
    std::copy(bytes.begin() + 18, bytes.begin() + 34, envelope.tag.begin());
    envelope.expires_at = read_u64(bytes, 34);
    envelope.difficulty = bytes[42];
    envelope.counter = read_u64(bytes, 43);
    uint32_t length = read_u32(bytes, 51);
    if (bytes.size() != 55 + length) return std::nullopt;
    envelope.body.assign(bytes.begin() + 55, bytes.end());
    return envelope;
}

Bytes Envelope::serialize() const {
    Bytes out{version, kind};
    out.insert(out.end(), id.begin(), id.end());
    out.insert(out.end(), tag.begin(), tag.end());
    append_u64(out, expires_at);
    out.push_back(difficulty);
    append_u64(out, counter);
    append_u32(out, uint32_t(body.size()));
    out = concat(out, body);
    return out;
}

static Bytes sealed_key(const Key32 &secret, const Key32 &public_key) {
    Key32 shared{};
    if (!x25519_shared(secret, public_key, shared)) return {};
    Bytes out;
    hkdf_sha256(label("telekilo-sealed-v1"), to_bytes(shared), label("sealed-body"), out, 32);
    return out;
}

Bytes sealed_inner(const Identity &sender, const Bytes &wire) {
    Bytes inner{1};
    inner = concat(inner, sender.public_bytes());
    append_u32(inner, 0);
    append_u32(inner, uint32_t(wire.size()));
    return concat(inner, wire);
}

bool seal_sealed(const Identity &recipient, const Identity &sender, const Bytes &wire,
                 uint64_t expires_at, Bytes &body) {
    Key32 ephemeral_secret = to_key(random_bytes(32));
    Key32 ephemeral_public = x25519_public(ephemeral_secret);
    Bytes key = sealed_key(ephemeral_secret, recipient.dh_public);
    if (key.size() != 32) return false;
    Bytes ad = label("telekilo-sealed-envelope-v1");
    ad = concat(ad, to_bytes(ephemeral_public));
    ad = concat(ad, to_bytes(recipient.dh_public));
    append_u64(ad, expires_at);
    body = to_bytes(ephemeral_public);
    body = concat(body, seal_blob(to_key(key), ad, sealed_inner(sender, wire)));
    return true;
}

bool open_sealed(const Identity &identity, const Bytes &body, uint64_t expires_at, Identity &sender,
                 Bytes &wire) {
    if (body.size() < 72) return false;
    Key32 ephemeral = to_key(Bytes(body.begin(), body.begin() + 32));
    Bytes key = sealed_key(identity.dh_secret, ephemeral);
    if (key.size() != 32) return false;
    Bytes ad = label("telekilo-sealed-envelope-v1");
    ad = concat(ad, to_bytes(ephemeral));
    ad = concat(ad, to_bytes(identity.dh_public));
    append_u64(ad, expires_at);
    Bytes nonce(body.begin() + 32, body.begin() + 56);
    Bytes blob(body.begin() + 56, body.end());
    Bytes plaintext;
    if (!aead_open(to_key(key), nonce, ad, blob, plaintext)) return false;
    if (plaintext.size() < 1 + IDENTITY_PUBLIC_LEN + 8) return false;
    if (plaintext[0] != 1) return false;
    sender = Identity::parse(Bytes(plaintext.begin() + 1, plaintext.begin() + 1 + IDENTITY_PUBLIC_LEN));
    if (!sender.valid()) return false;
    size_t offset = 1 + IDENTITY_PUBLIC_LEN;
    uint32_t bundle_len = read_u32(plaintext, offset);
    offset += 4 + bundle_len;
    if (plaintext.size() < offset + 4) return false;
    uint32_t wire_len = read_u32(plaintext, offset);
    offset += 4;
    if (plaintext.size() != offset + wire_len) return false;
    wire.assign(plaintext.begin() + offset, plaintext.end());
    return true;
}

std::string safety_number(const Identity &a, const Identity &b) {
    bool a_first = a.public_bytes() <= b.public_bytes();
    const Identity &first = a_first ? a : b;
    const Identity &second = a_first ? b : a;
    Bytes fp1 = sha256(concat(label("telekilo-safety-fingerprint-v1"), first.public_bytes()));
    Bytes fp2 = sha256(concat(label("telekilo-safety-fingerprint-v1"), second.public_bytes()));
    Bytes initial = label("telekilo-safety-number-v1");
    initial = concat(initial, fp1);
    initial = concat(initial, fp2);
    Bytes digest = sha512(initial);
    for (int i = 0; i < 5200; ++i) digest = sha512(concat(digest, fp1));
    static const char *digits = "0123456789";
    std::string out;
    for (int group = 0; group < 12; ++group) {
        uint64_t value = 0;
        for (int i = 0; i < 5; ++i) value |= uint64_t(digest[size_t(group * 5 + i)]) << (8 * i);
        value %= 100000;
        std::string part(5, '0');
        for (int i = 4; i >= 0; --i) {
            part[size_t(i)] = digits[value % 10];
            value /= 10;
        }
        if (group) out.push_back(' ');
        out += part;
    }
    return out;
}

Key32 tag_key_from(const Identity &identity) {
    Bytes out;
    hkdf_sha256(Bytes(32, 0), to_bytes(identity.dh_secret), label("telekilo-tag-key-v1"), out, 32);
    return to_key(out);
}

std::array<uint8_t, 16> random_id() {
    Bytes bytes = random_bytes(16);
    std::array<uint8_t, 16> out{};
    std::copy(bytes.begin(), bytes.end(), out.begin());
    return out;
}

Bytes sign_with_identity(const Identity &identity, const Bytes &message) {
    uint8_t secret64[64];
    uint8_t public_key[32];
    uint8_t seed_copy[32];
    std::copy(identity.signing_secret.begin(), identity.signing_secret.end(), seed_copy);
    crypto_ed25519_key_pair(secret64, public_key, seed_copy);
    uint8_t signature[64];
    crypto_ed25519_sign(signature, secret64, message.data(), message.size());
    crypto_wipe(secret64, sizeof(secret64));
    return Bytes(signature, signature + 64);
}

uint32_t epoch_for(uint64_t unix_seconds) { return uint32_t(unix_seconds / 300); }

uint64_t now_unix() { return uint64_t(std::time(nullptr)); }

std::map<std::string, std::string> load_flat_vectors(const std::string &path) {
    std::map<std::string, std::string> fields;
    std::ifstream file(path);
    std::string line;
    while (std::getline(file, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        fields[line.substr(0, eq)] = line.substr(eq + 1);
    }
    return fields;
}

Bytes from_hex_field(const std::map<std::string, std::string> &fields, const std::string &key) {
    auto it = fields.find(key);
    if (it == fields.end()) return {};
    return hex_decode(it->second);
}

}  // namespace kilo
