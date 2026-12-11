#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace kilo {

using Bytes = std::vector<uint8_t>;
using Key32 = std::array<uint8_t, 32>;

constexpr size_t IDENTITY_PUBLIC_LEN = 128;
constexpr size_t PREKEY_MESSAGE_LEN = 225;
constexpr size_t BUNDLE_LEN = 285;
constexpr size_t TAG_LEN = 16;
constexpr uint8_t PROTOCOL_VERSION = 1;

Bytes random_bytes(size_t count);
std::string hex_encode(const Bytes &data);
std::string hex_encode(const Key32 &data);
Bytes hex_decode(const std::string &text);
Bytes concat(const Bytes &a, const Bytes &b);
void append_u32(Bytes &out, uint32_t value);
void append_u64(Bytes &out, uint64_t value);
uint32_t read_u32(const Bytes &data, size_t offset);
uint64_t read_u64(const Bytes &data, size_t offset);

Bytes sha256(const Bytes &data);
Bytes sha512(const Bytes &data);
Bytes hmac_sha256(const Bytes &key, const Bytes &data);
bool hkdf_sha256(const Bytes &salt, const Bytes &ikm, const Bytes &info, Bytes &out, size_t length);
Key32 kdf_chain(const Key32 &chain, uint8_t constant);
void kdf_root(const Key32 &root, const Key32 &dh_out, Key32 &new_root, Key32 &chain);

Key32 x25519_public(const Key32 &secret);
bool x25519_shared(const Key32 &secret, const Key32 &public_key, Key32 &shared);

Bytes aead_seal(const Key32 &key, const Bytes &nonce, const Bytes &ad, const Bytes &plaintext);
bool aead_open(const Key32 &key, const Bytes &nonce, const Bytes &ad, const Bytes &blob, Bytes &plaintext);
Bytes seal_blob(const Key32 &key, const Bytes &ad, const Bytes &plaintext);

bool ed25519_verify(const Key32 &public_key, const Bytes &message, const Bytes &signature);

struct Identity {
    Key32 signing_secret{};
    Bytes signing_public;
    Key32 dh_secret{};
    Key32 dh_public{};
    Bytes binding;

    static Identity from_seed(const Key32 &seed);
    static Identity parse(const Bytes &public_bytes);
    Bytes public_bytes() const;
    std::string handle() const;
    bool valid() const { return !signing_public.empty(); }
};

struct Bundle {
    Identity identity;
    Key32 signed_prekey{};
    Bytes signed_prekey_signature;
    std::optional<Key32> one_time_prekey;
    std::array<uint8_t, TAG_LEN> delivery_tag{};
    uint32_t tag_epoch = 0;
    uint64_t published_at = 0;

    static std::optional<Bundle> parse(const Bytes &bytes);
    Bytes serialize() const;
};

struct PreKeyMessage {
    Identity sender;
    Key32 ephemeral{};
    Key32 signed_prekey{};
    std::optional<Key32> one_time_prekey;

    static std::optional<PreKeyMessage> parse(const Bytes &bytes);
    Bytes serialize() const;
};

bool x3dh_initiator(const Identity &identity, const Bundle &bundle, const Key32 &ephemeral_secret,
                    Key32 &shared, PreKeyMessage &message);
bool x3dh_responder(const Identity &identity, const Key32 &signed_prekey_secret,
                    const std::optional<Key32> &one_time_prekey_secret, const PreKeyMessage &message,
                    Key32 &shared);

struct MessageWire {
    uint8_t version = PROTOCOL_VERSION;
    std::optional<PreKeyMessage> prekey;
    Key32 ratchet_public{};
    uint32_t pn = 0;
    uint32_t n = 0;
    Bytes ciphertext;
    Bytes header;

    static std::optional<MessageWire> parse(const Bytes &bytes);
};

struct SkippedKey {
    Key32 dh{};
    uint32_t n = 0;
    Key32 key{};
};

class Session {
  public:
    static bool initiator(const Identity &identity, const Bundle &bundle, Session &out);
    static bool responder(const Identity &identity, const Key32 &signed_prekey_secret,
                          const std::optional<Key32> &one_time_prekey_secret,
                          const PreKeyMessage &message, const Key32 &ratchet_public, Session &out);

    bool encrypt(const Bytes &plaintext, const Bytes &ad, Bytes &wire);
    bool decrypt(const Bytes &wire, const Bytes &ad, Bytes &plaintext);

    static std::vector<uint8_t> serialize(const Session &session);
    static std::optional<Session> deserialize(const std::vector<uint8_t> &bytes);

  private:
    bool dh_ratchet(const Key32 &remote);
    bool skip_keys(uint32_t until);
    Key32 local_public() const;

    Key32 root_{};
    Key32 dh_self_{};
    Key32 dh_remote_{};
    std::optional<Key32> chain_send_;
    std::optional<Key32> chain_recv_;
    uint32_t n_send_ = 0;
    uint32_t n_recv_ = 0;
    uint32_t pn_ = 0;
    std::vector<SkippedKey> skipped_;
    std::optional<PreKeyMessage> pending_;
};

inline Key32 to_key(const Bytes &bytes) {
    Key32 key{};
    for (size_t i = 0; i < 32 && i < bytes.size(); ++i) key[i] = bytes[i];
    return key;
}

inline Bytes to_bytes(const Key32 &key) { return Bytes(key.begin(), key.end()); }

Bytes pad(const Bytes &plaintext);
bool unpad(const Bytes &padded, Bytes &plaintext);

std::array<uint8_t, TAG_LEN> tag_for_epoch(const Key32 &tag_key, uint32_t epoch);

struct Envelope {
    uint8_t version = PROTOCOL_VERSION;
    uint8_t kind = 0;
    std::array<uint8_t, 16> id{};
    std::array<uint8_t, TAG_LEN> tag{};
    uint64_t expires_at = 0;
    uint8_t difficulty = 0;
    uint64_t counter = 0;
    Bytes body;

    static std::optional<Envelope> parse(const Bytes &bytes);
    Bytes serialize() const;
    Bytes pow_seed() const;
    bool verify_pow() const;
    uint64_t stamp(uint8_t difficulty) const;
};

Bytes sealed_inner(const Identity &sender, const Bytes &wire);
bool open_sealed(const Identity &identity, const Bytes &body, uint64_t expires_at,
                 Identity &sender, Bytes &wire);
bool seal_sealed(const Identity &recipient, const Identity &sender, const Bytes &wire,
                 uint64_t expires_at, Bytes &body);

std::string safety_number(const Identity &a, const Identity &b);

Key32 tag_key_from(const Identity &identity);
std::array<uint8_t, 16> random_id();
Bytes sign_with_identity(const Identity &identity, const Bytes &message);

uint32_t epoch_for(uint64_t unix_seconds);
uint64_t now_unix();

std::map<std::string, std::string> load_flat_vectors(const std::string &path);
Bytes from_hex_field(const std::map<std::string, std::string> &fields, const std::string &key);

}  // namespace kilo
