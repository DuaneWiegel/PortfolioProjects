#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#include "http.hpp"
#include "kilo.hpp"

using namespace kilo;

namespace {

struct Contact {
    std::string handle;
    std::string alias;
    Bytes bundle;
};

std::string join(const std::string &dir, const std::string &name) { return dir + "/" + name; }

std::string read_text(const std::string &path) {
    std::ifstream file(path);
    std::ostringstream out;
    out << file.rdbuf();
    std::string text = out.str();
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
    return text;
}

void write_text(const std::string &path, const std::string &text) {
    std::ofstream file(path, std::ios::trunc);
    file << text << "\n";
}

Bytes read_bytes(const std::string &path) {
    std::ifstream file(path, std::ios::binary);
    std::ostringstream out;
    out << file.rdbuf();
    std::string text = out.str();
    return Bytes(text.begin(), text.end());
}

void write_bytes(const std::string &path, const Bytes &data) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    file.write(reinterpret_cast<const char *>(data.data()), std::streamsize(data.size()));
}

Key32 read_key(const std::string &path) {
    Bytes bytes = hex_decode(read_text(path));
    return to_key(bytes);
}

std::vector<Contact> load_contacts(const std::string &dir) {
    std::vector<Contact> contacts;
    std::ifstream file(join(dir, "contacts.tsv"));
    std::string line;
    while (std::getline(file, line)) {
        size_t first = line.find('\t');
        size_t second = line.find('\t', first + 1);
        if (first == std::string::npos || second == std::string::npos) continue;
        Contact contact;
        contact.handle = line.substr(0, first);
        contact.alias = line.substr(first + 1, second - first - 1);
        contact.bundle = hex_decode(line.substr(second + 1));
        if (!contact.handle.empty()) contacts.push_back(contact);
    }
    return contacts;
}

void save_contacts(const std::string &dir, const std::vector<Contact> &contacts) {
    std::ostringstream out;
    for (const auto &contact : contacts) {
        out << contact.handle << '\t' << contact.alias << '\t' << hex_encode(contact.bundle) << '\n';
    }
    write_text(join(dir, "contacts.tsv"), out.str());
}

Contact *find_contact(std::vector<Contact> &contacts, const std::string &handle) {
    for (auto &contact : contacts) {
        if (contact.handle == handle) return &contact;
    }
    return nullptr;
}

Bytes encode_text_payload(uint8_t kind, const std::string &text) {
    Bytes value(text.begin(), text.end());
    Bytes out{1, kind, 1, 0, 1, 1};
    out.push_back(uint8_t(value.size() & 0xff));
    out.push_back(uint8_t(value.size() >> 8));
    out.insert(out.end(), value.begin(), value.end());
    return out;
}

bool decode_payload(const Bytes &bytes, uint8_t &kind, std::string &text) {
    if (bytes.size() < 4) return false;
    kind = bytes[1];
    size_t offset = 4;
    while (offset + 4 <= bytes.size()) {
        uint8_t id = bytes[offset];
        uint16_t length = uint16_t(bytes[offset + 2] | (bytes[offset + 3] << 8));
        offset += 4;
        if (offset + length > bytes.size()) return false;
        if (id == 1 && length > 0) {
            text.assign(reinterpret_cast<const char *>(bytes.data() + offset), length);
        }
        offset += length;
    }
    return true;
}

int fetch_difficulty(const std::string &relay) {
    HttpResponse response;
    if (!http_get(relay + "/v1/params", response)) return 12;
    std::string body(reinterpret_cast<const char *>(response.body.data()), response.body.size());
    auto pos = body.find("\"pow_difficulty\":");
    if (pos == std::string::npos) return 12;
    return std::atoi(body.c_str() + pos + std::strlen("\"pow_difficulty\":"));
}

bool publish_bundle(const std::string &relay, const Bytes &bundle) {
    HttpResponse response;
    return http_post(relay + "/v1/bundle", bundle, response) && response.status < 300;
}

bool fetch_bundle(const std::string &relay, const std::string &handle, Bytes &bundle) {
    HttpResponse response;
    if (!http_get(relay + "/v1/bundle/" + handle, response)) return false;
    if (response.status != 200) return false;
    bundle = response.body;
    return true;
}

std::string arg_value(int argc, char **argv, const std::string &flag, const std::string &fallback = "") {
    for (int i = 0; i < argc - 1; ++i) {
        if (flag == argv[i]) return argv[i + 1];
    }
    return fallback;
}

bool has_flag(int argc, char **argv, const std::string &flag) {
    for (int i = 0; i < argc; ++i) {
        if (flag == argv[i]) return true;
    }
    return false;
}

struct Device {
    std::string dir;
    Identity identity;
    Key32 spk_secret{};
    Key32 opk_secret{};
};

bool load_device(const std::string &dir, Device &device) {
    std::string seed_hex = read_text(join(dir, "identity.seed"));
    if (seed_hex.empty()) return false;
    device.dir = dir;
    device.identity = Identity::from_seed(to_key(hex_decode(seed_hex)));
    device.spk_secret = read_key(join(dir, "spk.secret"));
    device.opk_secret = read_key(join(dir, "opk.secret"));
    return true;
}

int cmd_init(const std::string &dir) {
    ::mkdir(dir.c_str(), 0700);
    Key32 identity_seed = to_key(random_bytes(32));
    Identity identity = Identity::from_seed(identity_seed);
    Key32 spk = to_key(random_bytes(32));
    Key32 opk = to_key(random_bytes(32));
    write_text(join(dir, "identity.seed"), hex_encode(identity_seed));
    write_text(join(dir, "spk.secret"), hex_encode(spk));
    write_text(join(dir, "opk.secret"), hex_encode(opk));
    write_text(join(dir, "contacts.tsv"), "");
    std::cout << "handle: " << identity.handle() << "\n";
    std::cout << "device: " << dir << "\n";
    return 0;
}

Bundle build_bundle(const Device &device) {
    Bundle bundle;
    bundle.identity = device.identity;
    bundle.signed_prekey = x25519_public(device.spk_secret);
    Bytes message{'t', 'e', 'l', 'e', 'k', 'i', 'l', 'o', '-', 's', 'i', 'g', 'n', 'e', 'd', '-',
                  'p', 'r', 'e', 'k', 'e', 'y', '-', 'v', '1'};
    message = concat(message, to_bytes(bundle.signed_prekey));
    bundle.signed_prekey_signature = sign_with_identity(device.identity, message);
    bundle.one_time_prekey = x25519_public(device.opk_secret);
    uint64_t now = now_unix();
    bundle.tag_epoch = epoch_for(now);
    bundle.delivery_tag = tag_for_epoch(tag_key_from(device.identity), bundle.tag_epoch);
    bundle.published_at = now;
    return bundle;
}

int cmd_bundle(const Device &device, const std::string &relay, bool publish) {
    Bundle bundle = build_bundle(device);
    Bytes bytes = bundle.serialize();
    if (publish && !relay.empty()) {
        if (!publish_bundle(relay, bytes)) {
            std::cerr << "bundle publish failed\n";
            return 1;
        }
        std::cout << "published bundle for " << device.identity.handle() << "\n";
    }
    write_bytes(join(device.dir, "bundle.bin"), bytes);
    std::cout << hex_encode(bytes) << "\n";
    return 0;
}

int cmd_add(const std::string &dir, const std::string &handle, const std::string &alias,
            const std::string &relay) {
    Bytes bundle;
    if (!fetch_bundle(relay, handle, bundle)) {
        std::cerr << "could not fetch bundle for " << handle << "\n";
        return 1;
    }
    if (!Bundle::parse(bundle)) {
        std::cerr << "bundle failed verification\n";
        return 1;
    }
    std::vector<Contact> contacts = load_contacts(dir);
    Contact *existing = find_contact(contacts, handle);
    if (existing) {
        existing->bundle = bundle;
        existing->alias = alias;
    } else {
        contacts.push_back(Contact{handle, alias, bundle});
    }
    save_contacts(dir, contacts);
    std::cout << "added " << handle << " (" << alias << ")\n";
    return 0;
}

Bytes session_ad(const Identity &a, const Identity &b) {
    Bytes ad{'t', 'e', 'l', 'e', 'k', 'i', 'l', 'o', '-', 'a', 'd', '-', 'v', '1'};
    if (a.handle() <= b.handle()) {
        ad = concat(ad, hex_decode(a.handle()));
        ad = concat(ad, hex_decode(b.handle()));
    } else {
        ad = concat(ad, hex_decode(b.handle()));
        ad = concat(ad, hex_decode(a.handle()));
    }
    return ad;
}

int cmd_send(const Device &dir_device, const std::string &peer, const std::string &text,
             const std::string &relay) {
    Device device = dir_device;
    std::vector<Contact> contacts = load_contacts(device.dir);
    Contact *contact = find_contact(contacts, peer);
    if (!contact) {
        std::cerr << "unknown contact " << peer << "\n";
        return 1;
    }
    Bytes fresh;
    if (fetch_bundle(relay, peer, fresh) && Bundle::parse(fresh)) contact->bundle = fresh;
    auto bundle = Bundle::parse(contact->bundle);
    if (!bundle) {
        std::cerr << "stored bundle invalid\n";
        return 1;
    }
    std::string path = join(device.dir, "session-" + peer + ".bin");
    Session session;
    bool loaded = false;
    Bytes stored = read_bytes(path);
    if (!stored.empty()) {
        auto restored = Session::deserialize(stored);
        if (restored) {
            session = *restored;
            loaded = true;
        }
    }
    if (!loaded) {
        if (!Session::initiator(device.identity, *bundle, session)) {
            std::cerr << "session setup failed\n";
            return 1;
        }
    }
    Bytes payload = pad(encode_text_payload(0, text));
    Bytes wire;
    if (!session.encrypt(payload, session_ad(device.identity, bundle->identity), wire)) {
        std::cerr << "encrypt failed\n";
        return 1;
    }
    write_bytes(path, Session::serialize(session));
    uint64_t expires_at = now_unix() + 86400;
    Bytes body;
    if (!seal_sealed(bundle->identity, device.identity, wire, expires_at, body)) {
        std::cerr << "sealing failed\n";
        return 1;
    }
    Envelope envelope;
    envelope.kind = 0;
    envelope.id = random_id();
    envelope.tag = bundle->delivery_tag;
    envelope.expires_at = expires_at;
    envelope.difficulty = uint8_t(fetch_difficulty(relay));
    envelope.body = body;
    envelope.counter = envelope.stamp(envelope.difficulty);
    if (!envelope.verify_pow()) {
        std::cerr << "proof of work failed\n";
        return 1;
    }
    HttpResponse response;
    if (!http_post(relay + "/v1/envelope", envelope.serialize(), response) || response.status >= 300) {
        std::cerr << "relay rejected envelope (" << response.status << ")\n";
        return 1;
    }
    std::cout << "sent to " << peer << " (" << text.size() << " bytes, pow "
              << int(envelope.difficulty) << " bits)\n";
    return 0;
}

int cmd_poll(const Device &device, const std::string &relay) {
    Key32 tag_key = tag_key_from(device.identity);
    uint32_t epoch = epoch_for(now_unix());
    int received = 0;
    for (int delta = -2; delta <= 2; ++delta) {
        if (int(epoch) + delta < 0) continue;
        auto tag = tag_for_epoch(tag_key, uint32_t(int(epoch) + delta));
        std::string tag_hex = hex_encode(Bytes(tag.begin(), tag.end()));
        HttpResponse response;
        if (!http_get(relay + "/v1/envelope/" + tag_hex + "?max=32&wait_ms=0", response)) continue;
        if (response.status != 200) continue;
        std::string raw(reinterpret_cast<const char *>(response.body.data()), response.body.size());
        size_t position = 0;
        while ((position = raw.find('"', position)) != std::string::npos) {
            size_t end = raw.find('"', position + 1);
            if (end == std::string::npos) break;
            std::string item = raw.substr(position + 1, end - position - 1);
            position = end + 1;
            Bytes envelope_bytes = hex_decode(item);
            auto envelope = Envelope::parse(envelope_bytes);
            if (!envelope) continue;
            Identity sender;
            Bytes wire;
            if (!open_sealed(device.identity, envelope->body, envelope->expires_at, sender, wire)) {
                std::cerr << "could not open sealed envelope\n";
                continue;
            }
            std::string path = join(device.dir, "session-" + sender.handle() + ".bin");
            Session session;
            bool loaded = false;
            Bytes stored = read_bytes(path);
            if (!stored.empty()) {
                auto restored = Session::deserialize(stored);
                if (restored) {
                    session = *restored;
                    loaded = true;
                }
            }
            auto parsed = MessageWire::parse(wire);
            if (!parsed) continue;
            if (!loaded) {
                if (!parsed->prekey) {
                    std::cerr << "message without session or pre-key\n";
                    continue;
                }
                std::optional<Key32> opk_secret;
                if (parsed->prekey->one_time_prekey) {
                    if (x25519_public(device.opk_secret) != *parsed->prekey->one_time_prekey) {
                        std::cerr << "unknown one-time pre-key\n";
                        continue;
                    }
                    opk_secret = device.opk_secret;
                }
                if (!Session::responder(device.identity, device.spk_secret, opk_secret,
                                        *parsed->prekey, parsed->ratchet_public, session)) {
                    std::cerr << "responder setup failed\n";
                    continue;
                }
            }
            Bytes plaintext;
            if (!session.decrypt(wire, session_ad(device.identity, sender), plaintext)) {
                std::cerr << "decrypt failed\n";
                continue;
            }
            write_bytes(path, Session::serialize(session));
            Bytes payload;
            if (!unpad(plaintext, payload)) continue;
            uint8_t kind = 0;
            std::string text;
            if (!decode_payload(payload, kind, text)) continue;
            ++received;
            std::cout << sender.handle() << ": " << (kind == 0 ? text : "[sticker] " + text) << "\n";
        }
    }
    std::cout << "received " << received << " message(s)\n";
    return 0;
}

int cmd_whoami(const Device &device) {
    std::cout << "handle: " << device.identity.handle() << "\n";
    std::cout << "dh:     " << hex_encode(device.identity.dh_public) << "\n";
    return 0;
}

int cmd_selftest(const std::string &vectors) {
    auto fields = load_flat_vectors(vectors);
    if (fields.empty()) {
        std::cerr << "no vectors at " << vectors << "\n";
        return 1;
    }
    int failures = 0;
    auto expect = [&](const std::string &name, bool condition) {
        if (condition) {
            std::cout << "  ok   " << name << "\n";
        } else {
            std::cout << "  FAIL " << name << "\n";
            ++failures;
        }
    };

    Key32 alice_secret = to_key(from_hex_field(fields, "x25519.alice_secret"));
    Key32 bob_secret = to_key(from_hex_field(fields, "x25519.bob_secret"));
    expect("x25519 public keys",
           hex_encode(x25519_public(alice_secret)) == fields["x25519.alice_public"] &&
               hex_encode(x25519_public(bob_secret)) == fields["x25519.bob_public"]);
    Key32 shared{};
    x25519_shared(alice_secret, to_key(from_hex_field(fields, "x25519.bob_public")), shared);
    expect("x25519 shared secret", hex_encode(shared) == fields["x25519.shared"]);

    expect("sha256",
           hex_encode(sha256(Bytes{'a', 'b', 'c'})) ==
               "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect("sha512",
           hex_encode(sha512(Bytes{'a', 'b', 'c'})).substr(0, 32) ==
               "ddaf35a193617abacc417349ae204131");

    Bytes hkdf_out;
    hkdf_sha256(from_hex_field(fields, "hkdf_sha256.salt"), from_hex_field(fields, "hkdf_sha256.ikm"),
                from_hex_field(fields, "hkdf_sha256.info"), hkdf_out, 64);
    expect("hkdf-sha256", hex_encode(hkdf_out) == fields["hkdf_sha256.output"]);

    expect("hmac-sha256",
           hex_encode(hmac_sha256(from_hex_field(fields, "hmac_sha256.key"),
                                  from_hex_field(fields, "hmac_sha256.data"))) ==
               fields["hmac_sha256.output"]);

    Key32 new_root{}, chain{};
    kdf_root(to_key(from_hex_field(fields, "kdf_rk.root_key")),
             to_key(from_hex_field(fields, "kdf_rk.dh_out")), new_root, chain);
    expect("kdf_rk", hex_encode(new_root) == fields["kdf_rk.new_root"] &&
                         hex_encode(chain) == fields["kdf_rk.chain_key"]);
    expect("kdf_ck",
           hex_encode(kdf_chain(to_key(from_hex_field(fields, "kdf_ck.chain_key")), 0x01)) ==
                   fields["kdf_ck.message_key"] &&
               hex_encode(kdf_chain(to_key(from_hex_field(fields, "kdf_ck.chain_key")), 0x02)) ==
                   fields["kdf_ck.next_chain_key"]);

    Bytes nonce = from_hex_field(fields, "xchacha20poly1305.nonce");
    Bytes sealed = aead_seal(to_key(from_hex_field(fields, "xchacha20poly1305.key")), nonce,
                             from_hex_field(fields, "xchacha20poly1305.ad"),
                             from_hex_field(fields, "xchacha20poly1305.plaintext"));
    expect("xchacha20poly1305", hex_encode(sealed) == fields["xchacha20poly1305.ciphertext"]);
    Bytes opened;
    expect("xchacha20poly1305 open",
           aead_open(to_key(from_hex_field(fields, "xchacha20poly1305.key")), nonce,
                     from_hex_field(fields, "xchacha20poly1305.ad"), sealed, opened) &&
               hex_encode(opened) == fields["xchacha20poly1305.plaintext"]);

    Identity vector_identity = Identity::from_seed(to_key(from_hex_field(fields, "ed25519.seed")));
    expect("identity bytes", hex_encode(vector_identity.public_bytes()) == fields["ed25519.identity_public"]);
    expect("identity handle", vector_identity.handle() == fields["ed25519.handle"]);
    expect("ed25519 verify",
           ed25519_verify(to_key(from_hex_field(fields, "ed25519.public")),
                          from_hex_field(fields, "ed25519.message"),
                          from_hex_field(fields, "ed25519.signature")));

    auto bundle = Bundle::parse(from_hex_field(fields, "x3dh.bundle"));
    expect("bundle parses and verifies", bundle.has_value());
    if (bundle) {
        Key32 x3dh_shared{};
        PreKeyMessage prekey;
        expect("x3dh initiator",
               x3dh_initiator(Identity::from_seed(to_key(from_hex_field(fields, "x3dh.initiator_identity_seed"))),
                              *bundle, to_key(from_hex_field(fields, "x3dh.ephemeral_secret")), x3dh_shared,
                              prekey) &&
                   hex_encode(x3dh_shared) == fields["x3dh.initiator_shared"] &&
                   hex_encode(prekey.serialize()) == fields["x3dh.prekey_message"]);
    }

    auto tag_key = to_key(from_hex_field(fields, "delivery_tag.tag_key"));
    auto computed_tag = tag_for_epoch(tag_key, uint32_t(std::atoi(fields["delivery_tag.epoch"].c_str())));
    expect("delivery tag",
           hex_encode(Bytes(computed_tag.begin(), computed_tag.end())) == fields["delivery_tag.tag"]);

    Identity alice = Identity::from_seed(to_key(from_hex_field(fields, "safety_number.alice_seed")));
    Identity bob = Identity::from_seed(to_key(from_hex_field(fields, "safety_number.bob_seed")));
    expect("safety number", safety_number(alice, bob) == fields["safety_number.expected"]);

    Bytes padded = pad(from_hex_field(fields, "padding.plaintext"));
    expect("padding", hex_encode(padded) == fields["padding.padded"]);

    auto envelope = Envelope::parse(from_hex_field(fields, "envelope.bytes"));
    expect("envelope parse", envelope.has_value() && hex_encode(Bytes(envelope->id.begin(), envelope->id.end())) ==
                                                       fields["envelope.id"]);

    Identity recipient = Identity::from_seed(to_key(from_hex_field(fields, "sealed_sender.recipient_seed")));
    Identity sender;
    Bytes wire;
    expect("sealed sender opens",
           open_sealed(recipient, from_hex_field(fields, "sealed_sender.body"),
                       std::strtoull(fields["sealed_sender.expires_at"].c_str(), nullptr, 10), sender, wire) &&
               hex_encode(wire) == std::string("74656c656b696c6f2d746573742d726174636865742d77697265"));

    Bytes pow_seed = from_hex_field(fields, "pow.seed");
    Envelope pow_envelope;
    pow_envelope.id = random_id();
    pow_envelope.difficulty = uint8_t(std::atoi(fields["pow.difficulty"].c_str()));
    pow_envelope.counter = std::strtoull(fields["pow.counter"].c_str(), nullptr, 10);
    Bytes digest_input{'t', 'e', 'l', 'e', 'k', 'i', 'l', 'o', '-', 'p', 'o', 'w', '-', 'v', '1'};
    digest_input = concat(digest_input, pow_seed);
    append_u64(digest_input, pow_envelope.counter);
    Bytes digest = sha256(digest_input);
    uint32_t bits = 0;
    for (uint8_t byte : digest) {
        if (byte == 0) {
            bits += 8;
            continue;
        }
        for (int i = 7; i >= 0 && !(byte & (1u << i)); --i) ++bits;
        break;
    }
    expect("proof of work vector", bits >= 12);

    std::cout << (failures ? "selftest FAILED\n" : "selftest passed\n");
    return failures ? 1 : 0;
}

}  // namespace

int main(int argc, char **argv) {
    if (argc < 3) {
        std::cout << "usage: kilo <init|whoami|bundle|add|send|poll|selftest> <dir|vectors> [flags]\n";
        return 2;
    }
    std::string command = argv[1];
    std::string target = argv[2];
    std::string relay = arg_value(argc, argv, "--relay", "http://127.0.0.1:8080");

    if (command == "selftest") return cmd_selftest(target);
    if (command == "init") return cmd_init(target);

    Device device;
    if (!load_device(target, device)) {
        std::cerr << "no device at " << target << " (run init first)\n";
        return 1;
    }
    if (command == "whoami") return cmd_whoami(device);
    if (command == "bundle") return cmd_bundle(device, relay, has_flag(argc, argv, "--publish"));
    if (command == "add") {
        return cmd_add(target, arg_value(argc, argv, "--handle"), arg_value(argc, argv, "--alias", ""), relay);
    }
    if (command == "send") {
        return cmd_send(device, arg_value(argc, argv, "--to"), arg_value(argc, argv, "--text"), relay);
    }
    if (command == "poll") return cmd_poll(device, relay);
    std::cerr << "unknown command " << command << "\n";
    return 2;
}
