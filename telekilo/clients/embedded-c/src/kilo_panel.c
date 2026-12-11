/* Telekilo embedded client: static buffers only, POSIX sockets, no malloc in the hot path. */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>

#include "monocypher.h"

#define LINE_MAX_BYTES 512
#define HANDLE_BYTES 20
#define TEXT_BYTES 480

static char g_line[LINE_MAX_BYTES];
static char g_handle[HANDLE_BYTES + 1];
static char g_out[LINE_MAX_BYTES + 32];

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int hex_decode(const char *text, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t len = strlen(text);
    if (len % 2 != 0 || len / 2 > out_cap) return -1;
    for (size_t i = 0; i < len; i += 2) {
        int hi = hex_value(text[i]);
        int lo = hex_value(text[i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = len / 2;
    return 0;
}

static int read_flat(const char *path, const char *key, char *value, size_t value_cap) {
    FILE *file = fopen(path, "r");
    if (!file) return -1;
    size_t key_len = strlen(key);
    int found = -1;
    while (fgets(g_line, sizeof(g_line), file)) {
        if (strncmp(g_line, key, key_len) == 0 && g_line[key_len] == '=') {
            size_t len = strcspn(g_line + key_len + 1, "\r\n");
            if (len < value_cap) {
                memcpy(value, g_line + key_len + 1, len);
                value[len] = '\0';
                found = 0;
            }
            break;
        }
    }
    fclose(file);
    return found;
}

static int selftest(const char *vectors) {
    char hex[256];
    uint8_t secret[32];
    uint8_t public_key[32];
    uint8_t expected[32];
    size_t len = 0;
    int failures = 0;

    if (read_flat(vectors, "x25519.alice_secret", hex, sizeof(hex)) != 0 ||
        hex_decode(hex, secret, sizeof(secret), &len) != 0 || len != 32) {
        printf("  FAIL vector load\n");
        return 1;
    }
    crypto_x25519_public_key(public_key, secret);
    if (read_flat(vectors, "x25519.alice_public", hex, sizeof(hex)) != 0 ||
        hex_decode(hex, expected, sizeof(expected), &len) != 0) {
        printf("  FAIL vector load\n");
        return 1;
    }
    if (memcmp(public_key, expected, 32) == 0) {
        printf("  ok   x25519 public key on device\n");
    } else {
        printf("  FAIL x25519 public key\n");
        ++failures;
    }

    uint8_t plain[64];
    uint8_t cipher[64 + 16];
    uint8_t recovered[64];
    uint8_t key[32];
    uint8_t nonce[24];
    memset(key, 0x5a, sizeof(key));
    memset(nonce, 0x24, sizeof(nonce));
    memset(plain, 0, sizeof(plain));
    memcpy(plain, "fridge note", 11);
    crypto_aead_lock(cipher, cipher + sizeof(plain), key, nonce, (const uint8_t *)"ad", 2, plain,
                     sizeof(plain));
    if (crypto_aead_unlock(recovered, cipher + sizeof(plain), key, nonce, (const uint8_t *)"ad", 2,
                           cipher, sizeof(plain)) == 0 &&
        memcmp(recovered, plain, sizeof(plain)) == 0) {
        printf("  ok   xchacha20poly1305 on device\n");
    } else {
        printf("  FAIL xchacha20poly1305\n");
        ++failures;
    }

    cipher[16] ^= 0x01;
    if (crypto_aead_unlock(recovered, cipher + sizeof(plain), key, nonce, (const uint8_t *)"ad", 2,
                           cipher, sizeof(plain)) != 0) {
        printf("  ok   tamper rejected on device\n");
    } else {
        printf("  FAIL tamper accepted\n");
        ++failures;
    }
    printf(failures ? "embedded selftest FAILED\n" : "embedded selftest passed\n");
    return failures ? 1 : 0;
}

static int connect_bridge(const char *host, const char *port, int *fd_out) {
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &result) != 0) return -1;
    int fd = -1;
    for (struct addrinfo *entry = result; entry; entry = entry->ai_next) {
        fd = socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, entry->ai_addr, entry->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0) return -1;
    *fd_out = fd;
    return 0;
}

static int send_line(int fd, const char *line) {
    size_t len = strlen(line);
    size_t sent = 0;
    while (sent < len) {
        ssize_t written = send(fd, line + sent, len - sent, 0);
        if (written <= 0) return -1;
        sent += (size_t)written;
    }
    return send(fd, "\n", 1, 0) == 1 ? 0 : -1;
}

static int read_line(int fd, char *buffer, size_t capacity) {
    size_t used = 0;
    while (used + 1 < capacity) {
        char c = 0;
        ssize_t got = recv(fd, &c, 1, 0);
        if (got <= 0) return -1;
        if (c == '\n') break;
        if (c != '\r') buffer[used++] = c;
    }
    buffer[used] = '\0';
    return 0;
}

static void print_banner(void) {
    printf("telekilo-panel ready\n");
    printf("handle: %s\n", g_handle);
    printf("commands: SEND <handle> <text> | PING | QUIT\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    const char *host = "127.0.0.1";
    const char *port = "7100";
    const char *device = "panel";
    const char *vectors = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = argv[++i];
        else if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) device = argv[++i];
        else if (strcmp(argv[i], "--selftest") == 0 && i + 1 < argc) vectors = argv[++i];
    }
    if (vectors) return selftest(vectors);

    int fd = -1;
    if (connect_bridge(host, port, &fd) != 0) {
        fprintf(stderr, "cannot reach bridge at %s:%s\n", host, port);
        return 1;
    }

    snprintf(g_out, sizeof(g_out), "HELLO %s", device);
    if (send_line(fd, g_out) != 0 || read_line(fd, g_line, sizeof(g_line)) != 0) {
        fprintf(stderr, "bridge handshake failed\n");
        close(fd);
        return 1;
    }
    if (strncmp(g_line, "READY ", 6) != 0) {
        fprintf(stderr, "bridge refused: %s\n", g_line);
        close(fd);
        return 1;
    }
    strncpy(g_handle, g_line + 6, HANDLE_BYTES);
    g_handle[HANDLE_BYTES] = '\0';
    print_banner();

    fd_set read_set;
    while (1) {
        FD_ZERO(&read_set);
        FD_SET(fd, &read_set);
        FD_SET(STDIN_FILENO, &read_set);
        int max_fd = fd > STDIN_FILENO ? fd : STDIN_FILENO;
        if (select(max_fd + 1, &read_set, NULL, NULL, NULL) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (FD_ISSET(fd, &read_set)) {
            if (read_line(fd, g_line, sizeof(g_line)) != 0) break;
            if (strncmp(g_line, "MSG ", 4) == 0) {
                char *first = g_line + 4;
                char *space = strchr(first, ' ');
                if (space) {
                    *space = '\0';
                    printf("MSG %s: %s\n", first, space + 1);
                } else {
                    printf("MSG %s\n", first);
                }
                fflush(stdout);
            } else if (strncmp(g_line, "READY ", 6) == 0) {
                strncpy(g_handle, g_line + 6, HANDLE_BYTES);
                g_handle[HANDLE_BYTES] = '\0';
                print_banner();
            } else if (strcmp(g_line, "OK") == 0) {
                printf("OK\n");
                fflush(stdout);
            } else if (strcmp(g_line, "PONG") == 0) {
                printf("PONG\n");
                fflush(stdout);
            } else if (strncmp(g_line, "ERR", 3) == 0) {
                printf("%s\n", g_line);
                fflush(stdout);
            }
        }
        if (FD_ISSET(STDIN_FILENO, &read_set)) {
            if (!fgets(g_line, sizeof(g_line), stdin)) break;
            size_t len = strcspn(g_line, "\r\n");
            g_line[len] = '\0';
            if (strcmp(g_line, "QUIT") == 0) break;
            if (send_line(fd, g_line) != 0) break;
        }
    }
    send_line(fd, "BYE");
    close(fd);
    return 0;
}
