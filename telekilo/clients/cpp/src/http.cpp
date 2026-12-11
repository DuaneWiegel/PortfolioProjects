#include "http.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <sstream>

namespace kilo {

static bool split_url(const std::string &url, std::string &host, std::string &port, std::string &path) {
    std::string rest = url;
    if (rest.rfind("http://", 0) == 0) {
        rest = rest.substr(7);
    } else if (rest.rfind("https://", 0) == 0) {
        return false;
    }
    auto slash = rest.find('/');
    std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    path = slash == std::string::npos ? "/" : rest.substr(slash);
    auto colon = authority.find(':');
    host = colon == std::string::npos ? authority : authority.substr(0, colon);
    port = colon == std::string::npos ? "80" : authority.substr(colon + 1);
    return !host.empty();
}

static bool read_response(int fd, HttpResponse &response) {
    std::string raw;
    char buffer[4096];
    while (true) {
        ssize_t read_count = ::read(fd, buffer, sizeof(buffer));
        if (read_count <= 0) break;
        raw.append(buffer, size_t(read_count));
        auto header_end = raw.find("\r\n\r\n");
        if (header_end != std::string::npos) {
            auto length_pos = raw.find("content-length:");
            if (length_pos != std::string::npos && length_pos < header_end) {
                size_t value_start = length_pos + std::strlen("content-length:");
                size_t value_end = raw.find("\r\n", value_start);
                size_t length = std::strtoul(raw.substr(value_start, value_end - value_start).c_str(), nullptr, 10);
                if (raw.size() >= header_end + 4 + length) break;
            }
        }
        if (raw.size() > 4 * 1024 * 1024) break;
    }
    auto header_end = raw.find("\r\n\r\n");
    if (header_end == std::string::npos) return false;
    std::istringstream status_line(raw.substr(0, raw.find("\r\n")));
    std::string version;
    status_line >> version >> response.status;
    response.body.assign(raw.begin() + long(header_end + 4), raw.end());
    auto length_pos = raw.find("content-length:");
    if (length_pos != std::string::npos && length_pos < header_end) {
        size_t value_start = length_pos + std::strlen("content-length:");
        size_t value_end = raw.find("\r\n", value_start);
        size_t length = std::strtoul(raw.substr(value_start, value_end - value_start).c_str(), nullptr, 10);
        if (response.body.size() > length) response.body.resize(length);
    }
    return true;
}

static bool exchange(const std::string &url, const std::string &method, const Bytes &body,
                     HttpResponse &response) {
    std::string host, port, path;
    if (!split_url(url, host, port, path)) return false;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *result = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &result) != 0) return false;
    int fd = -1;
    for (addrinfo *entry = result; entry != nullptr; entry = entry->ai_next) {
        fd = ::socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if (fd < 0) continue;
        if (::connect(fd, entry->ai_addr, entry->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(result);
    if (fd < 0) return false;

    std::ostringstream request;
    request << method << " " << path << " HTTP/1.1\r\n"
            << "Host: " << host << ":" << port << "\r\n"
            << "Content-Type: application/octet-stream\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: close\r\n\r\n";
    std::string head = request.str();
    if (::send(fd, head.data(), head.size(), 0) < 0) {
        ::close(fd);
        return false;
    }
    size_t sent = 0;
    while (sent < body.size()) {
        ssize_t written = ::send(fd, body.data() + sent, body.size() - sent, 0);
        if (written <= 0) break;
        sent += size_t(written);
    }
    bool ok = read_response(fd, response);
    ::close(fd);
    return ok;
}

bool http_get(const std::string &url, HttpResponse &response) {
    return exchange(url, "GET", {}, response);
}

bool http_post(const std::string &url, const Bytes &body, HttpResponse &response) {
    return exchange(url, "POST", body, response);
}

}  // namespace kilo
