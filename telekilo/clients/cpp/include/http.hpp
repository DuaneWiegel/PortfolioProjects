#pragma once

#include <string>

#include "kilo.hpp"

namespace kilo {

struct HttpResponse {
    int status = 0;
    Bytes body;
};

bool http_get(const std::string &url, HttpResponse &response);
bool http_post(const std::string &url, const Bytes &body, HttpResponse &response);

}  // namespace kilo
