#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ng {

struct FetchOptions {
    int timeout_sec = 20;
    size_t max_bytes = 128u * 1024u * 1024u;
    std::string user_agent = "NFGuard/1.0";
    std::string ca_dir;  // 为空时使用 Android / Linux 常见 CA 目录
    std::string dns_server = "223.5.5.5";
    std::vector<std::string> extra_headers;
    bool follow_redirects = true;
    int max_redirects = 5;
};

struct FetchResult {
    bool ok = false;
    bool not_modified = false;
    int http_status = 0;
    std::string body;
    std::string error;
    std::string final_url;
    std::string etag;
    std::string last_modified;
};

struct Url {
    std::string scheme;
    std::string host;
    std::string path;
    int port = 0;
    bool ipv6_literal = false;
};

bool parse_url(const std::string& url, Url& out);
std::string url_join(const Url& base, const std::string& location);

bool resolve_host(const std::string& host, const std::string& dns_server, int family,
                  std::string& ip, std::string& err);

bool gzip_decompress(const std::string& in, std::string& out, size_t max_bytes);

FetchResult http_get(const std::string& url, const FetchOptions& opt);

}  // namespace ng
