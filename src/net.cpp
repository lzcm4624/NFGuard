#include "net.h"

#include "common.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <random>

namespace ng {

namespace {

uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
void wr16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

bool is_ip_literal(const std::string& host) {
    in_addr a4 {};
    in6_addr a6 {};
    return inet_pton(AF_INET, host.c_str(), &a4) == 1 || inet_pton(AF_INET6, host.c_str(), &a6) == 1;
}

std::string normalize_path(const std::string& path) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : path) {
        if (c == '/') {
            if (cur == "..") {
                if (!out.empty()) out.pop_back();
            } else if (!cur.empty() && cur != ".") {
                out.push_back(cur);
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (cur == "..") {
        if (!out.empty()) out.pop_back();
    } else if (!cur.empty() && cur != ".") {
        out.push_back(cur);
    }
    std::string r = "/";
    for (size_t i = 0; i < out.size(); ++i) {
        if (i) r += '/';
        r += out[i];
    }
    return r;
}

void tls_init() {
    static std::once_flag once;
    std::call_once(once, [] { OPENSSL_init_ssl(0, nullptr); });
}

int tcp_connect(const std::string& ip, int port, int timeout_ms, std::string& err) {
    int family = ip.find(':') != std::string::npos ? AF_INET6 : AF_INET;
    int fd = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = std::string("socket: ") + strerror(errno);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int rc = -1;
    if (family == AF_INET) {
        sockaddr_in sa {};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
            err = "无效 IPv4 地址";
            ::close(fd);
            return -1;
        }
        rc = ::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
    } else {
        sockaddr_in6 sa {};
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(static_cast<uint16_t>(port));
        if (inet_pton(AF_INET6, ip.c_str(), &sa.sin6_addr) != 1) {
            err = "无效 IPv6 地址";
            ::close(fd);
            return -1;
        }
        rc = ::connect(fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
    }
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            err = std::string("connect: ") + strerror(errno);
            ::close(fd);
            return -1;
        }
        struct pollfd pfd {fd, POLLOUT, 0};
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            err = pr == 0 ? "连接超时" : std::string("poll: ") + strerror(errno);
            ::close(fd);
            return -1;
        }
        int soerr = 0;
        socklen_t len = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) != 0 || soerr != 0) {
            err = std::string("connect: ") + strerror(soerr ? soerr : errno);
            ::close(fd);
            return -1;
        }
    }
    fcntl(fd, F_SETFL, flags);
    struct timeval tv {};
    tv.tv_sec = std::max(1, timeout_ms / 1000);
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

bool dns_skip_name(const uint8_t* p, size_t n, size_t& pos) {
    int guard = 0;
    while (pos < n && guard++ < 128) {
        uint8_t l = p[pos];
        if (l == 0) {
            ++pos;
            return true;
        }
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= n) return false;
            pos += 2;
            return true;
        }
        if (pos + 1 + l > n) return false;
        pos += 1 + l;
    }
    return false;
}

std::string dns_name_at(const uint8_t* p, size_t n, size_t pos) {
    std::string out;
    int guard = 0;
    int jumps = 0;
    while (pos < n && guard++ < 256) {
        uint8_t l = p[pos];
        if (l == 0) break;
        if ((l & 0xC0) == 0xC0) {
            if (pos + 1 >= n || ++jumps > 16) break;
            pos = static_cast<size_t>(((l & 0x3F) << 8) | p[pos + 1]);
            continue;
        }
        if (pos + 1 + l > n) break;
        if (!out.empty()) out.push_back('.');
        out.append(reinterpret_cast<const char*>(p + pos + 1), l);
        pos += 1 + l;
    }
    return out;
}

bool dns_query(const std::string& host, const std::string& server, int family, std::string& ip,
               std::string& err) {
    std::string dns_host;
    std::string dns_port = "53";
    size_t colon = server.rfind(':');
    if (colon != std::string::npos && server.find(':') == colon) {
        dns_host = server.substr(0, colon);
        dns_port = server.substr(colon + 1);
    } else {
        dns_host = server;
    }
    in_addr s4 {};
    in6_addr s6 {};
    bool server4 = inet_pton(AF_INET, dns_host.c_str(), &s4) == 1;
    bool server6 = inet_pton(AF_INET6, dns_host.c_str(), &s6) == 1;
    if (!server4 && !server6) {
        err = "DNS 服务器地址无效: " + server;
        return false;
    }

    std::vector<uint8_t> q;
    uint16_t id = static_cast<uint16_t>(now_ms() ^ (getpid() << 8) ^ (rand() & 0xFFFF));
    q.resize(12, 0);
    wr16(q.data(), id);
    wr16(q.data() + 2, 0x0100);
    wr16(q.data() + 4, 1);
    size_t start = 0;
    while (start < host.size()) {
        size_t dot = host.find('.', start);
        if (dot == std::string::npos) dot = host.size();
        size_t len = dot - start;
        if (len == 0 || len > 63) {
            err = "域名格式错误";
            return false;
        }
        q.push_back(static_cast<uint8_t>(len));
        q.insert(q.end(), host.begin() + start, host.begin() + dot);
        start = dot + 1;
    }
    q.push_back(0);
    uint16_t qtype = family == 6 ? 28 : 1;
    uint8_t t[4] {static_cast<uint8_t>(qtype >> 8), static_cast<uint8_t>(qtype), 0, 1};
    q.insert(q.end(), t, t + 4);

    int fd = ::socket(server6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        err = std::string("DNS socket: ") + strerror(errno);
        return false;
    }
    struct timeval tv {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    bool ok = false;
    for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
        ssize_t sent = -1;
        if (server6) {
            sockaddr_in6 sa {};
            sa.sin6_family = AF_INET6;
            sa.sin6_port = htons(static_cast<uint16_t>(atoi(dns_port.c_str())));
            std::memcpy(&sa.sin6_addr, &s6, sizeof(s6));
            sent = ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
        } else {
            sockaddr_in sa {};
            sa.sin_family = AF_INET;
            sa.sin_port = htons(static_cast<uint16_t>(atoi(dns_port.c_str())));
            std::memcpy(&sa.sin_addr, &s4, sizeof(s4));
            sent = ::sendto(fd, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&sa), sizeof(sa));
        }
        if (sent != static_cast<ssize_t>(q.size())) continue;

        uint8_t buf[4096];
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 12) continue;
        if (rd16(buf) != id) continue;
        uint16_t flags = rd16(buf + 2);
        if (!(flags & 0x8000) || (flags & 0x000F) != 0) continue;
        uint16_t qd = rd16(buf + 4);
        uint16_t an = rd16(buf + 6);
        size_t pos = 12;
        bool bad = false;
        for (uint16_t i = 0; i < qd; ++i) {
            if (!dns_skip_name(buf, static_cast<size_t>(n), pos)) { bad = true; break; }
            pos += 4;
        }
        if (bad) continue;
        for (uint16_t i = 0; i < an; ++i) {
            if (!dns_skip_name(buf, static_cast<size_t>(n), pos)) break;
            if (pos + 10 > static_cast<size_t>(n)) break;
            uint16_t type = rd16(buf + pos);
            uint16_t rdlen = rd16(buf + pos + 8);
            pos += 10;
            if (pos + rdlen > static_cast<size_t>(n)) break;
            if (type == 1 && rdlen == 4 && family == 4) {
                char abuf[INET_ADDRSTRLEN] {};
                inet_ntop(AF_INET, buf + pos, abuf, sizeof(abuf));
                ip = abuf;
                ok = true;
                break;
            }
            if (type == 28 && rdlen == 16 && family == 6) {
                char abuf[INET6_ADDRSTRLEN] {};
                inet_ntop(AF_INET6, buf + pos, abuf, sizeof(abuf));
                ip = abuf;
                ok = true;
                break;
            }
            pos += rdlen;
        }
    }
    ::close(fd);
    if (!ok) err = "DNS 解析失败: " + host;
    return ok;
}

bool load_ca(SSL_CTX* ctx, const std::string& ca_dir, std::string& err) {
    int loaded = 0;
    std::vector<std::string> files;
    if (!ca_dir.empty() && ca_dir[0] == '/' && !dir_exists(ca_dir)) files.push_back(ca_dir);
    files.push_back(path_join(g_home, "cacert.pem"));
    files.push_back("/data/adb/nfguard/cacert.pem");
    files.push_back("/etc/ssl/certs/ca-certificates.crt");
    for (const auto& f : files) {
        if (!file_exists(f)) continue;
        if (SSL_CTX_load_verify_locations(ctx, f.c_str(), nullptr) == 1) ++loaded;
    }
    std::vector<std::string> dirs;
    if (!ca_dir.empty() && dir_exists(ca_dir)) dirs.push_back(ca_dir);
    dirs.push_back("/system/etc/security/cacerts");
    dirs.push_back("/apex/com.android.conscrypt/cacerts");
    dirs.push_back("/etc/ssl/certs");
    for (const auto& d : dirs) {
        if (!dir_exists(d)) continue;
        if (SSL_CTX_load_verify_locations(ctx, nullptr, d.c_str()) == 1) ++loaded;
    }
    if (loaded == 0) {
        err = "没有可用的 CA 证书（已尝试内置 cacert.pem 与系统目录）";
        return false;
    }
    return true;
}

bool ssl_write_all(SSL* ssl, const std::string& data, int timeout_ms) {
    size_t off = 0;
    int64_t deadline = now_ms() + timeout_ms;
    while (off < data.size()) {
        if (now_ms() > deadline) return false;
        int n = SSL_write(ssl, data.data() + off, static_cast<int>(data.size() - off));
        if (n <= 0) {
            int e = SSL_get_error(ssl, n);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                usleep(5000);
                continue;
            }
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

bool ssl_read_all(SSL* ssl, std::string& out, size_t max_bytes, int timeout_ms) {
    char buf[16384];
    int64_t deadline = now_ms() + timeout_ms;
    int64_t last_data = now_ms();
    while (out.size() < max_bytes) {
        int64_t now = now_ms();
        if (now > deadline || now - last_data > 15000) break;
        int n = SSL_read(ssl, buf, sizeof(buf));
        if (n > 0) {
            out.append(buf, static_cast<size_t>(n));
            last_data = now_ms();
            continue;
        }
        int e = SSL_get_error(ssl, n);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
            usleep(5000);
            continue;
        }
        if (e == SSL_ERROR_ZERO_RETURN) break;
        break;
    }
    return true;
}

bool dechunk(const std::string& in, std::string& out, std::string& err) {
    size_t pos = 0;
    while (pos < in.size()) {
        size_t line_end = in.find("\r\n", pos);
        if (line_end == std::string::npos) {
            err = "chunked 编码不完整";
            return false;
        }
        std::string line = in.substr(pos, line_end - pos);
        size_t semi = line.find(';');
        if (semi != std::string::npos) line = line.substr(0, semi);
        char* endp = nullptr;
        unsigned long sz = strtoul(line.c_str(), &endp, 16);
        if (!endp || *endp != '\0') {
            err = "chunked 长度无效";
            return false;
        }
        pos = line_end + 2;
        if (sz == 0) break;
        if (pos + sz > in.size()) {
            err = "chunked 数据不完整";
            return false;
        }
        out.append(in, pos, sz);
        pos += sz;
        if (pos + 2 <= in.size() && in[pos] == '\r' && in[pos + 1] == '\n') pos += 2;
    }
    return true;
}

}  // namespace

bool parse_url(const std::string& url, Url& out) {
    std::string u = trim(url);
    size_t p = u.find("://");
    if (p == std::string::npos) return false;
    out.scheme = lower(u.substr(0, p));
    if (out.scheme != "http" && out.scheme != "https") return false;
    std::string rest = u.substr(p + 3);
    size_t hash = rest.find('#');
    if (hash != std::string::npos) rest = rest.substr(0, hash);
    size_t slash = rest.find('/');
    std::string auth = slash == std::string::npos ? rest : rest.substr(0, slash);
    out.path = slash == std::string::npos ? "/" : rest.substr(slash);
    size_t at = auth.rfind('@');
    if (at != std::string::npos) auth = auth.substr(at + 1);
    out.port = out.scheme == "https" ? 443 : 80;
    if (!auth.empty() && auth[0] == '[') {
        size_t close = auth.find(']');
        if (close == std::string::npos) return false;
        out.host = auth.substr(1, close - 1);
        out.ipv6_literal = true;
        if (close + 1 < auth.size() && auth[close + 1] == ':')
            out.port = atoi(auth.c_str() + close + 2);
    } else {
        size_t colon = auth.rfind(':');
        if (colon != std::string::npos) {
            out.host = auth.substr(0, colon);
            out.port = atoi(auth.c_str() + colon + 1);
        } else {
            out.host = auth;
        }
    }
    if (out.host.empty() || out.port <= 0 || out.port > 65535) return false;
    if (out.path.empty()) out.path = "/";
    return true;
}

std::string url_join(const Url& base, const std::string& location) {
    std::string loc = trim(location);
    if (loc.rfind("http://", 0) == 0 || loc.rfind("https://", 0) == 0) return loc;
    if (loc.rfind("//", 0) == 0) return base.scheme + ":" + loc;
    std::string prefix = base.scheme + "://" + (base.ipv6_literal ? "[" + base.host + "]" : base.host);
    if ((base.scheme == "https" && base.port != 443) || (base.scheme == "http" && base.port != 80))
        prefix += ":" + std::to_string(base.port);
    if (!loc.empty() && loc[0] == '/') return prefix + loc;
    size_t slash = base.path.find_last_of('/');
    std::string dir = slash == std::string::npos ? "/" : base.path.substr(0, slash + 1);
    return prefix + normalize_path(dir + loc);
}

bool resolve_host(const std::string& host, const std::string& dns_server, int family,
                  std::string& ip, std::string& err) {
    if (family == 4) {
        in_addr a {};
        if (inet_pton(AF_INET, host.c_str(), &a) == 1) {
            ip = host;
            return true;
        }
    } else {
        in6_addr a {};
        if (inet_pton(AF_INET6, host.c_str(), &a) == 1) {
            ip = host;
            return true;
        }
    }
    std::vector<std::string> servers;
    auto add_server = [&](const std::string& s) {
        std::string t = trim(s);
        if (t.empty()) return;
        if (std::find(servers.begin(), servers.end(), t) == servers.end()) servers.push_back(t);
    };
    {
        std::string cur;
        for (char c : dns_server) {
            if (c == ',' || c == ' ' || c == ';') {
                add_server(cur);
                cur.clear();
            } else {
                cur.push_back(c);
            }
        }
        add_server(cur);
    }
    // 系统当前 DNS（部分 Android 版本仍可通过 net.dns1 读到）
    if (file_exists("/system/bin/getprop")) {
        for (int i = 1; i <= 4; ++i) {
            ProcResult r = run({"/system/bin/getprop", "net.dns" + std::to_string(i)}, "", 3000);
            std::string v = trim(r.out);
            if (!v.empty() && v.find('.') != std::string::npos) add_server(v);
        }
    }
    // 公共 DNS 兜底
    add_server("223.5.5.5");
    add_server("119.29.29.29");
    add_server("180.76.76.76");
    add_server("1.1.1.1");

    std::string last;
    for (const auto& s : servers) {
        std::string e;
        if (dns_query(host, s, family, ip, e)) return true;
        last = e;
    }

    // 最后尝试用系统 ping 触发 bionic 解析（会走系统 DNS / Private DNS / VPN）
    {
        std::string bin = file_exists("/system/bin/ping") ? "/system/bin/ping" : "ping";
        ProcResult r = run({bin, "-c", "1", "-W", "2", host}, "", 6000);
        std::string out = r.out + "\n" + r.err;
        size_t l = out.find('(');
        size_t rr = l == std::string::npos ? std::string::npos : out.find(')', l);
        if (l != std::string::npos && rr != std::string::npos && rr > l + 1) {
            std::string cand = out.substr(l + 1, rr - l - 1);
            in_addr a4 {};
            in6_addr a6 {};
            if (family == 4 && inet_pton(AF_INET, cand.c_str(), &a4) == 1) {
                ip = cand;
                return true;
            }
            if (family == 6 && inet_pton(AF_INET6, cand.c_str(), &a6) == 1) {
                ip = cand;
                return true;
            }
        }
    }

    err = last.empty() ? "DNS 解析失败" : last;
    return false;
}

bool gzip_decompress(const std::string& in, std::string& out, size_t max_bytes) {
    if (in.size() < 2 || static_cast<uint8_t>(in[0]) != 0x1F || static_cast<uint8_t>(in[1]) != 0x8B)
        return false;
    z_stream zs {};
    if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) return false;
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    zs.avail_in = static_cast<uInt>(in.size());
    std::vector<char> buf(65536);
    out.clear();
    bool ok = false;
    while (true) {
        zs.next_out = reinterpret_cast<Bytef*>(buf.data());
        zs.avail_out = static_cast<uInt>(buf.size());
        int rc = inflate(&zs, Z_NO_FLUSH);
        size_t have = buf.size() - zs.avail_out;
        if (have) out.append(buf.data(), have);
        if (out.size() > max_bytes) break;
        if (rc == Z_STREAM_END) {
            ok = true;
            break;
        }
        if (rc != Z_OK) break;
        if (zs.avail_in == 0 && have == 0) break;
    }
    inflateEnd(&zs);
    return ok;
}

FetchResult http_get(const std::string& url, const FetchOptions& opt) {
    FetchResult res;
    std::string current = url;
    for (int redirect = 0; redirect <= opt.max_redirects; ++redirect) {
        Url u;
        if (!parse_url(current, u)) {
            res.error = "URL 格式错误: " + current;
            return res;
        }
        res.final_url = current;
        std::string ip;
        std::string err;
        int family = 4;
        if (!is_ip_literal(u.host)) {
            if (!resolve_host(u.host, opt.dns_server, 4, ip, err)) {
                if (!resolve_host(u.host, opt.dns_server, 6, ip, err)) {
                    res.error = err;
                    return res;
                }
                family = 6;
            }
        } else {
            ip = u.host;
            family = ip.find(':') != std::string::npos ? 6 : 4;
        }
        (void)family;

        int fd = tcp_connect(ip, u.port, opt.timeout_sec * 1000, err);
        if (fd < 0) {
            res.error = err;
            return res;
        }

        std::string request = "GET " + u.path + " HTTP/1.1\r\n";
        request += "Host: " + (u.ipv6_literal ? "[" + u.host + "]" : u.host);
        if ((u.scheme == "https" && u.port != 443) || (u.scheme == "http" && u.port != 80))
            request += ":" + std::to_string(u.port);
        request += "\r\nUser-Agent: " + opt.user_agent +
                   "\r\nAccept: */*\r\nAccept-Encoding: gzip\r\nConnection: close\r\n";
        for (const auto& h : opt.extra_headers) request += h + "\r\n";
        request += "\r\n";

        std::string raw;
        if (u.scheme == "http") {
            if (send(fd, request.data(), request.size(), MSG_NOSIGNAL) !=
                static_cast<ssize_t>(request.size())) {
                res.error = std::string("发送请求失败: ") + strerror(errno);
                ::close(fd);
                return res;
            }
            char buf[16384];
            while (raw.size() < opt.max_bytes) {
                ssize_t n = recv(fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                raw.append(buf, static_cast<size_t>(n));
            }
        } else {
            tls_init();
            SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
            if (!ctx) {
                res.error = "SSL_CTX 创建失败";
                ::close(fd);
                return res;
            }
            SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
            if (!load_ca(ctx, opt.ca_dir, err)) {
                res.error = err;
                SSL_CTX_free(ctx);
                ::close(fd);
                return res;
            }
            SSL* ssl = SSL_new(ctx);
            if (!ssl) {
                res.error = "SSL_new 失败";
                SSL_CTX_free(ctx);
                ::close(fd);
                return res;
            }
            SSL_set_fd(ssl, fd);
            if (!u.ipv6_literal) SSL_set_tlsext_host_name(ssl, u.host.c_str());
            if (is_ip_literal(u.host)) {
                X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), u.host.c_str());
            } else {
                SSL_set1_host(ssl, u.host.c_str());
            }
            int rc = SSL_connect(ssl);
            if (rc != 1) {
                long vr = SSL_get_verify_result(ssl);
                res.error = vr != X509_V_OK ? std::string("证书校验失败: ") + X509_verify_cert_error_string(vr)
                                            : std::string("TLS 握手失败");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                ::close(fd);
                return res;
            }
            if (!ssl_write_all(ssl, request, std::max(5000, opt.timeout_sec * 1000))) {
                res.error = "TLS 发送失败";
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                ::close(fd);
                return res;
            }
            ssl_read_all(ssl, raw, opt.max_bytes, std::max(30000, opt.timeout_sec * 1000));
            SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
            SSL_free(ssl);
            SSL_CTX_free(ctx);
        }
        ::close(fd);
        if (raw.empty()) {
            res.error = "服务器无响应";
            return res;
        }

        size_t hdr_end = raw.find("\r\n\r\n");
        if (hdr_end == std::string::npos) {
            res.error = "HTTP 响应头不完整";
            return res;
        }
        std::string head = raw.substr(0, hdr_end);
        std::string body = raw.substr(hdr_end + 4);
        std::vector<std::string> lines = split_lines(head);
        int status = 0;
        if (!lines.empty()) {
            size_t sp = lines[0].find(' ');
            if (sp != std::string::npos) status = atoi(lines[0].c_str() + sp + 1);
        }
        res.http_status = status;
        bool chunked = false;
        bool gz = false;
        std::string location;
        size_t content_length = std::string::npos;
        for (size_t i = 1; i < lines.size(); ++i) {
            size_t colon = lines[i].find(':');
            if (colon == std::string::npos) continue;
            std::string k = lower(trim(lines[i].substr(0, colon)));
            std::string v = trim(lines[i].substr(colon + 1));
            if (k == "transfer-encoding" && lower(v).find("chunked") != std::string::npos) chunked = true;
            if (k == "content-encoding" && lower(v).find("gzip") != std::string::npos) gz = true;
            if (k == "location") location = v;
            if (k == "content-length") content_length = static_cast<size_t>(strtoull(v.c_str(), nullptr, 10));
            if (k == "etag") res.etag = v;
            if (k == "last-modified") res.last_modified = v;
        }
        if (status == 304) {
            res.ok = true;
            res.not_modified = true;
            res.body.clear();
            return res;
        }
        if (chunked) {
            std::string decoded;
            std::string e;
            if (!dechunk(body, decoded, e)) {
                res.error = e;
                return res;
            }
            body.swap(decoded);
        } else if (content_length != std::string::npos && content_length < body.size()) {
            body.resize(content_length);
        }
        bool gz_magic = body.size() > 2 && static_cast<uint8_t>(body[0]) == 0x1F &&
                        static_cast<uint8_t>(body[1]) == 0x8B;
        if (gz_magic) {
            std::string dec;
            if (gzip_decompress(body, dec, opt.max_bytes)) body.swap(dec);
            else {
                res.error = "gzip 解压失败";
                return res;
            }
        } else if (gz) {
            // 服务器声明 gzip 但实际是明文，按明文处理
            log_warn("服务器声明 gzip 但响应不是 gzip，按明文处理");
        }
        if (opt.follow_redirects && status >= 300 && status < 400 && !location.empty()) {
            current = url_join(u, location);
            continue;
        }
        res.ok = status >= 200 && status < 300;
        res.body = std::move(body);
        if (!res.ok) res.error = "HTTP 状态码 " + std::to_string(status);
        return res;
    }
    res.error = "重定向次数过多";
    return res;
}

}  // namespace ng
