#include "engine.h"

#include "apps.h"
#include "cloud.h"
#include "common.h"
#include "net.h"
#include "sniff.h"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <nlohmann/json.hpp>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>

using json = nlohmann::json;

namespace ng {

std::atomic<bool> g_stop {false};
std::atomic<bool> g_reload {false};

namespace {

constexpr const char* kVersion = "1.2.7";

// 崩溃现场只允许 open/write 这类异步信号安全操作：路径提前算好，
// 数字自己转，避免在堆已经损坏时再调用 malloc。
std::string g_crash_path;

char* put_str(char* p, const char* s) {
    while (*s) *p++ = *s++;
    return p;
}

char* put_num(char* p, long v) {
    if (v < 0) { *p++ = '-'; v = -v; }
    char tmp[24];
    int n = 0;
    do { tmp[n++] = static_cast<char>('0' + v % 10); v /= 10; } while (v && n < 24);
    while (n) *p++ = tmp[--n];
    return p;
}

char* put_hex(char* p, unsigned long v) {
    static const char* d = "0123456789abcdef";
    char tmp[20];
    int n = 0;
    do { tmp[n++] = d[v & 0xF]; v >>= 4; } while (v && n < 20);
    while (n) *p++ = tmp[--n];
    return p;
}

const char* crash_sig_name(int sig) {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV";
        case SIGBUS: return "SIGBUS";
        case SIGABRT: return "SIGABRT";
        case SIGILL: return "SIGILL";
        case SIGFPE: return "SIGFPE";
        case SIGTERM: return "SIGTERM";
        case SIGKILL: return "SIGKILL";
        default: return "SIG";
    }
}

void write_crash(const char* kind, int sig, const void* addr) {
    if (g_crash_path.empty()) return;
    int fd = ::open(g_crash_path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char buf[192];
    char* p = buf;
    p = put_str(p, "crash kind=");
    p = put_str(p, kind);
    if (sig > 0) {
        p = put_str(p, " signal=");
        p = put_num(p, sig);
        p = put_str(p, " name=");
        p = put_str(p, crash_sig_name(sig));
    }
    if (addr) {
        p = put_str(p, " addr=0x");
        p = put_hex(p, reinterpret_cast<unsigned long>(addr));
    }
    p = put_str(p, " epoch=");
    p = put_num(p, static_cast<long>(::time(nullptr)));
    p = put_str(p, "\n");
    (void)!::write(fd, buf, static_cast<size_t>(p - buf));
    ::close(fd);
}

void fatal_handler(int sig, siginfo_t* si, void*) {
    write_crash("fatal", sig, si ? si->si_addr : nullptr);
    ::signal(sig, SIG_DFL);
    ::raise(sig);
}

void terminate_handler() {
    write_crash("terminate", 0, nullptr);
    std::abort();
}

void install_crash_handlers(const std::string& home) {
    g_crash_path = path_join(home, "log/crash.log");
    struct sigaction sa {};
    sa.sa_sigaction = fatal_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    for (int sig : {SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE}) ::sigaction(sig, &sa, nullptr);
    std::set_terminate(terminate_handler);
}

#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif
#ifndef IPV6_HDRINCL
#define IPV6_HDRINCL 36
#endif

bool is_link_local6(const uint8_t* a) {
    return a[0] == 0xfe && (a[1] & 0xC0) == 0x80;
}

void put_be16(uint8_t* p, uint16_t v);

bool build_nxdomain(const uint8_t* query, size_t qlen, std::vector<uint8_t>& dns) {
    if (!query || qlen < 12) return false;
    size_t p = 12;
    while (p < qlen && query[p] != 0) {
        uint8_t l = query[p];
        if ((l & 0xC0) != 0 || p + 1 + l > qlen) return false;
        p += 1 + l;
    }
    if (p >= qlen) return false;
    p += 1;              // root label
    if (p + 4 > qlen) return false;
    p += 4;              // qtype + qclass
    size_t dns_len = p;

    dns.assign(query, query + dns_len);
    uint16_t qflags = static_cast<uint16_t>((query[2] << 8) | query[3]);
    uint16_t rflags = 0x8000 | (qflags & 0x0100) | 0x0080 | 0x0003;  // QR + RD + RA + NXDOMAIN
    put_be16(dns.data() + 2, rflags);
    put_be16(dns.data() + 6, 0);
    put_be16(dns.data() + 8, 0);
    put_be16(dns.data() + 10, 0);
    return true;
}

void signal_handler(int sig) {
    if (sig == SIGHUP) {
        g_reload.store(true);
    } else {
        g_stop.store(true);
    }
}

uint32_t csum_add(const void* data, size_t len, uint32_t sum) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    while (len > 1) {
        sum += (static_cast<uint32_t>(p[0]) << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len) sum += static_cast<uint32_t>(p[0]) << 8;
    return sum;
}

uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

void put_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

bool allow_log() {
    static std::atomic<int64_t> last {0};
    int64_t now = now_ms();
    int64_t prev = last.load();
    if (now - prev < 200) return false;
    return last.compare_exchange_strong(prev, now);
}

std::string v2s(const uint8_t* a) { return ip_to_string(a, 4); }

}  // namespace

Engine::Engine(Config cfg, std::string home, int ready_fd)
    : cfg_(std::move(cfg)), home_(std::move(home)), ready_fd_(ready_fd) {}

Engine::~Engine() { teardown(); }

bool Engine::open_spoofer() {
    bool any = false;
    raw_fd_ = ::socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (raw_fd_ >= 0) {
        int one = 1;
        if (::setsockopt(raw_fd_, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) == 0) {
            any = true;
        } else {
            log_warn(std::string("IPv4 IP_HDRINCL 设置失败: ") + strerror(errno));
            ::close(raw_fd_);
            raw_fd_ = -1;
        }
    } else {
        log_warn(std::string("无法创建 IPv4 DNS 伪造 socket: ") + strerror(errno));
    }

    raw6_fd_ = ::socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    if (raw6_fd_ >= 0) {
        int one = 1;
        if (::setsockopt(raw6_fd_, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) == 0) {
            any = true;
        } else {
            log_warn(std::string("IPv6 raw 回退初始化失败（仍尝试 freebind）: ") + strerror(errno));
            ::close(raw6_fd_);
            raw6_fd_ = -1;
        }
    } else {
        log_warn(std::string("IPv6 raw 回退 socket 不可用（仍尝试 freebind）: ") + strerror(errno));
    }
    return any;
}

void Engine::close_spoofer() {
    if (raw_fd_ >= 0) {
        ::close(raw_fd_);
        raw_fd_ = -1;
    }
    if (raw6_fd_ >= 0) {
        ::close(raw6_fd_);
        raw6_fd_ = -1;
    }
}

bool Engine::send_dns_nxdomain(const PacketInfo& pi, const uint8_t* query, size_t qlen) {
    std::vector<uint8_t> dns;
    if (!build_nxdomain(query, qlen, dns)) return false;

    if (pi.family == 4) {
        if (raw_fd_ < 0) return false;
        uint16_t udp_len = static_cast<uint16_t>(8 + dns.size());
        uint16_t total_len = static_cast<uint16_t>(20 + udp_len);

        std::vector<uint8_t> pkt(total_len, 0);
        uint8_t* ip = pkt.data();
        ip[0] = 0x45;
        ip[1] = 0;
        put_be16(ip + 2, total_len);
        put_be16(ip + 4, static_cast<uint16_t>(now_ms() & 0xFFFF));
        put_be16(ip + 6, 0);
        ip[8] = 64;
        ip[9] = 17;
        std::memcpy(ip + 12, pi.dst_addr, 4);
        std::memcpy(ip + 16, pi.src_addr, 4);
        put_be16(ip + 10, csum_fold(csum_add(ip, 20, 0)));

        uint8_t* udp = pkt.data() + 20;
        put_be16(udp, 53);
        put_be16(udp + 2, pi.src_port);
        put_be16(udp + 4, udp_len);
        put_be16(udp + 6, 0);
        std::memcpy(udp + 8, dns.data(), dns.size());

        uint32_t sum = 0;
        sum = csum_add(ip + 12, 8, sum);
        sum += 17;
        sum += udp_len;
        sum = csum_add(udp, udp_len, sum);
        uint16_t uc = csum_fold(sum);
        if (uc == 0) uc = 0xFFFF;
        put_be16(udp + 6, uc);

        struct sockaddr_in dst {};
        dst.sin_family = AF_INET;
        dst.sin_port = 0;
        std::memcpy(&dst.sin_addr, pi.src_addr, 4);
        ssize_t n = ::sendto(raw_fd_, pkt.data(), pkt.size(), 0,
                             reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
        return n == static_cast<ssize_t>(pkt.size());
    }

    if (pi.family == 6) {
        struct sockaddr_in6 dst {};
        dst.sin6_family = AF_INET6;
        dst.sin6_port = htons(pi.src_port);
        std::memcpy(&dst.sin6_addr, pi.src_addr, 16);
        dst.sin6_scope_id = is_link_local6(pi.src_addr) ? pi.ifindex : 0;

        // 首选 freebind UDP：让内核生成 IPv6 头和 UDP 校验和。
        int fd = ::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            (void)::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
            if (::setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof(one)) == 0) {
                struct sockaddr_in6 src {};
                src.sin6_family = AF_INET6;
                src.sin6_port = htons(53);
                std::memcpy(&src.sin6_addr, pi.dst_addr, 16);
                src.sin6_scope_id = is_link_local6(pi.dst_addr) ? pi.ifindex : 0;
                if (::bind(fd, reinterpret_cast<struct sockaddr*>(&src), sizeof(src)) == 0) {
                    ssize_t n = ::sendto(fd, dns.data(), dns.size(), 0,
                                         reinterpret_cast<struct sockaddr*>(&dst), sizeof(dst));
                    ::close(fd);
                    if (n == static_cast<ssize_t>(dns.size())) return true;
                } else {
                    ::close(fd);
                }
            } else {
                ::close(fd);
            }
        }

        // freebind 不可用时回退到 raw IPv6，手动构造 IP 头 + UDP 校验和。
        if (raw6_fd_ >= 0) {
            uint16_t udp_len = static_cast<uint16_t>(8 + dns.size());
            std::vector<uint8_t> pkt(40 + udp_len, 0);
            pkt[0] = 0x60;
            put_be16(pkt.data() + 4, udp_len);
            pkt[6] = 17;
            pkt[7] = 64;
            std::memcpy(pkt.data() + 8, pi.dst_addr, 16);
            std::memcpy(pkt.data() + 24, pi.src_addr, 16);
            uint8_t* udp = pkt.data() + 40;
            put_be16(udp, 53);
            put_be16(udp + 2, pi.src_port);
            put_be16(udp + 4, udp_len);
            std::memcpy(udp + 8, dns.data(), dns.size());

            uint8_t pseudo[40] {};
            std::memcpy(pseudo, pi.dst_addr, 16);
            std::memcpy(pseudo + 16, pi.src_addr, 16);
            pseudo[32] = static_cast<uint8_t>(udp_len >> 24);
            pseudo[33] = static_cast<uint8_t>(udp_len >> 16);
            pseudo[34] = static_cast<uint8_t>(udp_len >> 8);
            pseudo[35] = static_cast<uint8_t>(udp_len);
            pseudo[39] = 17;
            uint32_t sum = csum_add(pseudo, 40, 0);
            sum = csum_add(udp, udp_len, sum);
            uint16_t uc = csum_fold(sum);
            if (uc == 0) uc = 0xFFFF;
            put_be16(udp + 6, uc);

            struct sockaddr_in6 rawdst = dst;
            rawdst.sin6_port = 0;  // raw socket 只使用地址和 scope
            ssize_t n = ::sendto(raw6_fd_, pkt.data(), pkt.size(), 0,
                                 reinterpret_cast<struct sockaddr*>(&rawdst), sizeof(rawdst));
            if (n == static_cast<ssize_t>(pkt.size())) return true;
        }
        return false;
    }

    return false;
}

void Engine::handle_dns(NfQueue& q, const NfPacket& p) {
    PacketInfo pi;
    if (!parse_packet(p.payload.data(), p.payload.size(), pi)) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    pi.ifindex = p.ifindex;
    if (pi.dst_port != 53) {  // DoT / 其它：当前只放行
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    std::string qname;
    uint16_t qtype = 0;
    if (!parse_dns_qname(pi.payload, pi.payload_len, qname, qtype)) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    if (is_update_host(qname)) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    auto snap = rules_.get();
    RuleVerdict v = snap ? snap->evaluate(qname) : RuleVerdict::None;
    if (v != RuleVerdict::Block || !cfg_.block_dns) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    ++dns_hits_;
    // 只有成功伪造响应后才丢包；否则放行，避免 DNS 断网（TLS 层仍会拦截）
    if (send_dns_nxdomain(pi, pi.payload, pi.payload_len)) {
        ++blocked_;
        log_block(qname, "dns", qtype);
        if (cfg_.dev && allow_log()) log_info("DNS 拦截 " + qname + " type=" + std::to_string(qtype));
        q.verdict(p.id, NF_DROP);
    } else {
        if (pi.family == 6) {
            static std::atomic<bool> warned {false};
            if (!warned.exchange(true)) {
                log_warn("IPv6 DNS 伪造发送失败，后续 IPv6 DNS 命中将放行");
            }
        }
        if (cfg_.dev && allow_log()) log_warn("DNS 伪造不可用，放行 " + qname);
        q.verdict(p.id, NF_ACCEPT);
    }
}

void Engine::handle_tcp(NfQueue& q, const NfPacket& p) {
    PacketInfo pi;
    if (!parse_packet(p.payload.data(), p.payload.size(), pi)) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    std::string domain;
    bool checked = false;
    if (pi.dst_port == 443 || pi.dst_port == 8443) {
        checked = parse_tls_sni(pi.payload, pi.payload_len, domain);
    } else if (pi.dst_port == 80) {
        checked = parse_http_host(pi.payload, pi.payload_len, domain);
    } else {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    if (!checked || domain.empty()) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    if (is_update_host(domain)) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    auto snap = rules_.get();
    RuleVerdict v = snap ? snap->evaluate(domain) : RuleVerdict::None;
    if (v == RuleVerdict::Block) {
        ++blocked_;
        log_block(domain, pi.dst_port == 80 ? "http" : "sni", pi.dst_port);
        if (cfg_.dev && allow_log()) log_info("TCP 拦截 " + domain + " port=" + std::to_string(pi.dst_port));
        q.verdict(p.id, NF_DROP);
    } else {
        q.verdict(p.id, NF_ACCEPT);
    }
}

void Engine::handle_quic(NfQueue& q, const NfPacket& p) {
    ++blocked_;
    q.verdict(p.id, NF_DROP);
}

bool Engine::is_update_host(std::string_view domain) const {
    if (update_hosts_.empty()) return false;
    std::string d = lower(std::string(domain));
    for (const auto& h : update_hosts_) {
        if (d == h) return true;
        if (d.size() > h.size() + 1 && d[d.size() - h.size() - 1] == '.' &&
            d.compare(d.size() - h.size(), h.size(), h) == 0)
            return true;
    }
    return false;
}

bool Engine::app_inspect(uint32_t uid, bool has_uid) {
    if (cfg_.scope == 1) {
        if (allow_set_.empty()) return true;
        return !has_uid || allow_set_.find(uid) == allow_set_.end();
    }
    if (block_set_.empty()) return false;
    if (!has_uid) {
        if (!uid_warned_.exchange(true))
            log_warn("NFQUEUE 未返回 UID，按应用模式将只拦截可识别 UID 的流量");
        return false;
    }
    return block_set_.find(uid) != block_set_.end();
}

void Engine::handle_packet(int queue_num, NfQueue& q, const NfPacket& p) {
    if (!app_inspect(p.uid, p.has_uid)) {
        q.verdict(p.id, NF_ACCEPT);
        return;
    }
    ++hits_;
    if (queue_num == 0) handle_dns(q, p);
    else if (queue_num == 1) handle_tcp(q, p);
    else if (queue_num == 2) handle_quic(q, p);
    else q.verdict(p.id, NF_ACCEPT);
}

void Engine::loop(int queue_num) {
    NfQueue* q = nullptr;
    if (queue_num == 0) q = &q0_;
    else if (queue_num == 1) q = &q1_;
    else q = &q2_;
    while (!g_stop.load()) {
        std::vector<NfPacket> pkts;
        if (!q->recv_batch(pkts, 500)) break;
        for (auto& p : pkts) handle_packet(queue_num, *q, p);
    }
}

bool Engine::setup_queues() {
    uint32_t maxlen = static_cast<uint32_t>(cfg_.queue_maxlen);
    uint16_t base = static_cast<uint16_t>(cfg_.queue_base);
    bool need_uid = (cfg_.scope == 2) || !cfg_.allow_apps.empty();
    if (cfg_.block_dns) {
        if (!q0_.open(base, maxlen, false)) {
            log_error("无法绑定 NFQUEUE " + std::to_string(base) + "（DNS）: " + q0_.last_error());
            return false;
        }
    }
    if (!q1_.open(static_cast<uint16_t>(base + 1), maxlen, need_uid)) {
        log_error("无法绑定 NFQUEUE " + std::to_string(base + 1) + "（TCP）: " + q1_.last_error());
        return false;
    }
    if (cfg_.block_quic) {
        if (!q2_.open(static_cast<uint16_t>(base + 2), maxlen, false)) {
            log_warn("无法绑定 NFQUEUE " + std::to_string(base + 2) + "（QUIC），QUIC 将不被处理: " + q2_.last_error());
        }
    }
    return true;
}

void Engine::write_state(bool running, const std::string& runtime) {
    auto snap = rules_.get();
    json j;
    j["running"] = running;
    j["iptables_active"] = fw_.active();
    j["runtime"] = runtime;
    j["pid"] = static_cast<int>(getpid());
    j["mode"] = cfg_.mode;
    j["scope"] = cfg_.scope;
    j["block_quic"] = cfg_.block_quic;
    j["dev_mode"] = cfg_.dev;
    j["rules_black"] = snap ? snap->black_count() : 0;
    j["rules_white"] = snap ? snap->white_count() : 0;
    j["hits"] = hits_.load();
    j["blocked"] = blocked_.load();
    j["dns_hits"] = dns_hits_.load();
    j["started_at"] = started_at_;
    j["version"] = kVersion;
    {
        std::lock_guard<std::mutex> lock(umu_);
        j["last_update"] = last_update_;
        j["update_status"] = update_status_;
        j["update_error"] = update_error_;
        j["update_busy"] = update_busy_.load();
    }
    std::string dir = path_join(home_, "run");
    mkdir_p(dir, 0755);
    write_file_atomic(path_join(dir, "state.json"), j.dump(2) + "\n", 0644);
}

void Engine::log_block(const std::string& domain, const char* source, int port) {
    static std::mutex mu;
    static int64_t window = 0;
    static int count = 0;
    int64_t now = now_ms();
    std::lock_guard<std::mutex> lock(mu);
    if (now / 1000 != window) {
        window = now / 1000;
        count = 0;
    }
    if (++count > 100) return;
    std::string path = path_join(home_, "log/blocked.log");
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0 && st.st_size > 1024 * 1024) {
        ::rename(path.c_str(), (path + ".1").c_str());
    }
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    char line[512];
    int n = snprintf(line, sizeof(line), "%s %s %s %d\n", now_iso().c_str(), domain.c_str(),
                     source, port);
    if (n > 0) (void)::write(fd, line, static_cast<size_t>(n));
    ::close(fd);
}

void Engine::refresh_update_status() {
    std::string lu = last_update_iso(home_);
    std::string st = update_status_str(home_);
    std::lock_guard<std::mutex> lock(umu_);
    if (!lu.empty()) last_update_ = lu;
    if (!st.empty()) update_status_ = st;
    else if (update_status_.empty()) update_status_ = "never";
}

void Engine::do_update() {
    if (update_busy_.exchange(true)) return;
    log_info("开始同步云端规则");
    std::string ulog;
    auto progress = [&](const std::string& line) {
        ulog += now_iso() + " " + line + "\n";
    };
    UpdateOutcome r = sync_rules(cfg_, home_, progress);
    {
        std::lock_guard<std::mutex> lock(umu_);
        if (r.ok) {
            last_update_ = last_update_iso(home_);
            update_status_ = r.error.empty() ? "ok" : "partial";
            update_error_ = r.error.substr(0, 1000);
        } else {
            update_status_ = (r.error == "已有同步任务在运行") ? "busy" : "error";
            update_error_ = r.error.substr(0, 1000);
        }
    }
    if (r.ok) reload_rules();
    else log_warn("云端规则同步失败: " + r.error);
    ulog += std::string("结果: ") + (r.ok ? "ok" : "error") + " lines=" + std::to_string(r.lines) +
            " error=" + r.error + "\n";
    mkdir_p(path_join(home_, "log"), 0755);
    write_file_atomic(path_join(home_, "log/update.log"), ulog, 0644);
    update_busy_.store(false);
}

void Engine::update_loop() {
    for (int i = 0; i < 600 && !g_stop.load(); ++i) usleep(100 * 1000);
    while (!g_stop.load()) {
        if (update_due(home_, cfg_)) do_update();
        for (int i = 0; i < 600 && !g_stop.load(); ++i) usleep(100 * 1000);
    }
}

void Engine::reload_rules() {
    RulePaths paths {
        path_join(home_, "rules/hosts.txt"),
        path_join(home_, "rules/adguard.txt"),
        path_join(home_, "rules/custom_black.txt"),
        path_join(home_, "rules/custom_white.txt"),
        path_join(home_, "rules/cloud_hosts.txt"),
        path_join(home_, "rules/cloud_adguard.txt"),
    };
    auto snap = load_rules(paths, cfg_.mode);
    rules_.set(snap);
    log_info("规则已重载: black=" + std::to_string(snap->black_count()) +
             " white=" + std::to_string(snap->white_count()) +
             " skipped=" + std::to_string(snap->skipped));
}

int Engine::run() {
    started_at_ = now_iso();
    install_crash_handlers(home_);
    set_oom_adj(-1000);
    if (!mkdir_p(path_join(home_, "run"), 0755) || !mkdir_p(path_join(home_, "log"), 0755)) {
        log_error("无法创建运行目录 " + home_);
        if (ready_fd_ >= 0) {
            (void)!write(ready_fd_, "E", 1);
            ::close(ready_fd_);
            ready_fd_ = -1;
        }
        return 2;
    }

    int lock_fd = ::open(path_join(home_, "run/nfguard.lock").c_str(),
                         O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lock_fd < 0 || ::flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        log_error("已有实例在运行（获取锁失败）");
        if (ready_fd_ >= 0) {
            (void)!write(ready_fd_, "E", 1);
            ::close(ready_fd_);
            ready_fd_ = -1;
        }
        if (lock_fd >= 0) ::close(lock_fd);
        return 3;
    }
    write_file(path_join(home_, "run/nfguard.pid"), std::to_string(getpid()) + "\n", 0644);
    // 上一轮的退出记录只对“停止中的引擎”有意义，启动成功后清掉，避免过期误导。
    ::unlink(path_join(home_, "run/last_exit.json").c_str());

    signal(SIGTERM, signal_handler);
    signal(SIGINT, signal_handler);
    signal(SIGHUP, signal_handler);
    signal(SIGPIPE, SIG_IGN);
    g_stop.store(false);
    g_reload.store(false);

    reload_rules();
    for (const auto& u : cfg_.rule_urls) {
        for (const auto& part : split(u, '|')) {
            Url parsed;
            if (parse_url(trim(part), parsed)) update_hosts_.push_back(lower(parsed.host));
        }
    }

    if (cfg_.scope == 1 && !cfg_.allow_apps.empty()) {
        std::string err;
        if (!resolve_uids(cfg_.allow_apps, uid_allow_, &err)) log_warn("放行应用解析: " + err);
    }
    for (int u : uid_allow_) allow_set_.insert(static_cast<uint32_t>(u));
    for (int u : uid_block_) block_set_.insert(static_cast<uint32_t>(u));
    if (cfg_.scope == 2) {
        std::string err;
        if (!resolve_uids(cfg_.block_apps, uid_block_, &err) && !cfg_.block_apps.empty()) {
            log_error("拦截应用解析失败: " + err);
            write_state(false, "error");
            if (ready_fd_ >= 0) {
                (void)!write(ready_fd_, "E", 1);
                ::close(ready_fd_);
                ready_fd_ = -1;
            }
            ::close(lock_fd);
            return 4;
        }
    }

    for (int u : uid_block_) block_set_.insert(static_cast<uint32_t>(u));
    FirewallOptions fo;
    fo.queue_base = cfg_.queue_base;
    fo.ipv6 = cfg_.ipv6;
    fo.block_dns = cfg_.block_dns;
    fo.block_quic = cfg_.block_quic;
    fo.scope = cfg_.scope;
    fo.uid_allow = uid_allow_;
    fo.uid_block = uid_block_;

    fw_opts_ = fo;
    if (!fw_.apply(fo)) {
        log_error("iptables 规则安装失败: " + fw_.last_error());
        write_state(false, "error");
        if (ready_fd_ >= 0) {
            (void)!write(ready_fd_, "E", 1);
            ::close(ready_fd_);
            ready_fd_ = -1;
        }
        ::unlink(path_join(home_, "run/nfguard.pid").c_str());
        ::close(lock_fd);
        return 5;
    }

    if (cfg_.block_dns && !open_spoofer()) {
        log_warn("IPv4 DNS 伪造不可用；IPv4 DNS 命中将放行，IPv6 仍会尝试");
    }

    if (!setup_queues()) {
        log_error("NFQUEUE 初始化失败（内核可能不支持 NFQUEUE 或缺少权限）");
        fw_.remove();
        write_state(false, "error");
        if (ready_fd_ >= 0) {
            (void)!write(ready_fd_, "E", 1);
            ::close(ready_fd_);
            ready_fd_ = -1;
        }
        ::unlink(path_join(home_, "run/nfguard.pid").c_str());
        ::close(lock_fd);
        return 6;
    }

    refresh_update_status();
    if (cfg_.scope == 2 && !q1_.uid_gid_supported()) {
        log_error("内核 NFQUEUE 不返回 UID，按应用模式无法工作；请改用全局模式");
        fw_.remove();
        write_state(false, "error");
        if (ready_fd_ >= 0) {
            (void)!write(ready_fd_, "E", 1);
            ::close(ready_fd_);
            ready_fd_ = -1;
        }
        ::unlink(path_join(home_, "run/nfguard.pid").c_str());
        ::close(lock_fd);
        return 7;
    }
    if (cfg_.scope == 1 && !cfg_.allow_apps.empty() && !q1_.uid_gid_supported())
        log_warn("内核 NFQUEUE 不返回 UID，放行应用名单可能不生效");

    running_.store(true);
    write_state(true, "running");
    log_info("引擎已启动: mode=" + std::to_string(cfg_.mode) +
             " scope=" + std::to_string(cfg_.scope) +
             " quic=" + (cfg_.block_quic ? "on" : "off"));

    if (q0_.valid()) t0_ = std::thread([this] { loop(0); });
    if (q1_.valid()) t1_ = std::thread([this] { loop(1); });
    if (q2_.valid()) t2_ = std::thread([this] { loop(2); });
    if (cfg_.auto_update) tu_ = std::thread([this] { update_loop(); });

    if (ready_fd_ >= 0) {
        (void)!write(ready_fd_, "R", 1);
        ::close(ready_fd_);
        ready_fd_ = -1;
    }

    int heal_tick = 0;
    while (!g_stop.load()) {
        for (int i = 0; i < 10 && !g_stop.load(); ++i) usleep(100 * 1000);
        if (g_reload.exchange(false)) {
            reload_rules();
            refresh_update_status();
            heal_tick = 0;
            // 规则重新加载时顺带确认防火墙钩子还在（系统偶尔会清掉 iptables）。
            if (!fw_.verify()) {
                log_warn("防火墙规则已丢失，重新下发");
                fw_.apply(fw_opts_);
            }
        }
        // 每 30 秒自检一次：有些系统/网络切换会清空 iptables，钩子没了
        // 引擎看起来还在跑，实际已经不再拦截。
        if (++heal_tick >= 3) {
            heal_tick = 0;
            if (!fw_.verify()) {
                log_warn("防火墙钩子缺失（可能被系统清空），重新下发规则");
                if (!fw_.apply(fw_opts_)) log_error("重新下发防火墙规则失败: " + fw_.last_error());
            }
        }
        write_state(true, "running");
    }

    teardown();
    ::flock(lock_fd, LOCK_UN);
    ::close(lock_fd);
    return 0;
}

void Engine::teardown() {
    g_stop.store(true);
    if (tu_.joinable()) tu_.join();
    bool was_running = running_.exchange(false);
    if (!was_running && !q0_.valid() && !q1_.valid() && !q2_.valid() && raw_fd_ < 0 && raw6_fd_ < 0) {
        return;
    }
    if (t0_.joinable()) t0_.join();
    if (t1_.joinable()) t1_.join();
    if (t2_.joinable()) t2_.join();
    q0_.close();
    q1_.close();
    q2_.close();
    fw_.remove();
    close_spoofer();
    ::unlink(path_join(home_, "run/nfguard.pid").c_str());
    if (was_running) write_state(false, "stopped");
    log_info("引擎已停止");
}

}  // namespace ng
