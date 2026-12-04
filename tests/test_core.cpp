#include "common.h"
#include "rules.h"
#include "net.h"
#include "sniff.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace ng;

static int failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            ++failures;                                                      \
        }                                                                    \
    } while (0)

static void put16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}
static void put24(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x >> 16));
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}

static std::vector<uint8_t> make_tls_client_hello(const std::string& host) {
    std::vector<uint8_t> ext;
    put16(ext, 0x0000);
    put16(ext, static_cast<uint16_t>(5 + host.size()));
    put16(ext, static_cast<uint16_t>(3 + host.size()));
    ext.push_back(0);
    put16(ext, static_cast<uint16_t>(host.size()));
    ext.insert(ext.end(), host.begin(), host.end());

    std::vector<uint8_t> body;
    body.push_back(0x03);
    body.push_back(0x03);
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i));
    body.push_back(0);  // session id len
    put16(body, 2);
    body.push_back(0x13);
    body.push_back(0x01);
    body.push_back(1);
    body.push_back(0);
    put16(body, static_cast<uint16_t>(ext.size()));
    body.insert(body.end(), ext.begin(), ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01);
    put24(hs, static_cast<uint32_t>(body.size()));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<uint8_t> rec;
    rec.push_back(0x16);
    rec.push_back(0x03);
    rec.push_back(0x01);
    put16(rec, static_cast<uint16_t>(hs.size()));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

static std::vector<uint8_t> make_dns_query(const std::string& name) {
    std::vector<uint8_t> v;
    put16(v, 0x1234);
    put16(v, 0x0100);
    put16(v, 1);
    put16(v, 0);
    put16(v, 0);
    put16(v, 0);
    size_t start = 0;
    while (start < name.size()) {
        size_t dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        v.push_back(static_cast<uint8_t>(dot - start));
        v.insert(v.end(), name.begin() + start, name.begin() + dot);
        start = dot + 1;
    }
    v.push_back(0);
    put16(v, 1);
    put16(v, 1);
    return v;
}

static std::vector<uint8_t> make_ipv4_tcp(uint16_t dport, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> tcp(20, 0);
    tcp[0] = 0x04;
    tcp[1] = 0xD2;  // source port 1234
    tcp[2] = static_cast<uint8_t>(dport >> 8);
    tcp[3] = static_cast<uint8_t>(dport);
    tcp[12] = 0x50;
    tcp.insert(tcp.end(), payload.begin(), payload.end());

    std::vector<uint8_t> ip(20, 0);
    ip[0] = 0x45;
    uint16_t total = static_cast<uint16_t>(20 + tcp.size());
    ip[2] = static_cast<uint8_t>(total >> 8);
    ip[3] = static_cast<uint8_t>(total);
    ip[8] = 64;
    ip[9] = 6;
    ip[12] = 10;
    ip[13] = 0;
    ip[14] = 0;
    ip[15] = 1;
    ip[16] = 93;
    ip[17] = 184;
    ip[18] = 216;
    ip[19] = 34;
    ip.insert(ip.end(), tcp.begin(), tcp.end());
    return ip;
}

int main() {
    // domain normalization
    std::string d;
    CHECK(normalize_domain("Example.COM.", d) && d == "example.com");
    CHECK(normalize_domain("*.Ads.Example.com", d) && d == "ads.example.com");
    CHECK(!normalize_domain("not a domain", d));
    CHECK(normalize_domain("http://x.com/path", d) && d == "x.com");
    CHECK(!normalize_domain("bad_domain", d));

    RuleSet set;
    set.add("example.com", false);
    set.add("allow.example.com", true);
    CHECK(set.check("example.com") == RuleVerdict::Block);
    CHECK(set.check("a.b.example.com") == RuleVerdict::Block);
    CHECK(set.check("notexample.com") == RuleVerdict::None);
    CHECK(set.check("allow.example.com") == RuleVerdict::Allow);

    // load files
    std::string dir = "/tmp/nfguard_rules_test";
    system(("rm -rf " + dir).c_str());
    mkdir_p(dir, 0755);
    write_file(dir + "/hosts.txt",
               "# comment\n0.0.0.0 doubleclick.net\n127.0.0.1 tracker.test\n", 0644);
    write_file(dir + "/adguard.txt",
               "||ads.example.com^\n@@||ok.example.com^\n0.0.0.0 telemetry.test\n", 0644);
    write_file(dir + "/custom_black.txt", "bad.test\n@@good.test\n", 0644);
    write_file(dir + "/custom_white.txt", "safe.test\n", 0644);
    RulePaths paths {dir + "/hosts.txt", dir + "/adguard.txt", dir + "/custom_black.txt",
                     dir + "/custom_white.txt"};
    auto snap = load_rules(paths, 1);
    CHECK(snap->evaluate("a.doubleclick.net") == RuleVerdict::Block);
    CHECK(snap->evaluate("ads.example.com") == RuleVerdict::None);  // adguard 不在 mode 1
    CHECK(snap->evaluate("bad.test") == RuleVerdict::Block);
    CHECK(snap->evaluate("good.test") == RuleVerdict::Allow);
    CHECK(snap->evaluate("safe.test") == RuleVerdict::Allow);
    auto snap2 = load_rules(paths, 2);
    CHECK(snap2->evaluate("ads.example.com") == RuleVerdict::Block);
    CHECK(snap2->evaluate("ok.example.com") == RuleVerdict::Allow);
    CHECK(snap2->evaluate("x.telemetry.test") == RuleVerdict::Block);

    // DNS
    auto q = make_dns_query("ads.doubleclick.net");
    std::string qname;
    uint16_t qtype = 0;
    CHECK(parse_dns_qname(q.data(), q.size(), qname, qtype));
    CHECK(qname == "ads.doubleclick.net");
    CHECK(qtype == 1);

    // TLS SNI
    auto ch = make_tls_client_hello("ads.example.com");
    std::string sni;
    CHECK(parse_tls_sni(ch.data(), ch.size(), sni));
    CHECK(sni == "ads.example.com");

    // HTTP host
    std::string http = "GET / HTTP/1.1\r\nHost: Ads.Example.com:8080\r\n\r\n";
    std::string host;
    CHECK(parse_http_host(reinterpret_cast<const uint8_t*>(http.data()), http.size(), host));
    CHECK(host == "ads.example.com");

    // packet parse + payload
    auto pkt = make_ipv4_tcp(443, ch);
    PacketInfo pi;
    CHECK(parse_packet(pkt.data(), pkt.size(), pi));
    CHECK(pi.family == 4 && pi.proto == 6);
    CHECK(pi.dst_port == 443);
    CHECK(pi.payload_len == ch.size());
    CHECK(pi.dst_ip == "93.184.216.34");

    // URL / redirect
    Url u;
    CHECK(parse_url("https://Example.com/a/b?x=1#frag", u));
    CHECK(u.scheme == "https" && u.host == "Example.com" && u.port == 443 && u.path == "/a/b?x=1");
    CHECK(url_join(u, "/c") == "https://Example.com/c");
    CHECK(url_join(u, "d") == "https://Example.com/a/d");
    CHECK(parse_url("http://[::1]:8080/x", u) && u.port == 8080 && u.ipv6_literal);
    CHECK(!parse_url("ftp://x/y", u));

    // base64 / revision
    std::string raw = "你好 nfguard";
    CHECK(base64_decode(base64_encode(raw)) == raw);
    CHECK(revision_hash("abc").size() == 64);

    if (failures == 0) {
        printf("all tests passed\n");
        return 0;
    }
    printf("%d test(s) failed\n", failures);
    return 1;
}
