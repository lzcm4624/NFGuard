#include "iptables.h"

#include "common.h"

#include <algorithm>
#include <cstdlib>

namespace ng {

namespace {

std::string ipt_bin(bool ipv6) {
    const char* p = ipv6 ? "/system/bin/ip6tables" : "/system/bin/iptables";
    if (file_exists(p)) return p;
    return ipv6 ? "ip6tables" : "iptables";
}

bool has_connbytes(const std::vector<std::string>& spec) {
    for (const auto& s : spec)
        if (s == "connbytes") return true;
    return false;
}

std::vector<std::string> strip_connbytes(const std::vector<std::string>& spec) {
    std::vector<std::string> out;
    for (size_t i = 0; i < spec.size(); ++i) {
        if (spec[i] == "-m" && i + 1 < spec.size() && spec[i + 1] == "connbytes") {
            i += 1;
            // remove --connbytes VALUE --connbytes-dir VALUE --connbytes-mode VALUE
            while (i + 1 < spec.size() && spec[i + 1].rfind("--connbytes", 0) == 0) i += 2;
            continue;
        }
        out.push_back(spec[i]);
    }
    return out;
}

std::vector<std::string> strip_string_match(const std::vector<std::string>& spec) {
    std::vector<std::string> out;
    for (size_t i = 0; i < spec.size(); ++i) {
        if (spec[i] == "-m" && i + 1 < spec.size() && spec[i + 1] == "string") {
            i += 1;
            while (i + 1 < spec.size() && spec[i + 1].rfind("--", 0) == 0) i += 2;
            continue;
        }
        out.push_back(spec[i]);
    }
    return out;
}

}  // namespace

bool Firewall::run_iptables(bool ipv6, const std::vector<std::string>& args, std::string* err) {
    std::vector<std::string> argv;
    argv.push_back(ipt_bin(ipv6));
    argv.push_back("-w");
    argv.push_back("5");
    argv.insert(argv.end(), args.begin(), args.end());
    ProcResult r = run(argv, "", 15000);
    if (r.code != 0) {
        if (err) *err = trim(r.err.empty() ? r.out : r.err);
        return false;
    }
    return true;
}

bool Firewall::ensure_chain(bool ipv6, const std::string& chain, bool mangle) {
    std::vector<std::string> base;
    if (mangle) base = {"-t", "mangle"};
    auto with = [&](std::vector<std::string> v) {
        std::vector<std::string> out = base;
        out.insert(out.end(), v.begin(), v.end());
        return out;
    };
    run_iptables(ipv6, with({"-N", chain}));
    if (!run_iptables(ipv6, with({"-F", chain}))) {
        last_error_ = "无法清空链 " + chain;
        return false;
    }
    if (!run_iptables(ipv6, with({"-C", "OUTPUT", "-j", chain}))) {
        if (!run_iptables(ipv6, with({"-I", "OUTPUT", "1", "-j", chain}))) {
            last_error_ = "无法挂载链 " + chain;
            return false;
        }
    }
    return true;
}

bool Firewall::add_spec(bool ipv6, bool mangle, const std::string& chain,
                        const std::vector<std::string>& spec, bool required) {
    std::vector<std::string> args;
    if (mangle) args = {"-t", "mangle"};
    args.push_back("-A");
    args.push_back(chain);
    args.insert(args.end(), spec.begin(), spec.end());
    std::string err;
    if (!run_iptables(ipv6, args, &err)) {
        if (required) last_error_ = err;
        return false;
    }
    return true;
}

bool Firewall::add_rule_with_fallback(bool ipv6, bool mangle, const std::string& chain,
                                      const std::vector<std::string>& spec) {
    if (add_spec(ipv6, mangle, chain, spec, false)) return true;
    if (has_connbytes(spec) || std::find(spec.begin(), spec.end(), "string") != spec.end()) {
        auto s2 = strip_string_match(spec);
        if (s2.size() != spec.size() && add_spec(ipv6, mangle, chain, s2, false)) {
            log_warn("iptables 不支持 string 匹配，443/8443 将按连接前几包处理");
            return true;
        }
        auto s3 = strip_connbytes(spec);
        if (add_spec(ipv6, mangle, chain, s3, false)) return true;
        auto s4 = strip_connbytes(s2);
        if (add_spec(ipv6, mangle, chain, s4, false)) return true;
    }
    return false;
}

bool Firewall::verify() {
    if (!active_) return false;
    auto has = [&](bool ipv6, bool mangle, const char* chain) {
        std::vector<std::string> args;
        if (mangle) args = {"-t", "mangle"};
        args.push_back("-C");
        args.push_back("OUTPUT");
        args.push_back("-j");
        args.push_back(chain);
        return run_iptables(ipv6, args);
    };
    if (active4_) {
        if (!has(false, false, "NFGUARD")) return false;
        if (opts_.block_quic && !has(false, true, "NFGUARD_M")) return false;
    }
    if (active6_) {
        if (!has(true, false, "NFGUARD")) return false;
        if (opts_.block_quic && !has(true, true, "NFGUARD_M")) return false;
    }
    return active4_ || active6_;
}

bool Firewall::apply(const FirewallOptions& opts) {
    remove();
    active_ = false;
    last_error_.clear();

    auto apply_one = [&](bool ipv6) -> bool {
        if (!ensure_chain(ipv6, "NFGUARD", false)) return false;
        if (opts.block_quic) {
            if (!ensure_chain(ipv6, "NFGUARD_M", true)) {
                log_warn("mangle 链初始化失败，QUIC 拦截可能不生效");
            }
        }

        auto port_spec = [&](const std::vector<std::string>& head, int queue,
                             const std::vector<std::string>& extra) {
            std::vector<std::string> s = head;
            s.insert(s.end(), extra.begin(), extra.end());
            s.push_back("-j");
            s.push_back("NFQUEUE");
            s.push_back("--queue-num");
            s.push_back(std::to_string(opts.queue_base + queue));
            s.push_back("--queue-bypass");
            return s;
        };

        std::vector<std::vector<std::string>> filter_specs;
        std::vector<std::vector<std::string>> mangle_specs;

        auto add_ports = [&](const std::string& proto, const std::string& port, int queue,
                             const std::vector<std::string>& extra, bool mangle) {
            auto spec = port_spec({"-p", proto, "--dport", port}, queue, extra);
            (mangle ? mangle_specs : filter_specs).push_back(spec);
        };

        if (opts.block_dns) {
            add_ports("udp", "53", 0, {}, false);
            add_ports("tcp", "53", 0, {}, false);
            add_ports("tcp", "853", 0, {}, false);
        }
        add_ports("tcp", "80", 1,
                  {"-m", "connbytes", "--connbytes", "1:6", "--connbytes-dir", "original",
                   "--connbytes-mode", "packets"},
                  false);
        add_ports("tcp", "443", 1,
                  {"-m", "connbytes", "--connbytes", "1:6", "--connbytes-dir", "original",
                   "--connbytes-mode", "packets", "-m", "string", "--algo", "bm", "--hex-string",
                   "|16 03|"},
                  false);
        add_ports("tcp", "8443", 1,
                  {"-m", "connbytes", "--connbytes", "1:6", "--connbytes-dir", "original",
                   "--connbytes-mode", "packets", "-m", "string", "--algo", "bm", "--hex-string",
                   "|16 03|"},
                  false);
        if (opts.block_quic) {
            add_ports("udp", "443", 2,
                      {"-m", "connbytes", "--connbytes", "1:3", "--connbytes-dir", "original",
                       "--connbytes-mode", "packets"},
                      true);
            add_ports("udp", "8443", 2,
                      {"-m", "connbytes", "--connbytes", "1:3", "--connbytes-dir", "original",
                       "--connbytes-mode", "packets"},
                      true);
        }

        bool any = false;
        auto install = [&](const std::vector<std::vector<std::string>>& specs, const std::string& chain,
                           bool mangle) {
            for (const auto& base : specs) {
                bool ok = add_rule_with_fallback(ipv6, mangle, chain, base);
                any = any || ok;
            }
        };

        install(filter_specs, "NFGUARD", false);
        if (opts.block_quic) install(mangle_specs, "NFGUARD_M", true);

        return any;
    };

    bool ok4 = apply_one(false);
    if (!ok4) log_warn("IPv4 规则安装不完整: " + last_error_);
    bool ok6 = true;
    if (opts.ipv6) {
        ok6 = apply_one(true);
        if (!ok6) log_warn("IPv6 规则安装失败: " + last_error_);
    }

    active4_ = ok4;
    active6_ = opts.ipv6 && ok6;
    opts_ = opts;
    active_ = active4_ || active6_;
    if (!active_) {
        if (last_error_.empty()) last_error_ = "未安装任何 NFQUEUE 规则";
        return false;
    }
    return true;
}

void Firewall::remove() {
    auto remove_one = [&](bool ipv6) {
        for (int mangle = 0; mangle <= 1; ++mangle) {
            std::vector<std::string> base;
            if (mangle) base = {"-t", "mangle"};
            auto with = [&](std::vector<std::string> v) {
                std::vector<std::string> out = base;
                out.insert(out.end(), v.begin(), v.end());
                return out;
            };
            const char* chain = mangle ? "NFGUARD_M" : "NFGUARD";
            run_iptables(ipv6, with({"-D", "OUTPUT", "-j", chain}));
            run_iptables(ipv6, with({"-F", chain}));
            run_iptables(ipv6, with({"-X", chain}));
        }
    };
    remove_one(false);
    remove_one(true);
    active_ = false;
    active4_ = false;
    active6_ = false;
}

}  // namespace ng
