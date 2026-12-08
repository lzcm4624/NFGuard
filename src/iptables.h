#pragma once

#include <string>
#include <vector>

namespace ng {

struct FirewallOptions {
    int queue_base = 10;
    bool ipv6 = true;
    bool block_dns = true;
    bool block_quic = true;
    int scope = 1;                 // 1 global, 2 only uid_block
    std::vector<int> uid_allow;    // scope 1: bypass
    std::vector<int> uid_block;    // scope 2: intercept only these
};

class Firewall {
  public:
    bool apply(const FirewallOptions& opts);
    void remove();
    // 检查当前内核里钩子还在不在（系统/其他模块可能清掉 iptables）。
    bool verify();
    bool active() const { return active_; }
    const std::string& last_error() const { return last_error_; }

  private:
    bool run_iptables(bool ipv6, const std::vector<std::string>& args, std::string* err = nullptr);
    bool ensure_chain(bool ipv6, const std::string& chain, bool mangle);
    bool add_spec(bool ipv6, bool mangle, const std::string& chain,
                  const std::vector<std::string>& spec, bool required);
    bool add_rule_with_fallback(bool ipv6, bool mangle, const std::string& chain,
                                const std::vector<std::string>& spec);

    bool active_ = false;
    bool active4_ = false;
    bool active6_ = false;
    FirewallOptions opts_;
    std::string last_error_;
};

}  // namespace ng
