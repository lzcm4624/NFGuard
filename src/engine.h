#pragma once

#include "config.h"
#include "iptables.h"
#include "nfqueue.h"
#include "rules.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_set>
#include <vector>

namespace ng {

extern std::atomic<bool> g_stop;
extern std::atomic<bool> g_reload;

class Engine {
  public:
    Engine(Config cfg, std::string home, int ready_fd = -1);
    ~Engine();

    int run();

  private:
    void loop(int queue_num);
    void handle_dns(NfQueue& q, const NfPacket& p);
    void handle_tcp(NfQueue& q, const NfPacket& p);
    void handle_quic(NfQueue& q, const NfPacket& p);
    void handle_packet(int queue_num, NfQueue& q, const NfPacket& p);
    bool app_inspect(uint32_t uid, bool has_uid);
    bool is_update_host(std::string_view domain) const;

    bool open_spoofer();
    bool send_dns_nxdomain(const struct PacketInfo& pi, const uint8_t* query, size_t qlen);
    void close_spoofer();

    void write_state(bool running, const std::string& runtime);
    void reload_rules();
    void log_block(const std::string& domain, const char* source, int port);
    void update_loop();
    void do_update();
    void refresh_update_status();
    bool setup_queues();
    void teardown();

    Config cfg_;
    std::string home_;
    int ready_fd_ = -1;
    RuleManager rules_;
    Firewall fw_;
    FirewallOptions fw_opts_;
    std::vector<int> uid_allow_;
    std::vector<int> uid_block_;
    std::unordered_set<uint32_t> allow_set_;
    std::unordered_set<uint32_t> block_set_;
    std::atomic<bool> uid_warned_ {false};
    std::vector<std::string> update_hosts_;

    NfQueue q0_, q1_, q2_;
    std::thread t0_, t1_, t2_, tu_;
    std::atomic<bool> running_ {false};
    std::atomic<uint64_t> hits_ {0};
    std::atomic<uint64_t> blocked_ {0};
    std::atomic<uint64_t> dns_hits_ {0};
    std::string started_at_;
    std::mutex umu_;
    std::string last_update_;
    std::string update_status_ = "never";
    std::string update_error_;
    std::atomic<bool> update_busy_ {false};

    int raw_fd_ = -1;
    int raw6_fd_ = -1;
};

}  // namespace ng
