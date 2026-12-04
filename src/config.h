#pragma once

#include <string>
#include <vector>

namespace ng {

struct Config {
    int mode = 2;            // 1 = hosts, 2 = hosts + adguard
    int scope = 1;           // 1 = global, 2 = only selected apps
    bool block_quic = true;
    bool block_dns = true;
    bool dev = false;        // traffic log / verbose
    bool ipv6 = true;
    int queue_maxlen = 4096;
    int queue_base = 10;
    std::string upstream_dns = "223.5.5.5";
    std::vector<std::string> allow_apps;   // scope=1: bypass list
    std::vector<std::string> block_apps;   // scope=2: intercept list
    std::vector<std::string> rule_urls = {
        "https://anti-ad.net/adguard.txt|https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-adguard.txt",
        "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt|https://cdn.jsdelivr.net/gh/AdguardTeam/HostlistsRegistry@main/assets/filter_1.txt",
    };
    bool auto_update = true;
    int update_hours = 12;
};

Config load_config(const std::string& path);
std::string config_json(const Config& cfg);
bool save_config(const Config& cfg, const std::string& path);
std::string default_config_json();

}  // namespace ng
