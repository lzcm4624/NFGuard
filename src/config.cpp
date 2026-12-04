#include "config.h"

#include "common.h"
#include <nlohmann/json.hpp>

#include <fstream>

using json = nlohmann::json;

namespace ng {

Config load_config(const std::string& path) {
    Config cfg;
    std::string text = read_file(path, 4u * 1024u * 1024u);
    if (text.empty()) return cfg;
    try {
        json j = json::parse(text, nullptr, false);
        if (j.is_discarded() || !j.is_object()) return cfg;
        if (j.contains("mode") && j["mode"].is_number_integer()) {
            int v = j["mode"].get<int>();
            if (v == 1 || v == 2) cfg.mode = v;
        }
        if (j.contains("scope") && j["scope"].is_number_integer()) {
            int v = j["scope"].get<int>();
            if (v == 1 || v == 2) cfg.scope = v;
        }
        if (j.contains("block_quic")) cfg.block_quic = j.value("block_quic", cfg.block_quic);
        if (j.contains("block_dns")) cfg.block_dns = j.value("block_dns", cfg.block_dns);
        if (j.contains("dev")) cfg.dev = j.value("dev", cfg.dev);
        if (j.contains("ipv6")) cfg.ipv6 = j.value("ipv6", cfg.ipv6);
        if (j.contains("queue_maxlen")) cfg.queue_maxlen = std::max(64, std::min(65535, j.value("queue_maxlen", cfg.queue_maxlen)));
        if (j.contains("queue_base")) cfg.queue_base = std::max(0, std::min(60000, j.value("queue_base", cfg.queue_base)));
        if (j.contains("upstream_dns") && j["upstream_dns"].is_string())
            cfg.upstream_dns = j["upstream_dns"].get<std::string>();
        if (j.contains("auto_update")) cfg.auto_update = j.value("auto_update", cfg.auto_update);
        if (j.contains("update_hours")) cfg.update_hours = std::max(1, std::min(168, j.value("update_hours", cfg.update_hours)));
        auto read_list = [&](const char* key, std::vector<std::string>& out) {
            if (!j.contains(key) || !j[key].is_array()) return;
            out.clear();
            for (const auto& v : j[key]) {
                if (v.is_string()) {
                    std::string s = trim(v.get<std::string>());
                    if (!s.empty()) out.push_back(s);
                }
            }
        };
        read_list("allow_apps", cfg.allow_apps);
        read_list("block_apps", cfg.block_apps);
        read_list("rule_urls", cfg.rule_urls);
        // 兼容 v1.0.0 配置：给旧的主地址自动补上镜像
        {
            const std::string anti = "https://anti-ad.net/adguard.txt";
            const std::string anti_m = anti + "|https://cdn.jsdelivr.net/gh/privacy-protection-tools/anti-AD@master/anti-ad-adguard.txt";
            const std::string adg = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt";
            const std::string adg_m = adg + "|https://cdn.jsdelivr.net/gh/AdguardTeam/HostlistsRegistry@main/assets/filter_1.txt";
            for (auto& u : cfg.rule_urls) {
                if (u == anti) u = anti_m;
                else if (u == adg) u = adg_m;
            }
        }
    } catch (...) {
        // keep defaults
    }
    return cfg;
}

std::string config_json(const Config& cfg) {
    json j;
    j["mode"] = cfg.mode;
    j["scope"] = cfg.scope;
    j["block_quic"] = cfg.block_quic;
    j["block_dns"] = cfg.block_dns;
    j["dev"] = cfg.dev;
    j["ipv6"] = cfg.ipv6;
    j["queue_maxlen"] = cfg.queue_maxlen;
    j["queue_base"] = cfg.queue_base;
    j["upstream_dns"] = cfg.upstream_dns;
    j["auto_update"] = cfg.auto_update;
    j["update_hours"] = cfg.update_hours;
    j["allow_apps"] = cfg.allow_apps;
    j["block_apps"] = cfg.block_apps;
    j["rule_urls"] = cfg.rule_urls;
    return j.dump(2) + "\n";
}

bool save_config(const Config& cfg, const std::string& path) {
    return write_file_atomic(path, config_json(cfg), 0644);
}

std::string default_config_json() {
    Config c;
    return config_json(c);
}

}  // namespace ng
