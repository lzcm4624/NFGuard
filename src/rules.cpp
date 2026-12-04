#include "rules.h"

#include "common.h"

#include <algorithm>
#include <cctype>
#include <mutex>
#include <sstream>

namespace ng {

namespace {

bool is_ip_token(const std::string& t) {
    if (t.empty()) return false;
    if (t.find(':') != std::string::npos) return true;
    int dots = 0;
    for (char c : t) {
        if (c == '.') ++dots;
        else if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return dots >= 2;
}

bool is_ascii_domain_char(char c) {
    unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '-' || c == '_' || c == '.';
}

}  // namespace

bool normalize_domain(std::string_view in, std::string& out) {
    std::string s = trim(std::string(in));
    if (s.empty()) return false;
    s = lower(s);
    if (s.rfind("http://", 0) == 0) s = s.substr(7);
    if (s.rfind("https://", 0) == 0) s = s.substr(8);
    size_t slash = s.find('/');
    if (slash != std::string::npos) s = s.substr(0, slash);
    if (s.rfind("*.", 0) == 0) s = s.substr(2);
    while (!s.empty() && s.back() == '.') s.pop_back();
    if (s.empty() || s.size() > 253) return false;
    if (s.find_first_of(" \t\r\n/:|^$#?@*[](){}<>\"'\\") != std::string::npos) return false;
    if (s.find('.') == std::string::npos) return false;
    for (char c : s) {
        if (!is_ascii_domain_char(c)) return false;
    }
    if (s.front() == '.' || s.back() == '.') return false;
    // reject empty labels and overlong labels
    size_t start = 0;
    while (true) {
        size_t p = s.find('.', start);
        std::string label = s.substr(start, p == std::string::npos ? std::string::npos : p - start);
        if (label.empty() || label.size() > 63) return false;
        if (label.front() == '-' || label.back() == '-') return false;
        if (p == std::string::npos) break;
        start = p + 1;
    }
    out = std::move(s);
    return true;
}

void RuleSet::add(std::string_view domain, bool is_allow) {
    std::string d;
    if (!normalize_domain(domain, d)) {
        ++skipped;
        return;
    }
    auto& target = is_allow ? allow : block;
    if (target.emplace(d).second) ++parsed;
}

RuleVerdict check_set(const DomainSet& block, const DomainSet& allow, std::string_view domain) {
    auto match = [](const DomainSet& set, std::string_view d) {
        if (set.find(d) != set.end()) return true;
        size_t pos = 0;
        while ((pos = d.find('.', pos)) != std::string_view::npos) {
            ++pos;
            if (pos >= d.size()) break;
            if (set.find(d.substr(pos)) != set.end()) return true;
        }
        return false;
    };
    if (match(allow, domain)) return RuleVerdict::Allow;
    if (match(block, domain)) return RuleVerdict::Block;
    return RuleVerdict::None;
}

RuleVerdict RuleSet::check(std::string_view domain) const { return check_set(block, allow, domain); }

RuleVerdict RuleSnapshot::evaluate(std::string_view domain) const {
    auto ca = check_set(custom_allow.block, custom_allow.allow, domain);
    if (ca == RuleVerdict::Allow) return RuleVerdict::Allow;
    auto a = RuleVerdict::None;
    auto cag = RuleVerdict::None;
    if (mode == 2) {
        cag = check_set(cloud_adguard.block, cloud_adguard.allow, domain);
        a = check_set(adguard.block, adguard.allow, domain);
        if (cag == RuleVerdict::Allow) return RuleVerdict::Allow;
        if (a == RuleVerdict::Allow) return RuleVerdict::Allow;
    }
    auto h = check_set(hosts.block, hosts.allow, domain);
    if (h == RuleVerdict::Allow) return RuleVerdict::Allow;
    auto ch = check_set(cloud_hosts.block, cloud_hosts.allow, domain);
    if (ch == RuleVerdict::Allow) return RuleVerdict::Allow;
    auto cb = check_set(custom_block.block, custom_block.allow, domain);
    if (cb == RuleVerdict::Block) return RuleVerdict::Block;
    if (mode == 2 && cag == RuleVerdict::Block) return RuleVerdict::Block;
    if (mode == 2 && a == RuleVerdict::Block) return RuleVerdict::Block;
    if (h == RuleVerdict::Block) return RuleVerdict::Block;
    if (ch == RuleVerdict::Block) return RuleVerdict::Block;
    return RuleVerdict::None;
}

size_t RuleSnapshot::black_count() const {
    size_t n = hosts.block.size() + custom_block.block.size() + cloud_hosts.block.size();
    if (mode == 2) n += adguard.block.size() + cloud_adguard.block.size();
    return n;
}

size_t RuleSnapshot::white_count() const {
    size_t n = custom_allow.allow.size() + hosts.allow.size() + cloud_hosts.allow.size();
    if (mode == 2) n += adguard.allow.size() + cloud_adguard.allow.size();
    return n;
}

void RuleManager::set(std::shared_ptr<const RuleSnapshot> snap) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    snap_ = std::move(snap);
}

std::shared_ptr<const RuleSnapshot> RuleManager::get() const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return snap_;
}

namespace {

void parse_hosts_line(const std::string& raw, RuleSet& set) {
    std::string line = raw;
    size_t hash = line.find('#');
    if (hash != std::string::npos) line = line.substr(0, hash);
    line = trim(line);
    if (line.empty()) return;
    std::istringstream iss(line);
    std::vector<std::string> tok;
    std::string t;
    while (iss >> t) tok.push_back(t);
    if (tok.empty()) return;
    size_t start = 0;
    if (tok.size() >= 2 && is_ip_token(tok[0])) start = 1;
    else if (tok.size() >= 2) {
        set.skipped++;
        return;
    }
    for (size_t i = start; i < tok.size(); ++i) {
        std::string d = lower(tok[i]);
        if (d == "localhost" || d == "localhost.localdomain" || d == "broadcast" ||
            d == "ip6-localhost" || d == "ip6-loopback" || d == "0.0.0.0" || d == "::1") {
            continue;
        }
        set.add(d, false);
    }
}

void parse_adguard_line(const std::string& raw, RuleSet& set) {
    std::string s = trim(raw);
    if (s.empty()) return;
    if (s[0] == '!' || s[0] == '[') return;
    if (s.find("##") != std::string::npos || s.find("#@#") != std::string::npos ||
        s.find("#?#") != std::string::npos || s.find("#$#") != std::string::npos) {
        set.skipped++;
        return;
    }
    // hosts-style lines are accepted in adguard lists too
    {
        std::istringstream iss(s);
        std::vector<std::string> tok;
        std::string t;
        while (iss >> t) tok.push_back(t);
        if (tok.size() >= 2 && is_ip_token(tok[0])) {
            for (size_t i = 1; i < tok.size(); ++i) set.add(tok[i], false);
            return;
        }
    }
    bool allow = false;
    if (s.rfind("@@", 0) == 0) {
        allow = true;
        s = s.substr(2);
    }
    if (s.rfind("||", 0) == 0) s = s.substr(2);
    else if (!s.empty() && s[0] == '|') s = s.substr(1);
    size_t dollar = s.find('$');
    if (dollar != std::string::npos) s = s.substr(0, dollar);
    while (!s.empty() && (s.back() == '^' || s.back() == '|')) s.pop_back();
    if (s.empty()) return;
    if (s[0] == '/' || s[0] == '@') {
        set.skipped++;
        return;
    }
    if (s.rfind("http://", 0) == 0) s = s.substr(7);
    if (s.rfind("https://", 0) == 0) s = s.substr(8);
    size_t slash = s.find('/');
    if (slash != std::string::npos) s = s.substr(0, slash);
    if (s.rfind("*.", 0) == 0) s = s.substr(2);
    set.add(s, allow);
}

void parse_white_line(const std::string& raw, RuleSet& allow) {
    std::string s = trim(raw);
    if (s.empty() || s[0] == '#' || s[0] == '!') return;
    if (s.rfind("@@", 0) == 0) s = s.substr(2);
    size_t hash = s.find('#');
    if (hash != std::string::npos) s = trim(s.substr(0, hash));
    if (s.empty()) return;
    allow.add(s, true);
}

void parse_custom_line(const std::string& raw, RuleSet& block, RuleSet& allow) {
    std::string s = trim(raw);
    if (s.empty() || s[0] == '#' || s[0] == '!') return;
    size_t hash = s.find('#');
    if (hash != std::string::npos) s = trim(s.substr(0, hash));
    if (s.empty()) return;
    if (s.rfind("@@", 0) == 0) {
        s = s.substr(2);
        std::string d;
        if (normalize_domain(s, d)) allow.add(d, true);
        else allow.skipped++;
        return;
    }
    // allow "0.0.0.0 domain" style
    std::istringstream iss(s);
    std::vector<std::string> tok;
    std::string t;
    while (iss >> t) tok.push_back(t);
    if (tok.size() >= 2 && is_ip_token(tok[0])) {
        for (size_t i = 1; i < tok.size(); ++i) block.add(tok[i], false);
        return;
    }
    block.add(tok[0], false);
}

}  // namespace

std::shared_ptr<RuleSnapshot> load_rules(const RulePaths& paths, int mode) {
    auto snap = std::make_shared<RuleSnapshot>();
    snap->mode = (mode == 2) ? 2 : 1;

    auto load = [&](const std::string& path, RuleSet& set, int kind) {
        std::string text = read_file(path, 128u * 1024u * 1024u);
        if (text.empty()) return;
        ++snap->files_loaded;
        for (const auto& line : split_lines(text)) {
            if (line.empty()) continue;
            if (kind == 0) parse_hosts_line(line, set);
            else if (kind == 1) parse_adguard_line(line, set);
            else if (kind == 3) parse_white_line(line, set);
            else parse_custom_line(line, snap->custom_block, snap->custom_allow);
        }
        snap->skipped += set.skipped;
    };

    load(paths.hosts, snap->hosts, 0);
    load(paths.adguard, snap->adguard, 1);
    load(paths.cloud_hosts, snap->cloud_hosts, 0);
    load(paths.cloud_adguard, snap->cloud_adguard, 1);
    load(paths.custom_black, snap->custom_block, 2);
    load(paths.custom_white, snap->custom_allow, 3);
    return snap;
}

bool install_default_rules(const std::string& dir) {
    if (!mkdir_p(dir, 0755)) return false;
    auto make = [&](const std::string& path, const std::string& content) {
        if (!file_exists(path)) return write_file(path, content, 0644);
        return true;
    };
    make(path_join(dir, "hosts.txt"),
         "# NFGuard hosts rules\n"
         "# 格式：0.0.0.0 example.com（域名及其子域都会被拦截）\n"
         "0.0.0.0 doubleclick.net\n"
         "0.0.0.0 googlesyndication.com\n"
         "0.0.0.0 googleadservices.com\n"
         "0.0.0.0 adservice.google.com\n"
         "0.0.0.0 pagead2.googlesyndication.com\n"
         "0.0.0.0 analytics.google.com\n"
         "0.0.0.0 app-measurement.com\n"
         "0.0.0.0 ads.youtube.com\n"
         "0.0.0.0 umeng.com\n"
         "0.0.0.0 cnzz.com\n");
    make(path_join(dir, "adguard.txt"),
         "! NFGuard AdGuard 语法规则（Hosts + AdGuard 模式生效）\n"
         "! 支持 ||example.com^、@@||example.com^ 和 hosts 行\n"
         "||doubleclick.net^\n"
         "||googlesyndication.com^\n"
         "||googleadservices.com^\n"
         "||app-measurement.com^\n"
         "||umeng.com^\n"
         "||cnzz.com^\n");
    make(path_join(dir, "custom_black.txt"),
         "# 自定义黑名单：一行一个域名，支持 0.0.0.0 domain\n");
    make(path_join(dir, "custom_white.txt"),
         "# 自定义白名单（最高优先级）：一行一个域名\n");
    return true;
}

}  // namespace ng
