#include "apps.h"
#include "cloud.h"
#include "common.h"
#include "config.h"
#include "engine.h"
#include "iptables.h"
#include "net.h"
#include "nfqueue.h"
#include "rules.h"

#include <cerrno>
#include <dirent.h>
#include <csignal>
#include <fcntl.h>
#include <nlohmann/json.hpp>
#include <poll.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <set>
#include <cstring>
#include <ctime>
#include <thread>

using json = nlohmann::json;
using ng::Config;

namespace {

constexpr const char* kVersion = "1.3.0";

std::string cfg_path() { return ng::path_join(ng::g_home, "config.json"); }
std::string state_path() { return ng::path_join(ng::g_home, "run/state.json"); }
std::string pid_path() { return ng::path_join(ng::g_home, "run/nfguard.pid"); }
std::string counts_path() { return ng::path_join(ng::g_home, "cache/counts.json"); }
std::string watchdog_pid_path() { return ng::path_join(ng::g_home, "run/watchdog.pid"); }
std::string watchdog_log_path() { return ng::path_join(ng::g_home, "log/watchdog.log"); }
std::string last_exit_path() { return ng::path_join(ng::g_home, "run/last_exit.json"); }
int64_t g_engine_started_ms = 0;  // 看门狗侧记录的上次启动时间，用于计算运行时长

const char* signal_name(int sig) {
    switch (sig) {
        case SIGTERM: return "SIGTERM";
        case SIGINT: return "SIGINT";
        case SIGKILL: return "SIGKILL";
        case SIGSEGV: return "SIGSEGV";
        case SIGABRT: return "SIGABRT";
        case SIGBUS: return "SIGBUS";
        case SIGILL: return "SIGILL";
        case SIGFPE: return "SIGFPE";
        case SIGHUP: return "SIGHUP";
        case SIGQUIT: return "SIGQUIT";
        default: return "SIG";
    }
}

// 引擎上次退出的原因。由看门狗（唯一能拿到 wait 状态的一方）在引擎停止写入，
// 引擎启动时清空，这样运行中不会显示过期记录。
json read_last_exit() {
    std::string raw = ng::read_file(last_exit_path(), 8u * 1024u);
    if (raw.empty()) return json();
    json j = json::parse(raw, nullptr, false);
    return (j.is_discarded() || !j.is_object()) ? json() : j;
}

void record_last_exit(const json& j) {
    ng::mkdir_p(ng::path_join(ng::g_home, "run"), 0755);
    ng::write_file_atomic(last_exit_path(), j.dump(2) + "\n", 0644);
}

ng::RulePaths all_rule_paths() {
    return ng::RulePaths {
        ng::path_join(ng::g_home, "rules/hosts.txt"),
        ng::path_join(ng::g_home, "rules/adguard.txt"),
        ng::path_join(ng::g_home, "rules/custom_black.txt"),
        ng::path_join(ng::g_home, "rules/custom_white.txt"),
        ng::path_join(ng::g_home, "rules/cloud_hosts.txt"),
        ng::path_join(ng::g_home, "rules/cloud_adguard.txt"),
    };
}

json read_counts_cache() {
    std::string raw = ng::read_file(counts_path(), 256u * 1024u);
    json j = json::parse(raw, nullptr, false);
    return (j.is_discarded() || !j.is_object()) ? json::object() : j;
}

void write_counts_cache() {
    Config cfg = ng::load_config(cfg_path());
    auto snap = ng::load_rules(all_rule_paths(), cfg.mode);
    json j;
    j["mode"] = cfg.mode;
    j["black"] = snap->black_count();
    j["white"] = snap->white_count();
    j["skipped"] = snap->skipped;
    j["time"] = ng::now_iso();
    ng::mkdir_p(ng::path_join(ng::g_home, "cache"), 0755);
    ng::write_file_atomic(counts_path(), j.dump(2), 0644);
}

void print_json(const json& j) { printf("%s\n", j.dump().c_str()); fflush(stdout); }

int read_pid() {
    std::string s = ng::read_file(pid_path(), 64);
    if (s.empty()) return 0;
    return atoi(ng::trim(s).c_str());
}

int read_watchdog_pid() {
    std::string s = ng::read_file(watchdog_pid_path(), 64);
    if (s.empty()) return 0;
    return atoi(ng::trim(s).c_str());
}

bool pid_alive(int pid) {
    if (pid <= 0 || ::kill(pid, 0) != 0) return false;
    // 看门狗拉起的引擎退出后会短暂成为僵尸；不把僵尸当成“仍在运行”。
    {
        std::string stat = ng::read_file("/proc/" + std::to_string(pid) + "/stat", 1024);
        if (!stat.empty()) {
            auto rp = stat.rfind(')');
            if (rp != std::string::npos && rp + 2 < stat.size() && stat[rp + 2] == 'Z') {
                return false;
            }
        }
    }
    std::string cmd = ng::read_file("/proc/" + std::to_string(pid) + "/cmdline", 4096);
    if (!cmd.empty() && cmd.find("nfguard") == std::string::npos) return false;
    return true;
}

json load_state() {
    std::string text = ng::read_file(state_path(), 256 * 1024);
    if (text.empty()) return json::object();
    json j = json::parse(text, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return json::object();
    return j;
}

// package:/data/app/xxx/base.apk=com.foo → (com.foo, /data/app/xxx/base.apk)
std::pair<std::string, std::string> parse_package_line(const std::string& line) {
    if (line.rfind("package:", 0) != 0) return {};
    std::string rest = line.substr(8);
    size_t eq = rest.rfind('=');
    if (eq == std::string::npos) return {};
    std::string apk = ng::trim(rest.substr(0, eq));
    std::string pkg = ng::trim(rest.substr(eq + 1));
    if (apk.rfind("package:", 0) == 0) apk = apk.substr(8);
    return {pkg, apk};
}

std::string exe_dir() {
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return std::string();
    std::string p(buf, static_cast<size_t>(n));
    size_t pos = p.rfind('/');
    return pos == std::string::npos ? std::string() : p.substr(0, pos);
}

std::string aapt_path() {
    if (const char* e = std::getenv("NFGUARD_AAPT")) return e;
    std::string d = exe_dir();
    if (!d.empty()) {
        std::string p = d + "/aapt";
        if (ng::file_exists(p)) return p;
    }
    return "aapt";
}

// aapt dump badging 的输出里挑中文名，其次英文名。
void take_badging_label(const std::string& line, std::string& zhcn, std::string& zh, std::string& def) {
    size_t pos = line.find(":'");
    if (pos == std::string::npos) return;
    std::string key = line.substr(0, pos);
    std::string val = line.substr(pos + 2);
    if (!val.empty() && val.back() == '\'') val.pop_back();
    if (val.empty()) return;
    if (key == "application-label-zh-CN" || key == "application-label-zh-rCN") zhcn = val;
    else if (key == "application-label-zh" || key == "application-label-zh-rHK" ||
             key == "application-label-zh-rTW") { if (zh.empty()) zh = val; }
    else if (key == "application-label") def = val;
}

// ------------------- 应用枚举：直接扫 APK，不依赖 pm -------------------
// 很多机型上在模块的 root shell 里 pm 拉不到列表（SELinux / cmd 不可用），
// 这时第三方/系统就会分错。改成扫目录 + aapt 读清单，结果缓存在 cache/apps.json。

struct AppEntry {
    std::string pkg;
    std::string label;
    std::string apk;
    bool third = false;
    bool launcher = false;
    bool in_sys = false;  // 在系统目录里也有一份（被更新过的系统应用就是这样）
};

struct ScanDirSpec {
    const char* dir;
    bool third;
    int depth;
    bool base_only;
};

const ScanDirSpec kScanDirs[] = {
    {"/data/app", true, 4, true},
    {"/system/app", false, 3, false},
    {"/system/priv-app", false, 3, false},
    {"/product/app", false, 3, false},
    {"/product/priv-app", false, 3, false},
    {"/system_ext/app", false, 3, false},
    {"/system_ext/priv-app", false, 3, false},
    {"/vendor/app", false, 3, false},
    {"/odm/app", false, 3, false},
    {"/odm/priv-app", false, 3, false},
};

std::string apps_cache_path() { return ng::path_join(ng::g_home, "cache/apps.json"); }

void walk_apks(const std::string& dir, int depth, bool base_only, std::vector<std::string>& out) {
    DIR* d = ::opendir(dir.c_str());
    if (!d) return;
    struct dirent* e = nullptr;
    while ((e = ::readdir(d)) != nullptr) {
        std::string name = e->d_name;
        if (name == "." || name == "..") continue;
        std::string path = dir + "/" + name;
        struct stat st {};
        if (::stat(path.c_str(), &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (depth > 0) walk_apks(path, depth - 1, base_only, out);
        } else if (S_ISREG(st.st_mode)) {
            if (name.size() > 4 && name.compare(name.size() - 4, 4, ".apk") == 0) {
                if (!base_only || name == "base.apk") out.push_back(path);
            }
        }
    }
    ::closedir(d);
}

bool parse_badging(const std::string& out, std::string& pkg, std::string& label, bool& launcher) {
    std::string zhcn, zh, def;
    for (auto& line : ng::split_lines(out)) {
        if (line.rfind("package: name='", 0) == 0) {
            size_t s = 15;
            size_t e = line.find('\'', s);
            if (e != std::string::npos) pkg = line.substr(s, e - s);
        } else if (line.rfind("launchable-activity:", 0) == 0) {
            launcher = true;
        } else if (line.rfind("application-label", 0) == 0) {
            take_badging_label(line, zhcn, zh, def);
        }
    }
    label = !zhcn.empty() ? zhcn : (!zh.empty() ? zh : def);
    return !pkg.empty();
}

json apps_json(const std::vector<AppEntry>& apps) {
    json arr = json::array();
    for (const auto& a : apps) {
        json j;
        j["pkg"] = a.pkg;
        j["label"] = a.label;
        j["third"] = a.third;
        j["launcher"] = a.launcher;
        arr.push_back(j);
    }
    return arr;
}

std::vector<AppEntry> read_apps_cache() {
    std::vector<AppEntry> out;
    std::string raw = ng::read_file(apps_cache_path(), 8u * 1024u * 1024u);
    if (raw.empty()) return out;
    json j = json::parse(raw, nullptr, false);
    if (!j.is_object() || !j.contains("apps") || !j["apps"].is_array()) return out;
    int64_t at = j.value("at", static_cast<int64_t>(0));
    if (::time(nullptr) - at > 12 * 3600) return out;  // 12 小时后重扫
    for (const auto& it : j["apps"]) {
        AppEntry a;
        a.pkg = it.value("pkg", std::string());
        a.label = it.value("label", std::string());
        a.third = it.value("third", false);
        a.launcher = it.value("launcher", false);
        if (!a.pkg.empty()) out.push_back(a);
    }
    return out;
}

void write_apps_cache(const std::vector<AppEntry>& apps) {
    json j;
    j["at"] = static_cast<int64_t>(::time(nullptr));
    j["apps"] = apps_json(apps);
    ng::mkdir_p(ng::path_join(ng::g_home, "cache"), 0755);
    ng::write_file_atomic(apps_cache_path(), j.dump() + "\n", 0644);
}

std::vector<AppEntry> scan_apps(bool force) {
    if (!force) {
        auto cached = read_apps_cache();
        if (!cached.empty()) return cached;
    }
    std::vector<std::pair<std::string, bool>> apks;  // path, third
    if (const char* f = std::getenv("NFGUARD_SCAN_APKS")) {
        for (auto& line : ng::split_lines(ng::read_file(f, 8u * 1024u * 1024u))) {
            size_t tab = line.find('\t');
            if (tab == std::string::npos) continue;
            apks.emplace_back(ng::trim(line.substr(0, tab)), line.substr(tab + 1) == "1");
        }
    } else {
        for (const auto& spec : kScanDirs) {
            std::vector<std::string> found;
            walk_apks(spec.dir, spec.depth, spec.base_only, found);
            for (auto& p : found) apks.emplace_back(p, spec.third);
        }
    }

    const std::string aapt = aapt_path();
    std::vector<AppEntry> apps;
    std::mutex mu;
    std::atomic<size_t> next{0};
    std::atomic<int> aapt_fail{0};
    auto worker = [&]() {
        for (;;) {
            size_t i = next.fetch_add(1);
            if (i >= apks.size()) return;
            ng::ProcResult r = ng::run({aapt, "dump", "badging", apks[i].first}, "", 5000);
            std::string pkg, label;
            bool launcher = false;
            if (r.code != 0 || !parse_badging(r.out, pkg, label, launcher)) {
                aapt_fail.fetch_add(1);
                continue;
            }
            std::lock_guard<std::mutex> lock(mu);
            bool merged = false;
            for (auto& a : apps) {
                if (a.pkg != pkg) continue;
                merged = true;
                a.third = a.third || apks[i].second;
                a.in_sys = a.in_sys || !apks[i].second;
                a.launcher = a.launcher || launcher;
                if (a.label.empty()) a.label = label;
                break;
            }
            if (!merged) {
                AppEntry a;
                a.pkg = pkg;
                a.label = label;
                a.apk = apks[i].first;
                a.third = apks[i].second;
                a.in_sys = !apks[i].second;
                a.launcher = launcher;
                apps.push_back(std::move(a));
            }
        }
    };
    std::vector<std::thread> pool;
    int threads = 8;
    for (int i = 0; i < threads; ++i) pool.emplace_back(worker);
    for (auto& t : pool) t.join();
    // 被系统更新过的预装应用在 /data/app 里也有一份拷贝，不能因此算第三方：
    // 只要它在系统目录里出现过，就仍然算系统应用。
    for (auto& a : apps) a.third = !a.in_sys;
    std::sort(apps.begin(), apps.end(), [](const AppEntry& a, const AppEntry& b) { return a.pkg < b.pkg; });
    if (!apps.empty()) write_apps_cache(apps);
    return apps;
}

int apps_labels(bool force) {
    std::vector<AppEntry> apps = scan_apps(force);
    json labels = json::object();
    int failed = 0;
    for (const auto& a : apps) {
        if (!a.label.empty() && a.label != a.pkg) labels[a.pkg] = a.label;
        else ++failed;
    }
    json out;
    out["ok"] = !apps.empty();
    out["total"] = static_cast<int>(apps.size());
    out["labeled"] = static_cast<int>(labels.size());
    out["failed"] = failed;
    out["aapt_ok"] = apps.empty() ? 0 : 1;
    out["aapt"] = aapt_path();
    out["labels"] = labels;
    if (apps.empty()) out["error"] = "没有扫到任何 APK（检查 " + std::string(kScanDirs[0].dir) + " 是否可读）";
    print_json(out);
    return apps.empty() ? 1 : 0;
}

int version_code_of(const std::string& raw) {
    std::string s = raw;
    while (!s.empty() && (s[0] == 'v' || s[0] == 'V' || s[0] == ' ')) s.erase(s.begin());
    int a = 0, b = 0, c = 0;
    if (std::sscanf(s.c_str(), "%d.%d.%d", &a, &b, &c) >= 2) return a * 100 + b * 10 + c;
    return 0;
}

bool fetch_json(const std::string& url, json& out, std::string& err) {
    ng::FetchOptions opt;
    opt.timeout_sec = 15;
    opt.max_bytes = 256u * 1024u;
    opt.user_agent = std::string("NFGuard/") + kVersion;
    opt.extra_headers.push_back("Accept: application/vnd.github+json");
    ng::FetchResult r = ng::http_get(url, opt);
    if (!r.ok) {
        err = r.error.empty() ? ("HTTP " + std::to_string(r.http_status)) : r.error;
        return false;
    }
    json j = json::parse(r.body, nullptr, false);
    if (j.is_discarded()) {
        err = "返回内容不是 JSON";
        return false;
    }
    out = j;
    return true;
}

// 从 GitHub 的最新 release 拿版本；失败再退回 jsDelivr 上的 update.json。
int check_update(bool force) {
    ng::mkdir_p(ng::path_join(ng::g_home, "cache"), 0755);
    const std::string cpath = ng::path_join(ng::g_home, "cache/latest.json");
    json cache;
    {
        std::string raw = ng::read_file(cpath, 64u * 1024u);
        if (!raw.empty()) cache = json::parse(raw, nullptr, false);
        if (!cache.is_object()) cache = json();
    }
    const int64_t now = static_cast<int64_t>(::time(nullptr));
    const int64_t ttl = 6 * 3600;
    if (!force && cache.contains("checked_at") && cache.contains("latest") &&
        now - cache["checked_at"].get<int64_t>() < ttl) {
        json out = cache;
        out["current"] = kVersion;
        out["update_available"] = version_code_of(out["latest"]) > version_code_of(kVersion);
        out["cached"] = true;
        print_json(out);
        return 0;
    }

    json got;
    std::string err;
    bool ok = false;
    {
        json j;
        if (fetch_json("https://api.github.com/repos/lzcm4624/NFGuard/releases/latest", j, err) &&
            j.contains("tag_name") && j["tag_name"].is_string()) {
            got["latest"] = j["tag_name"].get<std::string>();
            got["url"] = j.value("html_url", std::string());
            got["source"] = "github";
            if (j.contains("assets") && j["assets"].is_array()) {
                for (const auto& a : j["assets"]) {
                    std::string name = a.value("name", std::string());
                    if (name.size() > 4 && name.compare(name.size() - 4, 4, ".zip") == 0 &&
                        name.rfind("NFGuard-v", 0) == 0) {
                        got["zip"] = a.value("browser_download_url", std::string());
                        break;
                    }
                }
            }
            ok = true;
        }
    }
    if (!ok) {
        json j;
        if (fetch_json("https://cdn.jsdelivr.net/gh/lzcm4624/NFGuard@main/update.json", j, err) &&
            j.contains("version")) {
            got["latest"] = j.value("version", std::string());
            got["url"] = j.value("zipUrl", std::string());
            got["zip"] = j.value("zipUrl", std::string());
            got["source"] = "jsdelivr";
            ok = true;
        }
    }
    if (!ok) {
        json out = cache.is_object() ? cache : json::object();
        out["current"] = kVersion;
        out["ok"] = false;
        out["error"] = err;
        out["update_available"] = out.contains("latest") &&
            version_code_of(out["latest"]) > version_code_of(kVersion);
        out["stale"] = out.contains("checked_at");
        print_json(out);
        return 1;
    }
    got["checked_at"] = now;
    got["current"] = kVersion;
    got["ok"] = true;
    got["update_available"] = version_code_of(got["latest"]) > version_code_of(kVersion);
    ng::write_file_atomic(cpath, got.dump(2) + "\n", 0644);
    print_json(got);
    return 0;
}

json status_json() {
    json j = load_state();
    Config cfg = ng::load_config(cfg_path());
    int pid = read_pid();
    bool alive = pid_alive(pid);
    j["mode"] = cfg.mode;
    j["scope"] = cfg.scope;
    j["block_quic"] = cfg.block_quic;
    j["dev_mode"] = cfg.dev;
    if (!j.contains("rules_black")) j["rules_black"] = 0;
    if (!j.contains("rules_white")) j["rules_white"] = 0;
    if (!j.contains("hits")) j["hits"] = 0;
    if (!j.contains("blocked")) j["blocked"] = 0;
    j["running"] = alive;
    j["pid"] = alive ? pid : 0;
    {
        int wpid = read_watchdog_pid();
        bool wd = pid_alive(wpid);
        j["watchdog"] = wd;
        j["watchdog_pid"] = wd ? wpid : 0;
    }
    {
        json le = read_last_exit();
        if (!le.is_null()) j["last_exit"] = le;
    }
    if (!alive) {
        j["iptables_active"] = false;
        if (j.value("runtime", std::string()) != "error") j["runtime"] = "stopped";
        {
            json c = read_counts_cache();
            if (c.value("mode", -1) == cfg.mode) {
                j["rules_black"] = c.value("black", 0);
                j["rules_white"] = c.value("white", 0);
            }
        }
        j["last_update"] = ng::last_update_iso(ng::g_home);
        std::string us = ng::update_status_str(ng::g_home);
        if (!us.empty()) j["update_status"] = us;
    }
    j["version"] = kVersion;
    return j;
}

bool ensure_layout() {
    if (!ng::mkdir_p(ng::g_home, 0755)) return false;
    if (!ng::mkdir_p(ng::path_join(ng::g_home, "rules"), 0755)) return false;
    if (!ng::mkdir_p(ng::path_join(ng::g_home, "log"), 0755)) return false;
    if (!ng::mkdir_p(ng::path_join(ng::g_home, "run"), 0755)) return false;
    if (!ng::mkdir_p(ng::path_join(ng::g_home, "cache"), 0755)) return false;
    if (!ng::file_exists(cfg_path())) {
        if (!ng::write_file(cfg_path(), ng::default_config_json(), 0644)) return false;
    }
    ng::install_default_rules(ng::path_join(ng::g_home, "rules"));
    return true;
}

std::string exe_path() {
    char buf[4096];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return buf;
}

int start_engine(bool quiet, bool detach = true);
int do_start(bool quiet);
int start_watchdog(bool quiet);
int do_stop(bool quiet, bool manual);
int stop_watchdog();

std::string update_pid_path() { return ng::path_join(ng::g_home, "run/update.pid"); }
std::string update_busy_path() { return ng::path_join(ng::g_home, "run/update.busy"); }
std::string update_result_path() { return ng::path_join(ng::g_home, "run/update.result.json"); }

int read_update_pid() {
    std::string s = ng::read_file(update_pid_path(), 64);
    return s.empty() ? 0 : atoi(ng::trim(s).c_str());
}

int do_update_bg() {
    if (!ensure_layout()) {
        print_json({{"status", "error"}, {"error", "无法创建数据目录"}});
        return 2;
    }
    int existing = read_update_pid();
    if (ng::file_exists(update_busy_path()) && pid_alive(existing)) {
        print_json({{"status", "busy"}, {"pid", existing}});
        return 0;
    }
    ::unlink(update_result_path().c_str());
    ::unlink(update_pid_path().c_str());
    ng::write_file(update_busy_path(), std::to_string(ng::now_ms()) + "\n", 0644);

    pid_t child = fork();
    if (child < 0) {
        ::unlink(update_busy_path().c_str());
        print_json({{"status", "error"}, {"error", "fork 失败"}});
        return 2;
    }
    if (child == 0) {
        setsid();
        ng::write_file(update_pid_path(), std::to_string(getpid()) + "\n", 0644);
        int logfd = ::open(ng::path_join(ng::g_home, "log/update.log").c_str(),
                           O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            if (logfd > STDERR_FILENO) ::close(logfd);
        }
        int nullfd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nullfd >= 0) {
            dup2(nullfd, STDIN_FILENO);
            if (nullfd > STDIN_FILENO) ::close(nullfd);
        }
        Config cfg = ng::load_config(cfg_path());
        auto progress = [](const std::string& line) {
            printf("%s %s\n", ng::now_iso().c_str(), line.c_str());
            fflush(stdout);
        };
        ng::UpdateOutcome r = ng::sync_rules(cfg, ng::g_home, progress);
        if (r.ok) {
            int engine_pid = read_pid();
            if (pid_alive(engine_pid)) ::kill(engine_pid, SIGHUP);
        }
        json j;
        j["status"] = r.ok ? "ok" : "error";
        j["ok"] = r.ok;
        j["sources"] = r.sources;
        j["ok_sources"] = r.ok_sources;
        j["changed"] = r.changed;
        j["lines"] = r.lines;
        j["bytes"] = r.bytes;
        j["error"] = r.error;
        j["last_update"] = ng::last_update_iso(ng::g_home);
        j["finished_at"] = ng::now_iso();
        ng::write_file_atomic(update_result_path(), j.dump(2) + "\n", 0644);
        if (r.ok) write_counts_cache();
        ::unlink(update_pid_path().c_str());
        ::unlink(update_busy_path().c_str());
        _exit(r.ok ? 0 : 1);
    }
    print_json({{"status", "started"}, {"pid", static_cast<int>(child)}});
    return 0;
}

int do_update_status() {
    json j = json::object();
    bool has_result = false;
    std::string raw = ng::read_file(update_result_path(), 1024u * 1024u);
    if (!raw.empty()) {
        json parsed = json::parse(raw, nullptr, false);
        if (!parsed.is_discarded() && parsed.is_object()) {
            j = parsed;
            has_result = true;
        }
    }
    int pid = read_update_pid();
    bool alive = pid_alive(pid);
    bool busy = alive || ng::file_exists(update_busy_path());
    if (busy && !alive && !has_result) {
        struct stat st {};
        if (::stat(update_busy_path().c_str(), &st) == 0 &&
            time(nullptr) - st.st_mtime > 60) {
            ::unlink(update_busy_path().c_str());
            busy = false;
        }
    }
    j["busy"] = busy;
    j["pid"] = busy ? pid : 0;
    j["last_update"] = ng::last_update_iso(ng::g_home);
    if (!j.contains("ok")) j["ok"] = false;
    if (!j.contains("status")) j["status"] = busy ? "running" : (has_result ? "done" : "idle");
    print_json(j);
    return 0;
}

void watchdog_log(const std::string& msg) {
    std::string dir = ng::path_join(ng::g_home, "log");
    ng::mkdir_p(dir, 0755);
    std::string path = watchdog_log_path();
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0 && st.st_size > 1024 * 1024) {
        ::rename(path.c_str(), (path + ".1").c_str());
    }
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    std::string line = ng::now_iso() + " " + msg + "\n";
    (void)::write(fd, line.data(), line.size());
    ::close(fd);
}

int stop_watchdog() {
    int wpid = read_watchdog_pid();
    if (wpid > 0 && pid_alive(wpid)) {
        // 看门狗是 session leader，引擎如果是它拉起的会在同一进程组；
        // 先杀整个组，避免 stop 瞬间引擎还没写入 pid 时漏杀。
        (void)::kill(-wpid, SIGTERM);
        (void)::kill(wpid, SIGTERM);
        for (int i = 0; i < 30 && pid_alive(wpid); ++i) ::usleep(100 * 1000);
        (void)::kill(-wpid, SIGKILL);
        (void)::kill(wpid, SIGKILL);
        ::usleep(100 * 1000);
    }
    ::unlink(watchdog_pid_path().c_str());
    return 0;
}

int do_stop(bool quiet, bool manual) {
    ng::mkdir_p(ng::path_join(ng::g_home, "run"), 0755);
    stop_watchdog();
    int pid = read_pid();
    if (pid_alive(pid)) {
        ::kill(pid, SIGTERM);
        for (int i = 0; i < 80; ++i) {
            if (!pid_alive(pid)) break;
            usleep(100 * 1000);
        }
        if (pid_alive(pid)) {
            ::kill(pid, SIGKILL);
            usleep(200 * 1000);
        }
    }
    ng::Firewall fw;
    fw.remove();
    ::unlink(pid_path().c_str());
    json st = load_state();
    st["running"] = false;
    st["iptables_active"] = false;
    st["runtime"] = "stopped";
    st["pid"] = 0;
    // 引擎启动时会清空这条记录；它只在“引擎确实被停掉”之后才可见。
    if (manual) {
        json le;
        le["at"] = ng::now_iso();
        le["reason"] = "manual";
        le["by"] = "user";
        le["hint"] = "由 --stop 停止（手动或模块脚本调用）";
        record_last_exit(le);
        st["last_exit"] = le;
    }
    ng::write_file_atomic(state_path(), st.dump(2) + "\n", 0644);
    if (!quiet) print_json({{"status", "stopped"}, {"ok", true}});
    return 0;
}

int start_engine(bool quiet, bool detach) {
    int pid = read_pid();
    if (pid_alive(pid)) return 0;
    if (!ensure_layout()) {
        if (!quiet) print_json({{"status", "error"}, {"error", "无法创建数据目录"}});
        return 2;
    }

    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        if (!quiet) print_json({{"status", "error"}, {"error", "pipe 失败"}});
        return 2;
    }
    pid_t child = fork();
    if (child < 0) {
        ::close(pfd[0]);
        ::close(pfd[1]);
        if (!quiet) print_json({{"status", "error"}, {"error", "fork 失败"}});
        return 2;
    }
    if (child == 0) {
        ::close(pfd[0]);
        if (detach) setsid();
        ng::set_oom_adj(-1000);  // 尽量别被系统内存回收顺手杀掉
        int logfd = ::open(ng::log_path().c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            if (logfd > STDERR_FILENO) ::close(logfd);
        }
        int nullfd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nullfd >= 0) {
            dup2(nullfd, STDIN_FILENO);
            if (nullfd > STDIN_FILENO) ::close(nullfd);
        }
        Config cfg = ng::load_config(cfg_path());
        ng::Engine engine(cfg, ng::g_home, pfd[1]);
        _exit(engine.run());
    }

    ::close(pfd[1]);
    struct pollfd pfd_s {pfd[0], POLLIN, 0};
    int pr = poll(&pfd_s, 1, 20000);
    char c = 0;
    ssize_t n = 0;
    if (pr > 0) n = ::read(pfd[0], &c, 1);
    ::close(pfd[0]);

    if (n == 1 && c == 'R') {
        g_engine_started_ms = ng::now_ms();
        return 0;
    }
    // 拿真实的退出码（5=iptables 失败、6=NFQUEUE 失败、7=内核不支持按应用），
    // 只报一个笼统的 3 会把现场掩盖掉。
    int status = 0;
    int rc = 3;
    for (int i = 0; i < 10; ++i) {
        pid_t w = ::waitpid(child, &status, WNOHANG);
        if (w == child) {
            if (WIFEXITED(status) && WEXITSTATUS(status) != 0) rc = WEXITSTATUS(status);
            else if (WIFSIGNALED(status)) rc = 128 + WTERMSIG(status);
            break;
        }
        if (w < 0) break;
        ::usleep(100 * 1000);
    }
    if (!quiet) {
        json e = {{"status", "error"}, {"error", "引擎启动失败，请查看日志"}};
        e["code"] = rc;
        e["log"] = ng::log_path();
        print_json(e);
    }
    return rc;
}

volatile sig_atomic_t g_watchdog_stop = 0;
void watchdog_signal(int) { g_watchdog_stop = 1; }

// 引擎子进程的结束状态：只有看门狗拿得到，用来解释“自己停止运行”。
void record_child_exit(pid_t pid, int status) {
    json j;
    j["at"] = ng::now_iso();
    j["pid"] = static_cast<int>(pid);
    j["by"] = "watchdog";
    if (g_engine_started_ms > 0) {
        j["uptime_s"] = static_cast<int>((ng::now_ms() - g_engine_started_ms) / 1000);
    }
    std::string log;
    if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        j["reason"] = "signal";
        j["signal"] = sig;
        j["signal_name"] = signal_name(sig);
        switch (sig) {
            case SIGKILL:
                j["hint"] = "被系统强杀：内存回收、后台限制或临时 Root 失效";
                break;
            case SIGSEGV:
            case SIGBUS:
            case SIGABRT:
            case SIGILL:
            case SIGFPE:
                j["hint"] = "引擎崩溃，细节见日志里的 crash.log";
                break;
            case SIGTERM:
            case SIGINT:
                j["hint"] = "收到停止信号：用户停止、模块升级或其它脚本";
                break;
            default: break;
        }
        log = std::string("引擎异常退出：") + signal_name(sig) + "(" + std::to_string(sig) + ")";
    } else {
        int code = WEXITSTATUS(status);
        j["reason"] = "exit";
        j["code"] = code;
        if (code != 0) j["hint"] = "引擎启动阶段退出，错误码 " + std::to_string(code);
        log = "引擎退出：code=" + std::to_string(code);
    }
    if (j.contains("hint")) log += " · " + j["hint"].get<std::string>();
    watchdog_log("[watchdog] " + log);
    // 如果已经有新引擎在跑（退出发生在重启窗口内），只记日志，不写 last_exit，
    // 免得界面在运行中显示一条过期的退出记录。
    if (!pid_alive(read_pid())) record_last_exit(j);
    else {
        json prev = load_state();
        prev["last_exit"] = j;
        ng::write_file_atomic(state_path(), prev.dump(2) + "\n", 0644);
    }
}

int watchdog_loop() {
    watchdog_log("[watchdog] 启动");
    int backoff = 5;
    while (!g_watchdog_stop) {
        // 引擎是看门狗的子进程，崩溃后会留下僵尸；先回收（并记录原因），否则 pid_alive 会误判。
        int st = 0;
        pid_t reaped = 0;
        while ((reaped = ::waitpid(-1, &st, WNOHANG)) > 0) record_child_exit(reaped, st);
        int pid = read_pid();
        if (pid_alive(pid)) {
            backoff = 5;
            for (int i = 0; i < 10 && !g_watchdog_stop; ++i) ::sleep(1);
            continue;
        }
        if (g_watchdog_stop) break;
        watchdog_log("[watchdog] 引擎未运行，尝试重启");
        int rc = start_engine(true, false);
        if (rc == 0) {
            watchdog_log("[watchdog] 引擎已重启");
            backoff = 5;
        } else {
            watchdog_log("[watchdog] 重启失败 rc=" + std::to_string(rc) + "，" +
                         std::to_string(backoff) + " 秒后重试");
            for (int i = 0; i < backoff && !g_watchdog_stop; ++i) ::sleep(1);
            backoff = std::min(backoff * 2, 60);
        }
    }
    watchdog_log("[watchdog] 停止");
    return 0;
}

int start_watchdog(bool quiet) {
    (void)quiet;
    int wpid = read_watchdog_pid();
    if (pid_alive(wpid)) return 0;
    std::string run = ng::path_join(ng::g_home, "run");
    if (!ng::mkdir_p(run, 0755)) return 1;
    ::unlink(watchdog_pid_path().c_str());

    pid_t child = fork();
    if (child < 0) {
        watchdog_log("[watchdog] fork 失败");
        return 1;
    }
    if (child == 0) {
        setsid();
        ng::set_oom_adj(-1000);
        int logfd = ::open(watchdog_log_path().c_str(),
                           O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (logfd < 0) logfd = ::open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            if (logfd > STDERR_FILENO) ::close(logfd);
        }
        int nullfd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (nullfd >= 0) {
            dup2(nullfd, STDIN_FILENO);
            if (nullfd > STDIN_FILENO) ::close(nullfd);
        }
        ::signal(SIGTERM, watchdog_signal);
        ::signal(SIGINT, watchdog_signal);
        ::signal(SIGHUP, SIG_IGN);
        ng::write_file(watchdog_pid_path(), std::to_string(getpid()) + "\n", 0644);
        int rc = watchdog_loop();
        ::unlink(watchdog_pid_path().c_str());
        _exit(rc);
    }
    ng::write_file(watchdog_pid_path(), std::to_string(child) + "\n", 0644);
    return 0;
}

int do_start(bool quiet) {
    int rc = start_engine(quiet);
    int wrc = start_watchdog(quiet);
    if (rc != 0) {
        // 启动失败也把看门狗拉起来：开机阶段 root / iptables 没就绪很常见，
        // 让看门狗按退避继续尝试，比停在“已停止”等人来点要好。
        if (!quiet) {
            json e = {{"status", "error"}, {"error", "引擎启动失败，看门狗会继续重试"}};
            e["watchdog"] = wrc == 0;
            print_json(e);
        }
        return rc;
    }
    if (!quiet) {
        json st = status_json();
        st["status"] = "started";
        if (wrc != 0) st["watchdog_error"] = "看门狗启动失败";
        print_json(st);
    }
    return 0;
}

std::string list_revision(const std::vector<std::string>& pkgs) {
    return ng::revision_hash(ng::join(pkgs, "\n"));
}

json apps_list(const std::string& scope) {
    Config cfg = ng::load_config(cfg_path());
    std::vector<std::string> pkgs;
    json out;
    if (scope == "global") {
        pkgs = cfg.allow_apps;
    } else if (scope == "apps") {
        pkgs = cfg.block_apps;
    } else {
        // 直接按扫描结果分：third=装在 /data/app，launcher=有桌面入口。
        auto apps = scan_apps(false);
        for (const auto& a : apps) {
            if (scope == "user") {
                if (!a.third) continue;
            } else if (!a.third && !a.launcher) {
                continue;
            }
            pkgs.push_back(a.pkg);
        }
        if (pkgs.empty()) {
            // 扫描失败时退回 pm / packages.list，至少别让列表空着
            std::string err;
            auto third = ng::list_third_party_packages(&err);
            auto launcher = ng::list_launcher_packages(&err);
            std::set<std::string> set;
            if (scope == "user") {
                set.insert(third.begin(), third.end());
            } else {
                set.insert(launcher.begin(), launcher.end());
                set.insert(third.begin(), third.end());
            }
            if (set.empty()) {
                for (const auto& a : ng::list_installed_apps(&err)) set.insert(a.pkg);
            }
            for (const auto& p : set) pkgs.push_back(p);
        }
    }
    std::sort(pkgs.begin(), pkgs.end());
    pkgs.erase(std::unique(pkgs.begin(), pkgs.end()), pkgs.end());
    out["status"] = "listed";
    out["scope"] = scope;
    out["packages"] = pkgs;
    out["revision"] = list_revision(pkgs);
    return out;
}

bool valid_pkg(const std::string& s) {
    if (s.empty() || s.size() > 255) return false;
    bool dot = false;
    for (char c : s) {
        if (c == '.') { dot = true; continue; }
        if (!(isalnum(static_cast<unsigned char>(c)) || c == '_')) return false;
    }
    return dot;
}

int apps_apply(const std::string& scope, const std::string& revision, const std::string& b64) {
    Config cfg = ng::load_config(cfg_path());
    std::vector<std::string>& target = (scope == "apps") ? cfg.block_apps : cfg.allow_apps;
    std::string current = list_revision(target);
    if (!revision.empty() && revision != current) {
        print_json({{"status", "failed"}, {"reason", "list_changed"}});
        return 1;
    }
    std::string data = ng::base64_decode(b64);
    std::vector<std::string> pkgs;
    for (auto& line : ng::split_lines(data)) {
        if (line.empty()) continue;
        if (line.rfind("apps-v1", 0) == 0) continue;
        if (!valid_pkg(line)) {
            print_json({{"status", "failed"}, {"reason", "invalid_package"}, {"package", line}});
            return 1;
        }
        pkgs.push_back(line);
    }
    std::sort(pkgs.begin(), pkgs.end());
    pkgs.erase(std::unique(pkgs.begin(), pkgs.end()), pkgs.end());
    target = pkgs;
    if (!ng::save_config(cfg, cfg_path())) {
        print_json({{"status", "failed"}, {"reason", "config_write"}});
        return 1;
    }
    bool was_running = pid_alive(read_pid());
    if (was_running) {
        do_stop(true, false);
        int rc = do_start(true);
        if (rc != 0) {
            print_json({{"status", "saved"}, {"scope", scope},
                        {"revision", list_revision(target)}, {"warning", "restart_failed"}});
            return 0;
        }
    }
    print_json({{"status", "applied"}, {"scope", scope}, {"revision", list_revision(target)}});
    return 0;
}

void print_usage() {
    printf(
        "NFGuard %s\n"
        "用法:\n"
        "  nfguard --install\n"
        "  nfguard --start | --stop | --restart\n"
        "  nfguard --run                 # 前台运行，便于调试\n"
        "  nfguard --status\n"
        "  nfguard --reload              # 重新加载规则\n"
        "  nfguard --mode 1|2            # 1=Hosts 2=Hosts+AdGuard\n"
        "  nfguard --scope global|apps\n"
        "  nfguard --quic on|off\n"
        "  nfguard --dev on|off\n"
        "  nfguard --apps-list global|apps|installed|user\n"
        "  nfguard --apps-apply global|apps <revision> <base64>\n"
        "  nfguard --check\n"
        "  nfguard --version\n",
        kVersion);
}

}  // namespace

int main(int argc, char** argv) {
    const char* env_home = getenv("NFGUARD_HOME");
    ng::g_home = env_home && *env_home ? env_home : "/data/adb/nfguard";
    // Android 的 /system 只读，iptables 默认锁文件 /system/etc/xtables.lock 无法创建。
    // 把锁文件改到可写数据目录，否则 -w 会直接失败。
    {
        std::string lock = ng::path_join(ng::g_home, "run/xtables.lock");
        setenv("XTABLES_LOCKFILE", lock.c_str(), 1);
    }

    if (argc < 2) {
        print_usage();
        return 1;
    }
    std::string cmd = argv[1];

    if (cmd == "--apps-labels") {
        bool force = false;
        for (int i = 2; i < argc; ++i) force = force || std::strcmp(argv[i], "--force") == 0;
        return apps_labels(force);
    }
    if (cmd == "--check-update") {
        bool force = false;
        for (int i = 2; i < argc; ++i) force = force || std::strcmp(argv[i], "--force") == 0;
        return check_update(force);
    }
    if (cmd == "--version" || cmd == "-v") {
        printf("%s\n", kVersion);
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        print_usage();
        return 0;
    }
    if (cmd == "--install") {
        bool ok = ensure_layout();
        std::string exe = exe_path();
        if (!exe.empty()) ::chmod(exe.c_str(), 0755);
        // 从模块目录补充默认规则
        std::string mod_root = ng::dirname_of(ng::dirname_of(exe));
        std::string src = ng::path_join(mod_root, "rules/hosts.txt");
        std::string dst = ng::path_join(ng::g_home, "rules/hosts.txt");
        if (ng::file_exists(src) && !ng::file_exists(dst)) {
            ng::write_file(dst, ng::read_file(src, 8u * 1024u * 1024u), 0644);
        }
        std::string ca_src = ng::path_join(mod_root, "etc/cacert.pem");
        std::string ca_dst = ng::path_join(ng::g_home, "cacert.pem");
        if (ng::file_exists(ca_src) && !ng::file_exists(ca_dst)) {
            ng::write_file(ca_dst, ng::read_file(ca_src, 4u * 1024u * 1024u), 0644);
        }
        if (ok) write_counts_cache();
        print_json({{"status", ok ? "installed" : "error"}, {"home", ng::g_home}});
        return ok ? 0 : 2;
    }
    if (cmd == "--start") return do_start(false);
    if (cmd == "--stop") return do_stop(false, true);
    if (cmd == "--restart") {
        do_stop(true, false);
        return do_start(false);
    }
    if (cmd == "--run") {
        ng::g_foreground = true;
        if (!ensure_layout()) {
            ng::log_error("无法创建数据目录");
            return 2;
        }
        Config cfg = ng::load_config(cfg_path());
        ng::Engine engine(cfg, ng::g_home);
        return engine.run();
    }
    if (cmd == "--status" || cmd == "--status-fast") {
        json st = status_json();
        if (!st.contains("last_update") || st["last_update"].get<std::string>().empty())
            st["last_update"] = ng::last_update_iso(ng::g_home);
        print_json(st);
        return 0;
    }
    if (cmd == "--reload") {
        int pid = read_pid();
        if (!pid_alive(pid)) {
            print_json({{"status", "error"}, {"error", "not running"}});
            return 1;
        }
        ::kill(pid, SIGHUP);
        print_json({{"status", "reloading"}});
        return 0;
    }
    if (cmd == "--update-bg") return do_update_bg();
    if (cmd == "--update-status") return do_update_status();
    if (cmd == "--update") {
        Config cfg = ng::load_config(cfg_path());
        std::string ulog;
        auto progress = [&](const std::string& line) {
            std::string l = ng::now_iso() + " " + line + "\n";
            ulog += l;
            printf("%s", l.c_str());
            fflush(stdout);
        };
        ng::UpdateOutcome r = ng::sync_rules(cfg, ng::g_home, progress);
        bool was_running = pid_alive(read_pid());
        if (r.ok && was_running) ::kill(read_pid(), SIGHUP);
        json j;
        j["status"] = !r.ok ? "error" : (r.error.empty() ? "ok" : "partial");
        j["ok"] = r.ok;
        j["sources"] = r.sources;
        j["ok_sources"] = r.ok_sources;
        j["changed"] = r.changed;
        j["lines"] = r.lines;
        j["bytes"] = r.bytes;
        j["error"] = r.error;
        j["last_update"] = ng::last_update_iso(ng::g_home);
        std::string js = j.dump();
        ulog += js + "\n";
        ng::mkdir_p(ng::path_join(ng::g_home, "log"), 0755);
        ng::write_file_atomic(ng::path_join(ng::g_home, "log/update.log"), ulog, 0644);
        if (r.ok) write_counts_cache();
        print_json(j);
        return r.ok ? 0 : 1;
    }
    if (cmd == "--config-get") {
        Config cfg = ng::load_config(cfg_path());
        json j = json::parse(ng::config_json(cfg), nullptr, false);
        if (j.is_discarded()) j = json::object();
        print_json(j);
        return 0;
    }
    if (cmd == "--config-set") {
        if (argc < 3) {
            print_json({{"status", "error"}, {"error", "缺少 base64 配置"}});
            return 1;
        }
        std::string data = ng::base64_decode(argv[2]);
        json in = json::parse(data, nullptr, false);
        if (in.is_discarded() || !in.is_object()) {
            print_json({{"status", "error"}, {"error", "配置不是合法 JSON"}});
            return 1;
        }
        Config cfg = ng::load_config(cfg_path());
        if (in.contains("mode")) {
            int v = in.value("mode", cfg.mode);
            if (v == 1 || v == 2) cfg.mode = v;
        }
        if (in.contains("scope")) {
            int v = in.value("scope", cfg.scope);
            if (v == 1 || v == 2) cfg.scope = v;
        }
        if (in.contains("block_quic")) cfg.block_quic = in.value("block_quic", cfg.block_quic);
        if (in.contains("block_dns")) cfg.block_dns = in.value("block_dns", cfg.block_dns);
        if (in.contains("dev")) cfg.dev = in.value("dev", cfg.dev);
        if (in.contains("ipv6")) cfg.ipv6 = in.value("ipv6", cfg.ipv6);
        if (in.contains("queue_maxlen"))
            cfg.queue_maxlen = std::max(64, std::min(65535, in.value("queue_maxlen", cfg.queue_maxlen)));
        if (in.contains("queue_base"))
            cfg.queue_base = std::max(0, std::min(60000, in.value("queue_base", cfg.queue_base)));
        if (in.contains("upstream_dns") && in["upstream_dns"].is_string())
            cfg.upstream_dns = ng::trim(in["upstream_dns"].get<std::string>());
        if (in.contains("auto_update")) cfg.auto_update = in.value("auto_update", cfg.auto_update);
        if (in.contains("update_hours"))
            cfg.update_hours = std::max(1, std::min(168, in.value("update_hours", cfg.update_hours)));
        if (in.contains("rule_urls") && in["rule_urls"].is_array()) {
            std::vector<std::string> urls;
            for (const auto& v : in["rule_urls"]) {
                if (!v.is_string()) continue;
                std::string u = ng::trim(v.get<std::string>());
                if (u.rfind("https://", 0) != 0 && u.rfind("http://", 0) != 0) continue;
                if (u.size() > 2048) continue;
                if (urls.size() < 16) urls.push_back(u);
            }
            cfg.rule_urls = urls;
        }
        if (!ng::save_config(cfg, cfg_path())) {
            print_json({{"status", "error"}, {"error", "写入配置失败"}});
            return 1;
        }
        bool was = pid_alive(read_pid());
        if (was) {
            do_stop(true, false);
            do_start(true);
        }
        write_counts_cache();
        json st = status_json();
        st["status"] = "ok";
        print_json(st);
        return 0;
    }
    if (cmd == "--rules-get") {
        if (argc < 3) {
            print_json({{"status", "error"}, {"error", "缺少 black/white"}});
            return 1;
        }
        std::string kind = argv[2];
        std::string path = kind == "white" ? ng::path_join(ng::g_home, "rules/custom_white.txt")
                                           : ng::path_join(ng::g_home, "rules/custom_black.txt");
        print_json({{"status", "ok"}, {"kind", kind}, {"content", ng::read_file(path, 4u * 1024u * 1024u)}});
        return 0;
    }
    if (cmd == "--rules-set") {
        if (argc < 4) {
            print_json({{"status", "error"}, {"error", "参数不足"}});
            return 1;
        }
        std::string kind = argv[2];
        std::string data = ng::base64_decode(argv[3]);
        if (data.size() > 4u * 1024u * 1024u) {
            print_json({{"status", "error"}, {"error", "规则文件太大"}});
            return 1;
        }
        if (data.find('\0') != std::string::npos) {
            print_json({{"status", "error"}, {"error", "规则包含非法字符"}});
            return 1;
        }
        if (!data.empty() && data.back() != '\n') data.push_back('\n');
        std::string path = kind == "white" ? ng::path_join(ng::g_home, "rules/custom_white.txt")
                                           : ng::path_join(ng::g_home, "rules/custom_black.txt");
        if (!ng::write_file_atomic(path, data, 0644)) {
            print_json({{"status", "error"}, {"error", "写入失败"}});
            return 1;
        }
        int pid = read_pid();
        if (pid_alive(pid)) ::kill(pid, SIGHUP);
        write_counts_cache();
        print_json({{"status", "ok"}, {"kind", kind}});
        return 0;
    }
    if (cmd == "--fetch") {
        if (argc < 3) {
            print_json({{"status", "error"}, {"error", "缺少 URL"}});
            return 1;
        }
        Config cfg = ng::load_config(cfg_path());
        ng::FetchOptions opt;
        opt.dns_server = cfg.upstream_dns;
        ng::FetchResult r = ng::http_get(argv[2], opt);
        json j;
        j["status"] = !r.ok ? "error" : (r.error.empty() ? "ok" : "partial");
        j["http_status"] = r.http_status;
        j["bytes"] = r.body.size();
        j["error"] = r.error;
        j["final_url"] = r.final_url;
        j["head"] = r.body.substr(0, std::min<size_t>(r.body.size(), 300));
        print_json(j);
        return r.ok ? 0 : 1;
    }
    if (cmd == "--diagnose" || cmd == "--selftest") {
        ng::mkdir_p(ng::path_join(ng::g_home, "run"), 0755);
        json d;
        d["version"] = kVersion;
        d["uid"] = static_cast<int>(geteuid());
        struct utsname u {};
        if (uname(&u) == 0) {
            d["kernel"] = std::string(u.release) + " " + u.machine;
        }
        std::string ipt = ng::file_exists("/system/bin/iptables") ? "/system/bin/iptables" : "iptables";
        ng::ProcResult r = ng::run({ipt, "-w", "5", "-L", "-n"}, "", 10000);
        d["iptables_ok"] = (r.code == 0);
        if (r.code != 0) d["iptables_error"] = ng::trim(r.err).substr(0, 300);
        std::string ipt6 = ng::file_exists("/system/bin/ip6tables") ? "/system/bin/ip6tables" : "ip6tables";
        ng::ProcResult r6 = ng::run({ipt6, "-w", "5", "-L", "-n"}, "", 10000);
        d["ip6tables_ok"] = (r6.code == 0);
        bool running = pid_alive(read_pid());
        d["running"] = running;
        {
            int wpid = read_watchdog_pid();
            d["watchdog"] = pid_alive(wpid);
            d["watchdog_pid"] = pid_alive(wpid) ? wpid : 0;
        }
        if (running) {
            d["note"] = "引擎运行中，停止后再诊断 NFQUEUE 队列";
            d["nfqueue0"] = nullptr;
            d["nfqueue1"] = nullptr;
            d["nfqueue_uid"] = nullptr;
        } else {
            Config cfg0 = ng::load_config(cfg_path());
            int base = cfg0.queue_base;
            d["queue_base"] = base;
            ng::NfQueue q;
            bool q0 = q.open(static_cast<uint16_t>(base), 1024, false);
            d["nfqueue0"] = q0;
            if (!q0) d["nfqueue0_error"] = q.last_error();
            q.close();
            bool q1 = q.open(static_cast<uint16_t>(base + 1), 1024, false);
            d["nfqueue1"] = q1;
            if (!q1) d["nfqueue1_error"] = q.last_error();
            q.close();
            bool q1u = q.open(static_cast<uint16_t>(base + 1), 1024, true);
            d["nfqueue_uid"] = q1u && q.uid_gid_supported();
            if (!q1u) d["nfqueue_uid_error"] = q.last_error();
            q.close();
        }
        Config cfg = ng::load_config(cfg_path());
        d["mode"] = cfg.mode;
        d["scope"] = cfg.scope;
        d["home"] = ng::g_home;
        d["yhosts_installed"] = ng::dir_exists("/data/adb/modules/YH_hosts");
        {
            ng::ProcResult ps = ng::run({"/system/bin/ps", "-A", "-o", "PID,NAME"}, "", 5000);
            std::string hits;
            for (const auto& line : ng::split_lines(ps.out)) {
                if (line.find("nfguard") != std::string::npos ||
                    line.find("YH_hosts") != std::string::npos) {
                    if (!hits.empty()) hits += " | ";
                    hits += ng::trim(line);
                }
            }
            d["processes"] = hits;
        }
        {
            std::string ipt = ng::file_exists("/system/bin/iptables") ? "/system/bin/iptables" : "iptables";
            ng::ProcResult fw = ng::run({ipt, "-w", "5", "-S"}, "", 5000);
            int n = 0;
            size_t pos = 0;
            while ((pos = fw.out.find("NFQUEUE", pos)) != std::string::npos) {
                ++n;
                pos += 7;
            }
            d["nfqueue_rules"] = n;
            d["yhosts_chain"] = fw.out.find("YH_HOSTS_OUT") != std::string::npos;
            ng::ProcResult fwm = ng::run({ipt, "-w", "5", "-t", "mangle", "-S"}, "", 5000);
            d["mangle_yhosts_chain"] = fwm.out.find("YH_HOSTS_OUT") != std::string::npos;
        }
        if ((d.contains("nfqueue0") && !d["nfqueue0"].is_null() && !d["nfqueue0"].get<bool>()) ||
            (d.contains("nfqueue1") && !d["nfqueue1"].is_null() && !d["nfqueue1"].get<bool>())) {
            std::string err;
            if (d.contains("nfqueue0_error") && d["nfqueue0_error"].is_string())
                err = d["nfqueue0_error"].get<std::string>();
            if (err.find("EBUSY") != std::string::npos ||
                err.find("busy") != std::string::npos || err.find("占用") != std::string::npos)
                d["hint"] = "队列被占用：先停用/卸载 YH Hosts 或其他 NFQUEUE 模块，重启后再试。";
            else if (err.find("Permission") != std::string::npos ||
                     err.find("permission") != std::string::npos ||
                     err.find("Operation not permitted") != std::string::npos)
                d["hint"] = "权限被拒：Root 域可能缺少 CAP_NET_ADMIN 或被 SELinux 拦截 netlink_netfilter_socket。";
            else if (err.find("Protocol") != std::string::npos ||
                     err.find("No such") != std::string::npos ||
                     err.find("not supported") != std::string::npos)
                d["hint"] = "内核不支持 NFQUEUE（nfnetlink_queue / xt_NFQUEUE），当前内核无法使用这个方案。";
            else
                d["hint"] = "队列绑定失败，请查看 nfqueue0_error / nfqueue1_error 和运行日志。";
        }
        print_json(d);
        bool ok = d["iptables_ok"].get<bool>();
        if (!d["nfqueue0"].is_null()) ok = ok && d["nfqueue0"].get<bool>();
        return ok ? 0 : 1;
    }
    if (cmd == "--match") {
        if (argc < 3) {
            print_json({{"status", "error"}, {"error", "缺少域名"}});
            return 1;
        }
        Config cfg = ng::load_config(cfg_path());
        ng::RulePaths paths {
            ng::path_join(ng::g_home, "rules/hosts.txt"),
            ng::path_join(ng::g_home, "rules/adguard.txt"),
            ng::path_join(ng::g_home, "rules/custom_black.txt"),
            ng::path_join(ng::g_home, "rules/custom_white.txt"),
            ng::path_join(ng::g_home, "rules/cloud_hosts.txt"),
            ng::path_join(ng::g_home, "rules/cloud_adguard.txt"),
        };
        auto snap = ng::load_rules(paths, cfg.mode);
        std::string d;
        bool valid = ng::normalize_domain(argv[2], d);
        auto v = valid ? snap->evaluate(d) : ng::RuleVerdict::None;
        const char* name = v == ng::RuleVerdict::Block ? "block"
                          : v == ng::RuleVerdict::Allow ? "allow" : "none";
        print_json({{"status", "ok"}, {"domain", d}, {"verdict", name},
                    {"mode", cfg.mode}, {"black", snap->black_count()},
                    {"white", snap->white_count()}});
        return 0;
    }
    if (cmd == "--check") {
        Config cfg = ng::load_config(cfg_path());
        ng::RulePaths paths {
            ng::path_join(ng::g_home, "rules/hosts.txt"),
            ng::path_join(ng::g_home, "rules/adguard.txt"),
            ng::path_join(ng::g_home, "rules/custom_black.txt"),
            ng::path_join(ng::g_home, "rules/custom_white.txt"),
            ng::path_join(ng::g_home, "rules/cloud_hosts.txt"),
            ng::path_join(ng::g_home, "rules/cloud_adguard.txt"),
        };
        auto snap = ng::load_rules(paths, cfg.mode);
        write_counts_cache();
        print_json({{"status", "ok"},
                    {"mode", cfg.mode},
                    {"black", snap->black_count()},
                    {"white", snap->white_count()},
                    {"skipped", snap->skipped},
                    {"files", snap->files_loaded}});
        return 0;
    }
    if (cmd == "--mode" || cmd == "--quic" || cmd == "--dev" || cmd == "--scope") {
        if (argc < 3) {
            print_json({{"status", "error"}, {"error", "缺少参数"}});
            return 1;
        }
        Config cfg = ng::load_config(cfg_path());
        std::string v = argv[2];
        if (cmd == "--mode") {
            if (v != "1" && v != "2") {
                print_json({{"status", "error"}, {"error", "mode 必须是 1 或 2"}});
                return 1;
            }
            cfg.mode = v == "1" ? 1 : 2;
        } else if (cmd == "--quic") {
            cfg.block_quic = (v == "on" || v == "1" || v == "true");
        } else if (cmd == "--dev") {
            cfg.dev = (v == "on" || v == "1" || v == "true");
        } else {
            if (v == "global" || v == "1") cfg.scope = 1;
            else if (v == "apps" || v == "2") cfg.scope = 2;
            else {
                print_json({{"status", "error"}, {"error", "scope 必须是 global 或 apps"}});
                return 1;
            }
        }
        if (!ng::save_config(cfg, cfg_path())) {
            print_json({{"status", "error"}, {"error", "写入配置失败"}});
            return 1;
        }
        bool was = pid_alive(read_pid());
        if (was) {
            do_stop(true, false);
            do_start(true);
        }
        write_counts_cache();
        json st = status_json();
        st["status"] = "ok";
        print_json(st);
        return 0;
    }
    if (cmd == "--apps-list") {
        if (argc < 3) {
            print_json({{"status", "error"}, {"error", "缺少 scope"}});
            return 1;
        }
        print_json(apps_list(argv[2]));
        return 0;
    }
    if (cmd == "--apps-apply") {
        if (argc < 5) {
            print_json({{"status", "error"}, {"error", "参数不足"}});
            return 1;
        }
        return apps_apply(argv[2], argv[3], argv[4]);
    }

    print_usage();
    return 1;
}
