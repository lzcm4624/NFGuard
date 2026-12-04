#include "cloud.h"

#include "common.h"
#include "net.h"

#include <fcntl.h>
#include <nlohmann/json.hpp>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <ctime>

using json = nlohmann::json;

namespace ng {

namespace {

std::string meta_path(const std::string& home) { return path_join(home, "cache/update.json"); }
std::string lock_path(const std::string& home) { return path_join(home, "run/update.lock"); }
std::string cloud_hosts_path(const std::string& home) { return path_join(home, "rules/cloud_hosts.txt"); }
std::string cloud_adguard_path(const std::string& home) { return path_join(home, "rules/cloud_adguard.txt"); }

std::string ts_iso(int64_t t) {
    time_t tt = static_cast<time_t>(t);
    struct tm tmv {};
    localtime_r(&tt, &tmv);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return buf;
}

bool looks_like_html(const std::string& body) {
    std::string head = lower(body.substr(0, std::min<size_t>(body.size(), 512)));
    return head.find("<!doctype html") != std::string::npos || head.find("<html") != std::string::npos;
}

int64_t json_i64(const json& j, const char* key, int64_t def = 0) {
    if (!j.contains(key) || !j[key].is_number()) return def;
    return j[key].get<int64_t>();
}

void classify_lines(const std::string& text, std::string& hosts, std::string& adguard,
                    size_t& count) {
    size_t start = 0;
    if (text.size() >= 3 && static_cast<uint8_t>(text[0]) == 0xEF &&
        static_cast<uint8_t>(text[1]) == 0xBB && static_cast<uint8_t>(text[2]) == 0xBF) {
        start = 3;
    }
    while (start < text.size()) {
        size_t nl = text.find('\n', start);
        std::string line = text.substr(start, nl == std::string::npos ? std::string::npos : nl - start);
        if (nl == std::string::npos) start = text.size();
        else start = nl + 1;
        line = trim(line);
        if (line.empty() || line.size() > 8192) continue;
        char c0 = line[0];
        if (c0 == '!' || c0 == '#' || c0 == ';' || c0 == '[') continue;
        if (line.find("##") != std::string::npos || line.find("#@#") != std::string::npos ||
            line.find("#?#") != std::string::npos || line.find("#$#") != std::string::npos) {
            continue;
        }
        bool adg = false;
        if (line.rfind("||", 0) == 0 || line.rfind("|http", 0) == 0 || line.rfind("@@", 0) == 0)
            adg = true;
        else if (line.find('^') != std::string::npos || line.find('$') != std::string::npos)
            adg = true;
        else if (line[0] == '/') adg = true;
        if (adg) {
            adguard += line;
            adguard += '\n';
        } else {
            hosts += line;
            hosts += '\n';
        }
        ++count;
    }
}

bool shell_download(const std::string& url, std::string& body, std::string& err) {
    std::string tmp = path_join(g_home, "cache/.download." + std::to_string(getpid()));
    ::unlink(tmp.c_str());
    std::string ca = path_join(g_home, "cacert.pem");
    std::vector<std::vector<std::string>> cmds;

    auto add = [&](std::vector<std::string> v) { cmds.push_back(std::move(v)); };
    auto add_curl = [&](const std::string& bin) {
        add({bin, "-L", "--fail", "--silent", "--show-error", "--max-time", "180", "-o", tmp, url});
        if (file_exists(ca))
            add({bin, "-L", "--fail", "--silent", "--show-error", "--max-time", "180",
                 "--cacert", ca, "-o", tmp, url});
    };
    if (file_exists("/system/bin/curl")) add_curl("/system/bin/curl");
    add_curl("curl");
    for (const char* bb : {"/data/adb/ksu/bin/busybox", "/data/adb/magisk/busybox",
                           "/data/adb/ap/bin/busybox", "/system/bin/busybox"}) {
        if (file_exists(bb)) add({bb, "wget", "-O", tmp, url});
    }
    add({"wget", "-O", tmp, url});

    err.clear();
    for (const auto& cmd : cmds) {
        ::unlink(tmp.c_str());
        ProcResult r = run(cmd, "", 190000);
        if (r.code == 0 && file_exists(tmp)) {
            std::string data = read_file(tmp, 128u * 1024u * 1024u);
            ::unlink(tmp.c_str());
            if (!data.empty()) {
                body = std::move(data);
                return true;
            }
        }
        if (!r.err.empty()) err = trim(r.err);
        else if (!r.out.empty()) err = trim(r.out);
    }
    ::unlink(tmp.c_str());
    if (err.empty()) err = "系统 curl/wget/busybox 都不可用或下载失败";
    return false;
}

}  // namespace

UpdateOutcome sync_rules(const Config& cfg, const std::string& home, const ProgressFn& progress) {
    UpdateOutcome out;
    auto say = [&](const std::string& s) {
        if (progress) progress(s);
        log_info("规则同步: " + s);
    };

    if (cfg.rule_urls.empty()) {
        out.error = "没有配置规则源";
        return out;
    }
    if (!mkdir_p(path_join(home, "cache"), 0755) || !mkdir_p(path_join(home, "run"), 0755) ||
        !mkdir_p(path_join(home, "rules"), 0755)) {
        out.error = "无法创建数据目录";
        return out;
    }

    int lock_fd = ::open(lock_path(home).c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (lock_fd < 0 || ::flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        if (lock_fd >= 0) ::close(lock_fd);
        out.error = "已有同步任务在运行";
        return out;
    }

    json meta = json::object();
    std::string meta_raw = read_file(meta_path(home), 4u * 1024u * 1024u);
    if (!meta_raw.empty()) {
        json parsed = json::parse(meta_raw, nullptr, false);
        if (!parsed.is_discarded() && parsed.is_object()) meta = parsed;
    }
    if (!meta.contains("sources") || !meta["sources"].is_object()) meta["sources"] = json::object();
    json& sources = meta["sources"];

    std::string hosts;
    std::string adguard;
    hosts += "# NFGuard cloud hosts - auto generated, do not edit\n";
    adguard += "! NFGuard cloud adguard - auto generated, do not edit\n";
    size_t total_lines = 0;
    std::string errors;

    int limit = std::min<int>(static_cast<int>(cfg.rule_urls.size()), 16);
    for (int i = 0; i < limit; ++i) {
        const std::string& group = cfg.rule_urls[i];
        std::vector<std::string> candidates;
        for (const auto& part : split(group, '|')) {
            std::string u = trim(part);
            if (u.rfind("https://", 0) == 0 || u.rfind("http://", 0) == 0)
                candidates.push_back(u);
        }
        if (candidates.empty()) {
            errors += group + ": 不是 http(s) URL\n";
            continue;
        }
        ++out.sources;
        bool group_ok = false;
        std::string group_errors;
        for (const auto& url : candidates) {
            say("下载 " + url);
            FetchOptions opt;
            opt.dns_server = cfg.upstream_dns;
            opt.timeout_sec = 60;
            opt.max_bytes = 128u * 1024u * 1024u;
            opt.follow_redirects = true;
            opt.max_redirects = 5;

            json entry = sources.contains(url) ? sources[url] : json::object();
            if (entry.contains("etag") && entry["etag"].is_string())
                opt.extra_headers.push_back("If-None-Match: " + entry["etag"].get<std::string>());
            if (entry.contains("last_modified") && entry["last_modified"].is_string())
                opt.extra_headers.push_back("If-Modified-Since: " + entry["last_modified"].get<std::string>());

            FetchResult r = http_get(url, opt);
            if (!r.ok && !r.not_modified) {
                say("请求失败，2 秒后重试: " + url);
                sleep(2);
                FetchOptions retry = opt;
                retry.extra_headers.clear();
                retry.timeout_sec = 45;
                r = http_get(url, retry);
            }
            if (r.not_modified && r.ok) {
                say("未变化: " + url);
                ++out.ok_sources;
                group_ok = true;
                break;
            }
            if (!r.ok) {
                say("内置 HTTPS 失败，尝试系统下载器: " + url);
                std::string sb;
                std::string se;
                if (shell_download(url, sb, se)) {
                    r.ok = true;
                    r.http_status = 200;
                    r.body = std::move(sb);
                    r.error.clear();
                    say("系统下载器成功: " + url);
                } else {
                    group_errors += url + ": " + (r.error.empty() ? "下载失败" : r.error) +
                                   "；兜底: " + se + "\n";
                    say("失败: " + url);
                    continue;
                }
            }

            std::string body = r.body;
            if (body.size() > 2 && static_cast<uint8_t>(body[0]) == 0x1F &&
                static_cast<uint8_t>(body[1]) == 0x8B) {
                std::string dec;
                if (!gzip_decompress(body, dec, opt.max_bytes)) {
                    say("gzip 解压失败，重试: " + url);
                    FetchOptions retry = opt;
                    retry.extra_headers.clear();
                    retry.timeout_sec = 90;
                    FetchResult r2 = http_get(url, retry);
                    if (!r2.ok || r2.body.size() < 3 ||
                        static_cast<uint8_t>(r2.body[0]) != 0x1F ||
                        static_cast<uint8_t>(r2.body[1]) != 0x8B ||
                        !gzip_decompress(r2.body, dec, retry.max_bytes)) {
                        group_errors += url + ": gzip 解压失败\n";
                        continue;
                    }
                    body.swap(dec);
                } else {
                    body.swap(dec);
                }
            }
            if (looks_like_html(body)) {
                group_errors += url + ": 返回的是 HTML 而不是规则\n";
                continue;
            }

            size_t before = total_lines;
            classify_lines(body, hosts, adguard, total_lines);
            out.bytes += body.size();
            ++out.ok_sources;
            ++out.changed;
            group_ok = true;
            say("完成 " + url + "，解析 " + std::to_string(total_lines - before) + " 行");

            json ent = json::object();
            ent["time"] = static_cast<int64_t>(time(nullptr));
            ent["size"] = static_cast<int64_t>(body.size());
            if (!r.etag.empty()) ent["etag"] = r.etag;
            if (!r.last_modified.empty()) ent["last_modified"] = r.last_modified;
            sources[url] = ent;
            break;
        }
        if (!group_ok) errors += group + ": 所有地址均失败\n" + group_errors;
    }

    if (out.ok_sources == 0) {
        out.error = errors.empty() ? "所有规则源都失败" : errors;
        meta["last_attempt"] = static_cast<int64_t>(time(nullptr));
        meta["status"] = "error";
        meta["error"] = out.error.substr(0, 2000);
        write_file_atomic(meta_path(home), meta.dump(2), 0644);
        ::flock(lock_fd, LOCK_UN);
        ::close(lock_fd);
        return out;
    }

    bool need_write = out.changed > 0 || !file_exists(cloud_hosts_path(home)) ||
                      !file_exists(cloud_adguard_path(home));
    if (need_write && (!write_file_atomic(cloud_hosts_path(home), hosts, 0644) ||
                       !write_file_atomic(cloud_adguard_path(home), adguard, 0644))) {
        out.error = "写入云端规则文件失败";
        ::flock(lock_fd, LOCK_UN);
        ::close(lock_fd);
        return out;
    }

    out.ok = true;
    out.error = errors;
    out.lines = total_lines;
    out.finished_at = ts_iso(time(nullptr));
    meta["last_update"] = static_cast<int64_t>(time(nullptr));
    meta["last_attempt"] = static_cast<int64_t>(time(nullptr));
    meta["status"] = errors.empty() ? "ok" : "partial";
    meta["error"] = errors.substr(0, 2000);
    meta["rules"] = static_cast<int64_t>(total_lines);
    meta["bytes"] = static_cast<int64_t>(out.bytes);
    write_file_atomic(meta_path(home), meta.dump(2), 0644);

    say("同步完成：源 " + std::to_string(out.ok_sources) + "/" + std::to_string(out.sources) +
        "，规则行 " + std::to_string(total_lines));
    ::flock(lock_fd, LOCK_UN);
    ::close(lock_fd);
    return out;
}

bool update_due(const std::string& home, const Config& cfg) {
    if (!cfg.auto_update) return false;
    std::string raw = read_file(meta_path(home), 1024u * 1024u);
    if (raw.empty()) return true;
    json j = json::parse(raw, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return true;
    int64_t last = json_i64(j, "last_update", 0);
    int64_t attempt = json_i64(j, "last_attempt", 0);
    int64_t now = static_cast<int64_t>(time(nullptr));
    if (attempt > 0 && now - attempt < 30 * 60) return false;  // 失败后 30 分钟内不重试
    std::string status = j.value("status", std::string());
    if (status == "partial" || status == "error") return true;  // 有源失败时尽快重试
    if (last == 0) return true;
    return now - last >= static_cast<int64_t>(cfg.update_hours) * 3600;
}

std::string update_status_str(const std::string& home) {
    std::string raw = read_file(meta_path(home), 1024u * 1024u);
    if (raw.empty()) return {};
    json j = json::parse(raw, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return {};
    return j.value("status", std::string());
}

std::string last_update_iso(const std::string& home) {
    std::string raw = read_file(meta_path(home), 1024u * 1024u);
    if (raw.empty()) return {};
    json j = json::parse(raw, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return {};
    int64_t last = json_i64(j, "last_update", 0);
    return last ? ts_iso(last) : std::string();
}

}  // namespace ng
