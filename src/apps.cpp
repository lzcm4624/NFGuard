#include "apps.h"

#include "common.h"

#include <algorithm>
#include <cstdlib>
#include <map>

namespace ng {

namespace {

bool parse_packages_list(const std::string& text, std::vector<AppInfo>& out) {
    bool any = false;
    for (const auto& line : split_lines(text)) {
        if (line.empty()) continue;
        std::vector<std::string> f;
        size_t start = 0;
        while (start < line.size()) {
            size_t sp = line.find_first_of(" \t", start);
            if (sp == std::string::npos) {
                f.push_back(line.substr(start));
                break;
            }
            f.push_back(line.substr(start, sp - start));
            start = sp + 1;
            while (start < line.size() && (line[start] == ' ' || line[start] == '\t')) ++start;
        }
        if (f.size() < 2) continue;
        char* end = nullptr;
        long uid = strtol(f[1].c_str(), &end, 10);
        if (!end || *end != '\0' || uid <= 0) continue;
        AppInfo a;
        a.pkg = f[0];
        a.uid = static_cast<int>(uid);
        a.system = a.uid < 10000;
        out.push_back(std::move(a));
        any = true;
    }
    return any;
}

bool parse_pm_output(const std::string& text, std::vector<AppInfo>& out) {
    bool any = false;
    for (const auto& line : split_lines(text)) {
        if (line.rfind("package:", 0) != 0) continue;
        std::string pkg;
        int uid = 0;
        size_t sp = line.find_first_of(" \t");
        pkg = line.substr(8, sp == std::string::npos ? std::string::npos : sp - 8);
        size_t u = line.find("uid:");
        if (u != std::string::npos) {
            uid = atoi(line.c_str() + u + 4);
        }
        if (pkg.empty() || uid <= 0) continue;
        AppInfo a;
        a.pkg = pkg;
        a.uid = uid;
        a.system = uid < 10000;
        out.push_back(std::move(a));
        any = true;
    }
    return any;
}

}  // namespace

std::vector<AppInfo> list_installed_apps(std::string* err) {
    std::vector<AppInfo> out;

    const char* fixture = getenv("NFGUARD_PACKAGES_FILE");
    std::string path = fixture && *fixture ? fixture : "/data/system/packages.list";
    std::string text = read_file(path, 32u * 1024u * 1024u);
    if (!text.empty() && parse_packages_list(text, out)) {
        std::sort(out.begin(), out.end(), [](const AppInfo& a, const AppInfo& b) { return a.pkg < b.pkg; });
        return out;
    }

    out.clear();
    std::vector<std::string> argv = {"/system/bin/pm", "list", "packages", "-U"};
    if (!file_exists("/system/bin/pm")) argv[0] = "pm";
    ProcResult r = run(argv, "", 30000);
    if (parse_pm_output(r.out, out)) {
        std::sort(out.begin(), out.end(), [](const AppInfo& a, const AppInfo& b) { return a.pkg < b.pkg; });
        return out;
    }
    if (err) *err = "无法读取应用列表（packages.list 与 pm 均失败）";
    return {};
}

namespace {

std::vector<std::string> run_package_list(const std::vector<std::string>& argv, std::string* err) {
    std::vector<std::string> out;
    ProcResult r = run(argv, "", 30000);
    for (const auto& line : split_lines(r.out)) {
        if (line.rfind("package:", 0) != 0) continue;
        std::string pkg = trim(line.substr(8));
        if (!pkg.empty()) out.push_back(pkg);
    }
    if (out.empty() && err && !r.err.empty()) *err = trim(r.err);
    return out;
}

std::string system_tool(const char* name) {
    std::string p = std::string("/system/bin/") + name;
    return file_exists(p) ? p : std::string(name);
}

}  // namespace

std::vector<std::string> list_third_party_packages(std::string* err) {
    std::vector<std::string> v = run_package_list({system_tool("pm"), "list", "packages", "-3"}, err);
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    return v;
}

std::vector<std::string> list_launcher_packages(std::string* err) {
    std::vector<std::string> out;
    ProcResult r = run({system_tool("cmd"), "package", "query-activities", "--brief",
                        "-a", "android.intent.action.MAIN",
                        "-c", "android.intent.category.LAUNCHER"},
                       "", 30000);
    for (const auto& raw : split_lines(r.out)) {
        size_t slash = raw.find('/');
        if (slash == std::string::npos) continue;
        std::string pkg = trim(raw.substr(0, slash));
        if (pkg.find('.') == std::string::npos) continue;
        out.push_back(pkg);
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    if (out.empty() && err && !r.err.empty()) *err = trim(r.err);
    return out;
}

bool resolve_uids(const std::vector<std::string>& packages, std::vector<int>& uids,
                  std::string* err) {
    std::map<std::string, int> map;
    std::string e;
    for (const auto& a : list_installed_apps(&e)) map[a.pkg] = a.uid;
    if (map.empty()) {
        if (err) *err = e.empty() ? "应用列表为空" : e;
        return false;
    }
    std::vector<std::string> missing;
    for (const auto& p : packages) {
        auto it = map.find(p);
        if (it == map.end()) {
            missing.push_back(p);
        } else {
            uids.push_back(it->second);
        }
    }
    std::sort(uids.begin(), uids.end());
    uids.erase(std::unique(uids.begin(), uids.end()), uids.end());
    if (!missing.empty() && err) {
        *err = "未找到 UID: ";
        for (size_t i = 0; i < missing.size() && i < 8; ++i) {
            if (i) *err += ",";
            *err += missing[i];
        }
    }
    return !uids.empty();
}

}  // namespace ng
