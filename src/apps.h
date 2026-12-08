#pragma once

#include <string>
#include <vector>

namespace ng {

struct AppInfo {
    std::string pkg;
    int uid = 0;
    bool system = false;
};

std::vector<AppInfo> list_installed_apps(std::string* err = nullptr);

// 第三方应用（装在 data 分区，pm list packages -3）
std::vector<std::string> list_third_party_packages(std::string* err = nullptr);

// 有启动器入口的包（cmd package query-activities --brief ... MAIN/LAUNCHER）
std::vector<std::string> list_launcher_packages(std::string* err = nullptr);

bool resolve_uids(const std::vector<std::string>& packages, std::vector<int>& uids,
                  std::string* err = nullptr);

}  // namespace ng
