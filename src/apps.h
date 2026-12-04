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

bool resolve_uids(const std::vector<std::string>& packages, std::vector<int>& uids,
                  std::string* err = nullptr);

}  // namespace ng
