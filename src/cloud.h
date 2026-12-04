#pragma once

#include "config.h"

#include <functional>
#include <string>

namespace ng {

struct UpdateOutcome {
    bool ok = false;
    int sources = 0;
    int ok_sources = 0;
    int changed = 0;
    size_t bytes = 0;
    size_t lines = 0;
    std::string error;
    std::string finished_at;
};

using ProgressFn = std::function<void(const std::string&)>;

UpdateOutcome sync_rules(const Config& cfg, const std::string& home, const ProgressFn& progress);

bool update_due(const std::string& home, const Config& cfg);

std::string last_update_iso(const std::string& home);
std::string update_status_str(const std::string& home);

}  // namespace ng
