#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace ng {

enum class RuleVerdict { None, Allow, Block };

struct SvHash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept {
        uint64_t h = 1469598103934665603ULL;
        for (unsigned char c : s) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        return static_cast<size_t>(h);
    }
    size_t operator()(const std::string& s) const noexcept { return (*this)(std::string_view(s)); }
};

struct SvEqual {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};

using DomainSet = std::unordered_set<std::string, SvHash, SvEqual>;

struct RuleSet {
    DomainSet block;
    DomainSet allow;
    size_t parsed = 0;
    size_t skipped = 0;

    void add(std::string_view domain, bool is_allow);
    RuleVerdict check(std::string_view domain) const;
    size_t count() const { return block.size() + allow.size(); }
};

struct RuleSnapshot {
    RuleSet hosts;
    RuleSet adguard;
    RuleSet cloud_hosts;
    RuleSet cloud_adguard;
    RuleSet custom_block;
    RuleSet custom_allow;
    int mode = 1;
    size_t files_loaded = 0;
    size_t skipped = 0;

    RuleVerdict evaluate(std::string_view domain) const;
    size_t black_count() const;
    size_t white_count() const;
};

struct RulePaths {
    std::string hosts;
    std::string adguard;
    std::string custom_black;
    std::string custom_white;
    std::string cloud_hosts;
    std::string cloud_adguard;
};

class RuleManager {
  public:
    RuleManager() = default;
    void set(std::shared_ptr<const RuleSnapshot> snap);
    std::shared_ptr<const RuleSnapshot> get() const;

  private:
    mutable std::shared_mutex mu_;
    std::shared_ptr<const RuleSnapshot> snap_;
};

std::shared_ptr<RuleSnapshot> load_rules(const RulePaths& paths, int mode);
bool install_default_rules(const std::string& dir);

// exposed for tests
bool normalize_domain(std::string_view in, std::string& out);
RuleVerdict check_set(const DomainSet& block, const DomainSet& allow, std::string_view domain);

}  // namespace ng
