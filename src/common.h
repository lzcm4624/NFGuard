#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <sys/types.h>

namespace ng {

extern std::string g_home;
extern bool g_foreground;

// ---------- time ----------
int64_t now_ms();
std::string now_iso();

// ---------- files ----------
std::string read_file(const std::string& path, size_t max_bytes = 64u * 1024u * 1024u);
bool write_file(const std::string& path, const std::string& data, mode_t mode = 0644);
bool write_file_atomic(const std::string& path, const std::string& data, mode_t mode = 0644);
bool file_exists(const std::string& path);
bool dir_exists(const std::string& path);
bool mkdir_p(const std::string& path, mode_t mode = 0755);
std::string path_join(const std::string& a, const std::string& b);
std::string dirname_of(const std::string& path);
std::string basename_of(const std::string& path);
std::string absolute_path(const std::string& path);

// ---------- strings ----------
std::string trim(const std::string& s);
std::string lower(std::string s);
std::vector<std::string> split(const std::string& s, char sep);
std::vector<std::string> split_lines(const std::string& s);
std::string join(const std::vector<std::string>& v, const std::string& sep);
std::string hex_encode(const uint8_t* data, size_t len);
std::string base64_encode(const std::string& in);
std::string base64_decode(const std::string& in);
std::string revision_hash(const std::string& in);
std::string json_escape(const std::string& s);

// ---------- process ----------
struct ProcResult {
    int code = -1;
    std::string out;
    std::string err;
};

ProcResult run(const std::vector<std::string>& argv, const std::string& input = "",
               int timeout_ms = 15000);
int run_quiet(const std::vector<std::string>& argv);

// ---------- logging ----------
void log_line(const std::string& level, const std::string& msg);
inline void log_info(const std::string& m) { log_line("INFO", m); }
inline void log_warn(const std::string& m) { log_line("WARN", m); }
inline void log_error(const std::string& m) { log_line("ERROR", m); }
inline void log_debug(const std::string& m) { log_line("DEBUG", m); }

std::string log_path();

// 调低本进程的 oom_score_adj（失败静默）。
void set_oom_adj(int adj);

}  // namespace ng
