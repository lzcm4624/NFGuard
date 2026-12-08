#include "common.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace ng {

std::string g_home = "/data/adb/nfguard";
bool g_foreground = false;

int64_t now_ms() {
    struct timespec ts {};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

std::string now_iso() {
    time_t t = time(nullptr);
    struct tm tmv {};
    localtime_r(&t, &tmv);
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tmv);
    return buf;
}

std::string read_file(const std::string& path, size_t max_bytes) {
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string out;
    char buf[65536];
    size_t total = 0;
    while (total < max_bytes) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
        total += static_cast<size_t>(n);
    }
    ::close(fd);
    return out;
}

bool write_file(const std::string& path, const std::string& data, mode_t mode) {
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    size_t off = 0;
    bool ok = true;
    while (off < data.size()) {
        ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n <= 0) {
            ok = false;
            break;
        }
        off += static_cast<size_t>(n);
    }
    ::fsync(fd);
    ::close(fd);
    return ok;
}

bool write_file_atomic(const std::string& path, const std::string& data, mode_t mode) {
    std::string tmp = path + ".tmp." + std::to_string(getpid());
    if (!write_file(tmp, data, mode)) {
        ::unlink(tmp.c_str());
        return false;
    }
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

bool file_exists(const std::string& path) {
    struct stat st {};
    return ::stat(path.c_str(), &st) == 0;
}

bool dir_exists(const std::string& path) {
    struct stat st {};
    return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

bool mkdir_p(const std::string& path, mode_t mode) {
    if (path.empty()) return false;
    if (dir_exists(path)) return true;
    std::string cur;
    size_t i = 0;
    if (path[0] == '/') {
        cur = "/";
        i = 1;
    }
    while (i <= path.size()) {
        size_t slash = path.find('/', i);
        std::string part = path.substr(i, slash == std::string::npos ? std::string::npos : slash - i);
        if (!part.empty()) {
            if (cur.size() > 1 && cur.back() != '/') cur += '/';
            cur += part;
            if (::mkdir(cur.c_str(), mode) != 0 && errno != EEXIST) return false;
        }
        if (slash == std::string::npos) break;
        i = slash + 1;
    }
    return dir_exists(path);
}

std::string path_join(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    if (b.empty()) return a;
    if (a.back() == '/') return a + b;
    return a + "/" + b;
}

std::string dirname_of(const std::string& path) {
    size_t p = path.find_last_of('/');
    if (p == std::string::npos) return ".";
    if (p == 0) return "/";
    return path.substr(0, p);
}

std::string basename_of(const std::string& path) {
    size_t p = path.find_last_of('/');
    return p == std::string::npos ? path : path.substr(p + 1);
}

std::string absolute_path(const std::string& path) {
    if (!path.empty() && path[0] == '/') return path;
    char cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) return path;
    return path_join(cwd, path);
}

std::string trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

std::string lower(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= s.size()) {
        size_t p = s.find(sep, start);
        if (p == std::string::npos) {
            out.push_back(s.substr(start));
            break;
        }
        out.push_back(s.substr(start, p - start));
        start = p + 1;
    }
    return out;
}

std::vector<std::string> split_lines(const std::string& s) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start < s.size()) {
        size_t p = s.find('\n', start);
        std::string line = s.substr(start, p == std::string::npos ? std::string::npos : p - start);
        out.push_back(trim(line));
        if (p == std::string::npos) break;
        start = p + 1;
    }
    return out;
}

std::string join(const std::vector<std::string>& v, const std::string& sep) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) out += sep;
        out += v[i];
    }
    return out;
}

std::string hex_encode(const uint8_t* data, size_t len) {
    static const char* h = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(h[data[i] >> 4]);
        out.push_back(h[data[i] & 0xF]);
    }
    return out;
}

static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const std::string& in) {
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        uint32_t v = (static_cast<uint8_t>(in[i]) << 16) |
                     (static_cast<uint8_t>(in[i + 1]) << 8) |
                     static_cast<uint8_t>(in[i + 2]);
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back(kB64[(v >> 6) & 63]);
        out.push_back(kB64[v & 63]);
    }
    if (i < in.size()) {
        uint32_t v = static_cast<uint8_t>(in[i]) << 16;
        bool two = i + 1 < in.size();
        if (two) v |= static_cast<uint8_t>(in[i + 1]) << 8;
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back(two ? kB64[(v >> 6) & 63] : '=');
        out.push_back('=');
    }
    return out;
}

std::string base64_decode(const std::string& in) {
    int rev[256];
    for (int i = 0; i < 256; ++i) rev[i] = -1;
    for (int i = 0; i < 64; ++i) rev[static_cast<uint8_t>(kB64[i])] = i;
    rev[static_cast<uint8_t>('-')] = 62;
    rev[static_cast<uint8_t>('_')] = 63;
    std::string out;
    int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (c == '=' || rev[c] < 0) continue;
        val = (val << 6) | rev[c];
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((val >> bits) & 0xFF));
            bits -= 8;
        }
    }
    return out;
}

std::string revision_hash(const std::string& in) {
    uint64_t a = 1469598103934665603ULL;
    uint64_t b = 1469598103934665603ULL;
    for (unsigned char c : in) {
        a ^= c;
        a *= 1099511628211ULL;
        b = (b ^ (c + 0x9e)) * 1099511628211ULL;
    }
    char buf[80];
    snprintf(buf, sizeof(buf), "%016llx%016llx%016llx%016llx",
             static_cast<unsigned long long>(a), static_cast<unsigned long long>(b),
             static_cast<unsigned long long>(a ^ (b << 1)), static_cast<unsigned long long>(b ^ (a >> 1)));
    return buf;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof(b), "\\u%04x", c);
                    out += b;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

ProcResult run(const std::vector<std::string>& argv, const std::string& input, int timeout_ms) {
    ProcResult res;
    if (argv.empty()) return res;

    int out_pipe[2], err_pipe[2], in_pipe[2];
    if (pipe2(out_pipe, O_CLOEXEC) != 0) return res;
    if (pipe2(err_pipe, O_CLOEXEC) != 0) {
        close(out_pipe[0]); close(out_pipe[1]);
        return res;
    }
    if (pipe2(in_pipe, O_CLOEXEC) != 0) {
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        return res;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        close(in_pipe[0]); close(in_pipe[1]);
        return res;
    }
    if (pid == 0) {
        dup2(in_pipe[0], STDIN_FILENO);
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        execvp(cargv[0], cargv.data());
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);
    close(in_pipe[0]);

    fcntl(out_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(err_pipe[0], F_SETFL, O_NONBLOCK);
    fcntl(in_pipe[1], F_SETFL, O_NONBLOCK);

    size_t in_off = 0;
    while (in_off < input.size()) {
        ssize_t w = write(in_pipe[1], input.data() + in_off, input.size() - in_off);
        if (w > 0) {
            in_off += static_cast<size_t>(w);
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pw {in_pipe[1], POLLOUT, 0};
            poll(&pw, 1, 100);
        } else {
            break;
        }
    }
    close(in_pipe[1]);
    in_pipe[1] = -1;

    int64_t deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 0);
    bool out_open = true, err_open = true, in_open = true;
    char buf[8192];

    while (out_open || err_open) {
        struct pollfd pfd[2];
        int n = 0;
        if (out_open) pfd[n++] = {out_pipe[0], POLLIN, 0};
        if (err_open) pfd[n++] = {err_pipe[0], POLLIN, 0};
        int timeout = 100;
        if (timeout_ms > 0) {
            int64_t left = deadline - now_ms();
            if (left <= 0) break;
            timeout = static_cast<int>(std::min<int64_t>(left, 100));
        }
        int pr = poll(pfd, n, timeout);
        if (pr < 0) break;
        if (pr == 0) continue;
        for (int i = 0; i < n; ++i) {
            if (!(pfd[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            ssize_t r = read(pfd[i].fd, buf, sizeof(buf));
            if (r > 0) {
                if (pfd[i].fd == out_pipe[0]) res.out.append(buf, static_cast<size_t>(r));
                else res.err.append(buf, static_cast<size_t>(r));
            } else if (r == 0) {
                if (pfd[i].fd == out_pipe[0]) out_open = false;
                else err_open = false;
            }
        }
    }

    close(out_pipe[0]);
    close(err_pipe[0]);

    int status = 0;
    pid_t w = 0;
    while (true) {
        w = waitpid(pid, &status, WNOHANG);
        if (w != 0) break;
        if (timeout_ms > 0 && now_ms() >= deadline) break;
        usleep(10000);
    }
    if (w == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        res.code = -2;
    } else if (w < 0) {
        res.code = -1;
    } else if (WIFEXITED(status)) {
        res.code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.code = 128 + WTERMSIG(status);
    }
    return res;
}

int run_quiet(const std::vector<std::string>& argv) {
    ProcResult r = run(argv, "", 15000);
    return r.code;
}

std::string log_path() {
    return path_join(g_home, "log/nfguard.log");
}

void set_oom_adj(int adj) {
    // Android/内核允许时把 oom_score_adj 调低，减少被 LMKD 顺手回收的概率；
    // 没有权限就算了，不当作错误。
    int fd = ::open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    std::string v = std::to_string(adj);
    (void)!::write(fd, v.data(), v.size());
    ::close(fd);
}

void log_line(const std::string& level, const std::string& msg) {
    static std::mutex mu;
    std::lock_guard<std::mutex> lock(mu);
    std::string line = now_iso() + " [" + level + "] " + msg + "\n";
    if (g_foreground) {
        fputs(line.c_str(), stderr);
        fflush(stderr);
    }
    std::string dir = dirname_of(log_path());
    if (!dir_exists(dir)) return;
    {
        struct stat st {};
        if (::stat(log_path().c_str(), &st) == 0 && st.st_size > 2 * 1024 * 1024) {
            std::string old = log_path() + ".1";
            ::rename(log_path().c_str(), old.c_str());
        }
    }
    int fd = ::open(log_path().c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) return;
    (void)::write(fd, line.data(), line.size());
    ::close(fd);
}

}  // namespace ng
