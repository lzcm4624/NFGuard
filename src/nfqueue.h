#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ng {

struct NfPacket {
    uint32_t id = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t ifindex = 0;
    bool has_uid = false;
    std::vector<uint8_t> payload;
};

class NfQueue {
  public:
    NfQueue() = default;
    ~NfQueue();
    NfQueue(const NfQueue&) = delete;
    NfQueue& operator=(const NfQueue&) = delete;

    bool open(uint16_t queue_num, uint32_t maxlen, bool want_uid = false);
    void close();
    bool valid() const { return fd_ >= 0; }
    bool uid_gid_supported() const { return uid_gid_; }
    const std::string& last_error() const { return last_error_; }
    int fd() const { return fd_; }
    uint16_t queue_num() const { return queue_; }

    bool recv_batch(std::vector<NfPacket>& out, int timeout_ms);
    bool verdict(uint32_t id, uint32_t verdict, const uint8_t* payload = nullptr, size_t len = 0);

  private:
    bool send_msg(std::vector<uint8_t>& buf);
    bool wait_ack(uint32_t seq, std::string& err, int timeout_ms = 3000);
    bool bind_queue(std::string& err);
    bool set_params(uint32_t maxlen, std::string& err);
    bool set_flags(uint32_t flags, std::string& err);
    bool pf_bind(uint16_t pf);
    bool create_socket(std::string& err);

    int fd_ = -1;
    uint16_t queue_ = 0;
    uint32_t seq_ = 0;
    bool uid_gid_ = false;
    std::string last_error_;
};

}  // namespace ng
