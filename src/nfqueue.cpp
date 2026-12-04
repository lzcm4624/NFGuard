#include "nfqueue.h"

#include "common.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <linux/netlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace ng {

namespace {

constexpr uint8_t kSubsys = NFNL_SUBSYS_QUEUE;

struct Attr {
    uint16_t len;
    uint16_t type;
};

void add_attr(std::vector<uint8_t>& buf, struct nlmsghdr* nlh, uint16_t type, const void* data,
              size_t len) {
    size_t pos = NLMSG_ALIGN(nlh->nlmsg_len);
    size_t alen = NLA_HDRLEN + len;
    size_t need = pos + NLA_ALIGN(alen);
    if (buf.size() < need) buf.resize(need, 0);
    auto* a = reinterpret_cast<struct nlattr*>(buf.data() + pos);
    a->nla_type = type;
    a->nla_len = static_cast<uint16_t>(alen);
    if (len) std::memcpy(buf.data() + pos + NLA_HDRLEN, data, len);
    size_t tail = pos + alen;
    size_t aligned = pos + NLA_ALIGN(alen);
    for (size_t i = tail; i < aligned; ++i) buf[i] = 0;
    nlh->nlmsg_len = static_cast<uint32_t>(aligned);
}

void put_u32be(std::vector<uint8_t>& b, struct nlmsghdr* nlh, uint16_t type, uint32_t v) {
    uint32_t be = htonl(v);
    add_attr(b, nlh, type, &be, sizeof(be));
}

const void* find_attr(const uint8_t* data, size_t len, uint16_t type, size_t& alen) {
    size_t pos = 0;
    while (pos + NLA_HDRLEN <= len) {
        const auto* a = reinterpret_cast<const struct nlattr*>(data + pos);
        if (a->nla_len < NLA_HDRLEN || pos + a->nla_len > len) break;
        if ((a->nla_type & NLA_TYPE_MASK) == type) {
            alen = a->nla_len - NLA_HDRLEN;
            return data + pos + NLA_HDRLEN;
        }
        pos += NLA_ALIGN(a->nla_len);
    }
    return nullptr;
}

}  // namespace

NfQueue::~NfQueue() { close(); }

void NfQueue::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool NfQueue::send_msg(std::vector<uint8_t>& buf) {
    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data());
    ssize_t n = ::send(fd_, buf.data(), nlh->nlmsg_len, 0);
    return n == static_cast<ssize_t>(nlh->nlmsg_len);
}

bool NfQueue::wait_ack(uint32_t seq, std::string& err, int timeout_ms) {
    uint8_t buf[4096];
    int64_t deadline = now_ms() + timeout_ms;
    while (now_ms() < deadline) {
        struct pollfd pfd {fd_, POLLIN, 0};
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            err = strerror(errno);
            return false;
        }
        if (pr == 0) continue;
        ssize_t n = ::recv(fd_, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            err = strerror(errno);
            return false;
        }
        for (struct nlmsghdr* nlh = reinterpret_cast<struct nlmsghdr*>(buf); NLMSG_OK(nlh, n);
             nlh = NLMSG_NEXT(nlh, n)) {
            if (nlh->nlmsg_type == NLMSG_ERROR) {
                auto* e = reinterpret_cast<struct nlmsgerr*>(NLMSG_DATA(nlh));
                if (e->msg.nlmsg_seq == seq) {
                    if (e->error == 0) return true;
                    if (-e->error == EBUSY)
                        err = "队列被占用（EBUSY），可能有其他 NFQUEUE 模块或旧进程";
                    else
                        err = strerror(-e->error);
                    return false;
                }
            }
        }
    }
    err = "等待内核 ACK 超时";
    return false;
}

bool NfQueue::bind_queue(std::string& err) {
    seq_++;
    std::vector<uint8_t> buf(NLMSG_SPACE(sizeof(struct nfgenmsg)) + 64, 0);
    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data());
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    nlh->nlmsg_type = (kSubsys << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_;
    auto* nfg = reinterpret_cast<struct nfgenmsg*>(NLMSG_DATA(nlh));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_);
    struct nfqnl_msg_config_cmd cmd {};
    cmd.command = NFQNL_CFG_CMD_BIND;
    cmd.pf = 0;
    add_attr(buf, nlh, NFQA_CFG_CMD, &cmd, sizeof(cmd));
    if (!send_msg(buf)) {
        err = std::string("发送队列绑定命令失败: ") + strerror(errno);
        return false;
    }
    return wait_ack(seq_, err);
}

bool NfQueue::set_params(uint32_t maxlen, std::string& err) {
    seq_++;
    std::vector<uint8_t> buf(NLMSG_SPACE(sizeof(struct nfgenmsg)) + 64, 0);
    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data());
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    nlh->nlmsg_type = (kSubsys << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_;
    auto* nfg = reinterpret_cast<struct nfgenmsg*>(NLMSG_DATA(nlh));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_);
    struct nfqnl_msg_config_params params {};
    params.copy_range = htonl(0xFFFF);
    params.copy_mode = NFQNL_COPY_PACKET;
    add_attr(buf, nlh, NFQA_CFG_PARAMS, &params, sizeof(params));
    uint32_t ml = htonl(maxlen);
    add_attr(buf, nlh, NFQA_CFG_QUEUE_MAXLEN, &ml, sizeof(ml));
    if (!send_msg(buf)) {
        err = std::string("发送队列参数失败: ") + strerror(errno);
        return false;
    }
    return wait_ack(seq_, err);
}

bool NfQueue::set_flags(uint32_t flags, std::string& err) {
    seq_++;
    std::vector<uint8_t> buf(NLMSG_SPACE(sizeof(struct nfgenmsg)) + 64, 0);
    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data());
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    nlh->nlmsg_type = (kSubsys << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_;
    auto* nfg = reinterpret_cast<struct nfgenmsg*>(NLMSG_DATA(nlh));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_);
    uint32_t f = htonl(flags);
    uint32_t mask = htonl(flags);
    add_attr(buf, nlh, NFQA_CFG_FLAGS, &f, sizeof(f));
    add_attr(buf, nlh, NFQA_CFG_MASK, &mask, sizeof(mask));
    if (!send_msg(buf)) {
        err = std::string("发送队列 flags 失败: ") + strerror(errno);
        return false;
    }
    return wait_ack(seq_, err);
}

bool NfQueue::pf_bind(uint16_t pf) {
    seq_++;
    std::vector<uint8_t> buf(NLMSG_SPACE(sizeof(struct nfgenmsg)) + 64, 0);
    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data());
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    nlh->nlmsg_type = (kSubsys << 8) | NFQNL_MSG_CONFIG;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = seq_;
    auto* nfg = reinterpret_cast<struct nfgenmsg*>(NLMSG_DATA(nlh));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = 0;
    struct nfqnl_msg_config_cmd cmd {};
    cmd.command = NFQNL_CFG_CMD_PF_BIND;
    cmd.pf = htons(pf);
    add_attr(buf, nlh, NFQA_CFG_CMD, &cmd, sizeof(cmd));
    if (!send_msg(buf)) return false;
    std::string err;
    return wait_ack(seq_, err, 1000);  // 已绑定过会失败，忽略
}

bool NfQueue::create_socket(std::string& err) {
    fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd_ < 0) {
        err = std::string("创建 netlink socket 失败: ") + strerror(errno);
        return false;
    }
    struct sockaddr_nl sa {};
    sa.nl_family = AF_NETLINK;
    sa.nl_pid = 0;
    sa.nl_groups = 0;
    if (::bind(fd_, reinterpret_cast<struct sockaddr*>(&sa), sizeof(sa)) != 0) {
        err = std::string("bind netlink 失败: ") + strerror(errno);
        close();
        return false;
    }
    int rcvbuf = 4 * 1024 * 1024;
    ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
#ifdef NETLINK_NO_ENOBUFS
    int one = 1;
    ::setsockopt(fd_, SOL_NETLINK, NETLINK_NO_ENOBUFS, &one, sizeof(one));
#endif
    return true;
}

bool NfQueue::open(uint16_t queue_num, uint32_t maxlen, bool want_uid) {
    close();
    queue_ = queue_num;
    uid_gid_ = false;
    last_error_.clear();

    std::string err;
    if (!create_socket(err)) {
        last_error_ = err;
        log_error("NFQUEUE " + std::to_string(queue_) + " " + last_error_);
        return false;
    }
    pf_bind(2);   // AF_INET
    pf_bind(10);  // AF_INET6

    auto attempt = [&](uint32_t flags, bool with_flags) -> bool {
        if (fd_ < 0) return false;
        std::string e;
        if (bind_queue(e) && set_params(maxlen, e) && (!with_flags || set_flags(flags, e))) {
            uid_gid_ = with_flags && (flags & NFQA_CFG_F_UID_GID);
            return true;
        }
        last_error_ = e;
        // 关闭并重建，避免“参数失败但队列已部分绑定”导致后续 EBUSY
        close();
        std::string ce;
        if (!create_socket(ce)) {
            last_error_ += "；重建 socket 失败: " + ce;
            return false;
        }
        return false;
    };

    if (want_uid && attempt(NFQA_CFG_F_FAIL_OPEN | NFQA_CFG_F_UID_GID, true)) return true;
    if (attempt(NFQA_CFG_F_FAIL_OPEN, true)) return true;
    if (attempt(0, false)) return true;

    log_error("NFQUEUE " + std::to_string(queue_) + " 绑定失败: " + last_error_);
    close();
    return false;
}

bool NfQueue::recv_batch(std::vector<NfPacket>& out, int timeout_ms) {
    if (fd_ < 0) return false;
    struct pollfd pfd {fd_, POLLIN, 0};
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr < 0) return errno == EINTR;
    if (pr == 0) return true;

    std::vector<uint8_t> buf(256 * 1024);
    ssize_t n = ::recv(fd_, buf.data(), buf.size(), 0);
    if (n < 0) return errno == EINTR || errno == EAGAIN;

    ssize_t left = n;
    for (struct nlmsghdr* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data()); NLMSG_OK(nlh, left);
         nlh = NLMSG_NEXT(nlh, left)) {
        if (nlh->nlmsg_type == NLMSG_ERROR) {
            auto* e = reinterpret_cast<struct nlmsgerr*>(NLMSG_DATA(nlh));
            if (e->error != 0) log_warn(std::string("NFQUEUE netlink 错误: ") + strerror(-e->error));
            continue;
        }
        if ((nlh->nlmsg_type & 0xFF) != NFQNL_MSG_PACKET) continue;
        auto* nfg = reinterpret_cast<struct nfgenmsg*>(NLMSG_DATA(nlh));
        if (!nfg) continue;
        const uint8_t* attrs = reinterpret_cast<const uint8_t*>(nfg) + NLMSG_ALIGN(sizeof(*nfg));
        size_t attrs_len = nlh->nlmsg_len - NLMSG_HDRLEN - NLMSG_ALIGN(sizeof(*nfg));
        if (nlh->nlmsg_len < NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(*nfg))) continue;

        size_t hlen = 0;
        const void* hdr = find_attr(attrs, attrs_len, NFQA_PACKET_HDR, hlen);
        if (!hdr || hlen < sizeof(struct nfqnl_msg_packet_hdr)) continue;
        uint32_t id = ntohl(reinterpret_cast<const struct nfqnl_msg_packet_hdr*>(hdr)->packet_id);
        size_t plen = 0;
        const void* payload = find_attr(attrs, attrs_len, NFQA_PAYLOAD, plen);
        NfPacket p;
        p.id = id;
        if (payload && plen > 0) {
            p.payload.assign(static_cast<const uint8_t*>(payload),
                             static_cast<const uint8_t*>(payload) + plen);
        }
        size_t ulen = 0;
        const void* u = find_attr(attrs, attrs_len, NFQA_UID, ulen);
        if (u && ulen >= sizeof(uint32_t)) {
            uint32_t v = 0;
            std::memcpy(&v, u, sizeof(v));
            p.uid = ntohl(v);
            p.has_uid = true;
        }
        size_t glen = 0;
        const void* g = find_attr(attrs, attrs_len, NFQA_GID, glen);
        if (g && glen >= sizeof(uint32_t)) {
            uint32_t v = 0;
            std::memcpy(&v, g, sizeof(v));
            p.gid = ntohl(v);
        }
#ifdef NFQA_IFINDEX
        size_t ilen = 0;
        const void* idx = find_attr(attrs, attrs_len, NFQA_IFINDEX, ilen);
        if (idx && ilen >= sizeof(uint32_t)) {
            uint32_t v = 0;
            std::memcpy(&v, idx, sizeof(v));
            p.ifindex = ntohl(v);
        }
#endif
        out.push_back(std::move(p));
    }
    return true;
}

bool NfQueue::verdict(uint32_t id, uint32_t verdict, const uint8_t* payload, size_t len) {
    if (fd_ < 0) return false;
    seq_++;
    std::vector<uint8_t> buf(NLMSG_SPACE(sizeof(struct nfgenmsg)) + 64 + len, 0);
    auto* nlh = reinterpret_cast<struct nlmsghdr*>(buf.data());
    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    nlh->nlmsg_type = (kSubsys << 8) | NFQNL_MSG_VERDICT;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq_;
    auto* nfg = reinterpret_cast<struct nfgenmsg*>(NLMSG_DATA(nlh));
    nfg->nfgen_family = AF_UNSPEC;
    nfg->version = NFNETLINK_V0;
    nfg->res_id = htons(queue_);

    struct nfqnl_msg_verdict_hdr vh {};
    vh.verdict = htonl(verdict);
    vh.id = htonl(id);
    add_attr(buf, nlh, NFQA_VERDICT_HDR, &vh, sizeof(vh));
    if (payload && len > 0) add_attr(buf, nlh, NFQA_PAYLOAD, payload, len);
    return send_msg(buf);
}

}  // namespace ng
