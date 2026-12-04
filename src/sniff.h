#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace ng {

struct PacketInfo {
    int family = 0;  // 4 or 6
    uint8_t proto = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t src_addr[16] {};
    uint8_t dst_addr[16] {};
    std::string src_ip;
    std::string dst_ip;
    const uint8_t* payload = nullptr;
    size_t payload_len = 0;
    uint32_t tcp_seq = 0;
    uint8_t tcp_flags = 0;
    uint32_t ifindex = 0;
};

bool parse_packet(const uint8_t* data, size_t len, PacketInfo& out);

bool parse_dns_qname(const uint8_t* payload, size_t len, std::string& name, uint16_t& qtype);

bool parse_tls_sni(const uint8_t* payload, size_t len, std::string& sni);

bool parse_http_host(const uint8_t* payload, size_t len, std::string& host);

bool is_quic_initial(const uint8_t* payload, size_t len);

std::string ip_to_string(const uint8_t* addr, int family);

}  // namespace ng
