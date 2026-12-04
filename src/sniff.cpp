#include "sniff.h"

#include "common.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>

namespace ng {

namespace {

uint16_t rd16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t rd24(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 16) | (static_cast<uint32_t>(p[1]) << 8) | p[2];
}

}  // namespace

std::string ip_to_string(const uint8_t* addr, int family) {
    char buf[INET6_ADDRSTRLEN] {};
    if (family == 4) {
        if (inet_ntop(AF_INET, addr, buf, sizeof(buf))) return buf;
    } else if (family == 6) {
        if (inet_ntop(AF_INET6, addr, buf, sizeof(buf))) return buf;
    }
    return {};
}

bool parse_packet(const uint8_t* data, size_t len, PacketInfo& out) {
    if (!data || len < 20) return false;
    uint8_t version = data[0] >> 4;

    size_t off = 0;
    if (version == 4) {
        size_t ihl = static_cast<size_t>(data[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > len) return false;
        uint16_t total = rd16(data + 2);
        if (total < ihl) return false;
        size_t end = std::min<size_t>(len, total);
        uint16_t frag = rd16(data + 6);
        if (frag & 0x1FFF) return false;  // non-first fragment
        out.family = 4;
        out.proto = data[9];
        std::memcpy(out.src_addr, data + 12, 4);
        std::memcpy(out.dst_addr, data + 16, 4);
        out.src_ip = ip_to_string(data + 12, 4);
        out.dst_ip = ip_to_string(data + 16, 4);
        off = ihl;
        len = end;
    } else if (version == 6) {
        if (len < 40) return false;
        uint16_t plen = rd16(data + 4);
        size_t end = std::min<size_t>(len, 40u + plen);
        uint8_t next = data[6];
        off = 40;
        while (true) {
            if (next == 0 || next == 43 || next == 60 || next == 51) {
                if (off + 2 > end) return false;
                uint8_t hdr_next = data[off];
                size_t hlen = (static_cast<size_t>(data[off + 1]) + 1) * 8;
                if (hlen < 8 || off + hlen > end) return false;
                next = hdr_next;
                off += hlen;
            } else if (next == 44) {
                if (off + 8 > end) return false;
                uint16_t frag = rd16(data + off + 2);
                if (frag & 0xFFF8) return false;
                next = data[off];
                off += 8;
            } else {
                break;
            }
        }
        out.family = 6;
        out.proto = next;
        std::memcpy(out.src_addr, data + 8, 16);
        std::memcpy(out.dst_addr, data + 24, 16);
        out.src_ip = ip_to_string(data + 8, 6);
        out.dst_ip = ip_to_string(data + 24, 6);
        len = end;
    } else {
        return false;
    }

    if (out.proto == 6) {  // TCP
        if (off + 20 > len) return false;
        size_t doff = static_cast<size_t>(data[off + 12] >> 4) * 4;
        if (doff < 20 || off + doff > len) return false;
        out.src_port = rd16(data + off);
        out.dst_port = rd16(data + off + 2);
        out.tcp_seq = (static_cast<uint32_t>(data[off + 4]) << 24) |
                      (static_cast<uint32_t>(data[off + 5]) << 16) |
                      (static_cast<uint32_t>(data[off + 6]) << 8) |
                      data[off + 7];
        out.tcp_flags = data[off + 13];
        out.payload = data + off + doff;
        out.payload_len = len - off - doff;
        return true;
    }
    if (out.proto == 17) {  // UDP
        if (off + 8 > len) return false;
        out.src_port = rd16(data + off);
        out.dst_port = rd16(data + off + 2);
        uint16_t ulen = rd16(data + off + 4);
        if (ulen < 8) return false;
        size_t avail = std::min<size_t>(len - off, ulen);
        out.payload = data + off + 8;
        out.payload_len = avail - 8;
        return true;
    }
    return false;
}

bool parse_dns_qname(const uint8_t* payload, size_t len, std::string& name, uint16_t& qtype) {
    if (!payload || len < 12) return false;
    if (rd16(payload + 4) == 0) return false;
    size_t pos = 12;
    std::string out;
    for (int guard = 0; guard < 128; ++guard) {
        if (pos >= len) return false;
        uint8_t l = payload[pos++];
        if (l == 0) break;
        if ((l & 0xC0) != 0) return false;  // compression in a question is not expected
        if (pos + l > len) return false;
        if (out.size() + l + 1 > 253) return false;
        for (size_t i = 0; i < l; ++i) {
            unsigned char c = payload[pos + i];
            if (c == '.' || c == '\\') return false;
            if (c < 0x20) return false;
            out.push_back(static_cast<char>(c));
        }
        out.push_back('.');
        pos += l;
    }
    if (out.empty() || out.back() != '.') return false;
    out.pop_back();
    out = lower(out);
    if (out.empty()) return false;
    if (pos + 2 > len) return false;
    qtype = rd16(payload + pos);
    name = std::move(out);
    return true;
}

bool parse_tls_sni(const uint8_t* payload, size_t len, std::string& sni) {
    if (!payload || len < 9) return false;
    if (payload[0] != 0x16) return false;
    uint16_t ver = rd16(payload + 1);
    if (ver < 0x0301 || ver > 0x0304) return false;
    uint16_t rec_len = rd16(payload + 3);
    size_t rec_end = std::min<size_t>(len, 5u + rec_len);
    size_t pos = 5;
    if (pos + 4 > rec_end) return false;
    if (payload[pos] != 0x01) return false;
    uint32_t hs_len = rd24(payload + pos + 1);
    pos += 4;
    if (pos + 2 + 32 > rec_end) return false;
    pos += 2 + 32;  // client version + random
    if (pos + 1 > rec_end) return false;
    size_t sid_len = payload[pos];
    pos += 1;
    if (pos + sid_len > rec_end) return false;
    pos += sid_len;
    if (pos + 2 > rec_end) return false;
    size_t cs_len = rd16(payload + pos);
    pos += 2;
    if (pos + cs_len > rec_end) return false;
    pos += cs_len;
    if (pos + 1 > rec_end) return false;
    size_t comp_len = payload[pos];
    pos += 1;
    if (pos + comp_len > rec_end) return false;
    pos += comp_len;
    if (pos + 2 > rec_end) return false;
    size_t ext_len = rd16(payload + pos);
    pos += 2;
    size_t ext_end = std::min<size_t>(rec_end, pos + ext_len);
    (void)hs_len;
    while (pos + 4 <= ext_end) {
        uint16_t type = rd16(payload + pos);
        uint16_t elen = rd16(payload + pos + 2);
        pos += 4;
        if (pos + elen > ext_end) return false;
        if (type == 0x0000) {
            if (elen < 5) return false;
            size_t p = pos;
            size_t list_len = rd16(payload + p);
            p += 2;
            size_t list_end = std::min<size_t>(pos + elen, p + list_len);
            while (p + 3 <= list_end) {
                uint8_t ntype = payload[p];
                size_t nlen = rd16(payload + p + 1);
                p += 3;
                if (p + nlen > list_end) return false;
                if (ntype == 0 && nlen > 0) {
                    std::string name(reinterpret_cast<const char*>(payload + p), nlen);
                    name = lower(name);
                    for (char c : name) {
                        if (c <= 0x20 || c == '/') return false;
                    }
                    sni = std::move(name);
                    return true;
                }
                p += nlen;
            }
            return false;
        }
        pos += elen;
    }
    return false;
}

bool parse_http_host(const uint8_t* payload, size_t len, std::string& host) {
    if (!payload || len < 6) return false;
    size_t scan = std::min<size_t>(len, 8192);
    std::string text(reinterpret_cast<const char*>(payload), scan);
    std::string low = lower(text);
    size_t pos = std::string::npos;
    if (low.rfind("host:", 0) == 0) {
        pos = 0;
    } else {
        size_t p = low.find("\nhost:");
        if (p != std::string::npos) pos = p + 1;
    }
    if (pos == std::string::npos) return false;
    size_t v = pos + 5;
    size_t e = low.find_first_of("\r\n", v);
    if (e == std::string::npos) e = low.size();
    std::string value = trim(text.substr(v, e - v));
    if (value.empty()) return false;
    size_t colon = value.find(':');
    if (colon != std::string::npos && value.find(':', colon + 1) == std::string::npos) {
        value = value.substr(0, colon);
    }
    value = lower(trim(value));
    if (value.empty() || value.size() > 255) return false;
    host = std::move(value);
    return true;
}

bool is_quic_initial(const uint8_t* payload, size_t len) {
    if (!payload || len < 1200) return false;
    return (payload[0] & 0x80) != 0 && (payload[0] & 0x40) != 0;
}

}  // namespace ng
