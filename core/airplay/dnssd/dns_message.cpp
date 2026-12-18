#define RS_LOG_TAG "dnssd"

#include "core/airplay/dnssd/dns_message.h"

#include <cstdio>

#include "core/util/log.h"

namespace resonate::dnssd {
namespace {

// A compression pointer may only ever point backwards. Enforcing that makes
// pointer loops impossible without tracking visited offsets.
constexpr int kMaxLabelLength = 63;
constexpr int kMaxNameLength = 255;

}  // namespace

void encode_name(Bytes& out, const std::string& name) {
  size_t start = 0;
  while (start < name.size()) {
    size_t dot = name.find('.', start);
    if (dot == std::string::npos) dot = name.size();
    size_t len = dot - start;
    if (len == 0) break;                 // trailing dot
    if (len > kMaxLabelLength) len = kMaxLabelLength;
    out.push_back(static_cast<uint8_t>(len));
    out.insert(out.end(), name.begin() + start, name.begin() + start + len);
    start = dot + 1;
  }
  out.push_back(0);  // root label
}

std::optional<std::string> decode_name(const uint8_t* data, size_t len,
                                       size_t& pos) {
  std::string name;
  size_t cursor = pos;
  bool jumped = false;
  size_t guard = 0;

  while (true) {
    if (cursor >= len) return std::nullopt;
    if (++guard > len) return std::nullopt;  // belt and braces

    const uint8_t b = data[cursor];

    if ((b & 0xc0) == 0xc0) {
      if (cursor + 1 >= len) return std::nullopt;
      const size_t target =
          (static_cast<size_t>(b & 0x3f) << 8) | data[cursor + 1];
      // Must point strictly backwards, otherwise a crafted packet loops.
      if (target >= cursor) return std::nullopt;
      if (!jumped) {
        pos = cursor + 2;
        jumped = true;
      }
      cursor = target;
      continue;
    }

    if (b == 0) {
      if (!jumped) pos = cursor + 1;
      break;
    }

    if ((b & 0xc0) != 0) return std::nullopt;  // reserved label type
    const size_t label_len = b;
    if (cursor + 1 + label_len > len) return std::nullopt;
    if (name.size() + label_len + 1 > kMaxNameLength) return std::nullopt;
    if (!name.empty()) name.push_back('.');
    name.append(reinterpret_cast<const char*>(data + cursor + 1), label_len);
    cursor += 1 + label_len;
  }

  return name;
}

Bytes build_query(const std::vector<std::pair<std::string, RecordType>>& questions,
                  bool unicast_response, uint16_t id) {
  Bytes out;
  put_be16(out, id);
  put_be16(out, 0x0000);  // standard query
  put_be16(out, static_cast<uint16_t>(questions.size()));
  put_be16(out, 0);  // answer count
  put_be16(out, 0);  // authority count
  put_be16(out, 0);  // additional count

  for (const auto& q : questions) {
    encode_name(out, q.first);
    put_be16(out, static_cast<uint16_t>(q.second));
    // Class IN, with the mDNS unicast-response bit in the top position.
    put_be16(out, static_cast<uint16_t>(unicast_response ? 0x8001 : 0x0001));
  }
  return out;
}

namespace {

std::map<std::string, std::string> parse_txt(const uint8_t* data, size_t len) {
  std::map<std::string, std::string> out;
  size_t pos = 0;
  while (pos < len) {
    const size_t entry_len = data[pos];
    if (entry_len == 0) { ++pos; continue; }
    if (pos + 1 + entry_len > len) break;
    std::string entry(reinterpret_cast<const char*>(data + pos + 1), entry_len);
    const size_t eq = entry.find('=');
    if (eq == std::string::npos) {
      out[entry] = "";
    } else {
      out[entry.substr(0, eq)] = entry.substr(eq + 1);
    }
    pos += 1 + entry_len;
  }
  return out;
}

bool parse_record(const uint8_t* data, size_t len, size_t& pos, Record& rec) {
  auto name = decode_name(data, len, pos);
  if (!name) return false;
  rec.name = *name;

  if (pos + 10 > len) return false;
  Reader r(data + pos, 10);
  rec.type = static_cast<RecordType>(r.be16());
  rec.rr_class = r.be16();
  rec.ttl = r.be32();
  const uint16_t rdlength = r.be16();
  pos += 10;

  if (pos + rdlength > len) return false;
  const uint8_t* rdata = data + pos;
  const size_t rdata_end = pos + rdlength;

  switch (rec.type) {
    case RecordType::kPtr: {
      size_t p = pos;
      auto target = decode_name(data, len, p);
      if (!target) return false;
      rec.ptr_target = *target;
      break;
    }
    case RecordType::kSrv: {
      if (rdlength < 7) return false;
      Reader sr(rdata, rdlength);
      rec.srv.priority = sr.be16();
      rec.srv.weight = sr.be16();
      rec.srv.port = sr.be16();
      size_t p = pos + 6;
      auto target = decode_name(data, len, p);
      if (!target) return false;
      rec.srv.target = *target;
      break;
    }
    case RecordType::kTxt:
      rec.txt = parse_txt(rdata, rdlength);
      break;
    case RecordType::kA:
      if (rdlength != 4) return false;
      rec.address.assign(rdata, rdata + 4);
      break;
    case RecordType::kAaaa:
      if (rdlength != 16) return false;
      rec.address.assign(rdata, rdata + 16);
      break;
    default:
      rec.raw.assign(rdata, rdata + rdlength);
      break;
  }

  pos = rdata_end;
  return true;
}

}  // namespace

std::optional<Message> parse(const uint8_t* data, size_t len) {
  if (len < 12) return std::nullopt;

  Message msg;
  Reader hdr(data, 12);
  msg.id = hdr.be16();
  msg.flags = hdr.be16();
  const uint16_t qd = hdr.be16();
  const uint16_t an = hdr.be16();
  const uint16_t ns = hdr.be16();
  const uint16_t ar = hdr.be16();

  size_t pos = 12;

  for (uint16_t i = 0; i < qd; ++i) {
    auto name = decode_name(data, len, pos);
    if (!name) return std::nullopt;
    if (pos + 4 > len) return std::nullopt;
    Reader qr(data + pos, 4);
    const auto type = static_cast<RecordType>(qr.be16());
    qr.be16();  // class
    pos += 4;
    msg.questions.emplace_back(*name, type);
  }

  const uint32_t total = static_cast<uint32_t>(an) + ns + ar;
  for (uint32_t i = 0; i < total; ++i) {
    if (pos >= len) break;  // some responders overstate their counts
    Record rec;
    if (!parse_record(data, len, pos, rec)) {
      RS_DEBUG("stopped parsing after %u/%u records", i, total);
      break;
    }
    msg.answers.push_back(std::move(rec));
  }

  return msg;
}

std::string format_address(const std::vector<uint8_t>& addr) {
  char buf[64];
  if (addr.size() == 4) {
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
    return buf;
  }
  if (addr.size() == 16) {
    std::string out;
    for (size_t i = 0; i < 16; i += 2) {
      if (i) out.push_back(':');
      snprintf(buf, sizeof(buf), "%x", addr[i] << 8 | addr[i + 1]);
      out += buf;
    }
    return out;
  }
  return {};
}

}  // namespace resonate::dnssd
