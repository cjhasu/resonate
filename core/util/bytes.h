// Byte buffer helpers shared by every protocol layer.
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

namespace resonate {

using Bytes = std::vector<uint8_t>;

// Append helpers -------------------------------------------------------------
inline void put_u8(Bytes& b, uint8_t v) { b.push_back(v); }

inline void put_be16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}

inline void put_be32(Bytes& b, uint32_t v) {
  b.push_back(static_cast<uint8_t>(v >> 24));
  b.push_back(static_cast<uint8_t>(v >> 16));
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}

inline void put_be64(Bytes& b, uint64_t v) {
  for (int i = 7; i >= 0; --i) b.push_back(static_cast<uint8_t>(v >> (i * 8)));
}

inline void put_le16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v));
  b.push_back(static_cast<uint8_t>(v >> 8));
}

inline void put_le32(Bytes& b, uint32_t v) {
  for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (i * 8)));
}

inline void put_bytes(Bytes& b, const void* p, size_t n) {
  const auto* q = static_cast<const uint8_t*>(p);
  b.insert(b.end(), q, q + n);
}

inline void put_bytes(Bytes& b, const Bytes& other) {
  b.insert(b.end(), other.begin(), other.end());
}

inline void put_str(Bytes& b, const std::string& s) {
  b.insert(b.end(), s.begin(), s.end());
}

// Read helpers ---------------------------------------------------------------
// A non-owning cursor over a byte range. Every read is bounds-checked; once a
// read fails the cursor latches into a failed state so callers can check once
// at the end instead of after every field.
class Reader {
 public:
  Reader(const uint8_t* data, size_t len) : data_(data), len_(len) {}
  explicit Reader(const Bytes& b) : data_(b.data()), len_(b.size()) {}

  bool ok() const { return ok_; }
  size_t offset() const { return pos_; }
  size_t remaining() const { return ok_ ? len_ - pos_ : 0; }
  const uint8_t* ptr() const { return data_ + pos_; }

  void seek(size_t p) {
    if (p > len_) { ok_ = false; return; }
    pos_ = p;
  }

  void skip(size_t n) {
    if (!need(n)) return;
    pos_ += n;
  }

  uint8_t u8() {
    if (!need(1)) return 0;
    return data_[pos_++];
  }

  uint16_t be16() {
    if (!need(2)) return 0;
    uint16_t v = static_cast<uint16_t>(data_[pos_] << 8 | data_[pos_ + 1]);
    pos_ += 2;
    return v;
  }

  uint32_t be32() {
    if (!need(4)) return 0;
    uint32_t v = static_cast<uint32_t>(data_[pos_]) << 24 |
                 static_cast<uint32_t>(data_[pos_ + 1]) << 16 |
                 static_cast<uint32_t>(data_[pos_ + 2]) << 8 |
                 static_cast<uint32_t>(data_[pos_ + 3]);
    pos_ += 4;
    return v;
  }

  uint64_t be64() {
    uint64_t hi = be32();
    uint64_t lo = be32();
    return hi << 32 | lo;
  }

  uint16_t le16() {
    if (!need(2)) return 0;
    uint16_t v = static_cast<uint16_t>(data_[pos_] | data_[pos_ + 1] << 8);
    pos_ += 2;
    return v;
  }

  uint32_t le32() {
    if (!need(4)) return 0;
    uint32_t v = static_cast<uint32_t>(data_[pos_]) |
                 static_cast<uint32_t>(data_[pos_ + 1]) << 8 |
                 static_cast<uint32_t>(data_[pos_ + 2]) << 16 |
                 static_cast<uint32_t>(data_[pos_ + 3]) << 24;
    pos_ += 4;
    return v;
  }

  Bytes take(size_t n) {
    if (!need(n)) return {};
    Bytes out(data_ + pos_, data_ + pos_ + n);
    pos_ += n;
    return out;
  }

  std::string take_str(size_t n) {
    if (!need(n)) return {};
    std::string out(reinterpret_cast<const char*>(data_ + pos_), n);
    pos_ += n;
    return out;
  }

 private:
  bool need(size_t n) {
    if (!ok_ || len_ - pos_ < n) { ok_ = false; return false; }
    return true;
  }

  const uint8_t* data_;
  size_t len_;
  size_t pos_ = 0;
  bool ok_ = true;
};

// Formatting -----------------------------------------------------------------
std::string hex(const uint8_t* data, size_t len, bool spaced = true);
inline std::string hex(const Bytes& b, bool spaced = true) {
  return hex(b.data(), b.size(), spaced);
}
Bytes from_hex(const std::string& s);

bool constant_time_equal(const Bytes& a, const Bytes& b);

}  // namespace resonate
