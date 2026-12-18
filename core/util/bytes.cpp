#include "core/util/bytes.h"

#include <cctype>

namespace resonate {

std::string hex(const uint8_t* data, size_t len, bool spaced) {
  static const char* kDigits = "0123456789abcdef";
  std::string out;
  out.reserve(len * (spaced ? 3 : 2));
  for (size_t i = 0; i < len; ++i) {
    if (spaced && i) out.push_back(' ');
    out.push_back(kDigits[data[i] >> 4]);
    out.push_back(kDigits[data[i] & 0x0f]);
  }
  return out;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

Bytes from_hex(const std::string& s) {
  Bytes out;
  int hi = -1;
  for (char c : s) {
    int n = hex_nibble(c);
    if (n < 0) continue;  // tolerate spaces, colons, newlines
    if (hi < 0) {
      hi = n;
    } else {
      out.push_back(static_cast<uint8_t>(hi << 4 | n));
      hi = -1;
    }
  }
  return out;
}

bool constant_time_equal(const Bytes& a, const Bytes& b) {
  if (a.size() != b.size()) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < a.size(); ++i) diff |= a[i] ^ b[i];
  return diff == 0;
}

}  // namespace resonate
