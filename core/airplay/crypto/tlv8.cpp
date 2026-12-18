#include "core/airplay/crypto/tlv8.h"

namespace resonate::tlv8 {

const char* to_string(Error e) {
  switch (e) {
    case Error::kUnknown:        return "unknown";
    case Error::kAuthentication: return "authentication (wrong PIN?)";
    case Error::kBackoff:        return "backoff — too many attempts";
    case Error::kMaxPeers:       return "max peers reached";
    case Error::kMaxTries:       return "max tries exceeded";
    case Error::kUnavailable:    return "unavailable";
    case Error::kBusy:           return "busy";
  }
  return "?";
}

Builder& Builder::add(Tag tag, const Bytes& value) {
  items_.emplace_back(tag, value);
  return *this;
}

Builder& Builder::add(Tag tag, uint8_t value) {
  items_.emplace_back(tag, Bytes{value});
  return *this;
}

Builder& Builder::add(Tag tag, const std::string& value) {
  items_.emplace_back(tag, Bytes(value.begin(), value.end()));
  return *this;
}

Builder& Builder::add_separator() {
  items_.emplace_back(Tag::kSeparator, Bytes{});
  return *this;
}

Bytes Builder::build() const {
  Bytes out;
  for (const auto& item : items_) {
    const Bytes& v = item.second;
    if (v.empty()) {
      put_u8(out, static_cast<uint8_t>(item.first));
      put_u8(out, 0);
      continue;
    }
    // Fragment anything over 255 bytes into repeated items of the same tag.
    size_t offset = 0;
    while (offset < v.size()) {
      const size_t chunk = std::min<size_t>(255, v.size() - offset);
      put_u8(out, static_cast<uint8_t>(item.first));
      put_u8(out, static_cast<uint8_t>(chunk));
      out.insert(out.end(), v.begin() + offset, v.begin() + offset + chunk);
      offset += chunk;
    }
  }
  return out;
}

std::optional<Parser> Parser::parse(const uint8_t* data, size_t len) {
  Parser p;
  size_t pos = 0;
  while (pos < len) {
    if (pos + 2 > len) return std::nullopt;
    const auto tag = static_cast<Tag>(data[pos]);
    const size_t vlen = data[pos + 1];
    if (pos + 2 + vlen > len) return std::nullopt;
    const uint8_t* v = data + pos + 2;

    // Consecutive items with the same tag are one fragmented value — except
    // across a separator, which marks a new logical group.
    if (!p.items_.empty() && p.items_.back().first == tag &&
        tag != Tag::kSeparator) {
      auto& prev = p.items_.back().second;
      prev.insert(prev.end(), v, v + vlen);
    } else {
      p.items_.emplace_back(tag, Bytes(v, v + vlen));
    }
    pos += 2 + vlen;
  }
  return p;
}

std::optional<Bytes> Parser::get(Tag tag) const {
  for (const auto& item : items_) {
    if (item.first == tag) return item.second;
  }
  return std::nullopt;
}

std::optional<uint8_t> Parser::get_u8(Tag tag) const {
  auto v = get(tag);
  if (!v || v->empty()) return std::nullopt;
  return (*v)[0];
}

std::string Parser::get_string(Tag tag) const {
  auto v = get(tag);
  if (!v) return {};
  return std::string(v->begin(), v->end());
}

bool Parser::has(Tag tag) const { return get(tag).has_value(); }

std::optional<Error> Parser::error() const {
  auto v = get_u8(Tag::kError);
  if (!v) return std::nullopt;
  return static_cast<Error>(*v);
}

std::optional<uint8_t> Parser::state() const { return get_u8(Tag::kState); }

}  // namespace resonate::tlv8
