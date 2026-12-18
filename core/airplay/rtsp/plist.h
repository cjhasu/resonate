// Apple binary property lists (bplist00) — the body format for AirPlay 2
// RTSP requests. Only the subset AirPlay actually uses is implemented:
// dictionaries, arrays, strings, integers, reals, booleans and data.
//
// Written as a small tagged value tree rather than a generic variant, so the
// call sites read like the plists in the protocol notes.
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "core/util/bytes.h"

namespace resonate::plist {

class Value;
using ValuePtr = std::shared_ptr<Value>;

enum class Type { kNull, kBool, kInt, kReal, kString, kData, kArray, kDict };

class Value {
 public:
  static ValuePtr boolean(bool v);
  static ValuePtr integer(int64_t v);
  static ValuePtr real(double v);
  static ValuePtr string(std::string v);
  static ValuePtr data(Bytes v);
  static ValuePtr array(std::vector<ValuePtr> v = {});
  static ValuePtr dict();

  Type type() const { return type_; }

  bool as_bool() const { return bool_; }
  int64_t as_int() const { return int_; }
  double as_real() const { return real_; }
  const std::string& as_string() const { return string_; }
  const Bytes& as_data() const { return data_; }
  const std::vector<ValuePtr>& as_array() const { return array_; }

  // Dictionary access. set() keeps insertion order, which some receivers
  // are (unnecessarily) sensitive to.
  void set(const std::string& key, ValuePtr value);
  void set(const std::string& key, int64_t value) { set(key, integer(value)); }
  void set(const std::string& key, bool value) { set(key, boolean(value)); }
  void set(const std::string& key, const char* value) {
    set(key, string(value));
  }
  void set(const std::string& key, const Bytes& value) { set(key, data(value)); }
  ValuePtr get(const std::string& key) const;
  const std::vector<std::pair<std::string, ValuePtr>>& entries() const {
    return dict_;
  }

  void push(ValuePtr v) { array_.push_back(std::move(v)); }

 private:
  friend class Parser;
  Type type_ = Type::kNull;
  bool bool_ = false;
  int64_t int_ = 0;
  double real_ = 0;
  std::string string_;
  Bytes data_;
  std::vector<ValuePtr> array_;
  std::vector<std::pair<std::string, ValuePtr>> dict_;
};

// Serializes to bplist00.
Bytes serialize(const ValuePtr& root);

// Parses bplist00. Returns nullopt on malformed input.
std::optional<ValuePtr> parse(const uint8_t* data, size_t len);
inline std::optional<ValuePtr> parse(const Bytes& b) {
  return parse(b.data(), b.size());
}

// Human-readable dump, for logs and test failures.
std::string describe(const ValuePtr& v, int indent = 0);

}  // namespace resonate::plist
