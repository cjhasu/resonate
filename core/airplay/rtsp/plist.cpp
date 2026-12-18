#include "core/airplay/rtsp/plist.h"

#include <algorithm>

#include <cstring>
#include <functional>

namespace resonate::plist {
namespace {

constexpr char kMagic[] = "bplist00";

// Collects every distinct value into the object table, parents after children
// is not required by the format, but keeping a stable order makes the output
// reproducible, which matters for tests.
struct Flattener {
  std::vector<ValuePtr> objects;
  std::map<const Value*, uint64_t> index;

  uint64_t add(const ValuePtr& v) {
    auto it = index.find(v.get());
    if (it != index.end()) return it->second;
    const uint64_t id = objects.size();
    objects.push_back(v);
    index[v.get()] = id;

    switch (v->type()) {
      case Type::kArray:
        for (const auto& child : v->as_array()) add(child);
        break;
      case Type::kDict:
        // Keys first, then values — the format stores two parallel ref lists.
        for (const auto& kv : v->entries()) add(Value::string(kv.first));
        for (const auto& kv : v->entries()) add(kv.second);
        break;
      default:
        break;
    }
    return id;
  }
};

void put_sized_int(Bytes& out, uint64_t value, size_t size) {
  for (size_t i = 0; i < size; ++i) {
    out.push_back(static_cast<uint8_t>(value >> ((size - 1 - i) * 8)));
  }
}

// Objects longer than 14 elements carry their count in a trailing int.
void put_marker(Bytes& out, uint8_t nibble, size_t count) {
  if (count < 15) {
    out.push_back(static_cast<uint8_t>(nibble << 4 | count));
    return;
  }
  out.push_back(static_cast<uint8_t>(nibble << 4 | 0x0f));
  if (count <= 0xff) {
    out.push_back(0x10);
    put_sized_int(out, count, 1);
  } else if (count <= 0xffff) {
    out.push_back(0x11);
    put_sized_int(out, count, 2);
  } else {
    out.push_back(0x12);
    put_sized_int(out, count, 4);
  }
}

bool is_ascii(const std::string& s) {
  for (unsigned char c : s) {
    if (c >= 0x80) return false;
  }
  return true;
}

}  // namespace

ValuePtr Value::boolean(bool v) {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kBool;
  p->bool_ = v;
  return p;
}

ValuePtr Value::integer(int64_t v) {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kInt;
  p->int_ = v;
  return p;
}

ValuePtr Value::real(double v) {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kReal;
  p->real_ = v;
  return p;
}

ValuePtr Value::string(std::string v) {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kString;
  p->string_ = std::move(v);
  return p;
}

ValuePtr Value::data(Bytes v) {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kData;
  p->data_ = std::move(v);
  return p;
}

ValuePtr Value::array(std::vector<ValuePtr> v) {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kArray;
  p->array_ = std::move(v);
  return p;
}

ValuePtr Value::dict() {
  auto p = std::make_shared<Value>();
  p->type_ = Type::kDict;
  return p;
}

void Value::set(const std::string& key, ValuePtr value) {
  for (auto& kv : dict_) {
    if (kv.first == key) {
      kv.second = std::move(value);
      return;
    }
  }
  dict_.emplace_back(key, std::move(value));
}

ValuePtr Value::get(const std::string& key) const {
  for (const auto& kv : dict_) {
    if (kv.first == key) return kv.second;
  }
  return nullptr;
}

Bytes serialize(const ValuePtr& root) {
  if (!root) return {};

  Flattener flat;
  flat.add(root);

  const size_t object_count = flat.objects.size();
  size_t ref_size = 1;
  if (object_count > 0xff) ref_size = 2;
  if (object_count > 0xffff) ref_size = 4;

  Bytes out;
  put_str(out, kMagic);

  std::vector<uint64_t> offsets(object_count, 0);

  for (size_t i = 0; i < object_count; ++i) {
    offsets[i] = out.size();
    const ValuePtr& v = flat.objects[i];

    switch (v->type()) {
      case Type::kNull:
        out.push_back(0x00);
        break;

      case Type::kBool:
        out.push_back(v->as_bool() ? 0x09 : 0x08);
        break;

      case Type::kInt: {
        const int64_t n = v->as_int();
        if (n >= 0 && n <= 0xff) {
          out.push_back(0x10);
          put_sized_int(out, static_cast<uint64_t>(n), 1);
        } else if (n >= 0 && n <= 0xffff) {
          out.push_back(0x11);
          put_sized_int(out, static_cast<uint64_t>(n), 2);
        } else if (n >= 0 && n <= 0xffffffffll) {
          out.push_back(0x12);
          put_sized_int(out, static_cast<uint64_t>(n), 4);
        } else {
          // Negative values are always stored as 8 bytes, two's complement.
          out.push_back(0x13);
          put_sized_int(out, static_cast<uint64_t>(n), 8);
        }
        break;
      }

      case Type::kReal: {
        out.push_back(0x23);  // 8-byte double
        uint64_t bits;
        const double d = v->as_real();
        std::memcpy(&bits, &d, sizeof(bits));
        put_sized_int(out, bits, 8);
        break;
      }

      case Type::kString: {
        const std::string& s = v->as_string();
        if (is_ascii(s)) {
          put_marker(out, 0x5, s.size());
          put_str(out, s);
        } else {
          // UTF-16BE. AirPlay payloads are ASCII in practice, but device
          // names are not, so this path has to exist.
          std::vector<uint16_t> utf16;
          for (size_t j = 0; j < s.size();) {
            uint32_t cp = static_cast<unsigned char>(s[j]);
            size_t extra = 0;
            if (cp >= 0xf0) { cp &= 0x07; extra = 3; }
            else if (cp >= 0xe0) { cp &= 0x0f; extra = 2; }
            else if (cp >= 0xc0) { cp &= 0x1f; extra = 1; }
            ++j;
            for (size_t k = 0; k < extra && j < s.size(); ++k, ++j) {
              cp = cp << 6 | (static_cast<unsigned char>(s[j]) & 0x3f);
            }
            if (cp >= 0x10000) {
              cp -= 0x10000;
              utf16.push_back(static_cast<uint16_t>(0xd800 | (cp >> 10)));
              utf16.push_back(static_cast<uint16_t>(0xdc00 | (cp & 0x3ff)));
            } else {
              utf16.push_back(static_cast<uint16_t>(cp));
            }
          }
          put_marker(out, 0x6, utf16.size());
          for (uint16_t u : utf16) put_be16(out, u);
        }
        break;
      }

      case Type::kData:
        put_marker(out, 0x4, v->as_data().size());
        put_bytes(out, v->as_data());
        break;

      case Type::kArray: {
        const auto& arr = v->as_array();
        put_marker(out, 0xa, arr.size());
        for (const auto& child : arr) {
          put_sized_int(out, flat.index[child.get()], ref_size);
        }
        break;
      }

      case Type::kDict: {
        // Apple writes dictionary keys in sorted order, and a reader that
        // binary-searches the key array needs them that way. We stored them
        // in insertion order, which produced a plist the receiver could
        // parse structurally while failing to find individual fields.
        auto entries = v->entries();
        std::sort(entries.begin(), entries.end(),
                  [](const std::pair<std::string, ValuePtr>& a,
                     const std::pair<std::string, ValuePtr>& b) {
                    return a.first < b.first;
                  });
        put_marker(out, 0xd, entries.size());
        for (const auto& kv : entries) {
          // Keys were interned as separate string objects.
          auto key = Value::string(kv.first);
          uint64_t id = 0;
          for (size_t j = 0; j < flat.objects.size(); ++j) {
            if (flat.objects[j]->type() == Type::kString &&
                flat.objects[j]->as_string() == kv.first) {
              id = j;
              break;
            }
          }
          put_sized_int(out, id, ref_size);
        }
        for (const auto& kv : entries) {
          put_sized_int(out, flat.index[kv.second.get()], ref_size);
        }
        break;
      }
    }
  }

  const uint64_t offset_table_start = out.size();
  size_t offset_size = 1;
  if (offset_table_start > 0xff) offset_size = 2;
  if (offset_table_start > 0xffff) offset_size = 4;
  for (uint64_t off : offsets) put_sized_int(out, off, offset_size);

  // Trailer: 6 unused bytes, offset size, ref size, counts, root, table start.
  out.insert(out.end(), 6, 0);
  out.push_back(static_cast<uint8_t>(offset_size));
  out.push_back(static_cast<uint8_t>(ref_size));
  put_be64(out, object_count);
  put_be64(out, 0);  // root object index
  put_be64(out, offset_table_start);
  return out;
}

namespace {

struct ParseCtx {
  const uint8_t* data;
  size_t len;
  size_t offset_size;
  size_t ref_size;
  size_t object_count;
  std::vector<uint64_t> offsets;
  std::vector<ValuePtr> cache;
  int depth = 0;
};

uint64_t read_sized(const uint8_t* p, size_t size) {
  uint64_t v = 0;
  for (size_t i = 0; i < size; ++i) v = v << 8 | p[i];
  return v;
}

ValuePtr parse_object(ParseCtx& ctx, uint64_t index);

// Reads the count nibble, following a trailing int when it is 0xf.
bool read_count(ParseCtx& ctx, size_t& pos, uint8_t marker, size_t& count) {
  const size_t nibble = marker & 0x0f;
  if (nibble != 0x0f) {
    count = nibble;
    return true;
  }
  if (pos >= ctx.len) return false;
  const uint8_t size_marker = ctx.data[pos++];
  if ((size_marker & 0xf0) != 0x10) return false;
  const size_t int_size = size_t{1} << (size_marker & 0x0f);
  if (pos + int_size > ctx.len) return false;
  count = static_cast<size_t>(read_sized(ctx.data + pos, int_size));
  pos += int_size;
  return true;
}

ValuePtr parse_at(ParseCtx& ctx, size_t pos) {
  if (pos >= ctx.len) return nullptr;
  const uint8_t marker = ctx.data[pos++];
  const uint8_t high = marker >> 4;

  switch (high) {
    case 0x0:
      if (marker == 0x08) return Value::boolean(false);
      if (marker == 0x09) return Value::boolean(true);
      if (marker == 0x00) return std::make_shared<Value>();
      return nullptr;

    case 0x1: {  // int
      const size_t size = size_t{1} << (marker & 0x0f);
      if (size > 8 || pos + size > ctx.len) return nullptr;
      const uint64_t raw = read_sized(ctx.data + pos, size);
      int64_t v = static_cast<int64_t>(raw);
      if (size == 8) v = static_cast<int64_t>(raw);
      return Value::integer(v);
    }

    case 0x2: {  // real
      const size_t size = size_t{1} << (marker & 0x0f);
      if (pos + size > ctx.len) return nullptr;
      if (size == 8) {
        const uint64_t bits = read_sized(ctx.data + pos, 8);
        double d;
        std::memcpy(&d, &bits, sizeof(d));
        return Value::real(d);
      }
      if (size == 4) {
        const uint32_t bits = static_cast<uint32_t>(read_sized(ctx.data + pos, 4));
        float f;
        std::memcpy(&f, &bits, sizeof(f));
        return Value::real(f);
      }
      return nullptr;
    }

    case 0x4: {  // data
      size_t count = 0;
      if (!read_count(ctx, pos, marker, count)) return nullptr;
      if (pos + count > ctx.len) return nullptr;
      return Value::data(Bytes(ctx.data + pos, ctx.data + pos + count));
    }

    case 0x5: {  // ASCII string
      size_t count = 0;
      if (!read_count(ctx, pos, marker, count)) return nullptr;
      if (pos + count > ctx.len) return nullptr;
      return Value::string(
          std::string(reinterpret_cast<const char*>(ctx.data + pos), count));
    }

    case 0x6: {  // UTF-16BE string
      size_t count = 0;
      if (!read_count(ctx, pos, marker, count)) return nullptr;
      if (pos + count * 2 > ctx.len) return nullptr;
      std::string out;
      for (size_t i = 0; i < count; ++i) {
        const uint32_t u = static_cast<uint32_t>(
            ctx.data[pos + i * 2] << 8 | ctx.data[pos + i * 2 + 1]);
        if (u < 0x80) {
          out.push_back(static_cast<char>(u));
        } else if (u < 0x800) {
          out.push_back(static_cast<char>(0xc0 | u >> 6));
          out.push_back(static_cast<char>(0x80 | (u & 0x3f)));
        } else {
          out.push_back(static_cast<char>(0xe0 | u >> 12));
          out.push_back(static_cast<char>(0x80 | ((u >> 6) & 0x3f)));
          out.push_back(static_cast<char>(0x80 | (u & 0x3f)));
        }
      }
      return Value::string(out);
    }

    case 0xa: {  // array
      size_t count = 0;
      if (!read_count(ctx, pos, marker, count)) return nullptr;
      if (pos + count * ctx.ref_size > ctx.len) return nullptr;
      auto arr = Value::array();
      for (size_t i = 0; i < count; ++i) {
        auto child = parse_object(
            ctx, read_sized(ctx.data + pos + i * ctx.ref_size, ctx.ref_size));
        if (!child) return nullptr;
        arr->push(child);
      }
      return arr;
    }

    case 0xd: {  // dict
      size_t count = 0;
      if (!read_count(ctx, pos, marker, count)) return nullptr;
      if (pos + count * ctx.ref_size * 2 > ctx.len) return nullptr;
      auto d = Value::dict();
      for (size_t i = 0; i < count; ++i) {
        auto key = parse_object(
            ctx, read_sized(ctx.data + pos + i * ctx.ref_size, ctx.ref_size));
        auto val = parse_object(
            ctx, read_sized(ctx.data + pos + (count + i) * ctx.ref_size,
                            ctx.ref_size));
        if (!key || !val || key->type() != Type::kString) return nullptr;
        d->set(key->as_string(), val);
      }
      return d;
    }

    default:
      return nullptr;
  }
}

ValuePtr parse_object(ParseCtx& ctx, uint64_t index) {
  if (index >= ctx.object_count) return nullptr;
  if (ctx.cache[index]) return ctx.cache[index];
  // Containers referencing themselves would recurse forever.
  if (++ctx.depth > 32) return nullptr;
  auto v = parse_at(ctx, static_cast<size_t>(ctx.offsets[index]));
  --ctx.depth;
  ctx.cache[index] = v;
  return v;
}

}  // namespace

std::optional<ValuePtr> parse(const uint8_t* data, size_t len) {
  if (len < 8 + 32) return std::nullopt;
  if (std::memcmp(data, kMagic, 8) != 0) return std::nullopt;

  const uint8_t* trailer = data + len - 32;
  ParseCtx ctx;
  ctx.data = data;
  ctx.len = len;
  ctx.offset_size = trailer[6];
  ctx.ref_size = trailer[7];
  ctx.object_count = static_cast<size_t>(read_sized(trailer + 8, 8));
  const uint64_t root = read_sized(trailer + 16, 8);
  const uint64_t table_start = read_sized(trailer + 24, 8);

  if (ctx.offset_size == 0 || ctx.offset_size > 8) return std::nullopt;
  if (ctx.ref_size == 0 || ctx.ref_size > 8) return std::nullopt;
  if (ctx.object_count == 0 || ctx.object_count > len) return std::nullopt;
  if (table_start + ctx.object_count * ctx.offset_size > len - 32) {
    return std::nullopt;
  }

  ctx.offsets.resize(ctx.object_count);
  for (size_t i = 0; i < ctx.object_count; ++i) {
    ctx.offsets[i] =
        read_sized(data + table_start + i * ctx.offset_size, ctx.offset_size);
    if (ctx.offsets[i] >= len) return std::nullopt;
  }
  ctx.cache.resize(ctx.object_count);

  auto v = parse_object(ctx, root);
  if (!v) return std::nullopt;
  return v;
}

std::string describe(const ValuePtr& v, int indent) {
  if (!v) return "(null)";
  const std::string pad(indent * 2, ' ');
  switch (v->type()) {
    case Type::kNull:   return "null";
    case Type::kBool:   return v->as_bool() ? "true" : "false";
    case Type::kInt:    return std::to_string(v->as_int());
    case Type::kReal:   return std::to_string(v->as_real());
    case Type::kString: return "\"" + v->as_string() + "\"";
    case Type::kData:
      return "<" + std::to_string(v->as_data().size()) + " bytes>";
    case Type::kArray: {
      std::string out = "[\n";
      for (const auto& c : v->as_array()) {
        out += pad + "  " + describe(c, indent + 1) + "\n";
      }
      return out + pad + "]";
    }
    case Type::kDict: {
      std::string out = "{\n";
      for (const auto& kv : v->entries()) {
        out += pad + "  " + kv.first + " = " + describe(kv.second, indent + 1) +
               "\n";
      }
      return out + pad + "}";
    }
  }
  return "?";
}

}  // namespace resonate::plist
