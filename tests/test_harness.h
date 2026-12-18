// Dependency-free test harness: TEST(name) registers, CHECK/REQUIRE assert.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <ostream>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

namespace rstest {

struct Case {
  std::string name;
  std::function<void()> fn;
};

inline std::vector<Case>& registry() {
  static std::vector<Case> cases;
  return cases;
}

struct Registrar {
  Registrar(const char* name, std::function<void()> fn) {
    registry().push_back({name, std::move(fn)});
  }
};

struct Failure {
  std::string what;
};

inline int& failure_count() {
  static int n = 0;
  return n;
}

inline void report(const char* file, int line, const std::string& expr,
                   const std::string& detail, bool fatal) {
  ++failure_count();
  fprintf(stderr, "    FAIL %s:%d  %s%s\n", file, line, expr.c_str(),
          detail.empty() ? "" : ("  " + detail).c_str());
  if (fatal) throw Failure{expr};
}

// uint8_t/int8_t stream as characters, which makes failures unreadable.
template <typename T>
auto printable(const T& v) -> typename std::enable_if<
    std::is_same<T, uint8_t>::value || std::is_same<T, int8_t>::value,
    int>::type {
  return static_cast<int>(v);
}

template <typename T>
auto printable(const T& v) -> typename std::enable_if<
    !(std::is_same<T, uint8_t>::value || std::is_same<T, int8_t>::value),
    const T&>::type {
  return v;
}

// Types without an operator<< (containers, for instance) still need to fail
// readably, so fall back to a size hint rather than refusing to compile.
template <typename T, typename = void>
struct is_streamable : std::false_type {};

template <typename T>
struct is_streamable<T, decltype(void(std::declval<std::ostream&>()
                                      << std::declval<const T&>()))>
    : std::true_type {};

template <typename T>
typename std::enable_if<is_streamable<T>::value, std::string>::type
to_text(const T& v) {
  std::ostringstream os;
  os << printable(v);
  return os.str();
}

template <typename T>
typename std::enable_if<!is_streamable<T>::value, std::string>::type
to_text(const T& v) {
  std::ostringstream os;
  os << "<" << v.size() << " elements>";
  return os.str();
}

template <typename A, typename B>
std::string describe(const A& a, const B& b) {
  return "(got " + to_text(a) + ", want " + to_text(b) + ")";
}

inline int run_all(const char* filter) {
  int passed = 0, failed = 0;
  for (auto& c : registry()) {
    if (filter && c.name.find(filter) == std::string::npos) continue;
    int before = failure_count();
    printf("  %-56s", c.name.c_str());
    fflush(stdout);
    try {
      c.fn();
    } catch (const Failure&) {
      // already reported
    } catch (const std::exception& e) {
      ++failure_count();
      fprintf(stderr, "    FAIL threw std::exception: %s\n", e.what());
    }
    if (failure_count() == before) {
      printf(" ok\n");
      ++passed;
    } else {
      printf(" FAILED\n");
      ++failed;
    }
  }
  printf("\n%d passed, %d failed\n", passed, failed);
  return failed == 0 ? 0 : 1;
}

}  // namespace rstest

#define RSTEST_CAT2(a, b) a##b
#define RSTEST_CAT(a, b) RSTEST_CAT2(a, b)

#define TEST(name)                                                       \
  static void RSTEST_CAT(rstest_fn_, __LINE__)();                        \
  static ::rstest::Registrar RSTEST_CAT(rstest_reg_, __LINE__)(          \
      name, RSTEST_CAT(rstest_fn_, __LINE__));                           \
  static void RSTEST_CAT(rstest_fn_, __LINE__)()

#define CHECK(expr)                                                      \
  do {                                                                   \
    if (!(expr)) ::rstest::report(__FILE__, __LINE__, #expr, "", false);  \
  } while (0)

#define REQUIRE(expr)                                                    \
  do {                                                                   \
    if (!(expr)) ::rstest::report(__FILE__, __LINE__, #expr, "", true);   \
  } while (0)

#define CHECK_EQ(a, b)                                                   \
  do {                                                                   \
    const auto rstest_a = (a);                                               \
    const auto rstest_b = (b);                                               \
    if (!(rstest_a == rstest_b))                                         \
      ::rstest::report(__FILE__, __LINE__, #a " == " #b,                 \
                       ::rstest::describe(rstest_a, rstest_b), false);   \
  } while (0)

#define REQUIRE_EQ(a, b)                                                 \
  do {                                                                   \
    const auto rstest_a = (a);                                               \
    const auto rstest_b = (b);                                               \
    if (!(rstest_a == rstest_b))                                         \
      ::rstest::report(__FILE__, __LINE__, #a " == " #b,                 \
                       ::rstest::describe(rstest_a, rstest_b), true);    \
  } while (0)
