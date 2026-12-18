#include <cstdio>
#include <cstdlib>

#include "core/util/log.h"
#include "tests/test_harness.h"

int main(int argc, char** argv) {
  // Keep library logging out of the test transcript unless asked for.
  if (!getenv("RESONATE_LOG")) resonate::set_log_level(resonate::LogLevel::kOff);
  const char* filter = argc > 1 ? argv[1] : nullptr;
  printf("resonate core tests%s%s\n\n", filter ? " filter=" : "",
         filter ? filter : "");
  return rstest::run_all(filter);
}
