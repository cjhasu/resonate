#include "core/util/log.h"

#include <cstdarg>
#include <cstdio>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace resonate {
namespace {
LogLevel g_level = LogLevel::kInfo;

const char* level_name(LogLevel l) {
  switch (l) {
    case LogLevel::kTrace: return "T";
    case LogLevel::kDebug: return "D";
    case LogLevel::kInfo:  return "I";
    case LogLevel::kWarn:  return "W";
    case LogLevel::kError: return "E";
    default:               return "?";
  }
}
}  // namespace

void set_log_level(LogLevel level) { g_level = level; }
LogLevel log_level() { return g_level; }

void log_write(LogLevel level, const char* tag, const char* fmt, ...) {
  char buf[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

#if defined(__ANDROID__)
  int prio = ANDROID_LOG_INFO;
  switch (level) {
    case LogLevel::kTrace: prio = ANDROID_LOG_VERBOSE; break;
    case LogLevel::kDebug: prio = ANDROID_LOG_DEBUG;   break;
    case LogLevel::kInfo:  prio = ANDROID_LOG_INFO;    break;
    case LogLevel::kWarn:  prio = ANDROID_LOG_WARN;    break;
    case LogLevel::kError: prio = ANDROID_LOG_ERROR;   break;
    default: break;
  }
  __android_log_print(prio, tag, "%s", buf);
#else
  fprintf(stderr, "[%s] %-10s %s\n", level_name(level), tag, buf);
#endif
}

}  // namespace resonate
