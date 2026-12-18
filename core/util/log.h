// Minimal leveled logger. Routes to __android_log_print on Android, stderr
// elsewhere, so core/ never needs an #ifdef at the call site.
#pragma once

#include <string>

namespace resonate {

enum class LogLevel { kTrace = 0, kDebug, kInfo, kWarn, kError, kOff };

void set_log_level(LogLevel level);
LogLevel log_level();
void log_write(LogLevel level, const char* tag, const char* fmt, ...)
    __attribute__((format(printf, 3, 4)));

}  // namespace resonate

#define RS_LOG(level, ...)                                        \
  do {                                                            \
    if (::resonate::log_level() <= (level))                       \
      ::resonate::log_write((level), RS_LOG_TAG, __VA_ARGS__);    \
  } while (0)

#ifndef RS_LOG_TAG
#define RS_LOG_TAG "resonate"
#endif

#define RS_TRACE(...) RS_LOG(::resonate::LogLevel::kTrace, __VA_ARGS__)
#define RS_DEBUG(...) RS_LOG(::resonate::LogLevel::kDebug, __VA_ARGS__)
#define RS_INFO(...)  RS_LOG(::resonate::LogLevel::kInfo,  __VA_ARGS__)
#define RS_WARN(...)  RS_LOG(::resonate::LogLevel::kWarn,  __VA_ARGS__)
#define RS_ERROR(...) RS_LOG(::resonate::LogLevel::kError, __VA_ARGS__)
