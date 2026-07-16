#pragma once

#include <Arduino.h>

namespace CloudProtocol {
constexpr uint8_t VERSION = 1;
constexpr size_t MAX_MESSAGE_BYTES = 8 * 1024;
constexpr uint8_t MAX_PENDING_REQUESTS = 8;

inline bool readString(const char *json, size_t length, const char *key, String &value) {
  if (!json || !key || length == 0 || length > MAX_MESSAGE_BYTES) return false;
  String needle;
  needle.reserve(strlen(key) + 3);
  needle += '"'; needle += key; needle += '"';
  const char *begin = json;
  const char *end = json + length;
  const char *p = strstr(begin, needle.c_str());
  if (!p || p >= end) return false;
  p += needle.length();
  while (p < end && isspace(static_cast<unsigned char>(*p))) ++p;
  if (p >= end || *p++ != ':') return false;
  while (p < end && isspace(static_cast<unsigned char>(*p))) ++p;
  if (p >= end || *p++ != '"') return false;
  value = "";
  value.reserve(64);
  bool escaped = false;
  while (p < end) {
    char c = *p++;
    if (escaped) {
      if (c == 'n') value += '\n';
      else if (c == 'r') value += '\r';
      else if (c == 't') value += '\t';
      else value += c;
      escaped = false;
    } else if (c == '\\') escaped = true;
    else if (c == '"') return true;
    else value += c;
  }
  value = "";
  return false;
}
}
