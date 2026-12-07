// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "console_log_pure.h"

#include <sstream>

namespace ConsoleLogPure {

namespace {

std::string isoTime(time_t when) {
  struct tm tmv{};
  ::gmtime_r(&when, &tmv);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
  return buf;
}

}

std::string validateContainer(const std::string &container) {
  if (container.empty() || container.size() > 128)
    return "a container name is 1..128 characters";
  if (container == "." || container == "..")
    return "'" + container + "' is not a container name";
  for (char c : container)
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || c == '.' || c == '_' || c == '-'))
      return "'" + container + "': a container name is [A-Za-z0-9._-]";
  return "";
}

std::string containerLogPath(const std::string &logsDir, const std::string &container) {
  std::string d = logsDir;
  while (d.size() > 1 && d.back() == '/') d.pop_back();
  return d + "/" + container + "/console.log";
}

std::string rootlessLogPath(uint32_t uid, const std::string &container) {
  return "/var/run/crate/" + std::to_string(uid) + "/logs/" + container + "/console.log";
}

std::string startMarker(time_t when, const std::string &container, const std::string &source,
                        int jid, long pid) {
  std::ostringstream s;
  s << "=== " << isoTime(when) << " " << container << ": started from " << source
    << " (jid " << jid << ", crate pid " << pid << ") ===\n";
  return s.str();
}

std::string endMarker(time_t when, const std::string &container, int returnCode,
                      const std::string &reason) {
  std::ostringstream s;
  s << "=== " << isoTime(when) << " " << container << ": exited with code " << returnCode;
  if (!reason.empty() && reason != "exited normally")
    s << " (" << reason << ")";
  s << " ===\n";
  return s.str();
}

bool rotated(bool statOk, uint64_t pathDev, uint64_t pathIno, uint64_t fdDev, uint64_t fdIno) {
  if (!statOk) return true;
  return pathDev != fdDev || pathIno != fdIno;
}

}
