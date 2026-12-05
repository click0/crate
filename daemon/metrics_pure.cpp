// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "metrics_pure.h"

#include <sstream>

namespace MetricsPure {

std::map<std::string, std::string> parseRctlUsage(const std::string &rctlOutput) {
  std::map<std::string, std::string> result;
  std::istringstream is(rctlOutput);
  std::string line;
  while (std::getline(is, line)) {
    auto eqPos = line.find('=');
    if (eqPos == std::string::npos) continue;
    result[line.substr(0, eqPos)] = line.substr(eqPos + 1);
  }
  return result;
}

bool jlsFlagIsFalse(const std::string &value) {
  return value == "0" || value == "false" || value == "no";
}

bool cacheFresh(long now, long collectedAt, unsigned ttlSeconds) {
  if (ttlSeconds == 0 || collectedAt < 0) return false;
  if (now < collectedAt) return false;            // clock went backwards: recollect
  return now - collectedAt < (long)ttlSeconds;
}

Access decideAccess(bool requireToken, bool authorizedViewer,
                    const std::vector<std::string> &tokenPools) {
  if (!requireToken) return Access::Allow;
  if (!authorizedViewer) return Access::DenyUnauthorized;
  if (tokenPools.empty()) return Access::Allow;
  for (const auto &p : tokenPools)
    if (p == "*") return Access::Allow;
  return Access::DenyPoolScoped;
}

}
