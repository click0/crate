// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "history_pure.h"
#include "../lib/json_pure.h"

#include <sstream>

namespace HistoryPure {

long clampRetentionHours(long hours) {
  if (hours < 1) return 1;
  if (hours > kMaxRetentionHours) return kMaxRetentionHours;
  return hours;
}

long historyHours(long requested, long retentionHours) {
  long h = requested <= 0 ? 24 : requested;
  return h > retentionHours ? retentionHours : h;
}

std::string renderJson(const std::vector<Sample> &samples) {
  std::ostringstream s;
  s << "[";
  for (size_t i = 0; i < samples.size(); i++) {
    const auto &x = samples[i];
    if (i) s << ",";
    s << "{\"node\":" << JsonPure::quote(x.node) << ",\"ts\":" << x.ts
      << ",\"reachable\":" << (x.reachable ? "true" : "false") << ",\"containers\":";
    if (x.containers < 0) s << "null";
    else s << x.containers;
    s << "}";
  }
  s << "]";
  return s.str();
}

bool storeContainers(bool havePrevious, const std::string &previous, const std::string &current) {
  return !havePrevious || previous != current;
}

}
