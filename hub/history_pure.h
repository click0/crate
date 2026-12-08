// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.114: the hub's history — what the SQLite store keeps and how it is
// read back. The store was write-only: every poll inserted the full
// container JSON of the node (5760 rows a node a day at the default
// interval), nothing read it, and nothing pruned it unless someone POSTed
// /api/v1/admin/prune. Now a row per poll is small (reachable, container
// count), the JSON is kept only when it changed, the poller prunes past
// `retention_hours` every hour, and GET /api/v1/history reads it. Pure.

#pragma once

#include <string>
#include <vector>

namespace HistoryPure {

constexpr long kDefaultRetentionHours = 48;
constexpr long kMaxRetentionHours = 24 * 366;
constexpr size_t kMaxHistoryRows = 10000;

// `retention_hours` from crate-hub.conf, clamped to 1 .. kMaxRetentionHours.
long clampRetentionHours(long hours);

// The hours a history request may ask for: `requested` (<= 0: 24),
// at most the retention.
long historyHours(long requested, long retentionHours);

struct Sample {
  long ts = 0;            // UNIX seconds
  std::string node;
  bool reachable = false;
  long containers = -1;   // -1: unknown (the poll failed)
};

// {"node":..,"ts":..,"reachable":..,"containers":N|null} objects, a JSON
// array.
std::string renderJson(const std::vector<Sample> &samples);

// Whether a poll's container JSON is stored again: the first time for a
// node, and when it differs from the one stored last.
bool storeContainers(bool havePrevious, const std::string &previous, const std::string &current);

}
