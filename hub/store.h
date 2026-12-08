// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// SQLite store for crate-hub metrics retention.
//
// 1.1.114: one connection shared by the poller threads and the HTTP
// threads, so every use is under a mutex (and a busy timeout); a row per
// poll keeps reachable + the container count, the container JSON only
// when it changed (HistoryPure::storeContainers); every sqlite3_step is
// checked; prune() is called by the poller on a schedule; history()
// reads it back for GET /api/v1/history.

#pragma once

#include "history_pure.h"

#include <map>
#include <mutex>
#include <string>
#include <vector>
#include <sqlite3.h>

namespace CrateHub {

class Store {
public:
  explicit Store(const std::string &dbPath);
  ~Store();

  // Record a poll result. `containerCount` < 0: unknown (the poll failed);
  // `containers` is stored only when it differs from the node's last one.
  void recordPoll(const std::string &nodeName, bool reachable, long containerCount,
                  const std::string &hostInfo, const std::string &containers);

  // Prune data older than the retention period; the number of rows gone
  // (-1 on an error).
  long prune(long retentionHours = HistoryPure::kDefaultRetentionHours);

  // The samples of the last `hours` (one node, or all when `node` is
  // empty), oldest first, at most HistoryPure::kMaxHistoryRows.
  std::vector<HistoryPure::Sample> history(const std::string &node, long hours);

private:
  sqlite3 *db_ = nullptr;
  std::mutex mutex_;
  std::map<std::string, std::string> lastContainers_;   // node -> the JSON stored last
  unsigned errors_ = 0;
  void initSchema();
  void reportError(const char *what);
};

}
