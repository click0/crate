// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "store.h"

#include <stdexcept>
#include <iostream>

namespace CrateHub {

Store::Store(const std::string &dbPath) {
  if (sqlite3_open(dbPath.c_str(), &db_) != SQLITE_OK)
    throw std::runtime_error(std::string("failed to open SQLite: ") + sqlite3_errmsg(db_));
  sqlite3_busy_timeout(db_, 2000);   // 1.1.114
  initSchema();
}

Store::~Store() {
  if (db_)
    sqlite3_close(db_);
}

void Store::reportError(const char *what) {
  // the first few, then every 100th: a full disk is not a log flood
  if (++errors_ <= 5 || errors_ % 100 == 0)
    std::cerr << "crate-hub: store: " << what << ": " << sqlite3_errmsg(db_)
              << " (" << errors_ << " errors so far)" << std::endl;
}

void Store::initSchema() {
  const char *sql = R"(
    CREATE TABLE IF NOT EXISTS polls (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      node_name TEXT NOT NULL,
      timestamp INTEGER DEFAULT (strftime('%s','now')),
      host_info TEXT,
      containers TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_polls_node_ts ON polls(node_name, timestamp);
    CREATE INDEX IF NOT EXISTS idx_polls_ts ON polls(timestamp);
  )";
  char *err = nullptr;
  if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
    std::string msg = std::string("SQLite schema error: ") + err;
    sqlite3_free(err);
    throw std::runtime_error(msg);
  }
  // 1.1.114: a store made by an earlier release gains the two columns
  // (an "duplicate column" error means it has them already)
  for (const char *alter : {"ALTER TABLE polls ADD COLUMN reachable INTEGER",
                            "ALTER TABLE polls ADD COLUMN container_count INTEGER"})
    sqlite3_exec(db_, alter, nullptr, nullptr, nullptr);
}

void Store::recordPoll(const std::string &nodeName, bool reachable, long containerCount,
                       const std::string &hostInfo, const std::string &containers) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = lastContainers_.find(nodeName);
  const bool full = reachable && !containers.empty()
    && HistoryPure::storeContainers(it != lastContainers_.end(),
                                    it == lastContainers_.end() ? std::string() : it->second, containers);
  const char *sql = "INSERT INTO polls (node_name, reachable, container_count, host_info, containers) "
                    "VALUES (?, ?, ?, ?, ?)";
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    reportError("prepare insert");
    return;
  }
  sqlite3_bind_text(stmt, 1, nodeName.c_str(), -1, SQLITE_TRANSIENT);
  sqlite3_bind_int(stmt, 2, reachable ? 1 : 0);
  if (containerCount >= 0) sqlite3_bind_int64(stmt, 3, containerCount);
  else sqlite3_bind_null(stmt, 3);
  if (full) {
    sqlite3_bind_text(stmt, 4, hostInfo.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 5, containers.c_str(), -1, SQLITE_TRANSIENT);
  } else {
    sqlite3_bind_null(stmt, 4);
    sqlite3_bind_null(stmt, 5);
  }
  if (sqlite3_step(stmt) != SQLITE_DONE)
    reportError("insert");
  else if (full)
    lastContainers_[nodeName] = containers;
  sqlite3_finalize(stmt);
}

long Store::prune(long retentionHours) {
  std::lock_guard<std::mutex> lock(mutex_);
  const char *sql = "DELETE FROM polls WHERE timestamp < strftime('%s','now') - ?";
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    reportError("prepare prune");
    return -1;
  }
  sqlite3_bind_int64(stmt, 1, (sqlite3_int64)HistoryPure::clampRetentionHours(retentionHours) * 3600);
  long gone = -1;
  if (sqlite3_step(stmt) != SQLITE_DONE)
    reportError("prune");
  else
    gone = sqlite3_changes(db_);
  sqlite3_finalize(stmt);
  return gone;
}

std::vector<HistoryPure::Sample> Store::history(const std::string &node, long hours) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<HistoryPure::Sample> out;
  const char *sql = node.empty()
    ? "SELECT timestamp, node_name, reachable, container_count FROM polls "
      "WHERE timestamp >= strftime('%s','now') - ?1 ORDER BY timestamp, id LIMIT ?2"
    : "SELECT timestamp, node_name, reachable, container_count FROM polls "
      "WHERE timestamp >= strftime('%s','now') - ?1 AND node_name = ?3 ORDER BY timestamp, id LIMIT ?2";
  sqlite3_stmt *stmt = nullptr;
  if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
    reportError("prepare history");
    return out;
  }
  sqlite3_bind_int64(stmt, 1, (sqlite3_int64)hours * 3600);
  sqlite3_bind_int64(stmt, 2, (sqlite3_int64)HistoryPure::kMaxHistoryRows);
  if (!node.empty()) sqlite3_bind_text(stmt, 3, node.c_str(), -1, SQLITE_TRANSIENT);
  int rc;
  while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
    HistoryPure::Sample s;
    s.ts = (long)sqlite3_column_int64(stmt, 0);
    auto *n = sqlite3_column_text(stmt, 1);
    s.node = n ? (const char *)n : "";
    // a row of an earlier release has no reachable column value: it was
    // stored only for a fresh sample, so reachable
    s.reachable = sqlite3_column_type(stmt, 2) == SQLITE_NULL || sqlite3_column_int(stmt, 2) != 0;
    s.containers = sqlite3_column_type(stmt, 3) == SQLITE_NULL ? -1 : (long)sqlite3_column_int64(stmt, 3);
    out.push_back(s);
  }
  if (rc != SQLITE_DONE)
    reportError("history");
  sqlite3_finalize(stmt);
  return out;
}

}
