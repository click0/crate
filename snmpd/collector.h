// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Metrics collector — gathers container state from the kernel's jail
// list, rctl, the jails' own network interfaces and the GUI registry.
// Runs periodically in the main loop, results cached for SNMP GET.

#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <map>

namespace CrateSnmp {

struct ContainerMetrics {
  std::string name;        // 1.1.113: the container name (was the kernel's jail name)
  std::string jailName;    // the kernel's ("web_pid4242", or the jid)
  int jid = 0;
  int state = 0;           // 0=stopped, 1=running, 2=starting, 3=dying
  int cpuPct = 0;          // CPU% × 100 (1.1.113: was the raw percent)
  uint64_t memKB = 0;      // RSS in KB
  uint64_t netRx = 0;      // bytes received (1.1.113: a vnet jail's interfaces)
  uint64_t netTx = 0;      // bytes transmitted
  uint64_t uptimeTicks = 0; // hundredths of a second (1.1.113: since its oldest process)
  int vncPort = 0;
  int wsPort = 0;
  std::string guiMode;
};

class Collector {
public:
  void collect();
  void checkTraps();

  const std::vector<ContainerMetrics>& containers() const { return containers_; }
  // 1.1.113: crate jails only (every jail of the host before), dying
  // ones included — `jls` without -d listed none, so "running" always
  // equalled the total
  unsigned totalCount() const { return containers_.size(); }
  unsigned runningCount() const;

private:
  std::vector<ContainerMetrics> containers_;
  // 1.1.113: by jid — the running containers of the last collection
  std::map<int, std::string> prevRunning_;
  bool primed_ = false;   // the first collection sends no notifications
};

}
