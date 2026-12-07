// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

#include <unistd.h>

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace Ctx {

// GUI session entry: tracks one running X server (Xephyr or Xvfb) for a crate jail
struct GuiEntry {
  pid_t ownerPid;       // crate process PID that owns this session
  unsigned displayNum;  // X display number (:10, :11, ...)
  pid_t xServerPid;     // Xephyr or Xvfb PID
  unsigned vncPort;     // VNC port (0 = no VNC), e.g. 5910
  unsigned wsPort;      // websockify port (0 = no noVNC), e.g. 6010
  std::string mode;     // "nested" (Xephyr), "headless" (Xvfb), "shared"
  std::string jailName; // jail name (e.g. "jail-firefox-abc123")
  // 1.1.78: the host Xauthority file of an X server crate started (it
  // runs with -auth), "" for shared / compositor sessions. An optional
  // 8th field of the registry line: older readers stop at the 7th.
  std::string xauthFile;
  // 1.1.107: the jail's directory, the optional 9th field (the 8th is
  // then "-" when there is no xauthFile) — how `crate gui focus <jid>`
  // finds the session of a jail the kernel names by its jid.
  std::string jailPath;
};

// Lockfile-based GUI registry, following the FwSlots pattern from ctx.h.
// Tracks display number allocations and X server sessions in
// /var/run/crate/ctx-gui-registry.
class GuiRegistry {
  int fd;
  std::map<pid_t, GuiEntry> entries; // ownerPid -> entry
  bool inMemory;
  bool changed;
public:
  GuiRegistry();
  ~GuiRegistry();
  static std::unique_ptr<GuiRegistry> lock();
  void unlock();

  // Allocate the next available display number (starting from 10)
  unsigned allocateDisplay(pid_t ownerPid);

  // Register a full GUI session entry
  void registerEntry(const GuiEntry &entry);

  // Unregister by owner PID
  void unregisterEntry(pid_t ownerPid);

  // Get all current entries (after garbage collection)
  std::vector<GuiEntry> getEntries();

  // 1.1.107: the session `target` names (RunGuiPure::findGuiTarget: jail
  // name, container name, jid, ":N" display, display, owner pid); nullptr
  // when none does — `*matches` (optional) is then >1 when the target was
  // ambiguous (two sessions of one container).
  const GuiEntry* findByTarget(const std::string &target, unsigned *matches = nullptr) const;

private:
  static std::string file();
  void readIntoMemory();
  void writeToFile() const;
  void garbageCollect();
};

}
