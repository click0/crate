// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "gui_registry.h"

#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>

#include <iostream>
#include <sstream>
#include <set>

#include "util.h"
#include "err.h"
#include <rang.hpp>
#include "locs.h"
#include "run_gui_pure.h"   // 1.1.107: findGuiTarget
#include "jail_query.h"     // 1.1.107: a jid target
#include "runtime_paths_pure.h"   // 1.1.80: guiRegistryFile
#include <sys/stat.h>

#define ERR(msg...) ERR2("gui registry", msg)

namespace Ctx {

GuiRegistry::GuiRegistry()
: fd(-1), inMemory(false), changed(false)
{ }

GuiRegistry::~GuiRegistry() {
  if (fd != -1)
    WARN("GuiRegistry: closing file on destructor: " << file())
  if (fd != -1 && ::close(fd) == -1)
    WARN("GuiRegistry: unable to close the file " << file() << ": " << strerror(errno))
}

std::unique_ptr<GuiRegistry> GuiRegistry::lock() {
  auto ctx = std::make_unique<GuiRegistry>();
  ctx->fd = ::open(file().c_str(), O_RDWR|O_CREAT|O_EXLOCK, 0600);
  if (ctx->fd == -1)
    ERR("failed to open file " << file() << ": " << strerror(errno))
  return ctx;
}

void GuiRegistry::unlock() {
  if (changed)
    writeToFile();
  if (::close(fd) == -1) {
    fd = -1;
    ERR("failed to close file " << file() << ": " << strerror(errno))
  }
  fd = -1;
}

unsigned GuiRegistry::allocateDisplay(pid_t ownerPid) {
  if (!inMemory)
    readIntoMemory();
  garbageCollect();
  // find the lowest unused display number starting from 10
  std::set<unsigned> usedDisplays;
  for (auto &kv : entries)
    usedDisplays.insert(kv.second.displayNum);
  // 1.1.80: and not one an X server already has — the registries are
  // per user now, and a display of another user (or of an X server
  // crate did not start) is not in this one
  auto taken = [](unsigned n) {
    struct stat st;
    return ::lstat(("/tmp/.X11-unix/X" + std::to_string(n)).c_str(), &st) == 0 ||
           ::lstat(("/tmp/.X" + std::to_string(n) + "-lock").c_str(), &st) == 0;
  };
  unsigned disp = 10;
  while (usedDisplays.count(disp) || taken(disp))
    disp++;
  return disp;
}

void GuiRegistry::registerEntry(const GuiEntry &entry) {
  if (!inMemory)
    readIntoMemory();
  garbageCollect();
  entries[entry.ownerPid] = entry;
  changed = true;
}

void GuiRegistry::unregisterEntry(pid_t ownerPid) {
  if (!inMemory)
    readIntoMemory();
  entries.erase(ownerPid);
  changed = true;
}

std::vector<GuiEntry> GuiRegistry::getEntries() {
  if (!inMemory)
    readIntoMemory();
  garbageCollect();
  std::vector<GuiEntry> result;
  for (auto &kv : entries)
    result.push_back(kv.second);
  return result;
}

const GuiEntry* GuiRegistry::findByTarget(const std::string &target, unsigned *matches) const {
  // 1.1.107: RunGuiPure::findGuiTarget — a jid is a jid (it was taken
  // for a display number or a pid), ":N" a display, and a container name
  // that two sessions share is ambiguous instead of the first one found.
  std::vector<GuiEntry> list;
  std::vector<const GuiEntry*> ptrs;
  for (auto &kv : entries) {
    list.push_back(kv.second);
    ptrs.push_back(&kv.second);
  }
  std::string jidPath;
  if (auto jid = RunGuiPure::guiTargetJid(target); jid > 0)
    if (auto j = JailQuery::getJailByJid(jid))
      jidPath = j->path;
  auto m = RunGuiPure::findGuiTarget(list, target, jidPath);
  if (matches) *matches = m.matches;
  return m.index < 0 ? nullptr : ptrs[(size_t)m.index];
}

std::string GuiRegistry::file() {
  // 1.1.80: per user (RuntimePathsPure::guiRegistryFile); root's is
  // still Locations::ctxGuiRegistryFilePath
  return RuntimePathsPure::guiRegistryFile((uint32_t)::geteuid());
}

void GuiRegistry::readIntoMemory() {
  // format: "ownerPid displayNum xServerPid vncPort wsPort mode jailName [xauthFile|- [jailPath]]\n"
  for (auto const &line : Util::Fs::readFileLines(fd)) {
    std::istringstream is(line);
    GuiEntry e;
    e.wsPort = 0;
    if (is >> e.ownerPid >> e.displayNum >> e.xServerPid >> e.vncPort >> e.wsPort >> e.mode >> e.jailName) {
      is >> e.xauthFile;   // 1.1.78: optional
      if (e.xauthFile == "-") e.xauthFile.clear();   // 1.1.107: a placeholder before the jail path
      is >> e.jailPath;    // 1.1.107: optional
      entries[e.ownerPid] = e;
    }
  }
  inMemory = true;
}

void GuiRegistry::writeToFile() const {
  std::ostringstream ss;
  for (auto &kv : entries) {
    auto &e = kv.second;
    ss << e.ownerPid << " " << e.displayNum << " " << e.xServerPid
       << " " << e.vncPort << " " << e.wsPort << " " << e.mode << " " << e.jailName;
    if (!e.xauthFile.empty() || !e.jailPath.empty())
      ss << " " << (e.xauthFile.empty() ? std::string("-") : e.xauthFile);
    if (!e.jailPath.empty())
      ss << " " << e.jailPath;   // 1.1.107
    ss << std::endl;
  }
  if (::ftruncate(fd, 0) == -1)
    ERR("failed to truncate file " << file() << ": " << strerror(errno) << " (fd=" << fd << ")")
  if (::lseek(fd, 0, SEEK_SET) == -1)
    ERR("failed to seek in file " << file() << ": " << strerror(errno) << " (fd=" << fd << ")")
  Util::Fs::writeFile(ss.str(), fd);
}

void GuiRegistry::garbageCollect() {
  auto it = entries.begin();
  while (it != entries.end()) {
    if (::kill(it->first, 0) == -1 && errno == ESRCH) {
      it = entries.erase(it); // owner PID doesn't exist
      changed = true;
    } else {
      ++it;
    }
  }
}

}
