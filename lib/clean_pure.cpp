// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "clean_pure.h"
#include "runtime_paths_pure.h"   // 1.1.153: crateJailRootOf

namespace CleanPure {

JailFate jailFate(const JailState &s) {
  if (s.dirLocked || (s.pidKnown && s.pidAlive)) return JailFate::Live;
  if (!s.callerRoot || s.processes != 0 || s.children != 0) return JailFate::LeftAlone;
  return JailFate::Remove;
}

bool isUnder(const std::string &path, const std::string &dir) {
  if (dir.empty()) return false;
  return path == dir ||
         (path.size() > dir.size() && path.compare(0, dir.size(), dir) == 0 && path[dir.size()] == '/');
}

std::vector<Util::Fs::MountEntry> leftMounts(const std::vector<Util::Fs::MountEntry> &mounts,
                                             const std::string &dir, const std::string &view) {
  std::vector<Util::Fs::MountEntry> out;
  for (auto m = mounts.rbegin(); m != mounts.rend(); ++m) {
    if (!isUnder(m->on, dir) && !isUnder(m->on, view)) continue;
    const bool itself = m->on == dir || m->on == view;
    if (itself ? m->fstype == "unionfs"
               : m->fstype == "devfs" || m->fstype == "nullfs" || m->fstype == "tmpfs")
      out.push_back(*m);
  }
  return out;
}

bool isSocketDirName(const std::string &name) {
  constexpr size_t kRandom = 8;
  if (name.size() <= kRandom) return false;
  const std::string prefix = name.substr(0, name.size() - kRandom);
  bool known = false;
  for (const char *p : {"crate-wl-", "crate-wlraw-", "crate-au-", ".crate-", ".crate-host-", ".crate-sock-"})
    if (prefix == p) known = true;
  if (!known) return false;
  for (size_t i = prefix.size(); i < name.size(); i++) {
    const char c = name[i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) return false;
  }
  return true;
}

std::string socketDirShown(const Util::Fs::MountEntry &m) {
  if (m.fstype != "nullfs" || m.from.empty() || m.from[0] != '/' || !isSocketDirName(leafOf(m.from)) ||
      !RuntimePathsPure::crateJailRootOf(m.from).empty())
    return "";
  return withoutTrailingSlash(m.from);
}

std::string withoutTrailingSlash(std::string path) {
  while (path.size() > 1 && path.back() == '/') path.pop_back();
  return path;
}

std::string leafOf(const std::string &path) {
  size_t end = path.size();
  while (end > 0 && path[end - 1] == '/') end--;
  const size_t slash = end == 0 ? std::string::npos : path.rfind('/', end - 1);
  const size_t from = slash == std::string::npos ? 0 : slash + 1;
  return path.substr(from, end - from);
}

} // namespace CleanPure
