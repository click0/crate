// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "warm_pure.h"
#include "pathnames.h"   // 1.1.75: CRATE_PATH_ZFS, was "/sbin/zfs"
#include "name_limits.h"

#include <map>
#include <string>

#include <ctime>
#include <sstream>

namespace WarmPure {

namespace {

bool isAlnum(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
      || (c >= '0' && c <= '9');
}

} // anon

std::string validateTemplateDataset(const std::string &ds) {
  if (ds.empty()) return "template dataset is empty";
  if (ds.size() > 256) return "template dataset longer than 256 chars";
  if (ds.front() == '/' || ds.back() == '/')
    return "template dataset must not start or end with '/'";
  if (ds.find("//") != std::string::npos)
    return "template dataset must not contain empty path segments";
  for (char c : ds) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-' || c == '/';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in template dataset";
      return os.str();
    }
  }
  size_t i = 0;
  while (i < ds.size()) {
    auto slash = ds.find('/', i);
    auto end = (slash == std::string::npos) ? ds.size() : slash;
    auto seg = ds.substr(i, end - i);
    if (seg == "." || seg == "..")
      return "template dataset must not contain '.' or '..' segments";
    if (slash == std::string::npos) break;
    i = slash + 1;
  }
  return "";
}

std::string validateSnapshotSuffix(const std::string &suffix) {
  if (suffix.empty()) return "snapshot suffix is empty";
  if (suffix.size() > 64) return "snapshot suffix longer than 64 chars";
  for (char c : suffix) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-'
                         || c == ':' || c == 'T' || c == '+';
    if (c == '@') return "snapshot suffix must not contain '@'";
    if (c == '/') return "snapshot suffix must not contain '/'";
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in snapshot suffix";
      return os.str();
    }
  }
  return "";
}

std::string warmSnapshotSuffix(long unixEpoch) {
  time_t t = (time_t)unixEpoch;
  std::tm tm{};
  ::gmtime_r(&t, &tm);
  char buf[40];
  std::strftime(buf, sizeof(buf), "warm-%Y-%m-%dT%H:%M:%SZ", &tm);
  return std::string(buf);
}

std::string fullSnapshotName(const std::string &dataset,
                             const std::string &suffix) {
  return dataset + "@" + suffix;
}

std::vector<std::string> buildSnapshotArgv(const std::string &sourceDataset,
                                           const std::string &suffix) {
  return {CRATE_PATH_ZFS, "snapshot", sourceDataset + "@" + suffix};
}

std::vector<std::string> buildCloneArgv(const std::string &sourceDataset,
                                        const std::string &suffix,
                                        const std::string &templateDataset) {
  return {CRATE_PATH_ZFS, "clone",
          sourceDataset + "@" + suffix, templateDataset};
}

std::vector<std::string> buildPromoteArgv(const std::string &templateDataset) {
  return {CRATE_PATH_ZFS, "promote", templateDataset};
}

// --- Warm-base consumer side ---

std::string validateJailName(const std::string &name) {
  if (name.empty()) return "jail name is empty";
  if (name.size() > NameLimits::kJailName)
    return "jail name longer than " + std::to_string(NameLimits::kJailName) + " chars";
  if (name == "." || name == "..") return "jail name is reserved";
  for (char c : name) {
    bool ok = isAlnum(c) || c == '.' || c == '_' || c == '-';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in jail name";
      return os.str();
    }
  }
  return "";
}

std::string warmRunSnapshotSuffix(long unixEpoch) {
  time_t t = (time_t)unixEpoch;
  std::tm tm{};
  ::gmtime_r(&t, &tm);
  char buf[40];
  std::strftime(buf, sizeof(buf), "warmrun-%Y-%m-%dT%H:%M:%SZ", &tm);
  return std::string(buf);
}

std::string warmRunCloneName(const std::string &parentDataset,
                             const std::string &jailName,
                             const std::string &hex) {
  // Same naming convention as Locations::jailDirectoryPath::jail-<name>-<hex>.
  // Caller is responsible for having validated parentDataset (via
  // ZfsOps queries it sees on the host) and jailName (validateJailName).
  return parentDataset + "/jail-" + jailName + "-" + hex;
}

// --- 1.1.106: the run clone's teardown ---

namespace {

// A dataset name as zfs(8) prints it: no '@' / '#', no empty segment, and
// no leading '-' (it goes into an argv). The alphabet is the template one.
bool plainDatasetName(const std::string &ds) {
  return !ds.empty() && ds.front() != '-' && validateTemplateDataset(ds).empty();
}

// One "<clone>@<snap>\t<clones>" line of the listing; false for others.
bool splitSnapshotLine(std::string line, const std::string &clone,
                       std::string &snap, std::string &clones) {
  while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
    line.pop_back();
  auto tab = line.find('\t');
  snap = line.substr(0, tab);
  clones = tab == std::string::npos ? std::string() : line.substr(tab + 1);
  if (clones == "-") clones.clear();
  const std::string prefix = clone + "@";
  return snap.size() > prefix.size() && snap.compare(0, prefix.size(), prefix) == 0
      && snap.find_first_of(" \t", prefix.size()) == std::string::npos;
}

}

std::vector<std::string> buildRunCloneSnapshotsArgv(const std::string &clone) {
  return {CRATE_PATH_ZFS, "list", "-H", "-o", "name,clones", "-t", "snapshot",
          "-s", "createtxg", "-d", "1", clone};
}

std::string runCloneHeir(const std::string &listing, const std::string &clone) {
  std::string heir;
  std::istringstream in(listing);
  std::string line, snap, clones;
  while (std::getline(in, line)) {
    if (!splitSnapshotLine(line, clone, snap, clones) || clones.empty()) continue;
    // the first plain name of this snapshot's clones; a later (newer)
    // snapshot with clones replaces it
    std::istringstream cs(clones);
    std::string c;
    while (std::getline(cs, c, ','))
      if (plainDatasetName(c) && c != clone) { heir = c; break; }
  }
  return heir;
}

std::vector<std::string> runCloneSnapshots(const std::string &listing, const std::string &clone) {
  std::vector<std::string> out;
  std::istringstream in(listing);
  std::string line, snap, clones;
  while (std::getline(in, line))
    if (splitSnapshotLine(line, clone, snap, clones))
      out.push_back(snap);
  return out;
}

std::vector<std::string> buildDestroyRunCloneArgv(const std::string &clone) {
  return {CRATE_PATH_ZFS, "destroy", "-r", clone};
}

std::vector<std::string> buildChildOriginsArgv(const std::string &parent) {
  return {CRATE_PATH_ZFS, "list", "-H", "-o", "name,origin", "-t", "filesystem", "-d", "1", parent};
}

std::map<std::string, std::string> parseNameOrigin(const std::string &listing) {
  std::map<std::string, std::string> out;
  std::istringstream in(listing);
  std::string line;
  while (std::getline(in, line)) {
    while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
      line.pop_back();
    auto tab = line.find('\t');
    if (tab == std::string::npos || tab == 0) continue;
    out[line.substr(0, tab)] = line.substr(tab + 1);
  }
  return out;
}

bool isRunClone(const std::string &dataset, const std::string &dirName,
                const std::string &origin) {
  if (dirName.compare(0, 5, "jail-") != 0 || dirName.size() <= 5) return false;
  if (!plainDatasetName(dataset)) return false;
  const std::string tail = "/" + dirName;
  if (dataset.size() <= tail.size()
      || dataset.compare(dataset.size() - tail.size(), tail.size(), tail) != 0)
    return false;
  auto at = origin.find('@');
  if (at == std::string::npos || at == 0) return false;
  return origin.compare(at + 1, 8, "warmrun-") == 0 && origin.size() > at + 9;
}

// --- 1.1.75: trusted spec store ---

std::string trustedStoreDir() { return "/var/db/crate/warm"; }

static bool isGuid(const std::string &g) {
  if (g.empty() || g.size() > 20) return false;
  for (char c : g) if (c < '0' || c > '9') return false;
  return true;
}

std::string trustedSpecPath(const std::string &guid) {
  return isGuid(guid) ? trustedStoreDir() + "/" + guid + ".spec" : "";
}

std::string trustedThinPath(const std::string &guid) {
  return isGuid(guid) ? trustedStoreDir() + "/" + guid + ".thin" : "";
}

std::vector<std::string> buildGuidArgv(const std::string &dataset) {
  return {CRATE_PATH_ZFS, "get", "-H", "-o", "value", "guid", dataset};
}

} // namespace WarmPure
