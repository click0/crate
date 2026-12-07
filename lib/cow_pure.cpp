// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "cow_pure.h"
#include "pathnames.h"

#include <sstream>

namespace CowPure {

namespace {

bool isLowerHex(const std::string &s) {
  for (char c : s)
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return false;
  return !s.empty();
}

std::string trim(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t'))
    s.pop_back();
  size_t i = 0;
  while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
    i++;
  return s.substr(i);
}

const std::string kImagePrefix = "img-";
const std::string kImageSnap = "img";
constexpr size_t kShaLen = 16;

}

std::string poolOf(const std::string &dataset) {
  auto slash = dataset.find('/');
  return slash == std::string::npos ? dataset : dataset.substr(0, slash);
}

std::string cowRoot(const std::string &pool) {
  return pool + "/crate/cow";
}

std::string nameDataset(const std::string &root, const std::string &name) {
  return root + "/" + name;
}

std::string imageDataset(const std::string &root, const std::string &name, const std::string &sha256) {
  return nameDataset(root, name) + "/" + kImagePrefix + sha256.substr(0, kShaLen);
}

std::string imageSnapshot(const std::string &root, const std::string &name, const std::string &sha256) {
  return imageDataset(root, name, sha256) + "@" + kImageSnap;
}

std::string stateDataset(const std::string &root, const std::string &name) {
  return nameDataset(root, name) + "/state";
}

std::string parseSha256(const std::string &output) {
  auto s = trim(output);
  return s.size() == 64 && isLowerHex(s) ? s : "";
}

std::string imageShaOfOrigin(const std::string &origin, const std::string &root, const std::string &name) {
  const std::string prefix = nameDataset(root, name) + "/" + kImagePrefix;
  const std::string suffix = "@" + kImageSnap;
  if (origin.size() != prefix.size() + kShaLen + suffix.size()
      || origin.compare(0, prefix.size(), prefix) != 0
      || origin.compare(origin.size() - suffix.size(), suffix.size(), suffix) != 0)
    return "";
  auto sha = origin.substr(prefix.size(), kShaLen);
  return isLowerHex(sha) ? sha : "";
}

std::vector<std::string> staleImages(const std::string &listing, const std::string &root,
                                     const std::string &name, const std::string &keepSha256) {
  std::vector<std::string> out;
  const std::string prefix = nameDataset(root, name) + "/" + kImagePrefix;
  const std::string keep = imageDataset(root, name, keepSha256);
  std::istringstream in(listing);
  std::string line;
  while (std::getline(in, line)) {
    line = trim(line);
    if (line.size() != prefix.size() + kShaLen || line.compare(0, prefix.size(), prefix) != 0
        || !isLowerHex(line.substr(prefix.size())) || line == keep)
      continue;
    out.push_back(line);
  }
  return out;
}

bool isStateDataset(const std::string &dataset) {
  // <pool>/crate/cow/<name>/state
  const std::string tail = "/state";
  if (dataset.size() <= tail.size() || dataset.compare(dataset.size() - tail.size(), tail.size(), tail) != 0)
    return false;
  auto rest = dataset.substr(0, dataset.size() - tail.size());   // <pool>/crate/cow/<name>
  auto slash = rest.rfind('/');
  if (slash == std::string::npos || slash + 1 >= rest.size()) return false;
  auto name = rest.substr(slash + 1);
  if (name.find('@') != std::string::npos) return false;
  auto root = rest.substr(0, slash);    // <pool>/crate/cow
  auto pool = poolOf(root);
  return !pool.empty() && root == cowRoot(pool);
}

std::string whyNoZfsRootfs(const std::string &what, bool warmBase, bool zfsEnable, bool root,
                           const std::string &jailsDataset) {
  if (warmBase)
    return what + " is not for a --warm-base run, whose root is a clone of its template already";
  if (!zfsEnable)
    return what + " needs ZFS datasets, and crate.yml says zfs_enable: false";
  if (!root)
    return what + " needs root: zfs(8) snapshots and clones, and no privops verb does it for a rootless run";
  if (jailsDataset.empty())
    return what + " needs the jails directory on ZFS";
  return "";
}

std::vector<std::string> createArgv(const std::string &dataset, const std::vector<std::string> &props) {
  std::vector<std::string> a{CRATE_PATH_ZFS, "create"};
  a.insert(a.end(), props.begin(), props.end());
  a.push_back(dataset);
  return a;
}

std::vector<std::string> mountArgv(const std::string &dataset) {
  return {CRATE_PATH_ZFS, "mount", dataset};
}

std::vector<std::string> unmountArgv(const std::string &dataset, bool force) {
  if (force)
    return {CRATE_PATH_ZFS, "unmount", "-f", dataset};
  return {CRATE_PATH_ZFS, "unmount", dataset};
}

std::vector<std::string> setArgv(const std::string &dataset, const std::string &prop) {
  return {CRATE_PATH_ZFS, "set", prop, dataset};
}

std::vector<std::string> snapshotArgv(const std::string &snapshot) {
  return {CRATE_PATH_ZFS, "snapshot", snapshot};
}

std::vector<std::string> cloneArgv(const std::string &snapshot, const std::string &target,
                                   const std::vector<std::string> &props) {
  std::vector<std::string> a{CRATE_PATH_ZFS, "clone"};
  a.insert(a.end(), props.begin(), props.end());
  a.push_back(snapshot);
  a.push_back(target);
  return a;
}

std::vector<std::string> existsArgv(const std::string &datasetOrSnapshot) {
  return {CRATE_PATH_ZFS, "list", "-H", "-o", "name", "-t", "filesystem,snapshot", datasetOrSnapshot};
}

std::vector<std::string> childrenArgv(const std::string &dataset) {
  return {CRATE_PATH_ZFS, "list", "-H", "-o", "name", "-t", "filesystem", "-d", "1", dataset};
}

std::vector<std::string> originArgv(const std::string &dataset) {
  return {CRATE_PATH_ZFS, "get", "-H", "-o", "value", "origin", dataset};
}

std::vector<std::string> peekArgv(const std::string &archive, const std::string &dir, const std::string &member) {
  return {CRATE_PATH_TAR, "-xqf", archive, "-C", dir, member};
}

std::string unionUpperPersistent(const std::string &name) {
  return "/var/db/crate/cow/" + name;
}

std::string unionUpperEphemeral(const std::string &jailPath) {
  return jailPath + ".cow";
}

std::string baseSnapshot(const std::string &sourceDataset, const std::string &hex) {
  return sourceDataset + "@crate-base-" + hex;
}

std::string validateBaseContainerName(const std::string &name) {
  if (name.empty() || name.size() > 128)
    return "base_container/name must be 1..128 characters";
  if (name == "." || name == "..")
    return "base_container/name cannot be '" + name + "'";
  for (char c : name)
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || c == '.' || c == '_' || c == '-'))
      return "base_container/name '" + name + "': only [A-Za-z0-9._-] (a container name, jail name or jid)";
  return "";
}

}
