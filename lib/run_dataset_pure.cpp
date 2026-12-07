// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_dataset_pure.h"
#include "pathnames.h"

#include <sstream>
#include <stdexcept>

namespace RunDatasetPure {

std::string whyNoDataset(bool zfsEnable, bool root, const std::string &parentDataset) {
  if (!zfsEnable)
    return "zfs_enable is false in crate.yml";
  if (!root)
    return "only root creates ZFS datasets (a rootless run keeps a directory)";
  if (parentDataset.empty())
    return "the jails directory is not on ZFS";
  return "";
}

namespace {

bool validProperty(const std::string &p) {
  if (p.empty() || p.size() > 255 || !(p[0] >= 'a' && p[0] <= 'z'))
    return false;
  for (char c : p)
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-'))
      return false;
  return true;
}

bool validValue(const std::string &v) {
  if (v.empty() || v[0] == '-' || v.size() > 1024)
    return false;
  for (unsigned char c : v)
    if (c <= ' ' || c == 0x7f || c == '"' || c == '\'' || c == '\\')
      return false;
  return true;
}

}

std::vector<std::string> parseZfsOptions(const std::string &options) {
  std::vector<std::string> words, out;
  std::istringstream in(options);
  for (std::string w; in >> w; )
    words.push_back(w);
  for (size_t i = 0; i < words.size(); i += 2) {
    if (words[i] != "-o")
      throw std::runtime_error("zfs_options: '" + words[i] + "' — only \"-o <property>=<value>\" pairs are accepted");
    if (i + 1 >= words.size())
      throw std::runtime_error("zfs_options: \"-o\" without a <property>=<value>");
    const auto &kv = words[i + 1];
    auto eq = kv.find('=');
    if (eq == std::string::npos)
      throw std::runtime_error("zfs_options: '" + kv + "' is not <property>=<value>");
    auto prop = kv.substr(0, eq), value = kv.substr(eq + 1);
    if (!validProperty(prop))
      throw std::runtime_error("zfs_options: '" + prop + "' is not a ZFS property name");
    if (prop == "mountpoint" || prop == "canmount")
      throw std::runtime_error("zfs_options: " + prop + " is set by crate (the dataset is mounted on the jail directory)");
    if (!validValue(value))
      throw std::runtime_error("zfs_options: bad value for " + prop + " ('" + value + "')");
    out.push_back("-o");
    out.push_back(kv);
  }
  return out;
}

std::vector<std::string> buildCreateArgv(const std::string &dataset,
                                         const std::string &mountpoint,
                                         const std::vector<std::string> &options) {
  std::vector<std::string> argv{CRATE_PATH_ZFS, "create", "-o", "mountpoint=" + mountpoint};
  argv.insert(argv.end(), options.begin(), options.end());
  argv.push_back(dataset);
  return argv;
}

}
