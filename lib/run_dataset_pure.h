// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.109: the ZFS dataset of a plain `crate run` jail (TODO §7).
// A plain run extracted its .crate into a directory, so `crate backup`,
// `replicate`, `snapshot`, `template warm` and `limits/disk_quota` had no
// dataset to work on — and until 1.1.72 they took the dataset the
// directory lay in, the host's root. Now root's run creates
// <dataset of the jails directory>/jail-<name>-<hex> mounted at the jail
// directory (the name a --warm-base run gives its clone), and destroys it
// at the end. Pure: no I/O.

#pragma once

#include <string>
#include <vector>

namespace RunDatasetPure {

// Why this run gets a plain directory instead of a dataset of its own;
// "" when it gets one. `zfsEnable` is crate.yml's zfs_enable, `root`
// whether crate runs as root (zfs(8) needs it — no privops verb creates
// a dataset), `parentDataset` the dataset the jails directory lies in
// ("" when that is not ZFS).
std::string whyNoDataset(bool zfsEnable, bool root, const std::string &parentDataset);

// crate.yml's zfs_options ("-o compress=lz4 -o atime=off") as argv
// words for `zfs create`: "-o" "<property>=<value>" pairs, nothing else.
// A property is [a-z][a-z0-9_.:-]*; a value is non-empty, has no blank,
// quote or control character and does not start with '-'. mountpoint and
// canmount are crate's own. Throws std::runtime_error naming the problem.
std::vector<std::string> parseZfsOptions(const std::string &options);

// `zfs create -o mountpoint=<mountpoint> <options…> <dataset>`
std::vector<std::string> buildCreateArgv(const std::string &dataset,
                                         const std::string &mountpoint,
                                         const std::vector<std::string> &options);

}
