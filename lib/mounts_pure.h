// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for 1.1.63 (TODO §17.6 — firejail --read-only,
// --private-tmp / --tmpfs, --private-etc):
//
//   dirs:
//       share:
//           - $HOME/Documents:ro             # scalar with the :ro suffix
//           - [$HOME/Music, /mnt/music, ro]  # [jail, host, ro|rw]
//   tmpfs:
//       - /tmp                               # list form: no size limit
//       - $HOME/.cache
//   tmpfs:
//       /tmp: 512m                           # map form: path -> size
//       $HOME/.cache:                        # null = no limit
//   etc:
//       keep: [localtime, hosts, ssl]        # host /etc entries copied into
//                                            # the jail's /etc at create time
//
// Strings only; lib/spec.cpp parses, lib/run.cpp and lib/create.cpp act.
//

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace MountsPure {

// A share entry's ":ro" / ":rw" suffix. Strips it from `path`; returns
// true for ":ro". A path without a suffix is left alone (false).
bool splitRoSuffix(std::string &path);

// A third share-list element: "ro" -> true, "rw" -> false, anything
// else -> err filled, false.
bool parseRoFlag(const std::string &flag, bool &readOnly, std::string &err);

// tmpfs `size`: decimal digits with an optional k/m/g suffix (either
// case), 1..20 chars, value > 0. "" (no limit) is accepted. Returns ""
// when acceptable, otherwise the reason.
// 1.1.136: and no leading 0, nor over kTmpfsSizeMax. The kernel reads the
// size with strtoq(…, 0) (vfs_getopt_size): "010m" is octal, 8m, and
// "08m" is no number at all — tmpfs then drops the size and mounts with
// no limit, as it does for one past OFF_MAX.
std::string validateTmpfsSize(const std::string &size);

// 1.1.136: the largest tmpfs size taken (4 EiB; the kernel holds to any
// size up to OFF_MAX less a page).
constexpr uint64_t kTmpfsSizeMax = 1ULL << 62;

// 1.1.136: a size validateTmpfsSize takes, in bytes as the kernel reads
// it (each k/m/g step times 1024). false: not such a size.
bool tmpfsSizeBytes(const std::string &size, uint64_t &bytes);

// 1.1.136: bytes as a tmpfs size, in the largest unit that divides it
// exactly: 67108864 -> "64m", 1536 -> "1536", 3221225472 -> "3g".
std::string formatTmpfsSize(uint64_t bytes);

// 1.1.136: the size a per-user caller's tmpfs mounts with: the one it
// asked for when that is at most maxBytes, maxBytes when it asked for
// none (crated.conf rootless.quotas.tmpfs_size; 0: no limit, the size
// stays as asked). "" and `effective`, or why not.
std::string perUserTmpfsSize(const std::string &size, uint64_t maxBytes, std::string &effective);

// tmpfs mount point as written in the spec: "/..." or "$HOME/...", no
// "." or ".." components, not "/" itself and not one of the directories
// the jail cannot do without (/dev /proc /etc /bin /sbin /lib /libexec
// /usr /usr/local /var/run — the writable layer stays, tmpfs on top of
// them would hide the jail's own files).
std::string validateTmpfsPath(const std::string &path);

// etc/keep entry: one name under /etc (no "/", not "." or "..", no
// whitespace or shell metacharacters, <= 128 chars).
std::string validateEtcKeepName(const std::string &name);

// `path` is `dir` itself or inside it (both absolute, no trailing slash
// on dir).
bool isUnder(const std::string &path, const std::string &dir);

// 1.1.70: true for a tmpfs at or above one of the jail directories
// `crate run` mounts the host's GUI sockets into while it sets up X11
// (/tmp/.X11-unix, /tmp/wayland). Such a tmpfs is mounted before that
// GUI setup; mounted after it, as every tmpfs was, `tmpfs: [/tmp]` in
// the firefox and chromium profiles covered the X11 socket and the
// browser could not open a display. Other tmpfs entries keep their
// place after the shares.
bool tmpfsMountedBeforeGui(const std::string &tmpfsPath);

// nmount(2) parameters for one tmpfs mount: {"size", ...}, {"uid", ...},
// {"gid", ...}, {"mode", ...}. Inside the user's home the mount belongs
// to the user with mode 0700; elsewhere root owns it with the sticky
// 01777 of a shared /tmp. Empty strings are left out.
std::vector<std::pair<std::string, std::string>>
tmpfsParams(const std::string &size, bool underHome, unsigned uid, unsigned gid);

// 1.1.77: a mount point as nmount(2) gets it and realpath(3) gives it
// back: repeated slashes collapsed, "." components and a trailing slash
// dropped ("/" stays "/"). ".." is kept — realpath resolves it through
// the file system, so a path with it never compares equal and is
// refused. Mount compares the two to refuse a mount point with a
// symlink on the way.
std::string normalizeMountPoint(const std::string &path);

// privops-side validators for mount_tmpfs fields.
std::string validateDecimal(const std::string &s, const char *what);   // uid / gid: 1..10 digits
std::string validateOctalMode(const std::string &mode);                // 3..5 octal digits

} // namespace MountsPure
