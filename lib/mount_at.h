// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.119 (TODO §2): mounts and unmounts on a mount point held open, not
// on a path checked first and used after. nmount(2) and unmount(2) look
// their path up again, following symlinks, so a component the jail (or,
// through crated, a tenant) swapped for a symlink between the check and
// the call sent a mount over a host directory — the window that
// realpath() checks (crated since 1.1.35, crate(1) since 1.1.77) left.
//
//   - The mount point is opened without following a symlink (FsBeneath)
//     and mounted on through that descriptor: a child process fchdir()s
//     to it and passes fspath "." (or, for a file, its parent and the
//     leaf name). The kernel mounts on the vnode the child stands on and
//     records its global path; a child, because the working directory is
//     the process's — crated runs privops handlers on several threads.
//   - The source of a nullfs mount is opened the same way, and after the
//     mount the child compares the inode and generation it now sees
//     through the mount point with the source's: a source swapped in
//     between is unmounted again (by fsid) and refused.
//   - An unmount finds the file system through the opened mount point
//     (fstatfs), checks it is mounted exactly there, and unmounts it by
//     its fsid (MNT_BYFSID): a swapped path cannot point it elsewhere.

#pragma once

#include <string>
#include <utility>
#include <vector>

namespace MountAt {

// How the path leading to the mount point is taken.
enum class Walk {
  // crate(1): under a crate jail root (RuntimePathsPure::crateJailRootOf)
  // the root is the host's and is taken as it resolves (a host whose
  // /var/run is a symlink still mounts); everything below it, and any
  // path outside a jail root, is walked without following a symlink.
  JailRootResolved,
  // crated: every component from "/" without following a symlink — the
  // caller's paths are canonical (privops nonCanonicalReason) and the
  // jail directory itself sits in the caller's own tree.
  NoSymlinks,
};

// A mount point (or nullfs source) held open: a directory as itself, any
// other file as its parent directory and the leaf name.
class Point {
public:
  Point(const std::string &path, Walk walk);
  ~Point();
  Point(const Point &) = delete;
  Point &operator=(const Point &) = delete;

  int dirFd() const { return dirFd_; }       // the directory to stand in
  const std::string &name() const { return name_; }   // "." or the leaf
  bool isDir() const { return name_ == "."; }
  const std::string &path() const { return path_; }   // as given
  const std::string &global() const { return global_; } // as the kernel records it
private:
  int dirFd_ = -1;
  std::string name_, path_, global_;
};

// nmount(2) of `fstype` on `at`. `params` are the name/value options
// besides fstype, fspath and errmsg (tmpfs size, …); `source`, when given,
// is the nullfs lower directory, passed as its path and checked after the
// mount (see above). Throws Exception (errno text and the kernel's
// errmsg).
void nmount(const Point &at, const char *fstype,
            const std::vector<std::pair<std::string, std::string>> &params, int flags,
            const Point *source = nullptr);

// unmount(2) of the file system mounted on `path` (walked as `walk`
// says): 0, or an errno with `err` saying what failed. EINVAL when what
// is at `path` is not the root of a file system mounted there.
int unmount(const std::string &path, Walk walk, int flags, std::string &err);

// 1.1.152: unmount(2), without force, of the file system with this fsid
// ("FSID:<n>:<n>", Util::Fs::listMounts) wherever it is: no path is
// looked up. 0, or an errno with `err` saying what failed.
int unmountFs(const std::string &fsid, std::string &err);

// Run argv (argv[0] absolute) standing in the mount point — `devfs -m .`
// on a devfs just mounted there. Throws when it does not exit 0.
void runIn(const Point &at, const std::vector<std::string> &argv, const std::string &what);

}
