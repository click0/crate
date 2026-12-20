// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "audit_per_user.h"

#include "../lib/runtime_paths_pure.h"
#include "util.h"                    // 1.1.136: Util::Fs::mountsUnder

#include <fcntl.h>
#include <pwd.h>
#include <sys/mount.h>   // 1.1.126: statfs, nmount
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>

namespace Crated {

namespace {

// Best-effort mkdir of one directory. Idempotent (EEXIST is success).
// Mode 0700: only the operator's uid (and root) can read their audit.
bool mkdirIfNeeded(const std::string &dir, mode_t mode) {
  if (::mkdir(dir.c_str(), mode) == 0) return true;
  if (errno == EEXIST) return true;
  return false;
}

} // anon

std::string ensurePerUserRoot(uint32_t uid) {
  if (uid == 0) return "";   // root: crate(1) makes /var/run/crate/0 itself (1.1.73: misc.cpp)
  std::string dir = RuntimePathsPure::perUserRoot(uid);
  if (!mkdirIfNeeded(dir, 0700))
    return "mkdir(" + dir + "): " + std::strerror(errno);
  struct stat st{};
  if (::lstat(dir.c_str(), &st) != 0)
    return "lstat(" + dir + "): " + std::strerror(errno);
  if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode))
    return dir + " is not a directory";
  gid_t gid = (gid_t)-1;
  if (struct passwd *pw = ::getpwuid((uid_t)uid))
    gid = pw->pw_gid;
  if (st.st_uid != (uid_t)uid || (gid != (gid_t)-1 && st.st_gid != gid)) {
    if (::chown(dir.c_str(), (uid_t)uid, gid) != 0)
      return "chown(" + dir + "): " + std::strerror(errno);
  }
  if ((st.st_mode & 07777) != 0700 && ::chmod(dir.c_str(), 0700) != 0)
    return "chmod(" + dir + "): " + std::strerror(errno);
  return "";
}

std::string ensurePerUserRootNosuid(uint32_t uid) {
  if (uid == 0) return "";
  if (auto e = ensurePerUserRoot(uid); !e.empty()) return e;
  const std::string dir = RuntimePathsPure::perUserRoot(uid);
  struct statfs sf{};
  if (::statfs(dir.c_str(), &sf) != 0)
    return "statfs(" + dir + "): " + std::strerror(errno);
  if ((sf.f_flags & MNT_NOSUID) && dir == sf.f_mntonname) return "";   // in place
  // something mounted under it already (a jail of an older crated)?
  // 1.1.136: getfsstat(2) into a buffer of its own — getmntinfo(3) keeps
  // one static buffer, which the privops listener's threads would share
  for (const auto &m : Util::Fs::mountsUnder(dir))
    if (m != dir)
      return dir + " is not a nosuid mount yet and has mounts under it (" + m +
             "): stop this user's jails once, then run again";
  char fstype[] = "fstype", nullfs[] = "nullfs", fspath[] = "fspath", target[] = "target";
  std::string d1 = dir, d2 = dir;
  struct iovec iov[] = {
    {fstype, sizeof fstype}, {nullfs, sizeof nullfs},
    {fspath, sizeof fspath}, {d1.data(), d1.size() + 1},
    {target, sizeof target}, {d2.data(), d2.size() + 1},
  };
  if (::nmount(iov, sizeof iov / sizeof iov[0], MNT_NOSUID) != 0)
    return "nmount(nullfs " + dir + ", nosuid): " + std::strerror(errno);
  return "";
}

// 1.1.129: a directory root keeps to itself — made 0700 if missing, and
// refused unless it is a plain directory of root's (fixed to 0700)
std::string rootOnlyDir(const std::string &dir) {
  if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    return "mkdir(" + dir + "): " + std::strerror(errno);
  struct stat st{};
  if (::lstat(dir.c_str(), &st) != 0)
    return "lstat(" + dir + "): " + std::strerror(errno);
  if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode) || st.st_uid != 0)
    return dir + " is not a directory of root's";
  if ((st.st_mode & 07777) != 0700 && ::chmod(dir.c_str(), 0700) != 0)
    return "chmod(" + dir + "): " + std::strerror(errno);
  return "";
}

std::string ensurePerUserView(uint32_t uid) {
  if (uid == 0) return "";
  if (auto e = ensurePerUserRootNosuid(uid); !e.empty()) return e;
  const std::string root = RuntimePathsPure::perUserRoot(uid);
  const std::string view = RuntimePathsPure::perUserView(uid);
  if (auto e = rootOnlyDir(RuntimePathsPure::viewsRoot()); !e.empty()) return e;
  // mounted already? (its root then shows the user's directory)
  struct statfs sf{};
  if (::statfs(view.c_str(), &sf) == 0 && view == sf.f_mntonname) {
    if (std::strcmp(sf.f_fstypename, "nullfs") == 0 && root == sf.f_mntfromname && (sf.f_flags & MNT_NOSUID))
      return "";   // in place
    return view + " is a mount of something else (" + std::string(sf.f_fstypename) + " " +
           sf.f_mntfromname + ")";
  }
  if (auto e = rootOnlyDir(view); !e.empty()) return e;
  char fstype[] = "fstype", nullfs[] = "nullfs", fspath[] = "fspath", target[] = "target";
  std::string to = view, from = root;
  struct iovec iov[] = {
    {fstype, sizeof fstype}, {nullfs, sizeof nullfs},
    {fspath, sizeof fspath}, {to.data(), to.size() + 1},
    {target, sizeof target}, {from.data(), from.size() + 1},
  };
  if (::nmount(iov, sizeof iov / sizeof iov[0], MNT_NOSUID) != 0)
    return "nmount(nullfs " + root + " on " + view + ", nosuid): " + std::strerror(errno);
  return "";
}

bool appendPerUserAuditLine(uint32_t uid, const std::string &jsonLine) {
  // Skip the no-uid case silently — caller's choice not to wire
  // uid context yet (e.g. main bearer-token API in 0.9.13).
  if (uid == 0) return false;

  std::string dir = RuntimePathsPure::perUserRoot(uid);
  std::string path = RuntimePathsPure::perUserAuditLog(uid);

  if (auto e = ensurePerUserRoot(uid); !e.empty()) {
    std::fprintf(stderr, "audit_per_user: %s\n", e.c_str());
    return false;
  }

  // 1.1.41: the directory is OWNED BY THE OPERATOR since 1.1.39, so a
  // root open() by path in it must not follow anything the operator
  // planted: O_NOFOLLOW, then fstat — a plain file with one link,
  // owned by root (pre-1.1.41 file) or by the operator. Anything else
  // (symlink, hard link to some other file, fifo, directory) is
  // refused. A file we accept is handed to the operator (fchown) so
  // the "operator-readable copy" is actually readable, and crate(1)'s
  // own fallback (crate-audit.log, lib/audit.cpp) sits next to it.
  // 1.1.74: O_NONBLOCK — the operator can put a FIFO here, and a
  // blocking O_WRONLY open of a FIFO waits for a reader: every privops
  // request of that operator then pinned one of the listener's global
  // slots, and 64 of them locked privops out for everyone. Non-blocking,
  // a reader-less FIFO is ENXIO and one with a reader is refused by the
  // fstat below; a regular file is unaffected.
  // 1.1.126 (the privops audit): the file goes to the operator only when
  // crated created it here (O_EXCL). An existing root-owned file with one
  // link could be a host file the operator hard-linked in after its
  // original name was gone, and fchown handed it over.
  bool created = true;
  int fd = ::open(path.c_str(),
                  O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
                  0600);
  if (fd < 0 && errno == EEXIST) {
    created = false;
    fd = ::open(path.c_str(), O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  }
  if (fd < 0) {
    std::fprintf(stderr,
        "audit_per_user: open(%s) failed: %s\n",
        path.c_str(), std::strerror(errno));
    return false;
  }
  struct stat fst{};
  if (::fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_nlink != 1 ||
      (fst.st_uid != 0 && fst.st_uid != (uid_t)uid)) {
    std::fprintf(stderr,
        "audit_per_user: %s is not a plain single-link file owned by root or uid %u"
        " — refusing to append\n", path.c_str(), (unsigned)uid);
    ::close(fd);
    return false;
  }
  if (created && fst.st_uid != (uid_t)uid)
    (void)::fchown(fd, (uid_t)uid, (gid_t)-1);

  // One line + '\n'. POSIX guarantees append-mode writes <= PIPE_BUF
  // are atomic; one privops audit line is under 200 bytes so we're
  // well under the kernel limit.
  std::string buf = jsonLine + "\n";
  ssize_t total = 0;
  while (total < (ssize_t)buf.size()) {
    ssize_t n = ::write(fd, buf.data() + total, buf.size() - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      std::fprintf(stderr,
          "audit_per_user: write(%s) failed: %s\n",
          path.c_str(), std::strerror(errno));
      ::close(fd);
      return false;
    }
    total += n;
  }
  ::close(fd);
  return true;
}

} // namespace Crated
