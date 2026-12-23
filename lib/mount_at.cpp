// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "mount_at.h"
#include "fs_beneath.h"
#include "runtime_paths_pure.h"
#include "util.h"
#include "err.h"

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <deque>
#include <functional>
#include <string>
#include <vector>

#define ERR(msg...) ERR2("mount", msg)
#define ERRP(msg...) ERR2("path", msg)   // opening a mount point or a jail root

namespace MountAt {

namespace {

// what a child reports back through its pipe
struct ChildResult {
  int err;              // 0: done
  char msg[256];
};

// copy without the C library's formatting (async-signal-safe in a child)
void putStr(char *dst, size_t cap, size_t &at, const char *s) {
  while (*s && at + 1 < cap)
    dst[at++] = *s++;
  dst[at] = '\0';
}
void putInt(char *dst, size_t cap, size_t &at, long long v) {
  char tmp[24];
  int n = 0;
  unsigned long long u = v < 0 ? (unsigned long long)(-(v + 1)) + 1 : (unsigned long long)v;
  do { tmp[n++] = (char)('0' + u % 10); u /= 10; } while (u);
  if (v < 0 && at + 1 < cap) dst[at++] = '-';
  while (n && at + 1 < cap) dst[at++] = tmp[--n];
  dst[at] = '\0';
}
// "FSID:<val0>:<val1>" for unmount(2) with MNT_BYFSID
void fsidString(char *dst, size_t cap, const fsid_t &id) {
  size_t at = 0;
  putStr(dst, cap, at, "FSID:");
  putInt(dst, cap, at, id.val[0]);
  putStr(dst, cap, at, ":");
  putInt(dst, cap, at, id.val[1]);
}

[[noreturn]] void childExit(int fd, int err, const char *a, const char *b = nullptr) {
  ChildResult r;
  r.err = err;
  size_t at = 0;
  r.msg[0] = '\0';
  putStr(r.msg, sizeof(r.msg), at, a);
  if (b && *b) {
    putStr(r.msg, sizeof(r.msg), at, ": ");
    putStr(r.msg, sizeof(r.msg), at, b);
  }
  (void)::write(fd, &r, sizeof(r));
  ::_exit(0);
}

// undo a mount the child made somewhere it must not stay: the file
// system `path` (from the child's working directory) now leads to, if it
// is of `fstype`
void childRollback(const char *path, const char *fstype) {
  struct statfs sf;
  if (::statfs(path, &sf) == 0 && ::strcmp(sf.f_fstypename, fstype) == 0) {
    char fsid[64];
    fsidString(fsid, sizeof(fsid), sf.f_fsid);
    (void)::unmount(fsid, MNT_BYFSID | MNT_FORCE);
  }
}

ChildResult runChild(const std::function<void(int)> &body) {
  int p[2];
  if (::pipe2(p, O_CLOEXEC) != 0)
    ERR("pipe: " << ::strerror(errno))
  pid_t pid = ::fork();
  if (pid < 0) {
    int e = errno;
    ::close(p[0]);
    ::close(p[1]);
    ERR("fork: " << ::strerror(e))
  }
  if (pid == 0) {
    ::close(p[0]);
    body(p[1]);   // ends in childExit
    ::_exit(0);
  }
  ::close(p[1]);
  ChildResult r;
  r.err = EIO;
  ::strlcpy(r.msg, "the child reported nothing", sizeof(r.msg));
  ssize_t n;
  do { n = ::read(p[0], &r, sizeof(r)); } while (n < 0 && errno == EINTR);
  ::close(p[0]);
  int st;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  if (n != (ssize_t)sizeof(r)) {
    r.err = EIO;
    ::strlcpy(r.msg, "the child exited without a result", sizeof(r.msg));
  }
  return r;
}

void splitLeaf(const std::string &rel, std::string &parent, std::string &leaf) {
  auto end = rel.find_last_not_of('/');
  if (end == std::string::npos) { parent = "/"; leaf.clear(); return; }
  auto slash = rel.rfind('/', end);
  leaf = rel.substr(slash + 1, end - slash);
  parent = slash == 0 || slash == std::string::npos ? "/" : rel.substr(0, slash);
}

}

Point::Point(const std::string &path, Walk walk) : path_(path) {
  if (path.empty() || path[0] != '/')
    ERRP("mount point '" << path << "' is not an absolute path")
  std::string root = "/", rel = path;
  if (walk == Walk::JailRootResolved) {
    auto jr = RuntimePathsPure::crateJailRootOf(path);
    if (!jr.empty()) {
      root = jr;
      rel = path.substr(jr.size());
    }
  }
  char real[PATH_MAX];
  if (::realpath(root.c_str(), real) == nullptr)
    ERRP("'" << root << "': " << ::strerror(errno))
  const std::string realRoot = real;
  std::string parent, leaf;
  splitLeaf(rel, parent, leaf);
  global_ = (realRoot == "/" ? "" : realRoot) + (leaf.empty() ? "" : (parent == "/" ? "" : parent) + "/" + leaf);
  if (global_.empty())
    global_ = "/";

  if (leaf.empty()) {   // the root itself
    dirFd_ = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirFd_ < 0)
      ERRP("'" << root << "': " << ::strerror(errno))
    name_ = ".";
    return;
  }
  int parentFd = FsBeneath::openDirectory(root, parent);   // throws; no symlink below root
  struct stat st;
  if (::fstatat(parentFd, leaf.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
    int e = errno;
    ::close(parentFd);
    ERRP("'" << path << "': " << ::strerror(e))
  }
  if (S_ISLNK(st.st_mode)) {
    ::close(parentFd);
    ERRP("'" << path << "' is a symlink: it is not followed")
  }
  if (S_ISDIR(st.st_mode)) {
    dirFd_ = ::openat(parentFd, leaf.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int e = errno;
    ::close(parentFd);
    if (dirFd_ < 0)
      ERRP("'" << path << "': " << ::strerror(e))
    name_ = ".";
  } else {
    dirFd_ = parentFd;
    name_ = leaf;
  }
}

Point::~Point() {
  if (dirFd_ >= 0)
    ::close(dirFd_);
}

void nmount(const Point &at, const char *fstype,
            const std::vector<std::pair<std::string, std::string>> &params, int flags,
            const Point *source) {
  // everything the child needs is built here: it only makes system calls
  std::deque<std::string> strs;   // a deque: what keep() returned stays where it is
  auto keep = [&strs](const std::string &s) -> const std::string & { strs.push_back(s); return strs.back(); };
  std::vector<struct iovec> iov;
  auto add = [&iov](const std::string &v) {
    iov.push_back({const_cast<char*>(v.c_str()), v.size() + 1});
  };
  add(keep("fstype")); add(keep(fstype));
  add(keep("fspath")); add(keep(at.name()));
  if (source) {
    add(keep("target")); add(keep(source->path()));
  }
  for (auto &kv : params) {
    add(keep(kv.first)); add(keep(kv.second));
  }
  char errmsg[255] = "";
  add(keep("errmsg"));
  iov.push_back({errmsg, sizeof(errmsg)});

  // what the source is now: its inode and generation, to compare with
  // what the mount point shows after the mount
  struct stat src {};
  if (source &&
      ::fstatat(source->dirFd(), source->name().c_str(), &src, AT_SYMLINK_NOFOLLOW) != 0)
    ERR("source '" << source->path() << "': " << ::strerror(errno))

  const int dirFd = at.dirFd();
  const char *name = at.name().c_str();
  const bool isDir = at.isDir();
  auto r = runChild([&](int out) {
    if (::fchdir(dirFd) != 0)
      childExit(out, errno, "fchdir to the mount point", ::strerror(errno));
    struct stat st;
    if (!isDir) {
      if (::lstat(name, &st) != 0)
        childExit(out, errno, "the mount point", ::strerror(errno));
      if (S_ISLNK(st.st_mode))
        childExit(out, ELOOP, "the mount point was replaced by a symlink");
    }
    if (::nmount(iov.data(), iov.size(), flags) != 0) {
      int e = errno;
      childExit(out, e, ::strerror(e), errmsg);
    }
    if (!isDir && (::lstat(name, &st) != 0 || S_ISLNK(st.st_mode))) {
      childRollback(name, fstype);
      childExit(out, ELOOP, "the mount point was replaced by a symlink during the mount; unmounted");
    }
    if (source &&
        (::stat(name, &st) != 0 || st.st_ino != src.st_ino || st.st_gen != src.st_gen)) {
      childRollback(name, fstype);
      childExit(out, EXDEV, "the source was replaced between the check and the mount; unmounted");
    }
    childExit(out, 0, "");
  });
  if (r.err != 0)
    ERR("nmount of " << fstype << (source ? STR(" '" << source->path() << "'") : std::string())
        << " on '" << at.path() << "' failed: " << r.msg)
}

int unmount(const std::string &path, Walk walk, int flags, std::string &err) {
  fsid_t fsid;
  try {
    Point at(path, walk);
    int fd = at.isDir() ? ::dup(at.dirFd())
#ifdef O_PATH
                        : ::openat(at.dirFd(), at.name().c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
#else
                        : -1;
#endif
    if (fd < 0) {
#ifndef O_PATH
      if (!at.isDir()) {   // no O_PATH (before FreeBSD 14): by path, as before
        if (::unmount(path.c_str(), flags) == 0) return 0;
        err = ::strerror(errno);
        return errno;
      }
#endif
      err = ::strerror(errno);
      return errno;
    }
    struct statfs sf;
    int rc = ::fstatfs(fd, &sf);
    int e = errno;
    ::close(fd);
    if (rc != 0) {
      err = ::strerror(e);
      return e;
    }
    if (at.global() != sf.f_mntonname) {
      err = STR("'" << path << "' is not a mount point (it is on " << sf.f_mntonname << ")");
      return EINVAL;
    }
    fsid = sf.f_fsid;
  } catch (const std::exception &ex) {
    err = ex.what();
    return ENOENT;
  }
  // the descriptors are closed: they would keep the file system busy
  char id[64];
  fsidString(id, sizeof(id), fsid);
  if (::unmount(id, flags | MNT_BYFSID) != 0) {
    err = ::strerror(errno);
    return errno;
  }
  return 0;
}

int unmountFs(const std::string &fsid, std::string &err) {
  if (::unmount(fsid.c_str(), MNT_BYFSID) == 0) return 0;
  const int e = errno;
  err = ::strerror(e);
  return e;
}

void runIn(const Point &at, const std::vector<std::string> &argv, const std::string &what) {
  if (argv.empty() || argv[0].empty() || argv[0][0] != '/')
    ERR(what << ": the command needs an absolute path")
  std::vector<char*> cargv;
  for (auto &a : argv)
    cargv.push_back(const_cast<char*>(a.c_str()));
  cargv.push_back(nullptr);
  const int dirFd = at.dirFd();
  pid_t pid = ::fork();
  if (pid < 0)
    ERR(what << ": fork: " << ::strerror(errno))
  if (pid == 0) {
    if (::fchdir(dirFd) != 0)
      ::_exit(126);
    ::closefrom(STDERR_FILENO + 1);
    ::execv(cargv[0], cargv.data());
    ::_exit(127);
  }
  int st;
  while (::waitpid(pid, &st, 0) < 0) {
    if (errno != EINTR)
      ERR(what << ": waitpid: " << ::strerror(errno))
  }
  if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
    ERR(what << " failed with exit status " << (WIFEXITED(st) ? WEXITSTATUS(st) : -1))
}

}
