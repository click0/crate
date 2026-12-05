// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "spec_registry.h"
#include "privops_client.h"
#include "runtime_paths_pure.h"
#include "err.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>

#define ERR(msg...) ERR2("spec-registry", msg)

namespace SpecRegistry {

namespace {

// 1.0.2: legacy single-tenant default. `effectivePath()` lazy-
// resolves to /var/run/crate/<uid>/spec-registry.txt when the
// crated privops socket is detected, so two operators on the
// same host don't see each other's jail-name → .crate mapping.
// Mirrors NetworkLease (0.9.27) and NetworkLease6 (1.0.1).
std::string g_path = "/var/run/crate/spec-registry.txt";
bool g_pathOverridden = false;

std::string computeEffectivePath() {
  if (g_pathOverridden) return g_path;
  if (!PrivOpsClient::detectSocketPath().empty() && ::getuid() != 0)   // 1.1.72: root keeps the legacy file
    return RuntimePathsPure::perUserRoot((uint32_t)::getuid()) + "/spec-registry.txt";
  return g_path;
}

// 1.1.96: the cache was a std::string plus a `computed` flag, both plain
// statics — crated's first concurrent start / restart handlers could
// race on them (one reading `cached` while another assigned it). A
// function-local static with an initializer is initialized exactly
// once and thread-safely (C++11 "magic statics"). Still resolved on
// first use, so setPathForTesting() must come before it, as before.
const std::string &effectivePath() {
  static const std::string cached = computeEffectivePath();
  return cached;
}

// 1.1.46: the lock lives on a STABLE companion file, not on the data
// file's inode. writeAllAtomic() renames a fresh inode over the data
// file, so a second process that opened the old inode held a lock
// nobody else looked at and could read a stale snapshot / write over a
// newer one. Both fds are returned: the caller closes both (closing the
// lock fd releases the flock).
struct LockedFile { int lockFd = -1; int fd = -1; };

LockedFile openLocked() {
  const std::string lockPath = effectivePath() + ".lock";
  int lockFd = ::open(lockPath.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0640);
  if (lockFd < 0)
    ERR("cannot open " << lockPath << ": " << std::strerror(errno))
  if (::flock(lockFd, LOCK_EX) != 0) {
    int e = errno;
    ::close(lockFd);
    ERR("flock " << lockPath << ": " << std::strerror(e))
  }
  int fd = ::open(effectivePath().c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0640);
  if (fd < 0) {
    int e = errno;
    ::close(lockFd);
    ERR("cannot open " << effectivePath() << ": " << std::strerror(e))
  }
  return LockedFile{lockFd, fd};
}

std::string readAllFd(int fd) {
  if (::lseek(fd, 0, SEEK_SET) < 0)
    ERR("lseek: " << std::strerror(errno))
  std::string buf;
  char tmp[4096];
  while (true) {
    ssize_t n = ::read(fd, tmp, sizeof(tmp));
    if (n < 0) ERR("read: " << std::strerror(errno))
    if (n == 0) break;
    buf.append(tmp, (std::size_t)n);
  }
  return buf;
}

std::vector<SpecRegistryPure::Entry> parseAll(const std::string &buf) {
  std::vector<SpecRegistryPure::Entry> out;
  std::istringstream is(buf);
  std::string line;
  std::size_t lineNo = 0;
  while (std::getline(is, line)) {
    lineNo++;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty() || line[0] == '#') continue;
    SpecRegistryPure::Entry e;
    if (auto err = SpecRegistryPure::parseLine(line, e); !err.empty()) {
      ERR("line " << lineNo << ": " << err << " (line: '" << line << "')")
    }
    out.push_back(e);
  }
  return out;
}

void writeAllAtomic(int /*lockedFd*/,
                    const std::vector<SpecRegistryPure::Entry> &entries) {
  std::string tmp = effectivePath() + ".tmp";
  int fd = ::open(tmp.c_str(),
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                  0640);
  if (fd < 0) ERR("open tmp " << tmp << ": " << std::strerror(errno))
  std::string out;
  out += "# crate spec registry — managed by `crate run -f` / `crate run --warm-base`\n";
  out += "# format: <jail-name> <abs-crate-path>  |  <jail-name> warm-base=<dataset>\n";
  for (const auto &e : entries) {
    out += SpecRegistryPure::formatLine(e);
    out += '\n';
  }
  std::size_t off = 0;
  while (off < out.size()) {
    ssize_t n = ::write(fd, out.data() + off, out.size() - off);
    if (n < 0) {
      int e = errno;
      ::close(fd); ::unlink(tmp.c_str());
      ERR("write tmp: " << std::strerror(e))
    }
    off += (std::size_t)n;
  }
  ::fsync(fd);
  ::close(fd);
  if (::rename(tmp.c_str(), effectivePath().c_str()) != 0) {
    int e = errno;
    ::unlink(tmp.c_str());
    ERR("rename " << tmp << " -> " << effectivePath() << ": " << std::strerror(e))
  }
}

} // anon

const std::string &registryPath() { return effectivePath(); }
void setPathForTesting(const std::string &p) {
  g_path = p;
  g_pathOverridden = true;
}

std::vector<SpecRegistryPure::Entry> readAll() {
  int fd = ::open(effectivePath().c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (errno == ENOENT) return {};
    ERR("open " << effectivePath() << ": " << std::strerror(errno))
  }
  auto buf = readAllFd(fd);
  ::close(fd);
  return parseAll(buf);
}

void upsertEntry(const SpecRegistryPure::Entry &candidate) {
  if (auto err = SpecRegistryPure::validateEntry(candidate); !err.empty())
    ERR(err)

  auto lf = openLocked();
  int fd = lf.fd;
  // Close the data fd, then the lock fd (releases the flock) — 1.1.46.
  struct Closer { int f, l; ~Closer(){ if (f >= 0) ::close(f); if (l >= 0) ::close(l); } } c{lf.fd, lf.lockFd};

  auto buf = readAllFd(fd);
  auto entries = parseAll(buf);

  int idx = SpecRegistryPure::findIndex(entries, candidate.name);
  if (idx >= 0) {
    if (entries[idx].cratePath == candidate.cratePath && entries[idx].warmBase == candidate.warmBase)
      return;   // idempotent no-op
    entries[idx] = candidate;
  } else {
    entries.push_back(candidate);
  }
  writeAllAtomic(fd, entries);
}

void upsert(const std::string &name, const std::string &cratePath) {
  SpecRegistryPure::Entry candidate;
  candidate.name = name;
  candidate.cratePath = cratePath;
  upsertEntry(candidate);
}

void remove(const std::string &name) {
  auto lf = openLocked();
  int fd = lf.fd;
  // Close the data fd, then the lock fd (releases the flock) — 1.1.46.
  struct Closer { int f, l; ~Closer(){ if (f >= 0) ::close(f); if (l >= 0) ::close(l); } } c{lf.fd, lf.lockFd};

  auto buf = readAllFd(fd);
  auto entries = parseAll(buf);
  bool changed = false;
  std::vector<SpecRegistryPure::Entry> kept;
  kept.reserve(entries.size());
  for (const auto &e : entries) {
    if (e.name == name) { changed = true; continue; }
    kept.push_back(e);
  }
  if (changed) writeAllAtomic(fd, kept);
}

std::string lookup(const std::string &name) {
  for (const auto &e : readAll())
    if (e.name == name) return e.cratePath;   // "" for a warm-base entry
  return "";
}

bool lookupEntry(const std::string &name, SpecRegistryPure::Entry &out) {
  for (const auto &e : readAll())
    if (e.name == name) { out = e; return true; }
  return false;
}

} // namespace SpecRegistry
