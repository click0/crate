// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

#include <string>
#include <vector>
#include <set>
#include <iostream>
#include <sstream>
#include <memory>
#include <functional>

#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

// NOTE: <rang.hpp> intentionally NOT included here. Files that need
// rang::fg / rang::style include it directly. Keeping rang out of this
// header lets unit tests on Linux (where librang is absent) include
// util.h without an extra dependency.

//
// utility macros useful throughout the program
//

#define STR(msg...) \
  ([&]() { \
    std::ostringstream ss; \
    ss << msg; \
    return ss.str(); \
  }())
#define STRg(msg...) \
  ([]() { \
    std::ostringstream ss; \
    ss << msg; \
    return ss.str(); \
  }())
#define CSTR(msg...) (STR(msg).c_str())


template<typename T>
inline std::ostream& operator<<(std::ostream &os, const std::vector<T> &v) {
  bool fst = true;
  for (auto &e : v) {
    if (fst)
      fst = false;
    else
      os << " ";
    os << e;
  }
  return os;
}

template<typename T>
inline std::vector<T> operator+(const std::vector<T> &v1, const std::vector<T> &v2) {
  std::vector<T> res = v1;
  res.insert(res.end(), v2.begin(), v2.end());
  return res;
}

class Run {
public:
  Run(const std::function<void()> &fnAction) { fnAction(); }
};

class OnDestroy {
  std::function<void()> fnAction;
public:
  OnDestroy(const std::function<void()> &newFnAction);
  ~OnDestroy();
  void doNow();
  void disarm() { fnAction = []() { }; }   // 1.1.72
};

class RunAtEnd : public std::unique_ptr<OnDestroy> {
public:
  RunAtEnd();
  RunAtEnd(const std::function<void()> &newFnAction);
  void reset(const std::function<void()> &newFnAction);
  void doNow();
  // 1.1.72: keep the resource — the action never runs. (reset() would
  // run the old action while replacing it.)
  void disarm() { if (get()) get()->disarm(); }
};

// RAII wrapper for file descriptors
class UniqueFd {
  int fd_;
public:
  explicit UniqueFd(int fd = -1) : fd_(fd) {}
  ~UniqueFd() { if (fd_ >= 0) ::close(fd_); }
  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;
  UniqueFd(UniqueFd&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
  UniqueFd& operator=(UniqueFd&& o) noexcept {
    if (fd_ >= 0) ::close(fd_);
    fd_ = o.fd_; o.fd_ = -1;
    return *this;
  }
  int get() const { return fd_; }
  int release() { int f = fd_; fd_ = -1; return f; }
  void reset(int fd = -1) { if (fd_ >= 0) ::close(fd_); fd_ = fd; }
};

//
// utility functions
//

namespace Util {

// exec-based execution: no shell involved, immune to command injection
// 1.1.116: `env` — "NAME=value" entries added to the child's environment
// (crate's own otherwise; an entry replaces crate's of the same name).
// For the proxy / TLS variables of the commands that download (NetEnv).
void execCommand(const std::vector<std::string> &argv, const std::string &what,
                 const std::vector<std::string> &env = {});
int execCommandGetStatus(const std::vector<std::string> &argv, const std::string &what,
                         const std::vector<std::string> &env = {}); // returns raw wait status
int execCommandQuietStatus(const std::vector<std::string> &argv, const std::string &what); // 1.1.110: no output at all
std::string execCommandGetOutput(const std::vector<std::string> &argv, const std::string &what);
// 1.1.157: stdout, stderr and the exit status (-1: a signal) apart, for a
// command whose failures are told from each other. stdin is /dev/null: an
// ssh in a script would eat the script's. Throws only when it cannot fork.
struct CommandResult {
  int status = -1;
  std::string out;
  std::string err;
};
CommandResult execCommandCapture(const std::vector<std::string> &argv, const std::string &what);
// Like execCommand but redirects child stdout AND stderr to logFile
// (opened with O_CREAT|O_APPEND, mode 0640). On non-zero exit the
// thrown Exception's message includes the log path so the operator
// can find the captured output.
void execCommandLogged(const std::vector<std::string> &argv, const std::string &what,
                       const std::string &logFile, const std::vector<std::string> &env = {});
// 1.1.37: like execCommand but feeds `input` to the child's stdin
// through a pipe (no temp file). Used for `pfctl -f -` so rule text
// never touches a predictable /tmp path writable by other users.
// SIGPIPE is blocked for the writing thread, so a child that exits
// before reading surfaces as the usual non-zero-exit Exception.
void execCommandWithInput(const std::vector<std::string> &argv, const std::string &input,
                          const std::string &what);
// exec-based pipeline: chain of commands connected by pipes. 1.1.157:
// `statuses` gets each command's exit status (-1: a signal), also when
// the pipeline fails and this throws.
void execPipeline(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                  const std::string &stdinFile = "", const std::string &stdoutFile = "",
                  std::vector<int> *statuses = nullptr);
std::string execPipelineGetOutput(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                                  const std::string &stdinFile = "");
// 1.1.71: execPipeline into a NEW file, 0600, refusing an existing one
// or a symlink (O_EXCL|O_NOFOLLOW) — for streams that hold a dataset or
// a container (backup, export). execPipeline's own stdoutFile now
// refuses a symlink too, and keeps 0644 / truncate for everything else.
void execPipelineToPrivateFile(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                               const std::string &stdoutFile);
void ckSyscallError(int res, const char *syscall, const char *arg, const std::function<bool(int)> whiteWash = [](int /*err*/) {return false;});
std::string tmSecMs();
std::string filePathToBareName(const std::string &path);
std::string filePathToFileName(const std::string &path);
int getSysctlInt(const char *name);
// 1.1.26: for CTLTYPE_ULONG/U64 nodes (e.g. hw.physmem, 8 bytes on
// 64-bit). getSysctlInt's 4-byte buffer makes sysctlbyname fail with
// ENOMEM on those, which turned GET /api/v1/host into a permanent 500.
unsigned long long getSysctlUInt64(const char *name);
void setSysctlInt(const char *name, int value);
std::string getSysctlString(const char *name);
void ensureKernelModuleIsLoaded(const char *name);
// 1.1.81: ipfw_nat for the NAT network mode. Loading it pulls ipfw in,
// and ipfw's default rule is "deny ip from any to any": on a host that
// had no ipfw (no firewall, or pf) the first `crate run` of a crate
// with `options: [net]` cut the machine off the network — its SSH
// sessions included — and the crate's own traffic with it. When ipfw is
// not there yet and the operator has not set the tunable, the kernel
// environment gets net.inet.ip.fw.default_to_accept=1 before the load:
// the host's traffic is left as it was, and a warning says so. A host
// that already has ipfw (module or built in) is not touched.
void ensureIpfwNatIsLoaded();
// 1.1.164: the same for a module that is used with ipfw — dummynet, for
// `crate throttle`, which only told the operator what to load. ipfw is
// loaded by name first: dummynet.ko does not bring it (ipfw_nat.ko
// does), and can be there without it. `what` names the use in the
// warning ("NAT", "crate throttle").
void ensureIpfwModuleIsLoaded(const char *module, const char *what);
// 1.1.164: a CTLTYPE_LONG node (net.inet.ip.dummynet.pipe_slot_limit),
// or `fallback` when it cannot be read
long getSysctlLong(const char *name, long fallback);
// 1.1.161: is that module in the kernel (loaded, or compiled in)
bool kernelModuleIsLoaded(const char *name);
// What a non-root operator is told to run as root when ipfw_nat is not
// loaded (pure). ipfwPresent: ipfw itself is there already.
std::string ipfwNatLoadAdvice(bool ipfwPresent);
std::string ipfwModuleLoadAdvice(const std::string &module, bool ipfwPresent);   // 1.1.164
int getFreeBSDMajorVersion();
std::string gethostname();
std::vector<std::string> splitString(const std::string &str, const std::string &delimiter);
std::string stripTrailingSpace(const std::string &str);
unsigned toUInt(const std::string &str);
std::string pathSubstituteVarsInPath(const std::string &path);
std::string pathSubstituteVarsInString(const std::string &str);
std::vector<std::string> reverseVector(const std::vector<std::string> &v);
std::string shellQuote(const std::string &arg);
std::string safePath(const std::string &path, const std::string &requiredPrefix, const std::string &what);
std::string randomHex(int bytes);
bool isUrl(const std::string &str);
// returns path to downloaded file; 1.1.116: `env` as for execCommand (NetEnv::forHost())
std::string fetchUrl(const std::string &url, const std::string &destDir,
                     const std::vector<std::string> &env = {});
std::string sha256hex(const std::string &input);
bool interfaceExists(const std::string &ifaceName);

namespace Fs {

bool fileExists(const std::string &path);
// 1.1.80: a Unix socket is there. fileExists() has meant "a regular
// file" since 1.1.46, and the checks for the host's Wayland, PipeWire,
// PulseAudio and seatd sockets still used it: none of them was ever
// found, so `gui: auto` / `gui.mode: wayland` bound no Wayland socket.
bool socketExists(const std::string &path);
bool dirExists(const std::string &path);
std::vector<std::string> readFileLines(int fd);
size_t getFileSize(int fd);
void writeFile(const std::string &data, int fd);
void writeFile(const std::string &data, const std::string &file);
void appendFile(const std::string &data, const std::string &file);
void chmod(const std::string &path, mode_t mode);
void chown(const std::string &path, uid_t owner, gid_t group);
void link(const std::string &name1, const std::string &name2);
void unlink(const std::string &file);
void mkdir(const std::string &dir, mode_t mode);
// Like mkdir() but tolerates EEXIST so callers can lazily create
// shared directories (e.g. /var/log/crate) without racing.
void mkdirIfNotExists(const std::string &dir, mode_t mode);
void rmdir(const std::string &dir);
void rmdirFlat(const std::string &dir);
// 1.1.72: refuses (throws, deleting nothing) when anything is mounted
// under `dir`, and never descends into another file system.
void rmdirHier(const std::string &dir);
// 1.1.72: the mount points equal to or under `path` (FreeBSD; empty elsewhere).
// 1.1.136: of that file system type only, when one is named.
std::vector<std::string> mountsUnder(const std::string &path, const char *fstype = nullptr);
// 1.1.152: every mount of the host, in the order they were made. False
// when the list cannot be had.
struct MountEntry {
  std::string fstype;
  std::string on;     // the mount point
  std::string from;   // what it is made from (a nullfs's: the directory it shows)
  std::string fsid;   // "FSID:<n>:<n>", for MountAt::unmountFs; to root only
};
bool listMounts(std::vector<MountEntry> &out);
bool rmdirFlatExcept(const std::string &dir, const std::set<std::string> &except);
bool rmdirHierExcept(const std::string &dir, const std::set<std::string> &except);
bool isXzArchive(const char *file);
char isElfFileOrDir(const std::string &file); // returns 'E'LF, 'D'ir, or 'N'o
// 1.1.102: how an ELF image links, from its first bytes (`head`): 'D' it
// has a PT_DYNAMIC segment (a dynamic executable or a shared object), 'S'
// none (statically linked — no dependencies, and ldd(1) refuses it with
// "not a dynamic ELF executable"), '?' not an ELF header this can read.
// `crate create` ran ldd on every ELF under /usr/local, so pkg's own
// pkg-static (kept since 1.1.69) or any static program failed the build.
char elfLinkage(const std::string &head);
char elfLinkageOfFile(const std::string &path);   // reads the first 64 KiB
// 1.1.106: where a symbolic link at `linkPath` (an absolute path inside a
// jail tree) points, as an absolute path inside the same tree: an
// absolute target is taken from the tree's root, a relative one from the
// link's directory; "." and ".." are folded and ".." stops at "/". `crate
// create` keeps the target of a kept link — on 14.x /usr/bin/timeout is a
// link to ../../bin/timeout, and keeping the link alone left it dangling.
std::string linkTargetInTree(const std::string &linkPath, const std::string &target);
std::set<std::string> findElfFiles(const std::string &dir);
bool hasExtension(const char *file, const char *extension);
void copyFile(const std::string &srcFile, const std::string &dstFile);
// Returns true iff both paths resolve to the same st_dev. If either path
// is missing, falls back to the deepest existing ancestor (to allow callers
// to ask "would these end up on the same device?" before creating files).
bool sameDevice(const std::string &a, const std::string &b);
dev_t deviceOfNearestExisting(const std::string &path);   // 1.1.77: public
// Create an empty regular file with the given mode. Fails if the parent
// directory is missing or the path already exists as a non-regular file.
void touchFile(const std::string &path, mode_t mode = 0644);
std::vector<std::string> expandWildcards(const std::string &wildcardPath, const std::string &rootPrefix = "");
bool isOnZfs(const std::string &path);
// 1.1.72: the dataset mounted exactly at `path`; "" when `path` is only a
// directory inside a dataset mounted higher up (getZfsDataset returns
// that one — for a `crate run` jail directory usually the host's root).
std::string getZfsDatasetMountedAt(const std::string &path);
std::string getZfsDataset(const std::string &path);
bool isZfsEncrypted(const std::string &dataset);
bool isZfsKeyLoaded(const std::string &dataset);
std::string getUserHomeDir();

}

}
