// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Jail query and exec using libjail C API (jailparam_*).
// Fallback to jls(8)/jexec(8) when API calls fail.

#include "jail_query.h"
#include "privops_pure.h"   // 1.1.103: execFailureText
#include <ctime>
#include "privops_client.h"   // 1.1.40: exec_in_jail under rootless
#include "privops_wire_pure.h" // 1.1.42: pid from the exec_in_jail reply
#include "runtime_paths_pure.h"
#include "run_pure.h"           // 1.1.70: containerNameOf (findContainer)
#include "locs.h"
#include "pathnames.h"
#include "epair_run_pure.h"   // 1.1.172: the label of a jail's interface on the host
#include "passwd_pure.h"        // 1.1.77: jailExecEnv
#include "retune_pure.h"        // 1.1.141: jailSubjectOf
#include "util.h"
#include "err.h"

// sys/jail.h isn't C++-safe: https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=238928
#include <sys/param.h>
extern "C" {
#include <sys/jail.h>
}
#include <jail.h>

#include <errno.h>
#include <fcntl.h>      // 1.1.26: O_CLOEXEC for pipe2()
#include <sys/event.h>  // 1.1.40: kqueue EVFILT_PROCDESC
#include <sys/procdesc.h> // 1.1.41: pdkill
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/ioctl.h>   // 1.1.111: TIOCSCTTY
#include <sys/socket.h>  // 1.1.114: jailAddresses
#include <sys/procctl.h> // 1.1.132: PROC_TRACE_CTL (attachUntraceable)
#include <sys/sysctl.h>  // 1.1.151: processCount
#include <sys/user.h>    // 1.1.151: struct kinfo_proc
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>

#include <atomic>       // 1.1.41: active-pd registry
#include <memory>       // 1.1.158: AttachReport
#include <mutex>        // 1.1.78: the jail display snapshot
#include <cstdint>      // 1.1.40: uintptr_t for EV_SET
#include <cstdlib>      // 1.1.40: getenv(TERM)
#include <iostream>
#include <sstream>
#include <string>

#define ERR(msg...) ERR2("jail query", msg)

// ---------------------------------------------------------------------------
// JailQuery: libjail-based jail enumeration (replaces jls)
// ---------------------------------------------------------------------------

namespace JailQuery {

// RAII wrapper for jailparam array.
struct JailParamSet {
  struct jailparam *params = nullptr;
  unsigned count = 0;

  JailParamSet() = default;
  ~JailParamSet() {
    if (params) {
      jailparam_free(params, count);
      ::free(params);
    }
  }
  JailParamSet(const JailParamSet&) = delete;
  JailParamSet& operator=(const JailParamSet&) = delete;

  bool init(const std::vector<std::string> &names) {
    count = static_cast<unsigned>(names.size());
    params = static_cast<struct jailparam*>(::calloc(count, sizeof(struct jailparam)));
    if (!params) return false;
    for (unsigned i = 0; i < count; i++) {
      if (jailparam_init(&params[i], names[i].c_str()) == -1) {
        // Partial init — free what we have and fail
        jailparam_free(params, i);
        ::free(params);
        params = nullptr;
        count = 0;
        return false;
      }
    }
    return true;
  }

  std::string getString(unsigned idx) const {
    if (!params || idx >= count) return "";
    char *val = jailparam_export(&params[idx]);
    if (!val) return "";
    std::string result(val);
    ::free(val);
    return result;
  }

  int getInt(unsigned idx) const {
    auto s = getString(idx);
    if (s.empty()) return 0;
    try { return std::stoi(s); } catch (...) { return 0; }
  }
};

// Query a single jail by providing filter params.
// Returns nullopt if jail not found.
static std::optional<JailInfo> queryOneJail(
    const std::string &filterName, const std::string &filterValue) {

  // Parameters we want to retrieve
  // 1.1.80: the key once. The list was {filterName, "jid", "name", …}, so
  // the key ("jid" or "name") was in it twice, the second time without a
  // value — and libjail takes the LAST "jid" / "name" as the key:
  // jailparam_get() answered "no jail specified" for every lookup, root
  // or not, on every FreeBSD. Everything went through the jls(8)
  // fallback below, which could not find a jail by name: a rootless
  // `crate run` stopped right after create_jail.
  std::vector<std::string> names = {filterName};
  for (const char *n : {"jid", "name", "path", "host.hostname", "ip4.addr", "dying"})
    if (filterName != n)
      names.push_back(n);
  auto at = [&names](const char *n) {
    for (size_t i = 0; i < names.size(); i++)
      if (names[i] == n) return (int)i;
    return 0;
  };

  JailParamSet ps;
  if (!ps.init(names))
    return std::nullopt;

  // Set the filter value
  if (jailparam_import(&ps.params[0], filterValue.c_str()) == -1)
    return std::nullopt;

  int jid = jailparam_get(ps.params, ps.count, 0);
  if (jid == -1)
    return std::nullopt;

  JailInfo info;
  info.jid      = ps.getInt(at("jid"));
  info.name     = ps.getString(at("name"));
  info.kernelPath = ps.getString(at("path"));
  info.path     = RuntimePathsPure::treePathOf(info.kernelPath);   // 1.1.129
  info.hostname = ps.getString(at("host.hostname"));
  info.ip4      = ps.getString(at("ip4.addr"));
  info.dying    = (ps.getString(at("dying")) == "true" || ps.getString(at("dying")) == "1");
  return info;
}

// Fallback: parse jls(8) output.
// 1.1.80: `jls -n` with the parameters named (RunPure::jlsField) — `jls
// -N` puts the jail's name in the first column, which was read as the
// jid, and the name was guessed from the path.
static std::vector<JailInfo> fallbackGetAllJails(bool *complete = nullptr) {
  std::vector<JailInfo> result;
  std::string output;
  try {
    output = Util::execCommandGetOutput(
      {CRATE_PATH_JLS, "-n", "jid", "name", "path", "host.hostname", "ip4.addr"},
      "list jails (fallback)");
  } catch (...) {
    if (complete) *complete = false;   // 1.1.163: not "no jail runs"
    return result;
  }

  std::istringstream is(output);
  std::string line;
  while (std::getline(is, line)) {
    if (line.empty()) continue;
    JailInfo info;
    try {
      info.jid = std::stoi(RunPure::jlsField(line, "jid"));
    } catch (...) {
      continue;
    }
    info.name = RunPure::jlsField(line, "name");
    info.kernelPath = RunPure::jlsField(line, "path");
    info.path = RuntimePathsPure::treePathOf(info.kernelPath);   // 1.1.129
    info.hostname = RunPure::jlsField(line, "host.hostname");
    info.ip4 = RunPure::jlsField(line, "ip4.addr");
    result.push_back(info);
  }
  return result;
}

std::vector<JailInfo> getAllJails(bool crateOnly, bool *complete) {
  std::vector<JailInfo> result;
  if (complete) *complete = true;
  // 1.1.39: crate jails live at /var/run/crate/jail-* (root) or
  // /var/run/crate/<uid>/jail-* (rootless); RuntimePathsPure decides.

  // Try native jailparam iteration: walk lastjid
  std::vector<std::string> names = {"lastjid", "jid", "name", "path",
                                     "host.hostname", "ip4.addr", "dying"};
  JailParamSet ps;
  if (!ps.init(names)) {
    // Fallback to jls
    auto fallback = fallbackGetAllJails(complete);
    if (crateOnly) {
      for (auto &j : fallback)
        if (RuntimePathsPure::isCrateJailPath(j.path))
          result.push_back(j);
      return result;
    }
    return fallback;
  }

  // Import lastjid=0 to start iteration
  if (jailparam_import(&ps.params[0], "0") == -1) {
    auto fallback = fallbackGetAllJails(complete);
    if (crateOnly) {
      for (auto &j : fallback)
        if (RuntimePathsPure::isCrateJailPath(j.path))
          result.push_back(j);
      return result;
    }
    return fallback;
  }

  // Iterate: jailparam_get with JAIL_DYING flag to see all jails
  while (true) {
    errno = 0;
    int jid = jailparam_get(ps.params, ps.count, JAIL_DYING);
    if (jid == -1) {
      // 1.1.163: ENOENT is the end of the list (jls(8) reads it so);
      // anything else is a query the kernel refused
      if (errno != 0 && errno != ENOENT && complete) *complete = false;
      break;
    }

    JailInfo info;
    info.jid      = ps.getInt(1);
    info.name     = ps.getString(2);
    info.kernelPath = ps.getString(3);
    info.path     = RuntimePathsPure::treePathOf(info.kernelPath);   // 1.1.129
    info.hostname = ps.getString(4);
    info.ip4      = ps.getString(5);
    info.dying    = (ps.getString(6) == "true" || ps.getString(6) == "1");

    // 1.1.25: advance the lastjid cursor BEFORE the crateOnly filter.
    // The advance used to sit after the filter, so a non-crate jail
    // hit `continue` without moving the cursor and the next
    // jailparam_get returned the very same jail forever — a 100%-CPU
    // infinite loop the moment any foreign jail (bastille/pot/plain
    // jail(8)) coexisted with crate. That wedged every crateOnly
    // caller, including the crated control-socket jail listing.
    auto nextJid = std::to_string(info.jid);
    jailparam_import(&ps.params[0], nextJid.c_str());

    if (crateOnly && !RuntimePathsPure::isCrateJailPath(info.path))
      continue;

    result.push_back(info);
  }

  return result;
}

std::optional<JailInfo> getJailByName(const std::string &name) {
  auto result = queryOneJail("name", name);
  if (result) return result;

  // Fallback: try jls
  auto all = fallbackGetAllJails();
  for (auto &j : all)
    if (j.name == name)
      return j;
  return std::nullopt;
}

std::optional<JailInfo> getJailByJid(int jid) {
  auto result = queryOneJail("jid", std::to_string(jid));
  if (result) return result;

  // Fallback
  auto all = fallbackGetAllJails();
  for (auto &j : all)
    if (j.jid == jid)
      return j;
  return std::nullopt;
}

// 1.1.172
std::vector<std::string> hostIfacesOf(const JailInfo &jail) {
  const auto listing = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "-a"}, "list the host's interfaces");
  return EpairRunPure::ifacesOfJail(listing, jail.jid, jail.name);
}

std::string rctlSubjectOfJid(int jid) {
  auto j = getJailByJid(jid);
  return RetunePure::jailSubjectOf(j ? j->name : std::string(), jid);
}

std::string getJailParam(int jid, const std::string &paramName) {
  std::vector<std::string> names = {"jid", paramName};
  JailParamSet ps;
  if (!ps.init(names))
    return "";
  if (jailparam_import(&ps.params[0], std::to_string(jid).c_str()) == -1)
    return "";
  if (jailparam_get(ps.params, ps.count, 0) == -1)
    return "";
  return ps.getString(1);
}

bool jailAddresses(int jid, std::vector<std::string> &ipv4, std::vector<std::string> &ipv6) {
  ipv4.clear();
  ipv6.clear();
  int p[2];
  if (::pipe2(p, O_CLOEXEC) != 0) return false;
  pid_t pid = ::fork();
  if (pid < 0) { ::close(p[0]); ::close(p[1]); return false; }
  if (pid == 0) {
    // 1.1.132: crated runs this for GET /containers — only the pipe (as
    // stdout) crosses into the jail, and the child is untraceable there
    // (JailExec::attachUntraceable); it carried every descriptor crated
    // had open, within reach of the jail's root through ptrace(2).
    if (::dup2(p[1], STDOUT_FILENO) == -1) ::_exit(3);
    ::close(STDIN_FILENO);
    ::close(STDERR_FILENO);
    ::closefrom(STDERR_FILENO + 1);
    if (JailExec::attachUntraceable(jid) != JailExec::Attach::Ok) ::_exit(1);
    struct ifaddrs *ifa = nullptr;
    if (::getifaddrs(&ifa) != 0) ::_exit(2);
    std::string out;
    char buf[INET6_ADDRSTRLEN];
    for (auto *i = ifa; i; i = i->ifa_next) {
      if (!i->ifa_addr || (i->ifa_flags & IFF_LOOPBACK)) continue;
      if (i->ifa_addr->sa_family == AF_INET) {
        auto *sin = (const struct sockaddr_in *)i->ifa_addr;
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) out += std::string("4 ") + buf + "\n";
      } else if (i->ifa_addr->sa_family == AF_INET6) {
        auto *sin6 = (const struct sockaddr_in6 *)i->ifa_addr;
        if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) continue;
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) out += std::string("6 ") + buf + "\n";
      }
    }
    (void)!::write(STDOUT_FILENO, out.data(), out.size());
    ::_exit(0);
  }
  ::close(p[1]);
  std::string in;
  char buf[4096];
  ssize_t n;
  while (in.size() < 65536 && ((n = ::read(p[0], buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR)))
    if (n > 0) in.append(buf, (size_t)n);
  ::close(p[0]);
  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  std::istringstream is(in);
  std::string fam, addr;
  while (is >> fam >> addr)
    (fam == "4" ? ipv4 : ipv6).push_back(addr);
  return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

std::optional<JailInfo> findContainer(const std::string &target, unsigned *matches, bool anyOwner) {
  // 1.1.77: the choice is RunPure::chooseContainer — crate jails only,
  // the container name among the caller's own jails, a jid that collides
  // with a container name is ambiguous. getJailByName / getJailByJid
  // returned any jail (a bastille `web` was stopped, restarted, updated),
  // and the container name matched every tenant's jails.
  if (matches) *matches = 0;
  if (target.empty()) return std::nullopt;
  auto all = getAllJails(/*crateOnly=*/true);
  std::vector<RunPure::JailRef> refs;
  refs.reserve(all.size());
  for (const auto &j : all)
    refs.push_back({j.jid, j.name, j.path, j.dying});
  const auto c = RunPure::chooseContainer(refs, target, (uint32_t)::geteuid(), anyOwner);
  if (matches) *matches = c.matches;
  if (c.index < 0) return std::nullopt;
  return all[(size_t)c.index];
}

// 1.1.151
int processCount(int jid) {
  int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC};
  for (int tries = 0; tries < 5; tries++) {
    size_t len = 0;
    if (::sysctl(mib, 3, nullptr, &len, nullptr, 0) != 0) return -1;
    std::vector<struct kinfo_proc> procs(len / sizeof(struct kinfo_proc) + 64);
    len = procs.size() * sizeof(struct kinfo_proc);
    if (::sysctl(mib, 3, procs.data(), &len, nullptr, 0) != 0) {
      if (errno == ENOMEM) continue;   // it grew meanwhile
      return -1;
    }
    const size_t n = len / sizeof(struct kinfo_proc);
    if (n == 0 || procs[0].ki_structsize != (int)sizeof(struct kinfo_proc)) return -1;
    int in = 0;
    for (size_t i = 0; i < n; i++)
      if (procs[i].ki_jid == jid) in++;
    return in;
  }
  return -1;
}

// 1.1.173
std::vector<int> pidsOf(int jid) {
  std::vector<int> out;
  int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC};
  for (int tries = 0; tries < 5; tries++) {
    size_t len = 0;
    if (::sysctl(mib, 3, nullptr, &len, nullptr, 0) != 0) return out;
    std::vector<struct kinfo_proc> procs(len / sizeof(struct kinfo_proc) + 64);
    len = procs.size() * sizeof(struct kinfo_proc);
    if (::sysctl(mib, 3, procs.data(), &len, nullptr, 0) != 0) {
      if (errno == ENOMEM) continue;   // it grew meanwhile
      return out;
    }
    const size_t n = len / sizeof(struct kinfo_proc);
    if (n == 0 || procs[0].ki_structsize != (int)sizeof(struct kinfo_proc)) return out;
    for (size_t i = 0; i < n; i++)
      if (procs[i].ki_jid == jid) out.push_back((int)procs[i].ki_pid);
    return out;
  }
  return out;
}

// 0.8.32: getJidByName(name) deleted — see jail_query.h for rationale.

}

// ---------------------------------------------------------------------------
// JailExec: jail_attach()-based execution (replaces jexec)
// ---------------------------------------------------------------------------

namespace JailExec {

// Build C argv from vector.
static std::vector<char*> buildArgv(const std::vector<std::string> &args) {
  std::vector<char*> argv;
  for (auto &a : args)
    argv.push_back(const_cast<char*>(a.c_str()));
  argv.push_back(nullptr);
  return argv;
}

// 1.1.71: after the switch to a jail user, that user's own environment
// and working directory, as `jexec -l` and crated's exec_in_jail give
// them — the inherited ones were root's (HOME=/root, USER=root; /root is
// 0700), so `run/user` under a root `crate run` ran with root's HOME.
// pw comes from the jail's passwd: getpwnam ran after jail_attach.
// 1.1.78: the jail's display variables (setJailDisplayVar). A copy is
// taken before each fork / request: the child of a multi-threaded
// process must not read what another thread may be changing.
namespace {
std::mutex g_displayMutex;
PasswdPure::JailDisplayEnv g_display;
PasswdPure::JailDisplayEnv displaySnapshot() {
  std::lock_guard<std::mutex> lock(g_displayMutex);
  return g_display;
}
// the fields of an exec_in_jail request: the operator's TERM and LANG,
// the jail's display
PrivOpsNvPure::FieldMap execFields(int jid, const std::string &user,
                                   const std::vector<std::string> &argv) {
  const char *term = ::getenv("TERM");
  const char *lang = ::getenv("LANG");
  return PrivOpsClient::buildExecInJail((unsigned)jid, user, argv,
                                        term ? std::string(term) : std::string(),
                                        lang ? std::string(lang) : std::string(),
                                        displaySnapshot());
}
} // anon

void setJailDisplayVar(const std::string &name, const std::string &value) {
  std::lock_guard<std::mutex> lock(g_displayMutex);
  if (std::string *f = PasswdPure::jailDisplayField(g_display, name))
    *f = value;
}

// 1.1.158: whether the child entered the jail, told apart from what the
// command exits with. The child left with 126 when it could not, and the
// parent ran the command again through jexec(8) — also when the command
// itself had exited with 126 (sh(1): found, not executable): it ran twice,
// the second time past the console log. Now the child writes a byte to a
// pipe, and closes its end before anything in the jail can run.
namespace {
class AttachReport {
  int r_ = -1, w_ = -1;
public:
  AttachReport() {
    int fds[2];
    if (::pipe2(fds, O_CLOEXEC | O_NONBLOCK) == -1) ERR("pipe failed: " << strerror(errno))
    r_ = fds[0];
    w_ = fds[1];
    if (w_ <= STDERR_FILENO) {   // the child's stdio goes there
      const int up = ::fcntl(w_, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
      if (up == -1) {
        const int e = errno;
        ::close(r_);
        ::close(w_);
        ERR("pipe failed: " << strerror(e))
      }
      ::close(w_);
      w_ = up;
    }
  }
  ~AttachReport() {
    if (r_ >= 0) ::close(r_);
    if (w_ >= 0) ::close(w_);
  }
  AttachReport(const AttachReport &) = delete;
  AttachReport &operator=(const AttachReport &) = delete;
  // the child, its stdio in place: closes every other descriptor, enters
  // the jail (1.1.70: only stdio crosses into it; 1.1.132: untraceable)
  void attachOrExit(int jid) {
    const int fd = STDERR_FILENO + 1;
    if (w_ != fd) ::dup2(w_, fd);
    ::closefrom(fd + 1);
    if (attachUntraceable(jid) != Attach::Ok) {
      (void)!::write(fd, "x", 1);
      ::_exit(126);
    }
    ::close(fd);
  }
  // the parent, once the child is gone
  bool failed() {
    char c;
    return ::read(r_, &c, 1) == 1;
  }
};
} // anon

// 1.1.48: an unknown user or a failed switch must not run the command as
// root inside the jail — exit 126 like the daemon path (1.1.158; it was
// 124, which is also timeout(1)'s "timed out"). 1.1.103: with a line on
// stderr saying so (it exited silently).
static const struct passwd *switchJailUser(const std::string &user) {
  struct passwd *pw = ::getpwnam(user.c_str());
  if (!pw || ::initgroups(user.c_str(), pw->pw_gid) != 0 || ::setgid(pw->pw_gid) != 0 ||
      ::setuid(pw->pw_uid) != 0) {
    const std::string msg = "crate: cannot switch to user " + user + " in the jail\n";
    (void)!::write(STDERR_FILENO, msg.data(), msg.size());
    ::_exit(126);
  }
  return pw;
}

[[noreturn]] static void execJailCommand(const std::vector<std::string> &argv,
                                         const struct passwd *pw,
                                         const PasswdPure::JailDisplayEnv &display) {
  // 1.1.77: the command gets PasswdPure::jailExecEnv — the set crated's
  // exec_in_jail builds — not crate(1)'s environment, which execv() used
  // to hand over. That was never the operator's whole shell (cli/main.cpp
  // rebuilds environ from a short list at startup), but it carried the
  // host's DISPLAY, WAYLAND_DISPLAY, XAUTHORITY and XDG_RUNTIME_DIR —
  // host values, wrong inside the jail; the command's own come on its
  // env(1) line (run.cpp, jailEnv). LANG is kept: the locale is the
  // operator's to choose.
  // pw is the user switched to (nullptr: root, cwd stays the jail root).
  std::string name = "root", home = "/root", shell = CRATE_PATH_SH;
  if (pw) {
    name = pw->pw_name;
    home = (pw->pw_dir && *pw->pw_dir) ? pw->pw_dir : "/";
    shell = (pw->pw_shell && *pw->pw_shell) ? pw->pw_shell : CRATE_PATH_SH;
    if (::chdir(home.c_str()) != 0) (void)::chdir("/");
  } else if (const struct passwd *root = ::getpwuid(0)) {
    if (root->pw_dir && *root->pw_dir) home = root->pw_dir;
    if (root->pw_shell && *root->pw_shell) shell = root->pw_shell;
  }
  const char *term = ::getenv("TERM");
  const char *lang = ::getenv("LANG");
  // 1.1.78: + the jail's own display (setJailDisplayVar)
  const auto env = PasswdPure::jailExecEnv(name, home, shell, term ? std::string(term) : std::string(),
                                           lang ? std::string(lang) : std::string(), display);
  std::vector<char*> envp;
  for (auto &e : env) envp.push_back(const_cast<char*>(e.c_str()));
  envp.push_back(nullptr);
  auto cargv = buildArgv(argv);
  ::execve(argv[0].c_str(), cargv.data(), envp.data());
  // 1.1.103: say why, as crated's exec_in_jail does since 1.1.101 — root's
  // `crate stack exec web /bin/nosuch` exited 1 with nothing printed
  const int e = errno;
  const std::string msg = PrivOpsPure::execFailurePrefix(argv[0])
                        + PrivOpsPure::execFailureText(e) + "\n";
  (void)!::write(STDERR_FILENO, msg.data(), msg.size());
  ::_exit(127);
}

// Fallback: use jexec(8) via fork+exec.
static int fallbackJexec(int jid, const std::vector<std::string> &argv,
                         const std::string &user, const std::string &what,
                         std::string *captureOutput) {
  std::vector<std::string> jexecArgv = {CRATE_PATH_JEXEC, "-l"};
  if (!user.empty() && user != "root") {
    jexecArgv.push_back("-U");
    jexecArgv.push_back(user);
  }
  jexecArgv.push_back(std::to_string(jid));
  for (auto &a : argv)
    jexecArgv.push_back(a);

  if (captureOutput) {
    *captureOutput = Util::execCommandGetOutput(jexecArgv, what);
    return 0;
  }
  return Util::execCommandGetStatus(jexecArgv, what);
}

// --- 1.1.40: rootless path through crated's exec_in_jail verb ---
//
// jail_attach(2) and jexec(8) both need root. When we are not root and
// a privops socket is available, the exec is delegated: the daemon
// pdfork()s + attaches + execs with OUR stdio (passed as descriptors)
// and hands back a process descriptor; we wait on it with kqueue
// EVFILT_PROCDESC. The returned value is a wait(2)-style status, like
// the in-process path, so callers don't care which path ran.

static bool privopsExecWanted(std::string &sockOut) {
  if (::geteuid() == 0) return false;
  sockOut = PrivOpsClient::detectSocketPath();
  return !sockOut.empty();
}

// 1.1.41: the process descriptors currently being waited on, so a
// signal handler can forward SIGINT/SIGTERM to the in-jail commands
// (they are crated's children — a terminal signal never reaches them).
// Slots hold pd+1 (0 = free) so the zero-initialised array is "empty"
// without a constructor. 16 slots is far beyond what one crate(1)
// process has in flight (the foreground command + the healthcheck
// thread); an exec that finds no free slot simply isn't forwardable.
namespace {
constexpr int kMaxActivePds = 16;
std::atomic<int> g_activePds[kMaxActivePds];
// 1.1.105: the root path's in-jail commands (our children, pid+1) and
// the signal forwarded last (0 = none yet).
std::atomic<int> g_activePids[kMaxActivePds];
std::atomic<int> g_forwardedSig{0};

int registerActivePid(pid_t pid) {
  for (int i = 0; i < kMaxActivePds; i++) {
    int expected = 0;
    if (g_activePids[i].compare_exchange_strong(expected, (int)pid + 1)) return i;
  }
  return -1;
}
void unregisterActivePid(int slot) {
  if (slot >= 0) g_activePids[slot].store(0);
}

int registerActivePd(int pd) {
  for (int i = 0; i < kMaxActivePds; i++) {
    int expected = 0;
    if (g_activePds[i].compare_exchange_strong(expected, pd + 1)) return i;
  }
  return -1;
}
void unregisterActivePd(int slot) {
  if (slot >= 0) g_activePds[slot].store(0);
}
} // anon

Attach attachUntraceable(int jid) {
  int ctl = PROC_TRACE_CTL_DISABLE;
  if (::procctl(P_PID, ::getpid(), PROC_TRACE_CTL, &ctl) == -1)
    return Attach::TraceCtlFailed;
  if (::jail_attach(jid) == -1)
    return Attach::AttachFailed;
  return Attach::Ok;
}

bool signalAll(int jid, int sig) {
  pid_t pid = ::fork();
  if (pid == -1)
    return false;
  if (pid == 0) {
    // 1.1.132: crated runs this for signal_jail. It needs no descriptor
    // at all — none crosses into the jail (it took every one its parent
    // had open) — and it is untraceable there (attachUntraceable).
    ::closefrom(0);
    if (attachUntraceable(jid) != Attach::Ok)
      ::_exit(126);
    // every process this one may signal, itself excluded: the jail's
    if (::kill(-1, sig) == -1 && errno != ESRCH)
      ::_exit(125);
    ::_exit(0);
  }
  int status = 0;
  while (::waitpid(pid, &status, 0) == -1)
    if (errno != EINTR)
      return false;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

void forwardSignalToPrivopsChildren(int sig) {
  g_forwardedSig.store(sig);
  for (int i = 0; i < kMaxActivePds; i++) {
    int v = g_activePds[i].load();
    if (v > 0) (void)::pdkill(v - 1, sig);
  }
  // 1.1.105: the root path's command is our child, in our process group:
  // a terminal's SIGINT / SIGHUP reach it on their own, but `kill <pid>`
  // of `crate run` reached only us, and the wait went on until the
  // command ended by itself. SIGTERM is passed on.
  if (sig == SIGTERM)
    for (int i = 0; i < kMaxActivePds; i++) {
      int v = g_activePids[i].load();
      if (v > 0) (void)::kill((pid_t)(v - 1), SIGTERM);
    }
}

// Wait for the process behind a process descriptor to exit. Returns
// the wait status (kevent's `data` for NOTE_EXIT). A signal that
// interrupts the wait (EINTR — `crate run` installs SIGINT/SIGTERM
// handlers without SA_RESTART) has already been forwarded to the
// command by the handler via forwardSignalToPrivopsChildren; from then
// on the wait is bounded (kGraceAfterSignalSec) and a command that
// ignores the signal is reported as killed by SIGTERM so the caller's
// teardown — which destroys the jail and with it the process — runs.
// Mirrors the in-process path, where waitpid() returns EINTR at once.
static int waitProcDesc(int pd, const std::string &what) {
  constexpr time_t kGraceAfterSignalSec = 5;
  int kq = ::kqueue();
  if (kq == -1) ERR(what << ": kqueue: " << strerror(errno))
  struct kevent kev;
  EV_SET(&kev, (uintptr_t)pd, EVFILT_PROCDESC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, nullptr);
  if (::kevent(kq, &kev, 1, nullptr, 0, nullptr) == -1) {
    int e = errno;
    ::close(kq);
    ERR(what << ": kevent(EVFILT_PROCDESC): " << strerror(e))
  }
  int slot = registerActivePd(pd);
  struct CleanUp {
    int kq, slot;
    ~CleanUp() { unregisterActivePd(slot); ::close(kq); }
  } cleanup{kq, slot};
  struct timespec grace{kGraceAfterSignalSec, 0};
  const struct timespec *timeout = nullptr;
  for (;;) {
    int n = ::kevent(kq, nullptr, 0, &kev, 1, timeout);
    if (n == -1 && errno == EINTR) { timeout = &grace; continue; }
    if (n == -1) ERR(what << ": kevent wait: " << strerror(errno))
    if (n == 0) return SIGTERM;          // grace period over: "killed by signal"
    break;
  }
  return (int)kev.data;
}

static int privopsExec(const std::string &sock, int jid,
                       const std::vector<std::string> &argv,
                       const std::string &user, const std::string &what,
                       int inFd, int outFd, int errFd) {
  auto fields = execFields(jid, user, argv);   // 1.1.78: + LANG, the jail's display
  int pd = -1;
  auto resp = PrivOpsClient::sendExecRequest(sock, fields, inFd, outFd, errFd, pd);
  if (!resp.transportError.empty())
    ERR(what << ": privops exec_in_jail: " << resp.transportError)
  if (resp.status != 200 || pd < 0) {
    if (pd >= 0) ::close(pd);
    ERR(what << ": privops exec_in_jail failed (status " << resp.status << "): " << resp.body)
  }
  int status = waitProcDesc(pd, what);
  ::close(pd);
  return status;
}

int execInJail(int jid, const std::vector<std::string> &argv,
               const std::string &user, const std::string &what) {
  return execInJailStdio(jid, argv, user, what, STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO, false);
}

int execInJailStdio(int jid, const std::vector<std::string> &argv,
                    const std::string &user, const std::string &what,
                    int inFd, int outFd, int errFd, bool controllingTty) {
  std::string sock;
  if (privopsExecWanted(sock))
    return privopsExec(sock, jid, argv, user, what, inFd, outFd, errFd);
  if (::geteuid() != 0)
    ERR(what << ": executing inside a jail needs root or the crated privops socket "
             "(rootless: is crated running with privops_socket configured?)")

  // Try jail_attach() approach
  const auto display = displaySnapshot();   // 1.1.78
  AttachReport report;                      // 1.1.158
  pid_t pid = ::fork();
  if (pid == -1)
    ERR("fork failed: " << strerror(errno))

  if (pid == 0) {
    // Child: attach to jail, then exec.
    // 1.1.111: the console log's descriptors become its stdio; a
    // pseudo-terminal becomes its controlling terminal (a session of its
    // own: ^C on it is the command's SIGINT).
    if (controllingTty) {
      ::setsid();
      (void)::ioctl(outFd, TIOCSCTTY, 0);
    }
    if (inFd != STDIN_FILENO) ::dup2(inFd, STDIN_FILENO);
    if (outFd != STDOUT_FILENO) ::dup2(outFd, STDOUT_FILENO);
    if (errFd != STDERR_FILENO) ::dup2(errFd, STDERR_FILENO);
    // 1.1.132: untraceable in the jail until the command runs
    // (attachUntraceable); a failure takes the jexec(8) fallback, which
    // enters the jail as a program of its own
    report.attachOrExit(jid);

    // Switch user if needed
    if (!user.empty() && user != "root") {
      // 1.1.48: an unknown user or a failed switch used to run the
      // command as root inside the jail; exit 126 like the daemon path.
      const struct passwd *pw = switchJailUser(user);   // 1.1.103: says why on failure
      execJailCommand(argv, pw, display);   // 1.1.71 user env, 1.1.77 env of its own
    }
    execJailCommand(argv, nullptr, display);
  }

  // Parent: wait for child. 1.1.51: EINTR-safe and status initialised
  // (a failed waitpid used to decode an uninitialised int). 1.1.105: once
  // `crate run` got a signal (forwardSignalToPrivopsChildren passed it on)
  // the wait is bounded like waitProcDesc's: a command that ignores it is
  // reported as killed by SIGTERM after a short grace, and the caller's
  // teardown removes the jail and the command with it.
  int status = 0;
  {
    const int slot = registerActivePid(pid);
    struct Unreg { int s; ~Unreg() { unregisterActivePid(s); } } unreg{slot};
    time_t deadline = 0;
    for (;;) {
      const bool signalled = g_forwardedSig.load() != 0;
      const pid_t r = ::waitpid(pid, &status, signalled ? WNOHANG : 0);
      if (r == pid) break;
      if (r == -1 && errno != EINTR) ERR("waitpid: " << strerror(errno))
      if (signalled) {
        if (deadline == 0) deadline = ::time(nullptr) + 5;
        if (::time(nullptr) >= deadline) { status = SIGTERM; break; }   // WIFSIGNALED, WTERMSIG == SIGTERM
        ::usleep(100 * 1000);
      }
    }
  }

  // the child did not enter the jail: use the jexec fallback
  if (report.failed())
    return fallbackJexec(jid, argv, user, what, nullptr);

  return status;
}

std::string execInJailGetOutput(int jid, const std::vector<std::string> &argv,
                                const std::string &user, const std::string &what) {
  // For output capture, use pipe
  int pipefd[2];
  // 1.1.26: O_CLOEXEC — the write end must not leak into unrelated
  // children forked concurrently on other daemon threads, or the read
  // loop below waits for an EOF that never comes (see Util::execCommandGetOutput).
  if (::pipe2(pipefd, O_CLOEXEC) == -1)
    ERR("pipe failed: " << strerror(errno))

  std::string sock;
  if (privopsExecWanted(sock)) {
    // 1.1.40: the daemon's child writes into our pipe; stdin/stderr are
    // ours. Close our write end once it has been shipped (libnv dup()s
    // it into the request) so the read loop sees EOF when the command
    // exits. Transport/daemon errors throw from privopsExec — the read
    // end must not leak, hence the guard.
    std::string output;
    struct CloseRead { int fd; ~CloseRead() { if (fd >= 0) ::close(fd); } } rd{pipefd[0]};
    auto fields = execFields(jid, user, argv);   // 1.1.78
    int pd = -1;
    auto resp = PrivOpsClient::sendExecRequest(sock, fields, STDIN_FILENO, pipefd[1],
                                               STDERR_FILENO, pd);
    ::close(pipefd[1]);
    if (!resp.transportError.empty())
      ERR(what << ": privops exec_in_jail: " << resp.transportError)
    if (resp.status != 200 || pd < 0) {
      if (pd >= 0) ::close(pd);
      ERR(what << ": privops exec_in_jail failed (status " << resp.status << "): " << resp.body)
    }
    char buf[4096];
    ssize_t n;
    while ((n = ::read(pipefd[0], buf, sizeof(buf))) > 0)
      output.append(buf, n);
    (void)waitProcDesc(pd, what);
    ::close(pd);
    return output;
  }
  if (::geteuid() != 0) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    ERR(what << ": executing inside a jail needs root or the crated privops socket "
             "(rootless: is crated running with privops_socket configured?)")
  }

  const auto display = displaySnapshot();   // 1.1.78
  std::unique_ptr<AttachReport> report;     // 1.1.158
  pid_t pid = -1;
  try {
    report = std::make_unique<AttachReport>();
    if ((pid = ::fork()) == -1) ERR("fork failed: " << strerror(errno))
  } catch (...) {
    ::close(pipefd[0]);
    ::close(pipefd[1]);
    throw;
  }

  if (pid == 0) {
    // Child
    ::close(pipefd[0]);
    ::dup2(pipefd[1], STDOUT_FILENO);
    ::close(pipefd[1]);
    report->attachOrExit(jid);

    if (!user.empty() && user != "root") {
      // 1.1.48: an unknown user or a failed switch used to run the
      // command as root inside the jail; exit 126 like the daemon path.
      const struct passwd *pw = switchJailUser(user);   // 1.1.103: says why on failure
      execJailCommand(argv, pw, display);   // 1.1.71 user env, 1.1.77 env of its own
    }
    execJailCommand(argv, nullptr, display);
  }

  // Parent: read from pipe
  ::close(pipefd[1]);

  std::string output;
  char buf[4096];
  ssize_t n;
  while ((n = ::read(pipefd[0], buf, sizeof(buf))) > 0)
    output.append(buf, n);
  ::close(pipefd[0]);

  int status = 0;
  while (::waitpid(pid, &status, 0) == -1) {   // 1.1.51
    if (errno != EINTR) ERR("waitpid: " << strerror(errno))
  }

  // Fallback if jail_attach failed
  if (report->failed()) {
    std::string fallbackOutput;
    fallbackJexec(jid, argv, user, what, &fallbackOutput);
    return fallbackOutput;
  }

  return output;
}

void execInJailChecked(int jid, const std::vector<std::string> &argv,
                       const std::string &user, const std::string &what) {
  int status = execInJail(jid, argv, user, what);
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
    ERR(what << ": command failed with status " << RunPure::exitCodeOfWait(status))   // 1.1.158: 0 after a signal
}

// --- 1.1.42: background processes ---

Spawned spawnInJail(int jid, const std::vector<std::string> &argv,
                    const std::string &user, const std::string &what) {
  if (argv.empty()) ERR(what << ": empty argv")
  int devnull = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
  if (devnull < 0) ERR(what << ": open /dev/null: " << strerror(errno))
  struct CloseDevNull { int fd; ~CloseDevNull() { ::close(fd); } } dn{devnull};

  std::string sock;
  if (privopsExecWanted(sock)) {
    auto fields = execFields(jid, user, argv);   // 1.1.78
    Spawned s;
    auto resp = PrivOpsClient::sendExecRequest(sock, fields, devnull, STDOUT_FILENO,
                                               STDERR_FILENO, s.pd);
    if (!resp.transportError.empty())
      ERR(what << ": privops exec_in_jail: " << resp.transportError)
    if (resp.status != 200 || s.pd < 0) {
      if (s.pd >= 0) ::close(s.pd);
      ERR(what << ": privops exec_in_jail failed (status " << resp.status << "): " << resp.body)
    }
    long pid = -1;
    if (PrivOpsWirePure::extractLongField(resp.body, "pid", pid) != PrivOpsWirePure::kPresent || pid <= 0) {
      ::close(s.pd);
      ERR(what << ": privops exec_in_jail reply carries no pid: " << resp.body)
    }
    s.pid = (pid_t)pid;
    return s;
  }
  if (::geteuid() != 0)
    ERR(what << ": executing inside a jail needs root or the crated privops socket "
             "(rootless: is crated running with privops_socket configured?)")

  const auto display = displaySnapshot();   // 1.1.78
  pid_t pid = ::fork();
  if (pid == -1) ERR(what << ": fork failed: " << strerror(errno))
  if (pid == 0) {
    ::dup2(devnull, STDIN_FILENO);     // stdout/stderr stay with the caller (logs)
    ::closefrom(STDERR_FILENO + 1);    // 1.1.70: only stdio crosses into the jail
    if (attachUntraceable(jid) != Attach::Ok) ::_exit(126);   // 1.1.132
    if (!user.empty() && user != "root") {
      const struct passwd *pw = switchJailUser(user);   // 1.1.103: says why on failure
      execJailCommand(argv, pw, display);   // 1.1.71 user env, 1.1.77 env of its own
    }
    execJailCommand(argv, nullptr, display);
  }
  Spawned s;
  s.pid = pid;
  return s;
}

void signalSpawned(const Spawned &s, int sig) {
  if (!s.valid()) return;
  if (s.pd >= 0) (void)::pdkill(s.pd, sig);
  else           (void)::kill(s.pid, sig);
}

int waitSpawned(Spawned &s) {
  if (!s.valid()) return 0;
  int status = 0;
  if (s.pd >= 0) {
    try { status = waitProcDesc(s.pd, "wait for spawned jail process"); }
    catch (...) { status = -1; }
    ::close(s.pd);
    s.pd = -1;
  } else {
    while (::waitpid(s.pid, &status, 0) == -1 && errno == EINTR) {}
  }
  s.pid = -1;
  return status;
}

}
