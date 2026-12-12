// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "collector.h"
#include "mib.h"

#include "gui_registry.h"
#include "jail_query.h"   // 1.1.113: the kernel's jail list, dying ones included
#include "run_pure.h"     // 1.1.113: containerNameOfJail
#include "pathnames.h"    // 1.1.96: CRATE_PATH_RCTL
#include "util.h"

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/jail.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <fcntl.h>
#include <libutil.h>   // kinfo_getallproc
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <ctime>
#include <sstream>

namespace CrateSnmp {

namespace {

// 1.1.113: the bytes a vnet jail's interfaces received and sent — read
// inside its vnet (a child attached to the jail runs getifaddrs(3): no
// program in the jail is needed), loopback left out.
bool jailNetBytes(int jid, uint64_t &rx, uint64_t &tx) {
  int p[2];
  if (::pipe2(p, O_CLOEXEC) != 0) return false;
  pid_t pid = ::fork();
  if (pid < 0) { ::close(p[0]); ::close(p[1]); return false; }
  if (pid == 0) {
    // 1.1.132: only the pipe (as stdout) crosses into the jail, and the
    // child is untraceable there (JailExec::attachUntraceable): a copy of
    // crate-snmpd with its descriptors (the AgentX socket) used to be
    // within reach of the jail's root through ptrace(2).
    if (::dup2(p[1], STDOUT_FILENO) == -1) ::_exit(3);
    ::close(STDIN_FILENO);
    ::close(STDERR_FILENO);
    ::closefrom(STDERR_FILENO + 1);
    if (JailExec::attachUntraceable(jid) != JailExec::Attach::Ok) ::_exit(1);
    struct ifaddrs *ifa = nullptr;
    if (::getifaddrs(&ifa) != 0) ::_exit(2);
    uint64_t out[2] = {0, 0};
    for (auto *i = ifa; i; i = i->ifa_next)
      if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK && i->ifa_data
          && !(i->ifa_flags & IFF_LOOPBACK)) {
        auto *d = (const struct if_data *)i->ifa_data;
        out[0] += d->ifi_ibytes;
        out[1] += d->ifi_obytes;
      }
    (void)!::write(STDOUT_FILENO, out, sizeof(out));
    ::_exit(0);
  }
  ::close(p[1]);
  uint64_t in[2] = {0, 0};
  ssize_t n = ::read(p[0], in, sizeof(in));
  ::close(p[0]);
  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  if (n != (ssize_t)sizeof(in)) return false;
  rx = in[0];
  tx = in[1];
  return true;
}

// 1.1.113: jid -> the start of its oldest process (a jail has no start
// time of its own; the command starts right after the jail is made)
std::map<int, time_t> jailStarts() {
  std::map<int, time_t> starts;
  int cnt = 0;
  struct kinfo_proc *procs = ::kinfo_getallproc(&cnt);
  if (!procs) return starts;
  for (int i = 0; i < cnt; i++) {
    int jid = procs[i].ki_jid;
    if (jid <= 0) continue;
    time_t t = procs[i].ki_start.tv_sec;
    auto it = starts.find(jid);
    if (it == starts.end() || t < it->second) starts[jid] = t;
  }
  ::free(procs);
  return starts;
}

}

unsigned Collector::runningCount() const {
  unsigned n = 0;
  for (auto &c : containers_)
    if (c.state == 1)
      n++;
  return n;
}

void Collector::collect() {
  containers_.clear();

  // 1. The crate jails (1.1.113: from the kernel, dying ones included;
  // `jls` without -d hid them, and listed every jail of the host)
  std::vector<std::string> paths;
  try {
    for (const auto &j : JailQuery::getAllJails(/*crateOnly=*/true)) {
      ContainerMetrics m;
      m.jailName = j.name;
      m.name = RunPure::containerNameOfJail(j.name, j.path);
      m.jid = j.jid;
      m.state = j.dying ? 3 : 1;
      containers_.push_back(m);
      paths.push_back(j.path);
    }
  } catch (...) {}

  // 2. Resource usage via rctl (if available)
  for (auto &c : containers_) {
    if (c.state != 1) continue;
    try {
      auto rctlOut = Util::execCommandGetOutput(
        {CRATE_PATH_RCTL, "-u", "jail:" + c.jailName}, "rctl");
      std::istringstream is(rctlOut);
      std::string line;
      while (std::getline(is, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        auto key = line.substr(0, eq);
        auto val = line.substr(eq + 1);
        if (key == "pcpu")
          c.cpuPct = std::stoi(val) * 100;   // 1.1.113: the MIB's "CPU% x 100"
        else if (key == "memoryuse")
          c.memKB = std::stoull(val) / 1024;
      }
    } catch (...) {}
  }

  // 3. 1.1.113: network bytes of vnet jails, uptime from their processes
  auto starts = jailStarts();
  const time_t now = ::time(nullptr);
  for (auto &c : containers_) {
    if (c.state != 1) continue;
    auto vnet = JailQuery::getJailParam(c.jid, "vnet");
    if (vnet == "new" || vnet == "1")
      jailNetBytes(c.jid, c.netRx, c.netTx);
    auto it = starts.find(c.jid);
    if (it != starts.end() && now >= it->second)
      c.uptimeTicks = (uint64_t)(now - it->second) * 100;
  }

  // 4. Merge GUI registry data (1.1.113: by the jail's path, 1.1.107's)
  try {
    auto reg = Ctx::GuiRegistry::lock();
    auto entries = reg->getEntries();
    reg->unlock();
    for (auto &gui : entries) {
      for (size_t i = 0; i < containers_.size(); i++) {
        auto &c = containers_[i];
        if ((!gui.jailPath.empty() && gui.jailPath == paths[i]) || gui.jailName == c.jailName) {
          c.vncPort = gui.vncPort;
          c.wsPort = gui.wsPort;
          c.guiMode = gui.mode;
          break;
        }
      }
    }
  } catch (...) {}
}

void Collector::checkTraps() {
  // 1.1.113: by jid. A container is started when its jid shows up
  // running, stopped when its jid is gone or dying. The first collection
  // only takes the picture: a restart of the agent used to announce every
  // running container as just started.
  std::map<int, std::string> running;
  for (auto &c : containers_)
    if (c.state == 1)
      running[c.jid] = c.name;
  if (primed_) {
    for (auto &[jid, name] : running)
      if (!prevRunning_.count(jid))
        sendTrap(TrapType::ContainerStarted, name, jid);
    for (auto &[jid, name] : prevRunning_)
      if (!running.count(jid))
        sendTrap(TrapType::ContainerStopped, name, jid);
  }
  prevRunning_ = running;
  primed_ = true;
}

}
