// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Container lifecycle commands: stats, logs, stop, restart.

#include "args.h"
#include "commands.h"
#include "jail_query.h"
#include "lifecycle_pure.h"
#include "pathnames.h"
#include "privops_client.h"
#include "privops_wire_pure.h"   // 1.1.171: query_jail_rctl's output
#include "run_jail.h"
#include "restart.h"        // 1.1.159
#include "run_pure.h"       // 1.1.70: containerNameOf
#include "spec_registry.h"
#include "util.h"
#include "throttle.h"   // 1.1.161
#include "runtime_paths_pure.h"   // 1.1.73: rootJailsRoot
#include "warm_pure.h"   // 1.1.48: validateJailName for `crate logs`
#include "retune_pure.h"   // 1.1.141: jailSubjectOf
#include "err.h"
#include "fs_beneath.h"   // 1.1.77: the jail's /var/log/messages
#include "console_log_pure.h"   // 1.1.111: the console log
#include "config.h"

#include <rang.hpp>

#include <fcntl.h>
#include <string.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <deque>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <chrono>

#define ERR(msg...) ERR2("lifecycle", msg)

// --- helpers ---

// Parse an unsigned 64-bit number from rctl output. rctl output is controlled
// by the kernel and should always be numeric, but guard against malformed
// fields (truncated pipes, locale-specific output, etc.) instead of leaking a
// std::invalid_argument / std::out_of_range from std::stoull to the caller.
static unsigned long long safeStoull(const std::string &s) {
  try {
    return std::stoull(s);
  } catch (const std::exception &) {
    return 0ULL;
  }
}

// --- crate stats TARGET ---
// humanBytes moved to lib/lifecycle_pure.cpp
using LifecyclePure::humanBytes;

// 1.1.171: what rctl(8) says of the jail — its usage, or (limits) its
// rules. Root asks rctl(8); anyone else asks crated, which answers for the
// caller's own jails (query_jail_rctl, as crate top / inspect do): the
// kernel lets only root read them (PRIV_RCTL_GET_RACCT,
// PRIV_RCTL_GET_RULES), and stats ran rctl(8) whoever it was — a rootless
// caller got a row of zeros under "RCTL not available
// (kern.racct.enable=1?)". False with the reason in `why`.
static bool rctlTextOf(const JailQuery::JailInfo &jail, bool limits, std::string &out, std::string &why) {
  const bool root = ::geteuid() == 0;
  const std::string sock = root ? std::string() : PrivOpsClient::detectSocketPath();
  try {
    if (!sock.empty()) {
      auto resp = PrivOpsClient::sendRequest(sock,
          PrivOpsClient::buildQueryJailRctl((unsigned)jail.jid, limits));
      if (!resp.transportError.empty()) {
        why = "crated: " + resp.transportError;
        return false;
      }
      if (resp.status >= 400) {
        why = "crated refused (status " + std::to_string(resp.status) + "): " + resp.body;
        return false;
      }
      if (PrivOpsWirePure::extractStringField(resp.body, "output", out) != PrivOpsWirePure::kPresent)
        out.clear();
      return true;
    }
    // by the jail's name, the key of its rules and usage (1.1.141)
    const std::string subject = RetunePure::jailSubjectOf(jail.name, jail.jid);
    out = limits
      ? Util::execCommandGetOutput({CRATE_PATH_RCTL, /* 1.1.102: no -l (process subjects only) */ subject},
                                   "query RCTL limits")
      : Util::execCommandGetOutput({CRATE_PATH_RCTL, "-u", subject}, "query RCTL usage");
    return true;
  } catch (const std::exception &) {
    why = root ? "rctl(8) failed (kern.racct.enable=1?)"
               : "only root reads a jail's rctl usage, and crated's privops socket is not there";
    return false;
  }
}

bool statsCrate(const Args &args) {
  // Resolve target: kernel name, jid or container name (1.1.70)
  auto jail = JailQuery::findContainer(args.statsTarget);
  if (!jail) {
    std::cerr << rang::fg::red << "container '" << args.statsTarget
              << "' not found" << rang::style::reset << std::endl;
    return false;
  }

  // RCTL usage and limits (1.1.171: rctlTextOf, LifecyclePure's readers)
  std::map<std::string, std::string> usage, limits;
  {
    std::string text, why;
    if (rctlTextOf(*jail, /*limits=*/false, text, why)) {
      usage = LifecyclePure::rctlUsageOf(text);
      if (rctlTextOf(*jail, /*limits=*/true, text, why))
        limits = LifecyclePure::rctlLimitsOf(text);
    } else {
      std::cerr << rang::fg::yellow << "warning: cannot read the jail's rctl usage: " << why
                << rang::style::reset << std::endl;
    }
  }

  // Query network I/O via netstat on the jail's epair interface
  std::string netIn = "-", netOut = "-";
  try {
    // Find the epair interface inside the jail (e.g., "epair0b")
    auto ifOutput = JailExec::execInJailGetOutput(
      jail->jid, {CRATE_PATH_IFCONFIG, "-l"}, "root", "list jail interfaces");
    // Parse interface list to find the epair interface
    std::string epairIface;
    {
      std::istringstream ifs(ifOutput);
      std::string iface;
      while (ifs >> iface) {
        if (iface.substr(0, 5) == "epair") {
          epairIface = iface;
          break;
        }
      }
    }
    if (!epairIface.empty()) {
      // Derive host-side interface: epairNb -> epairNa
      std::string hostIface = epairIface;
      if (hostIface.back() == 'b')
        hostIface.back() = 'a';
      // Run netstat -I <iface> -b on the host to get byte counts
      auto nsOutput = Util::execCommandGetOutput(
        {CRATE_PATH_NETSTAT, "-I", hostIface, "-b", "-n", "--libxo", "json"},
        "query netstat interface stats");
      // 1.1.44: the libxo JSON used to be requested and then never
      // parsed — only the tabular fallback below set the counters, so
      // on FreeBSD (where --libxo works) net I/O was always "-".
      uint64_t jIn = 0, jOut = 0;
      if (LifecyclePure::parseNetstatIfaceBytesJson(nsOutput, hostIface, jIn, jOut)) {
        netIn = humanBytes(jIn);
        netOut = humanBytes(jOut);
      }
      // Fallback: parse tabular netstat output if JSON not available
      if (nsOutput.empty() || nsOutput[0] != '{') {
        // Try without --libxo
        nsOutput = Util::execCommandGetOutput(
          {CRATE_PATH_NETSTAT, "-I", hostIface, "-b", "-n"},
          "query netstat interface stats");
        // Parse tabular output: header line then data line
        // Format: Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
        std::istringstream nss(nsOutput);
        std::string nsLine;
        bool headerSeen = false;
        while (std::getline(nss, nsLine)) {
          if (nsLine.find("Ibytes") != std::string::npos) {
            headerSeen = true;
            continue;
          }
          if (headerSeen && !nsLine.empty()) {
            std::istringstream ls(nsLine);
            std::string name, mtu, network, address;
            uint64_t ipkts, ierrs, ibytes, opkts, oerrs, obytes;
            if (ls >> name >> mtu >> network >> address >> ipkts >> ierrs >> ibytes >> opkts >> oerrs >> obytes) {
              netIn = humanBytes(ibytes);
              netOut = humanBytes(obytes);
            }
            break;
          }
        }
      }
    }
  } catch (...) {
    // Network I/O not available, keep "-"
  }

  if (args.statsJson) {
    // JSON output
    std::cout << "{\"name\":\"" << jail->name << "\""
              << ",\"jid\":" << jail->jid
              << ",\"ip\":\"" << jail->ip4 << "\"";
    for (auto &kv : usage)
      std::cout << ",\"" << kv.first << "\":" << kv.second;
    if (netIn != "-")
      std::cout << ",\"net_in\":\"" << netIn << "\"";
    if (netOut != "-")
      std::cout << ",\"net_out\":\"" << netOut << "\"";
    std::cout << "}" << std::endl;
    return true;
  }

  // Table output
  auto memUsed = usage.count("memoryuse") ? safeStoull(usage["memoryuse"]) : 0ULL;
  auto memLimit = limits.count("memoryuse") ? limits["memoryuse"] : "-";
  auto cpuPct = usage.count("pcpu") ? usage["pcpu"] : "0";
  auto procs = usage.count("maxproc") ? usage["maxproc"] : "0";
  auto procLimit = limits.count("maxproc") ? limits["maxproc"] : "-";

  // 1.1.171: a column as wide as the name — a jail is <spec>_pid<N>, past
  // the 14 there were, and the name ran into the CPU column
  const int nameW = (int)std::max<size_t>(14, jail->name.size() + 2);
  std::cout << std::left;
  std::cout << std::setw(nameW) << "NAME"
            << std::setw(8) << "CPU%"
            << std::setw(12) << "MEM"
            << std::setw(10) << "MEM LIM"
            << std::setw(10) << "PIDS"
            << std::setw(10) << "PID LIM"
            << std::setw(10) << "NET_IN"
            << std::setw(10) << "NET_OUT"
            << std::setw(16) << "IP"
            << std::endl;
  std::cout << std::string(84 + nameW, '-') << std::endl;
  std::cout << std::setw(nameW) << jail->name
            << std::setw(8) << (cpuPct + "%")
            << std::setw(12) << humanBytes(memUsed)
            << std::setw(10) << memLimit
            << std::setw(10) << procs
            << std::setw(10) << procLimit
            << std::setw(10) << netIn
            << std::setw(10) << netOut
            << std::setw(16) << (jail->ip4.empty() ? "-" : jail->ip4)
            << std::endl;

  // Additional I/O stats if available
  if (usage.count("readbps") || usage.count("writebps")) {
    std::cout << std::endl << "I/O:" << std::endl;
    if (usage.count("readbps"))
      std::cout << "  Read:  " << humanBytes(safeStoull(usage["readbps"])) << "/s" << std::endl;
    if (usage.count("writebps"))
      std::cout << "  Write: " << humanBytes(safeStoull(usage["writebps"])) << "/s" << std::endl;
  }

  // 0.8.33: --rctl-pressure renders a per-resource usage% column
  // for every RCTL deny rule on this jail. Uses the in-memory
  // usage + limits maps already fetched above, so no additional
  // rctl(8) fork+exec (1.1.171: LifecyclePure::rctlPercent, which
  // reads a limit as `rctl -h` prints it too; it was
  // RunJail::getRctlUsagePercent). Operators run this when they want to
  // see "how close is the jail to its caps" before running
  // `crate retune`.
  //
  // RCTL resources we surface: the union of operator-set deny rules
  // (from `limits`) — only those resources where a limit is
  // configured make sense to display as a percentage. Pre-0.8.33
  // there was no way to see this short of `rctl -l` + manual maths.
  if (args.statsRctlPressure && !limits.empty()) {
    std::cout << std::endl << "RCTL pressure (usage / limit):" << std::endl;
    // Stable order: alphabetical by resource name so repeated runs
    // produce identical output (operator can diff snapshots).
    for (const auto &kv : limits) {
      const auto &resource = kv.first;
      // 1.1.171: a limit as `rctl -h` prints it ("512M", crated's answer)
      // counts too; it was digits or nothing
      const auto used = usage.find(resource);
      int pct = used == usage.end() ? -1 : LifecyclePure::rctlPercent(used->second, kv.second);
      if (pct < 0) continue;   // no usage data for this resource
      // Highlight pressure: yellow at >=70%, red at >=90%.
      const char *colour = "";
      if (pct >= 90)      colour = "\x1b[31m";   // red
      else if (pct >= 70) colour = "\x1b[33m";   // yellow
      const char *reset  = (pct >= 70) ? "\x1b[0m" : "";
      std::cout << "  " << std::left << std::setw(16) << resource
                << std::right << std::setw(4) << colour << pct << "%"
                << reset << std::endl;
    }
  }

  return true;
}

// --- crate logs TARGET ---

bool logsCrate(const Args &args) {
  // 1.1.48: the target becomes a path component — `crate logs ../../x`
  // used to read /var/log/x/console.log.
  if (auto e = WarmPure::validateJailName(args.logsTarget); !e.empty())
    ERR("logs: invalid container name: " << e)
  // 1.1.111: the console log `crate run` writes —
  // <logs>/<container>/console.log, a rootless run's in
  // /var/run/crate/<uid>/logs/<container>/. The target may be a running
  // jail's kernel name or jid: its container name names the log.
  std::string container = args.logsTarget;
  std::vector<std::string> candidates;
  auto running = JailQuery::findContainer(args.logsTarget);
  if (running) {
    container = RunPure::containerNameOfJail(running->name, running->path);
    auto owner = RuntimePathsPure::crateJailOwnerUid(running->path);
    if (owner > 0 && ConsoleLogPure::validateContainer(container).empty())
      candidates.push_back(ConsoleLogPure::rootlessLogPath((uint32_t)owner, container));
  }
  if (ConsoleLogPure::validateContainer(container).empty()) {
    if (::geteuid() != 0)
      candidates.push_back(ConsoleLogPure::rootlessLogPath((uint32_t)::getuid(), container));
    candidates.push_back(ConsoleLogPure::containerLogPath(Config::get().logs, container));
  }
  auto logDir = ConsoleLogPure::containerLogPath(Config::get().logs, container);
  logDir = logDir.substr(0, logDir.rfind('/'));
  std::string consoleLog;
  for (const auto &c : candidates)
    if (Util::Fs::fileExists(c)) { consoleLog = c; break; }

  // 1.1.77: one descriptor for the whole read. The fallback is the
  // jail's own /var/log/messages, read from the host: opened through
  // FsBeneath now — a symlink the jail put there (or on the way) printed
  // a host file, a FIFO hung the open — and only a regular file is read.
  std::string logFile;
  int fd = -1;
  auto openHostLog = [](const std::string &p) {
    return ::open(p.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  };
  if (!consoleLog.empty()) {
    logFile = consoleLog;
    fd = openHostLog(logFile);
  } else {
    // Try to read from the jail path
    const auto &jail = running;   // 1.1.70
    if (jail && !jail->path.empty()) {
      const char *rel = "/var/log/messages";
      try {
        if (FsBeneath::exists(jail->path, rel)) {
          logFile = jail->path + rel;
          fd = FsBeneath::open(jail->path, rel, O_RDONLY | O_NONBLOCK);
        }
      } catch (const std::exception &e) {
        std::cerr << rang::fg::red << "logs: " << e.what() << rang::style::reset << std::endl;
        return false;
      }
    }
  }

  if (logFile.empty()) {
    std::cerr << rang::fg::red << "no logs found for '" << args.logsTarget
              << "' (checked " << logDir << "/)" << rang::style::reset << std::endl;
    return false;
  }
  if (fd < 0) {
    std::cerr << rang::fg::red << "cannot open " << logFile << ": " << strerror(errno)
              << rang::style::reset << std::endl;
    return false;
  }
  struct stat st;
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    std::cerr << rang::fg::red << logFile << " is not a regular file" << rang::style::reset << std::endl;
    return false;
  }
  FILE *f = ::fdopen(fd, "r");
  if (f == nullptr) {
    ::close(fd);
    std::cerr << rang::fg::red << "cannot open " << logFile << rang::style::reset << std::endl;
    return false;
  }
  char *buf = nullptr;
  size_t cap = 0;
  auto nextLine = [&](std::string &line) {
    ssize_t n = ::getline(&buf, &cap, f);
    if (n <= 0) return false;
    line.assign(buf, (size_t)n);
    if (!line.empty() && line.back() == '\n') line.pop_back();
    return true;
  };

  std::string line;
  if (args.logsFollow) {
    // Follow mode: tail -f equivalent — seek to the end, then poll.
    // 1.1.111: a rotated log (newsyslog, logrotate) is followed to the
    // new file at the path, after the rest of the old one; a file
    // truncated in place is read again from its start.
    ::fseeko(f, 0, SEEK_END);
    const bool reopenable = logFile == consoleLog;
    while (true) {
      while (nextLine(line))
        std::cout << line << std::endl;
      ::clearerr(f);
      std::this_thread::sleep_for(std::chrono::milliseconds(500));
      if (!reopenable) continue;
      struct stat ps, fs;
      const bool statOk = ::stat(logFile.c_str(), &ps) == 0;
      if (::fstat(::fileno(f), &fs) != 0) continue;
      if (ConsoleLogPure::rotated(statOk, statOk ? ps.st_dev : 0, statOk ? ps.st_ino : 0, fs.st_dev, fs.st_ino)) {
        if (!statOk) continue;   // renamed away, the new one not there yet
        while (nextLine(line))   // what the old file got last
          std::cout << line << std::endl;
        int nfd = openHostLog(logFile);
        if (nfd < 0) continue;
        FILE *nf = ::fdopen(nfd, "r");
        if (!nf) { ::close(nfd); continue; }
        ::fclose(f);
        f = nf;
      } else if (ps.st_size < ::ftello(f)) {
        ::fseeko(f, 0, SEEK_SET);   // copytruncate
      }
    }
  } else if (args.logsTail > 0) {
    // Read last N lines using a circular buffer
    std::deque<std::string> lines;
    while (nextLine(line)) {
      lines.push_back(line);
      if (lines.size() > args.logsTail)
        lines.pop_front();
    }
    for (auto &l : lines)
      std::cout << l << std::endl;
  } else {
    // Print all
    while (nextLine(line))
      std::cout << line << std::endl;
  }
  ::free(buf);
  ::fclose(f);

  return true;
}

// --- crate stop TARGET ---

bool stopCrate(const Args &args) {
  // Find the running jail: kernel name, jid, or (1.1.70) the container
  // name it was started under.
  unsigned matches = 0;
  auto jail = JailQuery::findContainer(args.stopTarget, &matches);
  // 1.1.159: a container with a restart policy may have no jail right now:
  // its run waits between two starts, or makes the next jail
  if (!jail && matches == 0) {
    Restart::Waiting waiting;
    matches = waiting.take(args.stopTarget);
    if (matches == 1) {
      std::cout << "Stopping container " << args.stopTarget << " (between two starts)..." << std::endl;
      for (unsigned i = 0; i <= args.stopTimeout * 2; i++) {
        if (waiting.ended()) {
          std::cout << rang::fg::green << "Container " << args.stopTarget
                    << " stopped." << rang::style::reset << std::endl;
          return true;
        }
        if ((jail = JailQuery::findContainer(args.stopTarget))) break;   // it was that far already
        ::usleep(500 * 1000);
      }
      if (!jail) {
        std::cerr << rang::fg::red << "the crate run of " << args.stopTarget
                  << " has not ended yet; it will not start the container again"
                  << rang::style::reset << std::endl;
        return false;
      }
    }
  }
  if (!jail) {
    if (matches > 1)
      std::cerr << rang::fg::red << "'" << args.stopTarget << "' names " << matches
                << " running jails; give the jail name from `crate list` or its jid"
                << rang::style::reset << std::endl;
    else
      std::cerr << rang::fg::red << "container '" << args.stopTarget
                << "' not found or not running" << rang::style::reset << std::endl;
    return false;
  }

  std::cout << "Stopping container " << jail->name << " (jid=" << jail->jid << ")..." << std::endl;

  // 1.1.159: first of all, so that the run does not start it again however
  // the command ends
  Restart::takeMark(jail->path);

  // Send SIGTERM to all processes in the jail.
  // 1.1.11: route through signal_jail privops verb when the socket
  // is detected. Pre-1.1.11 the bare `jexec ... kill` EACCES'd
  // under rootless, so graceful SIGTERM never landed and every
  // `crate stop` waited the full stopTimeout before forced
  // destroy_jail. Best-effort either way (a jail with no processes
  // is fine to "fail" the kill).
  {
    std::string sock = PrivOpsClient::detectSocketPath();
    if (!sock.empty()) {
      auto resp = PrivOpsClient::sendRequest(sock,
          PrivOpsClient::buildSignalJail((unsigned)jail->jid, "TERM"));
      (void)resp;  // best-effort
    } else {
      // 1.1.80: was `jexec <jid> /bin/kill -TERM -1`, which needs a
      // /bin/kill the jail rarely has (JailExec::signalAll)
      (void)JailExec::signalAll(jail->jid, SIGTERM);   // best-effort
    }
  }

  // Wait for jail to exit
  for (unsigned i = 0; i < args.stopTimeout; i++) {
    auto check = JailQuery::getJailByJid(jail->jid);
    if (!check) {
      std::cout << rang::fg::green << "Container " << jail->name
                << " stopped." << rang::style::reset << std::endl;
      return true;
    }
    ::sleep(1);
  }

  // Force kill with SIGKILL
  std::cout << "Timeout reached, sending SIGKILL..." << std::endl;
  {
    std::string sock = PrivOpsClient::detectSocketPath();
    if (!sock.empty()) {
      auto resp = PrivOpsClient::sendRequest(sock,
          PrivOpsClient::buildSignalJail((unsigned)jail->jid, "KILL"));
      (void)resp;  // best-effort
    } else {
      (void)JailExec::signalAll(jail->jid, SIGKILL);   // 1.1.80
    }
  }

  // Wait briefly for cleanup
  ::sleep(1);

  // Remove the jail if it's still around.
  // 0.9.17: prefer the privops `destroy_jail` verb when crated's
  // unix-socket listener is available; otherwise fall back to the
  // existing exec path (legacy setuid mode).
  auto stillRunning = JailQuery::getJailByJid(jail->jid);
  if (stillRunning) {
    std::string privopsSocket = PrivOpsClient::detectSocketPath();
    if (!privopsSocket.empty()) {
      auto resp = PrivOpsClient::sendRequest(privopsSocket,
          PrivOpsClient::buildDestroyJail(jail->name, /*force=*/false));
      if (!resp.transportError.empty() || resp.status >= 400) {
        // Soft-fail. Existing flow swallowed jail-removal errors;
        // keep the same semantics so an already-collected jail
        // doesn't surface as a stop failure.
        std::cerr << rang::fg::yellow
                  << "stop: privops destroy_jail returned "
                  << (resp.transportError.empty()
                        ? std::to_string(resp.status) + ": " + resp.body
                        : resp.transportError)
                  << rang::style::reset << std::endl;
      }
    } else {
      try {
        // 1.1.142: reading no /etc/jail.conf (RunPure::jailRemoveArgv)
        Util::execCommand(RunPure::jailRemoveArgv(std::to_string(jail->jid), /*force=*/false),
          "force remove jail");
      } catch (...) {}
      if (!JailQuery::getJailByJid(jail->jid))
        Throttle::forgetJail(jail->jid);   // 1.1.161 (crated does it on the privops path)
    }
  }

  // 1.1.48: say the truth. destroy_jail soft-failed above and `crate stop`
  // still printed "stopped" and exited 0 (and `crate restart` went on to
  // start a second instance next to the survivor).
  if (auto survivor = JailQuery::getJailByJid(jail->jid); survivor && !survivor->dying) {
    std::cerr << rang::fg::red << "Container " << jail->name
              << " is still running (jid " << jail->jid << ") — stop failed"
              << rang::style::reset << std::endl;
    return false;
  }
  std::cout << rang::fg::green << "Container " << jail->name
            << " stopped." << rang::style::reset << std::endl;
  return true;
}

// --- crate restart TARGET ---

bool restartCrate(const Args &args, int &outReturnCode) {
  // Find the running container's crate file before stopping.
  // 1.1.70: by kernel name, jid or container name (findContainer).
  unsigned matches = 0;
  auto jail = JailQuery::findContainer(args.restartTarget, &matches);
  if (!jail) {
    if (matches > 1)
      std::cerr << rang::fg::red << "'" << args.restartTarget << "' names " << matches
                << " running jails; give the jail name from `crate list` or its jid"
                << rang::style::reset << std::endl;
    else
      std::cerr << rang::fg::red << "container '" << args.restartTarget
                << "' not found or not running" << rang::style::reset << std::endl;
    return false;
  }

  // Remember the jail path for restart
  auto jailPath = jail->path;
  auto jailName = jail->name;
  // 1.1.70: the registry, /var/run/crate/<name>.crate and --name speak
  // the container name; the kernel name carries the pid of the run that
  // made it ("web_pid4242"). Looking the kernel name up found nothing,
  // so `crate restart` stopped the container and then gave up.
  const std::string containerName = RunPure::containerNameOfJail(jailName, jailPath);

  // 1.0.2: prefer the spec-registry mapping (populated by `crate run -f`
  // since 0.8.21) over a filesystem walk. The registry is per-user when
  // crated's privops socket is detected, so this also fixes the
  // multi-tenant case where bob's `crate restart web` previously
  // picked up alice's `.crate` path from the shared file.
  SpecRegistryPure::Entry reg;
  const bool registered = SpecRegistry::lookupEntry(containerName, reg);
  std::string crateFile = registered ? reg.cratePath : "";
  // 1.1.69: a warm-base run has no .crate file; the registry holds the
  // dataset (and the container name IS the --name), so replay exactly that.
  const bool warm = registered && !reg.warmBase.empty();

  // Legacy fallback for jails started before 0.8.21 (no registry
  // entry) or single-tenant deployments that placed the spec under
  // the conventional /var/run/crate/<name>.crate path.
  if (!warm && (crateFile.empty() || !Util::Fs::fileExists(crateFile))) {
    // 1.1.73: crated's uploads are in /var/run/crate/0 now; earlier
    // releases used /var/run/crate.
    crateFile.clear();
    for (const auto &dir : {RuntimePathsPure::rootJailsRoot(), RuntimePathsPure::legacyRoot()})
      for (const auto &n : {containerName, Util::filePathToBareName(jailPath)}) {
        auto c = STR(dir << "/" << n << ".crate");
        if (crateFile.empty() && Util::Fs::fileExists(c)) crateFile = c;
      }
    if (crateFile.empty())
      crateFile = STR(RuntimePathsPure::rootJailsRoot() << "/" << containerName << ".crate");   // for the message
  }

  // 1.1.70: decided BEFORE the stop — a container nobody can start again
  // is left running instead of stopped (the daemons' restart does the same).
  if (!warm && !Util::Fs::fileExists(crateFile)) {
    std::cerr << rang::fg::yellow << "cannot restart '" << jailName
              << "': no .crate file is registered for '" << containerName
              << "'; it keeps running" << rang::style::reset << std::endl;
    std::cerr << "To restart it by hand: crate stop " << jailName
              << " && crate run -f <crate-file>" << std::endl;
    return false;
  }

  // Stop the container — by its kernel name, the one thing that cannot
  // be ambiguous here.
  Args stopArgs;
  stopArgs.stopTarget = jailName;
  stopArgs.stopTimeout = args.restartTimeout;
  if (!stopCrate(stopArgs))
    return false;

  if (warm) {
    std::cout << "Restarting container " << containerName << " from warm template "
              << reg.warmBase << "..." << std::endl;
    Args runArgs;
    runArgs.cmd = CmdRun;
    runArgs.runWarmBase = reg.warmBase;
    runArgs.runName = containerName;
    runArgs.logProgress = args.logProgress;
    runArgs.vars = args.vars;
    return Restart::runWithPolicy(runArgs, 0, nullptr, outReturnCode);
  }

  std::cout << "Restarting container " << containerName << "..." << std::endl;

  // Run the container again
  Args runArgs;
  runArgs.cmd = CmdRun;
  runArgs.runCrateFile = crateFile;
  runArgs.logProgress = args.logProgress;
  runArgs.vars = args.vars;   // 1.1.48: --var given to `crate restart` reaches the run
  // (--warm-base / --name runs are replayed from the registry above, 1.1.69;
  // a -f run's jail name is derived from the file, so nothing else to record.)

  // 1.1.159: with its restart policy, and its exit status is ours: both
  // were lost here
  return Restart::runWithPolicy(runArgs, 0, nullptr, outReturnCode);
}
