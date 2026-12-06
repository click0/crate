// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

//
// Runtime for `crate doctor` (0.7.13). Surveys the system and crate
// state, feeds results to DoctorPure for rendering. Intended to be
// the first command an operator runs when something looks off.
//
// Read-only: no syscalls modify state. Audit module skips it.
//

#include "args.h"
#include "doctor_pure.h"
#include "auto_fw_pure.h"
#include "capsicum_ops.h"
#include "commands.h"
#include "config.h"
#include "drm_session.h"
#include "ifconfig_ops.h"
#include "ipfw_ops.h"
#include "run_net.h"   // 1.1.83
#include "jail_query.h"
#include "net_detect.h"
#include "pathnames.h"   // 1.1.47: CRATE_PATH_* instead of hardcoded paths
#include "nv_protocol.h"
#include "pfctl_ops.h"
#include "run_gui_pure.h"
#include "runtime_paths_pure.h"   // 1.1.41: per-user root for an unprivileged doctor
#include "util.h"
#include "wayland_security_context.h"   // 1.1.78
#include "zfs_ops.h"
#include "err.h"

#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <set>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#define ERR(msg...) ERR2("doctor", msg)

namespace {

// Convenience aliases.
using DoctorPure::Check;
using DoctorPure::Report;
using DoctorPure::failCheck;
using DoctorPure::passCheck;
using DoctorPure::warnCheck;

// --- check: kernel modules via kldstat -n <name> ---
//
// On FreeBSD, `kldstat -n <name>` exits 0 if the module is loaded,
// non-zero otherwise. We rely on exit status, not output, because
// kldstat formatting changes between FreeBSD releases.
//
// Modules treated as REQUIRED (FAIL if missing) vs RECOMMENDED
// (WARN if missing) — the latter only fail when a feature actually
// needs them, but doctor is a fast preflight so we surface them
// proactively.
struct ModuleSpec {
  const char *name;
  bool        required;   // true => FAIL, false => WARN
  const char *purpose;
};

const ModuleSpec kModules[] = {
  // Core jail networking — required for any vnet jail.
  {"if_bridge", true,  "vnet jails (bridge interfaces)"},
  {"if_epair",  true,  "vnet jails (paired veth-style links)"},
  // 1.1.47: racct is a kernel OPTION, not a module — `kldstat -n racct`
  // failed on every host and made the exit code permanently >= 1. It is
  // probed through kern.racct.enable in checkRacct() now. ipfw/pf moved
  // to checkFirewall(): one of the two is enough, and pf is usually
  // compiled in (kldstat does not list it).
  // dummynet for network throttling (0.7.7).
  {"dummynet",  false, "crate throttle (token-bucket network limits)"},
  // bhyve track (TODO2) — purely informational on systems without it.
  {"vmm",       false, "bhyve micro-VMs (TODO2)"},
  {"nmdm",      false, "bhyve console pairs (TODO2)"},
};

void checkKernelModules(Report &r) {
  for (const auto &m : kModules) {
    int st = -1;
    try {
      // execCommandGetStatus throws if exec fails entirely; non-zero
      // exit just returns the raw wait status, which we test below.
      st = Util::execCommandGetStatus(
        {"/sbin/kldstat", "-n", m.name},
        "kldstat -n");
    } catch (...) {
      // kldstat itself missing? FAIL the whole module test.
      r.checks.push_back(failCheck("kernel", m.name,
        "kldstat(8) not runnable — is this FreeBSD?"));
      continue;
    }
    bool loaded = (st == 0);
    if (loaded) {
      r.checks.push_back(passCheck("kernel", m.name,
        std::string("loaded — ") + m.purpose));
    } else if (m.required) {
      r.checks.push_back(failCheck("kernel", m.name,
        std::string("missing — ") + m.purpose +
        " — load with: kldload " + m.name));
    } else {
      r.checks.push_back(warnCheck("kernel", m.name,
        std::string("not loaded — ") + m.purpose +
        " (kldload " + m.name + " if you need it)"));
    }
  }
}

// --- check: RACCT/RCTL accounting (1.1.47) ---
//
// RACCT is a kernel option; kern.racct.enable says whether accounting is
// on. Absent sysctl = kernel built without RACCT (RCTL limits cannot
// work); 0 = built in but disabled (kern.racct.enable=1 in loader.conf).

void checkRacct(Report &r) {
  int enabled = -1;
  try { enabled = Util::getSysctlInt("kern.racct.enable"); } catch (...) {}
  if (enabled < 0)
    r.checks.push_back(warnCheck("kernel", "racct",
      "kern.racct.enable not present — kernel built without RACCT; RCTL limits "
      "(limits:, crate retune, throttle stats) will not work"));
  else if (enabled == 0)
    r.checks.push_back(warnCheck("kernel", "racct",
      "kern.racct.enable=0 — RCTL accounting disabled; set kern.racct.enable=1 in /boot/loader.conf"));
  else
    r.checks.push_back(passCheck("kernel", "racct", "kern.racct.enable=1 — RCTL accounting"));
}

// --- check: a firewall backend is available (1.1.47) ---
//
// pf is usually compiled into GENERIC (not in kldstat); its presence is
// /dev/pf. ipfw shows up as net.inet.ip.fw.enable once loaded. Either
// one serves crate; the configured firewall_backend decides whether a
// missing one is a FAIL or just a note.

void checkFirewall(Report &r) {
  const bool havePf = ::access("/dev/pf", F_OK) == 0;
  bool haveIpfw = false;
  try { (void)Util::getSysctlInt("net.inet.ip.fw.enable"); haveIpfw = true; } catch (...) {}
  const std::string want = Config::get().firewallBackend;   // "", pf, ipfw, none
  std::ostringstream have;
  have << "available:" << (havePf ? " pf" : "") << (haveIpfw ? " ipfw" : "") << ((havePf || haveIpfw) ? "" : " none");
  if (want == "none") {
    r.checks.push_back(passCheck("kernel", "firewall", "firewall_backend: none — " + have.str()));
  } else if (want == "pf" && !havePf) {
    r.checks.push_back(failCheck("kernel", "firewall",
      "firewall_backend: pf but /dev/pf is missing — kldload pf (or pf_load=\"YES\" in loader.conf)"));
  } else if (want == "ipfw" && !haveIpfw) {
    r.checks.push_back(failCheck("kernel", "firewall",
      "firewall_backend: ipfw but net.inet.ip.fw.enable is missing — kldload ipfw"));
  } else if (!havePf && !haveIpfw) {
    r.checks.push_back(warnCheck("kernel", "firewall",
      "neither pf nor ipfw is loaded — NAT-mode networking, auto-fw and throttle need one "
      "(kldload pf, or kldload ipfw + dummynet)"));
  } else {
    r.checks.push_back(passCheck("kernel", "firewall",
      (want.empty() ? "auto" : want) + " — " + have.str()));
  }
}

// --- check: required commands in PATH ---
//
// We don't trust $PATH in a privileged context (crated runs as root; the
// legacy `crate.x` build is setuid-root), so we hardcode the absolute
// paths used by the rest of crate (matching pathnames.h conventions).
struct CommandSpec {
  const char *path;
  bool        required;
  const char *purpose;
};

// 1.1.47: the SAME constants the rest of crate execs (pathnames.h).
// Hand-typed copies had /usr/bin/jls (real: /usr/sbin/jls), /sbin/jail
// (real: /usr/sbin/jail) and /sbin/rctl (real: /usr/bin/rctl), so doctor
// reported a required-command FAIL on every FreeBSD host.
const CommandSpec kCommands[] = {
  {CRATE_PATH_ZFS,      true,  "ZFS dataset / snapshot operations"},
  {CRATE_PATH_JAIL,     true,  "jail(8) lifecycle"},
  {CRATE_PATH_JEXEC,    true,  "exec inside jails"},
  {CRATE_PATH_JLS,      true,  "list jails"},
  {CRATE_PATH_IFCONFIG, true,  "network interface management"},
  {CRATE_PATH_GREP,     true,  "used in many shell-outs"},
  {CRATE_PATH_TAR,      true,  "create / run extract .crate archives"},
  {CRATE_PATH_XZ,       true,  "compress / decompress .crate"},
  {CRATE_PATH_RCTL,     false, "RCTL limits + crate retune / throttle stats"},
  {CRATE_PATH_IPFW,     false, "crate throttle / per-jail firewall"},
  {CRATE_PATH_PFCTL,    false, "alternative firewall via pf"},
  {"/sbin/kldstat",     false, "kernel module checks (this command itself)"},
};

void checkCommands(Report &r) {
  for (const auto &c : kCommands) {
    if (::access(c.path, X_OK) == 0) {
      r.checks.push_back(passCheck("command", c.path,
        std::string("found — ") + c.purpose));
    } else if (c.required) {
      r.checks.push_back(failCheck("command", c.path,
        std::string("not executable — ") + c.purpose));
    } else {
      r.checks.push_back(warnCheck("command", c.path,
        std::string("not found — ") + c.purpose));
    }
  }
}

// --- check: filesystem directories writable + free space ---

void checkOneDirectory(Report &r, const std::string &path,
                       std::size_t freeWarnMB,
                       const std::string &purpose) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) {
    r.checks.push_back(failCheck("filesystem", path,
      std::string("does not exist — ") + purpose));
    return;
  }
  if (!S_ISDIR(st.st_mode)) {
    r.checks.push_back(failCheck("filesystem", path,
      "exists but is not a directory"));
    return;
  }
  // Writable test: root always passes mode bits, so check effective
  // access via access(2) honouring the real-uid path. Run as root —
  // inside crated, or via the legacy setuid `crate.x` build — this
  // should pass; if it doesn't, the dir probably has noexec/nosuid
  // mount flags. (crate(1) itself is unprivileged since 1.0.0, so an
  // operator running `crate doctor` without root may see it fail for
  // plain permission reasons.)
  if (::access(path.c_str(), W_OK) != 0) {
    r.checks.push_back(failCheck("filesystem", path,
      "exists but not writable by crated"));
    return;
  }
  // Free space.
  struct statvfs vfs{};
  if (::statvfs(path.c_str(), &vfs) == 0) {
    auto freeMB = (std::size_t)((vfs.f_bavail * (std::size_t)vfs.f_frsize)
                                / (1024UL * 1024UL));
    std::ostringstream detail;
    detail << purpose << " — " << freeMB << " MB free";
    if (freeMB < freeWarnMB) {
      detail << " (below recommended " << freeWarnMB << " MB)";
      r.checks.push_back(warnCheck("filesystem", path, detail.str()));
    } else {
      r.checks.push_back(passCheck("filesystem", path, detail.str()));
    }
  } else {
    r.checks.push_back(passCheck("filesystem", path, purpose));
  }
}

void checkDirectories(Report &r) {
  // 1.1.41: an unprivileged operator is not supposed to write the
  // root-owned tree — crate(1) works out of /var/run/crate/<uid>
  // (created and chowned by crated on the first privops connection)
  // and falls back to <per-user root>/crate-audit.log for its audit
  // events. Check what applies to this caller instead of failing on
  // permissions that are correct.
  if (::geteuid() != 0) {
    const std::string mine = RuntimePathsPure::perUserRoot((uint32_t)::getuid());
    struct stat st{};
    if (::stat(mine.c_str(), &st) != 0) {
      r.checks.push_back(warnCheck("filesystem", mine,
        "per-user runtime root absent — crated creates it on the first "
        "privops call (any crate command that talks to crated); is crated "
        "running with privops_socket configured?"));
    } else if (!S_ISDIR(st.st_mode)) {
      r.checks.push_back(failCheck("filesystem", mine, "exists but is not a directory"));
    } else if (::access(mine.c_str(), W_OK) != 0) {
      r.checks.push_back(failCheck("filesystem", mine,
        "exists but not writable by this user — crated 1.1.39+ chowns it to "
        "the operator; check the crated version and rootless.per_user"));
    } else {
      r.checks.push_back(passCheck("filesystem", mine, "per-user runtime root, writable"));
    }
    r.checks.push_back(passCheck("filesystem", "/var/run/crate",
      "root-owned — writability not checked for an unprivileged doctor"));
    r.checks.push_back(passCheck("filesystem", Config::get().logs,
      "root-owned — crate(1) appends its audit events to "
      + RuntimePathsPure::perUserCrateAuditLog((uint32_t)::getuid())));
    return;
  }
  checkOneDirectory(r, "/var/run/crate", 100,
    "crated runtime state (sockets, pid)");
  checkOneDirectory(r, Config::get().logs, 50,   // 1.1.47: crate.yml `logs`, not a hardcoded path
    "audit log + per-jail create logs");
}

// --- check: ZFS pool health via `zpool status -x` ---
//
// zpool status -x prints "all pools are healthy" if everything is fine.
// Anything else (degraded, faulted, removed, ...) gets surfaced.

void checkZfsPools(Report &r) {
  if (::access("/sbin/zpool", X_OK) != 0) {
    r.checks.push_back(warnCheck("zfs", "zpool",
      "/sbin/zpool not executable — skipping pool health check"));
    return;
  }
  std::string out;
  try {
    out = Util::execCommandGetOutput({"/sbin/zpool", "status", "-x"},
                                      "zpool status -x");
  } catch (const std::exception &e) {
    r.checks.push_back(warnCheck("zfs", "zpool",
      std::string("zpool status -x failed: ") + e.what()));
    return;
  }
  if (out.find("all pools are healthy") != std::string::npos) {
    r.checks.push_back(passCheck("zfs", "zpool", "all pools healthy"));
  } else if (out.find("no pools available") != std::string::npos) {
    r.checks.push_back(warnCheck("zfs", "zpool",
      "no ZFS pools imported — most crate features need ZFS"));
  } else {
    // Surface the first non-empty output line as the detail so the
    // operator sees the problem at a glance.
    std::string firstLine;
    std::istringstream is(out);
    std::getline(is, firstLine);
    if (firstLine.empty()) firstLine = "see `zpool status` for details";
    r.checks.push_back(failCheck("zfs", "zpool", firstLine));
  }
}

// --- check: crated.conf parses (best effort) ---
//
// We don't try to load the full Config struct — that pulls yaml-cpp
// and we want this command to still work if the daemon's config is
// broken. Instead we just check the file exists and is readable.

void checkCratedConf(Report &r) {
  const char *path = "/usr/local/etc/crated.conf";
  if (::access(path, F_OK) != 0) {
    r.checks.push_back(passCheck("config", path,
      "absent — daemon will use built-in defaults"));
    return;
  }
  if (::access(path, R_OK) != 0) {
    // 1.1.41: crated.conf is root-readable by design (it may hold a
    // bearer token); an unprivileged doctor not being able to read it
    // is the expected state, not a failure.
    if (::geteuid() != 0) {
      r.checks.push_back(passCheck("config", path,
        "present; not readable by this user (expected — crated reads it as root)"));
      return;
    }
    r.checks.push_back(failCheck("config", path,
      "present but not readable by crated"));
    return;
  }
  // Quick syntax sniff: open + read first 4KB, look for binary garbage.
  std::ifstream f(path, std::ios::binary);
  if (!f) {
    r.checks.push_back(failCheck("config", path, "open failed"));
    return;
  }
  std::string buf(4096, '\0');
  f.read(&buf[0], (std::streamsize)buf.size());
  buf.resize((std::size_t)f.gcount());
  for (unsigned char c : buf) {
    if (c == 0) {
      r.checks.push_back(failCheck("config", path,
        "contains NUL bytes — likely corrupt"));
      return;
    }
  }
  r.checks.push_back(passCheck("config", path, "readable, looks textual"));
}

// --- check: running jails responsive ---
//
// JailQuery::getAllJails should return a non-throwing vector. If
// libjail itself is broken (rare) it'll throw; we surface that as
// a fail. Empty list is normal (operator hasn't started anything).

void checkJails(Report &r) {
  std::vector<JailQuery::JailInfo> jails;
  try {
    jails = JailQuery::getAllJails(/*crateOnly=*/true);
  } catch (const std::exception &e) {
    r.checks.push_back(failCheck("jails", "JailQuery",
      std::string("getAllJails failed: ") + e.what()));
    return;
  }
  if (jails.empty()) {
    r.checks.push_back(passCheck("jails", "(none running)",
      "no crate-managed jails currently running"));
    return;
  }
  for (const auto &j : jails) {
    if (j.dying) {
      r.checks.push_back(warnCheck("jails", j.name,
        "marked dying — `crate clean` may help"));
    } else {
      std::ostringstream detail;
      detail << "jid=" << j.jid;
      if (!j.ip4.empty()) detail << ", ip4=" << j.ip4;
      r.checks.push_back(passCheck("jails", j.name, detail.str()));
    }
  }
}

// --- check: audit log size (warn at 50MB) ---

void checkAuditLog(Report &r) {
  // 1.1.47: honour crate.yml `logs` (was hardcoded /var/log/crate).
  const std::string pathStr = Config::get().logs + "/audit.log";
  const char *path = pathStr.c_str();
  struct stat st{};
  if (::stat(path, &st) != 0) {
    r.checks.push_back(passCheck("audit", path,
      "absent — no audit events recorded yet"));
    return;
  }
  std::size_t mb = (std::size_t)st.st_size / (1024UL * 1024UL);
  std::ostringstream detail;
  detail << "size = " << mb << " MB";
  if (mb >= 50) {   // 1.1.47: 50 MB, as the section says (was 100)
    detail << " — consider rotation (newsyslog or logrotate)";
    r.checks.push_back(warnCheck("audit", path, detail.str()));
  } else {
    r.checks.push_back(passCheck("audit", path, detail.str()));
  }
}

// --- check: ipfw rule-number conflicts (0.8.14) ---
//
// crate's auto-features each reserve a high rule-number range:
//   throttle (0.7.7):       pipe 10000+jid*2,    rule 20000+jid*2
//   auto-fw   (0.8.2/0.8.3): nat  30000+jid,     rule 40000+jid
// Operator's manual ipfw rules SHOULD live at low numbers (<10000)
// to avoid colliding. Doctor scans `ipfw list` for entries in the
// reserved ranges that didn't come from crate (no matching jail) —
// that's a sign of an operator typo or a stale rule from a
// destroyed jail.

void checkIpfwReservedRanges(Report &r) {
  if (::access("/sbin/ipfw", X_OK) != 0) {
    r.checks.push_back(passCheck("network", "ipfw",
      "/sbin/ipfw not present — skipping reserved-range check"));
    return;
  }
  std::string out;
  try {
    out = Util::execCommandGetOutput({"/sbin/ipfw", "-q", "list"},
                                      "ipfw -q list");
  } catch (const std::exception &e) {
    r.checks.push_back(warnCheck("network", "ipfw",
      std::string("ipfw list failed: ") + e.what()));
    return;
  }
  // Look at first column (rule number) of each line. Flag rules
  // in the reserved ranges that don't correspond to a running jail.
  std::vector<JailQuery::JailInfo> jails;
  try {
    jails = JailQuery::getAllJails(/*crateOnly=*/true);
  } catch (...) {}

  std::set<unsigned> validNatRuleIds;
  std::set<unsigned> validThrottleRuleIds;
  for (const auto &j : jails) {
    validNatRuleIds.insert(40000u + (unsigned)j.jid);  // auto-fw
    validNatRuleIds.insert(41000u + (unsigned)j.jid);  // 0.8.39 host-loopback
    validThrottleRuleIds.insert(20000u + (unsigned)j.jid * 2u);
    validThrottleRuleIds.insert(20000u + (unsigned)j.jid * 2u + 1u);
  }

  std::istringstream is(out);
  std::string line;
  unsigned orphanCount = 0;
  while (std::getline(is, line)) {
    // First whitespace-separated token is the rule number.
    std::size_t sp = line.find(' ');
    if (sp == std::string::npos) continue;
    auto ruleNumStr = line.substr(0, sp);
    unsigned n = 0;
    bool digits = !ruleNumStr.empty();
    for (char c : ruleNumStr) {
      if (c < '0' || c > '9') { digits = false; break; }
      n = n * 10 + (unsigned)(c - '0');
    }
    if (!digits) continue;
    if (n >= 20000 && n < 30000) {
      // throttle range
      if (!validThrottleRuleIds.count(n)) orphanCount++;
    } else if (n >= 40000 && n < 50000) {
      // auto-fw NAT-rule range
      if (!validNatRuleIds.count(n)) orphanCount++;
    }
  }
  if (orphanCount == 0) {
    r.checks.push_back(passCheck("network", "ipfw",
      "no orphan rules in crate-reserved ranges (20000+, 40000+)"));
  } else {
    std::ostringstream detail;
    detail << orphanCount << " ipfw rule(s) in crate-reserved ranges "
              "without a matching running jail — likely stale from "
              "a destroyed jail; clean with `ipfw delete <N>` or wait "
              "for next `crate clean` to surface them";
    r.checks.push_back(warnCheck("network", "ipfw", detail.str()));
  }
}

// --- check: per-jail RCTL drift (0.8.14) ---
//
// When a spec declares `limits: { memoryuse: 2G }`, crate run
// loads an rctl rule. Operators sometimes hand-edit rules later
// via `rctl -a/-r`, leaving the kernel state out of sync with
// what `crate inspect` would report from the spec.
//
// Doctor surfaces "rules present" / "rules absent" — we can't
// know the spec at doctor time without re-loading, so this is
// information rather than an authoritative drift check.

void checkRctlPresence(Report &r) {
  if (::access(CRATE_PATH_RCTL, X_OK) != 0) {   // 1.1.47: was /sbin/rctl (wrong path → always skipped)
    r.checks.push_back(passCheck("network", "rctl",
      std::string(CRATE_PATH_RCTL) + " not present — skipping RCTL presence check"));
    return;
  }
  std::vector<JailQuery::JailInfo> jails;
  try {
    jails = JailQuery::getAllJails(/*crateOnly=*/true);
  } catch (...) { return; }
  for (const auto &j : jails) {
    std::string out;
    try {
      out = Util::execCommandGetOutput(
        {CRATE_PATH_RCTL, /* 1.1.102: no -l (process subjects only) */ "jail:" + j.name},
        "rctl jail");
    } catch (...) {
      r.checks.push_back(warnCheck("network", j.name,
        "rctl failed — cannot verify RCTL rules"));
      continue;
    }
    // Count non-empty lines as "rules present".
    unsigned ruleCount = 0;
    std::istringstream is(out);
    std::string line;
    while (std::getline(is, line)) if (!line.empty()) ruleCount++;
    if (ruleCount > 0) {
      r.checks.push_back(passCheck("network", j.name,
        "rctl rules: " + std::to_string(ruleCount)
        + " (verify with `crate inspect " + j.name + "`)"));
    } else {
      r.checks.push_back(warnCheck("network", j.name,
        "no rctl rules — jail can OOM the host (FAIL if "
        "spec declared limits:; check `crate inspect`)"));
    }
  }
}

// --- check: auto-fw rules loaded for each running jail (0.8.9) ---
//
// 0.8.0+ auto-loads SNAT/rdr rules into per-jail anchors (pf) or
// nat instances (ipfw). If those rules go missing — pf flushed by
// operator, ipfw rules deleted — outbound traffic from the jail
// silently breaks. doctor now surfaces the mismatch.
//
// For pf: invoke `pfctl -a crate/<jailXname> -s nat` and check
// for at least one rule. If the anchor is empty when the jail's
// spec uses mode:auto + bridge, that's a FAIL.
//
// For ipfw: invoke `ipfw nat <natId> show` and check exit code.
//
// Caveat: we don't know the jail's spec at doctor time without
// re-loading the .crate file. As a proxy, we check for ANY pf
// anchor named crate/<jailXname>* with rules vs no anchor; the
// presence/absence is informational rather than authoritative.
// Operators who don't use mode:auto may legitimately have empty
// anchors — those get a soft WARN, not FAIL.

void checkAutoFwRules(Report &r) {
  // Fast path: if pf isn't loaded at all, skip — auto-fw via ipfw
  // path is checked separately, and if neither is loaded, the
  // existing kernel-module check has already FAIL'd.
  bool pfLoaded = false;
  try {
    pfLoaded = (Util::execCommandGetStatus(
      {"/sbin/kldstat", "-n", "pf"}, "kldstat pf") == 0);
  } catch (...) { pfLoaded = false; }

  std::vector<JailQuery::JailInfo> jails;
  try {
    jails = JailQuery::getAllJails(/*crateOnly=*/true);
  } catch (...) {
    // checkJails already FAIL'd; nothing useful to add.
    return;
  }
  if (jails.empty()) {
    r.checks.push_back(passCheck("auto-fw", "(no jails)",
      "no crate-managed jails running — nothing to check"));
    return;
  }

  for (const auto &j : jails) {
    // Synthesise the same jail-x-name run.cpp uses for the anchor.
    auto jailXname = j.name + "_pid?";  // doctor doesn't know the
                                         // run.cpp pid; query by
                                         // anchor list instead.
    if (pfLoaded) {
      // List all pf anchors and look for one starting with crate/<j.name>_pid.
      std::string out;
      try {
        out = Util::execCommandGetOutput(
          {"/sbin/pfctl", "-a", "crate", "-s", "Anchors"},
          "pfctl list anchors");
      } catch (const std::exception &ex) {
        r.checks.push_back(warnCheck("auto-fw", j.name,
          std::string("pfctl -s Anchors failed: ") + ex.what()
          + " — cannot verify auto-fw rule"));
        continue;
      }
      // pfctl -s Anchors output: one anchor per line, prefixed by
      // the parent. Look for a line containing "crate/<j.name>_pid".
      std::string needle = "crate/" + j.name + "_pid";
      bool found = false;
      std::istringstream is(out);
      std::string line;
      while (std::getline(is, line)) {
        if (line.find(needle) != std::string::npos) {
          found = true;
          break;
        }
      }
      if (found) {
        r.checks.push_back(passCheck("auto-fw", j.name,
          "pf anchor present (auto-fw active)"));
      } else {
        // Could be intentional (jail uses NAT mode without auto-fw,
        // or operator runs custom rules). Soft WARN.
        r.checks.push_back(warnCheck("auto-fw", j.name,
          "no crate/" + j.name + "_pid* pf anchor — auto-fw "
          "inactive (OK for jails not using mode:auto; FAIL for "
          "auto-mode jails — outbound traffic likely broken)"));
      }
    } else {
      // ipfw path. 1.1.83: the NAT instance the jails share
      // (RunNet::setupBridgeIpfwNat); 0.8.2 looked for one per jail,
      // natIdForJail(jid), which is no longer made.
      unsigned natId = RunNet::sharedNatNumber();
      int st = -1;
      try {
        st = Util::execCommandGetStatus(
          {"/sbin/ipfw", "nat", std::to_string(natId), "show"},
          "ipfw nat show");
      } catch (...) { st = -1; }
      if (st == 0) {
        r.checks.push_back(passCheck("auto-fw", j.name,
          "shared ipfw NAT instance " + std::to_string(natId)
          + " present (auto-fw active)"));
      } else {
        r.checks.push_back(warnCheck("auto-fw", j.name,
          "no shared ipfw NAT instance " + std::to_string(natId)
          + " — auto-fw inactive (OK for jails not using mode:auto; "
          "FAIL for auto-mode jails — outbound traffic likely broken)"));
      }
    }
  }
}

// 0.8.23: DRM session via libseat. Surfaces seatd setup issues
// before they bite at jail start time. Three outcomes:
//   - libseat not compiled in -> info-level pass (operator's
//     build doesn't include the feature; not a fault)
//   - /dev/dri/card0 absent on host -> info pass (no GPU)
//   - libseat present + /dev/dri/card0 present + probe works -> pass
//   - libseat present + /dev/dri/card0 present + probe fails -> warn
//     (seatd not running, user not on seat0, etc.)
void checkDrmSession(Report &r) {
  if (!DrmSession::available()) {
    r.checks.push_back(passCheck("gui", "drm-session-libseat",
      "crate built without WITH_LIBSEAT — DRM device acquisition "
      "uses direct open(O_RDWR). Fine while the GUI session is "
      "started by root (crated, or the legacy setuid crate.x); "
      "libseat is needed for a fully unprivileged session."));
    return;
  }
  struct stat st{};
  if (::stat("/dev/dri/card0", &st) != 0) {
    r.checks.push_back(passCheck("gui", "drm-session-libseat",
      "no /dev/dri/card0 on host — skipping libseat probe."));
    return;
  }
  if (DrmSession::probeDevice("/dev/dri/card0")) {
    r.checks.push_back(passCheck("gui", "drm-session-libseat",
      "libseat session opens and grabs /dev/dri/card0 — rootless "
      "GPU jails will work once that path lands."));
  } else {
    r.checks.push_back(warnCheck("gui", "drm-session-libseat",
      "libseat compiled in but probeDevice('/dev/dri/card0') "
      "failed. seatd not running, or current user not on an active "
      "seat. `service seatd onestart` and re-run `crate doctor`."));
  }
}

// 0.8.45: Wayland readiness check for `gui: auto` jails. Inspects
// the operator's environment + filesystem to predict whether
// `gui: auto` will succeed at binding the host's compositor and
// audio sockets. Doesn't fail the run — just surfaces config
// issues that would otherwise produce silent-broken jails (the
// kind of bug we hunted in 0.8.31).
//
// Outcomes:
//   - WAYLAND_DISPLAY unset                  -> info pass (X11-only or headless)
//   - WAYLAND_DISPLAY set, XDG_RUNTIME_DIR
//     unset                                  -> warn (mount will be skipped)
//   - WAYLAND_DISPLAY set, socket missing    -> warn (compositor unreachable)
//   - WAYLAND_DISPLAY set + socket present
//     + PipeWire missing                     -> pass with audio note
//   - all four present                       -> pass "ready for gui: auto"
//
// Audio (PipeWire) presence is checked separately — operators
// running PulseAudio-only OR no audio at all see an info note,
// not a warning.
void checkWaylandReadiness(Report &r) {
  const char *waylandDisplay     = ::getenv("WAYLAND_DISPLAY");
  const char *xdgRuntimeDir      = ::getenv("XDG_RUNTIME_DIR");
  const char *xdgCurrentDesktop  = ::getenv("XDG_CURRENT_DESKTOP");

  // 0.8.48: append compositor identity from XDG_CURRENT_DESKTOP
  // (set by sway / Hyprland / KDE Plasma / GNOME / labwc) to
  // pass messages so operators can confirm doctor sees the right
  // session. Empty hint when env unset (operator running in
  // SSH session, init script without DE bootstrap, etc.).
  auto compositorHint = [&]() -> std::string {
    if (xdgCurrentDesktop && xdgCurrentDesktop[0] != '\0')
      return std::string(" [compositor: ") + xdgCurrentDesktop + "]";
    return "";
  };

  if (waylandDisplay == nullptr || waylandDisplay[0] == '\0') {
    r.checks.push_back(passCheck("gui", "wayland-readiness",
      "WAYLAND_DISPLAY not set in this shell — `gui: auto` will "
      "fall back to X11 / headless. Fine for X11-only desktops "
      "or SSH sessions; if you expected Wayland, ensure your "
      "compositor exports WAYLAND_DISPLAY before running "
      "`crate run`."));
    return;
  }
  if (xdgRuntimeDir == nullptr || xdgRuntimeDir[0] == '\0') {
    r.checks.push_back(warnCheck("gui", "wayland-readiness",
      std::string("WAYLAND_DISPLAY=") + waylandDisplay +
      " but XDG_RUNTIME_DIR is unset — `gui: auto` won't be able "
      "to find the socket and will skip Wayland mount. Most "
      "session managers set this; check your login script."));
    return;
  }
  // Validate the socket name through the same parser that
  // run_gui.cpp uses, so doctor flags exactly what the runtime
  // will reject (path traversal, shell metas, etc.).
  auto sockBasename = RunGuiPure::parseWaylandDisplay(waylandDisplay);
  if (sockBasename.empty()) {
    r.checks.push_back(warnCheck("gui", "wayland-readiness",
      std::string("WAYLAND_DISPLAY='") + waylandDisplay +
      "' is not a usable basename (path/special-char rejected "
      "by parseWaylandDisplay). `gui: auto` will skip Wayland "
      "mount with the same diagnostic at jail-start time."));
    return;
  }
  std::string sockPath = std::string(xdgRuntimeDir) + "/" + sockBasename;
  struct stat st{};
  if (::stat(sockPath.c_str(), &st) != 0) {
    r.checks.push_back(warnCheck("gui", "wayland-readiness",
      "WAYLAND_DISPLAY=" + std::string(waylandDisplay) +
      " but socket " + sockPath + " is missing. Compositor may "
      "have crashed; `gui: auto` will skip Wayland mount."));
    return;
  }
  // 1.1.78: can the compositor hand out a restricted socket for the
  // jail (wp_security_context_v1)? Without it `gui: auto` / `gui.mode:
  // wayland` bind the compositor's own socket, privileged protocols and
  // all, and `gui/wayland_security_context: require` refuses to run.
  {
    std::string probeErr;
    switch (WaylandSecurityContext::probe(sockPath, probeErr)) {
    case WaylandSecurityContext::Status::Ok:
      r.checks.push_back(passCheck("gui", "wayland-security-context",
        "the compositor makes security contexts — jails get a Wayland socket "
        "without the privileged protocols (virtual keyboard / pointer, screen "
        "capture, clipboard managers)" + compositorHint() + "."));
      break;
    case WaylandSecurityContext::Status::Unsupported:
      r.checks.push_back(warnCheck("gui", "wayland-security-context",
        "the compositor has no wp_security_context_manager_v1" + compositorHint() +
        " — `gui: auto` / `gui.mode: wayland` jails get its own socket and can "
        "inject input into and capture every window of the session. Needs "
        "wlroots 0.17 / sway 1.9, KWin 6 or Mutter 46 and later; "
        "`gui/mode: compositor`, `nested` or `headless` isolate without it."));
      break;
    case WaylandSecurityContext::Status::Failed:
      r.checks.push_back(warnCheck("gui", "wayland-security-context",
        "could not ask the compositor about security contexts: " + probeErr));
      break;
    }
  }

  // Wayland reachable. Now check PipeWire (informational —
  // PulseAudio-only / no-audio hosts are fine).
  bool anyPipewire = false;
  std::vector<std::string> missingPw;
  for (const auto &n : RunGuiPure::pipewireSocketNames()) {
    auto p = std::string(xdgRuntimeDir) + "/" + n;
    if (::stat(p.c_str(), &st) == 0) anyPipewire = true;
    else missingPw.push_back(n);
  }
  if (!anyPipewire) {
    r.checks.push_back(passCheck("gui", "wayland-readiness",
      std::string("Wayland socket ") + sockPath + " reachable" +
      compositorHint() + ". PipeWire NOT detected at " + xdgRuntimeDir +
      " — `gui: auto` video will work but in-jail audio will be "
      "silent. Install / start pipewire if you need audio (firefox "
      "WebRTC, video calls, etc.)."));
    return;
  }
  if (!missingPw.empty()) {
    std::string msg = "Wayland socket reachable; PipeWire partially "
                      "present (missing: ";
    for (size_t i = 0; i < missingPw.size(); i++) {
      if (i > 0) msg += ", ";
      msg += missingPw[i];
    }
    msg += "). Audio may be flaky — typical when pipewire-manager "
           "hasn't started yet. Re-run after `service pipewire onestart`.";
    r.checks.push_back(warnCheck("gui", "wayland-readiness", msg));
    return;
  }
  r.checks.push_back(passCheck("gui", "wayland-readiness",
    std::string("ready for `gui: auto` — Wayland socket ") + sockPath +
    " + PipeWire core/manager present at " + xdgRuntimeDir +
    compositorHint() + "."));
}

// 0.8.24: Capsicum / casper sandbox readiness. Surfaces:
//   - whether crate was built with HAVE_CAPSICUM at all
//   - whether `audit_syslog: true` is wired (operator opt-in for
//     dual-write of audit events to syslog via cap_syslog)
// Doesn't actually open the cap_syslog channel here — that would
// leave a dangling fd. The fact that the operator set
// audit_syslog AND CapsicumOps is built in is the actionable
// signal; runtime initialisation happens lazily in audit.cpp.
// 0.8.26: native subsystem-API availability. Each of these
// namespaces has a `bool available()` predicate compiled at build
// time (true when the corresponding HAVE_* macro was defined +
// the library linked). The runtime falls back to fork+exec'ing
// the equivalent shell utility (zfs(8), ifconfig(8), pfctl(8),
// ipfw(8)) when the native path isn't available.
//
// We surface the build matrix to operators via `crate doctor` so
// they can see the perf characteristics of their build at a
// glance. No runtime change — just visibility.
//
// All four checks emit pass severity (informational); fork+exec
// is a fully-supported path, just slower per-call. Operators
// who care about latency can rebuild with the appropriate
// HAVE_LIB* macros and the runtime will pick up the native
// path on next invocation.
// 0.8.27: nvlist-protocol round-trip — verifies the
// scaffolding for the future control-plane v2 still works.
// Currently the only production caller of NvProtocol; surfacing
// it here means the code path stays exercised so it doesn't
// rot. Failure mode is informational on Linux dev builds (libnv
// unavailable) and a warning on FreeBSD (libnv broken or
// socketpair failure — exotic).
void checkNvProtocol(Report &r) {
  if (!NvProtocol::available()) {
    r.checks.push_back(passCheck("native-api", "nvlist-protocol",
      "libnv not built in (Linux dev build) — nvlist wire format "
      "for the future control-plane v2 unavailable. Fine on "
      "FreeBSD; on Linux the production crate uses HTTP+JSON "
      "anyway."));
    return;
  }
  if (NvProtocol::selfTest()) {
    r.checks.push_back(passCheck("native-api", "nvlist-protocol",
      "libnv round-trip works — scaffolding for the future "
      "control-plane v2 (replaces hand-rolled HTTP parsing in "
      "daemon/control_socket_pure.cpp) is ready."));
  } else {
    r.checks.push_back(warnCheck("native-api", "nvlist-protocol",
      "libnv built in but socketpair round-trip failed — exotic. "
      "Re-run `crate doctor` after a system update; if it persists, "
      "file a bug with the FreeBSD version."));
  }
}

void checkNativeApis(Report &r) {
  r.checks.push_back(passCheck("native-api", "libzfs",
    ZfsOps::available()
      ? "linked — snapshot/clone/jail-attach skip fork+exec'ing zfs(8)"
      : "not linked — falls back to /sbin/zfs (rebuild with HAVE_LIBZFS=1 to skip fork+exec)"));

  r.checks.push_back(passCheck("native-api", "libifconfig",
    IfconfigOps::available()
      ? "linked — interface ops skip fork+exec'ing ifconfig(8)"
      : "not linked — falls back to /sbin/ifconfig (rebuild with HAVE_LIBIFCONFIG=1)"));

  r.checks.push_back(passCheck("native-api", "libpfctl",
    PfctlOps::available()
      ? "linked — pf anchor + rule ops skip fork+exec'ing pfctl(8)"
      : "not linked — falls back to /sbin/pfctl (rebuild with HAVE_LIBPFCTL=1)"));

  r.checks.push_back(passCheck("native-api", "ipfw-native",
    IpfwOps::available()
      ? "kernel ipfw socket reachable — rule ops skip fork+exec'ing ipfw(8)"
      : "kernel ipfw not loaded or not reachable — rule ops fork+exec /sbin/ipfw"));
}

void checkCapsicumSandbox(Report &r) {
  bool capsicum = CapsicumOps::available();
  bool wantSyslog = Config::get().auditSyslog;

  if (!capsicum && wantSyslog) {
    r.checks.push_back(warnCheck("audit", "capsicum-casper",
      "audit_syslog: true but crate built without HAVE_CAPSICUM — "
      "falling back to plain syslog(3) (still works; loses "
      "cap_enter resilience)."));
    return;
  }
  if (!capsicum) {
    r.checks.push_back(passCheck("audit", "capsicum-casper",
      "crate built without HAVE_CAPSICUM — audit log writes to "
      "file only. Set HAVE_CAPSICUM at build time + audit_syslog: "
      "true in crate.yml to also ship audit events to syslog via "
      "cap_syslog."));
    return;
  }
  if (wantSyslog) {
    r.checks.push_back(passCheck("audit", "capsicum-casper",
      "casper available; audit_syslog: true — audit events are "
      "dual-written to file + syslog via cap_syslog."));
  } else {
    r.checks.push_back(passCheck("audit", "capsicum-casper",
      "casper available but audit_syslog: false (default). Set "
      "audit_syslog: true in crate.yml to ship audit events to "
      "syslog in addition to file."));
  }
}

} // anon

bool doctorCommand(const Args &args) {
  // 0.8.35: --refresh-cache drops in-memory caches before running
  // checks. NetDetect caches the default-route interface for the
  // process lifetime; under crated (long-lived daemon) operators
  // running `crate doctor --refresh-cache` after rebooting the
  // upstream router get an immediate re-detect rather than waiting
  // for crated to restart. Cheap — just clears a static string.
  if (args.doctorRefreshCache)
    NetDetect::clearCache();

  Report r;
  checkKernelModules(r);
  checkRacct(r);        // 1.1.47
  checkFirewall(r);     // 1.1.47
  checkCommands(r);
  checkDirectories(r);
  checkZfsPools(r);
  checkCratedConf(r);
  checkJails(r);
  checkAuditLog(r);
  checkAutoFwRules(r);             // 0.8.9
  checkIpfwReservedRanges(r);      // 0.8.14
  checkRctlPresence(r);            // 0.8.14
  checkDrmSession(r);              // 0.8.23
  checkWaylandReadiness(r);        // 0.8.45
  checkCapsicumSandbox(r);         // 0.8.24
  checkNativeApis(r);              // 0.8.26
  checkNvProtocol(r);              // 0.8.27

  if (args.doctorJson) {
    std::cout << DoctorPure::renderJson(r) << std::endl;
  } else {
    std::cout << DoctorPure::renderText(r, args.noColor);
  }

  // Return value: dispatch in cli/main.cpp inverts it for exit code.
  // We want to return non-zero on warn or fail so cron pipelines can
  // act on it. main.cpp does `succ ? 0 : 1` — we hijack that by
  // returning false when there's a warn-or-worse, matching the
  // exitCodeFor convention.
  int code = DoctorPure::exitCodeFor(r);
  return code == 0;
}
