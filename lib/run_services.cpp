// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_services.h"
#include "spec.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"
#include "fs_beneath.h"   // 1.1.76
#include "dns_filter_pure.h"   // 1.1.108

#include <rang.hpp>

#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>

#include <iostream>
#include <sstream>

#define ERR(msg...) ERR2("services", msg)

namespace RunServices {

// 1.1.108: unbound is installed with the crate (Spec::preprocess) and
// started here — before, the conf was written and resolv.conf pointed at
// 127.0.0.1 with nothing listening there: the jail had no DNS. It
// forwards to the resolver the network set-up gave the jail (its
// resolv.conf at this point: the host's, the local_unbound forwarder of
// 1.1.83, or DHCP's), never to a loopback address, which would be unbound
// itself; `allow` is used (transparent zones). It is started directly,
// not through its rc script: that runs unbound-anchor as `su -m unbound`
// first (a DNSSEC trust anchor fetched over the DNS the jail does not
// have yet, and su, PAM and ps in the trimmed jail) — forwarding needs
// none of it.
void setupDnsFilter(const Spec &spec, const std::string &jailPath,
                    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                    bool logProgress) {
  if (!spec.dnsFilter)
    return;
  if (!spec.optionExists("net")) {
    std::cerr << rang::fg::yellow << "dns_filter: the container has no network (options/net), so there is "
                 "no DNS to filter — left alone" << rang::style::reset << std::endl;
    return;
  }
  if (!FsBeneath::exists(jailPath, DnsFilterPure::kUnboundBin))
    ERR("dns_filter needs unbound in the container, and " << DnsFilterPure::kUnboundBin << " is not there: "
        "a crate made before 1.1.108 lacks it — make it again with `crate create` (it adds the package)")

  // the jail's resolver(s), as the network set-up left them
  std::string resolvConf;
  {
    int fd = -1;
    try { fd = FsBeneath::open(jailPath, "/etc/resolv.conf", O_RDONLY); } catch (...) {}
    if (fd >= 0) {
      char buf[4096];
      ssize_t n;
      while ((n = ::read(fd, buf, sizeof(buf))) > 0 && resolvConf.size() < 65536)
        resolvConf.append(buf, (size_t)n);
      ::close(fd);
    }
  }
  auto fwd = DnsFilterPure::forwarders(DnsFilterPure::resolvConfNameservers(resolvConf));
  if (fwd.empty())
    std::cerr << rang::fg::yellow << "dns_filter: the jail has no resolver to forward to (its resolv.conf names "
                 "none but loopback) — unbound resolves from the root servers itself, which a firewall "
                 "that only lets DNS reach one resolver stops" << rang::style::reset << std::endl;

  FsBeneath::mkdirs(jailPath, DnsFilterPure::kUnboundDir, 0755);
  FsBeneath::writeFile(jailPath, DnsFilterPure::kUnboundConf,
                       DnsFilterPure::unboundConf(spec.dnsFilter->allow, spec.dnsFilter->block,
                                                  spec.dnsFilter->redirectBlocked, fwd));
  execInJail({DnsFilterPure::kUnboundBin, "-c", DnsFilterPure::kUnboundConf}, "start unbound (dns_filter)");
  // only once it answers: a failed start leaves the jail its resolver
  FsBeneath::writeFile(jailPath, "/etc/resolv.conf", "nameserver 127.0.0.1\n");

  if (logProgress) {
    std::string f;
    for (auto &a : fwd) f += (f.empty() ? "" : ", ") + a;
    std::cerr << rang::fg::gray << "dns_filter: unbound on 127.0.0.1, " << spec.dnsFilter->block.size()
              << " blocked and " << spec.dnsFilter->allow.size() << " allowed pattern(s), forwarding to "
              << (f.empty() ? std::string("the root servers") : f) << rang::style::reset << std::endl;
  }
}

RunAtEnd setupSocketProxy(const Spec &spec, const std::string &jailPath, bool logProgress) {
  if (!spec.socketProxy)
    return RunAtEnd();

  auto J = [&jailPath](auto subdir) { return STR(jailPath << subdir); };

  for (auto &sockPath : spec.socketProxy->share) {
    // 1.1.25: confine the JAIL-SIDE path — validate that jailPath +
    // sockPath, once canonicalized, still lives under jailPath (the
    // same guard run.cpp applies to dirsShare/filesShare). The old
    // safePath(sockPath, "/", …) could not confine anything: prefix "/"
    // matches every absolute path, and its canonical return value was
    // discarded while the raw (possibly "..") sockPath still went into
    // J(). (It also over-rejected every path due to the trailing-slash
    // bug fixed in util_pure.cpp this release — so the feature was
    // simultaneously unusable AND unguarded.)
    Util::safePath(J(sockPath), jailPath, "shared socket (jail side)");
    // 1.1.76: FsBeneath — no symlink in the tree is followed
    auto parentDir = sockPath.substr(0, sockPath.rfind('/'));
    if (!parentDir.empty())
      FsBeneath::mkdirs(jailPath, parentDir, 0755);
    // 1.1.81: no placeholder file — the caller brings the socket in as a
    // mounted directory and a symlink (RunGui::bindHostSocketAtSamePath),
    // replacing whatever is at the path. An empty file was written here
    // as a mount target; on a tree that had run before (a warm template)
    // the symlink of that run was in the way and the write was refused.
    if (logProgress)
      std::cerr << rang::fg::gray << "shared socket: " << sockPath << rang::style::reset << std::endl;
  }

  std::vector<pid_t> socatPids;
  for (auto &entry : spec.socketProxy->proxy) {
    // 1.1.25: the proxy loop had NO confinement at all — entry.jail
    // reached create_directories(J(jailParent)) and a
    // UNIX-LISTEN:J(entry.jail) socat bind unchecked, so a ".."-bearing
    // value planted a root-owned dir/socket outside the jail tree. Same
    // jail-side guard as `share`. (entry.host is the operator's own
    // host-side connect target and is deliberately not jail-confined.)
    Util::safePath(J(entry.jail), jailPath, "socket proxy (jail side)");
    if (logProgress)
      std::cerr << rang::fg::gray << "starting socket proxy: " << entry.host << " <-> " << entry.jail << rang::style::reset << std::endl;
    auto jailParent = entry.jail.substr(0, entry.jail.rfind('/'));
    if (!jailParent.empty())
      FsBeneath::mkdirs(jailPath, jailParent, 0755);   // 1.1.76
    // 1.1.77: socat binds the socket relative to the directory held open
    // here. UNIX-LISTEN:J(entry.jail) resolved the path again in socat,
    // so a symlinked directory in the tree — one a jail process swaps in
    // too — put the root-owned socket into a host directory. The child
    // fchdir()s to the descriptor and binds the bare name; bind(2) never
    // follows a symlink at the last component.
    const auto leaf = entry.jail.substr(entry.jail.rfind('/') + 1);
    if (leaf.empty() || leaf == "." || leaf == "..")
      ERR("socket proxy (jail side) '" << entry.jail << "' names no socket file")
    const int dirFd = FsBeneath::openDirectory(jailPath, jailParent);
    // 1.1.81: unlink-early — a socket left at the name by an earlier run
    // of the same tree (a warm template taken from a running jail) made
    // socat stop with `"x.sock" exists` and the jail ran without its
    // proxy. The name is unlinked in the directory socat was put in
    // (fchdir, above), never followed.
    const auto listenArg = STR("UNIX-LISTEN:" << leaf << ",fork,unlink-early");
    const auto connectArg = STR("UNIX-CONNECT:" << entry.host);
    pid_t pid = ::fork();
    // 1.1.27: a fork() failure was silently dropped (pid < 0 fell through
    // to "not started") — the proxy simply never existed, with no error.
    if (pid < 0) {
      ::close(dirFd);
      ERR("fork failed for socat socket proxy '" << entry.jail << "'")
    }
    if (pid == 0) {
      if (::fchdir(dirFd) != 0)
        ::_exit(127);
      ::execl(CRATE_PATH_SOCAT, "socat", listenArg.c_str(), connectArg.c_str(), nullptr);
      ::_exit(127);
    }
    ::close(dirFd);
    socatPids.push_back(pid);
  }

  if (socatPids.empty())
    return RunAtEnd();

  return RunAtEnd([socatPids]() {
    for (auto pid : socatPids) {
      ::kill(pid, SIGTERM);
      int status;
      ::waitpid(pid, &status, 0);
    }
  });
}

void setupManagedServices(const Spec &spec, const std::string &jailPath,
                          const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                          bool logProgress) {
  if (spec.managedServices.empty())
    return;

  std::ostringstream rcConf;
  for (auto &svc : spec.managedServices) {
    auto var = svc.rcvar.empty() ? STR(svc.name << "_enable") : svc.rcvar;
    rcConf << var << "=\"" << (svc.enable ? "YES" : "NO") << "\"" << std::endl;
  }
  FsBeneath::appendFile(jailPath, "/etc/rc.conf", rcConf.str());   // 1.1.76

  if (logProgress)
    std::cerr << rang::fg::gray << "managed services: " << spec.managedServices.size()
              << " rc.conf entries generated" << rang::style::reset << std::endl;

  if (spec.servicesAutoStart) {
    for (auto &svc : spec.managedServices) {
      if (svc.enable) {
        if (logProgress)
          std::cerr << rang::fg::gray << "starting managed service: " << svc.name << rang::style::reset << std::endl;
        execInJail({"/usr/sbin/service", svc.name, "onestart"}, CSTR("start managed service " << svc.name));
      }
    }
  }
}

void startServices(const Spec &spec,
                   const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                   const std::function<void(const char*)> &runScript) {
  runScript("run:before-start-services");
  if (!spec.runServices.empty())
    for (auto &service : spec.runServices)
      execInJail({"/usr/sbin/service", service, "onestart"}, "start the service in jail");
  runScript("run:after-start-services");
}

void stopServices(const Spec &spec,
                  const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail) {
  if (!spec.runServices.empty())
    for (auto &service : Util::reverseVector(spec.runServices))
      execInJail({"/usr/sbin/service", service, "onestop"}, "stop the service in jail");
}

void stopManagedServices(const Spec &spec,
                         const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail,
                         bool logProgress) {
  if (spec.managedServices.empty() || !spec.servicesAutoStart)
    return;

  for (auto it = spec.managedServices.rbegin(); it != spec.managedServices.rend(); ++it) {
    if (it->enable) {
      if (logProgress)
        std::cerr << rang::fg::gray << "stopping managed service: " << it->name << rang::style::reset << std::endl;
      execInJail({"/usr/sbin/service", it->name, "onestop"}, CSTR("stop managed service " << it->name));
    }
  }
}

}
