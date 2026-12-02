// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_services.h"
#include "spec.h"
#include "net.h"
#include "pathnames.h"
#include "util.h"
#include "err.h"
#include "fs_beneath.h"   // 1.1.76

#include <rang.hpp>

#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>

#include <iostream>
#include <sstream>

#define ERR(msg...) ERR2("services", msg)

namespace RunServices {

void setupDnsFilter(const Spec &spec, const std::string &jailPath, bool logProgress) {
  if (!spec.dnsFilter)
    return;

  std::ostringstream conf;
  conf << "server:" << std::endl;
  conf << "  interface: 127.0.0.1" << std::endl;
  conf << "  port: 53" << std::endl;
  conf << "  access-control: 127.0.0.0/8 allow" << std::endl;
  conf << "  do-not-query-localhost: no" << std::endl;
  conf << "  hide-identity: yes" << std::endl;
  conf << "  hide-version: yes" << std::endl;

  auto redirect = spec.dnsFilter->redirectBlocked;
  bool useNxdomain = redirect.empty() || redirect == "nxdomain";
  for (auto &pattern : spec.dnsFilter->block) {
    auto domain = pattern;
    if (domain.size() > 2 && domain.substr(0, 2) == "*.")
      domain = domain.substr(2);
    if (useNxdomain) {
      conf << "  local-zone: \"" << domain << "\" always_nxdomain" << std::endl;
    } else {
      conf << "  local-zone: \"" << domain << "\" redirect" << std::endl;
      conf << "  local-data: \"" << domain << " A " << redirect << "\"" << std::endl;
    }
  }

  auto nameserverIpDns = Net::getNameserverIp();
  conf << "forward-zone:" << std::endl;
  conf << "  name: \".\"" << std::endl;
  conf << "  forward-addr: " << nameserverIpDns << std::endl;

  // 1.1.76: FsBeneath — no symlink in the tree is followed (mkdirs also
  // lets an existing /usr/local/etc/unbound be, which mkdir refused)
  FsBeneath::mkdirs(jailPath, "/usr/local/etc/unbound", 0755);
  FsBeneath::writeFile(jailPath, "/usr/local/etc/unbound/unbound.conf", conf.str());
  FsBeneath::writeFile(jailPath, "/etc/resolv.conf", "nameserver 127.0.0.1\n");

  if (logProgress)
    std::cerr << rang::fg::gray << "DNS filtering configured: " << spec.dnsFilter->block.size()
              << " blocked domains" << rang::style::reset << std::endl;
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
