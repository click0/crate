// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_handlers.h"

#include "audit_per_user.h"
#include "bridge_pure.h"   // 1.1.82
#include "ifconfig_ops.h"
#include "ipfw_ops.h"
#include "jail_query.h"
#include "pathnames.h"
#include "pfctl_ops.h"
#include "retune_pure.h"
#include "util.h"
#include "zfs_ops.h"

#include "../lib/audit_per_user_pure.h"
#include "../lib/config.h"              // 1.1.82: network_pool for create_bridge
#include "../lib/ip_alloc_pure.h"
#include "../lib/privops_authz_pure.h"
#include "../lib/devfs_claims_pure.h"   // 1.1.93
#include "../lib/jid_owner_registry.h"
#include "../lib/iface_owner_registry.h"   // 1.1.43
#include "../lib/run_pure.h"           // 1.1.42: jailXnameHasPid
#include "../lib/runtime_paths_pure.h"
#include "../lib/passwd_pure.h"        // 1.1.56: exec_in_jail user lookup in the parent
#include "../lib/fw_lease_registry.h"  // 1.1.57: acquire/release_fw_lease
#include "../lib/status_fd.h"          // 1.1.65: registerSpawnedJailOwner over the status pipe
#include "../lib/mount_at.h"           // 1.1.119: mounts on a held mount point (TODO §2)
#include "../lib/ipfw_jail_pure.h"     // 1.1.121: set_jail_fw
#include "../lib/per_user_net_pure.h"  // 1.1.121: the caller's block of network_pool
#include "../lib/run_net.h"            // 1.1.121: the host's gateway / resolver
#include "../lib/auto_fw_pure.h"       // 1.1.122: set_jail_pf composes the anchor
#include "../lib/mounts_pure.h"        // 1.1.136: rootless.quotas.tmpfs_size
#include "epair_isolation.h"           // 1.1.128
#include "../lib/epair_run_pure.h"     // 1.1.150: whose run a pair is for
#include "../lib/throttle.h"           // 1.1.161: a jail's throttle goes with it

#include <iostream>
#include <memory>
#include <map>                         // 1.1.70: devfs ruleset claims
#include <mutex>
#include <optional>                    // 1.1.122
#include <set>                         // 1.1.140: rootless.cpuset
#include <thread>                      // 1.1.42: registerSpawnedJailOwner
#include <signal.h>                    // 1.1.150: is that run alive
#include <sys/wait.h>

#include <ctime>

#include <sstream>

#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/uio.h>
// 1.1.40: exec_in_jail — pdfork(2) + jail_attach(2).
#include <sys/procdesc.h>
extern "C" {
#include <sys/jail.h>
}
#include <jail.h>
#include <grp.h>
#include <pwd.h>
#include <login_cap.h>   // 1.1.56: setusercontext from the jail's login.conf
#include <fcntl.h>       // 1.1.56: O_RESOLVE_BENEATH
#include <sys/stat.h>
#include <unistd.h>
// 1.1.133: set_iface_mac in-use check — the host's link-level addresses.
#include <sys/socket.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>   // 1.1.135: IFT_BRIDGE
#include <ifaddrs.h>
#include <sys/sysctl.h>     // 1.1.139: kern.racct.enable
#include <sys/cpuset.h>     // 1.1.140: rootless.cpuset against the host's CPUs
#endif
#include <cstdio>
#include <fstream>    // 1.1.98: devfs claims file
#include <iterator>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <limits.h>   // PATH_MAX (1.1.35 realpath check)

#include <exception>
#include <string>
#include <vector>

namespace Crated {

using PrivOpsPure::Verb;
using PrivOpsWirePure::DispatchResult;

namespace {

// 1.1.35: path canonicalisation for the path-carrying verbs.
//
// The validators (lib/privops_pure.cpp validateAbsolutePath) and the
// authorizer (lib/privops_authz_pure.cpp) work on the path STRING.
// A tenant controls the contents of its own jail root, so a symlink
// planted inside an owned tree ("<jail>/tmp/x -> /etc") produces a
// target / mount_path / create path that passes the registry and
// prefix checks while the kernel resolves it somewhere else. Every
// such argument is therefore required to resolve to itself: realpath()
// must succeed and return the same string. A path that does not exist
// yet (ENOENT) is left to the handler/kernel to report. Residual
// window: a symlink swapped in between this check and the syscall —
// closing that needs an fd-based mount (O_RESOLVE_BENEATH), tracked in
// TODO.
std::string nonCanonicalReason(const std::string &p, const char *what) {
  char buf[PATH_MAX];
  if (::realpath(p.c_str(), buf) == nullptr) {
    if (errno == ENOENT) return "";
    return std::string(what) + ": cannot resolve '" + p + "': " + ::strerror(errno);
  }
  if (p != buf)
    return std::string(what) + ": '" + p + "' is not canonical (resolves to '" +
           buf + "'; symlink or non-normalised component)";
  return "";
}

DispatchResult rejectNonCanonical(const std::string &reason) {
  return {400, PrivOpsWirePure::formatHandlerError("path_not_canonical", reason)};
}

// 1.1.139: the rctl subject of the running jail `jid` — jail:<its name>
// (the kernel keys a jail's rules and usage on its name; `jail:<jid>`
// is another name, the jail's only when crate(1) left it named by its
// jid) — or the reply that says why there is none.
std::optional<DispatchResult> jailRctlSubject(long jid, std::string &subject) {
  auto jail = JailQuery::getJailByJid((int)jid);
  if (!jail)
    return DispatchResult{404, PrivOpsWirePure::formatHandlerError(
                                 "jail_not_found", "no running jail with jid " + std::to_string(jid))};
  subject = RetunePure::jailSubject(jail->name);
  if (subject.empty())
    return DispatchResult{500, PrivOpsWirePure::formatHandlerError(
                                 "jail_name", "jail " + std::to_string(jid) +
                                 " has a name an rctl rule cannot carry")};
  return std::nullopt;
}

} // anon

// --- handleSetRctl ---

DispatchResult handleSetRctl(const PrivOpsPure::SetRctlReq &r) {
  // The validator already enforced jid >= 1 and the key/value
  // shape. What it can't enforce: jail-still-running (a TOCTOU
  // window between client validate and daemon handler is
  // unavoidable). Re-check here.
  // 1.1.139: and the rule is on the jail's name, not jail:<jid>
  std::string subject;
  if (auto err = jailRctlSubject(r.jid, subject)) return *err;

  RetunePure::RctlPair pair{r.key, r.rawValue};
  auto argv = RetunePure::buildSetArgv(subject, pair);

  try {
    Util::execCommand(argv, "privops set_rctl");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }

  return {200, PrivOpsWirePure::formatSetRctlSuccess(r.jid, r.key, r.rawValue)};
}

// --- handleClearRctl ---

DispatchResult handleClearRctl(const PrivOpsPure::ClearRctlReq &r) {
  std::string subject;   // 1.1.139: the jail's name
  if (auto err = jailRctlSubject(r.jid, subject)) return *err;

  auto argv = RetunePure::buildClearArgv(subject, r.key);

  // Soft-fail clears are common in `crate retune` (the rule may
  // simply not exist yet). For the IPC surface we return the
  // operator's exec error verbatim so they can decide; the
  // dual semantics (idempotent vs. strict) can be added later
  // via a `?strict` flag if needed.
  try {
    Util::execCommand(argv, "privops clear_rctl");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }

  return {200, PrivOpsWirePure::formatClearRctlSuccess(r.jid, r.key)};
}

// --- handleAttachZfs / handleDetachZfs ---

DispatchResult handleAttachZfs(const PrivOpsPure::AttachZfsReq &r) {
  auto jail = JailQuery::getJailByJid((int)r.jid);
  if (!jail) {
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found",
                  "no running jail with jid " + std::to_string(r.jid))};
  }
  try {
    ZfsOps::jailDataset((int)r.jid, r.dataset);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatAttachZfsSuccess(r.jid, r.dataset)};
}

DispatchResult handleDetachZfs(const PrivOpsPure::DetachZfsReq &r) {
  auto jail = JailQuery::getJailByJid((int)r.jid);
  if (!jail) {
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found",
                  "no running jail with jid " + std::to_string(r.jid))};
  }
  try {
    ZfsOps::unjailDataset((int)r.jid, r.dataset);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatDetachZfsSuccess(r.jid, r.dataset)};
}

// 1.1.129 (the privops audit): where crated puts a per-user caller's jail
// and its mount points — the root-only view of its tree
// (RuntimePathsPure::perUserView, Crated::ensurePerUserView). The caller
// names them in its tree; a mount made there was a mount the caller
// reached from the host (the jail's /dev: its root chmodded /dev/bpf and
// the caller sniffed the host's NICs through <tree>/dev/bpf). Other
// paths stay as given.
std::string inView(const std::string &path, uint32_t uid, bool perUser) {
  if (!perUser || uid == 0) return path;
  auto v = RuntimePathsPure::viewPathOf(uid, path);
  return v.empty() ? path : v;
}

#ifdef __FreeBSD__
// 1.1.129: a tmpfs or a share stays where the caller mounts it — in its
// tree, where crate(1) goes on writing through it (/tmp/.X11-unix in a
// `tmpfs: [/tmp]`) — and shows in the view (where the jail runs) through
// a nosuid nullfs of it at the same place. "" or why not.
std::string mirrorIntoView(const std::string &treeTarget, uint32_t uid, bool readOnly) {
  const std::string view = RuntimePathsPure::viewPathOf(uid, treeTarget);
  if (view.empty()) return "";   // not in the caller's tree: nothing runs from a view there
  try {
    MountAt::Point at(view, MountAt::Walk::NoSymlinks);
    MountAt::Point source(treeTarget, MountAt::Walk::NoSymlinks);
    MountAt::nmount(at, "nullfs", {}, MNT_NOSUID | (readOnly ? MNT_RDONLY : 0), &source);
  } catch (const std::exception &e) {
    return std::string("into the view: ") + e.what();
  }
  return "";
}
#endif

// --- handleMountNullfs / handleUnmountNullfs ---

DispatchResult handleMountNullfs(const PrivOpsPure::MountNullfsReq &r, uint32_t uid, bool perUser) {
  // 1.1.35: both ends must be canonical. The target must exist for
  // nullfs anyway, so a symlink there is always caught; a source that
  // is a symlink is refused too (the authorizer judged the string).
  if (auto e = nonCanonicalReason(r.target, "target"); !e.empty()) return rejectNonCanonical(e);
  if (auto e = nonCanonicalReason(r.source, "source"); !e.empty()) return rejectNonCanonical(e);
#ifndef __FreeBSD__
  return {500, PrivOpsWirePure::formatHandlerError(
                "platform_unsupported",
                "nullfs mount only supported on FreeBSD")};
#else
  // 1.1.86: nosuid. Every mount target is under the caller's own
  // /var/run/crate/<uid> tree, which the unprivileged operator can
  // reach from the host; without it a setuid-root file that jail-root
  // plants on the mount would run from the host. The jail's base system
  // is its own ZFS/dir, not a nullfs mount, so no legitimate run execs
  // a setuid binary off one of these. (FreeBSD has no MNT_NODEV — device
  // nodes live only in devfs, which is mounted separately.)
  int flags = MNT_NOSUID | (r.readOnly ? MNT_RDONLY : 0);
  // 1.1.119 (TODO §2): the canonical checks above judged the strings; the
  // mount goes on the target and from the source as they were opened —
  // walked from "/" without following a symlink and held (MountAt). A
  // component the caller swapped for a symlink after the check moved
  // the mount (or its source) to a host directory before.
  try {
    MountAt::Point at(r.target, MountAt::Walk::NoSymlinks);
    MountAt::Point source(r.source, MountAt::Walk::NoSymlinks);
    // 1.1.126 (the privops audit): a per-user caller's read-write share
    // comes from a nosuid file system only. Its jails' root writes there,
    // and a setuid-root binary it left in the operator's home ran from the
    // host as root (the share is nosuid in the jail, the home is not).
    // The caller's own tree is a nosuid mount (ensurePerUserRootNosuid).
    if (perUser && !r.readOnly) {
      struct statfs sf{};
      if (::fstatfs(source.dirFd(), &sf) != 0 || !(sf.f_flags & MNT_NOSUID))
        return {403, PrivOpsWirePure::formatHandlerError(
                      "forbidden", "a read-write share of " + r.source + " (on " + sf.f_mntonname +
                      ", which allows setuid): the jail's root could leave a setuid-root binary "
                      "there for the host; share it read-only, mount that file system nosuid, "
                      "or keep the data under " + RuntimePathsPure::perUserRoot(uid))};
    }
    MountAt::nmount(at, "nullfs", {}, flags, &source);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("nmount_failed", e.what())};
  }
  if (perUser)   // 1.1.129
    if (auto e = mirrorIntoView(r.target, uid, r.readOnly); !e.empty()) {
      std::string why;
      (void)MountAt::unmount(r.target, MountAt::Walk::NoSymlinks, MNT_FORCE, why);
      return {500, PrivOpsWirePure::formatHandlerError("nmount_failed", e)};
    }
  return {200, PrivOpsWirePure::formatMountNullfsSuccess(r.source, r.target, r.readOnly)};
#endif
}

DispatchResult handleUnmountNullfs(const PrivOpsPure::UnmountNullfsReq &r, uint32_t uid, bool perUser) {
  if (auto e = nonCanonicalReason(r.target, "target"); !e.empty()) return rejectNonCanonical(e);
  // 1.1.126: not the nosuid mount of the caller's own root
  // 1.1.129: nor its view
  if (perUser && (r.target == RuntimePathsPure::perUserRoot(uid) ||
                  r.target == RuntimePathsPure::perUserView(uid)))
    return {403, PrivOpsWirePure::formatHandlerError(
                  "forbidden", r.target + " is the nosuid mount crated keeps under this user's jails")};
#ifndef __FreeBSD__
  return {500, PrivOpsWirePure::formatHandlerError(
                "platform_unsupported",
                "nullfs unmount only supported on FreeBSD")};
#else
  int flags = r.force ? MNT_FORCE : 0;
  // 1.1.119: by the fsid of what is mounted on the target, opened without
  // following a symlink — by path, a swapped component unmounted another
  // mount (the host's)
  // 1.1.129: the view first — the mirror of a tmpfs or share, or the
  // jail's devfs, which is there only — then the tree. A jail of an
  // earlier crated has its mounts in the tree alone. MountAt::unmount
  // refuses a path that is no mount point (EINVAL), so the view's own
  // mount is never taken for one.
  std::string why;
  const std::string view = inView(r.target, uid, perUser);
  bool any = false;
  if (view != r.target) {
    int rc = MountAt::unmount(view, MountAt::Walk::NoSymlinks, flags, why);
    if (rc == 0) any = true;
    else if (rc != EINVAL && rc != ENOENT)   // no mount there, or no view at all
      return {500, PrivOpsWirePure::formatHandlerError("unmount_failed", why)};
  }
  std::string treeWhy;
  int rc = MountAt::unmount(r.target, MountAt::Walk::NoSymlinks, flags, treeWhy);
  if (rc != 0 && !(any && rc == EINVAL))
    return {500, PrivOpsWirePure::formatHandlerError("unmount_failed", treeWhy)};
  return {200, PrivOpsWirePure::formatUnmountNullfsSuccess(r.target)};
#endif
}

// --- handleConfigureIface / handleTeardownIface ---

// 1.1.123 (TODO §1 HIGH): the bridges a per-user caller may put its epair
// on — crated.conf rootless.bridges; crate's own (BridgePure::joinRefusal)
// need no listing.
namespace { std::vector<std::string> g_bridgeAllowList; }

void setBridgeAllowList(const std::vector<std::string> &bridges) {
  g_bridgeAllowList = bridges;
}

// 1.1.125: a per-user caller's member goes private on a bridge that is
// not its own (BridgePure::joinsPrivately). Fails closed: a member that
// cannot be made private is taken off the bridge again.
void joinPrivatelyIfShared(const std::string &bridge, const std::string &member, uint32_t uid,
                           bool perUser) {
  if (!perUser) return;
  std::string out;
  try {
    out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, bridge}, "query the bridge");
  } catch (const std::exception &) {}
  if (!BridgePure::joinsPrivately(out, uid)) return;
  try {
    IfconfigOps::bridgeSetPrivate(bridge, member);
  } catch (...) {
    try { IfconfigOps::bridgeDelMember(bridge, member); } catch (...) {}
    throw;
  }
}

std::optional<DispatchResult> bridgeJoinRefusal(const std::string &bridge, uint32_t uid, bool perUser) {
  if (!perUser) return std::nullopt;
  std::string out;
  try {
    out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, bridge}, "query the bridge");
  } catch (const std::exception &) {
    out.clear();   // no such interface: refused unless listed
  }
  if (auto e = BridgePure::joinRefusal(bridge, g_bridgeAllowList, out, uid); !e.empty())
    return DispatchResult{403, PrivOpsWirePure::formatHandlerError("forbidden", e)};
  return std::nullopt;
}

namespace {

// Compute the host-side epair half from an in-jail epair half name.
// "epair0b" -> "epair0a"; "epair17a" -> "epair17b". Returns empty
// string if the input doesn't look like an epair half name.
std::string computeEpairPair(const std::string &ifname) {
  // Pattern: "epair" + digits + 'a'|'b'
  if (ifname.size() < 7) return "";
  if (ifname.compare(0, 5, "epair") != 0) return "";
  char last = ifname.back();
  if (last != 'a' && last != 'b') return "";
  for (size_t i = 5; i < ifname.size() - 1; i++)
    if (ifname[i] < '0' || ifname[i] > '9') return "";
  std::string out = ifname;
  out.back() = (last == 'a') ? 'b' : 'a';
  return out;
}

// 1.1.137 (TODO §1): the jail each per-user caller's epair went into
// (configure_iface), by the half that stays on the host. destroy_jail
// destroys those pairs before the jail goes: a jail's vnet gives back
// what the host moved into it under the name its root gave it — the
// kernel checks none (if_vmove), so a host interface's name came back
// twice — and crate(1) destroyed the pair only after that. In memory:
// a crated restart forgets it, and such a pair comes back as before.
struct EpairInJail {
  uint32_t    uid = 0;
  unsigned    jid = 0;
  std::string jail;   // its name then: a jid used again is another jail
};
std::mutex g_epairJailsMu;
std::map<std::string, EpairInJail> g_epairJails;

void forgetEpairJail(const std::string &ifname) {
  std::lock_guard<std::mutex> g(g_epairJailsMu);
  g_epairJails.erase(ifname);
  if (auto peer = computeEpairPair(ifname); !peer.empty()) g_epairJails.erase(peer);
}

bool hostBridgeNames(std::vector<std::string> &out);   // 1.1.135: defined with create_bridge

} // anon

bool ifaceOwnedBy(const std::string &ifname, uint32_t uid);   // 1.1.130: defined with the registry

DispatchResult handleConfigureIface(const PrivOpsPure::ConfigureIfaceReq &r, uint32_t uid, bool perUser) {
  auto jail = JailQuery::getJailByJid((int)r.jid);
  if (!jail) {
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found",
                  "no running jail with jid " + std::to_string(r.jid))};
  }

  // 1.1.37: validate the bridge/epair combination BEFORE the first
  // side effect. The check used to sit after moveToVnet, so a request
  // that was going to be refused 400 had already moved the iface.
  std::string hostHalf;
  if (!r.bridge.empty()) {
    if (auto refused = bridgeJoinRefusal(r.bridge, uid, perUser)) return *refused;   // 1.1.123
    hostHalf = computeEpairPair(r.ifname);
    if (hostHalf.empty()) {
      return {400, PrivOpsWirePure::formatHandlerError(
                    "non_epair_with_bridge",
                    "bridge attach requires an epair-shaped ifname (got '"
                    + r.ifname + "')")};
    }
    // 1.1.147: before the jail is on the pool's bridge
    if (perUser)
      if (auto e = EpairIsolation::isolatePool(r.bridge); !e.empty())
        return {500, PrivOpsWirePure::formatHandlerError("isolation_failed", r.bridge + ": " + e)};
  }
  // 1.1.128: a per-user caller's epair half that goes into a jail while
  // the other stays on the host, on no bridge, is routed by the host:
  // crated isolates it (EpairIsolation) — refused up front on a host
  // with nothing to isolate it with
  std::string isolate;
  if (perUser && r.bridge.empty()) {
    isolate = computeEpairPair(r.ifname);
    // a half on a bridge already (crate's bridge path joins it first) is
    // the bridge's: nothing to isolate it with is needed
    if (!isolate.empty() && !EpairIsolation::available() && !EpairIsolation::isBridgeMember(isolate))
      return {503, PrivOpsWirePure::formatHandlerError(
                    "no_firewall", "neither ipfw nor pf is loaded: crated isolates a per-user "
                    "caller's jail on its epair with one of them")};
  }

  // 1.1.130 (the privops audit): what joins the bridge, or is isolated, is
  // done right after the move and before anything else — it ran after the
  // jail's own ifconfig (jexec, no timeout): a tenant held the request
  // there, tore its epair down, and the next epair of that unit (root's,
  // another tenant's) joined the tenant's bridge, non-private. The pair is
  // checked again at that point: the moved half is off the host, the
  // other on it, and that one is still the caller's.
  auto pairStillTheCallers = [&](const std::string &peer) {
    return !perUser || (ifaceOwnedBy(peer, uid) && !EpairIsolation::onHost(r.ifname) &&
                        EpairIsolation::onHost(peer));
  };
  try {
    // 1. Move iface into the jail's vnet.
    IfconfigOps::moveToVnet(r.ifname, (int)r.jid);
    if (perUser)   // 1.1.137: its pair goes before the jail does
      if (auto host = computeEpairPair(r.ifname); !host.empty()) {
        std::lock_guard<std::mutex> g(g_epairJailsMu);
        g_epairJails[host] = EpairInJail{uid, (unsigned)r.jid, jail->name};
      }

    // 2. Host-side: attach the pair-A half to the bridge (shape
    //    already checked above).
    if (!r.bridge.empty()) {
      if (!pairStillTheCallers(hostHalf))
        return {409, PrivOpsWirePure::formatHandlerError(
                      "epair_changed", r.ifname + " / " + hostHalf + " is no longer the caller's pair")};
      IfconfigOps::bridgeAddMember(r.bridge, hostHalf);
      joinPrivatelyIfShared(r.bridge, hostHalf, uid, perUser);   // 1.1.125
      if (perUser) EpairIsolation::releaseEpair(hostHalf);        // 1.1.128: a bridge member now
    }
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }
  // 1.1.128: the half left on the host, on no bridge, is routed — isolated;
  // with both halves in jails (or on a bridge) the host routes neither
  if (!isolate.empty()) {
    if (EpairIsolation::onHost(isolate) && !EpairIsolation::isBridgeMember(isolate)) {
      if (!pairStillTheCallers(isolate))   // 1.1.130
        return {409, PrivOpsWirePure::formatHandlerError(
                      "epair_changed", r.ifname + " / " + isolate + " is no longer the caller's pair")};
      if (auto e = EpairIsolation::isolateEpair(isolate); !e.empty())
        return {500, PrivOpsWirePure::formatHandlerError("isolation_failed", isolate + ": " + e)};
    } else {
      EpairIsolation::releaseEpair(isolate);
    }
  }

  try {
    // 3. Inside the jail, set ipv4/ipv6/MAC and (only when at least
    // one of those was configured) bring the iface up. The
    // "move-only" mode (all three empty) intentionally leaves the
    // iface down so callers can DHCP/dhclient/static-config it
    // themselves later — added 0.9.20 so run_net.cpp can use this
    // verb for plain moveToVnet without disturbing downstream
    // configureDhcp / configureStaticIp.
    // 1.1.130: by the host's ifconfig in the jail's vnet (`-j`), not
    // the jail's own /sbin/ifconfig through jexec — a binary its root
    // wrote, run by crated, which could hold the request as long as it
    // liked.
    auto jidStr = std::to_string(r.jid);
    auto inJail = [&](std::vector<std::string> args, const char *what) {
      std::vector<std::string> argv = {CRATE_PATH_IFCONFIG, "-j", jidStr, r.ifname};
      argv.insert(argv.end(), args.begin(), args.end());
      Util::execCommand(argv, what);
    };
    bool anyConfig = false;
    if (!r.ipv4Cidr.empty()) {
      inJail({"inet", r.ipv4Cidr}, "set ipv4 in jail");
      anyConfig = true;
    }
    if (!r.ipv6Cidr.empty()) {
      inJail({"inet6", r.ipv6Cidr}, "set ipv6 in jail");
      anyConfig = true;
    }
    if (!r.macAddr.empty()) {
      inJail({"ether", r.macAddr}, "set MAC in jail");
      anyConfig = true;
    }
    if (anyConfig)
      inJail({"up"}, "bring iface up in jail");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }

  return {200, PrivOpsWirePure::formatConfigureIfaceSuccess(
                  r.jid, r.ifname, r.bridge, r.ipv4Cidr, r.ipv6Cidr, r.macAddr)};
}

DispatchResult handleTeardownIface(const PrivOpsPure::TeardownIfaceReq &r) {
  try {
    IfconfigOps::destroyInterface(r.ifname);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("destroy_failed",
                                                     e.what())};
  }
  EpairIsolation::releaseEpair(r.ifname);   // 1.1.128: no-op for a non-epair
  forgetEpairJail(r.ifname);                // 1.1.137
  return {200, PrivOpsWirePure::formatTeardownIfaceSuccess(r.ifname)};
}

namespace {

// The pair of `host` (its half on the host), and with it the bridge crate
// made that it was the last member of, as on bridge_del_member. `why` for
// the log; false when the pair stays. (1.1.137; 1.1.150 a function of its
// own.)
bool destroyPairOnHost(const std::string &host, const std::string &why) {
  std::string bridge;   // the bridge it is a member of, if any
  std::vector<std::string> bridges;
  if (hostBridgeNames(bridges))
    for (const auto &b : bridges) {
      std::string out;
      try { out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, b}, "query the bridge"); }
      catch (const std::exception &) { continue; }
      for (const auto &m : BridgePure::members(out))
        if (m == host) bridge = b;
      if (!bridge.empty()) break;
    }
  try {
    IfconfigOps::destroyInterface(host);
  } catch (const std::exception &e) {
    std::cerr << "privops: " << why << ": " << host << " not destroyed: " << e.what() << std::endl;
    return false;
  }
  EpairIsolation::releaseEpair(host);
  if (bridge.empty()) return true;
  try {
    auto out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, bridge}, "query the bridge");
    if (BridgePure::isUnusedAutoBridge(out)) {
      IfconfigOps::destroyInterface(bridge);
      EpairIsolation::releaseBridge(bridge);
    }
  } catch (const std::exception &e) {
    std::cerr << "privops: " << why << ": " << bridge << " not removed: " << e.what() << std::endl;
  }
  return true;
}

// 1.1.137: see g_epairJails. The pairs `uid` moved into jail `jid` (still
// that jail, by its name, and still the caller's), destroyed by the half
// on the host — the other half goes with it, wherever its jail's root
// put it and whatever it named it. A bridge crate made goes with its last
// member, as on bridge_del_member. Best effort: what is not destroyed
// here comes back with the jail, as before.
size_t destroyEpairsInJail(unsigned jid, uint32_t uid) {
  auto jail = JailQuery::getJailByJid((int)jid);
  if (!jail) return 0;
  std::vector<std::string> hosts;
  {
    std::lock_guard<std::mutex> g(g_epairJailsMu);
    for (auto it = g_epairJails.begin(); it != g_epairJails.end();) {
      if (it->second.jid == jid && it->second.jail == jail->name && it->second.uid == uid) {
        hosts.push_back(it->first);
        it = g_epairJails.erase(it);
      } else {
        ++it;
      }
    }
  }
  size_t n = 0;
  for (const auto &host : hosts) {
    if (!EpairIsolation::onHost(host) || !ifaceOwnedBy(host, uid)) continue;
    if (destroyPairOnHost(host, "destroy_jail " + std::to_string(jid))) n++;
  }
  return n;
}

} // anon

// --- handleAddPfRule / handleRemovePfRule ---

DispatchResult handleAddPfRule(const PrivOpsPure::AddPfRuleReq &r) {
  try {
    PfctlOps::addRules(r.anchor, r.ruleText);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("pfctl_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatAddPfRuleSuccess(r.anchor, r.ruleText)};
}

DispatchResult handleRemovePfRule(const PrivOpsPure::RemovePfRuleReq &r) {
  // pfctl has no per-rule removal primitive; flush the anchor.
  // The request's ruleText field is currently ignored — kept in
  // the wire format for forward compat with a future per-rule
  // verb.
  try {
    PfctlOps::flushRules(r.anchor);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("pfctl_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatRemovePfRuleSuccess(r.anchor)};
}

// --- handleAddIpfwRule / handleRemoveIpfwRule ---

DispatchResult handleAddIpfwRule(const PrivOpsPure::AddIpfwRuleReq &r) {
  // Build `ipfw add <number> set <set> <action> <body>` argv
  // directly so we honour the `set` field (IpfwOps::addRule
  // doesn't take a set parameter — extending it would touch more
  // of the codebase than this verb justifies).
  try {
    std::vector<std::string> argv = {
      CRATE_PATH_IPFW, "add", std::to_string(r.number),
      "set", std::to_string(r.set),
      r.action,
    };
    std::istringstream iss(r.body);
    std::string token;
    while (iss >> token) argv.push_back(token);
    Util::execCommand(argv, "privops add_ipfw_rule");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ipfw_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatAddIpfwRuleSuccess(
                  r.set, r.number, r.action, r.body)};
}

DispatchResult handleRemoveIpfwRule(const PrivOpsPure::RemoveIpfwRuleReq &r) {
  // ipfw delete is set-agnostic (rule numbers are unique
  // across the table). The set field is logged but doesn't
  // affect the kernel call.
  try {
    IpfwOps::deleteRule(r.number);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ipfw_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatRemoveIpfwRuleSuccess(r.set, r.number)};
}

// --- handleCreateJail / handleDestroyJail ---

DispatchResult handleCreateJail(const PrivOpsPure::CreateJailReq &r) {
  // `jail -c name=X path=Y host.hostname=H [vnet] [params...] persist`
  // The privops layer creates only the jail registration. ZFS
  // attach, mount, iface config are operator-driven via the other
  // verbs.
  // 1.1.35: the path was checked against the caller's prefix as a
  // string; make sure the kernel will use that same directory.
  if (auto e = nonCanonicalReason(r.path, "path"); !e.empty()) return rejectNonCanonical(e);
  // 1.1.119 (TODO §2): and that is the directory it gets — jail(8) runs
  // standing in the jail root as opened without following a symlink, and
  // gets path=. (the kernel resolves it from there and records the global
  // path). By path, a component the caller swapped after the check above
  // made a host directory the root of a jail the caller then enters as
  // root (exec_in_jail).
  std::unique_ptr<MountAt::Point> root;
  try {
    root = std::make_unique<MountAt::Point>(r.path, MountAt::Walk::NoSymlinks);
    if (!root->isDir())
      return {400, PrivOpsWirePure::formatHandlerError("path_not_directory", "path: '" + r.path + "' is not a directory")};
  } catch (const std::exception &e) {
    return {400, PrivOpsWirePure::formatHandlerError("path_not_canonical", e.what())};
  }
  std::vector<std::string> argv = {CRATE_PATH_JAIL, "-c"};
  argv.push_back("name=" + r.name);
  argv.push_back("path=.");
  if (!r.hostname.empty())
    argv.push_back("host.hostname=" + r.hostname);
  if (r.vnet)
    argv.push_back("vnet");
  // parameters: split on whitespace into separate argv entries.
  // 1.1.35: the validator (PrivOpsPure::validateJailParameters) has
  // already whitelisted every token as key=value from the allow.* /
  // enforce_statfs / securelevel / children.max set, so nothing that
  // reaches here can be an exec.* host hook, mount.fstab, or a second
  // name=/path=.
  if (!r.parameters.empty()) {
    std::istringstream iss(r.parameters);
    std::string token;
    while (iss >> token) argv.push_back(token);
  }
  argv.push_back("persist");

  try {
    MountAt::runIn(*root, argv, "privops create_jail");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("jail_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatCreateJailSuccess(r.name, r.path)};
}

DispatchResult handleDestroyJail(const PrivOpsPure::DestroyJailReq &r) {
  // `jail -r NAME` is graceful; `jail -R NAME` is force-kill.
  // 1.1.142: with -f /dev/null — jail(8) -r read /etc/jail.conf, and a
  // tenant's jail named like an entry there was stopped as that entry
  // (its exec.prestop / poststop on the host, its addresses taken off
  // the host's interfaces).
  std::vector<std::string> argv = RunPure::jailRemoveArgv(r.name, r.force);
  try {
    Util::execCommand(argv, "privops destroy_jail");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("jail_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatDestroyJailSuccess(r.name)};
}

// --- handleSetIfaceUp / handleDisableIfaceOffload (0.9.23) ---

DispatchResult handleSetIfaceUp(const PrivOpsPure::SetIfaceUpReq &r) {
  try {
    IfconfigOps::setUp(r.ifname);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  return {200, PrivOpsWirePure::formatSetIfaceUpSuccess(r.ifname)};
}

DispatchResult handleDisableIfaceOffload(const PrivOpsPure::DisableIfaceOffloadReq &r) {
  try {
    IfconfigOps::disableOffload(r.ifname);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  return {200, PrivOpsWirePure::formatDisableIfaceOffloadSuccess(r.ifname)};
}

// --- handleBridgeAddMember / handleBridgeDelMember (0.9.24) ---

DispatchResult handleBridgeAddMember(const PrivOpsPure::BridgeAddMemberReq &r, uint32_t uid, bool perUser) {
  if (auto refused = bridgeJoinRefusal(r.bridge, uid, perUser)) return *refused;   // 1.1.123
  if (perUser)   // 1.1.147
    if (auto e = EpairIsolation::isolatePool(r.bridge); !e.empty())
      return {500, PrivOpsWirePure::formatHandlerError("isolation_failed", r.bridge + ": " + e)};
  try {
    IfconfigOps::bridgeAddMember(r.bridge, r.member);
    joinPrivatelyIfShared(r.bridge, r.member, uid, perUser);   // 1.1.125
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  // 1.1.128: the bridge carries it now (private on a shared one)
  if (perUser) EpairIsolation::releaseEpair(r.member);
  return {200, PrivOpsWirePure::formatBridgeAddMemberSuccess(r.bridge, r.member)};
}

DispatchResult handleBridgeDelMember(const PrivOpsPure::BridgeDelMemberReq &r, bool perUser) {
  try {
    IfconfigOps::bridgeDelMember(r.bridge, r.member);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  // 1.1.128: off the bridge, a half whose pair's other half is in a jail
  // is routed by the host again — isolated like one configure_iface moved
  if (perUser) {
    const std::string peer = computeEpairPair(r.member);
    if (!peer.empty() && !EpairIsolation::onHost(peer) && EpairIsolation::onHost(r.member)
        && !EpairIsolation::isBridgeMember(r.member)) {
      if (!EpairIsolation::available()) {
        // nothing to isolate it with: no routed epair. crate tears the
        // pair down next anyway (1.1.137: and finds it gone, which it
        // skips; teardown_iface answered 403, a warning)
        try { IfconfigOps::destroyInterface(r.member); } catch (...) {}
      } else if (auto e = EpairIsolation::isolateEpair(r.member); !e.empty()) {
        try { IfconfigOps::destroyInterface(r.member); } catch (...) {}   // fail closed: no routed epair without it
        return {500, PrivOpsWirePure::formatHandlerError("isolation_failed", r.member + ": " + e
                                                         + " (the pair is destroyed)")};
      }
    }
  }
  // 1.1.83: a bridge crate made (create_bridge marks it) goes with its
  // last member, as it does on the root path. No verb of its own: a
  // caller cannot ask for a bridge to be removed, only take its own
  // epair half out of one. Before, every rootless `mode: auto` /
  // auto_create_bridge left its bridge on the host for good.
  try {
    auto out = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, r.bridge}, "query the bridge");
    if (BridgePure::isUnusedAutoBridge(out)) {
      IfconfigOps::destroyInterface(r.bridge);
      EpairIsolation::releaseBridge(r.bridge);   // 1.1.128
    }
  } catch (const std::exception &e) {
    std::cerr << "privops: bridge_del_member: " << r.bridge << " not removed: " << e.what() << std::endl;
  }
  return {200, PrivOpsWirePure::formatBridgeDelMemberSuccess(r.bridge, r.member)};
}

// --- handleSetIfaceInetAddr (0.9.25) ---

DispatchResult handleSetIfaceInetAddr(const PrivOpsPure::SetIfaceInetAddrReq &r) {
  try {
    if (r.inet6)   // 1.1.57
      IfconfigOps::setInet6Addr(r.ifname, r.addr, (int)r.prefixLen);
    else
      IfconfigOps::setInetAddr(r.ifname, r.addr, (int)r.prefixLen);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  return {200, PrivOpsWirePure::formatSetIfaceInetAddrSuccess(
                  r.ifname, r.addr, r.prefixLen)};
}

// 1.1.126: crated.conf rootless.devfs_rulesets
namespace { std::vector<unsigned> g_devfsRulesetAllowList{4}; }

void setDevfsRulesetAllowList(const std::vector<unsigned> &rulesets) {
  g_devfsRulesetAllowList = rulesets;
}

// --- 1.1.124: per-user quotas (TODO §1 HIGH) ---

// the registries live further down, in the dispatcher's anonymous
// namespace; these two are defined next to their setters
size_t epairPairsOwnedBy(uint32_t uid);
bool jidOwnedBy(unsigned jid, uint32_t uid);
bool ifaceOwnedBy(const std::string &ifname, uint32_t uid);   // 1.1.130
void recordEpairOwner(const std::string &a, const std::string &b, uint32_t uid);   // 1.1.135
std::optional<uint32_t> epairOwner(const std::string &ifname);   // 1.1.150
void forgetEpairOwner(const std::string &ifname);                // 1.1.150

namespace {
unsigned g_quotaEpairs = 64, g_quotaBridges = 8, g_quotaFwSlots = 64;
unsigned g_quotaTmpfsMounts = 16;                 // 1.1.136
uint64_t g_quotaTmpfsBytes = 1ULL << 30;
unsigned g_quotaJails = 64, g_quotaNullfsMounts = 1024, g_quotaDevfsMounts = 64;   // 1.1.138
// 1.1.135: a quota's count and what it counts are one step — two requests
// of the same tenant counted the same holdings and passed the quota
// together (create_epair, create_bridge; the fw slots count in the
// lease registry, under its own lock)
std::mutex g_quotaMutex;
}

void setQuotas(unsigned epairs, unsigned bridges, unsigned fwSlots) {
  g_quotaEpairs = epairs;
  g_quotaBridges = bridges;
  g_quotaFwSlots = fwSlots;
}

void setTmpfsQuotas(unsigned mounts, uint64_t sizeBytes) {
  g_quotaTmpfsMounts = mounts;
  g_quotaTmpfsBytes = sizeBytes;
}

void setCountQuotas(unsigned jails, unsigned nullfsMounts, unsigned devfsMounts) {
  g_quotaJails = jails;
  g_quotaNullfsMounts = nullfsMounts;
  g_quotaDevfsMounts = devfsMounts;
}

// 1.1.138: what a per-user caller holds now, from the kernel's lists
// (RuntimePathsPure::perUserMountsHeld / perUserJailsHeld say which count)
size_t perUserMountsHeldNow(uint32_t uid, const char *fstype) {
  std::vector<RuntimePathsPure::MountRef> mounts;
  for (const auto &dir : {RuntimePathsPure::perUserRoot(uid), RuntimePathsPure::perUserView(uid)})
    for (auto &on : Util::Fs::mountsUnder(dir, fstype))
      mounts.push_back({fstype, std::move(on)});
  return RuntimePathsPure::perUserMountsHeld(uid, fstype, mounts);
}

size_t perUserJailsHeldNow(uint32_t uid) {
  std::vector<RuntimePathsPure::JailRef> jails;
  for (const auto &j : JailQuery::getAllJails(/*crateOnly=*/false))
    jails.push_back({j.kernelPath.empty() ? j.path : j.kernelPath, j.dying});
  return RuntimePathsPure::perUserJailsHeld(uid, jails);
}

// One more of `what` past `limit` (0: no limit)? The refusal, or nothing.
std::optional<DispatchResult> quotaRefusal(const char *what, const char *key, size_t held,
                                           unsigned limit, uint32_t uid) {
  if (limit == 0 || held < limit) return std::nullopt;
  return DispatchResult{429, PrivOpsWirePure::formatHandlerError(
      "quota_exceeded", "uid " + std::to_string(uid) + " holds " + std::to_string(held) + " " + what
      + " (crated.conf rootless.quotas." + key + ": " + std::to_string(limit) + ")")};
}

// 1.1.138 (TODO §1): a per-user caller's nullfs or devfs mount on
// `target` (in its tree, as it names it): strictly under its tree — one
// on the tree itself would sit on crated's nosuid mount there, where no
// one's mounts are counted — and one more within rootless.quotas.<key>.
// Takes `lock` (g_quotaMutex), held until the mount is there to count.
std::optional<DispatchResult> perUserMountRefusal(uint32_t uid, const std::string &target, const char *fstype,
                                                  const char *what, const char *key, unsigned limit,
                                                  std::unique_lock<std::mutex> &lock) {
  const std::string tree = RuntimePathsPure::perUserRoot(uid);
  if (target == tree || !MountsPure::isUnder(target, tree))
    return DispatchResult{403, PrivOpsWirePure::formatHandlerError(
        "forbidden", std::string("a ") + fstype + " of a per-user caller goes under its own tree, " + tree)};
  lock.lock();
  return quotaRefusal(what, key, perUserMountsHeldNow(uid, fstype), limit, uid);
}

// --- handleCreateEpair (0.9.26) ---

// 1.1.150 (TODO §1): the pairs of a per-user caller's `crate run` that is
// gone (killed with -9) and that no jail holds any more. They counted
// toward rootless.quotas.epairs until someone tore them down. By the mark
// create_epair put on them, and only pairs on the books: root's are left
// to `crate clean`. Of `uid`, or of every per-user caller (nullopt).
size_t destroyEpairsOfGoneRuns(std::optional<uint32_t> uid) {
  size_t n = 0;
  try {
    const auto left = EpairRunPure::leftBehind(
        Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "-a"}, "list the host's interfaces"),
        [](unsigned pid) { return ::kill((pid_t)pid, 0) == 0 || errno == EPERM; });
    for (const auto &p : left) {
      const auto owner = epairOwner(p.host);
      if (!owner || (uid && *owner != *uid)) continue;
      if (!destroyPairOnHost(p.host, "crate run " + std::to_string(p.pid) + " is gone")) continue;
      forgetEpairJail(p.host);
      forgetEpairOwner(p.host);
      std::cerr << "privops: destroyed " << p.host << " of uid " << *owner << ": its crate run (pid "
                << p.pid << ") is gone and no jail has it" << std::endl;
      n++;
    }
  } catch (const std::exception &e) {
    std::cerr << "privops: epair pairs of runs that are gone: " << e.what() << std::endl;
  }
  return n;
}

DispatchResult handleCreateEpair(const PrivOpsPure::CreateEpairReq &r, uint32_t uid, bool perUser) {
  // 1.1.124: the live pairs a per-user caller created, reconciled first
  std::unique_lock<std::mutex> quotaLock(g_quotaMutex, std::defer_lock);
  if (perUser) {
    quotaLock.lock();   // 1.1.135: until the pair is on the books
    if (epairPairsOwnedBy(uid) != 0) destroyEpairsOfGoneRuns(uid);   // 1.1.150
    if (auto refused = quotaRefusal("epair pairs", "epairs", epairPairsOwnedBy(uid), g_quotaEpairs, uid))
      return *refused;
  }
  std::pair<std::string, std::string> pair;
  try {
    pair = IfconfigOps::createEpair();
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  // 1.1.163: a throttle bind that names the new interface is of a jail
  // removed by hand, whose epair had this name — it would shape this one
  if (unsigned n = Throttle::forgetIface(pair.first))
    std::cerr << "privops: " << pair.first << " is new; " << n
              << " ipfw rule(s) / pipe(s) of the throttle of an earlier " << pair.first << " removed" << std::endl;
  // 1.1.135: recorded here, under the quota's lock (the dispatcher's
  // record after the reply came too late for a request running alongside)
  if (perUser) recordEpairOwner(pair.first, pair.second, uid);
  // 1.1.150: whose run it is for. Unmarked it stays until teardown_iface
  if (r.runPid != 0)
    try {
      IfconfigOps::setDescription(pair.first, EpairRunPure::mark(r.runPid, uid));
    } catch (const std::exception &e) {
      std::cerr << "privops: create_epair: " << pair.first << " not marked: " << e.what() << std::endl;
    }
  // 1.1.128: a new pair carries no isolation of an earlier one of its unit
  EpairIsolation::releaseEpair(pair.first);
  return {200, PrivOpsWirePure::formatCreateEpairSuccess(pair.first,
                                                          pair.second)};
}

// --- handleEnsureUserRoot (1.1.39) ---

DispatchResult handleEnsureUserRoot(uint32_t peerUid) {
  // 1.1.72: root (and the HTTP transport, whose peer uid is 0) gets the
  // legacy root instead of a 400 — a root `crate run` that found the
  // socket died here, and so did every start crated spawned itself.
  if (peerUid == 0)
    return {200, PrivOpsWirePure::formatEnsureUserRootSuccess(0, RuntimePathsPure::rootJailsRoot())};   // 1.1.73
  if (auto e = ensurePerUserRoot(peerUid); !e.empty())
    return {500, PrivOpsWirePure::formatHandlerError("mkdir_failed", e)};
  // 1.1.126: and a nosuid mount of its own (ensurePerUserRootNosuid)
  if (auto e = ensurePerUserRootNosuid(peerUid); !e.empty())
    return {409, PrivOpsWirePure::formatHandlerError("not_nosuid", e)};
  return {200, PrivOpsWirePure::formatEnsureUserRootSuccess(
                peerUid, RuntimePathsPure::perUserRoot(peerUid))};
}

// --- handleSetLoginclassRctl / handleClearLoginclassRctl (0.9.28) ---

DispatchResult handleSetLoginclassRctl(const PrivOpsPure::SetLoginclassRctlReq &r) {
  // Build `rctl -a loginclass:<name>:<key>:<action>=<value>` argv.
  // Mirrors handleSetRctl (0.9.2) but with loginclass subject.
  // 1.1.102: the action per resource (RetunePure::rctlAction).
  std::string rule = RetunePure::rctlRule("loginclass:" + r.loginclass, r.key, r.rawValue);
  try {
    Util::execCommand({CRATE_PATH_RCTL, "-a", rule},
                      "privops set_loginclass_rctl");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatSetLoginclassRctlSuccess(
                  r.loginclass, r.key, r.rawValue)};
}

DispatchResult handleClearLoginclassRctl(const PrivOpsPure::ClearLoginclassRctlReq &r) {
  // `rctl -r loginclass:<name>:<key>:<action>` — symmetric remove.
  std::string subject = RetunePure::rctlRuleFilter("loginclass:" + r.loginclass, r.key);
  try {
    Util::execCommand({CRATE_PATH_RCTL, "-r", subject},
                      "privops clear_loginclass_rctl");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatClearLoginclassRctlSuccess(
                  r.loginclass, r.key)};
}

// --- handleReclaimIfaceFromVnet (1.0.5) ---

DispatchResult handleReclaimIfaceFromVnet(const PrivOpsPure::ReclaimIfaceFromVnetReq &r) {
  try {
    IfconfigOps::moveFromVnet(r.ifname, r.jailName);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed",
                                                     e.what())};
  }
  return {200, PrivOpsWirePure::formatReclaimIfaceFromVnetSuccess(
                  r.ifname, r.jailName)};
}

// --- handleFlushPfAnchor (1.1.0) ---

DispatchResult handleFlushPfAnchor(const PrivOpsPure::FlushPfAnchorReq &r) {
  try {
    PfctlOps::flushRules(r.anchor);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("pfctl_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatFlushPfAnchorSuccess(r.anchor)};
}

// --- handleQueryJailRctl (1.1.1) ---

DispatchResult handleQueryJailRctl(const PrivOpsPure::QueryJailRctlReq &r) {
  std::string subject;   // 1.1.139: the jail's name
  if (auto err = jailRctlSubject(r.jid, subject)) return *err;
  std::string output;
  try {
    // 1.1.41: `limits` -> the rules that apply (`rctl -h`, what
    // `crate info` prints); default -> usage counters (`rctl -u`).
    // 1.1.175: `limits` with `exact` -> the rules with their amounts in
    // full (`rctl <subject>`): -h rounds, and `crate stats` counts.
    std::vector<std::string> argv = {CRATE_PATH_RCTL};
    if (!r.limits) argv.push_back("-u");
    else if (!r.exact) argv.push_back("-h");
    argv.push_back(subject);
    output = Util::execCommandGetOutput(argv, "privops query_jail_rctl");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("rctl_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatQueryJailRctlSuccess(r.jid, output)};
}

// --- handleConfigureIpfwNat (1.1.8) ---

DispatchResult handleConfigureIpfwNat(const PrivOpsPure::ConfigureIpfwNatReq &r) {
  std::vector<std::string> argv = {
    CRATE_PATH_IPFW, "nat", std::to_string(r.number), "config",
  };
  std::istringstream iss(r.config);
  std::string token;
  while (iss >> token) argv.push_back(token);
  try {
    Util::execCommand(argv, "privops configure_ipfw_nat");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ipfw_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatConfigureIpfwNatSuccess(r.number)};
}

// --- handleSetJailCpuset (1.1.9) ---

DispatchResult handleSetJailCpuset(const PrivOpsPure::SetJailCpusetReq &r) {
  try {
    Util::execCommand(
      {CRATE_PATH_CPUSET, "-l", r.cpuset, "-j", std::to_string(r.jid)},
      "privops set_jail_cpuset");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("cpuset_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatSetJailCpusetSuccess(r.jid, r.cpuset)};
}

// 1.1.119 (TODO §2): devfs(8) on the devfs mounted at `mountPath`,
// standing in it (`-m .`) after opening it without following a symlink —
// by path, a component swapped after the canonical check sent the rules
// to another devfs (the host's /dev among them).
static void devfsAt(const std::string &mountPath, const std::vector<std::string> &args, const char *what) {
  MountAt::Point at(mountPath, MountAt::Walk::NoSymlinks);
  std::vector<std::string> argv = {CRATE_PATH_DEVFS, "-m", "."};
  argv.insert(argv.end(), args.begin(), args.end());
  MountAt::runIn(at, argv, what);
}

// --- handleApplyDevfsRuleset (1.1.10) ---

DispatchResult handleApplyDevfsRuleset(const PrivOpsPure::ApplyDevfsRulesetReq &r) {
  if (auto e = nonCanonicalReason(r.mountPath, "mount_path"); !e.empty()) return rejectNonCanonical(e);
  std::string rulesetStr = std::to_string(r.ruleset);
  try {
    devfsAt(r.mountPath, {"ruleset", rulesetStr}, "privops apply_devfs_ruleset (set)");
    devfsAt(r.mountPath, {"rule", "applyset"}, "privops apply_devfs_ruleset (applyset)");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("devfs_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatApplyDevfsRulesetSuccess(r.mountPath, r.ruleset)};
}

// --- handleAddDevfsUnhideRule (1.1.10) ---

DispatchResult handleAddDevfsUnhideRule(const PrivOpsPure::AddDevfsUnhideRuleReq &r) {
  if (auto e = nonCanonicalReason(r.mountPath, "mount_path"); !e.empty()) return rejectNonCanonical(e);
  try {
    devfsAt(r.mountPath, {"rule", "add", "path", r.pathPattern, "unhide"},
            "privops add_devfs_unhide_rule (add)");
    devfsAt(r.mountPath, {"rule", "applyset"}, "privops add_devfs_unhide_rule (applyset)");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("devfs_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatAddDevfsUnhideRuleSuccess(
                  r.mountPath, r.pathPattern)};
}

// --- handleMountTmpfs (1.1.63) ---

DispatchResult handleMountTmpfs(const PrivOpsPure::MountTmpfsReq &r, uint32_t uid, bool perUser) {
  if (auto e = nonCanonicalReason(r.target, "target"); !e.empty()) return rejectNonCanonical(e);
  // 1.1.136 (TODO §1): a per-user caller's tmpfs goes in its tree (where
  // crate(1) puts them; crated mirrors each into the view), holds at most
  // rootless.quotas.tmpfs_size — one asked for with no size gets that —
  // and counts against tmpfs_mounts. A tmpfs takes host memory and swap
  // as it fills; up to 1.1.135 a tenant could have any number of them,
  // of any size or none.
  std::string size = r.size;
  std::unique_lock<std::mutex> quotaLock(g_quotaMutex, std::defer_lock);
  if (perUser) {
    const std::string tree = RuntimePathsPure::perUserRoot(uid);
    if (r.target == tree || !MountsPure::isUnder(r.target, tree))
      return {403, PrivOpsWirePure::formatHandlerError(
                    "forbidden", "a tmpfs of a per-user caller goes under its own tree, " + tree)};
    if (auto e = MountsPure::perUserTmpfsSize(r.size, g_quotaTmpfsBytes, size); !e.empty())
      return {403, PrivOpsWirePure::formatHandlerError(
                    "quota_exceeded", "uid " + std::to_string(uid) + ": " + e
                    + " (crated.conf rootless.quotas.tmpfs_size)")};
    quotaLock.lock();   // until the mount is there to count
    if (auto refused = quotaRefusal("tmpfs mounts", "tmpfs_mounts", perUserMountsHeldNow(uid, "tmpfs"),
                                    g_quotaTmpfsMounts, uid))
      return *refused;
  }
#ifndef __FreeBSD__
  return {500, PrivOpsWirePure::formatHandlerError(
                "platform_unsupported",
                "tmpfs mount only supported on FreeBSD")};
#else
  std::vector<std::pair<std::string, std::string>> params;
  if (!size.empty()) params.emplace_back("size", size);
  if (!r.uid.empty())  params.emplace_back("uid",  r.uid);
  if (!r.gid.empty())  params.emplace_back("gid",  r.gid);
  if (!r.mode.empty()) params.emplace_back("mode", r.mode);
  // 1.1.86: nosuid, as for nullfs — a tmpfs on the user-owned tree must
  // not carry a setuid binary the operator can run from the host.
  // 1.1.119: on the target as opened (MountAt), as for nullfs.
  try {
    MountAt::Point at(r.target, MountAt::Walk::NoSymlinks);
    MountAt::nmount(at, "tmpfs", params, MNT_NOSUID);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("nmount_failed", e.what())};
  }
  if (perUser)   // 1.1.129
    if (auto e = mirrorIntoView(r.target, uid, false); !e.empty()) {
      std::string why;
      (void)MountAt::unmount(r.target, MountAt::Walk::NoSymlinks, MNT_FORCE, why);
      return {500, PrivOpsWirePure::formatHandlerError("nmount_failed", e)};
    }
  return {200, PrivOpsWirePure::formatMountTmpfsSuccess(r.target)};
#endif
}

// --- handleMountDevfs (1.1.76) ---

DispatchResult handleMountDevfs(const PrivOpsPure::MountDevfsReq &r) {
  if (auto e = nonCanonicalReason(r.target, "target"); !e.empty()) return rejectNonCanonical(e);
#ifndef __FreeBSD__
  return {500, PrivOpsWirePure::formatHandlerError(
                "platform_unsupported",
                "devfs mount only supported on FreeBSD")};
#else
  // 1.1.119: on the target as opened (MountAt), and the rulesets below
  // through the same descriptor (`devfs -m .` standing in it): by path,
  // a swapped component sent `ruleset 4` to another devfs — the host's
  // /dev among them.
  // 1.1.126 (the privops audit): the mount is born with the ruleset
  // (devfs's "ruleset" mount option). It used to be applied by devfs(8)
  // after nmount: until then the new /dev was ruleset 0, every device of
  // the host, and a jail's root that opened one in that window kept it.
  // A ruleset 4 the host never loaded (/etc/defaults/devfs.rules) would
  // be empty — the same open /dev — so it must have rules.
  try {
    auto rules = Util::execCommandGetOutput({CRATE_PATH_DEVFS, "rule", "-s", "4", "show"},
                                            "privops mount_devfs (ruleset 4 loaded?)");
    if (rules.find_first_not_of(" \t\n") == std::string::npos)
      return {500, PrivOpsWirePure::formatHandlerError(
                    "devfs_ruleset_missing",
                    "devfs ruleset 4 (devfsrules_jail) is not loaded on this host: service devfs restart")};
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("devfs_ruleset_missing", e.what())};
  }
  std::unique_ptr<MountAt::Point> at;
  try {
    at = std::make_unique<MountAt::Point>(r.target, MountAt::Walk::NoSymlinks);
    // 1.1.86: nosuid (devfs needs its device nodes, so no nodev).
    MountAt::nmount(*at, "devfs", {{"ruleset", "4"}}, MNT_IGNORE | MNT_NOSUID);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("nmount_failed", e.what())};
  }
  // 1.1.86: a freshly nmounted devfs is ruleset 0 — every device of the
  // host is visible. crate(1) then calls apply_devfs_rules with the
  // jail's private set, but a caller is free NOT to and to exec_in_jail
  // as root over an open /dev (mem, kmem, the host's raw disks). Make
  // the mount born restricted to the stock jail ruleset (devfsrules_jail
  // = 4) before returning; the private set is layered on top afterwards.
  // If devfs(8) fails, unmount rather than leave /dev wide open.
  try {
    MountAt::runIn(*at, {CRATE_PATH_DEVFS, "-m", ".", "ruleset", "4"},
                   "privops mount_devfs (ruleset 4)");
    MountAt::runIn(*at, {CRATE_PATH_DEVFS, "-m", ".", "rule", "applyset"},
                   "privops mount_devfs (applyset)");
  } catch (const std::exception &e) {
    at.reset();   // its descriptor would keep the mount busy
    std::string why;
    (void)MountAt::unmount(r.target, MountAt::Walk::NoSymlinks, MNT_FORCE, why);
    return {500, PrivOpsWirePure::formatHandlerError(
                  "devfs_ruleset_failed",
                  std::string("devfs mounted but could not be restricted, unmounted: ") + e.what())};
  }
  return {200, PrivOpsWirePure::formatMountDevfsSuccess(r.target)};
#endif
}

// --- handleApplyDevfsRules (1.1.62) ---

DispatchResult handleApplyDevfsRules(const PrivOpsPure::ApplyDevfsRulesReq &r) {
  if (auto e = nonCanonicalReason(r.mountPath, "mount_path"); !e.empty()) return rejectNonCanonical(e);
  std::string rs = std::to_string(r.ruleset);
  try {
    // A stale set with this number (an earlier crate(1) with the same
    // pid) must not leak its rules into this jail. A missing set is
    // not an error here.
    try {
      Util::execCommand({CRATE_PATH_DEVFS, "rule", "-s", rs, "delset"},
                        "privops apply_devfs_rules (delset)");
    } catch (...) {}
    for (const auto &rule : r.rules) {
      // the validator admitted only "hide", "include N", "path G unhide":
      // single-space separated tokens, passed as separate argv entries
      std::vector<std::string> argv = {CRATE_PATH_DEVFS, "rule", "-s", rs, "add"};
      for (const auto &tok : Util::splitString(rule, " "))
        if (!tok.empty()) argv.push_back(tok);
      Util::execCommand(argv, "privops apply_devfs_rules (add)");
    }
    devfsAt(r.mountPath, {"ruleset", rs}, "privops apply_devfs_rules (ruleset)");
    devfsAt(r.mountPath, {"rule", "applyset"}, "privops apply_devfs_rules (applyset)");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("devfs_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatApplyDevfsRulesSuccess(r.mountPath, r.ruleset,
                                                              (unsigned)r.rules.size())};
}

// --- handleSignalJail (1.1.11) ---

DispatchResult handleSignalJail(const PrivOpsPure::SignalJailReq &r) {
  // Signal every process in the jail. The signal name is whitelisted
  // by the validator.
  // 1.1.80: from a child attached to the jail (JailExec::signalAll); it
  // was `jexec <jid> /bin/kill -<signal> -1`, and a crate's stripped
  // base rarely has /bin/kill — the handler answered 500 and the caller,
  // which sends this best-effort, waited out its stop timeout.
  const int sig = PrivOpsPure::signalNumber(r.signal);
  if (sig == 0 || !JailExec::signalAll((int)r.jid, sig))
    return {500, PrivOpsWirePure::formatHandlerError("signal_failed",
                   "could not signal the processes of jail " + std::to_string(r.jid))};
  return {200, PrivOpsWirePure::formatSignalJailSuccess(r.jid, r.signal)};
}

// --- 1.1.41: host-side primitives ---

namespace {

// 1.1.133: the MAC of every interface of the host (its own vnet)
bool hostLinkMacs(std::vector<std::pair<std::string, std::string>> &out) {
  out.clear();
  struct ifaddrs *ifa = nullptr;
  if (::getifaddrs(&ifa) != 0) return false;
  for (auto *i = ifa; i; i = i->ifa_next) {
    if (!i->ifa_addr || i->ifa_addr->sa_family != AF_LINK) continue;
    const auto *sdl = (const struct sockaddr_dl *)i->ifa_addr;
    if (sdl->sdl_alen != 6) continue;
    const auto *p = (const unsigned char *)LLADDR(sdl);
    char buf[18];
    std::snprintf(buf, sizeof buf, "%02x:%02x:%02x:%02x:%02x:%02x", p[0], p[1], p[2], p[3], p[4], p[5]);
    out.emplace_back(i->ifa_name, buf);
  }
  ::freeifaddrs(ifa);
  return true;
}

// 1.1.135: the host's bridges by the kernel's interface type (if_data's
// ifi_type: the link address of a bridge says IFT_ETHER, ether_ifattach
// sets it). Neither a name, a group nor a description makes one.
bool hostBridgeNames(std::vector<std::string> &out) {
  out.clear();
  struct ifaddrs *ifa = nullptr;
  if (::getifaddrs(&ifa) != 0) return false;
  for (auto *i = ifa; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK && i->ifa_data &&
        ((const struct if_data *)i->ifa_data)->ifi_type == IFT_BRIDGE)
      out.emplace_back(i->ifa_name);
  ::freeifaddrs(ifa);
  return true;
}

// 1.1.133: every station the host's bridges (the `bridge` interface
// group, renamed ones included) have learned. A bridge that went away
// meanwhile has none.
std::vector<PrivOpsPure::LearnedMac> bridgeLearnedMacs() {
  std::vector<PrivOpsPure::LearnedMac> out;
  const auto names = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "-g", "bridge"}, "list the bridges");
  std::istringstream is(names);
  for (std::string b; is >> b;) {
    if (!PrivOpsPure::validateIfaceName(b).empty()) continue;
    std::string addrs;
    try {
      addrs = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, b, "addr"}, "list the stations of a bridge");
    } catch (const std::exception &) {
      continue;
    }
    auto l = PrivOpsPure::parseBridgeAddrs(b, addrs);
    out.insert(out.end(), l.begin(), l.end());
  }
  return out;
}

// 1.1.133: per-user MAC changes one at a time, so two cannot both find
// the same MAC free
std::mutex g_macMutex;

} // anon

DispatchResult handleSetIfaceMac(const PrivOpsPure::SetIfaceMacReq &r, bool perUser) {
  std::unique_lock<std::mutex> lock(g_macMutex, std::defer_lock);
  if (perUser) {
    // 1.1.133 (the privops audit of 1.1.126): if_bridge takes a frame
    // addressed to a member's own MAC for that member, and drops one
    // sent from such a MAC, so a tenant's epair half with the router's
    // MAC (or another jail's) cut that station off the bridge. The shape
    // is checked by validateSetIfaceMac; here, that no one has it.
    lock.lock();
    std::vector<std::pair<std::string, std::string>> hostMacs;
    std::vector<PrivOpsPure::LearnedMac> learned;
    try {
      if (!hostLinkMacs(hostMacs))
        return {500, PrivOpsWirePure::formatHandlerError("getifaddrs_failed", std::strerror(errno))};
      learned = bridgeLearnedMacs();
    } catch (const std::exception &e) {
      return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed", e.what())};
    }
    if (auto why = PrivOpsPure::macInUseRefusal(r.ifname, r.mac, hostMacs, learned); !why.empty())
      return {409, PrivOpsWirePure::formatHandlerError("mac_in_use", why)};
  }
  try {
    IfconfigOps::setMacAddr(r.ifname, r.mac);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatSetIfaceMacSuccess(r.ifname, r.mac)};
}

DispatchResult handleDeleteIpfwNat(const PrivOpsPure::DeleteIpfwNatReq &r) {
  // Direct exec rather than IpfwOps::deleteNat: that helper swallows
  // the failure into a WARN, and the client wants a status.
  try {
    Util::execCommand(
      {CRATE_PATH_IPFW, "nat", std::to_string(r.number), "delete"},
      "privops delete_ipfw_nat");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ipfw_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatDeleteIpfwNatSuccess(r.number)};
}

DispatchResult handleCreateBridge(const PrivOpsPure::CreateBridgeReq &r, uint32_t uid, bool perUser) {
  // 1.1.123: the pool's gateway goes on the pool's bridge only — the one
  // `mode: auto` uses by crated's own crate.yml. A per-user caller naming
  // another one would put a second gateway address on the host (and get
  // a bridge every tenant may join).
  if (perUser && r.poolGateway) {
    const auto &cfg = ::Config::get();
    const std::string poolBridge = cfg.defaultBridge.empty() ? std::string("crate0") : cfg.defaultBridge;
    if (r.name != poolBridge)
      return {403, PrivOpsWirePure::formatHandlerError(
                    "forbidden", "pool_gateway goes on " + poolBridge + " only (default_bridge of crated's crate.yml), not "
                    + r.name)};
  }
  // 1.1.130: not under a name root's runs or the pool rely on
  if (perUser && !r.poolGateway) {
    const auto &cfg = ::Config::get();
    const std::string poolBridge = cfg.defaultBridge.empty() ? std::string("crate0") : cfg.defaultBridge;
    if (auto e = BridgePure::ownCreateRefusal(r.name, poolBridge, g_bridgeAllowList); !e.empty())
      return {403, PrivOpsWirePure::formatHandlerError("forbidden", e)};
  }
  // 1.1.135: a name that exists. The cloner's `create` failed on it (500),
  // and `bridge create name X` made a new bridgeN, failed to rename it
  // and left it behind, unmarked: outside the caller's quota.
  if (::if_nametoindex(r.name.c_str()) != 0)
    return {409, PrivOpsWirePure::formatHandlerError("exists", r.name + " exists already")};
  // 1.1.124: the bridges a per-user caller made for itself (its mark).
  // 1.1.135: on the host's bridges only (BridgePure::bridgesMarkedFor),
  // and counted, made and marked under one lock.
  std::unique_lock<std::mutex> quotaLock(g_quotaMutex, std::defer_lock);
  if (perUser && !r.poolGateway) {
    quotaLock.lock();
    std::vector<std::string> bridges;
    if (!hostBridgeNames(bridges))
      return {500, PrivOpsWirePure::formatHandlerError("getifaddrs_failed", std::strerror(errno))};
    std::string all;
    try { all = Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "-a"}, "list the interfaces"); }
    catch (const std::exception &) {}
    if (auto refused = quotaRefusal("bridges", "bridges", BridgePure::bridgesMarkedFor(all, uid, bridges),
                                    g_quotaBridges, uid))
      return *refused;
  }
  try {
    IfconfigOps::createNamedInterface(r.name);
    // 1.1.82: crate's mark. 1.1.123: with the caller's uid in it for a
    // per-user caller's own bridge, so no other tenant may join it; the
    // network_pool bridge stays shared (every tenant's `mode: auto`).
    IfconfigOps::setDescription(r.name, BridgePure::autoBridgeDescription(
                                            perUser && !r.poolGateway ? uid : 0));
    IfconfigOps::setUp(r.name);
    // 1.1.82: the gateway of the daemon's own network_pool, when the
    // caller's `mode: auto` jail is about to take an address from it. The
    // caller names no address: a tenant cannot put one of its choosing
    // on a host interface.
    if (r.poolGateway) {
      const auto &pool = ::Config::get().networkPool;
      IpAllocPure::Network net;
      if (!pool.empty() && IpAllocPure::parseCidr(pool, net).empty())
        IfconfigOps::setInetAddr(r.name, IpAllocPure::formatIp(IpAllocPure::gatewayFor(net)),
                                 (int)net.prefixLen);
    }
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("ifconfig_failed", e.what())};
  }
  // 1.1.128: a per-user caller's own bridge reaches nothing of the host's
  // IP stack (EpairIsolation::isolateBridge)
  if (perUser && !r.poolGateway)
    if (auto e = EpairIsolation::isolateBridge(r.name); !e.empty()) {
      try { IfconfigOps::destroyInterface(r.name); } catch (...) {}
      return {500, PrivOpsWirePure::formatHandlerError("isolation_failed", r.name + ": " + e)};
    }
  return {200, PrivOpsWirePure::formatCreateBridgeSuccess(r.name)};
}

// --- handleAcquireFwLease / handleReleaseFwLease (1.1.57) ---

namespace { ::FwLeaseRegistry *g_fwLeaseRegistry = nullptr; }

void setFwLeaseRegistry(::FwLeaseRegistry *registry) {
  g_fwLeaseRegistry = registry;
}

DispatchResult handleAcquireFwLease(const PrivOpsPure::AcquireFwLeaseReq &r, uint32_t uid, bool perUser) {
  if (!g_fwLeaseRegistry)
    return {503, PrivOpsWirePure::formatHandlerError(
                  "no_fw_lease_registry", "crated has no firewall-lease registry")};
  auto ji = JailQuery::getJailByJid((int)r.jid);
  if (!ji || ji->dying)
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found", "jid " + std::to_string(r.jid) + " is not a running jail")};
  FwLeaseRegistry::Result res;
  try {
    // 1.1.85: the bridge pfil sysctls only when this host's crate.yml
    // allows crate to touch them — they are host-wide, and the request
    // is a caller's
    const bool pfil = r.bridgePfil && ::Config::get().firewallBridgePfil;
    // 1.1.124: the slots of a per-user caller's jails share its quota
    std::function<bool(unsigned)> sameOwner;
    if (perUser)
      sameOwner = [uid](unsigned jid) { return jidOwnedBy(jid, uid); };
    bool quotaHit = false;
    // 1.1.144: the lease keeps the jail's name for the live probe
    if (auto e = g_fwLeaseRegistry->acquire(r.jid, r.slot, r.fwd4, r.fwd6, res, pfil, sameOwner,
                                            perUser ? g_quotaFwSlots : 0, &quotaHit, ji->name);
        !e.empty()) {
      if (quotaHit)
        return {429, PrivOpsWirePure::formatHandlerError(
                      "quota_exceeded", "uid " + std::to_string(uid) + ": " + e
                      + " (crated.conf rootless.quotas.fw_slots)")};
      return {409, PrivOpsWirePure::formatHandlerError("fw_lease_exhausted", e)};
    }
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("fw_lease_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatAcquireFwLeaseSuccess(r.jid, res.slot,
                                                            res.fwd4Users, res.fwd6Users,
                                                            res.natUsers)};
}

DispatchResult handleReleaseFwLease(const PrivOpsPure::ReleaseFwLeaseReq &r) {
  if (!g_fwLeaseRegistry)
    return {503, PrivOpsWirePure::formatHandlerError(
                  "no_fw_lease_registry", "crated has no firewall-lease registry")};
  FwLeaseRegistry::Result res;
  try {
    res = g_fwLeaseRegistry->release(r.jid);
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("fw_lease_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatReleaseFwLeaseSuccess(r.jid, res.released,
                                                            res.fwd4Users, res.fwd6Users,
                                                            res.natUsers)};
}

// --- handleSetJailFw (1.1.121) ---

namespace { std::vector<std::pair<unsigned, unsigned>> g_inboundPorts; }

void setInboundPortsConfig(const std::vector<std::pair<unsigned, unsigned>> &ranges) {
  g_inboundPorts = ranges;
}

// A bridge jail's address on crated's own network_pool — and, for a
// per-user caller with network_pool_user_bits, in its own block of it.
// The refusal, or nothing. 1.1.121 (set_jail_fw), shared with set_jail_pf
// since 1.1.122.
std::optional<DispatchResult> poolAddressRefusal(const std::string &ip, uint32_t uid, bool perUser) {
  const auto &cfg = ::Config::get();
  IpAllocPure::Network pool;
  if (cfg.networkPool.empty() || !IpAllocPure::parseCidr(cfg.networkPool, pool).empty())
    return DispatchResult{400, PrivOpsWirePure::formatValidateError("no network_pool in crate.yml for a bridge jail's NAT")};
  std::string block = cfg.networkPool;
  if (perUser && cfg.networkPoolUserBits > 0 && pool.prefixLen + cfg.networkPoolUserBits <= 28) {
    auto own = PerUserNetPure::composeIpv4(cfg.networkPool, pool.prefixLen + cfg.networkPoolUserBits, uid);
    if (!own.error.empty())
      return DispatchResult{403, PrivOpsWirePure::formatHandlerError("forbidden", "network_pool per-user split: " + own.error)};
    block = own.cidr;
  }
  IpAllocPure::Network net;
  uint32_t addr = 0;
  const bool parsed = IpAllocPure::parseCidr(block, net).empty() && IpAllocPure::parseIp(ip, addr).empty();
  const uint32_t mask = net.prefixLen == 0 ? 0u : (~0u << (32 - net.prefixLen));
  if (!parsed || (addr & mask) != net.base)
    return DispatchResult{403, PrivOpsWirePure::formatHandlerError("forbidden", ip + " is not in " + block)};
  return std::nullopt;
}

// A per-user caller's forwarded host ports must be in rootless.inbound_ports.
std::optional<DispatchResult> inboundPortsRefusal(const std::vector<IpfwJailPure::PortMap> &maps) {
  for (const auto &m : maps)
    if (!IpfwJailPure::hostPortsAllowed(m, g_inboundPorts))
      return DispatchResult{403, PrivOpsWirePure::formatHandlerError(
                    "forbidden", "host " + m.proto + " port " + std::to_string(m.hostLo)
                    + (m.hostHi != m.hostLo ? "-" + std::to_string(m.hostHi) : "")
                    + " is not one a per-user caller may forward (crated.conf rootless.inbound_ports)")};
  return std::nullopt;
}

// The rules are composed here, from the request's shape and what crated
// itself finds: the slot of the jail's lease, the jail's address (its
// epair's peer, or its pool address checked against the pool), the host's
// interface / address / LAN / resolver. Nothing of the request reaches
// ipfw as text. perUser: the caller is a per-user tenant (the gate ran) —
// its forwarded host ports must be in rootless.inbound_ports, and a pool
// address must lie in its own block of the pool.
DispatchResult handleSetJailFw(const PrivOpsPure::SetJailFwReq &r, uint32_t uid, bool perUser) {
  if (!g_fwLeaseRegistry)
    return {503, PrivOpsWirePure::formatHandlerError(
                  "no_fw_lease_registry", "crated has no firewall-lease registry")};
  auto ji = JailQuery::getJailByJid((int)r.jid);
  if (!ji || ji->dying)
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found", "jid " + std::to_string(r.jid) + " is not a running jail")};
  std::vector<IpfwJailPure::PortMap> inbound;
  if (auto e = IpfwJailPure::parsePortMaps(r.inbound, inbound); !e.empty())
    return {400, PrivOpsWirePure::formatValidateError(e)};
  if (perUser)
    if (auto refused = inboundPortsRefusal(inbound)) return *refused;

  // the jail's address: never the request's for NAT mode
  std::string ip4, ip6;
  if (r.kind == "nat") {
    unsigned unit = 0;
    RunPure::epairUnit(r.epair, unit);   // validated
    ip4 = RunPure::epairIp4(unit, 1);
    if (ip4.empty())
      return {400, PrivOpsWirePure::formatValidateError("epair " + r.epair + " is past the NAT address space")};
    if (r.ipv6) ip6 = RunPure::epairIp6(unit, 1);
  } else if (auto refused = poolAddressRefusal(r.jailIp, uid, perUser)) {
    return *refused;
  }

  // the host, as crated sees it
  IpfwJailPure::Host h;
  try {
    auto gw = RunNet::detectGateway();
    h.iface = gw.iface;
    h.ip = gw.hostIP;
    h.lan = gw.hostLAN;
    if (r.kind == "nat" && r.outDns) h.nameserver = RunNet::jailNameserver();
    if (!ip6.empty()) {
      auto g6 = RunNet::detectGateway6(gw.iface);
      h.iface6 = g6.iface;
      if (!g6.ip.empty()) h.lan6 = g6.ip + "/" + std::to_string(g6.prefix);
    }
    Util::ensureIpfwNatIsLoaded();
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("host_network", e.what())};
  }

  const auto layout = RunNet::ipfwLayout();
  int composeStatus = 0, status = 0, slot = -1;
  std::vector<unsigned> rules;
  auto err = g_fwLeaseRegistry->installFw(r.jid,
      [&](const FwLeasePure::State &st, const FwLeasePure::Entry &e, FwLeaseRegistry::FwInstall &out) {
        for (const auto &m : inbound)
          if (unsigned other = FwLeasePure::inboundClash(st, r.jid, m)) {
            composeStatus = 409;
            return "host " + m.proto + " port " + std::to_string(m.hostLo) + " is forwarded to jid "
                 + std::to_string(other) + " already";
          }
        std::string ce;
        if (r.kind == "nat") {
          IpfwJailPure::NatJail j;
          j.slot = (unsigned)e.slot;
          j.ip = ip4;
          j.ip6 = ip6;
          j.inbound = inbound;
          j.outbound = r.outbound;
          j.outWan = r.outbound && !r.noWan;   // 1.1.149
          j.outDns = r.outDns;
          j.outHost = r.outHost;
          j.outLan = r.outLan;
          // 1.1.128: the isolation of 1.1.125 is crated's own now, on
          // every per-user epair (EpairIsolation), not on this one only
          // 1.1.179: and any other caller's jail (root's, a caller of an
          // unsplit socket) is held to its address here — no EpairIsolation
          // has. The link-local rules are every jail's.
          j.hostHalf = r.epair;
          j.pinAddress = !perUser;
          ce = IpfwJailPure::natMode(layout, h, j, out.plan);
        } else {
          ce = IpfwJailPure::bridgeOutbound(layout, h, (unsigned)e.slot, r.jailIp, out.plan);
        }
        if (ce.empty() && out.plan.sharedNat)
          ce = IpfwJailPure::sharedNatUp(layout, h, out.sharedUp);
        if (!ce.empty()) {
          composeStatus = 400;
          return ce;
        }
        out.inbound = inbound;
        slot = e.slot;
        rules = out.plan.rules;
        return std::string();
      },
      status);
  if (!err.empty()) {
    if (composeStatus) status = composeStatus;
    const char *code = status == 409 ? "fw_conflict" : status == 400 ? "bad_request"
                     : status == 503 ? "no_ipfw" : "ipfw_failed";
    return {status, PrivOpsWirePure::formatHandlerError(code, err)};
  }
  return {200, PrivOpsWirePure::formatSetJailFwSuccess(r.jid, slot, rules)};
}

// --- handleSetJailPf (1.1.122) ---

// The anchor and its text are composed here: the anchor is the jid's
// kernel name, the addresses are the jail's (its pool address checked
// against the pool, the ULA of its epair's peer), the interfaces and the
// host's addresses are what crated finds. Nothing of the request reaches
// pf as text. perUser as for set_jail_fw.
DispatchResult handleSetJailPf(const PrivOpsPure::SetJailPfReq &r, uint32_t uid, bool perUser) {
  if (!g_fwLeaseRegistry)
    return {503, PrivOpsWirePure::formatHandlerError(
                  "no_fw_lease_registry", "crated has no firewall-lease registry")};
  auto ji = JailQuery::getJailByJid((int)r.jid);
  if (!ji || ji->dying)
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found", "jid " + std::to_string(r.jid) + " is not a running jail")};
  // 1.1.127: a per-user caller's anchor is crate/<name>_u<uid> — named
  // crate/<name>, a tenant's jail called like root's anchor took it over
  const std::string anchor = FwLeasePure::jailAnchor(ji->name, perUser, uid);
  if (!FwLeasePure::isJailAnchor(anchor))
    return {400, PrivOpsWirePure::formatValidateError("jail name '" + ji->name + "' cannot name a pf anchor")};
  if (!PfctlOps::present())
    return {503, PrivOpsWirePure::formatHandlerError("no_pf", "pf is not loaded on this host")};

  AutoFwPure::JailAnchor a;
  // the policy (validated already: epair halves, CIDRs, ports)
  if (!r.policyDefault.empty()) {
    a.policy = true;
    a.policyDefault = r.policyDefault;
    a.dhcp = r.dhcp;
    PrivOpsPure::splitPfList(r.ifaces, a.ifaces);
    PrivOpsPure::splitPfList(r.blockIp, a.blockIp);
    PrivOpsPure::parsePfPorts(r.allowTcp, a.allowTcp);
    PrivOpsPure::parsePfPorts(r.allowUdp, a.allowUdp);
  }
  try {
    if (!r.snatIp.empty()) {
      if (auto refused = poolAddressRefusal(r.snatIp, uid, perUser)) return *refused;
      a.snatIp = r.snatIp;
      a.extIface = ::Config::get().networkInterface;
      if (a.extIface.empty()) a.extIface = RunNet::detectGateway().iface;
    }
    if (!r.nat66Epair.empty()) {
      if (auto e = IpfwJailPure::parsePortMaps(r.rdr6, a.rdr6); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      if (perUser)
        if (auto refused = inboundPortsRefusal(a.rdr6)) return *refused;
      unsigned unit = 0;
      RunPure::epairUnit(r.nat66Epair, unit);   // validated
      a.jail6 = RunPure::epairIp6(unit, 1);
      a.out6 = r.nat66Out;
      auto gw = RunNet::detectGateway();
      auto g6 = RunNet::detectGateway6(gw.iface);
      if (g6.ip.empty())
        return {409, PrivOpsWirePure::formatHandlerError(
                      "no_ipv6", "no global IPv6 address on " + g6.iface + " to translate the jail's to")};
      a.ext6 = g6.iface;
      a.host6 = g6.ip;
      // 1.1.177: the host's IPv6 network, for a line that goes to it
      // alone or everywhere but it. crated's own finding, not the caller's.
      a.out6To = r.nat66To;
      a.lan6 = g6.ip + "/" + std::to_string(g6.prefix);
    }
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("host_network", e.what())};
  }

  int composeStatus = 0, status = 0;
  unsigned lines = 0;
  auto err = g_fwLeaseRegistry->installPf(r.jid, anchor,
      [&](const FwLeasePure::State &st, const FwLeasePure::Entry &, FwLeaseRegistry::PfInstall &out) {
        for (const auto &m : a.rdr6)
          if (unsigned other = FwLeasePure::inboundClash(st, r.jid, m)) {
            composeStatus = 409;
            return "host " + m.proto + " port " + std::to_string(m.hostLo) + " is forwarded to jid "
                 + std::to_string(other) + " already";
          }
        std::string ce;
        out.text = AutoFwPure::composeJailAnchor(a, ce);
        if (!ce.empty()) {
          composeStatus = 400;
          return ce;
        }
        out.rdr6 = a.rdr6;
        for (char c : out.text) lines += c == '\n';
        return std::string();
      },
      status);
  if (!err.empty()) {
    if (composeStatus) status = composeStatus;
    const char *code = status == 409 ? "pf_conflict" : status == 400 ? "bad_request"
                     : status == 503 ? "no_pf" : "pf_failed";
    return {status, PrivOpsWirePure::formatHandlerError(code, err)};
  }
  return {200, PrivOpsWirePure::formatSetJailPfSuccess(r.jid, anchor, lines)};
}

// 1.1.57: a jail that is destroyed gives its firewall lease back even if
// the client never sends release_fw_lease (crash, kill -9). Status is the
// destroy_jail result; the pre-dispatch jid is the only handle left.
void maybeReleaseFwLease(Verb v, int status, unsigned preDestroyJid) {
  if (v != Verb::DestroyJail || !g_fwLeaseRegistry || preDestroyJid == 0) return;
  if (status < 200 || status >= 300) return;
  try {
    g_fwLeaseRegistry->release(preDestroyJid);
  } catch (const std::exception &e) {
    std::cerr << "privops: fw_lease_registry release(" << preDestroyJid
              << "): " << e.what() << std::endl;
  }
}

// 1.1.161: so does its throttle — the bind rules and dummynet pipes that
// `crate throttle` numbered by the jid. They stayed, and the rules match
// by the name of the jail's epair, which the next jail gets. The jid is
// what was looked up before the handler, or the name itself: crate(1)'s
// own teardown names the jail by its jid. Whatever the handler said, a
// jail that is not there has no use for them.
void maybeForgetThrottle(Verb v, const PrivOpsNvPure::FieldMap &m, unsigned preDestroyJid) {
  if (v != Verb::DestroyJail) return;
  unsigned long long jid = preDestroyJid;
  if (jid == 0) {
    auto it = m.find("name");
    if (it == m.end() || !PrivOpsPure::allDigitsName(it->second)) return;
    for (char c : it->second)
      if (jid <= 0x7fffffffull) jid = jid * 10 + (unsigned)(c - '0');
  }
  if (jid == 0 || jid > 0x7fffffffull) return;
  try {
    if (JailQuery::getJailByJid((int)jid)) return;   // it stayed
  } catch (...) {
    return;
  }
  if (unsigned n = Throttle::forgetJail((int)jid))
    std::cerr << "privops: the throttle of jid " << jid << " went with the jail ("
              << n << " ipfw rule(s) / pipe(s))" << std::endl;
}

// --- handleExecInJail (1.1.40) ---

#ifdef __FreeBSD__
namespace {

// Child-side exit codes (the parent never sees them — the client
// does, through the process descriptor — but they make a failed exec
// diagnosable from `crate run`'s "command failed with status N").
constexpr int kExecExitDup2   = 125;
constexpr int kExecExitAttach = 126;
constexpr int kExecExitExec   = 127;
constexpr int kExecExitUser   = 126;   // 1.1.158: was 124, what timeout(1) ends with

// 1.1.56: read <jailRoot>/<rel> (rel is "etc/master.passwd" etc.) without
// following anything that leaves the jail root: O_RESOLVE_BENEATH on an
// fd of the root directory. Regular files only, capped at
// PasswdPure::kMaxFileBytes. Returns false when absent/unreadable.
bool readJailEtcFile(const std::string &jailRoot, const char *rel, std::string &out) {
  out.clear();
  int dfd = ::open(jailRoot.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return false;
  int fd = ::openat(dfd, rel, O_RDONLY | O_CLOEXEC | O_RESOLVE_BENEATH);
  ::close(dfd);
  if (fd < 0) return false;
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
      || (size_t)st.st_size > PasswdPure::kMaxFileBytes) {
    ::close(fd);
    return false;
  }
  out.reserve((size_t)st.st_size);
  char buf[16384];
  for (;;) {
    ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0) { if (errno == EINTR) continue; ::close(fd); return false; }
    if (n == 0) break;
    out.append(buf, (size_t)n);
    if (out.size() > PasswdPure::kMaxFileBytes) { ::close(fd); return false; }
  }
  ::close(fd);
  return true;
}

} // anon

DispatchResult handleExecInJail(const PrivOpsPure::ExecInJailReq &r,
                                const ExecIo &io,
                                int &procDescOut) {
  procDescOut = -1;
  if (io.stdinFd < 0 || io.stdoutFd < 0 || io.stderrFd < 0) {
    return {400, PrivOpsWirePure::formatHandlerError(
                  "missing_descriptors",
                  "exec_in_jail needs stdin/stdout/stderr descriptors "
                  "(libnv transport only)")};
  }
  // 1.1.126 (the privops audit): a terminal, pipe, socket or file — not a
  // directory (or anything else) of the caller's choosing handed to a
  // process that is about to be root in a jail. FreeBSD 14 refuses the
  // jail_attach of a process with an open directory; this does not rely
  // on it.
  for (int fd : {io.stdinFd, io.stdoutFd, io.stderrFd}) {
    struct stat st{};
    if (::fstat(fd, &st) != 0 ||
        !(S_ISCHR(st.st_mode) || S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) || S_ISREG(st.st_mode)))
      return {400, PrivOpsWirePure::formatHandlerError(
                    "bad_descriptor",
                    "exec_in_jail stdio must be a terminal, pipe, socket or regular file")};
  }
  auto ji = JailQuery::getJailByJid((int)r.jid);
  if (!ji || ji->dying) {
    return {404, PrivOpsWirePure::formatHandlerError(
                  "jail_not_found",
                  "jid " + std::to_string(r.jid) + " is not a running jail")};
  }

  // Everything the child needs is prepared BEFORE pdfork so the child
  // does as little as possible: crated is multi-threaded. 1.1.56: the
  // user is resolved HERE, from the jail's own /etc/master.passwd and
  // /etc/group (PasswdPure), instead of getpwnam()/initgroups() in the
  // child after jail_attach — no nsdispatch, no name-service modules,
  // no file I/O after fork. The two files are opened relative to the
  // jail root with O_RESOLVE_BENEATH so a symlink planted inside the
  // jail cannot point the daemon at a host file.
  std::vector<char*> cargv;
  cargv.reserve(r.argv.size() + 1);
  for (const auto &a : r.argv) cargv.push_back(const_cast<char*>(a.c_str()));
  cargv.push_back(nullptr);

  PasswdPure::User user;
  user.name = r.user.empty() ? "root" : r.user;
  std::vector<uint32_t> groups{0};
  const bool switchUser = user.name != "root";
  {
    std::string passwdContent, groupContent;
    bool havePasswd = readJailEtcFile(ji->path, "etc/master.passwd", passwdContent)
                   || readJailEtcFile(ji->path, "etc/passwd", passwdContent);
    if (havePasswd && !PasswdPure::lookupUser(passwdContent, user.name, user)) {
      if (switchUser)
        return {404, PrivOpsWirePure::formatHandlerError(
                      "user_not_found",
                      "user '" + user.name + "' is not in the jail's passwd file")};
      user = PasswdPure::User{};          // root without an entry: uid 0, "/"
      user.name = "root";
    } else if (!havePasswd && switchUser) {
      return {404, PrivOpsWirePure::formatHandlerError(
                    "user_not_found",
                    "jail has no readable etc/master.passwd")};
    }
    if (switchUser && user.uid == 0)
      return {403, PrivOpsWirePure::formatHandlerError(
                    "user_is_root",
                    "user '" + user.name + "' maps to uid 0 in the jail")};
    if (readJailEtcFile(ji->path, "etc/group", groupContent))
      groups = PasswdPure::supplementaryGroups(groupContent, user.name, user.gid);
    else
      groups = {user.gid};
  }
  if (user.home.empty())  user.home  = "/";
  if (user.shell.empty()) user.shell = "/bin/sh";
  // 1.1.77: the same set crate(1)'s root path gives (PasswdPure::jailExecEnv)
  // 1.1.78: + the caller's locale and the jail's own display variables
  // (validated by validateExecInJail; the names are fixed)
  const auto envStrings = PasswdPure::jailExecEnv(user.name, user.home, user.shell, r.term,
                                                  r.lang, r.display);
  std::vector<char*> envp;
  for (const auto &e : envStrings) envp.push_back(const_cast<char*>(e.c_str()));
  envp.push_back(nullptr);
  // login class for setusercontext(3) — resource limits, priority and
  // umask come from the JAIL's /etc/login.conf (read after jail_attach),
  // not inherited from crated. login_getpwclass() falls back to "root"
  // / "default" like login(1) does.
  struct passwd pwForClass{};
  pwForClass.pw_name  = const_cast<char*>(user.name.c_str());
  pwForClass.pw_uid   = user.uid;
  pwForClass.pw_gid   = user.gid;
  pwForClass.pw_class = const_cast<char*>(user.loginClass.c_str());
  pwForClass.pw_dir   = const_cast<char*>(user.home.c_str());
  pwForClass.pw_shell = const_cast<char*>(user.shell.c_str());
  std::vector<gid_t> gidv(groups.begin(), groups.end());

  // 1.1.101: what the child says on the caller's stderr when it cannot
  // go on — built here, the child only write(2)s (it is forked from a
  // multi-threaded process: no allocation, no locale after the fork).
  const std::string attachFailMsg = PrivOpsPure::enterJailFailure(r.jid, false);
  const std::string traceFailMsg = PrivOpsPure::enterJailFailure(r.jid, true);   // 1.1.132
  const std::string userFailMsg = "crate: cannot switch to user " + user.name + " in the jail\n";
  const std::string execFailPrefix = PrivOpsPure::execFailurePrefix(r.argv[0]);
  auto say = [](const char *s, size_t n) { (void)!::write(STDERR_FILENO, s, n); };

  int pd = -1;
  pid_t pid = ::pdfork(&pd, PD_CLOEXEC);
  if (pid == -1) {
    return {500, PrivOpsWirePure::formatHandlerError(
                  "pdfork_failed", std::strerror(errno))};
  }
  if (pid == 0) {
    // --- child ---
    if (::dup2(io.stdinFd,  STDIN_FILENO)  == -1 ||
        ::dup2(io.stdoutFd, STDOUT_FILENO) == -1 ||
        ::dup2(io.stderrFd, STDERR_FILENO) == -1)
      ::_exit(kExecExitDup2);
    ::closefrom(3);
    // 1.1.132: untraceable before it enters the jail (the privops audit
    // of 1.1.126). From jail_attach to execve this process is a copy of
    // crated — other tenants' requests, the TLS key, the registries — and
    // the jail's root could ptrace(2) it: jail_attach sets P_SUGID and a
    // jail's root holds PRIV_DEBUG_SUGID. The jail's login class below
    // is looked up in /etc/login.conf.db first (getcap(3) opens it
    // unchecked; libutil checks only that login.conf is a regular file
    // of root's, which that root can arrange), and a FIFO there held
    // the child for as long as that root wanted while PT_IO read
    // crated's memory. With tracing off (a jail's root lacks
    // PRIV_DEBUG_DENIED) it cannot; the kernel turns tracing back on at
    // execve, for the command alone. login.conf stays read in the jail:
    // parsed outside it, the jail's file would meet a process that is
    // root on the host.
    switch (JailExec::attachUntraceable((int)r.jid)) {
    case JailExec::Attach::Ok:
      break;
    case JailExec::Attach::TraceCtlFailed:
      say(traceFailMsg.data(), traceFailMsg.size());
      ::_exit(kExecExitAttach);
    case JailExec::Attach::AttachFailed:
      say(attachFailMsg.data(), attachFailMsg.size());
      ::_exit(kExecExitAttach);
    }

    // 1.1.56: per-process limits from the jail's login.conf. The jail's
    // cpuset is already applied by jail_attach(2); RCTL rules key on the
    // jail. Best effort: a jail without /etc/login.conf keeps crated's
    // limits, as before.
    if (login_cap_t *lc = ::login_getpwclass(&pwForClass)) {
      (void)::setusercontext(lc, &pwForClass, user.uid,
                             LOGIN_SETRESOURCES | LOGIN_SETPRIORITY | LOGIN_SETUMASK);
      ::login_close(lc);
    }
    if (switchUser) {
      if (::setgroups((int)gidv.size(), gidv.data()) != 0 ||
          ::setgid(user.gid) != 0 ||
          ::setuid(user.uid) != 0) {
        say(userFailMsg.data(), userFailMsg.size());
        ::_exit(kExecExitUser);
      }
      (void)::chdir(user.home.c_str());
    }
    ::execve(cargv[0], cargv.data(), envp.data());
    const char *why = PrivOpsPure::execFailureText(errno);
    say(execFailPrefix.data(), execFailPrefix.size());
    say(why, std::strlen(why));
    say("\n", 1);
    ::_exit(kExecExitExec);
  }

  // --- parent ---
  procDescOut = pd;
  return {200, PrivOpsWirePure::formatExecInJailSuccess(r.jid, (long)pid)};
}
#else
DispatchResult handleExecInJail(const PrivOpsPure::ExecInJailReq &,
                                const ExecIo &, int &procDescOut) {
  procDescOut = -1;
  return {501, PrivOpsWirePure::formatNotImplemented(Verb::ExecInJail)};
}
#endif

// --- Top-level dispatcher ---

namespace {

// Best-effort per-user audit tail. No-op when uid==0 or rootless
// is off (i.e. legacy single-tenant flow). Called after the
// dispatcher computes its result, just before returning.
void maybeWritePerUserAudit(bool rootlessPerUser, uint32_t uid,
                            Verb v, int status) {
  if (!rootlessPerUser || uid == 0) return;
  AuditPerUserPure::Record r;
  r.timestamp = (long)std::time(nullptr);
  r.uid       = uid;
  r.verb      = PrivOpsPure::verbName(v);
  r.status    = status;
  appendPerUserAuditLine(uid, AuditPerUserPure::formatLine(r));
}

// 0.9.29: process-global RCTL umbrella config. Set once at daemon
// startup via setUmbrellaConfig(). Safe for concurrent reads after the
// one-time write at startup.
// 1.1.139: the caps it makes, each on every jail of a per-user caller
// (they were loginclass crate-<uid> rules, and no process of a tenant's
// was in that class).
std::vector<RetunePure::Cap> g_jailCaps;

// 1.1.140: crated.conf rootless.cpuset — the CPUs a per-user caller's
// jails run on (empty: no CPU set), and the list cpuset(1) is given. Set
// once at startup via setCpusetConfig().
std::set<unsigned> g_jailCpus;
std::string g_jailCpuList;

// 1.1.12: process-global per-user namespacing config, set once at
// startup via setPerUserAuthzConfig(). Read by dispatchPrivOpFromMap's
// authorize-before-dispatch gate to derive the caller's per-user env
// (ZFS prefix, loginclass) from the getpeereid uid. Safe for concurrent
// reads after the one-time write at startup.
PerUserEnvPure::Config g_perUserAuthzCfg;

// 1.1.13: process-global jid->owner registry pointer. The instance is
// owned by daemon/main.cpp and outlives every request. nullptr disables
// the gate (dispatcher falls back to the 1.1.12 behavior — Allow for
// jid/name-scoped verbs). JidOwnerRegistry has its own internal mutex,
// so multiple dispatcher threads can read/write safely.
::JidOwnerRegistry *g_jidOwnerRegistry = nullptr;
// 1.1.43: interface->owner registry (set once at startup via
// setIfaceOwnerRegistry). nullptr = interface-named verbs stay host-wide.
::IfaceOwnerRegistry *g_ifaceOwnerRegistry = nullptr;

// 1.1.70: devfs ruleset -> the caller whose jail /dev it was filled for.
// Every apply_devfs_rules over the libnv socket records one — root's
// too, which the per-user gate does not judge — so while crated runs, a
// set nobody here claimed was not filled through it: devfsRulesetOwner
// judges such a set by its contents (sets from before a daemon restart,
// a root run without the socket, an operator's jail.conf). In memory
// only; devfs rulesets themselves vanish on reboot.
// 1.1.93: the table's rules live in DevfsClaimsPure (see its header);
// this file supplies the mutex, the live-mount probe and the delset.
std::mutex                g_devfsClaimsMu;
DevfsClaimsPure::Table    g_devfsClaims;
// 1.1.98: where the table is kept across crated restarts ("" = memory
// only, as before; set by loadDevfsClaims at start-up).
std::string               g_devfsClaimsPath;
// Live private rulesets one gated (per-user) uid may hold: one per jail
// it runs, so this is also a cap on how many numbers a tenant can keep
// from the others.
constexpr unsigned kMaxDevfsClaimsPerUid = 256;

// The claim holds while its devfs is still mounted where it was.
bool devfsMountLive(const std::string &path) {
  struct statfs sf;
  if (::statfs(path.c_str(), &sf) != 0) return false;
  return std::strcmp(sf.f_fstypename, "devfs") == 0 && path == sf.f_mntonname;
}

// 1.1.98: write the table out (caller holds g_devfsClaimsMu). Best-effort
// like the other registries: a failed write is logged, never fails a verb.
void persistDevfsClaimsLocked() {
  if (g_devfsClaimsPath.empty()) return;
  const std::string tmp = g_devfsClaimsPath + ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f.is_open()) {
      std::cerr << "privops: devfs claims: cannot write " << tmp << std::endl;
      return;
    }
    f << DevfsClaimsPure::serialize(g_devfsClaims);
    f.flush();
    if (!f.good()) {
      std::cerr << "privops: devfs claims: short write to " << tmp << std::endl;
      ::unlink(tmp.c_str());
      return;
    }
  }
  if (std::rename(tmp.c_str(), g_devfsClaimsPath.c_str()) != 0) {
    std::cerr << "privops: devfs claims: rename " << tmp << ": " << std::strerror(errno) << std::endl;
    ::unlink(tmp.c_str());
  }
}

// 1.1.98: delete sets crated filled whose jail is gone (caller holds the
// lock, so nobody claims a number between its release and its delset).
void deleteDevfsSetsLocked(const std::vector<unsigned> &sets) {
  for (unsigned n : sets) {
    try {
      Util::execCommand({CRATE_PATH_DEVFS, "rule", "-s", std::to_string(n), "delset"},
                        "privops devfs: delete a ruleset whose jail is gone");
    } catch (...) {}
  }
}

// An unclaimed set is free only while it holds no rules: a non-empty one
// belongs to a root run, an operator's jail.conf or a jail from before a
// daemon restart. A probe that fails counts as "in use" (fail closed).
bool devfsRulesetEmpty(unsigned ruleset) {
  try {
    auto out = Util::execCommandGetOutput(
        {CRATE_PATH_DEVFS, "rule", "-s", std::to_string(ruleset), "show"},
        "privops devfs ruleset probe");
    return out.find_first_not_of(" \t\r\n") == std::string::npos;
  } catch (...) {
    return false;
  }
}

// OwnerLookup::byDevfsRuleset (see PrivOpsAuthzPure::checkOwnedDevfsRuleset).
PrivOpsAuthzPure::Owner devfsRulesetOwner(unsigned ruleset) {
  {
    std::lock_guard<std::mutex> g(g_devfsClaimsMu);
    auto it = g_devfsClaims.find(ruleset);
    if (it != g_devfsClaims.end()) {
      if (devfsMountLive(it->second.mountPath)) return {true, it->second.uid};
      // That jail is gone, and anyone who refilled the number since did
      // it through here and would hold the claim: its leftovers are free
      // (the caller's handler deletes the set before filling it).
      // 1.1.98: delete them here too — if this caller does not go on to
      // fill the number, the set would otherwise read as root's (non-empty,
      // unclaimed) until reboot.
      deleteDevfsSetsLocked({ruleset});
      g_devfsClaims.erase(it);
      persistDevfsClaimsLocked();
      return {};
    }
  }
  if (devfsRulesetEmpty(ruleset)) return {};
  return {true, 0};
}

// Taken right after the gate allowed the call, under one lock, so two
// tenants racing for the same free number cannot both get it.
// 1.1.93: `unlimited` (a caller the gate does not judge — root) only
// lifts the per-uid cap; another uid's live jail's set is refused to
// root too (it used to be overwritten and delset).
DevfsClaimsPure::Reserve reserveDevfsRuleset(unsigned ruleset, uint32_t uid,
                                             const std::string &mountPath,
                                             bool unlimited,
                                             DevfsClaimsPure::Undo &undo) {
  std::lock_guard<std::mutex> g(g_devfsClaimsMu);
  auto r = DevfsClaimsPure::reserve(g_devfsClaims, ruleset, uid, mountPath, unlimited,
                                    kMaxDevfsClaimsPerUid, devfsMountLive, undo);
  if (r == DevfsClaimsPure::Reserve::Ok) persistDevfsClaimsLocked();   // 1.1.98
  return r;
}

// 1.1.93: after the handler. Failure: undo the reservation (a 400 no
// longer leaves a claim behind). Success: the mount now uses `ruleset`,
// so its earlier sets are released and deleted — under the lock, so
// nobody can re-claim a number between its release and its delset.
void settleDevfsRuleset(unsigned ruleset, uint32_t uid, const std::string &mountPath,
                        const DevfsClaimsPure::Undo &undo, bool ok) {
  std::lock_guard<std::mutex> g(g_devfsClaimsMu);
  if (!ok) {
    DevfsClaimsPure::rollback(g_devfsClaims, ruleset, uid, mountPath, undo);
    persistDevfsClaimsLocked();   // 1.1.98
    return;
  }
  deleteDevfsSetsLocked(DevfsClaimsPure::commit(g_devfsClaims, ruleset, mountPath));
  // 1.1.98: and the sets of jails that have ended since — a tenant has no
  // verb to delete its own, so this is where they go (every `crate run`
  // passes here).
  deleteDevfsSetsLocked(DevfsClaimsPure::sweepDead(g_devfsClaims, devfsMountLive));
  persistDevfsClaimsLocked();
}

// Update the jid->owner registry after a successful create_jail /
// destroy_jail dispatch. A create is credited to a caller with a uid:
// root's (uid 0 — root on the socket, the admin's HTTP) stays unknown.
// 1.1.143: a destroy is forgotten whoever sent it — root's left the
// tenant's entry until a lookup found it stale.
// Errors persisting the registry are logged but do NOT fail the verb:
// the jail is already up (or already gone), and losing the registry
// entry only weakens authz for *this* jail until the next restart's
// bootstrap. Fail-soft on bookkeeping is preferable to leaving an
// orphan jail because we couldn't write a tsv line.
void maybeUpdateJidOwnerRegistry(Verb v, uint32_t uid,
                                  const PrivOpsNvPure::FieldMap &m,
                                  int status, unsigned preDestroyJid) {
  if (!g_jidOwnerRegistry) return;
  if (status < 200 || status >= 300)  return;

  auto field = [&m](const char *key) -> std::string {
    auto it = m.find(key);
    return it == m.end() ? std::string() : it->second;
  };

  if (v == Verb::CreateJail) {
    if (uid == 0) return;
    std::string name = field("name");
    std::string path = field("path");
    if (name.empty()) return;          // validator already rejected this
    // jail(8) just assigned a jid; resolve it via libjail. If lookup
    // fails (race, deleted between create and lookup) skip the record —
    // the next destroy_jail will be a no-op-forget, which is harmless.
    auto j = JailQuery::getJailByName(name);
    if (!j) {
      std::cerr << "privops: created jail '" << name
                << "' vanished before jid lookup — registry not updated"
                << std::endl;
      return;
    }
    try {
      g_jidOwnerRegistry->recordCreate(static_cast<unsigned>(j->jid),
                                       uid, name, path);
    } catch (const std::exception &e) {
      std::cerr << "privops: jid_owner_registry recordCreate(" << name
                << "): " << e.what() << std::endl;
    }
  } else if (v == Verb::DestroyJail) {
    std::string name = field("name");
    if (name.empty()) return;
    try {
      // 1.1.36: forget by the jid resolved before the jail went away —
      // unambiguous even if two entries ever carried the same name.
      // Name fallback only when the pre-dispatch lookup found nothing.
      if (preDestroyJid == 0 || !g_jidOwnerRegistry->forgetByJid(preDestroyJid))
        g_jidOwnerRegistry->forgetByName(name);
    } catch (const std::exception &e) {
      std::cerr << "privops: jid_owner_registry forget(" << name
                << "): " << e.what() << std::endl;
    }
  }
}

// 1.1.43: interface->owner bookkeeping. create_epair records both
// halves for the peer uid (the reply body carries "a"/"b");
// teardown_iface forgets the pair. uid 0 (HTTP/admin) is not recorded —
// like jails, root-made epairs stay "unknown" and get the bootstrap
// Allow (they predate or sit outside the per-user model).
// 1.1.143: the pair is forgotten whoever tore it down. Root's
// teardown_iface (the admin's HTTP above all) left the tenant the owner
// of the name, and an epair made again under that number — root's —
// was the tenant's to configure.
void maybeUpdateIfaceOwnerRegistry(Verb v, uint32_t uid,
                                   const PrivOpsNvPure::FieldMap &m,
                                   const DispatchResult &result) {
  if (!g_ifaceOwnerRegistry) return;
  if (result.status < 200 || result.status >= 300) return;
  try {
    if (v == Verb::CreateEpair && uid > 0) {
      std::string a, b;
      if (PrivOpsWirePure::extractStringField(result.body, "a", a) == PrivOpsWirePure::kPresent &&
          PrivOpsWirePure::extractStringField(result.body, "b", b) == PrivOpsWirePure::kPresent)
        g_ifaceOwnerRegistry->recordEpair(a, b, uid);
    } else if (v == Verb::TeardownIface) {
      auto it = m.find("ifname");
      if (it != m.end() && !it->second.empty())
        g_ifaceOwnerRegistry->forgetPair(it->second);
    }
  } catch (const std::exception &e) {
    std::cerr << "privops: iface_owner_registry update after "
              << PrivOpsPure::verbName(v) << ": " << e.what() << std::endl;
  }
}

// 1.1.139: rctl(8) works only with kern.racct.enable=1, a boot-time
// tunable (a bool: one byte; FreeBSD 14 ships it 0). A kernel without
// RACCT has no such node.
bool racctEnabled() {
  unsigned char on[8] = {};
  size_t len = sizeof(on);
  if (::sysctlbyname("kern.racct.enable", on, &len, nullptr, 0) != 0) return false;
  for (size_t i = 0; i < len && i < sizeof(on); i++)
    if (on[i]) return true;
  return false;
}

// 1.1.139: the rules a jail name carries go (`rctl -r jail:<name>`). The
// kernel keeps a name's rules after its jail is gone and gives them to
// the next jail of that name — another tenant's among them. Only when
// there are some: none to remove is an error to rctl(8) (ESRCH).
void dropJailNameRules(const std::string &kernelName) {
  std::string subject = RetunePure::jailSubject(kernelName);
  if (subject.empty() || !racctEnabled()) return;
  try {
    auto rules = Util::execCommandGetOutput({CRATE_PATH_RCTL, "-n", subject}, "privops jail rules");
    if (rules.find_first_not_of(" \t\r\n") != std::string::npos)
      Util::execCommand({CRATE_PATH_RCTL, "-r", subject}, "privops jail rules");
  } catch (const std::exception &e) {
    std::cerr << "privops: removing the rules of " << subject << ": " << e.what() << std::endl;
  }
}

// 1.1.139: crated.conf rctl_umbrella on a per-user caller's new jail
// `name`, before the caller owns it (the jid registry records it after
// the dispatch): what the name carried goes, then a rule per cap. ""
// or what failed.
std::string capNewJail(const std::string &name) {
  std::string subject = RetunePure::jailSubject(name);
  if (subject.empty()) return "jail name '" + name + "' cannot carry an rctl rule";
  if (!racctEnabled())
    return "kern.racct.enable is 0 (a boot-time tunable): rctl(8) holds no rule, so "
           "crated.conf rctl_umbrella cannot cap the jail";
  dropJailNameRules(name);
  for (const auto &c : g_jailCaps) {
    try {
      Util::execCommand({CRATE_PATH_RCTL, "-a", RetunePure::capRule(subject, c)},
                        "privops rctl_umbrella cap");
    } catch (const std::exception &e) {
      return std::string("rctl_umbrella.") + c.key + ": " + e.what();
    }
  }
  return "";
}

// 1.1.140: crated.conf rootless.cpuset on a per-user caller's new jail
// `name`, before the caller owns it: the jail's root set, which every
// process that enters the jail and every child jail's root set is held
// to, and which the jail's own root cannot widen (kern_cpuset.c
// cpuset_modify refuses a jailed process its own jail's root set). ""
// or what failed.
std::string pinNewJail(const std::string &name) {
  auto j = JailQuery::getJailByName(name);
  if (!j) return "jail '" + name + "' is gone";
  try {
    Util::execCommand({CRATE_PATH_CPUSET, "-l", g_jailCpuList, "-j", std::to_string(j->jid)},
                      "privops rootless.cpuset");
  } catch (const std::exception &e) {
    return "rootless.cpuset " + g_jailCpuList + ": " + e.what();
  }
  return "";
}

// 1.1.139: clear_rctl from a per-user caller on a capped resource puts
// the cap back instead: the cap first (a deny rule replaces one of
// another amount), then each rule beside it — a throttle or sigkill rule
// the caller set — by its amount. No moment without the cap.
DispatchResult restoreJailCap(const PrivOpsPure::ClearRctlReq &r, const RetunePure::Cap &c) {
  std::string subject;
  if (auto err = jailRctlSubject(r.jid, subject)) return *err;
  try {
    Util::execCommand({CRATE_PATH_RCTL, "-a", RetunePure::capRule(subject, c)},
                      "privops clear_rctl (cap)");
    auto listing = Util::execCommandGetOutput(RetunePure::buildListArgv(subject, c.key),
                                              "privops clear_rctl (rules)");
    for (const auto &rule : RetunePure::rulesBesideCap(listing, subject, c))
      Util::execCommand({CRATE_PATH_RCTL, "-r", rule}, "privops clear_rctl");
  } catch (const std::exception &e) {
    return {500, PrivOpsWirePure::formatHandlerError("exec_failed", e.what())};
  }
  return {200, PrivOpsWirePure::formatClearRctlSuccess(r.jid, r.key)};
}

// 1.1.143: the steps around a verb's handler, for both transports — the
// privops socket (dispatchPrivOpFromMap) and the admin's HTTP
// (dispatchPrivOp). Up to 1.1.142 the HTTP path ran the handler alone:
// its apply_devfs_rules claimed no ruleset and could refill the one a
// tenant's live jail runs with, its destroy_jail left the jail's firewall
// lease and owner entry behind, its teardown_iface the epair's owner.
// What the steps carry from before the handler to after it:
struct AroundVerb {
  unsigned devfsRuleset = 0;        // 1.1.70: the set apply_devfs_rules refills
  std::string devfsMount;           // and the mount it is for (1.1.129: in the caller's view)
  bool devfsReserved = false;       // 1.1.93: claimed; settled after the handler
  DevfsClaimsPure::Undo devfsUndo;
  unsigned preDestroyJid = 0;       // 1.1.36: destroy_jail's jail, before it goes
};

// Before the gate: what apply_devfs_rules names.
void readDevfsTarget(Verb v, const PrivOpsNvPure::FieldMap &m, uint32_t uid, bool perUser,
                     AroundVerb &a) {
  if (v != Verb::ApplyDevfsRules) return;
  auto rs = m.find("ruleset");
  auto mp = m.find("mount_path");
  if (rs != m.end()) {
    try { a.devfsRuleset = static_cast<unsigned>(std::stoul(rs->second)); }
    catch (...) { a.devfsRuleset = 0; }   // -> outside the private range, denied
  }
  // 1.1.129: where the jail's devfs is — the caller's view
  if (mp != m.end()) a.devfsMount = inView(mp->second, uid, perUser);
}

// 1.1.70: a caller the gate does not judge (root, the admin's HTTP, or
// no per-user split) — the set is still claimed, so a tenant cannot take
// it over while this jail lives. 1.1.93: but a set another uid's live
// jail uses is refused here too — root's crate run steps to the next
// number instead of emptying it.
std::optional<DispatchResult> reserveUngated(Verb v, uint32_t uid, AroundVerb &a) {
  if (v != Verb::ApplyDevfsRules) return std::nullopt;
  auto rv = reserveDevfsRuleset(a.devfsRuleset, uid, a.devfsMount, /*unlimited=*/true, a.devfsUndo);
  if (rv != DevfsClaimsPure::Reserve::Ok)
    return DispatchResult{403, PrivOpsWirePure::formatHandlerError(
                                   "forbidden", PrivOpsAuthzPure::decisionReason(
                                       PrivOpsAuthzPure::Decision::DenyForeignDevfsRuleset))};
  a.devfsReserved = true;
  return std::nullopt;
}

// 1.1.36: destroy_jail forgets the registry entry by JID, resolved from
// the name BEFORE the jail is removed (the kernel name->jid mapping is
// gone afterwards). forgetByName stays as the fallback for a jail that
// vanished between this lookup and the handler.
unsigned destroyJidOf(Verb v, const PrivOpsNvPure::FieldMap &m) {
  if (v != Verb::DestroyJail) return 0;
  auto it = m.find("name");
  if (it == m.end() || it->second.empty()) return 0;
  if (auto j = JailQuery::getJailByName(it->second); j && j->jid > 0)
    return static_cast<unsigned>(j->jid);
  return 0;
}

// After the handler.
void afterVerb(Verb v, bool rootlessPerUser, uint32_t uid, const PrivOpsNvPure::FieldMap &m,
               const DispatchResult &result, const AroundVerb &a) {
  if (a.devfsReserved)   // 1.1.93
    settleDevfsRuleset(a.devfsRuleset, uid, a.devfsMount, a.devfsUndo,
                       result.status >= 200 && result.status < 300);
  maybeWritePerUserAudit(rootlessPerUser, uid, v, result.status);
  maybeUpdateJidOwnerRegistry(v, uid, m, result.status, a.preDestroyJid);
  maybeUpdateIfaceOwnerRegistry(v, uid, m, result);
  maybeReleaseFwLease(v, result.status, a.preDestroyJid);   // 1.1.57
  maybeForgetThrottle(v, m, a.preDestroyJid);               // 1.1.161
}

} // anon

// 1.1.98: see privops_handlers.h.
size_t loadDevfsClaims(const std::string &path) {
  std::lock_guard<std::mutex> g(g_devfsClaimsMu);
  g_devfsClaimsPath = path;
  std::ifstream f(path, std::ios::binary);
  if (f.is_open()) {
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    g_devfsClaims = DevfsClaimsPure::parse(text);
  }
  auto dead = DevfsClaimsPure::sweepDead(g_devfsClaims, devfsMountLive);
  deleteDevfsSetsLocked(dead);
  persistDevfsClaimsLocked();
  return dead.size();
}

DispatchResult dispatchPrivOp(Verb v, const std::string &body,
                              bool rootlessPerUser, uint32_t operatorUid) {
  // 1.1.143: the steps the privops socket runs around a verb, here too.
  // No gate on this path (the admin's, uid 0): apply_devfs_rules claims
  // its set as root's does on the socket.
  const PrivOpsNvPure::FieldMap m = PrivOpsWirePure::fieldsAroundVerb(body);
  AroundVerb a;
  readDevfsTarget(v, m, operatorUid, rootlessPerUser && operatorUid > 0, a);
  if (auto refused = reserveUngated(v, operatorUid, a)) return *refused;
  a.preDestroyJid = destroyJidOf(v, m);

  DispatchResult result = [&]() -> DispatchResult {
  switch (v) {
    case Verb::SetRctl: {
      PrivOpsPure::SetRctlReq r;
      if (auto e = PrivOpsWirePure::parseSetRctl(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetRctl(r);
    }
    case Verb::ClearRctl: {
      PrivOpsPure::ClearRctlReq r;
      if (auto e = PrivOpsWirePure::parseClearRctl(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateClearRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleClearRctl(r);
    }
    case Verb::AttachZfs: {
      PrivOpsPure::AttachZfsReq r;
      if (auto e = PrivOpsWirePure::parseAttachZfs(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAttachZfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAttachZfs(r);
    }
    case Verb::DetachZfs: {
      PrivOpsPure::DetachZfsReq r;
      if (auto e = PrivOpsWirePure::parseDetachZfs(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDetachZfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDetachZfs(r);
    }
    case Verb::MountNullfs: {
      PrivOpsPure::MountNullfsReq r;
      if (auto e = PrivOpsWirePure::parseMountNullfs(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateMountNullfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleMountNullfs(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.126
    }
    case Verb::UnmountNullfs: {
      PrivOpsPure::UnmountNullfsReq r;
      if (auto e = PrivOpsWirePure::parseUnmountNullfs(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateUnmountNullfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleUnmountNullfs(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.126
    }
    case Verb::ConfigureIface: {
      PrivOpsPure::ConfigureIfaceReq r;
      if (auto e = PrivOpsWirePure::parseConfigureIface(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateConfigureIface(r, rootlessPerUser && operatorUid > 0); !e.empty())   // 1.1.135
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleConfigureIface(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.123
    }
    case Verb::TeardownIface: {
      PrivOpsPure::TeardownIfaceReq r;
      if (auto e = PrivOpsWirePure::parseTeardownIface(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateTeardownIface(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleTeardownIface(r);
    }
    case Verb::AddPfRule: {
      PrivOpsPure::AddPfRuleReq r;
      if (auto e = PrivOpsWirePure::parseAddPfRule(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAddPfRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAddPfRule(r);
    }
    case Verb::RemovePfRule: {
      PrivOpsPure::RemovePfRuleReq r;
      if (auto e = PrivOpsWirePure::parseRemovePfRule(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateRemovePfRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleRemovePfRule(r);
    }
    case Verb::AddIpfwRule: {
      PrivOpsPure::AddIpfwRuleReq r;
      if (auto e = PrivOpsWirePure::parseAddIpfwRule(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAddIpfwRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAddIpfwRule(r);
    }
    case Verb::RemoveIpfwRule: {
      PrivOpsPure::RemoveIpfwRuleReq r;
      if (auto e = PrivOpsWirePure::parseRemoveIpfwRule(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateRemoveIpfwRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleRemoveIpfwRule(r);
    }
    case Verb::CreateJail: {
      PrivOpsPure::CreateJailReq r;
      if (auto e = PrivOpsWirePure::parseCreateJail(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateCreateJail(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleCreateJail(r);
    }
    case Verb::DestroyJail: {
      PrivOpsPure::DestroyJailReq r;
      if (auto e = PrivOpsWirePure::parseDestroyJail(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDestroyJail(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDestroyJail(r);
    }
    case Verb::SetIfaceUp: {
      PrivOpsPure::SetIfaceUpReq r;
      if (auto e = PrivOpsWirePure::parseSetIfaceUp(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetIfaceUp(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetIfaceUp(r);
    }
    case Verb::DisableIfaceOffload: {
      PrivOpsPure::DisableIfaceOffloadReq r;
      if (auto e = PrivOpsWirePure::parseDisableIfaceOffload(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDisableIfaceOffload(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDisableIfaceOffload(r);
    }
    case Verb::BridgeAddMember: {
      PrivOpsPure::BridgeAddMemberReq r;
      if (auto e = PrivOpsWirePure::parseBridgeAddMember(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateBridgeAddMember(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleBridgeAddMember(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.123
    }
    case Verb::BridgeDelMember: {
      PrivOpsPure::BridgeDelMemberReq r;
      if (auto e = PrivOpsWirePure::parseBridgeDelMember(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateBridgeDelMember(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleBridgeDelMember(r, false);   // 1.1.128: the HTTP path is admin
    }
    case Verb::SetIfaceInetAddr: {
      PrivOpsPure::SetIfaceInetAddrReq r;
      if (auto e = PrivOpsWirePure::parseSetIfaceInetAddr(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetIfaceInetAddr(r, rootlessPerUser && operatorUid > 0);
          !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetIfaceInetAddr(r);
    }
    case Verb::EnsureUserRoot:
      // HTTP transport: no peer uid (operatorUid is 0 here).
      return handleEnsureUserRoot(operatorUid);
    case Verb::CreateEpair: {
      PrivOpsPure::CreateEpairReq r;
      if (auto e = PrivOpsWirePure::parseCreateEpair(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateCreateEpair(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleCreateEpair(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.124
    }
    case Verb::SetLoginclassRctl: {
      PrivOpsPure::SetLoginclassRctlReq r;
      if (auto e = PrivOpsWirePure::parseSetLoginclassRctl(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetLoginclassRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetLoginclassRctl(r);
    }
    case Verb::ClearLoginclassRctl: {
      PrivOpsPure::ClearLoginclassRctlReq r;
      if (auto e = PrivOpsWirePure::parseClearLoginclassRctl(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateClearLoginclassRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleClearLoginclassRctl(r);
    }
    case Verb::ReclaimIfaceFromVnet: {
      PrivOpsPure::ReclaimIfaceFromVnetReq r;
      if (auto e = PrivOpsWirePure::parseReclaimIfaceFromVnet(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateReclaimIfaceFromVnet(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleReclaimIfaceFromVnet(r);
    }
    case Verb::FlushPfAnchor: {
      PrivOpsPure::FlushPfAnchorReq r;
      if (auto e = PrivOpsWirePure::parseFlushPfAnchor(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateFlushPfAnchor(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleFlushPfAnchor(r);
    }
    case Verb::QueryJailRctl: {
      PrivOpsPure::QueryJailRctlReq r;
      if (auto e = PrivOpsWirePure::parseQueryJailRctl(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateQueryJailRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleQueryJailRctl(r);
    }
    case Verb::ConfigureIpfwNat: {
      PrivOpsPure::ConfigureIpfwNatReq r;
      if (auto e = PrivOpsWirePure::parseConfigureIpfwNat(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateConfigureIpfwNat(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleConfigureIpfwNat(r);
    }
    case Verb::SetJailCpuset: {
      PrivOpsPure::SetJailCpusetReq r;
      if (auto e = PrivOpsWirePure::parseSetJailCpuset(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetJailCpuset(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetJailCpuset(r);
    }
    case Verb::ApplyDevfsRuleset: {
      PrivOpsPure::ApplyDevfsRulesetReq r;
      if (auto e = PrivOpsWirePure::parseApplyDevfsRuleset(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateApplyDevfsRuleset(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleApplyDevfsRuleset(r);
    }
    case Verb::AddDevfsUnhideRule: {
      PrivOpsPure::AddDevfsUnhideRuleReq r;
      if (auto e = PrivOpsWirePure::parseAddDevfsUnhideRule(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAddDevfsUnhideRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAddDevfsUnhideRule(r);
    }
    case Verb::ApplyDevfsRules: {   // 1.1.62
      PrivOpsPure::ApplyDevfsRulesReq r;
      if (auto e = PrivOpsWirePure::parseApplyDevfsRules(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateApplyDevfsRules(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleApplyDevfsRules(r);
    }
    case Verb::MountTmpfs: {   // 1.1.63
      PrivOpsPure::MountTmpfsReq r;
      if (auto e = PrivOpsWirePure::parseMountTmpfs(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateMountTmpfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleMountTmpfs(r);
    }
    case Verb::MountDevfs: {   // 1.1.76
      PrivOpsPure::MountDevfsReq r;
      if (auto e = PrivOpsWirePure::parseMountDevfs(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateMountDevfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleMountDevfs(r);
    }
    case Verb::SignalJail: {
      PrivOpsPure::SignalJailReq r;
      if (auto e = PrivOpsWirePure::parseSignalJail(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSignalJail(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSignalJail(r);
    }
    case Verb::ExecInJail:
      // 1.1.40: needs descriptor passing — libnv transport only.
      return {400, PrivOpsWirePure::formatHandlerError(
                    "transport_unsupported",
                    "exec_in_jail is only available over the libnv privops socket")};
    case Verb::SetIfaceMac: {
      PrivOpsPure::SetIfaceMacReq r;
      if (auto e = PrivOpsWirePure::parseSetIfaceMac(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      const bool perUser = rootlessPerUser && operatorUid > 0;   // 1.1.133
      if (auto e = PrivOpsPure::validateSetIfaceMac(r, perUser); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetIfaceMac(r, perUser);
    }
    case Verb::DeleteIpfwNat: {
      PrivOpsPure::DeleteIpfwNatReq r;
      if (auto e = PrivOpsWirePure::parseDeleteIpfwNat(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDeleteIpfwNat(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDeleteIpfwNat(r);
    }
    case Verb::CreateBridge: {
      PrivOpsPure::CreateBridgeReq r;
      if (auto e = PrivOpsWirePure::parseCreateBridge(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateCreateBridge(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleCreateBridge(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.123
    }
    case Verb::SetJailFw: {   // 1.1.121 (admin HTTP: host-wide)
      PrivOpsPure::SetJailFwReq r;
      if (auto e = PrivOpsWirePure::parseSetJailFw(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetJailFw(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetJailFw(r, operatorUid, rootlessPerUser && operatorUid > 0);
    }
    case Verb::SetJailPf: {   // 1.1.122 (admin HTTP: host-wide)
      PrivOpsPure::SetJailPfReq r;
      if (auto e = PrivOpsWirePure::parseSetJailPf(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetJailPf(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetJailPf(r, operatorUid, rootlessPerUser && operatorUid > 0);
    }
    case Verb::AcquireFwLease: {   // 1.1.57
      PrivOpsPure::AcquireFwLeaseReq r;
      if (auto e = PrivOpsWirePure::parseAcquireFwLease(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAcquireFwLease(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAcquireFwLease(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.124
    }
    case Verb::ReleaseFwLease: {
      PrivOpsPure::ReleaseFwLeaseReq r;
      if (auto e = PrivOpsWirePure::parseReleaseFwLease(body, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateReleaseFwLease(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleReleaseFwLease(r);
    }
    default:
      return PrivOpsWirePure::parseValidateAndDispatch(v, body);
  }
  }();
  // 0.9.13: the per-user audit tail (a no-op for uid 0 / rootless off);
  // 1.1.143: and the rest of the steps after a handler
  afterVerb(v, rootlessPerUser, operatorUid, m, result, a);
  return result;
}

// --- dispatchPrivOpFromMap (0.9.14, libnv transport) ---

DispatchResult dispatchPrivOpFromMap(const PrivOpsNvPure::FieldMap &m,
                                     bool rootlessPerUser,
                                     uint32_t operatorUid,
                                     const ExecIo *io,
                                     int *procDescOut) {
  Verb v = PrivOpsNvPure::extractVerb(m);
  if (procDescOut) *procDescOut = -1;

  // 1.1.70: apply_devfs_rules names the ruleset it deletes and refills.
  // 1.1.143: the steps around the handler are the HTTP path's too.
  AroundVerb a;
  // 1.1.96: a per-user caller's 5xx text is redacted to its own paths.
  bool redactErrors = false;
  std::vector<std::string> redactKeep;
  readDevfsTarget(v, m, operatorUid, rootlessPerUser && operatorUid > 0, a);

  // 1.1.12 + 1.1.13: authorize-before-dispatch. The libnv transport
  // carries a real peer uid (getpeereid); when rootless per-user is on,
  // every verb that has a robust ownership signal in the request is
  // gated:
  //   - dataset (attach_zfs/detach_zfs) — outside the caller's ZFS
  //     prefix -> 403 (1.1.12)
  //   - loginclass (set_loginclass_rctl/clear_loginclass_rctl) — not
  //     the caller's crate-<uid> umbrella -> 403 (1.1.12)
  //   - jid (set_rctl/clear_rctl/set_jail_cpuset/query_jail_rctl/
  //     signal_jail) — owned by a different uid in the registry
  //     -> 403 (1.1.13)
  //   - jail name (destroy_jail) — owned by a different uid in the
  //     registry -> 403 (1.1.13)
  // Unknown jid/name in the registry (no entry) is allowed: that
  // covers jails created before 1.1.13. The HTTP path (uid==0,
  // admin-only) skips the gate by design and stays host-wide.
  if (rootlessPerUser && operatorUid > 0) {
    // 1.1.86: fail closed when the per-user environment does not compose
    // (e.g. a uid out of range) — an empty env has empty prefixes, which
    // would open every path/dataset/source gate.
    PerUserEnvPure::Result composed =
        PerUserEnvPure::composeForUid(g_perUserAuthzCfg, operatorUid);
    if (!composed.error.empty())
      return {403, PrivOpsWirePure::formatHandlerError(
                     "forbidden", "per-user environment error: " + composed.error)};
    PerUserEnvPure::Env env = composed.env;
    // 1.1.86: the caller's home, for the mount_nullfs source allow-list.
    if (struct passwd *pw = ::getpwuid((uid_t)operatorUid)) {
      if (pw->pw_dir && pw->pw_dir[0] == '/') env.homePrefix = pw->pw_dir;
    }
    redactErrors = true;   // 1.1.96
    redactKeep = {env.pathPrefix, env.homePrefix,
                  RuntimePathsPure::perUserView(operatorUid)};   // 1.1.129: its own view
    for (const auto &p : env.shareSourcePrefixes) redactKeep.push_back(p);
    auto field = [&m](const char *key) -> std::string {
      auto it = m.find(key);
      return it == m.end() ? std::string() : it->second;
    };
    PrivOpsAuthzPure::Request req;
    req.dataset    = field("dataset");
    req.loginclass = field("loginclass");
    req.jailName   = field("name");
    {
      // jid arrives as a decimal string in the libnv FieldMap; parse
      // defensively. The downstream validator will catch a missing
      // or out-of-range jid for the actual verb call — here we just
      // need a number to look up in the registry (0 = "not set" =
      // no jid-scoped gate fires).
      auto jidStr = field("jid");
      if (!jidStr.empty()) {
        try { req.jid = static_cast<unsigned>(std::stoul(jidStr)); }
        catch (...) { req.jid = 0; }
      }
    }
    // 1.1.14: path-scoped verbs. The field name differs per verb —
    // mount/unmount nullfs use "target" (the mount destination, which
    // must lie under an owned jail); devfs verbs use "mount_path"
    // (the jail's /dev mount). Empty for verbs that don't carry a
    // path arg — checkOwnedPath then short-circuits to Allow.
    switch (v) {
      case Verb::MountNullfs:
        req.path   = field("target");
        req.source = field("source");   // 1.1.17: gate the source end too
        break;
      case Verb::UnmountNullfs:        req.path = field("target");     break;
      case Verb::MountTmpfs:           req.path = field("target");     break;   // 1.1.63
      case Verb::MountDevfs:           req.path = field("target");     break;   // 1.1.76
      case Verb::ApplyDevfsRuleset:
      case Verb::AddDevfsUnhideRule:
      case Verb::ApplyDevfsRules:      req.path = field("mount_path"); break;   // 1.1.62
      // 1.1.15: create_jail's path argument is checked against the
      // caller's per-user path prefix (env.pathPrefix); not a registry
      // lookup (the jail doesn't exist yet).
      case Verb::CreateJail:           req.path = field("path");       break;
      // 1.1.17: reclaim_iface_from_vnet names its jail in "jail_name"
      // (not "name"); it's gated by checkOwnedName like destroy_jail.
      case Verb::ReclaimIfaceFromVnet: req.jailName = field("jail_name"); break;
      // 1.1.36: pf anchor verbs carry "crate/<jail name>" in "anchor".
      case Verb::AddPfRule:
      case Verb::RemovePfRule:
      case Verb::FlushPfAnchor:        req.anchor = field("anchor");     break;
      // 1.1.43: interface-named verbs — the interface acted on by name.
      case Verb::ConfigureIface:
      case Verb::TeardownIface:
      case Verb::SetIfaceUp:
      case Verb::DisableIfaceOffload:
      case Verb::SetIfaceInetAddr:
      case Verb::SetIfaceMac:          req.ifname = field("ifname");     break;
      case Verb::BridgeAddMember:
      case Verb::BridgeDelMember:      req.ifname = field("member");     break;
      case Verb::SetJailFw:            req.ifname = field("epair");      break;   // 1.1.121
      case Verb::SetJailPf: {   // 1.1.122: the NAT-mode epair and the policy's halves
        PrivOpsPure::splitPfList(field("ifaces"), req.ifnames);
        if (!field("nat66_epair").empty()) req.ifnames.push_back(field("nat66_epair"));
        break;
      }
      default:                                                          break;
    }
    // reclaim_iface_from_vnet carries both a jail name and an ifname.
    if (v == Verb::ReclaimIfaceFromVnet) req.ifname = field("ifname");
    req.devfsRuleset = a.devfsRuleset;   // 1.1.70
    PrivOpsAuthzPure::OwnerLookup lookup = g_jidOwnerRegistry
        ? g_jidOwnerRegistry->makeLookup()
        : PrivOpsAuthzPure::nullLookup();
    if (g_ifaceOwnerRegistry) {
      auto *ir = g_ifaceOwnerRegistry;
      lookup.byIface = [ir](const std::string &ifname) { return ir->lookup(ifname); };
    }
    lookup.byDevfsRuleset = devfsRulesetOwner;   // 1.1.70
    PrivOpsAuthzPure::Decision dec =
        PrivOpsAuthzPure::authorize(v, req, env, lookup);
    if (dec == PrivOpsAuthzPure::Decision::Allow && v == Verb::ApplyDevfsRules) {
      auto rv = reserveDevfsRuleset(a.devfsRuleset, operatorUid, a.devfsMount,
                                    /*unlimited=*/false, a.devfsUndo);
      if (rv == DevfsClaimsPure::Reserve::Taken)
        dec = PrivOpsAuthzPure::Decision::DenyForeignDevfsRuleset;   // lost a race
      else if (rv == DevfsClaimsPure::Reserve::QuotaExceeded)
        // 1.1.93: no "devfs ruleset" in the text — crate(1) steps to the
        // next number on that phrase, which would not help here.
        return {403, PrivOpsWirePure::formatHandlerError(
                         "forbidden", "devfs: this user already holds " +
                         std::to_string(kMaxDevfsClaimsPerUid) +
                         " live private rulesets")};
      else
        a.devfsReserved = true;
    }
    if (dec != PrivOpsAuthzPure::Decision::Allow) {
      return {403, PrivOpsWirePure::formatHandlerError(
                       "forbidden", PrivOpsAuthzPure::decisionReason(dec))};
    }
  } else if (auto refused = reserveUngated(v, operatorUid, a)) {   // 1.1.70, 1.1.93
    return *refused;
  }

  a.preDestroyJid = destroyJidOf(v, m);   // 1.1.36

  DispatchResult result = [&]() -> DispatchResult {
  switch (v) {
    case Verb::SetRctl: {
      PrivOpsPure::SetRctlReq r;
      if (auto e = PrivOpsNvPure::parseSetRctl(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      // 1.1.139: a per-user caller's jail is capped (crated.conf
      // rctl_umbrella): not above the cap — a deny rule of the caller's
      // would replace it. The amount goes to rctl(8) in digits, as it
      // was held to the cap.
      if (rootlessPerUser && operatorUid > 0 && RetunePure::findCap(g_jailCaps, r.key)) {
        if (auto e = RetunePure::capRefusal(g_jailCaps, r.key, r.rawValue); !e.empty())
          return {403, PrivOpsWirePure::formatHandlerError("forbidden", e)};
        unsigned long long amount = 0;
        RetunePure::rctlAmount(r.rawValue, amount);
        r.rawValue = std::to_string(amount);
      }
      return handleSetRctl(r);
    }
    case Verb::ClearRctl: {
      PrivOpsPure::ClearRctlReq r;
      if (auto e = PrivOpsNvPure::parseClearRctl(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateClearRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      // 1.1.139: and clearing a capped resource puts the cap back
      if (rootlessPerUser && operatorUid > 0)
        if (const RetunePure::Cap *c = RetunePure::findCap(g_jailCaps, r.key))
          return restoreJailCap(r, *c);
      return handleClearRctl(r);
    }
    case Verb::AttachZfs: {
      PrivOpsPure::AttachZfsReq r;
      if (auto e = PrivOpsNvPure::parseAttachZfs(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAttachZfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAttachZfs(r);
    }
    case Verb::DetachZfs: {
      PrivOpsPure::DetachZfsReq r;
      if (auto e = PrivOpsNvPure::parseDetachZfs(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDetachZfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDetachZfs(r);
    }
    case Verb::MountNullfs: {
      PrivOpsPure::MountNullfsReq r;
      if (auto e = PrivOpsNvPure::parseMountNullfs(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateMountNullfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      if (rootlessPerUser && operatorUid > 0)   // 1.1.129: where its mounts show
        if (auto e = ensurePerUserView(operatorUid); !e.empty())
          return {409, PrivOpsWirePure::formatHandlerError("no_view", e)};
      std::unique_lock<std::mutex> quotaLock(g_quotaMutex, std::defer_lock);
      if (rootlessPerUser && operatorUid > 0)   // 1.1.138: rootless.quotas.nullfs_mounts
        if (auto refused = perUserMountRefusal(operatorUid, r.target, "nullfs", "nullfs mounts",
                                               "nullfs_mounts", g_quotaNullfsMounts, quotaLock))
          return *refused;
      return handleMountNullfs(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.126, 1.1.129: mirrors
    }
    case Verb::UnmountNullfs: {
      PrivOpsPure::UnmountNullfsReq r;
      if (auto e = PrivOpsNvPure::parseUnmountNullfs(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateUnmountNullfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleUnmountNullfs(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.126, 1.1.129: maps
    }
    case Verb::ConfigureIface: {
      PrivOpsPure::ConfigureIfaceReq r;
      if (auto e = PrivOpsNvPure::parseConfigureIface(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateConfigureIface(r, rootlessPerUser && operatorUid > 0); !e.empty())   // 1.1.135
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleConfigureIface(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.123
    }
    case Verb::TeardownIface: {
      PrivOpsPure::TeardownIfaceReq r;
      if (auto e = PrivOpsNvPure::parseTeardownIface(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateTeardownIface(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleTeardownIface(r);
    }
    case Verb::AddPfRule: {
      PrivOpsPure::AddPfRuleReq r;
      if (auto e = PrivOpsNvPure::parseAddPfRule(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAddPfRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAddPfRule(r);
    }
    case Verb::RemovePfRule: {
      PrivOpsPure::RemovePfRuleReq r;
      if (auto e = PrivOpsNvPure::parseRemovePfRule(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateRemovePfRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleRemovePfRule(r);
    }
    case Verb::AddIpfwRule: {
      PrivOpsPure::AddIpfwRuleReq r;
      if (auto e = PrivOpsNvPure::parseAddIpfwRule(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAddIpfwRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAddIpfwRule(r);
    }
    case Verb::RemoveIpfwRule: {
      PrivOpsPure::RemoveIpfwRuleReq r;
      if (auto e = PrivOpsNvPure::parseRemoveIpfwRule(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateRemoveIpfwRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleRemoveIpfwRule(r);
    }
    case Verb::CreateJail: {
      PrivOpsPure::CreateJailReq r;
      if (auto e = PrivOpsNvPure::parseCreateJail(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      // 1.1.86: a per-user caller gets the narrowed parameter whitelist
      // (no allow.mount*, no enforce_statfs=0).
      if (auto e = PrivOpsPure::validateCreateJail(r, rootlessPerUser && operatorUid > 0);
          !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      // 1.1.139: crated.conf rctl_umbrella caps a per-user caller's jail,
      // so it has no children: a process that enters a child jail is held
      // by the child's rules only (kern_rctl.c rctl_proc_ucred_changed
      // links its own jail's). And a cap needs racct.
      const bool capped = rootlessPerUser && operatorUid > 0 && !g_jailCaps.empty();
      if (capped) {
        if (unsigned long n = PrivOpsPure::childrenMaxOf(r.parameters); n > 0)
          return {403, PrivOpsWirePure::formatHandlerError(
                         "forbidden", "children.max=" + std::to_string(n) +
                         ": crated.conf rctl_umbrella caps this jail, and a process in a "
                         "child jail is held by none of its parent's rctl rules")};
        if (!racctEnabled())
          return {409, PrivOpsWirePure::formatHandlerError(
                         "no_racct", "crated.conf rctl_umbrella caps a per-user caller's jail, "
                         "and kern.racct.enable is 0 (a boot-time tunable): rctl(8) holds no rule")};
      }
      // 1.1.126: a per-user caller's jail is created on its nosuid root
      // only (whether or not it asked ensure_user_root first)
      if (rootlessPerUser && operatorUid > 0)
        if (auto e = ensurePerUserRootNosuid(operatorUid); !e.empty())
          return {409, PrivOpsWirePure::formatHandlerError("not_nosuid", e)};
      // 1.1.129: and it runs from the root-only view of that root
      std::unique_lock<std::mutex> quotaLock(g_quotaMutex, std::defer_lock);
      if (rootlessPerUser && operatorUid > 0) {
        if (auto e = ensurePerUserView(operatorUid); !e.empty())
          return {409, PrivOpsWirePure::formatHandlerError("no_view", e)};
        r.path = inView(r.path, operatorUid, true);
        // 1.1.138 (TODO §1): rootless.quotas.jails — its live jails, by
        // their paths, counted and created under one lock
        quotaLock.lock();
        if (auto refused = quotaRefusal("jails", "jails", perUserJailsHeldNow(operatorUid),
                                        g_quotaJails, operatorUid))
          return *refused;
      }
      DispatchResult created = handleCreateJail(r);
      // 1.1.139: the name's old rules go, the caps come, before the
      // caller owns the jail (the jid registry records it after the
      // dispatch). No cap, no jail.
      // 1.1.140: and crated.conf rootless.cpuset pins it. No pin, no jail.
      if (rootlessPerUser && operatorUid > 0 && created.status >= 200 && created.status < 300) {
        std::string code, why;
        if (!capped) dropJailNameRules(r.name);
        else if (auto e = capNewJail(r.name); !e.empty()) code = "cap_failed", why = e;
        if (code.empty() && !g_jailCpus.empty())
          if (auto e = pinNewJail(r.name); !e.empty()) code = "cpuset_failed", why = e;
        if (!code.empty()) {
          PrivOpsPure::DestroyJailReq gone;
          gone.name = r.name;
          gone.force = true;
          DispatchResult d = handleDestroyJail(gone);
          if (d.status < 200 || d.status >= 300)
            std::cerr << "privops: uid " << operatorUid << " jail " << r.name << " ("
                      << code << ") stayed: " << d.body << std::endl;
          return {500, PrivOpsWirePure::formatHandlerError(code, why)};
        }
      }
      return created;
    }
    case Verb::DestroyJail: {
      PrivOpsPure::DestroyJailReq r;
      if (auto e = PrivOpsNvPure::parseDestroyJail(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDestroyJail(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      // 1.1.137: a per-user caller's epairs in that jail go first. A
      // numeric name is the jid (the gate reads it so, 1.1.72, and the
      // kernel lets no jail have another number for a name): crate(1)'s
      // own teardown sends one (removeJail), which preDestroyJid, a
      // lookup by name, does not resolve.
      std::string kernelName;   // 1.1.139: the name its rctl rules are on
      if (rootlessPerUser && operatorUid > 0) {
        unsigned long long jid = a.preDestroyJid;
        if (jid == 0 && PrivOpsPure::allDigitsName(r.name))
          for (char c : r.name)
            if (jid <= 0x7fffffffull) jid = jid * 10 + (unsigned)(c - '0');
        if (jid > 0 && jid <= 0x7fffffffull) {
          destroyEpairsInJail((unsigned)jid, operatorUid);
          if (auto j = JailQuery::getJailByJid((int)jid)) kernelName = j->name;
        }
        if (kernelName.empty() && !PrivOpsPure::allDigitsName(r.name)) kernelName = r.name;
      }
      DispatchResult destroyed = handleDestroyJail(r);
      // 1.1.139: and they go with it — the kernel would give them to the
      // next jail of that name
      if (!kernelName.empty() && destroyed.status >= 200 && destroyed.status < 300)
        dropJailNameRules(kernelName);
      return destroyed;
    }
    case Verb::SetIfaceUp: {
      PrivOpsPure::SetIfaceUpReq r;
      if (auto e = PrivOpsNvPure::parseSetIfaceUp(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetIfaceUp(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetIfaceUp(r);
    }
    case Verb::DisableIfaceOffload: {
      PrivOpsPure::DisableIfaceOffloadReq r;
      if (auto e = PrivOpsNvPure::parseDisableIfaceOffload(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDisableIfaceOffload(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDisableIfaceOffload(r);
    }
    case Verb::BridgeAddMember: {
      PrivOpsPure::BridgeAddMemberReq r;
      if (auto e = PrivOpsNvPure::parseBridgeAddMember(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateBridgeAddMember(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleBridgeAddMember(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.123
    }
    case Verb::BridgeDelMember: {
      PrivOpsPure::BridgeDelMemberReq r;
      if (auto e = PrivOpsNvPure::parseBridgeDelMember(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateBridgeDelMember(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleBridgeDelMember(r, rootlessPerUser && operatorUid > 0);   // 1.1.128
    }
    case Verb::SetIfaceInetAddr: {
      PrivOpsPure::SetIfaceInetAddrReq r;
      if (auto e = PrivOpsNvPure::parseSetIfaceInetAddr(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetIfaceInetAddr(r, rootlessPerUser && operatorUid > 0);
          !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetIfaceInetAddr(r);
    }
    case Verb::EnsureUserRoot:
      return handleEnsureUserRoot(operatorUid);
    case Verb::CreateEpair: {
      PrivOpsPure::CreateEpairReq r;
      if (auto e = PrivOpsNvPure::parseCreateEpair(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateCreateEpair(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleCreateEpair(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.124
    }
    case Verb::SetLoginclassRctl: {
      PrivOpsPure::SetLoginclassRctlReq r;
      if (auto e = PrivOpsNvPure::parseSetLoginclassRctl(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetLoginclassRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetLoginclassRctl(r);
    }
    case Verb::ClearLoginclassRctl: {
      PrivOpsPure::ClearLoginclassRctlReq r;
      if (auto e = PrivOpsNvPure::parseClearLoginclassRctl(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateClearLoginclassRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleClearLoginclassRctl(r);
    }
    case Verb::ReclaimIfaceFromVnet: {
      PrivOpsPure::ReclaimIfaceFromVnetReq r;
      if (auto e = PrivOpsNvPure::parseReclaimIfaceFromVnet(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateReclaimIfaceFromVnet(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleReclaimIfaceFromVnet(r);
    }
    case Verb::FlushPfAnchor: {
      PrivOpsPure::FlushPfAnchorReq r;
      if (auto e = PrivOpsNvPure::parseFlushPfAnchor(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateFlushPfAnchor(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleFlushPfAnchor(r);
    }
    case Verb::QueryJailRctl: {
      PrivOpsPure::QueryJailRctlReq r;
      if (auto e = PrivOpsNvPure::parseQueryJailRctl(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateQueryJailRctl(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleQueryJailRctl(r);
    }
    case Verb::ConfigureIpfwNat: {
      PrivOpsPure::ConfigureIpfwNatReq r;
      if (auto e = PrivOpsNvPure::parseConfigureIpfwNat(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateConfigureIpfwNat(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleConfigureIpfwNat(r);
    }
    case Verb::SetJailCpuset: {
      PrivOpsPure::SetJailCpusetReq r;
      if (auto e = PrivOpsNvPure::parseSetJailCpuset(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetJailCpuset(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      // 1.1.140: crated.conf rootless.cpuset — a per-user caller's jail
      // stays on those CPUs. Its list is read here, and cpuset(1) gets it
      // as read (cpuset(1) takes lists this does not, and an empty entry
      // or a range that runs down means other CPUs to it).
      if (rootlessPerUser && operatorUid > 0 && !g_jailCpus.empty()) {
        std::set<unsigned> asked;
        if (auto e = PrivOpsPure::parseCpuList(r.cpuset, asked); !e.empty())
          return {400, PrivOpsWirePure::formatValidateError(e)};
        if (auto e = PrivOpsPure::cpusetRefusal(asked, g_jailCpus); !e.empty())
          return {403, PrivOpsWirePure::formatHandlerError("forbidden", e)};
        r.cpuset = PrivOpsPure::formatCpuList(asked);
      }
      return handleSetJailCpuset(r);
    }
    case Verb::ApplyDevfsRuleset: {
      PrivOpsPure::ApplyDevfsRulesetReq r;
      if (auto e = PrivOpsNvPure::parseApplyDevfsRuleset(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateApplyDevfsRuleset(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      if (rootlessPerUser && operatorUid > 0)   // 1.1.126
        if (auto e = PrivOpsPure::devfsRulesetRefusal(r.ruleset, g_devfsRulesetAllowList); !e.empty())
          return {403, PrivOpsWirePure::formatHandlerError("forbidden", e)};
      r.mountPath = inView(r.mountPath, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.129
      return handleApplyDevfsRuleset(r);
    }
    case Verb::AddDevfsUnhideRule: {
      PrivOpsPure::AddDevfsUnhideRuleReq r;
      if (auto e = PrivOpsNvPure::parseAddDevfsUnhideRule(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAddDevfsUnhideRule(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      r.mountPath = inView(r.mountPath, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.129
      return handleAddDevfsUnhideRule(r);
    }
    case Verb::ApplyDevfsRules: {   // 1.1.62
      PrivOpsPure::ApplyDevfsRulesReq r;
      if (auto e = PrivOpsNvPure::parseApplyDevfsRules(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateApplyDevfsRules(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      if (rootlessPerUser && operatorUid > 0)   // 1.1.126
        if (auto e = PrivOpsPure::devfsIncludesRefusal(r.rules, g_devfsRulesetAllowList); !e.empty())
          return {403, PrivOpsWirePure::formatHandlerError("forbidden", e)};
      r.mountPath = inView(r.mountPath, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.129
      return handleApplyDevfsRules(r);
    }
    case Verb::MountTmpfs: {   // 1.1.63
      PrivOpsPure::MountTmpfsReq r;
      if (auto e = PrivOpsNvPure::parseMountTmpfs(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateMountTmpfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      if (rootlessPerUser && operatorUid > 0)   // 1.1.129: where its mounts show
        if (auto e = ensurePerUserView(operatorUid); !e.empty())
          return {409, PrivOpsWirePure::formatHandlerError("no_view", e)};
      return handleMountTmpfs(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.129: mirrors
    }
    case Verb::MountDevfs: {   // 1.1.76
      PrivOpsPure::MountDevfsReq r;
      if (auto e = PrivOpsNvPure::parseMountDevfs(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateMountDevfs(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      std::unique_lock<std::mutex> quotaLock(g_quotaMutex, std::defer_lock);
      if (rootlessPerUser && operatorUid > 0) {   // 1.1.129: the jail's /dev is in its view only
        if (auto e = ensurePerUserView(operatorUid); !e.empty())
          return {409, PrivOpsWirePure::formatHandlerError("no_view", e)};
        // 1.1.138: rootless.quotas.devfs_mounts (in its tree as it names it)
        if (auto refused = perUserMountRefusal(operatorUid, r.target, "devfs", "devfs mounts",
                                               "devfs_mounts", g_quotaDevfsMounts, quotaLock))
          return *refused;
        r.target = inView(r.target, operatorUid, true);
      }
      return handleMountDevfs(r);
    }
    case Verb::SignalJail: {
      PrivOpsPure::SignalJailReq r;
      if (auto e = PrivOpsNvPure::parseSignalJail(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSignalJail(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSignalJail(r);
    }
    case Verb::ExecInJail: {
      PrivOpsPure::ExecInJailReq r;
      if (auto e = PrivOpsNvPure::parseExecInJail(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateExecInJail(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      if (!io) {
        return {400, PrivOpsWirePure::formatHandlerError(
                      "missing_descriptors",
                      "exec_in_jail needs stdin/stdout/stderr descriptors")};
      }
      int localPd = -1;
      auto res = handleExecInJail(r, *io, localPd);
      if (procDescOut) *procDescOut = localPd;
      else if (localPd >= 0) ::close(localPd);
      return res;
    }
    case Verb::SetIfaceMac: {
      PrivOpsPure::SetIfaceMacReq r;
      if (auto e = PrivOpsNvPure::parseSetIfaceMac(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      const bool perUser = rootlessPerUser && operatorUid > 0;   // 1.1.133
      if (auto e = PrivOpsPure::validateSetIfaceMac(r, perUser); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetIfaceMac(r, perUser);
    }
    case Verb::DeleteIpfwNat: {
      PrivOpsPure::DeleteIpfwNatReq r;
      if (auto e = PrivOpsNvPure::parseDeleteIpfwNat(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateDeleteIpfwNat(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleDeleteIpfwNat(r);
    }
    case Verb::CreateBridge: {
      PrivOpsPure::CreateBridgeReq r;
      if (auto e = PrivOpsNvPure::parseCreateBridge(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateCreateBridge(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleCreateBridge(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.123
    }
    case Verb::SetJailFw: {   // 1.1.121
      PrivOpsPure::SetJailFwReq r;
      if (auto e = PrivOpsNvPure::parseSetJailFw(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetJailFw(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetJailFw(r, operatorUid, rootlessPerUser && operatorUid > 0);
    }
    case Verb::SetJailPf: {   // 1.1.122
      PrivOpsPure::SetJailPfReq r;
      if (auto e = PrivOpsNvPure::parseSetJailPf(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateSetJailPf(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleSetJailPf(r, operatorUid, rootlessPerUser && operatorUid > 0);
    }
    case Verb::AcquireFwLease: {   // 1.1.57
      PrivOpsPure::AcquireFwLeaseReq r;
      if (auto e = PrivOpsNvPure::parseAcquireFwLease(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateAcquireFwLease(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleAcquireFwLease(r, operatorUid, rootlessPerUser && operatorUid > 0);   // 1.1.124
    }
    case Verb::ReleaseFwLease: {
      PrivOpsPure::ReleaseFwLeaseReq r;
      if (auto e = PrivOpsNvPure::parseReleaseFwLease(m, r); !e.empty())
        return {400, PrivOpsWirePure::formatParseError(e)};
      if (auto e = PrivOpsPure::validateReleaseFwLease(r); !e.empty())
        return {400, PrivOpsWirePure::formatValidateError(e)};
      return handleReleaseFwLease(r);
    }
    case Verb::Unknown:
      return {404,
              std::string("{\"error\":\"unknown or missing 'verb' field\"}")};
  }
  return {404,
          std::string("{\"error\":\"unknown or missing 'verb' field\"}")};
  }();
  // 1.1.96: a failed command's text can name host paths outside the
  // tenant's slice; the tenant gets it with those replaced, crated's
  // log keeps the whole of it.
  if (redactErrors && result.status >= 500) {
    std::cerr << "privops: uid " << operatorUid << " " << PrivOpsPure::verbName(v)
              << " -> " << result.status << ": " << result.body << std::endl;
    result.body = PrivOpsWirePure::redactForeignPaths(result.body, redactKeep);
  }
  afterVerb(v, rootlessPerUser, operatorUid, m, result, a);   // 1.1.143: shared with HTTP
  return result;
}

// 0.9.29: setter for the process-global umbrella config. daemon/main.cpp
// calls this once at startup with the parsed `rctl_umbrella` block.
// 1.1.139: the caps on a per-user caller's jails (config.cpp has
// composed them once already: an error here is a bug).
std::string setUmbrellaConfig(const std::vector<std::pair<std::string, std::string>> &rules) {
  std::vector<RetunePure::Cap> caps;
  if (auto e = RetunePure::composeCaps(rules, caps); !e.empty()) return e;
  g_jailCaps = caps;
  if (!g_jailCaps.empty() && !racctEnabled())
    return "warning: rctl_umbrella is set and kern.racct.enable is 0: a per-user "
           "caller's create_jail is refused until racct is on (a boot-time tunable)";
  return "";
}

// 1.1.140: crated.conf rootless.cpuset (config.cpp has read it once
// already: an error here is a bug). A CPU the host's jails cannot take —
// absent, or outside cpuset 1, the set a top-level jail's root set is
// made from (kern_cpuset.c cpuset_create_root) — is a warning: pinning a
// jail to it fails, and the jail is not made.
std::string setCpusetConfig(const std::string &list) {
  g_jailCpus.clear();
  g_jailCpuList.clear();
  if (list.empty()) return "";
  std::set<unsigned> cpus;
  if (auto e = PrivOpsPure::parseCpuList(list, cpus); !e.empty()) return e;
  g_jailCpus = cpus;
  g_jailCpuList = PrivOpsPure::formatCpuList(cpus);
  std::set<unsigned> host;
#ifdef __FreeBSD__
  cpuset_t mask;
  CPU_ZERO(&mask);
  if (::cpuset_getaffinity(CPU_LEVEL_CPUSET, CPU_WHICH_CPUSET, 1, sizeof(mask), &mask) != 0)
    return "";   // nothing to say it against
  for (unsigned c = 0; c < PrivOpsPure::kCpuIdLimit && c < CPU_SETSIZE; c++)
    if (CPU_ISSET(c, &mask)) host.insert(c);
#else
  return "";
#endif
  std::set<unsigned> missing;
  for (unsigned c : cpus)
    if (!host.count(c)) missing.insert(c);
  if (missing.empty()) return "";
  return "warning: " + g_jailCpuList + " names CPU(s) " + PrivOpsPure::formatCpuList(missing) +
         " the host's jails cannot run on (cpuset 1: " + PrivOpsPure::formatCpuList(host) +
         "): a per-user caller's create_jail fails until it is changed";
}

// 1.1.173: rootless.cpuset on the jails that are there when crated
// starts. Whose a jail is the jid registry says (it is on disk, and
// reconciled against the kernel before this).
#ifdef __FreeBSD__
namespace {

// the CPUs of a jail's root set (CPU_WHICH_JAIL) or of a process's
// threads together (CPU_WHICH_PID)
bool cpusOf(int which, int id, std::set<unsigned> &out) {
  cpuset_t mask;
  CPU_ZERO(&mask);
  if (::cpuset_getaffinity(CPU_LEVEL_WHICH, which, id, sizeof(mask), &mask) != 0) return false;
  out.clear();
  for (unsigned c = 0; c < PrivOpsPure::kCpuIdLimit && c < CPU_SETSIZE; c++)
    if (CPU_ISSET(c, &mask)) out.insert(c);
  return true;
}

// 0 or the errno
int setCpusOf(int which, int id, const std::set<unsigned> &cpus) {
  cpuset_t mask;
  CPU_ZERO(&mask);
  for (unsigned c : cpus)
    if (c < CPU_SETSIZE) CPU_SET(c, &mask);
  return ::cpuset_setaffinity(CPU_LEVEL_WHICH, which, id, sizeof(mask), &mask) == 0 ? 0 : errno;
}

} // namespace
#endif

std::vector<std::string> repinJails(bool rootlessPerUser) {
  std::vector<std::string> notes;
#ifdef __FreeBSD__
  if (!rootlessPerUser || g_jailCpus.empty() || !g_jidOwnerRegistry) return notes;
  for (const auto &[jid, entry] : g_jidOwnerRegistry->entries()) {
    if (entry.uid == 0) continue;
    const int j = (int)jid;
    const auto jail = JailQuery::getJailByJid(j);
    if (!jail || jail->dying || jail->name != entry.name) continue;
    std::set<unsigned> current;
    if (!cpusOf(CPU_WHICH_JAIL, j, current)) continue;
    PrivOpsPure::CpuRepinOps ops;
    ops.setJail  = [j](const std::set<unsigned> &cpus) { return setCpusOf(CPU_WHICH_JAIL, j, cpus); };
    ops.pids     = [j]() { return JailQuery::pidsOf(j); };
    ops.procCpus = [](int pid, std::set<unsigned> &cpus) { return cpusOf(CPU_WHICH_PID, pid, cpus); };
    ops.setProc  = [](int pid, const std::set<unsigned> &cpus) { return setCpusOf(CPU_WHICH_PID, pid, cpus); };
    const auto r = PrivOpsPure::repinJail(current, g_jailCpus, ops);
    const auto note = PrivOpsPure::repinNote(entry.name, jid, entry.uid, current, g_jailCpus, r,
                                             r.err != 0 ? std::string(::strerror(r.err)) : std::string());
    if (!note.empty()) notes.push_back(note);
  }
#else
  (void)rootlessPerUser;
#endif
  return notes;
}

void setPerUserAuthzConfig(const PerUserEnvPure::Config &cfg) {
  g_perUserAuthzCfg = cfg;
}

// 1.1.124: for the quotas (declared ahead of handleCreateEpair)
size_t epairPairsOwnedBy(uint32_t uid) {
  return g_ifaceOwnerRegistry ? g_ifaceOwnerRegistry->pairsOwnedBy(uid) : 0;
}

void recordEpairOwner(const std::string &a, const std::string &b, uint32_t uid) {
  if (!g_ifaceOwnerRegistry) return;
  try { g_ifaceOwnerRegistry->recordEpair(a, b, uid); }
  catch (const std::exception &e) {
    std::cerr << "privops: iface_owner_registry record(" << a << "): " << e.what() << std::endl;
  }
}

std::optional<uint32_t> epairOwner(const std::string &ifname) {
  if (!g_ifaceOwnerRegistry) return std::nullopt;
  auto o = g_ifaceOwnerRegistry->lookup(ifname);
  if (!o.known) return std::nullopt;
  return o.uid;
}

void forgetEpairOwner(const std::string &ifname) {
  if (!g_ifaceOwnerRegistry) return;
  try { g_ifaceOwnerRegistry->forgetPair(ifname); }
  catch (const std::exception &e) {
    std::cerr << "privops: iface_owner_registry forget(" << ifname << "): " << e.what() << std::endl;
  }
}

bool ifaceOwnedBy(const std::string &ifname, uint32_t uid) {
  if (!g_ifaceOwnerRegistry) return false;
  auto o = g_ifaceOwnerRegistry->lookup(ifname);
  return o.known && o.uid == uid;
}

bool jidOwnedBy(unsigned jid, uint32_t uid) {
  if (!g_jidOwnerRegistry) return false;
  auto o = g_jidOwnerRegistry->lookupByJid(jid);
  return o.known && o.uid == uid;
}

void setJidOwnerRegistry(::JidOwnerRegistry *registry) {
  g_jidOwnerRegistry = registry;
}

void setIfaceOwnerRegistry(::IfaceOwnerRegistry *registry) {
  g_ifaceOwnerRegistry = registry;
}

// 1.1.70: the spawned `crate run` is crated's child for as long as its
// jail lives. Nothing waited for it once the watch below ended — not
// for a failed start (1.1.65 dropped the old poll's waitpid) and never
// for a successful one — so every start/restart left a zombie behind.
// The watch thread now blocks here until the supervisor exits. A pid
// that was already reaped (Wait::ChildGone) gives ECHILD: done.
static void reapCrateRun(long crateRunPid) {
  int st = 0;
  while (::waitpid((pid_t)crateRunPid, &st, 0) == -1 && errno == EINTR) {}
}

void registerSpawnedJailOwner(long crateRunPid, uint32_t ownerUid,
                              const std::string &container, int statusFd) {
  if (crateRunPid <= 0) {
    if (statusFd >= 0) ::close(statusFd);
    return;
  }
  if (!g_jidOwnerRegistry) {
    if (statusFd >= 0) ::close(statusFd);
    std::thread([crateRunPid]() { reapCrateRun(crateRunPid); }).detach();   // 1.1.70
    return;
  }
  // A cold `crate run` extracts the image before jail_setv; give it
  // ten minutes. One probe per second is negligible against a daemon
  // that already reconciles the registry on every lookup.
  constexpr int kMaxProbes = 600;

  // 1.1.65: the status stream names the jail the moment it exists.
  if (statusFd >= 0) {
    std::thread([crateRunPid, ownerUid, container, statusFd]() {
      StatusPure::Event ev;
      auto w = StatusFd::waitForJail(statusFd, (pid_t)crateRunPid, (unsigned)kMaxProbes, ev);
      long long jid = 0;
      if (w == StatusFd::Wait::JailCreated && ev.getInt("jid", jid) && jid > 0) {
        // 1.1.72: a failed persist (no /var/db/crate, ENOSPC) threw out of
        // this detached thread — std::terminate took crated down. The row
        // is in memory before the write, so the gate still has it.
        try {
          g_jidOwnerRegistry->recordCreate(static_cast<unsigned>(jid), ownerUid,
                                           ev.get("name"), ev.get("path"));
          std::cerr << "crated: container '" << container << "' started as pid "
                    << crateRunPid << " -> jail " << ev.get("name") << " (jid " << jid
                    << ") recorded for uid " << ownerUid << std::endl;
        } catch (const std::exception &e) {
          std::cerr << "crated: container '" << container << "' (jid " << jid
                    << "): owner recorded in memory only: " << e.what() << std::endl;
        }
      } else {
        std::cerr << "crated: container '" << container << "' (pid " << crateRunPid
                  << "): " << StatusFd::describe(w, ev) << "; owner not recorded" << std::endl;
      }
      reapCrateRun(crateRunPid);   // 1.1.70
    }).detach();
    return;
  }

  std::thread([crateRunPid, ownerUid, container]() {
    for (int i = 0; i < kMaxProbes; i++) {
      try {
        for (const auto &j : JailQuery::getAllJails(/*crateOnly=*/true)) {
          if (j.dying || !RunPure::jailXnameHasPid(j.name, crateRunPid)) continue;
          try {   // 1.1.72: as above — a failed persist must not retry every second
            g_jidOwnerRegistry->recordCreate(static_cast<unsigned>(j.jid), ownerUid,
                                             j.name, j.path);
            std::cerr << "crated: container '" << container << "' started as pid "
                      << crateRunPid << " -> jail " << j.name << " (jid " << j.jid
                      << ") recorded for uid " << ownerUid << std::endl;
          } catch (const std::exception &e) {
            std::cerr << "crated: container '" << container << "' (jid " << j.jid
                      << "): owner recorded in memory only: " << e.what() << std::endl;
          }
          reapCrateRun(crateRunPid);   // 1.1.70
          return;
        }
      } catch (const std::exception &e) {
        std::cerr << "crated: jail owner watch for '" << container << "': "
                  << e.what() << std::endl;
      }
      // The supervisor died before its jail appeared (bad spec, extract
      // failure, ...): reap it and stop watching.
      int st = 0;
      if (::waitpid((pid_t)crateRunPid, &st, WNOHANG) == (pid_t)crateRunPid) {
        std::cerr << "crated: container '" << container << "' (pid " << crateRunPid
                  << ") exited before its jail appeared; nothing recorded" << std::endl;
        return;
      }
      ::sleep(1);
    }
    std::cerr << "crated: container '" << container << "' (pid " << crateRunPid
              << "): no jail after " << kMaxProbes << " s; owner not recorded" << std::endl;
    reapCrateRun(crateRunPid);   // 1.1.70
  }).detach();
}

} // namespace Crated
