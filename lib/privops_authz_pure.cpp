// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_authz_pure.h"
#include "fw_lease_pure.h"   // 1.1.127: tenantAnchor

namespace PrivOpsAuthzPure {

namespace {

// Shared body for datasetOwned / pathOwned: `value` is the prefix root
// itself, or a slash-anchored descendant "<prefix>/...". Slash-anchored
// so "<prefix>extra" does not pass as "<prefix>".
//
// 1.1.27: when the prefix ALREADY ends in '/', that separator has been
// consumed by the prefix itself, so value[prefix.size()] is the first
// char of the child name, not a '/'. The old unconditional check then
// rejected every descendant — the same trailing-slash bug fixed in
// Util::safePath in 1.1.25. Demand the separator only when the prefix
// does not supply it.
bool ownedUnder(const std::string &value, const std::string &prefix) {
  if (prefix.empty()) return true;   // no per-user split → nothing to gate
  if (value == prefix) return true;  // the prefix root itself
  bool prefixEndsWithSep = prefix.back() == '/';
  return value.size() > prefix.size()
      && value.compare(0, prefix.size(), prefix) == 0
      && (prefixEndsWithSep || value[prefix.size()] == '/');
}

} // anon

bool datasetOwned(const std::string &dataset, const std::string &zfsPrefix) {
  return ownedUnder(dataset, zfsPrefix);
}

bool pathOwned(const std::string &path, const std::string &pathPrefix) {
  // Kept as a separate helper so each call-site reads as "is this PATH
  // inside the per-user path prefix" rather than reusing the dataset
  // spelling.
  return ownedUnder(path, pathPrefix);
}

OwnerLookup nullLookup() {
  OwnerLookup l;
  l.byJid  = [](unsigned)              { return Owner{}; };
  l.byName = [](const std::string &)   { return Owner{}; };
  l.byPath = [](const std::string &)   { return Owner{}; };
  return l;
}

namespace {

// Centralized jid/name ownership probe. Returns Allow if the lookup
// reports unknown (bootstrap concession) or matches env.uid; otherwise
// returns the appropriate deny code.
Decision checkOwnedJid(unsigned jid, const PerUserEnvPure::Env &env,
                       const OwnerLookup &lookup) {
  if (!lookup.byJid) return Decision::Allow;
  Owner o = lookup.byJid(jid);
  if (!o.known)
    // 1.1.86: the bootstrap concession (unknown jid -> Allow) stands
    // only in the single-trust-domain deployment. With a per-user path
    // split configured, root/host jails are "unknown" too (they are
    // never registered: maybeUpdateJidOwnerRegistry skips uid 0), so
    // the concession let a tenant signal/destroy/rctl/cpuset every jail
    // the host admin runs. Fail closed there, like checkOwnedPath.
    return env.pathMasterPrefix.empty() ? Decision::Allow : Decision::DenyUnownedJid;
  return o.uid == env.uid ? Decision::Allow : Decision::DenyForeignJid;
}

// 1.1.40: strict variant for exec_in_jail. Running a command as root
// inside a jail is the most powerful verb there is; the bootstrap
// concession (unknown jid -> Allow) that lets older/root-created jails
// keep working for set_rctl & co. would here let any privops-group
// member exec into the host admin's containers. A jid the registry
// does not know is therefore denied, and a missing registry (lookup
// not wired) denies too.
Decision checkOwnedJidStrict(unsigned jid, const PerUserEnvPure::Env &env,
                             const OwnerLookup &lookup) {
  if (!lookup.byJid) return Decision::DenyUnownedJid;
  Owner o = lookup.byJid(jid);
  if (!o.known) return Decision::DenyUnownedJid;
  return o.uid == env.uid ? Decision::Allow : Decision::DenyForeignJid;
}

// 1.1.43: interface-named verbs. Without an iface registry (byIface
// null) behaviour is unchanged — host-wide. With one: only epair halves
// may be named by a per-user caller (anything else is host state ->
// DenyHostIface); a half registered to someone else is denied; an
// unregistered half gets the same bootstrap Allow as an unknown jid
// (epairs created before 1.1.43 or by root).
Decision checkOwnedIface(const std::string &ifname, const PerUserEnvPure::Env &env,
                         const OwnerLookup &lookup) {
  if (!lookup.byIface) return Decision::Allow;
  if (!isEpairIfaceName(ifname)) return Decision::DenyHostIface;
  Owner o = lookup.byIface(ifname);
  if (!o.known)
    // 1.1.86: an unknown epair half is denied under a per-user split —
    // a root/host container's epair (created without an owner record)
    // was otherwise "unknown -> Allow", so a tenant could configure_iface
    // its host half into its own vnet (MITM) or teardown/set_iface_mac
    // it. The caller's own halves are always registered by create_epair.
    return env.pathMasterPrefix.empty() ? Decision::Allow : Decision::DenyForeignIface;
  return o.uid == env.uid ? Decision::Allow : Decision::DenyForeignIface;
}

// 1.1.70: apply_devfs_rules deletes the named set and refills it. Before
// this check a tenant could name ruleset 4 (devfsrules_jail, which every
// jail(8)-made jail includes) or another tenant's private set and unhide
// whatever it liked there. Only a private-range number that no live jail
// of someone else uses is allowed.
Decision checkOwnedDevfsRuleset(unsigned ruleset, const PerUserEnvPure::Env &env,
                                const OwnerLookup &lookup) {
  if (!isPrivateDevfsRuleset(ruleset)) return Decision::DenyForeignDevfsRuleset;
  if (!lookup.byDevfsRuleset) return Decision::Allow;
  Owner o = lookup.byDevfsRuleset(ruleset);
  if (!o.known) return Decision::Allow;
  return o.uid == env.uid ? Decision::Allow : Decision::DenyForeignDevfsRuleset;
}

Decision checkOwnedName(const std::string &name,
                        const PerUserEnvPure::Env &env,
                        const OwnerLookup &lookup) {
  if (!lookup.byName) return Decision::Allow;
  Owner o = lookup.byName(name);
  if (!o.known)
    // 1.1.86: as checkOwnedJid — fail closed on an unknown name once a
    // per-user split is configured (destroy_jail / reclaim of a
    // root/host jail by name was an accident waiting to happen).
    return env.pathMasterPrefix.empty() ? Decision::Allow : Decision::DenyForeignJailName;
  return o.uid == env.uid ? Decision::Allow : Decision::DenyForeignJailName;
}

// 1.1.72: jail(8) and `ifconfig -vnet` read an all-digit jail name as a
// jid (crate itself sends destroy_jail with the jid as the name for an
// auto-named jail, run_jail.cpp). The name registry never holds such a
// "name", so the bootstrap Allow above let a tenant remove — or pull the
// interfaces out of — any jail by its jid. An all-digit name is gated as
// the jid it is, strictly: a tenant's own jails are always registered at
// create_jail, so an unknown jid is someone else's (root's, most likely).
// Any length: jail(8) parses with strtol, so "0000000017" is jid 17.
bool allDigits(const std::string &s) {
  if (s.empty()) return false;
  for (char c : s) if (c < '0' || c > '9') return false;
  return true;
}

Decision checkOwnedJailNameOrJid(const std::string &name,
                                 const PerUserEnvPure::Env &env,
                                 const OwnerLookup &lookup) {
  if (!allDigits(name)) return checkOwnedName(name, env, lookup);
  unsigned long long v = 0;
  for (char c : name) {
    v = v * 10 + (unsigned)(c - '0');
    if (v > 0xffffffffull) return Decision::DenyUnownedJid;   // no such jid
  }
  return checkOwnedJidStrict((unsigned)v, env, lookup);
}

// Path-scoped verbs (mount/unmount target, devfs mount_path).
//
// 1.1.35: the registry hit decides when there is one; when there is
// none the old rule was "Allow" (bootstrap concession for jails that
// pre-date the registry). With a per-user path split configured that
// concession let a tenant aim mount_nullfs / unmount (MNT_FORCE) /
// devfs at any host directory (/etc, /var/db/crate — the registry
// itself), at another tenant's STOPPED rootfs (destroy_jail forgets
// the entry, so the tree on disk becomes "unknown"), or at the host
// /dev. Now, when env.pathMasterPrefix is set, an unknown path is
// allowed only inside the caller's own slice (env.pathPrefix). With no
// per-user split configured the single-trust-domain model applies and
// the bootstrap Allow stands.
Decision checkOwnedPath(const std::string &path,
                        const PerUserEnvPure::Env &env,
                        const OwnerLookup &lookup) {
  Owner o = lookup.byPath ? lookup.byPath(path) : Owner{};
  if (o.known)
    return o.uid == env.uid ? Decision::Allow : Decision::DenyForeignPath;
  if (env.pathMasterPrefix.empty()) return Decision::Allow;   // not configured
  return pathOwned(path, env.pathPrefix) ? Decision::Allow
                                         : Decision::DenyUnownedPath;
}

// 1.1.17: a mount_nullfs SOURCE is "foreign" when it lies inside the
// per-user tenant root (env.pathMasterPrefix) but NOT inside the
// caller's own slice (env.pathPrefix). Host paths and GUI runtime
// sockets (/tmp/.X11-unix, the host Wayland/PulseAudio sockets, …)
// fall outside the tenant root entirely and are allowed — privops is
// a single trust domain w.r.t. the host; this gate only enforces
// tenant-vs-tenant isolation. Unconfigured deployment (empty
// pathMasterPrefix) -> nothing to gate.
//
// 1.1.71: a source ABOVE the tenant root is foreign too. "/var/run" (or
// "/var", "/") holds every tenant's slice, so mounting it read-write
// into one's own jail and exec_in_jail-ing as root there reached all of
// them — the check above only looked downwards. The source is canonical
// by the time it gets here (1.1.35 realpath gate in the dispatcher).
bool sourceForeign(const std::string &source, const PerUserEnvPure::Env &env) {
  if (env.pathMasterPrefix.empty()) return false;       // opt-in
  if (source.empty()) return false;                     // validateMountNullfs refuses it
  // Contains the tenant root (e.g. "/var/run", "/") -> mounting it would
  // reach every tenant; always foreign.
  if (pathOwned(env.pathMasterPrefix, source)) return true;
  // 1.1.86: a positive allow-list. mount_nullfs runs as root, so the
  // only sources a per-user caller may name are ones it could reach
  // itself: its own jail slice, its home, and the operator-approved
  // GUI/audio socket prefixes. Everything else — the host's /etc, /var,
  // another tenant's files — is foreign, closing the "bind /etc
  // read-write into my jail and edit it as root" escalation.
  if (pathOwned(source, env.pathPrefix)) return false;             // own slice
  if (!env.homePrefix.empty() && pathOwned(source, env.homePrefix))
    return false;                                                  // own home
  for (const auto &p : env.shareSourcePrefixes)
    if (!p.empty() && pathOwned(source, p)) return false;          // approved socket dir
  return true;
}

} // namespace

Decision authorize(PrivOpsPure::Verb v,
                   const Request &req,
                   const PerUserEnvPure::Env &env,
                   const OwnerLookup &lookup) {
  using V = PrivOpsPure::Verb;
  switch (v) {
    case V::AttachZfs:
    case V::DetachZfs: {
      // 1.1.126 (the privops audit): under a per-user split without a
      // zfs_master_prefix every dataset counted as the caller's — another
      // tenant's could be attached to its jail and mounted, destroyed or
      // sent from there. Fail closed, as 1.1.86 did for jids and paths.
      if (env.zfsPrefix.empty() && !env.pathMasterPrefix.empty())
        return Decision::DenyForeignDataset;
      if (!datasetOwned(req.dataset, env.zfsPrefix))
        return Decision::DenyForeignDataset;
      // 1.1.36: the jid end too — a caller could otherwise attach its
      // own dataset to, or detach one from, another tenant's jail.
      return checkOwnedJid(req.jid, env, lookup);
    }

    // 1.1.36: pf anchor verbs. crate's per-jail anchors are
    // "crate/<kernel jail name>", so the anchor carries an ownership
    // signal exactly like destroy_jail's `name`: a tenant must not
    // flush or inject into another tenant's anchor. Anything that is
    // not a per-jail crate anchor (the root "crate", nested or foreign
    // anchors) is host state a tenant has no business touching.
    // 1.1.122: add_pf_rule / remove_pf_rule left the arm (DenyHostFirewall
    // below): the anchor was the tenant's, its text was not checked.
    // 1.1.127: a per-user caller's anchors are crate/<jail>_u<uid>
    // (FwLeasePure::jailAnchor). crate/<jail> let a tenant that named
    // its jail like a root run's anchor (crate/<spec>_pid<pid> — the
    // kernel names root's jail by its jid) flush that anchor.
    case V::FlushPfAnchor: {
      std::string jail;
      unsigned long uid = 0;
      if (!FwLeasePure::tenantAnchor(anchorJailName(req.anchor), jail, uid) || uid != env.uid)
        return Decision::DenyForeignAnchor;
      Decision d = checkOwnedName(jail, env, lookup);
      return d == Decision::DenyForeignJailName ? Decision::DenyForeignAnchor : d;
    }

    case V::SetLoginclassRctl:
    case V::ClearLoginclassRctl:
      // 1.1.86: loginclass rctl is an administrator control. crated
      // applied the rctl_umbrella to loginclass crate-<uid> itself
      // after create_jail (1.1.139: to each jail instead — no process
      // of a tenant's was in that class); no rootless client sends these verbs. A
      // per-user caller that could reach them would clear its OWN
      // umbrella (env.loginclass is exactly crate-<uid>, so the old
      // "is it your loginclass?" test said yes) and shed its quota.
      // This authorize() runs only for per-user callers (root skips
      // the gate), so deny outright.
      return Decision::DenyLoginclassManaged;

    // jid-scoped verbs gated against the registry (1.1.13).
    // 1.1.17: configure_iface joins the group — it carries a `jid` and
    // jexec's ifconfig INSIDE that jail + moves a host iface into its
    // vnet, so naming a foreign jid is a cross-tenant operation, not a
    // host-global one (it was wrongly in the default Allow arm).
    case V::SetRctl:
    case V::ClearRctl:
    case V::SetJailCpuset:
    case V::QueryJailRctl:
    case V::SignalJail:
    case V::AcquireFwLease:    // 1.1.57: the lease is the jail's
    case V::ReleaseFwLease:
      return checkOwnedJid(req.jid, env, lookup);

    // 1.1.43: configure_iface gates BOTH ends — the jid (1.1.17) and
    // the interface being moved into it: a per-user caller may only
    // move its own epair half, never a host NIC (that was the
    // "passthrough any NIC into my vnet" hole).
    case V::ConfigureIface: {
      Decision d = checkOwnedJid(req.jid, env, lookup);
      if (d != Decision::Allow) return d;
      return checkOwnedIface(req.ifname, env, lookup);
    }

    // 1.1.43: interface-named verbs. teardown_iface / set_iface_up /
    // disable_iface_offload / set_iface_inet_addr / set_iface_mac act on
    // "ifname"; bridge_*_member on "member" (the dispatcher copies the
    // right field into req.ifname). The bridge itself stays shared.
    case V::TeardownIface:
    case V::SetIfaceUp:
    case V::DisableIfaceOffload:
    case V::SetIfaceInetAddr:
    case V::SetIfaceMac:
    case V::BridgeAddMember:
    case V::BridgeDelMember:
      return checkOwnedIface(req.ifname, env, lookup);

    // 1.1.40: exec_in_jail — jid-scoped, but fail closed on an
    // unregistered jid (see checkOwnedJidStrict).
    case V::ExecInJail:
      return checkOwnedJidStrict(req.jid, env, lookup);

    // 1.1.121: the jail's ipfw rules, composed by crated: the jail must
    // be the caller's (strictly — they go into the host's ipfw table) and
    // so must the epair whose peer address they are written for. The
    // lease (its slot) is checked by the handler.
    case V::SetJailFw: {
      Decision d = checkOwnedJidStrict(req.jid, env, lookup);
      if (d != Decision::Allow || req.ifname.empty()) return d;
      return checkOwnedIface(req.ifname, env, lookup);
    }

    // 1.1.122: the jail's pf anchor, composed by crated. The anchor is
    // the jid's (crated names it), so the jid is gated strictly; every
    // interface the rules are written for must be the caller's epair half.
    case V::SetJailPf: {
      Decision d = checkOwnedJidStrict(req.jid, env, lookup);
      for (const auto &ifn : req.ifnames) {
        if (d != Decision::Allow) break;
        d = checkOwnedIface(ifn, env, lookup);
      }
      return d;
    }

    // 1.1.121: the free-form ipfw verbs reach the host's whole ruleset —
    // `ipfw add 1 deny ip from any to any` cuts the host off, a
    // redirect_port can take its port 22, any rule number can be deleted.
    // crate(1) sends set_jail_fw instead; these stay root's.
    // 1.1.122: so does pf's free-form text — `block drop quick all` in
    // the tenant's anchor cuts the host off, `pass quick` skips its filter,
    // an rdr takes a host port, route-to / dup-to redirect or copy host
    // traffic, and a hostname holds the pf lock while it resolves.
    // crate(1) sends set_jail_pf instead.
    case V::AddPfRule:
    case V::RemovePfRule:
    case V::AddIpfwRule:
    case V::RemoveIpfwRule:
    case V::ConfigureIpfwNat:
    case V::DeleteIpfwNat:
      return Decision::DenyHostFirewall;

    // Name-scoped verb. The jail name itself is brand-new and there's
    // nothing in the registry to compare against on create; the gate
    // for create_jail is below (path-prefix). destroy_jail gates on
    // the name — it must be one this caller created.
    // 1.1.17: reclaim_iface_from_vnet joins the name-scoped group — it
    // names a jail (`jail_name`) and pulls an iface OUT of that jail's
    // vnet, so naming a foreign jail steals/DoSes its networking. Was
    // wrongly in the default Allow arm.
    case V::DestroyJail:
      return checkOwnedJailNameOrJid(req.jailName, env, lookup);   // 1.1.72

    // 1.1.43: reclaim gated the jail name (1.1.17) AND the interface
    // being pulled out of it.
    // 1.1.137 (TODO §1): not a per-user verb at all. crate(1) sends it for
    // a passthrough NIC only, which is root's. The interface is found by
    // its name in the jail's vnet, and the jail's root names what is
    // there: it renamed its epair half and gave the name to a loopback, a
    // gif or a bridge it made, and that came to the host, as many as it
    // liked. The caller's epairs go with the jail (destroy_jail).
    case V::ReclaimIfaceFromVnet:
      return Decision::DenyVnetReclaim;

    // 1.1.15: create_jail's brand-new path must fall inside the
    // caller's per-user path prefix (cfg.pathMasterPrefix/<uid>). When
    // the deployment didn't configure pathMasterPrefix, env.pathPrefix
    // is empty and pathOwned() Allows — same opt-in shape as the ZFS
    // gate (cfg.zfsMasterPrefix). This is the last narrow item from
    // the 1.1.x trust-model open gap.
    case V::CreateJail:
      return pathOwned(req.path, env.pathPrefix)
                 ? Decision::Allow
                 : Decision::DenyForeignCreatePath;

    // 1.1.14: path-scoped verbs. The dispatcher fills req.path from
    // the right libnv field per verb:
    //   mount_nullfs / unmount_nullfs -> "target"  (must lie under
    //                                     an owned jail's path)
    //   apply_devfs_ruleset / add_devfs_unhide_rule -> "mount_path"
    //                                     (typically <jailPath>/dev)
    // An unknown path (no registry hit) is allowed — same bootstrap
    // concession as the jid/name gate (jails predating 1.1.13 aren't
    // in the registry).
    case V::UnmountNullfs:
    case V::ApplyDevfsRuleset:
    case V::MountTmpfs:        // 1.1.63 (by "target", like unmount_nullfs)
    case V::MountDevfs:        // 1.1.76 (by "target")
      return checkOwnedPath(req.path, env, lookup);

    // 1.1.62 verb, 1.1.70 gate: the mount_path as above AND the ruleset
    // being rewritten (see checkOwnedDevfsRuleset).
    case V::ApplyDevfsRules: {
      Decision d = checkOwnedPath(req.path, env, lookup);
      if (d != Decision::Allow) return d;
      return checkOwnedDevfsRuleset(req.devfsRuleset, env, lookup);
    }

    // 1.1.70: `devfs -m <mount> rule add …` writes into whatever ruleset
    // the mount currently uses — after apply_devfs_ruleset 4 that is the
    // host's shared devfsrules_jail. crate(1) has filled a private set
    // with apply_devfs_rules since 1.1.62; a per-user caller no longer
    // gets this verb.
    case V::AddDevfsUnhideRule: {
      Decision d = checkOwnedPath(req.path, env, lookup);
      if (d != Decision::Allow) return d;
      return Decision::DenyDevfsSharedRuleset;
    }

    // 1.1.17: mount_nullfs gates BOTH ends — the target (must be inside
    // an owned jail, like 1.1.14) AND the source (must not reach into
    // another tenant's space). Previously only the target was checked,
    // so an operator could bind-mount another tenant's prefix into
    // their own jail and read it.
    case V::MountNullfs: {
      Decision td = checkOwnedPath(req.path, env, lookup);
      if (td != Decision::Allow) return td;
      return sourceForeign(req.source, env)
                 ? Decision::DenyForeignSource
                 : Decision::Allow;
    }

    default:
      // Remaining host-global verbs (create_epair, create_bridge, …;
      // 1.1.121: not the free-form ipfw ones any more)
      // operate on shared host state with no tenant-specific target
      // the daemon can resolve today, so they stay host-wide —
      // consistent with privops being a single trust domain for the
      // host. The iface-named ones (configure_iface ifname/bridge,
      // teardown_iface, bridge_*_member, reclaim's iface) DO carry a
      // tenant signal but need an iface→owner registry fed by
      // create_epair to gate it; tracked in TODO.
      return Decision::Allow;
  }
}

bool isEpairIfaceName(const std::string &name) {
  static const std::string kPrefix = "epair";
  if (name.size() < kPrefix.size() + 2) return false;
  if (name.compare(0, kPrefix.size(), kPrefix) != 0) return false;
  size_t i = kPrefix.size();
  const size_t digitsStart = i;
  while (i < name.size() && name[i] >= '0' && name[i] <= '9') i++;
  if (i == digitsStart || i != name.size() - 1) return false;
  return name[i] == 'a' || name[i] == 'b';
}

std::string anchorJailName(const std::string &anchor) {
  static const std::string kPrefix = "crate/";
  if (anchor.size() <= kPrefix.size()) return "";
  if (anchor.compare(0, kPrefix.size(), kPrefix) != 0) return "";
  std::string rest = anchor.substr(kPrefix.size());
  if (rest.find('/') != std::string::npos) return "";   // nested deeper
  return rest;
}

Decision authorize(PrivOpsPure::Verb v,
                   const std::string &dataset,
                   const std::string &loginclass,
                   const PerUserEnvPure::Env &env) {
  Request r;
  r.dataset    = dataset;
  r.loginclass = loginclass;
  return authorize(v, r, env, nullLookup());
}

const char *decisionReason(Decision d) {
  switch (d) {
    case Decision::Allow:
      return "allow";
    case Decision::DenyForeignDataset:
      return "dataset is outside the caller's per-user ZFS prefix";
    case Decision::DenyForeignLoginclass:
      return "loginclass is not the caller's crate-<uid> umbrella";
    case Decision::DenyForeignJid:
      return "jid is owned by a different operator";
    case Decision::DenyForeignJailName:
      return "jail name is owned by a different operator";
    case Decision::DenyForeignPath:
      return "path lies inside a jail owned by a different operator";
    case Decision::DenyForeignCreatePath:
      return "create_jail path is outside the caller's per-user path prefix";
    case Decision::DenyForeignSource:
      return "mount source is not the caller's own (its jail slice, its home, or an approved share-source prefix); "
             "a per-user caller cannot bind an arbitrary host path into its jail";
    case Decision::DenyUnownedPath:
      return "path is neither inside a jail owned by the caller nor inside the caller's per-user path prefix";
    case Decision::DenyForeignAnchor:
      return "pf anchor is not a crate/<jail>_u<uid> anchor of a jail owned by the caller";   // 1.1.127
    case Decision::DenyUnownedJid:
      return "jid is not registered to the caller (exec_in_jail, set_jail_fw and set_jail_pf require a "
             "jail created through privops by the same operator)";   // 1.1.121, 1.1.122
    case Decision::DenyForeignIface:
      return "interface is an epair half created by a different operator";
    case Decision::DenyHostIface:
      return "interface is not an epair half; host interfaces cannot be named by a per-user caller";
    case Decision::DenyForeignDevfsRuleset:
      return "devfs ruleset is outside the private range 10000..59999 or in use by another jail";
    case Decision::DenyDevfsSharedRuleset:
      return "add_devfs_unhide_rule edits the devfs ruleset the mount uses, which other jails may share; "
             "use apply_devfs_rules with a private ruleset";
    case Decision::DenyLoginclassManaged:
      return "loginclass rctl limits are an administrator control; a per-user caller cannot set or clear them";
    case Decision::DenyHostFirewall:
      return "free-form ipfw / pf rules reach the host's whole ruleset; a per-user caller gets its jail's "
             "rules through set_jail_fw (ipfw) and set_jail_pf (pf)";   // 1.1.122: pf too
    case Decision::DenyVnetReclaim:   // 1.1.137
      return "reclaim_iface_from_vnet is for a passthrough NIC (root's); in a per-user caller's jail an "
             "interface's name is the jail's root's to give, and its epairs go with the jail (destroy_jail)";
  }
  return "deny";
}

bool isPrivateDevfsRuleset(unsigned ruleset) {
  return ruleset >= kPrivateDevfsRulesetMin && ruleset <= kPrivateDevfsRulesetMax;
}

} // namespace PrivOpsAuthzPure
