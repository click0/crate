// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.57: daemon-owned, thread-safe wrapper around FwLeasePure that also
// performs the sysctl side effects: when the first lease asking for
// IPv4 (IPv6) forwarding arrives and the sysctl is 0, it is switched on
// and the original value remembered in the state file; when the last
// such lease goes (release, destroy_jail, or a reconcile that finds the
// jail dead) the original value is restored. The state file survives a
// daemon restart so the restore still happens for leases taken before it.
//
// The sysctl accessors are injected so the class compiles and is
// testable without FreeBSD; daemon/main.cpp passes Util::getSysctlInt /
// Util::setSysctlInt.

#pragma once

#include "fw_lease_pure.h"

#include <functional>
#include <mutex>
#include <string>
#include <vector>

class FwLeaseRegistry {
 public:
  struct SysctlIo {
    std::function<int(const char *name)>              get;
    std::function<void(const char *name, int value)>  set;
  };

  struct Result {
    int      slot = -1;
    unsigned fwd4Users = 0;
    unsigned fwd6Users = 0;
    unsigned natUsers = 0;       // 1.1.83: leases holding a slot (NAT-mode jails)
    bool     released = false;   // release(): a lease existed
  };

  // Loads `path` (missing file = empty state; a malformed file throws so
  // the operator notices). No sysctl is touched by the constructor.
  FwLeaseRegistry(std::string path, SysctlIo io);

  // Returns an error string ("" on success) and fills `out`.
  // 1.1.85: wantPfil — a reference on net.link.bridge.pfil_member and
  // pfil_local_phys (a bridge jail with a `firewall:` policy).
  // 1.1.124: slotQuota > 0 — the slots the leases of `sameOwner`'s jids
  // hold (this jid's excepted) must stay below it for a new slot; a
  // refusal sets *quotaHit.
  // 1.1.144: jail — the name of the jail at `jid`, kept with the lease
  // for the live probe (FwLeasePure::LiveProbe).
  std::string acquire(unsigned jid, bool wantSlot, bool want4, bool want6, Result &out,
                      bool wantPfil = false,
                      const std::function<bool(unsigned jid)> &sameOwner = {},
                      unsigned slotQuota = 0, bool *quotaHit = nullptr,
                      const std::string &jail = "");
  Result release(unsigned jid);

  // Drop leases of dead jails (and restore the sysctls if that empties
  // a refcount). Returns the number dropped.
  // 1.1.144: the probe sees the name the lease was taken for too, so a
  // lease of a jid that a later jail reuses is dropped as well.
  void   setLiveProbe(FwLeasePure::LiveProbe probe);
  size_t reconcile();

  // 1.1.121: the ipfw rules of a lease, installed and removed by crated.
  // `ipfw` runs `ipfw -q <args>` and returns "" or the error; unset, the
  // registry installs nothing and removes nothing (tests, a host without
  // ipfw). Removal is best effort: release / reconcile never fail on it.
  // 1.1.127: what root's own book says (see FwIo::withRootBook)
  struct RootBook {
    bool     sharedNat = false;   // root's jails use the shared NAT
    unsigned fwd4 = 0, fwd6 = 0, pfil = 0;
  };
  struct FwIo {
    std::function<std::string(const std::vector<std::string> &args)> ipfw;
    // 1.1.122: load `text` into pf anchor `anchor` (replacing what it
    // held) / flush it; "" or the error. Unset: no set_jail_pf.
    std::function<std::string(const std::string &anchor, const std::string &text)> pfLoad;
    std::function<std::string(const std::string &anchor)> pfFlush;
    // 1.1.127 (the privops audit): root's `crate run` never goes through
    // crated and keeps its own book — the users of the shared NAT
    // (Ctx::FwUsers) and of the forwarding sysctls (FwLeaseFile at
    // Locations::ctxForwardingFilePath). This runs `fn` under root's locks
    // with what that book says, so neither side takes down what the other
    // still uses. Unset: root uses nothing (tests).
    std::function<void(const std::function<void(const RootBook &)> &fn)> withRootBook;
  };
  void setFwIo(FwIo io);

  // What set_jail_fw composed for a lease: the jail's rules, and the
  // shared NAT they need (brought up only if it is not up yet).
  struct FwInstall {
    IpfwJailPure::Plan plan;
    IpfwJailPure::Plan sharedUp;
    std::vector<IpfwJailPure::PortMap> inbound;
  };
  // Under the registry's lock: the lease of `jid` must hold a slot;
  // `compose` sees it and the whole state (another lease's host ports)
  // and fills `FwInstall` or returns an error. A lease that has rules
  // already has them removed first. Whatever the slot's numbers held
  // before (a crash before 1.1.121) is deleted, then the shared NAT and
  // the plan are added; a failure takes back what was added. "" or the
  // error; `status` is 409 for a missing lease or a clash, 500 for ipfw.
  std::string installFw(unsigned jid,
                        const std::function<std::string(const FwLeasePure::State &,
                                                        const FwLeasePure::Entry &,
                                                        FwInstall &)> &compose,
                        int &status);

  // 1.1.122: what set_jail_pf composed for a lease — the anchor's text
  // and the host ports its rdr6 lines take.
  struct PfInstall {
    std::string text;
    std::vector<IpfwJailPure::PortMap> rdr6;
  };
  // Under the registry's lock: `jid` must hold a lease (any); `compose`
  // sees it and the whole state and fills `PfInstall` or returns an
  // error. The text replaces what `anchor` held; a lease that had
  // another anchor has it flushed. A failed load flushes `anchor`. ""
  // or the error; `status` is 409 for a missing lease or a clash, 503
  // without pf, 500 for a failed load.
  std::string installPf(unsigned jid, const std::string &anchor,
                        const std::function<std::string(const FwLeasePure::State &,
                                                        const FwLeasePure::Entry &,
                                                        PfInstall &)> &compose,
                        int &status);

  size_t size() const;

  // 1.1.127: the first slot this book hands out (FwLeasePure::
  // kCratedFirstSlot in crated, 0 by default).
  void setFirstSlot(int slot);

  // 1.1.83: the sysctl side of a transition, shared with FwLeaseFile.
  // first: remember what was found and switch on if needed; last:
  // restore only what was changed. IPv6 forwarding takes
  // net.inet6.ip6.rfc6204w3 with it (see FwLeasePure::State::origRa6).
  static void applyTransition(FwLeasePure::State &state, const FwLeasePure::Transition &t,
                              const SysctlIo &io);

 private:
  void applyTransitionLocked_(const FwLeasePure::Transition &t);
  void persistLocked_() const;
  size_t reconcileLocked_();   // 1.1.87: caller holds m_
  // 1.1.121: caller holds m_
  void runIgnoringLocked_(const std::vector<std::vector<std::string>> &cmds) const;
  void removeFwLocked_(const FwLeasePure::Entry &e);
  void removePfLocked_(const FwLeasePure::Entry &e) const;   // 1.1.122
  void maybeDropSharedNatLocked_();
  // 1.1.127: run fn with root's book (FwIo::withRootBook), or with an
  // empty one; fn persists inside, before root's locks are let go
  void withRootBookLocked_(const std::function<void(const RootBook &)> &fn);
  FwIo                               fwIo_;
  int                                firstSlot_ = 0;   // 1.1.127

  std::string                        path_;
  SysctlIo                           io_;
  FwLeasePure::LiveProbe             probe_;
  mutable std::mutex                 m_;
  FwLeasePure::State                 state_;
};

// 1.1.83: the same bookkeeping for root's `crate run`, which has no
// daemon to keep it in memory: one file, read, reconciled against the
// live jails and written back under flock(2) on every call. Before, the
// root path switched net.inet.ip.forwarding on for every `net:` jail and
// restored it only from the outbound teardown of the jail that had seen
// it 0, and net.inet6.ip6.forwarding went back to 0 under any other IPv6
// jail still running.
namespace FwLeaseFile {

// Both return the counts after the call; `released` as in the registry.
// A file that cannot be opened or locked throws; a malformed one is
// reported on stderr and replaced.
// 1.1.127: `others` — what crated's book holds (its users of the same
// sysctls); a last user here does not restore what those still use.
FwLeaseRegistry::Result acquire(const std::string &path, const FwLeaseRegistry::SysctlIo &io,
                                unsigned jid, bool want4, bool want6,
                                const std::function<bool(unsigned jid)> &isLive,
                                bool wantPfil = false,   // 1.1.85
                                const std::function<FwLeasePure::Counts()> &others = {});
FwLeaseRegistry::Result release(const std::string &path, const FwLeaseRegistry::SysctlIo &io,
                                unsigned jid,
                                const std::function<bool(unsigned jid)> &isLive,
                                const std::function<FwLeasePure::Counts()> &others = {});

// 1.1.127: `fn` with the file's leases, under its lock, read only (crated
// asks what root's book holds — FwLeaseRegistry::FwIo::withRootBook).
void withLocked(const std::string &path, const std::function<void(const FwLeasePure::State &)> &fn);

}
