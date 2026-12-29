// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Daemon-owned, thread-safe wrapper around JidOwnerRegistryPure.
//
// Holds the live jid->owner map and persists it to disk so a daemon
// restart doesn't drop authorization state for jails that survived.
// Construction loads the file (if any); every mutation atomically
// re-writes it (temp file + rename, so a torn write can never corrupt
// the live file). All methods are safe to call from multiple threads.
//
// The pure layer (lib/jid_owner_registry_pure.{h,cpp}) owns the data
// model + on-disk format; this layer only adds locking and I/O.

#pragma once

#include "jid_owner_registry_pure.h"
#include "privops_authz_pure.h"

#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <utility>

class JidOwnerRegistry {
 public:
  // `path` is the on-disk TSV (typically /var/db/crate/jid_owners.tsv).
  // Constructor never throws on a missing file — the registry just
  // starts empty. A malformed existing file IS surfaced (throws), so an
  // operator notices instead of silently losing entries.
  explicit JidOwnerRegistry(std::string path);

  // Record a jail the daemon just created. Idempotent: re-recording
  // with the same jid replaces the entry (covers a pathological case
  // where the kernel reuses a jid we didn't get to forget yet).
  void recordCreate(unsigned jid, uint32_t uid,
                    const std::string &name, const std::string &path);

  // Forget a jail by jid. Returns true if an entry was removed.
  bool forgetByJid(unsigned jid);

  // Forget a jail by name (DestroyJail carries the name, not the jid).
  // Returns true if an entry was removed.
  bool forgetByName(const std::string &name);

  // Look up by jid. Returns {known=false} on miss.
  PrivOpsAuthzPure::Owner lookupByJid(unsigned jid) const;

  // Look up by jail name. Returns {known=false} on miss.
  PrivOpsAuthzPure::Owner lookupByName(const std::string &name) const;

  // Look up by path — longest-prefix, slash-anchored: `path` is owned
  // by jail J if path == J.path or starts with J.path + "/".
  // Returns {known=false} when no registered jail's path is a prefix
  // of `path` (the bootstrap concession applies at the authz layer).
  PrivOpsAuthzPure::Owner lookupByPath(const std::string &path) const;

  // Build an OwnerLookup that the privops authz layer can call. The
  // returned struct captures `this` by reference — the registry must
  // outlive the lookup (true in crated's main thread lifetime).
  PrivOpsAuthzPure::OwnerLookup makeLookup() const;

  // Convenience for the bootstrap path in daemon/main.cpp and for
  // tests. Number of entries currently held.
  size_t size() const;

  // 1.1.173: what is recorded now, by jid — for crated's pass over the
  // jails that are there when it starts (rootless.cpuset). A copy: the
  // caller asks the kernel about each without holding the registry.
  JidOwnerRegistryPure::EntryMap entries() const;

  // 1.1.36: install the live-jail probe (JidOwnerRegistryPure::LiveProbe
  // — true iff a jail with that jid exists and has that name). Once set,
  // (a) reconcile() drops every entry the probe rejects and persists,
  // and (b) lookupByJid / lookupByName re-check a HIT against the probe
  // and, if the jail is gone or the jid now carries another name,
  // forget the entry and report unknown. byPath is not re-checked: a
  // stale path entry for a stopped jail can only produce a *deny* for
  // a foreign caller (conservative) or an allow for its own owner.
  void setLiveProbe(JidOwnerRegistryPure::LiveProbe probe);

  // 1.1.126 (the privops audit): "is any jail live with this jid / name".
  // The grace list answers only for a jid / name nothing holds now: a jail
  // the registry does not record (root's, jail.conf's) that took the jid or
  // name of a forgotten tenant jail used to be handed to that tenant.
  // Unset: the grace list does not answer at all (fail closed).
  void setInUseProbes(std::function<bool(unsigned jid)> jidInUse,
                      std::function<bool(const std::string &name)> nameInUse);

  // Drop every entry the probe rejects; returns the count. Called by
  // daemon/main.cpp right after loading the file, before the privops
  // listener starts. No-op without a probe.
  size_t reconcile();

 private:
  std::string                              path_;
  JidOwnerRegistryPure::EntryMap           entries_;
  JidOwnerRegistryPure::LiveProbe          probe_;
  std::function<bool(unsigned)>            jidInUse_;    // 1.1.126
  std::function<bool(const std::string &)> nameInUse_;
  mutable std::mutex                       m_;

  // 1.1.87: a bounded, in-memory grace list of jails forgotten by
  // forgetByJid / forgetByName. A jail's own teardown (crate run or
  // crate stop) sends destroy_jail FIRST and then flush_pf_anchor and
  // release_fw_lease for the same jail; since 1.1.86 those trailing
  // self-referential calls were denied for a per-user caller because
  // the jail was already forgotten. lookupByJid / lookupByName fall
  // back to this list so the ORIGINAL owner can still clean up its own
  // just-destroyed jail — but not take it over: a live entry (a reused
  // jid/name recorded again) always wins, and recordCreate drops any
  // tombstone for the jid it records. Not persisted: teardown happens
  // within the same crated lifetime as the create.
  std::deque<std::pair<unsigned, JidOwnerRegistryPure::Entry>> recentlyForgotten_;
  static constexpr size_t kMaxRecentlyForgotten = 256;
  void rememberForgottenLocked_(unsigned jid, const JidOwnerRegistryPure::Entry &e);

  // Caller MUST hold `m_`. If a probe is installed and rejects the
  // entry at `it`, erase it, persist, and return true (stale).
  bool dropIfStaleLocked_(JidOwnerRegistryPure::EntryMap::iterator it) const;

  // Caller MUST hold `m_`. Atomic write: tmpfile + rename.
  void persistLocked_() const;
};
