// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "jid_owner_registry.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {

// Read entire file. Throws on read error other than ENOENT (which is
// "no file yet" -> empty registry, valid).
bool slurp(const std::string &path, std::string &out) {
  std::ifstream f(path, std::ios::binary);
  if (!f.is_open()) return false;     // missing file is fine
  std::ostringstream buf;
  buf << f.rdbuf();
  out = buf.str();
  return true;
}

} // namespace

JidOwnerRegistry::JidOwnerRegistry(std::string path) : path_(std::move(path)) {
  std::string text;
  if (!slurp(path_, text)) return;    // file doesn't exist -> empty registry
  std::string err;
  if (!JidOwnerRegistryPure::parse(text, entries_, err))
    throw std::runtime_error("jid_owner_registry: " + path_ + ": " + err);
}

void JidOwnerRegistry::recordCreate(unsigned jid, uint32_t uid,
                                    const std::string &name,
                                    const std::string &path) {
  std::lock_guard<std::mutex> g(m_);
  JidOwnerRegistryPure::Entry e;
  e.uid  = uid;
  e.name = name;
  e.path = path;
  entries_[jid] = std::move(e);       // replaces if present (idempotent)
  // 1.1.87: a reused jid is live again — drop any grace tombstone for it
  // so the stale owner can never shadow the new one.
  for (auto it = recentlyForgotten_.begin(); it != recentlyForgotten_.end();) {
    if (it->first == jid) it = recentlyForgotten_.erase(it);
    else ++it;
  }
  persistLocked_();
}

// Caller holds m_. 1.1.87: record a just-forgotten entry in the bounded
// grace list (oldest evicted first).
void JidOwnerRegistry::rememberForgottenLocked_(unsigned jid,
                                                const JidOwnerRegistryPure::Entry &e) {
  for (auto it = recentlyForgotten_.begin(); it != recentlyForgotten_.end();) {
    if (it->first == jid) it = recentlyForgotten_.erase(it);   // keep the latest
    else ++it;
  }
  recentlyForgotten_.emplace_back(jid, e);
  while (recentlyForgotten_.size() > kMaxRecentlyForgotten)
    recentlyForgotten_.pop_front();
}

bool JidOwnerRegistry::forgetByJid(unsigned jid) {
  std::lock_guard<std::mutex> g(m_);
  auto it = entries_.find(jid);
  if (it == entries_.end()) return false;
  rememberForgottenLocked_(jid, it->second);   // 1.1.87
  entries_.erase(it);
  persistLocked_();
  return true;
}

bool JidOwnerRegistry::forgetByName(const std::string &name) {
  std::lock_guard<std::mutex> g(m_);
  for (auto it = entries_.begin(); it != entries_.end(); ++it) {
    if (it->second.name == name) {
      rememberForgottenLocked_(it->first, it->second);   // 1.1.87
      entries_.erase(it);
      persistLocked_();
      return true;
    }
  }
  return false;
}

void JidOwnerRegistry::setInUseProbes(std::function<bool(unsigned)> jidInUse,
                                      std::function<bool(const std::string &)> nameInUse) {
  std::lock_guard<std::mutex> g(m_);
  jidInUse_ = std::move(jidInUse);
  nameInUse_ = std::move(nameInUse);
}

void JidOwnerRegistry::setLiveProbe(JidOwnerRegistryPure::LiveProbe probe) {
  std::lock_guard<std::mutex> g(m_);
  probe_ = std::move(probe);
}

size_t JidOwnerRegistry::reconcile() {
  std::lock_guard<std::mutex> g(m_);
  if (!probe_) return 0;
  size_t dropped = JidOwnerRegistryPure::reconcile(entries_, probe_);
  if (dropped) persistLocked_();
  return dropped;
}

bool JidOwnerRegistry::dropIfStaleLocked_(JidOwnerRegistryPure::EntryMap::iterator it) const {
  if (!probe_) return false;
  if (probe_(it->first, it->second)) return false;
  // lookup*() are const for the authz layer's benefit; the registry is
  // logically const (a stale row carries no information), so the erase
  // is an allowed cache eviction.
  auto &self = const_cast<JidOwnerRegistry &>(*this);
  // 1.1.87: the jail is gone, but this may be its OWN teardown looking
  // itself up (crate(1) often sends destroy_jail by the jid-as-name,
  // whose forget misses, so the entry is evicted here instead of by
  // forget*). Remember it in the grace list first, so the same lookup's
  // fallback — and the caller's trailing release_fw_lease / flush_pf_anchor
  // — still authorize for the owner.
  self.rememberForgottenLocked_(it->first, it->second);
  self.entries_.erase(it);
  try { persistLocked_(); } catch (...) { /* best-effort bookkeeping */ }
  return true;
}

PrivOpsAuthzPure::Owner JidOwnerRegistry::lookupByJid(unsigned jid) const {
  std::lock_guard<std::mutex> g(m_);
  PrivOpsAuthzPure::Owner o;
  auto &self = const_cast<JidOwnerRegistry &>(*this);
  auto it = self.entries_.find(jid);
  if (it != self.entries_.end() && !dropIfStaleLocked_(it)) {
    o.known = true;
    o.uid   = it->second.uid;
    return o;
  }
  // 1.1.87: grace fallback — a just-destroyed jail, so its own owner's
  // trailing teardown (release_fw_lease) still authorizes.
  // 1.1.126: only for a jid no jail holds now (another jail on it is not
  // the forgotten one's)
  if (!jidInUse_ || jidInUse_(jid)) return o;
  for (auto rit = recentlyForgotten_.rbegin(); rit != recentlyForgotten_.rend(); ++rit)
    if (rit->first == jid) { o.known = true; o.uid = rit->second.uid; break; }
  return o;
}

PrivOpsAuthzPure::Owner JidOwnerRegistry::lookupByName(const std::string &name) const {
  std::lock_guard<std::mutex> g(m_);
  PrivOpsAuthzPure::Owner o;
  unsigned jid; JidOwnerRegistryPure::Entry e;
  auto &self = const_cast<JidOwnerRegistry &>(*this);
  // 1.1.96: a stale FIRST row of this name used to end the search — it
  // was dropped and "unknown" returned although a live jail of the same
  // name had a row further on. Drop stale matches and look again; each
  // pass erases one row, so this ends.
  while (JidOwnerRegistryPure::lookupByName(self.entries_, name, jid, e)) {
    auto it = self.entries_.find(jid);
    if (it == self.entries_.end()) break;   // defensive
    if (!dropIfStaleLocked_(it)) {
      o.known = true;
      o.uid   = e.uid;
      return o;
    }
  }
  // 1.1.87: grace fallback — the jail's own owner can still flush its
  // pf anchor (crate/<name>) right after destroy_jail forgot it.
  // 1.1.126: only for a name no jail holds now
  if (!nameInUse_ || nameInUse_(name)) return o;
  for (auto rit = recentlyForgotten_.rbegin(); rit != recentlyForgotten_.rend(); ++rit)
    if (rit->second.name == name) { o.known = true; o.uid = rit->second.uid; break; }
  return o;
}

PrivOpsAuthzPure::Owner JidOwnerRegistry::lookupByPath(const std::string &path) const {
  std::lock_guard<std::mutex> g(m_);
  PrivOpsAuthzPure::Owner o;
  unsigned jid; JidOwnerRegistryPure::Entry e;
  auto &self = const_cast<JidOwnerRegistry &>(*this);
  // 1.1.96: byJid / byName drop rows of jails that are gone; byPath
  // answered from them (contrary to daemon/main.cpp and trust-model.md).
  // Drop a stale best match and look again — the next-longest live
  // prefix, or none. With none, checkOwnedPath falls back to the
  // caller's own slice, so an owner's teardown inside it still passes.
  while (JidOwnerRegistryPure::findOwnerByPath(self.entries_, path, jid, e)) {
    auto it = self.entries_.find(jid);
    if (it == self.entries_.end()) break;   // defensive
    if (!dropIfStaleLocked_(it)) {
      o.known = true;
      o.uid   = e.uid;
      break;
    }
  }
  return o;
}

PrivOpsAuthzPure::OwnerLookup JidOwnerRegistry::makeLookup() const {
  PrivOpsAuthzPure::OwnerLookup l;
  // Capture by-ref: the registry outlives the dispatcher (held by main).
  l.byJid  = [this](unsigned jid)            { return this->lookupByJid(jid); };
  l.byName = [this](const std::string &name) { return this->lookupByName(name); };
  l.byPath = [this](const std::string &path) { return this->lookupByPath(path); };
  return l;
}

size_t JidOwnerRegistry::size() const {
  std::lock_guard<std::mutex> g(m_);
  return entries_.size();
}

JidOwnerRegistryPure::EntryMap JidOwnerRegistry::entries() const {
  std::lock_guard<std::mutex> g(m_);
  return entries_;
}

void JidOwnerRegistry::persistLocked_() const {
  // Atomic write: tmpfile + rename. A torn fsync of the tmp file is
  // fine — the live file is only swapped after the tmp is fully written.
  std::string tmp = path_ + ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f.is_open())
      throw std::runtime_error("jid_owner_registry: cannot open " + tmp);
    f << JidOwnerRegistryPure::serialize(entries_);
    if (!f.good())
      throw std::runtime_error("jid_owner_registry: write failed for " + tmp);
  }
  if (::rename(tmp.c_str(), path_.c_str()) != 0) {
    int e = errno;
    ::unlink(tmp.c_str());
    throw std::runtime_error("jid_owner_registry: rename to " + path_ +
                             " failed: " + std::to_string(e));
  }
}
