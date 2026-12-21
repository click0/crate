// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "fw_lease_registry.h"

#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

namespace {

const char kSysctl4[] = "net.inet.ip.forwarding";
const char kSysctl6[] = "net.inet6.ip6.forwarding";
const char kSysctlRa6[] = "net.inet6.ip6.rfc6204w3";   // 1.1.83
const char kSysctlPfilMember[] = "net.link.bridge.pfil_member";       // 1.1.85
const char kSysctlPfilLocal[]  = "net.link.bridge.pfil_local_phys";   // 1.1.85

bool slurp(const std::string &path, std::string &out) {
  std::ifstream f(path, std::ios::binary);
  if (!f.is_open()) return false;
  std::ostringstream buf;
  buf << f.rdbuf();
  out = buf.str();
  return true;
}

} // namespace

FwLeaseRegistry::FwLeaseRegistry(std::string path, SysctlIo io)
  : path_(std::move(path)), io_(std::move(io)) {
  std::string text;
  if (!slurp(path_, text)) return;
  std::string err;
  if (!FwLeasePure::parse(text, state_, err))
    throw std::runtime_error("fw_lease_registry: " + path_ + ": " + err);
}

std::string FwLeaseRegistry::acquire(unsigned jid, bool wantSlot, bool want4, bool want6,
                                     Result &out, bool wantPfil,
                                     const std::function<bool(unsigned)> &sameOwner,
                                     unsigned slotQuota, bool *quotaHit,
                                     const std::string &jail) {
  std::lock_guard<std::mutex> g(m_);
  // 1.1.87: drop the leases of jails that died without a clean stop
  // (no release_fw_lease) before taking a new one. Until now that only
  // happened at crated start, so a killed jail left its forwarding /
  // pfil / slot reference held — net.inet.ip.forwarding stayed on, a
  // slot stayed used — for the life of the daemon. Reclaiming here frees
  // the slot for this acquire and restores a sysctl the dead jail was
  // the last to hold. The jail we are acquiring for is live, so it is
  // never the one dropped.
  reconcileLocked_();
  // 1.1.124: a per-user caller's jails share its slot quota; a lease that
  // has its slot already is not asking for another
  if (quotaHit) *quotaHit = false;
  if (wantSlot && slotQuota > 0 && sameOwner) {
    auto it = state_.leases.find(jid);
    const bool hasSlot = it != state_.leases.end() && it->second.slot >= 0;
    const unsigned held = FwLeasePure::slotsHeldBy(state_, sameOwner, jid);
    if (!hasSlot && held >= slotQuota) {
      if (quotaHit) *quotaHit = true;
      return "the operator's jails hold " + std::to_string(held) + " firewall slots already (quota "
           + std::to_string(slotQuota) + ")";
    }
  }
  FwLeasePure::Entry e;
  FwLeasePure::Transition t;
  std::string err;
  if (!FwLeasePure::acquire(state_, jid, wantSlot, want4, want6, e, t, err, wantPfil, firstSlot_,
                            jail))
    return err;
  applyTransitionLocked_(t);
  persistLocked_();
  auto c = FwLeasePure::counts(state_);
  out.slot = e.slot;
  out.fwd4Users = c.fwd4;
  out.fwd6Users = c.fwd6;
  out.natUsers = c.slots;
  out.released = false;
  return "";
}

FwLeaseRegistry::Result FwLeaseRegistry::release(unsigned jid) {
  std::lock_guard<std::mutex> g(m_);
  bool found = false;
  // 1.1.121: the lease's rules go before the lease (and its slot) does
  auto it = state_.leases.find(jid);
  if (it != state_.leases.end()) {
    removeFwLocked_(it->second);
    removePfLocked_(it->second);   // 1.1.122
  }
  auto t = FwLeasePure::release(state_, jid, found);
  if (found) {
    applyTransitionLocked_(t);
    maybeDropSharedNatLocked_();
    persistLocked_();
  }
  auto c = FwLeasePure::counts(state_);
  Result r;
  r.released = found;
  r.fwd4Users = c.fwd4;
  r.fwd6Users = c.fwd6;
  r.natUsers = c.slots;
  return r;
}

void FwLeaseRegistry::setLiveProbe(FwLeasePure::LiveProbe probe) {
  std::lock_guard<std::mutex> g(m_);
  probe_ = std::move(probe);
}

size_t FwLeaseRegistry::reconcile() {
  std::lock_guard<std::mutex> g(m_);
  return reconcileLocked_();
}

// Caller holds m_. 1.1.87: shared by reconcile() and acquire().
size_t FwLeaseRegistry::reconcileLocked_() {
  if (!probe_) return 0;
  size_t dropped = 0;
  std::vector<std::pair<unsigned, FwLeasePure::Entry>> gone;
  auto t = FwLeasePure::reconcile(state_, probe_, dropped, &gone);
  if (dropped) {
    for (auto &d : gone) {
      removeFwLocked_(d.second);   // 1.1.121
      removePfLocked_(d.second);   // 1.1.122
    }
    applyTransitionLocked_(t);
    maybeDropSharedNatLocked_();
    persistLocked_();
  }
  return dropped;
}

// --- 1.1.121: the lease's ipfw rules ---

void FwLeaseRegistry::setFwIo(FwIo io) {
  std::lock_guard<std::mutex> g(m_);
  fwIo_ = std::move(io);
}

void FwLeaseRegistry::runIgnoringLocked_(const std::vector<std::vector<std::string>> &cmds) const {
  if (!fwIo_.ipfw) return;
  for (auto &c : cmds) {
    try { (void)fwIo_.ipfw(c); }
    catch (const std::exception &) {}
  }
}

void FwLeaseRegistry::removeFwLocked_(const FwLeasePure::Entry &e) {
  if (!e.fw.installed) return;
  runIgnoringLocked_(IpfwJailPure::teardown(e.fw.rules, e.fw.nats));
}

// 1.1.122: best effort, like the ipfw side
void FwLeaseRegistry::removePfLocked_(const FwLeasePure::Entry &e) const {
  if (e.pf.anchor.empty() || !fwIo_.pfFlush) return;
  try { (void)fwIo_.pfFlush(e.pf.anchor); }
  catch (const std::exception &) {}
}

void FwLeaseRegistry::maybeDropSharedNatLocked_() {
  if (state_.sharedRules.empty() && state_.sharedNats.empty()) return;
  if (FwLeasePure::sharedNatUsers(state_) > 0) return;
  // 1.1.127: not while root's jails use it — this book only lets go
  withRootBookLocked_([&](const RootBook &rb) {
    if (!rb.sharedNat)
      runIgnoringLocked_(IpfwJailPure::teardown(state_.sharedRules, state_.sharedNats));
    state_.sharedRules.clear();
    state_.sharedNats.clear();
    try { persistLocked_(); } catch (...) {}
  });
}

std::string FwLeaseRegistry::installFw(
    unsigned jid,
    const std::function<std::string(const FwLeasePure::State &, const FwLeasePure::Entry &,
                                    FwInstall &)> &compose,
    int &status) {
  std::lock_guard<std::mutex> g(m_);
  // 1.1.144: a lease left by a jail that had this jid before is not
  // this jail's to install rules in
  reconcileLocked_();
  status = 409;
  auto it = state_.leases.find(jid);
  if (it == state_.leases.end() || it->second.slot < 0)
    return "jid " + std::to_string(jid) + " holds no firewall lease with a slot (acquire_fw_lease first)";
  if (!fwIo_.ipfw) {
    status = 503;
    return "crated has no ipfw to install rules with";
  }
  // a second call for the same jail replaces the first
  removeFwLocked_(it->second);
  it->second.fw = FwLeasePure::Fw();

  FwInstall in;
  if (auto e = compose(state_, it->second, in); !e.empty()) {
    maybeDropSharedNatLocked_();
    persistLocked_();
    return e;
  }
  status = 500;
  // whatever the slot's numbers still hold (a crated or a crate that
  // died before 1.1.121 kept no record of it) goes first
  runIgnoringLocked_(IpfwJailPure::teardown(in.plan.rules, in.plan.nats));

  auto run = [this](const IpfwJailPure::Plan &p, std::string &err) {
    for (auto &c : p.cmds) {
      try { err = fwIo_.ipfw(c); }
      catch (const std::exception &ex) { err = ex.what(); }
      if (!err.empty()) return false;
    }
    return true;
  };
  std::string err;
  bool broughtShared = false;
  if (in.plan.sharedNat && state_.sharedRules.empty() && state_.sharedNats.empty()) {
    // 1.1.127: brought up only when root's jails do not have it up —
    // tearing theirs down and re-creating it lost their translations;
    // recorded either way, so root's last jail leaves it for these
    bool failed = false;
    withRootBookLocked_([&](const RootBook &rb) {
      if (!rb.sharedNat) {
        runIgnoringLocked_(IpfwJailPure::teardown(in.sharedUp.rules, in.sharedUp.nats));
        if (!run(in.sharedUp, err)) {
          runIgnoringLocked_(IpfwJailPure::teardown(in.sharedUp.rules, in.sharedUp.nats));
          failed = true;
          return;
        }
        broughtShared = true;
      }
      state_.sharedRules = in.sharedUp.rules;
      state_.sharedNats = in.sharedUp.nats;
      try { persistLocked_(); } catch (...) {}
    });
    if (failed) {
      persistLocked_();
      return "the shared NAT: " + err;
    }
  }
  if (!run(in.plan, err)) {
    runIgnoringLocked_(IpfwJailPure::teardown(in.plan.rules, in.plan.nats));
    if (broughtShared) maybeDropSharedNatLocked_();
    persistLocked_();
    return err;
  }
  auto &fw = it->second.fw;
  fw.installed = true;
  fw.sharedNat = in.plan.sharedNat;
  fw.rules = in.plan.rules;
  fw.nats = in.plan.nats;
  fw.inbound = in.inbound;
  persistLocked_();
  status = 200;
  return "";
}

// --- 1.1.122: the lease's pf anchor ---

std::string FwLeaseRegistry::installPf(
    unsigned jid, const std::string &anchor,
    const std::function<std::string(const FwLeasePure::State &, const FwLeasePure::Entry &,
                                    PfInstall &)> &compose,
    int &status) {
  std::lock_guard<std::mutex> g(m_);
  reconcileLocked_();   // 1.1.144: as installFw
  status = 409;
  auto it = state_.leases.find(jid);
  if (it == state_.leases.end())
    return "jid " + std::to_string(jid) + " holds no firewall lease (acquire_fw_lease first)";
  if (!fwIo_.pfLoad || !fwIo_.pfFlush) {
    status = 503;
    return "crated has no pf to load an anchor with";
  }
  status = 400;
  if (!FwLeasePure::isJailAnchor(anchor))
    return "'" + anchor + "' is not a crate/<jail> anchor";
  PfInstall in;
  if (auto e = compose(state_, it->second, in); !e.empty())
    return e;
  // a jail renamed since (it cannot be, but the record says what was
  // loaded): the old anchor goes
  if (!it->second.pf.anchor.empty() && it->second.pf.anchor != anchor)
    removePfLocked_(it->second);
  status = 500;
  std::string err;
  try { err = fwIo_.pfLoad(anchor, in.text); }
  catch (const std::exception &ex) { err = ex.what(); }
  if (!err.empty()) {
    try { (void)fwIo_.pfFlush(anchor); } catch (const std::exception &) {}
    it->second.pf = FwLeasePure::Pf();
    persistLocked_();
    return err;
  }
  it->second.pf.anchor = anchor;
  it->second.pf.rdr6 = in.rdr6;
  persistLocked_();
  status = 200;
  return "";
}

void FwLeaseRegistry::setFirstSlot(int slot) {
  std::lock_guard<std::mutex> g(m_);
  firstSlot_ = slot;
}

size_t FwLeaseRegistry::size() const {
  std::lock_guard<std::mutex> g(m_);
  return state_.leases.size();
}

// first: remember the value we found and switch on if needed; last:
// restore only what we changed. Sysctl failures are reported, never
// thrown — the lease bookkeeping must stay consistent with the file.
void FwLeaseRegistry::applyTransition(FwLeasePure::State &state, const FwLeasePure::Transition &t,
                                      const SysctlIo &io) {
  auto get = [&io](const char *name, int dflt) {
    try { return io.get ? io.get(name) : dflt; }
    catch (const std::exception &) { return dflt; }
  };
  auto set = [&io](const char *name, int value) {
    try { if (io.set) io.set(name, value); }
    catch (const std::exception &e) {
      std::cerr << "crate: fw_lease_registry: " << name << ": " << e.what() << std::endl;
    }
  };
  if (t.first4) {
    if (get(kSysctl4, 1) == 0 && io.set) { set(kSysctl4, 1); state.orig4 = 0; }
    else state.orig4 = -1;
  } else if (t.last4) {
    if (state.orig4 == 0) set(kSysctl4, 0);
    state.orig4 = -1;
  }
  if (t.first6) {
    state.orig6 = state.origRa6 = -1;
    if (get(kSysctl6, 1) == 0 && io.set) {
      // 1.1.83: before forwarding goes on, so that no RA falls in between
      if (get(kSysctlRa6, 1) == 0) { set(kSysctlRa6, 1); state.origRa6 = 0; }
      set(kSysctl6, 1); state.orig6 = 0;
    }
  } else if (t.last6) {
    if (state.orig6 == 0) set(kSysctl6, 0);
    if (state.origRa6 == 0) set(kSysctlRa6, 0);
    state.orig6 = state.origRa6 = -1;
  }
  // 1.1.85: the two sysctls that let pf see a bridge member's packets
  // on the member. A sysctl that cannot be read (if_bridge not loaded)
  // is left alone.
  if (t.firstPfil) {
    state.origPfilMember = state.origPfilLocal = -1;
    if (io.set) {
      if (get(kSysctlPfilMember, 1) == 0) { set(kSysctlPfilMember, 1); state.origPfilMember = 0; }
      if (get(kSysctlPfilLocal, 1) == 0)  { set(kSysctlPfilLocal, 1);  state.origPfilLocal = 0; }
    }
  } else if (t.lastPfil) {
    if (state.origPfilLocal == 0)  set(kSysctlPfilLocal, 0);
    if (state.origPfilMember == 0) set(kSysctlPfilMember, 0);
    state.origPfilMember = state.origPfilLocal = -1;
  }
}

void FwLeaseRegistry::withRootBookLocked_(const std::function<void(const RootBook &)> &fn) {
  if (fwIo_.withRootBook) fwIo_.withRootBook(fn);
  else fn(RootBook{});
}

// 1.1.127: a last user here does not restore what root's jails still use
// (the forwarding sysctls); the original value is forgotten instead —
// the sysctl may stay on once both sides are done, never off under a
// jail that needs it. A first user's switch-on is done under root's
// locks too, so root's restore cannot slip between it and the file.
void FwLeaseRegistry::applyTransitionLocked_(const FwLeasePure::Transition &t0) {
  if (!(t0.first4 || t0.last4 || t0.first6 || t0.last6 || t0.firstPfil || t0.lastPfil)) return;
  withRootBookLocked_([&](const RootBook &rb) {
    auto t = t0;
    if (t.last4 && rb.fwd4) { t.last4 = false; state_.orig4 = -1; }
    if (t.last6 && rb.fwd6) { t.last6 = false; state_.orig6 = -1; state_.origRa6 = -1; }
    if (t.lastPfil && rb.pfil) { t.lastPfil = false; state_.origPfilMember = state_.origPfilLocal = -1; }
    applyTransition(state_, t, io_);
    try { persistLocked_(); } catch (...) {}
  });
}

void FwLeaseRegistry::persistLocked_() const {
  std::string tmp = path_ + ".tmp";
  {
    std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
    if (!f.is_open())
      throw std::runtime_error("fw_lease_registry: cannot write " + tmp);
    f << FwLeasePure::serialize(state_);
    f.flush();
    if (!f.good())
      throw std::runtime_error("fw_lease_registry: short write to " + tmp);
  }
  if (std::rename(tmp.c_str(), path_.c_str()) != 0) {
    ::unlink(tmp.c_str());
    throw std::runtime_error("fw_lease_registry: rename " + tmp + " -> " + path_ + " failed");
  }
}

// ---- FwLeaseFile (1.1.83) ----

namespace {

struct LockedFile {
  int fd = -1;
  explicit LockedFile(const std::string &path) {
    fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd == -1)
      throw std::runtime_error("fw lease file " + path + ": " + std::strerror(errno));
    while (::flock(fd, LOCK_EX) == -1) {
      if (errno == EINTR) continue;
      int e = errno; ::close(fd); fd = -1;
      throw std::runtime_error("fw lease file " + path + ": flock: " + std::strerror(e));
    }
  }
  ~LockedFile() { if (fd != -1) ::close(fd); }
  std::string read() const {
    std::string out; char buf[4096]; ssize_t n;
    ::lseek(fd, 0, SEEK_SET);
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) out.append(buf, (size_t)n);
    return out;
  }
  void write(const std::string &text) const {
    if (::ftruncate(fd, 0) == -1 || ::lseek(fd, 0, SEEK_SET) == -1)
      throw std::runtime_error(std::string("fw lease file: truncate: ") + std::strerror(errno));
    size_t off = 0;
    while (off < text.size()) {
      ssize_t n = ::write(fd, text.data() + off, text.size() - off);
      if (n == -1) {
        if (errno == EINTR) continue;
        throw std::runtime_error(std::string("fw lease file: write: ") + std::strerror(errno));
      }
      off += (size_t)n;
    }
  }
};

// 1.1.127: a last user does not restore what the other book still uses
void sparedByOthers(FwLeasePure::State &st, FwLeasePure::Transition &t,
                    const std::function<FwLeasePure::Counts()> &others) {
  if (!others || !(t.last4 || t.last6 || t.lastPfil)) return;
  const auto c = others();
  if (t.last4 && c.fwd4) { t.last4 = false; st.orig4 = -1; }
  if (t.last6 && c.fwd6) { t.last6 = false; st.orig6 = -1; st.origRa6 = -1; }
  if (t.lastPfil && c.pfil) { t.lastPfil = false; st.origPfilMember = st.origPfilLocal = -1; }
}

// Load and drop the leases of jails that are gone (a killed `crate run`).
FwLeasePure::State loadReconciled(const LockedFile &f, const std::string &path,
                                  const FwLeaseRegistry::SysctlIo &io,
                                  const std::function<bool(unsigned)> &isLive,
                                  const std::function<FwLeasePure::Counts()> &others = {}) {
  FwLeasePure::State st;
  std::string err;
  if (!FwLeasePure::parse(f.read(), st, err)) {
    std::cerr << "crate: fw lease file " << path << ": " << err << " — starting it over" << std::endl;
    st = FwLeasePure::State{};
  }
  if (isLive) {
    size_t dropped = 0;
    // 1.1.144: root's book keeps no names — its probe is the jid's
    auto t = FwLeasePure::reconcile(st, [&](unsigned jid, const std::string &) {
      return isLive(jid);
    }, dropped);
    sparedByOthers(st, t, others);   // 1.1.127
    if (dropped) FwLeaseRegistry::applyTransition(st, t, io);
  }
  return st;
}

FwLeaseRegistry::Result resultOf(const FwLeasePure::State &st) {
  auto c = FwLeasePure::counts(st);
  FwLeaseRegistry::Result r;
  r.fwd4Users = c.fwd4;
  r.fwd6Users = c.fwd6;
  r.natUsers = c.slots;
  return r;
}

} // namespace

namespace FwLeaseFile {

FwLeaseRegistry::Result acquire(const std::string &path, const FwLeaseRegistry::SysctlIo &io,
                                unsigned jid, bool want4, bool want6,
                                const std::function<bool(unsigned)> &isLive, bool wantPfil,
                                const std::function<FwLeasePure::Counts()> &others) {
  LockedFile f(path);
  auto st = loadReconciled(f, path, io, isLive, others);
  FwLeasePure::Entry e;
  FwLeasePure::Transition t;
  std::string err;
  if (!FwLeasePure::acquire(st, jid, /*wantSlot=*/false, want4, want6, e, t, err, wantPfil))
    throw std::runtime_error("fw lease file " + path + ": " + err);
  FwLeaseRegistry::applyTransition(st, t, io);
  f.write(FwLeasePure::serialize(st));
  return resultOf(st);
}

FwLeaseRegistry::Result release(const std::string &path, const FwLeaseRegistry::SysctlIo &io,
                                unsigned jid,
                                const std::function<bool(unsigned)> &isLive,
                                const std::function<FwLeasePure::Counts()> &others) {
  LockedFile f(path);
  auto st = loadReconciled(f, path, io, isLive, others);
  bool found = false;
  auto t = FwLeasePure::release(st, jid, found);
  sparedByOthers(st, t, others);   // 1.1.127
  if (found) FwLeaseRegistry::applyTransition(st, t, io);
  f.write(FwLeasePure::serialize(st));
  auto r = resultOf(st);
  r.released = found;
  return r;
}

void withLocked(const std::string &path, const std::function<void(const FwLeasePure::State &)> &fn) {
  LockedFile f(path);
  FwLeasePure::State st;
  std::string err;
  if (!FwLeasePure::parse(f.read(), st, err)) st = FwLeasePure::State{};
  fn(st);
}

}
