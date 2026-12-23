// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "fw_lease_pure.h"

#include <set>
#include <sstream>
#include <vector>

namespace FwLeasePure {

Counts counts(const State &s) {
  Counts c;
  for (auto &kv : s.leases) {
    if (kv.second.fwd4) c.fwd4++;
    if (kv.second.fwd6) c.fwd6++;
    if (kv.second.slot >= 0) c.slots++;
    if (kv.second.pfil) c.pfil++;
  }
  return c;
}

int lowestFreeSlot(const State &s, int maxSlots, int minSlot) {
  std::set<int> used;
  for (auto &kv : s.leases)
    if (kv.second.slot >= 0) used.insert(kv.second.slot);
  for (int i = minSlot < 0 ? 0 : minSlot; i < maxSlots; i++)
    if (!used.count(i)) return i;
  return -1;
}

namespace {

Transition diff(const Counts &before, const Counts &after) {
  Transition t;
  t.first4 = before.fwd4 == 0 && after.fwd4 > 0;
  t.last4  = before.fwd4 > 0 && after.fwd4 == 0;
  t.first6 = before.fwd6 == 0 && after.fwd6 > 0;
  t.last6  = before.fwd6 > 0 && after.fwd6 == 0;
  t.firstPfil = before.pfil == 0 && after.pfil > 0;
  t.lastPfil  = before.pfil > 0 && after.pfil == 0;
  return t;
}

bool parseInt(const std::string &f, long long lo, long long hi, long long &out) {
  if (f.empty() || f.size() > 12) return false;
  size_t i = 0;
  bool neg = false;
  if (f[0] == '-') { neg = true; i = 1; if (f.size() == 1) return false; }
  long long v = 0;
  for (; i < f.size(); i++) {
    if (f[i] < '0' || f[i] > '9') return false;
    v = v * 10 + (f[i] - '0');
  }
  if (neg) v = -v;
  if (v < lo || v > hi) return false;
  out = v;
  return true;
}

std::vector<std::string> splitTabs(const std::string &line) {
  std::vector<std::string> f;
  std::string cur;
  for (char c : line) {
    if (c == '\t') { f.push_back(cur); cur.clear(); }
    else cur.push_back(c);
  }
  f.push_back(cur);
  return f;
}

} // anon

bool sameJail(const std::string &recorded, const std::string &live) {
  return recorded.empty() || recorded == live;
}

bool storableJailName(const std::string &name) {
  if (name.empty() || name.size() > 255) return false;
  for (unsigned char c : name)
    if (c < 0x20 || c == 0x7f) return false;
  return true;
}

bool acquire(State &s, unsigned jid, bool wantSlot, bool want4, bool want6,
             Entry &out, Transition &t, std::string &err, bool wantPfil, int minSlot,
             const std::string &jail) {
  err.clear();
  t = Transition{};
  Counts before = counts(s);
  Entry e;
  auto it = s.leases.find(jid);
  if (it != s.leases.end()) e = it->second;
  if (wantSlot && e.slot < 0) {
    int slot = lowestFreeSlot(s, kMaxSlots, minSlot);
    if (slot < 0) {
      err = "no free firewall slot (" + std::to_string(kMaxSlots - (minSlot < 0 ? 0 : minSlot)) + " in use)";
      return false;
    }
    e.slot = slot;
  }
  if (want4) e.fwd4 = true;
  if (want6) e.fwd6 = true;
  if (wantPfil) e.pfil = true;
  if (e.jail.empty() && storableJailName(jail)) e.jail = jail;   // 1.1.144
  s.leases[jid] = e;
  out = e;
  t = diff(before, counts(s));
  return true;
}

Transition release(State &s, unsigned jid, bool &found) {
  Counts before = counts(s);
  auto it = s.leases.find(jid);
  found = it != s.leases.end();
  if (found) s.leases.erase(it);
  return diff(before, counts(s));
}

Transition reconcile(State &s, const LiveProbe &isLive,
                     size_t &dropped,
                     std::vector<std::pair<unsigned, Entry>> *droppedEntries) {
  dropped = 0;
  Counts before = counts(s);
  for (auto it = s.leases.begin(); it != s.leases.end();) {
    if (isLive(it->first, it->second.jail)) { ++it; continue; }
    if (droppedEntries) droppedEntries->emplace_back(it->first, it->second);
    it = s.leases.erase(it);
    dropped++;
  }
  return diff(before, counts(s));
}

unsigned sharedNatUsers(const State &s) {
  unsigned n = 0;
  for (auto &kv : s.leases)
    if (kv.second.fw.installed && kv.second.fw.sharedNat) n++;
  return n;
}

unsigned slotsHeldBy(const State &s, const std::function<bool(unsigned jid)> &isOwners,
                     unsigned exceptJid) {
  unsigned n = 0;
  for (auto &kv : s.leases)
    if (kv.first != exceptJid && kv.second.slot >= 0 && isOwners && isOwners(kv.first)) n++;
  return n;
}

unsigned inboundClash(const State &s, unsigned jid, const IpfwJailPure::PortMap &m) {
  for (auto &kv : s.leases) {
    if (kv.first == jid) continue;
    if (kv.second.fw.installed)
      for (auto &o : kv.second.fw.inbound)
        if (IpfwJailPure::hostPortsOverlap(o, m)) return kv.first;
    for (auto &o : kv.second.pf.rdr6)   // 1.1.122
      if (IpfwJailPure::hostPortsOverlap(o, m)) return kv.first;
  }
  return 0;
}

bool isJailAnchor(const std::string &anchor) {
  static const std::string kPrefix = "crate/";
  if (anchor.size() <= kPrefix.size() || anchor.size() > kPrefix.size() + 255
      || anchor.compare(0, kPrefix.size(), kPrefix) != 0)
    return false;
  const std::string name = anchor.substr(kPrefix.size());
  if (name[0] == '.' || name[0] == '-') return false;
  for (char c : name)
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
          || c == '_' || c == '.' || c == '-'))
      return false;
  return true;
}

// 1.1.127
std::string jailAnchor(const std::string &jailName, bool perUser, unsigned long uid) {
  std::string a = "crate/" + jailName;
  if (perUser) a += "_u" + std::to_string(uid);
  return a;
}

bool tenantAnchor(const std::string &rest, std::string &jail, unsigned long &uid) {
  const size_t us = rest.rfind("_u");
  if (us == std::string::npos || us == 0 || us + 2 >= rest.size()) return false;
  const std::string digits = rest.substr(us + 2);
  if (digits.size() > 10) return false;
  for (char c : digits)
    if (c < '0' || c > '9') return false;
  if (digits.size() > 1 && digits[0] == '0') return false;   // one spelling per uid
  const unsigned long long v = std::stoull(digits);
  if (v > 0xffffffffULL) return false;
  jail = rest.substr(0, us);
  uid = (unsigned long)v;
  return true;
}

bool isAnchorOf(const std::string &rest, const std::string &jailName) {
  if (jailName.empty()) return false;
  if (rest == jailName) return true;
  std::string jail;
  unsigned long uid = 0;
  return tenantAnchor(rest, jail, uid) && jail == jailName;
}

namespace {

std::string csv(const std::vector<unsigned> &v) {
  if (v.empty()) return "-";
  std::string out;
  for (auto n : v) out += (out.empty() ? "" : ",") + std::to_string(n);
  return out;
}

bool parseCsv(const std::string &f, std::vector<unsigned> &out) {
  out.clear();
  if (f == "-") return true;
  std::string cur;
  for (size_t i = 0; i <= f.size(); i++) {
    if (i == f.size() || f[i] == ',') {
      long long v;
      if (!parseInt(cur, 1, 65534, v)) return false;
      out.push_back((unsigned)v);
      cur.clear();
    } else {
      cur.push_back(f[i]);
    }
  }
  return out.size() <= 64;
}

}

std::string serialize(const State &s) {
  std::ostringstream o;
  o << "# crate fw leases v1\n";
  // 1.1.85: the pfil fields only when they say something
  const bool pfil = counts(s).pfil > 0 || s.origPfilMember != -1 || s.origPfilLocal != -1;
  o << "orig4\t" << s.orig4 << "\torig6\t" << s.orig6 << "\torigra6\t" << s.origRa6;
  if (pfil) o << "\torigpfm\t" << s.origPfilMember << "\torigpfl\t" << s.origPfilLocal;
  o << "\n";
  for (auto &kv : s.leases) {
    o << kv.first << '\t' << kv.second.slot << '\t'
      << (kv.second.fwd4 ? 1 : 0) << '\t' << (kv.second.fwd6 ? 1 : 0);
    if (pfil) o << '\t' << (kv.second.pfil ? 1 : 0);
    o << '\n';
  }
  // 1.1.121: what crated installed, after the leases it belongs to
  if (!s.sharedRules.empty() || !s.sharedNats.empty())
    o << "sharednat\t" << csv(s.sharedRules) << '\t' << csv(s.sharedNats) << '\n';
  for (auto &kv : s.leases) {
    const Fw &fw = kv.second.fw;
    if (!fw.installed) continue;
    const auto in = IpfwJailPure::formatPortMaps(fw.inbound);
    o << "fw\t" << kv.first << '\t' << (fw.sharedNat ? 1 : 0) << '\t' << csv(fw.rules)
      << '\t' << csv(fw.nats) << '\t' << (in.empty() ? "-" : in) << '\n';
  }
  // 1.1.122: the anchors crated loaded
  for (auto &kv : s.leases) {
    const Pf &pf = kv.second.pf;
    if (pf.anchor.empty()) continue;
    const auto r6 = IpfwJailPure::formatPortMaps(pf.rdr6);
    o << "pf\t" << kv.first << '\t' << pf.anchor << '\t' << (r6.empty() ? "-" : r6) << '\n';
  }
  // 1.1.144: the jail each lease was taken for
  for (auto &kv : s.leases)
    if (storableJailName(kv.second.jail))
      o << "jail\t" << kv.first << '\t' << kv.second.jail << '\n';
  return o.str();
}

bool parse(const std::string &text, State &out, std::string &err) {
  State st;
  std::istringstream in(text);
  std::string line;
  size_t lineNo = 0;
  while (std::getline(in, line)) {
    lineNo++;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty() || line[0] == '#') continue;
    auto f = splitTabs(line);
    // 1.1.83: origra6 is optional — a file written by 1.1.57..1.1.82 has
    // the first four fields only.
    // 1.1.85: origpfm / origpfl after it, when a pfil reference is held.
    const bool origLine = f.size() >= 4 && f[0] == "orig4" && f[2] == "orig6"
        && (f.size() == 4 || (f.size() >= 6 && f[4] == "origra6"))
        && (f.size() == 4 || f.size() == 6
            || (f.size() == 10 && f[6] == "origpfm" && f[8] == "origpfl"));
    // 1.1.121: the shared NAT and the rules crated installed per lease
    if (f[0] == "sharednat") {
      if (f.size() != 3 || !parseCsv(f[1], st.sharedRules) || !parseCsv(f[2], st.sharedNats)) {
        err = "line " + std::to_string(lineNo) + ": bad sharednat line";
        return false;
      }
      continue;
    }
    if (f[0] == "fw") {
      long long jid, shared;
      Fw fw;
      fw.installed = true;
      if (f.size() != 6 || !parseInt(f[1], 1, kMaxJid, jid) || !parseInt(f[2], 0, 1, shared)
          || !parseCsv(f[3], fw.rules) || !parseCsv(f[4], fw.nats)
          || !(f[5] == "-" || IpfwJailPure::parsePortMaps(f[5], fw.inbound).empty())) {
        err = "line " + std::to_string(lineNo) + ": bad fw line";
        return false;
      }
      fw.sharedNat = shared == 1;
      auto it = st.leases.find((unsigned)jid);
      if (it == st.leases.end() || it->second.fw.installed) {
        err = "line " + std::to_string(lineNo) + ": fw line for no lease, or a second one, of jid " + f[1];
        return false;
      }
      it->second.fw = fw;
      continue;
    }
    if (f[0] == "pf") {   // 1.1.122
      long long jid;
      Pf pf;
      if (f.size() != 4 || !parseInt(f[1], 1, kMaxJid, jid) || !isJailAnchor(f[2])
          || !(f[3] == "-" || IpfwJailPure::parsePortMaps(f[3], pf.rdr6).empty())) {
        err = "line " + std::to_string(lineNo) + ": bad pf line";
        return false;
      }
      pf.anchor = f[2];
      auto it = st.leases.find((unsigned)jid);
      if (it == st.leases.end() || !it->second.pf.anchor.empty()) {
        err = "line " + std::to_string(lineNo) + ": pf line for no lease, or a second one, of jid " + f[1];
        return false;
      }
      it->second.pf = pf;
      continue;
    }
    if (f[0] == "jail") {   // 1.1.144
      long long jid;
      if (f.size() != 3 || !parseInt(f[1], 1, kMaxJid, jid) || !storableJailName(f[2])) {
        err = "line " + std::to_string(lineNo) + ": bad jail line";
        return false;
      }
      auto it = st.leases.find((unsigned)jid);
      if (it == st.leases.end() || !it->second.jail.empty()) {
        err = "line " + std::to_string(lineNo) + ": jail line for no lease, or a second one, of jid " + f[1];
        return false;
      }
      it->second.jail = f[2];
      continue;
    }
    if (origLine) {
      long long a, b, c = -1, pm = -1, pl = -1;
      if (!parseInt(f[1], -1, 1, a) || !parseInt(f[3], -1, 1, b)
          || (f.size() >= 6 && !parseInt(f[5], -1, 1, c))
          || (f.size() == 10 && (!parseInt(f[7], -1, 1, pm) || !parseInt(f[9], -1, 1, pl)))) {
        err = "line " + std::to_string(lineNo) + ": bad orig values";
        return false;
      }
      st.orig4 = (int)a; st.orig6 = (int)b; st.origRa6 = (int)c;
      st.origPfilMember = (int)pm; st.origPfilLocal = (int)pl;
      continue;
    }
    if (f.size() != 4 && f.size() != 5) {
      err = "line " + std::to_string(lineNo) + ": expected 4 or 5 tab-separated fields";
      return false;
    }
    long long jid, slot, f4, f6, fp = 0;
    if (!parseInt(f[0], 1, kMaxJid, jid) || !parseInt(f[1], -1, kMaxSlots - 1, slot)
        || !parseInt(f[2], 0, 1, f4) || !parseInt(f[3], 0, 1, f6)
        || (f.size() == 5 && !parseInt(f[4], 0, 1, fp))) {
      err = "line " + std::to_string(lineNo) + ": bad field value";
      return false;
    }
    Entry e;
    e.slot = (int)slot; e.fwd4 = f4 == 1; e.fwd6 = f6 == 1; e.pfil = fp == 1;
    if (!st.leases.emplace((unsigned)jid, e).second) {
      err = "line " + std::to_string(lineNo) + ": duplicate jid " + f[0];
      return false;
    }
  }
  // a slot held twice is corruption, not a state we can reason about
  std::set<int> seen;
  for (auto &kv : st.leases)
    if (kv.second.slot >= 0 && !seen.insert(kv.second.slot).second) {
      err = "slot " + std::to_string(kv.second.slot) + " held by two leases";
      return false;
    }
  out = std::move(st);
  err.clear();
  return true;
}

}
