// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Interface -> owner registry — pure data + serde (1.1.43).
//
// An epair half belongs to whoever's create_epair made it. Until now the
// interface-named privops verbs (configure_iface's ifname, teardown_iface,
// bridge_add_member / bridge_del_member's member, reclaim_iface_from_vnet,
// set_iface_up, disable_iface_offload, set_iface_inet_addr, set_iface_mac)
// were host-global: any privops-group member could tear down another
// tenant's epair, pull it off the bridge, or move a HOST NIC into their
// own vnet. This registry gives the authz gate the missing answer, the
// same way lib/jid_owner_registry_pure.h does for jids.
//
// Pure: in-memory map + stable on-disk text form. The side-effectful
// wrapper (file I/O, mutex, live probe) is lib/iface_owner_registry.{h,cpp}.
//
// On-disk format: one entry per line, two or (1.1.146) three
// tab-separated columns:
//
//     <ifname>\t<uid>[\t<stamp>]\n
//
// Blank lines and lines starting with `#` are ignored; any other
// malformed line fails the whole parse (fail closed, like the jid file).

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>

namespace IfaceOwnerRegistryPure {

// 1.1.146: `stamp` tells the epair from another of its name (the kernel
// gives a freed unit, and its interface index, to the next epair). It is
// what the probe said of the host half when the pair was recorded; ""
// when not known, as in a file from before 1.1.146.
struct Entry {
  uint32_t    uid = 0;
  std::string stamp;
  bool operator==(const Entry &o) const { return uid == o.uid && stamp == o.stamp; }
};

// ifname -> entry. std::map keeps the serialized form stable.
using EntryMap = std::map<std::string, Entry>;

// 1.1.146: a stamp as the file keeps it: 1..64 of [0-9a-z.-].
bool isStamp(const std::string &s);

std::string serialize(const EntryMap &entries);
bool parse(const std::string &text, EntryMap &out, std::string &err);

// "epair<N>a" / "epair<N>b" (N decimal, at least one digit, no leading
// junk). Only epair halves are ever recorded: they are the one kind of
// interface a tenant legitimately creates. Anything else a per-user
// caller names (em0, bridge0, lagg0, vlan…) is host state.
bool isEpairName(const std::string &name);

// The other half of an epair: "epair3a" <-> "epair3b". Empty when
// `name` is not an epair name.
std::string peerHalf(const std::string &name);

// The host-visible half ("epair<N>a") for either half; empty when not
// an epair. Reconciliation probes this one: the b half usually lives
// inside a jail's vnet and is invisible to the host's interface list,
// so its liveness is that of the pair.
std::string hostHalf(const std::string &name);

// The daemon's probe: the stamp of the host's interface of that name, ""
// when there is none (1.1.146; up to 1.1.145 a bool, whether it exists).
// It is asked about hostHalf(entry), so both halves share one answer.
using LiveProbe = std::function<std::string(const std::string &ifname)>;

// 1.1.146: is the interface stamped `live` the one the entry is for? One
// with no stamp goes by its name, and takes the stamp found now, so that
// the next epair of that name is told apart.
bool holds(Entry &e, const std::string &live);

// Drop every entry whose pair is gone. Returns the number of entries
// erased; `stamped`, when given, whether an entry took a stamp (the file
// is to be written).
size_t reconcile(EntryMap &entries, const LiveProbe &probe, bool *stamped = nullptr);

// 1.1.124: the epair pairs `uid` holds (counted by their host half).
size_t pairsOwnedBy(const EntryMap &entries, uint32_t uid);

} // namespace IfaceOwnerRegistryPure
