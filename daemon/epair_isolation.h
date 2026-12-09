// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.128 (TODO §1 HIGH, the data plane): crated isolates a per-user
// caller's routed epairs and own bridges itself.
//
// 1.1.125 wrote the anti-spoof / no-jail-to-jail rules into the slot of the
// jail a set_jail_fw request named, for the epair the request named: a
// tenant that named another of its epairs, or never sent the verb, had a
// jail that sent as anyone and reached every other jail through the host.
// Now crated puts them on every epair half of a per-user caller that stays
// on the host while the other half is in a jail and the half is on no
// bridge (configure_iface, bridge_del_member), and takes them off when the
// half joins a bridge or goes. A bridge such a caller made for itself
// carries nothing to the host's IP stack.
//
// ipfw: IpfwJailPure::epairIsolation / ownBridgesUp (rule numbers past every
// slot's IN rules). pf: anchors crate/-iso-<iface>
// (AutoFwPure::composeEpairIsolation / composeBridgeIsolation). Whichever
// is in the kernel; both when both are.

#pragma once

#include <string>

namespace EpairIsolation {

// ipfw or pf is in the kernel.
bool available();

// The rules for `hostHalf` (epair<N>a or epair<N>b, on the host; its
// other half in a jail). "" on success; else why — nothing is left half
// in place.
std::string isolateEpair(const std::string &hostHalf);
// Off again, for either half of the pair (by its unit). Best effort.
void releaseEpair(const std::string &half);

// A per-user caller's own bridge.
std::string isolateBridge(const std::string &bridge);
void releaseBridge(const std::string &bridge);

// `iface` is a member of a bridge on this host.
bool isBridgeMember(const std::string &iface);
// `iface` exists in the host's vnet (an epair half moved into a jail does not).
bool onHost(const std::string &iface);

// At crated's start: the rules, table entries and anchors of interfaces
// that are gone.
void reconcile();

}
