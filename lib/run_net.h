// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

#include "util.h"
#include "spec.h"
#include "ipfw_jail_pure.h"
#include "privops_pure.h"

#include <set>
#include <string>
#include <vector>
#include <functional>

namespace RunNet {

struct GatewayInfo {
  std::string iface;  // e.g. "em0"
  std::string hostIP; // e.g. "192.168.1.10"
  std::string hostLAN; // e.g. "192.168.1.0/24"
};

struct EpairInfo {
  std::string ifaceA;  // host side, e.g. "epair0a"
  std::string ifaceB;  // jail side, e.g. "epair0b"
  std::string ipA;     // host side IP, e.g. "10.0.0.100"
  std::string ipB;     // jail side IP, e.g. "10.0.0.101"
  unsigned num;        // epair number
};

struct BridgeInfo {
  std::string ifaceA;       // host-side epair (member of bridge)
  std::string ifaceB;       // jail-side epair
  std::string bridgeIface;  // e.g. "bridge0"
  unsigned num;
};

// Detect host's default gateway interface, IP, and LAN
GatewayInfo detectGateway();

// 1.1.121: the host's IPv6 side for NAT mode — the interface of the IPv6
// default route (`fallbackIface` when there is none) and its first
// global address. Shared by run.cpp and crated (set_jail_fw).
struct Gateway6 {
  std::string iface;
  std::string ip;          // "" = no global address
  unsigned prefix = 0;
  bool fromFallback = false;
};
Gateway6 detectGateway6(const std::string &fallbackIface);

// 1.1.121: the resolver a NAT-mode jail is given: the host's first
// nameserver or, when that is local_unbound's loopback, the first IPv4
// forwarder of /var/unbound/forward.conf ("" when there is none).
std::string jailNameserver(bool *viaForwarder = nullptr);

// 1.1.121: the jail's ipfw rules through crated's set_jail_fw (crated
// composes, keeps and removes them). false: crated predates the verb.
bool setJailFwPrivops(const PrivOpsPure::SetJailFwReq &req);
// 1.1.122: the jail's pf anchor through crated's set_jail_pf (crated
// composes, loads and flushes it). false: crated predates the verb.
bool setJailPfPrivops(const PrivOpsPure::SetJailPfReq &req, std::string *anchor = nullptr);   // 1.1.127: anchor
// 1.1.121: the spec's inbound-tcp / inbound-udp as port maps
std::vector<IpfwJailPure::PortMap> inboundPortMaps(const Spec::NetOptDetails &net);

// 1.1.121: the ipfw rule layout (§18) — crated composes set_jail_fw
// with its own, CRATE_IPFW_* of crated's environment.
IpfwJailPure::Layout ipfwLayout();

// Create an epair interface pair and assign IPs (NAT mode)
EpairInfo createEpair(int jid, const std::string &jidStr,
                      const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Destroy an epair interface (host side — jail side is auto-destroyed with jail)
void destroyEpair(const std::string &ifaceA);
// 1.1.39: privops-aware interface destroy (teardown_iface verb; warn-only
// on failure). Used for epair halves and the auto-created bridge.
void teardownIface(const std::string &ifname);
// 1.1.39: privops-aware ipfw (args without the leading /sbin/ipfw).
void ipfwExec(const std::vector<std::string> &args, const std::string &what);

// 0.8.32: epairNumToIp moved into anon namespace in run_net.cpp —
// only called from within the file; no external callers in lib/,
// daemon/, tests/, or hub/. Header declaration was redundant.

// Set up ipfw NAT + filter rules for a container, returns cleanup callback.
// fwSlot is allocated from Ctx::FwSlots.
// ipv6Addr / ipv6Iface: jail-side IPv6 address and outbound interface
// (pass empty strings to skip IPv6 rules).
// sharedMode (1.1.57): 0 = legacy root mode — the shared outbound NAT
// instance + rule are refcounted through Ctx::FwUsers in /var/run/crate
// (net.inet.ip.forwarding: acquireForwardingRoot, 1.1.83); 1 = rootless, this caller is the FIRST
// user (crated said so through acquire_fw_lease) and creates the shared
// NAT instance + rule; 2 = rootless, not the first — skip them. In modes
// 1/2 the teardown never touches FwUsers or the sysctl: the daemon
// restores forwarding and the caller removes the common rule when
// release_fw_lease reports it was the last user.
RunAtEnd setupFirewallRules(const Spec &spec, const EpairInfo &epair,
                            const GatewayInfo &gw, unsigned fwSlot,
                            const std::string &nameserverIp,
                            const std::string &ipv6Addr = {},
                            const std::string &ipv6Iface = {},
                            int sharedMode = 0,
                            const std::string &hostLan6 = {});   // 1.1.83: <host6>/<prefix>, for `outbound` without lan

// 1.1.83: number of the NAT instance the jails of a host share (and of
// its inbound rule): CRATE_IPFW_RULE_BASE_OUT, 50000 by default.
unsigned sharedNatNumber();

// 1.1.83: `ipfw nat <N> delete`, through delete_ipfw_nat when
// unprivileged. Never throws.
void deleteIpfwNatPrivopsOrLocal(unsigned natId);

// 1.1.83: outbound NAT, through ipfw, of a bridge jail that took its
// address from network_pool: the shared instance of NAT mode (it has the
// inbound rule that translates the answers back, counted by users) and
// one `nat … from <jailIp> … out xmit` rule in the jail's slot. The
// per-jail instance this replaces had an outbound rule only — the jail
// reached nothing. fwSlot / sharedMode as for setupFirewallRules.
RunAtEnd setupBridgeIpfwNat(const std::string &jailIp, const GatewayInfo &gw,
                            unsigned fwSlot, int sharedMode);

// 1.1.83: the root path's counted references on net.inet.ip.forwarding /
// net.inet6.ip6.forwarding (FwLeaseFile, /var/run/crate/ctx-forwarding),
// keyed by jid; leases of jails that are gone are dropped on every call.
// acquire returns the users after the call (ipv4, ipv6); release never
// throws.
// 1.1.85: wantPfil — also a reference on net.link.bridge.pfil_member /
// pfil_local_phys (crate.yml firewall_bridge_pfil).
std::pair<unsigned, unsigned> acquireForwardingRoot(int jid, bool want4, bool want6,
                                                    bool wantPfil = false);
void releaseForwardingRoot(int jid);

// 1.1.127: the ipfw slots crated's book holds for live jails — root's
// slot book (Ctx::FwSlots) skips them: a tenant's lease from before
// 1.1.127 may hold a slot below FwLeasePure::kCratedFirstSlot.
std::set<unsigned> cratedFwSlots();

// 1.1.57: remove the shared outbound NAT rule (the last rootless NAT user
// does this after release_fw_lease says fwd4_users == 0).
void removeCommonOutRule();

// 1.1.57: privops-aware `ifconfig <iface> inet6 <addr> prefixlen <n>`.
void setInet6AddrPrivopsOrLocal(const std::string &iface, const std::string &addr,
                                int prefixLen);

struct PassthroughInfo {
  std::string iface;  // e.g. "vtnet1" — MUST reclaim before jail destruction
  // 1.1.83: the MAC the host had on it, to put back after static-mac
  std::string hostMac;             // "" when it could not be read
};

// 1.1.83: called by reclaimPassthroughInterface. Never throws.
void restorePassthroughHostState(const PassthroughInfo &info);

struct NetgraphInfo {
  std::string ngIface;    // eiface name inside jail, e.g. "ngeth0"
  std::string physIface;  // physical interface, e.g. "em0"
  std::string bridgeNode; // ng_bridge node name for cleanup
  int jid = -1;           // 1.1.82: the jail the eiface was moved into
};

// Bridge mode: create epair, add to existing bridge, move b-side into jail
BridgeInfo createBridgeEpair(int jid, const std::string &jidStr,
    const std::string &bridgeIface,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Bridge mode: remove epair from bridge and destroy it
void destroyBridgeEpair(const BridgeInfo &info);

// 1.1.82: remove a bridge crate created (BridgePure::isAutoCreated) once
// nothing but ownMember ("" for none) is on it. The jail that created
// the bridge used to destroy it at its own exit, under every other jail
// on it.
void destroyAutoBridgeIfUnused(const std::string &bridgeIface, const std::string &ownMember);
// 1.1.82: the pool's gateway address on a bridge crate created — without
// it the jails of `mode: auto` have a default route to nowhere. On a
// bridge crate did not create, and under rootless, only says what is
// missing.
void ensureAutoBridgeGateway(const std::string &bridgeIface, const std::string &gateway,
                             unsigned prefixLen);

// Passthrough mode: pass a physical interface directly into jail
PassthroughInfo passthroughInterface(int jid, const std::string &jidStr,
    const std::string &iface,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Passthrough mode: reclaim interface from jail back to host
// CRITICAL: must be called BEFORE jail is destroyed, or the NIC is lost until reboot
void reclaimPassthroughInterface(const PassthroughInfo &info,
    const std::string &jailName);

// Ensure if_bridge kernel module is loaded
void ensureBridgeModule();

// Ensure netgraph kernel modules are loaded (ng_ether, ng_bridge, ng_eiface)
void ensureNetgraphModules();

// Netgraph mode: create ng_bridge + eiface, move into jail
NetgraphInfo createNetgraphInterface(int jid, const std::string &jidStr,
    const std::string &physIface, const std::string &jailName,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Netgraph mode: destroy ng_bridge node
void destroyNetgraphInterface(const NetgraphInfo &info);

// Configure DHCP on jail-side interface (runs dhclient inside jail)
// 1.1.83: returns the leased address (from dhclient's lease file in the
// jail's tree), "" when it could not be read.
std::string configureDhcp(const std::string &jailSideIface,
    const std::string &jailPath, int jid, const std::string &jidStr,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Configure static IP on jail-side interface
void configureStaticIp(const std::string &jailSideIface,
    const std::string &ip, const std::string &gateway, int jid,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Configure IPv6 SLAAC on jail-side interface (accept_rtadv + rtsol)
void configureSlaac(const std::string &jailSideIface,
    const std::string &jailPath, int jid, const std::string &jidStr,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Configure static IPv6 address on jail-side interface
void configureStaticIp6(const std::string &jailSideIface,
    const std::string &ip6, int jid,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

// Generate deterministic MAC address pair from jail name + interface name
// Returns {hostSideMac, jailSideMac}. Prefix: 58:9c:fc (FreeBSD vendor OUI).
std::pair<std::string,std::string> generateStaticMac(
    const std::string &jailName, const std::string &ifaceName);

// Set MAC address on an interface
void setMacAddress(const std::string &iface, const std::string &mac);

// Create a VLAN interface inside the jail on top of a parent interface.
// 1.1.82: returns its name (RunPure::vlanIfaceName) — the interface the
// jail's addresses belong on.
std::string createVlanInJail(int jid, const std::string &parentIface, int vlanId,
    const std::function<void(const std::vector<std::string>&, const std::string&)> &execInJail);

}
