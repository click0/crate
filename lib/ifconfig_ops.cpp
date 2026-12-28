// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Network interface operations using libifconfig with fallback to ifconfig(8).

#include "ifconfig_ops.h"
#include "bridge_pure.h"   // 1.1.82
#include "jail_query.h"    // 1.1.172: the jail's name, for the label of its interface
#include "epair_run_pure.h"             // 1.1.172: withJail, descriptionOf
#include "iface_owner_registry_pure.h"  // 1.1.172: peerHalf
#include "pathnames.h"
#include "util.h"
#include "err.h"

#ifdef HAVE_LIBIFCONFIG
#include <libifconfig.h>
#endif

#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_bridgevar.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <string.h>
#include <unistd.h>

#include <iostream>   // 1.1.172
#include <sstream>
#include <stdexcept>
#include <string>

#define ERR(msg...) ERR2("ifconfig", msg)

namespace IfconfigOps {

// ---------------------------------------------------------------------------
// libifconfig handle (singleton)
// ---------------------------------------------------------------------------

#ifdef HAVE_LIBIFCONFIG

static ifconfig_handle_t *getHandle() {
  static ifconfig_handle_t *h = nullptr;
  if (!h) {
    h = ifconfig_open();
    if (!h)
      return nullptr;
    static struct Cleanup {
      ~Cleanup() { if (h) { ifconfig_close(h); h = nullptr; } }
    } cleanup;
  }
  return h;
}

#endif

// 1.1.146
std::string attachStamp(const std::string &iface) {
  static const std::string bootId = [] {
    unsigned char id[16] = {};
    size_t len = sizeof id;
    if (::sysctlbyname("kern.boot_id", id, &len, nullptr, 0) != 0) len = 0;
    std::string hex;
    for (size_t i = 0; i < len; i++) {
      hex += "0123456789abcdef"[id[i] >> 4];
      hex += "0123456789abcdef"[id[i] & 15];
    }
    return hex;
  }();
  struct ifaddrs *ifap = nullptr;
  if (::getifaddrs(&ifap) != 0) return "";
  std::string stamp;
  for (auto *i = ifap; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK && i->ifa_data && iface == i->ifa_name) {
      stamp = bootId + "." + std::to_string((long long)((const struct if_data *)i->ifa_data)->ifi_epoch);
      break;
    }
  ::freeifaddrs(ifap);
  return stamp;
}

bool available() {
#ifdef HAVE_LIBIFCONFIG
  return getHandle() != nullptr;
#else
  return false;
#endif
}

// ---------------------------------------------------------------------------
// Helper: simple ioctl socket
// ---------------------------------------------------------------------------

static int getIoctlSocket() {
  static int s = -1;
  if (s < 0) {
    // 1.1.70: SOCK_CLOEXEC. This socket lives in the host's network stack
    // for the whole life of crated / `crate run`; without the flag every
    // jexec'ed or jail_attach'ed child inherited it, and a tenant process
    // could send UDP from the host stack past the jail's firewall.
    s = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s >= 0) {
      static struct Cleanup {
        ~Cleanup() { if (s >= 0) { ::close(s); s = -1; } }
      } cleanup;
    }
  }
  return s;
}

// ---------------------------------------------------------------------------
// Create / Destroy interfaces
// ---------------------------------------------------------------------------

std::pair<std::string, std::string> createEpair() {
#ifdef HAVE_LIBIFCONFIG
  auto *h = getHandle();
  if (h) {
    char name[IFNAMSIZ] = "epair";
    if (ifconfig_create_interface(h, name, &name) == 0) {
      // name is now e.g. "epair0a"
      std::string a(name);
      // b side: replace trailing 'a' with 'b'
      std::string b = a;
      if (!b.empty() && b.back() == 'a')
        b.back() = 'b';
      return {a, b};
    }
    // Fall through to command fallback
  }
#endif
  auto output = Util::execCommandGetOutput(
    {CRATE_PATH_IFCONFIG, "epair", "create"}, "create epair");
  // Strip trailing newline
  while (!output.empty() && (output.back() == '\n' || output.back() == '\r'))
    output.pop_back();
  // output is e.g. "epair0a"
  std::string a = output;
  std::string b = a;
  if (!b.empty() && b.back() == 'a')
    b.back() = 'b';
  return {a, b};
}

void destroyInterface(const std::string &name) {
#ifdef HAVE_LIBIFCONFIG
  auto *h = getHandle();
  if (h) {
    if (ifconfig_destroy_interface(h, name.c_str()) == 0)
      return;
  }
#endif
  Util::execCommand({CRATE_PATH_IFCONFIG, name, "destroy"},
    STR("destroy interface " << name));
}

// ---------------------------------------------------------------------------
// IP address assignment
// ---------------------------------------------------------------------------

void setInetAddr(const std::string &iface, const std::string &addr, int prefixLen) {
#ifdef HAVE_LIBIFCONFIG
  auto *h = getHandle();
  if (h) {
    struct sockaddr_in sin = {};
    sin.sin_len = sizeof(sin);
    sin.sin_family = AF_INET;
    ::inet_pton(AF_INET, addr.c_str(), &sin.sin_addr);

    struct sockaddr_in mask = {};
    mask.sin_len = sizeof(mask);
    mask.sin_family = AF_INET;
    uint32_t m = prefixLen ? (~0U << (32 - prefixLen)) : 0;
    mask.sin_addr.s_addr = htonl(m);

    if (ifconfig_set_addr(h, iface.c_str(),
                          reinterpret_cast<struct sockaddr*>(&sin),
                          reinterpret_cast<struct sockaddr*>(&mask)) == 0)
      return;
  }
#endif
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "inet", STR(addr << "/" << prefixLen)},
    STR("set IP on " << iface));
}

void setInet6Addr(const std::string &iface, const std::string &addr, int prefixLen) {
  // No simple libifconfig API for IPv6 — use command
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "inet6", STR(addr << "/" << prefixLen)},
    STR("set IPv6 on " << iface));
}

// ---------------------------------------------------------------------------
// VNET
// ---------------------------------------------------------------------------

// 1.1.172: the half of an epair that stays on the host says whose jail
// the other half went into — an interface description, which the jail
// cannot reach. crate throttle and crate stats find the jail's interface
// by it (JailQuery::hostIfacesOf); they asked the jail's own ifconfig,
// whose answer is the jail's to give. Without the label they do not find
// the interface, so a failure here is said and the move stands.
// The run's mark of 1.1.150 ("crate-run-<pid>-u<uid>", which frees the
// pair of a killed run) stays the first word of the description.
static void labelHostHalf(const std::string &iface, int jid) {
  const std::string peer = IfaceOwnerRegistryPure::peerHalf(iface);
  if (peer.empty() || !Util::interfaceExists(peer)) return;
  try {
    const auto jail = JailQuery::getJailByJid(jid);
    if (!jail) return;
    const auto now = EpairRunPure::descriptionOf(
      Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, peer}, STR("read the description of " << peer)));
    setDescription(peer, EpairRunPure::withJail(now, jid, jail->name));
  } catch (const std::exception &e) {
    std::cerr << "warning: " << peer << " is not labelled as the interface of jail " << jid << ": " << e.what()
              << " — crate throttle and crate stats will not find it" << std::endl;
  }
}

void moveToVnet(const std::string &iface, int jid) {
  // libifconfig doesn't have a direct VNET API; use ioctl SIOCSIFVNET
  int s = getIoctlSocket();
  if (s >= 0) {
    struct ifreq ifr = {};
    ::strlcpy(ifr.ifr_name, iface.c_str(), sizeof(ifr.ifr_name));
    ifr.ifr_jid = jid;
    if (::ioctl(s, SIOCSIFVNET, &ifr) == 0) {
      labelHostHalf(iface, jid);   // 1.1.172
      return;
    }
    // Fall through to command
  }
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "vnet", std::to_string(jid)},
    STR("move " << iface << " to vnet jail " << jid));
  labelHostHalf(iface, jid);   // 1.1.172
}

void moveFromVnet(const std::string &iface, const std::string &jailName) {
  // No clean libifconfig API for the reverse direction; ifconfig(8)
  // accepts a jail name OR jid here. We stick with the name form
  // because that's what the legacy call site already had — the
  // jail's jid may already be gone by the time we reach this point.
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "-vnet", jailName},
    STR("reclaim " << iface << " from vnet jail " << jailName));
}

// ---------------------------------------------------------------------------
// Offloading control
// ---------------------------------------------------------------------------

void disableOffload(const std::string &iface) {
#ifdef HAVE_LIBIFCONFIG
  auto *h = getHandle();
  if (h) {
    // Try to clear offload capabilities
    if (ifconfig_unset_ifcap(h, iface.c_str(), IFCAP_TXCSUM | IFCAP_RXCSUM) == 0)
      return;
  }
#endif
  // Fallback: run multiple ifconfig commands
  try {
    Util::execCommand(
      {CRATE_PATH_IFCONFIG, iface, "-txcsum", "-rxcsum", "-txcsum6", "-rxcsum6"},
      STR("disable offload on " << iface));
  } catch (...) {
    // Best-effort: some flags may not exist on all interface types
  }
}

void disableLroTso(const std::string &iface) {
  try {
    Util::execCommand(
      {CRATE_PATH_IFCONFIG, iface, "-lro", "-tso"},
      STR("disable LRO/TSO on " << iface));
  } catch (...) {}
}

// ---------------------------------------------------------------------------
// Bridge operations
// ---------------------------------------------------------------------------

void bridgeAddMember(const std::string &bridge, const std::string &member) {
  // Use ioctl BRDGADD
  int s = getIoctlSocket();
  if (s >= 0) {
    struct ifbreq req = {};
    ::strlcpy(req.ifbr_ifsname, member.c_str(), sizeof(req.ifbr_ifsname));
    struct ifdrv ifd = {};
    ::strlcpy(ifd.ifd_name, bridge.c_str(), sizeof(ifd.ifd_name));
    ifd.ifd_cmd = BRDGADD;
    ifd.ifd_len = sizeof(req);
    ifd.ifd_data = &req;
    if (::ioctl(s, SIOCSDRVSPEC, &ifd) == 0)
      return;
    // Fall through
  }
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, bridge, "addm", member},
    STR("add " << member << " to bridge " << bridge));
}

void bridgeSetPrivate(const std::string &bridge, const std::string &member) {
  Util::execCommand({CRATE_PATH_IFCONFIG, bridge, "private", member},
                    STR("make " << member << " a private member of " << bridge));
}

void bridgeDelMember(const std::string &bridge, const std::string &member) {
  int s = getIoctlSocket();
  if (s >= 0) {
    struct ifbreq req = {};
    ::strlcpy(req.ifbr_ifsname, member.c_str(), sizeof(req.ifbr_ifsname));
    struct ifdrv ifd = {};
    ::strlcpy(ifd.ifd_name, bridge.c_str(), sizeof(ifd.ifd_name));
    ifd.ifd_cmd = BRDGDEL;
    ifd.ifd_len = sizeof(req);
    ifd.ifd_data = &req;
    if (::ioctl(s, SIOCSDRVSPEC, &ifd) == 0)
      return;
  }
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, bridge, "deletem", member},
    STR("remove " << member << " from bridge " << bridge));
}

// ---------------------------------------------------------------------------
// UP/DOWN, MAC, description
// ---------------------------------------------------------------------------

void setUp(const std::string &iface) {
  int s = getIoctlSocket();
  if (s >= 0) {
    struct ifreq ifr = {};
    ::strlcpy(ifr.ifr_name, iface.c_str(), sizeof(ifr.ifr_name));
    if (::ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
      ifr.ifr_flags |= IFF_UP;
      if (::ioctl(s, SIOCSIFFLAGS, &ifr) == 0)
        return;
    }
  }
  Util::execCommand({CRATE_PATH_IFCONFIG, iface, "up"},
    STR("bring up " << iface));
}

void setDown(const std::string &iface) {
  int s = getIoctlSocket();
  if (s >= 0) {
    struct ifreq ifr = {};
    ::strlcpy(ifr.ifr_name, iface.c_str(), sizeof(ifr.ifr_name));
    if (::ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
      ifr.ifr_flags &= ~IFF_UP;
      if (::ioctl(s, SIOCSIFFLAGS, &ifr) == 0)
        return;
    }
  }
  Util::execCommand({CRATE_PATH_IFCONFIG, iface, "down"},
    STR("bring down " << iface));
}

void setMacAddr(const std::string &iface, const unsigned char mac[6]) {
  char macStr[18];
  ::snprintf(macStr, sizeof(macStr), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "link", macStr},
    STR("set MAC on " << iface));
}

void setMacAddr(const std::string &iface, const std::string &mac) {
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "ether", mac},
    STR("set MAC on " << iface));
}

void setDescription(const std::string &iface, const std::string &desc) {
  Util::execCommand(
    {CRATE_PATH_IFCONFIG, iface, "description", desc},
    STR("set description on " << iface));
}

std::string createVlan(const std::string &parentIface, int vlanId) {
  auto output = Util::execCommandGetOutput(
    {CRATE_PATH_IFCONFIG, STR(parentIface << "." << vlanId), "create",
     "vlan", std::to_string(vlanId), "vlandev", parentIface},
    "create VLAN");
  while (!output.empty() && output.back() == '\n') output.pop_back();
  return output.empty() ? STR(parentIface << "." << vlanId) : output;
}

void createNamedInterface(const std::string &name) {
#ifdef HAVE_LIBIFCONFIG
  auto *h = getHandle();
  if (h && BridgePure::isClonerName(name)) {   // 1.1.82: other names need create + name
    char buf[IFNAMSIZ];
    std::strncpy(buf, name.c_str(), sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    if (ifconfig_create_interface(h, buf, &buf) == 0)
      return;
    // Fall through to ifconfig(8).
  }
#endif
  // 1.1.82: `ifconfig crate0 create` is EINVAL — only bridge<N> is a
  // cloner name (BridgePure::createArgv)
  if (BridgePure::isClonerName(name)) {
    // (output read and dropped: `ifconfig bridge7 create` prints bridge7)
    Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, name, "create"}, "create named interface");
    return;
  }
  // 1.1.135: in two steps, so a failed rename takes the new bridge with
  // it. `ifconfig bridge create name X` on a name in use made bridgeN,
  // failed at `name`, exited before printing bridgeN, and left it on the
  // host.
  const std::string made = BridgePure::createdName(
      Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, "bridge", "create"}, "create a bridge"));
  if (made.empty())
    throw std::runtime_error("ifconfig bridge create: no bridge<N> in its output");
  try {
    // (output read and dropped: `name` prints the new name)
    Util::execCommandGetOutput({CRATE_PATH_IFCONFIG, made, "name", name}, "rename the new bridge");
  } catch (...) {
    try { Util::execCommand({CRATE_PATH_IFCONFIG, made, "destroy"}, "destroy the new bridge"); }
    catch (...) {}
    throw;
  }
}

}
