// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

#include "devices_pure.h"   // 1.1.62: Spec::devices

#include <string>
#include <vector>
#include <map>
#include <memory>

// 1.1.102: a unique_ptr that copies what it points to. The Spec members
// that are optional sections use it so Spec's copy constructor can be
// `= default`: the hand-written one listed every member and missed
// pkgKeepPkg, and preprocess() / mergeSpecs hand out copies — so
// `pkg/keep-pkg: false` never reached createCrate. A new member is now
// copied without anyone having to remember it.
template<typename T>
class ClonePtr : public std::unique_ptr<T> {
public:
  using std::unique_ptr<T>::unique_ptr;
  ClonePtr() = default;
  ClonePtr(std::unique_ptr<T> &&p) noexcept : std::unique_ptr<T>(std::move(p)) {}
  ClonePtr(const ClonePtr &o) : std::unique_ptr<T>(o ? std::make_unique<T>(*o) : nullptr) {}
  ClonePtr(ClonePtr &&) noexcept = default;
  ClonePtr &operator=(const ClonePtr &o) {
    if (this != &o) this->reset(o ? new T(*o) : nullptr);
    return *this;
  }
  ClonePtr &operator=(ClonePtr &&) noexcept = default;
  ClonePtr &operator=(std::unique_ptr<T> &&p) noexcept {
    std::unique_ptr<T>::operator=(std::move(p));
    return *this;
  }
  ClonePtr &operator=(std::nullptr_t) noexcept {
    this->reset();
    return *this;
  }
};

class Spec {
public:
  class OptDetails {
  public:
    virtual ~OptDetails() = 0;
  };
  class NetOptDetails : public OptDetails {
  public:
    NetOptDetails();
    static std::shared_ptr<NetOptDetails> createDefault();
    typedef std::pair<unsigned,unsigned> PortRange;

    // Reference to named network from system config (crate.yml)
    std::string networkName;

    // Network mode: nat (default), bridge, passthrough, netgraph,
    // or auto (0.7.18 — expands to bridge mode with sensible
    // defaults during preprocess: bridgeIface=Settings.defaultBridge,
    // autoCreateBridge=true, ipMode=Auto so 0.7.17's pool allocator
    // hands out an IP).
    enum class Mode { Nat, Bridge, Passthrough, Netgraph, Auto };
    Mode mode = Mode::Nat;

    // NAT mode (existing)
    bool outboundWan;                 // allow outbound connections to WAN
    bool outboundLan;                 // allow outbound connections to LAN
    bool outboundHost;                // allow outbound connections to the host
    bool outboundDns;                 // allow DNS
    bool ipv6;                        // enable IPv6 pass-through networking
    std::vector<std::pair<PortRange, PortRange>> inboundPortsTcp;
    std::vector<std::pair<PortRange, PortRange>> inboundPortsUdp;

    // Bridge mode
    std::string bridgeIface;          // e.g. "bridge0"
    bool autoCreateBridge = false;    // create bridgeIface if missing (bridge mode only)

    // Passthrough mode
    std::string passthroughIface;     // e.g. "vtnet1"

    // Netgraph mode
    std::string netgraphIface;        // physical iface for ng_bridge

    // IP addressing for bridge/passthrough/netgraph
    enum class IpMode { Auto, Static, Dhcp, None };
    IpMode ipMode = IpMode::Auto;
    std::string staticIp;             // e.g. "192.168.1.50/24"
    std::string gateway;

    // IPv6 for bridge/passthrough/netgraph
    enum class Ip6Mode { None, Slaac, Static };
    Ip6Mode ip6Mode = Ip6Mode::None;
    std::string staticIp6;            // e.g. "fd00::50/64"

    // Cross-mode features
    bool staticMac = false;
    int vlanId = -1;                  // -1 = no VLAN

    // Extra interfaces (for multi-interface containers)
    struct ExtraInterface {
      std::string networkName;            // reference to named network
      Mode mode = Mode::Bridge;
      std::string bridgeIface;          // for bridge mode
      std::string passthroughIface;     // for passthrough mode
      std::string netgraphIface;        // for netgraph mode
      IpMode ipMode = IpMode::Auto;
      std::string staticIp;
      std::string gateway;
      Ip6Mode ip6Mode = Ip6Mode::None;
      std::string staticIp6;
      bool staticMac = false;
      int vlanId = -1;
    };
    std::vector<ExtraInterface> extraInterfaces;

    bool allowOutbound() const;
    bool allowInbound() const;
    bool isNatMode() const;
    bool needsIpfw() const;
    bool needsDhcp() const;
    // 1.1.82: the base files the jail needs for its addressing, for
    // `crate create` to keep: dhclient(8) with what dhclient-script(8)
    // runs, and rtsol(8). `ip:` left out means DHCP too, outside NAT
    // mode (unless the host has a network_pool — not known at create).
    std::vector<std::string> addressingBaseFiles() const;
  };
  class TorOptDetails : public OptDetails {
  public:
    TorOptDetails();
    static std::shared_ptr<TorOptDetails> createDefault();
    bool controlPort;                 // option to have control port created to be used from inside of the container
  };
  class WireguardOptDetails : public OptDetails {
  public:
    WireguardOptDetails();
    static std::shared_ptr<WireguardOptDetails> createDefault();
    // Absolute path to a wg-quick(8) config file. The runtime calls
    // `wg-quick up <path>` before starting the jail and registers a
    // RunAtEnd handler for `wg-quick down <path>` on teardown.
    std::string configPath;
  };
  // 0.8.4: IPsec / strongSwan integration. Sister of
  // WireguardOptDetails. Operator gives a strongSwan conn name
  // (already loaded in /usr/local/etc/ipsec.conf via include);
  // runtime issues `ipsec auto --add/--up` before jail start and
  // `--down/--delete` on teardown. The `crate vpn ipsec render-conf`
  // command (0.6.10) generates conn definitions; this option ties
  // them to a jail's lifecycle.
  class IpsecOptDetails : public OptDetails {
  public:
    IpsecOptDetails();
    static std::shared_ptr<IpsecOptDetails> createDefault();
    std::string connName;
    // 0.8.10: optional path to a strongSwan conn snippet on host.
    // When set, crate copies it to /usr/local/etc/strongswan.d/
    // crate-<jail>.conf at jail start (then `ipsec reread`) and
    // removes it on teardown. Operator no longer needs to pre-load
    // the conn into ipsec.conf manually.
    std::string confPath;
  };
  std::vector<std::string>                           baseKeep;
  std::vector<std::string>                           baseKeepWildcard;
  std::vector<std::string>                           baseRemove;
  // 1.1.58: `base/mode: host-ro` — thin jail: the crate carries only the
  // writable layer and `crate run` nullfs-mounts the host's userland
  // directories read-only (ThinJailPure). `base/host-dirs` replaces the
  // default directory list; empty = ThinJailPure::defaultHostDirs().
  bool                                               baseHostRo = false;
  std::vector<std::string>                           baseHostDirs;

  std::vector<std::string>                           pkgInstall;              // 0..oo packages to install
  std::vector<std::pair<std::string, std::string>>   pkgLocalOverride;        // 0..oo packages to override
  std::vector<std::string>                           pkgAdd;                  // 0..oo packages to add
  std::vector<std::string>                           pkgNuke;                 // 0..oo packages to nuke, i.e. delete without regard of them being nominally used
  // 1.1.69: keep pkg(8) and its database (/var/db/pkg) in the image so
  // `crate update --pkg-only` can upgrade the packages later. `crate
  // create` used to delete both from every image, which made the 0.8.41
  // upgrade path impossible for exactly the crates that install packages.
  // `pkg/keep-pkg: false` restores the smaller, non-upgradable image.
  bool                                               pkgKeepPkg = true;

  std::string                                        runCmdExecutable;        // 0..1 executables can be run
  std::string                                        runCmdArgs;              // can only be set when runCmdExecutable is set, always has a leading space when not blank
  std::vector<std::string>                           runServices;             // 0..oo services can be run
  std::string                                        runUser;                 // 1.1.64: run/user — "" = the operator mirrored (root operator -> `crate`), "root", or a jail account
  unsigned                                           runTimeoutSec = 0;       // 1.1.65: run/timeout — the command is killed and the jail torn down after this many seconds (0 = none)

  // A shared directory or file: `jail` is the path inside the jail,
  // `host` the path on the host (a scalar entry uses the same path on
  // both sides, a pair is [jail, host]). 1.1.63: `readOnly` from a
  // ":ro" suffix or a third element "ro" — directories only (nullfs
  // MNT_RDONLY); files are hard links or copies and cannot be.
  struct Share {
    std::string jail;
    std::string host;
    bool        readOnly = false;
  };
  std::vector<Share>                                 dirsShare;               // any number of directories can be shared
  std::vector<Share>                                 filesShare;              // any number of files can be shared

  // 1.1.63: tmpfs mounted at these jail paths at run time (bwrap/firejail
  // --tmpfs, --private-tmp); `size` "" = no limit. Inside the user's
  // home the mount belongs to the user, elsewhere to root with 01777.
  struct Tmpfs {
    std::string path;    // "/tmp", "$HOME/.cache"
    std::string size;    // "512m", "" = unlimited
  };
  std::vector<Tmpfs>                                 tmpfs;
  // 1.1.63: host /etc entries (file or directory names) copied into the
  // jail's /etc when the crate is created — the jail's /etc is otherwise
  // the pristine one from base.txz (firejail --private-etc, inverted:
  // nothing of the host's /etc is there unless named here).
  std::vector<std::string>                           etcKeep;

  std::map<std::string, std::shared_ptr<OptDetails>> options;                 // various options that this spec uses

  std::vector<std::string>                           zfsDatasets;             // 0..oo ZFS datasets to attach to jail

  // IPC controls (§7)
  bool                                               allowSysvipc = false;    // allow System V IPC (shared memory, semaphores, message queues)
  bool                                               allowMqueue = false;     // allow POSIX message queues
  bool                                               ipcRawSocketsOverride = false; // if true, override net-based raw_sockets default
  bool                                               ipcRawSocketsValue = false;

  // Resource limits via RCTL (§5)
  std::map<std::string, std::string>                 limits;                  // RCTL resource limits: name -> value
  std::string                                        diskQuota;               // ZFS refquota (e.g. "10G"), applied to container dataset

  // Encryption (§1)
  bool                                               encrypted = false;       // require encrypted ZFS dataset
  std::string                                        encryptionMethod;        // "zfs" (default/only)
  std::string                                        encryptionKeyformat;     // "passphrase", "hex", "raw"
  std::string                                        encryptionCipher;        // "aes-256-gcm" (default)

  // DNS filtering (§4)
  struct DnsFilter {
    std::vector<std::string> allow;           // wildcard patterns to allow
    std::vector<std::string> block;           // wildcard patterns to block
    std::string              redirectBlocked;  // IP or "nxdomain"
  };
  ClonePtr<DnsFilter>                         dnsFilter;

  // Security hardening (§8)
  int                                                enforceStatfs = -1;      // -1=auto, 0/1/2
  bool                                               allowQuotas = false;
  bool                                               allowSetHostname = false;
  bool                                               allowChflags = false;
  bool                                               allowMlock = false;
  int                                                securelevel = -1;        // -1=auto (inherit host), 0-3
  int                                                childrenMax = -1;        // -1=auto (no children.max), 0=no child jails
  std::string                                        cpuset;                  // CPU set (e.g. "0-3", "0,2,4")

  // Copy-on-Write filesystem (§6)
  struct CowOptions {
    std::string mode;     // "ephemeral" or "persistent"
    std::string backend;  // "zfs" (default) or "unionfs"
  };
  ClonePtr<CowOptions>                        cowOptions;

  // GUI/Desktop isolation (§11)
  struct X11Options {
    std::string mode = "shared";     // "nested", "shared", "none"
    std::string resolution = "1280x720";
    bool clipboardEnabled = true;
  };
  ClonePtr<X11Options>                        x11Options;

  // Clipboard isolation (§12)
  struct ClipboardOptions {
    std::string mode = "shared";     // "isolated", "shared", "none"
    std::string direction = "both";  // "in", "out", "both", "none"
  };
  ClonePtr<ClipboardOptions>                  clipboardOptions;

  // 1.1.67: privacy — what the jail tells a program about the machine
  // (PrivacyPure). Raw spec text, validated at parse: "" / "host" (as
  // before), "random", or a UUID / host name.
  std::string                                        privacyHostid;
  std::string                                        privacyHostname;

  // D-Bus isolation (§13)
  struct DbusOptions {
    bool systemBus = false;
    bool sessionBus = true;
    std::vector<std::string> allowOwn;
    std::vector<std::string> denySend;
  };
  ClonePtr<DbusOptions>                       dbusOptions;

  // Managed services (§14)
  struct ManagedService {
    std::string name;
    bool enable = true;
    std::string rcvar;    // optional rc.conf variable name
  };
  std::vector<ManagedService>                        managedServices;
  bool                                               servicesAutoStart = true;
  // 1.1.45: set when the spec wrote services/auto_start explicitly, so
  // mergeSpecs can carry an overlay's `false` (indistinguishable from
  // the default otherwise).
  bool                                               servicesAutoStartExplicit = false;

  // Socket proxy (§15)
  struct SocketProxy {
    std::vector<std::string> share;  // host sockets to share via nullfs
    struct ProxyEntry {
      std::string host;
      std::string jail;
      std::string direction = "bidirectional"; // "bidirectional", "in", "out"
    };
    std::vector<ProxyEntry> proxy;
  };
  ClonePtr<SocketProxy>                       socketProxy;

  // Per-container firewall policy (§3)
  struct FirewallPolicy {
    std::vector<std::string> blockIp;      // CIDR ranges to block
    std::vector<unsigned>    allowTcp;     // allowed TCP ports
    std::vector<unsigned>    allowUdp;     // allowed UDP ports
    std::string              defaultPolicy = "allow"; // "allow" or "block"
  };
  ClonePtr<FirewallPolicy>                    firewallPolicy;

  // Advanced security: Capsicum + MAC (§8)
  struct SecurityAdvanced {
    bool capsicum = false;                 // enter capability mode before exec
    std::vector<std::string> macRules;     // mac_bsdextended rules
    std::vector<unsigned> macAllowPorts;   // mac_portacl allowed ports
    bool hideOtherJails = true;            // prevent seeing other jails
  };
  ClonePtr<SecurityAdvanced>                  securityAdvanced;

  // Terminal isolation (§16)
  struct TerminalOptions {
    int devfsRuleset = -1;                 // -1=auto, otherwise specific ruleset number
    bool allowRawTty = false;              // allow raw TTY access
  };
  ClonePtr<TerminalOptions>                   terminalOptions;

  // Device classes (1.1.62): what the jail's devfs shows beyond the
  // basic nodes. See lib/devices_pure.h. `gl` implies gpu, `video`
  // implies video, gui gpu/compositor modes imply gpu (+ input for the
  // drm backend) at run time.
  DevicesPure::Devices                               devices;

  // GUI session management (§19)
  struct GuiOptions {
    std::string mode = "nested";           // "nested" (Xephyr), "headless" (Xvfb), "gpu" (Xorg+GPU), "auto", "wayland", "compositor"
    std::string resolution = "1280x720";   // display resolution
    bool vnc = false;                      // start a VNC server for headless/gpu mode
    bool vncNative = false;                // 0.8.22: use embedded libvncserver instead of fork+exec x11vnc
    unsigned vncPort = 0;                  // VNC port (0=auto-assign from 5900+displayNum)
    bool novnc = false;                    // start websockify+noVNC
    std::string vncPassword;               // optional VNC password
    std::string gpuDevice;                 // PCI BusID for GPU mode (e.g. "PCI:1:0:0"), empty=auto-detect
    std::string gpuDriver;                 // GPU driver name: "nvidia", "amdgpu", "intel", "dummy" (default: auto)
    // mode == "compositor": run a Wayland compositor *inside* the jail.
    std::string backend;                   // "" / "headless" (default) / "drm" — see CompositorPure::Backend
    std::string compositor;                // command to run as the compositor, e.g. "sway", "cage firefox"
    std::string vncBind;                   // VNC / noVNC bind address; "" = 127.0.0.1 (loopback-only, secure default)
    std::string vncBind6;                  // 1.1.79: IPv6 address VNC / noVNC listen on as well; "" = no IPv6 listener
    std::string waylandSecurityContext;    // 1.1.78: "" / "auto", "require", "off" — RunGuiPure::WaylandContextMode
  };
  ClonePtr<GuiOptions>                        guiOptions;

  // Healthcheck (§20): monitor container readiness
  struct Healthcheck {
    std::string test;                    // command to run inside jail (exit 0 = healthy)
    unsigned intervalSec = 30;           // seconds between checks
    unsigned timeoutSec = 5;             // seconds before check times out
    unsigned retries = 3;                // failures before marking unhealthy
    unsigned startPeriodSec = 0;         // grace period before first check
  };
  ClonePtr<Healthcheck>                           healthcheck;

  // Restart policy (§23)
  struct RestartPolicy {
    std::string policy = "no";
    unsigned maxRetries = 3;
    unsigned delaySec = 5;
  };
  ClonePtr<RestartPolicy>                         restartPolicy;

  // Base container cloning (§22): ZFS-clone from existing running jail
  struct BaseContainer {
    std::string type;     // "jail" (clone from running jail)
    std::string name;     // jail name or JID to clone from
  };
  ClonePtr<BaseContainer>                         baseContainer;

  // Network policy: inter-container firewall rules (§27)
  struct NetworkPolicyRule {
    std::string from;                    // source container name
    std::string to;                      // destination container name
    std::vector<unsigned> ports;         // allowed ports
    std::string proto = "tcp";           // "tcp" or "udp"
    std::string action = "allow";        // "allow" or "deny"
  };
  struct NetworkPolicy {
    std::string defaultAction = "allow"; // "allow" or "deny"
    std::vector<NetworkPolicyRule> rules;
  };

  // Inter-container dependencies (§21): for stack orchestration
  std::vector<std::string>                               depends;             // names of containers this one depends on

  // Cron jobs (§25): periodic tasks inside the container
  struct CronJob {
    std::string schedule;        // cron schedule (e.g., "0 3 * * *")
    std::string command;         // command to run
    std::string user = "root";   // user to run as
  };
  std::vector<CronJob>                                   cronJobs;

  std::map<std::string, std::map<std::string, std::string>> scripts;          // by section, by script name

  // 1.1.102: every member copies itself (ClonePtr for the optional sections)
  Spec(const Spec &other) = default;
  Spec& operator=(const Spec &other) = default;
  Spec(Spec &&) = default;
  Spec& operator=(Spec &&) = default;
  Spec() = default;

  Spec preprocess() const;
  void validate() const;
  bool optionExists(const char* opt) const;
  const NetOptDetails* optionNet() const;
  NetOptDetails* optionNetWr() const;
  const TorOptDetails* optionTor() const;
  const WireguardOptDetails* optionWireguard() const;
  const IpsecOptDetails*     optionIpsec() const;
private:
  template<class OptDetailsClass>
  const OptDetailsClass* getOptionDetails(const char *opt) const;
  template<class OptDetailsClass>
  OptDetailsClass* getOptionDetailsWr(const char *opt) const;
};

Spec parseSpec(const std::string &fname);
Spec parseSpecWithVars(const std::string &fname, const std::map<std::string, std::string> &vars);
Spec mergeSpecs(const Spec &base, const Spec &overlay);
