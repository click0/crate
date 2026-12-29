# Trust model and multi-tenant isolation

**Audience:** operators running crate on a shared host (multiple
operators on one machine) and contributors extending the privileged
surface.

**Applies to:** 1.1.33 (rootless model + per-tenant authz series 1.1.12 →
1.1.17 covering every privops verb that carries an operator-controlled
ownership signal). For the ≤ 0.9.x setuid model and the migration, see
[`rootless-migration.md`](rootless-migration.md).

This document states, explicitly, **where cross-tenant isolation is
enforced and where it is not** — so deployments size their trust
boundaries correctly and future work doesn't silently regress them.

---

## TL;DR

Crate has two planes, with two different trust models:

1. **The privileged execution plane — `crated`'s privops surface.**
   Since 1.0.0 `crate(1)` is **no longer setuid** (`Makefile`,
   `-m 0755`); it is an unprivileged client. Every root operation
   (jail create/destroy, ZFS attach, mount, RCTL, interface/firewall
   config, signal) is performed by `crated` (which runs as root) when
   asked over **privops** — either `POST /api/v1/privops/<verb>`
   (admin-only) or the libnv `AF_UNIX` privops socket (group-gated).
   This plane **does not arbitrate between operators.** Anyone who can
   reach privops has root-equivalent control over *every* jail on the
   host. It is a **single trust domain** — the same property the old
   setuid `crate(1)` had, relocated into the daemon.

2. **The pooled observability / control plane.** This is where
   **per-tenant isolation is enforced**, via pool ACLs + token scope,
   on the entry points that carry caller identity: dedicated control
   sockets (`getpeereid` gid + pool ACL), remote bearer tokens (scope +
   pool ACL), and the ws-console (bearer + pool ACL). Surface:
   `list` / `get` / `stats` / `logs` / `start` / `stop` / `restart` /
   `PATCH resources` / interactive console.

**The invariant:** multi-tenant isolation between mutually-distrusting
operators lives **only** on the pooled plane's identity-carrying entry
points (control-socket `pools`, token `pools` + `scope`), enforced
daemon-side per request and keyed on the **target** jail's pool. The
privops plane, and local Unix-socket access to the main HTTP API, are
single trust domains. A hostile-multi-tenant deployment must therefore
hand untrusted operators a **pool-scoped control socket or bearer
token only** — never privops-socket access, never an admin token, and
never the main API's Unix socket.

---

## What changed since 0.7.19 — the privileged plane relocated

In 0.7.19 the single-trust-domain privileged plane was the setuid-root
`crate(1)` binary. The rootless track (0.9.0–1.0.0, see
[`rootless-migration.md`](rootless-migration.md)) moved every
privileged operation out of `crate(1)` and into `crated`'s privops
surface; 1.0.0 removed the setuid bit (`Makefile`, comment at the
`crate` install line: *"setuid bit removed. crate(1) runs as the
operator and delegates privileged operations to crated(8)"*).

The single-trust-domain property did **not** disappear — it relocated.
Reasoning about isolation on 1.1.33 means reasoning about who can reach
**privops**, not who can run `crate(1)`.

---

## Plane 1 — the privops privileged execution plane (single trust domain)

`crate(1)` is installed `-m 0755` (`Makefile`; setuid removed 1.0.0).
`crated` runs as root (rc.d) and is the only privileged binary. It
performs root operations only in response to a closed set of **privops
verbs** (`create_jail`, `destroy_jail`, `attach_zfs`, `set_rctl`,
`configure_iface`, `add_pf_rule`, `signal_jail`, `apply_devfs_ruleset`,
… — `lib/privops_pure.h`). Two transports reach it:

- **HTTP — `POST /api/v1/privops/<verb>`.** Gated **admin-only**:
  `isAuthorized(req, config, "admin")` (`handlePrivOp()`, `daemon/routes.cpp`). The
  handler comment states the design intent explicitly — *"Privops
  touch host-wide state … so per-container scope from the F2 surface
  doesn't apply"* (`handlePrivOp()`, `daemon/routes.cpp`). On this path the
  operator uid stays `0` (cpp-httplib doesn't expose the connection fd
  for `getpeereid`), so per-user audit is a no-op
  (`handlePrivOp()`, `daemon/routes.cpp`). *1.1.131:* only with a token
  not scoped to pools (none listed, or `*`) or from the unix socket
  (`hostWideRefusal()`, `daemon/auth.cpp`): an `admin` token with
  `pools` — a tenant's — ran every verb here as uid 0, past the
  per-user gate. *1.1.143:* what the libnv path does around a verb is
  done here too (`AroundVerb`, `daemon/privops_handlers.cpp`):
  `apply_devfs_rules` claims its ruleset and is refused one another
  uid's live jail runs with, `destroy_jail` gives back the jail's
  firewall lease and drops its owner entry, `teardown_iface` the
  epair's. Up to 1.1.142 the admin could refill a tenant's ruleset
  here, and an epair made again under the number of one torn down here
  was its old owner's to configure.
- **libnv `AF_UNIX` socket (0.9.14).** Group-gated: the listener
  `chmod`s the socket to its mode and `chown`s it `root:<group>`
  (`openListener()`, `daemon/privops_listener.cpp`; default mode `0660`,
  `Config::privopsSocketMode`, `daemon/config.h`). `getpeereid(2)` extracts the peer uid
  (`handleConnection()`, `daemon/privops_listener.cpp`) and feeds both the per-user audit /
  namespacing hook **and** the authorize-before-dispatch gate below.
  *1.1.145:* crated parses the request itself
  (`PrivOpsNvPure::parseNvlistRequest`); libnv packs only the replies. A
  request is flat: strings, numbers, bools and up to three descriptors,
  each referred to by exactly one field. Anything else is refused (400).
  `nvlist_recv` also took nested nvlists, left open the descriptors no
  field referred to, and closed twice those of a malformed request.

Verb dispatch is `parse → validate → handle` (`dispatchPrivOp` /
`dispatchPrivOpFromMap`, `daemon/privops_handlers.cpp`). Authorization
differs by transport:

- **HTTP:** no per-resource check — `admin`-only and host-wide by
  design (`handlePrivOp()`, `daemon/routes.cpp`).
- **libnv (real peer uid):** as of 1.1.12 an authorize-before-dispatch
  gate (`dispatchPrivOpFromMap` → `PrivOpsAuthzPure::authorize`,
  `lib/privops_authz_pure.cpp`) enforces per-user ownership for the
  verbs that carry a robust ownership signal, keyed on the caller's
  `composeForUid` env: `attach_zfs`/`detach_zfs` (the `dataset` must lie
  within the caller's ZFS prefix `<master>/<uid>`) and
  `set_loginclass_rctl`/`clear_loginclass_rctl` (the `loginclass` must
  be the caller's `crate-<uid>`). A foreign target is denied `403`
  before the handler runs (fail closed). 1.1.13 extends the same gate
  to **jid- and name-scoped verbs**: `set_rctl`, `clear_rctl`,
  `set_jail_cpuset`, `query_jail_rctl`, `signal_jail`, `destroy_jail`
  (1.1.40: `exec_in_jail` too — and strictly: an *unregistered* jid is
  denied as well, since exec-as-root into a jail is exactly what the
  registry exists to confine; the bootstrap "unknown → allow"
  concession the other jid verbs keep does not apply). Since 1.1.72 an
  all-digit name in `destroy_jail` / `reclaim_iface_from_vnet` is gated
  strictly as the jid jail(8) reads it as; before, the name registry
  never knew it and any jail was removable by its jid.
  A daemon-owned jid→owner registry (`lib/jid_owner_registry.*`) records
  the operator uid at `create_jail` time; subsequent verbs from a
  different operator are denied `403` against the same registry. 1.1.14
  extends the same registry with a longest-prefix `byPath` lookup that
  gates the **path-scoped verbs** — `mount_nullfs` / `unmount_nullfs` /
  `mount_tmpfs` / `mount_devfs` (by `target`) and `apply_devfs_ruleset` /
  `add_devfs_unhide_rule` / `apply_devfs_rules` (by `mount_path`). A path that lies inside another operator's registered
  jail is denied `403` (`DenyForeignPath`). 1.1.70 adds the ruleset
  itself: `apply_devfs_rules` deletes and refills the set it names, so a
  per-user caller may name only a private one (10000..59999) that no live
  jail of another operator — or of root — uses
  (`DenyForeignDevfsRuleset`; before, ruleset 4 or a neighbour's set was
  fair game), and `add_devfs_unhide_rule`, which writes into whatever set
  the mount uses, is refused to per-user callers altogether
  (`DenyDevfsSharedRuleset`; crate(1) has not sent it since 1.1.62).
  1.1.93 stops a tenant from hoarding those numbers: a claim is undone
  when the handler fails, a mount holds one claim (re-pointing it
  releases and deletes its earlier set), a per-user uid holds at most 256
  live claims, and root no longer overwrites another uid's live claim
  (`DevfsClaimsPure`). `crate run` refuses to start a jail whose private
  set could not be applied instead of running it on an unfiltered /dev.
  1.1.15 closes the last
  narrow item: `create_jail`'s brand-new `path` argument is matched
  against the caller's per-user `pathPrefix` (composed from
  `path_master_prefix:` in crated.conf); a foreign target is denied
  `403` (`DenyForeignCreatePath`). 1.1.17 closes the last cross-tenant
  holes: `mount_nullfs`'s **source** end (a source inside another
  tenant's `path_master_prefix/<uid>` is denied `403`
  `DenyForeignSource`; since 1.1.71 so is a source that *contains*
  `path_master_prefix` — `/`, `/var`, `/var/run` — which before held
  every tenant's slice one mount away; and since 1.1.86 a source is
  allowed only when it is the caller's own — its jail slice, its home,
  or a `rootless.share_source_prefixes` entry — so an arbitrary host
  path such as `/etc` is refused, not mounted), and the two interface verbs that operate on a *specific*
  jail rather than shared host state — `configure_iface` (it `jexec`s
  into the named `jid` and moves an iface into its vnet → gated by
  `jid`) and `reclaim_iface_from_vnet` (pulls an iface out of a named
  jail → gated by `jail_name`; *1.1.137:* refused to a per-user caller
  outright, `DenyVnetReclaim` — in its jail the jail's root names the
  interfaces, so the tenant's jail and the name of its own epair half
  brought to the host a loopback, a gif or a bridge the jail made;
  crate(1) sends it for root's passthrough NICs only).

- *1.1.36:* `add_pf_rule` / `remove_pf_rule` / `flush_pf_anchor` — the
  `anchor` is crate's per-jail `crate/<kernel jail name>`, so it is
  gated like `destroy_jail`'s name (`DenyForeignAnchor` for another
  tenant's jail, for the root `crate` anchor and for any non-crate
  anchor). *1.1.122:* a per-user caller keeps `flush_pf_anchor` only;
  the text verbs are `DenyHostFirewall` (see 3 below). *1.1.127:* a
  per-user caller's anchor is `crate/<jail>_u<uid>` and it flushes only
  those: a root run's anchor is `crate/<spec>_pid<pid>`, and root's jail
  had no name then, so a tenant that named its jail so
  flushed (or, through `set_jail_pf`, replaced) root's anchor. `attach_zfs` /
  `detach_zfs` gate the `jid` end as well as
  the dataset. The jid→owner registry is **reconciled** against the
  live kernel at startup and on every lookup hit (a jid that is gone or
  now carries a different name drops its row), and `destroy_jail`
  forgets by the jid resolved before removal. *1.1.137:* from a
  per-user caller `destroy_jail` first destroys the epairs that caller
  moved into that jail (`configure_iface`), by the half left on the
  host — the pair goes wherever its other half is and whatever the
  jail's root named it — and a bridge the caller made when that pair
  was its last member. A vnet gives back what the host moved into it
  under the name it has then, which the kernel does not check against
  the host's names: the jail's half came back as the jail's root chose,
  before crate(1) tore the pair down. crated keeps which pair went into
  which jail in memory, so after a crated restart such a pair comes
  back as before (TODO §1, LOW). *1.1.142:* `destroy_jail` removes the
  jail with `jail -f /dev/null -r`. `jail -r` read `/etc/jail.conf`,
  and a tenant's jail named like an entry there was stopped as that
  entry: the entry's `exec.prestop` / `exec.poststop` ran on the host
  and its addresses came off the host's interfaces. *1.1.143:* a jail
  or epair removed through crated leaves the owner registries whoever
  removed it; root's `destroy_jail` and `teardown_iface` left the
  tenant's entry behind.

The remaining verbs still pass the gate: **genuinely host-global**
verbs (`set_iface_up`, `create_epair`) act on shared host state with no
tenant-specific target, so they cannot be pool-scoped and stay
host-wide by design. *1.1.121:* the free-form ipfw verbs
(`add_ipfw_rule`, `remove_ipfw_rule`, `configure_ipfw_nat`,
`delete_ipfw_nat`) are no longer among them: a per-user caller gets
`403` (`DenyHostFirewall`) and asks `set_jail_fw` for its jail's rules
instead (see 3 below); *1.1.122:* likewise `add_pf_rule` /
`remove_pf_rule`, replaced by `set_jail_pf`.
The **interface-named** verbs (`configure_iface`'s `ifname`,
`teardown_iface`, `bridge_add_member` / `bridge_del_member`'s `member`,
the iface of `reclaim_iface_from_vnet` until 1.1.137, `set_iface_up`,
`disable_iface_offload`, `set_iface_inet_addr`, `set_iface_mac`) carry a
tenant signal too — an epair half belongs to whoever's `create_epair`
made it — and since 1.1.43 the daemon resolves it through an
**iface→owner registry** (`lib/iface_owner_registry.*`, persisted at
`/var/db/crate/iface_owners.tsv`): both halves are recorded at
`create_epair` for the peer uid, forgotten at `teardown_iface`, and
reconciled against the host's live interface list. *1.1.146:* an entry
is for one epair, not for any of its name: it keeps the boot and the
uptime at which the kernel attached the pair, and one made again under
the number of a pair destroyed outside crated is not its old owner's.
*1.1.150:* the pair of a killed `crate run` leaves the host and the
registry once no jail has it: `create_epair` takes the run's pid, and
crated destroys the caller's pairs whose run is gone.
A per-user caller
may name only epair halves: another operator's half is `403`
(`DenyForeignIface`), a host interface by name (`em0`, `bridge0`,
`vlan…`) is `403` (`DenyHostIface`) — the "move any host NIC into my
vnet" hole is closed — and an unregistered half gets the same bootstrap
Allow as an unknown jid. The bridge named in `bridge_add_member` /
`configure_iface` is checked too since 1.1.123 (see 3 below);
`bridge_del_member` takes only the caller's own half out. Everything else that carries
an operator-controlled ownership signal is gated. The per-verb handlers
remain uid-blind; the gate runs ahead of them.

> Consequence: **whoever can reach privops — an `admin` bearer token, or
> membership in the privops socket's group — is root on the host.** This
> is not only a matter of the shared host-global verbs (firewall, host
> interface plumbing). The gated verbs themselves leave direct paths to
> host root open, by the "single trust domain w.r.t. the host" design.
> The known ones:
>
> 1. **`mount_nullfs` from a host path.** *Closed for a per-user split in
>    1.1.86*: a source must now be the caller's own — under its jail
>    slice, its home, or a `rootless.share_source_prefixes` entry — and
>    every privops mount is nosuid/nodev. `/etc` read-write into the
>    jail is refused. In a single-trust deployment (no `path_master_prefix`)
>    the old "any host path" rule still stands by design.
> 2. **`apply_devfs_rules` on the caller's own private ruleset.** *Closed
>    for a per-user split in 1.1.86*: the rules may now unhide only the
>    globs crate itself emits (the base nodes, `bpf*`, the `devices:`
>    classes), so `path kmem unhide` / `path * unhide` / a raw disk are
>    refused; and `mount_devfs` applies the stock jail ruleset at mount
>    time, so `/dev` is never momentarily the host's whole device tree.
> 3. **The host-global verbs.** `add_ipfw_rule`, `configure_ipfw_nat`,
>    `delete_ipfw_nat` and `remove_ipfw_rule` act on the host's whole ipfw
>    ruleset (any rule number, any NAT instance). *Closed for a per-user
>    split in 1.1.121*: they are refused (`DenyHostFirewall`), and crated
>    composes a jail's rules itself (`set_jail_fw`, `lib/ipfw_jail_pure`)
>    from a structured request — the slot of the jail's lease, the
>    jail's address from its own epair (or its block of `network_pool`),
>    the host's interface, address, LAN and resolver from crated's own
>    look at the host. The rules belong to the lease: release,
>    `destroy_jail` and the reconcile of a dead jail remove them before
>    the slot is free, and crated brings the shared NAT up with its first
>    user and down with its last. A forwarded host port must lie in
>    crated.conf `rootless.inbound_ports` (none by default) and not be
>    forwarded to another jail already. *The pf side closed in 1.1.122*:
>    `add_pf_rule` and `remove_pf_rule` are refused as well, and crated
>    composes the jail's anchor `crate/<jail>` itself (`set_jail_pf`,
>    `AutoFwPure::composeJailAnchor`) from values — the bridge jail's
>    pool address (checked against `network_pool` and the caller's block
>    of it), the NAT-mode epair (the jail's IPv6 is its peer's ULA), the
>    `firewall:` policy on the caller's own epair halves, block-ip as
>    addresses only. The anchor's name is the jid's kernel name (a
>    per-user caller's ends in `_u<uid>` since 1.1.127), the
>    external interface and the host's IPv6 address are crated's own
>    look at the host, an rdr6 host port goes through
>    `rootless.inbound_ports` like an ipfw forward, and the anchor
>    belongs to the lease (flushed at release, `destroy_jail` and the
>    reconcile of a dead jail). *1.1.144:* a lease keeps the name of the
>    jail it was taken for, and a jail that gets its jid later (after a
>    reboot, or one made with `jid=N`) is not that jail: the reconcile
>    drops the old lease, its rules and its anchor before that jail's
>    `acquire_fw_lease`, `set_jail_fw` or `set_jail_pf`. Up to 1.1.143
>    it took the lease over — its slot, and an anchor its release then
>    flushed. Nothing of the request reaches pf as
>    text, and no hostname reaches pfctl. `create_epair` and
>    `create_bridge` add host interfaces. (`create_bridge` takes a name
>    of the form `bridge<N>` or, since 1.1.82, `crate<N>`; with
>    `pool_gateway` the daemon gives the new bridge the gateway address
>    of its own `network_pool` — the request carries no address. Since
>    1.1.83 `bridge_del_member` removes a bridge that carries crate's
>    mark once its last member is out; there is no verb that removes a
>    bridge by name.)
>
> The 1.1.12 → 1.1.71 gates close cross-tenant ZFS-dataset, RCTL
> umbrella, jid-, name-, path-scoped, create-jail-path, mount-source and
> per-jail interface access on the libnv path. 1.1.86 goes further for a
> per-user split: it closes 1 and 2 above, makes an unknown
> jid/name/interface a denial instead of a bootstrap-allow (so a tenant
> can no longer signal, destroy, rctl or re-plumb the host's own jails),
> narrows `create_jail` (no `enforce_statfs=0`) and
> pins `set_iface_inet_addr` to a point-to-point prefix.
>
> **This is still not a boundary against a hostile operator.** The
> audit of every verb in 1.1.126 found two routes to host root on
> 1.1.125 — a setuid-root file the jail's root left in the tenant's own
> tree (reachable from the host), run by the tenant from the host; and a
> jid the tenant pre-claimed so that the registry handed it root's next
> jail — which 1.1.126 closed (a nosuid mount of the per-user root, no
> numeric jail names, the grace list only for an idle jid). 1.1.127
> put root's jails and crated on one firewall book: root's `crate run`
> (which never goes through crated) takes ipfw slots below 750 and
> crated the ones above, neither side brings the shared NAT up or down
> while the other uses it, neither restores the forwarding sysctls
> under the other's jails, and a tenant's pf anchors are its own
> (`crate/<jail>_u<uid>`). 1.1.128 made the data plane crated's own:
> every epair half of a per-user caller that stays on the host while
> its other half is in a jail, on no bridge, gets the anti-spoof and
> no-jail-to-jail rules from crated itself (ipfw rules 30000..39998,
> pf anchors `crate/-iso-<iface>`) — 1.1.125 put them only on the epair
> a `set_jail_fw` request named, so a tenant that named another one, or
> moved a second epair into its jail, routed through the host as anyone.
> A bridge such a caller makes for itself reaches nothing of the host's
> IP stack, and `set_iface_inet_addr` takes only the epair half's own
> address (any /31 made the host's gateway or resolver a route into the
> tenant's epair). 1.1.129 runs a tenant's jails from a root-only view
> of its tree (`/var/run/crate/.view/<uid>`, a nosuid nullfs of
> `/var/run/crate/<uid>` behind a directory only root may enter): the
> jail's /dev and what the jail mounts itself are there only, so the
> jail's root can no longer make `/dev/bpf` readable and the tenant read
> the host's network through `<tree>/dev/bpf`, nor leave a setuid binary
> on an in-jail ZFS mount for it. 1.1.130 closed the bridge races:
> `configure_iface` joins the bridge (or isolates the epair) right after
> the move, checks the pair is still the caller's, and sets the jail's
> address with the host's `ifconfig -j` instead of the jail's own
> binary; a tenant can no longer create a bridge under the pool's name,
> and root's jails do not join a tenant's bridge. The audit's HIGH
> findings are all closed, and since 1.1.140 its MED findings too; what
> is left of it is LOW, in TODO §1. The group is still root-equivalent.
> Since 1.1.132 a child crated forks into a tenant's jail
> (`exec_in_jail`, `signal_jail`, the address read for the container
> list) cannot be traced there: from `jail_attach` to `execve` the
> jail's root could ptrace(2) it and read crated's memory.
> Since 1.1.133 a tenant's `set_iface_mac` takes only crate's static-mac
> shape on its own epair's host half, and no MAC another interface of
> the host has or a bridge has learned on another port: a tenant's epair
> with the router's MAC cut the router off the shared bridge for every
> jail there (if_bridge keeps a frame for a member's own MAC).
> Since 1.1.135 the epair and bridge quotas hold. A tenant's epair
> stays counted (only its b half goes into a jail). Only real bridges
> of the host count as its bridges, not any interface with its mark in
> the description. A name in use no longer leaves an uncounted bridge
> behind. Requests side by side no longer pass a quota together.
> Since 1.1.136 a tenant's tmpfs mounts hold a size and a count
> (`rootless.quotas.tmpfs_size`, 1g; `tmpfs_mounts`, 16). Before, a
> tenant could mount any number of them, of any size or none, and a
> tmpfs takes host memory and swap as it fills. A size with a leading 0
> is refused for every caller: the kernel reads it as octal, and with an
> 8 or 9 in it drops it, so the tmpfs had no limit.
> Since 1.1.138 a tenant's live jails, nullfs mounts and devfs mounts
> hold a count too (`rootless.quotas.jails`, 64, children of its jails
> included; `nullfs_mounts`, 1024; `devfs_mounts`, 64). Each is kernel
> memory, a vnet jail a whole network stack, and before a tenant had as
> many as it asked for.
> Since 1.1.139 crated.conf `rctl_umbrella` caps each jail of a tenant,
> keyed on the jail: crated puts the rules on the jail before the tenant
> owns it, refuses a `set_rctl` above a cap, puts a cap back for a
> `clear_rctl`, and refuses `children.max` > 0 to a capped jail (a
> process in a child jail is held by none of its parent's rules). Up to
> 1.1.138 the umbrella was a rule on loginclass `crate-<uid>`, a class
> no process of a tenant's was in (and a jail's root may leave any
> class). And `set_rctl` / `clear_rctl` / `query_jail_rctl` named a jail
> `jail:<jid>`; the kernel keys a jail's rules on its name, so a jail
> made through privops held none of its limits.
> Since 1.1.140 crated.conf `rootless.cpuset` (a cpuset(1) list, unset
> by default) holds each jail of a tenant to those CPUs: crated sets the
> jail's root set before the tenant owns it, and refuses a
> `set_jail_cpuset` with a CPU outside it. A jail's root cannot widen
> its own jail's root set. Before, a tenant's jail ran on every CPU of
> the host, and `set_jail_cpuset` put it on any of them.
> Since 1.1.173 the list holds a tenant's jails that are there when
> crated starts as well (made before the list was set, or under another
> one): crated moves each to the CPUs it has of the list, or to the whole
> list, and the processes in it that were bound elsewhere with it. A jail
> with a cpuset of its own making or a child jail bound to the CPUs that
> go keeps its CPUs until it is started again; the log warns of it.
> Since 1.1.147 the host does not forward between tenants' jails through
> the `network_pool` bridge: not from one jail on it to another by way of
> the pool's gateway, and not between a NAT-mode jail and the bridge
> (ipfw rule 39999 and the rules of 1.1.128, or their pf anchors). It
> needs ipfw or pf. With neither, or with pf alone and either no
> `anchor "crate/*"` in its main ruleset or
> `net.link.bridge.pfil_bridge` on, crated only logs that pool jails can
> reach one another. A bridge listed in `rootless.bridges` has no such
> rule.
> 1.1.125 put the data plane between tenants in place: a NAT-mode jail
> sends only from its own address and is not forwarded into another
> jail's epair, and its epair is a `private` member of the shared
> `network_pool` bridge and of a listed one. (1.1.124 added per-uid quotas —
> crated.conf `rootless.quotas`: live epair pairs, the bridges a caller
> created, the firewall slots of its jails, 64 / 8 / 64 by default, 429
> past one — so one tenant can no longer take every fw slot or flood
> the host with interfaces.)
> (1.1.123 closed the bridge part: `bridge_add_member` and
> `configure_iface` put a per-user caller's epair only on a bridge
> listed in crated.conf `rootless.bridges` or one crate made — the
> shared `network_pool` bridge, or one the same caller created, which
> crated marks with its uid. The host's LAN and VM bridges are refused
> until listed.)
> (1.1.121 closed the ipfw part: free-form ipfw rules, the
> client-created shared NAT and a freed slot's rules outliving it;
> 1.1.122 the pf part: free-form anchor text — `block drop quick all`,
> `rdr` of a host port, `route-to` / `dup-to`.) Before those releases
> each of them reached the host and through it every tenant.
>
> Handing an operator privops access is treated as handing them the old
> setuid `crate(1)`. Mutually distrusting operators
> get a pool-scoped control socket or a `viewer` token only (Plane 2;
> since 1.1.131 an `admin` token with `pools` reaches neither privops
> nor `POST /api/v1/imports` — an imported `.crate` was started by
> crated as root). The audit's open findings are tracked in TODO §1.

### Per-user namespacing is convenience, not a boundary

Rootless mode derives per-operator paths, ZFS prefixes, network
sub-CIDRs (and, up to 1.1.138, an RCTL umbrella class) from the connecting operator's uid
(`lib/per_user_*`, `lib/runtime_paths_pure.*`; see
[`rootless-migration.md`](rootless-migration.md)). This cleanly
separates **honest** operators — alice's and bob's `web` jails land in
different ZFS subtrees and CIDRs.

> Sizing note (1.1.18): the network sub-CIDR maps each uid into a slot
> of `subPrefix − masterPrefix` bits. The master CIDR / sub-prefix must
> be sized for the operator uid range — a `/16` master with `/24` subs
> holds only uids 0–255, so realistic uids (≥ 1000) need a wider master
> (e.g. `/8` → `/24` = 16 slot bits). An out-of-range uid now **errors**
> at compose time rather than silently aliasing another operator's
> sub-CIDR (pre-1.1.18 it wrapped, two honest operators could collide).

It is **not** an adversarial boundary on the privops plane. The per-uid
prefix is computed **client-side** (in `crate(1)`) and passed in the
request; `crated` does **not** re-derive or validate the request's
`jid` / `dataset` / `path` against the peer uid. A hostile privops-group
member can craft a raw nvlist request naming another operator's prefix
and `crated` will act on it. So "bob can't run a jail in alice's ZFS
prefix" ([`rootless-migration.md`](rootless-migration.md)) holds for
honest clients going through an honest `crate(1)`; it is not a
daemon-enforced cross-tenant boundary. Enforced adversarial isolation
lives on Plane 2.

---

## Plane 2 — the pooled observability / control plane (isolated)

`crated`'s non-privileged surface. Per-tenant isolation is enforced on
the entry points that carry caller identity.

### 2a. Dedicated control sockets (0.7.10) — isolated

Per-group `AF_UNIX` sockets under `/var/run/crate/control/`, with three
layers of defense:

1. **Filesystem perms (kernel).** Socket `chmod`'d to the spec mode and
   `chown`'d `root:<group>` so only group members can `connect(2)` —
   `bindSocketOrThrow()`, `daemon/control_socket.cpp`.
2. **`getpeereid(2)` gid re-check.** Even if the mode is loosened, the
   peer must belong to the socket's expected gid — by effective gid or
   (1.1.90) by a supplementary group (`getgrouplist(2)`, the usual
   `pw groupmod <group> -m <user>` case), so a legitimate group member
   is not denied although the kernel's group perms admitted them —
   `handleConnection()`, `daemon/control_socket.cpp` feeding `ControlSocketPure::authorize`
   (`ControlSocketPure::authorize()`, `daemon/control_socket_pure.cpp`, `Decision::DenyGidMismatch`).
3. **Pool ACL.** For per-container actions the container's pool
   (`PoolPure::inferPool`, `ControlSocketPure::authorize()`) must be
   visible on the socket's `pools` list — `poolVisibleOnSocket`
   (`authorize()`, defined `daemon/control_socket_pure.cpp`). Mutating actions (`PATCH resources`,
   `POST start`/`stop`/`restart`) additionally require the `admin` role
   (`authorize()` → `DenyRoleMismatch`, 0.8.13). `restart` runs the
   `.crate` of the *container* name, which for a jail whose kernel name
   does not carry it is taken from the jail directory a privops tenant
   chooses; since 1.1.94 that name's pool must be visible too
   (`restartTargetVisible()`; the HTTP route checks the token against it
   the same way). *1.1.154:* the pool is read from the jail's name, and
   the jail of a `crate run` by root (a `start` through this very socket
   among them) has one since; before it was named by its jid, had no
   pool, and only a socket with `*` reached it.

Result: alice's socket (`pools: ["alice"]`) cannot observe, patch, or
start/stop a jail in bob's pool. This is the mechanism a multi-tenant
deployment relies on. Note these sockets cover the *control* surface
only — they do **not** expose `create_jail` / `attach_zfs`, which are
privops (Plane 1). The pool ACL confines *which* jails a socket may
act on, not what a started container may do: `start` from an `admin`
socket runs that container's recorded `.crate` as root, with whatever
host shares and scripts its spec declares. Hand out `admin` sockets
only to operators you would also trust with the spec.

### 2b. Remote bearer tokens (0.7.1 scope, 0.7.4 pools) — isolated

HTTP API clients authenticate with a bearer token carrying expiry
(`AuthToken::expiresAt`, `daemon/config.h`; `0` == never), scope path-globs
(`AuthToken::scope`, `daemon/config.h`; matched by `AuthPure::pathInScope`,
`lib/auth_pure.cpp`), a role, and a pool ACL (`AuthToken::pools`, `daemon/config.h`).
`checkBearerAuthFull` gates expiry + scope + role
(`lib/auth_pure.cpp`); the per-container pool gate is
`isAuthorizedForContainer` → `PoolPure::tokenAllowsContainer`
(`daemon/auth.cpp`).

> Caveat: an **`admin`** bearer token without `pools` (or with `*`)
> also unlocks the privops HTTP plane and `POST /api/v1/imports`; such a
> token is host-wide, **not** pool-confined. Since 1.1.131 an `admin`
> token *with* `pools` gets neither (`hostWideRefusal()`,
> `daemon/auth.cpp`) — it ran every privops verb as uid 0, and uploaded
> a `.crate` that `POST .../start` then ran as root. It still starts,
> stops and opens a root console in its pools' jails, which run root's
> saved specs.

### 2c. ws-console interactive shell — isolated (bearer + pool)

The websocket console grants an interactive `jexec` shell inside a
jail, so its gate is load-bearing. It requires an `admin` bearer token
(`handleClient()`, `daemon/ws_console.cpp`) **and** that the jail's pool be allowed by
the token (`PoolPure::inferPool` / `tokenAllowsContainer`,
`handleClient()`, `daemon/ws_console.cpp`).

Without `console_ws.tls` (1.1.99; off by default) the listener speaks
cleartext and that admin token crosses the network in clear unless the
console is bound to loopback (the default, `console_ws.bind: 127.0.0.1`)
and reached through a tunnel; `crated` warns at start-up on a cleartext
non-loopback bind. With it, the console serves `wss://` with the HTTP
listener's `tls.cert` / `tls.key` (TLS 1.2+), and with `tls.ca` requires
a client certificate signed by it; the TLS handshake counts against the
same pre-auth deadline as the header (`tlsAccept()`, `Conn`). Pre-auth, the
handshake has a 15 s total deadline and one peer address may hold at
most 4 handshakes in progress (`readHttpHeaders()`, `acceptLoop()`,
`WsPure::PeerSlots`), so a slow or idle client cannot pin the 64
session slots.

### 2d. Local Unix-socket access to the main HTTP API — NOT isolated

The main `crated` HTTP API is also reachable over a local Unix socket.
On that path cpp-httplib does not expose the peer fd, so `getpeereid(2)`
is not wired in. **Unix-socket peers are trusted wholesale:**

- `isAuthorized` returns `true` immediately for Unix peers, bypassing
  bearer auth — `isAuthorized()`, `daemon/auth.cpp`.
- `isAuthorizedForContainer` likewise bypasses the pool ACL for Unix
  peers — `isAuthorizedForContainer()`, `daemon/auth.cpp`.

**How "Unix peer" is decided (1.1.23).** `crated` runs two separate
`httplib::Server` instances — one on TCP, one on the Unix socket
(`Server::start()`, `daemon/server.cpp`). `registerRoutes()` is told
which one it is wiring and installs a pre-routing handler that, on every
request, **erases any client-supplied `X-Crated-Listener` header and
stamps the authoritative value** (`unix` / `tcp`) for the accepting
server (`registerRoutes()`, `daemon/routes.cpp`). `isUnixSocketPeer()`
reads only that marker. A TCP client therefore cannot impersonate a
socket peer, and a missing marker reads as untrusted TCP (fail-closed).
Before 1.1.23 locality was inferred from an empty `REMOTE_ADDR` header —
which a TCP client could shadow with its own empty header, a potential
token bypass whenever the TCP listener was enabled.

The socket file mode (default `0660 root:wheel`,
`Config::unixSocketMode`, `daemon/config.h`) is therefore the *only*
gate on who may reach the trusted listener. So local access to the main
API is, like privops, a **single trust domain**. `getpeereid`-based auth
here is still future work (roadmap §5.3). Only the dedicated control
sockets (2a) carry per-pool identity locally.

---

## The invariant, stated for implementers

> **Cross-tenant isolation = pool ACLs (control-socket `pools`, token
> `pools`) + token scope, enforced per request, keyed on the target
> jail's pool. It exists only on entry points that carry caller
> identity (Plane 2a/2b/2c). The privops plane and the main API's Unix
> socket are single trust domains.**

This is the contract any new privileged surface inherits.

---

## The open gap, and the guardrail for closing it

1.1.12 began closing this gap: the libnv path now authorizes
`attach_zfs`/`detach_zfs` (by ZFS prefix) and the loginclass-RCTL verbs
(by `crate-<uid>`) before dispatch. The rest of Plane 1 is still a
single trust domain — host-wide `admin` token on HTTP, host-wide group
membership on the libnv socket for every un-gated verb. That is fine
**as long as privops access is treated as equivalent to handing out the
old setuid `crate(1)`** — i.e. only ever given to fully-trusted
operators.

The unresolved tension: the rootless model *requires* `crate(1)` to
reach privops to create a jail at all, while the per-user namespacing
(above) is marketed as multi-tenant isolation. To make privops itself
safe for **mutually-distrusting** operators, the following MUST hold for
*every* verb — or the per-user split is honest-operator hygiene, not a
security boundary:

1. **Authorize before dispatch.** `getpeereid` uid/gid *identifies* the
   caller; it does **not** *authorize* the operation. Every privileged
   verb must run an ownership check — the same shape as
   `poolVisibleOnSocket` / `tokenAllowsContainer` — keyed on the
   **target** jail/pool/dataset, *before* the operation runs.
   *Done (1.1.12):* dataset and loginclass verbs
   (`lib/privops_authz_pure.cpp`).
   *Done (1.1.13):* the jid- and name-scoped verbs — `set_rctl`,
   `clear_rctl`, `set_jail_cpuset`, `query_jail_rctl`, `signal_jail`
   (gated by `jid`) and `destroy_jail` (gated by jail `name`). A
   daemon-owned **jid→owner registry** (`lib/jid_owner_registry.*`,
   persisted at `/var/db/crate/jid_owners.tsv`) records the operator
   uid at `create_jail` time; subsequent jid/name-scoped verbs from a
   different operator are denied `403` before the handler runs. Jails
   that pre-date 1.1.13 are not in the registry — the gate's
   bootstrap concession allows them through to preserve the upgrade
   path.
   *Done (1.1.14):* the path-scoped verbs — `mount_nullfs` /
   `unmount_nullfs` / `mount_tmpfs` / `mount_devfs` (gated by `target`) and `apply_devfs_ruleset` / `apply_devfs_rules` /
   `add_devfs_unhide_rule` (gated by `mount_path`). The registry now
   exposes a longest-prefix `byPath` lookup; a path inside a tracked
   jail owned by another uid is denied `403` (`DenyForeignPath`); paths
   outside every registered jail fall through under the same
   bootstrap concession — *narrowed in 1.1.35:* with
   `path_master_prefix` configured, an unregistered `target` /
   `mount_path` is allowed only inside the caller's own
   `<master>/<uid>` slice (`DenyUnownedPath` otherwise), so host
   directories, the registry file, the host `/dev` and another tenant's
   *stopped* rootfs (forgotten by `destroy_jail`) are no longer
   reachable through `mount_nullfs` / `unmount_nullfs` / devfs. Without
   the split the single-trust-domain behaviour is unchanged.
   *Done (1.1.15):* the last narrow item — the `create_jail` `path`
   argument. `PerUserEnvPure::Config` gains `pathMasterPrefix`
   (configured via crated.conf `path_master_prefix:`);
   `composeForUid()` derives `env.pathPrefix = <master>/<uid>`. The
   gate runs `PrivOpsAuthzPure::pathOwned(req.path, env.pathPrefix)`
   — slash-anchored prefix match, identical shape to `datasetOwned`
   for ZFS. A foreign target is denied `403`
   (`DenyForeignCreatePath`). Empty `pathMasterPrefix` keeps the
   legacy shape (Allow), so existing deployments don't need to
   reconfigure on upgrade.
   *Done (1.1.35):* the `create_jail` `parameters` field. It used to be
   checked only for newlines and shell metacharacters and then split
   straight into `jail -c` argv, so any privops-group member could pass
   `exec.prestart=…` (runs **on the host as root**), `mount.fstab=`,
   `allow.mount.*`, `devfs_ruleset`, `ip4.addr` or a second `name=` /
   `path=` overriding the gated ones. `PrivOpsPure::validateJailParameters`
   now whitelists each `key=value`: the nine `allow.*` booleans crate
   itself sets, `enforce_statfs` (0–2), `securelevel` (−1–3) and
   `children.max`; everything else is `400`.

2. **Per-operator namespacing is convenience, not a boundary.** Any
   `path` / `jid` / `dataset` argument crossing the privops socket must
   be re-derived or validated **daemon-side** against the caller's
   uid-prefix — never taken at face value. *Done* for `dataset` (1.1.12),
   for `jid` / jail `name` (1.1.13, via the registry), for path-scoped
   runtime verbs (1.1.14, longest-prefix `byPath` on the same registry),
   and for `create_jail`'s brand-new path (1.1.15, slash-anchored prefix
   against `env.pathPrefix`).
   *Done (1.1.35):* the string checks above are backed by
   canonicalisation — `crated` `realpath()`s every path argument
   (`target`, `source`, `mount_path`, `create_jail` `path`) before the
   handler acts and refuses one that does not resolve to itself
   (`400 path_not_canonical`). A tenant controls its own jail root, so a
   symlink planted there could otherwise make a string that passed the
   registry/prefix checks while the kernel mounted or created somewhere
   else. The client side (`lib/run_gui.cpp`) likewise `lstat()`s each
   nullfs mount target inside the jail and refuses anything but an empty
   regular file it created itself.
   *Done (1.1.119):* the check and the syscall no longer meet by path.
   The handlers open `target`, `source`, `mount_path` and the
   `create_jail` `path` from `/` without following a symlink and keep
   the descriptor (`lib/mount_at`). They nmount from a child standing
   in the target (`fspath` "."), run `devfs -m .` and `jail -c path=.`
   standing in it, compare the nullfs source's inode and generation
   after the mount (and unmount again on a mismatch), and unmount by
   fsid after checking what is mounted there. A component swapped for
   a symlink after the check changes nothing. In a FreeBSD 14.5 VM, a
   tenant racing 400 `mount_nullfs` and 150 `create_jail` requests
   landed 16 mounts and 14 jail roots on a host directory with 1.1.118,
   and none with 1.1.119. Residual: a nullfs mount onto a *file*
   (`files/share` across file systems) still names its leaf; it is
   checked before and after the mount and undone when the leaf turned
   into a symlink, but it exists for that moment.

3. **Fail closed on identity loss.** On any path that authorizes, a
   `getpeereid` failure must deny. *Done (1.1.19):* the libnv listener
   rejects a connection with `403` when `getpeereid` fails and
   `rootless_per_user` is on, instead of degrading to `peerUid = 0`
   (which the dispatcher would treat as the admin/host-wide path and
   skip every per-tenant gate). It degrades to a no-op only when
   per-user enforcement is off — there `peerUid` fed only the audit
   trail, not an access decision.

What still remains host-wide after (1)–(3) is **by design**, not a
pending gate: the genuinely host-global verbs (`set_iface_up`,
`create_epair`, `create_bridge` — shared host state with no tenant
target; the interface-named verbs are gated since 1.1.43, the free-form
ipfw verbs are refused to a per-user caller since 1.1.121
(`set_jail_fw` composes its jail's rules), the free-form pf verbs since
1.1.122 (`set_jail_pf` composes its jail's anchor), and the shared firewall
*state* — ipfw slot,
forwarding refcount — moved into the daemon as the jid-gated
`acquire_fw_lease` / `release_fw_lease` pair in 1.1.57, so a tenant
can take a slot only for its own jail and never flips a sysctl
itself; since 1.1.85 the lease can also ask for the two bridge pfil
sysctls a `firewall:` policy needs, `bridge_pfil`, and crated honours
that only when its own `crate.yml` says `firewall_bridge_pfil: true` —
whether pf filters the host's bridges is the operator's decision, not
the caller's), the `admin`-only HTTP transport (no peer
uid), and the
bootstrap concession that lets jids / names absent from the registry
through (for paths it is limited to the caller's own prefix since
1.1.35). A multi-tenant deployment that must keep operators off that
surface still needs a trusted broker rather than handing them raw
privops-socket access.

---

## Deployment guidance (mutually-distrusting tenants)

- **Give untrusted operators:** a pool-scoped dedicated control socket
  (2a) and/or a `viewer`/pool-scoped bearer token (2b) only.
- **Do not give untrusted operators:** privops-socket (group) access,
  an `admin` bearer token, the main API's Unix socket, or a `crate(1)`
  that must reach privops to create jails.
- Honest-operator separation (per-user paths/datasets/CIDRs) and
  enforced adversarial isolation (pool-ACL'd Plane 2) are different
  guarantees — don't conflate them.

### GUI device exposure (`gui.mode: compositor`)

Running a Wayland compositor inside a jail can expose host device
nodes that the default devfs ruleset hides:

- **`gui.backend: headless`** (default) — renders offscreen and is
  surfaced over VNC (`wayvnc`). It exposes **no input devices**; it
  touches `/dev/dri/*` only when a render node is present (GPU
  acceleration). Safe to hand to a semi-trusted workload.
- **`gui.backend: drm`** — the jail drives the physical GPU and input
  directly. crate unhides **`/dev/dri/*` and `/dev/input/*`** in the
  jail's devfs view and binds the host `seatd` socket. This is a real
  privilege surface: a process in such a jail can read **all** input
  events host-wide (every keystroke, every pointer event) and talk to
  the GPU at the KMS level. Treat a `drm`-backend jail as part of the
  host's trusted display domain — **do not** grant it to a
  mutually-distrusting tenant. It is opt-in precisely because the
  default (`headless`) avoids this exposure.

### Shared display plane (`gui: auto`, `gui.mode: wayland`, `x11` shared)

Distinct from the device exposure above, the **shared** GUI path — the
default for a plain `x11` option, and what `gui: auto` resolves to when
the host has a reachable display — gives the jail a way into the **host
operator's own display session**:

- **X11 shared** mounts the socket of the display `DISPLAY` names and
  sets `DISPLAY`. Any X client in the jail reads every keystroke and
  drives every window on that X server (X has no inter-client
  isolation). crate prints a loud warning (`CRATE_X11_SHARED_ACK=1` to
  suppress). Since 1.1.78 it is that one socket, read-only — not the
  host's whole `/tmp/.X11-unix`, which also held every other X server
  of the host and let the jail create entries there.
- **Wayland** (`gui: auto` on a Wayland host, or `gui.mode: wayland`).
  Wayland isolates ordinary clients from each other, but the
  compositor's own socket also carries its privileged protocols:
  `virtual_keyboard` / `virtual_pointer` (inject input into any
  window), `screencopy` / `export_dmabuf` (capture any output or
  window), `data_control` (read and write the clipboard),
  `foreign_toplevel` (enumerate and act on other clients' windows),
  `layer_shell`, session-lock and input-inhibit. Since 1.1.78 crate
  does **not** bind that socket when it can avoid it: it asks the
  compositor for a **security context** (`wp_security_context_v1`) —
  a listening socket of crate's own, tagged with the sandbox engine
  `io.github.click0.crate` and the jail's name, on which the compositor
  serves clients without the privileged protocols — and mounts that one
  in the jail. Measured on sway 1.9: the restricted socket offers 29 of
  the 44 globals; the 15 withheld are the ones above plus output
  management, gamma control, input-method, keyboard-shortcuts-inhibit
  and the security-context manager itself (contexts do not nest).
  Which protocols are withheld is the compositor's policy, not
  crate's. `crate doctor` says whether the
  compositor can do it (wlroots 0.17 / sway 1.9, KWin 6, Mutter 46 and
  later).

  `gui/wayland_security_context` chooses what happens otherwise:
  `auto` (default) falls back to the compositor's own socket and prints
  the 1.1.77 warning (`CRATE_WAYLAND_SHARED_ACK=1` to suppress);
  `require` refuses to run; `off` binds the compositor's own socket on
  purpose, for a jail that is meant to have the privileged protocols
  (a panel, a screen recorder).

What the security context does **not** change: the jail's windows are
still on the operator's screen, in the operator's session. Ordinary
clipboard exchange with a focused window works, the compositor decides
what a sandboxed client may do, and a compositor bug is a host bug. An
X11 shared jail has none of this — it is fully inside the session. So
the shared display plane is still **one display session, not a boundary
between tenants**: with X11 shared, or with the compositor's own
Wayland socket (`off`, or the fallback), a tenant in one such jail can
inject input into, capture, and drive the GUI of every other jail on
the same display and of the host itself. Give a mutually-distrusting
tenant `gui.mode: headless`, `nested` or `compositor` (each gets its
own display server), or at least `gui/wayland_security_context:
require`. The audio sockets bound alongside (PipeWire / PulseAudio) are
one shared bus — a jail client can record other tenants' streams.

`headless` / `nested` / `gpu` are separate displays, and since 1.1.78
sealed ones. Each run makes a 16-byte `MIT-MAGIC-COOKIE-1` and starts
its X server with `-auth` (Xvfb ran with `-ac`, Xephyr and Xorg with no
`-auth`, which to an X server means "every local client is welcome");
the cookie goes into the jail as `/var/run/crate-Xauthority`
(`XAUTHORITY`), to x11vnc and to `crate gui screenshot`. The server's
socket still sits in the host's `/tmp/.X11-unix`, but another local
user, or another jail, gets "Authorization required" there. The jail
itself sees only its own socket (1.1.74).

`vnc: true` is its own exposure. x11vnc and — since 1.1.78 — websockify
(`novnc: true`) listen on `gui/vnc_bind`, loopback by default
(websockify used to listen on every interface). No password is set
unless `gui/vnc_password` is: with a non-loopback `gui/vnc_bind`, set
one and firewall the port. On IPv6 nothing listens unless
`gui/vnc_bind6` names an address (1.1.79; before that x11vnc and the
embedded server answered on every IPv6 address of the host, with
`gui/vnc_bind` at its loopback default — a host that ran an earlier
version with `vnc: true` and has a routable IPv6 address served that
display to the network, firewall permitting).

---

## See also

- [`rootless-migration.md`](rootless-migration.md) — the 0.9.0–1.0.0
  setuid → privops migration and the per-user model.
- [`security-command-paths.md`](security-command-paths.md) — absolute
  command paths / env-sanitization (CWE-426). Now most relevant to
  `crated`, which is the process that execs host tools as root.
- [`implementation-roadmap.md`](implementation-roadmap.md) §5.1
  (high-level REST write endpoints), §5.3 (`getpeereid` auth on the
  main API).
