# Security: External Command Paths

## Why absolute paths?

Crate is a **setuid root** binary. When a setuid program executes external commands
by name (e.g., `zfs`, `ipfw`), the shell searches for them using the `PATH`
environment variable. An attacker can set `PATH=/tmp/evil:$PATH` and place a
malicious script named `zfs` in `/tmp/evil/` — it would execute as root.

This is [CWE-426: Untrusted Search Path](https://cwe.mitre.org/data/definitions/426.html).

## How crate handles this

Crate uses a three-layer defense against untrusted search path attacks:

### 1. Centralized path definitions (`pathnames.h`)

All external command paths are defined as compile-time constants in `pathnames.h`:

```cpp
#define CRATE_PATH_ZFS        "/sbin/zfs"
#define CRATE_PATH_IPFW       "/sbin/ipfw"
#define CRATE_PATH_IFCONFIG   "/sbin/ifconfig"
// ... ~30 commands total
```

This follows the same pattern as FreeBSD's system `<paths.h>` which defines
`_PATH_IFCONFIG`, `_PATH_MOUNT`, etc. for base system utilities.

### 2. Environment sanitization (`main.cpp`)

On startup, before any other operations, crate:

1. Saves `TERM`, `DISPLAY`, `WAYLAND_DISPLAY`, `LANG`, `XAUTHORITY`, `NO_COLOR`,
   `XDG_RUNTIME_DIR`, `XDG_CURRENT_DESKTOP`
2. Keeps the proxy and TLS variables of fetch(3) aside (since 1.1.116, see below)
3. Clears the entire environment (`environ = empty_env`)
4. Sets a safe `PATH` from `_PATH_DEFPATH` (`/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin`),
   `HOME` from the password database and `SHELL=/bin/sh`
5. Restores only the variables saved in step 1

This prevents `LD_PRELOAD`, `LD_LIBRARY_PATH`, and other dangerous variables from
being inherited by child processes.

The variables of step 2 are the ones fetch(3) reads for the way to a server:
`HTTP_PROXY`, `http_proxy`, `HTTP_PROXY_AUTH`, `NO_PROXY`, `no_proxy`,
`SOCKS5_PROXY`, `FETCH_BIND_ADDRESS` and the `SSL_*` ones (`SSL_CA_CERT_FILE`,
`SSL_CA_CERT_PATH`, `SSL_CLIENT_CERT_FILE`, `SSL_CLIENT_KEY_FILE`,
`SSL_CRL_FILE`, `SSL_NO_TLS1*`, `SSL_NO_VERIFY_HOSTNAME`, `SSL_NO_VERIFY_PEER`).
They are not put back into crate's environment, which jails inherit. Only the
commands of `crate create` that download get them, through `execve`'s
environment (not argv, where `ps` would show a proxy password):

- fetch(1) of base.txz and of a spec or template given as a URL;
- the host's pkg(8) for `--use-pkgbase`;
- pkg(8) in the create-time chroot. A file or directory the variables name
  (a CA bundle) is a host path the chroot cannot see: it is copied into a
  private directory of the chroot's `/tmp` for the pkg(8) commands and removed
  before the image is packed.

Note that fetch(3) takes the proxy of an `https://` URL from `HTTP_PROXY`:
`HTTPS_PROXY` is read by neither fetch(1) nor pkg(8). Nothing else — `crate
run`, hooks, `crate update --pkg-only` (pkg(8) inside the running jail, with
the jail's network) — sees these variables.

### 3. `execv` instead of `execvp`

All command execution uses `execv()` (which requires an absolute path) instead of
`execvp()` (which searches `PATH`). Similarly, `execl()` is used instead of `execlp()`.

## Overriding command paths

For non-standard FreeBSD installations where commands are in different locations,
paths can be overridden at **compile time** via Makefile:

```sh
# Example: ZFS installed from ports instead of base
make CXXFLAGS+='-DCRATE_PATH_ZFS="/usr/local/sbin/zfs"'

# Multiple overrides
make CXXFLAGS+='-DCRATE_PATH_ZFS="/usr/local/sbin/zfs" -DCRATE_PATH_XEPHYR="/usr/local/bin/Xephyr"'
```

The `#ifndef` guards in `pathnames.h` allow any path to be overridden without editing
the header file.

### Why not a runtime config file?

For a setuid binary, a runtime configuration file (`paths.conf`) would be an additional
attack vector — if an attacker can modify the config, they can redirect command execution.
CWE-426 explicitly warns: *"Do not allow these settings to be modified by an external party."*

Compile-time configuration has no runtime attack surface.

## Comparison with other FreeBSD tools

| Tool | Approach | setuid? |
|------|----------|---------|
| **FreeBSD `<paths.h>`** | `#define _PATH_*` compile-time constants | Yes (login, su) |
| **sudo** | `secure_path` in sudoers config | No (uses suid helper) |
| **iocage** | Hardcoded safe PATH + absolute paths for critical commands | No |
| **cbsd** | `cmdboot` auto-generates `cmd.subr` with `which` at init time | No |
| **BastilleBSD** | PATH-relative bare names | No |
| **crate** | `pathnames.h` compile-time + env sanitization + `execv` | **Yes** |

## Default paths

See `pathnames.h` for the complete list. All defaults match standard FreeBSD base
system locations (`/sbin/`, `/usr/sbin/`, `/usr/bin/`, `/bin/`). Ports/packages
commands default to `/usr/local/bin/` or `/usr/local/sbin/`.

### FreeBSD base system commands

| Define | Default path | Used for |
|--------|-------------|----------|
| `CRATE_PATH_ZFS` | `/sbin/zfs` | ZFS snapshots, clones, datasets, encryption |
| `CRATE_PATH_IPFW` | `/sbin/ipfw` | Firewall rules for NAT and jail networking |
| `CRATE_PATH_PFCTL` | `/sbin/pfctl` | pf anchor rules (alternative to ipfw) |
| `CRATE_PATH_IFCONFIG` | `/sbin/ifconfig` | epair interface setup |
| `CRATE_PATH_ROUTE` | `/sbin/route` | Default route in jails |
| `CRATE_PATH_DEVFS` | `/sbin/devfs` | Device filesystem rules |
| `CRATE_PATH_JEXEC` | `/usr/sbin/jexec` | Command execution inside jails |
| `CRATE_PATH_PKG` | `/usr/sbin/pkg` | Package installation during crate creation |
| `CRATE_PATH_RCTL` | `/usr/bin/rctl` | Resource limits (RCTL) |
| `CRATE_PATH_UGIDFW` | `/usr/sbin/ugidfw` | MAC bsdextended rules |

### Ports/packages commands

| Define | Default path | Used for |
|--------|-------------|----------|
| `CRATE_PATH_XEPHYR` | `/usr/local/bin/Xephyr` | Nested X11 server for GUI isolation |
| `CRATE_PATH_SOCAT` | `/usr/local/bin/socat` | Unix socket proxying |
| `CRATE_PATH_UNBOUND` | `/usr/local/sbin/unbound` | Per-jail DNS filtering |

## See also

- [`trust-model.md`](trust-model.md) — where multi-tenant isolation is
  (and is not) enforced across the privops and pooled control planes.
  The command-path hardening described here protects a *trusted*
  privileged process from a hostile environment — historically the
  setuid `crate(1)`, and since 1.0.0 the `crated(8)` root daemon that
  execs these host tools (see [`rootless-migration.md`](rootless-migration.md));
  it does not separate operators from each other.

