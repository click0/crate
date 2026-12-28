// pathnames.h — Absolute paths to external commands used by crate
// Standard FreeBSD locations. For non-standard installations, edit and recompile.
//
// Build-time override example:
//   make CXXFLAGS+='-DCRATE_PATH_ZFS=\"/usr/local/sbin/zfs\"'
//
// Follows the same pattern as FreeBSD <paths.h> which defines _PATH_IFCONFIG,
// _PATH_MOUNT, etc. for base system utilities.
//
// Security: crate's privileged code runs as root — inside crated(8), and
// setuid-root in the legacy `crate.x` build (crate(1) itself has been an
// unprivileged 0755 binary since 1.0.0). Using absolute paths prevents
// CWE-426 (Untrusted Search Path) attacks where an attacker manipulates PATH
// to execute arbitrary code as root. See docs/security-command-paths.md.

#pragma once

// --- FreeBSD base system: /sbin ---

#ifndef CRATE_PATH_ZFS
#define CRATE_PATH_ZFS        "/sbin/zfs"
#endif
#ifndef CRATE_PATH_ZPOOL
#define CRATE_PATH_ZPOOL      "/sbin/zpool"
#endif
#ifndef CRATE_PATH_IPFW
#define CRATE_PATH_IPFW       "/sbin/ipfw"
#endif
#ifndef CRATE_PATH_PFCTL
#define CRATE_PATH_PFCTL      "/sbin/pfctl"
#endif
#ifndef CRATE_PATH_IFCONFIG
#define CRATE_PATH_IFCONFIG   "/sbin/ifconfig"
#endif
#ifndef CRATE_PATH_ROUTE
#define CRATE_PATH_ROUTE      "/sbin/route"
#endif
#ifndef CRATE_PATH_DEVFS
#define CRATE_PATH_DEVFS      "/sbin/devfs"
#endif
#ifndef CRATE_PATH_SYSCTL
#define CRATE_PATH_SYSCTL     "/sbin/sysctl"
#endif
#ifndef CRATE_PATH_KLDSTAT   // 1.1.170: crate doctor had the path written out
#define CRATE_PATH_KLDSTAT    "/sbin/kldstat"
#endif
#ifndef CRATE_PATH_DHCLIENT
#define CRATE_PATH_DHCLIENT   "/sbin/dhclient"
#endif
#ifndef CRATE_PATH_SHA256
#define CRATE_PATH_SHA256     "/sbin/sha256"     // 1.1.77: import / export checksums
#endif

// --- FreeBSD base system: /bin ---

#ifndef CRATE_PATH_SH
#define CRATE_PATH_SH         "/bin/sh"
#endif
#ifndef CRATE_PATH_CP
#define CRATE_PATH_CP         "/bin/cp"         // 1.1.71: etc/keep directories
#endif
#ifndef CRATE_PATH_CHMOD
#define CRATE_PATH_CHMOD      "/bin/chmod"      // 1.1.75: crontab mode, inside the jail
#endif

// --- FreeBSD base system: /usr/bin ---

#ifndef CRATE_PATH_ENV
#define CRATE_PATH_ENV        "/usr/bin/env"
#endif
#ifndef CRATE_PATH_XZ
#define CRATE_PATH_XZ         "/usr/bin/xz"
#endif
#ifndef CRATE_PATH_TAR
#define CRATE_PATH_TAR        "/usr/bin/tar"
#endif
#ifndef CRATE_PATH_NETSTAT
#define CRATE_PATH_NETSTAT    "/usr/bin/netstat"
#endif
#ifndef CRATE_PATH_GREP
#define CRATE_PATH_GREP       "/usr/bin/grep"
#endif
#ifndef CRATE_PATH_SED
#define CRATE_PATH_SED        "/usr/bin/sed"
#endif
#ifndef CRATE_PATH_RCTL
#define CRATE_PATH_RCTL       "/usr/bin/rctl"
#endif
#ifndef CRATE_PATH_FETCH
#define CRATE_PATH_FETCH      "/usr/bin/fetch"
#endif
#ifndef CRATE_PATH_ID
#define CRATE_PATH_ID         "/usr/bin/id"
#endif
#ifndef CRATE_PATH_CPUSET
#define CRATE_PATH_CPUSET     "/usr/bin/cpuset"
#endif
#ifndef CRATE_PATH_TRUSS
#define CRATE_PATH_TRUSS      "/usr/bin/truss"   // 1.1.60: crate profile-from-trace
#endif

// --- FreeBSD base system: /usr/sbin ---

#ifndef CRATE_PATH_UGIDFW
#define CRATE_PATH_UGIDFW     "/usr/sbin/ugidfw"
#endif
#ifndef CRATE_PATH_JEXEC
#define CRATE_PATH_JEXEC      "/usr/sbin/jexec"
#endif
#ifndef CRATE_PATH_MOUNT
#define CRATE_PATH_MOUNT      "/sbin/mount"   // 1.1.81: crate audit reads the host's mount table
#endif
#ifndef CRATE_PATH_JLS
#define CRATE_PATH_JLS        "/usr/sbin/jls"
#endif
#ifndef CRATE_PATH_JAIL
#define CRATE_PATH_JAIL       "/usr/sbin/jail"
#endif
#ifndef CRATE_PATH_CHROOT
#define CRATE_PATH_CHROOT     "/usr/sbin/chroot"
#endif
#ifndef CRATE_PATH_PW
#define CRATE_PATH_PW         "/usr/sbin/pw"
#endif
#ifndef CRATE_PATH_SERVICE
#define CRATE_PATH_SERVICE    "/usr/sbin/service"
#endif
#ifndef CRATE_PATH_NGCTL
#define CRATE_PATH_NGCTL      "/usr/sbin/ngctl"
#endif
#ifndef CRATE_PATH_RTSOL
#define CRATE_PATH_RTSOL      "/sbin/rtsol"   // 1.1.82: was /usr/sbin/rtsol — that is rtsold's directory; rtsol(8) is in /sbin
#endif
#ifndef CRATE_PATH_PKG
#define CRATE_PATH_PKG        "/usr/sbin/pkg"
#endif
#ifndef CRATE_PATH_PCICONF
#define CRATE_PATH_PCICONF    "/usr/sbin/pciconf"   // 1.1.118: options/gl (was "pciconf", which execv never finds)
#endif

// --- Ports/packages: /usr/local ---

#ifndef CRATE_PATH_XORG
#define CRATE_PATH_XORG       "/usr/local/bin/Xorg"
#endif
#ifndef CRATE_PATH_XEPHYR
#define CRATE_PATH_XEPHYR     "/usr/local/bin/Xephyr"
#endif
#ifndef CRATE_PATH_XVFB
#define CRATE_PATH_XVFB       "/usr/local/bin/Xvfb"
#endif
#ifndef CRATE_PATH_X11VNC
#define CRATE_PATH_X11VNC     "/usr/local/bin/x11vnc"
#endif
#ifndef CRATE_PATH_XDOTOOL
#define CRATE_PATH_XDOTOOL    "/usr/local/bin/xdotool"
#endif
#ifndef CRATE_PATH_XWD
#define CRATE_PATH_XWD        "/usr/local/bin/xwd"
#endif
#ifndef CRATE_PATH_XWDTOPNM
#define CRATE_PATH_XWDTOPNM   "/usr/local/bin/xwdtopnm"
#endif
#ifndef CRATE_PATH_PNMTOPNG
#define CRATE_PATH_PNMTOPNG   "/usr/local/bin/pnmtopng"
#endif
#ifndef CRATE_PATH_WEBSOCKIFY
#define CRATE_PATH_WEBSOCKIFY "/usr/local/bin/websockify"
#endif
#ifndef CRATE_PATH_WAYVNC
#define CRATE_PATH_WAYVNC     "/usr/local/bin/wayvnc"
#endif
#ifndef CRATE_PATH_SOCAT
#define CRATE_PATH_SOCAT      "/usr/local/bin/socat"
#endif
#ifndef CRATE_PATH_UNBOUND
#define CRATE_PATH_UNBOUND    "/usr/local/sbin/unbound"
#endif
#ifndef CRATE_PATH_CRATE
#define CRATE_PATH_CRATE      "/usr/local/bin/crate"
#endif
