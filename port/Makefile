PORTNAME=	crate
DISTVERSIONPREFIX=	v
PORTVERSION=	1.1.129
CATEGORIES=	sysutils

MAINTAINER=	admin@support.od.ua
COMMENT=	FreeBSD container manager using jails, ZFS, and VNET
WWW=		https://github.com/click0/crate

LICENSE=	BSD3CLAUSE
LICENSE_FILE=	${WRKSRC}/LICENSE

# 1.1.52: rang is a header-only build dependency the port never listed.
BUILD_DEPENDS=	rang>0:devel/rang
LIB_DEPENDS=	libyaml-cpp.so:devel/yaml-cpp
# 1.1.117: `make test` links the unit tests with -latf-c++ (devel/atf:
# the ATF libraries of the base system are private) and runs them with
# kyua(1), which the base system has.
TEST_DEPENDS=	atf>0:devel/atf

# 1.1.117: the Makefile is GNU make's.
USES=		compiler:c++17-lang gmake pkgconfig
USE_GITHUB=	yes
GH_ACCOUNT=	click0

# 1.1.117: CXX, CXXFLAGS and LDFLAGS reach the build through MAKE_ENV,
# as the ports framework passes them. On the command line (MAKE_ARGS)
# they replaced the Makefile's own `CXXFLAGS +=` — -std=c++17, -Ilib,
# yaml-cpp's flags — instead of being added to.
MAKE_ARGS=	PREFIX=${PREFIX}

ALL_TARGET=	crate
INSTALL_TARGET=	install
TEST_TARGET=	test

OPTIONS_SUB=	yes

# --- OPTIONS ---

# 1.1.117: no ZFS, IFCONFIG and PFCTL options (HAVE_LIBZFS,
# HAVE_LIBIFCONFIG, HAVE_LIBPFCTL) — they were on by default and none of
# them can build against an installed system: libifconfig and libpfctl are
# INTERNALLIB in the base system (14.x, 15.x, main: no header, no
# library installed), and /usr/include/libzfs.h includes libshare.h,
# which is not installed either. crate drives zfs(8), ifconfig(8) and
# pfctl(8) instead, as every CI and release build does.
OPTIONS_DEFINE=		DAEMON SNMPD HUB EXAMPLES COMPLETIONS \
			CAPSICUM LIBVIRT X11 VNCSERVER LIBSEAT

# 1.1.117: LIBVIRT is off by default — nothing calls the libvirt code yet
# (TODO §10), and it pulled devel/libvirt into every build.
OPTIONS_DEFAULT=	DAEMON SNMPD EXAMPLES CAPSICUM X11 LIBSEAT

DAEMON_DESC=		Container lifecycle daemon (crated)
SNMPD_DESC=		SNMP monitoring agent (crate-snmpd)
HUB_DESC=		Multi-node aggregator and web dashboard (crate-hub)
EXAMPLES_DESC=		Example container specifications
COMPLETIONS_DESC=	Bash/ZSH shell completions
CAPSICUM_DESC=		Capsicum sandbox support (libcasper)
LIBVIRT_DESC=		Virtual machine support (libvirt)
X11_DESC=		X11 display forwarding
VNCSERVER_DESC=		Embedded VNC server
LIBSEAT_DESC=		DRM/GPU session management

# --- Option implementations ---

# 1.1.117: the programs and their install targets through the options
# framework (OPT_ALL_TARGET / OPT_INSTALL_TARGET). The do-build /
# do-install targets used before tested ${PORT_OPTIONS} without
# bsd.port.options.mk, which make(1) refuses: "Variable PORT_OPTIONS is
# undefined", before anything was built.
DAEMON_ALL_TARGET=		crated
DAEMON_INSTALL_TARGET=		install-daemon
SNMPD_ALL_TARGET=		crate-snmpd
SNMPD_INSTALL_TARGET=		install-snmpd
HUB_ALL_TARGET=			crate-hub
HUB_INSTALL_TARGET=		install-hub
EXAMPLES_INSTALL_TARGET=	install-examples
COMPLETIONS_INSTALL_TARGET=	install-completions

# CAPSICUM — base system libraries (libcasper, cap_dns, cap_syslog)
CAPSICUM_MAKE_ARGS=	HAVE_CAPSICUM=1

LIBVIRT_LIB_DEPENDS=	libvirt.so:devel/libvirt
LIBVIRT_MAKE_ARGS=	WITH_LIBVIRT=1

X11_USES=		xorg
X11_USE=		XORG=x11,xrandr,xext
X11_MAKE_ARGS=		WITH_X11=1

VNCSERVER_LIB_DEPENDS=	libvncserver.so:net/libvncserver
VNCSERVER_MAKE_ARGS=	WITH_LIBVNCSERVER=1

LIBSEAT_LIB_DEPENDS=	libseat.so:sysutils/seatd
LIBSEAT_MAKE_ARGS=	WITH_LIBSEAT=1

# cpp-httplib is header-only: a build dependency for crated and crate-hub.
DAEMON_USES=		ssl
DAEMON_BUILD_DEPENDS=	cpp-httplib>0:www/cpp-httplib

HUB_USES=		ssl
HUB_BUILD_DEPENDS=	cpp-httplib>0:www/cpp-httplib
HUB_LIB_DEPENDS=	libsqlite3.so:databases/sqlite3

.include <bsd.port.mk>
