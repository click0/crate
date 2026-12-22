// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "run_gui.h"
#include "run_gui_pure.h"
#include "compositor_pure.h"
#include "spec.h"
#include "gui_registry.h"
#include "jail_query.h"      // 1.1.42: JailExec::spawnInJail for compositor/wayvnc
#include "pathnames.h"
#include "util.h"
#include "x11_ops.h"
#include "vnc_server.h"
#include "err.h"
#include "fs_beneath.h"      // 1.1.76: writes into the tree never follow its symlinks
#include "run_pure.h"        // 1.1.78: jailXnamePidSuffix
#include "dir_lock.h"        // 1.1.151
#include "wayland_security_context.h"   // 1.1.78

#include <rang.hpp>

#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <errno.h>
#include <stdlib.h>          // 1.1.78: arc4random_buf

#include <fstream>
#include <iomanip>
#include <iostream>
#include <list>
#include <sstream>
#include <string>

#define ERR(msg...) ERR2("gui", msg)


// 1.1.48: private scratch file. The old fixed names under /tmp
// (/tmp/crate-vncpw-<N>, crate-xorg-<N>.conf, crate-clipboard-<name>.sh)
// could be pre-created by any local user: Util::Fs::writeFile is
// O_NOFOLLOW|O_TRUNC, so a symlink was blocked, but an attacker-owned
// 0666 regular file was truncated and written (the VNC password landed in
// their file), the Xorg conf could be rewritten between write and exec,
// and a FIFO blocked open() forever. mkstemp() creates the file 0600 with
// an unpredictable name; the caller still unlinks it when done.
static std::string writePrivateScratch(const std::string &content, const char *prefix, mode_t mode) {
  std::string tmpl = std::string("/tmp/") + prefix + ".XXXXXX";
  std::vector<char> buf(tmpl.begin(), tmpl.end());
  buf.push_back('\0');
  int fd = ::mkstemp(buf.data());
  if (fd < 0) ERR("mkstemp " << tmpl << ": " << strerror(errno))
  if (::fchmod(fd, mode) != 0) { int e = errno; ::close(fd); ::unlink(buf.data()); ERR("fchmod: " << strerror(e)) }
  size_t off = 0;
  while (off < content.size()) {
    ssize_t n = ::write(fd, content.data() + off, content.size() - off);
    if (n < 0) { if (errno == EINTR) continue; int e = errno; ::close(fd); ::unlink(buf.data()); ERR("write scratch: " << strerror(e)) }
    off += (size_t)n;
  }
  ::close(fd);
  return std::string(buf.data());
}

namespace RunGui {

// 1.1.78: the MIT-MAGIC-COOKIE-1 of the X server this run starts
// (RunGuiPure::xauthorityEntry says why). `file` is a private 0600 host
// file in Xauthority format, given to the server (-auth) and to the
// clients crate starts; `cookie` are the 16 raw bytes for the in-process
// Xlib clients (X11Ops::useCookie).
struct OwnXCookie {
  std::string file;
  std::string cookie;
};
static OwnXCookie makeOwnXCookie(unsigned dispNum) {
  OwnXCookie c;
  c.cookie.resize(RunGuiPure::kXCookieSize);
  ::arc4random_buf(&c.cookie[0], c.cookie.size());
  c.file = writePrivateScratch(RunGuiPure::xauthorityEntry(dispNum, c.cookie), "crate-xauth", 0600);
  return c;
}

// Check if a required external tool exists, abort with helpful message if not
static void requireTool(const char *path, const char *pkgHint) {
  struct stat st;
  if (::stat(path, &st) != 0)
    ERR("required tool not found: " << path << " (install: pkg install " << pkgHint << ")")
}

// 1.1.35: make sure a nullfs mount TARGET inside the jail is an empty
// regular file we own — create it O_EXCL, or accept an existing plain
// file, and refuse anything else. The jail's /tmp persists across runs
// and belongs to the jail's processes, so a compromised jail could
// leave a symlink at "/tmp/wayland/pipewire-0" (-> /etc/master.passwd
// or any host path); the previous `fileExists() ? skip : touch` then
// skipped the touch and crated, as root, mounted the host socket over
// whatever the link pointed at. lstat() so the link itself is seen,
// S_ISREG so sockets/dirs/fifos are refused too.
// 1.1.77: FsBeneath::touch — lstat saw a link at the target itself, but a
// symlinked directory on the way (/tmp/wayland -> /etc) was followed.
static void ensureMountTargetFile(const std::string &jailPath, const std::string &rel) {
  FsBeneath::touch(jailPath, rel, 0600);
}

// Wait for X socket /tmp/.X11-unix/X<N> to appear, with timeout
static bool waitForXSocket(unsigned displayNum, unsigned timeoutMs = 5000) {
  auto socketPath = STR("/tmp/.X11-unix/X" << displayNum);
  unsigned elapsed = 0;
  unsigned step = 50000; // 50ms
  while (elapsed < timeoutMs * 1000) {
    struct stat st;
    if (::stat(socketPath.c_str(), &st) == 0)
      return true;
    ::usleep(step);
    elapsed += step;
  }
  return false;
}

// Check if a TCP port is available (not in use)
static bool isPortAvailable(unsigned port) {
  int sock = ::socket(AF_INET, SOCK_STREAM, 0);
  if (sock < 0)
    return false;
  int one = 1;
  ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int result = ::bind(sock, (struct sockaddr*)&addr, sizeof(addr));
  ::close(sock);
  return result == 0;
}

// 1.1.79: the same question for IPv6 loopback — asked when gui/vnc_bind6
// puts a second listener on the port. A host without IPv6 says "free":
// the listener then fails by itself and the IPv4 one is not held back.
static bool isPortAvailable6(unsigned port) {
  int sock = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (sock < 0)
    return true;
  int one = 1;
  ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  ::setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
  struct sockaddr_in6 addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons(port);
  addr.sin6_addr = in6addr_loopback;
  int result = ::bind(sock, (struct sockaddr*)&addr, sizeof(addr));
  const int e = errno;
  ::close(sock);
  return result == 0 || e != EADDRINUSE;
}

// Find an available VNC port starting from preferred
// 1.1.79: alsoV6 — free on IPv6 too (gui/vnc_bind6)
static unsigned findAvailablePort(unsigned preferred, bool alsoV6 = false) {
  for (unsigned p = preferred; p < preferred + 100; p++)
    if (isPortAvailable(p) && (!alsoV6 || isPortAvailable6(p)))
      return p;
  return preferred; // fall back, let x11vnc report the error
}

// 1.1.79: gui/vnc_bind6, validated ("" — no IPv6 listener)
static std::string resolvedVncBind6(const Spec &spec) {
  std::string out, err;
  if (!RunGuiPure::resolveVncBind6(spec.guiOptions ? spec.guiOptions->vncBind6 : std::string(), out, err))
    ERR(err)
  return out;
}

// 1.1.79: what `x11vnc -help` prints (it lists libvncserver's options
// too; RunGuiPure::x11vncKnowsRfbPortV6 reads it). "" when it could not
// be run. The exit status is not looked at: -help exits 1.
static std::string x11vncHelpText() {
  int fds[2];
  if (::pipe2(fds, O_CLOEXEC) != 0)
    return "";
  pid_t pid = ::fork();
  if (pid == -1) {
    ::close(fds[0]);
    ::close(fds[1]);
    return "";
  }
  if (pid == 0) {
    ::dup2(fds[1], STDOUT_FILENO);
    ::dup2(fds[1], STDERR_FILENO);
    ::execl(CRATE_PATH_X11VNC, "x11vnc", "-help", nullptr);
    ::_exit(127);
  }
  ::close(fds[1]);
  std::string text;
  char buf[8192];
  ssize_t n;
  while ((n = ::read(fds[0], buf, sizeof(buf))) > 0 || (n < 0 && errno == EINTR)) {
    if (n > 0 && text.size() < 4 * 1024 * 1024)
      text.append(buf, (size_t)n);
  }
  ::close(fds[0]);
  int status;
  while (::waitpid(pid, &status, 0) == -1 && errno == EINTR) {}
  if (WIFEXITED(status) && WEXITSTATUS(status) == 127)
    return "";
  return text;
}

// Determine effective GUI mode from spec.
// Priority: gui.mode > x11.mode > auto-detect.
//
// 0.8.18: `gui: auto` resolution lives in RunGuiPure::resolveAutoMode.
//   DISPLAY or WAYLAND_DISPLAY set -> "shared" (was "nested" pre-0.8.18)
//   hasGpu                         -> "gpu"
//   else                           -> "headless"
// The shared path picks up XAUTHORITY copy + Wayland mount further
// down (see setupX11). Operators who want Xephyr (the pre-0.8.18
// 'auto' behaviour) write `gui: nested` explicitly.
static std::string resolveGuiMode(const Spec &spec) {
  if (spec.guiOptions) {
    if (spec.guiOptions->mode == "auto") {
      struct stat st;
      bool hasGpu = (::stat("/dev/dri/card0", &st) == 0) ||
                    (::stat("/dev/nvidia0", &st) == 0);
      bool displaySet  = (::getenv("DISPLAY")         != nullptr);
      bool waylandSet  = (::getenv("WAYLAND_DISPLAY") != nullptr);
      return RunGuiPure::resolveAutoMode(displaySet, waylandSet, hasGpu);
    }
    // 0.8.46: explicit `gui.mode: wayland` routes through the
    // shared block (which already does Wayland + PipeWire
    // binding), with the X11 binding step skipped via the
    // isWaylandFlow flag below. Returning "shared" here is the
    // signal; isWaylandFlow inside setupX11 differentiates
    // between auto-with-Wayland vs. wayland-only.
    if (spec.guiOptions->mode == "wayland")
      return "shared";
    return spec.guiOptions->mode;
  }
  if (spec.x11Options)
    return spec.x11Options->mode;
  return "shared";
}

// resolveResolution moved to lib/run_gui_pure.cpp.
static inline std::string resolveResolution(const Spec &spec) {
  return RunGuiPure::resolveResolution(spec);
}

// computeCvtModeline + CvtModeline moved to lib/run_gui_pure.cpp.
using CvtModeline = RunGuiPure::CvtModeline;
static inline CvtModeline computeCvtModeline(unsigned w, unsigned h, double refresh = 60.0) {
  return RunGuiPure::computeCvtModeline(w, h, refresh);
}

// Generate xorg.conf for headless GPU mode
// generateGpuXorgConf moved to lib/run_gui_pure.cpp.
static inline std::string generateGpuXorgConf(unsigned displayNum,
                                              const std::string &resolution,
                                              const std::string &gpuDriver,
                                              const std::string &gpuDevice) {
  return RunGuiPure::generateGpuXorgConf(displayNum, resolution, gpuDriver, gpuDevice);
}

// Start x11vnc for a given display, return cleanup callback and set vncPort
static RunAtEnd startVnc(unsigned displayNum, unsigned &vncPort,
                         const OwnXCookie &xCookie,
                         const Spec &spec, bool logProgress) {
  // 0.8.22: opt-in embedded VNC via libvncserver — drops the
  // x11vnc package dependency. Falls back to x11vnc with a
  // warning if the binary wasn't built with WITH_LIBVNCSERVER.
  bool wantNative = spec.guiOptions && spec.guiOptions->vncNative;
  // 1.1.79: the IPv6 address to listen on as well, "" for none
  const std::string vncBind6 = resolvedVncBind6(spec);
  if (RunGuiPure::vncBind6IsPublic(vncBind6))
    std::cerr << rang::fg::yellow << "gui: VNC bound to [" << vncBind6
              << "] — the VNC stream is reachable beyond loopback; prefer ::1 + an SSH "
                 "tunnel, or set gui/vnc_password"
              << rang::style::reset << std::endl;
  if (wantNative && !VncServer::available()) {
    std::cerr << rang::fg::yellow
              << "gui.vnc_native: true but crate was built without "
                 "WITH_LIBVNCSERVER — falling back to fork+exec x11vnc"
              << rang::style::reset << std::endl;
    wantNative = false;
  }
  if (wantNative) {
    unsigned port = 5900 + displayNum;
    if (spec.guiOptions && spec.guiOptions->vncPort != 0)
      port = spec.guiOptions->vncPort;
    port = findAvailablePort(port, !vncBind6.empty());
    auto password = (spec.guiOptions ? spec.guiOptions->vncPassword : std::string());
    std::string nativeBind, nativeBindErr;
    if (!CompositorPure::resolveVncBind(spec.guiOptions ? spec.guiOptions->vncBind : std::string(),
                                        nativeBind, nativeBindErr))
      ERR("gui.vnc_bind: " << nativeBindErr)
    X11Ops::useCookie(xCookie.cookie);   // 1.1.78: the server wants its cookie
    // 1.1.48: loopback by default; 1.1.79: IPv6 only on gui/vnc_bind6
    unsigned actual = VncServer::start(displayNum, port, password, nativeBind, vncBind6);
    if (actual == 0) {
      std::cerr << rang::fg::yellow
                << "gui.vnc_native: VncServer::start() returned 0 — "
                   "falling back to fork+exec x11vnc"
                << rang::style::reset << std::endl;
    } else {
      vncPort = actual;
      if (logProgress)
        std::cerr << rang::fg::gray << "started embedded VNC on display :"
                  << displayNum << " port " << actual << rang::style::reset << std::endl;
      return RunAtEnd([logProgress]() {
        if (logProgress)
          std::cerr << rang::fg::gray << "stopping embedded VNC server"
                    << rang::style::reset << std::endl;
        VncServer::stop();
      });
    }
  }

  requireTool(CRATE_PATH_X11VNC, "x11vnc");

  unsigned port = 5900 + displayNum;
  if (spec.guiOptions && spec.guiOptions->vncPort != 0)
    port = spec.guiOptions->vncPort;

  // Find an available port
  port = findAvailablePort(port, !vncBind6.empty());

  auto dispStr = STR(":" << displayNum);
  // 1.1.48: bind to loopback unless gui.vnc_bind says otherwise — x11vnc
  // listened on every interface with no password by default, while the
  // compositor path already defaulted to 127.0.0.1.
  std::string vncBind, vncBindErr;
  if (!CompositorPure::resolveVncBind(spec.guiOptions ? spec.guiOptions->vncBind : std::string(),
                                      vncBind, vncBindErr))
    ERR("gui.vnc_bind: " << vncBindErr)
  if (CompositorPure::vncBindIsPublic(vncBind))
    std::cerr << rang::fg::yellow << "gui: x11vnc bound to " << vncBind
              << " — the VNC stream is reachable beyond loopback; prefer the default "
                 "(127.0.0.1) + an SSH tunnel, or set gui/vnc_password"
              << rang::style::reset << std::endl;
  std::vector<std::string> vncArgs = {
    CRATE_PATH_X11VNC,
    "-display", dispStr,
    "-auth", xCookie.file,               // 1.1.78
    "-rfbport", std::to_string(port),
  };
  // 1.1.79: `-listen <IPv4>` alone left two IPv6 listeners on every
  // interface — x11vnc's own on [::]:<port> and libvncserver's on
  // [::]:5900 (RunGuiPure::x11vncListenArgs). IPv6 is now served on
  // gui/vnc_bind6 or not at all.
  for (const auto &a : RunGuiPure::x11vncListenArgs(
         vncBind, vncBind6, RunGuiPure::x11vncKnowsRfbPortV6(x11vncHelpText())))
    vncArgs.push_back(a);
  vncArgs.push_back("-shared");
  vncArgs.push_back("-forever");
  vncArgs.push_back("-nopw");

  // Add password if configured (use -passwdfile to avoid leaking password in ps output)
  std::string passwdFile;
  if (spec.guiOptions && !spec.guiOptions->vncPassword.empty()) {
    vncArgs.pop_back(); // remove -nopw
    passwdFile = writePrivateScratch(spec.guiOptions->vncPassword, "crate-vncpw", 0600);   // 1.1.48
    vncArgs.push_back("-passwdfile");
    vncArgs.push_back(passwdFile);
  }

  if (logProgress)
    std::cerr << rang::fg::gray << "starting x11vnc on display " << dispStr
              << " port " << port << rang::style::reset << std::endl;

  pid_t vncPid = ::fork();
  if (vncPid == 0) {
    int devnull = ::open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
      ::dup2(devnull, STDOUT_FILENO);
      ::dup2(devnull, STDERR_FILENO);
      ::close(devnull);
    }
    std::vector<const char*> argv;
    for (auto &a : vncArgs)
      argv.push_back(a.c_str());
    argv.push_back(nullptr);
    ::execv(CRATE_PATH_X11VNC, const_cast<char* const*>(argv.data()));
    ::_exit(127);
  }
  if (vncPid == -1)
    ERR("failed to fork x11vnc: " << strerror(errno))

  vncPort = port;
  return RunAtEnd([vncPid, logProgress, passwdFile]() {
    if (logProgress)
      std::cerr << rang::fg::gray << "killing x11vnc pid=" << vncPid << rang::style::reset << std::endl;
    ::kill(vncPid, SIGTERM);
    int status;
    ::waitpid(vncPid, &status, 0);
    if (!passwdFile.empty())
      Util::Fs::unlink(passwdFile);
  });
}

// Start websockify for noVNC, sets actualWsPort to the allocated port
// 1.1.78: `bind` — websockify listens on gui/vnc_bind (loopback by
// default) like the VNC server it fronts; it had no listen address and
// served the stream on every interface (RunGuiPure::websockifyListenArg).
// 1.1.79: `bind6` — gui/vnc_bind6: a second websockify on that IPv6
// address and the same port (websockify takes one listen address). Both
// connect to the VNC server over IPv4.
static RunAtEnd startWebsockify(unsigned vncPort, unsigned &actualWsPort,
                                const std::string &bind, const std::string &bind6,
                                bool logProgress) {
  requireTool(CRATE_PATH_WEBSOCKIFY, "py312-websockify (the pyNN- of the default Python: pkg search websockify)");

  unsigned wsPort = vncPort + 100; // e.g. 5910 -> 6010
  wsPort = findAvailablePort(wsPort, !bind6.empty());
  actualWsPort = wsPort;
  const auto target = RunGuiPure::websockifyTargetArg(bind, vncPort);
  std::vector<std::string> listens = {RunGuiPure::websockifyListenArg(bind, wsPort)};
  if (!bind6.empty())
    listens.push_back(RunGuiPure::websockifyListenArg(bind6, wsPort));

  // Detect noVNC web directory
  // 1.1.80: the first candidate that holds vnc.html. The www/novnc
  // package installs /usr/local/libexec/novnc, which was not looked at:
  // websockify ran without --web and answered the noVNC page with 405.
  std::string webDir;
  for (const auto &dir : RunGuiPure::novncWebDirCandidates()) {
    struct stat st;
    if (::stat((dir + "/vnc.html").c_str(), &st) == 0) {
      webDir = dir;
      break;
    }
  }
  if (webDir.empty())
    std::cerr << rang::fg::yellow << "gui: no noVNC files found (pkg install novnc) — "
                 "websockify will proxy VNC but serve no vnc.html" << rang::style::reset << std::endl;

  auto killAll = [logProgress](const std::vector<pid_t> &pids) {
    for (pid_t wsPid : pids) {
      if (logProgress)
        std::cerr << rang::fg::gray << "killing websockify pid=" << wsPid << rang::style::reset << std::endl;
      ::kill(wsPid, SIGTERM);
      int status;
      ::waitpid(wsPid, &status, 0);
    }
  };

  std::vector<pid_t> wsPids;
  for (const auto &listen : listens) {
    if (logProgress) {
      std::cerr << rang::fg::gray << "starting websockify on " << listen
                << " -> " << target;
      if (!webDir.empty())
        std::cerr << " (web: " << webDir << ")";
      std::cerr << rang::style::reset << std::endl;
    }

    pid_t wsPid = ::fork();
    if (wsPid == 0) {
      int devnull = ::open("/dev/null", O_WRONLY);
      if (devnull >= 0) {
        ::dup2(devnull, STDOUT_FILENO);
        ::dup2(devnull, STDERR_FILENO);
        ::close(devnull);
      }
      if (!webDir.empty()) {
        auto webArg = STR("--web=" << webDir);
        ::execl(CRATE_PATH_WEBSOCKIFY, "websockify",
                webArg.c_str(),
                listen.c_str(), target.c_str(),
                nullptr);
      } else {
        ::execl(CRATE_PATH_WEBSOCKIFY, "websockify",
                listen.c_str(), target.c_str(),
                nullptr);
      }
      ::_exit(127);
    }
    if (wsPid == -1) {
      const int e = errno;
      killAll(wsPids);
      ERR("failed to fork websockify: " << strerror(e))
    }
    wsPids.push_back(wsPid);
  }

  return RunAtEnd([wsPids, killAll]() { killAll(wsPids); });
}

// 1.1.151: a directory this run made on the host for sockets is flocked
// until the process ends, however it ends: `crate clean` takes the ones
// of a killed run, which nobody locks and no mount shows. Not worth
// failing the run for.
static void holdSocketDir(const std::string &dir) {
  static std::list<DirLock::Guard> held;
  try {
    held.emplace_back();
    held.back().acquire(dir);
  } catch (const std::exception &e) {
    held.pop_back();
    WARN(dir << " is not locked against `crate clean`: " << e.what())
  }
}

// 1.1.74: a private host directory holding a hard link to the socket of
// the X server this run started, and nothing else; the jail's
// /tmp/.X11-unix is mounted from it (RunGuiPure::ownXSocketDirTemplate
// says why). The link is checked to be a socket owned by us (Xephyr,
// Xvfb) or root (an Xorg wrapper): another user who planted X<N> before
// our server could bind it is not handed to the jail. Throws rather
// than fall back to the host's whole /tmp/.X11-unix.
// 1.1.78: also for the shared mode's host display (hostDisplay): the
// socket is then whoever's the operator's DISPLAY names, so only "is a
// socket" is checked.
static std::string makeOwnXSocketDir(unsigned dispNum, bool hostDisplay = false) {
  const auto name = RunGuiPure::xSocketName(dispNum);
  const auto sock = STR("/tmp/.X11-unix/" << name);
  std::string dir = hostDisplay ? RunGuiPure::hostXSocketDirTemplate()
                                : RunGuiPure::ownXSocketDirTemplate();
  if (::mkdtemp(&dir[0]) == nullptr)
    ERR2("x11", "could not create a directory for the jail's X socket in /tmp/.X11-unix: " << strerror(errno))
  holdSocketDir(dir);
  const auto link = STR(dir << "/" << name);
  if (::linkat(AT_FDCWD, sock.c_str(), AT_FDCWD, link.c_str(), 0) != 0) {
    const int e = errno;
    ::rmdir(dir.c_str());
    ERR2("x11", "could not link the X socket " << sock << " for the jail: " << strerror(e)
         << (e == EPERM ? " (security.bsd.hardlink_check_uid, and the server runs as another user?)" : ""))
  }
  struct stat st;
  if (::lstat(link.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode) ||
      (!hostDisplay && st.st_uid != ::geteuid() && st.st_uid != 0)) {
    ::unlink(link.c_str());
    ::rmdir(dir.c_str());
    if (hostDisplay)
      ERR2("x11", sock << " is not a socket")
    ERR2("x11", sock << " is not the socket of the X server crate started"
         " (not a socket, or owned by another user)")
  }
  if (::chmod(dir.c_str(), 0755) != 0) {
    const int e = errno;
    ::unlink(link.c_str());
    ::rmdir(dir.c_str());
    ERR2("x11", "chmod " << dir << ": " << strerror(e))
  }
  return dir;
}

// 1.1.80: the host sockets of the operator's session in the jail's
// XDG_RUNTIME_DIR (RunGuiPure::waylandRawDirTemplate says why a
// directory and a symlink instead of a mount of the socket itself).
//
// XDG_RUNTIME_DIR must be the operator's alone (0700, as the XDG spec
// has it): the directories below get 0711 so the jail's user can reach
// the socket through the mount, and the directory above is then what
// keeps other users of the host away.
static void requirePrivateRuntimeDir(const std::string &xdgRuntimeDir) {
  struct stat st;
  if (::stat(xdgRuntimeDir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
    ERR("XDG_RUNTIME_DIR " << xdgRuntimeDir << " is not a directory")
  if ((st.st_mode & 077) != 0)
    ERR("XDG_RUNTIME_DIR " << xdgRuntimeDir << " is accessible to other users (it must be mode "
        "0700) — its sockets are not handed to a jail")
}

// A new private directory for hard links to host sockets.
static std::string makeHostSocketDir(const std::string &dirTemplate) {
  std::string dir = dirTemplate;
  if (::mkdtemp(&dir[0]) == nullptr)
    ERR("mkdtemp " << dirTemplate << ": " << strerror(errno))
  holdSocketDir(dir);
  if (::chmod(dir.c_str(), 0711) != 0) {
    const int e = errno;
    ::rmdir(dir.c_str());
    ERR("chmod " << dir << ": " << strerror(e))
  }
  return dir;
}

// <dir>/<leaf> becomes a hard link to hostSock, which must be a socket.
static void linkHostSocket(const std::string &hostSock, const std::string &dir, const std::string &leaf) {
  const auto link = dir + "/" + leaf;
  if (::linkat(AT_FDCWD, hostSock.c_str(), AT_FDCWD, link.c_str(), 0) != 0) {
    const int e = errno;
    ERR("could not link " << hostSock << " for the jail: " << strerror(e)
        << (e == EPERM ? " (security.bsd.hardlink_check_uid, and the socket is another user's?)" : ""))
  }
  struct stat st;
  if (::lstat(link.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode)) {
    ::unlink(link.c_str());
    ERR(hostSock << " is not a socket")
  }
}

// The symlink <jail>/tmp/wayland/<rel> -> into the mounted directory,
// made beneath the jail's root; whatever an earlier run left at that
// name (the jail's /tmp may persist) is replaced.
static void jailSocketSymlink(const std::string &jailPath, const std::string &rel,
                              const std::string &mountName) {
  const std::string full = "/tmp/wayland/" + rel;
  const auto slash = full.rfind('/');
  const std::string dirRel = full.substr(0, slash), name = full.substr(slash + 1);
  FsBeneath::mkdirs(jailPath, "/tmp/wayland", 0700);
  // a sub-directory ("pulse") is the jail user's to pass through: the
  // runtime directory above is what is private
  if (dirRel != "/tmp/wayland")
    FsBeneath::mkdirs(jailPath, dirRel, 0755);
  const int dfd = FsBeneath::openDirectory(jailPath, dirRel);
  const auto target = RunGuiPure::jailSocketLinkTarget(mountName, rel);
  ::unlinkat(dfd, name.c_str(), 0);
  if (::symlinkat(target.c_str(), dfd, name.c_str()) != 0) {
    const int e = errno;
    ::close(dfd);
    ERR("symlink " << full << " in the jail: " << strerror(e))
  }
  ::close(dfd);
}

// Common helper: start VNC + websockify, register entry, return cleanup
// 1.1.78: xCookie — the server's cookie; removeXCookie unlinks its host
// file and is run by the returned cleanup (or, when this throws, by its
// own destructor).
static RunAtEnd setupVncAndRegister(unsigned dispNum, pid_t xServerPid,
                                     const OwnXCookie &xCookie, RunAtEnd &&removeXCookie,
                                     const std::string &mode,
                                     const std::string &jailXname,
                                     const std::string &jailPath,
                                     std::list<std::unique_ptr<Mount>> &mounts,
                                     std::function<void(const std::string&, const std::string&)> setJailEnv,
                                     const Spec &spec, bool logProgress) {
  auto J = [&jailPath](auto subdir) { return STR(jailPath << subdir); };
  auto mount = [&mounts](Mount *m) {
    mounts.push_front(std::unique_ptr<Mount>(m));
    m->mount();
  };

  auto dispStr = STR(":" << dispNum);
  // 1.1.74: only this run's own X socket, read-only (connecting to a
  // socket is allowed on a read-only nullfs; creating entries is not).
  // This mounted the host's whole /tmp/.X11-unix: the host display and
  // every other run's X server were reachable from the jail.
  std::string ownXDir;
  try {
    if (!waitForXSocket(dispNum, 5000))
      ERR2("x11", "the X socket /tmp/.X11-unix/X" << dispNum << " did not appear within 5s")
    ownXDir = makeOwnXSocketDir(dispNum);
  } catch (...) {
    ::kill(xServerPid, SIGTERM);   // nothing owns the server yet
    int status;
    ::waitpid(xServerPid, &status, 0);
    throw;
  }
  const auto ownXLink = STR(ownXDir << "/" << RunGuiPure::xSocketName(dispNum));
  RunAtEnd removeOwnXDir([ownXDir, ownXLink]() {
    ::unlink(ownXLink.c_str());
    ::rmdir(ownXDir.c_str());
  });
  FsBeneath::mkdirs(jailPath, "/tmp/.X11-unix", 01777);   // 1.1.77
  mount(new Mount("nullfs", J("/tmp/.X11-unix"), ownXDir, MNT_RDONLY | MNT_IGNORE));
  setJailEnv("DISPLAY", dispStr);

  unsigned vncPort = 0;
  unsigned wsPort = 0;
  RunAtEnd vncCleanup;
  RunAtEnd wsCleanup;
  bool wantVnc = spec.guiOptions && spec.guiOptions->vnc;
  bool wantNoVnc = spec.guiOptions && spec.guiOptions->novnc;

  if (wantVnc) {
    // Wait for X socket to appear before starting VNC
    if (!waitForXSocket(dispNum, 5000))
      WARN("X socket /tmp/.X11-unix/X" << dispNum << " not found after 5s, trying x11vnc anyway")
    vncCleanup = startVnc(dispNum, vncPort, xCookie, spec, logProgress);
  }
  if (wantNoVnc && vncPort != 0) {
    // Wait for x11vnc to bind its port (up to 2s) instead of fixed sleep
    for (int i = 0; i < 40; i++) {
      if (!isPortAvailable(vncPort))
        break; // port is now in use by x11vnc
      ::usleep(50000); // 50ms
    }
    // 1.1.78: on gui/vnc_bind, like the VNC server (validated by startVnc)
    std::string wsBind, wsBindErr;
    if (!CompositorPure::resolveVncBind(spec.guiOptions->vncBind, wsBind, wsBindErr))
      ERR("gui.vnc_bind: " << wsBindErr)
    if (CompositorPure::vncBindIsPublic(wsBind) && spec.guiOptions->vncPassword.empty())
      std::cerr << rang::fg::yellow << "gui: noVNC (websockify) bound to " << wsBind
                << " with no gui/vnc_password — anyone who reaches the port controls the "
                   "display" << rang::style::reset << std::endl;
    // 1.1.79: and on gui/vnc_bind6, when set
    const std::string wsBind6 = resolvedVncBind6(spec);
    if (RunGuiPure::vncBind6IsPublic(wsBind6) && spec.guiOptions->vncPassword.empty())
      std::cerr << rang::fg::yellow << "gui: noVNC (websockify) bound to [" << wsBind6
                << "] with no gui/vnc_password — anyone who reaches the port controls the "
                   "display" << rang::style::reset << std::endl;
    wsCleanup = startWebsockify(vncPort, wsPort, wsBind, wsBind6, logProgress);
  }

  // Register in GUI registry
  {
    auto regW = Ctx::GuiRegistry::lock();
    Ctx::GuiEntry entry;
    entry.ownerPid = ::getpid();
    entry.displayNum = dispNum;
    entry.xServerPid = xServerPid;
    entry.vncPort = vncPort;
    entry.wsPort = wsPort;
    entry.mode = mode;
    entry.jailName = jailXname;
    entry.jailPath = jailPath;   // 1.1.107: `crate gui <jid>`
    entry.xauthFile = xCookie.file;   // 1.1.78: for `crate gui screenshot`
    regW->registerEntry(entry);
    regW->unlock();
  }

  if (vncPort != 0) {
    std::cerr << rang::fg::cyan << "VNC available on port " << vncPort;
    if (wsPort != 0)
      std::cerr << ", noVNC on port " << wsPort;
    std::cerr << rang::style::reset << std::endl;
  }

  auto ownerPid = ::getpid();
  return RunAtEnd([xServerPid, ownerPid, logProgress, mode,
                   vncCleanup = std::make_shared<RunAtEnd>(std::move(vncCleanup)),
                   wsCleanup = std::make_shared<RunAtEnd>(std::move(wsCleanup)),
                   removeOwnXDir = std::make_shared<RunAtEnd>(std::move(removeOwnXDir)),
                   removeXCookie = std::make_shared<RunAtEnd>(std::move(removeXCookie))]() {
    // Unregister from GUI registry
    try {
      auto reg = Ctx::GuiRegistry::lock();
      reg->unregisterEntry(ownerPid);
      reg->unlock();
    } catch (...) {}

    wsCleanup->doNow();
    vncCleanup->doNow();

    if (logProgress)
      std::cerr << rang::fg::gray << "killing " << mode << " X server pid=" << xServerPid << rang::style::reset << std::endl;
    ::kill(xServerPid, SIGTERM);
    int status;
    ::waitpid(xServerPid, &status, 0);
    removeOwnXDir->doNow();
    removeXCookie->doNow();
  });
}

RunAtEnd setupX11(const Spec &spec, const std::string &jailPath,
                  const std::string &jailXname,
                  std::list<std::unique_ptr<Mount>> &mounts,
                  std::function<void(const std::string&, const std::string&)> setJailEnv,
                  bool logProgress, std::string *ownXCookieFile) {
  if (ownXCookieFile)
    ownXCookieFile->clear();
  if (!spec.optionExists("x11") && !spec.guiOptions)
    return RunAtEnd();

  auto J = [&jailPath](auto subdir) { return STR(jailPath << subdir); };
  auto mount = [&mounts](Mount *m) {
    mounts.push_front(std::unique_ptr<Mount>(m));
    m->mount();
  };

  auto guiMode = resolveGuiMode(spec);
  auto resolution = resolveResolution(spec);

  if (guiMode == "none") {
    if (logProgress)
      std::cerr << rang::fg::gray << "x11 option (mode=none): no X11 access" << rang::style::reset << std::endl;
    return RunAtEnd();
  }

  // gui.mode: compositor runs a Wayland compositor *inside* the jail,
  // which needs the jail to already exist (jid). That launch happens in
  // setupCompositor (called post-jail from lib/run.cpp); here in the
  // pre-jail X11 path there is nothing to do — and we must NOT fall
  // through to the shared block, which would bind the host X11 socket.
  if (guiMode == "compositor") {
    if (logProgress)
      std::cerr << rang::fg::gray
                << "gui.mode=compositor: deferred to post-jail setup (no X11 bind)"
                << rang::style::reset << std::endl;
    return RunAtEnd();
  }

  // GPU mode: Xorg with real GPU driver in headless configuration
  if (guiMode == "gpu") {
    requireTool(CRATE_PATH_XORG, "xorg-server");

    auto reg = Ctx::GuiRegistry::lock();
    unsigned dispNum = reg->allocateDisplay(::getpid());
    reg->unlock();

    auto dispStr = STR(":" << dispNum);
    // 1.1.78: Xorg had no -auth: every local client was let in
    const auto xCookie = makeOwnXCookie(dispNum);
    RunAtEnd removeXCookie([f = xCookie.file]() { ::unlink(f.c_str()); });
    if (ownXCookieFile) *ownXCookieFile = xCookie.file;

    // Determine GPU driver and device
    auto gpuDriver = (spec.guiOptions) ? spec.guiOptions->gpuDriver : std::string();
    auto gpuDevice = (spec.guiOptions) ? spec.guiOptions->gpuDevice : std::string();

    // Auto-detect GPU driver if not specified
    if (gpuDriver.empty()) {
      struct stat st;
      if (::stat("/dev/nvidia0", &st) == 0)
        gpuDriver = "nvidia";
      else if (::stat("/dev/dri/card0", &st) == 0)
        gpuDriver = "amdgpu"; // could also be intel, but amdgpu is more common on servers
      else
        gpuDriver = "dummy"; // fallback to dummy (no GPU acceleration)
    }

    // Generate temporary xorg.conf
    auto xorgConf = generateGpuXorgConf(dispNum, resolution, gpuDriver, gpuDevice);
    auto confPath = writePrivateScratch(xorgConf, "crate-xorg", 0600);   // 1.1.48: was a fixed /tmp name

    if (logProgress) {
      std::cerr << rang::fg::gray << "gpu mode: starting Xorg at " << resolution
                << " on display " << dispStr << " (driver: " << gpuDriver;
      if (!gpuDevice.empty())
        std::cerr << ", device: " << gpuDevice;
      std::cerr << ")" << rang::style::reset << std::endl;
    }

    pid_t xorgPid = ::fork();
    if (xorgPid == 0) {
      ::execl(CRATE_PATH_XORG, "Xorg", dispStr.c_str(),
              "-config", confPath.c_str(),
              "-auth", xCookie.file.c_str(),
              "-noreset", "-nolisten", "tcp",
              nullptr);
      ::_exit(127);
    }
    if (xorgPid == -1) {
      Util::Fs::unlink(confPath);
      ERR("failed to fork Xorg: " << strerror(errno))
    }

    // Wait for X socket — if it fails, retry with lower resolutions
    static const char *fallbackResolutions[] = {
      "1280x720", "1024x768", "800x600", nullptr
    };

    if (!waitForXSocket(dispNum, 10000)) {
      // Xorg failed at the requested resolution — try fallbacks
      ::kill(xorgPid, SIGTERM);
      int status;
      ::waitpid(xorgPid, &status, 0);

      bool started = false;
      for (auto *fb = fallbackResolutions; *fb; ++fb) {
        if (resolution == *fb) continue; // already tried

        if (logProgress)
          std::cerr << rang::fg::yellow << "warning: Xorg failed to start at " << resolution
                    << ", trying fallback " << *fb << rang::style::reset << std::endl;

        auto fbConf = generateGpuXorgConf(dispNum, *fb, gpuDriver, gpuDevice);
        Util::Fs::writeFile(fbConf, confPath);
        resolution = *fb;

        xorgPid = ::fork();
        if (xorgPid == 0) {
          ::execl(CRATE_PATH_XORG, "Xorg", dispStr.c_str(),
                  "-config", confPath.c_str(),
                  "-auth", xCookie.file.c_str(),
                  "-noreset", "-nolisten", "tcp",
                  nullptr);
          ::_exit(127);
        }
        if (xorgPid == -1) {
          Util::Fs::unlink(confPath);
          ERR("failed to fork Xorg: " << strerror(errno))
        }

        if (waitForXSocket(dispNum, 10000)) {
          started = true;
          break;
        }
        ::kill(xorgPid, SIGTERM);
        ::waitpid(xorgPid, &status, 0);
      }

      if (!started) {
        Util::Fs::unlink(confPath);
        ERR("Xorg failed to start on display " << dispStr
            << " at any resolution (check /var/log/Xorg." << dispNum << ".log)")
      }
    }

    // Check actual resolution vs requested and warn if different
#ifdef HAVE_X11
    unsigned actualW = 0, actualH = 0;
    X11Ops::useCookie(xCookie.cookie);   // 1.1.78
    if (X11Ops::getResolution(dispStr, actualW, actualH)) {
      auto reqXpos = resolution.find('x');
      if (reqXpos != std::string::npos) {
        try {
          unsigned reqW = Util::toUInt(resolution.substr(0, reqXpos));
          unsigned reqH = Util::toUInt(resolution.substr(reqXpos + 1));
          if (actualW != reqW || actualH != reqH) {
            std::cerr << rang::fg::yellow << "warning: GPU display is " << actualW << "x" << actualH
                      << " (requested " << resolution << ")" << rang::style::reset << std::endl;
          }
        } catch (const std::exception &e) {
          WARN("could not parse requested resolution '" << resolution << "': " << e.what())
        }
      }
    }
#endif

    auto cleanup = setupVncAndRegister(dispNum, xorgPid, xCookie, std::move(removeXCookie),
                                        "gpu", jailXname,
                                        jailPath, mounts, setJailEnv, spec, logProgress);
    // Wrap cleanup to also remove conf file
    return RunAtEnd([cleanup = std::make_shared<RunAtEnd>(std::move(cleanup)), confPath]() {
      cleanup->doNow();
      Util::Fs::unlink(confPath);
    });
  }

  // Headless mode: Xvfb (software rendering, no GPU)
  if (guiMode == "headless") {
    requireTool(CRATE_PATH_XVFB, "xorg-vfbserver");

    auto reg = Ctx::GuiRegistry::lock();
    unsigned dispNum = reg->allocateDisplay(::getpid());
    reg->unlock();

    auto dispStr = STR(":" << dispNum);
    auto screenSpec = STR(resolution << "x24");
    // 1.1.78: a cookie instead of `-ac` (no access control at all)
    const auto xCookie = makeOwnXCookie(dispNum);
    RunAtEnd removeXCookie([f = xCookie.file]() { ::unlink(f.c_str()); });
    if (ownXCookieFile) *ownXCookieFile = xCookie.file;

    if (logProgress)
      std::cerr << rang::fg::gray << "headless mode: starting Xvfb at " << resolution
                << " on display " << dispStr << rang::style::reset << std::endl;

    pid_t xvfbPid = ::fork();
    if (xvfbPid == 0) {
      ::execl(CRATE_PATH_XVFB, "Xvfb", dispStr.c_str(),
              "-screen", "0", screenSpec.c_str(),
              "-auth", xCookie.file.c_str(), "-nolisten", "tcp",
              nullptr);
      ::_exit(127);
    }
    if (xvfbPid == -1)
      ERR("failed to fork Xvfb: " << strerror(errno))

    // Wait for X socket instead of fixed sleep
    if (!waitForXSocket(dispNum, 5000)) {
      ::kill(xvfbPid, SIGTERM);
      int status;
      ::waitpid(xvfbPid, &status, 0);
      ERR("Xvfb failed to start within 5s on display " << dispStr)
    }

    return setupVncAndRegister(dispNum, xvfbPid, xCookie, std::move(removeXCookie),
                                "headless", jailXname,
                                jailPath, mounts, setJailEnv, spec, logProgress);
  }

  // Nested mode: Xephyr (requires host DISPLAY)
  if (guiMode == "nested") {
    requireTool(CRATE_PATH_XEPHYR, "xorg-server-Xephyr");

    auto *hostDisplay = ::getenv("DISPLAY");
    if (hostDisplay == nullptr)
      ERR("DISPLAY environment variable is not set (needed for Xephyr host connection)")

    auto reg = Ctx::GuiRegistry::lock();
    unsigned dispNum = reg->allocateDisplay(::getpid());
    reg->unlock();

    auto dispStr = STR(":" << dispNum);
    // 1.1.78: Xephyr had no -auth: every local client was let in
    const auto xCookie = makeOwnXCookie(dispNum);
    RunAtEnd removeXCookie([f = xCookie.file]() { ::unlink(f.c_str()); });
    if (ownXCookieFile) *ownXCookieFile = xCookie.file;
    if (logProgress)
      std::cerr << rang::fg::gray << "x11 nested mode: starting Xephyr at " << resolution
                << " on display " << dispStr << rang::style::reset << std::endl;

    pid_t xephyrPid = ::fork();
    if (xephyrPid == 0) {
      ::execl(CRATE_PATH_XEPHYR, "Xephyr", dispStr.c_str(),
              "-screen", resolution.c_str(),
              "-resizeable", "-no-host-grab",
              "-auth", xCookie.file.c_str(), "-nolisten", "tcp",
              nullptr);
      ::_exit(127);
    }
    if (xephyrPid == -1)
      ERR("failed to fork Xephyr: " << strerror(errno))

    if (!waitForXSocket(dispNum, 5000)) {
      ::kill(xephyrPid, SIGTERM);
      int status;
      ::waitpid(xephyrPid, &status, 0);
      ERR("Xephyr failed to start within 5s on display " << dispStr)
    }

    return setupVncAndRegister(dispNum, xephyrPid, xCookie, std::move(removeXCookie),
                                "nested", jailXname,
                                jailPath, mounts, setJailEnv, spec, logProgress);
  }

  // Shared mode (default): mount the host display/compositor socket into
  // the jail.
  bool isAutoFlow    = (spec.guiOptions && spec.guiOptions->mode == "auto");
  bool isWaylandFlow = (spec.guiOptions && spec.guiOptions->mode == "wayland");
  auto *display = ::getenv("DISPLAY");
  auto *waylandDisplay = ::getenv("WAYLAND_DISPLAY");
  auto *xdgRuntimeDir = ::getenv("XDG_RUNTIME_DIR");

  // Security warnings are always shown — they must not depend on the
  // verbosity flag, because shared mode has real security implications:
  // a jail process inherits keystroke + window-manipulation access on the
  // host display. Operators who knowingly accept the risk suppress each
  // with the matching env var.
  // 1.1.77: the X11 warning fired for `gui.mode: wayland` too (it routes
  // through this shared block) although no X11 socket is bound, and said
  // nothing about the host Wayland socket the shared/auto path binds —
  // which is the same keystroke + screen-capture exposure for Wayland
  // clients (virtual keyboard/pointer, screencopy, data-control,
  // foreign-toplevel all reach the whole host session, other jails'
  // windows included). Gate the X11 warning on an X11 socket actually
  // being bound (it is mounted right below, or the run fails), and warn
  // separately for the Wayland bind.
  auto displayWarnings = RunGuiPure::sharedDisplayWarnings(
      isAutoFlow, isWaylandFlow, display != nullptr,
      waylandDisplay != nullptr && waylandDisplay[0] != '\0',
      xdgRuntimeDir != nullptr);
  if (displayWarnings.x11 && ::getenv("CRATE_X11_SHARED_ACK") == nullptr) {
    WARN("x11 mode=shared provides NO display isolation — jail processes can read host "
         "keystrokes and manipulate windows. Use mode=nested (Xephyr) or mode=headless "
         "for security-sensitive workloads. Set CRATE_X11_SHARED_ACK=1 to suppress this warning.")
  }
  // The Wayland warning is printed where the socket is mounted, below:
  // WAYLAND_DISPLAY may name no usable socket, and then nothing is bound.

  // 0.8.46: `gui.mode: wayland` is strict — operator opted out of
  // X11 fallback. Refuse to start without WAYLAND_DISPLAY rather
  // than silently downgrading to a no-display jail.
  if (isWaylandFlow && (waylandDisplay == nullptr || waylandDisplay[0] == '\0'))
    ERR("gui.mode=wayland requires WAYLAND_DISPLAY to be set; "
        "host has no Wayland compositor reachable. "
        "Use gui.mode=auto if you want X11 fallback, or start "
        "your compositor first.")

  // X11 socket bind + DISPLAY env. DISPLAY is required for traditional
  // shared mode but optional for `gui: auto` (Wayland-only host).
  // 0.8.46: `gui.mode: wayland` skips the X11 bind entirely — no
  // /tmp/.X11-unix mount, no DISPLAY env in jail.
  // 1.1.78: the private directory holding the host display's socket
  // (below); removed by the returned cleanup, or here when this throws.
  RunAtEnd removeSharedXDir;
  if (isWaylandFlow) {
    if (logProgress)
      std::cerr << rang::fg::gray
                << "gui.mode=wayland: skipping X11 socket bind (Wayland-only)"
                << rang::style::reset << std::endl;
  } else if (display != nullptr) {
    // 1.1.78: only the socket of the display DISPLAY names, read-only.
    // This mounted the host's whole /tmp/.X11-unix read-write: the jail
    // reached every other X server on the host (the headless / nested /
    // gpu displays of other runs among them) and could create entries
    // there, e.g. a socket named like the display a later run will be
    // given. Same private-directory hard link as for
    // the servers crate starts (makeOwnXSocketDir, 1.1.74). A display
    // that is not a local socket (ssh -X: "localhost:10.0") has nothing
    // to mount. If the link cannot be made (security.bsd.hardlink_check_uid
    // with a server of another user), the whole directory is mounted
    // after all, but read-only, and a warning says so. A host X server
    // that restarts gets a new socket: the jail has to be restarted too.
    const int hostDispNum = RunGuiPure::localDisplayNumber(display);
    if (hostDispNum < 0) {
      if (logProgress)
        std::cerr << rang::fg::gray << "x11 option (mode=shared): DISPLAY=" << display
                  << " is not a local socket, nothing to mount" << rang::style::reset << std::endl;
    } else {
      if (logProgress)
        std::cerr << rang::fg::gray << "x11 option (mode=shared): mount the X11 socket in jail" << rang::style::reset << std::endl;
      FsBeneath::mkdirs(jailPath, "/tmp/.X11-unix", 01777);   // 1.1.77
      std::string sharedXDir;
      try {
        sharedXDir = makeOwnXSocketDir((unsigned)hostDispNum, /*hostDisplay=*/true);
      } catch (const std::exception &ex) {
        WARN("x11 mode=shared: " << ex.what() << " — mounting the host's whole /tmp/.X11-unix "
             "(read-only) instead: every X server of the host is reachable from the jail")
      }
      if (!sharedXDir.empty()) {
        const auto link = STR(sharedXDir << "/" << RunGuiPure::xSocketName((unsigned)hostDispNum));
        removeSharedXDir.reset([sharedXDir, link]() {
          ::unlink(link.c_str());
          ::rmdir(sharedXDir.c_str());
        });
        mount(new Mount("nullfs", J("/tmp/.X11-unix"), sharedXDir, MNT_RDONLY | MNT_IGNORE));
      } else {
        mount(new Mount("nullfs", J("/tmp/.X11-unix"), "/tmp/.X11-unix", MNT_RDONLY | MNT_IGNORE));
      }
    }
    setJailEnv("DISPLAY", display);
  } else if (!isAutoFlow) {
    // Pre-0.8.18 behaviour: traditional x11.mode=shared without
    // DISPLAY is an operator error.
    ERR("DISPLAY environment variable is not set")
  } else if (waylandDisplay == nullptr) {
    // gui: auto with neither DISPLAY nor WAYLAND_DISPLAY shouldn't
    // have reached the shared branch — resolveAutoMode would have
    // picked headless or gpu. Defensive guard.
    ERR("gui: auto resolved to shared but neither DISPLAY nor WAYLAND_DISPLAY is set")
  }

  // 0.8.18: copy $XAUTHORITY into a jail-local cookie for `gui: auto`.
  // Without this, the in-jail X client gets "No protocol specified"
  // because the host's MIT-MAGIC-COOKIE-1 file is unreachable from
  // inside the jail. We copy (don't bind) so a jail compromise can't
  // overwrite the operator's cookie file on the host.
  if (isAutoFlow && display != nullptr) {
    auto *xauth = ::getenv("XAUTHORITY");
    std::string xauthPath = (xauth != nullptr) ? std::string(xauth) : std::string();
    if (xauthPath.empty()) {
      // Default per X(7): $HOME/.Xauthority
      auto *home = ::getenv("HOME");
      if (home != nullptr)
        xauthPath = std::string(home) + "/.Xauthority";
    }
    if (!xauthPath.empty() && Util::Fs::fileExists(xauthPath)) {
      auto jailXauth = J("/root/.Xauthority");
      try {
        // 1.1.76: FsBeneath — a symlink in the tree is neither followed
        // nor written through (copy_file + chmod followed both)
        FsBeneath::copyIn(xauthPath, jailPath, "/root/.Xauthority", 0600);
        setJailEnv("XAUTHORITY", "/root/.Xauthority");
        if (logProgress)
          std::cerr << rang::fg::gray << "gui: auto: copied $XAUTHORITY -> "
                    << jailXauth << rang::style::reset << std::endl;
      } catch (const std::exception &ex) {
        std::cerr << rang::fg::yellow
                  << "gui: auto: failed to copy $XAUTHORITY (" << ex.what()
                  << ") — in-jail X clients may need 'xhost +local:' on the host"
                  << rang::style::reset << std::endl;
      }
    }
  }

  // 0.8.18: bind-mount the host's Wayland socket into the jail for
  // `gui: auto`. WAYLAND_DISPLAY's value (e.g. "wayland-0") is the
  // socket basename under $XDG_RUNTIME_DIR. We map it into the jail
  // at /tmp/wayland/<name> + set WAYLAND_DISPLAY=<name> +
  // XDG_RUNTIME_DIR=/tmp/wayland inside the jail. /tmp/wayland is a
  // safe target because its parent is mode 01777 already.
  // 0.8.46: also bind for explicit `gui.mode: wayland`.
  // 1.1.78: the restricted socket, when one is made (below); closed and
  // removed by the returned cleanup, or here when this throws.
  RunAtEnd removeWaylandContext;
  // 1.1.80: host directories of hard links made for this run: {dir, links}
  auto hostSocketDirs = std::make_shared<std::vector<std::pair<std::string, std::vector<std::string>>>>();
  RunAtEnd removeHostSocketDirs([hostSocketDirs]() {
    for (const auto &d : *hostSocketDirs) {
      for (const auto &leaf : d.second)
        ::unlink((d.first + "/" + leaf).c_str());
      ::rmdir(d.first.c_str());
    }
  });
  if ((isAutoFlow || isWaylandFlow) && waylandDisplay != nullptr && xdgRuntimeDir != nullptr) {
    auto sockBasename = RunGuiPure::parseWaylandDisplay(waylandDisplay);
    if (sockBasename.empty()) {
      std::cerr << rang::fg::yellow
                << "gui: auto: WAYLAND_DISPLAY='" << waylandDisplay
                << "' not a usable basename (paths/special chars unsupported); "
                << "skipping Wayland mount"
                << rang::style::reset << std::endl;
    } else {
      std::string hostSock = std::string(xdgRuntimeDir) + "/" + sockBasename;
      // 1.1.80: socketExists — fileExists() is "a regular file" since
      // 1.1.46 and never found the socket: nothing was bound at all
      if (Util::Fs::socketExists(hostSock)) {
        // 1.1.78: not the compositor's own socket but one it restricts —
        // a security context (lib/wayland_security_context.h) — when the
        // compositor can make one and gui/wayland_security_context does
        // not say `off`. `require` stops the run when it cannot; the
        // default falls back to the raw socket and the 1.1.77 warning.
        RunGuiPure::WaylandContextMode ctxMode = RunGuiPure::WaylandContextMode::Auto;
        RunGuiPure::parseWaylandContextMode(spec.guiOptions->waylandSecurityContext, ctxMode);   // spec-validated
        std::string bindSock = hostSock;
        std::string ctxNote;   // why the raw socket, for the warning
        if (ctxMode != RunGuiPure::WaylandContextMode::Off) {
          // app id: the jail's name without the per-run pid suffix
          std::string appId = jailXname;
          const auto pidSuffix = RunPure::jailXnamePidSuffix(::getpid());
          if (appId.size() > pidSuffix.size() &&
              appId.compare(appId.size() - pidSuffix.size(), pidSuffix.size(), pidSuffix) == 0)
            appId.resize(appId.size() - pidSuffix.size());
          auto ctx = WaylandSecurityContext::create(
              hostSock, RunGuiPure::waylandContextDirTemplate(xdgRuntimeDir), sockBasename,
              appId, jailXname);
          const bool made = (ctx.status == WaylandSecurityContext::Status::Ok);
          switch (RunGuiPure::waylandBindDecision(ctxMode, made)) {
          case RunGuiPure::WaylandBind::Restricted:
            bindSock = ctx.socketPath;
            removeWaylandContext.reset([ctx]() mutable { WaylandSecurityContext::destroy(ctx); });
            holdSocketDir(ctx.dir);   // 1.1.151
            if (logProgress)
              std::cerr << rang::fg::gray << "gui: Wayland security context made (sandbox engine "
                        << "io.github.click0.crate, app " << appId << "): " << bindSock
                        << rang::style::reset << std::endl;
            break;
          case RunGuiPure::WaylandBind::Refuse:
            ERR("gui/wayland_security_context: require — no restricted Wayland socket: " << ctx.error)
          case RunGuiPure::WaylandBind::Raw:
            ctxNote = ctx.error;
            break;
          }
        }
        const bool rawSocket = (bindSock == hostSock);
        try {
          // 1.1.80: the socket's directory, read-only, and a symlink —
          // this mounted the socket over an empty file, which nullfs
          // refuses (EINVAL), so no jail ever got a Wayland socket.
          requirePrivateRuntimeDir(xdgRuntimeDir);
          std::string wlDir;
          if (rawSocket) {
            // the compositor's own socket: a hard link in a directory of ours
            wlDir = makeHostSocketDir(RunGuiPure::waylandRawDirTemplate(xdgRuntimeDir));
            hostSocketDirs->push_back({wlDir, {sockBasename}});
            linkHostSocket(hostSock, wlDir, sockBasename);
          } else {
            // the security context's directory holds the socket itself
            wlDir = bindSock.substr(0, bindSock.rfind('/'));
            if (::chmod(wlDir.c_str(), 0711) != 0)
              ERR("chmod " << wlDir << ": " << strerror(errno))
          }
          FsBeneath::mkdirs(jailPath, "/tmp/wayland", 0700);   // 1.1.77
          const auto wlMount = std::string("/tmp/wayland/") + RunGuiPure::kJailWaylandMount;
          FsBeneath::mkdirs(jailPath, wlMount, 0755);
          mount(new Mount("nullfs", J(wlMount), wlDir, MNT_RDONLY | MNT_IGNORE));
          jailSocketSymlink(jailPath, sockBasename, RunGuiPure::kJailWaylandMount);
          auto jailSockTarget = J("/tmp/wayland/") + sockBasename;
          setJailEnv("XDG_RUNTIME_DIR", "/tmp/wayland");
          setJailEnv("WAYLAND_DISPLAY", sockBasename);
          // 1.1.78: why it is the raw socket after all
          if (rawSocket && !ctxNote.empty())
            WARN("gui: no Wayland security context (" << ctxNote << ") — binding the host "
                 "compositor's own socket. Set gui/wayland_security_context: require to refuse "
                 "instead.")
          // 1.1.77: said once the socket is in the jail, not on intent
          // (1.1.78: and only for the raw socket)
          if (rawSocket && displayWarnings.wayland && ::getenv("CRATE_WAYLAND_SHARED_ACK") == nullptr) {
            WARN("gui: the host Wayland compositor socket is bound into the jail and provides NO "
                 "display isolation — a Wayland client in the jail can inject input (virtual "
                 "keyboard/pointer), capture any window or output (screencopy), and read the "
                 "clipboard (data-control) across the whole host session, other jails' GUI windows "
                 "included. Treat such a jail as part of the host's trusted display domain, not as "
                 "a boundary between tenants. Set CRATE_WAYLAND_SHARED_ACK=1 to suppress this warning.")
          }
          if (logProgress)
            std::cerr << rang::fg::gray << "gui: auto: bound Wayland socket "
                      << bindSock << " -> " << jailSockTarget
                      << (rawSocket ? "" : " (restricted)")
                      << rang::style::reset << std::endl;
        } catch (const std::exception &ex) {
          std::cerr << rang::fg::yellow
                    << "gui: auto: failed to bind Wayland socket "
                    << hostSock << " (" << ex.what() << ")"
                    << rang::style::reset << std::endl;
        }
      } else if (isWaylandFlow) {
        // 1.1.80: the mode asks for exactly this socket — say so
        ERR("gui.mode=wayland: no Wayland socket at " << hostSock
            << " (WAYLAND_DISPLAY / XDG_RUNTIME_DIR of this shell)")
      } else {
        // 1.1.80: not only with logProgress — the jail gets no Wayland display
        std::cerr << rang::fg::yellow
                  << "gui: auto: WAYLAND_DISPLAY set but socket "
                  << hostSock << " not found; skipping Wayland mount"
                  << rang::style::reset << std::endl;
      }
    }
  }

  // 0.8.44: PipeWire socket bind for `gui: auto`. Independent of
  // Wayland — X11 + PipeWire is also a valid setup (firefox+audio
  // on a legacy X session). PipeWire reads from $XDG_RUNTIME_DIR
  // by default, so we mount its sockets into the same /tmp/wayland
  // directory that the Wayland branch above uses (and set
  // XDG_RUNTIME_DIR=/tmp/wayland in the jail). Best-effort: any
  // individual socket missing on the host is skipped silently
  // (operator may not run PipeWire — PulseAudio-only systems have
  // none of these files). The mkdir is idempotent (the Wayland
  // branch may have already created it).
  if ((isAutoFlow || isWaylandFlow) && xdgRuntimeDir != nullptr) {
    // 1.1.80: PipeWire's sockets and PulseAudio's compat socket
    // ("pulse/native", in a sub-directory by Pulse convention) the same
    // way as the Wayland socket: hard links in one private directory,
    // mounted read-only, symlinks at the usual names. They were mounted
    // one by one over empty files, which nullfs refuses for a socket.
    std::vector<std::string> audio;   // paths below XDG_RUNTIME_DIR
    for (const auto &sockName : RunGuiPure::pipewireSocketNames())
      if (Util::Fs::socketExists(std::string(xdgRuntimeDir) + "/" + sockName))   // 1.1.80: was fileExists
        audio.push_back(sockName);
    if (Util::Fs::socketExists(std::string(xdgRuntimeDir) + "/" + RunGuiPure::pulseSocketRelpath()))
      audio.push_back(RunGuiPure::pulseSocketRelpath());
    if (!audio.empty()) {
      try {
        requirePrivateRuntimeDir(xdgRuntimeDir);
        const auto auDir = makeHostSocketDir(RunGuiPure::audioSocketDirTemplate(xdgRuntimeDir));
        hostSocketDirs->push_back({auDir, {}});
        FsBeneath::mkdirs(jailPath, "/tmp/wayland", 0700);   // 1.1.77
        const auto auMount = std::string("/tmp/wayland/") + RunGuiPure::kJailAudioMount;
        FsBeneath::mkdirs(jailPath, auMount, 0755);
        mount(new Mount("nullfs", J(auMount), auDir, MNT_RDONLY | MNT_IGNORE));
        for (const auto &rel : audio) {
          const auto hostSock = std::string(xdgRuntimeDir) + "/" + rel;
          try {
            const auto leaf = RunGuiPure::flatSocketLeaf(rel);
            linkHostSocket(hostSock, auDir, leaf);
            hostSocketDirs->back().second.push_back(leaf);
            jailSocketSymlink(jailPath, rel, RunGuiPure::kJailAudioMount);
            if (logProgress)
              std::cerr << rang::fg::gray << "gui: auto: bound sound socket "
                        << hostSock << " -> " << J("/tmp/wayland/") << rel
                        << rang::style::reset << std::endl;
          } catch (const std::exception &ex) {
            std::cerr << rang::fg::yellow << "gui: auto: failed to bind sound socket "
                      << hostSock << " (" << ex.what() << ")" << rang::style::reset << std::endl;
          }
        }
        // PipeWire and PulseAudio look in XDG_RUNTIME_DIR (the Wayland
        // branch sets the same value)
        setJailEnv("XDG_RUNTIME_DIR", "/tmp/wayland");
      } catch (const std::exception &ex) {
        std::cerr << rang::fg::yellow << "gui: auto: failed to bind the sound sockets ("
                  << ex.what() << ")" << rang::style::reset << std::endl;
      }
    }
  }

  // Register shared mode in GUI registry (for tracking)
  {
    auto regW = Ctx::GuiRegistry::lock();
    Ctx::GuiEntry entry;
    entry.ownerPid = ::getpid();
    entry.displayNum = 0;
    entry.xServerPid = 0;
    entry.vncPort = 0;
    entry.wsPort = 0;
    entry.mode = "shared";
    entry.jailName = jailXname;
    entry.jailPath = jailPath;   // 1.1.107: `crate gui <jid>`
    regW->registerEntry(entry);
    regW->unlock();
  }

  auto ownerPid = ::getpid();
  return RunAtEnd([ownerPid,
                   removeSharedXDir = std::make_shared<RunAtEnd>(std::move(removeSharedXDir)),
                   removeWaylandContext = std::make_shared<RunAtEnd>(std::move(removeWaylandContext)),
                   removeHostSocketDirs = std::make_shared<RunAtEnd>(std::move(removeHostSocketDirs))]() {
    try {
      auto reg = Ctx::GuiRegistry::lock();
      reg->unregisterEntry(ownerPid);
      reg->unlock();
    } catch (...) {}
    removeSharedXDir->doNow();
    removeWaylandContext->doNow();
    removeHostSocketDirs->doNow();   // 1.1.80: the raw Wayland / sound socket links
  });
}

RunAtEnd setupClipboard(const Spec &spec, const std::string &jailXname,
                        const std::string &jidStr, bool logProgress) {
  if (!spec.clipboardOptions || spec.clipboardOptions->mode == "none")
    return RunAtEnd();

  // Log clipboard isolation mode
  if (spec.clipboardOptions->mode == "isolated") {
    std::string x11Mode = spec.x11Options ? spec.x11Options->mode : "shared";
    if (x11Mode == "nested") {
      if (logProgress)
        std::cerr << rang::fg::gray << "clipboard isolation: active (via nested X11)" << rang::style::reset << std::endl;
    } else {
      if (logProgress)
        std::cerr << rang::fg::gray << "clipboard isolation: requested but x11 is not nested — limited isolation" << rang::style::reset << std::endl;
    }
  }

  auto &dir = spec.clipboardOptions->direction;
  std::string x11Mode = spec.x11Options ? spec.x11Options->mode : "shared";

  if (spec.clipboardOptions->mode == "isolated" && x11Mode == "nested") {
    if (logProgress)
      std::cerr << rang::fg::gray << "clipboard isolation via nested X11 (automatic)" << rang::style::reset << std::endl;
    return RunAtEnd();
  }

  if (dir == "none")
    return RunAtEnd();

  // Start xclip proxy for controlled clipboard sharing
  std::ostringstream proxyScript;
  proxyScript << "#!/bin/sh" << std::endl;
  proxyScript << "while true; do" << std::endl;
  if (dir == "in" || dir == "both")
    proxyScript << "  xclip -selection clipboard -o 2>/dev/null | jexec " << jidStr << " xclip -selection clipboard -i 2>/dev/null" << std::endl;
  if (dir == "out" || dir == "both")
    proxyScript << "  jexec " << jidStr << " xclip -selection clipboard -o 2>/dev/null | xclip -selection clipboard -i 2>/dev/null" << std::endl;
  proxyScript << "  sleep 1" << std::endl;
  proxyScript << "done" << std::endl;

  auto proxyFile = writePrivateScratch(proxyScript.str(), "crate-clipboard", 0700);   // 1.1.48
  pid_t clipPid = ::fork();
  if (clipPid == 0) {
    ::execl(CRATE_PATH_SH, CRATE_PATH_SH, proxyFile.c_str(), nullptr);
    ::_exit(127);
  }
  if (clipPid > 0) {
    if (logProgress)
      std::cerr << rang::fg::gray << "clipboard proxy started (direction=" << dir << ")" << rang::style::reset << std::endl;
    return RunAtEnd([clipPid, proxyFile]() {
      ::kill(clipPid, SIGTERM);
      int status;
      ::waitpid(clipPid, &status, 0);
      Util::Fs::unlink(proxyFile);
    });
  }

  return RunAtEnd();
}

void setupDbus(const Spec &spec, const std::string &jailPath,
               std::function<void(const std::string&, const std::string&)> setJailEnv,
               bool logProgress) {
  if (!spec.dbusOptions)
    return;

  // 1.1.76: FsBeneath — no symlink in the tree is followed; mkdirs also
  // lets an existing directory be (dbus installed in the jail made
  // Util::Fs::mkdir fail with EEXIST)
  auto writeFileInJail = [&jailPath](const std::string &str, const std::string &file) {
    FsBeneath::writeFile(jailPath, file, str);
  };

  if (spec.dbusOptions->sessionBus) {
    if (logProgress)
      std::cerr << rang::fg::gray << "configuring D-Bus session bus inside jail" << rang::style::reset << std::endl;
    std::ostringstream policy;
    policy << "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN\"" << std::endl;
    policy << " \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">" << std::endl;
    policy << "<busconfig>" << std::endl;
    policy << "  <type>custom</type>" << std::endl;
    policy << "  <listen>unix:path=/var/run/dbus/session_bus</listen>" << std::endl;
    policy << "  <auth>EXTERNAL</auth>" << std::endl;
    policy << "  <policy context=\"default\">" << std::endl;
    policy << "    <allow send_destination=\"*\" eavesdrop=\"false\"/>" << std::endl;
    policy << "    <allow receive_sender=\"*\"/>" << std::endl;
    for (auto &name : spec.dbusOptions->allowOwn)
      policy << "    <allow own=\"" << name << "\"/>" << std::endl;
    for (auto &name : spec.dbusOptions->denySend)
      policy << "    <deny send_destination=\"" << name << "\"/>" << std::endl;
    policy << "  </policy>" << std::endl;
    policy << "</busconfig>" << std::endl;
    FsBeneath::mkdirs(jailPath, "/usr/local/etc/dbus-1", 0755);
    writeFileInJail(policy.str(), "/usr/local/etc/dbus-1/session-local.conf");
    FsBeneath::mkdirs(jailPath, "/var/run/dbus", 0755);
    setJailEnv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/var/run/dbus/session_bus");
    if (logProgress)
      std::cerr << rang::fg::gray << "D-Bus session bus configured" << rang::style::reset << std::endl;
  }
  if (!spec.dbusOptions->systemBus) {
    if (logProgress)
      std::cerr << rang::fg::gray << "D-Bus system bus disabled (not mounting host socket)" << rang::style::reset << std::endl;
  }
}

RunAtEnd bindHostSocketAtSamePath(const std::string &jailPath,
                                  std::list<std::unique_ptr<Mount>> &mounts,
                                  const std::string &sockPath) {
  const auto slash = sockPath.rfind('/');
  if (slash == std::string::npos || slash == 0 || slash + 1 == sockPath.size())
    ERR("shared socket " << sockPath << ": an absolute path below a directory is needed")
  const std::string dir = sockPath.substr(0, slash), leaf = sockPath.substr(slash + 1);
  const auto hostDir = makeHostSocketDir(RunGuiPure::hostSocketDirTemplate(sockPath));
  auto linked = std::make_shared<bool>(false);
  RunAtEnd cleanup([hostDir, leaf, linked]() {
    if (*linked)
      ::unlink((hostDir + "/" + leaf).c_str());
    ::rmdir(hostDir.c_str());
  });
  linkHostSocket(sockPath, hostDir, leaf);
  *linked = true;
  const std::string mountName = RunGuiPure::jailSocketMountName(sockPath);
  FsBeneath::mkdirs(jailPath, dir, 0755);
  FsBeneath::mkdirs(jailPath, dir + "/" + mountName, 0755);
  mounts.push_front(std::unique_ptr<Mount>(
      new Mount("nullfs", STR(jailPath << dir << "/" << mountName), hostDir, MNT_RDONLY | MNT_IGNORE)));
  mounts.front()->mount();
  const int dfd = FsBeneath::openDirectory(jailPath, dir);
  ::unlinkat(dfd, leaf.c_str(), 0);   // a placeholder, or what an earlier run left
  const int rc = ::symlinkat((mountName + "/" + leaf).c_str(), dfd, leaf.c_str());
  const int e = errno;
  ::close(dfd);
  if (rc != 0)
    ERR("symlink " << sockPath << " in the jail: " << strerror(e))
  return cleanup;
}

RunAtEnd setupCompositor(const Spec &spec, const std::string &jailPath,
                         const std::string &jailXname,
                         const std::string &jidStr,
                         std::list<std::unique_ptr<Mount>> &mounts,
                         std::function<void(const std::string&, const std::string&)> setJailEnv,
                         bool logProgress) {
  if (!spec.guiOptions || spec.guiOptions->mode != "compositor")
    return RunAtEnd();

  using CompositorPure::Backend;

  // Parse + validate the compositor command and backend (pure,
  // fail-closed). Spec parsing already enforced compositor non-empty.
  std::vector<std::string> compArgv;
  std::string err;
  if (!CompositorPure::parseCompositorCommand(spec.guiOptions->compositor, compArgv, err))
    ERR("gui.compositor: " << err)

  Backend backend;
  if (!CompositorPure::parseBackend(spec.guiOptions->backend, backend))
    ERR("gui.backend: unknown backend '" << spec.guiOptions->backend << "'")

  auto J = [&jailPath](auto subdir) { return STR(jailPath << subdir); };
  auto mount = [&mounts](Mount *m) {
    mounts.push_front(std::unique_ptr<Mount>(m));
    m->mount();
  };

  // GPU acceleration: a render node on the host means the lib/run.cpp
  // unhide exposed /dev/dri/* into the jail too. DRM is always GPU.
  struct stat st{};
  bool gpuAccel = (::stat("/dev/dri/renderD128", &st) == 0) ||
                  (::stat("/dev/dri/card0", &st) == 0);
  if (backend == Backend::Drm)
    gpuAccel = true;

  // Per-jail XDG_RUNTIME_DIR (0700) for the compositor's wayland socket.
  const std::string runtimeDir = "/tmp/wayland";
  FsBeneath::mkdirs(jailPath, runtimeDir, 0700);   // 1.1.77

  // DRM backend: bind the host seatd socket so libseat in the jail can
  // open DRM master + input. /dev/dri/* and /dev/input/* are unhidden
  // pre-jail in lib/run.cpp.
  std::string seatdSock;
  RunAtEnd removeSeatdHostDir;   // 1.1.80: the host directory made for the seatd socket
  if (CompositorPure::needsSeatd(backend)) {
    for (const auto &cand : CompositorPure::seatdSocketCandidates()) {
      if (!Util::Fs::socketExists(cand))   // 1.1.80: was fileExists — seatd was never bound
        continue;
      try {
        // 1.1.80: a hard link in a private directory beside the socket,
        // that directory mounted read-only, a symlink at the socket's
        // path (1.1.81: bindHostSocketAtSamePath, shared with
        // socket_proxy/share). Not run on hardware: the drm backend
        // needs a GPU.
        removeSeatdHostDir = bindHostSocketAtSamePath(jailPath, mounts, cand);
        seatdSock = cand;   // reached at the same path inside the jail
        break;
      } catch (const std::exception &ex) {
        std::cerr << rang::fg::yellow
                  << "gui.compositor: failed to bind seatd socket " << cand
                  << " (" << ex.what() << ")" << rang::style::reset << std::endl;
      }
    }
    if (seatdSock.empty())
      std::cerr << rang::fg::yellow
                << "gui.compositor: no seatd socket on host (expected "
                << "/var/run/seatd.sock). The drm backend needs seatd — run "
                << "`service seatd onestart` on the host, or start seatd inside "
                << "the jail." << rang::style::reset << std::endl;
  }

  auto env = CompositorPure::composeEnv(backend, runtimeDir, seatdSock, gpuAccel);

  // Point the jail's own clients at the compositor socket.
  setJailEnv("XDG_RUNTIME_DIR", runtimeDir);
  setJailEnv("WAYLAND_DISPLAY", CompositorPure::defaultWaylandSocket());

  // /usr/bin/env K=V ... <compositor argv...>, started inside the jail.
  // 1.1.42: through JailExec::spawnInJail (root: fork + jail_attach;
  // rootless: exec_in_jail with a process descriptor) instead of a raw
  // `jexec` fork — the last GUI piece that was root-only by construction.
  std::vector<std::string> argv = { CRATE_PATH_ENV };
  for (const auto &kv : env)
    argv.push_back(kv.first + "=" + kv.second);
  for (const auto &a : compArgv)
    argv.push_back(a);

  if (logProgress)
    std::cerr << rang::fg::gray << "gui.compositor: starting '" << spec.guiOptions->compositor
              << "' in jail " << jidStr << " (backend=" << CompositorPure::backendName(backend)
              << ", renderer=" << (gpuAccel ? "gles2" : "pixman") << ")"
              << rang::style::reset << std::endl;

  const int jidNum = std::stoi(jidStr);
  JailExec::Spawned comp;
  try {
    comp = JailExec::spawnInJail(jidNum, argv, "root", "start compositor in jail");
  } catch (const std::exception &e) {
    ERR("failed to start compositor: " << e.what())
  }
  const pid_t compPid = comp.pid;

  // Headless backend: expose the offscreen output over VNC via wayvnc
  // inside the jail (wayvnc speaks VNC directly — no x11vnc/X server).
  JailExec::Spawned wayvnc;
  unsigned vncPort = 0;
  if (backend == Backend::Headless && spec.guiOptions->vnc) {
    vncPort = (spec.guiOptions->vncPort != 0) ? spec.guiOptions->vncPort : 5900;

    // wayvnc serves an UNAUTHENTICATED VNC stream, so default to a
    // loopback-only bind (gui.vnc_bind == "" -> 127.0.0.1). Operators
    // who deliberately want it reachable set gui.vnc_bind (e.g.
    // "0.0.0.0" or a specific jail address) and own that exposure.
    std::string vncBind, vncBindErr;
    if (!CompositorPure::resolveVncBind(spec.guiOptions->vncBind, vncBind, vncBindErr))
      ERR("gui.vnc_bind: " << vncBindErr)
    if (CompositorPure::vncBindIsPublic(vncBind))
      std::cerr << rang::fg::yellow
                << "gui.compositor: wayvnc bound to " << vncBind
                << " with no authentication — the VNC stream is reachable "
                   "beyond loopback. Prefer the default (127.0.0.1) + an SSH "
                   "tunnel, or restrict access at the firewall."
                << rang::style::reset << std::endl;

    // Wait (≤5s) for the compositor to create its wayland socket so
    // wayvnc doesn't race ahead and fail to connect.
    std::string sockPath = J(runtimeDir) + "/" + CompositorPure::defaultWaylandSocket();
    for (int i = 0; i < 100; i++) {
      if (Util::Fs::socketExists(sockPath)) break;   // 1.1.80: was fileExists — always the full 5 s
      ::usleep(50000);
    }

    std::vector<std::string> wv = {
      CRATE_PATH_ENV,
      std::string("XDG_RUNTIME_DIR=") + runtimeDir,
      std::string("WAYLAND_DISPLAY=") + CompositorPure::defaultWaylandSocket(),
      CRATE_PATH_WAYVNC,
    };
    for (const auto &a : CompositorPure::wayvncArgs(vncBind, vncPort))
      wv.push_back(a);

    if (logProgress)
      std::cerr << rang::fg::gray << "gui.compositor: starting wayvnc on port "
                << vncPort << " in jail " << jidStr << rang::style::reset << std::endl;

    try {
      wayvnc = JailExec::spawnInJail(jidNum, wv, "root", "start wayvnc in jail");
    } catch (const std::exception &e) {
      // Don't advertise/register a VNC port nothing is serving. The
      // compositor itself is already running, so this is a warning,
      // not a fatal error.
      std::cerr << rang::fg::yellow
                << "gui.compositor: failed to start wayvnc (" << e.what()
                << ") — compositor is running but VNC is unavailable"
                << rang::style::reset << std::endl;
      vncPort = 0;
    }
  }

  {
    auto regW = Ctx::GuiRegistry::lock();
    Ctx::GuiEntry entry;
    entry.ownerPid = ::getpid();
    entry.displayNum = 0;
    entry.xServerPid = compPid;
    entry.vncPort = vncPort;
    entry.wsPort = 0;
    entry.mode = "compositor";
    entry.jailName = jailXname;
    entry.jailPath = jailPath;   // 1.1.107: `crate gui <jid>`
    regW->registerEntry(entry);
    regW->unlock();
  }

  if (vncPort != 0)
    std::cerr << rang::fg::cyan << "compositor VNC available on port " << vncPort
              << rang::style::reset << std::endl;

  auto ownerPid = ::getpid();
  return RunAtEnd([comp, wayvnc, ownerPid, logProgress,
                   removeSeatdHostDir = std::make_shared<RunAtEnd>(std::move(removeSeatdHostDir))]() mutable {
    try {
      auto reg = Ctx::GuiRegistry::lock();
      reg->unregisterEntry(ownerPid);
      reg->unlock();
    } catch (...) {}
    if (wayvnc.valid()) {
      JailExec::signalSpawned(wayvnc, SIGTERM);
      JailExec::waitSpawned(wayvnc);
    }
    if (logProgress)
      std::cerr << rang::fg::gray << "killing compositor pid=" << comp.pid
                << rang::style::reset << std::endl;
    JailExec::signalSpawned(comp, SIGTERM);
    JailExec::waitSpawned(comp);
    removeSeatdHostDir->doNow();   // 1.1.80
  });
}

std::string installOwnXCookie(const std::string &jailPath, const std::string &hostCookieFile,
                              uid_t uid, gid_t gid) {
  // /var/run rather than a home: the same path whoever the command,
  // a service or a hook runs as; the caller comes here after the spec's
  // tmpfs mounts, so a tmpfs over /var/run does not hide it.
  static const char *inJail = "/var/run/crate-Xauthority";
  FsBeneath::mkdirs(jailPath, "/var/run", 0755);
  if (uid == (uid_t)-1) {
    FsBeneath::copyIn(hostCookieFile, jailPath, inJail, 0600);
    return inJail;
  }
  try {
    FsBeneath::copyIn(hostCookieFile, jailPath, inJail, 0600, uid, gid);
  } catch (const std::exception &) {
    FsBeneath::copyIn(hostCookieFile, jailPath, inJail, 0644);
  }
  return inJail;
}

void copyX11Auth(const Spec &spec, const std::string &jailPath,
                 const std::string &homeDir, uid_t uid, gid_t gid) {
  if (!spec.optionExists("x11") && !spec.guiOptions)
    return;

  // 1.1.74: the host cookie only for the shared mode (RunGuiPure::
  // hostX11CookieWanted). nested got it too, and with the host's whole
  // /tmp/.X11-unix mounted DISPLAY=:0 opened the host display from the
  // jail; compositor / none / wayland and auto resolved to headless or
  // gpu got it for nothing.
  if (!RunGuiPure::hostX11CookieWanted(resolveGuiMode(spec),
                                       spec.guiOptions && spec.guiOptions->mode == "wayland",
                                       spec.x11Options ? spec.x11Options->mode : std::string(),
                                       spec.clipboardOptions ? spec.clipboardOptions->mode : std::string()))
    return;

  // 1.1.76: FsBeneath — the copy replaces whatever the jail left at the
  // destination and follows no symlink in the tree (copy_file + chown
  // followed both)
  for (auto &file : {STR(homeDir << "/.Xauthority"), STR(homeDir << "/.ICEauthority")})
    if (Util::Fs::fileExists(file))
      FsBeneath::copyIn(file, jailPath, file, 0600, uid, gid);
}

}
