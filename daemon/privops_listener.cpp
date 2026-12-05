// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "privops_listener.h"

#include "audit_per_user.h"
#include "privops_handlers.h"
#include "sandbox.h"

#include "../lib/privops_nv_pure.h"
#include "socket_perms_pure.h"   // 1.1.96: isModeTight

#include <atomic>
#include <chrono>    // 1.1.74: request deadline
#include <map>       // 1.1.74: per-uid connection cap
#include <mutex>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <thread>

#include <fcntl.h>      // 1.1.40: FD_CLOEXEC on received descriptors
#include <poll.h>      // 1.1.74
#include <sys/ioctl.h> // 1.1.74: FIONREAD
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <sys/nv.h>
extern "C" int getpeereid(int s, uid_t *euid, gid_t *egid);
#endif

#include <grp.h>

namespace Crated {

namespace {

constexpr int kAcceptTimeoutSec = 1;       // graceful-stop poll period
// 1.1.37: per-connection I/O timeout (a privops exchange is one
// request + one reply; 30 s is generous) and the in-flight connection
// cap. One detached thread per connection beyond this is refused 503.
constexpr int kConnIoTimeoutSec = 30;
constexpr int kMaxActiveConns   = 64;
std::atomic<int> g_activeConns{0};
// 1.1.74: no single uid may hold more than this many of the slots — one
// operator stalling its own requests no longer locks everyone else out.
constexpr int kMaxConnsPerUid   = 16;
std::mutex g_perUidMu;
std::map<uint32_t, int> g_perUidConns;

#ifdef __FreeBSD__

// Walk an nvlist into a flat string-keyed FieldMap. Mirrors what
// PrivOpsNvPure tests express directly. nvlist values become:
//   string -> as-is
//   number -> std::to_string
//   bool   -> "true"/"false"
// Other types (binary, nested nvlist, descriptors) are skipped —
// privops requests don't use them. A future verb that needs nested
// nvlist would extend this walker.
PrivOpsNvPure::FieldMap nvlistToMap(const nvlist_t *nvl) {
  PrivOpsNvPure::FieldMap out;
  if (nvl == nullptr) return out;
  void *cookie = nullptr;
  const char *name = nullptr;
  int type = 0;
  while ((name = nvlist_next(nvl, &type, &cookie)) != nullptr) {
    switch (type) {
      case NV_TYPE_STRING:
        out[name] = nvlist_get_string(nvl, name);
        break;
      case NV_TYPE_NUMBER:
        out[name] = std::to_string(nvlist_get_number(nvl, name));
        break;
      case NV_TYPE_BOOL:
        out[name] = nvlist_get_bool(nvl, name) ? "true" : "false";
        break;
      default:
        // Unknown type — skip silently (validators will catch the
        // missing field).
        break;
    }
  }
  return out;
}

void writeErrorResponse(int fd, int status, const std::string &body) {
  nvlist_t *resp = nvlist_create(0);
  if (!resp) return;
  nvlist_add_number(resp, "status", (uint64_t)status);
  nvlist_add_string(resp, "body", body.c_str());
  nvlist_send(fd, resp);
  nvlist_destroy(resp);
}

// Per-connection handler. Reads one nvlist request, dispatches,
// writes one nvlist response, closes.
void handleConnection(int connFd, bool rootlessPerUser) {
  // getpeereid (unix-socket peer credentials).
  uint32_t peerUid = 0;
  bool havePeerUid = false;
  int peerErrno = 0;
  {
    uid_t uid = (uid_t)-1;
    gid_t gid = (gid_t)-1;
    if (::getpeereid(connFd, &uid, &gid) == 0) {
      peerUid = (uint32_t)uid;
      havePeerUid = true;
    } else {
      peerErrno = errno;   // capture before applyConnectionRights clobbers it
    }
  }

  // Capsicum: limit fd to recv/send/shutdown. Same rationale as
  // control_socket plane (0.7.14).
  Sandbox::applyConnectionRights(connFd);

  // Fail closed on identity loss. When per-user enforcement is on, the
  // authorize-before-dispatch gate keys on peerUid; a getpeereid
  // failure (peer exited between accept and getpeereid, a kernel edge)
  // must NOT degrade to peerUid = 0, because the dispatcher treats
  // uid 0 as the admin/host-wide path and skips EVERY per-tenant gate.
  // Reject rather than silently authorize. (When per-user enforcement
  // is off there is nothing to gate — peerUid only fed the audit
  // trail — so a failure there is harmless and we proceed.)
  if (rootlessPerUser && !havePeerUid) {
    std::cerr << "privops_listener: getpeereid failed on a rootless "
                 "per-user connection — rejecting (fail closed): "
              << std::strerror(peerErrno) << std::endl;
    writeErrorResponse(connFd, 403,
        "{\"error\":\"forbidden: could not determine peer uid "
        "(getpeereid failed); refusing to run unauthenticated\"}");
    ::close(connFd);
    return;
  }

  // 1.1.39: make sure the operator's per-user runtime root exists and
  // is theirs before any verb runs — the lease file, spec registry and
  // jail directories of a rootless `crate run` live under it, and its
  // parent /var/run/crate is root-owned. Best-effort: a failure here is
  // logged, and the verb that needs the directory reports its own error.
  if (rootlessPerUser && havePeerUid && peerUid > 0) {
    if (auto e = ensurePerUserRoot(peerUid); !e.empty())
      std::cerr << "privops_listener: per-user root for uid " << peerUid
                << ": " << e << std::endl;
  }

  // 1.1.74: one uid, at most kMaxConnsPerUid connections in flight.
  struct UidSlot {
    uint32_t uid; bool held = false;
    ~UidSlot() {
      if (!held) return;
      std::lock_guard<std::mutex> g(g_perUidMu);
      if (--g_perUidConns[uid] <= 0) g_perUidConns.erase(uid);
    }
  } uidSlot{peerUid};
  {
    std::lock_guard<std::mutex> g(g_perUidMu);
    int &n = g_perUidConns[peerUid];
    if (n >= kMaxConnsPerUid) {
      if (n == 0) g_perUidConns.erase(peerUid);
    } else {
      n++;
      uidSlot.held = true;
    }
  }
  if (!uidSlot.held) {
    writeErrorResponse(connFd, 503,
        "{\"error\":\"privops listener busy: too many concurrent connections of this uid\"}");
    ::close(connFd);
    return;
  }

  // 1.1.43: refuse oversized requests BEFORE libnv allocates for them.
  // nvlist_recv() trusts the size in the peer's header; peek the header
  // and apply PrivOpsNvPure's limits first (1 MiB, 3 descriptors).
  {
    unsigned char hdr[PrivOpsNvPure::kNvlistHeaderSize];
    ssize_t n = ::recv(connFd, hdr, sizeof hdr, MSG_PEEK | MSG_WAITALL);
    PrivOpsNvPure::NvlistHeader h;
    std::string why;
    if (n != (ssize_t)sizeof hdr)
      why = n < 0 ? std::string("recv: ") + std::strerror(errno) : "short header";
    else if (why = PrivOpsNvPure::parseNvlistHeader(hdr, sizeof hdr, h); why.empty())
      why = PrivOpsNvPure::checkNvlistHeaderLimits(h);
    if (!why.empty()) {
      std::cerr << "privops_listener: refusing request from uid " << peerUid
                << ": " << why << std::endl;
      writeErrorResponse(connFd, 413, "{\"error\":\"" + why + "\"}");
      ::close(connFd);
      return;
    }
    // 1.1.74: the whole request must be here before nvlist_recv runs.
    // libnv waits in select() without a timeout, so SO_RCVTIMEO did not
    // bound it: a client that sent a valid header and then nothing held
    // its slot (and thread) forever. Wait for header + data with a
    // deadline instead, by the bytes queued on the socket. 1.1.95: and
    // for the descriptor message's carrier byte when the header announces
    // descriptors — fd_recv waited for that one without a deadline too.
    const size_t want = PrivOpsNvPure::requestStreamBytes(h);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(kConnIoTimeoutSec);
    for (;;) {
      int avail = 0;
      if (::ioctl(connFd, FIONREAD, &avail) == 0 && avail >= 0 && (size_t)avail >= want) break;
      auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()).count();
      if (left <= 0) {
        std::cerr << "privops_listener: refusing request from uid " << peerUid
                  << ": incomplete request after " << kConnIoTimeoutSec << " s" << std::endl;
        writeErrorResponse(connFd, 408, "{\"error\":\"request incomplete: timed out\"}");
        ::close(connFd);
        return;
      }
      struct pollfd p{connFd, POLLIN, 0};
      (void)::poll(&p, 1, 0);
      if (p.revents & (POLLHUP | POLLERR)) {   // the peer is gone before sending it all
        int a2 = 0;
        if (::ioctl(connFd, FIONREAD, &a2) != 0 || a2 < 0 || (size_t)a2 < want) {
          ::close(connFd);
          return;
        }
      }
      // poll() would report readable at once while a partial request
      // sits in the buffer; sleep instead of spinning.
      std::this_thread::sleep_for(std::chrono::milliseconds(left < 50 ? left : 50));
    }
  }

  nvlist_t *req = nvlist_recv(connFd, 0);
  if (!req) {
    writeErrorResponse(connFd, 400,
        "{\"error\":\"nvlist_recv failed (malformed request or closed)\"}");
    ::close(connFd);
    return;
  }

  PrivOpsNvPure::FieldMap m = nvlistToMap(req);

  // 1.1.40: exec_in_jail carries the caller's stdio as descriptors.
  // Take them out before nvlist_destroy (which would close them) and
  // mark them CLOEXEC right away so a concurrent fork+exec on another
  // daemon thread cannot inherit a tenant's terminal.
  ExecIo io;
  auto takeFd = [&](const char *name) -> int {
    if (!nvlist_exists_descriptor(req, name)) return -1;
    int fd = nvlist_take_descriptor(req, name);
    if (fd >= 0) ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    return fd;
  };
  io.stdinFd  = takeFd("stdin");
  io.stdoutFd = takeFd("stdout");
  io.stderrFd = takeFd("stderr");
  nvlist_destroy(req);

  int procDesc = -1;
  auto result = dispatchPrivOpFromMap(m, rootlessPerUser, peerUid, &io, &procDesc);

  // The child (if any) holds its own dup2()ed copies; ours go now.
  for (int fd : {io.stdinFd, io.stdoutFd, io.stderrFd})
    if (fd >= 0) ::close(fd);

  nvlist_t *resp = nvlist_create(0);
  nvlist_add_number(resp, "status", (uint64_t)result.status);
  nvlist_add_string(resp, "body", result.body.c_str());
  // nvlist_move_descriptor: the nvlist owns pd from here; nvlist_destroy
  // closes the daemon's reference after it has been sent. The client's
  // copy is then the only one, so the command dies with the client.
  if (procDesc >= 0) nvlist_move_descriptor(resp, "pd", procDesc);
  if (nvlist_send(connFd, resp) != 0) {
    std::cerr << "privops_listener: nvlist_send failed: "
              << std::strerror(errno) << std::endl;
  }
  nvlist_destroy(resp);
  ::close(connFd);
}

#endif // __FreeBSD__

struct Runtime {
  int listenFd = -1;
  std::atomic<bool> stopFlag{false};
  std::thread acceptThread;
  bool rootlessPerUser = false;
  std::string socketPath;
};

#ifdef __FreeBSD__
void acceptLoop(Runtime *rt) {
  struct timeval tv{};
  tv.tv_sec  = kAcceptTimeoutSec;
  tv.tv_usec = 0;
  ::setsockopt(rt->listenFd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  while (!rt->stopFlag.load()) {
    // 1.1.37: accept4(SOCK_CLOEXEC) — the connection fd must not leak
    // into `crate run` and the other children crated forks (the
    // listener itself got SOCK_CLOEXEC in 1.1.26).
    int connFd = ::accept4(rt->listenFd, nullptr, nullptr, SOCK_CLOEXEC);
    if (connFd < 0) {
      // 1.1.97: stop() sets the flag before shutdown(2), whose wake-up
      // shows here as ECONNABORTED — not an error worth a log line.
      if (rt->stopFlag.load()) break;
      // 1.1.97: ECONNABORTED is also what FreeBSD returns when a client
      // resets a connection still in the queue. It used to fall through
      // to `break`, ending the accept loop: every privops verb then
      // failed until crated was restarted.
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ||
          errno == ECONNABORTED)
        continue;
      std::cerr << "privops_listener: accept failed: "
                << std::strerror(errno) << std::endl;
      break;
    }
    // 1.1.37: a client that connects and never sends (or never reads
    // the reply) used to pin a thread + fd forever; N of them exhausted
    // the daemon. Bound both directions, and cap the number of
    // in-flight connections.
    struct timeval io{};
    io.tv_sec = kConnIoTimeoutSec;
    ::setsockopt(connFd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
    ::setsockopt(connFd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));
    if (g_activeConns.load() >= kMaxActiveConns) {
      writeErrorResponse(connFd, 503,
          "{\"error\":\"privops listener busy: too many concurrent connections\"}");
      ::close(connFd);
      continue;
    }
    g_activeConns.fetch_add(1);
    std::thread([connFd, rootless = rt->rootlessPerUser]() {
      handleConnection(connFd, rootless);
      g_activeConns.fetch_sub(1);
    }).detach();
  }
}
#endif

#ifdef __FreeBSD__
int openListener(const std::string &path, const std::string &group,
                 unsigned mode) {
  // 1.1.26: SOCK_CLOEXEC so forked children never inherit the privops
  // listener (see control_socket.cpp bindSocketOrThrow).
  int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    throw std::runtime_error(std::string("socket: ") + std::strerror(errno));
  }
  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path.size() >= sizeof(addr.sun_path))
    throw std::runtime_error("privops socket path too long: " + path);
  std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);

  ::unlink(path.c_str());
  if (::bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    int e = errno;
    ::close(fd);
    throw std::runtime_error("bind " + path + ": " + std::strerror(e));
  }

  // chmod to mode (typically 0660).
  if (::chmod(path.c_str(), (mode_t)mode) != 0) {
    std::cerr << "privops_listener: chmod " << path
              << " failed: " << std::strerror(errno) << std::endl;
  }
  // 1.1.96: the same warning listen.unix_mode gets — and this socket is
  // the stronger one: its peers run privileged verbs (trust-model.md,
  // Plane 1), so a world-accessible mode hands them to every local user.
  if (!SocketPermsPure::isModeTight(mode)) {
    std::cerr << "privops_listener: privops socket mode 0" << std::oct << mode << std::dec
              << " is looser than 0660 — every local user can send privileged verbs "
                 "to crated. Tighten privops.mode unless you intend this." << std::endl;
  }

  // chown root:<group> if group resolvable.
  if (!group.empty()) {
    struct group *gr = ::getgrnam(group.c_str());
    if (gr) {
      if (::chown(path.c_str(), 0, gr->gr_gid) != 0) {
        std::cerr << "privops_listener: chown root:" << group
                  << " failed: " << std::strerror(errno) << std::endl;
      }
    } else {
      std::cerr << "privops_listener: group '" << group
                << "' not found via getgrnam" << std::endl;
    }
  }

  if (::listen(fd, 16) < 0) {
    int e = errno;
    ::close(fd);
    throw std::runtime_error("listen " + path + ": " + std::strerror(e));
  }

  Sandbox::applyListenerRights(fd);
  return fd;
}
#endif // __FreeBSD__

} // anon

// --- PrivopsListener Impl ---

struct PrivopsListener::Impl {
  Runtime rt;
  bool started = false;
  std::string group;
  unsigned mode = 0660;
};

PrivopsListener::PrivopsListener(const Config &config)
  : impl_(new Impl{}) {
  impl_->rt.rootlessPerUser = config.rootlessPerUser;
  impl_->rt.socketPath      = config.privopsSocketPath;
  impl_->group              = config.privopsSocketGroup;
  impl_->mode               = config.privopsSocketMode;
}

PrivopsListener::~PrivopsListener() {
  stop();
  delete impl_;
}

bool PrivopsListener::start() {
#ifndef __FreeBSD__
  // libnv unavailable — listener is FreeBSD-only.
  std::cerr << "privops_listener: skipped (libnv requires FreeBSD)"
            << std::endl;
  return false;
#else
  if (impl_->started) return true;
  if (impl_->rt.socketPath.empty()) {
    // Operator opted out by leaving privops_socket: empty (default).
    return false;
  }
  try {
    impl_->rt.listenFd = openListener(impl_->rt.socketPath,
                                      impl_->group,
                                      impl_->mode);
  } catch (const std::exception &e) {
    std::cerr << "privops_listener: " << e.what() << std::endl;
    return false;
  }
  impl_->rt.acceptThread = std::thread(acceptLoop, &impl_->rt);
  impl_->started = true;
  return true;
#endif
}

void PrivopsListener::stop() {
  if (!impl_->started) return;
  impl_->rt.stopFlag.store(true);
  if (impl_->rt.listenFd >= 0) {
    ::shutdown(impl_->rt.listenFd, SHUT_RD);
  }
  if (impl_->rt.acceptThread.joinable())
    impl_->rt.acceptThread.join();
  if (impl_->rt.listenFd >= 0) {
    ::close(impl_->rt.listenFd);
    impl_->rt.listenFd = -1;
  }
  if (!impl_->rt.socketPath.empty())
    ::unlink(impl_->rt.socketPath.c_str());
  impl_->started = false;
}

} // namespace Crated
