// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "ws_console.h"
#include "ws_pure.h"
#include "auth_pure.h"
#include "pool_pure.h"

#include "jail_query.h"
#include "pathnames.h"
#include "util.h"

#include <openssl/evp.h>

#include <cerrno>
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace Crated {

std::atomic<bool> WsConsole::g_running{false};

namespace {
// 1.1.37: handshake read timeout (pre-auth; cleared once the session
// starts) and the concurrent-session cap.
constexpr int kHandshakeTimeoutSec = 15;
constexpr int kMaxActiveSessions   = 64;
std::atomic<int> g_activeSessions{0};
// 1.1.92: kHandshakeTimeoutSec is now a TOTAL deadline for the header
// (SO_RCVTIMEO alone was per recv, and the header is read byte by
// byte), and one peer address may hold at most this many handshakes
// that have not authenticated yet.
constexpr unsigned kMaxPendingPerPeer = 4;
std::mutex         g_peerMu;
WsPure::PeerSlots  g_peerSlots;

long monotonicMs() {
  return (long)std::chrono::duration_cast<std::chrono::milliseconds>(
           std::chrono::steady_clock::now().time_since_epoch()).count();
}

// Gives the peer's pre-auth slot back once — when the handshake is
// over (authenticated or not), or when the client thread ends.
struct PendingSlot {
  std::string peer;
  bool held = true;
  void release() {
    if (!held) return;
    std::lock_guard<std::mutex> lk(g_peerMu);
    g_peerSlots.release(peer);
    held = false;
  }
  ~PendingSlot() { release(); }
};
} // namespace
std::thread WsConsole::g_thread;
int WsConsole::g_listenFd = -1;

namespace {

std::string sha256hex(const std::string &input) {
  // EVP API (OpenSSL 3.0+ replaces deprecated SHA256() one-shot).
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned int hashLen = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
  EVP_DigestUpdate(ctx, input.data(), input.size());
  EVP_DigestFinal_ex(ctx, hash, &hashLen);
  EVP_MD_CTX_free(ctx);
  std::ostringstream ss;
  for (unsigned int i = 0; i < hashLen; i++)
    ss << std::hex << std::setfill('0') << std::setw(2) << (int)hash[i];
  return "sha256:" + ss.str();
}

// Read until "\r\n\r\n" or until `cap` bytes are buffered. Returns the
// header block (incl. the terminator) or "" if the client disconnected,
// the cap was exceeded, or (1.1.92) the whole header did not arrive
// within kHandshakeTimeoutSec — a deadline for the block, not per byte.
// Still byte-at-a-time so nothing past the terminator is consumed.
std::string readHttpHeaders(int fd, size_t cap = 8192) {
  std::string buf;
  buf.reserve(512);
  char ch;
  const long startMs = monotonicMs();
  while (buf.size() < cap) {
    long left = WsPure::handshakeRemainingMs(startMs, monotonicMs(),
                                             kHandshakeTimeoutSec * 1000L);
    if (left <= 0) return "";
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    int pr = ::poll(&pfd, 1, (int)left);
    if (pr < 0 && errno == EINTR) continue;
    if (pr <= 0) return "";
    ssize_t n = ::recv(fd, &ch, 1, 0);
    if (n <= 0) return "";
    buf += ch;
    if (buf.size() >= 4 && buf.compare(buf.size() - 4, 4, "\r\n\r\n") == 0)
      return buf;
  }
  return "";
}

void writeAll(int fd, const std::string &data) {
  size_t off = 0;
  while (off < data.size()) {
    ssize_t n = ::send(fd, data.data() + off, data.size() - off, MSG_NOSIGNAL);
    if (n <= 0) return;
    off += (size_t)n;
  }
}

// Extract `Authorization: Bearer <token>` from raw HTTP header bytes.
// Case-insensitive header name match; the value is the rest of the
// line trimmed.
std::string extractAuthHeader(const std::string &raw) {
  std::regex re(R"((?:^|\r\n)[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]\s*:\s*([^\r\n]*))");
  std::smatch m;
  if (std::regex_search(raw, m, re))
    return m[1].str();
  return "";
}

// Pull the jail-name segment out of a URL like
// `/api/v1/containers/<NAME>/console`. Returns "" on mismatch.
std::string extractJailName(const std::string &path) {
  std::regex re(R"(^/api/v1/containers/([A-Za-z0-9._-]+)/console/?$)");
  std::smatch m;
  if (std::regex_match(path, m, re))
    return m[1].str();
  return "";
}

// Run an interactive shell inside the jail and proxy bytes between
// the WebSocket and the child PTY. Per-connection thread, blocks
// until either side EOFs.
void runJailSession(int wsFd, int jid) {
  // Open a PTY pair; the child becomes session leader of the slave
  // and joins the jail before exec'ing /bin/sh -i.
  int master = ::posix_openpt(O_RDWR | O_NOCTTY);
  if (master < 0) {
    writeAll(wsFd, WsPure::encodeCloseFrame(1011, "openpt failed"));
    return;
  }
  if (::grantpt(master) != 0 || ::unlockpt(master) != 0) {
    ::close(master);
    writeAll(wsFd, WsPure::encodeCloseFrame(1011, "grantpt/unlockpt failed"));
    return;
  }
  const char *slaveName = ::ptsname(master);
  if (!slaveName) {
    ::close(master);
    writeAll(wsFd, WsPure::encodeCloseFrame(1011, "ptsname failed"));
    return;
  }
  std::string slaveNameCopy(slaveName);

  // 1.1.70: built before fork() — the child of a threaded daemon must not
  // allocate.
  const std::string jidStr = std::to_string(jid);

  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(master);
    writeAll(wsFd, WsPure::encodeCloseFrame(1011, "fork failed"));
    return;
  }
  if (pid == 0) {
    // Child: become a session leader, attach to the slave PTY, then
    // jail_attach + exec /bin/sh.
    ::close(master);
    ::setsid();
    int slave = ::open(slaveNameCopy.c_str(), O_RDWR);
    if (slave < 0) ::_exit(127);
    ::dup2(slave, 0);
    ::dup2(slave, 1);
    ::dup2(slave, 2);
    if (slave > 2) ::close(slave);
    // 1.1.70: the shell gets the pty and nothing else of crated's — the
    // other request threads' sockets and files, a library's descriptors.
    ::closefrom(STDERR_FILENO + 1);

    // Use jexec(8) — same path as crate console — so we don't need
    // to link the daemon against libjail's jail_attach() here.
    ::execl(CRATE_PATH_JEXEC, "jexec", jidStr.c_str(),
            "/bin/sh", "-i", (char*)nullptr);
    ::_exit(127);
  }

  // Parent: pump bytes between wsFd and master.
  std::string wsBuf;
  std::string fromShell(4096, '\0');
  bool closed = false;
  while (!closed) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(wsFd, &rfds);
    FD_SET(master, &rfds);
    int maxFd = wsFd > master ? wsFd : master;
    timeval tv{1, 0};
    int sel = ::select(maxFd + 1, &rfds, nullptr, nullptr, &tv);
    if (sel < 0) { if (errno == EINTR) continue; break; }

    // 1) WS -> PTY: read frames from the socket, decode, forward
    //    payload bytes to the master fd.
    if (FD_ISSET(wsFd, &rfds)) {
      char rb[2048];
      ssize_t n = ::recv(wsFd, rb, sizeof(rb), 0);
      if (n <= 0) { closed = true; break; }
      wsBuf.append(rb, (size_t)n);
      while (!wsBuf.empty()) {
        WsPure::Frame f;
        int consumed = WsPure::parseFrame(wsBuf, f);
        if (consumed == 0) break;             // need more bytes
        if (consumed < 0) { closed = true; break; }
        wsBuf.erase(0, (size_t)consumed);
        switch (f.opcode) {
          case WsPure::Opcode::Close:
            closed = true;
            break;
          case WsPure::Opcode::Ping:
            writeAll(wsFd, WsPure::encodeFrame(WsPure::Opcode::Pong, f.payload));
            break;
          case WsPure::Opcode::Pong:
            // ignore
            break;
          case WsPure::Opcode::Text:
          case WsPure::Opcode::Binary:
          case WsPure::Opcode::Continuation:
            ::write(master, f.payload.data(), f.payload.size());
            break;
        }
      }
    }

    // 2) PTY -> WS: read whatever the shell printed and ship it as a
    //    binary frame (binary so byte-faithful for raw TTY output).
    if (FD_ISSET(master, &rfds)) {
      ssize_t n = ::read(master, &fromShell[0], fromShell.size());
      if (n <= 0) { closed = true; break; }
      writeAll(wsFd, WsPure::encodeFrame(WsPure::Opcode::Binary,
                                         fromShell.substr(0, (size_t)n)));
    }
  }

  // Terminate the shell and reap it HERE, synchronously. 1.1.26: this
  // used to rely on a process-wide `signal(SIGCHLD, SIG_IGN)` set in
  // WsConsole::start — which on FreeBSD sets PS_NOCLDWAIT and makes
  // EVERY waitpid() in the daemon fail with ECHILD, so every
  // Util::execCommand* (privops verbs, stats, export, ...) threw
  // "waitpid failed" the moment console.port was enabled. Grace period
  // on SIGTERM, then SIGKILL — which cannot be ignored — so the final
  // blocking wait is guaranteed to return.
  ::kill(pid, SIGTERM);
  bool reaped = false;
  for (int i = 0; i < 20 && !reaped; i++) {          // ~2s grace
    pid_t r = ::waitpid(pid, nullptr, WNOHANG);
    if (r == pid || (r == -1 && errno == ECHILD)) reaped = true;
    else ::usleep(100000);
  }
  if (!reaped) {
    ::kill(pid, SIGKILL);
    ::waitpid(pid, nullptr, 0);
  }
  ::close(master);
}

// One client connection: handshake + auth + session. `slot` is the
// peer's pre-auth handshake slot (1.1.92), given back before the
// session starts.
void handleClient(int fd, Config config, PendingSlot &slot) {
  auto raw = readHttpHeaders(fd);
  if (raw.empty()) { ::close(fd); return; }
  auto hs = WsPure::parseHandshakeRequest(raw);
  if (!hs.ok) {
    writeAll(fd, WsPure::buildHandshakeRejection(hs.failureReason));
    ::close(fd);
    return;
  }

  // Bearer-token auth (admin role required). 1.1.35: the FULL check —
  // role + expires_at + scope against the request path — the same
  // gate daemon/auth.cpp applies to every HTTP route. Until now this
  // listener used the role-only variant, so an expired or
  // scope-restricted admin token still opened a root shell.
  auto authHeader = extractAuthHeader(raw);
  if (!AuthPure::checkBearerAuthFull(authHeader, config.tokens, "admin",
                                     hs.path, (long)::time(nullptr), sha256hex)) {
    writeAll(fd, WsPure::buildHandshakeRejection("authentication required"));
    ::close(fd);
    return;
  }

  auto jailName = extractJailName(hs.path);
  if (jailName.empty()) {
    writeAll(fd, WsPure::buildHandshakeRejection("expected /api/v1/containers/<name>/console"));
    ::close(fd);
    return;
  }

  // Pool ACL (0.7.4): consult the matching token's `pools:` whitelist.
  // The bearer-token check above already established the token is
  // valid; here we just look it up again to read the per-token pool
  // list. Cheap (token list is in-process and small).
  {
    auto rawTok = AuthPure::parseBearerToken(authHeader);
    auto hash = sha256hex(rawTok);
    bool poolOk = false;
    for (auto &t : config.tokens) {
      if (t.tokenHash != hash) continue;
      auto containerPool = PoolPure::inferPool(jailName, config.poolSeparator);
      poolOk = PoolPure::tokenAllowsContainer(t.pools, containerPool);
      break;
    }
    if (!poolOk) {
      writeAll(fd, WsPure::buildHandshakeRejection("token not allowed for this container's pool"));
      ::close(fd);
      return;
    }
  }

  auto jail = JailQuery::getJailByName(jailName);
  if (!jail) {
    writeAll(fd, WsPure::buildHandshakeRejection("container not found"));
    ::close(fd);
    return;
  }

  // Accept the upgrade and hand off to the session pump. 1.1.37: the
  // handshake read timeout set in acceptLoop is lifted here — the
  // session pump has its own select() timeout and an interactive shell
  // may sit idle indefinitely.
  {
    struct timeval none{};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof(none));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &none, sizeof(none));  // 1.1.92
  }
  slot.release();   // 1.1.92: authenticated — no longer a pending handshake
  writeAll(fd, WsPure::buildHandshakeResponse(WsPure::computeAcceptKey(hs.clientKey)));
  runJailSession(fd, jail->jid);
  ::close(fd);
}

void acceptLoop(Config config, int listenFd) {
  // 1.1.97: non-blocking listener — a connection that is reset between
  // poll() and accept() must not leave accept() blocked. accept4()
  // without SOCK_NONBLOCK still hands out a BLOCKING client socket.
  {
    int fl = ::fcntl(listenFd, F_GETFL);
    if (fl >= 0) ::fcntl(listenFd, F_SETFL, fl | O_NONBLOCK);
  }
  // Reaping disconnected clients is per-thread; just detach.
  while (WsConsole::g_running.load()) {
    // 1.1.97: wait in poll() with a timeout rather than in accept(), so
    // stop() is seen within a second even where shutdown(2) on a
    // listening socket does not wake a blocked accept().
    {
      struct pollfd pfd{};
      pfd.fd = listenFd;
      pfd.events = POLLIN;
      int pr = ::poll(&pfd, 1, 1000);
      if (pr == 0) continue;
      if (pr < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (pfd.revents & (POLLERR | POLLNVAL)) break;
    }
    // Use sockaddr_storage so the same loop accepts either v4 or v6.
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    // 1.1.37: accept4(SOCK_CLOEXEC) — jexec'ed shells must not inherit
    // other clients' console sockets.
    int cfd = ::accept4(listenFd, (sockaddr*)&addr, &len, SOCK_CLOEXEC);
    if (cfd < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK ||
          errno == ECONNABORTED)
        continue;   // 1.1.97: nothing (left) to accept
      break;
    }
    // 1.1.37: cap concurrent sessions, and give the HANDSHAKE a read
    // timeout so an idle TCP connect cannot pin a thread before auth.
    // The timeout is cleared after the handshake — a console session
    // is legitimately idle for hours.
    if (g_activeSessions.load() >= kMaxActiveSessions) {
      writeAll(cfd, WsPure::buildHandshakeRejection("too many console sessions"));
      ::close(cfd);
      continue;
    }
    // 1.1.92: at most kMaxPendingPerPeer unauthenticated handshakes per
    // peer address, so one address cannot hold every session slot by
    // reconnecting as fast as the handshake deadline frees them.
    char host[NI_MAXHOST] = "?";
    ::getnameinfo((sockaddr*)&addr, len, host, sizeof(host), nullptr, 0, NI_NUMERICHOST);
    std::string peer = host;
    {
      std::lock_guard<std::mutex> lk(g_peerMu);
      if (!g_peerSlots.tryAcquire(peer, kMaxPendingPerPeer)) {
        writeAll(cfd, WsPure::buildHandshakeRejection("too many pending console handshakes from this address"));
        ::close(cfd);
        continue;
      }
    }
    struct timeval io{};
    io.tv_sec = kHandshakeTimeoutSec;
    ::setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io, sizeof(io));
    // 1.1.92: a send to a client that never reads must not block the
    // rejection path past the deadline either.
    ::setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io, sizeof(io));
    g_activeSessions.fetch_add(1);
    std::thread([cfd, config, peer]() {
      PendingSlot slot{peer};
      handleClient(cfd, config, slot);
      slot.release();
      g_activeSessions.fetch_sub(1);
    }).detach();
  }
  ::close(listenFd);
}

// Resolve `host` (which may be an IPv4 literal like "127.0.0.1", an
// IPv6 literal like "::1" or "::", or a hostname) and create a
// listening socket. Prefers IPv6 with IPV6_V6ONLY=0 so a single
// socket on "::" accepts both families. Falls back to IPv4 if
// getaddrinfo only returns AF_INET candidates.
int openListenSocket(const std::string &host, unsigned port) {
  addrinfo hints{};
  hints.ai_family   = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags    = AI_PASSIVE | AI_NUMERICSERV;
  addrinfo *res = nullptr;
  auto portStr = std::to_string(port);
  if (::getaddrinfo(host.empty() ? nullptr : host.c_str(),
                    portStr.c_str(), &hints, &res) != 0)
    return -1;

  // Prefer IPv6 candidates so we can dual-stack with one socket.
  addrinfo *ipv6 = nullptr, *ipv4 = nullptr;
  for (auto *p = res; p; p = p->ai_next) {
    if (p->ai_family == AF_INET6 && !ipv6) ipv6 = p;
    else if (p->ai_family == AF_INET && !ipv4) ipv4 = p;
  }
  addrinfo *pick = ipv6 ? ipv6 : ipv4;
  if (!pick) { ::freeaddrinfo(res); return -1; }

  // 1.1.26: SOCK_CLOEXEC so the listening socket is not inherited by
  // the long-lived children crated forks (jexec shells, `crate run`).
  // An inherited LISTEN fd made `service crated restart` fail with
  // EADDRINUSE while any such child lived, and let a jailed shell hold
  // the host daemon's listener.
  int fd = ::socket(pick->ai_family, pick->ai_socktype | SOCK_CLOEXEC, pick->ai_protocol);
  if (fd < 0) { ::freeaddrinfo(res); return -1; }
  int one = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (pick->ai_family == AF_INET6) {
    int zero = 0; // accept v4-mapped addrs on the same socket
    ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
  }
  if (::bind(fd, pick->ai_addr, pick->ai_addrlen) != 0) {
    ::close(fd); ::freeaddrinfo(res); return -1;
  }
  ::freeaddrinfo(res);
  if (::listen(fd, 16) != 0) { ::close(fd); return -1; }
  return fd;
}

} // anon

bool WsConsole::start(const Config &config) {
  if (config.consoleWsPort == 0) return false;
  int fd = openListenSocket(config.consoleWsBind, config.consoleWsPort);
  if (fd < 0) return false;

  // 1.1.92: the console speaks cleartext and its handshake carries an
  // admin bearer token that opens a root shell in any container.
  if (!WsPure::isLoopbackBind(config.consoleWsBind))
    std::cerr << "crated: warning: console_ws listens on '" << config.consoleWsBind
              << "' without TLS — the admin token crosses the network in clear; "
                 "bind 127.0.0.1 and tunnel (ssh -L) instead" << std::endl;

  // 1.1.26: do NOT set SIGCHLD to SIG_IGN here. It is process-wide: on
  // FreeBSD it flags PS_NOCLDWAIT, children are auto-reaped by the
  // kernel and waitpid() returns -1/ECHILD for ALL of crated's children
  // — every Util::execCommand*/execPipeline call (privops verbs, stats,
  // export/import, control-socket ops) then threw "waitpid failed" even
  // when the child succeeded, and JailExec decoded an uninitialized
  // status. Session shells are now reaped explicitly in runSession().
  g_listenFd = fd;
  g_running.store(true);
  g_thread = std::thread(acceptLoop, config, fd);
  return true;
}

void WsConsole::stop() {
  if (!g_running.exchange(false)) return;
  if (g_listenFd >= 0) {
    ::shutdown(g_listenFd, SHUT_RDWR);
    g_listenFd = -1;
  }
  if (g_thread.joinable()) g_thread.join();
}

} // namespace Crated
