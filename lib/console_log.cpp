// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "console_log.h"
#include "console_log_pure.h"
#include "err.h"

#include <rang.hpp>

#include <sys/ioctl.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <libutil.h>   // openpty
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#include <chrono>
#include <iostream>

#define ERR(msg...) ERR2("console log", msg)

namespace ConsoleLog {

namespace {

std::atomic<bool> g_winch{false};
void onWinch(int) { g_winch.store(true); }

bool writeAll(int fd, const char *p, size_t n) {
  while (n > 0) {
    ssize_t w = ::write(fd, p, n);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    p += w;
    n -= (size_t)w;
  }
  return true;
}

// mkdir -p of the log's directory, every component a real directory
void mkdirs(const std::string &dir, mode_t mode) {
  std::string cur;
  size_t i = 0;
  while (i < dir.size()) {
    auto slash = dir.find('/', i + 1);
    cur = dir.substr(0, slash == std::string::npos ? dir.size() : slash);
    i = slash == std::string::npos ? dir.size() : slash;
    if (cur.empty() || cur == "/") continue;
    struct stat st;
    if (::lstat(cur.c_str(), &st) == 0) {
      if (!S_ISDIR(st.st_mode))
        ERR(cur << " is not a directory")
      continue;
    }
    if (::mkdir(cur.c_str(), mode) != 0 && errno != EEXIST)
      ERR("mkdir " << cur << ": " << strerror(errno))
  }
}

}

Writer::Writer(const std::string &path, mode_t dirMode) : path_(path) {
  try {
    auto slash = path.rfind('/');
    if (slash != std::string::npos && slash > 0)
      mkdirs(path.substr(0, slash), dirMode);
    if (!openFile())
      std::cerr << rang::fg::yellow << "console log: cannot open " << path_ << ": " << strerror(errno)
                << " — the output is not logged" << rang::style::reset << std::endl;
  } catch (const std::exception &e) {
    std::cerr << rang::fg::yellow << "console log: " << e.what() << " — the output is not logged"
              << rang::style::reset << std::endl;
  }
  warned_ = fd_ < 0;
}

Writer::~Writer() {
  if (fd_ >= 0) ::close(fd_);
}

bool Writer::openFile() {
  int fd = ::open(path_.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0640);
  if (fd < 0) return false;
  struct stat st;
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    errno = EINVAL;
    return false;
  }
  if (fd_ >= 0) ::close(fd_);
  fd_ = fd;
  return true;
}

void Writer::write(const char *data, size_t len) {
  std::lock_guard<std::mutex> lock(m_);
  if (fd_ < 0 && warned_) {
    // given up — unless the path is back (an operator recreated it)
    if (!openFile()) return;
  }
  struct stat ps, fs;
  const bool statOk = ::stat(path_.c_str(), &ps) == 0;
  if (fd_ >= 0 && ::fstat(fd_, &fs) == 0
      && ConsoleLogPure::rotated(statOk, statOk ? ps.st_dev : 0, statOk ? ps.st_ino : 0, fs.st_dev, fs.st_ino)) {
    // rotated: a new file at the path. When it cannot be made (the
    // directory is gone, a rotation tool left it unwritable), the
    // output goes on into the rotated file rather than nowhere.
    int keep = fd_;
    fd_ = -1;
    if (!openFile())
      fd_ = keep;
    else
      ::close(keep);
  }
  if (fd_ >= 0 && !writeAll(fd_, data, len) && !warned_) {
    warned_ = true;
    std::cerr << rang::fg::yellow << "console log: writing " << path_ << ": " << strerror(errno)
              << rang::style::reset << std::endl;
  }
}

Capture::Capture(Writer *log) : log_(log) {
  if (::isatty(STDOUT_FILENO)) {
    struct winsize ws{};
    struct termios tio{};
    const bool haveWs = ::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0;
    const bool stdinTty = ::isatty(STDIN_FILENO) && ::tcgetattr(STDIN_FILENO, &tio) == 0;
    int master = -1, slave = -1;
    if (::openpty(&master, &slave, nullptr, stdinTty ? &tio : nullptr, haveWs ? &ws : nullptr) == 0) {
      ::fcntl(master, F_SETFD, FD_CLOEXEC);
      ::fcntl(slave, F_SETFD, FD_CLOEXEC);
      master_ = master;
      childOut_ = childErr_ = slave;
      ownChildOut_ = true;
      if (stdinTty) {
        childIn_ = slave;
        // raw input: keys go to the command's terminal as typed (its
        // line discipline makes ^C a SIGINT there); output processing
        // stays on, so this process's own messages still end lines
        savedTermios_ = tio;
        struct termios raw = tio;
        raw.c_lflag &= ~(ICANON | ECHO | ECHONL | ISIG | IEXTEN);
        raw.c_iflag &= ~(ICRNL | INLCR | IGNCR | IXON | BRKINT | ISTRIP | PARMRK);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (::tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0)
          rawStdin_ = true;
      }
      struct sigaction sa{};
      sa.sa_handler = onWinch;
      ::sigemptyset(&sa.sa_mask);
      ::sigaction(SIGWINCH, &sa, nullptr);
    }
  }
  if (master_ < 0) {
    int o[2], e[2];
    if (::pipe2(o, O_CLOEXEC) != 0)
      ERR("pipe: " << strerror(errno))
    if (::pipe2(e, O_CLOEXEC) != 0) {
      ::close(o[0]); ::close(o[1]);
      ERR("pipe: " << strerror(errno))
    }
    outRead_ = o[0]; childOut_ = o[1]; ownChildOut_ = true;
    errRead_ = e[0]; childErr_ = e[1]; ownChildErr_ = true;
  }
  thread_ = std::thread([this]() { relay(); });
}

Capture::~Capture() {
  finish();
}

void Capture::relay() {
  // a reader that went away (`crate run … | head`) must not kill the
  // run with SIGPIPE: the write fails with EPIPE instead
  sigset_t set;
  ::sigemptyset(&set);
  ::sigaddset(&set, SIGPIPE);
  ::sigaddset(&set, SIGWINCH);
  ::pthread_sigmask(SIG_BLOCK, &set, nullptr);

  struct Src { int fd; int dest; bool open; };
  Src srcs[2] = {{-1, STDOUT_FILENO, false}, {-1, STDERR_FILENO, false}};
  if (master_ >= 0) srcs[0] = {master_, STDOUT_FILENO, true};
  else {
    srcs[0] = {outRead_, STDOUT_FILENO, true};
    srcs[1] = {errRead_, STDERR_FILENO, true};
  }
  bool stdinOpen = rawStdin_;
  bool destOk[3] = {true, true, true};
  char buf[16384];
  auto quietSince = std::chrono::steady_clock::now();
  for (;;) {
    if (master_ >= 0 && g_winch.exchange(false)) {
      struct winsize ws{};
      if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0)
        ::ioctl(master_, TIOCSWINSZ, &ws);
    }
    struct pollfd p[3];
    int idx[3];
    int n = 0;
    for (int i = 0; i < 2; i++)
      if (srcs[i].open) { p[n] = {srcs[i].fd, POLLIN, 0}; idx[n++] = i; }
    if (stdinOpen && !stopping_.load()) { p[n] = {STDIN_FILENO, POLLIN, 0}; idx[n++] = 2; }
    if (n == 0) break;
    int r = ::poll(p, (nfds_t)n, 200);
    if (r < 0 && errno != EINTR) break;
    bool got = false;
    for (int k = 0; r > 0 && k < n; k++) {
      if (!(p[k].revents & (POLLIN | POLLHUP | POLLERR))) continue;
      if (idx[k] == 2) {
        ssize_t m = ::read(STDIN_FILENO, buf, sizeof(buf));
        if (m > 0) writeAll(master_, buf, (size_t)m);
        else if (m == 0 || errno != EINTR) stdinOpen = false;
        continue;
      }
      Src &s = srcs[idx[k]];
      ssize_t m = ::read(s.fd, buf, sizeof(buf));
      if (m > 0) {
        got = true;
        if (destOk[s.dest] && !writeAll(s.dest, buf, (size_t)m)) destOk[s.dest] = false;
        if (log_) log_->write(buf, (size_t)m);
      } else if (m == 0 || (errno != EINTR && errno != EAGAIN)) {
        s.open = false;   // EOF; EIO on a pty master: every slave descriptor is closed
      }
    }
    auto now = std::chrono::steady_clock::now();
    if (got) quietSince = now;
    // the command is gone and its output has gone quiet: what still holds
    // the descriptors (a daemon it left behind in the jail) is cut off
    if (stopping_.load() && now - quietSince > std::chrono::milliseconds(300))
      break;
  }
}

void Capture::finish() {
  if (finished_) return;
  finished_ = true;
  // our copies of the command's ends: their EOF ends the relay
  if (ownChildOut_ && childOut_ >= 0) ::close(childOut_);
  if (ownChildErr_ && childErr_ >= 0 && childErr_ != childOut_) ::close(childErr_);
  if (ownChildIn_ && childIn_ >= 0 && childIn_ != childOut_) ::close(childIn_);
  ownChildOut_ = ownChildErr_ = ownChildIn_ = false;
  stopping_.store(true);
  if (thread_.joinable()) thread_.join();
  if (rawStdin_) {
    ::tcsetattr(STDIN_FILENO, TCSAFLUSH, &savedTermios_);
    rawStdin_ = false;
  }
  if (master_ >= 0) {
    ::signal(SIGWINCH, SIG_DFL);
    ::close(master_);
    master_ = -1;
  }
  if (outRead_ >= 0) { ::close(outRead_); outRead_ = -1; }
  if (errRead_ >= 0) { ::close(errRead_); errRead_ = -1; }
}

}
