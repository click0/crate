// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

//
// `crate top` — live, htop-style resource monitor for crate-managed
// jails. Polls JailQuery + RCTL once per second and re-renders the
// table. Pure formatting/arithmetic lives in lib/top_pure.cpp; this
// file is the I/O glue.
//

#include "args.h"
#include "top_pure.h"
#include "jail_query.h"
#include "pathnames.h"
#include "privops_client.h"
#include "privops_wire_pure.h"
#include "retune_pure.h"   // 1.1.141: jailSubjectOf
#include "util.h"
#include "err.h"

#include <rang.hpp>

#include <fcntl.h>
#include <signal.h>
#include <termios.h>
#include <unistd.h>
#include <sys/select.h>

#include <atomic>
#include <chrono>
#include <iostream>
#include <map>
#include <sstream>
#include <string>

namespace {

std::atomic<bool> g_stop{false};

void onSignal(int) { g_stop.store(true); }

// One previous CPU sample per JID for the `cputime`-delta fallback
// (used when RCTL reports no `pcpu`). 1.1.69: `cputime` is whole
// seconds, so a delta over the 1 s poll quantised CPU% to 0/100/200;
// the baseline is now held for kCpuWindowSec and the last value shown
// in between.
struct PrevSample {
  uint64_t cputime = 0;
  std::chrono::steady_clock::time_point ts;
  double lastPct = 0.0;
};
constexpr double kCpuWindowSec = 5.0;

uint64_t parseRctlNumber(const std::string &rctlOutput, const std::string &key) {
  // RCTL emits "key=value\n" lines. Linear scan is fine — output is small.
  size_t i = 0;
  while (i < rctlOutput.size()) {
    auto nl = rctlOutput.find('\n', i);
    if (nl == std::string::npos) nl = rctlOutput.size();
    auto line = rctlOutput.substr(i, nl - i);
    i = nl + 1;
    auto eq = line.find('=');
    if (eq == std::string::npos) continue;
    if (line.substr(0, eq) == key) {
      try { return std::stoull(line.substr(eq + 1)); } catch (...) { return 0; }
    }
  }
  return 0;
}

// Put stdin into non-blocking, non-canonical mode so we can check
// for 'q' presses without ncurses. Saves and restores the previous
// settings on exit.
class RawStdin {
  bool changed = false;
  termios prev{};
  int prevFlags = 0;
public:
  RawStdin() {
    if (!::isatty(STDIN_FILENO)) return;
    if (::tcgetattr(STDIN_FILENO, &prev) != 0) return;
    termios cur = prev;
    cur.c_lflag &= ~(ICANON | ECHO);
    cur.c_cc[VMIN] = 0;
    cur.c_cc[VTIME] = 0;
    if (::tcsetattr(STDIN_FILENO, TCSANOW, &cur) != 0) return;
    prevFlags = ::fcntl(STDIN_FILENO, F_GETFL, 0);
    ::fcntl(STDIN_FILENO, F_SETFL, prevFlags | O_NONBLOCK);
    changed = true;
  }
  ~RawStdin() {
    if (!changed) return;
    ::tcsetattr(STDIN_FILENO, TCSANOW, &prev);
    ::fcntl(STDIN_FILENO, F_SETFL, prevFlags);
  }
};

bool quitKeyPressed() {
  if (!::isatty(STDIN_FILENO)) return false;
  char c;
  while (::read(STDIN_FILENO, &c, 1) == 1) {
    if (c == 'q' || c == 'Q' || c == 0x03 /* Ctrl-C */)
      return true;
  }
  return false;
}

} // anon

bool topCrate(const Args &/*args*/) {
  // Install signal handlers so Ctrl-C / SIGTERM exit cleanly.
  ::signal(SIGINT,  onSignal);
  ::signal(SIGTERM, onSignal);
  ::signal(SIGHUP,  onSignal);

  RawStdin rawStdin;

  // Hide cursor and switch to alternate screen so we don't trash
  // scrollback. Use printf so the escapes go through normal stdio
  // buffering (flushed below).
  bool useEscapes = ::isatty(STDOUT_FILENO);
  if (useEscapes) {
    std::cout << "\x1b[?1049h"  // alternate screen
              << "\x1b[?25l"    // hide cursor
              << std::flush;
  }

  std::map<int, PrevSample> prev;
  TopPure::ColWidths cw;

  auto cleanup = [&]() {
    if (useEscapes) {
      std::cout << "\x1b[?25h"   // show cursor
                << "\x1b[?1049l" // leave alternate screen
                << std::flush;
    }
  };

  try {
    while (!g_stop.load()) {
      auto jails = JailQuery::getAllJails(true /*crateOnly*/);

      auto now = std::chrono::steady_clock::now();
      std::vector<TopPure::Row> rows;
      rows.reserve(jails.size());
      for (auto &j : jails) {
        TopPure::Row r;
        r.name = j.name;
        r.jid = j.jid;
        r.ip = j.ip4;

        std::string rctlOut;
        try {
          // 1.1.39: through privops when unprivileged (rctl -u needs
          // PRIV_RCTL_GET_RACCT; the swallowed EACCES showed every
          // column as 0). Same route as `crate inspect` (1.1.1).
          std::string sock = PrivOpsClient::detectSocketPath();
          if (!sock.empty()) {
            auto resp = PrivOpsClient::sendRequest(sock,
                PrivOpsClient::buildQueryJailRctl((unsigned)j.jid));
            if (resp.transportError.empty() && resp.status < 400) {
              std::string out;
              if (PrivOpsWirePure::extractStringField(resp.body, "output", out)
                  == PrivOpsWirePure::kPresent)
                rctlOut = out;
            }
          } else {
            // 1.1.141: by the jail's name, which the kernel keys its usage on
            rctlOut = Util::execCommandGetOutput(
              {CRATE_PATH_RCTL, "-u", RetunePure::jailSubjectOf(j.name, j.jid)},
              "query RCTL usage");
          }
        } catch (...) {
          // RCTL not available or jail vanished mid-poll — show what we have.
        }
        TopPure::applyRctlOutput(rctlOut, r);

        if (!r.hasPcpu) {
          // racct did not report pcpu (older kernel / rctl output shape):
          // fall back to the cputime delta over a window of kCpuWindowSec.
          uint64_t cputime = parseRctlNumber(rctlOut, "cputime");
          auto it = prev.find(j.jid);
          if (it == prev.end()) {
            prev[j.jid] = {cputime, now, 0.0};
          } else {
            double dt = std::chrono::duration<double>(now - it->second.ts).count();
            if (dt >= kCpuWindowSec || cputime < it->second.cputime) {
              r.cpuPct = TopPure::cpuPercent(it->second.cputime, cputime, dt);
              prev[j.jid] = {cputime, now, r.cpuPct};
            } else {
              r.cpuPct = it->second.lastPct;
            }
          }
        }

        rows.push_back(r);
      }

      // Drop stale entries for jails that have exited.
      for (auto it = prev.begin(); it != prev.end();) {
        bool alive = false;
        for (auto &j : jails) if (j.jid == it->first) { alive = true; break; }
        if (alive) ++it; else it = prev.erase(it);
      }

      if (useEscapes) {
        std::cout << "\x1b[H"      // home
                  << "\x1b[2J"     // clear screen
                  << rang::style::bold << "crate top" << rang::style::reset
                  << "    "
                  << "(press 'q' to quit)\n\n"
                  << TopPure::formatFrame(rows, cw)
                  << std::flush;
      } else {
        // Non-tty: emit one frame and exit. Useful for scripted runs.
        std::cout << TopPure::formatFrame(rows, cw) << "\n";
        break;
      }

      // Sleep ~1s but wake early if the user presses q/Q/Ctrl-C.
      for (int i = 0; i < 10 && !g_stop.load(); i++) {
        ::usleep(100000); // 100ms
        if (quitKeyPressed()) { g_stop.store(true); break; }
      }
    }
  } catch (...) {
    cleanup();
    throw;
  }
  cleanup();
  return true;
}
