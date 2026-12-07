// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// 1.1.111: the console log of a container (ConsoleLogPure has the names).

#pragma once

#include <sys/types.h>

#include <atomic>
#include <mutex>
#include <string>
#include <thread>

#include <termios.h>

namespace ConsoleLog {

// Appends to a log file and follows a rotation: before each write the
// path is compared with the open file, and a renamed or removed one is
// replaced by a new file at the path (newsyslog and logrotate's
// "create" — no signal needed; logrotate's copytruncate needs nothing at
// all). Never throws once constructed: a log that cannot be written is
// reported once and given up, not the container's run. Thread-safe.
class Writer {
public:
  // Creates the missing directory of `path` (`dirMode`) and the file
  // (0640), owned by the caller; never through a symlink.
  Writer(const std::string &path, mode_t dirMode = 0750);
  ~Writer();
  Writer(const Writer &) = delete;
  Writer &operator=(const Writer &) = delete;
  bool ok() const { return fd_ >= 0; }
  const std::string &path() const { return path_; }
  void write(const char *data, size_t len);
  void write(const std::string &s) { write(s.data(), s.size()); }
private:
  bool openFile();
  std::string path_;
  int fd_ = -1;
  bool warned_ = false;
  std::mutex m_;
};

// The command's output, copied to the console log on its way to the
// terminal. A terminal on stdout: the command gets a pseudo-terminal
// (stdin too when it is a terminal, which is then in raw mode for the
// run) and keeps behaving as on a terminal — line editing, colours,
// window size; otherwise two pipes, stdout and stderr kept apart. A
// thread relays until the command is gone (and its output drained).
class Capture {
public:
  explicit Capture(Writer *log);
  ~Capture();
  Capture(const Capture &) = delete;
  Capture &operator=(const Capture &) = delete;
  // the descriptors the command gets as 0, 1, 2
  int in() const { return childIn_; }
  int out() const { return childOut_; }
  int err() const { return childErr_; }
  bool pty() const { return master_ >= 0; }
  // the command is gone: close our ends of its descriptors, drain what
  // is left (a background process of the jail that keeps it open is cut
  // off after a short quiet), stop the thread, restore the terminal
  void finish();
private:
  void relay();
  Writer *log_;
  int master_ = -1;                 // pty mode
  int outRead_ = -1, errRead_ = -1; // pipe mode
  int childIn_ = 0, childOut_ = 1, childErr_ = 2;
  bool ownChildIn_ = false, ownChildOut_ = false, ownChildErr_ = false;
  bool rawStdin_ = false;
  struct termios savedTermios_{};
  std::atomic<bool> stopping_{false};
  std::thread thread_;
  bool finished_ = false;
};

}
