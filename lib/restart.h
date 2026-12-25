// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// 1.1.159: `crate run` with a `restart:` policy, and `crate stop` of it.
//
// `crate stop` signals the processes of the jail, not `crate run`, which
// knew a stop only by the exit status 130 or 143. A run with a policy now
// keeps a file beside its jail directory, the mark:
//   /var/run/crate/<uid>/jail-<name>-<hex>.restart
// It is there, locked (flock), as long as the run may start the container
// again; `crate stop` removes it first of all. Whoever may stop the jail
// may remove the file: its user, root, and crated. Nothing is signalled by
// a pid read from somewhere, nothing is written, and what is removed is an
// entry of the directory of the jail's own user, so a name or a path the
// user chose cannot turn root against anything else.
//

#include <string>

class Args;

namespace Restart {

// A run's side.
class Mark {
public:
  Mark() = default;
  ~Mark() { drop(); }
  Mark(const Mark &) = delete;
  Mark &operator=(const Mark &) = delete;
  // For the start in `jailPath`, in place of the one of the start before.
  // False when that one has been taken away: this start is not wanted.
  bool set(const std::string &jailPath);
  bool taken() const;   // `crate stop` removed it
  void drop();
private:
  std::string path_;
  int fd_ = -1;
};

// What runCrate and the loop around it tell each other.
struct Run {
  Mark mark;
  int  signal = 0;   // crate run got it, and it ended the run
};

// `crate run`: run the container, and again as its `restart:` policy says.
// returnCode: of the last run, 128+N after signal N to crate run itself.
bool runWithPolicy(const Args &args, int argc, char **argv, int &returnCode);

// `crate stop`'s side: the run of the jail in `jailPath` does not start it again.
void takeMark(const std::string &jailPath);

// A run of the caller's that has no jail right now: it waits between two
// starts, or makes the next jail.
class Waiting {
public:
  Waiting() = default;
  ~Waiting();
  Waiting(const Waiting &) = delete;
  Waiting &operator=(const Waiting &) = delete;
  // Takes the mark of the container's run away. How many runs there are of
  // it: taken only when it is one.
  unsigned take(const std::string &container);
  bool ended() const;   // the run is gone
private:
  int fd_ = -1;
};

// `crate clean`: whether `path` is the mark of a run that is gone
bool isLeft(const std::string &path);

} // namespace Restart
