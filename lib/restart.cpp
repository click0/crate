// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "restart.h"
#include "restart_pure.h"
#include "runtime_paths_pure.h"
#include "args.h"
#include "spec.h"
#include "commands.h"
#include "util.h"
#include "err.h"

#include <rang.hpp>
#include <yaml-cpp/yaml.h>

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <iostream>
#include <memory>

#define ERR(msg...) ERR2("restart policy", msg)

namespace Restart {

//
// the mark
//

bool Mark::set(const std::string &jailPath) {
  if (taken()) return false;
  const auto path = RestartPure::markPath(jailPath);
  if (path.empty())
    ERR(jailPath << " is no jail directory of crate's")
  // Locked from the start where open(2) can: an unlocked one is a dead
  // run's to `crate clean`
#ifdef O_EXLOCK
  const int lock = O_EXLOCK | O_NONBLOCK;
#else
  const int lock = 0;
#endif
  const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | lock, 0600);
  if (fd < 0)
    ERR("cannot create " << path << ": " << std::strerror(errno))
#ifndef O_EXLOCK
  (void)::flock(fd, LOCK_EX | LOCK_NB);
#endif
  // The one of the start before goes after the new one is there, and a stop
  // that came between the two took the old one
  const bool wanted = !taken();
  drop();
  path_ = path;
  fd_ = fd;
  if (!wanted) ::unlink(path.c_str());   // taken() stays true
  return wanted;
}

bool Mark::taken() const {
  struct stat sb;
  return fd_ >= 0 && ::fstat(fd_, &sb) == 0 && sb.st_nlink == 0;
}

void Mark::drop() {
  if (fd_ < 0) return;
  if (!taken()) ::unlink(path_.c_str());
  ::close(fd_);
  fd_ = -1;
}

void takeMark(const std::string &jailPath) {
  const auto path = RestartPure::markPath(jailPath);
  if (!path.empty()) ::unlink(path.c_str());   // none: a run without a policy
}

// The descriptor of the mark at `path`, -1 when it is none
static int openMark(const std::string &path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  struct stat sb;
  if (fd >= 0 && (::fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode))) {
    ::close(fd);
    return -1;
  }
  return fd;
}

static bool isLocked(int fd) {
  if (::flock(fd, LOCK_EX | LOCK_NB) == 0) {
    ::flock(fd, LOCK_UN);
    return false;
  }
  return errno == EWOULDBLOCK;
}

Waiting::~Waiting() {
  if (fd_ >= 0) ::close(fd_);
}

unsigned Waiting::take(const std::string &container) {
  const auto dir = RuntimePathsPure::perUserRoot((uint32_t)::geteuid());
  DIR *d = ::opendir(dir.c_str());
  if (!d) return 0;
  unsigned found = 0;
  std::string path;
  while (struct dirent *ent = ::readdir(d)) {
    if (container.empty() || RestartPure::containerOfMark(ent->d_name) != container) continue;
    const auto p = dir + "/" + ent->d_name;
    const int fd = openMark(p);
    if (fd < 0) continue;
    if (!isLocked(fd)) { ::close(fd); continue; }   // of a run that is gone
    found++;
    if (fd_ >= 0) ::close(fd_);
    fd_ = fd;
    path = p;
  }
  ::closedir(d);
  if (found == 1) ::unlink(path.c_str());
  return found;
}

bool Waiting::ended() const {
  return fd_ >= 0 && !isLocked(fd_);
}

bool isLeft(const std::string &path) {
  if (RestartPure::containerOfMark(path.substr(path.rfind('/') + 1)).empty()) return false;
  const int fd = openMark(path);
  if (fd < 0) return false;
  const bool left = !isLocked(fd);
  ::close(fd);
  return left;
}

//
// the loop
//

// The policy in the .crate; none: run once
static std::unique_ptr<Spec::RestartPolicy> policyOf(const std::string &crateFile) {
  std::unique_ptr<Spec::RestartPolicy> restartPolicy;
  if (crateFile.empty()) return restartPolicy;
  try {
    auto specYaml = Util::execCommandGetOutput(
      {"/usr/bin/tar", "xf", crateFile, "-O", "+CRATE.SPEC"},
      "extract spec for restart policy");
    auto specNode = YAML::Load(specYaml);
    if (specNode["restart"] || specNode["restart_policy"]) {
      auto key = specNode["restart"] ? "restart" : "restart_policy";
      restartPolicy = std::make_unique<Spec::RestartPolicy>();
      if (specNode[key].IsScalar()) {
        restartPolicy->policy = specNode[key].as<std::string>();
      } else if (specNode[key].IsMap()) {
        if (specNode[key]["policy"])
          restartPolicy->policy = specNode[key]["policy"].as<std::string>();
        if (specNode[key]["max_retries"])
          restartPolicy->maxRetries = specNode[key]["max_retries"].as<unsigned>();
        if (specNode[key]["delay"])
          restartPolicy->delaySec = specNode[key]["delay"].as<unsigned>();
      }
      // 1.1.46: the embedded spec was validated at create time, but an
      // older .crate may carry a typo — say so instead of "run once".
      const auto &pol = restartPolicy->policy;
      if (pol != "no" && !RestartPure::restarts(pol)) {
        std::cerr << rang::fg::yellow << "restart policy '" << pol
                  << "' is not one of no/on-failure/always/unless-stopped — treating as 'no'"
                  << rang::style::reset << std::endl;
        restartPolicy->policy = "no";
      }
      if (restartPolicy->delaySec == 0) restartPolicy->delaySec = 1;   // never a tight loop
    }
  } catch (...) {
    // If spec extraction fails, no restart policy — run once.
  }
  return restartPolicy;
}

// Between two starts. Ends early when the mark is taken away or a signal
// comes (returned; 0 otherwise). It was a sleep(3) a signal killed crate
// run in, and `crate stop` found nothing to stop.
static int pauseBetween(unsigned seconds, const Mark &mark) {
  sigset_t set, old;
  ::sigemptyset(&set);
  for (int sig : {SIGINT, SIGTERM, SIGHUP}) {
    struct sigaction sa;
    if (::sigaction(sig, nullptr, &sa) == 0 && sa.sa_handler != SIG_IGN)   // nohup
      ::sigaddset(&set, sig);
  }
  ::sigprocmask(SIG_BLOCK, &set, &old);
  RunAtEnd restore([&old]() { ::sigprocmask(SIG_SETMASK, &old, nullptr); });
  using Clock = std::chrono::steady_clock;
  const auto until = Clock::now() + std::chrono::seconds(seconds);
  const struct timespec tick = {0, 500 * 1000 * 1000};
  while (!mark.taken() && Clock::now() < until)
    if (const int sig = ::sigtimedwait(&set, nullptr, &tick); sig > 0)
      return sig;
  return 0;
}

bool runWithPolicy(const Args &args, int argc, char **argv, int &returnCode) {
  // For --warm-base runs there is no .crate file, and no restart policy:
  // operators wanting one should run the jail under a daemon (rc.d)
  // wrapper instead.
  const auto policy = policyOf(args.runCrateFile);
  if (!policy || policy->policy == "no")
    return runCrate(args, argc, argv, returnCode);

  const auto say = [&policy](const std::string &what) {
    std::cerr << rang::fg::yellow << "restart policy (" << policy->policy << "): " << what
              << rang::style::reset << std::endl;
  };
  Run run;
  for (unsigned attempt = 1;; attempt++) {
    run.signal = 0;
    const bool succ = runCrate(args, argc, argv, returnCode, &run);
    RestartPure::Ended ended;
    ended.code = returnCode;
    ended.signalled = run.signal != 0;
    ended.stopped = run.mark.taken();
    switch (RestartPure::next(policy->policy, policy->maxRetries, attempt, ended)) {
    case RestartPure::Next::Done:
      return succ;
    case RestartPure::Next::Stopped:
      say(ended.signalled ? "stopped by signal, not restarting" : "stopped by `crate stop`, not restarting");
      return succ;
    case RestartPure::Next::GiveUp:
      say(STR("max retries (" << policy->maxRetries << ") reached, giving up"));
      return succ;
    case RestartPure::Next::Again:
      break;
    }
    say(STR("restarting container (attempt " << attempt << "/" << policy->maxRetries << ") in "
            << policy->delaySec << "s..."));
    if (const int sig = pauseBetween(policy->delaySec, run.mark); sig != 0) {
      say("stopped by signal, not restarting");
      returnCode = 128 + sig;
      return succ;
    }
    if (run.mark.taken()) {
      say("stopped by `crate stop`, not restarting");
      return succ;
    }
  }
}

} // namespace Restart
