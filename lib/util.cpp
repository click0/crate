// Copyright (C) 2019 by Yuri Victorovich <github.com/yurivict>. All rights reserved.
// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "util.h"
#include "zfs_ops.h"
#include "pathnames.h"
#include "err.h"

#include <string>
#include <vector>
#include <set>
#include <map>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <functional>
#include <filesystem>
#include <algorithm>
#include <cctype>
#include <cstring>   // 1.1.136: strcmp

#include <rang.hpp>

#include <stdlib.h>
#include <stdio.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sha256.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/linker.h>
#include <sys/module.h>   // 1.1.82: modfind
#include <kenv.h>   // 1.1.81
#include <sys/wait.h>
#include <signal.h>
#include <poll.h>     // 1.1.157: execCommandCapture
#include <pthread.h>
#include <pwd.h>
#include <fnmatch.h>

extern char **environ;   // 1.1.116: childEnv (at file scope: in namespace Util it would be Util::environ)


#define SYSCALL(res, syscall, arg ...) Util::ckSyscallError(res, syscall, arg)

static uid_t myuid = ::getuid();

// consts (sepFilePath/sepFileExt moved to lib/util_pure.cpp)

// OnDestroy/RunAtEnd

OnDestroy::OnDestroy(const std::function<void()> &newFnAction) : fnAction(newFnAction) { }

OnDestroy::~OnDestroy() {
  // releasing the resource in destructor, likely cumulative after some exception, catch the potential exception here
  try {
    fnAction();
  } catch (const Exception &e) {
    std::cerr << rang::fg::yellow << "EXCEPTION while another error is in progress: " << e.what() << rang::style::reset << std::endl;
  } catch (const std::exception& e) {
    std::cerr << "EXCEPTION while another error is in progress (std::exception):" << rang::fg::red << e.what() << rang::style::reset << std::endl;
  } catch (...) {
    std::cerr << rang::fg::red << "UNKNOWN EXCEPTION while another error is in progress: " << rang::style::reset << std::endl;
  }
}

void OnDestroy::doNow() {
  fnAction(); // releasing the resource in a regular way: let exceptions propagate
  fnAction = []() { };
}

RunAtEnd::RunAtEnd()
{ }

RunAtEnd::RunAtEnd(const std::function<void()> &newFnAction)
: std::unique_ptr<OnDestroy>(new OnDestroy(newFnAction))
{ }

void RunAtEnd::reset(const std::function<void()> &newFnAction) {
  std::unique_ptr<OnDestroy>::reset(new OnDestroy(newFnAction));
}

void RunAtEnd::doNow() {
  // 1.1.70: a handle that was never armed is a no-op. The success path of
  // `crate run` calls doNow() on handles that are armed only in some
  // configurations (killXephyrAtEnd without x11/gui, destroyJailDir for a
  // --warm-base run, destroyAutoBridgeAtEnd for an existing bridge, the
  // fw-slot / fw-lease pair, ...): get() was null and every such run died
  // with SIGSEGV right after the jail was removed, skipping the unmounts,
  // the network teardown and the jail directory removal.
  if (auto *p = get())
    p->doNow();
}


namespace Util {

// Convert vector<string> argv to char*[] for execv
static std::vector<char*> toExecArgv(const std::vector<std::string> &argv) {
  std::vector<char*> cargv;
  cargv.reserve(argv.size() + 1);
  for (auto &a : argv)
    cargv.push_back(const_cast<char*>(a.c_str()));
  cargv.push_back(nullptr);
  return cargv;
}

// 1.1.116: the environment of a child that gets `extra` on top of crate's
// own (an entry of `extra` replaces crate's of the same name). Built in the
// parent, like the argv: nothing is allocated between fork and exec.
// Empty when there is no extra — the child then uses execv as before.
static std::vector<std::string> childEnv(const std::vector<std::string> &extra) {
  std::vector<std::string> env;
  if (extra.empty())
    return env;
  auto nameOf = [](const std::string &e) { return e.substr(0, e.find('=')); };
  for (char **e = environ; e && *e; e++) {
    std::string entry(*e);
    bool replaced = false;
    for (const auto &x : extra)
      if (nameOf(x) == nameOf(entry)) { replaced = true; break; }
    if (!replaced)
      env.push_back(std::move(entry));
  }
  env.insert(env.end(), extra.begin(), extra.end());
  return env;
}

// execv, or execve with `envp` when it is not empty (childEnv)
static inline void execChild(std::vector<char*> &cargv, std::vector<char*> &envp) {
  if (envp.size() > 1)
    ::execve(cargv[0], cargv.data(), envp.data());
  else
    ::execv(cargv[0], cargv.data());
}

// 1.1.70: called in every child below right before execv. These helpers
// run jexec(8) for /etc/rc, ifconfig and the like, so whatever descriptor
// the parent holds without close-on-exec (a library's socket, a file a
// thread opened concurrently) used to reach long-lived processes inside
// the jail. Nothing passes descriptors above stderr through these helpers.
static inline void closeInheritedFds() {
  ::closefrom(STDERR_FILENO + 1);
}

void execCommand(const std::vector<std::string> &argv, const std::string &what,
                 const std::vector<std::string> &env) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  auto cargv = toExecArgv(argv);
  auto envs = childEnv(env);
  auto envp = toExecArgv(envs);
  pid_t pid = ::fork();
  if (pid == -1)
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(errno))
  if (pid == 0) {
    // child
    closeInheritedFds();
    execChild(cargv, envp);
    ::_exit(127); // exec failed
  }
  // parent: wait for child
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    ERR2("exec command", "'" << what << "' failed with exit status " << code)
  }
}

void execCommandWithInput(const std::vector<std::string> &argv, const std::string &input,
                          const std::string &what) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  auto cargv = toExecArgv(argv);
  int pfd[2];
  if (::pipe2(pfd, O_CLOEXEC) == -1)
    ERR2("exec command", "pipe() failed for '" << what << "': " << strerror(errno))
  pid_t pid = ::fork();
  if (pid == -1) {
    int e = errno;
    ::close(pfd[0]); ::close(pfd[1]);
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(e))
  }
  if (pid == 0) {
    // child: read end becomes stdin; CLOEXEC closes the originals on exec
    if (::dup2(pfd[0], STDIN_FILENO) < 0)
      ::_exit(126);
    closeInheritedFds();
    ::execv(cargv[0], cargv.data());
    ::_exit(127);
  }
  ::close(pfd[0]);
  // Feed the input. Block SIGPIPE for this thread while writing so a
  // child that died early yields EPIPE (reported below via its exit
  // status) instead of killing the whole process; the CLI does not
  // ignore SIGPIPE globally the way crated does.
  sigset_t block, old;
  sigemptyset(&block);
  sigaddset(&block, SIGPIPE);
  pthread_sigmask(SIG_BLOCK, &block, &old);
  bool writeFailed = false;
  size_t off = 0;
  while (off < input.size()) {
    ssize_t n = ::write(pfd[1], input.data() + off, input.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      writeFailed = true;
      break;
    }
    off += (size_t)n;
  }
  ::close(pfd[1]);
  {
    // Consume a SIGPIPE that became pending while blocked, then restore.
    sigset_t pending;
    sigpending(&pending);
    if (sigismember(&pending, SIGPIPE)) {
      struct timespec zero{0, 0};
      (void)::sigtimedwait(&block, nullptr, &zero);
    }
    pthread_sigmask(SIG_SETMASK, &old, nullptr);
  }
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    ERR2("exec command", "'" << what << "' failed with exit status " << code)
  }
  if (writeFailed)
    ERR2("exec command", "'" << what << "' exited 0 but did not consume its input")
}

void execCommandLogged(const std::vector<std::string> &argv, const std::string &what,
                       const std::string &logFile, const std::vector<std::string> &env) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  if (logFile.empty()) { execCommand(argv, what, env); return; }
  auto cargv = toExecArgv(argv);
  auto envs = childEnv(env);
  auto envp = toExecArgv(envs);
  pid_t pid = ::fork();
  if (pid == -1)
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(errno))
  if (pid == 0) {
    int fd = ::open(logFile.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0)
      ::_exit(126);
    if (::dup2(fd, STDOUT_FILENO) < 0 || ::dup2(fd, STDERR_FILENO) < 0)
      ::_exit(126);
    ::close(fd);
    closeInheritedFds();
    execChild(cargv, envp);
    ::_exit(127);
  }
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    ERR2("exec command", "'" << what << "' failed with exit status " << code
         << " — output captured in " << logFile)
  }
}

int execCommandGetStatus(const std::vector<std::string> &argv, const std::string &what,
                         const std::vector<std::string> &env) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  auto cargv = toExecArgv(argv);
  auto envs = childEnv(env);
  auto envp = toExecArgv(envs);
  pid_t pid = ::fork();
  if (pid == -1)
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(errno))
  if (pid == 0) {
    // child
    closeInheritedFds();
    execChild(cargv, envp);
    ::_exit(127); // exec failed
  }
  // parent: wait for child, return raw wait status
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  return status;
}

// 1.1.110: a probe (`zfs list <name>`): stdout and stderr to /dev/null,
// the raw wait status back — "does not exist" is an answer, not an error
// to print.
int execCommandQuietStatus(const std::vector<std::string> &argv, const std::string &what) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  auto cargv = toExecArgv(argv);
  pid_t pid = ::fork();
  if (pid == -1)
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(errno))
  if (pid == 0) {
    int null = ::open("/dev/null", O_RDWR);
    if (null >= 0) {
      ::dup2(null, STDOUT_FILENO);
      ::dup2(null, STDERR_FILENO);
      if (null > STDERR_FILENO) ::close(null);
    }
    closeInheritedFds();
    ::execv(cargv[0], cargv.data());
    ::_exit(127);
  }
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  return status;
}

std::string execCommandGetOutput(const std::vector<std::string> &argv, const std::string &what) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  int pipefd[2];
  // 1.1.26: O_CLOEXEC. Without it the pipe's WRITE end leaked into every
  // other child crated forked concurrently on another thread (the
  // control-socket `crate run` supervisor, ws-console shells — both
  // long-lived), so the read loop below waited for an EOF that only
  // arrived when THAT unrelated child exited: request threads hung for
  // the lifetime of a jail. dup2() below clears CLOEXEC on the target
  // fd, so the intended child still gets its stdout.
  if (::pipe2(pipefd, O_CLOEXEC) == -1)
    ERR2("exec command", "pipe failed for '" << what << "': " << strerror(errno))
  UniqueFd pipeRead(pipefd[0]), pipeWrite(pipefd[1]);
  auto cargv = toExecArgv(argv);
  pid_t pid = ::fork();
  if (pid == -1)
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(errno))
  if (pid == 0) {
    // child: redirect stdout to pipe write end (no RAII in child — exec replaces process)
    ::close(pipeRead.release());
    ::dup2(pipeWrite.get(), STDOUT_FILENO);
    ::close(pipeWrite.release());
    closeInheritedFds();
    ::execv(cargv[0], cargv.data());
    ::_exit(127);
  }
  // parent: read from pipe read end
  pipeWrite.reset(); // close write end
  std::ostringstream ss;
  char buf[4096];
  ssize_t nbytes;
  while ((nbytes = ::read(pipeRead.get(), buf, sizeof(buf))) > 0)
    ss.write(buf, nbytes);
  pipeRead.reset(); // close read end
  // wait for child
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    ERR2("exec command", "'" << what << "' failed with exit status " << code)
  }
  return ss.str();
}

CommandResult execCommandCapture(const std::vector<std::string> &argv, const std::string &what) {
  if (argv.empty())
    ERR2("exec command", "empty argv for: " << what)
  int outPipe[2], errPipe[2];
  if (::pipe2(outPipe, O_CLOEXEC) == -1)
    ERR2("exec command", "pipe failed for '" << what << "': " << strerror(errno))
  UniqueFd outRead(outPipe[0]), outWrite(outPipe[1]);
  if (::pipe2(errPipe, O_CLOEXEC) == -1)
    ERR2("exec command", "pipe failed for '" << what << "': " << strerror(errno))
  UniqueFd errRead(errPipe[0]), errWrite(errPipe[1]);
  auto cargv = toExecArgv(argv);
  pid_t pid = ::fork();
  if (pid == -1)
    ERR2("exec command", "fork failed for '" << what << "': " << strerror(errno))
  if (pid == 0) {
    int null = ::open("/dev/null", O_RDONLY);
    if (null == -1) ::_exit(127);
    ::dup2(null, STDIN_FILENO);
    ::dup2(outWrite.get(), STDOUT_FILENO);
    ::dup2(errWrite.get(), STDERR_FILENO);
    closeInheritedFds();
    ::execv(cargv[0], cargv.data());
    ::_exit(127);
  }
  outWrite.reset();
  errWrite.reset();
  CommandResult res;
  // both at once: a child that fills one pipe while we read the other hangs
  struct pollfd fds[2] = {{outRead.get(), POLLIN, 0}, {errRead.get(), POLLIN, 0}};
  std::string *into[2] = {&res.out, &res.err};
  while (fds[0].fd >= 0 || fds[1].fd >= 0) {
    if (::poll(fds, 2, -1) == -1) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < 2; i++) {
      if (fds[i].fd < 0 || fds[i].revents == 0) continue;
      char buf[4096];
      const ssize_t n = ::read(fds[i].fd, buf, sizeof(buf));
      if (n > 0) into[i]->append(buf, (size_t)n);
      else if (n == 0 || errno != EINTR) fds[i].fd = -1;   // poll skips it
    }
  }
  outRead.reset();
  errRead.reset();
  int status;
  while (::waitpid(pid, &status, 0) == -1) {
    if (errno != EINTR)
      ERR2("exec command", "waitpid failed for '" << what << "': " << strerror(errno))
  }
  res.status = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return res;
}

// Internal: run a pipeline of commands, optionally capturing last stdout into a string
static std::string execPipelineImpl(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                                    const std::string &stdinFile, const std::string &stdoutFile, bool capture,
                                    bool stdoutPrivate = false, std::vector<int> *statuses = nullptr) {
  if (cmds.empty())
    ERR2("exec pipeline", "empty pipeline for: " << what)

  // 1.1.71: the output file is opened here, by the parent (the last child
  // did it, and a failure there was only "pipeline failed"), never through
  // a symlink — like writeFile / appendFile. A private output is a new
  // file, 0600: backup / export streams used to land 0644 and through a
  // link planted in /tmp.
  int outFd = -1;
  if (!stdoutFile.empty()) {
    outFd = stdoutPrivate
      ? ::open(stdoutFile.c_str(), O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600)
      : ::open(stdoutFile.c_str(), O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC, 0644);
    if (outFd == -1)
      ERR2("exec pipeline", "cannot create '" << stdoutFile << "' for '" << what << "': " << strerror(errno))
  }
  RunAtEnd outGuard([&]() { if (outFd >= 0) ::close(outFd); });

  int n = cmds.size();
  // Create n-1 pipes
  std::vector<int> pipefds(2 * (n - 1));
  for (int i = 0; i < n - 1; i++) {
    if (::pipe2(&pipefds[2*i], O_CLOEXEC) == -1) {   // 1.1.26: CLOEXEC, see execCommandGetOutput
      // Close already-created pipes on failure
      for (int j = 0; j < 2*i; j++) ::close(pipefds[j]);
      ERR2("exec pipeline", "pipe() failed for '" << what << "': " << strerror(errno))
    }
  }

  // Capture pipe for last process stdout (when capture=true)
  int capturePipe[2] = {-1, -1};
  if (capture) {
    if (::pipe2(capturePipe, O_CLOEXEC) == -1) {     // 1.1.26: CLOEXEC
      for (auto fd : pipefds) ::close(fd);
      ERR2("exec pipeline", "pipe() failed for capture: " << strerror(errno))
    }
  }

  // Scope guard: close all pipe fds if an exception occurs during fork
  bool pipesClosedByParent = false;
  RunAtEnd pipeGuard([&]() {
    if (!pipesClosedByParent) {
      for (auto fd : pipefds) if (fd >= 0) ::close(fd);
      if (capturePipe[0] >= 0) ::close(capturePipe[0]);
      if (capturePipe[1] >= 0) ::close(capturePipe[1]);
    }
  });

  // Fork children
  std::vector<pid_t> pids(n);
  for (int i = 0; i < n; i++) {
    auto cargv = toExecArgv(cmds[i]);
    pid_t pid = ::fork();
    if (pid == -1) {
      int e = errno;
      // 1.1.51: children 0..i-1 are already running — stop and reap them
      // instead of leaving zombies / a half pipeline behind.
      for (int j = 0; j < i; j++) {
        ::kill(pids[j], SIGTERM);
        int st = 0;
        while (::waitpid(pids[j], &st, 0) == -1 && errno == EINTR) {}
      }
      ERR2("exec pipeline", "fork() failed for '" << what << "': " << strerror(e))
    }
    if (pid == 0) {
      // child i
      // stdin: from previous pipe or stdinFile (for first)
      if (i == 0 && !stdinFile.empty()) {
        int fd = ::open(stdinFile.c_str(), O_RDONLY);
        if (fd == -1) ::_exit(127);
        ::dup2(fd, STDIN_FILENO);
        ::close(fd);
      } else if (i > 0) {
        ::dup2(pipefds[2*(i-1)], STDIN_FILENO);
      }
      // stdout: to next pipe, or stdoutFile/capture (for last)
      if (i < n - 1) {
        ::dup2(pipefds[2*i+1], STDOUT_FILENO);
      } else {
        if (outFd >= 0) {
          ::dup2(outFd, STDOUT_FILENO);   // the copy has no close-on-exec
        } else if (capture) {
          ::dup2(capturePipe[1], STDOUT_FILENO);
        }
      }
      // close all pipe fds in child
      for (auto fd : pipefds) ::close(fd);
      if (capturePipe[0] >= 0) ::close(capturePipe[0]);
      if (capturePipe[1] >= 0) ::close(capturePipe[1]);
      closeInheritedFds();
      ::execv(cargv[0], cargv.data());
      ::_exit(127);
    }
    pids[i] = pid;
  }

  // Parent: close all pipe fds (scope guard no longer needed)
  if (outFd >= 0) { ::close(outFd); outFd = -1; }
  pipesClosedByParent = true;
  for (auto fd : pipefds) ::close(fd);
  if (capturePipe[1] >= 0) ::close(capturePipe[1]);

  // Read captured output if needed
  std::ostringstream ss;
  if (capture) {
    char buf[4096];
    ssize_t nbytes;
    while ((nbytes = ::read(capturePipe[0], buf, sizeof(buf))) > 0)
      ss.write(buf, nbytes);
    ::close(capturePipe[0]);
  }

  // Wait for all children
  bool failed = false;
  if (statuses) statuses->clear();
  for (int i = 0; i < n; i++) {
    int status;
    while (::waitpid(pids[i], &status, 0) == -1) {
      if (errno != EINTR)
        ERR2("exec pipeline", "waitpid failed for '" << what << "': " << strerror(errno))
    }
    if (statuses) statuses->push_back(WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
      failed = true;
  }
  if (failed)
    ERR2("exec pipeline", "'" << what << "' pipeline failed")

  return ss.str();
}

void execPipeline(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                  const std::string &stdinFile, const std::string &stdoutFile,
                  std::vector<int> *statuses) {
  execPipelineImpl(cmds, what, stdinFile, stdoutFile, false, false, statuses);
}

void execPipelineToPrivateFile(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                               const std::string &stdoutFile) {
  execPipelineImpl(cmds, what, "", stdoutFile, false, true);
}

std::string execPipelineGetOutput(const std::vector<std::vector<std::string>> &cmds, const std::string &what,
                                  const std::string &stdinFile) {
  return execPipelineImpl(cmds, what, stdinFile, "", true);
}

void ckSyscallError(int res, const char *syscall, const char *arg, const std::function<bool(int)> whiteWash) {
  if (res == -1 && !whiteWash(errno))
    ERR2("system call", "'" << syscall << "' failed, arg=" << arg << ": " << strerror(errno))
}

std::string tmSecMs() {
  static bool firstTime = true;
  static timeval tpStart;
  if (firstTime) {
    gettimeofday(&tpStart, NULL);
    firstTime = false;
  }

  struct timeval tp;
  gettimeofday(&tp, NULL);

  auto sec = tp.tv_sec - tpStart.tv_sec;
  auto usec = tp.tv_usec - tpStart.tv_usec;
  if (usec < 0) {
    sec--;
    usec += 1000000;
  }

  return STR(sec << "." << std::setw(3) << std::setfill('0') << usec/1000);
}

// filePathToBareName, filePathToFileName moved to lib/util_pure.cpp

int getSysctlInt(const char *name) {
  int value;
  size_t size = sizeof(value);

  SYSCALL(::sysctlbyname(name, &value, &size, nullptr, 0), "sysctlbyname (get int)", name);

  return value;
}

unsigned long long getSysctlUInt64(const char *name) {
  // Zero-initialised so a 4-byte node (e.g. hw.physmem on i386) fills
  // only the low bytes and the high bytes stay 0 (little-endian).
  unsigned long long value = 0;
  size_t size = sizeof(value);

  SYSCALL(::sysctlbyname(name, &value, &size, nullptr, 0), "sysctlbyname (get u64)", name);

  return value;
}

void setSysctlInt(const char *name, int value) {
  SYSCALL(::sysctlbyname(name, nullptr, nullptr, &value, sizeof(value)), "sysctlbyname (set int)", name);
}

std::string getSysctlString(const char *name) {
  char buf[256];
  size_t size = sizeof(buf) - 1;
  SYSCALL(::sysctlbyname(name, buf, &size, nullptr, 0), "sysctlbyname (get string)", name);
  buf[size] = 0;
  return buf;
}

bool kernelModuleIsLoaded(const char *name) {
  return ::kldfind(name) != -1 || ::modfind(name) != -1;
}

void ensureKernelModuleIsLoaded(const char *name) {
  // 1.1.57: an already-loaded module needs no kldload (which an
  // unprivileged crate cannot do — EPERM); when it is missing and we are
  // not root, say what to load instead of failing on the syscall.
  // 1.1.82: modfind too — GENERIC has `device vlan` (and others)
  // compiled in: there is no if_vlan.ko to find, so an unprivileged
  // crate was told to `kldload if_vlan` on a kernel that already had it.
  if (kernelModuleIsLoaded(name)) return;
  if (::geteuid() != 0)
    throw std::runtime_error(std::string("kernel module ") + name
                             + " is not loaded; load it on the host as root: kldload " + name);
  SYSCALL(::kldload(name), "kldload", name, [](int err) {return err == EEXIST;});
}

void ensureIpfwModuleIsLoaded(const char *module, const char *what) {
  // ipfw itself: a module, or compiled into the kernel (its sysctl node)
  size_t len = 0;
  const bool ipfwPresent = ::kldfind("ipfw") != -1 ||
                           ::sysctlbyname("net.inet.ip.fw.enable", nullptr, &len, nullptr, 0) == 0;
  // 1.1.164: both are asked for. ipfw_nat.ko brings ipfw.ko with it;
  // dummynet.ko does not (pf shapes with it too, dnctl(8)) — a host can
  // have dummynet and no ipfw.
  const bool modulePresent = ::kldfind(module) != -1 || kernelModuleIsLoaded(module);
  if (ipfwPresent && modulePresent) return;
  if (::geteuid() != 0)
    throw std::runtime_error(ipfwModuleLoadAdvice(module, ipfwPresent));
  if (!ipfwPresent) {
    static char name[] = "net.inet.ip.fw.default_to_accept";
    char cur[16];
    if (::kenv(KENV_GET, name, cur, sizeof(cur)) == -1) {   // not set by the operator
      static char one[] = "1";
      if (::kenv(KENV_SET, name, one, sizeof(one)) == -1)
        throw std::runtime_error(std::string("ipfw is not loaded and its default rule is deny-all, "
          "which would cut this host off the network; setting net.inet.ip.fw.default_to_accept "
          "failed (") + strerror(errno) + ") — " + ipfwModuleLoadAdvice(module, false));
      std::cerr << rang::fg::yellow
                << "net: this host had no ipfw; loading it for " << what << " with "
                   "net.inet.ip.fw.default_to_accept=1, so the host's own traffic stays as it was "
                   "(ipfw's default is deny-all). For a firewall policy of your own, configure "
                   "ipfw (rc.conf firewall_enable / firewall_type) or pf."
                << rang::style::reset << std::endl;
    }
    SYSCALL(::kldload("ipfw"), "kldload", "ipfw", [](int err) {return err == EEXIST;});
  }
  if (!modulePresent)
    SYSCALL(::kldload(module), "kldload", module, [](int err) {return err == EEXIST;});
}

void ensureIpfwNatIsLoaded() {
  ensureIpfwModuleIsLoaded("ipfw_nat", "NAT");
}

long getSysctlLong(const char *name, long fallback) {
  long value = 0;   // a 4-byte node fills the low bytes (little-endian)
  size_t size = sizeof(value);
  if (::sysctlbyname(name, &value, &size, nullptr, 0) != 0) return fallback;
  return value;
}

int getFreeBSDMajorVersion() {
  auto osrelease = getSysctlString("kern.osrelease");
  try { return std::stoi(osrelease); } catch (...) { return 0; }
}

std::string gethostname() {
  char name[256];
  SYSCALL(::gethostname(name, sizeof(name)), "gethostname", "");
  return name;
}

// splitString, stripTrailingSpace, toUInt moved to lib/util_pure.cpp

// pathSubstituteVarsInPath, pathSubstituteVarsInString moved to lib/util_pure.cpp

// reverseVector, shellQuote, safePath moved to lib/util_pure.cpp

std::string randomHex(int bytes) {
  std::vector<unsigned char> buf(bytes);
  ::arc4random_buf(buf.data(), buf.size());
  std::ostringstream ss;
  ss << std::hex << std::setfill('0');
  for (auto b : buf)
    ss << std::setw(2) << static_cast<int>(b);
  return ss.str();
}

std::string sha256hex(const std::string &input) {
  char hex[SHA256_DIGEST_STRING_LENGTH];
  SHA256_Data(reinterpret_cast<const uint8_t*>(input.data()), input.size(), hex);
  return std::string(hex);
}

// isUrl moved to lib/util_pure.cpp

std::string fetchUrl(const std::string &url, const std::string &destDir, const std::vector<std::string> &env) {
  // Extract filename from URL
  auto slash = url.rfind('/');
  std::string fname = (slash != std::string::npos && slash + 1 < url.size())
    ? url.substr(slash + 1) : "downloaded-spec.yml";
  // Strip query string
  auto q = fname.find('?');
  if (q != std::string::npos) fname = fname.substr(0, q);
  if (fname.empty()) fname = "downloaded-spec.yml";

  auto destPath = destDir + "/" + fname;
  execCommand({CRATE_PATH_FETCH, "-q", "-o", destPath, url}, "fetch URL", env);
  return destPath;
}

bool interfaceExists(const std::string &ifaceName) {
  struct ifaddrs *ifap;
  if (::getifaddrs(&ifap) == -1)
    return false;
  bool found = false;
  for (struct ifaddrs *a = ifap; a; a = a->ifa_next) {
    if (ifaceName == a->ifa_name) {
      found = true;
      break;
    }
  }
  ::freeifaddrs(ifap);
  return found;
}

namespace Fs {

namespace fs = std::filesystem;

// fileExists, dirExists moved to lib/util_pure.cpp

std::vector<std::string> readFileLines(int fd) {
  std::vector<std::string> lines;

  // dup() the fd because fdopen()/fclose() takes ownership and closes it,
  // but the caller (e.g. FwUsers) still needs the original fd afterwards
  int dupfd = ::dup(fd);
  if (dupfd == -1)
    ERR2("read file", "dup failed: " << strerror(errno))
  // seek to start so we read from the beginning
  if (::lseek(dupfd, 0, SEEK_SET) == -1) {
    ::close(dupfd);
    ERR2("read file", "lseek failed: " << strerror(errno))
  }
  FILE *file = ::fdopen(dupfd, "r");
  if (file == nullptr) {
    ::close(dupfd);
    ERR2("read file", "fdopen failed: " << strerror(errno))
  }
  char *line = nullptr;
  size_t len = 0;
  ssize_t nread;
  // read lines
  while ((nread = ::getline(&line, &len, file)) != -1)
    lines.push_back(line);
  // error?
  if (::ferror(file)) {
    ::free(line);
    ::fclose(file);
    ERR2("read file", "reading file failed")
  }
  // clean up
  ::free(line);
  ::fclose(file); // closes dupfd, original fd is unaffected

  return lines;
}

size_t getFileSize(int fd) {
  struct stat sb;
  if (::fstat(fd, &sb) == -1)
    ERR2("get file size", STR("failed to stat the file: " << strerror(errno)))
  return sb.st_size;
}

void writeFile(const std::string &data, int fd) {
  // 1.1.27: do NOT close the caller's fd on error. Callers (FwUsers /
  // FwSlots / GuiRegistry::unlock) pass their flock'd context fd and
  // close it themselves; closing it here meant a double close — EBADF
  // at best, and in the multithreaded daemon closing an fd number
  // another thread had just been handed.
  auto res = ::write(fd, data.c_str(), data.size());
  if (res == -1) {
    ERR2("write file", "failed to write file: " << strerror(errno))
  } else if (res != (int)data.size()) {
    ERR2("write file", "short write in file, attempted to write " << data.size() << " bytes, actually wrote only " << res << " bytes")
  }
}

void writeFile(const std::string &data, const std::string &file) {
  int fd;
  SYSCALL(fd = ::open(file.c_str(), O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW, 0644), "open", file.c_str());

  writeFile(data, fd);

  SYSCALL(::close(fd), "close", file.c_str());
}

void appendFile(const std::string &data, const std::string &file) {
  int fd;
  SYSCALL(fd = ::open(file.c_str(), O_WRONLY|O_CREAT|O_APPEND|O_NOFOLLOW, 0644), "open", file.c_str());

  writeFile(data, fd);

  SYSCALL(::close(fd), "close", file.c_str());
}

void chmod(const std::string &path, mode_t mode) {
  SYSCALL(::chmod(path.c_str(), mode), "chmod", path.c_str());
}

void chown(const std::string &path, uid_t owner, gid_t group) {
  SYSCALL(::chown(path.c_str(), owner, group), "chown", path.c_str());
}

void link(const std::string &name1, const std::string &name2) {
  SYSCALL(::link(name1.c_str(), name2.c_str()), "link", name1.c_str());
}

void unlink(const std::string &file) {
  auto res = ::unlink(file.c_str());
  if (res == -1 && errno == EPERM) { // this unlink function clears the schg extended flag in case of EPERM, because in our context EPERM often indicates schg
    SYSCALL(::chflags(file.c_str(), 0/*flags*/), "chflags", file.c_str());
    SYSCALL(::unlink(file.c_str()), "unlink (2)", file.c_str()); // repeat the unlink call
    return;
  }
  SYSCALL(res, "unlink (1)", file.c_str());
}

void mkdir(const std::string &dir, mode_t mode) {
  SYSCALL(::mkdir(dir.c_str(), mode), "mkdir", dir.c_str());
}

void mkdirIfNotExists(const std::string &dir, mode_t mode) {
  if (::mkdir(dir.c_str(), mode) == 0)
    return;
  if (errno == EEXIST)
    return;
  SYSCALL(-1, "mkdir", dir.c_str());
}

void rmdir(const std::string &dir) {
  auto res = ::rmdir(dir.c_str());
  if (res == -1 && errno == EPERM) { // this rmdir function clears the schg extended flag in case of EPERM, because in our context EPERM often indicates schg
    SYSCALL(::chflags(dir.c_str(), 0/*flags*/), "chflags", dir.c_str());
    SYSCALL(::rmdir(dir.c_str()), "rmdir (2)", dir.c_str()); // repeat the rmdir call
    return;
  }
  SYSCALL(res, "rmdir (1)", dir.c_str());
}

void rmdirFlat(const std::string &dir) {
  for (const auto &entry : fs::directory_iterator(dir))
    unlink(entry.path());
  rmdir(dir);
}

std::vector<std::string> mountsUnder(const std::string &path, const char *fstype) {
  std::vector<std::string> out;
#ifdef __FreeBSD__
  std::string p = path;
  while (p.size() > 1 && p.back() == '/') p.pop_back();
  int n = ::getfsstat(nullptr, 0, MNT_NOWAIT);
  if (n <= 0) return out;
  std::vector<struct statfs> buf((size_t)n + 16);
  n = ::getfsstat(buf.data(), (long)(buf.size() * sizeof(struct statfs)), MNT_NOWAIT);
  for (int i = 0; i < n; i++) {
    if (fstype && std::strcmp(buf[(size_t)i].f_fstypename, fstype) != 0) continue;   // 1.1.136
    const std::string on = buf[(size_t)i].f_mntonname;
    if (on == p || (on.size() > p.size() && on.compare(0, p.size(), p) == 0 && on[p.size()] == '/'))
      out.push_back(on);
  }
#else
  (void)path;
  (void)fstype;
#endif
  return out;
}

bool listMounts(std::vector<MountEntry> &out) {
  out.clear();
#ifdef __FreeBSD__
  int n = ::getfsstat(nullptr, 0, MNT_NOWAIT);
  if (n < 0) return false;
  std::vector<struct statfs> buf((size_t)n + 16);
  n = ::getfsstat(buf.data(), (long)(buf.size() * sizeof(struct statfs)), MNT_NOWAIT);
  if (n < 0 || (size_t)n >= buf.size()) return false;   // it may have been cut short
  for (size_t i = 0; i < (size_t)n; i++)
    out.push_back({buf[i].f_fstypename, buf[i].f_mntonname, buf[i].f_mntfromname,
                   "FSID:" + std::to_string(buf[i].f_fsid.val[0]) + ":" + std::to_string(buf[i].f_fsid.val[1])});
  return true;
#else
  return false;
#endif
}

namespace {
// 1.1.72: never into another file system. A directory whose st_dev
// differs from the tree's is a mount point (nullfs reports its own
// fsid), and what is mounted there is not ours to delete.
void rmdirHierOnDev(const std::string &dir, dev_t dev) {
  for (const auto &entry : fs::directory_iterator(dir)) {
    const std::string p = entry.path().string();
    struct stat st;
    if (::lstat(p.c_str(), &st) != 0)
      ERR2("remove directory", "cannot stat '" << p << "': " << strerror(errno))
    if (S_ISDIR(st.st_mode)) {
      if (st.st_dev != dev)
        ERR2("remove directory", "'" << p << "' is a mount point — not removing what is mounted "
             "there; unmount it and run again")
      rmdirHierOnDev(p, dev);
    } else {
      unlink(p);
    }
  }
  rmdir(dir);
}
} // namespace

void rmdirHier(const std::string &dir) {
  // 1.1.72: the walk used to descend into mount points — `crate clean`
  // emptied the host's /var/cache/pkg (a killed `crate create`) or the
  // $HOME shares of a crashed `crate run`, and a run teardown whose
  // unmount had failed walked its read-write shares as root. Refuse the
  // whole tree when anything is mounted under it (nothing is deleted),
  // and stay on its file system anyway.
  struct stat top;
  if (::lstat(dir.c_str(), &top) != 0)
    ERR2("remove directory", "cannot stat '" << dir << "': " << strerror(errno))
  if (S_ISLNK(top.st_mode)) {   // a link is removed, never followed
    unlink(dir);
    return;
  }
  if (auto m = mountsUnder(dir); !m.empty()) {
    std::string mlist;   // (not `ss`: STR() declares its own)
    for (size_t i = 0; i < m.size() && i < 4; i++) mlist += (i ? ", " : "") + m[i];
    if (m.size() > 4) mlist += ", …";
    ERR2("remove directory", "'" << dir << "' still has file systems mounted under it (" << mlist
         << ") — not removed; unmount them and run again")
  }
  rmdirHierOnDev(dir, top.st_dev);
}

bool rmdirFlatExcept(const std::string &dir, const std::set<std::string> &except) {
  bool someSkipped = false;
  for (const auto &entry : fs::directory_iterator(dir))
    if (except.find(entry.path()) == except.end())
      unlink(entry.path());
    else
      someSkipped = true;
  if (!someSkipped)
    rmdir(dir);
  return someSkipped;
}

bool rmdirHierExcept(const std::string &dir, const std::set<std::string> &except) {
  unsigned cntSkip = 0;
  struct stat top;
  const bool haveTop = ::lstat(dir.c_str(), &top) == 0;
  for (const auto &entry : fs::directory_iterator(dir))
    if (except.find(entry.path()) == except.end()) {
      struct stat st;
      if (entry.is_symlink())
        unlink(entry.path());
      else if (entry.is_directory()) {
        // 1.1.72: a mount point (another st_dev) is skipped, not emptied
        if (haveTop && ::lstat(entry.path().c_str(), &st) == 0 && st.st_dev != top.st_dev)
          cntSkip++;
        else
          cntSkip += rmdirHierExcept(entry.path(), except);
      } else
        unlink(entry.path());
    } else {
      cntSkip++;
    }
  if (cntSkip == 0)
    rmdir(dir);
  return cntSkip > 0;
}

bool isXzArchive(const char *file) {
  int res;
  struct stat sb;
  res = ::stat(file, &sb);
  if (res == -1)
    return false; // can't stat: can't be an XZ archive file

  if (S_ISREG(sb.st_mode) && sb.st_size > 0x100) { // the XZ archive file can't be too small (1.1.27: S_ISREG, not a bitmask test)
    uint8_t signature[5];
    // read the signature
    int fd = ::open(file, O_RDONLY);
    if (fd == -1)
      return false; // can't open: can't be an XZ archive
    auto res = ::read(fd, signature, sizeof(signature));
    if (res != sizeof(signature)) {
      (void)::close(fd);
      return false; // can't read the file or read returned not 5: can't be an XZ archive file
    }
    if (::close(fd) == -1)
      return false; // failed to close the file: there is something wrong, we don't accept it as an XZ archive
    // check signature
    return signature[0]==0xfd && signature[1]==0x37 && signature[2]==0x7a && signature[3]==0x58 && signature[4]==0x5a;
  } else {
    return false; // not a regular file: can't be an XZ archive file
  }
}

char isElfFileOrDir(const std::string &file) { // find if the file is a regular file, has the exec bit set, and is a dynamic ELF file
  int res;

  struct stat sb;
  res = ::stat(file.c_str(), &sb);
  if (res == -1) {
    WARN("isElfFile: failed to stat the file '" << file << "': " << strerror(errno))
    return 'N'; // ? what else to do after the above
  }

  // directory? 1.1.27: S_ISDIR, not `& S_IFDIR` — S_IFDIR (0040000) is a
  // subset of S_IFSOCK's bits (0140000), so a UNIX socket under the
  // chroot matched as a directory and directory_iterator then threw a
  // filesystem_error out of findElfFiles, aborting `crate create`.
  if (S_ISDIR(sb.st_mode))
    return 'D';

  // object files aren't dynamic ELFs
  if (file.size() > 2 && file[file.size()-1] == 'o' && file[file.size()-2] == '.')
    return 'N';

  if (S_ISREG(sb.st_mode) /*&& sb.st_mode & S_IXUSR*/ && sb.st_size > 0x80) { // this reference claims that ELF can be as small as 142 bytes: http://timelessname.com/elfbin/
    // x-bit is disabled above: some .so files have no exec bit, particularly /usr/lib/pam_*.so
    uint8_t signature[4];
    // read the signature
    int fd = ::open(file.c_str(), O_RDONLY);
    if (fd == -1) {
      WARN("isElfFile: failed to open the file '" << file << "': " << strerror(errno))
      return 'N'; // ? what else to do after the above
    }
    auto res = ::read(fd, signature, sizeof(signature));
    if (res == -1)
      WARN("isElfFile: failed to read signature from '" << file << "': " << strerror(errno))
    if (::close(fd) == -1)
      WARN("isElfFile: failed to close the file '" << file << "': " << strerror(errno))
    // decide
    return res == 4 && signature[0]==0x7f && signature[1]==0x45 && signature[2]==0x4c && signature[3]==0x46 ? 'E' : 'N';
  } else {
    return 'N';
  }
}

std::set<std::string> findElfFiles(const std::string &dir) {
  std::set<std::string> s;
  std::function<void(const std::string&)> addElfFilesToSet;
  addElfFilesToSet = [&s,&addElfFilesToSet](const std::string &dir) {
    for (const auto &entry : fs::directory_iterator(dir))
      switch (isElfFileOrDir(entry.path())) {
      case 'E':
        s.insert(entry.path());
        break;
      case 'D':
        addElfFilesToSet(entry.path());
        break;
      default:
        ; // do nothing
      }
  };

  addElfFilesToSet(dir);

  return s;
}

// hasExtension moved to lib/util_pure.cpp

void copyFile(const std::string &srcFile, const std::string &dstFile) {
  try {
    fs::copy_file(srcFile, dstFile);
  } catch (fs::filesystem_error& e) {
    ERR2("copy file", "could not copy '" << srcFile << "' to '" << dstFile << "': " << e.what())
  }
}

// Walk up the path until stat() succeeds; return the device id of the
// nearest existing ancestor. Returns -1 if even "/" cannot be stat'd
// (which should be impossible on a healthy system). 1.1.77: public —
// the host side of a files/share (the jail side is FsBeneath's).
dev_t deviceOfNearestExisting(const std::string &path) {
  std::string p = path;
  for (;;) {
    struct stat st;
    if (::stat(p.c_str(), &st) == 0)
      return st.st_dev;
    auto slash = p.rfind('/');
    if (slash == std::string::npos || slash == 0)
      break;
    p.resize(slash);
  }
  struct stat st;
  if (::stat("/", &st) == 0)
    return st.st_dev;
  return (dev_t)-1;
}

bool sameDevice(const std::string &a, const std::string &b) {
  return deviceOfNearestExisting(a) == deviceOfNearestExisting(b);
}

void touchFile(const std::string &path, mode_t mode) {
  int fd;
  SYSCALL(fd = ::open(path.c_str(), O_WRONLY|O_CREAT|O_NOFOLLOW, mode), "open (touch)", path.c_str());
  SYSCALL(::close(fd), "close (touch)", path.c_str());
}

std::vector<std::string> expandWildcards(const std::string &wildcardPath, const std::string &rootPrefix) {
  // Filesystem-based wildcard expansion using fnmatch (no shell involved)
  auto lastSlash = wildcardPath.rfind('/');
  if (lastSlash == std::string::npos)
    return {};
  auto dir = wildcardPath.substr(0, lastSlash);
  auto pattern = wildcardPath.substr(lastSlash + 1);
  auto fullDir = rootPrefix + dir;
  std::vector<std::string> results;
  if (fs::exists(fullDir) && fs::is_directory(fullDir))
    for (const auto &entry : fs::directory_iterator(fullDir))
      if (::fnmatch(pattern.c_str(), entry.path().filename().c_str(), 0) == 0)
        results.push_back(dir + "/" + entry.path().filename().string());
  return results;
}

bool isOnZfs(const std::string &path) {
  struct statfs sfs;
  if (::statfs(path.c_str(), &sfs) == -1)
    return false;
  return std::string(sfs.f_fstypename) == "zfs";
}

std::string getZfsDatasetMountedAt(const std::string &path) {
  struct statfs sfs;
  if (::statfs(path.c_str(), &sfs) == -1)
    return "";
  if (std::string(sfs.f_fstypename) != "zfs")
    return "";
  std::string p = path;
  while (p.size() > 1 && p.back() == '/') p.pop_back();
  if (p != sfs.f_mntonname) return "";   // 1.1.72: a directory inside someone else's dataset
  return sfs.f_mntfromname;
}

std::string getZfsDataset(const std::string &path) {
  struct statfs sfs;
  if (::statfs(path.c_str(), &sfs) == -1)
    return "";
  if (std::string(sfs.f_fstypename) != "zfs")
    return "";
  return sfs.f_mntfromname;
}

bool isZfsEncrypted(const std::string &dataset) {
  return ZfsOps::isEncrypted(dataset);
}

bool isZfsKeyLoaded(const std::string &dataset) {
  return ZfsOps::isKeyLoaded(dataset);
}

// getUserHomeDir moved to lib/util_pure.cpp

}

}
