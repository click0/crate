// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// REST API routes — F1 read-only + F2 management endpoints.

#include "routes.h"
#include "auth.h"
#include "metrics.h"
#include "metrics_pure.h"   // 1.1.91: decideAccess
#include "privops_handlers.h"
#include "privops_wire_pure.h"
#include "rate_limit.h"
#include "status_fd.h"   // 1.1.65: spawnCrateRun over a --status-fd pipe
#include "routes_pure.h"
#include "transfer_pure.h"
#include "runtime_paths_pure.h"   // 1.1.73: rootJailsRoot
#include "console_log_pure.h"   // 1.1.111: the console log
#include "../lib/config.h"       // 1.1.111: crate.yml `logs`

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include <httplib.h>

#include "args.h"
#include "commands.h"
#include "gui_registry.h"
#include "jail_query.h"
#include "json_pure.h"
#include "locs.h"
#include "pathnames.h"
#include "run_pure.h"       // 1.1.70: containerNameOf
#include "spec_registry.h"  // 1.1.70: start / restart by container name
#include "retune_pure.h"    // 1.1.141: jailSubjectOf
#include "util.h"
#include "zfs_ops.h"

#include <openssl/evp.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/event.h>   // 0.8.5: kqueue/kevent for log-stream tail
#include <sys/types.h>
#include <sys/time.h>
#endif

#include <atomic>
#include <ctime>
#include <fstream>
#include <map>
#include <functional>   // 1.1.97: std::hash (streamKey)
#include <mutex>
#include <optional>
#include <sstream>

namespace Crated {

// --- Per-endpoint rate limiter ---
//
// 0.8.8: thin wrapper over the shared `RateLimit::check` module
// (introduced in 0.7.15 for control sockets). Behaviour is
// identical to the prior local impl — same {clientId, endpoint}
// key, same per-second counter, same cap constants — but both
// API planes now share state and any future tuning lands in one
// place.
//
// Constants moved to daemon/rate_limit.h:
//   RateLimit::kMutating  (10 req/s)  — formerly RATE_LIMIT_MUTATING
//   RateLimit::kRead      (100 req/s) — formerly RATE_LIMIT_READ

// 0.8.4: cap the number of concurrent log-streaming clients so a
// burst of polling agents (Prometheus exporters, log shippers,
// curl-in-a-tight-loop scripts) cannot exhaust the daemon's
// thread pool. The real fix — single bg thread + kqueue
// multiplex — is tracked as a follow-up; this counter is the
// operational guard until then.
// 1.1.97: per-key shares of the cap (RoutesPure::StreamSlots), under a
// mutex; was a bare atomic counter any one client could fill.
static std::mutex              g_streamMu;
static RoutesPure::StreamSlots g_streams;
static constexpr unsigned      kMaxStreamsPerKey = 4;
// 1.1.74: 8, not 32 — 32 was the whole default worker pool
// (listen.http_workers), so 32 `logs?follow=true` from a viewer token
// left /healthz and every other route without a thread. The cap now
// covers stats/stream (SSE) too, which had none.
static constexpr int     kMaxStreamingClients = 8;
// 1.1.74: set by Server::stop() — a stream loops until its client goes
// away, and the server's stop waited for every one of them.
static std::atomic<bool> g_streamsStopping{false};

static void jsonError(httplib::Response &res, int code, const std::string &msg);   // below

// 1.1.74: a client that stopped listening. A quiet log never writes, so
// a failed write alone never told the tail loop that its client left.
static bool streamClientGone(httplib::DataSink &sink) {
  if (g_streamsStopping.load()) return true;
  return sink.is_writable && !sink.is_writable();
}

// 1.1.97: whose share a stream counts against — the bearer token (kept
// as a hash, not the token itself), else "unix" for a socket peer, else
// the TCP peer address.
static std::string streamKey(const httplib::Request &req) {
  if (req.get_header_value("X-Crated-Listener") == "unix") return "unix";
  auto auth = req.get_header_value("Authorization");
  if (!auth.empty()) return "tok:" + std::to_string(std::hash<std::string>{}(auth));
  return "ip:" + req.remote_addr;
}

static bool acquireStreamSlot(const httplib::Request &req, httplib::Response &res,
                              const char *what, std::string &keyOut) {
  keyOut = streamKey(req);
  RoutesPure::StreamSlots::Result r;
  {
    std::lock_guard<std::mutex> g(g_streamMu);
    r = g_streams.tryAcquire(keyOut, kMaxStreamsPerKey, kMaxStreamingClients);
  }
  if (r == RoutesPure::StreamSlots::Result::Ok) return true;
  res.status = 503;
  res.set_header("Retry-After", "5");
  if (r == RoutesPure::StreamSlots::Result::KeyFull)
    jsonError(res, 503, std::string(what) + ": this client already holds "
              + std::to_string(kMaxStreamsPerKey) + " streams; close one first");
  else
    jsonError(res, 503, std::string(what) + " concurrency limit reached ("
              + std::to_string(kMaxStreamingClients) + " streams); retry shortly");
  return false;
}

static void releaseStreamSlot(const std::string &key) {
  std::lock_guard<std::mutex> g(g_streamMu);
  g_streams.release(key);
}

static bool checkRateLimit(const std::string &clientId, const std::string &endpoint,
                           int maxPerSecond) {
  // Same key shape ("<clientId>|<endpoint>") as the prior local
  // impl so existing buckets carry over cleanly across hot-reload.
  return RateLimit::check(clientId + "|" + endpoint, maxPerSecond);
}

static std::string getClientId(const httplib::Request &req) {
  // 1.1.23: key the rate-limit bucket on trustworthy signals, not a
  // client-supplyable REMOTE_ADDR header (which let a client rotate its
  // own bucket key). Unix-socket peers share one "unix" bucket; TCP
  // peers key on req.remote_addr — the authoritative address httplib
  // fills from the accepted socket, which a client cannot spoof.
  if (req.get_header_value("X-Crated-Listener") == "unix")
    return "unix";
  return req.remote_addr.empty() ? "tcp" : req.remote_addr;
}

// 1.1.26: start a container by spawning `crate run` as its OWN process
// (fork + setsid + exec) — exactly what the control-socket start path
// already does. The previous code called runCrate() IN-PROCESS on the
// httplib worker thread, which:
//   (a) blocked that worker for the jail's whole lifetime — a
//       service-only container never returns, and after ~8 starts the
//       entire HTTP API, /healthz included, stopped responding;
//   (b) installed runCrate's SIGINT/SIGTERM handlers process-wide, so
//       `service crated stop` hung until SIGKILL;
//   (c) keyed jailXname / FwSlots / FwUsers on getpid(), so every
//       daemon-started jail shared ONE key — a later start overwrote the
//       first jail's firewall slot and the first teardown removed the
//       shared NAT rule while other jails still ran.
// A child process has its own pid, signal handlers and lifetime.
// 1.1.65: StatusFd::spawnCrateRun — setsid, stdio to /dev/null, and a
// `--status-fd` pipe whose read end registerSpawnedJailOwner consumes.
// pid < 0 on fork failure.
static StatusFd::Spawned spawnCrateRun(const std::vector<std::string> &runArgs) {
  return StatusFd::spawnCrateRun(runArgs);
}

// Cap constants live in daemon/rate_limit.h since 0.7.15.
// (Pre-0.8.8 this file had local constexpr aliases; removed in
// the routes.cpp rate-limit refactor.)

// --- JSON helpers ---

static void jsonOk(httplib::Response &res, const std::string &data) {
  res.set_content("{\"status\":\"ok\",\"data\":" + data + "}", "application/json");
}

static void jsonError(httplib::Response &res, int code, const std::string &msg) {
  res.status = code;
  // 1.1.35: msg is usually e.what() and may carry quotes/newlines from
  // tool stderr — escape it so the body stays valid JSON.
  res.set_content("{\"status\":\"error\",\"error\":" + JsonPure::quote(msg) + "}",
                  "application/json");
}

// 1.1.70: the running jail a route's :name means — its kernel name
// ("web_pid4242", what GET /containers lists), its jid, or the container
// name it was started under ("web", what start and the spec registry
// use). The route's pool gate judged `name` as given; a jail found by
// jid or by container name has to pass it under its own kernel name as
// well. On failure the response is written (404; 409 when a container
// name matches more than one running jail; 403) and nullopt returned.
static std::optional<JailQuery::JailInfo> findRouteJail(const httplib::Request &req,
                                                        const Config &config,
                                                        const std::string &role,
                                                        const std::string &name,
                                                        httplib::Response &res) {
  unsigned matches = 0;
  auto jail = JailQuery::findContainer(name, &matches, /*anyOwner=*/true);   // 1.1.77: crated answers for its peers
  if (!jail) {
    if (matches > 1)
      jsonError(res, 409, "more than one running jail is named '" + name + "'; use its jail name or jid");
    else
      jsonError(res, 404, "container not found");
    return std::nullopt;
  }
  if (jail->name != name && !isAuthorizedForContainer(req, config, role, jail->name)) {
    jsonError(res, 403, "unauthorized");
    return std::nullopt;
  }
  return jail;
}

// 1.1.70: the .crate a stopped container starts from: the root spec
// registry (crate run -f records it there), else the conventional
// /var/run/crate/<container>.crate. 1.1.71: as `crate run` arguments,
// so a registered warm-base run (--warm-base <dataset> --name) starts
// too. Empty when there is nothing to start from.
static std::vector<std::string> runArgsForContainer(const std::string &containerName) {
  try {
    SpecRegistryPure::Entry entry;
    if (SpecRegistry::lookupEntry(containerName, entry)
        && (!entry.warmBase.empty() || Util::Fs::fileExists(entry.cratePath)))
      return SpecRegistryPure::runArgsFor(entry, containerName);
  } catch (...) {}
  // 1.1.73: uploads land in /var/run/crate/0; /var/run/crate is where
  // earlier releases put them.
  for (const auto &dir : {RuntimePathsPure::rootJailsRoot(), RuntimePathsPure::legacyRoot()}) {
    auto conventional = dir + "/" + containerName + ".crate";
    if (Util::Fs::fileExists(conventional)) return {"-f", conventional};
  }
  return {};
}

// --- GET /api/v1/containers ---
// Returns JSON array of running containers (delegates to jls).

static void handleListContainers(httplib::Response &res,
                                 const std::vector<std::string> &allowedPools,
                                 char poolSeparator) {
  // 1.1.114: the crate jails, by crated (RoutesPure::renderContainersJson)
  // — `jls --libxo json` had no name, the host's hostname for jails that
  // keep it, no address of a vnet jail, and every jail of the host.
  // 1.1.88: a pool-scoped token must not see jails outside its pools
  // (name, path, IP, hostname were all leaked — the control socket
  // already filtered); 1.1.114: by the container name, which the jls
  // output did not even have.
  try {
    std::vector<RoutesPure::ContainerRow> rows;
    for (const auto &j : JailQuery::getAllJails(/*crateOnly=*/true)) {
      if (j.dying) continue;
      RoutesPure::ContainerRow r;
      r.jid = j.jid;
      r.name = j.name;
      r.container = RunPure::containerNameOfJail(j.name, j.path);
      r.hostname = j.hostname;
      r.path = j.path;
      rows.push_back(r);
    }
    rows = RoutesPure::filterRowsByPool(rows, allowedPools, poolSeparator);
    for (auto &r : rows) {
      auto vnet = JailQuery::getJailParam(r.jid, "vnet");
      if (vnet == "new" || vnet == "1") {
        JailQuery::jailAddresses(r.jid, r.ipv4All, r.ipv6All);
      } else if (auto j = JailQuery::getJailByJid(r.jid); j && !j->ip4.empty()) {
        std::istringstream is(j->ip4);
        for (std::string a; std::getline(is, a, ',');)
          if (!a.empty()) r.ipv4All.push_back(a);
      }
      if (!r.ipv4All.empty()) r.ipv4 = r.ipv4All.front();
      if (!r.ipv6All.empty()) r.ipv6 = r.ipv6All.front();
    }
    jsonOk(res, RoutesPure::renderContainersJson(rows));
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- GET /api/v1/containers/{name}/gui ---

static void handleContainerGui(const httplib::Request &req, httplib::Response &res) {
  auto name = req.path_params.at("name");
  try {
    auto reg = Ctx::GuiRegistry::lock();
    unsigned matches = 0;
    auto *entry = reg->findByTarget(name, &matches);
    if (!entry) {
      reg->unlock();
      // 1.1.107: two sessions of one container are ambiguous (the first
      // one the registry held was answered)
      if (matches > 1)
        jsonError(res, 409, "'" + name + "' names " + std::to_string(matches)
                  + " GUI sessions; give the jail's name or its jid");
      else
        jsonError(res, 404, "no GUI session for container '" + name + "'");
      return;
    }
    auto e = *entry;
    reg->unlock();

    std::ostringstream ss;
    ss << "{\"display\":" << e.displayNum
       << ",\"pid\":" << e.ownerPid
       << ",\"xpid\":" << e.xServerPid
       << ",\"vnc_port\":" << e.vncPort
       << ",\"ws_port\":" << e.wsPort
       << ",\"mode\":\"" << e.mode << "\""
       << ",\"jail\":\"" << e.jailName << "\""
       << "}";
    jsonOk(res, ss.str());
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- GET /api/v1/host ---

static void handleHostInfo(const httplib::Response &, httplib::Response &res) {
  try {
    auto osrelease = Util::getSysctlString("kern.osrelease");
    auto hostname = Util::getSysctlString("kern.hostname");
    auto machine = Util::getSysctlString("hw.machine");
    auto ncpu = Util::getSysctlInt("hw.ncpu");
    // 1.1.26: hw.physmem is CTLTYPE_ULONG (8 bytes on amd64/arm64);
    // reading it through the 4-byte getSysctlInt made sysctlbyname
    // fail with ENOMEM, so this endpoint was a permanent 500 on 64-bit.
    auto physmem = Util::getSysctlUInt64("hw.physmem");

    std::ostringstream ss;
    ss << "{\"hostname\":\"" << hostname << "\""
       << ",\"osrelease\":\"" << osrelease << "\""
       << ",\"machine\":\"" << machine << "\""
       << ",\"ncpu\":" << ncpu
       << ",\"physmem\":" << physmem
       << "}";
    jsonOk(res, ss.str());
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- GET /metrics ---

static void handleMetrics(const httplib::Request &req, httplib::Response &res,
                          const Config &config) {
  // 1.1.91: optional token (host-wide data: pool-scoped tokens refused)
  // and a short cache, so a scrape no longer costs 2 x jls + N x rctl.
  if (config.metricsRequireToken) {
    bool authed = isAuthorized(req, config, "viewer");
    auto access = MetricsPure::decideAccess(
      true, authed,
      authed ? tokenPoolsForRequest(req, config) : std::vector<std::string>{});
    if (access == MetricsPure::Access::DenyUnauthorized) {
      jsonError(res, 403, "unauthorized");
      return;
    }
    if (access == MetricsPure::Access::DenyPoolScoped) {
      jsonError(res, 403, "metrics cover every jail on the host; a pool-scoped token cannot read them");
      return;
    }
  }
  res.set_content(Crated::collectPrometheusMetricsCached(config.metricsCacheSeconds),
                  "text/plain; version=0.0.4");
}

// --- F2: GET /api/v1/containers/:name/stats ---

static void handleContainerStats(const httplib::Request &req, httplib::Response &res,
                                  const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "viewer", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }

  auto jail = findRouteJail(req, config, "viewer", name, res);   // 1.1.70
  if (!jail) return;

  try {
    // 1.1.141: by the jail's name, which the kernel keys its usage on
    auto rctlOutput = Util::execCommandGetOutput(
      {CRATE_PATH_RCTL, "-u", RetunePure::jailSubjectOf(jail->name, jail->jid)},
      "query RCTL usage");

    std::map<std::string, std::string> usage;
    std::istringstream is(rctlOutput);
    std::string line;
    while (std::getline(is, line)) {
      auto eq = line.find('=');
      if (eq != std::string::npos)
        usage[line.substr(0, eq)] = line.substr(eq + 1);
    }

    std::ostringstream ss;
    ss << "{\"name\":\"" << jail->name << "\""
       << ",\"jid\":" << jail->jid
       << ",\"ip\":\"" << jail->ip4 << "\"";
    for (auto &kv : usage)
      ss << ",\"" << kv.first << "\":" << kv.second;
    ss << "}";
    jsonOk(res, ss.str());
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- F2: POST /api/v1/containers/:name/stop ---

static void handleContainerStop(const httplib::Request &req, httplib::Response &res,
                                 const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }

  auto jail = findRouteJail(req, config, "admin", name, res);   // 1.1.70
  if (!jail) return;

  try {
    Util::execCommand({CRATE_PATH_JEXEC, std::to_string(jail->jid),
                       "/bin/kill", "-TERM", "-1"},
      "send SIGTERM to jail processes");
  } catch (...) {}

  // Wait up to 10 seconds for jail to exit
  for (int i = 0; i < 10; i++) {
    auto check = JailQuery::getJailByJid(jail->jid);
    if (!check) {
      jsonOk(res, "{\"stopped\":true,\"name\":\"" + jail->name + "\"}");
      return;
    }
    ::sleep(1);
  }

  // Force kill
  try {
    Util::execCommand({CRATE_PATH_JEXEC, std::to_string(jail->jid),
                       "/bin/kill", "-KILL", "-1"},
      "send SIGKILL to jail processes");
    ::sleep(1);
    auto still = JailQuery::getJailByJid(jail->jid);
    if (still) {
      // 1.1.142: reading no /etc/jail.conf (RunPure::jailRemoveArgv)
      Util::execCommand(RunPure::jailRemoveArgv(std::to_string(jail->jid), /*force=*/false),
        "force remove jail");
    }
  } catch (...) {}

  jsonOk(res, "{\"stopped\":true,\"name\":\"" + jail->name + "\",\"forced\":true}");
}

// --- F2: POST /api/v1/containers/:name/start ---

static void handleContainerStart(const httplib::Request &req, httplib::Response &res,
                                  const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }


  // Check if already running. 1.1.70: by container name too — the
  // running jail is "web_pid4242", so the exact lookup of "web" missed it
  // and a second instance was started.
  // 1.1.77: by the container name of what was asked — start web_pid1
  // looked for a jail named web_pid1 and missed a running web_pid999.
  // Among every tenant's jails (anyOwner): crated is root, and a peer's
  // own rootless `web` must still answer 409 here.
  const std::string containerName = RunPure::containerNameOf(name);
  unsigned running = 0;
  if (JailQuery::findContainer(containerName, &running, /*anyOwner=*/true) || running > 0) {
    jsonError(res, 409, "container already running");
    return;
  }

  // Look for saved .crate file (1.1.70: the registry first, by container name)
  auto runArgs = runArgsForContainer(containerName);
  if (runArgs.empty()) {
    jsonError(res, 404, "no saved .crate file or warm-base run for '" + containerName + "'");
    return;
  }

  auto spawned = spawnCrateRun(runArgs);
  pid_t pid = spawned.pid;
  if (pid < 0) {
    jsonError(res, 500, "failed to start container: fork failed");
    return;
  }
  // 1.1.42: bearer-token path has no operator uid — the jail is
  // recorded as admin-owned (uid 0), so tenants' jid-scoped privops
  // verbs no longer get the bootstrap Allow on it.
  Crated::registerSpawnedJailOwner(pid, 0, containerName, spawned.statusFd);
  // The child is the jail's foreground supervisor and outlives this
  // request: "started" now means "spawned". Poll
  // GET /api/v1/containers/:name for the running state.
  jsonOk(res, "{\"started\":true,\"async\":true,\"pid\":" + std::to_string(pid)
              + ",\"name\":" + JsonPure::quote(containerName) + "}");
}

// --- F2: DELETE /api/v1/containers/:name ---

static void handleContainerDestroy(const httplib::Request &req, httplib::Response &res,
                                    const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }


  // Stop if running. 1.1.43: through crate's own stop path (the same one
  // the control socket uses) instead of `kill -9 -1` + `jail -r`, which
  // skipped the supervisor's teardown and leaked mounts, epairs and pf
  // anchors. stopCrate signals the jail, waits, force-destroys on
  // timeout — and `crate run`'s RunAtEnd chain cleans up behind it.
  // 1.1.70: by kernel name, jid or container name; ambiguous -> 409.
  unsigned matches = 0;
  auto jail = JailQuery::findContainer(name, &matches, /*anyOwner=*/true);   // 1.1.77: crated answers for its peers
  if (!jail && matches > 1) {
    jsonError(res, 409, "more than one running jail is named '" + name + "'; use its jail name or jid");
    return;
  }
  if (jail && jail->name != name && !isAuthorizedForContainer(req, config, "admin", jail->name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  bool wasRunning = (bool)jail;
  if (jail) {
    Args args;
    args.cmd = CmdStop;
    args.stopTarget = jail->name;
    try {
      if (!stopCrate(args)) {
        jsonError(res, 500, "stop returned failure");
        return;
      }
    } catch (const std::exception &e) {
      jsonError(res, 500, std::string("stop failed: ") + e.what());
      return;
    }
  }

  // Say what actually happened: destroyed:true used to be returned even
  // when nothing was running.
  jsonOk(res, "{\"destroyed\":" + std::string(wasRunning ? "true" : "false")
              + ",\"was_running\":" + (wasRunning ? "true" : "false")
              + ",\"name\":\"" + name + "\"}");
}

// --- Route registration ---

// --- F2: GET /api/v1/containers/:name/logs ---
// Supports ?follow=true for chunked streaming (long-poll).

static void handleContainerLogs(const httplib::Request &req, httplib::Response &res,
                                 const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "viewer", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }

  auto jail = findRouteJail(req, config, "viewer", name, res);   // 1.1.70
  if (!jail) return;

  // Determine log file path (convention: /var/log/crate/<name>/console.log)
  // 1.1.111: by the container name — jail->name is the kernel's
  // ("web_pid4242", or the jid for a root-path jail), so the path never
  // matched — and a rootless jail's own log in its owner's root.
  const auto container = RunPure::containerNameOfJail(jail->name, jail->path);
  if (!ConsoleLogPure::validateContainer(container).empty()) {
    jsonError(res, 404, "no console log for this jail");
    return;
  }
  const auto owner = RuntimePathsPure::crateJailOwnerUid(jail->path);
  const auto logPath = owner > 0 ? ConsoleLogPure::rootlessLogPath((uint32_t)owner, container)
                                 : ConsoleLogPure::containerLogPath(::Config::get().logs, container);

  auto followParam = req.get_param_value("follow");
  bool follow = (followParam == "true" || followParam == "1");

  auto tailParam = req.get_param_value("tail");
  int tailLines = 100; // default
  if (!tailParam.empty()) {
    try { tailLines = std::stoi(tailParam); } catch (...) {}
  }

  if (!follow) {
    // Non-streaming: read last N lines and return as JSON
    try {
      auto output = Util::execCommandGetOutput(
        {"/usr/bin/tail", "-n", std::to_string(tailLines), logPath},
        "read container log");
      // Return as JSON with log lines
      std::ostringstream ss;
      ss << "{\"name\":\"" << jail->name << "\",\"log\":\"";
      for (char c : output) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (c == '"') ss << "\\\"";
        else if (c == '\\') ss << "\\\\";
        else if (c == '\n') ss << "\\n";
        else if (c == '\r') ss << "\\r";
        else if (c == '\t') ss << "\\t";
        else if (c == '\b') ss << "\\b";
        else if (c == '\f') ss << "\\f";
        else if (uc < 0x20) {
          // 1.1.27: any other control byte in a log line (ESC from
          // colour codes, NUL, …) was emitted raw → invalid JSON.
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", (int)uc);
          ss << buf;
        }
        else ss << c;
      }
      ss << "\"}";
      jsonOk(res, ss.str());
    } catch (const std::exception &e) {
      jsonError(res, 500, e.what());
    }
    return;
  }

  // Streaming mode: chunked transfer encoding with a polling tail-f
  // loop inside the chunked content provider. One server thread per
  // active streaming client.
  //
  // 0.8.4: bounded concurrency via g_streamingClients (cap
  // kMaxStreamingClients=32). Beyond the cap we return HTTP 503
  // with Retry-After so well-behaved clients back off instead of
  // queueing on the daemon's thread pool. Underlying kqueue/epoll
  // multiplex refactor remains tracked as future work.

  std::string streamSlotKey;   // 1.1.97: per-client share
  if (!acquireStreamSlot(req, res, "log-stream", streamSlotKey)) return;   // 1.1.74: atomic check-and-take

  res.set_header("X-Content-Type-Options", "nosniff");
  res.set_header("Cache-Control", "no-cache");

  res.set_chunked_content_provider(
    "text/plain",
    [logPath, name](size_t /*offset*/, httplib::DataSink &sink) -> bool {
      // Open log file and seek to end, then watch for new lines
      std::ifstream ifs(logPath, std::ios::ate);
      if (!ifs.is_open()) {
        sink.done();
        return false;
      }

      // First, send last 10 lines as initial context
      // Seek backwards to find 10 newlines
      auto endPos = ifs.tellg();
      int newlines = 0;
      std::streamoff pos = endPos;
      while (pos > 0 && newlines < 10) {
        pos--;
        ifs.seekg(pos);
        if (ifs.peek() == '\n')
          newlines++;
      }
      if (pos > 0)
        ifs.seekg(pos + std::streamoff(1));
      else
        ifs.seekg(0);

      std::string line;
      while (std::getline(ifs, line)) {
        line += "\n";
        if (!sink.write(line.c_str(), line.size()))
          return false;
      }

      // 0.8.5: tail loop — block on kqueue(2) for new bytes instead
      // of busy-waiting with usleep(500ms). Each streaming client
      // gets its own kqueue fd watching its own log file. Wakeup is
      // immediate when the log is appended; 1s timeout ensures we
      // periodically check whether the client disconnected (sink
      // write returns false) even on quiet logs.
      //
      // Linux fallback (dev environment only — crated runs on
      // FreeBSD): no kqueue, keep the 500ms poll.
#ifdef __FreeBSD__
      int kqFd = ::kqueue();
      int watchFd = -1;
      if (kqFd >= 0) {
        watchFd = ::open(logPath.c_str(), O_RDONLY | O_CLOEXEC);
        if (watchFd < 0) {
          ::close(kqFd);
          kqFd = -1;
        } else {
          struct kevent ev;
          EV_SET(&ev, watchFd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
                 NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME,
                 0, nullptr);
          if (::kevent(kqFd, &ev, 1, nullptr, 0, nullptr) < 0) {
            ::close(watchFd); watchFd = -1;
            ::close(kqFd);    kqFd    = -1;
          }
        }
      }
      // RAII-style closer so any return path frees both fds.
      struct FdCloser {
        int *kq; int *wf;
        ~FdCloser() {
          if (*wf >= 0) ::close(*wf);
          if (*kq >= 0) ::close(*kq);
        }
      } closer{&kqFd, &watchFd};
#endif
      ifs.clear(); // clear EOF flag
      for (;;) {
        while (std::getline(ifs, line)) {
          line += "\n";
          if (!sink.write(line.c_str(), line.size()))
            return false; // client disconnected
        }
        ifs.clear();
#ifdef __FreeBSD__
        if (kqFd >= 0) {
          struct timespec timeout{1, 0};  // 1s — also forces a
                                          // periodic disconnect check.
          struct kevent triggered;
          int n = ::kevent(kqFd, nullptr, 0, &triggered, 1, &timeout);
          // 0.8.12: handle log rotation (NOTE_DELETE | NOTE_RENAME).
          // Old fd now points at the renamed/deleted inode; the new
          // file (logrotate created /var/log/crate/<jail>/console.log
          // again) lives at the same path. Close + re-open + re-watch.
          //
          // Brief sleep before re-open: logrotate typically does
          // rename-old, then-create-new in two syscalls; if we re-
          // open in the gap we'd hit ENOENT. 50ms is a generous
          // safety margin without being operator-visible.
          if (n > 0
              && (triggered.fflags & (NOTE_DELETE | NOTE_RENAME))) {
            ::usleep(50000);
            ::close(watchFd); watchFd = -1;
            for (int i = 0; i < 20 && watchFd < 0; i++) {
              watchFd = ::open(logPath.c_str(), O_RDONLY | O_CLOEXEC);
              if (watchFd < 0) ::usleep(50000);  // up to 1s total
            }
            if (watchFd < 0) {
              // Rotator never created the new file. End the stream
              // cleanly so client can re-curl manually.
              return false;
            }
            // Re-register kqueue filter on the new fd.
            struct kevent ev;
            EV_SET(&ev, watchFd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
                   NOTE_WRITE | NOTE_EXTEND | NOTE_DELETE | NOTE_RENAME,
                   0, nullptr);
            (void)::kevent(kqFd, &ev, 1, nullptr, 0, nullptr);
            // Reset the ifstream to the new file from start.
            ifs.close();
            ifs.open(logPath, std::ios::in);
            if (!ifs.is_open()) return false;
          }
        } else {
          ::usleep(500000);
        }
#else
        ::usleep(500000);
#endif
        if (streamClientGone(sink)) return false;   // 1.1.74
      }
      // Unreachable; streaming ends when client disconnects.
    },
    [streamSlotKey](bool /*success*/) {
      // 0.8.4: release the streaming-clients counter slot whether
      // the stream finished cleanly (client disconnected) or
      // erroed out. Any path that aborts this provider eventually
      // gets here.
      releaseStreamSlot(streamSlotKey);
    }
  );
}

// --- F2: POST /api/v1/containers/:name/restart ---

static void handleContainerRestart(const httplib::Request &req, httplib::Response &res,
                                    const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }

  // 1.1.70: the jail by kernel name, jid or container name; the .crate it
  // restarts from by CONTAINER name, resolved before anything is stopped.
  // The old route looked for /var/run/crate/<name>.crate with the name as
  // given — for the kernel name ("web_pid4242", what GET /containers
  // lists) there is no such file, so it killed the container and then
  // answered 404 "cannot restart".
  unsigned matches = 0;
  auto jail = JailQuery::findContainer(name, &matches, /*anyOwner=*/true);   // 1.1.77: crated answers for its peers
  if (!jail && matches > 1) {
    jsonError(res, 409, "more than one running jail is named '" + name + "'; use its jail name or jid");
    return;
  }
  if (jail && jail->name != name && !isAuthorizedForContainer(req, config, "admin", jail->name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  const std::string containerName = jail ? RunPure::containerNameOfJail(jail->name, jail->path)
                                         : RunPure::containerNameOf(name);
  // 1.1.94: the container name may come from the jail DIRECTORY, which a
  // privops tenant chooses — the token must cover that pool too, or a jail
  // named into its pool restarts another pool's .crate as root.
  if (containerName != name && !isAuthorizedForContainer(req, config, "admin", containerName)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto runArgs = runArgsForContainer(containerName);
  if (runArgs.empty()) {
    jsonError(res, 404, "no saved .crate file or warm-base run for '" + containerName + "'; "
                        + (jail ? "the container keeps running" : "nothing to restart"));
    return;
  }

  // Stop phase: crate's own stop path (signal, bounded wait, destroy),
  // like DELETE and the control socket — `crate run`'s teardown runs
  // behind it.
  if (jail) {
    Args stopArgs;
    stopArgs.cmd = CmdStop;
    stopArgs.stopTarget = jail->name;
    stopArgs.stopTimeout = 10;
    try {
      if (!stopCrate(stopArgs)) {
        jsonError(res, 500, "stop phase returned failure");
        return;
      }
    } catch (const std::exception &e) {
      jsonError(res, 500, std::string("stop phase failed: ") + e.what());
      return;
    }
  }

  auto spawned = spawnCrateRun(runArgs);
  pid_t pid = spawned.pid;
  if (pid < 0) {
    jsonError(res, 500, "failed to start container after stop: fork failed");
    return;
  }
  Crated::registerSpawnedJailOwner(pid, 0, containerName, spawned.statusFd);   // 1.1.42: admin-owned
  jsonOk(res, "{\"restarted\":true,\"async\":true,\"pid\":" + std::to_string(pid)
              + ",\"name\":" + JsonPure::quote(containerName) + "}");
}

// --- Snapshot helpers ---

// 0.8.25: intentionally NOT unified with ZfsDataset::datasetForJail
// (lib/zfs_dataset.{h,cpp}). The strict version in lib/ throws when
// the jail isn't found or its path isn't on ZFS — that's what
// backup/replicate need. This route helper falls through to
// "treat the URL parameter as a dataset name as-is" so the snapshot
// endpoints can operate on raw datasets (mirroring the CLI's
// `crate snapshot` subcommand). Different semantics, different
// function — kept separate by design.
// 1.1.109: a running jail's OWN dataset — "" (404) when it has none.
// getZfsDataset named the dataset its directory lies in, the host's root
// on a default install: POST snapshotted the host and DELETE destroyed
// the host's snapshots, as `crate backup` did until 1.1.72.
static std::string datasetForJail(const std::string &name) {
  auto jail = JailQuery::getJailByName(name);
  if (jail)
    return Util::Fs::getZfsDatasetMountedAt(jail->path);
  return name;
}

// --- F2: GET /api/v1/containers/:name/snapshots ---

static void handleListSnapshots(const httplib::Request &req, httplib::Response &res,
                                 const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "viewer", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto ds = datasetForJail(name);
  if (ds.empty()) {
    jsonError(res, 404, "container or dataset not found (a jail without a ZFS dataset of its own has no snapshots)");
    return;
  }
  try {
    auto snaps = ZfsOps::listSnapshots(ds);
    std::ostringstream ss;
    ss << "{\"dataset\":\"" << ds << "\",\"snapshots\":[";
    bool first = true;
    for (auto &s : snaps) {
      if (!first) ss << ",";
      first = false;
      // ZfsOps emits "<dataset>@<snap>"; expose just the snap name to clients
      // so they can pass it back to the DELETE endpoint without parsing.
      auto at = s.name.find('@');
      auto shortName = (at == std::string::npos) ? s.name : s.name.substr(at + 1);
      ss << "{\"name\":\"" << shortName << "\""
         << ",\"used\":\"" << s.used << "\""
         << ",\"refer\":\"" << s.refer << "\""
         << ",\"creation\":\"" << s.creation << "\"}";
    }
    ss << "]}";
    jsonOk(res, ss.str());
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- F2: POST /api/v1/containers/:name/snapshots ---
// Body: optional {"name":"<snap>"}; if absent, an auto-generated name is used.

static void handleCreateSnapshot(const httplib::Request &req, httplib::Response &res,
                                  const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto ds = datasetForJail(name);
  if (ds.empty()) {
    jsonError(res, 404, "container or dataset not found (a jail without a ZFS dataset of its own has no snapshots)");
    return;
  }

  std::string snapName = RoutesPure::extractStringField(req.body, "name");
  if (snapName.empty()) {
    // Generate a timestamp-based name.
    auto t = ::time(nullptr);
    char buf[32];
    // 1.1.27: gmtime_r — gmtime() returns a static buffer shared by all
    // threads; two concurrent snapshot POSTs garbled each other's name.
    struct tm tmv{};
    ::gmtime_r(&t, &tmv);
    std::strftime(buf, sizeof(buf), "auto_%Y-%m-%d_%H%M%S", &tmv);
    snapName = buf;
  }
  auto reason = RoutesPure::validateSnapshotName(snapName);
  if (!reason.empty()) {
    jsonError(res, 400, reason);
    return;
  }

  try {
    auto fullName = ds + "@" + snapName;
    ZfsOps::snapshot(fullName);
    jsonOk(res, "{\"created\":true,\"snapshot\":\"" + fullName + "\"}");
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- F2: DELETE /api/v1/containers/:name/snapshots/:snap ---

static void handleDeleteSnapshot(const httplib::Request &req, httplib::Response &res,
                                  const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto snap = req.path_params.at("snap");

  auto reason = RoutesPure::validateSnapshotName(snap);
  if (!reason.empty()) {
    jsonError(res, 400, reason);
    return;
  }
  auto ds = datasetForJail(name);
  if (ds.empty()) {
    jsonError(res, 404, "container or dataset not found (a jail without a ZFS dataset of its own has no snapshots)");
    return;
  }

  try {
    auto fullName = ds + "@" + snap;
    ZfsOps::destroy(fullName);
    jsonOk(res, "{\"deleted\":true,\"snapshot\":\"" + fullName + "\"}");
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- F2: GET /api/v1/containers/:name/stats/stream ---
// Server-Sent Events stream of RCTL usage. One event per second until
// the client disconnects.

static void handleStatsStream(const httplib::Request &req, httplib::Response &res,
                               const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "viewer", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto jail = findRouteJail(req, config, "viewer", name, res);   // 1.1.70
  if (!jail) return;

  res.set_header("Cache-Control", "no-cache");
  res.set_header("X-Accel-Buffering", "no");

  int jid = jail->jid;
  std::string jailName = jail->name;
  std::string jailIp = jail->ip4;

  std::string streamSlotKey;   // 1.1.97: per-client share
  if (!acquireStreamSlot(req, res, "stats-stream", streamSlotKey)) return;   // 1.1.74: SSE had no cap

  res.set_chunked_content_provider(
    "text/event-stream",
    [jid, jailName, jailIp](size_t /*offset*/, httplib::DataSink &sink) -> bool {
      for (;;) {
        if (streamClientGone(sink)) return false;   // 1.1.74
        // Bail out if the jail has exited.
        auto current = JailQuery::getJailByJid(jid);
        if (!current) {
          std::string ev = "event: end\ndata: {\"reason\":\"jail-gone\"}\n\n";
          sink.write(ev.c_str(), ev.size());
          sink.done();
          return true;
        }

        std::vector<std::pair<std::string, std::string>> usage;
        try {
          // 1.1.141: by the name the jail has now (the jid's jail)
          auto rctlOutput = Util::execCommandGetOutput(
            {CRATE_PATH_RCTL, "-u", RetunePure::jailSubjectOf(current->name, jid)},
            "query RCTL usage");
          std::istringstream is(rctlOutput);
          std::string line;
          while (std::getline(is, line)) {
            auto eq = line.find('=');
            if (eq != std::string::npos)
              usage.emplace_back(line.substr(0, eq), line.substr(eq + 1));
          }
        } catch (...) {
          // Skip this tick — keep the stream alive, the next tick may succeed.
        }

        RoutesPure::StatsInput in{jailName, jid, jailIp, usage};
        auto frame = RoutesPure::formatStatsSseEvent(in, ::time(nullptr));
        if (!sink.write(frame.c_str(), frame.size()))
          return false; // client disconnected
        ::sleep(1);
      }
    },
    [streamSlotKey](bool /*success*/) { releaseStreamSlot(streamSlotKey); }   // 1.1.74
  );
}

// --- F2: export/import helpers ---

static std::string sha256OfFile(const std::string &path) {
  // OpenSSL 3.0 deprecated the SHA256_* one-shot API in favour of the
  // EVP interface. Use that here so the daemon compiles cleanly on
  // FreeBSD 14+ (libcrypto 3.x).
  int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) return "";
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) { ::close(fd); return ""; }
  if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
    EVP_MD_CTX_free(ctx); ::close(fd); return "";
  }
  unsigned char buf[64 * 1024];
  ssize_t n;
  while ((n = ::read(fd, buf, sizeof(buf))) > 0)
    EVP_DigestUpdate(ctx, buf, (size_t)n);
  ::close(fd);
  unsigned char hash[EVP_MAX_MD_SIZE];
  unsigned int hashLen = 0;
  EVP_DigestFinal_ex(ctx, hash, &hashLen);
  EVP_MD_CTX_free(ctx);
  return TransferPure::hexEncode(
    std::string(reinterpret_cast<char*>(hash), hashLen));
}

// Where the daemon stores generated/uploaded artifacts. 1.1.73: in
// /var/run/crate/0 (0700) — /var/run/crate is searchable now, and an
// export (<name>-<unixtime>.crate, the whole container) or an upload
// there was readable by anyone who guessed its name.
static const std::string ARTIFACT_DIR = RuntimePathsPure::rootJailsRoot();

// --- F2: POST /api/v1/containers/:name/export ---
// Synchronously exports the live container to
// `/var/run/crate/<name>-<unixtime>.crate` (no encryption / no
// signing — those would require the daemon to read user-supplied
// key files, which is a separate authorisation problem). Returns
// the artifact filename, byte size, and SHA-256 hex digest.

static void handleContainerExport(const httplib::Request &req, httplib::Response &res,
                                   const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto jail = findRouteJail(req, config, "admin", name, res);   // 1.1.70
  if (!jail) return;

  // Build a deterministic-ish filename: <name>-<unixtime>.crate
  auto filename = jail->name + "-" + std::to_string(::time(nullptr)) + ".crate";
  auto reason = TransferPure::validateArtifactName(filename);
  if (!reason.empty()) {
    // Only triggers if jail name itself contains forbidden chars.
    jsonError(res, 400, reason);
    return;
  }
  auto outPath = ARTIFACT_DIR + "/" + filename;

  try {
    // Pipeline: tar cf - --one-file-system -C <path> . | xz --extreme > <outPath>
    // 1.1.70: --one-file-system. A running jail has the host's
    // directories nullfs-mounted into it (shares, the X11 socket dir, a
    // read-only host base) plus devfs and tmpfs; tar walked into all
    // of them, so an admin-pool export carried host files that were
    // never the container's. Only the jail's own filesystem is packed now.
    std::vector<std::vector<std::string>> pipeline = {
      {CRATE_PATH_TAR, "cf", "-", "--one-file-system", "-C", jail->path, "."},
      {CRATE_PATH_XZ, "--extreme"},
    };
    Util::execPipeline(pipeline, "export container filesystem", "", outPath);

    struct stat st{};
    if (::stat(outPath.c_str(), &st) != 0) {
      jsonError(res, 500, "export pipeline produced no output file");
      return;
    }
    auto digest = sha256OfFile(outPath);
    jsonOk(res, TransferPure::formatExportResponse(filename, (uint64_t)st.st_size, digest));
  } catch (const std::exception &e) {
    jsonError(res, 500, e.what());
  }
}

// --- F2: GET /api/v1/exports/:filename ---
// Streams a previously-generated artifact back to the client. The
// filename is validated against `validateArtifactName` so the
// endpoint cannot be coaxed into reading arbitrary files.

static void handleExportDownload(const httplib::Request &req, httplib::Response &res,
                                  const Config &config) {
  auto filename = req.path_params.at("filename");
  auto reason = TransferPure::validateArtifactName(filename);
  if (!reason.empty()) {
    jsonError(res, 400, reason);
    return;
  }
  // 1.1.36: pool gate, like every other per-container route. The
  // artifact is "<jail name>-<unixtime>.crate" (handleContainerExport),
  // so the jail name is recoverable; a pool-scoped admin token could
  // previously download any tenant's export. A filename that is not of
  // that shape is not something this daemon produced — refuse it.
  auto containerName = TransferPure::artifactContainerName(filename);
  if (containerName.empty()) {
    jsonError(res, 400, "artifact name is not <container>-<time>.crate");
    return;
  }
  if (!isAuthorizedForContainer(req, config, "admin", containerName)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  auto path = ARTIFACT_DIR + "/" + filename;
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) {
    jsonError(res, 404, "artifact not found");
    return;
  }

  int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) { jsonError(res, 500, "open failed"); return; }

  res.set_header("Content-Disposition", "attachment; filename=\"" + filename + "\"");
  res.set_content_provider(
    (size_t)st.st_size,
    "application/octet-stream",
    [fd](size_t offset, size_t length, httplib::DataSink &sink) -> bool {
      char buf[64 * 1024];
      ::lseek(fd, (off_t)offset, SEEK_SET);
      ssize_t n = ::read(fd, buf, std::min(sizeof(buf), length));
      if (n <= 0) { sink.done(); return true; }
      return sink.write(buf, (size_t)n);
    },
    [fd](bool /*success*/) { ::close(fd); }
  );
}

// --- F2: POST /api/v1/imports/:name ---
// Accepts a raw `.crate` body (Content-Type: application/octet-stream),
// writes it to `/var/run/crate/<name>.crate`, sniffs the magic bytes
// to confirm it looks like a crate archive, and returns size + sha256.
// The runtime caller is expected to subsequently invoke the local
// `crate import` for full validation if it cares about contents.

static void handleContainerImport(const httplib::Request &req, httplib::Response &res,
                                   const Config &config) {
  auto name = req.path_params.at("name");
  if (!isAuthorizedForContainer(req, config, "admin", name)) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  // 1.1.131 (the privops audit): an upload lands in /var/run/crate/0, where
  // POST .../start finds it and crated runs it as root (runArgsForContainer)
  // — a tenant's admin token scoped to pools uploaded a spec of its own
  // (a read-write share of the host's /) and started it: root on the host.
  // It also replaced root's saved .crate of a container in its pool.
  if (auto why = hostWideRefusal(req, config); !why.empty()) {
    jsonError(res, 403, "unauthorized: " + why + " (an imported .crate runs as root)");
    return;
  }
  auto reason = TransferPure::validateArtifactName(name + ".crate");
  if (!reason.empty()) {
    jsonError(res, 400, reason);
    return;
  }
  if (req.body.empty()) {
    jsonError(res, 400, "empty body — expected raw .crate octet-stream");
    return;
  }
  auto kind = TransferPure::sniffArchiveType(req.body.substr(0, 16));
  if (std::string(kind) == "unknown") {
    jsonError(res, 400, "body is not a crate archive (xz or openssl-encrypted)");
    return;
  }

  auto filename = name + ".crate";
  auto outPath = ARTIFACT_DIR + "/" + filename;

  // Atomic write: write to a temp file then rename. Avoids leaving a
  // half-written .crate in place if the connection drops mid-upload.
  auto tmpPath = outPath + ".tmp." + std::to_string(::getpid());
  int fd = ::open(tmpPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) { jsonError(res, 500, "open temp failed"); return; }
  ssize_t off = 0;
  while ((size_t)off < req.body.size()) {
    ssize_t n = ::write(fd, req.body.data() + off, req.body.size() - (size_t)off);
    if (n <= 0) { ::close(fd); ::unlink(tmpPath.c_str()); jsonError(res, 500, "write failed"); return; }
    off += n;
  }
  ::close(fd);
  if (::rename(tmpPath.c_str(), outPath.c_str()) != 0) {
    ::unlink(tmpPath.c_str());
    jsonError(res, 500, "rename failed");
    return;
  }

  auto digest = sha256OfFile(outPath);
  jsonOk(res, TransferPure::formatImportResponse(filename, (uint64_t)req.body.size(), digest));
}

// --- F2: POST /api/v1/privops/:verb (rootless track, 0.9.1) ---
//
// Generic handler for the privileged-operations IPC. Pure-side does
// the work: parses the body into a request struct, runs the per-verb
// validator, returns 501 for every verb (no handlers wired in 0.9.1
// — those land verb-by-verb in 0.9.2..0.9.7).
//
// Auth: admin-only. Privops touch host-wide state (jail lifecycle,
// firewall rules, ZFS attach), so per-container scope from the F2
// surface doesn't apply. Rate-limited under the kMutating bucket.

static void handlePrivOp(const httplib::Request &req, httplib::Response &res,
                         const Config &config) {
  if (!checkRateLimit(getClientId(req), "/api/v1/privops", RateLimit::kMutating)) {
    jsonError(res, 429, "rate limit exceeded");
    return;
  }
  if (!isAuthorized(req, config, "admin")) {
    jsonError(res, 403, "unauthorized");
    return;
  }
  // 1.1.131 (the privops audit): not with a token scoped to pools — a
  // tenant's admin token (its console, 0.7.4) ran every verb here as
  // uid 0, past the per-user gate
  if (auto why = hostWideRefusal(req, config); !why.empty()) {
    jsonError(res, 403, "unauthorized: " + why);
    return;
  }
  auto verbName = req.path_params.at("verb");
  PrivOpsPure::Verb v = PrivOpsPure::parseVerb(verbName);
  // 0.9.13: pass the rootless toggle through. The uid stays 0 here
  // — cpp-httplib doesn't expose the connection fd for getpeereid
  // and the bearer-token API doesn't carry uid. Per-user audit
  // wiring lights up in 0.9.14 alongside uid plumbing; for now
  // dispatchPrivOp's audit hook is a no-op when uid==0.
  // 1.1.143: the rest of what the privops socket does around a verb
  // runs there too (the devfs ruleset claim, the owner registries, the
  // firewall lease of a removed jail).
  auto result = Crated::dispatchPrivOp(v, req.body,
                                       config.rootlessPerUser, 0);
  res.status = result.status;
  res.set_content(result.body, "application/json");
}

// --- Route registration ---

// 1.1.74: called by Server::stop() before it stops the listeners.
void stopStreams() { g_streamsStopping.store(true); }

void registerRoutes(httplib::Server &srv, const Config &config,
                    bool isUnixListener) {
  // 1.1.23: stamp a non-spoofable listener marker on EVERY request
  // before it reaches a handler. Trust locality — "this peer arrived on
  // the root-owned Unix socket, treat as local admin" — must be decided
  // from which server instance accepted the connection, never from a
  // client-supplyable REMOTE_ADDR header (a remote TCP client could send
  // its own empty REMOTE_ADDR and be mistaken for a socket peer). We
  // erase any client-sent copy of the marker first, then set the
  // authoritative value; auth (isUnixSocketPeer) and getClientId read
  // it. If the pre-routing handler ever fails to run, the marker is
  // absent → treated as untrusted TCP → fail-closed.
  srv.set_pre_routing_handler(
    [isUnixListener](const httplib::Request &req, httplib::Response &) {
      auto &headers = const_cast<httplib::Request &>(req).headers;
      headers.erase("X-Crated-Listener");
      headers.emplace("X-Crated-Listener", isUnixListener ? "unix" : "tcp");
      return httplib::Server::HandlerResponse::Unhandled;
    });

  // Health check (no rate limit)
  srv.Get("/healthz", [](const httplib::Request &, httplib::Response &res) {
    res.set_content("{\"status\":\"ok\"}", "application/json");
  });

  // API v1 — read-only (F1) with rate limiting.
  // 1.1.36: these three had NO token check at all, so on the TCP
  // listener anyone could list every tenant's jails (names, paths,
  // IPs), read a container's VNC/WS ports, and read host facts.
  // crated.8 AUTHENTICATION has always said read endpoints need a
  // viewer or admin token; now they do (unix-socket peers stay
  // open, as everywhere else).
  srv.Get("/api/v1/containers",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      if (!isAuthorized(req, config, "viewer")) {
        jsonError(res, 403, "unauthorized");
        return;
      }
      handleListContainers(res, tokenPoolsForRequest(req, config), config.poolSeparator);
    });
  srv.Get("/api/v1/containers/:name/gui",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/gui", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      if (!isAuthorizedForContainer(req, config, "viewer", req.path_params.at("name"))) {
        jsonError(res, 403, "unauthorized");
        return;
      }
      handleContainerGui(req, res);
    });
  srv.Get("/api/v1/host",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/host", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      if (!isAuthorized(req, config, "viewer")) {
        jsonError(res, 403, "unauthorized");
        return;
      }
      handleHostInfo(res, res);
    });

  // Prometheus metrics (read rate limit; 1.1.91: cached, optional token)
  srv.Get("/metrics",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/metrics", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleMetrics(req, res, config);
    });

  // API v1 — management (F2) with auth + rate limiting
  srv.Get("/api/v1/containers/:name/stats",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/stats", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerStats(req, res, config);
    });
  srv.Get("/api/v1/containers/:name/logs",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/logs", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerLogs(req, res, config);
    });
  srv.Post("/api/v1/containers/:name/stop",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/stop", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerStop(req, res, config);
    });
  srv.Post("/api/v1/containers/:name/start",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/start", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerStart(req, res, config);
    });
  srv.Delete("/api/v1/containers/:name",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/destroy", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerDestroy(req, res, config);
    });
  srv.Post("/api/v1/containers/:name/restart",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/restart", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerRestart(req, res, config);
    });
  srv.Get("/api/v1/containers/:name/snapshots",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/snapshots-list", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleListSnapshots(req, res, config);
    });
  srv.Post("/api/v1/containers/:name/snapshots",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/snapshots-create", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleCreateSnapshot(req, res, config);
    });
  srv.Delete(R"(/api/v1/containers/:name/snapshots/:snap)",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/snapshots-delete", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleDeleteSnapshot(req, res, config);
    });
  srv.Get("/api/v1/containers/:name/stats/stream",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/stats-stream", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleStatsStream(req, res, config);
    });
  srv.Post("/api/v1/containers/:name/export",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/containers/export", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerExport(req, res, config);
    });
  srv.Get(R"(/api/v1/exports/:filename)",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/exports/download", RateLimit::kRead)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleExportDownload(req, res, config);
    });
  srv.Post(R"(/api/v1/imports/:name)",
    [&config](const httplib::Request &req, httplib::Response &res) {
      if (!checkRateLimit(getClientId(req), "/api/v1/imports", RateLimit::kMutating)) {
        jsonError(res, 429, "rate limit exceeded");
        return;
      }
      handleContainerImport(req, res, config);
    });

  // 0.9.1 — privops IPC. Generic dispatcher; admin-only, mutating
  // rate limit. Returns 501 for every verb until the matching
  // handler lands in 0.9.2..0.9.7.
  srv.Post("/api/v1/privops/:verb",
    [&config](const httplib::Request &req, httplib::Response &res) {
      handlePrivOp(req, res, config);
    });
}

}
