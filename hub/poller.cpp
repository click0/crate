// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "poller.h"
#include "aggregator_pure.h"   // 1.1.49: extractContainerArray / splitHostPort

// 1.1.49: without this httplib::SSLClient does not exist (daemon/server.cpp
// defines it; the hub never did, so the TLS branch could not compile).
#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif
#include <httplib.h>
#include <yaml-cpp/yaml.h>

#include <chrono>
#include <iostream>
#include <thread>

namespace CrateHub {

std::vector<HaPure::HaSpec> loadHaSpecs(const std::string &configPath,
                                        long *outThresholdSeconds) {
  std::vector<HaPure::HaSpec> specs;
  if (outThresholdSeconds) *outThresholdSeconds = 60;  // default
  try {
    YAML::Node root = YAML::LoadFile(configPath);
    auto haNode = root["ha"];
    if (!haNode) return specs;
    if (outThresholdSeconds && haNode["threshold_seconds"])
      *outThresholdSeconds = haNode["threshold_seconds"].as<long>();
    if (auto specList = haNode["specs"]) {
      for (auto s : specList) {
        HaPure::HaSpec sp;
        sp.containerName = s["container"].as<std::string>("");
        sp.primaryNode   = s["primary"].as<std::string>("");
        if (auto partners = s["partners"]) {
          for (auto p : partners)
            sp.partnerNodes.push_back(p.as<std::string>());
        }
        specs.push_back(std::move(sp));
      }
    }
  } catch (const std::exception &e) {
    std::cerr << "crate-hub: failed to load HA specs: " << e.what() << std::endl;
  }
  return specs;
}

std::vector<NodeConfig> loadNodes(const std::string &configPath,
                                  unsigned *outPollIntervalSec) {
  std::vector<NodeConfig> nodes;
  if (outPollIntervalSec) *outPollIntervalSec = 15;  // default
  try {
    YAML::Node root = YAML::LoadFile(configPath);
    if (auto nodeList = root["nodes"]) {
      for (auto n : nodeList) {
        // 1.1.49: a node without `host` used to throw and silently drop
        // every node after it; report and skip just that one.
        if (!n["host"]) {
          std::cerr << "crate-hub: nodes[] entry without 'host' skipped" << std::endl;
          continue;
        }
        NodeConfig nc;
        nc.host = n["host"].as<std::string>();
        // Documented `port:` key (crate-hub.8) — folded into host:port.
        if (n["port"])
          nc.host = AggregatorPure::joinHostPort(nc.host, n["port"].as<std::string>());   // 1.1.155
        nc.name = n["name"].as<std::string>(nc.host);
        nc.tlsCert = n["tls_cert"].as<std::string>("");
        nc.tlsKey = n["tls_key"].as<std::string>("");
        nc.token = n["token"].as<std::string>("");
        nc.datacenter = n["datacenter"].as<std::string>("");
        nc.tls = n["tls"].as<bool>(!nc.tlsCert.empty());
        nc.caCert = n["ca_cert"].as<std::string>("");
        nodes.push_back(nc);
      }
    }
    if (outPollIntervalSec && root["poll_interval"]) {
      auto v = root["poll_interval"].as<long>();
      // Sanity: poll_interval must be at least 1 second to avoid
      // CPU-spin loops, and capped at one hour to avoid an
      // operator-typo from leaving a node looking "down" for days.
      if (v < 1)     v = 1;
      if (v > 3600)  v = 3600;
      *outPollIntervalSec = static_cast<unsigned>(v);
    }
  } catch (const std::exception &e) {
    std::cerr << "crate-hub: failed to load config: " << e.what() << std::endl;
  }
  return nodes;
}

Poller::Poller(const std::vector<NodeConfig> &nodes, Store &store,
               unsigned pollIntervalSec, long retentionHours)
  : nodes_(nodes), store_(store), pollIntervalSec_(pollIntervalSec),
    retentionHours_(HistoryPure::clampRetentionHours(retentionHours))
{
  statuses_.resize(nodes.size());
  for (size_t i = 0; i < nodes.size(); i++) {
    statuses_[i].name = nodes[i].name;
    statuses_[i].host = nodes[i].host;
    statuses_[i].datacenter = nodes[i].datacenter;
  }
}

void Poller::run() {
  // 1.1.114: a loop per node, each on its own schedule, each request
  // bounded (kRequestDeadlineSec): one slow node delays only itself — it
  // held every other node, and a primary that died meanwhile stayed
  // "reachable" for the HA orders.
  std::vector<std::thread> threads;
  threads.reserve(nodes_.size());
  for (size_t i = 0; i < nodes_.size(); i++)
    threads.emplace_back([this, i]() {
      while (running_) {
        pollNode(nodes_[i], statuses_[i]);
        for (unsigned s = 0; s < pollIntervalSec_ && running_; s++)
          std::this_thread::sleep_for(std::chrono::seconds(1));
      }
    });
  // 1.1.114: the store keeps `retention_hours` (it grew without bound:
  // only POST /api/v1/admin/prune pruned it)
  time_t nextPrune = 0;
  while (running_) {
    const time_t now = ::time(nullptr);
    if (now >= nextPrune) {
      long gone = store_.prune(retentionHours_);
      if (gone > 0)
        std::cerr << "crate-hub: store: " << gone << " samples older than " << retentionHours_
                  << " h pruned" << std::endl;
      nextPrune = now + 3600;
    }
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }
  for (auto &t : threads)
    t.join();
}

void Poller::stop() {
  running_ = false;
}

namespace {

// 1.1.114: one GET, its body capped at kMaxBodyBytes (a node, or a MITM
// on a plain node, could stream an endless body into memory)
bool fetch(httplib::Client &cli, const std::string &path, int &status, std::string &body,
           std::string &err) {
  status = 0;
  body.clear();
  bool tooBig = false;
  auto res = cli.Get(path,
    [&](const httplib::Response &r) { status = r.status; return true; },
    [&](const char *data, size_t len) {
      if (body.size() + len > kMaxBodyBytes) { tooBig = true; return false; }
      body.append(data, len);
      return true;
    });
  if (tooBig) { err = path + ": body over " + std::to_string(kMaxBodyBytes >> 20) + " MiB"; return false; }
  if (!res) { err = path + ": " + httplib::to_string(res.error()); return false; }
  return true;
}

}

void Poller::pollNode(const NodeConfig &node, NodeStatus &status) {
  try {
    // Parse host:port — 1.1.49: IPv6 literals ([::1]:9800, ::1) too; the
    // old rfind(':') split made them permanently "down" with lastError
    // "stoi".
    std::string host; int port = 9800;
    if (!AggregatorPure::splitHostPort(node.host, host, port))
      throw std::runtime_error("invalid node host '" + node.host + "' (want host, host:port or [v6]:port)");

    // 1.1.49: TLS when `tls: true` or a client cert is given; the server
    // certificate is always verified (against `ca_cert` when set, else
    // the system store). Before this an HTTPS crated with a server-only
    // cert could not be polled at all, and TLS implied no verification.
    std::unique_ptr<httplib::Client> cli;
    if (node.tls) {
      // 1.1.52: httplib::SSLClient derives from ClientImpl, not from
      // Client, so the 1.1.49 `cli = std::move(ssl)` never compiled (the
      // hub had no build target, so nothing noticed). Client itself picks
      // the TLS implementation from the URL scheme; IPv6 literals need
      // brackets in the URL.
      std::string hostPort = (host.find(':') != std::string::npos ? "[" + host + "]" : host)
                             + ":" + std::to_string(port);
      if (!node.tlsCert.empty())
        cli = std::make_unique<httplib::Client>("https://" + hostPort, node.tlsCert, node.tlsKey);
      else
        cli = std::make_unique<httplib::Client>("https://" + hostPort);
      if (!node.caCert.empty()) cli->set_ca_cert_path(node.caCert);
      cli->enable_server_certificate_verification(true);
    } else {
      cli = std::make_unique<httplib::Client>(host, port);
    }
    cli->set_connection_timeout(kConnectTimeoutSec, 0);
    cli->set_read_timeout(kReadTimeoutSec, 0);
    cli->set_max_timeout(std::chrono::seconds(kRequestDeadlineSec));   // 1.1.114: the whole request

    if (!node.token.empty())
      cli->set_bearer_token_auth(node.token);

    // Fetch /api/v1/host
    int hostStatus = 0;
    std::string hostBody, hostErr;
    bool hostOk = fetch(*cli, "/api/v1/host", hostStatus, hostBody, hostErr) && hostStatus == 200;
    {
      std::lock_guard<std::mutex> lock(statusMutex_);
      if (hostOk) {
        status.hostInfo = hostBody;
        status.reachable = true;
        // Reset down-streak on a successful poll.
        status.firstDownAt = 0;
      } else {
        status.reachable = false;
        if (status.firstDownAt == 0)
          status.firstDownAt = ::time(nullptr);
      }
    }

    // Fetch /api/v1/containers (1.1.114: not from a node that just
    // failed the first request — a second full timeout for nothing)
    int ctStatus = 0;
    std::string ctBody, ctErr;
    bool ctOk = hostOk && fetch(*cli, "/api/v1/containers", ctStatus, ctBody, ctErr) && ctStatus == 200;
    if (ctOk && !AggregatorPure::isJson(ctBody)) {   // 1.1.155
      ctOk = false;
      ctErr = "/api/v1/containers: the answer is not JSON";
    }
    std::string hostInfoCopy, containersCopy;
    bool reachable = false;
    long count = -1;
    {
      // 1.1.49: every status write under the mutex (lastError and the
      // recordPoll() arguments were read/written unlocked while
      // getNodeStatuses() copied the vector). A failed poll keeps the
      // previous container list but marks it stale.
      std::lock_guard<std::mutex> lock(statusMutex_);
      if (ctOk) {
        status.containers = AggregatorPure::extractContainerArray(ctBody);
        status.containersStale = false;
        status.lastError.clear();
        count = (long)AggregatorPure::countTopLevelObjects(status.containers);
      } else {
        status.containersStale = true;
        if (!hostOk)
          status.lastError = hostErr.empty() ? "host: HTTP " + std::to_string(hostStatus) : hostErr;
        else
          status.lastError = ctErr.empty() ? "containers: HTTP " + std::to_string(ctStatus) : ctErr;
      }
      reachable = status.reachable && ctOk;
      hostInfoCopy = status.hostInfo;
      containersCopy = status.containers;
    }

    // 1.1.114: every poll is a sample (reachable, the count); the
    // container JSON is stored when it changed
    store_.recordPoll(node.name, reachable, count, hostInfoCopy, reachable ? containersCopy : std::string());

  } catch (const std::exception &e) {
    {
      std::lock_guard<std::mutex> lock(statusMutex_);
      status.reachable = false;
      status.containersStale = true;
      if (status.firstDownAt == 0)
        status.firstDownAt = ::time(nullptr);
      status.lastError = e.what();
    }
    store_.recordPoll(node.name, false, -1, "", "");   // 1.1.114: a down sample too
  }
}

std::vector<Poller::NodeStatus> Poller::getNodeStatuses() const {
  std::lock_guard<std::mutex> lock(statusMutex_);
  return statuses_;
}

}
