// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure aggregation helpers for the hub web dashboard. The runtime
// side (`hub/api.cpp`) gathers raw `NodeStatus` records from the
// poller; this module converts them into summary numbers and a
// dashboard-friendly JSON shape, with no I/O.
//

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace AggregatorPure {

// Minimal projection of `Poller::NodeStatus` so this module has no
// dependency on the runtime header (and tests can construct inputs
// trivially).
struct NodeView {
  std::string name;
  std::string host;
  bool reachable = false;
  // Number of containers the node reported (0 if unreachable or no
  // jails). We don't depend on the parsed JSON here — the caller
  // counts beforehand.
  unsigned containerCount = 0;
};

struct Summary {
  unsigned nodesTotal     = 0;
  unsigned nodesReachable = 0;
  unsigned nodesDown      = 0;
  unsigned containersTotal = 0;
};

// Compute summary across all nodes.
Summary summarise(const std::vector<NodeView> &nodes);

// Render the summary as a small JSON object suitable for the web
// dashboard's overview banner. Field order is stable so a diff-based
// test can pin it.
std::string renderSummaryJson(const Summary &s);

// Count top-level objects in a JSON array string. Used so the
// runtime can derive `containerCount` for each node from the raw
// JSON returned by `/api/v1/containers` without pulling in a JSON
// parser. Recognises:
//   - empty array `[]` → 0
//   - `[{...},{...}]` → 2
// Returns 0 on malformed input.
unsigned countTopLevelObjects(const std::string &jsonArray);

// 1.1.49: normalise a node's `GET /api/v1/containers` body to the bare
// container ARRAY. crated answers {"status":"ok","data":<jls --libxo
// json>} where data is an OBJECT {"__version":..,"jail-information":
// {"jail":[...]}}; the hub stored that whole envelope, so
// countTopLevelObjects() saw 0 containers on every node and the
// dashboard's JSON.parse() of an already-parsed object threw. Accepts:
//   [ ... ]                                    -> as is
//   {"status":..,"data":[ ... ]}               -> data
//   {"status":..,"data":{"jail-information":{"jail":[ ... ]}}} -> jail
//   {"jail-information":{"jail":[ ... ]}}      -> jail
// Anything else (non-JSON error page, missing array) -> "[]". 1.1.155: so
// is an array that is not JSON all through: the hub puts it into one
// document with every other node's.
std::string extractContainerArray(const std::string &body);

// 1.1.155: `body` is one JSON value and nothing else.
bool isJson(const std::string &body);

// 1.1.49: "host:port", "[v6]:port", "v6" or "host" -> host + port.
// Returns false when the port part is not a number 1..65535.
bool splitHostPort(const std::string &spec, std::string &host, int &port,
                   int defaultPort = 9800);

// 1.1.155: a node's `host:` with its `port:`. A host that names a port
// ("alpha:9800", "[fd00::5]:9800") keeps it. For an IPv6 address the key
// was ignored: it was taken for a host with a port, having a ':'.
std::string joinHostPort(const std::string &host, const std::string &port);

// 1.1.155: whether a request was made on this host by something other
// than a web page: from loopback, with no header a browser (Origin,
// Sec-Fetch-Site) or a reverse proxy adds. A proxy that adds none cannot
// be told from a local client.
bool fromThisHost(const std::string &remoteAddr, const std::function<bool(const char *)> &hasHeader);

} // namespace AggregatorPure
