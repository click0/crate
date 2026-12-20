// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for crated REST routes — formatting and validation
// logic that has no daemon-state or syscall dependencies, so it can
// be unit-tested cheaply on Linux.
//

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace RoutesPure {

// --- Stats SSE event formatting ---

struct StatsInput {
  std::string name;
  int jid = 0;
  std::string ip;
  // RCTL key=value pairs as parsed from `rctl -u jail:<name>`.
  // Values are emitted as JSON numbers if numeric, else as strings.
  std::vector<std::pair<std::string, std::string>> usage;
};

// Build one SSE frame: `data: <json>\n\n`. The JSON payload includes
// `name`, `jid`, `ip`, all `usage` entries, plus a `ts` field with
// the supplied UNIX epoch (so callers can drive the clock from
// tests). Strings inside `usage` keys/values are JSON-escaped.
std::string formatStatsSseEvent(const StatsInput &in, long unixEpoch);

// --- Snapshot name validation ---

// Validate a user-supplied snapshot name as accepted by the daemon's
// snapshot endpoints. Rules:
//   - Length 1..64.
//   - Allowed characters: letters, digits, '.', '_', '-'.
//   - Reserved: "." and ".." (filesystem-reserved); also bare "0" is
//     allowed since ZFS permits it.
// Returns "" on success; otherwise a one-line reason suitable for
// returning to the client as the `error` field.
std::string validateSnapshotName(const std::string &name);

// --- Tiny JSON body extraction ---

// Extract the value of a top-level string field from a small JSON
// object, e.g. extractNameField(R"({"name":"backup-1"})", "name")
// returns "backup-1". Returns "" if the field is absent, the body
// is empty, or the value is not a JSON string. This is intentionally
// minimal — the daemon's request bodies are tiny and we don't want
// to pull in a JSON parser.
//
// Quirks (documented for tests):
//   - Whitespace allowed around the colon and quotes.
//   - Backslash escapes (\", \\, \n) inside the value are decoded.
//   - No nested objects/arrays — first matching key at any depth
//     wins, which is acceptable given the daemon's controlled input.
std::string extractStringField(const std::string &body, const std::string &fieldName);

// --- Pool filtering of the container list ---

// 1.1.88: filter a `jls --libxo json` body down to the jails whose pool
// one of `allowedPools` permits (PoolPure::inferPool +
// tokenAllowsContainer). An EMPTY `allowedPools` means unrestricted —
// the body is returned unchanged (admin / unix-socket callers get it
// byte-for-byte as jls produced it). The jls shape is preserved
// exactly: only the disallowed jail objects are dropped from the
// "jail" array, with full JSON string/escape awareness so a jail's
// path or hostname cannot throw off the object split. A body that does
// not look like jls json is returned unchanged — the route still had to
// pass the viewer-role auth gate to reach here, so this fails open to
// the prior behaviour rather than hiding everything on a surprise.
std::string filterContainersByPool(const std::string &jlsJson,
                                   const std::vector<std::string> &allowedPools,
                                   char poolSeparator);

// 1.1.114: GET /api/v1/containers is built by crated, not taken from
// `jls --libxo json`, whose default fields are jid, ipv4, hostname and
// path: no name — the hub's dashboard showed the host's hostname as the
// name of every container, and filterContainersByPool, which reads
// "name", let a pool-scoped token see nothing — and an empty ipv4 for a
// vnet jail, whose addresses live in its own network stack. The libxo
// shape is kept ({"__version":"2","jail-information":{"jail":[...]}}).
struct ContainerRow {
  int jid = 0;
  std::string name;        // the kernel's ("web_pid4242", or the jid): what the routes take
  std::string container;   // the container name ("web")
  std::string hostname;
  std::string path;
  std::string ipv4;        // the first address, "" when none
  std::string ipv6;        // the first global address, "" when none
  std::vector<std::string> ipv4All, ipv6All;
};
std::string renderContainersJson(const std::vector<ContainerRow> &rows);
// The rows a token with `allowedPools` may see — by the container name,
// as every other pool check (empty `allowedPools`: all of them).
std::vector<ContainerRow> filterRowsByPool(const std::vector<ContainerRow> &rows,
                                           const std::vector<std::string> &allowedPools,
                                           char poolSeparator);

// 1.1.97: the streaming routes (log follow, stats SSE) share one cap of
// kMaxStreamingClients for the daemon. Before, any one client could hold
// all of it — one viewer token, 8 follows, and every other viewer got 503
// for as long as it liked. A key (the bearer token, "unix", or the peer
// address) now holds at most `perKey` of the `total`. Not thread-safe:
// the caller holds a mutex.
class StreamSlots {
public:
  enum class Result { Ok, TotalFull, KeyFull };
  Result tryAcquire(const std::string &key, unsigned perKey, unsigned total);
  void release(const std::string &key);
  unsigned total() const { return total_; }
  unsigned count(const std::string &key) const;
private:
  std::map<std::string, unsigned> byKey_;
  unsigned total_ = 0;
};

} // namespace RoutesPure
