// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Pure helpers extracted from daemon/metrics.cpp for unit testing.

#pragma once

#include <map>
#include <string>
#include <vector>

namespace MetricsPure {

// Parse rctl -u output ("resource=value\n" lines) into a key→value map.
std::map<std::string, std::string> parseRctlUsage(const std::string &rctlOutput);

// 1.1.96: a boolean jail parameter as `jls -q` prints it. FreeBSD 14
// prints `dying` as "false" / "true"; the collector compared it with "0",
// so no jail ever counted as running — crate_containers_running stayed 0
// and the per-container RCTL series were never emitted. Accepts both
// spellings (and "no" / "yes").
bool jlsFlagIsFalse(const std::string &value);

// 1.1.91: GET /metrics used to run 2 x jls plus one rctl per jail on
// every request, with no token, at up to the read rate limit per
// client IP. crated now serves a cached copy for `metrics.cache_seconds`
// (default 5; 0 disables). True when a copy collected at `collectedAt`
// (seconds, monotonic; < 0 = never collected) may still be served at
// `now` under `ttlSeconds`.
bool cacheFresh(long now, long collectedAt, unsigned ttlSeconds);

// 1.1.91: who may read /metrics. With `metrics.require_token: false`
// (the default, unchanged behaviour) anyone who reaches the listener;
// with `true`, a request authorized as viewer (or a unix-socket peer)
// whose token is NOT pool-scoped: the exposition covers every jail on
// the host (names, VNC / WS ports), so a pool-scoped token would read
// other tenants' data — the leak 1.1.88 closed for /api/v1/containers.
// `tokenPools` is tokenPoolsForRequest(): empty = unrestricted; a "*"
// entry also counts as unrestricted.
enum class Access { Allow, DenyUnauthorized, DenyPoolScoped };
Access decideAccess(bool requireToken, bool authorizedViewer,
                    const std::vector<std::string> &tokenPools);

}
