// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Pure Bearer-token authorisation logic extracted from daemon/auth.cpp.
// Decoupled from OpenSSL: callers (and tests) supply the SHA-256 callback.
// The httplib/getpeereid bits stay in daemon/auth.cpp.

#pragma once

#include "../daemon/config.h"   // Crated::AuthToken

#include <functional>
#include <string>

namespace AuthPure {

// Strip the "Bearer " prefix from an Authorization header value.
// Returns empty string if the header is empty, too short, or not Bearer.
std::string parseBearerToken(const std::string &authHeader);

// Look up a hashed token in the token list and check the role gate.
//   - if no entry matches -> false
//   - if requiredRole == "viewer", any role is allowed
//   - otherwise the role must match exactly OR be "admin"
bool checkTokenRole(const std::string &tokenHash,
                    const std::vector<Crated::AuthToken> &tokens,
                    const std::string &requiredRole);

// Combined: parse + hash + role-check. sha256Fn is injected so tests
// don't need OpenSSL.
bool checkBearerAuth(const std::string &authHeader,
                     const std::vector<Crated::AuthToken> &tokens,
                     const std::string &requiredRole,
                     const std::function<std::string(const std::string&)> &sha256Fn);

// --- TTL + scope (added in 0.7.1) ---

// Parse an ISO 8601 UTC timestamp ("YYYY-MM-DDTHH:MM:SSZ" or
// "YYYY-MM-DDTHH:MM:SS+00:00") into a UNIX epoch. Returns -1 on
// any parse error. Pure — uses timegm via the standard library.
long parseIso8601Utc(const std::string &s);

// True iff `now` is strictly after the token's expiry. Tokens with
// expiresAt == 0 are treated as "never expires" so existing
// crated.conf files keep working untouched.
bool isExpired(const Crated::AuthToken &t, long now);

// True iff at least one entry in `scope` matches `path`. An empty
// `scope` list means "no restriction" (always true). Patterns:
//   - exact match:   "/api/v1/host"
//   - trailing wild: "/api/v1/containers/*" matches any path that
//                    starts with "/api/v1/containers/" (note: the
//                    slash is required so the bare prefix
//                    "/api/v1/containers" does NOT match this glob).
bool pathInScope(const std::vector<std::string> &scope,
                 const std::string &path);

// Combined: parse + hash + role-check + expiry-check + scope-check.
// `now` is the current UNIX epoch (injectable for tests). `path` is
// the request path the daemon is gating; used for scope matching.
bool checkBearerAuthFull(const std::string &authHeader,
                         const std::vector<Crated::AuthToken> &tokens,
                         const std::string &requiredRole,
                         const std::string &path,
                         long now,
                         const std::function<std::string(const std::string&)> &sha256Fn);

// 1.1.131 (the privops audit): the token whose hash is `tokenHash` may use a
// host-wide route — POST /api/v1/privops, POST /api/v1/imports — only when
// it is not scoped to pools (none listed, or "*"). An `admin` token with `pools:` is a tenant's (a console of its
// own jails, 0.7.4) and reached privops as uid 0, where the per-user gate
// never runs: every verb on every jail of the host. "" when allowed, else
// why not (no such token included: fail closed).
std::string hostWideRefusal(const std::string &tokenHash,
                            const std::vector<Crated::AuthToken> &tokens);

// 1.1.96: the TLS listener's client-certificate settings. cpp-httplib's
// SSLServer, given a CA (tls.ca), sets SSL_VERIFY_PEER |
// SSL_VERIFY_FAIL_IF_NO_PEER_CERT itself: with tls.ca every TCP client
// must present a certificate signed by it, and without tls.ca none is
// asked for. tls.require_client_cert was parsed and used nowhere, so
// `require_client_cert: true` without tls.ca read as mTLS while the
// listener verified no client at all. A client certificate is a
// transport gate only — the bearer token still decides the role.
struct TlsClientCertCheck {
  std::string error;   // refuse to start
  std::string note;    // print once at start-up
};
TlsClientCertCheck checkTlsClientCert(bool requireClientCert,
                                      const std::string &cert,
                                      const std::string &key,
                                      const std::string &ca);

}
