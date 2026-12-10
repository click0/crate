// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
//
// Authentication middleware for crated REST API.
// Supports: Bearer API tokens. 1.1.96: a client certificate (tls.ca) is
// a transport gate enforced by the TLS listener; it carries no role.

#pragma once

#include "config.h"

#include <string>
#include <vector>

namespace httplib { struct Request; }

namespace Crated {

// Check if request is authorized for the given role.
// Returns true if authorized, false otherwise.
// Unix socket peer (always admin), else the Bearer token. 1.1.96: there
// is no mTLS CN check — a client certificate only gets a TCP client
// past the TLS handshake (see AuthPure::checkTlsClientCert).
bool isAuthorized(const httplib::Request &req, const Config &config,
                  const std::string &requiredRole);

// As above, but also enforces the per-token pool ACL (added in
// 0.7.4) against the container the request is targeting. The pool
// is inferred from `containerName` via PoolPure::inferPool with
// `config.poolSeparator`. F2 endpoints with a `:name` URL
// parameter should use this variant; routes that don't address a
// specific container (e.g. /api/v1/host) keep using
// isAuthorized().
bool isAuthorizedForContainer(const httplib::Request &req,
                              const Config &config,
                              const std::string &requiredRole,
                              const std::string &containerName);

// 1.1.88: the `pools:` ACL of the token that authorized this request,
// for routes that return a LIST and must filter it (GET
// /api/v1/containers). An empty vector means unrestricted — a unix
// socket peer, a token with no `pools:`, or (defensively) no matching
// token. Call only after isAuthorized() returned true.
std::vector<std::string> tokenPoolsForRequest(const httplib::Request &req,
                                               const Config &config);

// 1.1.131: "" when the request may use a host-wide route (POST
// /api/v1/privops): a unix-socket peer, or a token without `pools:`
// (AuthPure::hostWideRefusal). Fails closed. Call after isAuthorized().
std::string hostWideRefusal(const httplib::Request &req, const Config &config);

}
