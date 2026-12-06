// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#pragma once

//
// Pure helpers for the crated WebSocket console (RFC 6455).
//
// Everything in this header is allocation-light and side-effect-free
// so it can be unit-tested on Linux without any OpenSSL or socket
// plumbing. The runtime side (daemon/ws_console.cpp) handles the TCP
// listener, accept loop, and jail-side I/O.
//

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace WsPure {

// --- Hash + base64 (used by the handshake) ---

// Raw SHA-1 digest of `input`. Returns 20 bytes. Implemented inline
// (RFC 3174) so tests do not need to link against libcrypto.
std::string sha1Raw(const std::string &input);

// Standard base64 encoder (RFC 4648, no line breaks). The result
// length is `4 * ceil(input.size() / 3)`. No padding stripping.
std::string base64Encode(const std::string &input);

// --- Handshake ---

// Compute the Sec-WebSocket-Accept header value from the client's
// Sec-WebSocket-Key, per RFC 6455 §4.2.2:
//
//   accept = base64(SHA1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
std::string computeAcceptKey(const std::string &clientKey);

// Result of parsing a client handshake request.
struct HandshakeRequest {
  bool ok = false;            // overall: all required headers present + valid
  std::string failureReason;  // when !ok: human-readable cause for HTTP 400
  std::string clientKey;      // Sec-WebSocket-Key (base64 16-byte nonce)
  int version = 0;            // Sec-WebSocket-Version (must be 13)
  std::string path;           // request-target
};

// Parse the raw HTTP/1.1 request bytes (header block, ending in
// \r\n\r\n) the daemon read from the socket. Tolerates lower- and
// mixed-case header names, multiple spaces around the colon, and
// extra trailing whitespace. Does NOT validate the host header.
HandshakeRequest parseHandshakeRequest(const std::string &rawRequest);

// Build the 101 Switching Protocols response for an accepted
// handshake. Output ends with \r\n\r\n so it is ready to write to
// the socket.
std::string buildHandshakeResponse(const std::string &acceptKey);

// Build a 400 Bad Request response for a rejected handshake. The
// `reason` is included as the response body so a curl-style client
// can see what went wrong.
std::string buildHandshakeRejection(const std::string &reason);

// --- Frames (RFC 6455 §5) ---

// Subset of the opcodes we care about. Reserved opcodes are
// rejected at parse time.
enum class Opcode : uint8_t {
  Continuation = 0x0,
  Text         = 0x1,
  Binary       = 0x2,
  Close        = 0x8,
  Ping         = 0x9,
  Pong         = 0xA,
};

struct Frame {
  Opcode opcode = Opcode::Text;
  bool fin = true;
  bool masked = false;
  std::string payload; // already unmasked
};

// 1.1.37: largest payload parseFrame accepts (1 MiB). A frame
// announcing more is a protocol error (<0), not an "incomplete" (0),
// so the daemon stops buffering instead of waiting for gigabytes.
constexpr uint64_t kMaxFramePayload = 1024 * 1024;

// Parse one frame from a byte buffer. Returns:
//   >0 — number of bytes consumed; `out` filled in.
//    0 — incomplete; caller must read more bytes and try again.
//   <0 — protocol error; close the connection with code 1002
//        (reserved opcode, bad control frame, payload > kMaxFramePayload).
//
// Per RFC 6455, frames from the client MUST be masked; frames from
// the server MUST NOT be masked. This parser accepts either (it is
// used on both ends) and reports the masked bit in `out.masked`.
int parseFrame(const std::string &buf, Frame &out);

// Build one outgoing frame. `mask` controls the MASK bit:
//   - server -> client: pass mask=false (server frames must not be masked)
//   - client -> server: pass mask=true and supply `maskKey` (4 bytes).
//                       If `maskKey` is empty, a deterministic
//                       all-zero key is used (sufficient because
//                       masking is anti-cache, not anti-tamper).
std::string encodeFrame(Opcode opcode, const std::string &payload,
                        bool mask = false,
                        const std::string &maskKey = "");

// Build a CLOSE frame with a status code (RFC 6455 §7.4) and optional
// reason. Both the runtime and tests use this to terminate cleanly.
std::string encodeCloseFrame(uint16_t code, const std::string &reason = "");

// --- 1.1.92: pre-auth handshake limits ---
//
// The console used to bound the handshake only by SO_RCVTIMEO, which
// is per recv(2) — and the header is read one byte at a time, so a
// client sending a byte every 14 s held a session slot forever, and 64
// such connections locked the console out.

// Milliseconds left of a handshake that started at `startMs` with a
// total budget of `budgetMs`, at `nowMs` (all on one monotonic clock).
// <= 0 means the deadline has passed. A clock that went backwards
// (now < start) counts as no time used.
long handshakeRemainingMs(long startMs, long nowMs, long budgetMs);

// Concurrent pre-auth handshakes per peer address, so one address
// cannot take every session slot by reconnecting as fast as the
// deadline frees them. Not thread-safe: the caller holds a mutex.
class PeerSlots {
public:
  // Take a slot for `peer` unless it already holds `maxPerPeer`.
  bool tryAcquire(const std::string &peer, unsigned maxPerPeer);
  // Give one back; a peer with none left is forgotten.
  void release(const std::string &peer);
  unsigned count(const std::string &peer) const;
  size_t peers() const { return slots_.size(); }
private:
  std::map<std::string, unsigned> slots_;
};

// True when the console's bind address accepts loopback connections
// only ("127.0.0.0/8", "::1", "localhost"). The console speaks
// cleartext and its handshake carries an admin bearer token, so crated
// warns at start-up when this is false.
bool isLoopbackBind(const std::string &host);

// 1.1.99: console_ws.tls takes its certificate and key from tls.cert /
// tls.key; "" when the pair is usable as configured, else the start-up
// error.
std::string checkConsoleTls(bool consoleTls, const std::string &cert,
                            const std::string &key);

} // namespace WsPure
