// Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.

#include "routes_pure.h"
#include "../lib/json_pure.h"
#include "../lib/pool_pure.h"

#include <sstream>

namespace RoutesPure {

namespace {

bool isAllDigits(const std::string &s) {
  if (s.empty()) return false;
  for (auto c : s) if (c < '0' || c > '9') return false;
  return true;
}

bool looksLikeNumber(const std::string &s) {
  // Accept integers and decimals like "1234" or "1.5". RCTL emits ints
  // for everything we care about, but be lenient.
  if (s.empty()) return false;
  size_t i = 0;
  if (s[0] == '-') i++;
  bool sawDigit = false, sawDot = false;
  for (; i < s.size(); i++) {
    if (s[i] >= '0' && s[i] <= '9') { sawDigit = true; continue; }
    if (s[i] == '.' && !sawDot) { sawDot = true; continue; }
    return false;
  }
  return sawDigit;
}

// 1.1.29: delegates to the shared escaper.
void appendJsonEscaped(std::ostringstream &os, const std::string &s) {
  os << JsonPure::escape(s);
}

} // anon

std::string formatStatsSseEvent(const StatsInput &in, long unixEpoch) {
  std::ostringstream os;
  os << "data: {";
  os << "\"ts\":" << unixEpoch;
  os << ",\"name\":\"";
  appendJsonEscaped(os, in.name);
  os << "\"";
  os << ",\"jid\":" << in.jid;
  os << ",\"ip\":\"";
  appendJsonEscaped(os, in.ip);
  os << "\"";
  for (auto &kv : in.usage) {
    os << ",\"";
    appendJsonEscaped(os, kv.first);
    os << "\":";
    if (looksLikeNumber(kv.second)) {
      os << kv.second;
    } else {
      os << "\"";
      appendJsonEscaped(os, kv.second);
      os << "\"";
    }
  }
  os << "}\n\n";
  (void)isAllDigits; // keep compiler happy if someday unused
  return os.str();
}

std::string validateSnapshotName(const std::string &name) {
  if (name.empty()) return "snapshot name is empty";
  if (name.size() > 64) return "snapshot name is longer than 64 chars";
  if (name == "." || name == "..") return "snapshot name is reserved";
  for (auto c : name) {
    bool ok = (c >= 'a' && c <= 'z')
           || (c >= 'A' && c <= 'Z')
           || (c >= '0' && c <= '9')
           || c == '.' || c == '_' || c == '-';
    if (!ok) {
      std::ostringstream os;
      os << "invalid character '" << c << "' in snapshot name";
      return os.str();
    }
  }
  return "";
}

std::string extractStringField(const std::string &body, const std::string &fieldName) {
  // Find "fieldName" (with surrounding double quotes)
  std::string needle = "\"" + fieldName + "\"";
  auto k = body.find(needle);
  if (k == std::string::npos) return "";
  k += needle.size();
  // Skip whitespace and exactly one ':'
  while (k < body.size() && (body[k] == ' ' || body[k] == '\t' || body[k] == '\n' || body[k] == '\r')) k++;
  if (k >= body.size() || body[k] != ':') return "";
  k++;
  while (k < body.size() && (body[k] == ' ' || body[k] == '\t' || body[k] == '\n' || body[k] == '\r')) k++;
  if (k >= body.size() || body[k] != '"') return "";
  k++; // past opening quote
  std::string out;
  while (k < body.size() && body[k] != '"') {
    if (body[k] == '\\' && k + 1 < body.size()) {
      char esc = body[k + 1];
      switch (esc) {
        case '"':  out += '"';  break;
        case '\\': out += '\\'; break;
        case '/':  out += '/';  break;
        case 'n':  out += '\n'; break;
        case 'r':  out += '\r'; break;
        case 't':  out += '\t'; break;
        case 'b':  out += '\b'; break;
        case 'f':  out += '\f'; break;
        default:   out += esc;  break;
      }
      k += 2;
    } else {
      out += body[k];
      k++;
    }
  }
  // If we didn't find a closing quote, treat the field as malformed.
  if (k >= body.size()) return "";
  return out;
}

namespace {

// Advance past a JSON string whose opening quote is at s[i]. Returns the
// index just after the closing quote (or s.size() if unterminated).
size_t skipJsonString(const std::string &s, size_t i) {
  // s[i] == '"'
  for (size_t k = i + 1; k < s.size(); k++) {
    if (s[k] == '\\') { k++; continue; }   // skip the escaped char
    if (s[k] == '"') return k + 1;
  }
  return s.size();
}

// The value of the top-level "name" key inside one jls jail object
// `obj` (the text between its { and }). "" if absent. jls jail objects
// are flat, and the literal token is "name" with its quotes, so this
// never matches a longer key such as "osrelname".
std::string jailObjectName(const std::string &obj) {
  const std::string key = "\"name\"";
  for (size_t i = 0; i < obj.size(); ) {
    if (obj[i] != '"') { i++; continue; }
    // A string starts here. If it is the key "name" followed by ':',
    // read the value. Otherwise skip the whole string (a value that
    // merely equals "name" is not a key and must not be mistaken for one).
    if (obj.compare(i, key.size(), key) == 0) {
      size_t j = i + key.size();
      while (j < obj.size() && (obj[j] == ' ' || obj[j] == '\t')) j++;
      if (j < obj.size() && obj[j] == ':') {
        j++;
        while (j < obj.size() && (obj[j] == ' ' || obj[j] == '\t')) j++;
        if (j >= obj.size() || obj[j] != '"') return "";
        size_t end = skipJsonString(obj, j);   // value string
        if (end > j + 1) return obj.substr(j + 1, end - j - 2);  // names have no escapes
        return "";
      }
    }
    i = skipJsonString(obj, i);   // not the key: skip this string
  }
  return "";
}

} // namespace

std::string filterContainersByPool(const std::string &jlsJson,
                                   const std::vector<std::string> &allowedPools,
                                   char poolSeparator) {
  if (allowedPools.empty()) return jlsJson;   // unrestricted: unchanged

  // Locate the "jail" array: "jail-information":{"jail":[ ... ]
  size_t ji = jlsJson.find("\"jail-information\"");
  if (ji == std::string::npos) return jlsJson;
  size_t jk = jlsJson.find("\"jail\"", ji);
  if (jk == std::string::npos) return jlsJson;
  size_t lb = jlsJson.find('[', jk);
  if (lb == std::string::npos) return jlsJson;

  // Walk from just after '[', splitting top-level {...} objects while
  // skipping JSON strings and tracking [] / {} depth. Stop at the ']'
  // that closes the jail array (depth back to 0).
  std::vector<std::string> kept;
  size_t i = lb + 1;
  int depth = 0;
  size_t objStart = std::string::npos;
  size_t rb = std::string::npos;   // the array's closing ']'
  for (; i < jlsJson.size(); i++) {
    char c = jlsJson[i];
    if (c == '"') { i = skipJsonString(jlsJson, i) - 1; continue; }
    if (c == '{') { if (depth == 0) objStart = i; depth++; continue; }
    if (c == '}') {
      depth--;
      if (depth == 0 && objStart != std::string::npos) {
        std::string obj = jlsJson.substr(objStart, i - objStart + 1);
        std::string name = jailObjectName(obj);
        if (PoolPure::tokenAllowsContainer(allowedPools,
                                           PoolPure::inferPool(name, poolSeparator)))
          kept.push_back(obj);
        objStart = std::string::npos;
      }
      continue;
    }
    if (c == '[') { depth++; continue; }
    if (c == ']') {
      if (depth == 0) { rb = i; break; }
      depth--;
      continue;
    }
  }
  if (rb == std::string::npos) return jlsJson;   // malformed: leave as-is

  std::string out = jlsJson.substr(0, lb + 1);
  for (size_t n = 0; n < kept.size(); n++) {
    if (n) out += ',';
    out += kept[n];
  }
  out += jlsJson.substr(rb);   // from the ']' onward (closes array + wrapper)
  return out;
}

StreamSlots::Result StreamSlots::tryAcquire(const std::string &key, unsigned perKey,
                                            unsigned total) {
  if (total_ >= total) return Result::TotalFull;
  auto it = byKey_.find(key);
  unsigned have = it == byKey_.end() ? 0u : it->second;
  if (have >= perKey) return Result::KeyFull;
  byKey_[key] = have + 1;
  total_++;
  return Result::Ok;
}

void StreamSlots::release(const std::string &key) {
  auto it = byKey_.find(key);
  if (it == byKey_.end()) return;   // not ours: never let total_ underflow
  if (it->second <= 1) byKey_.erase(it);
  else it->second--;
  if (total_ > 0) total_--;
}

unsigned StreamSlots::count(const std::string &key) const {
  auto it = byKey_.find(key);
  return it == byKey_.end() ? 0u : it->second;
}

std::string renderContainersJson(const std::vector<ContainerRow> &rows) {
  std::ostringstream o;
  o << "{\"__version\": \"2\", \"jail-information\": {\"jail\": [";
  for (size_t i = 0; i < rows.size(); i++) {
    const auto &r = rows[i];
    if (i) o << ", ";
    o << "{\"jid\":" << r.jid
      << ",\"name\":" << JsonPure::quote(r.name)
      << ",\"container\":" << JsonPure::quote(r.container)
      << ",\"hostname\":" << JsonPure::quote(r.hostname)
      << ",\"path\":" << JsonPure::quote(r.path)
      << ",\"ipv4\":" << JsonPure::quote(r.ipv4)
      << ",\"ipv6\":" << JsonPure::quote(r.ipv6)
      << ",\"ipv4_addrs\":[";
    for (size_t k = 0; k < r.ipv4All.size(); k++) o << (k ? "," : "") << JsonPure::quote(r.ipv4All[k]);
    o << "],\"ipv6_addrs\":[";
    for (size_t k = 0; k < r.ipv6All.size(); k++) o << (k ? "," : "") << JsonPure::quote(r.ipv6All[k]);
    o << "]}";
  }
  o << "]}}";
  return o.str();
}

std::vector<ContainerRow> filterRowsByPool(const std::vector<ContainerRow> &rows,
                                           const std::vector<std::string> &allowedPools,
                                           char poolSeparator) {
  if (allowedPools.empty()) return rows;
  std::vector<ContainerRow> out;
  for (const auto &r : rows)
    if (PoolPure::tokenAllowsContainer(allowedPools, PoolPure::inferPool(r.container, poolSeparator)))
      out.push_back(r);
  return out;
}

} // namespace RoutesPure
