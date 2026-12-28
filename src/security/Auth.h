#pragma once

#include <sodium.h>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <string>
#include <unordered_map>

namespace auth {
inline void initialize() {
  if (sodium_init() < 0) throw std::runtime_error("Cryptographic initialization failed");
}

inline std::string hashPassword(const std::string& password) {
  char encoded[crypto_pwhash_STRBYTES];
  if (crypto_pwhash_str_alg(encoded, password.data(), password.size(),
      crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
      crypto_pwhash_ALG_ARGON2ID13) != 0)
    throw std::runtime_error("Password hashing failed");
  return encoded;
}

inline bool verifyPassword(const std::string& password, const std::string& encoded) {
  return encoded.size() < crypto_pwhash_STRBYTES &&
         crypto_pwhash_str_verify(encoded.c_str(), password.data(), password.size()) == 0;
}

inline std::string randomHex() {
  unsigned char bytes[32];
  char hex[65];
  randombytes_buf(bytes, sizeof bytes);
  sodium_bin2hex(hex, sizeof hex, bytes, sizeof bytes);
  sodium_memzero(bytes, sizeof bytes);
  return hex;
}

inline bool validToken(const std::string& token) {
  return token.size() == 64 && token.find_first_not_of("0123456789abcdef") == std::string::npos;
}

inline std::string tokenDigest(const std::string& token) {
  unsigned char digest[crypto_hash_sha256_BYTES];
  char hex[crypto_hash_sha256_BYTES * 2 + 1];
  crypto_hash_sha256(digest, reinterpret_cast<const unsigned char*>(token.data()), token.size());
  sodium_bin2hex(hex, sizeof hex, digest, sizeof digest);
  return hex;
}

inline bool validNewUsername(const std::string& name) {
  return !name.empty() && name.size() <= 64 &&
         name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == std::string::npos;
}
inline bool validUsername(const std::string& name) {
  // Allow existing names containing spaces or Unicode, but reject controls.
  if (name.empty() || name.size() > 128) return false;
  for (unsigned char c : name) if (c < 32 || c == 127) return false;
  return true;
}
inline constexpr size_t MinPasswordLength = 6;
inline bool validPassword(const std::string& pass, bool newPassword = false) {
  if (pass.empty() || pass.size() > 1024 || pass.find('\0') != std::string::npos) return false;
  // Preserve legacy login compatibility. For new passwords count UTF-8 code
  // points, not bytes, and reject malformed, overlong or surrogate encodings.
  if (!newPassword) return true;
  size_t count = 0;
  for (size_t i = 0; i < pass.size(); ++count) {
    const auto lead = static_cast<unsigned char>(pass[i++]);
    if (lead < 0x80) continue;
    size_t continuation = 0;
    unsigned char low = 0x80, high = 0xbf;
    if (lead >= 0xc2 && lead <= 0xdf) continuation = 1;
    else if (lead >= 0xe0 && lead <= 0xef) {
      continuation = 2;
      if (lead == 0xe0) low = 0xa0;
      if (lead == 0xed) high = 0x9f;
    } else if (lead >= 0xf0 && lead <= 0xf4) {
      continuation = 3;
      if (lead == 0xf0) low = 0x90;
      if (lead == 0xf4) high = 0x8f;
    } else return false;
    if (continuation > pass.size() - i) return false;
    const auto first = static_cast<unsigned char>(pass[i++]);
    if (first < low || first > high) return false;
    for (size_t j = 1; j < continuation; ++j) {
      const auto c = static_cast<unsigned char>(pass[i++]);
      if (c < 0x80 || c > 0xbf) return false;
    }
  }
  return count >= MinPasswordLength;
}

using Clock = std::chrono::steady_clock;
inline constexpr auto SessionLifetime = std::chrono::hours(12);

struct Session {
  std::string user;
  std::string key; // SHA-256 of opaque token, not the bearer secret
  Clock::time_point expires;
};

// Deliberately process-local: a restart invalidates all sessions.
// Called exclusively by the server's single Crow worker.
class Sessions {
  std::unordered_map<std::string, Session> entries_;
public:
  std::string issue(const std::string& user, Clock::time_point now = Clock::now()) {
    prune(now);
    if (entries_.size() >= 10000) throw std::runtime_error("Session capacity reached");
    std::string token;
    std::string key;
    do { token = randomHex(); key = tokenDigest(token); } while (entries_.count(key));
    entries_.emplace(key, Session{user, key, now + SessionLifetime});
    return token;
  }
  std::optional<Session> lookupKey(const std::string& key, Clock::time_point now = Clock::now()) {
    auto it = entries_.find(key);
    if (it == entries_.end()) return std::nullopt;
    if (it->second.expires <= now) { entries_.erase(it); return std::nullopt; }
    return it->second;
  }
  std::optional<Session> lookup(const std::string& token, Clock::time_point now = Clock::now()) {
    return validToken(token) ? lookupKey(tokenDigest(token), now) : std::nullopt;
  }
  void revoke(const std::string& key) { entries_.erase(key); }
  void revokeUser(const std::string& user) {
    for (auto it = entries_.begin(); it != entries_.end(); )
      if (it->second.user == user) it = entries_.erase(it); else ++it;
  }
  void prune(Clock::time_point now = Clock::now()) {
    for (auto it = entries_.begin(); it != entries_.end(); )
      if (it->second.expires <= now) it = entries_.erase(it); else ++it;
  }
};

// Fixed windows, bounded memory. An external gateway should additionally rate-limit
// by verified client IP, especially when the backend is behind a reverse proxy.
class RateLimiter {
  struct Entry { unsigned count; Clock::time_point end; };
  std::unordered_map<std::string, Entry> entries_;
public:
  bool allow(const std::string& key, unsigned limit, Clock::time_point now = Clock::now(),
             std::chrono::seconds window = std::chrono::minutes(1)) {
    for (auto it = entries_.begin(); it != entries_.end(); )
      if (it->second.end <= now) it = entries_.erase(it); else ++it;
    auto it = entries_.find(key);
    if (it == entries_.end()) {
      if (entries_.size() >= 10000) return false;
      entries_.emplace(key, Entry{1, now + window});
      return true;
    }
    if (it->second.count >= limit) return false;
    ++it->second.count;
    return true;
  }
};
} // namespace auth
