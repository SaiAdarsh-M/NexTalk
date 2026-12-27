#pragma once

#include "Auth.h"
#include <openssl/hmac.h>
#include <array>
#include <cstdint>
#include <ctime>
#include <vector>

namespace auth {
// RFC 4226 / RFC 6238: standard six-digit SHA-1 TOTP, 30-second steps.
// HMAC-SHA1 here is interoperability with authenticators, not password hashing.
inline std::string base32(const std::string& bytes) {
  constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out; unsigned buffer=0, bits=0;
  for (unsigned char c : bytes) {
    buffer=(buffer<<8)|c; bits+=8;
    while (bits>=5) { bits-=5; out+=alphabet[(buffer>>bits)&31]; }
  }
  if(bits) out+=alphabet[(buffer<<(5-bits))&31];
  return out;
}
inline std::string newMfaSeed() {
  std::string seed(20,'\0'); randombytes_buf(seed.data(),seed.size()); return seed;
}
inline std::string totp(const std::string& seed, std::int64_t step) {
  if(step<0 || seed.size()!=20) throw std::runtime_error("Invalid TOTP input");
  std::array<unsigned char,8> counter{};
  auto n=static_cast<std::uint64_t>(step);
  for(int i=7;i>=0;--i) {counter[i]=static_cast<unsigned char>(n); n>>=8;}
  std::array<unsigned char,EVP_MAX_MD_SIZE> hash{}; unsigned len=0;
  if(!HMAC(EVP_sha1(),seed.data(),static_cast<int>(seed.size()),counter.data(),counter.size(),hash.data(),&len) || len!=20)
    throw std::runtime_error("TOTP computation failed");
  unsigned offset=hash[19]&15;
  unsigned value=((hash[offset]&127u)<<24)|(hash[offset+1]<<16)|(hash[offset+2]<<8)|hash[offset+3];
  auto code=std::to_string(value%1000000); return std::string(6-code.size(),'0')+code;
}
inline std::optional<std::int64_t> matchTotp(const std::string& seed,const std::string& code,
    std::int64_t last,std::int64_t now=std::time(nullptr)) {
  if(code.size()!=6 || code.find_first_not_of("0123456789")!=std::string::npos || now<30) return std::nullopt;
  auto step=now/30;
  for(auto candidate : {step,step-1,step+1}) {
    if(candidate<=last) continue;
    auto expected=totp(seed,candidate);
    if(sodium_memcmp(expected.data(),code.data(),6)==0) return candidate;
  }
  return std::nullopt;
}
class MfaCipher {
  std::array<unsigned char,crypto_aead_xchacha20poly1305_ietf_KEYBYTES> key{};
  bool configured=false;
public:
  explicit MfaCipher(const std::string& hex) {
    if(hex.empty()) return;
    if(!validToken(hex) || sodium_hex2bin(key.data(),key.size(),hex.data(),hex.size(),nullptr,nullptr,nullptr)!=0)
      throw std::runtime_error("AUTH_MFA_KEY must be 64 lowercase hexadecimal characters");
    configured=true;
  }
  ~MfaCipher(){ sodium_memzero(key.data(),key.size()); }
  MfaCipher(const MfaCipher&)=delete;
  bool available() const {return configured;}
  std::string encrypt(const std::string& seed,const std::string& user) const {
    if(!configured || seed.size()!=20) throw std::runtime_error("MFA configuration unavailable");
    constexpr auto nonceSize=crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    std::vector<unsigned char> bytes(nonceSize+seed.size()+crypto_aead_xchacha20poly1305_ietf_ABYTES);
    randombytes_buf(bytes.data(),nonceSize);
    unsigned long long len=0;
    if(crypto_aead_xchacha20poly1305_ietf_encrypt(bytes.data()+nonceSize,&len,
       reinterpret_cast<const unsigned char*>(seed.data()),seed.size(),
       reinterpret_cast<const unsigned char*>(user.data()),user.size(),nullptr,bytes.data(),key.data())!=0)
      throw std::runtime_error("MFA encryption failed");
    std::string hex(bytes.size()*2+1,'\0'); sodium_bin2hex(hex.data(),hex.size(),bytes.data(),bytes.size()); hex.pop_back(); return hex;
  }
  std::string decrypt(const std::string& hex,const std::string& user) const {
    constexpr auto nonceSize=crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr auto size=nonceSize+20+crypto_aead_xchacha20poly1305_ietf_ABYTES;
    std::array<unsigned char,size> bytes{};
    if(!configured || hex.size()!=size*2 || sodium_hex2bin(bytes.data(),bytes.size(),hex.data(),hex.size(),nullptr,nullptr,nullptr)!=0)
      throw std::runtime_error("MFA configuration unavailable");
    std::string seed(20,'\0'); unsigned long long len=0;
    if(crypto_aead_xchacha20poly1305_ietf_decrypt(reinterpret_cast<unsigned char*>(seed.data()),&len,nullptr,
       bytes.data()+nonceSize,bytes.size()-nonceSize,reinterpret_cast<const unsigned char*>(user.data()),user.size(),bytes.data(),key.data())!=0 || len!=20)
      throw std::runtime_error("MFA seed unavailable");
    return seed;
  }
};
} // namespace auth
