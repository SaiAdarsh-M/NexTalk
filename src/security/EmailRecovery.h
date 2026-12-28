#pragma once
#include "Gmail.h"
#include "../utils/Database.h"

namespace auth {
enum class EmailResetOutcome { Requested, NoEmail, Unverified, RateLimited };
struct EmailResetResult {
  EmailResetOutcome outcome;
  std::optional<std::string> receipt;
  std::string hint;
};

// Username is the only required input. A legacy client may supply an address
// as a matching check, but can never choose where a recovery email is sent.
// The demo deliberately exposes eligibility and a masked hint; never expose
// the address, the reset token, or provider credentials in the response.
inline EmailResetResult requestEmailReset(Database& db, MailQueue& mail, RateLimiter& limiter,
                                         const std::string& user, const std::string& origin,
                                         const std::optional<std::string>& legacyEmail = std::nullopt) {
  const auto now=Clock::now();
  if(!limiter.allow("email-reset-global-hour",20,now,std::chrono::hours(1))||
     !limiter.allow("email-reset-global-day",100,now,std::chrono::hours(24))||
     !limiter.allow("email-reset-user:"+user,3,now,std::chrono::hours(1)))
    return {EmailResetOutcome::RateLimited,{},{}};
  auto stored=db.recoveryEmail(user);
  if(!stored || !validEmail(stored->address) || (legacyEmail && *legacyEmail!=stored->address))
    return {EmailResetOutcome::NoEmail,{},{}};
  if(!stored->verified)return {EmailResetOutcome::Unverified,{},{}};
  auto key=tokenDigest(recoveryRateAddress(stored->address));
  if(!limiter.allow("email-reset-address:"+key,3,now,std::chrono::hours(1)))
    return {EmailResetOutcome::RateLimited,{},{}};
  auto token=randomHex();
  if(!db.issueEmailReset(user,stored->address,tokenDigest(token)))
    return {EmailResetOutcome::NoEmail,{},{}};
  auto receipt=mail.enqueue(stored->address,origin+"/#reset-email="+token,MailKind::Reset);
  return {EmailResetOutcome::Requested,receipt,maskedRecoveryEmail(stored->address)};
}
} // namespace auth
