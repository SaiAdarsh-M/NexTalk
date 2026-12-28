#include "../src/security/EmailRecovery.h"
#include <atomic>
#include <cassert>
#include <chrono>
#include <thread>
#include <iostream>

int main() {
  auth::initialize();
  using auth::MailKind;
  using auth::MailResult;
  assert(auth::recoveryRateAddress("next.alk+one@gmail.com")==auth::recoveryRateAddress("nextalk+two@googlemail.com"));
  assert(auth::recoveryRateAddress("person+demo@example.invalid")=="person+demo@example.invalid");
  auth::MailQueue disabled(false,[](const auto&,const auto&,MailKind){return MailResult::Failed;});
  assert(!disabled.enqueue("demo@example.invalid","",MailKind::Reset));
  // No real provider credentials or emails; simulate both responses.
  auth::MailQueue queue(true,[](const auto& email,const auto&,MailKind){
    return email=="accepted@example.invalid"?MailResult::Sent:email=="unconfirmed@example.invalid"?MailResult::Unknown:MailResult::Failed;
  });
  auto accepted=queue.enqueue("accepted@example.invalid","",MailKind::Verify);
  auto failed=queue.enqueue("rejected@example.invalid","",MailKind::Reset);
  auto unknown=queue.enqueue("unconfirmed@example.invalid","",MailKind::Reset);
  assert(accepted && failed && unknown && *accepted!=*failed);
  assert(auth::validToken(*accepted) && auth::validToken(*failed));
  for(int i=0;i<100;++i) {
    if(queue.status(*accepted)=="sent" && queue.status(*failed)=="failed" && queue.status(*unknown)=="unknown")break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  assert(queue.status(*accepted)=="sent");
  assert(queue.status(*failed)=="failed");
  assert(queue.status(*unknown)=="unknown");
  assert(!queue.status("bad") && !queue.status(auth::randomHex()));
  assert(auth::maskedRecoveryEmail("demo@example.invalid")=="****mo@****");
  assert(auth::maskedRecoveryEmail("xy@example.invalid")=="****@****");
  assert(auth::maskedRecoveryEmail("not-an-address").empty());
  // End-to-end recovery service test with a real SQLite DB and fake Gmail.
  Database db(":memory:");
  auth::RateLimiter limiter;
  assert(db.registerUser("owner","demo42","demo@example.invalid"));
  assert(db.registerUser("legacy","demo42"));
  std::atomic<int> deliveries{0};
  std::string deliveredLink;
  auth::MailQueue recoveryQueue(true,[&](const auto& email,const auto& link,MailKind kind){
    assert(email=="demo@example.invalid" && kind==MailKind::Reset);
    deliveredLink=link;
    ++deliveries;
    return MailResult::Sent;
  });
  using auth::EmailResetOutcome;
  const std::string origin="https://frontend.example";
  auto missing=auth::requestEmailReset(db,recoveryQueue,limiter,"missing",origin);
  auto legacy=auth::requestEmailReset(db,recoveryQueue,limiter,"legacy",origin);
  auto pending=auth::requestEmailReset(db,recoveryQueue,limiter,"owner",origin);
  assert(missing.outcome==EmailResetOutcome::NoEmail && !missing.receipt && missing.hint.empty());
  assert(legacy.outcome==EmailResetOutcome::NoEmail && !legacy.receipt && legacy.hint.empty());
  assert(pending.outcome==EmailResetOutcome::Unverified && !pending.receipt && pending.hint.empty());
  auto verify=auth::tokenDigest(auth::randomHex());
  assert(db.setEmailVerification("owner","demo@example.invalid",verify) && db.verifyEmail(verify));
  auto wrong=auth::requestEmailReset(db,recoveryQueue,limiter,"owner",origin,"wrong@example.invalid");
  assert(wrong.outcome==EmailResetOutcome::NoEmail && !wrong.receipt && wrong.hint.empty());
  assert(deliveries==0);
  auto reset=auth::requestEmailReset(db,recoveryQueue,limiter,"owner",origin);
  assert(reset.outcome==EmailResetOutcome::Requested && reset.receipt && reset.hint=="****mo@****");
  for(int i=0;i<100 && recoveryQueue.status(*reset.receipt)!="sent";++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  assert(recoveryQueue.status(*reset.receipt)=="sent" && deliveries==1);
  auto prefix=origin+"/#reset-email=";
  assert(deliveredLink.rfind(prefix,0)==0);
  auto digest=auth::tokenDigest(deliveredLink.substr(prefix.size()));
  assert(db.consumeEmailReset(digest,"demo43")=="owner" && !db.consumeEmailReset(digest,"demo44"));
  assert(db.validateUser("owner","demo43"));
  assert(auth::requestEmailReset(db,recoveryQueue,limiter,"owner",origin).outcome==EmailResetOutcome::RateLimited);
  std::cout<<"Email queue acceptance, failure and opaque receipt tests passed\n";
}
