#include "../src/security/Gmail.h"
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
  auto accepted=queue.enqueue("accepted@example.invalid","",MailKind::NoMatch);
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
  std::cout<<"Email queue acceptance, failure and opaque receipt tests passed\n";
}
