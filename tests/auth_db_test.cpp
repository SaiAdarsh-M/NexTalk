#include "../src/security/Auth.h"
#include "../src/security/Mfa.h"
#include "../src/utils/Database.h"
#include <cassert>
#include <iostream>
#include <fstream>
#include <cstdio>
#include <unistd.h>

int main() {
  auth::initialize();
  const std::string rfcSeed="12345678901234567890";
  assert(auth::totp(rfcSeed,1)=="287082"); // RFC 6238 test vector, six digits
  assert(auth::matchTotp(rfcSeed,"287082",-1,59)==1);
  assert(!auth::matchTotp(rfcSeed,"287082",1,59));
  auth::MfaCipher cipher(auth::randomHex()); auto encrypted=cipher.encrypt(rfcSeed,"alice");
  assert(encrypted.find(rfcSeed)==std::string::npos && cipher.decrypt(encrypted,"alice")==rfcSeed);
  bool rejected=false;try{cipher.decrypt(encrypted,"bob");}catch(const std::exception&){rejected=true;}assert(rejected);
  const std::string a="correct horse battery staple", b="another long password";
  assert(auth::MinPasswordLength==6);
  assert(!auth::validPassword("12345",true) && auth::validPassword("123456",true));
  assert(!auth::validPassword(u8"ééééé",true) && auth::validPassword(u8"éééééé",true));
  assert(!auth::validPassword(std::string("12345\xc0\xaf"),true));
  assert(!auth::validPassword(std::string(1025,'a'),true));
  assert(auth::validPassword("old",false)); // legacy login unchanged
  auto h=auth::hashPassword(a);
  assert(h.rfind("$argon2id$",0)==0 && h!=auth::hashPassword(a));
  assert(auth::verifyPassword(a,h) && !auth::verifyPassword(b,h));
  auth::Sessions sessions;
  const auto now=auth::Clock::now();
  auto token=sessions.issue("alice",now);
  auto s=sessions.lookup(token,now);
  assert(s && s->user=="alice" && s->key!=token);
  assert(!sessions.lookup("alice",now));
  assert(!sessions.lookup(token,now+auth::SessionLifetime));
  token=sessions.issue("alice",now);
  auto other=sessions.issue("alice",now);
  auto unrelated=sessions.issue("bob",now);
  sessions.revoke(sessions.lookup(token,now)->key);
  assert(!sessions.lookup(token,now) && sessions.lookup(other,now));
  sessions.revokeUser("alice");
  assert(!sessions.lookup(other,now) && sessions.lookup(unrelated,now));
  auth::RateLimiter limiter;
  assert(limiter.allow("test",2,now)); assert(limiter.allow("test",2,now));
  assert(!limiter.allow("test",2,now)); assert(limiter.allow("test",2,now+std::chrono::minutes(1)));
  assert(limiter.allow("hour",1,now,std::chrono::hours(1)));
  assert(!limiter.allow("hour",1,now+std::chrono::minutes(1),std::chrono::hours(1)));
  assert(limiter.allow("hour",1,now+std::chrono::hours(1),std::chrono::hours(1)));

  char path[]="/tmp/nextalk-db-test-XXXXXX";
  int fd=mkstemp(path); assert(fd>=0); close(fd);
  sqlite3* legacy=nullptr;
  assert(sqlite3_open(path,&legacy)==SQLITE_OK);
  assert(sqlite3_exec(legacy,"CREATE TABLE users(name TEXT PRIMARY KEY,password TEXT);"
                            "INSERT INTO users VALUES('legacy','old-secret');"
                            "INSERT INTO users VALUES('placeholder',NULL);"
                            "INSERT INTO users VALUES('empty','');"
                            "CREATE TABLE messages(id TEXT PRIMARY KEY,sender TEXT,receiver TEXT,content TEXT,timestamp TEXT,status TEXT,deleted_for TEXT,is_deleted INTEGER DEFAULT 0);"
                            "INSERT INTO messages VALUES('historical','orphan','legacy','old chat','2024-01-01','sent','',0);",nullptr,nullptr,nullptr)==SQLITE_OK);
  sqlite3_close(legacy);
  {
    Database db(path);
    assert(db.healthy());
    assert(db.registerUser("pending",a,"pending@example.invalid"));
    assert(!db.validateUser("pending",a) && db.validateUser("pending",a,true));
    assert(!db.userExists("pending"));
    auto pending=db.recoveryEmail("pending");
    assert(pending && pending->address=="pending@example.invalid" && !pending->verified);
    assert(!db.recoveryEmail("missing") && !db.recoveryEmail("legacy"));
    assert(!db.issueEmailReset("pending","pending@example.invalid",auth::tokenDigest(auth::randomHex())));
    auto verify=auth::tokenDigest(auth::randomHex());
    assert(db.setEmailVerification("pending","pending@example.invalid",verify));
    assert(!db.verifyEmail(auth::randomHex()) && db.verifyEmail(verify) && !db.verifyEmail(verify));
    assert(db.emailVerified("pending") && db.validateUser("pending",a));
    using Result=Database::RegistrationResult;
    assert(db.verifiedEmailInUse("pending@example.invalid"));
    assert(db.tryRegisterUser("duplicate",a,"pending@example.invalid")==Result::EmailUnavailable);
    assert(!db.validateUser("duplicate",a,true) && !db.recoveryEmail("duplicate"));
    // Do not reserve an address just because someone requested verification.
    const std::string gmail="synthetic.test@gmail.com";
    assert(db.tryRegisterUser("pending-first",a,gmail)==Result::Created);
    auto firstVerify=auth::tokenDigest(auth::randomHex());
    assert(db.setEmailVerification("pending-first",gmail,firstVerify));
    assert(!db.verifiedEmailInUse(gmail));
    assert(db.tryRegisterUser("real-owner",a,gmail)==Result::Created);
    auto ownerVerify=auth::tokenDigest(auth::randomHex());
    assert(db.setEmailVerification("real-owner",gmail,ownerVerify) && db.verifyEmail(ownerVerify)=="real-owner");
    assert(!db.verifyEmail(firstVerify));
    assert(!db.setEmailVerification("pending-first",gmail,auth::tokenDigest(auth::randomHex())));
    assert(db.tryRegisterUser("duplicate",a,gmail)==Result::EmailUnavailable);
    assert(!db.validateUser("duplicate",a,true) && !db.recoveryEmail("duplicate"));
    // Exact address uniqueness does not merge Gmail plus and dotted aliases.
    for(const auto& pair:std::vector<std::pair<std::string,std::string>>{
        {"plus-alias","synthetic.test+alias@gmail.com"},{"dot-alias","synthetictest@gmail.com"}}) {
      assert(db.tryRegisterUser(pair.first,a,pair.second)==Result::Created);
      auto aliasVerify=auth::tokenDigest(auth::randomHex());
      assert(db.setEmailVerification(pair.first,pair.second,aliasVerify) && db.verifyEmail(aliasVerify)==pair.first);
      assert(db.verifiedEmailInUse(pair.second));
    }
    // A blocked pending account can choose a different address to finish signup.
    auto corrected=auth::tokenDigest(auth::randomHex());
    assert(db.setEmailVerification("pending-first","corrected@example.invalid",corrected));
    assert(db.verifyEmail(corrected)=="pending-first");
    db.deleteAccount("real-owner");
    assert(!db.verifiedEmailInUse(gmail));
    assert(db.tryRegisterUser("duplicate",a,gmail)==Result::Created);
    db.deleteAccount("duplicate");
    auto recovery=auth::tokenDigest(auth::randomHex());assert(db.setRecovery("pending",recovery));
    assert(db.enableMfa("pending",cipher.encrypt(rfcSeed,"pending"),1));
    assert(!db.consumeMfa("pending",1) && db.consumeMfa("pending",2));
    auto reset=auth::tokenDigest(auth::randomHex());
    auto verified=db.recoveryEmail("pending");
    assert(verified && verified->address=="pending@example.invalid" && verified->verified);
    assert(!db.issueEmailReset("pending","wrong@example.invalid",reset));
    assert(db.issueEmailReset("pending","pending@example.invalid",reset));
    assert(!db.consumeEmailReset(reset,"12345"));
    assert(db.consumeEmailReset(reset,"demo42")=="pending" && !db.consumeEmailReset(reset,a));
    assert(db.validateUser("pending","demo42") && !db.accountSecurity("pending").mfaCipher.empty());
    assert(!db.resetWithRecovery("pending",recovery,"12345"));
    assert(db.resetWithRecovery("pending",recovery,"demo43") && !db.resetWithRecovery("pending",recovery,b));
    assert(db.validateUser("pending","demo43") && db.accountSecurity("pending").mfaCipher.empty() && !db.accountSecurity("pending").hasRecovery);
    db.deleteAccount("pending");assert(!db.emailVerified("pending"));
    db.audit("login","denied");
    db.audit("login","succeeded","legacy");
    assert(db.validateUser("legacy","old-secret"));
    assert(!db.validateUser("missing","") && !db.validateUser("empty",""));
    assert(!db.validateUser("placeholder","old-secret"));
    assert(!db.registerUser("placeholder",a)); // never claim old conversations
    assert(!db.registerUser("orphan",a));
    assert(!db.registerUser("alice","short"));
    assert(db.registerUser("alice",a) && db.registerUser("bob","demo44") && db.registerUser("carol",a));
    assert(!db.registerUser("alice",b));
    assert(db.validateUser("alice",a) && !db.validateUser("alice",b));
    assert(!db.validateUser("alice' OR 1=1 --",a));
    assert(db.insertMessage("m1","alice","bob","It's a test"));
    assert(!db.insertMessage("m2","alice","nobody","test"));
    assert(db.getMessages("alice").size()==1 && db.getMessages("bob").size()==1);
    assert(db.getMessages("carol").empty());
    assert(!db.markSeen("m1","alice") && !db.markSeen("m1","carol"));
    assert(db.markSeen("m1","bob"));
    assert(!db.deleteForEveryone("m1","bob") && !db.deleteForEveryone("m1","carol"));
    assert(!db.deleteForMe("m1","carol"));
    assert(db.deleteForMe("m1","bob"));
    assert(db.getMessages("bob").empty() && db.getMessages("alice").size()==1);
    assert(db.deleteForEveryone("m1","alice"));
    assert(db.getMessages("alice")[0][3]=="This message was deleted");
    assert(!db.updatePassword("alice","12345"));
    assert(db.updatePassword("alice","demo45") && !db.validateUser("alice",a) && db.validateUser("alice","demo45"));
    db.deleteAccount("alice");
    assert(!db.validateUser("alice","demo45") && db.getMessages("bob").empty());
  }
  // The active DB no longer has plaintext credentials or legacy password column.
  assert(sqlite3_open(path,&legacy)==SQLITE_OK);
  sqlite3_stmt* stmt=nullptr;
  assert(sqlite3_prepare_v2(legacy,"SELECT password_hash FROM users WHERE name='legacy';",-1,&stmt,nullptr)==SQLITE_OK);
  assert(sqlite3_step(stmt)==SQLITE_ROW);
  assert(std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt,0))).rfind("$argon2id$",0)==0);
  sqlite3_finalize(stmt);
  assert(sqlite3_prepare_v2(legacy,"SELECT password FROM users;",-1,&stmt,nullptr)!=SQLITE_OK);
  sqlite3_finalize(stmt);
  assert(sqlite3_prepare_v2(legacy,"SELECT event,outcome,actor FROM security_audit ORDER BY id;",-1,&stmt,nullptr)==SQLITE_OK);
  assert(sqlite3_step(stmt)==SQLITE_ROW && sqlite3_column_type(stmt,2)==SQLITE_NULL);
  assert(sqlite3_step(stmt)==SQLITE_ROW && std::string(reinterpret_cast<const char*>(sqlite3_column_text(stmt,2)))=="legacy");
  assert(sqlite3_step(stmt)==SQLITE_DONE);
  sqlite3_finalize(stmt);
  sqlite3_close(legacy);
  std::ifstream file(path,std::ios::binary);
  std::string contents((std::istreambuf_iterator<char>(file)),{});
  assert(contents.find("old-secret")==std::string::npos);
  std::remove(path);
  std::cout << "Authentication and database regression tests passed\n";
}
