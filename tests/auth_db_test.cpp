#include "../src/security/Auth.h"
#include "../src/utils/Database.h"
#include <cassert>
#include <iostream>
#include <fstream>
#include <cstdio>
#include <unistd.h>

int main() {
  auth::initialize();
  const std::string a="correct horse battery staple", b="another long password";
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
    db.audit("login","denied");
    db.audit("login","succeeded","legacy");
    assert(db.validateUser("legacy","old-secret"));
    assert(!db.validateUser("missing","") && !db.validateUser("empty",""));
    assert(!db.validateUser("placeholder","old-secret"));
    assert(!db.registerUser("placeholder",a)); // never claim old conversations
    assert(!db.registerUser("orphan",a));
    assert(!db.registerUser("alice","short"));
    assert(db.registerUser("alice",a) && db.registerUser("bob",b) && db.registerUser("carol",a));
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
    assert(db.updatePassword("alice",b) && !db.validateUser("alice",a) && db.validateUser("alice",b));
    db.deleteAccount("alice");
    assert(!db.validateUser("alice",b) && db.getMessages("bob").empty());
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
