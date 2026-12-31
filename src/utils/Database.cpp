#include "Database.h"
#include "../security/Auth.h"

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace {
class Statement {
  sqlite3_stmt* stmt = nullptr;
public:
  Statement(sqlite3* db, const std::string& sql) {
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
      sqlite3_finalize(stmt);
      throw std::runtime_error("Database statement preparation failed");
    }
  }
  ~Statement() { sqlite3_finalize(stmt); }
  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;
  void bind(int i, const std::string& v) {
    if (sqlite3_bind_text(stmt, i, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT) != SQLITE_OK)
      throw std::runtime_error("Database parameter binding failed");
  }
  void bindInt(int i, std::int64_t value) {
    if (sqlite3_bind_int64(stmt,i,value)!=SQLITE_OK) throw std::runtime_error("Database bind failed");
  }
  std::int64_t integer(int col) const { return sqlite3_column_int64(stmt,col); }
  void bindNull(int i) {
    if (sqlite3_bind_null(stmt, i) != SQLITE_OK) throw std::runtime_error("Database bind failed");
  }
  bool row() {
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) throw std::runtime_error("Database query failed");
    return rc == SQLITE_ROW;
  }
  void done() {
    if (sqlite3_step(stmt) != SQLITE_DONE) throw std::runtime_error("Database write failed");
  }
  std::string text(int col) const {
    const auto* p = sqlite3_column_text(stmt, col);
    return p ? std::string(reinterpret_cast<const char*>(p), sqlite3_column_bytes(stmt, col)) : "";
  }
};
}

void Database::exec(const char* sql) {
  if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
    throw std::runtime_error("Database operation failed");
}

Database::Database(const std::string& path) {
  auth::initialize();
  if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
    sqlite3_close(db);
    throw std::runtime_error("Unable to open database");
  }
  try {
    sqlite3_busy_timeout(db, 5000);
    exec("PRAGMA secure_delete=ON;");
    exec("PRAGMA foreign_keys=ON;");
    migrate();
    dummyHash = auth::hashPassword(auth::randomHex());
  } catch (...) { sqlite3_close(db); throw; }
}
Database::~Database() { sqlite3_close(db); }

void Database::migrate() {
  exec("CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, sender TEXT, receiver TEXT,"
       "content TEXT, timestamp TEXT, status TEXT, deleted_for TEXT, is_deleted INTEGER DEFAULT 0);");
  // Additive migration: existing messages have no parent or edit time.
  bool hasReply=false,hasEdited=false;
  {
    Statement columns(db,"PRAGMA table_info(messages);");
    while(columns.row()) {
      if(columns.text(1)=="reply_to")hasReply=true;
      if(columns.text(1)=="edited_at")hasEdited=true;
    }
  }
  if(!hasReply)exec("ALTER TABLE messages ADD COLUMN reply_to TEXT;");
  if(!hasEdited)exec("ALTER TABLE messages ADD COLUMN edited_at TEXT;");
  exec("CREATE TABLE IF NOT EXISTS user_sessions (user TEXT PRIMARY KEY, active_chat TEXT);");
  exec("CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, password_hash TEXT);");
  bool legacy = false;
  {
    Statement s(db, "PRAGMA table_info(users);");
    while (s.row()) if (s.text(1) == "password") legacy = true;
  }
  if (legacy) {
    // Migrate existing accounts atomically. NULL/empty legacy passwords remain disabled;
    // a caller cannot claim historical placeholder accounts or their messages.
    exec("BEGIN IMMEDIATE;");
    try {
      exec("CREATE TABLE users_migrated (name TEXT PRIMARY KEY, password_hash TEXT);");
      {
        Statement s(db, "SELECT name, password FROM users;");
        while (s.row()) {
          Statement insert(db, "INSERT INTO users_migrated(name,password_hash) VALUES(?,?);");
          insert.bind(1, s.text(0));
          auto password = s.text(1);
          if (auth::validPassword(password)) insert.bind(2, auth::hashPassword(password));
          else insert.bindNull(2);
          if (!password.empty()) sodium_memzero(password.data(), password.size());
          insert.done();
        }
      }
      exec("DROP TABLE users;");
      exec("ALTER TABLE users_migrated RENAME TO users;");
      exec("COMMIT;");
    } catch (...) { sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr); throw; }
    // Remove obsolete plaintext pages from the current DB; backups/history still need remediation.
    exec("VACUUM;");
  }
  // Reserve orphan identities from historical unauthenticated messaging; a new
  // account must not inherit conversations created before registration.
  exec("INSERT OR IGNORE INTO users(name,password_hash) "
       "SELECT sender,NULL FROM messages WHERE sender IS NOT NULL AND sender!='';");
  exec("INSERT OR IGNORE INTO users(name,password_hash) "
       "SELECT receiver,NULL FROM messages WHERE receiver IS NOT NULL AND receiver!='';");
  exec("CREATE TABLE IF NOT EXISTS hidden_messages (message_id TEXT NOT NULL, user TEXT NOT NULL,"
       "PRIMARY KEY(message_id,user), FOREIGN KEY(message_id) REFERENCES messages(id) ON DELETE CASCADE);");
  exec("CREATE INDEX IF NOT EXISTS messages_sender ON messages(sender);");
  exec("CREATE INDEX IF NOT EXISTS messages_receiver ON messages(receiver);");
  exec("CREATE INDEX IF NOT EXISTS messages_unread ON messages(receiver,sender) WHERE status!='seen' AND coalesce(is_deleted,0)=0;");
  exec("CREATE INDEX IF NOT EXISTS messages_conversation ON messages(sender,receiver,coalesce(timestamp,'') DESC,id DESC);");
  exec("CREATE TABLE IF NOT EXISTS security_audit (id INTEGER PRIMARY KEY AUTOINCREMENT,"
       "event_id TEXT NOT NULL UNIQUE, occurred_at TEXT NOT NULL, event TEXT NOT NULL,"
       "outcome TEXT NOT NULL, actor TEXT);");
  exec("CREATE INDEX IF NOT EXISTS security_audit_time ON security_audit(occurred_at);");
  exec("CREATE TABLE IF NOT EXISTS account_security (user TEXT PRIMARY KEY,"
       "recovery_digest TEXT, mfa_cipher TEXT, last_step INTEGER NOT NULL DEFAULT -1,"
       "FOREIGN KEY(user) REFERENCES users(name) ON DELETE CASCADE);");
  exec("CREATE TABLE IF NOT EXISTS account_email (user TEXT PRIMARY KEY,address TEXT NOT NULL,"
       "verified INTEGER NOT NULL DEFAULT 0,required INTEGER NOT NULL DEFAULT 0,verify_digest TEXT,verify_expires INTEGER,"
       "reset_digest TEXT,reset_expires INTEGER,FOREIGN KEY(user) REFERENCES users(name) ON DELETE CASCADE);");
  exec("CREATE UNIQUE INDEX IF NOT EXISTS unique_verified_email ON account_email(address) WHERE verified=1;");
  exec("CREATE UNIQUE INDEX IF NOT EXISTS email_verify_token ON account_email(verify_digest) WHERE verify_digest IS NOT NULL;");
  exec("CREATE UNIQUE INDEX IF NOT EXISTS email_reset_token ON account_email(reset_digest) WHERE reset_digest IS NOT NULL;");
  pruneAudit();
}
void Database::pruneAudit() {
  // Bound both retention and storage. Delete oldest records first and retain the
  // latest 50,000 (up to 255 additional records between maintenance passes).
  exec("DELETE FROM security_audit WHERE occurred_at < strftime('%Y-%m-%dT%H:%M:%fZ','now','-30 days');");
  exec("DELETE FROM security_audit WHERE id <= coalesce((SELECT id FROM security_audit ORDER BY id DESC LIMIT 1 OFFSET 50000),0);");
}
void Database::audit(const std::string& event, const std::string& outcome, const std::string& verifiedActor) {
  Statement s(db, "INSERT INTO security_audit(event_id,occurred_at,event,outcome,actor)"
                  "VALUES(?,strftime('%Y-%m-%dT%H:%M:%fZ','now'),?,?,?);");
  s.bind(1, auth::randomHex());
  s.bind(2, event);
  s.bind(3, outcome);
  if (verifiedActor.empty()) s.bindNull(4); else s.bind(4, verifiedActor);
  s.done();
  if (++auditWrites >= 256) { pruneAudit(); auditWrites=0; }
}
bool Database::healthy() {
  Statement s(db, "SELECT 1 FROM users LIMIT 1;");
  // The table can legitimately be empty; preparation and execution prove readability.
  s.row();
  return true;
}

bool Database::verifiedEmailInUse(const std::string& email) {
  if(email.empty())return false;
  Statement s(db,"SELECT 1 FROM account_email WHERE address=? AND verified=1;");
  s.bind(1,email);return s.row();
}
Database::RegistrationResult Database::tryRegisterUser(const std::string& user, const std::string& password,const std::string& email) {
  if (!auth::validNewUsername(user) || !auth::validPassword(password, true)) return RegistrationResult::InvalidInput;
  exec("BEGIN IMMEDIATE;");
  try {
    // Only verified addresses are reserved. Unverified signups must not be
    // able to prevent the real email owner from registering and verifying.
    if(verifiedEmailInUse(email)){exec("ROLLBACK;");return RegistrationResult::EmailUnavailable;}
    Statement s(db,"INSERT INTO users(name,password_hash) VALUES(?,?) ON CONFLICT(name) DO NOTHING;");
    s.bind(1,user);s.bind(2,auth::hashPassword(password));s.done();
    if(sqlite3_changes(db)!=1){exec("ROLLBACK;");return RegistrationResult::UsernameUnavailable;}
    if(!email.empty()) {Statement e(db,"INSERT INTO account_email(user,address,required) VALUES(?,?,1);");e.bind(1,user);e.bind(2,email);e.done();}
    exec("COMMIT;");return RegistrationResult::Created;
  } catch(...) {sqlite3_exec(db,"ROLLBACK;",nullptr,nullptr,nullptr);throw;}
}
bool Database::registerUser(const std::string& user, const std::string& password,const std::string& email) {
  return tryRegisterUser(user,password,email)==RegistrationResult::Created;
}
bool Database::validateUser(const std::string& user, const std::string& password,bool allowPending) {
  if (!auth::validUsername(user) || !auth::validPassword(password)) return false;
  Statement s(db, "SELECT password_hash FROM users WHERE name=? AND password_hash IS NOT NULL;");
  s.bind(1, user);
  bool found = s.row();
  std::string hash = found ? s.text(0) : dummyHash;
  // Also perform the expensive verification for missing users.
  bool matches = auth::verifyPassword(password, hash);
  return found && matches && (allowPending || !emailPendingRequired(user));
}
bool Database::emailVerified(const std::string& user) {
  Statement s(db,"SELECT 1 FROM account_email WHERE user=? AND verified=1;");s.bind(1,user);return s.row();
}
bool Database::emailPendingRequired(const std::string& user) {
  Statement s(db,"SELECT 1 FROM account_email WHERE user=? AND required=1 AND verified=0;");s.bind(1,user);return s.row();
}
bool Database::setEmailVerification(const std::string& user,const std::string& email,const std::string& digest) {
  Statement s(db,"INSERT INTO account_email(user,address,verify_digest,verify_expires) "
                 "SELECT ?,?,?,CAST(strftime('%s','now') AS INTEGER)+1800 "
                 "WHERE NOT EXISTS(SELECT 1 FROM account_email WHERE address=? AND verified=1) "
                 "ON CONFLICT(user) DO UPDATE SET address=excluded.address,verify_digest=excluded.verify_digest,verify_expires=excluded.verify_expires "
                 "WHERE account_email.verified=0;");s.bind(1,user);s.bind(2,email);s.bind(3,digest);s.bind(4,email);s.done();return sqlite3_changes(db)==1;
}
std::optional<std::string> Database::verifyEmail(const std::string& digest) {
  Statement s(db,"UPDATE account_email AS e SET verified=1,verify_digest=NULL,verify_expires=NULL "
                 "WHERE verify_digest=? AND verified=0 AND verify_expires>CAST(strftime('%s','now') AS INTEGER) "
                 "AND NOT EXISTS(SELECT 1 FROM account_email o WHERE o.address=e.address AND o.verified=1) RETURNING user;");
  s.bind(1,digest);if(!s.row())return std::nullopt;
  auto user=s.text(0);s.done();return user;
}
std::optional<Database::RecoveryEmail> Database::recoveryEmail(const std::string& user) {
  Statement s(db,"SELECT e.address,e.verified FROM account_email e JOIN users u ON u.name=e.user WHERE e.user=? AND u.password_hash IS NOT NULL;");
  s.bind(1,user);
  if(!s.row())return std::nullopt;
  return RecoveryEmail{s.text(0),s.integer(1)==1};
}
bool Database::issueEmailReset(const std::string& user,const std::string& email,const std::string& digest) {
  Statement u(db,"UPDATE account_email SET reset_digest=?,reset_expires=CAST(strftime('%s','now') AS INTEGER)+900 WHERE user=? AND address=? AND verified=1;");
  u.bind(1,digest);u.bind(2,user);u.bind(3,email);u.done();return sqlite3_changes(db)==1;
}
std::optional<std::string> Database::consumeEmailReset(const std::string& digest,const std::string& password) {
  if(!auth::validPassword(password,true))return std::nullopt;
  exec("BEGIN IMMEDIATE;");
  try {
    std::string user;
    {Statement s(db,"SELECT user FROM account_email WHERE verified=1 AND reset_digest=? AND reset_expires>CAST(strftime('%s','now') AS INTEGER);");s.bind(1,digest);if(s.row())user=s.text(0);}
    if(user.empty()||!updatePassword(user,password)){exec("ROLLBACK;");return std::nullopt;}
    Statement u(db,"UPDATE account_email SET reset_digest=NULL,reset_expires=NULL WHERE user=?;");u.bind(1,user);u.done();exec("COMMIT;");return user;
  }catch(...){sqlite3_exec(db,"ROLLBACK;",nullptr,nullptr,nullptr);throw;}
}
bool Database::userExists(const std::string& user) {
  Statement s(db, "SELECT 1 FROM users WHERE name=? AND password_hash IS NOT NULL AND NOT EXISTS(SELECT 1 FROM account_email WHERE user=users.name AND required=1 AND verified=0);");
  s.bind(1, user); return s.row();
}
Database::AccountSecurity Database::accountSecurity(const std::string& user) {
  Statement s(db,"SELECT recovery_digest IS NOT NULL,coalesce(mfa_cipher,''),last_step FROM account_security WHERE user=?;");
  s.bind(1,user); if(!s.row()) return {};
  return {s.integer(0)!=0,s.text(1),s.integer(2)};
}
bool Database::anyMfa() {
  Statement s(db,"SELECT 1 FROM account_security WHERE mfa_cipher IS NOT NULL LIMIT 1;"); return s.row();
}
bool Database::setRecovery(const std::string& user,const std::string& digest) {
  if(!userExists(user) || !auth::validToken(digest)) return false;
  Statement s(db,"INSERT INTO account_security(user,recovery_digest) VALUES(?,?) "
                 "ON CONFLICT(user) DO UPDATE SET recovery_digest=excluded.recovery_digest;");
  s.bind(1,user); s.bind(2,digest); s.done(); return sqlite3_changes(db)==1;
}
bool Database::resetWithRecovery(const std::string& user,const std::string& digest,const std::string& password) {
  if(!auth::validUsername(user) || !auth::validToken(digest) || !auth::validPassword(password,true)) return false;
  exec("BEGIN IMMEDIATE;");
  try {
    Statement consume(db,"UPDATE account_security SET recovery_digest=NULL,mfa_cipher=NULL,last_step=-1 "
                         "WHERE user=? AND recovery_digest=?;");
    consume.bind(1,user); consume.bind(2,digest); consume.done();
    if(sqlite3_changes(db)!=1) {exec("ROLLBACK;");return false;}
    if(!updatePassword(user,password)) {exec("ROLLBACK;");return false;}
    exec("COMMIT;");return true;
  } catch(...) {sqlite3_exec(db,"ROLLBACK;",nullptr,nullptr,nullptr);throw;}
}
bool Database::enableMfa(const std::string& user,const std::string& cipher,std::int64_t step) {
  Statement s(db,"UPDATE account_security SET mfa_cipher=?,last_step=? WHERE user=? AND recovery_digest IS NOT NULL AND mfa_cipher IS NULL;");
  s.bind(1,cipher);s.bindInt(2,step);s.bind(3,user);s.done();return sqlite3_changes(db)==1;
}
bool Database::consumeMfa(const std::string& user,std::int64_t step) {
  Statement s(db,"UPDATE account_security SET last_step=? WHERE user=? AND mfa_cipher IS NOT NULL AND last_step<?;");
  s.bindInt(1,step);s.bind(2,user);s.bindInt(3,step);s.done();return sqlite3_changes(db)==1;
}
bool Database::disableMfa(const std::string& user) {
  Statement s(db,"UPDATE account_security SET mfa_cipher=NULL,last_step=-1 WHERE user=? AND mfa_cipher IS NOT NULL;");
  s.bind(1,user);s.done();return sqlite3_changes(db)==1;
}
bool Database::updatePassword(const std::string& user, const std::string& password) {
  if (!auth::validPassword(password, true)) return false;
  const bool ownsTransaction=sqlite3_get_autocommit(db)!=0;
  if(ownsTransaction)exec("BEGIN IMMEDIATE;");
  try {
    Statement s(db,"UPDATE users SET password_hash=? WHERE name=? AND password_hash IS NOT NULL;");
    s.bind(1,auth::hashPassword(password));s.bind(2,user);s.done();bool changed=sqlite3_changes(db)==1;
    if(changed){Statement e(db,"UPDATE account_email SET reset_digest=NULL,reset_expires=NULL WHERE user=?;");e.bind(1,user);e.done();}
    if(ownsTransaction)exec("COMMIT;");
    return changed;
  } catch(...) {if(ownsTransaction)sqlite3_exec(db,"ROLLBACK;",nullptr,nullptr,nullptr);throw;}
}
void Database::deleteAccount(const std::string& user) {
  exec("BEGIN IMMEDIATE;");
  try {
    Statement m(db, "DELETE FROM messages WHERE sender=? OR receiver=?;");
    m.bind(1, user); m.bind(2, user); m.done();
    Statement h(db, "DELETE FROM hidden_messages WHERE user=?;");
    h.bind(1, user); h.done();
    Statement a(db, "DELETE FROM user_sessions WHERE user=? OR active_chat=?;");
    a.bind(1, user); a.bind(2, user); a.done();
    Statement u(db, "DELETE FROM users WHERE name=?;");
    u.bind(1, user); u.done();
    exec("COMMIT;");
  } catch (...) { sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr); throw; }
}
std::vector<std::string> Database::getUsers() {
  Statement s(db, "SELECT name FROM users WHERE password_hash IS NOT NULL AND NOT EXISTS(SELECT 1 FROM account_email WHERE user=users.name AND required=1 AND verified=0) ORDER BY name;");
  std::vector<std::string> users;
  while (s.row()) users.push_back(s.text(0));
  return users;
}
namespace {
// Parent content is projected live, never copied into reply rows. The parent
// must be in the same conversation AND visible to the current authenticated
// viewer. A hidden/deleted parent cannot leak through a quoted reply.
const std::string messageProjection =
  "SELECT m.id,m.sender,m.receiver,m.content,m.timestamp,m.status,m.deleted_for,m.is_deleted,"
  "m.reply_to,m.edited_at,p.sender,substr(p.content,1,160) FROM messages m "
  "LEFT JOIN messages p ON p.id=m.reply_to AND coalesce(m.is_deleted,0)=0 AND coalesce(p.is_deleted,0)=0 "
  "AND ((p.sender=m.sender AND p.receiver=m.receiver) OR (p.sender=m.receiver AND p.receiver=m.sender)) "
  "AND NOT EXISTS(SELECT 1 FROM hidden_messages h WHERE h.message_id=p.id AND h.user=?1) "
  "AND instr(','||coalesce(p.deleted_for,'')||',', ','||?1||',')=0 ";
const std::string messageVisibility =
  " AND NOT EXISTS(SELECT 1 FROM hidden_messages h WHERE h.message_id=m.id AND h.user=?1) "
  "AND instr(','||coalesce(m.deleted_for,'')||',', ','||?1||',')=0 ";
std::vector<std::string> messageRow(Statement& s) {
  std::vector<std::string> row;
  for(int i=0;i<12;++i)row.push_back(s.text(i));
  return row;
}
}
bool Database::insertMessage(const std::string& id, const std::string& sender,
                             const std::string& receiver, const std::string& content,const std::string& replyTo) {
  if (!userExists(sender) || !userExists(receiver) || sender == receiver ||
      content.empty() || content.size() > 4096 || content.find('\0') != std::string::npos) return false;
  if(!replyTo.empty()) {
    auto parent=visibleMessage(sender,replyTo);
    if(!parent || (*parent)[7]=="1" ||
       !(((*parent)[1]==sender && (*parent)[2]==receiver) ||
         ((*parent)[1]==receiver && (*parent)[2]==sender)))return false;
  }
  Statement s(db, "INSERT INTO messages(id,sender,receiver,content,timestamp,status,deleted_for,is_deleted,reply_to)"
                  " VALUES(?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'),'sent','',0,?);");
  s.bind(1,id); s.bind(2,sender); s.bind(3,receiver); s.bind(4,content);
  if(replyTo.empty())s.bindNull(5);else s.bind(5,replyTo);
  s.done(); return true;
}
bool Database::editMessage(const std::string& id,const std::string& actor,const std::string& content) {
  if(content.empty() || content.size()>4096 || content.find('\0')!=std::string::npos ||
     content.find_first_not_of(" \t\r\n")==std::string::npos)return false;
  Statement s(db,"UPDATE messages AS m SET content=?3,edited_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') "
                 "WHERE m.id=?2 AND m.sender=?1 AND coalesce(m.is_deleted,0)=0"+messageVisibility);
  s.bind(1,actor);s.bind(2,id);s.bind(3,content);s.done();
  return sqlite3_changes(db)==1;
}
std::optional<std::vector<std::string>> Database::visibleMessage(const std::string& actor,const std::string& id) {
  Statement s(db,messageProjection+"WHERE m.id=?2 AND (m.sender=?1 OR m.receiver=?1)"+messageVisibility);
  s.bind(1,actor);s.bind(2,id);
  if(!s.row())return std::nullopt;
  return messageRow(s);
}
std::vector<std::vector<std::string>> Database::getMessages(const std::string& actor) {
  Statement s(db,messageProjection+"WHERE (m.sender=?1 OR m.receiver=?1)"+messageVisibility+"ORDER BY m.timestamp,m.id;");
  s.bind(1,actor);
  std::vector<std::vector<std::string>> rows;
  while(s.row())rows.push_back(messageRow(s));
  return rows;
}
Database::MessagePage Database::getMessagePage(const std::string& actor,const std::string& peer,
    const std::string& beforeTime,const std::string& beforeId,int limit) {
  if(limit<1 || limit>HistoryPageSize)throw std::invalid_argument("Invalid history limit");
  std::string query=messageProjection+"WHERE m.sender=?2 AND m.receiver=?3"+messageVisibility;
  if(!beforeId.empty())query+="AND (coalesce(m.timestamp,''),m.id)<(?5,?6) ";
  query+="ORDER BY coalesce(m.timestamp,'') DESC,m.id DESC LIMIT ?4;";
  MessagePage page;
  auto direction=[&](const std::string& sender,const std::string& receiver) {
    Statement s(db,query);
    s.bind(1,actor);s.bind(2,sender);s.bind(3,receiver);s.bindInt(4,limit+1);
    if(!beforeId.empty()){s.bind(5,beforeTime);s.bind(6,beforeId);}
    while(s.row())page.rows.push_back(messageRow(s));
  };
  direction(actor,peer);direction(peer,actor);
  std::sort(page.rows.begin(),page.rows.end(),[](const auto& a,const auto& b){
    return a[4]!=b[4]?a[4]>b[4]:a[0]>b[0];
  });
  page.hasMore=page.rows.size()>static_cast<size_t>(limit);
  if(page.hasMore)page.rows.resize(limit);
  std::reverse(page.rows.begin(),page.rows.end());
  return page;
}
int Database::unreadCount(const std::string& actor,const std::string& peer) {
  Statement s(db,"SELECT count(*) FROM messages m WHERE receiver=?1 AND sender=?2 AND status!='seen' "
                 "AND coalesce(is_deleted,0)=0 "
                 "AND NOT EXISTS(SELECT 1 FROM hidden_messages h WHERE h.message_id=m.id AND h.user=?1) "
                 "AND instr(','||coalesce(deleted_for,'')||',', ','||?1||',')=0;");
  s.bind(1,actor);s.bind(2,peer);
  return s.row()?static_cast<int>(s.integer(0)):0;
}
bool Database::markPageDelivered(const std::string& id,const std::string& recipient) {
  Statement s(db,"UPDATE messages SET status='delivered' WHERE id=? AND receiver=? AND status='sent';");
  s.bind(1,id);s.bind(2,recipient);s.done();return sqlite3_changes(db)==1;
}
std::optional<std::string> Database::messagePeer(const std::string& id, const std::string& actor) {
  Statement s(db, "SELECT sender,receiver FROM messages WHERE id=? AND (sender=? OR receiver=?);");
  s.bind(1,id); s.bind(2,actor); s.bind(3,actor);
  if (!s.row()) return std::nullopt;
  return s.text(0)==actor ? s.text(1) : s.text(0);
}
bool Database::markSeen(const std::string& id, const std::string& actor) {
  Statement s(db, "UPDATE messages SET status='seen' WHERE id=? AND receiver=? AND status!='seen';");
  s.bind(1,id); s.bind(2,actor); s.done(); return sqlite3_changes(db)==1;
}
void Database::markAllSeen(const std::string& actor, const std::string& peer) {
  Statement s(db, "UPDATE messages SET status='seen' WHERE receiver=? AND sender=?;");
  s.bind(1,actor); s.bind(2,peer); s.done();
}
void Database::markDelivered(const std::string& id, const std::string& actor) {
  Statement s(db, "UPDATE messages SET status='delivered' WHERE id=? AND sender=? AND status='sent';");
  s.bind(1,id); s.bind(2,actor); s.done();
}
std::vector<std::pair<std::string,std::string>> Database::markPendingDelivered(const std::string& recipient) {
  Statement s(db,"UPDATE messages AS m SET status='delivered' WHERE receiver=? AND status='sent' "
                 "AND NOT EXISTS(SELECT 1 FROM hidden_messages h WHERE h.message_id=m.id AND h.user=?) "
                 "AND instr(','||coalesce(deleted_for,'')||',', ','||?||',')=0 "
                 "RETURNING id,sender;");
  for(int i=1;i<=3;++i)s.bind(i,recipient);
  std::vector<std::pair<std::string,std::string>> delivered;
  while(s.row())delivered.emplace_back(s.text(0),s.text(1));
  return delivered;
}
bool Database::deleteForMe(const std::string& id, const std::string& actor) {
  if (!messagePeer(id, actor)) return false;
  Statement s(db, "INSERT INTO hidden_messages(message_id,user) VALUES(?,?) ON CONFLICT DO NOTHING;");
  s.bind(1,id); s.bind(2,actor); s.done(); return true;
}
bool Database::deleteForEveryone(const std::string& id, const std::string& actor) {
  Statement s(db, "UPDATE messages SET content='This message was deleted',is_deleted=1,reply_to=NULL,edited_at=NULL "
                  "WHERE id=? AND sender=? AND is_deleted=0;");
  s.bind(1,id); s.bind(2,actor); s.done(); return sqlite3_changes(db)==1;
}
void Database::setActiveChat(const std::string& actor, const std::string& peer) {
  Statement s(db, "INSERT INTO user_sessions(user,active_chat) VALUES(?,?) "
                  "ON CONFLICT(user) DO UPDATE SET active_chat=excluded.active_chat;");
  s.bind(1,actor); s.bind(2,peer); s.done();
}


