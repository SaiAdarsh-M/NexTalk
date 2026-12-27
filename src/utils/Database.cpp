#include "Database.h"
#include "../security/Auth.h"

#include <stdexcept>
#include <utility>

namespace {
class Statement {
  sqlite3_stmt* stmt = nullptr;
public:
  Statement(sqlite3* db, const char* sql) {
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) {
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
  exec("CREATE TABLE IF NOT EXISTS security_audit (id INTEGER PRIMARY KEY AUTOINCREMENT,"
       "event_id TEXT NOT NULL UNIQUE, occurred_at TEXT NOT NULL, event TEXT NOT NULL,"
       "outcome TEXT NOT NULL, actor TEXT);");
  exec("CREATE INDEX IF NOT EXISTS security_audit_time ON security_audit(occurred_at);");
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

bool Database::registerUser(const std::string& user, const std::string& password) {
  if (!auth::validNewUsername(user) || !auth::validPassword(password, true)) return false;
  Statement s(db, "INSERT INTO users(name,password_hash) VALUES(?,?) ON CONFLICT(name) DO NOTHING;");
  s.bind(1, user); s.bind(2, auth::hashPassword(password)); s.done();
  return sqlite3_changes(db) == 1;
}
bool Database::validateUser(const std::string& user, const std::string& password) {
  if (!auth::validUsername(user) || !auth::validPassword(password)) return false;
  Statement s(db, "SELECT password_hash FROM users WHERE name=? AND password_hash IS NOT NULL;");
  s.bind(1, user);
  bool found = s.row();
  std::string hash = found ? s.text(0) : dummyHash;
  // Also perform the expensive verification for missing users.
  bool matches = auth::verifyPassword(password, hash);
  return found && matches;
}
bool Database::userExists(const std::string& user) {
  Statement s(db, "SELECT 1 FROM users WHERE name=? AND password_hash IS NOT NULL;");
  s.bind(1, user); return s.row();
}
bool Database::updatePassword(const std::string& user, const std::string& password) {
  if (!auth::validPassword(password, true)) return false;
  Statement s(db, "UPDATE users SET password_hash=? WHERE name=? AND password_hash IS NOT NULL;");
  s.bind(1, auth::hashPassword(password)); s.bind(2, user); s.done();
  return sqlite3_changes(db) == 1;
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
  Statement s(db, "SELECT name FROM users WHERE password_hash IS NOT NULL ORDER BY name;");
  std::vector<std::string> users;
  while (s.row()) users.push_back(s.text(0));
  return users;
}
bool Database::insertMessage(const std::string& id, const std::string& sender,
                             const std::string& receiver, const std::string& content) {
  if (!userExists(sender) || !userExists(receiver) || sender == receiver ||
      content.empty() || content.size() > 4096 || content.find('\0') != std::string::npos) return false;
  Statement s(db, "INSERT INTO messages(id,sender,receiver,content,timestamp,status,deleted_for,is_deleted)"
                  " VALUES(?,?,?,?,strftime('%Y-%m-%dT%H:%M:%fZ','now'),'sent','',0);");
  s.bind(1,id); s.bind(2,sender); s.bind(3,receiver); s.bind(4,content); s.done(); return true;
}
std::vector<std::vector<std::string>> Database::getMessages(const std::string& actor) {
  Statement s(db, "SELECT id,sender,receiver,content,timestamp,status,deleted_for FROM messages m "
                  "WHERE (sender=? OR receiver=?) AND NOT EXISTS "
                  "(SELECT 1 FROM hidden_messages h WHERE h.message_id=m.id AND h.user=?) "
                  "AND instr(','||coalesce(deleted_for,'')||',', ','||?||',')=0 "
                  "ORDER BY timestamp,id;");
  for (int i=1;i<=4;++i) s.bind(i,actor);
  std::vector<std::vector<std::string>> rows;
  while (s.row()) {
    std::vector<std::string> row;
    for (int i=0;i<7;++i) row.push_back(s.text(i));
    rows.push_back(std::move(row));
  }
  return rows;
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
bool Database::deleteForMe(const std::string& id, const std::string& actor) {
  if (!messagePeer(id, actor)) return false;
  Statement s(db, "INSERT INTO hidden_messages(message_id,user) VALUES(?,?) ON CONFLICT DO NOTHING;");
  s.bind(1,id); s.bind(2,actor); s.done(); return true;
}
bool Database::deleteForEveryone(const std::string& id, const std::string& actor) {
  Statement s(db, "UPDATE messages SET content='This message was deleted',is_deleted=1 "
                  "WHERE id=? AND sender=? AND is_deleted=0;");
  s.bind(1,id); s.bind(2,actor); s.done(); return sqlite3_changes(db)==1;
}
void Database::setActiveChat(const std::string& actor, const std::string& peer) {
  Statement s(db, "INSERT INTO user_sessions(user,active_chat) VALUES(?,?) "
                  "ON CONFLICT(user) DO UPDATE SET active_chat=excluded.active_chat;");
  s.bind(1,actor); s.bind(2,peer); s.done();
}
