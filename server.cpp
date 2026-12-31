#define CROW_ENFORCE_WS_SPEC
#include "crow.h"
#include "src/security/Auth.h"
#include "src/security/Mfa.h"
#include "src/security/Gmail.h"
#include "src/security/EmailRecovery.h"
#include "src/utils/Database.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <ctime>
#include <memory>
#include <optional>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <sys/stat.h>

using namespace std;

namespace {
struct Config {
  string origin;
  bool secure;
  bool crossSite;
  string cookieName;
};
string env(const char* key, const string& fallback = "") {
  const char* value = getenv(key);
  return value ? string(value) : fallback;
}
Config config() {
  string origin = env("FRONTEND_ORIGIN");
  bool dev = env("AUTH_INSECURE_LOCAL_DEV") == "1";
  bool crossSite = env("AUTH_CROSS_SITE") == "1";
  if (origin.empty()) throw runtime_error("FRONTEND_ORIGIN is required");
  // An exact origin, no trailing slash, path, credentials, wildcard or header characters.
  auto schemeEnd = origin.find("://");
  if (schemeEnd == string::npos || origin.find_first_of("/?#@* \r\n\t", schemeEnd+3) != string::npos ||
      origin.size() == schemeEnd+3) throw runtime_error("Invalid FRONTEND_ORIGIN");
  if (dev) {
    if (crossSite || (origin != "http://localhost:3000" && origin != "http://127.0.0.1:3000"))
      throw runtime_error("Insecure cookies are allowed only for local development");
  } else if (origin.rfind("https://", 0) != 0) throw runtime_error("Production frontend origin must use HTTPS");
  return {origin, !dev, crossSite, dev ? "nextalk_session" : "__Host-nextalk_session"};
}

string cookieToken(const crow::request& req, const Config& cfg) {
  string header = req.get_header_value("Cookie");
  string token;
  bool found = false;
  size_t start = 0;
  while (start < header.size()) {
    size_t end = header.find(';', start);
    string part = header.substr(start, end == string::npos ? string::npos : end-start);
    size_t first = part.find_first_not_of(" \t");
    if (first != string::npos) {
      part.erase(0,first);
      string prefix = cfg.cookieName + "=";
      if (part.rfind(prefix,0)==0) {
        if (found) return ""; // ambiguous cookie: fail closed
        token = part.substr(prefix.size()); found = true;
      }
    }
    if (end == string::npos) break;
    start = end+1;
  }
  return auth::validToken(token) ? token : "";
}
string sessionCookie(const Config& cfg, const string& token, bool clear = false) {
  return cfg.cookieName + "=" + token + "; Path=/; HttpOnly; SameSite=" +
         (cfg.crossSite ? "None" : "Lax") + (cfg.secure ? "; Secure" : "") +
         (cfg.crossSite ? "; Partitioned" : "") +
         (clear ? "; Max-Age=0" : "; Max-Age=43200");
}
struct BadRequest : runtime_error { using runtime_error::runtime_error; };
crow::response error(int status, const string& message) {
  crow::json::wvalue body; body["error"] = message;
  return crow::response(status, body);
}
crow::json::rvalue parse(const string& data) {
  if (data.size() > 16384) throw BadRequest("Payload too large");
  auto json = crow::json::load(data);
  if (!json || json.t() != crow::json::type::Object) throw BadRequest("Invalid JSON");
  return json;
}
string field(const crow::json::rvalue& body, const char* key, size_t max = 128) {
  if (!body.has(key) || body[key].t() != crow::json::type::String)
    throw BadRequest("Missing or invalid field");
  string result = body[key].s();
  if (result.empty() || result.size() > max || result.find('\0') != string::npos)
    throw BadRequest("Invalid field length");
  return result;
}
crow::response userResponse(const string& user) {
  crow::json::wvalue body; body["username"] = user; return crow::response(200, body);
}

// CORS alone is not authentication or CSRF protection. Every POST and WebSocket
// upgrade must also have the exact configured Origin, even from same-site hosts.
void auditEvent(Database& db, const char* event, const char* outcome, const string& actor = "") noexcept {
  try { db.audit(event,outcome,actor); }
  catch (const exception&) { cerr << "Security audit write failed\n"; }
}
struct SecurityHeaders {
  const Config* cfg = nullptr;
  Database* db = nullptr;
  struct context {};
  void before_handle(crow::request& req, crow::response& res, context&) {
    const auto& origin = req.get_header_value("Origin");
    if ((!origin.empty() && origin != cfg->origin) ||
        ((req.method == crow::HTTPMethod::Post || req.method == crow::HTTPMethod::Options) &&
         origin != cfg->origin)) {
      auditEvent(*db,"origin_check","denied");
      res = error(403,"Origin not allowed"); res.end(); return;
    }
    if (req.method == crow::HTTPMethod::Options) {
      res.code = 204; res.end(); return;
    }
    if (req.method == crow::HTTPMethod::Post) {
      auto type = req.get_header_value("Content-Type");
      auto semicolon = type.find(';');
      if (type.substr(0,semicolon) != "application/json") {
        res = error(415,"JSON required"); res.end(); return;
      }
      if (req.body.size() > 16384) { res = error(413,"Payload too large"); res.end(); return; }
    }
  }
  void after_handle(crow::request& req, crow::response& res, context&) {
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Content-Type-Options", "nosniff");
    res.set_header("Vary", "Origin");
    if (req.get_header_value("Origin") == cfg->origin) {
      res.set_header("Access-Control-Allow-Origin", cfg->origin);
      res.set_header("Access-Control-Allow-Credentials", "true");
      res.set_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
      res.set_header("Access-Control-Allow-Headers", "Content-Type");
    }
  }
};

// The single Crow worker serializes HTTP handlers, handshake callbacks and
// socket events. Do not increase concurrency without synchronizing this state.
using Socket = crow::websocket::connection;
class ChatSockets {
  auth::Sessions& sessions;
  unordered_map<Socket*, auth::Session> sockets;
  unordered_set<Socket*> pagedSockets;
  bool live(const auth::Session& s) { return sessions.lookupKey(s.key).has_value(); }
public:
  explicit ChatSockets(auth::Sessions& store): sessions(store) {}
  bool accepts(const string& user) {
    prune();
    if (sockets.size() >= 2000) return false;
    size_t count = 0;
    for (const auto& entry : sockets) if (entry.second.user == user) ++count;
    return count < 8;
  }
  bool online(const string& user) {
    for (auto& [socket, s] : sockets) if (s.user == user && live(s)) return true;
    return false;
  }
  void broadcast(const crow::json::wvalue& msg) {
    for (auto& [socket, s] : sockets) if (live(s)) socket->send_text(msg.dump());
  }
  void presence(const string& user, const char* type) {
    crow::json::wvalue msg; msg["type"] = type; msg["user"] = user; broadcast(msg);
  }
  void disconnect(Socket& socket) {
    auto it = sockets.find(&socket);
    if (it == sockets.end()) return;
    string user = it->second.user;
    pagedSockets.erase(&socket);
    sockets.erase(it);
    if (!online(user)) presence(user,"offline");
  }
  void prune() {
    vector<Socket*> dead;
    for (auto& [socket,s] : sockets) if (!live(s)) dead.push_back(socket);
    for (auto* socket : dead) { disconnect(*socket); socket->close("Session ended",1008); }
  }
  bool add(Socket& socket, const auth::Session& session, bool paged) {
    prune();
    if (!live(session)) { socket.close("Session ended",1008); return false; }
    bool wasOnline = online(session.user);
    sockets.emplace(&socket,session);
    if(paged)pagedSockets.insert(&socket);
    unordered_set<string> users;
    for (auto& [conn,s] : sockets) if (live(s)) users.insert(s.user);
    crow::json::wvalue::list list;
    for (const auto& name : users) list.emplace_back(name);
    crow::json::wvalue msg; msg["type"]="online_list"; msg["users"]=std::move(list);
    socket.send_text(msg.dump());
    if (!wasOnline) presence(session.user,"online");
    return true;
  }
  optional<string> actor(Socket& socket) {
    auto it = sockets.find(&socket);
    if (it == sockets.end() || !live(it->second)) {
      disconnect(socket); socket.close("Session ended",1008); return nullopt;
    }
    return it->second.user;
  }
  bool paged(Socket& socket) const { return pagedSockets.count(&socket)!=0; }
  bool hasPaged(const string& user) {
    for(auto* socket:pagedSockets) {
      auto it=sockets.find(socket);
      if(it!=sockets.end() && it->second.user==user && live(it->second))return true;
    }
    return false;
  }
  void sendPaged(const string& user,const crow::json::wvalue& msg) {
    for(auto* socket:pagedSockets) {
      auto it=sockets.find(socket);
      if(it!=sockets.end() && it->second.user==user && live(it->second))socket->send_text(msg.dump());
    }
  }
  bool send(const string& user, const crow::json::wvalue& msg) {
    bool sent = false;
    for (auto& [socket,s] : sockets) if (s.user == user && live(s)) {
      socket->send_text(msg.dump()); sent = true;
    }
    return sent;
  }
};

// Reuse the same authenticated projections for HTTP history and the ordered
// WebSocket snapshot. No email, session token or other user's messages enter it.
crow::json::wvalue::list chatUsers(Database& db) {
  crow::json::wvalue::list list;
  for(const auto& user:db.getUsers())list.emplace_back(user);
  return list;
}
crow::json::wvalue chatRow(const vector<string>& row) {
  crow::json::wvalue obj;
  obj["id"]=row[0];obj["sender"]=row[1];obj["receiver"]=row[2];
  obj["text"]=row[3];obj["time"]=row[4];obj["status"]=row[5];
  obj["deleted"]=row[7]=="1";
  if(row[7]!="1" && !row[8].empty()) {
    obj["replyTo"]=row[8];
    if(!row[10].empty()) {
      obj["reply"]["sender"]=row[10];
      obj["reply"]["text"]=row[11];
    }
  }
  if(row[7]!="1" && !row[9].empty())obj["editedAt"]=row[9];
  return obj;
}
crow::json::wvalue::list chatRows(const vector<vector<string>>& rows) {
  crow::json::wvalue::list list;
  for(const auto& row:rows)list.emplace_back(chatRow(row));
  return list;
}
crow::json::wvalue::list chatMessages(Database& db,const string& actor) {
  return chatRows(db.getMessages(actor));
}
crow::json::wvalue pageCursor(const Database::MessagePage& page) {
  crow::json::wvalue cursor;
  if(page.hasMore && !page.rows.empty()) {
    cursor["time"]=page.rows.front()[4];cursor["id"]=page.rows.front()[0];
  }
  return cursor;
}
crow::json::wvalue chatSummary(Database& db,const string& actor,const string& peer,const Database::MessagePage& page) {
  crow::json::wvalue summary;
  summary["peer"]=peer;summary["unread"]=db.unreadCount(actor,peer);
  if(!page.rows.empty())summary["last"]=chatRow(page.rows.back());
  return summary;
}

}

int main() {
  try {
    umask(0077);
    const auto cfg = config();
    Database db(env("DB_PATH","chat.db"));
    auth::MfaCipher mfa(env("AUTH_MFA_KEY"));
    auth::GmailSender gmail(env("GMAIL_SENDER"),env("GMAIL_CLIENT_ID"),env("GMAIL_CLIENT_SECRET"),env("GMAIL_REFRESH_TOKEN"));
    if(gmail.available()&&!cfg.secure) throw runtime_error("Email delivery requires HTTPS configuration");
    auth::MailQueue mail(gmail);
    if(db.anyMfa() && !mfa.available()) throw runtime_error("AUTH_MFA_KEY required for enrolled accounts");
    struct PendingMfa { string seed; string session; auth::Clock::time_point expires; };
    unordered_map<string,PendingMfa> pendingMfa;
    auth::Sessions sessions;
    auth::RateLimiter limiter;
    ChatSockets sockets(sessions);
    crow::App<SecurityHeaders> app;
    app.get_middleware<SecurityHeaders>().cfg = &cfg;
    app.get_middleware<SecurityHeaders>().db = &db;
    // Crow uses one IO worker at concurrency 2. Keep the state confined to it.
    app.concurrency(2);
    app.loglevel(crow::LogLevel::Warning);

    auto sessionFor = [&](const crow::request& req) { return sessions.lookup(cookieToken(req,cfg)); };
    auto safe = [&](auto handler) {
      return [handler](const crow::request& req) -> crow::response {
        try { return handler(req); }
        catch (const BadRequest& e) { return error(400,e.what()); }
        catch (const exception&) { return error(500,"Request failed"); }
      };
    };
    auto protectedRoute = [&](auto handler) {
      return safe([&,handler](const crow::request& req) -> crow::response {
        auto session = sessionFor(req);
        if (!session) { auditEvent(db,"protected_request","denied"); return error(401,"Authentication required"); }
        return handler(req,*session);
      });
    };
    auto optionalCode = [&](const crow::json::rvalue& body) {
      return body.has("otp") ? field(body,"otp",6) : string{};
    };
    auto verifyMfa = [&](const string& user,const crow::json::rvalue& body) {
      auto state=db.accountSecurity(user);
      if(state.mfaCipher.empty()) return true;
      auto seed=mfa.decrypt(state.mfaCipher,user);
      auto step=auth::matchTotp(seed,optionalCode(body),state.lastStep);
      sodium_memzero(seed.data(),seed.size());
      return step && db.consumeMfa(user,*step);
    };
    auto revokeAccount = [&](const string& user) {
      pendingMfa.erase(user); sessions.revokeUser(user); sockets.prune();
    };
    auto mailResponse = [&](int code,const optional<string>& receipt,const string& hint = "") {
      crow::json::wvalue result;
      result["mailStatus"]=receipt?"queued":"failed";
      if(!hint.empty())result["emailHint"]=hint;
      if(receipt)result["mailReceipt"]=*receipt;
      else cerr<<"Account email queue unavailable\n";
      return crow::response(code,result);
    };
    auto sendVerify = [&](const string& user,const string& email) -> optional<string> {
      auto token=auth::randomHex();
      if(!db.setEmailVerification(user,email,auth::tokenDigest(token)))return nullopt;
      return mail.enqueue(email,cfg.origin+"/#verify-email="+token,auth::MailKind::Verify);
    };
    auto notifySummary = [&](const string& actor,const string& peer) {
      if(!sockets.hasPaged(actor))return;
      auto page=db.getMessagePage(actor,peer,"","",1);
      auto summary=chatSummary(db,actor,peer,page);
      summary["type"]="chat_summary";
      sockets.sendPaged(actor,summary);
    };
    auto deliverRows = [&](const string& actor,const vector<vector<string>>& rows) {
      for(const auto& row:rows) {
        if(row[2]!=actor || row[5]!="sent" || !db.markPageDelivered(row[0],actor))continue;
        crow::json::wvalue receipt;receipt["type"]="delivered";receipt["id"]=row[0];
        sockets.send(row[1],receipt);sockets.send(actor,receipt);
      }
    };
    auto sendMessage = [&](const string& actor, const string& receiver, const string& text, const string& replyTo = "") {
      string id = auth::randomHex();
      if (!db.insertMessage(id,actor,receiver,text,replyTo)) throw BadRequest("Invalid recipient, message or reply");
      auto outgoing=db.visibleMessage(actor,id);
      if(!outgoing)throw runtime_error("Message unavailable");
      auto msg=chatRow(*outgoing);msg["type"]="message";
      sockets.send(actor,msg);
      if (sockets.online(receiver)) {
        db.markDelivered(id,actor);
        // Both participants see the same message but may have different
        // visibility of its quoted parent (delete-for-me).
        auto incoming=db.visibleMessage(receiver,id);
        if(incoming) {
          auto view=chatRow(*incoming);view["type"]="message";
          sockets.send(receiver,view);
        }
        msg["status"]="delivered";sockets.send(actor,msg);
      }
      notifySummary(actor,receiver);notifySummary(receiver,actor);
      return id;
    };
    auto optionalReply = [&](const crow::json::rvalue& body) {
      return body.has("replyTo")?field(body,"replyTo",128):string{};
    };
    auto editMessage = [&](const string& actor,const string& id,const string& text) {
      auto peer=db.messagePeer(id,actor);
      if(!peer || !db.editMessage(id,actor,text))return false;
      for(const auto& viewer: {actor,*peer}) {
        auto row=db.visibleMessage(viewer,id);
        if(!row)continue;
        crow::json::wvalue event;
        event["type"]="message_edited";event["id"]=id;event["text"]=(*row)[3];event["editedAt"]=(*row)[9];
        sockets.send(viewer,event);
      }
      notifySummary(actor,*peer);notifySummary(*peer,actor);
      return true;
    };

    CROW_ROUTE(app,"/")([] { return "NexTalk backend is running"; });
    CROW_ROUTE(app,"/healthz")([&] {
      try {
        if (db.healthy()) return crow::response(200,"OK");
      } catch (const exception&) {}
      return crow::response(503,"Not ready");
    });
    // Explicit preflight route: Crow's automatic OPTIONS may bypass middleware.
    CROW_ROUTE(app,"/<path>").methods(crow::HTTPMethod::Options)
      ([&](const crow::request& req, string) {
        return req.get_header_value("Origin") == cfg.origin ? crow::response(204) : error(403,"Origin not allowed");
      });

    CROW_ROUTE(app,"/register").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if (!limiter.allow("register:"+req.remote_ip_address,5)) { auditEvent(db,"registration","rate_limited"); return error(429,"Try again later"); }
      auto body = parse(req.body);
      if (!body.has("username") || body["username"].t() != crow::json::type::String ||
          !auth::validNewUsername(body["username"].s()))
        return error(400,"Use a 1-64 character username (letters, digits, _, ., -)");
      if (!body.has("password") || body["password"].t() != crow::json::type::String ||
          !auth::validPassword(body["password"].s(),true))
        return error(400,"Use at least 6 characters (maximum 1024 UTF-8 bytes)");
      string user=field(body,"username",64), password=field(body,"password",1024);
      string email;
      if(gmail.available()) {
        if (!body.has("email") || body["email"].t()!=crow::json::type::String)
          return error(400,"Enter an email address to verify your account");
        email=auth::normalizeEmail(body["email"].s());
        if(!auth::validEmail(email))return error(400,"Enter a valid email address");
      }
      auto registration=db.tryRegisterUser(user,password,email);
      if(registration!=Database::RegistrationResult::Created) {
        auditEvent(db,"registration","denied");
        if(registration==Database::RegistrationResult::EmailUnavailable)
          return error(409,"This email address is already registered. Log in or reset your password, or use a different email address.");
        if(registration==Database::RegistrationResult::InvalidInput)return error(400,"Invalid registration details");
        return error(409,"Username unavailable");
      }
      auditEvent(db,"registration","succeeded",user);
      if(gmail.available())return mailResponse(201,sendVerify(user,email));
      crow::json::wvalue notice; notice["type"]="new_user"; notice["user"]=user; sockets.broadcast(notice);
      return crow::response(201,"Registered");
    }));
    CROW_ROUTE(app,"/login").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if (!limiter.allow("login:"+req.remote_ip_address,20)) { auditEvent(db,"login","rate_limited"); return error(429,"Try again later"); }
      auto body = parse(req.body);
      string user=field(body,"username"), password=field(body,"password",1024);
      if (!limiter.allow("login-user:"+user,8)) { auditEvent(db,"login","rate_limited"); return error(429,"Try again later"); }
      if (!db.validateUser(user,password,true)) { auditEvent(db,"login","denied"); return error(401,"Invalid credentials"); }
      if(db.emailPendingRequired(user)) {auditEvent(db,"login","email_pending",user);return error(403,"Verify your email before signing in");}
      if (!verifyMfa(user,body)) { auditEvent(db,"login_mfa","denied",user); return error(401,"Authenticator code required or invalid"); }
      // Rotate any previous session associated with this browser.
      auto previous = sessionFor(req);
      auto token = sessions.issue(user);
      if (previous) sessions.revoke(previous->key);
      sockets.prune();
      auto res = userResponse(user);
      res.set_header("Set-Cookie",sessionCookie(cfg,token));
      auditEvent(db,"login","succeeded",user);
      return res;
    }));
    CROW_ROUTE(app,"/me")(protectedRoute([&](const crow::request&, const auth::Session& s) {
      auto state=db.accountSecurity(s.user);
      crow::json::wvalue body; body["username"]=s.user; body["recoveryConfigured"]=state.hasRecovery;
      body["mfaEnabled"]=!state.mfaCipher.empty(); body["mfaAvailable"]=mfa.available();
      body["emailAvailable"]=gmail.available();body["emailVerified"]=db.emailVerified(s.user);
      return crow::response(200,body);
    }));
    CROW_ROUTE(app,"/logout").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      auto s = sessionFor(req);
      if (s) { sessions.revoke(s->key); auditEvent(db,"logout","succeeded",s->user); }
      sockets.prune();
      crow::response res(204); res.set_header("Set-Cookie",sessionCookie(cfg,"",true)); return res;
    }));
    CROW_ROUTE(app,"/auth/config")([&] {crow::json::wvalue result;result["emailAvailable"]=gmail.available();result["minPasswordLength"]=static_cast<int>(auth::MinPasswordLength);result["mailReceipts"]=true;result["pagedHistory"]=true;return crow::response(200,result);});
    CROW_ROUTE(app,"/email/resend").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if(!gmail.available())return error(503,"Email delivery unavailable");
      if(!limiter.allow("email-resend-ip:"+req.remote_ip_address,5))return error(429,"Try again later");
      auto body=parse(req.body);auto user=field(body,"username",128),password=field(body,"password",1024),email=auth::normalizeEmail(field(body,"email",254));
      if(!auth::validEmail(email))return error(400,"Enter a valid email address");
      if(!limiter.allow("email-resend-user:"+user,2))return error(429,"Try again later");
      if(!db.validateUser(user,password,true) || !db.emailPendingRequired(user))return error(403,"Unable to resend verification");
      if(db.verifiedEmailInUse(email))return error(409,"This email address is already registered. Use a different email address to verify this account.");
      return mailResponse(202,sendVerify(user,email));
    }));
    CROW_ROUTE(app,"/email/enroll").methods(crow::HTTPMethod::Post)(protectedRoute([&](const crow::request& req,const auth::Session& s) {
      if(!gmail.available())return error(503,"Email delivery unavailable");
      if(!limiter.allow("email-enroll:"+s.user,3) || !limiter.allow("email-enroll-ip:"+req.remote_ip_address,10))return error(429,"Try again later");
      auto body=parse(req.body);auto email=auth::normalizeEmail(field(body,"email",254));
      if(!auth::validEmail(email))return error(400,"Enter a valid email address");
      if(!db.validateUser(s.user,field(body,"password",1024))||!verifyMfa(s.user,body))return error(403,"Wrong password or authenticator code");
      if(db.emailVerified(s.user))return error(409,"Email is already verified");
      if(db.verifiedEmailInUse(email))return error(409,"This email address is already registered. Use a different email address to verify this account.");
      auditEvent(db,"email_enroll","requested",s.user);
      return mailResponse(202,sendVerify(s.user,email));
    }));
    CROW_ROUTE(app,"/email/verify").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if(!limiter.allow("email-verify:"+req.remote_ip_address,20))return error(429,"Try again later");
      auto token=field(parse(req.body),"token",64);
      auto verified=auth::validToken(token)?db.verifyEmail(auth::tokenDigest(token)):nullopt;
      if(!verified)return error(400,"Invalid, expired or already-used verification link");
      // Verification makes pending registrations available to connected users.
      crow::json::wvalue notice;notice["type"]="new_user";notice["user"]=*verified;sockets.broadcast(notice);
      auditEvent(db,"email_verify","succeeded");return crow::response(204);
    }));
    CROW_ROUTE(app,"/email/status").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if(!limiter.allow("mail-status-ip:"+req.remote_ip_address,120))return error(429,"Try again later");
      auto receipt=field(parse(req.body),"receipt",64);
      auto status=mail.status(receipt);
      if(!status)return error(404,"Email send status has expired or is unavailable");
      crow::json::wvalue result;result["mailStatus"]=*status;return crow::response(200,result);
    }));
    CROW_ROUTE(app,"/email/reset/request").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if(!gmail.available())return error(503,"Email delivery unavailable");
      if(!limiter.allow("email-reset-ip:"+req.remote_ip_address,5))return error(429,"Try again later");
      auto body=parse(req.body);
      auto user=field(body,"username",128);
      if(!auth::validUsername(user))return error(400,"Enter a valid username");
      // Old cached clients can still send an email matching the stored address.
      optional<string> legacyEmail;
      if(body.has("email")) {
        legacyEmail=auth::normalizeEmail(field(body,"email",254));
        if(!auth::validEmail(*legacyEmail))return error(400,"Enter a valid email address");
      }
      auto result=auth::requestEmailReset(db,mail,limiter,user,cfg.origin,legacyEmail);
      switch(result.outcome) {
        case auth::EmailResetOutcome::RateLimited:
          return error(429,"Email recovery rate limit reached. Try again later.");
        case auth::EmailResetOutcome::NoEmail:
          return error(404,"No registered recovery email is available for this username. Check the username or use your recovery code.");
        case auth::EmailResetOutcome::Unverified:
          return error(409,"Your registered email is not verified. Use Resend verification if you know your password, or use your recovery code.");
        case auth::EmailResetOutcome::Requested:
          return mailResponse(202,result.receipt,result.hint);
      }
      return error(500,"Email recovery request failed");
    }));
    CROW_ROUTE(app,"/email/reset/confirm").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if(!limiter.allow("email-reset-confirm:"+req.remote_ip_address,10))return error(429,"Try again later");
      auto body=parse(req.body);auto token=field(body,"token",64),password=field(body,"newPassword",1024);
      if(!auth::validPassword(password,true))return error(400,"Use at least 6 characters (maximum 1024 UTF-8 bytes)");
      auto user=auth::validToken(token)?db.consumeEmailReset(auth::tokenDigest(token),password):nullopt;
      if(!user)return error(400,"Invalid, expired or already-used reset link");
      revokeAccount(*user);auditEvent(db,"email_reset","succeeded",*user);
      crow::response res(204);res.set_header("Set-Cookie",sessionCookie(cfg,"",true));return res;
    }));
    CROW_ROUTE(app,"/recovery/generate").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req,const auth::Session& s) {
        if(!limiter.allow("recovery-generate:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        if(!db.validateUser(s.user,field(body,"password",1024)) || !verifyMfa(s.user,body)) {
          auditEvent(db,"recovery_generate","denied",s.user);return error(403,"Wrong password or authenticator code");
        }
        auto code=auth::randomHex();
        if(!db.setRecovery(s.user,auth::tokenDigest(code))) return error(500,"Recovery setup failed");
        auditEvent(db,"recovery_generate","succeeded",s.user);
        crow::json::wvalue result;result["recoveryCode"]=code;return crow::response(200,result);
      }));
    CROW_ROUTE(app,"/recovery/reset").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if(!limiter.allow("recovery-reset-ip:"+req.remote_ip_address,10)) return error(429,"Try again later");
      auto body=parse(req.body);auto user=field(body,"username",128);
      auto code=field(body,"recoveryCode",64), password=field(body,"newPassword",1024);
      if(!limiter.allow("recovery-reset-user:"+user,5)) return error(429,"Try again later");
      if(!auth::validPassword(password,true)) return error(400,"Use at least 6 characters (maximum 1024 UTF-8 bytes)");
      if(!auth::validToken(code) || !db.resetWithRecovery(user,auth::tokenDigest(code),password)) {
        auditEvent(db,"recovery_reset","denied");return error(401,"Invalid recovery credentials");
      }
      revokeAccount(user);auditEvent(db,"recovery_reset","succeeded",user);
      crow::response res(204);res.set_header("Set-Cookie",sessionCookie(cfg,"",true));return res;
    }));
    CROW_ROUTE(app,"/mfa/start").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req,const auth::Session& s) {
        if(!mfa.available()) return error(503,"Authenticator setup unavailable");
        if(!limiter.allow("mfa-start:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        if(!db.validateUser(s.user,field(body,"password",1024))) return error(403,"Wrong current password");
        auto state=db.accountSecurity(s.user);
        if(!state.mfaCipher.empty()) return error(409,"Authenticator already enabled");
        if(!state.hasRecovery) return error(409,"Generate and save a recovery code first");
        auto now=auth::Clock::now();
        for(auto it=pendingMfa.begin();it!=pendingMfa.end();) {
          if(it->second.expires<=now) it=pendingMfa.erase(it);else ++it;
        }
        if(pendingMfa.size()>=1000 && !pendingMfa.count(s.user)) return error(503,"Try again later");
        auto seed=auth::newMfaSeed();
        pendingMfa[s.user]={mfa.encrypt(seed,s.user),s.key,now+chrono::minutes(10)};
        crow::json::wvalue result;result["secret"]=auth::base32(seed);
        sodium_memzero(seed.data(),seed.size());
        auditEvent(db,"mfa_start","succeeded",s.user);return crow::response(200,result);
      }));
    CROW_ROUTE(app,"/mfa/enable").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req,const auth::Session& s) {
        if(!mfa.available()) return error(503,"Authenticator setup unavailable");
        if(!limiter.allow("mfa-enable:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        if(!db.validateUser(s.user,field(body,"password",1024))) return error(403,"Wrong current password");
        auto it=pendingMfa.find(s.user);
        if(it==pendingMfa.end() || it->second.session!=s.key || it->second.expires<=auth::Clock::now()) return error(409,"Restart authenticator setup");
        auto seed=mfa.decrypt(it->second.seed,s.user);
        auto step=auth::matchTotp(seed,field(body,"otp",6),-1);
        sodium_memzero(seed.data(),seed.size());
        if(!step) {auditEvent(db,"mfa_enable","denied",s.user);return error(403,"Invalid authenticator code");}
        if(!db.enableMfa(s.user,it->second.seed,*step)) return error(409,"Authenticator setup changed");
        revokeAccount(s.user);auditEvent(db,"mfa_enable","succeeded",s.user);
        crow::response res(204);res.set_header("Set-Cookie",sessionCookie(cfg,"",true));return res;
      }));
    CROW_ROUTE(app,"/mfa/disable").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req,const auth::Session& s) {
        if(!limiter.allow("mfa-disable:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        if(!db.validateUser(s.user,field(body,"password",1024)) || !verifyMfa(s.user,body)) {
          auditEvent(db,"mfa_disable","denied",s.user);return error(403,"Wrong password or authenticator code");
        }
        if(!db.disableMfa(s.user)) return error(409,"Authenticator not enabled");
        revokeAccount(s.user);auditEvent(db,"mfa_disable","succeeded",s.user);
        crow::response res(204);res.set_header("Set-Cookie",sessionCookie(cfg,"",true));return res;
      }));
    CROW_ROUTE(app,"/changePassword").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        if (!limiter.allow("password:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        string oldPass=field(body,"oldPassword",1024), newPass=field(body,"newPassword",1024);
        if (!auth::validPassword(newPass,true)) return error(400,"Use at least 6 characters (maximum 1024 UTF-8 bytes)");
        if (!db.validateUser(s.user,oldPass) || !verifyMfa(s.user,body)) { auditEvent(db,"password_change","denied",s.user); return error(403,"Wrong password or authenticator code"); }
        if (!db.updatePassword(s.user,newPass)) return error(500,"Password update failed");
        revokeAccount(s.user);
        auditEvent(db,"password_change","succeeded",s.user);
        crow::response res(204); res.set_header("Set-Cookie",sessionCookie(cfg,"",true)); return res;
      }));
    CROW_ROUTE(app,"/deleteAccount").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        if (!limiter.allow("delete:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        if (!db.validateUser(s.user,field(body,"password",1024)) || !verifyMfa(s.user,body)) { auditEvent(db,"account_delete","denied",s.user); return error(403,"Wrong password or authenticator code"); }
        db.deleteAccount(s.user); revokeAccount(s.user);
        auditEvent(db,"account_delete","succeeded",s.user);
        crow::json::wvalue notice; notice["type"]="user_deleted"; notice["username"]=s.user; sockets.broadcast(notice);
        crow::response res(204); res.set_header("Set-Cookie",sessionCookie(cfg,"",true)); return res;
      }));

    CROW_ROUTE(app,"/users")(protectedRoute([&](const crow::request&, const auth::Session&) {
      return crow::response(crow::json::wvalue(chatUsers(db)));
    }));
    CROW_ROUTE(app,"/messages")(protectedRoute([&](const crow::request&, const auth::Session& s) {
      return crow::response(crow::json::wvalue(chatMessages(db,s.user)));
    }));
    CROW_ROUTE(app,"/send").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        if (!limiter.allow("send:"+s.user,120)) return error(429,"Try again later");
        auto body=parse(req.body);
        auto id=sendMessage(s.user,field(body,"receiver"),field(body,"text",4096),optionalReply(body));
        crow::json::wvalue result; result["id"]=id; return crow::response(201,result);
      }));
    CROW_ROUTE(app,"/messages/edit").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req,const auth::Session& s) {
        if(!limiter.allow("edit:"+s.user,60))return error(429,"Try again later");
        auto body=parse(req.body);
        if(!editMessage(s.user,field(body,"id",128),field(body,"text",4096)))
          return error(400,"Message unavailable or cannot be edited");
        return crow::response(204);
      }));
    CROW_ROUTE(app,"/setActiveChat").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        auto body=parse(req.body); auto peer=field(body,"chat");
        if (!db.userExists(peer) || peer==s.user) return error(400,"Invalid chat");
        db.setActiveChat(s.user,peer); return crow::response(204);
      }));
    CROW_ROUTE(app,"/status")(protectedRoute([&](const crow::request& req, const auth::Session&) {
      const char* peer=req.url_params.get("user");
      if (!peer || !db.userExists(peer)) return error(404,"Unknown user");
      crow::json::wvalue body; body["online"]=sockets.online(peer); return crow::response(body);
    }));

    struct ChatUpgrade { auth::Session session; bool paged; };
    CROW_WEBSOCKET_ROUTE(app,"/ws").max_payload(16384)
      .onaccept([&](const crow::request& req, optional<crow::response>& rejection, void** userdata) {
        // Upgrade may bypass HTTP middleware: independently check origin and session.
        if (req.get_header_value("Origin") != cfg.origin) { auditEvent(db,"websocket_upgrade","denied"); rejection=error(403,"Origin not allowed"); return; }
        auto s=sessionFor(req);
        if (!s) { auditEvent(db,"websocket_upgrade","denied"); rejection=error(401,"Authentication required"); return; }
        if (!sockets.accepts(s->user)) { auditEvent(db,"websocket_upgrade","rate_limited",s->user); rejection=error(429,"Connection limit reached"); return; }
        const char* history=req.url_params.get("history");
        *userdata=new ChatUpgrade{*s,history && string(history)=="paged"};
      })
      .onopen([&](Socket& socket) {
        unique_ptr<ChatUpgrade> s(static_cast<ChatUpgrade*>(socket.userdata()));
        socket.userdata(nullptr);
        if (!s) { socket.close("Authentication required",1008); return; }
        if(!sockets.add(socket,s->session,s->paged))return;
        try {
          // Queue an authoritative snapshot before any subsequent live events.
          // Like ordinary delivery receipts, "delivered" means dispatched to
          // a connected client, not a read or durable client acknowledgement.
          crow::json::wvalue snapshot;
          snapshot["type"]="chat_snapshot";
          snapshot["messageActions"]=true;
          snapshot["users"]=chatUsers(db);
          const auto& actor=s->session.user;
          if(s->paged) {
            snapshot["pagedHistory"]=true;
            crow::json::wvalue::list metadata;
            vector<vector<string>> rows;
            for(const auto& peer:db.getUsers()) {
              if(peer==actor)continue;
              auto page=db.getMessagePage(actor,peer);
              if(page.rows.empty())continue;
              auto summary=chatSummary(db,actor,peer,page);
              summary["before"]=pageCursor(page);
              metadata.emplace_back(std::move(summary));
              for(auto& row:page.rows)rows.emplace_back(std::move(row));
            }
            snapshot["conversations"]=std::move(metadata);
            snapshot["messages"]=chatRows(rows);
            socket.send_text(snapshot.dump());
            deliverRows(actor,rows);
          } else {
            snapshot["messages"]=chatMessages(db,actor);
            socket.send_text(snapshot.dump());
            auto delivered=db.markPendingDelivered(actor);
            for(const auto& [id,sender]:delivered) {
              crow::json::wvalue receipt;receipt["type"]="delivered";receipt["id"]=id;
              sockets.send(sender,receipt);sockets.send(actor,receipt);
            }
          }
        } catch(const exception&) {
          cerr<<"Chat snapshot failed\n";
          sockets.disconnect(socket);socket.close("Chat sync unavailable",1011);
        }
      })
      .onclose([&](Socket& socket,const string&,uint16_t) { sockets.disconnect(socket); })
      .onmessage([&](Socket& socket,const string& data,bool binary) {
        auto actor=sockets.actor(socket);
        if (!actor) return;
        sockets.prune();
        try {
          if (!limiter.allow("ws:"+*actor,600)) throw BadRequest("Too many events");
          if (binary) throw BadRequest("JSON text required");
          auto body=parse(data);
          string type=field(body,"type",32);
          // Never derive the sender/actor from message payloads.
          if (type=="message") {
            if (!limiter.allow("send:"+*actor,120)) throw BadRequest("Too many messages");
            sendMessage(*actor,field(body,"receiver"),field(body,"text",4096),optionalReply(body));
          } else if (type=="history_page") {
            if(!sockets.paged(socket) || !limiter.allow("history:"+*actor,60))throw BadRequest("History unavailable");
            auto peer=field(body,"peer",128), beforeId=field(body,"beforeId",128);
            if(peer==*actor || !db.userExists(peer))throw BadRequest("Invalid chat");
            if(!body.has("beforeTime") || body["beforeTime"].t()!=crow::json::type::String)throw BadRequest("Invalid cursor");
            string beforeTime=body["beforeTime"].s();
            if(beforeTime.size()>64 || beforeTime.find('\0')!=string::npos)throw BadRequest("Invalid cursor");
            auto page=db.getMessagePage(*actor,peer,beforeTime,beforeId);
            crow::json::wvalue response;
            response["type"]="history_page";response["peer"]=peer;
            response["beforeTime"]=beforeTime;response["beforeId"]=beforeId;
            response["before"]=pageCursor(page);response["messages"]=chatRows(page.rows);
            socket.send_text(response.dump());
            deliverRows(*actor,page.rows);
          } else if (type=="typing") {
            auto peer=field(body,"receiver"); if (!db.userExists(peer) || peer==*actor) return;
            crow::json::wvalue msg; msg["type"]="typing"; msg["sender"]=*actor; msg["receiver"]=peer;
            sockets.send(peer,msg);
          } else if (type=="seen") {
            auto id=field(body,"id",128); auto peer=db.messagePeer(id,*actor);
            if (peer && db.markSeen(id,*actor)) {
              crow::json::wvalue msg; msg["type"]="seen"; msg["id"]=id;
              sockets.send(*peer,msg); sockets.send(*actor,msg);
              notifySummary(*actor,*peer);
            }
          } else if (type=="seen_all") {
            auto peer=field(body,"receiver");
            if (!db.userExists(peer)) return;
            db.markAllSeen(*actor,peer);
            crow::json::wvalue msg; msg["type"]="seen_all"; msg["sender"]=*actor; msg["receiver"]=peer;
            sockets.send(peer,msg); sockets.send(*actor,msg);
            notifySummary(*actor,peer);
          } else if (type=="delete_for_me") {
            auto id=field(body,"id",128);
            auto peer=db.messagePeer(id,*actor);
            if (!peer || !db.deleteForMe(id,*actor)) throw BadRequest("Message unavailable");
            crow::json::wvalue msg; msg["type"]="delete_for_me"; msg["id"]=id; msg["user"]=*actor;
            sockets.send(*actor,msg);
            notifySummary(*actor,*peer);
          } else if (type=="delete_for_everyone") {
            auto id=field(body,"id",128); auto peer=db.messagePeer(id,*actor);
            if (!peer || !db.deleteForEveryone(id,*actor)) throw BadRequest("Message unavailable");
            crow::json::wvalue msg; msg["type"]="delete"; msg["id"]=id;
            sockets.send(*actor,msg); sockets.send(*peer,msg);
            notifySummary(*actor,*peer);notifySummary(*peer,*actor);
          } else if (type!="join") { // old clients may send join, but it never changes identity.
            throw BadRequest("Unsupported event");
          }
        } catch (const exception&) {
          auditEvent(db,"websocket_event","denied",*actor);
          crow::json::wvalue msg; msg["type"]="error"; msg["error"]="Request rejected";
          socket.send_text(msg.dump());
        }
      });
    int port=stoi(env("PORT","18080"));
    if (port<1 || port>65535) throw runtime_error("Invalid PORT");
    if (!cfg.secure) app.bindaddr("127.0.0.1");
    app.port(static_cast<uint16_t>(port)).run();
  } catch (const exception& e) {
    cerr << "Startup failed: " << e.what() << '\n';
    return 1;
  }
}


