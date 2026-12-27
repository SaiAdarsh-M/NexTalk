#define CROW_ENFORCE_WS_SPEC
#include "crow.h"
#include "src/security/Auth.h"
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
    sockets.erase(it);
    if (!online(user)) presence(user,"offline");
  }
  void prune() {
    vector<Socket*> dead;
    for (auto& [socket,s] : sockets) if (!live(s)) dead.push_back(socket);
    for (auto* socket : dead) { disconnect(*socket); socket->close("Session ended",1008); }
  }
  void add(Socket& socket, const auth::Session& session) {
    prune();
    if (!live(session)) { socket.close("Session ended",1008); return; }
    bool wasOnline = online(session.user);
    sockets.emplace(&socket,session);
    unordered_set<string> users;
    for (auto& [conn,s] : sockets) if (live(s)) users.insert(s.user);
    crow::json::wvalue::list list;
    for (const auto& name : users) list.emplace_back(name);
    crow::json::wvalue msg; msg["type"]="online_list"; msg["users"]=std::move(list);
    socket.send_text(msg.dump());
    if (!wasOnline) presence(session.user,"online");
  }
  optional<string> actor(Socket& socket) {
    auto it = sockets.find(&socket);
    if (it == sockets.end() || !live(it->second)) {
      disconnect(socket); socket.close("Session ended",1008); return nullopt;
    }
    return it->second.user;
  }
  bool send(const string& user, const crow::json::wvalue& msg) {
    bool sent = false;
    for (auto& [socket,s] : sockets) if (s.user == user && live(s)) {
      socket->send_text(msg.dump()); sent = true;
    }
    return sent;
  }
};

crow::json::wvalue message(const string& id, const string& sender, const string& receiver,
                           const string& text, const string& status, const string& time) {
  crow::json::wvalue msg;
  msg["type"]="message"; msg["id"]=id; msg["sender"]=sender; msg["receiver"]=receiver;
  msg["text"]=text; msg["status"]=status; msg["time"]=time; return msg;
}
string timestamp() {
  time_t now = time(nullptr);
  tm utc{};
  gmtime_r(&now,&utc);
  char buffer[32]; strftime(buffer,sizeof buffer,"%Y-%m-%dT%H:%M:%SZ",&utc);
  return buffer;
}
}

int main() {
  try {
    umask(0077);
    const auto cfg = config();
    Database db(env("DB_PATH","chat.db"));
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
    auto sendMessage = [&](const string& actor, const string& receiver, const string& text) {
      string id = auth::randomHex();
      if (!db.insertMessage(id,actor,receiver,text)) throw BadRequest("Invalid recipient or message");
      auto msg = message(id,actor,receiver,text,"sent",timestamp());
      sockets.send(actor,msg);
      if (sockets.online(receiver)) {
        db.markDelivered(id,actor);
        msg["status"] = "delivered";
        sockets.send(receiver,msg); sockets.send(actor,msg);
      }
      return id;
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
      string user=field(body,"username",64), password=field(body,"password",1024);
      if (!auth::validNewUsername(user) || !auth::validPassword(password,true))
        return error(400,"Use a 1-64 character username (letters, digits, _, ., -) and a password of at least 12 characters");
      if (!db.registerUser(user,password)) { auditEvent(db,"registration","denied"); return error(409,"Username unavailable"); }
      auditEvent(db,"registration","succeeded",user);
      crow::json::wvalue notice; notice["type"]="new_user"; notice["user"]=user; sockets.broadcast(notice);
      return crow::response(201,"Registered");
    }));
    CROW_ROUTE(app,"/login").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      if (!limiter.allow("login:"+req.remote_ip_address,20)) { auditEvent(db,"login","rate_limited"); return error(429,"Try again later"); }
      auto body = parse(req.body);
      string user=field(body,"username"), password=field(body,"password",1024);
      if (!limiter.allow("login-user:"+user,8)) { auditEvent(db,"login","rate_limited"); return error(429,"Try again later"); }
      if (!db.validateUser(user,password)) { auditEvent(db,"login","denied"); return error(401,"Invalid credentials"); }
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
      return userResponse(s.user);
    }));
    CROW_ROUTE(app,"/logout").methods(crow::HTTPMethod::Post)(safe([&](const crow::request& req) {
      auto s = sessionFor(req);
      if (s) { sessions.revoke(s->key); auditEvent(db,"logout","succeeded",s->user); }
      sockets.prune();
      crow::response res(204); res.set_header("Set-Cookie",sessionCookie(cfg,"",true)); return res;
    }));
    CROW_ROUTE(app,"/changePassword").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        if (!limiter.allow("password:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        string oldPass=field(body,"oldPassword",1024), newPass=field(body,"newPassword",1024);
        if (!auth::validPassword(newPass,true)) return error(400,"Use at least 12 characters");
        if (!db.validateUser(s.user,oldPass)) { auditEvent(db,"password_change","denied",s.user); return error(403,"Wrong current password"); }
        if (!db.updatePassword(s.user,newPass)) return error(500,"Password update failed");
        sessions.revokeUser(s.user); sockets.prune();
        auditEvent(db,"password_change","succeeded",s.user);
        crow::response res(204); res.set_header("Set-Cookie",sessionCookie(cfg,"",true)); return res;
      }));
    CROW_ROUTE(app,"/deleteAccount").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        if (!limiter.allow("delete:"+s.user,5)) return error(429,"Try again later");
        auto body=parse(req.body);
        if (!db.validateUser(s.user,field(body,"password",1024))) { auditEvent(db,"account_delete","denied",s.user); return error(403,"Wrong current password"); }
        db.deleteAccount(s.user); sessions.revokeUser(s.user); sockets.prune();
        auditEvent(db,"account_delete","succeeded",s.user);
        crow::json::wvalue notice; notice["type"]="user_deleted"; notice["username"]=s.user; sockets.broadcast(notice);
        crow::response res(204); res.set_header("Set-Cookie",sessionCookie(cfg,"",true)); return res;
      }));

    CROW_ROUTE(app,"/users")(protectedRoute([&](const crow::request&, const auth::Session&) {
      crow::json::wvalue::list list;
      for (const auto& user : db.getUsers()) list.emplace_back(user);
      return crow::response(crow::json::wvalue(std::move(list)));
    }));
    CROW_ROUTE(app,"/messages")(protectedRoute([&](const crow::request&, const auth::Session& s) {
      crow::json::wvalue::list list;
      for (const auto& row : db.getMessages(s.user)) {
        crow::json::wvalue obj;
        obj["id"]=row[0]; obj["sender"]=row[1]; obj["receiver"]=row[2]; obj["text"]=row[3];
        obj["time"]=row[4]; obj["status"]=row[5];
        list.emplace_back(std::move(obj));
      }
      return crow::response(crow::json::wvalue(std::move(list)));
    }));
    CROW_ROUTE(app,"/send").methods(crow::HTTPMethod::Post)(protectedRoute(
      [&](const crow::request& req, const auth::Session& s) {
        if (!limiter.allow("send:"+s.user,120)) return error(429,"Try again later");
        auto body=parse(req.body);
        auto id=sendMessage(s.user,field(body,"receiver"),field(body,"text",4096));
        crow::json::wvalue result; result["id"]=id; return crow::response(201,result);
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

    CROW_WEBSOCKET_ROUTE(app,"/ws").max_payload(16384)
      .onaccept([&](const crow::request& req, optional<crow::response>& rejection, void** userdata) {
        // Upgrade may bypass HTTP middleware: independently check origin and session.
        if (req.get_header_value("Origin") != cfg.origin) { auditEvent(db,"websocket_upgrade","denied"); rejection=error(403,"Origin not allowed"); return; }
        auto s=sessionFor(req);
        if (!s) { auditEvent(db,"websocket_upgrade","denied"); rejection=error(401,"Authentication required"); return; }
        if (!sockets.accepts(s->user)) { auditEvent(db,"websocket_upgrade","rate_limited",s->user); rejection=error(429,"Connection limit reached"); return; }
        *userdata=new auth::Session(*s);
      })
      .onopen([&](Socket& socket) {
        unique_ptr<auth::Session> s(static_cast<auth::Session*>(socket.userdata()));
        socket.userdata(nullptr);
        if (!s) { socket.close("Authentication required",1008); return; }
        sockets.add(socket,*s);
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
            sendMessage(*actor,field(body,"receiver"),field(body,"text",4096));
          } else if (type=="typing") {
            auto peer=field(body,"receiver"); if (!db.userExists(peer) || peer==*actor) return;
            crow::json::wvalue msg; msg["type"]="typing"; msg["sender"]=*actor; msg["receiver"]=peer;
            sockets.send(peer,msg);
          } else if (type=="seen") {
            auto id=field(body,"id",128); auto peer=db.messagePeer(id,*actor);
            if (peer && db.markSeen(id,*actor)) {
              crow::json::wvalue msg; msg["type"]="seen"; msg["id"]=id;
              sockets.send(*peer,msg); sockets.send(*actor,msg);
            }
          } else if (type=="seen_all") {
            auto peer=field(body,"receiver");
            if (!db.userExists(peer)) return;
            db.markAllSeen(*actor,peer);
            crow::json::wvalue msg; msg["type"]="seen_all"; msg["sender"]=*actor; msg["receiver"]=peer;
            sockets.send(peer,msg); sockets.send(*actor,msg);
          } else if (type=="delete_for_me") {
            auto id=field(body,"id",128);
            if (!db.deleteForMe(id,*actor)) throw BadRequest("Message unavailable");
            crow::json::wvalue msg; msg["type"]="delete_for_me"; msg["id"]=id; msg["user"]=*actor;
            sockets.send(*actor,msg);
          } else if (type=="delete_for_everyone") {
            auto id=field(body,"id",128); auto peer=db.messagePeer(id,*actor);
            if (!peer || !db.deleteForEveryone(id,*actor)) throw BadRequest("Message unavailable");
            crow::json::wvalue msg; msg["type"]="delete"; msg["id"]=id;
            sockets.send(*actor,msg); sockets.send(*peer,msg);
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
