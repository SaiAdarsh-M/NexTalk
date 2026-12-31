#pragma once

#include <sqlite3.h>
#include <string>
#include <vector>
#include <utility>
#include <optional>
#include <cstdint>

class Database {
  sqlite3* db = nullptr;
  std::string dummyHash;
  unsigned auditWrites = 0;
  void pruneAudit();
  void exec(const char* sql);
  void migrate();
public:
  explicit Database(const std::string& path = "chat.db");
  ~Database();
  Database(const Database&) = delete;
  Database& operator=(const Database&) = delete;

  // Security events only; callers pass stable labels and verified actors.
  // Never pass a raw request body, credential, session token or private message.
  void audit(const std::string& event, const std::string& outcome,
             const std::string& verifiedActor = "");
  bool healthy();
  enum class RegistrationResult { Created, InvalidInput, UsernameUnavailable, EmailUnavailable };
  RegistrationResult tryRegisterUser(const std::string& user, const std::string& password, const std::string& email = "");
  bool registerUser(const std::string& user, const std::string& password, const std::string& email = "");
  // Match the exact normalized address, not the mailbox's provider-specific aliases.
  bool verifiedEmailInUse(const std::string& email);
  bool validateUser(const std::string& user, const std::string& password, bool allowPending = false);
  bool emailVerified(const std::string& user);
  bool emailPendingRequired(const std::string& user);
  bool setEmailVerification(const std::string& user,const std::string& email,const std::string& digest);
  // Returns the verified account name for contact-list notification.
  std::optional<std::string> verifyEmail(const std::string& digest);
  struct RecoveryEmail { std::string address; bool verified; };
  // Internal server use only; never serialize the stored address in a public response.
  std::optional<RecoveryEmail> recoveryEmail(const std::string& user);
  bool issueEmailReset(const std::string& user,const std::string& email,const std::string& digest);
  std::optional<std::string> consumeEmailReset(const std::string& digest,const std::string& password);
  bool userExists(const std::string& user);
  struct AccountSecurity { bool hasRecovery=false; std::string mfaCipher; std::int64_t lastStep=-1; };
  AccountSecurity accountSecurity(const std::string& user);
  bool anyMfa();
  bool setRecovery(const std::string& user, const std::string& digest);
  bool resetWithRecovery(const std::string& user, const std::string& digest, const std::string& password);
  bool enableMfa(const std::string& user, const std::string& cipher, std::int64_t step);
  bool consumeMfa(const std::string& user, std::int64_t step);
  bool disableMfa(const std::string& user);
  bool updatePassword(const std::string& user, const std::string& password);
  void deleteAccount(const std::string& user);
  std::vector<std::string> getUsers();

  // The actor is always supplied by the server's authenticated session.
  bool insertMessage(const std::string& id, const std::string& sender,
                     const std::string& receiver, const std::string& content, const std::string& replyTo = "");
  bool editMessage(const std::string& id, const std::string& actor, const std::string& content);
  std::optional<std::vector<std::string>> visibleMessage(const std::string& actor, const std::string& id);
  std::vector<std::vector<std::string>> getMessages(const std::string& actor);
  struct MessagePage {
    std::vector<std::vector<std::string>> rows;
    bool hasMore = false;
  };
  static constexpr int HistoryPageSize = 50;
  // Cursor refers to the oldest row of the previous page, even if later hidden.
  MessagePage getMessagePage(const std::string& actor, const std::string& peer,
      const std::string& beforeTime = "", const std::string& beforeId = "", int limit = HistoryPageSize);
  int unreadCount(const std::string& actor, const std::string& peer);
  bool markPageDelivered(const std::string& id, const std::string& recipient);

  std::optional<std::string> messagePeer(const std::string& id, const std::string& actor);
  bool markSeen(const std::string& id, const std::string& actor);
  void markAllSeen(const std::string& actor, const std::string& peer);
  void markDelivered(const std::string& id, const std::string& actor);
  // For a newly connected recipient, return pending message IDs and senders.
  std::vector<std::pair<std::string,std::string>> markPendingDelivered(const std::string& recipient);
  bool deleteForMe(const std::string& id, const std::string& actor);
  bool deleteForEveryone(const std::string& id, const std::string& actor);
  void setActiveChat(const std::string& actor, const std::string& peer);
};


