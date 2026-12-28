#pragma once
#include "Auth.h"
#include "crow.h"
#include <curl/curl.h>
#include <cctype>
#include <memory>
#include <cstring>
#include <condition_variable>
#include <mutex>
#include <deque>
#include <thread>
#include <iostream>
#include <functional>

namespace auth {
inline bool validEmail(const std::string& email) {
  if(email.size()>254 || email.size()<5 || email.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-@")!=std::string::npos) return false;
  auto at=email.find('@'); if(at==std::string::npos || at==0 || at>64 || email.find('@',at+1)!=std::string::npos) return false;
  auto dot=email.find('.',at+1); return dot!=std::string::npos && dot>at+1 && dot+1<email.size() && email.find("..") == std::string::npos;
}
inline std::string normalizeEmail(std::string email){ for(auto& c:email)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));return email; }
// Group Gmail dotted and plus aliases for abuse limits only, without changing
// registered-address matching or the actual destination.
inline std::string recoveryRateAddress(const std::string& email) {
  auto at=email.find('@');
  if(at==std::string::npos)return email;
  auto domain=email.substr(at+1);
  if(domain!="gmail.com" && domain!="googlemail.com")return email;
  auto local=email.substr(0,at);
  local=local.substr(0,local.find('+'));
  std::string canonical;
  for(char c:local)if(c!='.')canonical+=c;
  return canonical+"@gmail.com";
}
enum class MailKind { Verify, Reset, Unverified, NoMatch };
enum class MailResult { Sent, Failed, Unknown };
class GmailSender {
  std::string sender,id,secret,refresh,access;
  Clock::time_point expiry{};
  bool enabled=false;
  struct CurlFree {void operator()(CURL* c) const {curl_easy_cleanup(c);}};
  struct ListFree {void operator()(curl_slist* h) const {curl_slist_free_all(h);}};
  static size_t receive(char* p,size_t size,size_t count,void* ctx) {
    auto* out=static_cast<std::string*>(ctx);auto len=size*count;
    if(len>65536 || out->size()>65536-len)return 0;
    out->append(p,len);return len;
  }
  static std::string encode(CURL* handle,const std::string& s) {
    auto* raw=curl_easy_escape(handle,s.data(),static_cast<int>(s.size()));
    if(!raw)throw std::runtime_error("Mail encoding failed");
    std::string result(raw);curl_free(raw);return result;
  }
  static std::pair<long,std::string> post(const char* url,const std::string& body,const std::string& type,const std::string& auth="") {
    std::unique_ptr<CURL,CurlFree> curl(curl_easy_init());if(!curl)throw std::runtime_error("Mail transport unavailable");
    auto* list=curl_slist_append(nullptr,("Content-Type: "+type).c_str());if(!list)throw std::runtime_error("Mail transport unavailable");
    if(!auth.empty()) {auto* h=curl_slist_append(list,("Authorization: Bearer "+auth).c_str());if(!h){curl_slist_free_all(list);throw std::runtime_error("Mail transport unavailable");}list=h;}
    std::unique_ptr<curl_slist,ListFree> headers(list);
    std::string response; long status=0;
    curl_easy_setopt(curl.get(),CURLOPT_URL,url);curl_easy_setopt(curl.get(),CURLOPT_HTTPHEADER,headers.get());
    curl_easy_setopt(curl.get(),CURLOPT_POST,1L);curl_easy_setopt(curl.get(),CURLOPT_POSTFIELDS,body.data());curl_easy_setopt(curl.get(),CURLOPT_POSTFIELDSIZE,static_cast<long>(body.size()));
    curl_easy_setopt(curl.get(),CURLOPT_CONNECTTIMEOUT_MS,3000L);curl_easy_setopt(curl.get(),CURLOPT_TIMEOUT_MS,8000L);
    curl_easy_setopt(curl.get(),CURLOPT_NOSIGNAL,1L);curl_easy_setopt(curl.get(),CURLOPT_FOLLOWLOCATION,0L);
    curl_easy_setopt(curl.get(),CURLOPT_SSL_VERIFYPEER,1L);curl_easy_setopt(curl.get(),CURLOPT_SSL_VERIFYHOST,2L);
    curl_easy_setopt(curl.get(),CURLOPT_WRITEFUNCTION,receive);curl_easy_setopt(curl.get(),CURLOPT_WRITEDATA,&response);
    if(curl_easy_perform(curl.get())!=CURLE_OK)return {0,{}};
    curl_easy_getinfo(curl.get(),CURLINFO_RESPONSE_CODE,&status);return {status,std::move(response)};
  }
  bool refreshAccess() {
    if(!access.empty() && expiry>Clock::now())return true;
    std::unique_ptr<CURL,CurlFree> curl(curl_easy_init());if(!curl)return false;
    auto form="grant_type=refresh_token&client_id="+encode(curl.get(),id)+"&client_secret="+encode(curl.get(),secret)+"&refresh_token="+encode(curl.get(),refresh);
    auto [status,response]=post("https://oauth2.googleapis.com/token",form,"application/x-www-form-urlencoded");
    if(status!=200)return false;
    auto json=crow::json::load(response);if(!json || !json.has("access_token") || !json.has("expires_in"))return false;
    access=json["access_token"].s();auto seconds=json["expires_in"].i();
    if(access.empty() || access.find_first_of("\r\n")!=std::string::npos)return false;
    expiry=Clock::now()+std::chrono::seconds(seconds>60?seconds-60:0);return true;
  }
public:
  GmailSender(std::string from,std::string clientId,std::string clientSecret,std::string refreshToken):sender(std::move(from)),id(std::move(clientId)),secret(std::move(clientSecret)),refresh(std::move(refreshToken)) {
    if(sender.empty() && id.empty() && secret.empty() && refresh.empty())return;
    if(!validEmail(sender)||id.empty()||secret.empty()||refresh.empty())throw std::runtime_error("Incomplete Gmail sender configuration");
    if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)throw std::runtime_error("Mail transport initialization failed");
    enabled=true;
  }
  ~GmailSender(){if(enabled)curl_global_cleanup();}
  GmailSender(const GmailSender&)=delete;
  bool available()const{return enabled;}
  MailResult send(const std::string& to,const std::string& link,MailKind kind) noexcept {
    try {
      if(!enabled || !validEmail(to) || !refreshAccess())return MailResult::Failed;
      std::string subject, message;
      switch(kind) {
        case MailKind::Verify:
          subject="Verify your NexTalk email";
          message="Open the following NexTalk link to verify your email:\r\n"+link;
          break;
        case MailKind::Reset:
          subject="Reset your NexTalk password";
          message="Open the following NexTalk link to reset your password:\r\n"+link;
          break;
        case MailKind::Unverified:
          subject="NexTalk account recovery";
          message="The email on this account has not been verified. Password reset by email is unavailable until it is verified. If you know your password, use Resend verification on NexTalk. Otherwise use your saved recovery code.";
          break;
        case MailKind::NoMatch:
          subject="NexTalk account recovery";
          message="We could not match the username and email address supplied for recovery. Check your registration details. If you have no registered email, use your saved recovery code.";
          break;
      }
      if(kind==MailKind::Verify || kind==MailKind::Reset)
        message+="\r\n\r\nThis link expires shortly and can be used once.";
      auto raw="From: NexTalk <"+sender+">\r\nTo: "+to+"\r\nSubject: "+subject+
        "\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n"+message+"\r\n\r\nIf you did not request this, ignore this email.\r\n";
      auto variant=sodium_base64_VARIANT_URLSAFE_NO_PADDING;std::string encoded(sodium_base64_encoded_len(raw.size(),variant),'\0');
      sodium_bin2base64(encoded.data(),encoded.size(),reinterpret_cast<const unsigned char*>(raw.data()),raw.size(),variant);encoded.resize(std::strlen(encoded.c_str()));
      crow::json::wvalue json;json["raw"]=encoded;
      auto [status,response]=post("https://gmail.googleapis.com/gmail/v1/users/me/messages/send",json.dump(),"application/json",access);
      if(status==401){access.clear();expiry={};}
      if(status==0)return MailResult::Unknown; // request may have reached Gmail before timeout
      return status>=200 && status<300?MailResult::Sent:MailResult::Failed;
    } catch(...) {return MailResult::Unknown;}
  }
};
// The web worker never waits on Gmail network I/O. Queue only bounded, already
// validated mail jobs; no database connection or session state enters this thread.
class MailQueue {
  using Send = std::function<MailResult(const std::string&,const std::string&,MailKind)>;
  bool enabled;
  Send send;
  struct Job {std::string email,link,receiptDigest;MailKind kind;};
  struct Receipt {std::string status; Clock::time_point expires;};
  std::deque<Job> jobs;
  std::unordered_map<std::string,Receipt> receipts;
  std::mutex mutex;
  std::condition_variable changed;
  std::thread worker;
  bool stopping=false;
  void prune() {
    auto now=Clock::now();
    for(auto it=receipts.begin();it!=receipts.end();) {
      if(it->second.expires<=now)it=receipts.erase(it);else ++it;
    }
  }
public:
  explicit MailQueue(GmailSender& s):MailQueue(s.available(),[&s](const auto& email,const auto& link,MailKind kind){return s.send(email,link,kind);}) {}
  // Dependency injection also permits delivery-status regression tests with no Gmail credentials.
  MailQueue(bool available, Send transport):enabled(available),send(std::move(transport)) {
    if(!enabled)return;
    worker=std::thread([this]{
      for(;;){
        Job job;
        {std::unique_lock<std::mutex> lock(mutex);changed.wait(lock,[&]{return stopping||!jobs.empty();});
         if(stopping)return;
         job=std::move(jobs.front());jobs.pop_front();}
        MailResult result=MailResult::Unknown;
        try {result=send(job.email,job.link,job.kind);}catch(...){}
        if(result==MailResult::Failed)std::cerr<<"Account email delivery failed\n";
        if(result==MailResult::Unknown)std::cerr<<"Account email delivery unconfirmed\n";
        {std::lock_guard<std::mutex> lock(mutex);
         auto it=receipts.find(job.receiptDigest);
         if(it!=receipts.end())it->second.status=result==MailResult::Sent?"sent":result==MailResult::Failed?"failed":"unknown";}
      }
    });
  }
  ~MailQueue(){ {std::lock_guard<std::mutex> lock(mutex);stopping=true;}changed.notify_all();if(worker.joinable())worker.join(); }
  // Opaque receipt only exposes queue status, not identity, address, or auth token.
  std::optional<std::string> enqueue(std::string email,std::string link,MailKind kind) {
    std::lock_guard<std::mutex> lock(mutex);
    prune();
    if(!enabled||jobs.size()>=32||receipts.size()>=1024)return std::nullopt;
    auto receipt=randomHex(),digest=tokenDigest(receipt);
    if(!receipts.emplace(digest,Receipt{"queued",Clock::now()+std::chrono::minutes(10)}).second)return std::nullopt;
    jobs.push_back({std::move(email),std::move(link),digest,kind});
    changed.notify_one();return receipt;
  }
  std::optional<std::string> status(const std::string& receipt) {
    if(!validToken(receipt))return std::nullopt;
    std::lock_guard<std::mutex> lock(mutex);
    prune();
    auto it=receipts.find(tokenDigest(receipt));
    return it==receipts.end()?std::nullopt:std::optional<std::string>(it->second.status);
  }
};
} // namespace auth
