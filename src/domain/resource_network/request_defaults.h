#pragma once
#include "domain/resource_network/referrer.h"
#include "domain/resource_network/cookie_scope.h"
#include <algorithm>
#include <utility>
#include <vector>

namespace ruyijs::domain::resource_network {
using RequestHeaders=std::vector<std::pair<std::string,std::string>>;
struct RequestDefaults {
  std::string source,target,userAgent,referrer,policy,initiator,mode,method;
  std::vector<std::string> languages;
  bool navigation=false,cors=false;
  // URLs of the hops that redirected to `target`, oldest first (Firefox
  // LoadInfo RedirectChain); Sec-Fetch-Site checks every one of them.
  std::vector<std::string> redirectChain;
  // The top-level document URL and whether the request includes credentials:
  // Firefox's Storage Access Headers (nsHttpChannel::AddStorageAccessHeadersToRequest)
  // send "Sec-Fetch-Storage-Access: none" on a credentialed secure request that
  // is third-party to the top-level site (trace 20261021-160155: the captcha
  // iframe and its scripts carry it; same-origin XHR and beacons do not).
  std::string topLevel;
  bool credentialed=false;
  // An XHR sent while handling user input is UrgentStart: urgency 1 with the
  // XHR adjustment, "u=0" on the wire (trace 20261021-160155 /captcha/check).
  bool urgent=false;
  // A navigation the user activated: Sec-Fetch-User "?1" (Fetch Metadata).
  bool userActivated=false;
  // HttpOptions priority and destination.
  std::string priority,destination;
};
// Firefox's Priority field by destination and requested priority (measured on
// Firefox 160): a default urgency of 3 is left out.
inline std::string RequestPriority(const RequestDefaults& d) {
  const bool high=d.priority=="high",low=d.priority=="low";
  if(d.navigation)return "u=0, i";
  if(!d.destination.empty())return "u=4";
  if(d.initiator=="beacon")return "u=6";
  if(d.initiator=="link")return "u=2";
  if(d.initiator=="img")return high?"i":low?"u=6, i":"u=5, i";
  if(d.initiator=="iframe")return "u=4";
  if(d.initiator=="fetch")return high?"":low?"u=5":"u=4";
  if(d.initiator=="script")return high?"u=2":low?"u=4":"";
  if(d.initiator=="xmlhttprequest"&&d.urgent)return "u=0";
  return {};
}
inline void DefaultHeader(RequestHeaders& headers,const std::string& name,const std::string& value) {
  if(value.empty())return;
  for(const auto& h:headers)if(lower_header_name(h.first)==lower_header_name(name))return;
  headers.emplace_back(name,value);
}
inline std::string RequestSite(const std::string& from,const std::string& target) {
  CookieURL source(from),url(target);
  if(source.protocol()!="http:"&&source.protocol()!="https:")return "none";
  if(source.origin()==url.origin())return "same-origin";
  return CookieSite(source)==CookieSite(url)?"same-site":"cross-site";
}
// nsMixedContentBlocker::IsPotentiallyTrustworthyLoopbackHost: localhost,
// *.localhost, 127.0.0.0/8 and [::1].
inline bool LoopbackHost(const std::string& host) {
  if(host=="localhost"||host=="[::1]")return true;
  if(host.size()>10&&host.compare(host.size()-10,10,".localhost")==0)return true;
  if(host.compare(0,4,"127.")!=0)return false;
  int parts=2;  // "127" and the part after it
  for(size_t i=4;i<host.size();++i){
    if(host[i]=='.'){++parts;continue;}
    if(host[i]<'0'||host[i]>'9')return false;
  }
  return parts==4;
}
inline std::string BaseDomain(const CookieURL& url) {
  const std::string site=CookieSite(url);
  return site.substr(std::min(site.size(),url.protocol().size()));
}
// Firefox dom/security/SecFetch.cpp AddSecFetchSite: same-origin needs the
// initiator and every redirect hop same-origin with the final URL; same-site
// needs one base domain throughout, an https (or loopback) initiator and https
// redirect hops. A browser-initiated request is "none" whatever it redirected through.
inline std::string FetchSite(const std::string& from,const std::string& target,
                             const std::vector<std::string>& chain) {
  CookieURL source(from),url(target);
  if(source.protocol()!="http:"&&source.protocol()!="https:")return "none";
  bool sameOrigin=source.origin()==url.origin();
  for(const auto& hop:chain)sameOrigin=sameOrigin&&CookieURL(hop).origin()==url.origin();
  if(sameOrigin)return "same-origin";
  const std::string domain=BaseDomain(url);
  bool sameSite=BaseDomain(source)==domain&&
      (source.protocol()=="https:"||LoopbackHost(BaseDomain(source)));
  for(const auto& hop:chain) {
    const CookieURL entry(hop);
    sameSite=sameSite&&BaseDomain(entry)==domain&&entry.protocol()=="https:";
  }
  return sameSite?"same-site":"cross-site";
}
inline std::string DefaultReferrer(const RequestDefaults& d) {
  std::string policy=d.policy;
  // Firefox's default ETP setting ignores relaxing policies on cross-site
  // subresources (network.http.referer.disallowCrossSiteRelaxingDefault).
  if(!d.navigation&&RequestSite(d.source,d.target)=="cross-site"&&
      (policy=="unsafe-url"||policy=="no-referrer-when-downgrade"||policy=="origin-when-cross-origin"))
    policy="strict-origin-when-cross-origin";
  return RequestReferrer(d.referrer,d.target,policy);
}
inline void AddRequestDefaults(const RequestDefaults& d,RequestHeaders& headers) {
  DefaultHeader(headers,"User-Agent",d.userAgent);
  std::string language;
  for(size_t i=0;i<d.languages.size()&&i<10;++i) {
    if(d.languages[i].empty()||!valid_header_value(d.languages[i]))continue;
    if(!language.empty())language+=',';
    language+=d.languages[i];
    if(i)language+=";q=0."+std::to_string(10-i);
  }
  DefaultHeader(headers,"Accept-Language",language);
  std::string destination="empty",mode=d.mode.empty()?"cors":d.mode,accept="*/*";
  if(d.navigation||d.initiator=="iframe") {
    destination=d.initiator=="iframe"?"iframe":"document";mode="navigate";
    accept="text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
    DefaultHeader(headers,"Upgrade-Insecure-Requests","1");
  } else if(d.initiator=="script") {destination="script";mode=d.cors?"cors":"no-cors";}
  else if(d.initiator=="link") {destination="style";mode=d.cors?"cors":"no-cors";accept="text/css,*/*;q=0.1";}
  else if(d.initiator=="img") {
    destination="image";mode=d.cors?"cors":"no-cors";
    accept="image/avif,image/jxl,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5";
  } else if(d.initiator=="beacon")mode=d.cors?"cors":"no-cors";
  else if(!d.destination.empty()) {destination=d.destination;mode=destination=="script"?"no-cors":"same-origin";}
  DefaultHeader(headers,"Accept",accept);
  // These fields are part of Firefox's wire profile.  HTTP/2 and HTTP/3
  // remove connection-specific fields at their protocol boundary.
  DefaultHeader(headers,"Accept-Encoding","gzip, deflate, br, zstd");
  DefaultHeader(headers,"Connection","keep-alive");
  DefaultHeader(headers,"Priority",RequestPriority(d));
  DefaultHeader(headers,"Referer",DefaultReferrer(d));
  CookieURL url(d.target);
  // Firefox emits Fetch Metadata only to potentially trustworthy origins.
  if(CookieSecure(url)) {
    DefaultHeader(headers,"Sec-Fetch-Dest",destination);
    DefaultHeader(headers,"Sec-Fetch-Mode",mode);
    DefaultHeader(headers,"Sec-Fetch-Site",FetchSite(d.source,d.target,d.redirectChain));
    if(d.navigation&&d.userActivated)DefaultHeader(headers,"Sec-Fetch-User","?1");
    if(d.credentialed&&!d.navigation&&d.initiator!="beacon"&&!d.topLevel.empty()) {
      CookieURL top(d.topLevel);
      if((top.protocol()=="http:"||top.protocol()=="https:")&&CookieSite(top)!=CookieSite(url))
        DefaultHeader(headers,"Sec-Fetch-Storage-Access","none");
    }
  }
}
}
