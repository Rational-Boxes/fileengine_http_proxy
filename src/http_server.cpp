// Copyright (C) 2026 James Hickman
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

#include <atomic>
#include "monitor_metrics.h"
#include "http_server.h"
#include "utils.h"
#include "jwt.h"
#include "tenant_state_policy.h"
#include "role_forward.h"
#include "device_cookie.h"
#include "tenant_role_policy.h"
#include "token_roles.h"
#include "http_client.h"
#include "client_ip.h"
#include "cors.h"
#include "assertion_verify.h"
#include "replay_guard.h"
#include "integration_status.h"
#include "service_claims.h"
#include "sso_handoff.h"
#include "user_revocation.h"
#include "ticket_claims.h"
#include "service_key_policy.h"
#include "range_response.h"
#include "upload_body.h"
#include <Poco/DateTimeFormatter.h>
#include <Poco/DateTimeFormat.h>
#include <Poco/Timestamp.h>
#include "archive_selection.h"
#include "zip_stream.h"

#include <Poco/Net/HTTPRequestHandler.h>
#include <Poco/Net/HTTPRequestHandlerFactory.h>
#include <Poco/Net/HTTPServerRequest.h>
#include <Poco/Net/HTTPServerRequestImpl.h>
#include <Poco/Net/HTTPServerResponse.h>
#include <Poco/Net/HTTPServerParams.h>
#include <Poco/Net/HTMLForm.h>
#include <Poco/Net/ServerSocket.h>
#include <Poco/Base64Decoder.h>
#include <Poco/StreamCopier.h>
#include <Poco/JSON/Parser.h>
#include <Poco/JSON/Object.h>
#include <Poco/JSON/Array.h>
#include <Poco/Dynamic/Var.h>
#include <Poco/URI.h>
#include <Poco/SHA2Engine.h>
#include <Poco/String.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <mutex>
#include <set>
#include <cstdio>
#include <fstream>
#include <istream>
#include <map>
#include <ostream>
#include <sstream>
#include <vector>

namespace httpbridge {

using Poco::Net::HTTPRequestHandler;
using Poco::Net::HTTPRequestHandlerFactory;
using Poco::Net::HTTPServerRequest;
using Poco::Net::HTTPServerResponse;
using Poco::Net::HTTPResponse;

namespace {

std::string jsonEscape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    o += buf;
                } else {
                    o += c;
                }
        }
    }
    return o;
}

std::string jsonArray(const std::vector<std::string>& v) {
    std::string o = "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) o += ",";
        o += "\"" + jsonEscape(v[i]) + "\"";
    }
    o += "]";
    return o;
}

// base64url without padding (RFC 4648 §5) — the encoding PKCE and JWT use.
std::string base64UrlEncode(const unsigned char* data, size_t len) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((len + 2) / 3 * 4);
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = data[i] << 16;
        int n = 1;
        if (i + 1 < len) { v |= data[i + 1] << 8; n = 2; }
        if (i + 2 < len) { v |= data[i + 2]; n = 3; }
        out += tbl[(v >> 18) & 0x3f];
        out += tbl[(v >> 12) & 0x3f];
        if (n >= 2) out += tbl[(v >> 6) & 0x3f];
        if (n >= 3) out += tbl[v & 0x3f];
    }
    return out;
}

// A PKCE code verifier: 32 random bytes -> 43 base64url chars (all unreserved).
std::string randomCodeVerifier() {
    unsigned char buf[32] = {0};
    std::ifstream f("/dev/urandom", std::ios::binary);
    f.read(reinterpret_cast<char*>(buf), sizeof(buf));
    return base64UrlEncode(buf, sizeof(buf));
}

// PKCE S256 challenge = base64url(SHA-256(verifier)).
std::string pkceChallengeS256(const std::string& verifier) {
    Poco::SHA2Engine engine(Poco::SHA2Engine::SHA_256);
    engine.update(verifier);
    const Poco::DigestEngine::Digest& d = engine.digest();
    return base64UrlEncode(d.data(), d.size());
}

void sendJson(HTTPServerResponse& resp, HTTPResponse::HTTPStatus status, const std::string& body) {
    resp.setStatus(status);
    resp.setContentType("application/json");
    resp.setContentLength(static_cast<std::streamsize>(body.size()));
    std::ostream& os = resp.send();
    os << body;
}

void sendStatus(HTTPServerResponse& resp, HTTPResponse::HTTPStatus status) {
    resp.setStatus(status);
    resp.setContentLength(0);
    resp.send();
}

// The buffered-body cap for the request being handled on this thread (Poco
// runs one request per thread, start to finish). handleRequest sets it.
thread_local long t_body_cap = 0;

// Thrown by readBody when a body outgrows the cap; handleRequest answers 413.
struct BodyTooLarge : std::runtime_error {
    BodyTooLarge() : std::runtime_error("request body too large") {}
};

// Every buffered route reads its body through here, whole, into memory — so it
// COUNTS as it reads. The up-front check in handleRequest sees only a declared
// Content-Length; a `Transfer-Encoding: chunked` body declares none and used to
// be copied without limit (PROPOSAL_chunked_uploads.md §8.1).
std::string readBody(HTTPServerRequest& req) {
    std::string s;
    std::istream& in = req.stream();
    char buf[16384];
    while (in) {
        in.read(buf, sizeof buf);
        const std::streamsize n = in.gcount();
        if (n <= 0) break;
        s.append(buf, static_cast<size_t>(n));
        if (t_body_cap > 0 && static_cast<long>(s.size()) > t_body_cap) throw BodyTooLarge();
    }
    return s;
}

// Extract a top-level string field from a JSON body; "" if absent/not parseable.
std::string jsonField(const std::string& body, const std::string& key) {
    try {
        Poco::JSON::Parser p;
        auto obj = p.parse(body).extract<Poco::JSON::Object::Ptr>();
        if (obj && obj->has(key)) return obj->getValue<std::string>(key);
    } catch (...) {
    }
    return "";
}

int jsonFieldInt(const std::string& body, const std::string& key, int def) {
    try {
        Poco::JSON::Parser p;
        auto obj = p.parse(body).extract<Poco::JSON::Object::Ptr>();
        if (obj && obj->has(key)) return obj->getValue<int>(key);
    } catch (...) {
    }
    return def;
}

bool jsonFieldBool(const std::string& body, const std::string& key) {
    try {
        Poco::JSON::Parser p;
        auto obj = p.parse(body).extract<Poco::JSON::Object::Ptr>();
        if (obj && obj->has(key)) return obj->getValue<bool>(key);
    } catch (...) {
    }
    return false;
}

// Accept a single-letter alias (r/w/x/d/...) or an enum name (READ/WRITE/...).
fileengine_rpc::Permission coercePermission(const std::string& s) {
    static const std::map<std::string, fileengine_rpc::Permission> letters = {
        {"r", fileengine_rpc::READ}, {"w", fileengine_rpc::WRITE}, {"x", fileengine_rpc::EXECUTE},
        {"d", fileengine_rpc::DELETE}, {"l", fileengine_rpc::LIST_DELETED}, {"u", fileengine_rpc::UNDELETE},
        {"v", fileengine_rpc::VIEW_VERSIONS}, {"b", fileengine_rpc::RETRIEVE_BACK_VERSION},
        {"s", fileengine_rpc::RESTORE_TO_VERSION}, {"m", fileengine_rpc::MANAGE_ACL}, {"i", fileengine_rpc::ACL_INHERIT},
    };
    auto it = letters.find(s);
    if (it != letters.end()) return it->second;
    std::string upper = s;
    for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    fileengine_rpc::Permission p;
    if (fileengine_rpc::Permission_Parse(upper, &p)) return p;
    return fileengine_rpc::READ;
}

fileengine_rpc::AclEffect coerceEffect(const std::string& s) {
    return (s == "deny" || s == "DENY") ? fileengine_rpc::DENY : fileengine_rpc::ALLOW;
}

const char* fileTypeName(int t) {
    switch (t) {
        case fileengine_rpc::DIRECTORY: return "directory";
        case fileengine_rpc::SYMLINK:   return "symlink";
        default:                        return "file";
    }
}

// Parse "bytes=START-END" / "bytes=START-" Range header. end = -1 means open.
bool parseRange(const std::string& h, long& start, long& end) {
    if (h.compare(0, 6, "bytes=") != 0) return false;
    std::string r = h.substr(6);
    auto dash = r.find('-');
    if (dash == std::string::npos) return false;
    try {
        start = std::stol(r.substr(0, dash));
        std::string e = r.substr(dash + 1);
        end = e.empty() ? -1 : std::stol(e);
    } catch (...) {
        return false;
    }
    return start >= 0;
}

std::vector<std::string> pathSegments(const std::string& path) {
    std::vector<std::string> out;
    for (auto& s : webdav::splitString(path, '/')) {
        if (!s.empty()) out.push_back(s);
    }
    return out;
}

// Translate a gRPC core error string to the right HTTP status.
void mapError(HTTPServerResponse& resp, const std::string& err) {
    // The classification is pure and lives in utils, so it can be tested
    // directly — see webdav::httpStatusForCoreError and test_utils.cpp.
    const auto status =
        static_cast<HTTPResponse::HTTPStatus>(webdav::httpStatusForCoreError(err));
    sendJson(resp, status, std::string("{\"error\":\"") + jsonEscape(err) + "\"}");
}

// One handler instance per request (Poco contract). Holds shared, thread-safe
// dependencies by pointer.
class RequestHandler : public HTTPRequestHandler {
public:
    RequestHandler(Config cfg,
                   std::shared_ptr<webdav::GRPCClientWrapper> grpc,
                   std::shared_ptr<webdav::LDAPAuthenticator> ldap,
                   std::shared_ptr<TokenStore> tokens,
                   std::shared_ptr<OAuthProvider> oauth,
                   std::shared_ptr<OAuthStateStore> oauth_states,
                   std::shared_ptr<AuditPublisher> audit,
                   std::shared_ptr<SessionStore> sessions,
                   std::shared_ptr<TokenDenylist> denylist)
        : cfg_(std::move(cfg)), grpc_(std::move(grpc)), ldap_(std::move(ldap)), tokens_(std::move(tokens)),
          oauth_(std::move(oauth)), oauth_states_(std::move(oauth_states)), audit_(std::move(audit)),
          sessions_(std::move(sessions)), denylist_(std::move(denylist)) {}

    void handleRequest(HTTPServerRequest& req, HTTPServerResponse& resp) override {
        auto start = std::chrono::steady_clock::now();
        const std::string method = req.getMethod();
        const std::string& uri = req.getURI();
        std::string path = uri.substr(0, uri.find('?'));  // query stripped from logs

        // CORS scoped to the configured allow-list (never "*"); the request's Origin
        // is echoed back only on an exact match. Preflight is answered here.
        if (!cfg_.cors_origins.empty()) {
            const std::string allow = webdav::matchCorsOrigin(cfg_.cors_origins, req.get("Origin", ""));
            if (!allow.empty()) {
                resp.set("Access-Control-Allow-Origin", allow);
                resp.set("Vary", "Origin");
                resp.set("Access-Control-Allow-Headers", "Authorization, Content-Type, Range, X-Tenant");
                resp.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
            }
            // Preflight always terminates here; a disallowed Origin simply gets no
            // Access-Control-Allow-Origin, so the browser blocks the real request.
            if (method == "OPTIONS") {
                sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
                return accessLog(method, path, resp, start);
            }
        }

        // Reject over-large declared bodies up front (413).
        //
        // Two limits, because there are two kinds of route behind this guard.
        // The streaming upload never holds the body; every other handler copies
        // it whole into a std::string. One number for both meant the upload cap
        // had to be as small as the JSON cap could safely be.
        std::streamsize clen = req.getContentLength();
        const long body_cap = webdav::isStreamingUploadPath(method, path)
                                  ? cfg_.max_upload_bytes
                                  : cfg_.max_body_bytes;
        if (clen != Poco::Net::HTTPMessage::UNKNOWN_CONTENT_LENGTH &&
            body_cap > 0 && static_cast<long>(clen) > body_cap) {
            sendJson(resp, HTTPResponse::HTTP_REQUEST_ENTITY_TOO_LARGE, R"({"error":"request body too large"})");
            return accessLog(method, path, resp, start);
        }

        t_body_cap = cfg_.max_body_bytes;
        try {
            if (path == "/healthz") healthz(resp);
            else if (path == "/readyz") readyz(resp);
            else if (path.rfind("/v1/", 0) == 0) handleV1(req, resp, path);
            else sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        } catch (const BodyTooLarge&) {
            // Nothing has been sent yet: readBody runs before any response.
            if (!resp.sent()) {
                sendJson(resp, HTTPResponse::HTTP_REQUEST_ENTITY_TOO_LARGE, R"({"error":"request body too large"})");
            }
        }

        accessLog(method, path, resp, start);
    }

private:
    // Structured access log. Never logs the Authorization header, credentials,
    // tokens, or the query string.
    void accessLog(const std::string& method, const std::string& path,
                   HTTPServerResponse& resp, std::chrono::steady_clock::time_point start) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                      std::chrono::steady_clock::now() - start).count();
        webdav::infoLog(method + " " + path + " -> " +
                        std::to_string(static_cast<int>(resp.getStatus())) +
                        " (" + std::to_string(ms) + "ms)");
    }

    // Identity resolved for a request: who (LDAP), which tenant, and roles.
    struct AuthIdentity {
        std::string user;
        std::string tenant;
        std::vector<std::string> roles;
        // Set when authentication SUCCEEDED but the tenant does not admit. The
        // distinction matters for the status code: the credentials were fine, so
        // a 401 would make a browser or CLI re-prompt for a password that was
        // never the problem (§3.4c property 4).
        std::string tenantRefusalCode;
        std::string tenantRefusalReason;
        std::vector<std::string> amr;   // auth methods from the verified token (RFC 8176)
        std::string source_addr;        // resolved client IP, forwarded to the core for audit
        std::string session_jti;        // the session's jti — bound into tickets it mints
        std::string playback_mime;      // set only from a PLAYBACK ticket: the type to serve
        // Set only for a session minted from a generated key:secret credential
        // (issueServiceKeyToken): the key it came from and that key's secret
        // generation. Refresh re-checks both with ldap_manager.
        std::string service_key_id;
        std::string service_key_gen;
        // The verified bearer's claims, set only on the bearer path. Refresh needs
        // the old token's own tenant claim and iat for the revocation epoch.
        Poco::JSON::Object::Ptr bearer_claims;
    };

    // All /v1 routes are authenticated, then dispatched by resource + method.
    void handleV1(HTTPServerRequest& req, HTTPServerResponse& resp, const std::string& path) {
        std::string method = req.getMethod();

        // An explicit X-Tenant that is not a tenant name ([a-z0-9_] once
        // lower-cased, the console's tenant-id rule) is refused for every route,
        // before any credential is looked at: it is never passed through and
        // never silently swapped for the host's tenant.
        if (webdav::isMalformedTenantHeader(req.get("X-Tenant", ""))) return invalidTenant(resp);

        // Token endpoint: issue via Basic, revoke via Bearer. Handled before the
        // general authenticate() so issuing a token needs no existing token.
        if (path == "/v1/auth/token") {
            if (method == "POST")   return issueToken(req, resp);
            if (method == "DELETE") return revokeToken(req, resp);
            return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        }

        // Commercial-integration token exchange (RFC 7523; §14.2). Pre-auth: the
        // caller authenticates with a signed assertion, not a bearer token.
        if (path == "/v1/auth/exchange") {
            if (method == "POST") return authExchange(req, resp);
            return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        }

        // Deep-link SSO redeem (§5.5). Pre-auth: the caller presents a one-time
        // hand-off code (not a bearer token) and gets a fresh session in return.
        if (path == "/v1/auth/sso/redeem") {
            if (method == "POST") return ssoRedeem(req, resp);
            return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        }

        // Second-factor completion. Pre-auth: the caller holds only the short-lived
        // mfa_pending token from issueToken, not a full session, so it is handled
        // before the general authenticate().
        if (path == "/v1/auth/2fa") {
            if (method == "POST") return verifyMfa(req, resp);
            return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        }

        // Which identity providers this deployment actually has configured.
        //
        // Pre-auth by necessity: it is read by the LOGIN SCREEN, before anyone
        // has a token. It exposes nothing sensitive — the names of the sign-in
        // buttons a visitor is about to be shown, and no client ids, secrets or
        // endpoints.
        //
        // The SPA used to take this list from a build-time variable, which in a
        // prebuilt image cannot know what a given deployment configured: the
        // packaged SPA offered Google and GitHub to every deployment, and
        // clicking one that was not set up produced an error rather than a
        // missing button.
        if (path == "/v1/auth/providers" && method == "GET") {
            Poco::JSON::Array::Ptr arr = new Poco::JSON::Array();
            // oauth_ may be null when no IdP is configured at all — that is
            // the common case, and it must answer an empty list rather than
            // crash. (See the constructor: the registry is optional.)
            if (oauth_) for (const auto& n : oauth_->usableNames()) arr->add(n);
            Poco::JSON::Object::Ptr obj = new Poco::JSON::Object();
            obj->set("providers", arr);
            // The sign-in label too. It has to reach a PREBUILT SPA somehow,
            // and it cannot be a build-time variable for the same reason the
            // provider list could not: one image, many deployments. This
            // endpoint is already the pre-auth "what does this deployment look
            // like" call, so it carries both.
            obj->set("login_subdomain", cfg_.login_subdomain);
            // A recognisable marker, so a caller can tell "a FileEngine bridge
            // answered" from "something answered". Without it the only way to
            // identify an origin is that its response happens to parse, and a
            // wildcard DNS error page or a parked domain answers just as
            // readily as a real deployment.
            obj->set("service", "fileengine-bridge");

            // The ONE place this bridge allows a wildcard origin, and only
            // because this endpoint is the deliberate exception: pre-auth, no
            // credentials accepted, and nothing in the body that is not already
            // public to anyone who can load the sign-in page. The general CORS
            // policy above stays allow-list-only and never "*" — that is what
            // protects the endpoints that DO take a bearer token.
            //
            // It is what lets the sign-in origin ask a tenant subdomain "are
            // you really there?" before forwarding a session to it. Set only
            // when the allow-list has not already answered, so an explicitly
            // configured origin keeps its exact echo (and its Vary).
            if (resp.get("Access-Control-Allow-Origin", "").empty()) {
                resp.set("Access-Control-Allow-Origin", "*");
            }
            std::ostringstream os;
            obj->stringify(os);
            return sendJson(resp, HTTPResponse::HTTP_OK, os.str());
        }

        // OAuth2 login (BFF). Pre-auth: the browser has no bearer token yet.
        //   GET /v1/auth/oauth/{provider}            -> redirect to the IdP
        //   GET /v1/auth/oauth/{provider}/callback   -> exchange + issue token
        {
            auto s = pathSegments(path);
            if (s.size() >= 4 && s[1] == "auth" && s[2] == "oauth") {
                if (s.size() == 4 && method == "GET")
                    return oauthStart(req, resp, s[3]);
                if (s.size() == 5 && s[4] == "callback" && method == "GET")
                    return oauthCallback(req, resp, s[3]);
                return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
            }
        }

        // A ticketed content GET. Pre-auth because a browser NAVIGATION cannot
        // set an Authorization header — which is the whole reason the ticket
        // exists. Narrow on purpose: GET only, the content sub-resource only,
        // and identityFromDownloadTicket refuses any ticket not minted for this
        // exact uid, so this is not a general query-string auth channel.
        {
            auto s2 = pathSegments(path);
            if (method == "GET" && s2.size() == 4 && s2[1] == "files" && s2[3] == "content"
                && req.get("Authorization", "").empty()) {
                AuthIdentity tid;
                if (identityFromDownloadTicket(req, s2[2], tid))
                    return getContent(req, resp, tid, s2[2]);
                // No valid ticket: fall through to the normal gate, which emits
                // the ordinary 401 rather than anything ticket-specific.
            }
            // The same, for a folder streamed as a ZIP. The ticket is scoped to
            // the path segment AS SENT ("root" stays "root"), so a ticket can
            // never be scoped to the empty uid.
            // POST is the SPA's "selected items" form (the uid list is in the
            // body, which a URL could not hold); the ticket stays in the query.
            if ((method == "GET" || method == "POST") && s2.size() == 4 && s2[1] == "dirs" &&
                s2[3] == "archive" && req.get("Authorization", "").empty()) {
                AuthIdentity tid;
                if (identityFromDownloadTicket(req, s2[2], tid, TicketRoute::Archive))
                    return archiveDir(req, resp, tid, s2[2], method == "POST");
            }
        }

        AuthIdentity id;
        if (!authenticate(req, resp, id)) return;  // authenticate() emitted 401/403

        // §3.4c again, for a session that already exists. A token is verified
        // locally and carries no state, so without this a suspension would not
        // take effect until the token expired — up to its whole TTL of a tenant
        // that is supposed to be closed. Cached briefly, so this is not an RPC
        // per request.
        {
            std::string code, reason;
            if (!tenantAdmits(id.tenant, code, reason)) {
                return tenantRefused(resp, code, reason);
            }
        }

        auto segs = pathSegments(path);            // [v1, <resource>, <uid>, <sub>?]

        if (segs.size() == 2 && segs[1] == "whoami") return whoami(resp, id);

        // Periodic token refresh: re-mint a fresh JWT from live LDAP roles. Needs a
        // currently-valid token (authenticate() above), so it can't outlive a
        // revoked session beyond token_ttl.
        if (segs.size() == 3 && segs[1] == "auth" && segs[2] == "refresh" && method == "POST")
            return refreshToken(req, resp, id);

        // "Forget this device" (SPEC_remember_device §8): this browser's
        // remembered-device rows for the caller, every tenant, and the cookie.
        if (segs.size() == 4 && segs[1] == "auth" && segs[2] == "device" && segs[3] == "forget" &&
            method == "POST") {
            const int removed = forgetThisDevice(req, resp, id.user, id.tenant);
            if (removed < 0)
                return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                                R"({"error":"could not forget this device"})");
            return sendJson(resp, HTTPResponse::HTTP_OK,
                            "{\"removed\":" + std::to_string(removed) + "}");
        }

        // Deep-link SSO hand-off (§5.5): the authenticated caller mints a one-time code
        // that the official SPA can redeem for a session (POST /v1/auth/sso/handoff).
        if (segs.size() == 4 && segs[1] == "auth" && segs[2] == "sso" && segs[3] == "handoff" && method == "POST")
            return ssoHandoff(req, resp, id);

        // Token introspection for downstream services (e.g. convert_search_ai):
        // validate the caller's bearer token and return the resolved identity, so
        // one bridge-issued token (LDAP or OAuth) authenticates across services.
        if (segs.size() == 3 && segs[1] == "auth" && segs[2] == "introspect" && method == "GET")
            return introspect(resp, id);

        // Top-level admin / role resources (no uid in the path).
        const std::string res0 = segs.size() >= 2 ? segs[1] : "";
        if (res0 == "integrations" && segs.size() == 2 && method == "GET") return listIntegrations(resp, id);
        if (res0 == "tenants" && segs.size() == 2 && method == "GET") return listTenants(resp, id);
        if (res0 == "storage" && segs.size() == 2 && method == "GET")  return storageUsage(resp, id);
        if (res0 == "sync" && segs.size() == 2 && method == "POST")    return triggerSync(resp, id);
        // Role names and uids arrive percent-encoded (`ann%40x.com`, `a%20b`);
        // decoded ONCE here, so every role route below works on the real name.
        if (res0 == "roles") {
            using fileengine::role_forward::decodeSegment;
            const std::string role = segs.size() >= 3 ? decodeSegment(segs[2]) : "";
            const std::string user = segs.size() >= 5 ? decodeSegment(segs[4]) : "";
            if (segs.size() == 2 && method == "GET")    return getAllRoles(resp, id);
            if (segs.size() == 2 && method == "POST")   return createRole(req, resp, id);
            if (segs.size() == 3 && method == "DELETE") return deleteRole(resp, id, role);
            if (segs.size() == 4 && segs[3] == "users" && method == "GET") return getUsersForRole(req, resp, id, role);
            if (segs.size() == 5 && segs[3] == "users" && method == "PUT")    return assignUserToRole(resp, id, role, user);
            if (segs.size() == 5 && segs[3] == "users" && method == "DELETE") return removeUserFromRole(resp, id, role, user);
        }
        if (res0 == "users" && segs.size() == 4 && segs[3] == "roles" && method == "GET") {
            return getRolesForUser(resp, id, fileengine::role_forward::decodeSegment(segs[2]));
        }
        if (res0 == "principals" && segs.size() == 2 && method == "GET") {
            return searchPrincipals(req, resp, id);
        }
        if (res0 == "capabilities" && segs.size() == 2 && method == "GET") return capabilities(resp);
        if (res0 == "uploads") {
            if (segs.size() == 2 && method == "POST") return createUpload(req, resp, id);
            if (segs.size() == 3 && method == "GET") return getUpload(resp, id, segs[2]);
            if (segs.size() == 3 && method == "DELETE") return abortUpload(resp, id, segs[2]);
            if (segs.size() == 4 && segs[3] == "complete" && method == "POST") return completeUpload(req, resp, id, segs[2]);
            std::string upload_id;
            long part = -1;
            if (method == "PUT" && webdav::parseUploadPartPath(path, upload_id, part)) {
                return putUploadPart(req, resp, id, upload_id, part);
            }
            return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        }

        if (segs.size() >= 3) {
            const std::string& resource = segs[1];
            std::string uid = (segs[2] == "root") ? "" : segs[2];  // "root" alias; all-zeros handled by core
            const std::string sub = segs.size() >= 4 ? segs[3] : "";

            // /v1/erasures/<id> — the attestation record, keyed by erasure
            // rather than by file. The file's own uid still resolves (the
            // existence record survives), but an erasure is the thing an
            // auditor asks about, and a file can only ever have one.
            if (resource == "erasures") {
                if (segs.size() == 3 && method == "GET") return erasureStatus(resp, id, uid);
                return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
            }

            if (resource == "dirs") {
                if (segs.size() == 3) {
                    if (method == "POST")   return makeDir(req, resp, id, uid);
                    if (method == "GET")    return listDir(req, resp, id, uid);
                    if (method == "DELETE") return removeDir(resp, id, uid);
                } else if (segs.size() == 4 && sub == "files" && method == "POST") {
                    return touchFile(req, resp, id, uid);
                } else if (segs.size() == 4 && sub == "archive" && (method == "GET" || method == "POST")) {
                    // Bearer form, for API clients; the SPA uses the ticket form.
                    // POST carries an optional {"uids":[...]} selection.
                    return archiveDir(req, resp, id, segs[2], method == "POST");
                } else if (segs.size() == 4 && sub == "archive-ticket" && method == "POST") {
                    return archiveTicket(req, resp, id, segs[2]);
                }
            } else if (resource == "files") {
                if (segs.size() == 3) {
                    if (method == "DELETE") return removeFile(resp, id, uid);
                } else if (segs.size() == 4) {
                    if (sub == "content" && method == "PUT")    return putContent(req, resp, id, uid);
                    if (sub == "content" && method == "GET")    return getContent(req, resp, id, uid);
                    // Mint a URL-carryable credential for THIS file, so the SPA
                    // can download by navigation and let the browser stream to
                    // disk rather than buffering the whole file in a Blob.
                    if (sub == "download-ticket" && method == "POST")
                        return downloadTicket(resp, id, uid);
                    if (sub == "playback-ticket" && method == "POST")
                        return playbackTicket(resp, id, uid);
                    if (sub == "undelete" && method == "POST")  return undelete(resp, id, uid);
                    if (sub == "versions" && method == "GET")   return listVersions(resp, id, uid);
                    if (sub == "renditions" && method == "GET") return listRenditions(resp, id, uid);
                    if (sub == "restore" && method == "POST")   return restoreVersion(req, resp, id, uid);
                    if (sub == "purge" && method == "POST")     return purgeVersions(req, resp, id, uid);
                    // Erasure (§5.4). POST, not DELETE: DELETE on a node is the
                    // SOFT delete, and the two must never be reachable by the
                    // same verb on the same path — a client retrying a delete
                    // must not be able to escalate it into an irreversible one.
                    if (sub == "erase" && method == "POST")     return eraseNode(req, resp, id, uid);
                } else if (segs.size() == 5 && sub == "versions" && method == "GET") {
                    return getVersion(req, resp, id, uid, segs[4]);
                }
            } else if (resource == "nodes") {
                if (segs.size() == 3) {
                    if (method == "GET") return statNode(resp, id, uid);
                } else if (segs.size() == 4) {
                    if (sub == "exists" && method == "GET")     return existsNode(resp, id, uid);
                    if (sub == "rename" && method == "POST")    return renameNode(req, resp, id, uid);
                    if (sub == "move" && method == "POST")      return moveNode(req, resp, id, uid);
                    if (sub == "copy" && method == "POST")      return copyNode(req, resp, id, uid);
                    if (sub == "metadata" && method == "GET")   return getAllMeta(resp, id, uid);
                    if (sub == "permissions" && method == "GET")    return checkPerm(req, resp, id, uid);
                    if (sub == "permissions" && method == "POST")   return grantPerm(req, resp, id, uid);
                    if (sub == "permissions" && method == "DELETE") return revokePerm(req, resp, id, uid);
                    if (sub == "acls" && method == "GET")           return getAcls(resp, id, uid);
                } else if (segs.size() == 5 && sub == "metadata") {
                    const std::string& key = segs[4];
                    if (method == "GET")    return getMeta(resp, id, uid, key);
                    if (method == "PUT")    return setMeta(req, resp, id, uid, key);
                    if (method == "DELETE") return deleteMeta(resp, id, uid, key);
                }
            }
        }
        sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
    }

    // Add roles to the auth context, aliasing the tenant "administrators" role to
    // the tenant-scoped "tenant_admin" so the core grants a tenant admin full
    // access to THEIR OWN tenant's files — and never beyond it (security review
    // H2). The global "system_admin" bypass is NOT granted here, and no
    // session carries it: reserved names are stripped from every role source
    // (S1, tenant_role_policy.h) before this table is applied.
    // Group name -> core role name. The core gates on ROLES; the directory holds
    // GROUPS, and the two are deliberately spelled differently (plural group,
    // singular role) so neither is mistaken for the other.
    //
    // This table is the one that matters. There is a second mapping in
    // LDAPAuthenticator::extractRolesFromGroups, but that one runs at LOGIN,
    // while this runs on EVERY request from the roles the session carries — so a
    // mapping added there and not here is applied once and then silently
    // dropped from every call that follows. That is exactly how `erasure_admins`
    // reached the core un-aliased, and the core denied ERASE to a user who was
    // in the group: the login log said the role had been mapped, and the request
    // did not carry it.
    static const std::vector<std::pair<std::string, std::string>>& roleAliases() {
        static const std::vector<std::pair<std::string, std::string>> kAliases = {
            {"administrators", "tenant_admin"},
            // A tenant admin who may additionally ERASE. Its own group, not
            // implied by administrators — an administrator grants it by editing
            // that group's membership.
            {"erasure_admins", "erasure_admin"},
        };
        return kAliases;
    }

    // The roles a request actually carries to the core: the session's roles
    // (reserved names already stripped — S1) plus the
    // role each aliased group derives. Sorted and de-duplicated — roles are a set.
    //
    // This is also what /whoami and /introspect report. They used to echo the
    // session's raw list, and the raw list depends on how the session was made:
    // a password login maps groups to roles once (extractRolesFromGroups), an
    // OAuth login does not. So the same administrator was reported WITH
    // tenant_admin after a password sign-in and WITHOUT it after OAuth, while
    // the core received tenant_admin either way. Reporting what the core gets
    // makes the identity the same whichever door the session came through.
    static std::vector<std::string> effectiveRoles(const std::vector<std::string>& roles) {
        std::vector<std::string> out;
        for (const auto& r : roles) {
            if (r.empty()) continue;
            out.push_back(r);
            for (const auto& [group, role] : roleAliases()) {
                if (r == group) out.push_back(role);
            }
        }
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    }

    static void addRolesAliased(fileengine_rpc::AuthenticationContext* a,
                                const std::vector<std::string>& roles) {
        for (const auto& role : effectiveRoles(roles)) a->add_roles(role);
    }

    void fillAuth(fileengine_rpc::AuthenticationContext* a, const AuthIdentity& id) {
        a->set_user(id.user);
        a->set_tenant(id.tenant);
        a->set_source_addr(id.source_addr);  // -> core audit source_addr (§13)
        addRolesAliased(a, id.roles);
    }

    // Side-car children of one entry, as JSON.
    //
    // THE CORE HAS NO NOTION OF A RENDITION. It has files, and a file may have
    // children. That a child called "<version>-preview.png" is a still image, or
    // that "-model.xkt" is geometry for the 3D viewer, is a convention of this
    // bridge and the SPA above it — nothing in the core reads those names. So the
    // core is not asked to grow the concept: the bridge interrogates the children
    // it can already list and passes them up verbatim, and the client decides
    // what they are.
    //
    // A failure here is deliberately NOT fatal to the listing. The children of
    // one entry may be unreadable to this caller, or the entry may have been
    // removed between the listing and this call; neither is a reason to fail the
    // whole directory. The entry simply arrives without the extra detail, which
    // is exactly what a client that did not ask for it gets anyway.
    std::string childrenJson(const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::ListDirectoryRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->listDirectory(rq);
        if (!r.success()) return "[]";
        std::string out = "[";
        bool first = true;
        for (const auto& c : r.entries()) {
            // Side-cars are files. A directory under a file is not one, and
            // passing it up would invite the client to parse it as one.
            if (c.type() == fileengine_rpc::DIRECTORY) continue;
            if (!first) out += ",";
            first = false;
            out += "{\"uid\":\"" + jsonEscape(c.uid()) + "\",\"name\":\"" + jsonEscape(c.name()) +
                   "\",\"size\":" + std::to_string(c.size()) +
                   ",\"modified_at\":" + std::to_string(c.modified_at()) + "}";
        }
        out += "]";
        return out;
    }

    // `id` and `with_children` are optional: a listing only pays for the child
    // lookups when the caller asked for them (?children=1). Left off, this is the
    // listing it has always been.
    template <typename Resp>
    std::string entriesJson(const Resp& r, const AuthIdentity* id = nullptr, bool with_children = false) {
        std::string body = "{\"entries\":[";
        bool first = true;
        // One gRPC call per entry that has children, so a directory of a few
        // hundred such files is a few hundred calls. They are cheap and local —
        // far cheaper than the browser making them one at a time — but they are
        // not free, so the work is bounded and the client is told when the bound
        // was hit.
        int budget = children_scan_limit_;
        bool truncated = false;
        for (const auto& e : r.entries()) {
            if (!first) body += ",";
            first = false;
            body += "{\"uid\":\"" + jsonEscape(e.uid()) + "\",\"name\":\"" + jsonEscape(e.name()) +
                    "\",\"type\":\"" + fileTypeName(e.type()) + "\",\"size\":" + std::to_string(e.size()) +
                    ",\"version_count\":" + std::to_string(e.version_count()) +
                    ",\"rendition_count\":" + std::to_string(e.rendition_count()) +
                    ",\"has_renditions\":" + (e.rendition_count() > 0 ? "true" : "false") +
                    ",\"deleted\":" + (e.deleted() ? "true" : "false") +
                    ",\"created_at\":" + std::to_string(e.created_at()) +
                    ",\"modified_at\":" + std::to_string(e.modified_at()) +
                    ",\"owner\":\"" + jsonEscape(e.owner()) + "\"" +
                    ",\"created_by\":\"" + jsonEscape(e.created_by()) + "\"" +
                    ",\"modified_by\":\"" + jsonEscape(e.modified_by()) + "\"";
            // Only entries that HAVE children are interrogated: rendition_count
            // comes back with the listing, so an entry with none costs nothing.
            // That is most of a normal directory.
            if (with_children && id != nullptr && e.rendition_count() > 0) {
                if (budget > 0) {
                    --budget;
                    body += ",\"children\":" + childrenJson(*id, e.uid());
                } else {
                    truncated = true;
                }
            }
            body += "}";
        }
        body += "]";
        // Say so when the budget ran out, rather than letting a partial answer
        // look like a complete one. A client that sees false knows the entries
        // without `children` were not interrogated — as opposed to having none —
        // and can fall back to asking per file.
        if (with_children) body += ",\"children_complete\":" + std::string(truncated ? "false" : "true");
        body += "}";
        return body;
    }

    void makeDir(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& parent) {
        std::string name = jsonField(readBody(req), "name");
        if (name.empty()) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'name'"})");
        fileengine_rpc::MakeDirectoryRequest rq;
        rq.set_parent_uid(parent);
        rq.set_name(name);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->makeDirectory(rq);
        if (r.success()) sendJson(resp, HTTPResponse::HTTP_CREATED, "{\"uid\":\"" + jsonEscape(r.uid()) + "\"}");
        else mapError(resp, r.error());
    }

    void touchFile(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& parent) {
        std::string name = jsonField(readBody(req), "name");
        if (name.empty()) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'name'"})");
        fileengine_rpc::TouchRequest rq;
        rq.set_parent_uid(parent);
        rq.set_name(name);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->touch(rq);
        if (r.success()) sendJson(resp, HTTPResponse::HTTP_CREATED, "{\"uid\":\"" + jsonEscape(r.uid()) + "\"}");
        else mapError(resp, r.error());
    }

    // PUT content via client-streaming upload — reads the HTTP body in chunks
    // and streams to gRPC, so memory does not scale with file size.
    void putContent(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::AuthenticationContext auth;
        fillAuth(&auth, id);
        // Counted on EVERY body, declared or chunked (§8.1), and a body that
        // stops short is cancelled rather than committed (upload_body.h).
        webdav::upload_body::Counter counter(cfg_.max_upload_bytes, declaredLength(req));
        StreamedBody body(req, counter);
        auto r = grpc_->streamFileUpload(uid, auth, body.reader(), body.failed());
        if (body.verdict() != webdav::upload_body::Verdict::Done) return sendBodyVerdict(resp, body.verdict());
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    static int64_t declaredLength(HTTPServerRequest& req) {
        const std::streamsize clen = req.getContentLength();
        return clen == Poco::Net::HTTPMessage::UNKNOWN_CONTENT_LENGTH ? -1 : static_cast<int64_t>(clen);
    }

    // A request body read in 256 KiB pieces and handed onward, under a Counter.
    // reader() is the nextChunk for the gRPC stream; failed() is its
    // `cancelled` — true when the body broke, ran over, or stopped short.
    class StreamedBody {
    public:
        StreamedBody(HTTPServerRequest& req, webdav::upload_body::Counter& c) : in_(req.stream()), c_(c) {
            v_ = c_.precheck();
            if (v_ == webdav::upload_body::Verdict::More) v_ = webdav::upload_body::Verdict::Done;
            else failed_ = true;
        }
        std::function<bool(std::string&)> reader() {
            return [this](std::string& out) -> bool {
                if (failed_) return false;
                try {
                    in_.read(buf_.data(), static_cast<std::streamsize>(buf_.size()));
                } catch (...) {
                    return fail(webdav::upload_body::Verdict::Short);   // the connection broke
                }
                const std::streamsize n = in_.gcount();
                if (n <= 0) return false;
                const auto v = c_.add(n);
                if (v != webdav::upload_body::Verdict::More) return fail(v);
                out.assign(buf_.data(), static_cast<size_t>(n));
                return true;
            };
        }
        std::function<bool()> failed() {
            return [this]() -> bool {
                if (!failed_) {
                    const auto v = c_.end();
                    if (v != webdav::upload_body::Verdict::Done) fail(v);
                }
                return failed_;
            };
        }
        webdav::upload_body::Verdict verdict() const { return v_; }
    private:
        bool fail(webdav::upload_body::Verdict v) { failed_ = true; v_ = v; return false; }
        std::istream& in_;
        webdav::upload_body::Counter& c_;
        std::vector<char> buf_ = std::vector<char>(256 * 1024);
        bool failed_ = false;
        webdav::upload_body::Verdict v_ = webdav::upload_body::Verdict::Done;
    };

    void sendBodyVerdict(HTTPServerResponse& resp, webdav::upload_body::Verdict v) {
        using webdav::upload_body::Verdict;
        if (resp.sent()) return;
        if (v == Verdict::TooLarge) {
            return sendJson(resp, HTTPResponse::HTTP_REQUEST_ENTITY_TOO_LARGE, R"({"error":"request body too large"})");
        }
        if (v == Verdict::Mismatch) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                            R"({"error":"Content-Length is not this part's length"})");
        }
        sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                 v == Verdict::Long ? R"({"error":"request body is longer than declared"})"
                                    : R"({"error":"request body ended early; nothing was stored"})");
    }

    // -----------------------------------------------------------------------
    // Chunked, resumable uploads (PROPOSAL_chunked_uploads.md §3)
    // -----------------------------------------------------------------------

    static HTTPResponse::HTTPStatus uploadStatus(fileengine_rpc::UploadErrorCode c) {
        switch (c) {
            case fileengine_rpc::UPLOAD_NOT_FOUND: return HTTPResponse::HTTP_NOT_FOUND;
            case fileengine_rpc::UPLOAD_BAD_REQUEST: return HTTPResponse::HTTP_BAD_REQUEST;
            case fileengine_rpc::UPLOAD_PERMISSION_DENIED: return HTTPResponse::HTTP_FORBIDDEN;
            case fileengine_rpc::UPLOAD_TOO_LARGE: return HTTPResponse::HTTP_REQUEST_ENTITY_TOO_LARGE;
            case fileengine_rpc::UPLOAD_INFLIGHT_EXCEEDED:
            case fileengine_rpc::UPLOAD_TOO_MANY_SESSIONS: return HTTPResponse::HTTP_TOO_MANY_REQUESTS;
            case fileengine_rpc::UPLOAD_INSUFFICIENT_STORAGE: return HTTPResponse::HTTP_INSUFFICIENT_STORAGE;
            case fileengine_rpc::UPLOAD_CONFLICT:
            case fileengine_rpc::UPLOAD_HEAD_MOVED:
            case fileengine_rpc::UPLOAD_NAME_CLASH: return HTTPResponse::HTTP_CONFLICT;
            case fileengine_rpc::UPLOAD_UNAVAILABLE: return HTTPResponse::HTTP_SERVICE_UNAVAILABLE;
            default: return HTTPResponse::HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    static const char* uploadCodeName(fileengine_rpc::UploadErrorCode c) {
        switch (c) {
            case fileengine_rpc::UPLOAD_NOT_FOUND: return "not_found";
            case fileengine_rpc::UPLOAD_BAD_REQUEST: return "bad_request";
            case fileengine_rpc::UPLOAD_PERMISSION_DENIED: return "permission_denied";
            case fileengine_rpc::UPLOAD_TOO_LARGE: return "too_large";
            case fileengine_rpc::UPLOAD_INFLIGHT_EXCEEDED: return "inflight_exceeded";
            case fileengine_rpc::UPLOAD_TOO_MANY_SESSIONS: return "too_many_sessions";
            case fileengine_rpc::UPLOAD_INSUFFICIENT_STORAGE: return "insufficient_storage";
            case fileengine_rpc::UPLOAD_CONFLICT: return "conflict";
            case fileengine_rpc::UPLOAD_HEAD_MOVED: return "head_moved";
            case fileengine_rpc::UPLOAD_NAME_CLASH: return "name_clash";
            case fileengine_rpc::UPLOAD_UNAVAILABLE: return "unavailable";
            default: return "internal";
        }
    }

    template <typename Resp>
    void sendUploadError(HTTPServerResponse& resp, const Resp& r) {
        Poco::JSON::Object o;
        o.set("code", uploadCodeName(r.code()));
        if (r.code() == fileengine_rpc::UPLOAD_NAME_CLASH) {
            // The core reports the existing file's uid; the client offers to
            // replace it. The name itself is not echoed.
            o.set("error", "a file with that name already exists");
            o.set("uid", r.error());
        } else {
            o.set("error", r.error());
        }
        std::ostringstream os;
        o.stringify(os);
        sendJson(resp, uploadStatus(r.code()), os.str());
    }

    static Poco::JSON::Object sessionJson(const fileengine_rpc::UploadSessionResponse& r) {
        Poco::JSON::Object o;
        o.set("upload_id", r.upload_id());
        o.set("file_uid", r.file_uid());
        o.set("creates_file", r.creates_file());
        o.set("size", static_cast<Poco::Int64>(r.size()));
        o.set("part_size", static_cast<Poco::Int64>(r.part_size()));
        o.set("parts", r.part_count());
        o.set("block_size", r.block_size());
        o.set("expires_at", Poco::DateTimeFormatter::format(Poco::Timestamp::fromEpochTime(r.expires_at()),
                                                            Poco::DateTimeFormat::ISO8601_FORMAT));
        o.set("state", r.state());
        o.set("bytes_received", static_cast<Poco::Int64>(r.bytes_received()));
        o.set("version", r.version());
        return o;
    }

    void createUpload(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id) {
        Poco::JSON::Object::Ptr b;
        try {
            Poco::JSON::Parser p;
            b = p.parse(readBody(req)).extract<Poco::JSON::Object::Ptr>();
        } catch (const BodyTooLarge&) {
            throw;
        } catch (...) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"body must be a JSON object"})");
        }
        if (!b || !b->has("size")) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'size'"})");
        fileengine_rpc::CreateUploadRequest rq;
        fillAuth(rq.mutable_auth(), id);
        try {
            const Poco::Int64 size = b->getValue<Poco::Int64>("size");
            if (size < 0) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"'size' must not be negative"})");
            rq.set_size(size);
            if (b->has("file")) rq.set_file_uid(b->getValue<std::string>("file"));
            if (b->has("parent")) {
                const std::string parent = b->getValue<std::string>("parent");
                rq.set_parent_uid(parent == "root" ? "" : parent);
            }
            if (b->has("name")) rq.set_name(b->getValue<std::string>("name"));
            if (b->has("sha256")) rq.set_sha256(b->getValue<std::string>("sha256"));
            if (b->has("if_match")) rq.set_if_match(b->getValue<std::string>("if_match"));
            if (b->has("part_size")) rq.set_part_size(b->getValue<Poco::Int64>("part_size"));
            if (b->has("replace")) rq.set_no_replace(!b->getValue<bool>("replace"));
        } catch (...) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"a field has the wrong type"})");
        }
        auto r = grpc_->createUpload(rq);
        if (!r.success()) return sendUploadError(resp, r);
        auto o = sessionJson(r);
        std::ostringstream os;
        o.stringify(os);
        sendJson(resp, HTTPResponse::HTTP_CREATED, os.str());
    }

    void getUpload(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& upload_id) {
        fileengine_rpc::GetUploadRequest rq;
        fillAuth(rq.mutable_auth(), id);
        rq.set_upload_id(upload_id);
        auto r = grpc_->getUpload(rq);
        if (!r.success()) return sendUploadError(resp, r);
        auto o = sessionJson(r);
        Poco::JSON::Array received;
        for (const auto& p : r.parts()) received.add(p.part_number());
        o.set("received", received);
        std::ostringstream os;
        o.stringify(os);
        sendJson(resp, HTTPResponse::HTTP_OK, os.str());
    }

    void putUploadPart(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id,
                       const std::string& upload_id, long n) {
        // The part's exact length comes from the session, so a wrong
        // Content-Length is refused before a byte is read, and the body can
        // never run past its slot however it is encoded.
        fileengine_rpc::GetUploadRequest gq;
        fillAuth(gq.mutable_auth(), id);
        gq.set_upload_id(upload_id);
        auto s = grpc_->getUpload(gq);
        if (!s.success()) return sendUploadError(resp, s);
        if (n >= s.part_count()) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"part number out of range"})");
        }
        const int64_t exact = (n + 1 < s.part_count()) ? s.part_size() : s.size() - n * s.part_size();
        webdav::upload_body::Counter counter(cfg_.max_upload_bytes, declaredLength(req), exact);
        StreamedBody body(req, counter);
        if (body.verdict() != webdav::upload_body::Verdict::Done) return sendBodyVerdict(resp, body.verdict());
        fileengine_rpc::AuthenticationContext auth;
        fillAuth(&auth, id);
        auto r = grpc_->uploadPart(auth, upload_id, static_cast<int32_t>(n), req.get("X-Part-SHA256", ""),
                                   body.reader(), body.failed());
        if (body.verdict() != webdav::upload_body::Verdict::Done) return sendBodyVerdict(resp, body.verdict());
        if (!r.success()) return sendUploadError(resp, r);
        resp.set("ETag", "\"" + r.sha256() + "\"");
        sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
    }

    void completeUpload(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id,
                        const std::string& upload_id) {
        fileengine_rpc::CompleteUploadRequest rq;
        fillAuth(rq.mutable_auth(), id);
        rq.set_upload_id(upload_id);
        const std::string body = readBody(req);
        if (!body.empty()) {
            try {
                Poco::JSON::Parser p;
                auto b = p.parse(body).extract<Poco::JSON::Object::Ptr>();
                if (b && b->has("replace")) rq.set_no_replace(!b->getValue<bool>("replace"));
                if (b && b->has("ignore_if_match")) rq.set_ignore_if_match(b->getValue<bool>("ignore_if_match"));
            } catch (...) {
                return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"body must be a JSON object"})");
            }
        }
        auto r = grpc_->completeUpload(rq);
        if (!r.success()) return sendUploadError(resp, r);
        Poco::JSON::Object o;
        o.set("uid", r.file_uid());
        o.set("version", r.version());
        o.set("created", r.created());
        o.set("reencoded", r.reencoded());
        std::ostringstream os;
        o.stringify(os);
        sendJson(resp, HTTPResponse::HTTP_CREATED, os.str());
    }

    void abortUpload(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& upload_id) {
        fileengine_rpc::AbortUploadRequest rq;
        fillAuth(rq.mutable_auth(), id);
        rq.set_upload_id(upload_id);
        auto r = grpc_->abortUpload(rq);
        if (!r.success()) return sendUploadError(resp, r);
        sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
    }

    // What optional features this door offers, for clients to detect rather
    // than guess (PROPOSAL_chunked_uploads.md §5). The per-session part size is
    // the server's to choose at create; this only says the route exists and
    // what one request may carry.
    void capabilities(HTTPServerResponse& resp) {
        Poco::JSON::Object uploads;
        uploads.set("chunked", true);
        uploads.set("max_single_put_bytes", static_cast<Poco::Int64>(cfg_.max_upload_bytes));
        Poco::JSON::Object o;
        o.set("uploads", uploads);
        std::ostringstream os;
        o.stringify(os);
        sendJson(resp, HTTPResponse::HTTP_OK, os.str());
    }

    // Ends a response whose headers are already on the wire by RESETTING the
    // connection, so the client sees a failed transfer instead of a complete one.
    // Returning normally would let Poco finish the response — the terminating
    // chunk of a chunked body, or nothing at all after a Content-Length body that
    // was cut short or never reached — and a browser would save the short file as
    // if it were whole. Linger 0 makes close send RST rather than FIN.
    static void abortResponse(HTTPServerRequest& req) {
        try {
            auto& sock = static_cast<Poco::Net::HTTPServerRequestImpl&>(req).socket();
            sock.setLinger(true, 0);
            sock.shutdown();
        } catch (...) {}
    }

    // GET content via server-streaming download — writes chunks straight to the
    // socket (chunked transfer). Honors a single Range request (206 + windowing).
    // A file's content, whole or ranged.
    //
    // The range is handed to the CORE (offset/length), which reads only that
    // window and reports the version's total on its first frame; the response is
    // planned from that total (range_response.h): 206 with an exact
    // `Content-Range: bytes start-end/total` and Content-Length, or 416. This
    // used to stream every file from byte zero and discard everything before the
    // window, answering `bytes N-/*` — which is why seeking a video was
    // unreliable and every seek re-read the file from the start.
    //
    // Served as application/octet-stream with nosniff, except under a PLAYBACK
    // ticket, which carries an allowlisted media type decided at mint time — so
    // this origin never serves something a browser would execute.
    //
    // The declared length comes from the version row's size (the core's
    // total_size), and that column is known to be wrong for some rows (copies
    // made before core 1.9.67). Measured 2026-11-23: when it was SMALLER than the
    // real content this route sent exactly the declared bytes and stopped — a
    // 200 with a matching Content-Length, a short file, and no error anywhere.
    // So the body is checked against the declaration in both directions: when
    // the core has bytes beyond it (an overrun), or ends before it (an
    // underrun), or fails mid-body, the connection is reset (abortResponse) and
    // the client sees a failed download. Where the core was asked for an exact
    // window (Range with an end) that the declared size did not shorten, it
    // cannot overrun and the stream is simply stopped at the window's end.
    void getContent(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        long rs = -1, re = -1;
        bool hasRange = parseRange(req.get("Range", ""), rs, re);
        if (hasRange && re >= 0 && re < rs) hasRange = false;   // malformed: serve whole

        fileengine_rpc::GetFileRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        if (hasRange) {
            rq.set_offset(rs);
            if (re >= 0) rq.set_length(re - rs + 1);
        }

        const std::string ctype = id.playback_mime.empty() ? std::string("application/octet-stream")
                                                           : id.playback_mime;
        std::ostream* os = nullptr;
        bool headerSent = false;
        long skip = 0;        // bytes to drop ourselves, only if the core did not window
        long remaining = -1;  // bytes still owed to the client; -1 = unknown
        long plan_length = -1;      // the declared body length, for messages
        bool checkOverrun = false;  // keep reading past the declared end, to catch a lie
        std::string abortWhy;       // set = reset the connection instead of finishing

        auto onMeta = [&](const fileengine_rpc::GetFileResponse& f) -> bool {
            RangePlan plan = planRange(hasRange, rs, re, static_cast<long>(f.total_size()));
            if (hasRange && f.total_size() <= 0 && f.ranged()) {
                // An older core that windows but reports no total: say exactly
                // what follows, and that the total is unknown.
                plan.status = 206;
                plan.start = rs;
                plan.length = f.range_length() > 0 ? static_cast<long>(f.range_length()) : -1;
                plan.content_range = "bytes " + std::to_string(rs) + "-" +
                    (plan.length > 0 ? std::to_string(rs + plan.length - 1) : std::string()) + "/*";
            }
            resp.set("X-Content-Type-Options", "nosniff");
            if (plan.status == 416) {
                resp.setStatus(HTTPResponse::HTTP_REQUESTED_RANGE_NOT_SATISFIABLE);
                resp.set("Content-Range", plan.content_range);
                resp.setContentLength(0);
                resp.send();
                headerSent = true;
                return false;
            }
            // A core that ignored offset/length streams from zero: drop the
            // prefix here, as the bridge always used to.
            if (plan.status == 206 && !f.ranged()) skip = rs;
            remaining = plan.length;
            plan_length = plan.length;
            // The core sends to the end of the file unless it was given a length
            // it honours; then everything after `remaining` would be content the
            // declared size left out. An old core that ignores offset/length
            // streams the whole file, so it is not read past a range's end.
            // A closed range the declared total CLAMPED (it asked past the
            // recorded end) is the same lie: the core, windowing by the real
            // content, has bytes for the part the plan cut off.
            const bool clamped = hasRange && re >= 0 && plan.length >= 0 && rs + plan.length - 1 < re;
            checkOverrun = remaining >= 0 && (!hasRange || (f.ranged() && (re < 0 || clamped)));
            resp.setStatus(plan.status == 206 ? HTTPResponse::HTTP_PARTIAL_CONTENT
                                              : HTTPResponse::HTTP_OK);
            resp.setContentType(ctype);
            resp.set("Accept-Ranges", "bytes");
            // How the core served this read: "seek" reads only the window,
            // "scan" reads up to it or the whole version (older storage).
            // The PDF viewer streams by ranges only on "seek"; on "scan" each
            // range would cost a whole-file read, worse than one download.
            if (!f.range_method().empty() &&
                (f.range_method() == "seek" || f.range_method() == "scan"))
                resp.set("X-Range-Method", f.range_method());
            if (!plan.content_range.empty()) resp.set("Content-Range", plan.content_range);
            if (plan.length >= 0) resp.setContentLength(plan.length);
            os = &resp.send();
            headerSent = true;
            return true;
        };

        auto onChunk = [&](const std::string& chunk) -> bool {
            const char* p = chunk.data();
            long n = static_cast<long>(chunk.size());
            if (skip > 0) {
                const long d = std::min(skip, n);
                p += d; n -= d; skip -= d;
                if (n == 0) return true;
            }
            const long send = remaining >= 0 ? std::min(n, remaining) : n;
            if (send > 0) {
                os->write(p, static_cast<std::streamsize>(send));
                if (!os->good()) return false;      // the client went away
            }
            if (remaining >= 0) {
                remaining -= send;
                if (send < n) {                     // bytes beyond the declared end
                    if (checkOverrun)
                        abortWhy = "the core has more bytes than the declared " +
                                   std::to_string(plan_length) + " (stale version size?)";
                    return false;                   // else: the window is complete
                }
                if (remaining == 0 && !checkOverrun) return false;   // the window is complete
            }
            return true;
        };

        auto result = grpc_->streamFileDownload(rq, onChunk, onMeta);

        if (headerSent && os) {
            if (abortWhy.empty() && !result.success)
                abortWhy = "core stream failed mid-body: " + result.error;
            if (abortWhy.empty() && remaining > 0 && os->good())
                abortWhy = "the core ended " + std::to_string(remaining) +
                           " bytes short of the declared " + std::to_string(plan_length);
            if (!abortWhy.empty()) {
                webdav::debugLog("content " + uid + " aborted: " + abortWhy);
                return abortResponse(req);
            }
        }
        if (!result.success) {
            if (!headerSent) return mapError(resp, result.error);
            return;
        }
        if (!headerSent) {  // empty content: no frame ever arrived
            resp.set("X-Content-Type-Options", "nosniff");
            resp.setStatus(HTTPResponse::HTTP_OK);
            resp.setContentType(ctype);
            resp.setContentLength(0);
            resp.send();
        }
    }

    void statNode(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::StatRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->stat(rq);
        if (!r.success()) return mapError(resp, r.error());
        const auto& i = r.info();
        // created_at/modified_at are ctime/mtime derived by the core from the
        // file's version-name timestamps (DB columns as fallback) — the same
        // values the directory listing reports, so a node's stat and its parent's
        // listing agree. (Emitted as UNIX epoch seconds, matching entriesJson.)
        std::string body = "{\"uid\":\"" + jsonEscape(i.uid()) + "\",\"name\":\"" + jsonEscape(i.name()) +
                           "\",\"parent_uid\":\"" + jsonEscape(i.parent_uid()) + "\",\"type\":\"" + fileTypeName(i.type()) +
                           "\",\"size\":" + std::to_string(i.size()) + ",\"owner\":\"" + jsonEscape(i.owner()) +
                           "\",\"version\":\"" + jsonEscape(i.version()) +
                           "\",\"created_at\":" + std::to_string(i.created_at()) +
                           ",\"modified_at\":" + std::to_string(i.modified_at()) +
                           ",\"rendition_count\":" + std::to_string(i.rendition_count()) +
                           ",\"has_renditions\":" + (i.rendition_count() > 0 ? "true" : "false") + "}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    void listDir(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        bool deleted = req.getURI().find("deleted=true") != std::string::npos;
        // OPT-IN, and it has to be. Enumerating side-car children costs one
        // dir() per entry that has any, which is worth it for the file browser —
        // it replaces the same calls made one at a time from the browser — and
        // pure overhead for the callers that want names and sizes, like the
        // folder picker. Defaulting it on would slow every listing in the app to
        // enrich one of them.
        bool with_children = req.getURI().find("children=1") != std::string::npos ||
                             req.getURI().find("children=true") != std::string::npos;
        if (deleted) {
            fileengine_rpc::ListDirectoryWithDeletedRequest rq;
            rq.set_uid(uid);
            fillAuth(rq.mutable_auth(), id);
            auto r = grpc_->listDirectoryWithDeleted(rq);
            if (!r.success()) return mapError(resp, r.error());
            sendJson(resp, HTTPResponse::HTTP_OK, entriesJson(r, &id, with_children));
        } else {
            fileengine_rpc::ListDirectoryRequest rq;
            rq.set_uid(uid);
            fillAuth(rq.mutable_auth(), id);
            auto r = grpc_->listDirectory(rq);
            if (!r.success()) return mapError(resp, r.error());
            sendJson(resp, HTTPResponse::HTTP_OK, entriesJson(r, &id, with_children));
        }
    }

    // List a file's hidden renditions on demand (children of the file UID).
    // Normal browsing never surfaces these; this is the explicit opt-in path.
    void listRenditions(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::ListDirectoryRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->listDirectory(rq);
        if (!r.success()) return mapError(resp, r.error());
        sendJson(resp, HTTPResponse::HTTP_OK, entriesJson(r));
    }

    void removeFile(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::RemoveFileRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->removeFile(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    void removeDir(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        // The core soft-deletes the directory node; a non-empty directory is
        // allowed and its subtree is hidden by reachability (a descendant of a
        // deleted folder is unreachable), so no client-side recursion is needed.
        fileengine_rpc::RemoveDirectoryRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->removeDirectory(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    // --- manipulation ---
    void renameNode(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string nn = jsonField(readBody(req), "new_name");
        if (nn.empty()) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'new_name'"})");
        fileengine_rpc::RenameRequest rq;
        rq.set_uid(uid);
        rq.set_new_name(nn);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->rename(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    void moveNode(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string dest = jsonField(readBody(req), "destination_parent_uid");
        fileengine_rpc::MoveRequest rq;
        rq.set_source_uid(uid);
        rq.set_destination_parent_uid(dest);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->move(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    void copyNode(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string dest = jsonField(readBody(req), "destination_parent_uid");
        fileengine_rpc::CopyRequest rq;
        rq.set_source_uid(uid);
        rq.set_destination_parent_uid(dest);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->copy(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    void existsNode(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::ExistsRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->exists(rq);
        if (!r.success()) return mapError(resp, r.error());
        sendJson(resp, HTTPResponse::HTTP_OK, std::string("{\"exists\":") + (r.exists() ? "true" : "false") + "}");
    }

    void undelete(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::UndeleteFileRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->undeleteFile(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    // --- versioning ---
    void listVersions(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::ListVersionsRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->listVersions(rq);
        if (!r.success()) return mapError(resp, r.error());
        // `versions` stays a plain array of timestamps so existing clients are
        // unaffected; `entries` adds the uploader beside each one. The core
        // returns both in the same order, newest first.
        std::vector<std::string> v(r.versions().begin(), r.versions().end());
        std::string entries = "[";
        for (int i = 0; i < r.entries_size(); ++i) {
            if (i) entries += ",";
            const auto& e = r.entries(i);
            entries += "{\"version\":\"" + jsonEscape(e.version_timestamp()) +
                       "\",\"revised_by\":\"" + jsonEscape(e.revised_by()) + "\"}";
        }
        entries += "]";
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"versions\":" + jsonArray(v) + ",\"entries\":" + entries + "}");
    }

    // GET a specific version's content. Streams, like getContent: the unary
    // GetVersion RPC materialises the whole version on both sides and is
    // refused outright past the per-message cap, so a large historical version
    // was simply unreadable through this route. StreamFileDownload carries the
    // version on GetFileRequest, so the same server-streaming path serves any
    // revision.
    void getVersion(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id,
                    const std::string& uid, const std::string& ts) {
        fileengine_rpc::GetFileRequest rq;
        rq.set_uid(uid);
        rq.set_version_timestamp(ts);
        fillAuth(rq.mutable_auth(), id);

        std::ostream* os = nullptr;
        bool headerSent = false;
        auto result = grpc_->streamFileDownload(rq, [&](const std::string& chunk) -> bool {
            if (!headerSent) {
                resp.setStatus(HTTPResponse::HTTP_OK);
                resp.setContentType("application/octet-stream");
                os = &resp.send();
                headerSent = true;
            }
            os->write(chunk.data(), static_cast<std::streamsize>(chunk.size()));
            return os->good();
        });

        if (!result.success) {
            if (!headerSent) return mapError(resp, result.error);
            // Already streaming: returning would end the chunked body cleanly
            // and the client would keep a truncated version as if it were whole.
            webdav::debugLog("version " + uid + "@" + ts + " aborted: " + result.error);
            return abortResponse(req);
        }
        if (!headerSent) {  // an empty version still needs a well-formed reply
            resp.setStatus(HTTPResponse::HTTP_OK);
            resp.setContentType("application/octet-stream");
            resp.setContentLength(0);
            resp.send();
        }
    }

    void restoreVersion(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string ts = jsonField(readBody(req), "version_timestamp");
        fileengine_rpc::RestoreToVersionRequest rq;
        rq.set_uid(uid);
        rq.set_version_timestamp(ts);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->restoreToVersion(rq);
        if (r.success()) sendJson(resp, HTTPResponse::HTTP_OK, "{\"restored_version\":\"" + jsonEscape(r.restored_version()) + "\"}");
        else mapError(resp, r.error());
    }

    void purgeVersions(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        int keep = jsonFieldInt(readBody(req), "keep_count", 1);
        fileengine_rpc::PurgeOldVersionsRequest rq;
        rq.set_uid(uid);
        rq.set_keep_count(keep);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->purgeOldVersions(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    // Erasure — "true delete" (PROPOSAL_accountability_record.md §5.4).
    //
    // Returns 202 Accepted, not 204. The core's own copy is destroyed
    // synchronously, but derived data — extracted text, embeddings, rendered
    // pages, comment text — lives in other services and each must acknowledge
    // before the obligation is met. 204 would tell the caller the erasure was
    // done; it is INITIATED, and the difference is the whole point of the
    // feature. Poll the returned erasure id for completion.
    void eraseNode(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id,
                   const std::string& uid) {
        const std::string body = readBody(req);
        fileengine_rpc::EraseFileRequest rq;
        rq.set_uid(uid);
        // Default false: the filename is itself party data, and the safe default
        // for an erasure feature is to erase (§5.4.1). A caller keeping it has
        // to say so.
        rq.set_retain_name(jsonFieldBool(body, "retain_name"));
        rq.set_reason(jsonField(body, "reason"));
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->eraseFile(rq);
        if (!r.success()) return mapError(resp, r.error());

        std::string awaiting = "[";
        bool first = true;
        for (const auto& p : r.awaiting()) {
            if (!first) awaiting += ",";
            first = false;
            awaiting += "\"" + jsonEscape(p) + "\"";
        }
        awaiting += "]";
        // Every erasure this started, not just the root's. Erasing a folder
        // erases what is in it, and each member gets its own record because each
        // has its own derived copies to be purged and attested. Reporting only
        // the root would understate what happened and give the caller no way to
        // follow the rest to completion.
        std::string ids = "[";
        first = true;
        for (const auto& id : r.erasure_ids()) {
            if (!first) ids += ",";
            first = false;
            ids += "\"" + jsonEscape(id) + "\"";
        }
        ids += "]";
        const bool complete = r.state() == fileengine_rpc::ERASURE_COMPLETE;
        sendJson(resp, complete ? HTTPResponse::HTTP_OK : HTTPResponse::HTTP_ACCEPTED,
                 "{\"erasure_id\":\"" + jsonEscape(r.erasure_id()) +
                 "\",\"state\":\"" + (complete ? "complete" : "initiated") +
                 "\",\"awaiting\":" + awaiting +
                 ",\"erasure_ids\":" + ids + "}");
    }

    // What an auditor is shown: who erased what, when, which services have
    // confirmed destroying their copy, and which have not.
    void erasureStatus(HTTPServerResponse& resp, const AuthIdentity& id,
                       const std::string& erasure_id) {
        fileengine_rpc::GetErasureStatusRequest rq;
        rq.set_erasure_id(erasure_id);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->getErasureStatus(rq);
        if (!r.success()) return mapError(resp, r.error());

        const char* state = r.state() == fileengine_rpc::ERASURE_COMPLETE ? "complete"
                          : r.state() == fileengine_rpc::ERASURE_FAILED   ? "failed"
                                                                         : "initiated";
        std::string body = "{\"erasure_id\":\"" + jsonEscape(erasure_id) +
                           "\",\"uid\":\"" + jsonEscape(r.uid()) +
                           "\",\"state\":\"" + state +
                           "\",\"actor\":\"" + jsonEscape(r.actor()) +
                           "\",\"reason\":\"" + jsonEscape(r.reason()) +
                           "\",\"initiated_at\":" + std::to_string(r.initiated_at()) +
                           ",\"completed_at\":" + std::to_string(r.completed_at()) +
                           ",\"acks\":[";
        bool first = true;
        for (const auto& a : r.acks()) {
            if (!first) body += ",";
            first = false;
            body += "{\"participant\":\"" + jsonEscape(a.participant()) +
                    "\",\"acked_at\":" + std::to_string(a.acked_at()) +
                    ",\"complied\":" + (a.complied() ? "true" : "false") +
                    ",\"detail\":\"" + jsonEscape(a.detail()) + "\"}";
        }
        body += "],\"awaiting\":[";
        first = true;
        for (const auto& p : r.awaiting()) {
            if (!first) body += ",";
            first = false;
            body += "\"" + jsonEscape(p) + "\"";
        }
        body += "]}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // --- metadata ---
    void getAllMeta(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::GetAllMetadataRequest rq;
        rq.set_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->getAllMetadata(rq);
        if (!r.success()) return mapError(resp, r.error());
        std::string body = "{\"metadata\":{";
        bool first = true;
        for (const auto& kv : r.metadata()) {
            if (!first) body += ",";
            first = false;
            body += "\"" + jsonEscape(kv.first) + "\":\"" + jsonEscape(kv.second) + "\"";
        }
        body += "}}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    void getMeta(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid, const std::string& key) {
        fileengine_rpc::GetMetadataRequest rq;
        rq.set_uid(uid);
        rq.set_key(key);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->getMetadata(rq);
        if (r.success()) sendJson(resp, HTTPResponse::HTTP_OK, "{\"value\":\"" + jsonEscape(r.value()) + "\"}");
        else mapError(resp, r.error());
    }

    void setMeta(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid, const std::string& key) {
        std::string value = jsonField(readBody(req), "value");
        fileengine_rpc::SetMetadataRequest rq;
        rq.set_uid(uid);
        rq.set_key(key);
        rq.set_value(value);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->setMetadata(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    void deleteMeta(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid, const std::string& key) {
        fileengine_rpc::DeleteMetadataRequest rq;
        rq.set_uid(uid);
        rq.set_key(key);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->deleteMetadata(rq);
        if (r.success()) sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
        else mapError(resp, r.error());
    }

    // --- ACL ---
    // ?user=&permission=&roles=  — evaluates the named principal (impersonated
    // for the check), defaulting to the requesting identity.
    void checkPerm(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string qUser, qPerm, qRoles;
        for (const auto& kv : Poco::URI(req.getURI()).getQueryParameters()) {
            if (kv.first == "user") qUser = kv.second;
            else if (kv.first == "permission") qPerm = kv.second;
            else if (kv.first == "roles") qRoles = kv.second;
        }
        fileengine_rpc::CheckPermissionRequest rq;
        rq.set_resource_uid(uid);
        rq.set_required_permission(coercePermission(qPerm));
        auto* a = rq.mutable_auth();
        // Default to the requesting identity (user + roles + tenant) so a plain
        // self-check reflects the caller's real permissions — including the
        // system_admin bypass. But when impersonating a different principal via
        // ?user, DO NOT inherit the caller's roles: use only ?roles (possibly
        // empty), else the impersonated user would be evaluated with the caller's
        // privileges (e.g. an admin's system_admin bypass).
        fillAuth(a, id);
        // A ?roles what-if is held to the same reserved-name rule as a real
        // session (S1): no door confers system_admin or a forged core role, so
        // a check claiming one would answer a question about a principal that
        // cannot exist.
        const auto whatIf = fileengine::tenant_roles::stripReservedDirectoryRoles(
            webdav::splitString(qRoles, ','));
        if (!qUser.empty()) {
            a->set_user(qUser);
            a->clear_roles();  // impersonation: caller's roles must not leak
            addRolesAliased(a, whatIf);
        } else if (!qRoles.empty()) {
            a->clear_roles();
            addRolesAliased(a, whatIf);
        }
        auto r = grpc_->checkPermission(rq);
        if (!r.success()) return mapError(resp, r.error());
        sendJson(resp, HTTPResponse::HTTP_OK, std::string("{\"has_permission\":") + (r.has_permission() ? "true" : "false") + "}");
    }

    // List a node's ACL entries (for the ACL editor). Requires MANAGE_ACL on the
    // node (enforced by the core). type: 0 user, 1 role, 2 group, 3 other, 4 claim.
    void getAcls(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        fileengine_rpc::GetResourceAclsRequest rq;
        rq.set_resource_uid(uid);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->getResourceAcls(rq);
        if (!r.success()) return mapError(resp, r.error());
        std::string body = "{\"acls\":[";
        bool first = true;
        for (const auto& e : r.acls()) {
            if (!first) body += ",";
            first = false;
            body += "{\"principal\":\"" + jsonEscape(e.principal()) +
                    "\",\"type\":" + std::to_string(e.type()) +
                    ",\"permissions\":" + std::to_string(e.permissions()) +
                    ",\"effect\":" + std::to_string(e.effect()) + "}";
        }
        body += "]}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // Depth-first collect the uids of all descendant DIRECTORIES under `root`,
    // using the caller's identity to list (so a cascade only reaches subtrees the
    // caller can see). Bounded to avoid pathological/cyclic trees.
    // Depth-first collect the uids of ALL descendant entities (files AND
    // directories) under `root`, recursing into directories. Uses the caller's
    // identity to list, so a cascade only reaches subtrees they can see. Bounded
    // to avoid pathological/cyclic trees.
    void grantPerm(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string body = readBody(req);
        std::string principal = jsonField(body, "principal");
        if (principal.empty()) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'principal'"})");
        auto permission = coercePermission(jsonField(body, "permission"));
        auto effect = coerceEffect(jsonField(body, "effect"));
        bool recursive = jsonFieldBool(body, "recursive");

        // ONE call, recursive or not.
        //
        // This used to enumerate the subtree with listDirectory and then issue a
        // grant per node. On a large tree that did not finish: it exceeded the
        // edge timeout having applied part of the tree, and the walk was not
        // atomic, so what it left behind was a half-applied cascade with no
        // record of where it stopped. The core now does it as one statement in
        // one transaction, and reports how many nodes it reached.
        fileengine_rpc::GrantPermissionRequest rq;
        rq.set_resource_uid(uid);
        rq.set_principal(principal);
        rq.set_permission(permission);
        rq.set_effect(effect);
        rq.set_recursive(recursive);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->grantPermission(rq);
        if (!r.success()) return mapError(resp, r.error());
        sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
    }

    void revokePerm(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id, const std::string& uid) {
        std::string body = readBody(req);
        std::string principal = jsonField(body, "principal");
        if (principal.empty()) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'principal'"})");
        auto permission = coercePermission(jsonField(body, "permission"));
        auto effect = coerceEffect(jsonField(body, "effect"));
        bool recursive = jsonFieldBool(body, "recursive");

        // ONE call — see grantPerm.
        fileengine_rpc::RevokePermissionRequest rq;
        rq.set_resource_uid(uid);
        rq.set_principal(principal);
        rq.set_permission(permission);
        rq.set_effect(effect);
        rq.set_recursive(recursive);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->revokePermission(rq);
        if (!r.success()) return mapError(resp, r.error());
        sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
    }

    // --- roles ---
    // Role administration is admin-only. The core trusts the AuthenticationContext
    // and does NOT gate role RPCs, so this bridge is the enforcement point: without
    // it any authenticated user could self-assign system_admin and bypass every
    // ACL. A tenant admin carries the "administrators" role (aliased to
    // "tenant_admin" since H2 — NOT system_admin). Passing this gate is not
    // enough to write a privileged role: see refuseReservedRole. (Security
    // review C1.)
    // The core's privileged roles, in both spellings the platform uses: the core
    // role and the directory group the bridges alias to it. Membership in these
    // comes from LDAP groups (ldap_manager), never from the core's user_roles
    // table — but the core HONOURS user_roles (resolve_effective_roles merges
    // it), so writing one there is a grant. These endpoints let a tenant admin
    // write any role, and that was the C1 residue that survived H2: a tenant
    // admin could PUT themselves into system_admin and the core then treated
    // them as break-glass in the tenant, past the erasure gate and every ACL.
    // Only a real system_admin (from the LDAP group of that name) may touch
    // these through the role API at all.
    //
    // The names come from tenant_role_policy.h (isRoleApiReservedName): the
    // shared reserved-directory rule (system_* by prefix, tenant_admin,
    // erasure_admin, accountability_reader — normalised as LDAP compares a cn)
    // plus the administrators / erasure_admins groups the doors alias into
    // core-only roles.
    static bool isReservedRole(const std::string& raw) {
        std::string r;
        try { Poco::URI::decode(raw, r); } catch (...) { r = raw; }
        return fileengine::tenant_roles::isRoleApiReservedName(r);
    }

    // Refused for EVERY caller, including one presenting system_admin.
    //
    // This used to let a system_admin through. That exemption is what S1
    // turned into an escalation: a tenant admin created a `system_admin` group
    // in their own tenant, was minted the role, and then wrote erasure_admin
    // into user_roles — a grant that outlived deleting the group. Since S1 no
    // path into this door can confer system_admin at all: password, OAuth,
    // refresh, key:secret and Basic roles all come from getRolesByTenant
    // (ou=tenants only, reserved names stripped), and bearer roles are
    // stripped again on every request (tokenRolesForTenant). This bridge has
    // NO deployment-tier source of roles (it never searches ou=system), so the
    // exemption would be dead code at best and a re-opened hole at worst.
    // Deployment operators administer these through the directory / the
    // management console, not through a tenant door's role API.
    bool refuseReservedRole(const AuthIdentity& /*id*/, const std::string& role,
                            HTTPServerResponse& resp) {
        if (!isReservedRole(role)) return false;
        sendJson(resp, HTTPResponse::HTTP_FORBIDDEN,
                 R"({"error":"reserved role: membership is managed in the directory"})");
        return true;
    }

    bool requireTenantAdmin(const AuthIdentity& id, HTTPServerResponse& resp) {
        for (const auto& r : id.roles)
            if (r == "administrators" || r == "tenant_admin" || r == "system_admin") return true;
        sendJson(resp, HTTPResponse::HTTP_FORBIDDEN, R"({"error":"admin role required"})");
        return false;
    }

    // Read-only, non-secret status of the configured commercial integration (§14.2),
    // for the admin Integrations panel. Admin-gated; never returns key material. The
    // list holds the single deployment integration when (partially) configured, else
    // is empty.
    void listIntegrations(HTTPServerResponse& resp, const AuthIdentity& id) {
        if (!requireTenantAdmin(id, resp)) return;
        const bool key_present = !cfg_.integration_public_key.empty();
        std::string body = "{\"integrations\":[";
        if (!cfg_.integration_issuer.empty() || key_present) {
            body += integrationStatusJson(cfg_.integration_issuer, cfg_.integration_audience,
                                          key_present, cfg_.integration_allowed_ips,
                                          cfg_.integration_allow_service);
        }
        body += "]}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // ---- role WRITES: forwarded to ldap_manager --------------------------
    // The directory is the authority for roles and membership, and ldap_manager
    // is its one writer: it holds the tenant-admin check, the reserved/system
    // name rule, the administrators guards, the role-name rule, the audit
    // write-ahead and the access-granted email. These routes used to write the
    // core's role table instead, which nothing reads, so a created role or a
    // grant answered success and then never appeared anywhere.
    //
    // The one check kept here is refuseReservedRole: it is STRICTER than
    // ldap_manager's (it also refuses administrators / erasure_admins), so the
    // REST door grants neither admin nor erasure rights. Those stay with the
    // tenant admin console.
    void createRole(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id) {
        std::string role = jsonField(readBody(req), "role");
        if (role.empty()) return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"missing 'role'"})");
        if (refuseReservedRole(id, role, resp)) return;
        Poco::JSON::Object body;
        body.set("name", role);
        std::ostringstream os; body.stringify(os);
        forwardRoleWrite(resp, id, "POST", "", os.str(), HTTPResponse::HTTP_CREATED,
                         "{\"role\":\"" + jsonEscape(role) + "\"}");
    }

    void deleteRole(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& role) {
        if (refuseReservedRole(id, role, resp)) return;
        forwardRoleWrite(resp, id, "DELETE", "/" + fileengine::role_forward::encodeSegment(role), "");
    }

    void assignUserToRole(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& role, const std::string& user) {
        if (refuseReservedRole(id, role, resp)) return;
        Poco::JSON::Object body;
        body.set("uid", user);
        std::ostringstream os; body.stringify(os);
        forwardRoleWrite(resp, id, "POST", "/" + fileengine::role_forward::encodeSegment(role) + "/members", os.str());
    }

    void removeUserFromRole(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& role, const std::string& user) {
        if (refuseReservedRole(id, role, resp)) return;
        forwardRoleWrite(resp, id, "DELETE",
                         "/" + fileengine::role_forward::encodeSegment(role) + "/members/" + fileengine::role_forward::encodeSegment(user), "");
    }

    // Send one role write to ldap_manager's /v1/admin/roles API as the caller.
    // The caller is authenticated already (bearer, Basic or key session), so the
    // bridge signs a 60-second token for that same identity and sign-in methods;
    // ldap_manager verifies it like any session. Success answers okStatus/okBody
    // (this door's own contract); a refusal passes ldap_manager's status through
    // with its reason as {"error": ...}. Never falls back to the core table.
    void forwardRoleWrite(HTTPServerResponse& resp, const AuthIdentity& id,
                          const std::string& method, const std::string& path,
                          const std::string& jsonBody,
                          HTTPResponse::HTTPStatus okStatus = HTTPResponse::HTTP_NO_CONTENT,
                          const std::string& okBody = "") {
        if (cfg_.ldap_manager_url.empty()) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"role administration unavailable: LDAP_MANAGER_URL is unset"})");
        }
        const std::string token = mintJwt(id.user, id.tenant, id.amr, nullptr, "",
                                          id.service_key_id, id.service_key_gen, "",
                                          kForwardTokenTtl);
        std::map<std::string, std::string> headers{
            {"Authorization", "Bearer " + token},
            {"X-Tenant", id.tenant},
            {"X-Forwarded-For", id.source_addr}};
        HttpClient client(10);
        HttpResult r = client.request(method, cfg_.ldap_manager_url + "/v1/admin/roles" + path,
                                      jsonBody, "application/json", headers);
        if (!r.ok) {
            webdav::warnLog("role write: ldap_manager unreachable (" + r.error + ")");
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"role administration unavailable"})");
        }
        if (r.status >= 200 && r.status < 300) {
            if (okBody.empty()) return sendStatus(resp, okStatus);
            return sendJson(resp, okStatus, okBody);
        }
        sendJson(resp, static_cast<HTTPResponse::HTTPStatus>(r.status),
                 "{\"error\":\"" + jsonEscape(fileengine::role_forward::refusalDetail(r.body, r.status)) + "\"}");
    }

    static constexpr long kForwardTokenTtl = 60;

    // ---- role READS: from the directory -----------------------------------
    // Scoped to the caller's tenant; reserved names are never listed.
    void getAllRoles(HTTPServerResponse& resp, const AuthIdentity& id) {
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"roles\":" + jsonArray(ldap_->listRoles(id.tenant)) + "}");
    }

    // GET /v1/roles/{role}/users[?limit=N] — the people in the role, in this
    // tenant (1..1000, default 500; "truncated" says there were more).
    void getUsersForRole(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id,
                         const std::string& role) {
        int limit = 500;
        for (const auto& kv : Poco::URI(req.getURI()).getQueryParameters()) {
            if (kv.first == "limit") { try { limit = std::stoi(kv.second); } catch (...) {} }
        }
        if (limit <= 0 || limit > 1000) limit = 500;
        bool truncated = false;
        auto users = ldap_->getRoleMembers(id.tenant, role, limit, &truncated);
        sendJson(resp, HTTPResponse::HTTP_OK, "{\"users\":" + jsonArray(users) +
                 ",\"truncated\":" + (truncated ? "true" : "false") + "}");
    }

    // GET /v1/users/{user}/roles — that person's roles in THIS tenant, as the
    // doors resolve them (reserved names dropped, tenant_admin / erasure_admin
    // derived). [] for someone who is not a member here.
    void getRolesForUser(HTTPServerResponse& resp, const AuthIdentity& id, const std::string& user) {
        auto byTenant = ldap_->getRolesByTenant(user);
        auto it = byTenant.find(id.tenant);
        std::vector<std::string> roles;
        if (it != byTenant.end()) roles = effectiveRoles(it->second);
        sendJson(resp, HTTPResponse::HTTP_OK, "{\"roles\":" + jsonArray(roles) + "}");
    }

    // GET /v1/principals?q=<prefix>&types=role,claim,user&limit=<n>
    // Type-ahead source for the ACL editor. Returns the roles, claims, and users
    // whose identifier begins (case-insensitively) with `q`. `types` selects
    // which categories to include (comma-separated; default all three); `limit`
    // caps each category. Roles come from core's role registry (filtered here),
    // claims from core's ACL claim catalog (ListClaims), users from LDAP.
    void searchPrincipals(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id) {
        std::string q, typesParam;
        int limit = 20;
        for (const auto& kv : Poco::URI(req.getURI()).getQueryParameters()) {
            if (kv.first == "q" || kv.first == "prefix") q = kv.second;
            else if (kv.first == "types") typesParam = kv.second;
            else if (kv.first == "limit") { try { limit = std::stoi(kv.second); } catch (...) {} }
        }
        if (limit <= 0 || limit > 100) limit = 20;

        bool wantRoles = true, wantClaims = true, wantUsers = true;
        if (!typesParam.empty()) {
            wantRoles = wantClaims = wantUsers = false;
            for (auto& t : webdav::splitString(typesParam, ',')) {
                if (t == "role" || t == "roles")  wantRoles = true;
                else if (t == "claim" || t == "claims") wantClaims = true;
                else if (t == "user" || t == "users")   wantUsers = true;
            }
        }

        std::vector<std::string> roles, claims, users;

        if (wantRoles) {
            // Roles are LDAP groupOfNames under the tenant's subtree — the same set
            // authorization resolves from and the admin console manages. (Formerly
            // sourced from core's role registry, which never sees LDAP-created
            // roles, so tenant roles like "engineering" never appeared.) The LDAP
            // search already does the prefix match, cap, and sort.
            roles = ldap_->searchRoles(id.tenant, q, limit);
        }

        if (wantClaims) {
            fileengine_rpc::ListClaimsRequest rq;
            fillAuth(rq.mutable_auth(), id);
            rq.set_prefix(q);
            rq.set_limit(limit);
            auto r = grpc_->listClaims(rq);
            if (!r.success()) return mapError(resp, r.error());
            claims.assign(r.claims().begin(), r.claims().end());
        }

        if (wantUsers && ldap_) {
            users = ldap_->searchUsers(q, limit);
        }

        std::string body = "{\"users\":" + jsonArray(users) +
                           ",\"roles\":" + jsonArray(roles) +
                           ",\"claims\":" + jsonArray(claims) + "}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // --- admin ---
    // Both admin-only (S3): the core checks only this bridge's own service
    // capability, so without the gate any signed-in member could read the
    // tenant's storage figures and kick a sync.
    // The caller's own workspace, by class (F4). This used to be the host's
    // cache disk, which every tenant shares and which says nothing about the
    // workspace's own content. Tenant admins only (S3).
    void storageUsage(HTTPServerResponse& resp, const AuthIdentity& id) {
        if (!requireTenantAdmin(id, resp)) return;
        fileengine_rpc::TenantStorageRequest rq;
        rq.set_tenant(id.tenant);
        fillAuth(rq.mutable_auth(), id);
        auto r = grpc_->getTenantStorage(rq);
        if (!r.success()) return mapError(resp, r.error());
        auto cls = [](const fileengine_rpc::TenantStorageClass& c) {
            return "{\"bytes\":" + std::to_string(c.bytes()) +
                   ",\"files\":" + std::to_string(c.files()) +
                   ",\"versions\":" + std::to_string(c.versions()) + "}";
        };
        std::string body = "{\"active\":" + cls(r.active()) +
                           ",\"deleted\":" + cls(r.deleted()) +
                           ",\"renditions\":" + cls(r.renditions()) +
                           ",\"measured_at\":" + std::to_string(r.measured_at()) + "}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // Retired (F3). The core never did anything with it; sync runs on its own.
    // 410 rather than 404 so an old client learns it is gone, not mistyped.
    void triggerSync(HTTPServerResponse& resp, const AuthIdentity& id) {
        if (!requireTenantAdmin(id, resp)) return;
        sendJson(resp, HTTPResponse::HTTP_GONE,
                 R"({"error":"sync_retired","detail":"object-store sync runs automatically"})");
    }

    // --- OAuth2 login (BFF) ---

    // Tenant resolution shared with Basic auth: X-Tenant > host subdomain > default.
    // Pure logic lives in webdav::resolveTenant (unit-tested in test_utils.cpp).
    std::string resolveTenant(HTTPServerRequest& req) {
        return webdav::resolveTenant(req.get("X-Tenant", ""), req.getHost());
    }

    // A return URL is allowed only if it begins with a configured prefix. Without
    // this, the callback would hand a valid bridge token to any attacker URL.
    // Pure logic lives in webdav::returnUrlAllowed (unit-tested in test_utils.cpp).
    bool returnAllowed(const std::string& url) {
        return webdav::returnUrlAllowed(cfg_.oauth_return_allowlist, url);
    }

    void oauthStart(HTTPServerRequest& req, HTTPServerResponse& resp, const std::string& provider) {
        const OAuthProviderConfig* cfg = oauth_ ? oauth_->get(provider) : nullptr;
        if (!cfg) return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"unknown provider"})");

        std::string return_to;
        for (const auto& kv : Poco::URI(req.getURI()).getQueryParameters()) {
            if (kv.first == "return_to") return_to = kv.second;
        }
        if (return_to.empty()) {  // default to the first configured prefix
            auto prefixes = webdav::splitString(cfg_.oauth_return_allowlist, ',');
            if (!prefixes.empty()) return_to = webdav::trim(prefixes[0]);
        }
        if (return_to.empty() || !returnAllowed(return_to)) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"return_to not allowed"})");
        }

        std::string verifier = randomCodeVerifier();
        std::string challenge = pkceChallengeS256(verifier);
        // OIDC nonce: bind the id_token to this login (verified in the callback).
        std::string nonce = randomCodeVerifier();

        OAuthState st;
        st.provider = provider;
        st.code_verifier = verifier;
        st.nonce = nonce;
        st.tenant = resolveTenant(req);
        if (st.tenant.empty()) return invalidTenant(resp);  // malformed X-Tenant
        st.return_to = return_to;
        std::string state = oauth_states_->create(std::move(st));

        resp.redirect(oauth_->buildAuthorizeUrl(*cfg, state, challenge, nonce),
                      HTTPResponse::HTTP_FOUND);
    }

    void oauthCallback(HTTPServerRequest& req, HTTPServerResponse& resp, const std::string& provider) {
        std::string code, state, idp_error;
        for (const auto& kv : Poco::URI(req.getURI()).getQueryParameters()) {
            if (kv.first == "code") code = kv.second;
            else if (kv.first == "state") state = kv.second;
            else if (kv.first == "error") idp_error = kv.second;
        }

        // state is the CSRF + replay + binding token; consume it exactly once.
        OAuthState st;
        if (state.empty() || !oauth_states_->consume(state, st)) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"invalid or expired state"})");
        }
        if (st.provider != provider) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"provider mismatch"})");
        }
        if (!idp_error.empty() || code.empty()) {
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"authorization denied"})");
        }

        const OAuthProviderConfig* cfg = oauth_->get(provider);
        if (!cfg) return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"unknown provider"})");

        std::string access_token, id_token, err;
        if (!oauth_->exchangeCode(*cfg, code, st.code_verifier, access_token, id_token, err)) {
            webdav::warnLog("oauth: code exchange failed for '" + provider + "': " + err);
            return sendJson(resp, HTTPResponse::HTTP_BAD_GATEWAY, R"({"error":"token exchange failed"})");
        }

        VerifiedIdentity vid;
        if (cfg->verify_id_token) {
            // Authoritative: verify the signed id_token (JWKS signature + iss + aud +
            // exp + our nonce). The subject/email come from the verified token; if
            // the IdP omits email from the id_token, complement it from userinfo.
            if (id_token.empty()) {
                webdav::warnLog("oauth: provider '" + provider + "' returned no id_token");
                return sendJson(resp, HTTPResponse::HTTP_BAD_GATEWAY,
                                R"({"error":"provider returned no id_token"})");
            }
            if (!oauth_->verifyIdToken(*cfg, id_token, st.nonce, vid, err)) {
                webdav::warnLog("oauth: id_token verification failed for '" + provider + "': " + err);
                return sendJson(resp, HTTPResponse::HTTP_BAD_GATEWAY,
                                R"({"error":"id_token verification failed"})");
            }
            if (vid.email.empty()) {
                VerifiedIdentity u;
                std::string uerr;
                if (oauth_->fetchIdentity(*cfg, access_token, u, uerr)) {
                    vid.email = u.email;
                    vid.email_verified = vid.email_verified || u.email_verified;
                }
            }
        } else if (!oauth_->fetchIdentity(*cfg, access_token, vid, err)) {
            webdav::warnLog("oauth: identity fetch failed for '" + provider + "': " + err);
            return sendJson(resp, HTTPResponse::HTTP_BAD_GATEWAY, R"({"error":"identity lookup failed"})");
        }
        if (!vid.email_verified) {
            return sendJson(resp, HTTPResponse::HTTP_FORBIDDEN, R"({"error":"email not verified by provider"})");
        }

        // Map the verified email to the LDAP identity so OAuth and Basic logins
        // resolve to the same uid/roles for gRPC ACL purposes.
        const std::string ip = clientIp(req);
        webdav::UserInfo info = ldap_->getUserInfoByEmail(vid.email);
        if (!info.authenticated || info.user_id.empty()) {
            audit_->emitAuth("login_failure", "denied", vid.email, st.tenant, ip);  // best-effort
            return sendJson(resp, HTTPResponse::HTTP_FORBIDDEN, R"({"error":"no matching user"})");
        }

        // Fail-closed audit (B): OAuth logins are recorded like Basic logins —
        // do not issue a session we cannot audit (when auditing is enabled).
        if (!audit_->emitAuth("login_success", "ok", info.user_id, st.tenant, ip)) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");
        }
        // Federated login: the second factor (if any) is enforced by the external
        // IdP, so the session records amr=["oauth"] and is not sent through the
        // bridge's own TOTP/email challenge.
        std::string jti;
        std::string token = mintJwt(info.user_id, st.tenant, {"oauth"}, &jti);
        recordSession(st.tenant, info.user_id, jti, ip);

        // Token returned in the URL fragment (not the query) so it is not sent to
        // the SPA's server or leaked via Referer. The SPA scrubs it from history.
        std::string sep = st.return_to.find('#') == std::string::npos ? "#" : "&";
        std::string location = st.return_to + sep + "token=" + webdav::urlEncode(token) +
                               "&token_type=Bearer&expires_in=" + std::to_string(cfg_.token_ttl);
        resp.redirect(location, HTTPResponse::HTTP_FOUND);
    }

    // True iff the token attests membership in `tenant`: it must appear as a key
    // in the {tenant:[roles]} map, which is built from getRolesByTenant — i.e.
    // the tenants the user actually has roles in. We deliberately do NOT trust
    // the token's active `tenant` claim as a membership proof: issueToken sets it
    // from the request context (host/X-Tenant/default), which can name a tenant
    // the user is not a member of (e.g. the "default" fallback on a bare host).
    // (Security review M3.)
    static bool tokenTenantMember(const Poco::JSON::Object::Ptr& claims, const std::string& tenant) {
        if (tenant.empty()) return false;
        Poco::JSON::Object::Ptr rolesObj = claims->getObject("roles");
        return rolesObj && rolesObj->has(tenant);
    }

    void invalidTenant(HTTPServerResponse& resp) {
        webdav::debugLog("request: refused a malformed X-Tenant header");
        sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                 R"({"error":"invalid tenant","code":"invalid_tenant"})");
    }

    void forbidTenant(HTTPServerResponse& resp, const std::string& tenant) {
        webdav::debugLog("authenticate: tenant membership denied for '" + tenant + "'");
        sendJson(resp, HTTPResponse::HTTP_FORBIDDEN,
                 R"({"error":"not a member of the requested tenant"})");
    }

    // Authenticate via a signed Bearer token (no LDAP) or HTTP Basic (LDAP), and
    // enforce that the caller is a member of the selected tenant. Emits the
    // response (401/403) itself on failure and returns false.
    bool authenticate(HTTPServerRequest& req, HTTPServerResponse& resp, AuthIdentity& out) {
        std::string h = req.get("Authorization", "");
        if (h.compare(0, 7, "Bearer ") == 0) {
            // Verify the signed JWT locally (signature + exp) — no state lookup.
            Poco::JSON::Object::Ptr claims;
            std::string err;
            long now = static_cast<long>(std::time(nullptr));
            if (!jwt::verify(webdav::trim(h.substr(7)), cfg_.jwt_secret, now, claims, err)) {
                webdav::debugLog("authenticate: JWT rejected: " + err);
                unauthorized(req, resp);
                return false;
            }
            // Signature and exp are satisfied — but that is all a stateless JWT
            // can tell us, and it is not enough to say the session still exists.
            // Ask the denylist whether this jti was signed out.
            //
            // FIRST, before mfa_pending / typ / tenant-membership: those answer
            // "what is this token allowed to do", and there is no point asking
            // that about a token that is no longer anyone's. A jti we cannot get
            // a verdict on is refused, not waved through — see token_denylist.h.
            {
                const std::string jti = claims->optValue<std::string>("jti", std::string());
                if (!denylist_->permits(jti)) {
                    webdav::debugLog("authenticate: rejected a revoked token (jti " + jti + ")");
                    // Worth recording: a revoked token being presented is either a
                    // client that has not noticed it was signed out, or a copy of
                    // one that outlived the session. Best-effort — a token that
                    // must not be honoured is not honoured because the audit sink
                    // is busy.
                    audit_->emitAuth("token_revoked_use", "denied",
                                     claims->optValue<std::string>("sub", std::string()),
                                     claims->optValue<std::string>("tenant", std::string()),
                                     clientIp(req));
                    unauthorized(req, resp);
                    return false;
                }
            }
            // A pre-auth challenge token (issued before the 2FA step) carries no
            // roles and MUST NOT reach any resource — reject it here (defence in
            // depth; it also has no roles, so it would authorize nothing anyway).
            if (claims->optValue<bool>("mfa_pending", false)) {
                webdav::debugLog("authenticate: rejected mfa_pending token on a resource path");
                unauthorized(req, resp);
                return false;
            }
            // A download ticket travels in a URL — browser history, referrers,
            // proxy logs. It is scoped to one file and lives for seconds, and
            // this is what keeps it that way: presented as a bearer it opens
            // NOTHING. Same shape as the mfa_pending guard above, and for the
            // same reason: a credential minted for one narrow purpose must not
            // be accepted for a broader one.
            if (isTicketType(claims->optValue<std::string>("typ", std::string()))) {
                webdav::debugLog("authenticate: rejected a ticket used as a bearer");
                unauthorized(req, resp);
                return false;
            }
            // Per-request tenant selection: an X-Tenant header picks which tenant's
            // roles apply (from the token's {tenant:[roles]} map); otherwise the
            // token's default `tenant` claim is used.
            std::string activeTenant = claims->optValue<std::string>("tenant", std::string());
            std::string xt = req.get("X-Tenant", "");
            if (!xt.empty()) {
                // Same tenant-name rule as every other tenant input (lower-cased,
                // [a-z0-9_]); a reserved name stays as it was (refused below as
                // not a member). handleV1 already refused a malformed header.
                activeTenant = webdav::normalizeTenantName(xt);
                if (activeTenant.empty()) {
                    invalidTenant(resp);
                    return false;
                }
            }
            // Per-user revocation epoch (suspend contract, Phase 2 §2): the tenant
            // asked about is the one this request ACTS in. Before the membership
            // check — the token's roles map still names the tenant the suspension
            // removed the person from, and the honest answer is "revoked", not
            // "not a member".
            if (!userEpochPermits(req, resp, claims, {activeTenant})) return false;
            // M3: the client cannot pick a tenant it is not a member of.
            if (!tokenTenantMember(claims, activeTenant)) {
                forbidTenant(resp, activeTenant);
                return false;
            }
            identityFromClaims(claims, activeTenant, out);
            out.bearer_claims = claims;
            out.source_addr = clientIp(req);  // forwarded to the core for audit
            // Per-tenant 2FA enforcement on tenant switch (PROPOSAL §4.6): 2FA
            // enrollment is per-user, but the requirement to USE it is per-tenant.
            // A password-only session that becomes active in a tenant which
            // requires 2FA is refused here, so the SPA forces a fresh login (which
            // runs the challenge). Sessions that already cleared a second factor
            // satisfy any requiring tenant. Applies to the bearer (SPA) path only;
            // Basic-auth API/WebDAV is covered by its own (IP-binding) track.
            // A remembered-device sign-in counts only in the tenant it was made in
            // (SPEC_remember_device D10).
            if (cfg_.mfa_enabled
                && !fileengine::session_amr::satisfiesSecondFactorIn(
                       out.amr, claims->optValue<std::string>("tenant", std::string()), activeTenant)
                && tenantRequires2fa(out.user, activeTenant)) {
                sendJson(resp, HTTPResponse::HTTP_FORBIDDEN,
                         "{\"error\":\"2fa_required\",\"tenant\":\"" + activeTenant + "\"}");
                return false;
            }
            return true;
        }
        if (!authenticateBasic(req, out)) {
            if (!out.tenantRefusalCode.empty()) {
                // The password was right; the tenant does not admit. 403 with a
                // reason, not 401 — §3.4c property 4.
                tenantRefused(resp, out.tenantRefusalCode, out.tenantRefusalReason);
                return false;
            }
            unauthorized(req, resp);
            return false;
        }
        out.source_addr = clientIp(req);  // forwarded to the core for audit
        // Verify LDAP membership of the resolved tenant on EVERY Basic request,
        // whatever chose the tenant. The earlier form gated this behind "X-Tenant
        // was sent", on the assumption that the host subdomain is set by the
        // trusted proxy and needs no check. That assumption is wrong for
        // authorization: the proxy forwards the request Host and routes any
        // <tenant>.<base> to this bridge, but it does NOT restrict which tenant a
        // given user may address — so a member of tenant A could reach tenant B
        // simply by using B's own URL (or a spoofed Host when the bridge is hit
        // directly), and read-by-default then handed them a baseline READ of B's
        // tree. The bearer path already checks membership unconditionally
        // (tokenTenantMember); this makes the Basic path symmetric. Host still
        // selects the tenant — it just no longer authorizes access to it.
        //
        // Membership is "holds a non-reserved group in this tenant" — the roles
        // authenticateBasic resolved for out.tenant (S11). Same answer the token
        // map gives the bearer path, from the same lookup.
        if (out.roles.empty()) {
            forbidTenant(resp, out.tenant);
            return false;
        }
        return true;
    }

    // HTTP Basic -> LDAP bind. Tenant: X-Tenant header > host subdomain >
    // "default". Returns false on missing/invalid credentials.
    bool authenticateBasic(HTTPServerRequest& req, AuthIdentity& out) {
        std::string h = req.get("Authorization", "");
        if (h.size() < 6 || h.compare(0, 6, "Basic ") != 0) return false;
        std::istringstream iss(webdav::trim(h.substr(6)));
        Poco::Base64Decoder dec(iss);
        std::string creds((std::istreambuf_iterator<char>(dec)), std::istreambuf_iterator<char>());
        auto colon = creds.find(':');
        if (colon == std::string::npos) return false;
        std::string user = creds.substr(0, colon);
        std::string pass = creds.substr(colon + 1);

        // Record the attempted identity up front so a caller (issueToken) can
        // audit a login_failure with the username even when the bind fails.
        out.user = user;

        webdav::UserInfo info = ldap_->authenticateUser(user, pass);
        if (!info.authenticated) return false;

        out.user = info.user_id.empty() ? user : info.user_id;

        // Through resolveTenant, NOT the raw header. Taking the header directly
        // bypassed the reserved-label check: a tenant that happened to be named
        // like the sign-in origin would have been honoured here, which is
        // exactly what reserving the label exists to prevent. The bearer path
        // already went through resolveTenant; this one did not.
        out.tenant = webdav::resolveTenant(req.get("X-Tenant", ""), req.getHost());
        if (out.tenant.empty()) {
            // A malformed X-Tenant (handleV1 answers it with 400 first). Never
            // fall back to "default": the caller asked for a tenant explicitly.
            out.tenantRefusalCode = "invalid_tenant";
            out.tenantRefusalReason = "invalid tenant";
            return false;
        }

        // S11: the roles of THIS tenant, never the union. info.roles is merged
        // across every tenant the user is in (collectTenantGroupRoles searches
        // all of ou=tenants), so an administrator of tenant A who was an
        // ordinary member of B was tenant_admin in B over Basic — the bug class
        // fixed for the bearer path in 1.9.17. Same source as the token map
        // (getRolesByTenant, reserved names already stripped), stripped again
        // here. EMPTY MEANS NOT A MEMBER: authenticate() refuses it; issueToken
        // re-picks a tenant the user is in and mints from LDAP afresh.
        out.roles = fileengine::tenant_roles::rolesInTenant(
            ldap_->getRolesByTenant(out.user), out.tenant);

        // §3.4c: only a `live` tenant admits. Checked HERE as well as at the
        // token mint, because a Basic request never goes through the mint — a
        // check in one place would leave curl, the CLI and every integration
        // path open to a suspended tenant.
        {
            std::string code, reason;
            if (!tenantAdmits(out.tenant, code, reason)) {
                out.tenantRefusalCode = code;
                out.tenantRefusalReason = reason;
                return false;
            }
        }
        return true;
    }

    // ── the tenant-state gate (§3.4c) ──────────────────────────────────────
    //
    // ONE implementation, called from every authentication path in this door:
    // the token mint, the Basic path, and the Bearer path. Three call sites and
    // one rule, because §3.4c's warning is about N subtly different checks —
    // and within a door the same hazard applies as between them.
    //
    // CACHED, briefly. §3.4c property 3: "A lookup per request is unnecessary; a
    // long cache means a suspension takes effect whenever it feels like it." The
    // same shape convert_search_ai uses for permissions: TTL-bounded, and short
    // enough that a suspension bites in seconds rather than at token expiry.
    // Event-driven invalidation (`tenant.state_changed`) is the next step and
    // would make it immediate; the TTL is the floor, not the design.
    //
    // FAILS CLOSED on every error path. A state that cannot be determined
    // refuses, because "allow on error" is exactly how a suspended tenant gets
    // admitted.
    bool tenantAdmits(const std::string& tenant, std::string& code, std::string& reason) {
        using namespace fileengine::tenant_state;
        if (tenant.empty()) {
            code = "tenant_state_unknown";
            reason = refusal_reason("", false);
            return false;
        }

        struct Entry { std::time_t until; bool admits; std::string code, reason; };
        static std::mutex mu;
        static std::map<std::string, Entry> cache;
        const std::time_t now = std::time(nullptr);
        {
            std::lock_guard<std::mutex> lk(mu);
            auto it = cache.find(tenant);
            if (it != cache.end() && now < it->second.until) {
                code = it->second.code;
                reason = it->second.reason;
                return it->second.admits;
            }
        }

        std::string state;
        bool ok = false;
        try {
            fileengine_rpc::TenantStateRequest rq;
            rq.set_tenant(tenant);
            auto rs = grpc_->getTenantState(rq);
            if (rs.success()) {
                if (!rs.found()) {
                    // Distinct from suspended: no registry row at all.
                    state = "";
                    ok = false;
                } else {
                    state = rs.state();
                    ok = true;
                }
            }
        } catch (const std::exception& e) {
            webdav::warnLog(std::string("tenantAdmits: state lookup threw for '") +
                            tenant + "': " + e.what());
            ok = false;
        }

        const bool admits = admits_or_refuses_unknown(state, ok);
        code = refusal_code(state, ok);
        reason = refusal_reason(state, ok);
        if (!admits) {
            webdav::warnLog("tenant-state gate REFUSED tenant '" + tenant + "': " +
                            (reason.empty() ? std::string("refused") : reason));
        }
        {
            std::lock_guard<std::mutex> lk(mu);
            // A REFUSAL is cached for a shorter time than an admission. Getting a
            // tenant back into service should not wait on a cache, while a
            // suspension already bit the moment it was read.
            cache[tenant] = Entry{now + (admits ? 60 : 10), admits, code, reason};
        }
        return admits;
    }

    // The refusal itself. 403 rather than 401: the credentials were fine, and a
    // 401 would make a browser or CLI re-prompt for a password that was never
    // the problem.
    void tenantRefused(HTTPServerResponse& resp, const std::string& code,
                       const std::string& reason) {
        sendJson(resp, HTTPResponse::HTTP_FORBIDDEN,
                 std::string("{\"error\":\"") + jsonEscape(reason) +
                 "\",\"code\":\"" + jsonEscape(code) + "\"}");
    }

    // 401 for a session ended by a suspension (the per-user revocation epoch).
    // Named in the body so a client can tell it from a bad or expired token.
    void sessionRevoked(HTTPServerRequest& req, HTTPServerResponse& resp) {
        (void)req;
        sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                 R"({"error":"session revoked","error_description":"session revoked"})");
    }

    // The epoch check for a verified token acting in each of `tenants`. Emits the
    // 401 itself and returns false on refusal: `session revoked` when the epoch
    // refused it, the generic 401 when the store could not answer (fail closed).
    bool userEpochPermits(HTTPServerRequest& req, HTTPServerResponse& resp,
                          const Poco::JSON::Object::Ptr& claims,
                          const std::vector<std::string>& tenants) {
        Revocation v = Revocation::Allowed;
        if (user_revocation::claimsPermitted(*denylist_, claims, tenants, &v)) return true;
        const std::string sub = claims->optValue<std::string>("sub", std::string());
        webdav::debugLog("authenticate: refused a token by the revocation epoch for " + sub);
        // Best-effort, like token_revoked_use: a token that must not be honoured
        // is not honoured because the audit sink is busy.
        audit_->emitAuth("token_revoked_use", "denied", sub,
                         tenants.empty() ? std::string() : tenants.front(), clientIp(req));
        if (v == Revocation::Revoked) sessionRevoked(req, resp);
        else unauthorized(req, resp);
        return false;
    }

    void unauthorized(HTTPServerRequest& req, HTTPServerResponse& resp) {
        // A browser reacts to `WWW-Authenticate: Basic` by taking over Basic auth
        // itself — popping its native credentials dialog and re-sending a
        // remembered (possibly wrong) password — which hijacks the SPA login: the
        // user sees the browser prompt instead of our own "wrong password" error,
        // and never reaches the 2FA step. Browsers set Sec-Fetch-*/Origin on every
        // request, so only advertise the Basic challenge to genuine non-browser
        // HTTP clients (curl/CLI) that rely on it; the SPA just reads the 401 JSON.
        const bool fromBrowser = !req.get("Sec-Fetch-Mode", "").empty()
                              || !req.get("Sec-Fetch-Site", "").empty()
                              || !req.get("Origin", "").empty()
                              || !req.get("X-Requested-With", "").empty();
        if (!fromBrowser) resp.set("WWW-Authenticate", "Basic realm=\"FileEngine\"");
        sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED, R"({"error":"authentication required"})");
    }

    // Build a signed HS256 JWT carrying the user's identity and their roles in
    // EVERY tenant they belong to ({tenant:[roles]}). `activeTenant` is recorded
    // as the token's default tenant context. Roles are resolved live from LDAP.
    // `amr` records the authentication methods that produced this session (RFC
    // 8176-style): ["pwd"] for a password-only login, and once a second factor is
    // verified the descriptive method name is appended —
    // ["pwd","totp"|"email"|"recovery"] (or ["oauth"] for a federated login).
    //
    // `serviceKeyId`/`serviceKeyGen` mark a session minted from a generated
    // key:secret; `serviceKeyName` is the label its owner gave the key (`skname`),
    // which csai lists that application's headless runs under. A key is bound to ONE tenant, so its session carries roles for
    // that tenant only — with the full map, X-Tenant (and every downstream door
    // reading the map) would let a single-tenant key act in all the user's tenants.
    std::string mintJwt(const std::string& user, const std::string& activeTenant,
                        const std::vector<std::string>& amr = {"pwd"},
                        std::string* outJti = nullptr,
                        const std::string& aip = "",
                        const std::string& serviceKeyId = "",
                        const std::string& serviceKeyGen = "",
                        const std::string& serviceKeyName = "",
                        long ttlSeconds = 0) {
        auto byTenant = ldap_->getRolesByTenant(user);
        if (!serviceKeyId.empty())
            byTenant = fileengine::service_key::rolesForKeySession(byTenant, activeTenant);

        // A session minted at the shared LOGIN origin has no tenant from its
        // host — "login" is reserved, so resolveTenant yields nothing and the
        // caller passes "default". That is a guess, and for a user with no
        // access to "default" it produces a token whose own active tenant it is
        // not a member of: every later call 403s on the membership check until
        // an X-Tenant header happens to be sent.
        //
        // So when the guessed tenant is not one of the user's, fall back to
        // their first. The map is ordered, so "first" is stable rather than
        // arbitrary, and it is also the sensible landing place for a first-time
        // sign-in that has no remembered workspace yet.
        std::string tenant = activeTenant;
        if (!byTenant.empty() && byTenant.find(tenant) == byTenant.end())
            tenant = byTenant.begin()->first;

        Poco::JSON::Object::Ptr claims = new Poco::JSON::Object();
        long now = static_cast<long>(std::time(nullptr));
        claims->set("iss", cfg_.jwt_issuer);
        claims->set("sub", user);
        claims->set("email", user);
        claims->set("tenant", tenant);
        claims->set("iat", static_cast<Poco::Int64>(now));
        claims->set("exp", static_cast<Poco::Int64>(now + (ttlSeconds > 0 ? ttlSeconds : cfg_.token_ttl)));
        std::string jti = randomCodeVerifier();
        if (outJti) *outJti = jti;
        claims->set("jti", jti);
        // `aip` binds a token minted via integration exchange to the integration's
        // caller IP (defense-in-depth alongside the assertion's IP allow-list).
        if (!aip.empty()) claims->set("aip", aip);
        if (!serviceKeyId.empty()) {
            claims->set("skid", serviceKeyId);
            claims->set("skgen", serviceKeyGen);
            // Bounded: the label is free text the user typed, and it rides in
            // every request's Authorization header for the life of the session.
            if (!serviceKeyName.empty()) claims->set("skname", serviceKeyName.substr(0, 120));
        }

        Poco::JSON::Object::Ptr rolesObj = new Poco::JSON::Object();
        for (const auto& kv : byTenant) {
            Poco::JSON::Array::Ptr arr = new Poco::JSON::Array();
            for (const auto& r : kv.second) arr->add(r);
            rolesObj->set(kv.first, arr);
        }
        claims->set("roles", rolesObj);

        Poco::JSON::Array::Ptr amrArr = new Poco::JSON::Array();
        for (const auto& m : amr) amrArr->add(m);
        claims->set("amr", amrArr);
        return jwt::sign(claims, cfg_.jwt_secret);
    }

    // ---- download tickets -----------------------------------------------
    // A browser navigation cannot set an Authorization header, so a streaming
    // download (one that lands straight on disk instead of being buffered into
    // a Blob by XHR) needs its credential in the URL. This mints one that is
    // deliberately almost useless if it leaks:
    //
    //   * scoped to ONE file uid (`dl`) — it opens nothing else;
    //   * seconds-long `exp`;
    //   * marked `typ: "download"`, and authenticate() REFUSES that marker, so
    //     a leaked download URL can never be replayed as a session.
    //
    // It carries the caller's own identity and roles, so it is not an
    // escalation — it is a time-boxed, narrowed re-presentation of authority
    // the caller already had. The core still enforces READ on the actual
    // download, exactly as it would for the bearer path.
    // The claims are built by ticket_claims.h, which says what makes a ticket
    // safe to put in a URL; this signs one for the caller. `sid` binds it to the
    // session that minted it, so signing out revokes the tickets it handed out.
    std::string mintTicket(const AuthIdentity& id, const std::string& uid,
                           const std::string& typ, long ttl,
                           const std::string& mediaType = std::string()) {
        long now = static_cast<long>(std::time(nullptr));
        auto claims = buildTicketClaims(cfg_.jwt_issuer, id.user, id.tenant, id.roles, uid,
                                        typ, id.session_jti, now, ttl);
        if (!mediaType.empty()) claims->set("mt", mediaType);
        return jwt::sign(claims, cfg_.jwt_secret);
    }

    void downloadTicket(HTTPServerResponse& resp, const AuthIdentity& id,
                        const std::string& uid) {
        const std::string t = mintTicket(id, uid, "download", cfg_.download_ticket_ttl);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"ticket\":\"" + t + "\",\"expires_in\":" +
                 std::to_string(cfg_.download_ticket_ttl) + "}");
    }

    // ---- folder as a ZIP ----------------------------------------------------
    // GET /v1/dirs/{uid}/archive streams the folder's whole tree, as the caller,
    // as one ZIP — written straight to the socket while it is read from the
    // core, so the bridge never holds more than one chunk of it and nothing
    // touches disk (zip_stream.h says why the format allows that). nginx has
    // proxy_buffering off on /api/, which is what keeps the edge from spooling
    // the response into its own temp files instead.
    //
    // Two passes, deliberately:
    //   1. a WALK (ListDirectory only — one RPC per folder) that builds the
    //      member list and enforces the caps, so an oversized folder is refused
    //      with a 413 before a single byte is committed;
    //   2. the STREAM: per file, a Stat (which is the caller's READ check and
    //      pins the exact version) and then StreamFileDownload of that version.
    //      A file that has become unreadable or vanished since the walk is
    //      skipped — its local header is only written once its first frame has
    //      arrived, so there is nothing to undo — and named in a report entry.
    //
    // A failure after a file's bytes have STARTED cannot be skipped (a partial
    // member would be silently truncated content), so it aborts the whole
    // transfer: the socket is shut down without the terminating chunk, and the
    // browser reports a failed download rather than saving a broken archive.
    static std::atomic<int>& archivesInFlight() {
        static std::atomic<int> n{0};
        return n;
    }

    // An optional selection from the request body (archive_selection.h). False
    // = a 400 has been sent. `sel` empty and true = no selection (whole folder).
    bool readArchiveSelection(HTTPServerRequest& req, HTTPServerResponse& resp,
                              std::set<std::string>& sel) {
        std::string body;
        {
            std::istream& in = req.stream();
            char buf[16384];
            while (in) {
                in.read(buf, sizeof buf);
                body.append(buf, static_cast<size_t>(in.gcount()));
                if (body.size() > archive::kMaxSelectionBody) {
                    sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"selection is too large"})");
                    return false;
                }
            }
        }
        std::string err;
        if (archive::parseSelection(req.getContentType(), body, sel, err) == archive::SelectionParse::Invalid) {
            sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, "{\"error\":\"" + jsonEscape(err) + "\"}");
            return false;
        }
        return true;
    }

    // The first selected uid that is not a direct child of the folder in
    // `listing`, or "" when all are. A selection is a subset of ONE folder's
    // children — never an arbitrary set of uids — so the archive's name (the
    // folder's) and its layout (each item at the top) both mean something.
    static std::string firstNotInFolder(const std::set<std::string>& sel,
                                        const fileengine_rpc::ListDirectoryResponse& listing) {
        std::set<std::string> kids;
        for (const auto& e : listing.entries()) kids.insert(e.uid());
        for (const auto& u : sel) if (!kids.count(u)) return u;
        return "";
    }

    void archiveTicket(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id,
                       const std::string& rawUid) {
        // Stat first, as the caller, so a ticket is only minted for a folder the
        // caller can see — and not for a file, which this route cannot stream.
        fileengine_rpc::StatRequest sq;
        sq.set_uid(rawUid == "root" ? "" : rawUid);
        fillAuth(sq.mutable_auth(), id);
        auto st = grpc_->stat(sq);
        if (!st.success() && rawUid != "root") return mapError(resp, st.error());
        if (st.success() && st.info().type() != fileengine_rpc::DIRECTORY)
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"not a folder"})");
        // A selection is checked HERE as well as at download time: the SPA
        // downloads through a form submitted into a hidden frame, where an
        // error response would be invisible, so whatever can be refused is
        // refused while the SPA can still show it.
        std::set<std::string> sel;
        if (!readArchiveSelection(req, resp, sel)) return;
        if (!sel.empty()) {
            fileengine_rpc::ListDirectoryRequest lq;
            lq.set_uid(rawUid == "root" ? "" : rawUid);
            fillAuth(lq.mutable_auth(), id);
            auto lr = grpc_->listDirectory(lq);
            if (!lr.success()) return mapError(resp, lr.error());
            const std::string stray = firstNotInFolder(sel, lr);
            if (!stray.empty())
                return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                                "{\"error\":\"not an item in this folder\",\"uid\":\"" + jsonEscape(stray) + "\"}");
        }
        // The ticket opens the folder; the selection travels with the download
        // request, not in the ticket. A ticket for the whole folder already
        // reaches every item a selection of it could name, so binding the two
        // would add nothing.
        const std::string t = mintTicket(id, rawUid, "archive", cfg_.download_ticket_ttl);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"ticket\":\"" + t + "\",\"expires_in\":" +
                 std::to_string(cfg_.download_ticket_ttl) + "}");
    }

    struct ArchiveMember {
        std::string uid;
        std::string path;   // sanitised, '/'-separated, relative to the folder
        bool dir = false;
        int64_t mtime = 0;
        int64_t size = 0;   // as listed: a HINT (zip64 or not), never trusted as a length
    };

    void archiveDir(HTTPServerRequest& req, HTTPServerResponse& resp,
                    const AuthIdentity& id, const std::string& rawUid, bool withBody = false) {
        const std::string rootUid = rawUid == "root" ? "" : rawUid;

        // Selected items (POST): only these children of the folder, each with
        // its whole subtree, at the top of the archive. Read before taking a
        // slot, so a malformed list costs nothing.
        std::set<std::string> selection;
        if (withBody && !readArchiveSelection(req, resp, selection)) return;

        // Concurrency first: refusing is cheap, walking is not.
        struct Slot {
            bool held = false;
            ~Slot() { if (held) archivesInFlight().fetch_sub(1); }
        } slot;
        const int cap = std::max(1, cfg_.archive_max_concurrent);
        if (archivesInFlight().fetch_add(1) >= cap) {
            archivesInFlight().fetch_sub(1);
            resp.set("Retry-After", "30");
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"too many folder downloads in progress; try again shortly"})");
        }
        slot.held = true;

        // The folder itself: must be one, and must be visible to the caller.
        std::string folderName;
        {
            fileengine_rpc::StatRequest sq;
            sq.set_uid(rootUid);
            fillAuth(sq.mutable_auth(), id);
            auto st = grpc_->stat(sq);
            if (st.success()) {
                if (st.info().type() != fileengine_rpc::DIRECTORY)
                    return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                                    R"({"error":"not a folder"})");
                folderName = st.info().name();
            } else if (!rootUid.empty()) {
                return mapError(resp, st.error());
            }
        }

        // ---- pass 1: the walk ----
        std::vector<ArchiveMember> members;
        std::vector<std::string> skipped;   // "path: reason", for the report entry
        long long listedBytes = 0;
        {
            struct Pending { std::string uid; std::string prefix; };
            std::vector<Pending> stack{{rootUid, ""}};
            std::set<std::string> seen;     // a corrupt parent link must not loop
            while (!stack.empty()) {
                Pending cur = std::move(stack.back());
                stack.pop_back();
                if (!seen.insert(cur.uid).second) continue;

                fileengine_rpc::ListDirectoryRequest lq;
                lq.set_uid(cur.uid);
                fillAuth(lq.mutable_auth(), id);
                auto lr = grpc_->listDirectory(lq);
                if (!lr.success()) {
                    if (cur.prefix.empty()) return mapError(resp, lr.error());
                    skipped.push_back(cur.prefix + "/: folder could not be listed");
                    continue;
                }
                const bool top = cur.prefix.empty();
                if (top && !selection.empty()) {
                    const std::string stray = firstNotInFolder(selection, lr);
                    if (!stray.empty())
                        return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                            "{\"error\":\"not an item in this folder\",\"uid\":\"" + jsonEscape(stray) + "\"}");
                }

                // Sorted, so the same tree always produces the same archive and
                // the "(2)" suffixes land on the same siblings every time.
                std::vector<const fileengine_rpc::DirectoryEntry*> kids;
                for (const auto& e : lr.entries())
                    if (!top || selection.empty() || selection.count(e.uid())) kids.push_back(&e);
                std::sort(kids.begin(), kids.end(), [](auto* a, auto* b) {
                    if (a->name() != b->name()) return a->name() < b->name();
                    return a->uid() < b->uid();
                });
                if (kids.empty() && !cur.prefix.empty()) {
                    // Keep empty folders: the structure is part of what was asked for.
                    members.push_back({cur.uid, cur.prefix, true, 0, 0});
                }

                zip::SiblingNames names;
                std::vector<Pending> subdirs;
                for (const auto* e : kids) {
                    if (e->type() == fileengine_rpc::SYMLINK) continue;
                    const std::string name = names.claim(zip::sanitizeSegment(e->name()));
                    const std::string path = cur.prefix.empty() ? name : cur.prefix + "/" + name;
                    const bool isDir = e->type() == fileengine_rpc::DIRECTORY;
                    if (!zip::entryNameFits(path, isDir)) {
                        // A ZIP name field is 16 bits; skip it (and, for a folder,
                        // everything under it) like any other unarchivable member.
                        skipped.push_back(path.substr(0, 200) + "...: path is too long for a ZIP entry");
                        continue;
                    }
                    if (isDir) {
                        subdirs.push_back({e->uid(), path});
                    } else {
                        members.push_back({e->uid(), path, false, e->modified_at(), e->size()});
                        listedBytes += e->size();
                    }
                    if (cfg_.archive_max_members > 0 &&
                        static_cast<long>(members.size() + subdirs.size()) > cfg_.archive_max_members)
                        return sendJson(resp, HTTPResponse::HTTP_REQUEST_ENTITY_TOO_LARGE,
                            "{\"error\":\"folder has more than " +
                            std::to_string(cfg_.archive_max_members) +
                            " items to archive\",\"max_members\":" +
                            std::to_string(cfg_.archive_max_members) + "}");
                    if (cfg_.archive_max_bytes > 0 && listedBytes > cfg_.archive_max_bytes)
                        return sendJson(resp, HTTPResponse::HTTP_REQUEST_ENTITY_TOO_LARGE,
                            "{\"error\":\"folder is larger than the folder-download limit\","
                            "\"max_bytes\":" + std::to_string(cfg_.archive_max_bytes) + "}");
                }
                // Reverse onto the stack so subfolders are visited in name order.
                for (auto it = subdirs.rbegin(); it != subdirs.rend(); ++it)
                    stack.push_back(std::move(*it));
            }
        }
        // Depth-first with sorted siblings is close to path order already; make
        // it exact so the archive lists the way a file manager would.
        std::stable_sort(members.begin(), members.end(),
                         [](const ArchiveMember& a, const ArchiveMember& b) {
                             return a.path < b.path; });

        // ---- pass 2: the stream ----
        resp.setStatus(HTTPResponse::HTTP_OK);
        resp.setContentType("application/zip");
        resp.setChunkedTransferEncoding(true);
        resp.set("X-Content-Type-Options", "nosniff");
        resp.set("Cache-Control", "no-store");
        resp.set("Content-Disposition", zip::attachmentDisposition(
            (folderName.empty() ? std::string("files") : zip::sanitizeSegment(folderName)) + ".zip"));
        std::ostream& os = resp.send();

        zip::Writer w([&os](const char* p, size_t n) {
            os.write(p, static_cast<std::streamsize>(n));
            return os.good();   // false = the client went away
        });

        auto abortTransfer = [&](const std::string& why) {
            webdav::debugLog("archive " + rawUid + " aborted: " + why);
            abortResponse(req);   // else Poco ends the chunked body and the ZIP looks complete
        };

        long filesWritten = 0;
        for (const auto& m : members) {
            if (m.dir) {
                if (!w.addDirectory(m.path)) return abortTransfer("client disconnected");
                continue;
            }
            // Re-check and pin at the moment of reading: the walk may be minutes old.
            fileengine_rpc::StatRequest sq;
            sq.set_uid(m.uid);
            fillAuth(sq.mutable_auth(), id);
            auto st = grpc_->stat(sq);
            if (!st.success()) {
                skipped.push_back(m.path + ": no longer readable (" + st.error() + ")");
                continue;
            }
            fileengine_rpc::GetFileRequest rq;
            rq.set_uid(m.uid);
            rq.set_version_timestamp(st.info().version());
            fillAuth(rq.mutable_auth(), id);

            const int64_t mtime = st.info().modified_at() > 0 ? st.info().modified_at() : m.mtime;
            // Either figure may be stale; the larger decides zip64 (zip_stream.h).
            const uint64_t sizeHint = static_cast<uint64_t>(
                std::max<int64_t>({0, m.size, static_cast<int64_t>(st.info().size())}));
            bool begun = false;
            bool sinkFailed = false;
            auto begin = [&]() -> bool {
                if (begun) return true;
                begun = true;
                if (!w.beginFile(m.path, mtime, sizeHint)) { sinkFailed = true; return false; }
                return true;
            };
            auto onMeta = [&](const fileengine_rpc::GetFileResponse&) { return begin(); };
            auto onChunk = [&](const std::string& c) {
                if (!begin()) return false;
                if (!w.data(c.data(), c.size())) { sinkFailed = true; return false; }
                return true;
            };
            auto r = grpc_->streamFileDownload(rq, onChunk, onMeta);
            if (w.overflowed())
                return abortTransfer(m.uid + " outgrew its 32-bit entry: its recorded size (" +
                                     std::to_string(sizeHint) + ") is wrong by gigabytes");
            if (sinkFailed || w.failed()) return abortTransfer("client disconnected");
            if (!r.success) {
                if (!begun) {
                    skipped.push_back(m.path + ": could not be read (" + r.error + ")");
                    continue;
                }
                return abortTransfer("core stream failed mid-file for " + m.uid + ": " + r.error);
            }
            // An empty file sends no frame at all; it is still a member.
            if (!begin()) return abortTransfer("client disconnected");
            if (!w.endFile()) return abortTransfer("client disconnected");
            ++filesWritten;
        }

        if (!skipped.empty()) {
            // Say what is missing INSIDE the archive, where the person unpacking
            // it will look. (The names are the caller's own files.)
            std::string report =
                "Some items could not be included in this download:\r\n\r\n";
            for (const auto& s : skipped) report += "  " + s + "\r\n";
            zip::SiblingNames top;
            for (const auto& m : members)
                if (m.path.find('/') == std::string::npos) top.claim(m.path);
            const std::string rname = top.claim("_download_report.txt");
            if (!w.beginFile(rname, static_cast<int64_t>(std::time(nullptr))) ||
                !w.data(report.data(), report.size()) || !w.endFile())
                return abortTransfer("client disconnected");
        }
        if (!w.finish()) return abortTransfer("client disconnected");
        os.flush();
        webdav::debugLog("archive " + rawUid + ": " + std::to_string(filesWritten) +
                         " files, " + std::to_string(skipped.size()) + " skipped, " +
                         std::to_string(w.bytesWritten()) + " bytes");
    }

    // A playback ticket: the same credential for a <video>/<audio> element,
    // which issues its own Range request every time it buffers or seeks — so it
    // must outlive the download ticket's seconds. Capped at 30 minutes whatever
    // is configured (ticket_claims.h); a player whose ticket lapses mid-viewing
    // asks for another. Same scope, same refusal as a bearer.
    void playbackTicket(HTTPServerResponse& resp, const AuthIdentity& id,
                        const std::string& uid) {
        // Only for audio/video, by an allowlist of extensions (range_response.h):
        // the ticket's media type is what the content route will serve, and the
        // tenant origin must never be made to serve something executable. The
        // stat runs as the caller, so this also refuses a file they cannot see.
        fileengine_rpc::StatRequest sq;
        sq.set_uid(uid);
        fillAuth(sq.mutable_auth(), id);
        auto st = grpc_->stat(sq);
        if (!st.success()) return mapError(resp, st.error());
        const std::string mt = playbackMimeFor(st.info().name());
        if (mt.empty())
            return sendJson(resp, HTTPResponse::HTTP_UNSUPPORTED_MEDIA_TYPE,
                            R"({"error":"not a playable audio or video file"})");
        const long ttl = clampPlaybackTtl(cfg_.playback_ticket_ttl);
        const std::string t = mintTicket(id, uid, "playback", ttl, mt);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"ticket\":\"" + t + "\",\"expires_in\":" + std::to_string(ttl) + "}");
    }

    // Resolve a `?ticket=` into an identity, but ONLY for the uid it names.
    bool identityFromDownloadTicket(HTTPServerRequest& req, const std::string& uid,
                                    AuthIdentity& out,
                                    TicketRoute route = TicketRoute::Content) {
        Poco::URI::QueryParameters qp;
        try { qp = Poco::URI(req.getURI()).getQueryParameters(); }
        catch (...) { return false; }
        std::string ticket;
        for (const auto& kv : qp) if (kv.first == "ticket") ticket = kv.second;
        if (ticket.empty()) return false;

        Poco::JSON::Object::Ptr claims;
        std::string err;
        long now = static_cast<long>(std::time(nullptr));
        if (!jwt::verify(ticket, cfg_.jwt_secret, now, claims, err)) {
            webdav::debugLog("download ticket rejected: " + err);
            return false;
        }
        // Type and scope (ticket_claims.h). Without the uid check the ticket is a
        // general bearer that merely happens to travel in a query string.
        switch (checkTicketClaims(claims, uid)) {
            case TicketCheck::Ok: break;
            case TicketCheck::WrongUid:
                webdav::debugLog("ticket presented for the wrong uid");
                return false;
            default:
                return false;
        }
        if (!ticketTypeAllowedOn(claims->optValue<std::string>("typ", std::string()), route)) {
            webdav::debugLog("ticket presented on a route its type does not open");
            return false;
        }
        // Signed out → the session's tickets die with it. Seconds-long download
        // tickets barely needed this; a 30-minute playback ticket does. A ticket
        // that names a session we cannot get a verdict on is refused.
        const std::string sid = claims->optValue<std::string>("sid", std::string());
        if (!sid.empty() && !denylist_->permits(sid)) {
            webdav::debugLog("ticket refused: its session was signed out (jti " + sid + ")");
            return false;
        }
        // Suspended → the person's tickets die too. The ticket's own iat is the
        // one placed against the epoch: it was minted from a session no earlier.
        if (!user_revocation::claimsPermitted(
                *denylist_, claims, {claims->optValue<std::string>("tenant", std::string())})) {
            webdav::debugLog("ticket refused: its subject's sessions were revoked");
            return false;
        }
        identityFromClaims(claims, claims->optValue<std::string>("tenant", std::string()), out);
        out.source_addr = clientIp(req);
        if (claims->optValue<std::string>("typ", std::string()) == "playback") {
            // Re-checked against the allowlist even though we signed it: the
            // claim decides a Content-Type on this origin, so it is held to the
            // same list that minted it.
            const std::string mt = claims->optValue<std::string>("mt", std::string());
            if (mt == "video/webm" || mt == "video/mp4" || mt == "audio/mp4" ||
                mt == "audio/mpeg" || mt == "audio/ogg")
                out.playback_mime = mt;
        }
        // §3.4c: this path returns content BEFORE the session gate runs, so it
        // must ask about the tenant itself — otherwise a ticket minted just before
        // a suspension keeps streaming for its whole lifetime.
        {
            std::string code, reason;
            if (!tenantAdmits(out.tenant, code, reason)) {
                webdav::debugLog("ticket refused: tenant " + out.tenant + " does not admit (" +
                                 reason + ")");
                return false;
            }
        }
        return true;
    }

    // Mint an integration-SERVICE token (§14.2 non-delegated path). Roles come from
    // deployment config, NOT LDAP (the service principal is not an LDAP user); the token
    // is marked svc:true and IP-bound via `aip`. See service_claims.h.
    std::string mintServiceJwt(const std::string& subject, const std::string& tenant,
                               const std::string& aip, const std::string& scope) {
        long now = static_cast<long>(std::time(nullptr));
        auto claims = buildServiceClaims(cfg_.jwt_issuer, subject, tenant,
                                         cfg_.integration_service_roles, aip, scope,
                                         randomCodeVerifier(), now, cfg_.token_ttl);
        return jwt::sign(claims, cfg_.jwt_secret);
    }

    // ---- Deep-link SSO hand-off (§5.5) ---------------------------------------
    // The authenticated caller mints a short-lived, single-use code carrying only its
    // own sub/tenant. The SPA the user is deep-linked into redeems it for a session.
    void ssoHandoff(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id) {
        const std::string ip = clientIp(req);
        // A hand-off code carries no key binding, and its redeem mints an ordinary
        // all-tenant session — so from a key session it would shed the one-tenant
        // limit and the refresh-time liveness check. Keys are for programs; the
        // hand-off is for moving a person between origins.
        if (!id.service_key_id.empty()) {
            audit_->emitAuth("sso_handoff", "denied", id.user, id.tenant, ip);
            return sendJson(resp, HTTPResponse::HTTP_FORBIDDEN,
                            R"({"error":"not available to a service-credential session"})");
        }
        const long now = static_cast<long>(std::time(nullptr));
        // Carry the session's 2FA strength across, except a remembered-device
        // mark when the hand-off is for another tenant than the session's own.
        const std::string homeTenant = id.bearer_claims
            ? id.bearer_claims->optValue<std::string>("tenant", std::string()) : id.tenant;
        auto claims = buildHandoffClaims(cfg_.jwt_issuer, id.user, id.tenant,
                                         randomCodeVerifier(), now, cfg_.sso_handoff_ttl,
                                         fileengine::session_amr::carryOver(id.amr, homeTenant,
                                                                            id.tenant));
        std::string code = jwt::sign(claims, cfg_.jwt_secret);
        audit_->emitAuth("sso_handoff", "ok", id.user, id.tenant, ip);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"code\":\"" + code + "\",\"expires_in\":" + std::to_string(cfg_.sso_handoff_ttl) + "}");
    }

    // Redeem a one-time hand-off code for a fresh session (pre-auth). Verifies the
    // signature + expiry, checks it is a hand-off code, rejects a replayed jti, then
    // mints a session for the SAME user/tenant (roles resolved live from LDAP).
    void ssoRedeem(HTTPServerRequest& req, HTTPServerResponse& resp) {
        const std::string ip = clientIp(req);
        std::string code;
        if (req.getContentType().find("application/json") != std::string::npos) {
            code = jsonField(readBody(req), "code");
        } else {
            try { Poco::Net::HTMLForm form(req, req.stream()); code = form.get("code", ""); }
            catch (...) { return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"invalid_request"})"); }
        }
        if (code.empty())
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                            R"({"error":"invalid_request","error_description":"missing code"})");

        const long now = static_cast<long>(std::time(nullptr));
        Poco::JSON::Object::Ptr claims;
        std::string err;
        if (!jwt::verify(code, cfg_.jwt_secret, now, claims, err))
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            R"({"error":"invalid_grant","error_description":"invalid or expired code"})");
        if (claims->optValue<std::string>("sso", std::string()) != "handoff")
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            R"({"error":"invalid_grant","error_description":"not a hand-off code"})");
        const std::string jti = claims->optValue<std::string>("jti", std::string());
        const long exp = static_cast<long>(claims->optValue<Poco::Int64>("exp", 0));
        if (!sso_replay_.accept(jti, exp, now))
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            R"({"error":"invalid_grant","error_description":"code already redeemed"})");

        const std::string user = claims->optValue<std::string>("sub", std::string());
        const std::string tenant = claims->optValue<std::string>("tenant", std::string());
        if (user.empty())
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED, R"({"error":"invalid_grant"})");
        // A hand-off code minted before a suspension must not redeem into a fresh
        // session after it — the new session's iat would step past the epoch.
        {
            Revocation v = Revocation::Allowed;
            if (!user_revocation::claimsPermitted(*denylist_, claims, {tenant}, &v))
                return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                                v == Revocation::Revoked
                                    ? R"({"error":"invalid_grant","error_description":"session revoked"})"
                                    : R"({"error":"invalid_grant","error_description":"revocation status unavailable"})");
        }
        if (!audit_->emitAuth("sso_redeem", "ok", user, tenant, ip))
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE, R"({"error":"audit log unavailable"})");

        // Preserve the hand-off code's auth methods (RFC 8176) so the new session
        // inherits the originating session's 2FA strength; `sso` records the transport.
        std::vector<std::string> amr{"sso"};
        if (claims->has("amr")) {
            try {
                auto arr = claims->getArray("amr");
                if (arr)
                    for (std::size_t i = 0; i < arr->size(); ++i)
                        amr.push_back(arr->getElement<std::string>(static_cast<unsigned>(i)));
            } catch (...) {
            }
        }
        std::string jtiOut;
        std::string token = mintJwt(user, tenant, amr, &jtiOut, ip);
        recordSession(tenant, user, jtiOut, ip);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                 std::to_string(cfg_.token_ttl) + "}");
    }

    // ---- WebDAV session presence (PROPOSAL §14) ------------------------------
    // The tenant's effective (clamped) session TTL, from ldap_manager, cached
    // briefly. Falls back to the deployment default when the lookup is unavailable.
    long sessionTtl(const std::string& tenant, const std::string& ip) {
        long now = static_cast<long>(std::time(nullptr));
        {
            std::lock_guard<std::mutex> g(sessTtlMu_);
            auto it = sessTtlCache_.find(tenant);
            if (it != sessTtlCache_.end() && it->second.second > now) return it->second.first;
        }
        long ttl = cfg_.webdav_session_ttl_default;
        if (!cfg_.ldap_manager_url.empty() && !cfg_.mfa_internal_secret.empty()) {
            HttpClient client(3);
            Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
            body->set("tenant", tenant);
            std::ostringstream bs; body->stringify(bs);
            HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/webdav/session-ttl",
                                           bs.str(), mfaHeaders(ip));
            if (r.ok && r.status == 200) {
                try {
                    Poco::JSON::Parser p;
                    auto o = p.parse(r.body).extract<Poco::JSON::Object::Ptr>();
                    ttl = o->optValue<Poco::Int64>("ttl_seconds", static_cast<Poco::Int64>(ttl));
                } catch (...) {}
            }
        }
        {
            std::lock_guard<std::mutex> g(sessTtlMu_);
            sessTtlCache_[tenant] = {ttl, now + 60};  // 60s cache
        }
        return ttl;
    }

    // Record a live Web-UI session so webdav_bridge can gate external WebDAV on it.
    // Best-effort — never blocks login/refresh (§14: a failed write just means the
    // gate can't see this session until the next refresh).
    void recordSession(const std::string& tenant, const std::string& uid,
                       const std::string& jti, const std::string& ip) {
        if (!sessions_ || !sessions_->enabled() || jti.empty()) return;
        long score = static_cast<long>(std::time(nullptr)) + sessionTtl(tenant, ip);
        sessions_->add(tenant, uid, jti + "|" + ip, score);
    }

    // Remove a session on logout. member = "{jti}|{ip}" with the CURRENT request IP;
    // a mid-session egress-IP change means logout misses and the member ages out at
    // its score instead (the §14 backstop).
    void dropSession(const std::string& tenant, const std::string& uid,
                     const std::string& jti, const std::string& ip) {
        if (!sessions_ || !sessions_->enabled() || jti.empty()) return;
        sessions_->remove(tenant, uid, jti + "|" + ip);
    }

    // Mint a short-lived, IP-bound pre-auth token issued after a password succeeds
    // but before the second factor is verified (PROPOSAL §4.6). It carries NO roles
    // and an explicit `mfa_pending` marker, so even if a resource path failed to
    // gate it, it authorizes nothing. `mip` binds it to the client IP that logged
    // in, so a stolen challenge token can't be completed from elsewhere.
    std::string mintMfaPending(const std::string& user, const std::string& tenant,
                               const std::string& ip) {
        Poco::JSON::Object::Ptr claims = new Poco::JSON::Object();
        long now = static_cast<long>(std::time(nullptr));
        claims->set("iss", cfg_.jwt_issuer);
        claims->set("sub", user);
        claims->set("tenant", tenant);
        claims->set("iat", static_cast<Poco::Int64>(now));
        claims->set("exp", static_cast<Poco::Int64>(now + cfg_.mfa_challenge_ttl));
        claims->set("jti", randomCodeVerifier());
        claims->set("mfa_pending", true);
        claims->set("mip", ip);
        Poco::JSON::Array::Ptr amrArr = new Poco::JSON::Array();
        amrArr->add("pwd");
        claims->set("amr", amrArr);
        return jwt::sign(claims, cfg_.jwt_secret);
    }

    // ---- ldap_manager internal 2FA API (server-to-server) --------------------
    // All calls carry X-Internal-Auth (shared secret) and forward the end-user's
    // IP as X-Forwarded-For so ldap_manager rate-limits on the real client.

    std::map<std::string, std::string> mfaHeaders(const std::string& ip) {
        return {{"X-Internal-Auth", cfg_.mfa_internal_secret}, {"X-Forwarded-For", ip}};
    }

    // What ldap_manager's /internal/2fa/required said for (user, tenant).
    struct MfaGate {
        bool required = false;          // challenge at login (enrolled OR tenant mandates)
        bool mustEnroll = false;
        bool tenantRequires = false;    // the tenant's mandate alone (tenant-switch gate)
        std::vector<std::string> methods;
        bool rememberAllowed = false;   // the challenge may offer "Remember this device"
        int rememberDays = 0;
        bool deviceTrusted = false;     // a presented cookie is trusted for this tenant
        std::string deviceId;           // that device (for the audit trail)
        std::string deviceRejected;     // why a presented cookie was not ("" = none sent)
    };

    static std::string optString(const Poco::JSON::Object::Ptr& o, const std::string& key) {
        if (!o->has(key) || o->isNull(key)) return "";
        try { return o->getValue<std::string>(key); } catch (...) { return ""; }
    }

    static Poco::JSON::Array::Ptr toArray(const std::vector<std::string>& v) {
        Poco::JSON::Array::Ptr a = new Poco::JSON::Array();
        for (const auto& x : v) a->add(x);
        return a;
    }

    // POST /internal/2fa/required. Returns true on a clean 200 and fills `gate`;
    // returns false on any transport/HTTP/parse failure (caller fails closed).
    // `deviceTokens` are this browser's remembered-device cookie values, passed
    // through unread: only ldap_manager knows what they stand for.
    bool mfaRequired(const std::string& user, const std::string& tenant, MfaGate& gate,
                     const std::vector<std::string>& deviceTokens = {}) {
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        if (!deviceTokens.empty()) body->set("device_tokens", toArray(deviceTokens));
        std::ostringstream bs; body->stringify(bs);
        HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/2fa/required",
                                       bs.str(), mfaHeaders(""));
        if (!r.ok || r.status != 200) {
            webdav::warnLog("mfaRequired: ldap_manager unreachable/failed (status " +
                            std::to_string(r.status) + " " + r.error + ")");
            return false;
        }
        try {
            Poco::JSON::Parser p;
            auto o = p.parse(r.body).extract<Poco::JSON::Object::Ptr>();
            gate.required = o->optValue<bool>("required", true);
            gate.mustEnroll = o->optValue<bool>("must_enroll", false);
            gate.tenantRequires = o->optValue<bool>("tenant_requires", gate.required);
            gate.methods.clear();
            if (auto arr = o->getArray("methods"))
                for (size_t i = 0; i < arr->size(); ++i)
                    gate.methods.push_back(arr->getElement<std::string>(i));
            if (auto rem = o->getObject("remember")) {
                gate.rememberAllowed = rem->optValue<bool>("allowed", false);
                gate.rememberDays = rem->optValue<int>("days", 0);
            }
            gate.deviceTrusted = o->optValue<bool>("device_trusted", false);
            gate.deviceId = optString(o, "device_id");
            gate.deviceRejected = optString(o, "device_rejected");
        } catch (...) {
            return false;
        }
        return true;
    }

    // POST /internal/2fa/verify. Returns true only on {ok:true}.
    bool mfaVerify(const std::string& user, const std::string& tenant,
                   const std::string& method, const std::string& code, const std::string& ip) {
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        body->set("method", method);
        body->set("code", code);
        std::ostringstream bs; body->stringify(bs);
        HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/2fa/verify",
                                       bs.str(), mfaHeaders(ip));
        if (!r.ok || r.status != 200) return false;
        try {
            Poco::JSON::Parser p;
            auto o = p.parse(r.body).extract<Poco::JSON::Object::Ptr>();
            return o->optValue<bool>("ok", false);
        } catch (...) {
            return false;
        }
    }

    // POST /internal/2fa/email-challenge — asks ldap_manager to mail a one-time
    // code. Returns true if the request was accepted (best-effort delivery).
    bool mfaEmailChallenge(const std::string& user, const std::string& tenant,
                           const std::string& ip) {
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        std::ostringstream bs; body->stringify(bs);
        HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/2fa/email-challenge",
                                       bs.str(), mfaHeaders(ip));
        return r.ok && r.status == 200;
    }

    // Grace enrollment (mandated-but-unenrolled user, during login). begin returns
    // the setup blob (secret + otpauth uri) to pass through to the SPA.
    HttpResult mfaEnrollBegin(const std::string& user, const std::string& tenant,
                              const std::string& ip) {
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        std::ostringstream bs; body->stringify(bs);
        return client.postJson(cfg_.ldap_manager_url + "/internal/2fa/enroll-begin",
                               bs.str(), mfaHeaders(ip));
    }

    // complete verifies the code against the pending secret + enables 2FA; on
    // success `recoveryJson` receives the recovery_codes array (verbatim JSON).
    bool mfaEnrollComplete(const std::string& user, const std::string& tenant,
                           const std::string& code, const std::string& ip,
                           std::string& recoveryJson) {
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        body->set("code", code);
        std::ostringstream bs; body->stringify(bs);
        HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/2fa/enroll-complete",
                                       bs.str(), mfaHeaders(ip));
        if (!r.ok || r.status != 200) return false;
        try {
            Poco::JSON::Parser p;
            auto o = p.parse(r.body).extract<Poco::JSON::Object::Ptr>();
            if (!o->optValue<bool>("ok", false)) return false;
            if (auto arr = o->getArray("recovery_codes")) {
                std::ostringstream rs; arr->stringify(rs); recoveryJson = rs.str();
            } else {
                recoveryJson = "[]";
            }
            return true;
        } catch (...) {
            return false;
        }
    }

    // Whether the tenant requires 2FA (per-tenant policy; user-independent), cached
    // briefly. Only consulted for password-only sessions, so most requests never
    // hit it. Fail-closed on an ldap_manager error (treat as required) — consistent
    // with the login path, and the short TTL absorbs brief blips.
    bool tenantRequires2fa(const std::string& user, const std::string& tenant) {
        const long now = static_cast<long>(std::time(nullptr));
        {
            std::lock_guard<std::mutex> lk(requiresMu_);
            auto it = requiresCache_.find(tenant);
            if (it != requiresCache_.end() && it->second.second > now)
                return it->second.first;
        }
        // The switch gate enforces the tenant's MANDATE (not per-user enrollment),
        // so it reads tenant_requires — a password-only (un-enrolled) session
        // entering a mandating tenant must re-login + enroll.
        MfaGate gate;
        const bool ok = mfaRequired(user, tenant, gate);
        const bool requires = ok ? gate.tenantRequires : true;  // fail-closed
        {
            std::lock_guard<std::mutex> lk(requiresMu_);
            requiresCache_[tenant] = {requires, now + 30};
        }
        return requires;
    }

    // Fill an AuthIdentity from verified JWT claims, scoping roles to the active
    // tenant's entry in the {tenant:[roles]} map.
    void identityFromClaims(const Poco::JSON::Object::Ptr& claims,
                            const std::string& activeTenant, AuthIdentity& out) {
        out.user = claims->optValue<std::string>("sub", std::string());
        out.tenant = activeTenant;
        out.session_jti = claims->optValue<std::string>("jti", std::string());
        // Reserved names stripped (S1): a token minted before the fix may carry
        // `system_admin` from a tenant group, and must stop conferring it now,
        // not at its expiry. Membership is unaffected (tokenTenantMember is key
        // presence); only rights are removed.
        out.roles = fileengine::tenant_roles::tokenRolesForTenant(claims, activeTenant);
        out.amr.clear();
        if (auto amrArr = claims->getArray("amr")) {
            for (size_t i = 0; i < amrArr->size(); ++i)
                out.amr.push_back(amrArr->getElement<std::string>(i));
        }
        out.service_key_id = claims->optValue<std::string>("skid", std::string());
        out.service_key_gen = claims->optValue<std::string>("skgen", std::string());
    }

    // Client IP for the audit trail: first X-Forwarded-For hop (the bridge sits
    // behind the nginx proxy), else the socket peer.
    std::string clientIp(HTTPServerRequest& req) {
        std::string peer;
        try { peer = req.clientAddress().host().toString(); } catch (...) {}
        // Trusted-proxy-aware resolution (client_ip.h). With FILEENGINE_TRUSTED_PROXIES
        // unset this keeps the dev behavior (first XFF hop); set it in production so
        // XFF can't be spoofed to forge the MFA IP binding / audit source.
        return resolveClientIp(peer, req.get("X-Forwarded-For", ""), cfg_.trusted_proxies);
    }

    // Commercial-integration token exchange (RFC 7523; §14.2). An external SaaS
    // authenticates with a short-lived assertion signed by the integration's private
    // key; FileEngine verifies it against the imported public key and mints a real,
    // IP-bound session token for the delegated end-user (roles resolved live from
    // LDAP). One integration per deployment; disabled unless configured.
    void authExchange(HTTPServerRequest& req, HTTPServerResponse& resp) {
        if (cfg_.integration_issuer.empty() || cfg_.integration_public_key.empty())
            return sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");

        const std::string ip = clientIp(req);

        // Body: grant_type + assertion (form-encoded per RFC 7523, or JSON).
        std::string grant_type, assertion;
        if (req.getContentType().find("application/json") != std::string::npos) {
            const std::string body = readBody(req);
            grant_type = jsonField(body, "grant_type");
            assertion = jsonField(body, "assertion");
        } else {
            try {
                Poco::Net::HTMLForm form(req, req.stream());
                grant_type = form.get("grant_type", "");
                assertion = form.get("assertion", "");
            } catch (...) {
                return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"invalid_request"})");
            }
        }

        if (grant_type != "urn:ietf:params:oauth:grant-type:jwt-bearer")
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST, R"({"error":"unsupported_grant_type"})");
        if (assertion.empty())
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                            R"({"error":"invalid_request","error_description":"missing assertion"})");

        // IP allow-list (defense-in-depth): reject before spending crypto when the
        // caller is outside the configured set.
        if (!cfg_.integration_allowed_ips.empty() && !isTrustedProxy(ip, cfg_.integration_allowed_ips)) {
            audit_->emitAuth("integration_exchange", "denied", cfg_.integration_issuer, "", ip);
            return sendJson(resp, HTTPResponse::HTTP_FORBIDDEN,
                            R"({"error":"unauthorized_client","error_description":"ip not allowed"})");
        }

        IntegrationClaims claims;
        std::string err;
        if (!verifyIntegrationAssertion(assertion, cfg_.integration_issuer, cfg_.integration_audience,
                                        cfg_.integration_public_key, claims, err)) {
            audit_->emitAuth("integration_exchange", "denied", cfg_.integration_issuer, "", ip);
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            std::string("{\"error\":\"invalid_grant\",\"error_description\":\"") +
                                jsonEscape(err) + "\"}");
        }

        // Single-use assertion: reject a replayed jti within the assertion's lifetime.
        const long now = static_cast<long>(std::time(nullptr));
        if (!replay_.accept(claims.jti, claims.expires_at, now)) {
            audit_->emitAuth("integration_exchange", "denied", cfg_.integration_issuer, claims.tenant, ip);
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            R"({"error":"invalid_grant","error_description":"assertion replay"})");
        }

        const std::string tokType = claims.token_type.empty() ? "delegated" : claims.token_type;

        // Service-principal path (§14.2 non-delegated): the integration acts as itself.
        // Roles are the deployment's CONFIGURED service roles (no LDAP), and the token is
        // marked svc:true. Enabled only when INTEGRATION_ALLOW_SERVICE is set.
        if (tokType == "service") {
            if (!cfg_.integration_allow_service)
                return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                                R"({"error":"unsupported_token_type","error_description":"service tokens not enabled"})");
            const std::string tenant = claims.tenant;
            if (tenant.empty())
                return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                                R"({"error":"invalid_grant","error_description":"service token requires a tenant claim"})");
            if (!audit_->emitAuth("integration_exchange", "ok", claims.subject, tenant, ip))
                return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                                R"({"error":"audit log unavailable"})");
            std::string token = mintServiceJwt(claims.subject, tenant, ip, claims.scope);
            return sendJson(resp, HTTPResponse::HTTP_OK,
                            "{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                            std::to_string(cfg_.token_ttl) + "}");
        }
        if (tokType != "delegated")
            return sendJson(resp, HTTPResponse::HTTP_BAD_REQUEST,
                            R"({"error":"unsupported_token_type","error_description":"delegated or service"})");

        // The delegated user must exist and belong to a tenant (mirror issueToken).
        auto tenants = ldap_->getTenantsForUser(claims.subject);
        if (tenants.empty()) {
            audit_->emitAuth("integration_exchange", "denied", claims.subject, claims.tenant, ip);
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            R"({"error":"invalid_grant","error_description":"unknown delegated user"})");
        }
        std::string tenant = claims.tenant;
        bool member = false;
        for (const auto& t : tenants) if (t == tenant) { member = true; break; }
        if (tenant.empty() || !member) tenant = tenants.front();

        // Fail-closed write-ahead: do not issue a session we cannot audit.
        if (!audit_->emitAuth("integration_exchange", "ok", claims.subject, tenant, ip))
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");

        // Carry the integration's asserted auth methods into the session (RFC 8176), so
        // a user the integration already 2FA'd against the shared directory does not get
        // re-challenged downstream. `integration` is always recorded as the exchange method.
        std::vector<std::string> amr = claims.amr;
        amr.push_back("integration");
        std::string jti;
        std::string token = mintJwt(claims.subject, tenant, amr, &jti, ip);
        recordSession(tenant, claims.subject, jti, ip);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                 std::to_string(cfg_.token_ttl) + "}");
    }

    void issueToken(HTTPServerRequest& req, HTTPServerResponse& resp) {
        const std::string ip = clientIp(req);
        {
            // A generated credential's key_id is never a directory uid (the fesk_
            // prefix), so it takes its own path rather than an LDAP bind.
            std::string keyId, secret;
            if (basicCredentials(req, keyId, secret) &&
                fileengine::service_key::isServiceKeyId(keyId))
                return issueServiceKeyToken(req, resp, keyId, secret);
        }
        AuthIdentity id;
        if (!id.tenantRefusalCode.empty()) {
            // Unreachable today (authenticateBasic sets this only on failure) and
            // kept as a guard: if the order of these checks is ever changed, a
            // refused tenant must not fall through to a mint.
            return tenantRefused(resp, id.tenantRefusalCode, id.tenantRefusalReason);
        }
        if (!authenticateBasic(req, id)) {
            // A REFUSED TENANT IS NOT A FAILED LOGIN, and separating the two here
            // is not cosmetic. Measured: with both folded together this answered
            // 401 "authentication required" for a suspended tenant, so a user
            // with perfectly good credentials was told to try again — the exact
            // outcome §3.4c property 4 exists to prevent. It also recorded a
            // login_failure, which would feed the brute-force rules with events
            // that are nothing of the kind.
            if (!id.tenantRefusalCode.empty()) {
                audit_->emitAuth("login_denied", "denied", id.user, id.tenant, ip);
                return tenantRefused(resp, id.tenantRefusalCode, id.tenantRefusalReason);
            }
            // login_failure — the attempted username (from authenticateBasic) is the
            // brute-force signal; tenant is still resolvable from the request.
            const std::string attempted = id.user.empty() ? "<unknown>" : id.user;
            const std::string tenant = webdav::resolveTenant(req.get("X-Tenant", ""), req.getHost());
            audit_->emitAuth("login_failure", "denied", attempted, tenant, ip);
            return unauthorized(req, resp);
        }

        // §3.4c: refuse BEFORE minting. Issuing a session for a suspended tenant
        // and relying on the resource gate to stop it would hand out a usable
        // credential for a tenant that is closed.
        {
            std::string code, reason;
            if (!tenantAdmits(id.tenant, code, reason)) {
                audit_->emitAuth("login_denied", "denied", id.user, id.tenant,
                                 clientIp(req));
                return tenantRefused(resp, code, reason);
            }
        }
        // Stamp a tenant the user actually belongs to. LDAP bind succeeds regardless
        // of tenant, and tenant resolution (X-Tenant / host / "default") can land on
        // a tenant the user is NOT a member of — the token would then be rejected by
        // the M3 membership check on every request (a login that "works" but 403s
        // everything). Mirror refreshToken: keep the resolved tenant if valid, else
        // fall back to a tenant the user does belong to (reject if none).
        {
            auto tenants = ldap_->getTenantsForUser(id.user);
            if (tenants.empty()) {
                audit_->emitAuth("login_failure", "denied", id.user, id.tenant, ip);
                return unauthorized(req, resp);
            }
            bool member = false;
            for (const auto& t : tenants) if (t == id.tenant) { member = true; break; }
            if (!member) id.tenant = tenants.front();
        }
        // Fail-closed write-ahead (§6): do not issue a session we cannot audit.
        if (!audit_->emitAuth("login_success", "ok", id.user, id.tenant, ip)) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");
        }

        // Two-factor gate (PROPOSAL §4.6). When enabled, ask ldap_manager whether
        // this identity needs a second factor. Fail-closed: an unreachable identity
        // service means we cannot confirm the user is exempt, so we issue no session.
        if (cfg_.mfa_enabled) {
            MfaGate gate;
            if (!mfaRequired(id.user, id.tenant, gate, deviceCookieValues(req))) {
                return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                                R"({"error":"2FA service unavailable"})");
            }
            // A browser remembered for THIS tenant skips the challenge; the
            // password above was still checked (SPEC_remember_device §7.1).
            if (gate.required && gate.deviceTrusted) {
                Poco::JSON::Object::Ptr detail = new Poco::JSON::Object();
                detail->set("device_id", gate.deviceId);
                if (!audit_->emitAuth("mfa_device_trusted", "ok", id.user, id.tenant, ip,
                                      "tenant", detail)) {
                    return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                                    R"({"error":"audit log unavailable"})");
                }
                return sendNewSession(resp, id.user, id.tenant,
                                      {"pwd", fileengine::session_amr::kRemembered}, ip);
            }
            if (gate.required) {
                if (!gate.deviceRejected.empty()) {
                    // Presented but not trusted here: say why in the audit trail,
                    // never the value. The cookie is left alone: on a shared
                    // browser it may still be trusted for another account or
                    // tenant, and the next remember replaces it anyway.
                    Poco::JSON::Object::Ptr detail = new Poco::JSON::Object();
                    detail->set("reason", gate.deviceRejected);
                    audit_->emitAuth("mfa_device_rejected", "denied", id.user, id.tenant, ip,
                                     "tenant", detail);
                }
                std::string mtok = mintMfaPending(id.user, id.tenant, ip);
                audit_->emitAuth("mfa_challenge", "ok", id.user, id.tenant, ip);
                Poco::JSON::Object out;
                out.set("mfa_required", true);
                out.set("mfa_token", mtok);
                out.set("token_type", "MfaPending");
                out.set("expires_in", cfg_.mfa_challenge_ttl);
                out.set("must_enroll", gate.mustEnroll);
                out.set("methods", toArray(gate.methods));
                Poco::JSON::Object::Ptr remember = new Poco::JSON::Object();
                remember->set("allowed", gate.rememberAllowed);
                remember->set("days", gate.rememberDays);
                out.set("remember", remember);
                std::ostringstream os; out.stringify(os);
                return sendJson(resp, HTTPResponse::HTTP_OK, os.str());
            }
        }

        sendNewSession(resp, id.user, id.tenant, {"pwd"}, ip);
    }

    // Mint a session token, record its presence, and answer with it. `extra` is
    // appended to the JSON object (each field led by a comma).
    void sendNewSession(HTTPServerResponse& resp, const std::string& user,
                        const std::string& tenant, const std::vector<std::string>& amr,
                        const std::string& ip, const std::string& extra = "") {
        std::string jti;
        std::string token = mintJwt(user, tenant, amr, &jti);
        recordSession(tenant, user, jti, ip);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                 std::to_string(cfg_.token_ttl) + extra + "}");
    }

    // ---- Remember this device (ldap_manager SPEC_remember_device.md) --------
    // The cookie is an opaque code ldap_manager mints and alone understands. The
    // bridge reads it on the sign-in endpoints, passes it through, and sets or
    // clears it; it never logs it and never puts it in a response body.

    std::vector<std::string> deviceCookieValues(HTTPServerRequest& req) {
        std::vector<std::string> headers;
        for (auto it = req.find("Cookie"); it != req.end(); ++it) {
            if (Poco::icompare(it->first, "Cookie") != 0) break;
            headers.push_back(it->second);
        }
        return fileengine::device_cookie::values(headers, cfg_.mfa_remember_cookie);
    }

    void clearDeviceCookie(HTTPServerResponse& resp) {
        resp.add("Set-Cookie", fileengine::device_cookie::clear(cfg_.mfa_remember_cookie,
                                                                cfg_.mfa_remember_cookie_path));
    }

    // After a verified second factor: ask ldap_manager to remember this browser
    // and set the cookie. Returns the JSON fragment to add to the session
    // response, or "" when nothing was remembered (the tenant does not allow it,
    // a recovery code was used, ldap_manager refused or is unreachable). Never
    // fails the sign-in: the factor WAS verified.
    std::string rememberDevice(HTTPServerRequest& req, HTTPServerResponse& resp,
                               const std::string& user, const std::string& tenant,
                               const std::string& method) {
        if (method != "totp" && method != "email") return "";
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        body->set("method", method);
        body->set("user_agent", req.get("User-Agent", "").substr(0, 1024));
        const auto existing = deviceCookieValues(req);
        if (!existing.empty()) body->set("device_tokens", toArray(existing));
        std::ostringstream bs; body->stringify(bs);
        HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/2fa/device/remember",
                                       bs.str(), mfaHeaders(clientIp(req)));
        if (!r.ok || r.status != 200) {
            webdav::warnLog("rememberDevice: not remembered (status " + std::to_string(r.status) +
                            ")");
            return "";
        }
        try {
            Poco::JSON::Parser p;
            auto o = p.parse(r.body).extract<Poco::JSON::Object::Ptr>();
            const std::string token = optString(o, "token");
            const std::string until = optString(o, "expires_at");
            const long maxAge = o->optValue<long>("max_age", 0);
            if (!fileengine::device_cookie::plausibleValue(token) || maxAge <= 0) return "";
            resp.add("Set-Cookie", fileengine::device_cookie::set(cfg_.mfa_remember_cookie, token,
                                                                  cfg_.mfa_remember_cookie_path,
                                                                  maxAge));
            return ",\"device_remembered_until\":\"" + jsonEscape(until) + "\"";
        } catch (...) {
            return "";
        }
    }

    // "Forget this device": this browser's rows for `user`, every tenant, and the
    // cookie. Returns how many rows went, or -1 when ldap_manager could not say.
    // The cookie is cleared either way.
    int forgetThisDevice(HTTPServerRequest& req, HTTPServerResponse& resp,
                         const std::string& user, const std::string& tenant) {
        const auto values = deviceCookieValues(req);
        clearDeviceCookie(resp);
        if (values.empty()) return 0;
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("uid", user);
        body->set("tenant", tenant);
        body->set("device_tokens", toArray(values));
        std::ostringstream bs; body->stringify(bs);
        HttpResult r = client.postJson(cfg_.ldap_manager_url + "/internal/2fa/device/forget",
                                       bs.str(), mfaHeaders(clientIp(req)));
        if (!r.ok || r.status != 200) {
            webdav::warnLog("forgetThisDevice: ldap_manager failed (status " +
                            std::to_string(r.status) + ")");
            return -1;
        }
        try {
            Poco::JSON::Parser p;
            return p.parse(r.body).extract<Poco::JSON::Object::Ptr>()->optValue<int>("removed", 0);
        } catch (...) {
            return -1;
        }
    }

    // ---- generated key:secret credentials (scope "api") -----------------------
    //
    // Generated credentials -> authenticate -> session bearer. The key is presented
    // ONCE, here, as Basic key_id:secret; what comes back is the ordinary session
    // token (same lifetime, same refresh, same sign-out), so every resource route
    // and every downstream door already understands it. The key itself is never
    // accepted per request on resource routes.
    //
    // How the session differs from a password one, and why:
    //   * roles for the credential's tenant only (mintJwt) — a key is tenant-bound;
    //   * amr ["svc"] and no 2FA challenge — the strong credential IS the factor;
    //   * skid/skgen claims, so refresh asks ldap_manager whether the key is still
    //     live AND unrotated: revoking or rotating a key ends its sessions at their
    //     next refresh rather than never;
    //   * no recordSession — a program's session must not open the WebDAV
    //     origin gate, which exists to mean "a person is signed in to the Web UI".

    static bool basicCredentials(HTTPServerRequest& req, std::string& user, std::string& pass) {
        std::string h = req.get("Authorization", "");
        if (h.size() < 6 || h.compare(0, 6, "Basic ") != 0) return false;
        std::istringstream iss(webdav::trim(h.substr(6)));
        Poco::Base64Decoder dec(iss);
        std::string creds((std::istreambuf_iterator<char>(dec)), std::istreambuf_iterator<char>());
        auto colon = creds.find(':');
        if (colon == std::string::npos) return false;
        user = creds.substr(0, colon);
        pass = creds.substr(colon + 1);
        return true;
    }

    // POST ldap_manager /internal/service-cred/{verify|status}, read through
    // service_key::classifyVerifyAnswer. The mode is an explicit argument, NEVER
    // inferred from an empty secret: a status check needs no secret, so "empty
    // secret means status" would sign in anyone who presented a key id and no
    // password.
    enum class KeyCheck { Verify, Status };
    fileengine::service_key::KeyVerdict
    serviceCredCall(KeyCheck mode, const std::string& keyId, const std::string& secret,
                    const std::string& tenant, const std::string& ip,
                    std::string& uid, std::string& generation,
                    std::string* label = nullptr) {
        using fileengine::service_key::KeyVerdict;
        if (cfg_.ldap_manager_url.empty() || cfg_.service_cred_internal_secret.empty()) {
            webdav::errorLog("service credentials: LDAP_MANAGER_URL / SERVICE_CRED_INTERNAL_SECRET "
                             "unset — cannot verify a key");
            return KeyVerdict::Unavailable;
        }
        HttpClient client(5);
        Poco::JSON::Object::Ptr body = new Poco::JSON::Object();
        body->set("key_id", keyId);
        if (mode == KeyCheck::Verify) body->set("secret", secret);
        body->set("tenant", tenant);
        body->set("scope", "api");
        if (!ip.empty()) body->set("source_ip", ip);
        std::ostringstream bs; body->stringify(bs);
        const std::string path = mode == KeyCheck::Status ? "/internal/service-cred/status"
                                                          : "/internal/service-cred/verify";
        HttpResult r = client.postJson(cfg_.ldap_manager_url + path, bs.str(),
                                       {{"X-Internal-Auth", cfg_.service_cred_internal_secret},
                                        {"X-Forwarded-For", ip}});
        if (!r.ok && r.status == 0) {
            webdav::warnLog("service credentials: ldap_manager unreachable (" + r.error + ")");
            return KeyVerdict::Unavailable;
        }
        if (r.status == 200) {
            try {
                Poco::JSON::Parser p;
                auto o = p.parse(r.body).extract<Poco::JSON::Object::Ptr>();
                uid = o->optValue<std::string>("uid", std::string());
                generation = o->optValue<std::string>("generation", std::string());
                if (label) *label = o->optValue<std::string>("label", std::string());
            } catch (...) {
                uid.clear();
                generation.clear();
            }
        }
        const KeyVerdict v = fileengine::service_key::classifyVerifyAnswer(r.status, uid, generation);
        if (v == KeyVerdict::Unavailable)
            webdav::errorLog("service credentials: ldap_manager " + path + " answered " +
                             std::to_string(r.status) + " — check SERVICE_CRED_INTERNAL_SECRET");
        return v;
    }

    void issueServiceKeyToken(HTTPServerRequest& req, HTTPServerResponse& resp,
                              const std::string& keyId, const std::string& secret) {
        const std::string ip = clientIp(req);
        // The tenant is the one addressed (X-Tenant > host), and the key must be
        // bound to exactly that tenant — no "fall back to another of the user's
        // tenants" as the password path does: the key is the tenant decision.
        const std::string tenant = webdav::resolveTenant(req.get("X-Tenant", ""), req.getHost());
        if (tenant.empty()) return invalidTenant(resp);  // malformed X-Tenant
        {
            std::string code, reason;
            if (!tenantAdmits(tenant, code, reason)) {
                audit_->emitAuth("login_denied", "denied", keyId, tenant, ip);
                return tenantRefused(resp, code, reason);
            }
        }
        std::string uid, generation, label;
        if (secret.empty()) {   // belt and braces: Verify would refuse it too
            audit_->emitAuth("login_failure", "denied", keyId, tenant, ip);
            return unauthorized(req, resp);
        }
        using fileengine::service_key::KeyVerdict;
        const KeyVerdict v =
            serviceCredCall(KeyCheck::Verify, keyId, secret, tenant, ip, uid, generation, &label);
        if (v == KeyVerdict::Unavailable) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"service credentials unavailable"})");
        }
        if (v != KeyVerdict::Valid) {
            // The key_id is public (it is the Basic username), so it is the
            // attempted identity for the brute-force rules, as a uid would be.
            audit_->emitAuth("login_failure", "denied", keyId, tenant, ip);
            return unauthorized(req, resp);
        }
        // The account must still be a member of the key's tenant: membership is
        // LDAP's, and a key outliving it is exactly what must not mint a session.
        bool member = false;
        for (const auto& t : ldap_->getTenantsForUser(uid)) if (t == tenant) { member = true; break; }
        if (!member) {
            audit_->emitAuth("login_failure", "denied", uid, tenant, ip);
            return forbidTenant(resp, tenant);
        }
        // Fail-closed write-ahead (§6), as for every other login.
        if (!audit_->emitAuth("login_success", "ok", uid, tenant, ip)) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");
        }
        std::string jti;
        std::string token = mintJwt(uid, tenant, {"svc"}, &jti, "", keyId, generation, label);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                 std::to_string(cfg_.token_ttl) + "}");
    }

    // Refresh of a key-minted session: the key must still be live, unrotated, for
    // the same user, and the user still a member of its tenant. Any "no" ends the
    // chain (401), so the client presents the key again — and learns the truth.
    void refreshServiceKeyToken(HTTPServerRequest& req, HTTPServerResponse& resp,
                                const AuthIdentity& id) {
        const std::string ip = clientIp(req);
        // The session's own tenant claim, never X-Tenant: the roles map holds only
        // that tenant anyway, but the liveness question must be asked about the
        // tenant the key was minted for.
        std::string uid, generation, label;
        using fileengine::service_key::KeyVerdict;
        const KeyVerdict v = serviceCredCall(KeyCheck::Status, id.service_key_id, "", id.tenant,
                                             ip, uid, generation, &label);
        if (v == KeyVerdict::Unavailable) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"service credentials unavailable"})");
        }
        const std::vector<std::string> tenants =
            v == KeyVerdict::Valid ? ldap_->getTenantsForUser(uid) : std::vector<std::string>{};
        if (!fileengine::service_key::mayRefresh(v, uid, generation, id.user, id.service_key_gen,
                                                 tenants, id.tenant)) {
            audit_->emitAuth("token_refresh", "denied", id.user, id.tenant, ip);
            return unauthorized(req, resp);
        }
        if (!audit_->emitAuth("token_refresh", "ok", id.user, id.tenant, ip)) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");
        }
        std::string jti;
        // The label is re-read at every refresh, so renaming a key on the
        // credentials card reaches its live sessions within one token lifetime.
        std::string token = mintJwt(id.user, id.tenant, {"svc"}, &jti, "",
                                    id.service_key_id, id.service_key_gen, label);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                 std::to_string(cfg_.token_ttl) + "}");
    }

    // POST /v1/auth/2fa — complete (or drive) a second-factor challenge.
    // Body: { "mfa_token": <the pending token from issueToken>,
    //         "action": "verify" (default) | "send" | "enroll_begin" | "enroll_complete",
    //         "method": "totp" | "email" | "recovery",
    //         "code":   <required for verify / enroll_complete> }
    // "send" emails a one-time code; "verify" checks a code and mints the full
    // session (amr=["pwd", <method>]); "enroll_begin"/"enroll_complete" drive grace
    // enrollment for a mandated-but-unenrolled user, ending in a full session.
    void verifyMfa(HTTPServerRequest& req, HTTPServerResponse& resp) {
        const std::string ip = clientIp(req);
        const std::string body = readBody(req);
        const std::string mfaToken = jsonField(body, "mfa_token");
        std::string action = jsonField(body, "action");
        if (action.empty()) action = "verify";
        std::string vmethod = jsonField(body, "method");
        if (vmethod.empty()) vmethod = "totp";
        const std::string code = jsonField(body, "code");
        // Remember this device (SPEC_remember_device §7.2): honoured only after a
        // verified totp/email factor, and only where the tenant allows it.
        const bool remember = jsonField(body, "remember_device") == "true";

        // Validate the pending token: signature + exp, the mfa_pending marker, and
        // the IP binding (a stolen challenge token can't be completed elsewhere).
        Poco::JSON::Object::Ptr claims;
        std::string err;
        long now = static_cast<long>(std::time(nullptr));
        if (mfaToken.empty() ||
            !jwt::verify(mfaToken, cfg_.jwt_secret, now, claims, err) ||
            !claims->optValue<bool>("mfa_pending", false)) {
            return unauthorized(req, resp);
        }
        const std::string user = claims->optValue<std::string>("sub", std::string());
        const std::string tenant = claims->optValue<std::string>("tenant", std::string());
        const std::string boundIp = claims->optValue<std::string>("mip", std::string());
        if (user.empty() || boundIp != ip) {
            audit_->emitAuth("mfa_failure", "denied", user.empty() ? "<unknown>" : user,
                             tenant, ip);
            return unauthorized(req, resp);
        }
        // A challenge begun before a suspension must not complete into a session
        // minted after it (whose iat would step past the epoch).
        if (!userEpochPermits(req, resp, claims, {tenant})) return;

        if (action == "send") {
            bool sent = (vmethod == "email") && mfaEmailChallenge(user, tenant, ip);
            Poco::JSON::Object out;
            out.set("sent", sent);
            std::ostringstream os; out.stringify(os);
            return sendJson(resp, HTTPResponse::HTTP_OK, os.str());
        }

        // Grace enrollment: begin returns the TOTP setup blob (QR/secret) to show.
        if (action == "enroll_begin") {
            HttpResult r = mfaEnrollBegin(user, tenant, ip);
            if (!r.ok || r.status != 200) {
                return sendJson(resp, HTTPResponse::HTTP_BAD_GATEWAY,
                                R"({"error":"could not start enrollment"})");
            }
            return sendJson(resp, HTTPResponse::HTTP_OK, r.body);  // pass through setup blob
        }
        // Grace enrollment: verify the code, enable 2FA, and issue the session.
        if (action == "enroll_complete") {
            std::string recoveryJson;
            if (!mfaEnrollComplete(user, tenant, code, ip, recoveryJson)) {
                audit_->emitAuth("mfa_failure", "denied", user, tenant, ip);
                return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                                R"({"error":"invalid code"})");
            }
            if (!audit_->emitAuth("mfa_success", "ok", user, tenant, ip)) {
                return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                                R"({"error":"audit log unavailable"})");
            }
            std::string extra = ",\"recovery_codes\":" + recoveryJson;
            if (remember) extra += rememberDevice(req, resp, user, tenant, "totp");
            return sendNewSession(resp, user, tenant, {"pwd", "totp"}, ip, extra);
        }

        // action == verify
        if (!mfaVerify(user, tenant, vmethod, code, ip)) {
            audit_->emitAuth("mfa_failure", "denied", user, tenant, ip);
            return sendJson(resp, HTTPResponse::HTTP_UNAUTHORIZED,
                            R"({"error":"invalid or expired second factor"})");
        }
        if (!audit_->emitAuth("mfa_success", "ok", user, tenant, ip)) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");
        }
        sendNewSession(resp, user, tenant, {"pwd", vmethod}, ip,
                       remember ? rememberDevice(req, resp, user, tenant, vmethod) : "");
    }

    // Periodic re-mint: reaching here means the caller's current JWT already
    // verified. Re-resolve roles from LDAP and issue a fresh short-lived token, so
    // Renew a session token. RE-VALIDATES the user against LDAP at refresh time
    // (live), so a deactivated/removed account cannot extend its session, and the
    // new token carries fresh, non-stale security claims (roles + tenants re-read
    // from the directory, not copied from the old token). Access revoked in LDAP
    // stops the very next refresh; an un-refreshed token expires within token_ttl.
    void refreshToken(HTTPServerRequest& req, HTTPServerResponse& resp, const AuthIdentity& id) {
        const std::string ip = clientIp(req);
        // Refresh is the one bearer path that MINTS, and a minted token's iat is
        // past any epoch — so the old token must clear the epoch in its OWN tenant
        // claim as well as the tenant it acts in (authenticate() checked only the
        // latter). Otherwise X-Tenant: <another tenant> would launder a suspended
        // session into a fresh one. Basic-authenticated refreshes carry no token.
        if (id.bearer_claims &&
            !userEpochPermits(req, resp, id.bearer_claims,
                              {id.tenant, id.bearer_claims->optValue<std::string>("tenant",
                                                                                 std::string())}))
            return;
        if (!id.service_key_id.empty()) return refreshServiceKeyToken(req, resp, id);
        // The user must still exist and belong to at least one tenant. In this
        // directory model, deactivation = removal from the tenant's groups, so an
        // empty tenant set means the account is gone/disabled.
        auto tenants = ldap_->getTenantsForUser(id.user);
        if (tenants.empty()) {
            audit_->emitAuth("token_refresh", "denied", id.user, id.tenant, ip);  // best-effort
            return unauthorized(req, resp);  // force re-login
        }
        // Keep the caller's active tenant if it is still valid; otherwise fall
        // back to a tenant they still belong to (never stamp a stale tenant).
        std::string activeTenant = id.tenant;
        bool stillMember = false;
        for (const auto& t : tenants) if (t == activeTenant) { stillMember = true; break; }
        if (!stillMember) activeTenant = tenants.front();
        // And the tenant the NEW token will be stamped with, when that fell back.
        if (id.bearer_claims && activeTenant != id.tenant &&
            !userEpochPermits(req, resp, id.bearer_claims, {activeTenant}))
            return;
        // Fail-closed audit (B): never renew a session we cannot record (when
        // auditing is enabled).
        if (!audit_->emitAuth("token_refresh", "ok", id.user, activeTenant, ip)) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"audit log unavailable"})");
        }
        // mintJwt re-reads roles per tenant live (getRolesByTenant), so the new
        // token reflects current group/role membership, not the old claims. The
        // amr is carried over so a 2FA-completed session doesn't silently downgrade
        // to password-only on refresh (defaults to ["pwd"] for legacy tokens).
        // A remembered-device mark survives only while the tenant stays the
        // token's own (SPEC_remember_device D10).
        std::vector<std::string> amr = id.amr.empty() ? std::vector<std::string>{"pwd"} : id.amr;
        if (id.bearer_claims)
            amr = fileengine::session_amr::carryOver(
                amr, id.bearer_claims->optValue<std::string>("tenant", std::string()), activeTenant);
        std::string jti;
        std::string token = mintJwt(id.user, activeTenant, amr, &jti);
        // Re-score the session under the new jti; the previous jti ages out at its
        // score (the §14 backstop) — AuthIdentity doesn't carry it to ZREM here.
        recordSession(activeTenant, id.user, jti, ip);
        sendJson(resp, HTTPResponse::HTTP_OK,
                 "{\"token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":" +
                 std::to_string(cfg_.token_ttl) + "}");
    }

    void revokeToken(HTTPServerRequest& req, HTTPServerResponse& resp) {
        // Sign-out. Three things happen, and only one of them used to:
        //
        //   1. the jti goes on the shared denylist, so the token stops being
        //      honoured HERE and on every other bridge instance;
        //   2. the WebDAV session-presence entry is cut (PROPOSAL §14), so
        //      external WebDAV stops immediately;
        //   3. the logout is recorded for the audit trail.
        //
        // (1) is the one that makes this a sign-out at all. Without it the token
        // remained valid for the rest of token_ttl in every copy of it — another
        // tab, a script, anything that had read localStorage — and the 204 said
        // the session had ended when nothing had.
        std::string h = req.get("Authorization", "");
        bool revoked = true;
        if (h.compare(0, 7, "Bearer ") == 0) {
            Poco::JSON::Object::Ptr claims;
            std::string err;
            long now = static_cast<long>(std::time(nullptr));
            if (jwt::verify(webdav::trim(h.substr(7)), cfg_.jwt_secret, now, claims, err)) {
                const std::string sub = claims->optValue<std::string>("sub", std::string());
                const std::string tenant = claims->optValue<std::string>("tenant", std::string());
                const std::string jti = claims->optValue<std::string>("jti", std::string());
                const std::string ip = clientIp(req);
                // Only for as long as the token had left to live. Past that it is
                // refused on exp alone and the entry would be dead weight.
                const long exp = claims->optValue<Poco::Int64>("exp", 0);
                revoked = denylist_->revoke(jti, static_cast<int>(exp - now));
                audit_->emitAuth("logout", revoked ? "ok" : "error", sub, tenant, ip);
                dropSession(tenant, sub, jti, ip);
                // "Sign out and forget this device" (?forget_device=1). An ordinary
                // sign-out keeps the device remembered, by design.
                for (const auto& kv : Poco::URI(req.getURI()).getQueryParameters()) {
                    if (kv.first == "forget_device" && (kv.second == "1" || kv.second == "true")) {
                        forgetThisDevice(req, resp, sub, tenant);
                        break;
                    }
                }
                if (!revoked) {
                    webdav::errorLog("logout: could not record the revocation for jti " + jti +
                                     " — the token remains valid until it expires");
                }
            }
        }
        // Say which of the two happened. The client clears its own copy either
        // way, but a sign-out that could not be enforced must not answer with the
        // same 204 as one that was: that is how the old behaviour passed for
        // working. 503 rather than 500 — the store is unavailable, not wrong, and
        // retrying is the right response.
        if (!revoked) {
            return sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                            R"({"error":"revocation_unavailable","error_description":)"
                            R"("signed out locally, but the token could not be revoked server-side"})");
        }
        sendStatus(resp, HTTPResponse::HTTP_NO_CONTENT);
    }

    void whoami(HTTPServerResponse& resp, const AuthIdentity& id) {
        std::string body = "{\"user\":\"" + jsonEscape(id.user) +
                           "\",\"tenant\":\"" + jsonEscape(id.tenant) +
                           "\",\"roles\":" + jsonArray(effectiveRoles(id.roles)) + "}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // RFC 7662-style token introspection. The request already passed
    // authenticate(), so reaching here means the bearer token is valid; reply
    // with active=true and the resolved identity (honoring X-Tenant). Invalid
    // tokens are rejected upstream with 401. Downstream services call this to
    // accept a bridge token without re-authenticating the user themselves.
    void introspect(HTTPServerResponse& resp, const AuthIdentity& id) {
        std::string body = "{\"active\":true,\"user\":\"" + jsonEscape(id.user) +
                           "\",\"tenant\":\"" + jsonEscape(id.tenant) +
                           "\",\"roles\":" + jsonArray(effectiveRoles(id.roles)) + "}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // The tenants the authenticated user can operate in (from LDAP group
    // membership), plus the tenant active on this request so the caller can
    // present a selector with the current choice highlighted. Always includes at
    // least the active tenant; falls back to "default" if nothing resolves.
    void listTenants(HTTPServerResponse& resp, const AuthIdentity& id) {
        std::vector<std::string> tenants = ldap_->getTenantsForUser(id.user);
        if (!id.tenant.empty() &&
            std::find(tenants.begin(), tenants.end(), id.tenant) == tenants.end()) {
            tenants.push_back(id.tenant);
        }
        if (tenants.empty()) tenants.push_back("default");
        std::sort(tenants.begin(), tenants.end());
        tenants.erase(std::unique(tenants.begin(), tenants.end()), tenants.end());

        std::string current = id.tenant.empty() ? "default" : id.tenant;
        std::string body = "{\"tenants\":" + jsonArray(tenants) +
                           ",\"current\":\"" + jsonEscape(current) + "\"}";
        sendJson(resp, HTTPResponse::HTTP_OK, body);
    }

    // Liveness: the process is up and serving.
    void healthz(HTTPServerResponse& resp) {
        sendJson(resp, HTTPResponse::HTTP_OK, R"({"status":"ok"})");
    }

    // Readiness: the gRPC core is reachable. Probe with a root ListDirectory
    // under a system_admin context (no LDAP needed for the probe).
    void readyz(HTTPServerResponse& resp) {
        fileengine_rpc::ListDirectoryRequest request;
        request.set_uid("");
        auto* auth = request.mutable_auth();
        auth->set_user("healthz");
        auth->set_tenant("default");
        auth->add_roles("system_admin");

        auto r = grpc_->listDirectory(request);
        const bool coreOk = r.success();
        // A-ii: when auditing is enabled, surface its reachability so an audit
        // outage drains this instance (audit is a hard dependency for logins).
        const bool auditOk = !audit_->enabled() || audit_->healthy();
        if (coreOk && auditOk) {
            sendJson(resp, HTTPResponse::HTTP_OK, R"({"status":"ready","core":true,"audit":true})");
        } else {
            std::string body = std::string(R"({"status":"unavailable","core":)") +
                               (coreOk ? "true" : "false") + R"(,"audit":)" +
                               (auditOk ? "true" : "false") +
                               (coreOk ? "" : std::string(R"(,"error":")") + r.error() + R"(")") + "}";
            sendJson(resp, HTTPResponse::HTTP_SERVICE_UNAVAILABLE, body);
        }
    }

    Config cfg_;
    // How many entries in one listing will be dir()'d for their side-car
    // children when ?children=1 is asked for. Bounded so a directory of several
    // thousand files cannot turn one HTTP request into several thousand gRPC
    // calls; the response says when the bound was reached rather than letting a
    // partial answer pass for a complete one.
    int children_scan_limit_ =
        webdav::getEnvOrDefault("HTTP_CHILDREN_SCAN_LIMIT", "250").empty()
            ? 250
            : std::atoi(webdav::getEnvOrDefault("HTTP_CHILDREN_SCAN_LIMIT", "250").c_str());
    std::shared_ptr<webdav::GRPCClientWrapper> grpc_;
    std::shared_ptr<webdav::LDAPAuthenticator> ldap_;
    std::shared_ptr<TokenStore> tokens_;
    std::shared_ptr<OAuthProvider> oauth_;
    std::shared_ptr<OAuthStateStore> oauth_states_;
    std::shared_ptr<AuditPublisher> audit_;
    std::shared_ptr<SessionStore> sessions_;
    std::shared_ptr<TokenDenylist> denylist_;
    // Per-tenant WebDAV session-TTL cache (tenant -> {ttl_seconds, expiry-epoch}),
    // so the login/refresh path doesn't call ldap_manager on every request.
    inline static std::mutex sessTtlMu_;
    inline static std::map<std::string, std::pair<long, long>> sessTtlCache_;
    // Per-tenant "requires 2FA" cache (tenant -> {requires, expiry-epoch}), for the
    // tenant-switch enforcement gate. Short-lived; user-independent. `inline static`
    // so it is shared across the per-request handler instances (process-global).
    inline static std::mutex requiresMu_;
    inline static std::map<std::string, std::pair<bool, long>> requiresCache_;
    // Single-use guard for integration-assertion `jti` (replay rejection for the
    // token-exchange endpoint). `inline static` so it is shared process-wide across
    // the per-request handler instances; ReplayGuard is internally thread-safe.
    inline static ReplayGuard replay_;
    // Single-use guard for SSO hand-off code `jti` (§5.5) — a code is redeemable once.
    inline static ReplayGuard sso_replay_;
};

// (definition for HandlerFactory::shed_total_ appears after the class)

// Answers 503 when the server is past its capacity, so an overloaded bridge
// tells the client so rather than closing the socket on it.
//
// Poco drops connections at the TCP level once its accept queue is full, before
// any handler exists — a client then sees a reset and cannot tell overload from
// a broken network, and a proxy in between reports a gateway error rather than
// backpressure. The queue is now deep enough that connections are ACCEPTED, and
// this sheds the excess with a status code the moment a worker looks at it.
class OverloadHandler : public HTTPRequestHandler {
public:
    void handleRequest(HTTPServerRequest&, HTTPServerResponse& resp) override {
        // setStatusAndReason, not setStatus: Poco's setStatus(HTTPStatus) sets the
        // code and leaves the reason phrase alone, which produced "503 OK" on the
        // wire — a status line that reads as a contradiction in any log or proxy.
        resp.setStatusAndReason(HTTPResponse::HTTP_SERVICE_UNAVAILABLE);
        resp.setContentType("application/json");
        // Retry-After is the half of this that makes a client behave well: it
        // says "come back", not "give up".
        resp.set("Retry-After", "1");
        const std::string body = R"({"error":"overloaded","detail":"server is at capacity, retry shortly"})";
        resp.setContentLength(static_cast<std::streamsize>(body.size()));
        resp.send() << body;
    }
};

class HandlerFactory : public HTTPRequestHandlerFactory {
public:
    HandlerFactory(Config cfg,
                   std::shared_ptr<webdav::GRPCClientWrapper> grpc,
                   std::shared_ptr<webdav::LDAPAuthenticator> ldap,
                   std::shared_ptr<TokenStore> tokens,
                   std::shared_ptr<OAuthProvider> oauth,
                   std::shared_ptr<OAuthStateStore> oauth_states,
                   std::shared_ptr<AuditPublisher> audit,
                   std::shared_ptr<SessionStore> sessions,
                   std::shared_ptr<TokenDenylist> denylist)
        : cfg_(std::move(cfg)), grpc_(std::move(grpc)), ldap_(std::move(ldap)), tokens_(std::move(tokens)),
          oauth_(std::move(oauth)), oauth_states_(std::move(oauth_states)), audit_(std::move(audit)),
          sessions_(std::move(sessions)), denylist_(std::move(denylist)) {}

    HTTPRequestHandler* createRequestHandler(const HTTPServerRequest& req) override {
        // Shed before doing any work, but never the monitoring paths: an
        // overloaded server is exactly when its health has to stay readable.
        if (server_ && shed_above_ > 0 &&
            server_->queuedConnections() > shed_above_ &&
            req.getURI().rfind("/healthz", 0) != 0 &&
            req.getURI().rfind("/readyz", 0) != 0 &&
            req.getURI().rfind("/metrics", 0) != 0) {
            shed_total_.fetch_add(1);
            return new OverloadHandler();
        }
        return new RequestHandler(cfg_, grpc_, ldap_, tokens_, oauth_, oauth_states_, audit_,
                                 sessions_, denylist_);
    }

    // Set once the server exists (the factory is built first, to be handed to it).
    void set_server(Poco::Net::HTTPServer* s, int shed_above) {
        server_ = s;
        shed_above_ = shed_above;
    }

    static std::uint64_t shed_total() { return shed_total_.load(); }

private:
    Poco::Net::HTTPServer* server_ = nullptr;   // not owned; set after construction
    int shed_above_ = 0;                        // queued connections tolerated before shedding
    static std::atomic<std::uint64_t> shed_total_;

    Config cfg_;
    std::shared_ptr<webdav::GRPCClientWrapper> grpc_;
    std::shared_ptr<webdav::LDAPAuthenticator> ldap_;
    std::shared_ptr<TokenStore> tokens_;
    std::shared_ptr<OAuthProvider> oauth_;
    std::shared_ptr<OAuthStateStore> oauth_states_;
    std::shared_ptr<AuditPublisher> audit_;
    std::shared_ptr<SessionStore> sessions_;
    std::shared_ptr<TokenDenylist> denylist_;
};

}  // namespace

HttpBridgeServer::HttpBridgeServer(const Config& cfg,
                                   std::shared_ptr<webdav::GRPCClientWrapper> grpc,
                                   std::shared_ptr<webdav::LDAPAuthenticator> ldap)
    : cfg_(cfg), grpc_(std::move(grpc)), ldap_(std::move(ldap)),
      tokens_(std::make_shared<TokenStore>(cfg.token_ttl)),
      oauth_(std::make_shared<OAuthProvider>(OAuthProvider::fromEnv(cfg.oauth_redirect_base))),
      oauth_states_(std::make_shared<OAuthStateStore>(cfg.oauth_state_ttl)),
      audit_(std::make_shared<AuditPublisher>(AuditPublisher::Options{
          cfg.audit_enabled, cfg.redis_host, cfg.redis_port, cfg.redis_password,
          cfg.redis_db, cfg.audit_stream, cfg.audit_stream_maxlen})),
      sessions_(std::make_shared<SessionStore>(SessionStore::Options{
          cfg.webdav_ip_binding_enabled, cfg.redis_host, cfg.redis_port, cfg.redis_password,
          cfg.redis_db, "webdav:session:"})),
      denylist_(std::make_shared<TokenDenylist>(TokenDenylist::Options{
          cfg.revocation_enabled, cfg.redis_host, cfg.redis_port, cfg.redis_password,
          cfg.redis_db, "auth:revoked:", cfg.revocation_cache_ttl,
          cfg.revocation_fail_open})) {}

HttpBridgeServer::~HttpBridgeServer() { stop(); }

// ---- Monitoring / reporting API (consistent across the HTTP services) --------
namespace {
std::string poolFields(Poco::ThreadPool& pool, int maxQueued) {
    return std::string("\"pool\":{\"capacity\":") + std::to_string(pool.capacity()) +
           ",\"used\":" + std::to_string(pool.used()) +
           ",\"available\":" + std::to_string(pool.available()) +
           ",\"max_queued\":" + std::to_string(maxQueued) + "}";
}

// Served on the reporter's own held-back thread, so these answer even when every
// worker thread is mid-transfer. /healthz = liveness; /readyz = has free worker
// capacity (503 when saturated → LB drains this instance); /poolz = live usage.
class MonitorHandler : public HTTPRequestHandler {
public:
    MonitorHandler(Poco::ThreadPool* pool, int maxQueued, std::string service,
                   std::vector<std::string> allowIps)
        : pool_(pool), maxQueued_(maxQueued), service_(std::move(service)),
          allowIps_(std::move(allowIps)) {}
    void handleRequest(HTTPServerRequest& req, HTTPServerResponse& resp) override {
        // Optional IP allowlist (L2). Enforced before serving any probe.
        if (!allowIps_.empty()) {
            std::string ip;
            try { ip = req.clientAddress().host().toString(); } catch (...) {}
            bool ok = false;
            for (const auto& a : allowIps_) if (a == ip) { ok = true; break; }
            if (!ok) return sendJson(resp, HTTPResponse::HTTP_FORBIDDEN, R"({"error":"forbidden"})");
        }
        const std::string path = req.getURI();
        const bool hasCapacity = pool_->available() > 0;
        if (path == "/healthz") {
            sendJson(resp, HTTPResponse::HTTP_OK,
                     std::string("{\"status\":\"ok\",\"service\":\"") + service_ + "\"}");
        } else if (path == "/readyz") {
            sendJson(resp, hasCapacity ? HTTPResponse::HTTP_OK : HTTPResponse::HTTP_SERVICE_UNAVAILABLE,
                     std::string("{\"ready\":") + (hasCapacity ? "true" : "false") +
                     "," + poolFields(*pool_, maxQueued_) + "}");
        } else if (path == "/poolz") {
            sendJson(resp, HTTPResponse::HTTP_OK,
                     std::string("{") + poolFields(*pool_, maxQueued_) +
                     ",\"saturated\":" + (hasCapacity ? "false" : "true") + "}");
        } else if (path == "/metrics") {
            // The same numbers as /poolz, in the exposition format scrapers and
            // load-balancer autoscalers read natively. /poolz stays as it is:
            // machines read this one, people read that one.
            fileengine_monitor::Writer w(service_);
            w.gauge("fileengine_build_info", "Build identity; the value is always 1", 1);
            fileengine_monitor::process_metrics(w);
            const int cap = pool_->capacity();
            const int used = pool_->used();
            w.gauge("fileengine_worker_pool_capacity", "Worker threads this bridge may use", cap);
            w.gauge("fileengine_worker_pool_used", "Worker threads serving a request right now", used);
            w.gauge("fileengine_worker_pool_available", "Worker threads free to take a request",
                    pool_->available());
            w.gauge("fileengine_worker_pool_max_queued",
                    "Requests that may queue once every worker is busy", maxQueued_);
            // The saturation signal to shed load on. /readyz already returns 503
            // at 1.0 so a load balancer drains this instance.
            w.gauge("fileengine_worker_pool_utilization",
                    "used / capacity, as a ratio. The saturation signal for load shedding",
                    cap > 0 ? static_cast<double>(used) / cap : 0.0);
            w.gauge("fileengine_worker_pool_saturated",
                    "1 when no worker is free; /readyz returns 503 in this state",
                    hasCapacity ? 0 : 1);
            const std::string body = w.str();
            resp.setStatus(HTTPResponse::HTTP_OK);
            resp.setContentType(fileengine_monitor::content_type());
            resp.setContentLength(static_cast<std::streamsize>(body.size()));
            resp.send() << body;
        } else {
            sendJson(resp, HTTPResponse::HTTP_NOT_FOUND, R"({"error":"not found"})");
        }
    }
private:
    Poco::ThreadPool* pool_;
    int maxQueued_;
    std::string service_;
    std::vector<std::string> allowIps_;
};

class MonitorHandlerFactory : public HTTPRequestHandlerFactory {
public:
    MonitorHandlerFactory(Poco::ThreadPool* pool, int maxQueued, std::string service,
                          std::vector<std::string> allowIps)
        : pool_(pool), maxQueued_(maxQueued), service_(std::move(service)),
          allowIps_(std::move(allowIps)) {}
    HTTPRequestHandler* createRequestHandler(const HTTPServerRequest&) override {
        return new MonitorHandler(pool_, maxQueued_, service_, allowIps_);
    }
private:
    Poco::ThreadPool* pool_;
    int maxQueued_;
    std::string service_;
    std::vector<std::string> allowIps_;
};
}  // namespace

std::atomic<std::uint64_t> HandlerFactory::shed_total_{0};

void HttpBridgeServer::start() {
    const int threads = cfg_.thread_pool > 0 ? cfg_.thread_pool : 16;

    auto params = new Poco::Net::HTTPServerParams;
    params->setMaxThreads(threads);
    // A DEEP accept queue on purpose. Poco drops connections at the TCP level
    // once this is full — before any handler runs — so a shallow queue means an
    // overloaded bridge resets clients instead of answering them. With room to
    // accept, the factory above sheds the excess with 503 + Retry-After, which a
    // client and a load balancer can both act on. HTTP_MAX_QUEUED overrides it.
    const int max_queued = std::stoi(
        webdav::getEnvOrDefault("HTTP_MAX_QUEUED", std::to_string(threads * 64)));
    params->setMaxQueued(max_queued);
    params->setKeepAlive(true);

    // Use a *dedicated* pool sized to `threads` rather than Poco's shared
    // defaultPool() (capacity 16) — otherwise setMaxThreads is silently capped at
    // 16 and HTTP_THREAD_POOL above 16 has no effect. Each long-lived transfer
    // pins one of these threads for its duration, so this is the real concurrency.
    pool_ = std::make_unique<Poco::ThreadPool>(
        std::min(2, threads), threads, 60 /* idle seconds */);

    Poco::Net::ServerSocket socket(
        Poco::Net::SocketAddress(cfg_.http_host, static_cast<Poco::UInt16>(cfg_.http_port)));

    // Held so the factory can ask the server how deep its queue is; the server
    // owns the factory, so this pointer stays valid for the server's lifetime.
    auto* factory = new HandlerFactory(cfg_, grpc_, ldap_, tokens_, oauth_, oauth_states_, audit_,
                                       sessions_, denylist_);
    server_ = std::make_unique<Poco::Net::HTTPServer>(factory, *pool_, socket, params);
    // Start shedding once the backlog is several times the worker count: enough
    // headroom that an ordinary burst still queues and succeeds, low enough that
    // clients hear about a genuine overload quickly instead of waiting.
    factory->set_server(server_.get(), threads * 4);
    server_->start();
    webdav::infoLog("HTTP bridge listening on " + cfg_.http_host + ":" + std::to_string(cfg_.http_port) +
                    " (threads=" + std::to_string(cfg_.thread_pool) + ")");

    // Dedicated reporter: a single held-back thread + listener so pool usage /
    // health stay answerable for the load balancer even at full saturation.
    monitor_pool_ = std::make_unique<Poco::ThreadPool>(1, 1, 60);
    auto mparams = new Poco::Net::HTTPServerParams;
    mparams->setMaxThreads(1);
    mparams->setMaxQueued(64);
    mparams->setKeepAlive(false);  // free the reporter thread after each response
    Poco::Net::ServerSocket msocket(
        Poco::Net::SocketAddress(cfg_.monitoring_host, static_cast<Poco::UInt16>(cfg_.monitoring_port)));
    monitor_server_ = std::make_unique<Poco::Net::HTTPServer>(
        new MonitorHandlerFactory(pool_.get(), threads * 8, "http_bridge", cfg_.monitoring_allow_ips), *monitor_pool_, msocket, mparams);
    monitor_server_->start();
    webdav::infoLog("HTTP bridge monitoring (/healthz /readyz /poolz) listening on " +
                    cfg_.monitoring_host + ":" + std::to_string(cfg_.monitoring_port));
}

void HttpBridgeServer::stop() {
    if (monitor_server_) {
        monitor_server_->stop();
        monitor_server_.reset();
    }
    if (server_) {
        server_->stop();
        server_.reset();
    }
}

}  // namespace httpbridge
