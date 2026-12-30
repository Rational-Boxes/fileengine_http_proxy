// Seeded random-input fuzzing of the bridge's pure input boundaries.
//
// Bounded (FUZZ_ITERATIONS, default 200 per target) and reproducible
// (FUZZ_SEED, default 20261230; printed per target and in every failure).
// Each target asserts a PROPERTY of the output, not merely "did not throw",
// and mixes deliberately out-of-range input into every run (see fuzz_support.h).
//
// Targets: Host/X-Tenant tenant parsing, the OAuth return-URL allowlist, the
// URL codec, Range planning, the playback media allowlist, the streaming-upload
// route classifier, core-error -> HTTP status, HS256 JWT verify (forgery and
// mutation), trusted-proxy client-IP resolution and CIDR matching, the archive
// selection body parser (JSON + form), ZIP name sanitising / sibling naming /
// DOS time / Content-Disposition / the writer, ticket TTL clamping and claim
// checks, the reserved-role normaliser, and the CORS allow-list.
//
// The product defects these targets found (CIDR prefix wrap, ZIP names over
// 65535 bytes, urlDecode of invalid escapes) were fixed on fix/hardening-findings;
// their former pins are the ordinary tests at the bottom.
#include <gtest/gtest.h>

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <Poco/JSON/Object.h>

#include "fuzz_support.h"

#include "../include/utils.h"
#include "archive_selection.h"
#include "client_ip.h"
#include "cors.h"
#include "jwt.h"
#include "range_response.h"
#include "tenant_role_policy.h"
#include "ticket_claims.h"
#include "zip_stream.h"

namespace {

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string randomHost(fuzz::Gen& g) {
    static const std::vector<std::string> labels = {
        "acme", "www", "WWW", "login", "LOGIN", "Login", "acme-drive", "www-drive", "login-drive",
        "127", "10", "0", "-", "--", "a-", "-a", "xn--80ak6aa92e", "l\xd0\xbegin", "", " acme",
        "acme ", "ac\x00me", "ACME", "a.b", "a_b", "%61cme", "acme%2e", "123abc", "999999999999"};
    std::string host = g.coin(70) ? g.pick(labels) : g.hostile("acme");
    if (g.coin(80)) host += g.coin() ? ".example.com" : "." + g.hostile("example.com");
    if (g.coin(30)) host += ":" + g.hostile("8088");
    if (g.coin(10)) host += ".";
    return host;
}

}  // namespace

// ── tenant from Host / X-Tenant ─────────────────────────────────────────────

TEST(Fuzz, HostnameTenantIsAPlainNonReservedLabelOrNothing) {
    auto g = fuzz::start("extractTenantFromHostname");
    webdav::setLoginLabel("login");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string host = randomHost(g);
        FUZZ_TRACE(i, host);
        const std::string t = webdav::extractTenantFromHostname(host);
        if (t.empty()) continue;
        // The tenant is the first '-' segment of the first label of the host
        // before any port: no separator of any of those kinds may survive.
        EXPECT_EQ(t.find('.'), std::string::npos);
        EXPECT_EQ(t.find(':'), std::string::npos);
        EXPECT_EQ(t.find('-'), std::string::npos);
        EXPECT_FALSE(webdav::isReservedTenantLabel(t)) << "a reserved label became a tenant";
        EXPECT_NE(t.find_first_not_of("0123456789"), std::string::npos) << "an IPv4 literal became a tenant";
        EXPECT_EQ(t.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_"), std::string::npos)
            << "a label outside the tenant-name rule became a tenant";
        std::string folded = host;   // DNS is case-insensitive: compare case-folded
        for (char& c : folded) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        EXPECT_EQ(folded.rfind(t, 0), 0u) << "the tenant must be a prefix of the (case-folded) host";
        EXPECT_LE(t.size(), host.size());
    }
}

// Out-of-range bytes in the leading label: DN specials, controls, NUL, high
// bytes, upper case. Only a plain [a-z0-9_] label (case-folded) is a tenant.
TEST(Fuzz, HostnameTenantRefusesEveryByteOutsideTheRule) {
    auto g = fuzz::start("extractTenantFromHostname/bytes");
    webdav::setLoginLabel("login");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string label = g.fromAlphabet("acmeACME019_", static_cast<size_t>(g.range(1, 12)));
        const size_t at = static_cast<size_t>(g.range(0, static_cast<int>(label.size())));
        const char bad = static_cast<char>(g.range(0, 255));
        if (g.coin(70)) label.insert(at, 1, bad);
        const std::string host = label + ".example.com";
        FUZZ_TRACE(i, host);
        const std::string t = webdav::extractTenantFromHostname(host);
        std::string seg = label.substr(0, label.find_first_of("-.:"));   // what the split keeps
        for (char& c : seg) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        const bool plain = label.find(':') == std::string::npos &&   // a ':' ends the host: no dot, no tenant
                           !seg.empty() &&
                           seg.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") == std::string::npos &&
                           seg.find_first_not_of("0123456789") != std::string::npos && !webdav::isReservedTenantLabel(seg);
        EXPECT_EQ(t, plain ? seg : std::string()) << fuzz::show(host);
    }
}

TEST(Fuzz, ResolveTenantNeverHonoursAReservedNameAndAnswersEmptyOnlyForAMalformedHeader) {
    auto g = fuzz::start("resolveTenant");
    webdav::setLoginLabel("login");
    const std::vector<std::string> reserved = {"login", "LOGIN", "Login", "www", "WWW", "wWw"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string header = g.coin(30) ? g.pick(reserved) : (g.coin(20) ? "" : g.hostile("acme"));
        const std::string host = randomHost(g);
        FUZZ_TRACE(i, header + " | " + host);
        const std::string t = webdav::resolveTenant(header, host);
        if (webdav::isMalformedTenantHeader(header)) {
            // An explicit header outside the tenant-name rule: "" (the door
            // answers 400), never passed through and never the host's tenant.
            EXPECT_EQ(t, "") << "a malformed X-Tenant resolved to a tenant";
            continue;
        }
        EXPECT_FALSE(t.empty());
        EXPECT_FALSE(webdav::isReservedTenantLabel(t));
        EXPECT_EQ(t.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_"), std::string::npos);
        if (!header.empty() && !webdav::isReservedTenantLabel(header)) {
            EXPECT_EQ(t, webdav::normalizeTenantName(header)) << "a non-reserved X-Tenant is the (lower-cased) tenant";
        } else {
            const std::string fromHost = webdav::extractTenantFromHostname(host);
            EXPECT_EQ(t, fromHost.empty() ? std::string("default") : fromHost);
        }
    }
}

TEST(Fuzz, LoginLabelValidationNeverAdoptsAnUnmatchableLabel) {
    auto g = fuzz::start("setLoginLabel");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        webdav::setLoginLabel("login");
        const std::string cand = g.coin(30) ? g.fromAlphabet("abcxyz019-_. #", static_cast<size_t>(g.range(0, 70)))
                                            : g.hostile("signin");
        FUZZ_TRACE(i, cand);
        std::string why;
        const bool ok = webdav::setLoginLabel(cand, &why);
        const std::string now = webdav::loginLabel();
        if (!ok) {
            EXPECT_EQ(now, "login") << "a rejected label must leave the previous one in force";
            EXPECT_FALSE(why.empty());
            continue;
        }
        // Whatever was adopted must be a label a hostname can actually carry,
        // or the reservation silently reserves nothing (fail-open).
        EXPECT_FALSE(now.empty());
        EXPECT_LE(now.size(), 63u);
        EXPECT_EQ(now.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789"), std::string::npos) << now;
        EXPECT_NE(now.find_first_not_of("0123456789"), std::string::npos);
        EXPECT_EQ(webdav::extractTenantFromHostname(now + ".example.com"), "")
            << "the adopted label must be reserved on a real host";
    }
    webdav::setLoginLabel("login");
}

// ── OAuth return-URL allowlist ──────────────────────────────────────────────

TEST(Fuzz, ReturnUrlAllowlistNeverAdmitsAnotherAuthority) {
    auto g = fuzz::start("returnUrlAllowed");
    const std::string allow = "https://app.example.com, https://admin.example.com/spa/";
    const std::vector<std::string> tails = {
        "", "/", "/cb", "?x=1", "#f", ".evil.com", "X", ":8443", "@evil.com", "%2f", "\\evil.com",
        "%40evil.com", "/../../", "//evil.com", "\r\n", std::string("\0evil", 5), ".", "-",
        "\xd0\xb0"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string url;
        switch (g.range(0, 3)) {
            case 0: url = "https://app.example.com" + g.pick(tails) + (g.coin() ? g.hostile("x") : ""); break;
            case 1: url = "https://admin.example.com" + g.pick(tails) + g.pick(tails); break;
            case 2: url = g.pick(std::vector<std::string>{"http://", "https://", "HTTPS://", "javascript:", "//", ""}) +
                          g.hostile("app.example.com"); break;
            default: url = g.hostile("https://app.example.com/cb"); break;
        }
        FUZZ_TRACE(i, url);
        if (!webdav::returnUrlAllowed(allow, url)) continue;
        // Admitted => it is exactly an allow-listed origin followed by a
        // boundary, or under the path-prefix entry.
        const bool app = url.rfind("https://app.example.com", 0) == 0 &&
                         (url.size() == 23 || url[23] == '/' || url[23] == '?' || url[23] == '#');
        const bool admin = url.rfind("https://admin.example.com/spa/", 0) == 0;
        EXPECT_TRUE(app || admin) << "admitted a URL outside the allowlist";
    }
}

// ── URL codec ───────────────────────────────────────────────────────────────

TEST(Fuzz, UrlEncodeRoundTripsArbitraryBytesAndEmitsOnlySafeCharacters) {
    auto g = fuzz::start("urlEncode/urlDecode");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string raw = g.hostile("hello world/?&=:@");
        FUZZ_TRACE(i, raw);
        const std::string enc = webdav::urlEncode(raw);
        for (size_t k = 0; k < enc.size(); ++k) {
            const unsigned char c = static_cast<unsigned char>(enc[k]);
            const bool unreserved = std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~';
            if (c == '%') {
                ASSERT_LT(k + 2, enc.size() + 0u);
                ASSERT_TRUE(std::isxdigit(static_cast<unsigned char>(enc[k + 1])) &&
                            std::isxdigit(static_cast<unsigned char>(enc[k + 2])));
                k += 2;
            } else {
                ASSERT_TRUE(unreserved) << "unsafe byte " << int(c) << " in " << fuzz::show(enc);
            }
        }
        EXPECT_EQ(webdav::urlDecode(enc), raw);
        // Decoding hostile input never grows it (every escape shrinks 3 -> 1).
        EXPECT_LE(webdav::urlDecode(raw).size(), raw.size());
    }
}

// ── Range planning ──────────────────────────────────────────────────────────

TEST(Fuzz, RangePlanStaysInsideTheFile) {
    auto g = fuzz::start("planRange");
    const int n = fuzz::iterations(2000);   // cheap: 2000 by default
    for (int i = 0; i < n; ++i) {
        const bool has = g.coin(80);
        const long total = g.edgeLong();
        // The caller's contract (http_server.cpp): parseRange yields start >= 0,
        // and an end before the start is discarded as "no range".
        long rs = g.edgeLong();
        if (rs < 0) rs = (rs == std::numeric_limits<long>::min()) ? 0 : -rs;
        long re = -1;
        if (!g.coin(30) && rs < std::numeric_limits<long>::max() - 100000)
            re = rs + std::labs(g.edgeLong() % 100000);
        FUZZ_TRACE(i, std::to_string(has) + " " + std::to_string(rs) + "-" + std::to_string(re) +
                          "/" + std::to_string(total));
        const auto p = httpbridge::planRange(has, rs, re, total);
        ASSERT_TRUE(p.status == 200 || p.status == 206 || p.status == 416) << p.status;
        if (p.status == 200) {
            EXPECT_TRUE(!has || total <= 0);
            EXPECT_EQ(p.length, total > 0 ? total : -1);
            EXPECT_TRUE(p.content_range.empty());
        } else if (p.status == 416) {
            EXPECT_TRUE(has && total > 0 && rs >= total);
            EXPECT_EQ(p.content_range, "bytes */" + std::to_string(total));
        } else {
            ASSERT_TRUE(has && total > 0);
            EXPECT_GE(p.start, 0);
            EXPECT_LT(p.start, total);
            EXPECT_GE(p.length, 1);
            EXPECT_LE(p.length, total - p.start) << "a 206 may not run past the end";
            const long end = p.start + p.length - 1;
            if (re >= 0) EXPECT_EQ(end, std::min(re, total - 1));
            else EXPECT_EQ(end, total - 1);
            EXPECT_EQ(p.content_range, "bytes " + std::to_string(p.start) + "-" + std::to_string(end) +
                                           "/" + std::to_string(total));
        }
    }
}

TEST(Fuzz, PlaybackMimeIsAlwaysFromTheFixedAllowlist) {
    auto g = fuzz::start("playbackMimeFor");
    const std::set<std::string> allowed = {"", "video/webm", "video/mp4", "audio/mp4", "audio/mpeg", "audio/ogg"};
    const std::vector<std::string> exts = {".webm", ".MP4", ".m4v", ".mp3", ".ogg", ".opus", ".oga", ".m4a",
                                           ".html", ".svg", ".js", ".htm", ".xhtml", ".mp4.html", ".",
                                           ".webm%00.html", std::string(".mp4\0.html", 10), ".mp4 "};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string name = g.hostile("clip") + (g.coin(80) ? g.pick(exts) : "");
        FUZZ_TRACE(i, name);
        const std::string m = httpbridge::playbackMimeFor(name);
        EXPECT_TRUE(allowed.count(m)) << m;
        if (!m.empty()) {
            const std::string ext = lower(name.substr(name.rfind('.') + 1));
            EXPECT_TRUE(ext == "webm" || ext == "mp4" || ext == "m4v" || ext == "m4a" || ext == "mp3" ||
                        ext == "ogg" || ext == "oga" || ext == "opus")
                << "served " << m << " for ext " << fuzz::show(ext);
        }
    }
}

TEST(Fuzz, OnlyTheExactContentPutGetsTheStreamingAllowance) {
    auto g = fuzz::start("isStreamingUploadPath");
    const std::vector<std::string> methods = {"PUT", "put", "GET", "POST", "PATCH", "", "PUT ", "PROPFIND"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string m = g.pick(methods);
        std::string path;
        switch (g.range(0, 3)) {
            case 0: path = "/v1/files/" + g.hostile("abc") + "/content"; break;
            case 1: path = "/v1/files/" + g.hostile("abc") + "/" + g.hostile("content"); break;
            case 2: path = g.hostile("/v1/files/abc/content"); break;
            default: path = "/v1/" + g.hostile("files") + "/abc/content" + (g.coin() ? g.hostile("") : ""); break;
        }
        FUZZ_TRACE(i, m + " " + path);
        if (!webdav::isStreamingUploadPath(m, path)) continue;
        EXPECT_EQ(m, "PUT");
        const std::string pre = "/v1/files/", suf = "/content";
        ASSERT_GT(path.size(), pre.size() + suf.size());
        EXPECT_EQ(path.rfind(pre, 0), 0u);
        EXPECT_EQ(path.compare(path.size() - suf.size(), suf.size(), suf), 0);
        const std::string uid = path.substr(pre.size(), path.size() - pre.size() - suf.size());
        EXPECT_FALSE(uid.empty());
        EXPECT_EQ(uid.find('/'), std::string::npos) << "the uid is exactly one segment";
    }
}

TEST(Fuzz, CoreErrorMapsToADocumentedStatus) {
    auto g = fuzz::start("httpStatusForCoreError");
    const std::vector<std::string> phrases = {"permission", "Only an admin", "not exist", "not found",
                                              "No versions available", "subtree", "already been erased",
                                              "PERMISSION", "Permission"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string err = g.hostile("connection reset");
        if (g.coin(40)) err += g.pick(phrases);
        FUZZ_TRACE(i, err);
        const int st = webdav::httpStatusForCoreError(err);
        EXPECT_TRUE(st == 400 || st == 403 || st == 404 || st == 409 || st == 410 || st == 500) << st;
        if (err.find("permission") != std::string::npos) EXPECT_EQ(st, 403);
    }
}

// ── HS256 JWT ───────────────────────────────────────────────────────────────

TEST(Fuzz, NoForgedOrMutatedTokenVerifies) {
    auto g = fuzz::start("jwt::verify");
    const std::string secret = "fuzz-secret-value-0123456789abcdef";
    Poco::JSON::Object::Ptr c = new Poco::JSON::Object();
    c->set("sub", "alice");
    c->set("tenant", "acme");
    c->set("exp", static_cast<Poco::Int64>(2000000000));
    const std::string good = httpbridge::jwt::sign(c, secret);
    Poco::JSON::Object::Ptr out;
    std::string err;
    ASSERT_TRUE(httpbridge::jwt::verify(good, secret, 1000, out, err)) << err;
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string tok;
        switch (g.range(0, 4)) {
            case 0: tok = g.mutate(good); break;
            case 1: tok = g.hostile(good); break;
            case 2: tok = good.substr(0, static_cast<size_t>(g.range(0, static_cast<int>(good.size())))); break;
            case 3: tok = good + g.hostile("."); break;
            default: {  // a re-signed header/payload under a different secret
                Poco::JSON::Object::Ptr f = new Poco::JSON::Object();
                f->set("sub", g.hostile("admin"));
                f->set("exp", static_cast<Poco::Int64>(g.edgeLong()));
                tok = httpbridge::jwt::sign(f, g.hostile("guess"));
            }
        }
        if (tok == good) continue;
        FUZZ_TRACE(i, tok);
        out = nullptr;
        err.clear();
        EXPECT_FALSE(httpbridge::jwt::verify(tok, secret, 1000, out, err)) << "forged token verified";
        EXPECT_FALSE(err.empty());
    }
}

TEST(Fuzz, ASignedTokenRoundTripsAndExpiryFailsClosedOnOddExpValues) {
    auto g = fuzz::start("jwt::sign/verify exp");
    const std::string secret = "fuzz-secret-value-0123456789abcdef";
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        Poco::JSON::Object::Ptr c = new Poco::JSON::Object();
        const std::string sub = g.printable(static_cast<size_t>(g.range(0, 60)));
        c->set("sub", sub);
        const long now = g.coin(80) ? 1700000000 : g.edgeLong();
        int kind = g.range(0, 5);
        std::string desc;
        switch (kind) {
            case 0: { long e = g.edgeLong(); c->set("exp", static_cast<Poco::Int64>(e)); desc = std::to_string(e); break; }
            case 1: c->set("exp", std::string(g.hostile("soon"))); desc = "string"; break;
            case 2: c->set("exp", g.pick(std::vector<double>{NAN, INFINITY, -INFINITY, 1e300, -1e300, 0.5})); desc = "double"; break;
            case 3: c->set("exp", Poco::Dynamic::Var()); desc = "null"; break;
            case 4: c->set("exp", true); desc = "bool"; break;
            default: desc = "absent"; break;
        }
        FUZZ_TRACE(i, sub + " exp=" + desc + " now=" + std::to_string(now));
        const std::string tok = httpbridge::jwt::sign(c, secret);
        Poco::JSON::Object::Ptr out;
        std::string err;
        const bool ok = httpbridge::jwt::verify(tok, secret, now, out, err);
        if (kind == 0) {
            const long exp = c->getValue<Poco::Int64>("exp");
            EXPECT_EQ(ok, now < exp) << err;
        } else if (kind == 5) {
            EXPECT_TRUE(ok) << err;   // documented gap: no exp => no expiry (test_security.cpp)
        } else if (ok) {
            // An exp that is not an integer must never extend a session: if it
            // verified, the value must have converted to a future integer.
            const long exp = static_cast<long>(out->optValue<Poco::Int64>("exp", 0));
            EXPECT_LT(now, exp) << "a non-integer exp was honoured as unexpired";
        }
        if (ok) EXPECT_EQ(out->optValue<std::string>("sub", "<none>"), sub);
    }
}

// ── trusted-proxy client IP ─────────────────────────────────────────────────

TEST(Fuzz, ClientIpIsThePeerOrAnXffHopAndNeverASpoofFromAnUntrustedPeer) {
    auto g = fuzz::start("resolveClientIp");
    const std::vector<std::string> trusted = {"10.0.0.0/8", "127.0.0.1"};
    const std::vector<std::string> ips = {"10.0.0.5", "127.0.0.1", "203.0.113.9", "198.51.100.7", "::1",
                                          "fe80::1", "10.999.0.1", "", " ", "garbage", "1.2.3.4"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string peer = g.coin(70) ? g.pick(ips) : g.hostile("10.0.0.5");
        std::string xff;
        const int hops = g.range(0, 5);
        for (int h = 0; h < hops; ++h) xff += (h ? (g.coin() ? "," : ", ") : "") + (g.coin(60) ? g.pick(ips) : g.hostile("9.9.9.9"));
        FUZZ_TRACE(i, peer + " | " + xff);
        const std::string ip = httpbridge::resolveClientIp(peer, xff, trusted);
        if (!httpbridge::isTrustedProxy(peer, trusted)) {
            EXPECT_EQ(ip, peer) << "an untrusted peer chose its own client address";
            continue;
        }
        // Via a trusted proxy: the peer, or one of the XFF hops (trimmed), and
        // never a hop that is itself a trusted proxy.
        if (ip == peer) continue;
        bool found = false;
        std::stringstream ss(xff);
        std::string h;
        while (std::getline(ss, h, ',')) {
            const size_t a = h.find_first_not_of(" \t"), b = h.find_last_not_of(" \t");
            if (a != std::string::npos && h.substr(a, b - a + 1) == ip) found = true;
        }
        EXPECT_TRUE(found) << "result is neither the peer nor an XFF hop: " << fuzz::show(ip);
        EXPECT_FALSE(httpbridge::isTrustedProxy(ip, trusted));
    }
}

TEST(Fuzz, CidrMatchingFailsClosedOnGarbage) {
    auto g = fuzz::start("ipInCidr");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string ip = g.coin(50) ? "10.1.2.3" : g.hostile("10.1.2.3");
        const std::string cidr = g.coin(30)
            ? "10.0.0.0/" + g.pick(std::vector<std::string>{"-1", "33", "99999999999999999999", "", " 8", "8x", "0x8", "NaN", "129", "4294967295"})
            : g.hostile("10.0.0.0/8");
        FUZZ_TRACE(i, ip + " in " + cidr);
        const bool in = httpbridge::ipInCidr(ip, cidr);
        if (!in) continue;
        // A match is only possible when both sides are addresses. (Poco reads
        // an EMPTY string as the wildcard 0.0.0.0, so "" is accepted as one.)
        Poco::Net::IPAddress a;
        const bool blank = ip.find_first_not_of(" \t") == std::string::npos;
        EXPECT_TRUE(blank || Poco::Net::IPAddress::tryParse(ip, a)) << "matched an unparseable ip";
        const std::string net = cidr.substr(0, cidr.find('/'));
        Poco::Net::IPAddress b;
        EXPECT_TRUE(net.find_first_not_of(" \t") == std::string::npos || Poco::Net::IPAddress::tryParse(net, b))
            << "matched an unparseable network";
        if (cidr.find('/') != std::string::npos && b.family() == Poco::Net::IPAddress::IPv4) {
            const std::string pfx = cidr.substr(cidr.find('/') + 1);
            // Only a 1-3 digit decimal prefix within 0..32 can match at all;
            // "0x8", "8x", " 8", "" and 2^32+n match nothing (CidrPrefixIsParsedStrictly).
            EXPECT_TRUE(!pfx.empty() && pfx.size() <= 3 && pfx.find_first_not_of("0123456789") == std::string::npos &&
                        std::stoi(pfx) <= 32) << "matched with a malformed prefix " << fuzz::show(pfx);
        }
    }
}

// ── archive selection body ──────────────────────────────────────────────────

TEST(Fuzz, ArchiveSelectionIsBoundedValidatedAndNeverThrows) {
    using namespace httpbridge::archive;
    auto g = fuzz::start("parseSelection");
    const std::string A = "11111111-2222-3333-4444-555555555555";
    const std::vector<std::string> types = {"application/json", "application/x-www-form-urlencoded",
                                            "application/x-www-form-urlencoded; charset=UTF-8", "text/plain", "",
                                            "application/json; charset=utf-8", "APPLICATION/JSON"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string ct = g.pick(types);
        std::string body;
        switch (g.range(0, 5)) {
            case 0: body = "{\"uids\":[\"" + A + "\"," + g.hostile("\"x\"") + "]}"; break;
            case 1: body = "{\"uids\":" + g.hostile("[]") + "}"; break;
            case 2: body = "uids=" + A + "%2C" + g.hostile("abc") + "&ticket=" + g.hostile("t"); break;
            case 3: body = "{\"uids\":" + g.deepJson(static_cast<size_t>(g.range(1, 50000))) + "}"; break;
            case 4: body = "uids=" + std::string(static_cast<size_t>(g.range(0, 200)), '-') + "," + g.hostile(A); break;
            default: body = g.hostile("uids=" + A); break;
        }
        FUZZ_TRACE(i, ct + " | " + body);
        std::set<std::string> out;
        std::string err;
        SelectionParse r = SelectionParse::Invalid;
        ASSERT_NO_THROW(r = parseSelection(ct, body, out, err));
        if (r == SelectionParse::Ok) {
            EXPECT_FALSE(out.empty());
            EXPECT_LE(out.size(), kMaxSelection);
            for (const auto& u : out) {
                EXPECT_TRUE(plausibleUid(u)) << fuzz::show(u);
                EXPECT_EQ(u.find_first_of("/.\\%\0 ", 0, 6), std::string::npos) << fuzz::show(u);
            }
        } else if (r == SelectionParse::Invalid) {
            EXPECT_FALSE(err.empty()) << "a refusal must say why";
        } else {
            EXPECT_TRUE(out.empty());
        }
        if (body.size() > kMaxSelectionBody) EXPECT_EQ(r, SelectionParse::Invalid);
    }
}

// ── ZIP ─────────────────────────────────────────────────────────────────────

TEST(Fuzz, ZipSegmentCanNeverClimbOrHideASeparator) {
    using namespace httpbridge::zip;
    auto g = fuzz::start("sanitizeSegment");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string raw = g.hostile("report.pdf");
        FUZZ_TRACE(i, raw);
        const std::string s = sanitizeSegment(raw);
        ASSERT_FALSE(s.empty());
        EXPECT_NE(s, ".");
        EXPECT_NE(s, "..");
        for (unsigned char c : s) {
            EXPECT_TRUE(c != '/' && c != '\\' && c >= 0x20 && c != 0x7f) << "byte " << int(c);
        }
        EXPECT_NE(s.back(), '.');
        EXPECT_NE(s.back(), ' ');
        EXPECT_LE(s.size(), std::max<size_t>(raw.size(), 1));
    }
}

TEST(Fuzz, SiblingNamesAreUniqueCaseInsensitively) {
    using namespace httpbridge::zip;
    auto g = fuzz::start("SiblingNames");
    const int rounds = std::max(1, fuzz::iterations() / 20);
    for (int r = 0; r < rounds; ++r) {
        SiblingNames names;
        std::set<std::string> seen;
        const std::vector<std::string> base = {"Report.pdf", "report.PDF", ".env", ".ENV", "a", "A", "a (2)", "a (2).x",
                                               "x.tar.gz", "X.TAR.GZ", "", ".", "..", "name (2)"};
        for (int k = 0; k < 40; ++k) {
            const std::string want = g.coin(70) ? g.pick(base) : g.hostile("a");
            FUZZ_TRACE(r * 40 + k, want);
            const std::string got = names.claim(want);
            EXPECT_TRUE(seen.insert(lower(got)).second) << "duplicate archive path " << fuzz::show(got);
        }
    }
}

TEST(Fuzz, DosTimeFieldsAreAlwaysInRange) {
    using namespace httpbridge::zip;
    auto g = fuzz::start("dosTimeFromUnix");
    const int n = fuzz::iterations(2000);
    for (int i = 0; i < n; ++i) {
        const int64_t e = g.coin(50) ? static_cast<int64_t>(g.edgeLong())
                                     : static_cast<int64_t>(g.range(0, 2000000000)) * (g.coin() ? 2 : 1);
        FUZZ_TRACE(i, std::to_string(e));
        const DosTime d = dosTimeFromUnix(e);
        const int month = (d.date >> 5) & 0xF, day = d.date & 0x1F;
        const int hour = d.time >> 11, minute = (d.time >> 5) & 0x3F, sec2 = d.time & 0x1F;
        EXPECT_GE(month, 1); EXPECT_LE(month, 12);
        EXPECT_GE(day, 1);   EXPECT_LE(day, 31);
        EXPECT_LE(hour, 23); EXPECT_LE(minute, 59); EXPECT_LE(sec2, 29);
    }
}

TEST(Fuzz, ContentDispositionCannotBreakOutOfItsHeader) {
    using namespace httpbridge::zip;
    auto g = fuzz::start("attachmentDisposition");
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string name = g.hostile("Plan \xc3\xbc.zip");
        FUZZ_TRACE(i, name);
        const std::string h = attachmentDisposition(name);
        const std::string pre = "attachment; filename=\"";
        ASSERT_EQ(h.rfind(pre, 0), 0u);
        const size_t close = h.find('"', pre.size());
        ASSERT_NE(close, std::string::npos);
        const std::string ascii = h.substr(pre.size(), close - pre.size());
        EXPECT_FALSE(ascii.empty());
        EXPECT_EQ(h.substr(close, 20), "\"; filename*=UTF-8''") << "the quoted fallback ended early";
        for (unsigned char c : h) EXPECT_TRUE(c >= 0x20 && c < 0x7f) << "byte " << int(c) << " in a header";
        for (unsigned char c : ascii) EXPECT_TRUE(c != '"' && c != '\\' && c != ';' && c != '%' && c != '/');
    }
}

TEST(Fuzz, ZipWriterOutputParsesForRandomEntries) {
    using namespace httpbridge::zip;
    auto g = fuzz::start("zip::Writer");
    const int rounds = std::max(1, fuzz::iterations() / 10);
    for (int r = 0; r < rounds; ++r) {
        std::string out;
        Writer w([&out](const char* p, size_t len) { out.append(p, len); return true; });
        const int entries = g.range(0, 12);
        std::vector<std::pair<std::string, std::string>> files;
        SiblingNames names;
        for (int k = 0; k < entries; ++k) {
            // Entry paths over 65535 bytes are refused (ZipEntryPathOver65535BytesIsRefused),
            // so the property run keeps them under the 16-bit name field.
            std::string raw = g.hostile("f.txt");
            if (raw.size() > 4000) raw.resize(4000);
            const std::string name = names.claim(sanitizeSegment(raw));
            std::string body = g.coin(20) ? std::string() : g.bytes(static_cast<size_t>(g.range(0, 70000)));
            ASSERT_TRUE(w.beginFile(name, g.coin() ? 0 : g.range(1, 2000000000)));
            size_t at = 0;
            while (at < body.size()) {   // deliver in random chunks, as the core does
                const size_t len = std::min(body.size() - at, static_cast<size_t>(g.range(1, 9000)));
                ASSERT_TRUE(w.data(body.data() + at, len));
                at += len;
            }
            ASSERT_TRUE(w.endFile());
            files.emplace_back(name, body);
        }
        ASSERT_TRUE(w.finish());
        SCOPED_TRACE(::testing::Message() << "FUZZ_SEED=" << fuzz::seed() << " round=" << r);
        ASSERT_EQ(w.bytesWritten(), out.size());
        ASSERT_GE(out.size(), 22u);
        const size_t eocd = out.size() - 22;
        auto rd32 = [&](size_t a) { return static_cast<uint32_t>(static_cast<uint8_t>(out[a])) | static_cast<uint32_t>(static_cast<uint8_t>(out[a + 1])) << 8 |
                                           static_cast<uint32_t>(static_cast<uint8_t>(out[a + 2])) << 16 | static_cast<uint32_t>(static_cast<uint8_t>(out[a + 3])) << 24; };
        auto rd16 = [&](size_t a) { return static_cast<uint16_t>(static_cast<uint8_t>(out[a]) | static_cast<uint8_t>(out[a + 1]) << 8); };
        ASSERT_EQ(rd32(eocd), 0x06054B50u);
        ASSERT_EQ(rd16(eocd + 10), files.size());
        // Walk the central directory and check every entry's CRC + bytes.
        size_t p = rd32(eocd + 16);
        for (const auto& f : files) {
            ASSERT_EQ(rd32(p), 0x02014B50u);
            const uint32_t crc = rd32(p + 16), csize = rd32(p + 20), usize = rd32(p + 24);
            const uint16_t nameLen = rd16(p + 28), extraLen = rd16(p + 30), commentLen = rd16(p + 32);
            const uint32_t local = rd32(p + 42);
            EXPECT_EQ(out.substr(p + 46, nameLen), f.first);
            EXPECT_EQ(usize, f.second.size());
            EXPECT_EQ(crc, static_cast<uint32_t>(::crc32(0, reinterpret_cast<const Bytef*>(f.second.data()), static_cast<uInt>(f.second.size()))));
            const size_t dataAt = local + 30 + rd16(local + 26) + rd16(local + 28);
            z_stream z{};
            ASSERT_EQ(inflateInit2(&z, -15), Z_OK);
            std::string inflated(f.second.size() + 16, '\0');
            z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(out.data() + dataAt));
            z.avail_in = csize;
            z.next_out = reinterpret_cast<Bytef*>(&inflated[0]);
            z.avail_out = static_cast<uInt>(inflated.size());
            const int rc = inflate(&z, Z_FINISH);
            inflated.resize(z.total_out);
            inflateEnd(&z);
            EXPECT_EQ(rc, Z_STREAM_END);
            EXPECT_EQ(inflated, f.second);
            p += 46 + nameLen + extraLen + commentLen;
        }
    }
}

// ── tickets, roles, CORS ────────────────────────────────────────────────────

TEST(Fuzz, PlaybackTtlIsAlwaysWithinTheCap) {
    auto g = fuzz::start("clampPlaybackTtl");
    const int n = fuzz::iterations(2000);
    for (int i = 0; i < n; ++i) {
        const long v = g.edgeLong();
        FUZZ_TRACE(i, std::to_string(v));
        const long t = httpbridge::clampPlaybackTtl(v);
        EXPECT_GE(t, 1);
        EXPECT_LE(t, httpbridge::kPlaybackTicketMaxTtl);
        if (v > 0 && v <= httpbridge::kPlaybackTicketMaxTtl) EXPECT_EQ(t, v);
    }
}

TEST(Fuzz, ATicketOpensOnlyItsOwnFileAndOnlyAsATicket) {
    auto g = fuzz::start("checkTicketClaims");
    const std::vector<std::string> typs = {"download", "playback", "archive", "session", "Download", "", "playback ",
                                           std::string("download\0", 9)};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        Poco::JSON::Object::Ptr c = new Poco::JSON::Object();
        const std::string typ = g.coin(70) ? g.pick(typs) : g.hostile("download");
        const std::string dl = g.coin(50) ? "file-123" : g.hostile("file-123");
        if (g.coin(90)) c->set("typ", typ);
        if (g.coin(90)) c->set("dl", dl);
        const std::string uid = g.coin(60) ? "file-123" : g.hostile("file-123");
        FUZZ_TRACE(i, typ + " | " + dl + " | " + uid);
        const auto r = httpbridge::checkTicketClaims(c, uid);
        if (r == httpbridge::TicketCheck::Ok) {
            EXPECT_TRUE(httpbridge::isTicketType(c->optValue<std::string>("typ", "")));
            EXPECT_EQ(c->optValue<std::string>("dl", "<absent>"), uid) << "opened a file the ticket does not name";
        }
    }
}

TEST(Fuzz, ReservedRoleNamesStayReservedInAnySpelling) {
    using namespace fileengine::tenant_roles;
    auto g = fuzz::start("isReservedDirectoryRole");
    const std::vector<std::string> reserved = {"system_admin", "tenant_admin", "erasure_admin",
                                               "accountability_reader", "system_owner", "system_"};
    const std::string ws = " \t\n\r\v\f";
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        std::string name = g.pick(reserved);
        for (auto& ch : name) if (g.coin()) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        name = g.fromAlphabet(ws, static_cast<size_t>(g.range(0, 3))) + name + g.fromAlphabet(ws, static_cast<size_t>(g.range(0, 3)));
        FUZZ_TRACE(i, name);
        EXPECT_TRUE(isReservedDirectoryRole(name));
        EXPECT_TRUE(isRoleApiReservedName(name));
        const auto kept = stripReservedDirectoryRoles({"users", name, g.hostile("eng")});
        for (const auto& k : kept) EXPECT_FALSE(isReservedDirectoryRole(k)) << fuzz::show(k);
        // And arbitrary names never crash the normaliser, which never grows them.
        const std::string junk = g.hostile("engineering");
        EXPECT_LE(normaliseRoleName(junk).size(), junk.size());
    }
}

TEST(Fuzz, CorsEchoesOnlyAnExactAllowListedOrigin) {
    auto g = fuzz::start("matchCorsOrigin");
    const std::vector<std::string> allow = {"https://a.example.com", "http://localhost:3000"};
    const int n = fuzz::iterations();
    for (int i = 0; i < n; ++i) {
        const std::string origin = g.coin(30) ? g.pick(allow) + g.hostile("") : g.hostile("https://a.example.com");
        FUZZ_TRACE(i, origin);
        const std::string m = webdav::matchCorsOrigin(allow, origin);
        if (m.empty()) continue;
        EXPECT_EQ(m, origin);
        EXPECT_TRUE(std::find(allow.begin(), allow.end(), m) != allow.end());
    }
}

// ── formerly pinned product defects (fixed on fix/hardening-findings) ──────

// webdav::urlDecode used to turn an INVALID escape into a byte that was never
// sent (strtol of a non-hex pair is 0, so "a%zzb" decoded to "a\0b"). An
// invalid escape is now kept literally.
TEST(Fuzz, UrlDecodeKeepsInvalidEscapesLiterally) {
    for (const std::string in : {"a%zzb", "%G1", "%1z", "%-1", "% 1"}) {
        const std::string out = webdav::urlDecode(in);
        EXPECT_EQ(out.find('\0'), std::string::npos) << fuzz::show(in) << " -> " << fuzz::show(out);
        EXPECT_EQ(out.find('\x01'), std::string::npos) << fuzz::show(in) << " -> " << fuzz::show(out);
        EXPECT_EQ(out, in) << "an invalid escape is kept as sent";
    }
    EXPECT_EQ(webdav::urlDecode("a%41b%2f"), "aAb/");
    EXPECT_EQ(webdav::urlDecode("100%"), "100%");
    EXPECT_EQ(webdav::urlDecode("%4"), "%4");
}

// client_ip.h ipInCidr used to parse the prefix with std::stoul cast to
// `unsigned`, so 2^32 + n silently became /n and "0x8" became /0 — a typo'd
// FILEENGINE_TRUSTED_PROXIES entry trusted every peer. An out-of-range or
// non-decimal prefix now matches nothing, and isValidCidr refuses it (main.cpp
// refuses to start on such an entry).
TEST(Fuzz, CidrPrefixIsParsedStrictly) {
    EXPECT_FALSE(httpbridge::ipInCidr("10.1.2.3", "10.0.0.0/4294967304"));     // was /8
    EXPECT_FALSE(httpbridge::ipInCidr("203.0.113.9", "0.0.0.0/4294967296"));   // was /0
    EXPECT_FALSE(httpbridge::isTrustedProxy("203.0.113.9", {"10.0.0.0/4294967296"}));
    EXPECT_FALSE(httpbridge::ipInCidr("203.0.113.9", "10.0.0.0/0x8"));          // was /0
    for (const std::string bad : {"10.0.0.0/33", "10.0.0.0/", "10.0.0.0/-1", "10.0.0.0/ 8", "10.0.0.0/8x",
                                  "10.0.0.0/0x8", "10.0.0.0/4294967304", "10.0.0.0/0008", "::/129", "fd00::/1000",
                                  "not-an-ip", "", "/8"}) {
        EXPECT_FALSE(httpbridge::isValidCidr(bad)) << fuzz::show(bad);
        EXPECT_FALSE(httpbridge::ipInCidr("10.1.2.3", bad)) << fuzz::show(bad);
    }
    std::string why;
    EXPECT_FALSE(httpbridge::isValidCidr("10.0.0.0/33", &why));
    EXPECT_NE(why.find("prefix"), std::string::npos) << why;
    for (const std::string good : {"10.0.0.0/8", "10.0.0.0/0", "10.0.0.0/32", "127.0.0.1", "::1", "fd00::/8",
                                   "::/128", "::/0"})
        EXPECT_TRUE(httpbridge::isValidCidr(good)) << fuzz::show(good);
    EXPECT_TRUE(httpbridge::ipInCidr("10.1.2.3", "10.0.0.0/8"));
    EXPECT_TRUE(httpbridge::ipInCidr("fd00::5", "fd00::/8"));
    EXPECT_TRUE(httpbridge::ipInCidr("fd00::5", "fd00::/128") == false);
    EXPECT_TRUE(httpbridge::ipInCidr("203.0.113.9", "0.0.0.0/0"));   // an explicit /0 still means "all"
}

// zip_stream.h used to write the path length into the 16-bit name-length field
// but append the WHOLE name, so a path over 65535 bytes corrupted the archive.
// The writer now refuses such an entry (and stays usable), and the archive walk
// skips it into the report like any other unarchivable member.
TEST(Fuzz, ZipEntryPathOver65535BytesIsRefused) {
    using namespace httpbridge::zip;
    std::string out;
    Writer w([&out](const char* p, size_t n) { out.append(p, n); return true; });
    EXPECT_FALSE(w.beginFile(std::string(70000, 'a')));
    EXPECT_FALSE(w.beginFile(std::string(65536, 'a')));
    EXPECT_FALSE(w.addDirectory(std::string(65535, 'a')));   // + "/" is 65536
    EXPECT_FALSE(w.failed()) << "a refused name must not poison the writer";
    EXPECT_TRUE(out.empty()) << "nothing may be written for a refused entry";
    EXPECT_TRUE(entryNameFits(std::string(65535, 'a'), false));
    EXPECT_FALSE(entryNameFits(std::string(65535, 'a'), true));
    // The writer still produces a valid archive afterwards, with a 65535-byte name.
    const std::string maxPath(65535, 'b');
    ASSERT_TRUE(w.beginFile(maxPath));
    ASSERT_TRUE(w.data("x", 1));
    ASSERT_TRUE(w.endFile());
    ASSERT_TRUE(w.finish());
    const size_t eocd = out.size() - 22;
    const uint32_t cdOff = static_cast<uint8_t>(out[eocd + 16]) | static_cast<uint8_t>(out[eocd + 17]) << 8 |
                           static_cast<uint8_t>(out[eocd + 18]) << 16 | static_cast<uint32_t>(static_cast<uint8_t>(out[eocd + 19])) << 24;
    const uint16_t nameLen = static_cast<uint16_t>(static_cast<uint8_t>(out[cdOff + 28]) | static_cast<uint8_t>(out[cdOff + 29]) << 8);
    EXPECT_EQ(nameLen, maxPath.size());
    EXPECT_EQ(out.compare(cdOff + 46, maxPath.size(), maxPath), 0);
}
