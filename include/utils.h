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

#ifndef UTILS_H
#define UTILS_H

#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <Poco/DigestStream.h>
#include <Poco/MD5Engine.h>
#include <Poco/Base64Encoder.h>
#include <Poco/Environment.h>
#include <Poco/Util/Application.h>
#include <Poco/NumberFormatter.h>

namespace webdav {

// Utility functions for string manipulation
std::vector<std::string> splitString(const std::string& str, char delimiter);
std::string trim(const std::string& str);
std::string urlDecode(const std::string& encoded);
std::string urlEncode(const std::string& decoded);

// Utility functions for authentication
std::string generateDigestHash(const std::string& username, const std::string& realm, const std::string& password);
std::string calculateHA1(const std::string& username, const std::string& realm, const std::string& password);
std::string calculateHA2(const std::string& method, const std::string& uri);
std::string calculateDigestResponse(const std::string& ha1, const std::string& nonce, 
                                  const std::string& nc, const std::string& cnonce, 
                                  const std::string& qop, const std::string& ha2);

// Utility functions for tenant extraction
std::string extractTenantFromHostname(const std::string& hostname);

// The tenant-name rule for any tenant taken from a request (Host label,
// X-Tenant, assertion claim): lower-cased, it must fully match [a-z0-9_]+ (the
// console's tenant-id rule). Returns the lower-cased name, or "" if it is not one.
std::string normalizeTenantName(const std::string& name);

// True for a present X-Tenant header that breaks the tenant-name rule. The
// door answers such a request 400 before authenticating it.
bool isMalformedTenantHeader(const std::string& x_tenant_header);

// Resolve the tenant for a request: an explicit X-Tenant header wins (lower-cased);
// otherwise the host's leading subdomain label; otherwise "default". A reserved
// header is ignored. A header that breaks the tenant-name rule answers "" —
// the only empty answer — and the caller must refuse the request (400).
// Pure form of the bridge's per-request tenant precedence (no Poco request needed).
std::string resolveTenant(const std::string& x_tenant_header, const std::string& host);

// Labels that can never be a tenant. "www" is conventional; the sign-in label
// (default "login") is the shared sign-in origin — see extractTenantFromHostname.
bool isReservedTenantLabel(const std::string& label);

// Set the sign-in label at startup (LOGIN_SUBDOMAIN). Configurable because a
// deployment may be unable to reserve "login" on its domain — on a shared host
// like ngrok.io it is very likely already taken. Empty restores the default.
//
// Returns false and leaves the previous label in place if `label` is not a
// hyphen-free bare DNS label, writing a reason to `error` when non-null. The
// caller is expected to treat that as fatal: an unmatchable label reserves
// nothing, so the sign-in origin silently degrades into an ordinary tenant.
// Hyphens are rejected because the leading label is split on '-' to separate
// "<tenant>-<interface>" (see extractTenantFromHostname).
bool setLoginLabel(const std::string& label, std::string* error = nullptr);
std::string loginLabel();

// True if `url` matches any non-empty, comma-separated prefix in `allowlist`
// (each prefix whitespace-trimmed), where the match must end at an origin/path
// boundary: an exact match, a prefix ending in '/', or a following '/' '?' '#'.
// This prevents "https://app.example.com" from matching a confusable host such
// as "https://app.example.com.evil.com". Used to gate OAuth return URLs.
bool returnUrlAllowed(const std::string& allowlist, const std::string& url);

// Utility functions for environment/config handling
std::string getEnvOrDefault(const std::string& env_var, const std::string& default_val);

// Utility functions for error handling
std::string getErrorMessage(int error_code);

/**
 * HTTP status for an error string coming back from the core.
 *
 * The core reports failures as prose, so the door classifies them by what they
 * say. Pure and separate from the response so the classification can be tested
 * — the mapping decides whether a caller sees "you got it wrong" or "we broke",
 * and a wrong answer there is invisible until someone reads a log.
 *
 * Anything unrecognised stays 500: a fault we cannot explain IS a server fault,
 * and quietly calling it 4xx would hide real breakage.
 */
int httpStatusForCoreError(const std::string& err);

/**
 * Is this request the STREAMING content upload?
 *
 * It matters because the bridge's body-size guard runs before routing, and the
 * routes behind it fall into two very different classes. Every JSON handler
 * copies the whole body into a std::string (readBody), so for those the cap is
 * the only thing standing between an authenticated caller and the heap.
 * `PUT /v1/files/{uid}/content` never buffers — it reads 256 KiB at a time
 * straight into the gRPC stream — so the same number applied to both means
 * either uploads are small or JSON bodies are dangerous.
 *
 * Pure so the classification can be tested: it decides which limit applies, and
 * getting it wrong in the permissive direction is a memory-exhaustion bug that
 * no test of the upload path would notice.
 */
bool isStreamingUploadPath(const std::string& method, const std::string& path);
// PUT /v1/uploads/{id}/parts/{n}: the id and a non-negative decimal part
// number (no sign, no junk, no overflow). PROPOSAL_chunked_uploads.md §3.
bool parseUploadPartPath(const std::string& path, std::string& id, long& n);

// Logging utilities
void logMessage(const std::string& level, const std::string& message);
bool shouldLogToConsole();
bool isLogLevelAtLeast(const std::string& level);
void debugLog(const std::string& message);
void infoLog(const std::string& message);
void warnLog(const std::string& message);
void errorLog(const std::string& message);

} // namespace webdav

#endif // UTILS_H