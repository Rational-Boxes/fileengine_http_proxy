#!/usr/bin/env python3
"""Curated mutation harness for http_bridge.

Each case names a source file, an exact text that must occur EXACTLY once, the
mutant text, the CMake target to rebuild, and the gtest filter expected to FAIL
against the mutant. The harness applies one mutant at a time in the working
tree, rebuilds only that target in the existing build directory (-j4), runs only
the selected tests, and records KILLED (tests failed), SURVIVED (tests passed)
or INVALID (the mutant did not compile / text not found).

Safety:
  * refuses to start if any target file has uncommitted changes (git diff);
  * always restores the original bytes (try/finally, plus SIGINT/SIGTERM);
  * rebuilds the touched targets at the end so binaries match the source again.

Usage:
  python3 tests/mutation/run_mutations.py              # all cases
  python3 tests/mutation/run_mutations.py M03 M07      # selected ids
  python3 tests/mutation/run_mutations.py --list
Env: BUILD_DIR (default: <repo>/build), JOBS (default 4).
"""
import os
import signal
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.environ.get("BUILD_DIR", os.path.join(REPO, "build"))
JOBS = os.environ.get("JOBS", "4")

# id, file, original, mutant, target, gtest filter, what the mutant breaks
CASES = [
    ("M01", "include/range_response.h", "if (rs >= total) {", "if (rs > total) {",
     "security_tests", "RangeResponse.*", "off-by-one: a start AT the end is satisfiable"),
    ("M02", "include/range_response.h", "std::min(re, total - 1)", "std::min(re, total)",
     "security_tests", "RangeResponse.*", "a closed range may run one byte past the end"),
    ("M03", "include/jwt.h", "if (now >= exp) {", "if (now > exp) {",
     "security_tests", "JwtSecurity.*", "a token is honoured AT its exp second"),
    ("M04", "include/jwt.h", 'if (ho->optValue<std::string>("alg", "") != "HS256") {', "if (false) {",
     "security_tests", "JwtSecurity.*", "the pinned-alg check is dropped"),
    ("M05", "include/client_ip.h", "if (!isTrustedProxy(peer, trusted)) return peer;", "",
     "security_tests", "ClientIp.*", "an untrusted peer may choose its IP via XFF"),
    ("M06", "include/client_ip.h", "for (auto it = hops.rbegin(); it != hops.rend(); ++it) {",
     "for (auto it = hops.begin(); it != hops.end(); ++it) {",
     "security_tests", "ClientIp.*", "left-most (spoofable) XFF hop wins"),
    ("M07", "include/archive_selection.h", "if (out.size() > kMaxSelection) {",
     "if (out.size() > kMaxSelection + 1) {",
     "security_tests", "ArchiveSelection.*", "selection cap off by one"),
    ("M08", "include/archive_selection.h", "if (u.empty() || u.size() > 64) return false;",
     "if (u.empty() || u.size() > 640) return false;",
     "security_tests", "ArchiveSelection.*", "uid length bound widened tenfold"),
    ("M09", "include/ticket_claims.h", "if (configured <= 0) return kPlaybackTicketMaxTtl;",
     "if (configured < 0) return kPlaybackTicketMaxTtl;",
     "security_tests", "TicketClaims.*", "a 0 TTL is honoured instead of the cap"),
    ("M10", "include/ticket_claims.h", 'if (route == TicketRoute::Archive) return typ == "archive";',
     "if (route == TicketRoute::Archive) return isTicketType(typ);",
     "security_tests", "TicketClaims.*", "a download ticket opens the archive route"),
    ("M11", "include/tenant_role_policy.h", "out.push_back(static_cast<char>(std::tolower(c)));",
     "out.push_back(static_cast<char>(c));",
     "security_tests", "ReservedDirectoryRole.*:TenantRolePolicy.*", "System_Admin slips the reserved-name rule"),
    ("M12", "include/tenant_role_policy.h", "if (!ldap_domain.empty() && tenant_base == ldap_domain) return std::string();",
     "", "security_tests", "TenantRolePolicy.*", "the directory root becomes a role search base"),
    ("M13", "include/tenant_state_policy.h", "if (!lookup_succeeded) return false;", "",
     "security_tests", "TenantStatePolicy.*", "a failed state lookup admits"),
    ("M14", "include/service_key_policy.h",
     "if (sessionGeneration.empty() || statusGeneration != sessionGeneration) return false;",
     "if (statusGeneration != sessionGeneration) return false;",
     "security_tests", "ServiceKeyPolicy.*", "a session with no generation may refresh"),
    ("M15", "include/zip_stream.h", "if (c == '/' || c == '\\\\' || c < 0x20 || c == 0x7F) s.push_back('_');",
     "if (c == '/' || c == '\\\\' || c < 0x20) s.push_back('_');",
     "zip_tests", "ZipNames.*", "DEL survives into an archive member name"),
    ("M16", "include/cors.h", "if (!a.empty() && a == origin) return origin;",
     "if (!a.empty() && origin.rfind(a, 0) == 0) return origin;",
     "http_tests", "Cors.*", "prefix match admits a look-alike origin"),
    ("M17", "src/utils.cpp", "if (next == '/' || next == '?' || next == '#') return true;",
     "if (next == '/' || next == '?' || next == '#' || next == '.') return true;",
     "http_tests", "ReturnUrlAllowed.*", "return URL to app.example.com.evil.com allowed"),
    ("M18", "src/utils.cpp", "if (subdomain.empty() || isReservedTenantLabel(subdomain)) {",
     "if (subdomain.empty()) {",
     "http_tests", "ExtractTenantFromHostname.*:ReservedTenantLabel.*", "www/login become tenants"),
    ("M19", "src/utils.cpp", "if (l.size() > 63) {", "if (l.size() > 64) {",
     "http_tests", "LoginLabelValidation.*", "a 64-char login label is adopted"),
    ("M20", "src/utils.cpp", 'if (err.find("No versions available") != std::string::npos) return 404;', "",
     "http_tests", "CoreErrorStatus.*", "an erased file's read is a 500 again"),
    ("M21", "src/token_denylist.cpp",
     "        case Revocation::Revoked: return false;\n        case Revocation::Unknown: return opts_.fail_open;\n    }\n    return opts_.fail_open;  // unreachable; refuse by default",
     "        case Revocation::Revoked: return false;\n        case Revocation::Unknown: return true;\n    }\n    return opts_.fail_open;  // unreachable; refuse by default",
     "denylist_tests", "TokenDenylist.*", "an unreachable denylist admits revoked tokens"),
    ("M22", "include/client_ip.h", "if (text.empty() || text.size() > 3) return -1;", "if (text.empty()) return -1;",
     "fuzz_tests", "Fuzz.CidrPrefixIsParsedStrictly", "a 2^32+n prefix is read again (overflow/huge prefix)"),
    ("M23", "include/client_ip.h", "return v <= max ? v : -1;", "return v;",
     "fuzz_tests", "Fuzz.CidrPrefixIsParsedStrictly", "/33 or /129 is accepted as a prefix"),
    ("M24", "include/client_ip.h", "if (text.find_first_not_of(\"0123456789\") != std::string::npos) return -1;", "",
     "fuzz_tests", "Fuzz.CidrPrefixIsParsedStrictly", "a non-decimal prefix (0x8, 8x) is read leniently"),
    ("M25", "include/zip_stream.h", "return path.size() + (dir ? 1 : 0) <= kMaxEntryNameBytes;", "return true;",
     "fuzz_tests", "Fuzz.ZipEntryPathOver65535BytesIsRefused", "a >65535-byte entry name is written (corrupt archive)"),
    ("M26", "src/utils.cpp", "std::isxdigit(static_cast<unsigned char>(encoded[i + 2]))) {", "true) {",
     "fuzz_tests", "Fuzz.UrlDecodeKeepsInvalidEscapesLiterally", "urlDecode invents a byte for \"%1z\""),
    ("M27", "src/utils.cpp", "if (l.empty() || l.find_first_not_of(\"abcdefghijklmnopqrstuvwxyz0123456789_\") != std::string::npos)",
     "if (l.empty())", "fuzz_tests", "Fuzz.HostnameTenant*:Fuzz.ResolveTenant*",
     "a DN-special Host label / X-Tenant becomes a tenant"),
    ("M28", "src/utils.cpp", "return normalizeTenantName(subdomain);", "return subdomain;",
     "http_tests", "TenantNameRule.*", "the Host label bypasses the rule (DN specials, upper case pass through)"),
    ("M29", "src/utils.cpp", "if (named.empty()) return \"\";", "if (named.empty()) return \"default\";",
     "fuzz_tests", "Fuzz.ResolveTenant*", "a malformed X-Tenant silently becomes the host's tenant"),
    ("M30", "src/assertion_verify.cpp", "if (!raw_tenant.empty() && tenant.empty()) {", "if (false) {",
     "assertion_tests", "AssertionVerify.TenantClaim*", "a malformed assertion tenant claim is accepted"),
]


def sh(cmd, cwd, timeout=1800):
    p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=timeout)
    return p.returncode, p.stdout


def dirty(path):
    rc, _ = sh(["git", "diff", "--quiet", "HEAD", "--", path], REPO)
    return rc != 0


def build(target):
    return sh(["make", f"-j{JOBS}", target], BUILD)


def main(argv):
    if "--list" in argv:
        for c in CASES:
            print(f"{c[0]}  {c[1]:32} {c[4]:16} {c[6]}")
        return 0
    wanted = [a for a in argv if not a.startswith("-")]
    cases = [c for c in CASES if not wanted or c[0] in wanted]
    files = sorted({c[1] for c in cases})
    bad = [f for f in files if dirty(f)]
    if bad:
        print("REFUSING: uncommitted changes in " + ", ".join(bad) +
              " (the harness restores files to their committed bytes' state on exit).")
        return 2
    originals = {f: open(os.path.join(REPO, f), "rb").read() for f in files}

    def restore(*_):
        for f, b in originals.items():
            with open(os.path.join(REPO, f), "wb") as fh:
                fh.write(b)
            os.utime(os.path.join(REPO, f), None)   # newer mtime => make rebuilds

    def on_signal(signum, _frame):
        restore()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    results = []
    touched = set()
    try:
        for cid, f, old, new, target, flt, why in cases:
            path = os.path.join(REPO, f)
            src = originals[f].decode()
            if src.count(old) != 1:
                results.append((cid, f, why, target, flt, f"INVALID (text occurs {src.count(old)}x)"))
                continue
            with open(path, "w") as fh:
                fh.write(src.replace(old, new))
            touched.add(target)
            t0 = time.time()
            rc, out = build(target)
            if rc != 0:
                results.append((cid, f, why, target, flt, "INVALID (mutant does not compile)"))
            else:
                rc, out = sh([os.path.join(BUILD, target), f"--gtest_filter={flt}"], BUILD, timeout=600)
                results.append((cid, f, why, target, flt, "KILLED" if rc != 0 else "SURVIVED"))
            print(f"{cid}: {results[-1][-1]}  ({time.time() - t0:.0f}s)  {why}", flush=True)
            with open(path, "wb") as fh:          # restore before the next mutant
                fh.write(originals[f])
            os.utime(path, None)
    finally:
        restore()
        for t in sorted(touched):
            build(t)                               # binaries match the source again

    print("\n| id | file | mutation | killing tests | result |")
    print("|----|------|----------|---------------|--------|")
    for cid, f, why, target, flt, res in results:
        print(f"| {cid} | `{f}` | {why} | `{target} --gtest_filter={flt}` | {res} |")
    killed = sum(r[-1] == "KILLED" for r in results)
    survived = sum(r[-1] == "SURVIVED" for r in results)
    print(f"\nkilled {killed}, survived {survived}, invalid {len(results) - killed - survived}")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
