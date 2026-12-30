# http_bridge: test hardening report (short-circuits, mutation, fuzzing)

Branch `test/hardening-mutation-fuzz`, cut from local `master` (37da5f4), 2026-12-30.
This branch changes only tests, test helpers and test config. Nothing under
`src/` or `include/` was modified (`git diff master -- src include` is empty).

## How to run

```sh
cd build && make -j4 && ctest -LE stress --output-on-failure  # hermetic suites + fuzz + known-bug pins
ctest -L known_bug                                          # the expected-failure pins only
FUZZ_ITERATIONS=2000 FUZZ_SEED=42 ./fuzz_tests              # a longer or different fuzz run
python3 tests/mutation/run_mutations.py [--list] [M01 M07]  # mutation harness (uses build/, -j4)
bash tests/check_zip_stream.sh build/zip_tests              # archive interoperability (python, 7z, java)
bash tests/test_oauth.sh                                    # self-contained: own bridge on :8397 + mock IdP on :8398
```

The fuzz targets print their seed and iteration count when they start. Every
failure message carries `FUZZ_SEED=<n> iteration=<i> input=<...>`, so a
failure can be replayed with the same `FUZZ_SEED`. The default seed is 20261230
and the default is 200 iterations per target; a few cheap targets run 10x.

## Counts

| | ctest entries (`-LE stress`) | gtest cases passed | skipped | expected-fail pins |
|---|---|---|---|---|
| Baseline (master) | 8/8 pass | 241, plus failover_tests (not gtest) | 1 (`ZipWriter.LargeArchiveForIndependentReaders`, opt-in via `ZIP_STREAM_LARGE=1`) | 0 |
| After | 12/12 pass | 265, plus failover_tests | 1 (same) | 3 (`known_bug_*`, WILL_FAIL) |

The new cases are 23 fuzz properties, `ArchiveSelection.AUidLongerThan64CharactersIsRefused`,
and two more assertions inside `ZipNames.SanitizeSegment...`. `load_stress` (label
`stress`) needs a running bridge. It skips with code 77 and was not run.

Also run, and passing: `tests/check_zip_stream.sh` (python zipfile, 7-Zip and
Java readers over 70,000 entries), and `tests/test_oauth.sh` (14/14; its LDAP
happy path skips truthfully because no LDAP is running).

## 1. Short-circuit review

Every test file was read. Fixed:

| File:line (before) | Problem | Fix | Verified it can fail |
|---|---|---|---|
| `tests/test_failover.cpp` (whole file) | Every check was `assert()`. The build dir is `Release` (`-DNDEBUG`), so all asserts compiled to nothing and the binary printed `OK` whatever the breaker did. | An unconditional `CHECK` macro counts failures and the program returns 1. Added an explicit cooldown-boundary block (t=4.999 still degraded, t=5.0 recovered). | Old file with a deliberately wrong assertion built `-O3 -DNDEBUG` printed `circuit_breaker: OK`, rc 0. New file with the same wrong check: rc 1, `CHECK failed`. |
| `tests/test_e2e_erasure.sh` content-after-erasure | `!= 200` passed on 000 (bridge down) and on any 5xx. | Requires 404, 409 or 410. | By reading: 000 and 500 are now `bad`. |
| `test_e2e_erasure.sh` versions-after-erasure | Passed on any body without the word "version", including an error page or an empty body. | Requires (200 and `"versions":[]`) or 404, 409 or 410. | By reading. |
| `test_e2e_erasure.sh` listing absence (root and `?deleted=true`) | `grep && bad \|\| ok` passed when the listing call itself failed. | Requires `"entries":[` before it checks absence. | By reading. |
| `test_e2e_erasure.sh` second erasure refused | "not 200/202" accepted 000 and 401. | Requires a 4xx other than 401. | By reading. |
| `test_e2e_erasure.sh` folder fixture | DEEP was created even when SUB was empty, so assertions ran over empty uids and passed vacuously. | Builds DEEP only under a real SUB. An empty TOP or DEEP is reported as a fixture failure. Empty uids are skipped in the loops. | By reading. |
| `test_e2e_erasure.sh` two loops | One iterated `eid=""`, one was a `:` no-op. Neither asserted anything. | Removed. | n/a |
| `tests/test_e2e.sh` 2FA bail | It printed literal `\033` and "ABORTING", then `exit 0`. `run_e2e_suite.sh` counts that as PASSED (it only recognises `^SKIP:`). | Exits 1 if anything failed already, else prints `SKIP: ...` and exits 0. | By reading `run_e2e_suite.sh`. |
| `test_e2e.sh` GET specific version | `[ -n "$out" ]` passed on any error body. | Requires a non-empty TS, code 200, and a body of v1, v2 or v3. | By reading. |
| `test_e2e.sh` deleted folder not at root | Absence check over a possibly failed listing. | Requires `"entries":[`. | By reading. |
| `test_e2e.sh` 3 non-admin reachability checks | `!= 200` accepted 000 and 5xx. | 403, 404 or 410 is ok, 200 is a LEAK, anything else is bad. | By reading. |
| `test_e2e.sh` claim prefix filter | Absence passed on an error response. | Requires `"claims"` in the response. | By reading. |
| `test_e2e.sh` stat bogus uid | Accepted 500. | Requires 404. | By reading. |
| `tests/test_e2e_security.sh` C2 empty password | Non-strict xfail: passed whether or not C2 was fixed. C2 *is* fixed (`src/ldap_authenticator.cpp:170-174`). | Now `bad` on regression. | By reading. |
| `test_e2e_security.sh` token tamper | It swapped the last signature char A↔B. That char of a 43-char HS256 signature carries only 4 significant bits, and A and B differ in a padding bit, so a lenient decoder could see the same token. (http_bridge itself compares the base64url text, so the check passed here for the right reason, but the test did not prove it.) | Flips the first signature char. | By reading. |
| `test_e2e_security.sh` M3 foreign-tenant write | Targeted `/v1/dirs/` (no such route), so 404 passed with no tenant check involved. | POSTs to `/v1/dirs/0000…` with `X-Tenant: someothertenant` and requires 403. | By reading. |
| `tests/test_e2e_2fa.sh` step 5 | The wrong-code negative reused an already-redeemed mtoken, so it was refused for the wrong reason. | Mints a fresh challenge and sends a wrong code (000000, or 999999 if that is the live code). Fails if no fresh mtoken is minted. | By reading. |
| `tests/test_e2e_api_key.sh` webdav key 401 | Passed when credential creation had failed (empty key). | New check: the webdav-scoped credential was created. | By reading. |
| `tests/test_e2e_archive_acl.sh` setup | Only some uids were guarded. Empty uids made later checks vacuous. | All nine fixture uids are required. Inner-by-uid requires 403 or 404, and cross-tenant member-of-both requires 403 or 404 for archive and ticket. | By reading. |
| `tests/test_e2e_archive.sh` ticket on archive route | A 401 passed even when no ticket had been minted. | New check that a download ticket was minted. | By reading. |
| `tests/test_e2e_playback.sh` tampered ticket | `${T%?}x` left the token unchanged whenever it already ended in `x` (1 token in 64), and otherwise could differ only in padding bits. | Flips the first signature char. | By reading. |
| `tests/test_e2e_reserved_roles.sh` whoami after refresh | Absence over a possibly failed whoami. | Requires the user to be present. | By reading. |
| `test_e2e_reserved_roles.sh` `/v1/storage` as tenant admin | `!= 403` passed on 000 and 500. | Requires 200. | By reading. |
| `tests/test_e2e_stale_size.sh` broken transfer | curl 52/56 was accepted as "transfer aborted", but that is also what a crashed bridge gives. | Adds a liveness check (whoami 200) after each round. | By reading. |
| `tests/test_oauth.sh` first callback | `!= 400` accepted anything, including 000 and 500. | Requires 302 or 403. | Run: 14/14, and the check reports `got 403`. |

Reviewed with no change needed: `lib_login.sh`, `lib_cleanup.sh`,
`check_zip_stream.sh` (`set -euo pipefail`, fails if no zips),
`run_e2e_suite.sh`, `test_e2e_tenant_boundary.sh`, `test_e2e_revocation.sh`,
`test_e2e_user_revocation.sh`, `test_oauth_live.sh`, and all the gtest sources.
These already pin documented behaviour on purpose: a JWT without `exp` is
accepted, and a scheme-only return-URL allowlist entry admits any URL with that
scheme.

## 2. Mutation testing

`tests/mutation/run_mutations.py` holds 21 curated mutants. It refuses to start if a
target file has uncommitted changes. It applies one mutant at a time, rebuilds only the
affected target (`make -j4`), runs the selected gtest filter, and always restores the
original bytes (try/finally plus SIGINT/SIGTERM handlers). At the end it rebuilds the
touched targets so the binaries match the source again.

| id | file | mutation | killing tests | first run | after |
|----|------|----------|---------------|-----------|-------|
| M01 | `include/range_response.h` | off-by-one: a start AT the end is satisfiable | `security_tests RangeResponse.*` | KILLED | KILLED |
| M02 | `include/range_response.h` | a closed range may run one byte past the end | `security_tests RangeResponse.*` | KILLED | KILLED |
| M03 | `include/jwt.h` | a token is honoured AT its exp second | `security_tests JwtSecurity.*` | KILLED | KILLED |
| M04 | `include/jwt.h` | the pinned-alg check is dropped | `security_tests JwtSecurity.*` | KILLED | KILLED |
| M05 | `include/client_ip.h` | an untrusted peer may choose its IP via XFF | `security_tests ClientIp.*` | KILLED | KILLED |
| M06 | `include/client_ip.h` | left-most (spoofable) XFF hop wins | `security_tests ClientIp.*` | KILLED | KILLED |
| M07 | `include/archive_selection.h` | selection cap off by one | `security_tests ArchiveSelection.*` | KILLED | KILLED |
| M08 | `include/archive_selection.h` | uid length bound widened tenfold | `security_tests ArchiveSelection.*` | **SURVIVED** | KILLED |
| M09 | `include/ticket_claims.h` | a 0 TTL is honoured instead of the cap | `security_tests TicketClaims.*` | KILLED | KILLED |
| M10 | `include/ticket_claims.h` | a download ticket opens the archive route | `security_tests TicketClaims.*` | KILLED | KILLED |
| M11 | `include/tenant_role_policy.h` | System_Admin slips the reserved-name rule | `security_tests ReservedDirectoryRole.*:TenantRolePolicy.*` | KILLED | KILLED |
| M12 | `include/tenant_role_policy.h` | the directory root becomes a role search base | `security_tests TenantRolePolicy.*` | KILLED | KILLED |
| M13 | `include/tenant_state_policy.h` | a failed state lookup admits | `security_tests TenantStatePolicy.*` | KILLED | KILLED |
| M14 | `include/service_key_policy.h` | a session with no generation may refresh | `security_tests ServiceKeyPolicy.*` | KILLED | KILLED |
| M15 | `include/zip_stream.h` | DEL survives into an archive member name | `zip_tests ZipNames.*` | **SURVIVED** | KILLED |
| M16 | `include/cors.h` | prefix match admits a look-alike origin | `http_tests Cors.*` | KILLED | KILLED |
| M17 | `src/utils.cpp` | return URL to app.example.com.evil.com allowed | `http_tests ReturnUrlAllowed.*` | KILLED | KILLED |
| M18 | `src/utils.cpp` | www/login become tenants | `http_tests ExtractTenantFromHostname.*:ReservedTenantLabel.*` | KILLED | KILLED |
| M19 | `src/utils.cpp` | a 64-char login label is adopted | `http_tests LoginLabelValidation.*` | KILLED | KILLED |
| M20 | `src/utils.cpp` | an erased file's read is a 500 again | `http_tests CoreErrorStatus.*` | KILLED | KILLED |
| M21 | `src/token_denylist.cpp` | an unreachable denylist admits revoked tokens | `denylist_tests TokenDenylist.*` | KILLED | KILLED |

Result: 21 killed, 0 survived. Tests added for the two survivors:
- M08: `ArchiveSelection.AUidLongerThan64CharactersIsRefused` (`tests/test_archive_selection.cpp`). It covers 64 accepted, 65 refused, and 640 refused.
- M15: DEL (0x7F) and NUL cases added to the `sanitizeSegment` test in `tests/test_zip_stream.cpp`.

## 3. Fuzzing

`tests/test_fuzz.cpp` plus `tests/fuzz_support.h` build the `fuzz_tests` target. It
uses a seeded `std::mt19937` and adds no new dependency. Every generator mixes in a
fixed hostile corpus:
- empty strings, 100k strings, NUL, invalid UTF-8, lone surrogates (CESU)
- plain and percent-encoded traversal, `%2e%2e`, absolute paths
- negative, zero, max+1, 2^63 and 2^64 as text, NaN and Infinity
- deeply nested JSON (up to 20,000 levels)
- homoglyphs, RTL/ZWSP/NBSP, CRLF injection, `%zz`

It also includes splices and random bytes.

| Target | Iterations (default) | Out-of-range classes | Result |
|---|---|---|---|
| `extractTenantFromHostname` | 200 | hostile corpus, ports, IPv6 literals, uppercase, 100k labels | pass |
| `resolveTenant` (host, X-Tenant, JWT precedence) | 200 | reserved names in every source, empty answers | pass |
| `setLoginLabel` validation | 200 | 64+ chars, non-DNS bytes, empty | pass |
| `returnUrlAllowed` | 200 | look-alike authorities, userinfo `@`, ports, scheme tricks, CRLF | pass |
| `urlEncode` round-trip and output alphabet | 200 | all 256 byte values | pass |
| `planRange` (Range → 206/416 plan) | 2000 | LONG_MIN/MAX, negative, start > end, 2^63-1, empty file | pass |
| playback MIME allowlist | 200 | hostile MIME strings | pass |
| streaming-upload allowance (exact PUT only) | 200 | method and path near-misses | pass |
| `httpStatusForCoreError` | 200 | arbitrary core error strings | pass (only documented statuses) |
| JWT verify: forged and mutated tokens | 200 | bit flips, alg swaps, truncation, padding, 100k tokens | pass (none verifies) |
| JWT sign/verify and odd `exp` | 200 | exp as NaN, Infinity, string, negative, 2^63, float | pass (fails closed) |
| `resolveClientIp` | 200 | spoofed XFF, untrusted peers, garbage hops | pass |
| `ipInCidr` | 200 | prefixes -1, 33, 129, 2^32-1, 20 digits, `0x8`, ` 8`, NaN | pass. The 2^32+n wrap is pinned (bug 1). |
| `parseSelection` (archive body) | 200 | huge counts, bad uids, malformed JSON and forms, deep nesting | pass |
| `sanitizeSegment` | 200 | `..`, separators, controls, 100k names | pass (cannot climb or hide a `/`) |
| `SiblingNames` | 200 | case-insensitive collisions | pass |
| `dosTimeFromUnix` | 2000 | LONG_MIN/MAX, pre-1980, post-2107 | pass (fields always in range) |
| `attachmentDisposition` | 200 | quotes, CRLF, NUL, invalid UTF-8 | pass (cannot break the header) |
| `zip::Writer` output parses | 200 | random entries and sizes, hostile names (capped at 4,000 bytes) | pass. Names over 65,535 bytes are pinned (bug 2). |
| `clampPlaybackTtl` | 2000 | edge longs | pass |
| ticket claims (route and type) | 200 | every type and route pair, hostile `typ` | pass |
| reserved role names | 200 | case, whitespace, prefix variants | pass |
| CORS origin echo | 200 | look-alike origins, `null`, empty | pass |

Also checked: 1,000 iterations under 10 different seeds, all green.

## 4. Product bugs found (pinned; all three fixed on fix/hardening-findings, see section 6)

Each is a `DISABLED_KnownBug_*` gtest run by a `known_bug_*` ctest entry with
`WILL_FAIL TRUE`. That entry passes while the bug exists and fails once the bug is
fixed. When that happens, enable the test and delete the entry.

1. **CIDR prefix wraps modulo 2^32** (`include/client_ip.h`, `ipInCidr`). Found by fuzzing. The
   prefix is read with `std::stoul` and cast to `unsigned`, so `"10.0.0.0/4294967304"`
   is `/8` and `"0.0.0.0/4294967296"` is `/0`. Trailing garbage is also ignored, so
   `"/0x8"` is `/0`. A typo'd `FILEENGINE_TRUSTED_PROXIES` entry therefore fails
   open: every peer counts as a proxy, so any client can choose its audited IP and
   MFA-bound IP through X-Forwarded-For. Pin: `known_bug_cidr_prefix_wraps`.
2. **ZIP entry paths over 65,535 bytes corrupt the archive** (`include/zip_stream.h`). Found by fuzzing.
   The name length goes into a 16-bit field but the whole name is written, so every
   reader misparses everything after it. A deep tree of long names reaches this.
   The writer should refuse the entry. Pin: `known_bug_zip_long_path`.
3. **`urlDecode` invents bytes for invalid escapes** (`src/utils.cpp`). `"a%zzb"` decodes
   to `"a\0b"` (strtol of non-hex is 0). No request path in `src/` calls it today, so
   this is latent. Pin: `known_bug_url_decode_invalid_escape`.

## 5. Gaps and recommendations

- **Not run (needs the stack, which stays stopped):** `test_e2e.sh`,
  `test_e2e_security.sh`, `test_e2e_2fa.sh`, `test_e2e_api_key.sh`,
  `test_e2e_archive.sh`, `test_e2e_archive_acl.sh`, `test_e2e_erasure.sh`,
  `test_e2e_playback.sh`, `test_e2e_reserved_roles.sh`, `test_e2e_stale_size.sh`,
  `test_e2e_tenant_boundary.sh`, `test_e2e_revocation.sh`,
  `test_e2e_user_revocation.sh`, `test_oauth_live.sh`, and `load_stress` (ctest label
  `stress`). Their short-circuit fixes were checked with `bash -n` and by reading, not
  by running. The infra containers the brief lists (Postgres :5434, OpenLDAP :1389,
  Redis :6379) were not running on this host either, so no live-infra suite could run.
- The request handlers in `src/http_server.cpp` are still only covered end to end.
  `parseRange`'s caller drops `re < rs` itself, and that wiring is untested in-process.
  An in-process Poco server harness (as added to webdav_bridge on this branch) would
  cover the unauthenticated surface hermetically.
- `ipInCidr` should parse the prefix strictly: all digits, 0..32 or 0..128. The same
  code exists in webdav_bridge, where the impact is larger (see its report).

## 6. Resolved (fix/hardening-findings)

Branch `fix/hardening-findings` from `master` (e673885), 2026-12-30. Each former
`known_bug_*` entry is gone and its test is an ordinary `fuzz_tests` case asserting
the correct behaviour.

| bug | fix | test (now ordinary) |
|---|---|---|
| 1. CIDR prefix wraps modulo 2^32 (P0) | `include/client_ip.h`: `parseCidrPrefix` accepts only 1-3 decimal digits, <=32 (v4) / <=128 (v6); anything else matches nothing. New `isValidCidr`. `src/main.cpp` refuses to start on a malformed `FILEENGINE_TRUSTED_PROXIES` or `INTEGRATION_ALLOWED_IPS` entry. | `Fuzz.CidrPrefixIsParsedStrictly`; the `CidrMatchingFailsClosedOnGarbage` property now requires a strict prefix for any match |
| 2. ZIP entry paths over 65,535 bytes (P1) | `include/zip_stream.h`: `entryNameFits` / `kMaxEntryNameBytes`; `beginFile` and `addDirectory` refuse an over-long name without poisoning the writer. `src/http_server.cpp` archive walk skips such a member (a folder with its subtree) into the in-archive report, the same as an unreadable member. | `Fuzz.ZipEntryPathOver65535BytesIsRefused` |
| 3. `urlDecode` invents bytes (P2) | `src/utils.cpp`: only `%` + two hex digits is decoded; anything else is kept literally. | `Fuzz.UrlDecodeKeepsInvalidEscapesLiterally` |

Mutation harness: mutants M22-M26 added (CIDR length/range/decimal checks, ZIP name
limit, urlDecode hex check). Result: **26 killed, 0 survived**.

Counts after: ctest `-LE stress` 9/9 (the 3 `known_bug_*` entries removed), fuzz_tests
26 cases (was 23 + 3 pins), security 110, http 56, zip 13 + 1 opt-in skip, denylist 40.
Fuzz also passes at `FUZZ_ITERATIONS=1000` with seeds 1, 42 and 777.
`tests/check_zip_stream.sh` (python, 7-Zip, Java readers) passes.

### Resolved by decision (2026-12-30): one tenant-name rule for every tenant input

Decision 1: a tenant name taken from a request is valid only if, lower-cased, it fully
matches `[a-z0-9_]+` (the console's `TENANT_ID` rule, as webdav_bridge applies it).
Commit `bec9bb8`.

| input | before | now | where |
|---|---|---|---|
| Host label | any first `-` segment of the first label: `x,ou=other.example.com` gave tenant `x,ou=other` | lower-cased, must match the rule, else no tenant (`default`), exactly as for an empty/IPv4 label | `src/utils.cpp` `extractTenantFromHostname` -> new `normalizeTenantName` |
| `X-Tenant` header | any non-reserved value honoured verbatim (Basic, OAuth start, service-key mint); the bearer path took the raw header | lower-cased; a header outside the rule is **400 `{"error":"invalid tenant","code":"invalid_tenant"}`** for every `/v1` route, before any credential is read. Never passed through, never replaced by the host's tenant. Defence in depth: `resolveTenant` answers `""` (its only empty answer) and the bearer, Basic, OAuth-start and service-key paths each refuse that | `src/utils.cpp` `isMalformedTenantHeader` / `resolveTenant`; `src/http_server.cpp` `handleV1`, `authenticate`, `authenticateBasic`, `oauthStart`, `issueServiceKeyToken` |
| reserved header (`login`, `www`, any case) | ignored (host resolution) on Basic/OAuth/key paths; bearer path 403 not a member | unchanged | |
| integration assertion `tenant` claim | minted into the session (`service` tokens) unchecked | lower-cased; outside the rule the assertion is refused (`401 invalid_grant`, "assertion tenant is not a tenant name") | `src/assertion_verify.cpp` |

400 rather than "default" for the header: the bridge already answers "default" only when
no tenant was named (the host carries none). An explicit `X-Tenant` is a choice, and
serving another tenant than the one asked for is not failing closed; a malformed one is
a syntax error, so 400 and not the 403 used for a well-formed tenant the caller is not a
member of. There is no other tenant query/body field in this door (tenant ids elsewhere
come from signed tokens, tickets and hand-off codes minted by the bridge itself).

Tests: `TenantNameRule.*` (http_tests, 3 new), `AssertionVerify.TenantClaimMustBeATenantName`
(a fresh RS256 keypair; assertions with tenant `x,ou=other` and `ACME`), fuzz:
`Fuzz.HostnameTenantRefusesEveryByteOutsideTheRule` (new: a random byte 0..255 inserted
into a label; the oracle predicts the exact answer), and the two existing tenant
properties now assert the rule (and that a malformed header answers `""`; renamed
`Fuzz.ResolveTenantNeverHonoursAReservedNameAndAnswersEmptyOnlyForAMalformedHeader`).
Mutants M27 (rule check), M28 (host path bypasses the rule), M29 (malformed header falls
back to `default`), M30 (assertion claim unchecked): **30 killed, 0 survived** over the
whole harness. Counts: ctest 9/9 (+ `load_stress` skip), http 59, assertion 13, fuzz 27,
security 110, zip 13, denylist 40, oidc 9; fuzz passes at the default and at
`FUZZ_ITERATIONS=1000` with seeds 20261230, 1 and 7. `tests/test_oauth.sh` 14/14.
Checked by hand against a throwaway bridge on :8399 (no core, unreachable LDAP): an
`X-Tenant` of `x,ou=other`, `acme-drive` or `a b` gets 400 `invalid_tenant` on
`/v1/auth/token` and `/v1/files`; `ACME`, `acme` and `login` reach authentication (401);
`Host: x,ou=other.example.com` reaches authentication on the default tenant (401). The
handler-level refusals have no hermetic test (no in-process handler harness, section 5).

### Integration runs (infra up 2026-12-30: Postgres :5434, LDAP :1389, Redis :6379, MinIO :9000)

- `tests/test_oauth.sh`: 14/14 pass. Its own bridge on :8397 + mock IdP on :8398, torn
  down by the script. The LDAP happy path still skips: by design the script points the
  bridge at an unreachable LDAP, and no `mail=oauthuser@example.com` entry exists.
- Every `test_e2e_*.sh` suite, `test_oauth_live.sh` and `load_stress` need the FileEngine
  core (:50051) and a running bridge, which stay stopped. Not run. No gtest suite in this
  repo talks to Postgres, Redis, LDAP or S3.
- Startup refusal checked by hand: `FILEENGINE_TRUSTED_PROXIES=10.0.0.0/4294967296`
  logs `FATAL: FILEENGINE_TRUSTED_PROXIES entry "10.0.0.0/4294967296" has an invalid
  prefix (expected 0..32)` and exits 1 before binding.

### Deploy notes

- **`FILEENGINE_TRUSTED_PROXIES`** and **`INTEGRATION_ALLOWED_IPS`**: a malformed entry
  (not an IP, a prefix over 32/128, a non-decimal or empty prefix such as `/0x8`, `/ 8`,
  `/`, `/0008`) now **refuses startup** with a `FATAL:` line naming the key and the
  entry. This matches how the bridge already treats bad security config
  (`LOGIN_SUBDOMAIN`, `FILEENGINE_JWT_SECRET`). Check both values in production before
  deploying. (Skipping a bad entry was rejected: for `INTEGRATION_ALLOWED_IPS`, an empty
  list means "no restriction", so skipping could fail open.)
- **Tenant names (decision 1).** An `X-Tenant` header that is not `[a-z0-9_]` once
  lower-cased (e.g. contains `-`, `.`, space, `,`, `=`) is now **400 `invalid_tenant`**
  on every `/v1` route; before, it was honoured verbatim. An upper-case header now
  selects the lower-case tenant (before: 403 not a member). A Host label outside the
  rule now resolves to the `default` tenant. An integration assertion with such a
  `tenant` claim is refused. Check that no client (SPA, CLI, SDK, desktop sync,
  integrations) sends an `X-Tenant` or tenant claim outside the rule; console tenant
  ids already cannot contain anything else.
- A folder ZIP containing a path over 65,535 bytes used to be corrupt; it now omits that
  member and lists it under the archive's report entry.

### Decisions needed

- None open. The tenant label rule was decided on 2026-12-30 (see below).

### Still open

- Section 5 gaps are unchanged (no in-process handler harness; e2e suites need the stack).
