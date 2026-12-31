#!/bin/bash
# End-to-end: "Remember this device" for 2FA (ldap_manager
# design_documents/SPEC_remember_device.md), against LIVE services.
#
#   * the tenant admin turns remembering on (14 days) for one tenant;
#   * a sign-in that ticks "remember" gets a cookie with every attribute in §4,
#     whose value is opaque (43 base64url characters, nothing structured in it)
#     and never appears in a response body, a log or the audit stream;
#   * the next sign-in from that browser skips the challenge (amr pwd+rmb), but
#     still needs the password;
#   * trust is per tenant: another tenant challenges, and a remembered session
#     entering a tenant that mandates 2FA is refused 2fa_required (D10);
#   * turning the policy off stops trust at once; remembering again mints a new
#     value and kills the old one; forget-this-device, sign-out-and-forget and
#     forget-all all end trust; a password change forgets every device (D8).
#
# Users (both must exist; neither is left changed):
#   ADMIN_USER/ADMIN_PASS  a tenant admin of TENANT and TENANT2, 2FA enrolled
#                          (email codes are read from MailHog)
#   SUBJ_USER/SUBJ_PASS    a member of TENANT with 2FA NOT enrolled: the suite
#                          enrols TOTP, and disables it again at the end
#
#   ADMIN_PASS='…' SUBJ_PASS='…' MAILHOG_URL=http://localhost:18025 \
#     ./tests/test_e2e_remember_device.sh
set -u
BASE="${BASE:-http://localhost:8090}"
LDAPMGR="${LDAPMGR:-http://localhost:8093}"
MAILHOG_URL="${MAILHOG_URL:-http://localhost:8025}"
ADMIN_USER="${ADMIN_USER:-testuser@rationalboxes.com}"
ADMIN_PASS="${ADMIN_PASS:-}"
SUBJ_USER="${SUBJ_USER:-erasetest@rationalboxes.com}"
SUBJ_PASS="${SUBJ_PASS:-}"
TENANT="${TENANT:-default}"
TENANT2="${TENANT2:-filenginetest}"
COOKIE="${MFA_REMEMBER_COOKIE:-__Secure-dv}"
BRIDGE_LOG="${BRIDGE_LOG:-/tmp/http_bridge.log}"
LDAPMGR_LOG="${LDAPMGR_LOG:-/tmp/ldap_manager.log}"
REDIS_CLI="${REDIS_CLI:-redis-cli -a password1 --no-auth-warning}"
export BASE MAILHOG_URL
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=lib_login.sh
. "$HERE/lib_login.sh"

PASSN=0; FAILN=0
ok(){ printf '  \033[32m✓\033[0m %s\n' "$1"; PASSN=$((PASSN+1)); }
no(){ printf '  \033[31m✗\033[0m %s\n' "$1"; FAILN=$((FAILN+1)); }
chk(){ if [ "$2" = "$1" ]; then ok "$3 (-> $2)"; else no "$3 (want $1 got $2)"; fi; }
jget(){ python3 -c "import json,sys
d=json.load(sys.stdin)
for k in '$1'.split('.'): d=d.get(k,'') if isinstance(d,dict) else ''
print(d)" 2>/dev/null; }

[ -n "$ADMIN_PASS" ] && [ -n "$SUBJ_PASS" ] || { echo "SKIP: set ADMIN_PASS and SUBJ_PASS"; exit 0; }
curl -s -o /dev/null --max-time 3 "$BASE/v1/whoami" || { echo "SKIP: bridge not reachable"; exit 0; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
SEEN_VALUES=()

totp(){ python3 - "$1" <<'PY'
import base64,hmac,hashlib,struct,sys,time
sec=sys.argv[1].upper(); sec+="="*(-len(sec)%8)
key=base64.b32decode(sec); c=int(time.time()//30)
d=hmac.new(key,struct.pack(">Q",c),hashlib.sha1).digest(); o=d[-1]&0x0F
print(str((struct.unpack(">I",d[o:o+4])[0]&0x7FFFFFFF)%1000000).zfill(6))
PY
}
amr_of(){ python3 -c "import base64,json,sys;s=sys.argv[1].split('.')[1];s+='='*(-len(s)%4);print(','.join(json.loads(base64.urlsafe_b64decode(s)).get('amr',[])))" "$1" 2>/dev/null; }
# The Set-Cookie line for our cookie in a header dump, and its value.
setcookie(){ grep -i "^set-cookie: $COOKIE=" "$1" | tail -1 | tr -d '\r'; }
cval(){ setcookie "$1" | sed -E "s/^[Ss]et-[Cc]ookie: $COOKIE=([^;]*).*/\1/"; }

# POST /v1/auth/token as $1:$2 in tenant $3, presenting cookie value $4 (may be
# empty). Body to stdout; headers in $TMP/h.
signin(){ local c=(); [ -n "${4:-}" ] && c=(-H "Cookie: other=1; $COOKIE=$4")
    curl -s -D "$TMP/h" -u "$1:$2" -H "X-Tenant: $3" "${c[@]}" -X POST "$BASE/v1/auth/token"; }

# Complete a challenge. $1 mfa_token, $2 method, $3 code, $4 remember (true|false),
# $5 cookie to present. Body to stdout; headers in $TMP/h2.
verify(){ local c=(); [ -n "${5:-}" ] && c=(-H "Cookie: $COOKIE=$5")
    curl -s -D "$TMP/h2" -H 'Content-Type: application/json' "${c[@]}" -X POST "$BASE/v1/auth/2fa" \
         -d "{\"mfa_token\":\"$1\",\"method\":\"$2\",\"code\":\"$3\",\"remember_device\":$4}"; }

email_code(){ curl -s -X DELETE "$MAILHOG_URL/api/v1/messages" >/dev/null
    curl -s -X POST "$BASE/v1/auth/2fa" -H 'Content-Type: application/json' \
         -d "{\"mfa_token\":\"$1\",\"action\":\"send\",\"method\":\"email\"}" >/dev/null
    for _ in 1 2 3 4 5 6 7 8; do sleep 0.5
        c=$(curl -s "$MAILHOG_URL/api/v2/messages" | python3 -c "
import sys,json,re,quopri
i=json.load(sys.stdin).get('items',[])
b=quopri.decodestring(i[0]['Content']['Body']).decode('utf-8','ignore') if i else ''
print((re.findall(r'\b(\d{6})\b', b) or [''])[0])" 2>/dev/null)
        [ -n "$c" ] && { echo "$c"; return; }
    done; }

# Sign in as the admin with email 2FA, ticking remember: echoes "session cookie".
# The sign-in presents no cookie, so it is challenged; the browser's existing
# value ($2) is sent with the verify, as a browser sends it there too.
admin_remember(){ local t="$1" body mt code out
    body=$(signin "$ADMIN_USER" "$ADMIN_PASS" "$t" "")
    mt=$(printf '%s' "$body" | jget mfa_token)
    [ -n "$mt" ] || { echo "- -"; return; }
    code=$(email_code "$mt")
    out=$(verify "$mt" email "$code" true "${2:-}")
    echo "$(printf '%s' "$out" | jget token) $(cval "$TMP/h2")"
    printf '%s' "$out" > "$TMP/last_verify"; }

policy(){ # $1 tenant, $2 json -> PUT; echoes status
    curl -s -o "$TMP/pol" -w '%{http_code}' -H "Authorization: Bearer $ADMIN" -H "X-Tenant: $1" \
         -H 'Content-Type: application/json' -X PUT "$LDAPMGR/v1/admin/2fa-policy" -d "$2"; }
policy_get(){ curl -s -H "Authorization: Bearer $ADMIN" -H "X-Tenant: $1" "$LDAPMGR/v1/admin/2fa-policy"; }

echo "=== setup: admin session; remember ON in $TENANT (14 days), OFF in $TENANT2 ==="
ADMIN=$(fe_login "$ADMIN_USER" "$ADMIN_PASS" "$TENANT") || { echo "FAIL: admin login"; exit 1; }
ADMIN2=$(fe_login "$ADMIN_USER" "$ADMIN_PASS" "$TENANT2") || { echo "FAIL: admin login ($TENANT2)"; exit 1; }
ORIG1=$(policy_get "$TENANT"); ORIG2=$(policy_get "$TENANT2")
restore(){
    local a="$ADMIN"
    for t in "$TENANT" "$TENANT2"; do
        local o; [ "$t" = "$TENANT" ] && o="$ORIG1" || o="$ORIG2"
        local body; body=$(printf '%s' "$o" | python3 -c "import json,sys
d=json.load(sys.stdin); r=d['remember_device']
full=set(d['allowed_methods'])>=set(d['deployment_methods'])
print(json.dumps({'allowed_methods': None if full else d['allowed_methods'], 'require': d['require'],
                  'remember_device': r['allowed'], 'remember_days': r['days']}))")
        [ "$t" = "$TENANT2" ] && ADMIN="$ADMIN2"
        policy "$t" "$body" >/dev/null
        ADMIN="$a"
    done; }
trap 'restore; rm -rf "$TMP"' EXIT
chk 200 "$(policy "$TENANT" '{"remember_device":true,"remember_days":14}')" "tenant admin allows remembering for 14 days"
chk 400 "$(policy "$TENANT" '{"remember_device":true,"remember_days":31}')" "a period over the deployment ceiling is refused"
A="$ADMIN"; ADMIN="$ADMIN2"
chk 200 "$(policy "$TENANT2" '{"remember_device":false}')" "remembering stays off in $TENANT2"
ADMIN="$A"

echo "=== 1. the challenge offers remembering, and remembering sets the cookie ==="
ch=$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT")
chk True "$(printf '%s' "$ch" | jget remember.allowed)" "challenge says remembering is allowed"
chk 14 "$(printf '%s' "$ch" | jget remember.days)" "challenge carries the period"
read -r S1 V1 <<<"$(admin_remember "$TENANT")"
SEEN_VALUES+=("$V1")
line=$(setcookie "$TMP/h2")
[ -n "$S1" ] && ok "the verify still returns a session" || no "no session after remember"
for attr in "Path=/api/v1/auth/" "Max-Age=1209600" "Secure" "HttpOnly" "SameSite=Strict"; do
    case "$line" in *"; $attr"*) ok "cookie has $attr";; *) no "cookie lacks $attr: $line";; esac; done
case "$line" in *Domain*) no "cookie sets a Domain";; *) ok "cookie is host-only";; esac
[ -n "$(printf '%s' "$(cat "$TMP/last_verify")" | jget device_remembered_until)" ] \
    && ok "response says until when" || no "no device_remembered_until"
grep -qF "$V1" "$TMP/last_verify" && no "the cookie value is in the response body" || ok "the value is not in the body"
python3 - "$V1" "$ADMIN_USER" "$TENANT" <<'PY' && ok "the value is 43 opaque base64url characters" || no "the value is not opaque"
import base64,json,re,sys
v,user,tenant=sys.argv[1:4]
assert re.fullmatch(r"[A-Za-z0-9_-]{43}", v), v
raw=base64.urlsafe_b64decode(v+"=")
assert len(raw)==32 and "." not in v
for s in (user.split("@")[0], tenant, "2026", "2027"):
    assert s.encode() not in raw and s not in v, s
try: json.loads(raw); sys.exit(1)
except Exception: pass
PY

echo "=== 2. the next sign-in from this browser skips the challenge ==="
out=$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V1")
S2=$(printf '%s' "$out" | jget token)
[ -n "$S2" ] && ok "remembered browser gets a session with no challenge" || no "still challenged: $out"
chk "pwd,rmb" "$(amr_of "$S2")" "its amr is pwd+rmb, not a second factor"
chk 200 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $S2" -H "X-Tenant: $TENANT" "$BASE/v1/whoami")" "the remembered session works in its own tenant"
chk 401 "$(curl -s -o /dev/null -w '%{http_code}' -u "$ADMIN_USER:wrong-password" -H "X-Tenant: $TENANT" -H "Cookie: $COOKIE=$V1" -X POST "$BASE/v1/auth/token")" "the password is still checked"
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "" | jget mfa_required)" "a browser without the cookie is challenged"

echo "=== 3. trust is per tenant (D10) ==="
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT2" "$V1" | jget mfa_required)" "the same browser is challenged in $TENANT2"
A="$ADMIN"; ADMIN="$ADMIN2"
chk 200 "$(policy "$TENANT2" '{"require":true}')" "$TENANT2 mandates 2FA (temporarily)"
ADMIN="$A"
sw=$(curl -s -w ' %{http_code}' -H "Authorization: Bearer $S2" -H "X-Tenant: $TENANT2" "$BASE/v1/whoami")
case "$sw" in *2fa_required*403) ok "the remembered session entering $TENANT2 is refused 2fa_required";;
               *) no "remembered session reached the mandating tenant: $sw";; esac
chk 403 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $S2" -H "X-Tenant: $TENANT2" -X POST "$BASE/v1/auth/refresh")" "refresh into $TENANT2 is refused too"
A="$ADMIN"; ADMIN="$ADMIN2"
policy "$TENANT2" '{"require":false}' >/dev/null
ADMIN="$A"
RESTORED_AT=$(date +%s)

echo "=== 4. the tenant's CURRENT policy decides ==="
chk 200 "$(policy "$TENANT" '{"remember_device":false}')" "admin turns remembering off"
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V1" | jget mfa_required)" "the remembered browser is challenged again at once"
chk 200 "$(policy "$TENANT" '{"remember_device":true,"remember_days":14}')" "admin turns it back on"
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V1" | jget mfa_required)" "the old device stays forgotten (rows went with the policy)"

echo "=== 5. remembering again mints a new value; the old one is dead ==="
read -r _ V2 <<<"$(admin_remember "$TENANT" "$V1")"
SEEN_VALUES+=("$V2")
[ -n "$V2" ] && [ "$V2" != "$V1" ] && ok "a new value was issued" || no "value not replaced ($V1 / $V2)"
[ -n "$(printf '%s' "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V2")" | jget token)" ] && ok "the new value is trusted" || no "new value not trusted"
read -r _ V3 <<<"$(admin_remember "$TENANT" "$V2")"
SEEN_VALUES+=("$V3")
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V2" | jget mfa_required)" "the replaced value no longer works"

echo "=== 6. the device lists ==="
mine=$(curl -s -H "Authorization: Bearer $ADMIN" -H "X-Tenant: $TENANT" "$LDAPMGR/v1/me/2fa/devices")
n=$(printf '%s' "$mine" | python3 -c "import json,sys;print(len([d for d in json.load(sys.stdin)['devices'] if d['tenant']=='$TENANT']))")
[ "$n" -ge 1 ] && ok "Profile lists the remembered device ($n)" || no "no device listed: $mine"
inlist=0; for v in "${SEEN_VALUES[@]}"; do [ ${#v} -eq 43 ] && grep -qF "$v" <<<"$mine" && inlist=1; done
[ "$inlist" = 0 ] && ok "no cookie value in the device list" || no "a cookie value is in the device list"
cnt=$(curl -s -H "Authorization: Bearer $ADMIN" -H "X-Tenant: $TENANT" "$LDAPMGR/v1/admin/users/$ADMIN_USER/2fa/devices" | jget count)
[ "${cnt:-0}" -ge 1 ] && ok "the tenant admin sees the member's device count ($cnt)" || no "admin count: $cnt"

echo "=== 7. forget this device ==="
fg=$(curl -s -D "$TMP/h3" -H "Authorization: Bearer $ADMIN" -H "X-Tenant: $TENANT" -H "Cookie: $COOKIE=$V3" -X POST "$BASE/v1/auth/device/forget")
chk 1 "$(printf '%s' "$fg" | jget removed)" "forget removed this browser's row"
case "$(setcookie "$TMP/h3")" in *"Max-Age=0"*) ok "and cleared the cookie";; *) no "cookie not cleared";; esac
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V3" | jget mfa_required)" "the forgotten browser is challenged"

echo "=== 8. sign out and forget this device ==="
read -r S4 V4 <<<"$(admin_remember "$TENANT")"
SEEN_VALUES+=("$V4")
chk 204 "$(curl -s -D "$TMP/h4" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $S4" -H "Cookie: $COOKIE=$V4" -X DELETE "$BASE/v1/auth/token?forget_device=1")" "sign-out with forget_device"
case "$(setcookie "$TMP/h4")" in *"Max-Age=0"*) ok "sign-out cleared the cookie";; *) no "sign-out kept the cookie";; esac
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V4" | jget mfa_required)" "and the browser is challenged"
read -r S5 V5 <<<"$(admin_remember "$TENANT")"
SEEN_VALUES+=("$V5")
chk 204 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $S5" -X DELETE "$BASE/v1/auth/token")" "an ordinary sign-out"
[ -n "$(printf '%s' "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V5")" | jget token)" ] && ok "keeps the device remembered" || no "ordinary sign-out forgot the device"

echo "=== 9. forget all ==="
chk 204 "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ADMIN" -H "X-Tenant: $TENANT" -X DELETE "$LDAPMGR/v1/me/2fa/devices")" "Profile: forget all"
chk True "$(signin "$ADMIN_USER" "$ADMIN_PASS" "$TENANT" "$V5" | jget mfa_required)" "every browser is challenged"

echo "=== 10. a password change forgets every device (D8) ==="
s0=$(curl -s -u "$SUBJ_USER:$SUBJ_PASS" -H "X-Tenant: $TENANT" -X POST "$BASE/v1/auth/token")
if [ "$(printf '%s' "$s0" | jget mfa_required)" = "True" ]; then
    no "$SUBJ_USER is already enrolled; this step needs an unenrolled account"
else
    SS=$(printf '%s' "$s0" | jget token); SA=(-H "Authorization: Bearer $SS" -H "X-Tenant: $TENANT")
    sec=$(curl -s "${SA[@]}" -X POST "$LDAPMGR/v1/me/2fa/setup" | jget secret)
    chk 200 "$(curl -s -o /dev/null -w '%{http_code}' "${SA[@]}" -H 'Content-Type: application/json' -X POST "$LDAPMGR/v1/me/2fa/verify-setup" -d "{\"code\":\"$(totp "$sec")\"}")" "$SUBJ_USER enrols TOTP"
    mt=$(signin "$SUBJ_USER" "$SUBJ_PASS" "$TENANT" | jget mfa_token)
    rv=$(verify "$mt" totp "$(totp "$sec")" true)
    SV=$(cval "$TMP/h2"); SEEN_VALUES+=("$SV"); FULL=$(printf '%s' "$rv" | jget token)
    [ -n "$SV" ] && ok "TOTP sign-in remembered the browser" || no "TOTP remember failed: $rv"
    [ -n "$(printf '%s' "$(signin "$SUBJ_USER" "$SUBJ_PASS" "$TENANT" "$SV")" | jget token)" ] && ok "and it is trusted" || no "not trusted"
    TEMP_PASS="Tmp-${RANDOM}-Remember-Device-9x!"
    FA=(-H "Authorization: Bearer $FULL" -H "X-Tenant: $TENANT" -H 'Content-Type: application/json')
    pw(){ python3 -c "import json,sys;print(json.dumps({'current_password':sys.argv[1],'new_password':sys.argv[2]}))" "$1" "$2"; }
    chk 200 "$(curl -s -o "$TMP/pw" -w '%{http_code}' "${FA[@]}" -X POST "$LDAPMGR/v1/me/password" -d "$(pw "$SUBJ_PASS" "$TEMP_PASS")")" "password changed"
    chk True "$(signin "$SUBJ_USER" "$TEMP_PASS" "$TENANT" "$SV" | jget mfa_required)" "the remembered browser is challenged after the change"
    chk 200 "$(curl -s -o /dev/null -w '%{http_code}' "${FA[@]}" -X POST "$LDAPMGR/v1/me/password" -d "$(pw "$TEMP_PASS" "$SUBJ_PASS")")" "password changed back"
    chk 200 "$(curl -s -o /dev/null -w '%{http_code}' "${FA[@]}" -X POST "$LDAPMGR/v1/me/2fa/disable" -d "{\"code\":\"$(totp "$sec")\"}")" "$SUBJ_USER's 2FA disabled again"
fi

echo "=== 11. the values never reach a log or the audit stream ==="
leak=0
aud=$($REDIS_CLI XREVRANGE fileengine:audit + - COUNT 400 2>/dev/null)
for v in "${SEEN_VALUES[@]}"; do
    case "$v" in ""|-) no "a remember step produced no value"; leak=1; continue;; esac
    for f in "$BRIDGE_LOG" "$LDAPMGR_LOG"; do [ -f "$f" ] && grep -qF "$v" "$f" && { no "a value is in $f"; leak=1; }; done
    grep -qF "$v" <<<"$aud" && { no "a value is in the audit stream"; leak=1; }
done
[ "$leak" = 0 ] && ok "no cookie value in either log or the last 400 audit events (${#SEEN_VALUES[@]} values)"
grep -q '"action":"mfa_device_trusted"' <<<"$aud" && ok "trusted sign-ins are audited" || no "no mfa_device_trusted in the audit stream"
grep -q '2fa_device_remember' <<<"$aud" && ok "remembering is audited" || no "no 2fa_device_remember in the audit stream"

# The bridge caches a tenant's mandate for 30 s; let the temporary one in step 3
# age out so a suite run right after this one is not refused by it.
wait=$(( 31 - ($(date +%s) - RESTORED_AT) )); [ "$wait" -gt 0 ] && sleep "$wait"
echo "-----------------------------------------------------------------------"
echo " passed=$PASSN failed=$FAILN"
[ "$FAILN" -eq 0 ]
