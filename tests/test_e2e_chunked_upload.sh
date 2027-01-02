#!/usr/bin/env bash
# Copyright (C) 2027 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# Live E2E: chunked, resumable uploads (file_engine_core
# design_documents/PROPOSAL_chunked_uploads.md §3, §8.1, §11).
#
#  - the /v1/uploads routes and their status codes, end to end through the core;
#  - ownership: another user sees 404 for every route;
#  - if_match lost -> 409 head_moved, kept for an explicit retry;
#  - replace=false onto an existing name -> 409 name_clash;
#  - §8.1: a Transfer-Encoding: chunked body is COUNTED — over the JSON cap it
#    is 413, and a chunked part that runs past its slot is refused;
#  - truncation: a body that stops short of its Content-Length commits NOTHING,
#    on the new part route and on the old single PUT (it used to become the
#    file's current version);
#  - exactly one audit `write` per upload, never one per part.
#
#   BASE=http://localhost:8090 FE_USER=... FE_PASS=... FE_USER2=... FE_PASS2=... \
#     tests/test_e2e_chunked_upload.sh
set -uo pipefail
BASE="${BASE:-http://localhost:8090}"
FE_USER="${FE_USER:-testuser@rationalboxes.com}"
FE_PASS="${FE_PASS:-P@ssword1234567890*}"
FE_USER2="${FE_USER2:-erasetest@rationalboxes.com}"
FE_PASS2="${FE_PASS2:-Er4seTest!23456789}"
FE_TENANT="${FE_TENANT:-default}"
PGHOST="${PGHOST:-localhost}"; PGPORT="${PGPORT:-5434}"
PGUSER="${PGUSER:-postgres}"; PGPASSWORD="${PGPASSWORD:-postgres}"; PGDATABASE="${PGDATABASE:-fileengine}"
export PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tests/lib_login.sh
. "$HERE/lib_login.sh"

PASS=0; FAIL=0; FAILED=()
ok()  { PASS=$((PASS+1)); printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); FAILED+=("$1"); printf '  \033[31m✗\033[0m %s\n     %s\n' "$1" "${2:-}"; }
expect() { # label want got [detail]
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "want $2, got $3 ${4:-}"; fi
}
jget() { python3 -c "import sys,json
d=json.load(sys.stdin)
for k in '$1'.split('.'): d=d[k] if isinstance(d,dict) else d[int(k)]
print(d if not isinstance(d,bool) else str(d).lower())" 2>/dev/null; }
uidof() { grep -oE '"uid":"[a-f0-9-]+"' | head -1 | sed 's/.*"uid":"//;s/"//'; }
q() { psql -Atc "$1" 2>/dev/null; }

if ! curl -s -o /dev/null --max-time 5 "$BASE/healthz"; then
    echo "SKIP: bridge not reachable at $BASE"; exit 0
fi
TOKEN=$(fe_login "$FE_USER" "$FE_PASS" "$FE_TENANT") || { echo "login failed"; exit 1; }
H=(-H "Authorization: Bearer $TOKEN" -H "X-Tenant: $FE_TENANT")
A=("${H[@]}" -H 'Content-Type: application/json')
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
MiB=$((1024*1024))
PART=$((8*MiB))   # the smallest part size a client may ask for

# call METHOD PATH [curl args...] -> CODE, BODY
call() {
    local m="$1" p="$2"; shift 2
    CODE=$(curl -s -o "$WORK/body" -w '%{http_code}' "${H[@]}" -X "$m" "$BASE$p" "$@")
    BODY=$(cat "$WORK/body")
}
# put_part ID N FILE OFFSET LEN [extra curl args]
put_part() {
    local id="$1" n="$2" f="$3" off="$4" len="$5"; shift 5
    dd if="$f" of="$WORK/part" bs=1M iflag=skip_bytes,count_bytes skip="$off" count="$len" status=none
    CODE=$(curl -s -o "$WORK/body" -D "$WORK/hdrs" -w '%{http_code}' "${H[@]}" -X PUT \
           -H 'Content-Type: application/octet-stream' --data-binary @"$WORK/part" \
           "$BASE/v1/uploads/$id/parts/$n" "$@")
    BODY=$(cat "$WORK/body")
}

echo "[setup]"
D=$(curl -s "${A[@]}" -X POST "$BASE/v1/dirs/00000000-0000-0000-0000-000000000000" \
      -d "{\"name\":\"chunked_$(date +%s)_$RANDOM\"}" | uidof)
[ -n "$D" ] && ok "working folder" || { bad "setup" "no folder"; exit 1; }
SIZE=$((2*PART + 12345))
head -c "$SIZE" /dev/urandom > "$WORK/big.bin"
SHA=$(sha256sum "$WORK/big.bin" | cut -d' ' -f1)

echo "[capability]"
call GET /v1/capabilities
expect "GET /v1/capabilities advertises chunked uploads" "true" "$(printf '%s' "$BODY" | jget uploads.chunked)" "$BODY"

echo "[create, parts out of order, complete]"
call POST /v1/uploads -H 'Content-Type: application/json' \
     -d "{\"parent\":\"$D\",\"name\":\"big.bin\",\"size\":$SIZE,\"sha256\":\"$SHA\",\"part_size\":$PART}"
expect "create -> 201" 201 "$CODE" "$BODY"
U=$(printf '%s' "$BODY" | jget upload_id)
FU=$(printf '%s' "$BODY" | jget file_uid)
expect "the server honoured an 8 MiB part size" "$PART" "$(printf '%s' "$BODY" | jget part_size)"
expect "three parts" 3 "$(printf '%s' "$BODY" | jget parts)"
expect "a new file, created at commit" "true" "$(printf '%s' "$BODY" | jget creates_file)"
call GET "/v1/dirs/$D"
case "$BODY" in *big.bin*) bad "nothing is listed before commit" "$BODY";; *) ok "nothing is listed before commit";; esac

put_part "$U" 2 "$WORK/big.bin" $((2*PART)) 12345
expect "last part (the remainder) -> 204" 204 "$CODE" "$BODY"
P0SHA=$(dd if="$WORK/big.bin" bs=1M iflag=count_bytes count=$PART status=none | sha256sum | cut -d' ' -f1)
put_part "$U" 0 "$WORK/big.bin" 0 $PART -H "X-Part-SHA256: $P0SHA"
expect "part 0 with a matching X-Part-SHA256 -> 204" 204 "$CODE" "$BODY"
grep -qi "^etag: \"$P0SHA\"" "$WORK/hdrs" && ok "ETag is the part's SHA-256" || bad "ETag is the part's SHA-256" "$(grep -i etag "$WORK/hdrs")"
put_part "$U" 1 "$WORK/big.bin" $PART $PART -H "X-Part-SHA256: $(printf '0%.0s' {1..64})"
expect "a part whose hash does not match -> 400" 400 "$CODE" "$BODY"
call GET "/v1/uploads/$U"
expect "status lists the parts received" "[0, 2]" "$(printf '%s' "$BODY" | python3 -c 'import sys,json;print(json.load(sys.stdin)["received"])')" "$BODY"
call POST "/v1/uploads/$U/complete"
expect "complete with a part missing -> 409" 409 "$CODE" "$BODY"
expect "  ... code conflict" conflict "$(printf '%s' "$BODY" | jget code)"
put_part "$U" 1 "$WORK/big.bin" $PART $PART
expect "part 1 -> 204" 204 "$CODE" "$BODY"
put_part "$U" 1 "$WORK/big.bin" $PART $PART
expect "re-PUT of part 1 (an idempotent retry) -> 204" 204 "$CODE" "$BODY"
call POST "/v1/uploads/$U/complete"
expect "complete -> 201" 201 "$CODE" "$BODY"
expect "the committed uid is the one bound at create" "$FU" "$(printf '%s' "$BODY" | jget uid)"
curl -s "${H[@]}" "$BASE/v1/files/$FU/content" -o "$WORK/got"
expect "downloaded bytes are identical" "$SHA" "$(sha256sum "$WORK/got" | cut -d' ' -f1)"
call GET "/v1/uploads/$U"
expect "the session is gone after commit -> 404" 404 "$CODE"

echo "[ownership]"
if TOKEN2=$(fe_login "$FE_USER2" "$FE_PASS2" "$FE_TENANT" 2>/dev/null) && [ -n "$TOKEN2" ]; then
    H2=(-H "Authorization: Bearer $TOKEN2" -H "X-Tenant: $FE_TENANT")
    call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"mine.bin\",\"size\":10}"
    MINE=$(printf '%s' "$BODY" | jget upload_id)
    for spec in "GET /v1/uploads/$MINE" "DELETE /v1/uploads/$MINE" "POST /v1/uploads/$MINE/complete"; do
        set -- $spec
        c=$(curl -s -o /dev/null -w '%{http_code}' "${H2[@]}" -X "$1" "$BASE$2")
        expect "another user: $1 ${2//$MINE/<id>} -> 404" 404 "$c"
    done
    c=$(printf '0123456789' | curl -s -o /dev/null -w '%{http_code}' "${H2[@]}" -X PUT --data-binary @- \
        "$BASE/v1/uploads/$MINE/parts/0")
    expect "another user: PUT a part -> 404" 404 "$c"
    call DELETE "/v1/uploads/$MINE"
    expect "the owner can still abort it -> 204" 204 "$CODE" "$BODY"
else
    echo "  SKIP: second user $FE_USER2 could not log in"
fi

echo "[validation]"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"n.bin\",\"size\":-1}"
expect "negative size -> 400" 400 "$CODE" "$BODY"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"n.bin\"}"
expect "missing size -> 400" 400 "$CODE" "$BODY"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"huge.bin\",\"size\":$((64*1024*MiB))}"
expect "over the per-file limit -> 413" 413 "$CODE" "$BODY"
expect "  ... code too_large" too_large "$(printf '%s' "$BODY" | jget code)"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"big.bin\",\"size\":5,\"replace\":false}"
expect "replace=false onto an existing name -> 409" 409 "$CODE" "$BODY"
expect "  ... code name_clash with the existing uid" "name_clash $FU" "$(printf '%s' "$BODY" | jget code) $(printf '%s' "$BODY" | jget uid)"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"small.bin\",\"size\":100}"
S=$(printf '%s' "$BODY" | jget upload_id)
head -c 100 /dev/urandom > "$WORK/small.bin"
c=$(head -c 99 "$WORK/small.bin" | curl -s -o "$WORK/body" -w '%{http_code}' "${H[@]}" -X PUT --data-binary @- \
    "$BASE/v1/uploads/$S/parts/0")
expect "a part with the wrong Content-Length -> 400 (before reading)" 400 "$c" "$(cat "$WORK/body")"
c=$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" -X PUT --data-binary @"$WORK/small.bin" "$BASE/v1/uploads/$S/parts/1")
expect "a part number out of range -> 400" 400 "$c"
c=$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" -X PUT --data-binary @"$WORK/small.bin" "$BASE/v1/uploads/$S/parts/x")
expect "a malformed part number -> 404" 404 "$c"

echo "[§8.1: chunked bodies are counted]"
# 101 bytes sent as Transfer-Encoding: chunked, where the slot is 100.
c=$( (cat "$WORK/small.bin"; printf 'X') | curl -s -o "$WORK/body" -w '%{http_code}' "${H[@]}" -X PUT \
     -H 'Transfer-Encoding: chunked' --data-binary @- "$BASE/v1/uploads/$S/parts/0")
expect "a chunked part longer than its slot -> 400" 400 "$c" "$(cat "$WORK/body")"
call GET "/v1/uploads/$S"
expect "  ... and nothing was recorded" "[]" "$(printf '%s' "$BODY" | python3 -c 'import sys,json;print(json.load(sys.stdin)["received"])')"
c=$(cat "$WORK/small.bin" | curl -s -o /dev/null -w '%{http_code}' "${H[@]}" -X PUT \
     -H 'Transfer-Encoding: chunked' --data-binary @- "$BASE/v1/uploads/$S/parts/0")
expect "a chunked part of exactly its length -> 204" 204 "$c"
# A JSON route: 101 MiB of chunked body (the buffered cap is 100 MiB).
c=$(head -c $((101*MiB)) /dev/zero | curl -s -o "$WORK/body" -w '%{http_code}' "${H[@]}" -X POST \
     -H 'Content-Type: application/json' -H 'Transfer-Encoding: chunked' --data-binary @- "$BASE/v1/dirs/$D/files")
expect "a chunked JSON body over the 100 MiB cap -> 413" 413 "$c" "$(cat "$WORK/body")"

echo "[truncation: a body cut short stores nothing]"
# Raw socket: declare N bytes, send half, close. curl cannot under-send.
short_put() { # path total sent -> prints the HTTP status, or "closed"
    python3 - "$BASE" "$1" "$2" "$3" "$TOKEN" "$FE_TENANT" <<'PY'
import socket, sys, urllib.parse
base, path, total, sent, tok, tenant = sys.argv[1:]
u = urllib.parse.urlparse(base)
s = socket.create_connection((u.hostname, u.port or 80), timeout=20)
hdr = (f"PUT {path} HTTP/1.1\r\nHost: {u.hostname}\r\nAuthorization: Bearer {tok}\r\n"
       f"X-Tenant: {tenant}\r\nContent-Type: application/octet-stream\r\n"
       f"Content-Length: {total}\r\nConnection: close\r\n\r\n")
s.sendall(hdr.encode() + b"z" * int(sent))
s.shutdown(socket.SHUT_WR)            # the client "goes away" mid-body
try:
    line = s.recv(200).split(b"\r\n")[0].decode()
    print(line.split()[1] if line else "closed")
except Exception:
    print("closed")
PY
}
T=$(curl -s "${A[@]}" -X POST "$BASE/v1/dirs/$D/files" -d '{"name":"keep.bin"}' | uidof)
head -c 5000 /dev/urandom > "$WORK/keep.bin"
curl -s -o /dev/null "${H[@]}" -X PUT --data-binary @"$WORK/keep.bin" "$BASE/v1/files/$T/content"
KEEP=$(sha256sum "$WORK/keep.bin" | cut -d' ' -f1)
VERS_BEFORE=$(curl -s "${H[@]}" "$BASE/v1/files/$T/versions" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(len(d.get("versions",d) if isinstance(d,dict) else d))')
r=$(short_put "/v1/files/$T/content" 200000 100000)
sleep 1
VERS_AFTER=$(curl -s "${H[@]}" "$BASE/v1/files/$T/versions" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(len(d.get("versions",d) if isinstance(d,dict) else d))')
expect "single PUT cut short (status $r): no version was added" "$VERS_BEFORE" "$VERS_AFTER"
curl -s "${H[@]}" "$BASE/v1/files/$T/content" -o "$WORK/got"
expect "  ... and the good content is still current" "$KEEP" "$(sha256sum "$WORK/got" | cut -d' ' -f1)"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"cut.bin\",\"size\":$PART,\"part_size\":$PART}"
C=$(printf '%s' "$BODY" | jget upload_id)
r=$(short_put "/v1/uploads/$C/parts/0" $PART $((PART/2)))
sleep 1
call GET "/v1/uploads/$C"
expect "part cut short (status $r): not recorded" "[]" "$(printf '%s' "$BODY" | python3 -c 'import sys,json;print(json.load(sys.stdin)["received"])')" "$BODY"
call DELETE "/v1/uploads/$C"

echo "[if_match]"
call GET "/v1/nodes/$FU"
HEAD=$(printf '%s' "$BODY" | jget version)
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"file\":\"$FU\",\"size\":100,\"if_match\":\"$HEAD\"}"
M=$(printf '%s' "$BODY" | jget upload_id)
curl -s -o /dev/null "${H[@]}" -X PUT --data-binary @"$WORK/small.bin" "$BASE/v1/uploads/$M/parts/0"
sleep 0.01
curl -s -o /dev/null "${H[@]}" -X PUT --data-binary @"$WORK/keep.bin" "$BASE/v1/files/$FU/content"
call POST "/v1/uploads/$M/complete"
expect "complete after another write -> 409" 409 "$CODE" "$BODY"
expect "  ... code head_moved" head_moved "$(printf '%s' "$BODY" | jget code)"
call POST "/v1/uploads/$M/complete" -H 'Content-Type: application/json' -d '{"ignore_if_match":true}'
expect "an explicit retry past if_match -> 201" 201 "$CODE" "$BODY"

echo "[abort]"
call POST /v1/uploads -H 'Content-Type: application/json' -d "{\"parent\":\"$D\",\"name\":\"gone.bin\",\"size\":10}"
G=$(printf '%s' "$BODY" | jget upload_id)
call DELETE "/v1/uploads/$G"
expect "abort -> 204" 204 "$CODE" "$BODY"
call GET "/v1/uploads/$G"
expect "aborted -> 404" 404 "$CODE"
call DELETE "/v1/uploads/$G"
expect "abort twice -> 404" 404 "$CODE"
call DELETE "/v1/uploads/$S"

echo "[audit: one write per upload]"
if q 'select 1' >/dev/null; then
    n=""
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        n=$(q "select count(*) from tenant_${FE_TENANT}.audit_log where target_uid='$FU' and action='write' and outcome=0 and detail->>'method'='chunked'")
        [ "${n:-0}" -ge 2 ] && break
        sleep 1
    done
    # Two chunked uploads wrote to FU (the new file, then the if_match retry).
    expect "exactly one audited chunked write per upload (2 uploads)" 2 "${n:-0}"
else
    echo "  SKIP: dev Postgres not reachable (audit count)"
fi

curl -s -o /dev/null "${H[@]}" -X DELETE "$BASE/v1/dirs/$D"
echo
echo "chunked upload e2e: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || { printf '  - %s\n' "${FAILED[@]}"; exit 1; }
