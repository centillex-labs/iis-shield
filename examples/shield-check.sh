#!/bin/sh
# Check a running iis-shield:
# ordinary requests must get an answer, exploit-shaped ones must not.
#   examples/shield-check.sh http://HOST[:PORT]
# Sends only request shapes, no payload: nothing here can harm a server.
# Run it against the shield, never past it. Each refusal is logged with your
# address as a ban request, should anything act on that log.
base=${1:?usage: shield-check.sh http://HOST[:PORT]}
fail=0

# code TARGET [curl options]: the status, or 000 when the connection dropped
code() { t=$1; shift; curl -s -o /dev/null -m 5 --path-as-is -w '%{http_code}' "$@" "$base$t"; }

pass() { c=$(code "$@"); case $c in 000) echo "FAIL  dropped, should pass:  $1"; fail=1;; *) echo "ok    $c  $1";; esac; }
drop() { c=$(code "$@"); case $c in 000) echo "ok    dropped  $1";; *) echo "FAIL  answered $c, should drop:  $1"; fail=1;; esac; }

pass '/'
pass '/default.aspx?id=7&q=%E2%80%9Cquoted%E2%80%9D'
pass '/a/../b/./c.aspx'
pass '/(S(lit3py55t21z5v55vlm25s55))/default.aspx'
pass '/files/report..final.pdf?note=wait...'
pass '/' -H 'Range: bytes=0-1,5-6'
pass '/upload' -X POST --data-binary 'a=1&b=line%0Aline'

drop '/(X(A))/:%E2%80%9D,1)%E2%80%A8x/.../.../Windows/WinSxS/x/default.aspx'
drop '/a/.../b'
drop '/a/%2e%2e%2e/b'
drop '/a/%252e%252e%252e/b'
drop '/a/%u002e%u002e%u002e/b'
drop '/x%E2%80%9D/y'
drop '/x%EF%BC%82/y'
drop '/x%94/y'
drop '/x?a=%E2%80%A8'
drop '/:%22,1)x'
drop '/a..?%5C..%5C..%5Cx'
drop '/x/Windows/WinSxS/y/default.aspx'
drop "/(X(A))/$(printf 'a%.0s' $(seq 260))"
drop '/' -H 'X-Original-URL: /a/.../b'
drop '/' -H 'X-NemesIIS: 1'
drop '/' --http2-prior-knowledge
# Behind an ordinary request on the same connection.
c=$(curl -s -o /dev/null -o /dev/null -m 5 --path-as-is -w '%{http_code} ' "$base/" "$base/a/.../b")
case $c in *' 000 ') echo "ok    dropped  second request on a kept-alive connection";; *) echo "FAIL  second request answered: $c"; fail=1;; esac

[ $fail = 0 ] && echo "shield: all checks passed" || echo "shield: CHECKS FAILED"
exit $fail
