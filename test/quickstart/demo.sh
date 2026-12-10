#!/bin/sh
# Quick start demo: send one allowed and one denied tools/call through the proxy
# and exit 0 only when both verdicts are the documented ones.
# Needs sh, nc and grep (the alpine image has them).
set -u

HOST="${PROXY_HOST:-agentmesh}"
PORT="${PROXY_PORT:-9090}"
STATUS=0

# call <label> <expected: ALLOWED|DENIED> <request json>
call() {
    label="$1"; expected="$2"; request="$3"
    # Keep stdin open briefly: busybox nc stops reading the socket once stdin closes.
    reply=$( { printf '%s\n' "$request"; sleep 1; } | nc -w 3 "$HOST" "$PORT" || true)
    if [ -z "$reply" ]; then
        verdict="NO-REPLY"; reason="no reply from the proxy"
    elif printf '%s' "$reply" | grep -q '"error"'; then
        verdict="DENIED"
        reason=$(printf '%s' "$reply" | sed -n 's/.*"message":"\([^"]*\)".*/\1/p')
    elif printf '%s' "$reply" | grep -q 'Tool executed successfully'; then
        verdict="ALLOWED"; reason="reached the tool server"
    else
        verdict="UNEXPECTED"; reason="$reply"
    fi
    if [ "$verdict" = "$expected" ]; then
        echo "tool=$label verdict=$verdict reason=$reason"
    else
        echo "tool=$label verdict=$verdict (expected $expected) reason=$reason"
        STATUS=1
    fi
}

call read_file ALLOWED '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/tmp/notes.txt"}}}'
call execute_command DENIED '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"execute_command","arguments":{"command":"ls"}}}'

if [ "$STATUS" -eq 0 ]; then
    echo "demo ok: one call allowed, one call denied"
else
    echo "demo failed: a verdict was not the documented one"
fi
exit "$STATUS"
