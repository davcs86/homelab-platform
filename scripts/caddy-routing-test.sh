#!/usr/bin/env bash
# Offline test of the rendered Caddyfile against local mock upstreams (Caddy internal CA).
# Usage: scripts/caddy-routing-test.sh <caddy-image>    (requires docker, ansible, python3, curl, sudo for an lo alias)
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/child_env.sh
. "$repo_root/scripts/child_env.sh"
child_env_reexec "$0" "$@"; shift
image="${1:?caddy image}"
# shellcheck source=scripts/instance.sh
. "$repo_root/scripts/instance.sh"
# home=1 only on a home example (the one kind of instance with app sites): in-tree, or the external one with the home switch on.
home=0
[[ -d "$repo_root/examples/instance-home" && "$PLATFORM_INSTANCE_DIR" == "$(cd "$repo_root/examples/instance-home" && pwd -P)" ]] && home=1
# PLATFORM_EXTERNAL_EXAMPLE (absolute, or relative to the repo root): one more example, accepted only with the README marker.
external=0
ext="${PLATFORM_EXTERNAL_EXAMPLE:-}"
[[ -z "$ext" || "$ext" == /* ]] || ext="$repo_root/$ext"
if [[ -n "$ext" && -f "$ext/README.md" ]] && grep -qF '<!-- platform-example -->' "$ext/README.md" \
  && [[ "$PLATFORM_INSTANCE_DIR" == "$(cd "$ext" && pwd -P)" ]]; then external=1; fi
# tenant_test_vars.HOME is the one reader of the home switch (pgbackrest_repo_enabled).
if [[ "$external" == 1 && "$home" == 0 ]] && (cd "$repo_root/scripts" && python3 -c 'import sys, tenant_test_vars; sys.exit(not tenant_test_vars.HOME)') >/dev/null; then home=1; fi
[[ "$PLATFORM_INSTANCE_DIR" == "$(cd "$repo_root/examples/instance" && pwd -P)" || "$home" == 1 || "$external" == 1 ]] || {
  echo "$(basename "$0"): the platform's tests run on an example instance; set PLATFORM_INSTANCE_DIR=examples/instance" >&2; exit 1; }
work="$(mktemp -d)"
tailnet_ip=100.64.0.250
staging_vm_ip=100.64.0.251
pids=()
# shellcheck disable=SC2317,SC2329  # invoked via trap
cleanup() {
  docker rm -f caddy-routing-test >/dev/null 2>&1 || true
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  sudo ip addr del "$tailnet_ip/32" dev lo 2>/dev/null || true
  sudo ip addr del "$staging_vm_ip/32" dev lo 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

python3 "$repo_root/scripts/tenant_test_vars.py" --out "$work/model.json"
(cd "$repo_root" && ansible localhost -c local -m ansible.builtin.template \
  -a "src=roles/stack/templates/Caddyfile.j2 dest=$work/Caddyfile" \
  -e caddy_test_mode=true -e caddy_test_bind=127.0.0.1 -e app_tailnet_host=127.0.0.1 -e staging_tailnet_host=127.0.0.1 \
  -e "{\"staging_vm_ips\": [\"$staging_vm_ip\"]}" -e "@$work/model.json" >/dev/null)

host_lines=('hs_host={{ headscale_hostname }}' 'mcp_host=ok-mcp.{{ public_zone }}' 'files_host=files.{{ private_zone }}' 'stpriv_host={{ status_private_hostname }}' 'ntpriv_host={{ ntfy_private_hostname }}' 'hooks_host=hooks.{{ private_zone }}' 'llpriv_host={{ lldap_ui_private_hostname }}' 'mon_pub_host={{ monitor_public_hostname }}' 'mon_priv_host={{ monitor_private_hostname }}' 'auth_host={{ authelia_public_hostname }}' 'ok_host=ok.{{ public_zone }}')
if ((home)); then host_lines+=('app_host={{ public_app_hostname }}' 'staging_host={{ staging_public_hostname }}'); fi
printf '%s\n' "${host_lines[@]}" >"$work/hosts.j2"
(cd "$repo_root" && ansible localhost -c local -m ansible.builtin.template -a "src=$work/hosts.j2 dest=$work/hosts.env" >/dev/null)
app_host="" hs_host="" staging_host="" mcp_host="" files_host="" stpriv_host="" ntpriv_host="" hooks_host="" llpriv_host="" mon_pub_host="" mon_priv_host="" auth_host="" ok_host=""
# shellcheck disable=SC1091
. "$work/hosts.env"

# Mock upstreams echo "<name> <method> <path>" so routing and prefix stripping are observable;
# Test hooks: /echo-headers (or an X-Echo-Headers request header), /reset; ok-ui, authelia and lldap also send Location.
cat >"$work/mock.py" <<'EOF'
import http.server, socket, struct, sys
name, port = sys.argv[1], int(sys.argv[2])
class H(http.server.BaseHTTPRequestHandler):
    def _r(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n: self.rfile.read(n)
            if self.path.split("?")[0] == "/reset":
                self.send_response(200); self.send_header("Content-Length", "100000"); self.end_headers()
                self.wfile.write(b"x" * 1000); self.wfile.flush()
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.connection.close(); return
            body = f"{name} {self.command} {self.path}"
            if self.path.startswith("/echo-headers") or self.headers.get("X-Echo-Headers"):
                body += "".join(f" {k}=[{self.headers.get(h, '')}]" for k, h in (("xfp", "X-Forwarded-Proto"), ("xfh", "X-Forwarded-Host"), ("xff", "X-Forwarded-For"), ("host", "Host")))
                body += f" cookie=[{'; '.join(self.headers.get_all('Cookie') or [])}]"
            body = body.encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body)))
            if name in ("ok-ui", "authelia", "lldap"): self.send_header("Location", self.path)
            self.end_headers(); self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass
    do_GET = do_POST = do_DELETE = do_HEAD = _r
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
EOF
for spec in ui:3000 agent:9000 headscale:8080 mcp:9300 ingest:9301 files-api:9302 lldap:17170 authelia:9091 gatus:8081 ntfy:2586 beszel:8090 ok-ui:9312; do
  python3 "$work/mock.py" "${spec%%:*}" "${spec##*:}" & pids+=($!)
  if [[ "$spec" == ok-ui:* ]]; then ok_pid=$!; fi
  if [[ "$spec" == authelia:* ]]; then auth_pid=$!; fi
  if [[ "$spec" == lldap:* ]]; then ll_pid=$!; fi
done

sudo ip addr replace "$tailnet_ip/32" dev lo
sudo ip addr replace "$staging_vm_ip/32" dev lo
mkdir -p "$work/logs"
docker run -d --name caddy-routing-test --network host \
  -v "$work/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$work/logs:/var/log/caddy" "$image" >/dev/null
head -c 20000 /dev/zero >"$work/big"
head -c 262145 /dev/zero >"$work/big_ingest"
head -c 262144 /dev/zero >"$work/at_cap_ingest"
ready=""
for _ in $(seq 1 30); do
  if curl -sk --noproxy "*" -o /dev/null --resolve "$ok_host:443:127.0.0.1" "https://$ok_host/"; then ready=1; break; fi
  [ "$(docker inspect -f '{{.State.Running}}' caddy-routing-test 2>/dev/null)" = true ] || break
  sleep 1
done
if [ -z "$ready" ]; then
  echo "FAIL  Caddy did not start; its output follows, and no route was tested" >&2
  docker logs caddy-routing-test >&2 || true
  echo "what listens on Caddy's ports (80, 443, 2019):" >&2
  sudo ss -Hltnup 2>&1 | grep -E ':(80|443|2019)[[:space:]]' >&2 || echo "  nothing" >&2
  exit 1
fi

fail=0
req() { # <host> [curl args...] -> "<status> <body>"
  local host="$1"; shift
  local code
  code="$(curl -sk --noproxy "*" --max-time 5 --resolve "$host:443:127.0.0.1" -o "$work/body" -w '%{http_code}' "$@")" || code="000"
  printf '%s' "$code"
  printf ' %s' "$(cat "$work/body" 2>/dev/null)"; : >"$work/body"
}
req2() { # same as req, but as a different client (source 127.0.0.3) so rate-limit state is fresh
  local host="$1"; shift
  local code
  code="$(curl -sk --noproxy "*" --max-time 5 --interface 127.0.0.3 --resolve "$host:443:127.0.0.1" -o "$work/body" -w '%{http_code}' "$@")" || code="000"
  printf '%s' "$code"
  printf ' %s' "$(cat "$work/body" 2>/dev/null)"; : >"$work/body"
}
ck() { # same as req -> "<status> <upstream> cookie=[...]"
  local r; r="$(req "$@")"
  printf '%s %s' "$(cut -d' ' -f1-2 <<<"$r")" "$(grep -o ' cookie=\[.*\]$' <<<"$r" | cut -c2-)"
}
expect() { # <description> <expected-prefix> <actual>
  if [[ "$3" == "$2"* ]]; then echo "PASS  $1 -> $3"; else echo "FAIL  $1: expected '$2', got '$3'"; fail=1; fi
}
# Caddy writes its logs as root with a private mode, so read them through the container; an unreadable or empty log is a FAIL.
read_log() { # <file glob in /var/log/caddy> -> $work/log; non-zero if unreadable or empty
  if docker exec caddy-routing-test sh -c "cat /var/log/caddy/$1" >"$work/log" 2>"$work/log.err" && [[ -s "$work/log" ]]; then return 0; fi
  echo "FAIL  cannot read Caddy log $1: $(head -c 300 "$work/log.err")"; fail=1; return 1
}
# Caddy writes its logs asynchronously; a timeout is not a FAIL here, the check that follows reports it.
wait_for_line() { # <ERE> <command printing the log>...; polls for up to ~10 s
  local want="$1"; shift
  for _ in $(seq 1 50); do
    "$@" >"$work/poll" 2>&1 || true
    if grep -qE "$want" "$work/poll"; then return 0; fi
    sleep 0.2
  done
  return 1
}
# shellcheck disable=SC2317,SC2329  # invoked through wait_for_line
access_logs() { docker exec caddy-routing-test sh -c 'cat /var/log/caddy/*.access.log'; }

if ((home)); then
  u="https://$app_host"
  expect "MCP endpoint, prefix stripped"         "200 agent POST /"                 "$(req "$app_host" -X POST "$u/agent")"
  expect "MCP endpoint trailing slash"           "200 agent GET /"                  "$(req "$app_host" "$u/agent/")"
  expect "agent RFC9728 metadata"                "200 agent GET /.well-known/oauth-protected-resource" "$(req "$app_host" "$u/agent/.well-known/oauth-protected-resource")"
  expect "root-inserted metadata goes to UI"     "200 ui GET /.well-known/oauth-protected-resource/agent" "$(req "$app_host" "$u/.well-known/oauth-protected-resource/agent")"
  expect "token endpoint"                        "200 agent POST /oauth/token"      "$(req "$app_host" -X POST "$u/agent/oauth/token")"
  expect "authorize keeps query"                 "200 agent GET /oauth/authorize?x=1" "$(req "$app_host" "$u/agent/oauth/authorize?x=1")"
  expect "login page"                            "200 ui GET /auth/oauth-login"     "$(req "$app_host" "$u/auth/oauth-login")"
  expect "UI health probe path is public"        "200 ui GET /trader/api/health"    "$(req "$app_host" "$u/trader/api/health")"
  expect "UI health: POST reaches the UI"         "200 ui POST /trader/api/health"   "$(req "$app_host" -X POST "$u/trader/api/health")"
  expect "UI health: sibling API paths reach the UI" "200 ui GET /trader/api/other"   "$(req "$app_host" "$u/trader/api/other")"
  expect "static assets"                         "200 ui GET /_next/static/a.js"    "$(req "$app_host" "$u/_next/static/a.js")"
  expect "UI root is public"                     "200 ui GET /"                     "$(req "$app_host" "$u/")"
  expect "arbitrary path reaches the UI"         "200 ui GET /anything-else"        "$(req "$app_host" "$u/anything-else")"
  expect "unauthenticated tool list is private"  "404"                              "$(req "$app_host" "$u/agent/api/tools")"
  expect "login page for UI is public"           "200 ui GET /auth/login"           "$(req "$app_host" "$u/auth/login")"
  expect "GET on login API reaches the UI"       "200 ui GET /api/auth/login"       "$(req "$app_host" "$u/api/auth/login")"
  expect "agent prefix lookalike reaches the UI, not the agent" "200 ui GET /agentx"    "$(req "$app_host" "$u/agentx")"
  expect "other agent paths are 404"             "404"                              "$(req "$app_host" "$u/agent/anything")"
  codes=""
  for _ in 1 2 3 4 5 6; do codes+="$(req "$app_host" -X POST -d '{}' "$u/api/auth/login" | cut -c1-3) "; done
  expect "login rate limit (5/min) triggers 429" "200 200 200 200 200 429" "$codes"

  expect "login body over cap"                   "413"                              "$(req2 "$app_host" -X POST --data-binary "@$work/big" "$u/api/auth/login")"
  codes=""
  for _ in 1 2 3; do codes+="$(req "$app_host" --interface 127.0.0.8 -X POST -d '{}' "$u/api/auth/login" | cut -c1-3) "; done
  for _ in 1 2 3; do codes+="$(req "$app_host" --interface 127.0.0.8 -X POST -d '{}' "$u/accounts/api/sso/confirm" | cut -c1-3) "; done
  expect "Link confirm shares the login zone (prod)" "200 200 200 200 200 429"    "$codes"
  for _ in 1 2 3 4 5; do req "$app_host" --interface 127.0.0.10 "$u/accounts/api/sso/confirm" >/dev/null; done
  expect "GET on the confirm path is outside the login zone" "200 ui GET /accounts/api/sso/confirm" \
    "$(req "$app_host" --interface 127.0.0.10 "$u/accounts/api/sso/confirm")"
fi

expect "headscale proxied"                     "200 headscale GET /health"        "$(req "$hs_host" "https://$hs_host/health")"
expect "headscale API blocked publicly"        "000"                              "$(req "$hs_host" "https://$hs_host/api/v1/node")"

# A tenant MCP route (ok-mcp): public /mcp only on its own name; its ingest name is tailnet-only.
w="https://$mcp_host"
expect "tenant MCP endpoint"                 "200 mcp POST /mcp"               "$(req "$mcp_host" -X POST -d '{}' "$w/mcp")"
expect "tenant MCP root is 404"              "404"                              "$(req "$mcp_host" "$w/")"
expect "tenant MCP /hooks is 404"            "404"                              "$(req "$mcp_host" -X POST -d '{}' "$w/hooks")"
expect "tenant MCP /healthz is 404"          "404"                              "$(req "$mcp_host" "$w/healthz")"
expect "tenant MCP from the tailnet"         "200 mcp POST /mcp"               "$(req "$mcp_host" --interface "$tailnet_ip" -X POST -d '{}' "$w/mcp")"
expect "tenant MCP prefix lookalike /mcpx"   "404"                              "$(req "$mcp_host" -X POST -d '{}' "$w/mcpx")"
expect "tenant MCP sub-path /mcp/x"          "404"                              "$(req "$mcp_host" -X POST -d '{}' "$w/mcp/x")"
expect "tenant MCP protected resource metadata" "200 mcp GET /.well-known/oauth-protected-resource/mcp" "$(req "$mcp_host" "$w/.well-known/oauth-protected-resource/mcp")"
expect "tenant MCP metadata lookalike is 404" "404"                             "$(req "$mcp_host" "$w/.well-known/oauth-protected-resource/mcpx")"
expect "tenant MCP metadata sub-path is 404" "404"                              "$(req "$mcp_host" "$w/.well-known/oauth-protected-resource/mcp/x")"
expect "tenant MCP root metadata is 404"     "404"                              "$(req "$mcp_host" "$w/.well-known/oauth-protected-resource")"
expect "tenant MCP serves no AS metadata"    "404"                              "$(req "$mcp_host" "$w/.well-known/oauth-authorization-server")"

# The portal: one upstream, Host and Cookie passed through; per-IP zones on the password and back-channel paths.
a="https://$auth_host"
mixed_auth="A${auth_host#a}"
expect "portal health"                         "200 authelia GET /api/health"     "$(req "$auth_host" "$a/api/health")"
expect "portal discovery"                      "200 authelia GET /.well-known/openid-configuration" "$(req "$auth_host" "$a/.well-known/openid-configuration")"
expect "portal gets Host unchanged and the client as the only X-Forwarded-For" \
  "200 authelia GET /echo-headers xfp=[https] xfh=[$auth_host] xff=[127.0.0.1] host=[$auth_host]" \
  "$(req "$auth_host" -H 'X-Forwarded-For: 1.2.3.4' "$a/echo-headers")"
expect "portal gets a mixed-case Host as sent" "200 authelia GET /echo-headers xfp=[https] xfh=[$mixed_auth] xff=[127.0.0.1] host=[$mixed_auth]" \
  "$(req "$mixed_auth" "https://$mixed_auth/echo-headers")"
expect "authelia_session reaches the portal"   "200 authelia cookie=[a=1; authelia_session=SECRET]" \
  "$(ck "$auth_host" -H 'Cookie: a=1; authelia_session=SECRET' "$a/echo-headers")"
expect "staging VM reaches the portal"         "200 authelia GET /api/health"     "$(req "$auth_host" --interface "$staging_vm_ip" "$a/api/health")"
codes=""
for _ in $(seq 1 11); do codes+="$(req "$auth_host" -X POST -d '{}' "$a/api/firstfactor" | cut -c1-3) "; done
expect "portal login limit (10/min) triggers 429" "200 200 200 200 200 200 200 200 200 200 429" "$codes"
expect "portal health is outside the login zone" "200 authelia GET /api/health"   "$(req "$auth_host" "$a/api/health")"
codes=""
for _ in $(seq 1 11); do codes+="$(req "$auth_host" -X POST -d '{}' "$a/api/oidc/token" | cut -c1-3) "; done
expect "portal token endpoint is outside the login zone" "200 200 200 200 200 200 200 200 200 200 200" "$codes"
n=20
for path in /api/firstfactor/reauthenticate /api/secondfactor/totp /api/reset-password /api/reset-password/identity/start \
  /api/user/session/elevation /api/user/session/elevation/abc; do
  n=$((n + 1))
  for _ in $(seq 1 10); do req "$auth_host" --interface "127.0.0.$n" -X POST -d '{}' "$a/api/firstfactor" >/dev/null; done
  expect "portal POST $path shares the login zone" "429" "$(req "$auth_host" --interface "127.0.0.$n" -X POST -d '{}' "$a$path")"
done

# authelia_session is scoped to the whole public zone: no app upstream may receive it, wherever it sits in the header.
targets=("mcp|$mcp_host|$w/mcp|POST" "ok-ui|$ok_host|https://$ok_host/echo-headers|GET")
if ((home)); then targets+=("ui|$app_host|$u/echo-headers|GET" "agent|$app_host|$u/agent|POST"); fi
for target in "${targets[@]}"; do
  IFS='|' read -r up host url method <<<"$target"
  for c in "authelia_session=SECRET|" "authelia_session=SECRET; a=1; b=2|a=1; b=2" "a=1; authelia_session=SECRET; b=2|a=1; b=2" \
    "a=1; b=2; authelia_session=SECRET|a=1; b=2" "authelia_session=DECOY; authelia_session=SECRET; a=1|a=1" \
    "xauthelia_session=keep; authelia_session=SECRET; authelia_session_x=keep|xauthelia_session=keep; authelia_session_x=keep"; do
    expect "$up drops authelia_session from '${c%%|*}'" "200 $up cookie=[${c#*|}]" \
      "$(ck "$host" -X "$method" -H 'X-Echo-Headers: 1' -H "Cookie: ${c%%|*}" "$url")"
  done
  expect "$up drops authelia_session from a second HTTP/2 cookie field" "200 $up cookie=[a=1; b=2]" \
    "$(ck "$host" --http2 -X "$method" -H 'X-Echo-Headers: 1' -H 'Cookie: a=1' -H 'Cookie: authelia_session=SECRET; b=2' "$url")"
  expect "$up drops authelia_session from a first HTTP/2 cookie field" "200 $up cookie=[a=1; b=2]" \
    "$(ck "$host" --http2 -X "$method" -H 'X-Echo-Headers: 1' -H 'Cookie: authelia_session=SECRET' -H 'Cookie: a=1; b=2' "$url")"
  expect "$up drops a decoy and authelia_session across HTTP/2 cookie fields" "200 $up cookie=[b=2]" \
    "$(ck "$host" --http2 -X "$method" -H 'X-Echo-Headers: 1' -H 'Cookie: authelia_session=DECOY' -H 'Cookie: authelia_session=SECRET; b=2' "$url")"
done

# A tenant's public UI (ok): its own login zones on its declared paths; the API behind it is never published.
# Loopback sources 127.0.0.11-.19 are this section's.
c="https://$ok_host"
expect "public tenant UI"                      "200 ok-ui GET /login"             "$(req "$ok_host" "$c/login")"
expect "tenant API health goes through the UI" "200 ok-ui GET /healthz/api"       "$(req "$ok_host" "$c/healthz/api")"
expect "public tenant UI from the tailnet"     "200 ok-ui GET /login"             "$(req "$ok_host" --interface "$tailnet_ip" "$c/login")"
expect "staging VM denied on the public tenant UI" "000"                          "$(req "$ok_host" --interface "$staging_vm_ip" "$c/login")"
expect "public tenant UI gets Caddy's X-Forwarded-*, not the client's" \
  "200 ok-ui GET /echo-headers xfp=[https] xfh=[$ok_host] xff=[127.0.0.1]" \
  "$(req "$ok_host" -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Forwarded-Host: evil.example' -H 'X-Forwarded-Proto: http' "$c/echo-headers")"
expect "public tenant UI upstream keeps the query" "200 ok-ui GET /messages?recipient=canary@example.test" \
  "$(req "$ok_host" -H 'Referer: https://x/?recipient=canary@example.test' "$c/messages?recipient=canary@example.test")"
expect "public tenant name reaches only its UI" "200 ok-ui POST /v1/messages"     "$(req "$ok_host" -X POST -d '{}' "$c/v1/messages")"
codes=""
for _ in 1 2 3 4 5 6; do codes+="$(req "$ok_host" --interface 127.0.0.17 -X POST -d 'password=x' "$c/login" | cut -c1-3) "; done
expect "tenant login limit (5/min) 429"        "200 200 200 200 200 429"          "$codes"
codes=""
for p in /login /account /login /account /login /account; do
  codes+="$(req "$ok_host" --interface 127.0.0.11 -X POST -d 'password=x' "$c$p" | cut -c1-3) "
done
expect "the tenant's declared login paths share one zone" "200 200 200 200 200 429" "$codes"
for _ in 1 2 3 4 5; do req "$ok_host" --interface 127.0.0.19 "$c/account" >/dev/null; done
expect "GET on a login path is outside the login zone" "200 ok-ui GET /account"   "$(req "$ok_host" --interface 127.0.0.19 "$c/account")"
for _ in 1 2 3 4 5; do req "$ok_host" --interface 127.0.0.13 "$c/invite/x" >/dev/null; done
expect "GET on a token path is outside the login zone" "200 ok-ui GET /invite/x"  "$(req "$ok_host" --interface 127.0.0.13 "$c/invite/x")"
codes=""
for p in /auth/confirm /auth/sso /auth/link /logout /accounts /auth/confirm; do
  codes+="$(req "$ok_host" --interface 127.0.0.14 -X POST -d 'choice=confirm' "$c$p" | cut -c1-3) "
done
expect "the tenant's other POSTs are outside the login zone" "200 200 200 200 200 200" "$codes"
expect "the tenant's login zone is independent of the app site's" "200 ok-ui POST /login" \
  "$(req "$ok_host" --interface 127.0.0.8 -X POST -d 'password=x' "$c/login")"
expect "unknown private-zone host is 404 on the tailnet" "404"                    "$(req "nope.${files_host#*.}" --interface "$tailnet_ip" "https://nope.${files_host#*.}/")"
expect "unknown private-zone host aborts publicly" "000"                          "$(req "nope.${files_host#*.}" "https://nope.${files_host#*.}/")"
# lldap's web UI: a tailnet-only *.private name; LDAP itself is never behind Caddy.
ll="https://$llpriv_host"
expect "lldap UI aborts publicly"              "000"                              "$(req "$llpriv_host" "$ll/health")"
expect "lldap UI from the tailnet"             "200 lldap GET /health"            "$(req "$llpriv_host" --interface "$tailnet_ip" "$ll/health")"
expect "staging VM denied on the lldap UI"     "000"                              "$(req "$llpriv_host" --interface "$staging_vm_ip" "$ll/health")"
# The *.private redaction cases use the lldap UI, which stays private.
expect "private zone upstream keeps the query" "200 lldap GET /messages?recipient=canary@example.test" \
  "$(req "$llpriv_host" --interface "$tailnet_ip" -H 'Referer: https://x/?recipient=canary@example.test' "$ll/messages?recipient=canary@example.test")"
# A tenant's private API (ok-files): its own body cap, the same isolation, its own upstream.
e="https://$files_host"
expect "private tenant API aborts publicly"       "000"                              "$(req "$files_host" -X POST -d '{}' "$e/v1/messages")"
expect "private tenant API from the tailnet"      "200 files-api POST /v1/messages" "$(req "$files_host" --interface "$tailnet_ip" -X POST -d '{}' "$e/v1/messages")"
expect "private tenant API body at exactly 262144 bytes" "200 files-api POST /v1/messages" "$(req "$files_host" --interface "$tailnet_ip" -X POST --data-binary "@$work/at_cap_ingest" "$e/v1/messages")"
expect "private tenant API body over 262144 bytes" "413"                             "$(req "$files_host" --interface "$tailnet_ip" -X POST --data-binary "@$work/big_ingest" "$e/v1/messages")"
expect "staging VM denied on the private tenant API" "000"                           "$(req "$files_host" --interface "$staging_vm_ip" -X POST -d '{}' "$e/v1/messages")"
expect "private tenant API name reaches only the API" "200 files-api GET /login"  "$(req "$files_host" --interface "$tailnet_ip" "$e/login")"
# The status page under *.private.
t="https://$stpriv_host"
expect "private status page aborts publicly"   "000"                              "$(req "$stpriv_host" "$t/")"
expect "private status page from the tailnet"  "200 gatus GET /"                  "$(req "$stpriv_host" --interface "$tailnet_ip" "$t/")"
expect "private status takes a heartbeat push" "200 gatus POST /api/v1/endpoints/home_x/external?success=true" "$(req "$stpriv_host" --interface "$tailnet_ip" -X POST "$t/api/v1/endpoints/home_x/external?success=true")"
expect "staging VM denied on the private status page" "000"                       "$(req "$stpriv_host" --interface "$staging_vm_ip" "$t/")"
# ntfy under *.private. ntfy accepts credentials in ?auth=, which the zone's logger must drop.
n="https://$ntpriv_host"
expect "private ntfy aborts publicly"          "000"                              "$(req "$ntpriv_host" "$n/v1/health")"
expect "private ntfy from the tailnet"         "200 ntfy GET /v1/health"          "$(req "$ntpriv_host" --interface "$tailnet_ip" "$n/v1/health")"
expect "private ntfy keeps the query upstream" "200 ntfy GET /example-alerts/json?poll=1&auth=canarycredential" "$(req "$ntpriv_host" --interface "$tailnet_ip" "$n/example-alerts/json?poll=1&auth=canarycredential")"
expect "staging VM denied on the private ntfy" "000"                              "$(req "$ntpriv_host" --interface "$staging_vm_ip" "$n/v1/health")"
# Beszel hub: the UI under *.public (agent endpoint and PocketBase admin hidden); only the agent endpoint under *.private.
b="https://$mon_pub_host"
expect "monitor public UI"                     "200 beszel GET /"                 "$(req "$mon_pub_host" "$b/")"
expect "monitor public API reaches the hub"    "200 beszel GET /api/collections/users/auth-methods" "$(req "$mon_pub_host" "$b/api/collections/users/auth-methods")"
expect "monitor public agent endpoint is 404"  "404"                              "$(req "$mon_pub_host" "$b/api/beszel/agent-connect")"
expect "monitor public strips the portal session cookie" "200 beszel cookie=[a=1]" \
  "$(ck "$mon_pub_host" -H 'X-Echo-Headers: 1' -H 'Cookie: authelia_session=secret; a=1' "$b/")"
expect "monitor public superuser id login is 404" "404"                         "$(req "$mon_pub_host" -X POST -d '{}' "$b/api/collections/pbc_3142635823/auth-with-password")"
expect "monitor public superuser id auth-methods is 404" "404"                   "$(req "$mon_pub_host" "$b/api/collections/pbc_3142635823/auth-methods")"
expect "monitor public superuser id, mixed case, is 404" "404"                   "$(req "$mon_pub_host" -X POST -d '{}' "$b/api/collections/PBC_3142635823/Auth-With-Password")"
expect "monitor public superuser id bare is 404" "404"                           "$(req "$mon_pub_host" "$b/api/collections/pbc_3142635823")"
expect "monitor public create-user is 404"     "404"                              "$(req "$mon_pub_host" -X POST -d '{}' "$b/api/beszel/create-user")"
expect "monitor public admin UI /_/ is 404"    "404"                              "$(req "$mon_pub_host" "$b/_/")"
expect "monitor public admin UI /_/x is 404"   "404"                              "$(req "$mon_pub_host" "$b/_/x")"
expect "monitor public superuser auth is 404"  "404"                              "$(req "$mon_pub_host" -X POST -d '{}' "$b/api/collections/_superusers/auth-with-password")"
expect "monitor public superuser collection bare is 404" "404"                   "$(req "$mon_pub_host" "$b/api/collections/_superusers")"
bp="https://$mon_priv_host"
expect "monitor private agent endpoint from the tailnet" "200 beszel GET /api/beszel/agent-connect" "$(req "$mon_priv_host" --interface "$tailnet_ip" "$bp/api/beszel/agent-connect")"
expect "monitor private agent endpoint from the staging VM" "200 beszel GET /api/beszel/agent-connect" "$(req "$mon_priv_host" --interface "$staging_vm_ip" "$bp/api/beszel/agent-connect")"
expect "monitor private root is 404"           "404"                              "$(req "$mon_priv_host" --interface "$tailnet_ip" "$bp/")"
expect "monitor private UI path is 404"        "404"                              "$(req "$mon_priv_host" --interface "$tailnet_ip" "$bp/api/collections/users/auth-methods")"
expect "monitor private agent endpoint aborts publicly" "000"                     "$(req "$mon_priv_host" "$bp/api/beszel/agent-connect")"
expect "staging VM still denied on another private name" "000"                    "$(req "$stpriv_host" --interface "$staging_vm_ip" "$t/")"
# Caddy matches hosts case-insensitively but picks a per-host logger by exact name: the whole zone must redact.
mixed="L${llpriv_host#l}"
expect "private zone, mixed-case host"        "200 lldap GET /messages?recipient=canary@example.test" \
  "$(req "$mixed" --interface "$tailnet_ip" -H 'Referer: https://x/?recipient=canary@example.test' "https://$mixed/messages?recipient=canary@example.test")"
mixed_ok="O${ok_host#o}"
expect "public tenant UI, mixed-case host"    "200 ok-ui GET /messages?recipient=canary@example.test" \
  "$(req "$mixed_ok" -H 'Referer: https://x/?recipient=canary@example.test' "https://$mixed_ok/messages?recipient=canary@example.test")"

# An unknown name in the public zone: the staging app's zone on the home example, the tenant's elsewhere.
zone_host="${staging_host:-$ok_host}"
expect "unknown public-zone host is 404"       "404"                              "$(req "nope.${zone_host#*.}" "https://nope.${zone_host#*.}/")"
expect "unknown public-zone host is 404 from the tailnet" "404"                   "$(req "nope.${zone_host#*.}" --interface "$tailnet_ip" "https://nope.${zone_host#*.}/")"

if ((home)); then
  # Staging app: under the *.public wildcard, one view for every client. Mock upstreams are shared, so only routing and limits are asserted.
  sreq() { req "$staging_host" "$@"; } # <curl args...>
  s="https://$staging_host"
  expect "staging public UI"                     "200 ui GET /trader"               "$(sreq "$s/trader")"
  expect "staging public UI root"                "200 ui GET /"                     "$(sreq "$s/")"
  expect "staging public tool catalog is private" "404"                             "$(sreq "$s/agent/api/tools")"
  expect "staging public other agent paths 404"  "404"                              "$(sreq "$s/agent/anything")"
  expect "staging OAuth callback"                 "200 agent GET /oauth/callback"   "$(sreq "$s/agent/oauth/callback")"
  expect "staging login page"                     "200 ui GET /auth/oauth-login"    "$(sreq "$s/auth/oauth-login")"
  expect "staging UI health probe path"           "200 ui GET /trader/api/health"   "$(sreq "$s/trader/api/health")"
  expect "staging MCP endpoint"                  "200 agent POST /"                 "$(sreq -X POST "$s/agent")"
  expect "staging root-inserted metadata"        "200 ui GET /.well-known/oauth-protected-resource/agent" "$(sreq "$s/.well-known/oauth-protected-resource/agent")"
  expect "staging token endpoint"                "200 agent POST /oauth/token"      "$(sreq -X POST "$s/agent/oauth/token")"
  expect "staging UI from the tailnet"           "200 ui GET /trader"               "$(sreq --interface "$tailnet_ip" "$s/trader")"
  expect "staging tool catalog is private from the tailnet too" "404"               "$(sreq --interface "$tailnet_ip" "$s/agent/api/tools")"
  codes=""
  for _ in 1 2 3 4 5 6; do codes+="$(sreq --interface "$tailnet_ip" -X POST -d '{}' "$s/api/auth/login" | cut -c1-3) "; done
  expect "staging login limit applies to tailnet clients" "200 200 200 200 200 429" "$codes"
  codes=""
  for _ in 1 2 3 4 5 6; do codes+="$(sreq --interface 127.0.0.4 -X POST -d '{}' "$s/api/auth/login" | cut -c1-3) "; done
  expect "staging login rate limit (5/min) 429"  "200 200 200 200 200 429"          "$codes"
  codes=""
  for _ in 1 2 3 4 5 6; do codes+="$(req "$app_host" --interface 127.0.0.7 -X POST -d '{}' "$u/api/auth/login" | cut -c1-3) "; done
  expect "prod login limit trips for a fresh client" "200 200 200 200 200 429" "$codes"
  expect "staging login limit is independent of prod" "200 ui POST /api/auth/login" "$(sreq --interface 127.0.0.7 -X POST -d '{}' "$s/api/auth/login")"
  expect "staging login body over cap"           "413"                              "$(sreq --interface 127.0.0.5 -X POST --data-binary "@$work/big" "$s/api/auth/login")"
  codes=""
  for _ in 1 2 3 4 5 6; do codes+="$(sreq --interface 127.0.0.9 -X POST -d '{}' "$s/accounts/api/sso/confirm" | cut -c1-3) "; done
  expect "staging Link confirm limit (5/min) 429" "200 200 200 200 200 429"       "$codes"
  expect "staging confirm limit is independent of prod" "200 ui POST /accounts/api/sso/confirm" \
    "$(sreq --interface 127.0.0.8 -X POST -d '{}' "$s/accounts/api/sso/confirm")"

  expect "tailnet sees full UI"                  "200 ui GET /trader"               "$(req "$app_host" --interface "$tailnet_ip" "$u/trader")"
  expect "prod tool catalog is private from the tailnet too" "404"                 "$(req "$app_host" --interface "$tailnet_ip" "$u/agent/api/tools")"
  codes=""
  for _ in 1 2 3 4 5 6; do codes+="$(req "$app_host" --interface "$tailnet_ip" -X POST -d '{}' "$u/api/auth/login" | cut -c1-3) "; done
  expect "prod login limit applies to tailnet clients" "200 200 200 200 200 429"    "$codes"
fi

# Isolation: tailnet grants are per port, so the staging VM may reach 443; Caddy keeps its address off every site but its own.
if ((home)); then
  expect "staging VM denied on its own app over the tailnet" "000"                  "$(sreq --interface "$staging_vm_ip" "$s/trader")"
  expect "staging VM denied on prod's site"      "000"                              "$(req "$app_host" --interface "$staging_vm_ip" "$u/trader")"
  expect "staging VM denied on prod's agent"     "000"                              "$(req "$app_host" --interface "$staging_vm_ip" "$u/agent/api/tools")"
fi
expect "staging VM denied on tenant MCP"     "000"                              "$(req "$mcp_host" --interface "$staging_vm_ip" -X POST -d '{}' "$w/mcp")"
expect "staging VM denied on tenant MCP metadata" "000"                     "$(req "$mcp_host" --interface "$staging_vm_ip" "$w/.well-known/oauth-protected-resource/mcp")"
expect "staging VM denied on headscale"        "000"                              "$(req "$hs_host" --interface "$staging_vm_ip" "https://$hs_host/health")"
# The ingest: one URL on 443 for every environment. The staging VM is admitted on this name only.
w2="https://$hooks_host"
expect "private ingest aborts publicly"        "000"                              "$(req "$hooks_host" -X POST -d '{}' "$w2/hooks")"
expect "private ingest from the tailnet"       "200 ingest POST /hooks/minted.x-1" "$(req "$hooks_host" --interface "$tailnet_ip" -X POST -d '{}' "$w2/hooks/minted.x-1")"
expect "private ingest body over 256 KiB"      "413"                              "$(req "$hooks_host" --interface "$tailnet_ip" -X POST --data-binary "@$work/big_ingest" "$w2/hooks")"
expect "private ingest body at exactly 256 KiB" "200 ingest POST /hooks"          "$(req "$hooks_host" --interface "$tailnet_ip" -X POST --data-binary "@$work/at_cap_ingest" "$w2/hooks")"
expect "staging VM reaches the private ingest on 443" "200 ingest POST /hooks"    "$(req "$hooks_host" --interface "$staging_vm_ip" -X POST -d '{}' "$w2/hooks")"
expect "staging VM body over 256 KiB on the private ingest" "413"                 "$(req "$hooks_host" --interface "$staging_vm_ip" -X POST --data-binary "@$work/big_ingest" "$w2/hooks")"
expect "staging VM still denied on an unknown private name" "000"                 "$(req "nope.${hooks_host#*.}" --interface "$staging_vm_ip" "https://nope.${hooks_host#*.}/")"
expect "private ingest keeps the query upstream" "200 ingest POST /hooks/n?token=canarytoken" "$(req "$hooks_host" --interface "$tailnet_ip" -X POST -d '{}' "$w2/hooks/n?token=canarytoken")"
if ((home)); then
  expect "other tailnet nodes still reach prod"  "200 ui GET /trader"               "$(req "$app_host" --interface "$tailnet_ip" "$u/trader")"
  expect "OAuth callback routed"                 "200 agent GET /oauth/callback"   "$(req "$app_host" "$u/agent/oauth/callback?code=SECRETCODE123&state=STATE456")"
  wait_for_line "\"host\":\"$app_host\",\"uri\":\"/agent/oauth/callback" access_logs || true
  if read_log '*.access.log'; then
    if ! grep -q "\"host\":\"$app_host\",\"uri\":\"/agent/oauth/callback" "$work/log"; then
      echo "FAIL  the OAuth callback request was not logged"; fail=1
    elif grep -qE 'SECRETCODE123|STATE456' "$work/log"; then
      echo "FAIL  access log leaks OAuth code/state"; fail=1
    else
      echo "PASS  access log redacts OAuth code/state"
    fi
  fi
fi
canary_hdr='Referer: https://x/?recipient=canary@example.test'
req "$llpriv_host" --interface "$tailnet_ip" -H "$canary_hdr" "$ll/reset?recipient=canary@example.test" >/dev/null
kill "$ll_pid"; wait "$ll_pid" 2>/dev/null || true
expect "private upstream down"                 "502" "$(req "$llpriv_host" --interface "$tailnet_ip" -H "$canary_hdr" "$ll/upstream-down?recipient=canary@example.test")"
wait_for_line "\"host\":\"$llpriv_host\",\"uri\":\"/upstream-down\"" access_logs || true
expect "private upstream down, mixed-case host" "502" "$(req "$mixed" --interface "$tailnet_ip" -H "$canary_hdr" "https://$mixed/upstream-down?recipient=canary@example.test")"
# Invite and reset tokens travel in the path: both *.public loggers keep only /invite/ and /reset/.
expect "tenant invite link"                    "200 ok-ui GET /invite/canaryinvitetoken" "$(req "$ok_host" "$c/invite/canaryinvitetoken")"
expect "tenant reset link"                     "200 ok-ui GET /reset/canaryresettoken?x=1" "$(req "$ok_host" "$c/reset/canaryresettoken?x=1")"
expect "tenant SSO callback"                   "200 ok-ui GET /auth/callback?code=canarycode&state=canarystate" \
  "$(req "$ok_host" "$c/auth/callback?code=canarycode&state=canarystate")"
kill "$ok_pid"; wait "$ok_pid" 2>/dev/null || true
expect "public tenant upstream down"           "502" "$(req "$ok_host" -H "$canary_hdr" "$c/upstream-down?recipient=canary@example.test")"
expect "public tenant upstream down, mixed-case host" "502" "$(req "$mixed_ok" -H "$canary_hdr" "https://$mixed_ok/upstream-down?recipient=canary@example.test")"
expect "public tenant upstream down on a token path" "502" "$(req "$ok_host" "$c/invite/canaryinvitedown")"
wait_for_line "\"host\":\"$ok_host\",\"uri\":\"/invite/" access_logs || true
wait_for_line "http.log.error.public_zone.*\"host\":\"$ok_host\",\"uri\":\"/invite/" docker logs caddy-routing-test || true
wait_for_line "\"host\":\"$mixed_ok\",\"uri\":\"/upstream-down" access_logs || true
wait_for_line "\"host\":\"$mixed\",\"uri\":\"/upstream-down" access_logs || true
wait_for_line 'http.log.error.private_zone.*"uri":"/upstream-down"' docker logs caddy-routing-test || true
# The portal's reset links carry a token in the query; the *.public logger drops it, Referer and Location for every host.
auth_canary='Referer: https://x/?token=canaryreferer'
expect "portal reset link"                     "200 authelia GET /reset-password/step2?token=canarytoken" \
  "$(req "$auth_host" -H "$auth_canary" "$a/reset-password/step2?token=canarytoken")"
expect "portal reset link, mixed-case host"    "200 authelia GET /reset-password/step2?token=canarytoken" \
  "$(req "$mixed_auth" -H "$auth_canary" "https://$mixed_auth/reset-password/step2?token=canarytoken")"
kill "$auth_pid"; wait "$auth_pid" 2>/dev/null || true
expect "portal upstream down"                  "502" "$(req "$auth_host" -H "$auth_canary" "$a/upstream-down?token=canarytoken")"
expect "portal upstream down, mixed-case host" "502" "$(req "$mixed_auth" -H "$auth_canary" "https://$mixed_auth/upstream-down?token=canarytoken")"
wait_for_line "\"host\":\"$mixed_auth\",\"uri\":\"/upstream-down" access_logs || true
wait_for_line 'http.log.error.public_zone.*"uri":"/upstream-down"' docker logs caddy-routing-test || true
if ! docker logs caddy-routing-test >"$work/caddy.stderr" 2>&1 || [[ ! -s "$work/caddy.stderr" ]]; then
  echo "FAIL  cannot read Caddy's stderr"; fail=1; : >"$work/caddy.stderr"
fi
# Queries carry recipient filters and tokens; log lines keep method, host, path and status only.
if read_log '*.access.log'; then
  if ! grep -q "\"host\":\"$llpriv_host\",\"uri\":\"/upstream-down\"" "$work/log"; then
    echo "FAIL  the private 502 request was not logged at all"; fail=1
  elif ! grep -q "\"host\":\"$mixed\",\"uri\":\"/messages" "$work/log" || ! grep -q "\"host\":\"$llpriv_host\",\"uri\":\"/messages" "$work/log"; then
    echo "FAIL  the private requests were not logged"; fail=1
  elif grep -q canary "$work/log"; then
    echo "FAIL  access log leaks a query, Referer or Location: $(grep -o '"[^"]*canary[^"]*"' "$work/log" | sort -u | tr '\n' ' ')"; fail=1
  else
    echo "PASS  *.private requests logged without query, Referer or Location (incl. reset and 502)"
  fi
fi
if read_log 'public.access.log'; then
  missing=""
  for want in "\"host\":\"$auth_host\",\"uri\":\"/reset-password/step2\"" "\"host\":\"$mixed_auth\",\"uri\":\"/reset-password/step2\"" \
    "\"host\":\"$auth_host\",\"uri\":\"/upstream-down\"" "\"host\":\"$mixed_auth\",\"uri\":\"/upstream-down\"" \
    "\"host\":\"$ok_host\",\"uri\":\"/messages\"" "\"host\":\"$mixed_ok\",\"uri\":\"/messages\"" \
    "\"host\":\"$ok_host\",\"uri\":\"/upstream-down\"" "\"host\":\"$mixed_ok\",\"uri\":\"/upstream-down\"" \
    "\"host\":\"$ok_host\",\"uri\":\"/invite/\"" "\"host\":\"$ok_host\",\"uri\":\"/reset/\"" \
    "\"host\":\"$ok_host\",\"uri\":\"/auth/callback\""; do
    grep -qF "$want" "$work/log" || missing+=" $want"
  done
  if [[ -n "$missing" ]]; then
    echo "FAIL  the portal's or the tenant UI's requests were not logged (token paths as /invite/ and /reset/):$missing"; fail=1
  elif grep -q canary "$work/log"; then
    echo "FAIL  public access log leaks a query, Referer or Location: $(grep -o '"[^"]*canary[^"]*"' "$work/log" | sort -u | tr '\n' ' ')"; fail=1
  else
    echo "PASS  *.public requests logged without query, Referer or Location (incl. mixed case and 502)"
  fi
fi
if grep -q canary "$work/caddy.stderr"; then
  echo "FAIL  Caddy's stderr leaks a query or Referer: $(grep -o '"logger":"[^"]*"' <(grep canary "$work/caddy.stderr") | sort -u | tr '\n' ' ')"; fail=1
else
  echo "PASS  Caddy's stderr carries no query or Referer from *.private or *.public"
fi
for want in 'http.log.error.private_zone.*"uri":"/upstream-down"' 'http.log.error.public_zone.*"uri":"/upstream-down"' "http.handlers.reverse_proxy.*\"host\":\"$llpriv_host\",\"uri\":\"/reset\"" \
  "http.log.error.public_zone.*\"host\":\"$ok_host\",\"uri\":\"/invite/\""; do
  if grep -qE "$want" "$work/caddy.stderr"; then echo "PASS  stderr has a query-less line: $want"; else echo "FAIL  stderr lacks: $want"; fail=1; fi
done
# Zone names are global in caddy-ratelimit: a second site with the same `limits` must still get its own counters.
files=(Caddyfile)
if ((home)); then
  python3 - "$EDGE_VARS_DIR/main.yml" >"$work/twin.json" <<'EOF'
import json, sys, yaml
sites = yaml.safe_load(open(sys.argv[1]))["edge_sites"]
twin = next(s for s in sites if s["kind"] == "app")
sites.append({**twin, "name": twin["name"] + "-twin", "hostname": "twin-" + twin["hostname"]})
print(json.dumps({"edge_sites": sites}))
EOF
  (cd "$repo_root" && ansible localhost -c local -m ansible.builtin.template \
    -a "src=roles/stack/templates/Caddyfile.j2 dest=$work/Caddyfile.twin" \
    -e caddy_test_mode=true -e caddy_test_bind=127.0.0.1 -e app_tailnet_host=127.0.0.1 -e staging_tailnet_host=127.0.0.1 -e "@$work/twin.json" \
    -e "@$work/model.json" >/dev/null)
  files+=(Caddyfile.twin)
fi
for f in "${files[@]}"; do
  zones="$(docker run --rm --network none -v "$work/$f:/etc/caddy/Caddyfile:ro" "$image" caddy adapt --config /etc/caddy/Caddyfile 2>/dev/null \
    | python3 -c 'import json, sys
def walk(o):
    if isinstance(o, dict):
        yield from o.get("rate_limits", {})
        for v in o.values(): yield from walk(v)
    elif isinstance(o, list):
        for v in o: yield from walk(v)
print(" ".join(walk(json.load(sys.stdin))))' || true)"
  dupes="$(tr ' ' '\n' <<<"$zones" | sed '/^$/d' | sort | uniq -d | paste -sd' ' -)"
  if [[ -z "$zones" ]]; then echo "FAIL  no rate-limit zones found in the adapted $f"; fail=1
  elif [[ -n "$dupes" ]]; then echo "FAIL  rate-limit zones shared across sites in $f: $dupes"; fail=1
  else echo "PASS  every rate-limit zone in $f is unique ($(wc -w <<<"$zones") zones)"; fi
done
if logs_written="$(docker exec caddy-routing-test sh -c 'ls /var/log/caddy/*.access.log')"; then
  echo "PASS  access logs written: $(echo "$logs_written" | xargs -n1 basename | tr '\n' ' ')"
else
  echo "FAIL  no access logs written"; fail=1
fi

exit "$fail"
