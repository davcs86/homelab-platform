#!/usr/bin/env python3
"""Run by the deploy on the edge once the Beszel hub is healthy: its OIDC provider and the owner's one identity link,
through PocketBase's superuser API on 127.0.0.1 (Beszel spec § Hub).

stdin, one JSON object: {"url", "superuser_email", "superuser_password", "provider": {"clientId", "clientSecret",
"authURL", "tokenURL", "userInfoURL", "displayName"}, "owner_email", "owner_sub"}; owner_sub may be null.
- The users collection's oauth2 is enabled with exactly one `oidc` provider (PKCE), PATCHed only when it differs. The
  hub never returns clientSecret, so the provider's `extra` holds its SHA-256: a rotated secret differs too.
- The settings trust X-Forwarded-For (rightmost entry), so the sign-in rate limit is per client behind Caddy, not one
  127.0.0.1 bucket for the internet and this script; Caddy (no trusted_proxies) writes that header with one entry.
- _externalAuths holds exactly {provider: oidc, providerId: owner_sub, recordRef: the owner's users record}; every other
  record is deleted (all of them when owner_sub is null, or when the owner record is not exactly one: then exit 1).
Prints `provider: unchanged|updated; proxy: unchanged|updated; links: kept|created, deleted N` only: deploy logs are
public, so never a sub, an email, a token or a secret. Exit 0 done, 3 owner_sub is null (provider still set, every link
deleted), 1 error. A rate-limited (429) superuser login is tried LOGIN_TRIES times in all.
"""
import hashlib
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PROVIDER_FIELDS = ("clientId", "clientSecret", "authURL", "tokenURL", "userInfoURL", "displayName")
SECRET_MARK = "deploySecretSha256"
PER_PAGE = 500
TRUSTED_PROXY = {"headers": ["X-Forwarded-For"], "useLeftmostIP": False}
LOGIN_TRIES, RETRY_CAP = 5, 20  # 4 waits of at most 20 s outlast the hub's 60 s sign-in window


class SetupError(Exception):
    """Exit 1. The message names a step or a key, never a value."""


class RateLimited(SetupError):
    def __init__(self, what, retry_after):
        super().__init__(f"{what} failed (HTTP 429)")
        self.retry_after = retry_after


def read_input(stream) -> dict:
    try:
        doc = json.loads(stream.read())
    except ValueError:
        raise SetupError("stdin is not a JSON object") from None
    if not isinstance(doc, dict):
        raise SetupError("stdin is not a JSON object")
    for k in ("url", "superuser_email", "superuser_password", "owner_email"):
        if not isinstance(doc.get(k), str) or not doc[k]:
            raise SetupError(f"stdin lacks {k}")
    provider = doc.get("provider")
    if not isinstance(provider, dict):
        raise SetupError("stdin lacks provider")
    for k in PROVIDER_FIELDS:
        if not isinstance(provider.get(k), str) or not provider[k]:
            raise SetupError(f"stdin's provider lacks {k}")
    sub = doc.get("owner_sub")
    if sub is not None and (not isinstance(sub, str) or not sub):
        raise SetupError("stdin's owner_sub is neither null nor a non-empty string")
    if any(c in doc["owner_email"] for c in '"\\'):
        raise SetupError("owner_email holds a quote or a backslash")
    return doc


def wanted_provider(p: dict) -> dict:
    """What a GET returns when the provider is set: clientSecret stands in `extra` as its digest."""
    digest = hashlib.sha256(p["clientSecret"].encode()).hexdigest()
    return {"name": "oidc", "clientId": p["clientId"], "authURL": p["authURL"], "tokenURL": p["tokenURL"],
            "userInfoURL": p["userInfoURL"], "displayName": p["displayName"], "pkce": True, "extra": {SECRET_MARK: digest}}


def provider_differs(oauth2: dict, want: dict) -> bool:
    providers = oauth2.get("providers") or []
    if oauth2.get("enabled") is not True or len(providers) != 1:
        return True
    have = providers[0]
    return any(have.get(k) != v for k, v in want.items())


class Hub:
    def __init__(self, url: str):
        self.url = url.rstrip("/")
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.token = None

    def call(self, method, path, what, payload=None, query=None):
        url = self.url + path + ("?" + urllib.parse.urlencode(query) if query else "")
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = self.token
        data = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=30) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise RateLimited(what, e.headers.get("Retry-After")) from None
            raise SetupError(f"{what} failed (HTTP {e.code})") from None
        except Exception as e:
            raise SetupError(f"{what} failed ({type(e).__name__})") from None
        try:
            return json.loads(body) if body else None
        except ValueError:
            raise SetupError(f"{what} returned no JSON") from None

    def login(self, email, password):
        for attempt in range(1, LOGIN_TRIES + 1):
            try:
                body = self.call("POST", "/api/collections/_superusers/auth-with-password", "superuser login",
                                 {"identity": email, "password": password})
                break
            except RateLimited as x:
                if attempt == LOGIN_TRIES:
                    raise
                try:
                    wait = min(max(float(x.retry_after), 0.0), RETRY_CAP)
                except (TypeError, ValueError):
                    wait = RETRY_CAP
                print(f"beszel_setup: superuser login rate-limited, retrying in {wait:g} s", file=sys.stderr)
                time.sleep(wait)
        if not isinstance(body, dict) or not body.get("token"):
            raise SetupError("superuser login returned no token")
        self.token = body["token"]

    def all_links(self) -> list:
        out, page = [], 1
        while True:
            body = self.call("GET", "/api/collections/_externalAuths/records", "listing _externalAuths",
                             query={"page": page, "perPage": PER_PAGE, "sort": "id"})
            out += body["items"]
            if page >= body["totalPages"]:
                return out
            page += 1


def setup(doc: dict) -> tuple:
    hub = Hub(doc["url"])
    hub.login(doc["superuser_email"], doc["superuser_password"])
    users = hub.call("GET", "/api/collections/users", "reading the users collection")
    want = wanted_provider(doc["provider"])
    updated = provider_differs(users.get("oauth2") or {}, want)
    if updated:
        provider = {**want, "clientSecret": doc["provider"]["clientSecret"]}
        hub.call("PATCH", "/api/collections/users", "setting the OIDC provider",
                 {"oauth2": {"enabled": True, "providers": [provider]}})
    settings = hub.call("GET", "/api/settings", "reading the settings")
    proxy_updated = settings.get("trustedProxy") != TRUSTED_PROXY
    if proxy_updated:
        hub.call("PATCH", "/api/settings", "setting the trusted proxy header", {"trustedProxy": TRUSTED_PROXY})
    found = hub.call("GET", "/api/collections/users/records", "finding the owner record",
                     query={"filter": f'email="{doc["owner_email"]}"', "perPage": 2})
    owners = [u for u in found["items"] if u.get("email") == doc["owner_email"]]
    owner_ok = len(owners) == 1 and found["totalItems"] == 1
    wanted_link = {"collectionRef": users["id"], "recordRef": owners[0]["id"] if owner_ok else None, "provider": "oidc",
                   "providerId": doc["owner_sub"]}
    links = hub.all_links()
    keep = next((x for x in links if owner_ok and doc["owner_sub"] is not None
                 and all(x.get(k) == v for k, v in wanted_link.items())), None)
    deleted = 0
    for x in links:  # first: the unique (collectionRef, recordRef, provider) index refuses a second owner link
        if x is not keep:
            hub.call("DELETE", f"/api/collections/_externalAuths/records/{urllib.parse.quote(x['id'], safe='')}",
                     "deleting an identity link")
            deleted += 1
    if not owner_ok:
        raise SetupError(f"the owner's users record matched {found['totalItems']} records, not one "
                         f"(identity links deleted: {deleted})")
    linked = None
    if doc["owner_sub"] is not None:
        linked = "kept" if keep else "created"
        if not keep:
            hub.call("POST", "/api/collections/_externalAuths/records", "creating the owner's identity link", wanted_link)
    links_out = ", ".join(([linked] if linked else []) + [f"deleted {deleted}"])
    word = {True: "updated", False: "unchanged"}
    return f"provider: {word[updated]}; proxy: {word[proxy_updated]}; links: {links_out}", doc["owner_sub"] is None


def main() -> int:
    try:
        line, no_sub = setup(read_input(sys.stdin))
    except SetupError as x:
        print(f"beszel_setup: error: {x}", file=sys.stderr)
        return 1
    except Exception as x:  # its message could hold a value: name the type only
        print(f"beszel_setup: error: {type(x).__name__}", file=sys.stderr)
        return 1
    print(line)
    return 3 if no_sub else 0


if __name__ == "__main__":
    sys.exit(main())
