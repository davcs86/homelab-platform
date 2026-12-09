#!/usr/bin/env python3
"""scripts/check-instance.sh's Python steps, on the instance PLATFORM_INSTANCE_DIR names. Each compares the instance with
itself or with the code, never with a literal value, and prints key names and counts, never a secret value.

  check_instance.py rules <suite> <id>...  the suite's selected tests on this instance: exit 0 all ran and passed, 3 some
                                           were skipped (the reasons printed), 1 a failure or no test ran
  check_instance.py fakes <out.json>       {"edge_secrets": ..., "tenant_secrets": ...}: a fake value of a usable shape for
                                           every key the instance's SOPS files hold (key names are plaintext), laid out as
                                           roles/secrets_load loads them
  check_instance.py secrets <key>          decrypts the instance's SOPS files in memory with the age or ssh key file
                                           given and checks every tenant's secrets against its manifest; exit 1 naming
                                           keys and problems
  check_instance.py tenants                the instance's tenant names, one per line
  check_instance.py start-images <dir> [--skip <tenant>]...
                                           starts each tenant's pinned images on its rendered compose file with fake
                                           secrets, waits for health (WAIT_SECONDS) and SETTLE_SECONDS more, fails a
                                           service that is not running or has restarted, then removes the project; exit 1
                                           naming the tenant
  check_instance.py callers [<dir>]        the caller workflows in <dir> (default: the instance's .github/workflows) all
                                           name one platform commit; exit 1 naming the files
                                           and the commits, 3 when the directory holds no caller
  check_instance.py nodes                  each node's SOPS rules (its key and the owner's; its heartbeat file also
                                           production's), the rule and recipients of every file under secrets/nodes/<x>/
                                           (the node rule's but for the heartbeat file), and its two policy tags; exit 1
                                           naming the rule, file or tag"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hujson2json  # noqa: E402
import init_secrets  # noqa: E402
import instance  # noqa: E402
import tenant_model  # noqa: E402
from child_env import child_env, isolate  # noqa: E402

isolate()  # in-process production code starts its children under the allow-list

ROOT = Path(__file__).resolve().parent.parent
SETTLE_SECONDS = 10  # after the wait: a service without a healthcheck that exits has restarted by then
WAIT_SECONDS = 120  # for every service that declares a healthcheck to leave `starting`


def model():
    v = tenant_model.load_vars(*instance.edge_vars_files())
    return v, tenant_model.build(v, instance.instance_dir())


def file_keys():
    core = {k: v for f in instance.secret_files() for k, v in (yaml.safe_load(f.read_text()) or {}).items() if k != "sops"}
    files = {n: {k: v for k, v in (yaml.safe_load(f.read_text()) or {}).items() if k != "sops"} for n, f in instance.tenant_secret_files().items()}
    return tenant_model.flatten_files(model()[1], core, files)


def fake_value(key, held, m):
    """A value the instance's checks accept for this key's role, derived from the code's generators."""
    if key.endswith("_pbkdf2"):
        return init_secrets.pbkdf2_sha512_digest("fake-" + key)
    if key in init_secrets.GENERATED:
        return init_secrets.GENERATED[key]()
    if isinstance(held, dict):  # an owner map: keep its shape, fake each leaf
        return {k: fake_value(f"{key}.{k}", v, m) for k, v in held.items()}
    if isinstance(held, list):
        return [fake_value(f"{key}[{i}]", v, m) for i, v in enumerate(held)]
    if "." in key and key.rsplit(".", 1)[-1] in ("default_sender",) or "senders[" in key:
        return "Fake <fake@example.com>"
    return "fake-" + key.replace(".", "-").replace("[", "-").replace("]", "") + "-" + "x" * 32


def outcome(rc, out):
    """PASS, SKIP or FAIL of a unittest run, with what to print: a run with a skipped test is never PASS, nor one that
    ran no test."""
    ran = re.search(r"^Ran (\d+) tests?", out, re.M)
    if rc or not ran or ran[1] == "0":
        return "FAIL", out[-4000:]
    skips = [m[1] for m in re.findall(r" \.\.\. skipped (['\"])(.*)\1$", out, re.M)]
    if skips or "skipped=" in out:
        return "SKIP", f"{len(skips)} of {ran[1]} skipped: " + "; ".join(sorted(set(skips)))
    return "PASS", f"{ran[1]} test{'' if ran[1] == '1' else 's'}"


def rules(suite, *ids):
    """A suite's literal-free checks on this instance; exit 0 PASS, 3 SKIP, 1 FAIL."""
    env = child_env({"PLATFORM_INSTANCE_DIR": str(instance.instance_dir()), "EDGE_CHECK_INSTANCE": "1"})
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / suite), "-v", *ids], capture_output=True, text=True, env=env,
                       timeout=1800, cwd=ROOT)
    status, said = outcome(r.returncode, r.stdout + r.stderr)
    print(said)
    sys.exit({"PASS": 0, "SKIP": 3}.get(status, 1))


def fakes(out):
    v, m = model()
    held = file_keys()
    s = {k: fake_value(k, val, m) for k, val in held.items()}
    for base, name in init_secrets.TENANT_TLS_SETS.items():
        if any(k in held for k in init_secrets.tenant_tls_keys(base)):
            s |= init_secrets.tls_set_pki(base, name)
    if "authelia_oidc_jwks_key" in held:
        s["authelia_oidc_jwks_key"] = init_secrets.rsa_private_key_pem()
    # Laid out as roles/secrets_load loads them: a tenant's keys only in tenant_secrets, under their names there.
    owned = {flat: (t["name"], n) for t in m["tenants"] for flat, n in tenant_model.owned_keys(t).items()}
    tenants: dict = {}
    for flat, (t, n) in owned.items():
        if flat in s:
            tenants.setdefault(t, {})[n] = s.pop(flat)
    Path(out).unlink(missing_ok=True)
    with os.fdopen(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump({"edge_secrets": s, "tenant_secrets": tenants}, f)
    print(f"fake secrets: {len(s)} core keys and {sum(map(len, tenants.values()))} in {len(tenants)} tenant files")


def decrypted(f, env):
    r = subprocess.run(["sops", "decrypt", "--output-type", "yaml", str(f)], capture_output=True, env=env)
    if r.returncode:
        sys.exit(f"{f.name}: sops could not decrypt it with the given key")
    return yaml.safe_load(r.stdout) or {}


def secrets(key):
    v, m = model()
    age = "AGE-SECRET-KEY-1" in Path(key).read_text(errors="replace")[:4096]
    env = child_env({"SOPS_AGE_KEY_FILE" if age else "SOPS_AGE_SSH_PRIVATE_KEY_FILE": str(Path(key).resolve())})
    core = {k: v for f in instance.secret_files() for k, v in decrypted(f, env).items()}
    real = tenant_model.flatten_files(m, core, {n: decrypted(f, env) for n, f in instance.tenant_secret_files().items()})
    failing = [(t["name"], named(t, tenant_model.secret_problems(t, real, v))) for t in m["tenants"]]
    failing = [(name, keys) for name, keys in failing if keys]
    for name, keys in failing:
        print(f"{name}: a problem with {', '.join(keys)}")
    print(f"secrets: decrypted in memory; {len(m['tenants'])} tenants checked; {len(failing)} with problems")
    sys.exit(1 if failing else 0)


def named(tenant, problems):
    """The tenant's secret keys and settings a list of problems names, taken from the model: a problem's own text is
    derived from secret values, so it is never printed."""
    names = [*tenant["secret_keys"].values(), *(f"setting {s}" for s in tenant["settings"])]
    found = [n for n in names if any(n in p for p in problems)]
    return found or (["a key the model does not name"] if problems else [])


def install_secret_file(dst, content, uid, mode):
    """dst owned by uid with mode, copied from an owner-only staged file: through sudo -n unless this process is root."""
    staged = dst.with_name(f".{dst.name}.staged")
    with os.fdopen(os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(content)
    try:
        cmd = ["install", "-o", str(uid), "-g", str(uid), "-m", mode, str(staged), str(dst)]
        subprocess.run(cmd if os.geteuid() == 0 else ["sudo", "-n", *cmd], check=True, capture_output=True, env=child_env())
    finally:
        staged.unlink()


def start(compose):
    """Problems of starting a compose project, as `service: status, N restarts[, health]` lines; [] when it started.
    Never `up --wait`: Compose versions differ on a project in which no service has a healthcheck."""
    up = subprocess.run([*compose, "up", "-d"], capture_output=True, text=True, env=child_env(), timeout=600)
    if up.returncode:
        return [f"up: {up.stderr[-1500:]}"]
    deadline = time.monotonic() + WAIT_SECONDS
    while any(c["State"].get("Health", {}).get("Status") == "starting" for c in containers(compose)):
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    time.sleep(SETTLE_SECONDS)
    problems = []
    for c in containers(compose):
        state, restarts = c["State"], c["RestartCount"]
        health = state.get("Health", {}).get("Status", "healthy")  # a service without a healthcheck has no Health
        if state["Status"] != "running" or restarts or health != "healthy":
            name = c["Config"]["Labels"].get("com.docker.compose.service", c["Name"])
            problems.append(f"{name}: {state['Status']}, {restarts} restart{'' if restarts == 1 else 's'}"
                            + ("" if health == "healthy" else f", {health}"))
    return problems


def containers(compose):
    ids = subprocess.run([*compose, "ps", "-aq"], capture_output=True, text=True, check=True, env=child_env(), timeout=60).stdout.split()
    return json.loads(subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, check=True, env=child_env(),
                                     timeout=60).stdout) if ids else []


def tenants():
    print("\n".join(t["name"] for t in model()[1]["tenants"]))


def start_images(render_dir, *args):
    """Each tenant's compose file as the deploy renders it, its env and secret files from fake values, started alone."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("tenant_snapshot", ROOT / "scripts/tenant-snapshot.py")
    snapshot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(snapshot)
    v, m = model()
    fakes = json.loads(Path(render_dir, "fake-secrets.json").read_text())
    skip = set(args[1::2])
    if list(args[::2]) != ["--skip"] * len(skip) or len(args) != 2 * len(skip):
        sys.exit("start-images <dir> [--skip <tenant>]...")
    failed = []
    for t in (t for t in m["tenants"] if t["name"] not in skip):  # the caller reports what it skipped
        fake = tenant_model.flat_secrets(t, fakes["tenant_secrets"].get(t["name"], {}), fakes["edge_secrets"])  # as roles/tenant
        keys = named(t, tenant_model.secret_problems(t, fake, v))
        if keys:
            print(f"SKIP: {t['name']}: no usable fake for {', '.join(keys)}")
            continue
        d = Path(tempfile.mkdtemp(prefix=f"start-{t['name']}-"))
        project = f"check-instance-{t['name']}-{os.getpid()}"
        compose = ["docker", "compose", "-p", project, "-f", str(d / "compose.yml")]
        try:
            text, _ = snapshot.environments({})
            rendered = tenant_model.render(t, fake, v)
            ctx = {"authelia_public_hostname": v["authelia_public_hostname"], "ansible_managed": "check-instance"}
            files = snapshot.tenant_files(text, ctx, t, rendered)
            try:
                for f in rendered["files"]:  # owner and mode as the role's "Secret files" task writes them
                    (d / f["path"]).parent.mkdir(parents=True, exist_ok=True)
                    install_secret_file(d / f["path"], f["content"], f["uid"], f["mode"])
            except subprocess.CalledProcessError:
                print(f"FAIL: {t['name']}: its secret files could not be given their owner (needs root or sudo -n)")
                failed.append(t["name"])
                continue
            c = yaml.safe_load(files.pop("compose.yml"))
            c["volumes"] = {k: None for k in c.get("volumes", {})}  # the project's own volumes, never an adopted one
            links = {lk["name"]: lk for lk in m["links"]}
            for name, net in c.get("networks", {}).items():  # a link becomes the project's own network on its subnet
                if net.get("external"):
                    c["networks"][name] = {"ipam": {"config": [{"subnet": links[name]["subnet"]}]}}
            for svc in c["services"].values():
                svc.pop("ports", None)  # nothing published on the runner
            for name, content in files.items():
                p = d / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
            (d / "compose.yml").write_text(yaml.safe_dump(c))
            problems = start(compose)
            if problems:
                logs = subprocess.run([*compose, "logs", "--no-color", "--tail", "20"], capture_output=True, text=True,
                                      env=child_env(), timeout=120).stdout
                print(f"FAIL: {t['name']}: its pinned images did not stay up\n" + "\n".join(problems) + f"\n{logs[-3000:]}")
                failed.append(t["name"])
            else:
                print(f"PASS: {t['name']}: its pinned images start and stay up ({SETTLE_SECONDS}s, no restart)")
        finally:
            subprocess.run([*compose, "down", "-v", "--remove-orphans"], capture_output=True, env=child_env(), timeout=300)
            subprocess.run(["rm", "-rf", str(d)], env=child_env())
    sys.exit(1 if failed else 0)


REMOTE_CALL = re.compile(r"^([\w.-]+/[\w.-]+)/\.github/workflows/([\w.-]+)@(.+)$")
OWN_COMMIT = "${{ github.sha }}"  # what a local call passes: the called workflow runs at the caller's commit
HOME = "home-"  # a called workflow of the home side; every other one is the platform's


def _one_pin(calls, what):
    """(problems, (repository, ref) or None): calls must name one commit, by full SHA when remote."""
    problems = []
    for name, repo, ref, _ in calls:
        if repo and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", ref):  # 64: a SHA-256 repository
            problems.append(f"{name}: pins {repo}@{ref}, which is not a full commit SHA")
    pins = {}
    for name, repo, ref, _ in calls:
        pins.setdefault((repo or "this repository", ref), []).append(name)
    if len(pins) > 1:
        problems.append(f"the callers name more than one {what} commit: "
                        + "; ".join(f"{repo}@{ref} ({', '.join(sorted(set(names)))})" for (repo, ref), names in sorted(pins.items())))
    return problems, (next(iter(sorted(pins))) if pins else None)


def caller_pins(directory):
    """(problems, summary) for the jobs in directory that call a reusable workflow; summary is None when there is none."""
    platform, home = [], []  # (file, repository or None for a local call, ref, with)
    problems = []
    for f in sorted(p for p in Path(directory).glob("*.y*ml") if p.is_file()):
        doc = yaml.safe_load(f.read_text())
        for job in ((doc or {}).get("jobs") or {}).values():
            uses = job.get("uses") if isinstance(job, dict) else None
            if not isinstance(uses, str):
                continue
            remote = REMOTE_CALL.match(uses)
            if remote:
                repo, called, ref = remote[1], remote[2], remote[3]
            elif uses.startswith("./.github/workflows/"):
                repo, called, ref = None, uses.rsplit("/", 1)[1], OWN_COMMIT
            else:
                problems.append(f"{f.name}: uses {uses!r} is neither <owner>/<repo>/.github/workflows/<file>@<commit> nor a local workflow")
                continue
            (home if called.startswith(HOME) else platform).append((f.name, repo, ref, job.get("with") or {}))
    if not platform and not home and not problems:
        return [], None
    for name, _, _, given in platform:
        for gone in ("platform_ref", "platform_repository"):
            if gone in given:
                problems.append(f"{name}: {gone} is not an input of the called workflow; it runs at the commit its uses: names")
    found, platform_pin = _one_pin(platform, "platform")
    problems += found
    found, home_pin = _one_pin(home, "home")
    problems += found
    for name, _, _, given in home:
        named = (given.get("platform_repository"), given.get("platform_ref"))
        if None in named:
            problems.append(f"{name}: a home caller passes platform_repository and platform_ref")
        elif platform_pin and platform_pin[0] != "this repository" and named != platform_pin:
            problems.append(f"{name}: runs the platform at {named[0]}@{named[1]}, not at {platform_pin[0]}@{platform_pin[1]} "
                            "as the platform callers do")
    summary = [f"{len(c)} {kind}caller(s) at {pin[0]}@{pin[1]}" for c, kind, pin in ((platform, "", platform_pin), (home, "home ", home_pin)) if c]
    return problems, "; ".join(summary)


def callers(directory=None):
    directory = Path(directory) if directory else instance.instance_dir() / ".github" / "workflows"
    problems, summary = caller_pins(directory) if directory.is_dir() else ([], None)
    if problems:
        sys.exit("\n".join(problems))
    if summary is None:
        print("no caller workflows in this instance")
        sys.exit(3)
    print(summary)


NODE_SITE = re.compile(r"secrets/nodes/([a-z0-9][a-z0-9-]*)/")  # a rule's site, as the rules for one node spell it


def recipients(value) -> set:
    """Recipients as a rule's comma-separated `age` or a file's `sops.age` list gives them; an ssh key without its comment."""
    items = value.split(",") if isinstance(value, str) else (value or [])
    return {" ".join(str(i).split()[:2]) for i in items if str(i).strip()}


def node_problems(inst):
    """Each node <x> (a secrets/nodes/<x>/ rule or directory): its rules, its files' recipients and its policy tags."""
    config = instance.sops_config(inst)
    rules = (yaml.safe_load(config.read_text()) or {}).get("creation_rules") or []
    base, nodes = instance.secrets_dir(Path()), instance.secrets_dir(inst) / "nodes"
    sites = {m[1] for r in rules if (m := NODE_SITE.search(str(r.get("path_regex") or "")))}
    sites |= {d.name for d in nodes.iterdir() if d.is_dir()} if nodes.is_dir() else set()
    if not sites and not any(f"{base}/nodes/" in str(r.get("path_regex") or "") for r in rules):
        return [], 0

    def rule(path):  # the first rule whose path_regex matches, as sops picks it
        for i, r in enumerate(rules):
            if re.search(str(r.get("path_regex") or ""), path):
                return f"{config.name} rule {i + 1} (path_regex {r.get('path_regex')!r})", recipients(r.get("age"))
        return f"{config.name} (no rule)", set()

    v = tenant_model.load_vars(*(f for f in instance.edge_vars_files(inst) if f.is_file()))
    if not v.get("sops_owner_recipient"):
        return [f"sops_owner_recipient: required once {config.name} has a rule for {base}/nodes/ or the instance a node's directory"], len(sites)
    owner = " ".join(str(v["sops_owner_recipient"]).split()[:2])
    default, default_keys = rule(str(base / init_secrets.PLATFORM_FILE))
    production = default_keys - {owner}
    problems = [] if len(production) == 1 else [f"{default}: the default rule lists {len(production)} keys besides the owner's; one, production's, is expected"]
    node_key, scope = {}, {}
    for x in sorted(sites):
        scope[x] = [str(base / f"nodes/{x}/ci-authkey.sops.yaml"), str(base / init_secrets.NODE_HEARTBEAT_FILE.format(site=x))]
        (where, keys), (hb_where, hb_keys) = rule(scope[x][0]), rule(scope[x][1])
        if owner not in keys or len(keys - {owner}) != 1:
            problems.append(f"{where}: the rule for {base}/nodes/{x}/ lists {len(keys - {owner})} keys besides the owner's"
                            f"{'' if owner in keys else ', and not the owner'}; exactly the owner's and the node's are expected")
            continue
        node_key[x] = next(iter(keys - {owner}))
        if hb_keys != {owner, node_key[x]} | production:
            problems.append(f"{hb_where}: the rule for {scope[x][1]} must list exactly the owner's, the node's and production's keys")
    for x, k in node_key.items():
        if k in default_keys:
            problems.append(f"{default}: the default rule lists node {x}'s key")
        problems += [f"{rule(p)[0]}: node {x}'s key is in a rule for {base}/nodes/{y}/"
                     for y in sorted(sites - {x}) for p in scope[y] if k in rule(p)[1]]
    for f in sorted(nodes.rglob("*.sops.yaml")) if nodes.is_dir() else []:
        rel = str(f.relative_to(inst))
        try:
            meta = (yaml.safe_load(f.read_text()) or {}).get("sops")
        except (yaml.YAMLError, AttributeError):
            meta = None
        if not isinstance(meta, dict):
            problems.append(f"{rel}: not SOPS-encrypted")
            continue
        where, keys = rule(rel)
        x = f.relative_to(nodes).parts[0]
        if x in node_key and rel not in scope[x][1:] and keys != {owner, node_key[x]}:
            problems.append(f"{where}: the rule for {rel} must list exactly the owner's and node {x}'s keys")
        got = recipients([a.get("recipient") for a in meta.get("age") or [] if isinstance(a, dict)])
        if got != keys:
            problems.append(f"{rel}: encrypted to {len(got - keys)} keys {where} does not list and missing {len(keys - got)} it lists")
    policy = instance.policy_file(inst)
    tags = set(json.loads(hujson2json.strip(policy.read_text())).get("tagOwners") or {})
    for x in sorted(sites):
        missing = [t for t in (f"tag:{x}", f"tag:ci-{x}") if t not in tags]
        if missing:
            problems.append(f"{policy.name}: tagOwners lacks {', '.join(missing)} for node {x}")
    return problems, len(sites)


def nodes():
    problems, n = node_problems(instance.instance_dir())
    for p in problems:
        print(p)
    print(f"nodes: {n} checked; {len(problems)} problems")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:] or ["help"]
    {"fakes": lambda: fakes(*args), "secrets": lambda: secrets(*args), "rules": lambda: rules(*args), "start-images": lambda: start_images(*args),
     "tenants": tenants, "callers": lambda: callers(*args), "nodes": nodes}.get(
        cmd, lambda: sys.exit(__doc__))()
