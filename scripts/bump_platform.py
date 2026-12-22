#!/usr/bin/env python3
"""Moves an instance's callers to one platform release; run by scripts/bump-platform.sh.

  bump_platform.py pick --now <unix> [--tag vX.Y.Z]    releases JSON (GitHub's list) on stdin; prints the tag to pin,
      or nothing while there is no release
  bump_platform.py rewrite --workflows <dir> --repository <owner/name> --commit <sha> --tag vX.Y.Z
      rewrites every platform `uses:` and home `platform_ref:` line; prints changed=, previous= and writes nothing
      unless check_instance's caller rule then holds at <repository>@<commit>; previous_tag= is the callers' tag comment
  bump_platform.py notes --tag vX.Y.Z [--after vA.B.C]    releases JSON on stdin; prints the notes of every release
      above --after up to --tag, newest first (of --tag alone without --after)"""
import argparse
import datetime
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_instance  # noqa: E402

COOLDOWN_DAYS = 0  # the owner's own releases wait out no cooldown; homelab-proxmox's bump reads this name too
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
NOTES_MAX = 50000  # a pull request's body holds 65536 characters


class BumpError(Exception):
    pass


def _version(tag):
    return tuple(int(n) for n in tag[1:].split("."))


def pick(releases, now, tag=""):
    """The tag to pin: the named one if it is a published release, else the highest released COOLDOWN_DAYS or more ago
    (None if there is none)."""
    published = _published(releases)
    if tag:
        if not TAG.fullmatch(tag):
            raise BumpError("tag is not vX.Y.Z")
        if tag not in {r["tag_name"] for r in published}:
            raise BumpError(f"{tag} is not a published release of the platform")
        return tag
    cutoff = now - COOLDOWN_DAYS * 86400
    old = [r["tag_name"] for r in published
           if datetime.datetime.fromisoformat(r["published_at"].replace("Z", "+00:00")).timestamp() <= cutoff]
    return max(old, key=_version) if old else None


def _published(releases):
    return [r for r in releases if isinstance(r, dict) and not r.get("draft") and not r.get("prerelease")
            and isinstance(r.get("tag_name"), str) and TAG.fullmatch(r["tag_name"]) and r.get("published_at")]


def notes(releases, tag, after=""):
    """Markdown: the notes of every published release above `after` up to `tag`, newest first; past NOTES_MAX, links."""
    for value in (tag, after or tag):
        if not TAG.fullmatch(value):
            raise BumpError("tag is not vX.Y.Z")
    low = _version(after) if after else None
    out, size = [], 0
    for r in sorted(_published(releases), key=lambda r: _version(r["tag_name"]), reverse=True):
        version = _version(r["tag_name"])
        if version > _version(tag) or (version <= low if low is not None else version != _version(tag)):
            continue
        body = str(r.get("body") or "").replace("\r\n", "\n").strip() or "(no notes)"
        size += len(body)
        if size > NOTES_MAX:
            body = f"Notes not shown, this pull request's body is full: {r.get('html_url') or 'see the release'}"
        out.append(f"# {r['tag_name']}\n\n{body}\n")
    return "\n".join(out)


def _pinned_tags(texts, repository):
    return {m for t in texts for m in re.findall(
        rf"^\s*uses:\s*{re.escape(repository)}/\.github/workflows/platform-[\w.-]+\.yml@[0-9a-f]+[ \t]+#[ \t]*(v[0-9]+\.[0-9]+\.[0-9]+)\s*$", t, re.M)}


def pinned_tag(workflows, repository):
    """The highest release the callers' trailing comments name, or "" when none carries one."""
    tags = _pinned_tags([p.read_text() for p in sorted(Path(workflows).glob("*.y*ml")) if p.is_file()], repository)
    return max(tags, key=_version) if tags else ""


def _rewrite_text(text, repository, commit, tag):
    uses = re.compile(rf"^(\s*uses:\s*){re.escape(repository)}(/\.github/workflows/platform-[\w.-]+\.yml)@[0-9a-f]+(?:[ \t]+#[^\n]*)?$", re.M)
    text = uses.sub(lambda m: f"{m[1]}{repository}{m[2]}@{commit}  # {tag}", text)
    if re.search(rf"^\s*platform_repository:\s*{re.escape(repository)}\s*$", text, re.M):
        ref = re.compile(r"^(\s*platform_ref:\s*)[0-9a-f]+(?:[ \t]+#[^\n]*)?$", re.M)
        text = ref.sub(lambda m: f"{m[1]}{commit}  # {tag}", text)
    return text


def rewrite(workflows, repository, commit, tag):
    """(changed, previous commit); the files are written only when every caller then pins repository@commit."""
    if not REPOSITORY.fullmatch(repository):
        raise BumpError("repository is not <owner>/<name>")
    if not COMMIT.fullmatch(commit):
        raise BumpError("commit is not a full commit SHA")
    if not TAG.fullmatch(tag):
        raise BumpError("tag is not vX.Y.Z")
    workflows = Path(workflows)
    problems, _ = check_instance.caller_pins(workflows)
    if problems:
        raise BumpError("the callers fail check-instance before the bump: " + "; ".join(problems))
    files = sorted(p for p in workflows.glob("*.y*ml") if p.is_file())
    before = {p.name: p.read_text() for p in files}
    after = {n: _rewrite_text(t, repository, commit, tag) for n, t in before.items()}
    previous = sorted({m for t in before.values() for m in re.findall(
        rf"^\s*uses:\s*{re.escape(repository)}/\.github/workflows/platform-[\w.-]+\.yml@([0-9a-f]+)", t, re.M)})
    if len(previous) != 1:
        raise BumpError(f"no caller calls {repository}'s platform workflows")
    pinned = _pinned_tags(before.values(), repository)
    if any(_version(p) > _version(tag) for p in pinned):  # never a downgrade: a newer release was pinned by hand
        return False, previous[0]
    with tempfile.TemporaryDirectory() as d:
        for name, text in after.items():
            Path(d, name).write_text(text)
        problems, _ = check_instance.caller_pins(d)
    if problems:
        raise BumpError("the bumped callers would fail check-instance: " + "; ".join(problems))
    changed = after != before
    for p in files:
        if after[p.name] != before[p.name]:
            tmp = p.with_suffix(p.suffix + ".tmp")
            tmp.write_text(after[p.name])
            shutil.copymode(p, tmp)
            tmp.replace(p)
    return changed, previous[0]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pick")
    p.add_argument("--now", type=int, required=True)
    p.add_argument("--tag", default="")
    r = sub.add_parser("rewrite")
    for flag in ("--workflows", "--repository", "--commit", "--tag"):
        r.add_argument(flag, required=True)
    n = sub.add_parser("notes")
    n.add_argument("--tag", required=True)
    n.add_argument("--after", default="")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "rewrite":
            previous_tag = pinned_tag(args.workflows, args.repository)
            changed, previous = rewrite(args.workflows, args.repository, args.commit, args.tag)
            print(f"changed={str(changed).lower()}\nprevious={previous}\nprevious_tag={previous_tag}")
            return 0
        try:
            releases = json.load(sys.stdin)
        except json.JSONDecodeError:
            raise BumpError("the releases list is not JSON") from None
        releases = releases if isinstance(releases, list) else []
        if args.cmd == "pick":
            tag = pick(releases, args.now, args.tag)
            if tag:
                print(tag)
        else:
            print(notes(releases, args.tag, args.after), end="")
    except BumpError as e:
        print(f"bump_platform: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
