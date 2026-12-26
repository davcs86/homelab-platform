# Letting workflows commit to main (push token)

`main` only accepts pull requests (a repository ruleset). Three workflows must still commit state they generate:
`init-secrets` (the SOPS files in `instance/secrets/`), `node-admin` → `mint-ci-key` (`instance/secrets/ci-authkey.sops.yaml`),
`mint-key` (the key file it names, pruned join files) and `pin-host-key` (`instance/inventory/known_hosts_guests`), and `deploy`
(`generated.yml`, `known_hosts`, the rotated `instance/secrets/deploy-authkey.sops.yaml`). The built-in `GITHUB_TOKEN` cannot be put on a
ruleset's bypass list, so they push with a fine-grained personal access token of the repository owner, who can. The error without
it is `GH013: Changes must be made through a pull request`.

One more workflow, `bump-tenants`, does not commit to `main`: for each tenant it force-pushes that tenant's own branch
(`bump/<tenant>`, such as `bump/commsgun`) with the workflow token.

## One-time setup (repository owner)

1. **Restrict the `production` environment to `main`** (Settings → Environments → production → *Deployment branches and tags* →
   *Selected branches and tags* → `main`). Do this before step 3: otherwise a workflow edited on any branch could use the token
   once approved.
2. **Create the token** (Settings → Developer settings → Personal access tokens → Fine-grained tokens): resource owner = you, *Only
   select repositories* → the repository that holds the instance and runs these workflows, repository permission
   **Contents: Read and write** and nothing else, and an expiry date.
3. **Store it** as the secret **`PUSH_TOKEN`** in the `production` environment (not as a repository secret). Do not keep a copy.
4. **Add the Repository admin role to the ruleset's bypass list** (Settings → Rules → Rulesets → the one for `main` → Bypass list →
   Add bypass → *Repository admin*, *Always*). A bypass applies to every rule in that ruleset, not to one path.

## What the workflows do

The steps live in the reusable workflows `platform-deploy`, `platform-init-secrets` and `platform-node-admin`; the instance
repository's three callers of the same names without `platform-` pass them `state_token_required: true`, `environment: production` and `secrets: inherit`. The
called workflow reads the environment secret `PUSH_TOKEN` by that fixed name, and pushes with the workflow token when
`state_token_required` is false (a repository whose branch accepts that token).

Each stages its files in the instance's repository (`git -C "$PLATFORM_INSTANCE_DIR"`); only if something changed does it push,
with the named token in the URL, through `scripts/push-rebase.sh`: fetch, rebase onto what is there now, push, up to 4 tries. The
pushers commit disjoint files, so a commit another run pushed meanwhile never makes a push fail; a conflict stops without pushing.
`deploy` and `init-secrets` push to the branch they run on, which is `main` unless the caller's `allowed_refs` lists another; `node-admin` checks out the newest `main` and pushes to it. The default
`GITHUB_TOKEN` is read-only and the checkout does not keep it. A run with nothing to commit never pushes. `deploy` and, for
`mint-ci-key`, `mint-key` and `pin-host-key`, `node-admin` stage and push even when an earlier step failed; `node-admin` stages only the paths its play listed, and the play
writes that list as one of its last tasks, so a play that fails before it commits nothing. If a token is named and the
secret is empty, the run fails in its first step after the checkouts, before anything changes on the droplet or in a repository
(`node-admin`: only for `mint-ci-key`, `mint-key` and `pin-host-key`), with a message pointing here; the push step repeats the check. `scripts/workflow-push-test.py` checks all of this in CI, including
that `PUSH_TOKEN` is named only by `platform-deploy`, `platform-init-secrets` and `platform-node-admin`, and the callers pass it only with the `production` environment.

## The platform bump token

`bump-platform` edits `.github/workflows/*.yml`, which neither the workflow token nor `PUSH_TOKEN` may push. It reads
**`PLATFORM_BUMP_TOKEN`** from the environment **`platform-bump`**, and only pushes branch `bump/platform` and opens or
updates its pull request; `main` still takes your merge.

1. **Create the environment** `platform-bump` (Settings → Environments), *Deployment branches and tags* → *Selected branches
   and tags* → `main`, no required reviewers (the weekly schedule runs unattended). Do this before step 3.
2. **Create a fine-grained token**: *Only select repositories* → the config repositories that run `bump-platform`; repository
   permissions **Contents**, **Workflows** and **Pull requests**, each *Read and write*, nothing else; an expiry date.
3. **Store it** as the secret `PLATFORM_BUMP_TOKEN` in that environment, not as a repository secret.

Without it the run fails in its first step, before any call, naming this section. A pull request this token opens starts `ci`
by itself, so the workflow dispatches nothing. Rotate and revoke it as below.

## Rotating or revoking

- Rotate before the expiry date: create a new token, replace `PUSH_TOKEN`, delete the old token. An expired token shows up as
  `GH013` or an authentication error on the push step of the next run that has something to commit.
- Revoke: delete the token in your developer settings, or remove the Repository admin role from the bypass list.

## If a push still fails

- `GH013` again: your role is not on the bypass list, or you edited a different ruleset than the one that targets `main`.
- `403` / `Permission denied`: the token lacks Contents write on this repository, or has expired.
- The job waits forever: the run needs approval on `production` (it always does).
- `set the PUSH_TOKEN secret` although the secret exists in `production`: the secret did not reach the called workflow. Check
  that the caller passes `secrets: inherit` and `environment: production`, and that the run was approved.
