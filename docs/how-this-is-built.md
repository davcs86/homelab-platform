# How this is built

This is a homelab with one public entry point, a home server behind it and a handful of apps. One engineer designs and runs
it, called *the owner* here as in the rest of these repositories. AI agents (Claude) wrote most of the code. This page is
about the part that wasn't delegated: which problems to solve, how to divide the system, what an agent may do alone, and
what has to be true before anything reaches production.

The central idea is [harness engineering](https://martinfowler.com/articles/harness-engineering.html). Instead of correcting
an agent's work one change at a time, build the rules and checks it works within, and improve those. Here that takes two
parts:

- **A standard environment.** `homelab-platform` runs every app the same way, so a rule that is right for one app is right
  for all of them.
- **Repeatable rules inside it.** [`homelab-tenant-kit`](../../../../homelab-tenant-kit) gives each app's repository the same
  guides for agents and the same checks on what they produce.

```mermaid
flowchart TB
  platform["homelab-platform<br/>the environment: one way<br/>to run every app"]
  kit["homelab-tenant-kit<br/>the rules: guides, checks,<br/>shared libraries"]
  template["homelab-tenant-template<br/>where a new app starts"]
  apps["the apps<br/>API, UI, MCP"]
  proxmox["homelab-proxmox<br/>the home side"]
  hermes["homelab-guest-hermes<br/>the AI agent's machine"]
  config["homelab-platform-config<br/>where someone else starts"]
  inst["the private instance<br/>the owner's values, encrypted secrets"]
  prod["the public server and the home server"]

  platform -- "manifest schema" --> kit
  kit -- "each release" --> template
  kit -- "one version" --> apps
  template -.-> apps
  platform -- "pinned commit" --> inst
  apps -- "manifest, image digests" --> inst
  proxmox -- "pinned commit" --> inst
  hermes -- "pinned commit" --> inst
  config -.-> inst
  inst -- "deploy, by hand" --> prod
```

## The harness

It started as a copying problem. Two of the apps, an email and SMS hub and a family tracker, had been copied from each other.
Within weeks they differed in how they migrated their databases, what they called their tokens, where they limited failed
sign-ins and how the first admin was made. Every fix had to be carried across by hand. Agents make copying cheap, so the
problem arrives sooner.

A shared library would have fixed the code. It would not have told the next agent how to add a method, a screen or a role
without drifting again. So the kit's first design asked for both: shared code, and a harness for the agents who use it.

### The environment is the same for every app

An app describes itself in [one manifest](../schemas/tenant-manifest.schema.json). From it the platform derives the app's
routes, network, sign-in, backups and monitoring. A field the platform doesn't know is refused, a memory limit is required,
and an image must be pinned by its digest. Every app [runs](../roles/tenant/templates/compose.yml.j2) with no Linux
capabilities and can write only to the volumes it declared, and the manifest has no field to change that.

### An agent starts from what the task needs

An agent remembers nothing from its last session, so what it reads first decides much of what it writes. Choosing that is
[context engineering](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents), and here it is
designed like any other interface:

- **A short set of rules, then a map.** Each repository's rules file is brief, and its
  [table](../CLAUDE.md#context-guide) leads from a task to the few documents for it. The agent reads that row, not everything.
- **The reasons, not only the rules.** The [decisions](decisions.md) say what was chosen and why, so an agent doesn't undo a
  choice whose reason it can't see.
- **What nobody had written down.** A [constitution](context-constitution.md) holds the patterns that the code follows without
  stating them, each with the files that prove it.

A change that alters what a document says updates it in the same pull request. Otherwise the next agent works from something
that is no longer true.

### The rules come in pairs

A guide helps an agent get it right the first time. A check catches it when it doesn't. Each app gets both from the kit:

| | Guide, before the change | Check, after it |
|---|---|---|
| Permissions | A step-by-step skill for adding an API method | A method that doesn't say who may call it fails code generation |
| Screens | A design system, and a skill for adding a page | Browser tests check accessibility in light and dark, at three widths |
| Shared files | A header in each file says the kit owns it | CI fails if one was edited, and an upgrade refuses to overwrite it |
| Fit with the platform | A skill for editing the manifest | The app's own CI tests its manifest against the platform's schema |

The kit also writes a new app's repository: its tests, its CI, its manifest and these rules. A
[template repository](../../../../homelab-tenant-template) starts one, and moves to each kit release by itself. The article above expects service
templates to grow into "harness templates", bundles of guides and checks for one kind of system. The kit is one, for small web
services on this platform. Two simpler shapes were turned down: a full template that each app prunes, because a removed part
can only come back by hand, and a set of templates, because they drift apart just as the apps had.

### A lesson from one app becomes a rule for all

In December the screens of the kit's apps were audited. A problem whose cause was in the kit was
[fixed in the kit](../../../../homelab-tenant-kit/blob/main/docs/ux-audit/PROMOTION.md) and written into its design rules,
because a fix in one app would have left it in the others. That made 16 changes, released as one version, and the apps in the
table below that have a dashboard were on it the next day.

### What it costs and what it buys

Three working apps were moved onto the kit one at a time, each with an agreed way back. The
[email hub's move](../../../../commsgun/pull/23) alone changed 396 files. Two rules keep the kit from growing into a framework
nobody asked for: a feature ships in the release of the first app that needs it, not before, and every combination of its
options has to work. The kit can generate and test all 416 before a release, and tests a covering set on each change.

In return:

- **New apps start at the interesting part.** For [trackstand](../../../../trackstand), a bike ride tracker, the generated
  app and the first methods for recording a ride were committed within the same hour.
- **A fix is a version bump.** Version 1.11.1 of the kit reached every kit app that has a dashboard as one bump each, and the
  private instance took them all in a single change.
- **Work on one app looks like work on the next**, for an agent and for the person reviewing it.

### Where it stops

- **Not every app needs it.** The [print queue](../../../../printqueue) has no users or database of its own, and a kit app
  would have taken more than 200 MB of a 2 GB server. It runs in the same environment with about a hundred lines of its own
  sign-in code.
- **A guide without a check goes stale.** When the email hub moved to the kit, the kit's rules in it were regenerated. Its own
  rule files kept [citing code that was gone](../../../../commsgun/pull/41), because nothing tested them.
- **The checks show that an app is well built, not that it is the right app.** That stays a decision for a person.

## Separating the platform from the owner's values

An environment is only standard if nobody's settings are baked into it. At the start of December the code and the owner's
values lived in one repository. The goals for splitting them were strict: no private value in the public repository or its
history, no secret reachable from it, and never two repositories able to deploy the same server.

The open question was how a private instance should use the public code. As an Ansible collection or a Git submodule, every
instance would carry its own copy of the deploy workflows, and that is where most of the hard-won fixes are. So an
instance holds only short workflows that call the platform's at a pinned commit, and a fix to the deploy logic reaches it
as [a pull request that moves the pin](../../../pull/13). The cost is that every platform change needs a release and a bump
before it does anything.

## How the work is divided

The owner sets the constraints and makes the decisions that are expensive to undo. Agents write the design, the plan, the
code and the tests. A design states what would make it a failure even if it works, compares the options, and lists the
questions only the owner can answer. Large changes start from an approved design. Merging deploys nothing: a deploy is
started by hand.

The owner doesn't read every line, so a change to the platform has to pass checks that don't depend on it:

| Check | What it stops |
|---|---|
| The platform's tests run on [an example instance](../examples/instance/README.md) with invented values | Code that only works for the owner |
| Images, tools and workflows are pinned, and each pin [records why](versions.md) | An upgrade nobody decided on |
| A deploy asks for the server's name; a change to the virtual machines asks for the hash of the reviewed plan | Applying something other than what was reviewed |
| Each deploy to the public server is followed by a [check from the internet](../.github/workflows/platform-verify.yml) | "It deployed" being mistaken for "it works" |
| Pull requests say what was checked and what was not | Confidence without evidence |
| [Known traps](decisions.md#known-traps), more than 80 so far, are written down once and read before the next change | An agent repeating a mistake it can't remember |

## Two times it went wrong

Both ended with a new check, not with a reminder to be careful.

### The plan was wrong, and a check against the real server found it

The code that creates and configures virtual machines at home was built in one day, in
[seven pull requests](../../../../homelab-proxmox/pull/1), from an approved plan. CI was green when it was released.

Before it was allowed near the server, each finished step was checked against the code and against the live machine,
reading only. The review came back with 14 proposed amendments. The plan had
[the wrong name for the machine](../../../../homelab-proxmox/pull/8). A memory limit was
[stored in whole gigabytes](../../../../homelab-proxmox/pull/9), so a first run that promised to change nothing would have
changed it. The design relied on an approval step that GitHub
[doesn't enforce on a private repository](../../../../homelab-proxmox/pull/11), which is why applying a plan now takes its
hash. The owner's needs had changed too: machines should be easy to delete and recreate, which broke the design's rule that
automation never destroys one. The [rule was amended](../../../../homelab-proxmox/pull/10) instead of worked around, and all of
this was merged before the first run.

The first real runs still found two bugs. In the more instructive one, a script used a command that
[doesn't exist in Proxmox](../../../../homelab-proxmox/pull/21), and CI was green because the test's stand-in for Proxmox accepted
it. The stand-in now refuses it, as the real one does.

### An agent broke its own settings

One of the machines runs an AI agent that people talk to in chat. One day it rewrote its own settings file into something that
didn't parse, and every conversation failed until the file was restored by hand.

The [fix](../../../../homelab-proxmox/pull/27) assumes it will happen again. A small guard outside the agent keeps the last good
copies of the file, puts one back within two minutes, and raises an alert if it can't. The live file was then broken on
purpose to see it work. The guard repairs the damage and doesn't prevent it, and the pull request says so. The wider limit was
already there: that machine can reach the internet and the VPN, but
[nothing else on the home network](../../../../homelab-proxmox/pull/25).

The agent's code, the guard included, has since moved to [a repository of its own](../../../../homelab-guest-hermes). Splitting
it off gave nobody a new way in: every deploy still starts from the private instance, and a test there fails if one of its
workflows names a secret or an environment.

## Does it run?

Yes. Every app below is deployed through the platform, and each has a guide written for the people who use it. The
screenshots in the guides show the real apps with invented data.

| App | What it does | On the kit | Guide |
|---|---|---|---|
| [commsgun](../../../../commsgun) | Sends email and SMS for the other apps, within each provider's limits | yes | [wiki](../../../../commsgun/wiki) |
| [happybabytracker](../../../../happybabytracker) | A family's record of a baby's day, growth and vaccines | yes | [wiki](../../../../happybabytracker/wiki) |
| [trackstand](../../../../trackstand) | Records bike rides, also without a connection, and shares them live | yes | [wiki](../../../../trackstand/wiki) |
| [glpbuddy](../../../../glpbuddy) | Keeps doses, weight and side effects of a GLP-1 treatment, which the app's administrators can't read | yes | [wiki](../../../../glpbuddy/wiki) |
| [webhooks-mcp](../../../../webhooks-mcp) | Lets an AI assistant wait for and read webhooks | yes, without a dashboard | [wiki](../../../../webhooks-mcp/wiki) |
| [printqueue](../../../../printqueue) | Printers and their queues, from any device | no | [wiki](../../../../printqueue/wiki) |

## What this doesn't show

- **Most commits are Claude's, and pull requests have almost no review comments.** Designs and changes are reviewed in the
  working session, before a pull request opens. Its description is the record: what was checked, and what wasn't.
- **It is one operator and one homelab's traffic.** It says nothing about working this way with a team, or under load.
- **Some of the evidence is private.** The designs for the owner's instance name real machines and people. Those decisions
  are retold here instead of linked.
