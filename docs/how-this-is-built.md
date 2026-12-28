# How this is built

I run a homelab with one public entry point, a home server behind it, and a handful of apps. At the start of December the
code and my own settings lived in one repository, and the apps shared code by copying it. By the end of the month it was a
public platform with a template for starting your own, a public repository for the home side, a shared kit the apps are
built on, and a private repository that holds my own values and calls the public ones.

AI agents (Claude) wrote most of that code. This page is about the part I kept: which problems to solve, how to divide the
system, what an agent may do alone, and what has to be true before anything reaches production.

```mermaid
flowchart LR
  kit["homelab-tenant-kit<br/>shared libraries, generator"] -- "one version" --> apps["the apps<br/>API, UI, MCP"]
  apps -- "manifest, image digests" --> inst
  platform["homelab-platform<br/>public entry point"] -- "pinned commit" --> inst["private instance<br/>my values, encrypted secrets"]
  proxmox["homelab-proxmox<br/>home side"] -- "pinned commit" --> inst
  template["homelab-platform-config<br/>public template"] -. "how someone else starts" .-> inst
  inst -- "deploy, by hand" --> prod["edge server and home server"]
```

## How the work is divided

I set the constraints and make the decisions that are expensive to undo. Agents write the design, the plan, the code and the
tests. A design states what would make it a failure even if it works, compares the options, and lists the questions only I
can answer. Large changes start from a design I have approved. Merging deploys nothing: a deploy is started by hand.

Because I don't read every line, a change has to pass checks that don't depend on me reading it:

| Check | What it stops |
|---|---|
| The platform's tests run on [an example instance](../examples/instance/README.md) with invented values | Code that only works for me |
| Images, tools and workflows are pinned, and each pin [records why](versions.md) | An upgrade nobody decided on |
| A deploy asks for the server's name; a change to the virtual machines asks for the hash of the plan I read | Applying something other than what I reviewed |
| Each deploy to the public server is followed by a [check from the internet](../.github/workflows/platform-verify.yml) | "It deployed" being mistaken for "it works" |
| Pull requests say what was checked and what was not | Confidence without evidence |
| [Known traps](decisions.md#known-traps), more than 80 so far, are written down once and read before the next change | An agent repeating a mistake it can't remember |

## Two decisions that shaped everything

### Separate the platform from my values

I wanted the platform to be public and my configuration not to be. The goals were strict: no value of mine in the public
repository or its history, no secret reachable from it, and never two repositories able to deploy the same server.

The open question was how a private instance should use the public code. As an Ansible collection or a Git submodule, every
instance would carry its own copy of the deploy workflows, and that is where most of the hard-won fixes are. So an
instance holds only short workflows that call the platform's at a pinned commit, and a fix to the deploy logic reaches it
as [a pull request that moves the pin](../../../pull/13). The cost is that every platform change needs a release and a bump
before it does anything.

### Stop copying code between apps: the tenant kit

This is the decision I would defend first. Two of my apps, an email and SMS hub and a family tracker, had been copied
from each other. Within weeks they differed in how they migrated their databases, what they called their tokens, where they
limited failed sign-ins and how the first admin was made. Every fix had to be carried across by hand. Agents make copying
cheap, so they make this problem arrive sooner.

[homelab-tenant-kit](../../../../homelab-tenant-kit) now holds what the apps share: sign-in, sessions, roles, storage, the
MCP server and the design system, plus a generator that writes a new app with its tests, its CI and the manifest this
platform reads. I turned down two simpler shapes: a full template that each app prunes, because a removed part can only come
back by hand, and a set of templates, because they drift apart just as the apps had.

Four rules keep it from becoming a framework nobody asked for:

- **A feature ships in the release of the first app that needs it**, not before.
- **Permissions can't be forgotten.** An API method that doesn't say who may call it fails code generation.
- **Ownership is per file.** Generated files belong to the kit, which refuses to upgrade over an edited one. Everything else
  belongs to the app, and an upgrade never touches it.
- **Every combination has to work.** The kit can generate and test all 416 combinations of its options before a release, and
  tests a covering set of them on each change.

It was not cheap. Three working apps were moved onto it one at a time, each with an agreed way back; the
[email hub's move](../../../../commsgun/pull/23) alone changed 396 files. This is what it bought:

- **New apps start at the interesting part.** For [trackstand](../../../../trackstand), a bike ride tracker, the generated
  app and the first methods for recording a ride were committed within the same hour. Sign-in, roles and CI were already there.
- **A fix is a version bump.** Version 1.11.1 of the kit reached every kit app that has a dashboard as one bump each, and the
  private instance took them all in a single change.
- **Agents start with the rules.** The kit gives each app the same instructions and the same step-by-step skills for common
  changes, so work on one app looks like work on the next.

I also decided where not to use it. The [print queue](../../../../printqueue) has no users or database of its own, and a kit
app would have taken more than 200 MB of a 2 GB server. It carries about a hundred lines of its own sign-in code instead.

## Two times it went wrong

### The plan was wrong, and a check against the real server found it

The code that creates and configures virtual machines at home was built in one day, in
[seven pull requests](../../../../homelab-proxmox/pull/1), from a plan I had approved. CI was green when I released it.

Before it was allowed near the server, I had each finished step checked against the code and against the live machine,
reading only. The review came back with 14 proposed amendments. The plan had
[the wrong name for the machine](../../../../homelab-proxmox/pull/8). A memory limit was
[stored in whole gigabytes](../../../../homelab-proxmox/pull/9), so a first run that promised to change nothing would have
changed it. The design relied on an approval step that GitHub
[doesn't enforce on a private repository](../../../../homelab-proxmox/pull/11), which is why applying a plan now takes its
hash. I had changed my mind too: I wanted machines I could delete and recreate, which broke the design's rule that
automation never destroys one. We [amended the rule](../../../../homelab-proxmox/pull/10) instead of working around it, and all of
this was merged before the first run.

The first real runs still found two bugs. The better one: a script used a command that
[doesn't exist in Proxmox](../../../../homelab-proxmox/pull/21), and CI was green because the test's stand-in for Proxmox accepted
it. The stand-in now refuses it, as the real one does.

### An agent broke its own settings

One of the machines runs an AI agent we talk to in chat. One day it rewrote its own settings file into something that
didn't parse, and every conversation failed until the file was restored by hand.

The [fix](../../../../homelab-proxmox/pull/27) assumes it will happen again. A small guard outside the agent keeps the last good
copies of the file, puts one back within two minutes, and raises an alert if it can't. I had the live file broken on
purpose to see it work. It repairs the damage and doesn't prevent it, and the pull request says so. The wider limit was
already there: that machine can reach the internet and my VPN, but
[nothing else on the home network](../../../../homelab-proxmox/pull/25).

## Does it run?

Yes. Every app below is deployed through the platform, and each has a guide written for the people who use it. The
screenshots in the guides show the real apps with invented data.

| App | What it does | On the kit | Guide |
|---|---|---|---|
| [commsgun](../../../../commsgun) | Sends email and SMS for the other apps, within each provider's limits | yes | [wiki](../../../../commsgun/wiki) |
| [happybabytracker](../../../../happybabytracker) | A family's record of a baby's day, growth and vaccines | yes | [wiki](../../../../happybabytracker/wiki) |
| [trackstand](../../../../trackstand) | Records bike rides, also without a connection, and shares them live | yes | [wiki](../../../../trackstand/wiki) |
| [webhooks-mcp](../../../../webhooks-mcp) | Lets an AI assistant wait for and read webhooks | yes | [wiki](../../../../webhooks-mcp/wiki) |
| [printqueue](../../../../printqueue) | Printers and their queues, from any device | no | [wiki](../../../../printqueue/wiki) |

## What this doesn't show

- **Most commits are Claude's, and pull requests have almost no review comments.** Designs and changes are reviewed in the
  working session, before a pull request opens. Its description is the record: what was checked, and what wasn't.
- **It is one operator and one homelab's traffic.** It says nothing about working this way with a team, or under load.
- **Some of the evidence is private.** The designs for my own instance name real machines and people. I retell those
  decisions here instead of linking to them.
