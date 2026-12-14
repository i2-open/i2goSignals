# Triage Labels and Issue Status

An issue carries two independent facts:

- **Who acts** — a **role label** (this table). It says who can do the work, not how far along
  the work is. It stays on the issue until the issue closes.
- **Where the work is** — the GitHub-native issue **Status** (below). Skills set it as work moves.

Never encode one in the other.

## Role labels

The skills speak in terms of five canonical triage roles. This file maps those roles to the actual label strings used in this repo's issue tracker.

| Label in mattpocock/skills | Label in our tracker | Meaning                                  |
| -------------------------- | -------------------- | ---------------------------------------- |
| `needs-triage`             | `needs-triage`       | Maintainer needs to evaluate this issue  |
| `needs-info`               | `needs-info`         | Waiting on reporter for more information |
| `ready-for-agent`          | `ready-for-agent`    | Fully specified; an agent can implement it |
| `ready-for-human`          | `ready-for-human`    | Requires a human to carry out            |
| `wontfix`                  | `wontfix`            | Will not be actioned                     |

When a skill mentions a role (e.g. "apply the AFK-ready triage label"), use the corresponding label string from this table.

`ready-for-agent` and `ready-for-human` are **not cleared on implementation**. They are stripped
only when the issue closes (the merge step and tracker hygiene do it). A review that sends work
back finds the role label still in place.

There is **no `ready-for-review` label**. "Implemented, awaiting review" is Status `In review`.

## Qualify every `ready-for-human`

A `ready-for-human` issue also carries one label naming the skill the human session runs:
`triage` (`/triage`), `research` (`/research`), `grill` (`/grill-me`), `diagnose`
(`/diagnosing-bugs`), or `task` for hands-on work no skill covers. Add a new skill label only when a new skill needs one.

## Release-cycle work: `release-task`

`release-task` marks a spec or issue that cannot close because its final step must be done
during the release: a runbook walk, a Release QA run, a measurement taken at package build. That
final step may be an agent's (`ready-for-agent`) or a person's (`ready-for-human`). The label
exists in every family repo.

Do not use it on an issue that still needs work before the release cycle starts. "Release" in a
title is not the test. A research item, a review with fixes, or a code change is ordinary work,
even when a release waits on it. A spec takes the label only when every open child issue has it.

It is a third, independent fact. It replaces neither the role label nor the Status: a
`release-task` issue still carries its `ready-*` label and its Status.

## Issue Status

Every family repo has the same native Status set (public preview). How to read and set it:
[`issue-tracker.md` § Issue Status](https://github.com/independentid/i2gosignals-planning/blob/main/docs/agents/issue-tracker.md#issue-status).

| Status | Meaning | Role label alongside | Set by |
|---|---|---|---|
| `Backlog` | Not yet triaged, or waiting on information | `needs-triage` / `needs-info` | GitHub default on new issues; `/triage` |
| `Todo` | Triaged and actionable; may still wait on a `blocked-by` edge | `ready-for-agent` or `ready-for-human` | `/triage`, `/to-issues`, `/to-issues-multi` at publish |
| `In progress` | An agent or person is working it | unchanged | `/slice` when implementation starts |
| `In review` | Implemented; awaiting review or merge | unchanged | `/slice` on commit, spec-issue-flow finalize, `/integrate-slices` on the spec |
| `Done` | Delivered (closes the issue) | stripped | merge step |
| `Not planned` | Will not be actioned (closes the issue) | `wontfix`, then stripped | `/triage` |
| `Duplicate` | Duplicates another issue (closes the issue) | stripped | `/triage` |

Set Status explicitly. GitHub moves an issue to `In review` on its own only when a PR to the
default branch says `Closes #N`; that misses `release-*` bases (community, admin) and local
commits from `/slice`.

An open issue with no Status (issues from before the rollout) reads as `Todo` if it carries a
`ready-*` label, otherwise `Backlog`.
