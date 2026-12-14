# Git Commit Log Summary

Prepared by Ziad Ahmed (Student 1) · CN5010 Phase 3, Step 2 · Snapshot of 14 Dec 2026 (code freeze): `main` at `e33987a` plus the five commits of `feature/zeyad-phase3-report` made before this export.

Full export: [`commit_log.csv`](commit_log.csv), one row per commit with date, hash, person, type, subject, files changed and lines added/removed. Lines count code, tests and documents; generated data files and figures are left out so they do not swamp the numbers.

## 1. Overview

| | |
| --- | --- |
| Period | 21 Nov – 14 Dec 2026 |
| Commits | 53 (44 work commits, 9 merges) |
| Pull requests | 11 opened, 9 merged, 2 open (#8, #12) |
| Commit-message convention (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `chore:`) | 38 of 44 work commits (86 %) |

## 2. By person

Git records the account that made each commit, not always the person who wrote the work. For example, PR #6 (Phase 1 foundations) is titled as Farah's work but was committed from Mostafa's account.

| Person | Commits | Phase 1 | Phase 2 | Phase 3 | Lines + / − | Active |
| --- | --- | --- | --- | --- | --- | --- |
| Ziad (Student 1) | 13 | 0 | 3 | 10 | 2,013 / 65 | 6 – 14 Dec |
| Mostafa (Student 2) | 13 | 6 | 7 | 0 | 3,988 / 94 | 21 Nov – 7 Dec |
| Adham (Student 3) | 4 | 0 | 3 | 1 | 3,345 / 35 | 5 – 14 Dec |
| Ahmed (Student 4) | 6 | 0 | 2 | 4 | 55 / 10 | 5 – 13 Dec |
| Farah (Student 5) | 8 | 0 | 6 | 2 | 5,329 / 12 | 10 – 11 Dec |

Phases by commit date: Phase 1 up to 30 Nov, Phase 2 from 1 to 10 Dec, Phase 3 from 11 Dec.

## 3. By type

| Type | Commits | What it covers |
| --- | --- | --- |
| `feat` | 13 | New modules: ingest, datasets, cases, correlation, triage, evaluator |
| `docs` | 12 | Architecture, data dictionary, README, report chapters, paper sections |
| `fix` | 6 | Generator seeding, test fixes, requirements, line endings |
| `test` | 4 | Test suites for ingest, triage and evaluation |
| `chore` | 3 | Repository setup and tooling |
| other | 6 | Edits made in the GitHub web editor, without a type prefix |

## 4. Merged pull requests

| PR | Merged | Author | Content |
| --- | --- | --- | --- |
| #6 | 5 Dec | Mostafa | Phase 1 foundations: workflow, architecture, schema, config |
| #7 | 5 Dec | Adham | Alert ingestion, quarantine validation and sample generator |
| #9 | 6 Dec | Adham | Case lifecycle, audit logging and exports |
| #10 | 6 Dec | Adham | 15-minute alert correlation, kill-chain stages, case timeline |
| #13 | 12 Dec | Ziad | Dev (400) and held-out (600) evaluation datasets |
| #11 | 12 Dec | Ziad | Batch upload, quarantine reporting, search helpers, `setup.sh` |
| #14 | 12 Dec | Ziad | Planted attacks follow the seed |
| #15 | 13 Dec | Ahmed | Phase 3 figures, together with Mostafa's triage engine and Farah's evaluator (their branches were merged in) |
| #16 | 14 Dec | Adham | Phase 3 report chapter, paper discussion, contribution statement |

## 5. Work not on `main` at the snapshot

| Branch | Commits | Last commit | Owner |
| --- | --- | --- | --- |
| `ahmed-phase-2` (PR #12, Streamlit dashboard) | 12 | 10 Dec | Ahmed |
| `ahmed-phase1-interface` | 5 | 29 Nov | Ahmed |
| `Mostafa-Phase-3` | 3 | 12 Dec | Mostafa |
| `docs/farah-charter-literature` (PR #8) | 3 | 5 Dec | Farah |
| `feature/zeyad-rule-engine` | 6 | 4 Dec | Ziad |

## 6. Regenerating

```bash
git log --reverse --numstat --date=short --format='@@%h|%ad|%an|%P|%s'
```

This is the raw log the CSV was built from. Run it again after the final merges on 16 Dec to bring the numbers up to date.
