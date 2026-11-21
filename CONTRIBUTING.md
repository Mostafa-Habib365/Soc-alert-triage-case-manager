# Contributing

Team: Farah (lead), Adham, Zeyad, Mostafa, Ahmed.

These rules keep our Git history clean, because the viva marks each person on work they can show they wrote.

## 1. Golden rules

1. **Never push to `main`.** All work goes through a pull request (PR).
2. **Commit your own work from your own GitHub account.** The contributions log is built from `git log`.
3. **One task = one branch = one PR**, linked to its issue.
4. **Synthetic data only.** No real logs, customer data, malware, live IOCs, scans, or network calls. See section 6.

## 2. Branches

```
feature/<name>-<short-task>     new work       e.g. feature/zeyad-bruteforce-rule
fix/<name>-<short-bug>          bug fix        e.g. fix/adham-timestamp-parse
docs/<name>-<topic>             docs only      e.g. docs/mostafa-user-guide
```

Always branch from an up-to-date `main`:

```bash
git checkout main && git pull
git checkout -b feature/<name>-<task>
```

## 3. Commit messages

Format: `<type>: <what changed>` (imperative, max 72 characters).

| Type | Use for |
| --- | --- |
| `feat:` | new behaviour |
| `fix:` | bug fix |
| `test:` | adding or changing tests only |
| `docs:` | documentation only |
| `refactor:` | code change with no behaviour change |
| `chore:` | tooling, dependencies, config |

Examples: `feat: add brute-force rule with configurable window` · `test: cover duplicate alert ids in quarantine`.
Mention the issue in the body: `Refs #12`, or `Closes #12` in the PR.

## 4. Pull requests

- Fill in the PR template (it opens automatically).
- Tests must pass locally: `pytest` and `ruff check .`
- **One approval** is needed, from your assigned reviewer:

| Author | Reviewer |
| --- | --- |
| Farah | Ahmed |
| Adham | Farah |
| Zeyad | Adham |
| Mostafa | Zeyad |
| Ahmed | Mostafa |

- The reviewer runs the code, not just reads it. Leave at least one comment (a question counts).
- Merge with **Squash and merge**, then delete the branch.
- Changing a module interface in `docs/architecture.md` §4 also needs Farah's approval.

## 5. Definition of done

A task is done when:

- [ ] code + tests are merged to `main`
- [ ] tests include at least one normal, one malformed and one edge case where relevant
- [ ] new config values are in `config/config.yaml` and validated in `config.py`
- [ ] new fields are added to the data dictionary
- [ ] the issue is closed by the PR

## 6. Safety rules (course requirement)

- Data: only our seeded synthetic generator or instructor-provided offline files.
- IP addresses only from documentation ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`. Domains only `example.com`, `example.org` or `*.test`.
- No code that resolves DNS, sends HTTP requests, scans ports or blocks traffic. "Containment" is only a recorded recommendation.
- No API keys, passwords or tokens in the repo, ever.

## 7. Weekly rhythm

- **Sunday sync (30 min):** plan the week and move issues on the board.
- **Thursday sync (30 min):** each person demos progress and flags blockers.
- Notes go in `docs/meetings/YYYY-MM-DD.md` using the template.
