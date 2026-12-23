# Chapter: Dataset Provenance

Author: Ziad Ahmed (Student 1) · CN5010 Phase 3, Step 2 · Code: `src/soc_triage/ingest/datasets.py`, `src/soc_triage/ingest/generator.py`

## 1. Where the data comes from

Every alert in this project was produced by code in this repository. No real logs, users, organisations or malware were used, and nothing was downloaded. The rules come from `CONTRIBUTING.md` §6 and are enforced in `config.yaml`:

- **IP addresses** come only from the documentation ranges in RFC 5737 (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24), which are never routed on the internet.
- **Domains** are only `example.com` or `.test`.
- **File hashes** are random hex strings. The "known-bad" list `data/ioc/fake_iocs.txt` holds 12 of them, made with `secrets.token_hex(32)`. None is the hash of a real file.
- **No network access.** Ingest refuses to run unless `safety.network_access` is `false` and `safety.synthetic_data_only` is `true`.

## 2. The files

| File | Rows | Malicious | Made by | Seed | Purpose |
| --- | --- | --- | --- | --- | --- |
| `dev_alerts.json` | 400 | 66 (16.5 %) | `datasets.py` | 4201 | Development checks. The weights were tuned earlier, on a generator set (see §4) |
| `heldout_test_alerts.json` | 600 | 91 (15.2 %) | `datasets.py` | 4202 | Final evaluation only |
| `synthetic_alerts.csv` / `.json` | 216 | 36 | `generator.py` | 42 | Sample data for setup, demo and tests |
| `synthetic_mixed_faults.csv` | 26 | – | `generator.py` | – | One example of each common fault, for quarantine tests |
| `data/ioc/fake_iocs.txt` | 12 hashes | – | `secrets.token_hex` | – | Fake indicator-of-compromise list |

Both seeds come from the single `project.seed` (42) in `config.yaml`: the dev seed is 42 × 100 + 1 and the held-out seed is 42 × 100 + 2.

## 3. How the evaluation files are generated

`datasets.py` models one small organisation (12 users, 12 workstations, 6 servers) over four to five days. Most alerts are normal background activity: logins, processes, web traffic, DNS and firewall connections, 90 % of them in working hours. On top of this it plants ten attack scenarios, each with its MITRE ATT&CK technique and a correct priority:

| Scenario | Priority | Dev | Held-out |
| --- | --- | --- | --- |
| IOC execution, exfiltration, successful brute force | P1 | 8 | 10 |
| Brute force, password spray, off-hours admin, impossible travel | P2 | 26 | 48 |
| Port scan, rare tool, slow port probe | P3 | 32 | 33 |

The slow port probe is a deliberate false negative: it stays below any 5-minute scan window. The generator also plants benign "traps" that look like attacks but are not: nightly admin patching on every server, an authorised vulnerability scanner, nightly multi-GB backups, business travel and login typos. They give the evaluation realistic false positives to measure.

Raw `severity` is noisy on purpose, like a real SIEM. Each scenario's base severity is kept 60 % of the time, lowered one level 25 % of the time and raised one level 15 % of the time.

## 4. Keeping the test set independent

- **Separate data.** Dev and held-out use different seeds and different weeks (9–12 Nov and 16–20 Nov 2026). They share scenario types but not instances: no attacker IP and no attack row appears in both files.
- **No hints in the ids.** Ids are given after sorting by time, so neighbouring ids do not reveal which alerts belong to one attack.
- **Guarded use.** The triage command refuses the held-out file unless `--allow-heldout` is passed, which only the final benchmark does. The weights were tuned on 7 Dec, before these files existed, on a 400-alert set from `generator.py` (seed 42, SHA-256 `ee4e40d3…9d77d15`, log in `docs/tuning/tuning_run_2026-12-07.json`). Neither file here was used for tuning.
- **Independent sample data.** Until 12 Dec, `generator.py` planted the same attacks for every seed, so any stand-in "held-out" set repeated the dev attacks. It now draws users, hosts, IPs, times and counts from the seed. Seed 42 is kept as it was, so the sample files and earlier tests did not change.

## 5. Reproducing the data

```bash
python -m soc_triage.ingest.datasets     # dev and held-out files
python -m soc_triage.ingest              # sample and fault files
```

Both commands rebuild the committed files byte for byte. Each load records the SHA-256 of the data and of `config.yaml` in the `runs` table, and the evaluator copies them into every run manifest. Git keeps the data files byte-exact on every operating system (`.gitattributes`: `data/** -text`), so the hashes below are the same on Windows, macOS and Linux:

| File | SHA-256 |
| --- | --- |
| `dev_alerts.json` | `eb37c900249801e578633555303ed1385f2f9f8de2ea2aebdf04e7c19e026117` |
| `heldout_test_alerts.json` | `862f6129758a84a86825abeb6e6033092a587b8f598b7a8fe4a6837e16bd2d86` |
| `synthetic_alerts.json` | `f2c88f67a260847f7098b72ec81e04778b8e7d22f773999533c3ba2013907014` |

## 6. History

| Date | Change | Author |
| --- | --- | --- |
| 5 Dec 2026 | Sample generator, fault file and validator | Adham |
| 11 Dec 2026 | Dev and held-out evaluation datasets, fake IOC list | Ziad |
| 12 Dec 2026 | Generator attacks follow the seed | Ziad |
| 14 Dec 2026 | Data files byte-exact on every OS | Ziad |

## 7. Limitations

- The data is synthetic, and we designed the scenarios ourselves, which may favour rules written with the same patterns in mind. Results show how the method behaves on these patterns, not on real network traffic.
- Some scenarios are rare: the rare-tool scenario has one alert in dev and two in the held-out set, so per-scenario results for it are not reliable.
- Countries are coarse (one point per country), so impossible travel is approximate.
