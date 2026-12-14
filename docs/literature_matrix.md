# Related-Work Literature Comparison Matrix

Owner: Farah · Status: Phase 1 (v1) · Last updated: 2026-12-05

**Scope:** SOC alert fatigue and context-aware alert triage, peer-reviewed, 2020–2026

**Verification:** Every entry below was checked against a publisher, DOI registry (Crossref/OpenAlex), or the venue's own page on 5 Dec 2026. DOIs and page ranges come from those records. Summaries are based on the abstracts and, where noted, the full text. Before final submission, each student citing a paper should open it and confirm the specific claim they use.

## A. Summary matrix

| # | Paper (short) | Year · Venue · Type | Problem | Method | Data | Compared with / key result | Strengths | Limitations | Relevance to our app |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Vielberth et al., *SOC: A Systematic Study and Open Challenges* | 2020 · IEEE Access 8 · Systematic literature study | SOC research is fragmented; no shared view of building blocks | Literature survey; derives SOC building blocks (people, process, technology, governance) and open challenges | Published literature | Finds research has focused on people and technology and neglected the processes linking them | Broad, well-cited framing of the SOC | No empirical system or metrics | Problem context; supports our process focus (case lifecycle, audit log) |
| 2 | Hassan, Bates & Marino, *Tactical Provenance Analysis for EDR* (RapSheet) | 2020 · IEEE S&P · System + evaluation | EDR tools raise many false alarms; alerts are hard to validate from low-level logs | Builds tactical provenance graphs linking alerts; scores them using the longest sequence that follows MITRE ATT&CK tactic (kill-chain) order | 34 enterprise hosts for one week: ~40M events, 58,096 alerts, 3 simulated attack campaigns (APT29, APT3, custom CALDERA) | Threshold keeping all 5 truly malicious graphs removed 97.8% of false-alarm graphs | Directly uses ATT&CK tactics to rank alerts; real enterprise telemetry | Needs kernel-level provenance logs; simulated attacks; offline only | Precedent for tagging every rule with **ATT&CK** and for linking related alerts before scoring |
| 3 | Ban, Ndichu, Takahashi & Inoue, *Combat Security Alert Fatigue with AI-Assisted Techniques* | 2021 · ACM CSET '21 · Workshop paper | SIEMs produce floods of false alerts from many products | ML alert-screening scheme plus visualisation tools to separate real threats from false alarms | Alert dataset from an enterprise SOC | Reports 99.598% recall on highly critical alerts with a 0.001% false-alarm rate | Real SOC data; focuses on critical-alert recall, as we do | Proprietary data; ML model less transparent; short workshop paper | Supports **recall on malicious alerts** as a primary metric (H1) |
| 4 | Alahmadi, Axon & Martinovic, *99% False Positives* | 2022 · USENIX Security · Qualitative user study | How SOC analysts experience alarm quality and false positives | Online survey (20 practitioners) + interviews (21 practitioners) | Practitioner responses | Most "false positives" are benign triggers; validation causes burnout; good alarms should be Reliable, Explainable, Analytical, Contextual, Transferable | Grounded in analyst experience | Qualitative; no system built | Motivates our **"why it fired" explanation** columns and benign near-miss cases in the evaluation data |
| 5 | van Ede et al., *DEEPCASE: Semi-Supervised Contextual Analysis of Security Events* | 2022 · IEEE S&P · System + evaluation | Single events rarely show maliciousness; operators drown in events | Deep-learning model uses the sequence of preceding events (context) to group events and decide which need manual inspection | Real-world security event data (check the paper's Section on datasets before citing specifics) | Filters 86.72% of events automatically; cuts manual workload by 90.53%; underestimates risk in <0.001% of cases | Shows context reduces workload substantially; explanations via attention | Needs a trained neural model and labelled history | Precedent for our **repeat factor** and the **workload-reduction** metric (H3) |
| 6 | Liu et al., *RAPID: Real-Time Alert Investigation with Context-aware Prioritization* | 2022 · ACSAC · System + evaluation | Alert overload; triage tasks overlap and priorities change as context arrives | Provenance-based tracking that links alerts causally and propagates priorities between them in real time | 1 TB DARPA Transparent Computing dataset (411M events, 3 attack campaigns) | Up to 99% less time to uncover all major attack traces; up to 1,000× space efficiency | Dynamic re-prioritisation; does not depend on a threat ontology | Needs fine-grained provenance data; heavy infrastructure | Precedent for **correlating detections into cases** by shared host/user |
| 7 | Chhetri et al., *Towards Human-AI Teaming to Mitigate Alert Fatigue in SOCs* | 2024 · ACM TOIT 24(3) · Vision / framework | Alert fatigue persists despite automation | Proposes the A2C framework: AI **automates** routine alerts, **augments** analyst decisions on complex ones, and **collaborates** on novel threats | Conceptual | No empirical evaluation; sets research agenda | Clear human-in-the-loop framing | Not empirically validated | Frames our tool as **augmentation**: rules score and explain, the analyst decides the case status |
| 8 | Jalalvand et al., *Alert Prioritisation in SOCs: A Systematic Survey on Criteria and Methods* | 2024 · ACM Computing Surveys 57(2) · Systematic survey | No unified view of which criteria and methods SOCs use to prioritise alerts | Systematic review of prioritisation criteria (e.g., severity, asset, threat context) and methods (rule-based to ML) | Published literature | Argues severity-only ranking is inadequate; catalogues multi-criteria approaches and gaps | Most direct and recent survey of our exact topic | Survey; no new system | Justifies our **multi-factor score** (severity × weight × asset criticality × repeat) and the **severity-only baseline** (B1) |

## B. Criteria coverage

✔ = clearly used or evaluated · ◐ = partially · – = not addressed

| Criterion used by our app | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| Rule / sensor severity (`severity_base`) | ◐ | ✔ | ✔ | – | – | – | – | ✔ |
| Asset criticality | ◐ | – | – | ◐ | – | – | – | ✔ |
| IOC match (R003) | ◐ | – | ◐ | – | – | – | – | ✔ |
| Repeat / temporal context (repeat factor, windows) | – | ◐ | – | – | ✔ | ✔ | – | ◐ |
| MITRE ATT&CK tagging | – | ✔ | – | – | – | – | – | ◐ |
| Correlation into cases | – | ✔ | – | – | ✔ | ✔ | – | ◐ |
| Human-readable explanation | – | ◐ | ◐ | ✔ | ◐ | – | ✔ | ◐ |
| Open, reproducible data | – | – | – | – | ◐ | ✔ | – | – |
| Comparison against simple baselines (FIFO / severity) | – | – | – | – | – | – | – | ◐ |

Coverage marks are our team's reading of each paper and should be re-checked by whoever cites them.

## C. Research gap (draft wording for the paper)

The reviewed systems that report large workload reductions (RapSheet, DEEPCASE, RAPID, Ban et al.) depend on fine-grained provenance logs, trained deep or machine-learning models, or proprietary SOC data. That makes them hard to reproduce and hard for an analyst to audit. Surveys and practitioner studies (Jalalvand et al.; Alahmadi et al.; Chhetri et al.) call for prioritisation that is multi-criteria, contextual and explainable. We found little work that evaluates a **lightweight, configuration-driven rule set** with **per-detection explanations**, **ATT&CK tagging** and **host/user correlation into cases**, on an **openly reproducible synthetic benchmark**, against the simple orderings many SOC queues still use (arrival order and severity). Our project addresses that narrower gap. It does not claim to beat the published systems above, which were evaluated on different data.

## D. Full references (IEEE style)

[1] M. Vielberth, F. Böhm, I. Fichtinger, and G. Pernul, "Security operations center: A systematic study and open challenges," *IEEE Access*, vol. 8, pp. 227756–227779, 2020, doi: 10.1109/ACCESS.2020.3045514.

[2] W. U. Hassan, A. Bates, and D. Marino, "Tactical provenance analysis for endpoint detection and response systems," in *Proc. IEEE Symp. Security and Privacy (SP)*, San Francisco, CA, USA, 2020, pp. 1172–1189, doi: 10.1109/SP40000.2020.00096.

[3] T. Ban, S. Ndichu, T. Takahashi, and D. Inoue, "Combat security alert fatigue with AI-assisted techniques," in *Proc. Cyber Security Experimentation and Test Workshop (CSET '21)*, ACM, 2021, pp. 9–16, doi: 10.1145/3474718.3474723.

[4] B. A. Alahmadi, L. Axon, and I. Martinovic, "99% false positives: A qualitative study of SOC analysts' perspectives on security alarms," in *Proc. 31st USENIX Security Symp.*, Boston, MA, USA, 2022, pp. 2783–2800.

[5] T. van Ede, H. Aghakhani, N. Spahn, R. Bortolameotti, M. Cova, A. Continella, M. van Steen, A. Peter, C. Kruegel, and G. Vigna, "DEEPCASE: Semi-supervised contextual analysis of security events," in *Proc. IEEE Symp. Security and Privacy (SP)*, San Francisco, CA, USA, 2022, pp. 522–539, doi: 10.1109/SP46214.2022.9833671.

[6] Y. Liu, X. Shu, Y. Sun, J. Jang, and P. Mittal, "RAPID: Real-time alert investigation with context-aware prioritization for efficient threat discovery," in *Proc. Annu. Computer Security Applications Conf. (ACSAC)*, ACM, 2022, doi: 10.1145/3564625.3567997.

[7] M. Baruwal Chhetri, S. Tariq, R. Singh, F. Jalalvand, C. Paris, and S. Nepal, "Towards human-AI teaming to mitigate alert fatigue in security operations centres," *ACM Trans. Internet Technol.*, vol. 24, no. 3, pp. 1–22, 2024, doi: 10.1145/3670009.

[8] F. Jalalvand, M. Baruwal Chhetri, S. Nepal, and C. Paris, "Alert prioritisation in security operations centres: A systematic survey on criteria and methods," *ACM Comput. Surv.*, vol. 57, no. 2, pp. 1–36, 2024, doi: 10.1145/3695462.

[9] National Institute of Standards and Technology, *The NIST Cybersecurity Framework (CSF) 2.0*, NIST CSWP 29, 2024, doi: 10.6028/NIST.CSWP.29.

[10] National Institute of Standards and Technology, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*, NIST SP 800-61r3, 2025, doi: 10.6028/NIST.SP.800-61r3.

[11] The MITRE Corporation, *MITRE ATT&CK Enterprise Matrix*. [Online]. Available: https://attack.mitre.org/

## E. Candidates for Phase 2 (not yet verified – do not cite until checked)

- Kim and Dán, active-learning approach to dynamic alert prioritisation (2022).
- Ghadermazi et al., ML and optimisation framework for CSOC alert management (2024).
- Liu et al., "Context2Vector" for security event triage (2022).
- Jalalvand et al., learning to defer with human feedback for alert prioritisation (2025; arXiv version seen, venue not yet confirmed).
