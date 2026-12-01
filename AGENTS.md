# NetGuardian development instructions

## Authority and current boundary

Repository: `D:\Campus\CSI201_CW2`; GitHub: `userzsy/CSI201_CW2`.
Current authorized scope: **Phase 11 final coursework code audit and code freeze**,
approved2026-12-01, baseline aefad28d1146628c20e832cdeb8b008725db7f50.
Use only CSI201_CW2_Ubuntu; preserve all305 existing test methods/assertions.
Audit the original11-page PDF, all production/tests,94 RTM rows, Phase9/10 raw
evidence and independently recalculate performance. Final guides/manifests/statistics,
dual-environment regression, limited native smoke, commit/push, optional new final
tag and CSI201_CW2_Final_Validated snapshot are authorized. The report evidence
package at D:\Campus\CSI201_CW2_Report_Materials is also explicitly authorized;
copy genuine originals with provenance, without writing the formal report.
Keep production/tests and validated parameters unchanged unless a demonstrated
core defect requires a minimal fix. Preserve all accepted measurement limitations.
No installs/upgrades, original VM/OVA/snapshot modification, broad refactor,
course topology/policy changes, formal report/video/ZIP or Learning Mall upload.
Stop after Phase11 code freeze and evidence-package handoff; no automatic next work.
See [Phase10 report](docs/phase10-performance-validation.md).
Historical boundaries below are superseded only within this explicit approval.
Never infer approval for the next phase from completion of the current one.

The authoritative coursework source is `docs/reference/Coursework_II.pdf` (11 pages).
Use physical PDF page numbers, which agree with the printed numbers, when citing it.
The user's current instructions take precedence over project workflow guidance; report
source conflicts rather than silently rewriting the coursework.

## Permanent rules

1. Read this `AGENTS.md` before changing project files.
2. Read the relevant original pages of `docs/reference/Coursework_II.pdf`; summaries do not replace the PDF.
3. Follow the original coursework requirements strictly; distinguish explicit requirements, proposed decisions, and unresolved issues in documentation.
4. Develop only one explicitly approved phase at a time.
5. Never automatically proceed to another phase; present the completed phase for review and obtain explicit user approval for each new phase.
6. Preserve the five required modules: `topology.py`, `controller.py`, `traffic_generator.py`, `monitoring.py`, and canonical `experiment.py` under `Codes/`.
7. Use Python 3 and target the module-provided Ubuntu VM; Windows is currently for local development only.
8. Prefer Python standard-library functionality where it satisfies the requirement.
9. Do not install additional third-party packages without authorization; coursework additionally requires teaching-team permission (PDF p.8).
10. Isolate Ryu, Mininet, and Open vSwitch dependencies where practical; pure modules must remain importable without them.
11. Design pure Python logic for local unit testing, with adapters for environment-dependent operations.
12. Preserve all specified IP and MAC addresses exactly as Table 1, p.1.
13. Preserve the exact topology in Fig.1, p.2, including controller endpoint `127.0.0.1:6633`; do not substitute a different port silently.
14. Maintain a separate MAC-to-port learning table per switch/datapath.
15. Enforce the specified Layer-3 communication policies, including h6 to h7 denial while preserving h6 to non-protected hosts; do not silently extend Table 2.
16. Use `idle_timeout=5` for all dynamically installed flow entries, excluding table-miss. Resolve its interaction with mitigation recovery explicitly.
17. Identify TCP flows by the complete directional five-tuple: source IP, destination IP, source TCP port, destination TCP port, and transport protocol.
18. Prevent broad forwarding rules from bypassing observation of new TCP flows; review all overlapping matches and priorities before enabling IDS.
19. Avoid duplicate new-flow counting from retransmissions, repeated Packet_In, statistics, reverse traffic, and observations on multiple switches. Document the lifetime/reuse semantics; these are engineering choices, not extra PDF requirements.
20. Integrate Packet_In and OpenFlow statistics correctly, with explicit ownership of counting, confirmation, and interval boundaries.
21. Use higher-priority mitigation DROP rules and finite timeout recovery; verify effective blocking and eventual expiry in Ubuntu.
22. Preserve legitimate communication with h7 during mitigation.
23. Generate only genuine experimental results from the team's actual implementation and experiments.
24. Never fabricate or alter screenshots, CSV files, graphs, or performance measurements as experimental evidence. PDF p.8 prohibits generative-AI-created visual evidence for submission; use the team's implementation/results and permitted conventional tools, and acknowledge AI use as required.
25. Clearly distinguish local static/unit checks from Ubuntu integration tests; Windows checks cannot establish Mininet, Ryu, OVS, or network correctness.
26. Document every additional Python module in the coursework report, including `config.py`, `policy.py`, `flow_tracker.py`, `tcp_server.py`, `runtime.py`, and `__init__.py` if submitted.
27. Avoid unnecessary code duplication, abstractions, files, and dependencies.
28. Maintain consistent public interfaces and schemas in `docs/interface-contracts.md`; update affected documentation within the approved phase.
29. Centralize configuration in `config.py`; avoid scattering addresses, policies, timeout values, or output paths.
30. Record design decisions, source page references, and unresolved issues in the architecture/plan. Never present a proposed numeric threshold or measurement definition as supplied by the coursework.
31. Do not commit or push without explicit approval. GitHub repository creation was separately authorized; it did not authorize a commit or push.
32. Never modify files outside this repository. Reading the source PDF and copying it into this repository is authorized; preserve the external original. Never modify CSI201_CW1 or other repositories.
33. Never modify supplied Docker configuration without a justified requirement and applicable authorization. No Docker configuration is present in Phase 0; do not create Docker images/environments or a replacement for the course VM.
34. Never claim unperformed tests passed. Log exact checks, environment, date, outcome, and pending evidence in `docs/local-validation-log.md`.

## Surgical working procedure

- Before editing, check working directory, `git rev-parse --show-toplevel`, `git status`, current branch, and `git remote -v`. Expected root is this repository, origin is CSI201_CW2, and branch is `main`. Stop on a mismatch before making project changes.
- Inspect existing files and user changes before writing. Preserve user data, the verified PDF, Git history, and unrelated formatting. Do not delete, overwrite, or discard uninspected files.
- State assumptions and a short plan with verifiable outcomes. Raise critical ambiguity before dependent implementation. Choose the smallest implementation that meets the approved scope.
- Keep each changed line tied to the request. Remove only unused code introduced by the current changes; report unrelated problems separately.
- Do not configure WSL, Ubuntu VMs, Docker, adapters, proxies, VPNs, OS settings, or system-wide Python. Do not install Mininet/Ryu/OVS on Windows. Use currently available tools.
- Do not run real OpenFlow/network experiments without the authorized course environment. Do not generate sample result files that could be mistaken for real evidence.
- Before a phase handoff, cross-check the PDF, RTM, interface contracts, appropriate tests, and Git status. Report limitations and wait for explicit approval for the next phase.
- During Phase 0, no functions, classes, imports, constants, algorithms, handlers, executable statements, network operations, or test implementations are permitted in Python skeletons; only a short module docstring is allowed.

## Runtime and evidence safeguards for later approved phases

All newly written or substantially modified Python code, including tests, must
contain meaningful Chinese explanations from the start. Keep API names and
standard English technical terms. Module docstrings explain responsibility,
dependencies and module relationships; non-trivial classes explain purpose and
important attributes; public function docstrings state parameters, return value,
exceptions and side effects in a consistent format. Inline comments explain
non-obvious decisions, source constraints, ports/DPIDs, injection and lifecycle
failure behavior. Cite existing RTM IDs/PDF pages where useful. Avoid comments
that merely repeat assignments. This rule applies to every later phase as well.

Task 1 baseline all-host `pingall` uses the permitted laboratory learning switch;
Task 2 replaces it with the team's controller and intentionally blocks h6 to h7.
Do not claim policy-enabled `pingall` must show universal connectivity.
Use lowercase `experiment.py` for development, imports, commands and submission
inventory: the user explicitly closed this internal naming decision on2026-11-24.
The PDF p.5/p.6 experiment.py/Experiment.py discrepancy and historical audits remain
unchanged; no teaching-team confirmation is claimed. Never create case-only duplicates.

Five independent performance runs and all four metric averages are mandatory;
standard deviation is optional (p.5). Do not use placeholders as measurements.
All members must understand, evaluate, test, verify, and explain AI-assisted work;
collaboration and sharing are restricted to the registered team (p.8). Keep this
coursework repository private unless the user explicitly authorizes a change after
considering these requirements.

For long-running asynchronous operations, empty `write_stdin` polls use
`yield_time_ms >= 180000` (prefer 300000); `functions.wait` uses at least 180000.
The outer `functions.exec` yield must exceed the longest nested tool wait by at
least 30000 ms. Interactive non-empty input is exempt. Do not poll merely to
announce that unchanged work is still running.
