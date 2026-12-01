# Phase12 — Final Compliance, English Documentation and GitHub Audit

## A. Coursework compliance

**APPROVED WITH DOCUMENTED LIMITATIONS.** This is a code-quality/compliance review, not a formal Coursework Report or completion of the entire submission. Audit baseline: Phase11 main `8b1b9ce17230e212d6055784ee1c0506b435843b`, not Phase10. No execution logic, runtime strings, signatures, assertions, numeric settings or metric definitions changed. The authorized change is English explanatory comments/docstrings in all 23 Python files, plus necessary current documentation/manifests/source references.

The original eleven PDF pages were freshly extracted and read directly. Figure1 on page2 was freshly rendered and visually checked. Original PDF SHA256 is `d0d4a11f04db0f58383ac24ff52af58b3dc6b4262edccfadc7a4db8b75d6c941`; the source is unchanged. Physical/printed page numbers agree. The PDF does not prescribe an English comment ratio: this is the user's Phase12 quality requirement.

| Area / marks | Original pages | Result | Direct implementation and evidence |
|---|---|---|---|
| Task1 / 8 | 1–2,9 | COMPLIANT | Eight exact Table1 IP/MAC /16 hosts, three switches, ten data links, s1–s2–s3, c0=127.0.0.1:6633, real Mininet API and OF1.3. Phase9 T1-002 first baseline pingall56/56 under permitted simple_switch_13; actual nodes/net/dump/flows. |
| Task2 / 12 | 3,9–10 | COMPLIANT | Team Ryu controller, per-DPID learning, IPv4 policy, h1–h5→h7 allowed, h6→h7 denied while h6→other works. Dynamic idle5 and persistent table-miss verified in Phase9 T2-002. |
| Task3 / 10 | 3–4,10 | COMPLIANT WITH LIMITATIONS | Actual ICMP, persistent TCP, configurable rate/duration/destination/port and h8 distinct connections; all-switch flow/port statistics, timestamped CSV and two labelled graphs. TCP_INFO logical-segment rate/capture limitations remain; normal/high discussion is still a formal Report obligation. |
| Task4 / 12 | 4–5,10 | COMPLIANT WITH LIMITATIONS | Directional five-tuple, initial-SYN candidate plus complete ingress statistics confirmation, fixed-window count/W and strict > threshold, required ALERT fields, scoped higher-priority DROP, real blocking/legitimate continuity/finite recovery. Full chain appears in the same Phase10 functional run; window/threshold formal justification remains pending. |
| Task5 / 8 | 5,10–11 | COMPLIANT WITH LIMITATIONS | One full functional integration and five independent native runs with four metrics, means and sample SD. Independent raw recomputation below; frozen active/detection/Barrier boundaries retained. Formal Report table/discussion pending. |
| Python3 / complete Codes | 6,8 | COMPLIANT WITH LIMITATIONS | Eleven necessary production modules; Python3.8 parsing and native execution. Final ZIP is not created. Auxiliary module purpose is in the manifest/materials; explanation in the formal Report remains pending. |
| Software/libraries | 8 | COMPLIANT WITH LIMITATIONS | Only standard-library/project imports plus course Mininet/Ryu and OVS/Linux tools. No Phase12 installs/upgrades. Python3 Mininet followed the authorized Lab installation method; historical package/kernel changes remain recorded, without invented cause or teacher approval. |
| Report, Video, ZIP, upload | 6–8 | NOT YET APPLICABLE | Excluded from this phase and still pending, not waived. Six body pages plus cover, IEEE double column, named PDF and required sections; ten-minute meaningful all-member video; exact Codes/Report/Video ZIP and Learning Mall submission. |
| Integrity/AI/team duties | 8 | COMPLIANT WITH LIMITATIONS | Audited experimental files and conventional graphs are genuine and hashed; repository remains Private. Member understanding, critical evaluation, team-only conduct and AI acknowledgment require the team's completion/attestation. No generated visual evidence is substituted. |

All 94 RTM requirements and original page references were checked individually. The external `Compliance/rtm-final-compliance.csv` records each requirement, component, current status and reason. Counts: {'COMPLIANT': 59, 'COMPLIANT WITH LIMITATIONS': 12, 'NOT YET APPLICABLE': 23}. NOT YET APPLICABLE means an outstanding formal/human/submission obligation outside this phase, not coursework completion. T3-14, T4-16, T5-14 and T5-15 explicitly remain pending. Obsolete “actual evidence pending” wording in unit-support links was corrected to reference the real Phase9 records; requirement text was preserved.

The original PDF uses lowercase experiment.py on page5 and Experiment.py on page6. The user chose lowercase; there is one actual lowercase file, no case-only duplicate and no claimed teacher confirmation. Report and Code each contribute50%; no grade is self-awarded. The p.1 deadline is a transcribed source fact, not a live Learning Mall check.

## B. English comment audit

11 production and 12 test files were inspected and changed. All module/class/function docstrings and explanatory comment tokens are now English. Technical details, parameters, returns, errors, side effects, resource ownership, window/generation semantics and existing RTM references are retained. All AST-discovered classes/functions have docstrings. Long explanations are wrapped; no new architecture, redundant abstraction or test-count inflation was introduced.

| Category | Files | Physical lines before→after | Code lines | Comment-only lines | Docstring lines before→after | Inline comments | Docstrings | Comment tokens | Classes | Functions | Test methods |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Production | 11 | 3921→4198 | 2830 | 41 | 672→949 | 15 | 194 | 56 | 31 | 152 | 0 |
| Tests | 12 | 4379→4872 | 3339 | 3 | 529→1022 | 0 | 465 | 3 | 35 | 418 | 305 |

Line categories are disjoint: true docstring spans first, then blank lines, tokenize-confirmed comment-only lines and remaining code; inline comments overlap code and are listed separately. Functions include methods/nested functions, excluding lambdas. The corrected tokenizer counts two lines inside multiline executable strings as code, whereas the Phase11 line-prefix heuristic counted them as comments; this explains the historical tests3337/5 versus current3339/3 code/comment-only split. It does not reflect a logic change.

Total: 659 docstrings and59 comments. Remaining Chinese explanatory tokens: **0**. All existing RTM-ID sets were checked against before/after text with no lost IDs. There are194 preserved non-docstring string constants containing Chinese, including runtime messages/test fixture strings; these were intentionally retained because translating them would exceed the comment-only scope.

Examples: `validate_network_config` now explains pure validation, CIDR input, None return, ValueError context and absence of network effects in English. `packet_in_handler` preserves learn→policy→forward ordering, candidate-only IDS observation and Packet_Out bypass prevention. `_parse_tcp_info` preserves the Linux UAPI/data-versus-total boundaries. Test module explanations clearly distinguish doubles/fixtures from real network proof. Old “Ubuntu pending” commentary was updated to point to independent native records without promoting mocked observations to native evidence.

## C. Code integrity

Before bytes were preserved outside the repository before edits. The transformation changes only actual first module/class/function docstrings and tokenize COMMENT spans. Python3.8 AST parsing passes for every file. The semantic comparison strips only those true docstring nodes and position attributes, retaining imports, calls, conditions, assignments, defaults, type comments, runtime literals, assertions and test structure. Runtime string sequences, all nonstring code tokens and special directives are separately compared. No runtime use of __doc__/inspect.getdoc was found; argparse descriptions are explicit unchanged strings.

| File | AST equality | Runtime strings / code tokens / directives |
|---|---|---|
| Codes/__init__.py | PASS | PASS / PASS / PASS |
| Codes/config.py | PASS | PASS / PASS / PASS |
| Codes/controller.py | PASS | PASS / PASS / PASS |
| Codes/experiment.py | PASS | PASS / PASS / PASS |
| Codes/flow_tracker.py | PASS | PASS / PASS / PASS |
| Codes/monitoring.py | PASS | PASS / PASS / PASS |
| Codes/policy.py | PASS | PASS / PASS / PASS |
| Codes/runtime.py | PASS | PASS / PASS / PASS |
| Codes/tcp_server.py | PASS | PASS / PASS / PASS |
| Codes/topology.py | PASS | PASS / PASS / PASS |
| Codes/traffic_generator.py | PASS | PASS / PASS / PASS |
| tests/test_config.py | PASS | PASS / PASS / PASS |
| tests/test_controller.py | PASS | PASS / PASS / PASS |
| tests/test_experiment_orchestration.py | PASS | PASS / PASS / PASS |
| tests/test_flow_tracker.py | PASS | PASS / PASS / PASS |
| tests/test_ids_controller.py | PASS | PASS / PASS / PASS |
| tests/test_monitoring.py | PASS | PASS / PASS / PASS |
| tests/test_performance_metrics.py | PASS | PASS / PASS / PASS |
| tests/test_policy.py | PASS | PASS / PASS / PASS |
| tests/test_tcp_packet_rate.py | PASS | PASS / PASS / PASS |
| tests/test_tcp_server.py | PASS | PASS / PASS / PASS |
| tests/test_topology_config.py | PASS | PASS / PASS / PASS |
| tests/test_traffic_generator.py | PASS | PASS / PASS / PASS |

Exact before/after SHA256, semantic hashes, per-file counts and API line numbers are in external `Source_Audit/english-ast-audit.json` and `reviewed-code-manifest.json`. All305 test methods/assertions are preserved; no tests were added or removed. All11 necessary production modules are in [the refreshed submission manifest](final-submission-code-manifest.md). The current [operation guide](final-operation-guide.md) uses the reviewed guest path and actual interfaces.

Eight actual Windows --help checks (direct script and package entry for traffic_generator, monitoring, experiment and tcp_server) pass without network creation. topology.py has no --help parser; its real entry creates a network, so it was not invoked as a help check. Production has no mock fallback, hardcoded Windows private paths, tests/docs import dependency, prefilled result data or newly introduced third-party dependency. No unrelated code was deleted. Existing command/process/network cleanup uses owned handles, not global pkill/mn -c.

## D. Validation and original evidence

- Windows Python3.12.14: **305/305 PASS, 2.989 s; no failures, errors or skips**; compileall PASS.
- Ubuntu Python3.8.10: **305/305 PASS, 1.066 s; no failures, errors or skips**.
- Reviewed Codes-only native smoke: **PASS**; actual evidence under `Native_Smoke/` and `Raw_Logs/native-validation.log`.

Two validation-harness attempts are preserved: the first full Ubuntu run had304 passes and one missing-README error because the transfer omitted four documents; after guarded transfer, all305 passed in1.066s. A first native-only check read OVS connection-status metadata immediately and failed while controller event/MAC records already showed the three connected datapaths. The finite rerun waited up to12s for actual OVS status and then passed. Both attempts retained original logs and cleanup evidence; no production/test logic was changed or failed result relabelled.

The finite native check uses real Mininet, Ryu and OVS: eight distinct Linux host network namespaces, ten real virtual links, three OF1.3-connected switches, actual OVS flow dumps, ICMP and normal TCP/TCP_INFO plus the public controlled-connection CLI. It checks manual h7 start/stop using Mininet `px` (statement) and `py` (expression) and quoted host names to avoid CLI token substitution. It does not repeat the full IDS evaluation or five performance runs. The isolated application copy contains only Codes; the external wrapper is validation orchestration, not a runtime dependency. Owned processes/links/bridges/namespaces/listener are checked after cleanup; the pre-existing disconnected legacy s1 definition is restored separately.

| Environment | Python / Mininet / Ryu | OVS | Kernel | Evidence |
|---|---|---|---|---|
| Phase9 |3.8.10 /2.3.0.dev6 /4.34|2.13.5|5.15.0-46|Task1–4 formal native validation|
| Phase10 |same|2.13.8|5.15.0-46|Full functional integration and all five performance runs|
| Phase11/12 current |same|2.13.8|5.15.0-139|Regression and limited native compatibility checks only|

Historical dpkg logs place the OVS change before Phase10 deployment; actor/cause remain unproved. No Phase12 install, upgrade, downgrade, SSH service or security change is performed. Current environment facts are retained in `Environment/versions.txt`; historical metrics are not relabelled as measurements on the new kernel.

Fresh original-hash checks pass: Phase9 native manifest103, Phase10 functional26 plus performance93, Phase10 evidence manifest264, and pre-refresh Report Materials manifest362. These overlapping counts are not summed as unique files. Twenty graphs rebuilt from actual historical CSV match the original SVGs after EOL normalization. The newly reviewed production AST remains the measured baseline; changing explanatory text does not invalidate genuine archived measurements.

The Phase12 recomputation reads original RTT samples, complete network entry snapshots and correlated integer-nanosecond journal events using an independent Fraction/Decimal implementation, not project metric helpers or copied prompt numbers. The audit implementation is preserved and its fresh outputs are in `Performance_Audit/recalculation.json`.

| Metric | Five-run mean | Sample SD (n−1) |
|---|---:|---:|
| Average RTT (ms) | 3.704560 | 1.616645 |
| Active entries peak | 106.000000 | 0.000000 |
| Detection (ms) | 9425.723586 | 22.542947 |
| Barrier confirmation (ms) | 2.894278 | 0.595183 |

Accepted limitations remain unchanged: ordinary TCP can undershoot target (maximum observed about11.25%); TCP_INFO counts logical Linux data segments, not physical NIC PPS; one final auxiliary Phase9 pcap tail is incomplete while TCP_INFO records are intact; auxiliary rule_role classification is limited; detection includes worker startup/window phase/statistics grace; mitigation timing ends at ordered Barrier confirmation, not first packet drop; active entries are the peak complete three-switch non-table-miss sum rather than unique TCP tuples; initial RTT is higher, with cause not independently isolated. No tuning or repeated diagnosis was undertaken to improve numbers.

## E. GitHub synchronization and freeze

The final containing commit, local/main/origin/main/remote main identities, full tree/blob audit, tag objects, Private status, clean-worktree status and snapshot UUID are saved in the independent external `Environment/final-handoff.json` and `Remote_Audit/remote-integrity.json`. This report does not self-reference its containing SHA.

The release procedure uses an independent temporary bare fetch from GitHub, compares every tracked path, mode and canonical Git blob, independently computes SHA256 for each blob and requires the full tree ID to match. This covers all23 Python files and all necessary docs, including this report. It distinguishes canonical blobs from CRLF working bytes. Successful push or matching tracking refs alone is not accepted as remote file integrity proof. Audit outputs remain external to avoid cyclic tracked hashes.

Preserve existing annotated `cw2-code-final` and its Phase11 target unchanged. If all checks pass and the name is absent, create a new annotated `cw2-code-final-reviewed` pointing to the final Phase12 commit. Preserve all six earlier VM snapshots and create CSI201_CW2_Final_Reviewed only after normal shutdown and verified final native deployment. Do not force-push, rewrite history, move old tags or change repository visibility.

## F. Report readiness and source references

The external `D:\Campus\CSI201_CW2_Report_Materials` retains the original Task1–5 raw copies and historical Phase11 source/notes. Current reviewed source is separately copied to `02_Implementation/Final_Reviewed_Source`; all25 selected qualified API anchors/excerpts have refreshed lines and source SHA. `module-code-notes-phase11-historical.md` remains historical. Current source manifest, English/AST audit,94-row compliance CSV, genuine regression logs and current guides/report are supplied as Phase12_Reviewed additions with provenance.

Historical experiment sources and hashes are not silently rewritten to current source text. Current and historical test durations are explicitly separate rounds. Task3 graphs remain from Phase9 traffic runs; the main Task4 chain remains one Phase10 functional run, with the separate Phase9 screenshot labelled corroboration; Task5 retains five independent runs. No missing screenshot is fabricated or replaced with a generated visual. A refreshed materials manifest covers included files, excluding itself and final handoff metadata to avoid self-reference.

The team must still write its own formal six-page IEEE Report including auxiliary modules, related work/references, measured analysis and T3-14/T4-16/T5-14/T5-15; supply cover identities/contributions and AI acknowledgment; understand/explain all code; make the ten-minute all-member Video; package/test the final ZIP; and submit through Learning Mall. Materials readiness does not complete those tasks.

## G. Final verdict and stop

**APPROVED WITH DOCUMENTED LIMITATIONS.** No new substantiated functional defect or code omission was found. All accepted measurement, environment and PDF-case limitations remain explicit. Approval applies to the reviewed code and its audited evidence, not a promised grade or a completed Coursework submission. Stop after Phase12 handoff; no new feature development, optimization, parameter change, formal Report, Video, final ZIP or upload.
