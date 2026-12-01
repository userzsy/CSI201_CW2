# Implementation plan and requirements traceability

Current authorized scope: **Phase12 final compliance and English documentation audit**,
user 2026-12-01, baseline 8b1b9ce17230e212d6055784ee1c0506b435843b. All 94 requirements
and their original PDF references remain unchanged. Explanatory comments/docstrings
in 11 production and 12 test modules are translated; per-file AST/runtime invariants
protect the Phase9/10 measured logic. All 305 test methods/assertions are preserved.
See [Phase12 audit](phase12-final-compliance-audit.md), [operation guide](final-operation-guide.md)
and [Codes manifest](final-submission-code-manifest.md). No installs, tuning, formal
Report, Video, ZIP or upload. T3-14/T4-16/T5-14/T5-15 remain pending report obligations.
The earlier development entries below are historical; subsequent native validation
and recorded limitations in Phases9–12 supersede their old pending-runtime wording.

## Targeted correction - 2026-11-24

T3-04/F-07/C-13: normal TCP retains its persistent socket/service but now uses
MSS-bounded frame cadence and independent Linux TCP_INFO data/total segment
deltas over actual monotonic duration. Requested target, acknowledged message
rate, observed data/total rates, signed deviation and unavailable/invalid states
are distinct. Code and local tests are implemented; native two-rate validation
is UBUNTU VALIDATION PENDING. No target or message count becomes a substitute
measurement. ICMP/connection-attempt rate semantics and Task4/5 metrics stay intact.

C-01: CLOSED internally by explicit user decision. Development, actual commands,
imports and submission inventory use lowercase experiment.py only. The p5/p6 PDF
discrepancy is preserved; no teaching-team confirmation is claimed. Earlier
requests to defer the internal filename choice are historical, not current gates.

## Source, requirement classes, and evidence

Authoritative source: [Coursework_II.pdf](reference/Coursework_II.pdf), 11 pages,
reviewed in full on 2026-11-23. Page numbers below match physical and printed
pages. **A** = explicit coursework requirement; **B** = engineering proposal;
**C** = unresolved source/measurement/design issue. RTM rows contain class A only;
implementation components and test methods in those rows are proposed, not
additional coursework obligations. Architecture C-01 through C-16 track issues.

The PDF explicitly requires Packet_In processing, dynamic OpenFlow rules, and
statistics; it does not prescribe method names for Flow_Mod/Packet_Out, the
deduplication algorithm, CSV schemas, polling interval, detection threshold,
mitigation duration, or numeric priorities. These are interface/architecture
decisions. New-flow deduplication follows from counting genuinely new five-tuples,
but no particular deduplication procedure is specified in the source.

Task 1 has five specific evidence categories and says no additional screenshots
or connectivity tests are required (p.2). Task 2 needs only one representative
authorized host, not a separate screenshot for every allowed host (p.3).
Task 3 needs exactly the stated scenarios; the PDF says no additional traffic
scenarios are required (p.4). Functional integration is demonstrated once; only
quantitative evaluation must be repeated five times (p.5). Extra engineering unit
checks are useful verification, not invented assessment deliverables.

## Phase 0 - Initialization, analysis, interfaces

Historical phase completed; its verified state and unchanged audit report are
preserved in baseline commit 446745f27fa0b41f5084e425a445ac6f6de70d5f. The original
no-commit/no-push boundary below describes Phase 0 authorization; the later Phase 1
request explicitly authorizes the two-commit synchronization workflow.

- **Objectives:** establish the correct repository; locate/copy/verify the original PDF; extract Tasks 1-5 and submission requirements; design coherent interfaces without implementing them.
- **Files:** AGENTS.md, README.md, .gitignore, all requested docstring-only Python files, placeholders, verified PDF, and the four design/validation documents.
- **Scope:** read all 11 pages including Fig.1 and Tables 1-3; exact topology/address transcription; architecture, module contracts, phased acceptance, RTM, evidence/environment boundaries.
- **Dependencies:** user's separate authorization to create the previously absent repository; existing Git/gh/Poppler/bundled Python tooling and accessible original PDF. No installations.
- **Acceptance:** root/origin/main correct; destination identical to original by SHA-256 and size; 11 readable pages; all required files present; docstring-only ASTs; requirement/source/validation links coherent; no commit/push or business logic.
- **Deliverables:** reviewable local initialization and documented actual validation results. GitHub remains an empty private repository until a commit/push is separately approved.
- **Local tests:** file/schema/document consistency and AST/static checks only; no business unit suite is appropriate yet.
- **Pending Ubuntu:** every Ryu/Mininet/OVS/network/IDS/performance claim.
- **Exclusions:** functions/classes/constants/imports/handlers/algorithms, runtime deployment, fabricated evidence, packages, VM/WSL/Docker, Phase 1 work, commits/pushes.

## Phase 1 - Task 1 configuration and Mininet topology

**Status: local implementation completed; Ubuntu validation pending.** Audit
F-01 is resolved by frozen dataclasses/tuples and deterministic DPIDs/ports;
F-02 by injected dependencies and build/start/stop/CLI failure contracts. The
historical [audit report](phase0-audit-report.md) itself remains unchanged.

- **Objectives:** build the exact Fig.1 network using Mininet Python API and Table 1 addressing.
- **Files:** Codes/config.py, Codes/topology.py, tests/test_config.py, tests/test_topology_config.py; relevant docs/log/RTM and current AGENTS scope/comment rules.
- **Scope:** centralized immutable source values; frozen DPID/port mapping; build_network() returns built but NOT started; start_network()/stop_network()/main() separate lifecycle and finally cleanup; remote c0 127.0.0.1:6633; OF1.3 for s1-s3; lifecycle limited to owned resources.
- **Dependencies:** explicit Phase 1 approval, Phase 0 review; permitted lab Ryu learning-switch app for Ubuntu baseline only.
- **Acceptance:** exact eight addresses/MACs, three switches, eight host links and two switch links; source/adapter checks pass locally. Full task acceptance additionally requires actual nodes/net/dump, pingall, controller connections, OF1.3 and installed rules in the course VM.
- **Deliverables:** Task 1 implementation, local configuration tests, clearly separated later baseline evidence.
- **Local tests:** unique host names/IP/MAC values, exact prefix/link sets and controller endpoint; fakes verify construction arguments and teardown without importing Mininet globally.
- **Pending Ubuntu:** create/start/stop actual network, all five p.2 evidence categories with lab controller; no extra screenshot categories required.
- **Exclusions:** team's Task 2 controller/policies, traffic/monitoring/IDS/performance; no Windows Mininet installation or course-VM replacement.

## Phase 2 - Task 2 Ryu controller and enterprise policy

**Status: local implementation completed; Ubuntu validation pending.** The 53
Phase 1 tests remain passing. New tests are tests/test_policy.py and
tests/test_controller.py. config.py adds only host-identity policy/rule constants;
Phase 1 network data, dataclasses/validator and topology.py stay unchanged.
Ryu API/parsed-header stubs are confined to tests, not production fallbacks.

- **Objectives:** replace the baseline lab app with the team's Ryu app, per-switch learning and Layer-3 policies.
- **Files:** Codes/controller.py, policy.py, config.py; focused unit tests and contract/docs updates.
- **Scope:** implemented features/table-miss and MAIN/DEAD events, Packet_In parsing, DPID-scoped MAC learning/movement, IPv4 policy before forwarding, Flow_Mod/Packet_Out and correct buffers (including ID zero), dynamic idle5; exact TCP fields preserve future tuple observation. No statistics/IDS logic.
- **Dependencies:** explicit approval, Phase 1 contract; review C-02/C-03/C-04 and numeric priority proposal. Ryu remains isolated from pure policy logic.
- **Acceptance:** policy decisions for Table 2 correct locally; separate MAC tables; no forwarding on deny; all dynamic entries idle5, table-miss persistent; no broad rules that evade future IDS. Full task acceptance requires every p.3 evidence item.
- **Deliverables:** controller/policy implementation, pure unit results, Ubuntu evidence only when actually run.
- **Local tests:** allowed/denied/unlisted policy matrix, repeated learning on distinct DPIDs, protocol/address match construction, no Packet_Out on deny, timeout and priority arguments with simple datapath fakes.
- **Pending Ubuntu:** authorized h7 reachability, h6-h7 denial plus h6-nonprotected success, MAC logs, forwarding and DROP dump, idle expiry with persistent table-miss, OF1.3. Capture one representative authorized host; source does not require eight screenshots.
- **Exclusions:** IDS/rate tracking/automatic mitigation, traffic module, statistics, five-run metrics; do not retain an unrestricted Task 1 all-host expectation after policy activation.

## Phase 3 - Task 3 traffic generation and monitoring

**Status: implemented and locally tested; Ubuntu validation pending.** Original
93 Phase 1-2 tests remain passing. Three new test modules cover traffic/server/
monitoring; test_controller.py only extends its fake API surface for stats/hub.
Task 3 defaults and actual APIs replace the earlier proposals in the interface
contract; the original historical audit and prior phase records are unchanged.

- **Objectives:** ICMP, normal TCP, controlled high-rate h8 TCP; all-switch flow and port statistics, CSV and labeled graphs.
- **Files:** Codes/traffic_generator.py, tcp_server.py, monitoring.py, controller.py statistics adapters, config.py; focused tests; genuine later Codes/results outputs.
- **Scope:** host-namespace server/process lifecycle; bounded traffic rate/duration/target/port; distinguish packet rate and distinct connection-attempt rate; polling/replies with completed multipart samples, required monitoring fields, counter reset handling, two graphs from real samples only.
- **Dependencies:** explicitly approved Phase 3; Phase 2 baseline pushed/clean. F-06 required-roster/missing-port contract resolved locally; C-10/C-12 implemented via one scheduler and host-ingress deltas. Stdlib SVG needs no plotting install. C-13/F-07 requested-vs-wire packet-rate realization still needs actual VM verification.
- **Acceptance:** local interfaces/aggregation correct; all six mandatory monitoring fields represented with units; flow/port scope documented; incomplete samples labeled; graph axes/units defined. Full task acceptance requires the three scenarios, flow/port evidence, CSV and both labeled graphs.
- **Deliverables:** generation/server/monitoring modules and tests; actual CSV/graphs later; report discussion of normal vs high-rate behavior when measurements exist.
- **Local tests:** validate parameters and pacing calculations using controlled time, bounded child cleanup, schema/CSV roundtrip, per-switch multipart completion, counter resets and byte deltas, table-miss exclusion and host-port volume scope. Use in-memory fixtures, clearly non-experimental.
- **Pending Ubuntu:** real ICMP/normal TCP/high-rate h8-h7 jobs, actual packet-rate behavior vs requested pacing, statistics from s1-s3, genuine CSV, active OpenFlow flows and traffic volume graphs; actual labels/rendering reviewed.
- **Exclusions:** IDS alerts/DROP/recovery or performance claims; no extra assessment scenarios or mock CSVs presented as results.

## Phase 4 - Task 4 IDS and automatic mitigation

**Status: implemented and locally tested; Ubuntu validation pending.** Phase 3
baseline d8194ce is pushed/synchronized; 152 existing tests remain passing. Two new
IDS test modules cover key/lifecycle/windows and controller/cookie/Barrier/recovery.
Only required fake API/flags and forwarding role-mask assertion changed in the
old controller test helper; all other existing assertions/source behavior retained.

- **Objectives:** initial-SYN candidates plus source-ingress statistics-confirmed generations, strict rate threshold, scoped DROP, finite event-driven recovery and security_events.csv.
- **Files:** Codes/flow_tracker.py, required controller.py/config.py additions, tests/test_flow_tracker.py, tests/test_ids_controller.py, required test_controller.py API support and relevant docs. Monitoring/traffic/server code unchanged.
- **Scope:** complete directional keys; canonical h8 ingress; current installation cookies and FlowRemoved generations; fixed half-open W5 windows with poll+reply grace3; unique confirmations/W; threshold5; initial low1/high10 connection rates; DROP priority200/idle5/hard15; same-DP Barrier correlation; no duplicate actions/timer reset; actual earliest timeout removal/recovery.
- **Dependencies:** current approval and clean synchronized Phase 3. F-03/04/06 have explicit local implementations; F-05 controller/probe producer ownership and event IDs are frozen as a contract, with actual Task 5 probe implementation still deferred. All defaults require native calibration.
- **Acceptance:** repeated Packet_In/statistics/downstream copies do not inflate counts; only complete ingress stats count candidates; equality does not exceed threshold; FlowRemoved enables a fresh generation; only h8-h7 TCP blocked; actual idle/hard event clears state. No fixed15-second reinstall policy: this supersedes Phase 0's proposal under the current request.
- **Deliverables:** tracker/controller/config/tests/docs; real alert CSV generated only by actual runtime detections, not local fixtures. Local CSV tests use temporary directories only.
- **Local tests:** all five key fields, invalid input, initial SYN, active dedup/reuse/removal, fixed boundaries/grace/late/out-of-order confirmation, empty/low/equal/high windows; cookie/current-connection/XID association, multipart completion, errors, uncertain sends, duplicate actions, idle/hard/stale removal, protected traffic and CSV lifecycle.
- **Pending Ubuntu:** native Ryu codec/flags/Barrier/FlowRemoved; warm/cold observation and source-port availability; low/no alert, high/confirmed alert and rate display; actual scoped DROP/h8 blocking/legitimate continuity/recovery; current-connection/timeout/error behavior and genuine security CSV. Barrier is ordered processing evidence; actual failed-packet evidence remains a separate probe.
- **Exclusions:** no Task 5 orchestration, actual security experiment, performance values/five runs or fabricated evidence. Stop after this phase's commit/push.

## Phase 5 - Task 5 integration and five-run evaluation

- **Status:** implemented and locally tested; genuine Ubuntu integration/performance evidence pending.
- **Objectives:** experiment.py integrates existing Tasks1-4; demonstrate functionality once, then five independent quantitative runs by default.
- **Files:** canonical Codes/experiment.py; shared runtime.py coordination helper; necessary config/controller/traffic/monitoring adapters; two new unittest modules; relevant docs/log/AGENTS only.
- **Startup:** installed owned Ryu process with log/health/timeout, actual PID-owned LISTEN and machine status, existing topology build/start/inventory, full connected s1-s3 and fresh complete monitoring interval, then existing h7 server readiness.
- **Functional scope:** policy-aware ICMP allow h1/h3, deny h6-h7, allow h6-h1, MAC learning, TCP response, flow/port CSV, settled low-rate no-alert, distinct high-rate/rate>threshold/ALERT/Barrier/scoped DROP CSV, h8 block, h1 continuity, stop abnormal traffic, actual removal then h8 recovery. No integrated pingall.
- **Independent runs:** new UUID/directory and full controller/network/server/IDS/monitor/tracker restart for run_01..run_05. all mode uses a separate functional run exactly once.
- **Measurements:** normal h1 RTT before abnormal traffic; peak complete s1+s2+s3 non-table-miss entry sum, supplementary mean/full series; (ALERT_ns-runner_launch_ns)/1e6 and (Barrier_ns-ALERT_ns)/1e6 in ms. Phase 5 explicit request fixes C-11/C-14 and supersedes child-onset/packet-observation proposals.
- **Result handling:** retain failed/missing/NOT_RUN records and raw events/samples; no zeros substituted. Four means/sample stdev(n-1) only for exactly five complete independent runs. Other configured counts remain trials.
- **Lifecycle:** traffic -> server -> monitoring ACK -> Mininet -> owned Ryu -> logs, including partial failures. Original error remains separate from cleanup errors; SIGINT then escalation only on timeout.
- **Local tests:** 266 total passing tests include pure metrics, actual orchestration with mocked resource boundaries, listener/status freshness, server/network/startup failure, cleanup, isolated runs and controller event hooks. Temporary fixtures only.
- **Pending Ubuntu:** supplied VM capability/version inventory, actual import/launch and PID-listener behavior, end-to-end functional demonstration, achieved rates/clock/calibration, real five runs, raw observations and report discussion.
- **Exclusions:** installations, real experiments on Windows, fabricated evidence, report/video/ZIP production, automatic Phase 6. Keep experiment.py only; preserve p.5/p.6 spelling conflict for packaging.
- **Git:** requested exact Phase 5 commit and non-force push to origin/main; verify synchronization/clean tree afterward.

## Phase 6 - Complete local review and validation

**Current result:** final local source/requirements/comment audit completed.
Ten new regressions (276 tests total) cover demonstrated pacing, server/worker
cleanup and false-blocking defects plus wrong-command ACK rejection; the old ACK
test now exercises the handshake. Full final evidence is in logP and the
[final audit](phase6-final-code-audit.md). Real Ubuntu validation is pending.
T3-04 remains an explicit partial rate contract (historical F-07). Exact Phase6
commit/push is authorized by the current request; the historical exclusions below
do not revoke that authorization. Stop without environment setup or final ZIP.

- **Objectives:** audit code/source conformity, approved interfaces, existing tests, documentation and submission readiness.
- **Files:** all existing code/tests/docs under this repository; only fixes directly supported by review findings.
- **Scope:** complete local review; syntax/tests; traceability/status audit; case-sensitive import/launch review; dependency/cleanup review; verify additional-module documentation and final deliverable checklist. Report runtime gaps explicitly.
- **Dependencies:** explicit approval, previous implementations and evidence provenance; runtime evidence must actually exist before marking its RTM validation VERIFIED.
- **Acceptance:** meaningful local checks pass, all findings accounted for, source conflicts preserved/resolved explicitly, every asserted experimental result backed by genuine evidence; no missing requirement silently marked complete.
- **Deliverables:** review findings, corrected scoped files, updated validation log and RTM, honest remaining Ubuntu/submission checklist.
- **Local tests:** all approved unit suites plus static import/packaging checks feasible on Windows; no spurious tests that merely mirror implementation.
- **Pending Ubuntu:** rerun affected integration checks after fixes; confirm exact submission runs in provided VM. Review of a past log is not a fresh test.
- **Exclusions:** automatic next phase, new features, environment changes, unapproved report/video creation, publishing/committing/pushing or final ZIP release without the applicable request.

## Requirements traceability matrix

Historically all rows had implementation PLANNED and validation NOT STARTED in
Phase 0. Phase 1 changed only Task 1 rows: T1-01 through T1-04 have code and
local pure/fake tests, but no real runtime verification. T1-05 through T1-09 require
actual Ubuntu evidence and remain planned. All other rows retain their original
statuses at that handoff. Phase 2 now changes only Task 2 rows: T2-01 through T2-10
have local code/message/log checks; T2-11 through T2-13 still require actual flow
table/expiry/protocol evidence. No complete Task 1 or Task 2 is VERIFIED. PLANNED
is only a design mapping; a skeleton satisfies no requirement. Phase 0/1/2 checks have
separate records in the local log.
Phase 3 changes only T3 rows from the Phase 2 matrix: T3-01..T3-12 are IMPLEMENTED /
LOCALLY TESTED / UBUNTU VALIDATION PENDING; T3-13/14 actual evidence/report discussion
remain pending. No Task 3 runtime requirement is marked VERIFIED.
Phase 4 changes only T4 rows from the Phase 3 matrix; implementations and local
unit results do not mark real IDS operation VERIFIED. T4-13/14/16 actual evidence
and report discussion remain pending; T4-15 CSV code is locally tested only.
Phase 5 changes only T5 rows from the Phase 4 matrix: T5-01..14 are implemented
and locally tested with Ubuntu validation pending; T5-15 measured discussion still
requires actual results. No real demonstration or five-run evaluation is VERIFIED.
Future status vocabulary: NOT STARTED, PLANNED, IMPLEMENTED, LOCALLY TESTED,
UBUNTU VALIDATION PENDING, VERIFIED. Local tests and Ubuntu evidence remain
separate even if both are present.

Phase6 independently checks all94 rows and adds named tests or manual pending checks.
54 implementation mappings (53 task code plus S-27 rubric metadata) and40 planned
evidence/deliverables do not mean54 coursework requirements passed. T3-04 is partial;
S-02/19/20 have local inventory support with native execution pending. S-27 is a
local source-document coverage check. No native validation is VERIFIED.

The preceding Phase0-6 paragraphs are historical checkpoints; current validation
states below incorporate Phase9/10 evidence. Component names identify actual APIs
where implemented, otherwise explicit pending evidence. Paths are relative to Codes/
unless prefixed otherwise. NATIVE VERIFIED requires actual recorded Ubuntu execution;
UBUNTU VALIDATION PENDING remains a future test and never claims completion.

### Task 1 - Enterprise SDN Network Deployment

| ID | Original requirement | PDF page / section | Implementation / component | Validation evidence / remaining work | Implementation | Validation | Audited local test / manual evidence boundary |
|---|---|---|---|---|---|---|---|
| T1-01 | Use Mininet Python API in topology.py to deploy Fig.1 | p.2 Task 1 | topology.py / build_network, start_network, stop_network, main | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_topology_config.TopologyTests.test_factory_injection_and_no_automatic_start |
| T1-02 | c0, s1-s3, h1-h8 and every Fig.1 link, remote controller connections | pp.1-2 Fig.1 / Task 1 item 1 | config.py; topology.py / build_network | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_topology_config.TopologyTests.test_links_forward_exact_ports_and_order |
| T1-03 | Table 1 IP and MAC assignments, including /16 | p.1 Table 1; p.2 item 2 | config.py / HostConfig, NETWORK_CONFIG, validate_network_config | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_config.NetworkConfigTests.test_exact_hosts_from_table_1;test_topology_config.TopologyTests.test_hosts_forward_exact_pdf_addresses |
| T1-04 | OpenFlow 1.3 on every switch | p.2 item 3 | topology.py / addSwitch protocols argument | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_topology_config.TopologyTests.test_switch_creation_dpid_and_protocol |
| T1-05 | All hosts communicate in Task 1 baseline | p.2 item 4 | topology.py / lab-controller baseline | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_topology_config.TopologyTests.test_start_checks_expected_inventory (unit support only; actual required evidence is preserved in Phase9 native records) |
| T1-06 | Evidence of network creation using nodes, net, dump | p.2 Deliverables | topology.py; future report / deployment evidence | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_topology_config.TopologyTests.test_start_checks_expected_inventory (unit support only; actual required evidence is preserved in Phase9 native records) |
| T1-07 | Evidence of successful pingall | p.2 Deliverables | topology.py; future report / baseline evidence | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_config.NetworkConfigTests.test_exact_links_from_figure_1 (unit support only; actual required evidence is preserved in Phase9 native records) |
| T1-08 | Evidence s1-s3 connect to Ryu and use OF1.3 | p.2 Deliverables | topology.py; controller / connections | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_experiment_orchestration.ControllerRuntimeTests.test_start_status_is_machine_readable_and_dpids_are_actual (unit support only; actual required evidence is preserved in Phase9 native records) |
| T1-09 | Installed switch forwarding-rule evidence | p.2 Deliverables | topology.py / baseline validation | T1-002: real project topology/addresses/ports/OF1.3; CLI nodes/net/dump and first pingall56/56; actual OVS/Ryu evidence; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_unbuffered_known_packet_includes_data_once (unit support only; actual required evidence is preserved in Phase9 native records) |

### Task 2 - SDN Controller Development and Policy Enforcement

| ID | Original requirement | PDF page / section | Implementation / component | Validation evidence / remaining work | Implementation | Validation | Audited local test / manual evidence boundary |
|---|---|---|---|---|---|---|---|
| T2-01 | Ryu controller.py; replace Task 1 lab app | p.2 Task 1; p.3 Task 2 | controller.py / NetGuardianController | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_version_and_handler_registration |
| T2-02 | Layer-2 learning switch, dynamically learn source MAC | p.3 items 1-2 | controller.py / packet_in_handler, _learn_mac | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_per_dpid_mac_learning |
| T2-03 | Per-switch MAC-to-port mapping | p.3 item 3 | controller.py / mac_to_port | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_reconnection_ignores_old_disconnect_and_packets |
| T2-04 | Packet_In processing and appropriate dynamic forwarding rules | p.3 item 4 | controller.py / packet_in_handler, _add_flow, _forwarding_match | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_buffered_known_packet_has_no_duplicate_packet_out;test_controller.ControllerTests.test_unbuffered_known_packet_includes_data_once |
| T2-05 | All dynamic entries idle timeout 5 seconds except table-miss | p.3 item 5 | controller.py / switch_features_handler, _add_flow, _begin_mitigation | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_table_miss_is_persistent_priority_zero;test_ids_controller.IDSControllerTests.test_drop_scope_priority_idle_and_hard_timeouts |
| T2-06 | Inspect IPv4 for Table 2 Layer-3 policies | p.3 item 6 / Table 2 | policy.py / check_policy; controller.py | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_policy_denial_precedes_known_or_unknown_forwarding |
| T2-07 | h1,h2,h3,h4,h5 to h7 allowed | p.3 Table 2 | config.py / SERVER_ALLOWED_HOSTS; policy.py / check_policy | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_authorized_clients_and_h8_forward |
| T2-08 | h6 to h7 denied | p.3 Table 2 / Deliverables | policy.py / check_policy; controller.py / packet_in_handler | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_policy.PolicyTests.test_h6_to_h7_denied |
| T2-09 | h6 still reaches a non-protected host | p.3 Deliverables | policy.py / check_policy; controller.py / packet_in_handler | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_policy.PolicyTests.test_h6_to_each_other_host_allowed |
| T2-10 | MAC learning visible in controller log | p.3 Deliverables | controller.py / _learn_mac | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_learning_log_has_timestamp_dpid_mac_and_port |
| T2-11 | Forwarding rules and h6-h7 DROP visible via ovs-ofctl dump-flows | p.3 Deliverables | controller.py / flow construction | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_policy_denial_precedes_known_or_unknown_forwarding (unit support only; actual required evidence is preserved in Phase9 native records) |
| T2-12 | Dynamic forwarding idle_timeout=5 evidence; table-miss remains after expiry | p.3 Deliverables | controller.py / timeouts | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_table_miss_is_persistent_priority_zero (unit support only; actual required evidence is preserved in Phase9 native records) |
| T2-13 | Switch OF1.3 operation evidence under team controller | p.3 Deliverables | topology.py; controller.py | T2-002: h1-h5 allowed, h6-h7 actual DROP hits, h6-h1 allowed, h8 baseline allowed; per-DPID MAC/Flow_Mod; real idle5 expiry with persistent table-miss; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_controller.ControllerTests.test_version_and_handler_registration (unit support only; actual required evidence is preserved in Phase9 native records) |

### Task 3 - Traffic Generation and Network Monitoring

| ID | Original requirement | PDF page / section | Implementation / component | Validation evidence / remaining work | Implementation | Validation | Audited local test / manual evidence boundary |
|---|---|---|---|---|---|---|---|
| T3-01 | traffic_generator.py and monitoring.py | p.3 Task 3 opening | traffic_generator.py; monitoring.py | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_traffic_generator.TrafficTests.test_pure_modules_import_without_ryu_or_mininet |
| T3-02 | ICMP traffic between selected hosts | p.3 generator item 1 | traffic_generator.py / run_icmp | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_traffic_generator.TrafficTests.test_icmp_argv_rate_duration_count |
| T3-03 | TCP between clients and h7 | p.3 generator item 2 | traffic_generator.py / run_tcp; tcp_server.py | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_traffic_generator.TrafficTests.test_normal_tcp_one_persistent_connection_and_pacing;test_tcp_server.ServerTests.test_payload_framing_and_response |
| T3-04 | Configurable packet transmission rate, duration, destination host, TCP destination port | p.3 generator item 3 | traffic_generator.py / _tcp_worker, _parse_tcp_info, _read_tcp_info, _tcp_rate_summary, validate_parameters | P9-01 ICMP cap fixed/reproduced; 9 genuine TCP_INFO10/25/50pps tests average9.474/23.454/44.575 logical data segments/s, measured deviations retained; port5002 passed; physical NIC rate not claimed; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED WITH ACCEPTED RATE LIMITATIONS / FORMAL REPORT ACCURACY BOUNDARY RETAINED | test_traffic_generator.TrafficTests.test_argument_validation_before_process;test_traffic_generator.TrafficTests.test_pacing_clock_crossing_due_never_requests_negative_sleep;test_tcp_packet_rate.TCPPacketWorkerTests.test_two_targets_change_actual_segment_pacing_and_measured_rate;test_tcp_packet_rate.TCPInfoTests.test_segment_rate_message_rate_total_and_deviation_are_distinct |
| T3-05 | Controlled high-rate TCP h8 to h7 | p.3 generator item 4 | traffic_generator.py / run_high_rate_tcp | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_traffic_generator.TrafficTests.test_high_rate_distinct_ports_and_per_connection_results |
| T3-06 | Periodic OpenFlow flow stats from all switches | p.3 monitoring item 1 | controller.py / _monitor_loop, _request_statistics; monitoring.py / Monitor | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.ControllerMonitoringTests.test_one_poll_sends_both_requests_with_registered_xids |
| T3-07 | Relevant port statistics | p.3 monitoring item 2 | controller.py / port_stats_reply_handler; monitoring.py / Monitor._ports | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.MonitoringTests.test_port_multipart_keeps_dpid_and_kind_separate |
| T3-08 | Per-interval timestamp, switch ID, packet count, byte count, flow duration, active-flow count at minimum | p.4 monitoring item 3 | monitoring.py / Monitor._flows, Monitor.finalize | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.MonitoringTests.test_required_csv_columns_have_independent_source_oracle |
| T3-09 | Store collected monitoring statistics as CSV | p.4 monitoring item 4 | monitoring.py / record_csv | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.MonitoringTests.test_csv_exact_schemas_utf8_append_one_header |
| T3-10 | At least two labeled network-behavior-over-time graphs | p.4 monitoring item 5 | monitoring.py / generate_graphs | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.MonitoringTests.test_graphs_parse_csv_network_sum_and_separate_mbps_series |
| T3-11 | Active OpenFlow flows over time graph | p.4 Deliverables | monitoring.py / generate_graphs, network_active_snapshot | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.MonitoringTests.test_graph_missing_switch_is_gap_not_two_switch_total |
| T3-12 | Traffic volume over time graph | p.4 Deliverables | monitoring.py / Monitor._ports, Monitor.finalize, generate_graphs | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_monitoring.MonitoringTests.test_first_sample_is_gap_then_rate_uses_deltas_and_elapsed |
| T3-13 | Evidence of ICMP, normal TCP, h8 high-rate TCP, flow stats, port stats and CSV | p.4 Deliverables | traffic_generator.py; monitoring.py; future report | T3-ICMP-001/T3-TCP-RATE-001/T3-PORT-001/T4-HIGH-001: genuine generator/server/three-switch CSV and project SVGs; T3-MULTIPART-001 real MORE fragments (separate technical run); see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_traffic_generator.TrafficTests.test_namespace_host_process_and_consistent_result (unit support only; actual required evidence is preserved in Phase9 native records) |
| T3-14 | Brief report discussion of normal vs high-rate differences; no further scenarios required | p.4 closing paragraph | Report/Report_Coursework_II.pdf / Testing and Results | Real persistent-TCP vs high-connection differences documented in Phase9 technical report; final Coursework Report discussion still pending; Phase11 raw integrity/source-equivalence audit PASS | PLANNED | NATIVE DATA AVAILABLE / COURSEWORK REPORT PENDING | N/A: measured report discussion absent; actual normal/high-rate comparison pending |

### Task 4 - Intrusion Detection and Automatic Mitigation

| ID | Original requirement | PDF page / section | Implementation / component | Validation evidence / remaining work | Implementation | Validation | Audited local test / manual evidence boundary |
|---|---|---|---|---|---|---|---|
| T4-01 | Use Packet_In together with Task 3 OpenFlow stats | p.4 Task 4 opening | controller.py; monitoring.py; flow_tracker.py | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_syn_candidate_exact_rule_and_statistics_confirmation |
| T4-02 | TCP flow key: source IP, destination IP, source TCP port, destination TCP port, transport protocol | p.4 five-tuple list | flow_tracker.py / TCPFlowKey | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_flow_tracker.FlowTrackerTests.test_complete_hashable_immutable_directional_identity |
| T4-03 | h8 makes multiple distinct TCP connection attempts to h7 | p.4 security experiment | traffic_generator.py / run_high_rate_tcp | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_traffic_generator.TrafficTests.test_high_rate_distinct_ports_and_per_connection_results |
| T4-04 | Configurable monitoring interval; newly observed flow count per interval | p.4 opening / item 1 | config.py; flow_tracker.py / record_packet_in | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_flow_tracker.FlowTrackerTests.test_half_open_first_seen_window_boundaries |
| T4-05 | Calculate new-flow creation rate in new flows per second | p.4 item 2 / threshold paragraph | flow_tracker.py / FlowTracker.calculate_rate | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_flow_tracker.FlowTrackerTests.test_rate_empty_low_equal_and_above_threshold |
| T4-06 | Configurable threshold; suspicious when rate exceeds it | p.4 threshold paragraph / item 3 | config.py / IDSConfig; flow_tracker.py / FlowTracker.calculate_rate | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_flow_tracker.FlowTrackerTests.test_ids_initial_defaults_and_validation |
| T4-07 | Detect abnormal high-rate h8 traffic | p.4 item 4 | controller.py / _evaluate_ids, _begin_mitigation | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_confirmed_high_rate_triggers_one_alert_and_action |
| T4-08 | Alert includes timestamp, source host/IP, measured rate, threshold | p.4 item 5 | controller.py / _queue_security, _flush_security_events | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_security_csv_schema_timestamps_and_append_lifecycle |
| T4-09 | High-priority OpenFlow DROP prevents detected traffic reaching h7 | p.4 item 6 | controller.py / _begin_mitigation, barrier_reply_handler | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_drop_scope_priority_idle_and_hard_timeouts;test_ids_controller.IDSControllerTests.test_flow_mod_then_barrier_association_and_timing |
| T4-10 | Legitimate hosts continue communicating with h7 | p.4 item 7 | controller.py / packet_in_handler, _begin_mitigation | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_legitimate_traffic_and_unrelated_h8_destinations_continue |
| T4-11 | Finite mitigation timeout; automatic h8 restoration | p.4 item 8 | controller.py / flow_removed_handler, _confirm_statistics | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_idle_flow_removed_recovers_before_hard_timeout_and_records_actual_event |
| T4-12 | Low-rate h8 does not trigger alert | p.5 Deliverables | traffic_generator.py; controller.py | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_low_rate_and_threshold_equality_do_not_alert |
| T4-13 | Evidence of high-rate detection, rate, threshold, alert and high-priority DROP | p.5 Deliverables | controller.py; monitoring.py / security records | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_confirmed_high_rate_triggers_one_alert_and_action (unit support only; actual required evidence is preserved in Phase9 native records) |
| T4-14 | Evidence of h8 blocking, legitimate continuity and post-timeout h8 recovery | p.5 Deliverables | experiment.py / functional verification | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_experiment_orchestration.WorkflowTests.test_complete_functional_sequence_uses_policy_probes_not_pingall (unit support only; actual required evidence is preserved in Phase9 native records) |
| T4-15 | Generated security_events.csv | p.5 Deliverables | controller.py / _queue_security, _flush_security_events | T4-LOW-001/T4-HIGH-001: low windows0.4/1.0/0.6 below5; high41/5s=8.2>5; same-event Barrier, actual DROP counter1->4, concurrent h1 success, FlowRemoved idle reason0 and h8 recovery; genuine security CSV/SYN/statistics; see Phase9 report/Evidence_Index; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED / WINDOWS LOCALLY TESTED / UBUNTU UNIT TESTED; Phase9 measured scope and limitations apply | test_ids_controller.IDSControllerTests.test_security_csv_schema_timestamps_and_append_lifecycle |
| T4-16 | Explain and justify monitoring interval and threshold in report | p.5 paragraph after Deliverables | Report/Report_Coursework_II.pdf / design/results | W5/poll2/grace3/threshold5/low1/high10 validated without calibration; justification supported by actual windows; final Coursework Report still pending; Phase11 raw integrity/source-equivalence audit PASS | PLANNED | NATIVE DATA AVAILABLE / COURSEWORK REPORT PENDING | N/A: initial W5/threshold5 documented; measured justification/report absent |

### Task 5 - System Integration and Performance Evaluation

| ID | Original requirement | PDF page / section | Implementation / component | Validation evidence / remaining work | Implementation | Validation | Audited local test / manual evidence boundary |
|---|---|---|---|---|---|---|---|
| T5-01 | Integrate Tasks 1-4 using experiment.py | p.5 Task 5 opening | experiment.py / start_system, cleanup, run_evaluation | Original functional CLI COMPLETE; fresh resources and owned cleanup independently verified; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.OrchestrationTests.test_startup_waits_listener_then_network_dpids_monitoring_then_server;test_experiment_orchestration.OrchestrationTests.test_cleanup_order_attempts_all_and_is_idempotent |
| T5-02 | Topology deployed and required hosts reachable | p.5 functional item 1 | experiment.py / _verify_nodes, _ping, verify_functionality | Real h1-h8/s1-s3 inventory and policy-aware reachability passed; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.WorkflowTests.test_complete_functional_sequence_uses_policy_probes_not_pingall |
| T5-03 | MAC learning and OpenFlow rule installation work | p.5 functional item 2 | experiment.py / _verify_mac_learning, _mitigation_rule_observed | Real per-DPID MAC state, OF1.3 forwarding and actual scoped DROP captured; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.OrchestrationTests.test_flow_table_evidence_requires_same_run_cookie_ingress_and_match |
| T5-04 | Task 2 Layer-3 policies enforced | p.5 functional item 3 | experiment.py / verify_functionality; policy.py / check_policy | Real h1/h3-h7 allow, h6-h7 deny, h6-h1 allow probes passed; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.WorkflowTests.test_complete_functional_sequence_uses_policy_probes_not_pingall |
| T5-05 | Monitoring and statistics work | p.5 functional item 4 | experiment.py / _monitoring_evidence; monitoring.py / record_csv | Real flow/port/interval CSV, complete-roster snapshots and two native monitoring graphs; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.ControllerRuntimeTests.test_runtime_monitoring_writes_into_run_and_emits_complete_network_snapshot |
| T5-06 | Controlled abnormal TCP h8-h7 generated | p.5 functional item 5 | experiment.py / _launch, _high_rate; traffic_generator.py / start_traffic | Controlled h8-h7 high traffic; all five measured10 new flows/s above threshold5; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.WorkflowTests.test_launch_records_runner_clock_and_reserves_nonoverlapping_job_ports |
| T5-07 | Detect/mitigate, preserve legitimate access, restore h8 | p.5 functional item 6 | experiment.py / verify_functionality | Two h8 connect timeouts,20 legal h1 messages during active DROP, actual idle FlowRemoved and h8 recovery; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.WorkflowTests.test_complete_functional_sequence_uses_policy_probes_not_pingall;test_experiment_orchestration.WorkflowTests.test_local_bind_error_cannot_pass_as_observed_h8_blocking |
| T5-08 | Demonstrate full functionality once | p.5 functional paragraph / Deliverables | experiment.py / verify_functionality, run_evaluation | One complete native functional evaluation2c729f8f-2941-4d47-8d10-bf4dac61dba0; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.OrchestrationTests.test_all_mode_functional_once_then_five_independent_state_objects |
| T5-09 | Five independent quantitative experimental runs | p.5 evaluation paragraph | experiment.py / create_run, _execute_run, run_evaluation | Five unique run UUIDs/directories/Ryu/server/host PIDs; post-run bridges/veth/namespaces absent; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_experiment_orchestration.OrchestrationTests.test_fresh_run_directory_is_never_reused;test_experiment_orchestration.OrchestrationTests.test_all_mode_functional_once_then_five_independent_state_objects |
| T5-10 | Average RTT: authorized client to h7 in normal operation | p.5 Table 3 | experiment.py / parse_rtt, evaluate_run | Five runs each actual5/5 exact printed RTT samples and0% loss; independent raw ping mean check; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_performance_metrics.PerformanceMetricTests.test_rtt_samples_arithmetic_mean_and_failed_probes |
| T5-11 | Active flows: number of active non-table-miss entries | p.5 Table 3 | monitoring.py / network_active_snapshot; experiment.py / active_flow_metrics | All three raw flow CSVs independently counted; table-miss excluded; peak106, means and full series retained; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_performance_metrics.PerformanceMetricTests.test_real_monitor_normalization_excludes_table_miss_not_policy_or_duplicate_switch_observations |
| T5-12 | Detection time: abnormal start to security alert | p.5 Table 3 | experiment.py / _launch, timing_metrics; controller.py / _queue_security | Same-run high dispatch to ALERT monotonic_ns independently subtracted; dispatch includes startup; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_performance_metrics.PerformanceMetricTests.test_detection_and_barrier_response_use_integer_nanoseconds |
| T5-13 | Mitigation response: detection to effective blocking-rule installation | p.5 Table 3 | experiment.py / timing_metrics; controller.py / barrier_reply_handler | Same-event/cookie/DPID/XID Barrier minus detection; actual OVS DROP and no associated FlowMod error; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE VERIFIED | test_performance_metrics.PerformanceMetricTests.test_missing_wrong_or_out_of_order_timing_events_fail |
| T5-14 | Table with four metrics for each of five runs; average of each metric | p.5 Deliverables | experiment.py / collect_results; future report | Genuine five-row metric CSV and mean/sample-SD table independently verified; final Coursework Report table pending; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | IMPLEMENTED | NATIVE DATA VERIFIED / FINAL REPORT PENDING | test_performance_metrics.PerformanceMetricTests.test_csv_preserves_failed_rows_and_empty_metrics_without_zero;test_performance_metrics.PerformanceMetricTests.test_five_run_means_and_sample_standard_deviation |
| T5-15 | Discuss measured performance and between-run variation | p.5 Deliverables | Report/Report_Coursework_II.pdf / Testing and Results | Actual variation/window/polling analysis prepared in Phase10 record; final Coursework Report discussion pending; Phase10 report and external Summary/independent-recalculation.json; Phase11 raw integrity/source-equivalence audit PASS | PLANNED | NATIVE DATA VERIFIED / FINAL REPORT PENDING | N/A: measured analysis evidence prepared; final report discussion remains pending |

### Submission, environment, report, and integrity

| ID | Original requirement | PDF page / section | Implementation / component | Validation evidence / remaining work | Implementation | Validation | Audited local test / manual evidence boundary |
|---|---|---|---|---|---|---|---|
| S-01 | Team leader submits soft copy via Learning Mall by 10 Dec 2026 23:59 | p.1 submission header; p.8 late policy | Final handoff / submission checklist | Team checks portal deadline and upload; no submission now | PLANNED | PLANNED | Leader/portal/deadline confirmation and actual upload pending; no code test applies |
| S-02 | Python 3; all five required programs included | p.6 Codes items 1-5 | Codes/topology.py, controller.py, traffic_generator.py, monitoring.py, experiment.py | Eleven-file final Codes manifest, Python3.8 native regression/startup and Phase9/10 unchanged-source evidence; actual final deployment SHA in Phase11 handoff; future ZIP inclusion still pending | IMPLEMENTED | NATIVE CODE VERIFIED / FINAL ZIP PENDING | test_tcp_packet_rate.CanonicalEntryTests.test_one_lowercase_file_and_both_actual_entrypoints; no teaching-team confirmation claimed; Phase8 native execution passed, final submission pending |
| S-03 | Additional Python files permitted but clearly described in report | p.6 Codes closing | Auxiliary modules; report / Implementation | Every additional submitted file accounted for | PLANNED | PLANNED | All six auxiliary files inventoried in README/audit; final report descriptions pending |
| S-04 | Students explain operation of all submitted code | p.6 NOTE | Team review / demo preparation | Each member reviews and explains actual implementation | PLANNED | PLANNED | Student explanation cannot be certified by code tests; all-member review/demo pending |
| S-05 | Cover lists every full name and ID; pinyin for Chinese students, passport name for international students | p.6 Project Report | Report/Report_Coursework_II.pdf / cover | Actual team information check | PLANNED | PLANNED | Report cover/team names/IDs absent; manual review pending |
| S-06 | Report be 6 pages excluding cover; IEEE conference double-column; PDF; Report_Coursework_II.pdf | p.6 Project Report | Report/Report_Coursework_II.pdf | Page count, layout and exact filename check | PLANNED | PLANNED | Final six-body-page IEEE PDF absent; layout/name review pending |
| S-07 | Abstract: problem, platform, functionality, main experimental findings | p.6 Abstract | Report/Report_Coursework_II.pdf / Abstract | Evidence-backed section review | PLANNED | PLANNED | Abstract absent; no measured findings invented |
| S-08 | Introduction: SDN, motivation/problem/objectives/practical relevance/main functions; own words | p.6 section 1 | Report/Report_Coursework_II.pdf / Introduction | Original explanation against required topics | PLANNED | PLANNED | Introduction absent; own-words review pending |
| S-09 | Related Work: relevant research/reports/approaches and relation to implemented NetGuardian | p.6 section 2 | Report/Report_Coursework_II.pdf / Related Work | Accurate cited sources and explicit implementation relevance | PLANNED | PLANNED | Related Work absent; primary-source and implementation relevance review pending |
| S-10 | System Design: Fig.1 architecture/roles, module interactions, L2 learning, L3 policy, monitoring, five-tuple, new-flow rate, mitigation/recovery | pp.6-7 section 3 | Report/Report_Coursework_II.pdf / System Design | All design topics covered; useful conventional diagrams/flowcharts/pseudocode where appropriate | PLANNED | PLANNED | Design report absent; implementation/docs inspected, final section pending |
| S-11 | Implementation: OS/software, Mininet, Ryu, OVS/OF1.3, Python, topology, learning, policy, traffic, stats/CSV, IDS/recovery, difficulties/resolutions | p.7 section 4 | Report/Report_Coursework_II.pdf / Implementation | Explain actual decisions; avoid large source blocks | PLANNED | PLANNED | Implementation report absent; native version inventory and final section pending |
| S-12 | Testing and Results: Tasks 1-5 evidence, five runs/four metrics, tables/figures, normal/high-rate, threshold effectiveness, legitimate continuity, variation | p.7 section 5 | Report/Report_Coursework_II.pdf / Testing and Results | Each task RTM links real evidence and measured analysis | PLANNED | PLANNED | Testing/Results report and real data absent; genuine evidence review pending |
| S-13 | Conclusion: implementation, main evaluation findings, improvements/extensions | p.7 section 6 | Report/Report_Coursework_II.pdf / Conclusion | Conclusions supported by real evaluation | PLANNED | PLANNED | Conclusion absent; requires actual findings |
| S-14 | Acknowledgment: name (ID): XX% per member; omitted contributions treated equal | p.7 Acknowledgment | Report/Report_Coursework_II.pdf / contributions | Team confirms actual contribution shares | PLANNED | PLANNED | Contribution statements absent; actual shares require team confirmation |
| S-15 | IEEE-style references | p.7 References | Report/Report_Coursework_II.pdf / References | Citation and bibliography review | PLANNED | PLANNED | IEEE reference list absent; no fake citations inserted |
| S-16 | 10-minute Tasks 1-5 demonstration; every member meaningfully participates/explains | p.7 Video Demonstration | Video/ / final demonstration | Actual duration, coverage, all-member participation | PLANNED | PLANNED | Video absent; 10-minute duration/all-member/Tasks1-5 review pending |
| S-17 | One ZIP per team; CSI201-CW-II-Student1Name-Student2Name-Student3Name-Student4Name-Student5Name.zip, adjusted to team size | p.7 Compulsory Submission | Final archive / packaging checklist | Exact real names and one ZIP | PLANNED | PLANNED | ZIP not created; actual team-name filename pending |
| S-18 | Exactly Codes, Report, Video top-level folders; code files, report, 10-minute video in corresponding folders | p.7 Compulsory Submission | Final archive / folder contents | ZIP listing, extraction and completeness check | PLANNED | PLANNED | Codes/Report/Video placeholders exist; exact three-root final archive check pending |
| S-19 | All programs execute in module-provided Ubuntu environment; all required files included | p.7 Compulsory Submission | Codes/ / clean package execution | Eleven-file final Codes manifest, Python3.8 native regression/startup and Phase9/10 unchanged-source evidence; actual final deployment SHA in Phase11 handoff; future ZIP inclusion still pending | IMPLEMENTED | NATIVE CODE VERIFIED / FINAL ZIP PENDING | Pure imports/compile/mock adapters checked; extracted-package Ubuntu execution pending |
| S-20 | Use module VM and its installed packages; Python/Mininet/OVS/OF1.3/Ryu; no extra third-party packages absent teaching permission | p.8 Software and Libraries | Runtime adapters / dependency review | Module VM used; user-authorized Lab pip3 Mininet route retained; Phase9 OVS2.13.5 vs Phase10/11 2.13.8, Phase11 kernel-139 recorded; no Phase11 installs; no independent teaching-team permission claim | PLANNED | COURSE VM EXECUTION VERIFIED WITH RECORDED ENVIRONMENT LIMITATIONS | No installs/settings changes this audit; existing stdlib production footprint checked; course VM inventory pending |
| S-21 | Every member understands, critically evaluates, tests, verifies and can explain AI-assisted content; responsibility remains with students | p.8 AI Permissions | Team review / code, design, results, analysis | Member review/demonstration, no claim of AI replacing responsibility | PLANNED | PLANNED | Code/comments/regressions reviewed; student understanding/responsibility requires member confirmation |
| S-22 | No generative-AI-created submission images/diagrams/plots/figures/screenshots/visual evidence; use own implementation/results/analysis or appropriate conventional tools | p.8 AI Permissions | Report/; Video/; Codes/results / evidence workflow | Phase11 raw SHA/provenance/parser audit and20 byte-equivalent SVG reconstructions PASS; materials use true originals/conventional rendering; final submission still pending | PLANNED | AUDITED PROJECT EVIDENCE VERIFIED / FINAL SUBMISSION PENDING | No submitted generated visuals/results present; final artifact provenance check pending |
| S-23 | Acknowledge appropriate generative AI use by referencing tool used | p.8 AI Permissions | Report/Report_Coursework_II.pdf / acknowledgment/references | Actual AI assistance disclosure reviewed | PLANNED | PLANNED | AI assistance used in development; final report tool acknowledgment/reference pending |
| S-24 | Follow academic integrity rules; no plagiarism/collusion/copied/procured work/AI offenses/data falsification | p.8 Academic Integrity | Whole submission / team review | Originality, sources and real-data provenance review | PLANNED | PLANNED | No fake results introduced; full submission originality review remains a team obligation |
| S-25 | Collaboration only within registered team; no sharing assessed work with other teams or using their material | p.8 Academic Integrity | Repository/access and team workflow | Private access review; team confirms provenance | PLANNED | PLANNED | Repository private checked at handoff; membership/sharing/provenance require team confirmation |
| S-26 | Results/screenshots/figures/CSV/evidence from team's own implementation/experiments; no fabrication/modification/presentation of unmeasured results | p.8 Academic Integrity | Codes/results; Report/; Video/ | Phase11 raw SHA/provenance/parser audit and20 byte-equivalent SVG reconstructions PASS; materials use true originals/conventional rendering; final submission still pending | PLANNED | AUDITED PROJECT EVIDENCE VERIFIED / FINAL SUBMISSION PENDING | Only results/.gitkeep; no genuine evidence yet; raw-to-presented provenance review pending |
| S-27 | Marking allocation and task criteria inform required coverage | pp.9-11 Marking Criteria | This plan; all five task components | Original11 PDF pages and all five code marking categories independently reviewed in Phase11; no teacher grade claimed | IMPLEMENTED | SOURCE REQUIREMENTS AUDITED | All11 source pages and94 mappings audited; pp9-11 weights/coverage consistent; no marks self-awarded |

## Marking distribution transcribed from pp.9-11

The coursework is 20% of the overall module mark (p.1). The following percentages
are within this coursework, not additional percentages of the entire module.

| Report category | Weight |
|---|---|
| Abstract | 3% |
| Introduction | 5% |
| Related Work | 4% |
| System Design | 8% |
| Implementation | 7% |
| Testing and Results | 10% |
| Conclusion | 3% |
| Content subtotal | 40% |
| Presentation: structure, figures, tables, formatting | 5% |
| Writing: technical clarity, accuracy, conciseness | 5% |
| Report total | 50% |

| Code task | Weight | Full / mostly correct / partial / absent bands in source |
|---|---|---|
| Task 1 | 8% | 7-8 / 4-6 / 1-3 / 0 |
| Task 2 | 12% | 10-12 / 6-9 / 2-5 / 0-1 |
| Task 3 | 10% | 9-10 / 6-8 / 2-5 / 0-1 |
| Task 4 | 12% | 10-12 / 6-9 / 2-5 / 0-1 |
| Task 5 | 8% | 7-8 / 4-6 / 1-3 / 0 |
| Code total | 50% | No self-awarded marks in this phase |

Rubric bullets on pp.9-11 repeat the task features/evidence above. Task 5's highest
band requires complete integration, five valid runs, averages and appropriate
analysis. No separate video percentage appears in the marking table, although
the video is compulsory. Do not invent one.

## Unresolved issues and decisions before later phases

See [architecture.md](architecture.md#e-architectural-risks-and-unresolved-decisions)
for C-01 through C-16, including source filename case, Task 1/2 staging, Table 2 h8
omission, identical /16 group labels, forwarding/observation overlap, tuple reuse,
multi-switch deduplication, dynamic idle5 vs finite mitigation period, statistics
coordination, active-flow sampling, volume definition, parameter units and values,
effective-block timing, and unavailable VM package/version facts.

Recommended review sequence: Phase 1 approves exact port mapping; Phase 2 approves
match specificity/default unlisted policy; Phase 3 approves rate/volume/sampling
contracts after VM capability inventory; Phase 4 approves tracker lifetime and
deadline timeout behavior with interval/threshold justification; Phase 5 approves
all metric sampling/timing definitions before collecting five-run evidence.
These approvals do not permit bypassing explicit phase gates.

The report source says **be 6 pages, excluding the cover page**, rather than
explicitly saying a maximum. Plan six body pages including required final sections;
ask the teaching team if references may be excluded rather than assuming that.
No separate reference-page allowance is stated. The exact ZIP video filename,
switch port numbers, run lengths and software versions are also unspecified.
Preserve the p.6/p.5 source discrepancy. The user has now settled the internal
choice as lowercase experiment.py; no teacher confirmation is asserted. No critical
source requirement was silently substituted.
