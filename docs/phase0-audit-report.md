# NetGuardian Phase 0 independent engineering audit

Audit date: **2026-11-23**, Asia/Shanghai.
Repository: `D:\Campus\CSI201_CW2`.
GitHub: [userzsy/CSI201_CW2](https://github.com/userzsy/CSI201_CW2).
Authoritative source: [Coursework_II.pdf](reference/Coursework_II.pdf).

## 1. Executive summary

**Verdict: GO WITH CONDITIONS for the narrowly defined Phase 1.**

The exact network and assessment requirements have been transcribed accurately;
the repository, original PDF and docstring-only skeleton boundary are intact.
The decision is based on fresh source/architecture/contract review, not file
existence or the previous initialization report's PASS entries.

Before Phase 1 implementation starts, make two small, explicitly reviewed contract
clarifications: freeze the network configuration representation/scope (F-01), and
freeze the injectable topology construction, failure and cleanup boundary (F-02).
These are bounded documentation/interface corrections, not a redesign or changes
to coursework requirements. This audit does not apply either correction.

There are **0 BLOCKER, 4 MAJOR, 3 MINOR and 6 INFORMATION findings**. The four major
findings concern later tracker, mitigation, monitoring and measurement interfaces;
they must be resolved before the affected later implementations, but none changes
the source topology or prevents the limited config/topology work in Phase 1.

All **94 existing RTM rows** were reviewed against the PDF: **93 correct,
1 ambiguous, 0 incorrect**. **0 missing requirement mappings** were identified
after checking source requirements/deliverables/report/integrity/rubric coverage.
The ambiguous row is S-02 because the PDF itself disagrees on the integration
module's case. Correct mapping does not mean the associated implementation or
measurement protocol is complete. All rows remain PLANNED / NOT STARTED.

Only this report was authorized for creation. No existing code/document was
edited, no business implementation or unit-test suite was added, and no Ubuntu,
Mininet, Ryu or OpenFlow test was run. No package installation, commit or push.
The recommendation is not user approval to start Phase 1.

## 2. Repository and file integrity

### Fresh repository checks

| Check | Observed result |
|---|---|
| Working directory / Git root | D:\Campus\CSI201_CW2; git rev-parse agrees |
| Current branch | main; unborn, with no local commits/refs |
| Origin, fetch and push | https://github.com/userzsy/CSI201_CW2.git |
| GitHub metadata | userzsy/CSI201_CW2; private=true; configured default branch main; size=0 |
| Remote refs | git ls-remote origin returned no refs successfully; configured default main is not yet a committed branch |
| Working tree at audit entry | Exactly 22 project files, all untracked; no staged or tracked project content |
| Expected change at audit handoff | Only the additional untracked docs/phase0-audit-report.md; 23 project files total |
| Unexpected files at audit entry | None outside .git metadata |
| Existing report at entry | Absent; no previous report overwritten |

All five required files exist: Codes/topology.py, controller.py,
traffic_generator.py, monitoring.py, experiment.py. All four auxiliary modules
exist: config.py, policy.py, flow_tracker.py, tcp_server.py. Codes/__init__.py is
also present. Physical directory entries contain one lowercase experiment.py and
no case-only duplicate.

AST inspection and in-memory compilation of all 10 Python files found exactly one
module string expression per file: no imports, functions, classes, constants,
handlers or executable business statements. This is a static check, not execution
of any coursework behavior. The four .gitkeep files are zero bytes; tests/ has no
test implementation, which is correct for Phase 0. The two Phase 1 tests requested
for future work, tests/test_config.py and tests/test_topology_config.py, are absent
as expected, not missing Phase 0 deliverables.

The 22-file baseline was hashed in memory before the first audit write. Final
verification compares every protected file against that baseline and permits only
this additional report. Rendering was performed entirely in memory through the
existing Poppler tool; no image, helper script, cache or evidence file was created
in the repository for this audit. Python was invoked with -B.

### CW1 boundary and limits of historical verification

Read-only `git --no-optional-locks` inspection of
`D:\Campus\CSI Lab\CSI201_cw1` found six existing status entries. They are not
attributed to this audit. A status snapshot taken before the report write is
compared at handoff; the audit performs no write operation targeting CW1.
There is no pre-Phase-0 CW1 byte/hash baseline in the project, so it is not possible
to retrospectively prove that every CW1 byte was untouched during initialization.
Unchanged current status and the audit's write footprint establish the narrower
audit-session boundary, not a system-wide or historical forensic guarantee (F-11).

## 3. Original coursework PDF integrity and review

| Property | Audit result |
|---|---|
| Archived file | D:\Campus\CSI201_CW2\docs\reference\Coursework_II.pdf |
| Available original | C:\Users\zsy_0\Desktop\Coursework II.pdf |
| File size | 431626 bytes, matching expected value |
| Actual page count | 11, matching expected value |
| Encryption / format | Unencrypted PDF 1.7; valid PDF signature |
| Archived SHA-256 | D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941 |
| Original SHA-256 | D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941 |
| Integrity verdict | PASS: expected hash, size, page count and original/copy equality |

All 11 pages were read again using extracted text and freshly rendered page images.
The latter were emitted directly from memory. The following page checklist records
what was actually inspected rather than relying on README or the old log:

| PDF page | Content reviewed | Comparison outcome |
|---|---|---|
| 1 | Title, 20% module contribution, deadline/team submission, Table 1 and host roles | Eight host IP/MAC pairs and /16 prefixes exact in README/architecture |
| 2 | Fig.1 and Task 1, topology and evidence | c0 127.0.0.1:6633; s1-s2-s3; host attachment groups; five evidence categories correctly reflected |
| 3 | Task 2, Table 2 and beginning of Task 3 | Per-switch learning, idle5/table-miss exception, h1-h5 allow/h6 deny, four configurable traffic parameters and both stats types covered |
| 4 | Remaining Task 3 and Task 4 | Six monitoring fields, CSV/two graphs, TCP five-tuple, rate/threshold, alert, DROP, legitimate continuity and finite timeout covered |
| 5 | Task 4 evidence and Task 5/Table 3 | Low/high-rate evidence, security_events.csv, one functional demo, five runs, four metrics and averages covered |
| 6 | Required programs, additional files and report requirements | Exact-case discrepancy retained; Python 3, six pages excluding cover, IEEE format, report filename and opening sections covered |
| 7 | Remaining report sections, contributions, references, video and ZIP | Required topics/IEEE references, all-member 10-minute video and exactly three main ZIP folders covered |
| 8 | VM/packages, late submission, AI and integrity rules | Package permission, own real evidence, AI visual restriction/disclosure and team-only collaboration covered |
| 9 | Report/code allocation and Task 1/Task 2 marking | Weights and Task 1 evidence agree |
| 10 | Task 2-4 marking and Task 5 opening | No additional omitted assessment feature found |
| 11 | Four evaluation metrics and Task 5 bands | Five valid runs, means and analysis agree |

There is a host configuration table, policy table and performance-metrics table;
there is no separate prescribed switch-port/DPID configuration table. The figure
shows controller connections rather than three extra data links. Exact data-link
set: s1-s2, s2-s3, s1-h1, s1-h2, s2-h3, s2-h4, s2-h5, s3-h6, s3-h7, s3-h8.
No extra s1-s3 edge, router, gateway, VLAN or /24 prefix is specified.

Marking transcription is accurate: report 50% and code 50%; Tasks 1-5 have
8%, 12%, 10%, 12%, 8%. Report content totals 40%: Abstract 3, Introduction 5,
Related Work 4, System Design 8, Implementation 7, Testing and Results 10,
Conclusion 3; presentation 5 and writing 5 complete its 50%. These are coursework
weights, not direct percentages of the full module. No separate video percentage
is specified, although the video is compulsory.

## 4. Requirements traceability audit

### Method, counts and interpretation

Each row was checked for source wording/topic, page/section, task grouping,
appropriate planned component, meaningful validation and implementation/validation
status. A second source-to-RTM pass checked all task bullets, evidence categories,
Tables 1-3, submission rules and pp.9-11 rubric features for omissions.

| RTM group | Reviewed | Correct | Ambiguous | Incorrect |
|---|---:|---:|---:|---:|
| T1 | 9 | 9 | 0 | 0 |
| T2 | 13 | 13 | 0 | 0 |
| T3 | 14 | 14 | 0 | 0 |
| T4 | 16 | 16 | 0 | 0 |
| T5 | 15 | 15 | 0 | 0 |
| S | 27 | 26 | 1 | 0 |
| Total existing mappings | 94 | 93 | 1 | 0 |

**Missing mappings identified: 0.** Missing mappings are a separate source-coverage
count and are not added to the 94 existing rows. All 94 IDs are unique, consecutive
within their groups and have the expected seven populated columns. Every status
is implementation PLANNED and validation NOT STARTED. No premature IMPLEMENTED,
LOCALLY TESTED or VERIFIED status was found.

The one AMBIGUOUS mapping is S-02: the p.6 program list uses Experiment.py, whereas
p.5 Task 5 uses experiment.py. Its reference, module role and validation idea are
correct, but literal final filename compliance cannot be certified from conflicting
source text. Lowercase is already an explicit user decision for development, not
an error to silently repair. T5-01 is correct against its unambiguous p.5 source.

Other choices, such as peak active entries, once-per-run tuple reuse, packets/s
realization and effective-block estimation, remain technical decisions. They do
not turn an accurately transcribed source requirement into an incorrect RTM row;
their incomplete fulfillment contracts are recorded separately below. Likewise,
Flow_Mod/Packet_Out names appear in proposed components, not as invented source
method-name requirements. S-27 is rubric traceability metadata, not an extra
coursework function or a self-awarded mark (F-13).

### Individual row review ledger

The ledger below records every existing ID. CORRECT concerns the mapping, not
implemented or runtime-tested behavior. Source pages and validation purposes were
checked individually; component choices are the ones in the unchanged RTM.

| ID | Source checked | Mapping conclusion / validation assessment |
|---|---|---|
| T1-01 | p.2 Task 1 opening | CORRECT: Mininet Python API/topology.py; adapter review plus later actual launch |
| T1-02 | pp.1-2 overview/Fig.1/item 1 | CORRECT: all nodes/control relationships/data links; exact-set and live net/dump checks |
| T1-03 | p.1 Table 1; p.2 item 2 | CORRECT: eight exact IP/MAC assignments including prefix; literal and runtime checks |
| T1-04 | p.2 item 3 | CORRECT: OF1.3 on each switch; actual protocol/flow checks needed |
| T1-05 | p.2 item 4 | CORRECT: all-host baseline reachability; lab-controller pingall separated from policies |
| T1-06 | p.2 Deliverables | CORRECT: nodes, net and dump; all three actual outputs required |
| T1-07 | p.2 Deliverables | CORRECT: successful actual pingall evidence |
| T1-08 | p.2 Deliverables | CORRECT: each s1-s3 connection/protocol checked; combined row does not omit either |
| T1-09 | p.2 Deliverables | CORRECT: forwarding-table evidence; no invented extra screenshot categories |
| T2-01 | p.2 Task 1; p.3 Task 2 | CORRECT: team Ryu controller replaces baseline application |
| T2-02 | p.3 items 1-2 | CORRECT: L2 source learning; events and actual learning logs |
| T2-03 | p.3 item 3 | CORRECT: per-switch map, separate-DPID validation |
| T2-04 | p.3 item 4 | CORRECT: Packet_In and dynamic rules; Flow_Mod/Packet_Out are proposed realization |
| T2-05 | p.3 item 5 | CORRECT: every dynamic entry idle5, table-miss exception retained |
| T2-06 | p.3 item 6/Table 2 | CORRECT: IPv4 Layer-3 policies; pure matrix and live packet tests |
| T2-07 | p.3 Table 2 | CORRECT: h1-h5 allowed; one representative live authorized-host capture sufficient |
| T2-08 | p.3 Table 2/Deliverables | CORRECT: h6-h7 denied with visible DROP |
| T2-09 | p.3 Deliverables | CORRECT: h6 to non-protected host still succeeds |
| T2-10 | p.3 Deliverables | CORRECT: actual MAC-learning log evidence |
| T2-11 | p.3 Deliverables | CORRECT: ovs-ofctl forwarding and policy DROP evidence |
| T2-12 | p.3 Deliverables | CORRECT: idle5 and persistent table-miss before/after expiry |
| T2-13 | p.3 Deliverables | CORRECT: OF1.3 evidence with team's controller |
| T3-01 | p.3 Task 3 opening | CORRECT: both required module names/roles |
| T3-02 | p.3 generator item 1 | CORRECT: selected-host ICMP experiment |
| T3-03 | p.3 generator item 2 | CORRECT: normal client-h7 TCP, with auxiliary server permitted |
| T3-04 | p.3 generator item 3 | CORRECT: four configurable fields preserved; packet pacing still needs a realization contract, F-07 |
| T3-05 | p.3 generator item 4 | CORRECT: controlled high-rate h8-h7 experiment |
| T3-06 | p.3 monitoring item 1 | CORRECT: periodic stats from all three switches; roster failure semantics need F-06 |
| T3-07 | p.3 monitoring item 2 | CORRECT: relevant actual port stats |
| T3-08 | p.4 monitoring item 3 | CORRECT: all six mandatory fields, including duration and per-interval active count |
| T3-09 | p.4 monitoring item 4 | CORRECT: real CSV and field/provenance checks |
| T3-10 | p.4 monitoring item 5 | CORRECT: at least two labeled time graphs |
| T3-11 | p.4 Deliverables | CORRECT: active OpenFlow flows over time; counting scope labeled |
| T3-12 | p.4 Deliverables | CORRECT: traffic volume over time; proposed byte units identified |
| T3-13 | p.4 Deliverables | CORRECT: all three scenarios plus flow/port/CSV evidence |
| T3-14 | p.4 closing paragraph | CORRECT: report discussion normal/high-rate; no extra mandatory scenario |
| T4-01 | p.4 Task 4 opening | CORRECT: Packet_In plus Task 3 stats, not two independent counts |
| T4-02 | p.4 five-tuple list | CORRECT: all five directional TCP identity fields |
| T4-03 | p.4 experiment paragraph | CORRECT: multiple distinct h8-h7 attempts, not merely bytes in one connection |
| T4-04 | p.4 opening/item 1 | CORRECT: configurable interval and newly observed count; lifetime policy still F-03 |
| T4-05 | p.4 item 2/threshold paragraph | CORRECT: new flows per second based on actual elapsed interval |
| T4-06 | p.4 item 3/threshold paragraph | CORRECT: configurable threshold; strict exceeds test including equality boundary |
| T4-07 | p.4 item 4 | CORRECT: actual high-rate h8 detection |
| T4-08 | p.4 item 5 | CORRECT: timestamp, source, measured rate, threshold alert fields |
| T4-09 | p.4 item 6 | CORRECT: high-priority DROP and actual blocked traffic; future state contract F-04 |
| T4-10 | p.4 item 7 | CORRECT: legitimate-host continuity during block |
| T4-11 | p.4 item 8 | CORRECT: finite timeout and restored h8; timeout interaction not concealed |
| T4-12 | p.5 Deliverables | CORRECT: actual low-rate h8 no-alert interval |
| T4-13 | p.5 Deliverables | CORRECT: high-rate/rate/threshold/alert/DROP evidence |
| T4-14 | p.5 Deliverables | CORRECT: blocking, continuity and restoration evidence |
| T4-15 | p.5 Deliverables | CORRECT: exact security_events.csv requirement |
| T4-16 | p.5 post-deliverables paragraph | CORRECT: interval and threshold justification in report |
| T5-01 | p.5 Task 5 opening | CORRECT: experiment.py integrates Tasks 1-4 |
| T5-02 | p.5 functional item 1 | CORRECT: topology/reachability under required policies |
| T5-03 | p.5 functional item 2 | CORRECT: learning and rule installation evidence |
| T5-04 | p.5 functional item 3 | CORRECT: Task 2 Layer-3 policies verified |
| T5-05 | p.5 functional item 4 | CORRECT: monitoring/stats actual operation |
| T5-06 | p.5 functional item 5 | CORRECT: controlled abnormal h8-h7 TCP and actual onset |
| T5-07 | p.5 functional item 6 | CORRECT: detection/mitigation/continuity/recovery sequence |
| T5-08 | p.5 functional paragraph/Deliverables | CORRECT: functional demonstration once, not five repeated functional demos |
| T5-09 | p.5 evaluation paragraph | CORRECT: five independent quantitative runs, distinct resets/records |
| T5-10 | p.5 Table 3 | CORRECT: authorized-client normal-operation mean RTT |
| T5-11 | p.5 Table 3 | CORRECT: non-table-miss entries; peak/scope proposed, not source-mandated |
| T5-12 | p.5 Table 3 | CORRECT: actual abnormal onset to alert, same clock |
| T5-13 | p.5 Table 3 | CORRECT: detection to effective block, not Flow_Mod send; event-owner gap F-05 |
| T5-14 | p.5 Deliverables | CORRECT: four metrics per each of five runs and four means |
| T5-15 | p.5 Deliverables | CORRECT: measured discussion/variation; standard deviation optional |
| S-01 | p.1 submission header; p.8 late policy | CORRECT: leader, soft copy, Learning Mall and stated deadline |
| S-02 | p.6 Codes items 1-5; conflict p.5 | AMBIGUOUS: five programs/Python 3 correct, but literal integration filename case conflicts; F-08 |
| S-03 | p.6 Codes closing | CORRECT: permitted auxiliaries described in report |
| S-04 | p.6 NOTE | CORRECT: ability to explain submitted code |
| S-05 | p.6 cover requirement | CORRECT: all names/IDs and pinyin/passport naming |
| S-06 | p.6 Project Report | CORRECT: six pages excluding cover, IEEE double-column PDF and exact report filename |
| S-07 | p.6 Abstract | CORRECT: problem/platform/functions/findings |
| S-08 | p.6 Introduction | CORRECT: SDN/motivation/objectives/relevance/main functions in own words |
| S-09 | p.6 Related Work | CORRECT: relevant sources tied to actual implementation |
| S-10 | pp.6-7 System Design | CORRECT: all specified design topics and useful conventional explanatory material |
| S-11 | p.7 Implementation | CORRECT: environment/technologies/functions/difficulties/decisions, avoiding long code blocks |
| S-12 | p.7 Testing and Results | CORRECT: all tasks, genuine evidence/five metrics table and required discussion topics |
| S-13 | p.7 Conclusion | CORRECT: findings and possible improvements |
| S-14 | p.7 Acknowledgment | CORRECT: name/ID/percentage and equal-contribution fallback |
| S-15 | p.7 References | CORRECT: IEEE style |
| S-16 | p.7 Video Demonstration | CORRECT: 10 minutes, Tasks 1-5, every member meaningful participation |
| S-17 | p.7 ZIP naming | CORRECT: one team ZIP, names adjusted to actual team size |
| S-18 | p.7 folder structure | CORRECT: exactly Codes/Report/Video at top level and corresponding content |
| S-19 | p.7 Ubuntu/executability | CORRECT: included files and real extracted submission execution in supplied VM |
| S-20 | p.8 Software and Libraries | CORRECT: supplied VM/software, no additional package without teaching permission |
| S-21 | p.8 AI permissions | CORRECT: each member understands/evaluates/tests/verifies/explains and retains responsibility |
| S-22 | p.8 AI visual prohibition | CORRECT: no generative-AI submission visual evidence; actual own work/conventional tools |
| S-23 | p.8 AI acknowledgment | CORRECT: reference AI tool used |
| S-24 | p.8 Academic Integrity | CORRECT: originality/integrity restrictions |
| S-25 | p.8 team-only collaboration | CORRECT: no cross-team sharing/use |
| S-26 | p.8 genuine evidence | CORRECT: no fabricated/altered/unmeasured assessed evidence |
| S-27 | pp.9-11 Marking Criteria | CORRECT: allocation/rubric recorded accurately; administrative traceability, F-13 |

## 5. Architecture audit

### Task 1 versus Task 2

PASS at design level. architecture.md sections A/C and implementation-plan.md
Phases 1/2 distinguish the lab-controller all-host pingall baseline (p.2) from
the team's later h6-h7 denial (p.3). An expected policy failure is not labeled a
topology failure. Task 1 may use the laboratory app; the source does not require
using it as the only possible topology-verification method (F-09).

### MAC learning and TCP observation

The design identifies the real bypass risk and rejects unrestricted MAC/IP rules
for protected TCP. Full IPv4/TCP matches, ARP-only handling, policy before
Packet_Out/flooding, warm-table tests and per-switch MAC maps are appropriate.
This is technically coherent as a proposal, not proof of observation completeness.
Before Phase 2, freeze protocol-specific matches, prerequisites, table placement
and priority ordering. Exact TCP rules must not coexist with an overlapping
forwarding path that avoids the controller for unseen tuples.

This inference follows packet matching semantics: an installed winning forwarding
entry can handle a packet without the table-miss path. Priority and pipeline
behavior are described by the [ONF OpenFlow 1.3.5 specification, sections 5.1-5.4](https://opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.3.5.pdf).
This technical reference does not replace or add coursework requirements.

### h8 and policy scope

PASS with explicit proposal retained. Table 2 does not list h8. The architecture
clearly labels default-allow for unlisted traffic as an engineering decision,
supported by Task 4's low-rate/block/recovery tests, not a newly invented Table 2
row. No Phase 1 security policy should be implemented in config/topology merely
because the future POLICIES group is described (F-01/F-10).

### Observation identity, statistics and windows

Source-ingress counting, one controller-owned tracker, run/key identity and
statistics confirmation avoid obvious repeated Packet_In and multi-switch
inflation. A switch rule, a first-observed TCP tuple and a TCP connection are
properly distinguished. Half-open monotonic windows and strict threshold exceed
are clear. However, connection close/tuple reuse policy is not frozen (F-03).
Statistics-only observations flag a coverage problem rather than inventing exact
creation timestamps, which is appropriate. Confirm the resulting treatment of an
incomplete detector window before claiming a negative low-rate or positive
high-rate result.

Flow/port collection supports multipart completion, cumulative counters, reset
handling, invalid gaps, duration, per-switch counts and labeled host-ingress byte
deltas. Host-ingress volume avoids counting the same packet again at each
inter-switch hop. It still includes whatever actual link-layer/control/return
traffic the selected RX counters contain; the graph must state that scope.

Active OpenFlow entries should be counted on each switch then summed if that is
the approved network-wide metric. The same end-to-end TCP connection may create
multiple entries and must not be deduplicated out of an entry-count metric.
This differs from source-ingress new-tuple detection. Peak aggregation is
explicitly proposed, not prescribed by Table 3. Expected-switch completeness and
delta validity need a stricter producer/consumer contract (F-06).

### Mitigation, timeout and continuity

The proposed relative priorities and source/destination scope preserve legitimate
hosts conceptually. All dynamic entries keep idle_timeout=5, table-miss stays
persistent, and a finite hard deadline is separate from last-packet activity.
The design already guards matching Packet_Out while a mitigation deadline is
active and avoids intentionally extending the deadline on reinstallation.

An idle timeout and a hard timeout are independent expiry conditions; adding
hard_timeout does not disable earlier idle expiry. OpenFlow also distinguishes
adding/replacing an entry from modifying one, including timeout behavior. Thus
the existing proposal still needs explicit confirmation/error/duplicate/stale
callback transitions before implementation (F-04). See [ONF OpenFlow 1.3.5,
sections 5.5 and 7.3.4.1](https://opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.3.5.pdf).
No runtime success or finite recovery is established by this source review.

### Performance metrics

All four coursework metrics and elapsed timestamp meanings are present. RTT is
normal-operation authorized-client mean; detection begins at actual abnormal
traffic onset; mitigation ends at effective block; active count excludes
table-miss. Shared VM monotonic time and preserved wall time are appropriate.

Barrier acknowledgment and a successful Flow_Mod send are correctly distinguished
from a failed actual traffic probe. Barriers order processing on their OpenFlow
connection; they do not supply an end-to-end probe timestamp. See [ONF OpenFlow
1.3.5, sections 6.2 and 7.3.8](https://opennetworking.org/wp-content/uploads/2014/10/openflow-switch-v1.3.5.pdf).
The missing observation-owner handoff is nevertheless a significant contract gap
(F-05). Before measurements, freeze the observation bound/estimator, active-flow
sampling phase/scope and RTT sample/loss treatment consistently for all five runs.

## 6. Interface contract audit

| Module | Audit conclusion |
|---|---|
| config.py | Network source values and planned groups identified; concrete mapping shape and Phase 1-only subset need F-01 |
| topology.py | build_network/main, RemoteController ownership and partial cleanup intent present; injectable seam, errors/readiness/cleanup signature need F-02 |
| policy.py | Pure action/reason with IP inputs and separate ARP handling coherent; no duplicate datapath ownership |
| controller.py | Sole datapath/event owner; ordering/timeouts/stat adapters present; mitigation failure/idempotency contract needs F-04 |
| flow_tracker.py | Public names consistent with architecture; directional keys and windows clear; lifecycle policy needs F-03 |
| traffic_generator.py | ICMP/TCP/high-rate interfaces cover required fields; packet-rate realization is still F-07 |
| tcp_server.py | Namespace/ready/process/stop ownership present; detailed readiness failures can be frozen with Phase 3 |
| monitoring.py | Flow/port/CSV/graphs roles consistent; complete required-switch sample and partial-delta contract need F-06 |
| experiment.py | Startup, verification, five runs/means and cleanup covered; effective-block observation producer and event storage need F-05 |

The dependency direction is conceptually sound: config is pure; policy/tracker
do not import controller; controller consumes monitoring; experiment owns runtime
orchestration. There is no prescribed circular import. monitoring.py should
return normalized observations/results rather than import the controller to call
back into it. The controller invokes confirm_flow, so statistics do not own a
second detector counter. Event and CSV naming variations between a controller
component and normalized records are documented rather than conflicting function
names.

Timestamp formats, protocol number, field types, optional cells and units are
largely consistent. All six mandatory monitoring fields occur in the flow rows;
interval summaries supplement rather than replace per-flow duration. Zero-entry
intervals need no fabricated duration. Further errors requiring explicit later
contracts include controller disconnects, missing/reordered replies, failed rule
installation, server startup failure, traffic-child failure and unwritable/full
CSV output. These should cause a visible failed/incomplete run where appropriate,
not success or invented zeros. No speculative general exception framework is
required.

The biggest interface mismatch is ownership of mitigation_observed: the controller
is the sole writer of controller_events.csv, while the experiment process owns
host probes. No reverse observation handoff is defined. The report recommends
choosing one producer/record path in F-05; it does not silently implement one.

## 7. AGENTS.md, README and existing validation log audit

AGENTS.md has all 34 numbered permanent rules, phase review/approval, original-PDF
authority, required module retention, Python 3/course VM targeting, pure local
tests, no unauthorized packages, exact source configuration and genuine evidence.
Commit/push still require explicit approval. Current user instructions take
precedence over workflow instructions. No rule requires Phase 1 or edits to the
old validation log during this audit.

README accurately states Phase 0/Windows/docstring-only status and lists the five
unperformed runtime areas. Its topology/address table, modules, phases, report,
video, ZIP and marking summaries match the original. Package restrictions include
teaching-team permission rather than assuming the user can waive course rules.
The AI acknowledgment and visual-evidence restrictions are preserved. No direct
conflict with the original coursework was found in these two documents. The
universal default-allow proposal and /16 interpretation are qualified correctly.

All existing relative Markdown file targets resolve. .gitignore leaves source
and the PDF visible; it ignores generated result artifacts pending deliberate
review. It does not prevent required final submission evidence from being packaged.

local-validation-log.md correctly separates static checks, absent unit tests and
six groups of pending Ubuntu/runtime work. Its L-07 PASS is a historical design
check, not a guarantee that every future interface detail is frozen; this audit
identifies additional contract risks. No old test result is promoted to a fresh
network result. The old tree/count describe its original 22-file handoff and are
not rewritten merely to add this audit report.

## 8. Eight known unresolved technical issues

Quoted fragments below are from the local coursework PDF. Interpretations and
recommendations remain proposals, not rewritten source requirements.

| Issue | Original coursework wording / page | Current interpretation | Technical risk | Blocks Phase 1? | Resolution deadline |
|---|---|---|---|---|---|
| 1. experiment.py / Experiment.py | p.5: "experiment.py"; p.6 Codes item 5: "Experiment.py" | User-selected lowercase canonical; discrepancy documented, no duplicate | Case-sensitive Ubuntu import/launch/submission mismatch | No | Resolve final spelling before Phase 5 launcher/submission packaging; keep lowercase during current development |
| 2. Topology vs policies | p.2: "all hosts can communicate with one another"; p.3: "h6 → h7 is blocked" | Distinct Task 1 baseline and Task 2 policy evidence | Mistaking intended denial for broken topology, or accepting policy-enabled universal pingall | No, staging already adequate | Retain separation in Phase 1 tests and freeze Phase 2 integration assertions |
| 3. h8 omitted from policy table | p.3 Table 2 lists h1-h6 sources; p.5 requires low-rate no alert and h8 restoration | Proposed default allow outside explicit denial, not a claimed Table 2 row | Premature blanket h8 block makes required IDS experiment impossible | No | Approve policy default before Phase 2; validate low/high/recovery in Phase 4 |
| 4. Identical five-tuple reuse | p.4: "new TCP traffic flow" identified by five-tuple; "multiple distinct TCP connection attempts" | First run/key once; no reset on switch idle expiry; connection incarnation unresolved | Under-count reused tuple, or over-count if expiry is incorrectly treated as new connection | No | Freeze tracker lifecycle and generator tuple budget before Phase 4; see F-03 |
| 5. Interval/threshold | p.4: "configurable monitoring interval" and threshold in "new flows per second"; p.5 justification required | Actual elapsed half-open windows; configurable values deferred | Poor calibration, window splitting or packet-rate/attempt-rate confusion | No; do not fabricate placeholders in Phase 1 config | Traffic units before Phase 3, IDS window/threshold strategy before Phase 4; validate experimentally later |
| 6. Mitigation and idle5 | p.3: idle timeout 5 for "all dynamically installed flow entries", excluding table-miss; p.4 finite mitigation timeout | idle5 plus finite hard deadline, remaining-time reinstall and controller suppression | Early idle expiry, zero/rounded remaining hard timeout, failed/stale reinstall or repeated extension | No | Freeze state transitions/error/expiry behavior before Phase 4; F-04 |
| 7. Mitigation response time | p.5: detection to "effective installation of the blocking OpenFlow rule" | Same-clock barrier/table/probe correlation, estimator pending | Measuring send/ACK instead of actual block; observer owned by wrong process | No | Observation ownership before Phase 5 code; calibrated estimator before five runs; F-05 |
| 8. Three-switch active flows | p.5: "Number of active non-table-miss flow entries observed during the experiment" | Proposed peak of complete network-wide per-switch sum; includes policy/DROP | Confusing entries with unique TCP tuples, inconsistent sampling, silent missing-switch undercount | No | Full-sample contract before Phase 3; metric reduction fixed before Phase 5; F-06 |

No numeric threshold, interval, mitigation period, priority, port assignment, run
length or traffic rate is invented by this audit. TCP FIN/RST and tuple reuse need
a documented chosen policy; the PDF does not mandate a particular TCP connection
state machine. Similarly, it does not prescribe peak vs mean rule count.

## 9. Findings, severity and required corrections

Severity meanings: BLOCKER prevents Phase 1 because of a material requirement or
architecture defect; MAJOR could cause substantial later rework; MINOR is a
bounded contract/clarification change; INFORMATION records a qualified observation.
The two minor start conditions below are the limited corrections intended by
GO WITH CONDITIONS, not claims that Phase 1 code is already defective.

### F-01 - MINOR: freeze the Phase 1 configuration contract and scope

**Location:** interface-contracts.md lines 19-41, config groups; architecture.md
lines 30-32; implementation-plan.md Phase 1 lines 43-53 and review sequence
lines 295-299. **RTM:** T1-02, T1-03, T1-04, S-20.

The exact source values are known, but the groups' concrete container/key shapes
and selected DPIDs/port map are not frozen. The same config document also lists
later IDS, policies and experiment groups without a precise Phase 1 exported
subset. Implementing all groups now would exceed Phase 1 or invent numeric values;
implementing competing forms can force adapter/test/ingress-map rewrites.

**Required minor correction before Phase 1 starts:** record the minimal host,
switch, link and controller mapping shape consumed by topology; distinguish CIDR
from packet IP; record one deterministic DPID/port representation or a deterministic
derivation; state that later policy/IDS/experiment behavior and unselected numeric
defaults are deferred. Name the two Phase 1 test files explicitly in its scope.
No new coursework values or runtime logic are needed to make this clarification.

### F-02 - MINOR: make the topology test seam and lifecycle contract concrete

**Location:** interface-contracts.md lines 43-54, build_network/main; plan Phase 1
lines 47-52. **RTM:** T1-01, T1-02; clean lifecycle is an engineering objective.

The signature is build_network(config), but its input column only says an
"optional explicit adapter seam". It does not say how Windows supplies a fake
without importing Mininet, whether started means switch processes started or
controller-connected, which failure reaches the caller, or what cleanup callable
the successful caller uses. Partial cleanup intent and ownership are already
present; this is a small missing contract, not absent lifecycle design.

**Required minor correction before Phase 1 starts:** choose a minimal injectable
factory/adapter seam (or an equally explicit standard-library patch boundary),
define validation-before-allocation, return readiness, propagated dependency/start
failures and exactly-owned stop behavior. Specify main's try/finally cleanup and
failure exit behavior. No controller startup or unbounded connection wait should
be smuggled into topology construction. The [official Mininet API](https://mininet.org/api/classmininet_1_1net_1_1Mininet.html)
has separate build/start/stop/waitConnected operations, so these states should not
be conflated. Test with injected/fake objects on Windows later, not during this audit.

### F-03 - MAJOR, later phase: tuple lifetime and reuse policy remains open

**Location:** architecture.md lines 105-115/C-06; interface-contracts.md lines
67-95 and 240-245. **RTM:** T4-02 through T4-06, T4-03 generator coupling.

Once-per-run dedup handles retransmission and multiple switches correctly, but
there is no close/reuse/retention decision or operation beyond reset. A later
connection reusing all five fields remains uncounted indefinitely in the run.
That may be an acceptable explicitly chosen distinct-tuple experiment policy;
it is not a complete generic connection-creation detector. Changing to connection
incarnations later can change tracker interfaces and generator expectations.

**Required before Phase 4 tracker implementation:** choose and justify tuple-only
or connection-incarnation semantics, FIN/RST/reuse treatment and state retention;
ensure the required experiment can generate enough distinct tuples without
silently recycling them. Add the corresponding future unit cases. Do not equate
idle rule expiry with TCP termination. **Does not block Phase 1.**

### F-04 - MAJOR, later phase: mitigation confirmation/error/idempotency contract

**Location:** architecture.md lines 120-133/C-09; interface-contracts.md lines
172-188 and 338-341. **RTM:** T2-05, T4-09 through T4-11, T4-13/T4-14.

Priority order, fixed deadline, idle5 and controller suppression are sound stated
controls. Missing details are how duplicate threshold crossings map to the same
active event, which ADD/replace/delete operation reestablishes the remaining
timeout, how an OpenFlow error/barrier failure becomes an incomplete mitigation,
and how late expiry/reinstall/delete callbacks are rejected after recovery or a
new generation. Simply saying "do not extend" does not yet define these transitions.

**Required before Phase 4:** freeze the small per-source/destination state and event
ownership, idempotent duplicate handling, generation/deadline checks, confirmed
vs failed installation, and timeout-granularity/removal behavior. Test silence
longer than idle5 followed by traffic before the finite deadline, sustained traffic,
duplicate requests and legitimate-host continuity. These are planned checks, not
tests executed now. **Does not block Phase 1.**

### F-05 - MAJOR, later phase: actual-block observation has no producer handoff

**Location:** architecture.md process model lines 54-63/measurement lines 150-157;
interface-contracts.md lines 194-214 and performance schema lines 354-360.
**RTM:** T5-12, T5-13, T5-14 and supporting T4-14.

controller_events.csv is controller-written only and includes mitigation_observed,
but experiment owns the Mininet handles and probes. The interfaces define neither
how that observation reaches the controller nor an experiment-owned observation
record consumed by evaluate_run. The existing one-way output-file model cannot
by itself populate this event from the other process. Timing bounds and the chosen
estimator are also not frozen. This can lead to reporting ACK time as effective
installation, despite the documents warning against it.

**Required before Phase 5 implementation:** explicitly assign actual onset/probe
observation producers, IDs, time fields and authoritative storage. A simple option
to review is controller-only alert/ACK events plus experiment-owned probe/metric
records; another is a documented bounded handoff. This audit chooses neither.
Freeze successful pre-block control, failed-probe interpretation, timing bounds
and estimator before measuring. **Does not block Phase 1.**

### F-06 - MAJOR, later phase: complete network samples need an expected roster

**Location:** interface-contracts.md lines 126-152 and interval/port schemas
lines 274-314; architecture.md lines 90-98/C-10/C-11. **RTM:** T3-06 through
T3-12, T5-05, T5-11.

begin_interval accepts connected_dpids, yet the source requires stats from all
three switches and the graph claims completeness only when none is missing.
The prose intends to flag disconnections, but no input/state contract distinguishes
the configured required roster from the current connected subset. A disconnected
s2 omitted before polling could otherwise yield a falsely complete two-switch sum.
Similarly, a sum of only available port deltas could look like a whole-switch
volume unless partial validity is explicit.

**Required before Phase 3 monitoring implementation:** preserve the configured
required switch/host-port roster separately from connections; define per-kind
reply deadlines, disconnect/late-reply handling and complete-network criteria.
Define whether any missing selected port invalidates whole-scope volume or produces
a clearly labeled partial scope. Distinguish first-sample/reset gaps from zero.
**Does not block Phase 1**, but its stable port map should support this contract.

### F-07 - MINOR, later phase: packet-rate support needs an enforceable contract

**Location:** architecture.md lines 83-89/C-13; interface-contracts.md lines
101-120. **RTM:** T3-04, T3-05, T4-03.

The distinction between requested packet rate and connection attempts/s is stated
correctly, but a future socket write loop alone cannot be assumed to enforce the
source's packet transmission rate. **Before Phase 3**, choose an already permitted
generation method, specify requested vs observed units/pacing and evidence, then
verify its VM behavior. Keep this requirement intact rather than renaming it to
byte or connection rate. Numeric parameter selection remains deferred.
**Does not block Phase 1.**

### F-08 - INFORMATION: source filename conflict is correctly retained

**Location:** README lines 75-77, architecture C-01, plan S-02/T5-01.
Lowercase canonical is explicitly user-authorized; the p.6 spelling remains a
submission ambiguity. Resolve before the final Linux launcher/package is frozen;
never create both spellings. **Does not block Phase 1.**

### F-09 - INFORMATION: baseline/policy distinction is correct

**Location:** architecture A/C, plan Phases 1/2; **RTM:** T1-05/T1-07,
T2-07 through T2-09. Preserve the separate baseline evidence and expected later
policy denials. The laboratory app is permitted, not an extra compulsory deliverable.
**No correction required for Phase 1.**

### F-10 - INFORMATION: h8 default is a proposal, not a source policy row

**Location:** architecture lines 34-38, interfaces POLICIES/check_policy;
**RTM:** T2-06 through T2-09 and T4-12/T4-14. Required h8 experiments imply a
usable pre/post-mitigation path, but Table 2 itself remains unchanged. Freeze the
unlisted-traffic default with Phase 2; do not add a blanket h8 denial.
**Does not block Phase 1.**

### F-11 - INFORMATION: CW1 historical integrity has a baseline limit

**Location:** this report section 2; prior local-validation-log.md R-01/L-10.
**RTM:** none; user repository-protection instruction. Audit writes are scoped to
this report and CW1 status is checked read-only. No pre-initialization CW1 content
baseline exists, so historical non-modification cannot be certified byte-for-byte.
Do not misattribute six pre-existing status entries. **Does not block Phase 1.**

### F-12 - INFORMATION: report is six pages, not an invented references allowance

**Location:** plan lines 302-305, README lines 158-164; **RTM:** S-06/S-15.
The source says six pages excluding the cover. A references-page exception is not
stated; current documentation preserves that uncertainty. Confirm any exception
with teaching staff before final report layout. **Does not block Phase 1.**

### F-13 - INFORMATION: RTM count includes rubric metadata

**Location:** plan S-27/Marking distribution, local-validation-log.md L-05.
**RTM:** S-27. Ninety-four rows are a traceability granularity choice; they are not
94 independent executable features. Some evidence/functional rows deliberately
overlap. The rubric facts are accurate and no extra code/video mark is invented.
**No correction required for Phase 1.**

## 10. Phase 1 readiness assessment

Phase 1 under review is limited to Codes/config.py, Codes/topology.py,
tests/test_config.py and tests/test_topology_config.py, plus explicitly authorized
documentation/status updates. This report does not authorize those writes.

| Phase 1 objective | Readiness | Evidence / condition |
|---|---|---|
| Exact network/address/roles | READY | Table 1 and Fig.1 exact; literal source comparison completed |
| Correct host-switch links and switch chain | READY | Ten exact data links, three distinct controller connections |
| Remote Ryu c0 endpoint | READY | Fig.1 127.0.0.1:6633 retained; topology does not own Ryu process |
| OpenFlow 1.3 switches | READY | Explicit source/config/adapter and validation mapping |
| Pure network configuration structure | CONDITION F-01 | Freeze minimal shapes/DPID/port mapping and defer later parameter groups |
| Mininet construction and startup | CONDITION F-02 | Concrete injectable boundary, readiness definition and failure propagation |
| Clean shutdown / partial failure | CONDITION F-02 | Owned stop/main finally semantics; no unrelated resource cleanup |
| Windows static and unit testing | READY AFTER F-01/F-02 | Future standard-library tests exercise pure values/fakes without installed Mininet/Ryu |
| Actual topology/controller/OVS reachability evidence | NOT VERIFIED | Future provided-Ubuntu validation; not a precondition for Windows-only code work |

The future local tests should assert the exact source address/link/controller sets,
not copies of arbitrary implementation internals. Appropriate later fake-adapter
checks include no allocation on invalid configuration, the correct parameters
passed to each node/link, partial-start failure cleanup and successful ownership
handoff/stop. No such test has been written or run in this audit.

Freeze source topology now; freeze only necessary API/DPID/port/lifecycle choices
before Phase 1. Do not force unresolved IDS thresholds, active-flow sampling or
security timing into Phase 1 as made-up configuration constants. Resolve forwarding
matches and h8 default before Phase 2, monitoring/rate contracts before Phase 3,
tracker/mitigation state before Phase 4, and measurement ownership before Phase 5.

## 11. Final verdict and handoff boundary

**GO WITH CONDITIONS.** Phase 0 is sufficiently accurate for the stated Phase 1
after the two bounded contract clarifications F-01 and F-02 are reviewed and made
under appropriate user authorization. There is no need to redo the PDF analysis,
change the source topology, rewrite the RTM or implement later-phase logic to
address those conditions. The four MAJOR later-phase findings remain scheduled
obligations before their affected code, not silent approvals of those designs.

Handoff integrity checks: all 22 pre-audit project file hashes remain unchanged;
the only new project file is docs/phase0-audit-report.md; source/copy PDF hashes
match; no local/remote refs or commits exist; working tree contains 23 untracked
files and no staged content. CW1's read-only status snapshot is unchanged from
before the report write. No business code or existing documentation was modified.
These conclusions are action/baseline scoped, not a global filesystem forensic audit.

No package, VM, WSL or Docker environment was created. No Ubuntu, Mininet, Ryu,
OpenFlow, network, IDS or performance test was run. No commit or push was performed.

**STOP after this audit. Phase 1 has not started and still requires the user's
explicit next instruction.**
