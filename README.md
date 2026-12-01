# NetGuardian - Enterprise SDN Management

CSI201 Coursework II, AY2026/27 Semester 1. Repository: [userzsy/CSI201_CW2](https://github.com/userzsy/CSI201_CW2).

**CURRENT STATUS: Phase12 — APPROVED WITH DOCUMENTED LIMITATIONS.**
Core Task1-5 native evidence and five-run metrics have been independently audited.
All 23 Python files now use reviewed English explanatory comments/docstrings.
Per-file semantic AST and runtime strings match Phase11; validated parameters remain unchanged.
Formal Report, Video, final ZIP and member explanation checks remain pending.

**CURRENT ENVIRONMENTS: Windows Python 3.12.14 and Ubuntu Python 3.8.10.**
Use the [final operation guide](docs/final-operation-guide.md),
[eleven-file Codes/SHA256 manifest](docs/final-submission-code-manifest.md) and
[current compliance audit](docs/phase12-final-compliance-audit.md)
and [historical Phase11 audit](docs/phase11-final-coursework-code-audit.md).
The external [Report materials index](D:/Campus/CSI201_CW2_Report_Materials/Report_Materials_Index.md)
contains genuine copied evidence, data tables, source locations and remaining-report duties.
See [Phase9 functional validation](docs/phase9-functional-validation.md) for actual
evidence, the ICMP count fix, rate results and limitations. The earlier
[Phase8 record](docs/phase8-ubuntu-native-validation.md) remains historical evidence.
See [Phase10 performance validation](docs/phase10-performance-validation.md) for
the five actual runs, four metrics, sample standard deviations, independent raw-data
audit and OVS2.13.8 environment drift. Source/test logic remains at the Phase9 baseline.

config.py/topology.py implement Task 1; policy.py/controller.py implement Task 2
IPv4 policies and the Ryu OpenFlow 1.3 learning switch. Config, topology and policy
import without network libraries. The real controller requires Ryu; Windows tests
load it using test-only API/parsed-header stubs. Task 3 traffic/server/monitoring
uses the standard library and namespace adapters. Task 4 adds pure flow tracking,
confirmed-generation IDS and scoped automatic mitigation. Task 5 now coordinates
owned processes, policy-aware functional checks and five independent performance
runs. Targeted T3-04 TCP_INFO measurement and pacing now have additional local
regressions; Phase9 adds native logical-segment measurements. Unit tests use mocks/temp data.
Phase 8 has now validated actual project Mininet startup, the team Ryu controller,
OpenFlow 1.3 forwarding/statistics, h7 TCP lifecycle and real TCP_INFO parsing.
Phase9 now verifies full Task1 topology/pingall, Task2 policy/idle5, Task3 genuine
traffic/CSV/graphs and three TCP target rates, and Task4 detection/blocking/legitimate
continuity/recovery. All304 original tests plus one new regression pass in both
systems. Phase10 verifies the full original functional CLI and five fresh performance
networks; each real RTT run succeeds5/5. Mean RTT3.70456ms, peak active entries106,
detection9425.723586ms and Barrier confirmation2.894278ms. Required metrics and
their means/sample SD were independently recalculated from original evidence.
Phase11 independently verifies source equivalence, all94 RTM rows, raw manifests,
five-run calculations and20 reproducible SVGs, with limited current-environment startup.
OVS remains2.13.8; current boot kernel-139 differs from historical-46 and is separately recorded.
Final report/video/ZIP, AI acknowledgment and member explanation checks remain pending.
Stop after Phase12 compliance and reviewed-source handoff.

## Purpose and authoritative specification

NetGuardian is a planned integrated Python SDN platform for an enterprise network:
programmable deployment, Layer-2 forwarding, Layer-3 policy enforcement, traffic
monitoring, new-TCP-flow-rate intrusion detection, and automatic mitigation.
The five tasks are specified in the verified original
[Coursework_II.pdf](docs/reference/Coursework_II.pdf), pp.1-5; submission and integrity
rules are on pp.6-8 and marking criteria on pp.9-11. Read [AGENTS.md](AGENTS.md)
before modifying this project.

This team coursework contributes 20% of the module mark. The PDF states a deadline
of **10 December 2026, 23:59**, with the team leader submitting through Learning Mall
(p.1). These are transcribed source facts, not a live Learning Mall verification.

## Original network

Fig.1 (p.2) specifies controller `c0` at `127.0.0.1:6633`, three OpenFlow 1.3 switches,
and a chain of data links `s1 - s2 - s3`. All three switches connect to c0 over
OpenFlow. Host links are `s1: h1,h2`; `s2: h3,h4,h5`; `s3: h6,h7,h8`.
There is no direct s1-s3 link. These are 10 data links (8 host, 2 inter-switch),
plus the 3 controller connections.

| Host | Role | IP address | MAC address |
|---|---|---|---|
| h1 | Administrator 1 | 10.0.1.11/16 | 00:00:00:00:01:11 |
| h2 | Administrator 2 | 10.0.1.12/16 | 00:00:00:00:01:12 |
| h3 | Staff 1 | 10.0.2.21/16 | 00:00:00:00:02:11 |
| h4 | Staff 2 | 10.0.2.22/16 | 00:00:00:00:02:12 |
| h5 | Engineering | 10.0.2.23/16 | 00:00:00:00:02:13 |
| h6 | Guest | 10.0.3.31/16 | 00:00:00:00:03:11 |
| h7 | Enterprise Server | 10.0.3.40/16 | 00:00:00:00:03:20 |
| h8 | Security Test Host | 10.0.3.99/16 | 00:00:00:00:03:99 |

Table 1 (p.1) is authoritative for these addresses. Fig.1 labels three organizational
groups with the same `10.0.0.0/16`; preserve /16 rather than inventing /24 subnets.
Table 2 (p.3) allows h1-h5 to h7 and denies h6 to h7. Task 4 additionally requires
h8 low-rate operation, blocking during mitigation, and restoration afterwards.
Task 1 all-host connectivity is a baseline using the permitted lab learning switch;
Task 2 replaces it with the team's policy controller.

## Technology and module responsibilities

Target stack: Python 3, Mininet Python API, Ryu, Open vSwitch, OpenFlow 1.3, and
packages already available in the module-provided Ubuntu VM (pp.6-8). Prefer the
standard library. Task 3 generates SVG with the standard library;
no additional third-party package is assumed or authorized.

| Required module | Planned responsibility |
|---|---|
| `topology.py` | Implemented/local fake tests: Task 1 network construction, separate start/stop, lazy CLI; Ubuntu pending |
| `controller.py` | Tasks 2-4 forwarding, one stats/IDS scheduler, scoped mitigation/Barrier/FlowRemoved/security CSV; local stub tests only |
| `traffic_generator.py` | Implemented ICMP, persistent TCP, configurable distinct-port h8-to-h7 attempts; namespace workers |
| `monitoring.py` | Implemented multipart flow/port collection, reset-aware counters, CSV and offline labeled SVGs |
| `experiment.py` | Task 5 integration, functional checks, five independent runs and averages |

Auxiliary modules are engineering organization: `config.py` implements frozen
Task 1 dataclasses, NETWORK_CONFIG/validation, Task 2 settings, Task 3 defaults and
Task 4 IDSConfig and Task 5 ExperimentConfig;
`policy.py` implements pure PolicyAction/PolicyDecision/check_policy; `flow_tracker.py`
implements immutable keys, SYN/statistics confirmation, generations and fixed windows; `tcp_server.py`
implements the h7 TCP service; `runtime.py` supplies standard-library run/status/event
coordination; `__init__.py` enables package organization. All additional
submitted files must be described in the final report (p.6).

Task 5 p.5 names `experiment.py`; the submission list p.6 names `Experiment.py`.
The user decided on2026-11-24 to use **`experiment.py` only** for development,
commands, imports and submission inventory. C-01 is closed as an internal decision.
The PDF discrepancy remains unchanged; no teaching-team confirmation is claimed.

## Project tree

```text
CSI201_CW2/
|-- AGENTS.md
|-- README.md
|-- .gitignore
|-- Codes/
|   |-- __init__.py
|   |-- topology.py
|   |-- controller.py
|   |-- traffic_generator.py
|   |-- monitoring.py
|   |-- experiment.py
|   |-- config.py
|   |-- policy.py
|   |-- flow_tracker.py
|   |-- tcp_server.py
|   |-- runtime.py
|   `-- results/.gitkeep
|-- tests/
|   |-- .gitkeep
|   |-- test_config.py
|   |-- test_policy.py
|   |-- test_controller.py
|   |-- test_traffic_generator.py
|   |-- test_tcp_packet_rate.py
|   |-- test_tcp_server.py
|   |-- test_monitoring.py
|   |-- test_flow_tracker.py
|   |-- test_ids_controller.py
|   |-- test_performance_metrics.py
|   |-- test_experiment_orchestration.py
|   `-- test_topology_config.py
|-- docs/
|   |-- reference/Coursework_II.pdf
|   |-- architecture.md
|   |-- implementation-plan.md
|   |-- interface-contracts.md
|   |-- local-validation-log.md
|   |-- phase6-final-code-audit.md
|   `-- phase0-audit-report.md
|-- Report/.gitkeep
`-- Video/.gitkeep
```

The local `.git/` metadata is not a submission artifact. Genuine Phase9/10 CSVs,
graphs and raw logs are preserved in the external evidence directories linked by
their validation reports. The final report PDF and demonstration video remain
pending; genuine evidence needed for assessment must later be packaged deliberately.

## Development roadmap and validation

| Phase | Scope | Approval boundary |
|---|---|---|
| 0 | Initialization, verified PDF, architecture, interfaces, RTM | Completed; historical audit preserved |
| 1 | Task 1 configuration and Mininet topology | Native verified in Phase9 |
| 2 | Task 2 Ryu learning and enterprise policies | Native verified in Phase9 |
| 3 | Task 3 traffic generation and monitoring | Native verified in Phase9 with documented rate/capture limits |
| 4 | Task 4 IDS, mitigation, recovery | Native verified in Phase9 and integrated in Phase10 |
| 5 | Task 5 integration and five-run evaluation | Native verified in Phase10; final report discussion pending |
| 6 | Final local audit and code freeze | Completed with documented runtime/partial-requirement conditions |

See [implementation-plan.md](docs/implementation-plan.md) for acceptance criteria,
the full requirements traceability matrix (RTM), submission rules, and unresolved
issues. See [architecture.md](docs/architecture.md) for design/risk decisions and
[interface-contracts.md](docs/interface-contracts.md) for public interfaces
and schemas. config/topology/policy/Task 2 controller contracts are implemented;
Task 3-5 APIs are implemented as documented; Phase9/10 provide real course-VM evidence.

Windows checks use compileall and standard-library unittest. The existing276 tests
cover independently transcribed source values, invalid configuration, dependency
injection, API arguments, inventory/failure cleanup, pure policies and controller
matching/buffers/MAC/disconnection behavior, traffic/server lifecycle and monitoring.
Tracking/IDS are locally tested; actual security/performance timing remains pending. Adapter fakes cannot
prove actual OpenFlow behavior.

```powershell
python --version
python -m compileall -q Codes tests
python -m unittest discover -s tests -v
```

Use an existing Python interpreter; this session used bundled Python 3.12.14
explicitly because the bare Windows python command resolves to an app alias.
No packages or system-wide settings were changed. Full commands and results are in
[local-validation-log.md](docs/local-validation-log.md#k-phase-1-local-validation).

Phase 2 adds 13 pure policy tests and 27 controller contract tests; see
[section L](docs/local-validation-log.md#l-phase-2-local-validation). The production
controller has no fake Ryu fallback. Tests do not verify native codec/event loop,
switch tables, timing or reachability.

NETWORK_CONFIG is immutable. DPIDs encode s1/s2/s3 as 16-digit hex 1/2/3;
switch ports are explicit and deterministic, host ports are allocated by Mininet.
These are documented implementation choices. build_network returns built but not
started; start_network starts and checks objects only; stop_network performs one
cleanup attempt. main provides lazy CLI with finally cleanup, retaining primary
failures and logging secondary cleanup errors. F-01/F-02 of the Phase 0 audit are
resolved in the interface contract; its original report remains unchanged.

Future authorized Ubuntu entry from repository root: `sudo python3 -m Codes.topology`
(or `python3 topology.py` in Codes with appropriate privileges). It requires the
external permitted Ryu baseline app already running at the configured endpoint.
These launch commands have not been executed in the course VM. A successful
start_network object check would still not prove controller connection or ping.

The Phase 2 app replaces the lab learning switch for Task 2. A future course-VM
launch, **not executed here**, is `ryu-manager --ofp-tcp-listen-port 6633 controller.py`
from Codes; use a separate privileged topology invocation. Check the VM's actual
installed versions and import/launch behavior first. The port must match config;
do not silently use a default port. The Task 1 universal baseline and Task 2's
expected h6-h7 denial are separate acceptance scenarios.

Policy evaluation occurs after source MAC learning and before any IPv4 forwarding
or Packet_Out. Only h6-h7 IPv4 is denied; ARP, h6 to other hosts, h1-h5 to h7 and
h8 remain permitted. Unknown valid addresses default to normal forwarding; malformed
IPv4 is rejected. Per-DPID learning logs timestamp/MAC/port and handles moves with
selective forwarding-cookie deletion. Priorities: policy DROP 100 > forwarding 10
> table-miss 0; dynamic entries idle5, table-miss idle0/hard0. TCP matches include
ingress, EtherType, MACs, both IPv4 addresses, IP protocol and both TCP ports;
ARP/other protocols cannot install a broad IPv4/TCP bypass. Packet_Out handles
unknown/group destinations and buffered/unbuffered packets without duplicates.
No monitoring, IDS or automatic mitigation is implemented in this phase.

The preceding paragraph records the Phase 2 boundary. Phase 3 now adds the
following traffic/server/monitoring functionality, with Ubuntu execution pending.

## Task 3 usage and monitoring outputs

These are **future course-VM commands, not executed here**. Inventory the supplied
Python/Ryu/Mininet/OVS and existing Linux ping first; do not install packages.
Start the team controller at the configured port and the topology from repository
root as described above. In the resulting Mininet CLI, use the Python APIs so
Host.popen owns each namespace process:

```text
mininet> px from Codes.tcp_server import start_server, stop_server
mininet> px service = start_server(net.get('h7'), port=5001)
mininet> px from Codes.traffic_generator import run_icmp, run_tcp, run_high_rate_tcp
mininet> py run_icmp(net.get('h1'), 'h2', packet_rate_pps=10, duration_s=10, count=100)
mininet> py run_tcp(net.get('h1'), packet_rate_pps=10, duration_s=10, port=5001, payload_size=128)
mininet> py run_high_rate_tcp(net.get('h8'), connection_rate_per_s=50, duration_s=10, port=5001, payload_size=128)
mininet> py stop_server(service)
```

The generator CLI is also available **inside the source namespace**. For example,
in Mininet CLI launched from repository root (quote the host-name option values
so Mininet's host-name-to-IP substitution does not rewrite them):

```text
mininet> h1 python3 Codes/traffic_generator.py --mode icmp --source 'h1' --destination 'h2' --rate 10 --duration 10 --count 100
mininet> h1 python3 Codes/traffic_generator.py --mode tcp --source 'h1' --destination 'h7' --rate 10 --duration 10 --port 5001 --payload-size 128
mininet> h8 python3 Codes/traffic_generator.py --mode high-rate-tcp --source 'h8' --destination 'h7' --rate 50 --duration 10 --port 5001 --payload-size 128
```

Rate units: ICMP packets/s; normal TCP **target data segments/s** with a persistent
connection and TCP_NODELAY; high-rate TCP connection attempts/s with one unique
source port per attempt. Normal TCP caps the effective payload at the observed
send MSS minus the newline byte, retaining both requested/effective sizes. It
schedules each send from the actual preceding send start, without catch-up bursts.
Linux TCP_INFO snapshots independently measure transmitted data/total segment
deltas and actual monotonic duration. Messages, data segments and total segments
are separate; unsupported measurement stays unavailable, not a message-count fallback.
Source ports 20000..60999 are used once per high-rate run, even on failure; planned
attempts exceeding the pool fail validation. Actual result JSON distinguishes
attempts, connected/failed connections, acknowledged messages and errors. Slow
connects lower achieved rate; no catch-up burst or silent success is reported.
Server readiness follows actual listen; its per-client threads consume bounded
newline frames, reply OK, log connections and close owned sockets on shutdown.

Controller monitoring uses one cooperative hub task with a 2 s poll interval and
1 s reply deadline, both configurable in frozen MonitoringSettings. Required
s1-s3/host-port rosters come from original config, independently of connections.
XID/DPID/kind correlate multipart replies; partial/late/missing samples are flagged.
Task 2 policy/learning/matching and idle5 rules remain in place. This records the
Phase 3 boundary; Phase 4 now adds the IDS behavior below.

At runtime only, the single controller writer creates/appends these UTF-8 CSVs
under Codes/results; no genuine result files have been created locally:

| File | Contents and units |
|---|---|
| flow_stats.csv | Run/sample/time/switch, table/priority/cookie/JSON match/role, cumulative packets/bytes, individual duration_s, idle_timeout_s and non-table-miss active_flows |
| port_stats.csv | All requested port counters including errors/drops, host_facing, duration_s, delta RX/TX bytes, actual delta_elapsed_s and delta_status |
| monitoring_intervals.csv | Required six monitoring fields plus per-kind completion, cumulative flow sums/max duration, host-ingress byte delta/Mbps and volume status |

First/reset/reconnect/missing samples have empty deltas. Any missing selected host
port invalidates the whole switch volume. Flow sums are cumulative-entry snapshots,
not instantaneous unique traffic. Host-ingress Mbps sums RX-byte deltas over
selected host ports using actual sample separation; switches remain separate
series. Active count excludes known table-miss and sums all three switch-local
counts only for complete required-roster intervals. These counts include policy
DROP entries and are not distinct new TCP connections. Exact schemas/defaults
are in [interface-contracts.md](docs/interface-contracts.md).

After genuine collection, generate the two labeled standard-library SVGs offline:

```bash
python3 -m Codes.monitoring --results Codes/results --run-id ACTUAL_RUN_ID
```

Use the run_id from the collected CSV. With one run only, --run-id may be omitted.
active_flows.svg plots complete network entry counts; traffic_volume.svg plots
separate switch host-ingress Mbps. Gaps break lines and real zero stays zero.
No graph uses fake fallback data. Test CSV/SVG fixtures and their rendered visual
review were temporary and removed. See [Phase 3 validation](docs/local-validation-log.md#m-phase-3-local-validation).

## Task 4 IDS, mitigation and recovery

The following APIs were implemented in Phase4 and subsequently native-verified in
Phase9/10; the final audit retains the measured limits. IDSConfig engineering
settings are W=5 s, threshold=5 confirmed new generations/s, low=1 connection/s,
high=10 connections/s and hard timeout=15 s, targeting h8->h7 TCP. These are initial
engineering values, not coursework-mandated or independently optimized values.
Task 3's default50 connections/s remains unchanged; Task 4 callers explicitly use
IDS_SETTINGS rates. Separate clean runs are needed to interpret low/high results
and avoid silently treating source-port/TIME_WAIT failures as achieved traffic.

A canonical s3/port4 initial SYN creates a candidate. Only accepted complete flow
statistics matching its own forwarding cookie confirms it. Repeated Packet_In,
retransmissions, repeated polls and downstream switch copies do not add counts.
Half-open W5 windows use the initial SYN time, with existing poll2+reply1=3 s of
confirmation grace; rate=count/W, strictly >threshold. Delayed confirmation at or
after end+grace is recorded as late and does not rewrite published rates. An
unconfirmed generation is not assumed successful. Removal retires its active
state; a bounded retired candidate can still be confirmed by an old request's
late snapshot before grace closes, without affecting a newer generation.

Same tuple reused while its old match remains active is not reliably observable.
Only actual current-installation FlowRemoved allows a later SYN generation;
FIN/RST alone does not. Continue using distinct source ports in the generator.
Per-install cookies reject stale statistics/removal after reinstallation/reuse.
MAC movement deletes forwarding-role cookies only, preserving table-miss/policy/
mitigation. All three switches remain monitored for Task 3.

A suspicious window emits one structured ALERT and installs only h8->h7 IPv4/TCP
DROP on source ingress. Priority200 > policy100 > forwarding10 > table-miss0.
idle5 and hard15 both apply; the earliest actual removal recovers access. DROP is
not repeatedly reinstalled to fill15 seconds. Active/pending/uncertain mitigation
also suppresses matching Packet_Out; h1-h5 and h8's unrelated destinations,
ARP/ICMP and unchanged Task 2 policies retain their behavior.

Flow_Mod then same-datapath Barrier use associated XIDs/event/cookie. Barrier Reply
records ordered installation confirmation, not a failed-packet observation. Duplicate
crossings do not create another alert/DROP or reset timestamps/timeouts. Flow_Mod
rejection, uncertain sends, Barrier errors, disconnection and stale events have
explicit states. FlowRemoved records controller receive time, reason and switch
rule duration; actual precise switch expiry is not fabricated. If its callback is
missing, a complete post-install request proving cookie absence can clear stale
state with an ABSENT observation and no invented removal timestamp.

For later authorized course-VM tests, reuse the Task 3 h7 server and pass the initial
IDS rates explicitly in separate runs, for example in Mininet CLI:

```text
mininet> px from Codes.config import IDS_SETTINGS
mininet> py run_high_rate_tcp(net.get('h8'), connection_rate_per_s=IDS_SETTINGS.low_rate_connections_per_s, duration_s=10)
mininet> py run_high_rate_tcp(net.get('h8'), connection_rate_per_s=IDS_SETTINGS.high_rate_connections_per_s, duration_s=10)
```

The examples require the existing imports/server from Task 3 and have **not been
run here**. Inspect achieved rates/confirmation coverage, align measurement windows,
then calibrate W/threshold/durations. Stop abnormal traffic before the recovery
demonstration. Continued new abnormal connections after recovery may alert again.

Only real runtime detections create Codes/results/security_events.csv. Its ALERT
rows contain event/time/source/destination/rate/threshold/W/ingress; lifecycle rows
share run/event/cookie and preserve request/Barrier/removal/error timings. Missing
optional times are blank. The existing single writer flushes records; no extra
scheduler or fake low-rate alert rows. Exact schema/state/API and the four historical
audit-risk resolutions are in [interface-contracts.md](docs/interface-contracts.md).
This records the Phase 4 boundary. Phase 5 implements runner launch/probe journals
separately, as described below. See [Phase 4 validation](docs/local-validation-log.md#n-phase-4-local-validation).

## Task 5 integration and performance evaluation

The following commands are for the supplied Ubuntu VM and **have not been run here**.
Use its existing dependencies; the runner requires Linux/root and an unused
configured controller endpoint. From the repository root:

```bash
sudo python3 Codes/experiment.py --mode functional
sudo python3 Codes/experiment.py --mode performance --runs 5
sudo python3 Codes/experiment.py --mode all --runs 5
python3 Codes/experiment.py --help
```

`all` executes the full functional workflow once, then starts five fresh
Ryu/Mininet/server/IDS/monitoring/tracker instances. Each evaluation gets a UUID
directory at `Codes/results/runtime/<evaluation_id>/`; its `functional` and
`run_01` through `run_05` directories have independent run UUIDs and manifests.
Ryu stdout/stderr is captured in controller.log. Readiness requires a healthy
owned PID, its actual Linux LISTEN socket, expected connected s1-s3 DPIDs and a
fresh complete monitoring interval. A PID alone is insufficient. h7's existing
server API confirms its listener before traffic starts.

Functionality checks configured hosts/MAC learning, h1/h3->h7 allow, h6->h7 deny,
h6->h1 allow, ICMP, normal TCP/server responses, flow/port CSV, low-rate no-alert,
high-rate alert/rate/Barrier/scoped DROP in actual Flow Statistics, blocked h8,
legitimate h1 during mitigation, actual FlowRemoved and restored h8. Abnormal
traffic stops before recovery. Integrated acceptance does not use pingall;
Task 1's unrestricted baseline uses the separate permitted lab controller.

| Required per-run metric | Implemented definition |
|---|---|
| average_rtt_ms | Arithmetic mean of at least two exact successful h1->h7 ping samples before abnormal traffic; retain losses/raw replies |
| active_openflow_flows | Peak sum of s1+s2+s3 switch-local non-table-miss entries over complete snapshots; preserve full series and supplementary mean |
| intrusion_detection_time_ms | (controller ALERT ns - runner timestamp immediately before launching high-rate generator) / 1,000,000 |
| mitigation_response_time_ms | (same event/cookie Barrier Reply ns - detection ns) / 1,000,000 |

Elapsed timing uses integer monotonic_ns from the same host OS/boot/time namespace;
UTC ISO 8601 is for display. The runner launch marker follows the explicit Phase 5
request and includes dispatch overhead; it is not an actual first-SYN timestamp.
Barrier Reply is the requested installation marker; failed-packet probes remain
separate functional evidence. Installed policy/DROP and zero-packet entries count;
table-miss and incomplete snapshots do not become invented active counts.

Only real execution produces `Codes/results/task5/performance_runs.csv` and
`performance_summary.csv`. All attempts remain visible, including FAILED,
INCOMPLETE and NOT_RUN rows, with missing metrics empty. An evaluation ID separates
appended histories. Four means and sample standard deviations (n-1) are published
only for exactly five independent complete runs; `--runs` supports other trial
counts without declaring a valid five-run evaluation. Raw JSONL, CSV, worker JSON,
RTT samples, full active series and final status remain in each run directory.

CLI options include `--startup-timeout 30`, `--monitoring-interval 5` (IDS window),
`--poll-interval 2` (OpenFlow statistics), `--results-dir Codes/results`,
`--high-rate 10`, `--low-rate 1`, `--traffic-duration 20`, `--normal-rate 10`,
`--port 5001`, `--payload-size 128` and `--rtt-samples 5`. These are engineering
defaults validated for the Phase10 controlled workload. Output paths must stay under Codes/results.
Import/help does not start resources. Failures report INCOMPLETE/nonzero exit;
cleanup attempts traffic, server, monitoring ACK, Mininet, Ryu and logs in order,
retaining the original error alongside any cleanup errors. Ryu receives SIGINT,
then terminate/kill only after timeouts. No global service or process cleanup runs.

Exact schemas are in [interface-contracts.md](docs/interface-contracts.md), and
fresh local evidence is in [Phase 5 validation](docs/local-validation-log.md#o-phase-5-local-validation).
That Phase5 record was local only. Phase10 now supplies one complete native
functional demonstration and five independent quantitative runs; see its validation
report for every metric, mean/sample SD, exact CLI, raw evidence and limitations.
The final report and demonstration video remain separate future work.

## Phase 6 audit and local freeze

The [final audit](docs/phase6-final-code-audit.md) and
[validation logP](docs/local-validation-log.md#p-phase-6-final-local-audit) record
all94 RTM checks, architecture/interface/comment review and scoped regressions.
Ten new tests cover pacing-clock crossing, READY/accept-thread and secondary
cleanup failures, cached worker errors, actual-connect probe classification and
wrong-command ACK timeout. Existing ACK testing now exercises the actual handshake.
Every test module identifies its RTM scope; code comments are primarily Chinese.

LOCAL CODE IMPLEMENTATION: **COMPLETED, SUBJECT TO AUDIT RESULTS.**
UBUNTU NETWORK VALIDATION: **PENDING.**
REAL PERFORMANCE EVALUATION: **PENDING.**
FINAL REPORT AND VIDEO: **PENDING.**

At the Phase6 baseline T3-04 lacked independent TCP packet-rate measurement. The
targeted correction below supersedes that code gap; the audit itself is preserved.
At that historical Phase6 checkpoint no real OpenFlow/IDS/five-run result was VERIFIED.
The worker now records connect_attempted, so local socket/bind errors cannot pass
as h8 blocking evidence. No report, video, submission ZIP or experimental data was
created. C-01 is now internally closed by the user's lowercase decision.

## Targeted T3-04 correction - 2026-11-24

Local regression verification: all304 tests passed (276 unchanged existing tests
plus28 new targeted tests). This is Windows unit evidence, not native packet-rate validation.

Normal TCP keeps the existing service/protocol and rate argument. Target data
segment pacing is paired with **Linux TCP_INFO** as the sole measurement method,
requiring a returned prefix of at least160 bytes (Linux v4.6+ UAPI fields). It reads
send MSS, data_segs_out and segs_out from the same connected socket before data
starts and before close. No raw observer, extra connection, new package or network
setting is used. The per-worker JSON now records:

- target_packet_rate_pps, application_message_count/application_message_rate_per_s;
- observed_tcp_data_segments/data_rate_pps and observed_tcp_total_segments/total_rate_pps;
- measurement_duration_s, rate_deviation_percent, method/status/error/control status;
- send MSS, requested/effective payload sizes and raw start/end counters/times.

Data rate is counter delta / actual elapsed seconds; signed deviation is
(observed-target)/target*100. BELOW_TARGET/ABOVE_TARGET/AT_TARGET describe that
comparison without inventing an official tolerance. Short/unsupported TCP_INFO,
counter regression or invalid duration produces an explicit unavailable/invalid
status and null rates. Application responses can still succeed independently.

These are **kernel-accounted outgoing TCP segments**, including data retransmits,
not physical NIC packet capture or remote delivery proof. The total delta also
includes non-data control segments within the window, excluding the prior
handshake and later FIN/close. Offloading, loss, congestion and response delay can
change observed rate; differences remain visible. MSS bounds make one-frame-per-slot
a useful control policy but never a fabricated one-message/one-packet measurement.

Limited future course-VM validation may use the existing h7 server and source
namespace commands above with two normal-TCP targets, for example rate2 and rate4.
Inspect the actual returned counters/duration/deviation and responses. **No such
native run occurred here**: only docker-desktop WSL was listed, not a course Ubuntu
VM. T3-04/F-07/C-13 code and local checks are implemented; Ubuntu rate validation
is pending. Task4 connection rates/IDS and Task5 four metrics/CSV schemas are unchanged.
Details and final local test counts are in
[the targeted validation record](docs/local-validation-log.md#q-targeted-tcp-packet-rate-and-canonical-entry-fix).
Stop after the single targeted commit/push; no later phase starts automatically.

## Final submission, separate from the development repository

The ZIP must have exactly three top-level folders (p.7):

```text
CSI201-CW-II-Student1Name-...-StudentNName.zip
|-- Codes/   all required Python programs and needed auxiliary files
|-- Report/  Report_Coursework_II.pdf
`-- Video/   10-minute team demonstration
```

Use the actual team names; the original p.7 template lists Student1Name through
Student5Name and instructs adjusting to team size. The report must be **6 pages,
excluding the cover page**, in IEEE conference double-column PDF format (p.6),
with Abstract, Introduction, Related Work, System Design, Implementation, Testing
and Results, Conclusion, Acknowledgment/contributions, and IEEE References.
The cover includes every member's required full name and student ID. Every member
participates meaningfully in the 10-minute Tasks 1-5 demonstration (p.7).

The coursework is marked 50% report and 50% code: Tasks 1-5 carry 8%, 12%, 10%, 12%,
and 8% respectively (p.9). Detailed report weights are recorded in the plan.
All submitted programs must execute in the course Ubuntu environment; Windows
testing alone is insufficient.

AI assistance is permitted with restrictions (p.8): every member must understand,
evaluate, test, verify, and explain the work, and reference the AI tool used.
Generative AI must not create submission images, diagrams, plots, figures,
screenshots, or other visual evidence. Produce evidence from the team's actual
implementation/experiments and permitted conventional tools. Collaboration/sharing
is limited to the registered team; keep this repository private. Never fabricate
results. The Phase 0 documents are planning material, not a finished submission.
