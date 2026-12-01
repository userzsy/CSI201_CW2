# NetGuardian architecture - Phases 1-5 implementation, Phase 6 local audit

Phase12 updates explanatory comments/docstrings to English only. Per-file AST,
nonstring code tokens and runtime strings match the Phase11 baseline. Architecture,
interfaces, schemas, executable parameters and genuine Phase9/10 data remain valid.
See [Phase12 compliance audit](phase12-final-compliance-audit.md) for the current
review; earlier phase statements below retain their historical scope.

Phases 1-4 implement network/topology, policy/Ryu app, traffic/server/monitoring
and IDS/mitigation; Phase 5 implements system orchestration and performance
calculation with local unit validation. Phase 8 additionally validated limited native
startup/forwarding/statistics/TCP lifecycle on Ubuntu. Phase9 now validates Task1-4
core native functionality, with measured rate/capture limitations. Phase10 verifies
complete integration and five independent performance runs. Phase11 audits unchanged
production source, raw evidence and measurement boundaries; final report/video/ZIP
remain pending. See [Phase11 audit](phase11-final-coursework-code-audit.md),
[Phase10](phase10-performance-validation.md), [Phase9](phase9-functional-validation.md)
and the historical [Phase8](phase8-ubuntu-native-validation.md). The original
[PDF](reference/Coursework_II.pdf) is authoritative. **A** denotes an explicit
coursework requirement; **B** denotes a proposed engineering decision; **C** denotes
an unresolved issue. Page references use physical/printed PDF pages, 1-11.

## A. Enterprise network architecture

**A - p.1 Table 1; p.2 Fig.1 and Task 1.** One Ryu controller c0 at
`127.0.0.1:6633`, three OpenFlow 1.3 switches, and eight hosts. Controller connections
are c0-s1, c0-s2, c0-s3; they are control-plane relationships, not extra Mininet
host/data links. Data links are s1-s2, s2-s3, s1-h1, s1-h2, s2-h3, s2-h4,
s2-h5, s3-h6, s3-h7, s3-h8. There is no s1-s3 link or redundant path.

| Host | Switch | Exact role | Exact IP/prefix | Exact MAC |
|---|---|---|---|---|
| h1 | s1 | Administrator 1 | 10.0.1.11/16 | 00:00:00:00:01:11 |
| h2 | s1 | Administrator 2 | 10.0.1.12/16 | 00:00:00:00:01:12 |
| h3 | s2 | Staff 1 | 10.0.2.21/16 | 00:00:00:00:02:11 |
| h4 | s2 | Staff 2 | 10.0.2.22/16 | 00:00:00:00:02:12 |
| h5 | s2 | Engineering | 10.0.2.23/16 | 00:00:00:00:02:13 |
| h6 | s3 | Guest | 10.0.3.31/16 | 00:00:00:00:03:11 |
| h7 | s3 | Enterprise Server | 10.0.3.40/16 | 00:00:00:00:03:20 |
| h8 | s3 | Security Test Host | 10.0.3.99/16 | 00:00:00:00:03:99 |

h7 is protected; h8 produces controlled abnormal traffic. Fig.1 groups hosts as
Administration, Staff & Engineering, and Services & Guest, each labeled
`10.0.0.0/16`. This is one shared IP prefix as printed; do not infer VLANs, /24s,
routers, gateways, switch IP addresses, or extra links. Switch port numbers/DPIDs
are not prescribed; **B** assign stable explicit DPIDs and ports later in config
and verify the actual `net`/`dump` output before using any ingress mapping.
Phase 1 freezes the proposed DPIDs/ports as described below; they are not PDF values.

**A - p.3 Table 2.** IPv4 communication from h1/h2 (Administrators), h3/h4 (Staff),
and h5 (Engineering) to h7 is allowed; h6 (Guest) to h7 is denied. h6 must still
reach another non-protected host. **B** default allow for unlisted traffic maintains
ordinary L2 connectivity and Task 4 h8 baseline/recovery. Table 2 itself does not
list h8; the default-allow decision is now explicitly authorized for Phase 2 and
locally tested, supported by Task 4's test needs. Real access remains unverified.

## B. Software architecture and relationships

| Module | Responsibility | Planned collaborators / boundary |
|---|---|---|
| `topology.py` | Implemented: Mininet construction and separate start/stop lifecycle (Task 1); locally tested with fakes | config; returns a built, NOT started network; experiment calls start_network; imports stay lazy |
| `controller.py` | Task 2 plus single stats poller, Task 4 tracker/mitigation and Task 5 runtime hooks; local API-stub tests only | config/policy/monitoring/flow_tracker/runtime; sole datapath/event owner |
| `traffic_generator.py` | Implemented ICMP, persistent TCP and distinct-source-port TCP | config; bounded Host.popen argv workers in source namespace; TCP server receives line-framed messages |
| `monitoring.py` | Implemented multipart assembly, flow/port CSV, interval summaries and standard-library SVG | controller supplies correlated requests/replies; fixed required roster; reset-aware host-ingress deltas |
| `experiment.py` | Start/verify/measure/collect/clean up; five independent runs (Task 5) | config, topology, traffic_generator, tcp_server, completed monitoring outputs; manages controller subprocess |
| `config.py` | Unchanged Task 1 data/validator and Task 2 settings; appended Task 3 frozen settings and host_ip resolver | all implemented modules/tests; no Ryu or Mininet import |
| `policy.py` | Implemented pure PolicyAction/PolicyDecision/check_policy | resolves IPv4 hosts from config; no Ryu/Mininet import or OpenFlow construction |
| `flow_tracker.py` | Implemented immutable TCP keys, generation lifecycle, SYN candidates/statistics confirmation and fixed-window rates | controller; pure Python, no Ryu/I/O |
| `tcp_server.py` | Implemented h7 line-framed standard-library TCP service, per-client threads and explicit start/stop | Host.popen process readiness; traffic clients; no real local sockets tested |
| `runtime.py` | Shared run manifest/status/control/event and listener helpers | config only; no process launch or import-time I/O |
| `__init__.py` | Package marker | No executable initialization or network imports |

### Phase 1 contracts and current validation boundary

Audit F-01/F-02 are resolved under the user's explicit Phase 1 authorization.
Five frozen dataclasses (HostConfig, SwitchConfig, LinkConfig, ControllerConfig,
NetworkConfig) and tuple collections form NETWORK_CONFIG, the only runtime
topology definition. HostConfig.ip includes the Table 1 /16 prefix; controller.ip
is a bare IPv4 address. validate_network_config checks structures, unique names,
normalized IP/MAC identity, IPv4 prefixes, MAC/DPID syntax, attachments, endpoints,
undirected duplicate/self links, switch ports, controller and OpenFlow13 before
any allocation. This records Phase 1; Phase 2 adds only the policy/rule constants
below. Phase 3/4 settings remain; Phase 5 adds ExperimentConfig as documented in the contracts.

DPIDs are 16 lowercase hex digits: s1=0000000000000001,
s2=0000000000000002, s3=0000000000000003. Each switch's positive ports are
assigned in the existing link declaration order (s1-s2, s2-s3, then host links).
s1: 1=s2, 2=h1, 3=h2; s2: 1=s1, 2=s3, 3=h3, 4=h4, 5=h5;
s3: 1=s2, 2=h6, 3=h7, 4=h8. Host-side None ports are omitted from Mininet API
calls. DPIDs and port numbers are documented engineering choices.

TopologyDependencies injects the Mininet factory and RemoteController/OVSSwitch/
Host classes. Real imports occur only on demand. build_network validates first,
creates a network with controller=None/build=False/waitConnected=False, adds all
objects/links, calls build, and returns without start. start_network calls start
and verifies expected object names/counts. Success does not mean Ryu connection,
OpenFlow negotiation or ping success; none is tested here. stop_network attempts
native stop once and records its outcome. main lazily enters CLI with finally
cleanup. A build/start/CLI failure keeps its original exception; a secondary cleanup
failure is logged. Normal cleanup failures propagate; repeated cleanup does not
silently turn a recorded failure into success. Constructor failures before a handle
is returned remain the factory's responsibility.

The two standard-library test modules cover configuration oracles, invalid input,
API arguments, fake inventory and lifecycle failure cases. Real Ubuntu Mininet,
OVS/OpenFlow connections and all Task 1 command/ping/flow evidence remain pending.
See [interface-contracts.md](interface-contracts.md) for final signatures and
[local-validation-log.md](local-validation-log.md#k-phase-1-local-validation) for executed checks.

**B - process model.** Mininet/orchestration runs in one privileged process;
`ryu-manager` runs controller.py in another process on the same Ubuntu VM. The
controller owns its datapaths, MAC maps, tracker, and monitoring state. Experiment
must not instantiate a second controller or assume shared Python globals across
processes. h7 server and traffic jobs run in the appropriate host namespaces.
Controller outputs and an append-only lifecycle event file under one run directory
provide the small cross-process contract. No HTTP service, database, message bus,
or new package is proposed. A controller-ready record and per-switch connection
events gate startup; an explicit stop request/process signal ends polling and
flushes output before collection. See interface contracts for ownership.

### Phase 2 implemented controller and policy contract

NetGuardianController is a real RyuApp supporting OpenFlow 1.3, features events,
MAIN/DEAD state changes and Packet_In. It requires the course Ryu installation;
Windows tests inject API/parsed-header stubs in test-only module contexts. They do
not validate the native codec, dispatcher, Ryu startup or actual switch behavior.
policy.py is pure standard-library code, deriving bare IPv4-to-host identity from
NETWORK_CONFIG. check_policy(source_ip, destination_ip) returns frozen action,
reason and optional host identities. Only h6-h7 IPv4 is denied; h1-h5 to h7,
h6 to non-protected hosts, h8 and other valid unlisted addresses are allowed.
Malformed policy input raises ValueError; ARP is routed separately and never
passed to this IPv4 API.

The handler learns source MAC before policy/forwarding. mac_to_port is DPID-scoped;
new/moved entries log UTC timestamp, DPID, MAC, new port and previous port. A move
deletes only that MAC's source/destination forwarding-cookie entries on that
datapath, so stale paths can be relearned without deleting policy or table-miss.
Current datapath object identity protects a new connection from old DEAD/Packet_In
events. A current DEAD event clears only its datapath and learning table.

Rule priorities are policy DROP=100 > forwarding=10 > table-miss=0. These numbers
(except required table-miss zero) and cookie identities are engineering choices:
table-miss cookie=0, forwarding=1, policy DROP=2, exact 64-bit cookie mask for move
deletes, table 0. Every installed dynamic ADD uses idle_timeout=5/hard_timeout=0;
table-miss uses idle_timeout=0/hard_timeout=0 and controller output with NO_BUFFER
max length. Deletion messages do not install entries. No blanket table deletion
or permanent dynamic forwarding rule is used.

Forwarding matches always include in_port, eth_src, eth_dst and eth_type. IPv4
adds both IPs and ip_proto; TCP adds tcp_src and tcp_dst. Thus ARP or ICMP rules
cannot mask subsequent IPv4/TCP tuples, and new TCP ports cannot hit a cached
MAC-only forwarding rule. A parsed IPv4/TCP packet lacking the TCP header is
policy-checked and forwarded individually without a broad installed TCP rule.
Unparseable IPv4 is not forwarded via a L2 fallback. This is future observation
compatibility only: no tuple tracker, stats polling, detection, mitigation or rate
calculation is implemented.

An IPv4 DENY installs eth_type/IP-source/IP-destination DROP before any forwarding
or Packet_Out, including unknown/broadcast destinations. Allowed unknown unicast
and multicast/broadcast use Packet_Out FLOOD on the specified loop-free tree;
FLOOD is not cached. Known unicast installs a scoped forwarding rule. If Flow_Mod
consumes a valid buffer (including ID 0), no second Packet_Out is sent; unbuffered
packets require exactly one Packet_Out carrying original data. Buffered flood
uses the buffer reference and no copied data. Same-ingress output is suppressed.
LLDP control frames and missing Ethernet headers are ignored.

Before any Ubuntu execution, inspect the provided Ryu/OVS versions and run the
native app on the Fig.1 port explicitly; Windows validation cannot confirm that
environment. The Task 1 lab-controller universal pingall baseline remains separate
from Task 2's intentional h6-h7 denial. See validation-log section L for this
phase's executed checks; no runtime flow dump or reachability evidence exists yet.

### Phase 3 implemented traffic and monitoring contract

All numeric defaults below are engineering starting points, not source values or
measured/calibrated rates: requested ICMP/TCP-message rate 10/s, high-rate TCP
connection attempts 50/s, duration 10 s, payload 128 bytes, destination TCP port
5001, socket timeout 1 s, process shutdown grace 3 s, maximum payload 65536 bytes.
Source ports 20000..60999 are allocated once in ascending order within a high-rate
run; a ceil(rate*duration) budget beyond that pool is rejected before launch.
The server's newline framing adds one byte per message and returns OK plus newline.

Public run_icmp/run_tcp/run_high_rate_tcp take a Mininet source Host; their only
launcher is Host.popen with an argv list and shell=False. The worker CLI requires
a Linux non-root network namespace; TCP/ping bind the configured source IP. Host
names resolve through NETWORK_CONFIG. Normal TCP keeps one connection, requests
TCP_NODELAY and paces acknowledged application messages. High-rate TCP creates,
binds, connects, exchanges a small frame and closes for each unique source port;
failures consume their port and are recorded, not retried on that tuple. Slow
connections reduce achieved rate rather than causing a catch-up burst. Requested
TCP message pps cannot guarantee on-wire packet pps due to TCP segmentation,
ACKs and retransmission; source audit F-07's real-rate verification remains open.
ICMP uses existing Linux ping with -i/-c/-w, bounded by the worker duration, and
parses actual transmitted/received statistics. No new package is needed.

TCPService owns a ThreadingTCPServer: one accept thread plus one thread per
client, bounded newline frames, one response per frame, and timestamped connection
logs with actual received payload bytes/errors. Idle timeout checks do not close
a valid slow persistent client. start_server(h7) launches in h7 and waits for a
READY line printed only after listen; stop_server terminates/waits then kills only
that owned process if needed. Worker signals stop accept, close owned client
sockets, and join threads. Local tests use in-memory listeners/clients only.

One controller hub coroutine starts/stops with the Ryu application. Every 2 s it
begins a required-roster cycle and sends flow and all-port requests to connected
s1-s3, assigning/registering each XID before send. Both kinds have a 1 s reply
deadline. Ryu handlers only delegate DPID/kind/XID/more/body; no handler does CSV
I/O or graph rendering. Each final multipart piece completes only its own request.
Late/duplicate/wrong-XID and old-connection replies are ignored. Polling CSV writes
are single-writer; failures stop collection with a log. File I/O and high-load
scheduler responsiveness require VM validation. Graphs are an explicit offline step.

Monitor keeps the configured three-switch roster and required host-facing ports
separate from current connections (F-06 contract resolved locally). At deadline it
emits one status row for every required switch, including disconnected ones.
Complete flow replies may be recorded independently from complete port replies;
the interval is COMPLETE only when both are complete. Partial multipart rows are
discarded. Flow summaries exclude only known table-miss (table0/priority0/cookie0/
empty match), sum current non-table-miss entry counters and take maximum duration
(empty duration for zero entries); these are cumulative-entry snapshots, not
instantaneous or unique end-to-end traffic. Policy DROP entries count as active.

Port deltas require adjacent completed samples, nondecreasing supported counters,
nonregressing duration and positive actual reply-time separation. First/reset/
disconnect/missing replies or ports produce gaps; unsigned all-ones unsupported
counters stay empty. Whole-switch host-ingress volume requires every selected
host port to have a valid RX delta. Mbps = sum(delta_rx_bytes*8/elapsed_s/1e6)
over those ports, kept as three separate switch series. No inter-switch link sum
is called unique network payload. The active graph sums switch-local entries
only when all three required interval rows are COMPLETE. Missing data breaks
lines; true zero remains zero. Both labeled SVGs read existing CSV and select one
run; unit fixtures stay temporary. Exact schemas/APIs are in interface-contracts.

### Phase 4 implementation and audit-risk closure

IDSConfig initial values are W5 s, threshold5 confirmed new flows/s, low1/high10
connection attempts/s, hard15 s, source h8/destination h7/TCP6. These are requested
engineering starting values, uncalibrated and not PDF-prescribed. Task 3 defaults
remain intact; pass IDS low/high rates explicitly to run_high_rate_tcp. Stop the
abnormal generator before demonstrating timeout recovery; new abnormal traffic
continuing after recovery can legitimately trigger another event.

F-03 lifecycle is now specified/locally tested: candidate -> stats-confirmed
active generation -> actual current-installation FlowRemoved retirement. A fresh
installation cookie is session32/serial24/role8; replacement of one generation's
forwarding entry replaces its cookie mapping so old stats/removal cannot affect
its current installation or a newer generation. MAC-move deletes use low-byte
forwarding role1 only, preserving roles0/2/3. This supersedes Phase 2's exact
forwarding-cookie delete mask. Task 3's unchanged exact-cookie role display can
call new session cookies unknown; counts still include those actual entries.
Unconfirmed retired candidates retain only bounded metadata until their window
closes, so a pre-removal request's late snapshot can confirm the old generation
within grace without reviving active state or confirming a reused tuple's new one.

F-04 state/error/idempotency is frozen: one source/destination/ingress record is
REQUESTED, PENDING_BARRIER, ACTIVE or UNCONFIRMED until REMOVED, ABSENT, FAILED or
DISCONNECTED. Original event/detection/request times are never reset by repeated
crossings. Ryu send queue False/exception is not proof of success. Flow_Mod errors
fail the action; Barrier errors remain unconfirmed. Old connection/cookie/XID
callbacks cannot mutate a newer event. FlowRemoved supplies controller receive
monotonic time, reason and switch duration; a missing callback followed by complete
post-install absence records observation only, not a made-up expiry.

F-05 event attribution is implemented: controller owns real ALERT,
request, Barrier and removal records in security_events.csv, linked by run/event/
cookie. Phase 5 experiment owns launch/probe observations in separate
storage, with the same clock/IDs; it must never write controller CSV or invent a
controller-side failed-probe event. Barrier-confirmed minus detected time is the
requested ordered-installation marker. It does not prove an end-to-end packet
failed or supply an exact synchronized switch-expiry timestamp. Actual flow dumps,
h8/legitimate probes remain pending Ubuntu execution. Phase 5 implements these
producers and the explicitly requested runner-launch/Barrier metric definitions;
no real measurements or five-run results exist.

F-06 required-roster/missing-port completeness stays as implemented in Phase 3;
IDS additionally filters to source ingress instead of summing all-switch stats.
These four design risks have explicit implementations/contracts and local cases;
real acceptance remains pending. Exact APIs and CSV columns are in the interface
contract. Original historical Phase 0 audit is unchanged.

Required external dependencies remain in runtime adapters. Pure config, policy,
tracking, and aggregation are designed for Windows `unittest`. Local fakes do not
prove Ryu event timing, Mininet namespaces, OVS rules, or wire behavior.

## C. Implemented data flows, native validation pending

1. **MAC learning/forwarding (A p.3; B ordering).** Switch feature event installs
   persistent table-miss to controller. Packet_In identifies datapath/input port,
   parses packet, and learns source MAC in `mac_to_port[dpid]`. Decide policy before
   any forwarding/Packet_Out. Allowed unknown destinations are flooded on this
   loop-free tree; known destinations receive an appropriately scoped forwarding
   Flow_Mod and Packet_Out (or correct buffer handling). MAC learning appears in
   controller logs. All dynamic rules have idle_timeout=5; table-miss survives.
2. **Layer-3 policy (A p.3).** For IPv4, consult policy.py using source/destination
   IP; a deny produces no forwarding Packet_Out and installs the visible h6-h7
   DROP match. Permit ARP resolution without using a MAC-only rule that could
   later bypass IPv4 checks. **B** ARP forwarding is scoped to ARP; other forwarding
   matches include enough protocol/address fields to preserve policy and IDS.
3. **Traffic (A pp.3-4).** Orchestrator starts h7 listener, then selected ICMP,
   normal TCP, and controlled h8-h7 high-rate TCP jobs. Parameters cover rate,
   duration, destination, and TCP destination port. Distinct source ports create
   distinct h8 TCP connection attempts; simply increasing bytes in one connection
   does not satisfy new-flow detection. Attempts, connections, and data packets
   are logged distinctly; Phase 3 specifies ICMP pacing and requested TCP-message
   pacing above. **C** achieved on-wire packet pps still needs VM verification.
4. **Flow/port statistics (A pp.3-4).** One controller-owned periodic scheduler
   requests both statistics types from every connected switch. Track dpid/xid and
   multipart completion per interval. monitoring.py parses normalized snapshot
   records and writes CSV; incomplete/disconnected samples are flagged, not zeroed.
   Cumulative counters become deltas with reset detection. Flow rows include all
   six mandatory fields and per-switch active count for the same completed sample.
   Label both graphs with time/units and counting scope. **B** traffic volume uses
   host-facing RX byte deltas across switches, avoiding inter-switch double counting;
   the active-rules graph sums switch entries, not unique end-to-end TCP flows.
5. **Five-tuple observation (A p.4; B matching).** Parse IPv4/TCP source/destination
   IP and ports, protocol 6. For TCP toward h7, install exact directional five-tuple
   forwarding matches (plus OpenFlow prerequisites/in_port where needed), never a
   broader MAC/IP forwarding rule that masks unseen TCP ports. Reverse response
   traffic has a different key and is excluded from client-to-h7 rate counting.
   Unknown/unparsed packets do not become invented TCP keys.
6. **New-flow rate (A pp.4-5; B lifecycle).** Initial SYN at configured h8
   ingress s3/port4 establishes a candidate. Complete current-cookie Flow Statistics
   at that same observation point confirms and counts its generation once. Other
   switches remain monitored but never add IDS counts. Repeated SYN/ACK/FIN/RST,
   repeated stats and forwarding reinstallation do not add generations. Actual
   FlowRemoved retires the current installation; later SYN reuse can create a new
   generation. Before old match removal, identical-tuple reuse is not reliably
   observable; the high-rate generator must keep distinct source ports.
   Windows are fixed [epoch+kW,epoch+(k+1)W), assigned by first-seen SYN. W=5 s;
   default grace=poll2+reply1=3 s allows delayed confirmation before end+grace.
   Boundary/late confirmations are marked LATE and never revise published results.
   Rate=unique confirmed generations/W, strictly greater than threshold5/s.
7. **Alerts (A pp.4-5).** A suspicious sealed window creates one event ID, UTC
   timestamp, source/destination, rate, threshold, W and ingress identity. Security
   rows distinguish ALERT from installation/Barrier/removal/error state updates.
   The existing single writer owns security_events.csv; real alert absence creates
   no fake file or filler row. All local fixture logs stay in temporary directories.
8. **Mitigation/recovery (A pp.4-5; B realization).** DROP matches only h8->h7
   IPv4/TCP at ingress, priority200 > policy100 > forwarding10 > table-miss0.
   idle_timeout=5 and finite hard_timeout=15 both apply. The earliest actual
   FlowRemoved releases mitigation immediately; no reinstall extends it to15 s.
   This is the Phase 4 request's explicit replacement of Phase 0's fixed-deadline
   proposal. Active/pending/unconfirmed state suppresses target Packet_Out without
   duplicate alerts/rules/timer resets. Flow_Mod then same-DP Barrier associates
   XIDs/event/cookie and records ordered confirmation time; send time alone is not
   successful installation. Rule rejection, uncertain send, Barrier error,
   disconnection and stale callbacks have distinct state handling. A post-install
   complete stats absence can clear stale state without inventing expiry time.
   Actual h8 blocking and legitimate continuity still require course-VM evidence.
9. **Five runs (A p.5; implemented Phase 5).** Functional suite once, then five isolated runs with fresh
   network/controller state, learning tables, trackers, counters, processes and
   separate directories. Normal authorized-client RTT first; capture the chosen
   active non-table-miss rule metric; start abnormal traffic, time alert and
   Barrier confirmation, then clean up. Continuity/recovery belong to the single
   functional workflow rather than being repeated five times. Record each
   metric and its five-run arithmetic mean. Failed/missing runs stay visible and
   must be resolved; do not relabel a repeated sample as an independent run.

## D. Measurements and configuration decisions

**A - p.5 Table 3:** RTT is the mean round-trip time for an authorized client to h7
during normal operation; active flows are active non-table-miss entries; detection
time runs from abnormal-traffic start to security alert; mitigation response time
runs from detection to effective blocking-rule installation. Five runs, four metrics
per run and four means are required; standard deviation is optional.

**B - Phase 5 request fixes the measurement choices.** Capture integer
`time.monotonic_ns()` immediately before the runner calls the traffic launcher;
controller ALERT and associated Barrier callbacks also capture integer ns. All
processes must share the same Ubuntu OS/boot/time namespace. Wall-clock UTC is
timezone-aware display only. Subtract integers before dividing by1,000,000 to
produce ms. The runner marker includes launch overhead and is not first-SYN
observation; it replaces the earlier child-onset proposal by explicit request.
Barrier Reply replaces the earlier proposed packet-observation endpoint for the
required metric. Functional probes remain separate evidence, never substituted
for a missing Barrier or presented as exact hardware installation time.

RTT is the arithmetic mean of successful exact h1->h7 ping samples before abnormal
traffic, with failed/unmeasured replies retained. At least two exact samples are
required. Active snapshots reuse monitoring's table-miss classification and require
complete s1-s3 samples; switch-local entries count once per switch, including
policy/DROP and installed zero-packet entries. The per-run scalar is the **peak**
network total; supplementary mean and full time series are retained. Gaps stay
missing. Detection=(ALERT-launch)/1e6; response=(Barrier-ALERT)/1e6. Five independent
complete runs are necessary for the four arithmetic means and sample stdev(n-1).
Failure or missing metrics keeps the evaluation incomplete and summary values empty.

### Phase 5 process and evidence lifecycle

`experiment.py` owns `SystemResources`, one controller process/log, one existing
topology network, one existing h7 server handle and all async traffic jobs per run.
`runtime.py` is a necessary shared standard-library coordination helper, avoiding
duplicate serialization/listener logic across controller and runner. It introduces
no external service, networking thread, package or second monitoring scheduler.
`ExperimentConfig` supplies validated per-evaluation settings; manual controller
defaults and Task 1-4 public synchronous APIs remain available.

1. Create a new evaluation UUID and fresh `functional`/`run_01`..`run_05`
   directories under Codes/results/runtime. Each run gets a new UUID/manifest;
   never reuse a directory or silently merge old evidence.
2. Start the owned installed ryu-manager with explicit configured host/port,
   environment run identity and captured stdout/stderr. Monitor process health,
   timeout and atomic controller_status.json. Actual `/proc/net/tcp` LISTEN state
   must belong to that PID's socket inode; PID existence/log text is insufficient.
3. Reuse topology.build_network/start_network; verify nodes/IP/MAC/DPIDs. Require
   expected connected s1-s3, active polling and a fresh complete monitoring interval.
   Then reuse start_server(h7), which waits for its actual readiness confirmation.
4. Existing controller cooperative polling writes run-scoped flow/port/interval
   CSVs and controller_events.jsonl. Runner writes experiment_events.jsonl and
   worker/probe results separately. Atomic status and STOP_MONITORING control/ACK
   files join only the same run/PID/command; complete corrupt/mixed-run records
   fail, while an unfinished JSONL tail waits for completion.
5. Once-only functional workflow: policy ICMP cases, actual learned MAC ports,
   normal TCP response, CSV/snapshots, low-rate no-alert including window/grace
   settlement, high-rate rate/threshold/ALERT/Barrier, scoped DROP CSV, blocked h8,
   legitimate h1 while DROP remains, actual FlowRemoved, then h8 TCP restoration.
   Stop high-rate traffic first. No integrated pingall because h6->h7 must fail.
6. Performance runs measure normal RTT before abnormal traffic and wait for a
   post-Barrier complete snapshot. Each run tears down before the next creates a
   new Ryu/Mininet/server, thereby resetting MAC/IDS/tracker/counters/events.
7. Always attempt traffic -> server -> monitoring ACK -> Mininet -> Ryu -> logs.
   Preserve original failures and separate cleanup errors. SIGINT permits Ryu
   manager close; only timeout permits terminate/kill. Never use global pkill/mn-c.
8. Preserve each attempted/failed/not-run row and raw evidence. Append Task 5 CSVs
   by evaluation_id. Exactly five independent complete rows enable official means;
   configurable other run counts remain trials. Native experiments are pending.

No interval, IDS threshold, TCP port, payload size, traffic rate/duration, mitigation
duration, numeric priorities, or statistical aggregation constant is prescribed
in the PDF. Centralize them with provenance and justify the selected interval
and threshold in the final report. No live defaults are implemented in Phase 0.

## E. Architectural risks and unresolved decisions

| Issue | Source / distinction | Proposed resolution / pending validation |
|---|---|---|
| C-01 filename case | p.5 `experiment.py`; p.6 `Experiment.py` | CLOSED internally by user2026-11-24: lowercase experiment.py for development/imports/commands/submission; PDF discrepancy preserved, no teacher confirmation claimed |
| C-02 topology all-host reachability vs policy | p.2 all-host Task 1; p.3 h6-h7 denial | Separate baseline lab controller evidence from team controller evidence; preserve both requirements |
| C-03 h8 policy omitted | Table 2 lists h1-h6; Task 4 requires h8 baseline and recovery | Proposed default allow outside listed denial; label this inference |
| C-04 broad forwarding hides new flows | Engineering risk for p.4 five-tuples | Protocol/IPv4/TCP exact matches for protected TCP; inspect every overlapping rule and cold/warm-table tests |
| C-05 duplicate observations | Engineering risk; no explicit PDF dedup algorithm | Phase 4 counts each SYN candidate generation after ingress stats confirmation once; downstream/repeated stats excluded |
| C-06 tuple reuse / flow meaning | p.4 does not define when a reused identical key becomes new | Phase 4 allows a new SYN generation after current FlowRemoved; old-active-match reuse remains unobservable; generator keeps distinct ports |
| C-07 timeout vs sampling | idle5 p.3; stats polling p.3-4 | Packet_In first-seen events independent of rule lifetime; stats may miss expired rules; record gaps |
| C-08 priorities / stale allowed rules | high-priority DROP p.4; numeric values absent | Priority hierarchy plus explicit source/dest match; test pre-existing forwarding rules |
| C-09 idle_timeout vs hard_timeout | all dynamic idle5 p.3; finite mitigation p.4 | Phase 4 explicitly recovers on earliest actual idle/hard FlowRemoved, without reinstall; records observed removal/duration; native expiry pending |
| C-10 event coordination | Engineering risk for Packet_In plus stats | Phase 3 implements one hub scheduler, request correlation/deadlines and single CSV writer; no duplicate event owner; native timing pending |
| C-11 active-flow metric sampling | p.5 excludes table-miss but gives no sampling instant or aggregate | Phase 5 request selects peak complete network sum, supplementary mean and full series; native sampling validation pending |
| C-12 traffic-volume graph | p.4 does not specify byte/packet, delta/cumulative, or network scope | Phase 3 uses reset-aware host-ingress RX deltas, separate switch Mbps series and explicit gaps; preserves raw flow/port counters |
| C-13 parameter values / packet rate | pp.3-5 configurable, values undefined | Defaults unchanged; normal TCP target/data measurement validated in Phase9 at10/25/50pps, three connections each; observed averages9.474/23.454/44.575pps and signed deviations retained; no exact/physical-NIC rate guarantee |
| C-14 mitigation timing accuracy | p.5 effective installation; no clock/probe method | Phase 5 request selects runner-launch ns and correlated Barrier Reply ns; separate actual functional probes; validate clock/dispatch/Barrier behavior in Ubuntu |
| C-15 permitted VM packages / launch mode | p.8 supplied VM, no versions/API/plotting choice supplied | Inventory course VM later; no installs or environment changes now; check package vs ryu-manager import paths |
| C-16 /16 group labels | Fig.1 groups share 10.0.0.0/16; Table 1 all /16 | Preserve addresses and topology; do not infer routed or VLAN segmentation |

These are recorded decisions/questions, not altered coursework requirements. None
blocks writing the Phase 0 design, but affected choices must be reviewed before
their implementation or measurement. No runtime functionality has been verified.

## F. Phase 6 local audit and freeze

The [final local audit](phase6-final-code-audit.md) checks all modules, tests and94
requirements against all11 source pages. The import graph is acyclic: config is
the data root; pure policy/tracker/monitoring/runtime do not import controller;
experiment owns orchestration and consumes those modules through existing seams.
TCPService intentionally reuses traffic namespace/process helpers. No second
topology, IDS counter, scheduler, real-network substitute or new dependency is added.

Demonstrated fixes keep pacing sleep nonnegative across clock-read scheduling,
protect h7 resources if READY-reader startup fails, preserve original startup
errors and stdout cleanup, cache failed TrafficJob cleanup and reject local bind
errors as h8 blocking evidence. The worker now records connect_attempted separately
from connected; only actual connect attempts qualify for the functional block check.
All changes have regression tests with fake processes/sockets/clock and temp data.
The monitoring ACK test now exercises wrong-command rejection before correct ACK.

Security JSONL/state publication in runtime mode performs synchronous small file
I/O in existing callbacks; only security/monitoring CSV writes belong to the poll
writer. No claim of fully nonblocking callbacks or cross-file durability is made.
Installed VM versions, eventlet scheduling/load, real socket cleanup, OpenFlow
codec/Barrier/expiry, achievable wire packet rate and all actual measurements are
pending Ubuntu. F-07/T3-04 remains a partial rate contract: normal TCP pacing is
application messages/s, not a guarantee of TCP packets/s. Freeze does not resolve
that gap by relabeling the PDF requirement or adding an unapproved traffic tool.

## G. Targeted T3-04 and C-01 correction - 2026-11-24

This section supersedes only the rate-measurement gap and internal filename
decision recorded at the Phase6 boundary above. The source and historical audits
are preserved. C-01 is internally closed by the user's explicit lowercase choice;
no actual path/import/command uses Experiment.py and no teacher confirmation is claimed.

Normal TCP retains its persistent connection and h7 newline request/OK response.
TCP_NODELAY plus at-most-MSS frames (payload capped at observed snd_mss-1) reduces
segmentation/coalescence pressure; it is not itself packet evidence. Each next send
slot starts at least1/target after the actual prior send start or after a slower
exchange completes, so scheduling delay/slow responses do not accumulate catch-up.
Application response throughput can limit achieved rate; the actual deviation is recorded.

One measurement mechanism only: Linux TCP_INFO on that existing socket, first
after connect/before data and last before close. Data and total outgoing segment
deltas are independent from acknowledged application messages. Preserve raw
counters, monotonic sample bounds, actual duration, data/total rates and signed
target deviation. Total includes control segments in that window, not the prior
handshake or later FIN. Kernel counters include retransmitted data and use logical
segment accounting across GSO; they do not certify physical NIC packets/delivery.
Old/short layouts, unsupported APIs and invalid counters/timing retain null rates
and explicit unavailable/invalid state. No extra socket/thread, capture engine,
dependency, network setting or connection is added for measurement.

F-07's missing control/independent-measurement code is corrected locally; native
low-load two-rate validation remains UBUNTU VALIDATION PENDING. No course Ubuntu
VM was available here. Task1/2, Task4 IDS/mitigation (including cookie rule_role
classification), and Task5 metric definitions/CSV schemas are unchanged.
