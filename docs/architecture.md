# NetGuardian architecture - Phase 0 design with Phase 1-3 implementation

Phases 1-3 implement network config/topology, policies, the Ryu app, traffic/server
and monitoring; local contracts are recorded in section B. Task 4-5 behavior remains a design
proposal. All real Ubuntu network validation is pending. The original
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
| `topology.py` | Implemented: Mininet construction and separate start/stop lifecycle (Task 1); locally tested with fakes | config; returns a built, NOT started network; experiment later calls start_network; imports stay lazy |
| `controller.py` | Task 2 plus Task 3 single cooperative stats poller and flow/port reply adapters; local API-stub tests only | config/policy/monitoring; sole datapath/event owner; IDS/mitigation unimplemented |
| `traffic_generator.py` | Implemented ICMP, persistent TCP and distinct-source-port TCP | config; bounded Host.popen argv workers in source namespace; TCP server receives line-framed messages |
| `monitoring.py` | Implemented multipart assembly, flow/port CSV, interval summaries and standard-library SVG | controller supplies correlated requests/replies; fixed required roster; reset-aware host-ingress deltas |
| `experiment.py` | Start/verify/measure/collect/clean up; five independent runs (Task 5) | config, topology, traffic_generator, tcp_server, completed monitoring outputs; manages controller subprocess |
| `config.py` | Unchanged Task 1 data/validator and Task 2 settings; appended Task 3 frozen settings and host_ip resolver | all implemented modules/tests; no Ryu or Mininet import |
| `policy.py` | Implemented pure PolicyAction/PolicyDecision/check_policy | resolves IPv4 hosts from config; no Ryu/Mininet import or OpenFlow construction |
| `flow_tracker.py` | Pure directional TCP keys, run-scoped dedup, first-seen windows and statistics confirmation | controller; no network I/O |
| `tcp_server.py` | Implemented h7 line-framed standard-library TCP service, per-client threads and explicit start/stop | Host.popen process readiness; traffic clients; no real local sockets tested |

### Phase 1 contracts and current validation boundary

Audit F-01/F-02 are resolved under the user's explicit Phase 1 authorization.
Five frozen dataclasses (HostConfig, SwitchConfig, LinkConfig, ControllerConfig,
NetworkConfig) and tuple collections form NETWORK_CONFIG, the only runtime
topology definition. HostConfig.ip includes the Table 1 /16 prefix; controller.ip
is a bare IPv4 address. validate_network_config checks structures, unique names,
normalized IP/MAC identity, IPv4 prefixes, MAC/DPID syntax, attachments, endpoints,
undirected duplicate/self links, switch ports, controller and OpenFlow13 before
any allocation. This records Phase 1; Phase 2 adds only the policy/rule constants
below. Phase 3 adds the settings described below; IDS/experiment parameters remain absent.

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

Required external dependencies remain in runtime adapters. Pure config, policy,
tracking, and aggregation are designed for Windows `unittest`. Local fakes do not
prove Ryu event timing, Mininet namespaces, OVS rules, or wire behavior.

## C. Proposed data flows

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
6. **New-flow rate (A pp.4-5; B accounting).** Packet_In records first observation
   once per run/key at the source host's ingress switch/port. Statistics confirm
   rule activity and counters for that key; they do not increment a second count.
   Repeated packets, retransmissions, multi-switch copies, and flow reinstallation
   do not create extra new-flow events. Count distinct first observations in
   half-open windows `[start,end)` per source to h7; divide by actual elapsed
   seconds and compare strictly `rate > threshold`. Requests/replies carry interval
   identifiers. Statistics-only observations flag a coverage problem and cannot
   silently masquerade as accurately timed Packet_In creation events. **C** lifetime
   of a reused identical tuple is not specified; proposal is one key per independent
   run, with tracker reset only between runs. Review before implementation.
7. **Alerts (A pp.4-5).** At threshold crossing create timestamped source-host/IP,
   measured-rate and threshold event; write `security_events.csv`. **B** add run,
   event/window IDs, first-seen counts, and monotonic timings. The controller is
   the sole security log writer; do not let experiment.py race to append rows.
8. **Mitigation/recovery (A pp.4-5; B realization).** Install source-IP/destination-h7
   IPv4 DROP above forwarding and policy priority; source ingress s3 prevents h8
   reaching h7 without affecting h1-h5. Proposed relative priority is
   `mitigation > policy deny > forwarding > table-miss`, numeric values pending.
   Dynamic DROP uses idle_timeout=5 as p.3 states, plus finite hard_timeout=T.
   To keep a fixed mitigation period if idle expiry happens early, track a
   deadline and reinstall only with remaining lifetime, never restarting T.
   While that deadline is active, the Packet_In path must also suppress forwarding
   and Packet_Out for this source/destination, so a temporarily expired switch
   DROP cannot open a forwarding gap. At/after deadline do not refresh it; explicit
   removal/expiry restores h8. Account for integer OpenFlow timeout granularity.
   This is a reconciliation proposal that still needs actual Ubuntu tests. Barrier reply plus
   flow dump and blocked probe validate effective installation; sending Flow_Mod
   alone is not success. Verify legitimate traffic during the same block window.
9. **Five runs (A p.5).** Functional suite once, then five isolated runs with fresh
   network/controller state, learning tables, trackers, counters, processes and
   separate directories. Normal authorized-client RTT first; capture the chosen
   active non-table-miss rule metric; start abnormal traffic, time alert and
   effective block; verify continuity and recovery, then clean up. Record each
   metric and its five-run arithmetic mean. Failed/missing runs stay visible and
   must be resolved; do not relabel a repeated sample as an independent run.

## D. Measurements and configuration decisions

**A - p.5 Table 3:** RTT is the mean round-trip time for an authorized client to h7
during normal operation; active flows are active non-table-miss entries; detection
time runs from abnormal-traffic start to security alert; mitigation response time
runs from detection to effective blocking-rule installation. Five runs, four metrics
per run and four means are required; standard deviation is optional.

**B:** UTC ISO 8601 wall time for records, monotonic seconds for elapsed durations;
all controller/orchestrator timestamps must share the same VM clock domain.
Use a traffic-child start acknowledgment for actual abnormal onset. A request to
start traffic is not equivalent. Barrier completion is an installation
acknowledgment; correlate flow-table and blocked-probe evidence and report timing
bounds if effective block cannot be observed exactly. Never report send-time as
effective installation. A common bounded observation procedure is required for
all runs; see unresolved issues below.

No interval, IDS threshold, TCP port, payload size, traffic rate/duration, mitigation
duration, numeric priorities, or statistical aggregation constant is prescribed
in the PDF. Centralize them with provenance and justify the selected interval
and threshold in the final report. No live defaults are implemented in Phase 0.

## E. Architectural risks and unresolved decisions

| Issue | Source / distinction | Proposed resolution / pending validation |
|---|---|---|
| C-01 filename case | p.5 `experiment.py`; p.6 `Experiment.py` | User selects lowercase canonical; confirm packaging spelling; never duplicate by case |
| C-02 topology all-host reachability vs policy | p.2 all-host Task 1; p.3 h6-h7 denial | Separate baseline lab controller evidence from team controller evidence; preserve both requirements |
| C-03 h8 policy omitted | Table 2 lists h1-h6; Task 4 requires h8 baseline and recovery | Proposed default allow outside listed denial; label this inference |
| C-04 broad forwarding hides new flows | Engineering risk for p.4 five-tuples | Protocol/IPv4/TCP exact matches for protected TCP; inspect every overlapping rule and cold/warm-table tests |
| C-05 duplicate observations | Engineering risk; no explicit PDF dedup algorithm | One run/key at source ingress, stats confirmation only; verify multi-switch and timeout replay cases |
| C-06 tuple reuse / flow meaning | p.4 does not define when a reused identical key becomes new | Proposed once per run; do not equate a switch rule with a TCP connection; review reuse in generator |
| C-07 timeout vs sampling | idle5 p.3; stats polling p.3-4 | Packet_In first-seen events independent of rule lifetime; stats may miss expired rules; record gaps |
| C-08 priorities / stale allowed rules | high-priority DROP p.4; numeric values absent | Priority hierarchy plus explicit source/dest match; test pre-existing forwarding rules |
| C-09 idle_timeout vs hard_timeout | all dynamic idle5 p.3; finite mitigation p.4 | Deadline-limited reinstall with idle5 and hard remaining lifetime; verify no early access or indefinite extension; seek clarification if needed |
| C-10 event coordination | Engineering risk for Packet_In plus stats | Phase 3 implements one hub scheduler, request correlation/deadlines and single CSV writer; no duplicate event owner; native timing pending |
| C-11 active-flow metric sampling | p.5 excludes table-miss but gives no sampling instant or aggregate | Propose peak network-wide non-table-miss entry count over complete intervals per run; label peak and include policy/DROP entries; seek agreement before experiments |
| C-12 traffic-volume graph | p.4 does not specify byte/packet, delta/cumulative, or network scope | Phase 3 uses reset-aware host-ingress RX deltas, separate switch Mbps series and explicit gaps; preserves raw flow/port counters |
| C-13 parameter values / packet rate | pp.3-5 configurable, values undefined | Phase 3 declares uncalibrated defaults and distinguishes requested message pps from connections/s; actual wire pps remains F-07 Ubuntu work; IDS defaults deferred |
| C-14 mitigation timing accuracy | p.5 effective installation; no clock/probe method | Use same clock, barrier + dump + probe, record acknowledgment and observation bounds; calibrate before five runs |
| C-15 permitted VM packages / launch mode | p.8 supplied VM, no versions/API/plotting choice supplied | Inventory course VM later; no installs or environment changes now; check package vs ryu-manager import paths |
| C-16 /16 group labels | Fig.1 groups share 10.0.0.0/16; Table 1 all /16 | Preserve addresses and topology; do not infer routed or VLAN segmentation |

These are recorded decisions/questions, not altered coursework requirements. None
blocks writing the Phase 0 design, but affected choices must be reviewed before
their implementation or measurement. No runtime functionality has been verified.
