# Proposed interfaces and data contracts

**Phase 1-4 contracts:** network/topology, policy/controller, traffic/server/monitoring
and Task 4 tracker/IDS/mitigation below are implemented under phase-specific approvals.
Only Task 5 integration/performance interfaces remain proposals. Formats are **B - engineering
decisions**, except explicitly identified coursework fields/semantics. Authoritative source:
[Coursework_II.pdf](reference/Coursework_II.pdf), especially pp.1-5.

## Shared conventions and ownership

- Python 3, standard-library types for pure data. IPv4 is a canonical dotted-decimal string without prefix in packet keys; host configuration retains the exact /16 prefix. MAC strings use lower-case colon notation. TCP protocol is integer 6, not a variable spelling of "TCP".
- Wall timestamps: UTC ISO 8601 with fractional seconds and `Z`; elapsed timestamps: monotonic float seconds from the same Ubuntu VM clock. UTC fields support audit/graphs; monotonic differences support rate/latency calculations. Do not mix wall-clock and monotonic values.
- Each run gets an explicit unique run_id string; each sample gets a run-local interval_id integer. UUID strings are a proposed standard-library choice for run/event IDs, not a PDF requirement. No identifier embeds a measured result.
- CSV uses UTF-8, one header, comma delimiter, decimal point, and empty optional cells. Required booleans use true/false; counts are nonnegative integers; missing data is empty with an explicit sample/run status, never fabricated zero.
- Configuration and normalized records are plain immutable-in-use values. The controller owns mutable datapaths, MAC tables, tracker and monitoring collection. The experiment process owns Mininet, child-process handles and per-run directories. No Python object is shared implicitly across processes.
- Phase 3 appends run-identified CSVs directly under Codes/results by default; future Task 5 may select a run subdirectory. The offline CLI refuses paths outside Codes/results. Test APIs accept explicit temporary directories. Phase 3 CSV names below are now implemented; Phase 4 implements append-only security_events.csv for real alerts/lifecycle events (p.5).
- Public imports should work from repository root as Codes modules; proposed launcher passes repository root in the child process import path without system-wide Python changes. Confirm actual `ryu-manager` and host-child launch behavior in the VM before accepting this design.

## config.py

**Audit F-01 resolved before code implementation.** Task 1 uses the following
frozen dataclasses; collections in the canonical NETWORK_CONFIG are tuples.

| Structure | Exact typed fields |
|---|---|
| HostConfig | name: str; ip: str (IPv4 CIDR, including /16); mac: str; attached_switch: str |
| SwitchConfig | name: str; dpid: str |
| LinkConfig | node1: str; node2: str; node1_port: int or None; node2_port: int or None |
| ControllerConfig | name: str; ip: str (bare IPv4); port: int |
| NetworkConfig | hosts: tuple of HostConfig; switches: tuple of SwitchConfig; links: tuple of LinkConfig; controller: ControllerConfig; openflow_protocol: str |

`NETWORK_CONFIG: NetworkConfig` is the single runtime source of Task 1 values.
`validate_network_config(config: NetworkConfig = NETWORK_CONFIG) -> None` is pure:
it raises informative ValueError for invalid types/values, duplicate identifiers
or addresses, incorrect link/attachment/port structure, controller or protocol.
It performs no imports of Mininet/Ryu and no I/O. This structural validator does
not embed a second copy of the coursework topology; tests provide an independent
Table 1/Fig.1 oracle for the canonical values.

DPIDs are lowercase 16-digit hexadecimal strings without separators: s1/s2/s3
use 0000000000000001/0000000000000002/0000000000000003. These are implementation
choices, not values prescribed by the PDF. Link declaration order is s1-s2,
s2-s3, s1-h1, s1-h2, s2-h3, s2-h4, s2-h5, s3-h6, s3-h7, s3-h8. A switch's
ports increase from 1 in that order; host-side ports are None and omitted from
Mininet arguments. Result: s1 ports 1=s2, 2=h1, 3=h2; s2 ports 1=s1, 2=s3,
3=h3, 4=h4, 5=h5; s3 ports 1=s2, 2=h6, 3=h7, 4=h8. No data link is changed.

Only these five structures, NETWORK_CONFIG and its validator are implemented in
Phase 1. The Phase 0 groups below remain a future responsibility map; they are
not additional exported objects, policies, IDS defaults or runtime parameters.

Phase 2 additionally exports PROTECTED_SERVER_HOST, SERVER_ALLOWED_HOSTS and
SERVER_DENIED_HOSTS as host-name identities (h7; h1-h5; h6), not duplicate addresses.
DYNAMIC_IDLE_TIMEOUT=5, TABLE_MISS_PRIORITY=0, FORWARDING_PRIORITY=10,
POLICY_DROP_PRIORITY=100, TABLE_MISS_COOKIE=0, FORWARDING_COOKIE=1,
POLICY_DROP_COOKIE=2, COOKIE_EXACT_MASK=0xffffffffffffffff and FLOW_TABLE_ID=0
are the only added rule settings. Priority/cookie choices are engineering decisions;
the five-second dynamic idle timeout is explicit source p.3. NETWORK_CONFIG and
the Phase 1 structures/validator/topology.py remain unchanged in behavior.

Phase 3 appends frozen TrafficSettings/ServerSettings/MonitoringSettings and the
instances TRAFFIC_SETTINGS/SERVER_SETTINGS/MONITORING_SETTINGS. Defaults: ICMP/TCP
requested message rate 10/s, connection rate 50/s, duration 10 s, payload 128 bytes,
source ports 20000..60999, worker command python3; server port5001, socket timeout1 s,
shutdown grace3 s, frame limit65536 bytes, response b"OK\n"; poll2 s, reply timeout1 s,
results_directory="results", active_graph="active_flows.svg",
traffic_graph="traffic_volume.svg". These uncalibrated engineering defaults are
not PDF requirements or claimed measurements. host_ip(name) -> str resolves a
configured host's IPv4; unknown names raise ValueError. No duplicate host data.

Phase 4 appends frozen IDSConfig/IDS_SETTINGS: monitoring_interval_s=5,
threshold_new_flows_per_s=5, low_rate_connections_per_s=1,
high_rate_connections_per_s=10, mitigation_hard_timeout_s=15,
target_source_host="h8", target_destination_host="h7", target_protocol=6.
All are initial engineering values requested for Phase 4, not mandated or
experimentally validated values. Finite interval/rates, nonnegative threshold,
low<high, positive uint16 hard timeout, configured distinct hosts and TCP are
validated. Existing Task 3 traffic defaults remain unchanged; experiments must
explicitly pass these IDS low/high rates to the distinct-connection generator.
Cookie constants describe session32/serial24/role8, role mask0xff and mitigation
role3; MITIGATION_PRIORITY=200. Original network configuration is unchanged.

| Group | Fields / meaning | Provenance |
|---|---|---|
| HOSTS | host name, role, ip_cidr, mac, switch_name | Exact Table 1 p.1 and Fig.1 p.2; architecture lists every value |
| SWITCHES | names s1-s3, OF1.3, proposed stable dpid, host/inter-switch port mapping | Names/protocol/links explicit; DPIDs and port numbers proposed |
| LINKS | exact eight host and two inter-switch undirected pairs | Fig.1 p.2 |
| CONTROLLER | name c0, address 127.0.0.1, port 6633 | Fig.1 p.2 |
| POLICIES | h1-h5 to h7 ALLOW; h6 to h7 DENY; proposed default ALLOW outside listed denial | Table 2 p.3; h8 low-rate/recovery required pp.4-5 |
| IDS | interval_s, threshold_new_flows_per_s, protected_ip, monitored source scope, mitigation_period_s, priority hierarchy | Configurability/finite timeout explicit pp.4-5; numeric choices unspecified |
| MONITORING | poll_interval_s, reply_deadline_s, counter scope, selected host-facing ports, output paths | Periodic all-switch collection explicit pp.3-4; other choices proposed |
| EXPERIMENT | run count 5, authorized latency client, packet_rate_pps, attempt_rate_per_s, duration_s, destination host, tcp_dst_port, payload size, timing/probe policy | Run count explicit p.5; configurable traffic fields p.3; remaining values proposed |
| FLOW_RULES | dynamic_idle_timeout_s=5, persistent table-miss, forwarding/policy/mitigation priorities, role cookies | idle5 exception explicit p.3; cookie and numeric priority design proposed |

Do not choose undefined later-phase numbers merely to make configuration appear complete.
Select values in the applicable approved phase and record rationale. Validate
uniqueness of source addresses/links; interval/duration/rate positivity; port range;
and mitigation priority above forwarding. Changing the course endpoint or addresses
is not an environment workaround. Keep packet_rate_pps and attempt_rate_per_s
distinct; they cannot be substituted silently (C-13).

## topology.py

**Audit F-02 resolved before code implementation.** TopologyDependencies is a
frozen dataclass with mininet_factory: Callable[..., Any],
remote_controller_class: type, switch_class: type and host_class: type.
The real mapping is Mininet, RemoteController, OVSSwitch and Host. Any is limited
to the external/fake Mininet boundary so Windows need not import Mininet types.

| Frozen interface | Inputs | Output / responsibility |
|---|---|---|
| build_network(config: NetworkConfig = NETWORK_CONFIG, dependencies: TopologyDependencies or None = None) -> Any | Validate first, then injected dependencies or lazy real imports | Built but NOT started network; create c0/switches/hosts/links and call net.build() |
| start_network(net: Any) -> None | Network returned by build_network | Call net.start(), then check configured host/switch/controller names and counts |
| stop_network(net: Any) -> None | Owned network, including partially built/started object | Single cleanup entry; at most one actual net.stop() attempt per object |
| main() -> None | No parameters | Build, start, lazy Mininet CLI, finally cleanup; exceptions propagate to a nonzero script exit |

Mininet is constructed with controller=None, build=False and waitConnected=False;
classes are injected explicitly, then node/link parameters come only from config.
Switch ends have explicit port1/port2; host ends omit those arguments. Importing
the module never imports Mininet. Missing lazy dependencies raise RuntimeError
with the ImportError chained; invalid configuration raises ValueError before any
allocation/import. Both package entry `python -m Codes.topology` and direct script
imports are supported without changing system paths.

The returned native object carries private lifecycle metadata: its config,
stop-attempt flag and optional stop error. start_network rejects non-owned or
already-cleaned objects; startup exceptions/inventory mismatch trigger best-effort
stop. Inventory success means only start() returned and expected object names/counts
exist, NOT Ryu connection, OpenFlow negotiation, installed flows or ping success.
No waitConnected/ping is performed. Controller c0 denotes an external Ryu endpoint;
the topology never starts a Ryu subprocess or implements its forwarding.

After partial build/start failure, cleanup errors are logged and the exact original
exception is re-raised, including interruption. stop_network on the normal path
propagates cleanup errors; after a successful stop, further calls do nothing. After
a failed stop, further explicit calls re-raise the recorded error without another
destructive stop attempt. A main finally block always enters cleanup for an owned
returned object; if an earlier failure is active it preserves that failure and
does not retry an already attempted stop. A CLI exception also keeps precedence
over a secondary cleanup error. Native constructor failure before it returns an
object cannot be cleaned by this caller because no handle was acquired.

Future experiment.start_system must call build_network then start_network, and
use stop_network at shutdown; it separately owns readiness/connected-switch tests.
Task 1 baseline runtime evidence may use the permitted lab Ryu learning switch.

## policy.py

Implemented `check_policy(source_ip: str, destination_ip: str) -> PolicyDecision`
is pure and protocol-independent within IPv4. The earlier proposed third policies
argument is superseded by this explicitly requested two-argument API. Runtime
host identities come from config; addresses are resolved from NETWORK_CONFIG.
PolicyAction is a str Enum (ALLOW, DENY). Frozen PolicyDecision fields are action:
PolicyAction, reason: str, source_host: Optional[str], destination_host: Optional[str].
The reason is table2_guest_denied, table2_authorized or default_allow. Legal but
unknown IPv4 addresses map to None host identity and preserve default forwarding.
Invalid, non-string, CIDR or non-IPv4 input raises ValueError. Return has no network
side effects. Denial is directional and only targets h6 to h7, not all Guest
traffic; h8 has no extra restriction. ARP is never passed to the IPv4 API.

## flow_tracker.py - implemented Task 4

TCPFlowKey is a frozen/hashable dataclass with src_ip, dst_ip, src_port, dst_port,
protocol. IPs must be bare IPv4 strings and are canonicalized; observed ports allow
0..65535 (configured client/listening ports remain positive); bool/non-int ports
and non-TCP protocol are rejected with ValueError. Direction and all five fields
participate in equality/hash. The target source/destination/TCP come from IDSConfig.

ingress_location(host_name) -> (dpid, port) derives the configured source attachment
from existing hosts/switches/links; defaults resolve h8 to s3/port4 without another
copy of IPs/ports in production logic. Only this switch AND port creates candidates;
downstream stats still support Task 3 but never add attack-connection counts.

FlowRecord fields: key: TCPFlowKey, ingress_dpid: int, first_seen_mono_s: float,
generation: int, confirmation_mono_s: Optional[float], active: bool,
statistics_state: ConfirmationState, counted: bool, removed_mono_s: Optional[float]. States are CANDIDATE, CONFIRMED,
LATE and SUPPRESSED. Every new eligible tuple generation receives an increasing ID.

| Implemented API | Result / mutation / failure |
|---|---|
| FlowTracker(settings=IDS_SETTINGS, epoch_mono_s=0, confirmation_grace_s=poll+reply) | Pure in-memory owner; no Ryu/I/O/thread; reject invalid/nonfinite time parameters |
| record_packet_in(key, ingress_dpid, tcp_flags, observed_mono_s) -> Optional[FlowRecord] | Initial SYN without ACK/FIN/RST creates candidate; existing active tuple returns same record; non-target/downstream/stale observation returns None; bad time/flags raises ValueError |
| confirm_flow(key, ingress_dpid, generation, confirmed_mono_s, stats_request_mono_s=None) -> bool | True only when an eligible generation first contributes one count; requires prior SYN and correct generation/ingress; retired candidates additionally require a pre-removal request; duplicates/unknown/early stats never add counts |
| remove_flow(key, ingress_dpid, generation, removed_mono_s) -> Optional[FlowRecord] | Actual corresponding FlowRemoved retires/removes active generation; wrong/old/out-of-order event ignored; confirmed window count retained |
| calculate_rate(index) -> RateWindow | Pure read of an open fixed window, count / configured W; closed/negative/non-int index rejected |
| evaluate(now) -> list[RateWindow] | Seal elapsed windows in order, including empty zero windows, once only; no active tuple reset |
| suppress_existing(now) -> None | On mitigation start/disconnect clear unpublished old counts and prevent delayed old candidates from re-alerting after recovery |
| disconnect(ingress_dpid, now) -> None | Only canonical ingress invalidates its active records/old counts; downstream disconnect has no IDS reset |

Candidate SYN time assigns the half-open window [epoch+kW,epoch+(k+1)W). Statistics
confirmation must arrive before end+grace. Grace defaults to existing Task 3 poll2 s
plus reply deadline1 s = 3 s, an engineering choice to accommodate the next poll.
Confirmation at the grace boundary itself is LATE regardless of callback order.
Late confirmation records existence/timestamp without changing a sealed result;
no confirmation at all means no confirmed count. RateWindow contains index,
start_mono_s, end_mono_s, confirmed_new_flows, rate_new_flows_per_s,
threshold_new_flows_per_s and suspicious. Rate divides by fixed W=5 s, never by
W+grace or reply delay. Strict comparison is rate > threshold, so equality is safe.
Evaluation runs in the existing poll coroutine and may be up to one polling cycle
later; this added detection latency must be measured/calibrated in Ubuntu.

Repeated SYN, FIN/RST, retransmissions and repeated statistics leave an active
generation deduplicated. Only confirmed removal of its current OpenFlow installation
(or ingress disconnect/reset) releases active tracking; a later initial SYN can
create the next generation. OpenFlow match expiry is an observation lifecycle,
not proof that TCP itself ended. Same tuple reused before its old match is removed
cannot be reliably distinguished and may bypass Packet_In. The existing high-rate
generator's no-source-port-reuse rule remains required. Active records are removed on retirement; an unconfirmed retired candidate can
retain bounded metadata until its first-seen window closes. A late reply may confirm
that old generation only when its request predates removal and arrives before
end+grace; it cannot confirm a newer generation. Confirmation/closure releases the
metadata. Short-term retirement timestamps reject older SYNs and are pruned after
their window is sealed. A new independent run constructs a fresh tracker/epoch.

## traffic_generator.py and tcp_server.py

Implemented APIs are synchronous and bounded; they supersede Phase 0's proposed
run_context/job-handle signatures. No Task 5 orchestration is implemented.

| Actual interface | Inputs / result / failure |
|---|---|
| run_icmp(source_host, destination, packet_rate_pps=10, duration_s=10, count=None) -> TrafficResult | Source Mininet Host; configured destination name; actual ping counters/raw output; optional count caps ceil(rate*duration) |
| run_tcp(source_host, destination="h7", packet_rate_pps=10, duration_s=10, port=5001, payload_size=128) -> TrafficResult | One persistent connection; paced acknowledged application messages; no automatic reconnect |
| run_high_rate_tcp(source_host, destination="h7", connection_rate_per_s=50, duration_s=10, port=5001, payload_size=128) -> TrafficResult | h8 only; one new source port/connection per attempt, one message then close; failures recorded and pacing continues |
| validate_parameters(mode, source, destination, rate, duration, port, payload_size, count=None) -> None | Pure; ValueError before launch for invalid/nonfinite/nonpositive values, names/scope, ports/payload or source-port budget |
| start_server(h7_host, port=5001) -> Popen | Host.popen in h7; bounded wait for actual post-listen READY line; launch/readiness errors clean up owned child and propagate |
| stop_server(server_handle) -> None | terminate/wait, then kill/wait only if necessary; close stdout; no process-name/global kills |
| TCPService(bind_ip, port, server_factory=...) | Constructor does not bind; start() returns self after listen/thread start, stop() closes accept/client resources and joins threads; socket errors visible/logged |

TrafficResult fields: mode, started_at, ended_at (UTC ISO 8601), attempts,
successful_connections, failed_connections, messages_sent, packets_received,
records, errors, interrupted. For ICMP attempts/messages_sent are actual ping
transmitted packets and connection counts are zero. For TCP attempts counts socket
creation/bind/connect attempts, successful_connections means connect returned,
failed_connections means setup failed; a later payload/response failure is recorded
as a message error without changing an already successful connection. messages_sent
counts acknowledged complete application messages. Each TCP attempt record retains
source_port, started_at, ended_at, connected and error. No requested count is
reported as achieved. Process nonzero exit, invalid JSON, interruption or timeout
propagates after owned-process cleanup rather than fabricating a summary.

All public launchers use Host.popen(argv, shell=False), never host.cmd with shell
interpolation. CLI executes only within a Linux namespace distinct from PID 1's
root network namespace, and binds configured source IP. Pure imports have no
Ryu/Mininet/socket side effects. ICMP uses the existing Linux ping with -I/-i/-c/-w,
interrupts at duration to collect actual summary, and preserves raw stdout/stderr.
Normal TCP uses TCP_NODELAY and requested application-message pps; TCP buffering,
segmentation, ACKs and retransmits mean this cannot prove on-wire packet pps.
High-rate --rate is explicitly connections/s. Slow connections lower achieved
rate, without catch-up bursts. F-07's VM packet-rate validation remains pending.

Source ports ascend from config.TRAFFIC_SETTINGS.first_source_port (20000) through
last_source_port (60999), once per run, including failed attempts. Reject a planned
ceil(rate*duration) budget larger than the pool. Bind/TIME_WAIT failures remain
visible and do not trigger port reuse. Workers are separate per experiment run;
no source-port availability or achieved high rate is assumed without VM evidence.
The line protocol is payload bytes plus newline, response b"OK\n". Server accepts
concurrent clients with standard-library ThreadingTCPServer; frame limit 65536,
timeout checks do not close valid idle persistent clients. stop closes owned
sockets and joins accept/handler threads. Connection logs record timestamp,
client address, actual received payload bytes and errors, not synthetic evidence.

## monitoring.py

| Actual interface | Contract |
|---|---|
| Monitor(settings=MONITORING_SETTINGS, run_id=None) | Pure constructor; UUID run by default; fixed required roster/host ports derived from NETWORK_CONFIG; invalid timeout/interval raises ValueError |
| begin_interval(connected_dpids, now=None) -> None | One active interval; configured required roster is never replaced by connected subset; establishes shared flow/port deadline |
| register_request(dpid, kind, xid) -> None | kind is flow/port; controller calls set_xid first and registers before send; reject duplicate request |
| receive(dpid, kind, xid, records, more, now=None) -> bool | Accumulate only current request chunks up to deadline; final chunk marks completion; wrong/late/duplicate replies return False |
| disconnect(dpid) -> None | Invalidate prior port baseline and this interval's completeness; current connection identity is checked by controller |
| finalize(now=None, timestamp=None) -> dict | At/after deadline only; dictionary of three CSV row lists; no partial multipart export; status row for every required switch |
| record_csv(directory, snapshots) -> None | Single writer, UTF-8 append; validate all headers/schemas/tail newline before writing; I/O errors propagate, no silent repair |
| generate_graphs(directory, run_id=None) -> tuple[Path, Path] | Read collected monitoring_intervals.csv; select exactly one run, write two SVGs; no fake fallback for absent/invalid data |

The controller owns one hub scheduler, real stats requests, both reply handlers and
DPID object lifetimes. Poll interval 2 s; both request kinds share a 1 s deadline.
These are uncalibrated engineering defaults, not PDF values. Register XID before
send to prevent racing replies. Late old-connection replies are suppressed. Each
interval has per-kind COMPLETE/MISSING_OR_PARTIAL/DISCONNECTED/INVALID states;
sample_status is COMPLETE only if both kinds are complete. A flow snapshot may
be individually complete while the interval's port snapshot is missing. Requests
from unknown switches cannot make the required s1-s3 roster smaller.

Counter deltas compare adjacent completed port samples and actual final-reply
monotonic times. First sample, missing reply/port, reconnect, nonpositive elapsed,
unsupported uint64-all-ones, duration regression or counter decrease yields a gap.
No wrap/reset is guessed. Missing any selected host-facing port invalidates the
whole switch host-ingress volume. Flow counters remain cumulative-entry snapshot
sums and are not used as instantaneous byte volume. Poll handlers only assemble;
CSV writes happen in the sole poll coroutine and graph rendering is offline.
A writer error stops monitoring with an error log. There is no cross-process CSV
lock/transaction; launch one controller writer and retain/report partial output
on disk failures. High-load file-I/O responsiveness still needs VM validation.

## controller.py

Phase 2 implements NetGuardianController(app_manager.RyuApp) with
OFP_VERSIONS=[ofproto_v1_3.OFP_VERSION]. It owns datapaths: Dict[int, datapath] and
mac_to_port: Dict[int, Dict[str, int]]. Public Ryu event handlers return None:

| Implemented handler | Event / dispatcher | Effects and failure contract |
|---|---|---|
| switch_features_handler(event) | EventOFPSwitchFeatures / CONFIG | Register/reset this connection; install table-miss priority0/idle0/hard0; log; Ryu send/constructor errors propagate |
| state_change_handler(event) | EventOFPStateChange / MAIN, DEAD | Track new/current object identity; clear only current disconnected DPID; no delete-all command |
| packet_in_handler(event) | EventOFPPacketIn / MAIN | Parse Ethernet/IPv4/TCP, learn MAC, check IPv4 policy before forwarding, send Flow_Mod/Packet_Out; malformed IPv4 is logged/dropped; API errors propagate |

Private _add_flow unifies ADD parameters; _learn_mac handles timestamped changes
and selective cookie-protected stale-rule deletes; _forwarding_match creates
EtherType/IP/protocol/TCP-specific fields. _timestamp supplies UTC ISO 8601 log
timestamps. No public standalone controller main, new thread or poller is added;
ryu-manager discovers the single app class. The module deliberately requires real
Ryu to import normally; only tests supply temporary API stubs. Config/policy remain
independent of Ryu/Mininet. Course-environment startup/codec/dispatch are pending.

Policy DROP=100 > forwarding=10 > table-miss=0. Table-miss sends a full packet to
OFPP_CONTROLLER using OFPCML_NO_BUFFER. Dynamic forwarding/DROP ADDs have idle5,
hard0. The policy DROP match is eth_type=IPv4, ipv4_src, ipv4_dst, with no output
instructions, so no global MAC/ARP/Guest block. Forwarding fields are in_port,
eth_src, eth_dst, eth_type; IPv4 adds ipv4_src/ipv4_dst/ip_proto and TCP adds
tcp_src/tcp_dst. Missing TCP header yields no installed broad TCP rule. Unknown
destinations/multicast addresses FLOOD per packet only; same-ingress
output, LLDP and stale-connection Packet_In are suppressed. Buffered known packets
are released by Flow_Mod (ID zero is valid); no duplicate Packet_Out follows.
Unbuffered and non-cached paths use one correctly populated Packet_Out.

On MAC movement delete only source/destination matches with the exact forwarding
cookie mask; table-miss/policy cookies are excluded. No full-table flush or timer
is added. New-source and movement logs include timestamp/DPID/MAC/port/old_port.
The design assumes the specified loop-free topology, not a general loop-detection
or spanning-tree algorithm.

### Phase 4 controller integration - implemented

The same Ryu app/handlers and single poll coroutine are extended. Packet_In order:
Ethernet/source-MAC learning, unchanged Task 2 IPv4 policy, target mitigation
suppression, canonical-ingress initial-SYN observation, exact forwarding/Packet_Out.
TCP match fields and buffered/unbuffered behavior remain unchanged. Target flows
with a candidate use OFPFF_SEND_FLOW_REM. Stats handlers still delegate to Monitor;
only an accepted final multipart flow reply from canonical ingress is reused through
Monitor._flows normalization/validation for IDS confirmation. Incomplete/malformed,
wrong-XID, downstream or old-connection snapshots cannot confirm candidates.

Cookies encode a random 32-bit controller session, 24-bit installation serial and
8-bit role. Low roles are table-miss0, forwarding1, policy2, mitigation3. Each actual
tracked forwarding installation gets a fresh cookie mapped to its FlowRecord;
reinstalling the same generation replaces that mapping without adding a count.
Old-cookie stats/FlowRemoved are ignored. MAC-move deletes now use role mask0xff
for source/destination forwarding only, including tracked cookies; table-miss,
policy and mitigation are protected. This supersedes Phase 2's exact-cookie delete
mask, without changing its source/destination learning behavior. Serial exhaustion
fails visibly instead of wrapping. Task 3 schema remains unchanged: its old exact
cookie classifier may label new high cookies unknown, but active counts include
them correctly and raw cookies/matches remain available.

Dedicated mitigation priority200 > policy100 > forwarding10 > table-miss0. The DROP
match is exactly IPv4/TCP/target-source-IP/target-destination-IP on canonical ingress,
with no actions, idle5, hard15 and SEND_FLOW_REM. No h1-h5, ARP, ICMP or unrelated
h8 destination is added to this deny. Active/pending/unconfirmed mitigation suppresses
matching Packet_Out too. One active record per configured source/destination/ingress
prevents duplicate alerts, installs and timer resets. Initial detection/install
monotonic times and event ID remain fixed.

MitigationRecord fields include event_id, source_host/source_ip/destination_ip,
ingress_dpid, cookie, window, detected_mono_s, datapath object, state,
installation_request_mono_s, barrier_confirmed_mono_s, removed_mono_s,
removal_reason, rule_duration_s, flow_mod_xid, barrier_xid and error. Transitions:
REQUESTED -> PENDING_BARRIER -> ACTIVE; send uncertainty/Barrier error gives
UNCONFIRMED; Flow_Mod rejection gives FAILED; current FlowRemoved gives REMOVED;
post-install complete stats absence gives ABSENT; current disconnect gives
DISCONNECTED. Unknown installation is never called successful. Only the same
current connection and Barrier XID can confirm, once. Wrong/duplicate/stale Barrier,
FlowRemoved and errors cannot mutate a newer event.

Flow_Mod and Barrier XIDs are assigned before send; the sequence is Flow_Mod then
Barrier. Barrier reply records the requested ordered-installation marker. It is not
an end-to-end failed-packet observation. Ryu send_msg False is treated as not queued.
Errors are associated with their request XID. No failed/uncertain action is silently
reinstalled, and no duplicate crossing extends its lifetime. A complete canonical
flow snapshot from a request issued after installation can confirm absence and
release stale state even if FlowRemoved is missing; this records ABSENT observation
time with empty removed_mono_s, not a fabricated switch expiry.

Current FlowRemoved records reason, controller receive monotonic timestamp and
switch-reported duration; it clears mitigation immediately, allowing recovery at
either idle or hard expiry. The callback arrival is an observation of removal,
not an exact synchronized switch clock. This explicitly supersedes the Phase 0
fixed-deadline/reinstall proposal: the Phase 4 request requires actual earliest
applicable timeout recovery. No idle-expired DROP is reinstalled for the remainder
of15 seconds. Stop abnormal generation before recovery demonstration; continued
new high-rate traffic after recovery can legitimately alert again.

Handlers enqueue immutable security row snapshots only. The existing poll writer
flushes them to security_events.csv, and stop flushes pending rows after stopping
the coroutine. No real alert means no file. No separate security scheduler, second
stats counter, monitoring schema change or Task 5 implementation is introduced.

## experiment.py

| Proposed component | Responsibility |
|---|---|
| start_system(run_context, config) | Create output dir, start controller, wait for ready, build/start network, wait for all three datapaths, start h7 server |
| verify_functionality(system) | Once demonstrate all six p.5 integration conditions and collect genuine evidence; Task 1 unrestricted baseline is separate |
| evaluate_run(system, run_context) | Authorized normal RTT, defined active-entry metric, abnormal start/alert/effective-block timing, legitimate continuity and recovery |
| collect_results(run_records) | Validate five independent complete records; calculate four arithmetic means; retain failed/incomplete records visibly |
| cleanup(system) | Stop owned traffic/server/network/controller, flush and wait for writers, record cleanup status even after failure |
| main() | Planned CLI orchestration, no automatic submission or Git action |

Task 5 remains proposed. Controller communication uses the actual Phase 4
security_events.csv records plus Task 3 monitoring files, not an implicitly shared
Python object. Controller exclusively owns alert/request/Barrier/removal rows;
experiment will own actual traffic onset and separate probe-observation records.
Run/event/cookie IDs join these records using same-VM monotonic timestamps.

A traffic-start acknowledgment must originate in the child when attempts actually
begin. Experiment-owned probes must retain successful pre-block controls, failed
h8 probes, simultaneous legitimate-host controls and recovery, with observation
bounds/estimator documented before metrics. Do not send invented mitigation_observed
rows back into controller CSV or equate a controller Barrier marker with an observed
failed packet. This resolves the earlier undefined producer handoff as an ownership
contract; no Task 5 orchestration or probe producer is implemented in Phase 4.

Reset all mutable state between runs. Run IDs and directories cannot be reused
to overwrite previous evidence. No synthetic fallback measurements or silent
dropping of failed runs. A phase cannot claim quantitative completion on Windows.

## Data schemas

Schemas 1 and 5 are implemented in Phase 4; schemas 2-4 in Phase 3; schema 6
remains a Task 5 proposal.
`R` means required for a valid applicable row;
`O` means optional/conditionally available. Missing required measurement makes a
row incomplete and prevents it contributing to an asserted valid five-run mean.
CSV serialization flattens nested key/match data with stable field names; optional
non-TCP tuple cells remain empty.

### 1. TCP five-tuple

All five fields are explicitly required by Task 4 p.4; naming/types are proposed.

| Field | Type | Unit/format | Required |
|---|---|---|---|
| src_ip | str | Canonical IPv4 | R |
| dst_ip | str | Canonical IPv4 | R |
| src_port | int | TCP port, 0-65535 observed on wire | R |
| dst_port | int | TCP port, 0-65535 observed on wire | R |
| protocol | int | IP protocol number, 6 for TCP | R |

Equality preserves all fields/direction. Installed-cookie identity is separate
from TCPFlowKey and logical generation. The current lifetime/reuse/confirmation
contract is the implemented flow_tracker section above, superseding the original
once-per-run-key proposal.

### 2. Flow Statistics - implemented flow_stats.csv

Common identity columns in all three CSVs: run_id, interval_id, timestamp,
sample_mono_s (seconds, same process monotonic clock), switch_id (16-digit hex).
Timestamp is UTC ISO 8601 with Z; optional/unavailable values are empty cells.
Each completed flow multipart snapshot supplies these additional columns:

| Columns | Meaning / units |
|---|---|
| flow_id | SHA256 identity of table/priority/cookie/canonical match, switch scoped |
| table_id, priority, cookie, match, rule_role | Integer table/priority, hex cookie, sorted JSON match, table_miss/forwarding/policy_drop/unknown |
| packet_count, byte_count | Cumulative entry packets/bytes, not per-interval deltas; unsupported stays empty |
| flow_duration_s, idle_timeout_s | Individual fractional duration in seconds; configured idle timeout in seconds |
| active_flows | Current switch-local count excluding known table-miss, repeated on every row of this snapshot |

Unique row: run_id/interval_id/switch_id/flow_id. Table-miss is identified by
table0 AND priority0 AND cookie0 AND empty match, not solely priority zero.
Policy DROP counts as an active entry. No invented flow row for zero active
entries; an honest zero count and empty maximum duration live in interval CSV.
TCP matching fields remain available inside canonical match JSON; Phase 3 does
not implement tracker confirmation or infer new connection creation from expiry.

### 3. Port Statistics - implemented port_stats.csv

Common identity plus port_no; rx_packets, tx_packets, rx_bytes, tx_bytes,
rx_errors, tx_errors, rx_dropped, tx_dropped; duration_s; host_facing (true/false);
delta_rx_bytes, delta_tx_bytes, delta_elapsed_s, delta_status. Raw counters are
cumulative nonnegative counts; bytes use byte units. Durations/elapsed use seconds.
Only delta_status=VALID permits delta/rate use. FIRST_OR_GAP, RESET, UNSUPPORTED
or INVALID_TIME marks unavailable deltas. host_facing is derived from original
links/ports. Empty optional cells are not zero. Switch reconnect clears baselines.
Unique row: run_id/interval_id/switch_id/port_no. All returned ports are retained;
only required host-facing ports contribute to switch-local volume.

### 4. Monitoring interval records - implemented monitoring_intervals.csv

Common identity plus these exact additional columns:

| Columns | Meaning / units |
|---|---|
| window_start_mono_s, window_end_mono_s, elapsed_s | Request-collection window and actual elapsed seconds; distinct from inter-sample delta_elapsed_s |
| sample_status | COMPLETE, INCOMPLETE or DISCONNECTED |
| flow_status, port_status | COMPLETE, MISSING_OR_PARTIAL, DISCONNECTED or INVALID |
| packet_count, byte_count | Sum of current non-table-miss flow entry cumulative counters; empty for unavailable/unsupported snapshot |
| flow_duration_s_max | Maximum duration among current non-table-miss entries in seconds; empty when no such entries |
| active_flows | Switch-local non-table-miss entry count, empty if flow reply incomplete |
| host_ingress_volume_bytes | Sum of valid required host-facing RX byte deltas; empty unless all required ports are comparable |
| host_ingress_mbps | Sum(delta_rx_bytes*8/delta_elapsed_s/1e6) over required host-facing ports |
| volume_status | VALID or FIRST_RESET_OR_MISSING; separates first/reset/missing from real zero |

Unique row: run_id/interval_id/switch_id; always includes configured s1-s3 even
when disconnected. Active graph sums actual switch-local entries only with three
COMPLETE interval rows, never a reduced connected roster or unique TCP-flow claim.
Traffic graph retains separate switch host-ingress series; it excludes inter-switch
links and does not claim unique end-to-end payload. Missing values break lines.
Graph filenames are active_flows.svg and traffic_volume.svg. Generation reads
existing CSV and refuses absent/mixed runs without explicit selection. Unit
fixtures/visual checks use temporary directories and are removed, not evidence.

IDS rate-window schemas remain future Task 4 proposals; no source rate/threshold,
security event, mitigation or performance measurement is produced in Phase 3.

### 5. Security events - implemented security_events.csv

UTF-8 append-only CSV; one ALERT row per event plus explicitly typed lifecycle
rows with the same event_id, not repeated alerts. No fake/low-rate filler rows.
No controller_events.csv is implemented in Phase 4. Exact header:

```text
run_id,event_id,record_type,timestamp,monotonic_s,source_host,source_ip,destination_ip,measured_new_flow_rate,threshold_new_flows_per_s,monitoring_interval_s,window_start_mono_s,window_end_mono_s,confirmed_new_flows,ingress_dpid,cookie,state,detected_mono_s,installation_request_mono_s,barrier_confirmed_mono_s,removed_mono_s,removal_reason,rule_duration_s,flow_mod_xid,barrier_xid,error
```

All *_mono_s/monotonic_s/duration/interval fields use seconds; rate uses confirmed
new generations/s; timestamp is UTC ISO 8601 with Z; ingress_dpid is16-digit hex,
cookie hex; missing optional fields empty. record_type is ALERT, INSTALL_REQUESTED,
BARRIER_CONFIRMED, INSTALL_UNCONFIRMED, BARRIER_ERROR or terminal state REMOVED,
ABSENT, FAILED, DISCONNECTED. Only actual FlowRemoved supplies removed_mono_s,
removal_reason and rule_duration_s; barrier marker is empty until the correlated
reply. Header/tail mismatch fails instead of corrupting old evidence. One controller
writer owns this file; no cross-process append or transaction guarantee is claimed.

For future Task 5, controller owns these alert/request/Barrier/removal records.
Experiment will own traffic-start acknowledgments and separate probe observations,
correlated by run_id/event_id/cookie and same-VM monotonic times. It must not write
controller CSV. Barrier-confirmed minus detected time supplies the Phase 4 ordered
installation latency marker; actual blocking/recovery requires flow-table and
legitimate/h8 probe evidence. Probe producer/storage/timing bounds belong to Task 5
and remain unimplemented; no actual-block timestamp or performance value is invented.
This freezes event attribution/ownership for audit F-05 without implementing Task 5.

### 6. Performance run records

| Field | Type | Unit/format / meaning | Required |
|---|---|---|---|
| run_id | str | Unique independently reset run | R |
| run_index | int | 1 through 5 for the five valid required runs | R |
| started_at, ended_at | str | UTC timestamps | R |
| status | str | COMPLETE, FAILED or INCOMPLETE | R |
| latency_client | str | Authorized h1-h5 host name selected for RTT | R |
| average_rtt_ms | float | Mean of real successful normal-operation RTT samples, milliseconds | O, required if COMPLETE |
| rtt_sample_count | int | Successful samples used in mean | O, required if COMPLETE |
| active_openflow_flows | int | Proposed peak of network-wide non-table-miss counts over complete intervals | O, required if COMPLETE |
| active_flow_sampling | str | Explicit sampling scope/definition, pending C-11 approval | R |
| intrusion_detection_time_s | float | alert_mono_s - actual_abnormal_start_mono_s | O, required if COMPLETE |
| mitigation_response_time_s | float | chosen effective-block observation time - alert_mono_s | O, required if COMPLETE |
| abnormal_start_mono_s, alert_mono_s | float | Same VM monotonic seconds | O, required if COMPLETE |
| mitigation_ack_mono_s, block_observed_mono_s | float | Installation acknowledgment and actual observed block times | O, required if COMPLETE |
| timing_method, evidence_directory | str | Estimator/bounds description and relative raw evidence path | R |
| failure_reason | str | Error or missing metric description | O, required if not COMPLETE |

Four metric definitions are explicit in p.5 Table 3; milliseconds vs seconds,
peak aggregation and filenames are proposed. Capture observation bounds in raw
lifecycle records; do not pretend a blocked-probe time is an exact instantaneous
hardware timestamp. Confirm the consistent metric method before measurement.

Proposed performance_runs.csv holds the five per-run metric rows plus any visible
failed attempts. Proposed performance_summary.csv holds metric_name, unit,
valid_run_count, mean and sampling/timing definition. Calculate each mean over
exactly five independently valid required runs; if any is incomplete, label the
evaluation incomplete instead of substituting zeros. Optional standard deviation
is not required by the PDF. No such files or measurements exist in Phase 0.

## Cross-module consistency checklist

The same config provides exact topology, policy identities, timeouts and units.
Only controller sends OpenFlow messages; only one tracker counts first TCP
observations; monitoring only confirms/enriches those observations. Only experiment
owns run resets and process cleanup. CSV/graph active counts are switch entries,
IDS rates are source-scoped new five-tuples, and performance metrics use one
documented sampling/timing method. Changes to any boundary require review of
architecture, RTM and the affected tests in the approved phase.
