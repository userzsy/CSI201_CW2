# Proposed interfaces and data contracts

**Phase 1-2 contracts:** network config/topology and Task 2 policy/controller APIs
below are implemented under the user's phase-specific authorizations. Task 3-5
interfaces and data schemas remain unimplemented proposals. Formats are **B - engineering
decisions**, except explicitly identified coursework fields/semantics. Authoritative source:
[Coursework_II.pdf](reference/Coursework_II.pdf), especially pp.1-5.

## Shared conventions and ownership

- Python 3, standard-library types for pure data. IPv4 is a canonical dotted-decimal string without prefix in packet keys; host configuration retains the exact /16 prefix. MAC strings use lower-case colon notation. TCP protocol is integer 6, not a variable spelling of "TCP".
- Wall timestamps: UTC ISO 8601 with fractional seconds and `Z`; elapsed timestamps: monotonic float seconds from the same Ubuntu VM clock. UTC fields support audit/graphs; monotonic differences support rate/latency calculations. Do not mix wall-clock and monotonic values.
- Each run gets an explicit unique run_id string; each sample gets a run-local interval_id integer. UUID strings are a proposed standard-library choice for run/event IDs, not a PDF requirement. No identifier embeds a measured result.
- CSV uses UTF-8, one header, comma delimiter, decimal point, and empty optional cells. Required booleans use true/false; counts are nonnegative integers; missing data is empty with an explicit sample/run status, never fabricated zero.
- Configuration and normalized records are plain immutable-in-use values. The controller owns mutable datapaths, MAC tables, tracker and monitoring collection. The experiment process owns Mininet, child-process handles and per-run directories. No Python object is shared implicitly across processes.
- All outputs are relative to an explicit run directory under Codes/results; refuse path escape from the repository. Future CSV names are engineering proposals except `security_events.csv`, which is explicitly required (p.5).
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

## flow_tracker.py

TCPFlowKey is a directional five-tuple with exact fields in schema 1 below.
The protected-flow scope is client-to-h7 IPv4/TCP; reverse h7 responses are not new
client attempts. A future run may monitor multiple source hosts; detection alerts
identify the actual triggering source, with h8 used in the required experiment.

| Proposed interface | Inputs | Result and mutation |
|---|---|---|
| record_packet_in(key, observed_mono_s, ingress, run_id) | Complete key; timestamp; dpid/input-port plus verified source-ingress classification | Observation result with is_new boolean and first_seen_mono_s; records a count only at the source host ingress and only for the first run/key |
| confirm_flow(key, stats_observation) | Normalized exact-key flow stats with dpid/interval/counters | Confirms/enriches an existing observation without counting again; returns status CONFIRMED or UNOBSERVED |
| calculate_rate(source_ip, window_start_mono_s, window_end_mono_s) | Explicit positive elapsed window | new_flow_count and rate_new_flows_per_s=count/(end-start); pure read of first-seen events |
| reset(run_id) | New independent run ID after prior run is stopped | Clear all seen keys/window state; never reset on rule expiry or each statistics reply |

Deduplication proposal: first eligible Packet_In inserts `(run_id, TCPFlowKey)`;
repeat packets/SYN retransmissions, multi-switch observation and stats confirmation
do not insert new first-seen times. Use known host-to-ingress configuration verified
against the actual topology. Out-of-scope or non-source-ingress observations do not
consume the source key before the eligible first event. Same tuple after idle rule
expiry is still the same key in that run; reuse/new-incarnation semantics are
unresolved C-06, not silently inferred from a timeout.

Windows are half-open `[start,end)` using monotonic time. Event on a boundary
belongs to the next interval. Statistics-only UNOBSERVED keys mark observation
coverage incomplete and are reported for investigation, not counted as accurately
timed creations. Task 4 uses Packet_In first-seen events for timing and stats for
activity confirmation/counter reconciliation; neither Packet_In duplicates nor
stats rows are a second flow. Test that intended distinct TCP attempts always
reach the observation path before relying on this contract.

## traffic_generator.py and tcp_server.py

| Proposed interface | Inputs | Output / lifecycle |
|---|---|---|
| run_icmp(source_host, destination_ip, packet_rate_pps, duration_s, run_context) | Mininet source handle, valid selected destination and bounded positive parameters | Traffic job handle and eventual execution summary; actual RTT output retained |
| run_tcp(source_host, destination_ip, tcp_dst_port, packet_rate_pps, duration_s, run_context) | Client/server configuration, pacing and duration | Normal TCP job; actual attempts/connections/packets distinguished |
| run_high_rate_tcp(source_host, destination_ip, tcp_dst_port, packet_rate_pps, attempt_rate_per_s, duration_s, run_context) | h8/h7 for required security test; distinct source-port attempts; bounded load | High-rate job with actual traffic-start acknowledgment, pacing/result metadata |
| start_server(h7_host, bind_ip, tcp_port, run_context) | h7 handle and server parameters | Owned server process handle; returns ready only after real listen readiness |
| stop_server(server_handle) | Owned handle | Bounded termination and exit status, no unrelated process kill |

The proposed traffic job handle exposes wait/stop and stores process IDs, command,
start/end timestamps, exit status and raw-output locations. Experiment is the
owner and cleans jobs up in a finally path. No job depends on global host names in
the Windows namespace. The h7 server consumes received bytes so TCP generation
does not become an unintended persistent backpressure test.

Packet transmission rate must remain a supported parameter (p.3). A socket write
rate does not guarantee wire packet rate due to buffering/segmentation/retransmit;
the concrete permitted generation method must be chosen and its actual behavior
verified in the VM in Phase 3. Connection attempts/s controls new five-tuples for
Task 4 and is distinct. The source does not require spoofing, raw packets, a
specific payload size, or a specific third-party traffic tool. Do not assume
permission to install one. Low/high rates straddle the justified configured IDS
threshold only after calibration; no result is predicted as if measured.

## monitoring.py

| Proposed interface / component | Responsibility and boundary |
|---|---|
| begin_interval(run_id, interval_id, connected_dpids, start_mono_s) | Establish expected flow and port replies; return poll intents, not network sends |
| process_flow_statistics(context, records, multipart_more) | Normalize/accumulate flow replies by dpid/xid; return immutable completed snapshots only after final multipart chunk |
| process_port_statistics(context, records, multipart_more) | Normalize counters and reset-aware deltas; distinguish host-facing ports |
| complete_interval(end_mono_s, reply_deadline) | Emit per-switch completion/status and summaries; missing switch/reply is flagged |
| record_csv(run_directory, snapshots) | Single monitoring writer for flow_statistics.csv, port_statistics.csv, monitoring_intervals.csv |
| generate_graphs(completed_csv_paths, output_directory) | Two labeled graphs from genuine recorded values using an already available permitted plotting tool |

controller.py creates actual OpenFlow requests and forwards reply events to these
components. There is exactly one poll scheduler; monitoring.py does not run an
independent Ryu application. Request context holds run_id, interval_id, dpid,
request xid, stats kind and request time. The controller correlates multipart
messages before emitting a complete sample; no mixing intervals on late replies.

Flow packet/byte counters and durations are per switch entry, cumulative since
that entry was installed. Port counters are cumulative per port; deltas require
previous state and a reset/disconnect check. Table-miss is identified by explicit
known rule role/cookie/match, not solely priority zero. Active flow count excludes
table-miss and includes other installed policy/mitigation rules; label this entry
count separately from distinct new TCP attempts.

Proposed graph scopes: network total non-table-miss entry count vs time; bytes
arriving on configured host-facing ports per interval vs time. Do not sum all
switch link counters as if they were distinct end-to-end traffic. Invalid gaps
are gaps, not zero volume. Required monitoring fields are present in every flow
row with the completed interval's active count; interval summary references those
rows. When there are no non-table-miss flows, emit an honest zero-entry interval
summary with no invented flow-duration row.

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

The following is the retained future Task 3/4 design, not Phase 2 functionality.
One Ryu application will remain the sole event/datapath owner. Proposed internal
components are feature/connection handlers, Packet_In handler, rule builder,
statistics reply adapters, one poll loop, security evaluator, mitigation deadline
handler and output shutdown. These are design roles, not implemented classes.

The Packet_In sequence is parse, per-switch source MAC learning, IPv4 policy and
active-mitigation deadline check, eligible TCP observation, scoped forwarding/Packet_Out. Deny paths cannot fall
through to forwarding. Maintain OpenFlow 1.3 prerequisites for TCP matches and
review flooding/buffered-packet paths as well as learned unicast paths.

Packet_In, Flow_Mod and Packet_Out mechanisms implement the required learning
switch; these OpenFlow message/API choices are proposed interfaces, not literal
method names prescribed by the PDF. Exact protected-TCP matching preserves new
tuple visibility even when existing MACs/IPs are warm. ARP-only rules do not
authorize IPv4. Source/destination IP policy checks must precede flooding.

Forwarding, policy and mitigation rules all use dynamic idle_timeout=5 (p.3);
table-miss is persistent. Priority hierarchy is mitigation > policy DROP >
forwarding > table-miss, with numeric constants selected later. Proposed mitigation
key is `(source_ip, h7_ip)` and applies only to offending IPv4 traffic to h7.
Use finite hard_timeout and a fixed monotonic deadline; idle expiry can require
reinstallation for remaining lifetime, never an extension of the original period.
An active deadline also blocks matching Packet_Out/forwarding when a DROP has
expired and the next packet reaches the controller; reinstall without releasing
that packet. Account for integer timeout granularity and explicitly remove owned
mitigation entries at deadline so rounding cannot indefinitely delay recovery.
Preserve known earlier forwarded flows by higher priority, not by assuming tables
are empty. Confirm actual deadline/reinstall/recovery behavior in Ubuntu.

The controller calls check_policy, record_packet_in, confirm_flow and calculate_rate;
it writes alerts/lifecycle events and security_events.csv. monitoring owns the
statistics CSV writer. On shutdown stop poll/deadline callbacks before flushing
writers. Stats callbacks never run a second detection counter.

## experiment.py

| Proposed component | Responsibility |
|---|---|
| start_system(run_context, config) | Create output dir, start controller, wait for ready, build/start network, wait for all three datapaths, start h7 server |
| verify_functionality(system) | Once demonstrate all six p.5 integration conditions and collect genuine evidence; Task 1 unrestricted baseline is separate |
| evaluate_run(system, run_context) | Authorized normal RTT, defined active-entry metric, abnormal start/alert/effective-block timing, legitimate continuity and recovery |
| collect_results(run_records) | Validate five independent complete records; calculate four arithmetic means; retain failed/incomplete records visibly |
| cleanup(system) | Stop owned traffic/server/network/controller, flush and wait for writers, record cleanup status even after failure |
| main() | Planned CLI orchestration, no automatic submission or Git action |

Controller process communication uses config arguments and run-scoped CSV/event
records, not an in-process object imported into experiment. Proposed
`controller_events.csv` records controller_ready, switch_connected/disconnected,
alert_emitted, mitigation_acknowledged, mitigation_observed and shutdown events.
Each includes run_id, event_id, event_type, timestamp and monotonic_s; optional
dpid/security_event_id/cookie fields correlate actual events. Orchestrator reads
complete flushed rows and does not append to the controller's files. Correlation
with actual flow dump and failed h8 probe establishes blocking evidence.

Traffic-start acknowledgment must be emitted when the child actually begins
attempts. Compare only same-clock monotonic times. The event naming distinguishes
Flow_Mod send, barrier acknowledgment and observed effective blocking. A barrier
alone is not claimed to prove a failed h8 packet probe. Record observation bounds
and describe the chosen consistent estimator before Phase 5 measurement (C-14).

Reset all mutable state between runs. Run IDs and directories cannot be reused
to overwrite previous evidence. No synthetic fallback measurements or silent
dropping of failed runs. A phase cannot claim quantitative completion on Windows.

## Data schemas

All schemas below are proposals. `R` means required for a valid applicable row;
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

Equality uses every field and preserves direction. Source/destination port alone
or MAC-only keys are insufficient. Observed key range and configured listening
port validation (normally 1-65535) are distinct. Observation metadata adds run_id,
first_seen_mono_s, first_seen_timestamp, source_host, ingress_dpid and ingress_port.
The unique new-flow identity is `(run_id, all five fields)` under the proposed
run-scoped reuse rule. This is different from a switch rule identifier.

### 2. Flow Statistics

| Field | Type | Unit/format / meaning | Required |
|---|---|---|---|
| run_id | str | Unique run identifier | R |
| interval_id | int | Completed monitoring sample | R |
| timestamp | str | UTC sample completion timestamp | R |
| sample_mono_s | float | Same-VM monotonic seconds | R |
| switch_id | str | Canonical datapath ID, mapped to s1/s2/s3 | R |
| flow_id | str | Stable identity derived from table, priority, cookie and canonical match on this switch | R |
| table_id | int | OpenFlow table number | R |
| priority | int | OpenFlow priority | R |
| cookie | str | Hexadecimal rule cookie | R |
| match | str | Stable serialized match fields | R |
| rule_role | str | table_miss, forwarding, policy_drop, mitigation_drop or unknown | R |
| packet_count | int | Cumulative packets for this entry | R |
| byte_count | int | Cumulative bytes for this entry | R |
| flow_duration_s | float | Entry duration, seconds incl. fractional component | R |
| active_flow_count | int | Completed per-switch non-table-miss entry count for this interval | R |
| src_ip, dst_ip, src_port, dst_port, protocol | tuple field types above | Populated only when full TCP match is available | O |

Unique row: `(run_id, interval_id, switch_id, flow_id)`. Required coursework fields
are timestamp, switch ID, packet count, byte count, duration and active count
(p.4); extra identity/match metadata enables audit/dedup. Flow ID describes the
entry; duration/counter regression indicates a new installation incarnation even
if the match is reused. That does not create another new TCP key automatically.

### 3. Port Statistics

| Field | Type | Unit/format / meaning | Required |
|---|---|---|---|
| run_id, interval_id, timestamp, sample_mono_s, switch_id | As above | Run/sample/time identity | R |
| port_no | int | Actual OpenFlow port number | R |
| rx_packets, tx_packets | int | Cumulative packets | R |
| rx_bytes, tx_bytes | int | Cumulative bytes | R |
| duration_s | float | Port duration seconds if supplied by runtime | O |
| delta_rx_bytes, delta_tx_bytes | int | Bytes since comparable previous sample | O |
| delta_valid | bool | false at first sample, reset, disconnect or missing predecessor | R |
| host_facing | bool | From verified source topology/port mapping | R |

Unique row: `(run_id, interval_id, switch_id, port_no)`. Only relevant port statistics
are explicitly required (p.3); these specific field choices are proposed. Never
subtract unsigned wrap/reset counters into a negative traffic volume.

### 4. Monitoring interval records

| Field | Type | Unit/format / meaning | Required |
|---|---|---|---|
| run_id, interval_id, switch_id | As above | Unique per-switch interval identity | R |
| timestamp | str | UTC interval completion | R |
| window_start_mono_s, window_end_mono_s | float | Monotonic seconds | R |
| elapsed_s | float | Actual positive window length | R |
| sample_status | str | COMPLETE, INCOMPLETE or DISCONNECTED | R |
| active_flow_count | int | Non-table-miss entries; empty when incomplete | O, required if COMPLETE |
| packet_count, byte_count | int | Sum of current non-table-miss flow counters on this switch, cumulative-entry snapshot | O, required if COMPLETE |
| flow_duration_s_max | float | Maximum duration among current non-table-miss flow rows; empty if no entries | O |
| host_ingress_volume_bytes | int | Sum of valid host-facing RX byte deltas for interval | O |

The mandatory per-flow duration remains in schema 2; the maximum here is an
explicitly proposed summary and does not claim that summed entry counters are
unique end-to-end traffic. Active graph aggregates complete switch snapshots
only; no graph point claims a complete network count if any switch is missing.

IDS rate windows additionally use source_ip, protected_dst_ip, new_flow_count
(integer), rate_new_flows_per_s (float) and threshold_new_flows_per_s (float).
They share run/interval/time conventions but are source scoped, not three separate
per-switch detection decisions. Monitoring poll interval and IDS rate interval are
separate configurable durations; one scheduler coordinates their due times.

### 5. Security events

The exact filename **security_events.csv** and alert timestamp/source/rate/threshold
are explicit requirements (pp.4-5). Remaining schema and lifecycle fields are
proposals; one row per emitted alert, updated lifecycle details live in the
separate append-only controller_events.csv correlation log.

| Field | Type | Unit/format / meaning | Required |
|---|---|---|---|
| run_id, event_id | str | Unique `(run_id,event_id)` | R |
| timestamp | str | UTC alert generation time | R |
| alert_mono_s | float | Monotonic alert time | R |
| source_host | str | h8 in required experiment; mapped actual host | R |
| source_ip | str | Actual triggering IPv4 source | R |
| destination_ip | str | Protected h7 IPv4 | R |
| window_start_mono_s, window_end_mono_s | float | Detection window seconds | R |
| new_flow_count | int | Unique first observations in window | R |
| measured_rate_new_flows_per_s | float | Count / actual elapsed seconds | R |
| threshold_new_flows_per_s | float | Configured threshold | R |
| mitigation_deadline_mono_s | float | Fixed finite deadline | R |
| mitigation_cookie | str | OpenFlow rule correlation cookie | O |

Low-rate no-alert intervals still exist in monitoring/rate records; do not invent
security alerts to fill this file. Lifecycle events distinguish install sent,
acknowledged, observed blocking and recovery; repeated deadline-limited reinstall
is not a fresh independent alert extending the attack period automatically.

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
