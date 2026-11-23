# NetGuardian - Enterprise SDN Management

CSI201 Coursework II, AY2026/27 Semester 1. Repository: [userzsy/CSI201_CW2](https://github.com/userzsy/CSI201_CW2).

**CURRENT STATUS: Phase 0 completed. Phase 1 local implementation completed;
Ubuntu integration pending.**

**CURRENT ENVIRONMENT: Windows local development only.**

Codes/config.py and Codes/topology.py implement Task 1 configuration and the Mininet
construction/lifecycle adapter. Both import on Windows without Mininet; 53 local
standard-library tests pass. All other Python modules remain docstring-only
skeletons. Not yet completed: actual Mininet deployment, Ryu runtime validation,
OpenFlow integration, real IDS experiments and performance measurements. No real
network functionality has passed testing. Phase 2 requires explicit user approval.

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
standard library. A plotting tool must be selected from the VM's existing tools;
no additional third-party package is assumed or authorized.

| Required module | Planned responsibility |
|---|---|
| `topology.py` | Implemented/local fake tests: Task 1 network construction, separate start/stop, lazy CLI; Ubuntu pending |
| `controller.py` | Tasks 2/4 Ryu events, per-switch learning, policy, IDS, DROP/recovery |
| `traffic_generator.py` | Task 3 ICMP, normal TCP, configurable high-rate h8 to h7 attempts |
| `monitoring.py` | Task 3 flow/port statistics, CSV, two labeled time-series graphs |
| `experiment.py` | Task 5 integration, functional checks, five independent runs and averages |

Auxiliary modules are engineering organization: `config.py` implements frozen
Task 1 dataclasses, NETWORK_CONFIG and pure validation; `policy.py` will provide testable policy decisions; `flow_tracker.py`
will own directional five-tuples, deduplication, and rate windows; `tcp_server.py`
will host the h7 TCP service; `__init__.py` enables package organization. All additional
submitted files must be described in the final report (p.6).

Task 5 p.5 names `experiment.py`; the submission list p.6 names `Experiment.py`.
This repository uses **`experiment.py` only**, as requested. Confirm the final
submission spelling before Linux packaging; do not create a case-only duplicate.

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
|   `-- results/.gitkeep
|-- tests/
|   |-- .gitkeep
|   |-- test_config.py
|   `-- test_topology_config.py
|-- docs/
|   |-- reference/Coursework_II.pdf
|   |-- architecture.md
|   |-- implementation-plan.md
|   |-- interface-contracts.md
|   |-- local-validation-log.md
|   `-- phase0-audit-report.md
|-- Report/.gitkeep
`-- Video/.gitkeep
```

The local `.git/` metadata is not a submission artifact. There are no result CSVs,
graphs, report PDF, or demonstration video yet. Generated results are ignored until
reviewed deliberately; that does not remove the requirement to package genuine
evidence needed to execute and assess the coursework.

## Development roadmap and validation

| Phase | Scope | Approval boundary |
|---|---|---|
| 0 | Initialization, verified PDF, architecture, interfaces, RTM | Completed; historical audit preserved |
| 1 | Task 1 configuration and Mininet topology | Locally completed; Ubuntu validation pending |
| 2 | Task 2 Ryu learning and enterprise policies | Explicit approval required |
| 3 | Task 3 traffic generation and monitoring | Explicit approval required |
| 4 | Task 4 IDS, mitigation, recovery | Explicit approval required |
| 5 | Task 5 integration and five-run evaluation | Explicit approval required |
| 6 | Complete local code review and validation | Explicit approval required |

See [implementation-plan.md](docs/implementation-plan.md) for acceptance criteria,
the full requirements traceability matrix (RTM), submission rules, and unresolved
issues. See [architecture.md](docs/architecture.md) for design/risk decisions and
[interface-contracts.md](docs/interface-contracts.md) for proposed public interfaces
and schemas. config/topology contracts are implemented; later APIs remain designs.

Windows checks use compileall and standard-library unittest. The current 53 tests
cover independently transcribed source values, invalid configuration, dependency
injection, API arguments, inventory and failure/cleanup behavior. Future pure
policy/tracking/aggregation/timing tests remain deferred. Adapter fakes cannot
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

Future approved Ubuntu validation must use the course VM. First inventory its
Python/Ryu/Mininet/OVS and plotting tools without installing packages. Then capture
the required topology/connection/pingall/flow-table evidence, policy tests, traffic
and CSV/graph outputs, low/high-rate IDS tests, legitimate-host continuity and h8
recovery. Demonstrate full functionality once and measure four metrics over **five
independent runs**, reporting every run and each metric's mean (p.5). Preserve raw
evidence; label failed/missing measurements honestly. No VM, WSL, Docker, or network
environment is created in this phase.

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
