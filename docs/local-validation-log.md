# Local validation log - Phase 0

Date: **2026-11-23**, user timezone Asia/Shanghai. Scope: Windows local
initialization/design only. These are fresh checks from this session, not archived
coursework results. PASS in this log concerns the described Phase 0 check only;
it never establishes working network functionality. Coursework RTM validation
remains NOT STARTED for all 94 explicit requirement mappings.

## A. Repository checks

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| R-01 | Original preflight blocker | Get-Location; git rev-parse/status/branch/remote; Test-Path | BLOCKER REPORTED, subsequently resolved | 2026-11-23 | Initial cwd D:\Campus\CSI Lab\CSI201_cw2 was not a Git repo; required D:\Campus\CSI201_CW2 absent. No project changes made there. |
| R-02 | GitHub account and authentication | gh auth status; gh api user | PASS | 2026-11-23 | Active github.com account userzsy; no secret token copied to project. |
| R-03 | Create absent repository after explicit user instruction | gh API existence check, gh repo create --private; metadata re-query | PASS | 2026-11-23 | userzsy/CSI201_CW2 created private, description NetGuardian; no auto-initialized file/commit. |
| R-04 | Correct local checkout | git clone; Get-Location; git rev-parse --show-toplevel | PASS | 2026-11-23 | Root D:\Campus\CSI201_CW2, distinct from CSI201_CW1 and previous non-repo folder. |
| R-05 | Correct branch and origin | git branch --show-current; git remote -v | PASS | 2026-11-23 | main; fetch/push https://github.com/userzsy/CSI201_CW2.git. Local main is unborn; remote main is configured as default but has no commit/ref yet. |
| R-06 | Inspect pre-existing files and instructions | Get-ChildItem -Force/recursive non-.git listing; parent AGENTS/CLAUDE check | PASS | 2026-11-23 | Empty checkout initially contained only .git; no README, .gitignore, docs, Codes, tests, user data or Docker configuration to overwrite. No parent instruction file found in checked D:\Campus or D:\ paths. |
| R-07 | No commit or push | Command audit; git status; git ls-remote origin | PASS | 2026-11-23 | No commits yet, all project files untracked; remote advertised no refs. No add/commit/push command executed. |
| R-08 | Remote remains private and empty | gh api repos/userzsy/CSI201_CW2 | PASS | 2026-11-23 | private=true, configured default_branch=main, size=0. Local design files have not been uploaded. |

The explicit follow-up request authorized creating the missing GitHub repository.
It did not authorize public visibility, a commit, a push, or Phase 1.

## B. Coursework PDF verification

Only one exact-name candidate was found. The attachment area had no exact-name
Coursework II PDF; targeted filename searches covered D:\Campus and the user's
Downloads, Desktop and Documents. Source title: CSI201 Coursework II Specification,
NetGuardian: Enterprise SDN Management, AY2026/27 S1; author metadata Cheng Fei;
PDF 1.7, unencrypted. The original was copied, not moved, and remains intact.

| Property | Original source | Repository copy |
|---|---|---|
| Path | C:\Users\zsy_0\Desktop\Coursework II.pdf | D:\Campus\CSI201_CW2\docs\reference\Coursework_II.pdf |
| Size | 431626 bytes | 431626 bytes |
| SHA-256 | D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941 | D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941 |
| Pages | 11 | 11 |

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| PDF-01 | Candidate identity, size, filename, readability | Targeted filesystem searches; pdfinfo; pypdf text extraction | PASS | 2026-11-23 | Unique candidate, correct title/task contents, nonzero original; no substitute/placeholder. |
| PDF-02 | Non-overwriting copy | Destination existence check, Copy-Item | PASS | 2026-11-23 | Destination absent before copy; source preserved. |
| PDF-03 | Source/copy integrity | Get-FileHash SHA256; standard-library hashlib; byte sizes and %PDF- signatures | PASS | 2026-11-23 | Identical SHA-256 and 431626-byte sizes; original rechecked after copying/document creation. |
| PDF-04 | Count and parse every original/copied page | pdfinfo and pypdf PdfReader | PASS | 2026-11-23 | Exactly expected 11 pages; each page nonempty; all extracted page texts match between original and destination. |
| PDF-05 | Open/render/review all copied pages | Existing Poppler pdftoppm -png; view_image for pages 01 through 11 | PASS | 2026-11-23 | Every page visually reviewed, including Fig.1, Tables 1-3, submission/integrity and all marking pages. Temporary renders removed after review. |
| PDF-06 | Exact source-to-design review | Full text extraction plus all rendered pages; manual source comparison | PASS - design audit only | 2026-11-23 | Addresses, links, controller 127.0.0.1:6633, policy, timeouts, metrics and deliverables mapped; conflicts remain explicit. |

Extracted text character counts by page (diagnostic, not completeness proof alone):
2224, 1439, 2327, 2466, 2799, 3163, 3545, 3393, 1597, 2161, 494.
Text review was supplemented by all 11 page images. Existing bundled Python
3.12.14/pypdf and system-accessible bundled Poppler were used; PyMuPDF/fitz was
not available and was not installed. An initial console encoding issue was
resolved by UTF-8 stdout for extraction, without changing system Python settings.

## C. Local static and documentation checks

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| L-01 | Required module/auxiliary structure | Exact path inventory against requested tree | PASS | 2026-11-23 | Five required modules, four auxiliary modules, package initializer, four .gitkeep placeholders, four docs, README, AGENTS, .gitignore and verified PDF: 22 project files. |
| L-02 | No Python business implementation | ast.parse of all Codes/*.py; assert single string-expression node; in-memory compile | PASS | 2026-11-23 | 10 modules, docstrings only; no imports, constants, functions, classes, network calls or handlers. No bytecode written. |
| L-03 | Case-only filename protection | Inspect actual Python directory entries | PASS | 2026-11-23 | Exactly one lowercase experiment.py; no Experiment.py duplicate. |
| L-04 | Permanent rules | Numbered rule audit and manual comparison against user Part 6 | PASS | 2026-11-23 | All 34 requested rules present; phase review/approval, source authority and environment restrictions explicit. |
| L-05 | Phase plan and RTM | Parse row IDs/statuses; review against PDF pp.1-11 | PASS - planning coverage | 2026-11-23 | Phases 0-6; 94 unique explicit-source mappings: T1=9, T2=13, T3=14, T4=16, T5=15, S=27. Every row has source/component/method and PLANNED / NOT STARTED. No implementation verified. |
| L-06 | Exact eight-host transcription | Literal address/MAC checks in README and architecture plus Table 1 visual comparison | PASS | 2026-11-23 | All eight pairs and /16 prefixes exact; topology and endpoint checked against Fig.1. |
| L-07 | Architecture and interface coherence | Manual producer/consumer/ownership/schema audit | PASS - design only | 2026-11-23 | One controller/datapath owner, one tracker counter, statistics confirmation, one monitoring scheduler, consistent run/time/units and cleanup ownership. Runtime feasibility remains pending. |
| L-08 | Source ambiguities preserved | Check architecture register C-01 through C-16 and plan notes | PASS | 2026-11-23 | Case, topology/policy staging, h8 default, /16 grouping, tuple reuse, timeouts, metrics, rate semantics and VM unknowns explicitly separated from source requirements. |
| L-09 | Internal documentation links and text hygiene | Resolve relative Markdown targets; inspect whitespace and final inventory | PASS | 2026-11-23 | Local targets resolve; no temporary render files remain in deliverable tree. External links are not claimed live-verified. |
| L-10 | Scope/environment discipline | Review session commands and intended write targets | PASS - action audit | 2026-11-23 | No package install, VM/WSL/Docker creation, network configuration change, Git commit or push. All project writes and temporary review images confined to required repository; external PDF only read/copied. No system-wide filesystem audit claimed. |

These static checks were executed as transient commands, not saved as coursework
code or a pretend unit-test suite. The preliminary issue-register check used an
overly strict cell regex; it was corrected to match the existing labeled cells
and all 16 IDs were then checked successfully. This was a check-script issue,
not a passed runtime experiment.

## D. Local unit tests

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| UNIT-01 | Business logic unit suite | Not executed | NOT RUN | 2026-11-23 | No business logic/tests implemented in Phase 0; tests/ contains only .gitkeep. AST checks above are static checks, not unit tests. |

Future approved phases use standard-library unittest for pure policy, tracking,
window/aggregation/timing and scoped adapter fakes. None proves wire behavior.

## E. Pending Ryu validation

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| RYU-01 | Ryu launch, feature/Packet_In events, learning, message/rule handling | Future course-VM execution | UBUNTU VALIDATION PENDING | 2026-11-23 | No Ryu installation or runtime execution attempted. |

## F. Pending Mininet validation

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| MN-01 | Exact topology, nodes/net/dump, baseline pingall and lifecycle | Future course-VM Mininet execution with permitted baseline app | UBUNTU VALIDATION PENDING | 2026-11-23 | No actual network exists from this project. |

## G. Pending Open vSwitch / OpenFlow 1.3 validation

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| OF-01 | Three connections, protocol, forwarding/DROP, idle5, persistent table-miss and timeout priority behavior | Future actual OVS queries/dump/barrier/probes | UBUNTU VALIDATION PENDING | 2026-11-23 | No actual Flow_Mod or flow-table evidence. |

## H. Pending network integration tests

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| NET-01 | Authorized h7 access, h6 denial/nonprotected access, ICMP/TCP, stats/CSV/graphs | Future integrated course-VM execution | UBUNTU VALIDATION PENDING | 2026-11-23 | No traffic generated; no measurement CSV/graphs created. |

## I. Pending real IDS and mitigation experiments

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| IDS-01 | Low/high-rate tests, rate/threshold/alert, actual block, legitimate continuity, finite recovery, security_events.csv | Future integrated course-VM execution | UBUNTU VALIDATION PENDING | 2026-11-23 | No IDS or mitigation implementation/evidence; parameters not invented. |

## J. Pending five-run performance evaluation

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| PERF-01 | One functional demonstration plus five independent runs/four metrics/four means/discussion | Future course-VM experiments with approved timing/sampling | UBUNTU VALIDATION PENDING | 2026-11-23 | No RTT samples, active-flow measurements, detection/mitigation times, or statistical results. |

## Deliverable inventory and handoff

All 22 project files are newly created/copied; no pre-existing project file was
modified or discarded. `.git/` is clone metadata, not an authored deliverable.

```text
CSI201_CW2/
|-- .git/ (local clone metadata; no commits)
|-- .gitignore
|-- AGENTS.md
|-- README.md
|-- Codes/
|   |-- __init__.py
|   |-- config.py
|   |-- controller.py
|   |-- experiment.py
|   |-- flow_tracker.py
|   |-- monitoring.py
|   |-- policy.py
|   |-- tcp_server.py
|   |-- topology.py
|   |-- traffic_generator.py
|   `-- results/.gitkeep
|-- tests/.gitkeep
|-- docs/
|   |-- architecture.md
|   |-- implementation-plan.md
|   |-- interface-contracts.md
|   |-- local-validation-log.md
|   `-- reference/Coursework_II.pdf
|-- Report/.gitkeep
`-- Video/.gitkeep
```

AGENTS contains permanent development/phase/evidence rules; README gives current
status, exact topology, stack, modules, roadmap, local/Ubuntu boundaries and final
submission layout; architecture defines responsibilities/data flow and 16 risk
items; implementation-plan defines phase acceptance/exclusions, 94 RTM rows and
actual marking weights; interface-contracts defines proposed public interfaces and
six normalized data schemas. These documents do not claim a working platform.

Source issues requiring later attention: experiment/Experiment case; baseline
all-host connectivity vs later denial; h8 omitted from Table 2 but required by
Task 4; identical /16 organizational group labels; undefined identical-tuple
reuse/counting semantics, sampling/threshold/rate/timeout values, and effective
blocking measurement. The report says six pages excluding cover; no separate
references-page exception is stated. Proposed remedies and approval sequence are
in the architecture/plan; no conflict has been silently corrected in the PDF.

**Stop at Phase 0.** Do not implement Task 1, create any runtime functionality,
commit, push or start Phase 1 without the corresponding explicit user approval.
