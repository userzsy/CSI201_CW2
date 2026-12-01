# Local validation log - Phases 0, 1, 2, 3, 4, 5 and 6

Sections A-J and the original handoff inventory below are the preserved historical
Phase 0 record. Phase 1 results are preserved in section K, Phase 2 in section L,
Phase 3 in section M, Phase 4 in section N, Phase 5 in section O, and current Phase 6 in section P.
Older skeleton/status/stop instructions describe their
historical boundary rather than the subsequently authorized phase.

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

## K. Phase 1 local validation

Date: **2026-11-23**, Asia/Shanghai. User explicitly authorized Task 1 implementation,
the Phase 0 baseline commit, one Phase 1 commit, and push after successful checks.
This section records executed local checks before sealing the Phase 1 commit;
the final Git commit hash/push outcome are reported in the session handoff.

### Environment and commands

Existing bundled Python **3.12.14**, Windows, executable:
`C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1119-907-0_26.1119.907.0_x64__3k8sg7r9htsxt\dependencies\python\python.exe`.
Bare python initially resolved to the Windows app alias. Initial checks invoked
this existing interpreter by absolute path. The final canonical command run
prepended its directory to PATH only inside the temporary command process and set
PYTHONIOENCODING=utf-8 there for readable Chinese output; no system-wide setting
was changed and no interpreter/package was installed.

From `D:\Campus\CSI201_CW2`:

```powershell
python --version
python -m compileall -q Codes tests
python -m unittest discover -s tests -v
```

Final code run: compile exit 0; unittest exit 0, **53 tests passed, 0 failures,
0 errors, 0 skips**, 0.409 seconds. There are 25 configuration tests and 28
topology/import/lifecycle tests; parameterized subtests cover further cases without
inflating that method count. The first run passed 52 tests; adding reverse-endpoint
coverage and direct-directory import checks produced 53, and the full suite was
rerun after the last code/docstring change. No failed test was ignored.

### Executed checks

| Check ID | Description | Execution method | Result | Date | Notes |
|---|---|---|---|---|---|
| P1-REPO | Correct root/main/origin and empty remote; Git identity already configured | git rev-parse/status/branch/remote/ls-remote; git config user.name/user.email | PASS | 2026-11-23 | 23 intended Phase 0 files, no unexpected user file; no invented identity |
| P1-BASE | Preserve original Phase 0 before code edits | Scoped git add; cached whitespace/stat/inventory check; baseline commit | PASS | 2026-11-23 | 446745f27fa0b41f5084e425a445ac6f6de70d5f, message chore: initialize CSI201 CW2 Phase 0 baseline; no push at baseline stage |
| P1-PDF | Re-read source and compare actual configuration | pypdf all 11 page texts; in-memory Poppler review pp.1-2; Table 1/Fig.1 literal checks | PASS - source review | 2026-11-23 | Eight exact /16 IP/MAC pairs; s1-s2-s3 and host attachments; c0 127.0.0.1:6633; PDF hash remains D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941 |
| P1-CONTRACT | Resolve audit F-01/F-02 before module implementation | Interface agreement and actual code signature/ownership comparison | PASS - local contract | 2026-11-23 | Frozen dataclasses/tuples; deterministic DPIDs/ports; injectable factory/classes; built-not-started return; separate start/stop; precise failure precedence |
| P1-COMPILE | Syntax/compilation | python -m compileall -q Codes tests | PASS, exit 0 | 2026-11-23 | Compiles all Codes/tests, including untouched skeletons; generated caches ignored |
| P1-CONFIG | Canonical data and invalid input tests | tests/test_config.py, 25 unittest methods | LOCALLY TESTED, 25 passed | 2026-11-23 | Independent PDF oracle, immutable config, IP/MAC/names/DPIDs/ports/endpoints/controller/protocol and attachment failures |
| P1-TOPOLOGY | API arguments and lifecycle without installed Mininet | tests/test_topology_config.py, 28 unittest methods | LOCALLY TESTED, 28 passed | 2026-11-23 | Fakes only; all stages, inventory defects, constructor/build/start/CLI/stop errors, secondary-error logging, interruption and idempotent stop |
| P1-IMPORT | Import isolation and deferred dependency/CLI boundaries | Guarded fresh subprocesses for Codes imports and direct-directory imports; fake sys.modules for lazy loaders | PASS | 2026-11-23 | No real Mininet/Ryu import or CLI executed; no network resources touched |
| P1-STATIC | Annotation/docstring/dependency/source-of-truth review | AST, inspect.signature and import-state assertions | PASS | 2026-11-23 | 87 documented class/function definitions in four new/modified Python files; all 75 function definitions have return annotations; primary explanations Chinese; no duplicate addresses in topology.py |
| P1-SCOPE | Preserve PDF, historical audit and eight other Python files | Compare against Phase 0 baseline and AST skeleton inspection | PASS | 2026-11-23 | audit report untouched; only config/topology implemented; no later policy/controller/traffic/monitoring/IDS/evaluation logic |

Source values in the tests are deliberately independent expected values, not
runtime configuration duplication. FakeMininet is a call recorder, not a substitute
network simulator. Actual Mininet factory, switch or host operations have not
been executed. Public API review additionally consulted the official
[Mininet implementation](https://github.com/mininet/mininet/blob/master/mininet/net.py),
[OVSSwitch API](https://mininet.org/api/classmininet_1_1node_1_1OVSSwitch.html), and
[RemoteController API](https://mininet.org/api/classmininet_1_1node_1_1RemoteController.html)
for argument/lifecycle semantics, not for a claim about the course VM's installed version.

### Files and remaining evidence

Created: tests/test_config.py and tests/test_topology_config.py.
Modified: Codes/config.py, Codes/topology.py, AGENTS.md, README.md,
docs/architecture.md, docs/implementation-plan.md, docs/interface-contracts.md and
this validation log. AGENTS changes record current authorization and the user's
mandatory Chinese code-comment/docstring standard for this and future phases.
No .gitignore change was needed. The required original PDF is tracked.

Task 1 RTM rows T1-01 through T1-04 now show IMPLEMENTED with LOCALLY TESTED /
UBUNTU VALIDATION PENDING; T1-05 through T1-09 still need actual evidence. Tasks
2-5 and submission rows retain their previous statuses; no complete Task 1 is
VERIFIED. A successful start_network means only start returns and all configured
objects exist, not controller connectivity, OpenFlow operation or ping.

Still pending in the supplied Ubuntu environment: real Mininet build/start/stop,
nodes/net/dump, all-host baseline pingall with the permitted lab controller,
s1-s3 Ryu connections, OpenFlow 1.3 configuration/negotiation and installed-rule
evidence. No runtime screenshot, CSV, graph or measurement is fabricated. No
Ubuntu/WSL/Docker environment, package install or network/OS setting change.

The four MAJOR later-phase audit findings remain unresolved on their original
schedule: tuple reuse/retention, mitigation state/error/idempotency, effective-block
observation ownership/timing, and required-roster statistics completeness. Also
retain the experiment/Experiment submission spelling question. None is silently
implemented in Phase 1. **Stop after local completion, the authorized two commits
and GitHub synchronization; do not start Phase 2.**

## L. Phase 2 local validation

Date: **2026-11-23**, Asia/Shanghai. The user explicitly authorized Task 2 only,
its local tests/documentation, commit and push. This record is sealed before the
Phase 2 commit; the resulting commit hash and push outcome are reported in the
session handoff, avoiding a self-referential follow-up documentation commit.

### Preflight and source review

Before Phase 2 edits, main, origin/main and the remote main ref all matched
`940dd007de8438017ca08d74edbfa14b6d0b8608`; working tree clean, origin
`https://github.com/userzsy/CSI201_CW2.git`. Phase 1 implementation and its 53 tests
were present; a fresh baseline run passed all 53 in 0.330 seconds. The preceding
Phase 0 commit remains `446745f27fa0b41f5084e425a445ac6f6de70d5f`.

Re-read project instructions, source contracts, historical audit and relevant
code/docs. Original PDF p.3 was reviewed as extracted text and an in-memory page
render: Table 2 allows h1-h5 to h7, denies h6 to h7 and explicitly preserves h6
to a non-protected host. Dynamic idle5 excludes table-miss. Source PDF remains
431626 bytes, SHA256
`D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941`.

API review consulted the primary
[Ryu OpenFlow 1.3 reference](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html),
[Ryu application API](https://ryu.readthedocs.io/en/latest/ryu_app_api.html),
[upstream simple_switch_13.py](https://github.com/faucetsdn/ryu/blob/master/ryu/app/simple_switch_13.py)
and [IP protocol constants](https://github.com/faucetsdn/ryu/blob/master/ryu/lib/packet/in_proto.py).
These support the API design review, not compatibility proof for an uninspected
course VM installation. No Ryu or other package was installed.

### Commands and local results

Used the same existing bundled Python **3.12.14** executable recorded in section K.
Its directory was prepended to PATH and PYTHONIOENCODING=utf-8 set only in the
temporary command process; no global configuration changed. From the repository:

```powershell
python --version
python -m compileall -q Codes tests
python -m unittest discover -s tests -v
```

Compilation passed, exit 0. Full Phase 2 suite: **93 tests passed, 0 failures,
0 errors, 0 skips**, final run 0.646 seconds (initial Phase 2 run 0.631 seconds).
The final run followed the last Python docstring edit. This includes all 53 unchanged Phase 1 tests,
13 policy tests and 27 controller tests. Parameterized subtests do not inflate
the test-method count. No real network operation, Mininet startup, Ryu dispatcher
or Open vSwitch command ran.

| Check ID | Executed local check | Result and boundary |
|---|---|---|
| P2-POLICY | Table 2's five explicit allows and denial; all h6 nonprotected targets; h8; unknown/reverse/invalid addresses; deterministic frozen decisions; import guard | 13 tests passed; pure config/stdlib logic, no ARP API or extra h8/Guest restriction |
| P2-CONTROLLER | Actual handler code with temporary Ryu API and parsed-header stubs; version/event declarations; per-DPID learning and log fields; movement/reconnect/disconnect | 27 controller tests passed overall; stubs do not implement Ryu codecs, event dispatch, switch processing or expiry |
| P2-FLOWS | Persistent table-miss parameters; cookie-scoped movement deletes; policy before forwarding; IPv4-only DROP; ARP separation; full TCP key; ICMP/UDP/L2 scoping | Message-field assertions passed; priority DROP100 > forwarding10 > table-miss0, all dynamic ADD idle5; real flow tables pending |
| P2-BUFFER | Known/unknown/group destinations; valid buffer IDs 0 and 42; unbuffered data; buffered DROP; missing TCP header; same-ingress suppression | Handler assertions passed; buffered Flow_Mod path sends no duplicate Packet_Out; unknown/group FLOOD never cached |
| P2-REGRESSION | Existing config/topology suite | All 53 tests passed; no Phase 1 source/test rewrite |
| P2-STATIC | AST documentation/return annotations, Phase 1 executable AST, runtime address duplication, local Markdown paths and RTM comparison | 89 class/function definitions documented in Chinese and 72 function return annotations across five Python files; original config executable AST retained; no production IP/MAC duplication; 94 RTM IDs retained with only 13 T2 rows changed |
| P2-PROTECTED | SHA256 of PDF and historical audit; source/test comparison | PDF hash above unchanged; audit SHA256 CE21B4481A6766D5188FB40737A83B4C55CA9A85F0958021E45C1C444A733747; topology and old tests unchanged |

An additional stdlib symtable check resolved every referenced global name against
the imported module or builtins in the five Python files above. The controller
used the same isolated test-only Ryu surface; this is not a native import check.

Production controller.py imports real Ryu and deliberately has no fake fallback.
The test loader patches sys.modules only while loading a distinct test module,
then restores it. ParsedPacket returns injected header objects and FakeParser
records constructor arguments; neither validates packet bytes or wire messages.
The pure-policy subprocess rejects Ryu/Mininet imports. Test expected address
literals are independent policy oracles, not duplicated runtime configuration.

### Scope and remaining evidence

Modified: AGENTS.md; Codes/config.py, policy.py and controller.py; README.md;
docs/architecture.md, interface-contracts.md, implementation-plan.md and this log.
Created: tests/test_policy.py and tests/test_controller.py. Meaningful Chinese
docstrings/comments cover every new module/class/function and the non-obvious
policy, MAC, buffer, priority, timeout and TCP matching decisions.

Phase 1 config dataclasses, NETWORK_CONFIG and validation remain unchanged;
config.py adds Task 2 identity/priority/timeout/cookie constants and updates its
module description. topology.py, existing tests, the PDF and historical Phase 0
audit report remain unchanged. Task 3-5 modules remain docstring-only skeletons.
Only the 13 Task 2 RTM rows are updated: T2-01..T2-10 IMPLEMENTED / LOCALLY TESTED /
UBUNTU VALIDATION PENDING; T2-11..T2-13 actual evidence remains pending. Task 2 is
not marked VERIFIED, and other RTM rows retain their Phase 1 text/status.

Still pending on the module-provided Ubuntu environment: actual Ryu import/start
and event dispatch, Ethernet/IPv4/TCP byte decoding, OpenFlow serialization and
1.3 negotiation, s1-s3 connections and per-switch learning logs, ARP/ICMP/TCP
reachability with h1-h5 allowed and h6-h7 denied while h6-other and h8 work,
ovs-ofctl rule/priority/match evidence, MAC movement behavior and actual idle5
expiry with table-miss remaining. Task 1 universal pingall with the lab controller
is separate from policy-enabled Task 2. No screenshot/CSV/runtime evidence or
test result is fabricated. No package, VM, WSL, Docker or OS setting change.

Tuple reuse/retention, mitigation state/error/idempotency, effective-block
observation ownership/timing and required-roster statistics remain later-phase
audit work. **Stop after Phase 2 commit/push; do not start Tasks 3, 4 or 5.**

## M. Phase 3 local validation

Date: **2026-11-23**, Asia/Shanghai. User explicitly authorized Task 3 traffic,
TCP server, monitoring, required controller/config integration, local tests/docs,
the named commit and push. No Task 4/5 approval is inferred. This section is sealed
before commit; final hash/push outcome are reported in the session handoff.

### Preflight and source/API review

Before edits the tree was clean, branch main, correct origin
https://github.com/userzsy/CSI201_CW2.git; HEAD, origin/main and remote main all
matched Phase 2 `3fbbdc95efddbc2cdb3ccc2bc2492d1112771121`. Fresh baseline:
**93 tests passed**, 0.489 seconds. Existing source, tests, rules, docs, historical
audit and relevant PDF pp.3-4/8 were inspected. PDF p.4 was rendered in memory for
visual review. One initial text-extraction print hit the Windows GBK console's
Unicode limitation; re-running with process-local PYTHONIOENCODING=utf-8 succeeded.
No source content or global setting was changed to work around encoding.

Primary API design review used
[Ryu OpenFlow 1.3 messages](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html),
[Ryu app lifecycle source](https://github.com/faucetsdn/ryu/blob/master/ryu/base/app_manager.py),
[upstream monitoring example](https://github.com/faucetsdn/ryu/blob/master/ryu/app/simple_monitor_13.py),
[Mininet Host.popen source](https://github.com/mininet/mininet/blob/master/mininet/node.py)
and [Mininet CLI source](https://github.com/mininet/mininet/blob/master/mininet/cli.py).
This review supports API choices, not proof of compatibility with uninspected VM
versions. No Ryu/Mininet/OVS package, plotting library or VM was installed.

### Local execution and evidence boundary

Existing bundled Python **3.12.14** from section K was used; its directory is
prepended to PATH only within the final command process. Canonical checks:

```powershell
python --version
python -m compileall -q Codes tests
python -m unittest discover -s tests -v
```

Current full suite: **152 tests**, including all original 93 and 59 Phase 3 tests:
15 traffic, 12 TCP server, 25 monitoring and 7 controller-monitoring integration.
Intermediate full runs passed at 120, 148 and 152 methods; no failure is hidden.
Final canonical run: compileall **exit 0**; verbose unittest **exit 0**, all
**152 passed, 0 failures, 0 errors, 0 skips**, **0.810 seconds**. Package and
direct-file --help succeeded for all three new modules; local Markdown links and
anchors resolve. Codes/results contains only .gitkeep and no visual fixture remains.
Socket/listener/datapath/packet boundaries use test doubles, and pacing tests use
injected clocks; no actual network socket, ping, Mininet startup or wire OpenFlow request ran.
Fresh import/CLI-help subprocesses execute no network operations.

| Check ID | Executed check | Result / limit |
|---|---|---|
| P3-TRAFFIC | Validation, Host argv, ICMP interval/deadline/count/summary, persistent TCP, unique source ports, budget/failures/response errors and bounded cleanup | 15 tests pass with fake Host/socket/ping/clock; requested vs achieved units kept distinct; no wire-rate claim |
| P3-SERVER | Start/stop, readiness/error paths, partial/coalesced frames, sequential and concurrent clients, idle/disconnect/errors, frame limits and cleanup | 12 tests pass with memory sockets/listeners; test threads do not accept real clients |
| P3-MONITOR | Required roster/ports, fields/sums/max duration, table-miss, XID/kind/DPID multipart, late/partial/missing/reset/unsupported/gap cases | 25 tests pass; separate flow/port status and missing-switch rows prevent reduced-roster completeness |
| P3-CONTROLLER | Two requests per s1-s3, assigned XIDs, reply adapters, stale connection filtering, disconnect, one hub task, deadline/period scheduling and write/send errors | 7 tests pass using Ryu API stubs; no actual codec, event loop or switch processing proof |
| P3-CSV | Independent source-required-column oracle; exact UTF-8 headers, append-once header, optional blanks, timezone, invalid schema/partial tail rejection | All output fixtures in temporary directories; no results CSV staged or kept |
| P3-GRAPH | Two SVGs from temporary CSV; complete-network sum, separate host-ingress Mbps, gaps, run selection, labels/escaping/scaling | XML/numeric assertions pass; both rendered with bundled conventional SVG renderer and visually reviewed; fixtures removed |
| P3-STATIC | AST/docs/types/global names/dependencies/duplicates | 227 class/function definitions across nine Python files have Chinese docstrings; 197 function return annotations; referenced globals resolve using isolated test Ryu surface |
| P3-REGRESSION | Unchanged Phase 1 config executable AST and Phase 2 packet_in/_add_flow/_learn_mac/_forwarding_match AST | PASS; existing 93 tests retained; test_controller.py extends only test API stubs, no old test assertion removed |
| P3-RTM | Compare against Phase 2 matrix | 94 IDs retained; only 14 Task 3 rows changed; original requirement/page/component cells and all other rows unchanged; no Task 3 VERIFIED |
| P3-PROTECTED | Topology, policy, prior config/policy/topology tests, PDF and original audit | Unchanged; PDF SHA256 D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941; audit CE21B4481A6766D5188FB40737A83B4C55CA9A85F0958021E45C1C444A733747 |

The graph visual check caught an initial axis floor of 1 Mbps, which flattened
small values. It was corrected to scale to the actual nonzero maximum, rerendered
and independently asserted in tests. Temporary CSV/SVGs and rendered image bytes
were used solely for unit/visual QA and removed, never coursework evidence.

### Decisions, files and Ubuntu work

Defaults are documented uncalibrated engineering choices: ICMP/TCP requested
message pps10, connection attempts50/s, duration10 s, payload128 bytes, port5001,
source-port pool20000..60999, socket timeout1 s, shutdown grace3 s, frame limit65536
bytes, poll2 s/reply deadline1 s. These are not source-prescribed or measured.
Normal TCP uses one connection; high-rate creates distinct tuples and records
failed binds/connects without reuse or catch-up bursts. Server framing is one
newline-terminated payload and OK response, preserving concurrent client streams.

Raw flow/port counters remain cumulative. Flow summaries sum non-table-miss entry
counts and take maximum duration; they are not instantaneous network volume.
Host-ingress volume uses only comparable adjacent port RX byte deltas, actual
reply-time separation and all required host-facing ports. First/reset/missing
samples are blank gaps, true zero stays zero. Mbps series stay switch-local.
Active graph sums actual entries only with a complete s1-s3 required roster.
F-06's roster/missing-port contract is resolved locally, while real collection
remains pending. F-07 actual TCP wire packet pps remains pending; application
message pacing/TCP_NODELAY is not a substitute for measuring segmentation/ACKs/
retransmits. The remaining tracker, mitigation and effective-block major audit
findings stay outside Phase 3; no detection, DROP recovery or Task 5 is implemented.

Modified: AGENTS.md; Codes/config.py, controller.py, traffic_generator.py,
tcp_server.py, monitoring.py; tests/test_controller.py; README.md;
docs/architecture.md, interface-contracts.md, implementation-plan.md and this log.
Created: tests/test_traffic_generator.py, test_tcp_server.py, test_monitoring.py.
No CSV, SVG, screenshot, cache, credential or unrelated file belongs in the commit.

Pending in the supplied Ubuntu VM: version/tool inventory; native Ryu startup/
cooperative lifecycle and serialization; actual s1-s3 multipart/port/flow replies;
namespace/IP/readiness and cleanup; three genuine traffic scenarios; measured
packet/connection rate and distinct tuples including failures; concurrent server
behavior; CSV provenance, resets/reconnects and real-data graphs; Task 2 policy/
idle5/table-miss regression and runtime evidence. No real traffic or statistics
were generated locally, and no runtime functionality is marked VERIFIED.
**Stop after Phase 3 commit/push; wait for the next instruction before Task 4/5.**

## N. Phase 4 local validation

Date: **2026-11-23**, Asia/Shanghai. User explicitly authorized Task 4 tracker,
IDS/mitigation, required controller/config/tests/docs, the named commit and push.
Task 5 remains unauthorized/unimplemented. This section is sealed before commit;
final hash and push result are reported in the session handoff.

### Preflight and source review

Working tree initially clean, branch main, expected origin
https://github.com/userzsy/CSI201_CW2.git; HEAD, origin/main and remote main all
matched Phase 3 `d8194ce789987381c0b9da7ff17482800f17ee2f`. Fresh existing suite:
**152 passed**, 0.885 seconds. Previous local phases and pushed history were
verified; their real Ubuntu validation remains pending, not silently relabeled.
Existing code/tests, project instructions/docs, audit F-03..06 and source PDF
pp.4-5/8 were reviewed; PDF p.5 was rendered in memory and visually inspected.

Primary API review used the
[Ryu OpenFlow 1.3 reference](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html),
[OpenFlow constants source](https://github.com/faucetsdn/ryu/blob/master/ryu/ofproto/ofproto_v1_3.py)
and [Datapath XID/send implementation](https://github.com/faucetsdn/ryu/blob/master/ryu/controller/controller.py).
These support flag/message/correlation choices, not native Ryu compatibility proof.
No package, VM, WSL, Docker, OS setting or real network security experiment was used.

### Implemented decisions and local cases

IDSConfig defaults exactly follow this phase's requested initial engineering
values: W5 s, threshold5 new flows/s, low1/high10 connections/s, hard15 s,
h8/h7/TCP. They are not PDF-mandated or experimentally validated. Existing Task 3
traffic defaults/settings are unchanged; the IDS test rates are explicit arguments.

Initial SYN at source-configured ingress s3/port4 creates only a candidate.
Complete accepted current-cookie flow stats confirm a generation once, never a
downstream sum or an extra per-poll count. Fixed [start,end) windows attribute by
SYN time; poll2+reply1 grace3 s allows confirmation before end+grace. Rate divides
by W5, not8 seconds, and comparison is strictly greater. Late/boundary confirmations
cannot revise closed results. Actual current-installation FlowRemoved retires the
active generation and allows new SYN reuse. An unconfirmed retired candidate may
retain bounded metadata for a pre-removal request's late snapshot within grace;
it cannot confirm a newer generation and is released on confirmation/window close.
Active-match tuple reuse remains unobservable, so distinct generator ports remain
mandatory. FIN/RST alone does not retire an OpenFlow observation generation.

Session32/installation24/role8 cookies correlate current entries and stale events.
MAC-move deletes now select forwarding role1 with mask0xff, protecting table-miss0,
policy2 and mitigation3. DROP priority200 > policy100 > forwarding10 > table-miss0.
The mitigation match is only IPv4/TCP/h8/h7; idle5 and hard15 both apply, with
SEND_FLOW_REM. Current FlowRemoved records receive time/reason/switch duration and
recovers immediately, even before15 seconds. No fixed-deadline reinstallation.
Active/pending/uncertain state also prevents target Packet_Out bypass.

One active event preserves detection/install times; repeated thresholds do not
re-alert/reinstall/reset. Flow_Mod then same-DP Barrier associates XIDs; only its
current reply records ordered confirmation. Known rejection, uncertain queue/send,
Barrier error, disconnect, stale callbacks and complete post-install absence have
explicit handling. ABSENT records observation with empty expiry, not invented
FlowRemoved timing. Barrier is not end-to-end packet-failure evidence.

security_events.csv is created only for actual runtime events. Local tests use
temporary directories only, one ALERT row plus typed correlated lifecycle rows;
UTC timestamps/monotonic times/required source/rate/threshold/W/DPID fields and
optional request/Barrier/removal/error fields are checked. No real alert/result
file was created in Codes/results. The existing poll writer handles security
rows; handlers only queue snapshots, stop ends framework handlers before flushing.

| Check ID | Local check | Result / boundary |
|---|---|---|
| P4-KEY | All five identity fields, immutable/hashable/directional representation, IPv4/port/protocol validation | Passed; pure dataclass, no Ryu dependency |
| P4-TRACK | Initial SYN, candidate vs confirmed, repeated packets/stats, target/ingress filtering, current/old generations, removal/reuse and retired delayed snapshot | 24 tracker tests passed; only complete ingress statistics confirm |
| P4-WINDOW | Empty/low/equal/above, half-open boundaries, fixed divisor, delayed/late/out-of-order events, reset/suppression | Independent expected counts/rates passed; no actual calibrated traffic rate |
| P4-CONTROLLER | Real handler code with fake Ryu/datapaths/parsed packets; exact rules, cookies, multipart/XID validation, buffered forwarding, stale events | 31 IDS controller tests passed; not a real codec/event-loop/switch test |
| P4-MITIGATE | Scope/priority/idle/hard/flags, Flow_Mod->Barrier, duplicate prevention, errors/send False, idle/hard removal/recovery, late old callbacks/absence/disconnect | Passed with fake messages/time only; no successful real mitigation claimed |
| P4-CONTINUITY | h1/h3/h5 and h8 unrelated destination/ARP/ICMP, unchanged h6 denial and buffer0 | Passed handler-path assertions; actual simultaneous host communication pending |
| P4-CSV | Required fields, UTC timezone, monotonic correlation, typed lifecycle, one header, safe append, bad-header/tail rejection, no file with no alert | Passed in auto-cleaned temporary directories; no synthetic coursework evidence retained |
| P4-STATIC | Chinese module/class/function docs, annotations, referenced names, centralized addresses and prior config AST | 191 documented definitions /165 function return annotations across six Python files; globals resolve with test-only Ryu surface; no IP/MAC duplication |
| P4-REGRESSION | All existing tests; unchanged topology/policy/traffic/server/monitoring and exact forwarding-match function | 152 previous tests retained; old controller helper adds only needed API/flags and forwarding-role mask expectation |
| P4-RTM | Compare Phase 3 matrix | 94 IDs retained; only16 T4 rows updated; requirement/page/component cells and all other rows preserved; no Task 4 VERIFIED |

One first 203-test run failed because the new continuity fixture assigned h1 and
h8 to the same s3 input port, correctly triggering existing same-ingress suppression.
The fixture was corrected to the actual s3 uplink1 for legitimate remote hosts
(and h6 port2), without weakening assertions or changing forwarding behavior.
Subsequent full runs passed203/204 and finally207 methods as queue-failure and
retired-confirmation cases were added. No failed test was ignored.

### Final validation and protected scope

Existing bundled Python **3.12.14** from section K, Windows. PATH and UTF-8 output
settings are process-local only. Canonical final checks:

```powershell
python --version
python -m compileall -q Codes tests
python -m unittest discover -s tests -v
```

Final canonical run: Python3.12.14; compileall **exit0**; verbose unittest **exit0**,
**207 passed, 0 failures, 0 errors, 0 skips**, **1.470 seconds**. The suite contains
**152 prior +24 flow tracker +31 IDS controller**. Local fakes do not
validate wire bytes, event ordering, barrier installation, actual idle/hard expiry
or real packet reachability. No Ryu/Mininet/OVS installation or real network action.

Modified: AGENTS.md; Codes/config.py, controller.py, flow_tracker.py;
tests/test_controller.py; README.md; docs/architecture.md, interface-contracts.md,
implementation-plan.md and this log. Created: tests/test_flow_tracker.py and
tests/test_ids_controller.py. Original PDF/historical audit and prior phases'
protected sources remain unchanged. Only relevant Task 4 RTM statuses changed.
No actual security CSV/graph, temporary fixture, cache or credential is staged.

Audit F-03 lifecycle, F-04 state/idempotency and F-06 ingress/required-roster risks
have explicit local implementations/tests. F-05 attribution is frozen: controller
owns alert/request/Barrier/removal CSV, while future experiment owns actual onset/
probe observations separately, joined by run/event/cookie and same-clock times.
No controller-side fake mitigation_observed event or Task 5 probe is implemented.
Thus contracts are resolved locally, while actual proof remains pending.

Pending supplied Ubuntu: installed-version/API/codec/flags checks; actual SYN and
current-cookie multipart coverage; low1/high10 calibration and threshold/interval
justification; real high-priority scoped DROP/Barrier/FlowRemoved/timeout ordering;
h8 blocking and legitimate continuity; stopping abnormal traffic before observed
recovery; genuine security CSV/flow dumps and lost/error/reconnect behavior. Barrier
latency is an ordered-installation marker, not fabricated packet-probe timing.
**Stop after Phase 4 commit/push. Do not implement Task 5.**

## O. Phase 5 local validation

Date: **2026-11-23**, user timezone Asia/Shanghai. Authorized scope: Task 5
integration/performance implementation, local verification, exact requested commit
and non-force push. Real Ubuntu experiments and Phase 6 are outside this execution.
Sections A-N above preserve their historical evidence and stop/status instructions;
they are not current Phase 5 claims. This section is sealed before commit.

### Preflight and source review

Before edits, main and origin/main matched remote main at
0e1ef1c349e8762ef23f1764dfeb73ec2aec259f (Phase 4); tree clean. Earlier Phase 1-3
commits remained ancestors. All **207 prior tests passed**, 1.346s, before changes.
Read AGENTS, README, architecture/plan/contracts/log, original Phase 0 audit,
existing Codes/*.py and tests. The source PDF pp.5/6/8 was freshly text-extracted;
p.5 was rendered using existing Poppler and visually inspected. No PDF changed.

PDF SHA256: D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941
(431626 bytes). Historical audit SHA256:
CE21B4481A6766D5188FB40737A83B4C55CA9A85F0958021E45C1C444A733747.
Original Table1 IP/MAC, Fig1 topology and controller endpoint remain unchanged.

Primary API review: Python's [monotonic_ns documentation](https://docs.python.org/3/library/time.html#time.monotonic_ns)
supports integer elapsed timestamps; same OS/boot/time namespace is required here.
Existing Ryu [manager source](https://raw.githubusercontent.com/faucetsdn/ryu/master/ryu/cmd/manager.py)
was reviewed for listen flags and KeyboardInterrupt/finally AppManager.close,
supporting SIGINT-first shutdown (installed VM version still needs validation).
Linux [proc_net_tcp documentation](https://docs.kernel.org/networking/proc_net_tcp.html)
supports local address/state/inode parsing; the runner checks actual LISTEN and
PID socket ownership without a probe connection. Online documentation does not
prove the supplied VM's exact installed behavior.

### Implemented scope and measurement decisions

Canonical experiment.py coordinates existing topology/server/traffic/controller/
monitoring/tracker interfaces. New runtime.py is a necessary standard-library
shared serialization/listener/status helper rather than duplicated business logic.
Config adds frozen ExperimentConfig without changing earlier executable statements.
Traffic adds a reusable async handle and bounded nonoverlapping source-port ranges,
retaining old synchronous APIs and Task 3 default50. Monitoring shares one
network_active_snapshot helper between its graph and Task 5 runtime aggregation.
Controller adds runtime outputs/hooks to its existing poller, no extra scheduler,
Ryu handler or second IDS/counting path. Forwarding/policy/mitigation business
methods remain unchanged.

Startup waits on owned healthy Ryu PID, actual owned listener, run/PID status,
all expected s1-s3 DPIDs and fresh complete monitoring, then existing h7 READY.
Fresh UUID directories/manifests isolate every controller/network/server and its
IDS/tracker/MAC/statistics state. Atomic status/control ACK and single-producer
JSONL retain integer ns, run/event/cookie identities and UTC display timestamps.
Bad complete rows/mixed runs fail; partial JSONL tails wait. No environment dump
or credentials are logged.

Functional verification runs once: inventory, four policy ICMP cases, learned
MAC ports, normal TCP response, flow/port CSV/active snapshot, low-rate no-alert
including window/grace settlement, high-rate rate>threshold/ALERT/Barrier, exact
scoped cookie/priority/match DROP in actual flow CSV, failed h8 TCP, successful
h1 during mitigation, actual FlowRemoved, then restored h8. Stop abnormal traffic
before recovery. Policy-enabled pingall is absent; Task1 baseline remains separate.

Performance defaults to five full independent restarts, run_01..run_05.
Normal h1 RTT uses multiple exact per-packet successful replies; losses/raw output
remain visible and missing RTT is not zero. Active metric is the peak complete
s1+s2+s3 non-table-miss switch-local entry sum; keep supplementary mean/full series,
including missing gaps. Policy/DROP/zero-packet installed entries count.

The explicit Phase5 request supersedes earlier child-onset/packet-endpoint
proposals: detection_ms=(ALERT_ns-runner_launch_ns)/1e6, where launch is captured
immediately before calling the generator; response_ms=(Barrier_reply_ns-detection_ns)/1e6.
Subtract integers before conversion; no wall time or Flow_Mod-send substitute.
Runner launch includes dispatch overhead and is not an observed first SYN;
Barrier is the required installation marker, separate from functional probes.
Native timing/rate/threshold calibration remains pending.

Task5 CSV schemas, eval/run IDs, four means and optional sample stdev(n-1) are
implemented. Exactly five independent COMPLETE records with all metrics and no
cleanup errors permit official means. Failed/missing/NOT_RUN rows are preserved;
summary values remain blank for incomplete or non-five-run evaluations. All mode
runs functional once in separate state; functional failure prevents performance
startup while leaving NOT_RUN rows. No genuine performance output was generated.

Cleanup attempts owned traffic -> server -> monitoring stop/ACK -> Mininet ->
Ryu -> logs, including partial startup. Original errors and cleanup errors remain
separate. A reported monitoring ERROR invalidates cleanup/evaluation rather than
being accepted as a successful stop. SIGINT precedes bounded terminate/kill
escalation; no service changes/global kills. Available actual interrupted worker
results are retained; no missing measurements are invented.

### Local execution and scope protection

Interpreter: existing bundled Python3.12.14, same as prior phases; command-process
PATH only, no installations or system-wide environment changes. Fresh Windows
compileall/unittest execution is recorded below. All new test data/files are under
automatically cleaned temporary directories, never Codes/results.

The 59 new methods (14 metric, 45 orchestration/runtime/async/controller cases)
exercise RTT parsing/loss/precision, table-miss/complete roster/peak/mean/gaps,
exact ns formulas and missing/cross-event Barrier, five-run validity/standard
deviation, real CSV schemas in temp, owned startup/readiness/freshness/timeout,
server and network failures, full cleanup/order/idempotence, functional sequencing,
fresh state/run IDs, source ports, pure import and controller integration hooks.
Existing 207 methods remain unchanged.

During test authoring, a missing continuation in a new test with-statement caused
a SyntaxError; it was fixed before the suite passed. Interim full suites passed
221, 245, 263, 265 and 266 methods as cases were added. No failed test was skipped
or removed to achieve a pass.

Final fresh checks in this Windows session:

| Check | Command / method | Result |
|---|---|---|
| Interpreter | python --version with existing bundled directory in process PATH | Python 3.12.14 |
| Syntax | python -m compileall -q Codes tests | PASS, exit0 |
| Full suite | python -m unittest discover -s tests -v | 266 passed, 0 failures/errors/skips, 2.147s |
| CLI import/help | python Codes/experiment.py --help; python -m Codes.experiment --help | Both exit0, no resource launch |
| Earlier syntax target | ast.parse(feature_version=(3,8)) on eight changed/new Python files | PASS syntax only; not a Python3.8 runtime test |
| Comments/types | AST review of 228 class/function definitions across those eight files | Chinese docstrings; all named function arguments/returns typed |
| Protected scope | Byte comparison to pre-edit HEAD | topology/policy/flow_tracker/tcp_server, PDF/audit and all existing tests unchanged |
| Earlier configuration | Ordered executable AST statement comparison | Existing config declarations unchanged |
| Historical log | Compare sections A-N to pre-edit HEAD | Unchanged; Phase5 appended in O |
| RTM | Compare all94 row identities/source mappings and earlier rows | Only15 Task5 rows changed |
| Documentation schemas/links | Compare actual RUN_COLUMNS/SUMMARY_COLUMNS; check20 local Markdown paths/anchors | PASS |
| Evidence inventory/case | Actual Codes/results and Python filenames | Only.gitkeep; one lowercase experiment.py |
| Whitespace | git diff --check | PASS; existing Git LF->CRLF notices only |

The scoped handoff has11 modified existing files and3 new files (runtime.py and
the two Phase5 tests), with no runtime logs, CSV/SVG/mock output or credentials.
Commit staging separately verifies the exact14-file inventory and whitespace.

No Ryu,
Mininet, OVS, WSL, Docker, package install, namespace traffic, IDS experiment or
actual performance experiment ran on Windows. No fabricated coursework CSV,
graph, screenshot or quantitative result exists. Codes/results contains only
.gitkeep. Real Ubuntu capability inventory, imports/listener/event loop/cleanup,
functional demonstration, achieved traffic/rates, OpenFlow/Barrier/expiry behavior,
five actual metric runs and report discussion remain **UBUNTU VALIDATION PENDING**.

Task5 RTM rows only are updated: T5-01..14 IMPLEMENTED / LOCALLY TESTED / UBUNTU
VALIDATION PENDING; T5-15 discussion stays planned. All 94 requirement identities
and source mappings remain, other task/submission RTM rows unchanged. New and
modified Python classes/functions have meaningful Chinese docstrings and typed
parameters/returns; comments explain ownership/readiness/clock/metrics/cleanup.

Keep experiment.py only; p.5/p.6 Experiment.py case conflict is preserved for
final Linux packaging review. No report/video/ZIP is created. After the authorized
Phase5 commit/push and synchronization verification, **STOP; do not start Phase6**.

## P. Phase 6 final local audit

Date: **2026-11-23**, Asia/Shanghai. Explicitly authorized final local audit/fixes,
comment audit, documentation/code freeze, exact commit and non-force push. This
entry preserves historical A-O and the Phase0 audit; old phase stop statements are
historical boundaries. No Ubuntu/WSL setup, package installation, Docker image,
real network/security/performance experiment, report/video or final ZIP is authorized.

### Preflight and authoritative review

Initial tree clean; branch main; origin https://github.com/userzsy/CSI201_CW2.git.
HEAD=origin/main=remote main at763a0992c6ca78fb7f52f855a50a6e2a15e647f9. Phase1-5
commits are all ancestors in the pushed chain. Baseline Python3.12.14 compileall
passed; full266 tests passed in2.267s. No user changes were overwritten.

Read AGENTS, README, all architecture/plan/contracts/audit/validation records,
all11 production Python modules and all11 test modules. Review combined source
inspection, AST of every file/class/function, actual test assertions/fixtures,
symbol tables and focused regression execution. Read all11 original PDF pages
again via pypdf. The first extraction hit a GBK UnicodeEncodeError; setting only
the command process PYTHONIOENCODING=utf-8 allowed the full extraction. Existing
Poppler rendered p.2 to an audit-only temporary PNG; visually confirmed Fig1.
This is source review material, not generated coursework evidence; remove it at freeze.

Source PDF remains431626 bytes, SHA256
D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941.
Historical audit SHA256 remains
CE21B4481A6766D5188FB40737A83B4C55CA9A85F0958021E45C1C444A733747.
All Table1 addresses/roles, Fig1 links/endpoint and requirements pages1-11 checked.
No module VM versions are inferred from Windows or current online documentation.

### Demonstrated findings, fixes and regression sequence

See [final audit](phase6-final-code-audit.md#6-architecture-and-defect-audit).
Initial five new regressions produced3 failures/2 errors (271 methods): negative
sleep after clock crossing; READY reader start leaked process; secondary stop
error replaced JSON/READY failure; stop failure skipped stdout close; repeated
TrafficJob.wait converted cleanup failure into success. Two further focused tests
proved bind failure lacked a connect-attempt distinction and could pass as h8 block.
Minimal fixes passed273 tests in2.265s. A later focused regression reproduced
accept-thread startup failure being overwritten by listener cleanup failure; fixed
with logged secondary cleanup and original exception preservation.

Strengthened the old monitor-stop test: its previous fixture was already STOPPED,
so the shortcut bypassed the ACK assertion. It now supplies RUNNING, wrong-command
ACK, then correct ACK and asserts the request/status calls. An additional wrong-ACK
timeout case was added. Total10 new methods,276 overall; no old test removed/skipped.
All fake events, socket data and CSV/SVG fixtures remain in temporary test directories.

The final same-pattern review also reproduced ping worker output pipes remaining
open after _stop_process failed. Its new regression checks both existing-read-error
and otherwise-successful cases. Fixed with nested finally closure and original
exception precedence, then reran the entire suite. The earlier275-pass/2.179s run
is superseded by the final276-pass/2.243s result below, not treated as final evidence.

Code changes are bounded to those demonstrated paths. Other production edits add
Chinese module/API explanations, important parameter/return/exception/side-effect
contracts, actual callback JSONL I/O and RTM associations. All11 test module docs
now identify their requirement scope and local/native evidence limits. No separate
explanation document substitutes for source comments, and no new dependency,
framework fallback, topology, counting path, scheduler or speculative feature is added.

### RTM and documentation audit

All94 IDs and original requirement/page columns preserved. Each row now identifies
a real named local test (AST-checked) or explicitly non-executable/manual pending
evidence. 54 IMPLEMENTED mappings comprise53 task-code mappings plus S-27 rubric
metadata;40 remain PLANNED. These are not54 passed coursework requirements.
T3-04 remains explicitly PARTIAL: requested TCP messages/s cannot guarantee wire
packet pps (historical F-07). S-02/19/20 have local inventory/compatibility support,
with native/case/package conditions pending. All actual network evidence and report/
video/student explanation/provenance conditions remain pending; no native VERIFIED.

Canonical experiment.py only; p.5/p.6 Experiment.py conflict remains unresolved.
Report/ and Video/ remain placeholders, results/ only.gitkeep. Do not generate a
submission archive before real evidence/report/video and teaching-team filename
clarification. Development docs/tests/.git must not become extra ZIP top-level folders.
Academic integrity review supports only the observed local footprint, not student
understanding, actual contributions or eventual submission provenance. Final AI
tool acknowledgment/reference is still a report/team obligation.

### Final checks and local freeze

Final fresh commands after the last implementation/comment changes:

| Check | Result / scope |
|---|---|
| python --version | Existing bundled Python3.12.14 |
| python -m compileall -q Codes tests | PASS, exit0 |
| python -m unittest discover -s tests -v | 276 passed, 0 failures/errors/skips, 2.243s |
| Direct/package experiment --help | Both exit0, no launch |
| Package/direct pure imports + validate_network_config | PASS with Ryu/Mininet imports, socket and Popen blocked |
| All22 Python files AST/comments/types | Python3.8 syntax PASS only, 592 class/function definitions have Chinese docstrings and named function parameters/returns typed |
| Symbol tables / import graph | 0 unresolved global names, 0 local import cycles; not a type/codec/runtime proof |
| RTM | 94 original IDs/requirements/source pages preserved; all8 columns;74 named tests actually exist |
| API/CSV/docs | Actual public interfaces reviewed; RUN_COLUMNS/SUMMARY_COLUMNS match docs;30 local Markdown paths/anchors case-checked |
| Protected scope | Source PDF, Phase0 audit, policy.py, .gitignore byte-identical; historical log A-O unchanged |
| Behavior AST | Only3 production modules and3 regression-test files differ after stripping docstrings; other Python changes explanatory only |
| Common credentials/private-key patterns | No matches in tracked text/new audit; no sensitive values printed; not a forensic guarantee |
| git diff --check | PASS, existing LF->CRLF notices only |

Suite module counts are25 config,28 topology,13 policy,27 controller,18 traffic,
16 server,32 monitoring,24 tracker,31 IDS,14 metrics and48 orchestration=276.
Tests and graph generation use temporary fixtures only. A/B/C local validation
stays distinct from D/E/F/G pending Ubuntu/OpenFlow/IDS/five-run work in the audit.
Before staging, removed the two owned audit helper scripts, source PDF render and
22 generated.pyc files/empty cache directories. The recursive PowerShell cleanup
invocation was blocked by automatic policy; no deletion occurred through it.
Used apply_patch for the text helpers and individually validated in-repository
paths for each.pyc/source render, then removed empty directories without recursive
deletion. Required result/report/video folders remain .gitkeep placeholders.

LOCAL CODE IMPLEMENTATION: **COMPLETED, SUBJECT TO AUDIT RESULTS.**
UBUNTU NETWORK VALIDATION: **PENDING.**
REAL PERFORMANCE EVALUATION: **PENDING.**
FINAL REPORT AND VIDEO: **PENDING.**

Commit exactly test: complete final local code audit; push origin/main without
force and verify clean tree/local-tracking-remote equality. Actual SHA/push outcome
belongs to the post-execution handoff. **STOP after Phase6; wait for next instruction.**

## Q. Targeted TCP packet rate and canonical entry fix

Date: **2026-11-24**, Asia/Shanghai. User-authorized scope only T3-04/F-07/C-13
normal TCP packet-rate control/measurement and C-01 lowercase experiment.py.
Baseline HEAD=origin/main=remote main3e5ce495e24bf6c2bb22e20efab33347518af996,
branch main, correct origin, clean initial tree. Fresh compileall passed; existing
276 tests passed in3.396s before changes. No user modifications overwritten.
Read the requested docs and original11-page PDF, focusing onpp3-6/8-11. Earlier
Phase0-6 results above and the original Phase0 audit are protected historical facts.
The Phase6 report receives an append-only targeted follow-up, not a rewritten verdict.

### Root cause and selected mechanism

Original normal TCP: one real connection, requested payload plus newline, sendall,
TCP_NODELAY, wait for complete OK newline, monotonic due-time loop. This limits
acknowledged application-message starts, not TCP packet count. One message can
span MSS boundaries or have retransmits; TCP buffering/coalescence, pure ACK,
SYN/FIN and ACK piggybacking make a message count different from data/total segments.
Response latency limits maximum serial throughput. The old due-time grid could
shorten the next actual start gap after scheduling delay; normal mode now anchors
each next slot to the actual preceding send start, with no catch-up burst.

Kept the same persistent normal TCP/service/protocol/CLI and all numeric defaults.
Read initial send MSS, cap actual payload at min(requested,MSS-1) including newline
overhead, and retain requested/effective values. Only one primary measurement:
standard-library getsockopt(TCP_INFO) on the already owned Linux TCP socket.
No AF_PACKET observer, extra socket/thread, fake handshake, alternate generator,
new package or network-setting change. No feedback burst or extra connections.

Layout review uses the primary
[Linux v4.6 UAPI](https://raw.githubusercontent.com/torvalds/linux/v4.6/include/uapi/linux/tcp.h):
snd_mss at byte16, segs_out at136, data_segs_out at156, native-endian u32, requiring
returned length>=160. The corresponding field is absent from the
[v4.5 header](https://raw.githubusercontent.com/torvalds/linux/v4.5/include/uapi/linux/tcp.h).
The parser checks returned length and MSS/count consistency rather than assuming
every Linux kernel has the extended fields. Later trailing fields are ignored.
[Linux TCP output source](https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp_output.c)
increments payload-bearing data segments and total segments using tcp_skb_pcount;
[TCP_INFO producer](https://raw.githubusercontent.com/torvalds/linux/master/net/ipv4/tcp.c)
exports the socket counters. These are kernel-accounted logical transmissions,
including data retransmits/GSO segments, not a physical NIC capture or delivery proof.

The first snapshot follows connect/before first payload; the last precedes close.
Counter data/total deltas divided by actual monotonic duration yield distinct
observed data/total rates. Total contains in-window controls, not earlier handshake
or later FIN. Raw counters/times remain in the connection record. App count/rate
comes from actual acknowledged messages, never substituted for data count.
Signed deviation=(observed_data_rate-target)/target*100. Exact BELOW/ABOVE/AT
states are descriptive; no PDF-official error tolerance is invented. Slow responses,
loss, congestion, scheduling, retransmits or later MSS changes may cause deviation.

Missing API/short layout/read failures mean UNAVAILABLE and null actual count/rate/
deviation. Bad deltas (including possible u32 wrap) are INVALID_COUNTERS with no
guessed correction. Nonpositive/nonfinite duration has no rate; actual observed
zero over a positive window is measured zero. Ordinary service can still operate
when measurement is unavailable, with the limitation visible in its own fields.
The same socket is closed in finally even on final-read failure/interruption.

### Native availability and scope

Read-only availability checks found Windows and only docker-desktop in wsl --list
--quiet; no running VirtualBoxVM/vmware-vmx or available course Ubuntu was found.
Did not start that distribution, install/configure a VM, use Docker or run actual
namespace traffic. Native two-target low-load measurement remains **UBUNTU
VALIDATION PENDING**. No native PPS/duration/deviation is asserted in this log.

ICMP packet semantics and h8 high/low distinct-connection attempts/s remain intact.
No Task1 topology, Task2 policies, Task4 IDS/mitigation/default thresholds/windows/
timeouts/priorities, monitoring rule_role classification, or Task5 four metrics/
performance CSV schemas are changed. Protected-source/AST comparison verifies this.
All276 original tests are retained without edits, weakened assertions or skips.

### C-01 decision and documentation

The user explicitly chose lowercase experiment.py for development, execution,
imports and submission inventory. Physical inventory has exactly one such entry,
no case-only duplicate. Both direct/package --help work, production import AST and
actual documentation commands use lowercase. C-01 is **CLOSED internally**;
original PDF p5/p6 case discrepancy and absence of teacher confirmation remain facts.
Earlier audit/deferred-decision wording is historical, superseded only on this issue.

Only T3-04 and S-02 RTM evidence/components/test references change; all94 IDs and
original requirements/pages stay intact, other92 rows unchanged. T3-04/F-07/C-13
control/independent-measurement code is IMPLEMENTED / LOCALLY TESTED, native rate
validation pending. This is not whole-course verification or final submission approval.

### Local tests and final checks

New tests/test_tcp_packet_rate.py contains28 methods: byte-layout/length/MSS/API
compatibility, target validation, independent message/data/total counts, PPS and
signed deviation, true zero/invalid time/counter reset or wrap, two target cadences,
schedule/slow-response/early-stop windows, payload framing, initial/final measurement
failure, response failure, interrupt/socket cleanup, unchanged ICMP/high-rate modes,
JSON compatibility, lowercase file/import/command/direct-package entry consistency.
All numeric rates here are clearly labeled memory fixtures; no synthetic coursework
CSV, graphs or runtime result files were created. Existing IDS/orchestration/metrics
tests remain part of the full suite. Interim full suites passed301 then304 methods.

Final local results on2026-11-24, Windows, existing bundled Python3.12.14 with
command-only PATH/UTF-8 and no installation:

- python -m compileall -q Codes tests: PASS.
- python -m unittest discover -s tests -v: **304 tests / 3.137s / OK**.
  All276 original test methods/files remain unchanged;28 new methods added.
- python Codes/experiment.py --help and python -m Codes.experiment --help: PASS.
- Python3.8 syntax parsing, lowercase inventory/import/command checks: PASS.
- All94 RTM IDs/original requirements/pages retained; only T3-04/S-02 evidence
  rows changed; other92 rows unchanged. Every named RTM test resolves: PASS.
- Protected business sources unchanged; config.py differs only in its docstring
  and its executable AST is unchanged. Original validation sections A-P and
  Phase6 audit prefix are unchanged; local Markdown paths/anchors resolve: PASS.
- Original PDF SHA256 remains
  D0D4A11F04DB0F58383AC24FF52AF58B3DC6B4262EDCCFADC7A4DB8B75D6C941;
  Phase0 audit SHA256 remains
  CE21B4481A6766D5188FB40737A83B4C55CA9A85F0958021E45C1C444A733747.
- Scoped secret-pattern check: no match. Codes/results, Report and Video contain
  only their existing .gitkeep placeholders; no experiment data was generated.
- Pre-commit HEAD/origin/main/remote main all equal3e5ce495; repository remains
  private. One scoped commit and non-force push are authorized; final SHA equality
  and clean working tree will be verified after push and reported in the handoff.

Temporary read-only scope checker and generated Python caches are removed before
staging. Full diff and git diff --check are checked before committing. Native
two-rate validation stays **UBUNTU VALIDATION PENDING**. **STOP** after Git sync;
no next phase, Report/Video/ZIP, full Task1-5 acceptance or five-run experiment.

## R. Phase 8 Ubuntu native validation - 2026-11-30

本次授权覆盖既有工作VM的原生兼容性验证、最小修正、文档/RTM及Git同步，
不覆盖Phase9。完整结果见[Phase8报告](phase8-ubuntu-native-validation.md)。
原始a5bd569归档37文件/23Python文件在Ubuntu逐字节SHA256全部一致。
重启共享自动挂载/双向传输通过，普通用户运行compileall及全部304项测试。
初始Ubuntu303通过/1失败，0.970s；根因是Python3.8 uuid标准库的uname探测
触发测试Popen守卫。再次定向复现后，仅预载标准库并增加守卫仍生效的断言；
原304项/原断言全部保留，无Skip。Ubuntu候选304/1.813s，Windows基线
304/3.868s、修正后304/3.953s均OK，compileall通过。新增测试方法0。

两次有限真实项目start_system启动成功：项目拓扑8Host/3Switch/10links、
实际Controller/OF1.3/table-miss/转发/Flow-Port统计/h7服务/TCP worker通过；
候选正常TCP6消息，TCP_INFO数据段delta6、总段delta12，MSS1448。
普通用户真实loopback232字节TCP_INFO解析及delta/服务清理通过。正常资源
清理与真实start后故障注入的原异常保留/清理均通过，无全局清理。工作VM
既有断开s1配置先取证后恢复。没有生产代码修改或安装/升级软件。

全部原始输出位于D:\VirtualBox\CSI201_CW2_EnvValidation\20261130\Phase8-20261130-2200，
最终提交归档/部署校验与快照信息在同目录单独记录。代码技术兼容性PASS，
课程完整功能、多档TCP速率、IDS、五轮性能、报告/视频/ZIP仍PENDING。

## S. Phase 9 native Task1-4 functional verification - 2026-11-30

Baseline b03165e, clean main/remote. Existing Ubuntu only, no installation/upgrade.
Full results and limits: [Phase9](phase9-functional-validation.md). Evidence root:
D:\Campus\CSI201_CW2_Evidence\Phase9\20261130-222723.

P9-01 first failed Task2 count3->10 under loss; two real-worker reproductions and
-c/-w comparison retained. Removed only ping -w; parent duration timeout remains.
New regression failed before/passed after; exact argv assertion updated, all304
original methods retained. Windows305/3.976s; Ubuntu UID1000 305/0.931s; both OK,
compileall PASS, no failures/errors/skips. All real core evidence uses candidate01.

Task1 first pingall56/56, Task2 eight policy probes/DROP hit/idle5 expiry PASS.
Task3 ICMP50/50, persistent TCP/nondefault5002, three real rate targets each3x10s,
CSV/project SVGs PASS. Average observed logical data rates9.474/23.454/44.575pps;
real deviations retained, no exact-target/physical-NIC claim. Last optional pcapture
tail incomplete; raw data retained. Real2000-rule multipart test yielded two MORE
plus final and complete2000 entries; isolated from coursework traffic graphs.
Task4 low windows0.4/1.0/0.6<5, high41/5=8.2>5, actual DROP counter1->4 with
concurrent h1 success, actual idle FlowRemoved/recovery PASS. Parameters unchanged.

Source manifest38 files and native transfer103 files SHA256 PASS; owned processes,
veth, namespace and test rules cleaned. No global cleanup; legacy s1 restored.
94 RTM rows preserved;50 core functional/evidence rows NATIVE VERIFIED. Report-only
T3-14/T4-16 and all Task5/performance/final-delivery conditions remain pending.
PASS WITH LIMITATIONS; no automatic Phase10. Final commit/snapshot metadata is
external to avoid self-reference; no large raw data or images committed to Git.
# Phase10 — native integration and five independent experiments — 2026-12-01

Authorized2026-11-30, execution resumed after manual user tty3 login/sudo2026-12-01.
Source9a8442338a91dfc37202b8ebe9c1f674d6b14600; production/test bytes unchanged.
External evidence: D:\Campus\CSI201_CW2_Evidence\Phase10\20261130-230705.
Full record: [Phase10 performance validation](phase10-performance-validation.md).

Original experiment.py functional mode COMPLETE once, evaluation
2c729f8f-2941-4d47-8d10-bf4dac61dba0. Real policies/MAC/OF1.3/CSV, low-no-alert,
high10newflows/s>5, scoped DROP,2 blocked h8 attempts,20 legal h1 messages during
active DROP, actual idle FlowRemoved and2 recovered h8 connections verified.
Original performance mode COMPLETE, five fresh runs, evaluation
40eb42e4-a6d2-43e0-94e3-c65b24d6e992. Distinct run/Ryu/server/host resources and
post-run clean bridges/veth/namespaces checked. Every RTT run5/5,0% loss.

Means: RTT3.70456ms, active peak106 entries, detection9425.723586ms, Barrier
confirmation2.894278ms. Sample SD(n-1):1.6166454614416854ms,0 entries,
22.54294711734194ms,0.5951825040498082ms. Independent raw ping/three-switch CSV/
same-event ns/XID/cookie/actual OVS checks and Decimal recalculation all PASS.
Six sets of project SVG charts and13 conventional PNG renders preserved externally.

Windows3.12.14 compileall PASS; baseline305/3.570s and final305/3.879s, all OK.
Ubuntu ordinary user3.8.10 compileall PASS,305/1.228s,0 failures/errors/skips.
Final-commit Ubuntu deployment/regression is additionally recorded in external
Regression_Tests/ubuntu-final.log and Environment/final-handoff.json.
Two pre-network deployment checks failed (cache ownership, four omitted test-read
Markdown files); both fixed in the external harness with original logs retained.
No network/performance run failed; no PILOT or substitute measurement was included.

OVS drift: current2.13.8 versus Phase9's2.13.5; dpkg records the change at07:32/07:57
before deployment11:18. Cause/actor unproven. No install/upgrade/downgrade command
was executed in this session; all six runs use2.13.8. Python/Mininet/Ryu retained.
All94 RTM rows preserved; T5-01..13 NATIVE VERIFIED; T5-14 data/summary verified
and T5-15 analysis prepared while final-report obligations remain pending.
Owned resources cleaned, original disconnected legacy s1 restored; old snapshots
preserved. Final Git/snapshot/shutdown metadata remains external to avoid commit
self-reference. PASS WITH LIMITATIONS; stop at Phase10, no automatic Phase11.
# Phase11 — final code audit and freeze — 2026-12-01

Entry main aefad28d1146628c20e832cdeb8b008725db7f50, remote equal and clean;
explicit Phase11 plus Report_Materials addendum authorized. Original11 PDF pages
and Fig1 reviewed,11 production/12 test modules audited; no production/test edits.
All23 working-tree Python hashes and all305 test methods retained. No new tests,
software install/upgrade/downgrade, parameter tuning or full repeated experiments.

Evidence: D:\Campus\CSI201_CW2_Evidence\Phase11\20261201-114118.
New independent raw audit: Phase9 native103/103, Phase10 original119/119 and
complete264-item evidence manifest all SHA256 match; JSON234/JSONL30/CSV67/SVG31/
PNG33 parse;20 project SVGs rebuilt from original CSV and matched. Known final
auxiliary pcap tail remains incomplete and is not re-diagnosed or rewritten.
Source/provenance manifests match; source labels/base_commit are distinguished
from the actually tested Phase9 candidate01 payload. All11 production files equal
candidate01 after only EOL normalization. Fraction/Decimal independently reproduces
all five four-metric scalars, means and sample SD; no project metric helper used.

Mean RTT3.70456ms/active peak106/detection9425.723586ms/Barrier2.894278ms;
sample SD1.61664546144/0/22.54294711734/.59518250405. Original units/boundaries
and first-probe/worker-start/window/grace limitations retained.
All94 RTM requirement/page/component cells preserved;64 named test refs resolve.
T3-14/T4-16/T5-14/T5-15 formal-report duties and human/final-submission duties remain open.

Current OVS2.13.8 retained; kernel5.15.0-139 differs from historical-46. No cause
guessed and no software changed here. Ubuntu entry305/0.844s, compileall PASS.
Real limited smoke854bbab7-945a-4263-b896-140389dd7907:3DPID/OF1.3, h7 server,
public CLI ICMP3/3, TCP1connection/20messages, connection-mode2/2; current-kernel
TCP_INFO MEASURED20data segments. Owned cleanup PASS, original disconnected s1 restored.
Windows final305/3.287s and compileall PASS, no failure/error/skip. Exact final-tree
Ubuntu regression and targeted new-guide CLI verification remain separately
recorded in Regression_Tests/*final*, Native_Smoke/final-guide-* and final-handoff.json.
Test-run-history.csv maps different historical durations to their exact log files.

Created final operation guide, eleven-file SHA manifest and final audit. Code
statistics: production3921physical/2830code/41comment-only/672docstring/378blank,
test4379physical/3337code/5comment-only/529docstring/508blank.194+465docstrings,
31+35classes,152+418functions; counting method documented, not logical SLOC.

Authorized report-materials package created at D:\Campus\CSI201_CW2_Report_Materials.
Genuine full copies/continuous text excerpts, source/line/API facts, task-separated
CSV/SVG/PNG, same-run security timeline, precision/rounded/LaTeX metric tables,
limits/provenance and final test sources; no formal report prose, generated-AI
visual evidence, Video, ZIP or Learning Mall upload. Final copy manifest/index
and Git/tree/tag/snapshot/power state are verified in external handoff metadata.
CODE FREEZE WITH LIMITATIONS; stop after Phase11 and materials package.

Phase11 first new-guide CLI check failed on Mininet host-token expansion and
py expression-only syntax. Docs/external harness corrected with quoted host
arguments and px for import/assignment; production/tests unchanged. Failure and
owned cleanup retained in Native_Smoke/Failed_Guide_Check_01; targeted rerun required.


## Phase12 — 2026-12-01 final compliance and English documentation

Baseline8b1b9ce17230e212d6055784ee1c0506b435843b. All23 Python files changed only
in true docstrings/comment tokens:659 docstrings and59 comments are reviewed
English; no remaining Chinese explanatory tokens. All23 Python3.8 semantic AST,
runtime-string sequences, nonstring code tokens and protected directives PASS.
All305 test methods/assertions preserved. Runtime Chinese constants194 unchanged.
Exact before/after hashes, APIs/lines and statistics: external Phase12 Source_Audit.

| Round | Environment | Outcome | Time | Original log under Phase12 Regression_Tests |
|---|---|---|---:|---|
| Current final | Windows Python3.12.14 |305/305 PASS, compileall PASS|2.989s|windows-final.log|
| Deployment attempt01 | Ubuntu Python3.8.10 |304 PASS /1ERROR: transfer omitted README and3 docs; no source defect|0.814s|ubuntu-attempt01-missing-docs.log|
| Current final after guarded document transfer | Ubuntu Python3.8.10 |305/305 PASS, compileall PASS|1.066s|ubuntu-final.log|

Historical Phase11 final Windows2.963s/Ubuntu1.133s and earlier Windows3.287s are
different rounds with their own preserved logs; they are not the Phase12 timings.

Codes-only real smoke21d1a114-123f-4b0e-8c75-14219d2cd888 PASS:8 distinct Linux
host namespaces,10 data links,3 connected Ryu/OF1.3 switches, actual OVS flow-table
packet counters and dynamic idle5, ICMP2/2, normalTCP20 messages/20 measured
TCP_INFO data segments, public controlled-connection CLI, manual server lifecycle.
Owned cleanup PASS; disconnected legacy s1 definition restored. First external
status probe failed on early OVS metadata observation; original attempt/cleanup
retained in Failed_Check_01_OVS_Status. Bounded real status wait then passed.
No production/test logic changes or repeated five-run performance experiments.

Current OVS2.13.8/kernel5.15.0-139; historical Phase9 OVS2.13.5/kernel-46 and
Phase10 OVS2.13.8/kernel-46 remain distinct. No software/security/SSH changes.
Original Phase9/10 SHA manifests PASS; fresh Fraction/Decimal four-metric raw
recomputation agrees and20 graphs reproduce. Pre-refresh materials362 hashes PASS.

Source statistics: production4198physical/2830code/41comment-only/949docstring/
378blank; tests4872physical/3339code/3comment-only/1022docstring/508blank.
Tokenizer corrects the old heuristic's two executable multiline-string lines,
explaining historical3337code/5comment-only without implying a logic change.
Classes31+35; functions152+418 (nested/methods included); tests305 unchanged.

94 original RTM requirement texts/page references retained; all individually
reviewed. Formal Report T3-14/T4-16/T5-14/T5-15 remain pending. New guide/manifest,
English audit and current Report Materials source lines/provenance are refreshed;
original raw experimental files and historical source copies remain unchanged.
Final commit/remote tree and blob integrity/tag/private/snapshot are externally
recorded in Phase12 Environment/final-handoff.json to avoid self-reference.
APPROVED WITH DOCUMENTED LIMITATIONS; stop after Phase12, no formal Report,
Video, final ZIP or Learning Mall upload.
