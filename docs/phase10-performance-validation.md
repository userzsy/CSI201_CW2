# Phase 10 — Native integrated and five-run performance validation

## 1. Verdict and provenance

**PASS WITH LIMITATIONS.** Task5 experimental work is complete: one complete native
functional workflow and five valid independent performance runs. No production or
test file was changed; all305 baseline test methods/assertions remain. No Phase11,
final Coursework Report, Video or ZIP was created.

Source commit: `9a8442338a91dfc37202b8ebe9c1f674d6b14600` (main). Native deployment:
`/home/can201/CSI201_CW2_Phase10_9a84423_230705`. Source exported with git archive;
25 source/test files plus4 required documentation files matched SHA256 on Ubuntu.
Raw source archives, manifests and final handoff metadata are external to Git.

Evidence: `D:\Campus\CSI201_CW2_Evidence\Phase10\20261130-230705`. Evidence directory was allocated2026-11-30; actual native runs
were2026-12-01, after manual user login/sudo. Functional evaluation:
`2c729f8f-2941-4d47-8d10-bf4dac61dba0`; performance evaluation:
`40eb42e4-a6d2-43e0-94e3-c65b24d6e992`. Original requirement: PDF p.5 Task5/Table3.

## 2. Environment and frozen configuration

Working VM `CSI201_CW2_Ubuntu`,2 CPUs,4096MiB, Ubuntu20.04.4, Python3.8.10,
Mininet2.3.0.dev6 under `/usr/local/lib/python3.8/dist-packages`, Ryu4.34,
kernel5.15.0-46-generic, real OpenFlow1.3 on all three DPIDs. Guest Additions
shared folder `/mnt/cw2-phase10` supplies scripts/transfer; source and runtime
results run on native guest storage, not the shared filesystem. Commands enter the
observed tty3 through VBoxManage; passwords are entered only by the user.

**Environment drift:** OVS client/daemon/database report2.13.8, whereas Phase9
recorded2.13.5. Read-only dpkg history records upgrades to2.13.8-0ubuntu1.4 at
07:32/07:57 on2026-12-01, before this deployment (11:18). The actor/cause is not
established. This session issued no installation/upgrade/downgrade command.
Before/after run versions agree; all six native workflows use2.13.8. Results do
not assert a fresh2.13.5 run or silently mix environments within the five-run group.

Course topology/IP/MAC/policy unchanged. Controller127.0.0.1:6633; h7 TCP5001;
payload128 bytes; normal TCP target10 logical data segments/s; ICMP10 probes/s;
h8 low1 connection/s for10s, high10 connections/s with20s upper bound (stopped
after confirmed mitigation); IDS fixed window5s, threshold5 new flows/s; statistics
poll2s, reply timeout1s, confirmation grace3s; dynamic idle5s, mitigation hard15s,
DROP priority200. RTT h1→h7 requests5 samples,5s maximum duration. Real ping
sampling ends after count5 (about0.42s), not a claim of continuous5s sampling.
All five manifests have identical settings; VM resources are unchanged.

Actual commands from native CLI help:

```bash
sudo python3 Codes/experiment.py --mode functional --runs 5 --results-dir "$PWD/Codes/results/phase10_functional"
sudo python3 Codes/experiment.py --mode performance --runs 5 --results-dir "$PWD/Codes/results/phase10_performance"
```

The functional mode performs one workflow; --runs5 is relevant only to performance.
Results directories are fresh and must remain under Codes/results. External
observer only reads files every0.1s, observes readiness/cleanup and queries OVS
once per Barrier; it never replaces modules or alters measurements/settings.

## 3. Complete integrated workflow

Functional run `8c9a0048-ee95-4c85-acc8-24789c91267a` completed on the first real attempt. Ryu,
s1–s3, h1–h8, MAC learning, real flow/port CSV and ICMP/normal TCP passed. Probes
allow h1/h3→h7, deny h6→h7, allow h6→h1; policy-enabled pingall is not required.
Low-rate h8 had no alert; high-rate IDS measured10 new flows/s >5, associated
ALERT/Barrier and actual scoped priority200 TCP DROP were captured. Two real h8
connect attempts timed out with zero connections. During active DROP, h1 returned
20 successful messages, with its monotonic TCP measurement entirely between
Barrier and actual idle FlowRemoved. Afterwards h8 made2 successful connections.
Normal TCP_INFO independently verifies20 data segments/1.981949543s; it is not a
physical-NIC PPS measurement. Cleanup errors are empty; no owned resource remains.
See Summary/functional-independent-audit.json and original functional CSV/events.

## 4. Five independent measurements

| Run | Average RTT (ms) | Active OF entries (peak) | Detection (ms) | Mitigation confirmation (ms) |
|---|---:|---:|---:|---:|
| 1 | 2.420600 | 106.000000 | 9399.719120 | 3.309931 |
| 2 | 5.924400 | 106.000000 | 9453.843311 | 3.120253 |
| 3 | 2.942000 | 106.000000 | 9414.726037 | 2.219143 |
| 4 | 4.898800 | 106.000000 | 9444.401884 | 3.517978 |
| 5 | 2.337000 | 106.000000 | 9415.927578 | 2.304085 |
| Mean | 3.704560 | 106.000000 | 9425.723586 | 2.894278 |
| Sample SD (n-1) | 1.616645 | 0.000000 | 22.542947 | 0.595183 |

Every run has a distinct UUID, result directory, Ryu PID, h7 server PID, eight
host-shell PIDs and eight separate Linux network namespaces. Each starts with new
controller/MAC/IDS/monitor state and baselines, waits for three live DPIDs/complete
monitoring, and cleans before the next run. External post-result observations
confirm no bridges, host veth, host namespaces, server or worker; the prior Ryu PID
is absent. Detailed PIDs/namespaces/cookies/XIDs are in the independent audit.

Each RTT run transmitted5/received5,0 failures and0% loss. Samples, raw stdout,
reported ping duration and worker wall duration are retained. Average is computed
from printed per-probe time= values, not the separately rounded ping summary avg.
Each performance run has7 complete network snapshots; startup/shutdown incomplete
intervals stay gaps. Peak106 = actual switch-local entries (2+2+102 at peak), not
106 distinct end-to-end five-tuples. Means of active snapshots are retained
(run2:66.714286; others68.142857) without changing the required peak definition.

Detection = (ALERT ns − runner high dispatch ns)/1e6 on the same Linux monotonic
clock. Dispatch includes worker startup; no unmeasured latency is subtracted.
Mitigation = (same-event Barrier Reply ns − detection ns)/1e6; matching run/event,
cookie, ingress DPID3, FlowMod XID and Barrier XID have been checked, with no
associated error. External ovs-ofctl confirms TCP10.0.3.99→10.0.3.40/actions=drop.
This is rule-installation confirmation latency, not time to the first dropped packet.

## 5. Independent recalculation and analysis

Summary/independent_recalculation.py imports no project metric helpers. It verifies
SHA256, raw ping samples, all three flow CSV counts excluding table-miss using
priority/match rather than the limited rule_role classifier, complete roster,
same-event integer-ns subtraction, actual OVS DROP and distinct resources. Decimal
arithmetic recomputes every scalar, mean and sample SD (denominator n−1=4).
All values match run_result.json, performance_runs.csv and performance_summary.csv
within floating representation tolerance (1e-10 absolute or1e-12 relative).

RTT means range2.337–5.9244ms. First probes11.0–28.6ms dominate; later samples
are0.045–0.864ms. New-state ARP/MAC learning and controller forwarding setup are
plausible contributors; these costs were not separately isolated. VM scheduling
may contribute but CPU load/scheduling delays were not measured, so it is not a
proven cause. No first probe is discarded. Active peaks are identical under the
same traffic pattern; full time series show their increase during h8 connections.

Detection9.400–9.454s includes fixed-window phase,5s window and roughly3s
confirmation grace. In run1, qualifying window starts1.382377s after dispatch,
lasts5s, and ALERT follows window end by3.017343s: this accounts for9.399719s.
Polling2s plus1s reply timeout inform the3s confirmation boundary. The five stage
records are retained. Detection is not assumed bounded by window5s alone.
Barrier confirmation2.219–3.518ms varies less than1.3ms; no isolated causal trace
of scheduling/controller/OVS contribution is claimed. Low1/s remains quiet and
high10/s triggers all five times, confirming threshold effectiveness for this
controlled workload; functional evidence proves legitimate access during DROP.

## 6. Failures, regression and scope

No functional or quantitative run failed, and no quantitative PILOT was mixed in.
Two deployment-harness checks failed before native experiments: root-owned Python
cache permissions, then four omitted Markdown files required by a test. Cache
ownership was corrected and same-commit documents added. Failed logs are retained;
production/test logic and IDS parameters were not changed.

Windows Python3.12.14: compileall PASS,305 tests/3.570s/OK. Ubuntu ordinary user
Python3.8.10: compileall PASS,305 tests/1.228s/OK, no failure/error/skip.
Final deployment regression and SHA metadata are in Regression_Tests and
Environment/final-handoff.json. No new production defect justified a code change.

All94 RTM IDs/requirements/pages retained; T5-01..13 now NATIVE VERIFIED.
T5-14 genuine table/averages/SD verified, final Coursework Report table still
pending; T5-15 analysis evidence prepared, final report discussion still pending.
T3-14/T4-16, Report, Video, team explanation, AI acknowledgment and ZIP remain open.
Previously accepted Phase9 rate/capture/rule_role limitations are preserved without
rediagnosis or modification. The OVS version drift above is an additional boundary.

## 7. Evidence, cleanup and handoff

External Evidence_Index.md lists originals, commands, manifests, all runtime
events/logs, flow/port/security/interval CSVs, RTT, traffic JSON and charts.
Every original-results file matches native transfer SHA256. Project monitoring.py
generated active_flows.svg/traffic_volume.svg for all six runs; conventional
SVG→PNG renders and the four-panel comparison derive only from verified real data.
No generated-AI visual evidence is used. Large raw data/charts stay outside Git.

Owned processes/networks were removed, port6633 freed; the pre-existing disconnected
legacy s1 definition alone was restored. No global mn -c/pkill, new SSH or sudoers
change. Existing snapshots preserved. Final normal shutdown, additional
CSI201_CW2_Phase10_Validated snapshot UUID, Git HEAD/origin/remote equality and
clean-worktree status are recorded in external Environment/final-handoff.json.
Stop at Phase10; Phase11 requires separate user authorization.
