# Final submission code manifest — Phase12 reviewed source

The future Codes submission requires all eleven files below. This is a source inventory, not a final ZIP. Explanatory comments/docstrings are English; executable AST, runtime strings, CLI, schemas and validated parameters match Phase11 commit `8b1b9ce17230e212d6055784ee1c0506b435843b`. The final containing commit/tree/tag and native deployment are recorded externally in Phase12 `Environment/final-handoff.json` to avoid self-reference.

| File | Purpose | Core/support | Helper explanation required in Report | Working bytes | Working SHA256 | Canonical LF SHA256 |
|---|---|---|---|---:|---|---|
| Codes/__init__.py | Package imports without startup | Support | Yes | 338 | `d65da9dc98841d8de6718802fea88ad0995e8ce181d29c591ba0298567aead90` | `d65da9dc98841d8de6718802fea88ad0995e8ce181d29c591ba0298567aead90` |
| Codes/config.py | Immutable addresses, topology, policy and experiment settings | Support | Yes | 17696 | `a732d0fca2e1ced459ec3b76e03a3546ef14b2ee73b88465fcc6aa730956042a` | `3c339ff7c6576465785d23a5476492c56d3b8acf594e427d0d26a2df39973c30` |
| Codes/controller.py | Ryu OF1.3 learning, policy, statistics, IDS and mitigation | 2/4 core | No | 41432 | `90e921c7237b92c10f3a2bfb3504a7964ce15896b1639ab7c547b225def1b246` | `90e921c7237b92c10f3a2bfb3504a7964ce15896b1639ab7c547b225def1b246` |
| Codes/experiment.py | Owned resource orchestration, functional verification and five-run metrics | 5 core | No | 44835 | `9f01bf29d1e5966cbf88116e5d57a838c01bd4a4d444d3f1f08f110c21fa043c` | `9f01bf29d1e5966cbf88116e5d57a838c01bd4a4d444d3f1f08f110c21fa043c` |
| Codes/flow_tracker.py | Directional tuple generations and confirmed fixed-window rates | Support | Yes | 14647 | `884a1fc71bf6852757176e048c34c5b5f04a35aaa4e0c38a7c42c84f5f0bd31c` | `884a1fc71bf6852757176e048c34c5b5f04a35aaa4e0c38a7c42c84f5f0bd31c` |
| Codes/monitoring.py | Complete flow/port snapshots, CSV and SVG graphs | 3 core | No | 25942 | `296fb360e2acccefa16a3d18e39897f9d748ee88ac564bb5c23c766899f007e6` | `296fb360e2acccefa16a3d18e39897f9d748ee88ac564bb5c23c766899f007e6` |
| Codes/policy.py | Pure directional IPv4 access policy | Support | Yes | 2624 | `637af51e4423212affd51b1ab0dfa6a714be928e62be6ec9537d417787ff6325` | `637af51e4423212affd51b1ab0dfa6a714be928e62be6ec9537d417787ff6325` |
| Codes/runtime.py | Atomic run status, journals and control ACK | Support | Yes | 10544 | `cdbcb9801524bd0eb3109a51fffbfecead18f29021926fbb38a08b5b694320dc` | `cdbcb9801524bd0eb3109a51fffbfecead18f29021926fbb38a08b5b694320dc` |
| Codes/tcp_server.py | Namespace h7 TCP framing/service and process lifecycle | Support | Yes | 10281 | `08557cb31925f33b87df91129f7e518bd42e80a83a10b8f9d7beb97067e5eff5` | `08557cb31925f33b87df91129f7e518bd42e80a83a10b8f9d7beb97067e5eff5` |
| Codes/topology.py | Real Mininet construction, startup, CLI and cleanup | 1 core | No | 7896 | `4f9a09e87a022db557ae047b13b159b96e4ade1c6389fb9ce91df46413c5d954` | `4f9a09e87a022db557ae047b13b159b96e4ade1c6389fb9ce91df46413c5d954` |
| Codes/traffic_generator.py | ICMP, paced persistent TCP/TCP_INFO and controlled distinct connections | 3 core | No | 33189 | `6446c12b34feaee9b37156436cdab21ff604c5c757b572b428817ccc54a6e86c` | `6446c12b34feaee9b37156436cdab21ff604c5c757b572b428817ccc54a6e86c` |

Total: 11 production files, 209424 working-tree bytes. All six support modules, including __init__.py, are required by the current implementation and must be described in the formal Report (PDF p.6).

## Runtime and standalone scope

Python 3.8.10 in CSI201_CW2_Ubuntu; course Mininet 2.3.0.dev6, Ryu 4.34, OVS 2.13.8, OpenFlow1.3, Linux network namespaces/TCP_INFO and existing ping. Other Python imports are the standard library or these eleven modules. No vendored third-party code or new package is required. Real network operations require sudo entered directly in the VM. Shared Folder is transport; run from the guest filesystem.

The isolated native Codes-only smoke uses these eleven files without tests/, docs/, Windows paths or uncommitted developer scripts. Its external wrapper orchestrates checks but is not an application dependency. The full repository also retains twelve development test modules containing all 305 test methods.

## Bytes, history and case

Working-tree and Git blob hashes can differ because of CRLF/LF conversion. The table explicitly distinguishes working bytes and canonical LF bytes. External reviewed-code-manifest.json also records semantic hashes and qualified API locations. Remote audit compares every canonical Git blob and mode/path, plus SHA256, against a fresh independent fetch; it does not infer equality from push success. The final native transport manifest checks its actual archive bytes.

Phase9/10 experiment records retain their historical source/environment identities. Their production logic matches this reviewed version after removal of true docstrings; historical raw files and Phase11 source copies are preserved. Do not compare their old raw source SHA to the newly translated text as though corruption occurred.

The only execution entry is lowercase experiment.py. PDF p.5 uses experiment.py and p.6 lists Experiment.py. The user chose lowercase; teacher confirmation is not claimed. Do not create a case-only duplicate.

## Exclusions and pending submission

Development tests/docs, AGENTS.md, Git metadata, caches, Codes/results, evidence tools/logs, VM disks and OVA are outside the future runtime Codes inventory. Do not delete the development or evidence originals.

Formal Report_Coursework_II.pdf, 10-minute team Video, final exactly-Codes/Report/Video ZIP, member understanding/AI acknowledgment and Learning Mall submission remain pending. T3-14/T4-16/T5-14/T5-15 remain report obligations. This inventory does not mark them complete.
