# Final submission code manifest

本阶段只冻结 Codes；不生成最终 ZIP。PDF p.6允许必要辅助Python模块，但这些辅助模块仍必须在正式Report说明。

源码与测试保持 Phase10 entry `aefad28d1146628c20e832cdeb8b008725db7f50` 的字节；其生产逻辑等同 Phase9实测candidate01。最终文档提交SHA由外部 Environment/final-handoff.json提供。

## 11个必要Python文件

表中 SHA256 为当前 Windows 冻结工作树的实际文件字节；每项均需要进入未来 Codes。

| 文件 | Task | 用途 | 课程五个核心之一 | 辅助文件须Report说明 | 字节 | SHA256 | 验证 |
|---|---|---|---|---|---:|---|---|
| Codes/__init__.py | S-02/03 | 包标识，支持模块导入，无启动副作用 | NO | YES | 300 | `6988cc2f3ae7805e0e2246977ffdeab5af0cc398fada17e5025585fc52d8186c` | NATIVE VERIFIED / Python3.8 regression |
| Codes/config.py | 1–5 | 集中不可变拓扑、地址、策略和实验参数 | NO | YES | 17276 | `4c9c6006eae8655de1a320e58644076dbc27341c649108a9e608ee49c126c497` | NATIVE VERIFIED / Python3.8 regression |
| Codes/controller.py | 2/3/4/5 | Ryu L2/L3、统计handler、IDS与缓解 | YES | NO | 40484 | `ca67b892981d35b5d6e8596518b8ef10a00bbc21e9da273d03f32355925c2d91` | NATIVE VERIFIED / Python3.8 regression |
| Codes/experiment.py | 5 | 资源编排、完整功能与五轮指标 | YES | NO | 43729 | `3e31aba39d801dbf905c4607396c19596b2eba8e9f328654adccca1e4027e559` | NATIVE VERIFIED / Python3.8 regression |
| Codes/flow_tracker.py | 4 | 五元组generation、统计确认和窗口率 | NO | YES | 13988 | `473ee65a1e2fddcd9926e97ff9727a5a6fe34228556480aebe44fc8aa3012809` | NATIVE VERIFIED / Python3.8 regression |
| Codes/monitoring.py | 3/5 | 完整统计关联、CSV与SVG | YES | NO | 25487 | `ae5cbccbd6c219a211d85e2a4109237596e937bb4a8878ce55b0fccf1a48952a` | NATIVE VERIFIED / Python3.8 regression |
| Codes/policy.py | 2 | 纯IPv4身份策略 | NO | YES | 2726 | `8205a1e43f947d1f893c386ad419d16905ceca1c4f5f9091815aa2b1d3889760` | NATIVE VERIFIED / Python3.8 regression |
| Codes/runtime.py | 5 | 原子状态、事件与控制ACK | NO | YES | 10002 | `a5fe3cd45146f0be615bf92729ce742d5071e176a27757e99ec2c57afc5fe581` | NATIVE VERIFIED / Python3.8 regression |
| Codes/tcp_server.py | 3/5 | h7分帧TCP服务与退出 | NO | YES | 9877 | `c04baabb5690c0ee980759677b8988a7436fadb9e5aa8892a11c38960bc1bacb` | NATIVE VERIFIED / Python3.8 regression |
| Codes/topology.py | 1/5 | Mininet build/start/CLI/stop | YES | NO | 8009 | `b1ccfe32f574cb354235e20196eb96e2b03f36ec2a2c1cade15764d01ae16d65` | NATIVE VERIFIED / Python3.8 regression |
| Codes/traffic_generator.py | 3/4/5 | ICMP、TCP/TCP_INFO、逐连接流量与进程管理 | YES | NO | 32106 | `ee198c4b64838df92840b6b79c7ed4ca3997ebd86172417622ff18e3aa943bf2` | NATIVE VERIFIED / Python3.8 regression |

合计11个Python文件，Windows工作树 203984 bytes。未来Codes不需要tests/docs或第三方vendored代码。

## EOL与来源核对

Git配置会使 git archive 与工作树的部分行尾不同。机器清单 Source_Audit/final-code-manifest.json 同时列实际工作树SHA、canonical LF SHA和已验证native archive SHA；三者不混称逐字节相同。
Phase9 candidate与当前11生产文件在只做CRLF→LF规范化后完全相同；Phase10与Phase11归档的所有23个Python文件字节相同。最终native部署逐文件核对实际archive SHA，并另保留manifest。

## 唯一入口和开发文件

只保留小写 experiment.py。PDF p.5与p.6的experiment.py/Experiment.py不一致；用户已确定小写，不声称有教师确认，不创建重复入口。
开发文件 tests/、docs/、AGENTS.md、.git/、缓存、Codes/results/、证据工具/日志、VM/OVA/磁盘均不属于未来正式Codes运行清单；保留开发仓库，不删除。
最终ZIP将来必须恰含Codes/Report/Video；Report、Video和成员解释义务仍未完成。本清单不是完整提交已就绪的声明。
