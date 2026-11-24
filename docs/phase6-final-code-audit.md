# Phase 6 - Final local code audit and freeze

审计日期：2026-11-23，Asia/Shanghai。项目：NetGuardian，CSI201 Coursework II。
仓库：[userzsy/CSI201_CW2](https://github.com/userzsy/CSI201_CW2)，开发根目录
`D:\Campus\CSI201_CW2`。权威来源：[原始11页课程说明](reference/Coursework_II.pdf)。

## 1. Executive summary

结论：**完成最终本地审计，允许有条件冻结本地代码；不等于课程实验或提交完成。**
Phase 1-5 的开发提交均已存在并推送。进入本阶段时 main、origin/main、远端 main
一致，HEAD 为763a0992c6ca78fb7f52f855a50a6e2a15e647f9，工作区干净。
基线266项测试通过，耗时2.267s。未覆盖、丢弃或归因任何用户未提交改动。

重新读取全部11页原文，使用现有Poppler渲染并检查p.2 Fig.1；复核全部11个生产
Python文件和11个测试文件的源码/AST、断言、API边界，以及全部94条RTM。审计
依据实际实现和测试断言，不从旧文档的IMPLEMENTED状态反推正确性。源码PDF和
历史Phase0审计保持字节一致；历史验证日志A-O保留，新增记录位于P。

修正已复现的计时、资源清理和阻断证据误判；补全中文API说明和测试RTM关系。
新增10项回归测试，并强化一项旧ACK测试。没有新增业务特性、第三方依赖、真实
网络实验、报告、视频、最终ZIP或伪造证据。最终测试/静态检查记录见第9节及
[本地验证日志P](local-validation-log.md#p-phase-6-final-local-audit)。

| 必须保留的开发状态 | 本次结论 |
|---|---|
| LOCAL CODE IMPLEMENTATION | COMPLETED, SUBJECT TO AUDIT RESULTS. |
| UBUNTU NETWORK VALIDATION | PENDING. |
| REAL PERFORMANCE EVALUATION | PENDING. |
| FINAL REPORT AND VIDEO | PENDING. |

上述代码状态保留第10节的部分需求/原生验证限制，不能解释为94项全部满足。

## 2. Final development directory structure

```text
CSI201_CW2/
|-- AGENTS.md
|-- README.md
|-- .gitignore
|-- Codes/
|   |-- __init__.py
|   |-- config.py
|   |-- topology.py
|   |-- policy.py
|   |-- controller.py
|   |-- traffic_generator.py
|   |-- tcp_server.py
|   |-- monitoring.py
|   |-- flow_tracker.py
|   |-- runtime.py
|   |-- experiment.py
|   `-- results/.gitkeep
|-- tests/                 11个unittest模块及.gitkeep
|-- docs/
|   |-- reference/Coursework_II.pdf
|   |-- phase0-audit-report.md
|   |-- phase6-final-code-audit.md
|   |-- architecture.md
|   |-- implementation-plan.md
|   |-- interface-contracts.md
|   `-- local-validation-log.md
|-- Report/.gitkeep
`-- Video/.gitkeep
```

这是开发仓库结构，不是最终ZIP结构。已删除本次临时源PDF渲染、两个审计辅助
脚本和22个生成的.pyc文件，移除空缓存目录；未递归删除其他内容。不把测试夹具、
缓存、.git或开发文档加入提交ZIP。

## 3. Five required coursework modules

| 模块 | 已检查的实际实现 | 主要本地证据 |
|---|---|---|
| topology.py | 延迟Mininet导入，集中配置，独立build/start/stop，部分失败保留原异常 | test_config / test_topology_config |
| controller.py | 真实RyuApp/OF1.3，DPID学习，策略优先于转发，单统计协程，IDS/DROP/Barrier/FlowRemoved | test_controller / test_ids_controller / test_monitoring |
| traffic_generator.py | ICMP、持久TCP、不同源端口逐连接TCP，参数校验和有界worker生命周期 | test_traffic_generator / AsyncTrafficTests |
| monitoring.py | DPID/kind/XID分片、必需roster、counter/delta/CSV和两张离线SVG | test_monitoring / test_performance_metrics |
| experiment.py | 机器状态/实际监听/DPID/监控就绪、功能一次、五轮独立重启、四指标和缺值处理 | test_experiment_orchestration / test_performance_metrics |

逐项核对Table1的8组IP/MAC及/16，Fig.1的c0端点、s1-s2-s3和8条主机接入链路。
无额外s1-s3链路、/24、路由器或VLAN。DPID和端口是已记录的工程选择，不冒称原文值。
Table2的h1-h5允许、h6-h7拒绝和h6非保护目标允许有独立策略/消息断言。
动态规则idle5，table-miss持久；mitigation priority200 > policy100 > forwarding10 > miss0。

## 4. Auxiliary files and purpose

| 附加Python文件 | 必要职责 / 依赖 |
|---|---|
| config.py | 唯一网络/身份/参数来源，冻结dataclass与纯校验；标准库 |
| policy.py | IPv4到身份的纯ALLOW/DENY决策；config |
| flow_tracker.py | 方向五元组、SYN候选/统计确认、generation去重、固定窗口；config |
| tcp_server.py | h7换行分帧并发TCP服务，真实READY，拥有的进程/线程/socket清理；config/traffic helpers |
| runtime.py | run manifest、原子状态/control ACK、分生产者JSONL、CSV和PID listener解析；config |
| __init__.py | 包标识和导入边界说明，不执行实验 |

原文p.6允许必要附加文件，但要求在最终课程报告中清楚说明。这里的开发说明不替代
尚未创建的报告Implementation章节（S-03仍待完成）。

## 5. Code comment audit

全部22个Python文件均审查模块、类、函数docstring及复杂分支注释。没有用本报告
代替源码说明。修正__init__的Phase0英文骨架描述，以及controller/topology中失效
的“无IDS”“Task5未实现”“handler完全不写盘”等表述。明确CSV由poll writer写，
runtime JSONL/status在已有回调同步写入，不能声称完全nonblocking。

补充重要公开API的参数单位、返回对象、异常和副作用，覆盖候选确认/去重、完整
roster、byte delta、源端口预算、runner ns起点、Barrier终点、资源归属和失败传播。
11个测试模块均标明RTM范围及mock/temp的证据边界；每项测试已有中文验证意图。
学生仍须逐人理解并解释实际实现，本次注释审查不能认证个人掌握程度（S-04/21）。

## 6. Architecture and defect audit

| ID | 发现与最小修复 | 回归证据 / 状态 |
|---|---|---|
| F6-01 | clock在while条件与sleep参数间跨过due会产生负等待；仅将等待量下限设为0 | TrafficTests.test_pacing_clock_crossing_due_never_requests_negative_sleep；FIXED |
| F6-02 | READY reader启动失败可能遗留已popen服务；异常清理可能覆盖原READY/accept线程错误或漏关stdout | ServerTests的ready_thread_start_failure / readiness_error_survives_secondary_process_cleanup_failure / stop_closes_stdout / accept_thread_error_survives_listener_cleanup_failure四项；FIXED |
| F6-03 | TrafficJob首次清理失败后，重复wait可能返回已解码成功结果；现在缓存清理异常 | AsyncTrafficTests.test_wait_keeps_cleanup_failure_on_repeated_calls；FIXED |
| F6-04 | attempts>0且connected=0也可能只是本地bind失败；增加connect_attempted并拒绝该假阻断证据 | TrafficTests.test_bind_failure_does_not_claim_a_connection_was_attempted与WorkflowTests.test_local_bind_error_cannot_pass_as_observed_h8_blocking；FIXED |
| F6-05 | 旧monitor ACK测试直接走已STOPPED快捷返回，未验证命令关联；改为RUNNING→wrong ACK→correct ACK，并补错误ACK超时 | OrchestrationTests的monitor_stop_waits_correct_control_ack / monitor_stop_rejects_wrong_command_ack_until_timeout；FIXED TEST GAP |
| F6-06 | 部分注释/文档仍描述早期阶段且公开API说明不足 | 源码docstring、11个测试模块RTM说明及静态/人工复核；FIXED |

F6-02同类清理复核还覆盖ping worker：停止失败仍关闭stdout/stderr，有原读取/解析
异常时保留它，无原异常时报告清理失败。TrafficTests.
test_icmp_cleanup_error_keeps_primary_and_closes_output_streams先复现管道未关闭，再通过。

F6-01..04有先失败后通过的回归结果；F6-05修复测试覆盖缺口。不通过删除或跳过旧测试获得通过。未为风格重写
稳定代码。业务修复集中于traffic_generator、tcp_server、experiment的上述路径；
其他生产模块的改动是解释性注释，不改变转发、策略、五元组或统计算法。

导入关系无环；config为根，policy/tracker/monitoring/runtime不反向导入controller，
experiment拥有Mininet/子进程和每轮目录。无重复IDS计数器、拓扑或第二统计scheduler。
22文件的symbol-table静态检查未发现未定义global引用；这不替代原生依赖执行。
文件写入不保证跨CSV/JSON事务或断电持久性；并发评价导出需保持单writer约定。

## 7. Interface and network audit

源码API、配置、CSV常量与[接口文档](interface-contracts.md)逐项对照。生产代码无
测试用Ryu/Mininet回退；Windows的controller测试只注入API和已解析报头，不验证codec。
DPID/端口来源一致；buffer_id=0不丢失，不重复Packet_Out。ARP/ICMP规则不形成TCP
五元组通配旁路。入口候选与当前安装cookie统计确认各司其职，下游/重传/重复统计不计新流。

确认窗口归属使用first-seen SYN而非回复时间；固定W分母与确认grace分离，严格rate>threshold。
mitigation只匹配h8->h7 IPv4/TCP；idle5/hard15的最早实际FlowRemoved恢复，不重装延长。
Barrier与发送时刻分开，错误/断连/过时cookie有独立处理；ABSENT不冒充真实超时移除。

Task5保留Phase5明确选择：检测=(ALERT_ns-runner_launch_ns)/1e6；响应=
(Barrier_reply_ns-detection_ns)/1e6。相同OS/boot/time namespace，整数相减后换算ms；
UTC只供阅读。runner起点包括派发开销，不是实测第一SYN；Barrier不是失败包时间戳。
RTT为正常h1-h7成功精确样本均值；活跃表项为完整s1+s2+s3非table-miss总量峰值，
另保留均值/全时序。缺失/失败轮不填0、不省略，仅五个独立完整run可给正式均值。

API外部核对使用主来源：[Ryu OF1.3消息/API](https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html)
的FlowMod/统计/Barrier/FlowRemoved字段、[Ryu hub源码](https://raw.githubusercontent.com/faucetsdn/ryu/master/ryu/lib/hub.py)
的协作任务接口，以及[Mininet Node源码](https://raw.githubusercontent.com/mininet/mininet/master/mininet/node.py)
的Host.popen命名空间/argv/kwargs约定。它们支持接口审查，不证明课程VM安装版本已运行兼容。

## 8. All94 RTM coverage results

[主RTM](implementation-plan.md#requirements-traceability-matrix)保留所有94个ID、原文
要求和页码，增加逐行实际测试或人工待验证证据栏；测试名字经AST检查确实存在。
无适用代码测试的报告/视频/成员理解/提交要求明确写N/A和待人工证据，未虚构测试。

| 分组 | 行数 | IMPLEMENTED代码/文档映射 | PLANNED证据/交付物 |
|---|---:|---:|---:|
| Task1 | 9 | 4 | 5 |
| Task2 | 13 | 10 | 3 |
| Task3 | 14 | 12 | 2 |
| Task4 | 16 | 13 | 3 |
| Task5 | 15 | 14 | 1 |
| Submission/integrity/rubric | 27 | 1 | 26 |
| Total | 94 | 54 | 40 |

54是实现映射数，**不是54条已完成课程验证**；其中S-27只是rubric文档覆盖。
T3-04明确标为PARTIAL rate contract：ICMP请求pps和TCP消息节奏有代码/测试，正常TCP
wire packet rate不受send调用精确保证，历史F-07保持开放。S-02的本地Python/文件
清单部分满足，但大小写冲突及Ubuntu执行待确认；S-03的开发描述已存在，最终报告缺失。

缺失的实际任务证据/讨论：T1-05..09、T2-11..13、T3-13/14、T4-13/14/16、T5-15。
已有功能/性能编排代码不构成T5-08真实演示或T5-09真实五轮完成。S-01..26的最终
提交、报告、视频、原生执行和团队确认条件仍未关闭。没有删除困难需求，没有原生
Ubuntu/OpenFlow/IDS/性能项标为VERIFIED。

## 9. Local validation results

环境：Windows，已有bundled Python3.12.14。仅对子命令设置PATH/UTF-8输出。
完整检查按以下层次分开记录；最终新鲜执行结果：

| 检查 | 最终本地结果 |
|---|---|
| python --version | Python3.12.14 |
| python -m compileall -q Codes tests | PASS，exit0 |
| python -m unittest discover -s tests -v | 276 passed，0 failures/errors/skips，2.243s |
| 直接/包模式experiment --help | 两种入口均exit0，无资源启动 |
| package/direct纯模块导入及配置校验 | PASS；阻断Ryu/Mininet导入、socket与Popen仍可导入 |
| AST/符号/依赖/注释 | 22文件Python3.8语法通过（仅语法）；592个类/函数中文docstring，函数命名参数/返回已标注；0未定义global，0循环 |
| RTM/接口/链接 | 94行8列、原文要求/页码保留，74个测试引用存在；CSV常量与文档一致；30个本地Markdown路径/锚点含大小写通过 |
| 保护范围 | PDF/Phase0审计/policy/.gitignore字节一致，日志A-O不变；其余业务AST只在3生产文件/3回归测试文件变化 |
| 常见凭据/私钥模式扫描 | 已检查跟踪文本与新增审计，无命中；不是全系统秘密或最终团队合规认证 |
| git diff --check | PASS；只有既有LF->CRLF转换提示 |

| 测试模块 | 最终方法数 |
|---|---:|
| test_config | 25 |
| test_topology_config | 28 |
| test_policy | 13 |
| test_controller | 27 |
| test_traffic_generator | 18 |
| test_tcp_server | 16 |
| test_monitoring | 32 |
| test_flow_tracker | 24 |
| test_ids_controller | 31 |
| test_performance_metrics | 14 |
| test_experiment_orchestration | 48 |
| Total | 276 |

| 层次 | 检查内容 | 证据范围 |
|---|---|---|
| A - Local syntax | compileall，全部22文件Python3.8 AST语法检查 | 语法，不是Python3.8或Ubuntu运行证明 |
| B - Local unit | 配置/策略/跟踪器/计时/CSV/图表/资源回归 | 假socket/clock及temp fixtures，无实验数据 |
| C - Mock integration | 实际handler配Ryu API替身；启动/清理/ACK/功能/五轮配mock | 不替代实际协议、namespace、转发或丢包证明 |
| D - Ubuntu | 模块提供VM版本/导入/进程/namespace/清理 | PENDING |
| E - OpenFlow | 实际OF1.3消息、表项/动作/idle/Barrier/FlowRemoved | PENDING |
| F - IDS | 真实低/高速、确认覆盖、合法连续性、超时恢复 | PENDING |
| G - Performance | 一次演示、五独立运行、四指标/均值/讨论 | PENDING |

本阶段曾因PowerShell默认GBK无法输出PDF中的项目符号而提取失败；改为当前进程
UTF-8后完整读到11页，不修改系统设置。新增回归先复现5项失败，另两项证明本地
bind错误误判；另复现并修正accept线程启动错误被listener关闭错误覆盖，随后修复。
所有真实结果目录依然只有.gitkeep。

## 10. Known limitations and unresolved conditions

- 未认证课程Ubuntu、安装版本或原生执行。测试API替身不实现真实Ryu编解码/事件循环/OVS。
- 历史F-07仍开放：TCP requested messages/s与wire packet pps不同，T3-04部分满足；须在
  提供VM中测量并据允许工具决定是否调整，不能宣称消息节奏已精确控制所有TCP包。
- SYN未得到完整入口统计确认不计数；短流/迟到/丢失回复会影响覆盖。旧match活动时同
  tuple重用不可可靠观测；生成器保留不同源端口，须实测TIME_WAIT/有效率及阈值。
- 监控active计数是周期快照的已观测峰值，不是连续时间全局峰值；完整性要求可能产生缺口。
- flow CSV保留cookie/priority/match/idle，但不保留完整actions/hard timeout；真实DROP动作和
  超时证据仍要实际ovs-ofctl dump-flows及流量验证，不能只凭Barrier/CSV断言原生正确。
- runtime文件单生产者/单writer，不承诺跨文件事务、任意并发评价或掉电恢复；同步I/O成本待测。
- 学生逐人理解、实际贡献、AI工具引用、跨团队分享限制与最终证据来源仍需团队确认。
- 课程报告、视频、真实性能数据、最终ZIP尚不存在；命名冲突保持开放。

修复后未遗留已复现但未修的本地崩溃/假通过路径；这句话不取消以上缺口或证明真实网络正确。

## 11. Pending Ubuntu validation checklist

- [ ] 仅在后续明确授权后，盘点提供VM的Python、Mininet、Ryu、OVS、ping及既有包版本，不擅自安装。
- [ ] Task1用允许的实验室learning switch保存nodes/net/dump、pingall、三个连接、OF1.3和转发表。
- [ ] 换团队controller，验证代表性授权主机、h6-h7拒绝、h6非保护连通、学习日志与实际DROP/转发表。
- [ ] 验证idle5动态规则、持久table-miss、TCP精确五元组和buffer行为，确认无宽规则绕过。
- [ ] 运行ICMP、正常TCP和h8逐连接高速；保存实际尝试/进入connect/成功连接/响应/错误和wire速率。
- [ ] 验证所有交换机的flow/port multipart/截止/断连/CSV，按真实数据生成两张正确标注SVG。
- [ ] 校准W/threshold及确认覆盖，保存低速无告警、高速告警/rate/阈值/高优先级DROP和security CSV。
- [ ] 缓解期间实际h8阻断及合法h1连通；停止异常流量后实际FlowRemoved和h8恢复。
- [ ] 验证PID listener/状态新鲜度、control ACK、部分失败、信号升级和进程/socket/线程残留。
- [ ] 功能完整演示一次；五次fresh controller/network/server/IDS/tracker/monitor运行保存四指标及均值。
- [ ] 核对相同monotonic时钟、runner启动/ALERT/Barrier关联、缺失轮不可发布均值，讨论测量边界/差异。

## 12. Final ZIP preparation checklist

- [ ] 先完成真实实验和团队自己的证据；本次不生成ZIP。
- [ ] Report/Report_Coursework_II.pdf：真实姓名/ID封面，正文6页不含封面，IEEE双栏PDF及全部指定章节。
- [ ] 报告解释所有六个辅助文件、参数/阈值依据、真实结果/差异、贡献比例、AI工具使用和IEEE引用。
- [ ] Video/：10分钟Tasks1-5展示，每位成员有意义地参与/解释；视频文件名原文未指定。
- [ ] 归档顶层恰为Codes/、Report/、Video/；Codes包含全部所需源码及经审查必要的真实运行材料。
- [ ] 不含docs/、tests/、.git/、Python缓存、临时文件、测试fixtures或凭据等额外顶层目录。
- [ ] 使用实际团队姓名组成原文ZIP名称模板；核对清单/CRC、重新解压并在提供VM执行提交版本。
- [ ] 学生核实原创/来源和团队访问；截图/CSV/图表来自自身真实实现/实验或合适传统工具。
- [ ] 不将AI生成视觉内容、源PDF审阅渲染或本地合成测试图当作课程实验/提交视觉证据。
- [ ] 由组长在Learning Mall核实实际截止并提交；本次不上传或代替团队确认。

## 13. experiment.py / Experiment.py discrepancy

p.5 Task5写experiment.py，p.6提交列表写Experiment.py。Windows不区分大小写，
开发只保留experiment.py，不创建第二个仅大小写不同的文件。本次没有解决或默默
消除原文冲突；最终Linux打包前须向教学团队确认拼写，并核查启动/导入的一致性。

## 14. Final development status and stop

Phase1-5本地实现已经提交；Phase6完成有界审计修复、注释、94行证据对应和本地冻结。
最终提交按用户指定信息test: complete final local code audit，随后非force推送并核对
本地/远端SHA及干净工作区。提交SHA/推送结果在执行后的交接回复中给出，避免自引用
提交哈希或改写历史。本报告本身不是完成的课程报告或真实实验结果。

**STOP after Phase6.** 不启动Ubuntu/WSL设置，不创建Docker镜像，不制作最终ZIP，
不生成假结果，不声称课程已全部完成。等待用户下一条指令。

## 15. Targeted follow-up - 2026-11-24

本节只追加后续授权事实，不改写上述Phase6审计结果。用户以3e5ce495为基线授权
修正T3-04及统一小写experiment.py。T3-04/F-07/C-13现已具备MSS内数据帧节奏和
独立Linux TCP_INFO数据/总段增量、实际时长、实测率及目标偏差记录；代码/本地
测试完成，原生Ubuntu两速率验证仍待执行，不以消息数量替代包/段数量。

第13节及旧打包清单反映2026-11-23的审计边界。内部C-01现由用户明确关闭：开发、
实际命令/导入及提交清单均使用experiment.py，仓库不创建仅大小写不同的第二入口。
原PDF大小写差异与未获得教师正式确认的事实保留，不再作为内部命名待决策事项。
其他Phase6发现、限制和真实性能/报告/视频待办均不在本次修复范围。
新增过程和最终本地检查见[定向修复记录Q](local-validation-log.md#q-targeted-tcp-packet-rate-and-canonical-entry-fix)。
