# Phase11 — Final Coursework Code Audit and Production Code Freeze

Historical Phase11 freeze record. Phase12 supersedes current source SHA/line references
through English comment/docstring changes only; the Phase11 byte-equivalence claims
below describe that historical baseline. See [Phase12 audit](phase12-final-compliance-audit.md)
and its external semantic/source manifests for the reviewed version.

## 1. Executive summary

**CODE FREEZE WITH LIMITATIONS.** 全部核心代码功能有真实原生证据；Phase11独立核对原PDF11页、当前11生产模块/12测试模块、94条RTM、历史原始文件、五轮原始指标和图表。
未发现需要修改生产或测试的真实核心缺陷；不优化已接受数字、不调IDS/速率参数、不重跑全部成功实验。保留全部305测试，不新增冗余测试。
本结论冻结Codes，不代表正式Report、Video、ZIP或小组成员理解检查已完成。

## 2. Version and source

进入main：aefad28d1146628c20e832cdeb8b008725db7f50，本地/远端一致且工作区干净，GitHub Private。
11生产文件及12测试文件与该基线工作树字节相同；生产代码在仅CRLF→LF规范化后与Phase9实测candidate01完全相同。
Phase9若experiment.json仍写base_commit b03165e，provenance中candidate01 manifest/补丁才是实际源版本证据，不能只读旧标签。
正式最终提交SHA、tag、最终部署manifest和快照UUID位于 `D:\Campus\CSI201_CW2_Evidence\Phase11\20261201-114118/Environment/final-handoff.json`，避免本文自引用commit。
源码清单：[final-submission-code-manifest.md](final-submission-code-manifest.md)；操作指南：[final-operation-guide.md](final-operation-guide.md)。

## 3. Original specification and environment

重新提取/读取全部11页，视觉核对p.2 Fig1。Table1地址/MAC、/16、Fig1链路/c0:6633、Table2策略、Table3四指标及pp.6–11交付/AI/评分逐项核对。
p.5 experiment.py/p.6 Experiment.py实际冲突保留；用户已决定小写，不创建case-only副本，不声称教师确认。
课程允许Task1基础Lab学习交换机，Task2改为小组Controller；不在策略Controller下要求pingall全通。

| 阶段 | Ubuntu/Python/Mininet/Ryu | OVS | kernel | 证据范围 |
|---|---|---|---|---|
| Phase9 |20.04.4/3.8.10/2.3.0.dev6/4.34|2.13.5|5.15.0-46|Task1–4真实正式验证|
| Phase10 |同上|2.13.8|5.15.0-46|一次完整功能+五轮性能|
| Phase11当前 |同上|2.13.8|5.15.0-139|完整回归+有限真实启动/CLI兼容性|

当前VM仍2CPU/4096MiB。OVS变化的既有dpkg日志发生于Phase10部署前，原因/操作者未证明；不猜测。Phase11未安装、升级、降级任何软件，不改系统安全/SSH/课程原VM或OVA。
当前boot内核变化只如实记录；历史五轮不改写成新内核结果。代码未变、当前OVS相同且有限启动通过，不因版本标签或截图缺失重做五轮。

## 4. Task1–5 original-requirement audit

| Task / marks | 原文/实现 | 直接真实证据 | 最终代码结论及剩余风险 |
|---|---|---|---|
|1 /8|p.1–2、p.9；config/topology，Table1/Fig1/OF1.3|Phase9 T1-002：nodes/net/dump，首次56/56、3DPID/OF1.3和实际forwarding tables；simple_switch_13|NATIVE VERIFIED；报告需选取必需证据，不与策略Controller混淆|
|2 /12|p.3、pp.9–10；controller/policy，per-DPID MAC、Packet_In/Flow_Mod、idle5|T2-002：h1–h5到h7各3/3，h6到h7 3/0且DROP命中，h6到h1 3/3；日志/MAC、过期/table-miss|NATIVE VERIFIED；合法与拒绝证据均来自实际运行|
|3 /10|pp.3–4、p.10；traffic/server/monitoring|ICMP50/50、port5002 TCP、9个10/25/50目标TCP_INFO连接、实际high-rate、三CSV及两种图；真实2000规则multipart另列|NATIVE VERIFIED WITH LIMITATIONS；逻辑段速率偏差/辅助pcap尾部，不保证物理PPS；T3-14正式讨论待完成|
|4 /12|pp.4–5、p.10；五元组/统计确认窗口/高优先级DROP/恢复|P9 LOW/HIGH：低无警，高8.2>5、counter1→4、同期合法、实际idle FlowRemoved及恢复；P10同一functional低/高完整链|NATIVE VERIFIED；窗口/阈值为工程参数；T4-16正式报告理由待完成|
|5 /8|p.5、pp.10–11；experiment真实集成与五个新鲜run|P10 functional COMPLETE；五个独立Ryu/server/host namespace/run、四项原始指标；Phase11重新计算|NATIVE VERIFIED DATA；T5-14正式Report表、T5-15正式讨论待完成|

IMPLEMENTED、LOCALLY TESTED和NATIVE VERIFIED有不同证据层次；没有仅因函数存在就判通过。评分栏仅标原文分配，不是教师成绩或满分保证。主要提交风险是报告证据选择/准确描述、成员解释、最终交付未完成，而非已观察到核心不可执行功能。

## 5. 94-row RTM and historical findings

保留94个ID、原始要求、页码和实现组件，64个具名测试引用全部解析到现存测试。逐行终态/来源/待办另列Source_Audit/rtm-final-audit.csv。
Task1–4历史原生证据、Task5五轮数据与本阶段核验严格区分。S-02/S-19代码清单/执行有证据，最终ZIP仍pending；S-20记录课程VM及已知package变更，不独立声称额外教师许可。
S-22/S-26仅确认本次审计的原始数据及传统图表，不替学生或整个团队作无限范围诚信认证；人工作业/引用/分享义务仍待确认。

T3-04/F-07/C-13：rate/duration/destination/port实现且原生测量；普通TCP逻辑段目标与实测不完全相同，接受约11.25%单次最大偏差，不再重写算法。
C-01：唯一小写入口已验证，源PDF冲突保留。T3-14、T4-16、T5-14、T5-15均保留正式报告待办，未因素材包而关闭。

## 6. Raw evidence integrity and provenance

Phase9：103/103 native传输SHA匹配。Phase10：26+93=119/119原始结果SHA匹配；另264项完整证据清单全部匹配。
读取核验JSON234、JSONL30、CSV67、SVG31、PNG33；已知末次辅助pcap尾部不完整原样保留，不把二进制捕获的可读性误称完整性。
provenance的experiment.json SHA与源manifest SHA重新匹配；T2-001/P9-01失败、两个Phase10部署harness错误均保留，没有用成功覆盖失败。
失败不计入正式五轮；Task1基础Ryu与Task2项目Controller不同，controller_command/目录均可查。
20张相邻CSV可重建的历史项目SVG在新目录重建，与原件仅规范行尾后完全一致，原CSV/SVG未改。

## 7. Independent five-run raw-data audit

新脚本Source_Audit/audit.py不调用Phase10复算脚本或experiment指标函数。用Fraction从逐包time=、实际三DPID flow/interval CSV、run/event/cookie/XID及整数ns重新计算；Decimal平方根计算n−1样本SD。
所有五个UUID、相同manifest settings、distinct Ryu PID、Barrier时真实DROP和清理状态重新核对。流表数排除table0/priority0/cookie0/空match，未依赖受限rule_role字段。
缺失快照留空不补0；样本每轮5/5、0%丢包。每个scalar与run_result/performance_runs匹配，均值/SD与performance_summary匹配；容差仅浮点表示(1e−10绝对或1e−12相对)。

| Run | RTT ms | Active peak entries | Detection ms | Barrier confirmation ms |
|---|---:|---:|---:|---:|
| 1 | 2.420600 | 106.000000 | 9399.719120 | 3.309931 |
| 2 | 5.924400 | 106.000000 | 9453.843311 | 3.120253 |
| 3 | 2.942000 | 106.000000 | 9414.726037 | 2.219143 |
| 4 | 4.898800 | 106.000000 | 9444.401884 | 3.517978 |
| 5 | 2.337000 | 106.000000 | 9415.927578 | 2.304085 |
| Mean | 3.704560 | 106.000000 | 9425.723586 | 2.894278 |
| Sample SD (n-1) | 1.616645 | 0.000000 | 22.542947 | 0.595183 |

Active106是三台实际条目总数峰值(2+2+102)，不是不同五元组数；同时保留mean和时间序列。
Detection从runner dispatch，含worker启动、窗口相位、5s窗和统计确认宽限；不人为扣未经测量开销。
Mitigation用同event Barrier Reply安装确认，实际DROP另有表证据，不称首包阻断时刻。
RTT首包11.0–28.6ms明显高于其余0.045–0.864ms，可能涉及学习/ARP等，但未隔离因果，未删除首包。

## 8. Complete source, dependency, lifecycle and comment audit

逐模块核查职责、import/运行入口及调用关系：五个必需模块+config/policy/flow_tracker/tcp_server/runtime/__init__，均有必要用途；无重复Experiment.py、生产Mock回退或新第三方依赖。
标准库承担纯逻辑/CSV/SVG/socket/process；Mininet延迟导入，Ryu只在真实app。当前实际Ryu/Mininet/OVS与原生启动支持运行边界，Windows替身不冒充原生。
核查topology部分构建/启动finally、幂等stop；experiment owned traffic→server→monitor ACK→network→Ryu→logs；Ryu SIGINT后有界升级；socket/线程关闭；JSON原子替换/CSV尾行与header/JSONL单writer；统计DPID/kind/XID/MORE/deadline；cookie generation/旧回调忽略；DROP不重装延长、实际移除/恢复；同OS monotonic ns减法。
未发现本阶段可复现核心缺陷，生产和测试都不修改。少量模块docstring保留历史“待Ubuntu验证”措辞；它们不改变接口，当前状态由本报告及原始证据限定，未作大规模注释重写。
AST检查23文件兼容Python3.8语法；所有类/函数/模块均有含中文docstring(194生产、465测试)。这证明注释存在而非证明每名成员已理解；理解与讲解仍需人工完成。

## 9. Project statistics and counting method

统计范围：Codes/*.py和tests/*.py，排除缓存、docs、结果、VM和第三方库。物理行互斥分类：docstring AST span优先，其次空白、纯#注释、余下代码物理行；inline注释另计，与代码行重叠。函数数包含方法/嵌套函数，不含lambda，不等于逻辑SLOC。

| 类别 | 文件 | 总物理行 | 代码物理行 | 纯注释行 | Docstring行 | 空白行 | inline注释行 | docstrings | classes | functions | bytes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|生产|11|3921|2830|41|672|378|15|194|31|152|203984|
|测试|12|4379|3337|5|529|508|0|465|35|418|253830|
|合计|23|8300|6167|46|1201|886|15|659|66|570|457814|

305自动化test methods；进入时Git11 commits，最终文档提交后真实count记录于handoff。Codes清单总字节203984为Windows实际11文件，native archive字节/EOL另由manifest核对，不混称相同。清单文档大小另由final artifact manifest记录。

## 10. Fresh regression and finite native verification

Ubuntu entry完整305测试通过、0failure/error/skip、compileall通过；真实烟测run `854bbab7-945a-4263-b896-140389dd7907`：3个DPID/OF1.3、h7 server、公开ICMP CLI3/3、普通TCP1连接/20消息、逐连接模式2/2、真实统计和graph CLI通过，owned资源清理无错误，原断开legacy s1定义已恢复。
新指南的首轮CLI检查发现两处文档/外部脚本写法问题：Mininet替换未加引号的主机名为IP；py不执行导入/赋值语句。指南改为引用主机参数与px语句，原失败输出和清理记录保存于Native_Smoke/Failed_Guide_Check_01。生产逻辑和305测试不变；修正后的实际CLI结果另存。
该2秒逐连接CLI仅验证入口，未冒充正式high-rate IDS实验；Task4完整证据取自历史源相同的正式实验。
最终Windows/Ubuntu完整305回归、Python版本、耗时、无failure/error/skip、compileall/所有适用CLI help及最终部署SHA记录于Regression_Tests/*final*和Environment/final-handoff.json。
不同历史耗时分别属于不同轮次，Phase9候选3.976/.931s、final3.631/1.588s；Phase10 entry3.570/1.228s、final3.879/1.932s，不是同一测试互相矛盾。

## 11. Known limitations and remaining requirements

接受全部既知边界：普通TCP偏差、TCP_INFO逻辑段、辅助pcap尾部、rule_role、首包RTT原因未隔离、Detection dispatch/窗口/宽限、Barrier确认边界、Active完整峰值定义、OVS/当前kernel差异。
没有为了改善数字调参或修改原始数据；不因资料重排产生新的截图或伪造终端场景。
尚未完成：正式6页IEEE Coursework Report及封面/参考文献/AI引用、T3-14/T4-16/T5-14/T5-15正式报告义务、每名成员理解/解释验证、10分钟全员Video、最终Codes/Report/Video ZIP与Learning Mall提交。

## 12. Academic integrity and report/video materials

PDF p.8允许有限编程/学习辅助，成员必须理解、批判评价、验证并能解释；未在本阶段声明该人工检查已完成。
原始实验来自实际项目与VM；图来自原CSV和传统工具，没有生成式AI视觉证据；仓库Private，不改变团队外共享。
已按补充授权建立 `D:\Campus\CSI201_CW2_Report_Materials`：32项初始索引、完整原件副本、每文件来源SHA、Task1–5报告证据、模块/源码行号/流程文字、三档九次TCP测量、五轮全精度/三位小数/LaTeX表、同run安全时间线、局限性与最终测试索引。
素材是结构化事实和内部参考，未写正式Abstract/Introduction/Conclusion，不制作Video/ZIP。Task3图严格取Phase9流量实验，不拿Task5数值替代；Task4主链取同一functional run，Phase9另列辅助，不拼接事件。

## 13. Final operation, submission inventory and freeze handoff

指南覆盖basic Ryu、项目Controller、topology CLI、server/traffic、monitor图、functional/performance、退出清理与结果路径；命令依据实际CLI/help、原生worker和历史同源码实验，明确哪些是源同一性的历史实证，哪些在Phase11新复核。
11文件清单逐项列用途/Task/核心或辅助/Report说明/实际SHA/验证；不删除开发tests/docs，不提前打包。
必要docs/RTM更新后git diff --check；仅提交精简文档，不把原始大量证据/素材/VM提交GitHub。
最后部署实际最终commit归档并完整回归，确认HEAD=origin/main=remote main、工作区干净、仓库Private；cw2-code-final只有不存在且本阶段核心审计完成才新建annotated tag，不覆盖旧tag。
确认文件回传及哈希后正常关机，新建CSI201_CW2_Final_Validated；原五个快照保留。最终SHA/tag/snapshot/电源状态见外部final-handoff.json。

## 14. Final verdict

**CODE FREEZE WITH LIMITATIONS**：代码及所需真实实验可冻结；上述边界必须保留到Report/Video解释。
这不是整个Coursework已提交，也不是教师成绩。完成本阶段代码冻结和素材包后停止；不自动写正式报告、制作视频、生成ZIP或上传Learning Mall。
