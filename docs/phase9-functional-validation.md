# Phase9 - Tasks 1-4 native functional validation

日期：2026-11-30，Asia/Shanghai。结论：**PASS WITH LIMITATIONS**。
Task1-4核心运行要求均已真实验证，可以在另行授权后进入Phase10。
本次未执行Task5五轮性能实验，未创建Coursework Report、Video或ZIP。

## 1. 来源、部署、环境

基线main/local/remote均为`b03165e953c896c17fec61045e1f22eb46b1b93e`，进入时工作区干净。
工作VM为`CSI201_CW2_Ubuntu`，UUID043b0de9-a334-475b-9756-58d98c5015a8。
Ubuntu20.04.4/kernel5.15.0-46/Python3.8.10/Mininet2.3.0.dev6/Ryu4.34/OVS2.13.5
均未安装或升级。三个旧快照保留，未操作原始OVA/课程VM。

初始git archive的38文件/23Python文件在Ubuntu逐字节SHA256匹配。发现P9-01后，
Windows正式仓库修正，以基线加补丁生成完整candidate01 manifest，再部署到
`/home/can201/CSI201_CW2_Phase9_candidate01_222723`；38/38再次匹配。
所有项目代码在Ubuntu原生文件系统运行；共享仅用于传输和证据。
每项实验的provenance.json记录实际命令、起止时间、源码manifest与SHA256。
最终提交的生产/测试Python字节须与实测candidate01一致，最终部署/Git/快照记录在
外部Environment/final-handoff.json，避免本文自引用自己的commit SHA。

## 2. 证据位置和真实性

证据根目录：`D:\Campus\CSI201_CW2_Evidence\Phase9\20261130-222723`。
完整清单为该目录`Evidence_Index.md`，技术报告副本为`Phase9_Validation_Report.md`。
实验目录均不覆盖先前结果，失败T2-001和P9-01原始复现/修复前回归均保留。
103个native复制结果文件逐一通过Guest与Host SHA256校验；原始CSV、SVG、pcap、
Ryu/终端日志、状态与安全事件均在对应目录。不批量提交这些原始文件到GitHub。
PNG由现有sharp常规渲染项目SVG，没有生成式AI绘图或模拟截图。

## 3. Task1 - PASS（T1-002，PDF pp1-2、p9）

使用项目真实build/start/stop与`ryu.app.simple_switch_13`，不是策略Controller。
真实CLI执行nodes/net/dump/pingall，首次**56/56、0%丢包**；稳定原版T1-001也首次通过。
核对c0@127.0.0.1:6633、3台交换机、8台主机、10链路、Table1全部IP/MAC和/16、
正式config的DPID及端口。三台OVS实际连接Ryu并返回OF1.3，真实转发表已保存。
原始命令与输出见Task1_Topology/T1-002，未以NetGuardian策略控制器做全互通验收。

## 4. Task2 - PASS（T2-002，PDF p3、pp9-10）

使用项目Codes/controller.py；实际Packet_In/MAC学习/各DPID独立表与Flow_Mod已取证。
5pps、最多3请求、2s上限：h1-h5到h7全部3/3；h6-h7为3/0；h6-h1与h8-h7均3/3。
h6 ARP已解析到h7真实MAC，h7对合法主机可达；s3实际IPv4 DROP包含正确源/目的、
priority100、actions=drop、idle_timeout5，packet counter>0，不能归因于网络故障。
无匹配流量后轮询记录规则实际消失；priority0持久table-miss一直保留。
所有观察到的动态规则idle5，三台交换机实际OF1.3。原始T2-001失败见第8节。

## 5. Task3 - PASS，速率有已记录偏差（PDF pp3-4、p10）

- ICMP（T3-ICMP-001）：h1-h7，10pps、6s上限、50请求；实际50/50，0%丢包，
  原始ping含逐包RTT和实际耗时，不用计划包数冒充测量。
- 普通TCP：正式worker与h7服务，9个独立连接均完成应用响应，port5001/payload128。
  T3-PORT-001另实测非默认port5002成功。源/目的、时长和端口均由项目公开接口设置。
- 高速TCP（T4-HIGH-001，同时映射Task3）：目标10conn/s、20s上限，真实告警后停止；
  实际71次不同源端口尝试、70连接/70应用响应、1次缓解后timeout，原错误/中断保留。
  这些是连接和应用计数，高速worker未测TCP_INFO段率，字段为NOT_APPLICABLE/null，
  不用71或70替代TCP段数/包数。
- 三台交换机flow_stats.csv、port_stats.csv、monitoring_intervals.csv字段和roster完整。
  累计counter与interval byte delta分离；首样本/缺失保持空值，table-miss排除有独立复核。
- 项目monitoring.py从实际CSV生成active_flows.svg与traffic_volume.svg；标题、轴、单位、
  图例和缺测断点已常规渲染检查。Active为完整s1+s2+s3非table-miss条目总和；volume
  为各交换机host-facing RX byte delta Mbps，不冒称唯一端到端payload或物理NIC速率。
- 独立T3-MULTIPART-001：2000条专用cookie/实验EtherType的真实OVS临时规则，实际收到
  同XID的两个MORE和一个最终Flow Reply，项目同interval完整收集2000条不同记录。
  随后仅删除该cookie规则。此诊断未修改业务策略，**不纳入课程流量图或性能数据**。

正常TCP主要是持久连接，正式正常run的active观测峰值12；高速大量不同五元组在s3
形成更多短期表项，高速run的网络active观测峰值100，随后在DROP/停止/idle过期后下降。
此为两个独立真实run的描述，不是Task5性能对比或五轮均值。最终报告仍须由团队撰写。

## 6. T3-04/F-07/C-13真实三档结果

固定同一拓扑h1-h7、port5001、payload128、每次10s，每档3个独立连接：

| 目标逻辑data段/s | 第1次 | 第2次 | 第3次 | 平均实测 | 相对偏差范围 |
|---|---:|---:|---:|---:|---:|
| 10 | 9.5108 | 9.3107 | 9.6004 | 9.4740 | -6.893%..-3.996% |
| 25 | 23.0218 | 23.8305 | 23.5109 | 23.4544 | -7.913%..-4.678% |
| 50 | 44.7001 | 44.3762 | 44.6493 | 44.5752 | -11.248%..-10.600% |

全部MEASURED，MSS1448，实际payload128+newline129<=MSS；无连接/应用响应失败。
每项保留目标、消息数/率、data/total段数与率、实际monotonic窗口、偏差和首末计数。
实际测量窗口9.9776..10.0379s，计数差值及delta/duration逐一核算；data不是由消息数填入。

真实h1 veth抓包前8次data数与TCP_INFO分别一致，median发送间隔约102ms/41ms/21ms；
未见失控追赶突发。较目标更长的实际间隔与VM调度、同步响应/等待开销相符，这是基于
实测时间的推断，未进行线程级成本剖析。不能将任一固定误差容限说成课程官方标准。

末次50pps辅助pcap只记录406个data，而TCP_INFO为446；tcpdump记录4225 captured/
4287 received-by-filter、kernel dropped0。末尾抓包不完整，具体丢失环节未另行定位；
保留pcap/log，不据此覆盖真实内核计数。这不影响9次实际socket TCP_INFO，但限制
该次完整抓包交叉验证。所有计数是Linux逻辑段或明确标注的veth捕获，不是物理NIC包数。

T3-04可标为**NATIVE VERIFIED（Linux逻辑data段目标控制/独立测量契约）**。
F-07原缺少控制/独立测量及原生多档证据的事项在此契约内关闭；不承诺精确目标或物理
packet rate。C-13的TCP原生速率待验证项关闭，偏差与工程参数的最终报告解释仍保留。

## 7. Task4 - PASS（PDF pp4-5、p10）

实际未调整参数：W5s、poll2s、reply deadline1s、confirmation grace3s、threshold5新流/s，
low1/high10conn/s，mitigation priority200、idle5/hard15。

低速独立run：10尝试/10连接，完整结算窗口计数2、5、3，对应0.4、1.0、0.6新流/s，
没有ALERT；等待最后窗口和确认宽限后h8仍可访问h7，未因等待过短得出无告警。

高速从干净run开始：实际捕获71个高速尝试源端口的SYN，覆盖71/71；完整入口Flow
Statistics有真实五元组，ALERT窗口41个确认新流/5s=**8.2>5**。捕获另有重复SYN，
未把重传/重复统计作为独立新流重复加入该窗口。实际security_events.csv包含UTC、
source/destination、rate/threshold、W、s3 ingress、event ID和cookie。

同事件Barrier确认后实际s3 DROP：IPv4/TCP、h8-h7、priority200、idle5/hard15、
actions=drop。并发启动h8阻断探测与h1普通TCP；h8确实进入connect而0成功，h1
应用响应成功，期间DROP仍存在且counter **1->4**。不是本地bind失败或服务未启动。
随后实际FlowRemoved reason0(idle)，rule duration7.152s；对应cookie规则消失，h8
恢复连接/响应，合法通信继续。时刻、流表前后、事件ID与cookie可追溯到同一活动区间。
未通过固定sleep宣称恢复，未人为关闭IDS或降低阈值来制造成功结果。

## 8. 缺陷P9-01及回归

首次T2-001在h6拒绝场景发现count3实发10；原始失败、2次正式worker复现及真实ping
参数对照均保存。实际子进程确实带`-c3 -w2`；去掉-w后相同namespace实发3。
课程VM的组合参数按回复目标/期限继续发送，违反项目count上限契约。
仅修改Windows正式Codes/traffic_generator.py的_icmp_worker：保留-c，删除-w；
已有communicate(timeout=duration)仍负责持续时间，原始统计解析及清理不变。

新增test_icmp_count_cap_does_not_enable_ping_reply_deadline先失败后通过，原有精确argv
断言同步为正确命令，未删除或弱化断言。原304个测试方法全部保留，新增1个，共305。
Windows305/3.976s、Ubuntu普通用户305/0.931s，全通过，0failure/error/skip；compileall
两边通过。T1/T2与Task3/4正式证据重新取自candidate01版本；TCP/IDS/策略定义未修改。

## 9. 范围、限制、清理与下一步

保留全部94条RTM原文和页码，50个Task1-4功能/证据条目有真实证据而标NATIVE VERIFIED；
T3-14/T4-16最终Coursework Report中的讨论/解释仍PENDING，其余Task5/提交项不自动关闭。
保留既知辅助rule_role分类限制；完整tracked cookie可能显示other，不影响此次独立复核
的table-miss排除、实际计数或已实测IDS。未顺便重构该非核心字段。

源码38文件与103个native结果文件SHA256匹配；Mininet/Ryu/server/worker、snoop、tcpdump
及临时规则已清理，无本次veth/namespace/进程残留。原断开s1配置按原样定义还原，没有
全局mn-c/pkill。已有三个保护快照保留；最终Git/额外Phase9快照及电源状态记录于外部
Environment/final-handoff.json和最终回复。

结论为PASS WITH LIMITATIONS：核心Task1-4已通过；实测速率低于目标且末次辅助pcap
不完整等边界如上公开。可建议在新授权后进入Phase10，本次停于Phase9。
Task5五独立性能运行、最终Coursework Report、Video、ZIP均未开展。
