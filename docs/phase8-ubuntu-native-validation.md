# Phase 8 - Ubuntu native validation and compatibility

日期：2026-11-30，Asia/Shanghai。结论：**PASS，可进入 Phase 9，但本次停止于 Phase 8。**
本文件记录有限技术验证，不是完整 Coursework 实验报告或课程验收证据。

## 1. 环境与授权范围

工作 VM `CSI201_CW2_Ubuntu`（043b0de9-a334-475b-9756-58d98c5015a8），
Ubuntu20.04.4、kernel5.15.0-46-generic、Python3.8.10、pip20.0.2、
Python3 Mininet2.3.0.dev6、Ryu4.34、OVS2.13.5、Guest Additions6.1.28。
原Python2 Mininet2.2.2保留。没有安装或升级软件，没有改动原始OVA/课程VM。
使用已有环境，不重做Phase7环境诊断。PreRepair_Baseline与Clean_Baseline保留。

## 2. 部署与来源一致性

进入时Windows `main`、远端 `main` 均为
`a5bd569707031bcf16cc899f04a89d97649ff773`，工作区干净。
Windows正式来源：`D:\Campus\CSI201_CW2`。
`git archive`实际导出37文件、23个Python文件（11生产、12测试）。
对导出字节生成SHA256 manifest，在Ubuntu逐文件核对，37/37一致。
以归档实际字节为准，不把Git归档与Windows checkout可能存在的换行差异误判为源码变化。

原生基线目录：`/home/can201/CSI201_CW2_Phase8_a5bd569_20261130_2200`。
修正后的候选目录：`/home/can201/CSI201_CW2_Phase8_candidate01_20261130_2200`。
候选由相同提交加本阶段唯一测试夹具补丁导出，全部文件重新核对SHA256。
项目在Ubuntu原生文件系统运行；共享目录仅用于传输。未覆盖旧目录或实验数据，
未复制Windows虚拟环境、缓存、Git元数据或凭据。最终提交归档/manifest及最终
部署目录在外部证据`final-deployment.json`记录，避免文档自引用自身commit SHA。

## 3. 原有测试与双环境回归

原有304个测试方法全部保留，0删除、0弱化原断言、0新增Skip。
新增测试方法0；修正并增强1个已有回归测试的隔离夹具。

| 环境/阶段 | compileall | unittest | 失败/Error/Skip |
|---|---|---|---|
| Ubuntu原始基线，UID1000 | PASS | 304项，0.970s；303通过/1失败 | 1/0/0 |
| Ubuntu候选，UID1000 | PASS | 304项，1.813s，OK | 0/0/0 |
| Windows原始基线，Python3.12.14 | PASS | 304项，3.868s，OK | 0/0/0 |
| Windows修正后，Python3.12.14 | PASS | 304项，3.953s，OK | 0/0/0 |

原命令：`python3 -m compileall -q Codes tests` 与
`python3 -m unittest discover -s tests -v`；Windows使用同参数的已有bundled Python。
原始完整失败日志、定向再次失败、定向修正通过和完整回归输出均保留。
文档提交后的最终归档复核/测试原始记录同样放在外部证据目录，不把日志提交Git。

## 4. 唯一缺陷及最小修正：P8-01

- 影响：T5-01、S-02的测试可移植性；不影响生产网络逻辑。
- 原失败：`test_experiment_orchestration.OrchestrationTests.test_pure_import_has_no_process_or_framework_side_effect`。
- 命令：普通用户、项目根目录，`PYTHONPATH=tests python3 -m unittest`加上述完整测试名与`-v`。
- 根因：Python3.8 `uuid`导入调用`platform.system()`，其`uname()`用
  `subprocess.check_output(('uname','-p'))`探测processor；Windows3.12未触发同一路径。
  夹具在标准库初始化之前禁止所有Popen，把标准库平台探测误判为项目启动进程。
- 修改：只改`tests/test_experiment_orchestration.py`的该测试；先预载uuid标准库，
  再设置原有Ryu/Mininet导入守卫和Popen禁令。原returncode断言仍在；额外主动调用
  被禁止的Popen并核对AssertionError，确认项目进程守卫仍有效。
- 未放行项目进程，未改变测试预期结果，未删除失败用例，未Skip，未改生产代码。
- 原基线定向再次失败，候选定向通过；两平台完整304项通过。

## 5. Python3.8与真实模块/入口

全部11个生产模块在Ubuntu真实导入，controller使用实际Ryu，topology真实加载Mininet。
experiment/runtime纯导入仍不加载框架或启动项目进程；未发现循环导入、缺模块或Linux
大小写路径错误。实际运行覆盖dataclasses、subprocess、threading、pathlib、socket、
monotonic/ns、UTF-8 CSV/JSON/JSONL及权限，不只依赖语法检查。
两种`experiment.py --help`（直接脚本与`-m Codes.experiment`）以及
traffic_generator/monitoring/tcp_server已有`--help`入口均exit0。
唯一入口保持小写`Codes/experiment.py`，未创建Experiment.py。

## 6. 项目Mininet与异常生命周期

直接使用现有`experiment.create_run/start_system/cleanup`及
`topology.build_network/start_network/stop_network`，不是另一套测试拓扑。
真实创建c0(127.0.0.1:6633)、s1-s3、h1-h8，链路正是s1-s2、s2-s3及8条主机接入。
逐主机检查真实/16 IP、MAC、UP veth、独立网络namespace；共8个Host namespace，
与root不同。DPID为1/2/3的16位十六进制配置，三台交换机均OpenFlow13。

正常cleanup无错误并可重复调用，Controller和h7 Server均returncode0，Host/worker
进程与veth消失。另在一套真实网络完成实际start后注入有标识RuntimeError，
项目start_network保留原异常并调用真实stop；网桥清空、Host PID退出，重复stop安全。
此故障注入不替代成功启动/真实Ryu兼容性证据。

VM先前有一个断开、无实际veth、无流表的s1遗留配置。先完整保存其OVS信息，
测试暂时使用同名项目桥；每次测试后还原其controller/secure/other_config及两个
缺失端口配置。只清理本次拥有的网络和进程，没有执行全局mn -c或pkill。

## 7. 自编写Ryu、OpenFlow与统计

按experiment真实方式用ryu-manager、Codes/controller.py文件路径、Codes工作目录及
run环境启动，不使用simple_switch_13替代。实际PID拥有127.0.0.1:6633监听，
status包含s1/s2/s3三个DPID、独立MAC表、RUNNING监控和完整采样周期。
三台交换机均实际返回OF1.3，均存在持久table-miss；h1-h7 TCP触发Packet_In、
MAC学习及真实转发Flow_Mod，ovs-ofctl能读到idle_timeout=5的双向转发规则。
候选真实启动记录含3个全roster完整Flow/Port Statistics周期，CSV可正常写读。
Controller日志未出现ImportError、AttributeError、TypeError、SyntaxError、
OpenFlow error、Unsupported message、Unhandled exception、统计请求失败或监控崩溃。
停止监控命令/ACK、状态JSON与两生产者JSONL协调通过；事件整数monotonic_ns
均属于当前系统时钟范围。未触发IDS或Mitigation实验。

## 8. 实际TCP_INFO与h7 Server

普通用户loopback测试直接调用项目`TCPService`、`_exchange`、`_read_tcp_info`、
`_parse_tcp_info`及`_tcp_rate_summary`。真实getsockopt扩展结构返回232字节，
MSS16、segs_out136、data_segs_out156的Linux UAPI偏移与项目解析一致；发送3条
实际消息后data计数0->3，total计数2->8。初始TCP_MAXSEG与解析MSS一致；
loopback MSS可随连接进展变化，不假定常数。服务线程、客户端及listener正确关闭。
缺测路径明确UNAVAILABLE/null，而非伪零；该缺测断言只是状态契约检查，不冒充
不存在的真实内核故障或额外流量测量。

真实拓扑另通过h7 `start_server`及h1 `start_traffic`普通TCP worker交换6条成功消息。
项目实际TCP_INFO：data0->6，total2->14，delta分别6/12，MSS1448，payload64字节，
实际monotonic窗口1.1800367559999927s，MEASURED；应用消息数、data段数、total段数
分别记录。短任务只验证兼容性与生命周期，**不是正式T3-04两档速率效果实验**，
也不是NIC抓包计数、Task3图表数据或Task5性能结果。正式多档速率验证留Phase9。

## 9. 文件传输、权限与原始证据

重启后原共享目录自动挂载成功：`/mnt/cw2-validation`，vboxsf，rw，root:vboxsf，0770。
root读取宿主机归档，按SHA256校验；Guest写回日志/marker均由Host成功读取。
没有扩大组权限、配置免密sudo或保存密码。一般测试通过runuser以UID1000执行，
仅真实Mininet/OVS等操作由用户在终端授权sudo。命令由VBoxManage键盘接口发送；
未安装SSH。源码及测试文件归can201；sudo产生的原生网络日志归root且可读，
证据留在部署结果子目录，不复制到正式Git仓库。

原始证据根目录：
`D:\VirtualBox\CSI201_CW2_EnvValidation\20261130\Phase8-20261130-2200`。
主要文件：source-manifest.json、candidate01-manifest.json、baseline-normal-02.log、
reproduce-import-failure.log、targeted-import-fixed.log、candidate01-baseline-normal-02.log、
windows-baseline-unittest.log、windows-final-unittest.log、local-tcp-results.json、
native-results-baseline.json、native-results-candidate01.json、两个native-run目录中的
controller.log/状态/事件/监控CSV，以及最终部署与快照记录。
它们仅是Phase8技术验证材料，不批量提交GitHub。

## 10. RTM、保留范围和Phase9边界

保留全部94条RTM的ID、原文要求和页码，只在已有证据支持的行更新技术状态。
明确区分IMPLEMENTED、WINDOWS LOCALLY TESTED、UBUNTU UNIT TESTED、
NATIVE COMPATIBILITY TESTED、COURSEWORK FUNCTIONAL VALIDATION PENDING及
PERFORMANCE EVALUATION PENDING；没有把94条全部改为VERIFIED。
生产代码、配置、拓扑/地址、通信策略、idle5、五元组、IDS/恢复、四项指标定义、
T3-04测量语义及rule_role分类均未修改。Phase0/6审计与旧验证日志正文保留。

Phase9仍需完整Task1课程证据、Task2策略/超时、正式Task3/T3-04流量与图表、
Task4低高流检测/缓解/恢复、Task5五独立运行。报告、视频、ZIP也未执行。
本次PASS仅表示原生兼容性可以支持下一阶段，完成后停止，不自动开始Phase9。
最终Git SHA/push一致性及额外`CSI201_CW2_Phase8_Validated`快照UUID记录在外部
交接记录与最终回复；两个旧快照不覆盖、不恢复、不删除。
