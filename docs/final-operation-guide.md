# Final operation guide — reviewed NetGuardian code

Phase12 reviewed source: English explanations only, with unchanged executable AST,
runtime strings and parameters. The native smoke uses an isolated copy containing
only the eleven Codes modules. Final commit/tree/deployment verification is recorded
in the external Phase12 Environment/final-handoff.json; this guide avoids self-referencing
its containing commit. Full performance commands below are for later authorized use;
Phase12 does not repeat the five-run coursework evaluation.

## 1. 运行环境、目录和权限

冻结部署目录（本阶段最终部署创建，完整SHA见外部final-handoff）：

```bash
PROJECT=/home/can201/CSI201_CW2_Reviewed_122750
cd "$PROJECT"
python3 --version
```

使用 CSI201_CW2_Ubuntu，2CPU/4096MiB，Ubuntu20.04.4、Python3.8.10、Mininet2.3.0.dev6、Ryu4.34、OVS2.13.8、OpenFlow1.3。
Phase12当前kernel5.15.0-139；Phase9/10实测kernel5.15.0-46。Phase9 OVS2.13.5，Phase10 OVS2.13.8。历史结果按其原环境解释。
本指南不要求安装、升级、降级软件或SSH。网络创建、Ryu与namespace命令需要sudo；密码由用户直接在虚拟机输入。
源代码和Codes/results须在native guest文件系统；Shared Folder仅用于传输。不要在Windows运行真实网络。
所有步骤互斥：先结束上一网络/Controller，确认6633空闲再创建下一个。不要运行全局mn -c/pkill。

## 2. Task1基础控制器与交互拓扑

Terminal A（PROJECT同上）：

```bash
cd "$PROJECT/Codes"
sudo ryu-manager --ofp-listen-host 127.0.0.1 --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13
```

Terminal B（从仓库根目录）：

```bash
cd "$PROJECT"
sudo python3 -m Codes.topology
```

Mininet提示符内：

```text
nodes
net
dump
pingall
sh ovs-ofctl -O OpenFlow13 dump-flows s1
sh ovs-ofctl -O OpenFlow13 dump-flows s2
sh ovs-ofctl -O OpenFlow13 dump-flows s3
exit
```

exit触发拓扑finally清理，然后在Terminal A按Ctrl+C停止本次Ryu。Phase9 T1-002实际CLI首次56/56、0%丢包。
topology.py没有--help解析器；运行会创建网络。不要把`--help`误当成它的只读检查。

## 3. 自编Controller、策略与手工流量

Terminal A改用项目Controller，Terminal B仍用上面的拓扑入口：

```bash
cd "$PROJECT/Codes"
sudo ryu-manager --ofp-listen-host 127.0.0.1 --ofp-tcp-listen-port 6633 controller.py
```

此Controller有Table2策略；不能要求pingall全部通过。以下在Mininet CLI执行（每条前缀为主机名或py，不是Ubuntu shell）：

```text
h1 ping -c 3 10.0.3.40
h6 ping -c 3 10.0.3.40
h6 ping -c 3 10.0.1.11
px from Codes import tcp_server; server = tcp_server.start_server(net.get('h7'), 5001)
h1 python3 Codes/traffic_generator.py --mode icmp --source 'h1' --destination 'h7' --rate 10 --duration 6 --count 50
h1 python3 Codes/traffic_generator.py --mode tcp --source 'h1' --destination 'h7' --rate 10 --duration 10 --port 5001 --payload-size 128
h8 python3 Codes/traffic_generator.py --mode high-rate-tcp --source 'h8' --destination 'h7' --rate 10 --duration 20 --port 5001 --payload-size 128 --source-port-start 20000
py tcp_server.stop_server(server)
exit
```

`python3 -m Codes.topology`从PROJECT根启动，故CLI相对Codes路径可用；若从其他cwd启动，应改为真实绝对路径。
先停止server再exit，最后Ctrl+C停止拥有的Ryu；不要遗留后台server。
Mininet CLI会把裸h1/h7参数替换成IP，因此--source/--destination值必须像上例加引号；py只求表达式，导入/赋值用px执行。Host.popen argv接口不经过这一CLI替换。
普通TCP rate是目标Linux逻辑数据段/s，实际值读TCP_INFO；high-rate-tcp rate是新连接尝试/s，不能混作PPS。
CLI一般默认high-rate50/s；这里显式10以沿用已验证IDS配置。低速用同模式rate1、duration10。
同run重复h8任务必须为每次预留不同source-port-start，至少增加ceil(rate*duration)，总端口限于20000..60999。
正常TCP目的必须h7；ICMP可选其他配置主机；非默认port需h7服务与client同时指定该port。Phase9已实测5002。
上述公开worker CLI在Phase11真实namespace复核ICMP3/3、正常TCP连接/20消息、逐连接模式2/2；完整高/低速与阻断恢复沿用Phase9/10原始证据。
手工server启动/停止调用同一已原生验证的公开API；操作前保留Python变量server至停止。

## 4. 推荐的一次完整功能集成与IDS验证

先退出手工拓扑并停止Ryu。每次使用新目录，以下时间戳只用于防覆盖，不进入计时公式：

```bash
cd "$PROJECT"
FUNCTIONAL_RESULTS="$PROJECT/Codes/results/functional-$(date +%Y%m%d-%H%M%S)"
sudo python3 Codes/experiment.py --mode functional --runs 5 --results-dir "$FUNCTIONAL_RESULTS"
```

functional只运行一次，--runs5不会创建五次功能演示。原入口拥有Ryu、网络、h7 server及workers，自动验证策略/MAC/CSV、低速无告警、高速ALERT、Barrier+实际DROP、h8阻断、合法h1、FlowRemoved与恢复，finally清理。
Phase10同一原入口已完整通过；不是此文档中新生成的实验结果。中断用Ctrl+C并等待cleanup结束，保留FAILED/INCOMPLETE原始目录，不填零或覆盖。

## 5. 五轮正式性能模式

```bash
cd "$PROJECT"
PERFORMANCE_RESULTS="$PROJECT/Codes/results/performance-$(date +%Y%m%d-%H%M%S)"
sudo python3 Codes/experiment.py --mode performance --runs 5 --results-dir "$PERFORMANCE_RESULTS"
```

冻结默认：W5、threshold5、poll2、reply1/grace3、low1/high10conn/s、normal10逻辑data segments/s、payload128、TCP5001、idle5/hard15、RTT5样本/5s上限。
每轮新Ryu/Mininet/server/MAC/IDS/监控/目录。仅恰好五个完整独立结果才发布均值与样本标准差；其他--runs数量属于试运行，不是有效五轮组。
Phase10已完成一组正式五轮；本阶段不为数字优化或缺截图重复运行该组。上述是后续获准重现时可用的实际接口。

## 6. 结果、CSV和真实监控图

每个指定results-dir下：runtime/<evaluation UUID>/functional或run_01..run_05；run_manifest、controller.log、controller_events.jsonl、experiment_events.jsonl、flow_stats.csv、port_stats.csv、monitoring_intervals.csv、security_events.csv（有告警才创建）、traffic JSON、run_result.json。
performance另有rtt_samples.csv、active_flow_series.json和task5/performance_runs.csv、performance_summary.csv。
离线绘图时，以下从同一shell上面已成功完成的functional目录查找实际run；若使用其他已完成运行，应设置其真实完整目录。有多个run混在一个CSV时必须指定真实run-id，不能猜：

```bash
python3 Codes/monitoring.py --help
RUNDIR=$(find "$FUNCTIONAL_RESULTS/runtime" -mindepth 2 -maxdepth 2 -type d -name functional -print -quit)
sudo python3 Codes/monitoring.py --results "$RUNDIR"
```

如目录由root生成，应使用sudo执行绘图。RUNDIR必须在当前部署Codes/results内，CLI会拒绝越界。
生成active_flows.svg与traffic_volume.svg；只用现有真实CSV，不生成样例回退。Source_Audit审计重建20张历史图均与原件一致。
Active是完整三交换机非table-miss条目之和；volume是各交换机host-facing RX字节增量/实际时间，不是唯一端到端应用吞吐。
标明每图run ID，不能用Task5性能CSV替代Task3独立流量图。缺测留空，图中断线，不补0。

## 7. 回归、权限和清理边界

```bash
python3 -m compileall -q Codes tests
python3 -m unittest discover -s tests -v
python3 Codes/traffic_generator.py --help
python3 Codes/tcp_server.py --help
python3 Codes/experiment.py --help
```

普通用户执行回归；不要用root创建其cache后让普通用户更新同一cache。测试中的stubs/mocks不构成网络证据。
`ss -ltnp`和`ip -o link show`可只读查看残留；OVS查询需要sudo：`sudo ovs-vsctl list-br`。
只停止自己持有的进程/网络；本VM原有断开legacy s1可以存在，它不等于本次网络残留。不要擅自删原有桥或杀系统服务。
正常关机：`sudo shutdown -h now`。快照由主机VBoxManage在poweroff确认后创建，不覆盖已有快照。

## 8. 必须保留的解释边界

TCP_INFO为逻辑段非物理网卡PPS；已测普通TCP偏差最高约11.25%，辅助末次pcap尾部不完整。rule_role辅助分类受限。
RTT包含首包；Detection含worker dispatch启动开销、窗口相位和确认宽限；Barrier时差是安装确认，不是首包阻断。
历史五轮来自OVS2.13.8/kernel-46，当前有限启动来自OVS2.13.8/kernel-139，不混称同一测量环境。
最终Report/Video/ZIP、成员理解与AI引用仍待完成；PDF p.5/p.6入口大小写冲突如实保留，唯一实际文件为小写experiment.py。
