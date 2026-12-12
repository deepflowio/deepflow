# 进程外 HotSpot JIT 符号化用户手册

## 1. 功能简介

进程外 HotSpot JIT 符号化（Agentless HotSpot JIT Symbolization）用于为普通 eBPF
On-CPU Profile 采集到的 HotSpot JIT 指令地址补全 Java 方法名、内联调用关系和可用的源码行号。
配置界面中的功能名称为“无 Agent HotSpot JIT 符号化”。

这里的“无 Agent”特指这条符号化路径不会向目标 JVM 注入或请求注入 Java Agent，
并不是不需要运行 deepflow-agent。deepflow-agent 在目标 JVM 进程外完成符号解析。

开启后的处理路径如下：

```text
HotSpot JVM 使用 -XX:+PreserveFramePointer
        ↓
eBPF bpf_get_stackid() 采集用户态调用栈 PC
        ↓
按初始化时缓存的 CodeHeap 范围分类
        ├─ CodeCache PC → 进程外读取 nmethod 和方法元数据
        │                 → 输出 Java 方法、内联帧和可用源码行号
        └─ 非 CodeCache → native-only BCC 符号缓存
                          → 解析 ELF/SO/native 地址
```

关闭时使用 v6.6 原有的 Java Agent 方式获取符号表：BCC 解析 Java 地址失败后设置进程的
`unknown_syms_found`，延迟任务按需请求 Java Agent 发布 `perf-<pid>.map`/`perf-<pid>.log`，
然后异步重建 BCC 符号缓存。

## 2. 功能特点

- 不向目标 HotSpot JVM 注入 Java Agent；
- 不依赖 `/tmp/perf-<pid>.map` 解析 HotSpot JIT 地址；
- 不暂停目标 JVM，通过 `process_vm_readv(2)` 在进程外读取所需元数据；
- Native 可执行文件和 SO 符号继续由 BCC 符号缓存解析；
- 支持把一个物理 PC 展开为多层 Java 内联帧；
- 在 HotSpot 元数据可用时输出源文件名和源码行号；
- OpenJ9 不使用本功能，继续使用原 Java Agent/perf-map 路径；
- 默认关闭，修改配置后必须重启 deepflow-agent。

本功能服务于普通 `ebpf.profile.on_cpu`，不新增独立的 Java Profile 采集控制面。

### 2.1 开关行为对照

`hotspot_symbolizer_enabled` 控制普通 eBPF On-CPU 使用哪一种 Java JIT 符号来源。
关闭该功能不表示停止 Java 符号化，而是恢复原来的 Java Agent/perf-map 方式。

| 配置和 JVM 类型 | 普通 eBPF On-CPU 的 Java 符号路径 | 是否由该路径请求 Java Agent |
| --- | --- | --- |
| `hotspot_symbolizer_enabled: false` | BCC miss → `unknown_syms_found` → Java Agent → perf-map/perf-log → BCC 符号缓存 | 是，遇到未解析 Java 地址后按需请求 |
| `hotspot_symbolizer_enabled: true`，HotSpot | 进程外读取 CodeCache 和 JVM 元数据 | 否 |
| `hotspot_symbolizer_enabled: true`，OpenJ9 | v6.6 原 Java Agent/perf-map 路径 | 是，遇到未解析 Java 地址后按需请求 |

## 3. 使用条件

启用前需要确认：

1. 目标进程使用 64 位小端架构上的 HotSpot JDK 7 或更高版本，并已加载可识别的
   `libjvm.so`；
2. deepflow-agent 能读取 `/proc/<pid>/maps`、目标进程对应的 `libjvm.so`，并具有调用
   `process_vm_readv(2)` 读取目标进程内存的权限；
3. 普通 eBPF On-CPU Profile 已启用，目标进程被 Process Matcher 的
   `ebpf.profile.on_cpu` feature 命中；
4. 建议使用 `-XX:+PreserveFramePointer` 启动 JVM，否则 `bpf_get_stackid()` 得到的 Java
   用户栈可能缺失或被截断；
5. deepflow-agent 与目标 JVM 位于同一台宿主机，并能正确访问目标进程的 PID 和挂载命名空间。

`-XX:+PreserveFramePointer` 改变的是栈回溯条件，不负责符号化。该参数应在 JVM 启动时设置，
修改后需要重启 JVM。

## 4. 配置方法

### 4.1 配置项

| 项目 | 内容 |
| --- | --- |
| 配置/UI 名称 | 无 Agent HotSpot JIT 符号化 |
| 英文名称 | Agentless HotSpot JIT Symbolization |
| 配置路径 | `inputs.proc.symbol_table.java.hotspot_symbolizer_enabled` |
| 类型 | `bool` |
| 默认值 | `false` |
| 生效方式 | 重启 deepflow-agent |

### 4.2 最小配置示例

下面示例开启普通 eBPF On-CPU Profile，选择进程名为 `java` 的进程，并启用进程外
HotSpot JIT 符号化：

```yaml
inputs:
  proc:
    process_matcher:
      - match_regex: '^java$'
        match_type: process_name
        only_in_container: false
        enabled_features:
          - ebpf.profile.on_cpu

    symbol_table:
      java:
        hotspot_symbolizer_enabled: true

  ebpf:
    profile:
      on_cpu:
        disabled: false
        sampling_frequency: 99
```

这段内容需要合并到现有 Agent Group 配置中，不要直接覆盖已有 Process Matcher 和其它配置。
生产环境建议使用业务 JAR、命令行或容器信息精确匹配目标 JVM，不要在未评估资源消耗前匹配
宿主机上的所有 Java 进程。

### 4.3 下发配置

找到 Agent Group：

```bash
deepflow-ctl agent-group list
```

导出并备份当前配置：

```bash
deepflow-ctl agent-group-config list <agent-group-id> -o yaml \
  > deepflow-agent-config.yaml
cp deepflow-agent-config.yaml deepflow-agent-config.yaml.backup
```

将第 4.2 节配置合并到文件后更新：

```bash
deepflow-ctl agent-group-config update <agent-group-id> \
  -f deepflow-agent-config.yaml
```

重新读取配置，确认服务端已保存：

```bash
deepflow-ctl agent-group-config list <agent-group-id> -o yaml
```

### 4.4 重启要求

该配置是冷启动配置。下发配置后必须重启 deepflow-agent，仅等待配置热更新不会切换符号源。
宿主机服务可使用实际部署环境对应的服务管理命令，例如：

```bash
systemctl restart deepflow-agent
systemctl is-active deepflow-agent
```

容器或 Kubernetes 部署应重启对应的 deepflow-agent 工作负载。启用本功能不要求重启目标 JVM；
只有新增 `-XX:+PreserveFramePointer` 时才需要重启 JVM。

## 5. 开启后的符号解析方式

### 5.1 初始化

deepflow-agent 为目标 HotSpot 进程独立、按需创建两个对象：

- 首次需要判断 PC 归属时创建 HotSpot JIT symbolizer；
- 确认遇到第一个非 CodeCache PC 时，才创建 BCC native symbol cache。

两者分别使用 `UNTRIED / CREATING / READY / FAILED` 状态，不会因为其中一个
正在创建或创建失败而重复创建另一个。每个对象在一个进程生命周期内最多尝试创建一次。
BCC native cache 会排除合成的 perf-map 模块，只解析 ELF、共享库、可执行文件和 vDSO。

HotSpot JIT symbolizer 会：

1. 从 `/proc/<pid>/maps` 定位 `libjvm.so`；
2. 读取并解析目标 JVM 对应的 `libjvm.so` ELF；
3. 读取 HotSpot 导出的 VMStructs 和 VMTypes，确定当前 JVM 的内部结构布局；
4. 读取 CodeHeap 范围；
5. 建立该 PID 专用的有界 nmethod 代际缓存；每个代际拥有自己的 Symbol、Method 和 JIT 元数据。

如果 HotSpot JIT symbolizer 创建失败，本次进程生命周期内不会循环重试，日志会出现：

```text
Create HotSpot JIT symbolizer failed, pid=<pid>; will not retry.
```

修复权限或兼容性问题后，需要让目标 JVM 形成新的进程生命周期，或者重启 deepflow-agent，
才能重新创建解析器。

### 5.2 单个 PC 的解析顺序

对普通 `bpf_get_stackid()` 采集到的每个用户态 PC：

1. 用 HotSpot JIT symbolizer 初始化时保存的 CodeHeap 范围做无锁比较；该判断不读取目标内存；
2. PC 位于 CodeCache 时直接解析 CodeBlob/nmethod，不查询 BCC，也不回退 perf-map；
3. nmethod 解析 Method、debug scope、BCI、内联关系和行号表，再写入 folded stack；
4. PC 不位于 CodeCache 时，才查询 BCC native symbol cache；
5. BCC 只解析 ELF/SO/native 模块，不把 `perf-<pid>.map` 加入这个 cache；
6. 两条路径都未得到结果时，保留 Native 模块占位符或输出 Unknown。

即使运行期间其它工具创建了 `perf-<pid>.map`，文件也不会被删除，HotSpot 模式的 BCC
native cache 也不会加载它。resolver 仍保留 perf-map 命中拒绝检查，作为旧 cache 或异常
链接场景下的防御，避免同时混用两个 Java 符号源。

### 5.3 内联帧和行号输出

一个物理 PC 可能对应多个 Java 逻辑帧。最终字符串按“最外层；中间层；最内层”排列：

```text
com.foo.Main.run[Main.java:15];com.foo.Service.execute[Service.java:87];com.foo.Service.parse[Service.java:42]
```

每一层方法名、文件名中的分号都会被替换，只有帧边界使用 `;`，因此单层内容不会意外破坏
folded stack 格式。

只有 HotSpot 元数据中存在 SourceFile 和 LineNumberTable 时才会输出 `[文件名:行号]`。
解释器 CodeBlob 只能识别为解释器代码区域，原始 PC 本身不能确定具体 Method/BCI，因此不能保证
得到与 JIT nmethod 相同的方法和行号信息。

### 5.4 JIT 代码变化和缓存一致性

普通 `bpf_get_stackid()` 只保存 PC，不保存 HotSpot `compile_id`。解析器以一个 nmethod
代际作为缓存和失效单位：

- nmethod fingerprint 包含地址、`compile_id`、根 `Method*`、代码范围、OSR BCI（若当前
  JDK 导出）以及 metadata/scopes 数据位置；
- 每个 nmethod 代际拥有独立的 Method 和 Symbol 子缓存，不在不同 nmethod 之间按目标地址共享；
- 解码前后重新读取 fingerprint，并再次确认 PC 仍映射到同一 CodeBlob；
- 只有前后校验一致才提交本轮新增的 Method/Symbol；发生变化时整项丢弃；
- 缓存按完整 nmethod 代际执行 LRU 淘汰；每个目标 JVM 最多保留 4096 个代际、保守估算的
  缓存数据最多 64 MiB。计重包含数据内容、HashMap 当前容量以及 Arc、Box 和 LRU 节点的分配
  余量。被淘汰代际的 Method、Symbol、行号表和 scopes 数据一起释放。由于内存分配器碎片等
  无法在这里精确计量，64 MiB 是缓存预算，不等同于进程 RSS 的严格上限或精确增量。

因此，类卸载后即使 HotSpot 复用了相同的 Method/Symbol 地址，新 nmethod 也不会命中旧代际的
内容。已经卸载但后续没有再次查询的旧 nmethod 可能作为冷缓存暂时保留，达到容量上限、LRU
淘汰或进程 symbolizer 销毁时释放；它不会参与其它代际的解析。

该机制可以检测“解析过程中发生变化”和“当前地址的 nmethod fingerprint 已变化”。但采样记录
本身没有 JIT 代际，如果 CodeCache 地址在采样完成后、用户态开始解析前已经被回收并分配给另一
个 nmethod，解析器无法恢复该 PC 在采样时刻对应的历史版本。因此结果不能宣称在所有 JIT 地址
复用场景下绝对正确。缩短采样到符号化之间的排队时间、避免处理队列长期积压，可以降低这个窗口。

## 6. perf-map/perf-log 生命周期

`/tmp` 是共享目录，`perf-<数字PID>.map` 和 `perf-<数字PID>.log` 可能由 perf-map-agent、
deepflow-agent 的原 Java Agent 路径或其它工具维护。开启本功能时，deepflow-agent 启动不会全局删除
这些公开文件；关闭本功能时保留 v6.6 原有的启动清理行为。

- 关闭本功能：原 Java Agent 路径在需要时重新生成当前 JVM 的 perf-map/perf-log；
- 开启本功能：HotSpot CodeCache 路径不会生成、重建、读取或删除这两类公开文件；
- OpenJ9：仍使用原 Java Agent/perf-map 路径；
- 其它外部工具仍可能生成自己的文件。

因此，开启后是否存在 `/tmp/perf-<pid>.map` 取决于其它功能或工具，不能单独作为本功能
是否生效的证明。

## 7. 生效验证

### 7.1 确认配置和进程

```bash
deepflow-ctl agent-group-config list <agent-group-id> -o yaml \
  | grep -A 3 hotspot_symbolizer_enabled

pgrep -a deepflow-agent
pgrep -a java
```

确认目标 JVM 含帧指针参数：

```bash
tr '\0' ' ' </proc/<java-pid>/cmdline
```

输出中应包含：

```text
-XX:+PreserveFramePointer
```

### 7.2 检查 JVM 类型

```bash
grep -E 'libjvm\.so|libopenj9|libj9vm' /proc/<java-pid>/maps
```

- 出现 `libjvm.so`：通常为 HotSpot，可使用本功能；
- 出现 `libopenj9` 或 `libj9vm`：识别为 OpenJ9，继续走 Agent/perf-map；
- 都不存在：目标可能尚未完成 JVM 初始化，或者不是当前支持的 JVM。

首次完整扫描未发现 JVM 库时，分类会由采样触发、以至少 30 秒的间隔最多复查 3 次。复查期间
UNKNOWN 进程只使用普通 Native 符号路径，不会请求 Java Agent；3 次完整复查仍未识别后停止扫描，
直到该 PID 的进程缓存因新的进程生命周期而重建。无法完整读取 `maps` 时仍按 30 秒间隔重试。

### 7.3 检查日志

Debug 日志中成功创建时可看到：

```text
created HotSpot JIT symbolizer for PID <pid> (JDK <version>, <count> CodeHeap ranges)
```

失败时重点搜索：

```text
failed to create HotSpot JIT symbolizer
Create HotSpot JIT symbolizer failed
panic while creating HotSpot JIT symbolizer
```

### 7.4 检查 Profile 输出

在 On-CPU Profile 或火焰图中确认：

- Java PC 不再大面积显示为 Unknown；
- 能看到完整的 Java 类名和方法名；
- 存在真实 JIT 内联时，一个物理 PC 可以展开成多个以分号分隔的逻辑帧；
- 有行号元数据时显示 `[Source.java:line]`；
- libc、libjvm 和业务 Native SO 仍由原 Native 符号路径解析。

测试 JVM 如果使用了 `-XX:MaxInlineLevel=0`，JIT 内联被关闭，看不到多个内联帧属于预期结果，
不能据此判断符号化失败。

## 8. 开启前后 120 秒监控对比

### 8.1 测试条件

本节数据采集于 2026-10-16，目的是观察该功能的短期 CPU 和 RSS 影响，不代表所有生产环境。

| 项目 | 测试条件 |
| --- | --- |
| 主机 | 8 个逻辑 CPU，Linux 4.19.17 |
| JVM | HotSpot Java 8u382，PID 602 |
| JVM 内存参数 | `-Xms64m -Xmx64m` |
| JVM 栈参数 | `-XX:+PreserveFramePointer` |
| 其它测试参数 | `-XX:MaxInlineLevel=0 -XX:CompileThreshold=100` |
| Java 负载 | 深调用栈 CPU 负载，目标约占用单个逻辑 CPU 的 50% |
| 主对比采样 | 120 秒，5 秒一个窗口，共 24 个样本 |
| CPU 口径 | 单个逻辑 CPU 为 100% |
| 内存口径 | 进程 RSS；线程与 deepflow-agent 共享地址空间 |

本次采用相邻的“关闭后重启”和“开启后重启”两轮数据。关闭状态使用原 Java Agent/perf-map
符号表路径，开启状态使用进程外 CodeCache 符号化路径。关闭状态采样时间为
16:22:53～16:24:53，开启状态采样时间为 16:40:15～16:42:15，均为 CST。
功能是冷启动配置，因此两轮都重新启动了 deepflow-agent：关闭状态 Agent PID 为 32011，
开启状态 Agent PID 为 15629；对应的 `oncpu_reader-0` TID 分别为 32318 和 15943。

### 8.2 功能关闭：Java Agent/perf-map 方式

| 目标 | CPU 最小/平均/最大 | RSS 最小/平均/最大 |
| --- | ---: | ---: |
| Java 8u382，PID 602 | 49.2% / 49.48% / 49.8% | 27.75 / 27.75 / 27.75 MiB |
| deepflow-agent，PID 32011 | 3.0% / 3.62% / 5.0% | 323.52 / 325.86 / 328.75 MiB |
| `oncpu_reader-0`，TID 32318 | 0.4% / 0.64% / 0.8% | 与 Agent 共享内存 |

### 8.3 功能开启：进程外 CodeCache 方式

| 目标 | CPU 最小/平均/最大 | RSS 最小/平均/最大 |
| --- | ---: | ---: |
| Java 8u382，PID 602 | 49.2% / 49.45% / 49.6% | 28.11 / 28.11 / 28.11 MiB |
| deepflow-agent，PID 15629 | 3.0% / 3.97% / 5.2% | 321.10 / 323.22 / 325.75 MiB |
| `oncpu_reader-0`，TID 15943 | 0.8% / 0.99% / 1.2% | 与 Agent 共享内存 |

### 8.4 平均值对比

| 指标 | Java Agent/perf-map 方式 | 进程外 CodeCache 方式 | 变化 |
| --- | ---: | ---: | ---: |
| Java 平均 CPU | 49.48% | 49.45% | -0.03 个百分点，基本不变 |
| Java 平均 RSS | 27.75 MiB | 28.11 MiB | +0.36 MiB |
| deepflow-agent 平均 CPU | 3.62% | 3.97% | +0.35 个百分点 |
| `oncpu_reader-0` 平均 CPU | 0.64% | 0.99% | +0.35 个百分点 |
| deepflow-agent 平均 RSS | 325.86 MiB | 323.22 MiB | -2.64 MiB |

### 8.5 数据结论

- 在本测试负载下，目标 Java 进程的平均 CPU 基本不变；RSS 增加 0.36 MiB，属于小幅波动；
- deepflow-agent 与 `oncpu_reader-0` 的平均 CPU 均增加约 0.35 个百分点，新增工作主要体现在
  On-CPU 数据读取和用户态符号化线程；
- Agent 平均 RSS 开启后低 2.64 MiB，但两轮均重启了 Agent，进程运行时间、缓存热度和内部状态
  不完全相同，不能把该差异解释为本功能节省了内存；
- 本结果只用于短期性能观察，生产部署仍应按 JVM 数量、采样频率、JIT 活跃度和栈深度进行
  更长时间的容量测试。

## 9. 复现监控

先定位目标 PID 和线程：

```bash
java_pid=$(pgrep -n java)
agent_pid=$(pgrep -xo deepflow-agent)

ps -p "$java_pid,$agent_pid" -o pid,comm,%cpu,%mem,rss,args
ps -T -p "$agent_pid" -o pid,tid,comm,%cpu,rss \
  | grep oncpu_reader-0
```

使用 `pidstat` 并行采集进程和线程，5 秒一个窗口，共 24 个样本：

```bash
pidstat -h -u -r -p "$java_pid,$agent_pid" 5 24 >process.pidstat &
process_sampler=$!

pidstat -h -t -u -p "$agent_pid" 5 24 >thread.pidstat &
thread_sampler=$!

wait "$process_sampler"
wait "$thread_sampler"
```

对比测试应保持以下条件一致：

- 同一个 JVM、同一份 Java 负载和相同 JVM 参数；
- 相同 On-CPU 采样频率和 Process Matcher；
- 相同采样时长、时间窗口与 CPU 计算口径；
- 记录 Agent 重启后的运行时间；
- 至少进行一轮预热，并将短期测试扩展为数小时或更长时间；
- 分别记录 Java、deepflow-agent、`oncpu_reader-0` 和整机 CPU/内存。

## 10. 常见问题

### 10.1 还需要 Java Agent SO 吗？

不需要。普通 eBPF On-CPU 的 HotSpot JIT 符号化不需要向 JVM 注入 Java Agent SO。
其它外部工具仍可能自行 attach Agent。

### 10.2 会生成 `perf-<pid>.map` 吗？

本功能本身不会生成。它直接读取 HotSpot CodeCache 和元数据，也不会删除共享目录中已有的
perf-map/perf-log。OpenJ9 的原 Java Agent 路径或外部工具仍可能生成这些文件。

### 10.3 Native 地址怎么解析？

先用本地 CodeHeap 范围区分地址。CodeCache 地址直接交给 HotSpot；非 CodeCache 地址才由
native-only BCC symbol cache 解析。该 cache 不加载 perf-map，但仍保留 libc、libjvm、业务
SO、可执行文件和 vDSO 的 Native 符号解析。

### 10.4 为什么仍然出现 Unknown？

常见原因包括：

- JVM 没有使用 `-XX:+PreserveFramePointer`，栈本身没有被完整采集；
- 目标是 OpenJ9 或当前无法识别的 JVM；
- deepflow-agent 没有跨进程读内存权限；
- 目标进程退出，或 PID 已复用；
- PC 不属于 HotSpot CodeCache，也无法由 BCC 解析；
- JIT 元数据在解析过程中变化，本次结果被主动丢弃；
- 解析器首次创建失败，同一进程对象不会自动重试；
- 目标进程没有被 `ebpf.profile.on_cpu` Process Matcher 命中。

### 10.5 为什么没有文件名或行号？

只有 nmethod 的方法元数据和行号表可用时才能输出文件名、BCI 对应的源码行号。解释器地址、
缺少 LineNumberTable 的 class、非 nmethod CodeBlob 或 JIT 元数据变化时，可能只有方法/CodeBlob
名称，没有源码位置。

### 10.6 为什么看不到内联展开？

只有 HotSpot 实际执行了 JIT 内联，并且 nmethod 保留对应 debug scope 时才有多层内联帧。
例如 `-XX:MaxInlineLevel=0` 会关闭方法内联，此时每个 PC 不会产生预期的多层 Java 逻辑帧。

## 11. 回滚

将配置恢复为：

```yaml
inputs:
  proc:
    symbol_table:
      java:
        hotspot_symbolizer_enabled: false
```

然后重启 deepflow-agent。回滚后，普通 eBPF On-CPU 的 Java Unknown 地址恢复到原来的
`unknown_syms_found`、Java Agent、perf-map 和异步 BCC 符号缓存刷新路径。

## 12. 已知边界

- 当前功能仅用于 HotSpot CodeCache，不用于 OpenJ9；
- 当前解析器固定读取 64 位指针和小端 HotSpot 元数据，最低支持 JDK 7；
- 依赖目标 JVM 可识别的内部布局和导出 VMStructs/VMTypes；
- 不能为采样记录补回不存在的 `compile_id`，极端地址复用场景存在历史归属不确定性；
- 解释器 PC 不能像 nmethod 一样保证解析到具体 Method/BCI；
- 创建失败后当前进程对象不自动重试；
- 符号化发生在用户态，JVM 数量、采样频率、栈深度、JIT 活跃度和 inline 层数都会影响
  deepflow-agent CPU；
- 本文的 120 秒数据是特定测试环境实测，不应直接替代生产容量评估。
