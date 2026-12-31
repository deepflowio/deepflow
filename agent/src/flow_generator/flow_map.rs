/*
 * Copyright (c) 2024 Yunshan Networks
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use std::{
    boxed::Box,
    cell::RefCell,
    collections::HashSet,
    mem,
    net::Ipv4Addr,
    num::{NonZeroU32, NonZeroUsize},
    rc::Rc,
    str::FromStr,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        Arc, Weak,
    },
    time::{Duration, SystemTime},
};

use ahash::AHashMap;
use log::{debug, warn};
use lru::LruCache;
use pnet::packet::icmp::IcmpTypes;

use super::{
    app_table::AppTable,
    error::Error,
    flow_state::{StateMachine, StateValue},
    perf::{tcp::TcpPerf, FlowLog, FlowPerfCounter, L7ProtocolChecker},
    pool::MemoryPool,
    protocol_logs::{
        sql::{ObfuscateCache, OBFUSCATE_CACHE_SIZE},
        AppProto, MetaAppProto,
    },
    service_table::{ServiceKey, ServiceTable},
    FlowMapKey, FlowNode, FlowState, FlowTimeout, COUNTER_FLOW_ID_MASK, FLOW_METRICS_PEER_DST,
    FLOW_METRICS_PEER_SRC, QUEUE_BATCH_SIZE, SERVICE_TABLE_IPV4_CAPACITY,
    SERVICE_TABLE_IPV6_CAPACITY, STATISTICAL_INTERVAL, THREAD_FLOW_ID_MASK, TIMER_FLOW_ID_MASK,
    TIME_UNIT,
};

use crate::{
    collector::types::MiniFlow,
    common::{
        ebpf::EbpfType,
        endpoint::{EndpointData, EndpointDataPov, EndpointInfo, EPC_DEEPFLOW, EPC_INTERNET},
        enums::{CaptureNetworkType, EthernetType, HeaderType, IpProtocol, TcpFlags},
        flow::{
            CloseType, Flow, FlowKey, FlowMetricsPeer, FlowPerfStats, L4Protocol, L7PerfStats,
            L7Protocol, L7Stats, PacketDirection, SignalSource, TunnelField,
        },
        l7_protocol_info::{L7ProtocolInfo, L7ProtocolInfoInterface},
        l7_protocol_log::{
            L7ParseResult, L7PerfCache, L7PerfCacheCounter, L7ProtocolBitmap, L7ProtocolParser,
            L7ProtocolParserInterface,
        },
        lookup_key::LookupKey,
        meta_packet::{MetaPacket, MetaPacketTcpHeader, ProtocolData},
        tagged_flow::TaggedFlow,
        tap_port::TapPort,
        Timestamp,
    },
    config::{
        handler::{CollectorConfig, LogParserConfig, PluginConfig},
        FlowConfig, ModuleConfig, UserConfig,
    },
    metric::document::TapSide,
    plugin::wasm::WasmVm,
    policy::{Policy, PolicyGetter},
    process_gpid::{ProcessGpidLookup, ProcessGpidTable},
    rpc::get_timestamp,
    utils::stats::{self, Countable, StatsOption},
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::{config::handler::EbpfConfig, plugin::c_ffi::SoPluginFunc};
use public::{
    buffer::{Allocator, BatchedBox},
    counter::{Counter, CounterType, CounterValue, RefCountable},
    debug::QueueDebugger,
    l7_protocol::{L7ProtocolEnum, LogMessageType},
    packet::SECONDS_IN_MINUTE,
    proto::agent::AgentType,
    queue::{self, DebugSender, Receiver},
    utils::net::MacAddr,
};

use packet_segmentation_reassembly::PacketSegmentationReassembly;
use packet_sequence_block::PacketSequenceBlock;

const DEFAULT_SOCKET_CLOSE_TIMEOUT: Timestamp = Timestamp::from_secs(1);

pub struct Config<'a> {
    pub flow: &'a FlowConfig,
    pub log_parser: &'a LogParserConfig,
    pub collector: &'a CollectorConfig,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub ebpf: Option<&'a EbpfConfig>, // TODO: We only need its epc_id，epc_id is not only useful for ebpf, consider moving it to FlowConfig
}

struct PluginStats<'a> {
    id: u32,
    plugin_name: &'a str,
    plugin_type: &'static str,
    export_func: &'static str,
}

impl stats::Module for PluginStats<'_> {
    fn name(&self) -> &'static str {
        "plugin"
    }

    fn tags(&self) -> Vec<StatsOption> {
        vec![
            StatsOption::Tag("id", self.id.to_string()),
            StatsOption::Tag("plugin_name", self.plugin_name.to_owned()),
            StatsOption::Tag("plugin_type", self.plugin_type.to_owned()),
            StatsOption::Tag("export_func", self.export_func.to_owned()),
        ]
    }
}

struct AllocatorStats {
    id: u32,
    obj_type: &'static str,
}

impl stats::Module for AllocatorStats {
    fn name(&self) -> &'static str {
        "allocator"
    }

    fn tags(&self) -> Vec<StatsOption> {
        vec![
            StatsOption::Tag("id", self.id.to_string()),
            StatsOption::Tag("type", self.obj_type.to_owned()),
        ]
    }
}

struct BufferedSender<T: std::fmt::Debug> {
    queue: DebugSender<T>,

    limit: usize,
    buffer: Vec<T>,

    stats_counter: Arc<FlowMapCounter>,
}

impl<T: std::fmt::Debug> BufferedSender<T> {
    fn new(queue: DebugSender<T>, limit: usize, stats_counter: Arc<FlowMapCounter>) -> Self {
        Self {
            queue,
            limit,
            stats_counter,
            buffer: Vec::with_capacity(limit),
        }
    }

    fn send(&mut self, item: T) {
        if self.buffer.len() >= self.limit {
            self.flush();
        }
        self.buffer.push(item);
    }

    fn flush(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        if let Err(e) = self.queue.send_all(&mut self.buffer) {
            warn!(
                "FlowMap push to {} queue failed: {:?}",
                std::any::type_name::<T>(),
                e
            );
            self.stats_counter
                .drop_by_queue
                .fetch_add(self.buffer.len() as u64, Ordering::Relaxed);
            self.buffer.clear();
        }
    }
}
// not thread-safe
pub struct FlowMap {
    // The original std HashMap uses SipHash-1-3 and is slow.
    // Use ahash for better performance.
    //
    //     https://github.com/tkaitchuck/aHash/blob/master/FAQ.md#how-is-ahash-so-fast
    //
    // Strangely, using AES reduces performance.
    node_map: Option<(
        AHashMap<FlowMapKey, Vec<Box<FlowNode>>>,
        Vec<HashSet<FlowMapKey>>,
    )>,
    id: u32,
    state_machine_master: StateMachine,
    state_machine_slave: StateMachine,
    service_table: ServiceTable,
    app_table: AppTable,
    policy_getter: PolicyGetter,
    process_gpid: ProcessGpidLookup,
    start_time: Duration,    // 时间桶中的最早时间
    start_time_in_unit: u64, // 时间桶中的最早时间，以TIME_SLOT_UNIT为单位
    hash_slots: usize,
    time_window_size: usize,
    total_flow: usize,
    time_set_slot_size: usize,
    capacity: usize,
    size: isize,

    tagged_flow_allocator: Allocator<TaggedFlow>,
    l7_stats_allocator: Allocator<L7Stats>,

    tflow_output: Option<BufferedSender<Arc<BatchedBox<TaggedFlow>>>>,
    l7_stats_output: BufferedSender<BatchedBox<L7Stats>>,
    l7_log_output: BufferedSender<AppProto>,
    pseq_output: Option<BufferedSender<Box<PacketSequenceBlock>>>, // Enterprise Edition Feature: packet-sequence

    last_queue_flush: Duration,

    perf_cache: Rc<RefCell<L7PerfCache>>,
    flow_perf_counter: Arc<FlowPerfCounter>,
    ntp_diff: Arc<AtomicI64>,
    stats_counter: Arc<FlowMapCounter>,
    system_time: Duration,

    l7_protocol_checker: L7ProtocolChecker,

    time_key_buffer: Option<Vec<(u64, FlowMapKey)>>,

    // for change detection
    plugin_digest: u64,
    wasm_vm: Rc<RefCell<Option<WasmVm>>>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    so_plugin: Rc<RefCell<Option<Vec<SoPluginFunc>>>>,

    tcp_perf_pool: MemoryPool<TcpPerf>,
    flow_node_pool: MemoryPool<FlowNode>,

    stats_collector: Arc<stats::Collector>,

    obfuscate_cache: Option<ObfuscateCache>,
}

impl FlowMap {
    const MICROS_IN_SECONDS: u64 = 1_000_000;

    pub fn refresh_process_gpid(&mut self) {
        self.process_gpid.refresh();
    }

    #[inline]
    fn lookup_process_gpid(&mut self, meta_packet: &MetaPacket, node: &mut FlowNode) {
        if meta_packet.signal_source != SignalSource::Packet {
            return;
        }
        let Some(trace_info) = meta_packet.trace_info else {
            return;
        };
        let source = &mut node.tagged_flow.flow.flow_metrics_peers
            [meta_packet.lookup_key.direction as usize];
        if source.gpid == 0 {
            source.gpid = self.process_gpid.lookup(trace_info);
        }
    }

    pub fn new(
        id: u32,
        output_queue: Option<DebugSender<Arc<BatchedBox<TaggedFlow>>>>,
        l7_stats_output_queue: DebugSender<BatchedBox<L7Stats>>,
        policy_getter: PolicyGetter,
        process_gpid_table: ProcessGpidTable,
        app_proto_log_queue: DebugSender<AppProto>,
        ntp_diff: Arc<AtomicI64>,
        config: &FlowConfig,
        packet_sequence_queue: Option<DebugSender<Box<PacketSequenceBlock>>>, // Enterprise Edition Feature: packet-sequence
        stats_collector: Arc<stats::Collector>,
        from_ebpf: bool,
    ) -> Self {
        let perf_cache = L7PerfCache::new(config.rrt_cache_capacity as usize);
        let flow_perf_counter = Arc::new(FlowPerfCounter::default());
        let stats_counter = Arc::new(FlowMapCounter::new(perf_cache.counters()));
        let packet_sequence_enabled = config.packet_sequence_flag > 0 && !from_ebpf;
        let time_window_size = {
            let max_timeout = config.flow_timeout.max;
            let size = config.packet_delay.as_secs() + max_timeout.as_secs() + 1;
            size.next_power_of_two() as usize
        };

        stats_collector.register_countable(
            &stats::SingleTagModule("flow-map", "id", id),
            Countable::Ref(Arc::downgrade(&stats_counter) as Weak<dyn RefCountable>),
        );

        stats_collector.register_countable(
            &stats::SingleTagModule("flow-perf", "id", id),
            Countable::Ref(Arc::downgrade(&flow_perf_counter) as Weak<dyn RefCountable>),
        );
        let system_time = get_timestamp(ntp_diff.load(Ordering::Relaxed));
        let start_time = system_time - config.packet_delay - Duration::from_secs(1);
        let time_set_slot_size = config.hash_slots as usize / time_window_size;

        Self {
            node_map: Some((
                AHashMap::with_capacity(config.hash_slots as usize),
                vec![HashSet::with_capacity(time_set_slot_size); time_window_size],
            )),
            id,
            state_machine_master: StateMachine::new_master(&config.flow_timeout),
            state_machine_slave: StateMachine::new_slave(&config.flow_timeout),
            service_table: ServiceTable::new(
                SERVICE_TABLE_IPV4_CAPACITY,
                SERVICE_TABLE_IPV6_CAPACITY,
                &config.server_ports,
            ),
            app_table: AppTable::new(
                config.l7_protocol_inference_max_fail_count,
                config.l7_protocol_inference_ttl,
                config.l7_protocol_inference_whitelist.clone(),
            ),
            policy_getter,
            process_gpid: process_gpid_table.new_lookup(id, &stats_collector),
            start_time,
            start_time_in_unit: start_time.as_secs(),
            hash_slots: config.hash_slots as usize,
            time_window_size,
            total_flow: 0,
            time_set_slot_size,
            tagged_flow_allocator: {
                let n = (config.batched_buffer_size_limit - 1) / mem::size_of::<TaggedFlow>();
                let allocator = Allocator::new(n.max(1));
                stats_collector.register_countable(
                    &AllocatorStats {
                        id,
                        obj_type: "TaggedFlow",
                    },
                    Countable::Ref(allocator.counter()),
                );
                allocator
            },
            l7_stats_allocator: {
                let n = (config.batched_buffer_size_limit - 1) / mem::size_of::<L7Stats>();
                let allocator = Allocator::new(n.max(1));
                stats_collector.register_countable(
                    &AllocatorStats {
                        id,
                        obj_type: "L7Stats",
                    },
                    Countable::Ref(allocator.counter()),
                );
                allocator
            },
            tflow_output: output_queue
                .map(|q| BufferedSender::new(q, QUEUE_BATCH_SIZE, stats_counter.clone())),
            l7_stats_output: BufferedSender::new(
                l7_stats_output_queue,
                QUEUE_BATCH_SIZE,
                stats_counter.clone(),
            ),
            l7_log_output: BufferedSender::new(
                app_proto_log_queue,
                QUEUE_BATCH_SIZE,
                stats_counter.clone(),
            ),
            pseq_output: match packet_sequence_queue {
                Some(q) if packet_sequence_enabled => Some(BufferedSender::new(
                    q,
                    QUEUE_BATCH_SIZE,
                    stats_counter.clone(),
                )),
                _ => None,
            },
            last_queue_flush: Duration::ZERO,
            perf_cache: Rc::new(RefCell::new(perf_cache)),
            flow_perf_counter,
            ntp_diff,
            stats_counter,
            system_time,
            l7_protocol_checker: L7ProtocolChecker::new(
                &config.l7_protocol_enabled_bitmap,
                &config
                    .l7_protocol_parse_port_bitmap
                    .iter()
                    .filter_map(|(name, bitmap)| {
                        L7ProtocolParser::try_from(name.as_ref())
                            .ok()
                            .map(|p| (p.protocol(), bitmap.clone()))
                    })
                    .collect(),
            ),
            time_key_buffer: None,
            plugin_digest: 0, // force initial load
            wasm_vm: Default::default(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            so_plugin: Default::default(),
            tcp_perf_pool: MemoryPool::new(config.memory_pool_size),
            flow_node_pool: MemoryPool::new(config.memory_pool_size),
            obfuscate_cache: if config.obfuscate_enabled_protocols != L7ProtocolBitmap::default() {
                Some(Rc::new(RefCell::new(LruCache::new(
                    NonZeroUsize::new(OBFUSCATE_CACHE_SIZE).unwrap(),
                ))))
            } else {
                None
            },
            stats_collector,
            capacity: config.flow_capacity() as usize,
            size: 0,
        }
    }

    fn load_plugins(&mut self, config: &PluginConfig) {
        if self.plugin_digest == config.digest {
            return;
        }
        self.plugin_digest = config.digest;

        // although stats::Counter auto removes obsolete referenced countables
        // on counter registration and routine reports, it might be delayed because
        // FlowLog can hold these references
        if let Some(vm) = self.wasm_vm.take() {
            let counters = vm
                .counters()
                .into_iter()
                .map(|info| PluginStats {
                    id: self.id,
                    plugin_name: info.plugin_name,
                    plugin_type: info.plugin_type,
                    export_func: info.function_name,
                })
                .collect::<Vec<_>>();
            self.stats_collector
                .deregister_countables(counters.iter().map(|c| c as &dyn stats::Module));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(ps) = self.so_plugin.take() {
            let mut counters = vec![];
            for p in ps.iter() {
                p.counters_in(&mut counters);
            }
            let counters = counters
                .into_iter()
                .map(|info| PluginStats {
                    id: self.id,
                    plugin_name: info.plugin_name,
                    plugin_type: info.plugin_type,
                    export_func: info.function_name,
                })
                .collect::<Vec<_>>();
            self.stats_collector
                .deregister_countables(counters.iter().map(|c| c as &dyn stats::Module));
        }

        debug!("reload plugins");

        let wasm_vm = if config.wasm_plugins.is_empty() {
            None
        } else {
            let vm = WasmVm::new(&config.wasm_plugins);
            if vm.is_empty() {
                None
            } else {
                for counter in vm.counters() {
                    self.stats_collector.register_countable(
                        &PluginStats {
                            id: self.id,
                            plugin_name: counter.plugin_name,
                            plugin_type: counter.plugin_type,
                            export_func: counter.function_name,
                        },
                        counter.counter,
                    );
                }
                Some(vm)
            }
        };

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let so_plugins = {
            let plugins = config
                .so_plugins
                .iter()
                .filter_map(|(name, prog)| {
                    match crate::plugin::shared_obj::load_plugin(prog.as_slice(), name) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            warn!("load so plugin {} fail: {}", name, e);
                            None
                        }
                    }
                })
                .collect::<Vec<SoPluginFunc>>();
            if plugins.is_empty() {
                None
            } else {
                let mut counters = vec![];
                for p in plugins.iter() {
                    p.counters_in(&mut counters);
                }
                for counter in counters {
                    self.stats_collector.register_countable(
                        &PluginStats {
                            id: self.id,
                            plugin_name: counter.plugin_name,
                            plugin_type: counter.plugin_type,
                            export_func: counter.function_name,
                        },
                        counter.counter,
                    );
                }
                Some(plugins)
            }
        };

        #[cfg(target_os = "linux")]
        log::info!(
            "loaded {} wasm and {} so plugins",
            wasm_vm.as_ref().map(|vm| vm.len()).unwrap_or_default(),
            so_plugins.as_ref().map(|so| so.len()).unwrap_or_default(),
        );
        #[cfg(target_os = "windows")]
        log::info!(
            "loaded {} wasm plugins",
            wasm_vm.as_ref().map(|vm| vm.len()).unwrap_or_default()
        );
        self.wasm_vm.replace(wasm_vm);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.so_plugin.replace(so_plugins);

        // remove all l7_stats and l7_log_parser in existing flow nodes that is of type Custom
        if let Some((nodes, _)) = self.node_map.as_mut() {
            for node_vecs in nodes.values_mut() {
                for node in node_vecs.iter_mut() {
                    node.reset_on_plugin_reload();
                }
            }
        }
        // remove protocol cache
        self.app_table.clear();
    }

    // sort nodes by swapping timed out nodes to right
    // the result will be like:
    //     nodes: [A1, A4, A3, A2, A5, B4, B1, B2, B3]
    //     A refers to nodes after time_in_unit or not timed out
    //     B refers to nodes timed out
    // returned index will be the first timed out node in nodes
    fn sort_nodes_by_timeout(
        nodes: &mut Vec<Box<FlowNode>>,
        timestamp: Duration,
        time_in_unit: u64,
    ) -> usize {
        let mut left = 0 as isize;
        let mut right = nodes.len() as isize - 1;

        while left <= right {
            let node = &nodes[left as usize];

            // find first timeout node from left
            let timeout = node.recent_time + node.timeout;
            if node.timestamp_key > time_in_unit || timestamp < timeout {
                // not timeout
                left += 1;
                continue;
            }

            // find first not timeout node from right
            while left <= right {
                let node = &nodes[right as usize];
                let timeout = node.recent_time + node.timeout;
                if node.timestamp_key > time_in_unit || timestamp < timeout {
                    break;
                }
                right -= 1;
            }

            // swap nodes
            if left < right {
                nodes.swap(left as usize, right as usize);
                left += 1;
                right -= 1;
            }
        }
        left as usize
    }

    pub fn inject_flush_ticker(&mut self, config: &Config, mut timestamp: Duration) -> bool {
        let is_tick = timestamp.is_zero();
        if is_tick {
            timestamp = get_timestamp(self.ntp_diff.load(Ordering::Relaxed));
        } else if timestamp < self.start_time {
            self.stats_counter
                .drop_by_window
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }

        let flow_config = &config.flow;

        // FlowMap 时间窗口无法推动
        if timestamp - flow_config.packet_delay - TIME_UNIT < self.start_time {
            return true;
        }

        self.system_time = if is_tick {
            timestamp
        } else {
            // calculate packet delay only when window will be pushed forward
            // to avoid calling `get_timestamp` for each packet
            let ts = get_timestamp(self.ntp_diff.load(Ordering::Relaxed));
            self.stats_counter.packet_delay.fetch_max(
                ts.as_nanos() as i64 - timestamp.as_nanos() as i64,
                Ordering::Relaxed,
            );
            ts
        };

        self.stats_counter.flush_delay.fetch_max(
            self.system_time.as_nanos() as i64 - self.start_time.as_nanos() as i64,
            Ordering::Relaxed,
        );
        // 根据包到达时间的容差调整
        let next_start_time_in_unit =
            ((timestamp - flow_config.packet_delay).as_nanos() / TIME_UNIT.as_nanos()) as u64;
        debug!(
            "flow_map#{} ticker flush [{:?}, {:?}) at {:?} time diff is {:?}",
            self.id,
            self.start_time,
            Duration::from_nanos(next_start_time_in_unit * TIME_UNIT.as_nanos() as u64),
            timestamp,
            self.system_time - self.start_time
        );
        self.start_time =
            Duration::from_nanos(next_start_time_in_unit * TIME_UNIT.as_nanos() as u64);
        timestamp = self.start_time - Duration::from_nanos(1);

        let Some((mut node_map, mut time_set)) = self.node_map.take() else {
            warn!("cannot get node map and time set");
            return false;
        };

        let mut moved_key = self
            .time_key_buffer
            .take()
            .unwrap_or(Vec::with_capacity(self.hash_slots / self.time_window_size));
        moved_key.clear();
        // at most self.time_windows_size slots in time_set
        for time_in_unit in self.start_time_in_unit
            ..next_start_time_in_unit.min(self.start_time_in_unit + self.time_window_size as u64)
        {
            let time_hashset = &mut time_set[time_in_unit as usize & (self.time_window_size - 1)];
            for flow_key in time_hashset.drain() {
                let Some(nodes) = node_map.get_mut(&flow_key) else {
                    continue;
                };
                self.stats_counter
                    .total_scan
                    .fetch_add(nodes.len() as u64, Ordering::Relaxed);
                self.stats_counter
                    .slot_max_depth
                    .fetch_max(nodes.len() as u64, Ordering::Relaxed);

                // nodes are partitioned by timed out or not
                // nodes not in this time_set or not timed out are moved to front
                // timed out nodes are move to back
                // the returned index refers to the first node that is timed out
                let index = Self::sort_nodes_by_timeout(nodes, timestamp, time_in_unit);
                // handle and remove timeout nodes
                for node in nodes.drain(index..) {
                    let timeout = node.recent_time + node.timeout;
                    // Only node whose SignalSource is EBPF needs to send close event when it is timeout.
                    if node.tagged_flow.flow.signal_source == SignalSource::EBPF {
                        self.send_socket_close_event(&node);
                    }
                    self.node_removed_aftercare(&config, node, timeout.into(), None);
                }
                if nodes.is_empty() {
                    node_map.remove(&flow_key);
                    continue;
                }

                // handle rest nodes
                for node in nodes.iter_mut() {
                    if node.timestamp_key > time_in_unit {
                        continue;
                    }
                    // 未超时Flow的统计信息发送到队列下游
                    self.node_updated_aftercare(&flow_config, node, timestamp, None);
                    // Enterprise Edition Feature: packet-sequence
                    if let Some(q) = self.pseq_output.as_mut() {
                        if let Some(block) = node.packet_sequence_block.take() {
                            // flush the packet_sequence_block at the regular time
                            q.send(block);
                        }
                    }

                    // 若流统计信息已输出，将节点移动至最终超时的时间
                    let timeout = node.recent_time + node.timeout;
                    if node.timestamp_key != timeout.as_secs() {
                        node.timestamp_key = timeout.as_secs();
                        moved_key.push((node.timestamp_key, flow_key));
                    }
                }
            }
            if time_hashset.capacity() > 2 * self.time_set_slot_size {
                self.stats_counter
                    .time_set_shrinks
                    .fetch_add(1, Ordering::Relaxed);
                time_hashset.shrink_to(self.time_set_slot_size);
            }
            for key in moved_key.drain(..) {
                time_set[key.0 as usize & (self.time_window_size - 1)].insert(key.1);
            }
        }
        Self::update_stats_counter(&self.stats_counter, node_map.len() as u64, 0);

        self.time_key_buffer.replace(moved_key);
        self.node_map.replace((node_map, time_set));

        self.start_time_in_unit = next_start_time_in_unit;
        self.flush_queue(&flow_config, timestamp);

        true
    }

    fn lookup_without_flow(
        &mut self,
        #[allow(unused)] config: &Config,
        meta_packet: &mut MetaPacket,
    ) {
        // 补充由于超时导致未查询策略，用于其它流程（如PCAP存储）
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let local_epc_id = match config.ebpf.as_ref() {
            Some(c) => c.epc_id as i32,
            _ => 0,
        };
        #[cfg(target_os = "windows")]
        let local_epc_id = 0;
        (self.policy_getter).lookup(meta_packet, self.id as usize, local_epc_id);
    }

    pub fn inject_meta_packet(&mut self, config: &Config, meta_packet: &mut MetaPacket) {
        if !self.inject_flush_ticker(config, meta_packet.lookup_key.timestamp.into()) {
            self.lookup_without_flow(config, meta_packet);
            return;
        }

        let flow_config = &config.flow;

        self.load_plugins(&flow_config.plugins);

        let pkt_key = FlowMapKey::new(&meta_packet);

        let Some((mut node_map, mut time_set)) = self.node_map.take() else {
            warn!("cannot get node map and time set");
            return;
        };

        let pkt_timestamp = meta_packet.lookup_key.timestamp;
        let mut max_depth = 1;
        match node_map.get_mut(&pkt_key) {
            // 找到一组可能的 FlowNode
            Some(nodes) => {
                max_depth = nodes.len();
                let ignore_l2_end = flow_config.ignore_l2_end;
                let ignore_tor_mac = flow_config.ignore_tor_mac;
                let ignore_idc_vlan = flow_config.ignore_idc_vlan;
                let agent_type = flow_config.agent_type;
                let index = nodes.iter().position(|node| {
                    node.match_node(
                        meta_packet,
                        ignore_l2_end,
                        ignore_tor_mac,
                        ignore_idc_vlan,
                        agent_type,
                    )
                });
                let Some(index) = index else {
                    // If no exact match of FlowNode is found and close event is received, there is no need to create a new FlowNode
                    if meta_packet.is_socket_closed {
                        self.node_map.replace((node_map, time_set));
                        return;
                    }
                    // No exact match of FlowNode was found, insert new Node
                    let node = self.new_flow_node(config, meta_packet);
                    if let Some(node) = node {
                        time_set[node.timestamp_key as usize & (self.time_window_size - 1)]
                            .insert(pkt_key);
                        nodes.push(node);
                        max_depth += 1;
                    }
                    Self::update_stats_counter(
                        &self.stats_counter,
                        node_map.len() as u64,
                        max_depth as u64,
                    );
                    self.stats_counter
                        .total_scan
                        .fetch_add(max_depth as u64, Ordering::Relaxed);
                    self.node_map.replace((node_map, time_set));
                    return;
                };
                self.stats_counter
                    .total_scan
                    .fetch_add(1 + index as u64, Ordering::Relaxed);

                let node = &mut nodes[index];
                // 1. 输出上一个统计周期的统计信息
                self.node_updated_aftercare(
                    &flow_config,
                    node,
                    pkt_timestamp.into(),
                    Some(meta_packet),
                );

                let flow = &node.tagged_flow.flow;
                // PCAP and L7 Log
                meta_packet.flow_id = flow.flow_id;
                // For PCAP
                meta_packet.second_in_minute =
                    (flow.start_time.as_secs() % SECONDS_IN_MINUTE) as u8;
                // 2. 更新Flow状态，判断是否已结束
                // 设置timestamp_key为流的相同，time_set根据key来删除
                let flow_closed = match flow.flow_key.proto {
                    IpProtocol::TCP => self.update_tcp_node(config, node, meta_packet),
                    IpProtocol::UDP => self.update_udp_node(config, node, meta_packet),
                    _ => self.update_other_node(config, node, meta_packet),
                };

                if flow_closed {
                    let node = nodes.swap_remove(index);
                    self.send_socket_close_event(&node);
                    self.node_removed_aftercare(
                        &config,
                        node,
                        meta_packet.lookup_key.timestamp.into(),
                        Some(meta_packet),
                    );

                    if nodes.is_empty() {
                        node_map.remove(&pkt_key);
                    }
                } else {
                    if node.timestamp_key != pkt_timestamp.as_secs() {
                        // Because pkt_key is shared by multiple nodes, we have no low-cost way to
                        // delete it from time_set. In fact, we can invalidate the flow_key in the
                        // old slot in time_set by updating node.timestamp_key.
                        //
                        // Therefore, it is only necessary to insert the node into the new slot of
                        // time_set, so that the statistical data can be output in time. However,
                        // the following operations are only required when the slot needs to be
                        // changed.
                        node.timestamp_key = pkt_timestamp.as_secs();
                        time_set[node.timestamp_key as usize & (self.time_window_size - 1)]
                            .insert(pkt_key);
                    }
                }
            }
            // No exact match of FlowNode was found, insert new Node
            None => {
                if meta_packet.is_socket_closed {
                    self.node_map.replace((node_map, time_set));
                    return;
                }
                let node = self.new_flow_node(config, meta_packet);
                if let Some(node) = node {
                    time_set[node.timestamp_key as usize & (self.time_window_size - 1)]
                        .insert(pkt_key);
                    node_map.insert(pkt_key, vec![node]);
                }
            }
        }
        Self::update_stats_counter(&self.stats_counter, node_map.len() as u64, max_depth as u64);
        self.node_map.replace((node_map, time_set));
        // go实现只有插入node的时候，插入的节点数目大于ring buffer 的capacity 才会执行policy_getter,
        // rust 版本用了std的hashmap自动处理扩容，所以无需执行policy_gettelr
    }

    fn append_to_block(
        config: &FlowConfig,
        output: &mut BufferedSender<Box<PacketSequenceBlock>>,
        node: &mut FlowNode,
        meta_packet: &MetaPacket,
    ) {
        let packet_sequence_start_time = node.tagged_flow.flow.start_time_in_minute();
        match node.packet_sequence_block.as_ref() {
            Some(block)
                if !block.is_available(
                    config.packet_sequence_block_size,
                    packet_sequence_start_time as u32,
                ) =>
            {
                // if the packet_sequence_block is no enough to push one more packet, then send it to the queue
                output.send(node.packet_sequence_block.take().unwrap());
            }
            _ => (),
        }
        if node.packet_sequence_block.is_none() {
            node.packet_sequence_block
                .replace(Box::new(PacketSequenceBlock::with_capacity(
                    config.packet_sequence_block_size,
                    packet_sequence_start_time as u32,
                )));
        }

        if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data {
            let mini_meta_packet = packet_sequence_block::MiniMetaPacket::new(
                node.tagged_flow.flow.flow_id,
                meta_packet.lookup_key.direction as u8,
                meta_packet.lookup_key.timestamp.into(),
                meta_packet.payload_len,
                tcp_data.seq,
                tcp_data.ack,
                tcp_data.win_size,
                tcp_data.mss,
                tcp_data.flags.bits(),
                tcp_data.win_scale,
                tcp_data.sack_permitted,
                &tcp_data.sack,
            );
            node.packet_sequence_block
                .as_mut()
                .unwrap()
                .append_packet(mini_meta_packet, config.packet_sequence_flag);
        }
    }

    fn update_tcp_node(
        &mut self,
        config: &Config,
        node: &mut FlowNode,
        meta_packet: &mut MetaPacket,
    ) -> bool {
        node.last_cap_seq = meta_packet.cap_end_seq as u32;
        // For short connections, in order to quickly get the node flush of the closed socket out, set a short timeout
        // FIXME: At present, the purpose of flush is to set the timeout, and different node type may be set in the future.
        if meta_packet.is_socket_closed {
            node.timeout = DEFAULT_SOCKET_CLOSE_TIMEOUT;
            return false;
        }
        let flow_config = config.flow;
        let flow_closed = self.update_tcp_flow(config, meta_packet, node);
        // TCP Option 中的 PID 属于当前报文发送端。进入 L7 解析前尽早将其
        // 转换为 GPID，确保当前报文生成的调用日志能够直接携带该值。
        // 后续若需要纠正 flow 方向，reverse_flow() 会连同两端 peer 一起
        // 交换 GPID，不会造成客户端和服务端错位。
        self.lookup_process_gpid(meta_packet, node);
        let mut count = 0;

        if flow_config.collector_enabled {
            if let Some(tcp_segments) = node.tcp_segments.as_mut() {
                if let Some(mut packets) = tcp_segments.inject(meta_packet.to_owned_segment()) {
                    let mut packets = packets
                        .drain(..)
                        .map(|x| x.into_any().downcast::<MetaPacket>().unwrap())
                        .collect::<Vec<Box<MetaPacket>>>();
                    for packet in &mut packets {
                        let direction =
                            packet.lookup_key.direction == PacketDirection::ClientToServer;
                        count += self.collect_metric(config, node, packet, direction, false);
                    }
                }
            } else {
                let direction = meta_packet.lookup_key.direction == PacketDirection::ClientToServer;
                count += self.collect_metric(config, node, meta_packet, direction, false);
            }
        }

        // After collect_metric() is called for eBPF MetaPacket, its direction is determined.
        if node.tagged_flow.flow.signal_source == SignalSource::EBPF && count > 0 {
            if meta_packet.lookup_key.direction == PacketDirection::ClientToServer {
                node.residual_request += count;
            } else {
                node.residual_request -= count;
            }
            // For eBPF data, timeout as soon as possible when there are no unaggregated requests.
            // Considering that eBPF data may be out of order, wait for an additional 5s(default) timeout.
            if node.residual_request == 0 {
                node.timeout = flow_config.flow_timeout.opening;
            } else {
                node.timeout = config.log_parser.l7_log_session_aggr_max_timeout.into();
            }
        }

        // Enterprise Edition Feature: packet-sequence
        if let Some(output) = self.pseq_output.as_mut() {
            Self::append_to_block(flow_config, output, node, meta_packet);
        }

        flow_closed
    }

    fn update_udp_node(
        &mut self,
        config: &Config,
        node: &mut FlowNode,
        meta_packet: &mut MetaPacket,
    ) -> bool {
        let flow_config = config.flow;
        self.update_flow(config, node, meta_packet);
        let peers = &node.tagged_flow.flow.flow_metrics_peers;
        if peers[FLOW_METRICS_PEER_SRC].packet_count > 0
            && peers[FLOW_METRICS_PEER_DST].packet_count > 0
        {
            // For udp, eBPF and Packet data use the same timeout
            node.timeout = flow_config.flow_timeout.closing;
        }
        meta_packet.is_active_service = node.tagged_flow.flow.is_active_service;
        if flow_config.collector_enabled {
            self.collect_metric(
                config,
                node,
                meta_packet,
                meta_packet.lookup_key.direction == PacketDirection::ClientToServer,
                false,
            );
        }

        if node.tagged_flow.flow.signal_source == SignalSource::EBPF {
            self.update_udp_is_active(node, meta_packet.lookup_key.direction);
        }

        if meta_packet.need_reverse_flow {
            self.update_l4_direction(meta_packet, node, false);
        }

        false
    }

    fn update_other_node(
        &mut self,
        config: &Config,
        node: &mut FlowNode,
        meta_packet: &mut MetaPacket,
    ) -> bool {
        self.update_flow(config, node, meta_packet);
        let peers = &node.tagged_flow.flow.flow_metrics_peers;
        if peers[FLOW_METRICS_PEER_SRC].packet_count > 0
            && peers[FLOW_METRICS_PEER_DST].packet_count > 0
        {
            node.timeout = config.flow.flow_timeout.established_rst;
        }
        if config.flow.collector_enabled {
            self.collect_metric(config, node, meta_packet, true, true);
        }
        false
    }

    fn generate_flow_id(&mut self, timestamp: Timestamp, thread_id: u32) -> u64 {
        self.total_flow += 1;
        (timestamp.as_nanos() as u64 >> 30 & TIMER_FLOW_ID_MASK) << 32
            | (thread_id as u64 & THREAD_FLOW_ID_MASK) << 24
            | self.total_flow as u64 & COUNTER_FLOW_ID_MASK
    }

    fn update_tcp_flow(
        &mut self,
        config: &Config,
        meta_packet: &mut MetaPacket,
        node: &mut FlowNode,
    ) -> bool {
        let flow_config = config.flow;
        let direction = meta_packet.lookup_key.direction;
        let pkt_tcp_flags = if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data {
            tcp_data.flags
        } else {
            unreachable!();
        };
        node.tagged_flow.flow.flow_metrics_peers[direction as usize].tcp_flags |= pkt_tcp_flags;
        node.tagged_flow.flow.flow_metrics_peers[direction as usize].total_tcp_flags |=
            pkt_tcp_flags;
        self.update_flow(config, node, meta_packet);
        if node.tagged_flow.flow.signal_source == SignalSource::EBPF {
            // Because eBPF data does not have L4 information, the remaining steps of direction
            // correction, state machine maintenance, SEQ acquisition, etc., do not need to be
            // performed.
            return false;
        }

        // 有特殊包时更新ServiceTable并矫正流方向：SYN+ACK、SYN或need_reverse_flow为true
        if pkt_tcp_flags.bits() & TcpFlags::SYN.bits() != 0 || meta_packet.need_reverse_flow {
            self.update_l4_direction(meta_packet, node, false);
            self.update_syn_or_syn_ack_seq(node, meta_packet);
        }

        self.update_tcp_keepalive_seq(node, meta_packet);
        meta_packet.is_active_service = node.tagged_flow.flow.is_active_service;

        if pkt_tcp_flags.is_invalid() {
            // exception timeout
            node.timeout = flow_config.flow_timeout.exception;
            node.flow_state = FlowState::Exception;
            return false;
        }

        self.update_flow_state_machine(flow_config, node, pkt_tcp_flags, direction)
    }

    // 协议参考：https://datatracker.ietf.org/doc/html/rfc1122#section-4.2.3.6
    // TCP Keepalive报文特征：
    //      1.payloadLen为0/1
    //      2.非FIN、SYN、RST
    //      3.TCP保活探测报文序列号(Seq)为前一个TCP报文序列号(Seq)减一
    fn update_tcp_keepalive_seq(&mut self, node: &mut FlowNode, meta_packet: &MetaPacket) {
        // 保存TCP Seq用于TCP Keepalive报文判断

        let (next_tcp_seq0, next_tcp_seq1) = (node.next_tcp_seq0, node.next_tcp_seq1);

        let tcp_data = if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        // 记录下一次TCP Seq
        match meta_packet.lookup_key.direction {
            PacketDirection::ClientToServer => node.next_tcp_seq1 = tcp_data.ack,
            PacketDirection::ServerToClient => node.next_tcp_seq0 = tcp_data.ack,
        }
        // TCP Keepalive报文判断，并记录其TCP Seq
        if meta_packet.payload_len > 1 {
            return;
        }

        if tcp_data.flags & (TcpFlags::SYN | TcpFlags::FIN | TcpFlags::RST) != TcpFlags::empty() {
            return;
        }

        if meta_packet.lookup_key.direction == PacketDirection::ClientToServer
            && tcp_data.seq.wrapping_add(1) == next_tcp_seq0
            || meta_packet.lookup_key.direction == PacketDirection::ServerToClient
                && tcp_data.seq.wrapping_add(1) == next_tcp_seq1
        {
            let flow = &mut node.tagged_flow.flow;
            flow.last_keepalive_seq = tcp_data.seq;
            flow.last_keepalive_ack = tcp_data.ack;
        }
    }

    fn update_syn_or_syn_ack_seq(&mut self, node: &mut FlowNode, meta_packet: &mut MetaPacket) {
        let tcp_data = if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        let flow = &mut node.tagged_flow.flow;
        if tcp_data.flags == TcpFlags::SYN {
            flow.syn_seq = tcp_data.seq;
        } else if tcp_data.flags == TcpFlags::SYN_ACK && meta_packet.payload_len == 0 {
            flow.synack_seq = tcp_data.seq;
        }
    }

    //flow_state.rs 有个state_machine的测试用到该方法, 要用super
    pub(super) fn update_flow_state_machine(
        &mut self,
        config: &FlowConfig,
        node: &mut FlowNode,
        flags: TcpFlags,
        direction: PacketDirection,
    ) -> bool {
        let &StateValue {
            mut timeout,
            mut state,
            mut closed,
        } = self
            .state_machine_master
            .get(node.flow_state, flags)
            .unwrap_or(&StateValue::new(
                // exception timeout,
                config.flow_timeout.exception,
                FlowState::Exception,
                false,
            ));

        if direction == PacketDirection::ServerToClient {
            if let Some(v) = self.state_machine_slave.get(node.flow_state, flags) {
                timeout = v.timeout;
                state = v.state;
                closed = v.closed;
            }
        }

        node.flow_state = state;
        let flow = &node.tagged_flow.flow;
        let peer_src = &flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
        let peer_dst = &flow.flow_metrics_peers[FLOW_METRICS_PEER_DST];
        if peer_src.total_packet_count == 0 || peer_dst.total_packet_count == 0 {
            //single direction timeout
            node.timeout = config.flow_timeout.single_direction;
        } else {
            node.timeout = timeout;
        }

        closed
    }

    fn l7_metrics_enabled(config: &FlowConfig) -> bool {
        config.l7_metrics_enabled
    }

    fn l7_log_parse_enabled(config: &FlowConfig, lookup_key: &LookupKey) -> bool {
        // parse tap_type any or tap_type in config
        config.app_proto_log_enabled
            && (lookup_key.proto == IpProtocol::TCP || lookup_key.proto == IpProtocol::UDP)
            && (config.l7_log_tap_types[u16::from(CaptureNetworkType::Any) as usize]
                || lookup_key.tap_type <= CaptureNetworkType::Max
                    && config.l7_log_tap_types[u16::from(lookup_key.tap_type) as usize])
    }

    fn l4_metrics_enabled(config: &FlowConfig) -> bool {
        config.l4_performance_enabled
    }

    fn update_nat_info(flow: &mut Flow, meta_packet: &mut MetaPacket) {
        if meta_packet.lookup_key.src_nat_source != TapPort::NAT_SOURCE_NONE
            && meta_packet.lookup_key.src_nat_source
                >= flow.flow_metrics_peers[meta_packet.lookup_key.direction as usize].nat_source
        {
            flow.flow_metrics_peers[meta_packet.lookup_key.direction as usize].nat_source =
                meta_packet.lookup_key.src_nat_source;
            flow.flow_metrics_peers[meta_packet.lookup_key.direction as usize].nat_real_ip =
                meta_packet.lookup_key.src_nat_ip;
            flow.flow_metrics_peers[meta_packet.lookup_key.direction as usize].nat_real_port =
                meta_packet.lookup_key.src_nat_port;
        }

        if meta_packet.lookup_key.dst_nat_source != TapPort::NAT_SOURCE_NONE
            && meta_packet.lookup_key.dst_nat_source
                >= flow.flow_metrics_peers[meta_packet.lookup_key.direction.reversed() as usize]
                    .nat_source
        {
            flow.flow_metrics_peers[meta_packet.lookup_key.direction.reversed() as usize]
                .nat_source = meta_packet.lookup_key.dst_nat_source;
            flow.flow_metrics_peers[meta_packet.lookup_key.direction.reversed() as usize]
                .nat_real_ip = meta_packet.lookup_key.dst_nat_ip;
            flow.flow_metrics_peers[meta_packet.lookup_key.direction.reversed() as usize]
                .nat_real_port = meta_packet.lookup_key.dst_nat_port;
        }

        let nat_source = meta_packet.lookup_key.get_nat_source();
        meta_packet.tap_port.set_nat_source(nat_source);
        if nat_source > flow.flow_key.tap_port.get_nat_source() {
            flow.flow_key.tap_port.set_nat_source(nat_source);
        }
    }

    fn init_nat_info(flow: &mut Flow, meta_packet: &MetaPacket) {
        if meta_packet.lookup_key.src_nat_source != TapPort::NAT_SOURCE_NONE {
            flow.flow_metrics_peers[0].nat_source = meta_packet.lookup_key.src_nat_source;
            flow.flow_metrics_peers[0].nat_real_ip = meta_packet.lookup_key.src_nat_ip;
            flow.flow_metrics_peers[0].nat_real_port = meta_packet.lookup_key.src_nat_port;
        } else {
            flow.flow_metrics_peers[0].nat_source = TapPort::NAT_SOURCE_NONE;
            flow.flow_metrics_peers[0].nat_real_ip = flow.flow_key.ip_src;
            flow.flow_metrics_peers[0].nat_real_port = flow.flow_key.port_src;
        }
        if meta_packet.lookup_key.dst_nat_source != TapPort::NAT_SOURCE_NONE {
            flow.flow_metrics_peers[1].nat_source = meta_packet.lookup_key.dst_nat_source;
            flow.flow_metrics_peers[1].nat_real_ip = meta_packet.lookup_key.dst_nat_ip;
            flow.flow_metrics_peers[1].nat_real_port = meta_packet.lookup_key.dst_nat_port;
        } else {
            flow.flow_metrics_peers[1].nat_source = TapPort::NAT_SOURCE_NONE;
            flow.flow_metrics_peers[1].nat_real_ip = flow.flow_key.ip_dst;
            flow.flow_metrics_peers[1].nat_real_port = flow.flow_key.port_dst;
        }
    }

    fn init_flow(&mut self, config: &Config, meta_packet: &mut MetaPacket) -> Box<FlowNode> {
        let flow_config = config.flow;

        let mut tagged_flow = TaggedFlow::default();
        let lookup_key = &meta_packet.lookup_key;
        let is_active_service = if meta_packet.signal_source == SignalSource::EBPF {
            match lookup_key.proto {
                IpProtocol::TCP => true, // Tcp data coming from eBPF means it must be an active service
                _ => false,
            }
        } else {
            false
        };
        let flags = if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data {
            tcp_data.flags
        } else {
            TcpFlags::default()
        };
        let flow = Flow {
            flow_key: FlowKey {
                agent_id: flow_config.agent_id,
                mac_src: lookup_key.src_mac,
                mac_dst: lookup_key.dst_mac,
                ip_src: lookup_key.src_ip,
                ip_dst: lookup_key.dst_ip,
                port_src: lookup_key.src_port,
                port_dst: lookup_key.dst_port,
                proto: lookup_key.proto,
                tap_type: lookup_key.tap_type,
                tap_port: meta_packet.tap_port,
            },
            tunnel: if let Some(tunnel) = meta_packet.tunnel {
                TunnelField {
                    tx_ip0: tunnel.src,
                    tx_ip1: tunnel.dst,
                    tx_mac0: tunnel.mac_src,
                    tx_mac1: tunnel.mac_dst,
                    tx_id: tunnel.id,
                    tier: tunnel.tier,
                    tunnel_type: tunnel.tunnel_type,
                    is_ipv6: tunnel.is_ipv6,
                    ..Default::default()
                }
            } else {
                TunnelField::default()
            },
            flow_id: if meta_packet.signal_source == SignalSource::EBPF {
                meta_packet.generate_ebpf_flow_id()
            } else {
                self.generate_flow_id(lookup_key.timestamp, self.id)
            },
            aggregated_flow_ids: Vec::new(),
            start_time: lookup_key.timestamp.into(),
            flow_stat_time: lookup_key.timestamp.round_to(TIME_UNIT.into()),
            vlan: meta_packet.vlan,
            eth_type: lookup_key.eth_type,
            queue_hash: meta_packet.queue_hash,
            is_new_flow: true,
            // 统计量
            flow_metrics_peers: [
                FlowMetricsPeer {
                    total_packet_count: 1,
                    packet_count: 1,
                    total_byte_count: meta_packet.packet_len as u64,
                    byte_count: meta_packet.packet_len as u64,
                    l3_byte_count: meta_packet.l3_payload_len() as u64,
                    l4_byte_count: meta_packet.l4_payload_len() as u64,
                    first: lookup_key.timestamp.into(),
                    last: lookup_key.timestamp.into(),
                    tcp_flags: flags,
                    total_tcp_flags: flags,
                    ..Default::default()
                },
                FlowMetricsPeer::default(),
            ],
            signal_source: meta_packet.signal_source,
            is_active_service,
            init_ipid: meta_packet.ip_id as u32,
            ..Default::default()
        };
        tagged_flow.flow = flow;

        // FlowMap信息
        let mut node = self
            .flow_node_pool
            .get()
            .unwrap_or_else(|| Default::default());
        node.timestamp_key = lookup_key.timestamp.as_secs();
        node.tagged_flow = tagged_flow;
        node.min_arrived_time = lookup_key.timestamp;
        node.recent_time = lookup_key.timestamp;
        node.timeout = Timestamp::ZERO;
        node.packet_in_tick = true;
        node.policy_in_tick = [true, false];
        node.flow_state = FlowState::Raw;
        node.meta_flow_log = None;
        node.next_tcp_seq0 = 0;
        node.next_tcp_seq1 = 0;
        node.last_cap_seq = meta_packet.cap_end_seq as u32;
        node.policy_data_cache = Default::default();
        node.endpoint_data_cache = Default::default();
        node.packet_sequence_block = None; // Enterprise Edition Feature: packet-sequence
        node.residual_request = 0;

        if PacketSegmentationReassembly::does_support()
            && meta_packet.lookup_key.proto == IpProtocol::TCP
            && meta_packet.ebpf_type == EbpfType::None
            && config
                .flow
                .need_to_reassemble(lookup_key.src_port, lookup_key.dst_port)
        {
            node.tcp_segments = Some(PacketSegmentationReassembly::default())
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        let local_epc_id = match config.ebpf.as_ref() {
            Some(c) => c.epc_id as i32,
            _ => 0,
        };
        #[cfg(target_os = "windows")]
        let local_epc_id = 0;

        // tag
        (self.policy_getter).lookup(meta_packet, self.id as usize, local_epc_id);
        self.init_endpoint_and_policy_data(&mut node, meta_packet);
        node.tagged_flow.flow.need_to_store = (self.pseq_output.is_some()
            && meta_packet.lookup_key.proto == IpProtocol::TCP)
            || node.contain_pcap_policy();
        // Currently, only virtual traffic's tap_side is counted
        node.tagged_flow
            .flow
            .set_tap_side(flow_config.agent_type, flow_config.cloud_gateway_traffic);

        Self::init_nat_info(&mut node.tagged_flow.flow, meta_packet);

        node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].gpid = meta_packet.gpid_0;
        node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].gpid = meta_packet.gpid_1;

        let nat_source = meta_packet.lookup_key.get_nat_source();
        meta_packet.tap_port.set_nat_source(nat_source);
        node.tagged_flow
            .flow
            .flow_key
            .tap_port
            .set_nat_source(nat_source);

        // direction rectify
        if meta_packet.signal_source == SignalSource::EBPF {
            let (src_l3_epc_id, dst_l3_epc_id) = if let Some(ep) = node.endpoint_data_cache.as_ref()
            {
                (
                    ep.src_info().l3_epc_id as i16,
                    ep.dst_info().l3_epc_id as i16,
                )
            } else {
                (0, 0)
            };
            let flow_src_key = ServiceKey::new(
                meta_packet.lookup_key.src_ip,
                src_l3_epc_id,
                meta_packet.lookup_key.src_port,
            );
            let flow_dst_key = ServiceKey::new(
                meta_packet.lookup_key.dst_ip,
                dst_l3_epc_id,
                meta_packet.lookup_key.dst_port,
            );
            let (direction_score, need_reverse) = self.service_table.get_ebpf_tcp_score(
                meta_packet.socket_role,
                meta_packet.lookup_key.l2_end_0,
                meta_packet.lookup_key.l2_end_1,
                flow_src_key,
                flow_dst_key,
            );
            if need_reverse {
                node.tagged_flow.flow.reverse(true);
                if let Some(tcp_segments) = node.tcp_segments.as_mut() {
                    tcp_segments.reverse()
                }
            }
            node.tagged_flow.flow.direction_score = direction_score;
        } else if let ProtocolData::IcmpData(icmp_data) = &meta_packet.protocol_data {
            if icmp_data.icmp_type == IcmpTypes::EchoReply.0 {
                node.tagged_flow.flow.reverse(true);
            }
        }

        /*
            ebpf will pass the server port to FlowPerf use for adjuest packet direction.
            non ebpf not need this field, FlowPerf::server_port always 0.
        */
        let (l7_proto_enum, port, is_skip, l7_failed_count, last) = match meta_packet.signal_source
        {
            SignalSource::EBPF => {
                let (local_epc, remote_epc) = if meta_packet.lookup_key.l2_end_0 {
                    (local_epc_id, 0)
                } else {
                    (0, local_epc_id)
                };
                /*
                    For eBPF, `server_port` is determined in the following order:
                    1. Look it up in the `app_table` if the protocol parsed before
                    2. Try to use eBPF `socket_role` and `direction` to determine the `server_port`
                    3. If all above failed, use the first packet's `dst_port` as `server_port`
                */
                self.app_table
                    .get_protocol_from_ebpf(meta_packet, local_epc, remote_epc)
                    .map(|(proto, port, fail_count, last)| {
                        let is_skip = proto.get_l7_protocol() == L7Protocol::Unknown;
                        (proto, port, is_skip, fail_count, is_skip.then_some(last))
                    })
                    .unwrap_or_else(|| {
                        let server_port = match (
                            meta_packet.socket_role,
                            meta_packet.lookup_key.l2_end_0,
                            meta_packet.lookup_key.l2_end_1,
                        ) {
                            (1, true, false) => meta_packet.lookup_key.dst_port,
                            (1, false, true) => meta_packet.lookup_key.src_port,
                            (2, false, true) => meta_packet.lookup_key.dst_port,
                            (2, true, false) => meta_packet.lookup_key.src_port,
                            _ => 0,
                        };
                        (L7ProtocolEnum::default(), server_port, false, 0, None)
                    })
            }
            _ => self
                .app_table
                .get_protocol(meta_packet)
                .map(|(proto, fail_count, last)| {
                    let is_skip = proto.get_l7_protocol() == L7Protocol::Unknown;
                    (proto, 0u16, is_skip, fail_count, is_skip.then_some(last))
                })
                .unwrap_or((L7ProtocolEnum::default(), 0, false, 0, None)),
        };

        let l4_enabled = node.tagged_flow.flow.signal_source == SignalSource::Packet
            && Self::l4_metrics_enabled(flow_config);
        let l7_enabled = Self::l7_metrics_enabled(flow_config)
            || Self::l7_log_parse_enabled(flow_config, &meta_packet.lookup_key);
        if l4_enabled || l7_enabled {
            node.tagged_flow.flow.flow_perf_stats = Some(FlowPerfStats {
                l7_failed_count,
                ..Default::default()
            });
        }

        if flow_config.collector_enabled {
            node.meta_flow_log = FlowLog::new(
                l4_enabled,
                &mut self.tcp_perf_pool,
                l7_enabled,
                self.perf_cache.clone(),
                L4Protocol::from(meta_packet.lookup_key.proto),
                l7_proto_enum,
                is_skip,
                self.flow_perf_counter.clone(),
                port,
                Rc::clone(&self.wasm_vm),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Rc::clone(&self.so_plugin),
                self.stats_counter.clone(),
                match meta_packet.lookup_key.proto {
                    IpProtocol::TCP => flow_config.rrt_tcp_timeout,
                    IpProtocol::UDP => flow_config.rrt_udp_timeout,
                    _ => flow_config.rrt_udp_timeout,
                },
                flow_config.l7_protocol_inference_ttl as u64,
                last,
                self.ntp_diff.clone(),
                self.obfuscate_cache.as_ref().map(|o| o.clone()),
            )
            .map(|o| Box::new(o));
        }
        node
    }

    // suppress warning under windows
    #[allow(unused_variables)]
    fn update_flow(&mut self, config: &Config, node: &mut FlowNode, meta_packet: &mut MetaPacket) {
        let pkt_timestamp = meta_packet.lookup_key.timestamp;
        let flow = &mut node.tagged_flow.flow;
        if pkt_timestamp > node.recent_time {
            node.recent_time = pkt_timestamp;
            flow.duration = (node.recent_time - node.min_arrived_time).into();
            // Duration仅使用包的时间计算，不包括超时时间
        }

        if !node.packet_in_tick {
            // FlowStatTime取整至统计时间的开始，只需要赋值一次，且使用包的时间戳
            node.packet_in_tick = true;
            flow.flow_stat_time = pkt_timestamp.round_to(STATISTICAL_INTERVAL.into());
        }

        if !node.policy_in_tick[meta_packet.lookup_key.direction as usize] {
            node.policy_in_tick[meta_packet.lookup_key.direction as usize] = true;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let local_epc_id = match config.ebpf.as_ref() {
                Some(c) => c.epc_id as i32,
                _ => 0,
            };
            #[cfg(target_os = "windows")]
            let local_epc_id = 0;
            if node.tagged_flow.flow.flow_key.tap_port.get_nat_source() == TapPort::NAT_SOURCE_TOA
                && meta_packet.lookup_key.direction == PacketDirection::ClientToServer
                && meta_packet.lookup_key.src_nat_port == 0
            {
                let metric = &node.tagged_flow.flow.flow_metrics_peers
                    [PacketDirection::ClientToServer as usize];
                meta_packet.lookup_key.src_nat_ip = metric.nat_real_ip;
                meta_packet.lookup_key.src_nat_port = metric.nat_real_port;
                meta_packet.lookup_key.src_nat_source = TapPort::NAT_SOURCE_TOA;
            }
            (self.policy_getter).lookup(meta_packet, self.id as usize, local_epc_id);
            self.update_endpoint_and_policy_data(node, meta_packet);
            // Currently, only virtual traffic's tap_side is counted
            node.tagged_flow
                .flow
                .set_tap_side(config.flow.agent_type, config.flow.cloud_gateway_traffic);
            node.tagged_flow.flow.need_to_store = (self.pseq_output.is_some()
                && meta_packet.lookup_key.proto == IpProtocol::TCP)
                || node.contain_pcap_policy();
        } else {
            // copy endpoint and policy data
            meta_packet.policy_data =
                node.policy_data_cache[meta_packet.lookup_key.direction as usize].clone();
            match meta_packet.lookup_key.direction {
                PacketDirection::ClientToServer => {
                    meta_packet.endpoint_data = node.endpoint_data_cache.clone();
                }
                PacketDirection::ServerToClient => {
                    meta_packet.endpoint_data =
                        node.endpoint_data_cache.as_ref().map(|ep| ep.reversed());
                }
            }
            if let Some(endpoint_data) = meta_packet.endpoint_data.as_ref() {
                meta_packet.lookup_key.l3_end_0 = endpoint_data.src_info().l3_end;
                meta_packet.lookup_key.l3_end_1 = endpoint_data.dst_info().l3_end;
            }
        }

        let flow = &mut node.tagged_flow.flow;

        if meta_packet.gpid_0 > 0 {
            flow.flow_metrics_peers[meta_packet.lookup_key.direction as usize].gpid =
                meta_packet.gpid_0;
        }
        if meta_packet.gpid_1 > 0 {
            flow.flow_metrics_peers[meta_packet.lookup_key.direction.reversed() as usize].gpid =
                meta_packet.gpid_1;
        }

        Self::update_nat_info(flow, meta_packet);

        // The ebpf data has no l3 and l4 information, so it can be returned directly
        if flow.signal_source == SignalSource::EBPF {
            return;
        }

        let flow_metrics_peer =
            &mut flow.flow_metrics_peers[meta_packet.lookup_key.direction as usize];
        flow_metrics_peer.packet_count += 1;
        flow_metrics_peer.total_packet_count += 1;
        flow_metrics_peer.byte_count += meta_packet.packet_len as u64;
        flow_metrics_peer.l3_byte_count += meta_packet.l3_payload_len() as u64;
        flow_metrics_peer.l4_byte_count += meta_packet.l4_payload_len() as u64;
        flow_metrics_peer.total_byte_count += meta_packet.packet_len as u64;
        flow_metrics_peer.last = pkt_timestamp.into();
        if flow_metrics_peer.first.is_zero() {
            flow_metrics_peer.first = pkt_timestamp.into();
        }

        if meta_packet.vlan > 0 {
            flow.vlan = meta_packet.vlan;
        }
        if let Some(tunnel) = meta_packet.tunnel {
            match meta_packet.lookup_key.direction {
                PacketDirection::ClientToServer => {
                    flow.tunnel.tx_ip0 = tunnel.src;
                    flow.tunnel.tx_ip1 = tunnel.dst;
                    flow.tunnel.tx_mac0 = tunnel.mac_src;
                    flow.tunnel.tx_mac1 = tunnel.mac_dst;
                    flow.tunnel.tx_id = tunnel.id;
                }
                PacketDirection::ServerToClient => {
                    flow.tunnel.rx_ip0 = tunnel.src;
                    flow.tunnel.rx_ip1 = tunnel.dst;
                    flow.tunnel.rx_mac0 = tunnel.mac_src;
                    flow.tunnel.rx_mac1 = tunnel.mac_dst;
                    flow.tunnel.rx_id = tunnel.id;
                }
            }
            flow.tunnel.tier = tunnel.tier;
            flow.tunnel.tunnel_type = tunnel.tunnel_type;
            flow.tunnel.is_ipv6 = tunnel.is_ipv6;
        }
        // 这里需要查询策略，建立ARP表
        if meta_packet.is_ndp_response() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let local_epc_id = match config.ebpf.as_ref() {
                Some(c) => c.epc_id as i32,
                _ => 0,
            };
            #[cfg(target_os = "windows")]
            let local_epc_id = 0;

            (self.policy_getter).lookup(meta_packet, self.id as usize, local_epc_id);
        }
    }

    fn ebpf_local_gpid(
        &mut self,
        flow: &Flow,
        packet: &MetaPacket,
    ) -> Option<(PacketDirection, NonZeroU32)> {
        if packet.signal_source != SignalSource::EBPF {
            return None;
        }
        let direction = packet.lookup_key.local_process_direction();
        if flow.flow_metrics_peers[direction as usize].gpid != 0 {
            return None;
        }
        let gpid = self
            .process_gpid
            .lookup_by_pid(u32::from(flow.flow_key.agent_id), packet.process_id);
        NonZeroU32::new(gpid).map(|gpid| (direction, gpid))
    }

    fn collect_l7_stats(
        &mut self,
        node: &mut FlowNode,
        l7_protocol: L7Protocol,
        l7_info: &L7ProtocolInfo,
        l7_stat: L7PerfStats,
        consistent_timestamp_in_l7_metrics: bool,
        time_in_micros: u64,
        local_gpid: Option<(PacketDirection, NonZeroU32)>,
    ) {
        if node.tagged_flow.flow.flow_perf_stats.is_none() {
            return;
        }
        node.tagged_flow
            .flow
            .flow_perf_stats
            .as_mut()
            .map(|perf_stats| perf_stats.l7.sequential_merge(&l7_stat));

        let flow = &node.tagged_flow.flow;
        let app_proto_head = l7_info.app_proto_head().unwrap();
        let time_span = if consistent_timestamp_in_l7_metrics
            && app_proto_head.msg_type == LogMessageType::Response
            && app_proto_head.rrt != 0
        {
            time_in_micros / Self::MICROS_IN_SECONDS
                - ((time_in_micros - app_proto_head.rrt) / Self::MICROS_IN_SECONDS)
        } else {
            0
        };

        let mut l7_stats = L7Stats::default();
        l7_stats.is_reversed = l7_info.is_reversed();
        l7_stats.stats = l7_stat;
        l7_stats.endpoint = l7_info.get_endpoint();
        l7_stats.flow_id = flow.flow_id;
        l7_stats.signal_source = flow.signal_source;
        l7_stats.time_in_second = Duration::from_secs(time_in_micros / Self::MICROS_IN_SECONDS);
        l7_stats.l7_protocol = l7_protocol;
        l7_stats.time_span = time_span as u32;
        l7_stats.biz_type = l7_info.get_biz_type();
        l7_stats.mini_flow = MiniFlow::from(flow);
        if let Some((direction, gpid)) = local_gpid {
            l7_stats.mini_flow.peers[direction as usize].gpid = gpid.get();
            l7_stats.mini_flow.gpid_from_local_pid = true;
        }

        self.l7_stats_output
            .send(self.l7_stats_allocator.allocate_one_with(l7_stats));
    }

    fn collect_metric(
        &mut self,
        config: &Config,
        node: &mut FlowNode,
        meta_packet: &mut MetaPacket,
        is_first_packet_direction: bool,
        is_first_packet: bool,
    ) -> i32 {
        let flow_config = &config.flow;
        let log_parser_config = &config.log_parser;
        let consistent_timestamp_in_l7_metrics = config.flow.consistent_timestamp_in_l7_metrics;
        let mut count = 0;
        if let Some(mut log) = node.meta_flow_log.take() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let local_epc_id = match config.ebpf.as_ref() {
                Some(c) => c.epc_id as i32,
                _ => 0,
            };
            #[cfg(target_os = "windows")]
            let local_epc_id = 0; // just for ebpf, Windows does not need this value
            let (local_epc, remote_epc) = if meta_packet.lookup_key.l2_end_0 {
                (local_epc_id, 0)
            } else {
                (0, local_epc_id)
            };
            let ip_protocol = meta_packet.lookup_key.proto;

            for packet in meta_packet {
                let ret = if ip_protocol == IpProtocol::UDP || ip_protocol == IpProtocol::TCP {
                    log.parse(
                        flow_config,
                        log_parser_config,
                        packet,
                        is_first_packet_direction,
                        Self::l7_metrics_enabled(flow_config),
                        Self::l7_log_parse_enabled(flow_config, &packet.lookup_key),
                        &mut self.app_table,
                        local_epc,
                        remote_epc,
                        &self.l7_protocol_checker,
                    )
                } else {
                    log.parse_l3(
                        flow_config,
                        log_parser_config,
                        packet,
                        Self::l7_metrics_enabled(flow_config),
                        Self::l7_log_parse_enabled(flow_config, &packet.lookup_key),
                        &mut self.app_table,
                        local_epc,
                        remote_epc,
                        &self.l7_protocol_checker,
                    )
                };

                match ret {
                    Ok(info) => {
                        if let Some(perf_stats) = node.tagged_flow.flow.flow_perf_stats.as_mut() {
                            perf_stats.l7_protocol = log.l7_protocol_enum.get_l7_protocol();
                        }
                        if node.tagged_flow.flow.direction_score != ServiceTable::MAX_SCORE {
                            // After perf.parse() success, meta_packet's direction is determined.
                            // Here we determine whether to reverse flow.
                            self.rectify_flow_direction(node, packet, is_first_packet);
                        }
                        // init_flow 里的 eBPF 反转与上面的 rectify_flow_direction 都会把
                        // tap_side 重置为 Rest，但不会同步 directions。L7Stats 的 MiniFlow
                        // 直接拷贝 flow.directions，必须在采集指标前重算，否则响应会落到
                        // 反转前的观测点（endpoint 也可能匹配不上）。
                        node.tagged_flow.flow.set_tap_side(
                            flow_config.agent_type,
                            flow_config.cloud_gateway_traffic,
                        );

                        let flow_id = node.tagged_flow.flow.flow_id;
                        let (l7_perf_stats, l7_protocol) = log.copy_and_reset_l7_perf_data();
                        let (single, multiple) = match info {
                            L7ParseResult::Single(info) => (Some(info), Vec::new()),
                            L7ParseResult::Multi(infos) if !infos.is_empty() => (None, infos),
                            _ => continue,
                        };
                        let local_gpid = if flow_config.process_gpid_sync_interval.is_zero() {
                            None
                        } else {
                            self.ebpf_local_gpid(&node.tagged_flow.flow, packet)
                        };
                        let timestamp = packet.lookup_key.timestamp.as_micros();
                        let mut l7_perf_stats = l7_perf_stats.into_iter();
                        for info in single.into_iter().chain(multiple) {
                            let mut l7_stat = l7_perf_stats.next().unwrap_or_default();
                            // TODO: Distinguish timeout counts by endpoint
                            l7_stat.err_timeout = self
                                .perf_cache
                                .borrow_mut()
                                .timeout_cache
                                .pop_timeout_count(flow_id, false, info.is_reversed())
                                as u32;
                            self.collect_l7_stats(
                                node,
                                l7_protocol,
                                &info,
                                l7_stat,
                                consistent_timestamp_in_l7_metrics,
                                timestamp,
                                local_gpid,
                            );
                            self.write_to_app_proto_log(
                                flow_config,
                                node,
                                packet,
                                info,
                                local_gpid.map(|(_, gpid)| gpid),
                            );
                            count += 1;
                        }
                    }
                    Err(Error::L7ProtocolUnknown) => {
                        self.flow_perf_counter
                            .unknown_l7_protocol
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Err(Error::ZeroPayloadLen) => (),
                    Err(e) => log::trace!("unhandled log parse error: {}", e),
                }
            }
            node.meta_flow_log = Some(log);
        }

        count
    }

    fn new_tcp_node(&mut self, config: &Config, meta_packet: &mut MetaPacket) -> Box<FlowNode> {
        let flow_config = &config.flow;
        let mut node = self.init_flow(config, meta_packet);
        meta_packet.flow_id = node.tagged_flow.flow.flow_id;
        meta_packet.second_in_minute =
            (node.tagged_flow.flow.start_time.as_secs() % SECONDS_IN_MINUTE) as u8;
        meta_packet.is_active_service = node.tagged_flow.flow.is_active_service;
        let mut reverse = false;
        if node.tagged_flow.flow.signal_source == SignalSource::EBPF {
            if meta_packet.is_socket_closed {
                // When receiving the socket close event, set the node timeout to 1s to reduce the memory occupation
                node.timeout = DEFAULT_SOCKET_CLOSE_TIMEOUT;
            } else {
                // Initialize a timeout long enough for eBPF Flow to enable successful session aggregation.
                node.timeout = config.log_parser.l7_log_session_aggr_max_timeout.into();
            }
        } else {
            reverse = self.update_l4_direction(meta_packet, &mut node, true);

            let tcp_data = if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data {
                tcp_data
            } else {
                unreachable!()
            };
            if tcp_data.flags.is_invalid() {
                // exception timeout
                node.timeout = flow_config.flow_timeout.exception;
                node.flow_state = FlowState::Exception;
            }
            self.update_flow_state_machine(
                flow_config,
                &mut node,
                tcp_data.flags,
                meta_packet.lookup_key.direction,
            );
            self.update_syn_or_syn_ack_seq(&mut node, meta_packet);
        }

        // 在 L7 解析和日志生成前填入 GPID。即使这是短连接中唯一一个携带
        // 服务端 PID 的响应包，当前调用日志也能获取到服务端 GPID。
        self.lookup_process_gpid(meta_packet, &mut node);

        let mut count = 0;

        if flow_config.collector_enabled {
            if let Some(tcp_segments) = node.tcp_segments.as_mut() {
                if let Some(mut packets) = tcp_segments.inject(meta_packet.to_owned_segment()) {
                    let mut packets = packets
                        .drain(..)
                        .map(|x| x.into_any().downcast::<MetaPacket>().unwrap())
                        .collect::<Vec<Box<MetaPacket>>>();
                    for packet in &mut packets {
                        let direction =
                            packet.lookup_key.direction == PacketDirection::ClientToServer;
                        count += self.collect_metric(config, &mut node, packet, direction, false);
                    }
                }
            } else {
                count += self.collect_metric(config, &mut node, meta_packet, !reverse, true);
            }
        }

        // After collect_metric() is called for eBPF MetaPacket, its direction is determined.
        if node.tagged_flow.flow.signal_source == SignalSource::EBPF
            && meta_packet.is_socket_closed
            && count > 0
        {
            if meta_packet.lookup_key.direction == PacketDirection::ClientToServer {
                node.residual_request += count;
            } else {
                node.residual_request -= count;
            }
        }

        // Enterprise Edition Feature: packet-sequence
        if let Some(output) = self.pseq_output.as_mut() {
            Self::append_to_block(flow_config, output, &mut node, meta_packet);
        }
        node
    }

    fn new_udp_node(&mut self, config: &Config, meta_packet: &mut MetaPacket) -> Box<FlowNode> {
        let flow_config = config.flow;
        let mut node = self.init_flow(config, meta_packet);
        meta_packet.flow_id = node.tagged_flow.flow.flow_id;
        meta_packet.second_in_minute =
            (node.tagged_flow.flow.start_time.as_secs() % SECONDS_IN_MINUTE) as u8;
        meta_packet.is_active_service = node.tagged_flow.flow.is_active_service;
        node.flow_state = FlowState::Established;
        // For eBPF UDP Flow, there is no special treatment for timeout.
        node.timeout = flow_config.flow_timeout.opening; // use opening timeout
        let mut reverse = false;
        if node.tagged_flow.flow.signal_source != SignalSource::EBPF {
            // eBPF Flow only use server_port to correct the direction.
            reverse = self.update_l4_direction(meta_packet, &mut node, true);
        }
        if flow_config.collector_enabled {
            self.collect_metric(config, &mut node, meta_packet, !reverse, true);
        }
        node
    }

    fn new_other_node(&mut self, config: &Config, meta_packet: &mut MetaPacket) -> Box<FlowNode> {
        let mut node = self.init_flow(config, meta_packet);
        meta_packet.flow_id = node.tagged_flow.flow.flow_id;
        meta_packet.second_in_minute =
            (node.tagged_flow.flow.start_time.as_secs() % SECONDS_IN_MINUTE) as u8;
        node.flow_state = FlowState::Established;
        // opening timeout
        node.timeout = config.flow.flow_timeout.opening;
        if config.flow.collector_enabled {
            self.collect_metric(
                config,
                &mut node,
                meta_packet,
                meta_packet.lookup_key.direction == PacketDirection::ClientToServer,
                true,
            );
        }
        node
    }

    fn new_flow_node(
        &mut self,
        config: &Config,
        meta_packet: &mut MetaPacket,
    ) -> Option<Box<FlowNode>> {
        if self.size as usize >= self.capacity {
            self.stats_counter
                .drop_by_capacity
                .fetch_add(1, Ordering::Relaxed);
            self.lookup_without_flow(config, meta_packet);
            return None;
        }

        self.stats_counter.new.fetch_add(1, Ordering::Relaxed);
        let mut node = match meta_packet.lookup_key.proto {
            IpProtocol::TCP => self.new_tcp_node(config, meta_packet),
            IpProtocol::UDP => self.new_udp_node(config, meta_packet),
            _ => self.new_other_node(config, meta_packet),
        };

        if meta_packet.signal_source == SignalSource::EBPF {
            node.tagged_flow.flow.pod_id = meta_packet.pod_id;
            if node.meta_flow_log.is_some() && node.meta_flow_log.as_ref().unwrap().server_port == 0
            {
                // For ebpf data, if server_port is 0, it means that parsed data failed,
                // the info in node maybe wrong, we should not create this node.
                self.stats_counter.closed.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        self.size += 1;
        self.stats_counter
            .concurrent
            .fetch_add(1, Ordering::Relaxed);
        Some(node)
    }

    fn flush_queue(&mut self, config: &FlowConfig, now: Duration) {
        if now > config.flush_interval + self.last_queue_flush {
            self.l7_stats_output.flush();
            if let Some(o) = self.tflow_output.as_mut() {
                o.flush();
            }
            self.l7_log_output.flush();
            if let Some(o) = self.pseq_output.as_mut() {
                o.flush();
            }
            self.last_queue_flush = now;
        }
    }

    fn push_to_flow_stats_queue(&mut self, tagged_flow: Arc<BatchedBox<TaggedFlow>>) {
        self.stats_counter.flow_delay.fetch_max(
            self.system_time.as_nanos() as i64 - tagged_flow.flow.flow_stat_time.as_nanos() as i64,
            Ordering::Relaxed,
        );

        if let Some(output) = self.tflow_output.as_mut() {
            output.send(tagged_flow);
        }
    }

    fn ebpf_timeout_gpid(&mut self, flow: &Flow) -> Option<(usize, NonZeroU32)> {
        let local = match flow.tap_side {
            TapSide::ClientProcess => FLOW_METRICS_PEER_SRC,
            TapSide::ServerProcess => FLOW_METRICS_PEER_DST,
            _ => return None,
        };
        if flow.flow_metrics_peers[local].gpid != 0 {
            return None;
        }

        // eBPF assigns socket IDs to (TGID, fd), and the capture port keeps the TGID.
        let pid = flow.flow_key.tap_port.ebpf_process_id()?;
        self.process_gpid.refresh();
        let gpid = self
            .process_gpid
            .lookup_by_pid(u32::from(flow.flow_key.agent_id), pid);
        NonZeroU32::new(gpid).map(|gpid| (local, gpid))
    }

    fn flush_l7_perf_stats(
        &mut self,
        config: &FlowConfig,
        collect_stats: bool,
        tagged_flow: Arc<BatchedBox<TaggedFlow>>,
        flow_end: bool,
        cached_l7_perf_stats: Option<(L7PerfStats, L7PerfStats)>,
    ) {
        if !collect_stats {
            return;
        }
        let flow = &tagged_flow.flow;
        let Some(flow_perf) = flow.flow_perf_stats.as_ref() else {
            return;
        };

        let stats_by_direction = {
            let mut perf_cache = self.perf_cache.borrow_mut();
            let (forward, backward) = if flow_end {
                cached_l7_perf_stats.unwrap_or_else(|| {
                    perf_cache
                        .rrt_cache
                        .collect_flow_perf_stats(flow.flow_id)
                        .unwrap_or_default()
                })
            } else {
                (L7PerfStats::default(), L7PerfStats::default())
            };
            [(false, forward), (true, backward)].map(|(is_reversed, mut stats)| {
                stats.err_timeout =
                    perf_cache
                        .timeout_cache
                        .pop_timeout_count(flow.flow_id, flow_end, is_reversed)
                        as u32;
                (is_reversed, stats)
            })
        };

        let local_gpid = if !config.process_gpid_sync_interval.is_zero()
            && stats_by_direction
                .iter()
                .any(|(_, stats)| stats.err_timeout != 0)
        {
            self.ebpf_timeout_gpid(flow)
        } else {
            None
        };
        for (is_reversed, stats) in stats_by_direction {
            let mut mini_flow = MiniFlow::from(flow);
            if stats.err_timeout != 0 {
                if let Some((local, gpid)) = local_gpid {
                    mini_flow.peers[local].gpid = gpid.get();
                    mini_flow.gpid_from_local_pid = true;
                }
            }
            let l7_stats = L7Stats {
                stats,
                flow_id: flow.flow_id,
                signal_source: flow.signal_source,
                time_in_second: self.start_time,
                l7_protocol: flow_perf.l7_protocol,
                mini_flow,
                is_reversed,
                ..Default::default()
            };
            self.l7_stats_output
                .send(self.l7_stats_allocator.allocate_one_with(l7_stats));
        }
    }

    // go 版本的removeAndOutput
    fn node_removed_aftercare(
        &mut self,
        config: &Config,
        mut node: Box<FlowNode>,
        timeout: Duration,
        meta_packet: Option<&mut MetaPacket>,
    ) {
        if config.flow.collector_enabled {
            if let Some(tcp_segments) = node.tcp_segments.as_mut() {
                if let Some(mut packets) = tcp_segments.flush() {
                    let mut packets = packets
                        .drain(..)
                        .map(|x| x.into_any().downcast::<MetaPacket>().unwrap())
                        .collect::<Vec<Box<MetaPacket>>>();
                    for packet in &mut packets {
                        let direction =
                            packet.lookup_key.direction == PacketDirection::ClientToServer;
                        self.collect_metric(config, &mut node, packet, direction, false);
                    }
                }
            }
        }

        // 统计数据输出前矫正流方向
        self.update_flow_direction(&mut node, meta_packet);
        // update_flow_direction 可能反转流，reverse() 只把 tap_side 置 Rest 而不更新
        // directions；关闭快照的 MiniFlow 直接拷贝 directions，必须在复制前重算。
        node.tagged_flow
            .flow
            .set_tap_side(config.flow.agent_type, config.flow.cloud_gateway_traffic);

        let mut flow = &mut node.tagged_flow.flow;
        let cached_l7_perf_stats = if config.flow.collector_enabled {
            if let Some(perf_stats) = flow.flow_perf_stats.as_mut() {
                let cached = self
                    .perf_cache
                    .borrow_mut()
                    .rrt_cache
                    .collect_flow_perf_stats(flow.flow_id);
                if let Some((forward, backward)) = cached {
                    perf_stats.l7.sequential_merge(&forward);
                    perf_stats.l7.sequential_merge(&backward);
                    Some((forward, backward))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if flow.signal_source == SignalSource::EBPF {
            // the flow which from eBPF, it's close_type always be CloseType::Timeout
            flow.close_type = CloseType::Timeout;
        } else {
            flow.update_close_type(node.flow_state);
        }
        flow.end_time = timeout.into();
        flow.flow_stat_time = Timestamp::from_nanos(
            (timeout.as_nanos() / STATISTICAL_INTERVAL.as_nanos() * STATISTICAL_INTERVAL.as_nanos())
                as u64,
        );

        // Enterprise Edition Feature: packet-sequence
        if flow.flow_key.proto == IpProtocol::TCP {
            if let Some(output) = self.pseq_output.as_mut() {
                if let Some(block) = node.packet_sequence_block.take() {
                    output.send(block);
                }
            }
        }

        let mut collect_stats = false;
        if config.flow.collector_enabled
            && (flow.flow_key.proto == IpProtocol::TCP
                || flow.flow_key.proto == IpProtocol::UDP
                || flow.flow_key.proto == IpProtocol::ICMPV4
                || flow.flow_key.proto == IpProtocol::ICMPV6)
        {
            if let Some(perf) = node.meta_flow_log.as_mut() {
                perf.copy_and_reset_l4_perf_data(flow.reversed, &mut flow);

                collect_stats = true;
            }
        }

        self.size -= 1;
        self.stats_counter
            .concurrent
            .fetch_sub(1, Ordering::Relaxed);
        self.stats_counter.closed.fetch_add(1, Ordering::Relaxed);

        let tagged_flow = Arc::new(
            self.tagged_flow_allocator
                .allocate_one_with(node.tagged_flow.clone()),
        );
        let flow_id = tagged_flow.flow.flow_id;

        self.flush_l7_perf_stats(
            config.flow,
            collect_stats,
            tagged_flow.clone(),
            true,
            cached_l7_perf_stats,
        );
        self.push_to_flow_stats_queue(tagged_flow);
        if let Some(log) = node.meta_flow_log.take() {
            FlowLog::recycle(&mut self.tcp_perf_pool, *log);
        }
        self.perf_cache.borrow_mut().remove_flow(flow_id);

        self.flow_node_pool.put(node);
    }

    // go 版本的copyAndOutput
    fn node_updated_aftercare(
        &mut self,
        config: &FlowConfig,
        node: &mut FlowNode,
        timestamp: Duration,
        meta_packet: Option<&mut MetaPacket>,
    ) {
        // if this function is called by inject_flush_ticker (no meta_packet),
        // skip statistical interval check because timestamp will be equal to
        // flow_stat_time
        if node.packet_in_tick
            && (meta_packet.is_none()
                || timestamp >= node.tagged_flow.flow.flow_stat_time + STATISTICAL_INTERVAL
                || timestamp < node.tagged_flow.flow.flow_stat_time)
        {
            self.update_flow_direction(node, meta_packet); // 每个流统计数据输出前矫正流方向
            node.tagged_flow.flow.close_type = CloseType::ForcedReport;
            let flow = &mut node.tagged_flow.flow;
            if !config.collector_enabled {
                return;
            }
            flow.set_tap_side(config.agent_type, config.cloud_gateway_traffic);

            let mut collect_stats = false;
            if flow.flow_key.proto == IpProtocol::TCP
                || flow.flow_key.proto == IpProtocol::UDP
                || flow.flow_key.proto == IpProtocol::ICMPV4
                || flow.flow_key.proto == IpProtocol::ICMPV6
            {
                if let Some(perf) = node.meta_flow_log.as_mut() {
                    perf.copy_and_reset_l4_perf_data(flow.reversed, flow);
                    collect_stats = true;
                }
            }

            let tagged_flow = Arc::new(
                self.tagged_flow_allocator
                    .allocate_one_with(node.tagged_flow.clone()),
            );
            self.flush_l7_perf_stats(config, collect_stats, tagged_flow.clone(), false, None);
            self.push_to_flow_stats_queue(tagged_flow);
            node.reset_flow_stat_info();
        }
    }

    // When a socket close event is received, the event is sent to the SessionAggregator to prevent the accumulation of the SessionAggregator
    fn send_socket_close_event(&mut self, node: &FlowNode) {
        match node.meta_flow_log.as_ref() {
            Some(l) => {
                let l7_protocol = l.l7_protocol_enum.get_l7_protocol();
                // If this protocol has session_id, the AppProto in SessionAggregator cannot be found based on flow_id alone.
                if !l7_protocol.has_session_id() {
                    let session_key = MetaAppProto::session_key(
                        node.tagged_flow.flow.signal_source,
                        node.tagged_flow.flow.flow_id,
                        l7_protocol,
                        None,
                        node.last_cap_seq,
                    );
                    self.l7_log_output.send(AppProto::SocketClosed(session_key));
                }
            }
            _ => {}
        }
    }

    fn write_to_app_proto_log(
        &mut self,
        config: &FlowConfig,
        node: &mut FlowNode,
        meta_packet: &MetaPacket,
        l7_info: L7ProtocolInfo,
        local_gpid: Option<NonZeroU32>,
    ) {
        let domain = l7_info.get_request_domain();
        if !domain.is_empty() {
            node.tagged_flow.flow.request_domain = domain;
        }

        if let Some(head) = l7_info.app_proto_head() {
            node.tagged_flow
                .flow
                .set_tap_side(config.agent_type, config.cloud_gateway_traffic);

            if let Some(mut app_proto) =
                MetaAppProto::new(&node.tagged_flow, meta_packet, l7_info, head)
            {
                if let Some(gpid) = local_gpid {
                    app_proto.base_info.set_local_process_gpid(gpid);
                }
                self.l7_log_output
                    .send(AppProto::MetaAppProto(Box::new(app_proto)));
            }
        }
    }

    fn update_l4_direction(
        &mut self,
        meta_packet: &mut MetaPacket,
        node: &mut FlowNode,
        is_first_packet: bool,
    ) -> bool {
        let lookup_key = &meta_packet.lookup_key;
        let (src_l3_epc_id, dst_l3_epc_id) = if let Some(ep) = node.endpoint_data_cache.as_ref() {
            (
                ep.src_info().l3_epc_id as i16,
                ep.dst_info().l3_epc_id as i16,
            )
        } else {
            (0, 0)
        };
        let flow_src_key = ServiceKey::new(lookup_key.src_ip, src_l3_epc_id, lookup_key.src_port);
        let flow_dst_key = ServiceKey::new(lookup_key.dst_ip, dst_l3_epc_id, lookup_key.dst_port);
        let (mut flow_src_score, mut flow_dst_score) = match lookup_key.proto {
            // TCP/UDP
            IpProtocol::TCP => {
                let tcp_data = if let ProtocolData::TcpHeader(tcp_data) = &meta_packet.protocol_data
                {
                    tcp_data
                } else {
                    unreachable!()
                };
                self.service_table.get_tcp_score(
                    is_first_packet,
                    meta_packet.need_reverse_flow,
                    lookup_key.direction,
                    tcp_data.flags,
                    false,
                    false,
                    flow_src_key,
                    flow_dst_key,
                )
            }
            IpProtocol::UDP => self.service_table.get_udp_score(
                is_first_packet,
                meta_packet.need_reverse_flow,
                lookup_key.direction,
                flow_src_key,
                flow_dst_key,
            ),
            _ => unimplemented!(),
        };

        if PacketDirection::ServerToClient == meta_packet.lookup_key.direction {
            mem::swap(&mut flow_src_score, &mut flow_dst_score);
        }

        let mut reverse = false;
        if !ServiceTable::is_client_to_server(flow_src_score, flow_dst_score) {
            mem::swap(&mut flow_src_score, &mut flow_dst_score);
            Self::reverse_flow(node, is_first_packet);
            meta_packet.lookup_key.direction = meta_packet.lookup_key.direction.reversed();
            reverse = true;
        }

        node.tagged_flow.flow.direction_score = flow_dst_score;
        node.tagged_flow.flow.is_active_service = ServiceTable::is_active_service(flow_dst_score);
        return reverse;
    }

    // just for ebpf, tcp flow.is_active_service is always true,
    // but udp flow.is_active_service still needs to continue to judge.
    fn update_udp_is_active(&mut self, node: &mut FlowNode, direction: PacketDirection) {
        // If it is already an active service, we do not need to continue to query.
        if !node.tagged_flow.flow.is_active_service {
            let flow_key = &node.tagged_flow.flow.flow_key;
            let (src_l3_epc_id, dst_l3_epc_id) = if let Some(ep) = node.endpoint_data_cache.as_ref()
            {
                (
                    ep.src_info().l3_epc_id as i16,
                    ep.dst_info().l3_epc_id as i16,
                )
            } else {
                (0, 0)
            };
            // Because the flow direction is already correct, we can use flow_key's
            // ip_src, port_src and ip_dst, port_dst directly without swapping them.
            let src_key = ServiceKey::new(flow_key.ip_src, src_l3_epc_id, flow_key.port_src);
            let dst_key = ServiceKey::new(flow_key.ip_dst, dst_l3_epc_id, flow_key.port_dst);

            node.tagged_flow.flow.is_active_service = self
                .service_table
                .is_ebpf_active_udp_service(src_key, dst_key, direction);
        }
    }

    fn update_flow_direction(&mut self, node: &mut FlowNode, meta_packet: Option<&mut MetaPacket>) {
        if node.tagged_flow.flow.signal_source == SignalSource::EBPF {
            // The direction of eBPF Flow is determined when FlowPerf::l7_parse is called for the
            // first time, and no further correction is required.
            return;
        }
        let flow_key = &node.tagged_flow.flow.flow_key;
        let src_epc_id = node.tagged_flow.flow.flow_metrics_peers[0].l3_epc_id as i16;
        let dst_epc_id = node.tagged_flow.flow.flow_metrics_peers[1].l3_epc_id as i16;

        let flow_src_key = ServiceKey::new(flow_key.ip_src, src_epc_id, flow_key.port_src);
        let flow_dst_key = ServiceKey::new(flow_key.ip_dst, dst_epc_id, flow_key.port_dst);
        let (mut flow_src_score, mut flow_dst_score) = match flow_key.proto {
            IpProtocol::TCP => {
                let toa_sent_by_src = node.tagged_flow.flow.flow_metrics_peers[0].nat_source
                    == TapPort::NAT_SOURCE_TOA;
                let toa_sent_by_dst = node.tagged_flow.flow.flow_metrics_peers[1].nat_source
                    == TapPort::NAT_SOURCE_TOA;
                self.service_table.get_tcp_score(
                    false,
                    false,
                    PacketDirection::ClientToServer,
                    TcpFlags::empty(),
                    toa_sent_by_src,
                    toa_sent_by_dst,
                    flow_src_key,
                    flow_dst_key,
                )
            }
            IpProtocol::UDP => self.service_table.get_udp_score(
                false,
                false,
                PacketDirection::ClientToServer,
                flow_src_key,
                flow_dst_key,
            ),
            _ => return,
        };

        if !ServiceTable::is_client_to_server(flow_src_score, flow_dst_score) {
            mem::swap(&mut flow_src_score, &mut flow_dst_score);
            Self::reverse_flow(node, false);
            if let Some(pkt) = meta_packet {
                pkt.lookup_key.direction = pkt.lookup_key.direction.reversed();
            }
        }

        node.tagged_flow.flow.direction_score = flow_dst_score;
        node.tagged_flow.flow.is_active_service = ServiceTable::is_active_service(flow_dst_score);
    }

    fn reverse_flow(node: &mut FlowNode, is_first_packet: bool) {
        node.policy_in_tick.swap(0, 1);
        node.policy_data_cache.swap(0, 1);
        if let Some(ep) = node.endpoint_data_cache.as_mut() {
            ep.reverse();
        }
        node.tagged_flow.flow.reverse(is_first_packet);
        node.tagged_flow.tag.reverse();
        if let Some(tcp_segments) = node.tcp_segments.as_mut() {
            tcp_segments.reverse();
        }
        // Enterprise Edition Feature: packet-sequence
        if node.packet_sequence_block.is_some() {
            node.packet_sequence_block
                .as_mut()
                .unwrap()
                .reverse_needed_for_new_packet();
        }
    }

    fn rectify_flow_direction(
        &mut self,
        node: &mut FlowNode,
        meta_packet: &mut MetaPacket,
        is_first_packet: bool,
    ) {
        let need_reverse = if node.tagged_flow.flow.flow_key.ip_src == meta_packet.lookup_key.src_ip
            && node.tagged_flow.flow.flow_key.port_src == meta_packet.lookup_key.src_port
        {
            // If flow_key.ip_src and flow_key.port_src of node.tagged_flow.flow are the same as
            // that of meta_packet, but the direction of meta_packet is S2C, reverse flow
            meta_packet.lookup_key.direction == PacketDirection::ServerToClient
        } else {
            // If flow_key.ip_src or flow_key.port_src of node.tagged_flow.flow is different
            // from that of meta_packet, and the direction of meta_packet is C2S, reverse flow
            meta_packet.lookup_key.direction == PacketDirection::ClientToServer
        };

        if need_reverse {
            Self::reverse_flow(node, is_first_packet);
            // After modifying the flow direction, it is necessary to synchronize the service table to
            // avoid incorrect directions in subsequent queries
            let flow = &node.tagged_flow.flow;
            if flow.signal_source != SignalSource::EBPF {
                let src_epc_id = flow.flow_metrics_peers[0].l3_epc_id as i16;
                let dst_epc_id = flow.flow_metrics_peers[1].l3_epc_id as i16;
                let flow_key = &flow.flow_key;
                self.service_table.reset_score(
                    ServiceKey::new(flow_key.ip_src, src_epc_id, flow_key.port_src),
                    ServiceKey::new(flow_key.ip_dst, dst_epc_id, flow_key.port_dst),
                )
            }
        }
    }

    fn update_flow_metrics_peers(node: &mut FlowNode, meta_packet: &mut MetaPacket) {
        let Some(ep) = node.endpoint_data_cache.as_ref() else {
            return;
        };

        let src_info = ep.src_info();
        let peer_src = &mut node.tagged_flow.flow.flow_metrics_peers[0];
        let mut reset_tap_side =
            peer_src.is_l2_end != src_info.l2_end || peer_src.is_l3_end != src_info.l3_end;
        peer_src.is_device = src_info.is_device;
        peer_src.is_vip_interface = src_info.is_vip_interface;
        peer_src.is_l2_end = src_info.l2_end;
        peer_src.is_l3_end = src_info.l3_end;
        peer_src.l3_epc_id = src_info.l3_epc_id;
        peer_src.is_vip = src_info.is_vip;
        peer_src.is_local_mac = src_info.is_local_mac;
        peer_src.is_local_ip = src_info.is_local_ip;

        let dst_info = ep.dst_info();
        let peer_dst = &mut node.tagged_flow.flow.flow_metrics_peers[1];
        reset_tap_side = reset_tap_side
            || peer_dst.is_l2_end != dst_info.l2_end
            || peer_dst.is_l3_end != dst_info.l3_end;
        peer_dst.is_device = dst_info.is_device;
        peer_dst.is_vip_interface = dst_info.is_vip_interface;
        peer_dst.is_l2_end = dst_info.l2_end;
        peer_dst.is_l3_end = dst_info.l3_end;
        peer_dst.l3_epc_id = dst_info.l3_epc_id;
        peer_dst.is_vip = dst_info.is_vip;
        peer_dst.is_local_mac = dst_info.is_local_mac;
        peer_dst.is_local_ip = dst_info.is_local_ip;

        meta_packet.set_vip_info(src_info.real_ip, dst_info.real_ip);

        // When there is a change in l2end or l3end, the tap side needs to be recalculated
        if reset_tap_side {
            node.tagged_flow.flow.tap_side = TapSide::Rest;
        }
    }

    // Before this function is called, the MAC address and IP address recorded in the flow node are
    // the same as the first packet. Therefore, the endpoints and policies here must be the same as
    // those of Packet.
    fn init_endpoint_and_policy_data(&mut self, node: &mut FlowNode, meta_packet: &mut MetaPacket) {
        if let Some(data) = meta_packet.endpoint_data.as_ref() {
            node.endpoint_data_cache = Some(data.clone());
            Self::update_flow_metrics_peers(node, meta_packet);
        }

        // init policy data
        if let Some(policy_data) = meta_packet.policy_data.as_ref() {
            node.policy_data_cache[PacketDirection::ClientToServer as usize] =
                Some(policy_data.clone());
        }
        node.tagged_flow.tag.policy_data = node.policy_data_cache.clone();
    }

    // When this function is called, the direction of MAC, IP, etc. recorded in the flow node is c2s,
    // and the endpoints and policies need to be corrected according to the direction in packet.
    fn update_endpoint_and_policy_data(
        &mut self,
        node: &mut FlowNode,
        meta_packet: &mut MetaPacket,
    ) {
        // update endpoint
        if let Some(data) = meta_packet.endpoint_data.as_ref() {
            match meta_packet.lookup_key.direction {
                PacketDirection::ClientToServer => {
                    node.endpoint_data_cache = Some(data.clone());
                }
                PacketDirection::ServerToClient => {
                    node.endpoint_data_cache = Some(data.reversed());
                }
            }
        }

        Self::update_flow_metrics_peers(node, meta_packet);

        // update policy data
        if let Some(policy_data) = meta_packet.policy_data.as_ref() {
            node.policy_data_cache[meta_packet.lookup_key.direction as usize] =
                Some(policy_data.clone());
        }
        node.tagged_flow.tag.policy_data = node.policy_data_cache.clone();
    }

    fn update_stats_counter(c: &FlowMapCounter, slots: u64, max_depth: u64) {
        c.slots.swap(slots, Ordering::Relaxed);
        c.slot_max_depth.fetch_max(max_depth, Ordering::Relaxed);
    }
}

#[rustfmt::skip]
pub struct FlowMapCounter {
    new: AtomicU64,                      // the number of created flow
    closed: AtomicU64,                   // the number of closed flow
    drop_by_window: AtomicU64,           // times of flush which drop by window
    drop_by_capacity: AtomicU64,         // packet counter which drop by capacity
    drop_by_queue: AtomicU64,            // packet counter which drop by queue
    packet_delay: AtomicI64,             // inject_meta_packet delay compared to ntp corrected system time
    flush_delay: AtomicI64,              // inject_flush_ticker delay compared to ntp corrected system time
    flow_delay: AtomicI64,               // output flow `flow_stat_time` delay compared to ntp corrected system time
    concurrent: AtomicU64,               // current the number of FlowNode
    slots: AtomicU64,                    // current the length of HashMap
    slot_max_depth: AtomicU64,           // the max length of Vec<FlowNode>
    total_scan: AtomicU64,               // the total number of iteration to scan over Vec<FlowNode>
    time_set_shrinks: AtomicU64,         // the total number of time_set HashSet shrinks
    l7_perf_cache_counters: L7PerfCacheCounter,
}

impl FlowMapCounter {
    fn new(l7_perf_cache_counters: L7PerfCacheCounter) -> Self {
        Self {
            new: AtomicU64::new(0),
            closed: AtomicU64::new(0),
            drop_by_window: AtomicU64::new(0),
            drop_by_capacity: AtomicU64::new(0),
            drop_by_queue: AtomicU64::new(0),
            packet_delay: AtomicI64::new(0),
            flush_delay: AtomicI64::new(0),
            flow_delay: AtomicI64::new(0),
            concurrent: AtomicU64::new(0),
            slots: AtomicU64::new(0),
            slot_max_depth: AtomicU64::new(0),
            total_scan: AtomicU64::new(0),
            time_set_shrinks: AtomicU64::new(0),
            l7_perf_cache_counters,
        }
    }
}

impl RefCountable for FlowMapCounter {
    fn get_counters(&self) -> Vec<Counter> {
        let concurrent = self.concurrent.load(Ordering::Relaxed);
        let slots = self.slots.swap(0, Ordering::Relaxed);

        vec![
            (
                "new",
                CounterType::Gauged,
                CounterValue::Unsigned(self.new.swap(0, Ordering::Relaxed)),
            ),
            (
                "closed",
                CounterType::Gauged,
                CounterValue::Unsigned(self.closed.swap(0, Ordering::Relaxed)),
            ),
            (
                "drop_by_window",
                CounterType::Gauged,
                CounterValue::Unsigned(self.drop_by_window.swap(0, Ordering::Relaxed)),
            ),
            (
                "drop_by_capacity",
                CounterType::Gauged,
                CounterValue::Unsigned(self.drop_by_capacity.swap(0, Ordering::Relaxed)),
            ),
            (
                "drop_by_queue",
                CounterType::Gauged,
                CounterValue::Unsigned(self.drop_by_queue.swap(0, Ordering::Relaxed)),
            ),
            (
                "packet_delay",
                CounterType::Gauged,
                CounterValue::Signed(self.packet_delay.swap(0, Ordering::Relaxed)),
            ),
            (
                "flush_delay",
                CounterType::Gauged,
                CounterValue::Signed(self.flush_delay.swap(0, Ordering::Relaxed)),
            ),
            (
                "flow_delay",
                CounterType::Gauged,
                CounterValue::Signed(self.flow_delay.swap(0, Ordering::Relaxed)),
            ),
            (
                "concurrent",
                CounterType::Gauged,
                CounterValue::Unsigned(concurrent),
            ),
            (
                "slot_max_depth",
                CounterType::Gauged,
                CounterValue::Unsigned(self.slot_max_depth.swap(0, Ordering::Relaxed)),
            ),
            (
                "total_scan",
                CounterType::Gauged,
                CounterValue::Unsigned(self.total_scan.swap(0, Ordering::Relaxed)),
            ),
            ("slots", CounterType::Gauged, CounterValue::Unsigned(slots)),
            (
                "time_set_shrinks",
                CounterType::Gauged,
                CounterValue::Unsigned(self.time_set_shrinks.swap(0, Ordering::Relaxed)),
            ),
            (
                "l7_perf_cache_len",
                CounterType::Gauged,
                CounterValue::Unsigned(
                    self.l7_perf_cache_counters
                        .rrt_cache_len
                        .load(Ordering::Relaxed),
                ),
            ),
            (
                "l7_timeout_cache_len",
                CounterType::Gauged,
                CounterValue::Unsigned(
                    self.l7_perf_cache_counters
                        .timeout_cache_len
                        .load(Ordering::Relaxed),
                ),
            ),
        ]
    }
}

pub fn _reverse_meta_packet(packet: &mut MetaPacket) {
    let lookup_key = &mut packet.lookup_key;
    mem::swap(&mut lookup_key.src_ip, &mut lookup_key.dst_ip);
    mem::swap(&mut lookup_key.src_port, &mut lookup_key.dst_port);
    mem::swap(&mut lookup_key.src_mac, &mut lookup_key.dst_mac);
    mem::swap(&mut lookup_key.l2_end_0, &mut lookup_key.l2_end_1);
    if let Some(ep) = packet.endpoint_data.as_mut() {
        ep.reverse();
    }
}

pub fn _new_flow_map_and_receiver(
    agent_type: AgentType,
    flow_timeout: Option<FlowTimeout>,
    ignore_idc_vlan: bool,
) -> (ModuleConfig, FlowMap, Receiver<Arc<BatchedBox<TaggedFlow>>>) {
    let (config, flow_map, flow_receiver, _) = _new_flow_map_and_receiver_with_process_gpid(
        agent_type,
        flow_timeout,
        ignore_idc_vlan,
        ProcessGpidTable::default(),
    );
    (config, flow_map, flow_receiver)
}

fn _new_flow_map_and_receiver_with_process_gpid(
    agent_type: AgentType,
    flow_timeout: Option<FlowTimeout>,
    ignore_idc_vlan: bool,
    process_gpid_table: ProcessGpidTable,
) -> (
    ModuleConfig,
    FlowMap,
    Receiver<Arc<BatchedBox<TaggedFlow>>>,
    Receiver<AppProto>,
) {
    let (_, mut policy_getter) = Policy::new(1, 0, 0, 1 << 10, 1 << 14, false, false);
    policy_getter.disable();
    let queue_debugger = QueueDebugger::new();
    let (output_queue_sender, output_queue_receiver, _) =
        queue::bounded_with_debug(256, "", &queue_debugger);
    let (l7_stats_output_queue_sender, _, _) = queue::bounded_with_debug(256, "", &queue_debugger);
    let (app_proto_log_queue, app_proto_log_receiver, _) =
        queue::bounded_with_debug(256, "", &queue_debugger);
    let (packet_sequence_queue, _, _) = queue::bounded_with_debug(256, "", &queue_debugger); // Enterprise Edition Feature: packet-sequence
    let mut config = ModuleConfig {
        flow: FlowConfig {
            agent_type,
            collector_enabled: true,
            l4_performance_enabled: true,
            l7_metrics_enabled: true,
            app_proto_log_enabled: true,
            ignore_idc_vlan: ignore_idc_vlan,
            flow_timeout: flow_timeout.unwrap_or(super::TcpTimeout::default().into()),
            ..(&UserConfig::standalone_default()).into()
        },
        ..Default::default()
    };
    // Any
    config.flow.l7_log_tap_types[0] = true;
    config.flow.agent_type = agent_type;
    let flow_map = FlowMap::new(
        0,
        Some(output_queue_sender),
        l7_stats_output_queue_sender,
        policy_getter,
        process_gpid_table,
        app_proto_log_queue,
        Arc::new(AtomicI64::new(0)),
        &config.flow,
        Some(packet_sequence_queue), // Enterprise Edition Feature: packet-sequence
        Arc::new(stats::Collector::new("", Arc::new(AtomicI64::new(0)))),
        false,
    );

    (
        config,
        flow_map,
        output_queue_receiver,
        app_proto_log_receiver,
    )
}

pub fn _new_meta_packet<'a>() -> MetaPacket<'a> {
    let mut packet = MetaPacket::default();
    packet.lookup_key = LookupKey {
        timestamp: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .into(),
        src_mac: MacAddr::from_str("12:34:56:78:9A:BC").unwrap(),
        dst_mac: MacAddr::from_str("21:43:65:87:A9:CB").unwrap(),
        eth_type: EthernetType::IPV4,
        proto: IpProtocol::TCP,
        src_ip: Ipv4Addr::new(8, 8, 8, 8).into(),
        dst_ip: Ipv4Addr::new(114, 114, 114, 114).into(),
        src_port: 12345,
        dst_port: 22,
        tap_type: CaptureNetworkType::Idc(1),
        ..Default::default()
    };
    packet.header_type = HeaderType::Ipv4Tcp;
    packet.tap_port = TapPort(65533);
    packet.packet_len = 128;
    packet.protocol_data = ProtocolData::TcpHeader(MetaPacketTcpHeader {
        data_offset: 5,
        flags: TcpFlags::SYN,
        ack: 0,
        seq: 0,
        ..Default::default()
    });
    packet.endpoint_data = Some(EndpointDataPov::new(Arc::new(EndpointData {
        src_info: EndpointInfo {
            real_ip: Ipv4Addr::UNSPECIFIED.into(),
            l2_end: false,
            l3_end: false,
            is_device: false,
            is_vip_interface: false,
            is_vip: false,
            is_local_mac: false,
            is_local_ip: false,

            l2_epc_id: EPC_DEEPFLOW,
            l3_epc_id: 1,
        },
        dst_info: EndpointInfo {
            real_ip: Ipv4Addr::UNSPECIFIED.into(),
            l2_end: false,
            l3_end: false,
            is_device: false,
            is_vip_interface: false,
            is_vip: false,
            is_local_mac: false,
            is_local_ip: false,

            l2_epc_id: EPC_DEEPFLOW,
            l3_epc_id: EPC_INTERNET,
        },
    })));
    packet
}

// 对应 flow_generator_test.go
#[cfg(test)]
mod tests {
    use std::{net::IpAddr, ops::Add, time};

    use super::*;

    use crate::{
        common::{
            enums::EthernetType,
            flow::CloseType,
            l7_protocol_log::{LogCache, LogCacheKey, ParseParam},
            meta_packet::TraceInfo,
            tap_port::TapPort,
        },
        flow_generator::protocol_logs::L7ResponseStatus,
        utils::test::Capture,
    };
    use npb_pcap_policy::{DirectionType, NpbAction, NpbTunnelType, PolicyData, TapSide};
    use public::utils::net::MacAddr;

    const DEFAULT_DURATION: Duration = Duration::from_millis(10);

    impl FlowMap {
        fn reset_start_time(&mut self, d: Duration) {
            self.start_time = d;
            self.start_time_in_unit = (d.as_nanos() / TIME_UNIT.as_nanos()) as u64;
        }
    }

    #[cfg(target_os = "linux")]
    fn ebpf_http_packet(
        payload: &mut [u8],
        timestamp: Duration,
        cap_seq: u64,
        pid: u32,
        is_request: bool,
        local_is_client: bool,
    ) -> MetaPacket<'_> {
        use crate::ebpf::{DATA_SOURCE_SYSCALL, SK_BPF_DATA, SOCK_DIR_RCV, SOCK_DIR_SND};

        // The C record contains only integers, bools, arrays and a raw pointer.
        let mut event: SK_BPF_DATA = unsafe { mem::zeroed() };
        event.process_id = pid;
        event.thread_id = pid + 1;
        event.source = DATA_SOURCE_SYSCALL;
        event.socket_id = 1;
        event.socket_role = if local_is_client { 1 } else { 2 };
        event.direction = if is_request == local_is_client {
            SOCK_DIR_SND
        } else {
            SOCK_DIR_RCV
        };
        event.tuple.laddr[..4].copy_from_slice(&[10, 0, 0, 1]);
        event.tuple.raddr[..4].copy_from_slice(&[10, 0, 0, 2]);
        event.tuple.addr_len = 4;
        event.tuple.protocol = u8::from(IpProtocol::TCP);
        (event.tuple.lport, event.tuple.rport) = if local_is_client {
            (33678, 80)
        } else {
            (80, 33678)
        };
        event.timestamp = timestamp.as_micros() as u64;
        event.cap_seq = cap_seq;
        event.syscall_len = payload.len() as u64;
        event.cap_len = payload.len() as u32;
        event.cap_data = payload.as_mut_ptr().cast();
        unsafe { MetaPacket::from_ebpf(&mut event) }.unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ebpf_local_gpid_reaches_logs_and_metrics() {
        const AGENT_ID: u16 = 102;
        const PID: u32 = 2202;
        const GPID: u32 = 9004;
        let key = (u64::from(AGENT_ID) << 32) | u64::from(PID);

        let cases = [
            (false, true, true),
            (true, false, true),
            (true, true, true),
            (true, true, false),
        ];
        for (mapped, sync_enabled, local_is_client) in cases {
            let table = ProcessGpidTable::default();
            if mapped {
                table.update_for_test(1, AHashMap::from_iter([(key, GPID)]));
            }
            let (mut module_config, mut flow_map, _, log_receiver) =
                _new_flow_map_and_receiver_with_process_gpid(
                    AgentType::TtProcess,
                    None,
                    false,
                    table,
                );
            module_config.flow.agent_id = AGENT_ID;
            if sync_enabled {
                module_config.flow.process_gpid_sync_interval = Duration::from_secs(10);
            }
            flow_map.pseq_output = None;
            let debugger = QueueDebugger::new();
            let (stats_sender, stats_receiver, _) = queue::bounded_with_debug(16, "", &debugger);
            flow_map.l7_stats_output.queue = stats_sender;
            let config = Config {
                flow: &module_config.flow,
                log_parser: &module_config.log_parser,
                collector: &module_config.collector,
                ebpf: None,
            };
            let now = SystemTime::now().duration_since(time::UNIX_EPOCH).unwrap();
            let now = Duration::from_secs(now.as_secs());
            flow_map.reset_start_time(now);

            for (i, (is_request, payload)) in [
                (true, &b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"[..]),
                (false, &b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..]),
            ]
            .into_iter()
            .enumerate()
            {
                let mut payload = payload.to_vec();
                let mut packet = ebpf_http_packet(
                    &mut payload,
                    now + Duration::from_micros(i as u64 + 1),
                    i as u64,
                    PID,
                    is_request,
                    local_is_client,
                );
                flow_map.inject_meta_packet(&config, &mut packet);
            }
            flow_map.l7_log_output.flush();
            flow_map.l7_stats_output.flush();

            let local = usize::from(!local_is_client);
            let mut expected_pids = [0; 2];
            expected_pids[local] = PID;
            let mut expected_gpids = [0; 2];
            let local_lookup_hit = mapped && sync_enabled;
            if local_lookup_hit {
                expected_gpids[local] = GPID;
            }
            let mut logs = Vec::new();
            for _ in 0..2 {
                let AppProto::MetaAppProto(log) =
                    log_receiver.recv(Some(DEFAULT_DURATION)).unwrap()
                else {
                    panic!("expected an eBPF HTTP log");
                };
                assert_eq!(
                    [log.base_info.process_id_0, log.base_info.process_id_1],
                    expected_pids
                );
                assert_eq!([log.base_info.gpid_0, log.base_info.gpid_1], expected_gpids);
                let l7_stats = stats_receiver.recv(Some(DEFAULT_DURATION)).unwrap();
                assert_eq!(l7_stats.mini_flow.gpid_from_local_pid, local_lookup_hit);
                assert_eq!(
                    [
                        l7_stats.mini_flow.peers[0].gpid,
                        l7_stats.mini_flow.peers[1].gpid
                    ],
                    expected_gpids,
                );
                logs.push(log);
            }
            let mut response = logs.pop().unwrap();
            let mut request = logs.pop().unwrap();
            if local_is_client {
                response.base_info.process_id_0 = PID + 1;
                response.base_info.gpid_0 = GPID + 1;
            } else {
                response.base_info.process_id_1 = PID + 1;
                response.base_info.gpid_1 = GPID + 1;
            }
            if !local_lookup_hit {
                // A legacy socket GPID must not change how the session merges the PID.
                request.base_info.gpid_0 = GPID;
                expected_pids[local] = PID + 1;
                expected_gpids[local] = GPID;
            }
            request.session_merge(&mut response).unwrap();
            assert_eq!(
                [
                    request.base_info.process_id_0,
                    request.base_info.process_id_1
                ],
                expected_pids
            );
            assert_eq!(
                [request.base_info.gpid_0, request.base_info.gpid_1],
                expected_gpids
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ebpf_local_gpid_uses_current_mapping_for_timeout_reports() {
        const AGENT_ID: u16 = 102;
        const PID: u32 = 2202;
        const GPID: u32 = 9004;

        for (local_is_client, socket_gpid) in [(true, 0), (false, 0), (false, GPID + 1)] {
            let table = ProcessGpidTable::default();
            let (mut module_config, mut flow_map, _, _log_receiver) =
                _new_flow_map_and_receiver_with_process_gpid(
                    AgentType::TtProcess,
                    None,
                    false,
                    table.clone(),
                );
            module_config.flow.agent_id = AGENT_ID;
            module_config.flow.process_gpid_sync_interval = Duration::from_secs(10);
            module_config.log_parser.l7_log_session_aggr_max_timeout = Duration::from_secs(8);
            flow_map.pseq_output = None;
            let debugger = QueueDebugger::new();
            let (sender, receiver, _) = queue::bounded_with_debug(16, "", &debugger);
            flow_map.l7_stats_output.queue = sender;
            let config = Config {
                flow: &module_config.flow,
                log_parser: &module_config.log_parser,
                collector: &module_config.collector,
                ebpf: None,
            };
            let now = SystemTime::now().duration_since(time::UNIX_EPOCH).unwrap();
            let now = Duration::from_secs(now.as_secs());
            flow_map.reset_start_time(now);

            let mut payload = b"GET / HTTP/1.1\r\nHost: test\r\n\r\n".to_vec();
            let mut packet = ebpf_http_packet(
                &mut payload,
                now + Duration::from_micros(1),
                0,
                PID,
                true,
                local_is_client,
            );
            packet.endpoint_data = Some(EndpointDataPov::new(Arc::new(EndpointData::new(
                EndpointInfo {
                    l2_end: packet.lookup_key.l2_end_0,
                    ..Default::default()
                },
                EndpointInfo {
                    l2_end: packet.lookup_key.l2_end_1,
                    ..Default::default()
                },
            ))));
            if local_is_client {
                packet.gpid_0 = socket_gpid;
            } else {
                packet.gpid_1 = socket_gpid;
            }
            flow_map.inject_meta_packet(&config, &mut packet);
            flow_map.l7_stats_output.flush();
            let request = receiver.recv(Some(DEFAULT_DURATION)).unwrap();
            let local = usize::from(!local_is_client);
            assert_eq!(request.stats.request_count, 1);
            assert_eq!(request.mini_flow.peers[local].gpid, socket_gpid);

            let key = (u64::from(AGENT_ID) << 32) | u64::from(PID);
            table.update_for_test(1, AHashMap::from_iter([(key, GPID)]));
            // Simulate one expired and one pending reverse request.
            {
                let mut cache = flow_map.perf_cache.borrow_mut();
                let entry = cache.timeout_cache.get_or_insert_mut(packet.flow_id);
                entry.timeout[1] = 2;
                entry.in_cache[1] = 1;
            }

            let timeout_gpid = if socket_gpid == 0 { GPID } else { socket_gpid };
            let mut reports = Vec::with_capacity(16);
            for (delay, close_type, expected) in [
                (2, CloseType::ForcedReport, &[(true, 2)][..]),
                (12, CloseType::Timeout, &[(false, 1), (true, 1)][..]),
            ] {
                flow_map.inject_flush_ticker(
                    &config,
                    now + Duration::from_secs(delay) + config.flow.packet_delay,
                );
                flow_map.l7_stats_output.flush();
                receiver
                    .recv_all(&mut reports, Some(DEFAULT_DURATION))
                    .unwrap();
                for report in reports
                    .iter()
                    .filter(|report| report.stats.err_timeout == 0)
                {
                    assert_eq!(report.mini_flow.peers[local].gpid, socket_gpid);
                    assert!(!report.mini_flow.gpid_from_local_pid);
                }
                let timeouts = reports
                    .iter()
                    .filter(|report| report.stats.err_timeout != 0)
                    .map(|report| {
                        assert_eq!(report.mini_flow.close_type, close_type);
                        assert_eq!(report.mini_flow.peers[local].gpid, timeout_gpid);
                        assert_eq!(report.mini_flow.peers[1 - local].gpid, 0);
                        assert_eq!(report.mini_flow.gpid_from_local_pid, socket_gpid == 0);
                        (report.is_reversed, report.stats.err_timeout)
                    });
                assert!(timeouts.eq(expected.iter().copied()));
                reports.clear();
            }
            assert_eq!(
                flow_map
                    .perf_cache
                    .borrow()
                    .counters()
                    .timeout_cache_len
                    .load(Ordering::Relaxed),
                0
            );
        }
    }

    #[test]
    fn process_gpid_updates_packet_source_peer() {
        const CLIENT_AGENT_ID: u32 = 10;
        const CLIENT_PID: u32 = 20;
        const CLIENT_GPID: u32 = 30;
        const SERVER_AGENT_ID: u32 = 40;
        const SERVER_PID: u32 = 50;
        const SERVER_GPID: u32 = 60;

        let process_gpid_table = ProcessGpidTable::default();
        process_gpid_table.update_for_test(
            1,
            AHashMap::from_iter([
                (
                    ((CLIENT_AGENT_ID as u64) << 32) | CLIENT_PID as u64,
                    CLIENT_GPID,
                ),
                (
                    ((SERVER_AGENT_ID as u64) << 32) | SERVER_PID as u64,
                    SERVER_GPID,
                ),
            ]),
        );
        let (mut module_config, mut flow_map, _, _) = _new_flow_map_and_receiver_with_process_gpid(
            AgentType::TtProcess,
            None,
            false,
            process_gpid_table,
        );
        module_config.flow.collector_enabled = false;
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        // TraceInfo identifies the MetaPacket source. When the first packet is a SYN-ACK,
        // direction correction makes the server the flow's destination peer.
        let mut packet = _new_meta_packet();
        packet.signal_source = SignalSource::Packet;
        packet.trace_info = Some(TraceInfo::V2 {
            agent_id: SERVER_AGENT_ID,
            pid: SERVER_PID,
        });
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet.protocol_data {
            tcp_data.flags = TcpFlags::SYN_ACK;
        }
        let server_ip = packet.lookup_key.src_ip;
        let client_ip = packet.lookup_key.dst_ip;

        let mut node = flow_map.new_tcp_node(&config, &mut packet);

        assert_eq!(packet.lookup_key.direction, PacketDirection::ServerToClient);
        assert_eq!((packet.gpid_0, packet.gpid_1), (0, 0));
        assert_eq!(node.tagged_flow.flow.flow_key.ip_src, client_ip);
        assert_eq!(node.tagged_flow.flow.flow_key.ip_dst, server_ip);
        assert_eq!(
            node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].gpid,
            0
        );
        assert_eq!(
            node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].gpid,
            SERVER_GPID
        );

        let mut client_packet = packet.clone();
        client_packet.lookup_key.direction = PacketDirection::ClientToServer;
        client_packet.trace_info = Some(TraceInfo::V2 {
            agent_id: CLIENT_AGENT_ID,
            pid: CLIENT_PID,
        });
        flow_map.lookup_process_gpid(&client_packet, &mut node);
        assert_eq!(
            node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].gpid,
            CLIENT_GPID
        );
        assert_eq!(
            node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].gpid,
            SERVER_GPID
        );

        // Do not overwrite a GPID already set on the packet's source peer.
        client_packet.trace_info = Some(TraceInfo::V2 {
            agent_id: SERVER_AGENT_ID,
            pid: SERVER_PID,
        });
        flow_map.lookup_process_gpid(&client_packet, &mut node);
        assert_eq!(
            node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].gpid,
            CLIENT_GPID
        );

        let mut ebpf_packet = client_packet.clone();
        ebpf_packet.signal_source = SignalSource::EBPF;
        let mut ebpf_node = FlowNode::default();
        flow_map.lookup_process_gpid(&ebpf_packet, &mut ebpf_node);
        assert_eq!(
            ebpf_node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].gpid,
            0
        );
        assert_eq!(
            ebpf_node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].gpid,
            0
        );
        let mut v1_packet = client_packet;
        v1_packet.trace_info = Some(TraceInfo::V1 {
            pid: CLIENT_PID,
            source_ip: Ipv4Addr::LOCALHOST,
        });
        let mut v1_node = FlowNode::default();
        flow_map.lookup_process_gpid(&v1_packet, &mut v1_node);
        assert_eq!(
            v1_node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].gpid,
            0
        );
    }

    #[test]
    fn process_gpid_is_available_to_first_l7_response_log() {
        const SERVER_AGENT_ID: u32 = 40;
        const SERVER_PID: u32 = 50;
        const SERVER_GPID: u32 = 60;

        let process_gpid_table = ProcessGpidTable::default();
        process_gpid_table.update_for_test(
            1,
            AHashMap::from_iter([(
                ((SERVER_AGENT_ID as u64) << 32) | SERVER_PID as u64,
                SERVER_GPID,
            )]),
        );
        let (module_config, mut flow_map, _, app_proto_log_receiver) =
            _new_flow_map_and_receiver_with_process_gpid(
                AgentType::TtProcess,
                None,
                false,
                process_gpid_table,
            );
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        let capture = Capture::load_pcap("resources/test/flow_generator/http.pcap", None);
        let packets = capture.as_meta_packets();
        flow_map.reset_start_time(packets[0].lookup_key.timestamp.into());
        let dst_mac = packets[0].lookup_key.dst_mac;
        let timestamp = time::SystemTime::now()
            .duration_since(time::UNIX_EPOCH)
            .unwrap();

        for mut packet in packets {
            packet.lookup_key.timestamp = Duration::new(
                timestamp.as_secs(),
                Duration::from(packet.lookup_key.timestamp).subsec_nanos(),
            )
            .into();
            packet.lookup_key.direction = if packet.lookup_key.dst_mac == dst_mac {
                PacketDirection::ClientToServer
            } else {
                PacketDirection::ServerToClient
            };
            if packet.lookup_key.direction == PacketDirection::ServerToClient
                && packet.payload_len > 0
            {
                // 被动连接的服务端 PID 在首次发送响应时才可用。
                packet.trace_info = Some(TraceInfo::V2 {
                    agent_id: SERVER_AGENT_ID,
                    pid: SERVER_PID,
                });
            }
            flow_map.inject_meta_packet(&config, &mut packet);
        }
        flow_map.flush_queue(&module_config.flow, timestamp.add(Duration::from_secs(120)));

        let mut request = None;
        let mut response = None;
        for _ in 0..4 {
            let AppProto::MetaAppProto(log) =
                app_proto_log_receiver.recv(Some(DEFAULT_DURATION)).unwrap()
            else {
                continue;
            };
            if log.is_request() {
                request = Some(log);
            } else if log.is_response() {
                response = Some(log);
            }
            if request.is_some() && response.is_some() {
                break;
            }
        }
        let mut request = request.expect("expected HTTP request log");
        let mut response = response.expect("expected HTTP response log");
        assert_eq!(request.base_info.gpid_1, 0);
        assert_eq!(response.base_info.gpid_1, SERVER_GPID);

        request.session_merge(&mut response).unwrap();
        assert_eq!(request.base_info.gpid_1, SERVER_GPID);
    }

    #[test]
    fn syn_rst() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet0 = _new_meta_packet();
        flow_map.inject_meta_packet(&config, &mut packet0);
        let mut packet1 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data.flags = TcpFlags::RST;
        }
        _reverse_meta_packet(&mut packet1);
        packet1.lookup_key.timestamp += DEFAULT_DURATION.into();
        let flush_timestamp = packet1.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet1);

        // 没到期删除，所以下游queue等不到flow
        flow_map.inject_flush_ticker(&config, flush_timestamp);

        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::ServerReset);
            // 生成包需要时间，因为 pkt0 - pk1 的duration = DEFAULT_DURATION 加上生成包的时间.
            //  assert!(tagged_flow.flow().duration <= DEFAULT_DURATION);

            let peer_src = &tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
            let peer_dst = &tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST];
            assert!(peer_src.tcp_flags == TcpFlags::SYN && peer_dst.tcp_flags == TcpFlags::RST);
        }
    }

    #[test]
    fn syn_fin() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet0 = _new_meta_packet();
        flow_map.inject_meta_packet(&config, &mut packet0);

        let mut packet1 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data.flags = TcpFlags::PSH_ACK;
        }
        flow_map.inject_meta_packet(&config, &mut packet1);

        let mut packet2 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet2.protocol_data {
            tcp_data.flags = TcpFlags::FIN_ACK;
        }
        packet2.lookup_key.timestamp += Timestamp::from_millis(10);
        _reverse_meta_packet(&mut packet2);
        let flush_timestamp = packet2.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet2);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::ClientHalfClose);

            let peer_src = &tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
            let peer_dst = &tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST];
            assert!(
                peer_src.tcp_flags == TcpFlags::SYN_ACK | TcpFlags::PSH
                    || peer_dst.tcp_flags == TcpFlags::FIN_ACK
            );
        }
    }

    #[test]
    fn platform_data() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet1 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data.seq = 1111;
            tcp_data.ack = 112;
        }
        packet1.lookup_key.timestamp = packet1.lookup_key.timestamp.round_to(TIME_UNIT.into());
        let flush_timestamp = packet1.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet1);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));
        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::ClientSynRepeat);
            let peer_src = &tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
            assert_eq!(peer_src.l3_epc_id, 1);
        }
    }

    #[test]
    fn handshake_perf() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet0 = _new_meta_packet();
        let tcp_data0 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet0.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        tcp_data0.flags = TcpFlags::SYN;
        tcp_data0.seq = 111;
        tcp_data0.ack = 0;
        flow_map.inject_meta_packet(&config, &mut packet0);

        let mut packet1 = _new_meta_packet();
        let tcp_data1 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        tcp_data1.flags = TcpFlags::SYN_ACK;
        packet1.lookup_key.timestamp += Timestamp::from_millis(10);
        _reverse_meta_packet(&mut packet1);
        let tcp_data1 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        tcp_data1.seq = 1111;
        tcp_data1.ack = 112;

        flow_map.inject_meta_packet(&config, &mut packet1);

        let mut packet2 = _new_meta_packet();
        let tcp_data2 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet2.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        tcp_data2.flags = TcpFlags::ACK;
        packet2.lookup_key.timestamp += Timestamp::from_millis(10 * 2);
        tcp_data2.seq = 112;
        tcp_data2.ack = 1112;
        let flush_timestamp = packet2.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet2);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::ForcedReport);
        }
    }

    #[test]
    fn reverse_new_cycle() {
        let (module_config, mut flow_map, _) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let npb_action = NpbAction::new(
            0,
            10,
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            1,
            NpbTunnelType::VxLan,
            TapSide::SRC,
            DirectionType::ALL,
            123,
        );
        let mut policy_data0 = PolicyData::default();
        policy_data0.merge_npb_actions(&vec![npb_action], 10, DirectionType::FORWARD);
        let mut packet0 = _new_meta_packet();
        packet0.policy_data.replace(Arc::new(policy_data0));

        let npb_action = NpbAction::new(
            0,
            11,
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            1,
            NpbTunnelType::VxLan,
            TapSide::SRC,
            DirectionType::ALL,
            123,
        );
        let mut policy_data1 = PolicyData::default();
        policy_data1.merge_npb_actions(&vec![npb_action], 11, DirectionType::FORWARD);
        let mut packet1 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data.flags = TcpFlags::SYN_ACK;
        }
        _reverse_meta_packet(&mut packet1);
        packet1.lookup_key.direction = PacketDirection::ServerToClient;
        packet1.policy_data.replace(Arc::new(policy_data1));

        let mut node = flow_map.init_flow(&config, &mut packet0);
        node.policy_in_tick.fill(false);
        flow_map.update_flow(&config, &mut node, &mut packet1);

        let tap_side = node.tagged_flow.tag.policy_data[0]
            .as_ref()
            .unwrap()
            .npb_actions[0]
            .tap_side();
        let acl_id = node.tagged_flow.tag.policy_data[1].as_ref().unwrap().acl_id;
        assert_eq!(tap_side, TapSide::SRC);
        assert_eq!(acl_id, 11);
    }

    #[test]
    fn force_report() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet0 = _new_meta_packet();
        flow_map.inject_meta_packet(&config, &mut packet0);

        let mut packet1 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data.flags = TcpFlags::SYN_ACK;
        }
        packet1.lookup_key.timestamp += Timestamp::from_millis(10);
        _reverse_meta_packet(&mut packet1);
        flow_map.inject_meta_packet(&config, &mut packet1);

        let mut packet2 = _new_meta_packet();
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet2.protocol_data {
            tcp_data.flags = TcpFlags::ACK;
        }
        packet2.lookup_key.timestamp += Timestamp::from_millis(10);
        let flush_timestamp = packet2.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet2);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::ForcedReport);
            let total_flow = flow_map
                .node_map
                .as_ref()
                .map(|(map, _)| map.len())
                .unwrap_or_default();
            assert_eq!(total_flow, 1);
        }
    }

    #[test]
    fn udp_arp_short_flow() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet0 = _new_meta_packet();
        packet0.lookup_key.proto = IpProtocol::UDP;
        let flush_timestamp = packet0.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet0);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::Timeout);
        }

        let mut packet1 = _new_meta_packet();
        packet1.lookup_key.eth_type = EthernetType::ARP;
        let flush_timestamp = packet1.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet1);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::Timeout);
        }
    }

    #[test]
    fn port_equal_tor() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtHyperVCompute, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet0 = _new_meta_packet();
        packet0.lookup_key.tap_type = CaptureNetworkType::Cloud;
        flow_map.inject_meta_packet(&config, &mut packet0);

        let mut packet1 = _new_meta_packet();
        packet1.lookup_key.tap_type = CaptureNetworkType::Cloud;
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data.flags = TcpFlags::RST;
        }
        _reverse_meta_packet(&mut packet1);
        let flush_timestamp = packet1.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet1);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(
                tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].packet_count,
                1
            );
        }

        let mut packet2 = _new_meta_packet();
        packet2.lookup_key.src_ip = Ipv4Addr::new(192, 168, 1, 2).into();
        packet2.lookup_key.tap_type = CaptureNetworkType::Cloud;
        packet2.tap_port = TapPort(0x1234);
        flow_map.inject_meta_packet(&config, &mut packet2);

        let mut packet3 = _new_meta_packet();
        packet3.lookup_key.src_ip = Ipv4Addr::new(192, 168, 1, 3).into();
        packet3.lookup_key.dst_mac = MacAddr::from([0x21, 0x43, 0x65, 0xaa, 0xaa, 0xaa]);
        packet3.lookup_key.tap_type = CaptureNetworkType::Cloud;
        packet3.tap_port = TapPort(0x1234);
        packet3.lookup_key.l2_end_0 = true;
        packet3.lookup_key.l2_end_1 = false;
        if let ProtocolData::TcpHeader(tcp_data) = &mut packet3.protocol_data {
            tcp_data.flags = TcpFlags::RST;
        }
        _reverse_meta_packet(&mut packet3);
        let flush_timestamp = packet3.lookup_key.timestamp.into();
        flow_map.inject_meta_packet(&config, &mut packet3);

        flow_map.inject_flush_ticker(&config, flush_timestamp);
        flow_map.inject_flush_ticker(&config, flush_timestamp + Duration::from_secs(10));

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(
                tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].packet_count,
                1
            );
        }
    }

    #[test]
    fn flow_state_machine() {
        let (module_config, mut flow_map, _) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        let mut packet0 = _new_meta_packet();
        // test handshake
        let mut node = flow_map.init_flow(&config, &mut packet0);
        let peer_src = &mut node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
        peer_src.tcp_flags = TcpFlags::SYN;
        flow_map.update_flow_state_machine(
            &config.flow,
            &mut node,
            TcpFlags::SYN_ACK,
            PacketDirection::ServerToClient,
        );
        assert_eq!(node.flow_state, FlowState::Opening2);
        node.flow_state = FlowState::Opening1;
        let peer_src = &mut node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
        peer_src.tcp_flags = TcpFlags::SYN;
        flow_map.update_flow_state_machine(
            &config.flow,
            &mut node,
            TcpFlags::SYN_ACK,
            PacketDirection::ServerToClient,
        );
        assert_eq!(node.flow_state, FlowState::Opening2);
        flow_map.update_flow_state_machine(
            &config.flow,
            &mut node,
            TcpFlags::ACK,
            PacketDirection::ClientToServer,
        );
        assert_eq!(node.flow_state, FlowState::Established);
        // test fin
        let peer_src = &mut node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC];
        peer_src.tcp_flags = TcpFlags::FIN;
        node.flow_state = FlowState::ClosingTx1;
        flow_map.update_flow_state_machine(
            &config.flow,
            &mut node,
            TcpFlags::ACK,
            PacketDirection::ServerToClient,
        );
        assert_eq!(node.flow_state, FlowState::ClosingTx1);
        flow_map.update_flow_state_machine(
            &config.flow,
            &mut node,
            TcpFlags::FIN_ACK,
            PacketDirection::ServerToClient,
        );
        assert_eq!(node.flow_state, FlowState::ClosingTx2);
        flow_map.update_flow_state_machine(
            &config.flow,
            &mut node,
            TcpFlags::ACK,
            PacketDirection::ClientToServer,
        );
        assert_eq!(node.flow_state, FlowState::Closed);
    }

    #[test]
    fn double_fin_from_server() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        // SYN
        let mut packet0 = _new_meta_packet();
        packet0.lookup_key.timestamp = packet0
            .lookup_key
            .timestamp
            .round_to(STATISTICAL_INTERVAL.into());
        let flush_timestamp = packet0.lookup_key.timestamp;
        flow_map.inject_meta_packet(&config, &mut packet0);

        // SYN|ACK
        let mut packet1 = _new_meta_packet();
        let tcp_data1 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        packet1.lookup_key.timestamp = flush_timestamp;
        tcp_data1.flags = TcpFlags::SYN_ACK;
        _reverse_meta_packet(&mut packet1);
        flow_map.inject_meta_packet(&config, &mut packet1);

        // ACK
        let mut packet1 = _new_meta_packet();
        let tcp_data1 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        packet1.lookup_key.timestamp = flush_timestamp;
        tcp_data1.flags = TcpFlags::ACK;
        flow_map.inject_meta_packet(&config, &mut packet1);

        // FIN
        let mut packet1 = _new_meta_packet();
        let tcp_data1 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        packet1.lookup_key.timestamp = flush_timestamp;
        tcp_data1.flags = TcpFlags::FIN;
        _reverse_meta_packet(&mut packet1);
        flow_map.inject_meta_packet(&config, &mut packet1);
        // FIN
        let mut packet1 = _new_meta_packet();
        let tcp_data1 = if let ProtocolData::TcpHeader(tcp_data) = &mut packet1.protocol_data {
            tcp_data
        } else {
            unreachable!()
        };
        packet1.lookup_key.timestamp = flush_timestamp;
        tcp_data1.flags = TcpFlags::FIN;
        _reverse_meta_packet(&mut packet1);
        flow_map.inject_meta_packet(&config, &mut packet1);

        flow_map.inject_flush_ticker(&config, flush_timestamp.into());
        flow_map.inject_flush_ticker(&config, (flush_timestamp + Duration::from_secs(10)).into());

        if let Ok(tagged_flow) = output_queue_receiver.recv(Some(TIME_UNIT)) {
            assert_eq!(tagged_flow.flow.close_type, CloseType::ClientHalfClose);
        }
    }

    #[test]
    fn l3_l4_payload() {
        let (module_config, mut flow_map, output_queue_receiver) = _new_flow_map_and_receiver(
            AgentType::TtProcess,
            Some(FlowTimeout {
                opening: Timestamp::ZERO,
                established: Timestamp::from_secs(300),
                closing: Timestamp::ZERO,
                established_rst: Timestamp::from_secs(30),
                opening_rst: Timestamp::from_secs(1),
                exception: Timestamp::from_secs(5),
                closed_fin: Timestamp::ZERO,
                single_direction: Timestamp::from_millis(10),
                max: Timestamp::from_secs(300),
                min: Timestamp::ZERO,
            }),
            false,
        );
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        let capture = Capture::load_pcap("resources/test/flow_generator/ip-fragment.pcap", None);
        let packets = capture.as_meta_packets();

        let dst_mac = packets[0].lookup_key.dst_mac;
        let timestamp = time::SystemTime::now()
            .duration_since(time::UNIX_EPOCH)
            .unwrap();
        for mut packet in packets {
            packet.lookup_key.timestamp = timestamp.into();
            packet.lookup_key.direction = if packet.lookup_key.dst_mac == dst_mac {
                PacketDirection::ClientToServer
            } else {
                PacketDirection::ServerToClient
            };
            flow_map.inject_meta_packet(&config, &mut packet);
        }

        flow_map.inject_flush_ticker(&config, timestamp.add(Duration::from_secs(3)));
        let flow_1 = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();

        flow_map.inject_flush_ticker(&config, timestamp.add(Duration::from_secs(10)));
        let flow_2 = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();

        let l3_payload = flow_1.flow.flow_metrics_peers[0].l3_byte_count
            + flow_2.flow.flow_metrics_peers[0].l3_byte_count;
        let l4_payload = flow_1.flow.flow_metrics_peers[0].l4_byte_count
            + flow_2.flow.flow_metrics_peers[0].l4_byte_count;

        assert_eq!(l3_payload, 3008 * 6);
        assert_eq!(l4_payload, 3000 * 6);
    }

    #[test]
    fn ignore_vlan() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet_0 = _new_meta_packet();
        let mut packet_1 = _new_meta_packet();
        packet_1.vlan = 100;
        flow_map.inject_meta_packet(&config, &mut packet_0);
        flow_map.inject_meta_packet(&config, &mut packet_1);
        flow_map.inject_flush_ticker(
            &config,
            packet_0
                .lookup_key
                .timestamp
                .add(Duration::from_secs(120))
                .into(),
        );
        let tagged_flow = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();
        assert_eq!(tagged_flow.flow.flow_metrics_peers[0].packet_count, 1);
        let tagged_flow = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();
        assert_eq!(tagged_flow.flow.flow_metrics_peers[0].packet_count, 1);

        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, true);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet_0 = _new_meta_packet();
        let mut packet_1 = _new_meta_packet();
        packet_1.vlan = 100;
        flow_map.inject_meta_packet(&config, &mut packet_0);
        flow_map.inject_meta_packet(&config, &mut packet_1);
        flow_map.inject_flush_ticker(
            &config,
            packet_0
                .lookup_key
                .timestamp
                .add(Duration::from_secs(120))
                .into(),
        );
        let tagged_flow = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();
        assert_eq!(tagged_flow.flow.flow_metrics_peers[0].packet_count, 2);
    }

    #[test]
    fn tcp_perf() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        let capture = Capture::load_pcap("resources/test/flow_generator/http.pcap", None);
        let packets = capture.as_meta_packets();

        flow_map.reset_start_time(packets[0].lookup_key.timestamp.into());
        let dst_mac = packets[0].lookup_key.dst_mac;
        let timestamp = time::SystemTime::now()
            .duration_since(time::UNIX_EPOCH)
            .unwrap();
        for mut packet in packets {
            packet.lookup_key.timestamp = Duration::new(
                timestamp.as_secs(),
                Duration::from(packet.lookup_key.timestamp).subsec_nanos(),
            )
            .into();
            packet.lookup_key.direction = if packet.lookup_key.dst_mac == dst_mac {
                PacketDirection::ClientToServer
            } else {
                PacketDirection::ServerToClient
            };
            flow_map.inject_meta_packet(&config, &mut packet);
        }

        flow_map.inject_flush_ticker(&config, timestamp.add(Duration::from_secs(120)));

        let tagged_flow = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();
        let perf_stats = &tagged_flow.flow.flow_perf_stats.as_ref().unwrap().tcp;
        assert_eq!(perf_stats.rtt_client_max, 114);
        assert_eq!(perf_stats.rtt_server_max, 44);
        assert_eq!(perf_stats.srt_max, 12);
    }

    #[test]
    fn tcp_syn_ack_zerowin() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        let capture = Capture::load_pcap(
            "resources/test/flow_generator/tcp-syn-ack-zerowin.pcap",
            None,
        );
        let packets = capture.as_meta_packets();

        flow_map.reset_start_time(packets[0].lookup_key.timestamp.into());
        let timestamp = time::SystemTime::now()
            .duration_since(time::UNIX_EPOCH)
            .unwrap();
        for mut packet in packets {
            packet.lookup_key.timestamp = timestamp.into();
            flow_map.inject_meta_packet(&config, &mut packet);
        }

        flow_map.inject_flush_ticker(&config, timestamp.add(Duration::from_secs(120)));

        let tagged_flow = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();
        let perf_stats = &tagged_flow.flow.flow_perf_stats.as_ref().unwrap().tcp;
        assert_eq!(perf_stats.counts_peers[0].zero_win_count, 0);
        assert_eq!(perf_stats.counts_peers[1].zero_win_count, 1);
    }

    #[test]
    fn cached_l7_success_should_affect_final_close_type_before_flow_end() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet = _new_meta_packet();
        let mut node = flow_map.init_flow(&config, &mut packet);
        node.flow_state = FlowState::Reset;
        node.tagged_flow.flow.flow_key.proto = IpProtocol::TCP;
        node.tagged_flow.flow.flow_perf_stats = Some(FlowPerfStats {
            l7_protocol: L7Protocol::Http1,
            ..Default::default()
        });
        node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].total_tcp_flags =
            TcpFlags::RST;
        node.meta_flow_log = FlowLog::new(
            false,
            &mut flow_map.tcp_perf_pool,
            true,
            flow_map.perf_cache.clone(),
            L4Protocol::Tcp,
            L7ProtocolEnum::L7Protocol(L7Protocol::Http1),
            false,
            flow_map.flow_perf_counter.clone(),
            0,
            Rc::clone(&flow_map.wasm_vm),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Rc::clone(&flow_map.so_plugin),
            flow_map.stats_counter.clone(),
            config.log_parser.l7_log_session_aggr_max_timeout.as_secs() as usize,
            config.flow.l7_protocol_inference_ttl.try_into().unwrap(),
            None,
            flow_map.ntp_diff.clone(),
            flow_map.obfuscate_cache.clone(),
        )
        .map(Box::new);

        packet.flow_id = node.tagged_flow.flow.flow_id;
        packet.lookup_key.direction = PacketDirection::ClientToServer;
        let key = LogCacheKey::new(
            &ParseParam::new(
                &packet,
                flow_map.perf_cache.clone(),
                Rc::clone(&flow_map.wasm_vm),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Rc::clone(&flow_map.so_plugin),
                true,
                true,
            ),
            None,
            false,
        );
        flow_map.perf_cache.borrow_mut().rrt_cache.put(
            key,
            LogCache {
                msg_type: LogMessageType::Response,
                time: packet.lookup_key.timestamp.as_micros() as u64,
                resp_status: L7ResponseStatus::Ok,
                ..Default::default()
            },
        );

        flow_map.node_removed_aftercare(&config, node, Duration::from_secs(1), None);
        flow_map.flush_queue(config.flow, Duration::from_secs(2));

        let tagged_flow = output_queue_receiver
            .recv(Some(TIME_UNIT))
            .expect("expected output flow");
        let l7 = tagged_flow
            .flow
            .flow_perf_stats
            .as_ref()
            .unwrap()
            .l7
            .clone();
        assert_eq!(
            tagged_flow.flow.close_type,
            CloseType::TcpFinClientRst,
            "actual close_type={:?}, l7={:?}, tcp_flags_src={:?}, tcp_flags_dst={:?}",
            tagged_flow.flow.close_type,
            l7,
            tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].total_tcp_flags,
            tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_DST].total_tcp_flags,
        );
    }

    #[test]
    fn cached_l7_client_error_should_keep_client_reset_close_type() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };
        let mut packet = _new_meta_packet();
        let mut node = flow_map.init_flow(&config, &mut packet);
        node.flow_state = FlowState::Reset;
        node.tagged_flow.flow.flow_key.proto = IpProtocol::TCP;
        node.tagged_flow.flow.flow_perf_stats = Some(FlowPerfStats {
            l7_protocol: L7Protocol::Http1,
            ..Default::default()
        });
        node.tagged_flow.flow.flow_metrics_peers[FLOW_METRICS_PEER_SRC].total_tcp_flags =
            TcpFlags::RST;
        node.meta_flow_log = FlowLog::new(
            false,
            &mut flow_map.tcp_perf_pool,
            true,
            flow_map.perf_cache.clone(),
            L4Protocol::Tcp,
            L7ProtocolEnum::L7Protocol(L7Protocol::Http1),
            false,
            flow_map.flow_perf_counter.clone(),
            0,
            Rc::clone(&flow_map.wasm_vm),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Rc::clone(&flow_map.so_plugin),
            flow_map.stats_counter.clone(),
            config.log_parser.l7_log_session_aggr_max_timeout.as_secs() as usize,
            config.flow.l7_protocol_inference_ttl.try_into().unwrap(),
            None,
            flow_map.ntp_diff.clone(),
            flow_map.obfuscate_cache.clone(),
        )
        .map(Box::new);

        packet.flow_id = node.tagged_flow.flow.flow_id;
        packet.lookup_key.direction = PacketDirection::ClientToServer;
        let key = LogCacheKey::new(
            &ParseParam::new(
                &packet,
                flow_map.perf_cache.clone(),
                Rc::clone(&flow_map.wasm_vm),
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Rc::clone(&flow_map.so_plugin),
                true,
                true,
            ),
            None,
            false,
        );
        flow_map.perf_cache.borrow_mut().rrt_cache.put(
            key,
            LogCache {
                msg_type: LogMessageType::Response,
                time: packet.lookup_key.timestamp.as_micros() as u64,
                resp_status: L7ResponseStatus::ClientError,
                ..Default::default()
            },
        );

        flow_map.node_removed_aftercare(&config, node, Duration::from_secs(1), None);
        flow_map.flush_queue(config.flow, Duration::from_secs(2));

        let tagged_flow = output_queue_receiver
            .recv(Some(TIME_UNIT))
            .expect("expected output flow");
        assert_eq!(tagged_flow.flow.close_type, CloseType::TcpClientRst);
    }

    #[test]
    fn sort_nodes_by_timeout() {
        let mut nodes = vec![
            Box::new(FlowNode {
                timestamp_key: 120,
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 60,
                recent_time: Timestamp::from_secs(40),
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 60,
                recent_time: Timestamp::from_secs(10),
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 60,
                recent_time: Timestamp::from_secs(60),
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 180,
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 60,
                recent_time: Timestamp::from_secs(60),
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 120,
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 60,
                recent_time: Timestamp::from_secs(20),
                ..Default::default()
            }),
            Box::new(FlowNode {
                timestamp_key: 60,
                recent_time: Timestamp::from_secs(60),
                ..Default::default()
            }),
        ];
        let index = FlowMap::sort_nodes_by_timeout(&mut nodes, Duration::from_secs(50), 70);
        assert_eq!(
            6,
            index,
            "{}\n{:?}",
            index,
            nodes
                .iter()
                .map(|n| (n.timestamp_key, n.recent_time))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_handshake_retrans() {
        let (module_config, mut flow_map, output_queue_receiver) =
            _new_flow_map_and_receiver(AgentType::TtProcess, None, false);
        let config = Config {
            flow: &module_config.flow,
            log_parser: &module_config.log_parser,
            collector: &module_config.collector,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            ebpf: None,
        };

        let capture =
            Capture::load_pcap("resources/test/flow_generator/handshake-retrans.pcap", None);
        let packets = capture.as_meta_packets();

        flow_map.reset_start_time(packets[0].lookup_key.timestamp.into());
        let dst_mac = packets[0].lookup_key.dst_mac;
        let timestamp = time::SystemTime::now()
            .duration_since(time::UNIX_EPOCH)
            .unwrap();
        for mut packet in packets {
            packet.lookup_key.timestamp = Duration::new(
                timestamp.as_secs(),
                Duration::from(packet.lookup_key.timestamp).subsec_nanos(),
            )
            .into();
            packet.lookup_key.direction = if packet.lookup_key.dst_mac == dst_mac {
                PacketDirection::ClientToServer
            } else {
                PacketDirection::ServerToClient
            };
            flow_map.inject_meta_packet(&config, &mut packet);
        }

        flow_map.inject_flush_ticker(&config, timestamp.add(Duration::from_secs(120)));

        let tagged_flow = output_queue_receiver.recv(Some(TIME_UNIT)).unwrap();
        let perf_stats = &tagged_flow.flow.flow_perf_stats.as_ref().unwrap().tcp;
        assert_eq!(perf_stats.rtt_client_max, 1567);
        assert_eq!(perf_stats.rtt_client_sum, 2822);
        assert_eq!(perf_stats.rtt_client_count, 2);
        assert_eq!(perf_stats.rtt_server_max, 1886);
        assert_eq!(perf_stats.rtt_server_sum, 2829);
        assert_eq!(perf_stats.rtt_server_count, 2);
        assert_eq!(perf_stats.rtt, 2510);
    }
}
