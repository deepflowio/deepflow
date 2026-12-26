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

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    Arc, Weak,
};
use std::thread;
use std::time::Duration;

use arc_swap::access::Access;
use log::{debug, info, warn};
use thread::JoinHandle;

use super::{
    check_active,
    consts::*,
    reset_delay_seconds, round_to_minute,
    types::{AppMeterWithFlow, MiniFlow},
    MetricsType, QgStats,
};

use crate::common::flow::{CloseType, L7Protocol, L7Stats, SignalSource};
use crate::config::handler::{CollectorAccess, CollectorConfig};
use crate::metric::meter::{AppAnomaly, AppLatency, AppMeter, AppTraffic};
use crate::rpc::get_timestamp;
use crate::utils::{
    possible_host::PossibleHost,
    stats::{Collector, Countable, Counter, CounterType, CounterValue, RefCountable},
};
use public::{
    buffer::BatchedBox,
    queue::{DebugSender, Error, Receiver},
    utils::hash::hash_to_u64,
};

const FLOW_ID_LEN: usize = 8;

#[derive(Debug, Default)]
pub struct QgCounter {
    pub window_delay: AtomicI64,
    pub flow_delay: AtomicI64,

    pub drop_before_window: AtomicU64,
    pub drop_by_queue: AtomicU64,

    pub stash_total_len: AtomicU64,
    pub stash_total_capacity: AtomicU64,
}

struct QuadrupleStash {
    meters: HashMap<u64, Vec<Box<AppMeterWithFlow>>>,
}

impl QuadrupleStash {
    pub fn new() -> Self {
        Self {
            meters: HashMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.meters.clear();
    }
}

struct SubQuadGen {
    id: usize,

    l7_output: DebugSender<Box<AppMeterWithFlow>>,
    closed_app_meters: Vec<Box<AppMeterWithFlow>>,

    counter: Arc<QgCounter>,
    metrics_type: MetricsType,

    // time in seconds
    window_start: Duration,
    // 1 or 60
    slot_interval: u64,
    number_of_slots: u64,

    delay_seconds: u64,

    stashs: VecDeque<QuadrupleStash>, // flow_generator will not have a delay of more than 2 minutes
    batch_buffer: Vec<Box<AppMeterWithFlow>>,
    ntp_diff: Arc<AtomicI64>,
}

impl RefCountable for QgCounter {
    fn get_counters(&self) -> Vec<Counter> {
        vec![
            (
                "window-delay",
                CounterType::Counted,
                CounterValue::Signed(self.window_delay.swap(0, Ordering::Relaxed)),
            ),
            (
                "flow-delay",
                CounterType::Counted,
                CounterValue::Signed(self.flow_delay.swap(0, Ordering::Relaxed)),
            ),
            (
                "drop-before-window",
                CounterType::Counted,
                CounterValue::Unsigned(self.drop_before_window.swap(0, Ordering::Relaxed)),
            ),
            (
                "drop-by-queue",
                CounterType::Counted,
                CounterValue::Unsigned(self.drop_by_queue.swap(0, Ordering::Relaxed)),
            ),
            (
                "stash-total-len",
                CounterType::Counted,
                CounterValue::Unsigned(self.stash_total_len.load(Ordering::Relaxed)),
            ),
            (
                "stash-total-capacity",
                CounterType::Counted,
                CounterValue::Unsigned(self.stash_total_capacity.load(Ordering::Relaxed)),
            ),
        ]
    }
}

impl SubQuadGen {
    // return false if flow out of window
    fn move_window(&mut self, time_in_second: Duration) -> bool {
        if time_in_second < self.window_start {
            self.counter
                .drop_before_window
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }

        let ts = get_timestamp(self.ntp_diff.load(Ordering::Relaxed));
        while time_in_second.as_secs() >= self.window_start.as_secs() + self.delay_seconds {
            let delay = ts.as_nanos() as i64 - self.window_start.as_nanos() as i64;
            self.counter
                .window_delay
                .fetch_max(delay, Ordering::Relaxed);

            let slots_to_shift =
                (time_in_second.as_secs() - self.window_start.as_secs() - self.delay_seconds)
                    / self.slot_interval
                    + 1;
            if slots_to_shift >= self.number_of_slots {
                for i in 0..self.stashs.len() {
                    self.flush_stats(i);
                }
            } else {
                let slots_to_shift = slots_to_shift as usize;
                for i in 0..slots_to_shift {
                    self.flush_stats(i);
                }
                self.stashs.rotate_left(slots_to_shift);
            }
            self.window_start += Duration::from_secs(self.slot_interval * slots_to_shift as u64);
            debug!(
                "l7 qg window moved interval={} sys_ts={} flow_ts={:?} window={:?}",
                self.slot_interval,
                ts.as_secs(),
                time_in_second,
                self.window_start
            );
        }
        let delay = ts.as_nanos() as i64 - time_in_second.as_nanos() as i64;
        self.counter.flow_delay.fetch_max(delay, Ordering::Relaxed);

        true
    }

    fn flush_stats(&mut self, stash_index: usize) {
        self.stashs.push_back(QuadrupleStash::new());
        let mut stash = self.stashs.swap_remove_back(stash_index).unwrap();

        self.batch_buffer.clear();
        for (_, mut flow_meters) in stash.meters.drain() {
            flow_meters.retain(|meter| !meter.app_meter.is_empty());
            while flow_meters.len() >= QUEUE_BATCH_SIZE {
                self.batch_buffer
                    .extend(flow_meters.drain(..QUEUE_BATCH_SIZE));
                if let Err(e) = self.l7_output.send_all(&mut self.batch_buffer) {
                    debug!("l7 qg push l7 stats to queue failed: {}", e);
                    self.counter
                        .drop_by_queue
                        .fetch_add(self.batch_buffer.len() as u64, Ordering::Relaxed);
                    self.batch_buffer.clear();
                }
            }

            if flow_meters.len() > 0 {
                if let Err(e) = self.l7_output.send_all(&mut flow_meters) {
                    debug!("l7 qg push l7 stats to queue failed: {}", e);
                    self.counter
                        .drop_by_queue
                        .fetch_add(flow_meters.len() as u64, Ordering::Relaxed);
                    flow_meters.clear();
                }
            }
        }
    }

    fn flush_all_stats(&mut self) {
        for i in 0..self.stashs.len() {
            self.flush_stats(i);
        }
    }

    fn calc_stash_counters(&self) {
        let mut len = 0;
        let mut cap = 0;
        for s in self.stashs.iter() {
            len += s.meters.len();
            cap += s.meters.capacity();
        }
        self.counter
            .stash_total_len
            .store(len as u64, Ordering::Relaxed);
        self.counter
            .stash_total_capacity
            .store(cap as u64, Ordering::Relaxed);
    }

    fn push_closed_app_meter(
        counter: &Arc<QgCounter>,
        closed_app_meters: &mut Vec<Box<AppMeterWithFlow>>,
        l7_output: &mut DebugSender<Box<AppMeterWithFlow>>,
        boxed_app_meter: Box<AppMeterWithFlow>,
    ) {
        closed_app_meters.push(boxed_app_meter);
        if closed_app_meters.len() >= QUEUE_BATCH_SIZE {
            if let Err(e) = l7_output.send_all(closed_app_meters) {
                warn!(
                    "l7_quadruple_generator push AppMeterWithFlows to queue failed, because {:?}",
                    e
                );
                counter
                    .drop_by_queue
                    .fetch_add(closed_app_meters.len() as u64, Ordering::Relaxed);
                closed_app_meters.clear();
            }
        }
    }

    fn generate_app_meter_with_flow(
        l7_stats: &L7Stats,
        app_meter: &AppMeter,
        time_in_second: Duration,
        time_span: u32,
        endpoint_hash: u64,
        is_active_host0: bool,
        is_active_host1: bool,
    ) -> AppMeterWithFlow {
        let flow = &l7_stats.mini_flow;
        AppMeterWithFlow {
            app_meter: *app_meter,
            l7_protocol: l7_stats.l7_protocol,
            endpoint: l7_stats.endpoint.clone(),
            endpoint_hash,
            biz_type: l7_stats.biz_type,
            time_span,
            time_in_second: time_in_second.into(),
            is_reversed: l7_stats.is_reversed,
            is_active_host0,
            is_active_host1,
            flow: flow.clone(),
        }
    }

    fn process_endpoints(flow: &MiniFlow) -> [(IpAddr, u16, u32); 2] {
        let key = &flow.flow_key;
        [
            (key.ip_src, key.port_src, flow.peers[0].gpid),
            (key.ip_dst, key.port_dst, flow.peers[1].gpid),
        ]
    }

    pub fn inject_app_meter(
        &mut self,
        l7_stats: &L7Stats,
        app_meter: &AppMeter,
        endpoint_hash: u64,
        time_in_second: Duration,
        possible_host: &mut Option<PossibleHost>,
    ) {
        if time_in_second < self.window_start {
            self.counter
                .drop_before_window
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let slot = (((time_in_second - self.window_start).as_secs() / self.slot_interval) as usize)
            .min(self.stashs.len() - 1);
        let current_span = time_in_second.as_secs() / self.slot_interval;
        let request_span =
            (time_in_second.as_secs() - l7_stats.time_span as u64) / self.slot_interval;
        let time_span = (current_span - request_span) as u32;
        let stash = &mut self.stashs[slot];
        let value = stash.meters.get_mut(&l7_stats.flow_id);
        let flow = &l7_stats.mini_flow;
        let close_type = flow.close_type;

        if let Some(meters) = value {
            let endpoints = Self::process_endpoints(flow);
            let (is_active_host0, is_active_host1) =
                check_active(time_in_second.as_secs(), possible_host, flow);
            let mut merged = false;
            let mut has_local_gpid = flow.gpid_from_local_pid;
            for meter in meters.iter_mut() {
                // Protect PID-derived groups, while allowing Socket GPIDs to update as before.
                let protect_gpid = flow.gpid_from_local_pid || meter.flow.gpid_from_local_pid;
                has_local_gpid |= protect_gpid;
                if protect_gpid && Self::process_endpoints(&meter.flow) != endpoints {
                    continue;
                }
                meter.flow = MiniFlow {
                    gpid_from_local_pid: meter.flow.gpid_from_local_pid,
                    ..flow.clone()
                };
                meter.is_active_host0 = is_active_host0;
                meter.is_active_host1 = is_active_host1;
                if !merged
                    && meter.endpoint == l7_stats.endpoint
                    && meter.biz_type == l7_stats.biz_type
                    && meter.time_span == time_span
                    && meter.is_reversed == l7_stats.is_reversed
                    && meter.l7_protocol == l7_stats.l7_protocol
                {
                    meter.app_meter.sequential_merge(app_meter);
                    meter.flow.gpid_from_local_pid = protect_gpid;
                    merged = true;
                }
            }
            if !merged && (!has_local_gpid || !app_meter.is_empty()) {
                let boxed_app_meter = Box::new(Self::generate_app_meter_with_flow(
                    l7_stats,
                    app_meter,
                    time_in_second,
                    time_span,
                    endpoint_hash,
                    is_active_host0,
                    is_active_host1,
                ));
                meters.push(boxed_app_meter);
            }

            if close_type != CloseType::Unknown && close_type != CloseType::ForcedReport {
                for mut meter in meters.drain(..) {
                    // meter.app_meter is empty, there is no need to save
                    if meter.app_meter.is_empty() {
                        continue;
                    }

                    meter.flow.close_type = close_type;
                    Self::push_closed_app_meter(
                        &self.counter,
                        &mut self.closed_app_meters,
                        &mut self.l7_output,
                        meter,
                    );
                }
                let _ = stash.meters.remove(&l7_stats.flow_id);
            }
        } else {
            // app_meter is empty, there is no need to save
            if app_meter.is_empty() {
                return;
            }
            let (is_active_host0, is_active_host1) =
                check_active(time_in_second.as_secs(), possible_host, flow);
            let boxed_app_meter = Box::new(Self::generate_app_meter_with_flow(
                l7_stats,
                app_meter,
                time_in_second,
                time_span,
                endpoint_hash,
                is_active_host0,
                is_active_host1,
            ));
            if close_type != CloseType::Unknown && close_type != CloseType::ForcedReport {
                Self::push_closed_app_meter(
                    &self.counter,
                    &mut self.closed_app_meters,
                    &mut self.l7_output,
                    boxed_app_meter,
                );
            } else {
                stash.meters.insert(l7_stats.flow_id, vec![boxed_app_meter]);
            }
        }
    }
}

pub struct L7QuadrupleGeneratorThread {
    id: usize,
    l7_stats_input: Arc<Receiver<BatchedBox<L7Stats>>>,
    l7_second_output: DebugSender<Box<AppMeterWithFlow>>,
    l7_minute_output: DebugSender<Box<AppMeterWithFlow>>,
    metrics_type: MetricsType,
    second_delay_seconds: u64,
    minute_delay_seconds: u64,
    possible_host_size: usize,
    l7_metrics_enabled: Arc<AtomicBool>,
    vtap_flow_1s_enabled: Arc<AtomicBool>,
    collector_enabled: Arc<AtomicBool>,

    thread_handle: Option<JoinHandle<()>>,

    running: Arc<AtomicBool>,
    config: CollectorAccess,
    ntp_diff: Arc<AtomicI64>,

    stats: Arc<Collector>,
}

impl L7QuadrupleGeneratorThread {
    pub fn new(
        id: usize,
        l7_stats_input: Receiver<BatchedBox<L7Stats>>,
        l7_second_output: DebugSender<Box<AppMeterWithFlow>>,
        l7_minute_output: DebugSender<Box<AppMeterWithFlow>>,
        metrics_type: MetricsType,
        second_delay_seconds: u64,
        minute_delay_seconds: u64,
        possible_host_size: usize,
        config: CollectorAccess,
        ntp_diff: Arc<AtomicI64>,
        stats: Arc<Collector>,
    ) -> Self {
        let running = Arc::new(AtomicBool::new(false));
        let conf = config.load();
        Self {
            id,
            l7_stats_input: Arc::new(l7_stats_input),
            l7_second_output: l7_second_output.clone(),
            l7_minute_output: l7_minute_output.clone(),
            metrics_type,
            second_delay_seconds,
            minute_delay_seconds,
            possible_host_size,
            l7_metrics_enabled: Arc::new(AtomicBool::new(conf.l7_metrics_enabled)),
            vtap_flow_1s_enabled: Arc::new(AtomicBool::new(conf.vtap_flow_1s_enabled)),
            collector_enabled: Arc::new(AtomicBool::new(conf.enabled)),
            thread_handle: None,
            running,
            config,
            ntp_diff,
            stats,
        }
    }

    pub fn start(&mut self) {
        if self.running.swap(true, Ordering::Relaxed) {
            warn!(
                "l7 quadruple generator id: {} already started, do nothing.",
                self.id
            );
            return;
        }

        let mut l7_quadruple_generator = L7QuadrupleGenerator::new(
            self.id,
            self.l7_stats_input.clone(),
            self.l7_second_output.clone(),
            self.l7_minute_output.clone(),
            self.metrics_type,
            self.second_delay_seconds,
            self.minute_delay_seconds,
            self.possible_host_size,
            self.config.clone(),
            self.running.clone(),
            self.ntp_diff.clone(),
            self.stats.clone(),
        );
        self.thread_handle = Some(
            thread::Builder::new()
                .name("l7-quadruple-generator".to_owned())
                .spawn(move || l7_quadruple_generator.handler_routine())
                .unwrap(),
        );
        info!("l7 quadruple generator id: {} started", self.id);
    }

    pub fn notify_stop(&mut self) -> Option<JoinHandle<()>> {
        if !self.running.swap(false, Ordering::Relaxed) {
            warn!(
                "l7 quadruple generator id: {} already stopped, do nothing.",
                self.id
            );
            return None;
        }
        info!("notified stopping l7 quadruple generator: {}", self.id);
        self.thread_handle.take()
    }

    pub fn stop(&mut self) {
        if !self.running.swap(false, Ordering::Relaxed) {
            warn!(
                "l7 quadruple generator id: {} already stopped, do nothing.",
                self.id
            );
            return;
        }
        info!("stopping l7 quadruple generator: {}", self.id);
        let _ = self.thread_handle.take().unwrap().join();
        info!("stopped l7 quadruple generator: {}", self.id);
    }
}

pub struct L7QuadrupleGenerator {
    id: usize,
    l7_stats_input: Arc<Receiver<BatchedBox<L7Stats>>>,
    name: String,
    second_quad_gen: Option<SubQuadGen>,
    minute_quad_gen: Option<SubQuadGen>,
    possible_host: Option<PossibleHost>,
    config: CollectorAccess,
    running: Arc<AtomicBool>,
    ntp_diff: Arc<AtomicI64>,
    stats: Arc<Collector>,
}

impl L7QuadrupleGenerator {
    pub fn new(
        id: usize,
        l7_stats_input: Arc<Receiver<BatchedBox<L7Stats>>>,
        l7_second_output: DebugSender<Box<AppMeterWithFlow>>,
        l7_minute_output: DebugSender<Box<AppMeterWithFlow>>,
        metrics_type: MetricsType,
        second_delay_seconds: u64,
        minute_delay_seconds: u64,
        possible_host_size: usize,
        config: CollectorAccess,
        running: Arc<AtomicBool>,
        ntp_diff: Arc<AtomicI64>,
        stats: Arc<Collector>,
    ) -> Self {
        let collector_config = config.load();
        info!("new l7 quadruple_generator id: {}, second_delay: {}, minute_delay: {}, l7_metrics_enabled: {}, vtap_flow_1s_enabled: {} collector_enabled: {}", id, second_delay_seconds, minute_delay_seconds, collector_config.l7_metrics_enabled, collector_config.vtap_flow_1s_enabled, collector_config.enabled);
        let minute_delay_seconds = reset_delay_seconds(minute_delay_seconds);

        let second_slots = second_delay_seconds as usize;
        let minute_slots = 2 as usize;
        let mut second_quad_gen = None;
        let mut minute_quad_gen = None;
        let window_start = round_to_minute(get_timestamp(ntp_diff.load(Ordering::Relaxed)))
            - Duration::from_secs(2 * SECONDS_IN_MINUTE);

        if metrics_type.contains(MetricsType::SECOND) {
            let mut quad_gen = SubQuadGen {
                id,
                l7_output: l7_second_output,
                metrics_type: MetricsType::SECOND,
                window_start,
                slot_interval: 1,
                number_of_slots: second_slots as u64,
                delay_seconds: second_delay_seconds,
                stashs: VecDeque::with_capacity(second_slots),
                batch_buffer: Vec::with_capacity(QUEUE_BATCH_SIZE),
                counter: Arc::new(QgCounter::default()),
                ntp_diff: ntp_diff.clone(),
                closed_app_meters: Vec::with_capacity(QUEUE_BATCH_SIZE),
                // traffic_setter: traffic_setter,
            };

            for _ in 0..second_slots {
                quad_gen.stashs.push_back(QuadrupleStash::new());
            }
            stats.register_countable(
                &QgStats {
                    id,
                    kind: "l7_second",
                },
                Countable::Ref(Arc::downgrade(&quad_gen.counter) as Weak<dyn RefCountable>),
            );
            second_quad_gen = Some(quad_gen);
        }

        if metrics_type.contains(MetricsType::MINUTE) {
            let mut quad_gen = SubQuadGen {
                id,
                l7_output: l7_minute_output,
                metrics_type: MetricsType::MINUTE,
                window_start,
                slot_interval: 60,
                number_of_slots: minute_slots as u64,
                delay_seconds: minute_delay_seconds,
                stashs: VecDeque::with_capacity(minute_slots),
                batch_buffer: Vec::with_capacity(QUEUE_BATCH_SIZE),
                counter: Arc::new(QgCounter::default()),
                ntp_diff: ntp_diff.clone(),
                closed_app_meters: Vec::with_capacity(QUEUE_BATCH_SIZE),
                // traffic_setter: traffic_setter,
            };

            for _ in 0..minute_slots {
                quad_gen.stashs.push_back(QuadrupleStash::new());
            }
            stats.register_countable(
                &QgStats {
                    id,
                    kind: "l7_minute",
                },
                Countable::Ref(Arc::downgrade(&quad_gen.counter) as Weak<dyn RefCountable>),
            );
            minute_quad_gen = Some(quad_gen);
        }

        L7QuadrupleGenerator {
            id,
            l7_stats_input,
            name: "quadruple_generator".to_string(),
            second_quad_gen,
            minute_quad_gen,
            possible_host: if !collector_config.inactive_ip_aggregation {
                Some(PossibleHost::new(possible_host_size))
            } else {
                None
            },
            config,
            running,
            ntp_diff,
            stats,
        }
    }

    fn handle(
        &mut self,
        config: &CollectorConfig,
        l7_stats: Option<BatchedBox<L7Stats>>,
        time_in_second: Duration,
    ) {
        let mut second_inject = false;
        let mut minute_inject = false;
        if config.vtap_flow_1s_enabled {
            if let Some(s) = self.second_quad_gen.as_mut() {
                second_inject = s.move_window(time_in_second);
            }
        }
        if let Some(s) = self.minute_quad_gen.as_mut() {
            minute_inject = s.move_window(time_in_second);
        }

        if l7_stats.is_none() || !(second_inject || minute_inject) {
            return;
        }
        let l7_stats = l7_stats.unwrap();

        let endpoint_hash = match &l7_stats.endpoint {
            Some(e) => hash_to_u64(e),
            None => 0,
        };

        let app_meter = if config.l7_metrics_enabled {
            Self::generate_app_meter(&l7_stats)
        } else {
            AppMeter::default()
        };

        if second_inject {
            self.second_quad_gen.as_mut().unwrap().inject_app_meter(
                &l7_stats,
                &app_meter,
                endpoint_hash,
                time_in_second,
                &mut self.possible_host,
            );
        }

        if minute_inject {
            self.minute_quad_gen.as_mut().unwrap().inject_app_meter(
                &l7_stats,
                &app_meter,
                endpoint_hash,
                time_in_second,
                &mut self.possible_host,
            );
        }
    }

    fn generate_app_meter(l7_stats: &L7Stats) -> AppMeter {
        let close_type = l7_stats.mini_flow.close_type;
        let direction_score = l7_stats.mini_flow.direction_score;
        let stats = &l7_stats.stats;
        match (l7_stats.l7_protocol, l7_stats.signal_source) {
            (
                L7Protocol::Unknown,
                SignalSource::Packet | SignalSource::EBPF | SignalSource::XFlow,
            ) => {
                // only L7Protocol is Unknown or Other and SignalSource != Otel will execute the following logic
                AppMeter {
                    traffic: AppTraffic {
                        request: (close_type != CloseType::ForcedReport) as u32,
                        response: (close_type != CloseType::ForcedReport) as u32,
                        direction_score,
                    },
                    ..Default::default()
                }
            }
            (_, _) => AppMeter {
                traffic: AppTraffic {
                    request: stats.request_count,
                    response: stats.response_count,
                    direction_score: direction_score,
                },
                latency: AppLatency {
                    rrt_max: stats.rrt_max,
                    rrt_sum: stats.rrt_sum as u64,
                    rrt_count: stats.rrt_count,
                },
                anomaly: AppAnomaly {
                    client_error: stats.err_client_count,
                    server_error: stats.err_server_count,
                    timeout: stats.err_timeout,
                },
            },
        }
    }

    fn handler_routine(&mut self) {
        let mut l7_recv_batch = Vec::with_capacity(QUEUE_BATCH_SIZE);
        while self.running.load(Ordering::Relaxed) {
            let config = self.config.load();
            match self
                .l7_stats_input
                .recv_all(&mut l7_recv_batch, Some(RCV_TIMEOUT))
            {
                Ok(_) => {
                    if config.enabled {
                        for l7_stat in l7_recv_batch.drain(..) {
                            let time_in_second = l7_stat.time_in_second;
                            self.handle(&config, Some(l7_stat), time_in_second);
                        }
                        if let Some(q) = self.second_quad_gen.as_mut() {
                            if let Err(e) = q.l7_output.send_all(&mut q.closed_app_meters) {
                                warn!("second_quad_gen queue failed to send l7 Document data, because {:?}", e);
                                q.counter
                                    .drop_by_queue
                                    .fetch_add(q.closed_app_meters.len() as u64, Ordering::Relaxed);
                                q.closed_app_meters.clear();
                            }
                        }
                        if let Some(q) = self.minute_quad_gen.as_mut() {
                            if let Err(e) = q.l7_output.send_all(&mut q.closed_app_meters) {
                                warn!("minute_quad_gen queue failed to send l7 Document data, because {:?}", e);
                                q.counter
                                    .drop_by_queue
                                    .fetch_add(q.closed_app_meters.len() as u64, Ordering::Relaxed);
                                q.closed_app_meters.clear();
                            }
                        }
                    } else {
                        l7_recv_batch.clear();
                    }
                    if let Some(g) = self.second_quad_gen.as_ref() {
                        g.calc_stash_counters();
                    }
                    if let Some(g) = self.minute_quad_gen.as_mut() {
                        g.calc_stash_counters();
                    }
                }
                Err(Error::Timeout) => {
                    self.handle(
                        &config,
                        None,
                        get_timestamp(self.ntp_diff.load(Ordering::Relaxed)),
                    );
                    if let Some(q) = self.second_quad_gen.as_mut() {
                        if let Err(e) = q.l7_output.send_all(&mut q.closed_app_meters) {
                            warn!("second_quad_gen queue failed to send l7 Document data, because {:?}", e);

                            q.counter
                                .drop_by_queue
                                .fetch_add(q.closed_app_meters.len() as u64, Ordering::Relaxed);
                            q.closed_app_meters.clear();
                        }
                    }
                    if let Some(q) = self.minute_quad_gen.as_mut() {
                        if let Err(e) = q.l7_output.send_all(&mut q.closed_app_meters) {
                            warn!("minute_quad_gen queue failed to send l7 Document data, because {:?}", e);
                            q.counter
                                .drop_by_queue
                                .fetch_add(q.closed_app_meters.len() as u64, Ordering::Relaxed);
                            q.closed_app_meters.clear();
                        }
                    }
                }
                Err(Error::Terminated(_, _)) => {
                    if let Some(g) = self.second_quad_gen.as_mut() {
                        g.flush_all_stats();
                    }
                    if let Some(g) = self.minute_quad_gen.as_mut() {
                        g.flush_all_stats();
                    }
                    break;
                }
                Err(Error::BatchTooLarge(_)) => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use public::{debug::QueueDebugger, queue::bounded_with_debug};

    #[test]
    fn ebpf_gpid_aggregation_preserves_socket_updates_and_local_attribution() {
        let now = Duration::from_secs(120);
        for (metrics_type, slot_interval) in [(MetricsType::SECOND, 1), (MetricsType::MINUTE, 60)] {
            let debugger = QueueDebugger::new();
            let (l7_output, _receiver, _) = bounded_with_debug(16, "", &debugger);
            let mut generator = SubQuadGen {
                id: 0,
                l7_output,
                closed_app_meters: Vec::new(),
                counter: Arc::new(QgCounter::default()),
                metrics_type,
                window_start: now,
                slot_interval,
                number_of_slots: 1,
                delay_seconds: 60,
                stashs: VecDeque::from([QuadrupleStash::new()]),
                batch_buffer: Vec::new(),
                ntp_diff: Arc::new(AtomicI64::new(0)),
            };
            let mut stats = L7Stats {
                flow_id: 1,
                signal_source: SignalSource::EBPF,
                l7_protocol: L7Protocol::Http1,
                time_in_second: now,
                ..Default::default()
            };
            let request = AppMeter {
                traffic: AppTraffic {
                    request: 1,
                    ..Default::default()
                },
                ..Default::default()
            };
            let empty = AppMeter::default();
            let response = AppMeter {
                traffic: AppTraffic {
                    response: 1,
                    ..Default::default()
                },
                ..Default::default()
            };
            let timeout = AppMeter {
                anomaly: AppAnomaly {
                    timeout: 1,
                    ..Default::default()
                },
                ..Default::default()
            };

            // Socket GPIDs can be unavailable on the request and become known on the response.
            generator.inject_app_meter(&stats, &request, 0, now, &mut None);
            stats.mini_flow.peers[0].gpid = 9004;
            stats.mini_flow.close_type = CloseType::Timeout;
            generator.inject_app_meter(&stats, &response, 0, now, &mut None);
            assert_eq!(generator.closed_app_meters.len(), 1);
            let meter = generator.closed_app_meters.pop().unwrap();
            assert_eq!(meter.flow.peers[0].gpid, 9004);
            assert_eq!(meter.app_meter.traffic.request, 1);
            assert_eq!(meter.app_meter.traffic.response, 1);

            stats.flow_id = 2;
            stats.mini_flow.close_type = CloseType::Unknown;
            for gpid in [0, 9004, 9004, 9005] {
                stats.mini_flow.peers[0].gpid = gpid;
                stats.mini_flow.gpid_from_local_pid = gpid != 0;
                generator.inject_app_meter(&stats, &request, 0, now, &mut None);
            }

            // A different application endpoint shares host metadata, but has its own counts.
            stats.endpoint = Some("/other".into());
            stats.mini_flow.peers[0].gpid = 9004;
            stats.mini_flow.peers[0].is_active_host = true;
            generator.inject_app_meter(&stats, &request, 0, now, &mut None);

            stats.endpoint = None;
            stats.mini_flow.peers[0].gpid = 0;
            stats.mini_flow.gpid_from_local_pid = false;
            stats.mini_flow.peers[0].is_active_host = false;
            stats.mini_flow.close_type = CloseType::ForcedReport;
            generator.inject_app_meter(&stats, &empty, 0, now, &mut None);
            assert!(generator.closed_app_meters.is_empty());

            stats.mini_flow.close_type = CloseType::Timeout;
            generator.inject_app_meter(&stats, &empty, 0, now, &mut None);
            assert!(generator.stashs[0].meters.is_empty());
            stats.is_reversed = true;
            generator.inject_app_meter(&stats, &timeout, 0, now, &mut None);
            assert!(generator.stashs[0].meters.is_empty());

            let output: Vec<_> = generator
                .closed_app_meters
                .iter()
                .map(|meter| {
                    assert_eq!(meter.flow.close_type, CloseType::Timeout);
                    (
                        meter.flow.peers[0].gpid,
                        meter.app_meter.traffic.request,
                        meter.app_meter.anomaly.timeout,
                        meter.is_reversed,
                        meter.is_active_host0,
                    )
                })
                .collect();
            assert_eq!(
                output,
                [
                    (0, 1, 0, false, false),
                    (9004, 2, 0, false, true),
                    (9005, 1, 0, false, false),
                    (9004, 1, 0, false, true),
                    (0, 0, 1, true, false)
                ],
            );
        }
    }
}
