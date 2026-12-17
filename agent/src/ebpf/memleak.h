/* SPDX-License-Identifier: Apache-2.0 */
#ifndef DF_MEMLEAK_H
#define DF_MEMLEAK_H

#include <linux/perf_event.h>
#include <linux/types.h>

#define MEMLEAK_COMM_LEN 16
#define MEMLEAK_ALLOC_CAPACITY 1000000
#define MEMLEAK_STACK_CAPACITY 32768

enum memleak_operation {
    MEMLEAK_MALLOC,
    MEMLEAK_CALLOC,
    MEMLEAK_REALLOC,
    MEMLEAK_POSIX_MEMALIGN,
    MEMLEAK_ALIGNED_ALLOC,
    MEMLEAK_MEMALIGN,
    MEMLEAK_VALLOC,
    MEMLEAK_PVALLOC,
    MEMLEAK_FREE,
    MEMLEAK_MMAP,
    MEMLEAK_MUNMAP,
};

struct memleak_config {
    __u32 enabled;
    __u32 realloc_zero_frees;
    __u64 deadline_ns;
};

struct memleak_alloc_key {
    __u64 address;
    __u32 tgid;
    __u32 kind;
};

struct memleak_alloc {
    __u64 size;
    __u64 timestamp_ns;
    __s32 stack_id;
    __u32 tid;
    __u32 operation;
    char comm[MEMLEAK_COMM_LEN];
};

struct memleak_stack {
    __u64 frames[PERF_MAX_STACK_DEPTH];
    __u32 depth;
    __u32 reserved;
};

struct memleak_losses {
    __u64 pending;
    __u64 allocs;
};

enum memleak_state {
    MEMLEAK_OFF,
    MEMLEAK_RUNNING,
    MEMLEAK_TIMED_OUT,
};

struct memleak_report {
    __u32 alloc_map_id;
    __u32 stack_map_id;
    __u32 pid;
    __u32 state;
    __u64 realtime_offset_ns;
    struct memleak_losses losses;
    char comm[MEMLEAK_COMM_LEN];
    __u32 stack_value_size;
    __u32 alloc_value_size;
    __u64 start_time_ticks;
};

struct memleak_control {
    __u32 enable;
    __u32 pid;
    __u64 timeout_ns;
};

#ifndef __BPF_TRACING__
int memleak_register_sockopts(void);
int memleak_print_report(const struct memleak_report *report, unsigned int top);
#endif

#endif
