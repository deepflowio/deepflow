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
    __u32 report_tid;
    __u32 reserved;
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
    __u32 reserved;
};

struct memleak_stack {
    __u64 frames[PERF_MAX_STACK_DEPTH];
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
#include <stdio.h>

#define MEMLEAK_TMP_PATH "/tmp/memleak.tmp"
#define MEMLEAK_READY_PATH "/tmp/memleak.ready"

enum memleak_show_state {
    MEMLEAK_SHOW_EMPTY,
    MEMLEAK_SHOW_GENERATING,
    MEMLEAK_SHOW_READY,
};

struct memleak_show_reply {
    __u32 state;
    __u32 reserved;
    __u64 device;
    __u64 inode;
};

int memleak_register_sockopts(void);
int memleak_write_report(FILE *output, const struct memleak_report *report,
                         unsigned int top, int alloc_fd, int stack_fd);
#endif

#endif
