// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Yunshan Networks
//
// Based on BCC tools/memleak.py at 9e390e97d5f28695d809120e8cfaeb7f2fb95a31.
// Copyright (C) 2016 Sasha Goldshtein.

#include "include/bpf_base.h"
#include "../memleak.h"

enum memleak_allocation_kind {
    MEMLEAK_HEAP,
    MEMLEAK_MAPPING,
};

struct memleak_pending_call {
    __u64 sp;
    __u64 size;
    __u64 address;
    __u64 prior_timestamp_ns;
    __u32 operation;
    __u32 realloc_zero_frees;
};

MAP_ARRAY(memleak_config, __u32, struct memleak_config, 1, 0)
MAP_HASH(memleak_pending, __u64, struct memleak_pending_call, 4096, 0)
MAP_HASH(memleak_allocs, struct memleak_alloc_key, struct memleak_alloc, MEMLEAK_ALLOC_CAPACITY, 0)
MAP_STACK_TRACE(memleak_stacks, MEMLEAK_STACK_CAPACITY, 0)
MAP_ARRAY(memleak_losses, __u32, struct memleak_losses, 1, 0)

static_always_inline bool memleak_active(const struct memleak_config *config)
{
    return config && config->enabled &&
           (!config->deadline_ns || bpf_ktime_get_ns() < config->deadline_ns);
}

static_always_inline void memleak_count_loss(bool pending)
{
    __u32 index = 0;
    struct memleak_losses *losses = memleak_losses__lookup(&index);
    if (losses) {
        if (pending)
            __sync_fetch_and_add(&losses->pending, 1);
        else
            __sync_fetch_and_add(&losses->allocs, 1);
    }
}

static_always_inline int memleak_enter(struct pt_regs *ctx, __u32 operation,
                                       __u64 size, __u64 address)
{
    __u64 thread = bpf_get_current_pid_tgid();
    __u32 index = 0;
    struct memleak_config *config = memleak_config__lookup(&index);
    if (!memleak_active(config))
        return 0;
    if ((__u32)thread == config->report_tid && operation != MEMLEAK_FREE &&
        operation != MEMLEAK_REALLOC && operation != MEMLEAK_MUNMAP)
        return 0;

    struct memleak_pending_call call = {
        .sp = PT_REGS_SP(ctx),
        .size = size,
        .address = address,
        .operation = operation,
        .realloc_zero_frees = config->realloc_zero_frees,
    };
    struct memleak_pending_call *pending = memleak_pending__lookup(&thread);
    // Ignore allocator internals, including mmap backing a heap allocation.
    if (pending && (call.sp < pending->sp ||
                    (call.sp == pending->sp && operation != pending->operation)))
        return 0;

    if (operation == MEMLEAK_REALLOC || operation == MEMLEAK_MUNMAP) {
        struct memleak_alloc_key key = {
            .address = address,
            .tgid = thread >> 32,
            .kind = operation == MEMLEAK_MUNMAP ? MEMLEAK_MAPPING : MEMLEAK_HEAP,
        };
        struct memleak_alloc *prior = memleak_allocs__lookup(&key);
        // Only a full unmap starting at the tracked address can retire a mapping.
        if (prior && (operation != MEMLEAK_MUNMAP || size >= prior->size))
            call.prior_timestamp_ns = prior->timestamp_ns;
    }

    if (memleak_pending__update(&thread, &call))
        memleak_count_loss(true);

    if (operation == MEMLEAK_FREE && address) {
        struct memleak_alloc_key key = {
            .address = address,
            .tgid = thread >> 32,
            .kind = MEMLEAK_HEAP,
        };
        memleak_allocs__delete(&key);
    }
    return 0;
}

static_always_inline int memleak_exit(struct pt_regs *ctx, __u32 operation)
{
    __u64 thread = bpf_get_current_pid_tgid();
    struct memleak_pending_call *pending = memleak_pending__lookup(&thread);
    __u64 sp = PT_REGS_SP(ctx);
#if defined(__x86_64__)
    // The user-space RET has popped the return address before the uretprobe.
    sp -= sizeof(__u64);
#endif
    if (!pending || pending->operation != operation || pending->sp != sp)
        return 0;

    struct memleak_pending_call call = *pending;
    memleak_pending__delete(&thread);
    __u32 index = 0;
    struct memleak_config *config = memleak_config__lookup(&index);
    if (!memleak_active(config))
        return 0;

    struct memleak_alloc_key key = {
        .address = call.address,
        .tgid = thread >> 32,
        .kind = operation == MEMLEAK_MMAP || operation == MEMLEAK_MUNMAP ?
                MEMLEAK_MAPPING : MEMLEAK_HEAP,
    };
    __u64 result = PT_REGS_RC(ctx);
    if (operation == MEMLEAK_FREE)
        return 0;

    if (operation == MEMLEAK_REALLOC || operation == MEMLEAK_MUNMAP) {
        bool released = operation == MEMLEAK_MUNMAP ? (__s32)result == 0 :
                        result || (!call.size && call.realloc_zero_frees);
        if (released && call.prior_timestamp_ns) {
            struct memleak_alloc *prior = memleak_allocs__lookup(&key);
            // Avoid retiring an allocation that has already reused this address.
            if (prior && prior->timestamp_ns == call.prior_timestamp_ns)
                memleak_allocs__delete(&key);
        }
        if (operation == MEMLEAK_MUNMAP)
            return 0;
    }

    // 报告线程仍需释放其他线程已记录的内存，但不记录报告本身的新分配。
    if ((__u32)thread == config->report_tid)
        return 0;

    if (operation == MEMLEAK_POSIX_MEMALIGN) {
        if ((__s32)result ||
            bpf_probe_read(&result, sizeof(result), (const void *)call.address))
            return 0;
    }
    if (operation == MEMLEAK_MMAP ? result == (__u64)-1 : result == 0)
        return 0;

    key.address = result;
    struct memleak_alloc alloc = {
        .size = call.size,
        .timestamp_ns = bpf_ktime_get_ns(),
        // 完整比较调用栈，发生冲突时保留原有栈，返回的错误由用户态展示。
        .stack_id = bpf_get_stackid(ctx, &__memleak_stacks, BPF_F_USER_STACK),
        .tid = (__u32)thread,
        .operation = operation,
        .reserved = 0,
    };
    bpf_get_current_comm(alloc.comm, sizeof(alloc.comm));
    if (memleak_allocs__update(&key, &alloc))
        memleak_count_loss(false);
    return 0;
}

TP_SCHED_PROG(process_exit)(void *ctx)
{
    __u32 index = 0;
    struct memleak_config *config = memleak_config__lookup(&index);
    __u64 thread = bpf_get_current_pid_tgid();

    if (config && config->enabled)
        memleak_pending__delete(&thread);
    return 0;
}

#define MEMLEAK_PROBES(symbol, operation, size, address)                                        \
    UPROG(memleak_##symbol)(struct pt_regs *ctx)                                                \
    {                                                                                         \
        return memleak_enter(ctx, operation, size, address);                                   \
    }                                                                                         \
    URETPROG(memleak_##symbol)(struct pt_regs *ctx)                                             \
    {                                                                                         \
        return memleak_exit(ctx, operation);                                                   \
    }

MEMLEAK_PROBES(malloc, MEMLEAK_MALLOC, PT_REGS_PARM1(ctx), 0)
MEMLEAK_PROBES(calloc, MEMLEAK_CALLOC, PT_REGS_PARM1(ctx) * PT_REGS_PARM2(ctx), 0)
MEMLEAK_PROBES(realloc, MEMLEAK_REALLOC, PT_REGS_PARM2(ctx), PT_REGS_PARM1(ctx))
MEMLEAK_PROBES(posix_memalign, MEMLEAK_POSIX_MEMALIGN, PT_REGS_PARM3(ctx), PT_REGS_PARM1(ctx))
MEMLEAK_PROBES(aligned_alloc, MEMLEAK_ALIGNED_ALLOC, PT_REGS_PARM2(ctx), 0)
MEMLEAK_PROBES(memalign, MEMLEAK_MEMALIGN, PT_REGS_PARM2(ctx), 0)
MEMLEAK_PROBES(valloc, MEMLEAK_VALLOC, PT_REGS_PARM1(ctx), 0)
MEMLEAK_PROBES(pvalloc, MEMLEAK_PVALLOC, PT_REGS_PARM1(ctx), 0)
MEMLEAK_PROBES(free, MEMLEAK_FREE, 0, PT_REGS_PARM1(ctx))
MEMLEAK_PROBES(mmap, MEMLEAK_MMAP, PT_REGS_PARM2(ctx), 0)
MEMLEAK_PROBES(munmap, MEMLEAK_MUNMAP, PT_REGS_PARM2(ctx), PT_REGS_PARM1(ctx))

char _license[] SEC("license") = "GPL";
