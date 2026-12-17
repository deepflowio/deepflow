// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Yunshan Networks
//
// Based on BCC tools/memleak.py at 9e390e97d5f28695d809120e8cfaeb7f2fb95a31.
// Copyright (C) 2016 Sasha Goldshtein.

#include "include/bpf_base.h"
#include "../memleak.h"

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
MAP_PERARRAY(memleak_scratch, __u32, struct memleak_stack, 1, 0)
MAP_HASH(memleak_ids, struct memleak_stack, __s32, MEMLEAK_STACK_CAPACITY, 0)
MAP_HASH(memleak_stacks, __s32, struct memleak_stack, MEMLEAK_STACK_CAPACITY, 0)
MAP_ARRAY(memleak_losses, __u32, struct memleak_losses, 1, 0)

static_always_inline __s32 memleak_get_stack_id(struct pt_regs *ctx)
{
    __u32 index = 0;
    struct memleak_stack *stack = memleak_scratch__lookup(&index);
    if (!stack)
        return -ENOMEM;

    // The helper zero-fills the unused frames, so the whole key is comparable.
    int bytes = bpf_get_stack(ctx, stack->frames, sizeof(stack->frames), BPF_F_USER_STACK);
    if (bytes <= 0)
        return bytes ? bytes : -EFAULT;
    stack->depth = bytes / sizeof(stack->frames[0]);

    __s32 *existing = memleak_ids__lookup(stack);
    if (existing)
        return *existing;

    // Reserve an ID without replacing an existing stack, then publish the
    // reverse lookup from the complete frame sequence to that ID.
    __s32 id = bpf_get_prandom_u32() & 0x7fffffff;
    int err = bpf_map_update_elem(&__memleak_stacks, &id, stack, BPF_NOEXIST);
    if (err == -EEXIST) {
        id = bpf_get_prandom_u32() & 0x7fffffff;
        err = bpf_map_update_elem(&__memleak_stacks, &id, stack, BPF_NOEXIST);
    }
    if (!err) {
        err = bpf_map_update_elem(&__memleak_ids, stack, &id, BPF_NOEXIST);
        if (!err)
            return id;
        // This ID was never published. A racing caller may have published its own.
        memleak_stacks__delete(&id);
    }
    existing = memleak_ids__lookup(stack);
    return existing ? *existing : err;
}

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
    if (!memleak_active(memleak_config__lookup(&index)))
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
        .stack_id = memleak_get_stack_id(ctx),
        .tid = (__u32)thread,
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
