/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <bcc/compat/linux/bpf.h>
#ifndef AARCH64_MUSL
#include <elf.h>
#include <bcc/bcc_syms.h>
#endif
#include "utils.h"
#include "../memleak.h"

struct allocation {
	struct memleak_alloc_key key;
	struct memleak_alloc value;
};

struct group {
	uint64_t bytes;
	uint64_t first_ns;
	uint32_t count;
	uint32_t pid;
	uint32_t tid;
	int32_t stack_id;
	uint32_t operation;
	char comm[MEMLEAK_COMM_LEN];
};

static int open_map(uint32_t id)
{
	union bpf_attr attr = {};
	attr.map_id = id;
	attr.open_flags = BPF_F_RDONLY;
	return syscall(SYS_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
}

static int lookup(int fd, const void *key, void *value)
{
	union bpf_attr attr = {};
	attr.map_fd = fd;
	attr.key = (uintptr_t)key;
	attr.value = (uintptr_t)value;
	return syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static int next_key(int fd, const void *key, void *next)
{
	union bpf_attr attr = {};
	attr.map_fd = fd;
	attr.key = (uintptr_t)key;
	attr.next_key = (uintptr_t)next;
	return syscall(SYS_bpf, BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr));
}

static int compare_u64(uint64_t a, uint64_t b)
{
	return (a > b) - (a < b);
}

static int compare_address(const void *a, const void *b)
{
	const struct allocation *left = a, *right = b;
	int ret = compare_u64(left->key.address, right->key.address);
	if (!ret)
		ret = compare_u64(left->key.kind, right->key.kind);
	if (!ret)
		ret = compare_u64(left->key.tgid, right->key.tgid);
	return ret;
}

static int compare_record(const void *a, const void *b)
{
	const struct allocation *left = a, *right = b;
	int ret = compare_address(a, b);
	return ret ? ret : compare_u64(right->value.timestamp_ns, left->value.timestamp_ns);
}

static int compare_group(const void *a, const void *b)
{
	const struct allocation *left = a, *right = b;
	int ret = compare_u64(left->key.tgid, right->key.tgid);
	if (!ret)
		ret = compare_u64(left->value.tid, right->value.tid);
	if (!ret)
		ret = compare_u64(left->value.operation, right->value.operation);
	if (!ret)
		ret = (left->value.stack_id > right->value.stack_id) -
		      (left->value.stack_id < right->value.stack_id);
	if (!ret && left->value.stack_id < 0)
		ret = compare_address(a, b);
	return ret;
}

static int compare_bytes(const void *a, const void *b)
{
	const struct group *left = a, *right = b;
	return compare_u64(right->bytes, left->bytes);
}

static int read_allocations(int fd, struct allocation **out, size_t *count, bool *partial)
{
	struct memleak_alloc_key key, next;
	const void *cursor = NULL;
	struct allocation *records = NULL;
	size_t n = 0, capacity = 0;
	int ret = ETR_OK;

	/* If a key is freed during a live walk, the kernel can return the first key again. */
	for (unsigned int walk = 0; ; walk++) {
		if (next_key(fd, cursor, &next) < 0) {
			if (errno != ENOENT)
				ret = ETR_IO;
			break;
		}
		if (walk >= 2 * MEMLEAK_ALLOC_CAPACITY || n == MEMLEAK_ALLOC_CAPACITY) {
			*partial = true;
			break;
		}
		key = next;
		cursor = &key;
		struct memleak_alloc value;
		if (lookup(fd, cursor, &value) < 0) {
			if (errno == ENOENT)
				continue;
			ret = ETR_IO;
			break;
		}
		if (n == capacity) {
			capacity = capacity ? capacity * 2 : 4096;
			if (capacity > MEMLEAK_ALLOC_CAPACITY)
				capacity = MEMLEAK_ALLOC_CAPACITY;
			struct allocation *grown = realloc(records, capacity * sizeof(*records));
			if (!grown) {
				ret = ETR_NOMEM;
				break;
			}
			records = grown;
		}
		records[n++] = (struct allocation){ .key = key, .value = value };
	}

	if (ret != ETR_OK) {
		free(records);
		return ret;
	}
	size_t unique = 0;
	if (n) {
		qsort(records, n, sizeof(*records), compare_record);
		for (size_t i = 0; i < n; i++)
			if (!unique || compare_address(&records[unique - 1], &records[i]))
				records[unique++] = records[i];
	}
	*out = records;
	*count = unique;
	return ETR_OK;
}

static size_t aggregate(struct allocation *records, size_t count, struct group *groups)
{
	if (!count)
		return 0;

	/* IDs are reserved once for complete frame sequences by the BPF program. */
	qsort(records, count, sizeof(*records), compare_group);
	size_t n = 0;
	for (size_t i = 0; i < count; i++) {
		struct memleak_alloc *value = &records[i].value;
		if (!i || compare_group(&records[i - 1], &records[i])) {
			groups[n++] = (struct group){
				.pid = records[i].key.tgid,
				.tid = value->tid,
				.stack_id = value->stack_id,
				.operation = value->operation,
				.first_ns = UINT64_MAX,
			};
		}
		struct group *group = &groups[n - 1];
		group->bytes += value->size;
		group->count++;
		if (value->timestamp_ns < group->first_ns) {
			group->first_ns = value->timestamp_ns;
			memcpy(group->comm, value->comm, sizeof(group->comm));
		}
	}
	qsort(groups, n, sizeof(*groups), compare_bytes);
	return n;
}

static void print_frame(void *resolver, uint64_t address)
{
#ifndef AARCH64_MUSL
	if (resolver) {
		struct bcc_symbol symbol = {};
		int ret = bcc_symcache_resolve(resolver, address, &symbol);
		const char *name = symbol.demangle_name ? symbol.demangle_name : symbol.name;
		if (!ret && name && *name) {
			const char *module = symbol.module ? symbol.module : "unknown";
			const char *base = strrchr(module, '/');
			printf("                %s+0x%" PRIx64 " [%s]\n",
			       name, (uint64_t)symbol.offset, base ? base + 1 : module);
			bcc_symbol_free_demangle_name(&symbol);
			return;
		}
		bcc_symbol_free_demangle_name(&symbol);
	}
#endif
	puts("                [unknown]");
}

static const char *hook_name(uint32_t operation)
{
	static const char *const names[] = {
		[MEMLEAK_MALLOC] = "malloc",
		[MEMLEAK_CALLOC] = "calloc",
		[MEMLEAK_REALLOC] = "realloc",
		[MEMLEAK_POSIX_MEMALIGN] = "posix_memalign",
		[MEMLEAK_ALIGNED_ALLOC] = "aligned_alloc",
		[MEMLEAK_MEMALIGN] = "memalign",
		[MEMLEAK_VALLOC] = "valloc",
		[MEMLEAK_PVALLOC] = "pvalloc",
		[MEMLEAK_MMAP] = "mmap",
	};
	if (operation < sizeof(names) / sizeof(names[0]) && names[operation])
		return names[operation];
	return "[unknown]";
}

static void print_group(int stack_fd, void *resolver, const struct memleak_report *report,
			const struct group *group)
{
	uint64_t realtime_ns = group->first_ns + report->realtime_offset_ns;
	time_t seconds = realtime_ns / 1000000000ULL;
	struct tm utc;
	char time[32] = "?";
	if (gmtime_r(&seconds, &utc))
		strftime(time, sizeof(time), "%Y-%m-%d %H:%M:%S", &utc);

	printf("\n[ %s ]  PID %u TID %u PROCESS %.*s THREAD %.*s\n",
	       time, group->pid, group->tid, MEMLEAK_COMM_LEN, report->comm,
	       MEMLEAK_COMM_LEN, group->comm);
	printf("%" PRIu64 " bytes in %u allocations from stack\n", group->bytes, group->count);
	printf("                %s\n", hook_name(group->operation));

	struct memleak_stack stack;
	if (group->stack_id < 0 || lookup(stack_fd, &group->stack_id, &stack) < 0 ||
	    !stack.depth || stack.depth > PERF_MAX_STACK_DEPTH) {
		puts("                [unknown]");
		return;
	}
	for (size_t i = 0; i < stack.depth; i++)
		print_frame(resolver, stack.frames[i]);
}

int memleak_print_report(const struct memleak_report *report, unsigned int top)
{
	if (!report->alloc_map_id && !report->stack_map_id) {
		puts("memleak off (no session)");
		return ETR_OK;
	}
	if (report->stack_value_size != sizeof(struct memleak_stack) ||
	    report->alloc_value_size != sizeof(struct memleak_alloc))
		return ETR_INVAL;

	int alloc_fd = open_map(report->alloc_map_id);
	int stack_fd = open_map(report->stack_map_id);
	int ret = ETR_OK;
	struct allocation *records = NULL;
	struct group *groups = NULL;
	void *resolver = NULL;
	size_t count = 0;
	bool partial = false;
	if (alloc_fd < 0 || stack_fd < 0) {
		fprintf(stderr, "Cannot open memleak maps: %s\n", strerror(errno));
		ret = ETR_SYSCALL;
		goto out;
	}

	ret = read_allocations(alloc_fd, &records, &count, &partial);
	if (ret)
		goto out;

	if (count) {
		groups = malloc(count * sizeof(*groups));
		if (!groups) {
			ret = ETR_NOMEM;
			goto out;
		}
	}
	size_t n = aggregate(records, count, groups);
	const char *state = "off (last sample)";
	if (report->state == MEMLEAK_RUNNING)
		state = "running (live view)";
	else if (report->state == MEMLEAK_TIMED_OUT)
		state = "off (timed out)";
	printf("memleak %s, target PID %u, %zu outstanding allocations\n",
	       state, report->pid, count);
	size_t shown = top && top < n ? top : n;
	printf("Showing %zu of %zu groups\n", shown, n);
	if (partial || report->losses.pending || report->losses.allocs)
		fprintf(stderr,
			"memleak report may be incomplete (scan limited=%u, pending failures=%llu, allocation failures=%llu)\n",
			partial, (unsigned long long)report->losses.pending,
			(unsigned long long)report->losses.allocs);
#ifndef AARCH64_MUSL
	/* Reuse one lazy BCC cache for this target, with no reference in the agent. */
	if (shown && report->start_time_ticks &&
	    get_process_start_ticks(report->pid, NULL, 0) == report->start_time_ticks) {
		struct bcc_symbol_option options = {
			.use_debug_file = true,
			.check_debug_file_crc = true,
			.lazy_symbolize = true,
			.use_symbol_type = (1U << STT_FUNC) | (1U << STT_GNU_IFUNC),
		};
		resolver = bcc_symcache_new(report->pid, &options);
	}
#endif
	for (size_t i = 0; i < shown; i++)
		print_group(stack_fd, resolver, report, &groups[i]);

out:
#ifndef AARCH64_MUSL
	if (resolver)
		bcc_free_symcache(resolver, report->pid);
#endif
	free(records);
	free(groups);
	if (alloc_fd >= 0)
		close(alloc_fd);
	if (stack_fd >= 0)
		close(stack_fd);
	return ret;
}
