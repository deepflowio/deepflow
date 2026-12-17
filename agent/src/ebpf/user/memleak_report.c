/* SPDX-License-Identifier: Apache-2.0 */
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <bcc/compat/linux/bpf.h>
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

static void print_group(int stack_fd, const struct memleak_report *report, const struct group *group)
{
	uint64_t realtime_ns = group->first_ns + report->realtime_offset_ns;
	time_t seconds = realtime_ns / 1000000000ULL;
	struct tm utc;
	char time[32] = "?";
	if (gmtime_r(&seconds, &utc))
		strftime(time, sizeof(time), "%Y-%m-%dT%H:%M:%S", &utc);

	printf("%s.%03uZ %-9u %-9u %-16.*s %-16.*s %14" PRIu64 " %10u %8d",
	       time, (unsigned int)(realtime_ns / 1000000ULL % 1000),
	       group->pid, group->tid, MEMLEAK_COMM_LEN, report->comm,
	       MEMLEAK_COMM_LEN, group->comm, group->bytes, group->count, group->stack_id);

	struct memleak_stack stack;
	if (group->stack_id < 0 || lookup(stack_fd, &group->stack_id, &stack) < 0 ||
	    !stack.depth || stack.depth > PERF_MAX_STACK_DEPTH) {
		printf("  [stack unavailable]\n");
		return;
	}
	for (size_t i = 0; i < stack.depth; i++)
		printf(" 0x%" PRIx64, (uint64_t)stack.frames[i]);
	putchar('\n');
}

int memleak_print_report(const struct memleak_report *report, unsigned int top)
{
	if (!report->alloc_map_id && !report->stack_map_id) {
		puts("memleak off (no session)");
		return ETR_OK;
	}
	if (report->stack_value_size != sizeof(struct memleak_stack))
		return ETR_INVAL;

	int alloc_fd = open_map(report->alloc_map_id);
	int stack_fd = open_map(report->stack_map_id);
	int ret = ETR_OK;
	struct allocation *records = NULL;
	struct group *groups = NULL;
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
	if (top)
		printf("Showing %zu of %zu groups\n", shown, n);
	if (partial || report->losses.pending || report->losses.allocs)
		fprintf(stderr,
			"memleak report may be incomplete (scan limited=%u, pending failures=%llu, allocation failures=%llu)\n",
			partial, (unsigned long long)report->losses.pending,
			(unsigned long long)report->losses.allocs);
	printf("%-24s %-9s %-9s %-16s %-16s %14s %10s %8s  %s\n",
	       "FIRST_ALLOC_UTC", "HOST_PID", "HOST_TID", "PROCESS", "THREAD", "BYTES",
	       "ALLOCS", "STACK_ID", "USER_STACK");
	for (size_t i = 0; i < shown; i++)
		print_group(stack_fd, report, &groups[i]);

out:
	free(records);
	free(groups);
	if (alloc_fd >= 0)
		close(alloc_fd);
	if (stack_fd >= 0)
		close(stack_fd);
	return ret;
}
