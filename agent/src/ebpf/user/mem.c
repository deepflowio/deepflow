/*
 * Copyright (c) 2022 Yunshan Networks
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

#include <sys/stat.h>
#include <malloc.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>		// sysconf()
#include "types.h"
#include "clib.h"
#include "mem.h"
#include "log.h"
#include "string.h"

#ifndef MFD_HUGETLB
#define MFD_HUGETLB 0x0004U
#endif

#ifndef MAP_HUGE_SHIFT
#define MAP_HUGE_SHIFT 26
#endif

#ifndef MFD_HUGE_SHIFT
#define MFD_HUGE_SHIFT 26
#endif

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static clib_mem_main_t mem_main;

// 每个线程独占一个缓存行，0 号槽用于注册失败或槽位用尽时的共享计数。
#define MEM_STAT_SLOTS 1024
enum mem_stat_type { MEM_ALLOC, MEM_FREE };
static struct {
	u64 bytes[2];
} __attribute__ ((aligned(CLIB_CACHE_LINE_BYTES))) mem_stats[MEM_STAT_SLOTS];

static bool slot_used[MEM_STAT_SLOTS];
static pthread_key_t mem_stat_key;
static bool mem_stat_ready;
// mem.c 静态链接到可执行程序，直接通过 TLS 偏移访问线程的计数器指针。
static __thread u64 *local_bytes __attribute__((tls_model("initial-exec")));

static void release_mem_slot(void *used)
{
	// 保留累计值，后续析构函数中的分配和释放记入共享槽。
	local_bytes = NULL;
	__atomic_clear((bool *) used, __ATOMIC_RELEASE);
}

static bool bind_mem_slot(void)
{
	// 每个线程只尝试一次，退出时的其他析构函数也不会重新占槽。
	static __thread bool attempted;
	if (attempted || !mem_stat_ready)
		return false;
	attempted = true;
	for (int i = 1; i < MEM_STAT_SLOTS; i++) {
		if (__atomic_load_n(&slot_used[i], __ATOMIC_RELAXED) ||
		    __atomic_test_and_set(&slot_used[i], __ATOMIC_ACQUIRE))
			continue;
		if (pthread_setspecific(mem_stat_key, &slot_used[i]) != 0) {
			release_mem_slot(&slot_used[i]);
			return false;
		}
		local_bytes = mem_stats[i].bytes;
		return true;
	}
	return false;
}

static_always_inline void mem_stat_add(enum mem_stat_type type, u64 bytes)
{
	if (PREDICT_FALSE(!local_bytes) && !bind_mem_slot()) {
		__atomic_fetch_add(&mem_stats[0].bytes[type], bytes,
				   __ATOMIC_RELEASE);
		return;
	}

	// 单写者用普通加法，原子读写保证采样线程可并发读取。
	u64 *counter = &local_bytes[type];
	u64 total = __atomic_load_n(counter, __ATOMIC_RELAXED);
	total += bytes;
	__atomic_store_n(counter, total, __ATOMIC_RELEASE);
}

static uword mem_get_fd_page_size(int fd)
{
	struct stat st = { 0 };
	if (fstat(fd, &st) == -1)
		return 0;
	return st.st_blksize;
}

static clib_mem_page_sz_t mem_get_fd_log2_page_size(int fd)
{
	uword page_size = mem_get_fd_page_size(fd);
	return page_size ? min_log2(page_size) : CLIB_MEM_PAGE_SZ_UNKNOWN;
}

#ifdef DF_MEM_DEBUG
static inline void mem_add_list(const char *name, uword address, u32 size)
{
	struct mem_list_elem *e = malloc(sizeof(struct mem_list_elem));
	if (e == NULL)
		ebpf_error("malloc() failed.\n");
	memset(e, 0, sizeof(*e));
	e->size = size;
	e->address = address;

	if (name == NULL)
		memcpy_s_inline(e->name, sizeof(e->name) - 1, "unkown", 6);
	else {
		int dst_max = sizeof(e->name) - 1;
		int src_len = strlen(name) >= dst_max ? dst_max : strlen(name);
		memcpy_s_inline(e->name, dst_max, name, src_len);
	}

	mem_list_lock(&mem_main);
	list_add_tail(&e->list, &mem_main.mem_list_head);
	mem_list_unlock(&mem_main);
}

static inline void mem_del_list(uword address)
{
	struct list_head *p, *n;
	struct mem_list_elem *e;
	mem_list_lock(&mem_main);
	list_for_each_safe(p, n, &mem_main.mem_list_head) {
		e = container_of(p, struct mem_list_elem, list);
		if (e->address == address) {
			list_head_del(&e->list);
			free(e);
		}
	}
	mem_list_unlock(&mem_main);
}

void show_mem_list(void)
{
	u64 alloc_sz = 0;
	struct list_head *p, *n;
	struct mem_list_elem *e;
	mem_list_lock(&mem_main);
	list_for_each_safe(p, n, &mem_main.mem_list_head) {
		e = container_of(p, struct mem_list_elem, list);
		ebpf_info("mem_list_elem '%s' addr %lu size %u\n",
			  e->name, e->address, e->size);
		{
			typedef struct {
				u64 time_stamp;
				u32 pid;
				u32 tid;
				u64 stime;
				u32 u_stack_id;
				u32 k_stack_id;
				u32 cpu;
				u32 count;
				u8 comm[16];
				u8 process_name[16];
				u32 data_len;
				u64 data_ptr;
				u8 data[0];
			} stack_trace_msg_t;
			stack_trace_msg_t *msg =
			    (stack_trace_msg_t *) (e->address + 8);
			if (strstr(e->name, "stack_msg") != NULL) {
				char *timestamp =
				    gen_timestamp_str(msg->time_stamp);
				ebpf_info
				    ("\n\n%s pid %u stime %lu u_stack_id %lu k_statck_id"
				     " %lu cpu %u count %u comm %s datalen %u data %s\n\n",
				     timestamp, msg->pid, msg->stime,
				     msg->u_stack_id, msg->k_stack_id, msg->cpu,
				     msg->count, msg->comm, msg->data_len,
				     msg->data);
				free(timestamp);
			}
		}
		alloc_sz += e->size;
	}
	mem_list_unlock(&mem_main);

	ebpf_info("== memory in list, all alloc size %lu ==\n", alloc_sz);
}
#endif

void clib_mem_free(void *p)
{
	void *start = p - sizeof(u64);
	u64 mem_size = *(u64 *) start;
	mem_stat_add(MEM_FREE, mem_size);
#ifdef DF_MEM_DEBUG
	mem_del_list(pointer_to_uword(start));
#endif
	free(start);
}

void *clib_mem_alloc_aligned(const char *name, uword size,
			     u32 align, uword * alloc_sz)
{
	align = clib_max(CLIB_MEM_MIN_ALIGN, align);

	if (size == 0 || (align && !is_pow2(align))) {
		ebpf_warning("Invalid alignment: size %u align %u\n",
			     size, align);
		return NULL;
	}

	int extra_len = sizeof(u64);	// Record the total size of memory
	size += extra_len;
	size = (size + align - 1) & ~(align - 1);
	void *ptr = malloc(size);
	if (ptr == NULL) {
		ebpf_warning("malloc error\n");
		return NULL;
	}

	if (alloc_sz != NULL)
		*alloc_sz = size - extra_len;

	*(u64 *) ptr = size;
	mem_stat_add(MEM_ALLOC, size);

#ifdef DF_MEM_DEBUG
	mem_add_list(name, pointer_to_uword(ptr), size);
#endif

	return ptr + sizeof(u64);
}

void *clib_mem_realloc_aligned(const char *name, void *p, uword size,
			       u32 align, uword * alloc_sz)
{
	align = clib_max(CLIB_MEM_MIN_ALIGN, align);
	int extra_len = sizeof(u64);
	void *start = p - sizeof(u64);
	uword old_size = *(u64 *) start;

	if (p == NULL || size == 0 || old_size >= (size + extra_len)
	    || (align && !is_pow2(align))) {
		ebpf_warning("Invalid alignment: size %u align %u\n",
			     size, align);
		return NULL;
	}

	size = round_pow2(size, align);
	void *ptr = realloc(start, size + extra_len);
	if (ptr == NULL) {
		ebpf_warning("realloc error\n");
		*alloc_sz = 0;
		return NULL;
	}

	*alloc_sz = size;
	*(u64 *) ptr = size + extra_len;
	mem_stat_add(MEM_ALLOC, size + extra_len - old_size);

#ifdef DF_MEM_DEBUG
	mem_del_list(pointer_to_uword(start));
	mem_add_list(name, pointer_to_uword(ptr), size + extra_len);
#endif

	return ptr + sizeof(u64);
}

uword clib_mem_vm_reserve(uword size, clib_mem_page_sz_t log2_page_sz)
{
	clib_mem_main_t *mm = &mem_main;
	uword pagesize = 1ULL << log2_page_sz;
	uword sys_page_sz = 1ULL << mm->log2_page_sz;
	uword n_bytes;
	void *base = 0, *p;

	size = round_pow2(size, pagesize);

	/*
	 * Ensure that the reserve space is in units of pages,
	 * with starting or ending addresses on page boundaries.
	 */

	/* make sure that we get reservation aligned to page_size */
	base = mmap(0, size + pagesize, PROT_NONE,
		    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (base == MAP_FAILED)
		return ~0;

	/* return additional space at the end of allocation */
	p = base + size + pagesize;
	n_bytes = (uword) p & pow2_mask(log2_page_sz);
	if (n_bytes) {
		p -= n_bytes;
		munmap(p, n_bytes);
	}

	/* return additional space at the start of allocation */
	n_bytes = pagesize - sys_page_sz - n_bytes;
	if (n_bytes) {
		munmap(base, n_bytes);
		base += n_bytes;
	}

	return (uword) base + sys_page_sz;
}

static inline u64 mem_stat_sum(enum mem_stat_type type)
{
	u64 total = 0;
	for (int i = 0; i < MEM_STAT_SLOTS; i++)
		total += __atomic_load_n(&mem_stats[i].bytes[type],
					 __ATOMIC_ACQUIRE);
	return total;
}

void get_mem_stat(u64 * alloc_b, u64 * free_b)
{
	// 分配和释放可以跨线程。先汇总释放量，再读取对应的分配量。
	*free_b = mem_stat_sum(MEM_FREE);
	*alloc_b = mem_stat_sum(MEM_ALLOC);
}

void clib_mem_init(void)
{
	int fd;
	clib_mem_main_t *mm = &mem_main;
	long sysconf_page_size;
	uword page_size;
	sysconf_page_size = sysconf(_SC_PAGESIZE);
	if (sysconf_page_size < 0) {
		ebpf_error("Could not determine the page size");
	}

	page_size = sysconf_page_size;
	mm->log2_page_sz = min_log2(page_size);
	memset(mem_stats, 0, sizeof(mem_stats));
	if (!mem_stat_ready)
		mem_stat_ready = pthread_key_create(&mem_stat_key,
						    release_mem_slot) == 0;

	/* fetch system hugeppage size */
	if ((fd = syscall(__NR_memfd_create, "test", MFD_HUGETLB)) != -1) {
		mm->log2_default_hugepage_sz = mem_get_fd_log2_page_size(fd);
		close(fd);
	} else {
		/* likely kernel older than 4.14 */
		mm->log2_default_hugepage_sz = legacy_fetch_log2_page_size();
	}

	ebpf_info("log2_default_hugepage_sz %d\n", mm->log2_default_hugepage_sz);

#ifdef DF_MEM_DEBUG
	init_list_head(&mm->mem_list_head);
	mm->list_lock = malloc(CLIB_CACHE_LINE_BYTES);
	if (mm->list_lock == NULL) {
		ebpf_error("mallloc() failed.\n");
	}
	mm->list_lock[0] = 0;
#endif
}
