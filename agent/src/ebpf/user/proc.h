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

#ifndef _USER_PROC_H_
#define _USER_PROC_H_
#include <stdint.h>
#include "types.h"
#include "clib.h"
#include "mem.h"
#include "vec.h"
#include "bihash_8_8.h"
#include "list.h"
#include "mount.h"

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

/* Valid range and default value for proc_cache_max_entries. */
#define PROC_CACHE_LIMIT_MIN 1024U
#define PROC_CACHE_LIMIT_DEFAULT 65536U
#define PROC_CACHE_LIMIT_MAX 262144U

/*
 * Maximum number of retired proc-cache details returned by one
 * proc-cache-reclaim query. Summary counters still cover the complete retired
 * list; this limit only prevents an excessively large control response.
 */
#define PROC_CACHE_RECLAIM_MAX_ENTRIES 1024U

/* Rust HotSpot JIT symbolizer 的 C ABI 不透明句柄。 */
struct hotspot_pc_symbolizer_t;
struct bcc_symbol;
struct bcc_symbol_option;

/* JVM implementation detected from the process's loaded VM libraries. */
typedef uint32_t java_target_jvm_kind_t;

enum java_target_jvm_kind_value {
	JAVA_TARGET_JVM_UNKNOWN = 0,
	JAVA_TARGET_JVM_HOTSPOT = 1,
	JAVA_TARGET_JVM_OPENJ9 = 2,
};

/* Creation state for one independently lazy process-local symbolizer. */
enum local_symbolizer_create_state {
	LOCAL_SYMBOLIZER_UNTRIED = 0,
	LOCAL_SYMBOLIZER_CREATING,
	LOCAL_SYMBOLIZER_READY,
	LOCAL_SYMBOLIZER_FAILED,
};

/*
 * symbol_caches_hash_t maps from pid to BCC symbol cache.
 */

#define symbol_caches_hash_t        clib_bihash_8_8_t
#define symbol_caches_hash_init     clib_bihash_init_8_8
#define symbol_caches_hash_kv       clib_bihash_kv_8_8_t
#define print_hash_symbol_caches    print_bihash_8_8
#define symbol_caches_hash_search   clib_bihash_search_8_8
#define symbol_caches_hash_add_del  clib_bihash_add_del_8_8
#define symbol_caches_hash_free     clib_bihash_free_8_8
#define symbol_caches_hash_key_value_pair_cb        clib_bihash_foreach_key_value_pair_cb_8_8
#define symbol_caches_hash_foreach_key_value_pair   clib_bihash_foreach_key_value_pair_8_8

/*
 * The information used to record the names of threads or processes obtained in
 * the process currently mainly includes the name and its corresponding index
 * value. It is used for statistical aggregation in tracking stack strings.
 */
struct task_comm_info_s {
	int idx;
	/* Add a prefix here: 'P' for processes and 'T' for threads. */
	char comm[TASK_COMM_LEN + 1];
};

enum proc_use_reason {
	PROC_USE_INC_REASON_UNKNOWN,
	PROC_USE_INC_REASON_HASH_QUERY,
	PROC_USE_INC_REASON_JAVA_TAST,
};

struct proc_cache_reclaim_request {
	u32 older_than_secs;
};

struct proc_cache_reclaim_entry {
	int32_t pid;
	char comm[TASK_COMM_LEN];
	u64 use;
	u64 start_time_msecs;
	u64 wait_secs;
	u64 accounted_bytes;
	u32 use_reason;
	u8 has_syms_cache;
};

struct proc_cache_reclaim_stats {
	u64 active_count;
	u64 waiting_count;
	u64 total_count;
	u64 total_limit;
	u64 hash_memory_limit_bytes;
	u64 waiting_accounted_bytes;
	u64 overdue_count;
	u64 overdue_accounted_bytes;
	u64 rejected_total;
	u64 reclaimed_total;
	u64 oldest_wait_secs;
	u64 matched_count;
	u32 older_than_secs;
	u32 returned_count;
	u32 entry_count;
	u8 admission_paused;
	u8 truncated;
	struct proc_cache_reclaim_entry entries[0];
};

struct proc_cache_runtime_stats {
	u64 active_count;
	u64 retired_count;
	u64 total_count;
	u64 total_limit;
	u64 rejected_total;
	u64 reclaimed_total;
	u64 oldest_wait_secs;
	u64 java_perf_map_file_bytes;
};

struct symbolizer_proc_info {
	int pid;
	/* Process start time since the Unix epoch, in milliseconds. */
	u64 stime;
	u64 netns_id;
	/*
	 * Sometimes the process name set by some processes will be delayed.
	 * When the process is just started, the name may change later. This
	 * is used to delay confirmation.
	 */
	bool verified;
	/* To mark whether it is a Java process? */
	bool is_java;
	/* HotSpot/OpenJ9 distinction; valid when is_java is true. */
	java_target_jvm_kind_t jvm_kind;
	/* Whether at least one complete /proc/<pid>/maps scan succeeded. */
	bool jvm_kind_scan_succeeded;
	/* Number of delayed complete scans that still found no JVM library. */
	u8 jvm_kind_unknown_scan_retries;
	/* Whether the UNKNOWN retry exhaustion warning has been emitted. */
	bool jvm_kind_unknown_scan_exhausted_logged;
	/* Determine if the Java symbol file generation has been added to tasks list. */
	bool add_task_list;
	/* Have a new perf map file ? */
	bool new_java_syms_file;
	/* Java symbol cache needs updating? */
	bool cache_need_update;
	/* Did the generation of the Java symbol file encounter any exceptions? */
	bool gen_java_syms_file_err;
	/* Unknown symbols was found, and it is currently mainly used to
	 * obtain the match of the Java process.*/
	bool unknown_syms_found;
	/* Is it necessary to create a new Java symbol collector? */
	bool need_new_symbol_collector;
	/* Earliest wall-clock second for retrying a failed or UNKNOWN JVM scan. */
	u64 jvm_kind_scan_retry_after;
	/* Expiration time (in seconds) for updating the Java symbol table */
	u64 update_syms_table_time;
	/* process name */
	char comm[TASK_COMM_LEN];
	/* Thread names vector */
	struct task_comm_info_s *thread_names;
	u32 thread_names_lock;
	/* container id */
	char container_id[CONTAINER_ID_SIZE];
	/* reference counting */
	u64 use;
	/* Last non-temporary reason for incrementing use. */
	enum proc_use_reason use_reason;
	/* Has the process exited? */
	u64 is_exit;
	/* Protect symbolizer_proc_info from concurrent access by multiple threads. */
	u32 lock;
	/* Serializes use, replacement, and teardown of both symbolizers. */
	pthread_mutex_t mutex;
	/* BCC cache for ELF/SO/native symbol resolution. */
	volatile uword syms_cache;
	/* Rust reader for HotSpot JIT/CodeCache symbol resolution. */
	struct hotspot_pc_symbolizer_t *hotspot_symbolizer;
	/* The two slow constructors are gated independently under p->lock. */
	enum local_symbolizer_create_state native_symcache_create_state;
	enum local_symbolizer_create_state hotspot_symbolizer_create_state;
	/* Used to look up mount information from the mount cache. */
	u64 mntns_id;
	/* Link used only by the proc-events deferred-reclamation list. */
	struct symbolizer_proc_info *retired_next;
	/* CLOCK_MONOTONIC timestamp recorded when added to the retired list. */
	u64 retired_at_ns;
};

static inline bool symbolizer_proc_is_exit(struct symbolizer_proc_info *p)
{
	return __atomic_load_n(&p->is_exit, __ATOMIC_ACQUIRE) != 0;
}

static inline void symbolizer_proc_mark_exit(struct symbolizer_proc_info *p)
{
	__atomic_store_n(&p->is_exit, 1, __ATOMIC_RELEASE);
}

static inline void *symbolizer_proc_symcache_load(struct symbolizer_proc_info *p)
{
	return (void *)__atomic_load_n(&p->syms_cache, __ATOMIC_ACQUIRE);
}

static inline void symbolizer_proc_symcache_store(struct symbolizer_proc_info *p,
						   void *resolver)
{
	__atomic_store_n(&p->syms_cache, (uword)resolver, __ATOMIC_RELEASE);
}

static inline void *symbolizer_proc_symcache_exchange(
	struct symbolizer_proc_info *p, void *resolver)
{
	return (void *)__atomic_exchange_n(&p->syms_cache, (uword)resolver,
					   __ATOMIC_ACQ_REL);
}

static inline struct hotspot_pc_symbolizer_t *
symbolizer_proc_hotspot_load(struct symbolizer_proc_info *p)
{
	return __atomic_load_n(&p->hotspot_symbolizer, __ATOMIC_ACQUIRE);
}

static inline void symbolizer_proc_hotspot_store(
	struct symbolizer_proc_info *p,
	struct hotspot_pc_symbolizer_t *symbolizer)
{
	__atomic_store_n(&p->hotspot_symbolizer, symbolizer, __ATOMIC_RELEASE);
}

static inline struct hotspot_pc_symbolizer_t *
symbolizer_proc_hotspot_exchange(
	struct symbolizer_proc_info *p,
	struct hotspot_pc_symbolizer_t *symbolizer)
{
	return __atomic_exchange_n(&p->hotspot_symbolizer, symbolizer,
				   __ATOMIC_ACQ_REL);
}

#define PROC_USE_SET_REASON(P, REASON) \
	__atomic_store_n(&(P)->use_reason, (REASON), __ATOMIC_RELEASE)

#define PROC_USE_INC_REASON(P, REASON) \
	do { \
		AO_INC(&(P)->use); \
		PROC_USE_SET_REASON((P), (REASON)); \
	} while (0)

#define PROC_USE_GET_REASON(P) \
	__atomic_load_n(&(P)->use_reason, __ATOMIC_ACQUIRE)

static inline void thread_names_lock(struct symbolizer_proc_info *p)
{
	while (__atomic_test_and_set(&p->thread_names_lock, __ATOMIC_ACQUIRE))
		CLIB_PAUSE();
}

static inline void thread_names_unlock(struct symbolizer_proc_info *p)
{
	__atomic_clear(&p->thread_names_lock, __ATOMIC_RELEASE);
}

static inline void symbolizer_proc_lock(struct symbolizer_proc_info *p)
{
	while (__atomic_test_and_set(&p->lock, __ATOMIC_ACQUIRE))
		CLIB_PAUSE();
}

static inline void symbolizer_proc_unlock(struct symbolizer_proc_info *p)
{
	__atomic_clear(&p->lock, __ATOMIC_RELEASE);
}

struct symbolizer_cache_kvp {
	struct {
		u64 pid;
	} k;

	struct {
		/* struct symbolizer_proc_info address */
		uword proc_info_p;
	} v;
};

static_always_inline u64 cache_process_stime(struct symbolizer_cache_kvp *kv)
{
	struct symbolizer_proc_info *p =
	    (struct symbolizer_proc_info *)kv->v.proc_info_p;
	u64 stime;
	AO_INC(&p->use);
	stime = p->stime;
	AO_DEC(&p->use);
	return stime;
}

static_always_inline u64 cache_process_netns_id(struct symbolizer_cache_kvp *
						kv)
{
	struct symbolizer_proc_info *p =
	    (struct symbolizer_proc_info *)kv->v.proc_info_p;
	u64 netns_id;
	AO_INC(&p->use);
	netns_id = p->netns_id;
	AO_DEC(&p->use);
	return netns_id;
}

static_always_inline void
copy_process_name(struct symbolizer_cache_kvp *kv, char *dst)
{
	struct symbolizer_proc_info *p =
	    (struct symbolizer_proc_info *)kv->v.proc_info_p;
	AO_INC(&p->use);
	static const int len = sizeof(p->comm);
	strcpy_s_inline(dst, len, p->comm, len);
	AO_DEC(&p->use);
}

void get_process_info_by_pid(pid_t pid, u64 * stime, u64 * netns_id, char *name,
			     void **ptr);
u64 get_proc_exec_event_count(void);
u64 get_proc_exit_event_count(void);
void clear_proc_exec_event_count(void);
void clear_proc_exit_event_count(void);
/* 设置和读取无 Agent HotSpot JIT 符号化冷启动开关。 */
void set_java_hotspot_symbolizer_enabled(bool enabled);
bool java_hotspot_symbolizer_enabled(void);
#ifndef AARCH64_MUSL
int creat_ksyms_cache(void);
void *get_symbol_cache(pid_t pid, bool new_cache);
/* BCC helpers that exclude the synthetic perf-map module for HotSpot native PCs. */
void *bcc_native_symcache_new(int pid, struct bcc_symbol_option *option);
int bcc_native_symcache_resolve(void *resolver, uint64_t address,
				struct bcc_symbol *symbol, bool demangle);
struct hotspot_pc_symbolizer_t *
get_hotspot_symbolizer(struct symbolizer_proc_info *p, bool create);
void release_symbol_caches(void);
u64 get_pid_stime(pid_t pid);
void set_java_syms_fetch_delay(int delay_secs);
u64 get_java_syms_fetch_delay(void);
void free_proc_cache(struct symbolizer_proc_info *p);
void symbolizer_kernel_lock(void);
void symbolizer_kernel_unlock(void);
#endif
int collect_proc_cache_reclaim_stats(u32 older_than_secs,
				     struct proc_cache_reclaim_stats **stats,
				     size_t *stats_size);
int set_proc_cache_max_entries(u32 limit);
void collect_proc_cache_runtime_stats(struct proc_cache_runtime_stats *stats);
void exec_proc_info_cache_update(void);
int create_and_init_proc_info_caches(void);
/**
 * @brief Retrieve container ID, process name, and mount point from the cache based on a PID.
 *
 * This function looks up the given PID in the symbolizer/process cache to retrieve:
 *   - the associated container ID (`cid`),
 *   - the process name (`name`, i.e., comm),
 *   - and optionally the mount point corresponding to a given `s_dev` value.
 *
 * If the process is not found in the cache, all output buffers (`cid`, `name`, `mount_point`)
 * will be zeroed.
 *
 * @param pid           The process ID to look up.
 * @param cid           Output buffer to store the container ID.
 * @param cid_size      Size of the `cid` buffer in bytes.
 * @param name          Output buffer to store the process name (comm).
 * @param name_size     Size of the `name` buffer in bytes.
 * @param mnt_id        Mount ID
 * @param mntns_id      Mount namespace ID
 * @param self_mntns_id The mount namespace ID of the process.
 * @param s_dev         Device number to be resolved into a mount point path.
 * @param mount_point   Output buffer to store the mount point path matching `s_dev`.
 * @param mount_source  Output buffer to store the mount source path.
 * @param root  	Output buffer to store the mount root path.
 * @param mount_size    Size of the `mount_point` buffer in bytes.
 * @param file_type     File type
 *
 * @return
 *    0 : Successfully found process info in cache and retrieved data.
 *   -1 : Process not found in cache; output buffers may be zero-filled or unchanged.
 *
 * @note If the process entry is found, its reference count is safely managed
 *       (incremented before use and decremented after).
 * @note If no valid data is found, `cid`, `name`, and `mount_point` will be
 *       zeroed.
 */
int get_proc_info_from_cache(pid_t pid, uint8_t *cid, int cid_size,
			     uint8_t *name, int name_size, int mnt_id,
			     uint32_t mntns_id, uint32_t *self_mntns_id,
			     kern_dev_t s_dev, char *mount_point,
			     char *mount_source, char *root,
			     int mount_size, fs_type_t *file_type);
void update_proc_info_cache(pid_t pid, enum proc_act_type type);

// Lower version kernels do not support hooking so files in containers
bool kernel_version_check(void);
bool process_probing_check(int pid);

struct process_create_event {
	struct list_head list;
	int pid;
	uint64_t stime; // Process start time
	uint32_t expire_time;
	char *path;
	struct bpf_tracer *tracer;
};

typedef struct {
	struct list_head head;
	pthread_mutex_t m;
} proc_event_list_t;

void add_event_to_proc_list(proc_event_list_t * list, struct bpf_tracer *tracer,
			    int pid, char *path);
void process_event_free(struct process_create_event *event);
void remove_event(proc_event_list_t * list, struct process_create_event *event);
struct process_create_event *get_first_event(proc_event_list_t * list);

bool check_so_path_by_pid_and_name(int pid, const char *so_name);
char *get_so_path_by_pid_and_name(int pid, const char *so_name);
int add_probe_sym_to_tracer_probes(int pid, const char *path,
				   struct tracer_probes_conf *conf,
				   struct symbol symbols[], size_t n_symbols);
/**
 * @brief Check and update process information in the symbol cache.
 *
 * This function iterates over all key-value pairs in the process symbol cache
 * and calls the `check_proc_kvp_cb()` callback for each pair. It is used to 
 * validate or update cached process information, such as detecting whether a 
 * process has exited or its metadata has changed.
 *
 * @param output_log       Should a log be output?
 *
 * This helps ensure the consistency and accuracy of the cached symbol data 
 * associated with active processes.
 */
void check_and_update_proc_info(bool output_log);
#endif /* _USER_PROC_H_ */
