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

/*
 * Excute Stringifier on each iteration of the continuous perf profiler.
 *
 * The Stringifier serves two purposes:
 * 1. It constructs a "folded stack trace string" based on the stack frame addresses.
 * 2. It records the result of (1) when reusing a stack identifier (stack-id).
 *
 * Example of a folded stack trace string (taken from a perf profiler test):
 * main;xxx();yyy()
 * It is a list of symbols corresponding to addresses in the underlying stack trace,
 * separated by ';'.
 *
 * Kernel collects stack-traces separately for user & kernel space,
 * at the BPF level, we track stack traces with a key that includes two "stack-trace-ids",
 * one for user space and one for kernel. Therefore, it is common to see reuse of
 * individual stack trace identifiers...
 * for example, when the same kernel stack trace is observed from multiple user
 * stack traces, or when a given user space stack occasionally (but not always) enters
 * the kernel.
 *
 * When the Stringifier reads the shared BPF stack trace address map, it uses a
 * destructive read approach (it reads a stack trace from the table and then clears it).
 * Due to the reuse of stack trace identifiers and destructive reads, the Stringifier
 * caches the result of its stringification. In each iteration of a continuous perf profiler.
 */

#ifndef AARCH64_MUSL
#include "../config.h"
#include "../utils.h"
#include "../mem.h"
#include "../log.h"
#include "../types.h"
#include "../vec.h"
#include "../tracer.h"
#include "perf_profiler.h"
#include "../elf.h"
#include "../load.h"
#include "../../kernel/include/perf_profiler.h"
#include "../perf_reader.h"
#include "../table.h"
#include "../bihash_8_8.h"
#include "../bihash_16_8.h"
#include "java/collect_symbol_files.h"
#include "stringifier.h"
#include <bcc/bcc_syms.h>
#include "../proc.h"
#include "trace_utils.h"

// static const char *k_err_tag = "[kernel stack trace error]";
// static const char *u_err_tag = "[user stack trace error]";
static const char *i_err_tag = "[interpreter stack trace error]";
static const char lost_tag[] = "[stack trace lost]";
static const char *k_sym_prefix = "[k] ";
static const char *lib_sym_prefix = "[l] ";
static const char *u_sym_prefix = "";

/*
 * To track the scenario where stack data is missing in the eBPF
 * 'stack_map_*' table. This typically occurs due to the design of
 * a double-buffered structure, where in one iteration of the
 * perf buffer, some stack data remains unread, and during the
 * current iteration, while processing this leftover data, it is
 * discovered that the corresponding stack data has been cleared
 * from the 'stack_map_*' table by the previous iteration, resulting
 * in the loss of stack data. This situation is rare and difficult
 * to occur.
 */
static __thread u64 stack_table_data_miss;

u64 get_stack_table_data_miss_count(void)
{
	return stack_table_data_miss;
}

int init_stack_str_hash(stack_str_hash_t * h, const char *name)
{
	memset(h, 0, sizeof(*h));
	u32 nbuckets = STRINGIFIER_STACK_STR_HASH_BUCKETS_NUM;
	u64 hash_memory_size = STRINGIFIER_STACK_STR_HASH_MEM_SZ;	// 1G bytes
	h->private =
	    clib_mem_alloc_aligned("hash_ext_data",
				   sizeof(struct stack_str_hash_ext_data),
				   0, NULL);
	if (h->private == NULL)
		return ETR_NOMEM;

	struct stack_str_hash_ext_data *ext = h->private;
	ext->stack_str_kvps = NULL;
	ext->clear_hash = false;

	return stack_str_hash_init(h, (char *)name, nbuckets, hash_memory_size);
}

void release_stack_str_hash(stack_str_hash_t * h)
{
	if (h->private) {
		struct stack_str_hash_ext_data *ext = h->private;
		vec_free(ext->stack_str_kvps);
		clib_mem_free(ext);
	}

	stack_str_hash_free(h);
}

void clean_stack_strs(stack_str_hash_t * h)
{
	u64 elems_count = 0;

	/*
	 * In this iteration, all elements will be cleared, and in the
	 * next iteration, this hash will be reused.
	 */
	stack_str_hash_kv *v;
	struct stack_str_hash_ext_data *ext = h->private;
	vec_foreach(v, ext->stack_str_kvps) {
		if (v->value != 0)
			clib_mem_free((void *)v->value);

		if (stack_str_hash_add_del(h, v, 0 /* delete */ )) {
			ebpf_warning("stack_str_hash_add_del() failed.\n");
			ext->clear_hash = true;
		}

		elems_count++;
	}

	vec_free(ext->stack_str_kvps);

	h->hit_hash_count = 0;
	h->hash_elems_count = 0;

	if (ext->clear_hash) {
		release_stack_str_hash(h);
	}

	ebpf_debug("clean_stack_strs hashmap clear %lu elems.\n", elems_count);
}

static inline char *create_symbol_str(int len, char *src, const char *tag)
{
	char *dst = clib_mem_alloc_aligned("symbol_str", len + 1, 0, NULL);
	if (dst == NULL)
		return NULL;
	snprintf(dst, len + 1, "%s%s", tag, src);
	return dst;
}

static char *kern_symbol_name_fetch(pid_t pid, struct bcc_symbol *sym)
{
	ASSERT(pid >= 0);

	int len = 0;
	char *ptr = NULL;
	len = strlen(sym->name) + strlen(k_sym_prefix);
	ptr = (char *)sym->name;
	ptr = create_symbol_str(len, ptr, k_sym_prefix);

	return ptr;
}

#define RUST_SYM_SUFFIX "::h0123456789abcdef"
#define RUST_SYM_MAX_LEN 512

static bool maybe_rust_symbol(const char *name) {
	// According to https://github.com/rust-lang/rustc-demangle/blob/f053741061bd1686873a467a7d9ef22d2f1fb876/src/lib.rs#L93,
	// rust symbols may contain a ".llvm." suffix, handle this first
	if (strstr(name, ".llvm.") != NULL) {
		return true;
	}

	// check memory related symbols
	if (strstr(name, "__rust_alloc") != NULL || strstr(name, "__rust_dealloc") != NULL || strstr(name, "__rust_realloc") != NULL) {
		return true;
	}

	// rust symbols ends with "::h0123456789abcdef", which is "::h" followed by 16 hex digits
	// for example:
	//     std::sys_common::backtrace::__rust_begin_short_backtrace::h4385d813972dd7eb
	// try rustc_demangle if we see this pattern
	int offset = strlen(name) - strlen(RUST_SYM_SUFFIX);
	return offset > 0 && strncmp(name + offset, "::h", 3) == 0;
}

static char *proc_symbol_name_fetch(pid_t pid, struct bcc_symbol *sym)
{
	ASSERT(pid >= 0);

	int len = 0;
	char *ptr = (char *)sym->demangle_name;

	if (maybe_rust_symbol(sym->demangle_name)) {
		// likely a rust name
		char rust_name[RUST_SYM_MAX_LEN];
		memset(rust_name, 0, sizeof(rust_name));
		if (rustc_demangle(sym->name, rust_name, RUST_SYM_MAX_LEN) > 0) {
			ptr = rust_name;
		}
	}

	len = strlen(ptr) + strlen(u_sym_prefix);
	char *u_prefix = (char *)u_sym_prefix;
	if (sym->module != NULL && strlen(sym->module) > 0) {
		if (strstr(sym->module, ".so")) {
			len += strlen(lib_sym_prefix);
			u_prefix = (char *)lib_sym_prefix;
		}
	}

	ptr = create_symbol_str(len, ptr, (char *)u_prefix);
	bcc_symbol_free_demangle_name(sym);

	return ptr;
}

// Demangle with
// https://docs.oracle.com/javase/specs/jvms/se7/html/jvms-4.html#jvms-4.3
char *rewrite_java_symbol(char *sym)
{
	int len = strlen(sym);
	if (len == 0) {
		return NULL;
	}

	int i = 0, j = 0;
	for (i = 0; i < len && sym[i] == '['; i++);
	int array_dims = i;

	// make room for array ']'s and base type name expension
	int new_len = len + array_dims + 16;
	char *dst = clib_mem_alloc_aligned("symbol_str", new_len, 0, NULL);
	if (dst == NULL) {
		return dst;
	}
	memset(dst, 0, new_len);
	int offset = 0;
	int64_t remaining;

	switch (sym[i]) {
	case 'B':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "byte");
		i++;
		break;
	case 'C':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "char");
		i++;
		break;
	case 'D':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "double");
		i++;
		break;
	case 'F':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "float");
		i++;
		break;
	case 'I':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "int");
		i++;
		break;
	case 'J':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "long");
		i++;
		break;
	case 'S':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "short");
		i++;
		break;
	case 'Z':
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "boolean");
		i++;
		break;
	case 'L':
		// LClassName;::methodName
		for (j = i + 1; j < len; j++) {
			if (sym[j] == ';') {
				break;
			}
		}
		if (j == len) {
			goto failed;
		}
		memcpy(dst + offset, sym + i + 1, j - (i + 1));
		offset += j - (i + 1);
		i = j + 1;
		break;
	default:
		goto failed;
	}

	for (j = 0; j < array_dims; j++) {
		remaining = (int64_t)new_len - offset;
		offset += safe_snprintf(dst + offset, remaining, "[]");
	}

	// rest
	remaining = (int64_t)new_len - offset;
	safe_snprintf(dst + offset, remaining, "%s", sym + i);

	return dst;

failed:
	clib_mem_free(dst);
	return NULL;
}

#define HOTSPOT_INLINE_FRAME_STACK_CAPACITY 8U
#define HOTSPOT_INLINE_FRAME_LIMIT 64U

static size_t hotspot_source_line_digits(uint32_t source_line)
{
	size_t digits = 1;

	while (source_line >= 10) {
		source_line /= 10;
		digits++;
	}
	return digits;
}

/*
 * folded stack 使用分号分隔逻辑栈帧，因此函数名或文件名自身的分号不能原样
 * 写入，否则下游会把一个名字错误拆成两个栈帧。这里仅转义帧内容；真正用于
 * 分隔 inline frame 的分号由 hotspot_format_frames() 单独插入。
 */
static void hotspot_copy_folded_component(char *destination,
					  const uint8_t *source,
					  size_t length)
{
	size_t index;

	for (index = 0; index < length; index++)
		destination[index] = source[index] == ';' ? ':' : source[index];
}

/*
 * 一个 JIT 物理 PC 可以对应多个 Java 逻辑栈帧。Rust 为了贴近 HotSpot scope
 * 解码顺序，按“最内层 -> 最外层”返回；而 DeepFlow folded stack 按调用方向
 * 保存为“最外层 -> 最内层”，所以这里必须反向遍历：
 *
 * void pkg.Outer.outer()[Outer.java:10];
 * void pkg.Middle.middle()[Middle.java:20];
 * void pkg.Inner.inner()[Inner.java:30]
 *
 * 本函数返回的不是单个普通符号名，而是一段可以直接嵌入最终 folded stack 的
 * 子串。上层仍会在该物理 PC 后追加一个分号，从而自然连接下一个物理栈帧。
 * 这样无需改变 bpf_get_stackid() 保存的物理地址数组，也能把一个 PC 展开成
 * 多个火焰图节点。
 *
 * source_line=0 或 source_file 为空表示源码位置不可用，此时只输出函数名，
 * 不能生成容易被误认为真实源码位置的 ":0"。源码位置紧跟函数名，并使用
 * [Source.java:line] 格式。
 */
static char *hotspot_format_frames(hotspot_symbol_frame_t *frames,
				   uint32_t frame_count)
{
	hotspot_symbol_frame_t *frame;
	size_t function_len;
	size_t source_len;
	size_t result_len = 0;
	size_t offset = 0;
	uint32_t index;
	uint32_t valid_frames = 0;
	char *result;

	if (frames == NULL || frame_count == 0 ||
	    frame_count > HOTSPOT_INLINE_FRAME_LIMIT)
		return NULL;

	for (index = frame_count; index > 0; index--) {
		frame = &frames[index - 1];
		frame->function_name[HOTSPOT_SYMBOL_NAME_CAPACITY - 1] = '\0';
		frame->source_file[HOTSPOT_SOURCE_FILE_CAPACITY - 1] = '\0';
		function_len = strlen((char *)frame->function_name);
		if (function_len == 0)
			continue;
		source_len = strlen((char *)frame->source_file);
		if (valid_frames != 0)
			result_len++;
		result_len += function_len;
		if (source_len != 0 && frame->source_line != 0)
			result_len += source_len +
				hotspot_source_line_digits(frame->source_line) + 3;
		valid_frames++;
	}
	if (valid_frames == 0)
		return NULL;

	result = clib_mem_alloc_aligned(
		"hotspot_inline_symbol", result_len + 1, 0, NULL);
	if (result == NULL)
		return NULL;

	valid_frames = 0;
	for (index = frame_count; index > 0; index--) {
		char source_line[16];
		int source_line_len;

		frame = &frames[index - 1];
		function_len = strlen((char *)frame->function_name);
		if (function_len == 0)
			continue;
		source_len = strlen((char *)frame->source_file);
		if (valid_frames != 0)
			result[offset++] = ';';
		hotspot_copy_folded_component(
			result + offset, frame->function_name, function_len);
		offset += function_len;
		if (source_len != 0 && frame->source_line != 0) {
			result[offset++] = '[';
			hotspot_copy_folded_component(
				result + offset, frame->source_file, source_len);
			offset += source_len;
			result[offset++] = ':';
			source_line_len = snprintf(
				source_line, sizeof(source_line), "%u]",
				(unsigned int)frame->source_line);
			if (source_line_len <= 0 ||
			    (size_t)source_line_len >= sizeof(source_line)) {
				clib_mem_free(result);
				return NULL;
			}
			memcpy(result + offset, source_line,
			       (size_t)source_line_len);
			offset += (size_t)source_line_len;
		}
		valid_frames++;
	}
	result[offset] = '\0';
	return result;
}

/*
 * 用目标 JVM 的 CodeCache 解析一个物理 PC。
 *
 * info_p 的 use 引用由上层 stringifier 持有，因此调用期间进程退出清理不能
 * 释放 HotSpot symbolizer。句柄已经由前置 CodeCache 分类取得；这里绝不持有
 * p->lock 或 p->mutex 执行可能较慢的跨进程内存读取。
 *
 * 一个物理 PC 可能对应多层 inline frame。利用 folded stack 的分号分隔格式，
 * 将 Rust 返回的帧反向拼成最外层到最内层的多个逻辑栈帧。
 */
static char *hotspot_symbolize_address(hotspot_pc_symbolizer_t *symbolizer,
				       u64 address)
{
	hotspot_symbol_frame_t stack_frames[HOTSPOT_INLINE_FRAME_STACK_CAPACITY];
	hotspot_symbol_frame_t *frames = stack_frames;
	hotspot_symbolize_status_t status;
	uint32_t frame_count = 0;
	char *result = NULL;
	bool allocated = false;

	if (symbolizer == NULL || address == 0)
		return NULL;

	status = hotspot_symbolize_pc(
		symbolizer, address, frames,
		HOTSPOT_INLINE_FRAME_STACK_CAPACITY, &frame_count);
	if (status == HOTSPOT_SYMBOLIZE_STATUS_BUFFER_TOO_SMALL) {
		if (frame_count == 0 || frame_count > HOTSPOT_INLINE_FRAME_LIMIT)
			return NULL;
		frames = clib_mem_alloc_aligned(
			"hotspot_symbol_frames",
			frame_count * sizeof(*frames), 0, NULL);
		if (frames == NULL)
			return NULL;
		allocated = true;
		status = hotspot_symbolize_pc(
			symbolizer, address, frames, frame_count, &frame_count);
	}
	if (status == HOTSPOT_SYMBOLIZE_STATUS_SUCCESS && frame_count > 0)
		result = hotspot_format_frames(frames, frame_count);
	if (allocated)
		clib_mem_free(frames);
	return result;
}

/* Only recognize BCC's synthetic /.../perf-<decimal-pid>.map module. */
static bool symbol_module_is_perf_map(const char *module)
{
	static const char prefix[] = "perf-";
	static const char suffix[] = ".map";
	const char *basename;
	const char *cursor;
	const char *suffix_start;
	size_t length;

	if (module == NULL)
		return false;
	basename = strrchr(module, '/');
	basename = basename != NULL ? basename + 1 : module;
	length = strlen(basename);
	if (length <= sizeof(prefix) - 1 + sizeof(suffix) - 1 ||
	    strncmp(basename, prefix, sizeof(prefix) - 1) != 0 ||
	    strcmp(basename + length - (sizeof(suffix) - 1), suffix) != 0)
		return false;

	suffix_start = basename + length - (sizeof(suffix) - 1);
	for (cursor = basename + sizeof(prefix) - 1;
	     cursor < suffix_start; cursor++) {
		if (*cursor < '0' || *cursor > '9')
			return false;
	}
	return true;
}

static inline int symcache_resolve(pid_t pid, void *resolver, u64 address,
				   struct bcc_symbol *sym, void *info_p,
				   char **sym_ptr)
{
	ASSERT(pid >= 0);

	int ret = -1;
	if (pid == 0) {
		ret = bcc_symcache_resolve_no_demangle(resolver, address, sym);
		if (ret == 0)
			*sym_ptr = kern_symbol_name_fetch(pid, sym);
	} else {
		struct symbolizer_proc_info *p = info_p;
		if (p) {
			bool mark_unknown = false;
			bool native_only;

			pthread_mutex_lock(&p->mutex);
			/* Validate the resolver while replacement is excluded. */
			if (symbolizer_proc_is_exit(p) || resolver == NULL
			    || resolver != symbolizer_proc_symcache_load(p)) {
				pthread_mutex_unlock(&p->mutex);
				return -1;
			}
			native_only = p->is_java &&
				p->jvm_kind == JAVA_TARGET_JVM_HOTSPOT &&
				java_hotspot_symbolizer_enabled();
			ret = native_only ?
				bcc_native_symcache_resolve(
					resolver, address, sym, true) :
				bcc_symcache_resolve(resolver, address, sym);
			/*
			 * ebpf.profile.on_cpu 的 HotSpot 模式只允许 BCC 返回
			 * ELF/SO/native 符号。native-only cache 正常不会装入
			 * perf-map；这里继续精确拒绝标准 perf-map module，防止旧
			 * cache 或未启用链接包装的异常调用混用两个 Java 符号源。
			 */
			if (ret == 0 && p->is_java &&
			    p->jvm_kind == JAVA_TARGET_JVM_HOTSPOT &&
			    java_hotspot_symbolizer_enabled() &&
			    symbol_module_is_perf_map(sym->module)) {
				/* A successful demangling may own memory even though this
				 * result is rejected. Return immediately as a true miss so
				 * the generic module-placeholder fallback cannot emit the
				 * perf-map path either. */
				bcc_symbol_free_demangle_name(sym);
				pthread_mutex_unlock(&p->mutex);
				return -1;
			}
			if (ret == 0) {
				*sym_ptr = proc_symbol_name_fetch(pid, sym);
				if (p->is_java) {
					// handle java encoded symbols
					char *new_sym =
					    rewrite_java_symbol(*sym_ptr);
					if (new_sym != NULL) {
						clib_mem_free(*sym_ptr);
						*sym_ptr = new_sym;
					}
				}
				pthread_mutex_unlock(&p->mutex);
				return ret;
			}
			if (sym->module != NULL && strlen(sym->module) > 0) {
				/*
				 * Module is known (from /proc/<pid>/maps), but
				 * symbol is not known.
				 * build a string:
				 * [/lib64/xxx.so]
				 */
				char format_str[4096];
				snprintf(format_str, sizeof(format_str),
					 "[%s]", sym->module);
				int len = strlen(format_str);
				*sym_ptr =
				    create_symbol_str(len, format_str, "");
				mark_unknown = p->is_java && !native_only &&
					symbol_module_is_perf_map(sym->module);
			}
			pthread_mutex_unlock(&p->mutex);

			if (mark_unknown) {
				/*
				 * Recheck under the update lock order. This avoids
				 * marking a replacement resolver with an old miss.
				 */
				symbolizer_proc_lock(p);
				pthread_mutex_lock(&p->mutex);
				if (!symbolizer_proc_is_exit(p) && p->is_java
				    && resolver == symbolizer_proc_symcache_load(p))
					p->unknown_syms_found = true;
				pthread_mutex_unlock(&p->mutex);
				symbolizer_proc_unlock(p);
			}
		}
	}

	return ret;
}

static char *resolve_addr(struct bpf_tracer *t, pid_t pid, bool is_start_idx,
			  u64 address, bool is_create, void *info_p)
{
	ASSERT(pid >= 0);

	int len = 0;
	int ret = -1;
	char *ptr = NULL;
	struct symbolizer_proc_info *proc = info_p;
	hotspot_pc_symbolizer_t *hotspot_symbolizer = NULL;
	bool hotspot_code_cache = false;
	/*
	 * true 表示 ptr 已经是 HotSpot formatter 生成的 folded-stack 子串，
	 * 其中分号是有意保留的 inline frame 边界，而不是符号名内容。
	 */
	bool hotspot_folded_frames = false;
	char format_str[32];
	struct bcc_symbol sym;
	void *resolver;

	memset(&sym, 0, sizeof(sym));

	/*
	 * HotSpot 句柄先独立懒创建。范围判断只读取句柄内初始化时保存的
	 * CodeHeap [start, end)，不加锁、不读取目标进程内存。JIT PC 直接
	 * 进入 CodeCache 解析，即使解析失败也不能回退到 BCC/perf-map。
	 */
	if (pid != 0 && proc != NULL) {
		hotspot_symbolizer = get_hotspot_symbolizer(proc, is_create);
		if (hotspot_symbolizer != NULL)
			hotspot_code_cache = hotspot_pc_is_in_code_cache(
				hotspot_symbolizer, address);
	}
	if (hotspot_code_cache) {
		ptr = hotspot_symbolize_address(hotspot_symbolizer, address);
		if (ptr != NULL) {
			ret = 0;
			hotspot_folded_frames = true;
			goto normalize_symbol;
		}
		goto resolver_err;
	}

	/* 只有确认不是 CodeCache 的 PC 才会创建和查询 BCC native cache。 */
	resolver = get_symbol_cache(pid, is_create);
	if (resolver == NULL)
		goto resolver_err;

	ret = symcache_resolve(pid, resolver, address, &sym, info_p, &ptr);

normalize_symbol:
	/*
	 * BCC 返回的普通符号名中，分号只能属于名字内容，需要替换成冒号以免破坏
	 * folded stack。HotSpot formatter 已经转义每一帧内容中的分号，剩余分号
	 * 全部是合法的 inline frame 分隔符，所以 HotSpot 结果必须跳过这一步。
	 */
	if (ret == 0 && ptr && !hotspot_folded_frames) {
		char *p = ptr;
		/*
		 * If the parsed string contains a semicolon (';'), replace
		 * it with ':', as the semicolon is a specific delimiter
		 * we use to separate symbolic strings.
		 * e.g.: "NioEventLoop;::run" -> "NioEventLoop:::run"
		 */
		for (p = ptr; *p != '\0'; p++) {
			if (*p == ';')
				*p = ':';
		}
	}

	if (ptr)
		goto finish;

	/*
	 * If we have reached this point, it means that we have truly obtained
	 * nothing. Perhaps this is a JIT-compiled or interpreted program?
	 * Perhaps the stack trace has been corrupted (no frame pointers)? We
	 * will simply return '[unknown] address' string.
	 * e.g.: '[unknown] 0x0000000000000001'.
	 */
resolver_err:
	if (is_start_idx)
		snprintf(format_str, sizeof(format_str),
			 "[unknown start_thread?]");
	else
		snprintf(format_str, sizeof(format_str), "[unknown] 0x%016lx",
			 address);

	len = strlen(format_str);
	ptr = create_symbol_str(len, format_str, "");

finish:
	return ptr;
}

static char *resolve_custom_symbol_addr(symbol_t *symbols, u32 *symbol_ids, int n_symbols, bool is_start_idx, u64 address)
{
	int len = 0;
	char *ptr = NULL;
	char format_str[CLASS_NAME_LEN + METHOD_NAME_LEN + 3];
	memset(format_str, 0, sizeof(format_str));

	u32 symbol_id = address & 0xFFFFFFFF;
	for (int i = 0; i < n_symbols; i++) {
		if (symbol_ids[i] == symbol_id) {
			if (strlen(symbols[i].class_name) > 0) {
				snprintf(format_str, sizeof(format_str), "%s::%s", symbols[i].class_name, symbols[i].method_name);
			} else {
				snprintf(format_str, sizeof(format_str), "%s", symbols[i].method_name);
			}
			goto finish;
		}
	}

	/*
	 * Maybe expelled from LRU
	 */
	if (is_start_idx) {
		snprintf(format_str, sizeof(format_str),
			 "[unknown start_thread?]");
	} else {
		snprintf(format_str, sizeof(format_str), "[unknown] 0x%08x",
			 symbol_id);
	}

finish:
	len = strlen(format_str);
	ptr = create_symbol_str(len, format_str, "");

	return ptr;
}

static int get_stack_ips(struct bpf_tracer *t,
			 const char *stack_map_name, int stack_id, u64 * ips,
			 u64 ts)
{
	ASSERT(stack_id >= 0);

	if (!bpf_table_get_value(t, stack_map_name, stack_id, (void *)ips)) {
		return ETR_NOTEXIST;
	}

	return ETR_OK;
}

static char *build_stack_trace_string(struct bpf_tracer *t,
				      const char *stack_map_name,
				      pid_t pid,
				      int stack_id,
				      stack_str_hash_t * h,
				      bool new_cache,
				      int *ret_val, void *info_p, u64 ts,
				      bool ignore_libs, bool use_symbol_table)
{
	ASSERT(pid >= 0 && stack_id >= 0);

	/*
	 * Some stack-traces have the address 0xcccccccccccccccc
	 * where one might otherwise expect to find "main" or
	 * "start_thread". Given that this address is not a "real"
	 * address, we filter it out below.
	 */
	u64 sentinel_addr = 0xcccccccccccccccc;
	int i;

	u64 ips[PERF_MAX_STACK_DEPTH];
	memset(ips, 0, sizeof(ips));

	symbol_t symbols[MAX_SYMBOL_NUM];
	memset(symbols, 0, sizeof(symbols));
	u32 symbol_ids[MAX_SYMBOL_NUM];
	memset(symbol_ids, 0, sizeof(symbol_ids));
	int n_symbols = 0;

	if (use_symbol_table) {
		struct ebpf_map *map = ebpf_obj__get_map_by_name(t->obj, MAP_SYMBOL_TABLE_NAME);
		if (map == NULL) {
			ebpf_warning("bpf table %s not found", MAP_SYMBOL_TABLE_NAME);
			return NULL;
		}
		symbol_t key = {};
		while (bpf_get_next_key(map->fd, &key, &symbols[n_symbols]) == 0) {
			int ret = bpf_lookup_elem(map->fd, &key, &symbol_ids[n_symbols]);
			key = symbols[n_symbols];
			if (ret == 0) {
				n_symbols++;
			}
		}
	}

	int ret;
	if ((ret = get_stack_ips(t, stack_map_name, stack_id, ips, ts))) {
		stack_table_data_miss++;
		*ret_val = ret;
		return NULL;
	}

	char *str = NULL;
	ret = VEC_OK;
	uword *symbol_array = NULL;
	vec_validate_init_empty(symbol_array, PERF_MAX_STACK_DEPTH, 0, ret);
	if (ret != VEC_OK)
		return NULL;

	int start_idx = -1, folded_size = 0;
	for (i = PERF_MAX_STACK_DEPTH - 1; i >= 0; i--) {
		if (ips[i] == 0 || ips[i] == sentinel_addr)
			continue;

		if (start_idx == -1)
			start_idx = i;

		if (use_symbol_table) {
			str = resolve_custom_symbol_addr(symbols, symbol_ids, n_symbols, (i == start_idx), ips[i]);
		} else {
			str = resolve_addr(t, pid, (i == start_idx), ips[i], new_cache, info_p);
		}
		if (str) {
			// ignore frames in library for memory profiling
			if (ignore_libs && strlen(str) >= strlen(lib_sym_prefix)
			    && strncmp(str, lib_sym_prefix,
				       strlen(lib_sym_prefix)) == 0) {
				clib_mem_free(str);
				continue;
			}
			symbol_array[i] = pointer_to_uword(str);
			folded_size += strlen(str);
		}
	}

	/* Ensure that there is sufficient memory for the ';' following it. */
	folded_size += PERF_MAX_STACK_DEPTH;

	char *fold_stack_trace_str =
	    clib_mem_alloc_aligned("folded_str", folded_size, 0, NULL);
	if (fold_stack_trace_str == NULL)
		goto failed;

	size_t len = 0;
	int64_t remaining;
	for (i = PERF_MAX_STACK_DEPTH - 1; i >= 0; i--) {
		if (symbol_array[i]) {
			remaining = (int64_t)folded_size - (int64_t)len;
			len += safe_snprintf(fold_stack_trace_str + len,
					     remaining, "%s;",
					     (char *)symbol_array[i]);
			clib_mem_free((void *)symbol_array[i]);
		}
	}

	/* Remove the semicolon at the end of the string. */
	if (len > 0) {
		fold_stack_trace_str[len - 1] = '\0';
	}
	vec_free(symbol_array);
	return fold_stack_trace_str;

failed:
	for (i = PERF_MAX_STACK_DEPTH - 1; i >= 0; i--) {
		if (symbol_array[i])
			clib_mem_free((void *)symbol_array[i]);
	}

	vec_free(symbol_array);

	return NULL;
}

static char *folded_stack_trace_string(struct bpf_tracer *t,
				       int stack_id,
				       pid_t pid,
				       const char *stack_map_name,
				       stack_str_hash_t * h,
				       bool new_cache, void *info_p, u64 ts,
				       bool ignore_libs, bool use_symbol_table)
{
	ASSERT(pid >= 0 && stack_id >= 0);

	/*
	 * Firstly, search the stack-trace hash to see if the
	 * stack trace string has already been stored. 
	 */
	stack_str_hash_kv kv;
	kv.key = (u64) stack_id;
	kv.value = 0;
	if (stack_str_hash_search(h, &kv, &kv) == 0) {
		__sync_fetch_and_add(&h->hit_hash_count, 1);
		return (char *)kv.value;
	}

	char *str = NULL;
	int ret_val = 0;
	str = build_stack_trace_string(t, stack_map_name, pid, stack_id,
				       h, new_cache, &ret_val, info_p, ts,
				       ignore_libs, use_symbol_table);

	if (ret_val == ETR_NOTEXIST)
		return NULL;

	if (str == NULL)
		return NULL;

	kv.key = (u64) stack_id;
	kv.value = pointer_to_uword(str);
	/* memoized stack trace string. Because the stack-ids
	   are not stable across profiler iterations. */
	if (stack_str_hash_add_del(h, &kv, 1 /* is_add */ )) {
		ebpf_warning("stack_str_hash_add_del() failed.\n");
		clib_mem_free((void *)str);
		str = NULL;
	} else {
		/*
		 * The new key-value pair has been successfully added.
		 * At the same time, add it to the additional data fo
		 * quick reference and easy access.
		 */
		int ret = VEC_OK;
		struct stack_str_hash_ext_data *ext = h->private;
		vec_add1(ext->stack_str_kvps, kv, ret);
		if (ret != VEC_OK) {
			ebpf_warning("vec add failed\n");
		}
	}

	return str;
}

static inline char *alloc_stack_trace_str(int len)
{
	void *trace_str;
	trace_str = clib_mem_alloc_aligned("stack_str", len, 0, NULL);
	if (trace_str == NULL) {
		ebpf_warning("stack trace str alloc memory failed.\n");
	}

	return trace_str;
}

char *resolve_and_gen_stack_trace_str(struct bpf_tracer *t,
				      struct stack_trace_key_t *v,
				      const char *stack_map_name,
				      const char *custom_stack_map_name,
				      stack_str_hash_t * h,
				      bool new_cache,
				      char *process_name, void *info_p,
				      bool ignore_libs)
{
	/*
	 * We need to prepare a hashtable (stack_trace_strs) to record the results
	 * of this iteration analysis. The key is the user-stack-ID or kernel-stack-ID,
	 * and the value is the "folded stack trace string". There are two reasons why
	 * we use this hashtable:
	 *
	 * 1. It is common to see reuse of individual stack trace identifiers
	 *    (avoiding repetitive symbolization work).
	 * 2. When the Stringifier reads the shared BPF stack trace address map,
	 *    it uses a destructive read approach (it reads a stack trace from
	 *    the table and then clears it). It means that when a stackID is
	 *    deleted, the list of IPs (function addresses) associated with it
	 *    no longer exists, and must be kept beforehand.
	 */

	/* add separator and '\0' */
	int len = 2;
	char *k_trace_str, *u_trace_str, *trace_str, *uprobe_str, *i_trace_str;
	k_trace_str = u_trace_str = trace_str = uprobe_str = i_trace_str = NULL;

	/* For processes without configuration, the stack string is in the format
	   'process name;thread name'. */
	if (!new_cache) {
		/* add string "[p/t] " */
		len += (TASK_COMM_LEN * 2) + 10;
		trace_str = alloc_stack_trace_str(len);
		if (trace_str == NULL) {
			ebpf_warning("No available memory space.\n");
			return NULL;
		}

		bool is_thread = (v->pid != v->tgid);
		if (process_name) {
			if (is_thread)
				snprintf(trace_str, len, "[p] %s;[t] %s",
					 process_name, v->comm);
			else
				snprintf(trace_str, len, "[p] %s",
					 process_name);
		} else {
			/* The process has already exited. */
			if (is_thread)
				snprintf(trace_str, len, "[t] %s", v->comm);
			else
				snprintf(trace_str, len, "[p] %s", v->comm);
		}

		return trace_str;
	}

	if (v->kernstack >= 0) {
		k_trace_str = folded_stack_trace_string(t, v->kernstack,
							0, stack_map_name,
							h, new_cache, info_p,
							v->timestamp,
							ignore_libs, false);
		if (k_trace_str == NULL)
			return NULL;
		len += strlen(k_trace_str);
	}

	if (v->userstack >= 0) {
		u_trace_str = folded_stack_trace_string(t, v->userstack,
							v->tgid,
							v->flags &
							STACK_TRACE_FLAGS_DWARF
							? custom_stack_map_name
							: stack_map_name, h,
							new_cache, info_p,
							v->timestamp,
							ignore_libs, false);
		if (u_trace_str == NULL)
			return NULL;
		len += strlen(u_trace_str);
	}

	if (v->flags & STACK_TRACE_FLAGS_URETPROBE && v->uprobe_addr != 0) {
		uprobe_str =
		    resolve_addr(t, v->tgid, false, v->uprobe_addr, new_cache,
				 info_p);
		if (uprobe_str == NULL) {
			return NULL;
		}
		len += strlen(uprobe_str) + 1;
	}

	bool has_intpstack = v->intpstack > 0;
	if (has_intpstack) {
		i_trace_str = folded_stack_trace_string(t, v->intpstack, v->tgid, custom_stack_map_name, h, new_cache, info_p, v->timestamp, ignore_libs, true);
		if (i_trace_str != NULL) {
			len += strlen(i_trace_str) + strlen(INCOMPLETE_PYTHON_STACK) + 2;
		} else {
			len += strlen(i_err_tag);
		}
	}

	/* 为没有写入栈帧时的占位符预留空间。 */
	len = clib_max(len, (int)sizeof(lost_tag));
	trace_str = alloc_stack_trace_str(len);
	if (trace_str == NULL) {
		ebpf_warning("No available memory space.\n");
		goto error;
	}

	/* trace_str = i_stack_str_fn() + ";" + u_stack_str_fn() + ";" + k_stack_str_fn(); */
	int offset = 0;
	int64_t remaining;
	if (i_trace_str && u_trace_str) {
		offset += merge_python_stacks(trace_str + offset, len - offset, i_trace_str, u_trace_str);
	} else if (i_trace_str) {
		remaining = (int64_t)len - (int64_t)offset;
		offset += safe_snprintf(trace_str + offset, remaining, "%s",
					i_trace_str);
	} else if (u_trace_str) {
		if (has_intpstack) {
			remaining = (int64_t)len - (int64_t)offset;
			offset += safe_snprintf(trace_str + offset, remaining,
						"%s;%s", i_err_tag,
						u_trace_str);
		} else {
			remaining = (int64_t)len - (int64_t)offset;
			offset += safe_snprintf(trace_str + offset, remaining,
						"%s", u_trace_str);
		}
	}
	if (u_trace_str && uprobe_str) {
		remaining = (int64_t)len - (int64_t)offset;
		offset += safe_snprintf(trace_str + offset, remaining, ";%s",
					uprobe_str);
	}
	if (k_trace_str) {
		remaining = (int64_t)len - (int64_t)offset;
		offset += safe_snprintf(trace_str + offset, remaining, "%s%s",
					offset > 0 ? ";" : "", k_trace_str);
	}

	if (offset == 0)
		memcpy(trace_str, lost_tag, sizeof(lost_tag));

	if (uprobe_str) {
		clib_mem_free(uprobe_str);
	}

	return trace_str;

error:
	if (uprobe_str) {
		clib_mem_free(uprobe_str);
	}

	return NULL;
}
#endif /* AARCH64_MUSL */
