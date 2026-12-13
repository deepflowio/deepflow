/*
 * 本文件实现 copy_from_user_nofault() 内核缺陷的两阶段检查。
 * 第一阶段用上游版本范围快速排除没有引入该回归的内核；第二阶段在危险
 * 范围内读取当前运行内核的实际机器码，兼容企业发行版回移修复但不修改
 * uname 版本号的情况。任何无法可靠判断的结果都由调用方按不安全处理。
 *
 * 检查思路参考 OpenTelemetry eBPF Profiler：
 * https://github.com/open-telemetry/opentelemetry-ebpf-profiler
 * 对应的上游内核修复：
 * https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=d319f344561de23e810515d109c7278919bff7b0
 *
 * 完整判断流程：
 *
 *     读取内核版本
 *             |
 *             |-- 不在上游危险范围：SAFE_BASELINE
 *             |
 *             `-- 位于危险范围
 *                     |
 *                     |-- 从 kallsyms 取得运行时函数地址
 *                     |-- 临时 eBPF 程序读取 128 字节函数机器码
 *                     |-- x86_64 检查 nmi_uaccess_okay() 调用
 *                     `-- ARM64 检查 __access_ok() 内联指令
 *                             |
 *                             |-- 命中修复：SAFE_PATCHED
 *                             |-- 明确未命中：UNSAFE
 *                             `-- 无法可靠判断：UNKNOWN
 */

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "kernel_maccess.h"

/*
 * 按上游内核版本判断是否需要检查 copy_from_user_nofault() 的机器码。
 * 发行版可能已回移补丁，因此返回 true 时还需核对运行内核中的补丁特征。
 *
 * 上游内核版本          返回值   处理方式
 * --------------------  -------  --------------------------------
 * 早于 5.19             false    尚未引入该回归，跳过机器码检查
 * 5.19.x、6.0.x         true     检查机器码
 * 6.1.0 至 6.1.35       true     检查机器码
 * 6.1.36 起（6.1.x）    false    已包含修复，跳过机器码检查
 * 6.2.x                 true     检查机器码
 * 6.3.0 至 6.3.9        true     检查机器码
 * 6.3.10 起（6.3.x）    false    已包含修复，跳过机器码检查
 * 6.4 及以后            false    已包含修复，跳过机器码检查
 */
bool kernel_maccess_version_may_be_affected(int major, int minor, int patch)
{
	/* Linux 5.19 引入回归；5.x 没有发布 5.20，因此覆盖 5.19 及其补丁版。 */
	if (major == 5 && minor >= 19)
		return true;

	if (major != 6)
		return false;

	switch (minor) {
	case 0:
		/* Linux 6.0 整个上游系列都没有稳定版修复。 */
		return true;
	case 1:
		/* 修复从 Linux 6.1.36 开始进入 6.1 stable。 */
		return patch < 36;
	case 2:
		/* Linux 6.2 整个上游系列都没有稳定版修复。 */
		return true;
	case 3:
		/* 修复从 Linux 6.3.10 开始进入 6.3 stable。 */
		return patch < 10;
	default:
		/* 主线修复已经包含在 Linux 6.4 及更高版本中。 */
		return false;
	}
}

bool kernel_maccess_allows_enhanced_unwind(
	const struct kernel_maccess_result *result)
{
	if (result == NULL)
		return false;

	return result->status == KERNEL_MACCESS_SAFE_BASELINE ||
	       result->status == KERNEL_MACCESS_SAFE_PATCHED;
}

/* 诊断按锁复制整份结果；频繁的 PID 注册只读原子状态。 */
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;
static struct kernel_maccess_result runtime_result;
static enum {
	MACCESS_INACTIVE,
	MACCESS_ALLOWED,
	MACCESS_RESTRICTED,
} runtime_policy;

void kernel_maccess_set_runtime_result(const struct kernel_maccess_result *result)
{
	int policy = MACCESS_INACTIVE;

	pthread_mutex_lock(&runtime_lock);
	if (result) {
		runtime_result = *result;
		policy = kernel_maccess_allows_enhanced_unwind(result) ?
			 MACCESS_ALLOWED : MACCESS_RESTRICTED;
	}
	__atomic_store_n(&runtime_policy, policy, __ATOMIC_RELAXED);
	pthread_mutex_unlock(&runtime_lock);
}

bool kernel_maccess_get_runtime_result(struct kernel_maccess_result *result)
{
	if (!result)
		return false;
	pthread_mutex_lock(&runtime_lock);
	bool valid = __atomic_load_n(&runtime_policy, __ATOMIC_RELAXED) != MACCESS_INACTIVE;
	if (valid)
		*result = runtime_result;
	pthread_mutex_unlock(&runtime_lock);
	return valid;
}

bool kernel_maccess_runtime_is_restricted(void)
{
	return __atomic_load_n(&runtime_policy, __ATOMIC_RELAXED) == MACCESS_RESTRICTED;
}

const char *kernel_maccess_status_string(enum kernel_maccess_status status)
{
	switch (status) {
	case KERNEL_MACCESS_SAFE_BASELINE:
		return "safe-baseline";
	case KERNEL_MACCESS_SAFE_PATCHED:
		return "safe-patched";
	case KERNEL_MACCESS_UNSAFE:
		return "unsafe";
	case KERNEL_MACCESS_UNKNOWN:
		return "unknown";
	default:
		return "invalid";
	}
}

const char *kernel_maccess_reason_string(enum kernel_maccess_reason reason)
{
	switch (reason) {
	case KERNEL_MACCESS_REASON_VERSION_NOT_AFFECTED:
		return "version-not-affected";
	case KERNEL_MACCESS_REASON_PATCH_FOUND:
		return "patch-found";
	case KERNEL_MACCESS_REASON_PATCH_NOT_FOUND:
		return "patch-not-found";
	case KERNEL_MACCESS_REASON_VERSION_READ_FAILED:
		return "version-read-failed";
	case KERNEL_MACCESS_REASON_UNSUPPORTED_ARCH:
		return "unsupported-architecture";
	case KERNEL_MACCESS_REASON_SYMBOL_NOT_FOUND:
		return "kernel-symbol-not-found";
	case KERNEL_MACCESS_REASON_CODE_READ_FAILED:
		return "kernel-code-read-failed";
	case KERNEL_MACCESS_REASON_CODE_UNRECOGNIZED:
		return "kernel-code-unrecognized";
	default:
		return "invalid";
	}
}

/*
 * 单元测试只验证纯版本策略和两种架构解析器，不需要链接 DeepFlow 的 BPF
 * 加载器。生产构建才编译下面读取运行内核机器码的实现。
 */
#ifndef DF_KERNEL_MACCESS_TEST

#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <bcc/libbpf.h>

#include "../kernel/include/kernel_maccess.h"
#include "load.h"
#include "log.h"
#include "probe.h"
#include "tracer.h"
#include "utils.h"

#include "kernel_maccess_check_bpf.c"

#define KERNEL_MACCESS_OBJECT_NAME "kernel-maccess-check"
#define KERNEL_MACCESS_TIMEOUT_MS 250
#define KERNEL_MACCESS_RETRY_US 5000

/* 释放临时 tracepoint 的 perf event，并归还 link 描述符。 */
static void kernel_maccess_detach_link(struct ebpf_link **link)
{
	if (link == NULL || *link == NULL)
		return;

	if ((*link)->detach != NULL)
		(*link)->detach(*link);
	free(*link);
	*link = NULL;
}

/*
 * 读取一个运行内核函数开头的固定长度机器码。
 *
 * 先发布请求，再挂载 syscalls/sys_enter_bpf。请求线程查询 Map 时会进入
 * bpf()，探针先写入机器码并清零 tid，同一次查询即可取回结果。
 */
static int kernel_maccess_read_kernel_code(uint64_t address,
					   uint8_t code[KERNEL_MACCESS_CODE_SIZE])
{
	struct kernel_maccess_request request = { 0 };
	struct ebpf_object *object = NULL;
	struct ebpf_map *map;
	struct ebpf_prog *program = NULL;
	struct ebpf_link *link = NULL;
	struct stat pidns;
	uint64_t start_ns;
	long tid;
	__u32 key = 0;
	int program_fd;
	int error = 0;

	if (address == 0 || code == NULL)
		return -EINVAL;

	if (stat("/proc/thread-self/ns/pid", &pidns) != 0)
		return -errno;
	tid = syscall(SYS_gettid);
	if (tid < 0)
		return -errno;

	/* 打开只包含一个 ARRAY Map 和一个 tracepoint 程序的最小 BPF object。 */
	object = create_ebpf_object(kernel_maccess_check_common_ebpf_data,
				    sizeof(kernel_maccess_check_common_ebpf_data),
				    KERNEL_MACCESS_OBJECT_NAME);
	if (object == NULL)
		return -EINVAL;

	/* 临时探针按地址读取机器码，无需 CO-RE 重定位或查询内核类型。 */
	object->skip_vmlinux_btf = true;

	if (ebpf_obj_load(object) != ETR_OK) {
		error = -EIO;
		goto out;
	}

	map = ebpf_obj__get_map_by_name(object,
					KERNEL_MACCESS_REQUEST_MAP_NAME);
	if (map == NULL || map->fd < 0) {
		error = -ENOENT;
		goto out;
	}

	program_fd = bpf_get_program_fd(object, KERNEL_MACCESS_PROGRAM_NAME,
					(void **)&program);
	if (program_fd < 0 || program == NULL) {
		error = -ENOENT;
		goto out;
	}

	request.address = address; /* 当前内核中 copy_from_user_nofault() 的起始地址。 */
	/* 设备号和 inode 号共同标识请求线程所在的 PID 命名空间。 */
	request.pidns_dev = pidns.st_dev;
	request.pidns_ino = pidns.st_ino;
	request.tid = (__u32)tid; /* 发起请求的线程在该命名空间中的线程号。 */
	if (bpf_update_elem(map->fd, &key, &request, BPF_ANY) != 0) {
		error = errno ? -errno : -EIO;
		goto out;
	}

	link = program__attach_tracepoint(program);
	if (link == NULL) {
		error = errno ? -errno : -EIO;
		goto out;
	}

	/*
	 * 挂载后立即查询 Map。某些虚拟机上探针生效稍晚，查询成功但 tid 仍未清零，
	 * 表示请求还在等待处理。此时约每 5 ms 再查一次，超时窗口为 250 ms。
	 * tid 清零就结束重试。处理完成、查询失败或超时后，都在 out 处卸载临时探针。
	 */
	start_ns = gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN);
	for (;;) {
		if (bpf_lookup_elem(map->fd, &key, &request) != 0) {
			error = errno ? -errno : -EIO;
			goto out;
		}
		if (request.tid == 0)
			break;
		if (!start_ns || gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN) - start_ns >=
		    KERNEL_MACCESS_TIMEOUT_MS * NS_IN_MSEC) {
			error = -ETIMEDOUT;
			goto out;
		}
		usleep(KERNEL_MACCESS_RETRY_US);
	}

	if (request.error != 0) {
		error = request.error < 0 ? request.error : -EIO;
		goto out;
	}

	memcpy(code, request.code, sizeof(request.code));

out:
	/* 必须先 detach，再关闭程序 fd 和 Map fd，避免 perf event 引用失效对象。 */
	kernel_maccess_detach_link(&link);
	if (object != NULL)
		release_object(object);
	return error;
}

enum kernel_maccess_status
kernel_maccess_check(struct kernel_maccess_result *result)
{
	uint8_t code[KERNEL_MACCESS_CODE_SIZE];
	uint64_t function_address;
	bool patched = false;
	int major;
	int minor;
	int patch;
	int revision_number;
	int error;

	if (result == NULL)
		return KERNEL_MACCESS_UNKNOWN;

	/* 默认 fail closed，只有后续明确证明安全时才改变状态。 */
	memset(result, 0, sizeof(*result));
	result->status = KERNEL_MACCESS_UNKNOWN;
	result->reason = KERNEL_MACCESS_REASON_VERSION_READ_FAILED;

	if (fetch_kernel_version(&major, &minor, &patch,
				 &revision_number) != ETR_OK)
		return result->status;

	result->affected_version =
	    kernel_maccess_version_may_be_affected(major, minor, patch);
	if (!result->affected_version) {
		result->status = KERNEL_MACCESS_SAFE_BASELINE;
		result->reason = KERNEL_MACCESS_REASON_VERSION_NOT_AFFECTED;
		return result->status;
	}

#if !defined(__x86_64__) && !defined(__aarch64__)
	result->reason = KERNEL_MACCESS_REASON_UNSUPPORTED_ARCH;
	return result->status;
#endif

	/* kallsyms 返回的是已经考虑 KASLR 的运行时地址。 */
	function_address = kallsyms_lookup_name("copy_from_user_nofault");
	if (function_address == 0) {
		result->reason = KERNEL_MACCESS_REASON_SYMBOL_NOT_FOUND;
		return result->status;
	}

#if defined(__x86_64__)
	/* 核对 E8 调用需要 nmi_uaccess_okay() 的实际地址；缺少符号时无需挂临时探针。 */
	uint64_t guard_address = kallsyms_lookup_name("nmi_uaccess_okay");
	if (guard_address == 0) {
		result->reason = KERNEL_MACCESS_REASON_SYMBOL_NOT_FOUND;
		return result->status;
	}
#endif

	error = kernel_maccess_read_kernel_code(function_address, code);
	if (error != 0) {
		result->reason = KERNEL_MACCESS_REASON_CODE_READ_FAILED;
		return result->status;
	}

#if defined(__x86_64__)
	error = kernel_maccess_x86_64_code_is_patched(
	    code, sizeof(code), function_address, guard_address, &patched);
#elif defined(__aarch64__)
	error = kernel_maccess_arm64_code_is_patched(code, sizeof(code),
						    &patched);
#endif

	if (error != 0) {
		result->reason = KERNEL_MACCESS_REASON_CODE_UNRECOGNIZED;
		return result->status;
	}

	result->machine_code_checked = true;
	if (patched) {
		result->status = KERNEL_MACCESS_SAFE_PATCHED;
		result->reason = KERNEL_MACCESS_REASON_PATCH_FOUND;
	} else {
		result->status = KERNEL_MACCESS_UNSAFE;
		result->reason = KERNEL_MACCESS_REASON_PATCH_NOT_FOUND;
	}

	return result->status;
}

#endif /* DF_KERNEL_MACCESS_TEST */
