/*
 * 本文件实现一次性的内核 maccess 安全检查 eBPF 程序。
 * 程序在请求线程调用 bpf() 查询 Map 时读取 copy_from_user_nofault() 的机器码，
 * 不读取任何用户态地址，也不进入本功能要规避的 copy_from_user_nofault()
 * 调用链。用户态读取结果后会立即卸载本程序和它使用的 Map。
 */

#include "include/bpf_base.h"
#include "include/kernel_maccess.h"

/* 整个检查只有一个请求，ARRAY Map 可以避免动态分配和删除。 */
MAP_ARRAY(kernel_maccess_request, __u32, struct kernel_maccess_request, 1, 0)

/* Linux 5.7 起提供此 helper；本探针仅在 5.19 起的风险版本上加载。 */
static long (*const bpf_get_ns_current_pid_tgid)(__u64 dev, __u64 ino,
		struct bpf_pidns_info *info, __u32 size) = (void *)BPF_FUNC_get_ns_current_pid_tgid;

SEC("tracepoint/syscalls/sys_enter_bpf")
int kernel_maccess_read_kernel_code(void *ctx)
{
	__u32 key = 0;
	struct bpf_pidns_info current;
	struct kernel_maccess_request *request;

	/* ARRAY Map 的第零项始终存在；仍保留空指针检查满足 verifier 要求。 */
	request = kernel_maccess_request__lookup(&key);
	if (request == NULL || request->tid == 0)
		return 0;

	/* 与用户态 gettid() 使用同一命名空间，只有发起请求的线程才能完成读取。 */
	if (bpf_get_ns_current_pid_tgid(request->pidns_dev, request->pidns_ino,
					&current, sizeof(current)) ||
	    current.pid != request->tid)
		return 0;

	/*
	 * 从 copy_from_user_nofault() 的入口地址读取前 128 字节机器码，
	 * 保存到 request->code，供用户态按 CPU 架构识别补丁指令。
	 */
	request->error = bpf_probe_read_kernel(request->code,
					       sizeof(request->code),
					       (const void *)request->address);

	request->tid = 0;
	return 0;
}
