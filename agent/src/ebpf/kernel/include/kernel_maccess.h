/*
 * 本文件定义内核 maccess 安全检查程序与用户态检查器之间共享的数据格式。
 * 用户态填写目标内核函数地址和请求线程身份，临时 eBPF 程序读取函数机器码
 * 并把结果写回同一个 ARRAY Map，随后用户态按 CPU 架构判断补丁状态。
 */

#ifndef DF_KERNEL_MACCESS_H
#define DF_KERNEL_MACCESS_H

#include <linux/types.h>

/*
 * OTel 使用函数开头 128 字节识别修复特征。这个长度能够覆盖已知 x86_64
 * 的 nmi_uaccess_okay() 调用和 ARM64 的 __access_ok() 内联指令序列。
 */
#define KERNEL_MACCESS_CODE_SIZE 128

/* 临时检查 Map 的固定名称，用户态通过该名称取得 Map fd。 */
#define KERNEL_MACCESS_REQUEST_MAP_NAME "__kernel_maccess_request"

/* 临时 tracepoint 程序的 ELF 函数名，用户态通过该名称取得程序 fd。 */
#define KERNEL_MACCESS_PROGRAM_NAME "kernel_maccess_read_kernel_code"

struct kernel_maccess_request {
	/* copy_from_user_nofault() 在当前运行内核中的实际地址。 */
	__u64 address;

	/* 请求线程所在 PID 命名空间的设备号和 inode，用于匹配同一命名空间的 TID。 */
	__u64 pidns_dev;
	__u64 pidns_ino;

	/* 发起 Map 查询的线程号。eBPF 写完结果后清零，表示请求已处理。 */
	__u32 tid;

	/* bpf_probe_read_kernel() 的返回值，零表示机器码读取成功。 */
	__s32 error;

	/* copy_from_user_nofault() 开头的机器码。 */
	__u8 code[KERNEL_MACCESS_CODE_SIZE];
};

#endif /* DF_KERNEL_MACCESS_H */
