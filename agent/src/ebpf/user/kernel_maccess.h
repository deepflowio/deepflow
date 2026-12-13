/*
 * 本文件提供 copy_from_user_nofault() 内核缺陷的专用检查接口。
 * 检查结果用于决定 Continuous Profiler 是否可以加载增强解栈字节码；
 * 它不直接修改 Profiler 配置，也不负责选择具体字节码。
 */

#ifndef DF_USER_KERNEL_MACCESS_H
#define DF_USER_KERNEL_MACCESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KERNEL_MACCESS_FIX_URL \
	"https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/" \
	"?id=d319f344561de23e810515d109c7278919bff7b0"

/*
 * 四种状态不能压缩成一个 bool：明确危险和无法确认都必须降级为 common，
 * 但日志、状态查询和后续排障需要准确区分二者。
 */
enum kernel_maccess_status {
	/* 内核版本不在上游引入该回归的范围内。 */
	KERNEL_MACCESS_SAFE_BASELINE = 0,

	/* 版本处于危险范围，但实际机器码已经包含等价修复。 */
	KERNEL_MACCESS_SAFE_PATCHED,

	/* 已读取实际机器码，并确认没有发现修复特征。 */
	KERNEL_MACCESS_UNSAFE,

	/* 因版本、符号、权限或机器码格式等原因无法可靠判断。 */
	KERNEL_MACCESS_UNKNOWN,
};

/* 为状态补充具体原因，避免只输出一条无法排障的“检查失败”。 */
enum kernel_maccess_reason {
	KERNEL_MACCESS_REASON_VERSION_NOT_AFFECTED = 0,
	KERNEL_MACCESS_REASON_PATCH_FOUND,
	KERNEL_MACCESS_REASON_PATCH_NOT_FOUND,
	KERNEL_MACCESS_REASON_VERSION_READ_FAILED,
	KERNEL_MACCESS_REASON_UNSUPPORTED_ARCH,
	KERNEL_MACCESS_REASON_SYMBOL_NOT_FOUND,
	KERNEL_MACCESS_REASON_CODE_READ_FAILED,
	KERNEL_MACCESS_REASON_CODE_UNRECOGNIZED,
};

struct kernel_maccess_result {
	/* 检查的最终安全状态。 */
	enum kernel_maccess_status status;

	/* 产生最终状态的直接原因。 */
	enum kernel_maccess_reason reason;

	/* true 表示版本初筛命中了上游危险范围。 */
	bool affected_version;

	/* true 表示架构解析器已成功判定机器码中是否包含补丁特征。 */
	bool machine_code_checked;
};

/* 执行完整的版本初筛和必要的实际机器码检查。 */
enum kernel_maccess_status
kernel_maccess_check(struct kernel_maccess_result *result);

/* 只有明确安全的两种状态才能使用增强用户栈解栈。 */
bool kernel_maccess_allows_enhanced_unwind(
	const struct kernel_maccess_result *result);

/* Profiler 启动成功后发布本次结果，释放时传 NULL 撤销。 */
void kernel_maccess_set_runtime_result(const struct kernel_maccess_result *result);
bool kernel_maccess_get_runtime_result(struct kernel_maccess_result *result);
/* PID 注册只读安全降级标志，无需获取诊断快照的锁。 */
bool kernel_maccess_runtime_is_restricted(void);

/* 返回适合写入日志和诊断状态的稳定状态字符串。 */
const char *kernel_maccess_status_string(enum kernel_maccess_status status);

/* 返回适合写入日志和诊断状态的稳定原因字符串。 */
const char *kernel_maccess_reason_string(enum kernel_maccess_reason reason);

/*
 * 根据上游版本历史执行第一阶段初筛。该纯函数公开给单元测试使用，企业
 * 发行版命中危险范围后仍需继续检查机器码，不能直接判为未修复。
 */
bool kernel_maccess_version_may_be_affected(int major, int minor, int patch);

/* x86_64 解析器：检查相对 call 是否指向 nmi_uaccess_okay()。 */
int kernel_maccess_x86_64_code_is_patched(const uint8_t *code,
					  size_t code_size,
					  uint64_t function_address,
					  uint64_t guard_address,
					  bool *patched);

/* ARM64 解析器：检查 __access_ok() 内联后的指令序列。 */
int kernel_maccess_arm64_code_is_patched(const uint8_t *code,
					 size_t code_size,
					 bool *patched);

#endif /* DF_USER_KERNEL_MACCESS_H */
