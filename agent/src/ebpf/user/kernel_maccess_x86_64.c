/*
 * 本文件识别 x86_64 copy_from_user_nofault() 的修复特征。
 * Linux 修复会调用 nmi_uaccess_okay()；x86 的近调用使用 E8 加 32 位有符号
 * 相对偏移，因此可以用运行内核中的两个符号地址精确验证调用目标。
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kernel_maccess.h"

/* x86 近调用由一个 E8 操作码和四字节相对偏移组成。 */
#define X86_RELATIVE_CALL_OPCODE 0xe8
#define X86_RELATIVE_CALL_SIZE 5U

/*
 * 根据下一条指令地址和有符号相对偏移计算调用目标。
 * 显式检查加减法边界，避免畸形机器码让用户态检查器产生整数溢出。
 */
static bool x86_relative_call_target(uint64_t next_instruction,
				     int32_t relative_offset,
				     uint64_t *target)
{
	uint64_t distance;

	if (target == NULL)
		return false;

	if (relative_offset >= 0) {
		distance = (uint32_t)relative_offset;
		if (next_instruction > UINT64_MAX - distance)
			return false;
		*target = next_instruction + distance;
		return true;
	}

	/* 先提升到 64 位再取负，能够正确处理 INT32_MIN。 */
	distance = (uint64_t)(-(int64_t)relative_offset);
	if (next_instruction < distance)
		return false;
	*target = next_instruction - distance;
	return true;
}

int kernel_maccess_x86_64_code_is_patched(const uint8_t *code,
					  size_t code_size,
					  uint64_t function_address,
					  uint64_t guard_address,
					  bool *patched)
{
	size_t offset;

	if (code == NULL || patched == NULL || function_address == 0 ||
	    guard_address == 0 || code_size < X86_RELATIVE_CALL_SIZE)
		return -EINVAL;

	*patched = false;

	/*
	 * Linux 主线修复后，mm/maccess.c 中的 copy_from_user_nofault() 在复制前检查：
	 *
	 *     long ret = -EFAULT;
	 *
	 *     if (!__access_ok(src, size))
	 *         return ret;
	 *
	 *     if (!nmi_uaccess_okay())
	 *         return ret;
	 *
	 * https://github.com/torvalds/linux/commit/d319f344561de23e810515d109c7278919bff7b0
	 *
	 * x86_64 判定依据是上面第二个检查对 nmi_uaccess_okay() 的调用。
	 * 和 OTel 一样，先找相对调用指令的操作码 0xE8，再根据偏移量算出调用目标。
	 * 只有目标地址等于 nmi_uaccess_okay() 的实际地址，才算匹配。
	 */
	for (offset = 0; offset + X86_RELATIVE_CALL_SIZE <= code_size;
	     offset++) {
		int32_t relative_offset;
		uint64_t next_instruction;
		uint64_t target;

		if (code[offset] != X86_RELATIVE_CALL_OPCODE)
			continue;

		/* memcpy 避免从未对齐地址直接读取 int32_t。 */
		memcpy(&relative_offset, code + offset + 1,
		       sizeof(relative_offset));

		if (function_address > UINT64_MAX - offset -
		    X86_RELATIVE_CALL_SIZE)
			continue;
		next_instruction = function_address + offset +
		    X86_RELATIVE_CALL_SIZE;

		if (!x86_relative_call_target(next_instruction,
					      relative_offset, &target))
			continue;

		if (target == guard_address) {
			*patched = true;
			return 0;
		}
	}

	/* 没有目标调用就是已知未修复形态，不属于解析器自身错误。 */
	return 0;
}
