/*
 * 本文件识别 ARM64 copy_from_user_nofault() 的修复特征。
 * ARM64 的 nmi_uaccess_okay() 恒为 true，编译器会把调用优化掉，因此不能
 * 照搬 x86 的符号调用检查。这里参考 OTel，识别 __access_ok() 内联产生的
 * MOV -> CMP -> B.HI -> SUB 指令序列。
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kernel_maccess.h"

/* ARM64 每条指令固定占用四字节。 */
#define ARM64_INSTRUCTION_SIZE 4U

/* 寄存器编号 31 在 ADD 立即数指令中表示 SP，在 MOVZ 中表示零寄存器。 */
#define ARM64_REGISTER_MASK 0x1fU
#define ARM64_SP 31U
#define ARM64_ZR 31U

/* 已经识别到的 __access_ok() 指令阶段。 */
enum arm64_maccess_step {
	ARM64_MACCESS_STEP_NONE = 0,
	ARM64_MACCESS_STEP_MOV,
	ARM64_MACCESS_STEP_CMP,
	ARM64_MACCESS_STEP_BRANCH,
};

/* 从小端机器码缓冲区读取一条可能未对齐的 ARM64 指令。 */
static uint32_t arm64_read_instruction(const uint8_t *code)
{
	uint32_t instruction;

	memcpy(&instruction, code, sizeof(instruction));
	return instruction;
}

/* 受检查的 ARM64 内核用 1UL << VA_BITS 定义 TASK_SIZE_MAX。 */
static bool arm64_is_task_size_movz(uint32_t instruction)
{
	uint64_t imm16, limit;
	unsigned int shift;

	if ((instruction & 0xff800000U) != 0xd2800000U ||
	    (instruction & ARM64_REGISTER_MASK) == ARM64_ZR)
		return false;

	imm16 = (instruction >> 5) & 0xffffU;
	shift = ((instruction >> 21) & 3U) * 16U;
	limit = imm16 << shift;

	/* Linux 5.19 到 6.3 的 arch/arm64/Kconfig 支持以下六种 VA_BITS。 */
	return limit == (1ULL << 36) || limit == (1ULL << 39) ||
	       limit == (1ULL << 42) || limit == (1ULL << 47) ||
	       limit == (1ULL << 48) || limit == (1ULL << 52);
}

/* MOV Wd, Wm 和 MOV Xd, Xm 是无移位 ORR 的别名；涉及栈指针时用 ADD #0。 */
static bool arm64_is_register_move(uint32_t instruction)
{
	if ((instruction & 0x7fe0ffe0U) == 0x2a0003e0U)
		return true;

	return (instruction & 0x7ffffc00U) == 0x11000000U &&
	       ((instruction & ARM64_REGISTER_MASK) == ARM64_SP ||
		((instruction >> 5) & ARM64_REGISTER_MASK) == ARM64_SP);
}

/*
 * 编译器可能在 TASK_SIZE 的 MOV 与 CMP 之间插入
 * MOV Xn, #-EFAULT。它实际是 MOVN Xn, #13。
 */
static bool arm64_is_movn_efault(uint32_t instruction)
{
	uint32_t immediate;
	uint32_t halfword;

	if ((instruction & 0xff800000U) != 0x92800000U)
		return false;

	immediate = (instruction >> 5) & 0xffffU;
	halfword = (instruction >> 21) & 0x3U;
	return immediate == 13U && halfword == 0U;
}

/* CMP Xn, Xm 是 SUBS XZR, Xn, Xm 的汇编别名。 */
static bool arm64_is_cmp_register_64(uint32_t instruction)
{
	return (instruction & 0xff20001fU) == 0xeb00001fU;
}

/* B.HI 使用条件码 8；立即跳转距离不影响本检查。 */
static bool arm64_is_branch_hi(uint32_t instruction)
{
	return (instruction & 0xff000010U) == 0x54000000U &&
	       (instruction & 0xfU) == 8U;
}

/* SUB Xd, Xn, Xm 的源寄存器 Xn 必须是之前装入 TASK_SIZE 的寄存器。 */
static bool arm64_is_sub_register_64(uint32_t instruction)
{
	return (instruction & 0xff200000U) == 0xcb000000U;
}

/* 旧 access_ok() 可用 TBZ 或 TBNZ 检查线程标志，两条指令仅在位 24 上不同。 */
static bool arm64_is_tbz_or_tbnz(uint32_t instruction)
{
	return (instruction & 0x7e000000U) == 0x36000000U;
}

int kernel_maccess_arm64_code_is_patched(const uint8_t *code,
					 size_t code_size,
					 bool *patched)
{
	enum arm64_maccess_step step = ARM64_MACCESS_STEP_NONE;
	uint32_t tracked_register = 0;
	size_t offset;

	if (code == NULL || patched == NULL ||
	    code_size < ARM64_INSTRUCTION_SIZE ||
	    code_size % ARM64_INSTRUCTION_SIZE != 0)
		return -EINVAL;

	*patched = false;

	for (offset = 0; offset < code_size;
	     offset += ARM64_INSTRUCTION_SIZE) {
		uint32_t instruction = arm64_read_instruction(code + offset);
		uint32_t first_source;
		uint32_t second_source;

		if (arm64_is_task_size_movz(instruction)) {
			/* 每条装入地址上限的 MOVZ 都能成为新序列的起点。 */
			tracked_register = instruction & ARM64_REGISTER_MASK;
			step = ARM64_MACCESS_STEP_MOV;
			continue;
		}

		/*
		 * 编译器可能穿插寄存器复制或提前准备 -EFAULT。保留匹配进度，
		 * 但若写入保存 TASK_SIZE 的 Xn 或其低 32 位 Wn，原值已不再可靠。
		 */
		if (arm64_is_register_move(instruction) ||
		    arm64_is_movn_efault(instruction)) {
			if ((instruction & ARM64_REGISTER_MASK) == tracked_register)
				step = ARM64_MACCESS_STEP_NONE;
			continue;
		}

		if (arm64_is_cmp_register_64(instruction) &&
		    step == ARM64_MACCESS_STEP_MOV) {
			first_source = (instruction >> 5) & ARM64_REGISTER_MASK;
			second_source = (instruction >> 16) & ARM64_REGISTER_MASK;
			if (first_source == tracked_register ||
			    second_source == tracked_register) {
				step = ARM64_MACCESS_STEP_CMP;
				continue;
			}
		}

		if (arm64_is_branch_hi(instruction) &&
		    step == ARM64_MACCESS_STEP_CMP) {
			step = ARM64_MACCESS_STEP_BRANCH;
			continue;
		}

		if (arm64_is_sub_register_64(instruction) &&
		    step == ARM64_MACCESS_STEP_BRANCH) {
			first_source = (instruction >> 5) & ARM64_REGISTER_MASK;
			if (first_source == tracked_register) {
				*patched = true;
				return 0;
			}
		}

		if (arm64_is_tbz_or_tbnz(instruction))
			return 0;

		/* 任意不符合预期的指令都会终止当前候选序列。 */
		step = ARM64_MACCESS_STEP_NONE;
	}

	return 0;
}
