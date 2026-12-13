/*
 * 本文件验证内核 maccess 安全检查的纯用户态逻辑。
 * 测试不加载 eBPF，不依赖当前宿主机内核版本，固定覆盖上游版本边界以及
 * x86_64、ARM64 的已修复和未修复机器码特征。
 */

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../user/kernel_maccess.h"

static void test_version_filter(void)
{
	/* 最低支持基线和回归引入前的版本不应启动临时机器码检查。 */
	assert(!kernel_maccess_version_may_be_affected(4, 12, 0));
	assert(!kernel_maccess_version_may_be_affected(5, 18, 19));

	/* 上游未修复的完整系列和两个 stable 边界。 */
	assert(kernel_maccess_version_may_be_affected(5, 19, 0));
	assert(kernel_maccess_version_may_be_affected(6, 0, 19));
	assert(kernel_maccess_version_may_be_affected(6, 1, 35));
	assert(!kernel_maccess_version_may_be_affected(6, 1, 36));
	assert(kernel_maccess_version_may_be_affected(6, 2, 16));
	assert(kernel_maccess_version_may_be_affected(6, 3, 9));
	assert(!kernel_maccess_version_may_be_affected(6, 3, 10));
	assert(!kernel_maccess_version_may_be_affected(6, 4, 0));
	assert(!kernel_maccess_version_may_be_affected(7, 0, 0));
}

static void test_enhanced_unwind_policy(void)
{
	struct kernel_maccess_result result = { 0 };

	result.status = KERNEL_MACCESS_SAFE_BASELINE;
	assert(kernel_maccess_allows_enhanced_unwind(&result));

	result.status = KERNEL_MACCESS_SAFE_PATCHED;
	assert(kernel_maccess_allows_enhanced_unwind(&result));

	result.status = KERNEL_MACCESS_UNSAFE;
	assert(!kernel_maccess_allows_enhanced_unwind(&result));

	result.status = KERNEL_MACCESS_UNKNOWN;
	assert(!kernel_maccess_allows_enhanced_unwind(&result));
	assert(!kernel_maccess_allows_enhanced_unwind(NULL));
}

static void test_runtime_policy(void)
{
	struct kernel_maccess_result saved;
	struct kernel_maccess_result result = {
		.status = KERNEL_MACCESS_UNSAFE,
		.reason = KERNEL_MACCESS_REASON_PATCH_NOT_FOUND,
		.affected_version = true,
		.machine_code_checked = true,
	};

	assert(!kernel_maccess_get_runtime_result(&saved));
	assert(!kernel_maccess_runtime_is_restricted());
	kernel_maccess_set_runtime_result(&result);
	assert(kernel_maccess_runtime_is_restricted());
	assert(kernel_maccess_get_runtime_result(&saved));
	assert(saved.status == result.status && saved.reason == result.reason);
	assert(saved.affected_version && saved.machine_code_checked);

	result.status = KERNEL_MACCESS_UNKNOWN;
	result.reason = KERNEL_MACCESS_REASON_CODE_READ_FAILED;
	result.machine_code_checked = false;
	kernel_maccess_set_runtime_result(&result);
	assert(kernel_maccess_runtime_is_restricted());
	assert(kernel_maccess_get_runtime_result(&saved));
	assert(saved.reason == KERNEL_MACCESS_REASON_CODE_READ_FAILED);
	assert(!saved.machine_code_checked);

	kernel_maccess_set_runtime_result(NULL);
	assert(!kernel_maccess_get_runtime_result(&saved));
	assert(!kernel_maccess_runtime_is_restricted());
	result.status = KERNEL_MACCESS_SAFE_PATCHED;
	result.reason = KERNEL_MACCESS_REASON_PATCH_FOUND;
	result.machine_code_checked = true;
	kernel_maccess_set_runtime_result(&result);
	assert(!kernel_maccess_runtime_is_restricted());
	assert(kernel_maccess_get_runtime_result(&saved));
	assert(saved.status == KERNEL_MACCESS_SAFE_PATCHED);
	kernel_maccess_set_runtime_result(NULL);
}

static void test_x86_64_parser(void)
{
	/* 在 offset=3 放置一个从 0x1008 向前调用到 0x2000 的 E8。 */
	uint8_t forward_call[16] = { 0x90, 0x90, 0x90, 0xe8 };
	/* 真实内核中保护函数通常位于低地址，因此还要覆盖向后调用。 */
	uint8_t backward_call[16] = { 0x90, 0x90, 0x90, 0xe8 };
	uint8_t unpatched_code[16] = { 0x90, 0x90, 0x90 };
	const uint64_t forward_function_address = 0x1000;
	const uint64_t backward_function_address = 0x3000;
	const uint64_t guard_address = 0x2000;
	const int32_t forward_offset = 0xff8;
	const int32_t backward_offset = -0x1008;
	bool patched = false;

	memcpy(forward_call + 4, &forward_offset, sizeof(forward_offset));
	assert(kernel_maccess_x86_64_code_is_patched(
		   forward_call, sizeof(forward_call), forward_function_address,
		   guard_address, &patched) == 0);
	assert(patched);

	memcpy(backward_call + 4, &backward_offset, sizeof(backward_offset));
	patched = false;
	assert(kernel_maccess_x86_64_code_is_patched(
		   backward_call, sizeof(backward_call),
		   backward_function_address, guard_address, &patched) == 0);
	assert(patched);

	patched = true;
	assert(kernel_maccess_x86_64_code_is_patched(
		   unpatched_code, sizeof(unpatched_code),
		   forward_function_address,
		   guard_address, &patched) == 0);
	assert(!patched);

	assert(kernel_maccess_x86_64_code_is_patched(
		   NULL, 0, forward_function_address, guard_address,
		   &patched) == -EINVAL);
}

static void test_arm64_parser(void)
{
	/* GCC 生成的 __access_ok() 核心序列：MOV、CMP、B.HI、SUB。 */
	const uint8_t patched_gcc[] = {
		0x21, 0x00, 0xe0, 0xd2, /* mov x1, #0x1000000000000 */
		0x5f, 0x00, 0x01, 0xeb, /* cmp x2, x1 */
		0xa8, 0x00, 0x00, 0x54, /* b.hi */
		0x21, 0x00, 0x02, 0xcb, /* sub x1, x1, x2 */
	};
	/* LLVM 可能在 MOV 和 CMP 中间准备 -EFAULT，解析器必须保留候选状态。 */
	const uint8_t patched_llvm[] = {
		0x29, 0x00, 0xe0, 0xd2, /* mov x9, #0x1000000000000 */
		0xa8, 0x01, 0x80, 0x92, /* mov x8, #-14 */
		0x5f, 0x00, 0x09, 0xeb, /* cmp x2, x9 */
		0xe8, 0x02, 0x00, 0x54, /* b.hi */
		0x29, 0x01, 0x02, 0xcb, /* sub x9, x9, x2 */
	};
	/* 未修复 access_ok() 的已知形态会检查线程标志并出现 TBNZ。 */
	const uint8_t unpatched[] = {
		0x03, 0x41, 0x38, 0xd5,
		0x44, 0x05, 0xa8, 0x37, /* tbnz w4, #21, ... */
		0x60, 0x00, 0x40, 0xf9,
	};
	/*
	 * Talos v1.4.6 (6.1.35-talos) 的 copy_from_user_nofault() 前 128 字节。
	 * 旧实现先在 0x30 处用 TBZ 检查线程标志，0x3c 起也有完整的地址范围检查。
	 */
	static const uint8_t unpatched_talos[] = {
		0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5,
		0x3f, 0x23, 0x03, 0xd5, 0xfd, 0x7b, 0xbd, 0xa9,
		0xfd, 0x03, 0x00, 0x91, 0xf3, 0x53, 0x01, 0xa9,
		0xf3, 0x03, 0x01, 0xaa, 0xf4, 0x03, 0x02, 0xaa,
		0xf5, 0x13, 0x00, 0xf9, 0xf5, 0x03, 0x00, 0xaa,
		0x01, 0x41, 0x38, 0xd5, 0x22, 0x34, 0x40, 0xb9,
		0x62, 0x09, 0xa8, 0x36, 0x60, 0xde, 0x40, 0x93,
		0x60, 0x02, 0x00, 0x8a, 0x21, 0x00, 0xe0, 0xd2,
		0x9f, 0x02, 0x01, 0xeb, 0x88, 0x00, 0x00, 0x54,
		0x21, 0x00, 0x14, 0xcb, 0x3f, 0x00, 0x00, 0xeb,
		0xe2, 0x00, 0x00, 0x54, 0xf3, 0x53, 0x41, 0xa9,
		0xa0, 0x01, 0x80, 0x92, 0xf5, 0x13, 0x40, 0xf9,
		0xfd, 0x7b, 0xc3, 0xa8, 0xbf, 0x23, 0x03, 0xd5,
		0xc0, 0x03, 0x5f, 0xd6, 0x01, 0x41, 0x38, 0xd5,
		0x20, 0x58, 0x4b, 0xb9, 0x00, 0x04, 0x00, 0x11,
		0x20, 0x58, 0x0b, 0xb9, 0x02, 0x00, 0x80, 0x52,
	};
	bool patched = false;

	assert(kernel_maccess_arm64_code_is_patched(
		   patched_gcc, sizeof(patched_gcc), &patched) == 0);
	assert(patched);

	patched = false;
	assert(kernel_maccess_arm64_code_is_patched(
		   patched_llvm, sizeof(patched_llvm), &patched) == 0);
	assert(patched);

	patched = true;
	assert(kernel_maccess_arm64_code_is_patched(
		   unpatched, sizeof(unpatched), &patched) == 0);
	assert(!patched);

	patched = true;
	assert(kernel_maccess_arm64_code_is_patched(
		   unpatched_talos, sizeof(unpatched_talos), &patched) == 0);
	assert(!patched);

	assert(kernel_maccess_arm64_code_is_patched(
		   patched_gcc, 3, &patched) == -EINVAL);
}

static void test_arm64_register_copy(void)
{
	uint8_t code[] = {
		0x21, 0x00, 0xe0, 0xd2, /* mov x1, #0x1000000000000 */
		0x00, 0x00, 0x00, 0x00, /* 按下表替换为 MOV 指令 */
		0x5f, 0x00, 0x01, 0xeb, /* cmp x2, x1 */
		0xa8, 0x00, 0x00, 0x54, /* b.hi */
		0x21, 0x00, 0x02, 0xcb, /* sub x1, x1, x2 */
	};
	const struct {
		uint8_t instruction[4];
		bool preserves_limit;
	} cases[] = {
		{ { 0xf4, 0x03, 0x01, 0xaa }, true },  /* mov x20, x1 */
		{ { 0xf4, 0x03, 0x01, 0x2a }, true },  /* mov w20, w1 */
		{ { 0xe1, 0x03, 0x14, 0xaa }, false }, /* mov x1, x20 */
		{ { 0xe1, 0x03, 0x14, 0x2a }, false }, /* mov w1, w20 */
		{ { 0xf4, 0x03, 0x00, 0x91 }, true },  /* mov x20, sp */
		{ { 0xe1, 0x03, 0x00, 0x91 }, false }, /* mov x1, sp */
		{ { 0xa1, 0x01, 0x80, 0x92 }, false }, /* mov x1, #-14 */
	};

	/* 写入 W1 会清零 X1 的高 32 位，同样会覆盖之前装入 X1 的地址上限。 */
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		bool patched;

		memcpy(code + 4, cases[i].instruction, sizeof(cases[i].instruction));
		assert(kernel_maccess_arm64_code_is_patched(code, sizeof(code), &patched) == 0);
		assert(patched == cases[i].preserves_limit);
	}
}

static void test_arm64_candidate_restart(void)
{
	uint32_t code[] = {
		0, 0,       /* 使用下表中的两条前置指令。 */
		0xeb01005f, /* cmp x2, x1 */
		0x540000a8, /* b.hi */
		0xcb020021, /* sub x1, x1, x2 */
	};
	const struct {
		uint32_t first;
		uint32_t second;
		bool patched;
	} cases[] = {
		/* 同一范围检查也适用于内核支持的其他 VA_BITS。 */
		{ 0xd28000e9, 0xd2c00201, true },  /* 地址上限 1 << 36 */
		{ 0xd28000e9, 0xd2c01001, true },  /* 地址上限 1 << 39 */
		{ 0xd28000e9, 0xd2c08001, true },  /* 地址上限 1 << 42 */
		{ 0xd28000e9, 0xd2d00001, true },  /* 地址上限 1 << 47 */
		{ 0xd28000e9, 0xd2e00201, true },  /* 地址上限 1 << 52 */
		/* 无关的 MOVZ 后紧接真正的地址上限，或由 X9 改为跟踪 X1。 */
		{ 0xd28000e9, 0xd2e00021, true },  /* mov x9, #7; mov x1, #1 << 48 */
		{ 0xd2e00029, 0xd2e00021, true },  /* mov x9, #1 << 48; mov x1, #1 << 48 */
		/* CMP、SUB 仍使用 X1，不能拿 X9 或写入 X1 的普通常量作证据。 */
		{ 0xd28000e1, 0xd2e00029, false }, /* mov x1, #7; mov x9, #1 << 48 */
		{ 0xd2e00021, 0xd2800021, false }, /* mov x1, #1 << 48; mov x1, #1 */
		/* 旧 access_ok() 检查线程标志后同样会执行完整的范围检查。 */
		{ 0x37a80544, 0xd2e00021, false }, /* tbnz w4, #21; mov x1, #1 << 48 */
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		bool patched;

		code[0] = cases[i].first;
		code[1] = cases[i].second;
		assert(kernel_maccess_arm64_code_is_patched(
			   (const uint8_t *)code, sizeof(code), &patched) == 0);
		assert(patched == cases[i].patched);
	}
}

int main(void)
{
	test_version_filter();
	test_enhanced_unwind_policy();
	test_runtime_policy();
	test_x86_64_parser();
	test_arm64_parser();
	test_arm64_register_copy();
	test_arm64_candidate_restart();
	printf("kernel maccess tests passed\n");
	return 0;
}
