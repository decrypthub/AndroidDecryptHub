// ---- native hooks (split from native_hooks.cpp) -------------------------
#include "native_hooks_internal.h"

#define ADH_NATIVE_STUB(N, OFF) \
extern "C" void adh_native_stub_##N(void) __attribute__((naked)); \
extern "C" void adh_native_stub_##N(void) { \
    __asm__ volatile( \
        "sub sp, sp, #352\n" \
        "stp x0, x1, [sp, #0]\n" \
        "stp x2, x3, [sp, #16]\n" \
        "stp x4, x5, [sp, #32]\n" \
        "stp x6, x7, [sp, #48]\n" \
        "stp x8, x9, [sp, #64]\n" \
        "stp x29, x30, [sp, #80]\n" \
        "str x18, [sp, #96]\n" \
        "stp q0, q1, [sp, #128]\n" \
        "stp q2, q3, [sp, #160]\n" \
        "stp q4, q5, [sp, #192]\n" \
        "stp q6, q7, [sp, #224]\n" \
        "add x9, sp, #352\n" \
        "str x9, [sp, #256]\n" \
        "stp x19, x20, [sp, #264]\n" \
        "stp x21, x22, [sp, #280]\n" \
        "stp x23, x24, [sp, #296]\n" \
        "stp x25, x26, [sp, #312]\n" \
        "stp x27, x28, [sp, #328]\n" \
        "mov x2, xzr\n" \
        "mov x0, sp\n" \
        "mov x1, #" #N "\n" \
        "bl adh_native_hook_record\n" \
        "mov x16, x0\n" \
        "ldp x0, x1, [sp, #0]\n" \
        "ldp x2, x3, [sp, #16]\n" \
        "ldp x4, x5, [sp, #32]\n" \
        "ldp x6, x7, [sp, #48]\n" \
        "ldp x8, x9, [sp, #64]\n" \
        "ldp x29, x30, [sp, #80]\n" \
        "ldr x18, [sp, #96]\n" \
        "ldp q0, q1, [sp, #128]\n" \
        "ldp q2, q3, [sp, #160]\n" \
        "ldp q4, q5, [sp, #192]\n" \
        "ldp q6, q7, [sp, #224]\n" \
        "ldp x19, x20, [sp, #264]\n" \
        "ldp x21, x22, [sp, #280]\n" \
        "ldp x23, x24, [sp, #296]\n" \
        "ldp x25, x26, [sp, #312]\n" \
        "ldp x27, x28, [sp, #328]\n" \
        "add sp, sp, #352\n" \
        "cbnz x16, 1f\n" \
        "adrp x17, g_native_hook_originals+" #OFF "\n" \
        "add x17, x17, :lo12:g_native_hook_originals+" #OFF "\n" \
        "ldr x17, [x17]\n" \
        "br x17\n" \
        "1:\n" \
        "ret\n" \
    ); \
}

ADH_NATIVE_STUB(0, 0)
ADH_NATIVE_STUB(1, 8)
ADH_NATIVE_STUB(2, 16)
ADH_NATIVE_STUB(3, 24)
ADH_NATIVE_STUB(4, 32)
ADH_NATIVE_STUB(5, 40)
ADH_NATIVE_STUB(6, 48)
ADH_NATIVE_STUB(7, 56)
ADH_NATIVE_STUB(8, 64)
ADH_NATIVE_STUB(9, 72)
ADH_NATIVE_STUB(10, 80)
ADH_NATIVE_STUB(11, 88)
ADH_NATIVE_STUB(12, 96)
ADH_NATIVE_STUB(13, 104)
ADH_NATIVE_STUB(14, 112)
ADH_NATIVE_STUB(15, 120)
ADH_NATIVE_STUB(16, 128)
ADH_NATIVE_STUB(17, 136)
ADH_NATIVE_STUB(18, 144)
ADH_NATIVE_STUB(19, 152)
ADH_NATIVE_STUB(20, 160)
ADH_NATIVE_STUB(21, 168)
ADH_NATIVE_STUB(22, 176)
ADH_NATIVE_STUB(23, 184)
ADH_NATIVE_STUB(24, 192)
ADH_NATIVE_STUB(25, 200)
ADH_NATIVE_STUB(26, 208)
ADH_NATIVE_STUB(27, 216)
ADH_NATIVE_STUB(28, 224)
ADH_NATIVE_STUB(29, 232)
ADH_NATIVE_STUB(30, 240)
ADH_NATIVE_STUB(31, 248)
ADH_NATIVE_STUB(32, 256)
ADH_NATIVE_STUB(33, 264)
ADH_NATIVE_STUB(34, 272)
ADH_NATIVE_STUB(35, 280)
ADH_NATIVE_STUB(36, 288)
ADH_NATIVE_STUB(37, 296)
ADH_NATIVE_STUB(38, 304)
ADH_NATIVE_STUB(39, 312)
ADH_NATIVE_STUB(40, 320)
ADH_NATIVE_STUB(41, 328)
ADH_NATIVE_STUB(42, 336)
ADH_NATIVE_STUB(43, 344)
ADH_NATIVE_STUB(44, 352)
ADH_NATIVE_STUB(45, 360)
ADH_NATIVE_STUB(46, 368)
ADH_NATIVE_STUB(47, 376)
ADH_NATIVE_STUB(48, 384)
ADH_NATIVE_STUB(49, 392)
ADH_NATIVE_STUB(50, 400)
ADH_NATIVE_STUB(51, 408)
ADH_NATIVE_STUB(52, 416)
ADH_NATIVE_STUB(53, 424)
ADH_NATIVE_STUB(54, 432)
ADH_NATIVE_STUB(55, 440)
ADH_NATIVE_STUB(56, 448)
ADH_NATIVE_STUB(57, 456)
ADH_NATIVE_STUB(58, 464)
ADH_NATIVE_STUB(59, 472)
ADH_NATIVE_STUB(60, 480)
ADH_NATIVE_STUB(61, 488)
ADH_NATIVE_STUB(62, 496)
ADH_NATIVE_STUB(63, 504)

// ---- post-call stubs -----------------------------------------------------------------------
// The ordinary stub TAIL-JUMPS to the original, so nothing of ours can run after it returns. A hook
// that asked for `memAfter` needs the opposite shape: call the original, copy the window it wrote,
// then hand its return value back. Only those hooks pay for this; every other hook keeps the tail
// jump, which also leaves the float/vector return registers untouched.
extern "C" void adh_native_hook_stack_copy(void *, uint64_t);

extern "C" uint64_t adh_native_hook_after(uint64_t retval, uint64_t *regs, int hook_id, uint64_t seq, uint64_t expected_id);

#define ADH_NATIVE_STUB_AFTER(N, OFF) \
extern "C" void adh_native_stub_after_##N(void) __attribute__((naked)); \
extern "C" void adh_native_stub_after_##N(void) { \
    __asm__ volatile( \
        "sub sp, sp, #512\n" \
        "stp x0, x1, [sp, #128]\n" \
        "stp x2, x3, [sp, #144]\n" \
        "stp x4, x5, [sp, #160]\n" \
        "stp x6, x7, [sp, #176]\n" \
        "stp x8, x9, [sp, #192]\n" \
        "stp x29, x30, [sp, #208]\n" \
        "stp x18, x31, [sp, #224]\n" \
        "stp q0, q1, [sp, #256]\n" \
        "stp q2, q3, [sp, #288]\n" \
        "stp q4, q5, [sp, #320]\n" \
        "stp q6, q7, [sp, #352]\n" \
        "add x9, sp, #512\n" \
        "str x9, [sp, #384]\n" \
        "stp x19, x20, [sp, #392]\n" \
        "stp x21, x22, [sp, #408]\n" \
        "stp x23, x24, [sp, #424]\n" \
        "stp x25, x26, [sp, #440]\n" \
        "stp x27, x28, [sp, #456]\n" \
        "add x2, sp, #480\n" \
        "add x0, sp, #128\n" \
        "mov x1, #" #N "\n" \
        "bl adh_native_hook_record\n" \
        "str x0, [sp, #232]\n" \
        "mov x0, sp\n" \
        "ldr x1, [sp, #384]\n" \
        "bl adh_native_hook_stack_copy\n" \
        "ldr x16, [sp, #232]\n" \
        "ldp x0, x1, [sp, #128]\n" \
        "ldp x2, x3, [sp, #144]\n" \
        "ldp x4, x5, [sp, #160]\n" \
        "ldp x6, x7, [sp, #176]\n" \
        "ldp x8, x9, [sp, #192]\n" \
        "ldp x29, x30, [sp, #208]\n" \
        "ldp x18, x31, [sp, #224]\n" \
        "ldp q0, q1, [sp, #256]\n" \
        "ldp q2, q3, [sp, #288]\n" \
        "ldp q4, q5, [sp, #320]\n" \
        "ldp q6, q7, [sp, #352]\n" \
        "ldp x19, x20, [sp, #392]\n" \
        "ldp x21, x22, [sp, #408]\n" \
        "ldp x23, x24, [sp, #424]\n" \
        "ldp x25, x26, [sp, #440]\n" \
        "ldp x27, x28, [sp, #456]\n" \
        "cbnz x16, 2f\n" \
        "adrp x17, g_native_hook_originals+" #OFF "\n" \
        "add x17, x17, :lo12:g_native_hook_originals+" #OFF "\n" \
        "ldr x17, [x17]\n" \
        "blr x17\n" \
        "stp q0, q1, [sp, #256]\n" \
        "stp q2, q3, [sp, #288]\n" \
        "stp x0, x1, [sp, #0]\n" \
        "stp x2, x3, [sp, #16]\n" \
        "stp x4, x5, [sp, #32]\n" \
        "stp x6, x7, [sp, #48]\n" \
        "ldr x3, [sp, #480]\n" \
        "ldr x4, [sp, #488]\n" \
        "add x1, sp, #128\n" \
        "mov x2, #" #N "\n" \
        "bl adh_native_hook_after\n" \
        "ldp x0, x1, [sp, #0]\n" \
        "ldp x2, x3, [sp, #16]\n" \
        "ldp x4, x5, [sp, #32]\n" \
        "ldp x6, x7, [sp, #48]\n" \
        "ldp q0, q1, [sp, #256]\n" \
        "ldp q2, q3, [sp, #288]\n" \
        "ldp x29, x30, [sp, #208]\n" \
        "ldr x18, [sp, #224]\n" \
        "2:\n" \
        "add sp, sp, #512\n" \
        "ret\n" \
    ); \
}

ADH_NATIVE_STUB_AFTER(0, 0)
ADH_NATIVE_STUB_AFTER(1, 8)
ADH_NATIVE_STUB_AFTER(2, 16)
ADH_NATIVE_STUB_AFTER(3, 24)
ADH_NATIVE_STUB_AFTER(4, 32)
ADH_NATIVE_STUB_AFTER(5, 40)
ADH_NATIVE_STUB_AFTER(6, 48)
ADH_NATIVE_STUB_AFTER(7, 56)
ADH_NATIVE_STUB_AFTER(8, 64)
ADH_NATIVE_STUB_AFTER(9, 72)
ADH_NATIVE_STUB_AFTER(10, 80)
ADH_NATIVE_STUB_AFTER(11, 88)
ADH_NATIVE_STUB_AFTER(12, 96)
ADH_NATIVE_STUB_AFTER(13, 104)
ADH_NATIVE_STUB_AFTER(14, 112)
ADH_NATIVE_STUB_AFTER(15, 120)
ADH_NATIVE_STUB_AFTER(16, 128)
ADH_NATIVE_STUB_AFTER(17, 136)
ADH_NATIVE_STUB_AFTER(18, 144)
ADH_NATIVE_STUB_AFTER(19, 152)
ADH_NATIVE_STUB_AFTER(20, 160)
ADH_NATIVE_STUB_AFTER(21, 168)
ADH_NATIVE_STUB_AFTER(22, 176)
ADH_NATIVE_STUB_AFTER(23, 184)
ADH_NATIVE_STUB_AFTER(24, 192)
ADH_NATIVE_STUB_AFTER(25, 200)
ADH_NATIVE_STUB_AFTER(26, 208)
ADH_NATIVE_STUB_AFTER(27, 216)
ADH_NATIVE_STUB_AFTER(28, 224)
ADH_NATIVE_STUB_AFTER(29, 232)
ADH_NATIVE_STUB_AFTER(30, 240)
ADH_NATIVE_STUB_AFTER(31, 248)
ADH_NATIVE_STUB_AFTER(32, 256)
ADH_NATIVE_STUB_AFTER(33, 264)
ADH_NATIVE_STUB_AFTER(34, 272)
ADH_NATIVE_STUB_AFTER(35, 280)
ADH_NATIVE_STUB_AFTER(36, 288)
ADH_NATIVE_STUB_AFTER(37, 296)
ADH_NATIVE_STUB_AFTER(38, 304)
ADH_NATIVE_STUB_AFTER(39, 312)
ADH_NATIVE_STUB_AFTER(40, 320)
ADH_NATIVE_STUB_AFTER(41, 328)
ADH_NATIVE_STUB_AFTER(42, 336)
ADH_NATIVE_STUB_AFTER(43, 344)
ADH_NATIVE_STUB_AFTER(44, 352)
ADH_NATIVE_STUB_AFTER(45, 360)
ADH_NATIVE_STUB_AFTER(46, 368)
ADH_NATIVE_STUB_AFTER(47, 376)
ADH_NATIVE_STUB_AFTER(48, 384)
ADH_NATIVE_STUB_AFTER(49, 392)
ADH_NATIVE_STUB_AFTER(50, 400)
ADH_NATIVE_STUB_AFTER(51, 408)
ADH_NATIVE_STUB_AFTER(52, 416)
ADH_NATIVE_STUB_AFTER(53, 424)
ADH_NATIVE_STUB_AFTER(54, 432)
ADH_NATIVE_STUB_AFTER(55, 440)
ADH_NATIVE_STUB_AFTER(56, 448)
ADH_NATIVE_STUB_AFTER(57, 456)
ADH_NATIVE_STUB_AFTER(58, 464)
ADH_NATIVE_STUB_AFTER(59, 472)
ADH_NATIVE_STUB_AFTER(60, 480)
ADH_NATIVE_STUB_AFTER(61, 488)
ADH_NATIVE_STUB_AFTER(62, 496)
ADH_NATIVE_STUB_AFTER(63, 504)

static void *const kAfterStubs[64] = {
    (void *)adh_native_stub_after_0,  (void *)adh_native_stub_after_1,  (void *)adh_native_stub_after_2,  (void *)adh_native_stub_after_3,
    (void *)adh_native_stub_after_4,  (void *)adh_native_stub_after_5,  (void *)adh_native_stub_after_6,  (void *)adh_native_stub_after_7,
    (void *)adh_native_stub_after_8,  (void *)adh_native_stub_after_9,  (void *)adh_native_stub_after_10, (void *)adh_native_stub_after_11,
    (void *)adh_native_stub_after_12, (void *)adh_native_stub_after_13, (void *)adh_native_stub_after_14, (void *)adh_native_stub_after_15,
    (void *)adh_native_stub_after_16, (void *)adh_native_stub_after_17, (void *)adh_native_stub_after_18, (void *)adh_native_stub_after_19,
    (void *)adh_native_stub_after_20, (void *)adh_native_stub_after_21, (void *)adh_native_stub_after_22, (void *)adh_native_stub_after_23,
    (void *)adh_native_stub_after_24, (void *)adh_native_stub_after_25, (void *)adh_native_stub_after_26, (void *)adh_native_stub_after_27,
    (void *)adh_native_stub_after_28, (void *)adh_native_stub_after_29, (void *)adh_native_stub_after_30, (void *)adh_native_stub_after_31,
    (void *)adh_native_stub_after_32, (void *)adh_native_stub_after_33, (void *)adh_native_stub_after_34, (void *)adh_native_stub_after_35,
    (void *)adh_native_stub_after_36, (void *)adh_native_stub_after_37, (void *)adh_native_stub_after_38, (void *)adh_native_stub_after_39,
    (void *)adh_native_stub_after_40, (void *)adh_native_stub_after_41, (void *)adh_native_stub_after_42, (void *)adh_native_stub_after_43,
    (void *)adh_native_stub_after_44, (void *)adh_native_stub_after_45, (void *)adh_native_stub_after_46, (void *)adh_native_stub_after_47,
    (void *)adh_native_stub_after_48, (void *)adh_native_stub_after_49, (void *)adh_native_stub_after_50, (void *)adh_native_stub_after_51,
    (void *)adh_native_stub_after_52, (void *)adh_native_stub_after_53, (void *)adh_native_stub_after_54, (void *)adh_native_stub_after_55,
    (void *)adh_native_stub_after_56, (void *)adh_native_stub_after_57, (void *)adh_native_stub_after_58, (void *)adh_native_stub_after_59,
    (void *)adh_native_stub_after_60, (void *)adh_native_stub_after_61, (void *)adh_native_stub_after_62, (void *)adh_native_stub_after_63,
};

static void *const kStubs[64] = {
    (void *)adh_native_stub_0,  (void *)adh_native_stub_1,  (void *)adh_native_stub_2,  (void *)adh_native_stub_3,
    (void *)adh_native_stub_4,  (void *)adh_native_stub_5,  (void *)adh_native_stub_6,  (void *)adh_native_stub_7,
    (void *)adh_native_stub_8,  (void *)adh_native_stub_9,  (void *)adh_native_stub_10, (void *)adh_native_stub_11,
    (void *)adh_native_stub_12, (void *)adh_native_stub_13, (void *)adh_native_stub_14, (void *)adh_native_stub_15,
    (void *)adh_native_stub_16, (void *)adh_native_stub_17, (void *)adh_native_stub_18, (void *)adh_native_stub_19,
    (void *)adh_native_stub_20, (void *)adh_native_stub_21, (void *)adh_native_stub_22, (void *)adh_native_stub_23,
    (void *)adh_native_stub_24, (void *)adh_native_stub_25, (void *)adh_native_stub_26, (void *)adh_native_stub_27,
    (void *)adh_native_stub_28, (void *)adh_native_stub_29, (void *)adh_native_stub_30, (void *)adh_native_stub_31,
    (void *)adh_native_stub_32, (void *)adh_native_stub_33, (void *)adh_native_stub_34, (void *)adh_native_stub_35,
    (void *)adh_native_stub_36, (void *)adh_native_stub_37, (void *)adh_native_stub_38, (void *)adh_native_stub_39,
    (void *)adh_native_stub_40, (void *)adh_native_stub_41, (void *)adh_native_stub_42, (void *)adh_native_stub_43,
    (void *)adh_native_stub_44, (void *)adh_native_stub_45, (void *)adh_native_stub_46, (void *)adh_native_stub_47,
    (void *)adh_native_stub_48, (void *)adh_native_stub_49, (void *)adh_native_stub_50, (void *)adh_native_stub_51,
    (void *)adh_native_stub_52, (void *)adh_native_stub_53, (void *)adh_native_stub_54, (void *)adh_native_stub_55,
    (void *)adh_native_stub_56, (void *)adh_native_stub_57, (void *)adh_native_stub_58, (void *)adh_native_stub_59,
    (void *)adh_native_stub_60, (void *)adh_native_stub_61, (void *)adh_native_stub_62, (void *)adh_native_stub_63,
};

void *after_stub_for_id(int id) {
    return (id >= 0 && id < ADH_NATIVE_MAX_HOOKS) ? kAfterStubs[id] : nullptr;
}

void *stub_for_id(int id) {
    return (id >= 0 && id < ADH_NATIVE_MAX_HOOKS) ? kStubs[id] : nullptr;
}

