<!-- coderabbit-ai-generated:v1 -->

# Relict crash test: Android 9 follow-up

The HTC report for Phase 4 recorded a successful guest run and an intentional child fault followed by exit 159. Exit 159 is consistent with termination by SIGSYS (128 + 31), but Java's exit value alone does not prove which signal or syscall caused it.

The fixture's original filter trapped **every** child `getpid`. Android 9's [debuggerd fatal signal handler](https://android.googlesource.com/platform/system/core/+/android-9.0.0_r1/debuggerd/handler/debuggerd_handler.cpp) masks signals and calls the real `getpid`; this is a plausible cause of SIGSYS during crash reporting. The fixture filter now traps `getpid` at the fixed guest SVC return address and allows host calls at other addresses. The existing handler still validates the guest call site. A regression test mimics a fatal handler with SIGSYS masked and an uncached host `getpid`, in addition to the real SIGSEGV child test and the original guest tests.

This change permits host `getpid` outside the fixture site. The helper only supports its linked test fixture; instruction-pointer matching is not a security boundary for arbitrary guest code. It must not be used to claim general syscall isolation. The HTC must run the updated **Start**, **Test child crash**, and **Start** again to confirm the result under its own app policy.
