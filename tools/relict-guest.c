// Executes only the linked assembly and the embedded Mach-O sample. Not a sandbox
// for arbitrary native code. Never runs the Rust dispatcher in a signal handler.
#define _GNU_SOURCE
#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <ucontext.h>
#include <unistd.h>
#include "relict-macho.h"

enum { tag = 43, sys_seccomp = 1 };
struct reply { uint64_t value, action; };
extern bool relict_fixture_init(void);
extern struct reply relict_fixture_dispatch(int32_t, uint64_t, uint64_t, uint64_t);
extern int relict_guest_entry(void);
extern void relict_guest_crash(void);
extern const char relict_svc_resume[];

static _Alignas(16) unsigned char signal_stack[64 * 1024];
static volatile sig_atomic_t pending;
static volatile sig_atomic_t macho_wrote;
static struct relict_macho macho;
static bool static_macho;

static void macho_trap(ucontext_t *ctx) {
    uint64_t value = 78;  // Darwin ENOSYS
    bool error = true;
    if (ctx->uc_mcontext.regs[16] == 1) {
        static const char pass[] = "PASS: Darwin write (4) and exit (1) trapped\n";
        if (ctx->uc_mcontext.regs[0] != 0 || !macho_wrote) _exit(1);
        _exit(write(STDOUT_FILENO, pass, sizeof(pass) - 1) == sizeof(pass) - 1 ? 0 : 1);
    }
    if (ctx->uc_mcontext.regs[16] == 4) {
        uintptr_t address = ctx->uc_mcontext.regs[1];
        uint64_t length = ctx->uc_mcontext.regs[2];
        if (ctx->uc_mcontext.regs[0] != STDOUT_FILENO) value = 9;  // EBADF
        else if (length == 0 || length > 256) value = 22;  // EINVAL
        else if (address < macho.code || address >= macho.end ||
                 length > macho.end - address) value = 14;  // EFAULT
        else {
            ssize_t n = write(STDOUT_FILENO, (const void *)address, (size_t)length);
            if (n < 0) value = 5;  // EIO
            else {
                value = (uint64_t)n;
                macho_wrote = value == length;
                error = false;
            }
        }
    }
    ctx->uc_mcontext.regs[0] = value;
    const uint64_t carry = UINT64_C(1) << 29;
    ctx->uc_mcontext.pstate = (ctx->uc_mcontext.pstate & ~carry) | (error ? carry : 0);
    pending = 0;
}

static void trap(int signo, siginfo_t *info, void *opaque) {
    ucontext_t *ctx = opaque;
    uintptr_t pc = ctx->uc_mcontext.pc;
    volatile unsigned char frame = 0;
    if (pending || (uintptr_t)&frame - (uintptr_t)signal_stack >= sizeof(signal_stack) ||
        signo != SIGSYS || info->si_code != sys_seccomp || info->si_errno != tag ||
        info->si_arch != AUDIT_ARCH_AARCH64 || info->si_syscall != __NR_getpid ||
        (static_macho ? (pc != macho.sites[0] && pc != macho.sites[1])
                      : (pc != (uintptr_t)relict_svc_resume))) {
        _exit(125);
    }
    pending = 1;
    if (static_macho) macho_trap(ctx);
}

__attribute__((visibility("hidden")))
struct reply relict_complete_trap(int32_t n, uint64_t a0, uint64_t a1, uint64_t a2) {
    if (!pending) {
        fputs("FAIL: fixture syscall did not trap\n", stderr);
        exit(1);
    }
    pending = 0;
    struct reply reply = relict_fixture_dispatch(n, a0, a1, a2);
    if (reply.action == 2) {
        puts("PASS: ENOSYS continued; EFAULT; write and exit");
        exit((int)reply.value);
    }
    if (reply.action > 1 && !(n < 0 && reply.action == 4)) {
        fputs("FAIL: shim rejected fixture state\n", stderr);
        exit(1);
    }
    return reply;
}

// Mimic an Android 9 fatal handler: SIGSYS blocked and an uncached getpid
// issued outside the guest call site. The handler cannot do buffered I/O.
static void crash_handler_test(int signo) {
    if (signo != SIGSEGV) _exit(78);
    register long result __asm__("x0");
    register long nr __asm__("x8") = __NR_getpid;
    __asm__ volatile("svc #0" : "=r"(result) : "r"(nr) : "memory", "cc");
    _exit(result > 0 ? 77 : 78);
}

static bool setup(void) {
    const uintptr_t guest_pc = (uintptr_t)relict_svc_resume;
    const uintptr_t first = static_macho ? macho.sites[0] : guest_pc;
    const uintptr_t second = static_macho ? macho.sites[1] : guest_pc;
    const stack_t stack = {.ss_sp = signal_stack, .ss_size = sizeof(signal_stack)};
    struct sigaction sa = {.sa_sigaction = trap, .sa_flags = SA_SIGINFO | SA_ONSTACK};
    sigset_t unblocked;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&unblocked);
    sigaddset(&unblocked, SIGSYS);

    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        // Match only the known SVC site. Host getpid calls, including those
        // in Android's crash handler, are outside this fixture boundary.
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpid, 0, 10),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)first, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(first >> 32), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | tag),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)second, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, instruction_pointer) + 4),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(second >> 32), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | tag),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog filter = {
        .len = sizeof(insns) / sizeof(insns[0]),
        .filter = insns,
    };
    return sigaltstack(&stack, NULL) == 0 && sigaction(SIGSYS, &sa, NULL) == 0 &&
        sigprocmask(SIG_UNBLOCK, &unblocked, NULL) == 0 &&
        prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == 0 &&
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0;
}

int main(int argc, char **argv) {
    bool crash = argc == 2 && strcmp(argv[1], "--crash-test") == 0;
    bool crash_handler = argc == 2 && strcmp(argv[1], "--test-crash-handler-getpid") == 0;
    static_macho = argc == 2 && strcmp(argv[1], "--static-macho") == 0;
    if (argc != 1 && !crash && !crash_handler && !static_macho) return 2;
    if ((crash || crash_handler) && setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0}) != 0) {
        perror("FAIL: could not disable core dumps");
        return 1;
    }
    if (crash_handler) {
        struct sigaction action = {.sa_handler = crash_handler_test, .sa_flags = SA_ONSTACK};
        sigfillset(&action.sa_mask);
        if (sigaction(SIGSEGV, &action, NULL) != 0) {
            perror("FAIL: simulated crash handler");
            return 1;
        }
    }
    if (static_macho && !relict_load_macho(&macho)) {
        perror("FAIL: static Mach-O load");
        return 1;
    }
    if (!static_macho && !relict_fixture_init()) return 1;
    if (!setup()) {
        perror("FAIL: fixture startup refused");
        return 1;
    }
    if (crash || crash_handler) {
        fputs("Child entering intentional fault\n", stderr);
        relict_guest_crash();
        return 1;
    }
    if (static_macho) {
        ((void (*)(void))macho.entry)();
        fputs("FAIL: Mach-O entry returned instead of exiting\n", stderr);
        return 1;
    }
    int status = relict_guest_entry();
    fputs("FAIL: fixture did not exit through the shim\n", stderr);
    return status;
}
