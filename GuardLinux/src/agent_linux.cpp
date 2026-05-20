#include "guard_linux.h"
#include <jni.h>
#include <jvmti.h>
#include <dlfcn.h>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <stdint.h>

static void handleResult(GravitGuardLinux::CheckResult result) {
    if (result == GravitGuardLinux::CheckResult::TERMINATE_APP) {
        ::kill(::getpid(), SIGKILL);
        ::_exit(1);
    }
}

// JNI-level hooks — we replace function pointers inside the JavaVM's
// JNIInvokeInterface_ table, so any caller (including in-VM code through
// GetEnv) lands here first.

static jint (JNICALL *orig_GetEnv)(JavaVM*, void**, jint) = nullptr;
static jint JNICALL hooked_GetEnv(JavaVM* vm, void** penv, jint version) {
    if (gg_linux != nullptr && !gg_linux->isInTrustedContext()) {
        auto r = gg_linux->check();
        handleResult(r);
        if (r == GravitGuardLinux::CheckResult::CANCEL) return JNI_ERR;
    }
    if (orig_GetEnv != nullptr) {
        return orig_GetEnv(vm, penv, version);
    }
    return JNI_ERR;
}

static jint (JNICALL *orig_AttachCurrentThread)(JavaVM*, void**, void*) = nullptr;
static jint JNICALL hooked_AttachCurrentThread(JavaVM* vm, void** penv, void* args) {
    if (gg_linux != nullptr && !gg_linux->isInTrustedContext()) {
        auto r = gg_linux->check();
        handleResult(r);
        if (r == GravitGuardLinux::CheckResult::CANCEL) return JNI_ERR;
    }
    if (orig_AttachCurrentThread != nullptr) {
        return orig_AttachCurrentThread(vm, penv, args);
    }
    return JNI_ERR;
}

static jint (JNICALL *orig_AttachCurrentThreadAsDaemon)(JavaVM*, void**, void*) = nullptr;
static jint JNICALL hooked_AttachCurrentThreadAsDaemon(JavaVM* vm, void** penv, void* args) {
    if (gg_linux != nullptr && !gg_linux->isInTrustedContext()) {
        auto r = gg_linux->check();
        handleResult(r);
        if (r == GravitGuardLinux::CheckResult::CANCEL) return JNI_ERR;
    }
    if (orig_AttachCurrentThreadAsDaemon != nullptr) {
        return orig_AttachCurrentThreadAsDaemon(vm, penv, args);
    }
    return JNI_ERR;
}

extern "C" {

// Entry point used when the .so is loaded as a JVMTI agent via
//   java -agentpath:/path/to/libguard.so
//
// JVM calls Agent_OnLoad before any application code runs, which is the ideal
// time to swap out the JNIInvokeInterface_ function pointers.
__attribute__((visibility("default")))
JNIEXPORT jint JNICALL Agent_OnLoad(JavaVM* jvm, char* options, void* reserved) {
    (void)options;
    (void)reserved;

    // Initialise GravitGuardLinux if the LD_PRELOAD constructor didn't do it.
    if (gg_linux == nullptr) {
        const char* java_home = std::getenv("JAVA_HOME");
        char cwd[4096] = {};
        if (::getcwd(cwd, sizeof(cwd) - 1) == nullptr) {
            cwd[0] = '\0';
        }
        initGuardLinux(java_home, cwd);
    }

    TrustedContextLockLinux _lock;

    if (jvm == nullptr || jvm->functions == nullptr) {
        return JNI_ERR;
    }

    JNIInvokeInterface_* funcs = const_cast<JNIInvokeInterface_*>(jvm->functions);

    // Snapshot the originals before any patching.
    orig_GetEnv = funcs->GetEnv;
    orig_AttachCurrentThread = funcs->AttachCurrentThread;
    orig_AttachCurrentThreadAsDaemon = funcs->AttachCurrentThreadAsDaemon;

    // The JNIInvokeInterface_ table is typically in a read-only page mapped
    // by libjvm.so. Temporarily flip it RW so we can rewrite the entries.
    using mprotect_t = int (*)(void*, size_t, int);
    mprotect_t real_mprotect = reinterpret_cast<mprotect_t>(::dlsym(RTLD_NEXT, "mprotect"));
    if (real_mprotect == nullptr) {
        // Fall back to the visible mprotect (which is our hook, but we're
        // inside a TrustedContextLock so it will pass straight through).
        real_mprotect = &::mprotect;
    }

    long page_size = ::sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;
    uintptr_t mask = ~static_cast<uintptr_t>(page_size - 1);
    void* page_start = reinterpret_cast<void*>(
        reinterpret_cast<uintptr_t>(funcs) & mask);
    // The struct may straddle a page boundary — protect two pages to be safe.
    size_t protect_len = static_cast<size_t>(page_size) * 2;

    if (real_mprotect(page_start, protect_len, PROT_READ | PROT_WRITE) == 0) {
        funcs->GetEnv = hooked_GetEnv;
        funcs->AttachCurrentThread = hooked_AttachCurrentThread;
        funcs->AttachCurrentThreadAsDaemon = hooked_AttachCurrentThreadAsDaemon;
        // Restore read-only.
        real_mprotect(page_start, protect_len, PROT_READ);
    } else {
        std::fprintf(stderr, "[GravitGuard] Agent_OnLoad: failed to make JVM function table writable\n");
    }

    // Start the regular hook handling + integrity monitor.
    gg_linux->initHooks();

    // Validate the environment (LD_PRELOAD / LD_AUDIT). At this point any
    // attacker-controlled LD_PRELOAD entries that were not stripped by the
    // launcher would already be mapped into the process — but they would
    // also already be visible to checkEnvironmentSafety(), so we still
    // refuse to continue.
    validateEnvironment();

    return JNI_OK;
}

__attribute__((visibility("default")))
JNIEXPORT void JNICALL Agent_OnUnload(JavaVM* /*jvm*/) {
    // Best-effort cleanup. We deliberately do not delete gg_linux — the
    // process is exiting anyway and tearing the singleton down racily would
    // be more dangerous than a leaked object.
    if (gg_linux != nullptr) {
        gg_linux->running_.store(false);
    }
}

// Constructor runs when libguard.so is loaded — typically very early, before
// the JVM even starts (we're typically on LD_PRELOAD).
__attribute__((visibility("default")))
__attribute__((constructor))
void guard_init() {
    if (gg_linux == nullptr) {
        const char* java_home = std::getenv("JAVA_HOME");
        char cwd[4096] = {};
        if (::getcwd(cwd, sizeof(cwd) - 1) == nullptr) {
            cwd[0] = '\0';
        }
        initGuardLinux(java_home, cwd);
    }
    // We deliberately do NOT call validateEnvironment() inside this
    // constructor: at this point we ARE the preloaded library, and the
    // launcher is responsible for sanitising LD_PRELOAD before this loads.
    // The environment validator is called from the launcher / Agent_OnLoad.
}

} // extern "C"
