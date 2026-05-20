#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "guard_linux.h"
#include <dlfcn.h>
#include <sys/mman.h>
#include <pthread.h>
#include <signal.h>
#include <cstring>
#include <cstdio>
#include <cerrno>
#include <unistd.h>
#include <link.h>

// Hooks are installed by being defined here and made available before any
// other library defines them — i.e. via LD_PRELOAD of libguard.so. The
// dynamic linker resolves the application's calls to dlopen/mprotect/mmap/
// pthread_create to our copies first; we then forward to the real glibc
// implementations via dlsym(RTLD_NEXT, ...).
//
// Each hook is hardened to handle two corner cases:
//   1. gg_linux is still nullptr (the hook ran before the constructor) —
//      we forward to the real implementation untouched.
//   2. We're already inside our own trusted-context (e.g. running gg's
//      stack-trace check that itself internally calls dl* helpers) —
//      forward without checking to avoid infinite recursion / deadlock.

extern "C" {

__attribute__((visibility("default")))
void* dlopen(const char* filename, int flags) {
    using dlopen_t = void* (*)(const char*, int);
    static dlopen_t real_dlopen = nullptr;
    if (real_dlopen == nullptr) {
        real_dlopen = reinterpret_cast<dlopen_t>(::dlsym(RTLD_NEXT, "dlopen"));
    }
    if (real_dlopen == nullptr) {
        errno = ENOSYS;
        return nullptr;
    }

    if (gg_linux != nullptr && !gg_linux->isInTrustedContext() && filename != nullptr) {
        auto result = gg_linux->check();
        if (result == GravitGuardLinux::CheckResult::TERMINATE_APP) {
            ::kill(::getpid(), SIGKILL);
            ::_exit(1);
        }
        if (result == GravitGuardLinux::CheckResult::CANCEL) {
            errno = EACCES;
            return nullptr;
        }
        if (!gg_linux->isKnownModule(filename)) {
            gg_linux->addKnownModule(filename);
        }
    }
    void* handle = real_dlopen(filename, flags);
    if (handle != nullptr && filename != nullptr && gg_linux != nullptr) {
        // Resolve through link_map to also catch the canonical path the
        // dynamic linker actually loaded.
        struct link_map* lm = nullptr;
        if (::dlinfo(handle, RTLD_DI_LINKMAP, &lm) == 0
            && lm != nullptr
            && lm->l_name != nullptr
            && lm->l_name[0] != '\0') {
            gg_linux->addKnownModule(lm->l_name);
        }
    }
    return handle;
}

__attribute__((visibility("default")))
void* dlmopen(Lmid_t lmid, const char* filename, int flags) {
    using dlmopen_t = void* (*)(Lmid_t, const char*, int);
    static dlmopen_t real_dlmopen = nullptr;
    if (real_dlmopen == nullptr) {
        real_dlmopen = reinterpret_cast<dlmopen_t>(::dlsym(RTLD_NEXT, "dlmopen"));
    }
    if (real_dlmopen == nullptr) {
        errno = ENOSYS;
        return nullptr;
    }
    if (gg_linux != nullptr && !gg_linux->isInTrustedContext() && filename != nullptr) {
        auto result = gg_linux->check();
        if (result == GravitGuardLinux::CheckResult::TERMINATE_APP) {
            ::kill(::getpid(), SIGKILL);
            ::_exit(1);
        }
        if (result == GravitGuardLinux::CheckResult::CANCEL) {
            errno = EACCES;
            return nullptr;
        }
        if (!gg_linux->isKnownModule(filename)) {
            gg_linux->addKnownModule(filename);
        }
    }
    return real_dlmopen(lmid, filename, flags);
}

__attribute__((visibility("default")))
int mprotect(void* addr, size_t len, int prot) {
    using mprotect_t = int (*)(void*, size_t, int);
    static mprotect_t real_mprotect = nullptr;
    if (real_mprotect == nullptr) {
        real_mprotect = reinterpret_cast<mprotect_t>(::dlsym(RTLD_NEXT, "mprotect"));
    }
    if (real_mprotect == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    if (gg_linux != nullptr && !gg_linux->isInTrustedContext() && (prot & PROT_EXEC) != 0) {
        auto result = gg_linux->check();
        if (result == GravitGuardLinux::CheckResult::TERMINATE_APP) {
            ::kill(::getpid(), SIGKILL);
            ::_exit(1);
        }
        if (result == GravitGuardLinux::CheckResult::CANCEL) {
            errno = EACCES;
            return -1;
        }
    }
    return real_mprotect(addr, len, prot);
}

__attribute__((visibility("default")))
void* mmap(void* addr, size_t length, int prot, int flags, int fd, off_t offset) {
    using mmap_t = void* (*)(void*, size_t, int, int, int, off_t);
    static mmap_t real_mmap = nullptr;
    if (real_mmap == nullptr) {
        real_mmap = reinterpret_cast<mmap_t>(::dlsym(RTLD_NEXT, "mmap"));
    }
    if (real_mmap == nullptr) {
        errno = ENOSYS;
        return MAP_FAILED;
    }
    // Specifically gate anonymous RWX mappings — that's the canonical shape
    // of a shellcode buffer. We leave file-backed executable mappings (e.g.
    // the dynamic linker mapping a .so) alone: dlopen will sort those out.
    if (gg_linux != nullptr
        && !gg_linux->isInTrustedContext()
        && (prot & PROT_EXEC) != 0
        && (prot & PROT_WRITE) != 0
        && (flags & MAP_ANONYMOUS) != 0) {
        auto result = gg_linux->check();
        if (result == GravitGuardLinux::CheckResult::TERMINATE_APP) {
            ::kill(::getpid(), SIGKILL);
            ::_exit(1);
        }
        if (result == GravitGuardLinux::CheckResult::CANCEL) {
            errno = EACCES;
            return MAP_FAILED;
        }
    }
    return real_mmap(addr, length, prot, flags, fd, offset);
}

__attribute__((visibility("default")))
void* mmap64(void* addr, size_t length, int prot, int flags, int fd, off_t offset) {
    using mmap64_t = void* (*)(void*, size_t, int, int, int, off_t);
    static mmap64_t real_mmap64 = nullptr;
    if (real_mmap64 == nullptr) {
        real_mmap64 = reinterpret_cast<mmap64_t>(::dlsym(RTLD_NEXT, "mmap64"));
    }
    if (real_mmap64 == nullptr) {
        // Fallback to mmap() if mmap64 isn't exported — on glibc it always is.
        return ::mmap(addr, length, prot, flags, fd, offset);
    }
    if (gg_linux != nullptr
        && !gg_linux->isInTrustedContext()
        && (prot & PROT_EXEC) != 0
        && (prot & PROT_WRITE) != 0
        && (flags & MAP_ANONYMOUS) != 0) {
        auto result = gg_linux->check();
        if (result == GravitGuardLinux::CheckResult::TERMINATE_APP) {
            ::kill(::getpid(), SIGKILL);
            ::_exit(1);
        }
        if (result == GravitGuardLinux::CheckResult::CANCEL) {
            errno = EACCES;
            return MAP_FAILED;
        }
    }
    return real_mmap64(addr, length, prot, flags, fd, offset);
}

__attribute__((visibility("default")))
int pthread_create(pthread_t* thread,
                   const pthread_attr_t* attr,
                   void* (*start_routine)(void*),
                   void* arg) {
    using pthread_create_t = int (*)(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*);
    static pthread_create_t real_pthread_create = nullptr;
    if (real_pthread_create == nullptr) {
        real_pthread_create = reinterpret_cast<pthread_create_t>(::dlsym(RTLD_NEXT, "pthread_create"));
    }
    if (real_pthread_create == nullptr) {
        errno = ENOSYS;
        return -1;
    }
    // start_routine is declared __nonnull by glibc's pthread.h, so we don't
    // compare against NULL — that triggers -Wnonnull-compare. A truly NULL
    // start_routine would crash inside glibc anyway.
    if (gg_linux != nullptr && !gg_linux->isInTrustedContext()) {
        // The .so containing the start_routine must be one we already know
        // about. If it's an unknown OTHER .so or an anonymous mapping, that
        // is a strong sign of an injected thread (cheat or rootkit).
        Dl_info info{};
        if (::dladdr(reinterpret_cast<void*>(start_routine), &info) != 0
            && info.dli_fname != nullptr
            && info.dli_fname[0] != '\0') {
            if (!gg_linux->isKnownModule(info.dli_fname)) {
                auto src = gg_linux->getSource(info.dli_fname);
                if (src == GravitGuardLinux::SOSource::OTHER
                    || src == GravitGuardLinux::SOSource::UNKNOWN_MEMORY) {
                    ::kill(::getpid(), SIGKILL);
                    ::_exit(1);
                }
            }
        } else {
            // dladdr couldn't find any .so for start_routine — that's
            // executable memory not belonging to a real shared object.
            ::kill(::getpid(), SIGKILL);
            ::_exit(1);
        }
    }
    return real_pthread_create(thread, attr, start_routine, arg);
}

} // extern "C"

void GravitGuardLinux::initHooks() {
    // Hooks themselves are installed by being defined as exported symbols in
    // this translation unit and loading us via LD_PRELOAD. There is nothing
    // to "install" at runtime — but we do kick off the background integrity
    // monitor here, mirroring startHookIntegrityThread() on Windows.
    startIntegrityMonitor();
}
