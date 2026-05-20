#include "guard_linux.h"
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <link.h>
#include <execinfo.h>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <ctime>
#include <mutex>

GravitGuardLinux* gg_linux = nullptr;

GravitGuardLinux::GravitGuardLinux(std::string java_home, std::string work_dir)
    : java_home_(std::move(java_home)), work_dir_(std::move(work_dir))
{
    // Resolve our own .so path so getSource() can mark frames originating
    // from libguard.so itself.
    Dl_info info;
    if (dladdr(reinterpret_cast<void*>(&initGuardLinux), &info) != 0
        && info.dli_fname != nullptr) {
        self_so_path_ = info.dli_fname;
        addKnownModule(self_so_path_);
    }

    // Track the main executable explicitly — dl_iterate_phdr returns it with
    // an empty dlpi_name, but dladdr() during a stack trace will resolve
    // frames inside it to /proc/self/exe's actual target. Without this, the
    // very first dlopen() called from main() would be flagged as a frame in
    // an unknown module.
    {
        char buf[4096];
        ssize_t len = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (len > 0) {
            buf[len] = '\0';
            addKnownModule(buf);
        }
    }

    // Pre-populate known_modules_ with everything currently linked into the
    // process. dl_iterate_phdr is the canonical way to enumerate them.
    dl_iterate_phdr([](struct dl_phdr_info* phdr_info, size_t /*size*/, void* data) -> int {
        auto* self = static_cast<GravitGuardLinux*>(data);
        if (phdr_info->dlpi_name != nullptr && phdr_info->dlpi_name[0] != '\0') {
            self->addKnownModule(phdr_info->dlpi_name);
        }
        return 0;
    }, this);

    // Also walk /proc/self/maps and add every file-backed mapping so that
    // anything the dynamic linker pulled in before our constructor ran (e.g.
    // libc, ld-linux) is known. This is a belt-and-braces measure.
    {
        std::ifstream maps("/proc/self/maps");
        if (maps) {
            std::string line;
            while (std::getline(maps, line)) {
                char perms[8] = {};
                char name[1024] = {};
                unsigned long long start = 0, end = 0;
                int matched = std::sscanf(line.c_str(),
                                          "%llx-%llx %7s %*s %*s %*s %1023[^\n]",
                                          &start, &end, perms, name);
                if (matched < 4) continue;
                char* trimmed = name;
                while (*trimmed == ' ' || *trimmed == '\t') ++trimmed;
                if (trimmed[0] == '\0') continue;
                if (trimmed[0] == '[') continue; // [vdso], [stack], ...
                addKnownModule(trimmed);
            }
        }
    }
}

GravitGuardLinux::~GravitGuardLinux() {
    running_ = false;
}

void GravitGuardLinux::enterTrustedContext() {
    trusted_context_++;
}

void GravitGuardLinux::exitTrustedContext() {
    int cur = trusted_context_.load();
    while (cur > 0) {
        if (trusted_context_.compare_exchange_weak(cur, cur - 1)) {
            break;
        }
    }
}

bool GravitGuardLinux::isInTrustedContext() const {
    return trusted_context_.load() > 0;
}

bool GravitGuardLinux::isTrustedPath(std::string_view path) const {
    // System library directories where the dynamic linker normally finds .so
    // files. A .so under one of these paths is considered SYSTEM source.
    static const char* trusted_prefixes[] = {
        "/lib/",
        "/lib64/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/local/lib/",
        "/usr/local/lib64/",
        "/lib/x86_64-linux-gnu/",
        "/lib/aarch64-linux-gnu/",
        "/lib/i386-linux-gnu/",
        "/usr/lib/x86_64-linux-gnu/",
        "/usr/lib/aarch64-linux-gnu/",
        "/usr/lib/i386-linux-gnu/",
        nullptr
    };
    for (int i = 0; trusted_prefixes[i] != nullptr; ++i) {
        std::string_view p(trusted_prefixes[i]);
        if (path.size() >= p.size() && path.compare(0, p.size(), p) == 0) {
            return true;
        }
    }
    return false;
}

GravitGuardLinux::SOSource GravitGuardLinux::getSource(std::string_view path) const {
    if (path.empty()) {
        return SOSource::UNKNOWN_MEMORY;
    }
    if (!self_so_path_.empty() && path == self_so_path_) {
        return SOSource::SELF;
    }
    if (!java_home_.empty()
        && path.size() >= java_home_.size()
        && path.compare(0, java_home_.size(), java_home_) == 0) {
        return SOSource::JAVA_HOME;
    }
    if (!work_dir_.empty()
        && path.size() >= work_dir_.size()
        && path.compare(0, work_dir_.size(), work_dir_) == 0) {
        return SOSource::APP_HOME;
    }
    if (isTrustedPath(path)) {
        return SOSource::SYSTEM;
    }
    return SOSource::OTHER;
}

bool GravitGuardLinux::isValidModulePath(std::string_view path) const {
    // Reject empty and obviously bogus paths. Real paths to .so files on
    // Linux are virtually always at least 5 characters long.
    if (path.empty()) return false;
    if (path.size() < 5) return false;
    return true;
}

bool GravitGuardLinux::isKnownModule(std::string_view path) {
    if (!isValidModulePath(path)) return false;
    std::shared_lock<std::shared_mutex> lock(modules_mutex_);
    return known_modules_.count(std::string(path)) > 0;
}

void GravitGuardLinux::addKnownModule(std::string_view path) {
    if (!isValidModulePath(path)) return;
    std::unique_lock<std::shared_mutex> lock(modules_mutex_);
    known_modules_.insert(std::string(path));
}

std::string GravitGuardLinux::resolvePath(std::string_view path) const {
    if (path.empty()) return std::string();
    // Try realpath() to canonicalise; if that fails return as-is.
    char resolved[4096];
    std::string tmp(path);
    if (::realpath(tmp.c_str(), resolved) != nullptr) {
        return std::string(resolved);
    }
    return tmp;
}

std::vector<GravitGuardLinux::StackFrame> GravitGuardLinux::captureStackTrace() {
    std::vector<StackFrame> frames;
    void* buffer[128];
    int n = ::backtrace(buffer, 128);
    if (n <= 0) {
        return frames;
    }
    // Skip frame 0 (this function) and frame 1 (the caller — usually check()).
    int skip = (n > 2) ? 2 : 0;
    for (int i = skip; i < n; ++i) {
        StackFrame frame;
        frame.address = buffer[i];
        Dl_info info{};
        if (::dladdr(buffer[i], &info) != 0
            && info.dli_fname != nullptr
            && info.dli_fname[0] != '\0') {
            frame.soPath = info.dli_fname;
            frame.source = getSource(frame.soPath);
        } else {
            frame.soPath.clear();
            frame.source = SOSource::UNKNOWN_MEMORY;
        }
        frames.push_back(frame);
    }
    return frames;
}

GravitGuardLinux::CheckResult GravitGuardLinux::check() {
    if (isInTrustedContext()) {
        return CheckResult::PASS;
    }
    TrustedContextLockLinux _lock;

    auto frames = captureStackTrace();
    if (frames.empty()) {
        return CheckResult::CANCEL;
    }

    bool foundNonSystem = false;
    bool foundUnknown = false;

    for (auto& frame : frames) {
        if (frame.source == SOSource::UNKNOWN_MEMORY) {
            // The deepest frame can legitimately be __libc_start_main or a
            // signal trampoline that dladdr can't resolve — ignore it as the
            // *only* unknown frame, but flag everything else.
            foundUnknown = true;
        } else if (frame.source == SOSource::SELF) {
            // Our own frames are always fine.
            continue;
        } else if (frame.source != SOSource::SYSTEM) {
            foundNonSystem = true;
            if (!isKnownModule(frame.soPath)) {
                return CheckResult::TERMINATE_APP;
            }
        } else {
            // SYSTEM frame — fine.
        }
    }

    if (foundUnknown) {
        return CheckResult::TERMINATE_APP;
    }
    if (!foundNonSystem) {
        return CheckResult::CANCEL;
    }
    return CheckResult::PASS;
}

namespace {

struct ProcMapEntry {
    uintptr_t start;
    uintptr_t end;
    bool exec;
    std::string name;
};

std::vector<ProcMapEntry> parseProcMaps() {
    std::vector<ProcMapEntry> entries;
    std::ifstream maps("/proc/self/maps");
    if (!maps) return entries;
    std::string line;
    while (std::getline(maps, line)) {
        ProcMapEntry e{};
        char perms[8] = {};
        char name[512] = {};
        unsigned long long start = 0, end = 0;
        // Format: start-end perms offset dev inode pathname
        int matched = std::sscanf(line.c_str(),
                                  "%llx-%llx %7s %*s %*s %*s %511[^\n]",
                                  &start, &end, perms, name);
        if (matched < 3) continue;
        e.start = static_cast<uintptr_t>(start);
        e.end = static_cast<uintptr_t>(end);
        e.exec = (perms[2] == 'x');
        char* trimmed = name;
        while (*trimmed == ' ' || *trimmed == '\t') ++trimmed;
        e.name = trimmed;
        entries.push_back(e);
    }
    return entries;
}

} // namespace

void GravitGuardLinux::scanProcMaps() {
    auto entries = parseProcMaps();
    for (auto& e : entries) {
        if (!e.exec) continue;
        if (e.name.empty()) {
            // Anonymous executable mapping. These are produced legitimately
            // by the JVM JIT compiler, by Hotspot's code cache, and by
            // various GC/JFR helpers — and we cannot tell them apart from
            // shellcode after-the-fact in /proc/self/maps. The mmap()
            // hook is the authoritative gate for new anonymous executable
            // allocations (it captures the calling .so and verifies it is
            // known). Skip the entry here to avoid killing the JVM.
            continue;
        }
        if (e.name[0] == '[') {
            // [vdso], [vsyscall], [stack], [heap] — skip.
            continue;
        }
        // memfd_create-backed (e.g. JFR, JFR streaming) and shared-memory
        // segments often show up as "/memfd:...(deleted)" or "/dev/shm/...".
        // These are kernel-mediated objects, not arbitrary file mappings —
        // allow them.
        if (e.name.rfind("/memfd:", 0) == 0) continue;
        if (e.name.rfind("/dev/shm/", 0) == 0) continue;
        if (e.name.rfind("/SYSV", 0) == 0) continue;

        if (!isKnownModule(e.name)) {
            auto src = getSource(e.name);
            if (src == SOSource::OTHER || src == SOSource::UNKNOWN_MEMORY) {
                // A file-backed executable mapping with an unknown path —
                // strongly suggests a .so was loaded without going through
                // our dlopen hook (raw syscall, kernel module, mapped via
                // io_uring openat2+mmap, etc.).
                ::kill(::getpid(), SIGKILL);
                ::_exit(1);
            }
        }
    }
}

namespace {

void* integrityMonitorThread(void* arg) {
    auto* guard = static_cast<GravitGuardLinux*>(arg);
    while (guard->running_.load()) {
        struct timespec ts;
        ts.tv_sec = 2;
        ts.tv_nsec = 0;
        ::nanosleep(&ts, nullptr);
        guard->scanProcMaps();
    }
    return nullptr;
}

} // namespace

void GravitGuardLinux::startIntegrityMonitor() {
    pthread_t tid;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        return;
    }
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&tid, &attr, integrityMonitorThread, this);
    pthread_attr_destroy(&attr);
}

TrustedContextLockLinux::TrustedContextLockLinux() {
    if (gg_linux != nullptr) {
        gg_linux->enterTrustedContext();
    }
}

TrustedContextLockLinux::~TrustedContextLockLinux() {
    if (gg_linux != nullptr) {
        gg_linux->exitTrustedContext();
    }
}

void initGuardLinux(const char* java_home, const char* work_dir) {
    if (gg_linux != nullptr) {
        // Already initialised — no-op.
        return;
    }
    std::string jh = (java_home != nullptr) ? java_home : "";
    std::string wd = (work_dir != nullptr) ? work_dir : "";
    gg_linux = new GravitGuardLinux(std::move(jh), std::move(wd));
}
