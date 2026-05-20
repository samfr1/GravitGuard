#pragma once
#include <string>
#include <string_view>
#include <unordered_set>
#include <shared_mutex>
#include <optional>
#include <vector>
#include <atomic>

// GravitGuardLinux — Linux companion to the Windows GravitGuard class.
//
// Architecture:
//   - .so files are tracked in an unordered_set<std::string>.
//   - Each call into a hooked syscall captures a stack trace via backtrace()
//     and resolves each frame to its owning shared object via dladdr().
//   - A frame originating from an unknown .so (i.e. one we never saw being
//     dlopen()'d through us or that was not present at process start) causes
//     the check to return TERMINATE_APP.
//   - A periodic /proc/self/maps scanner walks executable mappings and looks
//     for unknown executable regions that bypassed dlopen entirely.
//
class GravitGuardLinux {
public:
    enum class SOSource {
        SELF,             // GravitGuard's own .so
        JAVA_HOME,        // ${JAVA_HOME}/...
        APP_HOME,         // application work directory
        SYSTEM,           // /lib, /usr/lib, /lib64, /usr/lib64, /lib/x86_64-linux-gnu, ...
        OTHER,            // anywhere else on the filesystem
        UNKNOWN_MEMORY    // not resolvable to any backing file — JIT or shellcode
    };

    enum class CheckResult {
        PASS,
        CANCEL,
        TERMINATE_APP
    };

    struct StackFrame {
        void* address;
        std::string soPath;
        SOSource source;
    };

    GravitGuardLinux(std::string java_home, std::string work_dir);
    ~GravitGuardLinux();

    CheckResult check();
    SOSource getSource(std::string_view path) const;
    bool isKnownModule(std::string_view path);
    void addKnownModule(std::string_view path);
    bool isValidModulePath(std::string_view path) const;
    void initHooks();
    void startIntegrityMonitor();
    void scanProcMaps();

    bool isInTrustedContext() const;
    void enterTrustedContext();
    void exitTrustedContext();

    // Hook function pointers (saved originals — filled by hooks_linux.cpp at
    // first call to each hooked symbol; here mainly for testability).
    void* orig_dlopen = nullptr;
    void* orig_dlmopen = nullptr;
    void* orig_mprotect = nullptr;
    void* orig_mmap = nullptr;
    void* orig_mmap64 = nullptr;
    void* orig_pthread_create = nullptr;

    // Public so the integrity-monitor thread can read it cheaply.
    std::atomic<bool> running_{ true };

private:
    std::string java_home_;
    std::string work_dir_;
    std::string self_so_path_;
    std::unordered_set<std::string> known_modules_;
    mutable std::shared_mutex modules_mutex_;
    std::atomic<int> trusted_context_{ 0 };

    std::vector<StackFrame> captureStackTrace();
    bool isTrustedPath(std::string_view path) const;
    std::string resolvePath(std::string_view path) const;
};

class TrustedContextLockLinux {
public:
    TrustedContextLockLinux();
    ~TrustedContextLockLinux();
};

extern GravitGuardLinux* gg_linux;

// Called to initialize everything (idempotent — safe to call multiple times).
void initGuardLinux(const char* java_home, const char* work_dir);

// Validate the launch environment for suspicious injection vectors
// (LD_PRELOAD other than our own .so, LD_AUDIT set, etc.).
// Returns false if the environment looks tampered with.
bool checkEnvironmentSafety();
void validateEnvironment();
