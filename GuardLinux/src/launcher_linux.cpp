// launcher_linux.cpp — Linux equivalent of GravitGuard2.exe.
//
// Responsibilities:
//   1. Find a JDK (JAVA_HOME or by walking $PATH).
//   2. Locate libguard.so (next to this binary).
//   3. Sanitise LD_PRELOAD so only libguard.so is present.
//   4. execv() into ${JAVA_HOME}/bin/java with -agentpath:.../libguard.so
//      and the user's argv pass-through.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <unistd.h>
#include <sys/stat.h>
#include <dlfcn.h>
#include <limits.h>

namespace {

bool fileIsRegularReadable(const std::string& path) {
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return false;
    if (!S_ISREG(st.st_mode)) return false;
    return ::access(path.c_str(), R_OK) == 0;
}

bool fileIsExecutable(const std::string& path) {
    return ::access(path.c_str(), X_OK) == 0;
}

std::string findJavaHome() {
    const char* java_home = std::getenv("JAVA_HOME");
    if (java_home != nullptr && java_home[0] != '\0') {
        // Trust env, but sanity-check that ${JAVA_HOME}/bin/java exists.
        std::string candidate(java_home);
        std::string javaBin = candidate + "/bin/java";
        if (fileIsExecutable(javaBin)) {
            return candidate;
        }
        // Fall through to $PATH search if the value is bogus.
        std::fprintf(stderr,
            "[GravitGuard] WARNING: JAVA_HOME=%s does not point to a JDK; falling back to PATH lookup.\n",
            candidate.c_str());
    }

    const char* path = std::getenv("PATH");
    if (path == nullptr) return std::string();

    std::string pathStr(path);
    size_t start = 0;
    while (start <= pathStr.size()) {
        size_t pos = pathStr.find(':', start);
        std::string component;
        if (pos == std::string::npos) {
            component = pathStr.substr(start);
            start = pathStr.size() + 1;
        } else {
            component = pathStr.substr(start, pos - start);
            start = pos + 1;
        }
        if (component.empty()) continue;
        std::string javaExe = component + "/java";
        if (!fileIsExecutable(javaExe)) continue;

        // Resolve symlinks — many distros symlink /usr/bin/java to the
        // current alternative JDK installation.
        char resolved[PATH_MAX] = {};
        if (::realpath(javaExe.c_str(), resolved) == nullptr) {
            continue;
        }
        std::string resolvedStr(resolved);
        auto binPos = resolvedStr.rfind("/bin/java");
        if (binPos == std::string::npos) continue;
        return resolvedStr.substr(0, binPos);
    }
    return std::string();
}

std::string getSelfDir() {
    char buf[PATH_MAX] = {};
    ssize_t len = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len <= 0) return ".";
    buf[len] = '\0';
    std::string path(buf);
    auto pos = path.rfind('/');
    if (pos == std::string::npos) return ".";
    return path.substr(0, pos);
}

} // namespace

int main(int argc, char* argv[]) {
    std::string java_home = findJavaHome();
    if (java_home.empty()) {
        std::fprintf(stderr,
            "[GravitGuard] ERROR: JAVA_HOME is not set and `java` was not found in PATH.\n"
            "[GravitGuard] Please install Java 17+ and set JAVA_HOME.\n");
        return 1;
    }

    std::string self_dir = getSelfDir();
    std::string guard_lib = self_dir + "/libguard.so";

    if (!fileIsRegularReadable(guard_lib)) {
        // Also check ../lib/libguard.so for an installed layout.
        std::string alt = self_dir + "/../lib/libguard.so";
        if (fileIsRegularReadable(alt)) {
            guard_lib = alt;
        } else {
            std::fprintf(stderr, "[GravitGuard] ERROR: libguard.so not found at %s or %s\n",
                guard_lib.c_str(), alt.c_str());
            return 1;
        }
    }

    std::string java_bin = java_home + "/bin/java";
    if (!fileIsExecutable(java_bin)) {
        std::fprintf(stderr, "[GravitGuard] ERROR: %s is not executable.\n", java_bin.c_str());
        return 1;
    }

    // Construct argv for the JVM.
    std::vector<std::string> owned_args;
    owned_args.reserve(static_cast<size_t>(argc) + 2);
    owned_args.push_back(java_bin);
    owned_args.push_back(std::string("-agentpath:") + guard_lib);
    for (int i = 1; i < argc; ++i) {
        owned_args.emplace_back(argv[i]);
    }

    std::vector<char*> java_args;
    java_args.reserve(owned_args.size() + 1);
    for (auto& s : owned_args) {
        java_args.push_back(s.data());
    }
    java_args.push_back(nullptr);

    // Replace LD_PRELOAD so only our guard library is preloaded — strip any
    // attacker-controlled additions before exec.
    ::setenv("LD_PRELOAD", guard_lib.c_str(), 1);
    ::setenv("JAVA_HOME", java_home.c_str(), 1);
    // Refuse to forward LD_AUDIT.
    ::unsetenv("LD_AUDIT");

    ::execv(java_bin.c_str(), java_args.data());

    // execv only returns on failure.
    std::perror("[GravitGuard] execv failed");
    return 1;
}
