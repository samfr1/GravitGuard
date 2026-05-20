#include "guard_linux.h"
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <signal.h>
#include <dlfcn.h>
#include <link.h>

// Lightweight LD_PRELOAD / LD_AUDIT sanity check. These environment
// variables are the canonical "shim a library into the process" knobs on
// Linux; if anything other than our own libguard.so is on LD_PRELOAD (or
// LD_AUDIT is non-empty at all), refuse to run.
bool checkEnvironmentSafety() {
    const char* ld_preload = std::getenv("LD_PRELOAD");
    if (ld_preload != nullptr && ld_preload[0] != '\0') {
        std::string preload(ld_preload);
        // LD_PRELOAD may be ':' or space-separated according to ld.so(8).
        // Try ':' first; if no ':' present treat whole string as one entry.
        auto check_token = [](std::string_view item) -> bool {
            if (item.empty()) return true;
            // Allow our guard library itself.
            if (item.find("libguard") != std::string_view::npos) return true;
            // Allow system library paths.
            auto starts_with = [&](const char* p) {
                std::string_view sv(p);
                return item.size() >= sv.size()
                    && item.compare(0, sv.size(), sv) == 0;
            };
            if (starts_with("/lib/")) return true;
            if (starts_with("/lib64/")) return true;
            if (starts_with("/usr/lib/")) return true;
            if (starts_with("/usr/lib64/")) return true;
            if (starts_with("/usr/local/lib/")) return true;
            return false;
        };

        std::string current;
        auto flush = [&]() -> bool {
            // Trim whitespace.
            size_t b = 0, e = current.size();
            while (b < e && (current[b] == ' ' || current[b] == '\t')) ++b;
            while (e > b && (current[e-1] == ' ' || current[e-1] == '\t')) --e;
            std::string_view view(current.data() + b, e - b);
            current.clear();
            return check_token(view);
        };

        for (char c : preload) {
            if (c == ':' || c == ' ' || c == '\t') {
                if (!flush()) return false;
            } else {
                current.push_back(c);
            }
        }
        if (!current.empty()) {
            if (!flush()) return false;
        }
    }

    const char* ld_audit = std::getenv("LD_AUDIT");
    if (ld_audit != nullptr && ld_audit[0] != '\0') {
        // LD_AUDIT should never be set in a normal Minecraft launch.
        return false;
    }

    return true;
}

// Called during initialization to verify environment.
void validateEnvironment() {
    if (!checkEnvironmentSafety()) {
        std::fprintf(stderr, "[GravitGuard] Suspicious environment detected. Terminating.\n");
        ::kill(::getpid(), SIGKILL);
        ::_exit(1);
    }
}
