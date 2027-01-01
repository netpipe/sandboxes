// mac_sandbox.cpp — a single-file rootless macOS sandbox (C++17)
//
// Build:  g++ -std=c++17 -O2 -Wall -o mac_sandbox mac_sandbox.cpp
// Usage:  ./mac_sandbox --net host --gpu auto --bind "$PWD" -- /bin/sh

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pwd.h>
#include <cstdint>

// Apple considers these APIs deprecated in favor of the App Sandbox [[24]].
// As a result, the declarations are often missing from newer macOS SDK headers [[9]].
// However, the functions are still exported by the system library and remain fully functional [[19]].
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
extern "C" {
    #include <sandbox.h>
    int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf);
    void sandbox_free_error(char *errorbuf);
}
#pragma GCC diagnostic pop

struct Bind {
    std::string src;
    bool rw = false;
};

struct Config {
    std::vector<std::string> cmd;
    std::vector<Bind> binds;
    std::string net = "host";       // host | none
    std::string gpu = "auto";       // auto | none
    bool seccomp = false;
};

void parse_bind(const char* spec, Config& cfg) {
    std::string s = spec;
    Bind b;
    size_t c1 = s.find(':');
    if (c1 == std::string::npos) {
        b.src = s;
    } else {
        b.src = s.substr(0, c1);
        size_t c2 = s.find(':', c1 + 1);
        if (c2 == std::string::npos) {
            b.rw = true; // default rw
        } else {
            if (s.substr(c2 + 1) == "ro") b.rw = false;
            else b.rw = true;
        }
    }
    if (b.src.empty()) { std::cerr << "[mac_sandbox] bad bind: " << spec << "\n"; exit(1); }
    cfg.binds.push_back(b);
}

void usage() {
    std::cout << "mac_sandbox - single-file rootless macOS sandbox\n"
              << "usage: mac_sandbox [options] [--] COMMAND [args...]\n\n"
              << "options:\n"
              << "  --bind SRC[:ro]        allow access to host path (default rw)\n"
              << "  --net host|none        network access (default: host)\n"
              << "  --gpu auto|none        GPU/WindowServer access (default: auto)\n"
              << "  --seccomp              restrict syscalls/mach ports further\n"
              << "  -h, --help             this help\n";
}

int main(int argc, char** argv) {
    Config cfg;
    int i = 1;
    for (; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--") { ++i; break; }
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (a == "--seccomp") cfg.seccomp = true;
        else if (a == "--bind") { 
            if (i + 1 >= argc) { std::cerr << "--bind needs an argument\n"; return 1; }
            parse_bind(argv[++i], cfg); 
        }
        else if (a == "--net") {
            if (i + 1 >= argc) { std::cerr << "--net needs an argument\n"; return 1; }
            cfg.net = argv[++i];
        }
        else if (a == "--gpu") {
            if (i + 1 >= argc) { std::cerr << "--gpu needs an argument\n"; return 1; }
            cfg.gpu = argv[++i];
        }
        else if (!a.empty() && a[0] == '-') { std::cerr << "unknown option: " << a << "\n"; return 1; }
        else break;
    }
    for (; i < argc; ++i) cfg.cmd.push_back(argv[i]);
    if (cfg.cmd.empty()) cfg.cmd.push_back("/bin/sh");

    // 1. Prepare Sandbox Profile (Scheme)
    std::string profile = "(version 1)\n(deny default)\n";

    // Essential system reads (dyld, basic libs)
    profile += "(allow file-read* (subpath \"/System\"))\n";
    profile += "(allow file-read* (subpath \"/usr/lib\"))\n";
    profile += "(allow file-read* (subpath \"/usr/bin\"))\n";
    profile += "(allow file-read* (subpath \"/usr/share\"))\n";
    profile += "(allow file-read* (subpath \"/bin\"))\n";
    profile += "(allow file-read* (subpath \"/sbin\"))\n";
    profile += "(allow file-read* (subpath \"/private/var/db/dyld\"))\n";
    profile += "(allow file-read* (subpath \"/private/etc\"))\n";

    // Process capabilities
    profile += "(allow process-exec)\n";
    profile += "(allow process-fork)\n";
    profile += "(allow sysctl-read)\n";
    profile += "(allow signal (target same-sandbox))\n";
    
    // Shared Memory (often needed for GUI apps and IPC)
    profile += "(allow ipc-posix-shm)\n";
    profile += "(allow ipc-posix-sem)\n";

    // Networking
    if (cfg.net == "none") {
        profile += "(deny network*)\n";
    } else {
        profile += "(allow network*)\n";
    }

    // GPU / WindowServer / Metal 
    if (cfg.gpu != "none") {
        profile += "(allow iokit-open)\n";
        profile += "(allow mach-lookup\n";
        profile += "    (global-name \"com.apple.windowserver.active\")\n";
        profile += "    (global-name \"com.apple.windowserver\")\n";
        profile += "    (global-name \"com.apple.coreservices.launchservicesd\")\n";
        profile += "    (global-name \"com.apple.cfnetwork.AuthBrokerAgent\")\n";
        profile += "    (global-name \"com.apple.hiservices-xpcservice\")\n";
        profile += "    (global-name \"com.apple.lsd.mapdb\")\n";
        profile += "    (global-name \"com.apple.coredrag\")\n";
        profile += "    (global-name \"com.apple.fonts\")\n";
        profile += ")\n";
    }

    // Temp directories (needed by many apps, dyld, etc)
    profile += "(allow file-read* file-write* (subpath \"/private/tmp\"))\n";
    profile += "(allow file-read* file-write* (subpath \"/private/var/tmp\"))\n";
    profile += "(allow file-read* file-write* (subpath \"/private/var/folders\"))\n";

    // 2. Setup Parameters Array
    std::vector<std::string> param_keys;
    std::vector<std::string> param_vals;

    // Add user binds
    for (size_t j = 0; j < cfg.binds.size(); ++j) {
        std::string key = "BIND_" + std::to_string(j);
        param_keys.push_back(key);
        param_vals.push_back(cfg.binds[j].src);

        profile += "(allow file-read* (subpath (param \"" + key + "\")))\n";
        if (cfg.binds[j].rw) {
            profile += "(allow file-write* (subpath (param \"" + key + "\")))\n";
        }
    }

    // Home directory (read-only by default, or add a --bind for rw)
    const char* home = getenv("HOME");
    if (home) {
        param_keys.push_back("HOME_DIR");
        param_vals.push_back(home);
        profile += "(allow file-read* (subpath (param \"HOME_DIR\")))\n";
    }

    // Seccomp equivalent (deny specific dangerous syscalls/mach ports)
    if (cfg.seccomp) {
        profile += "(deny process-info-setcontrol)\n";
        profile += "(deny nvram*)\n";
        profile += "(deny set*uid)\n";
        profile += "(deny set*gid)\n";
        profile += "(deny system-chud*)\n";
    }

    // 3. Initialize Sandbox
    std::vector<const char*> params;
    for (size_t j = 0; j < param_keys.size(); ++j) {
        params.push_back(param_keys[j].c_str());
        params.push_back(param_vals[j].c_str());
    }
    params.push_back(nullptr);

    char* errorbuf = nullptr;
    // sandbox_init_with_parameters applies the sandbox to the CURRENT process.
    int rc = sandbox_init_with_parameters(profile.c_str(), 0, params.data(), &errorbuf);
    if (rc != 0) {
        std::cerr << "[mac_sandbox] sandbox_init failed: " << (errorbuf ? errorbuf : "unknown error") << "\n";
        if (errorbuf) sandbox_free_error(errorbuf);
        return 1;
    }

    // 4. Execute target
    std::vector<char*> av;
    for (const auto& s : cfg.cmd) av.push_back(const_cast<char*>(s.c_str()));
    av.push_back(nullptr);

    execvp(av[0], av.data());
    std::cerr << "[mac_sandbox] exec failed: " << strerror(errno) << "\n";
    return 127;
}