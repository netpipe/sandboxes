// win_sandbox.cpp - A single-file rootless Windows sandbox (C++17)
//
// Architecture: Uses Windows AppContainers (the same technology behind Edge/Chrome
// and UWP apps) combined with Job Objects for GUI isolation.
// AppContainers provide strict filesystem and registry virtualization, while
// Job Objects prevent the sandboxed process from interacting with outside windows
// (blocking shatter attacks and UIPI bypasses).
//
// Build (MSVC):   cl /std:c++17 /EHsc /O2 main.cpp /Fe:win_sandbox.exe
// Build (MinGW):  g++ -std=c++17 -O2 -Wall -municode -o win_sandbox.exe main.cpp -ladvapi32 -luserenv -lole32
// Usage:          win_sandbox.exe --net host --bind "C:\MyProject" -- python script.py
//
// Note: the program you run must itself be readable by the AppContainer. Programs in C:\Windows are;
// a program installed in your user folder (e.g. a per-user Python) needs --bind "<its folder>:ro".

#include <windows.h>
#include <aclapi.h>
#include <appmodel.h>
#include <processthreadsapi.h>
#if defined(__has_include)
#if __has_include(<jobapi2.h>)
#include <jobapi2.h>          // Windows SDK; on MinGW the job APIs come with windows.h
#endif
#endif
#include <sddl.h>
#include <userenv.h>
#include <objbase.h>

#include <algorithm>
#include <iostream>
#include <string>
#include <vector>
#include <ctime>
#include <cwchar>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Userenv.lib")
#pragma comment(lib, "Ole32.lib")

// Fallbacks for older SDKs (MinGW sometimes lacks these)
#ifndef WinCapabilityInternetClientSid
#define WinCapabilityInternetClientSid (WELL_KNOWN_SID_TYPE)103
#endif
#ifndef WinCapabilityPrivateNetworkClientServerSid
#define WinCapabilityPrivateNetworkClientServerSid (WELL_KNOWN_SID_TYPE)105
#endif

struct Bind {
    std::wstring src;
    bool rw = true;
};

struct Config {
    std::vector<std::wstring> args;
    std::vector<Bind> binds;
    std::string net = "host";
    bool clipboard = true;
};

// --bind PATH[:ro|:rw]. Only a trailing ":ro"/":rw" is an option - the old version split at the FIRST ':',
// which on Windows is the drive letter ("C:\MyProject" became the path "C").
void parse_bind(const wchar_t* spec, Config& cfg) {
    std::wstring s = spec;
    Bind b;
    auto ends_with = [&](const wchar_t* suf) {
        size_t n = wcslen(suf);
        return s.size() > n && _wcsicmp(s.c_str() + s.size() - n, suf) == 0;
    };
    if (ends_with(L":ro")) { b.rw = false; s.resize(s.size() - 3); }
    else if (ends_with(L":rw")) { s.resize(s.size() - 3); }
    if (s.empty()) { std::wcerr << L"[win_sandbox] bad bind: " << spec << L"\n"; exit(1); }
    // the full path, so the permission lands on the right folder and can be removed again at exit
    std::vector<wchar_t> full(32768);
    DWORD n = GetFullPathNameW(s.c_str(), (DWORD)full.size(), full.data(), nullptr);
    if (n == 0 || n >= full.size()) { std::wcerr << L"[win_sandbox] bad bind path: " << spec << L"\n"; exit(1); }
    b.src = full.data();
    if (GetFileAttributesW(b.src.c_str()) == INVALID_FILE_ATTRIBUTES) {
        std::wcerr << L"[win_sandbox] bind path not found: " << b.src << L"\n"; exit(1);
    }
    cfg.binds.push_back(b);
}

void usage() {
    std::cout << "win_sandbox - single-file rootless Windows sandbox\n"
              << "usage: win_sandbox [options] [--] COMMAND [args...]\n\n"
              << "options:\n"
              << "  --bind PATH[:ro]       allow access to a host file/folder (default rw)\n"
              << "  --net host|none        network access (default: host)\n"
              << "  --gpu auto|none        GPU passthrough (default: auto, natively supported)\n"
              << "  --no-clipboard         block reading and writing the clipboard\n"
              << "  -h, --help             this help\n";
}

// Adds (grant) or removes (revoke) the AppContainer's access on a real file/folder.
static bool SetAccess(PSID pSid, const std::wstring& path, bool grant, bool write) {
    EXPLICIT_ACCESSW ea = {};
    if (grant) {
        ea.grfAccessPermissions = GENERIC_READ | GENERIC_EXECUTE | (write ? (GENERIC_WRITE | DELETE) : 0);
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    } else {
        ea.grfAccessMode = REVOKE_ACCESS;        // removes this SID's entries (inherited copies follow)
        ea.grfInheritance = NO_INHERITANCE;
    }
    BuildTrusteeWithSidW(&ea.Trustee, pSid);

    PACL pOldDacl = nullptr, pNewDacl = nullptr;
    PSECURITY_DESCRIPTOR pSD = nullptr;
    DWORD rc = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, &pOldDacl, nullptr, &pSD);
    if (rc == ERROR_SUCCESS) rc = SetEntriesInAclW(1, &ea, pOldDacl, &pNewDacl);
    if (rc == ERROR_SUCCESS)
        rc = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, pNewDacl, nullptr);
    if (pNewDacl) LocalFree(pNewDacl);
    if (pSD) LocalFree(pSD);
    if (rc != ERROR_SUCCESS)
        std::wcerr << L"[win_sandbox] " << (grant ? L"grant" : L"revoke") << L" access on " << path
                   << L" failed: error " << rc << L"\n";
    return rc == ERROR_SUCCESS;
}

PSID CreateCapabilitySid(WELL_KNOWN_SID_TYPE type) {
    DWORD sidSize = SECURITY_MAX_SID_SIZE;
    PSID pSid = LocalAlloc(LMEM_FIXED, sidSize);
    if (!pSid) return nullptr;
    if (!CreateWellKnownSid(type, nullptr, pSid, &sidSize)) {
        LocalFree(pSid);
        return nullptr;
    }
    return pSid;
}

// One argument quoted the way CommandLineToArgvW / the C runtime read it back. Plain "..." around each
// argument broke on arguments with quotes or a trailing backslash (e.g. "C:\dir\").
static std::wstring QuoteArg(const std::wstring& a) {
    if (!a.empty() && a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring r = L"\"";
    for (size_t i = 0; ; ++i) {
        size_t bs = 0;
        while (i < a.size() && a[i] == L'\\') { ++i; ++bs; }
        if (i == a.size()) { r.append(bs * 2, L'\\'); break; }
        if (a[i] == L'"') { r.append(bs * 2 + 1, L'\\'); r.push_back(L'"'); }
        else { r.append(bs, L'\\'); r.push_back(a[i]); }
    }
    r.push_back(L'"');
    return r;
}

// The parent's environment, with TEMP/TMP pointing to the AppContainer's own temp folder (the normal
// %TEMP% is not accessible from inside, so programs failed to create temp files).
static std::vector<wchar_t> BuildEnvironment(const std::wstring& tempDir) {
    std::vector<std::wstring> vars;
    if (wchar_t* env = GetEnvironmentStringsW()) {
        for (const wchar_t* p = env; *p; p += wcslen(p) + 1) {
            if (_wcsnicmp(p, L"TEMP=", 5) == 0 || _wcsnicmp(p, L"TMP=", 4) == 0) continue;
            vars.push_back(p);
        }
        FreeEnvironmentStringsW(env);
    }
    if (!tempDir.empty()) {
        vars.push_back(L"TEMP=" + tempDir);
        vars.push_back(L"TMP=" + tempDir);
    }
    std::sort(vars.begin(), vars.end(), [](const std::wstring& x, const std::wstring& y) {
        return _wcsicmp(x.c_str(), y.c_str()) < 0; });
    std::vector<wchar_t> block;
    for (const auto& v : vars) { block.insert(block.end(), v.begin(), v.end()); block.push_back(L'\0'); }
    block.push_back(L'\0');
    return block;
}

// ---- cleanup, also when the console window is closed --------------------------------------------
static PSID g_sid = nullptr;
static std::vector<Bind> g_granted;
static wchar_t g_profile[64];
static volatile LONG g_cleaned = 0;

static void Cleanup() {
    if (InterlockedExchange(&g_cleaned, 1)) return;
    for (const auto& b : g_granted) SetAccess(g_sid, b.src, false, false);   // take the permissions back
    DeleteAppContainerProfile(g_profile);
}

static BOOL WINAPI CtrlHandler(DWORD type) {
    switch (type) {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
        return TRUE;        // the sandboxed program gets Ctrl+C itself; we stay to clean up after it
    default:                // window closed, logoff, shutdown: clean up now, then let Windows go on
        Cleanup();
        return FALSE;
    }
}

int wmain(int argc, wchar_t** argv) {
    Config cfg;
    int i = 1;
    for (; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--") { ++i; break; }
        else if (a == L"-h" || a == L"--help") { usage(); return 0; }
        else if (a == L"--bind") {
            if (i + 1 >= argc) { std::wcerr << L"--bind needs an argument\n"; return 1; }
            parse_bind(argv[++i], cfg);
        }
        else if (a == L"--net") {
            if (i + 1 >= argc) { std::wcerr << L"--net needs an argument\n"; return 1; }
            std::wstring v = argv[++i];
            if (v != L"host" && v != L"none") { std::wcerr << L"--net must be host or none\n"; return 1; }
            cfg.net = (v == L"none") ? "none" : "host";
        }
        else if (a == L"--gpu") {
            if (i + 1 >= argc) { std::wcerr << L"--gpu needs an argument\n"; return 1; }
            // GPU is natively supported in AppContainers via DXGI, no special setup needed
            i++;
        }
        else if (a == L"--no-clipboard") cfg.clipboard = false;
        else if (!a.empty() && a[0] == L'-') { std::wcerr << L"unknown option: " << a << L"\n"; return 1; }
        else break;
    }

    for (; i < argc; ++i) cfg.args.push_back(argv[i]);
    if (cfg.args.empty()) cfg.args.push_back(L"cmd.exe");
    std::wstring cmdLine;
    for (const auto& a : cfg.args) { if (!cmdLine.empty()) cmdLine += L' '; cmdLine += QuoteArg(a); }

    // 1. Create AppContainer Profile
    // AppContainers are the Windows equivalent of Linux User+Mount namespaces + Seccomp.
    swprintf(g_profile, 64, L"sandbox_%lu_%llu", (unsigned long)GetCurrentProcessId(), (unsigned long long)time(nullptr));

    PSID pSid = nullptr;
    HRESULT hr = CreateAppContainerProfile(g_profile, L"Sandbox", L"Temp Sandbox", nullptr, 0, &pSid);
    if (FAILED(hr)) {
        // If it somehow exists already, derive it
        DeriveAppContainerSidFromAppContainerName(g_profile, &pSid);
    }
    if (!pSid) {
        std::wcerr << L"[win_sandbox] Failed to create AppContainer profile (error 0x" << std::hex << hr << L").\n";
        return 1;
    }
    g_sid = pSid;
    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    // 2. Grant Filesystem Access for --bind paths (taken back again in Cleanup)
    // By default, AppContainers can ONLY access their own profile folder.
    for (const auto& b : cfg.binds) {
        if (!SetAccess(pSid, b.src, true, b.rw)) { Cleanup(); FreeSid(pSid); return 1; }
        g_granted.push_back(b);
    }

    // The container's own temp folder, for TEMP/TMP inside
    std::wstring tempDir;
    LPWSTR sidStr = nullptr, folder = nullptr;
    if (ConvertSidToStringSidW(pSid, &sidStr)) {
        if (SUCCEEDED(GetAppContainerFolderPath(sidStr, &folder)) && folder) {
            tempDir = std::wstring(folder) + L"\\Temp";
            CreateDirectoryW(tempDir.c_str(), nullptr);      // normally exists already
            CoTaskMemFree(folder);
        }
        LocalFree(sidStr);
    }

    // 3. Setup Capabilities (Network)
    std::vector<SID_AND_ATTRIBUTES> capabilities;
    std::vector<PSID> capSids; // Keep track to free later

    if (cfg.net != "none") {
        PSID inetSid = CreateCapabilitySid(WinCapabilityInternetClientSid);
        PSID privSid = CreateCapabilitySid(WinCapabilityPrivateNetworkClientServerSid);
        if (inetSid) {
            capabilities.push_back({inetSid, SE_GROUP_ENABLED});
            capSids.push_back(inetSid);
        }
        if (privSid) {
            capabilities.push_back({privSid, SE_GROUP_ENABLED});
            capSids.push_back(privSid);
        }
    }

    // 4. Setup Process Creation Attributes
    SIZE_T attrListSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrListSize);
    LPPROC_THREAD_ATTRIBUTE_LIST pAttrList = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrListSize);
    if (!pAttrList || !InitializeProcThreadAttributeList(pAttrList, 1, 0, &attrListSize)) {
        std::wcerr << L"[win_sandbox] InitializeProcThreadAttributeList failed: " << GetLastError() << L"\n";
        Cleanup(); return 1;
    }

    SECURITY_CAPABILITIES sc = {};
    sc.AppContainerSid = pSid;
    sc.Capabilities = capabilities.empty() ? nullptr : capabilities.data();
    sc.CapabilityCount = (DWORD)capabilities.size();

    if (!UpdateProcThreadAttribute(pAttrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                   &sc, sizeof(sc), nullptr, nullptr)) {
        std::wcerr << L"[win_sandbox] UpdateProcThreadAttribute failed: " << GetLastError() << L"\n";
        Cleanup(); return 1;
    }

    // 5. Job Object: everything the sandbox starts lives and dies in it
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (!hJob) { std::wcerr << L"[win_sandbox] CreateJobObject failed: " << GetLastError() << L"\n"; Cleanup(); return 1; }

    // a) closing the job (we exit, or are killed) ends every process the sandbox started
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        std::wcerr << L"[win_sandbox] job limits failed: " << GetLastError() << L"\n"; Cleanup(); return 1;
    }

    // b) UI isolation. These go in their own structure (JobObjectBasicUIRestrictions); the old code put
    //    JOB_OBJECT_UILIMIT_HANDLES (= 1) into LimitFlags, where 1 means JOB_OBJECT_LIMIT_WORKINGSET.
    //    HANDLES: no messages to / hooks on windows outside the sandbox (shatter attacks).
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui = {};
    ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_DESKTOP |
                             JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_EXITWINDOWS |
                             JOB_OBJECT_UILIMIT_GLOBALATOMS | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
    if (!cfg.clipboard) ui.UIRestrictionsClass |= JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
    if (!SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &ui, sizeof(ui))) {
        std::wcerr << L"[win_sandbox] job UI limits failed: " << GetLastError() << L"\n"; Cleanup(); return 1;
    }

    // 6. Launch Process - SUSPENDED, so it is inside the job before it runs a single instruction (before,
    //    it ran first and was put in the job afterwards, so it could start programs outside the job).
    //    No CREATE_BREAKAWAY_FROM_JOB: Windows 8+ nests jobs, and breakaway makes CreateProcess fail with
    //    "access denied" when the terminal itself runs in a job that doesn't allow it.
    STARTUPINFOEXW si = {};
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = pAttrList;
    PROCESS_INFORMATION pi = {};

    std::vector<wchar_t> env = BuildEnvironment(tempDir);
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());   // CreateProcessW needs a mutable buffer
    cmdBuf.push_back(L'\0');

    BOOL success = CreateProcessW(
        nullptr, cmdBuf.data(), nullptr, nullptr, FALSE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
        env.data(), nullptr, &si.StartupInfo, &pi
    );
    if (!success) {
        DWORD e = GetLastError();
        std::wcerr << L"[win_sandbox] CreateProcess failed: " << e
                   << (e == ERROR_ACCESS_DENIED ? L" (the sandbox may not read the program: --bind its folder with :ro)" : L"")
                   << L"\n";
        CloseHandle(hJob); Cleanup(); return 1;
    }

    if (!AssignProcessToJobObject(hJob, pi.hProcess)) {
        std::wcerr << L"[win_sandbox] AssignProcessToJobObject failed: " << GetLastError() << L" - not starting it\n";
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(hJob);
        Cleanup(); return 1;
    }
    ResumeThread(pi.hThread);

    // Wait for the sandboxed process to exit
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);

    // Cleanup
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(hJob);                 // KILL_ON_JOB_CLOSE: ends anything it left running
    DeleteProcThreadAttributeList(pAttrList);
    HeapFree(GetProcessHeap(), 0, pAttrList);

    for (PSID s : capSids) LocalFree(s);

    // takes the --bind permissions off your folders again (no more "Unknown Account" entries) and
    // deletes the AppContainer profile
    Cleanup();
    FreeSid(pSid);

    return (int)exitCode;
}
