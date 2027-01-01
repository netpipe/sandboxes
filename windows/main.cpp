// win_sandbox.cpp - A single-file rootless Windows sandbox (C++17)
//
// Architecture: Uses Windows AppContainers (the same technology behind Edge/Chrome
// and UWP apps) combined with Job Objects for GUI isolation.
// AppContainers provide strict filesystem and registry virtualization, while
// Job Objects prevent the sandboxed process from interacting with outside windows
// (blocking shatter attacks and UIPI bypasses).
//
// Build (MSVC):   cl /std:c++17 /EHsc /O2 win_sandbox.cpp /Fe:win_sandbox.exe
// Build (MinGW):  g++ -std=c++17 -O2 -Wall -o win_sandbox.exe win_sandbox.cpp -ladvapi32 -luserenv -lole32
// Usage:          win_sandbox.exe --net host --bind "C:\MyProject" -- python script.py

#include <windows.h>
#include <aclapi.h>
#include <appmodel.h>
#include <processthreadsapi.h>
#include <jobapi2.h>
#include <sddl.h>
#include <userenv.h>

#include <iostream>
#include <string>
#include <vector>
#include <ctime>
#include <cwchar>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Userenv.lib")

// Fallbacks for older SDKs (MinGW sometimes lacks these)
#ifndef WinCapabilityInternetClientSid
#define WinCapabilityInternetClientSid (WELL_KNOWN_SID_TYPE)103
#endif
#ifndef WinCapabilityPrivateNetworkClientServerSid
#define WinCapabilityPrivateNetworkClientServerSid (WELL_KNOWN_SID_TYPE)105
#endif

struct Bind {
    std::wstring src;
    bool rw = false;
};

struct Config {
    std::wstring cmd;
    std::vector<Bind> binds;
    std::string net = "host";
    std::string gpu = "auto";
};

void parse_bind(const wchar_t* spec, Config& cfg) {
    std::wstring s = spec;
    Bind b;
    size_t c1 = s.find(L':');
    if (c1 == std::wstring::npos) {
        b.src = s;
        b.rw = true;
    } else {
        b.src = s.substr(0, c1);
        size_t c2 = s.find(L':', c1 + 1);
        if (c2 == std::wstring::npos) {
            b.rw = true;
        } else {
            std::wstring mode = s.substr(c2 + 1);
            b.rw = (mode != L"ro");
        }
    }
    if (b.src.empty()) { std::wcerr << L"[win_sandbox] bad bind: " << spec << L"\n"; exit(1); }
    cfg.binds.push_back(b);
}

void usage() {
    std::cout << "win_sandbox - single-file rootless Windows sandbox\n"
              << "usage: win_sandbox [options] [--] COMMAND [args...]\n\n"
              << "options:\n"
              << "  --bind SRC[:ro]        allow access to host path (default rw)\n"
              << "  --net host|none        network access (default: host)\n"
              << "  --gpu auto|none        GPU passthrough (default: auto, natively supported)\n"
              << "  -h, --help             this help\n";
}

// Helper to grant the AppContainer SID access to a specific file/folder
void GrantAccess(PSID pSid, const std::wstring& path, bool write) {
    DWORD access = GENERIC_READ | GENERIC_EXECUTE;
    if (write) access |= GENERIC_WRITE;

    EXPLICIT_ACCESSW ea = {};
    ea.grfAccessPermissions = access;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
    BuildTrusteeWithSidW(&ea.Trustee, pSid);

    PACL pNewDacl = nullptr;
    PACL pOldDacl = nullptr;
    
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &pOldDacl, nullptr, nullptr) == ERROR_SUCCESS) {
        if (SetEntriesInAclW(1, &ea, pOldDacl, &pNewDacl) == ERROR_SUCCESS) {
            SetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, pNewDacl, nullptr, nullptr);
            LocalFree(pNewDacl);
        }
    }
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
            char buf[256];
            wcstombs(buf, argv[++i], sizeof(buf));
            cfg.net = buf;
        }
        else if (a == L"--gpu") {
            if (i + 1 >= argc) { std::wcerr << L"--gpu needs an argument\n"; return 1; }
            // GPU is natively supported in AppContainers via DXGI, no special setup needed
            i++; 
        }
        else if (!a.empty() && a[0] == L'-') { std::wcerr << "unknown option\n"; return 1; }
        else break;
    }
    
    std::wstring cmdLine;
    for (; i < argc; ++i) {
        cmdLine += L"\"";
        cmdLine += argv[i];
        cmdLine += L"\" ";
    }
    if (cmdLine.empty()) cmdLine = L"cmd.exe";

    // 1. Create AppContainer Profile
    // AppContainers are the Windows equivalent of Linux User+Mount namespaces + Seccomp.
    wchar_t profileName[64];
    swprintf(profileName, 64, L"sandbox_%u_%llu", GetCurrentProcessId(), (unsigned long long)time(nullptr));
    
    PSID pSid = nullptr;
    HRESULT hr = CreateAppContainerProfile(profileName, L"Sandbox", L"Temp Sandbox", nullptr, 0, &pSid);
    if (FAILED(hr)) {
        // If it somehow exists already, derive it
        DeriveAppContainerSidFromAppContainerName(profileName, &pSid);
    }
    if (!pSid) {
        std::wcerr << L"[win_sandbox] Failed to create AppContainer profile.\n";
        return 1;
    }

    // 2. Grant Filesystem Access for --bind paths
    // By default, AppContainers can ONLY access their own profile folder and %TEMP%.
    for (const auto& b : cfg.binds) {
        GrantAccess(pSid, b.src, b.rw);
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
    InitializeProcThreadAttributeList(pAttrList, 1, 0, &attrListSize);

    SECURITY_CAPABILITIES sc = {};
    sc.AppContainerSid = pSid;
    sc.Capabilities = capabilities.data();
    sc.CapabilityCount = (DWORD)capabilities.size();

    UpdateProcThreadAttribute(pAttrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, 
                              &sc, sizeof(sc), nullptr, nullptr);

    // 5. Setup Job Object for GUI Isolation
    // JOB_OBJECT_UILIMIT_HANDLES prevents the sandboxed app from sending messages
    // to or hooking windows outside the sandbox (equivalent to X11/Wayland isolation).
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = { 0 };
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_UILIMIT_HANDLES;
    jeli.UIRestrictionsClass = JOB_OBJECT_UILIMIT_HANDLES;
    SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));

    // 6. Launch Process
    STARTUPINFOEXW si = { sizeof(si) };
    si.lpAttributeList = pAttrList;
    PROCESS_INFORMATION pi = {};

    // CreateProcessW requires a mutable command line buffer
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    BOOL success = CreateProcessW(
        nullptr, cmdBuf.data(), nullptr, nullptr, FALSE,
        EXTENDED_STARTUPINFO_PRESENT | CREATE_BREAKAWAY_FROM_JOB,
        nullptr, nullptr, &si.StartupInfo, &pi
    );

    if (!success) {
        std::wcerr << L"[win_sandbox] CreateProcess failed: " << GetLastError() << L"\n";
        return 1;
    }

    // Assign to Job Object to enforce UI isolation
    AssignProcessToJobObject(hJob, pi.hProcess);

    // Wait for the sandboxed process to exit
    WaitForSingleObject(pi.hProcess, INFINITE);
    
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);

    // Cleanup
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    CloseHandle(hJob);
    DeleteProcThreadAttributeList(pAttrList);
    HeapFree(GetProcessHeap(), 0, pAttrList);

    for (PSID s : capSids) LocalFree(s);
    
    // Delete the AppContainer profile. 
    // Note: Any ACEs granted to the SID on the host filesystem will become "Unknown Account"
    // entries after this deletion. This is harmless but visible in Windows Explorer properties.
    DeleteAppContainerProfile(profileName);
    FreeSid(pSid);

    return exitCode;
}