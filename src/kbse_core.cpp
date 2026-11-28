#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "kblog.h"
#include "PluginAPI.h"
#include "HookHelpers.h"


// ── KBSE Core version ───────────────────────────────────────────────────────
// The "current kbse_core version". This is distinct from the interface version
// (kbse->kbseVersion); each core release bumps this. Plugins declare the core
// version they were built/adapted for (KBSE_DLL_ADAPT_VERSION, exported via
// KBSEPlugin_AdaptVersion); the core runs a unified startup version check
// against this constant (see CheckPluginCoreVersion).
#define KBSE_CORE_VERSION 18

// Interface to query the current kbse_core version at runtime.
static UInt32 CoreGetCoreVersion() {
    return KBSE_CORE_VERSION;
}

static HMODULE g_thisModule = NULL;

// ── version.dll proxy layer ────────────────────────────────────────────────
// The SAME object file builds two artifacts:
//   * kbse.dll     — plain injected core (loader route), no export table;
//   * version.dll  — the proxy core, loaded by the OS loader because the
//                    host's LuaIDE.dll statically imports version.dll.
// This block forwards the union of every Windows version.dll export set
// (XP=12, Vista/7/8=16, Win10/11=17) to the REAL system DLL resolved from
// GetSystemDirectoryA (32-bit process -> SysWOW64). An export missing in the
// real DLL (e.g. GetFileVersionInfoByHandle on XP) degrades to "return 0".
//
// Coexistence (see the mutex guard below): when BOTH a version.dll proxy and
// the loader-injected kbse.dll are present, the named-mutex guard picks the one
// that owns init. The other instance stays inert for hooks/plugins, but still
// runs DoForwardInit() so its exported fwd_* stubs resolve to the real DLL.
static HMODULE g_realVersionDll = NULL;

static void InitForwarders();
static void DoForwardInit() {
    if (g_realVersionDll) return;
    char sysDir[MAX_PATH];
    GetSystemDirectoryA(sysDir, MAX_PATH);
    char dllPath[MAX_PATH];
    snprintf(dllPath, MAX_PATH, "%s\\version.dll", sysDir);
    g_realVersionDll = LoadLibraryA(dllPath);
    KBLog("KBSE Core: real version.dll at 0x%p", g_realVersionDll);
    if (!g_realVersionDll) return;
    InitForwarders();
}

// ---- Named-mutex double-load guard ---------------------------------------
// Core is a plain DLL (kbse.dll) injected by kbse_loader.exe. If a second core
// copy initialises in the same process (e.g. a leftover version.dll proxy next
// to the new kbse.dll), only the FIRST runs the real init; the second logs and
// bails out before installing hooks or scanning plugins. The secondary path
// still calls DoForwardInit() (see above) so the forwarded exports keep working.
//
// Namespace: Local\ (per-session). A Global\ name is not needed — the guard
// only ever covers one process/session — and it would let one user's running
// game make a *different* user's core silently skip init on the same machine.
//
// SetLastError(0) first: CreateMutexA is only documented to set
// ERROR_ALREADY_EXISTS on a real collision; the no-collision case is not
// documented to clear a stale value, and LoadLibraryA (exactly how kbse.dll
// arrives in the process) is measured to leave ERROR_ALREADY_EXISTS behind.
static HANDLE g_coreMutex = NULL;
static bool   g_coreSecondary = false;  // another core already owns init

static bool AcquireCoreMutex() {
    if (g_coreMutex || g_coreSecondary) return !g_coreSecondary;
    SetLastError(0);
    char name[128];
    snprintf(name, sizeof(name), "Local\\KBSE_core_%s", kbse_host::VariantName());
    g_coreMutex = CreateMutexA(NULL, FALSE, name);
    if (g_coreMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        g_coreSecondary = true;
        KBLog("KBSE Core: second core instance (%s) detected - skipping init", name);
        return false;
    }
    return true;
}

// ── Build fingerprint + version-skew guard (KBSE_BUILD_ID) ─────────────────
// The core source is built TWICE per release (version.dll proxy + kbse.dll
// loader route) from this same file. Both must come from the same build run, so
// both carry the same fingerprint of the core source set, injected by the build
// script as /DKBSE_BUILD_ID=\"<fp>\".
//
// An install that updates only ONE of the two artifacts leaves two DIFFERENT
// cores in the same process. The named mutex above makes only one of them
// initialise -- but the stale one is still a latent hazard and the user
// otherwise gets no signal at all. So: compare the sibling artifact's marker at
// startup, and on a REAL mismatch tell the user to reinstall the latest
// complete release, then exit.
//
// Deliberately NOT in DllMain: CreateFileA + MessageBox* are not loader-lock
// safe. It runs on the lazy plugin-scan thread, which only the PRIMARY instance
// ever starts -- the secondary instance returns from DllMain before that.
#ifndef KBSE_BUILD_ID
#define KBSE_BUILD_ID "dev"
#endif

// "KBSE_BUILD_ID:" + id -- kept in the image by the check below, and plainly
// visible in the binary so an operator can see which build an artifact is.
static const char kBuildIdMarker[] = "KBSE_BUILD_ID:" KBSE_BUILD_ID;
static const char kBuildIdPrefix[] = "KBSE_BUILD_ID:";

// A build id is a plain token (fingerprint hex, or the "dev" default).
static bool IsBuildIdChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '_' || c == '-' || c == '.';
}

// Copy the id following "KBSE_BUILD_ID:" in buf into out. The id ends at a NUL,
// CR/LF or a quote and must be a plain token. False when no marker carrying a
// plausible id is present.
//
// Must NOT stop at the FIRST prefix occurrence. The same translation unit also
// embeds the bare prefix literal ("KBSE_BUILD_ID:") and the log format strings
// ("KBSE_BUILD_ID:%s -> ..."), and .rdata order decides which of them the byte
// scan meets first. Taking the first hit would let an id-less prefix read as
// "no build id", or a format string read as a different id -- either way a
// mismatch + ExitProcess(1) on a perfectly consistent install. Skip every
// unusable hit and keep scanning for the real marker.
static bool ExtractBuildId(const char* buf, DWORD size, char* out, DWORD outSize) {
    out[0] = 0;
    const DWORD prefixLen = (DWORD)(sizeof(kBuildIdPrefix) - 1);
    if (!buf || size <= prefixLen) return false;
    for (DWORD i = 0; i + prefixLen < size; i++) {
        if (memcmp(buf + i, kBuildIdPrefix, prefixLen) != 0) continue;
        DWORD j = i + prefixLen;
        DWORD n = 0;
        bool ok = true;
        for (;;) {
            if (j >= size) { ok = false; break; }        // ran off the buffer
            char c = buf[j];
            if (c == 0 || c == '\r' || c == '\n' || c == '"') break;  // terminator
            if (!IsBuildIdChar(c)) { ok = false; break; }             // e.g. "%s -> ..."
            if (n + 1 >= outSize) { ok = false; break; }              // too long to be an id
            out[n++] = c;
            j++;
        }
        if (ok && n > 0) { out[n] = 0; return true; }
        out[0] = 0;   // unusable hit -> keep scanning
    }
    return false;
}

// Bounded, allocation-free scan of the sibling artifact for its marker. Reads
// in 16 KB chunks, carrying over the last (prefixLen-1) bytes so a marker
// straddling a chunk boundary is still found.
static bool ReadSiblingBuildId(const char* path, char* out, DWORD outSize) {
    out[0] = 0;
    HANDLE h = CreateFileA(path, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool found = false;
    __try {
        const DWORD kChunk = 16 * 1024;
        const DWORD kKeep  = (DWORD)(sizeof(kBuildIdPrefix) - 1);
        char buf[kChunk + 32];
        DWORD carry = 0;
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(h, buf + carry, kChunk, &got, NULL) || got == 0) break;
            DWORD avail = carry + got;
            if (ExtractBuildId(buf, avail, out, outSize)) { found = true; break; }
            DWORD keep = avail < kKeep ? avail : kKeep;
            memmove(buf, buf + avail - keep, keep);
            carry = keep;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        found = false;
        out[0] = 0;
    }
    CloseHandle(h);
    return found;
}

static void ReportCoreBuildSkew(const char* sibLeaf, const char* sibId) {
    // Log FIRST: the log line must survive even if the box cannot be shown or
    // the user dismisses it without reading.
    if (sibId && sibId[0])
        KBLog("KBSE Core: BUILD SKEW - own %s, sibling %s has KBSE_BUILD_ID:%s -> exiting",
              kBuildIdMarker, sibLeaf, sibId);
    else
        KBLog("KBSE Core: BUILD SKEW - own %s, sibling %s has no build id (older build) -> exiting",
              kBuildIdMarker, sibLeaf);

    // Wide string so the Chinese text renders correctly in EVERY core copy: the
    // CW build compiles narrow literals to the system ACP (GBK), while the
    // WotN / DarkSide builds are compiled with /utf-8 -- an L"" literal is
    // converted to UTF-16 in both cases, so the wide API is what makes the
    // message and the title display correctly regardless of the build flag.
    wchar_t msg[1024];
    swprintf(msg, 1024,
        L"KBSE component version mismatch / KBSE 组件版本不一致\n\n"
        L"loaded now / 当前加载 : %hs\n"
        L"%hs : KBSE_BUILD_ID:%hs\n\n"
        L"version.dll and kbse.dll must come from the same complete release.\n"
        L"version.dll 与 kbse.dll 必须来自同一次发布的完整安装包。\n"
        L"Please reinstall the latest COMPLETE version and remove any leftover older copy.\n"
        L"请重新安装最新完整版本，并删除残留的旧文件。\n\n"
        L"The game will now exit. / 游戏将退出。",
        kBuildIdMarker, sibLeaf, (sibId && sibId[0]) ? sibId : "(none - older build)");

    MessageBoxW(NULL, msg, L"KBSE - Please update to the latest complete build / 请更新到最新完整版本",
                MB_OK | MB_ICONERROR | MB_TOPMOST | MB_SETFOREGROUND);
    ExitProcess(1);
}

// Own leaf that is neither kbse.dll nor version.dll -> not a dual-artifact
// install -> skip. Sibling absent -> single-route install (the normal case,
// and the rename-to-disable case) -> OK. Sibling present but unreadable / with
// no marker -> a build predating the guard, i.e. by definition a different
// build -> mismatch.
static void CheckCoreBuildSkew() {
    char ownPath[MAX_PATH];
    ownPath[0] = 0;
    if (!GetModuleFileNameA(g_thisModule, ownPath, MAX_PATH) || !ownPath[0]) return;
    const char* ownLeaf = strrchr(ownPath, '\\');
    ownLeaf = ownLeaf ? ownLeaf + 1 : ownPath;

    const char* sibLeaf = NULL;
    if (_stricmp(ownLeaf, "kbse.dll") == 0)         sibLeaf = "version.dll";
    else if (_stricmp(ownLeaf, "version.dll") == 0) sibLeaf = "kbse.dll";
    if (!sibLeaf) return;

    char sibPath[MAX_PATH];
    snprintf(sibPath, sizeof(sibPath), "%s", ownPath);
    char* slash = strrchr(sibPath, '\\');
    if (slash) *slash = 0;
    size_t base = strlen(sibPath);
    if (base + 1 + strlen(sibLeaf) + 1 > sizeof(sibPath)) return;
    snprintf(sibPath + base, sizeof(sibPath) - base, "\\%s", sibLeaf);

    DWORD attrs = GetFileAttributesA(sibPath);
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) return;

    char sibId[128];
    if (!ReadSiblingBuildId(sibPath, sibId, sizeof(sibId))) {
        ReportCoreBuildSkew(sibLeaf, "");
        return;
    }

    const char* ownId = kBuildIdMarker + (sizeof(kBuildIdPrefix) - 1);
    if (strcmp(ownId, sibId) != 0)
        ReportCoreBuildSkew(sibLeaf, sibId);
}

// ── Centralized hook system ────────────────────────────────────────────────
// Core owns ONE hook per API; plugins register callbacks.

#define MAX_CALLBACKS 32

static bool   g_luaInjected = false;

// ── Pending Lua registrations (queued before VM ready) ──────────────────
#define MAX_LUA_REGS 64
struct PendingReg {
    char table[64];
    char name[64];
    DWORD func;
};
static PendingReg g_pendingRegs[MAX_LUA_REGS];
static int g_pendingRegCount = 0;

// CreateFileW callbacks
static KBSE_CreateFileW_Callback g_createFileWCallbacks[MAX_CALLBACKS];
static int g_createFileWCallbackCount = 0;
static Hook g_hookCreateFileW;
typedef HANDLE (WINAPI *CreateFileW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static CreateFileW_t RealCreateFileW = NULL;

// Reentrancy guard (see HookedCreateFileA): plugin callbacks may open files
// (KBLog→fopen→CreateFileW) → re-enter this hook → recursion → stack overflow.
static __declspec(thread) int t_inCreateFileW = 0;

static HANDLE WINAPI HookedCreateFileW(
    LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    if (t_inCreateFileW)
        return RealCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                               lpSecurityAttributes, dwCreationDisposition,
                               dwFlagsAndAttributes, hTemplateFile);
    t_inCreateFileW = 1;
    HANDLE result;
    __try {
        // Dispatch to all registered callbacks
        for (int i = 0; i < g_createFileWCallbackCount; i++) {
            HANDLE h = INVALID_HANDLE_VALUE;
            if (g_createFileWCallbacks[i](lpFileName, dwDesiredAccess, dwShareMode,
                lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
                hTemplateFile, &h))
            {
                t_inCreateFileW = 0;
                return h;
            }
        }
        result = RealCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    } __finally {
        t_inCreateFileW = 0;
    }
    return result;
}

static bool InstallCreateFileWHook() {
    if (RealCreateFileW) return true; // already installed
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "CreateFileW");
    if (!addr) return false;
    if (!g_hookCreateFileW.Install((DWORD)addr, HookedCreateFileW)) return false;
    RealCreateFileW = (CreateFileW_t)g_hookCreateFileW.trampoline;
    KBLog("KBSE Core: CreateFileW hook installed at 0x%p", addr);
    return true;
}

static bool RegisterCreateFileWCallback(KBSE_CreateFileW_Callback callback) {
    if (!callback) return false;
    if (g_createFileWCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallCreateFileWHook()) return false;
    g_createFileWCallbacks[g_createFileWCallbackCount++] = callback;
    KBLog("KBSE Core: CreateFileW callback registered (total=%d)", g_createFileWCallbackCount);
    return true;
}

// ── Timing function hooks ──────────────────────────────────────────────────
// GetTickCount
static KBSE_GetTickCount_Callback g_gtcCallbacks[MAX_CALLBACKS];
static int g_gtcCallbackCount = 0;
static Hook g_hookGTC;
typedef DWORD (WINAPI *GetTickCount_t)();
static GetTickCount_t RealGetTickCountFn = NULL;

static DWORD WINAPI HookedGetTickCount() {
    DWORD real = RealGetTickCountFn();
    for (int i = 0; i < g_gtcCallbackCount; i++) {
        DWORD out = 0;
        if (g_gtcCallbacks[i](real, &out))
            return out;
    }
    return real;
}

static bool InstallGetTickCountHook() {
    if (RealGetTickCountFn) return true;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    void* addr = GetProcAddress(hK32, "GetTickCount");
    if (!addr) return false;
    if (!g_hookGTC.Install((DWORD)addr, HookedGetTickCount)) return false;
    RealGetTickCountFn = (GetTickCount_t)g_hookGTC.trampoline;
    KBLog("KBSE Core: GetTickCount hook installed");
    return true;
}

static DWORD CoreRealGetTickCount() {
    return RealGetTickCountFn ? RealGetTickCountFn() : GetTickCount();
}

// GetTickCount64
static KBSE_GetTickCount64_Callback g_gtc64Callbacks[MAX_CALLBACKS];
static int g_gtc64CallbackCount = 0;
static Hook g_hookGTC64;
typedef ULONGLONG (WINAPI *GetTickCount64_t)();
static GetTickCount64_t RealGetTickCount64Fn = NULL;

static ULONGLONG WINAPI HookedGetTickCount64() {
    ULONGLONG real = RealGetTickCount64Fn();
    for (int i = 0; i < g_gtc64CallbackCount; i++) {
        ULONGLONG out = 0;
        if (g_gtc64Callbacks[i](real, &out))
            return out;
    }
    return real;
}

static bool InstallGetTickCount64Hook() {
    if (RealGetTickCount64Fn) return true;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    void* addr = GetProcAddress(hK32, "GetTickCount64");
    if (!addr) return false;
    if (!g_hookGTC64.Install((DWORD)addr, HookedGetTickCount64)) return false;
    RealGetTickCount64Fn = (GetTickCount64_t)g_hookGTC64.trampoline;
    KBLog("KBSE Core: GetTickCount64 hook installed");
    return true;
}

static ULONGLONG CoreRealGetTickCount64() {
    return RealGetTickCount64Fn ? RealGetTickCount64Fn() : GetTickCount64();
}

// timeGetTime
static KBSE_timeGetTime_Callback g_tgtCallbacks[MAX_CALLBACKS];
static int g_tgtCallbackCount = 0;
static Hook g_hookTGT;
typedef DWORD (WINAPI *timeGetTime_t)();
static timeGetTime_t RealtimeGetTimeFn = NULL;

static DWORD WINAPI HookedtimeGetTime() {
    DWORD real = RealtimeGetTimeFn();
    for (int i = 0; i < g_tgtCallbackCount; i++) {
        DWORD out = 0;
        if (g_tgtCallbacks[i](real, &out))
            return out;
    }
    return real;
}

static bool InstalltimeGetTimeHook() {
    if (RealtimeGetTimeFn) return true;
    HMODULE hWmm = GetModuleHandleA("winmm.dll");
    if (!hWmm) hWmm = LoadLibraryA("winmm.dll");
    if (!hWmm) return false;
    void* addr = GetProcAddress(hWmm, "timeGetTime");
    if (!addr) return false;
    if (!g_hookTGT.Install((DWORD)addr, HookedtimeGetTime)) return false;
    RealtimeGetTimeFn = (timeGetTime_t)g_hookTGT.trampoline;
    KBLog("KBSE Core: timeGetTime hook installed");
    return true;
}

static DWORD CoreRealtimeGetTime() {
    if (RealtimeGetTimeFn) return RealtimeGetTimeFn();
    HMODULE hWmm = GetModuleHandleA("winmm.dll");
    if (!hWmm) return 0;
    timeGetTime_t fn = (timeGetTime_t)GetProcAddress(hWmm, "timeGetTime");
    return fn ? fn() : 0;
}

// QueryPerformanceCounter
static KBSE_QueryPerformanceCounter_Callback g_qpcCallbacks[MAX_CALLBACKS];
static int g_qpcCallbackCount = 0;
static Hook g_hookQPC;
typedef BOOL (WINAPI *QueryPerformanceCounter_t)(LARGE_INTEGER*);
static QueryPerformanceCounter_t RealQueryPerformanceCounterFn = NULL;

static BOOL WINAPI HookedQueryPerformanceCounter(LARGE_INTEGER* lpCounter) {
    BOOL result = RealQueryPerformanceCounterFn(lpCounter);
    if (result && lpCounter) {
        for (int i = 0; i < g_qpcCallbackCount; i++) {
            if (g_qpcCallbacks[i](lpCounter))
                break;
        }
    }
    return result;
}

static bool InstallQueryPerformanceCounterHook() {
    if (RealQueryPerformanceCounterFn) return true;
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    if (!hK32) return false;
    void* addr = GetProcAddress(hK32, "QueryPerformanceCounter");
    if (!addr) return false;
    if (!g_hookQPC.Install((DWORD)addr, HookedQueryPerformanceCounter)) return false;
    RealQueryPerformanceCounterFn = (QueryPerformanceCounter_t)g_hookQPC.trampoline;
    KBLog("KBSE Core: QueryPerformanceCounter hook installed");
    return true;
}

static BOOL CoreRealQueryPerformanceCounter(LARGE_INTEGER* lpCounter) {
    return RealQueryPerformanceCounterFn ? RealQueryPerformanceCounterFn(lpCounter) : QueryPerformanceCounter(lpCounter);
}

// ── CreateFileA hook ───────────────────────────────────────────────────────
static KBSE_CreateFileA_Callback g_createFileACallbacks[MAX_CALLBACKS];
static int g_createFileACallbackCount = 0;
static Hook g_hookCreateFileA;
typedef HANDLE (WINAPI *CreateFileA_t)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static CreateFileA_t RealCreateFileA = NULL;

// Reentrancy guard: a plugin callback may itself open files (e.g. KBLog →
// fopen → CreateFileA, or a backup/snapshot routine), which would re-enter this
// hook → infinite recursion → stack overflow (observed 2026-08-16: kb.exe
// 0xC00000FD inside kbse_saveguard.dll). When the CURRENT THREAD is already
// inside this dispatch, skip callbacks and go straight to the real API.
static __declspec(thread) int t_inCreateFileA = 0;

static HANDLE WINAPI HookedCreateFileA(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    if (t_inCreateFileA)
        return RealCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                               lpSecurityAttributes, dwCreationDisposition,
                               dwFlagsAndAttributes, hTemplateFile);
    t_inCreateFileA = 1;
    HANDLE result;
    __try {
        for (int i = 0; i < g_createFileACallbackCount; i++) {
            HANDLE h = INVALID_HANDLE_VALUE;
            if (g_createFileACallbacks[i](lpFileName, dwDesiredAccess, dwShareMode,
                lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
                hTemplateFile, &h))
            {
                t_inCreateFileA = 0;
                return h;
            }
        }
        result = RealCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                 lpSecurityAttributes, dwCreationDisposition,
                                 dwFlagsAndAttributes, hTemplateFile);
    } __finally {
        t_inCreateFileA = 0;
    }
    return result;
}

static bool InstallCreateFileAHook() {
    if (RealCreateFileA) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "CreateFileA");
    if (!addr) return false;
    if (!g_hookCreateFileA.Install((DWORD)addr, HookedCreateFileA)) return false;
    RealCreateFileA = (CreateFileA_t)g_hookCreateFileA.trampoline;
    KBLog("KBSE Core: CreateFileA hook installed at 0x%p", addr);
    return true;
}

static bool RegisterCreateFileACallback(KBSE_CreateFileA_Callback callback) {
    if (!callback) return false;
    if (g_createFileACallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallCreateFileAHook()) return false;
    g_createFileACallbacks[g_createFileACallbackCount++] = callback;
    KBLog("KBSE Core: CreateFileA callback registered (total=%d)", g_createFileACallbackCount);
    return true;
}

// ── File I/O hooks (v11+) ─────────────────────────────────────────────────
// ReadFile / SetFilePointer / SetFilePointerEx / CloseHandle, same centralized
// pattern as CreateFileW: core owns ONE hook, plugins register callbacks.
// All 4 are exported by kernelbase.dll (kernel32 forwards to it).
static HMODULE g_hKernelBase = NULL;

static void* KernelBaseProc(const char* name) {
    if (!g_hKernelBase) g_hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!g_hKernelBase) return NULL;
    return GetProcAddress(g_hKernelBase, name);
}

// ReadFile
static KBSE_ReadFile_Callback g_readFileCallbacks[MAX_CALLBACKS];
static int g_readFileCallbackCount = 0;
static Hook g_hookReadFile;
typedef BOOL (WINAPI *ReadFile_t)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
static ReadFile_t RealReadFile = NULL;
static volatile LONG g_readFileFallbackBusy = 0; // re-entrancy guard for the last-resort path

// Last-resort when the trampoline pointer is somehow lost: call the real entry
// through a re-entrancy guard (the entry still carries our JMP, so a nested call
// must not recurse). Failure here degrades to a FALSE read instead of a crash.
static BOOL WINAPI ReadFileDirectFallback(
    HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped)
{
    if (InterlockedCompareExchange(&g_readFileFallbackBusy, 1, 0)) return FALSE;
    BOOL r = ReadFile(hFile, lpBuffer, nNumberOfBytesToRead,
                      lpNumberOfBytesRead, lpOverlapped);
    InterlockedExchange(&g_readFileFallbackBusy, 0);
    return r;
}

static BOOL WINAPI HookedReadFile(
    HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped)
{
    for (int i = 0; i < g_readFileCallbackCount; i++) {
        bool served = false;
        if (g_readFileCallbacks[i](hFile, lpBuffer, nNumberOfBytesToRead,
            lpNumberOfBytesRead, lpOverlapped, &served) && served)
        {
            return TRUE;
        }
    }
    ReadFile_t real = RealReadFile;
    if (!real) {
        // Trampoline pointer lost/corrupted (crash-once observed). Recover from
        // the Hook struct (the VirtualAlloc'd code is still intact) and log loudly.
        real = (ReadFile_t)g_hookReadFile.trampoline;
        if (real) RealReadFile = real;
        KBLog("KBSE Core: HookedReadFile RealReadFile was NULL, recovered trampoline=0x%p", real);
    }
    if (!real)
        return ReadFileDirectFallback(hFile, lpBuffer, nNumberOfBytesToRead,
                                      lpNumberOfBytesRead, lpOverlapped);
    return real(hFile, lpBuffer, nNumberOfBytesToRead,
                lpNumberOfBytesRead, lpOverlapped);
}

static bool InstallReadFileHook() {
    if (RealReadFile) return true; // already installed
    void* addr = KernelBaseProc("ReadFile");
    if (!addr) return false;
    if (!g_hookReadFile.Install((DWORD)addr, HookedReadFile)) return false;
    RealReadFile = (ReadFile_t)g_hookReadFile.trampoline;
    KBLog("KBSE Core: ReadFile hook installed at 0x%p (tramp=0x%p)", addr, RealReadFile);
    KBLog("KBSE Core:   ReadFile head (patched)=%02X %02X %02X %02X %02X  saved=%02X %02X %02X %02X %02X len=%d",
        ((BYTE*)addr)[0], ((BYTE*)addr)[1], ((BYTE*)addr)[2], ((BYTE*)addr)[3], ((BYTE*)addr)[4],
        g_hookReadFile.savedBytes[0], g_hookReadFile.savedBytes[1], g_hookReadFile.savedBytes[2],
        g_hookReadFile.savedBytes[3], g_hookReadFile.savedBytes[4], g_hookReadFile.savedLen);
    return true;
}

static bool RegisterReadFileCallback(KBSE_ReadFile_Callback callback) {
    if (!callback) return false;
    if (g_readFileCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallReadFileHook()) return false;
    g_readFileCallbacks[g_readFileCallbackCount++] = callback;
    KBLog("KBSE Core: ReadFile callback registered (total=%d)", g_readFileCallbackCount);
    return true;
}

// SetFilePointer
static KBSE_SetFilePointer_Callback g_setFilePointerCallbacks[MAX_CALLBACKS];
static int g_setFilePointerCallbackCount = 0;
static Hook g_hookSetFilePointer;
typedef DWORD (WINAPI *SetFilePointer_t)(HANDLE, LONG, PLONG, DWORD);
static SetFilePointer_t RealSetFilePointer = NULL;
static volatile LONG g_sfpFallbackBusy = 0;

static DWORD WINAPI SetFilePointerDirectFallback(
    HANDLE hFile, LONG lDistanceToMove, PLONG lpDistanceToMoveHigh, DWORD dwMoveMethod)
{
    if (InterlockedCompareExchange(&g_sfpFallbackBusy, 1, 0))
        return INVALID_SET_FILE_POINTER;
    DWORD r = SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod);
    InterlockedExchange(&g_sfpFallbackBusy, 0);
    return r;
}

static DWORD WINAPI HookedSetFilePointer(
    HANDLE hFile, LONG lDistanceToMove, PLONG lpDistanceToMoveHigh,
    DWORD dwMoveMethod)
{
    SetFilePointer_t real = RealSetFilePointer;
    if (!real) {
        real = (SetFilePointer_t)g_hookSetFilePointer.trampoline;
        if (real) RealSetFilePointer = real;
        KBLog("KBSE Core: HookedSetFilePointer RealSetFilePointer was NULL, recovered=0x%p", real);
    }
    DWORD result;
    if (real)
        result = real(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod);
    else
        result = SetFilePointerDirectFallback(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod);
    for (int i = 0; i < g_setFilePointerCallbackCount; i++) {
        DWORD overrideVal = 0;
        g_setFilePointerCallbacks[i](hFile, lDistanceToMove,
                                     lpDistanceToMoveHigh, dwMoveMethod, result, &overrideVal);
        if (overrideVal) result = overrideVal;   // 回调覆写（位置查询返回逻辑位置）
    }
    return result;
}

static bool InstallSetFilePointerHook() {
    if (RealSetFilePointer) return true;
    void* addr = KernelBaseProc("SetFilePointer");
    if (!addr) return false;
    if (!g_hookSetFilePointer.Install((DWORD)addr, HookedSetFilePointer)) return false;
    RealSetFilePointer = (SetFilePointer_t)g_hookSetFilePointer.trampoline;
    KBLog("KBSE Core: SetFilePointer hook installed at 0x%p (tramp=0x%p)", addr, RealSetFilePointer);
    return true;
}

static bool RegisterSetFilePointerCallback(KBSE_SetFilePointer_Callback callback) {
    if (!callback) return false;
    if (g_setFilePointerCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallSetFilePointerHook()) return false;
    g_setFilePointerCallbacks[g_setFilePointerCallbackCount++] = callback;
    KBLog("KBSE Core: SetFilePointer callback registered (total=%d)", g_setFilePointerCallbackCount);
    return true;
}

// SetFilePointerEx
static KBSE_SetFilePointerEx_Callback g_setFilePointerExCallbacks[MAX_CALLBACKS];
static int g_setFilePointerExCallbackCount = 0;
static Hook g_hookSetFilePointerEx;
typedef BOOL (WINAPI *SetFilePointerEx_t)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD);
static SetFilePointerEx_t RealSetFilePointerEx = NULL;
static volatile LONG g_sfpeFallbackBusy = 0;

static BOOL WINAPI SetFilePointerExDirectFallback(
    HANDLE hFile, LARGE_INTEGER liDistanceToMove,
    PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod)
{
    if (InterlockedCompareExchange(&g_sfpeFallbackBusy, 1, 0)) return FALSE;
    BOOL r = SetFilePointerEx(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
    InterlockedExchange(&g_sfpeFallbackBusy, 0);
    return r;
}

static BOOL WINAPI HookedSetFilePointerEx(
    HANDLE hFile, LARGE_INTEGER liDistanceToMove,
    PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod)
{
    SetFilePointerEx_t real = RealSetFilePointerEx;
    if (!real) {
        real = (SetFilePointerEx_t)g_hookSetFilePointerEx.trampoline;
        if (real) RealSetFilePointerEx = real;
        KBLog("KBSE Core: HookedSetFilePointerEx RealSetFilePointerEx was NULL, recovered=0x%p", real);
    }
    BOOL succeeded;
    if (real)
        succeeded = real(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
    else
        succeeded = SetFilePointerExDirectFallback(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
    for (int i = 0; i < g_setFilePointerExCallbackCount; i++) {
        g_setFilePointerExCallbacks[i](hFile, liDistanceToMove, dwMoveMethod, succeeded, lpNewFilePointer);
    }
    return succeeded;
}

static bool InstallSetFilePointerExHook() {
    if (RealSetFilePointerEx) return true;
    void* addr = KernelBaseProc("SetFilePointerEx");
    if (!addr) return false;
    if (!g_hookSetFilePointerEx.Install((DWORD)addr, HookedSetFilePointerEx)) return false;
    RealSetFilePointerEx = (SetFilePointerEx_t)g_hookSetFilePointerEx.trampoline;
    KBLog("KBSE Core: SetFilePointerEx hook installed at 0x%p (tramp=0x%p)", addr, RealSetFilePointerEx);
    return true;
}

static bool RegisterSetFilePointerExCallback(KBSE_SetFilePointerEx_Callback callback) {
    if (!callback) return false;
    if (g_setFilePointerExCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallSetFilePointerExHook()) return false;
    g_setFilePointerExCallbacks[g_setFilePointerExCallbackCount++] = callback;
    KBLog("KBSE Core: SetFilePointerEx callback registered (total=%d)", g_setFilePointerExCallbackCount);
    return true;
}

// CloseHandle
static KBSE_CloseHandle_Callback g_closeHandleCallbacks[MAX_CALLBACKS];
static int g_closeHandleCallbackCount = 0;
static Hook g_hookCloseHandle;
typedef BOOL (WINAPI *CloseHandle_t)(HANDLE);
static CloseHandle_t RealCloseHandleFn = NULL;
static volatile LONG g_chFallbackBusy = 0;

static BOOL WINAPI CloseHandleDirectFallback(HANDLE hObject) {
    if (InterlockedCompareExchange(&g_chFallbackBusy, 1, 0)) return FALSE;
    BOOL r = CloseHandle(hObject);
    InterlockedExchange(&g_chFallbackBusy, 0);
    return r;
}

static BOOL WINAPI HookedCloseHandle(HANDLE hObject) {
    // Reentrancy guard: saveguard's OnCloseHandle runs ValidateSaveZip →
    // CreateFileA/ReadFile/CloseHandle → re-enter → recursion.
    static __declspec(thread) int t_in = 0;
    CloseHandle_t real = RealCloseHandleFn;
    if (!real) {
        real = (CloseHandle_t)g_hookCloseHandle.trampoline;
        if (real) RealCloseHandleFn = real;
        KBLog("KBSE Core: HookedCloseHandle RealCloseHandleFn was NULL, recovered=0x%p", real);
    }
    if (t_in) {
        return real ? real(hObject) : CloseHandleDirectFallback(hObject);
    }
    t_in = 1;
    BOOL result;
    __try {
        if (real)
            result = real(hObject);
        else
            result = CloseHandleDirectFallback(hObject);
        for (int i = 0; i < g_closeHandleCallbackCount; i++) {
            g_closeHandleCallbacks[i](hObject);
        }
    } __finally {
        t_in = 0;
    }
    return result;
}

static bool InstallCloseHandleHook() {
    if (RealCloseHandleFn) return true;
    void* addr = KernelBaseProc("CloseHandle");
    if (!addr) return false;
    if (!g_hookCloseHandle.Install((DWORD)addr, HookedCloseHandle)) return false;
    RealCloseHandleFn = (CloseHandle_t)g_hookCloseHandle.trampoline;
    KBLog("KBSE Core: CloseHandle hook installed at 0x%p (tramp=0x%p)", addr, RealCloseHandleFn);
    return true;
}

static bool RegisterCloseHandleCallback(KBSE_CloseHandle_Callback callback) {
    if (!callback) return false;
    if (g_closeHandleCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallCloseHandleHook()) return false;
    g_closeHandleCallbacks[g_closeHandleCallbackCount++] = callback;
    KBLog("KBSE Core: CloseHandle callback registered (total=%d)", g_closeHandleCallbackCount);
    return true;
}

// DeleteFileA (v15+) — pre-hook. KBCW writes saves as temp → DeleteFileA(old
// .sav) → MoveFileA(temp → .sav); a save guardian needs to snapshot the old
// save before the delete. Callbacks observe (void) then the real delete runs.
static KBSE_DeleteFileA_Callback g_deleteFileACallbacks[MAX_CALLBACKS];
static int g_deleteFileACallbackCount = 0;
static Hook g_hookDeleteFileA;
typedef BOOL (WINAPI *DeleteFileA_t)(LPCSTR);
static DeleteFileA_t RealDeleteFileAFn = NULL;

static BOOL WINAPI HookedDeleteFileA(LPCSTR lpFileName) {
    // Reentrancy guard: a callback may itself DeleteFileA (e.g. rollback) →
    // re-enter → recursion. Skip callbacks on reentry.
    static __declspec(thread) int t_in = 0;
    if (t_in) return RealDeleteFileAFn(lpFileName);
    t_in = 1;
    BOOL r;
    __try {
        for (int i = 0; i < g_deleteFileACallbackCount; i++) {
            g_deleteFileACallbacks[i](lpFileName);
        }
        r = RealDeleteFileAFn(lpFileName);
    } __finally {
        t_in = 0;
    }
    return r;
}

static bool InstallDeleteFileAHook() {
    if (RealDeleteFileAFn) return true;
    void* addr = KernelBaseProc("DeleteFileA");
    if (!addr) return false;
    if (!g_hookDeleteFileA.Install((DWORD)addr, HookedDeleteFileA)) return false;
    RealDeleteFileAFn = (DeleteFileA_t)g_hookDeleteFileA.trampoline;
    KBLog("KBSE Core: DeleteFileA hook installed at 0x%p (tramp=0x%p)", addr, RealDeleteFileAFn);
    return true;
}

static bool RegisterDeleteFileACallback(KBSE_DeleteFileA_Callback callback) {
    if (!callback) return false;
    if (g_deleteFileACallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallDeleteFileAHook()) return false;
    g_deleteFileACallbacks[g_deleteFileACallbackCount++] = callback;
    KBLog("KBSE Core: DeleteFileA callback registered (total=%d)", g_deleteFileACallbackCount);
    return true;
}

// MoveFileA (v15+) — post-hook. After the real move completes, callbacks can
// validate the freshly-renamed .sav and auto-rollback on corruption.
static KBSE_MoveFileA_Callback g_moveFileACallbacks[MAX_CALLBACKS];
static int g_moveFileACallbackCount = 0;
static Hook g_hookMoveFileA;
typedef BOOL (WINAPI *MoveFileA_t)(LPCSTR, LPCSTR);
static MoveFileA_t RealMoveFileAFn = NULL;

static BOOL WINAPI HookedMoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName) {
    // Reentrancy guard: rollback in a callback can MoveFileA → re-enter.
    static __declspec(thread) int t_in = 0;
    BOOL result;
    if (t_in) return RealMoveFileAFn(lpExistingFileName, lpNewFileName);
    t_in = 1;
    __try {
        result = RealMoveFileAFn(lpExistingFileName, lpNewFileName);
        for (int i = 0; i < g_moveFileACallbackCount; i++) {
            g_moveFileACallbacks[i](lpExistingFileName, lpNewFileName, result);
        }
    } __finally {
        t_in = 0;
    }
    return result;
}

static bool InstallMoveFileAHook() {
    if (RealMoveFileAFn) return true;
    // MoveFileA 只在 kernel32.dll（不在 kernelbase.dll）——必须从 kernel32 解析，
    // 否则 GetProcAddress 返回 NULL、钩子静默失败（2026-08 实测发现）。
    HMODULE hK32 = GetModuleHandleA("kernel32.dll");
    void* addr = hK32 ? GetProcAddress(hK32, "MoveFileA") : NULL;
    if (!addr) return false;
    if (!g_hookMoveFileA.Install((DWORD)addr, HookedMoveFileA)) return false;
    RealMoveFileAFn = (MoveFileA_t)g_hookMoveFileA.trampoline;
    KBLog("KBSE Core: MoveFileA hook installed at 0x%p (tramp=0x%p)", addr, RealMoveFileAFn);
    return true;
}

static bool RegisterMoveFileACallback(KBSE_MoveFileA_Callback callback) {
    if (!callback) return false;
    if (g_moveFileACallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallMoveFileAHook()) return false;
    g_moveFileACallbacks[g_moveFileACallbackCount++] = callback;
    KBLog("KBSE Core: MoveFileA callback registered (total=%d)", g_moveFileACallbackCount);
    return true;
}

// ── Real file I/O accessors (v11+) ────────────────────────────────────────
// Trampoline-based: bypass all callbacks and never re-enter the hooks. Used by
// plugins (e.g. the IO read-ahead cache) that issue their own real reads on
// handles the game opened. Falls back to the plain API if a hook never
// installed (then the plain API is the real function anyway).
static BOOL WINAPI CoreRealReadFile(
    HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped)
{
    if (RealReadFile)
        return RealReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);
    return ReadFile(hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, lpOverlapped);
}

static BOOL WINAPI CoreRealSetFilePointerEx(
    HANDLE hFile, LARGE_INTEGER liDistanceToMove,
    PLARGE_INTEGER lpNewFilePointer, DWORD dwMoveMethod)
{
    if (RealSetFilePointerEx)
        return RealSetFilePointerEx(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
    return SetFilePointerEx(hFile, liDistanceToMove, lpNewFilePointer, dwMoveMethod);
}

static HANDLE WINAPI CoreRealCreateFileW(
    LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    if (RealCreateFileW)
        return RealCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
            lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
            hTemplateFile);
    return CreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
        lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
        hTemplateFile);
}

static HANDLE WINAPI CoreRealCreateFileA(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    if (RealCreateFileA)
        return RealCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
            lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
            hTemplateFile);
    return CreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
        lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
        hTemplateFile);
}

static BOOL WINAPI CoreRealDeleteFileA(LPCSTR lpFileName) {
    if (RealDeleteFileAFn) return RealDeleteFileAFn(lpFileName);
    return DeleteFileA(lpFileName);
}

static BOOL WINAPI CoreRealMoveFileA(LPCSTR lpExistingFileName, LPCSTR lpNewFileName) {
    if (RealMoveFileAFn) return RealMoveFileAFn(lpExistingFileName, lpNewFileName);
    return MoveFileA(lpExistingFileName, lpNewFileName);
}

// ── KFS file-object method hooks (v13+) ────────────────────────────────────
// kb.exe parses .kfs archives through a shared file-object method table
// (research: .trellis/tasks/08-12-kbse-io-cache/research/game-file-object.md).
// The structure parser issues millions of 1-byte ReadFile syscalls via the
// READ method (kfs read). Hook the method table functions (ONE hook covers ALL
// kfs objects — archive + entry objects share the same function pointers) so a
// plugin can virtualize read/seek/pos-query/close and serve bytes from a
// read-ahead buffer. This is the "replace the slow primitive" approach (like
// Addictol's LibDeflate) — the previous ReadFile-level cache crashed because
// it desynced the game file-object's OS-pointer coupling.
//
// Calling convention (all 4 hooked methods): __fastcall-style — EDX = hFile+1
// (the object stores HANDLE+1 at obj+0x20), ECX = obj+0x1C (always 0), stack
// args [arg1, arg2]; retn 8 for read/seek (2 stack args), no cleanup for
// pos-query/close. The methods do NOT receive the object pointer.
//
// Entry stack after our JMP (before pushad):
//   [esp]=ret, [esp+4]=arg1, [esp+8]=arg2   (read/seek)
//   [esp]=ret                               (pos-query/close)
// pushad pushes EAX,ECX,EDX,EBX,ESP,EBP,ESI,EDI → EDI at [esp+0], ESI+4,
// EBP+8, ESP+12, EBX+16, EDX+20, ECX+24, EAX+28, ret at [esp+32],
// arg1 at [esp+36], arg2 at [esp+40]. Saved EDX is therefore at [esp+20].

static KBSE_KfsRead_Callback g_kfsReadCallbacks[MAX_CALLBACKS];
static int g_kfsReadCallbackCount = 0;
static Hook g_hookKfsRead;
static DWORD g_kfsReadTrampoline = 0;
static bool g_kfsReadHookInstalled = false;

static KBSE_KfsSeek_Callback g_kfsSeekCallbacks[MAX_CALLBACKS];
static int g_kfsSeekCallbackCount = 0;
static Hook g_hookKfsSeek;
static DWORD g_kfsSeekTrampoline = 0;
static bool g_kfsSeekHookInstalled = false;

static KBSE_KfsPosQuery_Callback g_kfsPosQueryCallbacks[MAX_CALLBACKS];
static int g_kfsPosQueryCallbackCount = 0;
static Hook g_hookKfsPosQuery;
static DWORD g_kfsPosQueryTrampoline = 0;
static bool g_kfsPosQueryHookInstalled = false;

static KBSE_KfsClose_Callback g_kfsCloseCallbacks[MAX_CALLBACKS];
static int g_kfsCloseCallbackCount = 0;
static Hook g_hookKfsClose;
static DWORD g_kfsCloseTrampoline = 0;
static bool g_kfsCloseHookInstalled = false;

// C dispatchers (called from the naked hooks). __cdecl.
static int OnKfsRead(HANDLE hFile, LPVOID buf, DWORD count) {
    for (int i = 0; i < g_kfsReadCallbackCount; i++) {
        DWORD served = 0;
        if (g_kfsReadCallbacks[i](hFile, buf, count, &served)) {
            // A served read can never exceed the requested count (ReadFile
            // semantics); clamp defensively.
            if (served > count) served = count;
            return (int)served;
        }
    }
    static int s_fall = 0;
    if (s_fall < 3) { s_fall++; KBLog("KBSE Core: kfs read FALLTHROUGH hFile=0x%X count=%u", (DWORD)hFile, count); }
    return -1;   // no callback consumed → fall through to the original
}

static void OnKfsSeek(HANDLE hFile, DWORD offset, DWORD moveMethod) {
    for (int i = 0; i < g_kfsSeekCallbackCount; i++) {
        g_kfsSeekCallbacks[i](hFile, offset, moveMethod);
    }
}

static DWORD OnKfsPosQuery(HANDLE hFile) {
    for (int i = 0; i < g_kfsPosQueryCallbackCount; i++) {
        DWORD r = g_kfsPosQueryCallbacks[i](hFile);
        if (r != (DWORD)-1) return r;
    }
    return (DWORD)-1;   // fall through to the original position query
}

static void OnKfsClose(HANDLE hFile) {
    for (int i = 0; i < g_kfsCloseCallbackCount; i++) {
        g_kfsCloseCallbacks[i](hFile);
    }
}

// kfs READ method: EDX=hFile+1, [esp+4]=buf, [esp+8]=count; returns bytes read;
// retn 8. If a callback consumed the read (EAX >= 0), return that count to the
// game directly; else fall through to the original ReadFile call.
//
// 设计：**不用 pushad**（避免共享临时全局带来的多线程竞态——游戏音频线程并发
// 读 kfs 时，pushad+共享 temp 的 served 路径会互相覆写 → 间歇性返回错误字节数/
// 位置 → wav 加载失败 / 随机崩溃）。这里只保存被调用者保存的寄存器
// (EBX/ESI/EDI/EBP)，EAX/ECX/EDX 是 __fastcall 风格调用的易失参数可自由使用，
// EAX 返回值自然保留（C 分发器 OnKfsRead 本身也保证 callee-saved 不被破坏）。
//
// 关键：fall-through 前必须从栈恢复 EDX=hFile+1。原函数（kfs read）的
// ReadFile(hFile, ...) 依赖 EDX（`dec edx; push edx`）——EDX 是 __fastcall
// 参数，会被下面的 `mov edx,[esp+24]`（count）和 C 调用 OnKfsRead 覆盖；
// 若 fall-through 时 EDX 已是垃圾，原 ReadFile 拿到错误句柄 → 读失败 →
// 游戏资源加载 abort（间歇性随机闪退的根因）。
static void __declspec(naked) HookedKfsRead() {
    __asm {
        push ebp            // 保存被调用者保存寄存器
        push esi
        push edi
        push ebx
        // 现在 esp=S-16：原 [S+4]=buf 在 [esp+20]，[S+8]=count 在 [esp+24]
        push edx            // 保存 hFile+1 到栈；esp=S-20
        mov  ecx, edx       // hFile+1（EDX 是 __fastcall 风格参数，可直接用）
        dec  ecx            // hFile
        mov  eax, [esp + 24] // buf（原 [S+4]，因多 push 4 字节 → +24）
        mov  edx, [esp + 28] // count（原 [S+8] → +28）
        push edx            // arg3: count
        push eax            // arg2: buf
        push ecx            // arg1: hFile
        call OnKfsRead
        add  esp, 12
        test eax, eax
        js   kfsReadFallthrough   // EAX < 0 → fall through
        // served：EAX 未被恢复/覆写（EBX/ESI/EDI/EBP 只被 pop 恢复），直接返回
        add  esp, 4         // 丢弃栈上保存的 hFile+1
        pop  ebx
        pop  edi
        pop  esi
        pop  ebp
        ret  8              // __stdcall: clean (buf, count)
kfsReadFallthrough:
        pop  edx            // 恢复 EDX = hFile+1（原函数 ReadFile 依赖它）
        pop  ebx
        pop  edi
        pop  esi
        pop  ebp
        jmp  dword ptr [g_kfsReadTrampoline]
    }
}

// kfs SEEK method: EDX=hFile+1, [esp+4]=offset, [esp+8]=moveMethod; returns
// 1 on error / 0 success; retn 8. Callbacks update virtual state, then ALWAYS
// run the original SetFilePointer (keeps the OS pointer in sync).
static void __declspec(naked) HookedKfsSeek() {
    __asm {
        pushad                      // [esp+20]=hFile+1, [esp+36]=offset, [esp+40]=moveMethod
        mov  ecx, [esp + 20]
        dec  ecx                    // hFile
        mov  edx, [esp + 40]        // moveMethod
        mov  eax, [esp + 36]        // offset
        push edx                    // arg3: moveMethod
        push eax                    // arg2: offset
        push ecx                    // arg1: hFile
        call OnKfsSeek
        add  esp, 12
        popad
        jmp  dword ptr [g_kfsSeekTrampoline]
    }
}

// kfs POS-QUERY method: EDX=hFile+1; returns current OS position; no cleanup.
// If a callback returns a position (!= -1), EAX already holds it → return
// directly; else fall through to the original query. 与 HookedKfsRead 相同：
// 不用 pushad / 共享临时，只保存 callee-saved 寄存器，EAX 自然保留（无竞态）。
// 关键：fall-through 前恢复 EDX=hFile+1（原函数（kfs pos-query）用 `dec edx` 依赖
// EDX——C 调用 OnKfsPosQuery 会破坏它）。
static void __declspec(naked) HookedKfsPosQuery() {
    __asm {
        push ebp
        push esi
        push edi
        push ebx
        push edx                    // 保存 hFile+1 到栈
        mov  ecx, edx
        dec  ecx                    // hFile
        push ecx                    // arg1: hFile
        call OnKfsPosQuery
        add  esp, 4
        cmp  eax, -1
        je   kfsPosFallthrough
        // served：EAX = virtual position，未被覆写
        add  esp, 4                 // 丢弃栈上保存的 hFile+1
        pop  ebx
        pop  edi
        pop  esi
        pop  ebp
        ret
kfsPosFallthrough:
        pop  edx                    // 恢复 EDX = hFile+1
        pop  ebx
        pop  edi
        pop  esi
        pop  ebp
        jmp  dword ptr [g_kfsPosQueryTrampoline]
    }
}

// kfs CLOSE method: EDX=hFile+1; returns 0 success / -1 fail; no cleanup.
// Callbacks free cache state, then the original CloseHandle always runs.
static void __declspec(naked) HookedKfsClose() {
    __asm {
        pushad                      // [esp+20]=hFile+1
        mov  ecx, [esp + 20]
        dec  ecx                    // hFile
        push ecx                    // arg1: hFile
        call OnKfsClose
        add  esp, 4
        popad
        jmp  dword ptr [g_kfsCloseTrampoline]
    }
}

// Lazy installs — one per method, fired on first callback registration.
// Address calc uses the static-analysis VA at image base 0x400000. Each KFS
// method is a different address in kb.exe vs editor.exe (separate builds), so
// the VA is chosen per host variant.
//
// kb.exe → editor.exe VA mapping (editor = opcode-identical KFS archive
// subsystem, research-verified member functions). NOTE: these are VAs (image
// base 0x400000), because the installer computes `base - 0x400000 + VA` to get
// the absolute runtime address — the original hardcoded the kb VA (0x6544D0).
//   kfs read       0x6544D0 → 0x6D64E0   (editor read method)
//   kfs seek       0x654520 → 0x6D6530   (editor seek method, SetFilePointer)
//   kfs pos-query  0x654510 → 0x6D6520   (editor pos-query method)
//   kfs close      0x654560 → 0x6D6570   (editor close method)
//   kfs archive-open 0x652800 → 0x6D5940 (editor archive-open method)
struct KfsHookAddr { DWORD kbVa; DWORD editorVa; };
static DWORD KfsAddressForHost(const KfsHookAddr& a) {
    return kbse_host::DetectHostVariant() == kbse_host::VariantKBEE ? a.editorVa : a.kbVa;
}
// Resolve the host executable base (works for both kb.exe and editor.exe; the
// KFS callbacks register after startup so the image is unpacked and mapped).
static HMODULE KfsHostBase() {
    return GetModuleHandleA(NULL);
}
static const KfsHookAddr kAddrKfsRead       = { 0x6544D0, 0x6D64E0 };
static const KfsHookAddr kAddrKfsSeek       = { 0x654520, 0x6D6530 };
static const KfsHookAddr kAddrKfsPosQuery   = { 0x654510, 0x6D6520 };
static const KfsHookAddr kAddrKfsClose      = { 0x654560, 0x6D6570 };
static const KfsHookAddr kAddrKfsArchiveOpen= { 0x652800, 0x6D5940 };

static bool InstallKfsReadHook() {
    if (g_kfsReadHookInstalled) return true;
    HMODULE exe = KfsHostBase();
    if (!exe) {
        KBLog("KBSE Core: kfs read hook FAILED — no host module");
        return false;
    }
    DWORD base = (DWORD)exe;
    DWORD rva  = KfsAddressForHost(kAddrKfsRead);   // NOTE: this IS the VA; name kept for log clarity
    DWORD addr = base - 0x400000 + rva;
    KBLog("KBSE Core: kfs read (%c%02X) at 0x%X (base=0x%X)",
          kbse_host::DetectHostVariant()==kbse_host::VariantKBEE ? 'E':'K', rva & 0xFFFF, addr, base);
    if (!g_hookKfsRead.Install(addr, HookedKfsRead, &g_kfsReadTrampoline)) {
        KBLog("KBSE Core: kfs read hook INSTALL FAILED");
        return false;
    }
    g_kfsReadTrampoline = (DWORD)g_hookKfsRead.trampoline;
    g_kfsReadHookInstalled = true;
    KBLog("KBSE Core: kfs read hook installed (tramp=0x%X)", g_kfsReadTrampoline);
    return true;
}

static bool InstallKfsSeekHook() {
    if (g_kfsSeekHookInstalled) return true;
    HMODULE exe = KfsHostBase();
    if (!exe) {
        KBLog("KBSE Core: kfs seek hook FAILED — no host module");
        return false;
    }
    DWORD base = (DWORD)exe;
    DWORD addr = base - 0x400000 + KfsAddressForHost(kAddrKfsSeek);
    KBLog("KBSE Core: kfs seek (address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsSeek), addr, base);
    if (!g_hookKfsSeek.Install(addr, HookedKfsSeek, &g_kfsSeekTrampoline)) {
        KBLog("KBSE Core: kfs seek hook INSTALL FAILED");
        return false;
    }
    g_kfsSeekTrampoline = (DWORD)g_hookKfsSeek.trampoline;
    g_kfsSeekHookInstalled = true;
    KBLog("KBSE Core: kfs seek hook installed (tramp=0x%X)", g_kfsSeekTrampoline);
    return true;
}

static bool InstallKfsPosQueryHook() {
    if (g_kfsPosQueryHookInstalled) return true;
    HMODULE exe = KfsHostBase();
    if (!exe) {
        KBLog("KBSE Core: kfs pos-query hook FAILED — no host module");
        return false;
    }
    DWORD base = (DWORD)exe;
    DWORD addr = base - 0x400000 + KfsAddressForHost(kAddrKfsPosQuery);
    KBLog("KBSE Core: kfs pos-query (address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsPosQuery), addr, base);
    if (!g_hookKfsPosQuery.Install(addr, HookedKfsPosQuery, &g_kfsPosQueryTrampoline)) {
        KBLog("KBSE Core: kfs pos-query hook INSTALL FAILED");
        return false;
    }
    g_kfsPosQueryTrampoline = (DWORD)g_hookKfsPosQuery.trampoline;
    g_kfsPosQueryHookInstalled = true;
    KBLog("KBSE Core: kfs pos-query hook installed (tramp=0x%X)", g_kfsPosQueryTrampoline);
    return true;
}

static bool InstallKfsCloseHook() {
    if (g_kfsCloseHookInstalled) return true;
    HMODULE exe = KfsHostBase();
    if (!exe) {
        KBLog("KBSE Core: kfs close hook FAILED — no host module");
        return false;
    }
    DWORD base = (DWORD)exe;
    DWORD addr = base - 0x400000 + KfsAddressForHost(kAddrKfsClose);
    KBLog("KBSE Core: kfs close (address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsClose), addr, base);
    if (!g_hookKfsClose.Install(addr, HookedKfsClose, &g_kfsCloseTrampoline)) {
        KBLog("KBSE Core: kfs close hook INSTALL FAILED");
        return false;
    }
    g_kfsCloseTrampoline = (DWORD)g_hookKfsClose.trampoline;
    g_kfsCloseHookInstalled = true;
    KBLog("KBSE Core: kfs close hook installed (tramp=0x%X)", g_kfsCloseTrampoline);
    return true;
}

static bool RegisterKfsReadCallback(KBSE_KfsRead_Callback callback) {
    if (!callback) return false;
    if (g_kfsReadCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallKfsReadHook()) return false;
    g_kfsReadCallbacks[g_kfsReadCallbackCount++] = callback;
    KBLog("KBSE Core: kfs read callback registered (total=%d)", g_kfsReadCallbackCount);
    return true;
}

static bool RegisterKfsSeekCallback(KBSE_KfsSeek_Callback callback) {
    if (!callback) return false;
    if (g_kfsSeekCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallKfsSeekHook()) return false;
    g_kfsSeekCallbacks[g_kfsSeekCallbackCount++] = callback;
    KBLog("KBSE Core: kfs seek callback registered (total=%d)", g_kfsSeekCallbackCount);
    return true;
}

static bool RegisterKfsPosQueryCallback(KBSE_KfsPosQuery_Callback callback) {
    if (!callback) return false;
    if (g_kfsPosQueryCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallKfsPosQueryHook()) return false;
    g_kfsPosQueryCallbacks[g_kfsPosQueryCallbackCount++] = callback;
    KBLog("KBSE Core: kfs pos-query callback registered (total=%d)", g_kfsPosQueryCallbackCount);
    return true;
}

static bool RegisterKfsCloseCallback(KBSE_KfsClose_Callback callback) {
    if (!callback) return false;
    if (g_kfsCloseCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallKfsCloseHook()) return false;
    g_kfsCloseCallbacks[g_kfsCloseCallbackCount++] = callback;
    KBLog("KBSE Core: kfs close callback registered (total=%d)", g_kfsCloseCallbackCount);
    return true;
}

// ── KFS archive-open hook (v14) ────────────────────────────────────────────
// Hooks the kfs ARCHIVE OPEN function (kb 0x652800). Called once
// per archive with __fastcall(param_1 in ECX — unused, filename in EDX);
// returns the archive object in EAX (0 = fail). Entry bytes `83 EC C4 53 55`
// (sub esp,0C4h; push ebx; push ebp) → clean 5-byte JMP. After the original
// returns, the object fields are:
//   obj+0x20 = hFile+1, obj+0x2C = base offset, obj+0x34 = central-dir offset
//   (set by the EOCD cd-setter from the EOCD cdOffset), obj+0x40 = central-dir size
//   (EOCD cdSize; NOTE: obj+0x38 is the parse-ok flag, NOT cdSize — the
//   research doc's +0x38 claim is wrong, verified against real .kfs files).
// A plugin preloads [cdOffset+base, cdOffset+base+cdSize) into memory so the
// subsequent entry-by-entry structure parsing (millions of 1-byte reads via
// the v13 READ hook) is served from memory (DS servlib::zip_file_c approach).

static KBSE_ArchiveOpen_Callback g_kfsArchiveOpenCallbacks[MAX_CALLBACKS];
static int g_kfsArchiveOpenCallbackCount = 0;
static Hook g_hookKfsArchiveOpen;
static DWORD g_kfsArchiveOpenTrampoline = 0;
static bool g_kfsArchiveOpenHookInstalled = false;
typedef void* (__fastcall *KfsArchiveOpen_t)(int param_1, const char* filename);
static KfsArchiveOpen_t g_realKfsArchiveOpen = NULL;

// C dispatcher (called from the C-style hook). __cdecl, observation-only.
static void OnKfsArchiveOpen(HANDLE hFile, DWORD64 cdOffset, DWORD64 cdSize, DWORD64 baseOffset) {
    for (int i = 0; i < g_kfsArchiveOpenCallbackCount; i++) {
        g_kfsArchiveOpenCallbacks[i](hFile, cdOffset, cdSize, baseOffset);
    }
}

// kfs archive-open: __fastcall(param_1=ECX unused, filename=EDX) → EAX = archive obj.
//
// C 风格 __fastcall（参考 HookedSub807C90 模式）——不能用裸汇编：
// 旧实现裸汇编 push 了 16 字节（4×callee-saved）+ call 压 4 字节再调 trampoline，
// 而 trampoline 是 jmp 语义、进入时原函数 prologue `sub esp,0C4h` 期望 esp 就是
// "游戏 push 返回地址后"的位置 → 原函数所有 [esp+XX] 局部变量/方法表偏移错位 20
// 字节 → 返回损坏对象 → 游戏解析错乱 → abort 崩溃（pure virtual function call）。
// 由编译器管理栈调用 trampoline 则 esp 布局与游戏直接调用完全一致，无错位。
static void* __fastcall HookedKfsArchiveOpen(int param_1, const char* filename) {
    (void)param_1; (void)filename;
    // Call trampoline — compiler manages the stack (ESP is exactly where the
    // game left it), so the original prologue `sub esp,0C4h` addresses locals
    // correctly. Returns the archive object in EAX, passed to us as the return.
    void* obj = g_realKfsArchiveOpen(param_1, filename);
    if (!obj) return NULL;

    // Object fields (all 32-bit; kfs files < 4GB → DWORD64 high words are 0):
    //   obj+0x20 = hFile+1, obj+0x34 = cdOffset, obj+0x2C = base,
    //   obj+0x40 = cdSize (NOTE: obj+0x38 is the parse-ok flag, NOT cdSize)
    HANDLE hFile = (HANDLE)(((DWORD*)obj)[0x20 / 4] - 1);   // handle+1 → handle
    DWORD64 cdOffset   = ((DWORD*)obj)[0x34 / 4];
    DWORD64 cdSize     = ((DWORD*)obj)[0x40 / 4];
    DWORD64 baseOffset = ((DWORD*)obj)[0x2C / 4];

    // Fire the plugin callback (preloads [cdOffset+base, +cdSize) into memory).
    OnKfsArchiveOpen(hFile, cdOffset, cdSize, baseOffset);

    return obj;   // return the archive object to the game
}

// Lazy install — fired on first callback registration. Address calc uses the
// static-analysis VA (kb 0x652800 / editor 0x6D5940) at image base 0x400000.
static bool InstallKfsArchiveOpenHook() {
    if (g_kfsArchiveOpenHookInstalled) return true;
    HMODULE exe = KfsHostBase();
    if (!exe) {
        KBLog("KBSE Core: kfs archive-open hook FAILED — no host module");
        return false;
    }
    DWORD base = (DWORD)exe;
    DWORD addr = base - 0x400000 + KfsAddressForHost(kAddrKfsArchiveOpen);
    KBLog("KBSE Core: kfs archive-open (address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsArchiveOpen), addr, base);
    if (!g_hookKfsArchiveOpen.Install(addr, HookedKfsArchiveOpen, &g_kfsArchiveOpenTrampoline)) {
        KBLog("KBSE Core: kfs archive-open hook INSTALL FAILED");
        return false;
    }
    g_kfsArchiveOpenTrampoline = (DWORD)g_hookKfsArchiveOpen.trampoline;
    g_realKfsArchiveOpen = (KfsArchiveOpen_t)g_kfsArchiveOpenTrampoline;
    g_kfsArchiveOpenHookInstalled = true;
    KBLog("KBSE Core: kfs archive-open hook installed (tramp=0x%X)", g_kfsArchiveOpenTrampoline);
    return true;
}

static bool RegisterKfsArchiveOpenCallback(KBSE_ArchiveOpen_Callback callback) {
    if (!callback) return false;
    if (g_kfsArchiveOpenCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallKfsArchiveOpenHook()) return false;
    g_kfsArchiveOpenCallbacks[g_kfsArchiveOpenCallbackCount++] = callback;
    KBLog("KBSE Core: kfs archive-open callback registered (total=%d)", g_kfsArchiveOpenCallbackCount);
    return true;
}

// ── D3D9 hook module ───────────────────────────────────────────────────────
// Core owns ONE hook per D3D9 function; plugins register callbacks.
// Uses same pattern as meshinject: poll for d3d9.dll, create temp device,
// read vtable, install 5-byte JMP hooks on function bodies.
// Hooks are installed lazily on first D3D9 callback registration.

// VTable index constants — IDirect3DDevice9 slots per Windows 10 SDK
// 10.0.22621.0 shared/d3d9.h (3 IUnknown + declaration order). Re-verified
// during the real-d3d9 trampoline fix: real d3d9.dll slot prologues include
// `6A xx B8 <imm32> E8 <rel32>` (MSVC __chkstk-style stack probe), which
// HookHelpers.h now decodes to true lengths and relocates for the trampoline.
#define D3D9_ENDSCENE              42
#define D3D9_DRAWINDEXEDPRIMITIVE  82
#define D3D9_SETVERTEXSHADER       92
#define D3D9_SETVERTEXSHADERCONSTANTF 94
#define D3D9_SETVERTEXDECLARATION  87
#define D3D9_SETSTREAMSOURCE       100
#define D3D9_SETINDICES            104
#define D3D9_SETTRANSFORM          44

// Type definitions for hooked D3D9 functions
typedef HRESULT (__stdcall *EndScene_t)(IDirect3DDevice9*);

typedef HRESULT (__stdcall *DrawIndexedPrimitive_t)(
    IDirect3DDevice9*, D3DPRIMITIVETYPE, INT, UINT, UINT, UINT, UINT);

typedef HRESULT (__stdcall *SetVertexShader_t)(IDirect3DDevice9*, IDirect3DVertexShader9*);

typedef HRESULT (__stdcall *SetVertexShaderConstantF_t)(
    IDirect3DDevice9*, UINT, CONST float*, UINT);

typedef HRESULT (__stdcall *SetVertexDeclaration_t)(IDirect3DDevice9*, IDirect3DVertexDeclaration9*);

typedef HRESULT (__stdcall *SetStreamSource_t)(
    IDirect3DDevice9*, UINT, IDirect3DVertexBuffer9*, UINT, UINT);

typedef HRESULT (__stdcall *SetIndices_t)(IDirect3DDevice9*, IDirect3DIndexBuffer9*);

typedef HRESULT (__stdcall *SetTransform_t)(IDirect3DDevice9*, D3DTRANSFORMSTATETYPE, CONST D3DMATRIX*);

// ── EndScene ───────────────────────────────────────────────────────────────
// v8.5 periodic health check — every 60 frames HookedEndScene verifies core's
// crash-diagnostics globals are intact (read-only, __try/__except). One counter
// increment per frame (microseconds); the full check runs only every 60 frames.
// Defined near the crash-diagnostics section (needs IsUsablePtr/ScanCanaryRegion).
static DWORD g_healthFrame = 0;
static void HealthCheckFrame();
static KBSE_EndScene_Pre_Callback g_endScenePreCallbacks[MAX_CALLBACKS];
static int g_endScenePreCount = 0;
static KBSE_EndScene_Post_Callback g_endScenePostCallbacks[MAX_CALLBACKS];
static int g_endScenePostCount = 0;
static Hook g_hookEndScene;
static EndScene_t g_realEndScene = NULL;

static HRESULT __stdcall HookedEndScene(IDirect3DDevice9* device) {
    HealthCheckFrame(); // v8.5: one increment per frame, full check every 60
    for (int i = 0; i < g_endScenePreCount; i++)
        g_endScenePreCallbacks[i](device);

    EndScene_t orig = (EndScene_t)g_hookEndScene.trampoline;
    HRESULT hr = orig(device);

    for (int i = 0; i < g_endScenePostCount; i++)
        g_endScenePostCallbacks[i](device);

    return hr;
}

// ── DrawIndexedPrimitive ───────────────────────────────────────────────────
static KBSE_DIP_Callback g_dipCallbacks[MAX_CALLBACKS];
static int g_dipCallbackCount = 0;
static Hook g_hookDIP;
static DrawIndexedPrimitive_t g_realDIP = NULL;

static HRESULT __stdcall HookedDrawIndexedPrimitive(
    IDirect3DDevice9* device,
    D3DPRIMITIVETYPE PrimitiveType, INT BaseVertexIndex,
    UINT MinVertexIndex, UINT NumVertices,
    UINT StartIndex, UINT PrimitiveCount)
{
    bool skip = false;
    for (int i = 0; i < g_dipCallbackCount; i++) {
        if (g_dipCallbacks[i](device, &PrimitiveType, &BaseVertexIndex,
            &MinVertexIndex, &NumVertices, &StartIndex, &PrimitiveCount))
        {
            skip = true;
        }
    }

    if (skip) return S_OK;

    DrawIndexedPrimitive_t orig = (DrawIndexedPrimitive_t)g_hookDIP.trampoline;
    return orig(device, PrimitiveType, BaseVertexIndex,
                MinVertexIndex, NumVertices, StartIndex, PrimitiveCount);
}

// ── SetVertexShaderConstantF ───────────────────────────────────────────────
static KBSE_SetVertexShaderConstantF_Pre_Callback g_vscfPreCallbacks[MAX_CALLBACKS];
static int g_vscfPreCount = 0;
static KBSE_SetVertexShaderConstantF_Post_Callback g_vscfPostCallbacks[MAX_CALLBACKS];
static int g_vscfPostCount = 0;
static Hook g_hookVSCF;

static HRESULT __stdcall HookedSetVertexShaderConstantF(
    IDirect3DDevice9* device,
    UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount)
{
    for (int i = 0; i < g_vscfPreCount; i++)
        g_vscfPreCallbacks[i](device, StartRegister, pConstantData, Vector4fCount);

    SetVertexShaderConstantF_t orig = (SetVertexShaderConstantF_t)g_hookVSCF.trampoline;
    HRESULT hr = orig(device, StartRegister, pConstantData, Vector4fCount);

    for (int i = 0; i < g_vscfPostCount; i++)
        g_vscfPostCallbacks[i](device, StartRegister, pConstantData, Vector4fCount);

    return hr;
}

// ── SetStreamSource ────────────────────────────────────────────────────────
static KBSE_SetStreamSource_Pre_Callback g_ssPreCallbacks[MAX_CALLBACKS];
static int g_ssPreCount = 0;
static KBSE_SetStreamSource_Post_Callback g_ssPostCallbacks[MAX_CALLBACKS];
static int g_ssPostCount = 0;
static Hook g_hookSS;

static HRESULT __stdcall HookedSetStreamSource(
    IDirect3DDevice9* device,
    UINT StreamNumber, IDirect3DVertexBuffer9* pStreamData, UINT OffsetInBytes, UINT Stride)
{
    for (int i = 0; i < g_ssPreCount; i++)
        g_ssPreCallbacks[i](device, StreamNumber, pStreamData, OffsetInBytes, Stride);

    SetStreamSource_t orig = (SetStreamSource_t)g_hookSS.trampoline;
    HRESULT hr = orig(device, StreamNumber, pStreamData, OffsetInBytes, Stride);

    for (int i = 0; i < g_ssPostCount; i++)
        g_ssPostCallbacks[i](device, StreamNumber, pStreamData, OffsetInBytes, Stride);

    return hr;
}

// ── SetIndices ─────────────────────────────────────────────────────────────
static KBSE_SetIndices_Pre_Callback g_siPreCallbacks[MAX_CALLBACKS];
static int g_siPreCount = 0;
static KBSE_SetIndices_Post_Callback g_siPostCallbacks[MAX_CALLBACKS];
static int g_siPostCount = 0;
static Hook g_hookSI;

static HRESULT __stdcall HookedSetIndices(
    IDirect3DDevice9* device,
    IDirect3DIndexBuffer9* pIndexData)
{
    for (int i = 0; i < g_siPreCount; i++)
        g_siPreCallbacks[i](device, pIndexData);

    SetIndices_t orig = (SetIndices_t)g_hookSI.trampoline;
    HRESULT hr = orig(device, pIndexData);

    for (int i = 0; i < g_siPostCount; i++)
        g_siPostCallbacks[i](device, pIndexData);

    return hr;
}

// ── SetVertexDeclaration ──────────────────────────────────────────────────
static KBSE_SetVertexDeclaration_Pre_Callback g_svdPreCallbacks[MAX_CALLBACKS];
static int g_svdPreCount = 0;
static KBSE_SetVertexDeclaration_Post_Callback g_svdPostCallbacks[MAX_CALLBACKS];
static int g_svdPostCount = 0;
static Hook g_hookSVD;

static HRESULT __stdcall HookedSetVertexDeclaration(
    IDirect3DDevice9* device,
    IDirect3DVertexDeclaration9* pDecl)
{
    for (int i = 0; i < g_svdPreCount; i++)
        g_svdPreCallbacks[i](device, pDecl);

    SetVertexDeclaration_t orig = (SetVertexDeclaration_t)g_hookSVD.trampoline;
    HRESULT hr = orig(device, pDecl);

    for (int i = 0; i < g_svdPostCount; i++)
        g_svdPostCallbacks[i](device, pDecl);

    return hr;
}

// ── SetTransform ──────────────────────────────────────────────────────────
static KBSE_SetTransform_Pre_Callback g_stPreCallbacks[MAX_CALLBACKS];
static int g_stPreCount = 0;
static KBSE_SetTransform_Post_Callback g_stPostCallbacks[MAX_CALLBACKS];
static int g_stPostCount = 0;
static Hook g_hookST;

static HRESULT __stdcall HookedSetTransform(
    IDirect3DDevice9* device,
    D3DTRANSFORMSTATETYPE State, CONST D3DMATRIX* pMatrix)
{
    for (int i = 0; i < g_stPreCount; i++)
        g_stPreCallbacks[i](device, State, pMatrix);

    SetTransform_t orig = (SetTransform_t)g_hookST.trampoline;
    HRESULT hr = orig(device, State, pMatrix);

    for (int i = 0; i < g_stPostCount; i++)
        g_stPostCallbacks[i](device, State, pMatrix);

    return hr;
}

// ── SetVertexShader ───────────────────────────────────────────────────────
static KBSE_SetVertexShader_Pre_Callback g_svsPreCallbacks[MAX_CALLBACKS];
static int g_svsPreCount = 0;
static KBSE_SetVertexShader_Post_Callback g_svsPostCallbacks[MAX_CALLBACKS];
static int g_svsPostCount = 0;
static Hook g_hookSVS;

static HRESULT __stdcall HookedSetVertexShader(
    IDirect3DDevice9* device,
    IDirect3DVertexShader9* pShader)
{
    for (int i = 0; i < g_svsPreCount; i++)
        g_svsPreCallbacks[i](device, pShader);

    SetVertexShader_t orig = (SetVertexShader_t)g_hookSVS.trampoline;
    HRESULT hr = orig(device, pShader);

    for (int i = 0; i < g_svsPostCount; i++)
        g_svsPostCallbacks[i](device, pShader);

    return hr;
}

// ── D3D9 hook installation ────────────────────────────────────────────────
static bool g_d3d9HooksInstalled = false;
static bool g_d3d9InstallAttempted = false;

struct D3D9HookEntry {
    void** hookPtr;
    DWORD  vtableIndex;
    void*  hookFunc;
    const char* name;
};

static bool InstallD3D9Hooks() {
    if (g_d3d9HooksInstalled) return true;
    if (g_d3d9InstallAttempted) return false;
    g_d3d9InstallAttempted = true;

    // Step 1: Wait for d3d9.dll
    HMODULE hD3D9 = NULL;
    for (int retry = 0; retry < 40; retry++) {
        hD3D9 = GetModuleHandleA("d3d9.dll");
        if (hD3D9) break;
        Sleep(50);
    }
    if (!hD3D9) {
        KBLog("KBSE Core: d3d9.dll not found after polling");
        return false;
    }

    // Step 2: Get Direct3DCreate9
    typedef IDirect3D9* (WINAPI *D3D9Create9_t)(UINT);
    D3D9Create9_t realCreate9 = (D3D9Create9_t)GetProcAddress(hD3D9, "Direct3DCreate9");
    if (!realCreate9) {
        KBLog("KBSE Core: Direct3DCreate9 not found");
        return false;
    }

    // Step 3: Create temp window + temp device
    HWND hTempWnd = CreateWindowExA(0, "STATIC", "", WS_POPUP,
        0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!hTempWnd) {
        KBLog("KBSE Core: temp window creation failed");
        return false;
    }

    IDirect3D9* tempD3D9 = realCreate9(D3D_SDK_VERSION);
    if (!tempD3D9) {
        KBLog("KBSE Core: temp IDirect3D9 creation failed");
        DestroyWindow(hTempWnd);
        return false;
    }

    D3DPRESENT_PARAMETERS pp = {};
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_A8R8G8B8;
    pp.BackBufferWidth = 64;
    pp.BackBufferHeight = 64;
    pp.hDeviceWindow = hTempWnd;

    IDirect3DDevice9* tempDevice = NULL;
    HRESULT hr = tempD3D9->CreateDevice(
        D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL,
        hTempWnd,
        D3DCREATE_SOFTWARE_VERTEXPROCESSING,
        &pp, &tempDevice);

    if (FAILED(hr)) {
        hr = tempD3D9->CreateDevice(
            D3DADAPTER_DEFAULT, D3DDEVTYPE_REF,
            hTempWnd,
            D3DCREATE_SOFTWARE_VERTEXPROCESSING,
            &pp, &tempDevice);
    }

    if (FAILED(hr) || !tempDevice) {
        KBLog("KBSE Core: temp device creation failed (0x%08X)", hr);
        tempD3D9->Release();
        DestroyWindow(hTempWnd);
        return false;
    }

    // Step 4: Read vtable and get function body addresses
    BYTE** vt = *(BYTE***)tempDevice;

    // Step 5: Install all hooks
    struct { void** hookPtr; DWORD vtableIndex; void* hookFunc; const char* name; } hookList[] = {
        { (void**)&g_hookEndScene,   D3D9_ENDSCENE,              HookedEndScene,             "EndScene" },
        { (void**)&g_hookDIP,        D3D9_DRAWINDEXEDPRIMITIVE,  HookedDrawIndexedPrimitive, "DrawIndexedPrimitive" },
        { (void**)&g_hookVSCF,       D3D9_SETVERTEXSHADERCONSTANTF, HookedSetVertexShaderConstantF, "SetVertexShaderConstantF" },
        { (void**)&g_hookSS,         D3D9_SETSTREAMSOURCE,       HookedSetStreamSource,       "SetStreamSource" },
        { (void**)&g_hookSI,         D3D9_SETINDICES,            HookedSetIndices,            "SetIndices" },
        { (void**)&g_hookSVD,        D3D9_SETVERTEXDECLARATION,  HookedSetVertexDeclaration,  "SetVertexDeclaration" },
        { (void**)&g_hookST,         D3D9_SETTRANSFORM,          HookedSetTransform,          "SetTransform" },
        { (void**)&g_hookSVS,        D3D9_SETVERTEXSHADER,       HookedSetVertexShader,       "SetVertexShader" },
    };

    for (int i = 0; i < (int)(sizeof(hookList)/sizeof(hookList[0])); i++) {
        void* funcAddr = (void*)vt[hookList[i].vtableIndex];
        KBLog("KBSE Core: D3D9 %s at %p", hookList[i].name, funcAddr);

        Hook* hook = (Hook*)hookList[i].hookPtr;
        if (!hook->Install((DWORD)(ULONG_PTR)funcAddr, hookList[i].hookFunc)) {
            KBLog("KBSE Core: FAILED to hook D3D9 %s", hookList[i].name);
        } else {
            KBLog("KBSE Core: D3D9 %s hook installed", hookList[i].name);
        }
    }

    // Step 6: Release temp resources (hooks remain)
    tempDevice->Release();
    tempD3D9->Release();
    DestroyWindow(hTempWnd);

    // Capture real DIP trampoline for plugins that need to call it directly
    g_realDIP = (DrawIndexedPrimitive_t)g_hookDIP.trampoline;

    g_d3d9HooksInstalled = true;
    KBLog("KBSE Core: All D3D9 hooks installed successfully");
    return true;
}

// ── Real D3D9 function accessors (wrappers for lazy-populated pointers) ────
static HRESULT __stdcall CoreRealDrawIndexedPrimitive(
    IDirect3DDevice9* device,
    D3DPRIMITIVETYPE PrimitiveType, INT BaseVertexIndex,
    UINT MinVertexIndex, UINT NumVertices,
    UINT StartIndex, UINT PrimitiveCount)
{
    if (!g_realDIP) return E_FAIL;
    return g_realDIP(device, PrimitiveType, BaseVertexIndex,
                     MinVertexIndex, NumVertices, StartIndex, PrimitiveCount);
}

// ── D3D9 callback registration functions ──────────────────────────────────
static bool RegisterEndScenePreCallback(KBSE_EndScene_Pre_Callback callback) {
    if (!callback) return false;
    if (g_endScenePreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_endScenePreCallbacks[g_endScenePreCount++] = callback;
    KBLog("KBSE Core: EndScene_Pre callback registered (total=%d)", g_endScenePreCount);
    return true;
}
static bool RegisterEndScenePostCallback(KBSE_EndScene_Post_Callback callback) {
    if (!callback) return false;
    if (g_endScenePostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_endScenePostCallbacks[g_endScenePostCount++] = callback;
    KBLog("KBSE Core: EndScene_Post callback registered (total=%d)", g_endScenePostCount);
    return true;
}
static bool RegisterDIPCallback(KBSE_DIP_Callback callback) {
    if (!callback) return false;
    if (g_dipCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_dipCallbacks[g_dipCallbackCount++] = callback;
    KBLog("KBSE Core: DIP callback registered (total=%d)", g_dipCallbackCount);
    return true;
}
static bool RegisterSetVertexShaderConstantFPreCallback(KBSE_SetVertexShaderConstantF_Pre_Callback callback) {
    if (!callback) return false;
    if (g_vscfPreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_vscfPreCallbacks[g_vscfPreCount++] = callback;
    KBLog("KBSE Core: VSCF_Pre callback registered (total=%d)", g_vscfPreCount);
    return true;
}
static bool RegisterSetVertexShaderConstantFPostCallback(KBSE_SetVertexShaderConstantF_Post_Callback callback) {
    if (!callback) return false;
    if (g_vscfPostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_vscfPostCallbacks[g_vscfPostCount++] = callback;
    KBLog("KBSE Core: VSCF_Post callback registered (total=%d)", g_vscfPostCount);
    return true;
}
static bool RegisterSetStreamSourcePreCallback(KBSE_SetStreamSource_Pre_Callback callback) {
    if (!callback) return false;
    if (g_ssPreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_ssPreCallbacks[g_ssPreCount++] = callback;
    KBLog("KBSE Core: SS_Pre callback registered (total=%d)", g_ssPreCount);
    return true;
}
static bool RegisterSetStreamSourcePostCallback(KBSE_SetStreamSource_Post_Callback callback) {
    if (!callback) return false;
    if (g_ssPostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_ssPostCallbacks[g_ssPostCount++] = callback;
    KBLog("KBSE Core: SS_Post callback registered (total=%d)", g_ssPostCount);
    return true;
}
static bool RegisterSetIndicesPreCallback(KBSE_SetIndices_Pre_Callback callback) {
    if (!callback) return false;
    if (g_siPreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_siPreCallbacks[g_siPreCount++] = callback;
    KBLog("KBSE Core: SI_Pre callback registered (total=%d)", g_siPreCount);
    return true;
}
static bool RegisterSetIndicesPostCallback(KBSE_SetIndices_Post_Callback callback) {
    if (!callback) return false;
    if (g_siPostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_siPostCallbacks[g_siPostCount++] = callback;
    KBLog("KBSE Core: SI_Post callback registered (total=%d)", g_siPostCount);
    return true;
}
static bool RegisterSetVertexDeclarationPreCallback(KBSE_SetVertexDeclaration_Pre_Callback callback) {
    if (!callback) return false;
    if (g_svdPreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_svdPreCallbacks[g_svdPreCount++] = callback;
    KBLog("KBSE Core: SVD_Pre callback registered (total=%d)", g_svdPreCount);
    return true;
}
static bool RegisterSetVertexDeclarationPostCallback(KBSE_SetVertexDeclaration_Post_Callback callback) {
    if (!callback) return false;
    if (g_svdPostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_svdPostCallbacks[g_svdPostCount++] = callback;
    KBLog("KBSE Core: SVD_Post callback registered (total=%d)", g_svdPostCount);
    return true;
}
static bool RegisterSetTransformPreCallback(KBSE_SetTransform_Pre_Callback callback) {
    if (!callback) return false;
    if (g_stPreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_stPreCallbacks[g_stPreCount++] = callback;
    KBLog("KBSE Core: ST_Pre callback registered (total=%d)", g_stPreCount);
    return true;
}
static bool RegisterSetTransformPostCallback(KBSE_SetTransform_Post_Callback callback) {
    if (!callback) return false;
    if (g_stPostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_stPostCallbacks[g_stPostCount++] = callback;
    KBLog("KBSE Core: ST_Post callback registered (total=%d)", g_stPostCount);
    return true;
}
static bool RegisterSetVertexShaderPreCallback(KBSE_SetVertexShader_Pre_Callback callback) {
    if (!callback) return false;
    if (g_svsPreCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_svsPreCallbacks[g_svsPreCount++] = callback;
    KBLog("KBSE Core: SVS_Pre callback registered (total=%d)", g_svsPreCount);
    return true;
}
static bool RegisterSetVertexShaderPostCallback(KBSE_SetVertexShader_Post_Callback callback) {
    if (!callback) return false;
    if (g_svsPostCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_svsPostCallbacks[g_svsPostCount++] = callback;
    KBLog("KBSE Core: SVS_Post callback registered (total=%d)", g_svsPostCount);
    return true;
}

// ── PeekMessageW hook (v4+) ────────────────────────────────────────────────
// Forward declaration (defined in the Lua loader section)
static void* ReadGlobalLuaState();
static KBSE_PeekMessageW_Callback g_peekMsgCallbacks[MAX_CALLBACKS];
static int g_peekMsgCallbackCount = 0;
static Hook g_hookPeekMsg;
typedef BOOL (WINAPI *PeekMessageW_t)(LPMSG, HWND, UINT, UINT, UINT);
static PeekMessageW_t RealPeekMessageW = NULL;

static BOOL WINAPI HookedPeekMessageW(LPMSG lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax, UINT wRemoveMsg) {
    BOOL result = RealPeekMessageW(lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax, wRemoveMsg);
    for (int i = 0; i < g_peekMsgCallbackCount; i++) {
        g_peekMsgCallbacks[i](lpMsg, result);
    }
    return result;
}

static bool InstallPeekMessageWHook() {
    if (RealPeekMessageW) return true;
    HMODULE hUser32 = GetModuleHandleA("user32.dll");
    if (!hUser32) return false;
    void* addr = GetProcAddress(hUser32, "PeekMessageW");
    if (!addr) return false;
    if (!g_hookPeekMsg.Install((DWORD)addr, HookedPeekMessageW)) return false;
    RealPeekMessageW = (PeekMessageW_t)g_hookPeekMsg.trampoline;
    KBLog("KBSE Core: PeekMessageW hook installed at 0x%p", addr);
    return true;
}

static bool RegisterPeekMessageWCallback(KBSE_PeekMessageW_Callback callback) {
    if (!callback) return false;
    if (g_peekMsgCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallPeekMessageWHook()) return false;
    g_peekMsgCallbacks[g_peekMsgCallbackCount++] = callback;
    KBLog("KBSE Core: PeekMessageW callback registered (total=%d)", g_peekMsgCallbackCount);
    return true;
}

// ── Deferred Lua injection (fires from PeekMessageW when Lua VM is stable) ──
static void PostLuaInitReg();

// ── Lua registration event timeline (v8.6 crash diagnostics) ───────────────
// Records Lua-registration-related events in a fixed memory ring (16 bytes per
// event, 128 entries ≈ 2KB) so a crash report can show "what happened right
// before the crash". No file I/O, no locks — single-writer ring; a crash reader
// may see slightly stale data, which is acceptable. tick uses GetTickCount (hooked
// by core, but still returns real ms).
#define EVENT_RING_SIZE 128
enum { EV_TRY = 0, EV_FLUSH = 1, EV_RESOLVE_OK = 2, EV_RESOLVE_FAIL = 3, EV_DEFERRED = 4 };
struct RegEvent { DWORD tick; int type; DWORD a, b; };
static RegEvent g_eventRing[EVENT_RING_SIZE];
static int g_eventRingPos = 0;
static int g_eventRingCount = 0;
static void RegEventPush(int type, DWORD a, DWORD b) {
    RegEvent* e = &g_eventRing[g_eventRingPos];
    e->tick = GetTickCount();
    e->type = type; e->a = a; e->b = b;
    g_eventRingPos = (g_eventRingPos + 1) % EVENT_RING_SIZE;
    if (g_eventRingCount < EVENT_RING_SIZE) g_eventRingCount++;
}

// ── Lua registration source tracking (v8 crash diagnostics) ────────────────
// Which trigger drove the LAST registration flush. Each hook sets this right
// before it calls into the registration path; GetLuaRegCrashState reads it at
// crash time so the report can answer "which hook wrote the VM". Declared
// early because CoreDeferredInjectCallback sets it.
enum { REGSRC_UNKNOWN = 0, REGSRC_PEEKMSG = 1, REGSRC_HANDLER = 2, REGSRC_WRAPPER = 3 };
static DWORD g_lastRegSource = REGSRC_UNKNOWN;

// Once the game's Lua handler dispatch or the Lua function-registration wrapper
// has fired, ALL Lua registration is driven from those
// hooks (safe timing: after the game's Lua handler dispatch completes / at the
// game's own registration point during Lua API init). PeekMessageW is only a
// ONE-SHOT startup fallback for the main-menu's first VM, because writing the
// VM from PeekMessageW during save/load / new game (VM teardown/recreation)
// is what caused the random new-game crashes
// (see .trellis/tasks/07-31-fix-core-lua-reg-timing).
static bool g_handlerDispatchFired = false;

// v8.1 canary diagnostics: cumulative fire count, set in OnHandlerDispatch in
// the SAME function as g_handlerDispatchFired = true (and never reset). If a
// crash snapshot shows handlerDispatchCount > 0 but handlerDispatchFired == 0,
// the memory was clobbered to zero by an out-of-bounds write — proving the
// game side corrupted version.dll's .data section.
static DWORD g_handlerDispatchCount = 0;

// The Lua function-registration wrapper has fired. Declared here
// (before CoreDeferredInjectCallback uses it); its hook state lives with the
// other Lua-hook globals below. Once set, the PeekMessageW fallback is dead
// and registration is owned by the wrapper hook (safe by construction).
static bool g_wrapperFired = false;

static void CoreDeferredInjectCallback(LPMSG msg, BOOL result) {
    (void)msg; (void)result;
    // PeekMessageW is now only a one-shot startup fallback: once either safe
    // trigger (handler dispatch or reg wrapper) has fired, stop writing the VM
    // from the message pump.
    if (g_handlerDispatchFired || g_wrapperFired) return;
    if (g_luaInjected) return;
    g_lastRegSource = REGSRC_PEEKMSG; // crash diagnostics: who wrote the VM
    PostLuaInitReg();
    if (g_luaInjected) {
        RegEventPush(EV_DEFERRED, 0, 0); // v8.6 timeline
        KBLog("KBSE Core: uiAdd registered via deferred inject");
    }
}

static bool g_coreInjectCbRegistered = false;
static void InstallCoreDeferredInject() {
    if (g_coreInjectCbRegistered) return;
    if (!g_peekMsgCallbackCount && !InstallPeekMessageWHook()) {
        KBLog("KBSE Core: FAILED to install PeekMessageW hook for deferred inject");
        return;
    }
    if (g_peekMsgCallbackCount >= MAX_CALLBACKS) return;
    g_peekMsgCallbacks[g_peekMsgCallbackCount++] = CoreDeferredInjectCallback;
    g_coreInjectCbRegistered = true;
    KBLog("KBSE Core: deferred inject callback registered");
}

// ── mesh-loading function hook (game mesh loading) ─────────────────────
static KBSE_Sub828BB0_Callback g_meshLoadCallbacks[MAX_CALLBACKS];
static int g_meshLoadCallbackCount = 0;
static Hook g_hook828BB0;
typedef void* (__fastcall *Sub828BB0_t)(char* Source, char a2);
static Sub828BB0_t g_real828BB0 = NULL;

static bool g_meshHookInstalled = false;

static void* __fastcall HookedSub828BB0(char* Source, char a2) {
    void* mesh = g_real828BB0(Source, a2);
    if (Source && mesh) {
        for (int i = 0; i < g_meshLoadCallbackCount; i++) {
            g_meshLoadCallbacks[i](Source, mesh);
        }
    }
    return mesh;
}

static bool Install828BB0Hook() {
    if (g_meshHookInstalled) return true;

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: mesh-loading hook FAILED — no exe module");
        return false;
    }

    // mesh-loading function at image base 0x400000
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x828BB0;
    KBLog("KBSE Core: mesh-loading at 0x%X (base=0x%X)", addr, base);

    if (!g_hook828BB0.Install(addr, HookedSub828BB0)) {
        KBLog("KBSE Core: mesh-loading hook INSTALL FAILED");
        return false;
    }

    g_real828BB0 = (Sub828BB0_t)g_hook828BB0.trampoline;
    g_meshHookInstalled = true;
    KBLog("KBSE Core: mesh-loading hook installed");
    return true;
}

static bool RegisterSub828BB0Callback(KBSE_Sub828BB0_Callback callback) {
    if (!callback) return false;
    if (g_meshLoadCallbackCount >= MAX_CALLBACKS) return false;
    if (!Install828BB0Hook()) return false;
    g_meshLoadCallbacks[g_meshLoadCallbackCount++] = callback;
    KBLog("KBSE Core: mesh-loading callback registered (total=%d)", g_meshLoadCallbackCount);
    return true;
}

// ── mesh-render function hook (game mesh render) ────────────────────────
// mesh-render function at image base 0x400000.
// Signature: unsigned int __fastcall mesh-render(void* a1, void* a2)
// a1 = render context, a2 = mesh pointer (__m128*).
// Resolves mesh pointer to model name via the model-name hash table.
static KBSE_Sub807C90_Callback g_renderCallbacks[MAX_CALLBACKS];
static int g_renderCallbackCount = 0;
static Hook g_hook807C90;
typedef unsigned int (__fastcall *Sub807C90_t)(void* a1, void* a2);
static Sub807C90_t g_real807C90 = NULL;
static char g_renderModelName[260] = {0};
static bool g_807C90HookInstalled = false;

static unsigned int __fastcall HookedSub807C90(void* a1, void* a2) {
    // Resolve model name from hash table BEFORE calling trampoline
    // so DIP callbacks (which fire during trampoline) can read it.
    //
    // a1 = render context (scene node, same as the render-context helper's "this").
    // a2 = RenderEntry* (6× __m128 = 96 bytes), NOT Mesh_c*.
    // Resolution: a1 → *(a1+204) → ctx → *(ctx+536) → meshArray → meshArray[meshIndex] → meshPtr → hash table
    const char* resolvedName = NULL;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");

    if (kbExe && a1 && a2) {
        // Step 1: get scene context struct at a1+204 (same layout as the render-context helper's *(this+204))
        DWORD ctx = *(DWORD*)((DWORD)a1 + 204);
        if (ctx) {
            // Step 2: get mesh index from RenderEntry.dword0 (a2[0].m128_i32[0])
            int meshIndex = ((int*)a2)[0];
            // Step 3: get Mesh_c** array at ctx+536
            DWORD meshArray = *(DWORD*)(ctx + 536);
            if (meshArray && meshIndex >= 0 && meshIndex < 4096) {
                // Step 4: get Mesh_c* pointer from array
                DWORD meshPtr = ((DWORD*)meshArray)[meshIndex];
                if (meshPtr) {
                    // Step 5: look up meshPtr in the model-name hash table
                    DWORD* table = (DWORD*)((DWORD)kbExe + 0x1947D60);
                    int mask = table[0x1000];
                    if (mask > 0 && mask < 4096) {
                        for (int i = 0; i <= mask; i++) {
                            if (table[i * 4] == meshPtr) {
                                resolvedName = (const char*)table[i * 4 + 1];
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if (resolvedName && resolvedName[0]) {
        strncpy_s(g_renderModelName, sizeof(g_renderModelName), resolvedName, _TRUNCATE);
    } else {
        g_renderModelName[0] = '\0';
    }

    // Fire pre-render callbacks BEFORE trampoline so DIP (which fires during trampoline)
    // can read the updated model name via plugin state.
    for (int i = 0; i < g_renderCallbackCount; i++) {
        g_renderCallbacks[i](g_renderModelName, a2);
    }

    // Call trampoline (DIP callbacks fire during this)
    unsigned int result = g_real807C90(a1, a2);

    return result;
}

static bool Install807C90Hook() {
    if (g_807C90HookInstalled) return true;

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: mesh-render hook FAILED — no exe module");
        return false;
    }

    // mesh-render function at image base 0x400000
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x807C90;
    KBLog("KBSE Core: mesh-render at 0x%X (base=0x%X)", addr, base);

    if (!g_hook807C90.Install(addr, HookedSub807C90)) {
        KBLog("KBSE Core: mesh-render hook INSTALL FAILED");
        return false;
    }

    g_real807C90 = (Sub807C90_t)g_hook807C90.trampoline;
    g_807C90HookInstalled = true;
    KBLog("KBSE Core: mesh-render hook installed");
    return true;
}

static bool RegisterSub807C90Callback(KBSE_Sub807C90_Callback callback) {
    if (!callback) return false;
    if (g_renderCallbackCount >= MAX_CALLBACKS) return false;
    if (!Install807C90Hook()) return false;
    g_renderCallbacks[g_renderCallbackCount++] = callback;
    KBLog("KBSE Core: mesh-render callback registered (total=%d)", g_renderCallbackCount);
    return true;
}

// ── Lua file loader function hook (Lua loader) ─────────────────────────
// Global lua_State* pointer in kb.exe (image base offset).
static void* ReadGlobalLuaState() {
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return NULL;
    DWORD addr = (DWORD)kbExe + 0xFBC5DC;
    return *(void**)addr;
}

static KBSE_Sub5CE270_Callback g_luaLoaderCallbacks[MAX_CALLBACKS];
static int g_luaLoaderCallbackCount = 0;
static Hook g_hookLuaLoader;
static DWORD g_luaLoaderTrampoline = 0;
static bool g_luaLoaderHookInstalled = false;

static void OnLuaLoader_Sub5CE270(void* /*L*/, const char* source) {
    // NOTE: The first arg from ECX at Lua-file-loader entry is NOT a valid lua_State*.
    // Lua file loader is a chunk loader, not a Lua API function. Do NOT use it as L.
    (void)source;
    for (int i = 0; i < g_luaLoaderCallbackCount; i++) {
        g_luaLoaderCallbacks[i](NULL, source);
    }
}

static void __declspec(naked) HookedLuaLoader_Sub5CE270() {
    __asm {
        push eax        // [esp]   = saved_eax
        push ecx        // [esp+4] = saved_ecx
        push edx        // [esp+8] = saved_edx
                        // [esp+12]= ret addr
                        // [esp+16]= source (first stack param)
        mov  eax, [esp + 16]    // Source param
        push eax
        mov  eax, [esp + 4]     // original ECX (lua_State* in thiscall)
        push eax
        call OnLuaLoader_Sub5CE270
        add  esp, 8
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_luaLoaderTrampoline]
    }
}

static bool InstallLuaLoaderHook() {
    if (g_luaLoaderHookInstalled) return true;

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: Lua-loader hook FAILED — no exe module");
        return false;
    }

    // Lua file loader at image base 0x400000
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x5CE270;
    KBLog("KBSE Core: Lua-loader at 0x%X (base=0x%X)", addr, base);

    if (!g_hookLuaLoader.Install(addr, HookedLuaLoader_Sub5CE270, &g_luaLoaderTrampoline)) {
        KBLog("KBSE Core: Lua-loader hook INSTALL FAILED");
        return false;
    }

    g_luaLoaderTrampoline = (DWORD)g_hookLuaLoader.trampoline;
    g_luaLoaderHookInstalled = true;
    KBLog("KBSE Core: Lua-loader hook installed");
    return true;
}

static bool RegisterLuaLoaderCallback(KBSE_Sub5CE270_Callback callback) {
    if (!callback) return false;
    if (g_luaLoaderCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallLuaLoaderHook()) return false;
    g_luaLoaderCallbacks[g_luaLoaderCallbackCount++] = callback;
    KBLog("KBSE Core: Lua loader callback registered (total=%d)", g_luaLoaderCallbackCount);
    return true;
}

// ── Animation load interception (v10+) ──────────────────────────────────────
// ModelForm needs per-unit action-name → bsa overrides. The game's animation
// loader (__fastcall ECX=filename EDX=param) loads a .bsa by name
// with NO unit context. The play-anim-by-name entry (__thiscall
// ECX=atom body, stack=[actionName, flag, param]) DOES know the unit (atom)
// and the action being played. So we hook BOTH:
//   - play-anim entry: record the atom (g_curAnimBody) + action name into a
//     global context (single-threaded game logic, safe).
//   - animation-loader entry: if we're inside a unit action playback AND a callback
//     wants to override the filename for (body, action), replace ECX (name).
//   - play-anim exit (after trampoline): clear the context.
// This scopes the interception to unit animation playback only — other
// animation loads (effects, UI) pass through untouched.
static KBSE_AnimLoad_Callback g_animLoadCallbacks[MAX_CALLBACKS];
static int g_animLoadCallbackCount = 0;
static Hook g_hookPlayAnim;   // play-anim entry
static Hook g_hookAnimLoad;   // animation loader
static DWORD g_playAnimTrampoline = 0;
static DWORD g_animLoadTrampoline = 0;
static bool g_playAnimHookInstalled = false;
static bool g_animLoadHookInstalled = false;

// Current unit-action context (set inside play-anim entry, read in anim loader).
static volatile DWORD g_curAnimBody = 0;      // atom body (actor+0x10)
static volatile DWORD g_curAnimActionPtr = 0; // action name string ptr

// Saved-return LIFO for the play-anim exit stub. play-anim returns via
// `mov esp,ebp; pop ebp; retn 0Ch` on ALL exits (verified in static analysis), so we can
// patch its return slot to land in PlayAnimExitStub, which clears the unit-
// action context before resuming the caller. A LIFO (instead of a single
// global) keeps the restore correct if play-anim is ever re-entered.
#define MAX_PLAY_ANIM_DEPTH 32
static DWORD g_playAnimRetStack[MAX_PLAY_ANIM_DEPTH];
static volatile DWORD g_playAnimRetDepth = 0;

// Called at animation-loader entry. Returns the override filename pointer or the
// original name (via *out). True if any callback replaced the name.
static bool AnimLoadIntercept(char** fileName) {
    if (g_animLoadCallbackCount == 0) return false;
    if (!g_curAnimBody || !g_curAnimActionPtr) return false;
    const char* action = (const char*)g_curAnimActionPtr;
    for (int i = 0; i < g_animLoadCallbackCount; i++) {
        if (g_animLoadCallbacks[i]((void*)g_curAnimBody, action, fileName))
            return true;
    }
    return false;
}

// animation loader: __fastcall(ECX=filename, EDX=param) → EAX. Hook preserves all
// registers, optionally swaps the filename arg, calls trampoline.
static void __declspec(naked) HookedAnimLoad_Sub69C8A0() {
    __asm {
        push eax        // [esp+20] = saved_eax
        push ecx        // [esp+16] = saved_ecx (filename)
        push edx        // [esp+12] = saved_edx
        push ebx        // [esp+8]  = saved_ebx
        push esi        // [esp+4]  = saved_esi
        push edi        // [esp+0]  = saved_edi
        // Pass &saved_ecx (the slot holding the filename) to the interceptor.
        lea  eax, [esp + 16]    // &saved_ecx
        push eax                // &fileName
        call AnimLoadIntercept  // bool; writes *(&saved_ecx) if replaced
        add  esp, 4
        test al, al
        jz   no_replace
        mov  ecx, [esp + 16]    // reload ecx = replaced filename
no_replace:
        pop  edi
        pop  esi
        pop  ebx
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_animLoadTrampoline]
    }
}

// Called via the patched return slot of play-anim (after its final
// `retn 0Ch`). The stack at this point equals the original caller's stack
// (the 3 args were consumed by retn 0Ch). Pops the saved return address from
// the LIFO, clears the unit-action context, and resumes the caller. Preserves
// AL (play-anim returns char in AL) and all callee-saved registers; only
// caller-saved ECX/EDX are used.
static void __declspec(naked) PlayAnimExitStub() {
    __asm {
        push eax            // save AL (return value); [esp] = X-4
        mov  ecx, dword ptr [g_playAnimRetDepth]
        test ecx, ecx
        jz   stub_empty
        sub  ecx, 1
        mov  dword ptr [g_playAnimRetDepth], ecx
        mov  edx, [g_playAnimRetStack + ecx*4]
        mov  dword ptr [g_curAnimBody], 0
        mov  dword ptr [g_curAnimActionPtr], 0
        pop  eax            // restore AL; esp = X
        jmp  edx
stub_empty:
        // No saved return (shouldn't happen) — clear context and return.
        mov  dword ptr [g_curAnimBody], 0
        mov  dword ptr [g_curAnimActionPtr], 0
        pop  eax
        ret
    }
}

// play-anim: __thiscall(ECX=atom body, stack=[actionName, flag, param]) → char.
// At entry: [esp]=ret, [esp+4]=actionName, [esp+8]=flag, [esp+0Ch]=param.
// (Same layout for the 3 play-anim tail-call thunks.)
// We record the context, patch the return slot so the function's final
// `retn 0Ch` lands in PlayAnimExitStub (which clears the context), restore
// regs, and JMP to the trampoline with the original stack intact.
static void __declspec(naked) HookedPlayAnim_Sub5A0030() {
    __asm {
        push eax        // [esp+20] = saved_eax
        push ecx        // [esp+16] = saved_ecx (atom body)
        push edx        // [esp+12] = saved_edx
        push ebx        // [esp+8]  = saved_ebx
        push esi        // [esp+4]  = saved_esi
        push edi        // [esp+0]  = saved_edi
        // After 6 pushes: [esp+24]=ret, [esp+28]=actionName.
        mov  eax, [esp + 16]    // body (ECX, saved_ecx)
        mov  g_curAnimBody, eax
        mov  eax, [esp + 28]    // actionName (original stack [esp+4] → +24)
        mov  g_curAnimActionPtr, eax
        // Patch the return slot → PlayAnimExitStub, which clears the context
        // when the function returns (retn 0Ch pops our stub, skips 3 args).
        mov  eax, [esp + 24]            // original return address
        mov  ecx, dword ptr [g_playAnimRetDepth]
        cmp  ecx, MAX_PLAY_ANIM_DEPTH
        jae  no_ret_patch               // overflow guard: leave ret slot alone
        mov  [g_playAnimRetStack + ecx*4], eax
        inc  ecx
        mov  dword ptr [g_playAnimRetDepth], ecx
        mov  dword ptr [esp + 24], offset PlayAnimExitStub
no_ret_patch:
        pop  edi
        pop  esi
        pop  ebx
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_playAnimTrampoline]
    }
}

static bool InstallPlayAnimHook() {
    if (g_playAnimHookInstalled) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;
    // play-anim entry at image base 0x400000
    DWORD addr = base - 0x400000 + 0x5A0030;
    if (!g_hookPlayAnim.Install(addr, HookedPlayAnim_Sub5A0030, &g_playAnimTrampoline)) {
        KBLog("KBSE Core: play-anim hook INSTALL FAILED");
        return false;
    }
    g_playAnimTrampoline = (DWORD)g_hookPlayAnim.trampoline;
    g_playAnimHookInstalled = true;
    KBLog("KBSE Core: play-anim hook installed (play-anim context)");
    return true;
}

static bool InstallAnimLoadHook() {
    if (g_animLoadHookInstalled) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;
    // animation loader at image base 0x400000
    DWORD addr = base - 0x400000 + 0x69C8A0;
    if (!g_hookAnimLoad.Install(addr, HookedAnimLoad_Sub69C8A0, &g_animLoadTrampoline)) {
        KBLog("KBSE Core: animation-loader hook INSTALL FAILED");
        return false;
    }
    g_animLoadTrampoline = (DWORD)g_hookAnimLoad.trampoline;
    g_animLoadHookInstalled = true;
    KBLog("KBSE Core: animation-loader hook installed (anim load intercept)");
    return true;
}

static bool RegisterAnimLoadCallback(KBSE_AnimLoad_Callback callback) {
    if (!callback) return false;
    if (g_animLoadCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallPlayAnimHook()) return false;
    if (!InstallAnimLoadHook()) return false;
    g_animLoadCallbacks[g_animLoadCallbackCount++] = callback;
    KBLog("KBSE Core: anim load callback registered (total=%d)", g_animLoadCallbackCount);
    return true;
}

// ── game abort routine hook (game unified abort) ──────────────────────────
// Game's controlled-abort routine: __cdecl varargs, NEVER returns (_exit).
// Every "Application aborted!" popup goes through it. Controlled aborts do
// NOT raise an exception, so VEH stays silent — this hook is the only
// authoritative capture point for the abort reason.
// Entry layout: [esp]=ret, [esp+4]=fmt, [esp+8..]=varargs (fmt stays valid
// because the trampoline continues the original call after our dispatch).
static KBSE_GameAbort_Callback g_abortCallbacks[MAX_CALLBACKS];
static int g_abortCallbackCount = 0;
static Hook g_hookAbort;
static DWORD g_abortTrampoline = 0;
static bool g_abortHookInstalled = false;

static void OnGameAbort(const char* fmt, void* varargs) {
    char msg[2048];
    if (!fmt) fmt = "";
    msg[sizeof(msg) - 1] = 0;
    _vsnprintf(msg, sizeof(msg) - 1, fmt, (va_list)varargs);
    for (int i = 0; i < g_abortCallbackCount; i++) {
        g_abortCallbacks[i](msg);
    }
}

static void __declspec(naked) HookedGameAbort() {
    __asm {
        pushad                      // [esp+32]=ret, [esp+36]=fmt, [esp+40..]=varargs
        lea  eax, [esp + 40]        // varargs[0] on the ORIGINAL caller stack
        push eax                    // arg2: va_list
        mov  eax, [esp + 40]        // fmt (esp shifted by 4 from the push: 36+4=40)
        push eax                    // arg1: fmt
        call OnGameAbort
        add  esp, 8
        popad
        jmp  dword ptr [g_abortTrampoline]   // game shows popup + _exit itself
    }
}

static bool InstallGameAbortHook() {
    if (g_abortHookInstalled) return true;

    // Game-only hook (kb.exe-specific RVA). Under editor.exe (KBEE) this does
    // not exist — skip cleanly instead of attempting and failing.
    if (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE) {
        return false;
    }

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: game abort hook FAILED — no exe module");
        return false;
    }

    // abort routine at image base 0x400000 (use the image-base address, not
    // the relative address, in the base formula or the address underflows below the module).
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x69d1f0;
    KBLog("KBSE Core: game abort (abort routine) at 0x%X (base=0x%X)", addr, base);

    if (!g_hookAbort.Install(addr, HookedGameAbort, &g_abortTrampoline)) {
        KBLog("KBSE Core: game abort hook INSTALL FAILED");
        return false;
    }

    g_abortTrampoline = (DWORD)g_hookAbort.trampoline;
    g_abortHookInstalled = true;
    KBLog("KBSE Core: game abort hook installed");
    return true;
}

static bool RegisterGameAbortCallback(KBSE_GameAbort_Callback callback) {
    if (!callback) return false;
    if (g_abortCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGameAbortHook()) return false;
    g_abortCallbacks[g_abortCallbackCount++] = callback;
    KBLog("KBSE Core: game abort callback registered (total=%d)", g_abortCallbackCount);
    return true;
}

// ── game log-dispatch routine hook (game log dispatch) ────────────────────
// Formats a log line and dispatches it to sinks; Lua load/execute errors and
// warnings all go through it. __cdecl varargs, DOES return normally.
// Entry layout: [esp]=ret, [esp+4]=fmt, [esp+8..]=varargs.
static KBSE_GameLog_Callback g_gameLogCallbacks[MAX_CALLBACKS];
static int g_gameLogCallbackCount = 0;
static Hook g_hookGameLog;
static DWORD g_gameLogTrampoline = 0;
static bool g_gameLogHookInstalled = false;

static void OnGameLog(const char* fmt, void* varargs) {
    char msg[2048];
    if (!fmt) fmt = "";
    msg[sizeof(msg) - 1] = 0;
    _vsnprintf(msg, sizeof(msg) - 1, fmt, (va_list)varargs);
    for (int i = 0; i < g_gameLogCallbackCount; i++) {
        g_gameLogCallbacks[i](msg);
    }
}

static void __declspec(naked) HookedGameLog() {
    __asm {
        pushad                      // [esp+32]=ret, [esp+36]=fmt, [esp+40..]=varargs
        lea  eax, [esp + 40]
        push eax
        mov  eax, [esp + 40]
        push eax
        call OnGameLog
        add  esp, 8
        popad
        jmp  dword ptr [g_gameLogTrampoline]   // original formats + dispatches
    }
}

static bool InstallGameLogHook() {
    if (g_gameLogHookInstalled) return true;

    // Game-only hook (kb.exe-specific RVA). Under editor.exe (KBEE) this does
    // not exist — skip cleanly instead of attempting and failing.
    if (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE) {
        return false;
    }

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: game log hook FAILED — no exe module");
        return false;
    }

    // log-dispatch routine at image base 0x400000.
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x69d3f0;
    KBLog("KBSE Core: game log (log-dispatch routine) at 0x%X (base=0x%X)", addr, base);

    if (!g_hookGameLog.Install(addr, HookedGameLog, &g_gameLogTrampoline)) {
        KBLog("KBSE Core: game log hook INSTALL FAILED");
        return false;
    }

    g_gameLogTrampoline = (DWORD)g_hookGameLog.trampoline;
    g_gameLogHookInstalled = true;
    KBLog("KBSE Core: game log hook installed");
    return true;
}

static bool RegisterGameLogCallback(KBSE_GameLog_Callback callback) {
    if (!callback) return false;
    if (g_gameLogCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGameLogHook()) return false;
    g_gameLogCallbacks[g_gameLogCallbackCount++] = callback;
    KBLog("KBSE Core: game log callback registered (total=%d)", g_gameLogCallbackCount);
    return true;
}

// ── MessageBoxA/W hooks (v7+) ─────────────────────────────────────────────
// Core owns ONE hook per user32 MessageBox function; plugins observe via
// callbacks. Absorbs the old plugin-side MessageBox hooks (07-21 task).
// GetProcAddress at register time (never LoadLibraryA from DllMain).
static KBSE_MessageBoxA_Callback g_msgBoxACallbacks[MAX_CALLBACKS];
static int g_msgBoxACallbackCount = 0;
static KBSE_MessageBoxW_Callback g_msgBoxWCallbacks[MAX_CALLBACKS];
static int g_msgBoxWCallbackCount = 0;
static Hook g_hookMsgBoxA;
static Hook g_hookMsgBoxW;
typedef int (WINAPI *MessageBoxA_t)(HWND, LPCSTR, LPCSTR, UINT);
typedef int (WINAPI *MessageBoxW_t)(HWND, LPCWSTR, LPCWSTR, UINT);
static MessageBoxA_t RealMessageBoxA = NULL;
static MessageBoxW_t RealMessageBoxW = NULL;

static int WINAPI HookedMessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType) {
    for (int i = 0; i < g_msgBoxACallbackCount; i++)
        g_msgBoxACallbacks[i](lpText, lpCaption, uType);
    return RealMessageBoxA(hWnd, lpText, lpCaption, uType);
}

static int WINAPI HookedMessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType) {
    for (int i = 0; i < g_msgBoxWCallbackCount; i++)
        g_msgBoxWCallbacks[i](lpText, lpCaption, uType);
    return RealMessageBoxW(hWnd, lpText, lpCaption, uType);
}

static bool InstallMessageBoxAHook() {
    if (RealMessageBoxA) return true;
    HMODULE hUser32 = GetModuleHandleA("user32.dll");
    if (!hUser32) return false;
    void* addr = GetProcAddress(hUser32, "MessageBoxA");
    if (!addr) return false;
    if (!g_hookMsgBoxA.Install((DWORD)addr, HookedMessageBoxA)) return false;
    RealMessageBoxA = (MessageBoxA_t)g_hookMsgBoxA.trampoline;
    KBLog("KBSE Core: MessageBoxA hook installed at 0x%p", addr);
    return true;
}

static bool InstallMessageBoxWHook() {
    if (RealMessageBoxW) return true;
    HMODULE hUser32 = GetModuleHandleA("user32.dll");
    if (!hUser32) return false;
    void* addr = GetProcAddress(hUser32, "MessageBoxW");
    if (!addr) return false;
    if (!g_hookMsgBoxW.Install((DWORD)addr, HookedMessageBoxW)) return false;
    RealMessageBoxW = (MessageBoxW_t)g_hookMsgBoxW.trampoline;
    KBLog("KBSE Core: MessageBoxW hook installed at 0x%p", addr);
    return true;
}

static bool RegisterMessageBoxACallback(KBSE_MessageBoxA_Callback callback) {
    if (!callback) return false;
    if (g_msgBoxACallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallMessageBoxAHook()) return false;
    g_msgBoxACallbacks[g_msgBoxACallbackCount++] = callback;
    KBLog("KBSE Core: MessageBoxA callback registered (total=%d)", g_msgBoxACallbackCount);
    return true;
}

static bool RegisterMessageBoxWCallback(KBSE_MessageBoxW_Callback callback) {
    if (!callback) return false;
    if (g_msgBoxWCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallMessageBoxWHook()) return false;
    g_msgBoxWCallbacks[g_msgBoxWCallbackCount++] = callback;
    KBLog("KBSE Core: MessageBoxW callback registered (total=%d)", g_msgBoxWCallbackCount);
    return true;
}

// ── Plugin crash snapshot registry (v9+) ──────────────────────────────────
// Any plugin may opt in to providing a crash-time snapshot string. Core stores
// the callbacks and enumerates them via GetCrashSnapshots from crash handlers
// (VEH / abort / MessageBox). VEH-safe by construction: no heap, no locks;
// each callback body is invoked inside __try so a faulting snapshot cannot
// take down the crash report.
static KBSE_CrashSnapshot_Callback g_crashSnapshotCallbacks[MAX_CALLBACKS];
static int g_crashSnapshotCallbackCount = 0;

static bool RegisterCrashSnapshotCallback(KBSE_CrashSnapshot_Callback callback) {
    if (!callback) return false;
    if (g_crashSnapshotCallbackCount >= MAX_CALLBACKS) return false;
    g_crashSnapshotCallbacks[g_crashSnapshotCallbackCount++] = callback;
    KBLog("KBSE Core: crash snapshot callback registered (total=%d)", g_crashSnapshotCallbackCount);
    return true;
}

static bool GetCrashSnapshots(char* out, int outSize) {
    if (!out || outSize < 16) return false;
    if (g_crashSnapshotCallbackCount == 0) return false;
    int pos = 0;
    for (int i = 0; i < g_crashSnapshotCallbackCount; i++) {
        KBSE_CrashSnapshot_Callback cb = g_crashSnapshotCallbacks[i];
        if (!cb) continue;
        // Never hand a callback a near-empty buffer: a naive snapshot body
        // could write past out+pos when remaining room is tiny or negative.
        if (pos >= outSize - 20) break;
        int n = 0;
        __try {
            n = cb(out + pos, outSize - pos - 4);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            // A faulting snapshot must not kill the report — mark it and go on.
            n = snprintf(out + pos, outSize - pos, "\r\n[snapshot %d] callback faulted (0x%08lX)\r\n",
                         i, GetExceptionCode());
            if (n < 0) n = 0;
        }
        if (n > 0) {
            pos += n;
            if (pos >= outSize - 1) break;
        }
    }
    if (pos >= outSize) pos = outSize - 1;
    out[pos] = 0;
    return pos > 0;
}

// ── Game Lua init hook (v6+) ────────────────────────────────────────────
// Hooks the Lua API initialization function.
// After all game registrations complete, adds our function to GAME. module.
#define GAME_LUA_INIT_RVA 0x1CE703  // xor ebx,ebx; push ebx; push eax; push ecx (5 abs bytes)
#define REGISTER_FUNC_RVA      0x41D950  // REGISTER_FUNC helper (core __fastcall)
#define REGISTER_WRAPPER_RVA   0x2999A0  // function-registration wrapper (wrapper __thiscall)
#define GAME_BASE_STRUCT_RVA  0x017A3F24 // game base-struct pointer; relative to image base 0x400000

// Game's Lua handler dispatch: fires at known-safe points AFTER
// the Lua VM is fully initialized and the handler execution completes (startup,
// after save/load, gameplay events). Used as the safe trigger for Lua function
// registration instead of PeekMessageW (which fires at ARBITRARY points during
// VM teardown/recreation on new game). Static-analysis signature (verified):
//   _DWORD *__stdcall LuaHandlerDispatch(int a1, _DWORD *a2, LPCWCH eventName, int **a4)
//   → 4 stack args, callee cleans 16 bytes (retn 10h). eventName is WIDE.
#define HANDLER_DISPATCH_VA 0x004CFE50 // Lua handler dispatch at image base 0x400000

// Lua VM helper function RVAs (__fastcall: ecx=vm_state, edx=param)
#define PUSH_STR_RVA   0x2BD0E0  // push-string helper: push string at EDX onto VM stack
#define LOOKUP_RVA     0x2BD260  // lookup helper: replace key at stack top with _G[key] (-10001)
#define TYPE_RVA       0x2BCBF0  // type-tag helper: return type tag of value at index EDX (-1=top)
#define POP_RVA        0x2BCA90  // pop helper: pop -EDX elements (EDX=-1 pops 1)

// Lua VM low-level helpers (ecx=vm_state directly, no internal-state dependency)
#define GET_ARG_COUNT_LL_RVA  0x2BCA80  // low-level arg-count helper: (ecx=vm_state) → eax = arg count
#define READ_STR_ARG_LL_RVA   0x2BCE90  // low-level string-arg reader: (ecx=vm_state, edx=index) → eax = char*
#define READ_NUM_ARG_LL_RVA   0x2BCE10  // low-level numeric-arg reader: (ecx=vm_state, edx=index) → eax = float

// Crash diagnostics — last validated mainGameObj (from ResolveVMState) and the
// registration-wrapper fire count. Used to distinguish "registered during object rebuild"
// from a stable-generation flush in the crash report.
static DWORD g_lastMainGameObj = 0;
static DWORD g_regWrapperCallCount = 0;

// v8.1 canary sentinel: independent 256-byte region filled with CANARY_FILL once
// at startup. GetLuaRegCrashState scans it at crash time; any byte != CANARY_FILL
// proves the game wrote out-of-bounds into version.dll's .data section (the
// "downstream random corruption" class behind the shared-buffer-pool crashes and
// the handlerDispatchFired-cleared-to-zero contradiction).
#define CANARY_FILL 0xA5
static BYTE g_canaryRegion[256];
// Set once when the region is filled (ScanAndLoadPlugins startup). Kept at file
// scope so GetLuaRegCrashState can distinguish "never filled yet" (UNFILLED)
// from genuine corruption (CORRUPTED) — an all-zero region that was never
// filled would otherwise be misreported as corrupt at idx 0.
static bool g_canaryFilled = false;

static Hook g_hookLuaInit;
static DWORD g_luaInitTrampoline = 0;
static bool g_luaInitHooked = false;

static DWORD g_savedGameObj = 0;
static DWORD g_resolvedVMState = 0;

// The Lua function-registration wrapper hook: the game's wrapper that registers
// C functions into the Lua VM. It is called ONLY from the Lua API init function
// on every VM rebuild (new game / save-load), never during gameplay / object
// construction
// — so flushing our registrations from it is safe BY CONSTRUCTION, unlike the
// PeekMessageW path which fired during VM teardown/recreation.
static Hook g_hookRegWrapper;
static DWORD g_regWrapperRegFn = 0; // base + REGISTER_FUNC_RVA; set on install
// vm_state captured from the game's own registration wrapper on each
// fire. This is the EXACT VM the game registers into at that moment — more reliable
// than ResolveVMState's global chain, which can be transiently invalid (stale
// mainGameObj) during game-object swap at the Lua API init time.
static DWORD g_wrapperVmState = 0;

// Unified registration entry for the handler-dispatch and reg-wrapper hooks.
// No-op once the current VM generation is already injected; HookedLuaInit
// resets g_luaInjected per generation so each game_start re-registers once.
// regSource records WHICH hook drove the flush for the crash report. It is
// written only when an actual registration is attempted — a no-op trigger
// (g_luaInjected already set) must not mislabel the last real VM writer
// (e.g. a wrapper flush followed by a no-op handler dispatch would otherwise
// report handler_dispatch even though the wrapper wrote the VM).
static void TryRegister(int regSource) {
    if (g_luaInjected) return;
    g_lastRegSource = regSource; // crash diagnostics: who wrote the VM
    RegEventPush(EV_TRY, regSource, g_resolvedVMState); // v8.6 timeline
    PostLuaInitReg();
}

// Experimental INI switch ([core] disable_lua_reg=1 in .\kbse.ini): when set,
// PostLuaInitReg skips ALL Lua registration writes to the game VM. Used to
// verify whether the random new-game crashes (0x440780/0x45458E memory
// corruption) are caused by FlushPendingRegs writing the Lua VM from the
// PeekMessageW callback during VM teardown/recreation.
static bool g_disableLuaReg = false;

// Pointer sanity check for values read from game memory. Rejects null, small
// non-heap values, and kernel-mode addresses. Used to avoid REGISTER_FUNC'ing
// into a stale / half-built Lua VM during teardown or recreation (new game).
static bool IsUsablePtr(DWORD ptr) {
    return ptr > 0x10000 && ptr < 0x7FFFFFFF;
}

// Resolve VM state pointer from kb.exe's gamebase-struct global (image base offset)
// gameState+0x18 == m_pLuaVM address (the custom VM state)
// Only caches g_resolvedVMState when the whole chain validates, so a bad state
// is re-resolved fresh on the next PeekMessageW round instead of being reused.
static bool ResolveVMState() {
    if (g_resolvedVMState) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;

    DWORD baseStruct = 0, mainGameObj = 0, vmState = 0;
    __try {
        // Correct path: baseStruct → mainGameObj → vmState (at offsets identified by static analysis)
        baseStruct = *(DWORD*)(base + GAME_BASE_STRUCT_RVA);
        if (!IsUsablePtr(baseStruct)) return false;
        mainGameObj = *(DWORD*)(baseStruct + 0x14);
        if (!IsUsablePtr(mainGameObj)) return false;
        vmState = *(DWORD*)(mainGameObj + 0x10);
        if (!IsUsablePtr(vmState)) return false;

        // Validate the VM's own stack fields: stack top (+8) and stack array
        // base (+0xC). During Lua VM teardown/recreation (new game / save-load)
        // these can be 0 or point into freed memory; REGISTER_FUNC writes into
        // them via the low-level helpers, so a bad state would corrupt the VM.
        if (!IsUsablePtr(*(DWORD*)(vmState + 8))) return false;
        if (!IsUsablePtr(*(DWORD*)(vmState + 0xC))) return false;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: VM state resolve failed (SEH)");
        return false;
    }

    g_resolvedVMState = vmState;
    g_lastMainGameObj = mainGameObj; // crash diagnostics — last validated object
    KBLog("KBSE Core: VM state resolved: 0x%X (baseStruct=0x%X, mainGameObj=0x%X)", vmState, baseStruct, mainGameObj);
    return true;
}

// Saved registrations (persist after flush for re-reg on save-load)
#define MAX_SAVED_REGS MAX_LUA_REGS
static PendingReg g_savedRegs[MAX_SAVED_REGS];
static int g_savedRegCount = 0;

// Ring snapshot of the LAST flushed registration set (v8 crash diagnostics).
// Copied right before the registration loop in FlushPendingRegs; read by
// crashlog's VEH via GetLuaRegCrashState. Holds core statics (strings copied
// at queue time, never freed), so cross-thread reads are safe.
#define MAX_REG_SNAPSHOT 32
static PendingReg g_lastFlushedRegs[MAX_REG_SNAPSHOT];
static int g_lastFlushedRegCount = 0;

// Registration identity: same (table, name, func) triple = same registration.
static bool IsSameReg(const PendingReg& a, const PendingReg& b) {
    return a.func == b.func && strcmp(a.table, b.table) == 0 && strcmp(a.name, b.name) == 0;
}

// Is reg already present in g_savedRegs[0..count)?
static bool IsInSavedRegs(const PendingReg& reg, int count) {
    for (int i = 0; i < count; i++) {
        if (IsSameReg(g_savedRegs[i], reg)) return true;
    }
    return false;
}

// ── Last Lua call ring (crash diagnostics) ────────────────────────────────
// Records the most recent N calls to core-registered Lua C functions so the
// crash report can answer "which plugin Lua API ran just before the crash"
// (e.g. modelformframework's bsaChange vs bmaChange). A VM-PC trace is useless
// for async crashes (the Lua statement has long returned when the crash fires,
// e.g. the 08-07 mutant.bma crash ~0.5s after the last bsaChange), but a
// persistent "last N calls" record survives because it is written at call time.
// Since 08-07 (lua-caller-tracking task) each slot ALSO captures the CALLING
// Lua function's name + source file + current line from the custom VM's call
// stack, e.g. "special_demoness_pentagramm [special_attacks.lua:306] -> Game.bmaChange".
// Crash-safe: fixed char arrays, no heap, no locks — the Lua VM runs effectively
// single-threaded for C-function calls, and the report reader only reads statics.
#define LUA_CALL_RING 16
#define LUA_CALL_SLOT 192
static char g_lastLuaCalls[LUA_CALL_RING][LUA_CALL_SLOT];
static int g_lastLuaCallPos = 0;

// Per-registration call name "table.name", indexed like g_savedRegs. Filled in
// FlushPendingRegs (so indices are stable across VM generations); each thunk
// pushes its index and RecordLuaCallIdx copies from here into the ring.
static char g_callNames[MAX_LUA_REGS][96];

// Executable thunk pool: one 21-byte runtime-generated thunk per saved
// registration (32-byte stride). Each thunk records (idx, vm_state) into the
// ring then jmps to the real function:
//   pushad                       (0x60)   — save ALL registers incl. ECX/EDX
//   push ecx                     (0x51)   — vm_state (arg2 for RecordLuaCallIdx)
//   push imm32 <idx>             (0x68)   — idx (arg1 for RecordLuaCallIdx)
//   call rel32 RecordLuaCallIdx  (0xE8)   — record caller Lua fn + "table.name"
//   add  esp, 8                  (0x83 0xC4 0x08) — discard the 2 pushed args
//   popad                        (0x61)   — restore regs incl. ECX=vm_state
//   jmp  rel32 <real func>       (0xE9)   — real func's `ret` returns to the VM
// The `add esp,8` BEFORE popad is REQUIRED: popad pops the top 8 DWORDs in
// sequence (pop-ESP increments but does NOT load the saved ESP slot), so if the
// pushed args were left on the stack the register restore would shift by 4/8
// bytes and ECX would come back as the closure (not vm_state) → the real
// __fastcall handler would get garbage and crash. With the args discarded the
// popad sees the exact pushad block → all registers + ESP restored → the real
// function runs exactly as if the VM called it directly. Empirically verified
// (pushad/popad stack-layout test, 08-07). Allocated once (never freed);
// content rebuilt on every flush so indices stay aligned with g_savedRegs.
static BYTE* g_thunkPool = NULL;
static int g_thunkCount = 0;

// Custom-VM opcode operand-mode table (36 opcodes; used by
// the game's own getobjname backward walk helpers). Bit meanings
// (from that walk):
//   bits0-1 : instruction format (0=iABC, 1=iABx, 2=iAsBx, 3=iAx)
//   bit2(4) : B is a register operand
//   bit3(8) : B may be a constant (value >= 0xFA → k[B-0xFA])
//   bit4(0x10): C may be a constant (value >= 0xFA → k[C-0xFA])
//   bit5(0x20): instruction writes register A (testA)
//   bit6(0x40): Bx is a constant index (iABx, direct k index)
//   bit7(0x80): conditional / jump (test mode — unsafe to walk through)
// Relevant opcodes for name recovery: 0=MOVE (follow B), 5=GETGLOBAL (iABx
// const → "global"), 6=GETTABLE (iABC, C const → "field"), 11=SELF (iABC,
// C const → "method"), 0x19=0x1A=CALL/TAILCALL (not in the walk; used to find
// the call instruction).
static const BYTE g_luaOpModes[36] = {
    0x24, 0x61, 0x20, 0x24, 0x20, 0x61, 0x34, 0x41, 0x00, 0x18, 0x20, 0x34,
    0x38, 0x38, 0x38, 0x38, 0x38, 0x24, 0x24, 0x34, 0x02, 0x98, 0x98, 0x98,
    0xA4, 0x00, 0x00, 0x00, 0x02, 0x80, 0x02, 0x01, 0x01, 0x00, 0x21, 0x00
};

// Bounded copy of a VM TString's chars (TString+0x10) into a fixed buffer.
static void LuaCallerCopyStr(char* out, int outSize, const char* chars) {
    out[0] = 0;
    if (!chars || outSize <= 0) return;
    size_t n = strnlen(chars, outSize - 1);
    memcpy(out, chars, n);
    out[n] = 0;
}

// BEST-EFFORT recovery of the calling Lua function's NAME from the caller's
// caller's instruction stream (the game's getobjname backward walk,
// simplified + bounded): ci_t = the caller function's CallInfo (e.g.
// special_demoness_pentagramm); walk to ci_t-0x18 (the enclosing chunk), decode
// its CALL instruction (opcode 0x19/0x1A, A = the function register), then walk
// BACKWARD up to 32 instructions to find what defined that register:
//   - MOVE (0)        → follow the source register
//   - GETGLOBAL (5)   → name = k[Bx] TString           ("global")
//   - GETTABLE (6)    → name = k[C-0xFA] TString       ("field")
//   - SELF (11)       → name = k[C-0xFA] TString       ("method")
//   - any other definer / control flow → stop, no name
// Fail-soft: returns "" (out[0]=0) whenever the name can't be recovered safely.
// All reads must stay inside the caller's __try/__except.
static void LuaCallerName(DWORD ci_t, DWORD baseCi, char* out, int outSize) {
    out[0] = 0;
    if (outSize <= 0) return;
    if (ci_t < baseCi + 0x18) return;                 // no caller-of-caller
    DWORD ci_c = ci_t - 0x18;
    DWORD fl_c = *(DWORD*)(ci_c + 0x08);
    if (fl_c & 1) return;                             // caller-of-caller is a C frame
    DWORD pc_c = (fl_c & 2) ? *(DWORD*)(*(DWORD*)(ci_c + 0x10))
                            : *(DWORD*)(ci_c + 0x0C);
    DWORD fb_c = *(DWORD*)(ci_c + 0x00);
    if (!fb_c) return;
    DWORD cl_c = *(DWORD*)(fb_c - 4);
    if (!cl_c) return;
    if (*(BYTE*)(cl_c + 0x06) != 0) return;           // not a Lua closure
    DWORD proto_c = *(DWORD*)(cl_c + 0x0C);
    if (!proto_c) return;
    DWORD code_c = *(DWORD*)(proto_c + 0x0C);
    if (!code_c || pc_c < code_c) return;
    int idx = ((int)(pc_c - code_c) >> 2) - 1;        // CALL instruction index
    if (idx < 0) return;
    DWORD instr = *(DWORD*)(code_c + idx * 4);
    DWORD op = instr & 0x3F;
    if (op != 0x19 && op != 0x1A) return;             // not CALL / TAILCALL
    DWORD reg = instr >> 24;                          // function register (A)
    DWORD k = *(DWORD*)(proto_c + 0x08);
    DWORD sizek = *(DWORD*)(proto_c + 0x28);

    int j = idx - 1;
    int steps = 0;
    while (j >= 0 && steps < 32) {
        DWORD ins = *(DWORD*)(code_c + j * 4);
        DWORD opj = ins & 0x3F;
        DWORD aj = ins >> 24;
        if (opj == 0) {                               // MOVE — follow source reg
            if (aj == reg) {
                DWORD b = (ins >> 15) & 0x1FF;
                if (b >= 0xFA) return;                // not a plain register
                reg = b;
            }
            j--; steps++; continue;
        }
        BYTE mode = (opj < 36) ? g_luaOpModes[opj] : 0;
        if (mode & 0x80) return;                      // conditional/jump — unsafe
        if (mode & 0x20) {                            // writes register A
            if (aj == reg) {
                if (opj == 5) {                       // GETGLOBAL (iABx const; LOADK is opcode 1)
                    DWORD kIdx = (ins >> 6) & 0x3FFFF;
                    if (kIdx < sizek) {
                        DWORD slot = k + kIdx * 8;
                        if (*(DWORD*)slot == 4) {     // type tag 4 = string
                            DWORD ts = *(DWORD*)(slot + 4);
                            if (ts) LuaCallerCopyStr(out, outSize, (const char*)(ts + 0x10));
                        }
                    }
                    return;
                }
                if (opj == 6 || opj == 11) {          // GETTABLE / SELF (iABC, C const)
                    DWORD rawC = (ins >> 6) & 0x1FF;
                    if (rawC >= 0xFA) {
                        DWORD kIdx = rawC - 0xFA;
                        if (kIdx < sizek) {
                            DWORD slot = k + kIdx * 8;
                            if (*(DWORD*)slot == 4) {
                                DWORD ts = *(DWORD*)(slot + 4);
                                if (ts) LuaCallerCopyStr(out, outSize, (const char*)(ts + 0x10));
                            }
                        }
                    }
                    return;
                }
                return;                               // definer but not a constant name
            }
            // writes a different register — keep walking
        }
        j--; steps++;
    }
}

// Reads the CALLING Lua function's info (source file + current line + name)
// from the custom VM call stack at C-handler entry (research recipe §6):
//   ci   = *(vm+0x14)                  — our C frame's CallInfo
//   pci  = ci - 0x18                   — the caller Lua frame (walk up past C frames)
//   ccl  = [*(pci+0) - 4]              — caller closure; proto = [ccl+0xC]
//   file = TString at [proto+0x20] +0x10 (strip '@'/'=')
//   line = lineinfo[ ((pc-code)>>2) - 1 ], pc via [pci+0x10] when flags bit1
//   name = LuaCallerName(pci, base_ci) (best effort)
// Composes "[name] [file:line] -> table.name" (or the best available subset)
// into `out`. Pure memory reads — NO VM helpers (runs before the real handler).
// Must be called inside __try/__except (any fault → caller keeps plain entry).
static bool LuaCallerInfo(DWORD vm, char* out, int outSize, const char* callName) {
    if (outSize <= 0) return false;
    out[0] = 0;
    DWORD ci = *(DWORD*)(vm + 0x14);                  // current CallInfo (C frame)
    DWORD baseCi = *(DWORD*)(vm + 0x28);              // first CallInfo
    if (!ci || !baseCi || ci < baseCi + 0x18) return false;

    // Walk up to the nearest Lua frame (flags bit0=0 and Lua closure).
    DWORD pci = ci - 0x18;
    DWORD foundCi = 0, foundClosure = 0;
    for (int w = 0; w < 8; w++) {
        if (pci < baseCi + 0x18) break;
        DWORD flags = *(DWORD*)(pci + 0x08);
        if (flags & 1) { pci -= 0x18; continue; }     // C frame — keep walking
        DWORD cfb = *(DWORD*)(pci + 0x00);
        if (!cfb || !IsUsablePtr(cfb)) break;
        DWORD ccl = *(DWORD*)(cfb - 4);
        if (!ccl || !IsUsablePtr(ccl)) break;
        if (*(BYTE*)(ccl + 0x06) != 0) { pci -= 0x18; continue; }  // C closure
        foundCi = pci;
        foundClosure = ccl;
        break;
    }
    if (!foundCi || !foundClosure) return false;

    DWORD proto = *(DWORD*)(foundClosure + 0x0C);     // caller's Proto
    if (!proto || !IsUsablePtr(proto)) return false;

    // --- Source file (reliable) ---
    DWORD src = *(DWORD*)(proto + 0x20);              // TString*
    if (!src) return false;
    const char* fileChars = (const char*)(src + 0x10);
    const char* fsrc = fileChars;
    if (*fsrc == '@' || *fsrc == '=') fsrc++;         // chunk-id prefix
    char file[128];
    size_t flen = strnlen(fsrc, sizeof(file) - 1);
    if (flen == 0) return false;
    memcpy(file, fsrc, flen);
    file[flen] = 0;

    // --- Current line (reliable) ---
    DWORD flags = *(DWORD*)(foundCi + 0x08);
    DWORD pc = 0;
    if (flags & 2) {
        DWORD ppc = *(DWORD*)(foundCi + 0x10);        // ptr to interpreter local PC
        if (ppc) pc = *(DWORD*)ppc;
    } else {
        pc = *(DWORD*)(foundCi + 0x0C);
    }
    DWORD code = *(DWORD*)(proto + 0x0C);
    DWORD lineinfo = *(DWORD*)(proto + 0x14);
    int line = 0;
    if (code && pc >= code) {
        int instrIdx = ((int)(pc - code) >> 2) - 1;   // the CALL instruction index
        if (instrIdx >= 0 && lineinfo) {
            line = *(int*)(lineinfo + instrIdx * 4);
        }
    }

    // --- Function name (best effort) ---
    char name[96];
    name[0] = 0;
    if (foundCi >= baseCi + 0x18) {
        LuaCallerName(foundCi, baseCi, name, sizeof(name));
    }

    // --- Compose (degrade gracefully) ---
    if (name[0]) {
        if (line > 0) snprintf(out, outSize, "%s [%s:%d] -> %s", name, file, line, callName);
        else          snprintf(out, outSize, "%s [%s] -> %s",       name, file, callName);
    } else {
        if (line > 0) snprintf(out, outSize, "[%s:%d] -> %s", file, line, callName);
        else          snprintf(out, outSize, "[%s] -> %s",       file, callName);
    }
    return true;
}

// Logged once (not per-call) on the first successful caller-info capture.
static bool g_luaCallerCaptureLogged = false;

// __cdecl (not naked — a normal compiled function the thunks can `call` by
// address). Called from the thunk with (idx, vm_state) BEFORE the real handler
// runs; reads the calling Lua function's info from the VM call stack and writes
// the enriched entry into the ring. Bounds-checked; fixed-length copy; all game
// memory reads SEH-guarded + fail-soft (any fault keeps the plain "table.name").
static void RecordLuaCallIdx(int idx, void* vmState) {
    if (idx < 0 || idx >= MAX_LUA_REGS) return;
    char buf[LUA_CALL_SLOT];
    strncpy_s(buf, sizeof(buf), g_callNames[idx], _TRUNCATE);
    if (vmState) {
        __try {
            char* slotOut = buf;
            if (LuaCallerInfo((DWORD)(DWORD_PTR)vmState, slotOut, (int)sizeof(buf),
                              g_callNames[idx])) {
                if (!g_luaCallerCaptureLogged) {
                    g_luaCallerCaptureLogged = true;
                    KBLog("KBSE Core: Lua caller capture OK: %s", slotOut);
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            // keep the plain "table.name" entry
        }
    }
    char* slot = g_lastLuaCalls[g_lastLuaCallPos];
    strncpy_s(slot, sizeof(g_lastLuaCalls[0]), buf, _TRUNCATE);
    g_lastLuaCallPos = (g_lastLuaCallPos + 1) % LUA_CALL_RING;
}

static void FlushPendingRegs() {
    if (g_resolvedVMState == 0) return;

    // Merge new pending entries into the saved set (saved ∪ pending, dedup).
    // The old code OVERWROTE saved with pending on every flush, which lost
    // already-registered entries and re-registered duplicates (kbse_log was
    // queued again by PostLuaInitReg each generation and then registered once
    // from saved AND once from pending). Now: pending entries that already
    // exist in saved are dropped, and any that don't fit are kept pending for
    // the next round.
    if (g_pendingRegCount > 0) {
        int kept = 0;
        for (int i = 0; i < g_pendingRegCount; i++) {
            if (IsInSavedRegs(g_pendingRegs[i], g_savedRegCount))
                continue; // duplicate of an entry we already hold — drop it
            if (g_savedRegCount >= MAX_SAVED_REGS) {
                g_pendingRegs[kept++] = g_pendingRegs[i]; // no room — retry next round
                continue;
            }
            g_savedRegs[g_savedRegCount++] = g_pendingRegs[i];
        }
        g_pendingRegCount = kept;
    }

    if (g_savedRegCount == 0) {
        KBLog("KBSE Core: FlushPendingRegs — nothing to register");
        return;
    }

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return;
    DWORD base = (DWORD)kbExe;
    DWORD regFn = base + REGISTER_FUNC_RVA;
    DWORD popFn = base + POP_RVA;

    // Register the whole saved set. HookedLuaInit resets g_luaInjected and
    // g_resolvedVMState on EVERY Lua init — the game resets its VM in place
    // (Lua VM init + Lua API init) on new game / save-load, so each flush here
    // targets one fresh VM generation and re-registration is required. The
    // merge above guarantees each (table,name,func) is registered at most once
    // per flush.
    KBLog("KBSE Core: FlushPendingRegs — registering %d for VM 0x%X", g_savedRegCount, g_resolvedVMState);
    RegEventPush(EV_FLUSH, g_savedRegCount, g_resolvedVMState); // v8.6 timeline
    // Snapshot the set we are about to write (v8 crash diagnostics). The
    // snapshot holds the same strings as g_savedRegs (core statics, never
    // freed), so crashlog's VEH can read them safely at crash time.
    g_lastFlushedRegCount = (g_savedRegCount < MAX_REG_SNAPSHOT) ? g_savedRegCount : MAX_REG_SNAPSHOT;
    for (int i = 0; i < g_lastFlushedRegCount; i++) {
        g_lastFlushedRegs[i] = g_savedRegs[i];
    }
    // Build (or rebuild) the call-name table + runtime thunk pool. Indices are
    // stable: g_savedRegs only grows and preserves order, so thunk i always
    // maps to g_savedRegs[i]; re-flushing (new game / save-load) regenerates
    // the same pool bytes and names for the same indices. This runs while the
    // VM is being registered into (before game scripts dispatch), so no thunk
    // executes concurrently with the rewrite.
    if (!g_thunkPool) {
        g_thunkPool = (BYTE*)VirtualAlloc(NULL, MAX_LUA_REGS * 32,
                                          MEM_COMMIT | MEM_RESERVE,
                                          PAGE_EXECUTE_READWRITE);
        if (!g_thunkPool) {
            KBLog("KBSE Core: FAILED to allocate Lua-call thunk pool — registering raw funcs (no call recording)");
        }
    }
    if (g_thunkPool) {
        for (int i = 0; i < g_savedRegCount; i++) {
            snprintf(g_callNames[i], sizeof(g_callNames[i]), "%s.%s",
                     g_savedRegs[i].table, g_savedRegs[i].name);
            BYTE* t = g_thunkPool + i * 32;
            t[0] = 0x60;                    // pushad
            t[1] = 0x51;                    // push ecx — vm_state (arg2 for RecordLuaCallIdx)
            t[2] = 0x68;                    // push imm32 <idx> (arg1)
            DWORD idxVal = (DWORD)i;
            memcpy(t + 3, &idxVal, 4);
            t[7] = 0xE8;                    // call rel32 RecordLuaCallIdx
            DWORD callRel = (DWORD)(DWORD_PTR)&RecordLuaCallIdx - ((DWORD)(DWORD_PTR)t + 12);
            memcpy(t + 8, &callRel, 4);
            t[12] = 0x83;                   // add esp,8 — discard the idx + vm_state
            t[13] = 0xC4;                   // pushed for the __cdecl call so popad
            t[14] = 0x08;                   // sees the aligned pushad block (otherwise
            t[15] = 0x61;                   //  regs shift 4/8B → ECX garbage → crash)
            t[16] = 0xE9;                   // jmp rel32 <real func>
            DWORD jmpRel = g_savedRegs[i].func - ((DWORD)(DWORD_PTR)t + 21);
            memcpy(t + 17, &jmpRel, 4);
        }
        g_thunkCount = g_savedRegCount;
        KBLog("KBSE Core: built %d Lua-call thunks (pool=0x%X)", g_thunkCount, (DWORD)(DWORD_PTR)g_thunkPool);
    }
    for (int i = 0; i < g_savedRegCount; i++) {
        // Register the thunk so calls record "table.name" into the ring; the
        // original func pointer stays in g_savedRegs (dedup identity, crash
        // report "Last flushed regs", and the thunk's jmp target all use it).
        DWORD funcToReg = g_thunkPool ? (DWORD)(DWORD_PTR)(g_thunkPool + i * 32) : g_savedRegs[i].func;
        DWORD entry[4] = { (DWORD)g_savedRegs[i].name, funcToReg, 0, 0 };
        const char* tblName = g_savedRegs[i].table;
        __asm {
            push 0
            lea eax, entry
            push eax
            mov edx, tblName
            mov ecx, dword ptr [g_resolvedVMState]
            call dword ptr [regFn]
        }
        __asm {
            mov edx, 0FFFFFFFEh
            mov ecx, dword ptr [g_resolvedVMState]
            call dword ptr [popFn]
        }
    }
    KBLog("KBSE Core: FlushPendingRegs — done (%d saved)", g_savedRegCount);
}

// ── Lua reg crash-state query (v8) ────────────────────────────────────────
// Formats a crash-time snapshot of core's Lua registration state for the crash
// report. Called from kbse_crashlog's VEH on the CRASHING thread while another
// thread may be mid-registration — this only READS core's static globals (no
// locks needed; worst case slightly stale). Fast, allocation-free, all game
// memory reads guarded with __try/__except.

// v8.1: scan the canary sentinel region. Returns -1 when all 256 bytes are still
// CANARY_FILL, otherwise the first corrupted index. Read-only, guarded (runs on
// the crashing thread in VEH context).
static int ScanCanaryRegion() {
    int firstBad = -1;
    __try {
        for (int i = 0; i < (int)sizeof(g_canaryRegion); i++) {
            if (g_canaryRegion[i] != (BYTE)CANARY_FILL) {
                firstBad = i;
                break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        firstBad = -1; // unreadable region: report as OK (can't confirm corruption)
    }
    return firstBad;
}

// v8.5 periodic health check — called every frame from HookedEndScene. Reads
// ONLY core statics (no side effects; deliberately does NOT call ResolveVMState,
// which writes g_resolvedVMState and logs). Full check every 60 frames, all
// reads __try/__except-guarded so a corrupt chain can't crash the render thread.
// v8.6: the previous [vmState + 8] stack-top dereference check was a
// false-positive source — that field is the transient Lua stack top, which
// legitimately becomes non-pointer-sized during normal gameplay (e.g. empty
// stack), so IsUsablePtr on it failed constantly. Health now only reports REAL
// corruption: a dangling g_resolvedVMState value (zeroed / out of the usable
// range), or a canary-region overwrite. The +8 stack top is deliberately NOT a
// FAIL criterion.
static void HealthCheckFrame() {
    if (++g_healthFrame % 60 != 0) return;
    __try {
        // Resolved-VM pointer: report only when the cached value itself is
        // dangling (null or out of the usable user-mode range). The +8 field is
        // the Lua stack top — a transient runtime value, not a validity
        // criterion (it legitimately goes non-pointer during normal gameplay).
        if (g_resolvedVMState != 0 && !IsUsablePtr(g_resolvedVMState)) {
            KBLog("KBSE Core: HEALTH CHECK FAIL — resolved VM state dangling (0x%X)", g_resolvedVMState);
        }
        // Canary sentinel region (v8.1): any byte != CANARY_FILL proves an
        // out-of-bounds write into version.dll's .data section.
        int canaryBad = g_canaryFilled ? ScanCanaryRegion() : -1;
        if (canaryBad >= 0) {
            KBLog("KBSE Core: HEALTH CHECK FAIL — canary region corrupted (idx %d)", canaryBad);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: HEALTH CHECK FAIL — VM chain read faulted");
    }
}

static bool GetLuaRegCrashState(char* out, int outSize) {
    if (!out || outSize < 16) return false;
    int pos = 0;
    const char* srcName = "unknown";
    switch (g_lastRegSource) {
        case REGSRC_PEEKMSG: srcName = "peekmsg_deferred"; break;
        case REGSRC_HANDLER: srcName = "handler_dispatch"; break;
        case REGSRC_WRAPPER: srcName = "reg_wrapper";      break;
        default:             srcName = "unknown";          break;
    }
    __try {
        #define REG_STATE_ADDLN(...) \
            do { \
                if (pos >= outSize - 8) break; \
                int n = snprintf(out + pos, outSize - pos, __VA_ARGS__); \
                if (n < 0) break; \
                pos += n; \
            } while (0)
        REG_STATE_ADDLN("LuaReg source:       %s (%lu)\r\n", srcName, g_lastRegSource);
        REG_STATE_ADDLN("Resolved VM state:   0x%08lX\r\n", g_resolvedVMState);
        REG_STATE_ADDLN("Last mainGameObj:    0x%08lX\r\n", g_lastMainGameObj);
        REG_STATE_ADDLN("Saved gameObj:       0x%08lX\r\n", g_savedGameObj);
        REG_STATE_ADDLN("luaInjected:          %d\r\n", g_luaInjected ? 1 : 0);
        REG_STATE_ADDLN("handlerDispatchFired: %d\r\n", g_handlerDispatchFired ? 1 : 0);
        REG_STATE_ADDLN("wrapperFired:         %d\r\n", g_wrapperFired ? 1 : 0);
        REG_STATE_ADDLN("disableLuaReg:        %d\r\n", g_disableLuaReg ? 1 : 0);
        REG_STATE_ADDLN("regWrapperCallCount:  %lu\r\n", g_regWrapperCallCount);
        // v8.1 canary diagnostics. handlerDispatchCount is only-increment (never
        // reset); if it is > 0 while handlerDispatchFired == 0 above, the bool was
        // clobbered to zero by an out-of-bounds write. The canary region scan then
        // independently proves whether version.dll's .data section is corrupted.
        REG_STATE_ADDLN("handlerDispatchCount: %lu\r\n", g_handlerDispatchCount);
        {
            int canaryBad = -1;
            if (!g_canaryFilled) {
                // Startup fill has not run yet (crash before the plugin-scan
                // thread reached ScanAndLoadPlugins). An all-zero region here is
                // NOT evidence of corruption — report UNFILLED, not CORRUPTED.
                REG_STATE_ADDLN("Canary region: UNFILLED (startup fill pending)\r\n");
            } else {
                canaryBad = ScanCanaryRegion();
                if (canaryBad < 0) {
                    REG_STATE_ADDLN("Canary region: OK\r\n");
                } else {
                    REG_STATE_ADDLN("Canary region: CORRUPTED (first bad idx %d)\r\n", canaryBad);
                }
            }
        }
        REG_STATE_ADDLN("Last flushed regs (%d):\r\n", g_lastFlushedRegCount);
        for (int i = 0; i < g_lastFlushedRegCount && pos < outSize - 128; i++) {
            const PendingReg* r = &g_lastFlushedRegs[i];
            REG_STATE_ADDLN("  [%d] table=%s name=%s func=0x%08lX\r\n",
                            i, r->table, r->name, r->func);
        }
        // v8.6 event timeline — most recent events first (at most 32 shown).
        // Ring: newest event is at (pos-1), oldest at (pos-count). Iterate
        // forward from 0 so ri walks pos-1 → pos-count (most-recent-first).
        REG_STATE_ADDLN("Event timeline (last %d):\r\n", g_eventRingCount);
        {
            int shown = 0;
            for (int i = 0; i < g_eventRingCount && shown < 32; i++) {
                int ri = (g_eventRingPos - 1 - i + EVENT_RING_SIZE * 2) % EVENT_RING_SIZE;
                const RegEvent* e = &g_eventRing[ri];
                const char* name = "?";
                switch (e->type) {
                    case EV_TRY:         name = "try";              break;
                    case EV_FLUSH:       name = "flush";            break;
                    case EV_RESOLVE_OK:  name = "resolve_ok";       break;
                    case EV_RESOLVE_FAIL:name = "resolve_fail";     break;
                    case EV_DEFERRED:    name = "deferred_inject";  break;
                }
                REG_STATE_ADDLN("  [%d] t=%lu %s a=0x%08lX b=0x%08lX\r\n",
                                shown, e->tick, name, e->a, e->b);
                shown++;
            }
        }
        // Last Lua calls ring: the N most recent core-registered Lua C-function
        // calls (e.g. Game.bsaChange). Newest-first, empty slots (never written
        // this generation) skipped. The thunk copies "table.name" at call time,
        // so a crash report shows which plugin Lua API triggered the crash even
        // for async crashes where the Lua statement has already returned.
        REG_STATE_ADDLN("Last Lua calls:\r\n");
        {
            int shown = 0;
            // Slots are now up to LUA_CALL_SLOT chars (caller name + file:line +
            // table.name) — keep a slot-sized margin so the walk isn't cut short.
            for (int i = 0; i < LUA_CALL_RING && pos < outSize - (LUA_CALL_SLOT + 64); i++) {
                int ri = (g_lastLuaCallPos - 1 - i + LUA_CALL_RING * 2) % LUA_CALL_RING;
                const char* s = g_lastLuaCalls[ri];
                if (s[0] == 0) continue; // empty slot — never recorded
                REG_STATE_ADDLN("  [%d] %s\r\n", shown, s);
                shown++;
            }
            if (shown == 0) {
                REG_STATE_ADDLN("  (no Lua calls recorded)\r\n");
            }
        }
        #undef REG_STATE_ADDLN
        if (pos >= outSize) pos = outSize - 1;
        out[pos] = 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (outSize > 0) out[0] = 0;
        return false;
    }
    return true;
}

static bool RegisterLuaCFunction(const char* tableName, const char* funcName, KBSE_LuaFunction func);

static int __fastcall KbseLogLuaFunc(void* vm_state) {
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return 0;
    DWORD base = (DWORD)kbExe;
    DWORD getArgCount = base + GET_ARG_COUNT_LL_RVA;
    DWORD readStrArg = base + READ_STR_ARG_LL_RVA;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCount]
        mov argCount, eax
    }
    if (argCount >= 1) {
        char* logStr = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArg]
            mov logStr, eax
        }
        if (logStr) KBLog("KBSE Core: Game.kbse_log(%s)", logStr);
    }
    return 0;
}

static void PostLuaInitReg() {
    if (g_luaInjected) return;

    // Read the INI switch on every invocation (not in DllMain — avoids loader
    // lock risk). When disabled, skip ALL registration writes to the game VM
    // and mark injected so we don't re-enter. ResolveVMState / g_savedGameObj
    // validation below is left untouched (read-only, harmless).
    // Variant-aware config file: kb.exe → .\kbse.ini, editor.exe → .\kbee.ini.
    {
        char iniPath[MAX_PATH];
        snprintf(iniPath, sizeof(iniPath), ".\\%s.ini", kbse_host::VariantName());
        g_disableLuaReg = GetPrivateProfileIntA("core", "disable_lua_reg", 0, iniPath) != 0;
    }
    if (g_disableLuaReg) {
        KBLog("KBSE Core: Lua reg DISABLED via ini (disable_lua_reg=1)");
        g_luaInjected = true;
        return;
    }

    if (!ResolveVMState()) {
        RegEventPush(EV_RESOLVE_FAIL, 0, 0); // v8.6 timeline
        return;
    }
    RegEventPush(EV_RESOLVE_OK, g_resolvedVMState, 0); // v8.6 timeline

    // Validate: if the Lua init hook captured a game object, the resolved VM
    // state must match what the hook saw. A mismatch (or a dangling hook
    // pointer) means the game object / VM is being torn down or replaced
    // (new game / save-load) — skip this round and retry on the next
    // PeekMessageW instead of REGISTER_FUNC'ing into a stale / half-built VM.
    if (g_savedGameObj) {
        DWORD vmFromHook = 0;
        __try {
            vmFromHook = *(DWORD*)g_savedGameObj;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            vmFromHook = 0; // g_savedGameObj is dangling — treat as invalid
        }
        if (vmFromHook != g_resolvedVMState) {
            KBLog("KBSE Core: VM state MISMATCH! Global=0x%X Hook=0x%X — skipping this round", g_resolvedVMState, vmFromHook);
            g_resolvedVMState = 0; // force a fresh resolve next round
            return;
        }
        KBLog("KBSE Core: VM state verified OK (0x%X matches hook)", g_resolvedVMState);
    } else {
        KBLog("KBSE Core: Lua init hook not installed (g_savedGameObj=0)");
    }

    RegisterLuaCFunction("Game", "kbse_log", (KBSE_LuaFunction)KbseLogLuaFunc);
    FlushPendingRegs();
    g_luaInjected = true;
}

static void __declspec(naked) HookedLuaInit() {
    __asm {
        mov [g_savedGameObj], esi
        // Reset injected flag so PostLuaInitReg re-registers on next callback
        mov byte ptr [g_luaInjected], 0
        mov dword ptr [g_resolvedVMState], 0
        jmp dword ptr [g_luaInitTrampoline]
    }
}

static bool InstallLuaInitHook() {
    if (g_luaInitHooked) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;
    DWORD addr = base + GAME_LUA_INIT_RVA;
    KBLog("KBSE Core: Lua init at 0x%X, hooking", addr);
    if (!g_hookLuaInit.Install(addr, HookedLuaInit, &g_luaInitTrampoline)) {
        KBLog("KBSE Core: FAILED to hook Lua init");
        return false;
    }
    g_luaInitTrampoline = (DWORD)g_hookLuaInit.trampoline;
    g_luaInitHooked = true;
    KBLog("KBSE Core: Lua init hook installed");
    return true;
}

// ── Reg wrapper hook — safe-by-construction Lua registration ──
// The game's own Lua function-registration wrapper: called ONLY from
// Lua API init (Lua API init) during VM rebuild on new game / save-load, never
// during gameplay. Hooking it puts our registration at the game's own safe
// registration point (same call convention, same VM lifetime window) instead
// of the PeekMessageW message pump, which fired at arbitrary points during VM
// teardown/recreation and caused the random new-game crashes.
static void OnRegWrapperFire() {
    g_wrapperFired = true; // permanently disable the PeekMessageW fallback
    g_regWrapperCallCount++; // crash diagnostics: wrapper fire count
    KBLog("KBSE Core: reg wrapper fired");
    __try {
        // Prefer the wrapper's own vm_state (the exact VM the game registers into)
        // as the flush target. Bypasses ResolveVMState's global chain, which can be
        // transiently invalid during game-object swap at Lua-API-init time — a stale
        // mainGameObj made it fail silently, leaving the new VM generation
        // unregistered (symptom: Game.uiDelByPos nil in on_ui_load.lua). Once set,
        // ResolveVMState short-circuits and FlushPendingRegs targets the right VM.
        if (IsUsablePtr(g_wrapperVmState))
            g_resolvedVMState = g_wrapperVmState;
        TryRegister(REGSRC_WRAPPER);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: reg wrapper registration crashed (SEH)");
    }
}

// reg wrapper: __thiscall(ecx=this, stack=[table, entry]) → vm_state = *this.
// Replicates the original 21-byte body (REGISTER_FUNC with the caller's args,
// preserving the game's own registration), then fires OnRegWrapperFire.
// Stack on entry: [ret, table, entry]. After call [regFn] (retn 8) it is back
// to [ret, table, entry]; pushad/pushfd round-trips all regs + flags; ret 8
// cleans the caller's (table, entry) exactly like the original.
static void __declspec(naked) HookedRegWrapper() {
    __asm {
        mov eax, [esp + 8]       ; entry (arg_4)
        mov edx, [esp + 4]       ; table name (arg_0)
        mov ecx, [ecx]           ; vm_state = *this
        mov dword ptr [g_wrapperVmState], ecx   ; capture the exact VM being registered into
        push 0
        push eax
        call dword ptr [g_regWrapperRegFn]   ; REGISTER_FUNC helper, retn 8 cleans its own 8
        pushad
        pushfd
        call OnRegWrapperFire
        popfd
        popad
        ret 8                    ; clean caller's (table, entry)
    }
}

static bool InstallRegWrapperHook() {
    if (g_regWrapperRegFn) return true; // already installed
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;
    DWORD addr = base + REGISTER_WRAPPER_RVA;
    KBLog("KBSE Core: reg wrapper at 0x%X, hooking", addr);
    // Set the REGISTER_FUNC target BEFORE Install: if the game fires the hook
    // in the window between Install() and this assignment, HookedRegWrapper
    // would call [g_regWrapperRegFn] = 0 (NULL call-through AV). With the
    // target pre-set, a mid-install fire performs the game's own registration
    // (the replicated body) exactly as the original would.
    g_regWrapperRegFn = base + REGISTER_FUNC_RVA;
    if (!g_hookRegWrapper.Install(addr, HookedRegWrapper)) {
        g_regWrapperRegFn = 0; // roll back so a later retry can re-attempt
        KBLog("KBSE Core: FAILED to hook reg wrapper");
        return false;
    }
    KBLog("KBSE Core: reg wrapper hook installed");
    return true;
}

// ── Handler dispatch hook (handler-dispatch function) — safe Lua registration trigger ──
// This hook replaces PeekMessageW as the driver for PostLuaInitReg; the
// is the game's Lua handler dispatcher (handlers.txt events). It is called at
// known-safe points: after all Lua scripts are initialized at startup, after
// save/load (new Lua VM fully initialized), and during gameplay. Registering
// our C functions right after the handler dispatch completes avoids writing
// the VM while it is being serialized/deserialized (the PeekMessageW re-entrancy
// race that caused random new-game crashes).
//
// NOTE: The installed hook must be installed from a BACKGROUND THREAD (see
// LazyPluginScanThread) — installing it in DllMain writes kb.exe code pages too
// early and causes 0xC0000142.
static Hook g_hookHandlerDispatch;
static DWORD g_handlerDispatchTrampoline = 0;
static bool g_handlerDispatchHooked = false;

// Fired from HookedHandlerDispatch after the original dispatch completes.
// eventName is a WIDE string (LPCWCH per the handler-dispatch signature).
static void OnHandlerDispatch(const wchar_t* eventName) {
    g_handlerDispatchFired = true;
    g_handlerDispatchCount++; // v8.1 canary: only-increment, never reset

    char nameBuf[64] = { 0 };
    __try {
        if (eventName && IsUsablePtr((DWORD)eventName)) {
            WideCharToMultiByte(CP_ACP, 0, eventName, -1, nameBuf,
                                (int)sizeof(nameBuf) - 1, NULL, NULL);
            nameBuf[sizeof(nameBuf) - 1] = 0;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        nameBuf[0] = 0;
    }
    KBLog("KBSE Core: handler dispatch '%s'", nameBuf);

    __try {
        TryRegister(REGSRC_HANDLER);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: handler dispatch registration crashed (SEH)");
    }
}

// The handler-dispatch function is __stdcall with 4 stack args (a1, a2, eventName, a4), callee
// cleans 16 bytes (retn 10h). Stack on entry: [ret, a1, a2, eventName, a4].
//
// Layout note (why push [esp+0x14] x4 works): after saving eventName with the
// first push, the 4 original args form a contiguous block whose top element is
// always at [esp+0x14] after each push — so pushing a4, eventName, a2, a1 in
// that order rebuilds the exact [a1, a2, eventName, a4] layout for the
// original call. After the trampoline's retn 10h we regain control, run
// OnHandlerDispatch, then return with ret 10h to replicate stdcall cleanup.
static void __declspec(naked) HookedHandlerDispatch() {
    __asm {
        push [esp + 0x0C]           ; save eventName (wide) for post-processing
        push [esp + 0x14]           ; a4
        push [esp + 0x14]           ; eventName
        push [esp + 0x14]           ; a2
        push [esp + 0x14]           ; a1
        mov eax, dword ptr [g_handlerDispatchTrampoline]
        call eax                    ; original (retn 10h cleans its own 16 bytes)
        ; stack now: [eventName_copy, ret, a1, a2, eventName, a4]
        push eax                    ; save original return value
        mov eax, [esp + 4]          ; eventName_copy
        push eax
        call OnHandlerDispatch
        add esp, 4
        pop eax                     ; restore return value
        add esp, 4                  ; drop eventName_copy
        ret 10h                     ; pop ret + clean 16 bytes (stdcall parity)
    }
}

static bool InstallHandlerDispatchHook() {
    if (g_handlerDispatchHooked) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + HANDLER_DISPATCH_VA; // VA formula
    KBLog("KBSE Core: handler dispatch at 0x%X, hooking", addr);
    if (!g_hookHandlerDispatch.Install(addr, HookedHandlerDispatch, &g_handlerDispatchTrampoline)) {
        KBLog("KBSE Core: FAILED to hook handler dispatch");
        return false;
    }
    g_handlerDispatchTrampoline = (DWORD)g_hookHandlerDispatch.trampoline;
    g_handlerDispatchHooked = true;
    KBLog("KBSE Core: handler dispatch hook installed");
    return true;
}

// ── RegisterLuaCFunction (v5+) ─────────────────────────────────────────
// Placeholder: plugin Lua registration not yet implemented.

static bool RegisterLuaCFunction(const char* table, const char* name, KBSE_LuaFunction func) {
    if (!table || !name || !func) return false;
    if (g_pendingRegCount >= MAX_LUA_REGS) {
        KBLog("KBSE Core: RegisterLuaCFunction(%s.%s) — queue FULL", table, name);
        return false;
    }
    PendingReg* reg = &g_pendingRegs[g_pendingRegCount++];
    strncpy_s(reg->table, sizeof(reg->table), table, _TRUNCATE);
    strncpy_s(reg->name, sizeof(reg->name), name, _TRUNCATE);
    reg->func = (DWORD)func;
    KBLog("KBSE Core: RegisterLuaCFunction(%s.%s) queued (%d total)", table, name, g_pendingRegCount);
    return true;
}

// ── Timing function registration (after all hook/real definitions) ────────
static bool RegisterGetTickCountCallback(KBSE_GetTickCount_Callback callback) {
    if (!callback) return false;
    if (g_gtcCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGetTickCountHook()) return false;
    g_gtcCallbacks[g_gtcCallbackCount++] = callback;
    KBLog("KBSE Core: GetTickCount callback registered (total=%d)", g_gtcCallbackCount);
    return true;
}
static bool RegisterGetTickCount64Callback(KBSE_GetTickCount64_Callback callback) {
    if (!callback) return false;
    if (g_gtc64CallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGetTickCount64Hook()) return false;
    g_gtc64Callbacks[g_gtc64CallbackCount++] = callback;
    KBLog("KBSE Core: GetTickCount64 callback registered (total=%d)", g_gtc64CallbackCount);
    return true;
}
static bool RegistertimeGetTimeCallback(KBSE_timeGetTime_Callback callback) {
    if (!callback) return false;
    if (g_tgtCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstalltimeGetTimeHook()) return false;
    g_tgtCallbacks[g_tgtCallbackCount++] = callback;
    KBLog("KBSE Core: timeGetTime callback registered (total=%d)", g_tgtCallbackCount);
    return true;
}
static bool RegisterQueryPerformanceCounterCallback(KBSE_QueryPerformanceCounter_Callback callback) {
    if (!callback) return false;
    if (g_qpcCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallQueryPerformanceCounterHook()) return false;
    g_qpcCallbacks[g_qpcCallbackCount++] = callback;
    KBLog("KBSE Core: QueryPerformanceCounter callback registered (total=%d)", g_qpcCallbackCount);
    return true;
}

// ── Unified core-version check ─────────────────────────────────────────────
// Plugin DLLs only RECORD their adaptation version (the core version they were
// built for) via an exported KBSEPlugin_AdaptVersion(). The core reads it here
// and compares against the current core version:
//   core < adapt  → plugin needs a NEWER core than running → too low.
//                    Prompt "DLL version too low"; OK=continue (load anyway),
//                    Cancel=deliberately crash (terminate startup on mismatch).
//   core > adapt  → plugin built for an older core; note it in kbse.log.
//   core == adapt → matching; no record.
typedef UInt32 (*KBSEPlugin_AdaptVersion_t)(void);

// Deliberately raise an access violation — a real crash the OS/VEH reports,
// rather than a silent exit. Intended only for the user-confirmed Cancel path.
static void DeliberateCrash() {
    KBLog("KBSE Core: version mismatch — user chose Cancel; crashing intentionally");
    volatile int* p = 0;
    *p = 0xBAD;  // NULL deref → EXCEPTION_ACCESS_VIOLATION → process dies
}

// Returns the plugin's declared adaptation version (0 if it does not export one).
static UInt32 ReadPluginAdaptVersion(HMODULE hPlugin) {
    KBSEPlugin_AdaptVersion_t fn = (KBSEPlugin_AdaptVersion_t)
        GetProcAddress(hPlugin, "KBSEPlugin_AdaptVersion");
    if (!fn) return 0;
    return fn();
}

// Runs the unified version check for one plugin against the current core.
// hPlugin  — loaded plugin module (to read the adapt version export).
// Returns  true  → proceed to KBSEPlugin_Load.
//          false → plugin should be skipped (mismatch, user/flow aborts).
static bool CheckPluginCoreVersion(HMODULE hPlugin, const char* dllName) {
    UInt32 coreVer = KBSE_CORE_VERSION;
    UInt32 adaptVer = ReadPluginAdaptVersion(hPlugin);

    if (adaptVer == 0) {
        // Older plugin that does not declare an adaptation version — no check.
        if (coreVer > 0)
            KBLog("KBSE Core: %s does not declare an adapt version (assume generic)", dllName);
        return true;
    }

    if (coreVer < adaptVer) {
        // Running core older than what the plugin was built for → "DLL too low".
        char buf[512];
        snprintf(buf, sizeof(buf),
            "KBSE: %s requires a newer core.\r\n\r\n"
            "Current core version : %u\r\n"
            "Required core version: %u\r\n\r\n"
            "DLL version too low. OK to continue anyway, Cancel to abort.",
            dllName, coreVer, adaptVer);
        KBLog("KBSE Core: %s DLL version too low (core=%u < required=%u)",
              dllName, coreVer, adaptVer);
        int r = MessageBoxA(NULL, buf, "KBSE: DLL version too low",
                            MB_OKCANCEL | MB_ICONWARNING | MB_APPLMODAL);
        if (r == IDCANCEL) {
            DeliberateCrash();       // never returns
            return false;            // unreachable
        }
        // OK → continue loading (caller will call KBSEPlugin_Load).
        return true;
    }

    if (coreVer > adaptVer) {
        KBLog("KBSE Core: %s built for older core (%u) than running (%u) — "
              "compatibility note", dllName, adaptVer, coreVer);
        return true;
    }

    // coreVer == adaptVer → matching version; nothing to record.
    return true;
}

// ── Plugin scanning ────────────────────────────────────────────────────────
static bool g_pluginsScanned = false;
static HMODULE g_pluginHandles[64];
static int g_pluginCount = 0;
// v18 UI control event callback — the frame-vtable hook is not implemented in
// this publish source drop (it ships for reference); expose the member as a
// stub that refuses registration.
static bool RegisterUiControlEventCallbackStub(KBSE_UiControlEvent_Callback callback) {
    (void)callback;
    return false;
}

// v18 CallLuaGlobal — not implemented in this publish source drop (reference
// only); expose the member as a stub returning 0.
static int CallLuaGlobalStub(const char* name) {
    (void)name;
    return 0;
}

// v19 directory-enumeration hooks — not implemented in this publish source
// drop. Expose stubs that refuse registration; Real* accessors stay NULL.
static bool RegisterFindFirstFileWCallbackStub(KBSE_FindFirstFileW_Callback callback) {
    (void)callback; return false;
}
static bool RegisterFindFirstFileACallbackStub(KBSE_FindFirstFileA_Callback callback) {
    (void)callback; return false;
}
static bool RegisterGetFileAttributesWCallbackStub(KBSE_GetFileAttributesW_Callback callback) {
    (void)callback; return false;
}
static bool RegisterGetFileAttributesACallbackStub(KBSE_GetFileAttributesA_Callback callback) {
    (void)callback; return false;
}
static bool RegisterGetFileSizeCallbackStub(KBSE_GetFileSize_Callback callback) {
    (void)callback; return false;
}

void ScanAndLoadPlugins() {
    // v8.1 canary diagnostics: fill the sentinel region ONCE at startup (before
    // any plugin code runs). GetLuaRegCrashState scans it at crash time.
    if (!g_canaryFilled) {
        memset(g_canaryRegion, CANARY_FILL, sizeof(g_canaryRegion));
        g_canaryFilled = true;
        KBLog("KBSE Core: canary region initialized");
    }

    char pluginDir[MAX_PATH];
    GetModuleFileNameA(g_thisModule, pluginDir, MAX_PATH);
    char* lastSlash = strrchr(pluginDir, '\\');
    if (lastSlash) *lastSlash = 0;
    // Host-variant aware: kb.exe → \kbse\plugins, editor.exe → \kbee\plugins.
    // Detected by scanning the host image, NOT by filename.
    snprintf(pluginDir + strlen(pluginDir), MAX_PATH - strlen(pluginDir),
             "\\%s\\plugins", kbse_host::VariantName());

    CreateDirectoryA(pluginDir, NULL);

    char searchPath[MAX_PATH];
    snprintf(searchPath, MAX_PATH, "%s\\*.dll", pluginDir);

    WIN32_FIND_DATAA findData;
    HANDLE hFind = FindFirstFileA(searchPath, &findData);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if(strlen(pluginDir)+1+strlen(findData.cFileName)>=MAX_PATH){
            KBLog("KBSE Core: plugin path too long, skipping %s",findData.cFileName);
            continue;
        }
        char fullPath[MAX_PATH];
        snprintf(fullPath, MAX_PATH, "%s\\%s", pluginDir, findData.cFileName);

        HMODULE hPlugin = LoadLibraryA(fullPath);
        if (!hPlugin) {
            KBLog("KBSE Core: plugin load fail %s (err=%lu)", findData.cFileName, GetLastError());
            continue;
        }

        if(g_pluginCount<64)g_pluginHandles[g_pluginCount++]=hPlugin;
        // Variant-aware load entry: kb.exe → KBSEPlugin_Load, editor.exe →
        // KBEEPlugin_Load. Each host only probes ITS OWN contract, so a plugin
        // is loaded through exactly the path that belongs to the running host —
        // an editor plugin can never be pulled in by the game path, and vice
        // versa (a game plugin under editor simply has no KBEEPlugin_Load → skip).
        const bool isKbee = (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE);
        const char* loadEntry = isKbee ? "KBEEPlugin_Load" : "KBSEPlugin_Load";
        _KBSEPlugin_Load loadFn = (_KBSEPlugin_Load)GetProcAddress(hPlugin, loadEntry);
        if (loadFn) {
            static KBSEInterface intfc;
            ZeroMemory(&intfc, sizeof(intfc));
            intfc.kbseVersion = 18;   // v18: UI control event callback (stub in publish drop)
            intfc.runtimeVersion = 1;
            intfc.QueryInterface = NULL;
            intfc.GetPluginHandle = NULL;
            // v16: current kbse_core version query
            intfc.GetCoreVersion = CoreGetCoreVersion;

            // v18: UI control event callback — stub in the publish source drop.
            intfc.RegisterUiControlEventCallback = RegisterUiControlEventCallbackStub;
            intfc.CallLuaGlobal = CallLuaGlobalStub;
            // v19: directory-enumeration hooks — stubbed in the publish drop.
            intfc.RegisterFindFirstFileWCallback = RegisterFindFirstFileWCallbackStub;
            intfc.RegisterFindFirstFileACallback = RegisterFindFirstFileACallbackStub;
            intfc.RegisterGetFileAttributesWCallback = RegisterGetFileAttributesWCallbackStub;
            intfc.RegisterGetFileAttributesACallback = RegisterGetFileAttributesACallbackStub;
            intfc.RealFindFirstFileW = NULL;
            intfc.RealFindFirstFileA = NULL;
            intfc.RealFindNextFileW = NULL;
            intfc.RealFindNextFileA = NULL;
            intfc.RealFindClose = NULL;
            intfc.RealGetFileAttributesW = NULL;
            intfc.RealGetFileAttributesA = NULL;
            intfc.RegisterGetFileSizeCallback = RegisterGetFileSizeCallbackStub;
            intfc.RealGetFileSize = NULL;
            intfc.RegisterCreateFileWCallback = RegisterCreateFileWCallback;
            intfc.RegisterGetTickCountCallback = RegisterGetTickCountCallback;
            intfc.RegisterGetTickCount64Callback = RegisterGetTickCount64Callback;
            intfc.RegistertimeGetTimeCallback = RegistertimeGetTimeCallback;
            intfc.RegisterQueryPerformanceCounterCallback = RegisterQueryPerformanceCounterCallback;
            intfc.RealGetTickCount = CoreRealGetTickCount;
            intfc.RealGetTickCount64 = CoreRealGetTickCount64;
            intfc.RealtimeGetTime = CoreRealtimeGetTime;
            intfc.RealQueryPerformanceCounter = CoreRealQueryPerformanceCounter;

            // v3: CreateFileA + D3D9 hooks
            intfc.RegisterCreateFileACallback = RegisterCreateFileACallback;
            intfc.RegisterEndScenePreCallback = RegisterEndScenePreCallback;
            intfc.RegisterEndScenePostCallback = RegisterEndScenePostCallback;

            // v11+: File I/O hooks + real accessors
            intfc.RegisterReadFileCallback = RegisterReadFileCallback;
            intfc.RegisterSetFilePointerCallback = RegisterSetFilePointerCallback;
            intfc.RegisterSetFilePointerExCallback = RegisterSetFilePointerExCallback;
            intfc.RegisterCloseHandleCallback = RegisterCloseHandleCallback;
            intfc.RealReadFile = CoreRealReadFile;
            intfc.RealSetFilePointerEx = CoreRealSetFilePointerEx;
            intfc.RealCreateFileW = CoreRealCreateFileW;
            intfc.RealCreateFileA = CoreRealCreateFileA;

            // v13+: KFS file-object method hooks (kb.exe) — the kfs byte-read
            // primitive replacement (read-ahead cache at the kfs-method level).
            intfc.RegisterKfsReadCallback = RegisterKfsReadCallback;
            intfc.RegisterKfsSeekCallback = RegisterKfsSeekCallback;
            intfc.RegisterKfsPosQueryCallback = RegisterKfsPosQueryCallback;
            intfc.RegisterKfsCloseCallback = RegisterKfsCloseCallback;

            // v14+: KFS archive-open hook — fires with the archive
            // object's central-directory geometry so a plugin can preload the
            // whole central directory at open (the "second path": memory-serve
            // the structure parsing instead of read-ahead chunk caching).
            intfc.RegisterArchiveOpenCallback = RegisterKfsArchiveOpenCallback;

            // v15+: DeleteFileA / MoveFileA hooks (KBCW save = temp →
            // DeleteFileA(old .sav) → MoveFileA(temp → .sav)); save guardian.
            intfc.RegisterDeleteFileACallback = RegisterDeleteFileACallback;
            intfc.RegisterMoveFileACallback = RegisterMoveFileACallback;
            intfc.RealDeleteFileA = CoreRealDeleteFileA;
            intfc.RealMoveFileA = CoreRealMoveFileA;

            intfc.RegisterDIPCallback = RegisterDIPCallback;
            intfc.RegisterSetVertexShaderConstantFPreCallback = RegisterSetVertexShaderConstantFPreCallback;
            intfc.RegisterSetVertexShaderConstantFPostCallback = RegisterSetVertexShaderConstantFPostCallback;
            intfc.RegisterSetStreamSourcePreCallback = RegisterSetStreamSourcePreCallback;
            intfc.RegisterSetStreamSourcePostCallback = RegisterSetStreamSourcePostCallback;
            intfc.RegisterSetIndicesPreCallback = RegisterSetIndicesPreCallback;
            intfc.RegisterSetIndicesPostCallback = RegisterSetIndicesPostCallback;
            intfc.RegisterSetVertexDeclarationPreCallback = RegisterSetVertexDeclarationPreCallback;
            intfc.RegisterSetVertexDeclarationPostCallback = RegisterSetVertexDeclarationPostCallback;
            intfc.RegisterSetTransformPreCallback = RegisterSetTransformPreCallback;
            intfc.RegisterSetTransformPostCallback = RegisterSetTransformPostCallback;
            intfc.RegisterSetVertexShaderPreCallback = RegisterSetVertexShaderPreCallback;
            intfc.RegisterSetVertexShaderPostCallback = RegisterSetVertexShaderPostCallback;

            // v3+: Real D3D9 function accessors (wrapper — g_realDIP may be NULL
            // at plugin load time; populated lazily when D3D9 hooks install)
            intfc.RealDrawIndexedPrimitive = CoreRealDrawIndexedPrimitive;

            // mesh loading callback
            intfc.RegisterSub828BB0Callback = RegisterSub828BB0Callback;

            // render callback
            intfc.RegisterSub807C90Callback = RegisterSub807C90Callback;

            // Lua loader callback (v4+)
            intfc.RegisterLuaLoaderCallback = RegisterLuaLoaderCallback;

            // PeekMessageW callback (v4+)
            intfc.RegisterPeekMessageWCallback = RegisterPeekMessageWCallback;

            // Lua bridge registration (v5+)
            intfc.RegisterLuaCFunction = RegisterLuaCFunction;

            // Game abort / game log / MessageBox hooks (v7+)
            intfc.RegisterGameAbortCallback = RegisterGameAbortCallback;
            intfc.RegisterGameLogCallback = RegisterGameLogCallback;
            intfc.RegisterMessageBoxACallback = RegisterMessageBoxACallback;
            intfc.RegisterMessageBoxWCallback = RegisterMessageBoxWCallback;

            // Lua reg crash-state query (v8+)
            intfc.GetLuaRegCrashState = GetLuaRegCrashState;

            // Plugin crash snapshot registry (v9+)
            intfc.RegisterCrashSnapshotCallback = RegisterCrashSnapshotCallback;
            intfc.GetCrashSnapshots = GetCrashSnapshots;

            // Animation load interception (v10+)
            intfc.RegisterAnimLoadCallback = RegisterAnimLoadCallback;

            // v16: unified core-version check. Plugin DLL only declares its adapt
            // version; core decides. On core<adapt + user Cancel this crashes.
            if (!CheckPluginCoreVersion(hPlugin, findData.cFileName)) {
                KBLog("KBSE Core: skipping %s (core-version check aborted)", findData.cFileName);
                continue;
            }

            bool ok = loadFn(&intfc);
            KBLog("KBSE Core: plugin %s -> %s", findData.cFileName, ok ? "OK" : "FAIL");
        }
    } while (FindNextFileA(hFind, &findData));
    FindClose(hFind);
}

static void EnsurePluginsScanned() {
    if (g_pluginsScanned) return;
    g_pluginsScanned = true;
    KBLog("KBSE Core: scanning plugins");
    ScanAndLoadPlugins();
}

static DWORD WINAPI LazyPluginScanThread(LPVOID) {
    // Version-skew guard first: only the primary instance reaches this thread,
    // and it must refuse to run a half-updated install (version.dll and
    // kbse.dll from different builds) before any plugin/hook work happens.
    // Belt-and-braces on "primary only": AcquireCoreMutex() is a fast true in
    // the owner and false in a secondary instance.
    if (!AcquireCoreMutex()) return 0;
    CheckCoreBuildSkew();
    Sleep(100);
    EnsurePluginsScanned();
    // Install the handler dispatch hook from a background thread (NOT DllMain):
    // it writes kb.exe code pages, which is too early during DllMain and caused
    // 0xC0000142. The hook drives Lua registration at safe handler-dispatch
    // points instead of PeekMessageW.
    InstallHandlerDispatchHook();
    // Also from this background thread (NOT DllMain): the reg wrapper hook
    // writes kb.exe code pages. It fires on every new game / save-load during
    // Lua API init (init → reg wrapper), making registration safe by
    // construction; the handler dispatch hook above stays as a redundant
    // trigger and PeekMessageW degrades to a one-shot startup fallback.
    InstallRegWrapperHook();
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_thisModule = hModule;
        { // ensure CWD is the game dir (where this DLL lives)
            char dir[MAX_PATH];
            GetModuleFileNameA(hModule, dir, MAX_PATH);
            char* p = strrchr(dir, '\\');
            if (p) { *p = 0; SetCurrentDirectoryA(dir); }
        }
        // Double-load guard runs BEFORE the log is cleared so a second instance
        // appends its notice to the first instance's log instead of wiping it.
        if (!AcquireCoreMutex()) {
            // Secondary instance. It must stay inert for hooks/plugins, but its
            // exported fwd_* stubs still have to forward to the real system
            // version.dll so the game's static import resolves.
            DoForwardInit();
            return TRUE;
        }
        DeleteFileA(kbse_host::LogFileName());   // kbse.log or kbee.log
        KBLog("KBSE Core v1.0 loaded");
        DoForwardInit();
        InstallCoreDeferredInject();
        HANDLE hThread = CreateThread(NULL, 0, LazyPluginScanThread, NULL, 0, NULL);
        if (hThread) CloseHandle(hThread);
        InstallLuaInitHook();
    } else if (reason == DLL_PROCESS_DETACH) {
        for (int i = 0; i < g_pluginCount; i++)
            if (g_pluginHandles[i]) FreeLibrary(g_pluginHandles[i]);
        if (g_coreMutex) { CloseHandle(g_coreMutex); g_coreMutex = NULL; }
        if (g_realVersionDll) { FreeLibrary(g_realVersionDll); g_realVersionDll = NULL; }
    }
    return TRUE;
}

// ── version.dll forwarders ─────────────────────────────────────────────────
// Each fwd_* is an exported naked stub: if the real function resolved it does
// an absolute jmp (saving a call frame); if GetProcAddress failed (older system
// DLL lacks the export) it returns 0 with the correct stdcall stack cleanup.
#define FORWARDER(name) \
FARPROC g_pfn_##name = NULL; \
extern "C" void __declspec(naked) fwd_##name()

FORWARDER(GetFileVersionInfoA) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 16
    }
}
FORWARDER(GetFileVersionInfoW) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 16
    }
}
FORWARDER(GetFileVersionInfoExA) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoExA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 20
    }
}
FORWARDER(GetFileVersionInfoExW) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoExW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 20
    }
}
FORWARDER(GetFileVersionInfoSizeA) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoSizeA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 8
    }
}
FORWARDER(GetFileVersionInfoSizeW) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoSizeW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 8
    }
}
FORWARDER(GetFileVersionInfoSizeExA) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoSizeExA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 12
    }
}
FORWARDER(GetFileVersionInfoSizeExW) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoSizeExW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 12
    }
}
// XP-only export; absent on modern system DLLs -> stub degrades to 0.
FORWARDER(GetFileVersionInfoByHandle) {
    __asm {
        mov eax, [g_pfn_GetFileVersionInfoByHandle]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 16
    }
}
FORWARDER(VerFindFileA) {
    __asm {
        mov eax, [g_pfn_VerFindFileA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 32
    }
}
FORWARDER(VerFindFileW) {
    __asm {
        mov eax, [g_pfn_VerFindFileW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 32
    }
}
FORWARDER(VerInstallFileA) {
    __asm {
        mov eax, [g_pfn_VerInstallFileA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 32
    }
}
FORWARDER(VerInstallFileW) {
    __asm {
        mov eax, [g_pfn_VerInstallFileW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 32
    }
}
FORWARDER(VerLanguageNameA) {
    __asm {
        mov eax, [g_pfn_VerLanguageNameA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 12
    }
}
FORWARDER(VerLanguageNameW) {
    __asm {
        mov eax, [g_pfn_VerLanguageNameW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 12
    }
}
FORWARDER(VerQueryValueA) {
    __asm {
        mov eax, [g_pfn_VerQueryValueA]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 16
    }
}
FORWARDER(VerQueryValueW) {
    __asm {
        mov eax, [g_pfn_VerQueryValueW]
        test eax, eax
        jz fail
        jmp eax
      fail:
        xor eax, eax
        ret 16
    }
}

void InitForwarders() {
#define LOAD_FWD(name) g_pfn_##name = GetProcAddress(g_realVersionDll, #name)
    LOAD_FWD(GetFileVersionInfoA);
    LOAD_FWD(GetFileVersionInfoW);
    LOAD_FWD(GetFileVersionInfoExA);
    LOAD_FWD(GetFileVersionInfoExW);
    LOAD_FWD(GetFileVersionInfoSizeA);
    LOAD_FWD(GetFileVersionInfoSizeW);
    LOAD_FWD(GetFileVersionInfoSizeExA);
    LOAD_FWD(GetFileVersionInfoSizeExW);
    LOAD_FWD(GetFileVersionInfoByHandle);
    LOAD_FWD(VerFindFileA);
    LOAD_FWD(VerFindFileW);
    LOAD_FWD(VerInstallFileA);
    LOAD_FWD(VerInstallFileW);
    LOAD_FWD(VerLanguageNameA);
    LOAD_FWD(VerLanguageNameW);
    LOAD_FWD(VerQueryValueA);
    LOAD_FWD(VerQueryValueW);
#undef LOAD_FWD
}
