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
#define KBSE_CORE_VERSION 19

// Interface to query the current kbse_core version at runtime.
static UInt32 CoreGetCoreVersion() {
    return KBSE_CORE_VERSION;
}

static HMODULE g_thisModule = NULL;

// ── version.dll proxy layer ────────────────────────────────────────────────
// The SAME object file builds two artifacts:
//   * kbse.dll     — plain injected core (loader route), no export table;
//   * version.dll  — the proxy core, loaded by the OS loader because LuaIDE.dll
//                    statically imports version.dll (present in all 3 hosts).
// This block forwards the union of every Windows version.dll export set
// (XP=12, Vista/7/8=16, Win10/11=17) to the REAL system DLL resolved from
// GetSystemDirectoryA (32-bit process -> SysWOW64). An export missing in the
// real DLL (e.g. GetFileVersionInfoByHandle on XP) degrades to "return 0"
// instead of crashing.
//
// Coexistence (see the mutex guard below): when BOTH a version.dll proxy and
// the loader-injected kbse.dll are present, the named-mutex guard picks the one
// that owns init. The other instance stays inert for hooks/plugins, but still
// runs DoForwardInit() so its exported fwd_* stubs resolve to the real DLL —
// otherwise the game's static import of version.dll would call a zero stub and
// import resolution would break.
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
// kbse_core.cpp is built TWICE per release (version.dll proxy + kbse.dll loader
// route) from this same source. Both must come from the same build run, so both
// carry the same fingerprint of the core source set, injected by the build
// script as /DKBSE_BUILD_ID=\"<fp>\" (see build_kbse.bat :compute_fp).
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

// Bounded, allocation-free scan of the sibling artifact (~190 KB) for its
// marker. Reads in 16 KB chunks, carrying over the last (prefixLen-1) bytes so
// a marker straddling a chunk boundary is still found.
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
        L"KBSE 组件版本不一致 / KBSE component version mismatch\n\n"
        L"当前加载 / loaded now : %hs\n"
        L"%hs : KBSE_BUILD_ID:%hs\n\n"
        L"version.dll 与 kbse.dll 必须来自同一次发布的完整安装包。\n"
        L"请重新安装最新完整版本，并删除残留的旧文件。\n\n"
        L"version.dll and kbse.dll must come from the same complete release.\n"
        L"Please reinstall the latest COMPLETE version and remove any leftover older copy.\n\n"
        L"游戏将退出 / The game will now exit.",
        kBuildIdMarker, sibLeaf, (sibId && sibId[0]) ? sibId : "(none - older build)");

    MessageBoxW(NULL, msg, L"KBSE - 请更新到最新完整版本 / Please update to the latest complete build",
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
    // rule 9: outTrampoline publishes the trampoline into RealGetTickCountFn
    // before the E9 JMP lands (HookHelpers::Install writes the out-param just
    // before patching; no failure path follows it), closing the call-[NULL]
    // startup race. Non-NULL global <=> installed (idempotence gate above).
    if (!g_hookGTC.Install((DWORD)addr, HookedGetTickCount,
            (DWORD*)&RealGetTickCountFn)) return false;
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
    // rule 9: outTrampoline publishes the trampoline into RealGetTickCount64Fn
    // before the E9 JMP lands (HookHelpers::Install writes the out-param just
    // before patching; no failure path follows it), closing the call-[NULL]
    // startup race. Non-NULL global <=> installed (idempotence gate above).
    if (!g_hookGTC64.Install((DWORD)addr, HookedGetTickCount64,
            (DWORD*)&RealGetTickCount64Fn)) return false;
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
    // rule 9: outTrampoline publishes the trampoline into RealtimeGetTimeFn
    // before the E9 JMP lands (HookHelpers::Install writes the out-param just
    // before patching; no failure path follows it), closing the call-[NULL]
    // startup race. Non-NULL global <=> installed (idempotence gate above).
    if (!g_hookTGT.Install((DWORD)addr, HookedtimeGetTime,
            (DWORD*)&RealtimeGetTimeFn)) return false;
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
    // rule 9: outTrampoline publishes the trampoline into
    // RealQueryPerformanceCounterFn before the E9 JMP lands (HookHelpers::Install
    // writes the out-param just before patching; no failure path follows it),
    // closing the call-[NULL] startup race. Non-NULL global <=> installed.
    if (!g_hookQPC.Install((DWORD)addr, HookedQueryPerformanceCounter,
            (DWORD*)&RealQueryPerformanceCounterFn)) return false;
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

// ── Directory enumeration hooks (v19+) ────────────────────────────────────
// FindFirstFileW/A + FindNextFileW/A + FindClose (all core-owned; only
// FindFirstFile takes a plugin callback) + GetFileAttributesW/A. Same
// centralized pattern as CreateFileW: core owns ONE hook per API and plugins
// register callbacks (plugins never hook Win32). With ZERO callbacks the family
// is inert — core installs nothing until the first callback is registered, and
// every hooked entry point short-circuits to its trampoline.
//
// Why: the engine builds its resource list by recursively enumerating
// directories (loose files). A plugin's FindFirstFile callback returns synthetic
// entries to ADD for a path; the CORE then owns the enumeration handle and
// APPENDS those synthetic entries after the directory's real entries (real ones
// come first so none is ever lost). FindClose frees the slot. The plugin never
// sees a handle and never hooks FindNextFile/FindClose; a synthetic entry's bytes
// are served through the existing CreateFileW/A hooks.
//
// GetFileAttributesW/A is a PRE-hook: a callback may make a synthetic path
// "exist" (the engine stats entries it discovered by enumeration).
//
// Caller contract for FindFirstFileW/A: when the real directory exists,
// lpFindFileData holds its first real entry; otherwise it holds synthetic entry
// 0. Either way the returned value may be a core pseudo-handle — never pass it
// to a real Win32 call. FindNextFile/FindClose are hooked, so both the game and
// plugins use them normally.

#define KBSE_ENUM_MAX KBSE_FIND_MAX_SYNTH
// Pseudo-handle tags. Real kernel handles are small multiples of 4, so
// 0x4B534500 ('KSE\0') / 0x4B534600 cannot collide with one. Low byte = slot.
#define KBSE_ENUM_TAG_W 0x4B534500u
#define KBSE_ENUM_TAG_A 0x4B534600u

struct SynthEnum {
    HANDLE hReal;        // real handle still being drained (FindNextFile)
    BOOL   realValid;    // hReal is valid and not yet exhausted
    int    count;        // synthetic entries stored in e
    int    idx;          // next synthetic entry to serve (count==0 → unused)
    BOOL   used;         // slot in use
    union {
        WIN32_FIND_DATAW w[KBSE_ENUM_MAX];
        WIN32_FIND_DATAA a[KBSE_ENUM_MAX];
    } e;
};
static SynthEnum g_synthW[KBSE_ENUM_MAX];
static SynthEnum g_synthA[KBSE_ENUM_MAX];
static bool g_synthOverflowWarnedW = false;
static bool g_synthOverflowWarnedA = false;

static HANDLE SynthHandleW(int slot) { return (HANDLE)(KBSE_ENUM_TAG_W | (DWORD)slot); }
static HANDLE SynthHandleA(int slot) { return (HANDLE)(KBSE_ENUM_TAG_A | (DWORD)slot); }

// Atomically claim a free slot. The old scan-then-`used = TRUE` form was a race:
// two threads enumerating concurrently could both pick the same index and then
// overwrite each other's entries. The CAS is the claim; the caller fills the
// remaining fields afterwards (no other thread can hold that handle yet).
static int ClaimSynthSlot(SynthEnum* tbl) {
    for (int i = 0; i < KBSE_ENUM_MAX; i++) {
        if (InterlockedCompareExchange((LONG*)&tbl[i].used, TRUE, FALSE) == FALSE)
            return i;
    }
    return -1;
}
static void FreeSynthSlot(SynthEnum* tbl, int slot) {
    if (slot < 0 || slot >= KBSE_ENUM_MAX) return;
    // Clear the slot body BEFORE releasing it, so a stale handle still mapping
    // to this index (a double FindClose) observes an empty slot instead of a
    // live enumeration's fields.
    tbl[slot].hReal = INVALID_HANDLE_VALUE;
    tbl[slot].realValid = FALSE;
    tbl[slot].count = 0;
    tbl[slot].idx = 0;
    InterlockedExchange((LONG*)&tbl[slot].used, FALSE);
}
static bool SynthSlotFromHandleW(HANDLE h, int* outSlot) {
    DWORD v = (DWORD)h;
    if ((v & 0xFFFFFF00u) != KBSE_ENUM_TAG_W) return false;
    int slot = (int)(v & 0xFFu);
    if (slot >= KBSE_ENUM_MAX || !g_synthW[slot].used) return false;
    *outSlot = slot;
    return true;
}
static bool SynthSlotFromHandleA(HANDLE h, int* outSlot) {
    DWORD v = (DWORD)h;
    if ((v & 0xFFFFFF00u) != KBSE_ENUM_TAG_A) return false;
    int slot = (int)(v & 0xFFu);
    if (slot >= KBSE_ENUM_MAX || !g_synthA[slot].used) return false;
    *outSlot = slot;
    return true;
}

// FindClose is shared by both families, so it is hooked exactly once.
static Hook g_hookFindClose;
typedef BOOL (WINAPI *FindClose_t)(HANDLE);
static FindClose_t RealFindClose = NULL;
static bool g_closeHooked = false;

static BOOL WINAPI HookedFindClose(HANDLE hFindFile) {
    int slot;
    if (SynthSlotFromHandleW(hFindFile, &slot)) {
        // Close the REAL handle whenever we still hold one. `realValid` is
        // cleared when FindNextFile drains the real enumeration, but the kernel
        // handle stays open until FindClose -- deciding on `realValid` leaked it.
        HANDLE hReal = g_synthW[slot].hReal;
        if (hReal != INVALID_HANDLE_VALUE && RealFindClose) RealFindClose(hReal);
        FreeSynthSlot(g_synthW, slot);
        return TRUE;
    }
    if (SynthSlotFromHandleA(hFindFile, &slot)) {
        HANDLE hReal = g_synthA[slot].hReal;
        if (hReal != INVALID_HANDLE_VALUE && RealFindClose) RealFindClose(hReal);
        FreeSynthSlot(g_synthA, slot);
        return TRUE;
    }
    // A core pseudo-handle whose slot is no longer live (a double FindClose, or
    // a slot freed at FindNext exhaustion by an older build) must NEVER reach
    // the real FindClose: the kernel dereferences the handle and faults
    // (kernelbase!FindClose+0x2B, ECX = the pseudo-handle value). Real kernel
    // handles are small multiples of 4, so neither tag can collide with one.
    DWORD v = (DWORD)hFindFile;
    if ((v & 0xFFFFFF00u) == KBSE_ENUM_TAG_W || (v & 0xFFFFFF00u) == KBSE_ENUM_TAG_A)
        return TRUE;
    return RealFindClose ? RealFindClose(hFindFile) : FindClose(hFindFile);
}

static bool EnsureFindCloseHook() {
    if (g_closeHooked) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "FindClose");
    if (!addr) return false;
    // rule 9: outTrampoline publishes the trampoline (RealFindClose) before the
    // E9 JMP lands, so there is no call-[NULL] startup race.
    if (!g_hookFindClose.Install((DWORD)addr, HookedFindClose, (DWORD*)&RealFindClose)) return false;
    g_closeHooked = true;
    KBLog("KBSE Core: FindClose hook installed at 0x%p", addr);
    return true;
}

// ── FindFirstFileW / FindNextFileW ───────────────────────────────────────
static KBSE_FindFirstFileW_Callback g_findFirstWCallbacks[MAX_CALLBACKS];
static int g_findFirstWCallbackCount = 0;
static Hook g_hookFindFirstW;
static Hook g_hookFindNextW;
typedef HANDLE (WINAPI *FindFirstFileW_t)(LPCWSTR, LPWIN32_FIND_DATAW);
static FindFirstFileW_t RealFindFirstFileW = NULL;
typedef BOOL (WINAPI *FindNextFileW_t)(HANDLE, LPWIN32_FIND_DATAW);
static FindNextFileW_t RealFindNextFileW = NULL;
static bool g_nextWHooked = false;
static __declspec(thread) int t_inFindFirstW = 0;
static __declspec(thread) int t_inFindNextW = 0;

static HANDLE WINAPI HookedFindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) {
    if (t_inFindFirstW || g_findFirstWCallbackCount == 0)
        return RealFindFirstFileW(lpFileName, lpFindFileData);
    t_inFindFirstW = 1;
    HANDLE result = INVALID_HANDLE_VALUE;
    __try {
        WIN32_FIND_DATAW tmp[KBSE_ENUM_MAX];
        int n = 0;
        // Callbacks run in registration order; each fills the tail of the buffer
        // and its entries are concatenated (several plugins may inject into the
        // same path).
        for (int i = 0; i < g_findFirstWCallbackCount && n < KBSE_ENUM_MAX; i++) {
            int room = KBSE_ENUM_MAX - n;
            int r = g_findFirstWCallbacks[i](lpFileName, tmp + n, room);
            if (r > room) r = room;   // defensive: clamp a misbehaving callback
            if (r > 0) n += r;
        }
        HANDLE hReal = RealFindFirstFileW(lpFileName, lpFindFileData);
        if (n <= 0) {
            result = hReal;   // no synthetic entries: exact pass-through
        } else {
            int slot = ClaimSynthSlot(g_synthW);
            if (slot < 0) {
                if (!g_synthOverflowWarnedW) {
                    g_synthOverflowWarnedW = true;
                    KBLog("KBSE Core: WARNING FindFirstFileW synthetic table full (%d slots); passing through", KBSE_ENUM_MAX);
                }
                result = hReal;
            } else {
                SynthEnum& s = g_synthW[slot];
                s.hReal = hReal;
                s.realValid = (hReal != INVALID_HANDLE_VALUE);
                s.count = n;
                memcpy(s.e.w, tmp, sizeof(WIN32_FIND_DATAW) * (size_t)n);
                if (s.realValid) {
                    // Real directory: lpFindFileData already holds its first entry
                    // (keep it). Synthetic entries are appended after the real ones
                    // by FindNextFileW, so start at 0.
                    s.idx = 0;
                } else {
                    // No real directory: synthetic entry 0 is returned directly.
                    s.idx = 1;
                    if (lpFindFileData) memcpy(lpFindFileData, &s.e.w[0], sizeof(WIN32_FIND_DATAW));
                }
                result = SynthHandleW(slot);
            }
        }
    } __finally {
        t_inFindFirstW = 0;
    }
    return result;
}

static BOOL WINAPI HookedFindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData) {
    int slot;
    if (t_inFindNextW || !SynthSlotFromHandleW(hFindFile, &slot))
        return RealFindNextFileW(hFindFile, lpFindFileData);
    t_inFindNextW = 1;
    BOOL result = FALSE;
    __try {
        SynthEnum& s = g_synthW[slot];
        // Real entries first (never losing the one FindFirstFile already
        // delivered), then the synthetic entries appended by the callback.
        if (s.realValid) {
            if (RealFindNextFileW(s.hReal, lpFindFileData)) {
                result = TRUE;
            } else {
                s.realValid = FALSE;   // real enumeration is exhausted
            }
        }
        if (!result && s.idx < s.count) {
            if (lpFindFileData) memcpy(lpFindFileData, &s.e.w[s.idx], sizeof(WIN32_FIND_DATAW));
            s.idx++;
            result = TRUE;
        }
        // Do NOT free the slot on exhaustion: the engine's loop is
        // FindFirst -> while(FindNext) -> FindClose, so the slot must live
        // until FindClose. Freeing here left the subsequent FindClose holding a
        // dead pseudo-handle that got forwarded to the real FindClose -> AV.
    } __finally {
        t_inFindNextW = 0;
    }
    return result;
}

static bool EnsureFindNextFileWHook() {
    if (g_nextWHooked) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "FindNextFileW");
    if (!addr) return false;
    if (!g_hookFindNextW.Install((DWORD)addr, HookedFindNextFileW, (DWORD*)&RealFindNextFileW)) return false;
    g_nextWHooked = true;
    KBLog("KBSE Core: FindNextFileW hook installed at 0x%p", addr);
    return true;
}

static bool InstallFindFirstFileWHook() {
    if (RealFindFirstFileW) return true; // already installed
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "FindFirstFileW");
    if (!addr) return false;
    if (!EnsureFindNextFileWHook()) return false;
    if (!EnsureFindCloseHook()) return false;
    if (!g_hookFindFirstW.Install((DWORD)addr, HookedFindFirstFileW,
            (DWORD*)&RealFindFirstFileW)) return false;
    KBLog("KBSE Core: FindFirstFileW hook installed at 0x%p", addr);
    return true;
}

static bool RegisterFindFirstFileWCallback(KBSE_FindFirstFileW_Callback callback) {
    if (!callback) return false;
    if (g_findFirstWCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallFindFirstFileWHook()) return false;
    g_findFirstWCallbacks[g_findFirstWCallbackCount++] = callback;
    KBLog("KBSE Core: FindFirstFileW callback registered (total=%d)", g_findFirstWCallbackCount);
    return true;
}

// ── FindFirstFileA / FindNextFileA ───────────────────────────────────────
static KBSE_FindFirstFileA_Callback g_findFirstACallbacks[MAX_CALLBACKS];
static int g_findFirstACallbackCount = 0;
static Hook g_hookFindFirstA;
static Hook g_hookFindNextA;
typedef HANDLE (WINAPI *FindFirstFileA_t)(LPCSTR, LPWIN32_FIND_DATAA);
static FindFirstFileA_t RealFindFirstFileA = NULL;
typedef BOOL (WINAPI *FindNextFileA_t)(HANDLE, LPWIN32_FIND_DATAA);
static FindNextFileA_t RealFindNextFileA = NULL;
static bool g_nextAHooked = false;
static __declspec(thread) int t_inFindFirstA = 0;
static __declspec(thread) int t_inFindNextA = 0;

static HANDLE WINAPI HookedFindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData) {
    if (t_inFindFirstA || g_findFirstACallbackCount == 0)
        return RealFindFirstFileA(lpFileName, lpFindFileData);
    t_inFindFirstA = 1;
    HANDLE result = INVALID_HANDLE_VALUE;
    __try {
        WIN32_FIND_DATAA tmp[KBSE_ENUM_MAX];
        int n = 0;
        // Callbacks run in registration order; each fills the tail of the buffer
        // and its entries are concatenated (several plugins may inject into the
        // same path).
        for (int i = 0; i < g_findFirstACallbackCount && n < KBSE_ENUM_MAX; i++) {
            int room = KBSE_ENUM_MAX - n;
            int r = g_findFirstACallbacks[i](lpFileName, tmp + n, room);
            if (r > room) r = room;   // defensive: clamp a misbehaving callback
            if (r > 0) n += r;
        }
        HANDLE hReal = RealFindFirstFileA(lpFileName, lpFindFileData);
        if (n <= 0) {
            result = hReal;
        } else {
            int slot = ClaimSynthSlot(g_synthA);
            if (slot < 0) {
                if (!g_synthOverflowWarnedA) {
                    g_synthOverflowWarnedA = true;
                    KBLog("KBSE Core: WARNING FindFirstFileA synthetic table full (%d slots); passing through", KBSE_ENUM_MAX);
                }
                result = hReal;
            } else {
                SynthEnum& s = g_synthA[slot];
                s.hReal = hReal;
                s.realValid = (hReal != INVALID_HANDLE_VALUE);
                s.count = n;
                memcpy(s.e.a, tmp, sizeof(WIN32_FIND_DATAA) * (size_t)n);
                if (s.realValid) {
                    // Real directory: lpFindFileData already holds its first entry
                    // (keep it); synthetic entries are appended after the real ones.
                    s.idx = 0;
                } else {
                    s.idx = 1;
                    if (lpFindFileData) memcpy(lpFindFileData, &s.e.a[0], sizeof(WIN32_FIND_DATAA));
                }
                result = SynthHandleA(slot);
            }
        }
    } __finally {
        t_inFindFirstA = 0;
    }
    return result;
}

static BOOL WINAPI HookedFindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData) {
    int slot;
    if (t_inFindNextA || !SynthSlotFromHandleA(hFindFile, &slot))
        return RealFindNextFileA(hFindFile, lpFindFileData);
    t_inFindNextA = 1;
    BOOL result = FALSE;
    __try {
        SynthEnum& s = g_synthA[slot];
        // Real entries first (never losing the one FindFirstFile already
        // delivered), then the synthetic entries appended by the callback.
        if (s.realValid) {
            if (RealFindNextFileA(s.hReal, lpFindFileData)) {
                result = TRUE;
            } else {
                s.realValid = FALSE;   // real enumeration is exhausted
            }
        }
        if (!result && s.idx < s.count) {
            if (lpFindFileData) memcpy(lpFindFileData, &s.e.a[s.idx], sizeof(WIN32_FIND_DATAA));
            s.idx++;
            result = TRUE;
        }
        // Do NOT free the slot on exhaustion: the slot must survive until
        // FindClose (see HookedFindNextFileW).
    } __finally {
        t_inFindNextA = 0;
    }
    return result;
}

static bool EnsureFindNextFileAHook() {
    if (g_nextAHooked) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "FindNextFileA");
    if (!addr) return false;
    if (!g_hookFindNextA.Install((DWORD)addr, HookedFindNextFileA, (DWORD*)&RealFindNextFileA)) return false;
    g_nextAHooked = true;
    KBLog("KBSE Core: FindNextFileA hook installed at 0x%p", addr);
    return true;
}

static bool InstallFindFirstFileAHook() {
    if (RealFindFirstFileA) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "FindFirstFileA");
    if (!addr) return false;
    if (!EnsureFindNextFileAHook()) return false;
    if (!EnsureFindCloseHook()) return false;
    if (!g_hookFindFirstA.Install((DWORD)addr, HookedFindFirstFileA,
            (DWORD*)&RealFindFirstFileA)) return false;
    KBLog("KBSE Core: FindFirstFileA hook installed at 0x%p", addr);
    return true;
}

static bool RegisterFindFirstFileACallback(KBSE_FindFirstFileA_Callback callback) {
    if (!callback) return false;
    if (g_findFirstACallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallFindFirstFileAHook()) return false;
    g_findFirstACallbacks[g_findFirstACallbackCount++] = callback;
    KBLog("KBSE Core: FindFirstFileA callback registered (total=%d)", g_findFirstACallbackCount);
    return true;
}

// GetFileAttributesW (PRE-hook)
static KBSE_GetFileAttributesW_Callback g_getAttrWCallbacks[MAX_CALLBACKS];
static int g_getAttrWCallbackCount = 0;
static Hook g_hookGetAttrW;
typedef DWORD (WINAPI *GetFileAttributesW_t)(LPCWSTR);
static GetFileAttributesW_t RealGetFileAttributesW = NULL;
static __declspec(thread) int t_inGetAttrW = 0;

static DWORD WINAPI HookedGetFileAttributesW(LPCWSTR lpFileName) {
    if (t_inGetAttrW || g_getAttrWCallbackCount == 0)
        return RealGetFileAttributesW(lpFileName);
    t_inGetAttrW = 1;
    DWORD result = INVALID_FILE_ATTRIBUTES;
    __try {
        bool handled = false;
        for (int i = 0; i < g_getAttrWCallbackCount; i++) {
            DWORD attrs = INVALID_FILE_ATTRIBUTES;
            if (g_getAttrWCallbacks[i](lpFileName, &attrs)) {
                result = attrs;
                handled = true;
                break;
            }
        }
        if (!handled) result = RealGetFileAttributesW(lpFileName);
    } __finally {
        t_inGetAttrW = 0;
    }
    return result;
}

static bool InstallGetFileAttributesWHook() {
    if (RealGetFileAttributesW) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "GetFileAttributesW");
    if (!addr) return false;
    if (!g_hookGetAttrW.Install((DWORD)addr, HookedGetFileAttributesW,
            (DWORD*)&RealGetFileAttributesW)) return false;
    KBLog("KBSE Core: GetFileAttributesW hook installed at 0x%p", addr);
    return true;
}

static bool RegisterGetFileAttributesWCallback(KBSE_GetFileAttributesW_Callback callback) {
    if (!callback) return false;
    if (g_getAttrWCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGetFileAttributesWHook()) return false;
    g_getAttrWCallbacks[g_getAttrWCallbackCount++] = callback;
    KBLog("KBSE Core: GetFileAttributesW callback registered (total=%d)", g_getAttrWCallbackCount);
    return true;
}

// GetFileAttributesA (PRE-hook)
static KBSE_GetFileAttributesA_Callback g_getAttrACallbacks[MAX_CALLBACKS];
static int g_getAttrACallbackCount = 0;
static Hook g_hookGetAttrA;
typedef DWORD (WINAPI *GetFileAttributesA_t)(LPCSTR);
static GetFileAttributesA_t RealGetFileAttributesA = NULL;
static __declspec(thread) int t_inGetAttrA = 0;

static DWORD WINAPI HookedGetFileAttributesA(LPCSTR lpFileName) {
    if (t_inGetAttrA || g_getAttrACallbackCount == 0)
        return RealGetFileAttributesA(lpFileName);
    t_inGetAttrA = 1;
    DWORD result = INVALID_FILE_ATTRIBUTES;
    __try {
        bool handled = false;
        for (int i = 0; i < g_getAttrACallbackCount; i++) {
            DWORD attrs = INVALID_FILE_ATTRIBUTES;
            if (g_getAttrACallbacks[i](lpFileName, &attrs)) {
                result = attrs;
                handled = true;
                break;
            }
        }
        if (!handled) result = RealGetFileAttributesA(lpFileName);
    } __finally {
        t_inGetAttrA = 0;
    }
    return result;
}

static bool InstallGetFileAttributesAHook() {
    if (RealGetFileAttributesA) return true;
    HMODULE hKernelBase = GetModuleHandleA("kernelbase.dll");
    if (!hKernelBase) return false;
    void* addr = GetProcAddress(hKernelBase, "GetFileAttributesA");
    if (!addr) return false;
    if (!g_hookGetAttrA.Install((DWORD)addr, HookedGetFileAttributesA,
            (DWORD*)&RealGetFileAttributesA)) return false;
    KBLog("KBSE Core: GetFileAttributesA hook installed at 0x%p", addr);
    return true;
}

static bool RegisterGetFileAttributesACallback(KBSE_GetFileAttributesA_Callback callback) {
    if (!callback) return false;
    if (g_getAttrACallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGetFileAttributesAHook()) return false;
    g_getAttrACallbacks[g_getAttrACallbackCount++] = callback;
    KBLog("KBSE Core: GetFileAttributesA callback registered (total=%d)", g_getAttrACallbackCount);
    return true;
}

// Real-accessor wrappers (mirror CoreRealCreateFileW: use the trampoline when
// installed, else the raw API — safe, because a NULL trampoline means the hook
// is not live).
static HANDLE WINAPI CoreRealFindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) {
    if (RealFindFirstFileW) return RealFindFirstFileW(lpFileName, lpFindFileData);
    return FindFirstFileW(lpFileName, lpFindFileData);
}
static HANDLE WINAPI CoreRealFindFirstFileA(LPCSTR lpFileName, LPWIN32_FIND_DATAA lpFindFileData) {
    if (RealFindFirstFileA) return RealFindFirstFileA(lpFileName, lpFindFileData);
    return FindFirstFileA(lpFileName, lpFindFileData);
}
static BOOL WINAPI CoreRealFindNextFileW(HANDLE hFindFile, LPWIN32_FIND_DATAW lpFindFileData) {
    if (RealFindNextFileW) return RealFindNextFileW(hFindFile, lpFindFileData);
    return FindNextFileW(hFindFile, lpFindFileData);
}
static BOOL WINAPI CoreRealFindNextFileA(HANDLE hFindFile, LPWIN32_FIND_DATAA lpFindFileData) {
    if (RealFindNextFileA) return RealFindNextFileA(hFindFile, lpFindFileData);
    return FindNextFileA(hFindFile, lpFindFileData);
}
static BOOL WINAPI CoreRealFindClose(HANDLE hFindFile) {
    if (RealFindClose) return RealFindClose(hFindFile);
    return FindClose(hFindFile);
}
static DWORD WINAPI CoreRealGetFileAttributesW(LPCWSTR lpFileName) {
    if (RealGetFileAttributesW) return RealGetFileAttributesW(lpFileName);
    return GetFileAttributesW(lpFileName);
}
static DWORD WINAPI CoreRealGetFileAttributesA(LPCSTR lpFileName) {
    if (RealGetFileAttributesA) return RealGetFileAttributesA(lpFileName);
    return GetFileAttributesA(lpFileName);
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

// GetFileSize (v19+) — post-hook with override. The engine sizes a loose file's
// read buffer from this value (FileOnDisk_c load: CreateFileA → GetFileSize →
// alloc → ReadFile → CloseHandle), so a plugin that serves a synthetic handle
// (phantom file, or a payload-appended file) whose logical length differs from
// the backing file's on-disk size must register here to report the real length.
static KBSE_GetFileSize_Callback g_getFileSizeCallbacks[MAX_CALLBACKS];
static int g_getFileSizeCallbackCount = 0;
static Hook g_hookGetFileSize;
typedef DWORD (WINAPI *GetFileSize_t)(HANDLE, LPDWORD);
static GetFileSize_t RealGetFileSize = NULL;
static __declspec(thread) int t_inGetFileSize = 0;

static DWORD WINAPI HookedGetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh) {
    if (t_inGetFileSize || g_getFileSizeCallbackCount == 0)
        return RealGetFileSize(hFile, lpFileSizeHigh);
    t_inGetFileSize = 1;
    DWORD result = INVALID_FILE_SIZE;
    __try {
        DWORD realHigh = 0;
        // Always capture the high word so callbacks see the true full size even
        // when the caller passed lpFileSizeHigh == NULL; mirror it back only if
        // the caller asked for it.
        DWORD realLow = RealGetFileSize(hFile, &realHigh);
        if (lpFileSizeHigh) *lpFileSizeHigh = realHigh;
        result = realLow;
        for (int i = 0; i < g_getFileSizeCallbackCount; i++) {
            DWORD outLow = realLow, outHigh = realHigh;
            if (g_getFileSizeCallbacks[i](hFile, realLow, realHigh, &outLow, &outHigh)) {
                result = outLow;
                if (lpFileSizeHigh) *lpFileSizeHigh = outHigh;
                break;
            }
        }
    } __finally {
        t_inGetFileSize = 0;
    }
    return result;
}

static bool InstallGetFileSizeHook() {
    if (RealGetFileSize) return true; // already installed
    void* addr = KernelBaseProc("GetFileSize");
    if (!addr) return false;
    // rule 9: outTrampoline publishes the trampoline before the E9 JMP lands.
    if (!g_hookGetFileSize.Install((DWORD)addr, HookedGetFileSize,
            (DWORD*)&RealGetFileSize)) return false;
    KBLog("KBSE Core: GetFileSize hook installed at 0x%p", addr);
    return true;
}

static bool RegisterGetFileSizeCallback(KBSE_GetFileSize_Callback callback) {
    if (!callback) return false;
    if (g_getFileSizeCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallGetFileSizeHook()) return false;
    g_getFileSizeCallbacks[g_getFileSizeCallbackCount++] = callback;
    KBLog("KBSE Core: GetFileSize callback registered (total=%d)", g_getFileSizeCallbackCount);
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

static DWORD WINAPI CoreRealGetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh) {
    if (RealGetFileSize) return RealGetFileSize(hFile, lpFileSizeHigh);
    return GetFileSize(hFile, lpFileSizeHigh);
}

// ── KFS file-object method hooks (v13+) ────────────────────────────────────
// kb.exe parses .kfs archives through a shared file-object method table
// (research: .trellis/tasks/08-12-kbse-io-cache/research/game-file-object.md).
// The structure parser issues millions of 1-byte ReadFile syscalls via the
// READ method kfs_read. Hook the method table functions (ONE hook covers ALL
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

// kfs_read READ: EDX=hFile+1, [esp+4]=buf, [esp+8]=count; returns bytes read;
// retn 8. If a callback consumed the read (EAX >= 0), return that count to the
// game directly; else fall through to the original ReadFile call.
//
// 设计：**不用 pushad**（避免共享临时全局带来的多线程竞态——游戏音频线程并发
// 读 kfs 时，pushad+共享 temp 的 served 路径会互相覆写 → 间歇性返回错误字节数/
// 位置 → wav 加载失败 / 随机崩溃）。这里只保存被调用者保存的寄存器
// (EBX/ESI/EDI/EBP)，EAX/ECX/EDX 是 __fastcall 风格调用的易失参数可自由使用，
// EAX 返回值自然保留（C 分发器 OnKfsRead 本身也保证 callee-saved 不被破坏）。
//
// 关键：fall-through 前必须从栈恢复 EDX=hFile+1。原函数 kfs_read 的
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

// kfs_seek SEEK: EDX=hFile+1, [esp+4]=offset, [esp+8]=moveMethod; returns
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

// kfs_pos_query POS QUERY: EDX=hFile+1; returns current OS position; no cleanup.
// If a callback returns a position (!= -1), EAX already holds it → return
// directly; else fall through to the original query. 与 HookedKfsRead 相同：
// 不用 pushad / 共享临时，只保存 callee-saved 寄存器，EAX 自然保留（无竞态）。
// 关键：fall-through 前恢复 EDX=hFile+1（原函数 kfs_pos_query 用 `dec edx` 依赖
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

// kfs_close CLOSE: EDX=hFile+1; returns 0 success / -1 fail; no cleanup.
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
// Address calc uses the disassembly image address at image base 0x400000. Each KFS method is a
// different address in kb.exe vs editor.exe (separate builds), so the image address is
// chosen per host variant.
//
// kb.exe → editor.exe image address mapping (editor = opcode-identical KFS archive
// subsystem, research-verified member functions). NOTE: these are VAs (image
// base 0x400000), because the installer computes `base - 0x400000 + image address` to get
// the absolute runtime address — the original hardcoded the kb image address (0x6544D0).
//   kfs read       0x6544D0 → 0x6D64E0   (editor editor_kfs_read)
//   kfs seek       0x654520 → 0x6D6530   (editor editor_kfs_seek, SetFilePointer)
//   kfs pos-query  0x654510 → 0x6D6520   (editor editor_kfs_pos_query)
//   kfs close      0x654560 → 0x6D6570   (editor editor_kfs_close)
//   kfs archive-open 0x652800 → 0x6D5940 (editor editor_kfs_archive_open)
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
    DWORD rva  = KfsAddressForHost(kAddrKfsRead);   // NOTE: this IS the image address; name kept for log clarity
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
    KBLog("KBSE Core: kfs seek (image address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsSeek), addr, base);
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
    KBLog("KBSE Core: kfs pos-query (image address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsPosQuery), addr, base);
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
    KBLog("KBSE Core: kfs close (image address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsClose), addr, base);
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
// Hooks kfs_archive_open (image address 0x652800) — the kfs ARCHIVE OPEN function. Called once
// per archive with __fastcall(param_1 in ECX — unused, filename in EDX);
// returns the archive object in EAX (0 = fail). Entry bytes `83 EC C4 53 55`
// (sub esp,0C4h; push ebx; push ebp) → clean 5-byte JMP. After the original
// returns, the object fields are:
//   obj+0x20 = hFile+1, obj+0x2C = base offset, obj+0x34 = central-dir offset
//   (set by kfs_eocd_setup from the EOCD cdOffset), obj+0x40 = central-dir size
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

// kfs_archive_open: __fastcall(param_1=ECX unused, filename=EDX) → EAX = archive obj.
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
// disassembly image address (kb 0x652800 / editor 0x6D5940) at image base 0x400000.
static bool InstallKfsArchiveOpenHook() {
    if (g_kfsArchiveOpenHookInstalled) return true;
    HMODULE exe = KfsHostBase();
    if (!exe) {
        KBLog("KBSE Core: kfs archive-open hook FAILED — no host module");
        return false;
    }
    DWORD base = (DWORD)exe;
    DWORD addr = base - 0x400000 + KfsAddressForHost(kAddrKfsArchiveOpen);
    KBLog("KBSE Core: kfs archive-open (image address 0x%X) at 0x%X (base=0x%X)", KfsAddressForHost(kAddrKfsArchiveOpen), addr, base);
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
// CreateDevice lives on the IDirect3D9 table (3 IUnknown + 13 IDirect3D9
// methods in d3d9.h declaration order → slot 16). Reset lives on the
// IDirect3DDevice9 table (TestCooperativeLevel=3 … GetNumberOfSwapChains=15
// → Reset=16). Same number, TWO DIFFERENT tables — verified line-by-line
// against Windows 10 SDK 10.0.22621.0 shared/d3d9.h (slot 14 is GetSwapChain,
// NOT Reset; the temp-device trick only yields device slots, so CreateDevice
// needs a parallel temp-IDirect3D9 vtable path — see InstallD3D9Hooks).
#define D3D9_CREATEDEVICE          16   // IDirect3D9 table
#define D3D9_RESET                 16   // IDirect3DDevice9 table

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

// ── CreateDevice (v17+, IDirect3D9 table slot D3D9_CREATEDEVICE) ────────────
// Body-hook (5-byte JMP + trampoline via HookHelpers.h); NEVER a vtable-entry
// write — DXVK's d3d9 device vtable is read-only and patching it faults.
// Callbacks mutate pPP in place (Windowed / RefreshRate / size); core always
// runs the real CreateDevice afterwards (no skip semantics — the game must
// get a device or it cannot start).
typedef HRESULT (__stdcall *CreateDevice_t)(
    IDirect3D9*, UINT, D3DDEVTYPE, HWND, DWORD,
    D3DPRESENT_PARAMETERS*, IDirect3DDevice9**);
static KBSE_CreateDevice_Callback g_createDeviceCallbacks[MAX_CALLBACKS];
static int g_createDeviceCallbackCount = 0;
static Hook g_hookCreateDevice;
static CreateDevice_t g_realCreateDevice = NULL;

static HRESULT __stdcall HookedCreateDevice(
    IDirect3D9* self, UINT Adapter, D3DDEVTYPE DeviceType, HWND hFocusWindow,
    DWORD BehaviorFlags, D3DPRESENT_PARAMETERS* pPP, IDirect3DDevice9** ppDevice)
{
    if (pPP) {
        for (int i = 0; i < g_createDeviceCallbackCount; i++)
            g_createDeviceCallbacks[i](self, pPP);
    }

    CreateDevice_t orig = (CreateDevice_t)g_hookCreateDevice.trampoline;
    return orig(self, Adapter, DeviceType, hFocusWindow,
                BehaviorFlags, pPP, ppDevice);
}

// ── Reset (v17+, IDirect3DDevice9 table slot D3D9_RESET) ────────────────────
// Same body-hook pattern. The game calls Reset itself when the display mode
// changes or after TestCooperativeLevel recovers from LOST; the plugin only
// rewrites pp fields and returns — lost-device retry loops stay 100% game
// logic, so no new failure mode is introduced.
typedef HRESULT (__stdcall *DeviceReset_t)(
    IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
static KBSE_DeviceReset_Callback g_deviceResetCallbacks[MAX_CALLBACKS];
static int g_deviceResetCallbackCount = 0;
static Hook g_hookDeviceReset;
static DeviceReset_t g_realDeviceReset = NULL;

static HRESULT __stdcall HookedReset(
    IDirect3DDevice9* device, D3DPRESENT_PARAMETERS* pPP)
{
    if (pPP) {
        for (int i = 0; i < g_deviceResetCallbackCount; i++)
            g_deviceResetCallbacks[i](device, pPP);
    }

    DeviceReset_t orig = (DeviceReset_t)g_hookDeviceReset.trampoline;
    return orig(device, pPP);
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
    // IDirect3D9 lives on its own table — the temp-device vtable only yields
    // device slots, so resolve CreateDevice from the temp IDirect3D9 object.
    BYTE** vt9 = *(BYTE***)tempD3D9;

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
        { (void**)&g_hookDeviceReset, D3D9_RESET,                HookedReset,                 "Reset" },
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

    // CreateDevice is NOT on the device vtable — hook its body via the
    // IDirect3D9 table address (function-body JMP, never a vtable write).
    {
        void* funcAddr = (void*)vt9[D3D9_CREATEDEVICE];
        KBLog("KBSE Core: D3D9 CreateDevice at %p", funcAddr);
        if (!g_hookCreateDevice.Install((DWORD)(ULONG_PTR)funcAddr, HookedCreateDevice)) {
            KBLog("KBSE Core: FAILED to hook D3D9 CreateDevice");
        } else {
            KBLog("KBSE Core: D3D9 CreateDevice hook installed");
        }
    }

    // Step 6: Release temp resources (hooks remain)
    tempDevice->Release();
    tempD3D9->Release();
    DestroyWindow(hTempWnd);

    // Capture real DIP trampoline for plugins that need to call it directly
    g_realDIP = (DrawIndexedPrimitive_t)g_hookDIP.trampoline;
    // Capture v17 trampolines (read at call time via the Hook structs above;
    // cached here for the Real* accessor wrappers).
    g_realCreateDevice = (CreateDevice_t)g_hookCreateDevice.trampoline;
    g_realDeviceReset = (DeviceReset_t)g_hookDeviceReset.trampoline;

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

// ── v17 Real accessors: trampolines that bypass all callbacks ───────────────
static HRESULT __stdcall CoreRealCreateDevice(
    IDirect3D9* d3d9, UINT Adapter, D3DDEVTYPE DeviceType, HWND hFocusWindow,
    DWORD BehaviorFlags, D3DPRESENT_PARAMETERS* pPresentationParameters,
    IDirect3DDevice9** ppReturnedDeviceInterface)
{
    if (!g_realCreateDevice) return E_FAIL;
    return g_realCreateDevice(d3d9, Adapter, DeviceType, hFocusWindow,
                              BehaviorFlags, pPresentationParameters,
                              ppReturnedDeviceInterface);
}

static HRESULT __stdcall CoreRealReset(
    IDirect3DDevice9* device, D3DPRESENT_PARAMETERS* pPresentationParameters)
{
    if (!g_realDeviceReset) return E_FAIL;
    return g_realDeviceReset(device, pPresentationParameters);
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
static bool RegisterCreateDeviceCallback(KBSE_CreateDevice_Callback callback) {
    if (!callback) return false;
    if (g_createDeviceCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_createDeviceCallbacks[g_createDeviceCallbackCount++] = callback;
    KBLog("KBSE Core: CreateDevice callback registered (total=%d)", g_createDeviceCallbackCount);
    return true;
}
static bool RegisterDeviceResetCallback(KBSE_DeviceReset_Callback callback) {
    if (!callback) return false;
    if (g_deviceResetCallbackCount >= MAX_CALLBACKS) return false;
    if (!InstallD3D9Hooks()) return false;
    g_deviceResetCallbacks[g_deviceResetCallbackCount++] = callback;
    KBLog("KBSE Core: DeviceReset callback registered (total=%d)", g_deviceResetCallbackCount);
    return true;
}

// ── UI control event hook (v18) ────────────────────────────────────────────
// The game dispatches EVERY control event (hover 1/2/3, click 0xC/0xD, press
// 0xE, release 0xF) through `frame->vtable[+0x58](frame, code, name)` — the
// frame's per-class handle_event. The frame vtable is discovered lazily from
// the hover dispatcher hover_dispatcher (image address 0x668B40, `char __stdcall(DWORD* frame)`,
// retn 4) which runs for the active form: the first time a frame is seen its
// vtable +0x58 slot is replaced with UiHandleEventWrapper (the original saved in
// a fixed table). The wrapper dispatches registered callbacks and tail-jumps to
// the saved original, so game behaviour is byte-identical. This catches clicks
// on BOTH original and injected controls (dispatch is name-based) without
// hooking the click dispatcher itself.
//
// Evidence: kb.exe.asm hover_dispatcher hover_dispatch_label ->
//   `mov edx,[ebx]; mov edx,[edx+58h]; lea eax,[edi+51h]; push eax; push 1;
//    mov ecx,ebx; call edx`                               (hover)
// and click_dispatcher -> `push name; push 0Ch; call [frameVtable+58h]` (click).
#define UIVT_SLOT_HANDLE_EVENT 0x58
#define MAX_PATCHED_VTABLES    64
#define MAX_UI_EVENT_CALLBACKS 16

static KBSE_UiControlEvent_Callback g_uiEventCallbacks[MAX_UI_EVENT_CALLBACKS];
static int   g_uiEventCallbackCount = 0;
static DWORD g_patchedVtbl[MAX_PATCHED_VTABLES];
static DWORD g_patchedOrig[MAX_PATCHED_VTABLES];
static int   g_patchedVtblCount = 0;
static bool  g_uiHookInstalled = false;
static Hook  g_hookUiHover;
typedef char (__stdcall *UiHoverDispatch_t)(DWORD frame);
static UiHoverDispatch_t g_uiHoverTramp = NULL;

// Forward declaration (defined below; referenced from the naked wrapper).
static DWORD __cdecl OnUiControlEvent(int eventCode, const char* controlName, DWORD frame);

// One callback per __try so a faulting plugin cannot starve the others.
// v18 (unreleased): the frame the event was dispatched in is passed FIRST, so a
// plugin can synthesize another event in the SAME form (frame->handle_event).
static void __cdecl DispatchUiEventTo(KBSE_UiControlEvent_Callback cb, void* frame, int eventCode, const char* controlName) {
    __try {
        cb(frame, eventCode, controlName);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: UI event callback 0x%p faulted (code=0x%X)", cb, eventCode);
    }
}

// __cdecl(eventCode, controlName, frame) -> saved original handler.
// Called from UiHandleEventWrapper; the wrapper stashes the return value into
// the saved-EAX slot and tail-jumps to it.
static DWORD __cdecl OnUiControlEvent(int eventCode, const char* controlName, DWORD frame) {
    DWORD orig = 0;
    __try {
        if (frame) {
            DWORD vt = *(DWORD*)frame;
            for (int i = 0; i < g_patchedVtblCount; i++) {
                if (g_patchedVtbl[i] == vt) { orig = g_patchedOrig[i]; break; }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { orig = 0; }

    if ((eventCode == 0xC || eventCode == 0xD) && controlName) {
        for (int i = 0; i < g_uiEventCallbackCount; i++) {
            KBSE_UiControlEvent_Callback cb = g_uiEventCallbacks[i];
            if (cb) DispatchUiEventTo(cb, (void*)frame, eventCode, controlName);
        }
    }
    return orig;
}

// Installed into frame vtable +0x58. Entry: ECX=frame, [esp+4]=eventCode,
// [esp+8]=controlName; callee cleans 8 bytes (__thiscall, retn 8).
// pushad frame map (ESP=S after pushad): [S+24]=ECX(frame), [S+28]=EAX,
// [S+32]=ret, [S+36]=eventCode, [S+40]=controlName. After each push the
// original args shift by 4, so both remaining args read at [esp+44].
static void __declspec(naked) UiHandleEventWrapper() {
    __asm {
        pushad
        // cdecl OnUiControlEvent(eventCode, controlName, frame): push reverse.
        push dword ptr [esp+24]     // frame (saved ECX)
        push dword ptr [esp+44]     // controlName (after 1 push)
        push dword ptr [esp+44]     // eventCode   (after 2 pushes)
        call OnUiControlEvent
        add  esp, 12
        test eax, eax
        jz   ui_wrapper_no_orig
        mov  dword ptr [esp+28], eax    // stash orig into saved-EAX slot
        popad                            // EAX = orig
        jmp  eax                         // enter original, args untouched
    ui_wrapper_no_orig:
        popad
        xor  eax, eax
        ret  8                           // not found: return 0, callee-clean
    }
}

// Lazily replace a frame vtable's handle_event slot with our wrapper.
// Called from the hover dispatcher (runs for the active form).
static void __stdcall MaybePatchFrame(DWORD frame) {
    DWORD vt = 0;
    __try {
        if (!frame) return;
        vt = *(DWORD*)frame;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    if (!vt) return;

    for (int i = 0; i < g_patchedVtblCount; i++)
        if (g_patchedVtbl[i] == vt) return;         // already patched
    if (g_patchedVtblCount >= MAX_PATCHED_VTABLES) return;

    DWORD orig = 0;
    __try { orig = ((DWORD*)vt)[UIVT_SLOT_HANDLE_EVENT / 4]; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    if (!orig || orig == (DWORD)&UiHandleEventWrapper) return;

    DWORD slotAddr = vt + UIVT_SLOT_HANDLE_EVENT;
    DWORD pageBase = slotAddr & ~0xFFFu;
    __try {
        DWORD oldProtect = 0;
        if (!VirtualProtect((LPVOID)pageBase, 0x1000, PAGE_EXECUTE_READWRITE, &oldProtect)) {
            KBLog("KBSE Core: UI event vtable protect failed (vtable=0x%X)", vt);
            return;
        }
        ((DWORD*)vt)[UIVT_SLOT_HANDLE_EVENT / 4] = (DWORD)&UiHandleEventWrapper;
        VirtualProtect((LPVOID)pageBase, 0x1000, oldProtect, &oldProtect);
        FlushInstructionCache(GetCurrentProcess(), (LPCVOID)slotAddr, 4);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: UI event vtable patch faulted (vtable=0x%X)", vt);
        return;
    }

    g_patchedVtbl[g_patchedVtblCount] = vt;
    g_patchedOrig[g_patchedVtblCount] = orig;
    g_patchedVtblCount++;
    KBLog("KBSE Core: UI event vtable patched (vtable=0x%X orig=0x%X total=%d)",
          vt, orig, g_patchedVtblCount);
}

// hover_dispatcher (image address 0x668B40) __stdcall(DWORD* frame), retn 4. Plain C hook —
// Hook::Install patches the entry and hands us the trampoline.
static char __stdcall HookedUiHoverDispatch(DWORD frame) {
    MaybePatchFrame(frame);
    if (!g_uiHoverTramp) return 0;   // trampoline not published (should not happen)
    return g_uiHoverTramp(frame);
}

static bool InstallUiControlEventHook() {
    if (g_uiHookInstalled) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) {
        KBLog("KBSE Core: UI event hook skipped (kb.exe not loaded)");
        return false;
    }
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x668B40;   // image address 0x668B40
    // Prologue: push ebp; mov ebp,esp; and esp,0FFFFFFF8h; sub esp,44h
    static const BYTE kPrologue[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8};
    __try {
        if (memcmp((const void*)addr, kPrologue, sizeof(kPrologue)) != 0) {
            KBLog("KBSE Core: UI event hook prologue mismatch at 0x%X, not installed", addr);
            return false;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("KBSE Core: UI event hook address 0x%X unreadable, not installed", addr);
        return false;
    }
    // rule 9: publish the trampoline global BEFORE the E9 lands. SEH-guarded
    // so a fault while patching code pages cannot take down the game.
    bool installed = false;
    __try {
        installed = g_hookUiHover.Install(addr, HookedUiHoverDispatch, (DWORD*)&g_uiHoverTramp);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        installed = false;
    }
    if (!installed) {
        KBLog("KBSE Core: UI event hover-dispatch hook INSTALL FAILED");
        return false;
    }
    g_uiHookInstalled = true;
    KBLog("KBSE Core: UiEvent: hover-dispatch hook installed @0x%X tramp=0x%X",
          addr, (DWORD)g_uiHoverTramp);
    return true;
}

static bool RegisterUiControlEventCallback(KBSE_UiControlEvent_Callback callback) {
    if (!callback) return false;
    if (g_uiEventCallbackCount >= MAX_UI_EVENT_CALLBACKS) return false;
    if (!InstallUiControlEventHook()) return false;
    g_uiEventCallbacks[g_uiEventCallbackCount++] = callback;
    KBLog("KBSE Core: UiControlEvent callback registered (total=%d)", g_uiEventCallbackCount);
    return true;
}

// ── PeekMessageW hook (v4+) ────────────────────────────────────────────────
// Forward declaration (defined in the lua_file_loader section)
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

// The game's Lua registration wrapper (lua_register_wrapper) has fired → ALL Lua
// registration is driven from that hook (safe timing: at the game's own
// registration point during Lua API init). PeekMessageW is only a ONE-SHOT
// startup fallback for the main-menu's first VM, because writing the VM from
// PeekMessageW during save/load / new game (VM teardown/recreation) is what
// caused the random new-game crashes
// (see .trellis/tasks/07-31-fix-core-lua-reg-timing).
// Wrapper-only disarm: the handler-dispatch hook (named_handler_dispatch) that used to
// co-disarm this fallback moved to kbse_crashlog (2026-09-11). That removed the
// `g_handlerDispatchFired` half of the guard, which was the only thing that kept
// this path from re-arming on every VM reset — kb.exe recreates its Lua VM IN
// PLACE on new game / save-load (lua_reg_flush_newgame + lua_api_init_function, see FlushPendingRegs),
// and g_wrapperFired is false again in that window until the reg wrapper fires
// (measured 6.7 s late on 2026-10-06 22:17:03 -> 22:17:09). The blind VM write
// from the message pump during that window is the documented cause of the random
// new-game/save-load crashes (crash reports carry
// `LuaReg source: peekmsg_deferred (1)`; EIP in the table-hash walk
// anim_call_thunk with a garbage return address). The WotN/DarkSide "field-proven"
// claim does not transfer: those cores do not rebuild the VM in place.
// Fix (2026-10-06): make the fallback genuinely ONE-SHOT per process, which is
// what the comment above has always promised. Restores the safety property of
// the deleted guard without re-adding the handler-dispatch interface dependency.
static bool g_wrapperFired = false;
// Set the first time the message-pump fallback runs a registration. After this,
// the fallback never writes a VM again for the life of the process: every later
// VM generation is registered from the reg wrapper (REGSRC_WRAPPER) instead.
static bool g_fallbackUsed = false;

static void CoreDeferredInjectCallback(LPMSG msg, BOOL result) {
    (void)msg; (void)result;
    // PeekMessageW is a ONE-SHOT startup fallback: once it has been used, stop
    // writing the VM from the message pump for good. g_wrapperFired covers the
    // case where the safe trigger fires before the fallback ever got a chance.
    if (g_wrapperFired || g_fallbackUsed) return;
    if (g_luaInjected) return;
    g_fallbackUsed = true;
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

// ── mesh_load_hook hook (game mesh loading) ──────────────────────────────────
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
        KBLog("KBSE Core: mesh_load_hook hook FAILED — no exe module");
        return false;
    }

    // module offset 0x828BB0 at base 0x400000
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x828BB0;
    KBLog("KBSE Core: mesh_load_hook at 0x%X (base=0x%X)", addr, base);

    if (!g_hook828BB0.Install(addr, HookedSub828BB0)) {
        KBLog("KBSE Core: mesh_load_hook hook INSTALL FAILED");
        return false;
    }

    g_real828BB0 = (Sub828BB0_t)g_hook828BB0.trampoline;
    g_meshHookInstalled = true;
    KBLog("KBSE Core: mesh_load_hook hook installed");
    return true;
}

static bool RegisterSub828BB0Callback(KBSE_Sub828BB0_Callback callback) {
    if (!callback) return false;
    if (g_meshLoadCallbackCount >= MAX_CALLBACKS) return false;
    if (!Install828BB0Hook()) return false;
    g_meshLoadCallbacks[g_meshLoadCallbackCount++] = callback;
    KBLog("KBSE Core: mesh_load_hook callback registered (total=%d)", g_meshLoadCallbackCount);
    return true;
}

// ── mesh_render_hook hook (game mesh render) ──────────────────────────────────
// mesh_render_hook at module offset 0x407C90 (disassembly image address 0x807C90 at image base 0x400000).
// Signature: unsigned int __fastcall mesh_render_hook(void* a1, void* a2)
// a1 = render context, a2 = mesh pointer (__m128* in disassembly).
// Resolves mesh pointer to model name via mesh_name_hash_table hash table.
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
    // a1 = render context (scene node, same as render_context_owner's "this").
    // a2 = RenderEntry* (6× __m128 = 96 bytes), NOT Mesh_c*.
    // Resolution: a1 → *(a1+204) → ctx → *(ctx+536) → meshArray → meshArray[meshIndex] → meshPtr → hash table
    const char* resolvedName = NULL;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");

    if (kbExe && a1 && a2) {
        // Step 1: get scene context struct at a1+204 (same layout as render_context_owner's *(this+204))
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
                    // Step 5: look up meshPtr in mesh_name_hash_table hash table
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
        KBLog("KBSE Core: mesh_render_hook hook FAILED — no exe module");
        return false;
    }

    // image address 0x807C90 at image base 0x400000 → module offset 0x407C90
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x807C90;
    KBLog("KBSE Core: mesh_render_hook at 0x%X (base=0x%X)", addr, base);

    if (!g_hook807C90.Install(addr, HookedSub807C90)) {
        KBLog("KBSE Core: mesh_render_hook hook INSTALL FAILED");
        return false;
    }

    g_real807C90 = (Sub807C90_t)g_hook807C90.trampoline;
    g_807C90HookInstalled = true;
    KBLog("KBSE Core: mesh_render_hook hook installed");
    return true;
}

static bool RegisterSub807C90Callback(KBSE_Sub807C90_Callback callback) {
    if (!callback) return false;
    if (g_renderCallbackCount >= MAX_CALLBACKS) return false;
    if (!Install807C90Hook()) return false;
    g_renderCallbacks[g_renderCallbackCount++] = callback;
    KBLog("KBSE Core: mesh_render_hook callback registered (total=%d)", g_renderCallbackCount);
    return true;
}

// ── lua_file_loader hook (Lua loader) ──────────────────────────────────────────
// Global lua_State* pointer in kb.exe at module offset 0xFBC5DC.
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
    // NOTE: The first arg from ECX at lua_file_loader entry is NOT a valid lua_State*.
    // lua_file_loader is a chunk loader, not a Lua API function. Do NOT use it as L.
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
        KBLog("KBSE Core: lua_file_loader hook FAILED — no exe module");
        return false;
    }

    // disassembly image address 0x5CE270 at image base 0x400000 → module offset = 0x1CE270
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x5CE270;
    KBLog("KBSE Core: lua_file_loader at 0x%X (base=0x%X)", addr, base);

    if (!g_hookLuaLoader.Install(addr, HookedLuaLoader_Sub5CE270, &g_luaLoaderTrampoline)) {
        KBLog("KBSE Core: lua_file_loader hook INSTALL FAILED");
        return false;
    }

    g_luaLoaderTrampoline = (DWORD)g_hookLuaLoader.trampoline;
    g_luaLoaderHookInstalled = true;
    KBLog("KBSE Core: lua_file_loader hook installed");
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
// loader (animation_loader, __fastcall ECX=filename EDX=param) loads a .bsa by name
// with NO unit context. The play-anim-by-name entry (play_anim_by_name, __thiscall
// ECX=atom body, stack=[actionName, flag, param]) DOES know the unit (atom)
// and the action being played. So we hook BOTH:
//   - play_anim_by_name entry: record the atom (g_curAnimBody) + action name into a
//     global context (single-threaded game logic, safe).
//   - animation_loader entry: if we're inside a unit action playback AND a callback
//     wants to override the filename for (body, action), replace ECX (name).
//   - play_anim_by_name exit (after trampoline): clear the context.
// This scopes the interception to unit animation playback only — other
// animation loads (effects, UI) pass through untouched.
static KBSE_AnimLoad_Callback g_animLoadCallbacks[MAX_CALLBACKS];
static int g_animLoadCallbackCount = 0;
static Hook g_hookPlayAnim;   // play_anim_by_name
static Hook g_hookAnimLoad;   // animation_loader
static DWORD g_playAnimTrampoline = 0;
static DWORD g_animLoadTrampoline = 0;
static bool g_playAnimHookInstalled = false;
static bool g_animLoadHookInstalled = false;

// Current unit-action context (set inside play_anim_by_name, read in animation_loader).
static volatile DWORD g_curAnimBody = 0;      // atom body (actor+0x10)
static volatile DWORD g_curAnimActionPtr = 0; // action name string ptr

// Saved-return LIFO for the play-anim exit stub. play_anim_by_name returns via
// `mov esp,ebp; pop ebp; retn 0Ch` on ALL exits (verified in disassembly), so we can
// patch its return slot to land in PlayAnimExitStub, which clears the unit-
// action context before resuming the caller. A LIFO (instead of a single
// global) keeps the restore correct if play-anim is ever re-entered.
#define MAX_PLAY_ANIM_DEPTH 32
static DWORD g_playAnimRetStack[MAX_PLAY_ANIM_DEPTH];
static volatile DWORD g_playAnimRetDepth = 0;

// Called at animation_loader entry. Returns the override filename pointer or the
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

// animation_loader: __fastcall(ECX=filename, EDX=param) → EAX. Hook preserves all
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

// Called via the patched return slot of play_anim_by_name (after its final
// `retn 0Ch`). The stack at this point equals the original caller's stack
// (the 3 args were consumed by retn 0Ch). Pops the saved return address from
// the LIFO, clears the unit-action context, and resumes the caller. Preserves
// AL (play_anim_by_name returns char in AL) and all callee-saved registers; only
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

// play_anim_by_name: __thiscall(ECX=atom body, stack=[actionName, flag, param]) → char.
// At entry: [esp]=ret, [esp+4]=actionName, [esp+8]=flag, [esp+0Ch]=param.
// (Same layout for the 3 tail-call thunks tail_call_thunk_a/tail_call_thunk_b/tail_call_thunk_c.)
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
    // disassembly image address 0x5A0030 at base 0x400000 → module offset 0x1A0030
    DWORD addr = base - 0x400000 + 0x5A0030;
    if (!g_hookPlayAnim.Install(addr, HookedPlayAnim_Sub5A0030, &g_playAnimTrampoline)) {
        KBLog("KBSE Core: play_anim_by_name hook INSTALL FAILED");
        return false;
    }
    g_playAnimTrampoline = (DWORD)g_hookPlayAnim.trampoline;
    g_playAnimHookInstalled = true;
    KBLog("KBSE Core: play_anim_by_name hook installed (play-anim context)");
    return true;
}

static bool InstallAnimLoadHook() {
    if (g_animLoadHookInstalled) return true;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) return false;
    DWORD base = (DWORD)kbExe;
    // disassembly image address 0x69C8A0 at base 0x400000 → module offset 0x29C8A0
    DWORD addr = base - 0x400000 + 0x69C8A0;
    if (!g_hookAnimLoad.Install(addr, HookedAnimLoad_Sub69C8A0, &g_animLoadTrampoline)) {
        KBLog("KBSE Core: animation_loader hook INSTALL FAILED");
        return false;
    }
    g_animLoadTrampoline = (DWORD)g_hookAnimLoad.trampoline;
    g_animLoadHookInstalled = true;
    KBLog("KBSE Core: animation_loader hook installed (anim load intercept)");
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

// ── game_abort_routine hook (game unified abort) ────────────────────────────────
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

    // Game-only hook (kb.exe-specific module offset). Under editor.exe (KBEE) this does
    // not exist — skip cleanly instead of attempting and failing.
    if (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE) {
        return false;
    }

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: game_abort_routine hook FAILED — no exe module");
        return false;
    }

    // disassembly image address 0x69d1f0 at image base 0x400000 (module offset 0x29d1f0). Use the image address, not
    // the module offset, in the base formula or the address underflows below the module.
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x69d1f0;
    KBLog("KBSE Core: game abort (game_abort_routine) at 0x%X (base=0x%X)", addr, base);

    if (!g_hookAbort.Install(addr, HookedGameAbort, &g_abortTrampoline)) {
        KBLog("KBSE Core: game_abort_routine hook INSTALL FAILED");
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

// ── game_log_dispatch hook (game log dispatch) ────────────────────────────────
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

    // Game-only hook (kb.exe-specific module offset). Under editor.exe (KBEE) this does
    // not exist — skip cleanly instead of attempting and failing.
    if (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE) {
        return false;
    }

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: game_log_dispatch hook FAILED — no exe module");
        return false;
    }

    // disassembly image address 0x69d3f0 at image base 0x400000 (module offset 0x29d3f0).
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x69d3f0;
    KBLog("KBSE Core: game log (game_log_dispatch) at 0x%X (base=0x%X)", addr, base);

    if (!g_hookGameLog.Install(addr, HookedGameLog, &g_gameLogTrampoline)) {
        KBLog("KBSE Core: game_log_dispatch hook INSTALL FAILED");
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
// Hooks lua_api_init_function (module offset 0x1CE6F0), the Lua API initialization function.
// After all game registrations complete, adds our function to GAME. module.
#define GAME_LUA_INIT_RVA 0x1CE703  // xor ebx,ebx; push ebx; push eax; push ecx (5 abs bytes)
#define REGISTER_FUNC_RVA      0x41D950  // lua_register_func_core (core __fastcall)
#define REGISTER_WRAPPER_RVA   0x2999A0  // lua_register_wrapper (wrapper __thiscall)
#define GAME_BASE_STRUCT_RVA  0x017A3F24 // decompiler: world_root_slot, module offset = image address - 0x400000

// Lua VM helper function RVAs (__fastcall: ecx=vm_state, edx=param)
#define PUSH_STR_RVA   0x2BD0E0  // lua_push_string: push string at EDX onto VM stack
#define LOOKUP_RVA     0x2BD260  // lua_global_lookup: replace key at stack top with _G[key] (-10001)
#define TYPE_RVA       0x2BCBF0  // lua_type_of_value: return type tag of value at index EDX (-1=top)
#define POP_RVA        0x2BCA90  // lua_settop: lua_settop. EDX<0 is relative:
                                 //   top += EDX*8 + 8 → pop k passes EDX = -(k+1)
                                 //   (so EDX=-2 pops 1 element; EDX=-1 is a no-op)
#define CALL_FN_RVA    0x299DE0  // lua_call_function: ECX=&vm, stack=[nresults, argCount],
                                 //   retn 8 (callee cleans). argCount pushed LAST.

// Lua VM low-level helpers (ecx=vm_state directly, no internal-state dependency)
#define GET_ARG_COUNT_LL_RVA  0x2BCA80  // lua_get_arg_count_ll: (ecx=vm_state) → eax = arg count
#define READ_STR_ARG_LL_RVA   0x2BCE90  // lua_read_string_arg: (ecx=vm_state, edx=index) → eax = char*
#define READ_NUM_ARG_LL_RVA   0x2BCE10  // lua_read_number_arg: (ecx=vm_state, edx=index) → eax = float

// Crash diagnostics — last validated mainGameObj (from ResolveVMState) and the
// lua_register_wrapper fire count. Used to distinguish "registered during object rebuild"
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

// lua_register_wrapper (module offset 0x2999A0) hook: the game's Lua function-registration
// wrapper. It is called ONLY from lua_api_init_function (Lua API init) on every VM
// rebuild (new game / save-load), never during gameplay / object construction
// — so flushing our registrations from it is safe BY CONSTRUCTION, unlike the
// PeekMessageW path which fired during VM teardown/recreation.
static Hook g_hookRegWrapper;
static DWORD g_regWrapperRegFn = 0; // base + REGISTER_FUNC_RVA; set on install
// vm_state captured from the game's own registration wrapper (lua_register_wrapper) on each
// fire. This is the EXACT VM the game registers into at that moment — more reliable
// than ResolveVMState's global chain, which can be transiently invalid (stale
// mainGameObj) during game-object swap at lua_api_init_function time.
static DWORD g_wrapperVmState = 0;

// Unified registration entry for the reg-wrapper hook (and the PeekMessageW
// one-shot fallback). No-op once the current VM generation is already injected;
// HookedLuaInit resets g_luaInjected per generation so each game_start
// re-registers once. regSource records WHICH hook drove the flush for the
// crash report. It is written only when an actual registration is attempted —
// a no-op trigger (g_luaInjected already set) must not mislabel the last real
// VM writer. REGSRC_HANDLER is kept in the enum (harmless, never set anymore —
// the handler-dispatch hook moved to kbse_crashlog 2026-09-11).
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

// Resolve VM state pointer from kb.exe's game-settings global slot
// (GAME_BASE_STRUCT_RVA 0x17A3F24 = decompiler world_root_slot, a image address not an module offset), then
// walk mainGameObj+0x14 -> vm_state at +0x18.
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
        // Correct path: baseStruct → mainGameObj → vmState (at offsets identified by disassembly analysis)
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

// ── CallLuaGlobal (v18) ────────────────────────────────────────────────────
// Invoke a Lua global function by name with no args / no results. Core owns all
// VM interaction so a plugin (e.g. buttonframework) can run a Lua global
// immediately from the UI control-event callback without touching lua_State*.
//
// Uses the safe LOOKUP + CALL_FN sequence — deliberately NOT ENTER_FUNC /
// CALL_HANDLER / EXIT_FUNC (those manipulate the VM frame chain and corrupt
// save/load when called from outside a Lua C function). Helper RVAs:
//   PUSH_STR  0x2BD0E0  __fastcall(ecx=vm, edx=str)        push string
//   LOOKUP    0x2BD260  __fastcall(ecx=vm, edx=-10001)     TOS key -> _G[key]
//   TYPE      0x2BCBF0  __fastcall(ecx=vm, edx=-1) -> tag  TOS type (6=function)
//   CALL_FN   0x299DE0  ECX=&vm, stack=[nresults, argCount], retn 8
//   SETTOP    0x2BCA90  __fastcall(ecx=vm, edx=n)          lua_settop
//
// Stack effect (relative to entry): +1 (name) → LOOKUP keeps 1 → a function is
// consumed by CALL_FN(0,0) (balanced); a non-function is dropped with settop.
//
// SEH: on any fault the VM stack top is restored from the pre-call snapshot and
// 0 is returned. Intended caller = the UI control-event callback (interactive
// main thread, normal game execution). Do NOT call from a PeekMessageW /
// save-load context — see lua-vm-calling-convention.md.
//
// NOTE (2026-09-20): a Lua error raised INSIDE the called function longjmps out
// of CALL_FN past this frame — our __except is NOT entered, so the post-call
// code (and its stack-top restore) may never run. That is engine behaviour; this
// function cannot intercept it. Only pre-call faults (PUSH_STR/LOOKUP/TYPE) are
// catchable by the SEH block below.
static int CallLuaGlobalImpl(const char* name) {
    if (!name || !name[0]) return 0;

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) return 0;
    if (!ResolveVMState()) return 0;
    DWORD vm = g_resolvedVMState;
    if (!vm) return 0;

    DWORD base    = (DWORD)kbExe;
    DWORD pushStr = base + PUSH_STR_RVA;
    DWORD lookup  = base + LOOKUP_RVA;
    DWORD typeFn  = base + TYPE_RVA;
    DWORD callFn  = base + CALL_FN_RVA;
    DWORD settop  = base + POP_RVA;

    volatile DWORD savedTop = 0;
    volatile int   result   = 0;

    __try {
        savedTop = *(DWORD*)(vm + 8);   // VM value-stack top

        // 1. Push the global's name onto the VM stack.
        __asm {
            mov edx, name
            mov ecx, vm
            call dword ptr [pushStr]
        }
        // 2. LOOKUP(edx=-10001) replaces TOS with _G[name].
        //    index -10001 = globals table (lua_globals_lookup: edx == -10001 -> vm+0x40 = _G;
        //    all 18 game LOOKUP sites + CALL_HANDLER use it; 0 (top-of-stack-as-key)
        //    resolves the slot ABOVE TOS -> nil -> CALL_FN on nil (2026-09-20)).
        __asm {
            mov edx, 0FFFFD8EFh
            mov ecx, vm
            call dword ptr [lookup]
        }

        // 3. TOS must be a function (type tag 6).
        //    -1 = TOS type (game's CALL_HANDLER uses -1, not 0: edx<=0 indexes via
        //    lua_globals_lookup, so -1 -> TOS. edx=0 -> the empty slot above TOS).
        DWORD tag = 0;
        __asm {
            or edx, 0FFFFFFFFh
            mov ecx, vm
            call dword ptr [typeFn]
            mov tag, eax
        }

        if (tag == 6) {
            // 4. CALL_FN(&vm, nresults=0, argCount=0) — retn 8 cleans the args.
            //    The function slot is consumed, no result pushed → stack balanced.
            DWORD vmAddr = vm;
            __asm {
                push 0                      // nresults  (pushed first)
                push 0                      // argCount  (pushed second)
                lea ecx, vmAddr
                call dword ptr [callFn]
            }
            result = 1;
        } else {
            // 5. Not a function (nil): drop the looked-up value.
            __asm {
                mov edx, -2                 // -(1+1) → pop 1 element
                mov ecx, vm
                call dword ptr [settop]
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Restore the VM stack top so a fault mid-sequence leaves no residue.
        __try {
            if (vm && savedTop) *(DWORD*)(vm + 8) = savedTop;
        } __except (EXCEPTION_EXECUTE_HANDLER) { /* best effort */ }
        result = 0;
    }
    return result;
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

// Custom-VM opcode operand-mode table (kb.exe vm_opcode_operand_mode_table, 36 opcodes; used by
// the game's own getobjname backward walk, getobjname_walk_a/getobjname_walk_b). Bit meanings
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
// caller's instruction stream (the game's getobjname, getobjname_walk_b/getobjname_walk_a,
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

// ── Full Lua stack dump (crash-time, Q1) ────────────────────────────────────
// Walks the custom VM's whole CallInfo chain (baseCi → ci) at crash time and
// prints every Lua frame as "name [file:line]". Unlike the "Last Lua calls"
// ring (only core-registered thunks), this reads the LIVE VM stack — battle
// scripts that call game functions directly are visible here. Newest frame
// first (ci down to baseCi), C frames skipped (no source info). Crash-safe:
// fixed buffers, no heap, no locks; every game read SEH-guarded. Returns bytes
// written (0 if no Lua frames / unusable VM).
static int LuaStackDump(DWORD vm, char* out, int outSize) {
    if (!out || outSize < 64) return 0;
    out[0] = 0;
    DWORD ci = 0, baseCi = 0;
    __try {
        ci = *(DWORD*)(vm + 0x14);       // current CallInfo
        baseCi = *(DWORD*)(vm + 0x28);   // first CallInfo
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
    if (!ci || !baseCi || ci < baseCi + 0x18) return 0;

    int pos = 0;
    int shown = 0;
    for (DWORD f = ci; f >= baseCi + 0x18 && shown < 32 && pos < outSize - 160; f -= 0x18) {
        char line[140];
        line[0] = 0;
        __try {
            DWORD flags = *(DWORD*)(f + 0x08);
            if (flags & 1) continue;                 // C frame — skip
            DWORD cfb = *(DWORD*)(f + 0x00);
            if (!cfb || !IsUsablePtr(cfb)) continue;
            DWORD cl = *(DWORD*)(cfb - 4);
            if (!cl || !IsUsablePtr(cl)) continue;
            if (*(BYTE*)(cl + 0x06) != 0) continue;  // C closure — skip
            DWORD proto = *(DWORD*)(cl + 0x0C);
            if (!proto || !IsUsablePtr(proto)) continue;

            // Source file (reliable)
            char file[96]; file[0] = 0;
            DWORD src = *(DWORD*)(proto + 0x20);
            if (src && IsUsablePtr(src)) {
                const char* fsrc = (const char*)(src + 0x10);
                if (*fsrc == '@' || *fsrc == '=') fsrc++;
                size_t flen = strnlen(fsrc, sizeof(file) - 1);
                if (flen > 0) { memcpy(file, fsrc, flen); file[flen] = 0; }
            }

            // Current line (reliable)
            DWORD pc = 0;
            if (flags & 2) {
                DWORD ppc = *(DWORD*)(f + 0x10);
                if (ppc && IsUsablePtr(ppc)) pc = *(DWORD*)ppc;
            } else {
                pc = *(DWORD*)(f + 0x0C);
            }
            DWORD code = *(DWORD*)(proto + 0x0C);
            DWORD lineinfo = *(DWORD*)(proto + 0x14);
            int ln = 0;
            if (code && pc >= code && lineinfo) {
                int idx = ((int)(pc - code) >> 2) - 1;
                if (idx >= 0) ln = *(int*)(lineinfo + idx * 4);
            }

            // Function name (best effort)
            char name[96]; name[0] = 0;
            if (f >= baseCi + 0x18) {
                LuaCallerName(f, baseCi, name, sizeof(name));
            }

            if (name[0]) {
                if (ln > 0) snprintf(line, sizeof(line), "  [%d] %s [%s:%d]\r\n", shown, name, file, ln);
                else        snprintf(line, sizeof(line), "  [%d] %s [%s]\r\n",     shown, name, file);
            } else if (file[0]) {
                if (ln > 0) snprintf(line, sizeof(line), "  [%d] [%s:%d]\r\n", shown, file, ln);
                else        snprintf(line, sizeof(line), "  [%d] [%s]\r\n",     shown, file);
            } else {
                snprintf(line, sizeof(line), "  [%d] (Lua frame)\r\n", shown);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            continue;
        }
        if (line[0]) {
            int n = (int)strlen(line);
            if (pos + n >= outSize - 1) break;
            memcpy(out + pos, line, n);
            pos += n;
            shown++;
        }
    }
    if (shown == 0) return 0;
    out[pos] = 0;
    return pos;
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
    // (lua_reg_flush_newgame + lua_api_init_function) on new game / save-load, so each flush here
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
        REG_STATE_ADDLN("wrapperFired:         %d\r\n", g_wrapperFired ? 1 : 0);
        REG_STATE_ADDLN("disableLuaReg:        %d\r\n", g_disableLuaReg ? 1 : 0);
        REG_STATE_ADDLN("regWrapperCallCount:  %lu\r\n", g_regWrapperCallCount);
        // v8.1 canary diagnostics — independent .data-corruption proof for
        // version.dll (any byte != CANARY_FILL = out-of-bounds write).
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
        // Full Lua stack at crash time (Q1): walks the LIVE VM CallInfo chain
        // (baseCi → ci). Catches frames that never touch a core-registered thunk
        // (e.g. battle scripts calling game functions directly), which the ring
        // above cannot see. Skipped entirely when no Lua frames are resolvable.
        //
        // VM selection: prefer g_resolvedVMState (the last successfully
        // validated VM), but fall back to g_wrapperVmState — the EXACT VM the
        // game registered into at the last lua_register_wrapper fire. The resolved
        // pointer can be 0 at battle time: HookedLuaInit zeroes it on every Lua
        // init, and the handler-dispatch re-resolve (global base-chain) fails
        // during battle when the chain is transiently invalid — precisely why
        // the wrapper path exists. g_wrapperVmState is NOT reset by
        // HookedLuaInit, so it still holds the current battle VM.
        REG_STATE_ADDLN("Lua stack at crash:\r\n");
        {
            DWORD crashVM = g_resolvedVMState;
            const char* vmSrc = "resolved";
            if (!crashVM && IsUsablePtr(g_wrapperVmState)) {
                crashVM = g_wrapperVmState;
                vmSrc = "wrapper";
            }
            REG_STATE_ADDLN("  vm=0x%08lX (%s)\r\n", crashVM, vmSrc);
            char stackBuf[2048];
            int n = 0;
            __try {
                n = LuaStackDump(crashVM, stackBuf, (int)sizeof(stackBuf));
            } __except (EXCEPTION_EXECUTE_HANDLER) { n = 0; }
            if (n > 0 && pos < outSize - 64) {
                int cp = (n < outSize - pos - 64) ? n : (outSize - pos - 64);
                if (cp > 0) { memcpy(out + pos, stackBuf, cp); pos += cp; }
            } else {
                // Empty dump. Distinguish "VM idle at crash (no active CallInfo
                // — native post-callback processing)" from "walk hit a bad frame".
                // Report the raw chain pointers so a future crash proves which.
                DWORD dbgCi = 0, dbgBaseCi = 0;
                __try {
                    dbgCi = *(DWORD*)(crashVM + 0x14);
                    dbgBaseCi = *(DWORD*)(crashVM + 0x28);
                } __except (EXCEPTION_EXECUTE_HANDLER) { }
                if (dbgCi || dbgBaseCi)
                    REG_STATE_ADDLN("  (no Lua frames at crash; ci=0x%08lX baseCi=0x%08lX)\r\n", dbgCi, dbgBaseCi);
                else
                    REG_STATE_ADDLN("  (no Lua frames at crash; vm idle)\r\n");
            }
        }
        // Recent Lua handler dispatches: moved to kbse_crashlog (2026-09-11) —
        // that plugin owns the named_handler_dispatch detour, its ring, and the report
        // section; keeping an empty section here would mislead crash triage.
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

// ── Reg wrapper hook (lua_register_wrapper) — safe-by-construction Lua registration ──
// The game's own Lua function-registration wrapper: called ONLY from
// lua_api_init_function (Lua API init) during VM rebuild on new game / save-load, never
// during gameplay. Hooking it puts our registration at the game's own safe
// registration point (same call convention, same VM lifetime window) instead
// of the PeekMessageW message pump, which fired at arbitrary points during VM
// teardown/recreation and caused the random new-game crashes.
static void OnRegWrapperFire() {
    g_wrapperFired = true; // permanently disable the PeekMessageW fallback
    g_regWrapperCallCount++; // crash diagnostics: lua_register_wrapper fire count
    KBLog("KBSE Core: reg wrapper fired (lua_register_wrapper)");
    __try {
        // Prefer the wrapper's own vm_state (the exact VM the game registers into)
        // as the flush target. Bypasses ResolveVMState's global chain, which can be
        // transiently invalid during game-object swap at lua_api_init_function time — a stale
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

// lua_register_wrapper: __thiscall(ecx=this, stack=[table, entry]) → vm_state = *this.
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
        call dword ptr [g_regWrapperRegFn]   ; lua_register_func_core, retn 8 cleans its own 8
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
    KBLog("KBSE Core: reg wrapper (lua_register_wrapper) at 0x%X, hooking", addr);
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

// Handler dispatch hook (named_handler_dispatch) removed 2026-09-11 — the detour, ring,
// per-event KBLog, and the crash-report section moved to kbse_crashlog (single
// owner; core and plugin swapped ownership in the same release). Lua
// registration is driven by the reg-wrapper hook alone; PeekMessageW stays a
// one-shot startup fallback disarmed by g_wrapperFired.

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

    // Core's OWN plugin scan must bypass the v19 enumeration hooks. After the
    // first plugin registers a FindNextFileA callback, a hooked scan would feed
    // core's own plugin-directory entries into plugin callbacks. Resolve the raw
    // APIs from kernelbase directly for this scan.
    HMODULE hKbScan = GetModuleHandleA("kernelbase.dll");
    FindFirstFileA_t scanFirst = hKbScan ? (FindFirstFileA_t)GetProcAddress(hKbScan, "FindFirstFileA") : NULL;
    FindNextFileA_t  scanNext  = hKbScan ? (FindNextFileA_t)GetProcAddress(hKbScan, "FindNextFileA") : NULL;
    BOOL (WINAPI *scanClose)(HANDLE) =
        hKbScan ? (BOOL (WINAPI *)(HANDLE))GetProcAddress(hKbScan, "FindClose") : NULL;
    if (!scanFirst || !scanNext || !scanClose) {
        KBLog("KBSE Core: WARNING raw enum APIs unresolved - plugin scan aborted");
        return;
    }

    char searchPath[MAX_PATH];
    snprintf(searchPath, MAX_PATH, "%s\\*.dll", pluginDir);

    WIN32_FIND_DATAA findData;
    HANDLE hFind = scanFirst(searchPath, &findData);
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
            intfc.kbseVersion = 19;   // v19: directory-enumeration hooks (core-owned handle; FindFirst/GetFileAttributes callbacks)
            intfc.runtimeVersion = 1;
            intfc.QueryInterface = NULL;
            intfc.GetPluginHandle = NULL;
            // v16: current kbse_core version query
            intfc.GetCoreVersion = CoreGetCoreVersion;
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

            // v14+: KFS archive-open hook (kfs_archive_open) — fires with the archive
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

            // v17+: Device creation / reset hooks + real accessors
            intfc.RegisterCreateDeviceCallback = RegisterCreateDeviceCallback;
            intfc.RegisterDeviceResetCallback = RegisterDeviceResetCallback;
            intfc.RealCreateDevice = CoreRealCreateDevice;
            intfc.RealReset = CoreRealReset;

            // v18+: UI control event callback (core-owned hover-dispatch hook +
            // lazy frame-vtable handle_event patch). See the v18 section above.
            intfc.RegisterUiControlEventCallback = RegisterUiControlEventCallback;
            // v18+: safe Lua-global call by name (LOOKUP + CALL_FN; see the
            // CallLuaGlobalImpl section above).
            intfc.CallLuaGlobal = CallLuaGlobalImpl;

            // v19+: directory-enumeration hooks (core-owned; a plugin's
            // FindFirstFile callback returns synthetic entries and core owns the
            // enumeration handle). Zero callbacks = hooks never installed.
            intfc.RegisterFindFirstFileWCallback = RegisterFindFirstFileWCallback;
            intfc.RegisterFindFirstFileACallback = RegisterFindFirstFileACallback;
            intfc.RegisterGetFileAttributesWCallback = RegisterGetFileAttributesWCallback;
            intfc.RegisterGetFileAttributesACallback = RegisterGetFileAttributesACallback;
            intfc.RealFindFirstFileW = CoreRealFindFirstFileW;
            intfc.RealFindFirstFileA = CoreRealFindFirstFileA;
            intfc.RealFindNextFileW = CoreRealFindNextFileW;
            intfc.RealFindNextFileA = CoreRealFindNextFileA;
            intfc.RealFindClose = CoreRealFindClose;
            intfc.RealGetFileAttributesW = CoreRealGetFileAttributesW;
            intfc.RealGetFileAttributesA = CoreRealGetFileAttributesA;
            // v19+: GetFileSize override for served/synthetic handles whose
            // logical length differs from the backing file's on-disk size.
            intfc.RegisterGetFileSizeCallback = RegisterGetFileSizeCallback;
            intfc.RealGetFileSize = CoreRealGetFileSize;

            // mesh_load_hook mesh loading callback
            intfc.RegisterSub828BB0Callback = RegisterSub828BB0Callback;

            // mesh_render_hook render callback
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
    } while (scanNext(hFind, &findData));
    scanClose(hFind);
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
    // Install the reg wrapper hook from a background thread (NOT DllMain):
    // it writes kb.exe code pages, which is too early during DllMain and caused
    // 0xC0000142. It fires on every new game / save-load during Lua API init
    // (lua_api_init_function → lua_register_wrapper), making registration safe by construction;
    // PeekMessageW degrades to a one-shot startup fallback (disarmed by
    // g_wrapperFired). The handler-dispatch diagnostic detour (named_handler_dispatch) is
    // owned by kbse_crashlog since 2026-09-11 — that plugin installs it from
    // KBSEPlugin_Load, which runs on this same background thread.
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
