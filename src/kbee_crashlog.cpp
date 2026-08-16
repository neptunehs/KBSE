// kbee_crashlog.cpp — KBEE Crash Logger Plugin (Enhanced) — editor.exe variant
// Port of kbse_crashlog.cpp for the editor.exe host. Same THREE crash paths:
//   1. Controlled game abort (via core callback) — authoritative crash cause.
//   2. Vectored Exception Handler (VEH) for unhandled exceptions.
//   3. MessageBox popups (via core callbacks) — fallback for error dialogs.
// Reports include a callstack (StackWalk64 + manual EBP-chain fallback),
// conditional Lua/Mesh evidence (shown only when the abort message or the
// real-time game log tail actually references them), session, file ring, and
// the game's own ring buffer.
//
// All Win32/game hooks are owned by kbse_core; this plugin only registers
// callbacks through KBSEInterface (no direct Hook::Install).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <malloc.h>      // _resetstkoflw for stack-overflow crash immunity
#include <dbghelp.h>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ---------------------------------------------------------------------------
// Manual struct definitions — avoid linking against psapi.lib / dbghelp.lib
// ---------------------------------------------------------------------------
typedef struct _KBSE_MODULEINFO {
    LPVOID lpBaseOfDll;
    DWORD  SizeOfImage;
    LPVOID EntryPoint;
} KBSE_MODULEINFO;

typedef struct _KBSE_MINIDUMP_EXCEPTION_INFORMATION {
    DWORD                 ThreadId;
    PEXCEPTION_POINTERS   ExceptionPointers;
    BOOL                  ClientPointers;
} KBSE_MINIDUMP_EXCEPTION_INFORMATION;

#define KBSE_MiniDumpNormal 0x00000000

// dbghelp function pointers (loaded once at plugin load, never freed)
typedef BOOL  (WINAPI *SymInitialize_t)(HANDLE, PCSTR, BOOL);
typedef DWORD (WINAPI *SymSetOptions_t)(DWORD);
typedef BOOL  (WINAPI *StackWalk64_t)(DWORD, HANDLE, HANDLE, LPSTACKFRAME64, PVOID,
        PREAD_PROCESS_MEMORY_ROUTINE64, PFUNCTION_TABLE_ACCESS_ROUTINE64,
        PGET_MODULE_BASE_ROUTINE64, PTRANSLATE_ADDRESS_ROUTINE64);
typedef PVOID (WINAPI *SymFunctionTableAccess64_t)(HANDLE, DWORD64);
typedef DWORD64 (WINAPI *SymGetModuleBase64_t)(HANDLE, DWORD64);

// psapi function pointers (loaded once at plugin load, never freed)
typedef DWORD (WINAPI *EnumProcessModules_t)(HANDLE, HMODULE*, DWORD, LPDWORD);
typedef DWORD (WINAPI *GetModuleBaseNameA_t)(HANDLE, HMODULE, LPSTR, DWORD);
typedef BOOL  (WINAPI *GetModuleInformation_t)(HANDLE, HMODULE, LPVOID, DWORD);

// ---------------------------------------------------------------------------
// Memory offsets within kb.exe (relative to module base)
// Discovered via static analysis of the game executable. module base = 0x400000.
// ---------------------------------------------------------------------------
// Game's internal ring-buffer log. Messages include:
// "LUA FILE %s LOAD ERROR", "atom [%s]: animation not found", etc.
// EDITOR.exe offsets (research: log buffer / log count;
// editor base 0x400000, same 1024-byte/16-entry ring layout as kb.exe).
//   log buffer symbol  →  offset = 0xCAF680
#ifndef KBSE_OFFSET_LOG_BUFFER
#define KBSE_OFFSET_LOG_BUFFER     0xCAF680
#endif
//   log count symbol  →  offset = 0xCB3A80  (entry count, max 16)
#ifndef KBSE_OFFSET_LOG_COUNT
#define KBSE_OFFSET_LOG_COUNT      0xCB3A80
#endif
#define KBSE_LOG_ENTRY_SIZE        1024
#define KBSE_LOG_MAX_ENTRIES       16

// ---------------------------------------------------------------------------
// Configuration (from kbee_crashlog.ini)
// ---------------------------------------------------------------------------
//   log_level = 0  → VEH only, no file tracking (zero runtime overhead)
//   log_level = 1  → VEH + all callbacks (default)
static int g_logLevel = 1;

// full_memory_dump = 1 → minidump uses MiniDumpWithFullMemory instead of
// MiniDumpWithDataSegs. FullMemory is reliable under WOW64 but writes 2-4GB
// on the crash path (slow) — forensics only (e.g. heap analysis to locate the
// free site of the 0x80C22B scene-chain UAF). Default 0 (off).
static int g_fullMemoryDump = 0;

// ---------------------------------------------------------------------------
// File-tracking ring buffer (last N files opened via CreateFileA/W)
// ---------------------------------------------------------------------------
#define FILE_RING_SIZE  32
static char g_fileRing[FILE_RING_SIZE][260];
static int  g_fileRingPos = 0;

// kb.exe module base + image size (resolved once at startup)
static HMODULE g_kbExe = NULL;
static BYTE*   g_kbBase = NULL;
static DWORD   g_kbSize = 0;

// Current session folder (tracked from CreateFileA/W paths)
static char g_currentSession[260] = "";

// This DLL's module handle (used by config reader)
static HMODULE g_thisModule = NULL;

// ---------------------------------------------------------------------------
// Re-entrancy guard + abort dedup
// ---------------------------------------------------------------------------
static LONG g_inHandler = 0;
// Set when the game-abort callback captures a crash, so the MessageBox
// callback for the SAME "Application aborted!" popup does not write a
// second report.
static LONG g_abortCaptured = 0;

// Set when the crash is a stack overflow (0xC00000FD): the handler must
// conserve stack — heavy sections (callstack/disasm/module list) are skipped.
static int g_stackOverflowCrash = 0;

// VEH dedup/rate-limit window. A real crash is normally followed by secondary
// exceptions during exception dispatch (EIP=0, zeroed registers, NULL exception
// address); without suppression each would write a fresh .log + 25MB .dmp pair
// (~1/sec until the process is killed). NULL-address exceptions are always
// suppressed once a report exists; same-address repeats are suppressed within
// the window; a new distinct non-NULL address still gets a fresh report.
#define KBSE_VEH_DEDUP_MS  5000
static DWORD g_lastDumpTick = 0;   // GetTickCount() of the last written report
static DWORD g_lastDumpAddr = 0;   // ExceptionAddress of the last written report

// KBSEInterface pointer — saved at KBSEPlugin_Load for crash-time queries
// (e.g. GetLuaRegCrashState from the VEH handler).
static const KBSEInterface* g_intfc = NULL;

// Thread that ran KBSEPlugin_Load — the plugin load / main proxy thread.
// Recorded at load; crash reports compare the crash thread against it.
static DWORD g_loadThreadId = 0;

// ---------------------------------------------------------------------------
// kbse-callback crash annotation — which registered callback was running when
// the crash hit. Best-effort diagnostics: if a crash happens INSIDE one of
// our callbacks, CallbackLeave never runs, so the depth stays > 0 and the
// name stays set. Crash handlers read these statics.
// ---------------------------------------------------------------------------
static volatile LONG g_callbackDepth = 0;
static char g_callbackName[32] = "";
static void CallbackEnter(const char* name) {
    InterlockedIncrement(&g_callbackDepth);
    strncpy_s(g_callbackName, name, _TRUNCATE);
}
static void CallbackLeave() {
    InterlockedDecrement(&g_callbackDepth);
}

// ---------------------------------------------------------------------------
// Static crash report buffer (BSS) — no process-heap dependence in handlers.
// The old HeapAlloc report buffers could return NULL when the process heap is
// corrupted/exhausted (0xC0000374 class), silently producing a 0-byte report.
// This 32KB array lives in the DLL image, already committed at load time.
// ---------------------------------------------------------------------------
#define CRASH_BUF_SIZE 32768
static char g_crashBuf[CRASH_BUF_SIZE];
// Current write position into g_crashBuf. A static (not a stack local) so it
// stays readable from __except handlers after __try unwinding — MSVC makes no
// guarantee about locals modified inside __try once an exception is raised.
// Crash paths are serialized by g_inHandler, so a single position is safe.
static int  g_reportPos = 0;
// Reason line shared by the minimal and rich report passes.
static char g_crashReason[1024];
// Set to 1 once the minimal report has been flushed to disk. Read from the
// outer __except so the handler can log when even the minimal report failed.
static LONG g_minimalFlushed = 0;

// Pre-opened "last crash" file handle — opened ONCE at plugin load (when the
// process heap is healthy). Crash handlers write the minimal report through
// this handle with raw syscalls (SetFilePointer/SetEndOfFile/WriteFile/
// FlushFileBuffers): no heap, no locks, no fresh CreateFileA. This is the
// guaranteed landing pad that survives heap-corruption crashes (0xC0000374
// class) where KBLog's fopen→malloc and even a fresh CreateFileA can die.
static HANDLE g_hCrashLast = INVALID_HANDLE_VALUE;

// Truncate + rewrite the pre-opened last-crash file with the given buffer.
// Heap-free and lock-free — safe from any crash handler. len <= 0 means the
// report builder produced nothing, so there is nothing to write.
static void FlushCrashLast(const char* buf, int len) {
    if (g_hCrashLast == INVALID_HANDLE_VALUE || !buf || len <= 0) return;
    DWORD written;
    SetFilePointer(g_hCrashLast, 0, NULL, FILE_BEGIN);
    SetEndOfFile(g_hCrashLast);
    WriteFile(g_hCrashLast, buf, (DWORD)len, &written, NULL);
    FlushFileBuffers(g_hCrashLast);
}

// ---------------------------------------------------------------------------
// Real-time game log tail (last 32 formatted messages from the game's log-dispatch routine)
// ---------------------------------------------------------------------------
#define GAMELOG_RING_SIZE 32
static char g_gameLogRing[GAMELOG_RING_SIZE][512];
static int  g_gameLogPos = 0;
static int  g_gameLogCount = 0;

// ---------------------------------------------------------------------------
// Crash report path — per-crash timestamped files in kbee_crash\ subfolder
// ---------------------------------------------------------------------------
// VEH/abort-context safe: GetLocalTime + _snprintf_s allocate nothing and take
// no locks. ext is ".log" or ".dmp" (NULL → ".log"). Returns true on success.
// NOTE: the timestamp includes seconds; two crashes within the same second
// would share a file (rare — acceptable for crash reporting).
static bool GetCrashLogPath(char* buf, int size, const char* ext) {
    if (!buf || size <= 0) return false;
    SYSTEMTIME st;
    GetLocalTime(&st);
    if (!ext) ext = ".log";
    int n = _snprintf_s(buf, size, _TRUNCATE,
        "kbee_crash\\kbee_crash_%04d%02d%02d_%02d%02d%02d%s",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, ext);
    return n > 0;
}

// ---------------------------------------------------------------------------
// Fatal exception filter — 15 codes
// ---------------------------------------------------------------------------
static bool IsFatalException(DWORD code) {
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
        case EXCEPTION_DATATYPE_MISALIGNMENT:
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:
        case EXCEPTION_FLT_INVALID_OPERATION:
        case EXCEPTION_FLT_OVERFLOW:
        case EXCEPTION_FLT_STACK_CHECK:
        case EXCEPTION_ILLEGAL_INSTRUCTION:
        case EXCEPTION_IN_PAGE_ERROR:
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
        case EXCEPTION_INT_OVERFLOW:
        case EXCEPTION_INVALID_DISPOSITION:
        case EXCEPTION_NONCONTINUABLE_EXCEPTION:
        case EXCEPTION_PRIV_INSTRUCTION:
        case EXCEPTION_STACK_OVERFLOW:
        case 0xC0000374: /* STATUS_HEAP_CORRUPTION — heap corruption detected by RtlFreeHeap */
            return true;
        default:
            return false;
    }
}

// ---------------------------------------------------------------------------
// File-ring helper — shared by CreateFileW and CreateFileA callbacks
// ---------------------------------------------------------------------------
static void TrackFilePath(const char* narrow) {
    if (!narrow || !narrow[0]) return;
    // Track session folder from opened paths
    const char* sessionPath = strstr(narrow, "\\sessions\\");
    if (sessionPath) {
        sessionPath += 10;
        const char* end = strchr(sessionPath, '\\');
        if (end) {
            ptrdiff_t len = end - sessionPath;
            if (len < 260) {
                memcpy(g_currentSession, sessionPath, len);
                g_currentSession[len] = 0;
            }
        }
    }
    // Skip debug symbol lookups (.pdb/.dbg), our own crash file, and the
    // host KBLog spam (every KBLog open/write/close pollutes the ring).
    if (strstr(narrow, ".pdb") || strstr(narrow, ".dbg") ||
        strstr(narrow, "kbee_crash") || strstr(narrow, "kbee.log"))
        return;
    // De-dup consecutive identical entries
    int prevIdx = (g_fileRingPos - 1 + FILE_RING_SIZE) % FILE_RING_SIZE;
    if (strcmp(g_fileRing[prevIdx], narrow) == 0) return;
    strncpy_s(g_fileRing[g_fileRingPos], narrow, _TRUNCATE);
    g_fileRingPos = (g_fileRingPos + 1) % FILE_RING_SIZE;
}

// ---------------------------------------------------------------------------
// CreateFileW callback — captures ALL file opens in a ring buffer
// Uses the core's centralized CreateFileW hook (no direct hook, no conflict).
// ---------------------------------------------------------------------------
static bool CreateFileWCallback(
    LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle)
{
    CallbackEnter("CreateFileW");
    bool result = false;
    if (lpFileName) {
        char narrow[260];
        int n = WideCharToMultiByte(CP_ACP, 0, lpFileName, -1, narrow, 260, NULL, NULL);
        if (n > 0) TrackFilePath(narrow);
    }
    CallbackLeave();
    return result;
}

// ---------------------------------------------------------------------------
// CreateFileA callback — same ring buffer, ANSI paths directly
// ---------------------------------------------------------------------------
static bool CreateFileACallback(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle)
{
    CallbackEnter("CreateFileA");
    bool result = false;
    if (lpFileName) TrackFilePath(lpFileName);
    CallbackLeave();
    return result;
}

// ---------------------------------------------------------------------------
// Dynamic helper loading (psapi + dbghelp, once at plugin load)
// ---------------------------------------------------------------------------
static HMODULE g_hDbgHelp = NULL;
static SymInitialize_t    g_pSymInit   = NULL;
static SymSetOptions_t    g_pSymOpts   = NULL;
static StackWalk64_t      g_pStackWalk = NULL;
static SymFunctionTableAccess64_t g_pSymFunc = NULL;
static SymGetModuleBase64_t g_pSymBase = NULL;

static HMODULE g_hPsapi = NULL;
static EnumProcessModules_t   g_pEnum = NULL;
static GetModuleBaseNameA_t   g_pName = NULL;
static GetModuleInformation_t g_pInfo = NULL;

static void InitHelpers() {
    if (g_hDbgHelp || g_hPsapi) return;
    g_hDbgHelp = LoadLibraryA("dbghelp.dll");
    if (g_hDbgHelp) {
        g_pSymInit   = (SymInitialize_t)GetProcAddress(g_hDbgHelp, "SymInitialize");
        g_pSymOpts   = (SymSetOptions_t)GetProcAddress(g_hDbgHelp, "SymSetOptions");
        g_pStackWalk = (StackWalk64_t)GetProcAddress(g_hDbgHelp, "StackWalk64");
        g_pSymFunc   = (SymFunctionTableAccess64_t)GetProcAddress(g_hDbgHelp, "SymFunctionTableAccess64");
        g_pSymBase   = (SymGetModuleBase64_t)GetProcAddress(g_hDbgHelp, "SymGetModuleBase64");
    }
    g_hPsapi = LoadLibraryA("psapi.dll");
    if (g_hPsapi) {
        g_pEnum = (EnumProcessModules_t)GetProcAddress(g_hPsapi, "EnumProcessModules");
        g_pName = (GetModuleBaseNameA_t)GetProcAddress(g_hPsapi, "GetModuleBaseNameA");
        g_pInfo = (GetModuleInformation_t)GetProcAddress(g_hPsapi, "GetModuleInformation");
    }
}

// ---------------------------------------------------------------------------
// Game memory readers — read useful debug info from kb.exe's process memory
// ---------------------------------------------------------------------------
static int ReadGameLogBuffer(char* out, int outSize) {
    if (!g_kbBase) return 0;
    int pos = 0;
    // Read the log entry count
    int* logCountPtr = (int*)(g_kbBase + KBSE_OFFSET_LOG_COUNT);
    __try {
        int count = *logCountPtr;
        if (count < 0) count = 0;
        if (count > KBSE_LOG_MAX_ENTRIES) count = KBSE_LOG_MAX_ENTRIES;
        if (count > 0) {
            pos += sprintf(out + pos, "\r\nGame log buffer (last %d of %d messages):\r\n",
                           count > 5 ? 5 : count, count);
            // Read the last N messages (most recent first)
            char* logBase = (char*)(g_kbBase + KBSE_OFFSET_LOG_BUFFER);
            int startIdx = (count > 5) ? count - 5 : 0;
            for (int i = startIdx; i < count && pos < outSize - 1100; i++) {
                // Static (not stack): the VEH may run on a thread whose stack
                // is nearly exhausted; a 1KB stack array could itself fault.
                static char entry[1024];
                memcpy(entry, logBase + i * KBSE_LOG_ENTRY_SIZE, KBSE_LOG_ENTRY_SIZE - 1);
                entry[KBSE_LOG_ENTRY_SIZE - 1] = 0;
                // Find the end of the string (trim trailing nulls)
                for (int j = 1023; j >= 0; j--) {
                    if (entry[j] > ' ' || entry[j] == '\n' || entry[j] == '\r') {
                        entry[j + 1] = 0;
                        break;
                    }
                    entry[j] = 0;
                }
                if (entry[0]) {
                    pos += sprintf(out + pos, "  [%d] %s\r\n", i, entry);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Game memory not accessible — skip
    }
    return pos;
}

static int ReadSession(char* out, int outSize) {
    if (g_currentSession[0]) {
        return sprintf(out, "  Session: %s\r\n", g_currentSession);
    }
    return 0;
}

static int ReadFileRing(char* out, int outSize) {
    int pos = 0;
    pos += sprintf(out + pos, "\r\nRecent file opens (last %d):\r\n", FILE_RING_SIZE);
    for (int i = 0; i < FILE_RING_SIZE; i++) {
        int idx = (g_fileRingPos + i) % FILE_RING_SIZE;
        if (g_fileRing[idx][0]) {
            pos += sprintf(out + pos, "  [%d] %s\r\n", i, g_fileRing[idx]);
        }
    }
    return pos;
}

// ---------------------------------------------------------------------------
// Conditional Lua/Mesh evidence (anti-misjudgment requirement)
// Lua/Mesh context appears ONLY when the abort message or the captured
// game-log tail actually references them — never "last loaded file" guesses.
// ---------------------------------------------------------------------------
static bool TextHasLuaError(const char* text) {
    if (!text) return false;
    if (strstr(text, "LUA FILE") || strstr(text, "LUA ERROR") ||
        strstr(text, "Lua error") || strstr(text, "lua error")) return true;
    // Loose pair: "script ... error" — covers other Lua failure phrasings
    return strstr(text, "script") != NULL && strstr(text, "error") != NULL;
}

static bool TextHasMeshRef(const char* text) {
    if (!text) return false;
    return strstr(text, "Mesh:") != NULL || strstr(text, "mesh:") != NULL ||
           strstr(text, ".bms") != NULL || strstr(text, ".bma") != NULL ||
           strstr(text, "no known label found") != NULL;
}

static int ReadLuaEvidence(char* out, int outSize, const char* reason) {
    bool has = TextHasLuaError(reason);
    for (int i = 0; i < GAMELOG_RING_SIZE && !has; i++) {
        int idx = (g_gameLogPos - 1 - i + GAMELOG_RING_SIZE * 2) % GAMELOG_RING_SIZE;
        if (g_gameLogRing[idx][0] && TextHasLuaError(g_gameLogRing[idx])) has = true;
    }
    if (!has) return 0;
    int pos = 0;
    pos += sprintf(out + pos, "  Lua context: %s\r\n",
        TextHasLuaError(reason) ? "abort message references Lua (see Reason above)"
                                : "game log tail references Lua");
    // Most recent Lua error line from the real-time tail
    for (int i = 0; i < GAMELOG_RING_SIZE; i++) {
        int idx = (g_gameLogPos - 1 - i + GAMELOG_RING_SIZE * 2) % GAMELOG_RING_SIZE;
        const char* line = g_gameLogRing[idx];
        if (line[0] && TextHasLuaError(line)) {
            pos += sprintf(out + pos, "  Lua error line: %s\r\n", line);
            break;
        }
    }
    return pos;
}

static int ReadMeshEvidence(char* out, int outSize, const char* reason) {
    bool has = TextHasMeshRef(reason);
    for (int i = 0; i < GAMELOG_RING_SIZE && !has; i++) {
        int idx = (g_gameLogPos - 1 - i + GAMELOG_RING_SIZE * 2) % GAMELOG_RING_SIZE;
        if (g_gameLogRing[idx][0] && TextHasMeshRef(g_gameLogRing[idx])) has = true;
    }
    if (!has) return 0;
    int pos = 0;
    pos += sprintf(out + pos, "  Mesh context: %s\r\n",
        TextHasMeshRef(reason) ? "abort message references a mesh (see Reason above)"
                               : "game log tail references a mesh");
    // Most recent mesh-referencing line from the real-time tail
    for (int i = 0; i < GAMELOG_RING_SIZE; i++) {
        int idx = (g_gameLogPos - 1 - i + GAMELOG_RING_SIZE * 2) % GAMELOG_RING_SIZE;
        const char* line = g_gameLogRing[idx];
        if (line[0] && TextHasMeshRef(line)) {
            pos += sprintf(out + pos, "  Mesh line: %s\r\n", line);
            break;
        }
    }
    return pos;
}

static int ReadGameLogTail(char* out, int outSize) {
    int pos = 0;
    pos += sprintf(out + pos, "\r\nReal-time game log tail (last %d):\r\n", g_gameLogCount);
    if (g_gameLogCount == 0)
        pos += sprintf(out + pos, "  (no game log messages captured)\r\n");
    for (int i = 0; i < g_gameLogCount && pos < outSize - 600; i++) {
        int idx = (g_gameLogPos - g_gameLogCount + i + GAMELOG_RING_SIZE * 2) % GAMELOG_RING_SIZE;
        if (g_gameLogRing[idx][0])
            pos += sprintf(out + pos, "  [%d] %s\r\n", i, g_gameLogRing[idx]);
    }
    return pos;
}

static int WriteGameContext(char* out, int outSize, const char* reason) {
    int pos = 0;
    pos += sprintf(out + pos, "\r\nGame Context at Crash:\r\n");
    pos += ReadSession(out + pos, outSize - pos - 200);
    pos += ReadLuaEvidence(out + pos, outSize - pos - 200, reason);
    pos += ReadMeshEvidence(out + pos, outSize - pos - 200, reason);
    pos += ReadFileRing(out + pos, outSize - pos - 200);
    pos += ReadGameLogBuffer(out + pos, outSize - pos - 200);
    pos += ReadGameLogTail(out + pos, outSize - pos - 200);
    return pos;
}

// ---------------------------------------------------------------------------
// Callstack capture (StackWalk64 via dbghelp + manual EBP-chain fallback)
// ---------------------------------------------------------------------------
static int FormatFrame(char* out, int outSize, DWORD addr) {
    if (!g_pEnum || !g_pName || !g_pInfo) {
        return sprintf(out, "  0x%08X\r\n", addr);
    }
    HMODULE mods[512];
    DWORD needed = 0;
    if (g_pEnum(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        DWORD count = needed / sizeof(HMODULE);
        if (count > 512) count = 512;
        for (DWORD i = 0; i < count; i++) {
            KBSE_MODULEINFO mi;
            if (!g_pInfo(GetCurrentProcess(), mods[i], &mi, sizeof(mi))) continue;
            BYTE* base = (BYTE*)mi.lpBaseOfDll;
            BYTE* end  = base + mi.SizeOfImage;
            if (addr >= (DWORD)(DWORD_PTR)base && addr < (DWORD)(DWORD_PTR)end) {
                char modName[MAX_PATH] = "";
                g_pName(GetCurrentProcess(), mods[i], modName, MAX_PATH);
                // host-exe frames get a function hint. Functions are named by
                // their absolute image address (rva + 0x400000 base offset).
                if (g_kbBase && addr >= (DWORD)g_kbBase && addr < (DWORD)g_kbBase + g_kbSize) {
                    return sprintf(out, "  %s+0x%X (FUN_%08X)\r\n",
                        modName, addr - (DWORD)g_kbBase,
                        (addr - (DWORD)g_kbBase) + 0x400000);
                }
                return sprintf(out, "  %s+0x%X\r\n", modName, addr - (DWORD)base);
            }
        }
    }
    return sprintf(out, "  0x%08X\r\n", addr);
}

// ctx must point to a CONTEXT describing the crash point (exception context
// for VEH, RtlCaptureContext for the abort path). StackWalk64 walks from it;
// when dbghelp is unavailable it falls back to a manual EBP chain.
static int WriteCallstack(char* out, int outSize, const CONTEXT* initialCtx) {
    if (!initialCtx || outSize < 64) return 0;
    int pos = 0;
    pos += sprintf(out + pos, "\r\nCallstack:\r\n");

    CONTEXT ctx = *initialCtx;
    int frames = 0;
    if (g_pSymInit && g_pSymOpts && g_pStackWalk && g_pSymFunc && g_pSymBase) {
        g_pSymOpts(SYMOPT_DEFERRED_LOADS | SYMOPT_UNDNAME);
        g_pSymInit(GetCurrentProcess(), NULL, TRUE);

        STACKFRAME64 frame;
        memset(&frame, 0, sizeof(frame));
        frame.AddrPC.Offset    = ctx.Eip;
        frame.AddrPC.Mode      = AddrModeFlat;
        frame.AddrFrame.Offset = ctx.Ebp;
        frame.AddrFrame.Mode   = AddrModeFlat;
        frame.AddrStack.Offset = ctx.Esp;
        frame.AddrStack.Mode   = AddrModeFlat;

        for (int i = 0; i < 32 && pos < outSize - 260; i++) {
            if (!g_pStackWalk(IMAGE_FILE_MACHINE_I386, GetCurrentProcess(), GetCurrentThread(),
                              &frame, &ctx, NULL, g_pSymFunc, g_pSymBase, NULL))
                break;
            if (frame.AddrPC.Offset == 0) break;
            pos += FormatFrame(out + pos, outSize - pos - 2, (DWORD)frame.AddrPC.Offset);
            frames++;
        }
    }

    if (frames == 0) {
        // Fallback: manual EBP chain (pure memory reads, no dbghelp)
        DWORD* ebp = (DWORD*)ctx.Ebp;
        for (int i = 0; ebp && (DWORD)ebp > 0x10000 && (DWORD)ebp < 0x7FFFFFFF &&
                        i < 32 && pos < outSize - 260; i++) {
            DWORD ret = 0;
            __try { ret = ebp[1]; } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
            if (!ret) break;
            pos += FormatFrame(out + pos, outSize - pos - 2, ret);
            DWORD next = 0;
            __try { next = *ebp; } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
            if (next <= (DWORD)ebp) break; // corrupted / looped chain
            ebp = (DWORD*)next;
        }
    }
    return pos;
}

static int WriteRegisters(char* out, int outSize, const CONTEXT* ctx) {
#if defined(_M_IX86)
    if (!ctx) return 0;
    return sprintf(out, "\r\nRegisters:\r\n"
        "  EAX: 0x%08lX  EBX: 0x%08lX\r\n"
        "  ECX: 0x%08lX  EDX: 0x%08lX\r\n"
        "  ESI: 0x%08lX  EDI: 0x%08lX\r\n"
        "  EBP: 0x%08lX  ESP: 0x%08lX\r\n"
        "  EIP: 0x%08lX\r\n",
        ctx->Eax, ctx->Ebx, ctx->Ecx, ctx->Edx,
        ctx->Esi, ctx->Edi, ctx->Ebp, ctx->Esp, ctx->Eip);
#else
    (void)out; (void)outSize; (void)ctx;
    return 0;
#endif
}

static int WriteModuleList(char* out, int outSize, DWORD crashAddr) {
    int pos = 0;
    pos += sprintf(out + pos, "\r\nLoaded Modules:\r\n");
    if (!g_pEnum || !g_pName || !g_pInfo) {
        pos += sprintf(out + pos, "  (psapi.dll not available)\r\n");
        return pos;
    }
    HMODULE mods[512];
    DWORD needed = 0;
    if (g_pEnum(GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        DWORD count = needed / sizeof(HMODULE);
        if (count > 512) count = 512;
        for (DWORD i = 0; i < count && pos < outSize - 200; i++) {
            char modName[MAX_PATH] = "";
            g_pName(GetCurrentProcess(), mods[i], modName, MAX_PATH);
            KBSE_MODULEINFO mi;
            if (g_pInfo(GetCurrentProcess(), mods[i], &mi, sizeof(mi))) {
                BYTE* base = (BYTE*)mi.lpBaseOfDll;
                BYTE* end  = base + mi.SizeOfImage;
                pos += sprintf(out + pos, "  0x%p - 0x%p  %s",
                    mi.lpBaseOfDll, (void*)(end - 1), modName);
                if (crashAddr && crashAddr >= (DWORD)(DWORD_PTR)base && crashAddr < (DWORD)(DWORD_PTR)end) {
                    pos += sprintf(out + pos, " <-- CRASH (%s+0x%lX)",
                        modName, crashAddr - (DWORD)(DWORD_PTR)base);
                }
                pos += sprintf(out + pos, "\r\n");
            }
        }
    }
    return pos;
}

// ---------------------------------------------------------------------------
// Lua registration state (from core's GetLuaRegCrashState v8 query)
// ---------------------------------------------------------------------------
// Asks kbse_core for a crash-time snapshot of its Lua registration state:
// last reg source, saved reg list, VM state, hook flags. The core only READS
// its own statics, so calling it from the VEH (crashing thread) is safe.
static int WriteLuaRegState(char* out, int outSize) {
    if (!g_intfc || !g_intfc->GetLuaRegCrashState) return 0;
    if (!out || outSize < 64) return 0;
    // Static temp (BSS, no heap): the core formats its state into this buffer.
    // Clamp the request to the remaining room: the sprintf below is unbounded
    // on the returned string, so the core must never fill luaBuf past what the
    // caller can accept (avoids an overflow past out when the report is full).
    static char luaBuf[4096];
    int pos = 0;
    __try {
        int room = outSize - pos - 64;
        if (room > (int)sizeof(luaBuf)) room = (int)sizeof(luaBuf);
        if (room >= 16 && g_intfc->GetLuaRegCrashState(luaBuf, room)) {
            int n = sprintf(out + pos, "\r\nLua Registration State:\r\n%s\r\n", luaBuf);
            if (n > 0) pos += n;
            if (pos >= outSize) pos = outSize - 1;
            out[pos] = 0;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { pos = 0; }
    return pos;
}

// ---------------------------------------------------------------------------
// Plugin crash snapshots (v9) — enumerate all plugin-registered snapshot
// callbacks through core's GetCrashSnapshots. Each callback body is __try
// protected inside the core; this wrapper protects the query itself and adds
// a section header. No heap, no locks.
// ---------------------------------------------------------------------------
static int WriteCrashSnapshots(char* out, int outSize) {
    if (!g_intfc || !g_intfc->GetCrashSnapshots) return 0;
    if (!out || outSize < 64) return 0;
    int pos = 0;
    int n = sprintf(out + pos, "\r\nPlugin Crash Snapshots:\r\n");
    if (n > 0) pos += n;
    __try {
        if (pos < outSize - 8) {
            n = g_intfc->GetCrashSnapshots(out + pos, outSize - pos - 4);
            if (n > 0) {
                pos += n;
                if (pos >= outSize - 1) pos = outSize - 1;
                out[pos] = 0;
            } else {
                n = sprintf(out + pos, "  (no plugin snapshots registered)\r\n");
                if (n > 0) pos += n;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        n = sprintf(out + pos, "  (GetCrashSnapshots faulted)\r\n");
        if (n > 0) pos += n;
    }
    if (pos >= outSize - 1) pos = outSize - 1;
    out[pos] = 0;
    return pos;
}

// ---------------------------------------------------------------------------
// Crash instruction context — hex window + known-function hint + heuristic
// ---------------------------------------------------------------------------
// Known functions (RVA relative to the editor.exe image). The kb.exe forensic
// labels (scene-chain crash point etc.) are GAME-specific and do not apply
// to the editor build, so the editor table is intentionally EMPTY — crashes
// inside editor.exe report "unknown" unless this table is extended later.
// (A single {0,0,NULL} sentinel keeps the array non-empty — the rva<0+0 match
// below can never be true, so it never produces a false hint.)
struct KnownFunc { DWORD rva; DWORD len; const char* label; };
static const KnownFunc g_knownFuncs[] = {
    { 0, 0, NULL },   // sentinel — never matches; editor hints TBD from decomp
};

// Returns a label for a kb.exe RVA, or NULL if unknown.
static const char* KnownFunctionAtRva(DWORD rva) {
    for (size_t i = 0; i < sizeof(g_knownFuncs) / sizeof(g_knownFuncs[0]); i++) {
        if (rva >= g_knownFuncs[i].rva && rva < g_knownFuncs[i].rva + g_knownFuncs[i].len)
            return g_knownFuncs[i].label;
    }
    return NULL;
}

// Safely read one byte (crash handler may run while the region around EIP is
// unmapped or freed). Returns 0 on fault.
static BYTE SafeReadByte(DWORD addr) {
    BYTE b = 0;
    __try { b = *(volatile BYTE*)(DWORD_PTR)addr; }
    __except (EXCEPTION_EXECUTE_HANDLER) { }
    return b;
}

// Safely read one DWORD from a possibly-freed/unmapped heap address. Unlike
// SafeReadByte, distinguishes "read 0" from "fault" via the return value, so
// a legitimately-null `next` (list end) does not look like a broken chain.
// Returns 1 on success, 0 on fault.
static int SafeReadDword(DWORD addr, DWORD* out) {
    __try { *out = *(volatile DWORD*)(DWORD_PTR)addr; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
    return 1;
}

// Minimal x86-32 ModRM/SIB length helper (displacement + SIB).
static int ModRMAndSIBLen(const BYTE* p) {
    BYTE modrm = p[0];
    int len = 1;                       // the modrm byte itself
    int mod = (modrm >> 6) & 3;
    int rm  = modrm & 7;
    if (mod == 0) {
        if (rm == 4) len += 1;         // SIB
        if (rm == 5) len += 4;         // disp32
    } else if (mod == 1) {
        if (rm == 4) len += 1;         // SIB
        len += 1;                      // disp8
    } else if (mod == 2) {
        if (rm == 4) len += 1;         // SIB
        len += 4;                      // disp32
    }
    return len;
}

// Minimal x86-32 instruction length decoder. Handles the opcode families the
// game's MSVC-compiled code uses. Used ONLY for the EIP mid-instruction
// heuristic; returns 1 for anything unrecognized (conservative — a 1-byte
// decode can never falsely report "runs into EIP" for the byte before EIP).
static int X86InstrLen(const BYTE* p) {
    int len = 0;
    // Legacy prefixes (lock/rep/seg/operand/address-size)
    for (int i = 0; i < 4; i++) {
        BYTE c = p[len];
        if (c == 0xF0 || c == 0xF2 || c == 0xF3 ||
            c == 0x2E || c == 0x36 || c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65 ||
            c == 0x66 || c == 0x67) {
            len++;
            if (len > 12) return 1;    // pathological prefix run — bail
            continue;
        }
        break;
    }
    BYTE op = p[len];
    len++;
    switch (op) {
        // 1-byte instructions (fixed)
        case 0x40: case 0x41: case 0x42: case 0x43: case 0x44: case 0x45: case 0x46: case 0x47:
        case 0x48: case 0x49: case 0x4A: case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F:
        case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
        case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
        case 0x98: case 0x99: case 0x9C: case 0x9D:
        case 0x9E: case 0x9F: case 0xA4: case 0xA5: case 0xA6: case 0xA7:
        case 0xAA: case 0xAB: case 0xAC: case 0xAD: case 0xAE: case 0xAF:
        case 0xC3: case 0xC9: case 0xCB: case 0xCC: case 0xCF: case 0xD7:
        case 0xF4: case 0xF5: case 0xF8: case 0xF9: case 0xFA: case 0xFB: case 0xFC: case 0xFD:
        case 0xEC: case 0xED: case 0xEE: case 0xEF:
            return len;
        // rel8 branches
        case 0x70: case 0x71: case 0x72: case 0x73: case 0x74: case 0x75: case 0x76: case 0x77:
        case 0x78: case 0x79: case 0x7A: case 0x7B: case 0x7C: case 0x7D: case 0x7E: case 0x7F:
        case 0xE0: case 0xE1: case 0xE2: case 0xEB:
            return len + 1;
        // rel32 branches
        case 0xE8: case 0xE9:
            return len + 4;
        // push imm
        case 0x6A: return len + 1;     // push imm8
        case 0x68: return len + 4;     // push imm32
        // mov r8/r32, imm
        case 0xB0: case 0xB1: case 0xB2: case 0xB3: case 0xB4: case 0xB5: case 0xB6: case 0xB7:
            return len + 1;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB: case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            return len + 4;
        // accumulator ALU imm
        case 0x04: case 0x0C: case 0x14: case 0x1C: case 0x24: case 0x2C: case 0x34: case 0x3C:
            return len + 1;
        case 0x05: case 0x0D: case 0x15: case 0x1D: case 0x25: case 0x2D: case 0x35: case 0x3D:
            return len + 4;
        // ret imm16 / enter / retf imm16 / int imm8 / in/out imm8
        case 0xC2: case 0xCA: return len + 2;
        case 0xC8: return len + 3;     // enter imm16, imm8
        case 0xCD: return len + 1;     // int imm8
        case 0xE4: case 0xE5: case 0xE6: case 0xE7: return len + 1;
        // far call / far jmp ptr16:32
        case 0x9A: case 0xEA: return len + 6;
        // two-byte opcode
        case 0x0F: {
            BYTE op2 = p[len];
            len++;
            if (op2 >= 0x80 && op2 <= 0x8F) return len + 4;   // jcc rel32
            if (op2 == 0x3A) {                                 // 0F 3A /n imm8
                len += ModRMAndSIBLen(p + len);
                return len + 1;
            }
            if (op2 == 0x38) {                                 // 0F 38 /n
                len += ModRMAndSIBLen(p + len);
                return len;
            }
            // Most remaining 0F xx take a modrm (cmovcc, setcc, movzx/movsx...)
            len += ModRMAndSIBLen(p + len);
            return len;
        }
        // 0x00-0x3D modrm ALU group (odd opcodes; accumulator imm handled above)
        case 0x00: case 0x01: case 0x02: case 0x03:
        case 0x08: case 0x09: case 0x0A: case 0x0B:
        case 0x10: case 0x11: case 0x12: case 0x13:
        case 0x18: case 0x19: case 0x1A: case 0x1B:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x38: case 0x39: case 0x3A: case 0x3B:
        case 0x63:                                       // arpl
        case 0x84: case 0x85: case 0x86: case 0x87:      // test/xchg r/m8
        case 0x88: case 0x89: case 0x8A: case 0x8B:      // mov r/m
        case 0x8C: case 0x8D: case 0x8E: case 0x8F:      // mov seg / lea / pop
        case 0xC4: case 0xC5:                            // les/lds
        case 0xD0: case 0xD1: case 0xD2: case 0xD3:      // shift/rotate group
        case 0xD8: case 0xD9: case 0xDA: case 0xDB:      // x87
        case 0xDC: case 0xDD: case 0xDE: case 0xDF:
        case 0xFE: case 0xFF:                            // inc/dec/call/jmp/push group
            return len + ModRMAndSIBLen(p + len);
        // modrm + imm32 groups
        case 0x69:                                       // imul r32, r/m32, imm32
        case 0x81:                                       // group 1 r/m32, imm32
        case 0xC7:                                       // mov r/m32, imm32
            return len + ModRMAndSIBLen(p + len) + 4;
        // modrm + imm8 groups
        case 0x6B:                                       // imul r32, r/m32, imm8
        case 0x80:                                       // group 1 r/m8, imm8
        case 0x83:                                       // group 1 r/m32, imm8
        case 0xC0: case 0xC1:                            // group 2 r/m, imm8
        case 0xC6:                                       // mov r/m8, imm8
            return len + ModRMAndSIBLen(p + len) + 1;
        // F6/F7 group — immediate only for TEST (reg field 0)
        case 0xF6: case 0xF7: {
            int m = ModRMAndSIBLen(p + len);
            BYTE reg = (p[len] >> 3) & 7;
            if (reg == 0) m += (op == 0xF6) ? 1 : 4;     // TEST r/m, imm
            return len + m;
        }
        default:
            return 1; // conservative — unknown opcode treated as 1 byte
    }
}

// Heuristic: is EIP inside a multi-byte instruction rather than at a valid
// instruction boundary? win[0..15] are the 16 bytes before EIP, win[16] is
// EIP. If any candidate instruction start decodes to a length that runs INTO
// or PAST EIP, execution likely jumped into the middle of that instruction.
static bool EipMidInstruction(const BYTE* win) {
    for (int s = 0; s < 16; s++) {
        if (X86InstrLen(win + s) > 16 - s) return true;
    }
    return false;
}

// Disassembly context for the crash address (VEH path only — needs EIP).
// No capstone dependency: prints the hex window + known-function hint + a
// pragmatic mid-instruction heuristic flag.
static int WriteCrashDisasm(char* out, int outSize, DWORD eip) {
    if (!eip) return 0;
    int pos = 0;
    pos += sprintf(out + pos, "\r\nCrash Instruction Context (EIP 0x%08X):\r\n", eip);

    // Known-function hint (RVA relative to the host image; only valid when EIP
    // is inside the host exe)
    if (g_kbBase && eip >= (DWORD)(DWORD_PTR)g_kbBase && eip < (DWORD)(DWORD_PTR)g_kbBase + g_kbSize) {
        const char* known = KnownFunctionAtRva(eip - (DWORD)(DWORD_PTR)g_kbBase);
        pos += sprintf(out + pos, "  Known function: %s\r\n", known ? known : "unknown");
    } else {
        pos += sprintf(out + pos, "  Known function: unknown (EIP outside host exe)\r\n");
    }

    // Hex window: 16 bytes before EIP + 16 bytes at/after EIP + 16 bytes of
    // look-ahead. The look-ahead keeps X86InstrLen's reads inside the array
    // for every candidate start: worst case (12 prefixes + 0F 3A modrm group)
    // decodes ~23 bytes past the start, and s maxes at 15 → win[38].
    BYTE win[48];
    for (int i = 0; i < 16; i++) win[i]      = SafeReadByte(eip - 16 + i);
    for (int i = 0; i < 16; i++) win[16 + i] = SafeReadByte(eip + i);
    for (int i = 0; i < 16; i++) win[32 + i] = SafeReadByte(eip + 16 + i);

    pos += sprintf(out + pos, "  Bytes:");
    for (int i = 0; i < 16; i++) pos += sprintf(out + pos, " %02X", win[i]);
    pos += sprintf(out + pos, " ^EIP");
    for (int i = 0; i < 16; i++) pos += sprintf(out + pos, " %02X", win[16 + i]);
    pos += sprintf(out + pos, "\r\n");

    pos += sprintf(out + pos, "  EIP mid-instruction: %s\r\n",
        EipMidInstruction(win) ? "yes (heuristic)" : "no (heuristic)");

    return pos;
}

// ---------------------------------------------------------------------------
// Crash thread / timestamp / kbse-callback annotation (e)(f).
// Static reads only — safe from any crash path.
// ---------------------------------------------------------------------------
static int AppendCrashAnnotations(char* buf, int bufSize) {
    if (!buf || bufSize < 64) return 0;
    int pos = 0;
    SYSTEMTIME st;
    GetLocalTime(&st);
    DWORD tid = GetCurrentThreadId();
    pos += sprintf(buf + pos, "Timestamp:          %04d-%02d-%02d %02d:%02d:%02d\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    pos += sprintf(buf + pos, "Crash Thread ID:    %lu%s\r\n", tid,
        (g_loadThreadId && tid == g_loadThreadId) ? " (== load-thread / main proxy)" : "");
    pos += sprintf(buf + pos, "Inside kbee callback: %s\r\n",
        g_callbackDepth > 0 ? g_callbackName : "none");
    if (pos >= bufSize) pos = bufSize - 1;
    return pos;
}

// ---------------------------------------------------------------------------
// Minimal crash report — built FIRST into the static buffer and flushed to
// disk before any rich section runs, so even if a later section crashes the
// diagnostic core (code/addr/flags/thread/timestamp/file ring) is on disk.
// Returns bytes written.
// ---------------------------------------------------------------------------
static int BuildMinimalReport(char* buf, int bufSize, const char* reasonLine,
    DWORD crashCode, DWORD crashAddr, DWORD crashFlags,
    DWORD numParams, const DWORD* params)
{
    if (!buf || bufSize < 128) return 0;
    int pos = 0;
    pos += sprintf(buf + pos, "KBEE Minimal Crash Report\r\n");
    pos += sprintf(buf + pos, "Reason: %s\r\n", reasonLine ? reasonLine : "(null)");
    pos += sprintf(buf + pos, "Exception Code:    0x%08lX\r\n", crashCode);
    pos += sprintf(buf + pos, "Exception Flags:    0x%lX\r\n", crashFlags);
    pos += sprintf(buf + pos, "Exception Address:  0x%08lX\r\n", crashAddr);
    pos += sprintf(buf + pos, "Number Parameters:  %lu\r\n", numParams);
    for (DWORD i = 0; i < numParams && i < EXCEPTION_MAXIMUM_PARAMETERS && pos < bufSize - 64; i++) {
        pos += sprintf(buf + pos, "  Param[%lu]:        0x%08lX\r\n",
            i, params ? params[i] : 0UL);
    }
    pos += AppendCrashAnnotations(buf + pos, bufSize - pos);
    if (pos < bufSize - 220)
        pos += ReadSession(buf + pos, bufSize - pos - 200);
    // File ring — 8 most recent entries (walking BACKWARD from the newest).
    // Most useful evidence for "which half-written data file was being parsed
    // when the game died" (the 08-05 crash class).
    pos += sprintf(buf + pos, "\r\nRecent file opens (most recent 8 of %d):\r\n", FILE_RING_SIZE);
    int shown = 0;
    for (int i = 0; i < FILE_RING_SIZE && shown < 8 && pos < bufSize - 400; i++) {
        int idx = (g_fileRingPos - 1 - i + FILE_RING_SIZE * 2) % FILE_RING_SIZE;
        if (g_fileRing[idx][0]) {
            pos += sprintf(buf + pos, "  [%d] %s\r\n", shown, g_fileRing[idx]);
            shown++;
        }
    }
    if (pos >= bufSize) pos = bufSize - 1;
    buf[pos] = 0;
    return pos;
}

// Append a per-section failure marker after a rich-report section crashed.
// g_reportPos is a static so it stays readable from __except (MSVC makes no
// guarantee about locals modified inside __try once an exception unwinds).
static void SectionFailed(const char* name, LONG code) {
    if (g_reportPos >= CRASH_BUF_SIZE - 64) {
        g_reportPos = CRASH_BUF_SIZE - 64;
        g_crashBuf[g_reportPos] = 0;
    }
    int n = sprintf(g_crashBuf + g_reportPos, "\r\n[%s] failed (0x%08lX)\r\n", name, code);
    if (n > 0) g_reportPos += n;
    if (g_reportPos >= CRASH_BUF_SIZE - 1) g_reportPos = CRASH_BUF_SIZE - 1;
    g_crashBuf[g_reportPos] = 0;
}

// Run one rich-report section with per-section __try protection (c). On fault
// a "[section] failed (0x...)" marker lands in the report and the remaining
// sections still run. Skips the section entirely when the buffer has no room
// (prevents outSize <= 0 reaching a section).
#define CRASH_SECTION(name, expr) \
    do { \
        if (g_reportPos < CRASH_BUF_SIZE - 200) { \
            __try { expr; } \
            __except (EXCEPTION_EXECUTE_HANDLER) { SectionFailed(name, GetExceptionCode()); } \
        } \
    } while (0)

// ---------------------------------------------------------------------------
// 场景对象链表捕获（粒子/特效渲染崩溃点专用）
// ---------------------------------------------------------------------------
// 粒子/特效渲染循环遍历 [this+0x48] 根的子对象链表，崩溃在
// 0x0080C22B（`test byte ptr [ebx+25Ch], 0x10`）。崩溃现场 this 保存在
// [ESP+0x7C]（var_274，`mov [esp+2F0h+var_274], ebx`，循环内不改写）。
// 循环语义（模块基址 0x400000，见 anticrash.cpp 注释）：
//   node  = [var_27C]                        ; 当前链表节点
//   next  = [node+0x14]  → EDX → var_27C     ; advance 用（0x80D5DC 检查它）
//   obj   = [node+0x1C]  → EBX               ; 渲染对象指针（崩溃点 deref）
//   崩溃   = test byte ptr [obj+0x25C], 0x10 ; obj 已被 free → 野指针
// 本捕获沿 next 遍历节点，记录每节点的 obj/obj_flags/obj_mask，定位
// obj == EBX（崩溃野指针）的节点。所有读取走 SafeReadDword（内联 SEH）——
// 崩溃路径可能在已释放/未映射的堆上，绝不能再二次崩溃。不用堆、不用锁。
// 返回写入字节数（触发地址不匹配时返回 0）。
static int WriteSceneObjectChain(char* out, int outSize, const CONTEXT* ctx) {
#if defined(_M_IX86)
    if (!out || outSize < 200 || !ctx) return 0;
    // 触发条件：仅精确匹配 GAME 崩溃点 粒子/特效渲染循环 @ 0x0080C22B（kb.exe 专用
    // 粒子/特效渲染 UAF 取证）。editor.exe 未映射该点 → 恒为 false，section
    // 永不输出内容（保留函数以便将来映射 editor 对应崩溃点时复用）。
    if ((DWORD)ctx->Eip != 0x0080C22B) return 0;

    DWORD thisObj = 0, head = 0;
    if (!SafeReadDword((DWORD)ctx->Esp + 0x7C, &thisObj) || !thisObj) return 0;
    if (!SafeReadDword(thisObj + 0x48, &head)) return 0;

    DWORD crashObj = (DWORD)ctx->Ebx;   // 崩溃野指针 obj（EBX）
    DWORD prevNode = (DWORD)ctx->Eax;   // 崩溃节点本身（EAX，交叉核对用）

    int pos = 0;
    // 表头约 141 字节，必须保证 outSize >= 200 才安全（上面已校验）。
    pos += sprintf(out + pos, "\r\nScene object chain (particle-render crash):\r\n");
    pos += sprintf(out + pos,
        "  this=0x%08lX  head=0x%08lX  crash_obj(EBX)=0x%08lX  crash_node(EAX)=0x%08lX\r\n",
        thisObj, head, crashObj, prevNode);

    // 遍历节点链表（沿 [node+0x14] = next 前进）；上限 4096 步，防止损坏
    // 链表成环拖死崩溃处理。
    DWORD node = head;
    for (int i = 0; node && i < 4096 && pos < outSize - 200; i++) {
        DWORD next = 0, obj = 0, objFlags = 0, objMask = 0;
        if (!SafeReadDword(node + 0x14, &next)) break;
        if (!SafeReadDword(node + 0x1C, &obj)) break;
        if (obj && !SafeReadDword(obj + 0x25C, &objFlags)) objFlags = 0;
        if (obj && !SafeReadDword(obj + 0x264, &objMask)) objMask = 0;
        if (obj == crashObj) {
            // 找到 obj == 崩溃野指针的节点：标记后停止（不要 deref 它——
            // 它正是已释放对象）。
            pos += sprintf(out + pos,
                "  [%d] node=0x%08lX next=0x%08lX obj=0x%08lX flags=0x%08lX mask=0x%08lX  <-- obj == crash ptr (EBX)\r\n",
                i, node, next, obj, objFlags, objMask);
            break;
        }
        pos += sprintf(out + pos,
            "  [%d] node=0x%08lX next=0x%08lX obj=0x%08lX flags=0x%08lX mask=0x%08lX\r\n",
            i, node, next, obj, objFlags, objMask);
        node = next;
    }

    if (pos >= outSize) pos = outSize - 1;
    out[pos] = 0;
    return pos;
#else
    (void)out; (void)outSize; (void)ctx;
    return 0;
#endif
}

// ---------------------------------------------------------------------------
// Vectored Exception Handler (unhandled exceptions)
// ---------------------------------------------------------------------------
LONG CALLBACK KBSEVectoredHandler(PEXCEPTION_POINTERS ep) {
    // Re-entrancy guard — prevent recursive crash handling
    if (InterlockedExchange(&g_inHandler, 1))
        return EXCEPTION_CONTINUE_SEARCH;

    if (!ep || !ep->ExceptionRecord || !IsFatalException(ep->ExceptionRecord->ExceptionCode)) {
        InterlockedExchange(&g_inHandler, 0);
        return EXCEPTION_CONTINUE_SEARCH;
    }

    // Dedup: suppress repeat reports after the first real crash. Secondary
    // exceptions from exception-dispatch recursion carry a NULL exception
    // address (observed: real AV at 0x54C5F0, then 12 repeats at 0x0) and
    // would otherwise produce one 25MB dump pair per second until the process
    // is killed. Rules:
    //   - NULL address          -> always garbage (code never executes at 0x0)
    //   - same address, window  -> repeat of the same crash
    //   - new distinct non-NULL -> fresh report (even inside the window)
    DWORD nowTick = GetTickCount();
    DWORD crashAddr = (DWORD)(DWORD_PTR)ep->ExceptionRecord->ExceptionAddress;
    if (g_lastDumpTick) {
        DWORD elapsed = (DWORD)(nowTick - g_lastDumpTick);
        bool noiseAddrZero = (crashAddr == 0);
        bool repeatSameAddr = (crashAddr == g_lastDumpAddr) && (elapsed < KBSE_VEH_DEDUP_MS);
        if (noiseAddrZero || repeatSameAddr) {
            // NOTE: no KBLog here — the crash path is heap-free (fopen→malloc
            // can itself AV on a corrupted heap, which killed the 08-05 report).
            g_lastDumpTick = nowTick; // keep suppression active while noise keeps coming
            InterlockedExchange(&g_inHandler, 0);
            return EXCEPTION_CONTINUE_SEARCH;
        }
    }
    g_lastDumpTick = nowTick;
    g_lastDumpAddr = crashAddr;

    g_minimalFlushed = 0;

    __try {
        // (d) Stack-overflow immunity — reset the guard page BEFORE any significant
        // stack use so the report builders below have room to run. Record the
        // crash type so the heavy sections (callstack/disasm/module list) can be
        // skipped below — after a stack overflow the remaining stack is too small
        // for StackWalk64/psapi/dbghelp.
        g_stackOverflowCrash =
            (ep->ExceptionRecord->ExceptionCode == EXCEPTION_STACK_OVERFLOW) ? 1 : 0;
        if (g_stackOverflowCrash) {
            _resetstkoflw();
        }

        // ===================================================================
        // 1. Text crash report (kbee_crash\kbee_crash_<timestamp>.log)
        // ===================================================================
        // (b) Minimal report FIRST - the diagnostic core (code/addr/flags/
        // thread/timestamp/file ring) lands on disk through the pre-opened
        // last-crash handle BEFORE the timestamped file is even attempted.
        // Everything here is static-buffer + sprintf: no heap, no locks, no
        // dbghelp. The timestamped CreateFileA below is best-effort only - a
        // heap-corruption crash can make kernelbase's ANSI->Wide conversion
        // fail (returning INVALID_HANDLE_VALUE), and the guaranteed landing
        // pad must not depend on it.
        DWORD code      = ep->ExceptionRecord->ExceptionCode;
        DWORD flags     = ep->ExceptionRecord->ExceptionFlags;
        DWORD numParams = ep->ExceptionRecord->NumberParameters;
        const DWORD* params = ep->ExceptionRecord->ExceptionInformation;

        sprintf(g_crashReason, "Unhandled exception 0x%08lX at 0x%p",
            code, ep->ExceptionRecord->ExceptionAddress);
        g_reportPos = BuildMinimalReport(g_crashBuf, CRASH_BUF_SIZE, g_crashReason,
            code, crashAddr, flags, numParams, params);
        if (g_reportPos > 0) {
            // Guaranteed landing pad: the pre-opened last-crash file needs no
            // heap and no fresh CreateFileA, so it survives heap corruption.
            // The timestamped file below is best-effort.
            FlushCrashLast(g_crashBuf, g_reportPos);
            g_minimalFlushed = 1;
        }

        char crashPath[MAX_PATH];
        if (!GetCrashLogPath(crashPath, sizeof(crashPath), ".log"))
            strcpy_s(crashPath, sizeof(crashPath), "kbee_crash.log"); // fallback
        HANDLE hFile = CreateFileA(
            crashPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written;

            // Minimal report already built (g_crashBuf/g_reportPos) - mirror it
            // into the timestamped file. g_minimalFlushed was set above; do not
            // re-set it here.
            if (g_reportPos > 0)
                WriteFile(hFile, g_crashBuf, g_reportPos, &written, NULL);

            // ================= Rich report (same file) ====================
            g_reportPos = 0;
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "KBEE Crash Report\r\n");
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "Reason: %s\r\n", g_crashReason);
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "Exception Code:    0x%08lX\r\n", code);
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "Exception Flags:    0x%lX\r\n", flags);
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "Exception Address:  0x%p\r\n",
                ep->ExceptionRecord->ExceptionAddress);
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "Number Parameters:  %lu\r\n", numParams);
            for (DWORD i = 0; i < numParams && i < EXCEPTION_MAXIMUM_PARAMETERS; i++) {
                g_reportPos += sprintf(g_crashBuf + g_reportPos, "  Param[%lu]:        0x%p\r\n",
                    i, (void*)ep->ExceptionRecord->ExceptionInformation[i]);
            }
            if (g_reportPos < CRASH_BUF_SIZE - 200)
                g_reportPos += AppendCrashAnnotations(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos);

            // (c) Per-section __try protection — a section fault records
            // "[section] failed (0x...)" and the remaining sections still run.
            CRASH_SECTION("WriteGameContext",
                g_reportPos += WriteGameContext(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, g_crashReason));
            CRASH_SECTION("WriteLuaRegState",
                g_reportPos += WriteLuaRegState(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200));
            CRASH_SECTION("WriteCrashSnapshots",
                g_reportPos += WriteCrashSnapshots(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200));
            CRASH_SECTION("WriteRegisters",
                g_reportPos += WriteRegisters(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, ep->ContextRecord));
            // SceneObjectChain：仅当 EIP == 0x0080C22B（粒子/特效
            // 渲染崩溃点）时输出内容；其他崩溃此 section 保持为空。
            CRASH_SECTION("SceneObjectChain",
                g_reportPos += WriteSceneObjectChain(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, ep->ContextRecord));
            // Stack overflow (0xC00000FD): StackWalk64/psapi/dbghelp consume a
            // lot of stack, which is exactly what we no longer have — skip the
            // three heavy sections so the rich report can finish. The light
            // sections above (game context, Lua state, plugin snapshots,
            // registers) plus the minimal report already cover the essentials.
            if (g_stackOverflowCrash) {
                if (g_reportPos < CRASH_BUF_SIZE - 200)
                    g_reportPos += sprintf(g_crashBuf + g_reportPos,
                        "\r\n(callstack/disasm/module list skipped - crash was stack overflow, conserving stack)\r\n");
            } else {
                CRASH_SECTION("WriteCallstack",
                    g_reportPos += WriteCallstack(g_crashBuf + g_reportPos,
                        CRASH_BUF_SIZE - g_reportPos - 200, ep->ContextRecord));
                CRASH_SECTION("WriteCrashDisasm",
                    { if (ep->ContextRecord)
                        g_reportPos += WriteCrashDisasm(g_crashBuf + g_reportPos,
                            CRASH_BUF_SIZE - g_reportPos - 200, (DWORD)ep->ContextRecord->Eip); });
                CRASH_SECTION("WriteModuleList",
                    g_reportPos += WriteModuleList(g_crashBuf + g_reportPos,
                        CRASH_BUF_SIZE - g_reportPos - 200, crashAddr));
            }

            if (g_reportPos > 0) {
                if (g_reportPos >= CRASH_BUF_SIZE) g_reportPos = CRASH_BUF_SIZE - 1;
                // Overwrite last-crash with the full rich report.
                FlushCrashLast(g_crashBuf, g_reportPos);
                WriteFile(hFile, g_crashBuf, g_reportPos, &written, NULL);
            }
            CloseHandle(hFile);
        }

        // ===================================================================
        // 2. Minidump (kbee_crash\kbee_crash_<timestamp>.dmp) via dbghelp.dll
        // ===================================================================
        if (g_hDbgHelp) {
            typedef BOOL (WINAPI *MiniDumpWriteDump_t)(
                HANDLE, DWORD, HANDLE, DWORD,
                CONST KBSE_MINIDUMP_EXCEPTION_INFORMATION*,
                CONST void*, CONST void*);

            MiniDumpWriteDump_t pMiniDump =
                (MiniDumpWriteDump_t)GetProcAddress(g_hDbgHelp, "MiniDumpWriteDump");

            if (pMiniDump) {
                char dumpPath[MAX_PATH];
                if (!GetCrashLogPath(dumpPath, sizeof(dumpPath), ".dmp"))
                    strcpy_s(dumpPath, sizeof(dumpPath), "kbee_crash.dmp"); // fallback
                HANDLE hDump = CreateFileA(
                    dumpPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                    CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

                if (hDump != INVALID_HANDLE_VALUE) {
                    KBSE_MINIDUMP_EXCEPTION_INFORMATION mei;
                    mei.ThreadId           = GetCurrentThreadId();
                    mei.ExceptionPointers  = ep;
                    mei.ClientPointers     = FALSE;

                    // v8.4: MiniDumpWithDataSegs (0x1) instead of MiniDumpNormal —
                    // include loaded .data/.rdata segments so offline analysis can
                    // inspect version.dll's data globals (e.g. g_handlerDispatchFired,
                    // g_canaryRegion). Crash-only, zero runtime overhead.
                    // v15: kbee_crashlog.ini `full_memory_dump=1` switches to
                    // MiniDumpWithFullMemory (0x2) — DataSegs' MemoryList is
                    // unreliable under WOW64; FullMemory is reliable but 2-4GB
                    // written on the crash path. Forensics only (heap analysis
                    // of the 0x80C22B scene-chain UAF), default off.
                    DWORD dumpFlags = g_fullMemoryDump ? MiniDumpWithFullMemory : MiniDumpWithDataSegs;
                    pMiniDump(GetCurrentProcess(), GetCurrentProcessId(),
                              hDump, dumpFlags, &mei, NULL, NULL);
                    CloseHandle(hDump);
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // Our own handler crashed — NEVER silent. If even the minimal report
        // did not make it to disk, record the failure in the pre-opened
        // last-crash file (heap-free; the report file may be 0 bytes or
        // missing, but the failure marker survives).
        if (!g_minimalFlushed) {
            static char msg[80];
            int n = sprintf(msg, "KBEE %s handler failed pre-minimal (0x%08lX)\r\n", "VEH", GetExceptionCode());
            // Truncate + write + flush via the pre-opened handle (heap-free) —
            // ensures the last-crash file holds ONLY the failure marker, never
            // stale content from a previous crash appended before it.
            FlushCrashLast(msg, n);
        }
    }

    g_stackOverflowCrash = 0; // per-crash flag; next entry re-evaluates
    InterlockedExchange(&g_inHandler, 0);
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------------------
// Game abort callback (game's unified abort routine via core) — authoritative crash cause
// ---------------------------------------------------------------------------
static void OnGameAbort(const char* message) {
    CallbackEnter("GameAbort");
    // Dedup: the same abort's "Application aborted!" popup must not re-report
    InterlockedExchange(&g_abortCaptured, 1);
    if (InterlockedExchange(&g_inHandler, 1)) { CallbackLeave(); return; } // already handling (e.g. VEH)

    g_minimalFlushed = 0;
    __try {
        const char* reason = message ? message : "(null)";

        // (b) Minimal report FIRST - abort reason + thread/timestamp/ring land
        // on disk through the pre-opened last-crash handle BEFORE the
        // timestamped file is attempted (see VEH path comment: the guaranteed
        // landing pad must not depend on CreateFileA succeeding).
        strncpy_s(g_crashReason, reason, _TRUNCATE);
        g_reportPos = BuildMinimalReport(g_crashBuf, CRASH_BUF_SIZE, g_crashReason,
            0, 0, 0, 0, NULL);
        if (g_reportPos > 0) {
            FlushCrashLast(g_crashBuf, g_reportPos);
            g_minimalFlushed = 1;
        }

        char abortPath[MAX_PATH];
        if (!GetCrashLogPath(abortPath, sizeof(abortPath), ".log"))
            strcpy_s(abortPath, sizeof(abortPath), "kbee_crash.log"); // fallback
        HANDLE hFile = CreateFileA(
            abortPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile != INVALID_HANDLE_VALUE) {
            DWORD written;

            // Minimal report already built - mirror it into the timestamped
            // file. g_minimalFlushed was set above; do not re-set it here.
            if (g_reportPos > 0)
                WriteFile(hFile, g_crashBuf, g_reportPos, &written, NULL);

            // ================= Rich report (same file) ====================
            g_reportPos = 0;
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "KBEE Game Abort Report\r\n");
            g_reportPos += sprintf(g_crashBuf + g_reportPos, "Reason: %s\r\n", g_crashReason);
            if (g_reportPos < CRASH_BUF_SIZE - 200)
                g_reportPos += AppendCrashAnnotations(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos);

            // (c) Per-section protection — same scheme as the VEH path.
            CRASH_SECTION("WriteGameContext",
                g_reportPos += WriteGameContext(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, g_crashReason));
            CRASH_SECTION("WriteLuaRegState",
                g_reportPos += WriteLuaRegState(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200));
            CRASH_SECTION("WriteCrashSnapshots",
                g_reportPos += WriteCrashSnapshots(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200));

            // Abort path has no exception context — capture the current one.
            // RtlCaptureContext captures the caller of this callback, whose
            // EBP chain leads back through the core dispatcher into the
            // game's abort caller (the true crash point).
            CONTEXT localCtx;
            RtlCaptureContext(&localCtx);
            CRASH_SECTION("WriteRegisters",
                g_reportPos += WriteRegisters(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, &localCtx));
            CRASH_SECTION("WriteCallstack",
                g_reportPos += WriteCallstack(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, &localCtx));
            CRASH_SECTION("WriteModuleList",
                g_reportPos += WriteModuleList(g_crashBuf + g_reportPos,
                    CRASH_BUF_SIZE - g_reportPos - 200, 0));

            if (g_reportPos > 0) {
                if (g_reportPos >= CRASH_BUF_SIZE) g_reportPos = CRASH_BUF_SIZE - 1;
                // Overwrite last-crash with the full rich report.
                FlushCrashLast(g_crashBuf, g_reportPos);
                WriteFile(hFile, g_crashBuf, g_reportPos, &written, NULL);
            }
            CloseHandle(hFile);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Our own handler crashed — never silent (see VEH path comment).
        if (!g_minimalFlushed) {
            static char msg[80];
            int n = sprintf(msg, "KBEE %s handler failed pre-minimal (0x%08lX)\r\n", "abort", GetExceptionCode());
            // Truncate + write + flush via the pre-opened handle (heap-free) —
            // ensures the last-crash file holds ONLY the failure marker.
            FlushCrashLast(msg, n);
        }
    }
    InterlockedExchange(&g_inHandler, 0);
    CallbackLeave();
}

// ---------------------------------------------------------------------------
// Real-time game log callback (game's log-dispatch routine via core) — Lua errors, warnings
// ---------------------------------------------------------------------------
static void OnGameLog(const char* message) {
    CallbackEnter("GameLog");
    if (message && message[0]) {
        strncpy_s(g_gameLogRing[g_gameLogPos], message, _TRUNCATE);
        g_gameLogPos = (g_gameLogPos + 1) % GAMELOG_RING_SIZE;
        if (g_gameLogCount < GAMELOG_RING_SIZE) g_gameLogCount++;
    }
    CallbackLeave();
}

// ---------------------------------------------------------------------------
// MessageBox callbacks (via core) — fallback for game error popups
// ---------------------------------------------------------------------------
static void WriteGameErrorReport(const char* text, const char* caption) {
    // Static buffer (BSS) — no process-heap dependence in a handler context.
    // Caller (OnMessageBoxA/W) holds g_inHandler so this path never touches
    // g_crashBuf concurrently with the VEH/abort paths.
    g_minimalFlushed = 0;
    __try {
        // (b) Minimal report FIRST - message text + thread/timestamp/ring land
        // on disk through the pre-opened last-crash handle BEFORE the
        // timestamped file is attempted (see VEH path comment: the guaranteed
        // landing pad must not depend on CreateFileA succeeding).
        strncpy_s(g_crashReason, text ? text : "(null)", _TRUNCATE);
        g_reportPos = BuildMinimalReport(g_crashBuf, CRASH_BUF_SIZE, g_crashReason,
            0, 0, 0, 0, NULL);
        if (g_reportPos > 0) {
            FlushCrashLast(g_crashBuf, g_reportPos);
            g_minimalFlushed = 1;
        }

        char errPath[MAX_PATH];
        if (!GetCrashLogPath(errPath, sizeof(errPath), ".log"))
            strcpy_s(errPath, sizeof(errPath), "kbee_crash.log"); // fallback
        HANDLE hFile = CreateFileA(
            errPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return; // minimal report already flushed above

        DWORD written;

        // Minimal report already built - mirror it into the timestamped file.
        // g_minimalFlushed was set above; do not re-set it here.
        if (g_reportPos > 0)
            WriteFile(hFile, g_crashBuf, g_reportPos, &written, NULL);

        // ================= Rich report (same file) ====================
        // The minimal report is already on disk; this pass continues at the
        // current file pointer, so the final file is minimal + rich. A hard
        // fault in this pass still leaves the minimal report intact.
        g_reportPos = 0;
        g_reportPos += sprintf(g_crashBuf + g_reportPos, "KBEE Game Error Capture\r\n");
        g_reportPos += sprintf(g_crashBuf + g_reportPos, "Caption: %s\r\n", caption ? caption : "(null)");
        g_reportPos += sprintf(g_crashBuf + g_reportPos, "Message: %s\r\n", text ? text : "(null)");
        if (g_reportPos < CRASH_BUF_SIZE - 200)
            g_reportPos += AppendCrashAnnotations(g_crashBuf + g_reportPos,
                CRASH_BUF_SIZE - g_reportPos);

        // (c) Per-section protection — same scheme as the VEH path.
        CRASH_SECTION("WriteGameContext",
            g_reportPos += WriteGameContext(g_crashBuf + g_reportPos,
                CRASH_BUF_SIZE - g_reportPos - 200, text));
        CRASH_SECTION("WriteLuaRegState",
            g_reportPos += WriteLuaRegState(g_crashBuf + g_reportPos,
                CRASH_BUF_SIZE - g_reportPos - 200));
        CRASH_SECTION("WriteCrashSnapshots",
            g_reportPos += WriteCrashSnapshots(g_crashBuf + g_reportPos,
                CRASH_BUF_SIZE - g_reportPos - 200));

        // Append game's own crash log (message.log) which has full exception detail
        if (g_reportPos < CRASH_BUF_SIZE - 5000) {
            __try {
                FILE* mlog = NULL;
                if (fopen_s(&mlog, ".\\logs\\message.log", "rb") == 0 && mlog) {
                    fseek(mlog, 0, SEEK_END);
                    long fsize = ftell(mlog);
                    long tailStart = (fsize > 4000) ? fsize - 4000 : 0;
                    fseek(mlog, tailStart, SEEK_SET);
                    long toRead = fsize - tailStart;
                    if (toRead > 0 && g_reportPos < CRASH_BUF_SIZE - 5000) {
                        g_reportPos += sprintf(g_crashBuf + g_reportPos,
                            "\r\nGame message.log (tail %ld bytes):\r\n", toRead);
                        char* logBuf = g_crashBuf + g_reportPos;
                        int bytesRead = (int)fread(logBuf, 1,
                            toRead < (CRASH_BUF_SIZE - g_reportPos - 200) ? toRead : (CRASH_BUF_SIZE - g_reportPos - 200), mlog);
                        logBuf[bytesRead] = 0;
                        g_reportPos += bytesRead;
                    }
                    fclose(mlog);
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                g_reportPos += sprintf(g_crashBuf + g_reportPos,
                    "\r\n[message.log tail] failed (0x%08lX)\r\n", GetExceptionCode());
            }
        }

        if (g_reportPos > 0) {
            if (g_reportPos >= CRASH_BUF_SIZE) g_reportPos = CRASH_BUF_SIZE - 1;
            // Overwrite last-crash with the full rich report.
            FlushCrashLast(g_crashBuf, g_reportPos);
            WriteFile(hFile, g_crashBuf, g_reportPos, &written, NULL);
        }
        CloseHandle(hFile);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // Our own handler crashed — never silent (see VEH path comment).
        if (!g_minimalFlushed) {
            static char msg[80];
            int n = sprintf(msg, "KBEE %s handler failed pre-minimal (0x%08lX)\r\n", "MessageBox", GetExceptionCode());
            // Truncate + write + flush via the pre-opened handle (heap-free) —
            // ensures the last-crash file holds ONLY the failure marker.
            FlushCrashLast(msg, n);
        }
    }
}

static void OnMessageBoxA(LPCSTR text, LPCSTR caption, UINT uType) {
    (void)uType;
    CallbackEnter("MessageBoxA");
    // Dedup: the same "Application aborted!" popup was already captured by the
    // abort callback (which fires at the game's unified abort entry, before the popup).
    if (!(g_abortCaptured && caption && strstr(caption, "Application aborted!"))) {
        // Guard the shared static report buffer against a concurrent VEH/abort
        // report on another thread (MessageBox callbacks are not otherwise
        // serialized with the crash paths).
        if (InterlockedExchange(&g_inHandler, 1)) {
            CallbackLeave();
            return;
        }
        WriteGameErrorReport(text ? text : "(null)", caption ? caption : "(null)");
        InterlockedExchange(&g_inHandler, 0);
    }
    CallbackLeave();
}

static void OnMessageBoxW(LPCWSTR text, LPCWSTR caption, UINT uType) {
    (void)uType;
    CallbackEnter("MessageBoxW");
    char textBuf[1024] = {0}, captionBuf[256] = {0};
    if (text) WideCharToMultiByte(CP_ACP, 0, text, -1, textBuf, sizeof(textBuf), NULL, NULL);
    if (caption) WideCharToMultiByte(CP_ACP, 0, caption, -1, captionBuf, sizeof(captionBuf), NULL, NULL);
    if (!(g_abortCaptured && captionBuf[0] && strstr(captionBuf, "Application aborted!"))) {
        // Guard the shared static report buffer (see OnMessageBoxA).
        if (InterlockedExchange(&g_inHandler, 1)) {
            CallbackLeave();
            return;
        }
        WriteGameErrorReport(textBuf, captionBuf);
        InterlockedExchange(&g_inHandler, 0);
    }
    CallbackLeave();
}

// ---------------------------------------------------------------------------
// Config reader — reads kbee_crashlog.ini from the DLL directory
// ---------------------------------------------------------------------------
static void ReadCrashlogConfig() {
    char iniPath[MAX_PATH];
    GetModuleFileNameA(g_thisModule, iniPath, MAX_PATH);
    char* lastSlash = strrchr(iniPath, '\\');
    if (!lastSlash) return;
    strcpy_s(lastSlash + 1, MAX_PATH - (lastSlash - iniPath + 1), "kbee_crashlog.ini");

    FILE* f = nullptr;
    if (fopen_s(&f, iniPath, "r") != 0 || !f) return;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == ';' || line[0] == '#' || line[0] == '\n' || line[0] == '\r')
            continue;
        char key[64] = {0}, value[64] = {0};
        if (sscanf_s(line, "%63[^=]=%63s", key, (unsigned)sizeof(key), value, (unsigned)sizeof(value)) < 2)
            continue;
        if (_stricmp(key, "log_level") == 0) {
            g_logLevel = atoi(value);
        } else if (_stricmp(key, "full_memory_dump") == 0) {
            g_fullMemoryDump = atoi(value) != 0;
        }
    }
    fclose(f);
    KBLog("KBEE CrashLogger: config loaded (log_level=%d, full_memory_dump=%d)",
          g_logLevel, g_fullMemoryDump ? 1 : 0);
}

// ---------------------------------------------------------------------------
// Plugin entry point — called by kbse_core.dll (KBEE / editor variant) after
// loading this DLL via the KBEEPlugin_Load dispatch contract.
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) bool KBEEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("KBEE CrashLogger: KBEEPlugin_Load");

    // Save the interface for crash-time queries (GetLuaRegCrashState from VEH)
    g_intfc = intfc;

    // Record the thread that ran the plugin load — crash reports annotate the
    // crash thread as "== load-thread / main proxy" when they match.
    g_loadThreadId = GetCurrentThreadId();

    // Ensure the crash-report folder exists — each crash writes its own
    // timestamped file (kbee_crash\kbee_crash_YYYYMMDD_HHMMSS.log/.dmp), so
    // the old single-file overwrite cleanup is no longer needed.
    CreateDirectoryA("kbee_crash", NULL);
    // Pre-open the "last crash" file ONCE at load (heap is healthy here). Crash
    // handlers write the minimal report into this handle with raw WriteFile —
    // no heap, no locks — so a heap-corruption crash still leaves evidence on
    // disk even when opening a fresh timestamped file is impossible.
    g_hCrashLast = CreateFileA("kbee_crash\\kbee_crash_last.log", GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    KBLog("KBEE CrashLogger: last-crash file %s", g_hCrashLast != INVALID_HANDLE_VALUE ? "ready" : "FAILED");
    // Truncate game's message.log so old crash data doesn't bleed into new reports
    HANDLE hMsgLog = CreateFileA(".\\logs\\message.log", GENERIC_WRITE, FILE_SHARE_READ,
                                 NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hMsgLog != INVALID_HANDLE_VALUE) CloseHandle(hMsgLog);

    // Read config before installing anything
    ReadCrashlogConfig();

    // Resolve the HOST module base + size for game memory reads / frame hints.
    // NO filename-based detection: GetModuleHandle(NULL) returns the process's
    // main executable regardless of its name (editor.exe here), and the loaded
    // unpacked image is what the log-ring offsets below index into.
    g_kbExe = (HMODULE)GetModuleHandleA(NULL);
    if (g_kbExe) {
        g_kbBase = (BYTE*)g_kbExe;
        KBLog("KBEE CrashLogger: host exe at 0x%p", g_kbBase);
    } else {
        KBLog("KBEE CrashLogger: WARNING host exe module not found");
    }

    // Load dbghelp + psapi once (used by callstack / module list at crash time)
    InitHelpers();
    if (g_kbExe && g_pInfo) {
        KBSE_MODULEINFO mi;
        if (g_pInfo(GetCurrentProcess(), (HMODULE)g_kbExe, &mi, sizeof(mi)))
            g_kbSize = mi.SizeOfImage;
    }
    if (g_kbSize == 0) g_kbSize = 0x2FFFFF; // conservative fallback

    if (g_logLevel >= 1) {
        // --- Register CreateFileW callback (via core's centralized hook) ---
        if (intfc && intfc->RegisterCreateFileWCallback) {
            bool ok = intfc->RegisterCreateFileWCallback(CreateFileWCallback);
            KBLog("KBEE CrashLogger: CreateFileW callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBEE CrashLogger: RegisterCreateFileWCallback not available");
        }

        // --- Register CreateFileA callback (game uses ANSI for data files) ---
        if (intfc && intfc->RegisterCreateFileACallback) {
            bool ok = intfc->RegisterCreateFileACallback(CreateFileACallback);
            KBLog("KBEE CrashLogger: CreateFileA callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBEE CrashLogger: RegisterCreateFileACallback not available");
        }

        // --- Register game abort callback (authoritative controlled-abort cause) ---
        // Game-abort is a kb.exe-RVA hook that does NOT exist in the editor build.
        // kbee_crashlog runs only in the editor host, so treat it as N/A, not FAIL.
        if (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE) {
            KBLog("KBEE CrashLogger: game abort callback -> N/A (kb.exe-only hook)");
        } else if (intfc && intfc->RegisterGameAbortCallback) {
            bool ok = intfc->RegisterGameAbortCallback(OnGameAbort);
            KBLog("KBEE CrashLogger: game abort callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBEE CrashLogger: RegisterGameAbortCallback not available");
        }

        // --- Register real-time game log callback (Lua errors / warnings) ---
        // Same as game-abort: kb.exe-RVA hook, absent in the editor build.
        if (kbse_host::DetectHostVariant() == kbse_host::VariantKBEE) {
            KBLog("KBEE CrashLogger: game log callback -> N/A (kb.exe-only hook)");
        } else if (intfc && intfc->RegisterGameLogCallback) {
            bool ok = intfc->RegisterGameLogCallback(OnGameLog);
            KBLog("KBEE CrashLogger: game log callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBEE CrashLogger: RegisterGameLogCallback not available");
        }

        // --- Register MessageBox callbacks (core owns the user32 hooks) ---
        if (intfc && intfc->RegisterMessageBoxACallback) {
            bool ok = intfc->RegisterMessageBoxACallback(OnMessageBoxA);
            KBLog("KBEE CrashLogger: MessageBoxA callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBEE CrashLogger: RegisterMessageBoxACallback not available");
        }
        if (intfc && intfc->RegisterMessageBoxWCallback) {
            bool ok = intfc->RegisterMessageBoxWCallback(OnMessageBoxW);
            KBLog("KBEE CrashLogger: MessageBoxW callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBEE CrashLogger: RegisterMessageBoxWCallback not available");
        }
    } else {
        KBLog("KBEE CrashLogger: log_level=0, file tracking disabled");
    }

    // --- Install VEH (always, even at log_level=0) ---
    AddVectoredExceptionHandler(1, KBSEVectoredHandler);
    KBLog("KBEE CrashLogger: VEH installed, crash reports go to kbee_crash\\kbee_crash_<timestamp>");
    return true;
}

// ---------------------------------------------------------------------------
// DllMain
// ---------------------------------------------------------------------------
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_thisModule = hModule;
    }
    return TRUE;
}

// ---------------------------------------------------------------------------
// Refusal stub for the GAME (KB) load path.
// This is an editor-only plugin. If it is ever placed into kbse\plugins and the
// core (under kb.exe) tries to load it via KBSEPlugin_Load, this stub returns
// false so it refuses to run as a game plugin — it can never be mistaken for a
// game crash logger. The real loader is KBEEPlugin_Load (editor dispatch).
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    (void)intfc;
    KBLog("KBEE CrashLogger: REFUSED to load via KBSE (editor-only plugin)");
    return false;
}
