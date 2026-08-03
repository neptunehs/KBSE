// kbse_crashlog.cpp — KBSE Crash Logger Plugin (Enhanced)
// Captures THREE crash paths:
//   1. Controlled game abort (game abort routine via core callback) — authoritative
//      crash cause that VEH and message.log both miss.
//   2. Vectored Exception Handler (VEH) for unhandled exceptions.
//   3. MessageBox popups (via core callbacks) — fallback for game error dialogs.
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
#include <dbghelp.h>
#include "kblog.h"
#include "PluginAPI.h"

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
// Discovered from the game binary (game memory layout).
// ---------------------------------------------------------------------------
// Game's internal ring-buffer log. Messages include:
// "LUA FILE %s LOAD ERROR", "atom [%s]: animation not found", etc.
// Each entry = 1024 bytes, 16 entries.
#define KBSE_OFFSET_LOG_BUFFER     0xC376C0
// Entry count (max 16).
#define KBSE_OFFSET_LOG_COUNT      0xC3BAC0
#define KBSE_LOG_ENTRY_SIZE        1024
#define KBSE_LOG_MAX_ENTRIES       16

// ---------------------------------------------------------------------------
// Configuration (from kbse_crashlog.ini)
// ---------------------------------------------------------------------------
//   log_level = 0  → VEH only, no file tracking (zero runtime overhead)
//   log_level = 1  → VEH + all callbacks (default)
static int g_logLevel = 1;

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

// KBSEInterface pointer — saved at KBSEPlugin_Load for crash-time queries
// (e.g. GetLuaRegCrashState from the VEH handler).
static const KBSEInterface* g_intfc = NULL;

// ---------------------------------------------------------------------------
// Real-time game log tail (last 32 formatted messages from the game log dispatcher)
// ---------------------------------------------------------------------------
#define GAMELOG_RING_SIZE 32
static char g_gameLogRing[GAMELOG_RING_SIZE][512];
static int  g_gameLogPos = 0;
static int  g_gameLogCount = 0;

// ---------------------------------------------------------------------------
// Crash report path — per-crash timestamped files in kbse_crash\ subfolder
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
        "kbse_crash\\kbse_crash_%04d%02d%02d_%02d%02d%02d%s",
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
    // kbse.log spam (every KBLog open/write/close pollutes the ring).
    if (strstr(narrow, ".pdb") || strstr(narrow, ".dbg") ||
        strstr(narrow, "kbse_crash") || strstr(narrow, "kbse.log"))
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
    if (!lpFileName) return false;
    char narrow[260];
    int n = WideCharToMultiByte(CP_ACP, 0, lpFileName, -1, narrow, 260, NULL, NULL);
    if (n > 0) TrackFilePath(narrow);
    return false;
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
    if (lpFileName) TrackFilePath(lpFileName);
    return false;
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
                char entry[1024] = {0};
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
                // kb.exe frames get a named-function hint using the binary's
                // VA convention (VA = RVA + image-base offset).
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
    char* buf = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 4096);
    if (!buf) return 0;
    int pos = 0;
    __try {
        if (g_intfc->GetLuaRegCrashState(buf, 4096)) {
            int n = sprintf(out + pos, "\r\nLua Registration State:\r\n%s\r\n", buf);
            if (n > 0) pos += n;
            if (pos >= outSize) pos = outSize - 1;
            out[pos] = 0;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { pos = 0; }
    HeapFree(GetProcessHeap(), 0, buf);
    return pos;
}

// ---------------------------------------------------------------------------
// Crash instruction context — hex window + known-function hint + heuristic
// ---------------------------------------------------------------------------
// Known functions (RVA relative to kb.exe base). Range-matched so a crash
// INSIDE a known function (e.g. the new-game Lua VM table-hash victim) is
// still identified by its enclosing function.
struct KnownFunc { DWORD rva; DWORD len; const char* label; };
static const KnownFunc g_knownFuncs[] = {
    { 0x440BA0, 0x100, "Lua VM table-hash — new-game crash victim" },
    { 0x41D950, 0x100, "REGISTER_FUNC (Lua C fn registration)" },
    { 0x403390, 0x100, "shared buffer pool realloc" },
    { 0x6BD990, 0x100, "script code grow path" },
    { 0x6BD910, 0x100, "script code grow path" },
    { 0x857B40, 0x100, "script code emitter" },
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

    // Known-function hint (RVA relative to kb.exe; only valid when EIP is in kb.exe)
    if (g_kbBase && eip >= (DWORD)(DWORD_PTR)g_kbBase && eip < (DWORD)(DWORD_PTR)g_kbBase + g_kbSize) {
        const char* known = KnownFunctionAtRva(eip - (DWORD)(DWORD_PTR)g_kbBase);
        pos += sprintf(out + pos, "  Known function: %s\r\n", known ? known : "unknown");
    } else {
        pos += sprintf(out + pos, "  Known function: unknown (EIP outside kb.exe)\r\n");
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

    __try {
        // ===================================================================
        // 1. Text crash report (kbse_crash\kbse_crash_<timestamp>.log)
        // ===================================================================
        char crashPath[MAX_PATH];
        if (!GetCrashLogPath(crashPath, sizeof(crashPath), ".log"))
            strcpy_s(crashPath, sizeof(crashPath), "kbse_crash.log"); // fallback
        HANDLE hFile = CreateFileA(
            crashPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

        if (hFile != INVALID_HANDLE_VALUE) {
            const int BUF_SIZE = 32768;
            // HeapAlloc — never use stack buffers in a VEH handler;
            // the stack may be corrupted or exhausted.
            char* buf = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BUF_SIZE);
            char* reason = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 1024);
            if (buf) {
                int pos = 0;

                // ---- Header & exception info ----
                if (reason) {
                    sprintf(reason, "Unhandled exception 0x%08lX at 0x%p",
                        ep->ExceptionRecord->ExceptionCode,
                        ep->ExceptionRecord->ExceptionAddress);
                    pos += sprintf(buf + pos, "KBSE Crash Report\r\n");
                    pos += sprintf(buf + pos, "Reason: %s\r\n", reason);
                } else {
                    pos += sprintf(buf + pos, "KBSE Crash Report\r\n");
                    pos += sprintf(buf + pos, "Reason: Unhandled exception 0x%08lX\r\n",
                        ep->ExceptionRecord->ExceptionCode);
                }
                pos += sprintf(buf + pos, "Exception Code:    0x%08lX\r\n",
                    ep->ExceptionRecord->ExceptionCode);
                pos += sprintf(buf + pos, "Exception Flags:    0x%lX\r\n",
                    ep->ExceptionRecord->ExceptionFlags);
                pos += sprintf(buf + pos, "Exception Address:  0x%p\r\n",
                    ep->ExceptionRecord->ExceptionAddress);
                pos += sprintf(buf + pos, "Number Parameters:  %lu\r\n",
                    ep->ExceptionRecord->NumberParameters);
                for (DWORD i = 0; i < ep->ExceptionRecord->NumberParameters && i < EXCEPTION_MAXIMUM_PARAMETERS; i++) {
                    pos += sprintf(buf + pos, "  Param[%lu]:        0x%p\r\n",
                        i, (void*)ep->ExceptionRecord->ExceptionInformation[i]);
                }

                // ---- Game context (conditional Lua/Mesh evidence only) ----
                pos += WriteGameContext(buf + pos, BUF_SIZE - pos - 200, reason);

                // ---- Core's Lua registration state (v8 query) ----
                pos += WriteLuaRegState(buf + pos, BUF_SIZE - pos - 200);

                // ---- Registers + callstack ----
                pos += WriteRegisters(buf + pos, BUF_SIZE - pos - 200, ep->ContextRecord);
                pos += WriteCallstack(buf + pos, BUF_SIZE - pos - 200, ep->ContextRecord);

                // ---- Crash instruction context (EIP disassembly) ----
                if (ep->ContextRecord)
                    pos += WriteCrashDisasm(buf + pos, BUF_SIZE - pos - 200,
                                            (DWORD)ep->ContextRecord->Eip);

                // ---- Loaded module list with crash address marker ----
                pos += WriteModuleList(buf + pos, BUF_SIZE - pos - 200,
                    (DWORD)(DWORD_PTR)ep->ExceptionRecord->ExceptionAddress);

                DWORD written;
                WriteFile(hFile, buf, pos, &written, NULL);
                HeapFree(GetProcessHeap(), 0, buf);
            }
            if (reason) HeapFree(GetProcessHeap(), 0, reason);
            CloseHandle(hFile);
        }

        // ===================================================================
        // 2. Minidump (kbse_crash\kbse_crash_<timestamp>.dmp) via dbghelp.dll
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
                    strcpy_s(dumpPath, sizeof(dumpPath), "kbse_crash.dmp"); // fallback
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
                    pMiniDump(GetCurrentProcess(), GetCurrentProcessId(),
                              hDump, MiniDumpWithDataSegs, &mei, NULL, NULL);
                    CloseHandle(hDump);
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // If our own crash handler crashes, bail out silently.
    }

    InterlockedExchange(&g_inHandler, 0);
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------------------
// Game abort callback (via core) — authoritative crash cause
// ---------------------------------------------------------------------------
static void OnGameAbort(const char* message) {
    // Dedup: the same abort's "Application aborted!" popup must not re-report
    InterlockedExchange(&g_abortCaptured, 1);
    if (InterlockedExchange(&g_inHandler, 1)) return; // already handling (e.g. VEH)
    __try {
        const int BUF_SIZE = 32768;
        char* buf = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BUF_SIZE);
        if (buf) {
            int pos = 0;
            pos += sprintf(buf + pos, "KBSE Game Abort Report\r\n");
            pos += sprintf(buf + pos, "Reason: %s\r\n", message ? message : "(null)");

            // Game context (conditional Lua/Mesh evidence only)
            pos += WriteGameContext(buf + pos, BUF_SIZE - pos - 200, message);

            // Core's Lua registration state (v8 query)
            pos += WriteLuaRegState(buf + pos, BUF_SIZE - pos - 200);

            // Abort path has no exception context — capture the current one.
            // RtlCaptureContext captures the caller of this callback, whose
            // EBP chain leads back through the core dispatcher into the
            // game's abort caller (the true crash point).
            CONTEXT localCtx;
            RtlCaptureContext(&localCtx);
            pos += WriteRegisters(buf + pos, BUF_SIZE - pos - 200, &localCtx);
            pos += WriteCallstack(buf + pos, BUF_SIZE - pos - 200, &localCtx);
            pos += WriteModuleList(buf + pos, BUF_SIZE - pos - 200, 0);

            char abortPath[MAX_PATH];
            if (!GetCrashLogPath(abortPath, sizeof(abortPath), ".log"))
                strcpy_s(abortPath, sizeof(abortPath), "kbse_crash.log"); // fallback
            HANDLE hFile = CreateFileA(
                abortPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hFile != INVALID_HANDLE_VALUE) {
                DWORD written;
                WriteFile(hFile, buf, pos, &written, NULL);
                CloseHandle(hFile);
            }
            HeapFree(GetProcessHeap(), 0, buf);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // If our own handler crashes, bail out silently.
    }
    InterlockedExchange(&g_inHandler, 0);
}

// ---------------------------------------------------------------------------
// Real-time game log callback (via core) — Lua errors, warnings
// ---------------------------------------------------------------------------
static void OnGameLog(const char* message) {
    if (!message || !message[0]) return;
    strncpy_s(g_gameLogRing[g_gameLogPos], message, _TRUNCATE);
    g_gameLogPos = (g_gameLogPos + 1) % GAMELOG_RING_SIZE;
    if (g_gameLogCount < GAMELOG_RING_SIZE) g_gameLogCount++;
}

// ---------------------------------------------------------------------------
// MessageBox callbacks (via core) — fallback for game error popups
// ---------------------------------------------------------------------------
static void WriteGameErrorReport(const char* text, const char* caption) {
    char errPath[MAX_PATH];
    if (!GetCrashLogPath(errPath, sizeof(errPath), ".log"))
        strcpy_s(errPath, sizeof(errPath), "kbse_crash.log"); // fallback
    HANDLE hFile = CreateFileA(
        errPath, GENERIC_WRITE, FILE_SHARE_READ, NULL,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;

    const int BUF_SIZE = 16384;
    char* buf = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BUF_SIZE);
    if (!buf) { CloseHandle(hFile); return; }

    // Each crash gets its own timestamped file (CREATE_ALWAYS), so there is
    // no append-to-old-file logic — always write the header + context.
    int pos = sprintf(buf, "KBSE Game Error Capture\r\n");
    pos += sprintf(buf + pos, "Caption: %s\r\n", caption ? caption : "(null)");
    pos += sprintf(buf + pos, "Message: %s\r\n", text ? text : "(null)");
    pos += WriteGameContext(buf + pos, BUF_SIZE - pos - 200, text);

    // Core's Lua registration state (v8 query)
    pos += WriteLuaRegState(buf + pos, BUF_SIZE - pos - 200);

    // Append game's own crash log (message.log) which has full exception detail
    if (pos < BUF_SIZE - 5000) {
        FILE* mlog = NULL;
        if (fopen_s(&mlog, ".\\logs\\message.log", "rb") == 0 && mlog) {
            fseek(mlog, 0, SEEK_END);
            long fsize = ftell(mlog);
            long tailStart = (fsize > 4000) ? fsize - 4000 : 0;
            fseek(mlog, tailStart, SEEK_SET);
            long toRead = fsize - tailStart;
            if (toRead > 0 && pos < BUF_SIZE - 5000) {
                pos += sprintf(buf + pos, "\r\nGame message.log (tail %ld bytes):\r\n", toRead);
                char* logBuf = buf + pos;
                int bytesRead = (int)fread(logBuf, 1, toRead < (BUF_SIZE - pos - 200) ? toRead : (BUF_SIZE - pos - 200), mlog);
                logBuf[bytesRead] = 0;
                pos += bytesRead;
            }
            fclose(mlog);
        }
    }

    DWORD written;
    WriteFile(hFile, buf, pos, &written, NULL);
    HeapFree(GetProcessHeap(), 0, buf);
    CloseHandle(hFile);
}

static void OnMessageBoxA(LPCSTR text, LPCSTR caption, UINT uType) {
    (void)uType;
    // Dedup: the same "Application aborted!" popup was already captured by the
    // abort callback (which fires at the abort routine entry, before the popup).
    if (g_abortCaptured && caption && strstr(caption, "Application aborted!")) return;
    WriteGameErrorReport(text ? text : "(null)", caption ? caption : "(null)");
}

static void OnMessageBoxW(LPCWSTR text, LPCWSTR caption, UINT uType) {
    (void)uType;
    char textBuf[1024] = {0}, captionBuf[256] = {0};
    if (text) WideCharToMultiByte(CP_ACP, 0, text, -1, textBuf, sizeof(textBuf), NULL, NULL);
    if (caption) WideCharToMultiByte(CP_ACP, 0, caption, -1, captionBuf, sizeof(captionBuf), NULL, NULL);
    if (g_abortCaptured && captionBuf[0] && strstr(captionBuf, "Application aborted!")) return;
    WriteGameErrorReport(textBuf, captionBuf);
}

// ---------------------------------------------------------------------------
// Config reader — reads kbse_crashlog.ini from the DLL directory
// ---------------------------------------------------------------------------
static void ReadCrashlogConfig() {
    char iniPath[MAX_PATH];
    GetModuleFileNameA(g_thisModule, iniPath, MAX_PATH);
    char* lastSlash = strrchr(iniPath, '\\');
    if (!lastSlash) return;
    strcpy_s(lastSlash + 1, MAX_PATH - (lastSlash - iniPath + 1), "kbse_crashlog.ini");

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
        }
    }
    fclose(f);
    KBLog("KBSE CrashLogger: config loaded (log_level=%d)", g_logLevel);
}

// ---------------------------------------------------------------------------
// Plugin entry point — called by kbse_core.dll after loading this DLL
// ---------------------------------------------------------------------------
extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("KBSE CrashLogger: KBSEPlugin_Load");

    // Save the interface for crash-time queries (GetLuaRegCrashState from VEH)
    g_intfc = intfc;

    // Ensure the crash-report folder exists — each crash writes its own
    // timestamped file (kbse_crash\kbse_crash_YYYYMMDD_HHMMSS.log/.dmp), so
    // the old single-file overwrite cleanup is no longer needed.
    CreateDirectoryA("kbse_crash", NULL);
    // Truncate game's message.log so old crash data doesn't bleed into new reports
    HANDLE hMsgLog = CreateFileA(".\\logs\\message.log", GENERIC_WRITE, FILE_SHARE_READ,
                                 NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hMsgLog != INVALID_HANDLE_VALUE) CloseHandle(hMsgLog);

    // Read config before installing anything
    ReadCrashlogConfig();

    // Resolve kb.exe module base + size for game memory reads / frame hints
    g_kbExe = GetModuleHandleA("kb.exe");
    if (!g_kbExe) g_kbExe = GetModuleHandleA("kbDarkside.exe");
    if (g_kbExe) {
        g_kbBase = (BYTE*)g_kbExe;
        KBLog("KBSE CrashLogger: kb.exe at 0x%p", g_kbBase);
    } else {
        KBLog("KBSE CrashLogger: WARNING kb.exe module not found");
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
            KBLog("KBSE CrashLogger: CreateFileW callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBSE CrashLogger: RegisterCreateFileWCallback not available");
        }

        // --- Register CreateFileA callback (game uses ANSI for data files) ---
        if (intfc && intfc->RegisterCreateFileACallback) {
            bool ok = intfc->RegisterCreateFileACallback(CreateFileACallback);
            KBLog("KBSE CrashLogger: CreateFileA callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBSE CrashLogger: RegisterCreateFileACallback not available");
        }

        // --- Register game abort callback (authoritative controlled-abort cause) ---
        if (intfc && intfc->RegisterGameAbortCallback) {
            bool ok = intfc->RegisterGameAbortCallback(OnGameAbort);
            KBLog("KBSE CrashLogger: game abort callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBSE CrashLogger: RegisterGameAbortCallback not available");
        }

        // --- Register real-time game log callback (Lua errors / warnings) ---
        if (intfc && intfc->RegisterGameLogCallback) {
            bool ok = intfc->RegisterGameLogCallback(OnGameLog);
            KBLog("KBSE CrashLogger: game log callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBSE CrashLogger: RegisterGameLogCallback not available");
        }

        // --- Register MessageBox callbacks (core owns the user32 hooks) ---
        if (intfc && intfc->RegisterMessageBoxACallback) {
            bool ok = intfc->RegisterMessageBoxACallback(OnMessageBoxA);
            KBLog("KBSE CrashLogger: MessageBoxA callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBSE CrashLogger: RegisterMessageBoxACallback not available");
        }
        if (intfc && intfc->RegisterMessageBoxWCallback) {
            bool ok = intfc->RegisterMessageBoxWCallback(OnMessageBoxW);
            KBLog("KBSE CrashLogger: MessageBoxW callback -> %s", ok ? "OK" : "FAIL");
        } else {
            KBLog("KBSE CrashLogger: RegisterMessageBoxWCallback not available");
        }
    } else {
        KBLog("KBSE CrashLogger: log_level=0, file tracking disabled");
    }

    // --- Install VEH (always, even at log_level=0) ---
    AddVectoredExceptionHandler(1, KBSEVectoredHandler);
    KBLog("KBSE CrashLogger: VEH installed, crash reports go to kbse_crash\\kbse_crash_<timestamp>");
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
