#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <cstdio>
#include <cstdlib>
#include "kblog.h"
#include "HookHelpers.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

static CRITICAL_SECTION g_lock;

static float    g_defaultSpeed  = 1.0f;
static float    g_multiplier    = 1.0f;
static float    g_speedUpStep   = 2.0f;
static float    g_speedDownStep = 2.0f;
static int      g_keySpeedUp    = VK_ADD;
static int      g_keySpeedDown  = VK_SUBTRACT;
static int      g_keyReset      = VK_END;
static int      g_modSpeedUp    = 0;    // modifier: 0=none, VK_SHIFT, VK_CONTROL, VK_MENU
static int      g_modSpeedDown  = 0;
static int      g_modReset      = 0;
static bool     g_active        = false;

static DWORD      g_tcBaseReal   = 0;
static DWORD      g_tcBaseFake   = 0;
static ULONGLONG  g_tc64BaseReal = 0;
static ULONGLONG  g_tc64BaseFake = 0;
static DWORD      g_tgtBaseReal  = 0;
static DWORD      g_tgtBaseFake  = 0;
static LONGLONG   g_qpcBaseReal  = 0;
static LONGLONG   g_qpcBaseFake  = 0;

static bool    g_loadingPaused   = false;

static volatile bool g_threadExit  = false;
static HANDLE        g_hotkeyThread = nullptr;
static HMODULE       g_thisModule   = nullptr;

// Real-function accessors (stored individually, not the interface pointer)
static DWORD     (*g_RealGetTickCount)() = nullptr;
static ULONGLONG (*g_RealGetTickCount64)() = nullptr;
static DWORD     (*g_RealtimeGetTime)() = nullptr;
static BOOL      (*g_RealQueryPerformanceCounter)(LARGE_INTEGER*) = nullptr;

// Arena auto-speed
static bool     g_bInArena         = false;
static float    g_arenaAutoSpeedUp  = 0.0f;
static bool     g_arenaAutoSpeedActive = false;
static Hook     g_hookArenaCtor;
static DWORD    g_addrArenaCtor    = 0;
static DWORD    g_arenaCtorTrampoline = 0;

static Hook     g_hookMapCtor;
static DWORD    g_addrMapCtor      = 0;
static DWORD    g_mapCtorTrampoline = 0;

#define KBSE_OFFSET_ARENA_CTOR   0xDC3E9
#define KBSE_OFFSET_MAP_CTOR     0x113DC0

static void ReadIniConfig() {
    char dllPath[MAX_PATH];
    GetModuleFileNameA(g_thisModule, dllPath, MAX_PATH);
    char* lastSlash = strrchr(dllPath, '\\');
    if (!lastSlash) return;
    strcpy_s(lastSlash + 1, MAX_PATH - (lastSlash - dllPath + 1), "battlespeed.ini");

    FILE* f = nullptr;
    if (fopen_s(&f, dllPath, "r") != 0 || !f) return;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == ';' || line[0] == '#' || line[0] == '\n' || line[0] == '\r')
            continue;

        char key[64] = {0}, value[64] = {0};
        if (sscanf_s(line, "%63[^=]=%63s", key, (unsigned)sizeof(key), value, (unsigned)sizeof(value)) < 2)
            continue;

        if (_stricmp(key, "default_speed") == 0)        g_defaultSpeed  = (float)atof(value);
        else if (_stricmp(key, "speed_up_key") == 0)     g_keySpeedUp    = (int)strtol(value, nullptr, 0);
        else if (_stricmp(key, "speed_up_mod") == 0)     g_modSpeedUp    = (int)strtol(value, nullptr, 0);
        else if (_stricmp(key, "speed_up_step") == 0)    g_speedUpStep   = (float)atof(value);
        else if (_stricmp(key, "speed_down_key") == 0)   g_keySpeedDown  = (int)strtol(value, nullptr, 0);
        else if (_stricmp(key, "speed_down_mod") == 0)   g_modSpeedDown  = (int)strtol(value, nullptr, 0);
        else if (_stricmp(key, "speed_down_step") == 0)  g_speedDownStep = (float)atof(value);
        else if (_stricmp(key, "reset_key") == 0)        g_keyReset      = (int)strtol(value, nullptr, 0);
        else if (_stricmp(key, "reset_mod") == 0)        g_modReset      = (int)strtol(value, nullptr, 0);
        else if (_stricmp(key, "arenaautospeedup") == 0)  g_arenaAutoSpeedUp = (float)atof(value);
    }
    fclose(f);
}

static void InitBaseValues() {
    g_tcBaseReal  = g_tcBaseFake   = g_RealGetTickCount();
    g_tc64BaseReal = g_tc64BaseFake = g_RealGetTickCount64();
    g_tgtBaseReal = g_tgtBaseFake  = g_RealtimeGetTime();
    LARGE_INTEGER qpc;
    g_RealQueryPerformanceCounter(&qpc);
    g_qpcBaseReal = g_qpcBaseFake  = qpc.QuadPart;
}

static void SetMultiplier(float newMult, bool activate) {
    EnterCriticalSection(&g_lock);
    bool wasActive = g_active && !g_loadingPaused;
    float oldMult = g_multiplier;
    LeaveCriticalSection(&g_lock);

    DWORD tcReal = 0, tgtReal = 0;
    ULONGLONG tc64Real = 0;
    LONGLONG qpcReal = 0;
    if (wasActive) {
        tcReal   = g_RealGetTickCount();
        tc64Real = g_RealGetTickCount64();
        tgtReal  = g_RealtimeGetTime();
        LARGE_INTEGER qpc;
        g_RealQueryPerformanceCounter(&qpc);
        qpcReal = qpc.QuadPart;
    }

    EnterCriticalSection(&g_lock);
    if (wasActive) {
        g_tcBaseFake   += (DWORD)((tcReal   - g_tcBaseReal)   * (double)oldMult);
        g_tcBaseReal    = tcReal;
        g_tc64BaseFake += (ULONGLONG)((tc64Real - g_tc64BaseReal) * (double)oldMult);
        g_tc64BaseReal  = tc64Real;
        g_tgtBaseFake  += (DWORD)((tgtReal  - g_tgtBaseReal)  * (double)oldMult);
        g_tgtBaseReal   = tgtReal;
        g_qpcBaseFake  += (LONGLONG)((qpcReal - g_qpcBaseReal) * (double)oldMult);
        g_qpcBaseReal   = qpcReal;
    }
    g_multiplier    = newMult;
    g_active        = activate;
    g_loadingPaused = false;
    LeaveCriticalSection(&g_lock);
}

static void OnKeySpeedUp() {
    g_arenaAutoSpeedActive = false;
    float newMult = g_multiplier;
    if (!g_active || g_loadingPaused)
        newMult = g_defaultSpeed;
    newMult *= g_speedUpStep;
    KBLog("BattleSpeed: %.1fx -> %.1fx", g_multiplier, newMult);
    SetMultiplier(newMult, true);
}

static void OnKeySpeedDown() {
    g_arenaAutoSpeedActive = false;
    float newMult = g_multiplier;
    if (!g_active || g_loadingPaused)
        newMult = g_defaultSpeed;
    newMult /= g_speedDownStep;
    if (newMult < 0.01f) newMult = 0.01f;
    KBLog("BattleSpeed: %.1fx -> %.1fx", g_multiplier, newMult);
    SetMultiplier(newMult, true);
}

static void OnKeyReset() {
    g_arenaAutoSpeedActive = false;
    KBLog("BattleSpeed: reset %.1fx -> %.1fx", g_multiplier, g_defaultSpeed);

    EnterCriticalSection(&g_lock);
    float oldMult = g_multiplier;
    DWORD old_tcR = g_tcBaseReal, old_tcF = g_tcBaseFake;
    ULONGLONG old_64R = g_tc64BaseReal, old_64F = g_tc64BaseFake;
    DWORD old_tgtR = g_tgtBaseReal, old_tgtF = g_tgtBaseFake;
    LONGLONG old_qpcR = g_qpcBaseReal, old_qpcF = g_qpcBaseFake;
    LeaveCriticalSection(&g_lock);

    DWORD tReal  = g_RealGetTickCount();
    ULONGLONG t64Real = g_RealGetTickCount64();
    DWORD tgtReal = g_RealtimeGetTime();
    LARGE_INTEGER qpc;
    g_RealQueryPerformanceCounter(&qpc);
    LONGLONG qpcReal = qpc.QuadPart;

    EnterCriticalSection(&g_lock);
    g_tcBaseFake   = old_tcF + (DWORD)((tReal   - old_tcR)  * (double)oldMult);
    g_tcBaseReal   = tReal;
    g_tc64BaseFake = old_64F + (ULONGLONG)((t64Real - old_64R) * (double)oldMult);
    g_tc64BaseReal = t64Real;
    g_tgtBaseFake  = old_tgtF + (DWORD)((tgtReal - old_tgtR) * (double)oldMult);
    g_tgtBaseReal  = tgtReal;
    g_qpcBaseFake  = old_qpcF + (LONGLONG)((qpcReal - old_qpcR) * (double)oldMult);
    g_qpcBaseReal  = qpcReal;
    g_multiplier    = g_defaultSpeed;
    g_active        = true;
    g_loadingPaused = false;
    LeaveCriticalSection(&g_lock);
}

static void OnArenaExited() {
    EnterCriticalSection(&g_lock);
    g_bInArena = false;
    if (g_arenaAutoSpeedUp > 0.0f && g_arenaAutoSpeedActive) {
        g_arenaAutoSpeedActive = false;
        LeaveCriticalSection(&g_lock);
        OnKeyReset();
        KBLog("BattleSpeed: arena auto-speed restored to %.1fx", g_defaultSpeed);
        return;
    }
    LeaveCriticalSection(&g_lock);
}

// ── Centralized callbacks ──────────────────────────────────────────────────

static bool OnGetTickCount(DWORD realValue, DWORD* outValue) {
    if (!g_active || g_loadingPaused) return false;
    EnterCriticalSection(&g_lock);
    DWORD diff = realValue - g_tcBaseReal;
    *outValue = g_tcBaseFake + (DWORD)(diff * (double)g_multiplier);
    LeaveCriticalSection(&g_lock);
    return true;
}

static bool OnGetTickCount64(ULONGLONG realValue, ULONGLONG* outValue) {
    if (!g_active || g_loadingPaused) return false;
    EnterCriticalSection(&g_lock);
    *outValue = g_tc64BaseFake + (ULONGLONG)((realValue - g_tc64BaseReal) * (double)g_multiplier);
    LeaveCriticalSection(&g_lock);
    return true;
}

static bool OntimeGetTime(DWORD realValue, DWORD* outValue) {
    if (!g_active || g_loadingPaused) return false;
    EnterCriticalSection(&g_lock);
    *outValue = g_tgtBaseFake + (DWORD)((realValue - g_tgtBaseReal) * (double)g_multiplier);
    LeaveCriticalSection(&g_lock);
    return true;
}

static bool OnQueryPerformanceCounter(LARGE_INTEGER* lpCounter) {
    if (!g_active || g_loadingPaused) return false;
    EnterCriticalSection(&g_lock);
    lpCounter->QuadPart = g_qpcBaseFake + (LONGLONG)((lpCounter->QuadPart - g_qpcBaseReal) * (double)g_multiplier);
    LeaveCriticalSection(&g_lock);
    return true;
}

// ── Hotkey thread ──────────────────────────────────────────────────────────

static DWORD WINAPI HotkeyPollingThread(LPVOID) {
    KBLog("BattleSpeed: hotkey thread started");
    bool prevUp = false, prevDown = false, prevReset = false;

    while (!g_threadExit) {
        bool modUp    = g_modSpeedUp == 0   || (GetAsyncKeyState(g_modSpeedUp) & 0x8000) != 0;
        bool modDown  = g_modSpeedDown == 0 || (GetAsyncKeyState(g_modSpeedDown) & 0x8000) != 0;
        bool modReset = g_modReset == 0     || (GetAsyncKeyState(g_modReset) & 0x8000) != 0;
        bool curUp    = modUp    && (GetAsyncKeyState(g_keySpeedUp) & 0x8000) != 0;
        bool curDown  = modDown  && (GetAsyncKeyState(g_keySpeedDown) & 0x8000) != 0;
        bool curReset = modReset && (GetAsyncKeyState(g_keyReset) & 0x8000) != 0;

        if (curUp && !prevUp)    OnKeySpeedUp();
        if (curDown && !prevDown) OnKeySpeedDown();
        if (curReset && !prevReset) OnKeyReset();

        prevUp    = curUp;
        prevDown  = curDown;
        prevReset = curReset;

        Sleep(50);
    }

    KBLog("BattleSpeed: hotkey thread exiting");
    return 0;
}

// ── Arena constructor hook (game-internal, not a Win32 API) ────────────────

extern "C" void AcknowledgeArenaCtor() {
    if (!g_bInArena) {
        g_bInArena = true;
        KBLog("BattleSpeed: ARENA form created - battle started");
        if (g_arenaAutoSpeedUp > 0.0f) {
            g_arenaAutoSpeedActive = true;
            SetMultiplier(g_arenaAutoSpeedUp, true);
            KBLog("BattleSpeed: auto speed-up -> %.1fx", g_arenaAutoSpeedUp);
        }
    }
}

static void __declspec(naked) HookedArenaCtor() {
    __asm {
        push eax
        push ecx
        push edx
        call AcknowledgeArenaCtor
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_arenaCtorTrampoline]
    }
}

// ── Map form constructor hook (arena exit detection) ───────────────────────

extern "C" void AcknowledgeMapCtor() {
    if (g_bInArena) {
        OnArenaExited();
    }
}

static void __declspec(naked) HookedMapCtor() {
    __asm {
        push eax
        push ecx
        push edx
        call AcknowledgeMapCtor
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_mapCtorTrampoline]
    }
}

// ── Game-internal hooks only (timing hooks handled by core) ────────────────

static bool InstallGameHooks() {
    bool ok = true;

    HMODULE hKb = GetModuleHandleA("kb.exe");
    if (hKb) {
        g_addrArenaCtor = (DWORD)hKb + KBSE_OFFSET_ARENA_CTOR;
        if (g_hookArenaCtor.Install(g_addrArenaCtor, HookedArenaCtor)) {
            g_arenaCtorTrampoline = (DWORD)g_hookArenaCtor.trampoline;
            KBLog("BattleSpeed: Arena ctor hooked at 0x%X", g_addrArenaCtor);
        } else {
            KBLog("BattleSpeed: WARNING Arena ctor hook failed");
        }

        g_addrMapCtor = (DWORD)hKb + KBSE_OFFSET_MAP_CTOR;
        if (g_hookMapCtor.Install(g_addrMapCtor, HookedMapCtor)) {
            g_mapCtorTrampoline = (DWORD)g_hookMapCtor.trampoline;
            KBLog("BattleSpeed: Map ctor hooked at 0x%X", g_addrMapCtor);
        } else {
            KBLog("BattleSpeed: WARNING Map ctor hook failed");
        }
    } else {
        KBLog("BattleSpeed: WARNING kb.exe not found, game hooks skipped");
    }

    return ok;
}

static void UninstallGameHooks() {
    g_hookArenaCtor.Uninstall();
    g_hookMapCtor.Uninstall();
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kbse) {
    KBLog("BattleSpeed: KBSEPlugin_Load");
    InitializeCriticalSection(&g_lock);

    g_RealGetTickCount = kbse->RealGetTickCount;
    g_RealGetTickCount64 = kbse->RealGetTickCount64;
    g_RealtimeGetTime = kbse->RealtimeGetTime;
    g_RealQueryPerformanceCounter = kbse->RealQueryPerformanceCounter;
    ReadIniConfig();

    // Register timing callbacks (core owns the hooks)
    if (!kbse->RegisterGetTickCountCallback(OnGetTickCount))
        { KBLog("BattleSpeed: ERROR GetTickCount callback"); return false; }
    if (!kbse->RegisterGetTickCount64Callback(OnGetTickCount64))
        { KBLog("BattleSpeed: ERROR GetTickCount64 callback"); return false; }
    if (!kbse->RegistertimeGetTimeCallback(OntimeGetTime))
        { KBLog("BattleSpeed: ERROR timeGetTime callback"); return false; }
    if (!kbse->RegisterQueryPerformanceCounterCallback(OnQueryPerformanceCounter))
        { KBLog("BattleSpeed: ERROR QPC callback"); return false; }

    // Install game-internal hooks (arena/map ctor)
    if (!InstallGameHooks()) {
        KBLog("BattleSpeed: game hook install failed");
        return false;
    }

    InitBaseValues();

    if (g_defaultSpeed > 0.01f) {
        SetMultiplier(g_defaultSpeed, true);
        KBLog("BattleSpeed: active at %.1fx (default)", g_defaultSpeed);
    }

    KBLog("BattleSpeed: ready (up=0x%X down=0x%X reset=0x%X default=%.1f arenaup=%.1f)",
        g_keySpeedUp, g_keySpeedDown, g_keyReset, g_defaultSpeed, g_arenaAutoSpeedUp);

    g_threadExit = false;
    g_hotkeyThread = CreateThread(nullptr, 0, HotkeyPollingThread, nullptr, 0, nullptr);
    if (!g_hotkeyThread) {
        KBLog("BattleSpeed: ERROR thread create fail");
        UninstallGameHooks();
        return false;
    }

    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_thisModule = hModule;
        KBLog("BattleSpeed: DLL loaded");
    } else if (reason == DLL_PROCESS_DETACH) {
        DeleteCriticalSection(&g_lock);
        g_threadExit = true;
        if (g_hotkeyThread) {
            WaitForSingleObject(g_hotkeyThread, 1000);
            CloseHandle(g_hotkeyThread);
            g_hotkeyThread = nullptr;
        }
        UninstallGameHooks();
    }
    return TRUE;
}
