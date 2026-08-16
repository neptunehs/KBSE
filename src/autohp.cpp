#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ---------------------------------------------------------------------------
// AutoHP — Force HP display ON in King's Bounty: Crossworlds
//
// Uses the centralized PeekMessageW hook (owned by core) to set the
// HP display flag every frame. No direct hooks, no conflicts.
// ---------------------------------------------------------------------------

#define HP_STATE_PTR_OFFSET 0x0179CA14
#define HP_FLAG_MASK         0x200

static BYTE* g_kbBase = NULL;

static void SetHPFlag() {
    DWORD* stateObj = *(DWORD**)(g_kbBase + HP_STATE_PTR_OFFSET);
    if (stateObj) {
        DWORD* flags = (DWORD*)((BYTE*)stateObj + 4);
        *flags |= HP_FLAG_MASK;
    }
}

// ── PeekMessageW callback (called by core after real PeekMessageW) ──────────

static void OnPeekMessageW(LPMSG lpMsg, BOOL result) {
    (void)lpMsg;
    (void)result;
    SetHPFlag();
}

// ── Plugin entry ────────────────────────────────────────────────────────────

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("AutoHP: loading");

    g_kbBase = (BYTE*)GetModuleHandleA("kb.exe");
    if (!g_kbBase) {
        KBLog("AutoHP: ERROR — kb.exe not found");
        return false;
    }

    // Try setting flag once now (may fail if game not ready)
    SetHPFlag();

    // Register via core's centralized PeekMessageW hook — no direct hooks
    if (intfc->RegisterPeekMessageWCallback) {
        if (intfc->RegisterPeekMessageWCallback(OnPeekMessageW)) {
            KBLog("AutoHP: PeekMessageW callback registered");
        } else {
            KBLog("AutoHP: WARNING callback registration failed");
        }
    } else {
        KBLog("AutoHP: WARNING RegisterPeekMessageWCallback not available");
    }

    KBLog("AutoHP: loaded");
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hModule);
    return TRUE;
}
