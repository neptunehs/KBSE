#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

// DLL adaptation version — the core (kbse_core / version.dll) version this
// plugin was built against. The core reads this via KBSEPlugin_AdaptVersion()
// and runs a unified startup version check. Keep in sync with KBSE_CORE_VERSION.
#define KBSE_DLL_ADAPT_VERSION 16

extern "C" __declspec(dllexport) unsigned int KBSEPlugin_AdaptVersion(void) {
    return KBSE_DLL_ADAPT_VERSION;
}

static void PatchJLEtoJMP(DWORD addr, BYTE expectedJleRel) {
    DWORD oldProtect;
    if (!VirtualProtect((LPVOID)addr, 2, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        return;
    }
    BYTE* p = (BYTE*)addr;
    if (p[0] == 0x7E && p[1] == expectedJleRel) {
        p[0] = 0xEB;
    }
    VirtualProtect((LPVOID)addr, 2, oldProtect, &oldProtect);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);

        // money-set function + 0x56: JLE +8 -> JMP +8 (a6==1 "set limit" branch)
        PatchJLEtoJMP(0x004948F6, 0x08);

        // money-set function + 0x111: JLE +4 -> JMP +4 (a6==0 "set count" branch)
        PatchJLEtoJMP(0x004949B1, 0x04);
    }
    return TRUE;
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const void* kbse) {
    return true;
}
