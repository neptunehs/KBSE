#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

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

        // Money limit check + 0x56: JLE +8 -> JMP +8 (a6==1 "set limit" branch)
        PatchJLEtoJMP(0x004948F6, 0x08);

        // Money limit check + 0x111: JLE +4 -> JMP +4 (a6==0 "set count" branch)
        PatchJLEtoJMP(0x004949B1, 0x04);
    }
    return TRUE;
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const void* kbse) {
    return true;
}
