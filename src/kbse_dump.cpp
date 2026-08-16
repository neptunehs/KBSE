// kbse_dump.cpp — Dump plugin for KBSE
// Ports the F10 dump functionality from d3d9_proxy.cpp + d3d9_hooks.cpp
// into a standalone plugin using core's centralized D3D9 hooks.
//
// Self-installs (not via core):
//   - palette hook (game-specific)
//   - console hook (game-specific)
//   - WriteConsoleA hook (game-specific)
//
// Uses core's centralized hooks:
//   - CreateFileA callback (for .bma/.bsa tracking)
//   - D3D9 callbacks (EndScene, DIP, SetVertexShaderConstantF, etc.)

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d9.h>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <cstdarg>

#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// For PNG screenshot
#define STB_IMAGE_WRITE_IMPLEMENTATION
#include "stb_image_write.h"

// ── Forward declarations ──────────────────────────────────────────────────

// ====================================================================
// GLOBAL STATE (formerly KBSEDevice member variables)
// ====================================================================

// Shader constant snapshot (c0-c1023, 4 floats each)
static float g_shaderConstants[1024][4];

// Current D3D9 state tracking
static IDirect3DVertexBuffer9* g_currentStreamBuffer = NULL;
static UINT g_currentStreamOffset = 0;
static UINT g_currentStreamStride = 0;
static IDirect3DIndexBuffer9* g_currentIndices = NULL;
static IDirect3DVertexDeclaration9* g_currentDecl = NULL;
static IDirect3DBaseTexture9* g_currentTexture[8] = {0};

// Frame counters
static int g_frameCount = 0;
static int g_renderFrame = 0;
static int g_drawCallIdx = 0;
static int g_callLogIdx = 0;
static int g_callLogReg[4096];
static int g_callLogCount[4096];
static unsigned int g_lastFingerprint = 0;

// Recording state
static bool g_recording = false;
static bool g_keyDownF11 = false;

// Output files (opened at recording start, closed at recording stop)
static FILE* g_dumpFile = NULL;
static FILE* g_fpFile = NULL;
static FILE* g_constLogFile = NULL;
static FILE* g_paletteFile = NULL;
static FILE* g_vertexFile = NULL;

// Fingerprint entries
struct FpEnt { int s, v, r, dc, first, count; };
static FpEnt g_fpEntries[512];
static int g_fpCount = 0;
static int g_fpNextDc = 0;

// Palette tracking
static int g_lastPaletteStart = 0;
static int g_lastPaletteCount = 0;
static bool g_paletteValid = false;
static float g_paletteBuffer[1024][4];

// Model / texture tracking (from CreateFileA)
static char g_lastModelFile[260] = {0};
static int g_lastModelFileFrame = 0;

// Model name from the render model-name function (render hook) — accurate per-DIP model name
static char g_currentModelName[260] = {0};

static const char* GetCurrentModelName() {
    return g_currentModelName[0] ? g_currentModelName : g_lastModelFile;
}
static bool g_bmaDumping = false;
static char g_lastDdsPath[260] = {0};
static int g_lastDdsFrame = 0;
static char g_ddsRing[4][260];
static int g_ddsRingFrame[4] = {0,0,0,0};
static int g_ddsRingPos = 0;

// Pick / screenshot
static bool g_pickRequested = false;
static int g_pickCursorX = 0, g_pickCursorY = 0;
static int g_screenshotCount = 0;
static HWND g_hWnd = NULL;

// Click capture
static bool g_clickPending = false;
static int g_clickCursorX = 0, g_clickCursorY = 0;
static int g_clickCount = 0;
static int g_clickDipCount = 0;
struct ClickDipEntry {
    int dc; int stride; UINT vertex_count;
    int palette_start; int palette_count;
    int paletteDataCount;
    float paletteData[192];
    char model[260];
};
static ClickDipEntry g_clickDipEntries[4096];

// Shader dump counter
static int g_shaderDumpCount = 0;

// ── F10 polling thread (decoupled from EndScene) ────────────────────
static volatile LONG g_f10ToggleRequest = 0;
static HANDLE g_f10Thread = NULL;
static volatile LONG g_f10ThreadExit = 0;

static DWORD WINAPI F10PollThread(LPVOID) {
    bool prevDown = false;
    while (!g_f10ThreadExit) {
        bool down = (GetAsyncKeyState(VK_F10) & 0x8000) != 0;
        if (down && !prevDown) {
            InterlockedExchange(&g_f10ToggleRequest, 1);
        }
        prevDown = down;
        Sleep(80);
    }
    return 0;
}

// ====================================================================
// UTILITY FUNCTIONS
// ====================================================================

static void JsonEscapeStr(FILE* f, const char* str) {
    fputc('"', f);
    for (const char* p = str; *p; p++) {
        if (*p == '\\') fputs("\\\\", f);
        else if (*p == '"') fputs("\\\"", f);
        else if (*p == '\n') fputs("\\n", f);
        else if (*p == '\r') fputs("\\r", f);
        else if (*p == '\t') fputs("\\t", f);
        else fputc(*p, f);
    }
    fputc('"', f);
}

static void writeFloat(FILE* f, float v) {
    if (_isnan(v) || !_finite(v)) { fprintf(f, "null"); return; }
    fprintf(f, "%g", v);
}

static void writeMatrix(FILE* f, float* regs) {
    fprintf(f, "[");
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            if (i > 0 || j > 0) fprintf(f, ",");
            writeFloat(f, regs[i * 4 + j]);
        }
    }
    fprintf(f, "]");
}

static void DumpShader(IDirect3DVertexShader9* shader) {
    if (!shader) return;
    UINT size = 0;
    shader->GetFunction(NULL, &size);
    if (!size || size > 16384) return;
    DWORD* code = (DWORD*)malloc(size);
    if (!code) return;
    shader->GetFunction(code, &size);
    int tokens = size / 4;
    char buf[4096];
    int limit = tokens > 80 ? 80 : tokens;
    int pos = sprintf(buf, "VS %d tok:", tokens);
    for (int i = 0; i < limit && pos < 4000; i++)
        pos += sprintf(buf + pos, " %08X", code[i]);
    KBLog(buf);
    free(code);
}

// ====================================================================
// OUTPUT FILE MANAGEMENT
// ====================================================================

static void OpenDumpFiles() {
    g_dumpFile = fopen("kbse_dump.jsonl", "w");
    g_fpFile = fopen("kbse_fingerprints.jsonl", "w");
    g_constLogFile = fopen("kbse_constlog.jsonl", "w");
    g_paletteFile = fopen("kbse_palette.jsonl", "w");
    g_vertexFile = fopen("kbse_vertex.jsonl", "w");
    KBLog("DumpPlugin: output files opened");
}

static void FlushFingerprints() {
    if (!g_fpFile || g_fpCount == 0) return;
    for (int i = 0; i < g_fpCount; i++)
        fprintf(g_fpFile, "{\"s\":%d,\"vertex_count\":%d,\"r\":%d,\"dc\":%d,\"first_frame\":%d,\"count\":%d}\n",
            g_fpEntries[i].s, g_fpEntries[i].v, g_fpEntries[i].r,
            g_fpEntries[i].dc, g_fpEntries[i].first, g_fpEntries[i].count);
    fflush(g_fpFile);
}

static void CloseDumpFiles() {
    if (g_fpFile) { FlushFingerprints(); fclose(g_fpFile); g_fpFile = NULL; }
    if (g_dumpFile) { fclose(g_dumpFile); g_dumpFile = NULL; }
    if (g_constLogFile) { fclose(g_constLogFile); g_constLogFile = NULL; }
    if (g_paletteFile) { fclose(g_paletteFile); g_paletteFile = NULL; }
    if (g_vertexFile) { fclose(g_vertexFile); g_vertexFile = NULL; }
    KBLog("DumpPlugin: output files closed");
}

// ====================================================================
// Pick (F10 stop — screenshot at cursor)
// ====================================================================

static void DoPick(IDirect3DDevice9* device, int cursorX, int cursorY, int frame) {
    D3DDISPLAYMODE dm;
    if (FAILED(device->GetDisplayMode(0, &dm)) || dm.Width == 0 || dm.Height == 0) {
        KBLog("PICK: GetDisplayMode failed for frame %d", frame);
        return;
    }

    IDirect3DSurface9* offscreen = NULL;
    if (FAILED(device->CreateOffscreenPlainSurface(dm.Width, dm.Height, D3DFMT_A8R8G8B8, D3DPOOL_SYSTEMMEM, &offscreen, NULL)) || !offscreen) {
        KBLog("PICK: CreateOffscreenPlainSurface failed for frame %d", frame);
        return;
    }

    HRESULT hr = device->GetFrontBufferData(0, offscreen);
    if (FAILED(hr)) {
        KBLog("PICK: GetFrontBufferData failed (0x%08X) for frame %d", hr, frame);
        offscreen->Release();
        return;
    }

    D3DLOCKED_RECT lr;
    if (FAILED(offscreen->LockRect(&lr, NULL, D3DLOCK_READONLY))) {
        KBLog("PICK: LockRect failed for frame %d", frame);
        offscreen->Release();
        return;
    }

    // Save PNG
    char pngName[64];
    sprintf_s(pngName, "kbse_pick_%d.png", g_screenshotCount);

    BYTE* src = (BYTE*)lr.pBits;
    BYTE* rgbData = (BYTE*)malloc(dm.Width * dm.Height * 4);
    if (rgbData) {
        for (UINT y = 0; y < dm.Height; y++) {
            for (UINT x = 0; x < dm.Width; x++) {
                BYTE* s = src + y * lr.Pitch + x * 4;
                BYTE* d = rgbData + (y * dm.Width + x) * 4;
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = s[3];
            }
        }
        stbi_write_png(pngName, dm.Width, dm.Height, 4, rgbData, dm.Width * 4);
        free(rgbData);
    }

    // Convert cursor from screen coords to client coords
    POINT pt = { cursorX, cursorY };
    HWND hwnd = g_hWnd;
    if (!hwnd) hwnd = GetForegroundWindow();
    if (hwnd) {
        ScreenToClient(hwnd, &pt);
    }
    if (pt.x < 0) pt.x = 0;
    if (pt.y < 0) pt.y = 0;
    if (pt.x >= (LONG)dm.Width) pt.x = dm.Width - 1;
    if (pt.y >= (LONG)dm.Height) pt.y = dm.Height - 1;

    BYTE* p = (BYTE*)lr.pBits + pt.y * lr.Pitch + pt.x * 4;

    FILE* pf = fopen("kbse_pick.txt", "a");
    if (pf) {
        fprintf(pf, "frame=%d cursor=(%d,%d) client=(%d,%d) pixel=BGRA(0x%02X,0x%02X,0x%02X,0x%02X) png=%s\n",
            frame, cursorX, cursorY, pt.x, pt.y, p[0], p[1], p[2], p[3], pngName);
        fclose(pf);
    }

    offscreen->UnlockRect();
    g_screenshotCount++;
    KBLog("PICK: frame=%d cursor=(%d,%d) client=(%d,%d) png=%s", frame, cursorX, cursorY, pt.x, pt.y, pngName);
    offscreen->Release();
}

// ====================================================================
// Click capture (F11)
// ====================================================================

static void DoClickCapture(IDirect3DDevice9* device, int cursorX, int cursorY, int frame) {
    char fname[64];
    sprintf_s(fname, "kbse_click_%d.jsonl", g_clickCount);
    FILE* pf = fopen(fname, "w");
    if (!pf) {
        KBLog("CLICK: failed to open %s for frame %d", fname, frame);
        return;
    }

    POINT pt = { cursorX, cursorY };
    HWND hwnd = g_hWnd;
    if (!hwnd) hwnd = GetForegroundWindow();
    if (hwnd) {
        ScreenToClient(hwnd, &pt);
    }

    D3DDISPLAYMODE dm;
    bool haveDisplayMode = SUCCEEDED(device->GetDisplayMode(0, &dm)) && dm.Width > 0 && dm.Height > 0;
    if (haveDisplayMode) {
        if (pt.x < 0) pt.x = 0;
        if (pt.y < 0) pt.y = 0;
        if (pt.x >= (LONG)dm.Width) pt.x = dm.Width - 1;
        if (pt.y >= (LONG)dm.Height) pt.y = dm.Height - 1;
    } else {
        KBLog("CLICK: GetDisplayMode failed");
    }

    float depth = -1.0f;
    IDirect3DSurface9* depthStencil = NULL;
    D3DSURFACE_DESC depthDesc;
    bool haveDepthDesc = false;
    if (SUCCEEDED(device->GetDepthStencilSurface(&depthStencil)) && depthStencil) {
        if (SUCCEEDED(depthStencil->GetDesc(&depthDesc))) {
            haveDepthDesc = true;
        }
        D3DLOCKED_RECT lr;
        if (SUCCEEDED(depthStencil->LockRect(&lr, NULL, D3DLOCK_READONLY))) {
            UINT surfWidth = haveDepthDesc ? depthDesc.Width : (haveDisplayMode ? dm.Width : 0);
            UINT surfHeight = haveDepthDesc ? depthDesc.Height : (haveDisplayMode ? dm.Height : 0);
            if (surfWidth > 0 && surfHeight > 0) {
                int sx = pt.x;
                int sy = pt.y;
                if (sx < 0) sx = 0;
                if (sy < 0) sy = 0;
                if (sx >= (int)surfWidth) sx = (int)surfWidth - 1;
                if (sy >= (int)surfHeight) sy = (int)surfHeight - 1;

                int bpp = 4;
                if (haveDepthDesc && depthDesc.Format == D3DFMT_D16) {
                    bpp = 2;
                }

                BYTE* pDepth = (BYTE*)lr.pBits + sy * lr.Pitch + sx * bpp;
                if (haveDepthDesc && depthDesc.Format == D3DFMT_D16) {
                    WORD depthVal = *(WORD*)pDepth;
                    depth = depthVal / 65535.0f;
                } else {
                    DWORD depthVal = *(DWORD*)pDepth;
                    depth = (depthVal & 0xFFFFFF) / 16777215.0f;
                }
            }
            depthStencil->UnlockRect();
        }
        depthStencil->Release();
    }

    fprintf(pf, "{\n");
    fprintf(pf, "  \"type\": \"click\",\n");
    fprintf(pf, "  \"f\": %d,\n", frame);
    fprintf(pf, "  \"cursor\": [%d, %d],\n", cursorX, cursorY);
    fprintf(pf, "  \"depth\": ");
    if (depth < 0.0f) fprintf(pf, "null"); else fprintf(pf, "%g", depth);
    fprintf(pf, ",\n");
    fprintf(pf, "  \"model\": ");
    if (g_lastModelFile[0]) { JsonEscapeStr(pf, g_lastModelFile); }
    else { fprintf(pf, "null"); }
    fprintf(pf, ",\n");

    // Constants
    const int MAX_DUMP_GROUPS = 64;
    fprintf(pf, "  \"constants\": [\n");
    int constCount = 0;
    for (int g = 0; g < MAX_DUMP_GROUPS; g++) {
        int reg = g * 4;
        bool nz = false;
        for (int i = 0; i < 4 && !nz; i++)
            for (int j = 0; j < 4 && !nz; j++)
                if (g_shaderConstants[reg + i][j] != 0.0f) nz = true;
        if (!nz) continue;
        if (constCount > 0) fprintf(pf, ",\n");
        fprintf(pf, "    [");
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                if (i > 0 || j > 0) fprintf(pf, ",");
                writeFloat(pf, g_shaderConstants[reg + i][j]);
            }
        }
        fprintf(pf, "]");
        constCount++;
    }
    fprintf(pf, "\n  ],\n");

    // DIPs
    fprintf(pf, "  \"dips\": [\n");
    for (int i = 0; i < g_clickDipCount; i++) {
        if (i > 0) fprintf(pf, ",\n");
        ClickDipEntry& e = g_clickDipEntries[i];
        fprintf(pf, "    {\"dc\":%d,\"stride\":%d,\"vertex_count\":%d", e.dc, e.stride, e.vertex_count);
        if (e.palette_count > 0) {
            fprintf(pf, ",\"palette_start\":%d,\"palette_count\":%d", e.palette_start, e.palette_count);
            if (e.paletteDataCount > 0) {
                fprintf(pf, ",\"palette_data\":[");
                for (int k = 0; k < e.paletteDataCount; k++) {
                    if (k > 0) fprintf(pf, ",");
                    writeFloat(pf, e.paletteData[k]);
                }
                fprintf(pf, "]");
            }
        }
        if (e.model[0]) {
            fprintf(pf, ",\"model\":");
            JsonEscapeStr(pf, e.model);
        }
        fprintf(pf, "}");
    }
    fprintf(pf, "\n  ]\n");
    fprintf(pf, "}\n");
    fclose(pf);

    g_clickCount++;
    KBLog("CLICK: frame=%d cursor=(%d,%d) depth=%g last_model=%s dips=%d file=%s",
        frame, cursorX, cursorY, depth, g_lastModelFile, g_clickDipCount, fname);
}

// ====================================================================
// Palette buffer hook (palette hook, ported from d3d9_proxy.cpp)
// ====================================================================

static void* g_addr6D1670 = NULL;
static BYTE g_orig6D1670[14];
static void Hooked_6D1670(); // forward decl

static void WriteHook14(void* target, void* hook) {
    DWORD old;
    VirtualProtect(target, 14, PAGE_EXECUTE_READWRITE, &old);
    BYTE redirect[14];
    redirect[0] = 0x68;
    *(DWORD*)(redirect + 1) = (DWORD)hook;
    redirect[5] = 0xC3;
    memset(redirect + 6, 0x90, 8);
    memcpy(target, redirect, 14);
    VirtualProtect(target, 14, old, &old);
}

static void DumpPaletteBuffer(void* pThis) {
    if (!pThis) return;
    FILE* f = fopen("kbse_palette_raw.jsonl", "a");
    if (!f) return;
    int* palettePtr = *(int**)((char*)pThis + 0x14);
    if (!palettePtr || (int)palettePtr < 0x10000) { fclose(f); return; }
    fprintf(f, "{\"f\":%d,\"data\":[", g_frameCount);
    for (int k = 0; k < 192; k++) {
        if (k > 0) fprintf(f, ",");
        float v = ((float*)palettePtr)[k];
        if (_isnan(v) || !_finite(v)) fprintf(f, "null");
        else fprintf(f, "%g", v);
    }
    fprintf(f, "]}\n");
    fclose(f);
    KBLog("PALETTE_RAW: frame=%d pThis=%p ptr=%p", g_frameCount, pThis, palettePtr);
}

static void OnHooked6D1670(void* pThis, void* animSystem) {
    DWORD old;
    VirtualProtect(g_addr6D1670, 14, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_addr6D1670, g_orig6D1670, 14);
    VirtualProtect(g_addr6D1670, 14, old, &old);
    __asm {
        mov ecx, pThis
        mov eax, animSystem
        push eax
        call dword ptr [g_addr6D1670]
    }
    WriteHook14(g_addr6D1670, Hooked_6D1670);
    static int dumpCount = 0;
    if (dumpCount < 3) { dumpCount++; DumpPaletteBuffer(pThis); }
}

__declspec(naked) static void Hooked_6D1670() {
    __asm {
        push [esp+4]
        push ecx
        call OnHooked6D1670
        add esp, 8
        ret 4
    }
}

static void InstallPaletteHook() {
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) { KBLog("PALETTE: kb.exe not found"); return; }
    g_addr6D1670 = (void*)((BYTE*)kbExe + 0x002D1670);
    DWORD old;
    VirtualProtect(g_addr6D1670, 14, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_orig6D1670, g_addr6D1670, 14);
    VirtualProtect(g_addr6D1670, 14, old, &old);
    WriteHook14(g_addr6D1670, Hooked_6D1670);
    KBLog("PALETTE: Hook 0x6D1670 installed at %p", g_addr6D1670);
}

// ====================================================================
// Console output hook (console hook, ported from d3d9_proxy.cpp)
// ====================================================================

static void* g_addr6CA430 = NULL;
static BYTE g_orig6CA430[5];

static void __cdecl HookedConsolePrint(const char* format, ...) {
    char buf[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);

    FILE* f = fopen("kbse_console.txt", "a");
    if (f) {
        fprintf(f, "[CONSOLE] %s\n", buf);
        fclose(f);
    }
}

static void InstallConsoleHook() {
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) { KBLog("CONSOLE: kb.exe not found"); return; }
    g_addr6CA430 = (void*)((BYTE*)kbExe + 0x2CA430);
    DWORD old;
    VirtualProtect(g_addr6CA430, 5, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_orig6CA430, g_addr6CA430, 5);
    BYTE jmp[5] = {0xE9};
    *(DWORD*)(jmp + 1) = (DWORD)HookedConsolePrint - (DWORD)g_addr6CA430 - 5;
    memcpy(g_addr6CA430, jmp, 5);
    VirtualProtect(g_addr6CA430, 5, old, &old);
    KBLog("CONSOLE: Hook 0x6CA430 installed at %p", g_addr6CA430);
}

// ====================================================================
// WriteConsoleA hook (ported from d3d9_proxy.cpp)
// ====================================================================

static BOOL (WINAPI *g_realWriteConsoleA)(HANDLE, const VOID*, DWORD, LPDWORD, LPVOID) = NULL;
static BYTE g_origWriteConsole[5];
static bool g_writeConsoleReentrant = false;

static BOOL WINAPI HookedWriteConsoleA(HANDLE hConsole, const VOID* lpBuffer, DWORD nChars, LPDWORD lpWritten, LPVOID lpReserved) {
    if (!g_writeConsoleReentrant && lpBuffer && nChars > 0) {
        g_writeConsoleReentrant = true;
        FILE* f = fopen("kbse_console.txt", "a");
        if (f) {
            fprintf(f, "[WCON] ");
            for (DWORD i = 0; i < nChars && i < 1023; i++) {
                char c = ((const char*)lpBuffer)[i];
                if (c >= 32 && c < 127) fputc(c, f);
                else if (c == '\n' || c == '\t' || c == '\r') fputc(c, f);
                else fputc('.', f);
            }
            fprintf(f, "\n");
            fclose(f);
        }
        g_writeConsoleReentrant = false;
    }
    return g_realWriteConsoleA(hConsole, lpBuffer, nChars, lpWritten, lpReserved);
}

static void InstallWriteConsoleHook() {
    HMODULE hKernel32 = GetModuleHandleA("kernel32.dll");
    if (!hKernel32) { KBLog("WCON: kernel32 not found"); return; }
    g_realWriteConsoleA = (BOOL (WINAPI*)(HANDLE, const VOID*, DWORD, LPDWORD, LPVOID))
        GetProcAddress(hKernel32, "WriteConsoleA");
    if (!g_realWriteConsoleA) { KBLog("WCON: WriteConsoleA not found"); return; }
    KBLog("WCON: WriteConsoleA at %p", g_realWriteConsoleA);

    DWORD old;
    VirtualProtect(g_realWriteConsoleA, 5, PAGE_EXECUTE_READWRITE, &old);
    memcpy(g_origWriteConsole, g_realWriteConsoleA, 5);
    BYTE jmp[5] = {0xE9};
    *(DWORD*)(jmp + 1) = (DWORD)HookedWriteConsoleA - (DWORD)g_realWriteConsoleA - 5;
    memcpy(g_realWriteConsoleA, jmp, 5);
    VirtualProtect(g_realWriteConsoleA, 5, old, &old);
    KBLog("WCON: hook installed");
}

// ====================================================================
// D3D9 CALLBACKS
// ====================================================================

// ── CreateFileA callback ────────────────────────────────────────────────
static bool DumpCreateFileACallback(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle)
{
    if (!lpFileName) return false;
    int len = lstrlenA(lpFileName);
    if (len < 4) return false;
    LPCSTR ext = lpFileName + len - 4;

    if (lstrcmpiA(ext, ".bma") == 0 || lstrcmpiA(ext, ".bsa") == 0 || lstrcmpiA(ext, ".kfs") == 0 || lstrcmpiA(ext, ".dds") == 0) {
        KBLog("FILE: %s", lpFileName);
        if (lstrcmpiA(ext, ".dds") == 0) {
            strcpy_s(g_lastDdsPath, lpFileName);
            g_lastDdsFrame = g_renderFrame;
            strcpy_s(g_ddsRing[g_ddsRingPos], lpFileName);
            g_ddsRingFrame[g_ddsRingPos] = g_renderFrame;
            g_ddsRingPos = (g_ddsRingPos + 1) % 4;
        }
        if (lstrcmpiA(ext, ".bma") == 0) {
            strcpy_s(g_lastModelFile, lpFileName);
            g_lastModelFileFrame = 0;
            FILE* mf = fopen("kbse_models.jsonl", "a");
            if (mf) {
                fprintf(mf, "{\"frame\":%d,\"event\":\"bma\",\"path\":", g_renderFrame);
                fprintf(mf, "\"%s\"}\n", lpFileName);
                fclose(mf);
            }
        }
    }
    return false; // Don't intercept, let the call pass through
}

// ── EndScene_Post callback ─────────────────────────────────────────────
static void DumpEndScenePost(IDirect3DDevice9* device) {
    g_frameCount++;
    g_renderFrame = g_frameCount;

    // F10 — Toggle recording (via polling thread flag)
    if (InterlockedExchange(&g_f10ToggleRequest, 0)) {
        g_recording = !g_recording;
        KBLog("DumpPlugin: Recording %s (frame %d)", g_recording ? "START" : "STOP", g_frameCount);

        if (g_recording) {
            OpenDumpFiles();
            remove("kbse_vertex.jsonl");
            remove("kbse_models.jsonl");
        } else {
            if (g_fpCount > 0) {
                FlushFingerprints();
                KBLog("DumpPlugin: Fingerprints written: %d unique", g_fpCount);
            }
            CloseDumpFiles();

            POINT pt;
            GetCursorPos(&pt);
            g_pickCursorX = pt.x;
            g_pickCursorY = pt.y;
            g_pickRequested = true;
        }
    }

    // F11 — Click capture (edge-triggered)
    bool keyDownF11 = (GetAsyncKeyState(VK_F11) & 0x8000) != 0;
    if (keyDownF11 && !g_keyDownF11) {
        POINT pt;
        GetCursorPos(&pt);
        g_clickCursorX = pt.x;
        g_clickCursorY = pt.y;
        g_clickPending = true;
    }
    g_keyDownF11 = keyDownF11;

    // Log constant map periodically
    if (g_frameCount <= 5 || g_frameCount % 240 == 0) {
        char map[1024] = {0};
        int pos = 0;
        pos += sprintf(map + pos, "F%d:", g_frameCount);
        int runStart = -1;
        for (int r = 0; r <= 1024; r++) {
            bool used = false;
            if (r < 1024) {
                for (int i = 0; i < 4; i++) {
                    if (g_shaderConstants[r][i] != 0.0f) { used = true; break; }
                }
            }
            if (used && runStart < 0) runStart = r;
            if (!used && runStart >= 0) {
                if (pos > 1000) { pos += sprintf(map + pos, "..."); break; }
                if (runStart == r - 1) pos += sprintf(map + pos, " c%d", runStart);
                else pos += sprintf(map + pos, " c%d-%d", runStart, r - 1);
                runStart = -1;
            }
        }
        KBLog(map);
    }

    // Frame-level dump (call log summary, WVP transforms)
    if (g_recording && g_dumpFile && g_callLogIdx > 0) {
        fprintf(g_dumpFile, "{\"f\":%d,\"constants\":%d", g_frameCount, g_callLogIdx);
        fprintf(g_dumpFile, ",\"transforms\":{");
        int wvpCount = 0;
        for (int s = 0; s < 3 && s * 4 < 1020; s++) {
            int reg = s * 4;
            bool allZero = true;
            for (int i = 0; i < 4 && allZero; i++)
                for (int j = 0; j < 4 && allZero; j++)
                    if (g_shaderConstants[reg + i][j] != 0.0f) allZero = false;
            if (allZero) continue;
            if (wvpCount > 0) fprintf(g_dumpFile, ",");
            const char* label = (s == 0) ? "w" : (s == 1) ? "v" : "p";
            fprintf(g_dumpFile, "\"%s\":", label);
            float flat[16];
            for (int i = 0; i < 4; i++)
                for (int j = 0; j < 4; j++)
                    flat[i * 4 + j] = g_shaderConstants[reg + i][j];
            writeMatrix(g_dumpFile, flat);
            wvpCount++;
        }
        fprintf(g_dumpFile, "}");
        fprintf(g_dumpFile, ",\"call_log\":[");
        for (int c = 0; c < g_callLogIdx; c++) {
            if (c > 0) fprintf(g_dumpFile, ",");
            fprintf(g_dumpFile, "[%d,%d]", g_callLogReg[c], g_callLogCount[c]);
        }
        fprintf(g_dumpFile, "]}\n");
        g_callLogIdx = 0;
    }

    // Process pick request (screenshot + cursor pixel)
    if (g_pickRequested) {
        g_pickRequested = false;
        DoPick(device, g_pickCursorX, g_pickCursorY, g_frameCount);
    }

    // Process click capture
    if (g_clickPending) {
        g_clickPending = false;
        DoClickCapture(device, g_clickCursorX, g_clickCursorY, g_frameCount);
    }

    // Reset per-frame DIP tracking
    g_drawCallIdx = 0;
    g_lastFingerprint = 0;
    g_paletteValid = false;
    g_lastPaletteStart = 0;
    g_lastPaletteCount = 0;
    g_clickDipCount = 0;

}

// ── DIP callback ───────────────────────────────────────────────────────
static bool DumpDIP(
    IDirect3DDevice9* device,
    D3DPRIMITIVETYPE* PrimitiveType, INT* BaseVertexIndex,
    UINT* MinVertexIndex, UINT* NumVertices,
    UINT* StartIndex, UINT* PrimitiveCount)
{
    if (!g_recording || !g_dumpFile) return false;

    // Track last model file association
    if (g_lastModelFile[0] && g_lastModelFileFrame == 0) {
        g_lastModelFileFrame = g_frameCount;
    }

    // Constant fingerprinting
    const int MAX_DUMP_GROUPS = 64;
    unsigned int fp = 0;
    int totalNonZero = 0;
    for (int reg = 0; reg < MAX_DUMP_GROUPS * 4; reg += 4) {
        bool nonZero = false;
        for (int i = 0; i < 4 && !nonZero; i++)
            for (int j = 0; j < 4 && !nonZero; j++)
                if (g_shaderConstants[reg + i][j] != 0.0f) nonZero = true;
        if (nonZero) {
            totalNonZero++;
            unsigned int* pf = (unsigned int*)&g_shaderConstants[reg][0];
            for (int k = 0; k < 16; k++) fp ^= pf[k] + (fp << 6) + (fp >> 2);
        }
    }

    if (totalNonZero > 0) {
        int dc = g_drawCallIdx++;
        if (fp == g_lastFingerprint) {
            fprintf(g_dumpFile, "{\"f\":%d,\"dc\":%d", g_frameCount, dc);
            if (g_paletteValid) fprintf(g_dumpFile, ",\"palette_start\":%d,\"palette_count\":%d", g_lastPaletteStart, g_lastPaletteCount);
            fprintf(g_dumpFile, ",\"model\":");
            JsonEscapeStr(g_dumpFile, GetCurrentModelName());
            fprintf(g_dumpFile, "}\n");
        } else {
            g_lastFingerprint = fp;
            int idx = -1;
            for (int i = 0; i < g_fpCount; i++) {
                if (g_fpEntries[i].s == (int)g_currentStreamStride && g_fpEntries[i].v == (int)*NumVertices && g_fpEntries[i].r == totalNonZero) {
                    idx = i; break;
                }
            }
            if (idx < 0 && g_fpCount < 512) {
                idx = g_fpCount++;
                g_fpEntries[idx].s = g_currentStreamStride;
                g_fpEntries[idx].v = *NumVertices;
                g_fpEntries[idx].r = totalNonZero;
                g_fpEntries[idx].dc = g_fpNextDc++;
                g_fpEntries[idx].first = g_frameCount;
                g_fpEntries[idx].count = 0;
            }
            if (idx >= 0) g_fpEntries[idx].count++;

            int nonZeroCount = 0;
            for (int g = 0; g < MAX_DUMP_GROUPS; g++) {
                int reg = g * 4;
                bool nz = false;
                for (int i = 0; i < 4 && !nz; i++)
                    for (int j = 0; j < 4 && !nz; j++)
                        if (g_shaderConstants[reg + i][j] != 0.0f) nz = true;
                if (nz) nonZeroCount++;
            }

            fprintf(g_dumpFile, "{\"f\":%d,\"dc\":%d,\"r\":%d", g_frameCount, dc, nonZeroCount);
            fprintf(g_dumpFile, ",\"stride\":%d", g_currentStreamStride);
            fprintf(g_dumpFile, ",\"vertex_count\":%d", *NumVertices);
            fprintf(g_dumpFile, ",\"g\":%d", (int)((ULONG_PTR)g_currentStreamBuffer & 0xFFFF) ^ (g_currentStreamStride << 8));
            if (g_paletteValid) {
                fprintf(g_dumpFile, ",\"palette_start\":%d,\"palette_count\":%d", g_lastPaletteStart, g_lastPaletteCount);
            }
            fprintf(g_dumpFile, ",\"model\":");
            JsonEscapeStr(g_dumpFile, GetCurrentModelName());
            fprintf(g_dumpFile, ",\"constants\":[");
            int first = 1;
            for (int g = 0; g < MAX_DUMP_GROUPS; g++) {
                int reg = g * 4;
                bool nz = false;
                for (int i = 0; i < 4 && !nz; i++)
                    for (int j = 0; j < 4 && !nz; j++)
                        if (g_shaderConstants[reg + i][j] != 0.0f) nz = true;
                if (!nz) continue;
                if (!first) fprintf(g_dumpFile, ","); first = 0;
                float flat[16];
                for (int i = 0; i < 4; i++)
                    for (int j = 0; j < 4; j++)
                        flat[i * 4 + j] = g_shaderConstants[reg + i][j];
                writeMatrix(g_dumpFile, flat);
            }
            fprintf(g_dumpFile, "]}\n");
        }
    }

    // Vertex data dump: only for NEW fingerprints, first 32 vertices
    if (g_paletteValid && g_currentStreamBuffer && g_currentIndices && *NumVertices > 0 && *NumVertices <= 65536 && g_vertexFile) {
        KBLog("VD_DUMP: frame=%d dc=%d vc=%d stride=%d", g_frameCount, g_drawCallIdx - 1, *NumVertices, g_currentStreamStride);
        FILE* vf = g_vertexFile;
        fprintf(vf, "{\"f\":%d,\"dc\":%d,\"stride\":%d,\"vertex_count\":%d,\"palette_start\":%d,\"palette_count\":%d",
            g_frameCount, g_drawCallIdx - 1, g_currentStreamStride, *NumVertices, g_lastPaletteStart, g_lastPaletteCount);
        fprintf(vf, ",\"model\":");
        JsonEscapeStr(vf, GetCurrentModelName());
        if (g_currentDecl) {
            D3DVERTEXELEMENT9 decl[33];
            UINT nElems = 0;
            if (SUCCEEDED(g_currentDecl->GetDeclaration(decl, &nElems))) {
                fprintf(vf, ",\"decl\":[");
                for (UINT di = 0; di < nElems && di < 32; di++) {
                    if (di > 0) fprintf(vf, ",");
                    fprintf(vf, "{\"stream\":%d,\"off\":%d,\"type\":%d,\"method\":%d,\"usage\":%d,\"idx\":%d}",
                        decl[di].Stream, decl[di].Offset, decl[di].Type, decl[di].Method, decl[di].Usage, decl[di].UsageIndex);
                }
                fprintf(vf, "]");
            }
        }
        BYTE* vbData = NULL;
        UINT lockSize = g_currentStreamStride * (*NumVertices > 16384 ? 16384 : *NumVertices);
        if (SUCCEEDED(g_currentStreamBuffer->Lock(g_currentStreamOffset, lockSize, (void**)&vbData, D3DLOCK_READONLY))) {
            BYTE* ibData = NULL;
            UINT idxCount = *PrimitiveCount * 3;
            UINT idxLockCount = idxCount > 65536 ? 65536 : idxCount;
            if (SUCCEEDED(g_currentIndices->Lock(0, idxLockCount * 2, (void**)&ibData, D3DLOCK_READONLY))) {
                fprintf(vf, ",\"tex0\":%u", (UINT)(ULONG_PTR)g_currentTexture[0]);
                fprintf(vf, ",\"vtx\":[");
                int s = g_currentStreamStride;
                for (UINT vi = 0; vi < *NumVertices; vi++) {
                    if (vi > 0) fprintf(vf, ",");
                    BYTE* raw = vbData + vi * s;
                    fprintf(vf, "\"");
                    for (int b = 0; b < s && b < 32; b++)
                        fprintf(vf, "%02X", raw[b]);
                    fprintf(vf, "\"");
                }
                fprintf(vf, "],\"idx\":[");
                for (UINT ii = 0; ii < idxCount; ii++) {
                    if (ii > 0) fprintf(vf, ",");
                    fprintf(vf, "%u", *(WORD*)(ibData + ii * 2));
                }
                fprintf(vf, "]}\n");
                g_currentIndices->Unlock();
            }
            g_currentStreamBuffer->Unlock();
        }
    }

    // Track DIP entry for click capture (unconditional)
    if (g_clickDipCount < 4096) {
        ClickDipEntry& e = g_clickDipEntries[g_clickDipCount++];
        e.dc = g_clickDipCount - 1;
        e.stride = g_currentStreamStride;
        e.vertex_count = *NumVertices;
        e.palette_start = g_lastPaletteStart;
        e.palette_count = g_lastPaletteCount;
        strcpy_s(e.model, sizeof(e.model), GetCurrentModelName());
        if (g_paletteValid && g_lastPaletteCount > 0) {
            int copyRegs = g_lastPaletteCount;
            if (copyRegs > 48) copyRegs = 48;
            memcpy(e.paletteData, &g_shaderConstants[g_lastPaletteStart][0], copyRegs * 4 * sizeof(float));
            e.paletteDataCount = copyRegs * 4;
        } else {
            e.paletteDataCount = 0;
        }
    }

    return false; // Don't skip — let real DIP execute
}

// ── SetVertexShaderConstantF_Post callback ─────────────────────────────
static void DumpVSCFPost(IDirect3DDevice9* device,
    UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount)
{
    if (!pConstantData) return;

    // Snapshot shader constants (always, for DIP correlation)
    if (StartRegister < 1024) {
        UINT count = Vector4fCount;
        if (StartRegister + count > 1024) count = 1024 - StartRegister;
        memcpy(&g_shaderConstants[StartRegister][0], pConstantData, count * 4 * sizeof(float));
    }

    // Track bone palette uploads (c48+)
    bool isPalette = (StartRegister >= 48 && Vector4fCount >= 3);
    if (isPalette) {
        if (!g_paletteValid || (int)Vector4fCount > g_lastPaletteCount) {
            g_lastPaletteStart = (int)StartRegister;
            g_lastPaletteCount = (int)Vector4fCount;
        }
        g_paletteValid = true;
        UINT copyCount = Vector4fCount;
        if (StartRegister + copyCount > 1024) copyCount = 1024 - StartRegister;
        memcpy(&g_paletteBuffer[StartRegister][0], pConstantData, copyCount * 4 * sizeof(float));
    }

    // Call log for frame dump
    if (g_recording && g_callLogIdx < 4096) {
        g_callLogReg[g_callLogIdx] = StartRegister;
        g_callLogCount[g_callLogIdx] = Vector4fCount;
        g_callLogIdx++;
    }

    // Full const value log (when recording)
    if (g_recording && g_constLogFile && Vector4fCount > 0) {
        fprintf(g_constLogFile, "{\"f\":%d,\"start\":%d,\"count\":%d,\"f_consts\":[", g_frameCount, StartRegister, Vector4fCount);
        int total = Vector4fCount * 4;
        for (int k = 0; k < total; k++) {
            if (k > 0) fprintf(g_constLogFile, ",");
            float v = pConstantData[k];
            if (_isnan(v) || !_finite(v)) fprintf(g_constLogFile, "null");
            else fprintf(g_constLogFile, "%g", v);
        }
        fprintf(g_constLogFile, "]");
        if (isPalette) fprintf(g_constLogFile, ",\"palette\":true");
        fprintf(g_constLogFile, "}\n");
    }

    // Dedicated palette log (c48+ uploads)
    if (isPalette && g_recording && g_paletteFile && Vector4fCount > 0) {
        int boneCount = Vector4fCount / 3;
        fprintf(g_paletteFile, "{\"f\":%d,\"start\":%d,\"count\":%d,\"bones\":%d,\"data\":[",
            g_frameCount, StartRegister, Vector4fCount, boneCount);
        int total = Vector4fCount * 4;
        for (int k = 0; k < total; k++) {
            if (k > 0) fprintf(g_paletteFile, ",");
            float v = pConstantData[k];
            if (_isnan(v) || !_finite(v)) fprintf(g_paletteFile, "null");
            else fprintf(g_paletteFile, "%g", v);
        }
        fprintf(g_paletteFile, "]}\n");
        fflush(g_paletteFile);
    }
}

// ── SetStreamSource_Post callback ──────────────────────────────────────
static void DumpSSPost(IDirect3DDevice9* device,
    UINT StreamNumber, IDirect3DVertexBuffer9* pStreamData, UINT OffsetInBytes, UINT Stride)
{
    if (StreamNumber == 0) {
        g_currentStreamBuffer = pStreamData;
        g_currentStreamOffset = OffsetInBytes;
        g_currentStreamStride = Stride;
    }
}

// ── SetIndices_Post callback ───────────────────────────────────────────
static void DumpSIPost(IDirect3DDevice9* device, IDirect3DIndexBuffer9* pIndexData) {
    g_currentIndices = pIndexData;
}

// ── SetVertexDeclaration_Post callback ─────────────────────────────────
static void DumpSVDPost(IDirect3DDevice9* device, IDirect3DVertexDeclaration9* pDecl) {
    g_currentDecl = pDecl;
}

// ── SetVertexShader_Post callback ──────────────────────────────────────
static void DumpSVSPost(IDirect3DDevice9* device, IDirect3DVertexShader9* pShader) {
    if (g_shaderDumpCount < 5 && pShader) {
        DumpShader(pShader);
        g_shaderDumpCount++;
    }
}

// ── mesh-loading callback (model filename tracking) ──────────────────
static void DumpSub828BB0Callback(const char* filename, void* meshPtr) {
    if (!filename) return;
    // Extract just the basename from the path
    const char* fname = filename;
    const char* sep = strrchr(filename, '\\');
    if (sep) fname = sep + 1;
    sep = strrchr(filename, '/');
    if (sep && sep > fname) fname = sep + 1;
    strcpy_s(g_lastModelFile, fname);
    (void)meshPtr;
    KBLog("DumpPlugin: Model loaded: %s", fname);
}

// ── render model-name callback (accurate per-mesh-render model name) ─────
static void DumpSub807C90Callback(const char* modelName, void* meshPtr) {
    (void)meshPtr;
    if (modelName && modelName[0]) {
        strncpy_s(g_currentModelName, sizeof(g_currentModelName), modelName, _TRUNCATE);
    } else {
        g_currentModelName[0] = '\0';
    }
}

// ====================================================================
// KBSEPlugin_Load — called by core version.dll
// ====================================================================
extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kbse) {
    KBLog("DumpPlugin: KBSEPlugin_Load called");

    if (!kbse) {
        KBLog("DumpPlugin: ERROR — null interface");
        return false;
    }

    // Clean output files for fresh session
    remove("kbse_vertex.jsonl");
    remove("kbse_models.jsonl");
    remove("kbse_console.txt");
    remove("kbse_pick.txt");
    remove("kbse_animlog.jsonl");

    // ── Register D3D9 callbacks with core ────────────────────────────
    // These use ONLY core hooks (no direct D3D9 hooks by dump plugin)

    if (kbse->RegisterEndScenePostCallback) {
        kbse->RegisterEndScenePostCallback(DumpEndScenePost);
    } else {
        KBLog("DumpPlugin: RegisterEndScenePostCallback not available");
    }

    if (kbse->RegisterDIPCallback) {
        kbse->RegisterDIPCallback(DumpDIP);
    } else {
        KBLog("DumpPlugin: RegisterDIPCallback not available");
    }

    if (kbse->RegisterSetVertexShaderConstantFPostCallback) {
        kbse->RegisterSetVertexShaderConstantFPostCallback(DumpVSCFPost);
    } else {
        KBLog("DumpPlugin: RegisterVSCFPostCallback not available");
    }

    if (kbse->RegisterSetStreamSourcePostCallback) {
        kbse->RegisterSetStreamSourcePostCallback(DumpSSPost);
    } else {
        KBLog("DumpPlugin: RegisterSSPostCallback not available");
    }

    if (kbse->RegisterSetIndicesPostCallback) {
        kbse->RegisterSetIndicesPostCallback(DumpSIPost);
    } else {
        KBLog("DumpPlugin: RegisterSIPostCallback not available");
    }

    if (kbse->RegisterSetVertexDeclarationPostCallback) {
        kbse->RegisterSetVertexDeclarationPostCallback(DumpSVDPost);
    } else {
        KBLog("DumpPlugin: RegisterSVDPostCallback not available");
    }

    if (kbse->RegisterSetVertexShaderPostCallback) {
        kbse->RegisterSetVertexShaderPostCallback(DumpSVSPost);
    } else {
        KBLog("DumpPlugin: RegisterSVSPostCallback not available");
    }

    // ── Register CreateFileA callback (via core) ─────────────────────
    if (kbse->RegisterCreateFileACallback) {
        kbse->RegisterCreateFileACallback(DumpCreateFileACallback);
    } else {
        KBLog("DumpPlugin: RegisterCreateFileACallback not available");
    }

    // ── Register mesh-loading callback (model filename tracking) ───────
    if (kbse->RegisterSub828BB0Callback) {
        kbse->RegisterSub828BB0Callback(DumpSub828BB0Callback);
        KBLog("DumpPlugin: mesh-loading callback registered");
    } else {
        KBLog("DumpPlugin: RegisterSub828BB0Callback not available");
    }

    // ── Register render model-name callback (per-mesh-render model name) ─
    if (kbse->RegisterSub807C90Callback) {
        kbse->RegisterSub807C90Callback(DumpSub807C90Callback);
        KBLog("DumpPlugin: render model-name callback registered");
    } else {
        KBLog("DumpPlugin: RegisterSub807C90Callback not available");
    }

    // ── Self-installed hooks (not via core) ──────────────────────────
    // Palette hook
    InstallPaletteHook();

    // Console hook
    InstallConsoleHook();

    // WriteConsoleA hook
    InstallWriteConsoleHook();

    // ── Start F10 polling thread ────────────────────────────────────
    g_f10Thread = CreateThread(NULL, 0, F10PollThread, NULL, 0, NULL);
    if (g_f10Thread) {
        KBLog("DumpPlugin: F10 polling thread started");
    } else {
        KBLog("DumpPlugin: WARNING F10 polling thread failed");
    }

    KBLog("DumpPlugin: KBSEPlugin_Load complete");
    return true;
}

// ====================================================================
// DllMain
// ====================================================================
BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        KBLog("DumpPlugin: DLL loaded");
    } else if (reason == DLL_PROCESS_DETACH) {
        CloseDumpFiles();
        // Signal F10 thread to exit and wait briefly
        InterlockedExchange(&g_f10ThreadExit, 1);
        if (g_f10Thread) {
            if (WaitForSingleObject(g_f10Thread, 500) == WAIT_TIMEOUT) {
                TerminateThread(g_f10Thread, 0);
            }
            CloseHandle(g_f10Thread);
            g_f10Thread = NULL;
        }
    }
    return TRUE;
}
