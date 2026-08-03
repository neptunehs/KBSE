#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include "kblog.h"
#include "PluginAPI.h"
#include "HookHelpers.h"


static HMODULE g_realVersionDll = NULL;
static HMODULE g_thisModule = NULL;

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

static HANDLE WINAPI HookedCreateFileW(
    LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    // Dispatch to all registered callbacks
    for (int i = 0; i < g_createFileWCallbackCount; i++) {
        HANDLE h = INVALID_HANDLE_VALUE;
        if (g_createFileWCallbacks[i](lpFileName, dwDesiredAccess, dwShareMode,
            lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
            hTemplateFile, &h))
        {
            return h;
        }
    }
    return RealCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                           lpSecurityAttributes, dwCreationDisposition,
                           dwFlagsAndAttributes, hTemplateFile);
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

static HANDLE WINAPI HookedCreateFileA(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    for (int i = 0; i < g_createFileACallbackCount; i++) {
        HANDLE h = INVALID_HANDLE_VALUE;
        if (g_createFileACallbacks[i](lpFileName, dwDesiredAccess, dwShareMode,
            lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes,
            hTemplateFile, &h))
        {
            return h;
        }
    }
    return RealCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                           lpSecurityAttributes, dwCreationDisposition,
                           dwFlagsAndAttributes, hTemplateFile);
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
// Forward declaration (defined in the lua_loader section)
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

// Once the game's handler dispatch (handler_dispatch) or the Lua registration
// wrapper (lua_reg_wrapper) has fired, ALL Lua registration is driven from those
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

// lua_reg_wrapper (the game's Lua registration wrapper) has fired. Declared here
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

// ── mesh_load hook (game mesh loading) ──────────────────────────────────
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
        KBLog("KBSE Core: mesh_load hook FAILED — no exe module");
        return false;
    }

    // mesh-loading function offset (relative to kb.exe base)
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x828BB0;
    KBLog("KBSE Core: mesh_load at 0x%X (base=0x%X)", addr, base);

    if (!g_hook828BB0.Install(addr, HookedSub828BB0)) {
        KBLog("KBSE Core: mesh_load hook INSTALL FAILED");
        return false;
    }

    g_real828BB0 = (Sub828BB0_t)g_hook828BB0.trampoline;
    g_meshHookInstalled = true;
    KBLog("KBSE Core: mesh_load hook installed");
    return true;
}

static bool RegisterSub828BB0Callback(KBSE_Sub828BB0_Callback callback) {
    if (!callback) return false;
    if (g_meshLoadCallbackCount >= MAX_CALLBACKS) return false;
    if (!Install828BB0Hook()) return false;
    g_meshLoadCallbacks[g_meshLoadCallbackCount++] = callback;
    KBLog("KBSE Core: mesh_load callback registered (total=%d)", g_meshLoadCallbackCount);
    return true;
}

// ── mesh_render hook (game mesh render) ──────────────────────────────────
// mesh_render at offset 0x407C90 in the game binary.
// Signature: unsigned int __fastcall mesh_render(void* a1, void* a2)
// a1 = render context, a2 = mesh descriptor (__m128*).
// Resolves mesh pointer to model name via model_hash_table hash table.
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
    // a1 = render context (scene node, same as render_scene_node's "this").
    // a2 = RenderEntry* (6× __m128 = 96 bytes), NOT Mesh_c*.
    // Resolution: a1 → *(a1+204) → ctx → *(ctx+536) → meshArray → meshArray[meshIndex] → meshPtr → hash table
    const char* resolvedName = NULL;
    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");

    if (kbExe && a1 && a2) {
        // Step 1: get scene context struct at a1+204 (same layout as render_scene_node's *(this+204))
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
                    // Step 5: look up meshPtr in model_hash_table hash table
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
        KBLog("KBSE Core: mesh_render hook FAILED — no exe module");
        return false;
    }

    // mesh_render function offset in the game binary
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x807C90;
    KBLog("KBSE Core: mesh_render at 0x%X (base=0x%X)", addr, base);

    if (!g_hook807C90.Install(addr, HookedSub807C90)) {
        KBLog("KBSE Core: mesh_render hook INSTALL FAILED");
        return false;
    }

    g_real807C90 = (Sub807C90_t)g_hook807C90.trampoline;
    g_807C90HookInstalled = true;
    KBLog("KBSE Core: mesh_render hook installed");
    return true;
}

static bool RegisterSub807C90Callback(KBSE_Sub807C90_Callback callback) {
    if (!callback) return false;
    if (g_renderCallbackCount >= MAX_CALLBACKS) return false;
    if (!Install807C90Hook()) return false;
    g_renderCallbacks[g_renderCallbackCount++] = callback;
    KBLog("KBSE Core: mesh_render callback registered (total=%d)", g_renderCallbackCount);
    return true;
}

// ── lua_loader hook (Lua loader) ──────────────────────────────────────────
// Global lua_State* pointer in the game's writable data section.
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
    // NOTE: The first arg from ECX at lua_loader entry is NOT a valid lua_State*.
    // lua_loader is a chunk loader, not a Lua API function. Do NOT use it as L.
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
        KBLog("KBSE Core: lua_loader hook FAILED — no exe module");
        return false;
    }

    // lua_loader function offset in the game binary
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x5CE270;
    KBLog("KBSE Core: lua_loader at 0x%X (base=0x%X)", addr, base);

    if (!g_hookLuaLoader.Install(addr, HookedLuaLoader_Sub5CE270)) {
        KBLog("KBSE Core: lua_loader hook INSTALL FAILED");
        return false;
    }

    g_luaLoaderTrampoline = (DWORD)g_hookLuaLoader.trampoline;
    g_luaLoaderHookInstalled = true;
    KBLog("KBSE Core: lua_loader hook installed");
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

// ── game_abort hook (game unified abort) ────────────────────────────────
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

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: game_abort hook FAILED — no exe module");
        return false;
    }

    // game abort function offset in the game binary. Use the offset as-is in
    // the base formula or the address underflows below the module.
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x69d1f0;
    KBLog("KBSE Core: game abort (game_abort) at 0x%X (base=0x%X)", addr, base);

    if (!g_hookAbort.Install(addr, HookedGameAbort)) {
        KBLog("KBSE Core: game_abort hook INSTALL FAILED");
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

    HMODULE kbExe = GetModuleHandleA("kb.exe");
    if (!kbExe) kbExe = GetModuleHandleA("kbDarkside.exe");
    if (!kbExe) {
        KBLog("KBSE Core: game_log_dispatch hook FAILED — no exe module");
        return false;
    }

    // game log dispatcher function offset in the game binary
    DWORD base = (DWORD)kbExe;
    DWORD addr = base - 0x400000 + 0x69d3f0;
    KBLog("KBSE Core: game log (game_log_dispatch) at 0x%X (base=0x%X)", addr, base);

    if (!g_hookGameLog.Install(addr, HookedGameLog)) {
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

// ── Game Lua init hook (v6+) ────────────────────────────────────────────
// Hooks lua_api_init, the Lua API initialization function.
// After all game registrations complete, adds our function to GAME. module.
#define GAME_LUA_INIT_OFFSET 0x1CE703  // xor ebx,ebx; push ebx; push eax; push ecx (5 abs bytes)
#define REGISTER_FUNC_OFFSET      0x41D950  // lua_register_cfn (core __fastcall)
#define REGISTER_WRAPPER_OFFSET   0x2999A0  // lua_reg_wrapper (wrapper __thiscall)
#define GAME_BASE_STRUCT_OFFSET  0x017A3F24 // game global struct pointer (baseStruct)

// Game's Lua handler dispatch (handler_dispatch): fires at known-safe points AFTER
// the Lua VM is fully initialized and the handler execution completes (startup,
// after save/load, gameplay events). Used as the safe trigger for Lua function
// registration instead of PeekMessageW (which fires at ARBITRARY points during
// VM teardown/recreation on new game). Verified signature:
//   _DWORD *__stdcall handler_dispatch(int a1, _DWORD *a2, LPCWCH eventName, int **a4)
//   → 4 stack args, callee cleans 16 bytes (retn 10h). eventName is WIDE.
#define HANDLER_DISPATCH_OFFSET 0x004CFE50 // handler_dispatch function offset

// Lua VM helper function offsets (__fastcall: ecx=vm_state, edx=param)
#define PUSH_STR_OFFSET   0x2BD0E0  // lua_push_str: push string at EDX onto VM stack
#define LOOKUP_OFFSET     0x2BD260  // lua_lookup: replace key at stack top with _G[key] (-10001)
#define TYPE_OFFSET       0x2BCBF0  // lua_type: return type tag of value at index EDX (-1=top)
#define POP_OFFSET        0x2BCA90  // lua_pop_edx: pop -EDX elements (EDX=-1 pops 1)

// Lua VM low-level helpers (ecx=vm_state directly, no internal-state dependency)
#define GET_ARG_COUNT_LL_OFFSET  0x2BCA80  // lua_get_arg_count: (ecx=vm_state) → eax = arg count
#define READ_STR_ARG_LL_OFFSET   0x2BCE90  // lua_read_str_arg: (ecx=vm_state, edx=index) → eax = char*
#define READ_NUM_ARG_LL_OFFSET   0x2BCE10  // lua_read_num_arg: (ecx=vm_state, edx=index) → eax = float

// Crash diagnostics — last validated mainGameObj (from ResolveVMState) and the
// lua_reg_wrapper fire count. Used to distinguish "registered during object rebuild"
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

// lua_reg_wrapper hook: the game's Lua function-registration
// wrapper. It is called ONLY from lua_api_init (Lua API init) on every VM
// rebuild (new game / save-load), never during gameplay / object construction
// — so flushing our registrations from it is safe BY CONSTRUCTION, unlike the
// PeekMessageW path which fired during VM teardown/recreation.
static Hook g_hookRegWrapper;
static DWORD g_regWrapperRegFn = 0; // base + REGISTER_FUNC_OFFSET; set on install
// vm_state captured from the game's own registration wrapper (lua_reg_wrapper) on each
// fire. This is the EXACT VM the game registers into at that moment — more reliable
// than ResolveVMState's global chain, which can be transiently invalid (stale
// mainGameObj) during game-object swap at lua_api_init time.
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

// Resolve VM state pointer from the game's global state struct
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
        // Correct path: baseStruct → mainGameObj → vmState (offsets identified by binary analysis)
        baseStruct = *(DWORD*)(base + GAME_BASE_STRUCT_OFFSET);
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
    DWORD regFn = base + REGISTER_FUNC_OFFSET;
    DWORD popFn = base + POP_OFFSET;

    // Register the whole saved set. HookedLuaInit resets g_luaInjected and
    // g_resolvedVMState on EVERY Lua init — the game resets its VM in place
    // (lua_api_init_alt + lua_api_init) on new game / save-load, so each flush here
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
    for (int i = 0; i < g_savedRegCount; i++) {
        DWORD entry[4] = { (DWORD)g_savedRegs[i].name, g_savedRegs[i].func, 0, 0 };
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
static void HealthCheckFrame() {
    if (++g_healthFrame % 60 != 0) return;
    __try {
        // Resolved-VM chain: the stack top must still be a usable pointer.
        // Guard the base pointer first (mirrors ResolveVMState) so a stale /
        // freed g_resolvedVMState can't fault before __try even matters; the
        // __try still covers the deref as a last resort.
        if (g_resolvedVMState && IsUsablePtr(g_resolvedVMState) &&
            !IsUsablePtr(*(DWORD*)(g_resolvedVMState + 8))) {
            KBLog("KBSE Core: HEALTH CHECK FAIL — resolved VM stack top invalid (0x%X)", g_resolvedVMState);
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
    DWORD getArgCount = base + GET_ARG_COUNT_LL_OFFSET;
    DWORD readStrArg = base + READ_STR_ARG_LL_OFFSET;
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
    g_disableLuaReg = GetPrivateProfileIntA("core", "disable_lua_reg", 0, ".\\kbse.ini") != 0;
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
    DWORD addr = base + GAME_LUA_INIT_OFFSET;
    KBLog("KBSE Core: Lua init at 0x%X, hooking", addr);
    if (!g_hookLuaInit.Install(addr, HookedLuaInit)) {
        KBLog("KBSE Core: FAILED to hook Lua init");
        return false;
    }
    g_luaInitTrampoline = (DWORD)g_hookLuaInit.trampoline;
    g_luaInitHooked = true;
    KBLog("KBSE Core: Lua init hook installed");
    return true;
}

// ── Reg wrapper hook (lua_reg_wrapper) — safe-by-construction Lua registration ──
// The game's own Lua function-registration wrapper: called ONLY from
// lua_api_init (Lua API init) during VM rebuild on new game / save-load, never
// during gameplay. Hooking it puts our registration at the game's own safe
// registration point (same call convention, same VM lifetime window) instead
// of the PeekMessageW message pump, which fired at arbitrary points during VM
// teardown/recreation and caused the random new-game crashes.
static void OnRegWrapperFire() {
    g_wrapperFired = true; // permanently disable the PeekMessageW fallback
    g_regWrapperCallCount++; // crash diagnostics: lua_reg_wrapper fire count
    KBLog("KBSE Core: reg wrapper fired (lua_reg_wrapper)");
    __try {
        // Prefer the wrapper's own vm_state (the exact VM the game registers into)
        // as the flush target. Bypasses ResolveVMState's global chain, which can be
        // transiently invalid during game-object swap at lua_api_init time — a stale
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

// lua_reg_wrapper: __thiscall(ecx=this, stack=[table, entry]) → vm_state = *this.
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
        call dword ptr [g_regWrapperRegFn]   ; lua_register_cfn, retn 8 cleans its own 8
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
    DWORD addr = base + REGISTER_WRAPPER_OFFSET;
    KBLog("KBSE Core: reg wrapper (lua_reg_wrapper) at 0x%X, hooking", addr);
    // Set the REGISTER_FUNC target BEFORE Install: if the game fires the hook
    // in the window between Install() and this assignment, HookedRegWrapper
    // would call [g_regWrapperRegFn] = 0 (NULL call-through AV). With the
    // target pre-set, a mid-install fire performs the game's own registration
    // (the replicated body) exactly as the original would.
    g_regWrapperRegFn = base + REGISTER_FUNC_OFFSET;
    if (!g_hookRegWrapper.Install(addr, HookedRegWrapper)) {
        g_regWrapperRegFn = 0; // roll back so a later retry can re-attempt
        KBLog("KBSE Core: FAILED to hook reg wrapper");
        return false;
    }
    KBLog("KBSE Core: reg wrapper hook installed");
    return true;
}

// ── Handler dispatch hook (handler_dispatch) — safe Lua registration trigger ──
// This hook replaces PeekMessageW as the driver for PostLuaInitReg. handler_dispatch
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
// eventName is a WIDE string (LPCWCH per handler_dispatch's signature).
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

// handler_dispatch is __stdcall with 4 stack args (a1, a2, eventName, a4), callee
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
    DWORD addr = base - 0x400000 + HANDLER_DISPATCH_OFFSET; // base + function offset
    KBLog("KBSE Core: handler dispatch (handler_dispatch) at 0x%X, hooking", addr);
    if (!g_hookHandlerDispatch.Install(addr, HookedHandlerDispatch)) {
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
    snprintf(pluginDir + strlen(pluginDir), MAX_PATH - strlen(pluginDir), "\\kbse\\plugins");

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
        _KBSEPlugin_Load loadFn = (_KBSEPlugin_Load)GetProcAddress(hPlugin, "KBSEPlugin_Load");
        if (loadFn) {
            static KBSEInterface intfc;
            ZeroMemory(&intfc, sizeof(intfc));
            intfc.kbseVersion = 8;
            intfc.runtimeVersion = 1;
            intfc.QueryInterface = NULL;
            intfc.GetPluginHandle = NULL;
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

            // mesh_load mesh loading callback
            intfc.RegisterSub828BB0Callback = RegisterSub828BB0Callback;

            // mesh_render render callback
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
    Sleep(100);
    EnsurePluginsScanned();
    // Install the handler dispatch hook from a background thread (NOT DllMain):
    // it writes kb.exe code pages, which is too early during DllMain and caused
    // 0xC0000142. The hook drives Lua registration at safe handler-dispatch
    // points instead of PeekMessageW.
    InstallHandlerDispatchHook();
    // Also from this background thread (NOT DllMain): the reg wrapper hook
    // writes kb.exe code pages. It fires on every new game / save-load during
    // Lua API init (lua_api_init → lua_reg_wrapper), making registration safe by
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
            DeleteFileA("kbse.log");
        }
        KBLog("KBSE Core v1.0 loaded");
        DoForwardInit();
        InstallCoreDeferredInject();
        HANDLE hThread = CreateThread(NULL, 0, LazyPluginScanThread, NULL, 0, NULL);
        if (hThread) CloseHandle(hThread);
        InstallLuaInitHook();
    } else if (reason == DLL_PROCESS_DETACH) {
        for (int i = 0; i < g_pluginCount; i++)
            if (g_pluginHandles[i]) FreeLibrary(g_pluginHandles[i]);
        if (g_realVersionDll) FreeLibrary(g_realVersionDll);
    }
    return TRUE;
}

// ── version.dll forwarders ─────────────────────────────────────────────────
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
        ret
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
        ret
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
        ret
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
        ret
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
        ret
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
        ret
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
        ret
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
        ret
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
        ret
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
        ret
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
    LOAD_FWD(VerQueryValueA);
    LOAD_FWD(VerQueryValueW);
#undef LOAD_FWD
}
