# KBSE Plugin API Reference

## Overview

KBSE (King's Bounty Script/Debug Extender) is a plugin framework for King's Bounty: Crossworlds. It proxies `version.dll` to load plugins from `kbse\plugins\*.dll`.

Plugins **must not** install Win32 API hooks directly (this would cause conflicts). Instead they register callbacks via the centralized hook system owned by the core.

---

## Plugin Entry Points

### `KBSEPlugin_Load`
```c
typedef bool (* _KBSEPlugin_Load)(const KBSEInterface* kbse);
```
Called once after the plugin DLL is loaded. Receives the `KBSEInterface` struct with all API functions. Return `true` on success.

### `KBSEPlugin_Preload` (reserved, unused)
```c
typedef bool (* _KBSEPlugin_Preload)(const KBSEInterface* kbse);
```
Defined in `PluginAPI.h` but not currently called by the core.

---

## Core Interface

### `KBSEInterface` (v8)

Current interface version: **8** (`kbseVersion = 8`). Plugins should always read `kbse->kbseVersion` and gate newer features accordingly.

```c
struct KBSEInterface {
    UInt32  kbseVersion;              // = 8
    UInt32  runtimeVersion;           // = 1
    void* (* QueryInterface)(UInt32 id);
    PluginHandle (* GetPluginHandle)(void);

    // ── Centralized hook registration (v2+) ────────────────────────────────
    bool (* RegisterCreateFileWCallback)(KBSE_CreateFileW_Callback callback);
    bool (* RegisterGetTickCountCallback)(KBSE_GetTickCount_Callback callback);
    DWORD (* RealGetTickCount)();
    bool (* RegisterGetTickCount64Callback)(KBSE_GetTickCount64_Callback callback);
    ULONGLONG (* RealGetTickCount64)();
    bool (* RegistertimeGetTimeCallback)(KBSE_timeGetTime_Callback callback);
    DWORD (* RealtimeGetTime)();
    bool (* RegisterQueryPerformanceCounterCallback)(KBSE_QueryPerformanceCounter_Callback callback);
    BOOL (* RealQueryPerformanceCounter)(LARGE_INTEGER* lpCounter);

    // ── D3D9 hook registration (v3+) ───────────────────────────────────────
    bool (* RegisterCreateFileACallback)(KBSE_CreateFileA_Callback callback);
    bool (* RegisterEndScenePreCallback)(KBSE_EndScene_Pre_Callback callback);
    bool (* RegisterEndScenePostCallback)(KBSE_EndScene_Post_Callback callback);
    bool (* RegisterDIPCallback)(KBSE_DIP_Callback callback);
    bool (* RegisterSetVertexShaderConstantFPreCallback)(KBSE_SetVertexShaderConstantF_Pre_Callback callback);
    bool (* RegisterSetVertexShaderConstantFPostCallback)(KBSE_SetVertexShaderConstantF_Post_Callback callback);
    bool (* RegisterSetStreamSourcePreCallback)(KBSE_SetStreamSource_Pre_Callback callback);
    bool (* RegisterSetStreamSourcePostCallback)(KBSE_SetStreamSource_Post_Callback callback);
    bool (* RegisterSetIndicesPreCallback)(KBSE_SetIndices_Pre_Callback callback);
    bool (* RegisterSetIndicesPostCallback)(KBSE_SetIndices_Post_Callback callback);
    bool (* RegisterSetVertexDeclarationPreCallback)(KBSE_SetVertexDeclaration_Pre_Callback callback);
    bool (* RegisterSetVertexDeclarationPostCallback)(KBSE_SetVertexDeclaration_Post_Callback callback);
    bool (* RegisterSetTransformPreCallback)(KBSE_SetTransform_Pre_Callback callback);
    bool (* RegisterSetTransformPostCallback)(KBSE_SetTransform_Post_Callback callback);
    bool (* RegisterSetVertexShaderPreCallback)(KBSE_SetVertexShader_Pre_Callback callback);
    bool (* RegisterSetVertexShaderPostCallback)(KBSE_SetVertexShader_Post_Callback callback);

    // ── Real D3D9 function accessors (v3+) ─────────────────────────────────
    HRESULT (__stdcall *RealDrawIndexedPrimitive)(
        IDirect3DDevice9* device,
        D3DPRIMITIVETYPE PrimitiveType, INT BaseVertexIndex,
        UINT MinVertexIndex, UINT NumVertices,
        UINT StartIndex, UINT PrimitiveCount);

    // ── Game function hooks (v3+) ──────────────────────────────────────────
    bool (* RegisterSub828BB0Callback)(KBSE_Sub828BB0_Callback callback);   // mesh loading
    bool (* RegisterSub807C90Callback)(KBSE_Sub807C90_Callback callback);   // mesh render (v6+)
    bool (* RegisterLuaLoaderCallback)(KBSE_Sub5CE270_Callback callback);   // Lua file loader
    bool (* RegisterPeekMessageWCallback)(KBSE_PeekMessageW_Callback callback); // v4+

    // ── Lua bridge registration (v5+) ──────────────────────────────────────
    bool (* RegisterLuaCFunction)(const char* tableName, const char* funcName, KBSE_LuaFunction func);

    // ── Game crash / log hooks (v7+) ───────────────────────────────────────
    bool (* RegisterGameAbortCallback)(KBSE_GameAbort_Callback callback);
    bool (* RegisterGameLogCallback)(KBSE_GameLog_Callback callback);
    bool (* RegisterMessageBoxACallback)(KBSE_MessageBoxA_Callback callback);
    bool (* RegisterMessageBoxWCallback)(KBSE_MessageBoxW_Callback callback);

    // ── Lua reg crash-state query (v8+) ────────────────────────────────────
    bool (* GetLuaRegCrashState)(char* out, int outSize);
};
```

### Field Reference

| Field | Type | Notes |
|-------|------|-------|
| `kbseVersion` | UInt32 | = 8 |
| `runtimeVersion` | UInt32 | = 1 |
| `QueryInterface` | function ptr | currently NULL |
| `GetPluginHandle` | function ptr | currently NULL |
| `RegisterCreateFileWCallback` | function ptr | v2 — CreateFileW interceptor |
| `RegisterGetTickCountCallback` | function ptr | v2 — GetTickCount interceptor |
| `RealGetTickCount` | function ptr | v2 — call real GetTickCount (bypasses hook) |
| `RegisterGetTickCount64Callback` | function ptr | v2 — GetTickCount64 interceptor |
| `RealGetTickCount64` | function ptr | v2 — call real GetTickCount64 (bypasses hook) |
| `RegistertimeGetTimeCallback` | function ptr | v2 — timeGetTime interceptor |
| `RealtimeGetTime` | function ptr | v2 — call real timeGetTime (bypasses hook) |
| `RegisterQueryPerformanceCounterCallback` | function ptr | v2 — QPC interceptor |
| `RealQueryPerformanceCounter` | function ptr | v2 — call real QPC (bypasses hook) |
| `RegisterCreateFileACallback` | function ptr | v3 — CreateFileA interceptor |
| `RegisterEndScenePreCallback` | function ptr | v3 — before real EndScene |
| `RegisterEndScenePostCallback` | function ptr | v3 — after real EndScene |
| `RegisterDIPCallback` | function ptr | v3 — DrawIndexedPrimitive, can modify params & skip |
| `RegisterSetVertexShaderConstantF{Pre,Post}Callback` | function ptr | v3 |
| `RegisterSetStreamSource{Pre,Post}Callback` | function ptr | v3 |
| `RegisterSetIndices{Pre,Post}Callback` | function ptr | v3 |
| `RegisterSetVertexDeclaration{Pre,Post}Callback` | function ptr | v3 |
| `RegisterSetTransform{Pre,Post}Callback` | function ptr | v3 |
| `RegisterSetVertexShader{Pre,Post}Callback` | function ptr | v3 |
| `RealDrawIndexedPrimitive` | function ptr | v3 — call real DIP without re-entering the hook |
| `RegisterSub828BB0Callback` | function ptr | v3 — mesh loading observation |
| `RegisterSub807C90Callback` | function ptr | v6 — mesh render observation (resolves model name) |
| `RegisterLuaLoaderCallback` | function ptr | v3 — Lua file loader observation |
| `RegisterPeekMessageWCallback` | function ptr | v4 — window message loop observation |
| `RegisterLuaCFunction` | function ptr | v5 — register C function as Lua-callable |
| `RegisterGameAbortCallback` | function ptr | v7 — game controlled-abort capture |
| `RegisterGameLogCallback` | function ptr | v7 — game log dispatch capture |
| `RegisterMessageBoxACallback` | function ptr | v7 — MessageBoxA observation |
| `RegisterMessageBoxWCallback` | function ptr | v7 — MessageBoxW observation |
| `GetLuaRegCrashState` | function ptr | v8 — crash-time snapshot of Lua registration state |

---

## Centralized Hook Callbacks

All callbacks follow the same contract:
- **Return** `true` to intercept/modify the call.
- **Return** `false` to let the next callback or real function handle it.

(Observation-only callbacks return `void` and never modify the call.)

### `KBSE_CreateFileW_Callback`
```c
typedef bool (*KBSE_CreateFileW_Callback)(
    LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle);
```
Return `true` + set `*outHandle` to intercept (real function not called).

### `KBSE_CreateFileA_Callback`
```c
typedef bool (*KBSE_CreateFileA_Callback)(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle);
```
Same pattern as CreateFileW but ANSI strings.

### `KBSE_GetTickCount_Callback`
```c
typedef bool (*KBSE_GetTickCount_Callback)(DWORD realValue, DWORD* outValue);
```
`realValue` is what the real `GetTickCount()` returned. Set `*outValue` and return `true` to replace the return value.

### `KBSE_GetTickCount64_Callback`
```c
typedef bool (*KBSE_GetTickCount64_Callback)(ULONGLONG realValue, ULONGLONG* outValue);
```
Same pattern as GetTickCount.

### `KBSE_timeGetTime_Callback`
```c
typedef bool (*KBSE_timeGetTime_Callback)(DWORD realValue, DWORD* outValue);
```
Same pattern as GetTickCount.

### `KBSE_QueryPerformanceCounter_Callback`
```c
typedef bool (*KBSE_QueryPerformanceCounter_Callback)(LARGE_INTEGER* lpCounter);
```
The real function already filled `lpCounter`. Modify it in place and return `true` to use the modified value.

### D3D9 callbacks

```c
typedef void (*KBSE_EndScene_Pre_Callback)(IDirect3DDevice9* device);
typedef void (*KBSE_EndScene_Post_Callback)(IDirect3DDevice9* device);

typedef bool (*KBSE_DIP_Callback)(
    IDirect3DDevice9* device,
    D3DPRIMITIVETYPE* PrimitiveType, INT* BaseVertexIndex,
    UINT* MinVertexIndex, UINT* NumVertices,
    UINT* StartIndex, UINT* PrimitiveCount);
```
Return `true` from a DIP callback to skip the original DrawIndexedPrimitive (callback handled it).

Pre/post observation callbacks (all follow the same shape — pre may inspect/modify args, post is a read-only notification):
```c
typedef void (*KBSE_SetVertexShaderConstantF_Pre_Callback)(
    IDirect3DDevice9* device, UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount);
typedef void (*KBSE_SetStreamSource_Pre_Callback)(
    IDirect3DDevice9* device, UINT StreamNumber, IDirect3DVertexBuffer9* pStreamData, UINT OffsetInBytes, UINT Stride);
typedef void (*KBSE_SetIndices_Pre_Callback)(
    IDirect3DDevice9* device, IDirect3DIndexBuffer9* pIndexData);
typedef void (*KBSE_SetVertexDeclaration_Pre_Callback)(
    IDirect3DDevice9* device, IDirect3DVertexDeclaration9* pDecl);
typedef void (*KBSE_SetTransform_Pre_Callback)(
    IDirect3DDevice9* device, D3DTRANSFORMSTATETYPE State, CONST D3DMATRIX* pMatrix);
typedef void (*KBSE_SetVertexShader_Pre_Callback)(
    IDirect3DDevice9* device, IDirect3DVertexShader9* pShader);
```
(Each has a matching `_Post_` variant with identical parameters.)

### Game function callbacks

```c
// Mesh loading — fires when the game loads a BMA/BMS mesh.
// filename: mesh file path; meshPtr: loaded mesh object.
typedef void (*KBSE_Sub828BB0_Callback)(const char* filename, void* meshPtr);

// Mesh render — fires after the game renders a mesh (one per mesh).
// modelName: model filename resolved from the hash table by mesh pointer;
// meshPtr: the mesh that was rendered.
typedef void (*KBSE_Sub807C90_Callback)(const char* modelName, void* meshPtr);

// Lua file loader — fires when the game loads a Lua file.
// L: lua_State*; source: Lua filename being loaded.
typedef void (*KBSE_Sub5CE270_Callback)(void* L, const char* source);

// PeekMessageW — fires after the real PeekMessageW returns.
// lpMsg: the message (readable/modifiable); result: real return value.
typedef void (*KBSE_PeekMessageW_Callback)(LPMSG lpMsg, BOOL result);
```

### Game crash / log callbacks (v7)

```c
// Game abort — fires when the game's unified abort routine runs
// (controlled abort, NOT an exception; VEH does not trigger).
// message: pre-formatted abort reason.
typedef void (*KBSE_GameAbort_Callback)(const char* message);

// Game log dispatch — fires when the game formats and dispatches a log line
// (Lua load/execute errors, warnings, etc.).
// message: pre-formatted log line.
typedef void (*KBSE_GameLog_Callback)(const char* message);

// MessageBoxA/W — fires before the real function shows; observe only.
typedef void (*KBSE_MessageBoxA_Callback)(LPCSTR text, LPCSTR caption, UINT uType);
typedef void (*KBSE_MessageBoxW_Callback)(LPCWSTR text, LPCWSTR caption, UINT uType);
```

---

## Real Function Accessors

Use the `Real*` accessors in `KBSEInterface` when you need the true value outside the hook path (e.g., for baseline capture). These always return real values, bypassing all callbacks.

```c
DWORD     real = kbse->RealGetTickCount();
ULONGLONG real = kbse->RealGetTickCount64();
DWORD     real = kbse->RealtimeGetTime();
LARGE_INTEGER qpc;
kbse->RealQueryPerformanceCounter(&qpc);

// Call the original DrawIndexedPrimitive without re-entering the DIP hook
// (e.g. for mesh injection from inside a DIP callback).
HRESULT hr = kbse->RealDrawIndexedPrimitive(
    device, D3DPT_TRIANGLELIST, 0, 0, numVerts, 0, numPrims);
```

---

## Lua Bridge (`RegisterLuaCFunction`, v5)

Registers a C function as callable from game Lua scripts. The core owns all Lua VM interaction — plugins never access `lua_State*` directly.

```c
typedef int (*KBSE_LuaFunction)(void* luaState);

bool (*RegisterLuaCFunction)(const char* tableName, const char* funcName, KBSE_LuaFunction func);
```

- `tableName == ""` → registered as a global (`funcName()` in Lua).
- `tableName != ""` → registered in the table (`tableName.funcName()` in Lua); table auto-created if missing.
- Registrations made before the core captures `lua_State*` are cached and auto-injected; returns `false` only on cache overflow.

**Example**:
```c
static int MyLuaFunc(void* L) {
    (void)L;
    KBLog("MyPlugin: Lua->C called");
    return 0;
}

// In KBSEPlugin_Load:
intfc->RegisterLuaCFunction("myplugin", "doStuff", MyLuaFunc);
// → Lua can call: myplugin.doStuff()
```

---

## Lua Reg Crash-State Query (`GetLuaRegCrashState`, v8)

Crash-time snapshot of the core's Lua registration state, formatted for the crash report: last registration source, saved registration list, VM state, hook flags. Callable from crash handlers (VEH). Returns `false` if unavailable.

```c
char buf[4096];
if (kbse->GetLuaRegCrashState(buf, sizeof(buf))) {
    // append buf to the crash report
}
```

---

## Full Plugin Example

```c
#include "PluginAPI.h"

static bool OnGetTickCount(DWORD realValue, DWORD* outValue) {
    *outValue = realValue * 2; // double speed
    return true;
}

bool KBSEPlugin_Load(const KBSEInterface* kbse) {
    kbse->RegisterGetTickCountCallback(OnGetTickCount);
    return true;
}
```

---

## Core Internals (not plugin-facing)

### `Hook` class (`HookHelpers.h`)
Used **only by the core** (`version.dll`) to install JMP-patch hooks on Win32 APIs. Plugins must not use this directly.

### `KBLog` (`kblog.h`)
```
KBLog("prefix: format string %d %s", ...);
```
Writes to `kbse.log` in the working directory (always append mode). The core deletes `kbse.log` at startup for a clean session.

---

## Version History

| Interface Version | Added | Description |
|-------------------|-------|-------------|
| v1 (historical) | — | Initial plugin loading, no centralized hooks |
| v2 | 2026-07 | `RegisterCreateFileWCallback`, 4 timing callbacks (GetTickCount/GetTickCount64/timeGetTime/QPC) + real accessors, all Win32 API hooks centralized |
| v3 | 2026-07 | `RegisterCreateFileACallback`, D3D9 rendering hooks (EndScene, DIP, SetVertexShaderConstantF, SetStreamSource, SetIndices, SetVertexDeclaration, SetTransform, SetVertexShader) + `RealDrawIndexedPrimitive`, mesh-loading hook, Lua-loader hook |
| v4 | 2026-07 | `RegisterPeekMessageWCallback` — window message loop observation |
| v5 | 2026-07 | `RegisterLuaCFunction` — Lua bridge centralized in core |
| v6 | 2026-07 | `RegisterSub807C90Callback` — mesh render tracking; core resolves mesh pointer to model name |
| v7 | 2026-07 | `RegisterGameAbortCallback` + `RegisterGameLogCallback` — game crash/log hooks; `RegisterMessageBoxACallback`/`RegisterMessageBoxWCallback` migrated into core |
| v8 | 2026-08 | `GetLuaRegCrashState` — crash-time Lua registration state snapshot for crash reports |
