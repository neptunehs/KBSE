#pragma once
#include <windows.h>
#include <d3d9.h>

typedef unsigned int UInt32;
typedef unsigned char UInt8;

typedef UInt32 PluginHandle;

enum {
    kPluginHandle_Invalid = 0xFFFFFFFF
};

enum {
    kInterface_Invalid = 0,
    kInterface_Log,
    kInterface_SafeWrite,
    kInterface_Max,
};

// ── Centralized hook callbacks ─────────────────────────────────────────────
// Plugins register these to intercept Win32 APIs. The core installs the hook
// once and dispatches to all registered callbacks, avoiding conflicts.
// All callbacks: return true to intercept/modify, return false to pass through.

// CreateFileW callback.
// Return true + set *outHandle to intercept the call (consumed).
typedef bool (*KBSE_CreateFileW_Callback)(
    LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle);

// CreateFileA callback (same pattern as CreateFileW but ANSI)
typedef bool (*KBSE_CreateFileA_Callback)(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile,
    HANDLE* outHandle);

// GetTickCount callback. realValue = what the real function returned.
// Return true to replace return with *outValue.
typedef bool (*KBSE_GetTickCount_Callback)(DWORD realValue, DWORD* outValue);

// GetTickCount64 callback.
typedef bool (*KBSE_GetTickCount64_Callback)(ULONGLONG realValue, ULONGLONG* outValue);

// timeGetTime callback.
typedef bool (*KBSE_timeGetTime_Callback)(DWORD realValue, DWORD* outValue);

// QueryPerformanceCounter callback.
// The real function already filled lpCounter and returned BOOL.
// Return true if lpCounter was modified (core uses modified value).
typedef bool (*KBSE_QueryPerformanceCounter_Callback)(LARGE_INTEGER* lpCounter);

// ── D3D9 hook callbacks ────────────────────────────────────────────────────
// Plugins register these to observe/modify D3D9 rendering calls.
// The core installs ONE hook per D3D9 function and dispatches to all callbacks.

// EndScene callbacks
typedef void (*KBSE_EndScene_Pre_Callback)(IDirect3DDevice9* device);
typedef void (*KBSE_EndScene_Post_Callback)(IDirect3DDevice9* device);

// DrawIndexedPrimitive callback.
// Parameters are pointers so the callback can modify them.
// Return true to skip the real DIP (callback handled it).
typedef bool (*KBSE_DIP_Callback)(
    IDirect3DDevice9* device,
    D3DPRIMITIVETYPE* PrimitiveType, INT* BaseVertexIndex,
    UINT* MinVertexIndex, UINT* NumVertices,
    UINT* StartIndex, UINT* PrimitiveCount);

// SetVertexShaderConstantF callbacks
typedef void (*KBSE_SetVertexShaderConstantF_Pre_Callback)(
    IDirect3DDevice9* device,
    UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount);
typedef void (*KBSE_SetVertexShaderConstantF_Post_Callback)(
    IDirect3DDevice9* device,
    UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount);

// SetStreamSource callbacks
typedef void (*KBSE_SetStreamSource_Pre_Callback)(
    IDirect3DDevice9* device,
    UINT StreamNumber, IDirect3DVertexBuffer9* pStreamData, UINT OffsetInBytes, UINT Stride);
typedef void (*KBSE_SetStreamSource_Post_Callback)(
    IDirect3DDevice9* device,
    UINT StreamNumber, IDirect3DVertexBuffer9* pStreamData, UINT OffsetInBytes, UINT Stride);

// SetIndices callbacks
typedef void (*KBSE_SetIndices_Pre_Callback)(
    IDirect3DDevice9* device,
    IDirect3DIndexBuffer9* pIndexData);
typedef void (*KBSE_SetIndices_Post_Callback)(
    IDirect3DDevice9* device,
    IDirect3DIndexBuffer9* pIndexData);

// SetVertexDeclaration callbacks
typedef void (*KBSE_SetVertexDeclaration_Pre_Callback)(
    IDirect3DDevice9* device,
    IDirect3DVertexDeclaration9* pDecl);
typedef void (*KBSE_SetVertexDeclaration_Post_Callback)(
    IDirect3DDevice9* device,
    IDirect3DVertexDeclaration9* pDecl);

// SetTransform callbacks
typedef void (*KBSE_SetTransform_Pre_Callback)(
    IDirect3DDevice9* device,
    D3DTRANSFORMSTATETYPE State, CONST D3DMATRIX* pMatrix);
typedef void (*KBSE_SetTransform_Post_Callback)(
    IDirect3DDevice9* device,
    D3DTRANSFORMSTATETYPE State, CONST D3DMATRIX* pMatrix);

// SetVertexShader callbacks
typedef void (*KBSE_SetVertexShader_Pre_Callback)(
    IDirect3DDevice9* device,
    IDirect3DVertexShader9* pShader);
typedef void (*KBSE_SetVertexShader_Post_Callback)(
    IDirect3DDevice9* device,
    IDirect3DVertexShader9* pShader);

// PeekMessageW callback — called after real PeekMessageW returns
// lpMsg is the message (can be read/modified by plugins)
// result is the return value from the real PeekMessageW
typedef void (*KBSE_PeekMessageW_Callback)(LPMSG lpMsg, BOOL result);

// Mesh loading callback — called when game loads a BMA/BMS mesh
typedef void (*KBSE_Sub828BB0_Callback)(const char* filename, void* meshPtr);

// Mesh render callback — called after game renders a mesh (one per mesh)
// modelName: model filename resolved from the hash table by mesh pointer
// meshPtr: pointer to the mesh that was rendered
typedef void (*KBSE_Sub807C90_Callback)(const char* modelName, void* meshPtr);

// Lua loader callback — called when game loads a Lua file
// L = lua_State* (from EAX), source = Lua filename being loaded
typedef void (*KBSE_Sub5CE270_Callback)(void* L, const char* source);

// Game abort callback — called when the game's unified abort
// routine fires (controlled abort, NOT an exception; VEH does not trigger).
// message = pre-formatted abort reason (often includes source file + line).
typedef void (*KBSE_GameAbort_Callback)(const char* message);

// Game log dispatch callback — called when the game formats and
// dispatches a log line (Lua load/execute errors, warnings, etc.).
// message = pre-formatted log line.
typedef void (*KBSE_GameLog_Callback)(const char* message);

// MessageBoxA callback — called before the real MessageBoxA shows.
// text/caption/uType passed as-is for observation.
typedef void (*KBSE_MessageBoxA_Callback)(LPCSTR text, LPCSTR caption, UINT uType);

// MessageBoxW callback — same as MessageBoxA but wide strings.
typedef void (*KBSE_MessageBoxW_Callback)(LPCWSTR text, LPCWSTR caption, UINT uType);

// Lua-callable C function type (internally a lua_CFunction)
// Receives opaque lua_State* when called by Lua VM. Plugins provide the body;
// core owns registration into the Lua VM (lua_pushcclosure + lua_setfield).
typedef int (*KBSE_LuaFunction)(void* luaState);

struct KBSEInterface {
    UInt32  kbseVersion;
    UInt32  runtimeVersion;
    void* (* QueryInterface)(UInt32 id);
    PluginHandle (* GetPluginHandle)(void);

    // ── Centralized hook registration (v2+) ────────────────────────────────

    // CreateFileW callback
    bool (* RegisterCreateFileWCallback)(KBSE_CreateFileW_Callback callback);

    // GetTickCount callback + real function accessor
    bool (* RegisterGetTickCountCallback)(KBSE_GetTickCount_Callback callback);
    DWORD (* RealGetTickCount)();

    // GetTickCount64 callback + real function accessor
    bool (* RegisterGetTickCount64Callback)(KBSE_GetTickCount64_Callback callback);
    ULONGLONG (* RealGetTickCount64)();

    // timeGetTime callback + real function accessor
    bool (* RegistertimeGetTimeCallback)(KBSE_timeGetTime_Callback callback);
    DWORD (* RealtimeGetTime)();

    // QueryPerformanceCounter callback + real function accessor
    bool (* RegisterQueryPerformanceCounterCallback)(KBSE_QueryPerformanceCounter_Callback callback);
    BOOL (* RealQueryPerformanceCounter)(LARGE_INTEGER* lpCounter);

    // ── D3D9 hook registration (v3+) ───────────────────────────────────────

    // CreateFileA callback
    bool (* RegisterCreateFileACallback)(KBSE_CreateFileA_Callback callback);

    // EndScene
    bool (* RegisterEndScenePreCallback)(KBSE_EndScene_Pre_Callback callback);
    bool (* RegisterEndScenePostCallback)(KBSE_EndScene_Post_Callback callback);

    // DrawIndexedPrimitive (single callback, can modify params & skip)
    bool (* RegisterDIPCallback)(KBSE_DIP_Callback callback);

    // SetVertexShaderConstantF
    bool (* RegisterSetVertexShaderConstantFPreCallback)(KBSE_SetVertexShaderConstantF_Pre_Callback callback);
    bool (* RegisterSetVertexShaderConstantFPostCallback)(KBSE_SetVertexShaderConstantF_Post_Callback callback);

    // SetStreamSource
    bool (* RegisterSetStreamSourcePreCallback)(KBSE_SetStreamSource_Pre_Callback callback);
    bool (* RegisterSetStreamSourcePostCallback)(KBSE_SetStreamSource_Post_Callback callback);

    // SetIndices
    bool (* RegisterSetIndicesPreCallback)(KBSE_SetIndices_Pre_Callback callback);
    bool (* RegisterSetIndicesPostCallback)(KBSE_SetIndices_Post_Callback callback);

    // SetVertexDeclaration
    bool (* RegisterSetVertexDeclarationPreCallback)(KBSE_SetVertexDeclaration_Pre_Callback callback);
    bool (* RegisterSetVertexDeclarationPostCallback)(KBSE_SetVertexDeclaration_Post_Callback callback);

    // SetTransform
    bool (* RegisterSetTransformPreCallback)(KBSE_SetTransform_Pre_Callback callback);
    bool (* RegisterSetTransformPostCallback)(KBSE_SetTransform_Post_Callback callback);

    // SetVertexShader
    bool (* RegisterSetVertexShaderPreCallback)(KBSE_SetVertexShader_Pre_Callback callback);
    bool (* RegisterSetVertexShaderPostCallback)(KBSE_SetVertexShader_Post_Callback callback);

    // ── Real D3D9 function accessors (v3+) ─────────────────────────────────
    // Callbacks that need to invoke the original D3D9 function (e.g. mesh
    // injection) can call these instead of calling through the device vtable,
    // which would trigger the hook again (recursion).
    HRESULT (__stdcall *RealDrawIndexedPrimitive)(
        IDirect3DDevice9* device,
        D3DPRIMITIVETYPE PrimitiveType, INT BaseVertexIndex,
        UINT MinVertexIndex, UINT NumVertices,
        UINT StartIndex, UINT PrimitiveCount);

    // Mesh loading callback registration
    bool (*RegisterSub828BB0Callback)(KBSE_Sub828BB0_Callback callback);

    // Mesh render callback registration
    bool (*RegisterSub807C90Callback)(KBSE_Sub807C90_Callback callback);

    // Lua loader callback registration
    bool (*RegisterLuaLoaderCallback)(KBSE_Sub5CE270_Callback callback);

    // PeekMessageW callback registration (v4+)
    bool (*RegisterPeekMessageWCallback)(KBSE_PeekMessageW_Callback callback);

    // ── Lua bridge registration (v5+) ─────────────────────────────────────────
    // Register a C function as callable from game Lua scripts.
    // tableName: Lua table name (e.g. "ui"), or "" for global.
    // funcName:  function name within the table (e.g. "open" → ui.open()).
    // func:      C function pointer (KBSE_LuaFunction, int (*)(void* L)).
    // Core caches registration if lua_State* not yet available; auto-injects
    // when captured. Returns false on queue overflow.
    bool (*RegisterLuaCFunction)(const char* tableName, const char* funcName, KBSE_LuaFunction func);

    // ── Game crash / log hooks (v7+) ─────────────────────────────────────────
    // Game abort callback — authoritative controlled-abort cause.
    bool (*RegisterGameAbortCallback)(KBSE_GameAbort_Callback callback);

    // Game log dispatch callback — real-time formatted log lines
    // (Lua errors, warnings). Core formats the varargs; plugin only receives text.
    bool (*RegisterGameLogCallback)(KBSE_GameLog_Callback callback);

    // MessageBoxA/W callbacks — core owns the user32 hooks; plugins observe.
    bool (*RegisterMessageBoxACallback)(KBSE_MessageBoxA_Callback callback);
    bool (*RegisterMessageBoxWCallback)(KBSE_MessageBoxW_Callback callback);

    // ── Lua reg crash-state query (v8+) ─────────────────────────────────────
    // Crash-time snapshot of core's Lua registration state, formatted for the
    // crash report: last reg source, saved reg list, VM state, hook flags.
    // Callable from crash handlers (VEH). Returns false if unavailable.
    bool (*GetLuaRegCrashState)(char* out, int outSize);
};

struct PluginInfo {
    UInt32  infoVersion;
    const char* name;
    UInt32  version;
};

typedef bool (* _KBSEPlugin_Load)(const KBSEInterface* kbse);
typedef bool (* _KBSEPlugin_Preload)(const KBSEInterface* kbse);

struct KBSEPluginVersionData {
    enum { kVersion = 1 };

    UInt32  dataVersion;
    UInt32  pluginVersion;
    char    name[256];
    char    author[256];
    UInt32  compatibleVersions[16];
    UInt32  seVersionRequired;
    UInt8   reserved[512];
};
