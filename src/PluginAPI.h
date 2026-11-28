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

// ── File I/O callbacks (v11+) ──────────────────────────────────────────────
// ReadFile callback — pre-hook. Called BEFORE the real ReadFile runs.
// Return true AND set *served=true to have the read fully handled by the
// callback (callback filled lpBuffer and wrote *lpNumberOfBytesRead); core
// then returns TRUE without calling the real function. Return false (or true
// with *served=false) to fall through to the real ReadFile.
typedef bool (*KBSE_ReadFile_Callback)(
    HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead, LPOVERLAPPED lpOverlapped, bool* served);

// SetFilePointer callback — post-hook (called AFTER the real call).
// result = what the real SetFilePointer returned (new low-order position).
// lpResultOverride: 可选 out-param。回调可写入覆写值，core 将把它作为返回值
// 交给游戏（用于位置查询：缓存把 OS 指针停在预读末尾 bufEnd，查询必须返回
// 游戏逻辑位置 logicalPos 而非 bufEnd）。
typedef void (*KBSE_SetFilePointer_Callback)(
    HANDLE hFile, LONG lDistanceToMove, PLONG lpDistanceToMoveHigh,
    DWORD dwMoveMethod, DWORD result, DWORD* lpResultOverride);

// SetFilePointerEx callback — post-hook (called AFTER the real call).
// succeeded = return value of the real SetFilePointerEx.
// lpNewFilePointer: 真调用写入的"新位置"。回调可覆写（用于位置查询：返回
// 逻辑位置而非预读停靠的 bufEnd）。
typedef void (*KBSE_SetFilePointerEx_Callback)(
    HANDLE hFile, LARGE_INTEGER liDistanceToMove, DWORD dwMoveMethod,
    BOOL succeeded, PLARGE_INTEGER lpNewFilePointer);

// CloseHandle callback — post-hook (called AFTER the real CloseHandle runs).
typedef void (*KBSE_CloseHandle_Callback)(HANDLE hObject);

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

// ── Device creation / reset callbacks (v17+) ─────────────────────────────
// Core hooks the function BODIES of IDirect3D9::CreateDevice and
// IDirect3DDevice9::Reset (5-byte JMP + trampoline; never vtable writes —
// DXVK exposes a read-only vtable). Callbacks receive the MUTABLE
// D3DPRESENT_PARAMETERS the game is about to use: modify Windowed /
// FullScreen_RefreshRateInHz / size fields in place, then return; core
// passes the (possibly modified) struct to the real function. No skip
// semantics — device creation always runs.
typedef void (*KBSE_CreateDevice_Callback)(
    IDirect3D9* d3d9, D3DPRESENT_PARAMETERS* pp);
typedef void (*KBSE_DeviceReset_Callback)(
    IDirect3DDevice9* device, D3DPRESENT_PARAMETERS* pp);

// PeekMessageW callback — called after real PeekMessageW returns
// lpMsg is the message (can be read/modified by plugins)
// result is the return value from the real PeekMessageW
typedef void (*KBSE_PeekMessageW_Callback)(LPMSG lpMsg, BOOL result);

// mesh_load_hook mesh loading callback — called when game loads a BMA/BMS mesh
typedef void (*KBSE_Sub828BB0_Callback)(const char* filename, void* meshPtr);

// mesh_render_hook render callback — called after game renders a mesh (one per mesh)
// modelName: model filename resolved from the hash table by mesh pointer
// meshPtr: pointer to the mesh that was rendered
typedef void (*KBSE_Sub807C90_Callback)(const char* modelName, void* meshPtr);

// lua_file_loader Lua loader callback — called when game loads a Lua file
// L = lua_State* (from EAX), source = Lua filename being loaded
typedef void (*KBSE_Sub5CE270_Callback)(void* L, const char* source);

// game_abort_routine game abort callback — called when the game's unified abort
// routine fires (controlled abort, NOT an exception; VEH does not trigger).
// message = pre-formatted abort reason (often includes source file + line).
typedef void (*KBSE_GameAbort_Callback)(const char* message);

// game_log_dispatch game log dispatch callback — called when the game formats and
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

// ── Plugin crash snapshot registry (v9+) ──────────────────────────────────
// Plugin crash snapshot callback — writes formatted text into out, returns
// bytes written (0 = nothing). Called by core's GetCrashSnapshots from crash
// handlers (VEH); MUST be crash-safe (no heap/locks/deadlocks).
typedef int (*KBSE_CrashSnapshot_Callback)(char* out, int outSize);

// Animation load interception callback (v10+). Called by core inside the
// game's animation loader when a unit plays a named action. Return true and
// set *fileName to override the bsa that gets loaded.
// unit = the atom body (client_arena_actor_c +0x10) playing the action.
typedef bool (*KBSE_AnimLoad_Callback)(void* unit, const char* actionName, char** fileName);

// ── KFS file-object method callbacks (v13+) ───────────────────────────────
// kb.exe parses .kfs archives through a shared file-object method table
// (kfs_open open / kfs_read read / kfs_write write / kfs_pos_query
// pos-query / kfs_seek seek / kfs_close close). The structure parser
// issues millions of 1-byte reads through the READ method. These callbacks let
// a plugin virtualize read/seek/pos-query/close and serve bytes from a
// read-ahead buffer (the "replace the slow primitive" approach).
//
// KfsRead — pre-hook on kfs_read (READ). EDX = hFile+1 (the object stores
// HANDLE+1); here hFile is the real OS handle (already decremented). Return
// true AND set *servedOut to the exact byte count written into lpBuffer to
// consume the read (core returns that count to the game without calling the
// original ReadFile). Return false to fall through.
typedef bool (*KBSE_KfsRead_Callback)(
    HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, DWORD* servedOut);

// KfsSeek — pre-hook on kfs_seek (SEEK). moveMethod: 0=FILE_BEGIN,
// 1=FILE_CURRENT, 2=FILE_END (normalized by the original). The original
// SetFilePointer ALWAYS runs after the callbacks (OS pointer stays in sync);
// the callback only updates virtual state.
typedef void (*KBSE_KfsSeek_Callback)(HANDLE hFile, DWORD offset, DWORD moveMethod);

// KfsPosQuery — pre-hook on kfs_pos_query (position query). Return the virtual
// position, or (DWORD)-1 to fall through to the original query.
typedef DWORD (*KBSE_KfsPosQuery_Callback)(HANDLE hFile);

// KfsClose — pre-hook on kfs_close (CLOSE). The original CloseHandle always
// runs after the callbacks; use this to free cache state.
typedef void (*KBSE_KfsClose_Callback)(HANDLE hFile);

// KfsArchiveOpen — v14 callback. Fired by the core right after the game's kfs
// archive-open function (kfs_archive_open) returns. hFile = real OS handle.
// cdOffset = central-directory offset, cdSize = central-directory size,
// baseOffset = archive base offset. The absolute central-directory start is
// cdOffset + baseOffset (the exact target the game seeks to before parsing
// each entry). A plugin can preload [cdOffset+baseOffset,
// cdOffset+baseOffset+cdSize) at open so the millions of 1-byte structure
// reads are served from memory (DS servlib::zip_file_c approach).
typedef void (*KBSE_ArchiveOpen_Callback)(
    HANDLE hFile, DWORD64 cdOffset, DWORD64 cdSize, DWORD64 baseOffset);

// DeleteFileA callback (v15+) — pre-hook (called BEFORE the real DeleteFileA
// runs). lpFileName = the path about to be deleted. Plugins use this to snapshot
// a save file before the game destroys it (KBCW save = temp write →
// DeleteFileA(old .sav) → MoveFileA(temp → .sav)).
typedef void (*KBSE_DeleteFileA_Callback)(LPCSTR lpFileName);

// MoveFileA callback (v15+) — post-hook (called AFTER the real MoveFileA runs).
// result = the real MoveFileA return value (nonzero = success). Used to validate
// a freshly-renamed save file and auto-rollback on structural corruption.
typedef void (*KBSE_MoveFileA_Callback)(
    LPCSTR lpExistingFileName, LPCSTR lpNewFileName, BOOL result);

// ── UI control event callback (v18+) ──────────────────────────────────────
// Fired when the game dispatches a control event through a form frame's
// handle_event (frame vtable slot +0x58). eventCode semantics (empirical):
//   0xC = click, 0xD = other click (state2/right), 0xE = press, 0xF = release,
//   0x1/0x2/0x3 = hover enter/leave broadcasts (high frequency).
// frame = the form's frame object the event was dispatched in (the object whose
// vtable slot +0x58 is being entered; `frame->handle_event(code,name)`). Use it
// to synthesize another event in the SAME form, or to identify the active form.
// Valid ONLY during the callback — do not retain it across ticks.
// controlName is the .ui gui_object_name (pointer into the live control object;
// valid ONLY during the callback — copy it if you must retain it).
// The core owns the hook (frame-vtable patch); plugins only register callbacks.
typedef void (*KBSE_UiControlEvent_Callback)(void* frame, int eventCode, const char* controlName);

// ── Directory enumeration hooks (v19) ─────────────────────────────────────
// The engine builds its resource list by recursively enumerating directories
// with FindFirstFileW/A (loose files). A plugin registers these to inject
// synthetic directory entries, which it then serves via the CreateFileW/A
// callbacks. The core owns the hooks; plugins never hook Win32 themselves.
//
// FindFirstFileW/A — PRE-hook, synthetic entry injection. The callback fills
//   outEntries[0..maxEntries-1] with entries it wants to ADD for this path and
//   returns how many it wrote (0..maxEntries). Callbacks run in registration
//   order and the entries they return are concatenated. Core then owns the
//   enumeration handle: FindNextFileW/A serves the real entries first, then the
//   synthetic ones, and FindClose frees the slot — the plugin never sees a
//   handle. return 0 → no synthetic entries; core passes through to the real
//   function.
// GetFileAttributesW/A — PRE-hook, optional full intercept:
//   return true + set *outAttributes → core returns *outAttributes directly
//   (use this to make a synthetic directory/file "exist").
#define KBSE_FIND_MAX_SYNTH 64
typedef int  (*KBSE_FindFirstFileW_Callback)(LPCWSTR lpFileName, LPWIN32_FIND_DATAW outEntries, int maxEntries);
typedef int  (*KBSE_FindFirstFileA_Callback)(LPCSTR  lpFileName, LPWIN32_FIND_DATAA outEntries, int maxEntries);
typedef bool (*KBSE_GetFileAttributesW_Callback)(LPCWSTR lpFileName, DWORD* outAttributes);
typedef bool (*KBSE_GetFileAttributesA_Callback)(LPCSTR  lpFileName, DWORD* outAttributes);
// GetFileSize — override the reported size of a served/synthetic handle.
//   realSizeLow/realSizeHigh = what the real GetFileSize returned. Return true
//   + set *outSizeLow/*outSizeHigh to override (needed when a plugin serves
//   content whose logical length differs from the backing file's on-disk size).
typedef bool (*KBSE_GetFileSize_Callback)(HANDLE hFile, DWORD realSizeLow, DWORD realSizeHigh,
                                          DWORD* outSizeLow, DWORD* outSizeHigh);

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

    // mesh_load_hook mesh loading callback registration
    bool (*RegisterSub828BB0Callback)(KBSE_Sub828BB0_Callback callback);

    // mesh_render_hook render callback registration
    bool (*RegisterSub807C90Callback)(KBSE_Sub807C90_Callback callback);

    // Lua loader callback registration (lua_file_loader)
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
    // Game abort callback (game_abort_routine) — authoritative controlled-abort cause.
    bool (*RegisterGameAbortCallback)(KBSE_GameAbort_Callback callback);

    // Game log dispatch callback (game_log_dispatch) — real-time formatted log lines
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

    // ── Plugin crash snapshot registry (v9+) ────────────────────────────────
    // Register a crash-time snapshot callback (any plugin, opt-in).
    bool (*RegisterCrashSnapshotCallback)(KBSE_CrashSnapshot_Callback callback);

    // Enumerate all registered plugin crash snapshots into out (concatenated).
    // Crash-handler safe; returns false if no callbacks registered.
    bool (*GetCrashSnapshots)(char* out, int outSize);

    // ── Animation load interception (v10+) ──────────────────────────────────
    // Called by core when the game's animation loader (animation_loader) loads a
    // .bsa for a unit playing a named action. unit = the atom body
    // (client_arena_actor_c +0x10; 0 if not inside a unit action playback),
    // actionName = action being played (e.g. "attack"), fileName = the bsa
    // filename about to be loaded. A callback may replace *fileName with an
    // override (must point to a stable string) and return true; the loader
    // will use the replaced name.
    bool (*RegisterAnimLoadCallback)(KBSE_AnimLoad_Callback callback);

    // ── File I/O hook registration (v11+) ──────────────────────────────────
    // Centralized ReadFile / SetFilePointer / SetFilePointerEx / CloseHandle
    // hooks. Core installs one hook per API; plugins register callbacks.
    // NOTE: appended at the END of the struct — all interface versions are
    // append-only so prebuilt plugin DLLs keep valid member offsets.
    bool (* RegisterReadFileCallback)(KBSE_ReadFile_Callback callback);
    bool (* RegisterSetFilePointerCallback)(KBSE_SetFilePointer_Callback callback);
    bool (* RegisterSetFilePointerExCallback)(KBSE_SetFilePointerEx_Callback callback);
    bool (* RegisterCloseHandleCallback)(KBSE_CloseHandle_Callback callback);

    // ── Real file I/O accessors (v11+) ─────────────────────────────────────
    // True (trampoline) function pointers — bypass all callbacks, never
    // re-enter the hooks. Needed by plugins that issue their own real file
    // reads (e.g. a read-ahead cache) on handles the game opened.
    BOOL (WINAPI * RealReadFile)(HANDLE hFile, LPVOID lpBuffer,
        DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead,
        LPOVERLAPPED lpOverlapped);
    BOOL (WINAPI * RealSetFilePointerEx)(HANDLE hFile,
        LARGE_INTEGER liDistanceToMove, PLARGE_INTEGER lpNewFilePointer,
        DWORD dwMoveMethod);
    HANDLE (WINAPI * RealCreateFileW)(LPCWSTR lpFileName, DWORD dwDesiredAccess,
        DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes,
        DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
        HANDLE hTemplateFile);
    HANDLE (WINAPI * RealCreateFileA)(LPCSTR lpFileName, DWORD dwDesiredAccess,
        DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurityAttributes,
        DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
        HANDLE hTemplateFile);

    // ── KFS file-object method hooks (v13+) ───────────────────────────────
    // kb.exe (CW) / KBWotN.exe parse .kfs archives through a shared file-object
    // method table (kfs_open open / kfs_read read / kfs_write write /
    // kfs_pos_query pos-query / kfs_seek seek / kfs_close close). The structure
    // parser issues millions of 1-byte reads through the READ method (2-4
    // syscalls per header field). These hooks let a plugin virtualize the
    // read/seek/pos-query/close methods for kfs handles and serve bytes from a
    // read-ahead buffer (equivalent to DS's buffered servlib zip reader).
    // NOTE: appended at the END of the struct — interface is append-only.
    // (Type definitions live at the top of this header with the other
    // callbacks: KBSE_KfsRead_Callback / KBSE_KfsSeek_Callback /
    // KBSE_KfsPosQuery_Callback / KBSE_KfsClose_Callback.)

    bool (* RegisterKfsReadCallback)(KBSE_KfsRead_Callback callback);
    bool (* RegisterKfsSeekCallback)(KBSE_KfsSeek_Callback callback);
    bool (* RegisterKfsPosQueryCallback)(KBSE_KfsPosQuery_Callback callback);
    bool (* RegisterKfsCloseCallback)(KBSE_KfsClose_Callback callback);

    // ── KFS archive-open hook (v14+) ────────────────────────────────────────
    // Fires after kfs_archive_open (the kfs archive open) returns, with the archive
    // object's central-directory geometry (cdOffset/cdSize/baseOffset) — lets a
    // plugin preload the whole central directory at open so the subsequent
    // entry-by-entry structure parsing hits memory. Appended at the END of the
    // struct — the interface is append-only (prebuilt plugin DLLs read members
    // by fixed offset; never insert mid-struct).
    bool (* RegisterArchiveOpenCallback)(KBSE_ArchiveOpen_Callback callback);

    // ── DeleteFileA / MoveFileA hooks (v15+) ───────────────────────────────
    // KBCW saves via temp-file + DeleteFileA(old) + MoveFileA(temp→.sav), so a
    // save guardian needs these two (the CreateFileW hook never sees the .sav
    // itself). Appended at the END of the struct — interface is append-only.
    bool (* RegisterDeleteFileACallback)(KBSE_DeleteFileA_Callback callback);
    bool (* RegisterMoveFileACallback)(KBSE_MoveFileA_Callback callback);

    // Real (trampoline) accessors — bypass all callbacks, never re-enter the
    // hooks. For a plugin's own file management (snapshot/rollback copies).
    BOOL (WINAPI * RealDeleteFileA)(LPCSTR lpFileName);
    BOOL (WINAPI * RealMoveFileA)(LPCSTR lpExistingFileName, LPCSTR lpNewFileName);

    // ── Core version query (v16+) ──────────────────────────────────────────
    // Returns the current kbse_core release version (KBSE_CORE_VERSION in the
    // core). A plugin may read this to learn the running core version. The core
    // itself runs a unified startup version check against each plugin's
    // declared adaptation version (KBSEPlugin_AdaptVersion) — plugins normally
    // do NOT need to call this. Appended at the END of the struct — interface
    // is append-only.
    UInt32 (* GetCoreVersion)(void);

    // ── Device creation / reset hooks (v17+) ─────────────────────────────
    // Centralized IDirect3D9::CreateDevice + IDirect3DDevice9::Reset hooks.
    // Core installs one body-hook per function; plugins register callbacks
    // that mutate D3DPRESENT_PARAMETERS in place. Real* accessors are the
    // trampolines (bypass callbacks, never re-enter the hooks). Appended at
    // the END of the struct — the interface is append-only (prebuilt plugin
    // DLLs read members by fixed offset; never insert mid-struct).
    bool (* RegisterCreateDeviceCallback)(KBSE_CreateDevice_Callback callback);
    bool (* RegisterDeviceResetCallback)(KBSE_DeviceReset_Callback callback);
    HRESULT (__stdcall * RealCreateDevice)(
        IDirect3D9* d3d9, UINT Adapter, D3DDEVTYPE DeviceType, HWND hFocusWindow,
        DWORD BehaviorFlags, D3DPRESENT_PARAMETERS* pPresentationParameters,
        IDirect3DDevice9** ppReturnedDeviceInterface);
    HRESULT (__stdcall * RealReset)(
        IDirect3DDevice9* device, D3DPRESENT_PARAMETERS* pPresentationParameters);

    // ── UI control event callback (v18+) ───────────────────────────────────
    // Core installs ONE hook on the game's hover dispatcher and lazily patches
    // the frame vtable +0x58 (handle_event) slot of every form it sees. Plugins
    // register a callback that receives (frame, eventCode, controlName) for
    // control events (0xC = click). Appended at the END of the struct — the
    // interface is append-only (prebuilt plugin DLLs read members by fixed
    // offset; never insert mid-struct).
    bool (* RegisterUiControlEventCallback)(KBSE_UiControlEvent_Callback callback);

    // ── Call a Lua global by name (v18+) ───────────────────────────────────
    // Call a Lua global function by name (no arguments, no return). Core owns all
    // Lua VM interaction. Returns 1 if the function existed and was invoked,
    // 0 on: null name / VM not ready / not a function / SEH fault. Safe to call
    // from the UI control-event callback context (interactive main thread).
    // Appended at the END of the struct — the interface is append-only.
    int (* CallLuaGlobal)(const char* name);

    // ── Directory enumeration hooks (v19+) ─────────────────────────────────
    // Core owns the FindFirstFileW/A + FindNextFileW/A + GetFileAttributesW/A
    // hooks AND the enumeration-handle lifetime (append-only; variant cores
    // stub these). Zero callbacks = exact pass-through.
    bool (* RegisterFindFirstFileWCallback)(KBSE_FindFirstFileW_Callback callback);
    bool (* RegisterFindFirstFileACallback)(KBSE_FindFirstFileA_Callback callback);
    bool (* RegisterGetFileAttributesWCallback)(KBSE_GetFileAttributesW_Callback callback);
    bool (* RegisterGetFileAttributesACallback)(KBSE_GetFileAttributesA_Callback callback);
    // Real accessors (trampolines; bypass all callbacks). RealFindClose closes a
    // real enumeration handle; a core pseudo-handle must NOT be passed to it.
    HANDLE (WINAPI *RealFindFirstFileW)(LPCWSTR, LPWIN32_FIND_DATAW);
    HANDLE (WINAPI *RealFindFirstFileA)(LPCSTR,  LPWIN32_FIND_DATAA);
    BOOL   (WINAPI *RealFindNextFileW)(HANDLE, LPWIN32_FIND_DATAW);
    BOOL   (WINAPI *RealFindNextFileA)(HANDLE, LPWIN32_FIND_DATAA);
    BOOL   (WINAPI *RealFindClose)(HANDLE);
    DWORD  (WINAPI *RealGetFileAttributesW)(LPCWSTR);
    DWORD  (WINAPI *RealGetFileAttributesA)(LPCSTR);
    // ── GetFileSize override (v19+) ────────────────────────────────────────
    // Core owns the GetFileSize hook; a plugin serving a synthetic handle whose
    // logical length differs from the backing file's on-disk size registers here.
    bool  (*RegisterGetFileSizeCallback)(KBSE_GetFileSize_Callback callback);
    DWORD (WINAPI *RealGetFileSize)(HANDLE, LPDWORD);
};

struct PluginInfo {
    UInt32  infoVersion;
    const char* name;
    UInt32  version;
};

// ── DLL adaptation-version export (v16+) ───────────────────────────────────
// PLUGINS ONLY RECORD their adaptation version here; the CORE reads it and
// runs the unified startup version check. Before including this header, define
// KBSE_DLL_ADAPT_VERSION to the core version this plugin was built/adapted for
// (see KBSE_CORE_VERSION in the core). Then place KBSE_EXPORT_ADAPT_VERSION()
// anywhere at file scope — it exports KBSEPlugin_AdaptVersion(), which the core
// probes via GetProcAddress. If not defined, the export returns 0 (generic).
#ifndef KBSE_DLL_ADAPT_VERSION
#define KBSE_DLL_ADAPT_VERSION 0
#endif

#define KBSE_EXPORT_ADAPT_VERSION() \
    extern "C" __declspec(dllexport) ::UInt32 KBSEPlugin_AdaptVersion() { \
        ::UInt32 v = (::UInt32)KBSE_DLL_ADAPT_VERSION; \
        return v; \
    }

typedef bool (* _KBSEPlugin_Load)(const KBSEInterface* kbse);
typedef bool (* _KBSEPlugin_Preload)(const KBSEInterface* kbse);

// KBEE (editor.exe) plugin-load entry. Same signature as _KBSEPlugin_Load but
// dispatched by the core ONLY under the KBEE (editor) host variant. A variant
// plugin (e.g. kbee_crashlog) exports both: KBEEPlugin_Load = real loader,
// KBSEPlugin_Load = refusal stub so it never loads as a game plugin.
typedef bool (* _KBEEPlugin_Load)(const KBSEInterface* kbse);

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
