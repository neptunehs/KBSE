# Centralized Hook API (KBSEInterface)

## Overview

`kbse_core` (`version.dll`) owns exactly ONE hook per API function. Plugins register callbacks via `KBSEInterface` — they never install hooks directly.

## Interface Version

- **v1**: Initial release (CreateFileW only)
- **v2**: Added timing hooks (GetTickCount, GetTickCount64, timeGetTime, QueryPerformanceCounter)
- **v3**: Added CreateFileA + D3D9 rendering hooks
- **v4**: Added game function hooks (mesh-loading, Lua file loader) + PeekMessageW
- **v5**: Added `RegisterLuaCFunction` — Lua bridge centralized in core. Plugins register C functions as Lua-callable without accessing `lua_State*`.
- **v6**: Added `RegisterSub807C90Callback` — mesh render tracking. Core resolves mesh pointer to model name from the model-name hash table.
- **v7**: Added game crash/log hooks (`RegisterGameAbortCallback` — game's unified abort routine, `RegisterGameLogCallback` — game log dispatch) + MessageBoxA/W hooks migrated into core. crashlog no longer installs its own hooks.
- **v8**: Added `GetLuaRegCrashState` — crash-time snapshot of core's Lua registration state (last reg source, saved reg list, VM state, hook flags), formatted for the crash report. Callable from crash handlers (VEH).
- **v9**: Added `RegisterCrashSnapshotCallback` + `GetCrashSnapshots` — centralized plugin crash-time snapshot registry. Any plugin may opt in; the core stores callbacks and enumerates them from crash handlers (VEH / abort / MessageBox). VEH-safe: no heap, no locks, each callback body invoked inside `__try` so a faulting snapshot cannot take down the report.
- **v10**: Added `RegisterAnimLoadCallback` — per-unit animation (.bsa) load interception, used by model/form replacement (`bmaChange`/`bsaChange`/`bmaGet`/`bsaGet`/`bmaRestore`).
- **v11**: Added centralized file-I/O hooks — `RegisterReadFileCallback` / `RegisterSetFilePointerCallback` / `RegisterSetFilePointerExCallback` / `RegisterCloseHandleCallback`, plus `Real*` trampoline accessors (`RealReadFile`, `RealSetFilePointerEx`, `RealCreateFileW/A`) so plugins can do their own file IO without re-entering hooks.
- **v13**: Added KFS file-object method hooks — `RegisterKfsReadCallback` / `RegisterKfsSeekCallback` / `RegisterKfsPosQueryCallback` / `RegisterKfsCloseCallback` (virtualize kfs archive read/seek/pos-query/close for central-directory caching).
- **v14**: Added `RegisterArchiveOpenCallback` — fires right after kfs archive open with `cdOffset`/`cdSize`/`baseOffset`, so a plugin can preload the central directory and serve the structure-parser's millions of 1-byte reads from memory.
- **v15**: Added `RegisterDeleteFileACallback` (pre-hook) + `RegisterMoveFileACallback` (post-hook) + `RealDeleteFileA`/`RealMoveFileA` accessors — for the save guardian (KBCW saves via temp → `DeleteFileA`(old) → `MoveFileA`(temp→.sav)).
- **v16**: Added `GetCoreVersion` (core release query) + the `KBSEPlugin_AdaptVersion` export contract (`KBSE_DLL_ADAPT_VERSION` / `KBSE_EXPORT_ADAPT_VERSION`) — the core runs a unified startup version check against each plugin's declared adaptation version. Also added variant plugin-load dispatch (`KBSEPlugin_Load` for kb.exe / `KBEEPlugin_Load` for editor.exe) for the dual-host core.

## Registration Methods (all return bool)

### CreateFileW (v1)
```c
bool (*RegisterCreateFileWCallback)(KBSE_CreateFileW_Callback callback);
```
Callback: return true + set `*outHandle` to intercept.

### CreateFileA (v3)
```c
bool (*RegisterCreateFileACallback)(KBSE_CreateFileA_Callback callback);
```
Callback: same pattern as CreateFileW but ANSI strings.

### Timing Functions (v2)
```c
bool (*RegisterGetTickCountCallback)(KBSE_GetTickCount_Callback callback);
DWORD (*RealGetTickCount)();

bool (*RegisterGetTickCount64Callback)(KBSE_GetTickCount64_Callback callback);
ULONGLONG (*RealGetTickCount64)();

bool (*RegistertimeGetTimeCallback)(KBSE_timeGetTime_Callback callback);
DWORD (*RealtimeGetTime)();

bool (*RegisterQueryPerformanceCounterCallback)(KBSE_QueryPerformanceCounter_Callback callback);
BOOL (*RealQueryPerformanceCounter)(LARGE_INTEGER* lpCounter);
```

### D3D9 Rendering Hooks (v3)

#### EndScene
```c
bool (*RegisterEndScenePreCallback)(KBSE_EndScene_Pre_Callback cb);
bool (*RegisterEndScenePostCallback)(KBSE_EndScene_Post_Callback cb);
```

#### DrawIndexedPrimitive
```c
bool (*RegisterDIPCallback)(KBSE_DIP_Callback cb);
// Return true → skip original DIP (callback handled it)
```

#### SetVertexShaderConstantF
```c
bool (*RegisterSetVertexShaderConstantFPreCallback)(KBSE_VSCF_Pre_Callback cb);
bool (*RegisterSetVertexShaderConstantFPostCallback)(KBSE_VSCF_Post_Callback cb);
```

#### SetStreamSource
```c
bool (*RegisterSetStreamSourcePreCallback)(KBSE_SS_Pre_Callback cb);
bool (*RegisterSetStreamSourcePostCallback)(KBSE_SS_Post_Callback cb);
```

#### SetIndices
```c
bool (*RegisterSetIndicesPreCallback)(KBSE_SI_Pre_Callback cb);
bool (*RegisterSetIndicesPostCallback)(KBSE_SI_Post_Callback cb);
```

#### SetVertexDeclaration
```c
bool (*RegisterSetVertexDeclarationPreCallback)(KBSE_SVD_Pre_Callback cb);
bool (*RegisterSetVertexDeclarationPostCallback)(KBSE_SVD_Post_Callback cb);
```

#### SetTransform
```c
bool (*RegisterSetTransformPreCallback)(KBSE_ST_Pre_Callback cb);
bool (*RegisterSetTransformPostCallback)(KBSE_ST_Post_Callback cb);
```

#### SetVertexShader
```c
bool (*RegisterSetVertexShaderPreCallback)(KBSE_SVS_Pre_Callback cb);
bool (*RegisterSetVertexShaderPostCallback)(KBSE_SVS_Post_Callback cb);
```

### Lua Bridge — RegisterLuaCFunction (v5)

```c
// Plugin-provided function type (signature matches Lua 5.1 lua_CFunction)
typedef int (*KBSE_LuaFunction)(void* luaState);

bool (*RegisterLuaCFunction)(const char* tableName, const char* funcName, KBSE_LuaFunction func);
```

Registers a C function as callable from game Lua scripts. Core handles all Lua VM interaction — plugins never access `lua_State*` directly.

**How it works**:
1. Core pattern-scans kb.exe `.text` for Lua 5.1 C API functions (`lua_pcall`, `lua_pushcclosure`, `lua_setfield`, `lua_pushstring`, `lua_createtable`, `luaL_loadbuffer`, `lua_setglobal`)
2. Core hooks `lua_pcall` to capture `lua_State*` (also captures early state from the Lua file loader hook)
3. Registrations made before `lua_State*` is available are cached in a fixed array (`MAX_LUA_REGS = 64`)
4. When `lua_State*` is captured (from either hook), all cached registrations are injected via `lua_pushcclosure` + Lua snippet (which avoids needing `lua_getfield`)
5. Subsequent `RegisterLuaCFunction` calls inject immediately

**Table semantics**:
- `tableName == ""` → function registered as global (`funcName()` in Lua)
- `tableName != ""` → function registered in table (`tableName.funcName()` in Lua), table auto-created if missing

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

**Security**: Core owns `lua_pushcclosure` + `lua_setfield` calls. Plugins only provide the function body. No `lua_State*` leakage.

**Cache queue**: Fixed array of 64 `{table[64], name[64], func}` entries.

### Game Function Hooks (v4+)

#### Mesh Loading
```c
bool (*RegisterSub828BB0Callback)(KBSE_Sub828BB0_Callback callback);
```
Observation-only callback fires after game loads a BMA/BMS mesh. Filename + Mesh_c pointer passed.

#### Mesh Render (v6)
```c
bool (*RegisterSub807C90Callback)(KBSE_Sub807C90_Callback callback);
```
Callback fires after the mesh-render function renders a mesh. Provides resolved model name + mesh pointer.
The core resolves model name from the model-name hash table before calling the trampoline.

**Resolution path**: `a1` (scene context) → `*(a1+204)` (scene context struct) → `*(ctx+536)` (Mesh_c** array) → `array[a2->m128_i32[0]]` (meshIndex from RenderEntry) → hash table lookup at the model-name hash table

**Timing**: Callbacks fire BEFORE the trampoline (which contains the D3D9 DIP call), so DIP callbacks
can read per-mesh model name set by this hook.

#### PeekMessageW
```c
bool (*RegisterPeekMessageWCallback)(KBSE_PeekMessageW_Callback callback);
```
Callback fires after real PeekMessageW returns. Used for input interception/observation (mouse, keyboard).

#### Lua Loader
```c
bool (*RegisterLuaLoaderCallback)(KBSE_Sub5CE270_Callback callback);
```
Callback fires when game loads a Lua file via the Lua file loader. Provides `lua_State*` (from EAX per `__userpurge` convention) and Source filename. Observation-only.

### Game Crash / Log Hooks (v7)

#### Game Abort — authoritative controlled-abort capture
```c
bool (*RegisterGameAbortCallback)(KBSE_GameAbort_Callback callback);
```
Callback receives the **pre-formatted abort reason**. The game's unified abort routine is the single place every "Application aborted!" popup goes through (`__vsnprintf` → MessageBox → `_exit(1)`). Controlled aborts do NOT raise an exception, so VEH stays silent; this hook is the only authoritative crash-cause capture point.

**Trampoline mechanics**: the function is `__cdecl` varargs (`[esp]=ret, [esp+4]=fmt, [esp+8..]=varargs`). Core's naked trampoline preserves the original stack, formats via `_vsnprintf(msg, ..., fmt, (va_list)&varargs[0])`, dispatches callbacks, then `jmp`s back to the original so the game continues with its popup + `_exit`. The function never returns — the hook must always `jmp` to the trampoline, never `ret`.

#### Game Log Dispatch — real-time log lines
```c
bool (*RegisterGameLogCallback)(KBSE_GameLog_Callback callback);
```
Callback receives a **pre-formatted log line**. The game's log-dispatch routine formats + dispatches every log line to sinks; Lua load/execute errors (`"LUA FILE %s LOAD ERROR!\n%s"` / `"...EXECUTE ERROR!\n%s"`) and warnings all flow through it. Same varargs trampoline pattern; this function DOES return normally, so the `jmp` to the trampoline preserves the original call exactly.

#### MessageBoxA / MessageBoxW
```c
bool (*RegisterMessageBoxACallback)(KBSE_MessageBoxA_Callback callback);
bool (*RegisterMessageBoxWCallback)(KBSE_MessageBoxW_Callback callback);
```
Core owns ONE hook per user32 MessageBox function (installed lazily via `GetProcAddress` at register time, never `LoadLibraryA` from DllMain). Callbacks observe `text/caption/uType` BEFORE the real function runs; core then calls the real function via its trampoline. Absorbs the old plugin-side MessageBox hooks (07-21 task).

### DeleteFileA / MoveFileA (v15)

```c
bool (*RegisterDeleteFileACallback)(KBSE_DeleteFileA_Callback callback); // pre-hook
bool (*RegisterMoveFileACallback)(KBSE_MoveFileA_Callback callback);     // post-hook
BOOL (WINAPI *RealDeleteFileA)(LPCSTR lpFileName);
BOOL (WINAPI *RealMoveFileA)(LPCSTR lpExistingFileName, LPCSTR lpNewFileName);
```

KBCW writes saves as temp file → `DeleteFileA(old .sav)` → `MoveFileA(temp → .sav)`,
so the `CreateFileW` hook never sees the `.sav` itself. A save guardian snapshots in
the `DeleteFileA` **pre**-hook (before the old save is destroyed) and validates +
auto-rolls-back in the `MoveFileA` **post**-hook (after the new save lands). Resolved
via `KernelBaseProc`; callbacks observe (void) — the real call always runs. `Real*`
accessors let the plugin do its own file management without re-entering the hooks.

### Core Version Query + Plugin Adaptation Version (v16)

```c
UInt32 (*GetCoreVersion)(void);
```

Returns the running kbse_core release (`KBSE_CORE_VERSION`). Plugins normally do
NOT need to call this — the core runs a unified startup version check itself:

1. Plugins declare the core version they were built/adapted for by defining
   `KBSE_DLL_ADAPT_VERSION` before including `PluginAPI.h`, then placing
   `KBSE_EXPORT_ADAPT_VERSION()` at file scope — it exports
   `KBSEPlugin_AdaptVersion()`, which the core probes via `GetProcAddress`.
2. `CheckPluginCoreVersion` compares `KBSE_CORE_VERSION` (currently **16**)
   against each plugin's declaration: `adapt < core` → warning dialog
   (Continue/Abort); `adapt == 0` → treated as generic (older plugin without a
   declaration); `adapt > core` → logged only (newer plugin on an older core).
3. All current plugins declare `KBSE_DLL_ADAPT_VERSION 16`.

### Variant load dispatch (v16, dual host)

The core runs under both kb.exe (game) and editor.exe (map editor, UPX-packed).
Plugin loading is dispatched by host variant:

- kb.exe → probes `KBSEPlugin_Load`
- editor.exe → probes `KBEEPlugin_Load` (same `_KBSEPlugin_Load` signature)

A variant plugin (e.g. `kbee_crashlog`) exports both: `KBEEPlugin_Load` = real
loader, `KBSEPlugin_Load` = refusal stub (returns false) so it can never be
pulled in by the game path. Host-variant detection is non-filename — see
`AGENTS.md` "Dual-Exe Host Support" (`ScanHostForKbee`, UPX-section based,
safe from DllMain).

## Callback Type Signatures

Full types in `PluginAPI.h`. Key patterns:

### EndScene
```c
typedef void (*KBSE_EndScene_Pre_Callback)(IDirect3DDevice9* device);
typedef void (*KBSE_EndScene_Post_Callback)(IDirect3DDevice9* device);
```

### DrawIndexedPrimitive (observing + intercepting)
```c
typedef bool (*KBSE_DIP_Callback)(
    IDirect3DDevice9* device,
    D3DPRIMITIVETYPE* PrimitiveType, INT* BaseVertexIndex,
    UINT* MinVertexIndex, UINT* NumVertices,
    UINT* StartIndex, UINT* PrimitiveCount);
```
Return `true` → skip original DIP (callback fully handled the draw call).

### Observation functions (pre = can modify args, post = read-only notification)
```c
typedef void (*KBSE_VSCF_Pre_Callback)(
    IDirect3DDevice9* device,
    UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount);
typedef void (*KBSE_VSCF_Post_Callback)(
    IDirect3DDevice9* device,
    UINT StartRegister, CONST float* pConstantData, UINT Vector4fCount);

typedef void (*KBSE_SS_Pre_Callback)(
    IDirect3DDevice9* device,
    UINT StreamNumber, IDirect3DVertexBuffer9* pStreamData,
    UINT OffsetInBytes, UINT Stride);
typedef void (*KBSE_SS_Post_Callback)(/* same params */);

typedef void (*KBSE_SI_Pre_Callback)(
    IDirect3DDevice9* device, IDirect3DIndexBuffer9* pIndexData);
typedef void (*KBSE_SI_Post_Callback)(/* same */);

typedef void (*KBSE_SVD_Pre_Callback)(
    IDirect3DDevice9* device, IDirect3DVertexDeclaration9* pDecl);
typedef void (*KBSE_SVD_Post_Callback)(/* same */);

typedef void (*KBSE_ST_Pre_Callback)(
    IDirect3DDevice9* device,
    D3DTRANSFORMSTATETYPE State, CONST D3DMATRIX* pMatrix);
typedef void (*KBSE_ST_Post_Callback)(/* same */);

typedef void (*KBSE_SVS_Pre_Callback)(
    IDirect3DDevice9* device, IDirect3DVertexShader9* pShader);
typedef void (*KBSE_SVS_Post_Callback)(/* same */);
```

### Game function hooks (v4)
```c
// mesh-loading function
typedef void (*KBSE_Sub828BB0_Callback)(const char* filename, void* meshPtr);

// mesh-render function (per-mesh model name, resolved from hash table)
typedef void (*KBSE_Sub807C90_Callback)(const char* modelName, void* meshPtr);

// PeekMessageW — window message loop
typedef void (*KBSE_PeekMessageW_Callback)(LPMSG lpMsg, BOOL result);

// Lua file loader
// L = lua_State* (from EAX in __userpurge convention), source = Lua filename
typedef void (*KBSE_Sub5CE270_Callback)(void* L, const char* source);
```

### Game crash/log callbacks (v7)
```c
// game unified abort (pre-formatted reason; NEVER returns)
typedef void (*KBSE_GameAbort_Callback)(const char* message);

// game log dispatch (pre-formatted line; DOES return)
typedef void (*KBSE_GameLog_Callback)(const char* message);

// MessageBoxA/W — observation before the real call
typedef void (*KBSE_MessageBoxA_Callback)(LPCSTR text, LPCSTR caption, UINT uType);
typedef void (*KBSE_MessageBoxW_Callback)(LPCWSTR text, LPCWSTR caption, UINT uType);
```

## Design Decisions

### Why function-body hooks instead of vtable proxy?

The old `d3d9.dll` approach replaced the entire DLL to get `Direct3DCreate9`. In the plugin model, d3d9.dll is already loaded by the game before our plugins start. The proven approach (from `kbse_meshinject.cpp`) is:

1. Poll for `d3d9.dll` via `GetModuleHandleA`
2. Create a temporary D3D9 device to read vtable function addresses
3. Install 5-byte JMP hooks on function *bodies* (not vtable entries)
4. Release temp resources — hooks persist in the code pages

This survives device resets and works with any d3d9.dll (real, DXVK, etc.).

### Why pre/post separation for observation functions?

Two scenarios:
- **Meshing inject** needs DIP to conditionally replace geometry (no post, it handles the call itself)
- **Dump plugin** needs DIP post to observe what was drawn (doesn't modify anything)

Pre callbacks run before the original function, post callbacks after. DIP is special — a single callback returns `bool` to claim the call.

### D3D9 vtable index constants

| Function | Index | Notes |
|----------|-------|-------|
| EndScene | 42 | |
| SetTransform | 44 | Was incorrectly 138 in v1 — caused null pointer crash |
| DrawIndexedPrimitive | 82 | |
| SetVertexDeclaration | 87 | Was incorrectly 97 in v1 — hooked SetVertexShaderConstantF instead |
| SetVertexShader | 92 | |
| SetVertexShaderConstantF | 94 | |
| SetStreamSource | 100 | |
| SetIndices | 104 | Was incorrectly 103 in v1 — hooked SetStreamSourceFreq instead |

Verified against Windows 10 SDK 10.0.22621.0 d3d9.h. The vtable has 3 IUnknown methods (QI=0, AddRef=1, Release=2) followed by 119 IDirect3DDevice9 methods.

**Real d3d9 trampoline note (2026-07)**: real d3d9.dll slot implementations often start with `6A xx B8 <imm32> E8 <rel32>` (MSVC `__chkstk`-style stack probe: `push frame_size; mov eax, helper; call helper`). `HookHelpers.h` must decode those instructions to their true lengths (`6A`→2, `B8`→5, `E8`→5) and re-base copied `E8`/`E9`/`0F 80-8F` rel32 displacements for the trampoline address (`new_disp = old_disp + (orig_addr − tramp_addr)`). Without this the 5-byte hook cuts `mov eax, imm32` mid-instruction (minidump-proven AV reading the absorbed `E9` jmpBack opcode as part of the immediate) and copied relative calls jump to the wrong target.

## Hook Order

When core hooks fire:
1. Pre-callbacks in registration order
2. For observation functions: core calls trampoline (real function)
3. Post-callbacks in registration order

For DIP: callbacks run before trampoline. If any returns true → skip trampoline.

## Design Decisions

### Why F10 polling thread instead of EndScene GetAsyncKeyState?

During dump recording, the DIP callback locks GPU vertex buffers and writes hex data to files. This causes severe frame drops (0.2 FPS). EndScene is called too rarely for reliable GetAsyncKeyState polling.

**Solution**: A dedicated thread (80ms interval) polls F10 with edge detection and sets a `volatile LONG` flag via `InterlockedExchange`. EndScene checks and clears the flag. This ensures the key press is captured regardless of frame rate.

**Thread safety**: The thread only writes one `volatile LONG`. All recording state (`g_recording`, file handles) is accessed only from the render thread (D3D9 callbacks).

### Don't skip DIP processing on stop request

Previous attempt: when F10 stop was requested mid-frame, DIP skipped remaining vertex processing. This caused incomplete frame data. 

**Correct behavior**: Let the frame finish completely (all DIPs write their data), then EndScene handles the stop. Data integrity over responsiveness.

### Hook callback timing: before vs after trampoline

When a hook's callback needs to set state consumed by a DIFFERENT hook (e.g., the mesh-render hook sets model name → DIP reads it), the callback must fire **before** the trampoline. DIP callbacks run during the trampoline execution — if the mesh-render callback fires after the trampoline, DIP reads stale data from the previous mesh.

**Rule**: If hook A's callbacks produce data consumed by hook B's callbacks that fire during the trampoline of A, dispatch A's callbacks BEFORE the trampoline.

```cpp
// CORRECT: callbacks fire before trampoline
static unsigned int __fastcall HookedSub807C90(void* a1, void* a2) {
    // 1. Resolve state
    // a2 is RenderEntry* (NOT Mesh_c*). Use a1 to get scene context:
    DWORD ctx = *(DWORD*)((DWORD)a1 + 204);
    int meshIndex = ((int*)a2)[0];           // RenderEntry.meshIndex
    DWORD meshPtr = *(DWORD*)(*(DWORD*)(ctx + 536) + 4 * meshIndex);
    resolveModelNameFromHashTable(meshPtr);  // look up in model-name hash table
    // 2. Dispatch callbacks (DIP fires during trampoline, reads current model name)
    for (int i = 0; i < count; i++) callbacks[i](modelName, a2);
    // 3. Trampoline (D3D9 DIP hook chain fires during this)
    return g_real(a1, a2);
}
```

### Model hash table

Game's global hash table mapping model filename → Mesh_c pointer.

- **Address**: `0x1947D60` (accessible via `(DWORD*)((DWORD)GetModuleHandleA("kb.exe") + 0x1947D60)`)
- **Size**: `int[16386]` (65544 bytes)
- **Slot format**: 16 bytes per entry = `[mesh_ptr, key_string_ptr, hash_value, flag]`
- **Metadata at byte offset 0x4000**: `mask` (slot_count - 1) and `probe_limit` (max probe steps)
- **Lookup**: hash-table lookup `(table, key_string)` → returns slot pointer or NULL
- **Insert**: hash-table insert `(table, mesh_ptr, name_ptr+12)`

Hash table iteration to resolve mesh_ptr → model_name:
```cpp
DWORD* table = (DWORD*)((DWORD)kbExe + 0x1947D60);
int mask = table[0x1000]; // mask at DWORD offset 0x1000 = byte offset 0x4000
for (int i = 0; i <= mask; i++) {
    if (table[i * 4] == (DWORD)meshPtr) {
        const char* name = (const char*)table[i * 4 + 1]; // +4 bytes = key_ptr
        break;
    }
}
```

### RenderEntry data structure (96 bytes, 6× __m128)

The `a2` parameter of the mesh-render hook is NOT a `Mesh_c*` — it's a `RenderEntry*` (96 bytes).

| Offset | Field | Access in code | Meaning |
|--------|-------|----------------|---------|
| 0x00 | meshIndex | `((int*)a2)[0]` | Index into `*(ctx+536)` mesh ptr array |
| 0x10 | vertexOffset | `((int*)a2)[4]` | Vertex start offset for DIP |
| 0x20 | bboxMin | `((__m128*)a2)[2]` | Bounding box min |
| 0x30 | bboxMax | `((__m128*)a2)[3]` | Bounding box max |
| 0x40 | instanceIndex | `((int*)a2)[0x10]` | Instance ID (alpha sort) |
| 0x44 | textureId | `((int*)a2)[0x11]` | Texture/material ID |
| 0x50 | boneIndex | `((BYTE*)a2)[0x50]` | Bone/skin matrix index |

Scene context resolution from the mesh-render hook's `a1`:
```cpp
DWORD ctx = *(DWORD*)((DWORD)a1 + 204);        // scene context struct
DWORD* meshArray = *(DWORD**)(ctx + 536);       // Mesh_c** array
int meshIndex = ((int*)a2)[0];                  // from RenderEntry
DWORD meshPtr = meshArray[meshIndex];           // Mesh_c* for hash table lookup
```

### Game function hook address calculation

Game functions offset from kb.exe are discovered via static analysis. kb.exe's image base is `0x400000`. 
When the game loads, the actual base is different (e.g., `0x00400000`).

**Pattern used in `kbse_core.cpp`**:
```cpp
DWORD base = (DWORD)kbExe;
DWORD addr = base - 0x400000 + VA;
```

**Critical**: The third operand must be the **VA** (virtual address), NOT the file/RVA offset.
- The `base - 0x400000` gives the module's actual load offset
- Adding the VA gives the actual runtime address

**Correct example** (Lua file loader):
```cpp
// The Lua file loader's virtual address is 0x5CE270
// Actual runtime base = 0x00400000 (example)
// RVA = 0x5CE270 - 0x400000 = 0x1CE270
// addr = 0x00400000 + 0x1CE270 = 0x005CE270 ✓
DWORD addr = base - 0x400000 + 0x5CE270; // VA, not RVA
```

### Common Mistake: Using file offset instead of the VA in the address formula

**Symptom**: Hook installation targets incorrect address 2+ MB below the actual function. The hook installs but the game never crashes — the function just never triggers the callback.

**Cause**: The `base - 0x400000 + offset` formula expects a VA (e.g., `0x5CE270`), but a file offset (e.g., `0x1CE270`) was used. When the offset is smaller than `0x400000`, the result underflows: `base + (0x1CE270 - 0x400000) = base - 0x231D90`.

**Fix**: Verify the offset value. If it's `< 0x400000`, it's likely a file offset, not a VA. Convert by adding `0x400000` to get the VA: `0x1CE270 + 0x400000 = 0x5CE270`.

### Common Mistake: Matching `a2` against `Mesh_c*` hash table in the mesh-render hook

**Symptom**: All DIP output shows the same model name even in multi-unit battle scenes. `g_currentModelName` is always empty → fallback to `g_lastModelFile` (last CreateFileA-seen file).

**Cause**: the mesh-render hook's `a2` parameter is a `RenderEntry*` (6× __m128 array = 96 bytes), NOT a `Mesh_c*`. Hash table iteration `table[i*4] == (DWORD)a2` never matches.

```cpp
// WRONG: a2 is not Mesh_c*
for (int i = 0; i <= mask; i++) {
    if (table[i * 4] == (DWORD)a2) { // NEVER matches
```

**Fix**: Use `a1` (scene context) + `a2` (RenderEntry) to resolve Mesh_c*:

```cpp
// CORRECT: a1 gives scene context, a2[0] is meshIndex
DWORD ctx = *(DWORD*)((DWORD)a1 + 204);
int meshIndex = ((int*)a2)[0];
DWORD meshPtr = *(DWORD*)(*(DWORD*)(ctx + 536) + 4 * meshIndex);
// then look up meshPtr in hash table
```

**Prevention**: Always verify the type of `a2` in `__fastcall` game functions. If the decompiler shows `__m128*`, it's NOT a Mesh_c* — it's a RenderEntry or similar descriptor array. Check the CALLING context (who calls this function and with what argument) to find the true Mesh_c* resolution path.

### Never hook the same API from two plugins

`dstocw.dll` originally hooked `CreateFileA` directly via `Hook::Install`. When `kbse_dump` registered a `CreateFileA` callback via core, core installed a SECOND hook at the same address, overwriting dstocw's JMP. The result: dstocw's trampoline contained a stale relative JMP offset that jumped to garbage when executed from a different address.

**Fix**: Port dstocw to use `RegisterCreateFileACallback` instead of installing its own hook. The `TryHandleDarksideFile` function has the exact same signature as `KBSE_CreateFileA_Callback`, so no wrapper needed.

## Plugin Development Rules

1. **Never call `Install()` on a Hook struct** — core does that
2. **Do not hook the same function in two plugins** — register callbacks instead
3. **Do not read/write the same global state** between plugins (they're separate DLLs)
4. **Output file names should be unique** between plugins to avoid conflicts
5. **For internal file operations in a CreateFile callback, resolve the real CreateFile address via GetProcAddress** from kernelbase.dll (bypasses all hooks and prevents recursion)
6. **Game function hooks (mesh-loading, Lua file loader)**: These are non-standard calling convention (`__fastcall`, `__userpurge`). The core owns the naked asm trampoline — plugins must never hook game functions directly.
7. **Lua file loader specifically**: Uses `__userpurge` convention — `EAX` = `lua_State*`, source filename on stack. The core's naked asm hook preserves all registers and extracts both values for the callback dispatch.
