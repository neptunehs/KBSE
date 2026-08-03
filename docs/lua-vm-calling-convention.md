# Custom Lua VM Calling Convention

The game (KB:CW) uses a custom C++ runtime with an internal custom Lua VM (NOT the standard Lua C API). All statically-linked Lua 5.1 functions are dead code.

## Calling Convention for Registered C Functions

Registered C functions (e.g., `Game.uiAdd`) use `__fastcall` with:

- **ECX** = `vm_state` pointer (always valid when Lua calls the function)
- **EDX** = garbage (undefined — never use directly)
- **Return** = function returns to Lua caller

### Lifetime Safety

- A function registered via the VM's registration helper is **persisted** by the VM until the Lua state is destroyed (which happens during save-load / Lua reinit). The function pointer is stored in the VM's function table.
- The `vm_state` pointer in ECX is only valid during the call. Do NOT store it globally and use it later.

## Pattern: Read String Arguments

Always use the low-level VM helpers (entry points resolved from the game binary at plugin init). DO NOT call `ENTER_FUNC`.

### Correct Pattern

```cpp
// Resolve at init:
DWORD getArgCountFn = g_kbBase + GET_ARG_COUNT_LL;  // (ecx=vm_state) → eax = arg count
DWORD readStrArgFn = g_kbBase + READ_STR_ARG_LL;   // (ecx=vm_state, edx=index) → eax = char*

// In the __fastcall function (ecx = vm_state):
DWORD getArgCountFn = g_getArgCountFn;
DWORD readStrArgFn = g_readStrArgFn;
int argCount = 0;
__asm {
    mov ecx, vm_state
    call dword ptr [getArgCountFn]
    mov argCount, eax
}
if (argCount >= 1) {
    char* strArg = NULL;
    __asm {
        mov ecx, vm_state
        mov edx, 1            // 1-based index
        call dword ptr [readStrArgFn]
        mov strArg, eax
    }
}
return 0;
```

### Wrong Pattern (DO NOT USE)

```cpp
// DO NOT call ENTER_FUNC (the high-level context initializer).
// Calling it causes hang on save-load (infinite freeze).
// Its internal-state dependency expects full VM context that is not available
// during Lua reinit after save-load.

DWORD enterFn = g_kbBase + ENTER_FUNC;
// ...
__asm {
    mov ecx, vm_state
    call dword ptr [enterFn]    // ← HANGS on save-load
}
```

### Wrong Pattern (DO NOT USE)

```cpp
// DO NOT use the high-level GET_ARG_COUNT helper.
// It internally calls ENTER_FUNC which has internal-state dependency.
// Result: crash (NULL dereference).

DWORD getArgCountHigh = g_kbBase + GET_ARG_COUNT_HIGH;
// ...
__asm {
    call dword ptr [getArgCountHigh]  // ← CRASHES
}
```

## Available Low-Level Helpers

| Entry | Description | Signature |
|-------|-------------|-----------|
| GET_ARG_COUNT_LL | Low-level arg-count helper | `(ecx=vm_state) → eax = int argCount` |
| READ_STR_ARG_LL | Read string argument by index | `(ecx=vm_state, edx=index) → eax = char*` |
| READ_NUM_ARG_LL | Read number argument by index | `(ecx=vm_state, edx=index) → eax = float` |

These helpers operate directly on the VM stack at `frame_base + (index-1)*8`:
- offset +0: type tag (`0`=nil, `4`=string, `3`=number/float)
- offset +4: value (pointer for strings, float bits for numbers)

## Registration

Use the VM's C-function registration helper to register C functions into a Lua table:

```cpp
// Signature: registerCfn(vm_state, function_defs_array, table_name_string)
// Example: registerCfn(vm_state, &g_myFuncs, "Game");
```

The function defs array is an array of `{name_str_ptr, func_ptr}` pairs terminated by `{NULL, NULL}`.

## Save-Load Behavior

During save-load, the Lua state is destroyed and recreated. The VM calls the Lua init hook after recreation. Registered C functions must be re-registered at this point — they do NOT survive the state reset.

Use `g_savedRegs[]` to persist registration entries and re-flush them from the Lua init hook (see `kbse_core.cpp`).