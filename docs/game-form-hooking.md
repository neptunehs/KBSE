# Game Form Hooking (RTTI-based State Detection)

## Purpose

Detect game state transitions in KB:CW by hooking C++ class constructors of game form objects (`game_form_*_c`). This avoids fragile pattern-matching on Lua filenames or rendering state.

## How It Works

1. KB:CW uses a C++ form manager to switch between screens (map, arena battle, loading, menu, etc.)
2. Each form is a C++ class with RTTI — the `TypeDescriptor` is embedded in the binary at a known address
3. The class's constructor is a function at a known file offset (from `kb.exe` base)
4. Hooking the constructor lets you know when the game **enters** that state
5. Hooking another form's constructor (e.g., map form) detects **exit** from the previous state

## Pattern

### Entry Detection: Hook the form's constructor

```cpp
// Offset from kb.exe base (found via RTTI TypeDescriptor → vtable → constructor)
#define KBSE_OFFSET_ARENA_CTOR   0xDC3E9

static Hook     g_hookArenaCtor;
static DWORD    g_arenaCtorTrampoline = 0;
static bool     g_bInArena = false;

extern "C" void AcknowledgeArenaCtor() {
    if (!g_bInArena) {
        g_bInArena = true;
        // Activate state-specific behavior
    }
}

static void __declspec(naked) HookedArenaCtor() {
    __asm {
        push eax
        push ecx
        push edx
        call AcknowledgeArenaCtor
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_arenaCtorTrampoline]
    }
}
```

### Exit Detection: Hook a different form's constructor

When the arena ends, the game creates a map form. Hooking `game_form_map_c`'s constructor detects the state exit:

```cpp
#define KBSE_OFFSET_MAP_CTOR     0x113DC0

extern "C" void AcknowledgeMapCtor() {
    if (g_bInArena) {
        // Arena just ended — clean up
        g_bInArena = false;
    }
}
```

### Installation

```cpp
static bool InstallGameHooks() {
    HMODULE hKb = GetModuleHandleA("kb.exe");
    if (!hKb) return false;

    g_addrArenaCtor = (DWORD)hKb + KBSE_OFFSET_ARENA_CTOR;
    if (g_hookArenaCtor.Install(g_addrArenaCtor, HookedArenaCtor)) {
        g_arenaCtorTrampoline = (DWORD)g_hookArenaCtor.trampoline;
        KBLog("Arena ctor hooked at 0x%X", g_addrArenaCtor);
    }

    g_addrMapCtor = (DWORD)hKb + KBSE_OFFSET_MAP_CTOR;
    if (g_hookMapCtor.Install(g_addrMapCtor, HookedMapCtor)) {
        g_mapCtorTrampoline = (DWORD)g_hookMapCtor.trampoline;
    }
    return true;
}
```

## Finding Offsets

1. In your binary analysis tool, search for the RTTI TypeDescriptor string (e.g., `game_form_arena_c`)
2. The TypeDescriptor is at a known `.rdata` address
3. Follow the RTTI chain: TypeDescriptor → `__RTTICompleteObjectLocator` → `__RTTIClassHierarchyDescriptor` → `__RTTIBaseClassArray` → vtable
4. The vtable's first entry is usually the destructor, second is the constructor
5. The constructor's offset (= VA − `.text` section base) is what you hook

## Known Offsets (kb.exe, KB:CW)

These constants are the symbolic names used with the KBSE form-hooking helpers:

| Form Class | TypeDescriptor | Constructor Offset | Purpose |
|---|---|---|---|
| `game_form_arena_c` | arena TD | `0xDC3E9` | Arena battle |
| `game_form_map_c` | map TD | `0x113DC0` | World map |
| `game_form_loading_c` | loading TD | — | Loading screen |
| `game_form_main_menu_c` | main-menu TD | — | Main menu |

## Constraints

- Constructor offsets are specific to the game binary version. Other versions/games need re-discovery.
- Constructor hooks use a `__declspec(naked)` trampoline — must preserve all registers (eax, ecx, edx at minimum).
- The trampoline must call the **real** constructor (`jmp [g_xxxTrampoline]`) — the hook is transparent to the game.
- Hooks installed via `HookHelpers.h` (MinHook-compatible trampoline engine).
- Installation must happen after `kb.exe` module is loaded (safe in `KBSEPlugin_Load`).