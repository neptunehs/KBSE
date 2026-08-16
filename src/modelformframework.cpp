#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ── Plugin: modelformframework ────────────────────────────────────────────────
// Provides Lua-callable APIs to replace a unit's model (.bma) / animation (.bsa)
// at runtime — swap a unit's visual form to a custom model (per-instance).
//
// Lua API (registered on the "Game" table via core's RegisterLuaCFunction):
//   Game.bmaChange(cell, bmaname, modelnum?)
//     - replace the unit's model. If the atom defines numbered models
//       (e.g. cyclop.atom: model{0=cyclop.bma 1=cyclop_death.bma}):
//         modelnum given -> replace that slot only
//         modelnum omitted -> replace ALL slots
//       If the atom has a single (unnumbered) model, replace the active slot.
//   Game.bsaChange(cell, animname, bsaname)
//     - per-unit override: when this unit plays the action "animname", load
//       "bsaname" instead of the default .bsa. Records the override then
//       replays the action through the game's own play-anim entry
//       (play-animation entry): the native desc chain loads the bsa — core's
//       animation-load interception (RegisterAnimLoadCallback, v10+) swaps
//       the filename via g_animOverrides — and joins the unit to the engine's
//       animating list with a correctly configured anim object, so the
//       per-frame state machine advances it.
//   Game.bmaGet(cell, modelnum?) -> current model name (string)
//   Game.bsaGet(cell)           -> current anim override for this unit (string)
//   Game.bmaRestore(cell)       -> restore original model(s)
//
// Reverse-engineering summary (kb.exe, base 0x400000):
//   - Lua VM stack slot = {type DWORD, value DWORD} (8 bytes).
//     type=2 lightuserdata (value = raw ptr), type=7 object (value = wrapper,
//     the "ArgumentTyped_t<T>" whose T is stored at wrapper+0x14).
//     Numeric 0 = the current caster in the scripted_attack_framework context.
//   - GET_ARG_COUNT_LL ( ECX=vm_state) → EAX = arg count.
//   - READ_STR_ARG_LL ( ECX=vm_state EDX=index) → EAX = char*.
//   - READ_NUM_ARG_LL ( ECX=vm_state EDX=index) → EAX = float.
//   - PUSH_STR ( ECX=vm_state EDX=char*) pushes a string return.
//   - Unit resolution (client_arena_actor_c): <cell>+0x40 → <that>+0x80 →
//     client_arena_actor_c. Numeric 0 = framework current caster.
//   - client_arena_actor_c +0x10 = visual body (atom object); atom +0x9C =
//     array of mesh slot objects (count +0xA0, active index +0xA4). Each slot
//     is a 1F0h atom_engine_animmesh_c (dual vtable).
//   - Visual Mesh_c (BMA) is NOT at slot+0x140. That offset holds a ColMesh_t
//     (collision mesh, v2.2 format). The render Mesh_c lives at:
//         slot+0x118 → MeshInstance_c → +0xCC   (mesh-render function reads [a1+0xCC])
//   - BMA/Mesh_c loader: mesh-loading function ( __fastcall ECX=name,
//     EDX=flags, expects v4.8, caches in model-name hash table). Mesh_c refcount +0xC
//     (render-object lock lock / render-object release release). mesh refcount helper () only
//     loads v2.2 ColMesh_t into +0x140 — NOT usable for .bma model swaps.
//   - Mesh→name reverse: model-name hash table hash table, or model-name getter
//     ([mesh+0x1EC]+0xC).
//   - Animation: the game plays a unit's action via play-animation entry (
//     atom vftable[0xA4], __thiscall ECX=atom stack=[actionName, flag, param]).
//     Its desc chain (action-name resolver) resolves the action from the unit atom's
//     "animations" section, animation loader ( ECX=name EDX=0) loads the
//     .bsa into a RawAnimation_c (0x24, 24-entry vftable) and animation joiner joins
//     the unit to the engine's animating list (engine+0x12450) with a correctly
//     configured anim object — the ONLY path the per-frame state machine
//     (animation state-machine step -> animation state-machine advance) advances. Core hooks animation loader + play-animation entry
//     and calls RegisterAnimLoadCallback with (body, actionName, &fileName) so
//     we can swap the .bsa per unit+action; bsaChange records g_animOverrides
//     then replays play-animation entry to apply immediately. Direct slot+0x150 attaches
//     (animation loader + animation attach helper) never animate — the unit stays outside the
//     animating list.

static const KBSEInterface* g_intfc = NULL;
static DWORD g_kbBase = 0;

// RVA helpers
static DWORD g_getArgCountFn = 0;   // 0x2BCA80
static DWORD g_readStrArgFn  = 0;   // 0x2BCE90
static DWORD g_readNumArgFn  = 0;   // 0x2BCE10
static DWORD g_readObjArgFn  = 0;   // 0x2BCF90 (object-argument reader object reader)
static DWORD g_pushStrFn     = 0;   // 0x2BD0E0
static DWORD g_meshFactoryFn = 0;   // 0x2D2810 scene mesh factory scene mesh factory (ECX=name, EDX=flags) -> MeshInstance_c*
static DWORD g_meshLockFn    = 0;   // 0x2A1040 Mesh_c/MeshInstance lock (+0xC)
static DWORD g_meshReleaseFn = 0;   // 0x2A1020 Mesh_c/MeshInstance release (+0xC)
static DWORD g_meshNameFn    = 0;   // 0x425BF0 Mesh_c -> name ([mesh+0x1EC]+0xC)
static DWORD g_playAnimFn    = 0;   // 0x1A0030 play-animation entry play-anim entry (atom vftable[0xA4], ECX=atom)
static DWORD g_setOpacityFn  = 0;   // 0x2D2070 opacity setter set MI opacity (ECX=MI, stack=[f])
static DWORD g_visCheckFn    = 0;   // 0x2D1380 submesh visibility helper submesh visibility (ECX=MI, EDX=idx, stack=[flag])
static DWORD g_collisionRebuildFn = 0; // 0x4144A0 collision rebuild helper collision rebuild (ECX=slot, no stack args)

// Per-unit overrides. Key = visual body (client_arena_actor_c +0x10, the atom
// object) — the hook context in core reports this exact value.
//   g_animOverrides[body][actionName]  = bsa filename override
//   g_modelOverrides[body][modelnum]   = bma filename override (-1 = all)
//   g_origModels[body][modelnum]       = original model name (for restore)
static std::map<DWORD, std::map<std::string, std::string> > g_animOverrides;
static std::map<DWORD, std::map<int, std::string> > g_modelOverrides;
static std::map<DWORD, std::map<int, std::string> > g_origModels;

// Delayed-release queue for old MeshInstance objects. After swapping
// slot+0x118 the old MI may still be referenced by render entries / LOD /
// collision caches for a frame. Keep it alive until the next ApplyModelToSlot
// call, then release via render-object release (drops +0xC; 0 -> vftable+0x10 dtor).
static std::vector<DWORD> g_deferredMeshInstances;

// Per-frame animation-state diagnostic (EndScenePre sampling). g_diagBody is
// the visual body to sample, g_diagSlot its active mesh slot, g_diagFrames the
// remaining sample count. DiagEndScenePre logs the anim state every frame and
// clears g_diagBody when the budget is spent (prevents log spam).
static DWORD g_diagBody = 0;
static DWORD g_diagSlot = 0;
static int   g_diagFrames = 0;

// ── Low-level helpers ────────────────────────────────────────────────────────

static int LuaArgCount(void* vm_state) {
    typedef int (__fastcall *CountFn)(void* vm_state);
    CountFn fn = (CountFn)g_getArgCountFn;
    int n = fn ? fn(vm_state) : 0;
    // Diagnostic: when the game hands us a bad vm_state (happened in non-battle
    // contexts) the count comes out garbage (negative / huge). Dump the state
    // so we can tell "game passed wrong ECX" from "our reader is broken".
    if (n < 0 || n > 64) {
        KBLog("ModelForm: LuaArgCount = %d (vm_state=0x%X) — dump:", n, (DWORD)vm_state);
        __try {
            DWORD* s = (DWORD*)vm_state;
            for (int i = 0; i < 6; i++) KBLog("  vm_state[%d] = 0x%X", i, s[i]);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            KBLog("  (vm_state unreadable)");
        }
    }
    return n;
}

static char* LuaReadStr(void* vm_state, int index) {
    typedef char* (__fastcall *ReadStrFn)(void* vm_state, int index);
    ReadStrFn fn = (ReadStrFn)g_readStrArgFn;
    return fn ? fn(vm_state, index) : NULL;
}

static int LuaReadNum(void* vm_state, int index) {
    // READ_NUM_ARG_LL returns the value on the x87 stack. Use __fastcall ptr
    // and cast the float result.
    typedef float (__fastcall *ReadNumFn)(void* vm_state, int index);
    ReadNumFn fn = (ReadNumFn)g_readNumArgFn;
    float v = fn ? fn(vm_state, index) : 0.0f;
    return (int)v;
}

// Read an object/pointer argument via the game's OWN arg reader (object-argument reader,
// __fastcall ECX=vm_state EDX=index → EAX). It handles type=2
// (lightuserdata → value) and type=7 (ArgumentTyped_t wrapper → obj+0x10) with
// the game's own layout knowledge — far more reliable than manual slot math.
static DWORD LuaReadObj(void* vm_state, int index) {
    typedef DWORD (__fastcall *ReadObjFn)(void* vm_state, int index);
    ReadObjFn fn = (ReadObjFn)g_readObjArgFn;
    return fn ? fn(vm_state, index) : 0;
}

static void LuaPushStr(void* vm_state, const char* s) {
    if (!s) s = "";
    typedef void (__fastcall *PushStrFn)(void* vm_state, const char* s);
    PushStrFn fn = (PushStrFn)g_pushStrFn;
    if (fn) fn(vm_state, s);
}

// Resolve the cell argument (from Lua) to a client_arena_actor_c*.
// Primary: use the game's own arg reader (object-argument reader) which knows the wrapper
// layouts. If that yields a pointer, it's a chesscell_c* → resolve to actor
// via <obj>+0x40 → <p40>+0x80 (same as arena-actor accessor).
// Fallback: numeric 0 = current caster in the scripted_attack_framework.
static DWORD ResolveUnit(void* vm_state, int index) {
    __try {
        // Diagnostic: dump the raw slot.
        DWORD slotBase = *(DWORD*)((DWORD)vm_state + 0x0C);
        DWORD slot = slotBase + (index - 1) * 8;
        DWORD slotType = *(DWORD*)slot;
        DWORD slotVal  = *(DWORD*)(slot + 4);
        KBLog("ModelForm: arg%d slot type=%u val=0x%X", index, slotType, slotVal);

        // Try the game's native object-arg reader first.
        DWORD obj = LuaReadObj(vm_state, index);
        KBLog("ModelForm: arg%d LuaReadObj=0x%X (type=%u)", index, obj, slotType);

        // The game's own object-value reader reads type=7 as:
        //   uVar5 = LuaReadObj()  → ArgumentTyped_t object pointer
        //   value = *(uVar5 + 4)   (ArgumentTyped_t stores its value at +4)
        // get_cell() stores the cell at wrapper+4 the same way. LuaReadObj
        // itself returns the wrapper+0x10 (the object pointer), NOT the value.
        if (slotType == 7 && obj) {
            __try {
                DWORD v = *(DWORD*)(obj + 4);
                KBLog("ModelForm: arg%d typed value@+4 = 0x%X", index, v);
                obj = v;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                KBLog("ModelForm: arg%d typed +4 read exception", index);
            }
        }

        // If LuaReadObj returned 0 (numeric 0 caster, or wrapper +0x10 points
        // somewhere non-pointer), try manual unwrap of the wrapper variants.
        if (!obj) {
            if (slotType == 2) {
                obj = slotVal;   // lightuserdata
            } else if (slotType == 7) {
                // Try both wrapper value offsets (+0x10 area and +0x14, +0x4).
                DWORD w = slotVal;
                DWORD cand = 0;
                if (w) {
                    __try {
                        DWORD v1 = *(DWORD*)(w + 0x10);
                        DWORD v2 = *(DWORD*)(w + 0x14);
                        DWORD v4 = *(DWORD*)(w + 0x4);
                        KBLog("ModelForm: arg%d wrapper+0x4=0x%X +0x10=0x%X +0x14=0x%X", index, v4, v1, v2);
                        if (v1 > 0x10000) cand = v1;
                        else if (v4 > 0x10000) cand = v4;
                        else if (v2 > 0x10000) cand = v2;
                    } __except (EXCEPTION_EXECUTE_HANDLER) {
                        KBLog("ModelForm: arg%d wrapper read exception", index);
                    }
                }
                obj = cand;
            } else if (slotType == 3 && slotVal == 0) {
                // Numeric 0 = current caster. Framework singleton 
                // -> +0x14 = framework instance -> +0x14C = current unit list,
                // +0x150 = count, last element = caster chesscell.
                DWORD fw = *(DWORD*)(g_kbBase + 0x017A3F24);
                if (fw) {
                    DWORD inst = *(DWORD*)(fw + 0x14);
                    if (inst) {
                        DWORD list = *(DWORD*)(inst + 0x14C);
                        DWORD count = *(DWORD*)(inst + 0x150);
                        if (list && count > 0) {
                            obj = *(DWORD*)(list - 4 + count * 4);
                            KBLog("ModelForm: arg%d = 0 (caster) -> cell=0x%X", index, obj);
                        }
                    }
                }
                if (!obj) { KBLog("ModelForm: arg%d = 0 but no caster context", index); return 0; }
            } else {
                KBLog("ModelForm: arg%d type=%u (not an object)", index, slotType);
                return 0;
            }
        }
        if (!obj) { KBLog("ModelForm: arg%d resolved to null obj", index); return 0; }

        // obj is a chesscell_c* (the Lua "cell"). Resolve to the actor:
        // <obj>+0x40 -> <p40>+0x80 -> client_arena_actor_c.  (arena-actor accessor)
        DWORD p40 = *(DWORD*)(obj + 0x40);
        if (p40) {
            DWORD p80 = *(DWORD*)(p40 + 0x80);
            if (p80 && p80 != obj) {
                KBLog("ModelForm: arg%d cell=0x%X -> unit=0x%X (via +0x40/+0x80)", index, obj, p80);
                return p80;
            }
        }
        KBLog("ModelForm: arg%d obj=0x%X used directly as unit (no +0x40->+0x80)", index, obj);
        return obj;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: ResolveUnit exception (idx=%d)", index);
        return 0;
    }
}

// Get the visual body (atom object) of a unit. unit+0x10 → body.
static DWORD GetUnitBody(DWORD unit) {
    __try {
        if (!unit) return 0;
        return *(DWORD*)(unit + 0x10);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// Get the active mesh slot object of a unit's body.
static DWORD GetActiveSlot(DWORD body) {
    __try {
        if (!body) return 0;
        DWORD meshArr = *(DWORD*)(body + 0x9C);
        DWORD active  = *(DWORD*)(body + 0xA4);
        if (!meshArr) return 0;
        return *(DWORD*)(meshArr + active * 4);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// Mesh slot count of a body (+0xA0).
static int GetSlotCount(DWORD body) {
    __try {
        if (!body) return 0;
        return *(int*)(body + 0xA0);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

// RawAnimation_c frame-range repair. The desc chain inside play-animation entry loads
// the .bsa but can leave the animation object with the ctor default frame
// range [0,0] (single frame) — diagnostics show fr=[0,0] every frame, so the
// state machine advances time until it "completes" immediately and the unit
// freezes. Fix: read the true duration via vftable[4] (frame-range getter, returns
// frame count) and, when the stored END (anim+0x14) is <= 0, write [0, dur-1]
// via vftable[18] (set-frame-range helper, set_frame_range writes anim+0x10/anim+0x14).
// Fully guarded — a fault here must never take down the game.
static void FixAnimFrameRange(DWORD animObj) {
    if (!animObj) return;
    __try {
        DWORD vt = *(DWORD*)animObj;
        typedef int  (__thiscall *DurFn)(DWORD self);
        typedef void (__thiscall *FrameFn)(DWORD self, float start, float end);
        DurFn  durFn  = (DurFn)((DWORD*)vt)[4];
        FrameFn frame = (FrameFn)((DWORD*)vt)[18];
        int dur = durFn ? durFn(animObj) : 0;
        if (dur < 1) dur = 1;
        // Read the current frame range [anim+0x10]/[anim+0x14].
        float curStart = *(float*)(animObj + 0x10);
        float curEnd   = *(float*)(animObj + 0x14);
        if (curEnd < 0.5f) {   // END <= 0 → default [0,0], needs repair
            frame(animObj, 0.0f, (float)(dur - 1));
            KBLog("ModelForm: FixAnimFrameRange anim=0x%X dur=%d fr[%.0f,%.0f] -> [0,%d]",
                  animObj, dur, curStart, curEnd, dur - 1);
        } else {
            KBLog("ModelForm: FixAnimFrameRange anim=0x%X ok fr[%.0f,%.0f] dur=%d",
                  animObj, curStart, curEnd, dur);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: FixAnimFrameRange exception anim=0x%X", animObj);
    }
}

// Reverse-resolve a Mesh_c pointer to its model name via the model-name hash table
// hash table (same pattern the core's mesh-render function hook uses).
static const char* MeshNameReverse(DWORD meshPtr) {
    if (!meshPtr || !g_kbBase) return "";
    __try {
        DWORD* table = (DWORD*)(g_kbBase + 0x1947D60);
        int mask = table[0x1000];
        if (mask > 0 && mask < 4096) {
            for (int i = 0; i <= mask; i++) {
                if (table[i * 4] == meshPtr) {
                    const char* name = (const char*)table[i * 4 + 1];
                    return (name && name[0]) ? name : "";
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // fall through
    }
    return "";
}

// __asm helpers (forward decls — definitions below, but CurrentModelName uses
// MeshGetName before their definitions).
static DWORD CreateMeshInstance(const char* model);
static DWORD MeshLock(DWORD mesh);
static DWORD MeshRelease(DWORD mesh);
static char* MeshGetName(DWORD mesh);
static DWORD SubmeshVisible(DWORD mi, int idx);
static DWORD SetMIOpacity(DWORD mi, float f);

// Get the current model name of the active slot of a body.
// Visual Mesh_c lives at [slot+0x118] → MeshInstance_c → +0xCC.
// Prefer the game's own name getter (model-name getter: [mesh+0x1EC]+0xC); fall back
// to the model-name hash table reverse lookup (MeshNameReverse).
static std::string CurrentModelName(DWORD body) {
    std::string out;
    __try {
        DWORD slot = GetActiveSlot(body);
        if (slot) {
            DWORD mi = *(DWORD*)(slot + 0x118);
            DWORD mesh = mi ? *(DWORD*)(mi + 0xCC) : 0;
            if (mesh && g_meshNameFn) {
                // model-name getter(ECX=mesh) -> char* (name at [mesh+0x1EC]+0xC)
                char* nm = MeshGetName(mesh);
                if (nm && nm[0]) out = nm;
            }
            if (out.empty()) {
                const char* name = MeshNameReverse(mesh);
                if (name && name[0]) out = name;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return out;
}

// __asm helpers (must be OUTSIDE __try/__except blocks — inline asm corrupts
// the MSVC SEH frame and triggers C2400/C2706).

// Create a FULL MeshInstance_c for a model via the game's scene-mesh factory
// (scene mesh factory: Mesh_c loader load Mesh_c + MeshInstance builder build MeshInstance). This
// initialises materials, bounds and skeleton — replacing only the raw Mesh_c
// pointer (slot+0x118 → +0xCC) leaves the old material/bounds and renders
// deformed/untextured geometry.
static DWORD CreateMeshInstance(const char* model) {
    // scene mesh factory: __fastcall(ECX=name, EDX=flags) -> MeshInstance_c*. Use a
    // __fastcall fn pointer (no inline asm — asm call clobbered callee-saved
    // regs in loops and corrupted the caller).
    typedef DWORD (__fastcall *FactoryFn)(const char* name, DWORD flags);
    FactoryFn fn = (FactoryFn)g_meshFactoryFn;
    if (!fn) return 0;
    return fn(model, 0);
}

// submesh visibility helper submesh visibility: __thiscall ECX=MI, EDX=idx, stack=[flag], retn 4.
// Called via a __fastcall function pointer (ECX=mi, EDX=idx, stack=[flag]) —
// identical register/stack mapping to the game's __thiscall here, without the
// inline-asm register-clobber that corrupted the caller's ESI/EDI/EBX.
typedef DWORD (__fastcall *SubmeshVisibleFn)(DWORD mi, int idx, char flag);
static DWORD SubmeshVisible(DWORD mi, int idx) {
    SubmeshVisibleFn fn = (SubmeshVisibleFn)g_visCheckFn;
    if (!fn) return 0;
    return fn(mi, idx, 0);
}

// opacity setter: set MeshInstance opacity/scale value. __thiscall ECX=MI,
// stack=[float], retn 4.
static DWORD SetMIOpacity(DWORD mi, float f) {
    typedef DWORD (__thiscall *OpacityFn)(DWORD mi, float f);
    OpacityFn fn = (OpacityFn)g_setOpacityFn;
    if (!fn) return 0;
    return fn(mi, f);
}

static DWORD MeshLock(DWORD mesh) {
    // render-object lock: ECX=mesh (RenderObject lock). __fastcall with 1 arg = ECX.
    typedef DWORD (__fastcall *LockFn)(DWORD mesh);
    LockFn fn = (LockFn)g_meshLockFn;
    if (!fn) return 0;
    return fn(mesh);
}

static DWORD MeshRelease(DWORD mesh) {
    // render-object release: ECX=mesh (RenderObject release).
    typedef DWORD (__fastcall *ReleaseFn)(DWORD mesh);
    ReleaseFn fn = (ReleaseFn)g_meshReleaseFn;
    if (!fn) return 0;
    return fn(mesh);
}

static char* MeshGetName(DWORD mesh) {
    // model-name getter: ECX=mesh -> char*.
    typedef char* (__fastcall *NameFn)(DWORD mesh);
    NameFn fn = (NameFn)g_meshNameFn;
    if (!fn) return 0;
    return fn(mesh);
}

// Release the previous swap's old MeshInstance batch. Each batch survives at
// least one ApplyModelToSlot call window — long enough for render entries /
// LOD / collision caches that still reference the old MI to be re-read from
// slot+0x118 (slot re-read helper re-reads the active slot every prepare-draw).
static void FlushDeferredReleases() {
    if (g_deferredMeshInstances.empty()) return;
    __try {
        for (size_t i = 0; i < g_deferredMeshInstances.size(); i++) {
            DWORD mi = g_deferredMeshInstances[i];
            if (mi) MeshRelease(mi);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: FlushDeferredReleases — exception releasing deferred MI");
    }
    g_deferredMeshInstances.clear();
}

// collision rebuild helper: rebuild the slot's collision object from its current
// MeshInstance ([slot+0x118]). __thiscall(ECX=slot, no stack args). Early-outs
// when the global collision flag is off or slot+0x140 (ColMesh_t) is 0.
static void RebuildSlotCollision(DWORD slot) {
    if (!g_collisionRebuildFn) return;
    __try {
        typedef void (__thiscall *CollisionRebuildFn)(DWORD slot);
        CollisionRebuildFn fn = (CollisionRebuildFn)g_collisionRebuildFn;
        fn(slot);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: RebuildSlotCollision — exception (slot=0x%X)", slot);
    }
}

// Apply a model name to a specific mesh slot by swapping the whole
// MeshInstance_c at [slot+0x118] (Route C). This is the visual container the
// renderer reads (mesh-render function: [MI+0xCC]); the +0x80 logic object (stats/HP/
// state) is untouched. Beyond the swap, complete the same steps the normal
// load chain does (research: animmesh-load-chain-scale-setter.md §5):
//   1. newMI = scene mesh factory(model, 0)     (fresh MeshInstance, refcount 1)
//   2. oldMI  = *(slot + 0x118)
//   3. render-object lock(newMI) lock -> *(slot+0x118)=newMI -> render-object release(newMI)
//   4. copy 8 dwords [newMesh+0x60] -> slot+0x120   (refresh cull bbox)
//   5. newMI+0x6C = oldMI mask          (fix submesh visibility mask — the new
//                                        Mesh_c+0x210 mask may not match the
//                                        material slot numbers -> all hidden)
//   6. opacity setter(newMI, 1.0)           opacity (next-frame class update would
//                                        set it anyway; no side effects)
//   7. collision rebuild helper(slot)                 collision rebuild (gated, guarded)
//   8. oldMI -> deferred release        (keep alive at least one call window)
static void ApplyModelToSlot(DWORD slot, const char* model) {
    if (!slot || !model || !model[0]) return;
    __try {
        // Release the previous batch of old MIs before publishing a new one.
        FlushDeferredReleases();

        DWORD newMI = CreateMeshInstance(model);
        if (!newMI) {
            KBLog("ModelForm: ApplyModelToSlot — scene mesh factory failed for %s", model);
            return;
        }
        DWORD newMesh = *(DWORD*)(newMI + 0xCC);
        if (!newMesh) {
            KBLog("ModelForm: ApplyModelToSlot — scene mesh factory returned MI without mesh for %s", model);
            MeshRelease(newMI);   // never published — drop our ref
            return;
        }
        DWORD oldMI = *(DWORD*)(slot + 0x118);

        // Refcount: factory returned newMI with refcount 1 (ours). Lock it for
        // the slot (+1), publish, then drop our temp ref. The slot now owns it
        // with refcount 1, matching the game convention (slot dtor slot destructor
        // releases it).
        MeshLock(newMI);
        *(DWORD*)(slot + 0x118) = newMI;
        MeshRelease(newMI);

        // Refresh cull bbox: [newMesh+0x60] 8 dwords -> slot+0x120 (the same
        // copy construction copy helper does at construction). A stale bbox would cull the
        // new mesh outside the old bounds.
        {
            DWORD* dst = (DWORD*)(slot + 0x120);
            DWORD* src = (DWORD*)(newMesh + 0x60);
            for (int i = 0; i < 8; i++) dst[i] = src[i];
        }

        // Fix submesh visibility mask: the new MI's ctor copied the new
        // Mesh_c+0x210 mask; if its bits don't match the material slot numbers,
        // submesh visibility helper returns 0 for every submesh -> the model is fully hidden.
        // Copy the old MI's mask so what was visible stays visible.
        *(DWORD*)(newMI + 0x6C) = oldMI ? *(DWORD*)(oldMI + 0x6C) : 0xFFFFFFFF;

        // Immediate opacity (else the next-frame class update per-frame class update sets
        // [slot+0x118]'s +0x78 to 1.0 anyway).
        SetMIOpacity(newMI, 1.0f);

        // Collision rebuild (optional step; unverified in-game — guarded).
        RebuildSlotCollision(slot);

        // Defer the old MI release (at least until the next call window).
        if (oldMI) g_deferredMeshInstances.push_back(oldMI);

        KBLog("ModelForm: ApplyModelToSlot slot=0x%X oldMI=0x%X -> newMI=0x%X model=%s",
              slot, oldMI, newMI, model);

        // DIAG: dump the swapped slot state for runtime verification.
        __try {
            DWORD mi = *(DWORD*)(slot + 0x118);
            DWORD mesh = mi ? *(DWORD*)(mi + 0xCC) : 0;
            const char* nm = mesh ? MeshNameReverse(mesh) : "";
            int vis0 = mi ? (int)SubmeshVisible(mi, 0) : -1;
            KBLog("ModelForm: DIAG after swap MI=0x%X mesh=0x%X mask=0x%X name=%s submesh0vis=%d",
                  mi, mesh, mi ? *(DWORD*)(mi + 0x6C) : 0, nm ? nm : "", vis0);
            DWORD* bbox = (DWORD*)(slot + 0x120);
            KBLog("ModelForm: DIAG slot+0x120 = %08X %08X %08X %08X %08X %08X %08X %08X",
                  bbox[0], bbox[1], bbox[2], bbox[3], bbox[4], bbox[5], bbox[6], bbox[7]);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            KBLog("ModelForm: DIAG after-swap dump exception");
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: ApplyModelToSlot — exception (slot=0x%X model=%s)", slot, model);
    }
}

// Apply a model override to a unit's body. modelnum semantics:
//   -1 (unset): if atom has >1 slot -> apply to ALL slots; else active slot.
//   >=0: apply to that slot only (clamped to count).
static void ApplyModelOverride(DWORD body, const char* model, int modelnum) {
    int count = GetSlotCount(body);
    if (count <= 0) { KBLog("ModelForm: ApplyModelOverride — no slots (body=0x%X)", body); return; }
    // Single-slot (unnumbered) atom: ignore modelnum, change the only slot.
    if (count == 1) modelnum = -1;
    __try {
        DWORD meshArr = *(DWORD*)(body + 0x9C);
        if (!meshArr) { KBLog("ModelForm: ApplyModelOverride — no mesh array"); return; }
        if (modelnum >= 0) {
            if (modelnum >= count) { KBLog("ModelForm: modelnum %d >= count %d", modelnum, count); return; }
            DWORD slot = *(DWORD*)(meshArr + modelnum * 4);
            ApplyModelToSlot(slot, model);
            KBLog("ModelForm: ApplyModelOverride body=0x%X slot[%d]=0x%X -> %s", body, modelnum, slot, model);
        } else {
            for (int i = 0; i < count; i++) {
                DWORD slot = *(DWORD*)(meshArr + i * 4);
                ApplyModelToSlot(slot, model);
            }
            KBLog("ModelForm: ApplyModelOverride body=0x%X all %d slots -> %s", body, count, model);
        }
        // Some atom variants (atom_static_c / atom_land_c) keep the mesh slot
        // DIRECTLY at +0x90 instead of a +0x9C array — render reads
        // [[atom+0x90]+0x118]. Swap that too when present so both paths render
        // the new model.
        __try {
            DWORD slot90 = *(DWORD*)(body + 0x90);
            if (slot90) {
                DWORD mesh90 = *(DWORD*)(*(DWORD*)(slot90 + 0x118) + 0xCC);
                if (mesh90) {
                    ApplyModelToSlot(slot90, model);
                    KBLog("ModelForm: ApplyModelOverride — also swapped [atom+0x90] slot=0x%X -> %s", slot90, model);
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: ApplyModelOverride — exception");
    }
}

// ── Lua API implementations ──────────────────────────────────────────────────

static int __fastcall ModelForm_LuaBmaChange(void* vm_state) {
    if (!g_kbBase) return 0;
    int argc = LuaArgCount(vm_state);
    if (argc < 2) {
        KBLog("ModelForm: Game.bmaChange — need (cell, bmaname, modelnum?), got %d", argc);
        return 0;
    }
    DWORD unit = ResolveUnit(vm_state, 1);
    char* model = LuaReadStr(vm_state, 2);
    if (!unit) { KBLog("ModelForm: bmaChange — bad cell arg"); return 0; }
    if (!model || !model[0]) { KBLog("ModelForm: bmaChange — bad bmaname arg"); return 0; }

    DWORD body = GetUnitBody(unit);
    if (!body) { KBLog("ModelForm: bmaChange — no body (unit=0x%X)", unit); return 0; }

    // Optional modelnum (arg 3). Negative/-1 = apply to all (when numbered).
    int modelnum = -1;
    if (argc >= 3) modelnum = LuaReadNum(vm_state, 3);

    // Capture original model(s) on first change (for bmaRestore).
    int count = GetSlotCount(body);
    // Single-slot (unnumbered) atom: IGNORE modelnum entirely — whatever the
    // Lua passed, change the only/active slot (spec: "对没编号的加了编号，
    // 不管是几都直接改"). Numbered atoms use modelnum (given → that slot;
    // omitted → ALL slots).
    if (count == 1) modelnum = -1;
    if (count > 0 && g_origModels[body].empty()) {
        __try {
            DWORD meshArr = *(DWORD*)(body + 0x9C);
            for (int i = 0; i < count; i++) {
                DWORD slot = *(DWORD*)(meshArr + i * 4);
                if (!slot) continue;
                DWORD mi = *(DWORD*)(slot + 0x118);
                DWORD mesh = mi ? *(DWORD*)(mi + 0xCC) : 0;
                const char* name = MeshNameReverse(mesh);
                if (name && name[0]) g_origModels[body][i] = name;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    // Record override + apply.
    if (modelnum >= 0) {
        g_modelOverrides[body][modelnum] = model;
    } else {
        // Unset modelnum: numbered atom -> all slots; single -> active.
        g_modelOverrides[body][-1] = model;
    }
    ApplyModelOverride(body, model, modelnum);
    KBLog("ModelForm: bmaChange unit=0x%X body=0x%X model=%s modelnum=%d", unit, body, model, modelnum);

    // Diagnostic: dump the atom's mesh-slot state to verify the render path
    // uses the slot we swapped (active index vs array).
    __try {
        DWORD arr = *(DWORD*)(body + 0x9C);
        int   cnt = *(int*)(body + 0xA0);
        int   act = *(int*)(body + 0xA4);
        DWORD slot90 = *(DWORD*)(body + 0x90);
        KBLog("ModelForm: DIAG atom=0x%X arr=0x%X count=%d active=%d slot90=0x%X",
              body, arr, cnt, act, slot90);
        if (slot90) {
            DWORD mi90 = *(DWORD*)(slot90 + 0x118);
            DWORD mesh90 = mi90 ? *(DWORD*)(mi90 + 0xCC) : 0;
            KBLog("ModelForm: DIAG  [atom+0x90] slot=0x%X MI=0x%X mesh=0x%X", slot90, mi90, mesh90);
        }
        for (int i = 0; i < cnt && i < 8; i++) {
            DWORD slot = arr ? *(DWORD*)(arr + i * 4) : 0;
            DWORD mi = slot ? *(DWORD*)(slot + 0x118) : 0;
            DWORD mesh = mi ? *(DWORD*)(mi + 0xCC) : 0;
            KBLog("ModelForm: DIAG  slot[%d]=0x%X MI=0x%X mesh=0x%X", i, slot, mi, mesh);
        }
        // Also: is the render-path global current-render-MeshInstance global (current MI) pointed at us?
        //  name current-render-MeshInstance global is a VA; 
        DWORD curMI = *(DWORD*)(g_kbBase + 0x17A4178);
        KBLog("ModelForm: DIAG current-render-MeshInstance global(current MI)=0x%X", curMI);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: DIAG atom slot dump exception");
    }
    return 0;
    return 0;
}

static int __fastcall ModelForm_LuaBsaChange(void* vm_state) {
    if (!g_kbBase) return 0;
    int argc = LuaArgCount(vm_state);
    if (argc < 3) {
        KBLog("ModelForm: Game.bsaChange — need (cell, animname, bsaname), got %d", argc);
        return 0;
    }
    DWORD unit = ResolveUnit(vm_state, 1);
    char* animname = LuaReadStr(vm_state, 2);
    char* bsaname  = LuaReadStr(vm_state, 3);
    if (!unit) { KBLog("ModelForm: bsaChange — bad cell arg"); return 0; }
    if (!animname || !animname[0] || !bsaname || !bsaname[0]) {
        KBLog("ModelForm: bsaChange — bad animname/bsaname");
        return 0;
    }
    DWORD body = GetUnitBody(unit);
    if (!body) { KBLog("ModelForm: bsaChange — no body (unit=0x%X)", unit); return 0; }

    // Record per-unit action->bsa override. The core hook (animation loader
    // interception) applies it inside the replay below: while the game's desc
    // chain looks up the action's bsa, the hook swaps the filename to ours
    // (g_animOverrides), so the whole native chain loads the custom animation.
    g_animOverrides[body][animname] = bsaname;
    KBLog("ModelForm: bsaChange unit=0x%X body=0x%X anim=%s -> %s", unit, body, animname, bsaname);

    // Replay the action through the game's own play-anim entry (play-animation entry,
    // atom vftable[0xA4], __thiscall ECX=body, stack=[animname, flag, param]).
    // This is the ONLY path that joins the unit to the engine's animating list
    // (engine+0x12450) with a correctly configured anim object, so the
    // per-frame state machine (animation state-machine step -> animation state-machine advance) advances it — direct
    // slot+0x150 attaches bypass it and never animate. The desc chain
    // (action-name resolver) requires the action name to exist in the unit atom's
    // "animations" section (demon.atom covers idle/move/attack/cast/start/stop/
    // lturn/rturn/damage/death/happy/special). param_4 is only a 0/1
    // rate-select flag here; passing 0 is safe — the old "replay exception"
    // was caused by a prior direct slot+0x150 attach corrupting the state,
    // which no longer happens.
    __try {
        typedef char (__thiscall *PlayAnimFn)(DWORD self, const char* actionName, char flag, DWORD param);
        PlayAnimFn fn = (PlayAnimFn)g_playAnimFn;
        char ok = fn ? fn(body, animname, 0, 0) : 0;
        KBLog("ModelForm: bsaChange replay body=0x%X anim=%s ok=%d", body, animname, (int)ok);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: bsaChange replay — exception (body=0x%X anim=%s)", body, animname);
    }

    // Fix the animation frame range after the replay: the desc chain can leave
    // the RawAnimation_c with the default [0,0] single-frame range (diagnostics
    // showed fr=[0,0] every frame — the animation never plays and the unit
    // freezes after the state machine's completion check). Repair it to
    // [0, dur-1] so the swapped animation actually animates. No-op if the slot
    // has no anim object (anim == 0 → FixAnimFrameRange returns immediately).
    DWORD diagSlot = GetActiveSlot(body);
    if (diagSlot) {
        DWORD anim = *(DWORD*)(diagSlot + 0x150);
        FixAnimFrameRange(anim);
    }

    // DIAG: one-shot state read right after the replay, plus start per-frame
    // sampling via EndScenePre (30 frames). Flags bits: 0x1000 = completion
    // bit set by the state machine, 0x40000 = recompute bit. The action-name
    // read ([body+0xAC] -> record+0xC string) AVed frequently and is NOT
    // critical — removed; only flags/active/slot/anim remain.
    __try {
        DWORD flags = *(DWORD*)(body + 0x10);
        DWORD meshArr = *(DWORD*)(body + 0x9C);
        DWORD active  = *(DWORD*)(body + 0xA4);
        DWORD slot = meshArr ? *(DWORD*)(meshArr + active * 4) : 0;
        DWORD anim = slot ? *(DWORD*)(slot + 0x150) : 0;
        KBLog("ModelForm: DIAG post-replay flags=0x%X active=%d slot=0x%X anim=0x%X",
              flags, active, slot, anim);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: DIAG post-replay read exception");
    }
    g_diagBody = body;
    g_diagSlot = GetActiveSlot(body);
    g_diagFrames = 30;
    return 0;
}

static int __fastcall ModelForm_LuaBmaGet(void* vm_state) {
    if (!g_kbBase) return 0;
    if (LuaArgCount(vm_state) < 1) return 0;
    DWORD unit = ResolveUnit(vm_state, 1);
    if (!unit) { LuaPushStr(vm_state, ""); return 1; }
    int modelnum = -1;
    if (LuaArgCount(vm_state) >= 2) modelnum = LuaReadNum(vm_state, 2);

    DWORD body = GetUnitBody(unit);
    if (!body) { LuaPushStr(vm_state, ""); return 1; }

    // Single-slot (unnumbered) atom: ignore modelnum (same rule as bmaChange).
    if (GetSlotCount(body) == 1) modelnum = -1;

    if (modelnum >= 0) {
        // Specific numbered slot.
        __try {
            DWORD meshArr = *(DWORD*)(body + 0x9C);
            int count = GetSlotCount(body);
            if (meshArr && modelnum < count) {
                DWORD slot = *(DWORD*)(meshArr + modelnum * 4);
                if (slot) {
                    DWORD mi = *(DWORD*)(slot + 0x118);
                    DWORD mesh = mi ? *(DWORD*)(mi + 0xCC) : 0;
                    const char* name = MeshNameReverse(mesh);
                    if (name && name[0]) { LuaPushStr(vm_state, name); return 1; }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        // Fallback: what we last applied to this slot.
        auto mo = g_modelOverrides.find(body);
        if (mo != g_modelOverrides.end()) {
            auto mi = mo->second.find(modelnum);
            if (mi != mo->second.end()) { LuaPushStr(vm_state, mi->second.c_str()); return 1; }
        }
        LuaPushStr(vm_state, "");
        return 1;
    }

    // Active slot model name.
    std::string name = CurrentModelName(body);
    if (name.empty()) {
        // Fallback: last applied all-slots override.
        auto mo = g_modelOverrides.find(body);
        if (mo != g_modelOverrides.end()) {
            auto mi = mo->second.find(-1);
            if (mi != mo->second.end()) { LuaPushStr(vm_state, mi->second.c_str()); return 1; }
        }
    }
    LuaPushStr(vm_state, name.c_str());
    return 1;
}

static int __fastcall ModelForm_LuaBsaGet(void* vm_state) {
    if (!g_kbBase) return 0;
    if (LuaArgCount(vm_state) < 1) return 0;
    DWORD unit = ResolveUnit(vm_state, 1);
    if (!unit) { LuaPushStr(vm_state, ""); return 1; }
    DWORD body = GetUnitBody(unit);
    if (!body) { LuaPushStr(vm_state, ""); return 1; }
    // Return the first override for this unit (or "").
    auto it = g_animOverrides.find(body);
    if (it != g_animOverrides.end() && !it->second.empty()) {
        LuaPushStr(vm_state, it->second.begin()->second.c_str());
        return 1;
    }
    LuaPushStr(vm_state, "");
    return 1;
}

static int __fastcall ModelForm_LuaBmaRestore(void* vm_state) {
    if (!g_kbBase) return 0;
    if (LuaArgCount(vm_state) < 1) return 0;
    DWORD unit = ResolveUnit(vm_state, 1);
    if (!unit) { KBLog("ModelForm: bmaRestore — bad cell"); return 0; }
    DWORD body = GetUnitBody(unit);
    if (!body) { KBLog("ModelForm: bmaRestore — no body"); return 0; }

    auto it = g_origModels.find(body);
    if (it == g_origModels.end() || it->second.empty()) {
        KBLog("ModelForm: bmaRestore — no saved original for body=0x%X", body);
        return 0;
    }
    // Restore each originally-captured slot.
    __try {
        DWORD meshArr = *(DWORD*)(body + 0x9C);
        for (std::map<int, std::string>::iterator si = it->second.begin(); si != it->second.end(); ++si) {
            int idx = si->first;
            DWORD slot = meshArr ? *(DWORD*)(meshArr + idx * 4) : 0;
            ApplyModelToSlot(slot, si->second.c_str());
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("ModelForm: bmaRestore — exception");
        return 0;
    }
    g_modelOverrides.erase(body);
    KBLog("ModelForm: bmaRestore body=0x%X restored %d slot(s)", body, (int)it->second.size());
    return 0;
}

// ── Core animation-load interception callback ────────────────────────────────
// Called by core's animation loader hook when a unit (body) plays a named action.
// If we have an override for (body, actionName), replace the bsa filename.
static bool AnimLoadInterceptor(void* body, const char* actionName, char** fileName) {
    if (!body || !actionName || !fileName || !*fileName) return false;
    DWORD b = (DWORD)body;
    std::map<DWORD, std::map<std::string, std::string> >::iterator uit = g_animOverrides.find(b);
    if (uit == g_animOverrides.end()) return false;
    std::map<std::string, std::string>::iterator it = uit->second.find(actionName);
    if (it == uit->second.end()) return false;
    // The override's bsa name — point fileName at it. It must remain valid for
    // the whole animation loader call (it copies via _strncpy immediately), so a
    // static buffer or the std::string's c_str() (stable until map mutation)
    // works.
    *fileName = (char*)it->second.c_str();
    KBLog("ModelForm: AnimLoad body=0x%X action=%s -> %s", b, actionName, *fileName);
    return true;
}

// ── Plugin entry ─────────────────────────────────────────────────────────────

// Per-frame animation-state diagnostic. Registered as the core's EndScenePre
// callback; samples the body set by bsaChange for up to 30 frames. Purpose:
// confirm whether the engine state machine (animation state-machine step -> animation state-machine advance) is
// actually advancing the replay-attached anim object in slot+0x150:
//   - anim time increasing      -> state machine is advancing this unit
//   - anim pointer unchanged    -> our replay anim is still attached
//   - anim pointer 0/changed    -> the slot was cleared / re-armed elsewhere
//   - flags bit 0x1000/0x40000  -> completion / recompute bits set by the
//                                  state machine on this body
//   - curMI vs slot+0x118       -> render reads the same slot we inspect
// current-render-MeshInstance global (current render MI) 
//
// Every memory read is wrapped in its own __try (SafeReadDword /
// SafeReadFloat): a single faulting field prints its sentinel (0xBAD for
// pointers/ints, -1 for floats) and the sample continues — one bad offset can
// never abort the whole frame sample. The old [body+0xAC] action-record read
// (record+0xC string) AVed frequently and is NOT critical, so it was removed;
// the [body+0x14] battle / [battle+4] reads were also non-critical AV sources
// and are gone.

// Safe single-DWORD read: 0xBAD on fault (an invalid pointer prints as
// 0xBAD instead of killing the sample).
static DWORD SafeReadDword(DWORD addr) {
    if (!addr) return 0;
    __try {
        return *(DWORD*)addr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0xBAD;
    }
}

// Safe single-float read: -1.0f on fault.
static float SafeReadFloat(DWORD addr) {
    if (!addr) return 0.0f;
    __try {
        return *(float*)addr;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1.0f;
    }
}

static void DiagEndScenePre(IDirect3DDevice9* device) {
    (void)device;
    DWORD body = g_diagBody;
    if (!body || !g_kbBase) return;

    // slot = [body+0x9C + [body+0xA4]*4] (inlined GetActiveSlot). Each read is
    // independent: a fault on any offset yields 0xBAD for that field only.
    DWORD meshArr = SafeReadDword(body + 0x9C);
    DWORD active  = SafeReadDword(body + 0xA4);
    DWORD slot = 0;
    if (meshArr == 0xBAD || active == 0xBAD) {
        slot = 0xBAD;                       // array/active unreadable
    } else if (meshArr) {
        slot = SafeReadDword(meshArr + active * 4);
    }
    if (slot != 0xBAD) g_diagSlot = slot;

    DWORD anim = 0;
    if (slot == 0xBAD) {
        anim = 0xBAD;                       // slot unreadable -> anim unknown
    } else if (slot) {
        anim = SafeReadDword(slot + 0x150);
    }

    // Anim sub-fields: 0 when no anim object, sentinel (-1 / -1.0f) on fault.
    float time = 0.0f, rate = 0.0f, fr0 = 0.0f, fr1 = 0.0f;
    int   mode = 0;
    if (anim && anim != 0xBAD) {
        time = SafeReadFloat(anim + 0x04);
        DWORD modeRaw = SafeReadDword(anim + 0x08);
        mode = (modeRaw == 0xBAD) ? -1 : (int)modeRaw;
        rate = SafeReadFloat(anim + 0x0C);
        fr0  = SafeReadFloat(anim + 0x10);
        fr1  = SafeReadFloat(anim + 0x14);
    }

    DWORD flags = SafeReadDword(body + 0x10);
    DWORD curMI = SafeReadDword(g_kbBase + 0x17A4178);

    KBLog("ModelForm: DIAG frame=%d body=0x%X slot=0x%X anim=0x%X time=%.2f mode=%d rate=%.1f fr=[%.0f,%.0f] flags=0x%X curMI=0x%X",
          g_diagFrames, body, slot, anim, time, mode, rate, fr0, fr1, flags, curMI);

    if (g_diagFrames > 0) {
        g_diagFrames--;
        if (g_diagFrames == 0) g_diagBody = 0;
    }
}

// Static render callback (minimal, no closures in the hot render path).
static void RenderMeshCallback(const char* modelName, void* meshPtr) {
    (void)meshPtr;
    if (!modelName || !modelName[0]) return;
    static int s_renderLogCount = 0;
    if (s_renderLogCount < 20) {
        KBLog("ModelForm: RENDER mesh=%s", modelName);
        s_renderLogCount++;
    }
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("ModelForm: loading (v%d)", intfc->kbseVersion);
    g_intfc = intfc;

    HMODULE hMod = GetModuleHandleA("kb.exe");
    if (!hMod) hMod = GetModuleHandleA("kbDarkside.exe");
    if (hMod) {
        g_kbBase = (DWORD)hMod;
        g_getArgCountFn = g_kbBase + 0x2BCA80;
        g_readStrArgFn  = g_kbBase + 0x2BCE90;
        g_readNumArgFn  = g_kbBase + 0x2BCE10;
        g_readObjArgFn  = g_kbBase + 0x2BCF90;
        g_pushStrFn     = g_kbBase + 0x2BD0E0;
        g_meshFactoryFn = g_kbBase + 0x2D2810;   // scene mesh factory scene mesh factory -> MeshInstance_c*
        g_meshLockFn    = g_kbBase + 0x2A1040;   // render-object lock lock
        g_meshReleaseFn = g_kbBase + 0x2A1020;   // render-object release release
        g_meshNameFn    = g_kbBase + 0x425BF0;   // model-name getter Mesh_c -> name
        g_playAnimFn    = g_kbBase + 0x1A0030;   // play-animation entry play-anim entry (atom vftable[0xA4])
        g_setOpacityFn  = g_kbBase + 0x2D2070;   // opacity setter set MI opacity
        g_visCheckFn    = g_kbBase + 0x2D1380;   // submesh visibility helper submesh visibility
        g_collisionRebuildFn = g_kbBase + 0x4144A0; // collision rebuild helper collision rebuild (ECX=slot)
    } else {
        KBLog("ModelForm: WARNING — kb.exe module not found");
        return false;
    }

    // Register the animation-load interceptor (core v10+).
    if (intfc->RegisterAnimLoadCallback) {
        intfc->RegisterAnimLoadCallback(AnimLoadInterceptor);
        KBLog("ModelForm: registered anim-load interceptor");
    } else {
        KBLog("ModelForm: WARNING — RegisterAnimLoadCallback unavailable (core < v10?)");
    }

    // Render-confirmation diagnostic (core mesh-render function callback): log the first
    // few mesh names the renderer actually draws, so we can tell whether the
    // swapped model ever reaches the draw list.
    if (intfc->RegisterSub807C90Callback) {
        static int s_renderLogCount = 0;
        intfc->RegisterSub807C90Callback(&RenderMeshCallback);
        KBLog("ModelForm: registered mesh-render function render callback");
    } else {
        KBLog("ModelForm: WARNING — RegisterSub807C90Callback unavailable");
    }

    // Per-frame animation-state diagnostic (EndScenePre sampling). Without it
    // the animation-state diagnostic falls back to the one-shot post-replay
    // read inside bsaChange.
    if (intfc->RegisterEndScenePreCallback) {
        intfc->RegisterEndScenePreCallback(&DiagEndScenePre);
        KBLog("ModelForm: registered EndScenePre diagnostic");
    } else {
        KBLog("ModelForm: WARNING — RegisterEndScenePreCallback unavailable; anim diagnostic limited to post-replay one-shot");
    }

    if (intfc->RegisterLuaCFunction) {
        intfc->RegisterLuaCFunction("Game", "bmaChange",  (KBSE_LuaFunction)ModelForm_LuaBmaChange);
        intfc->RegisterLuaCFunction("Game", "bsaChange",  (KBSE_LuaFunction)ModelForm_LuaBsaChange);
        intfc->RegisterLuaCFunction("Game", "bmaGet",     (KBSE_LuaFunction)ModelForm_LuaBmaGet);
        intfc->RegisterLuaCFunction("Game", "bsaGet",     (KBSE_LuaFunction)ModelForm_LuaBsaGet);
        intfc->RegisterLuaCFunction("Game", "bmaRestore", (KBSE_LuaFunction)ModelForm_LuaBmaRestore);
        KBLog("ModelForm: registered 5 Lua APIs (bmaChange/bsaChange/bmaGet/bsaGet/bmaRestore)");
    } else {
        KBLog("ModelForm: WARNING — RegisterLuaCFunction unavailable (core < v5?)");
        return false;
    }

    KBLog("ModelForm: loaded OK");
    return true;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
