// ===========================================================================
// buttonframework.cpp — button-name -> action router (KB:CW / kb.exe only)
//
// Reads text configs mapping a UI control NAME to an action, and runs that
// action when the player clicks a control with that name. Configs = EVERY
// `*.txt` under the config directory, SUBDIRECTORIES INCLUDED (fileserve-style
// directory scan + recursion; deterministic alphabetical load order, so the
// first definition of a duplicated control name always wins):
//
//   <control_name> = <type> : <target>
//     lua   : <Lua global function name>
//     cxx   : <C++ handler registered via ButtonFramework_Register()>
//     ui    : <registered form name> (opened through the game's form factory)
//     click : <control name> (synthesize a click on that control in the SAME
//             form the observed click came from — lets a plain button stand in
//             for a context-requiring control like `b_book`, whose handler
//             allocates its own per-form context object on the spot)
//     chat  : <uid> (opens the engine chat whose uid is given, e.g. 20090531 =
//             the magic-book root chat. <uid> is DECIMAL; the base-0 parse also
//             accepts 0x. Self-contained sequence: FindChatByUid -> the
//             chat_processing_c ctor -> "cht" naming -> the chat form factory.
//             Fail-soft: every game call is SEH-wrapped and every step is logged)
//
// The click itself is observed through the core-owned v18 UI control event
// callback (KBSEInterface::RegisterUiControlEventCallback), which passes
// (frame, eventCode, controlName). `frame` is the form's handle_event object
// (frame->vtable[+0x58]); the `click` trigger re-enters that exact slot with the
// target name, so the synthesized click lands in the same form. The core
// installs the game hook; this plugin only registers a callback — it never hooks
// a game function itself (plugin contract).
//
// Engine facts (CW, disassembly image address = image base 0x400000; module offset = image address - 0x400000):
//   - The click dispatcher (click_dispatcher) and hover dispatcher (hover_dispatcher) both
//     deliver events through `frame->vtable[+0x58](frame, code, name)`:
//     click_dispatcher does `...; push name; push 0Ch; mov ecx,frame; call [v+58h]`.
//     code 0xC = click. The core patches that vtable slot.
//   - form factory form_factory (Rimage address 0xC0D40), __stdcall(game, cp, 0, name, id),
//     retn 14h. game = *(DWORD*)(kbBase + 0x179CA14) (image address 0x1B9CA14 slot).
//   - Lua: `lua` triggers call the target global DIRECTLY from the UI-event
//     context through the core's v18 CallLuaGlobal accessor (LOOKUP + CALL_FN,
//     no lua_State* in the plugin). This is the DEFAULT (lua_direct=1) and was
//     verified working in-game on 2026-09-20, including from the UI callback.
//     The earlier "kills the process" incidents were a core bug in
//     CallLuaGlobalImpl (wrong LOOKUP/TYPE index), since fixed; direct calls are
//     safe. `lua_direct=0` selects the deferred mode: the target name is queued
//     for a Lua script to consume via buttonframework.poll() (a live Lua call
//     chain) — kept as a debugging fallback.
//
// `lua` = immediate core CallLuaGlobal call by default; `lua_direct=0` queues
//         the target for consumption by buttonframework.poll().
//
// ── Script-context introspection (P0 diagnostics, 2026-09-26) ──────────────
// "Context" is NOT one thing in this engine — there are four independent
// mechanisms, and a button action only ever gets the one its callee asks for:
//   1. script action context  fw+0x14C (ptr array) / fw+0x150 (count). The
//      `Attack.*` table (and the cell_* helpers) read arr[count*4-4]. Entries
//      are 0x160-byte "action context" objects built by action_context_ctor_a /
//      action_context_ctor_b (identical ctors -> action_context_ctor_shared); ctx+0x18 = arena script
//      data, ctx+0x1C = the acting chesspiece, ctx+0x20 = the actor.
//      Guard (arena_unit_guard): if (!arr || !count) MessageBoxW("Can't use
//      \"Attack\" function set") and then FALLS THROUGH to the deref -> AV.
//      The guard does not return, so no SEH can help.
//   2. form processing object  arg2 of the form factory form_factory. Contents
//      are per-form (b_book builds a 0x9C-byte "boo" object in book_form_builder);
//      nothing generic can fabricate one — that is what the `click` trigger
//      delegates to the game's own handler.
//   3. handler argument  arg4 of named_handler_dispatch is a refcounted STRING, not an
//      object. The ctx that named_handler_dispatch pushes is built by
//      action_context_ctor_b(0, locObj, 1, 0, 0) => ctx+0x1C == 0, i.e. EVERY named
//      handler dispatch (formstate / game_load / map_enter / delay / ...)
//      runs with NO acting unit, whatever key is bound.
//   4. UI selection state  which arena cell/unit the player picked. Not an
//      engine "context", but the precondition for every unit operation.
//
// So a Lua caller has no way to ask "may I touch a unit right now?" — that is
// the whole reason the 2026-09-26 rotatebutton run burned a day and produced 4
// crash dumps before anyone noticed the ctx stack was empty. These two C
// functions close that hole:
//   buttonframework.ctxunit() -> number  unit id of the top ctx, or -1
//   buttonframework.ctxprobe(tag?) -> number, same value, and always logs the
//       full state (fw / loc / inArena / arr / depth / ctx / +0x18,20,24 /
//       unit / unitId) as one greppable line.
// The C++ BF_CtxProbe cxx handler and the PeekMessage sampler write the same
// line from outside Lua (button click, and a transition/heartbeat sampler).
//
// ⚠️ TWO module offset TRAPS in this feature, both hit on 2026-09-26 (see also the note
// above kRvaWorldGlob and BfInKbImage()):
//   - the analysis tools print VAs. `world_root_slot` is a image address; the module offset is
//     0x17A3F24. kb.exe's SizeOfImage is 0x1AEE000, so a image address used as an module offset
//     overshoots the mapped image by ~725 KB and faults. A dump of the game
//     binary is ~28 MB, the MAPPED image is 26.9 MB — do not sanity-check an
//     offset against the file size.
//   - every dereference is gated on BfInKbImage() (PE-header SizeOfImage range,
//     read once at Load), so an offset mistake degrades to "ok=0 in the log"
//     instead of an AV. Keep it that way: this probe runs from PeekMessageW,
//     i.e. it executes during teardown too.
// ===========================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 18   // v18: RegisterUiControlEventCallback
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ── Engine RVAs (image address = module offset + 0x400000 image base) ───────────────────────────
static const DWORD kRvaFormFactory = 0xC0D40;    // image address 0x4C0D40 form factory
static const DWORD kRvaGameGlob    = 0x179CA14;  // image address 0x1B9CA14 game singleton slot
static const DWORD kRvaPushStr     = 0x2BD0E0;   // image address 0x6BD0E0 PUSH_STR (fastcall ecx=vm, edx=str)
static const DWORD kRvaPushNum     = 0x2BD080;   // image address 0x6BD080 PUSH_NUM (thiscall ecx=vm, [esp+4]=float, retn 4)

// ── script-context probe (see the header block for the full story) ─────────
// The attack framework hangs off the world/base root slot, i.e. the SAME global
// the chat trigger already uses: kRvaWorldGlob = 0x17A3F24, whose tools name is
// world_root_slot / world_root_slot. That name is a image address — module offset = image address - 0x400000 — and
// kbse_core calls the same address GAME_BASE_STRUCT_Rimage address 0x017A3F24.
//
// ⚠️ 2026-09-26: a first cut of the probe declared its own copy of this constant
// as 0x1BA3F24 (the image address), so the read landed at kbBase + 0x1BA3F24 = 0x1FA3F24 —
// 4 MB past the real slot, outside the committed image → AV. Do not re-add a
// second constant for this address; use kRvaWorldGlob, and let BfInKbImage()
// below turn any future offset mistake into a skipped sample instead of a crash.
// fw = *(kRvaWorldGlob slot) + 0x14.

// ── chat-trigger engine RVAs (see the chat trigger section below) ──────────
static const DWORD kRvaWorldGlob   = 0x17A3F24;  // image address 0x1BA3F24 world root slot (magicbook kRvaHeroGlob)
static const DWORD kRvaFindChat    = 0x91270;    // image address 0x491270 FindChatByUid(ESI=reg,[esp]=uid by value), retn 4
static const DWORD kRvaOpenChat    = 0x148760;   // image address 0x548760 OpenChat(EAX=speaker,[buf,owner,uid,wname]), retn 10h
static const DWORD kRvaNaming      = 0xC6770;    // image address 0x4C6770 RegisterName(EAX=name,[esp]=obj), retn 4
static const DWORD kRvaGameAlloc   = 0x298C00;   // image address 0x698C00 game allocator (__fastcall ECX=size -> EAX)
static const DWORD kRvaFormExists  = 0xC17E0;    // form_exists_check — "does a form with this name exist?" (image address 0x4C17E0, one __stdcall const char* arg, retn 4)

// ── Limits ────────────────────────────────────────────────────────────────
#define BF_MAX_BUTTONS 128
#define BF_MAX_CXX     64
#define BF_MAX_NAME    128
#define BF_MAX_TARGET  256
#define BF_THROTTLE_MS 200       // identical-control click de-dup window

enum BfType { BF_INVALID = -1, BF_LUA = 0, BF_CXX = 1, BF_UI = 2, BF_CLICK = 3, BF_CHAT = 4 };

struct BfButton {
    char  name[BF_MAX_NAME];
    int   type;
    char  target[BF_MAX_TARGET];
    DWORD lastTick;
    bool  used;
};

struct BfCxx {
    char name[BF_MAX_NAME];
    void (*cb)(void);
};

static BfButton g_buttons[BF_MAX_BUTTONS];
static int      g_buttonCount = 0;
static BfCxx    g_cxx[BF_MAX_CXX];
static int      g_cxxCount = 0;

static DWORD    g_kbBase = 0;
static DWORD    g_formFactory = 0;
static DWORD    g_gameGlob = 0;
static DWORD    g_pushStr = 0;
static DWORD    g_worldGlob = 0;                // chat trigger: image address 0x1BA3F24 slot
static DWORD    g_findChat = 0;                 // chat trigger: image address 0x491270
static DWORD    g_openChat = 0;                 // chat trigger: image address 0x548760
static DWORD    g_naming = 0;                   // chat trigger: image address 0x4C6770
static DWORD    g_gameAlloc = 0;                // chat trigger: image address 0x698C00
static DWORD    g_formExists = 0;               // chat trigger: image address 0x4C17E0
static DWORD    g_pushNum     = 0;               // PUSH_NUM (ctx probe return values)
static DWORD    g_kbLow = 0, g_kbHigh = 0;        // kb.exe's committed image range
static bool     g_enabled = true;
static bool     g_log = true;
static bool     g_luaDirect = true;            // ini lua_direct: 1=immediate core call (default), 0=deferred poll queue
static bool     g_ctxProbe = true;             // ini ctx_probe: sample+log the script-context state
static char     g_pendingLua[BF_MAX_TARGET];   // deferred `lua` trigger
static const KBSEInterface* g_core = NULL;     // for CallLuaGlobal (v18)
static bool     g_inLuaCall = false;           // re-entrancy latch
static LONG     g_inClickTrigger = 0;          // re-entrancy latch for `click` synthesis
static LONG     g_inChatTrigger = 0;           // re-entrancy latch for `chat` trigger

// ===========================================================================
// Small helpers
// ===========================================================================
static char* BfTrim(char* s) {
    if (!s) return s;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    char* e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
    return s;
}

static const char* BfTypeName(int t) {
    switch (t) {
    case BF_LUA:   return "lua";
    case BF_CXX:   return "cxx";
    case BF_UI:    return "ui";
    case BF_CLICK: return "click";
    case BF_CHAT:  return "chat";
    default:       return "?";
    }
}

// True only for an existing DIRECTORY (GetFileAttributes also matches files).
static bool BfIsDir(const char* p) {
    if (!p || !p[0]) return false;
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

// ===========================================================================
// C++ handler registry
// ===========================================================================
static int BfFindCxx(const char* name) {
    for (int i = 0; i < g_cxxCount; i++)
        if (_stricmp(g_cxx[i].name, name) == 0) return i;
    return -1;
}

static bool BfRegisterCxx(const char* name, void (*cb)(void)) {
    if (!name || !name[0] || !cb) return false;
    int ex = BfFindCxx(name);
    if (ex >= 0) { g_cxx[ex].cb = cb; return true; }
    if (g_cxxCount >= BF_MAX_CXX) return false;
    strncpy_s(g_cxx[g_cxxCount].name, sizeof(g_cxx[g_cxxCount].name), name, _TRUNCATE);
    g_cxx[g_cxxCount].cb = cb;
    g_cxxCount++;
    return true;
}

// PUSH_NUM (thiscall ecx=vm, [esp+4]=float, retn 4). Sibling of PUSH_STR in
// the VM's low-level push family (lua_push_nil = push nil, lua_push_number = push
// number, lua_push_string = push string); like PUSH_STR it writes the 8-byte TValue
// {type=3, float} at *(vm+8) and bumps the top, without the grow path — safe
// because a C function's caller has already reserved its return slots.
static void BfLuaPushNum(void* vm, float v) {
    typedef void (__thiscall *PushNumFn)(void*, float);
    PushNumFn fn = (PushNumFn)g_pushNum;
    __try { if (fn) fn(vm, v); }
    __except (EXCEPTION_EXECUTE_HANDLER) { /* push failed: stack left as-is */ }
}

// ===========================================================================
// Script-context probe (P0 diagnostics)
// ===========================================================================
// One snapshot of everything the `Attack.*` guard and the action-context
// readers look at. Field map (asm-verified against kb.exe):
//
//   baseStruct = *(DWORD*)(base + 0x17A3F24)   ; heap object (image address 0x1BA3F24!)
//   fw         = *(baseStruct + 0x14)          ; heap object == core's mainGameObj
//   fw+0x0C    = game_location_c*               ; the arena/map
//   fw+0x14C   = action-context pointer array
//   fw+0x150   = action-context count
//   top ctx    = arr[count*4 - 4]               ; what Attack.* reads
//   ctx+0x18/0x1C/0x20/0x24  action-context header
//       (ctx+0x1C = the acting chesspiece, per action_context_ctor_shared / sub_467xxx)
//   unitId      = *(*(piece + 0x10) + 0x1C)          ; what act_uid returns
//
// loc+0x10060 bit5 = "is an arena" (named_handler_dispatch's own test).
//
// ok=1 means "the framework object was found and is readable" — it does NOT
// mean a context exists. ok=0 means the chain could not be resolved at all,
// which is a bug (off-battle, a session that never started) rather than a
// normal state.
//
// MEASURED 2026-09-27 12:46 (first run with a working probe):
//   - in an arena, at a button click and in the click-triggered Lua:
//     depth=0, ctx=0. The UI event pump has no script context. Confirmed.
//   - during the same battle, depth oscillated 0<->1 within a second, and at
//     depth=1 two different ctx shapes appeared: one with ctx+0x1C == 0 and
//     one with a real chesspiece. So a unit-bearing context DOES recur, it is
//     just never present at the moment a button is clicked.
struct BfCtxSample {
    bool  ok;          // the critical read (fw/arr/count/ctx/unit) succeeded
    DWORD fw, loc, arr, ctx, unit;
    int   depth;
    int   unitId;      // -1 when there is no ctx or no unit
    int   inArena;     // -1 when loc is null or out of image
    DWORD o18, o20, o24;
};

// Static-address gate: is [addr, addr+len) inside kb.exe's committed image?
// It exists for ONE address — the world/base root slot — because that is the
// only address on this chain that is a compile-time constant plus the module
// base, and therefore the only one where a image address/module offset mix-up can happen (see
// kRvaWorldGlob above). Bounds come from the PE header's SizeOfImage, read once
// at Load.
//
// ⚠️ Do NOT use this on anything downstream. The chain is
//     baseStruct = *(kbBase + kRvaWorldGlob)      <- HEAP object
//     fw         = *(baseStruct + 0x14)           <- HEAP object (core's mainGameObj)
//     arr/count  = fw+0x14C / fw+0x150
// so fw and everything under it are runtime objects in other modules or on the
// heap. An earlier cut of this probe gated all of them on BfInKbImage() and
// consequently rejected every legitimate value: 41 samples, all ok=0, even
// mid-battle. Use BfPlausiblePtr() for those, and __try/__except for the reads
// (which demonstrably works — it caught the 2026-09-26 image address/module offset AV, and the game
// kept running: see the triage note in docs/crash-triage.md).
static bool BfInKbImage(DWORD addr, DWORD len) {
    if (!g_kbLow || g_kbHigh <= g_kbLow) return false;
    if (addr < g_kbLow) return false;
    if (len == 0xFFFFFFFFu) return false;         // refuse wrap-around ranges
    return (DWORD)(addr - g_kbLow) <= (DWORD)(g_kbHigh - g_kbLow - len);
}

// Cheap sanity filter for a pointer the engine handed us. Not a validity proof
// (only __try + the engine's own null checks are) — its job is to stop a wild
// value from turning into a multi-gigabyte read and to make "not a pointer at
// all" distinguishable from "a null pointer" in the log.
static bool BfPlausiblePtr(DWORD p) {
    return p >= 0x10000 && p < 0x7FFF0000;
}

static void BfSampleCtx(BfCtxSample* o) {
    memset(o, 0, sizeof(*o));
    o->unitId  = -1;
    o->inArena = -1;
    __try {
        if (!g_kbBase) return;
        if (!BfInKbImage(g_kbBase + kRvaWorldGlob, 4)) return;
        DWORD fwRoot = *(DWORD*)(g_kbBase + kRvaWorldGlob);
        if (!BfPlausiblePtr(fwRoot)) return;
        DWORD fw = *(DWORD*)(fwRoot + 0x14);
        if (!BfPlausiblePtr(fw)) return;
        o->fw = fw;
        // From here the framework object is real: ok=1 even if the ctx stack is
        // empty. That is the distinction the log needs — ok=0 now means "could
        // not find the framework at all" (a bug), not "no context right now".
        o->ok = true;

        DWORD arr = *(DWORD*)(fw + 0x14C);
        int   n   = *(int*)(fw + 0x150);
        o->arr = arr; o->depth = n;
        if (arr && n > 0 && n < 0x10000) {
            DWORD ctx = *(DWORD*)(arr + n * 4 - 4);
            o->ctx = ctx;
            if (BfPlausiblePtr(ctx)) {
                o->o18 = *(DWORD*)(ctx + 0x18);
                o->o20 = *(DWORD*)(ctx + 0x20);
                o->o24 = *(DWORD*)(ctx + 0x24);
                DWORD piece = *(DWORD*)(ctx + 0x1C);
                o->unit = piece;
                // The unit id is NOT at piece+0x1C. action_context_ctor_shared writes
                // ctx+0x1C = p1 and sub_467xxx passes the chesspiece there, but
                // act_uid (arena_unit_guard) reads the id as
                //     *(int *)(*(int *)(resolved + 0x10) + 0x1C)
                // i.e. two hops from the RESOLVED struct. An earlier cut of this
                // probe read piece+0x1C and returned 1065353216 = 0x3F800000 —
                // the bit pattern of 1.0f, i.e. a float read as an int. Both hops
                // are plausibility-checked; if either looks wrong we report -1
                // ("no id") rather than a number, because ctxunit() exists to be
                // branched on and a wrong number is worse than none.
                if (BfPlausiblePtr(piece)) {
                    DWORD mid = *(DWORD*)(piece + 0x10);
                    if (BfPlausiblePtr(mid)) {
                        int id = *(int*)(mid + 0x1C);
                        // A unit id is a small non-negative integer. Anything else
                        // means we are still reading the wrong field.
                        if (id >= 0 && id < 0x100000) o->unitId = id;
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        o->ok = false;
    }
    if (!o->ok) return;
    // "is this an arena" — the engine's own test (named_handler_dispatch: bit 5 of
    // loc+0x10060, where loc = fw+0x0C). Off-battle this is simply false.
    __try {
        DWORD loc = *(DWORD*)(o->fw + 0x0C);
        o->loc = loc;
        if (BfPlausiblePtr(loc)) {
            o->inArena = (int)((*(DWORD*)(loc + 0x10060) >> 5) & 1);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        o->inArena = -1;
    }
}

// ONE line, one grep. Same format from Lua, from a click and from the sampler,
// so a run's samples are directly comparable.
static void BfLogCtxSample(const char* tag, const BfCtxSample* s) {
    KBLog("buttonframework: ctx tag=%s ok=%d fw=0x%X loc=0x%X inArena=%d"
          " arr=0x%X depth=%d ctx=0x%X o18=0x%X o20=0x%X o24=0x%X unit=0x%X unitId=%d",
          tag && tag[0] ? tag : "-", s->ok ? 1 : 0, s->fw, s->loc, s->inArena,
          s->arr, s->depth, s->ctx, s->o18, s->o20, s->o24,
          s->unit, s->unitId);
}

// Lua-visible: buttonframework.ctxunit() -> unit id of the top ctx, or -1.
// One return value, matching the proven buttonframework.poll() shape.
static int __fastcall BfLuaCtxUnit(void* vm) {
    BfCtxSample s;
    BfSampleCtx(&s);
    BfLuaPushNum(vm, (float)s.unitId);
    return 1;
}

// Lua-visible: buttonframework.ctxprobe([tag]) -> same number, plus a log line.
// Call it as the FIRST statement of a handler-context function to prove what
// the engine handed that handler (the 2026-09-26 formstate run showed depth=1
// with unitId=-1, i.e. a context that still cannot touch a unit).
static int __fastcall BfLuaCtxProbe(void* vm) {
    BfCtxSample s;
    BfSampleCtx(&s);
    BfLogCtxSample("lua", &s);
    BfLuaPushNum(vm, (float)s.unitId);
    return 1;
}

// Built-in diagnostic: bf_probe = cxx : BF_CtxProbe
static void BfTestHandler(void) {
    KBLog("buttonframework: BF_TestHandler executed");
}
static void BfCtxProbeHandler(void) {
    BfCtxSample s;
    BfSampleCtx(&s);
    BfLogCtxSample("cxx", &s);
}

// Cross-plugin binding: other DLLs may register handlers by name.
extern "C" __declspec(dllexport) int ButtonFramework_Register(const char* name, void (*cb)(void)) {
    return BfRegisterCxx(name, cb) ? 1 : 0;
}

// ===========================================================================
// Config: <control> = <type> : <target>
// ===========================================================================
static bool BfAddButton(const char* name, int type, const char* target) {
    if (g_buttonCount >= BF_MAX_BUTTONS) return false;
    // Same name twice (now possible across config files): the dispatcher keeps
    // the FIRST match, so later definitions are ignored — say so instead of
    // silently shadowing. Exact-case compare, mirroring the dispatcher lookup.
    for (int i = 0; i < g_buttonCount; i++) {
        if (strcmp(g_buttons[i].name, name) == 0) {
            KBLog("buttonframework: duplicate '%s' ignored (first one is %s : %s)",
                  name, BfTypeName(g_buttons[i].type), g_buttons[i].target);
            return true;   // not a table-full condition
        }
    }
    BfButton* b = &g_buttons[g_buttonCount];
    memset(b, 0, sizeof(*b));
    strncpy_s(b->name, sizeof(b->name), name, _TRUNCATE);
    b->type = type;
    strncpy_s(b->target, sizeof(b->target), target, _TRUNCATE);
    b->used = true;
    g_buttonCount++;
    return true;
}

static void BfParseLine(char* line) {
    // strip comment
    char* hash = strchr(line, '#');
    if (hash) *hash = 0;

    char* s = BfTrim(line);
    if (!s || !*s) return;

    char* eq = strchr(s, '=');
    if (!eq) {
        KBLog("buttonframework: skip malformed line '%s' (no '=')", s);
        return;
    }
    *eq = 0;
    char* name = BfTrim(s);
    char* rhs  = BfTrim(eq + 1);

    char* colon = strchr(rhs, ':');
    if (!colon) {
        KBLog("buttonframework: skip line '%s' (no ':')", name);
        return;
    }
    *colon = 0;
    char* typeStr = BfTrim(rhs);
    char* target  = BfTrim(colon + 1);

    if (!name[0] || !typeStr[0] || !target[0]) {
        KBLog("buttonframework: skip incomplete line (name='%s' type='%s' target='%s')",
              name, typeStr, target);
        return;
    }

    int type = BF_INVALID;
    if (_stricmp(typeStr, "lua") == 0)        type = BF_LUA;
    else if (_stricmp(typeStr, "cxx") == 0)   type = BF_CXX;
    else if (_stricmp(typeStr, "ui") == 0)    type = BF_UI;
    else if (_stricmp(typeStr, "click") == 0) type = BF_CLICK;
    else if (_stricmp(typeStr, "chat") == 0)  type = BF_CHAT;
    else {
        KBLog("buttonframework: unknown type '%s' for button '%s'", typeStr, name);
        return;
    }

    if (!BfAddButton(name, type, target))
        KBLog("buttonframework: button table full (%d), dropping '%s'", BF_MAX_BUTTONS, name);
}

static int BfLoadConfigFile(const char* path) {
    FILE* f = NULL;
    if (fopen_s(&f, path, "rb") != 0 || !f) return -1;
    int before = g_buttonCount;
    char line[1024];
    while (fgets(line, sizeof(line), f)) BfParseLine(line);
    fclose(f);
    return g_buttonCount - before;
}

// ===========================================================================
// Config directory scan — EVERY *.txt below it, SUBDIRECTORIES INCLUDED
// (same shape as fileserve's FsScanRulesDir, plus recursion)
// ===========================================================================
#define BF_MAX_SCAN_DEPTH 8        // junction-loop / runaway-tree seatbelt
#define BF_MAX_SCAN_ENT   64       // entries handled per directory

struct BfScanEnt { char name[MAX_PATH]; bool isDir; };

// "<dir>\<leaf>" -> out; false when it would not fit.
static bool BfJoin(char* out, size_t outLen, const char* dir, const char* leaf) {
    size_t dl = strlen(dir);
    while (dl > 0 && (dir[dl - 1] == '\\' || dir[dl - 1] == '/')) dl--;
    int n = snprintf(out, outLen, "%.*s\\%s", (int)dl, dir, leaf);
    return n > 0 && (size_t)n < outLen;
}

static bool BfHasTxtExt(const char* name) {
    size_t l = strlen(name);
    return l > 4 && _stricmp(name + l - 4, ".txt") == 0;
}

// Enumeration goes through the core's v19 trampolines when the running core
// has them (bypasses every registered enumeration callback, exactly like
// fileserve's rule scan); plain Win32 otherwise. The version gate matters:
// reading Real* on a core whose interface is shorter than v19 would run off
// the end of its struct.
static HANDLE BfFindFirst(const char* mask, WIN32_FIND_DATAA* fd) {
    if (g_core && g_core->kbseVersion >= 19 && g_core->RealFindFirstFileA)
        return g_core->RealFindFirstFileA(mask, fd);
    return FindFirstFileA(mask, fd);
}
static BOOL BfFindNext(HANDLE h, WIN32_FIND_DATAA* fd) {
    if (g_core && g_core->kbseVersion >= 19 && g_core->RealFindNextFileA)
        return g_core->RealFindNextFileA(h, fd);
    return FindNextFileA(h, fd);
}
static BOOL BfFindClose(HANDLE h) {
    if (g_core && g_core->kbseVersion >= 19 && g_core->RealFindClose)
        return g_core->RealFindClose(h);
    return FindClose(h);
}

// Entries are sorted case-insensitively (files and subdirs interleaved) so the
// load order does not depend on filesystem enumeration order — a duplicated
// control name then always resolves to the same definition.
static int __cdecl BfScanEntCmp(const void* a, const void* b) {
    const BfScanEnt* x = (const BfScanEnt*)a;
    const BfScanEnt* y = (const BfScanEnt*)b;
    return _stricmp(x->name, y->name);
}

// `rel` = this directory's path relative to the config root (for logging).
// Returns the number of buttons loaded below it.
static int BfScanConfigDir(const char* dir, const char* rel, int depth) {
    if (depth > BF_MAX_SCAN_DEPTH) {
        KBLog("buttonframework: config scan depth cap reached at '%s'", rel);
        return 0;
    }
    char mask[MAX_PATH * 2];
    if (!BfJoin(mask, sizeof(mask), dir, "*.*")) {
        KBLog("buttonframework: config path too long, skipped (%s)", rel);
        return 0;
    }

    WIN32_FIND_DATAA fd;
    HANDLE h = BfFindFirst(mask, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;   // missing/empty dir: no noise

    BfScanEnt ents[BF_MAX_SCAN_ENT];
    int n = 0;
    do {
        // "." / ".."
        if (fd.cFileName[0] == '.' &&
            (!fd.cFileName[1] || (fd.cFileName[1] == '.' && !fd.cFileName[2])))
            continue;
        bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (isDir) {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;  // no junction loops
        } else if (!BfHasTxtExt(fd.cFileName)) {
            continue;
        }
        if (n >= BF_MAX_SCAN_ENT) {
            KBLog("buttonframework: '%s' holds more than %d entries - rest skipped",
                  rel, BF_MAX_SCAN_ENT);
            break;
        }
        strncpy_s(ents[n].name, sizeof(ents[n].name), fd.cFileName, _TRUNCATE);
        ents[n].isDir = isDir;
        n++;
    } while (BfFindNext(h, &fd));
    BfFindClose(h);

    qsort(ents, n, sizeof(BfScanEnt), BfScanEntCmp);

    int total = 0;
    for (int i = 0; i < n; i++) {
        char full[MAX_PATH * 2];
        char childRel[MAX_PATH * 2];
        if (!BfJoin(full, sizeof(full), dir, ents[i].name)) continue;
        int m = snprintf(childRel, sizeof(childRel), "%s\\%s", rel, ents[i].name);
        if (m <= 0 || (size_t)m >= sizeof(childRel))
            strncpy_s(childRel, sizeof(childRel), ents[i].name, _TRUNCATE);
        if (ents[i].isDir) {
            total += BfScanConfigDir(full, childRel, depth + 1);
        } else {
            int added = BfLoadConfigFile(full);
            if (added < 0)
                KBLog("buttonframework: config unreadable (%s)", childRel);
            else
                KBLog("buttonframework: + %s -> %d button(s)", childRel, added);
            if (added > 0) total += added;
        }
    }
    return total;
}

// Config ROOT directory:
//   1. <dllDir>\buttonframework          (next to buttonframework.dll)
//   2. <gameRoot>\kbse\buttonframework
//   3. .\kbse\buttonframework
// First EXISTING directory wins (previously: first existing buttons.txt) —
// everything *.txt below the winner is read, subdirectories included.
static bool BfResolveConfigDir(char* out, int outLen) {
    HMODULE hm = GetModuleHandleA("buttonframework.dll");
    char dllPath[MAX_PATH];
    if (hm && GetModuleFileNameA(hm, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            *slash = 0;
            snprintf(out, outLen, "%s\\buttonframework", dllPath);
            if (BfIsDir(out)) return true;
        }
    }
    char exePath[MAX_PATH];
    if (GetModuleFileNameA(NULL, exePath, MAX_PATH)) {
        char* slash = strrchr(exePath, '\\');
        if (slash) {
            *slash = 0;
            snprintf(out, outLen, "%s\\kbse\\buttonframework", exePath);
            if (BfIsDir(out)) return true;
        }
    }
    snprintf(out, outLen, ".\\kbse\\buttonframework");
    return BfIsDir(out);
}

// ===========================================================================
// Actions
// ===========================================================================
// Forward declaration — the definition (and the form_exists_check typedef it uses)
// lives in the chat trigger section below, after BfOpenForm.
static int BfFormExistsRaw(const char* name);

// form_factory: __stdcall(game, cp, 0, formName, ownerId), retn 14h.
// This is a pure FACTORY: it always builds a NEW form. Native engine callers
// therefore check form_exists_check(formName) FIRST and skip the open when a form of
// that name already exists — without that guard every click would stack another
// duplicate form (and pay the multi-second rebuild, e.g. ~6.8 s for "options").
// We mirror the same native guard through BfFormExistsRaw, exactly as the chat
// trigger does.
static void BfOpenForm(const char* formName) {
    if (!g_formFactory || !g_gameGlob || !g_formExists) {
        KBLog("buttonframework: ui trigger '%s' skipped (no form factory)", formName);
        return;
    }
    DWORD game = 0;
    __try { game = *(DWORD*)g_gameGlob; }
    __except (EXCEPTION_EXECUTE_HANDLER) { game = 0; }
    if (!game) {
        KBLog("buttonframework: ui trigger '%s' skipped (game ptr null)", formName);
        return;
    }
    // Mirror the native callers' guard (see the block comment above).
    // FAIL-OPEN: if the guard itself faults we still open the form.
    int alreadyOpen = 0;
    __try { alreadyOpen = BfFormExistsRaw(formName); }
    __except (EXCEPTION_EXECUTE_HANDLER) { alreadyOpen = 0; }
    if (alreadyOpen) {
        KBLog("buttonframework: ui trigger '%s' already open -> skip", formName);
        return;
    }
    // arg4 MUST be a valid pointer to a (possibly null) pointer slot, not 0:
    // the form ctor (chat_form_ctor) dereferences it (`mov eax,[eax]`). The game's
    // own callers pass a zero-initialized stack dword (e.g. zero_arg_call_site for
    // "herwin"). Passing literal 0 -> mov eax,[0] -> AV inside the ctor.
    typedef DWORD (__stdcall *FormFn)(DWORD, DWORD, DWORD, const char*, DWORD*);
    FormFn fn = (FormFn)g_formFactory;
    DWORD holder = 0;
    DWORD r = 0;
    __try { r = fn(game, 0, 0, formName, &holder); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r = 0; }
    KBLog("buttonframework: ui trigger '%s' -> ret=0x%X form=0x%X", formName, r, holder);
}

// PUSH_STR (fastcall ecx=vm_state, edx=str).
static void BfLuaPushStr(void* vm, const char* s) {
    if (!s) s = "";
    typedef void (__fastcall *PushStrFn)(void*, const char*);
    PushStrFn fn = (PushStrFn)g_pushStr;
    __try { if (fn) fn(vm, s); }
    __except (EXCEPTION_EXECUTE_HANDLER) { /* push failed: stack left as-is */ }
}

// Lua-callable: buttonframework.poll() -> pending lua trigger name, or "".
// Registered via RegisterLuaCFunction. Consuming the pending name transfers the
// trigger out of the UI hook context into a live Lua call chain, which is the
// only place it is safe to invoke another Lua global.
static int __fastcall BfLuaPoll(void* vm) {
    char fn[BF_MAX_TARGET];
    fn[0] = 0;
    if (g_pendingLua[0]) {
        strncpy_s(fn, sizeof(fn), g_pendingLua, _TRUNCATE);
        g_pendingLua[0] = 0;
    }
    if (fn[0] && g_log) KBLog("buttonframework: poll consumed pending lua '%s'", fn);
    BfLuaPushStr(vm, fn[0] ? fn : "");

    return 1;
}

// ===========================================================================
// UI control event callback (core v18)
// ===========================================================================
// Synthesize a click on `target` inside `frame`'s form by entering the frame's
// handle_event slot directly: frame->vtable[+0x58](frame, 0xC, target). The slot
// is core's vtable wrapper (the observed click came through it), so this
// re-enters the plugin dispatch as well — the latch below stops a
// self-referential mapping (A click->B, B click->A) from recursing forever.
// We deliberately resolve the slot from the LIVE frame at call time; the click
// callback is synchronous, so `frame` is valid for the duration.
static void BfSynthesizeClick(void* frame, const char* target) {
    if (!frame) {
        KBLog("buttonframework: click trigger '%s' skipped (frame=0)", target);
        return;
    }
    if (InterlockedCompareExchange(&g_inClickTrigger, 1, 0) != 0) {
        KBLog("buttonframework: click trigger '%s' skipped (re-entrant)", target);
        return;
    }
    // handle_event is __thiscall (ECX=frame), `retn 8` — code = 0xC (click).
    typedef void (__thiscall *UiHandleEventFn)(void* frame, int code, const char* name);
    __try {
        DWORD* vt = *(DWORD**)frame;
        if (!vt || !vt[0x58 / 4]) {
            KBLog("buttonframework: click trigger '%s' skipped (vtable=0)", target);
        } else {
            UiHandleEventFn fn = (UiHandleEventFn)vt[0x58 / 4];
            fn(frame, 0xC, target);
            KBLog("buttonframework: click trigger '%s' -> synthesized on frame=0x%X",
                  target, (DWORD)frame);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: click trigger '%s' FAULTED (frame=0x%X)",
              target, (DWORD)frame);
    }
    InterlockedExchange(&g_inClickTrigger, 0);
}

// ===========================================================================
// chat trigger — open an engine chat by uid (self-contained)
// ===========================================================================
// Mapping target is a DECIMAL chat uid (e.g. 20090531 = the magic-book root
// chat; base-0 parse also accepts 0x). Recipe + per-step confidence tags in
// research/real-chat-open.md; every chain/wrapper below is copied verbatim
// from magicbook.cpp's P4-direct section (line cites inline):
//
//   1  game    = *(kbBase + 0x179CA14)                      [verified]
//   2  world   = *(kbBase + 0x17A3F24); session = *(world+0x14);
//      storage = *(session+4); reg = session+0x1C5; chatDir = storage+0x68
//                                                           [magicbook L1997-2016]
//   3  chat*   = chat_lookup_by_uid(reg, uid)  ESI=reg, [esp]=uid BY VALUE, retn 4
//                                                           [magicbook L1875-1890]
//   5  cp      = chat_open(buf, owner, uid, L"")
//                EAX = speaker = 0 (handled: `cmp edi,ebx / jz`), stack =
//                [buf, owner, uid, wname], retn 10h            [asm-verified]
//                buf     = game_allocator(0x84) game allocator    [magicbook L1938-1948]
//                owner   = game_allocator(0x60) zeroed stand-in; its +0xC is the
//                          intrusive-list head the ctor links cp+0x38 into.
//                          NOT a name/string object (the old string_append_helper CString
//                          put raw text at +0xC -> list insert wrote to
//                          "butt" -> AV at 0x41BBA1). See
//                          research/chat-548760-contract.md Q1/Q2.  [asm-verified]
//   6  name_registry_register("cht", cp+0xC)  EAX=name, [esp]=obj, retn 4 [magicbook L1969-1981]
//   7  form_factory(game, cp, 0, "chat", ownerPtr), retn 14h   [magicbook L1984-1991]
//
// Already-open guard: both native chat openers (dialog_action_execute =
// logic_action_begin_dialog_c::execute, levelup_chat_opener = chat_after_levelup_c) call
// `form_exists_check("chat")` FIRST and skip the whole open when it reports the form
// already exists. BfOpenChatImpl mirrors that through BfFormExistsRaw, so a
// second click does not rebuild the chat form. The FIRST open still costs ~1 s
// because that is the game building the chat form for the uid (a large
// magic-book chat: `$chat:` sub-chat links, COMPLEX condition trees,
// EXECUTE_SCRIPT entries) — inherent to the engine, not this plugin.
// The `ui` trigger (BfOpenForm) applies the SAME native guard via
// BfFormExistsRaw: form_factory is a pure factory, so without it every click
// stacks another duplicate form and pays the full rebuild again.
//
// Step 4 (the .chat file load + registry rebuild) is deliberately NOT
// implemented: a FindChatByUid miss logs and skips. Keeping this change small
// and safe; adding the load is a follow-up (magicbook L2038-2069 shows it).
//
// ownerPtr: the engine's own caller (dialog_action_execute owner_ptr_push_site, asm L302340-302348)
// pushes `owner+0x58` — a POINTER, not an integer. form_factory forwards it as
// arg_10 through form_ctor_forwarder_a / form_ctor_forwarder_b / form_ctor_forwarder_c into the chat form ctor
// chain, and chat_form_ctor dereferences it (`mov eax,[eax]`, asm L388275).
// Passing literal 0 therefore faults there — the exact AV the `ui` trigger
// documented in BfOpenForm. We pass `owner + 0x58` from the zeroed 0x60-byte
// stand-in allocated for step 5 (research/chat-548760-contract.md Q4), so the
// pointer is readable and its target (`owner+0x58` = 0) is a null owner id.
// `chat_open`'s arg_C is a WIDE display/speaker name (the engine passes an object's
// embedded wide name, or the empty `WideCharStr` global). The old narrow "snap_2"
// literal was magicbook's invention and wrong-typed; an empty wide string asks the
// engine to fall back to the chat's own default name. See
// research/chat-548760-contract.md Q1 arg_C.
static const wchar_t kBfWideEmptyName[] = L"";

// ── chat trigger native call wrappers (raw; each call site below is SEH-wrapped) ──
// form_exists_check: char __stdcall(const char* formName), retn 4 -> 1 if a form with
// that name already exists. Native chat openers (dialog_action_execute / levelup_chat_opener) call
// this FIRST and skip the whole open when it returns non-zero.
typedef char (__stdcall *BfFormExistsFn)(const char*);
static int BfFormExistsRaw(const char* name) {
    return g_formExists ? (int)((BfFormExistsFn)g_formExists)(name) : 0;
}

// chat_lookup_by_uid: ESI=registry, [esp]=uid BY VALUE, retn 4 -> EAX=chat*|0.
// Deliberately NOT wrapped in SEH here: the caller wraps each call so a fault
// is logged with the step name and aborts the whole trigger.
static DWORD BfFindChatRaw(DWORD reg, int uid) {
    DWORD chat = 0;
    __asm {
        push esi
        mov  esi, reg
        mov  eax, uid
        push eax
        call dword ptr [g_findChat]
        mov  chat, eax
        pop  esi
    }
    return chat;
}

// game_allocator: __fastcall ECX=size -> EAX (game allocator).
// (param named `bytes`: `size` is a reserved operator word for MSVC inline asm.)
static DWORD BfGameAllocRaw(DWORD bytes) {
    DWORD p = 0;
    __asm {
        mov ecx, bytes
        call dword ptr [g_gameAlloc]
        mov p, eax
    }
    return p;
}

// chat_open: EAX=speaker(0), stack=[buf, owner, uid, wname], retn 10h
// -> EAX = chat_processing_c*|0 (the engine constructs the whole object).
// `owner` is a live object whose +0xC is an intrusive-list head (the ctor links
// cp+0x38 into it); it is NOT a name/string object. `wname` is a wide string.
static DWORD BfOpenChatProcRaw(DWORD buf, DWORD owner, int uid, const wchar_t* wname) {
    DWORD cp = 0;
    __asm {
        push wname
        push uid
        push owner
        push buf
        xor  eax, eax
        call dword ptr [g_openChat]
        mov  cp, eax
    }
    return cp;
}

// name_registry_register: EAX=name, [esp]=obj, retn 4 (engine naming registry).
static DWORD BfRegisterNameRaw(DWORD obj) {
    DWORD namePtr = (DWORD)"cht";
    DWORD r = 0;
    __asm {
        push obj
        mov  eax, namePtr
        call dword ptr [g_naming]
        mov  r, eax
    }
    return r;
}

// form_factory: __stdcall(game, cp, 0, "chat", ownerPtr), retn 14h. ownerPtr is
// the 5th arg and MUST be a pointer (chat_form_ctor derefs it; see the block above).
static DWORD BfCreateChatForm(DWORD game, DWORD cp, DWORD* ownerPtr) {
    typedef DWORD (__stdcall *FormFn)(DWORD, DWORD, DWORD, const char*, DWORD*);
    FormFn fn = (FormFn)g_formFactory;
    return fn(game, cp, 0, "chat", ownerPtr);
}

// Inner body: context walk -> probe -> ctor -> name -> form. Every early return
// is fine; the re-entrancy latch lives in BfOpenChat so it is always released.
static void BfOpenChatImpl(int uid) {
    DWORD kbBase = (DWORD)GetModuleHandleA("kb.exe");
    if (!kbBase || !g_worldGlob || !g_findChat || !g_openChat || !g_naming ||
        !g_gameAlloc || !g_formFactory || !g_formExists) {
        KBLog("buttonframework: chat trigger uid=%d -> engine not ready -> skip", uid);
        return;
    }

    // Log FIRST, before touching any game memory: if a deref below faults, the
    // report still shows the trigger was attempted.
    KBLog("buttonframework: chat trigger uid=%d -> begin", uid);

    // Mirror the native openers' guard (see the block comment above).
    // FAIL-OPEN: if the guard itself faults we still open the chat.
    int alreadyOpen = 0;
    __try { alreadyOpen = BfFormExistsRaw("chat"); }
    __except (EXCEPTION_EXECUTE_HANDLER) { alreadyOpen = 0; }
    if (alreadyOpen) {
        KBLog("buttonframework: chat trigger uid=%d -> chat form already open -> skip", uid);
        return;
    }

    // Steps 1+2 — context walk (chains copied from magicbook.cpp MbP4GetCtx,
    // L1997-2016). game is its own global slot, not derived from the world.
    DWORD world = 0, session = 0, storage = 0, game = 0, reg = 0, chatDir = 0;
    __try {
        world   = *(DWORD*)(kbBase + kRvaWorldGlob);      // magicbook L1999
        session = world ? *(DWORD*)(world + 0x14) : 0;    // magicbook L2001
        storage = session ? *(DWORD*)(session + 4) : 0;   // magicbook L2003
        game    = *(DWORD*)(kbBase + kRvaGameGlob);       // magicbook L2006
        reg     = session + 0x1C5;                         // magicbook L2012
        chatDir = storage + 0x68;                          // magicbook L2013
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: chat trigger uid=%d ctx walk FAULTED -> skip", uid);
        return;
    }
    KBLog("buttonframework: chat trigger uid=%d game=0x%X reg=0x%X chatDir=0x%X",
          uid, game, reg, chatDir);
    if (!world || !session || !storage || !game) {
        KBLog("buttonframework: chat trigger uid=%d -> ctx unresolved "
              "(world=0x%X session=0x%X storage=0x%X game=0x%X) -> skip",
              uid, world, session, storage, game);
        return;
    }

    // Step 3 — FindChatByUid(reg, uid)  [magicbook L1875-1890]
    DWORD chat = 0;
    __try { chat = BfFindChatRaw(reg, uid); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: chat trigger uid=%d FindChatByUid FAULTED -> skip", uid);
        return;
    }
    KBLog("buttonframework: chat trigger uid=%d FindChatByUid -> 0x%X", uid, chat);
    if (!chat) {
        KBLog("buttonframework: chat trigger uid=%d -> chat %d not in registry "
              "(load not implemented) -> skip", uid, uid);
        return;
    }

    // Step 5 — build chat_processing_c  [research/chat-548760-contract.md Q4]
    //   buf   = 0x84 raw destination, constructed in place (returned as cp)
    //   owner = zeroed 0x60 stand-in; its +0xC is the intrusive-list head the
    //           ctor links cp+0x38 into. NOT a name/string object (the old
    //           narrow name-object factory put raw text at +0xC -> the list
    //           insert wrote to "butt" -> AV at 0x41BBA1). It must outlive cp
    //           (cp+0x40 stores the owner pointer), so it is deliberately leaked.
    //   EAX   = speaker = 0 (explicitly handled by the ctor)
    //   arg_C = wide empty string (was the narrow "snap_2")
    //   Allocate first and bail on failure BEFORE calling the ctor: a null buf
    //   or owner would fault inside it, which the SEH below would report as an
    //   "OpenChat FAULTED" (misleading) rather than an alloc failure.
    DWORD owner = 0, buf = 0, cp = 0;
    __try {
        buf   = BfGameAllocRaw(0x84);
        owner = BfGameAllocRaw(0x60);
        if (owner) memset((void*)owner, 0, 0x60);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: chat trigger uid=%d alloc FAULTED -> skip", uid);
        return;
    }
    if (!buf || !owner) {
        KBLog("buttonframework: chat trigger uid=%d -> alloc failed "
              "(buf=0x%X owner=0x%X) -> skip", uid, buf, owner);
        return;
    }
    __try {
        cp = BfOpenChatProcRaw(buf, owner, uid, kBfWideEmptyName);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: chat trigger uid=%d OpenChat FAULTED -> skip", uid);
        return;
    }
    KBLog("buttonframework: chat trigger uid=%d cp=0x%X (buf=0x%X owner=0x%X)",
          uid, cp, buf, owner);
    if (!cp) {
        KBLog("buttonframework: chat trigger uid=%d -> cp unresolved -> skip", uid);
        return;
    }

    // Step 6 — name it "cht"  [magicbook L1969-1981]
    DWORD r1 = 0;
    __try { r1 = BfRegisterNameRaw(cp + 0xC); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: chat trigger uid=%d RegisterName FAULTED -> skip", uid);
        return;
    }
    KBLog("buttonframework: chat trigger uid=%d RegisterName(\"cht\") -> 0x%X", uid, r1);

    // Step 7 — open the chat form  [magicbook L1984-1991; engine caller L302339-302348]
    // Engine passes `owner+0x58` — a readable pointer whose target is the (null)
    // owner id. Never a literal 0 (see the ownerPtr note above).
    DWORD r2 = 0;
    __try { r2 = BfCreateChatForm(game, cp, (DWORD*)(owner + 0x58)); }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        KBLog("buttonframework: chat trigger uid=%d form factory FAULTED -> skip", uid);
        return;
    }
    KBLog("buttonframework: chat trigger uid=%d form factory -> ret=0x%X", uid, r2);
}

// Entry: target = decimal chat uid. Owns the re-entrancy latch so every path
// (bad uid / early return / fault) releases it.
static void BfOpenChat(const char* target) {
    if (!target) target = "";

    if (InterlockedCompareExchange(&g_inChatTrigger, 1, 0) != 0) {
        KBLog("buttonframework: chat trigger '%s' skipped (re-entrant)", target);
        return;
    }

    // Base 0: decimal uid, or 0x-prefixed hex. Anything that parses to 0 is not
    // a uid (strtoul also returns 0 for empty/garbage).
    unsigned long ulUid = strtoul(target, NULL, 0);
    if (ulUid == 0) {
        KBLog("buttonframework: chat trigger '%s': not a uid -> skip", target);
        InterlockedExchange(&g_inChatTrigger, 0);
        return;
    }

    BfOpenChatImpl((int)ulUid);

    InterlockedExchange(&g_inChatTrigger, 0);
}

// ===========================================================================
// Ambient context sampler (PeekMessageW, transition + heartbeat)
// ===========================================================================
// The point of the probe is a TIMELINE, not a single reading: "depth 0 outside
// a battle, depth 1 but unitId=-1 inside a formstate dispatch, depth 1 with a
// live unitId while a unit's action script runs" is what actually settles which
// engine entry point can serve a unit operation. So log on every CHANGE of
// (ok, depth, unitId) plus a slow heartbeat as a liveness marker — a quiet log
// then means "nothing changed", not "the plugin died".
#define BF_CTX_HEARTBEAT_MS 10000
static int   g_ctxLastOk     = -1;
static int   g_ctxLastDepth  = -1;
static int   g_ctxLastUnitId = -2;
static DWORD g_ctxLastTick   = 0;

static void BfPeekCtxProbe(LPMSG lpMsg, BOOL result) {
    (void)lpMsg; (void)result;
    if (!g_ctxProbe) return;

    BfCtxSample s;
    BfSampleCtx(&s);

    DWORD now = GetTickCount();
    int  ok   = s.ok ? 1 : 0;
    bool changed = (ok != g_ctxLastOk) || (s.depth != g_ctxLastDepth) ||
                   (s.unitId != g_ctxLastUnitId);
    bool beat = (g_ctxLastTick == 0) || (unsigned)(now - g_ctxLastTick) >= BF_CTX_HEARTBEAT_MS;
    if (!changed && !beat) return;

    g_ctxLastOk = ok; g_ctxLastDepth = s.depth; g_ctxLastUnitId = s.unitId;
    g_ctxLastTick = now;
    BfLogCtxSample(beat && !changed ? "beat" : "change", &s);
}

static void __cdecl OnUiControlEvent(void* frame, int eventCode, const char* controlName) {
    if (!g_enabled) return;
    if (eventCode != 0xC) return;                     // 0xC = click
    if (!controlName || !controlName[0]) return;

    BfButton* hit = NULL;
    for (int i = 0; i < g_buttonCount; i++) {
        if (g_buttons[i].used && strcmp(g_buttons[i].name, controlName) == 0) {
            hit = &g_buttons[i];
            break;
        }
    }
    if (!hit) {
        if (g_log) KBLog("buttonframework: click '%s' code=0x%X (no mapping)", controlName, eventCode);
        return;
    }

    DWORD now = GetTickCount();
    if (hit->lastTick && (unsigned)(now - hit->lastTick) < BF_THROTTLE_MS) return;  // de-dup
    hit->lastTick = now;

    if (g_log)
        KBLog("buttonframework: click '%s' code=0x%X -> %s", controlName, eventCode, BfTypeName(hit->type));

    // Context state AT THE CLICK. This is the sample that documents "the UI
    // event pump has no script context" with numbers instead of a crash dump,
    // and it is the before-picture for the same line logged from inside a
    // handler dispatch (buttonframework.ctxprobe()).
    if (g_ctxProbe) {
        BfCtxSample s;
        BfSampleCtx(&s);
        BfLogCtxSample("click", &s);
    }

    switch (hit->type) {
    case BF_CXX: {
        int idx = BfFindCxx(hit->target);
        if (idx < 0) {
            KBLog("buttonframework: cxx handler '%s' not registered", hit->target);
            return;
        }
        void (*cb)(void) = g_cxx[idx].cb;
        __try { cb(); }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            KBLog("buttonframework: cxx handler '%s' faulted", hit->target);
        }
        break;
    }
    case BF_UI:
        BfOpenForm(hit->target);
        break;
    case BF_CLICK:
        BfSynthesizeClick(frame, hit->target);
        break;
    case BF_CHAT:
        BfOpenChat(hit->target);
        break;
    case BF_LUA: {
        // DEFAULT (lua_direct=1): call the target Lua global immediately through
        // the core's v18 CallLuaGlobal accessor. Verified safe in-game on
        // 2026-09-20, including from this UI-event context (the earlier crashes
        // were a core CallLuaGlobalImpl index bug, now fixed). lua_direct=0
        // selects the deferred poll queue instead, for debugging.
        if (!g_luaDirect) {
            strncpy_s(g_pendingLua, sizeof(g_pendingLua), hit->target, _TRUNCATE);
            if (g_log)
                KBLog("buttonframework: lua trigger '%s' queued (lua_direct=0; consume with buttonframework.poll())",
                      hit->target);
            break;
        }

        // Immediate dispatch via core CallLuaGlobal.
        // Re-entrancy latch: a Lua call that re-enters the click path only queues
        // (never nests another Lua call). The diagnostic line before the call is
        // unconditional so a future crash leaves evidence in kbse.log.
        if (g_core && g_core->CallLuaGlobal && !g_inLuaCall) {
            KBLog("buttonframework: lua_direct call '%s'", hit->target);
            g_inLuaCall = true;
            int r = 0;
            __try { r = g_core->CallLuaGlobal(hit->target); }
            __except (EXCEPTION_EXECUTE_HANDLER) { r = 0; }
            g_inLuaCall = false;
            if (r == 1) {
                KBLog("buttonframework: lua trigger '%s' -> called", hit->target);
                break;
            }
            KBLog("buttonframework: lua trigger '%s' -> not found/unsafe (falling back to poll)",
                  hit->target);
        } else if (g_inLuaCall) {
            KBLog("buttonframework: lua trigger '%s' re-entrant, queued", hit->target);
        }
        // Fallback: queue the name; a Lua script consumes it via poll().
        strncpy_s(g_pendingLua, sizeof(g_pendingLua), hit->target, _TRUNCATE);
        if (g_log)
            KBLog("buttonframework: lua trigger '%s' queued (call buttonframework.poll() to consume)",
                  hit->target);
        break;
    }
    default:
        break;
    }
}

// ===========================================================================
// INI
// ===========================================================================
static void BfReadIni() {
    char iniPath[MAX_PATH] = {0};
    bool found = false;
    HMODULE hm = GetModuleHandleA("buttonframework.dll");
    char dllPath[MAX_PATH];
    if (hm && GetModuleFileNameA(hm, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            strcpy_s(slash + 1, MAX_PATH - (slash - dllPath + 1), "buttonframework.ini");
            strcpy_s(iniPath, MAX_PATH, dllPath);
            found = GetFileAttributesA(iniPath) != INVALID_FILE_ATTRIBUTES;
        }
    }
    if (!found) strcpy_s(iniPath, MAX_PATH, ".\\buttonframework.ini");

    g_enabled = GetPrivateProfileIntA("buttonframework", "enabled", 1, iniPath) != 0;
    g_log     = GetPrivateProfileIntA("buttonframework", "log", 1, iniPath) != 0;

    // lua_direct is a plain boolean; read it as a decimal int (no hex expected).
    // Default = 1: immediate core CallLuaGlobal call (verified safe 2026-09-20).
    char luaDirectBuf[16] = {0};
    GetPrivateProfileStringA("buttonframework", "lua_direct", "1", luaDirectBuf, sizeof(luaDirectBuf), iniPath);
    g_luaDirect = strtol(luaDirectBuf, NULL, 10) != 0;

    // ctx_probe drives the script-context sampler + the click-time sample and
    // gates buttonframework.ctxprobe()'s logging. Default 1: the log cost is one
    // line per state CHANGE plus one per 10 s, and without it this class of bug
    // is only observable as a modal dialog followed by a crash two frames later.
    char ctxProbeBuf[16] = {0};
    GetPrivateProfileStringA("buttonframework", "ctx_probe", "1", ctxProbeBuf, sizeof(ctxProbeBuf), iniPath);
    g_ctxProbe = strtol(ctxProbeBuf, NULL, 10) != 0;

    KBLog("buttonframework: ini=%s enabled=%d log=%d lua_direct=%d ctx_probe=%d",
          iniPath, g_enabled ? 1 : 0, g_log ? 1 : 0, g_luaDirect ? 1 : 0,
          g_ctxProbe ? 1 : 0);
}

// ===========================================================================
// Plugin entry
// ===========================================================================
extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("buttonframework: loading (core v%d, adapt v%d)", intfc->kbseVersion, KBSE_DLL_ADAPT_VERSION);
    g_core = intfc;
    BfReadIni();

    HMODULE hKb = GetModuleHandleA("kb.exe");
    if (!hKb) {
        KBLog("buttonframework: kb.exe not found (CW-only, refusing to load)");
        return false;
    }
    g_kbBase      = (DWORD)hKb;
    g_formFactory = g_kbBase + kRvaFormFactory;
    g_gameGlob    = g_kbBase + kRvaGameGlob;
    g_pushStr     = g_kbBase + kRvaPushStr;
    g_worldGlob   = g_kbBase + kRvaWorldGlob;
    g_findChat    = g_kbBase + kRvaFindChat;
    g_openChat    = g_kbBase + kRvaOpenChat;
    g_naming      = g_kbBase + kRvaNaming;
    g_gameAlloc   = g_kbBase + kRvaGameAlloc;
    g_formExists  = g_kbBase + kRvaFormExists;
    g_pushNum     = g_kbBase + kRvaPushNum;

    // Committed image range, for BfInKbImage(). Read once, from the PE header
    // that GetModuleHandle already guarantees is mapped. If this fails the
    // probe simply reports ok=0 forever instead of faulting.
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)hKb;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0) {
            PIMAGE_NT_HEADERS nt =
                (PIMAGE_NT_HEADERS)((BYTE*)hKb + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE &&
                nt->OptionalHeader.SizeOfImage > 0) {
                g_kbLow  = g_kbBase;
                g_kbHigh = g_kbBase + nt->OptionalHeader.SizeOfImage;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        g_kbLow = g_kbHigh = 0;
    }
    KBLog("buttonframework: kb.exe image 0x%X..0x%X (ctx probe %s)",
          g_kbLow, g_kbHigh, g_kbHigh ? "armed" : "DISABLED - no image range");

    // Built-in test handler (configure: btn_test = cxx : BF_TestHandler)
    BfRegisterCxx("BF_TestHandler", BfTestHandler);
    // Built-in diagnostic (configure: bf_probe = cxx : BF_CtxProbe)
    BfRegisterCxx("BF_CtxProbe", BfCtxProbeHandler);

    char cfgDir[MAX_PATH] = {0};
    if (BfResolveConfigDir(cfgDir, sizeof(cfgDir))) {
        int n = BfScanConfigDir(cfgDir, "buttonframework", 0);
        KBLog("buttonframework: config dir=%s loaded %d buttons", cfgDir, n);
    } else {
        KBLog("buttonframework: config dir not found (<pluginDir>\\buttonframework\\*.txt); idle");
    }

    if (!g_enabled) {
        KBLog("buttonframework: disabled by ini, callback NOT registered");
        return true;
    }

    if (!intfc->RegisterUiControlEventCallback) {
        KBLog("buttonframework: WARNING RegisterUiControlEventCallback unavailable (core < v18)");
        return false;
    }
    if (!intfc->RegisterUiControlEventCallback(OnUiControlEvent)) {
        KBLog("buttonframework: WARNING UI control event callback registration failed");
        return false;
    }

    // Deferred-lua consumer channel.
    if (intfc->RegisterLuaCFunction) {
        if (!intfc->RegisterLuaCFunction("buttonframework", "poll", (KBSE_LuaFunction)BfLuaPoll))
            KBLog("buttonframework: WARNING buttonframework.poll registration failed");
        // Script-context introspection. See the header block: these exist so a
        // Lua author can find out whether a unit operation is legal from where
        // they are, instead of discovering it through a modal dialog + a crash.
        if (!intfc->RegisterLuaCFunction("buttonframework", "ctxunit", (KBSE_LuaFunction)BfLuaCtxUnit))
            KBLog("buttonframework: WARNING buttonframework.ctxunit registration failed");
        if (!intfc->RegisterLuaCFunction("buttonframework", "ctxprobe", (KBSE_LuaFunction)BfLuaCtxProbe))
            KBLog("buttonframework: WARNING buttonframework.ctxprobe registration failed");
    } else {
        KBLog("buttonframework: WARNING RegisterLuaCFunction unavailable; lua triggers stay queued");
    }

    // Ambient context timeline. Registered independently of `enabled` intent for
    // the UI callback: a disabled router still tells you what context the game
    // is in, which is the whole diagnostic. Guarded by ctx_probe inside.
    if (g_ctxProbe && intfc->RegisterPeekMessageWCallback) {
        if (intfc->RegisterPeekMessageWCallback(BfPeekCtxProbe))
            KBLog("buttonframework: ctx sampler registered (PeekMessageW)");
        else
            KBLog("buttonframework: WARNING ctx sampler registration failed");
    } else if (!intfc->RegisterPeekMessageWCallback) {
        KBLog("buttonframework: WARNING RegisterPeekMessageWCallback unavailable (core < v16);"
              " no ambient ctx timeline (click-time + ctxprobe() still work)");
    }

    KBLog("buttonframework: loaded (buttons=%d cxx=%d)", g_buttonCount, g_cxxCount);
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)hModule;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hModule);
    return TRUE;
}
