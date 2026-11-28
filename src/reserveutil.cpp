// reserveutil.cpp — reserve slot display utility for KBSE (feature 1).
//
// Feature 1: expand the reserve-fill loop from slots 1..2 to 1..N.
// kb.exe hardcodes the loop bound as `cmp ebp,2` (83 FD 02) in two
// isomorphic fill functions:
//   hero_reserve_fill (hero-window reserve fill on the main panel) — 2 sites
//   reserve_form_fill (game_form_reserve_c form fill)               — 2 sites
// Each function has the bound twice: loop-head branch + loop-back edge.
// Both must be patched per function, otherwise slots 3+ either take the
// hidden else-branch (head only) or the loop still exits at 2 (edge only).
//
// Patch = pure imm8 replacement, imm byte 02 -> <slots> (slots=5 default),
// data-drive verified since 2026-09-14 (ImmSiteInfo table + jcc-target
// cross-check, CW port of the darkside verify-hardening shape).
// No naked hook / trampoline / detour. Missing ruc_3+ UI objects are
// safely skipped by the game's own NULL checks (see research).
// Does NOT touch .ui files, data structures, KBSEInterface, or Win32 hooks.
//
// Display-layer features below (exp/hero payloads + ini [reserve]
// blockslot, 2026-09-14 CW port of the darkside blockslot feature) touch
// ONLY the .ui payloads through uiframework's C API — pure geometry,
// ini-gated, blockslot=0 keeps every payload byte-identical.
//
// Feature J (join-capacity, ini [reserve] joincapacity default 0, CW port
// 2026-09-14 of the darkside Feature J): makes the C++ join capacity
// checks see hero army slots 8..10 and keeps blockslot-private data slots
// invisible to both placement scans. CW site set DIVERGES from darkside
// (see FEATURE J section: fit's bound lives INSIDE the shared
// hero_capacity_check, hero_have_free_slots does not exist in kb.exe). All byte
// windows CW-self-sourced from the kb.exe on-disk image (PE .text
// memcmp closed-loop 2026-09-14); darkside windows NEVER reused.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstring>
#include <cstdio>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (keep in sync with KBSE_CORE_VERSION)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ====================================================================
// PATCH SITES (image address, image base 0x400000; runtime = hostBase + image address - 0x400000)
// ====================================================================

// Imm8-replace site descriptor (verify window + optional jcc target check).
// CW port of the darkside data-driven form (kbse-darkside/reserveutil.cpp
// :331-372) — data-driven so a future port (WotN) can extend the tables
// without restructuring the installer. WINDOWS ARE CW-SOURCED: every byte
// below was re-derived from the CW RUNTIME IMAGE (kb.exe PE dump, 2026-09-14
// census) and cross-checked against the disassembly listing (per-site asm line refs
// below). Darkside verify bytes are NEVER reused (host-variant-porting
// spec: the DS f1 sites are `cmp esi,2`+`mov edi,esi` with different
// registers/VAs; CW f1 is `cmp ebp,2` = `83 FD 02`).
struct ImmSiteInfo {
    DWORD windowVA;         // image address of verify-window start
    int   windowLen;        // bytes to verify (windowLen <= 16)
    const BYTE* expect;     // expected window bytes
    int   immOffset;        // offset of the imm byte within the window
    int   jccOffset;        // offset of the `0F 8x` opcode within the window (-1 = no check)
    DWORD jccTargetVA;      // expected branch target (next-IP + disp32); ignored when jccOffset < 0
    const char* role;       // which function/branch this is (logs)
};

// --- f1: hero_reserve_fill (hero-window reserve fill) + reserve_form_fill
//     (game_form_reserve_c form fill) 1..2 loop bounds — 4 imm sites
//     (loop-head branch + loop-back edge per function), one all-or-nothing
//     set. 2026-09-14 jump-shape census: ALL FOUR branches are NEAR
//     `0F 8E disp32` (no short `7E/7F disp8` site exists on CW, so the DS
//     full-parameterization applies with no disp8 special case):
//       f1-1 disassembly lines 472053-56  runtime `83 FD 02 8B FD 0F 8E E5 01 00 00`
//             (cmp ebp,2; mov edi,ebp; jle first_fill_loop_end — disp32 485 → 0x50BB60)
//       f1-2 disassembly lines 472712-15  runtime `45 83 FD 02 0F 8E A5 F9 FF FF`
//             (inc ebp; cmp ebp,2; jle first_fill_loop_head — disp32 -1627 → 0x50B970)
//       f1-3 disassembly lines 540459-62  runtime `83 FD 02 8B FD 0F 8E F5 01 00 00`
//             (cmp ebp,2; mov edi,ebp; jle second_fill_loop_end — disp32 501 → 0x5339D0)
//       f1-4 disassembly lines 541122-25  runtime `45 83 FD 02 0F 8E A2 F9 FF FF`
//             (inc ebp; cmp ebp,2; jle second_fill_loop_head — disp32 -1630 → 0x5337D0)
//     Windows cover the jle OPCODE but not its disp32 — the disp is pinned
//     by the jcc-target cross-check instead (VerifyImmSite; the disp math is
//     anchored at the jcc opcode, "the CW P1 lesson" the DS helper cites).
//     Back-edge window starts one byte earlier than the old 3-byte cmp-only
//     window so the `inc ebp` (45) is verified too (DS kExpF1PopBack shape).
static const BYTE kExpF1Head[7] = { 0x83, 0xFD, 0x02, 0x8B, 0xFD, 0x0F, 0x8E }; // cmp ebp,2; mov edi,ebp; jle
static const BYTE kExpF1Back[6] = { 0x45, 0x83, 0xFD, 0x02, 0x0F, 0x8E };       // inc ebp; cmp ebp,2; jle

static const ImmSiteInfo kF1Sites[4] = {
    // window image address   len  expect       imm jcc  jccTarget  role
    { 0x50B970,     7,   kExpF1Head,  2,  5,   0x50BB60, "hero_reserve_fill loop-head branch (cmp ebp,2; mov edi,ebp; jle)" },
    { 0x50BFC1,     6,   kExpF1Back,  3,  4,   0x50B970, "hero_reserve_fill loop-back edge (inc ebp; cmp ebp,2; jle)"        },
    { 0x5337D0,     7,   kExpF1Head,  2,  5,   0x5339D0, "reserve_form_fill loop-head branch (cmp ebp,2; mov edi,ebp; jle)" },
    { 0x533E24,     6,   kExpF1Back,  3,  4,   0x5337D0, "reserve_form_fill loop-back edge (inc ebp; cmp ebp,2; jle)"        },
};

static const int kSlotsDefault = 5;
static const int kSlotsMin = 2;
static const int kSlotsMax = 10;

// ====================================================================
// CONFIG (reserveutil.ini, [reserve] section — GetPrivateProfileInt)
// ====================================================================
// Lookup order: plugin DLL dir first (kbse\plugins\reserveutil.ini),
// then the working directory (game root .\reserveutil.ini).

static bool g_enabled = true;
static int  g_slots = kSlotsDefault;

// Feature 2: replace Magic Books2.4 odd slots (reserve_unit_name_8/9/10
// "单位" labels, no ruc_3/4/5) with normal reserve slots (del name labels,
// add ruc_3/4/5 count texts, del divide_8/9/10 split arrows). Mod-only,
// ini-gated, default OFF.
static bool g_replaceDivToNormal = false;

// Feature 3: expandedslots — expand the VANILLA reserve.ui to the ini slots
// count. Vanilla-only, ini-gated, default OFF. Mutually exclusive with
// replacedividetonormal (which asserts the modded 5-slot UI).
static bool g_expandedSlots = false;

// Feature 4: herouimoreslots — hero.ui reserve relocation (visual v1).
// When =1: blind-delete the 2 right-side reserve slots, blind-add
// eff=min(slots,5) reserve slots in a row ABOVE the main slots — the
// payload scales with ini slots exactly like exp (slots=5 reproduces
// the previously-shipped fixed-5 geometry byte-for-byte). Precondition
// (hero gate): herouimoreslots=1 requires expandedslots=1 or
// replacedividetonormal=1 so the reserve form carries divide_8+ for the
// show-loop probes — hero alone leaves the reserve form vanilla and the
// popup open aborts probing the missing divide (2026-09-10 runtime).
// Default OFF.
static bool g_heroMoreSlots = false;

// Hero gate (computed in ReadIniConfig after all flags are read):
// herouimoreslots only takes effect when a reserve-form producer (f2 or
// exp) is on. Rationale: the game show loop probes divide_N on the
// RESERVE form; hero alone leaves it vanilla (divide_7 max) while
// showBound=5+eff probes divide_8+ -> "UI: Frame object [divide_10] not
// found on the frame [reserve]" abort (2026-09-10 crash).
static bool g_heroGateOk = false;

// Feature J (join-capacity, ini [reserve] joincapacity, default 0):
// CW port 2026-09-14 of the darkside Feature J. =1 makes the C++ join
// capacity checks (fit hero_capacity_check / place slot_place_check and their two
// callers) see hero army slots 8..10 and hides blockslot-private data
// slots from both placement scans. Also gated on slots>2 (darkside
// convention: the extended reserve is what makes 8..10 meaningful).
// =0 => zero J sites installed, join flow byte-equivalent vanilla.
static bool g_joinCapacity = false;

// Ordering switch (ini [reserve] reservefromlefttoright, default 0):
//   =1: reserve popup AND hero row read data 1..eff left-to-right (data1
//       leftmost) — element N always holds data N (the fill fetches
//       ascending unit_i <- data(i+5) and click routing is element N ->
//       data N), so ONLY each element's x position changes (pure UI
//       geometry, no exe patch).
//   =0 (default): BOTH rows read data eff..1 left-to-right (data1
//       rightmost). f2 (mod fixed geometry) does NOT participate — and
//       f2=1 forces exp invalid anyway.
static bool g_reserveFromLeftToRight = false;

// BLOCKSLOT (ini [reserve] blockslot, default empty/0 = off; CW port
// 2026-09-14 of the darkside feature — kbse-darkside/reserveutil.cpp
// :404-503 parse/rank helpers + :74-110 header rules, darkside
// runtime-proven across 3 configs 2026-09-10). PURE display geometry:
// blocked reserve slots drop out of the exp/hero .ui payloads, the rest
// COMPACT (visible slots fill the row with no holes). Element N always
// holds data N (fill loops + click routing untouched), so ONLY x
// positions change; exe patches (f1 bounds, divide parity P1-P4) and ruc
// counts are untouched.
// Three darkside runtime-proven guardrails carried over VERBATIM:
//  (1) a blocked slot's divide_(N+5) is STILL injected — the game show
//      loop probes divide_6..(5+eff) CONTIGUOUSLY and a missing element
//      ABORTS the game (2026-09-08 + 2026-09-09 double evidence, DS
//      header :90-93); it only gets an invisible/unreachable rect.
//  (2) the HERO form tolerates NO off-canvas element: ANY x=5000 rect
//      blanks the whole hero window (DS header :94-99, runtime proof
//      2026-09-10; CW-side untested — the occlusion method below never
//      uses off-canvas on hero, sidestepping the hazard entirely).
//  (3) the reserve POPUP tolerates off-canvas elements, so the exp path
//      keeps the off-canvas divide rect; k=0 (everything blocked)
//      degrades to off-canvas + loud NOTE (no rank-1 anchor exists).
// f2 (replacedividetonormal) does NOT participate — the mod row keeps
// fixed geometry (nothing to compact). NO legacy "blockshots" key layer
// here (unlike darkside): CW never deployed the old key, so only
// [reserve] blockslot is read.
static bool g_blockSlots[11] = { false, false, false, false, false, false,
                                 false, false, false, false, false };
static int  g_blockCount = 0;

// Parse "blockslot" (comma-separated slot numbers, spaces tolerated;
// empty/"0" = off). Malformed/out-of-range (not 1..10) tokens are logged
// WARNING + ignored; valid ones land in g_blockSlots. (port of DS
// :416-464 verbatim — the display-slot token range 1..10 exceeds the
// payload range 1..eff by design: tokens above eff are recorded but
// shape nothing, matching darkside behavior.)
static void ParseBlockSlots(const char* value) {
    memset(g_blockSlots, 0, sizeof(g_blockSlots));
    g_blockCount = 0;
    if (!value || !*value) return;
    // Whole-value "0" (spaces tolerated) = the documented OFF spelling —
    // silent, no warning.
    {
        const char* a = value;
        while (*a == ' ' || *a == '\t') a++;
        const char* b = value + strlen(value);
        while (b > a && (b[-1] == ' ' || b[-1] == '\t')) b--;
        if (b - a == 1 && a[0] == '0') return;
    }
    const char* p = value;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++; // separators + spaces
        if (!*p) break;
        const char* e = p;                       // raw token end (at ',' or NUL)
        while (*e && *e != ',') e++;
        const char* te = e;                      // trimmed token end
        while (te > p && (te[-1] == ' ' || te[-1] == '\t')) te--;
        const char* d = p;
        int sign = 1;
        if (d < te && (*d == '-' || *d == '+')) { sign = (*d == '-') ? -1 : 1; d++; }
        bool digits = false;
        long v = 0;
        for (; d < te; d++) {
            if (*d < '0' || *d > '9') break;
            digits = true;
            if (v <= 100000) v = v * 10 + (*d - '0'); // oversized stays out of range
        }
        if (d != te || !digits)
            KBLog("reserveutil: WARNING blockslot token \"%.*s\" malformed, ignored",
                (int)(te - p), p);
        else {
            v *= sign;
            if (v >= 1 && v <= 10) {
                if (!g_blockSlots[v]) { g_blockSlots[v] = true; g_blockCount++; }
            } else {
                KBLog("reserveutil: WARNING blockslot slot %ld out of range 1..10, ignored (token \"%.*s\")",
                    v, (int)(te - p), p);
            }
        }
        p = e;
    }
}

// Compact blockslot layout helpers. Visible rank p of a data slot = its
// 1-based position among VISIBLE slots in ascending data order (blocked
// slots occupy no rank); 0 = blocked / outside the payload range. With no
// blocking p==slot and k==eff — the shipped position formulas verbatim
// (blockslot=0 regression zero, port of DS :466-483).
static int VisibleSlotCount(int eff) {
    int k = 0;
    for (int s = 1; s <= eff; s++)
        if (!g_blockSlots[s]) k++;
    return k;
}

static int SlotVisibleRank(int slot, int eff) {
    if (slot < 1 || slot > eff || g_blockSlots[slot]) return 0;
    int rank = 0;
    for (int s = 1; s <= slot; s++)
        if (!g_blockSlots[s]) rank++;
    return rank;
}

// "visible=[..] blocked=[..]" summary for add-phase logs (eff <= 5).
// (port of DS :485-503)
static void BlockSlotSummary(char* buf, int bufSize, int eff) {
    int pos = 0;
    pos += sprintf_s(buf + pos, bufSize - pos, "visible=[");
    bool first = true;
    for (int s = 1; s <= eff; s++)
        if (!g_blockSlots[s]) {
            pos += sprintf_s(buf + pos, bufSize - pos, "%s%d", first ? "" : ",", s);
            first = false;
        }
    pos += sprintf_s(buf + pos, bufSize - pos, "] blocked=[");
    first = true;
    for (int s = 1; s <= eff; s++)
        if (g_blockSlots[s]) {
            pos += sprintf_s(buf + pos, bufSize - pos, "%s%d", first ? "" : ",", s);
            first = false;
        }
    sprintf_s(buf + pos, bufSize - pos, "]");
}

static void ReadIniConfig() {
    char iniPath[MAX_PATH] = {0};
    bool found = false;

    HMODULE hm = GetModuleHandleA("reserveutil.dll");
    char dllPath[MAX_PATH];
    if (hm && GetModuleFileNameA(hm, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            strcpy_s(slash + 1, MAX_PATH - (slash - dllPath + 1), "reserveutil.ini");
            strcpy_s(iniPath, MAX_PATH, dllPath);
            found = GetFileAttributesA(iniPath) != INVALID_FILE_ATTRIBUTES;
        }
    }
    if (!found)
        strcpy_s(iniPath, MAX_PATH, ".\\reserveutil.ini");

    g_enabled = GetPrivateProfileIntA("reserve", "enabled", 1, iniPath) != 0;
    int slots = GetPrivateProfileIntA("reserve", "slots", kSlotsDefault, iniPath);
    if (slots < kSlotsMin || slots > kSlotsMax) {
        KBLog("reserveutil: ini=%s slots=%d out of range [%d..%d], fallback to default %d",
            iniPath, slots, kSlotsMin, kSlotsMax, kSlotsDefault);
        slots = kSlotsDefault;
    }
    g_slots = slots;
    g_replaceDivToNormal =
        GetPrivateProfileIntA("reserve", "replacedividetonormal", 0, iniPath) != 0;
    g_expandedSlots =
        GetPrivateProfileIntA("reserve", "expandedslots", 0, iniPath) != 0;
    g_heroMoreSlots =
        GetPrivateProfileIntA("reserve", "herouimoreslots", 0, iniPath) != 0;
    g_reserveFromLeftToRight =
        GetPrivateProfileIntA("reserve", "reservefromlefttoright", 0, iniPath) != 0;
    // Feature J (join-capacity): default 0 = join flow byte-equivalent
    // vanilla. ALSO requires slots>2 at install time (darkside convention
    // — the extended reserve is what makes data slots 8..10 meaningful).
    g_joinCapacity =
        GetPrivateProfileIntA("reserve", "joincapacity", 0, iniPath) != 0;
    // blockslot is a comma list, not an int (port of DS :536-551 MINUS the
    // legacy "blockshots" fallback — CW never deployed the old key).
    char blockSlotRaw[256] = {0};
    GetPrivateProfileStringA("reserve", "blockslot", "", blockSlotRaw,
        (DWORD)sizeof(blockSlotRaw), iniPath);
    ParseBlockSlots(blockSlotRaw);
    // Hero gate: herouimoreslots requires a reserve-form producer (f2 or
    // exp) on — hero alone leaves the reserve form vanilla while the show
    // loop probes divide_8+ on it -> popup abort (see FEATURE 4 header).
    g_heroGateOk = g_heroMoreSlots && (g_replaceDivToNormal || g_expandedSlots);
    KBLog("reserveutil: ini=%s enabled=%d slots=%d replacedividetonormal=%d expandedslots=%d herouimoreslots=%d reservefromlefttoright=%d heroGateOk=%d blockslot=[%s] blocked=%d joincapacity=%d",
        iniPath, g_enabled ? 1 : 0, g_slots,
        g_replaceDivToNormal ? 1 : 0, g_expandedSlots ? 1 : 0,
        g_heroMoreSlots ? 1 : 0, g_reserveFromLeftToRight ? 1 : 0,
        g_heroGateOk ? 1 : 0, blockSlotRaw, g_blockCount,
        g_joinCapacity ? 1 : 0);
}

// ====================================================================
// PATCH PRIMITIVES — probe-first verify + imm helpers
// (CW port of the darkside shape kbse-darkside/reserveutil.cpp:564-644.
// LogSiteMismatch and WriteImm1 MOVED UP from the divide-parity section
// unchanged — every installer in this file now shares one mismatch
// reporter: role tag + 16-byte actual hex + expected bytes. Probe-first
// discipline (centralized-hook-api.md): a divergent site is REPORTED,
// never force-written; 2026-09-07 P2 off-by-one precedent.)
// ====================================================================

// Probe-first mismatch reporter: logs ACTUAL runtime bytes (16-byte hex
// window) vs expectation BEFORE any abort — never force a write on a
// divergent site, report the bytes instead.
static void LogSiteMismatch(const char* tag, BYTE* at, const BYTE* exp, int expLen) {
    char actual[64] = {0}, want[64] = {0};
    int pa = 0, pw = 0;
    for (int i = 0; i < 16 && pa < (int)sizeof(actual) - 4; i++)
        pa += sprintf_s(actual + pa, sizeof(actual) - pa, "%02X ", at[i]);
    for (int i = 0; i < expLen && pw < (int)sizeof(want) - 4; i++)
        pw += sprintf_s(want + pw, sizeof(want) - pw, "%02X ", exp[i]);
    KBLog("reserveutil: %s pattern mismatch at 0x%08X, abort (actual[0..15]=%s| expected[0..%d]=%s)",
        tag, (DWORD)(DWORD_PTR)at, actual, expLen - 1, want);
}

static bool WriteImm1(BYTE* at, BYTE v) {
    DWORD old = 0;
    if (!VirtualProtect(at, 1, PAGE_EXECUTE_READWRITE, &old)) return false;
    *at = v;
    VirtualProtect(at, 1, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, 1);
    return true;
}

// Probe an imm-replace site: verify the window bytes (+ optional jcc target)
// and return the ORIGINAL imm byte (rollback value). No writes.
// (port of DS :602-629 verbatim)
static bool VerifyImmSite(BYTE* hostBase, const ImmSiteInfo* s, BYTE* outOriginalImm) {
    BYTE* at = hostBase + (s->windowVA - 0x400000);
    BYTE actual[16];
    memcpy(actual, at, s->windowLen);
    if (memcmp(actual, s->expect, s->windowLen) != 0) {
        LogSiteMismatch(s->role, at, s->expect, s->windowLen);
        return false;
    }
    if (s->jccOffset >= 0) {
        // jcc = 0F 8x at [jccOffset, +2); disp32 at [+2, +6); next-IP = window + jccOffset + 6.
        // The disp is read at +jccOffset+2 and the target computed from
        // +jccOffset+6 (NOT from the imm byte's frame — the CW P1 lesson:
        // the disp offset math must be anchored at the jcc opcode).
        DWORD disp = 0;
        memcpy(&disp, at + s->jccOffset + 2, 4);
        BYTE* target = at + s->jccOffset + 6 + (INT32)disp;
        BYTE* expect = hostBase + (s->jccTargetVA - 0x400000);
        if (target != expect) {
            KBLog("reserveutil: %s jcc target mismatch (got 0x%08X, want 0x%08X), abort",
                s->role, (DWORD)(DWORD_PTR)target, (DWORD)(DWORD_PTR)expect);
            return false;
        }
    }
    *outOriginalImm = at[s->immOffset];
    return true;
}

static bool PatchImmSite(BYTE* hostBase, const ImmSiteInfo* s, BYTE newImm) {
    BYTE* at = hostBase + (s->windowVA - 0x400000);
    BYTE* imm = at + s->immOffset;
    BYTE oldImm = *imm;
    if (!WriteImm1(imm, newImm)) return false;
    KBLog("reserveutil: patched 0x%08X (%s): imm %02X -> %02X",
        (DWORD)(DWORD_PTR)imm, s->role, oldImm, newImm);
    return true;
}

static bool RestoreImmSite(BYTE* hostBase, const ImmSiteInfo* s, BYTE originalImm) {
    BYTE* at = hostBase + (s->windowVA - 0x400000);
    return WriteImm1(at + s->immOffset, originalImm);
}

// ====================================================================
// INSTALL — all-or-nothing imm8 patch (data-driven since 2026-09-14:
// the verify windows cover the branch instruction + jcc-target
// cross-check; write semantics unchanged — the single imm byte lands
// exactly where the old 3-byte write's 3rd byte landed, the two
// opcode bytes were byte-verified by the window)
// ====================================================================

static bool InstallReserveSlotsPatch(BYTE* hostBase, int slots) {
    BYTE oldImms[4] = { 0, 0, 0, 0 };

    // Phase 1: verify ALL sites before writing ANY (all-or-nothing).
    for (int i = 0; i < 4; i++) {
        if (!VerifyImmSite(hostBase, &kF1Sites[i], &oldImms[i])) {
            KBLog("reserveutil: f1 site %d (%s) verify failed, abort",
                i, kF1Sites[i].role);
            return false;
        }
    }

    // Phase 2: patch each site's imm8. slots<=10 fits imm8 safely.
    // All-or-nothing is preserved here too: a late failure rolls back the
    // already-patched sites to their ORIGINAL imm (captured by
    // VerifyImmSite, never a guessed value).
    BYTE newImm = (BYTE)slots;
    for (int i = 0; i < 4; i++) {
        if (!PatchImmSite(hostBase, &kF1Sites[i], newImm)) {
            KBLog("reserveutil: ERROR VirtualProtect failed — site %d (%s) NOT patched, rolling back",
                i, kF1Sites[i].role);
            for (int j = 0; j < i; j++) {
                if (!RestoreImmSite(hostBase, &kF1Sites[j], oldImms[j]))
                    KBLog("reserveutil: ERROR rollback of site %d failed (imm stays patched!)", j);
            }
            return false;
        }
    }

    KBLog("reserveutil: reserve loop bound 2 -> %d installed on 4 sites", slots);
    return true;
}

// ====================================================================
// FEATURE 2b — divide_8/9/10 show/hide parity (Task 1, 2026-09-06)
//
// Symptom: injected divide_8/9/10 are CONSTANTLY VISIBLE (常驻); vanilla
// divide_6/7 hide at open and appear only when their slot is clicked.
//
// Drive chain (binary evidence, kb.exe image base 0x400000):
//   OPEN (hide): reserve_form_ctor (reserve-form ctor/re-open path; ESI = reserve
//     form, used as `this` for the divide_6/7 lookups two insns earlier)
//     hides divide_6 + divide_7 on the RESERVE form (form+0x30 lookup,
//     vtable+0x40 hide). Sub_565E40's tail hides the same pair via
//     form_lookup("reserve") on deselect/close paths.
//   SELECT (show): reserve click -> reserve_click_handler -> event_forward_wrapper wrapper ->
//     main_event_dispatcher (hub_ prefix match) -> select_show_handler select path. Its show
//     loop (select_show_loop_start..select_show_loop_end) builds "divide_"+N (string_append_helper +
//     index_append_helper index-append + string_concat_helper concat — fresh allocs, 2-digit
//     safe) and SHOWs (vtable+0x3c) each eligible NON-selected slot's
//     arrow on the reserve form. Eligible = empty or same-unit (split
//     target); different-unit slots are skipped. Lookups are NULL-safe
//     (test+jz), so absent names are silently skipped.
//   Both loops hardcode the 7-bound while the modded UI has 10 divide
//   buttons: divide_8/9/10 fall outside BOTH -> never hidden, never
//   shown-on-select. Sub_565E40's 1..7 loop is MAIN-form scoped
//   (ui_frame_child_lookup on the ECX form; the ramka_1..5 hides with abort-on-miss
//   flag=1 prove it is not the reserve form), so extending it would NOT
//   reach reserve-form arrows — it is intentionally left alone.
//
// Patch set (ARMED DEFERREDLY — never at load: MaybeInstallDivideDeferred
// installs the whole group on the peek tick a UI payload CONFIRMS; f2 OR
// exp OR hero — none demands it => never armed, zero behavior; feature 1
// untouched; divide_1..5 / divide_6/7 paths untouched. Rationale: the P2/P3
// hide path probes divide_8..bound through the 1-arg form-child lookup,
// treated as abort-on-miss (DS-empirical; CW has the ui_frame_child_lookup flag=1
// abort path), so arming before the payload exists would probe absent
// divides at the first popup open. P1's show loop misses are branch-verified
// NULL-safe (FEATURE 4 census below), but the group arms atomically — P1
// defers with it. See the DEFERRED DIVIDE-PARITY ARMING block before
// FEATURE 2):
//   P1 imm  image address 0x566792: `cmp esi,7` -> `cmp esi,<showBound>` (show loop
//     1..7 => 1..showBound; the armed value is 5+eff per the
//     DEFERRED DIVIDE-PARITY ARMING block, never a blind 10 — a bound
//     above the payload's max divide aborts on the first probe;
//     file bytes `46 83 FE 07 0F 8E <disp->0x566630>` verified).
//   P2 E9   image address 0x533045 (reserve_form_ctor, post-divide_7-hide): hide
//     divide_8..g_divHideMax (bound-aware) on the reserve form at OPEN.
//     Overwrites `mov edx,[edi]; mov
//     eax,[edx+40h]` (5B: `8B 17 8B 42 40`), replayed by the stub.
//     NOTE (2026-09-07): this image address was 0x533044 until the runtime probe
//     proved it off by one — 0x533044 is the SECOND byte (D0) of the
//     preceding `call eax` (hide divide_7 at 0x533043: FF D0), so the
//     9-byte verify read `D0 8B 17 ...` and aborted the WHOLE parity set
//     (all-or-nothing also held back P1). Instruction-walk from the
//     reserve_form_ctor entry + raw file bytes pin `mov edx,[edi]` at 0x533045
//     (file 0x132445: 8B 17 8B 42 40 8B CF FF D0 == kExpOpen exactly).
//   P3 E9   image address 0x5660B4 (countdown_hide_loop reserve-pair tail): hide
//     divide_8..g_divHideMax (bound-aware) on DESELECT/post-op. Overwrites
//     `mov ecx,[ebp+10h]; pop edi; pop esi`
//     (5B: `8B 4D 10 5F 5E`), replayed by the stub.
//   P4 imm  image address 0x566066 (imm byte of `cmp eax,-7`, opcode starts 0x566064,
//     countdown_hide_loop hero/map countdown loop): `cmp eax,-7`
//     -> `cmp eax,-10` (hide loop divide_1..7 => divide_1..10 on the
//     [ebp+20h] form; file bytes `FF 44 24 0C 48 83 F8 F9 89 ... 0F 8D
//     D4 FE FF FF` with the jge-target pinned to loop head 0x565F45).
//     THIS is the hero-form divide driver the 2026-09-07 census missed
//     (driver found 2026-09-07, hero screenshot裁决; routine + bound:
//     countdown_hide_loop countdown `} while (-8 < iStack_14)`, decompiler kb.exe.c
//     countdown_hide_loop; engine disassembly lines 627229-349; decompiler C L53-60):
//       OPEN/hide context: the loop hides divide_1..7 on the [ebp+20h]
//       form via the form-method lookup (ECX=[ebp+20h] __thiscall,
//       flag=0 NULL-safe) + vtable+0x40 hide. Form proof: the same
//       function hides ramka_1..5 just above with flag=1 (abort-on-miss,
//       so ramka MUST exist) — ramka_1..5 + divide_1..7 coexist ONLY on
//       hero.ui (map.ui has divide_1..5 only; reserve.ui has neither).
//       The loop counter pair is var_18=1..N (name index, ECX into the
//       int-to-string helper; '-' prepend only if negative=never) and
//       var_14=-1..-N (loop counter, bound cmp eax,-7). So the hidden
//       set IS divide_1..7, and -7->-10 yields divide_1..10 with the
//       stock 2-digit-safe converter. NULL-safe => map.ui (no 6/7/8+)
//       and vanilla reserve form iterations skip silently.
//       SHOW side needs no new patch: the select-show loop (select_show_handler,
//       P1) tries the CLICK form first (click_form_open on arg_0+0x20) and
//       only then the reserve fallback (form_lookup("reserve")) — hero
//       clicks arrive with arg_0=hero form (hub_ 0xA branch + divide_
//       0xC branch both call select_show_handler; engine disassembly lines 630252-264 and
//       630330-336), so P1's 7->10 already shows hero 8/9/10. P4 is the
//       missing half (hide). Without P4, injected hero 8/9/10 are never
//       hidden while 6/7 follow selection => the stuck-arrow symptom
//       (slots 1/3/4/5 ⇔ shown, slot 2 hidden = selected/different-unit
//       skip in the show loop, not a hide bug).
//       Click-chain summary (main_event_dispatcher event dispatch, disassembly 630277+):
//       0xC divide_ prefix -> split dialog on selected slot (select_show_handler);
//       0xA hub_ -> select slot + select_show_handler show; event 1 hub_/hero_unit_
//       -> ramka_N SHOW only (no divide touch); event 3 ramka_ -> HIDE.
//       Divide SHOW exists ONLY inside select_show_handler — portrait clicks that
//       arrive as 0xC/0xA with a unit-backed slot drive it; frame/hover
//       events take the ramka-only path. That is the code-level form of
//       the user's "portrait shows / frame doesn't" rule.
// P2/P3 share HideOneDivide via the bound-aware driver HideDividesUpTo
// (form+0x30 lookup with NULL guard — divide_8 digits have no game .rdata
// literals, so HideDividesUpTo sprintf_s's each name into a stack buffer;
// the lookup only memcmps bytes, any address works) + ESI==form proven at
// both sites (used as lookup `this` immediately before the detour point).
// Detour discipline (centralized-hook-api.md): per-site byte verify,
// back-target globals + g_divHideMax written BEFORE the E9 lands (rule 9),
// all-or-nothing verify-then-write with rollback, naked stubs entered by
// jmp only (rule-8 exempt — never called from C, exit via jmp not ret).
// ====================================================================

static DWORD g_divBackOpen = 0;   // P2 jmp-back (written before E9 lands)
static DWORD g_divBackDesel = 0;  // P3 jmp-back (written before E9 lands)

// P2/P3 hide bound (runtime-proven on darkside 2026-09-09 07:45, same
// abort-on-miss semantics exist on CW: ui_frame_child_lookup flag=1 -> game abort
// "UI: Frame object [%s] not found"; the CW P2/P3 1-arg child lookups are
// treated as abort-on-miss per the isomorphic-engine ruling). The hide
// path must never probe a divide the UI payload didn't create. Values:
//   7 (default)     — vanilla reserve UI ends at divide_7: hide nothing
//                     (loop 8..7 no-ops). Also the reason="hero" value:
//                     hero relocates hero.ui only, the reserve form stays
//                     vanilla.
//   10              — reason="f2" end state: the mod UI asserts
//                     divide_8/9/10 (the install writes showBound=5+effWant,
//                     then the g_f2AddOk upgrade path raises the live bound
//                     to 10 — safe, the f2 payload owns reserve-form
//                     divide_10; at ini slots=5 the install is already 10).
//   5+eff           — reason="exp": the blind add injects divide_6..(5+eff)
//                     (dv = slot+5, slot 1..eff; 6/7 re-added at relocated
//                     x0, 8+ are the new arrows) -> hide exactly 8..5+eff
//                     (eff=5 -> 10, eff=4 -> 9, eff=3 -> 8).
// MAY BE RAISED LATER by a later-confirmed producer (live-bound upgrade in
// MaybeInstallDivideDeferred — single aligned int write, stubs read it
// fresh every hide call, tear-free; `<` guard keeps it raise-only).
// Set by InstallDividePatches BEFORE any E9 lands (rule-9 ordering: a stub
// may execute the instant the JMP lands — same discipline as the
// g_divBack* targets below).
static int g_divHideMax = 7;

static int g_divHideOpenHits = 0;   // P2 stub executions (rare UI events)
static int g_divHideDeselHits = 0;  // P3 stub executions (rare UI events)

static void __stdcall HideOneDivide(void* form, const char* name) {
    if (!form || !name) return;
    typedef void* (__thiscall *FnFind)(void* self, const char* n);
    FnFind find = *(FnFind*)((BYTE*)*(void**)form + 0x30);
    void* obj = find(form, name);
    if (!obj) return; // absent (e.g. vanilla 2-slot UI under switch=1) -> skip
    typedef void (__thiscall *FnHide)(void* self);
    FnHide hide = *(FnHide*)((BYTE*)*(void**)obj + 0x40);
    hide(obj);
}

// P2/P3 shared hide driver: hide divide_8..g_divHideMax on the form.
// BOUND-AWARE (runtime-proven on darkside 2026-09-09 07:45, CW abort
// path confirmed via ui_frame_child_lookup flag=1): the child lookup may abort on
// a missing element, so the loop stops at g_divHideMax — it never probes
// a divide the UI payload didn't create (the old hardcoded divide_8/9/10
// probe would abort at slots=4, where divide_10 does not exist).
// __stdcall: the naked stubs push the form and call once; callee cleans
// its own 4-byte arg (rule 8: declared convention must match the call
// site — no add esp here, the body's ret 4 cleans exactly once).
static void __stdcall HideDividesUpTo(void* form) {
    for (int n = 8; n <= g_divHideMax; n++) {
        char name[16];
        sprintf_s(name, sizeof(name), "divide_%d", n);
        HideOneDivide(form, name);
    }
}

static void __stdcall OnDivHideHit(int site) {
    if (site == 0) {
        g_divHideOpenHits++;
        if (g_divHideMax >= 8)
            KBLog("reserveutil: divhide-open hid divide_8..%d (hits=%d)", g_divHideMax, g_divHideOpenHits);
        else
            KBLog("reserveutil: divhide-open nothing to hide (bound=%d, hits=%d)", g_divHideMax, g_divHideOpenHits);
    } else {
        g_divHideDeselHits++;
        if (g_divHideMax >= 8)
            KBLog("reserveutil: divhide-desel hid divide_8..%d (hits=%d)", g_divHideMax, g_divHideDeselHits);
        else
            KBLog("reserveutil: divhide-desel nothing to hide (bound=%d, hits=%d)", g_divHideMax, g_divHideDeselHits);
    }
}

// Entered via E9 jmp only; exits via jmp (no ret) — rule-8 exempt.
// At the P2 site: ESI = reserve form (used as lookup `this` immediately
// before the detour point). The C helper runs behind pushad/pushfd so ALL
// registers/flags survive; it hides exactly divide_8..g_divHideMax
// (bound-aware — no absent divide is ever probed); the replayed bytes
// then continue the original flow.
static void __declspec(naked) Stub_DivHideOpen(void) {
    __asm {
        pushad
        pushfd
        push esi
        call HideDividesUpTo
        push 0
        call OnDivHideHit
        popfd
        popad
        mov edx, [edi]          // replay overwritten 0x533045..49
        mov eax, [edx+40h]
        jmp dword ptr [g_divBackOpen]   // -> 0x53304A mov ecx,edi
    }
}

// Entered via E9 jmp only; exits via jmp (no ret) — rule-8 exempt.
// At the P3 site: ESI = reserve form (form_lookup("reserve") result), same
// stub precondition. Same bound-aware HideDividesUpTo driver as P2.
static void __declspec(naked) Stub_DivHideDesel(void) {
    __asm {
        pushad
        pushfd
        push esi
        call HideDividesUpTo
        push 1
        call OnDivHideHit
        popfd
        popad
        mov ecx, [ebp+10h]      // replay overwritten 0x5660B4..B8
        pop edi
        pop esi
        jmp dword ptr [g_divBackDesel]  // -> 0x5660B9 test ecx,ecx
    }
}

static bool WriteJmp5(BYTE* at, void* target) {
    DWORD rel = (DWORD)((BYTE*)target - (at + 5));
    BYTE buf[5];
    buf[0] = 0xE9;
    memcpy(buf + 1, &rel, 4);
    DWORD old = 0;
    if (!VirtualProtect(at, 5, PAGE_EXECUTE_READWRITE, &old)) return false;
    memcpy(at, buf, 5);
    VirtualProtect(at, 5, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, 5);
    return true;
}

// P1/P4 imm sites as data-driven ImmSiteInfo (verify hardening 2026-09-14:
// the P1/P4 checks MOVE into the shared VerifyImmSite — same windows, same
// jcc targets, now also 16-byte hex dump on mismatch; the P4 window extends
// 8B -> 14B to cover the intermediate `mov [esp+10h],eax` + the jge opcode,
// runtime image `FF 44 24 0C 48 83 F8 F9 89 44 24 10 0F 8D D4 FE FF FF`
// @0x56605F re-verified 2026-09-14, jge target = countdown head 0x565F45).
static const BYTE kExpP1Cw[6] = { 0x46, 0x83, 0xFE, 0x07, 0x0F, 0x8E }; // inc esi; cmp esi,7; jle
static const ImmSiteInfo kSiteP1Cw = {
    0x56678F, 6, kExpP1Cw, 3, 4, 0x566630,
    "divshow (select_show_handler select-show loop bound inc esi; cmp esi,7; jle)"
};
static const BYTE kExpP4Cw[14] = { 0xFF, 0x44, 0x24, 0x0C, 0x48, 0x83, 0xF8, 0xF9,
                                   0x89, 0x44, 0x24, 0x10, 0x0F, 0x8D }; // inc [esp+0Ch]; dec eax; cmp eax,-7; mov [esp+10h],eax; jge
static const ImmSiteInfo kSiteP4Cw = {
    0x56605F, 14, kExpP4Cw, 7, 12, 0x565F45,
    "divhide-hero (countdown_hide_loop countdown hide bound cmp eax,-7; jge)"
};

// All-or-nothing: verify P1+P2+P3+P4, then write; any write failure rolls
// back already-written sites to the original bytes CAPTURED at verify time
// (never a guessed value — rollback rule, trellis-check 2026-09).
// Probe-first discipline: every mismatch branch logs ACTUAL runtime bytes
// vs expectation (16-byte hex window, LogSiteMismatch — now defined before
// FEATURE 1 and shared with the f1 sites) BEFORE aborting.
static bool InstallDividePatches(BYTE* hostBase, const char* reason, int showBound) {
    // Sanity clamp: the show bound must stay in [7..10] (vanilla 7 =
    // 5 main + 2 reserve slots; max 10 = 5+5). Out-of-range means caller
    // math / ini corruption — clamp and log rather than write a wild
    // imm8 into the show loop bound.
    if (showBound < 7 || showBound > 10) {
        KBLog("reserveutil: showBound %d out of range [7..10], clamped to %d (config/caller bug)",
            showBound, showBound < 7 ? 7 : 10);
        showBound = showBound < 7 ? 7 : 10;
    }
    BYTE* pShow  = hostBase + (kSiteP1Cw.windowVA + kSiteP1Cw.immOffset - 0x400000); // cmp esi,7 imm byte (0x566792)
    BYTE* pOpen  = hostBase + (0x533045 - 0x400000); // 532FF0 post-div7
    BYTE* pDesel = hostBase + (0x5660B4 - 0x400000); // 565E40 pair tail
    BYTE* pImmP4 = hostBase + (kSiteP4Cw.windowVA + kSiteP4Cw.immOffset - 0x400000); // cmp eax,-7 imm byte (0x566066)

    // --- verify ALL before writing ANY ---
    // P1/P4 go through the shared VerifyImmSite (window + jcc-target
    // cross-check; the disp math is anchored at the jcc opcode, NOT at the
    // imm byte). P1 layout at pShow (the 07 imm byte): [pShow-3]=46 inc
    // esi, [pShow-2..pShow]=83 FE 07 cmp esi,7, [pShow+1..+2]=0F 8E jle,
    // disp32 at [pShow+3..+6], next-IP=pShow+7 (the old inline math landed
    // 2 bytes short at 0x56662E when anchored wrong — raw bytes
    // 46 83 FE 07 0F 8E 97 FE FF FF verified against kb.exe file offset
    // 0x165B92, re-MATCHed against the live image 2026-09-14).
    BYTE origP1 = 0, origP4 = 0;
    if (!VerifyImmSite(hostBase, &kSiteP1Cw, &origP1)) return false;
    static const BYTE kExpOpen[9] =
        { 0x8B, 0x17, 0x8B, 0x42, 0x40, 0x8B, 0xCF, 0xFF, 0xD0 };
    if (memcmp(pOpen, kExpOpen, 9) != 0) {
        LogSiteMismatch("divhide-open", pOpen, kExpOpen, 9);
        return false;
    }
    static const BYTE kExpDesel[8] =
        { 0x8B, 0x4D, 0x10, 0x5F, 0x5E, 0x85, 0xC9, 0x74 };
    if (memcmp(pDesel, kExpDesel, 8) != 0) {
        LogSiteMismatch("divhide-desel", pDesel, kExpDesel, 8);
        return false;
    }
    // P4 (imm site, jge-target pinned to countdown head 0x565F45) — same
    // shared VerifyImmSite path; window extended to 14B (see kSiteP4Cw).
    if (!VerifyImmSite(hostBase, &kSiteP4Cw, &origP4)) return false;

    // --- hide bound + back-targets BEFORE any E9 lands (rule 9: no
    // BSS-zero window; a P2/P3 stub may execute the instant the JMP
    // lands and reads g_divHideMax, so it must already hold the effective
    // bound — this also makes the slots=4 verification visible in the
    // log: reason="exp" showBound=9 -> "divhide bound divide_8..9") ---
    // hideMax derivation from `reason` (P2/P3 hide only what the reserve
    // form's payload actually created — abort-on-miss guard):
    //   "f2"  -> showBound (5+effWant; =10 when ini slots=5, which f2's
    //            fixed 5-slot mod UI semantics require): never over-probes;
    //            at slots<5 the g_f2AddOk upgrade path raises the live
    //            bound to 10 afterwards (safe — the f2 payload owns
    //            reserve-form divide_10).
    //   "exp" -> showBound (5+eff): the blind add injected divide_8..5+eff
    //            on the reserve form.
    //   "hero"-> 7: hero relocates hero.ui ONLY; the reserve form stays
    //            vanilla (divides end at 7) -> hide nothing. Probing the
    //            absent divide_8 would abort (darkside 2026-09-09 crash).
    g_divHideMax = (reason && strcmp(reason, "hero") == 0) ? 7 : showBound;
    g_divBackOpen = (DWORD)(DWORD_PTR)(pOpen + 5);    // 0x53304A
    g_divBackDesel = (DWORD)(DWORD_PTR)(pDesel + 5);  // 0x5660B9
    if (g_divHideMax >= 8)
        KBLog("reserveutil: divhide bound divide_8..%d (reason=%s showBound=%d)",
            g_divHideMax, reason ? reason : "?", showBound);
    else
        KBLog("reserveutil: divhide bound none (divide_8..%d no-op; reason=%s — vanilla reserve form)",
            g_divHideMax, reason ? reason : "?");

    // --- write P1 (show bound = 5 + reserve-UI slot count) ---
    if (!WriteImm1(pShow, (BYTE)showBound)) {
        KBLog("reserveutil: divshow ERROR VirtualProtect failed, abort");
        return false;
    }
    KBLog("reserveutil: divshow 0x%08X: cmp esi,7 -> cmp esi,%d (select_show_handler select-show 1..7 => 1..%d)",
        (DWORD)(DWORD_PTR)pShow, showBound, showBound);

    // --- write P2 ---
    if (!WriteJmp5(pOpen, (void*)Stub_DivHideOpen)) {
        KBLog("reserveutil: divhide-open ERROR E9 write failed, rolling back divshow");
        WriteImm1(pShow, origP1);
        return false;
    }
    KBLog("reserveutil: divhide-open 0x%08X E9 installed (532FF0 hides divide_8..%d at open, back=0x%08X)",
        (DWORD)(DWORD_PTR)pOpen, g_divHideMax, g_divBackOpen);

    // --- write P3 ---
    if (!WriteJmp5(pDesel, (void*)Stub_DivHideDesel)) {
        KBLog("reserveutil: divhide-desel ERROR E9 write failed, rolling back divshow+open");
        BYTE back5[5] = { 0x8B, 0x17, 0x8B, 0x42, 0x40 };
        DWORD rp = 0;
        if (VirtualProtect(pOpen, 5, PAGE_EXECUTE_READWRITE, &rp)) {
            memcpy(pOpen, back5, 5);
            VirtualProtect(pOpen, 5, rp, &rp);
            FlushInstructionCache(GetCurrentProcess(), pOpen, 5);
        }
        WriteImm1(pShow, origP1);
        return false;
    }
    KBLog("reserveutil: divhide-desel 0x%08X E9 installed (565E40 reserve pair hides divide_8..%d on deselect, back=0x%08X)",
        (DWORD)(DWORD_PTR)pDesel, g_divHideMax, g_divBackDesel);

    // --- write P4 (hero/map countdown hide bound -7 -> -10) ---
    // Imm8 F9(-7) -> F6(-10): same 3-byte `83 F8 ib` length, no detour.
    // Failure rolls back P3 (E9 -> original 5 bytes) + P2 + P1, so a
    // half-installed set can never ship (all-or-nothing write phase).
    if (!WriteImm1(pImmP4, 0xF6)) {
        KBLog("reserveutil: divhide-hero ERROR VirtualProtect failed, rolling back divshow+open+desel");
        BYTE backDesel[5] = { 0x8B, 0x4D, 0x10, 0x5F, 0x5E };
        DWORD rp = 0;
        if (VirtualProtect(pDesel, 5, PAGE_EXECUTE_READWRITE, &rp)) {
            memcpy(pDesel, backDesel, 5);
            VirtualProtect(pDesel, 5, rp, &rp);
            FlushInstructionCache(GetCurrentProcess(), pDesel, 5);
        }
        BYTE back5[5] = { 0x8B, 0x17, 0x8B, 0x42, 0x40 };
        if (VirtualProtect(pOpen, 5, PAGE_EXECUTE_READWRITE, &rp)) {
            memcpy(pOpen, back5, 5);
            VirtualProtect(pOpen, 5, rp, &rp);
            FlushInstructionCache(GetCurrentProcess(), pOpen, 5);
        }
        WriteImm1(pShow, origP1);
        return false;
    }
    KBLog("reserveutil: divhide-hero 0x%08X: cmp eax,-7 -> cmp eax,-10 (565E40 countdown hides divide_1..10 on hero/map form)",
        (DWORD)(DWORD_PTR)pImmP4);

    KBLog("reserveutil: divide show/hide parity 7 -> %d installed (P1+P2+P3+P4, hide bound %d) [reason=%s]",
        showBound, g_divHideMax, reason ? reason : "?");
    return true;
}

// ====================================================================
// DEFERRED DIVIDE-PARITY ARMING — state + shared give-up detector
// (CW backport 2026-09-10 of the darkside 2026-09-09 crash fix)
//
// INVARIANT: the parity group (P1 show bound + P2/P3 E9 hide detours + P4
// countdown bound) may only probe a divide_N that a UI payload actually
// created. The P2/P3 hide path probes through the 1-arg form-child lookup,
// treated as abort-on-miss (ui_frame_child_lookup with flag=1 -> "UI: Frame object
// [%s] not found" -> game abort), so arming at load — which assumed
// injection succeeds — left an abort window whenever uiframework was
// missing/broken (payload never landed, so the first popup open ran the
// P2/P3 hide stubs against absent divide_8+; P1's own misses are
// branch-verified NULL-safe but the group arms atomically). Arming is
// therefore DEFERRED until a payload
// CONFIRMS (MaybeInstallDivideDeferred, defined after FEATURE 4; called
// from all three PeekMessageW callbacks):
//   f2   confirms when g_f2AddOk (AddContent returned 1 — the payload
//        actually landed; the mod 5-slot UI asserts divides 8/9/10 exist
//        statically AND f2 re-adds them after deleting the mod statics,
//        so arming on a failed ADD would probe deleted divides).
//   exp  confirms when g_expAddOk && g_expChecked && g_expIsVanilla &&
//        g_expEff > 2 (the blind add injects divide_6..(5+eff)).
//   hero confirms when g_heroAddOk && eff>2 (the payload scales with
//        ini slots: divide_6..(5+eff); at eff<=2 it carries only
//        divide_6/7, which the vanilla bounds already cover — nothing
//        to arm).
// Priority same tick: f2 > exp > hero; first confirmer wins the one-shot
// install; a later confirmer raises ONLY the live hide bound g_divHideMax.
// Vanilla bounds 7/-7 before arming probe only divide_1..7, which always
// exist — no abort possible. f1 stays at load (fill lookups NULL-checked,
// abort-safe).
//
// Give-up detection (lightweight — CW's core loads plugins BEFORE the
// message pump, so the darkside load-order race cannot fire): (a)
// uiframework resolved but required exports missing -> that path's gaveUp
// immediately; (b) not resolved within kResolveGiveUpTicks ticks ->
// gaveUp. One ERROR line per give-up; LogDegradedIfHopeless (defined
// after FEATURE 4) emits the exactly-once fill-only degraded line when no
// producer can still confirm. The mod-UI retract branch is a verdict, not
// a failure — no degraded line there.
// ====================================================================

static void MaybeInstallDivideDeferred(DWORD tick); // defined after FEATURE 4
static void LogDegradedIfHopeless();                // defined after FEATURE 4

static BYTE* g_hostBase = NULL;           // host image base (KBSEPlugin_Load)
static bool  g_divideInstalled = false;   // InstallDividePatches succeeded (exactly once)
static bool  g_divideFailed = false;      // ...verify/write failed (permanent — never retry)
static bool  g_f2GaveUp = false;          // f2 payload can never land
static bool  g_expGaveUp = false;         // exp payload can never land
static bool  g_heroGaveUp = false;        // hero payload can never land
static bool  g_degradedLogged = false;    // fill-only degraded line emitted (exactly once)

static const int kResolveGiveUpTicks = 2000; // unresolved-resolve budget (~2s at ~900 ticks/s)

// Shared per-path give-up detector (see the block header above). Returns
// true when the path is dead (latched); on the transition sets *gaveUp,
// logs one ERROR line and consults LogDegradedIfHopeless.
static bool UiPathGaveUp(bool* gaveUp, bool resolved, bool exportsOk,
                         DWORD tick, const char* what) {
    if (*gaveUp) return true;
    if (resolved) {
        if (!exportsOk) {
            *gaveUp = true;
            KBLog("reserveutil: ERROR %s gave up — uiframework resolved but required exports missing (payload never lands)", what);
            LogDegradedIfHopeless();
            return true;
        }
        return false;
    }
    if (tick >= kResolveGiveUpTicks) {
        *gaveUp = true;
        KBLog("reserveutil: ERROR %s gave up — uiframework.dll not resolved after %d ticks (payload never lands)", what, kResolveGiveUpTicks);
        LogDegradedIfHopeless();
        return true;
    }
    return false;
}

// ====================================================================
// FEATURE 2 — replacedividetonormal (mod odd slots -> normal slots)
// ====================================================================
//
// uiframework C API used (lazy GetModuleHandleA + GetProcAddress, NULL
// tolerant, never LoadLibrary — DllMain loader-lock rule):
//   UIFrame_GetPos(name, elementId, &x1..&y2) -> 1/0  (DIAGNOSTIC ONLY:
//       reads the pre-merge VFS snapshot, so it sees original-file geometry
//       but never added content / never confirms deletions; must not gate
//       ADD/DEL decisions — see Timing note below)
//   UIFrame_DelByElement(name, elementId)     -> 1/0  (blind pre-load del)
//   UIFrame_AddContent(name, content, mode)   -> 1/0  (blind pre-load add,
//       mode=2)
//
// Timing (load-order constraint): reserveutil ('r') loads BEFORE
// uiframework ('u'), so KBSEPlugin_Load must NOT resolve+apply once.
// A PeekMessageW callback retries the resolve every tick until
// uiframework.dll appears, then applies DEL+ADD immediately (same tick):
//
//   Phase DEL (once, ASAP after resolve — before reserve.ui's first VFS
//   load): blind DelByElement for reserve_unit_name_8/9/10 ("单位" labels)
//   AND divide_8/9/10 (mod's static split arrows under odd slots 3/4/5).
//   Harmless when the element is absent (exclusion never matches); when
//   present, the exclusion is already in place for the first load -> first
//   open of the reserve form is already correct. DelByElement appends
//   (up to 32; we use 6), so this MUST run exactly once (g_f2DelDone).
//   The mod's divide_8/9/10 stay deleted AND are re-added as clean
//   equivalents in Phase ADD below (same names, vanilla divide_6/7 block
//   style, mod slot geometry): the merge pipeline removes from origCopy
//   BEFORE appending the addition, so our injected divide blocks survive
//   their own name's exclusion. Per user verdict 2026-09-06 the mod statics
//   ("假箭头") stay out; the injected ones ("真箭头") carry the clicks.
//   divide_6/7 (vanilla slots 1/2) are intentionally KEPT: the game drives
//   them (open/close animation reserve_form_ctor names only divide_6/7), and
//   divide_1..5 (main-army split on map.ui/hero.ui) are a different
//   surface — never touched.
//   Drive chain (disassembly, reserve_click_handler reserve-form handler -> event_forward_wrapper
//   pass-through -> main_event_dispatcher main handler, 2026-09-06): reserve click
//   on divide_* (event 0xC) hits the divide_ PREFIX check in reserve_click_handler
//   itself (literal_length_helper = literal-strlen + literal_compare_helper memcmp, no digit
//   read) and is forwarded to the main form (event_forward_wrapper is a thin
//   wrapper: wraps the name, adds +0xD4, calls main_event_dispatcher), whose 0xC
//   branch does the same pure PREFIX match on "divide_" (strlen 7 via a
//   literal loop + literal_compare_helper) and opens the split dialog (select_show_handler)
//   on the CURRENTLY SELECTED slot — the button number is irrelevant to
//   function (zero binary xrefs to divide_8/9/10 anywhere in kb.exe).
//   So injected divide_8/9/10 behave like divide_6/7: select slot 3
//   (hub_8 forward), click divide_8, split dialog opens.
//   Reserve clicks on reserve_unit_N forward to hub_(N+5): the click
//   branch (0xC/0xA) uses digit-'0' + lea +5; the hover branch (event 8)
//   folds it into a single sub 0x2B ('+'). Consistent for N=1..5.
//
//   Phase ADD (once, SAME TICK as DEL — blind, NOT gated on the VFS
//   cache): one combined AddContent call with all six blocks
//   (divide_8/9/10 split arrows + ruc_3/4/5 counts, mode=2). UIFrame_AddContent REPLACES the addition buffer, and the VFS
//   hook merges it on the NEXT load — so registering before the first load
//   means the first parse already contains ruc. This is the 2026-09-06
//   root-cause fix: the old design gated ADD on GetPos(reserve_unit_1),
//   which only answers AFTER reserve.ui was loaded+parsed, so ADD landed at
//   tick 42752 (~46s, after first parse) and the already-built live form
//   never re-parsed it (DEL worked precisely because it was blind+early).
//   Blind ADD is safe on vanilla 2-slot UI too: the switch itself
//   (replacedividetonormal=1) asserts the modded 5-slot UI; vanilla users
//   leave it 0. Runs exactly once (g_f2AddDone).
//
//   Why GetPos must NOT gate ADD decisions: uiframework snapshots the VFS
//   content at hook ENTRY, BEFORE merging (CheckAndReplaceUiFile L826),
//   so GetPos reads the PRE-merge original — an added ruc NEVER shows up
//   there (and a deleted name_8 keeps showing). GetPos is valid only for
//   ORIGINAL-file geometry and for the diagnostic verify probe below.
//
//   Phase VERIFY (diagnostic only): throttled periodic GetPos probe of
//   ruc_3/4/5 + reserve_unit_name_8 + reserve_unit_1, logged as
//   "f2 verify ..." (capped count, no game effect). Next-run trichotomy:
//   ruc GetPos=1 -> merge reached the snapshot (wrapper-reuse path; if the
//   game still shows no numbers, blame the fill loop, not the merge);
//   ruc=0 + name_8=1 -> snapshot is pre-merge original (inconclusive about
//   the live form; timing argument applies: ADD preceded first load);
//   ruc=0 + name_8=0 -> snapshot is post-merge yet ruc missing (merge bug).
//   unit_1=0 -> reserve.ui never loaded in this session at all.
//
// Draw order: .ui = earliest-declared drawn ON TOP (hero.ui evidence).
// Original ruc_1/2 are declared BEFORE the slot button_gt graphics they
// overlay, so the ruc_3/4/5 blocks use mode=2 (right after gui_begin =
// topmost) — mode=0 (append before gui_end = bottommost) would hide the
// numbers behind the slot pictures.
//
// ruc style + coordinates:
//   style copied from original data.kfs::ui/reserve.ui ruc_1/2
//   (simple_text, frigid 1, text "" "res_rucN").
//   ROOT CAUSE of the missing numbers (2026-09-06, user-verified): the
//   count text is NOT written by the fill loop; it resolves through LNG KEY
//   MACROS. sessions/red_sands/localization/eng/other/eng_windows_small.lng
//   (UTF-16LE+BOM) holds res_ruc1=^int_resrv_t0^[res1] and
//   res_ruc2=^int_resrv_t0^[res2] — the [resN] bracket selects reserve slot
//   N's live count (same pattern as main-army mc1..5=^int_maparmy_t^[slot]
//   in eng_windows.lng). res_ruc3/4/5 are maintained MANUALLY by the user in
//   the session lng files (user-verified: hand-added
//   res_ruc3=^int_resrv_t0^[res3] renders the number; [res3+] accepted by
//   the engine). This plugin does NOT touch .lng (uiframework handles .ui
//   only) — no in-plugin lng phase.
//   NO SECOND write-2 LIST (Task 2 verdict, disassembly reserve_form_fill lines 540410+):
//   ruc_ lookups live INSIDE the same ebp loop (second_fill_loop_head head) — there is
//   no separate ruc bound to patch. Feature 1's 2->5 extension already
//   routes slots 3..5 into the fill path (second_fill_loop_end: ruc SHOW via
//   vtable+0x3C, data fetch slot_data_fetch with slot index ebp+5 — the same +5
//   as the hub_(N+5) click forward, then fill-or-empty branch). So if the
//   next run still shows no numbers with ruc merged (verify ruc GetPos=1 on
//   the wrapper-reuse path), the remaining suspect is [resN] acceptance —
//   read off the verify line, never hard-fixed blindly.
//   VERIFY READING GUIDE: unit_1 GetPos=0 means reserve.ui never loaded
//   line says NOTHING about the merge, do not treat it as
//   failure evidence. A meaningful sample needs the popup opened and left
//   for >=1 min (verify ticks every 8192 PeekMessage ticks, ~9s).
//   geometry rule measured from the modded UI
//   (sessions/red_sands/mods/Magic Books2.4/ui/reserve.ui):
//   ruc_N.x = reserve_unit_N.x0 + 6 .. + 48, y = 38 .. 52
//   (original: unit_1 180..233 -> ruc 186..228; modded slots:
//   unit_3 126..179 -> ruc 132..174; unit_4 72..125 -> ruc 78..120;
//   unit_5 18..71 -> ruc 24..66 — the three blocks below match exactly).
// ====================================================================

static const char* kReserveUi = "reserve.ui"; // VFS leaf (KFS entry ui/reserve.ui)

typedef int (*FnUifGetPos)(const char*, const char*, int*, int*, int*, int*);
typedef int (*FnUifDelByElement)(const char*, const char*);
typedef int (*FnUifAddContent)(const char*, const char*, int);
typedef int (*FnUifRestoreFile)(const char*);

static FnUifGetPos       g_fnGetPos = NULL;
static FnUifDelByElement g_fnDelByElement = NULL;
static FnUifAddContent   g_fnAddContent = NULL;
static FnUifRestoreFile  g_fnRestoreFile = NULL;
static bool g_f2Resolved = false;  // uiframework exports resolved (or definitively missed)
static bool g_f2DelDone = false;   // Phase DEL applied (exactly once)
static bool g_f2AddDone = false;   // Phase ADD attempted (exactly once)
static bool g_f2AddOk = false;     // Phase ADD returned 1 (parity confirm input)
static DWORD g_f2Tick = 0;         // PeekMessage tick counter (verify throttle)

static const char* kF2DelNames[6] = {
    "reserve_unit_name_8", "reserve_unit_name_9", "reserve_unit_name_10",
    "divide_8", "divide_9", "divide_10"
};
static const char kRucBlocks[3][256] = {
    "gui_object_begin simple_text\n"
    "gui_object_position 132 38 174 52\n"
    "gui_object_name \"ruc_3\"\n"
    "gui_object_frigid 1\n"
    "gui_object_text \"\" \"res_ruc3\" 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_end\n",
    "gui_object_begin simple_text\n"
    "gui_object_position 78 38 120 52\n"
    "gui_object_name \"ruc_4\"\n"
    "gui_object_frigid 1\n"
    "gui_object_text \"\" \"res_ruc4\" 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_end\n",
    "gui_object_begin simple_text\n"
    "gui_object_position 24 38 66 52\n"
    "gui_object_name \"ruc_5\"\n"
    "gui_object_frigid 1\n"
    "gui_object_text \"\" \"res_ruc5\" 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_end\n",
};
// Task A (2026-09-06): functional split arrows for slots 3/4/5.
// Style copied byte-for-byte from vanilla data.kfs::ui/reserve.ui divide_6
// (button, frigid 0, sep_hint, button_divide2_*.png); geometry copied from
// the modded UI's own divide_8/9/10 positions (each sits below its slot:
// divide_8 x131-185 below unit_3 x126-179, divide_9 x78-132 below unit_4
// x72-125, divide_10 x25-79 below unit_5 x18-71).
// Declared BEFORE the ruc blocks in the combined payload to mirror vanilla
// file order (divide_6/7 precede ruc_1/2), keeping the identical paint
// overlap relationship in the shared y41-52 strip.
static const char kDivBlocks[3][768] = {
    "gui_object_begin button\n"
    "gui_object_position 131 41 185 61\n"
    "gui_object_name \"divide_8\"\n"
    "gui_object_frigid 0\n"
    "gui_object_hint \"eng_windows_small.lng\" \"sep_hint\"\n"
    "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_end\n",
    "gui_object_begin button\n"
    "gui_object_position 78 41 132 61\n"
    "gui_object_name \"divide_9\"\n"
    "gui_object_frigid 0\n"
    "gui_object_hint \"eng_windows_small.lng\" \"sep_hint\"\n"
    "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_end\n",
    "gui_object_begin button\n"
    "gui_object_position 25 41 79 61\n"
    "gui_object_name \"divide_10\"\n"
    "gui_object_frigid 0\n"
    "gui_object_hint \"eng_windows_small.lng\" \"sep_hint\"\n"
    "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
    "gui_object_end\n",
};
// NOTE: blind pre-load ADD (same tick as DEL) targets the modded 5-slot UI
// asserted by replacedividetonormal=1; no per-slot presence arrays — GetPos
// cannot gate additions (pre-merge snapshot, see header comment).

static void ResolveUiframework(DWORD tick) {
    if (g_f2Resolved) return;
    HMODULE hUf = GetModuleHandleA("uiframework.dll");
    if (!hUf) return; // not loaded yet (load order r<u) — retry next tick
    g_fnGetPos = (FnUifGetPos)GetProcAddress(hUf, "UIFrame_GetPos");
    g_fnDelByElement = (FnUifDelByElement)GetProcAddress(hUf, "UIFrame_DelByElement");
    g_fnAddContent = (FnUifAddContent)GetProcAddress(hUf, "UIFrame_AddContent");
    g_fnRestoreFile = (FnUifRestoreFile)GetProcAddress(hUf, "UIFrame_RestoreFile");
    g_f2Resolved = true;
    KBLog("reserveutil: f2 uiframework.dll resolved (GetPos=%d DelByElement=%d AddContent=%d RestoreFile=%d) at tick %lu",
        g_fnGetPos ? 1 : 0, g_fnDelByElement ? 1 : 0, g_fnAddContent ? 1 : 0,
        g_fnRestoreFile ? 1 : 0, (unsigned long)tick);
    if (!g_fnGetPos || !g_fnDelByElement || !g_fnAddContent)
        KBLog("reserveutil: f2 WARNING uiframework exports missing, feature2 skipped (no crash)");
}

static void F2ApplyDelPhase() {
    if (g_f2DelDone || !g_fnDelByElement) return;
    g_f2DelDone = true; // once-only: DelByElement appends, repeat would duplicate
    for (int i = 0; i < 6; i++) {
        int r = 0;
        __try { r = g_fnDelByElement(kReserveUi, kF2DelNames[i]); }
        __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
        KBLog("reserveutil: f2 del %s -> DelByElement=%d", kF2DelNames[i], r);
    }
}

static void F2ApplyAddPhase() {
    // Blind ADD: runs on the SAME tick as DEL (the PeekMessage callback calls
    // both in sequence), i.e. BEFORE reserve.ui's first VFS load. No GetPos gating — GetPos reads the pre-merge snapshot
    // and can never confirm an addition (see header comment). ONE combined
    // AddContent call (replace semantics): divide_8/9/10 split arrows FIRST
    // (vanilla file order: divide precedes ruc), then ruc_3/4/5 counts.
    // Once-only via g_f2AddDone even though re-calling would be harmless.
    if (g_f2AddDone || !g_fnAddContent) return;
    g_f2AddDone = true;
    char combined[3072] = { 0 };
    int used = 0;
    for (int i = 0; i < 3; i++) {
        int n = (int)strlen(kDivBlocks[i]);
        if (used + n < (int)sizeof(combined) - 1) {
            memcpy(combined + used, kDivBlocks[i], (size_t)n);
            used += n;
            combined[used] = '\0';
        }
    }
    for (int i = 0; i < 3; i++) {
        int n = (int)strlen(kRucBlocks[i]);
        if (used + n < (int)sizeof(combined) - 1) {
            memcpy(combined + used, kRucBlocks[i], (size_t)n);
            used += n;
            combined[used] = '\0';
        }
    }
    if (!used) {
        KBLog("reserveutil: f2 add: nothing to add (internal error, blocks empty)");
        return;
    }
    int r = 0;
    __try { r = g_fnAddContent(kReserveUi, combined, 2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
    g_f2AddOk = (r == 1); // parity confirm input: only a landed payload may arm P2/P3
    KBLog("reserveutil: f2 add divide_8/9/10+ruc_3/4/5 (%d bytes, mode=2, blind pre-load) -> AddContent=%d at tick %lu",
        used, r, (unsigned long)g_f2Tick);
    if (!g_f2AddOk)
        KBLog("reserveutil: f2 WARNING AddContent=%d (payload may not have landed; divide parity will NOT arm unless hero/exp confirms)", r);
}

// Diagnostic only: periodic GetPos snapshot probe. The merged ruc may or may
// not be visible here depending on whether the VFS reuses wrapper objects
// (snapshot is taken pre-merge at hook entry), so this NEVER drives decisions
// — it only gives the next run its trichotomy (see header comment).
// Deleted elements (name_8, divide_8) are expected to KEEP showing GetPos=1
// (pre-merge original) — same as name_8 today; only the timing argument
// (DEL before first load) proves the live form lost them.
// Throttle: every 8192nd PeekMessage tick (~9s at ~900 ticks/s), max 10 lines
// (~90s coverage, then silent). Runs only after ADD was applied.
static int g_f2VerifyCount = 0;
static void F2VerifyPhase() {
    if (!g_f2AddDone || !g_fnGetPos) return;
    if (g_f2VerifyCount >= 10) return;
    if ((g_f2Tick & 8191) != 0) return;
    int x1 = 0, y1 = 0, x2 = 0, y2 = 0;
    int unit1 = 0, name8 = 0, ruc3 = 0, ruc4 = 0, ruc5 = 0, div8 = 0;
    __try { unit1 = g_fnGetPos(kReserveUi, "reserve_unit_1", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { unit1 = 0; }
    __try { name8 = g_fnGetPos(kReserveUi, "reserve_unit_name_8", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { name8 = 0; }
    __try { ruc3 = g_fnGetPos(kReserveUi, "ruc_3", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { ruc3 = 0; }
    __try { ruc4 = g_fnGetPos(kReserveUi, "ruc_4", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { ruc4 = 0; }
    __try { ruc5 = g_fnGetPos(kReserveUi, "ruc_5", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { ruc5 = 0; }
    __try { div8 = g_fnGetPos(kReserveUi, "divide_8", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { div8 = 0; }
    g_f2VerifyCount++;
    KBLog("reserveutil: f2 verify #%d at tick %lu: unit_1:GetPos=%d name_8:GetPos=%d ruc_3:GetPos=%d ruc_4:GetPos=%d ruc_5:GetPos=%d divide_8:GetPos=%d",
        g_f2VerifyCount, (unsigned long)g_f2Tick, unit1, name8, ruc3, ruc4, ruc5, div8);
}

static void OnPeekMessageW_F2(LPMSG lpMsg, BOOL result) {
    (void)lpMsg; (void)result;
    if (!g_replaceDivToNormal) return;
    g_f2Tick++;
    ResolveUiframework(g_f2Tick);
    // Give-up detection (see the DEFERRED ARMING block): payload-dead ->
    // f2 can never confirm parity; LogDegradedIfHopeless may fire here.
    if (UiPathGaveUp(&g_f2GaveUp, g_f2Resolved,
                     g_fnGetPos && g_fnDelByElement && g_fnAddContent,
                     g_f2Tick, "f2"))
        return;
    if (!g_f2Resolved) return;
    if (!g_fnGetPos || !g_fnDelByElement || !g_fnAddContent) return; // warned once
    F2ApplyDelPhase();
    F2ApplyAddPhase();   // same tick as DEL: before reserve.ui's first VFS load
    F2VerifyPhase();     // diagnostic only, throttled + capped
    MaybeInstallDivideDeferred(g_f2Tick); // arm parity once the payload confirms
}

// ====================================================================
// FEATURE 3 — expandedslots (vanilla reserve.ui -> ini slots count)
// ====================================================================
//
// Vanilla verdict: vanilla reserve.ui carries ONLY divide_6/7; the modded
// UI adds divide_8/9/10. So divide_8/9/10 present (any one) = mod UI =>
// RETRACT the blind pre-load add (UIFrame_RestoreFile); all absent (+
// reserve_unit_1 present as the "snapshot valid / first VFS load happened"
// gate) = vanilla => CONFIRM, keep the blind add.
//
// GetPos timing (uiframework-plugin.md: GetPos reads the PRE-merge VFS
// snapshot): before the first reserve.ui load the snapshot is empty, so
// every GetPos returns 0. GetPos therefore CANNOT gate the ADD — it can
// only render the vanilla verdict AFTER the first VFS load, by which time
// a gated ADD would land post-parse into mergedData the live form never
// re-reads (2026-09-07 root cause: vanilla verdict + AddContent=1 at tick
// 31744, ~27s after load, popup stayed 2 slots; entry created at ADD time
// so no earlier load could have captured origCopy/lastFileObj either).
// Load order is handled exactly like f2 (lazy GetModuleHandleA + retry on
// PeekMessageW tick, never LoadLibrary).
//
// Two-phase design replaced by THREE phases (mirrors f2's proven blind
// pre-load timing; 2026-09-10 backport of the darkside full-row
// relocation + reservefromlefttoright order switch):
//   Phase DEL (blind, at resolve tick, BEFORE any reserve.ui VFS load):
//   blind DelByElement x8 — the 2 vanilla popup slots + their poloska/ruc
//   + divide_6/7 (kExpDelNames, the same 8 names the hero feature dels).
//   FULL-ROW RELOCATION: BOTH order modes move the vanilla pair (12345
//   needs data1 leftmost = moving vanilla unit_1; 54321 needs data2 left
//   of data1 = moving both), so slots 1..2 are re-added by Phase ADD at
//   their switch-dependent x0. DelByElement on an absent element is a
//   strict no-op; the merge pipeline removes from origCopy BEFORE
//   appending the addition, so the re-added divide_6/7 survive their own
//   name's exclusion (same shape as the f2 divide re-add precedent).
//   Once-only via g_expDelDone (DelByElement appends up to 32; we use 8).
//   eff<=2 => DEL skips (vanilla positions kept verbatim; at eff=2 the
//   =0 nominal pair-swap is an accepted corner case).
//   Phase ADD (blind, SAME tick as DEL): one combined AddContent(mode=2)
//   with slots 1..eff blocks (4 per slot). The entry then exists for the
//   first load, so the first parse already contains the relocated row —
//   no reopen needed. eff<=2 => no-op, no entry created.
//   A wrong-session (mod UI) blind add is NOT free, hence Phase VERDICT.
//   Phase VERDICT (retroactive, GetPos-gated after first VFS load): if
//   divide_8/9/10 present = mod UI => UIFrame_RestoreFile (existing
//   uiframework export, active=false; the hook's inactive branch restores
//   the original on the NEXT VFS exec, incl. the lastGivenData hit for a
//   reused wrapper) retracts the blind add for all future loads. If
//   absent = vanilla => CONFIRM, keep. No uiframework rebuild needed.
//   Caveat (misconfig path only: mod UI + replacedividetonormal=0): the
//   first popup open builds from the merged blind-add (dupe slots), the
//   retract heals the SECOND open. Vanilla sessions (the switch's intent)
//   never hit this: verdict CONFIRMs before any visible effect matters.
//   Pre-load discrimination without the VFS (e.g. probing the session
//   mods dir on disk) is rejected per the no-filesystem-scan rule, so
//   blind-add + retroactive retract is the correct shape.
//
// Geometry (hardcoded coords + per-source derivation; pitch = 54 from the
// vanilla slot row, NOT copied from the mod's buggy divide rects):
//   vanilla data.kfs entry "reserve.ui" (4034 B):
//     reserve_unit_1 @180 2 233 55, _2 @234 2 287 55  -> pitch 54
//     poloska_1 @182 37 229 52, _2 @236 37 283 52    -> pitch 54
//     ruc_1 @186 38 228 52, _2 @240 38 282 52        -> pitch 54
//     divide_6 @184 41 228 61 (w44), divide_7 @237 41 281 61 (w44),
//       y 41-61, left-edge offset +4/+3 from slot x0 (center -0.5/-1.5).
//   mod Magic Books2.4 ui/reserve.ui (sessions/red_sands/mods/...):
//     unit_3/4/5 @126/72/18 (= 180-54k, confirms pitch 54),
//     poloska_3/4/5 @128/74/20, divide_8/9/10 @131/78/25 w54 (BUG:
//     54 wide vs vanilla 44, pitch 53 from the divide pair instead of the
//     slot-row 54, arrows oversized + overlapping neighbours).
//   corrected divide_N (N=3..5): x0 = 184-54*(N-2), x1 = x0+44 (w44 like
//     vanilla), y 41-61 -> d8: 130-174, d9: 76-120, d10: 22-66.
//     Center offset -0.5 from slot center, exactly like vanilla divide_6.
//   relocated unit_N x0 follows the reservefromlefttoright switch
//   (eff = min(slots,5); =1 -> 234-54*(eff-N), right-aligned at the
//   vanilla unit_2 position, data1 leftmost; =0 -> 234-54*(N-1), data1
//   rightmost AT the vanilla unit_2 spot — element N always holds data N,
//   the fill fetch (ascending i+5) and click routing (element N ->
//   hub_(N+5)) are index-driven, so ONLY x changes). Per-slot relatives
//   from unit x0 are fixed: divide x0+4..x0+48 (w44 like vanilla),
//   poloska x0+2..x0+49, ruc x0+6..x0+48, unit w53. dv = N+5 (divide
//   names UNCHANGED -> P1..P4 bounds + the mod-vs-vanilla verdict stay
//   valid; hint lng parity keyed on dv, not position). y bands unchanged:
//     unit_N:    y 2-55   (vanilla slot block, NO hint: vanilla
//       reserve_unit_1/2 carry no gui_object_hint, so the mod's
//       armyunithint6..10 lines are NOT mirrored)
//     poloska_N: y 37-52  (greypixel)
//     ruc_N:     y 38-52  (simple_text res_rucN)
//     divide_N+5: y 41-61 (button, vanilla divide_6 style, corrected w44)
//   added blocks per eff slots value: 1..eff (4 blocks per slot; eff=3 ->
//   12 blocks, 4 -> 16, 5 -> 20 — full-row relocation). Payload order per
//   slot: divide, ruc, poloska, unit (vanilla relative order: divide
//   precedes ruc precedes poloska precedes unit -> identical paint overlap
//   in the shared y41-52 strip). mode=2 (top of canvas, same as f2).
//   Cosmetic caveat (NOT patched): vanilla text_2 "res_reserve" label
//   @99-176 y25-42 sits under injected slot-3 blocks (mod deleted text_2;
//   we keep it — out of scope).
//
// BLOCKSLOT ([reserve] blockslot, CW port 2026-09-14 of the darkside
//   2026-09-10 feature; rules + guardrails DS reserveutil.cpp :74-110):
//   blocked slots in 1..eff drop out of the payload — NO unit/poloska/ruc
//   (the fill's null-checked element lookups skip them, data slot stays
//   unpainted and unclickable); their divide_(N+5) is STILL injected
//   OFF-CANVAS (5000 5000 5044 5020) because the P1 show loop probes
//   divide_6..(5+eff) CONTIGUOUSLY with abort-on-miss (a missing divide
//   crashes the game — guardrail 1, 2026-09-08/09-09 double evidence;
//   off-canvas keeps it existent + invisible + unclickable, and the popup
//   TOLERATES off-canvas elements — the hero form does NOT, see FEATURE 4).
//   Visible slots compact-fill the row: x0 keyed on the slot's visible
//   RANK p among k = visible count (234-54*(k-p) at =1 / 234-54*(p-1) at
//   =0; no blocking => p==slot, k==eff => the formulas above verbatim —
//   regression zero). P2/P3 (8..g_divHideMax) + P4 (1..10) hide coverage
//   unchanged (the off-canvas divide is still a real element, so every
//   probe target exists). eff<=2 + blocking in 1..2: DEL-ONLY path in
//   ExpApplyDelPhase (blocked slots' unit/poloska/ruc deleted; divide_6/7
//   stay vanilla — the ctor hides them itself, P2 keeps its original-byte
//   path; NO payload, NO compact relocation — accepted limitation,
//   hero-row shielding needs herouimoreslots). All-blocked (k=0): payload
//   = off-canvas divides only, NOTE logged.
//
// lng: added ruc_N use res_ruc3+ macros; vanilla sessions LACK them (user
// hand-maintains session .lng, prior ruling). Plugin writes NO .lng —
// numbers stay blank until the user adds the keys. Logged as NOTE.
// No hero.ui touch, no divide_1..5 touch, no AddContentBin, no
// KBSEInterface change.
// ====================================================================

static bool  g_expChecked = false;  // vanilla verdict reached (exactly-once)
static bool  g_expIsVanilla = false;// verdict value
static bool  g_expAdded = false;    // Phase ADD attempted (exactly once, blind pre-load)
static bool  g_expAddOk = false;    // Phase ADD returned 1 (parity confirm input)
static bool  g_expDelDone = false;  // Phase DEL done (exactly once, blind pre-load)
static bool  g_expRetracted = false;// retract issued (mod verdict, exactly once)
static DWORD g_expTick = 0;         // PeekMessage tick counter
static int   g_expWaitLogs = 0;     // "waiting for first load" log cap
static int   g_expEff = 0;          // effective slots for the ADD payload
static int   g_expVerifyCount = 0;  // verify line cap

// Blind DEL set (reserve.ui full-row relocation): the 2 vanilla popup
// slots + their poloska/ruc + divide_6/7 split arrows — the same 8 names
// the hero feature dels. Both ordering modes relocate the FULL row (12345
// needs data1 leftmost = moving vanilla unit_1; 54321 needs data2 left of
// data1 = moving both), so the del is unconditional. DelByElement on an
// absent element is a strict no-op. The merge pipeline removes from
// origCopy BEFORE appending the addition, so the re-added divide_6/7
// survive their own name's exclusion (same shape as the f2 divide
// re-add precedent).
static const char* kExpDelNames[8] = {
    "reserve_unit_1", "reserve_unit_2",
    "reserve_unit_poloska_1", "reserve_unit_poloska_2",
    "ruc_1", "ruc_2",
    "divide_6", "divide_7"
};

static int ExpAppendSlotBlocks(char* dst, int dstSize, int used, int slot, int eff,
                               int rank, bool blocked);

// Phase DEL (blind, at resolve tick, BEFORE reserve.ui's first VFS load):
// once-only DelByElement x8 (CW one-shot shape — core loads plugins before
// the pump, so no retry machinery is needed; a 0 return on an absent
// element is the strict no-op case, not a failure). Gate: the callback is
// registered only when expandedslots && !replaceDivToNormal.
//   eff>2: full 8-name set (full-row relocation) — blocking or not, the
//     blocked slots simply never get re-added by Phase ADD.
//   eff<=2 + blockslot hits 1..2 = DEL-ONLY path (port of the darkside
//   ExpApplyDelPhase rule, DS :2015-2018 + header :106-109): delete the
//   blocked slots' unit/poloska/ruc so the fill's null-checked lookups
//   skip them; divide_6/7 STAY VANILLA (the ctor hides them itself, P2
//   keeps its original-byte path). No payload, no compact relocation
//   (accepted limitation — hero-row shielding needs herouimoreslots).
//   eff<=2, no blocking: historical no-op (vanilla positions kept).
static void ExpApplyDelPhase() {
    if (g_expDelDone || !g_fnDelByElement) return;
    int eff = g_slots > 5 ? 5 : g_slots;
    if (eff <= 2) {
        bool block12 = (eff >= 1 && g_blockSlots[1]) || (eff >= 2 && g_blockSlots[2]);
        if (!block12) {
            g_expDelDone = true; // nothing to relocate — consume the flag once
            return;
        }
        g_expDelDone = true; // CW one-shot shape (no darkside retry)
        KBLog("reserveutil: exp del-only path (slots<=2 + blockslot hits 1..2): deleting blocked slots' unit/poloska/ruc, divide_6/7 stay vanilla, no relocation");
        // kExpDelNames: [0]=unit_1 [1]=unit_2 [2]=poloska_1 [3]=poloska_2
        // [4]=ruc_1 [5]=ruc_2 ([6]/[7]=divide_6/7 stay untouched here).
        bool active[8] = { false, false, false, false, false, false, false, false };
        if (g_blockSlots[1]) { active[0] = active[2] = active[4] = true; }
        if (g_blockSlots[2]) { active[1] = active[3] = active[5] = true; }
        for (int i = 0; i < 8; i++) {
            if (!active[i]) continue;
            int r = 0;
            __try { r = g_fnDelByElement(kReserveUi, kExpDelNames[i]); }
            __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
            KBLog("reserveutil: exp del %s -> DelByElement=%d", kExpDelNames[i], r);
        }
        return;
    }
    g_expDelDone = true; // once-only: DelByElement appends, repeat would duplicate
    for (int i = 0; i < 8; i++) {
        int r = 0;
        __try { r = g_fnDelByElement(kReserveUi, kExpDelNames[i]); }
        __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
        KBLog("reserveutil: exp del %s -> DelByElement=%d", kExpDelNames[i], r);
    }
}

// Phase ADD (blind pre-load): runs on the SAME resolve tick as DEL, i.e.
// BEFORE reserve.ui's first VFS load. No GetPos gating —
// GetPos reads the pre-merge snapshot and only answers after the first
// load, which is exactly too late (tick-31744 precedent). eff<=2 =>
// no-op WITHOUT creating the entry (zero uiframework touch beyond the
// resolve) — with blockslot hitting 1..2 the DEL-only path in
// ExpApplyDelPhase already did the work (accepted limitation: no compact
// relocation at eff<=2, divide_6/7 stay vanilla; hero-row shielding needs
// herouimoreslots). Once-only via g_expAdded even though re-calling
// AddContent would merely replace.
// BLOCKSLOT (CW port of DS :2093-2097): visible slots 1..eff emit 4
// blocks at their visible-rank x0 (compact — no holes); blocked slots
// emit ONLY the divide block with an off-canvas rect (5000,5000 44x20)
// so the P1 contiguous divide probe never misses (guardrail 1,
// abort-on-miss). All-blocked (k=0) is allowed + NOTE'd: the payload is
// just the off-canvas divides.
static void ExpApplyAddPhaseBlind() {
    if (g_expAdded || !g_fnAddContent) return;
    g_expAdded = true;
    int eff = g_slots > 5 ? 5 : g_slots; // slots>=6 unsupported -> clamp to 5
    if (g_slots > 5)
        KBLog("reserveutil: exp slots=%d >5 clamps to 5 (feature-1 imm patch keeps %d)",
            g_slots, g_slots);
    g_expEff = eff;
    int k = VisibleSlotCount(eff);
    if (eff <= 2) {
        KBLog("reserveutil: exp slots=%d <=2, nothing to add (no-op, vanilla positions kept at 2 slots%s)",
            g_slots, (k < eff) ? "; blockslot handled by the exp del-only path" : "");
        return;
    }
    const char* order = g_reserveFromLeftToRight ? "12345" : "54321";
    char combined[12288] = { 0 }; // 5 slots x 4 blocks (same budget as hero)
    int used = 0;
    for (int slot = 1; slot <= eff; slot++) {
        int rank = SlotVisibleRank(slot, eff);
        used = ExpAppendSlotBlocks(combined, (int)sizeof(combined), used, slot, eff,
                                   rank, rank == 0);
    }
    if (!used) {
        KBLog("reserveutil: exp add: nothing built (internal error)");
        return;
    }
    char sum[96];
    BlockSlotSummary(sum, (int)sizeof(sum), eff);
    int r = 0;
    __try { r = g_fnAddContent(kReserveUi, combined, 2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
    g_expAddOk = (r == 1); // parity confirm input: only a landed payload may arm P2/P3
    KBLog("reserveutil: exp add slots 1..%d (%d bytes, mode=2, blind pre-load, order=%s, %s%s) -> AddContent=%d at tick %lu",
        eff, used, order, sum,
        k == 0 ? ", ALL slots blocked (NOTE: popup shows no reserve slots)" : "",
        r, (unsigned long)g_expTick);
    if (!g_expAddOk)
        KBLog("reserveutil: exp WARNING AddContent=%d (payload may not have landed; divide parity will NOT arm unless hero/f2 confirms)", r);
    KBLog("reserveutil: exp NOTE added ruc_3+ need res_ruc3+ lng keys (vanilla sessions lack them; user hand-maintains .lng, plugin writes none)");
}

// Phase VERDICT (retroactive): GetPos-gated, decides only after the first
// VFS load populated the snapshot. Vanilla => CONFIRM (keep the blind
// add). Mod (any of divide_8/9/10 present) => RETRACT via
// UIFrame_RestoreFile (active=false; hook restores original on next VFS
// exec). Skipped entirely when the blind ADD was a no-op (eff<3).
static void ExpCheckVanillaPhase() {
    if (g_expChecked || !g_expAdded || g_expEff < 3 || !g_fnGetPos) return;
    if ((g_expTick & 511) != 0) return; // throttle: every 512th tick
    int x1 = 0, y1 = 0, x2 = 0, y2 = 0;
    int unit1 = 0, div6 = 0, div7 = 0, d8 = 0, d9 = 0, d10 = 0;
    __try { unit1 = g_fnGetPos(kReserveUi, "reserve_unit_1", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { unit1 = 0; }
    if (!unit1) {
        // Snapshot empty / reserve.ui never loaded yet — keep waiting.
        if (g_expWaitLogs < 3) {
            g_expWaitLogs++;
            KBLog("reserveutil: exp waiting for first reserve.ui load (tick %lu)",
                (unsigned long)g_expTick);
        }
        return;
    }
    __try { div6 = g_fnGetPos(kReserveUi, "divide_6", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { div6 = 0; }
    __try { div7 = g_fnGetPos(kReserveUi, "divide_7", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { div7 = 0; }
    __try { d8 = g_fnGetPos(kReserveUi, "divide_8", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d8 = 0; }
    __try { d9 = g_fnGetPos(kReserveUi, "divide_9", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d9 = 0; }
    __try { d10 = g_fnGetPos(kReserveUi, "divide_10", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d10 = 0; }
    g_expChecked = true; // verdict is final — decide exactly once
    if (d8 || d9 || d10) {
        g_expIsVanilla = false;
        int rr = 0;
        if (g_fnRestoreFile) {
            __try { rr = g_fnRestoreFile(kReserveUi); }
            __except (EXCEPTION_EXECUTE_HANDLER) { rr = -1; }
            g_expRetracted = (rr == 1);
        }
        KBLog("reserveutil: exp NOT vanilla (divide_8=%d divide_9=%d divide_10=%d present = mod UI), blind add RETRACTED via RestoreFile=%d at tick %lu (next reserve.ui load serves original)",
            d8, d9, d10, rr, (unsigned long)g_expTick);
    } else {
        g_expIsVanilla = true;
        KBLog("reserveutil: exp vanilla CONFIRMED (divide_6=%d divide_7=%d, divide_8/9/10 absent), blind pre-load add kept at tick %lu",
            div6, div7, (unsigned long)g_expTick);
    }
}

// Append the 4 blocks (divide, ruc, poloska, unit) for relocated slot
// N=1..eff. Returns updated `used`. Styles copied byte-for-byte from
// vanilla data.kfs::reserve.ui (divide_6 / ruc_2 / poloska_2 / slot_2
// blocks); only positions + names (+res_rucN key) are substituted.
// BLOCKSLOT COMPACT geometry (CW port of DS :2209-2298): `rank` = the
// slot's 1-based position among the k visible slots (ascending data
// order); k = visible count is derived here from eff + g_blockSlots. x0
// follows the reservefromlefttoright switch: =1 -> 234-54*(k-rank)
// (data1 leftmost); =0 -> 234-54*(rank-1) (data1 rightmost). No blocking
// => rank==slot, k==eff — the shipped formulas verbatim (blockslot=0
// regression zero). Relative offsets from unit x0 are fixed: poloska +2,
// ruc +6, divide +4; widths: unit 53, poloska 47, ruc 42, divide 44; y
// bands unchanged. dv = slot+5 (divide names unchanged -> P1..P4 bounds +
// the mod-vs-vanilla verdict stay valid).
// `blocked` slot: NO unit/poloska/ruc blocks; the divide block is STILL
// emitted (guardrail 1 — P1 probes divide_6..(5+eff) contiguously,
// abort-on-miss) but at an OFF-CANVAS rect 5000 5000 5044 5020 (44x20,
// positive coords — parser-safe, unreachable/unshowable/unhittable;
// the popup tolerates off-canvas, guardrail 3; P2/P3+P4 still hide it on
// open/deselect).
static int ExpAppendSlotBlocks(char* dst, int dstSize, int used, int slot, int eff,
                               int rank, bool blocked) {
    int k = VisibleSlotCount(eff);
    int ux0 = g_reserveFromLeftToRight ? (234 - 54 * (k - rank)) : (234 - 54 * (rank - 1));
    int dv = slot + 5;
    int n = 0;
    // Blocked divide rect: OFF-CANVAS per spec (5000 5000 5044 5020, 44x20,
    // positive coords — parser-safe, unreachable at any sane window size).
    int dx0 = blocked ? 5000 : ux0 + 4;
    int dx1 = blocked ? 5044 : dx0 + 44;
    int dy0 = blocked ? 5000 : 41;
    int dy1 = blocked ? 5020 : 61;
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin button\n"
            "gui_object_position %d %d %d %d\n"
            "gui_object_name \"divide_%d\"\n"
            "gui_object_frigid 0\n"
            "gui_object_hint \"eng_windows_small.lng\" \"sep_hint\"\n"
            "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_end\n",
            dx0, dy0, dx1, dy1, dv);
        if (n > 0) used += n;
    }
    if (blocked) return used; // off-canvas divide only — no ruc/poloska/unit
    int ux1 = ux0 + 53;
    int px0 = ux0 + 2, px1 = ux0 + 49;
    int rx0 = ux0 + 6, rx1 = ux0 + 48;
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin simple_text\n"
            "gui_object_position %d 38 %d 52\n"
            "gui_object_name \"ruc_%d\"\n"
            "gui_object_frigid 1\n"
            "gui_object_text \"\" \"res_ruc%d\" 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_end\n",
            rx0, rx1, slot, slot);
        if (n > 0) used += n;
    }
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin picture\n"
            "gui_object_picture \"greypixel.png\"\n"
            "gui_object_picture_angle 0.000000 0\n"
            "gui_object_position %d 37 %d 52\n"
            "gui_object_name \"reserve_unit_poloska_%d\"\n"
            "gui_object_frigid 1\n"
            "gui_object_end\n",
            px0, px1, slot);
        if (n > 0) used += n;
    }
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin button_gt\n"
            "gui_object_position %d 2 %d 55\n"
            "gui_object_name \"reserve_unit_%d\"\n"
            "gui_object_frigid 0\n"
            "gui_object_button_gt_normal \"garrison_border_normal.png\"\n"
            "gui_object_button_gt_focused \"garrison_border_onmouse.png\"\n"
            "gui_object_button_gt_pressed \"garrison_border_onpress.png\"\n"
            "gui_object_button_gt_disabled \"garrison_border_normal.png\"\n"
            "gui_object_button_gt_podlozhka \"town_unitbg_02.png\"\n"
            "gui_object_button_gt_unknown \"unknown_picture.png\"\n"
            "gui_object_end\n",
            ux0, ux1, slot);
        if (n > 0) used += n;
    }
    return used;
}

// Diagnostic only: periodic GetPos probe of the added elements. Same
// pre-merge snapshot caveat as f2 (own additions may stay invisible here
// on the fresh-wrapper path; the timing argument — blind ADD preceded the
// first load, verdict CONFIRMs vanilla — carries the merge proof, not
// this probe).
// Throttle: every 8192nd tick, max 10 lines. Runs only after the blind
// ADD (eff>=3); after a RETRACT the lines document the post-retract
// snapshot (ruc still 0 on the pre-merge path is expected, not failure).
static void ExpVerifyPhase() {
    if (!g_expAdded || g_expEff < 3 || !g_fnGetPos) return;
    if (g_expVerifyCount >= 10) return;
    if ((g_expTick & 8191) != 0) return;
    int x1 = 0, y1 = 0, x2 = 0, y2 = 0;
    int r3 = 0, r4 = 0, r5 = 0, d8 = 0, d9 = 0, d10 = 0;
    __try { r3 = g_fnGetPos(kReserveUi, "ruc_3", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r3 = 0; }
    __try { r4 = g_fnGetPos(kReserveUi, "ruc_4", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r4 = 0; }
    __try { r5 = g_fnGetPos(kReserveUi, "ruc_5", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r5 = 0; }
    __try { d8 = g_fnGetPos(kReserveUi, "divide_8", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d8 = 0; }
    __try { d9 = g_fnGetPos(kReserveUi, "divide_9", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d9 = 0; }
    __try { d10 = g_fnGetPos(kReserveUi, "divide_10", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d10 = 0; }
    g_expVerifyCount++;
    KBLog("reserveutil: exp verify #%d at tick %lu (eff=%d): ruc_3=%d ruc_4=%d ruc_5=%d divide_8=%d divide_9=%d divide_10=%d",
        g_expVerifyCount, (unsigned long)g_expTick, g_expEff, r3, r4, r5, d8, d9, d10);
}

static void OnPeekMessageW_Exp(LPMSG lpMsg, BOOL result) {
    (void)lpMsg; (void)result;
    if (!g_expandedSlots) return;
    g_expTick++;
    ResolveUiframework(g_expTick); // shared with f2 (logs its own resolve line once)
    // Give-up detection (see the DEFERRED ARMING block): payload-dead ->
    // exp can never confirm parity; LogDegradedIfHopeless may fire here.
    if (UiPathGaveUp(&g_expGaveUp, g_f2Resolved,
                     g_fnGetPos && g_fnDelByElement && g_fnAddContent && g_fnRestoreFile,
                     g_expTick, "exp"))
        return;
    if (!g_f2Resolved) return;
    if (!g_fnGetPos || !g_fnDelByElement || !g_fnAddContent || !g_fnRestoreFile) return; // warned once
    ExpApplyDelPhase();      // once, resolve tick: BEFORE reserve.ui's first VFS load
    ExpApplyAddPhaseBlind(); // once, same tick as DEL (full-row relocation)
    ExpCheckVanillaPhase();  // once, after first VFS load: CONFIRM vanilla / RETRACT mod
    ExpVerifyPhase();        // diagnostic only, throttled + capped
    MaybeInstallDivideDeferred(g_expTick); // arm parity once a payload confirms
}

// ====================================================================
// FEATURE 4 — herouimoreslots (hero.ui reserve relocation, visual v2)
// ====================================================================
//
// PRECONDITION (hero gate g_heroGateOk): hero 行需要 reserve 表单上有
// divide_8+，由 f2 或 exp 提供；单独开 hero 会在弹窗探测缺位 divide 时
// abort — 2026-09-10 runtime 实证 ("UI: Frame object [divide_10] not
// found on the frame [reserve]": the P1 show loop probes divide_8+ on the
// RESERVE form, which hero alone leaves vanilla at divide_7). ReadIniConfig
// computes g_heroGateOk = herouimoreslots && (replacedividetonormal ||
// expandedslots); hero registration + every hero predicate (demands /
// demanded / confirmed) gate on it.
//
// When =1: DELETE the 2 right-side reserve slots (+ their divide_6/7
// split arrows), ADD eff=min(slots,5) reserve slots in a row ABOVE the
// main slots + eff split arrows (divide_6..(5+eff)) aligned to the new
// row. The payload SCALES with ini slots exactly like exp (2026-09-10
// runtime crash fix: the fixed-5 hero payload armed showBound=10 while
// a slots=4 reserve form ended at divide_9, and the P1 show loop probed
// the absent divide_10 -> "Frame object [divide_10] not found" abort;
// slots=5 reproduces the previously-shipped fixed-5 geometry
// byte-for-byte). Same slot
// names (reserve_unit_N / reserve_unit_poloska_N / ruc_N) — relocation,
// not rename — so the feature-1 fill loop (hero_reserve_fill hero-window
// path, already extended 2->N) fills them with no further patch.
// Divide names divide_6..(5+eff) extend the vanilla reserve scheme
// (divide_6/7 = reserve slots 1/2); divide_1..5 (main-army split,
// button_divide_*.png, y845-875 below hero_unit row) are a different
// surface — never touched, never reused.
//
// Geometry derivation (ALL from vanilla data.kfs entry "hero.ui",
// read via KFS=ZIP, no unpack tools):
//   main row hero_unit_1..5 pictures: x0 = 431+73k (431, 504, 577, 650,
//     723), y 775-860 (w67 h85, pitch 73, gap 6).
//   vanilla reserve boxes: reserve_unit_1 @805 758 858 811 (w53 h53),
//     poloska_1 @807 793 854 808 (x +2/+49 rel unit, y +35/+50),
//     ruc_1 @812 794 853 809 (x +7/+48, y +36/+51, text res_ruc1).
//   NEW row v2 (user review: v1 y722-775 shifted DOWN 2px, all y +2):
//     unit: x0 follows the reservefromlefttoright switch (2026-09-10
//     backport; the row SCALES with ini slots, eff=min(slots,5) — the
//     2026-09-10 runtime crash fix ported the darkside eff scaling,
//     replacing the earlier fixed-5 CW row): =1 -> 431+73*(N-1)
//     (data1 leftmost; at eff=5 exactly the previously-shipped v2
//     geometry); =0 -> 431+73*(eff-N) (mirrored within the eff-wide
//     row; at eff=5 data1 rightmost at the old slot5 spot). Element N
//     always holds data N
//     (fill fetch ascending i+5; click routing element N -> hub_(N+5)),
//     so ONLY x changes. w53, y 724-777 (h53, bottom 2px
//     into hero_unit top 775; top 5px ABOVE bck bottom 729 — the row's
//     top strip overlaps the bck backpack row's bottom 5px band).
//     poloska: x0+2..x0+49, y 759-774. ruc: x0+7..x0+48, y 760-775,
//     text res_rucN. E.g. switch=1: N=1 unit 431-484, poloska 433-480,
//     ruc 438-479; N=5: unit 723-776, poloska 725-772, ruc 730-771.
//     switch=0 mirrors the row (N=1 at 723-776). Examples are eff=5;
//     at eff<5 the same formulas compact the row.
//   divide_N (N=slot+5, i.e. slot1->divide_6 .. slotEff->divide_(5+eff)):
//     style copied byte-for-byte from vanilla hero.ui divide_6
//     (hero.ui L252-261: button, frigid 0, sep_hint,
//     button_divide2_normal/onmouse/onpress.png, disabled "").
//     hint lng mirrors vanilla parity (odd=eng_windows_small.lng,
//     even=rus_windows_small.lng: divide_1 eng, _2 rus, ... _6 rus,
//     _7 eng — so _8 rus, _9 eng, _10 rus).
//     rect derived from vanilla divide_6-vs-unit_1 relative offsets:
//     divide_6 @809 794 853 814 vs unit_1 @805 758 858 811 ->
//     x +4/+48 (w44, center x0+26 = unit center x0+26.5 minus 0.5),
//     y +36/+56 (h20). Applied to new unit top y0=724 ->
//     divide y 760-780, x x0+4..x0+48 (e.g. slot1: 435-479).
//     Faithful consequence: divide bottom 780 extends 3px below unit
//     bottom 777 (vanilla: 814 vs 811, same +3) and 5px into the
//     hero_unit top zone (775). mode=2 paints it topmost; v2-accepted,
//     user reviews screenshot.
//   styles of unit/poloska/ruc copied byte-for-byte from the vanilla
//     hero.ui reserve blocks (button_gt garrison_border/town_unitbg_02/
//     unknown_picture; poloska greypixel; ruc simple_text frigid 1 ""
//     "res_rucN").
//   v2 overlap (accepted, user reviews): the new row covers text_0
//     (432 753 858 776 hero_army label, hero.ui L722-723) in its
//     x-band and sits on inventory_open_bg (404 670 886 879).
//
// Payload order per slot: divide, ruc, poloska, unit — mirrors vanilla
// hero.ui relative declaration order (divide_6/7 @L252-271 precede
// ruc_1/2 @L569-580 precede poloska @L581-594 precede unit @L595-616),
// keeping the identical paint overlap in the shared y759-780 strip
// (earliest-declared drawn ON TOP, so divide stays atop ruc/poloska
// exactly like vanilla).
//
// Click routing: injected divide_6..(5+eff) follow the reserve prefix-match
// drive (reserve_click_handler -> event_forward_wrapper -> main_event_dispatcher 0xC branch matches the
// 7-char "divide_" prefix via strlen+memcmp, no digit read — zero
// binary xrefs to divide_8/9/10 needed; same evidence as f2 header).
//
// BLOCKSLOT ([reserve] blockslot, CW port 2026-09-14 of the darkside
// 2026-09-10 feature + occlusion revision; rules DS reserveutil.cpp
// :2402-2432): blocked slots in 1..eff emit divide+trio OCCLUDED under the
// rank-1 visible unit box — the SAME 20x10 rect [x0_r1+17, 744, x0_r1+37,
// 754] for all 4 blocks (centered in the unit box 53x53 @y724-777), names/
// macros/styles/frigid identical, only rects differ. x0_r1 = compact x0 of
// visible rank 1 (order=1: 431; order=0: 431+73*(k-1)).
// WHY occlusion, not off-canvas (GUARDRAIL 2, DS header :94-99): runtime-
// proven 2026-09-10 on darkside — ANY x=5000 element in the hero payload
// blanks the hero window (black modal, game alive, no crash; 3 configs),
// while the popup tolerates off-canvas (exp keeps it). CW-side the hazard
// is UNTESTED — the occlusion method simply never puts an off-canvas
// element on the hero form, so the CW run cannot trip it. Occlusion hides
// in plain sight: the P1 show loop still finds every divide_6..(5+eff)
// (contiguous probe, abort-on-miss guardrail 1 satisfied), the trio
// elements still exist for the hero form builder, and the rank-1 unit box
// (opaque; earliest-declared is drawn ON TOP per uiframework-plugin.md, so
// the TRAILING blocked stack is covered by it) covers the 20x10 stack. P4
// still hides them on countdown.
// Emission order = visible slots ascending FIRST, then ALL blocked slots
// ascending (blocked trails => paints under the rank-1 box per
// earliest-on-top declaration order). Ghost x0 is NEVER formula-derived
// from the blocked slot itself. Visible slots compact-fill the row: x0
// keyed on the slot's visible RANK p among k = visible count (431+73*(p-1)
// at =1 / 431+73*(k-p) at =0; no blocking => p==slot, k==eff => the v2
// geometry above verbatim — regression zero, blockslot=0 output
// byte-identical). NO eff<=2 gate here — the hero del stays unconditional
// x8 (blocked slots simply never get re-added), so blocking works at any
// slots value. k=0 (all blocked, no rank-1 anchor): falls back to
// off-canvas 5000 rects + loud NOTE (degenerate config, documented
// limitation — guardrail 3's popup tolerance does NOT extend to the hero
// form, this is why the NOTE is loud).
//
// Visibility verdict (SUPERSEDED 2026-09-07 by the hero screenshot裁决:
// the 2026-09-07 census below missed countdown_hide_loop's countdown loop, which
// DOES hide divide_1..7 on the hero form — see FEATURE 2b P4 header for
// the driver + bound + patch. What remains true: no exe code hides hero
// divide_8/9/10 (bound 7), and the reserve P2/P3 sites are
// reserve-form-specific. P4 (cmp eax,-7 -> -10 at image address 0x566064, gated by
// the same parity set with reason=hero) closes the hero hide gap; P1
// covers the hero show side via the click-form-first path. The "do not
// hide blindly" warning below is retired by P4: hide now pairs with show
// exactly like divide_6/7.)
// Original 2026-09-07 note (kept for history): the only two divide_6/7 literal sites both target
// the RESERVE form, never hero.ui — reserve_form_ctor (engine source line 270554/270556,
// ESI = reserve form) and countdown_hide_loop's reserve-pair tail
// (engine source line 314481-314486, via form_lookup("reserve") lookup). No exe
// code hides hero.ui divide_6/7: on hero.ui they are statically visible,
// so relocated/injected divide_6..10 need no P1-P3 parity set. The
// reserve.ui parity patches are untouched (different file/form).
//
// Follow-up census (2026-09-07, disassembly kb.exe.asm — premise RE-VERIFIED,
// P2/P3 confirmed reserve-form-specific, NO hero hide sites exist, so
// the "same E9 pattern at hero-form hide sites" fix path is VOID):
//   - Literal census: exactly TWO "divide_6" xrefs in the 12.47M-line
//     disasm (disassembly line 539540 in reserve_form_ctor; disassembly line 627358 in countdown_hide_loop-tail).
//     Both are reserve-form: P2-site ESI = reserve_form_ctor's form-under-
//     construction, whose only callers are reserve paths (reserve_open_caller,
//     ends with reserve fill reserve_form_fill; reserve_form_caller, a game_form_-
//     reserve_c vtable slot — its `this` IS the reserve form). P3-site
//     ESI = form_lookup("reserve") result, explicit.
//   - Prefix census: exactly FOUR "divide_" xrefs (reserve_click_handler reserve-
//     click forward; countdown_hide_loop 1..7 countdown loop on [ebp+20h]
//     ramka/main form, flag-0 NULL-safe; select_show_handler select-show loop
//     with reserve fallback via form_lookup("reserve"); main_event_dispatcher
//     main-click). NONE targets hero.ui.
//   - Fill/ctor zero: hero_reserve_fill (hero fill), reserve_form_fill (reserve fill)
//     and the hero ctor region reference reserve_unit_/poloska_/ruc_
//     ONLY — zero divide refs of any kind (literal or dynamic; the
//     index_append_helper index-append caller audit shows no hidden divide
//     builders — only id(/moral(/count( and hero_unit_ families).
//   - Hero window is absent from the form_lookup registry (all 17
//     callers: loading/reserve/arena_hint/info_chesspiece/bigmap/
//     book/chat/save_load — no "hero"), so the P2/P3 lookup pattern
//     cannot reach the hero form that way either.
//   - P1 safety (branch-verified, not assumed): show-loop iterations
//     8..10 miss on the main form (no divide_8+ there) and take the
//     reserve fallback; divide_1..5 keep their arg_0-form path —
//     main-army arrows unaffected by the 7->10 bound.
//   - Symptom reinterpretation (R2-analog): hero.ui divides are ALL
//     statically visible — vanilla design absence, not a bug. A
//     selection state where reserve rules show 6/7 (selected/same-
//     unit/empty) but hide 8/9/10 (different-unit) renders on hero.ui
//     as "6/7 correct + 8/9/10 stuck" because static visibility shows
//     all five. Do NOT "fix" by hiding: hide-without-show would kill
//     the split buttons (nothing in the exe ever shows hero divides),
//     a functional REGRESSION if hero divide clicks are live
//     (unlimitequip precedent says injected hero.ui elements may not
//     even receive 0xC — unverified for divide). Next step is runtime
//     evidence (long session + hero verify + divide click test), NOT
//     more E9.
//
// Mechanics (same proven shape as f2/exp): lazy GetModuleHandleA +
// GetProcAddress retry on PeekMessageW tick (never LoadLibrary), blind
// del x8 + blind add x1 (mode=2) at resolve tick (pre-first-VFS-load),
// once-only guards, fail-soft log-and-skip if uiframework missing.
// No verdict phase (single geometry, no vanilla/mod split); no mutual
// exclusion (different file hero.ui vs reserve.ui). =0 => zero
// uiframework touch for hero.ui.
// ruc_3+ lng caveat same as exp: res_ruc3+ keys must be hand-maintained
// in session .lng; plugin writes NO .lng (NOTE log line).
// ====================================================================

static const char* kHeroUi = "hero.ui"; // VFS leaf (KFS entry hero.ui)

// Blind DEL set: the 2 right-side reserve slots + their divide_6/7
// split arrows (vanilla @809 794 853 814 / 809 849 853 869, orphaned
// once the slots move). DelByElement on an absent element is a strict
// no-op, so blind x8 is safe on any hero.ui variant.
static const char* kHeroDelNames[8] = {
    "reserve_unit_1", "reserve_unit_2",
    "reserve_unit_poloska_1", "reserve_unit_poloska_2",
    "ruc_1", "ruc_2",
    "divide_6", "divide_7"
};

static bool  g_heroDelDone = false;  // Phase DEL applied (exactly once)
static bool  g_heroAddDone = false;  // Phase ADD attempted (exactly once)
static bool  g_heroAddOk = false;    // Phase ADD returned 1 (parity confirm input)
static DWORD g_heroTick = 0;         // PeekMessage tick counter
static int   g_heroVerifyCount = 0;  // verify line cap

// Append the 4 blocks (divide, ruc, poloska, unit) for relocated
// slot N. Returns updated `used`. BLOCKSLOT COMPACT geometry (CW port of
// DS :2471-2690): `rank` = the slot's 1-based position among the k
// visible slots (k derived from eff + g_blockSlots). x0 mirrors
// hero_unit_N.x0 and flips with the reservefromlefttoright switch:
// =1 -> 431+73*(rank-1) (data1 leftmost, shipped geometry when nothing
// blocked); =0 -> 431+73*(k-rank) (data1 rightmost). No blocking =>
// rank==slot, k==eff — the shipped formulas verbatim. Divide rect =
// vanilla divide_6-vs-unit_1 relative offsets (x +4/+48 w44, y +36/+56
// h20); hint lng mirrors vanilla odd/even parity keyed on dv (=slot+5),
// NOT position. Block order = vanilla relative order
// (divide->ruc->poloska->unit) so divide paints atop like vanilla.
// `blocked` slot: OCCLUDED divide+trio under the rank-1 visible unit box
// (same 20x10 rect for all 4 blocks — names/macros/styles/frigid
// identical, only rects change). WHY: ANY off-canvas (x=5000) element in
// the hero payload blanks the hero form (GUARDRAIL 2, darkside 3-config
// runtime proof 2026-09-10; served bytes verified perfect), so the hero
// path carries ZERO off-canvas elements. The P1 contiguous divide probe
// still finds every divide_6..(5+eff) (GUARDRAIL 1); the trio still
// exists for the hero form builder; the opaque rank-1 unit box covers the
// stack (blocked emitted LAST = paints under, earliest-declared on top).
// P4 still hides them.
// k==0 (no rank-1 anchor): falls back to the legacy off-canvas 5000
// rects (degenerate config — loud NOTE at the add phase, guardrail 3's
// NOTE-or-occlusion rule).
// blockslot=0: the blocked branch never executes — payload byte-identical
// to the pre-blockslot output.
static int HeroAppendSlotBlocks(char* dst, int dstSize, int used, int slot, int eff,
                                int rank, bool blocked) {
    int k = VisibleSlotCount(eff);
    int x0 = g_reserveFromLeftToRight ? (431 + 73 * (rank - 1)) : (431 + 73 * (k - rank));
    int dv = slot + 5; // slot1->divide_6 .. slotEff->divide_(5+eff)
    const char* hintLng = (dv & 1) ? "eng_windows_small.lng" : "rus_windows_small.lng";
    int n = 0;
    if (blocked && k > 0) {
        // Occlusion path (guardrail 2): all 4 blocks share the 20x10 rect
        // centered in the rank-1 visible unit box (unit box 53x53 @y724-777).
        int x0_r1 = g_reserveFromLeftToRight ? 431 : (431 + 73 * (k - 1));
        int ox0 = x0_r1 + 17, oy0 = 744, ox1 = x0_r1 + 37, oy1 = 754;
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin button\n"
                "gui_object_position %d %d %d %d\n"
                "gui_object_name \"divide_%d\"\n"
                "gui_object_frigid 0\n"
                "gui_object_hint \"%s\" \"sep_hint\"\n"
                "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_end\n",
                ox0, oy0, ox1, oy1, dv, hintLng);
            if (n > 0) used += n;
        }
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin simple_text\n"
                "gui_object_position %d %d %d %d\n"
                "gui_object_name \"ruc_%d\"\n"
                "gui_object_frigid 1\n"
                "gui_object_text \"\" \"res_ruc%d\" 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_end\n",
                ox0, oy0, ox1, oy1, slot, slot);
            if (n > 0) used += n;
        }
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin picture\n"
                "gui_object_picture \"greypixel.png\"\n"
                "gui_object_picture_angle 0.000000 0\n"
                "gui_object_position %d %d %d %d\n"
                "gui_object_name \"reserve_unit_poloska_%d\"\n"
                "gui_object_frigid 1\n"
                "gui_object_end\n",
                ox0, oy0, ox1, oy1, slot);
            if (n > 0) used += n;
        }
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin button_gt\n"
                "gui_object_position %d %d %d %d\n"
                "gui_object_name \"reserve_unit_%d\"\n"
                "gui_object_frigid 0\n"
                "gui_object_button_gt_normal \"garrison_border_normal.png\"\n"
                "gui_object_button_gt_focused \"garrison_border_onmouse.png\"\n"
                "gui_object_button_gt_pressed \"garrison_border_onpress.png\"\n"
                "gui_object_button_gt_disabled \"garrison_border_normal.png\"\n"
                "gui_object_button_gt_podlozhka \"town_unitbg_02.png\"\n"
                "gui_object_button_gt_unknown \"unknown_picture.png\"\n"
                "gui_object_end\n",
                ox0, oy0, ox1, oy1, slot);
            if (n > 0) used += n;
        }
        return used;
    }
    if (blocked) {
        // k==0 fallback: no rank-1 anchor exists, so occlusion is
        // impossible — legacy off-canvas 5000 rects (degenerate config;
        // the add phase logs a loud NOTE).
        int dx0 = 5000, dx1 = 5044, dy0 = 5000, dy1 = 5020;
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin button\n"
                "gui_object_position %d %d %d %d\n"
                "gui_object_name \"divide_%d\"\n"
                "gui_object_frigid 0\n"
                "gui_object_hint \"%s\" \"sep_hint\"\n"
                "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_end\n",
                dx0, dy0, dx1, dy1, dv, hintLng);
            if (n > 0) used += n;
        }
        int ex0 = 5000;
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin simple_text\n"
                "gui_object_position %d 760 %d 775\n"
                "gui_object_name \"ruc_%d\"\n"
                "gui_object_frigid 1\n"
                "gui_object_text \"\" \"res_ruc%d\" 0.010000 0.990000 0.010000 0.990000\n"
                "gui_object_end\n",
                ex0 + 7, ex0 + 48, slot, slot);
            if (n > 0) used += n;
        }
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin picture\n"
                "gui_object_picture \"greypixel.png\"\n"
                "gui_object_picture_angle 0.000000 0\n"
                "gui_object_position %d 759 %d 774\n"
                "gui_object_name \"reserve_unit_poloska_%d\"\n"
                "gui_object_frigid 1\n"
                "gui_object_end\n",
                ex0 + 2, ex0 + 49, slot);
            if (n > 0) used += n;
        }
        if (used < dstSize) {
            n = sprintf_s(dst + used, dstSize - used,
                "gui_object_begin button_gt\n"
                "gui_object_position %d 724 %d 777\n"
                "gui_object_name \"reserve_unit_%d\"\n"
                "gui_object_frigid 0\n"
                "gui_object_button_gt_normal \"garrison_border_normal.png\"\n"
                "gui_object_button_gt_focused \"garrison_border_onmouse.png\"\n"
                "gui_object_button_gt_pressed \"garrison_border_onpress.png\"\n"
                "gui_object_button_gt_disabled \"garrison_border_normal.png\"\n"
                "gui_object_button_gt_podlozhka \"town_unitbg_02.png\"\n"
                "gui_object_button_gt_unknown \"unknown_picture.png\"\n"
                "gui_object_end\n",
                ex0, ex0 + 53, slot);
            if (n > 0) used += n;
        }
        return used;
    }
    // Visible path (blocked==false): byte-identical to the pre-blockslot
    // output — x0 from the visible rank, vanilla relative offsets.
    int dx0 = x0 + 4;
    int dx1 = dx0 + 44;
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin button\n"
            "gui_object_position %d 760 %d 780\n"
            "gui_object_name \"divide_%d\"\n"
            "gui_object_frigid 0\n"
            "gui_object_hint \"%s\" \"sep_hint\"\n"
            "gui_object_button_normal \"button_divide2_normal.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_button_focused \"button_divide2_onmouse.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_button_pressed \"button_divide2_onpress.png\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_button_disabled \"\" \"\" \"\" 0.000000 0 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_end\n",
            dx0, dx1, dv, hintLng);
        if (n > 0) used += n;
    }
    // Visible trio: x0-relative vanilla geometry (ruc +7/+48 y760-775,
    // poloska +2/+49 y759-774, unit +0/+53 y724-777).
    int ex0 = x0;
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin simple_text\n"
            "gui_object_position %d 760 %d 775\n"
            "gui_object_name \"ruc_%d\"\n"
            "gui_object_frigid 1\n"
            "gui_object_text \"\" \"res_ruc%d\" 0.010000 0.990000 0.010000 0.990000\n"
            "gui_object_end\n",
            ex0 + 7, ex0 + 48, slot, slot);
        if (n > 0) used += n;
    }
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin picture\n"
            "gui_object_picture \"greypixel.png\"\n"
            "gui_object_picture_angle 0.000000 0\n"
            "gui_object_position %d 759 %d 774\n"
            "gui_object_name \"reserve_unit_poloska_%d\"\n"
            "gui_object_frigid 1\n"
            "gui_object_end\n",
            ex0 + 2, ex0 + 49, slot);
        if (n > 0) used += n;
    }
    if (used < dstSize) {
        n = sprintf_s(dst + used, dstSize - used,
            "gui_object_begin button_gt\n"
            "gui_object_position %d 724 %d 777\n"
            "gui_object_name \"reserve_unit_%d\"\n"
            "gui_object_frigid 0\n"
            "gui_object_button_gt_normal \"garrison_border_normal.png\"\n"
            "gui_object_button_gt_focused \"garrison_border_onmouse.png\"\n"
            "gui_object_button_gt_pressed \"garrison_border_onpress.png\"\n"
            "gui_object_button_gt_disabled \"garrison_border_normal.png\"\n"
            "gui_object_button_gt_podlozhka \"town_unitbg_02.png\"\n"
            "gui_object_button_gt_unknown \"unknown_picture.png\"\n"
            "gui_object_end\n",
            ex0, ex0 + 53, slot);
        if (n > 0) used += n;
    }
    return used;
}

// Phase DEL (blind, at resolve tick, BEFORE hero.ui's first VFS load):
// DelByElement on an absent element is a strict no-op, so blind x8 is
// safe on any hero.ui variant. Once-only: DelByElement appends (up to
// 32; we use 8), repeat would duplicate exclusion rows. The merge
// pipeline removes from origCopy BEFORE appending the addition, so our
// injected divide_6/7 survive their own name's exclusion (same shape
// as the f2 divide re-add precedent).
static void HeroApplyDelPhase() {
    if (g_heroDelDone || !g_fnDelByElement) return;
    g_heroDelDone = true;
    for (int i = 0; i < 8; i++) {
        int r = 0;
        __try { r = g_fnDelByElement(kHeroUi, kHeroDelNames[i]); }
        __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
        KBLog("reserveutil: hero del %s -> DelByElement=%d", kHeroDelNames[i], r);
    }
}

// Phase ADD (blind, SAME tick as DEL): one combined AddContent(mode=2)
// with slots 1..eff (4x eff blocks: divide+ruc+poloska+unit per slot),
// eff = min(g_slots, 5) — scales with ini slots exactly like exp.
// Like exp the hero ADD has NO eff<=2 no-op gate: the hero feature is a
// relocation of the 2 vanilla right-side slots, so it always builds (at
// eff<=2 the payload carries only divide_6/7, which the vanilla parity
// bounds cover — the heroConfirmed gate handles that, not this phase).
// UIFrame_AddContent REPLACES the addition buffer; registering before
// the first load means the first parse already contains the relocated
// row + arrows. No GetPos gating — GetPos reads the pre-merge snapshot
// and can never confirm an addition.
// BLOCKSLOT (CW port of DS :2784-2799): visible slots ascending FIRST,
// then blocked slots ascending — blocked TRAIL so they paint UNDER the
// rank-1 box (earliest-declared is drawn on top per uiframework-plugin.md,
// guardrail 2's occlusion). blockslot=0: the second pass emits nothing,
// the first pass is the single ascending pass — byte-identical to the
// pre-blockslot output.
static void HeroApplyAddPhase() {
    if (g_heroAddDone || !g_fnAddContent) return;
    g_heroAddDone = true;
    int eff = g_slots > 5 ? 5 : g_slots; // same clamp as exp (slots>=6 unsupported -> clamp to 5)
    int k = VisibleSlotCount(eff);
    const char* order = g_reserveFromLeftToRight ? "12345" : "54321";
    char sum[96];
    BlockSlotSummary(sum, (int)sizeof(sum), eff);
    char ghosts[64]; // BlockSlotSummary style: "ghosts=[..]" (blocked slots, occluded under rank-1)
    {
        int pos = 0;
        pos += sprintf_s(ghosts + pos, (int)sizeof(ghosts) - pos, "ghosts=[");
        bool first = true;
        for (int s = 1; s <= eff; s++)
            if (g_blockSlots[s]) {
                pos += sprintf_s(ghosts + pos, (int)sizeof(ghosts) - pos, "%s%d", first ? "" : ",", s);
                first = false;
            }
        sprintf_s(ghosts + pos, (int)sizeof(ghosts) - pos, "]");
    }
    // Occlusion anchor: first visible slot ascending (its rank-1 x0 hosts
    // the occluded stack). k==0 => no anchor (degenerate, off-canvas
    // fallback inside HeroAppendSlotBlocks).
    int anchorSlot = 0;
    for (int s = 1; s <= eff; s++)
        if (!g_blockSlots[s]) { anchorSlot = s; break; }
    int x0_r1 = g_reserveFromLeftToRight ? 431 : (431 + 73 * (k - 1));
    char combined[12288] = { 0 };
    int used = 0;
    for (int slot = 1; slot <= eff; slot++) {
        if (g_blockSlots[slot]) continue;
        int rank = SlotVisibleRank(slot, eff);
        used = HeroAppendSlotBlocks(combined, (int)sizeof(combined), used, slot, eff,
                                    rank, false);
    }
    for (int slot = 1; slot <= eff; slot++) {
        if (slot < 1 || slot > eff || !g_blockSlots[slot]) continue;
        used = HeroAppendSlotBlocks(combined, (int)sizeof(combined), used, slot, eff,
                                    0, true);
    }
    if (!used) {
        KBLog("reserveutil: hero add: nothing built (internal error)");
        return;
    }
    int r = 0;
    __try { r = g_fnAddContent(kHeroUi, combined, 2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r = -1; }
    g_heroAddOk = (r == 1); // parity confirm input: only a landed payload may arm P1/P4
    KBLog("reserveutil: hero add reserve_unit_1..%d+poloska_1..%d+ruc_1..%d+divide_6..%d (%d bytes, mode=2, blind pre-load, order=%s, %s %s%s) -> AddContent=%d at tick %lu",
        eff, eff, eff, 5 + eff, used, order, sum, ghosts,
        k == 0 ? ", ALL slots blocked (NOTE: hero row shows no reserve slots)" : "",
        r, (unsigned long)g_heroTick);
    if (!g_heroAddOk)
        KBLog("reserveutil: hero WARNING AddContent=%d (payload may not have landed; divide parity will NOT arm unless f2/exp confirms)", r);
    if (k > 0 && g_blockCount > 0)
        KBLog("reserveutil: hero NOTE blocked slots occluded under rank-1 visible slot %d (x0=%d, rect %d 744 %d 754 — zero off-canvas elements; off-canvas blanks the hero form, darkside runtime proof 2026-09-10)",
            anchorSlot, x0_r1, x0_r1 + 17, x0_r1 + 37);
    if (k == 0 && g_blockCount > 0)
        KBLog("reserveutil: hero NOTE ALL slots blocked (k=0, no rank-1 anchor) — occlusion impossible, fell back to off-canvas 5000 rects (degenerate config, documented limitation)");
    KBLog("reserveutil: hero NOTE added ruc_3+ need res_ruc3+ lng keys (user hand-maintains session .lng, plugin writes none)");
    KBLog("reserveutil: hero NOTE divide_6/7 relocated from right-side spot + divide_8..%d added (divide_1..5 main-army untouched); hero hide/show parity = P1 (show, click-form-first path) + P4 (hide, 565E40 countdown 7->10)",
        5 + eff);
    KBLog("reserveutil: hero NOTE divide_6..%d follow the vanilla click-selection rule (show on eligible select via select_show_handler, hide on deselect via countdown_hide_loop); stuck-then-missing patterns are selection state, verify by click unit -> arrow appears, click other/empty -> hides",
        5 + eff);
}

// Diagnostic only: periodic GetPos probe. Same pre-merge snapshot caveat
// as f2/exp — own additions may stay invisible here on the fresh-wrapper
// path; the timing argument (blind ADD preceded first load) carries the
// merge proof, not this probe. Deleted right-side slots are expected to
// KEEP showing GetPos=1 (pre-merge original). At eff<5 the probed
// divide_10 / ruc_5 legitimately read GetPos=0 — the scaled payload
// never created them (expected, not failure).
// Throttle: every 8192nd tick, max 10 lines. Runs only after ADD.
static void HeroVerifyPhase() {
    if (!g_heroAddDone || !g_fnGetPos) return;
    if (g_heroVerifyCount >= 10) return;
    if ((g_heroTick & 8191) != 0) return;
    int x1 = 0, y1 = 0, x2 = 0, y2 = 0;
    int u1 = 0, r3 = 0, r5 = 0, d6 = 0, d7 = 0, d8 = 0, d9 = 0, d10 = 0;
    __try { u1 = g_fnGetPos(kHeroUi, "reserve_unit_1", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { u1 = 0; }
    __try { r3 = g_fnGetPos(kHeroUi, "ruc_3", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r3 = 0; }
    __try { r5 = g_fnGetPos(kHeroUi, "ruc_5", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { r5 = 0; }
    __try { d6 = g_fnGetPos(kHeroUi, "divide_6", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d6 = 0; }
    __try { d7 = g_fnGetPos(kHeroUi, "divide_7", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d7 = 0; }
    __try { d8 = g_fnGetPos(kHeroUi, "divide_8", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d8 = 0; }
    __try { d9 = g_fnGetPos(kHeroUi, "divide_9", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d9 = 0; }
    __try { d10 = g_fnGetPos(kHeroUi, "divide_10", &x1, &y1, &x2, &y2); }
    __except (EXCEPTION_EXECUTE_HANDLER) { d10 = 0; }
    g_heroVerifyCount++;
    KBLog("reserveutil: hero verify #%d at tick %lu: reserve_unit_1:GetPos=%d ruc_3:GetPos=%d ruc_5:GetPos=%d divide_6:GetPos=%d divide_7:GetPos=%d divide_8:GetPos=%d divide_9:GetPos=%d divide_10:GetPos=%d (0 unit_1 = hero.ui never loaded yet)",
        g_heroVerifyCount, (unsigned long)g_heroTick, u1, r3, r5, d6, d7, d8, d9, d10);
}

static void OnPeekMessageW_Hero(LPMSG lpMsg, BOOL result) {
    (void)lpMsg; (void)result;
    if (!g_heroMoreSlots) return;
    g_heroTick++;
    ResolveUiframework(g_heroTick); // shared with f2/exp (logs its own resolve line once)
    // Give-up detection (see the DEFERRED ARMING block): payload-dead ->
    // hero can never confirm parity; LogDegradedIfHopeless may fire here.
    if (UiPathGaveUp(&g_heroGaveUp, g_f2Resolved,
                     g_fnGetPos && g_fnDelByElement && g_fnAddContent,
                     g_heroTick, "hero"))
        return;
    if (!g_f2Resolved) return;
    if (!g_fnGetPos || !g_fnDelByElement || !g_fnAddContent) return; // warned once
    HeroApplyDelPhase(); // once, resolve tick: BEFORE hero.ui's first VFS load
    HeroApplyAddPhase(); // once, same tick as DEL
    HeroVerifyPhase();   // diagnostic only, throttled + capped
    MaybeInstallDivideDeferred(g_heroTick); // arm parity once a payload confirms
}

// ====================================================================
// DEFERRED DIVIDE-PARITY ARMING — implementation (CW backport of the
// darkside MaybeInstallDivideDeferred shape, adapted to THREE producers)
//
// INVARIANT: the parity group (P1 bound raise + P2/P3 E9 detours + P4
// bound) is armed ONLY for divide_N the UI payload actually created. The
// P2/P3 hide path probes through the 1-arg form-child lookup, treated as
// abort-on-miss (CW abort path confirmed: ui_frame_child_lookup flag=1 -> "UI:
// Frame object [%s] not found" -> game abort; P1's own show-loop misses
// are branch-verified NULL-safe — see FEATURE 4 census — but the group
// arms atomically), so probing an absent divide via the hide stubs aborts
// the game. Arming is
// deferred until the tick a payload CONFIRMS (see the block before
// FEATURE 2 for the confirm conditions). Vanilla bounds 7/-7 before
// arming probe only divide_1..7, which always exist — no abort possible.
//
// FIRST-CONFIRMER COROLLARY (hide-coverage upgrade): the one-shot install
// is won by whichever producer confirms first. If hero armed first
// (showBound=5+effWant, hideMax=7) and exp confirms later, ONLY
// g_divHideMax is raised to 5+g_expEff — the P2/P3 stubs read
// g_divHideMax fresh on every hide call, so bumping one aligned int
// mid-session is tear-free (no code patching, no trampoline touch).
// INVARIANT (2026-09-10 runtime crash fix): BOTH producers share the ini
// slots value, so 5+effWant == 5+g_expEff — the later confirmer never
// needs a P1 rewrite (the imm already equals its payload's max divide),
// and the scaled hero payload never creates a divide above 5+eff, so P1
// can never probe an absent divide on the hero form (the reserve form is
// covered by the exp payload / f2's mod UI, or stays vanilla with
// hideMax=7). f2's showBound = 5+effWant only under-probes the mod UI's
// divide_10 at slots<5 (cosmetic, abort-safe; f2 semantics want ini
// slots=5 -> showBound=10).
// ====================================================================

// Loud exactly-once degraded line: fires only when (a) at least one
// parity-demanding path FAILED its give-up, and (b) no producer can still
// confirm. Pure verdict/off paths (retract, switches off, exp/hero
// eff<=2) are not failures and don't alarm here — they get their own
// explanatory lines at their sites (at eff<=2 the scaled payloads carry
// only divide_6/7, which vanilla bounds cover — nothing degraded).
static void LogDegradedIfHopeless() {
    if (g_degradedLogged || g_divideInstalled || g_divideFailed) return;
    int effWant = g_slots > 5 ? 5 : g_slots;
    bool f2Demanded = g_replaceDivToNormal;
    bool expDemanded = g_expandedSlots && !g_replaceDivToNormal && effWant > 2;
    bool heroDemanded = g_heroGateOk && effWant > 2; // same gate as heroConfirmed
    if (!((f2Demanded && g_f2GaveUp) || (expDemanded && g_expGaveUp)
          || (heroDemanded && g_heroGaveUp))) return;
    bool f2Alive = f2Demanded && !g_f2GaveUp && !g_f2AddOk;
    bool expAlive = expDemanded && !g_expGaveUp
        && !(g_expChecked && !g_expIsVanilla);
    bool heroAlive = heroDemanded && !g_heroGaveUp && !g_heroAddOk;
    if (!f2Alive && !expAlive && !heroAlive) {
        g_degradedLogged = true;
        KBLog("reserveutil: divide parity stays VANILLA (bounds 7/-7, fill-only degraded mode): no UI payload confirmed divide_8+ (f2 gaveUp=%d addOk=%d | exp gaveUp=%d checked=%d vanilla=%d | hero gaveUp=%d addOk=%d) — the show loop probes only divide_1..7 which always exist, no abort possible",
            g_f2GaveUp ? 1 : 0, g_f2AddOk ? 1 : 0,
            g_expGaveUp ? 1 : 0, g_expChecked ? 1 : 0, g_expIsVanilla ? 1 : 0,
            g_heroGaveUp ? 1 : 0, g_heroAddOk ? 1 : 0);
    }
}

static void MaybeInstallDivideDeferred(DWORD tick) {
    // Upgrade path (already-installed case): a LATER-confirmed producer
    // raises the live hide bound ONLY (g_divHideMax — P2/P3 stubs read it
    // fresh every hide call, tear-free aligned-int write). P1's show bound
    // already covers any later confirmer's max divide (exp and hero share
    // the ini slots -> 5+effWant == 5+g_expEff; f2's reserve-form payload
    // maxes at divide_10 >= any 5+eff) and P4 (-10) covers divide_1..10
    // regardless — no P1/P4 rewrite is ever needed. The < guard makes the
    // upgrade exactly-once in effect (never a downgrade); logged only
    // when it actually raises.
    if (g_divideInstalled) {
        int need = 0;
        if (g_replaceDivToNormal && g_f2AddOk) need = 10;
        else if (g_expandedSlots && !g_replaceDivToNormal && g_expAddOk
                 && g_expChecked && g_expIsVanilla && g_expEff > 2) need = 5 + g_expEff;
        if (need > g_divHideMax) {
            g_divHideMax = need;
            KBLog("reserveutil: divhide bound upgraded divide_8..%d (later producer confirmed at tick %lu — P2/P3 now hide the popup arrows; P1 imm untouched)",
                g_divHideMax, (unsigned long)tick);
        }
        return;
    }
    if (g_divideFailed || !g_hostBase) return;
    int effWant = g_slots > 5 ? 5 : g_slots;
    bool f2Confirmed = g_replaceDivToNormal && g_f2AddOk;
    bool expConfirmed = g_expandedSlots && !g_replaceDivToNormal && g_expAddOk
        && g_expChecked && g_expIsVanilla && g_expEff > 2;
    // eff>2 gate: with the scaled payload, at eff<=2 the hero row carries
    // only divide_6/7, which the vanilla bounds already cover — nothing
    // to arm.
    bool heroConfirmed = g_heroGateOk && g_heroAddOk && effWant > 2;
    if (!f2Confirmed && !expConfirmed && !heroConfirmed) return; // payload still in flight (or gave up — see degraded log)
    // Priority same tick = registration order f2 > exp > hero (matches the
    // old load-time reason selection). First confirmer wins the one-shot.
    const char* reason = f2Confirmed ? "f2" : (expConfirmed ? "exp" : "hero");
    // showBound (P1 select-show loop bound) = 5 main-army slots + the
    // reserve-row slot count the winning producer's payload created:
    //   f2   -> 5+effWant (mod UI: =10 at the ini slots=5 that f2's fixed
    //           5-slot semantics require; at slots<5 this only
    //           under-probes the mod UI's divide_10 — cosmetic,
    //           abort-safe)
    //   exp  -> 5+g_expEff (blind add creates reserve divide_6..(5+eff))
    //   hero -> 5+effWant (scaled payload creates hero divide_6..(5+eff))
    // exp and hero share the ini slots value, so their bounds agree and a
    // later confirmer never needs a P1 rewrite (corollary above). The
    // 2026-09-10 crash: a hero-armed showBound=10 probed divide_10 on a
    // slots=4 reserve form ending at divide_9 -> abort; with both
    // payloads scaling, no producer ever creates a divide above 5+eff,
    // so the bound never over-probes the arming producer's own form (the
    // hero form included, via the click-form-first show path).
    int showBound = 5 + (expConfirmed ? g_expEff : effWant);
    KBLog("reserveutil: divide parity deferred install at tick %lu (reason=%s showBound=%d: f2 confirmed=%d exp confirmed=%d hero confirmed=%d)",
        (unsigned long)tick, reason, showBound,
        f2Confirmed ? 1 : 0, expConfirmed ? 1 : 0, heroConfirmed ? 1 : 0);
    if (InstallDividePatches(g_hostBase, reason, showBound)) {
        g_divideInstalled = true;
    } else {
        g_divideFailed = true; // verify/write failure is permanent — never retry (would spam)
        KBLog("reserveutil: divide parity deferred install FAILED (see mismatch line above); staying vanilla (fill-only degraded mode, no abort possible)");
    }
}

// ====================================================================
// FEATURE J — join-capacity (ini [reserve] joincapacity, default 0)
// ====================================================================
//
// CW port 2026-09-14 of the darkside Feature J (kbse-darkside/
// reserveutil.cpp :986-1468 + shared HeroIdent :759-866; DS research
// slot-full-join-check.md §Implemented; CW design authority = this task's
// research/cw-join-capacity-census.md — every image address/byte window below was
// SELF-SOURCED from the kb.exe image (PE .text memcmp 2026-09-14) and the
// darkside verify windows are NEVER reused (host-variant-porting spec).
//
// Symptom (A3 repro 2026-09-14, prd Goal): hero army 1..7 full + reserve
// slots shown empty -> picking up reward troops pops "no place" even
// though the 8..10 DATA slots are writable. Cause: the C++ capacity bound
// is a literal 7 (DS: call-site push; CW: partially INSIDE the shared fit
// function — see FG below), never a display/structural limit. Fix: teach
// the join/add_troop capacity checks about hero slots 8..10 and keep
// blockslot-private data slots invisible to both placement scans.
//
// CW SITE SET ≠ darkside SET (census §6 — DS form does NOT port 1:1):
//   J1 imm  0x498F1C   add_troop place push-7 -> 10 (add_troop_place; the
//        target army is STATICALLY the hero — sole caller chain
//        Obj.add_troop shell -> core, core starts with the getter chain —
//        so a bare imm passes the owner-gating bar, DS J1 rationale).
//   J2 E9   0x4483F3   join place push-7 -> owner-gated 10/7 (join_place;
//        DirectObj MODE — a3 IS the HERO ENTITY, proven by the game's own
//        function tail (disassembly lines 129212-129216): `mov eax,world_root_slot /
//        mov ecx,[eax+14h] / push ecx / call army_slot_writer / cmp
//        [esp+114h+arg_4],eax` — a direct numeric compare of a3 against
//        the same chain (census §3.3; the DS round-1 ArmyOwner-on-a3
//        mistake must NOT be repeated here — B3 guard).
//   FG E9   0x4B7072   fit BOUND gate — CW-ONLY fifth site (census §1:
//        kb.exe fit hero_capacity_check has NO bound parameter; `cmp edi,7` is
//        hardcoded in its loop-tail and the function is shared by the
//        hero AND non-hero join faces, so the bound decision must live
//        INSIDE fit: ArmyOwner MODE on the scan army's owner field
//        ([army+0x10], census §3.2 — army_entity_writer writes the entity ptr
//        there; the join/add_troop temp armies get owner = a3/hero).
//        Non-hero match -> bound 7 = byte-equivalent vanilla behavior.
//   FM E9   0x4B7005   fit loop-head blockslot mask (skip = pretend
//        claimed -> continue; masks empty-record AND same-name stacking).
//   PM E9   0x4B7154   place loop-head blockslot mask. Guarded by the
//        bound param ([ebp+10h] <= 7 -> never mask), so every vanilla-bound
//        scan is byte-equivalent vanilla (DS J3 rule).
//   AG imm  0x4B6FCD   fit claimed-buffer alloca size 8 -> 0x10. HARD
//        guard (census §5 W3 capacity note): bound 10 writes claimed[9]
//        = [buffer+9] — past the 8-byte buffer that lands ON the pushed
//        EDI slot (hero_capacity_check prologue: sub esp,14h + 3 pushes + alloca)
//        -> pop-edi corruption. 16B buffer keeps idx<=9 in bounds.
//   AI      0x4B6FDF   claimed zero-init extension (15B in-place rewrite,
//        SAME LENGTH). The vanilla init zeroes bytes 0..6 only (the
//        compiler sized it to bound 7); with bound 10 bytes 7..9 would be
//        read as claimed-flags uninitialized -> random phantom claims.
//        New form zeroes bytes 0..9 via dword/dword/word stores (EAX=0).
//   J4: NOT PORTED — Logic.hero_have_free_slots has NO twin in kb.exe
//        (171MB string census = 0 hits, census §1/W5): the DS J4 function
//        surface does not exist; there is no fourth imm.
//   F2/B2:  NOT PORTED — census §4 static verdict: unported_capacity_check (the
//        apply-k-then-clear-to-10 twin) has exactly ONE non-recursive
//        caller, a debug-gated input hotkey path — no battle-end/transfer
//        carrier. CW is immune by absence (its own vanilla clamps at 5,
//        even stricter — but no producer path exists). Runtime acceptance
//        must still include the "8..10 survive a battle" step (prd R3).
//
// ONE all-or-nothing set (J1/J2/FG/FM/PM/AG/AI — 7 write sites): the
// add_troop imm alone does NOT close the symptom (fit's internal bound
// still says 7 -> dialog pops before place ever runs), and a fit/place
// bound mismatch would hand the join flows inconsistent answers (DS §J2
// pairing rule; CW fit is shared so the pairing is enforced by ONE set).
// Fail-closed everywhere: any verify mismatch or write failure => every
// site vanilla bytes (written sites roll back to their CAPTURED originals,
// never guessed values); join flow keeps vanilla 7.
//
// GATE: ini joincapacity=1 AND slots>2 (darkside convention: only the
// extended reserve makes 8..10 meaningful; slots<=2 stays vanilla-exact).
// joincapacity=0 => the installer branch is never entered => zero bytes
// written, zero behavior change (BUG-9 new-key rule: repo/deploy default
// keeps current behavior).
//
// Mask mapping (DS-proven): blockslot token N (reserve DISPLAY slot,
// divide_(N+5) relation) -> DATA slot N+5 -> 0-based scan bit N+4.
// Deployed blockslot=3 -> bit 7 -> scan idx 7 = data slot 8. Tokens 6..10
// are outside display range -> NOTE, never mapped. blockslot=0 => mask 0
// => structurally inert (FM/PM replays byte-equivalent vanilla).
//
// Hero identity (census §3, CW constants — DS chain NEVER reused):
//   root global world_root_slot, getter army_slot_writer MAIN path inlined:
//   G = *root; v1 = *(G+0x28704); mid = *(v1+0x80); hero = *(mid+0x6C)
//   (disassembly lines 655497-655502, re-verified vs the on-disk image
//   `A1 24 3F BA 01 / 8B 80 04 87 02 00 / ... / 8B 88 80 00 00 00 /
//   8B 41 6C` — every hop NULL-checked, SEH fail-soft). The fallback
//   var-table "@hero" branch is NOT needed (plugin replicates the main
//   path only, census §3.1).
//   last-good cache: refreshed on every SUCCESSFUL resolution; used only
//   on chain failure (30s freshness, PURE numeric pointer-equality, the
//   cached pointer is NEVER dereferenced — DS F2 v2.1 round-2 design).
// ====================================================================

static const int  kIdentChainOk       = 1,  // hero pointer resolved
                  kIdentOwnerMatch    = 2,  // subject == hero (live OR cache)
                  kIdentCacheHit      = 4,  // match came from the last-good cache
                  kIdentModeArmyOwner = 0,  // subject = [cand+0x10] (fit gates)
                  kIdentModeDirectObj = 1;  // subject = cand itself (J2)

// Absolute runtime address of the game root global world_root_slot
// (installer writes it BEFORE any E9 lands — rule 9).
static DWORD g_heroRootAddr = 0;
static volatile DWORD     g_heroCache     = 0;   // last resolved hero ptr
static volatile ULONGLONG g_heroCacheTick = 0;   // GetTickCount64 at refresh
static const ULONGLONG    kHeroCacheFreshMs = 30000;
static const ULONGLONG    kJLogWinMs        = 2000;

// One implementation, two identity modes (DS b396b67 framework, CW chain
// constants). outSubject/outHero receive decision values for the [J2G]
// log; outCandAt10 is the DirectObj-only CROSS-CHECK read of [cand+0x10]
// — runs AFTER the decision is final, in its own guarded block, and can
// NEVER influence ident/bound (evidence column, DS round-2 lesson).
static int HeroIdentIsHero(int mode, DWORD cand, DWORD* outSubject,
                           DWORD* outHero, DWORD* outCandAt10) {
    // volatile: values captured before a faulting read must survive the
    // __except unwind (memory backing is mandatory for the post-block
    // cache-fallback compare — registers get restored on unwind).
    volatile DWORD subject = 0;
    volatile DWORD hero    = 0;
    int ident = 0;
    __try {
        // ArmyOwner: read the RAW owner BEFORE and independent of the
        // hero chain (a chain failure still has the real [army+0x10] for
        // the cache fallback). DirectObj: the candidate IS the subject —
        // pure numeric, no dereference, cannot fault.
        if (mode == kIdentModeArmyOwner) {
            if (cand)
                subject = *(DWORD*)(cand + 0x10);   // army owner field (census §3.2)
        } else {
            subject = cand;
        }
        if (g_heroRootAddr) {
            DWORD G = *(DWORD*)g_heroRootAddr;
            if (G) {
                DWORD v1 = *(DWORD*)(G + 0x28704);   // CW hop 1 (DS 0x846C0 NEVER reused)
                if (v1) {
                    DWORD mid = *(DWORD*)(v1 + 0x80); // CW hop 2 (DS 0x8C NEVER reused)
                    if (mid) {
                        hero = *(DWORD*)(mid + 0x6C); // CW hop 3 (same value as DS — census §3.1 coincidence note)
                        if (hero) {
                            g_heroCache     = hero;   // refresh last-good (KUSD tick read, not a syscall)
                            g_heroCacheTick = GetTickCount64();
                            ident |= kIdentChainOk;
                            if (subject == hero)
                                ident |= kIdentOwnerMatch;
                        }
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // No ident bits gained: J2/FG fail-CLOSED to 7 (= current join
        // behavior); subject/hero keep the volatile-captured pre-fault
        // values for the cache-fallback compare below and for the log.
    }
    // Last-good cache fallback (DS v2.1 round-2: the transition window
    // where the object graph is transiently unresolvable). PURE numeric
    // compare — the cached pointer is NEVER dereferenced. Short-circuit
    // order keeps the common (chain-resolved) path at zero extra cost;
    // GetTickCount64 last; unsigned subtraction is wrap-safe and a torn/
    // future tick reads huge -> fail closed to vanilla.
    if (!(ident & kIdentChainOk) && subject && g_heroCache &&
        subject == (DWORD)g_heroCache &&
        (GetTickCount64() - g_heroCacheTick) < kHeroCacheFreshMs) {
        ident |= kIdentOwnerMatch | kIdentCacheHit;
    }
    if (outSubject) *outSubject = subject;
    if (outHero)    *outHero    = hero;
    if (outCandAt10) {
        *outCandAt10 = 0;
        if (mode == kIdentModeDirectObj && cand) {
            __try { *outCandAt10 = *(DWORD*)(cand + 0x10); }
            __except (EXCEPTION_EXECUTE_HANDLER) { *outCandAt10 = 0; }
        }
    }
    return ident;
}

// FG bound: hero-owned scan army -> 10, anything else (chain/fault/mismatch
// included) -> 7. 7 IS the vanilla join bound in CW (unlike the DS F2
// direction where vanilla was 10 and the gate fail-OPENED) — the join
// analog fail-CLOSES (census §6.2, prd R4: fail-closed->7).
static int __stdcall FitGateSelectBound(DWORD army) {
    int ident = HeroIdentIsHero(kIdentModeArmyOwner, army, NULL, NULL, NULL);
    return (ident & kIdentOwnerMatch) ? 10 : 7;
}

// J2 bound: a3 = target HERO ENTITY (DirectObj — see the census §3.3
// function-tail proof in the feature header). Inverted-vs-F2 bound:
// hero -> 10 (8..10 joinable), any other target -> 7. Click-frequency,
// so one throttled [J2G] line per distinct (cand, ident) inside ~2s —
// ident fully determines the bound, so the dedup key covers it.
// candAt10 is the cross-check column that made the DS round-2 verdict
// adjudicable from ONE repro (never an input to the decision).
static int __stdcall JoinSelectBound(DWORD cand) {
    DWORD subject = 0, hero = 0, at10 = 0;
    int ident = HeroIdentIsHero(kIdentModeDirectObj, cand, &subject, &hero, &at10);
    int bound = (ident & kIdentOwnerMatch) ? 10 : 7;
    {
        static DWORD     s_lastCand  = 0;
        static int       s_lastIdent = -1;
        static ULONGLONG s_lastTick  = 0;
        ULONGLONG now = GetTickCount64();
        if (s_lastCand != cand || s_lastIdent != ident ||
            (now - s_lastTick) >= kJLogWinMs) {
            s_lastCand = cand; s_lastIdent = ident; s_lastTick = now;
            KBLog("[J2G] cand=%08X hero=%08X candAt10=%08X bound=%d%s",
                cand, hero, at10, bound,
                (ident & kIdentCacheHit)   ? " CACHEMATCH"
              : (ident & kIdentOwnerMatch) ? " MATCH"
              : (ident & kIdentChainOk)    ? " NOHERO"
                                           : " CHAINFAIL");
        }
    }
    (void)subject;
    return bound;
}

// ---- J3 mask global + slot-skip predicates --------------------------
// bit i = DATA slot i+1 is blockslot-private (0-based scan index; both
// placement scans count slots from 0 at the head: fit EDI / place EBX,
// slot ptr = army+0x1C+8*idx). Mapping = darkside-proven: ini token N =
// reserve DISPLAY slot -> DATA slot N+5 -> bit(N+4). blockslot=0 ->
// mask 0 -> stubs structurally inert.
static DWORD g_joinMaskBits = 0;

// FM predicate (CW fit has NO bound parameter — the bound decision is the
// FG gate's own hero answer, so the mask guard IS the same identity):
// non-hero scan (the bound stays 7 anyway) -> never mask; hero scan ->
// mask bit(idx) skips the slot (loop head => empty-record AND same-name
// stacking both excluded, DS J3 ruling).
static DWORD     g_j3fLogKey  = 0xFFFFFFFF;   // never matches idx <= 9
static ULONGLONG g_j3fLogTick = 0;
static int __stdcall FitSlotMasked(DWORD idx, DWORD army) {
    if (idx > 9) return 0;                    // struct ceiling (10 slots)
    if (!((g_joinMaskBits >> idx) & 1)) return 0;
    int ident = HeroIdentIsHero(kIdentModeArmyOwner, army, NULL, NULL, NULL);
    if (!(ident & kIdentOwnerMatch)) return 0; // vanilla-bound scan keeps byte-equiv behavior
    {
        ULONGLONG now = GetTickCount64();
        if (g_j3fLogKey != idx || (now - g_j3fLogTick) >= kJLogWinMs) {
            g_j3fLogKey = idx; g_j3fLogTick = now;
            KBLog("[J3] join fit scan skips blocked data slot %lu (mask=%08X)",
                idx + 1, g_joinMaskBits);
        }
    }
    return 1;
}

// PM predicate: place HAS the bound parameter — DS J3 rule verbatim:
// (int)bound <= 7 (every vanilla-bound scan, cur_to_src, event replay,
// future callers) -> mask NEVER applies -> byte-equivalent vanilla.
static DWORD     g_j3pLogKey  = 0xFFFFFFFF;
static ULONGLONG g_j3pLogTick = 0;
static int __stdcall J3SlotMasked(DWORD idx, DWORD bound) {
    if ((INT32)bound <= 7) return 0;
    if (idx > 9) return 0;
    if (!((g_joinMaskBits >> idx) & 1)) return 0;
    {
        ULONGLONG now = GetTickCount64();
        if (g_j3pLogKey != idx || (now - g_j3pLogTick) >= kJLogWinMs) {
            g_j3pLogKey = idx; g_j3pLogTick = now;
            KBLog("[J3] join place scan skips blocked data slot %lu (bound=%d mask=%08X)",
                idx + 1, (int)(INT32)bound, g_joinMaskBits);
        }
    }
    return 1;
}

// Rule-9 targets (installer writes ALL before ANY E9 lands — a stub may
// execute the instant its JMP lands; a BSS-zero here would be `jmp 0`).
static DWORD g_j2PlaceRejoin  = 0;   // 0x4483F9 (push edx after the covered lea)
static DWORD g_fitGateLoop    = 0;   // 0x4B7005 (fit loop head — jl taken)
static DWORD g_fitGateExit    = 0;   // 0x4B7077 (fit loop exit — test eax,eax)
static DWORD g_fitMaskRejoin  = 0;   // 0x4B700B (mov edx,[ebx] — unclaimed body)
static DWORD g_fitMaskNext    = 0;   // 0x4B706E (continue: inc edi/add ebx,8/bound)
static DWORD g_placeMaskRejoin = 0;  // 0x4B715F (first-empty record block)
static DWORD g_placeMaskName   = 0;  // 0x4B716A (same-name compare body)
static DWORD g_placeMaskNext   = 0;  // 0x4B71A6 (continue: inc ebx/add edi,8/reloads)

// ---- stubs (entered via E9 jmp only, exit via jmp — rule-8 exempt; ----
// ---- every ESP delta below was walked line-by-line from the disassembly     ----
// ---- esp-rebase listing AND re-derived from the on-disk image; the  ----
// ---- dumpbin obj reconciliation after build is the closure step the  ----
// ---- DS check round proved mandatory (its three hand-transcription   ----
// ---- errata all survived label walks).                               ----

// J2 — join_place place call, replaces `push 7 / lea edx,[esp+34h]`
// @0x4483F3 (6B window: E9 + 1 NOP, rejoin 0x4483F9).
// Site ESP E; two `push 1` already executed (E = B-8 where B is the ESP
// of disassembly's stable [esp+114h+...] display). a3 (target HERO entity,
// arg_4) = [B+11Ch] = [E+124h] — AFTER the push eax below (ESP=E-4) the
// operand is [esp+128h]. EAX is LIVE (a5 dry-run flag, `mov eax,
// [esp+124h]` @0x4483E8, pushed @0x4483FA); ECX dead (`mov ecx,esi`
// @0x4483FB redefines), EDX overwritten by the replayed lea. Flags dead
// (no jcc before the call).
static void __declspec(naked) Stub_J2PlaceGate(void) {
    __asm {
        push eax                    // [E-4] live a5 save
        push dword ptr [esp+128h]   // [E-8] arg0 = a3 (hero entity)
        call JoinSelectBound        // __stdcall(1) ret 4 -> ESP=E-4, EAX=bound
        xchg [esp], eax             // [E-4] = bound (the push-7 slot itself);
                                    // EAX = a5 restored
        lea  edx, [esp+34h]         // replay of the covered lea at the SAME
                                    // ESP depth the original executed it at
        jmp  dword ptr [g_j2PlaceRejoin]   // -> 0x4483F9 push edx (ESP=E-4 ✓)
    }
}

// FG — hero_capacity_check loop-tail bound, replaces `cmp edi,7 / jl fit_loop_tail`
// @0x4B7072 (exactly 5B -> bare E9, loop rejoin 0x4B7005 / exit rejoin
// 0x4B7077).
// Site ESP E; EDI=0-based idx (inc'ed + add ebx,8 already executed),
// ECX=claimed buffer base (reloaded by every path into the tail),
// EAX=[ebp-8] first-empty tracker (LIVE at the exit `test eax,eax` and
// at the loop body's `test eax,eax`), EBX=slot ptr (callee-saved across
// the stdcall helper). Army = [ebp-10h]-0x1C (var_10 holds the slot-1
// pointer; `add edi,1Ch; mov [ebp-10h],edi` @0x4B6FF1). EDX/flags free
// (jl consumed, body/head re-derive).
static void __declspec(naked) Stub_FitBoundGate(void) {
    __asm {
        push ecx                    // [E-4]
        push edx                    // [E-8]
        push eax                    // [E-12] first-empty tracker (live)
        mov  edx, [ebp-10h]         // slot1 ptr
        sub  edx, 1Ch               // army
        push edx                    // [E-16] arg0
        call FitGateSelectBound     // __stdcall(1) ret 4 -> ESP=E-12, EAX=bound
        xchg [esp], eax             // EAX = tracker restored, [E-12] = bound
        pop  ecx                    // ECX = bound
        pop  edx                    // EDX restored (hygiene)
        add  esp, 4                 // discard dead ecx slot -> ESP=E
        cmp  edi, ecx               // idx vs runtime bound (7 = vanilla)
        mov  ecx, [ebp-0Ch]         // claimed base restored (mov = flag-neutral)
        jl   short fbg_loop
        jmp  dword ptr [g_fitGateExit]    // -> 0x4B7077 test eax,eax
    fbg_loop:
        jmp  dword ptr [g_fitGateLoop]    // -> 0x4B7005 loop head
    }
}

// FM — hero_capacity_check loop head, replaces `cmp byte ptr [edi+ecx],0 /
// jnz fit_loop_branch` @0x4B7005 (6B: E9 + 1 NOP, rejoin 0x4B700B).
// ECX (claimed base) and EAX ([ebp-8]) are live into the body AND into
// the continue tail; ECX lives across the original jl loop-back, so the
// skip exit must deliver ECX=claimed / EAX=tracker (both frame-reloadable
// — [ebp-0Ch]/[ebp-8] hold exactly these values on every path that
// reaches this head). EDX dead (body `mov edx,[ebx]` @0x4B700B).
static void __declspec(naked) Stub_FitMaskHead(void) {
    __asm {
        push eax                    // [E-4]
        push ecx                    // [E-8]
        mov  eax, [ebp-10h]
        sub  eax, 1Ch               // army
        push eax                    // [E-12] arg1 = army
        push edi                    // [E-16] arg0 = idx
        call FitSlotMasked          // __stdcall(2) ret 8 -> ESP=E-8, EAX=1/0
        mov  edx, eax               // result to dead EDX
        add  esp, 4                 // discard claimed slot -> ESP=E-4
        pop  eax                    // tracker restored -> ESP=E
        mov  ecx, [ebp-0Ch]         // claimed base (frame reload == push slot)
        test edx, edx
        jnz  short fmk_skip
        cmp  byte ptr [edi+ecx], 0  // replay (SIB role differs from the DS
        jnz  short fmk_skip         // 37-form: CW compiles [edi+ecx] = 0F)
        jmp  dword ptr [g_fitMaskRejoin]  // -> 0x4B700B unclaimed body
    fmk_skip:
        jmp  dword ptr [g_fitMaskNext]    // -> 0x4B706E continue
    }
}

// PM — slot_place_check loop head, replaces `mov eax,[edi] / test eax,eax /
// jz place_null_check_label / cmp dword ptr [eax],0 / jnz place_nonzero_label` @0x4B7154
// (11B: E9 + 6 NOP; three exits == the original's three fall/jump edges).
// EAX is DEAD at the head (the window's first instruction rewrites it);
// ECX (unit name ptr) and EDX are live into the name body (cmp eax,ecx /
// the body's edx reads) -> save/restore; EBX=idx / EDI=slot ptr / ESI=
// army are callee-saved (the continue block also self-reloads ESI/ECX).
// Bound param = [ebp+10h] (disassembly arg_8; `cmp ebx,[ebp+10h]` @0x4B71AA).
static void __declspec(naked) Stub_PlaceMaskHead(void) {
    __asm {
        push ecx                    // [E-4]
        push edx                    // [E-8]
        mov  edx, [ebp+10h]         // bound (a5)
        push edx                    // [E-12] arg1
        push ebx                    // [E-16] arg0 = 0-based idx
        call J3SlotMasked           // __stdcall(2) ret 8 -> ESP=E-8, EAX=1/0
        pop  edx                    // restored
        pop  ecx                    // restored -> ESP=E
        cmp  eax, 1
        je   short pmk_skip
        mov  eax, [edi]             // replay of the covered 11 bytes,
        test eax, eax               // three exits:
        jz   short pmk_rejoin
        cmp  dword ptr [eax], 0
        jnz  short pmk_name
    pmk_rejoin:
        jmp  dword ptr [g_placeMaskRejoin]  // -> 0x4B715F record block
    pmk_name:
        jmp  dword ptr [g_placeMaskName]    // -> 0x4B716A same-name body
    pmk_skip:
        jmp  dword ptr [g_placeMaskNext]    // -> 0x4B71A6 continue
    }
}

// ---- byte windows (CW-self-sourced: disassembly .asm line re-encode + loc_     ----
// ---- label walk ±0 + 2026-09-14 on-disk PE .text memcmp; the runtime   ----
// ---- probe-first below stays the final arbiter — kb.exe on-disk and    ----
// ---- live image agree for these sites (all windows MATCHed the disk    ----
// ---- image this session), but a divergent exe must never be force-     ----
// ---- written. Census errata caught here vs cw-join-capacity-census.md  ----
// ---- §5: W-FM actual bytes are 80 3C 0F 00 (census printed 39 — a SIB  ----
// ---- base/index transcription miss, the exact DS J3a-class trap) and   ----
// ---- W-PM's taken-jnz disp is 0x0B (census printed 09 — its own        ----
// ---- place_nonzero_label label requires 0x4B715F+0x0B; the DS lesson repeated).  ----
// ---- The J2 a3 disp is [E+124h] via a fresh esp-rebase walk (census    ----
// ---- estimated 0x120 and flagged dumpbin re-verification — done).      ----

static const BYTE kExpJ1W1[22] = {   // add_troop_place (add_troop core) place push-7 @0x498F17
    0x6A, 0x01, 0x6A, 0x01, 0x6A, 0x07, 0x8D, 0x54, 0x24, 0x34, 0x52,
    0x6A, 0x00, 0x8D, 0x4C, 0x24, 0x48, 0xE8, 0x83, 0xE1, 0x01, 0x00
};
static const BYTE kExpJ1PreJz[6] = { // fit-fail branch before W1 @0x498F11
    0x0F, 0x84, 0x0E, 0x04, 0x00, 0x00
};
static const BYTE kExpJ2W2[19] = {   // join_place (join core) place push-7 @0x4483EF
    0x6A, 0x01, 0x6A, 0x01, 0x6A, 0x07, 0x8D, 0x54, 0x24, 0x34, 0x52,
    0x50, 0x8B, 0xCE, 0xE8, 0xAE, 0xEC, 0x06, 0x00
};
static const BYTE kExpJ2PreJz[6] = { // fit-fail (usentm block) branch @0x4483E2
    0x0F, 0x84, 0xDA, 0x00, 0x00, 0x00
};
static const BYTE kExpFitHead[6] = { // hero_capacity_check loop head @0x4B7005
    0x80, 0x3C, 0x0F, 0x00, 0x75, 0x63
};
static const BYTE kExpFitTail[13] = { // hero_capacity_check loop tail @0x4B706E
    0x47, 0x83, 0xC3, 0x08, 0x83, 0xFF, 0x07, 0x7C, 0x8E, 0x85, 0xC0, 0x7C, 0x27
};
static const BYTE kExpFitAlloca[13] = { // claimed buffer alloc @0x4B6FCC
    // mov eax,8 / mov [ebp-14h],esi / call __alloca (the middle store was
    // missing in a first transcription — caught by source-vs-disk memcmp;
    // the imm byte targeted for AG stays at window index 1 = 0x4B6FCD).
    0xB8, 0x08, 0x00, 0x00, 0x00, 0x89, 0x75, 0xEC, 0xE8, 0x27, 0x9A, 0x3A, 0x00
};
static const BYTE kExpClaimInit[15] = { // claimed zero-init @0x4B6FDF
    0x89, 0x01, 0x66, 0x89, 0x41, 0x04, 0x89, 0x4D, 0xF4, 0x88, 0x41, 0x06,
    0x89, 0x45, 0xFC
};
// Replacement (SAME 15-byte length, 0x4B6FDF..0x4B6FED exactly — the
// `jle fit_bound_label` @0x4B6FEE right behind the window must stay aligned):
//   mov [ecx],eax (2) / mov [ecx+4],eax (3) / mov word [ecx+8],ax (4)
//   / mov [ebp-0Ch],ecx (3) / mov [ebp-4],eax (3) = 15B, zeroes claimed
//   bytes 0..9 (EAX=0 from the `xor eax,eax` @0x4B6FD9; every store is
//   flag-neutral so the `cmp esi,eax` @0x4B6FDB still feeds the jle).
// Vanilla form zeroed 0..6 (compiler-sized for bound 7); with the FG gate
// answering 10 for hero scans, bytes 7..9 read as claimed flags MUST be
// zeroed here or phantom claims appear (random "no place" flips).
static const BYTE kPatClaimInit[15] = {
    0x89, 0x01, 0x89, 0x41, 0x04, 0x66, 0x89, 0x41, 0x08, 0x89, 0x4D, 0xF4,
    0x89, 0x45, 0xFC
};
static const BYTE kExpPlaceHead[11] = { // slot_place_check loop head @0x4B7154
    0x8B, 0x07, 0x85, 0xC0, 0x74, 0x05, 0x83, 0x38, 0x00, 0x75, 0x0B
};

// Window verify with the extended actual-dump (LogSiteMismatch covers the
// first 16 bytes; windows here are up to 22B) — DS :1012-1023 shape.
static bool VerifyWindowBytes(const char* tag, BYTE* at, const BYTE* exp, int len) {
    if (memcmp(at, exp, len) == 0) return true;
    LogSiteMismatch(tag, at, exp, len < 16 ? len : 16);
    if (len > 16) {
        char tail[3 * 32] = { 0 };
        int pos = 0;
        BYTE actual[24];
        memcpy(actual, at, len < (int)sizeof(actual) ? len : (int)sizeof(actual));
        for (int i = 16; i < len && pos < (int)sizeof(tail) - 4; i++)
            pos += sprintf_s(tail + pos, sizeof(tail) - pos, "%02X ", actual[i]);
        KBLog("reserveutil: %s actual[%d..%d]=%s", tag, 16, len - 1, tail);
    }
    return false;
}

// rel32 / rel8 walk-closure checks (DS :1029-1052 shape): decode
// target = (at+nextOff) + disp and require the doc's loc_ image address — pins
// windows against off-by-one/shifted matches.
static bool CheckRel32(const char* tag, BYTE* at, int dispOff, int nextOff,
                       DWORD wantVA, BYTE* hostBase) {
    DWORD disp = 0;
    memcpy(&disp, at + dispOff, 4);
    BYTE* tgt  = at + nextOff + (INT32)disp;
    BYTE* want = hostBase + (wantVA - 0x400000);
    if (tgt != want) {
        KBLog("reserveutil: %s rel32 target mismatch (got 0x%08X, want 0x%08X), abort",
            tag, (DWORD)(DWORD_PTR)tgt, (DWORD)(DWORD_PTR)want);
        return false;
    }
    return true;
}
static bool CheckRel8(const char* tag, BYTE* at, int relOff, int nextOff,
                      DWORD wantVA, BYTE* hostBase) {
    BYTE* tgt  = at + nextOff + (INT8)at[relOff];
    BYTE* want = hostBase + (wantVA - 0x400000);
    if (tgt != want) {
        KBLog("reserveutil: %s rel8 target mismatch (got 0x%08X, want 0x%08X), abort",
            tag, (DWORD)(DWORD_PTR)tgt, (DWORD)(DWORD_PTR)want);
        return false;
    }
    return true;
}

// E9 rel32 + (cover-5) x 0x90 NOP pad, single VirtualProtect pass.
static bool WriteE9Pad(BYTE* at, int cover, void* target) {
    BYTE buf[16];
    if (cover < 5 || cover > (int)sizeof(buf)) return false;
    buf[0] = 0xE9;
    DWORD rel = (DWORD)((BYTE*)target - (at + 5));
    memcpy(buf + 1, &rel, 4);
    memset(buf + 5, 0x90, cover - 5);
    DWORD old = 0;
    if (!VirtualProtect(at, cover, PAGE_EXECUTE_READWRITE, &old)) return false;
    memcpy(at, buf, cover);
    VirtualProtect(at, cover, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, cover);
    return true;
}
// Rollback of a site to its saved original bytes (write-phase
// all-or-nothing, spec §"全有全无只做了验签阶段").
static void RestoreBytes(BYTE* at, const BYTE* orig, int len) {
    DWORD old = 0;
    if (VirtualProtect(at, len, PAGE_EXECUTE_READWRITE, &old)) {
        memcpy(at, orig, len);
        VirtualProtect(at, len, old, &old);
        FlushInstructionCache(GetCurrentProcess(), at, len);
    }
}

// ---- installer: ONE all-or-nothing set, verify-all then write-all ----
static bool InstallJoinPatches(BYTE* hostBase) {
    // blockslot tokens (reserve DISPLAY slots 1..5, divide_(k+5) relation)
    // -> join mask bits (0-based data-slot scan indices). Tokens 6..10 are
    // out of display range — never mapped, loud NOTE (DS :1438-1453 form).
    DWORD mask = 0;
    char blocked[64] = {0};
    int  pos = 0;
    for (int k = 1; k <= 5; k++) {
        if (!g_blockSlots[k]) continue;
        mask |= 1u << (k + 4);
        pos += sprintf_s(blocked + pos, sizeof(blocked) - pos, "%s%d",
            pos ? "," : "", k + 5);
    }
    for (int k = 6; k <= 10; k++)
        if (g_blockSlots[k])
            KBLog("reserveutil: NOTE blockslot token %d is outside display-slot range 1..5 — ignored by the join mask", k);
    // g_joinMaskBits is committed AFTER verification (see below) — a verify
    // failure returns with zero global state touched; the first stub that
    // could read it lands only in write phase 5, so ordering vs the E9s
    // (rule 9) still holds.

    // Site addresses.
    BYTE* pJ1  = hostBase + (0x498F17 - 0x400000); // W1 window (imm byte +5)
    BYTE* pJ2  = hostBase + (0x4483F3 - 0x400000); // E9 site (inside W2 @+4)
    BYTE* pFg  = hostBase + (0x4B7072 - 0x400000); // fit tail E9 (inside W-Fg @+4)
    BYTE* pFm  = hostBase + (0x4B7005 - 0x400000); // fit head E9
    BYTE* pPm  = hostBase + (0x4B7154 - 0x400000); // place head E9
    BYTE* pAg  = hostBase + (0x4B6FCD - 0x400000); // alloca imm byte (inside W-Ag @+1)
    BYTE* pAi  = hostBase + (0x4B6FDF - 0x400000); // claimed init rewrite

    // --- Phase 1: verify ALL windows + rel closures before writing ANY ---
    BYTE* pw2 = hostBase + (0x4483EF - 0x400000);
    BYTE* pjz2 = hostBase + (0x4483E2 - 0x400000);
    BYTE* pjz1 = hostBase + (0x498F11 - 0x400000);
    BYTE* pAgW = hostBase + (0x4B6FCC - 0x400000);
    if (!VerifyWindowBytes("J1 add_troop place push-7 (W1)", pJ1, kExpJ1W1,
            (int)sizeof(kExpJ1W1))) return false;
    if (!CheckRel32("J1 place-call", pJ1, 0x12, 0x16, 0x4B70B0, hostBase)) return false;
    if (!VerifyWindowBytes("J1 fit-fail jz (pre-W1)", pjz1, kExpJ1PreJz,
            (int)sizeof(kExpJ1PreJz))) return false;
    if (!CheckRel32("J1 fit-fail-jz", pjz1, 2, 6, 0x499325, hostBase)) return false;
    if (!VerifyWindowBytes("J2 join place push-7 (W2)", pw2, kExpJ2W2,
            (int)sizeof(kExpJ2W2))) return false;
    if (!CheckRel32("J2 place-call", pw2, 0x0F, 0x13, 0x4B70B0, hostBase)) return false;
    if (!VerifyWindowBytes("J2 fit-fail jz (pre-W2)", pjz2, kExpJ2PreJz,
            (int)sizeof(kExpJ2PreJz))) return false;
    if (!CheckRel32("J2 fit-fail-jz", pjz2, 2, 6, 0x4484C2, hostBase)) return false;
    BYTE* pFmW = pFm;
    if (!VerifyWindowBytes("fit loop-head (FM window)", pFmW, kExpFitHead,
            (int)sizeof(kExpFitHead))) return false;
    if (!CheckRel8("FM claimed-jnz", pFmW, 5, 6, 0x4B706E, hostBase)) return false;
    BYTE* pFgW = hostBase + (0x4B706E - 0x400000);
    if (!VerifyWindowBytes("fit loop-tail (FG window)", pFgW, kExpFitTail,
            (int)sizeof(kExpFitTail))) return false;
    if (!CheckRel8("FG bound-jl", pFgW, 8, 9, 0x4B7005, hostBase)) return false;
    if (!CheckRel8("FG tracker-jl", pFgW, 12, 13, 0x4B70A2, hostBase)) return false;
    if (!VerifyWindowBytes("fit claimed alloca (AG window)", pAgW, kExpFitAlloca,
            (int)sizeof(kExpFitAlloca))) return false;
    if (!VerifyWindowBytes("fit claimed init (AI window)", pAi, kExpClaimInit,
            (int)sizeof(kExpClaimInit))) return false;
    if (!VerifyWindowBytes("place loop-head (PM window)", pPm, kExpPlaceHead,
            (int)sizeof(kExpPlaceHead))) return false;
    if (!CheckRel8("PM empty-jz", pPm, 5, 6, 0x4B715F, hostBase)) return false;
    if (!CheckRel8("PM taken-jnz", pPm, 10, 11, 0x4B716A, hostBase)) return false;

    // Capture originals for the write-phase rollback (verify passed, so
    // these equal the expected bytes — captured anyway, never guessed).
    BYTE origJ1[22], origJ2[19], origFg[13], origFm[6], origPm[11],
         origAg[13], origAi[15];
    memcpy(origJ1, pJ1, sizeof(origJ1));
    memcpy(origJ2, pw2, sizeof(origJ2));
    memcpy(origFg, pFgW, sizeof(origFg));
    memcpy(origFm, pFm, sizeof(origFm));
    memcpy(origPm, pPm, sizeof(origPm));
    memcpy(origAg, pAgW, sizeof(origAg));
    memcpy(origAi, pAi, sizeof(origAi));

    // --- Rule 9: identity root + mask + every rejoin target BEFORE any
    // E9 lands (a stub may execute the instant its JMP lands). ---
    g_joinMaskBits    = mask;
    g_heroRootAddr  = (DWORD)(DWORD_PTR)(hostBase + (0x1BA3F24 - 0x400000));
    g_j2PlaceRejoin = (DWORD)(DWORD_PTR)(pJ2 + 6);              // 0x4483F9
    g_fitGateLoop   = (DWORD)(DWORD_PTR)(hostBase + (0x4B7005 - 0x400000));
    g_fitGateExit   = (DWORD)(DWORD_PTR)(hostBase + (0x4B7077 - 0x400000));
    g_fitMaskRejoin = (DWORD)(DWORD_PTR)(pFm + 6);              // 0x4B700B
    g_fitMaskNext   = (DWORD)(DWORD_PTR)(hostBase + (0x4B706E - 0x400000));
    g_placeMaskRejoin = (DWORD)(DWORD_PTR)(pPm + 11);           // 0x4B715F
    g_placeMaskName   = (DWORD)(DWORD_PTR)(hostBase + (0x4B716A - 0x400000));
    g_placeMaskNext   = (DWORD)(DWORD_PTR)(hostBase + (0x4B71A6 - 0x400000));

    KBLog("reserveutil: join-capacity arming (slots=%d>2, blockslot mask=%08X, join placement skips data slots [%s])",
        g_slots, mask, pos ? blocked : "none");

    // --- Phase 2: write ALL (order imm -> guard sites -> gate -> masks
    // -> J2; every failure restores every already-written site to its
    // CAPTURED original and returns false — all-or-nothing, spec §"全有
    // 全无只做了验签阶段" closure). Rollback is reverse write order; each
    // RestoreBytes writes the captured original bytes AT the address they
    // were captured from (offsets into the window arrays, never guesses).
    // ---
    int written = 0;   // 1=J1 imm 2=AG imm 3=AI 4=FG 5=FM 6=PM 7=J2
    #define JOIN_ROLLBACK_ALL() do { \
        if (written >= 7) RestoreBytes(pJ2, origJ2 + 4, 6); \
        if (written >= 6) RestoreBytes(pPm, origPm, (int)sizeof(origPm)); \
        if (written >= 5) RestoreBytes(pFm, origFm, (int)sizeof(origFm)); \
        if (written >= 4) RestoreBytes(pFg, origFg + 4, 5); \
        if (written >= 3) RestoreBytes(pAi, origAi, (int)sizeof(origAi)); \
        if (written >= 2) RestoreBytes(pAg, origAg + 1, 1); \
        if (written >= 1) RestoreBytes(pJ1 + 5, origJ1 + 5, 1); \
        g_joinMaskBits = 0; \
        KBLog("reserveutil: join-capacity ROLLED BACK (write failure) — every site vanilla bytes, join keeps vanilla 7"); \
    } while (0)

    // 1) J1 imm byte 07 -> 0A @0x498F1C (push 7 -> push 10 inside the
    // verified W1; WriteImm1 = the divide-parity VirtualProtect+flush
    // primitive, single byte, other 21 W1 bytes untouched).
    if (!WriteImm1(pJ1 + 5, 0x0A)) {
        KBLog("reserveutil: J1 ERROR VirtualProtect failed, abort (game untouched)");
        return false;
    }
    written = 1;

    // 2) AG imm byte 08 -> 10 @0x4B6FCD (`mov eax,8; call alloca` ->
    // `mov eax,10h`: claimed buffer 8B -> 16B so bound-10 flag writes
    // stay clear of the saved-EDI slot (census W3 capacity note)).
    if (!WriteImm1(pAg, 0x10)) {
        KBLog("reserveutil: AG ERROR VirtualProtect failed, abort");
        JOIN_ROLLBACK_ALL();
        return false;
    }
    written = 2;

    // 3) AI 15B same-address rewrite @0x4B6FDF (claimed zero-init 0..6 ->
    // 0..9; MUST follow AG — a 16-byte buffer keeps the extended stores
    // in bounds. Flag-neutral movs only; the `jle` @0x4B6FEE stays).
    {
        DWORD old = 0;
        if (!VirtualProtect(pAi, (int)sizeof(kPatClaimInit),
                PAGE_EXECUTE_READWRITE, &old)) {
            KBLog("reserveutil: AI ERROR VirtualProtect failed, abort");
            JOIN_ROLLBACK_ALL();
            return false;
        }
        memcpy(pAi, kPatClaimInit, sizeof(kPatClaimInit));
        VirtualProtect(pAi, (int)sizeof(kPatClaimInit), old, &old);
        FlushInstructionCache(GetCurrentProcess(), pAi,
            sizeof(kPatClaimInit));
    }
    written = 3;

    // 4) FG E9 (exactly 5B window, bare E9, no NOP) @0x4B7072 ->
    // Stub_FitBoundGate.
    if (!WriteE9Pad(pFg, 5, (void*)Stub_FitBoundGate)) {
        KBLog("reserveutil: FG ERROR E9 write failed @0x%08X, abort",
            0x4B7072);
        JOIN_ROLLBACK_ALL();
        return false;
    }
    written = 4;

    // 5) FM E9 (6B: E9 + 1 NOP) @0x4B7005 -> Stub_FitMaskHead.
    if (!WriteE9Pad(pFm, 6, (void*)Stub_FitMaskHead)) {
        KBLog("reserveutil: FM ERROR E9 write failed @0x%08X, abort",
            0x4B7005);
        JOIN_ROLLBACK_ALL();
        return false;
    }
    written = 5;

    // 6) PM E9 (11B: E9 + 6 NOP) @0x4B7154 -> Stub_PlaceMaskHead.
    if (!WriteE9Pad(pPm, 11, (void*)Stub_PlaceMaskHead)) {
        KBLog("reserveutil: PM ERROR E9 write failed @0x%08X, abort",
            0x4B7154);
        JOIN_ROLLBACK_ALL();
        return false;
    }
    written = 6;

    // 7) J2 E9 (6B: E9 + 1 NOP, rejoin 0x4483F9) @0x4483F3 ->
    // Stub_J2PlaceGate. Last: before this lands no site can hand the
    // join flows a 10 that fit answers differently.
    if (!WriteE9Pad(pJ2, 6, (void*)Stub_J2PlaceGate)) {
        KBLog("reserveutil: J2 ERROR E9 write failed @0x%08X, abort",
            0x4483F3);
        JOIN_ROLLBACK_ALL();
        return false;
    }
    written = 7;
    #undef JOIN_ROLLBACK_ALL

    KBLog("reserveutil: join-capacity INSTALLED — J1 imm@0x498F1C=10, J2 gate@0x4483F3, FG gate@0x4B7072, FM mask@0x4B7005, PM mask@0x4B7154, AG buffer@0x4B6FCD=16B, AI init@0x4B6FDF (hero join bound 10, non-hero/fail-closed 7, mask=%08X)",
        mask);
    return true;
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("reserveutil: loading");

    BYTE* hostBase = (BYTE*)GetModuleHandleA(NULL);
    if (!hostBase) {
        KBLog("reserveutil: ERROR — host module not found");
        return false;
    }

    ReadIniConfig();

    if (!g_enabled) {
        KBLog("reserveutil: disabled by ini, patch NOT installed");
        return true;
    }

    InstallReserveSlotsPatch(hostBase, g_slots);

    // Feature J: join-capacity. Gated joincapacity=1 AND slots>2
    // (darkside convention — the extended reserve is what makes hero data
    // slots 8..10 meaningful; slots<=2 stays byte-exact vanilla join). The
    // whole 7-site set installs all-or-nothing (installer verifies every
    // window first, writes only after every verify + rel closure passes);
    // any failure rolls every written site back to its captured original
    // and the join flow keeps vanilla 7. joincapacity=0 => the branch is
    // never entered => zero bytes written (BUG-9 new-key rule).
    if (g_joinCapacity && g_slots > 2) {
        if (!InstallJoinPatches(hostBase))
            KBLog("reserveutil: join-capacity NOT installed (verify/write failure above) — join flow keeps vanilla 7");
    } else if (g_joinCapacity) {
        KBLog("reserveutil: join-capacity SKIPPED (joincapacity=1 but slots=%d<=2 — only the extended reserve makes slots 8..10 meaningful; stays vanilla)", g_slots);
    }

    // Feature 2b: divide_8/9/10 show/hide parity (P1+P2+P3+P4) is ARMED
    // LAZILY — see MaybeInstallDivideDeferred (defined after FEATURE 4,
    // called from all three PeekMessageW callbacks). It installs on the
    // peek tick where a UI payload CONFIRMS (f2: ADD returned 1; exp: ADD
    // returned 1 + vanilla verdict + eff>2; hero: ADD returned 1 + eff>2 —
    // the scaled payload only creates divide_8+ at eff>2), never at
    // load: arming at load assumed injection succeeds, but a uiframework
    // resolve failure / give-up leaves the payload unlanded while the
    // armed P2/P3 hide stubs would probe divide_8+ through the
    // abort-on-miss 1-arg child lookup at the first popup open
    // ("UI: Frame object [%s] not found" -> game abort) — the
    // darkside 2026-09-09 crash lesson, same CW exposure (ui_frame_child_lookup
    // flag=1). Vanilla bounds 7/-7 until arming probe only divide_1..7,
    // which always exist — no abort possible. f1 above stays at load
    // (its fill lookups are NULL-checked, abort-safe).
    g_hostBase = hostBase;
    {
        int effWant = g_slots > 5 ? 5 : g_slots;
        bool f2Demands = g_replaceDivToNormal;
        bool expDemands = (g_expandedSlots && !g_replaceDivToNormal && effWant > 2);
        // hero demands parity only when its scaled payload actually
        // creates divide_8+ (eff>2 — same gate as heroConfirmed): at
        // eff<=2 the hero row carries only divide_6/7, which the vanilla
        // bounds cover.
        bool heroDemands = (g_heroGateOk && effWant > 2);
        if (!f2Demands && !expDemands && !heroDemands) {
            KBLog("reserveutil: divide parity not needed (replacedividetonormal=%d expandedslots=%d slots=%d herouimoreslots=%d), skipped (stays vanilla 7/-7)",
                g_replaceDivToNormal ? 1 : 0, g_expandedSlots ? 1 : 0,
                g_slots, g_heroMoreSlots ? 1 : 0);
        } else {
            KBLog("reserveutil: divide parity (P1-P4) deferred until UI payload confirms (f2 demands=%d exp demands=%d hero demands=%d, eff=%d); vanilla bounds 7/-7 until then",
                f2Demands ? 1 : 0, expDemands ? 1 : 0, heroDemands ? 1 : 0, effWant);
        }
    }

    // Feature 2 needs uiframework.dll, which loads AFTER us ('r' < 'u'),
    // so resolve+apply is deferred to a PeekMessageW callback (retry until
    // uiframework appears, apply before/after reserve.ui loads as designed
    // above). Switch OFF => no registration => zero uiframework touch.
    if (g_replaceDivToNormal) {
        if (g_expandedSlots)
            KBLog("reserveutil: expandedslots forced invalid (mutually exclusive with replacedividetonormal=1), skipping expandedslots entirely");
        if (intfc && intfc->RegisterPeekMessageWCallback) {
            intfc->RegisterPeekMessageWCallback(OnPeekMessageW_F2);
            KBLog("reserveutil: f2 PeekMessageW callback registered (replacedividetonormal=1)");
            KBLog("reserveutil: f2 NOTE blind pre-load ADD assumes modded 5-slot reserve.ui; vanilla 2-slot UI must leave replacedividetonormal=0");
        } else {
            KBLog("reserveutil: f2 WARNING no PeekMessageW registration, feature2 inactive");
        }
    }

    // Feature 3 (expandedslots): same load-order deferral. Registered ONLY
    // when valid (switch=1 AND replacedividetonormal=0); =0 or
    // mutually-excluded => zero uiframework touch (regression-free).
    if (g_expandedSlots && !g_replaceDivToNormal) {
        if (intfc && intfc->RegisterPeekMessageWCallback) {
            intfc->RegisterPeekMessageWCallback(OnPeekMessageW_Exp);
            KBLog("reserveutil: exp PeekMessageW callback registered (expandedslots=1, slots=%d eff=%d)",
                g_slots, g_slots > 5 ? 5 : g_slots);
        } else {
            KBLog("reserveutil: exp WARNING no PeekMessageW registration, expandedslots inactive");
        }
    }

    // Feature 4 (herouimoreslots): same load-order deferral. Precondition
    // (hero gate): herouimoreslots=1 requires expandedslots=1 or
    // replacedividetonormal=1 so the reserve form carries divide_8+ for the
    // show-loop probes — hero alone leaves the reserve form vanilla and the
    // popup open aborts probing the missing divide (2026-09-10 runtime).
    // Gate failed or =0 => zero uiframework touch for hero.ui.
    if (g_heroGateOk) {
        if (intfc && intfc->RegisterPeekMessageWCallback) {
            intfc->RegisterPeekMessageWCallback(OnPeekMessageW_Hero);
            KBLog("reserveutil: hero PeekMessageW callback registered (herouimoreslots=1)");
        } else {
            KBLog("reserveutil: hero WARNING no PeekMessageW registration, herouimoreslots inactive");
        }
    } else if (g_heroMoreSlots) {
        KBLog("reserveutil: hero INACTIVE (herouimoreslots=1 requires expandedslots=1 or replacedividetonormal=1 — the reserve form must carry divide_8+ for the show-loop probes)");
    }

    // BLOCKSLOT with no payload producer: it only shapes the exp/hero .ui
    // payloads, so with both producers inactive the value is display-dead.
    // A pure-geometry feature failing silently is a debugging black hole —
    // flag that config loudly (DS port rule, kbse-darkside :3063-3071;
    // f2's mod row keeps fixed geometry). NOTE the CW twist vs darkside:
    // with Feature J armed (joincapacity=1 AND slots>2) the blockslot
    // tokens ALSO feed the join placement mask independently of any UI
    // producer — blocking is then functionally live for the join scans
    // even when the display row is untouched, so this NOTE only warns
    // about the DISPLAY half.
    if (g_blockCount > 0 && !(g_expandedSlots && !g_replaceDivToNormal) && !g_heroGateOk) {
        KBLog("reserveutil: NOTE blockslot active (%d slot(s)) but no payload producer (expandedslots=%d replacedividetonormal=%d herouimoreslots=%d heroGateOk=%d) — display blocking has NO effect (f2 mod geometry does not participate)%s",
            g_blockCount, g_expandedSlots ? 1 : 0, g_replaceDivToNormal ? 1 : 0,
            g_heroMoreSlots ? 1 : 0, g_heroGateOk ? 1 : 0,
            (g_joinCapacity && g_slots > 2) ? " — join-capacity mask IS active (see [J2G]/[J3] logs)" : "");
    }

    KBLog("reserveutil: loaded");
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hModule);
    return TRUE;
}
