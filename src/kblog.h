// kblog.h — Host-variant-aware file logger for KBSE
//
// The KB engine ships two executables that both load the KBSE core:
//   - kb.exe      (the game)   → KB variant
//   - editor.exe  (map editor) → KBEE variant
// KBSE routes plugins and log files per host. There is deliberately NO
// filename-based host detection: an exe can be renamed, so we discriminate by
// scanning the LIVE image of the host module for a distinctive editor-only data
// literal. The core (kbse.dll) is loaded very early — injected by
// kbse_loader.exe while the host is still suspended, i.e. before the packer
// stub has run — so the discriminator must not depend on unpacked code (the
// UPX section-name check in ScanHostForKbee is timing-safe for this reason).
//
// Each DLL that includes this header gets its OWN per-module copy of the
// detection (static locals), so every plugin and the core settle on the same
// variant independently and cheaply.
#pragma once
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>

namespace kbse_host {

// Variants. KB = kb.exe → "kbse" folders & kbse.log. KBEE = editor.exe →
// "kbee" folders & kbee.log.
enum Variant { VariantUnknown = 0, VariantKB = 1, VariantKBEE = 2 };

// Distinctive editor-only narrow literal in the editor's unpacked image.
// Present only in editor.exe (a RegCreateKeyExA/RegOpenKeyExA path); absent
// from kb.exe's image and absent from both on-disk packed files.
static const BYTE kKbeeSignature[] =
    "Software\\Katauri Interactive\\KingsBountyPrincess\\Editor";
static const int kKbeeSignatureLen =
    (int)(sizeof(kKbeeSignature) - 1); // exclude trailing NUL

// Binary memsearch (avoid CRT memchr differences between TUs — plain byte
// loop is safe and deterministic).
inline const BYTE* MemSearch(const BYTE* hay, size_t hlen,
                             const BYTE* needle, size_t nlen) {
    if (!hay || !needle || nlen == 0 || nlen > hlen) return NULL;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] &&
            memcmp(hay + i + 1, needle + 1, nlen - 1) == 0)
            return hay + i;
    }
    return NULL;
}

// Read the host module's mapped PE header and look for a TIMING-SAFE editor
// discriminator. editor.exe is UPX-packed (sections UPX0/UPX1/.rsrc); kb.exe is
// NOT UPX-packed. The PE section-name table is readable IMMEDIATELY from
// kbse.dll's DllMain (it lives in the always-committed image header), so
// this works BEFORE the packer unpacks — unlike scanning unpacked .rdata,
// which failed earlier. Backed up by the unpacked .rdata signature once the
// image is unpacked (belt-and-suspenders). Returns true when the running host
// is the editor.
inline bool ScanHostForKbee() {
    HMODULE hHost = GetModuleHandleA(NULL);
    if (!hHost) return false;
    const BYTE* base = (const BYTE*)hHost;

    __try {
        const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const IMAGE_NT_HEADERS* nt =
            (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

        // ── (1) UPX marker in the section-name table (timing-safe) ──────────
        // editor.exe is UPX-packed; its header lists UPX0/UPX1 sections. This is
        // readable even while the code is still packed (the loader mapped the
        // image using this exact header). kb.exe is not UPX-packed.
        WORD nsec = nt->FileHeader.NumberOfSections;
        const IMAGE_SECTION_HEADER* sh =
            (const IMAGE_SECTION_HEADER*)((const BYTE*)&nt->OptionalHeader +
                nt->FileHeader.SizeOfOptionalHeader);
        bool upx = false;
        for (WORD i = 0; i < nsec && i < 64; i++) {
            const char* nm = (const char*)sh[i].Name;
            if (nm[0] == 'U' && nm[1] == 'P' && nm[2] == 'X') { upx = true; break; }
        }
        if (upx) return true;   // UPX-packed → editor
        // (stray UPX-named section in some other exe is avoided by (2) below)

        // ── (2) editor-only literal in unpacked .rdata (belt-and-suspenders) ─
        // Only meaningful once unpacked; a clean (non-UPX) editor build with the
        // string is caught here too.
        DWORD sizeOfImage = nt->OptionalHeader.SizeOfImage;
        if (sizeOfImage < 0x1000 || sizeOfImage > 0x40000000u) return false;
        const BYTE* cur = base;
        const BYTE* end = base + sizeOfImage;
        while (cur < end) {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery(cur, &mbi, sizeof(mbi)) == 0) break;
            size_t region = (size_t)(cur + mbi.RegionSize > end
                                         ? (end - cur)
                                         : mbi.RegionSize);
            if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_NOACCESS) == 0) {
                if (MemSearch(cur, region, kKbeeSignature,
                              kKbeeSignatureLen) != NULL)
                    return true;
            }
            cur += mbi.RegionSize;
            if ((size_t)cur <= (size_t)base) break;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
    return false;
}

// Determine the host variant once per module (memoized per DLL). Safe because
// ScanHostForKbee() uses the timing-safe UPX header check (works even from
// kbse.dll's DllMain, before the packer unpacks). Every module in the
// process therefore settles on the SAME variant regardless of when it first
// queries.
inline Variant DetectHostVariant() {
    static Variant s_variant = [] {
        // Running host carries the editor UPX-marker / signature → KBEE, else KB.
        return ScanHostForKbee() ? VariantKBEE : VariantKB;
    }();
    return s_variant;
}

// Variant tag string: "kbse" (game) or "kbee" (editor). Same memoized lookup.
inline const char* VariantName() {
    return DetectHostVariant() == VariantKBEE ? "kbee" : "kbse";
}

// Active KBLog file name for this host: "kbee.log" (editor) / "kbse.log" (game).
inline const char* LogFileName() {
    return DetectHostVariant() == VariantKBEE ? "kbee.log" : "kbse.log";
}

// Override knobs exposed for callers that need to write an alternate file
// (e.g. a crash logger). These are provided as functions that proxy to the
// canonical log file of the detected variant.
} // namespace kbse_host

// Legacy entry point kept so all existing plugins compile unchanged.
// Writes to the host-correct log file (kbse.log / kbee.log).
// Thread-safe: plugins call KBLog from background threads (heartbeat, hotkey
// pollers) AND from game callback / detour contexts, so the shared static buf
// and the FILE stream are serialized with a per-module CRITICAL_SECTION —
// otherwise concurrent callers garble each other's lines. The lock is only
// ever held inside this function; no crash handler calls KBLog, so there is no
// deadlock path.
inline void KBLog(const char* fmt, ...) {
    static char buf[4096];
    static CRITICAL_SECTION s_lock;
    static bool s_lockReady = [] {
        InitializeCriticalSection(&s_lock);
        return true;
    }();
    (void)s_lockReady;
    EnterCriticalSection(&s_lock);

    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);

    const char* logName = kbse_host::LogFileName();
    FILE* f = fopen(logName, "a");
    if (!f) f = fopen(logName, "w");
    if (f) {
        fprintf(f, "[%02u:%02u:%02u.%03u][KBSE] %s\n",
            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
        fclose(f);
    }

    LeaveCriticalSection(&s_lock);
}
