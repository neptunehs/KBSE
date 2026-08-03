#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>
#include "kblog.h"
#include "PluginAPI.h"
#include "HookHelpers.h"

#define VFS_FILE_OBJ_DATA_OFFSET  4
#define VFS_FILE_OBJ_SIZE_OFFSET  8

#define MAX_UI_HANDLERS   32
#define MAX_HANDLER_NAME  128
#define MAX_BUFFERED_UI   64
#define MAX_UI_FILENAME   256

static char g_uiHandlerNames[MAX_UI_HANDLERS][MAX_HANDLER_NAME];
static int  g_uiHandlerCount = 0;

static char g_uiLoadBuffer[MAX_BUFFERED_UI][MAX_UI_FILENAME];
static int  g_uiLoadBufferCount = 0;

static const KBSEInterface* g_intfc = NULL;
static HMODULE g_pluginModule = NULL;

static DWORD g_kbBase = 0;
static DWORD g_getArgCountFn = 0;
static DWORD g_readStrArgFn = 0;

// Game's custom heap allocator functions
// VFS destructor frees obj->data through game's heap; our allocations
// must use the same heap to avoid cross-heap free → heap corruption.
static DWORD g_gameMalloc = 0;
static DWORD g_gameFree = 0;

static void* GameAlloc(int sz) {
    DWORD fn = g_gameMalloc;
    void* res = 0;
    __asm {
        mov ecx, sz
        mov eax, fn
        call eax
        mov res, eax
    }
    return res;
}
static void GameFree(void* p) {
    DWORD fn = g_gameFree;
    __asm {
        mov ecx, p
        mov eax, fn
        call eax
    }
}

struct UiReplacement {
    char* data;         // replacement data (game heap, may be freed by VFS destructor)
    int   size;
    char* origCopy;     // game heap copy of original VFS data
    int   origSize;
    bool  active;

    // Fields for uiAdd / uiDelByElement / uiDelByPos
    char* addition;           // HeapAlloc'd copy of Lua content string
    int   additionSize;
    char  exclElements[32][64]; // element names to remove (uiDelByElement)
    int   exclElementCount;
    int   exclPositions[16][4]; // x1,y1,x2,y2 positions to remove (uiDelByPos)
    int   exclPositionCount;

    char* mergedData;   // cached merged buffer (game heap)
    int   mergedSize;
    void* lastFileObj;
    int   insertMode;   // 0=before gui_end, 1=beginning, 2=before line
    int   insertLine;   // line number for mode 2
};

static std::map<std::string, UiReplacement> g_uiReplacements;

// Snapshot of the current effective VFS content per .ui file (updated on each
// VFS load). uiCheckElement/uiCheckPos read this so they reflect post-merge
// in-memory state, not the (unmodified) on-disk file.
static std::map<std::string, std::vector<char>> g_uiContentCache;

static bool BuildReplacementPath(const char* newuiname, char* outPath, int outSize) {
    char modPath[MAX_PATH];
    DWORD len = GetModuleFileNameA(g_pluginModule, modPath, MAX_PATH);
    if (len == 0) return false;
    char* p = strrchr(modPath, '\\');
    if (!p) return false;
    *(p + 1) = '\0';
    strcat_s(modPath, MAX_PATH, "uiframework\\");
    strcat_s(modPath, MAX_PATH, newuiname);
    strcpy_s(outPath, outSize, modPath);
    return true;
}

static char* ReadFileToHeap(const char* path, int* outSize) {
    HANDLE hFile = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return NULL;
    DWORD size = GetFileSize(hFile, NULL);
    if (size == INVALID_FILE_SIZE || size == 0) { CloseHandle(hFile); return NULL; }
    char* buf = (char*)GameAlloc(size + 1);
    if (!buf) { CloseHandle(hFile); return NULL; }
    ZeroMemory(buf, size + 1);
    DWORD read = 0;
    if (!ReadFile(hFile, buf, size, &read, NULL) || read != size) {
        GameFree(buf); CloseHandle(hFile); return NULL;
    }
    CloseHandle(hFile);
    buf[size] = '\0';
    *outSize = (int)size;
    return buf;
}

static const char* GetFileNamePart(const char* path) {
    const char* p = strrchr(path, '/');
    if (!p) p = strrchr(path, '\\');
    return p ? p + 1 : path;
}

// ── on_ui_load handler file parser ──────────────────────────────────────────

static void ParseUiLoadHandlerFile() {
    char filePath[MAX_PATH];
    DWORD len = GetModuleFileNameA(g_pluginModule, filePath, MAX_PATH);
    if (len == 0) return;
    char* p = strrchr(filePath, '\\');
    if (!p) return;
    *(p + 1) = '\0';
    strcat_s(filePath, MAX_PATH, "uiframework\\uiframeworkhandler.txt");

    HANDLE hFile = CreateFileA(filePath, GENERIC_READ, FILE_SHARE_READ, NULL,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;

    DWORD size = GetFileSize(hFile, NULL);
    if (size == 0 || size > 65536) { CloseHandle(hFile); return; }

    char* buf = (char*)HeapAlloc(GetProcessHeap(), 0, size + 1);
    if (!buf) { CloseHandle(hFile); return; }

    DWORD read = 0;
    ReadFile(hFile, buf, size, &read, NULL);
    CloseHandle(hFile);
    buf[size] = '\0';

    // Parse lines for "on_ui_load="
    const char* key = "on_ui_load=";
    int keyLen = (int)strlen(key);
    char* line = buf;
    while (line && *line) {
        // Skip whitespace
        while (*line == ' ' || *line == '\t') line++;
        if (strncmp(line, key, keyLen) == 0) {
            const char* val = line + keyLen;
            // Skip empty/whitespace-only values — don't register useless callback
            {
                const char* pVal = val;
                while (*pVal == ' ' || *pVal == '\t') pVal++;
                if (*pVal == '\r' || *pVal == '\n' || *pVal == '\0') {
                    break;
                }
            }
            // Split by comma
            char temp[1024];
            int ti = 0;
            for (const char* c = val; *c && *c != '\r' && *c != '\n'; c++) {
                if (*c == ',') {
                    if (ti > 0) {
                        temp[ti] = '\0';
                        // Trim and store
                        char* start = temp;
                        char* end = temp + ti - 1;
                        while (*start == ' ' || *start == '\t') start++;
                        while (end > start && (*end == ' ' || *end == '\t')) end--;
                        int fnLen = (int)(end - start + 1);
                        if (fnLen > 0 && fnLen < MAX_HANDLER_NAME && g_uiHandlerCount < MAX_UI_HANDLERS) {
                            memcpy(g_uiHandlerNames[g_uiHandlerCount], start, fnLen);
                            g_uiHandlerNames[g_uiHandlerCount][fnLen] = '\0';
                            g_uiHandlerCount++;
                        }
                        ti = 0;
                    }
                } else {
                    if (ti < (int)sizeof(temp) - 1) temp[ti++] = *c;
                }
            }
            // Last token
            if (ti > 0) {
                temp[ti] = '\0';
                char* start = temp;
                char* end = temp + ti - 1;
                while (*start == ' ' || *start == '\t') start++;
                while (end > start && (*end == ' ' || *end == '\t')) end--;
                int fnLen = (int)(end - start + 1);
                if (fnLen > 0 && fnLen < MAX_HANDLER_NAME && g_uiHandlerCount < MAX_UI_HANDLERS) {
                    memcpy(g_uiHandlerNames[g_uiHandlerCount], start, fnLen);
                    g_uiHandlerNames[g_uiHandlerCount][fnLen] = '\0';
                    g_uiHandlerCount++;
                }
            }
            break;
        }
        // Next line
        while (*line && *line != '\n') line++;
        if (*line == '\n') line++;
    }

    HeapFree(GetProcessHeap(), 0, buf);

    KBLog("UIFrame: Parsed uiframeworkhandler.txt — %d handler(s)", g_uiHandlerCount);
    for (int i = 0; i < g_uiHandlerCount; i++) {
        KBLog("  handler[%d] = '%s'", i, g_uiHandlerNames[i]);
    }
}

// ── .ui text parsing helpers ──────────────────────────────────────────────

// Find end of line (returns position past the \n)
static int FindLineEnd(const char* text, int textLen, int pos) {
    while (pos < textLen && text[pos] != '\n') pos++;
    if (pos < textLen) pos++; // include \n
    return pos;
}

// Skip leading whitespace (spaces and tabs)
static const char* SkipLeadingWS(const char* p, const char* end) {
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    return p;
}

// Check if a line contains: gui_object_name "elementId"
static bool LineContainsElementName(const char* lineStart, int lineLen, const char* elementId) {
    char pattern[512];
    int n = snprintf(pattern, sizeof(pattern), "gui_object_name \"%s\"", elementId);
    if (n < 0 || n >= (int)sizeof(pattern)) return false;
    if (lineLen < n) return false;
    for (int i = 0; i <= lineLen - n; i++) {
        if (memcmp(lineStart + i, pattern, n) == 0) return true;
    }
    return false;
}

// Check if a line contains: gui_object_position x1 y1 x2 y2
static bool LineContainsPosition(const char* lineStart, int lineLen, int x1, int y1, int x2, int y2) {
    char pattern[128];
    int n = snprintf(pattern, sizeof(pattern), "gui_object_position %d %d %d %d", x1, y1, x2, y2);
    if (n < 0 || n >= (int)sizeof(pattern)) return false;
    if (lineLen < n) return false;
    for (int i = 0; i <= lineLen - n; i++) {
        if (memcmp(lineStart + i, pattern, n) == 0) return true;
    }
    return false;
}

// Scan full content for a gui_object_name "elementId" line (same matcher the
// deletion logic uses, so guard and action stay consistent)
static bool ContentHasElement(const std::vector<char>& content, const char* elementId) {
    int textLen = (int)content.size();
    const char* text = content.data();
    int pos = 0;
    while (pos < textLen) {
        int lineEnd = FindLineEnd(text, textLen, pos);
        int lineLen = lineEnd - pos;
        if (LineContainsElementName(text + pos, lineLen, elementId)) return true;
        pos = lineEnd;
    }
    return false;
}

// Scan full content for a gui_object_position x1 y1 x2 y2 line
static bool ContentHasPosition(const std::vector<char>& content, int x1, int y1, int x2, int y2) {
    int textLen = (int)content.size();
    const char* text = content.data();
    int pos = 0;
    while (pos < textLen) {
        int lineEnd = FindLineEnd(text, textLen, pos);
        int lineLen = lineEnd - pos;
        if (LineContainsPosition(text + pos, lineLen, x1, y1, x2, y2)) return true;
        pos = lineEnd;
    }
    return false;
}

// Remove all gui_object_begin/end blocks that contain the given element_id.
// Returns a new buffer (GameAlloc), or NULL on failure.
static char* RemoveBlocksByElementId(const char* text, int textLen,
    const char* elementId, int* outLen)
{
    char* out = (char*)GameAlloc(textLen + 1);
    if (!out) return NULL;
    int outPos = 0;
    int i = 0;

    while (i < textLen) {
        const char* wsEnd = SkipLeadingWS(text + i, text + textLen);

        // Check for gui_object_begin (skip leading whitespace)
        if ((int)(text + textLen - wsEnd) >= 16 && memcmp(wsEnd, "gui_object_begin", 16) == 0) {
            int blockStart = i;
            int blockBeginLen = FindLineEnd(text, textLen, i) - i; // include \n
            int depth = 1;
            bool matched = false;
            int scanPos = i + blockBeginLen;

            // Scan forward to find matching gui_object_end, track nesting
            while (scanPos < textLen && depth > 0) {
                const char* sls = text + scanPos;
                const char* sws = SkipLeadingWS(sls, text + textLen);

                if ((int)(text + textLen - sws) >= 16 && memcmp(sws, "gui_object_begin", 16) == 0) {
                    depth++;
                    scanPos = FindLineEnd(text, textLen, scanPos);
                } else if ((int)(text + textLen - sws) >= 14 && memcmp(sws, "gui_object_end", 14) == 0) {
                    depth--;
                    if (depth == 0) {
                        int blockEnd = FindLineEnd(text, textLen, scanPos);
                        if (!matched) {
                            // Copy the entire block
                            int blockLen = blockEnd - blockStart;
                            memcpy(out + outPos, text + blockStart, blockLen);
                            outPos += blockLen;
                        }
                        i = blockEnd;
                        break;
                    }
                    scanPos = FindLineEnd(text, textLen, scanPos);
                } else {
                    // Check this line for element match (at any depth within block)
                    if (!matched) {
                        int sLineEnd = FindLineEnd(text, textLen, scanPos);
                        int sLineLen = sLineEnd - scanPos;
                        if (LineContainsElementName(text + scanPos, sLineLen, elementId)) {
                            matched = true;
                        }
                    }
                    scanPos = FindLineEnd(text, textLen, scanPos);
                }
            }

            if (depth > 0) {
                // Unterminated block — copy rest as-is
                int remaining = textLen - i;
                memcpy(out + outPos, text + i, remaining);
                outPos += remaining;
                break;
            }
        } else {
            // Regular line — copy as-is
            int lineEnd = FindLineEnd(text, textLen, i);
            int lineLen = lineEnd - i;
            memcpy(out + outPos, text + i, lineLen);
            outPos += lineLen;
            i = lineEnd;
        }
    }

    out[outPos] = '\0';
    *outLen = outPos;
    return out;
}

// Remove all gui_object_begin/end blocks matching the given position.
static char* RemoveBlocksByPosition(const char* text, int textLen,
    int x1, int y1, int x2, int y2, int* outLen)
{
    char* out = (char*)GameAlloc(textLen + 1);
    if (!out) return NULL;
    int outPos = 0;
    int i = 0;

    while (i < textLen) {
        const char* wsEnd = SkipLeadingWS(text + i, text + textLen);

        if ((int)(text + textLen - wsEnd) >= 16 && memcmp(wsEnd, "gui_object_begin", 16) == 0) {
            int blockStart = i;
            int blockBeginLen = FindLineEnd(text, textLen, i) - i;
            int depth = 1;
            bool matched = false;
            int scanPos = i + blockBeginLen;

            while (scanPos < textLen && depth > 0) {
                const char* sls = text + scanPos;
                const char* sws = SkipLeadingWS(sls, text + textLen);

                if ((int)(text + textLen - sws) >= 16 && memcmp(sws, "gui_object_begin", 16) == 0) {
                    depth++;
                    scanPos = FindLineEnd(text, textLen, scanPos);
                } else if ((int)(text + textLen - sws) >= 14 && memcmp(sws, "gui_object_end", 14) == 0) {
                    depth--;
                    if (depth == 0) {
                        int blockEnd = FindLineEnd(text, textLen, scanPos);
                        if (!matched) {
                            int blockLen = blockEnd - blockStart;
                            memcpy(out + outPos, text + blockStart, blockLen);
                            outPos += blockLen;
                        }
                        i = blockEnd;
                        break;
                    }
                    scanPos = FindLineEnd(text, textLen, scanPos);
                } else {
                    if (!matched) {
                        int sLineEnd = FindLineEnd(text, textLen, scanPos);
                        int sLineLen = sLineEnd - scanPos;
                        if (LineContainsPosition(text + scanPos, sLineLen, x1, y1, x2, y2)) {
                            matched = true;
                        }
                    }
                    scanPos = FindLineEnd(text, textLen, scanPos);
                }
            }

            if (depth > 0) {
                int remaining = textLen - i;
                memcpy(out + outPos, text + i, remaining);
                outPos += remaining;
                break;
            }
        } else {
            int lineEnd = FindLineEnd(text, textLen, i);
            int lineLen = lineEnd - i;
            memcpy(out + outPos, text + i, lineLen);
            outPos += lineLen;
            i = lineEnd;
        }
    }

    out[outPos] = '\0';
    *outLen = outPos;
    return out;
}

// Append addition content before the file-level gui_end marker.
// Returns a new buffer (GameAlloc), or NULL on failure.
static char* AppendBeforeGuiEnd(const char* text, int textLen,
    const char* addition, int additionLen, int* outLen)
{
    // Scan for gui_end at depth 0 (file-level ending marker)
    int depth = 0;
    int guiEndPos = -1;
    int i = 0;
    while (i < textLen) {
        const char* ws = SkipLeadingWS(text + i, text + textLen);

        if ((int)(text + textLen - ws) >= 16 && memcmp(ws, "gui_object_begin", 16) == 0) {
            depth++;
            i = FindLineEnd(text, textLen, i);
        } else if ((int)(text + textLen - ws) >= 14 && memcmp(ws, "gui_object_end", 14) == 0) {
            if (depth > 0) depth--;
            i = FindLineEnd(text, textLen, i);
        } else if (depth == 0 && (int)(text + textLen - ws) >= 7 && memcmp(ws, "gui_end", 7) == 0) {
            guiEndPos = i;
            i = FindLineEnd(text, textLen, i);
        } else {
            i = FindLineEnd(text, textLen, i);
        }
    }

    if (guiEndPos < 0) {
        // No gui_end found — just append
        int totalLen = textLen + additionLen;
        char* out = (char*)GameAlloc(totalLen);
        if (!out) return NULL;
        memcpy(out, text, textLen);
        memcpy(out + textLen, addition, additionLen);
        *outLen = totalLen;
        return out;
    }

    // Insert addition before gui_end line
    int totalLen = guiEndPos + additionLen + (textLen - guiEndPos);
    char* out = (char*)GameAlloc(totalLen);
    if (!out) return NULL;
    memcpy(out, text, guiEndPos);
    memcpy(out + guiEndPos, addition, additionLen);
    memcpy(out + guiEndPos + additionLen, text + guiEndPos, textLen - guiEndPos);
    *outLen = totalLen;
    return out;
}

static const DWORD UI_EXEC_HOOK_ADDR  = 0x84671B;
static const DWORD UI_EXEC_RETURN_ADDR = 0x846721;
static Hook g_execHook;
static bool g_hookInstalled = false;

static void DispatchUiLoadHandlers();
static void FlushUiLoadBuffer(void* vm_state);
static void ApplyMergeNow(const std::string& name);

static void CheckAndReplaceUiFile(void* fileObj, const char* filename) {
    if (!fileObj || !filename) return;
    const char* name = GetFileNamePart(filename);

    // Snapshot current effective VFS content BEFORE the on_ui_load handlers
    // run, so uiCheckElement/uiCheckPos see the post-merge in-memory state
    // (not the on-disk file) and can guard uiDelByPos calls.
    {
        char** cObjData = (char**)((char*)fileObj + VFS_FILE_OBJ_DATA_OFFSET);
        int* cObjSize  = (int*)((char*)fileObj + VFS_FILE_OBJ_SIZE_OFFSET);
        if (cObjData && *cObjData && cObjSize && *cObjSize > 0) {
            std::vector<char>& snap = g_uiContentCache[name];
            snap.assign(*cObjData, *cObjData + *cObjSize);
        }
    }

    if (g_uiHandlerCount > 0 && g_uiLoadBufferCount < MAX_BUFFERED_UI) {
        bool found = false;
        for (int i = 0; i < g_uiLoadBufferCount; i++) {
            if (strcmp(g_uiLoadBuffer[i], name) == 0) { found = true; break; }
        }
        if (!found) {
            strncpy_s(g_uiLoadBuffer[g_uiLoadBufferCount], MAX_UI_FILENAME, name, _TRUNCATE);
            g_uiLoadBufferCount++;
        }
    }

    // Safe dispatch (SEH-wrapped)
    __try { DispatchUiLoadHandlers(); } __except (EXCEPTION_EXECUTE_HANDLER) {}

    auto it = g_uiReplacements.find(name);
    if (it == g_uiReplacements.end()) return;

    UiReplacement& rep = it->second;
    rep.lastFileObj = fileObj;
    char** objData = (char**)((char*)fileObj + VFS_FILE_OBJ_DATA_OFFSET);
    int* objSize = (int*)((char*)fileObj + VFS_FILE_OBJ_SIZE_OFFSET);

    if (rep.active) {
        // Still save origCopy if missing (e.g. entry created by Game.uiReplace which
        // preserves origCopy from old entry). But only from original VFS data, not
        // from data already modified by ApplyMergeNow.
        if (!rep.origCopy && *objData && *objSize > 0) {
            rep.origCopy = (char*)GameAlloc(*objSize + 1);
            if (rep.origCopy) {
                memcpy(rep.origCopy, *objData, *objSize);
                rep.origCopy[*objSize] = '\0';
                rep.origSize = *objSize;
            }
        }

        bool hasMergeWork = (rep.addition && rep.additionSize > 0) ||
                            rep.exclElementCount > 0 ||
                            rep.exclPositionCount > 0;

        if (hasMergeWork) {
            if (!rep.mergedData && rep.origCopy && rep.origSize > 0) {
                char* current = rep.origCopy;
                int currentSize = rep.origSize;
                char* newBuf = NULL;
                int newSize = 0;

                for (int i = 0; i < rep.exclElementCount; i++) {
                    newBuf = RemoveBlocksByElementId(current, currentSize, rep.exclElements[i], &newSize);
                    if (newBuf) { if (current != rep.origCopy) GameFree(current); current = newBuf; currentSize = newSize; }
                }
                for (int i = 0; i < rep.exclPositionCount; i++) {
                    newBuf = RemoveBlocksByPosition(current, currentSize,
                        rep.exclPositions[i][0], rep.exclPositions[i][1],
                        rep.exclPositions[i][2], rep.exclPositions[i][3], &newSize);
                    if (newBuf) { if (current != rep.origCopy) GameFree(current); current = newBuf; currentSize = newSize; }
                }
                if (rep.addition && rep.additionSize > 0) {
                    newBuf = AppendBeforeGuiEnd(current, currentSize, rep.addition, rep.additionSize, &newSize);
                    if (newBuf) { if (current != rep.origCopy) GameFree(current); current = newBuf; currentSize = newSize; }
                }

                if (current == rep.origCopy) {
                    rep.mergedData = NULL;
                    rep.mergedSize = 0;
                } else {
                    rep.mergedData = current;
                    rep.mergedSize = currentSize;
                }
            }

            if (rep.mergedData && rep.mergedSize > 0) {
                *objData = rep.mergedData;
                *objSize = rep.mergedSize;
            }
        } else if (rep.data && rep.size > 0) {
            *objData = rep.data;
            *objSize = rep.size;
        }
    } else {
        if (rep.origCopy && rep.origSize > 0) {
            bool isOurBuf = (*objData == rep.data) || (*objData == rep.mergedData);
            if (isOurBuf) {
                *objData = rep.origCopy;
                *objSize = rep.origSize;
            }
        }
    }
}

static void __declspec(naked) UiExecAfterVfsHook() {
    __asm {
        push eax
        push esi
        push eax
        call CheckAndReplaceUiFile
        add esp, 8
        pop eax
        mov [esp+0x10], eax
        cmp eax, ebx
        mov ecx, UI_EXEC_RETURN_ADDR
        jmp ecx
    }
}

static bool InstallExecHook() {
    if (g_hookInstalled) return true;
    if (!g_execHook.Install(UI_EXEC_HOOK_ADDR, (void*)UiExecAfterVfsHook)) {
        KBLog("UIFrame: FAILED to install Exec hook at 0x%X", UI_EXEC_HOOK_ADDR);
        return false;
    }
    g_hookInstalled = true;
    KBLog("UIFrame: Exec hook installed at 0x%X", UI_EXEC_HOOK_ADDR);
    return true;
}

static int __fastcall UIFrame_LuaUiAdd(void* vm_state) {
    if (!g_kbBase) return 0;
    FlushUiLoadBuffer(vm_state);
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    DWORD readNumArgFn = g_kbBase + 0x2BCE10;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount >= 2) {
        char* name = NULL;
        char* content = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov name, eax
        }
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readStrArgFn]
            mov content, eax
        }
        if (!name || !name[0] || !content) {
            KBLog("UIFrame: Game.uiAdd — null/empty args");
            return 0;
        }

        int addMode = 0, addLine = 0;
        if (argCount >= 3) {
            float f = 0;
            __asm {
                mov ecx, vm_state
                mov edx, 3
                call dword ptr [readNumArgFn]
                fstp dword ptr [f]
            }
            addMode = (int)f;
        }
        if (argCount >= 4) {
            float f = 0;
            __asm {
                mov ecx, vm_state
                mov edx, 4
                call dword ptr [readNumArgFn]
                fstp dword ptr [f]
            }
            addLine = (int)f;
        }

        auto it = g_uiReplacements.find(name);
        if (it == g_uiReplacements.end()) {
            UiReplacement rep;
            memset(&rep, 0, sizeof(rep));
            rep.active = true;
            g_uiReplacements[name] = rep;
            it = g_uiReplacements.find(name);
        }

        UiReplacement& rep = it->second;
        rep.active = true;
        rep.insertMode = addMode;
        rep.insertLine = addLine;
        // Clear exclusions so add/del are independent
        rep.exclElementCount = 0;
        rep.exclPositionCount = 0;

        if (rep.addition) { GameFree(rep.addition); rep.addition = NULL; rep.additionSize = 0; }

        int contentLen = (int)strlen(content);
        rep.addition = (char*)GameAlloc(contentLen + 1);
        if (rep.addition) {
            memcpy(rep.addition, content, contentLen);
            rep.addition[contentLen] = '\0';
            rep.additionSize = contentLen;
        }

        rep.mergedData = NULL;
        rep.mergedSize = 0;

        KBLog("UIFrame: Game.uiAdd(%s, mode=%d, line=%d) — %d bytes", name, addMode, addLine, contentLen);
        ApplyMergeNow(name);
    } else {
        KBLog("UIFrame: Game.uiAdd — wrong arg count (got %d, expected 2)", argCount);
    }
    return 0;
}

static int __fastcall UIFrame_LuaUiDel(void* vm_state) {
    if (!g_kbBase) return 0;
    FlushUiLoadBuffer(vm_state);
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount >= 1) {
        char* name = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov name, eax
        }
        if (!name || !name[0]) {
            KBLog("UIFrame: Game.uiDel — null/empty arg");
            return 0;
        }
        auto it = g_uiReplacements.find(name);
        if (it != g_uiReplacements.end()) {
            UiReplacement& rep = it->second;
            rep.active = false;
            rep.exclElementCount = 0;
            rep.exclPositionCount = 0;
            if (rep.addition) {
                GameFree(rep.addition);
                rep.addition = NULL;
            }
            rep.additionSize = 0;
            rep.mergedData = NULL;
            rep.mergedSize = 0;
            KBLog("UIFrame: Game.uiDel(%s)", name);
        }
    } else {
        KBLog("UIFrame: Game.uiDel — wrong arg count (got %d, expected 1)", argCount);
    }
    return 0;
}

static int __fastcall UIFrame_LuaUiDelByElement(void* vm_state) {
    if (!g_kbBase) return 0;
    FlushUiLoadBuffer(vm_state);
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount >= 2) {
        char* name = NULL;
        char* elementId = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov name, eax
        }
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readStrArgFn]
            mov elementId, eax
        }
        if (!name || !name[0] || !elementId || !elementId[0]) {
            KBLog("UIFrame: Game.uiDelByElement — null/empty args");
            return 0;
        }

        auto it = g_uiReplacements.find(name);
        if (it == g_uiReplacements.end()) {
            UiReplacement rep;
            memset(&rep, 0, sizeof(rep));
            rep.active = true;
            g_uiReplacements[name] = rep;
            it = g_uiReplacements.find(name);
        }

        UiReplacement& rep = it->second;
        rep.active = true;

        if (rep.exclElementCount < 32) {
            strncpy_s(rep.exclElements[rep.exclElementCount], 64, elementId, _TRUNCATE);
            rep.exclElementCount++;
        }

        // Clear addition so del/add are independent toggles
        if (rep.addition) { GameFree(rep.addition); rep.addition = NULL; }
        rep.additionSize = 0;
        rep.mergedData = NULL;
        rep.mergedSize = 0;

        KBLog("UIFrame: Game.uiDelByElement(%s, %s)", name, elementId);
        ApplyMergeNow(name);
    } else {
        KBLog("UIFrame: Game.uiDelByElement — wrong arg count (got %d, expected 2)", argCount);
    }
    return 0;
}

static int __fastcall UIFrame_LuaUiDelByPos(void* vm_state) {
    if (!g_kbBase) return 0;
    FlushUiLoadBuffer(vm_state);
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    DWORD readNumArgFn = g_kbBase + 0x2BCE10;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount >= 5) {
        char* name = NULL;
        float x1 = 0.0f, y1 = 0.0f, x2 = 0.0f, y2 = 0.0f;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov name, eax
        }
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readNumArgFn]
            fstp dword ptr [x1]
        }
        __asm {
            mov ecx, vm_state
            mov edx, 3
            call dword ptr [readNumArgFn]
            fstp dword ptr [y1]
        }
        __asm {
            mov ecx, vm_state
            mov edx, 4
            call dword ptr [readNumArgFn]
            fstp dword ptr [x2]
        }
        __asm {
            mov ecx, vm_state
            mov edx, 5
            call dword ptr [readNumArgFn]
            fstp dword ptr [y2]
        }

        if (!name || !name[0]) {
            KBLog("UIFrame: Game.uiDelByPos — null/empty name");
            return 0;
        }

        auto it = g_uiReplacements.find(name);
        if (it == g_uiReplacements.end()) {
            UiReplacement rep;
            memset(&rep, 0, sizeof(rep));
            rep.active = true;
            g_uiReplacements[name] = rep;
            it = g_uiReplacements.find(name);
        }

        UiReplacement& rep = it->second;
        rep.active = true;

        if (rep.exclPositionCount < 16) {
            rep.exclPositions[rep.exclPositionCount][0] = (int)x1;
            rep.exclPositions[rep.exclPositionCount][1] = (int)y1;
            rep.exclPositions[rep.exclPositionCount][2] = (int)x2;
            rep.exclPositions[rep.exclPositionCount][3] = (int)y2;
            rep.exclPositionCount++;
        }

        if (rep.addition) { GameFree(rep.addition); rep.addition = NULL; }
        rep.additionSize = 0;
        rep.mergedData = NULL;
        rep.mergedSize = 0;

        KBLog("UIFrame: Game.uiDelByPos(%s, %d, %d, %d, %d)", name,
            (int)x1, (int)y1, (int)x2, (int)y2);
        ApplyMergeNow(name);
    } else {
        KBLog("UIFrame: Game.uiDelByPos — wrong arg count (got %d, expected 5)", argCount);
    }
    return 0;
}

// Push a Lua boolean (type tag 1) onto the VM stack top. No game helper exists
// for booleans; inline the write, matching the game's push-num pattern
// (simple write without capacity check). Returns a real boolean
// (not 0/1 number) because in Lua 0 is truthy — a numeric 0/1 would always
// evaluate true in `if Game.uiCheckPos(...)`.
static void PushLuaBool(void* vm_state, bool value) {
    DWORD top = *(DWORD*)((DWORD)vm_state + 8);  // VM stack top pointer
    *(DWORD*)top = 1;                              // type tag = boolean
    *(DWORD*)(top + 4) = value ? 1 : 0;            // bool value
    *(DWORD*)((DWORD)vm_state + 8) += 8;           // advance stack top
}

static int __fastcall UIFrame_LuaUiCheckElement(void* vm_state) {
    if (!g_kbBase) return 0;
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    bool result = false;
    if (argCount >= 2) {
        char* uiName = NULL;
        char* elementId = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov uiName, eax
        }
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readStrArgFn]
            mov elementId, eax
        }
        if (uiName && uiName[0] && elementId && elementId[0]) {
            auto it = g_uiContentCache.find(uiName);
            if (it != g_uiContentCache.end()) {
                result = ContentHasElement(it->second, elementId);
            }
        }
    }
    PushLuaBool(vm_state, result);
    return 1;
}

static int __fastcall UIFrame_LuaUiCheckPos(void* vm_state) {
    if (!g_kbBase) return 0;
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    DWORD readNumArgFn = g_kbBase + 0x2BCE10;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    bool result = false;
    if (argCount >= 5) {
        char* uiName = NULL;
        float x1 = 0.0f, y1 = 0.0f, x2 = 0.0f, y2 = 0.0f;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov uiName, eax
        }
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readNumArgFn]
            fstp dword ptr [x1]
        }
        __asm {
            mov ecx, vm_state
            mov edx, 3
            call dword ptr [readNumArgFn]
            fstp dword ptr [y1]
        }
        __asm {
            mov ecx, vm_state
            mov edx, 4
            call dword ptr [readNumArgFn]
            fstp dword ptr [x2]
        }
        __asm {
            mov ecx, vm_state
            mov edx, 5
            call dword ptr [readNumArgFn]
            fstp dword ptr [y2]
        }
        if (uiName && uiName[0]) {
            auto it = g_uiContentCache.find(uiName);
            if (it != g_uiContentCache.end()) {
                result = ContentHasPosition(it->second, (int)x1, (int)y1, (int)x2, (int)y2);
            }
        }
    }
    PushLuaBool(vm_state, result);
    return 1;
}

static int __fastcall UIFrame_LuaUiReplace(void* vm_state) {
    if (!g_kbBase) return 0;
    FlushUiLoadBuffer(vm_state);
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount >= 2) {
        char* name = NULL;
        char* newuiname = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov name, eax
        }
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readStrArgFn]
            mov newuiname, eax
        }
        if (!name || !name[0] || !newuiname || !newuiname[0]) {
            KBLog("UIFrame: Game.uiReplace — null/empty args");
            return 0;
        }
        char filePath[MAX_PATH];
        if (!BuildReplacementPath(newuiname, filePath, MAX_PATH)) {
            KBLog("UIFrame: Game.uiReplace — cannot resolve path for %s", newuiname);
            return 0;
        }
        int fileSize = 0;
        char* fileData = ReadFileToHeap(filePath, &fileSize);
        if (!fileData) {
            KBLog("UIFrame: Game.uiReplace — cannot read %s", filePath);
            return 0;
        }
        // Preserve origCopy from old entry (VFS original), free internal buffers
        char* savedOrigCopy = NULL;
        int savedOrigSize = 0;
        {
            auto oldIt = g_uiReplacements.find(name);
            if (oldIt != g_uiReplacements.end()) {
                savedOrigCopy = oldIt->second.origCopy;
                savedOrigSize = oldIt->second.origSize;
                oldIt->second.origCopy = NULL; // transfer ownership
                if (oldIt->second.addition) GameFree(oldIt->second.addition);
                if (oldIt->second.mergedData) GameFree(oldIt->second.mergedData);
            }
        }
        UiReplacement rep;
        memset(&rep, 0, sizeof(rep));
        rep.data = fileData;
        rep.size = fileSize;
        rep.origCopy = savedOrigCopy;
        rep.origSize = savedOrigSize;
        rep.active = true;
        g_uiReplacements[name] = rep;
        KBLog("UIFrame: Game.uiReplace(%s, %s) — loaded %d bytes from %s",
            name, newuiname, fileSize, filePath);
    } else {
        KBLog("UIFrame: Game.uiReplace — wrong arg count (got %d, expected 2)", argCount);
    }
    return 0;
}

static int __fastcall UIFrame_LuaUiRestore(void* vm_state) {
    if (!g_kbBase) return 0;
    FlushUiLoadBuffer(vm_state);
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount >= 1) {
        char* name = NULL;
        __asm {
            mov ecx, vm_state
            mov edx, 1
            call dword ptr [readStrArgFn]
            mov name, eax
        }
        if (!name || !name[0]) {
            KBLog("UIFrame: Game.uiRestore — null/empty arg");
            return 0;
        }
        auto it = g_uiReplacements.find(name);
        if (it != g_uiReplacements.end()) {
            it->second.active = false;
            KBLog("UIFrame: Game.uiRestore(%s)", name);
        }
    } else {
        KBLog("UIFrame: Game.uiRestore — wrong arg count (got %d, expected 1)", argCount);
    }
    return 0;
}

static void UiInspectPushLine(void* vm_state, const char* data, int start, int end) {
    DWORD pushStrFn = g_kbBase + 0x2BD0E0;
    // Temporarily null-terminate the line
    char saved = ((char*)data)[end];
    ((char*)data)[end] = '\0';
    const char* lineData = data + start;
    __asm {
        mov edx, lineData
        mov ecx, vm_state
        call dword ptr [pushStrFn]
    }
    ((char*)data)[end] = saved;
}

static int __fastcall UIFrame_LuaUiInspect(void* vm_state) {
    if (!g_kbBase) return 0;
    DWORD getArgCountFn = g_getArgCountFn;
    DWORD readStrArgFn = g_readStrArgFn;
    DWORD readNumArgFn = g_kbBase + 0x2BCE10;
    int argCount = 0;
    __asm {
        mov ecx, vm_state
        call dword ptr [getArgCountFn]
        mov argCount, eax
    }
    if (argCount < 1) return 0;
    char* name = NULL;
    __asm {
        mov ecx, vm_state
        mov edx, 1
        call dword ptr [readStrArgFn]
        mov name, eax
    }
    if (!name || !name[0]) return 0;
    auto it = g_uiReplacements.find(name);
    if (it == g_uiReplacements.end()) return 0;
    UiReplacement& rep = it->second;
    char* data = rep.mergedData ? rep.mergedData : rep.origCopy;
    int size = rep.mergedData ? rep.mergedSize : rep.origSize;
    if (!data || size <= 0) return 0;
    if (argCount >= 2) {
        float lineNumF = 0;
        __asm {
            mov ecx, vm_state
            mov edx, 2
            call dword ptr [readNumArgFn]
            fstp dword ptr [lineNumF]
        }
        int lineNum = (int)lineNumF;
        int pos = 0, idx = 1;
        while (pos < size && idx < lineNum) {
            if (data[pos] == '\n') idx++;
            pos++;
        }
        if (pos >= size) return 0;
        int end = pos;
        while (end < size && data[end] != '\n') end++;
        if (end > pos) {
            UiInspectPushLine(vm_state, data, pos, end);
            return 1;
        }
        return 0;
    }
    UiInspectPushLine(vm_state, data, 0, size);
    return 1;
}

// ── on_ui_load dispatch helper ───────────────────────────────────────────────
// Calls a single Lua handler function for a .ui filename using the game's own
// ENTER_FUNC → CALL_HANDLER → CALL_FN → POP sequence.
//
// Calling conventions (confirmed via the binary analysis):
//   ENTER_FUNC: __thiscall ECX=ctx, stack=[vm_state], retn 4
//   CALL_HANDLER: __thiscall ECX=ctx, stack=[funcName], retn 4
//   CALL_FN: __thiscall ECX=&vm_state, stack=[1,1], retn 8
//   POP: __thiscall ECX=ctx, stack=[index], retn 4
//
// The old code had 3 bugs:
//   1. ENTER_FUNC was called with no stack arg → retn 4 corrupted stack
//   2. CALL_HANDLER was followed by add esp,4 → retn 4 + add esp,4 = double pop
//   3. CALL_FN was missing entirely → handler was looked up but never executed

static void UiLoadDispatchOne(const char* filename, void* vm_state, const char* funcName) {
    DWORD pushStrFn   = g_kbBase + 0x2BD0E0;
    DWORD enterFunc   = g_kbBase + 0x299870;
    DWORD callHandler = g_kbBase + 0x299910;
    DWORD callFn      = g_kbBase + 0x299DE0;
    DWORD popFn       = g_kbBase + 0x299850;

    char ctx[256];
    memset(ctx, 0, sizeof(ctx));
    int handlerFound = 0;

    // Step 1: ENTER_FUNC(ECX=ctx, stack=[vm_state]) — retn 4
    __asm {
        mov eax, vm_state
        push eax
        lea ecx, ctx
        call dword ptr [enterFunc]
    }

    // Step 2: CALL_HANDLER(ECX=ctx, stack=[funcName]) — retn 4
    //   pushes funcName, looks up function → stack: [..., func_value]
    __asm {
        push funcName
        lea ecx, ctx
        call dword ptr [callHandler]
        and eax, 0xFF
        mov handlerFound, eax
    }

    if (!handlerFound) return;

    // Step 3: push filename arg → stack: [..., func_value, filename_string]
    __asm {
        mov edx, filename
        mov ecx, vm_state
        call dword ptr [pushStrFn]
    }

    // Step 4: CALL_FN(ECX=&vm_state, stack=[1, 1]) — retn 8
    __asm {
        push 1
        push 1
        lea ecx, vm_state
        call dword ptr [callFn]
    }

    // Step 5: POP(ECX=ctx, stack=[-1]) — retn 4
    __asm {
        push -1
        lea ecx, ctx
        call dword ptr [popFn]
    }
}

// ── Apply merge to saved VFS file object ────────────────────────────────────

static void ApplyMergeNow(const std::string& name) {
    auto it = g_uiReplacements.find(name);
    if (it == g_uiReplacements.end()) return;
    UiReplacement& rep = it->second;
    if (!rep.active || !rep.lastFileObj || !rep.origCopy || rep.origSize <= 0) return;

    char** objData = (char**)((char*)rep.lastFileObj + VFS_FILE_OBJ_DATA_OFFSET);
    int* objSize = (int*)((char*)rep.lastFileObj + VFS_FILE_OBJ_SIZE_OFFSET);

    bool hasMergeWork = (rep.addition && rep.additionSize > 0) ||
                        rep.exclElementCount > 0 ||
                        rep.exclPositionCount > 0;
    if (!hasMergeWork) return;

    if (rep.mergedData) GameFree(rep.mergedData);
    rep.mergedData = NULL;
    rep.mergedSize = 0;

    char* current = rep.origCopy;
    int currentSize = rep.origSize;
    char* newBuf = NULL;
    int newSize = 0;

    for (int i = 0; i < rep.exclElementCount; i++) {
        newBuf = RemoveBlocksByElementId(current, currentSize, rep.exclElements[i], &newSize);
        if (newBuf) { if (current != rep.origCopy) GameFree(current); current = newBuf; currentSize = newSize; }
    }
    for (int i = 0; i < rep.exclPositionCount; i++) {
        newBuf = RemoveBlocksByPosition(current, currentSize,
            rep.exclPositions[i][0], rep.exclPositions[i][1],
            rep.exclPositions[i][2], rep.exclPositions[i][3], &newSize);
        if (newBuf) { if (current != rep.origCopy) GameFree(current); current = newBuf; currentSize = newSize; }
    }
    if (rep.addition && rep.additionSize > 0) {
        int beforeLen = 0, afterLen = currentSize;
        if (rep.insertMode == 1) {
            // Mode 1: insert at beginning
            beforeLen = 0;
        } else if (rep.insertMode == 2 && rep.insertLine > 0) {
            // Mode 2: insert before specific line
            int ln = 1, p = 0;
            while (p < currentSize && ln < rep.insertLine) {
                if (current[p] == '\n') ln++;
                p++;
            }
            beforeLen = p;
        } else {
            // Mode 0 (default): insert before gui_end
            const char* guiEnd = strstr(current, "gui_end");
            beforeLen = guiEnd ? (int)(guiEnd - current) : currentSize;
        }
        int totalLen = beforeLen + rep.additionSize + (currentSize - beforeLen);
        char* combined = (char*)GameAlloc(totalLen + 1);
        if (combined) {
            memcpy(combined, current, beforeLen);
            memcpy(combined + beforeLen, rep.addition, rep.additionSize);
            memcpy(combined + beforeLen + rep.additionSize, current + beforeLen, currentSize - beforeLen);
            combined[totalLen] = '\0';
            if (current != rep.origCopy) GameFree(current);
            current = combined; currentSize = totalLen;
        }
    }

    // Don't set mergedData if it would alias origCopy — prevents GameFree(origCopy)
    if (current == rep.origCopy) {
        rep.mergedData = NULL;
        rep.mergedSize = 0;
    } else {
        rep.mergedData = current;
        rep.mergedSize = currentSize;
    }
    if (rep.mergedData && rep.mergedSize > 0) {
        *objData = rep.mergedData;
        *objSize = rep.mergedSize;
    }
}

// ── Flush buffered .ui filenames to Lua handlers (called from Lua C functions) ──

static void FlushUiLoadBuffer(void* vm_state) {
    if (g_uiHandlerCount == 0 || g_uiLoadBufferCount == 0) return;

    static bool g_flushing = false;
    if (g_flushing) return;
    g_flushing = true;

    char snapshot[MAX_BUFFERED_UI][MAX_UI_FILENAME];
    int snapshotCount = g_uiLoadBufferCount;
    memcpy(snapshot, g_uiLoadBuffer, snapshotCount * MAX_UI_FILENAME);
    g_uiLoadBufferCount = 0;

    for (int fi = 0; fi < snapshotCount; fi++) {
        for (int hi = 0; hi < g_uiHandlerCount; hi++) {
            __try {
                UiLoadDispatchOne(snapshot[fi], vm_state, g_uiHandlerNames[hi]);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                KBLog("UIFrame: FlushUiLoadBuffer crashed '%s' for '%s'",
                    g_uiHandlerNames[hi], snapshot[fi]);
            }
        }
    }

    g_flushing = false;
}

// ── Dispatch from VFS hook (resolve vm_state fresh each time via chain) ──

static void DispatchUiLoadHandlers() {
    if (g_uiHandlerCount == 0 || g_uiLoadBufferCount == 0) return;

    // Resolve vm_state via game global chain (same as core's ResolveVMState)
    // No caching — avoids stale pointer after save-load
    void* vm_state = NULL;
    __try {
        DWORD baseStruct = *(DWORD*)(g_kbBase + 0x017A3F24);
        if (baseStruct) {
            DWORD mainGameObj = *(DWORD*)(baseStruct + 0x14);
            if (mainGameObj) vm_state = *(void**)(mainGameObj + 0x10);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!vm_state) return;

    static bool g_insideDispatch = false;
    if (g_insideDispatch) return;
    g_insideDispatch = true;

    char snapshot[MAX_BUFFERED_UI][MAX_UI_FILENAME];
    int snapshotCount = g_uiLoadBufferCount;
    memcpy(snapshot, g_uiLoadBuffer, snapshotCount * MAX_UI_FILENAME);
    g_uiLoadBufferCount = 0;

    for (int fi = 0; fi < snapshotCount; fi++) {
        for (int hi = 0; hi < g_uiHandlerCount; hi++) {
            __try {
                UiLoadDispatchOne(snapshot[fi], vm_state, g_uiHandlerNames[hi]);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                KBLog("UIFrame: VFS dispatch crashed '%s' for '%s'",
                    g_uiHandlerNames[hi], snapshot[fi]);
            }
        }
    }

    g_insideDispatch = false;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_pluginModule = hinstDLL;
    }
    return TRUE;
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* intfc) {
    KBLog("UIFrame: loading (v%d)", intfc->kbseVersion);
    g_intfc = intfc;
    HMODULE hMod = GetModuleHandleA("kb.exe");
    if (!hMod) hMod = GetModuleHandleA("kbDarkside.exe");
    if (hMod) {
        g_kbBase = (DWORD)hMod;
        g_getArgCountFn = g_kbBase + 0x2BCA80;
        g_readStrArgFn  = g_kbBase + 0x2BCE90;
        g_gameMalloc = g_kbBase + 0x298C00;
        g_gameFree   = g_kbBase + 0x298F00;
    }

    // Parse uiframeworkhandler.txt for on_ui_load handlers
    ParseUiLoadHandlerFile();

    if (!InstallExecHook()) { KBLog("UIFrame: WARNING — Exec hook installation failed"); }
    if (intfc->RegisterLuaCFunction) {
        intfc->RegisterLuaCFunction("Game", "uiAdd",         (KBSE_LuaFunction)UIFrame_LuaUiAdd);
        intfc->RegisterLuaCFunction("Game", "uiDel",         (KBSE_LuaFunction)UIFrame_LuaUiDel);
        intfc->RegisterLuaCFunction("Game", "uiDelByElement", (KBSE_LuaFunction)UIFrame_LuaUiDelByElement);
        intfc->RegisterLuaCFunction("Game", "uiDelByPos",    (KBSE_LuaFunction)UIFrame_LuaUiDelByPos);
        intfc->RegisterLuaCFunction("Game", "uiCheckElement", (KBSE_LuaFunction)UIFrame_LuaUiCheckElement);
        intfc->RegisterLuaCFunction("Game", "uiCheckPos",     (KBSE_LuaFunction)UIFrame_LuaUiCheckPos);
        intfc->RegisterLuaCFunction("Game", "uiReplace",     (KBSE_LuaFunction)UIFrame_LuaUiReplace);
        intfc->RegisterLuaCFunction("Game", "uiRestore",     (KBSE_LuaFunction)UIFrame_LuaUiRestore);
        intfc->RegisterLuaCFunction("Game", "uiInspect",     (KBSE_LuaFunction)UIFrame_LuaUiInspect);
    }

    KBLog("UIFrame: loaded OK (on_ui_load dispatches from VFS hook, %d handler(s))", g_uiHandlerCount);
    return true;
}
