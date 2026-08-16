// ===========================================================================
// kbse_saveguard.cpp — KBSE 存档保护器 (save guardian, v1)
//
// 目标：KBCW 存档损坏（坏档）比闪退更不能接受。本插件在游戏保存时自动备份、
// 校验存档完整性（ZIP 结构 + 条目 CRC）、检测到结构性坏档立即回滚并弹窗提示，
// 让 iocache 这类开发期 bug 再也无法毁掉进度。
//
// 存档机制（已实测 + 反编译确认）：
//   * 存档 = %USERPROFILE%\Documents\My Games\Kings Bounty Crossworlds\$save\*.sav
//   * .sav 实为 ZIP（PK\x03\x04），恰好 3 个条目：savedata / saveinfo / savecrc，
//     全部 STORED（method=0，无 ZIP 层压缩），每条目带 CRC-32。
//   * 游戏写存档路径（保存函数）：
//       写临时文件 → DeleteFileA(旧 .sav) → MoveFileA(临时 → .sav)
//     所以 CreateFileW 钩子永远看不到 .sav 本体；必须钩 DeleteFileA / MoveFileA。
//
// 正确性铁律（继承 iocache 教训）：
//   * 回调入口 TryEnterCriticalSection（崩溃路径绝不阻塞）。
//   * 插件自身文件 IO 全部走 core 的 Real* trampoline（绝不重入钩子）。
//   * MessageBox 只在锁外弹出（绝不持锁弹模态框）。
//   * 备份目录放 $save 的兄弟目录 kbse_backup（绝不放进 $save，避免游戏把备份
//     当存档加载/显示）。
//
// 配置（kbse_saveguard.ini，[saveguard] 节）：
//   enabled=1  max_versions=10  save_dir=<可选，覆盖默认存档目录>
//   save_stream_capacity=<字节>：存档内存流初始容量补丁（默认 8388608 = 8MB，
//     0 或 <=2097152 表示保持原版 2MB 不补丁）。见 ApplySaveStreamCapacityPatch。
// ===========================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ── 配置（ini 可覆盖）───────────────────────────────────────────────────────
static bool   g_enabled      = true;
static int    g_maxVersions  = 10;          // 每槽位滚动保留份数
static DWORD  g_streamCap    = 0x800000;    // 存档内存流初始容量(字节)，默认 8MB
static char   g_saveDir[MAX_PATH] = {0};    // 存档目录（默认由 CSIDL_PERSONAL 推导）
static char   g_backupDir[MAX_PATH] = {0};  // 备份目录（$save 的兄弟目录 kbse_backup）

// ── 全局状态 ────────────────────────────────────────────────────────────────
static CRITICAL_SECTION          g_lock;
static const KBSEInterface*      g_kbse = NULL;
static volatile bool             g_shutdown = false;

// ── 写档句柄跟踪（机制B：CreateFileW 直接覆盖写 .sav → CloseHandle 校验）────
struct SaveHandleEntry { HANDLE handle; char path[MAX_PATH]; };
static SaveHandleEntry g_saveHandles[64];
static int             g_saveHandleCount = 0;

// ── 本会话已提示过的"无法自动修复"坏档（避免读档列表时反复弹窗）──────────────
static char g_warnedSaves[32][MAX_PATH];
static int  g_warnedSaveCount = 0;

static bool WasWarned(const char* path) {
    for (int i = 0; i < g_warnedSaveCount; i++)
        if (_stricmp(g_warnedSaves[i], path) == 0) return true;
    return false;
}
static void MarkWarned(const char* path) {
    if (g_warnedSaveCount < 32) strcpy_s(g_warnedSaves[g_warnedSaveCount++], MAX_PATH, path);
}

// 崩溃安全锁（同 iocache）：回调入口 TryEnter；内层阻塞 Enter/Leave 用于"已持锁
// 区间内做系统调用"。
static inline bool TryLock()   { return TryEnterCriticalSection(&g_lock) != FALSE; }
static inline void Unlock()    { LeaveCriticalSection(&g_lock); }

// ── 小工具 ──────────────────────────────────────────────────────────────────

static const char* FileNameOf(const char* path) {
    const char* s = strrchr(path, '\\');
    return s ? s + 1 : path;
}

static void BuildTimestamp(char* out, size_t outSize) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    _snprintf(out, outSize, "%04u%02u%02u_%02u%02u%02u_%03u",
              st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
}

// 路径是否为本插件的存档文件：位于 saveDir 下且以 .sav 结尾（大小写不敏感）。
static bool IsSaveFile(const char* path) {
    if (!path || g_saveDir[0] == 0) return false;
    size_t plen = strlen(path);
    if (plen < 4) return false;
    if (_stricmp(path + plen - 4, ".sav") != 0) return false;
    size_t dlen = strlen(g_saveDir);
    if (plen < dlen) return false;
    if (_strnicmp(path, g_saveDir, dlen) != 0) return false;
    if (path[dlen] != '\\' && path[dlen] != 0) return false;
    return true;
}

// ── 文件 IO（全部走 Real* trampoline，绝不重入钩子）─────────────────────────

static bool CopyFileReal(const char* src, const char* dst) {
    if (!g_kbse || !g_kbse->RealCreateFileA || !g_kbse->RealReadFile) return false;
    HANDLE hs = g_kbse->RealCreateFileA(src, GENERIC_READ, FILE_SHARE_READ, NULL,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hs == INVALID_HANDLE_VALUE) return false;
    HANDLE hd = g_kbse->RealCreateFileA(dst, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hd == INVALID_HANDLE_VALUE) { CloseHandle(hs); return false; }

    char buf[65536];
    bool ok = true;
    for (;;) {
        DWORD read = 0, written = 0;
        if (!g_kbse->RealReadFile(hs, buf, sizeof(buf), &read, NULL)) { ok = false; break; }
        if (read == 0) break;   // EOF
        if (!WriteFile(hd, buf, read, &written, NULL) || written != read) { ok = false; break; }
    }
    CloseHandle(hd);
    CloseHandle(hs);
    return ok;
}

// 在句柄上定位并读取（RealSetFilePointerEx + RealReadFile）。
static bool ReadAt(HANDLE h, DWORD64 off, void* buf, DWORD len, DWORD* got) {
    if (!g_kbse || !g_kbse->RealSetFilePointerEx || !g_kbse->RealReadFile) return false;
    LARGE_INTEGER li, np;
    li.QuadPart = (LONGLONG)off;
    if (!g_kbse->RealSetFilePointerEx(h, li, &np, FILE_BEGIN)) return false;
    DWORD rd = 0;
    if (!g_kbse->RealReadFile(h, buf, len, &rd, NULL)) return false;
    if (got) *got = rd;
    return true;
}

// ── ZIP 完整性校验 ──────────────────────────────────────────────────────────
// light=true：只做 EOCD + 中央目录结构校验（快，启动扫描用）。
// light=false：额外逐条目校验数据 CRC-32（写后检测用）。
// 失败时 reason 填原因（英文）。
// openFailed（可选 out）：仅当"文件根本打不开"（不存在/被临时占用/共享冲突）
// 时为 true —— 这是瞬态 IO 失败，不是坏档证据，调用方应跳过回滚而非误判损坏。

static DWORD Crc32Update(DWORD crc, const void* data, size_t len) {
    const unsigned char* p = (const unsigned char*)data;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++) {
            crc = (crc & 1) ? (crc >> 1) ^ 0xEDB88320u : (crc >> 1);
        }
    }
    return crc;
}

static void SetReason(char* reason, int reasonSize, const char* msg) {
    if (reason && reasonSize > 0) {
        strncpy_s(reason, reasonSize, msg, _TRUNCATE);
    }
}

static DWORD GetU32(const unsigned char* p) {
    return (DWORD)p[0] | ((DWORD)p[1] << 8) | ((DWORD)p[2] << 16) | ((DWORD)p[3] << 24);
}
static WORD GetU16(const unsigned char* p) {
    return (WORD)((WORD)p[0] | ((WORD)p[1] << 8));
}

static bool ValidateSaveZip(const char* path, char* reason, int reasonSize, bool light, bool* openFailed) {
    if (openFailed) *openFailed = false;
    if (!g_kbse || !g_kbse->RealCreateFileA) { SetReason(reason, reasonSize, "no real IO"); return false; }
    HANDLE h = g_kbse->RealCreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        SetReason(reason, reasonSize, "cannot open");
        if (openFailed) *openFailed = true;   // 打不开 ≠ 坏档（可能被占用/杀软扫描）
        return false;
    }

    DWORD size = GetFileSize(h, NULL);
    bool ok = true;

    // 1) EOCD：读尾部（EOCD 22 字节 + 至多 64KB 注释），反向扫描 "PK\x05\x06"。
    DWORD tailLen = (size < 65557) ? size : 65557;
    unsigned char* tail = (unsigned char*)malloc(tailLen);
    DWORD got = 0;
    if (!tail || !ReadAt(h, (DWORD64)size - tailLen, tail, tailLen, &got) || got < 22) {
        SetReason(reason, reasonSize, "short file");
        ok = false;
    }
    int eocdRel = -1;
    if (ok) {
        for (int i = (int)got - 22; i >= 0; i--) {
            if (tail[i] == 0x50 && tail[i+1] == 0x4B && tail[i+2] == 0x05 && tail[i+3] == 0x06) {
                eocdRel = i; break;
            }
        }
        if (eocdRel < 0) { SetReason(reason, reasonSize, "no EOCD (truncated)"); ok = false; }
    }

    WORD  entCount = 0;
    DWORD cdSize = 0, cdOff = 0;
    if (ok) {
        entCount = GetU16(tail + eocdRel + 10);
        cdSize   = GetU32(tail + eocdRel + 12);
        cdOff    = GetU32(tail + eocdRel + 16);
        if (entCount == 0 || entCount > 64) { SetReason(reason, reasonSize, "bad entry count"); ok = false; }
        else if (cdOff + cdSize > size)      { SetReason(reason, reasonSize, "central dir out of range"); ok = false; }
        else if (cdSize == 0 || cdSize > (4u * 1024 * 1024)) {
            SetReason(reason, reasonSize, "central dir size invalid"); ok = false;
        }
    }

    // 2) 中央目录逐条目解析（+ 可选数据 CRC）。
    unsigned char* cd = NULL;
    if (ok) {
        cd = (unsigned char*)malloc(cdSize);
        DWORD cdGot = 0;
        if (!cd || !ReadAt(h, cdOff, cd, cdSize, &cdGot) || cdGot != cdSize) {
            SetReason(reason, reasonSize, "central dir read fail"); ok = false;
        }
    }
    if (ok) {
        DWORD p = 0;
        for (int e = 0; e < entCount && ok; e++) {
            if (p + 46 > cdSize) { SetReason(reason, reasonSize, "central dir truncated"); ok = false; break; }
            if (cd[p] != 0x50 || cd[p+1] != 0x4B || cd[p+2] != 0x01 || cd[p+3] != 0x02) {
                SetReason(reason, reasonSize, "bad central dir signature"); ok = false; break;
            }
            DWORD crc   = GetU32(cd + p + 16);
            DWORD csize = GetU32(cd + p + 20);
            WORD  method = GetU16(cd + p + 10);   // 0=stored, 8=deflate
            WORD  nlen  = GetU16(cd + p + 28);
            WORD  elen  = GetU16(cd + p + 30);
            WORD  clen  = GetU16(cd + p + 32);
            DWORD lho   = GetU32(cd + p + 42);

            // 本地文件头签名 + 数据偏移
            unsigned char lh[30];
            DWORD lhGot = 0;
            if (lho + 30 > size) { SetReason(reason, reasonSize, "local header out of range"); ok = false; break; }
            if (!ReadAt(h, lho, lh, 30, &lhGot) || lhGot < 30) {
                SetReason(reason, reasonSize, "local header read fail"); ok = false; break;
            }
            if (lh[0] != 0x50 || lh[1] != 0x4B || lh[2] != 0x03 || lh[3] != 0x04) {
                SetReason(reason, reasonSize, "bad local header signature"); ok = false; break;
            }
            WORD  lnlen = GetU16(lh + 26);
            WORD  lelen = GetU16(lh + 28);
            DWORD64 dataOff = (DWORD64)lho + 30 + lnlen + lelen;

            if (!light && method == 0) {
                // 仅 STORED 条目可逐字节校验数据 CRC-32（KBCW 存档全为 stored）。
                // deflate 条目需 inflate 才能重算 CRC，此处跳过（结构校验已足够抓截断）。
                DWORD crcCalc = 0xFFFFFFFFu;
                DWORD64 remaining = csize;
                DWORD64 pos = dataOff;
                unsigned char chunk[65536];
                while (remaining > 0) {
                    DWORD want = (remaining > (DWORD64)sizeof(chunk)) ? (DWORD)sizeof(chunk) : (DWORD)remaining;
                    DWORD r = 0;
                    if (!ReadAt(h, pos, chunk, want, &r) || r != want) {
                        SetReason(reason, reasonSize, "entry data read fail"); ok = false; break;
                    }
                    crcCalc = Crc32Update(crcCalc, chunk, r);
                    pos += r; remaining -= r;
                }
                if (ok && (crcCalc ^ 0xFFFFFFFFu) != crc) {
                    SetReason(reason, reasonSize, "entry CRC mismatch"); ok = false;
                }
            }
            if (!ok) break;
            p += 46 + nlen + elen + clen;
        }
    }

    if (tail) free(tail);
    if (cd) free(cd);
    CloseHandle(h);
    return ok;
}

// ── 备份（快照 + 滚动淘汰）──────────────────────────────────────────────────

static bool FindLatestBackup(const char* base, char* out, size_t outSize) {
    char pattern[MAX_PATH];
    _snprintf(pattern, MAX_PATH, "%s\\%s.bak.*", g_backupDir, base);
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE) return false;
    char latest[MAX_PATH] = {0};
    do {
        if (strcmp(fd.cFileName, latest) > 0) strcpy_s(latest, MAX_PATH, fd.cFileName);
    } while (FindNextFileA(hf, &fd));
    FindClose(hf);
    if (latest[0] == 0) return false;
    _snprintf(out, outSize, "%s\\%s", g_backupDir, latest);
    return true;
}

static void PruneSlot(const char* base) {
    if (g_maxVersions <= 0) return;
    char pattern[MAX_PATH];
    _snprintf(pattern, MAX_PATH, "%s\\%s.bak.*", g_backupDir, base);
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;

    char names[512][MAX_PATH];
    int cnt = 0;
    do {
        if (cnt < 512) strcpy_s(names[cnt++], MAX_PATH, fd.cFileName);
    } while (FindNextFileA(hf, &fd));
    FindClose(hf);

    // 时间戳定宽 → 字典序 = 时间序；淘汰最旧直到 <= maxVersions。
    while (cnt > g_maxVersions) {
        int oldest = 0;
        for (int i = 1; i < cnt; i++)
            if (strcmp(names[i], names[oldest]) < 0) oldest = i;
        char full[MAX_PATH];
        _snprintf(full, MAX_PATH, "%s\\%s", g_backupDir, names[oldest]);
        if (g_kbse && g_kbse->RealDeleteFileA) g_kbse->RealDeleteFileA(full);
        for (int i = oldest; i < cnt - 1; i++) strcpy_s(names[i], MAX_PATH, names[i + 1]);
        cnt--;
    }
}

// 快照：把现有存档复制到备份目录（<basename>.bak.<时间戳>），并滚动淘汰。
static bool SnapshotSave(const char* savePath) {
    const char* base = FileNameOf(savePath);
    char ts[32];
    BuildTimestamp(ts, sizeof(ts));
    char dst[MAX_PATH];
    _snprintf(dst, MAX_PATH, "%s\\%s.bak.%s", g_backupDir, base, ts);
    CreateDirectoryA(g_backupDir, NULL);
    if (!CopyFileReal(savePath, dst)) return false;
    KBLog("SaveGuard: snapshot %s -> %s", savePath, dst);
    PruneSlot(base);
    return true;
}

// 回滚：把坏档改名留证（.corrupt.<时间戳>），再用该槽位最新备份覆盖回去。
// 调用方须已持锁。
static bool RollbackSave(const char* savePath) {
    const char* base = FileNameOf(savePath);
    char ts[32];
    BuildTimestamp(ts, sizeof(ts));
    char corrupt[MAX_PATH];
    _snprintf(corrupt, MAX_PATH, "%s.corrupt.%s", savePath, ts);

    if (!g_kbse || !g_kbse->RealMoveFileA || !g_kbse->RealDeleteFileA) return false;

    if (!g_kbse->RealMoveFileA(savePath, corrupt)) {
        KBLog("SaveGuard: rollback: could not move corrupt save aside (%s)", savePath);
        return false;
    }
    char backup[MAX_PATH] = {0};
    if (!FindLatestBackup(base, backup, MAX_PATH)) {
        g_kbse->RealMoveFileA(corrupt, savePath);   // 无备份可回滚 → 还原现场
        KBLog("SaveGuard: rollback: no backup for %s", savePath);
        return false;
    }
    if (!CopyFileReal(backup, savePath)) {
        g_kbse->RealMoveFileA(corrupt, savePath);   // 拷贝失败 → 还原现场
        KBLog("SaveGuard: rollback: copy failed for %s", savePath);
        return false;
    }
    KBLog("SaveGuard: rollback OK %s <- %s (corrupt kept at %s)", savePath, backup, corrupt);
    return true;
}

// ── 弹窗提示（英文）─────────────────────────────────────────────────────────
static void AlertCorruption(const char* saveName) {
    char msg[1024];
    _snprintf(msg, sizeof(msg),
              "Corrupted save detected and repaired.\n\n"
              "File: %s\n\n"
              "The save was restored from a backup. Please save again.\n"
              "If it still fails, exit the game immediately and back up your save.",
              saveName);
    MessageBoxA(NULL, msg, "KBSE SaveGuard", MB_OK | MB_ICONWARNING);
    KBLog("SaveGuard: alerted corruption for %s", saveName);
}

// ── 机制B：CreateFileW 直接覆盖写 .sav（快照 + 拦截跟踪句柄 → CloseHandle 校验）──
// 来源见 kb.exe 反编译：保存函数用 CreateFileW(GENERIC_WRITE, CREATE_ALWAYS)
// + WriteFile + CloseHandle 直接写覆盖文件（不走 DeleteFileA/MoveFileA）。
static bool IsSaveWriteOpen(const char* path, DWORD access, DWORD disp) {
    if (!IsSaveFile(path)) return false;
    if (access & GENERIC_WRITE) return true;
    return disp == CREATE_ALWAYS || disp == TRUNCATE_EXISTING || disp == OPEN_ALWAYS;
}

// 读档前校验（存量坏档就读前先修/提示）。轻量 EOCD 校验（快），坏档尽量用备份
// 修复；无备份则弹窗明确提示"该档损坏、无法自动修复"（每档本会话只提示一次）。
static void ValidateAndRepairOnRead(const char* path) {
    char reason[256] = {0};
    bool openFailed = false;
    if (ValidateSaveZip(path, reason, sizeof(reason), /*light=*/true, &openFailed)) return;   // 完好
    if (openFailed) {
        // 瞬态打不开（占用/共享冲突/杀软扫描）——不是坏档证据，静默跳过，绝不回滚
        KBLog("SaveGuard: pre-read check skipped (cannot open): %s", path);
        return;
    }

    KBLog("SaveGuard: broken save before read: %s (%s)", path, reason);

    bool repaired = false;
    if (TryLock()) { repaired = RollbackSave(path); Unlock(); }

    if (repaired) {
        KBLog("SaveGuard: pre-read REPAIRED %s", path);
        AlertCorruption(FileNameOf(path));          // 已修复 → 弹"已修复"窗
        return;
    }
    // 无备份可修：本会话每档只提示一次，避免读档列表时反复弹窗
    bool already = false;
    if (TryLock()) {
        already = WasWarned(path);
        if (!already) MarkWarned(path);
        Unlock();
    }
    if (already) return;
    KBLog("SaveGuard: pre-read CANNOT REPAIR %s", path);
    char msg[1024];
    _snprintf(msg, sizeof(msg),
              "Save file is corrupted and has NO backup to restore.\n\n"
              "File: %s\n\n"
              "It cannot be recovered automatically. Delete it or restore a manual backup.",
              FileNameOf(path));
    MessageBoxA(NULL, msg, "KBSE SaveGuard", MB_OK | MB_ICONERROR);
}

static bool OnCreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
        LPSECURITY_ATTRIBUTES lpsa, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
        HANDLE hTemplateFile, HANDLE* outHandle) {
    if (!g_enabled || g_shutdown || !lpFileName) return false;
    char path[MAX_PATH];
    if (!WideCharToMultiByte(CP_ACP, 0, lpFileName, -1, path, MAX_PATH, NULL, NULL))
        return false;
    if (!IsSaveFile(path)) return false;

    if (!IsSaveWriteOpen(path, dwDesiredAccess, dwCreationDisposition)) {
        // 读打开：读档前先校验/修复存量坏档
        ValidateAndRepairOnRead(path);
        return false;
    }

    // 写打开（机制B：CreateFileW 直接覆盖写 .sav）
    KBLog("SaveGuard: [cfw] WRITE .sav: %s (access=0x%X disp=0x%X)",
          path, dwDesiredAccess, dwCreationDisposition);

    // 覆盖前快照（真 CreateFileW 截断之前，现有档仍完整）
    if (TryLock()) { SnapshotSave(path); Unlock(); }

    // 拦截：用真 CreateFileW 打开并获得句柄，记录 handle→path 供 CloseHandle 校验
    HANDLE h = g_kbse->RealCreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
                                        lpsa, dwCreationDisposition, dwFlagsAndAttributes,
                                        hTemplateFile);
    if (h != INVALID_HANDLE_VALUE) {
        if (TryLock()) {
            if (g_saveHandleCount < 64) {
                g_saveHandles[g_saveHandleCount].handle = h;
                strcpy_s(g_saveHandles[g_saveHandleCount].path, MAX_PATH, path);
                g_saveHandleCount++;
            }
            Unlock();
        }
    }
    *outHandle = h;
    return true;
}

static bool OnCreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
        LPSECURITY_ATTRIBUTES lpsa, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
        HANDLE hTemplateFile, HANDLE* outHandle) {
    if (!g_enabled || g_shutdown || !lpFileName) return false;
    if (!IsSaveFile(lpFileName)) return false;

    if (!IsSaveWriteOpen(lpFileName, dwDesiredAccess, dwCreationDisposition)) {
        // 读打开：读档前先校验/修复存量坏档
        ValidateAndRepairOnRead(lpFileName);
        return false;
    }

    // 写打开（机制B）
    KBLog("SaveGuard: [cfa] WRITE .sav: %s (access=0x%X disp=0x%X)",
          lpFileName, dwDesiredAccess, dwCreationDisposition);

    if (TryLock()) { SnapshotSave(lpFileName); Unlock(); }

    HANDLE h = g_kbse->RealCreateFileA(lpFileName, dwDesiredAccess, dwShareMode,
                                        lpsa, dwCreationDisposition, dwFlagsAndAttributes,
                                        hTemplateFile);
    if (h != INVALID_HANDLE_VALUE) {
        if (TryLock()) {
            if (g_saveHandleCount < 64) {
                g_saveHandles[g_saveHandleCount].handle = h;
                strcpy_s(g_saveHandles[g_saveHandleCount].path, MAX_PATH, lpFileName);
                g_saveHandleCount++;
            }
            Unlock();
        }
    }
    *outHandle = h;
    return true;
}

// CloseHandle post-hook：写档句柄关闭后校验 .sav，坏则回滚 + 弹窗。
static void OnCloseHandle(HANDLE hObject) {
    if (!g_enabled || g_shutdown) return;
    char path[MAX_PATH] = {0};
    bool found = false;
    if (TryLock()) {
        for (int i = 0; i < g_saveHandleCount; i++) {
            if (g_saveHandles[i].handle == hObject) {
                strcpy_s(path, MAX_PATH, g_saveHandles[i].path);
                g_saveHandles[i] = g_saveHandles[g_saveHandleCount - 1];
                g_saveHandleCount--;
                found = true;
                break;
            }
        }
        Unlock();
    }
    if (!found) return;

    char reason[256] = {0};
    bool openFailed = false;
    if (ValidateSaveZip(path, reason, sizeof(reason), false, &openFailed)) return;   // 完好
    if (openFailed) {
        KBLog("SaveGuard: post-write check skipped (cannot open): %s", path);
        return;
    }

    KBLog("SaveGuard: CORRUPT save detected after write: %s (%s)", path, reason);
    bool rolled = false;
    if (TryLock()) { rolled = RollbackSave(path); Unlock(); }
    KBLog("SaveGuard: rollback %s for %s", rolled ? "OK" : "FAILED", path);
    AlertCorruption(FileNameOf(path));
}

// ── 回调 ────────────────────────────────────────────────────────────────────

// DeleteFileA 前钩：游戏删旧 .sav 之前先快照（保留最后一份好档）。
static void OnDeleteFileA(LPCSTR lpFileName) {
    if (!g_enabled || g_shutdown) return;
    KBLog("SaveGuard: [diag] DeleteFileA: %s", lpFileName ? lpFileName : "(null)");
    if (!IsSaveFile(lpFileName)) return;
    if (!TryLock()) return;
    SnapshotSave(lpFileName);
    Unlock();
}

// MoveFileA 后钩：临时文件重命名成 .sav 后校验，坏则回滚 + 弹窗。
static void OnMoveFileA(LPCSTR src, LPCSTR dst, BOOL result) {
    (void)src;
    if (!g_enabled || g_shutdown) return;
    KBLog("SaveGuard: [diag] MoveFileA: %s -> %s (result=%d)",
          src ? src : "(null)", dst ? dst : "(null)", result);
    if (!result) return;
    if (!IsSaveFile(dst)) return;

    char reason[256] = {0};
    bool openFailed = false;
    if (ValidateSaveZip(dst, reason, sizeof(reason), false, &openFailed)) return;   // 完好
    if (openFailed) {
        // 新 .sav 刚落地、暂时打不开（被占用/共享冲突）——不判坏、不回滚
        KBLog("SaveGuard: post-move check skipped (cannot open): %s", dst);
        return;
    }

    KBLog("SaveGuard: CORRUPT save detected: %s (%s)", dst, reason);

    bool rolled = false;
    bool handled = false;
    if (TryLock()) {
        rolled = RollbackSave(dst);
        handled = true;
        Unlock();
    }
    if (!handled) {
        KBLog("SaveGuard: lock busy during corruption handling, skipping alert (%s)", dst);
        return;
    }
    KBLog("SaveGuard: rollback %s for %s", rolled ? "succeeded" : "FAILED", dst);
    AlertCorruption(FileNameOf(dst));
}

// ── 启动修复（轻量 EOCD 扫描 + 回滚，仅记日志不弹窗）────────────────────────
static void StartupRepair() {
    char pattern[MAX_PATH];
    _snprintf(pattern, MAX_PATH, "%s\\*.sav", g_saveDir);
    WIN32_FIND_DATAA fd;
    HANDLE hf = FindFirstFileA(pattern, &fd);
    if (hf == INVALID_HANDLE_VALUE) return;
    int repaired = 0;
    int unrepairable = 0;
    char unrep[MAX_PATH * 4] = {0};
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        char full[MAX_PATH];
        _snprintf(full, MAX_PATH, "%s\\%s", g_saveDir, fd.cFileName);
        char reason[256] = {0};
        bool openFailed = false;
        if (!ValidateSaveZip(full, reason, sizeof(reason), true, &openFailed)) {
            if (openFailed) continue;   // 瞬态打不开不算坏档（do-while 的 continue 会走 FindNextFileA）
            KBLog("SaveGuard: startup repair: %s is broken (%s)", full, reason);
            if (TryLock()) {
                if (RollbackSave(full)) {
                    repaired++;
                } else {
                    // 无备份可修：记入"不可修"清单 + 标记避免读档时重复弹窗
                    MarkWarned(full);
                    if (unrepairable < 3)
                        _snprintf(unrep + strlen(unrep), sizeof(unrep) - strlen(unrep),
                                  "%s%s", unrepairable ? ", " : "", fd.cFileName);
                    unrepairable++;
                }
                Unlock();
            }
        }
    } while (FindNextFileA(hf, &fd));
    FindClose(hf);
    if (repaired > 0) KBLog("SaveGuard: startup repair restored %d save(s)", repaired);
    if (unrepairable > 0) {
        KBLog("SaveGuard: startup found %d UNREPAIRABLE broken save(s)", unrepairable);
        char msg[2048];
        _snprintf(msg, sizeof(msg),
                  "Some save files are corrupted and have NO backup to restore:\n\n%s\n\n"
                  "They cannot be recovered automatically and may fail to load.\n"
                  "Delete them or restore a manual backup.",
                  unrep[0] ? unrep : "(unknown)");
        MessageBoxA(NULL, msg, "KBSE SaveGuard", MB_OK | MB_ICONERROR);
    }
}

// ── 存档流容量补丁（防 >2MB 存档序列化闪退）───────────────────────────────────
// 崩溃根因（2026-08 实测 + 反编译验证；kb.exe 各构建 SHA256 一致）：
//   * 游戏保存时把序列化数据写入内存输出流 servlib::stream_output_memory_c<2097152>
//     （初始缓冲 malloc 2MB、容量字段 0x200000；内联构造于存档函数，
//     写盘数据指针+实际长度，与容量字段无关）。
//   * 存档序列化超过 2MB 时走扩容分支（stream realloc）：call 自定义堆 realloc
//     （初始堆 realloc，2MB → ~4.2MB）；realloc 返回 NULL 时游戏**不检查**，
//     直接把 NULL 存回缓冲指针 → 拷贝循环写 NULL+写指针(≈2MB) → 0xC0000005 闪退
//     （kbse_crash_20260816_133058.log：写 0x001FD593，当时存档 ≈2.02MB）。
//   * 本补丁把初始缓冲/容量放大到 g_streamCap（默认 8MB），正常存档完全不触碰
//     坏的扩容路径；因写盘用的是实际长度而非容量，放大容量不会污染存档内容。
//   * 补丁点（kb.exe，imagebase 0x400000，偏移即 VA-0x400000）：
//       偏移 0x0CBFB0: B9 00 00 20 00            mov ecx, 200000h        (malloc 大小)
//       偏移 0x0CBFD3: C7 44 24 44 00 00 20 00   mov [esp+44h],200000h   (容量字段)
//     两处立即数改成同一个值；patch 前做字节校验，不匹配则跳过并告警。
static bool ApplySaveStreamCapacityPatch() {
    if (g_streamCap <= 0x200000) {
        KBLog("SaveGuard: save stream capacity patch: skipped (cap=0x%X, original 2MB kept)",
              g_streamCap);
        return false;
    }
    BYTE* base = (BYTE*)GetModuleHandleA(NULL);
    if (!base) {
        KBLog("SaveGuard: save stream capacity patch: no module base");
        return false;
    }
    BYTE* p1 = base + 0x0CBFB0;   // mov ecx, 200000h
    BYTE* p2 = base + 0x0CBFD3;   // mov [esp+44h], 200000h
    const BYTE expect1[5] = { 0xB9, 0x00, 0x00, 0x20, 0x00 };
    const BYTE expect2[8] = { 0xC7, 0x44, 0x24, 0x44, 0x00, 0x00, 0x20, 0x00 };
    if (memcmp(p1, expect1, 5) != 0 || memcmp(p2, expect2, 8) != 0) {
        KBLog("SaveGuard: save stream capacity patch: pattern mismatch at %p/%p "
              "(kb.exe build differs?) — patch NOT applied", (void*)p1, (void*)p2);
        return false;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(p1, 0x40, PAGE_EXECUTE_READWRITE, &oldProt)) {
        KBLog("SaveGuard: save stream capacity patch: VirtualProtect failed");
        return false;
    }
    p1[0] = 0xB9;                                     // B9 <imm32>
    memcpy(p1 + 1, &g_streamCap, 4);
    p2[0] = 0xC7; p2[1] = 0x44; p2[2] = 0x24; p2[3] = 0x44;   // C7 44 24 44 <imm32>
    memcpy(p2 + 4, &g_streamCap, 4);
    VirtualProtect(p1, 0x40, oldProt, &oldProt);
    KBLog("SaveGuard: save stream capacity patched 2MB -> 0x%X bytes (%u MB) "
          "at +0xCBFB0/+0xCBFD3", g_streamCap, g_streamCap / (1024 * 1024));
    return true;
}

// ── ini 解析 ────────────────────────────────────────────────────────────────

static bool ParseIniFile(const char* path) {
    FILE* f = NULL;
    if (fopen_s(&f, path, "r") != 0 || !f) return false;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char* p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == ';' || *p == '#' || *p == '[' || *p == '\n' || *p == '\r' || *p == 0)
            continue;
        char key[128] = {0}, value[384] = {0};
        if (sscanf_s(p, "%127[^= \t]=%383[^\r\n]", key, (unsigned)sizeof(key),
                     value, (unsigned)sizeof(value)) < 2)
            continue;
        if (_stricmp(key, "enabled") == 0) {
            g_enabled = atoi(value) != 0;
        } else if (_stricmp(key, "max_versions") == 0) {
            g_maxVersions = atoi(value);
        } else if (_stricmp(key, "save_dir") == 0) {
            strncpy_s(g_saveDir, MAX_PATH, value, _TRUNCATE);
        } else if (_stricmp(key, "save_stream_capacity") == 0) {
            g_streamCap = (DWORD)strtoul(value, NULL, 0);
        }
    }
    fclose(f);
    if (g_maxVersions < 1) g_maxVersions = 1;
    if (g_maxVersions > 256) g_maxVersions = 256;
    if (g_streamCap != 0 && g_streamCap < 0x200000) g_streamCap = 0x200000;  // 不低于原版 2MB
    if (g_streamCap > 0x10000000) g_streamCap = 0x10000000;                  // 上限 256MB
    return true;
}

static void ReadIniConfig() {
    bool found = false;
    char iniPath[MAX_PATH] = {0};

    // 1) 插件 DLL 同目录（游戏 kbse\plugins\）
    HMODULE hm = GetModuleHandleA("kbse_saveguard.dll");
    char dllPath[MAX_PATH];
    if (hm && GetModuleFileNameA(hm, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            strcpy_s(slash + 1, MAX_PATH - (slash - dllPath + 1), "kbse_saveguard.ini");
            strcpy_s(iniPath, MAX_PATH, dllPath);
            found = ParseIniFile(iniPath);
        }
    }
    // 2) 当前工作目录（游戏根）
    if (!found) {
        strcpy_s(iniPath, MAX_PATH, "kbse_saveguard.ini");
        found = ParseIniFile(iniPath);
    }
    // 3) 开发仓库目录
    if (!found) {
        strcpy_s(iniPath, MAX_PATH, "D:\\kbse\\kbse_saveguard.ini");
        found = ParseIniFile(iniPath);
    }
    if (found)
        KBLog("SaveGuard: ini loaded: %s", iniPath);
}

static void ResolveSaveDir() {
    // 去掉可能的尾部反斜杠
    if (g_saveDir[0]) {
        size_t n = strlen(g_saveDir);
        while (n > 0 && (g_saveDir[n-1] == '\\' || g_saveDir[n-1] == '/')) g_saveDir[--n] = 0;
    }
    if (!g_saveDir[0]) {
        char docs[MAX_PATH] = {0};
        if (SUCCEEDED(SHGetFolderPathA(NULL, CSIDL_PERSONAL, NULL, SHGFP_TYPE_CURRENT, docs))) {
            _snprintf(g_saveDir, MAX_PATH, "%s\\My Games\\Kings Bounty Crossworlds\\$save", docs);
        }
    }
    // 备份目录 = 存档目录的兄弟目录 kbse_backup
    if (!g_backupDir[0] && g_saveDir[0]) {
        strcpy_s(g_backupDir, MAX_PATH, g_saveDir);
        char* slash = strrchr(g_backupDir, '\\');
        if (slash) {
            strcpy_s(slash + 1, MAX_PATH - (slash - g_backupDir + 1), "kbse_backup");
        }
    }
}

// ── 插件入口 ────────────────────────────────────────────────────────────────

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kbse) {
    g_kbse = kbse;
    ReadIniConfig();
    ResolveSaveDir();
    InitializeCriticalSection(&g_lock);

    if (!g_enabled) {
        KBLog("SaveGuard: disabled by ini, no callbacks registered");
        return true;
    }
    if (g_saveDir[0] == 0) {
        KBLog("SaveGuard: could not resolve save directory; disabled");
        return true;
    }
    // 必需能力检查（core v15 才提供 DeleteFileA/MoveFileA 钩子 + CloseHandle +
    // Real 访问器）。CreateFileW/A 是 v1/v3，任何 core 都有。
    if (!kbse || !kbse->RegisterDeleteFileACallback || !kbse->RegisterMoveFileACallback ||
        !kbse->RegisterCloseHandleCallback || !kbse->RegisterCreateFileWCallback ||
        !kbse->RegisterCreateFileACallback ||
        !kbse->RealCreateFileW || !kbse->RealCreateFileA || !kbse->RealReadFile ||
        !kbse->RealSetFilePointerEx || !kbse->RealDeleteFileA || !kbse->RealMoveFileA) {
        KBLog("SaveGuard: core v15 hooks missing; plugin disabled (core too old?)");
        return true;
    }

    KBLog("SaveGuard: startup save_dir=%s backup_dir=%s max_versions=%d stream_cap=0x%X",
          g_saveDir, g_backupDir, g_maxVersions, g_streamCap);
    CreateDirectoryA(g_backupDir, NULL);

    // 存档流容量补丁（防 >2MB 存档序列化闪退；patch 失败不影响其他保护）
    ApplySaveStreamCapacityPatch();

    bool regDel = kbse->RegisterDeleteFileACallback(OnDeleteFileA);
    bool regMov = kbse->RegisterMoveFileACallback(OnMoveFileA);
    bool regCfw = kbse->RegisterCreateFileWCallback
                  ? kbse->RegisterCreateFileWCallback(OnCreateFileW) : false;
    bool regCfa = kbse->RegisterCreateFileACallback
                  ? kbse->RegisterCreateFileACallback(OnCreateFileA) : false;
    bool regCh  = kbse->RegisterCloseHandleCallback
                  ? kbse->RegisterCloseHandleCallback(OnCloseHandle) : false;
    if (!regDel || !regMov || !regCfw || !regCfa || !regCh) {
        KBLog("SaveGuard: WARN registration incomplete (Del=%d Mov=%d CfW=%d CfA=%d Ch=%d) — "
              "protection DEGRADED; core too old?", regDel, regMov, regCfw, regCfa, regCh);
    } else {
        KBLog("SaveGuard: all callbacks registered (Del/Mov/CfW/CfA/CloseHandle)");
    }

    StartupRepair();
    KBLog("SaveGuard: loaded");
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    } else if (reason == DLL_PROCESS_DETACH) {
        g_shutdown = true;
    }
    return TRUE;
}
