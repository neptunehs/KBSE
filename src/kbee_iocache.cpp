// ===========================================================================
// kbee_iocache.cpp — KBEE KFS 中央目录预读插件 (editor.exe 慢加载修复, v15)
//
// 移植自 kbse_iocache.cpp（game 变体）。editor 打开有同样的 KFS 逐字节中央
// 目录解析慢点：procmon 实测 editor 启动 ~2.26M 次 .kfs 读（99.8% 为中心目录
// 解析小读）。本插件经 core 的变体感知 KFS 钩子（editor: kfs archive-
// open + 方法表）在打开时整块预读中央目录，后续结构解析全部 memcpy 命中。
//
// 背景：游戏 KFS 文件的结构解析器通过 kfs file-object 方法表
// (kb: kfs read / seek / pos-query / close methods;
//  editor: their editor equivalents) 逐字节读取，
// 上百万次系统调用撑起 ~35s 读档。本次采用 verdict 推荐的第二个路径：
//   hook kfs 打开函数（kfs archive-open 方法，经 core v14+ 的
//   RegisterArchiveOpenCallback），打开时整块预读**中央目录**
//   [cdOffset+base, +cdSize) 进内存；后续结构解析
//   （逐条目 1 字节读的中央目录解析，98.7% 的读取热点）全部 memcpy 命中内存，
//   内容读取 fall-through 真读（DS servlib::zip_file_c 的做法）。
//
// 正确性铁律（继承 + 新）：
//   * 回调入口全部 TryEnterCriticalSection（崩溃路径绝不阻塞）。
//   * 预读用 core 的 Real* trampoline（绕过全部回调，绝不重入钩子）。
//   * 任何 fall-through 前先把 OS 指针同步到 virtPos（位置不变量）。
//   * 只在预读缓冲**整段覆盖**请求时 serve；未命中 → 同步 + 真读（严格回退，
//     绝不 serve 可疑/部分数据）。短读语义完全交给真方法。
//   * 加载窗口期（钩子未装齐）打开的归档收不到 open 回调 → 无 chunk →
//     永不 serve；miss 路径做 POS 分歧**重新校准**（virtPos=actual）而非
//     永久禁用——消除 textures.kfs 时序误伤。
//   * 内存上限：单文件 per_file_max、全局 total_max（超限淘汰最旧条目）。
//
// 模式（kbee_iocache.ini，[iocache] 节）：
//   enabled=1  mode=diagnose|cache  prefetch_size=65536  small_read_threshold=16
//   arm_streak=8  per_file_max=16777216  total_max=67108864  lazy_preload=0
//   mode=diagnose：只统计读取模式，回退真方法（加载后 ~25s 写诊断报告）；
//   mode=cache：中央目录预读，kfs 结构读路径由本插件拥有。
//   lazy_preload=0（默认关闭）：懒预读仅作 opt-in 复现/研究工具（加载窗口期
//   错过 archive-open 的归档兜底）。实测两机多崩证明懒预读与游戏解析器不相容
//   （窗口期句柄 virtPos 漂移→cd 解析错位→崩溃）；archive-open 预读承担安全
//   的主加速。
// ===========================================================================

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include "kblog.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

// ── 配置（ini 可覆盖，默认值见 prd）───────────────────────────────────────
enum IoMode {
    MODE_OFF      = 0,   // 未启用（不注册任何回调）
    MODE_DIAGNOSE = 1,   // 只诊断，不缓存
    MODE_CACHE    = 2,   // kfs 方法层 read-ahead 缓存
};

static bool   g_enabled          = false;
static int    g_mode             = MODE_DIAGNOSE;
static DWORD  g_prefetchSize     = 65536;      // 诊断命中估算窗口（ini 兼容；缓存预读大小 = min(cdSize, per_file_max)）
static DWORD  g_smallReadThreshold = 16;       // 保留（ini 兼容；诊断命中估算用）
static int    g_armStreak        = 8;          // 保留（ini 兼容；方法层无需武装检测）
static DWORD  g_perFileMax       = 16777216;   // 单文件缓冲上限
static size_t g_totalMax         = 67108864;   // 全句柄缓冲总量上限
static bool   g_lazyPreload      = false;      // 懒预读开关（ini 可配，默认关）。实测两机多崩
                                               // 后证明懒预读与游戏解析器不相容：加载窗口期句柄的
                                               // virtPos 无法可靠跟踪（POS 漂移→cd 解析错位→
                                               // 读档崩溃/启动 DirectX 中止）。archive-open 预读
                                               // 提供安全的主加速；懒预读仅作 opt-in 复现/研究工具。

// ── 全局状态（全部由 g_lock 保护）─────────────────────────────────────────
static CRITICAL_SECTION   g_lock;
static const KBSEInterface* g_kbse = NULL;
static volatile bool      g_shutdown = false;
static DWORD64            g_useCounter = 0;    // LRU 时间戳计数器
static size_t             g_totalBuffered = 0; // 当前所有条目占用字节
static HANDLE             g_diagThread = NULL;

// 崩溃安全锁：crashlog 的 VEH/abort 处理器会在崩溃线程上做文件操作，而这些
// 操作会重入本插件回调。若崩溃恰好发生在本插件持锁区间内，
// EnterCriticalSection 同线程自锁 → 崩溃报告永不落盘。因此所有回调入口用
// TryEnterCriticalSection：拿不到锁（崩溃中/并发）就跳过处理直通真方法。
// 内层"临时放锁做系统调用"仍用阻塞 Enter/Leave（本线程已持锁，无自锁风险）。
static inline bool TryLock()   { return TryEnterCriticalSection(&g_lock) != FALSE; }
static inline void Unlock()    { LeaveCriticalSection(&g_lock); }

// ── 统计 ──────────────────────────────────────────────────────────────────
struct CacheStats {
    DWORD64 totalReads;        // 读取次数
    DWORD64 totalBytes;        // 总字节
    DWORD64 buckets[7];        // 大小分布 [1][2][4][8][16][17-4096][>4096]
    DWORD64 seqRunCount;       // 顺序段数量
    DWORD   maxSeqRun;         // 最长连续顺序读
    DWORD   curSeqRun;         // 当前进行中的顺序段
    DWORD64 seekCount;         // seek 次数
    DWORD64 cacheHitEstimate;  // 诊断：命中估算（小读落在预读窗口内）
    DWORD64 seqHits;           // 缓存：实际缓冲命中（memcpy 服务）次数
    DWORD64 misses;            // 缓存：未命中（fall-through 真读）次数
    DWORD64 prevReadEnd;       // 诊断：上一次读取的末尾偏移（估算用）
    DWORD64 preloadBytes;      // 缓存：中央目录预读成功字节
    DWORD64 recalibrateCount;  // 缓存：POS 分歧重新校准次数
};

// ── 每句柄缓存状态 ────────────────────────────────────────────────────────
struct KfsEntry {
    HANDLE  handle;            // 真实 OS 句柄（回调已把 hFile+1 还原为 hFile）
    bool    used;
    DWORD64 lastUse;           // LRU
    char    path[MAX_PATH];    // 首次触碰时懒解析（GetFinalPathNameByHandleA）

    BYTE*   buf;               // 预读缓冲（v14 = 中央目录整块）
    size_t  bufCap;            // 缓冲容量
    DWORD64 chunkStart;        // 缓冲覆盖 [chunkStart, chunkEnd)（= 中央目录区）
    DWORD64 chunkEnd;
    DWORD64 virtPos;           // 虚拟位置（游戏逻辑位置；缓存模式权威）
    DWORD   accessThread;      // 最后访问线程（0=未记录）
    bool    disabled;          // 已禁用缓存（多线程访问）→ 后续直通真方法
    bool    needsSync;         // 禁用后首次回退真读前需把 OS 指针同步到 virtPos
    bool    posTrusted;        // virtPos 可信（open/seek/adopt 之后为 true）

    DWORD64 cdStart;           // 中央目录绝对起始（base + cdOffset，v14）
    DWORD64 cdSize;            // 中央目录大小（EOCD cdSize，v14）
    bool    lazyTried;         // 懒预读已尝试（无论成败，防每读重试）
    bool    lazyServed;        // 当前 chunk 来自懒预读（LazyPreloadEntry）→ 仅 serve 诊断日志用
    bool    cdServed;          // 懒 chunk 已至少 serve 过一次（= 它服务的那个 cd 解析已开始）
    bool    hasSeek;           // 本句柄有被跟踪的 seek → seek 钩子已激活、virtPos 由钩子维护

    DWORD64 diagPos;           // 诊断模式位置跟踪（乐观推进）
    DWORD64 seqExpected;       // 诊断：期望的下一顺序读位置
    CacheStats stats;
};

// 句柄表（LRU，512 上限）；OpenRec 为 CreateFile 观察记录
static const int g_tableSize = 512;
static KfsEntry g_table[g_tableSize];

// 直映射快查（避免热路径 O(512) 扫描）——读取热路径上同句柄反复命中
static KfsEntry* g_fast[64];

struct OpenRec {
    char    path[MAX_PATH];
    DWORD64 lastUse;
    DWORD   openCount;
};
static const int g_openHistorySize = 512;
static OpenRec g_openHistory[g_openHistorySize];

// 诊断模式下被淘汰/关闭条目的统计合并处（保住汇总数据）
static CacheStats g_diagOverflow;

static inline int FastIndex(HANDLE h) {
    return (int)(((DWORD)h * 2654435761u) >> 26) & 63;
}

// ── 工具函数 ──────────────────────────────────────────────────────────────

static inline int BucketIndex(DWORD n) {
    if (n == 1) return 0;
    if (n == 2) return 1;
    if (n == 4) return 2;
    if (n == 8) return 3;
    if (n == 16) return 4;
    return (n <= 4096) ? 5 : 6;
}

// 句柄→路径解析（首次触碰时懒调用）；失败回退 "?"
static void ResolvePath(HANDLE h, char* out) {
    out[0] = 0;
    DWORD n = GetFinalPathNameByHandleA(h, out, MAX_PATH, 0);
    if (n == 0 || n >= MAX_PATH) { out[0] = '?'; out[1] = 0; return; }
    // 去掉 "\\?\" 卷名前缀
    if (strncmp(out, "\\\\?\\", 4) == 0)
        memmove(out, out + 4, strlen(out + 4) + 1);
}

// 释放条目的缓冲并回退总量计数（前提：持锁）。
// 同时清空 chunk 覆盖区——重开/懒预读失败路径上旧 chunkStart/chunkEnd
// 若保留，会指向已释放缓冲 → serve 检查误命中 → memcpy 已释放内存
// （虽有 __try 兜底转真读，但会在热路径上反复触发 AV，属隐患）。
static void FreeEntryBuf(KfsEntry* e) {
    if (e->buf) { delete[] e->buf; e->buf = NULL; }
    g_totalBuffered -= e->bufCap;
    e->bufCap = 0;
    e->chunkStart = e->chunkEnd = 0;
}

static void MergeStats(CacheStats* dst, const CacheStats* src) {
    dst->totalReads       += src->totalReads;
    dst->totalBytes       += src->totalBytes;
    for (int i = 0; i < 7; i++) dst->buckets[i] += src->buckets[i];
    dst->seqRunCount      += src->seqRunCount;
    if (src->maxSeqRun > dst->maxSeqRun) dst->maxSeqRun = src->maxSeqRun;
    dst->seekCount        += src->seekCount;
    dst->cacheHitEstimate += src->cacheHitEstimate;
    dst->seqHits          += src->seqHits;
    dst->misses           += src->misses;
    dst->preloadBytes     += src->preloadBytes;
    dst->recalibrateCount += src->recalibrateCount;
}

// 全局总量上限：超出则淘汰"最旧且有缓冲"的条目（排除 keep 本身）
static void EnforceTotalCap(KfsEntry* keep) {
    while (g_totalBuffered > g_totalMax) {
        KfsEntry* victim = NULL;
        DWORD64 minUse = (DWORD64)-1;
        for (int i = 0; i < g_tableSize; i++) {
            KfsEntry* x = &g_table[i];
            if (x->used && x != keep && x->buf && x->lastUse < minUse) {
                minUse = x->lastUse;
                victim = x;
            }
        }
        if (!victim) break;
        FreeEntryBuf(victim);
        if (g_mode == MODE_DIAGNOSE) MergeStats(&g_diagOverflow, &victim->stats);
        victim->chunkStart = victim->chunkEnd = victim->virtPos;
    }
}

// 确保条目有预读缓冲 — v14 由 OnKfsArchiveOpen 直接按 cdSize 分配，不再使用。
// （保留 EnforceTotalCap 用于全局总量淘汰。）

// ── 句柄表操作（前提：持锁）──────────────────────────────────────────────

static KfsEntry* FindEntry(HANDLE h) {
    int idx = FastIndex(h);
    KfsEntry* f = g_fast[idx];
    if (f && f->used && f->handle == h) return f;
    for (int i = 0; i < g_tableSize; i++) {
        if (g_table[i].used && g_table[i].handle == h) {
            g_fast[idx] = &g_table[i];
            return &g_table[i];
        }
    }
    return NULL;
}

// 查找或懒创建条目。v13 回调只覆盖 kfs 文件对象句柄（kfs read 等方法
// 只被 kfs 对象调用，全二进制仅 2 个创建点）→ 不需要路径过滤。
// 表满按 LRU 淘汰。
static KfsEntry* FindOrCreateEntry(HANDLE h) {
    KfsEntry* e = FindEntry(h);
    if (e) return e;
    if (GetFileType(h) != FILE_TYPE_DISK) return NULL;  // 管道/设备不缓存

    char path[MAX_PATH];
    ResolvePath(h, path);

    KfsEntry* slot = NULL;
    int freeIdx = -1;
    DWORD64 minUse = (DWORD64)-1;
    for (int i = 0; i < g_tableSize; i++) {
        if (!g_table[i].used) { freeIdx = i; break; }
        if (g_table[i].lastUse < minUse) { minUse = g_table[i].lastUse; slot = &g_table[i]; }
    }
    if (freeIdx >= 0) slot = &g_table[freeIdx];
    else if (slot) {
        FreeEntryBuf(slot);
        if (g_mode == MODE_DIAGNOSE) MergeStats(&g_diagOverflow, &slot->stats);
    } else {
        return NULL;
    }

    memset(slot, 0, sizeof(*slot));
    slot->used    = true;
    slot->handle  = h;
    slot->lastUse = ++g_useCounter;
    strncpy_s(slot->path, MAX_PATH, path, _TRUNCATE);
    g_fast[FastIndex(h)] = slot;
    return slot;
}

static void RemoveEntry(HANDLE h) {
    for (int i = 0; i < g_tableSize; i++) {
        if (g_table[i].used && g_table[i].handle == h) {
            FreeEntryBuf(&g_table[i]);
            if (g_mode == MODE_DIAGNOSE) MergeStats(&g_diagOverflow, &g_table[i].stats);
            memset(&g_table[i], 0, sizeof(g_table[i]));
            return;
        }
    }
}

// 永久禁用某句柄的缓存（多线程访问检测触发）。前提：持锁。
// 禁用后该句柄回到原生路径。needsSync 让"禁用后首次回退真读"先把 OS 指针
// 同步到 virtPos（缓冲服务期间 OS 指针停在预读末尾）；此后游戏原生 seek 会
// 从该位置继续，不再同步（否则会拿过期的 virtPos 把指针拉回，破坏原生读）。
static void DisableCache(KfsEntry* e) {
    FreeEntryBuf(e);
    e->chunkStart = e->chunkEnd = e->virtPos;
    e->needsSync = true;
    e->disabled = true;
    KBLog("IOCache: cache disabled for %s (multithread access)", e->path);
}

// 一次性懒 chunk：懒 chunk 只为触发它的那次 cd 解析服务。游戏一旦把位置移到
// chunk 之外（cd 解析结束 → 内容读取/EOCD），chunk 已完成使命——立即释放，
// 绝不让它继续 serve 之后的 cd re-parse（读档时游戏会重解析 kfs cd，懒 serve
// 正是在那之后崩溃）。释放后该句柄后续读取走真读（正确）。archive-open chunk
// 不受影响（非 one-shot，验证安全）。
static void FreeLazyChunkIfDone(KfsEntry* e, DWORD64 pos) {
    if (!e->lazyServed || !e->cdServed) return;          // 无懒 chunk 或 cd 解析还没开始
    if (e->chunkEnd == 0) return;                        // 已被释放
    if (pos >= e->chunkStart && pos < e->chunkEnd) return; // 仍在 chunk 内（cd 解析进行中）
    FreeEntryBuf(e);                                     // 离开 cd 区 → 释放懒 chunk
    e->chunkStart = e->chunkEnd = 0;
    e->lazyServed = false;
    KBLog("IOCache: lazy chunk one-shot done for %s", e->path);
}

// ── CreateFile 观察（前钩：*outHandle 无效，只记录打开历史）──────────────

static void RecordOpen(const char* path, DWORD access, DWORD flags) {
    // 目录 / 设备·UNC / 非读访问 → 不关心
    if (flags & FILE_FLAG_BACKUP_SEMANTICS) return;
    if (path[0] == '\\' && path[1] == '\\') return;
    if (!(access & GENERIC_READ) && !(access & FILE_READ_DATA)) return;

    for (int i = 0; i < g_openHistorySize; i++) {
        if (g_openHistory[i].path[0] && _stricmp(g_openHistory[i].path, path) == 0) {
            g_openHistory[i].lastUse = ++g_useCounter;
            g_openHistory[i].openCount++;
            return;
        }
    }
    OpenRec* slot = NULL;
    int freeIdx = -1;
    DWORD64 minUse = (DWORD64)-1;
    for (int i = 0; i < g_openHistorySize; i++) {
        if (!g_openHistory[i].path[0]) { freeIdx = i; break; }
        if (g_openHistory[i].lastUse < minUse) { minUse = g_openHistory[i].lastUse; slot = &g_openHistory[i]; }
    }
    if (freeIdx >= 0) slot = &g_openHistory[freeIdx];
    else if (!slot) return;
    if (freeIdx < 0) memset(slot, 0, sizeof(*slot));
    strncpy_s(slot->path, MAX_PATH, path, _TRUNCATE);
    slot->lastUse   = ++g_useCounter;
    slot->openCount = 1;
}

static bool OnCreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile, HANDLE* outHandle)
{
    (void)dwShareMode; (void)lpSecurityAttributes; (void)dwCreationDisposition;
    (void)hTemplateFile; (void)outHandle;
    if (!g_enabled || g_mode == MODE_OFF || !lpFileName) return false;

    char path[MAX_PATH];
    if (WideCharToMultiByte(CP_ACP, 0, lpFileName, -1, path, MAX_PATH, NULL, NULL) <= 0)
        return false;

    if (!TryLock()) return false;   // 崩溃/并发中拿不到锁 → 跳过观察
    RecordOpen(path, dwDesiredAccess, dwFlagsAndAttributes);
    Unlock();
    return false;   // 观察，不拦截
}

static bool OnCreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurityAttributes, DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes, HANDLE hTemplateFile, HANDLE* outHandle)
{
    (void)dwShareMode; (void)lpSecurityAttributes; (void)dwCreationDisposition;
    (void)hTemplateFile; (void)outHandle;
    if (!g_enabled || g_mode == MODE_OFF || !lpFileName) return false;

    if (!TryLock()) return false;   // 崩溃/并发中拿不到锁 → 跳过观察
    RecordOpen(lpFileName, dwDesiredAccess, dwFlagsAndAttributes);
    Unlock();
    return false;
}

// ── 诊断统计（只读侧，乐观位置）──────────────────────────────────────────

static void UpdateStats(KfsEntry* e, DWORD nToRead) {
    CacheStats* s = &e->stats;
    s->totalReads++;
    s->totalBytes += nToRead;
    s->buckets[BucketIndex(nToRead)]++;

    bool seq = (e->diagPos == e->seqExpected);
    if (seq) s->curSeqRun++;
    else {
        if (s->curSeqRun >= 2) s->seqRunCount++;
        s->curSeqRun = 1;
    }
    if (s->curSeqRun > s->maxSeqRun) s->maxSeqRun = s->curSeqRun;

    // 命中估算：小读且整段落在 [上次读末尾, 上次读末尾+prefetch_size) 内
    if (nToRead <= (DWORD)g_smallReadThreshold &&
        e->diagPos >= s->prevReadEnd &&
        e->diagPos + nToRead <= s->prevReadEnd + (DWORD64)g_prefetchSize)
        s->cacheHitEstimate++;
    s->prevReadEnd = e->diagPos + nToRead;

    e->seqExpected = e->diagPos + nToRead;
    e->diagPos += nToRead;
}

// ── kfs READ 回调（kfs read method，core v13 前置钩）───────────────────────
// 返回 true + *servedOut = 已写入字节 → core 直接以此作为方法返回值交给游戏
// （不调用原 ReadFile）。返回 false → core 走原方法。
static void LazyPreloadEntry(KfsEntry* e);   // 定义在 OnKfsArchiveOpen 之后

// 回退真方法前把 OS 指针一次性同步到 virtPos（调用前必须已 Unlock）。
// v14 只从中央目录预读缓冲 serve；serve 期间 OS 指针停在最后一次 seek 处
// （kfs 解析器全部用 FILE_BEGIN/FILE_END 绝对定位 → 每次 seek 都会把 OS
// 指针重新对齐到 virtPos；miss 前同步保证 fall-through 读到正确位置）。
static void SyncToVirtPos(HANDLE hFile, DWORD64 pos) {
    if (g_kbse && g_kbse->RealSetFilePointerEx) {
        LARGE_INTEGER li; li.QuadPart = (LONGLONG)pos;
        g_kbse->RealSetFilePointerEx(hFile, li, NULL, FILE_BEGIN);
    }
}

// serve 后必须把游戏句柄的 OS 文件指针同步到 virtPos：serve 只 memcpy 不移动 OS
// 指针，若不同步，游戏任何基于 OS 指针的操作（miss 消费式真读、FILE_CURRENT
// seek、POS 查询、句柄直接 IO）都会落在滞后的位置 → 重复/错位数据 → 静默损坏
// 存档 / 损坏资源加载 → 场景对象 field_6C 空 → 崩溃（0x6F9292）。
// 这是 spec 记录但从未实现的正确性铁律；Real* trampoline 不重入钩子，持锁安全。
static void SyncOsPointerAfterServe(HANDLE hFile, DWORD64 virtPos) {
    if (!g_kbse || !g_kbse->RealSetFilePointerEx) return;
    LARGE_INTEGER li; li.QuadPart = (LONGLONG)virtPos;
    g_kbse->RealSetFilePointerEx(hFile, li, NULL, FILE_BEGIN);
}

static bool OnKfsRead(HANDLE hFile, LPVOID lpBuffer, DWORD nToRead, DWORD* servedOut) {
    *servedOut = 0;
    if (!g_enabled || g_mode == MODE_OFF) return false;
    if (nToRead == 0) return false;
    if (!TryLock()) return false;   // 崩溃/并发中拿不到锁 → 直通真方法

    KfsEntry* e = FindOrCreateEntry(hFile);
    if (!e) { Unlock(); return false; }
    e->lastUse = ++g_useCounter;

    if (!e->posTrusted) {
        LARGE_INTEGER li0, actual; li0.QuadPart = 0;
        if (g_kbse && g_kbse->RealSetFilePointerEx &&
            g_kbse->RealSetFilePointerEx(hFile, li0, &actual, FILE_CURRENT))
            e->virtPos = (DWORD64)actual.QuadPart;
        e->posTrusted = true;
    }

    DWORD tid = GetCurrentThreadId();
    if (e->disabled) {
        // 已禁用 → 直通真方法。仅在禁用后的首次回退时同步 OS 指针到 virtPos
        // （此后原生 seek 会自行维护，再同步反而拿过期 virtPos 拉回指针）。
        bool doSync = e->needsSync;
        e->needsSync = false;
        DWORD64 syncPos = e->virtPos;
        Unlock();
        if (doSync) SyncToVirtPos(hFile, syncPos);
        return false;
    }
    if (e->accessThread && e->accessThread != tid) {
        // 另一线程并发访问同一句柄 → 位置模型失效 → 禁用缓存回退原生路径。
        // **关键**：禁用后本次 fall-through 会走原方法，而原方法按 OS 指针读取
        // → 必须先同步回 virtPos，否则读到错位数据。
        DWORD64 syncPos = e->virtPos;
        DisableCache(e);
        Unlock();
        SyncToVirtPos(hFile, syncPos);
        return false;
    }
    e->accessThread = tid;

    if (g_mode == MODE_DIAGNOSE) {
        UpdateStats(e, nToRead);    // 只统计，不缓存，不消费
        Unlock();
        return false;
    }

    // ── MODE_CACHE：只从预读中央目录服务 ──
    // 命中：整段落在预读中央目录 [chunkStart, chunkEnd) 内 → memcpy 服务，
    // 零系统调用。位置信任模型保证 serve 安全：chunk 由 ArchiveOpen 回调或
    // LazyPreloadEntry（懒预读，v15 路径过滤 + cd 结构校验）设置，且 serve
    // 只在 virtPos 可信时发生（懒预读 install 时校准到 OS 真实位置）。
    // 不做 serve 前 OS 位置校验：serve 用 memcpy、不移动游戏句柄的 OS 指针，
    // 任何 "actual != virtPos" 校验在 serve 后必然误判并把 virtPos 拉回滞后
    // 的 OS 指针 → 重复读已 serve 字节 → 随机数据损坏（v15.1 已回退该守卫）。
    if (e->virtPos >= e->chunkStart && e->virtPos + nToRead <= e->chunkEnd) {
        __try {
            memcpy(lpBuffer, e->buf + (size_t)(e->virtPos - e->chunkStart), nToRead);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            // 游戏传入坏缓冲（原生 ReadFile 由内核优雅拒绝，我们 memcpy 会 AV）
            // → 一次性同步后直通真方法。
            DWORD64 syncPos = e->virtPos;
            Unlock();
            SyncToVirtPos(hFile, syncPos);
            return false;
        }
        if (e->lazyServed) {
            // 懒 chunk serve 诊断日志（限频：每文件前 8 次 + 之后每 4096 次）——
            // 定位读档崩溃是否由懒 serve 引起（serve 的文件/偏移/长度）。
            // 同时标记 cdServed：懒 chunk 服务的 cd 解析已开始——它是一次性的，
            // 游戏一旦移出 chunk 区即释放（见 FreeLazyChunkIfDone）。
            e->cdServed = true;
            if (e->stats.seqHits < 8 || (e->stats.seqHits & 0xFFF) == 0)
                KBLog("IOCache: lazy-serve %s @0x%llX +%u", e->path, e->virtPos, nToRead);
        }
        e->virtPos += nToRead;
        SyncOsPointerAfterServe(hFile, e->virtPos);
        e->stats.seqHits++;
        *servedOut = nToRead;
        Unlock();
        return true;
    }

    // 未命中（内容读取 / 打开期 EOCD 扫描 / 超出预读区）：
    // 1) 懒预读兜底：加载窗口期打开的归档（错过 archive-open 回调）首次
    //    miss 时解析 EOCD 并预读中央目录，之后的结构解析即可命中内存。
    // 2) POS 分歧校验（仅 miss 路径）：actual != virtPos 时**重新校准**
    //    virtPos = actual 而非永久禁用（覆盖加载窗口期时序竞态）。
    // 3) **消费式真读**：用 RealReadFile 从当前 OS 指针真读并推进 virtPos
    //    ——绝不 fall-through（fall-through 会走原方法但 virtPos 不前进，
    //    下轮必然再次分歧 → RECALIBRATE 刷屏拖垮游戏）。缓存模式永远消费读。
    e->stats.misses++;
    // 懒预读兜底（默认关闭，实测不相容）：opt-in 复现/研究工具。加载窗口期
    // 打开的归档错过 archive-open 回调 → 首次 miss 时主动解析 EOCD 预读中央
    // 目录。LazyPreloadEntry 的加固（仅 *.kfs 路径 + 全量中央目录结构校验、
    // hasSeek 门控、一次性懒 chunk）仍保留——但两机多崩证明窗口期句柄的
    // virtPos 无法可靠跟踪（POS 漂移→cd 解析错位→读档崩溃/启动 DirectX
    // 中止），故默认关闭，仅调试/复现时手动开启。
    // 一次性懒 chunk 判定：读位置已移出 chunk（cd 解析后的内容读）→ 释放懒
    // chunk（见 FreeLazyChunkIfDone）。EOCD 扫描的读/seek 发生在 cd 解析之前
    // （cdServed=false）不会释放；首次"解析后"的内容读/seek（cdServed=true）
    // 才释放——正是设计的一次性窗口。释放后 LazyPreloadEntry 被 lazyTried
    // 门控（已尝试过）不会重建 chunk → 后续 cd re-parse 走真读（正确）。
    FreeLazyChunkIfDone(e, e->virtPos);
    if (g_lazyPreload && e->chunkEnd == 0) LazyPreloadEntry(e);
    if (e->virtPos >= e->chunkStart && e->virtPos + nToRead <= e->chunkEnd) {
        __try {
            memcpy(lpBuffer, e->buf + (size_t)(e->virtPos - e->chunkStart), nToRead);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            DWORD64 syncPos = e->virtPos;
            Unlock();
            SyncToVirtPos(hFile, syncPos);
            return false;
        }
        if (e->lazyServed) {
            // 懒 chunk serve 诊断日志（限频：每文件前 8 次 + 之后每 4096 次）——
            // 定位读档崩溃是否由懒 serve 引起（serve 的文件/偏移/长度）。
            // 同时标记 cdServed：懒 chunk 服务的 cd 解析已开始——它是一次性的，
            // 游戏一旦移出 chunk 区即释放（见 FreeLazyChunkIfDone）。
            e->cdServed = true;
            if (e->stats.seqHits < 8 || (e->stats.seqHits & 0xFFF) == 0)
                KBLog("IOCache: lazy-serve %s @0x%llX +%u", e->path, e->virtPos, nToRead);
        }
        e->virtPos += nToRead;
        SyncOsPointerAfterServe(hFile, e->virtPos);
        e->stats.seqHits++;
        *servedOut = nToRead;
        Unlock();
        return true;
    }
    if (g_kbse && g_kbse->RealSetFilePointerEx) {
        LARGE_INTEGER li0, actual;
        li0.QuadPart = 0;
        if (g_kbse->RealSetFilePointerEx(hFile, li0, &actual, FILE_CURRENT)) {
            if (actual.QuadPart != (LONGLONG)e->virtPos) {
                e->stats.recalibrateCount++;
                KBLog("IOCache: POS RECALIBRATE %s virt=0x%llX actual=0x%llX",
                    e->path, e->virtPos, actual.QuadPart);
                e->virtPos = (DWORD64)actual.QuadPart;
            }
        }
    }
    // 消费式真读：OS 指针已在 virtPos（RECALIBRATE 保证），RealReadFile
    // 不重入钩子。读多少推进多少，位置保持同步。
    if (g_kbse && g_kbse->RealReadFile) {
        DWORD got = 0;
        if (g_kbse->RealReadFile(hFile, lpBuffer, nToRead, &got, NULL)) {
            e->virtPos += got;
            *servedOut = got;
            Unlock();
            return true;
        }
    }
    DWORD64 syncPos = e->virtPos;
    Unlock();
    SyncToVirtPos(hFile, syncPos);
    return false;
}

// ── kfs SEEK 回调（kfs seek method，core v13 前置钩）───────────────────────
// 原方法 SetFilePointer 总会随后执行（OS 指针保持同步）；这里只更新虚拟位置。
static void OnKfsSeek(HANDLE hFile, DWORD offset, DWORD moveMethod) {
    if (!g_enabled || g_mode == MODE_OFF) return;
    if (!TryLock()) return;         // 崩溃/并发中拿不到锁 → 跳过跟踪
    KfsEntry* e = FindOrCreateEntry(hFile);
    if (!e) { Unlock(); return; }
    e->hasSeek = true;          // seek 钩子激活 → 本句柄 virtPos 由钩子维护（懒预读 serve 安全的前提）
    e->lastUse = ++g_useCounter;
    if (e->disabled) { Unlock(); return; }   // 已禁用：真 seek 由原方法执行

    DWORD tid = GetCurrentThreadId();
    if (e->accessThread && e->accessThread != tid) {
        DisableCache(e);
        Unlock();
        return;
    }
    e->accessThread = tid;

    e->stats.seekCount++;

    // 计算新位置（moveMethod 语义与 SetFilePointer 相同：offset 按有符号 LONG）
    DWORD64 base = (g_mode == MODE_CACHE) ? e->virtPos : e->diagPos;
    DWORD64 newPos = 0;
    bool ok = true;
    if (moveMethod == FILE_BEGIN) {
        newPos = offset;
    } else if (moveMethod == FILE_CURRENT) {
        newPos = (DWORD64)((LONGLONG)base + (LONGLONG)(LONG)offset);
    } else if (moveMethod == FILE_END) {
        LARGE_INTEGER sz; sz.QuadPart = 0;
        if (GetFileSizeEx(hFile, &sz))
            newPos = (DWORD64)((LONGLONG)sz.QuadPart + (LONGLONG)(LONG)offset);
        else
            ok = false;
    } else {
        ok = false;
    }
    if (ok) {
        if (g_mode == MODE_CACHE) {
            e->virtPos = newPos;
            e->posTrusted = true;   // 绝对定位（FILE_BEGIN/END）→ virtPos 可信
            // 一次性懒 chunk 判定：游戏把位置移到 chunk 外（cd 解析结束 →
            // 内容读取/EOCD）→ 懒 chunk 使命完成，立即释放（绝不让它 serve
            // 后续 cd re-parse；见 FreeLazyChunkIfDone）。仍在 chunk 内（cd
            // 解析进行中）或 cdServed=false（EOCD 扫描期）则保留。
            FreeLazyChunkIfDone(e, newPos);
            // 保留 chunk：读取路径按覆盖检查，落在 chunk 内则命中，否则 miss
            // 路径同步 OS 指针后直通真方法。
        } else {
            e->diagPos = newPos;
            e->seqExpected = newPos;
        }
    }
    Unlock();
}

// ── kfs POS QUERY 回调（kfs pos-query method，core v13 前置钩）──────────────
// 返回虚拟位置；返回 -1 → core 走原方法（真 OS 位置查询）。
static DWORD OnKfsPosQuery(HANDLE hFile) {
    if (!g_enabled || g_mode == MODE_OFF) return (DWORD)-1;
    if (g_mode == MODE_DIAGNOSE) return (DWORD)-1;   // 诊断：真方法返回即正确
    if (!TryLock()) return (DWORD)-1;
    KfsEntry* e = FindOrCreateEntry(hFile);
    if (!e || e->disabled) { Unlock(); return (DWORD)-1; }
    e->lastUse = ++g_useCounter;
    if (!e->posTrusted) {
        // 首次触碰且无 seek 记录 → 采用 OS 真实位置（与 OnKfsRead 一致）
        LARGE_INTEGER li0, actual; li0.QuadPart = 0;
        if (g_kbse && g_kbse->RealSetFilePointerEx &&
            g_kbse->RealSetFilePointerEx(hFile, li0, &actual, FILE_CURRENT))
            e->virtPos = (DWORD64)actual.QuadPart;
        e->posTrusted = true;
    } else {
        // 写路径（保存打包，WRITE 方法未钩）推进了 OS 指针但 virtPos 没跟上
        // → actual > virtPos。POS QUERY 必须返回真实位置（max），否则游戏 seek
        // 到旧 virtPos 写中央目录 → 覆盖数据开头 → 坏存档。serve 路径
        // virtPos > actual（serve 只前进 virtPos），返回 virtPos 保持游戏逻辑读位置。
        LARGE_INTEGER li0, actual; li0.QuadPart = 0;
        if (g_kbse && g_kbse->RealSetFilePointerEx &&
            g_kbse->RealSetFilePointerEx(hFile, li0, &actual, FILE_CURRENT))
            if (actual.QuadPart > (LONGLONG)e->virtPos)
                e->virtPos = (DWORD64)actual.QuadPart;   // 仅向前追平，不拉回
    }
    DWORD r = (DWORD)e->virtPos;   // kfs 文件 < 4GB，32 位安全
    Unlock();
    return r;
}

// ── kfs ARCHIVE OPEN 回调（kfs archive-open method，core v14 前置钩）─────────
// kfs archive-open 返回后触发：打开时整块预读中央目录 [base+cdOffset, +cdSize)
// 进内存，让后续逐条目结构解析（1 字节读热点）全部命中内存。
// 对象字段（反编译分析 + 真实 .kfs 验证）：obj+0x20=handle+1、obj+0x2C=base、
// obj+0x34=cdOffset（engine function 从 obj+0x44 拷入）、obj+0x40=cdSize。
// 注：obj+0x38 是 parse-ok 标志（engine function 写入 0/1），
// 不是 cdSize——research 文档的 +0x38 说法有误，勿用。
//
// 锁策略：整个预读（含 Real* 系统调用）持锁进行。Real* 是 trampoline
// 不重入钩子 → 不会递归进本插件回调 → 无死锁；崩溃路径上 crashlog 的文件
// 操作重入本插件回调时 TryLock 失败即跳过 → 无自锁。持锁避免了"放锁做
// 系统调用期间条目被 Close 释放"的 use-after-free（v13 FillChunk 的隐患）。
static void OnKfsArchiveOpen(HANDLE hFile, DWORD64 cdOffset, DWORD64 cdSize, DWORD64 baseOffset) {
    if (!g_enabled || g_mode == MODE_OFF) return;
    if (!TryLock()) return;         // 崩溃/并发中拿不到锁 → 跳过预读
    KfsEntry* e = FindOrCreateEntry(hFile);
    if (!e) { Unlock(); return; }
    e->lastUse = ++g_useCounter;
    e->cdStart = baseOffset + cdOffset;
    e->cdSize  = cdSize;
    if (g_mode != MODE_CACHE) { Unlock(); return; }   // 诊断：仅记录几何信息
    if (!g_kbse || !g_kbse->RealReadFile || !g_kbse->RealSetFilePointerEx) { Unlock(); return; }
    if (cdSize == 0) { Unlock(); return; }

    size_t want = (size_t)cdSize;
    if (want > g_perFileMax) want = g_perFileMax;     // 上限保护；超出部分 miss 直通

    FreeEntryBuf(e);                                   // 替换旧 chunk（重开路径防御）
    e->lazyServed = false;                             // 新 chunk 来自 archive-open，非懒（serve 日志不误标）
    e->cdServed = false;
    BYTE* buf = new (std::nothrow) BYTE[want];
    if (!buf) { Unlock(); KBLog("IOCache: preload alloc failed %s (%u bytes)", e->path, (DWORD)want); return; }
    e->buf = buf;
    e->bufCap = want;
    g_totalBuffered += want;
    EnforceTotalCap(e);

    // 记录打开返回时的真实 OS 位置（预读会移动指针，事后必须还原——
    // 游戏毫不知情，随后直接进入中央目录解析）。
    LARGE_INTEGER li, liActual; liActual.QuadPart = 0;
    g_kbse->RealSetFilePointerEx(hFile, liActual, &liActual, FILE_CURRENT);

    // 整块预读 [cdStart, cdStart+cdSize)
    DWORD total = 0;
    li.QuadPart = (LONGLONG)e->cdStart;
    if (g_kbse->RealSetFilePointerEx(hFile, li, NULL, FILE_BEGIN)) {
        while (total < (DWORD)want) {
            DWORD got = 0;
            if (!g_kbse->RealReadFile(hFile, buf + total, (DWORD)want - total, &got, NULL) || got == 0)
                break;                                  // 失败/EOF → 短读，按已读字节覆盖
            total += got;
        }
    }
    // 还原 OS 指针到打开时位置（预读移动了指针，游戏毫不知情——必须无条件还原，
    // 不能以 liActual==cdStart 为由跳过：预读后指针在 cdStart+total，已 ≠ liActual）
    li.QuadPart = liActual.QuadPart;
    g_kbse->RealSetFilePointerEx(hFile, li, NULL, FILE_BEGIN);

    if (total > 0) {
        e->chunkStart = e->cdStart;
        e->chunkEnd   = e->cdStart + total;
        e->virtPos    = (DWORD64)liActual.QuadPart;     // 重新校准（打开期 EOCD/首条目读已在真实位置）
        e->posTrusted = true;
        e->stats.preloadBytes += total;
        KBLog("IOCache: preloaded %s cd=[0x%llX, +0x%llX) got=%u (of %llu)",
              e->path, e->cdStart, cdSize, total, (unsigned long long)cdSize);
    } else {
        FreeEntryBuf(e);                                // 预读失败 → 无 chunk，后续 miss 直通
        e->cdSize = 0;
        KBLog("IOCache: preload FAILED %s cdStart=0x%llX cdSize=0x%llX",
              e->path, e->cdStart, (unsigned long long)cdSize);
    }
    Unlock();
}

// ── 懒预读兜底（加载窗口期归档，v15 加固安全）─────────────────────────────
// archive-open 钩子在插件加载窗口期之后才注册，textures.kfs 等"加载窗口期
// 打开"的归档错过 open 回调 → 无预读 chunk。本函数在首次 read 触碰句柄且
// 尚无 chunk 时，主动解析 EOCD（文件末尾 "PK\x05\x06" 记录）拿中央目录
// 几何，然后整块预读。成功后 chunk 覆盖中央目录区，后续结构解析命中内存。
//
// 安全性（v15，默认开启）：懒预读对**任意** kfs 方法表句柄触发——而该方法
// 表由两个 creator 安装：kfs archive-open 方法（archive 对象，安全）和 engine
// function（entry 对象，打开 .bma/.ptb/.sav 等**内容文件**，非归档）。误建 chunk
// 后 serve 中央目录字节会喂错数据 → 场景对象损坏 → 崩溃。两道防线：
//   * 路径过滤：仅 *.kfs（大小写不敏感）允许懒预读，内容文件天然排除。
//   * 全量中央目录结构校验：一次性读入 [cdOffset, +cdSize)，内存中逐条目
//     走查 ZIP 中央目录记录（PK\x01\x02 签名 / 长度域 / localHeaderOffset
//     边界 / 总长自洽），任一失败即拒绝建 chunk → 非归档二进制文件被
//     确定性排除（误判率 ~0）。校验通过 → 缓冲即中央目录字节，直接作 chunk。
//
// ⚠️ 关键（UAF 根因修复）：**必须用独立句柄读取**，绝不能移动游戏句柄的 OS
// 指针。游戏会多线程访问 kfs 句柄（主线程 + 音频/资源线程）；若懒预读持锁
// 移动游戏句柄的 OS 指针（读末尾 64KB + 读中央目录），并发线程 TryLock
// 失败后走原 ReadFile 会按"被移动的指针"读到错位数据 → 场景对象初始化错误
// → 后续场景链表 UAF（100% 复现）。独立句柄完全隔离 → 游戏句柄不受影响。
static void LazyPreloadEntry(KfsEntry* e) {
    if (!g_kbse || !g_kbse->RealReadFile || !g_kbse->RealSetFilePointerEx || !g_kbse->RealCreateFileA) return;
    if (e->lazyTried) return;
    // 加载窗口期句柄（read 钩子已装、seek 钩子未装时打开的归档）从未有过被
    // 跟踪的 seek → virtPos 未被 seek 钩子维护（EOCD 扫描/早期解析的 seek 走
    // 原方法，OS 指针动了但 virtPos 没跟上）→ 此刻建 chunk 后 serve 会按 stale
    // virtPos 错位返回 cd 字节（cd 尾部而非开头）→ 中央目录条目损坏 → 场景
    // 构建加载坏数据 → 崩溃（崩溃链）。不装 chunk，也不置 lazyTried
    // ——等 seek 钩子激活、本句柄出现首个被跟踪 seek 后的下一次 miss 再重试。
    if (!e->hasSeek) return;
    e->lazyTried = true;
    if (e->path[0] == 0 || e->path[0] == '?') return;

    // 路径过滤：仅 *.kfs（大小写不敏感）允许懒预读。engine function entry 对象
    // 打开的内容文件（.bma/.ptb/.sav 等）也走 kfs 方法表，但不是归档——
    // 对它们做任何预读都是错误数据，必须排除。lazyTried 已置位 → 只记一次。
    size_t plen = strlen(e->path);
    if (plen < 4 || _stricmp(e->path + plen - 4, ".kfs") != 0) {
        KBLog("IOCache: lazy skip %s (not .kfs)", e->path);
        return;
    }

    // 独立句柄：FILE_SHARE_READ 读共享，游戏句柄的 OS 指针完全不动。
    HANDLE h = g_kbse->RealCreateFileA(e->path, GENERIC_READ, FILE_SHARE_READ|FILE_SHARE_WRITE,
                                       NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER sz; sz.QuadPart = 0;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 64) { CloseHandle(h); return; }

    // 读文件末尾 64KB（覆盖 EOCD + 中央目录尾部），找 PK\x05\x06。
    const DWORD tailLen = 65536;
    BYTE* tail = new (std::nothrow) BYTE[tailLen];
    if (!tail) { CloseHandle(h); return; }
    DWORD wantRead = tailLen;
    LARGE_INTEGER pos; pos.QuadPart = sz.QuadPart - tailLen;
    if (sz.QuadPart < (LONGLONG)tailLen) { pos.QuadPart = 0; wantRead = (DWORD)sz.QuadPart; }
    DWORD got = 0;
    g_kbse->RealSetFilePointerEx(h, pos, NULL, FILE_BEGIN);
    if (!g_kbse->RealReadFile(h, tail, wantRead, &got, NULL) || got < 22) {
        delete[] tail; CloseHandle(h);
        return;
    }

    // EOCD 布局（小端字节数组）：+10 条目总数(2B)、+12 cdSize(4B)、+16 cdOffset(4B)
    DWORD64 cdSize = 0, cdOffset = 0;
    DWORD entryCount = 0;
    bool found = false;
    for (int i = (int)got - 22; i >= 0 && !found; i--) {
        if (tail[i] == 'P' && tail[i+1] == 'K' && tail[i+2] == 5 && tail[i+3] == 6) {
            entryCount = (DWORD)(tail[i+10] | (tail[i+11]<<8));
            cdSize   = (DWORD64)(tail[i+12] | (tail[i+13]<<8) | (tail[i+14]<<16) | ((DWORD)tail[i+15]<<24));
            cdOffset = (DWORD64)(tail[i+16] | (tail[i+17]<<8) | (tail[i+18]<<16) | ((DWORD)tail[i+19]<<24));
            found = true;
        }
    }
    delete[] tail;

    // 严格校验 EOCD 自洽性：条目数范围 + cdOffset+cdSize 在文件内。
    if (!found || cdSize == 0) { KBLog("IOCache: lazy EOCD not found %s", e->path); CloseHandle(h); return; }
    if (entryCount == 0 || entryCount >= 100000) {
        KBLog("IOCache: lazy skip %s (entryCount=%u out of range)", e->path, entryCount);
        CloseHandle(h); return;
    }
    if (cdOffset + cdSize > (DWORD64)sz.QuadPart) {
        KBLog("IOCache: lazy skip %s (cdStart+cdSize OOB: 0x%llX+0x%llX > size 0x%llX)",
              e->path, cdOffset, cdSize, (unsigned long long)sz.QuadPart);
        CloseHandle(h); return;
    }

    // 一次性读整段 [cdOffset, +min(cdSize, per_file_max)) 进预读缓冲。
    // 校验通过后此缓冲直接作为 chunk（省二次读）。
    size_t want = (size_t)cdSize;
    if (want > g_perFileMax) want = g_perFileMax;
    BYTE* buf = new (std::nothrow) BYTE[want];
    if (!buf) { CloseHandle(h); return; }
    DWORD total = 0;
    pos.QuadPart = (LONGLONG)cdOffset;
    g_kbse->RealSetFilePointerEx(h, pos, NULL, FILE_BEGIN);
    while (total < (DWORD)want) {
        DWORD r = 0;
        if (!g_kbse->RealReadFile(h, buf + total, (DWORD)want - total, &r, NULL) || r == 0) break;
        total += r;
    }
    CloseHandle(h);
    if (total < 46) {
        delete[] buf;
        KBLog("IOCache: lazy skip %s (cd read too short %u)", e->path, total);
        return;
    }

    // 全量中央目录结构校验（内存中逐条目走查）。ZIP 中央目录记录 = 46 字节
    // 固定头 + 文件名 + 额外区 + 注释区；条目数必须与 EOCD 一致走完。
    size_t walkPos = 0;
    bool valid = true;
    for (DWORD idx = 0; idx < entryCount; idx++) {
        if (walkPos + 46 > (size_t)total) { valid = false; break; }   // 记录头越界
        const BYTE* rec = buf + walkPos;
        if (rec[0] != 'P' || rec[1] != 'K' || rec[2] != 1 || rec[3] != 2) { valid = false; break; }  // PK\x01\x02
        DWORD filenameLen = (DWORD)(rec[28] | (rec[29]<<8));
        DWORD extraLen    = (DWORD)(rec[30] | (rec[31]<<8));
        DWORD commentLen  = (DWORD)(rec[32] | (rec[33]<<8));
        if (filenameLen < 1 || filenameLen > 255 || extraLen >= 1024 || commentLen >= 1024) { valid = false; break; }
        DWORD compSize = (DWORD)(rec[20] | (rec[21]<<8) | (rec[22]<<16) | ((DWORD)rec[23]<<24));
        DWORD localHeaderOffset = (DWORD)(rec[42] | (rec[43]<<8) | (rec[44]<<16) | ((DWORD)rec[45]<<24));
        // 本地文件头必须位于中央目录之前（+30 = 本地头固定长）
        if ((DWORD64)localHeaderOffset + 30 + filenameLen + extraLen + compSize > cdOffset) { valid = false; break; }
        size_t recordSize = 46 + filenameLen + extraLen + commentLen;
        if (walkPos + recordSize > (size_t)total) { valid = false; break; }
        walkPos += recordSize;
    }
    if (!valid) {
        delete[] buf;
        KBLog("IOCache: lazy skip %s (cd structure invalid)", e->path);
        return;
    }
    // 走查总长须与缓冲大小自洽（容忍尾部垃圾 ≤ 64 字节）。
    if (walkPos > (size_t)total || walkPos + 64 < (size_t)total) {
        delete[] buf;
        KBLog("IOCache: lazy skip %s (cd size mismatch walked=%u buffered=%u)",
              e->path, (DWORD)walkPos, total);
        return;
    }

    // 校验通过 → 缓冲即中央目录字节，直接作为 chunk（结构解析读将命中内存）。
    e->cdStart = cdOffset;
    e->cdSize  = cdSize;
    FreeEntryBuf(e);
    e->buf = buf; e->bufCap = want;
    g_totalBuffered += want;
    EnforceTotalCap(e);
    e->chunkStart = e->cdStart;
    e->chunkEnd   = e->cdStart + total;
    // 标记 chunk 来自懒预读（仅 serve 诊断日志用；不改变 serve 逻辑——懒
    // chunk 与 archive-open chunk 走同一信任路径，正确性由 hasSeek 门控 +
    // 路径过滤 + 全量 cd 结构校验 + install 时 virtPos 校准保证）。
    e->lazyServed = true;
    // 校准 virtPos 到游戏句柄的真实 OS 位置（与 archive-open 一致，双保险）：
    // 加载窗口期句柄的 virtPos 可能从未被 seek 钩子更新，装 chunk 后首个
    // serve 必须以真实位置为起点，否则按 stale virtPos 错位返回 cd 字节。
    // RealSetFilePointerEx 是 core trampoline 不重入钩子，且为
    // FILE_CURRENT+0 查询（不动指针），持锁下安全（与 OnKfsRead 的 POS 校准一致）。
    if (g_kbse && g_kbse->RealSetFilePointerEx) {
        LARGE_INTEGER li0, actual; li0.QuadPart = 0;
        if (g_kbse->RealSetFilePointerEx(e->handle, li0, &actual, FILE_CURRENT))
            e->virtPos = (DWORD64)actual.QuadPart;
    }
    e->posTrusted = true;
    e->stats.preloadBytes += total;
    KBLog("IOCache: lazy preloaded %s cd=[0x%llX, +0x%llX) got=%u (of %llu) entries=%u (validated)",
          e->path, e->cdStart, cdSize, total, (unsigned long long)cdSize, entryCount);
}

// ── kfs CLOSE 回调（kfs close method，core v13 前置钩）─────────────────────
// 释放缓存条目；原 CloseHandle 总会随后执行。
static void OnKfsClose(HANDLE hFile) {
    if (!g_enabled || g_mode == MODE_OFF) return;
    if (!TryLock()) return;         // 崩溃/并发中拿不到锁 → 跳过（绝不阻塞）
    RemoveEntry(hFile);
    Unlock();
}

// ── ini 解析 ──────────────────────────────────────────────────────────────

static bool ParseIniFile(const char* path) {
    FILE* f = NULL;
    if (fopen_s(&f, path, "r") != 0 || !f) return false;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char* p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == ';' || *p == '#' || *p == '[' || *p == '\n' || *p == '\r' || *p == 0)
            continue;
        char key[64] = {0}, value[64] = {0};
        if (sscanf_s(p, "%63[^= \t]=%63s", key, (unsigned)sizeof(key),
                     value, (unsigned)sizeof(value)) < 2)
            continue;

        if (_stricmp(key, "enabled") == 0) {
            g_enabled = atoi(value) != 0;
        } else if (_stricmp(key, "mode") == 0) {
            g_mode = (_stricmp(value, "cache") == 0) ? MODE_CACHE : MODE_DIAGNOSE;
        } else if (_stricmp(key, "prefetch_size") == 0) {
            g_prefetchSize = (DWORD)strtoul(value, NULL, 0);
        } else if (_stricmp(key, "small_read_threshold") == 0) {
            g_smallReadThreshold = (DWORD)strtoul(value, NULL, 0);
        } else if (_stricmp(key, "arm_streak") == 0) {
            g_armStreak = atoi(value);
        } else if (_stricmp(key, "per_file_max") == 0) {
            g_perFileMax = (DWORD)strtoul(value, NULL, 0);
        } else if (_stricmp(key, "total_max") == 0) {
            g_totalMax = (size_t)strtoull(value, NULL, 0);
        } else if (_stricmp(key, "lazy_preload") == 0) {
            g_lazyPreload = atoi(value) != 0;
        }
    }
    fclose(f);

    // 合法性保护
    if (g_prefetchSize == 0) g_prefetchSize = 65536;
    if (g_smallReadThreshold == 0) g_smallReadThreshold = 16;
    if (g_armStreak <= 0) g_armStreak = 8;
    if (g_perFileMax < g_prefetchSize) g_perFileMax = g_prefetchSize;
    if (g_totalMax < g_perFileMax) g_totalMax = g_perFileMax;
    return true;
}

static void ReadIniConfig() {
    bool found = false;
    char iniPath[MAX_PATH] = {0};

    // 1) 插件 DLL 同目录（游戏 kbse\plugins\）
    HMODULE hm = GetModuleHandleA("kbee_iocache.dll");
    char dllPath[MAX_PATH];
    if (hm && GetModuleFileNameA(hm, dllPath, MAX_PATH)) {
        char* slash = strrchr(dllPath, '\\');
        if (slash) {
            strcpy_s(slash + 1, MAX_PATH - (slash - dllPath + 1), "kbee_iocache.ini");
            strcpy_s(iniPath, MAX_PATH, dllPath);
            found = ParseIniFile(iniPath);
        }
    }
    // 2) 当前工作目录（游戏根）
    if (!found) {
        strcpy_s(iniPath, MAX_PATH, "kbee_iocache.ini");
        found = ParseIniFile(iniPath);
    }
    // 3) 开发仓库目录
    if (!found) {
        strcpy_s(iniPath, MAX_PATH, "D:\\kbse\\kbee_iocache.ini");
        found = ParseIniFile(iniPath);
    }
    if (found)
        KBLog("IOCache: ini loaded: %s", iniPath);
}

// ── 诊断报告（工作线程，~25s 后写盘）────────────────────────────────────

static void BuildReportText(std::string& out) {
    char tmp[512];
    SYSTEMTIME st;
    GetLocalTime(&st);

    out += "===== KBSE IO 中央目录预读诊断报告 (kfs archive-open + 方法层) =====\r\n";
    _snprintf(tmp, sizeof(tmp), "时间: %04u-%02u-%02u %02u:%02u:%02u\r\n",
              st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    out += tmp;
    _snprintf(tmp, sizeof(tmp),
              "配置: mode=%s prefetch_size=%u small_read_threshold=%u arm_streak=%d "
              "per_file_max=%u total_max=%llu\r\n",
              g_mode == MODE_CACHE ? "cache" : "diagnose",
              g_prefetchSize, g_smallReadThreshold, g_armStreak,
              g_perFileMax, (unsigned long long)g_totalMax);
    out += tmp;

    // 汇总（含被淘汰/关闭条目的合并）
    DWORD64 totalReads = g_diagOverflow.totalReads;
    DWORD64 totalBytes = g_diagOverflow.totalBytes;
    DWORD64 buckets[7];
    memcpy(buckets, g_diagOverflow.buckets, sizeof(buckets));
    DWORD64 seqRuns = g_diagOverflow.seqRunCount;
    DWORD64 seeks = g_diagOverflow.seekCount;
    DWORD64 hits = g_diagOverflow.cacheHitEstimate;
    DWORD64 seqHits = g_diagOverflow.seqHits;
    DWORD64 misses = g_diagOverflow.misses;
    DWORD64 preloadBytes = g_diagOverflow.preloadBytes;
    DWORD64 recalibrates = g_diagOverflow.recalibrateCount;
    DWORD maxRun = g_diagOverflow.maxSeqRun;
    int entryCount = 0;

    for (int i = 0; i < g_tableSize; i++) {
        KfsEntry* e = &g_table[i];
        if (!e->used) continue;
        entryCount++;
        totalReads += e->stats.totalReads;
        totalBytes += e->stats.totalBytes;
        for (int b = 0; b < 7; b++) buckets[b] += e->stats.buckets[b];
        seqRuns += e->stats.seqRunCount;
        seeks += e->stats.seekCount;
        hits += e->stats.cacheHitEstimate;
        seqHits += e->stats.seqHits;
        misses += e->stats.misses;
        preloadBytes += e->stats.preloadBytes;
        recalibrates += e->stats.recalibrateCount;
        if (e->stats.maxSeqRun > maxRun) maxRun = e->stats.maxSeqRun;
        if (e->stats.curSeqRun >= 2) seqRuns++;   // 计入进行中的顺序段
    }

    _snprintf(tmp, sizeof(tmp),
        "\r\n汇总: 句柄数=%d 总读取=%llu 总字节=%llu\r\n"
        "大小分布: b1=%llu b2=%llu b4=%llu b8=%llu b16=%llu b17-4096=%llu b>4096=%llu\r\n"
        "顺序段数=%llu 最大连续读=%u seek次数=%llu\r\n"
        "缓存命中估算=%llu (约 %.1f%% 的读)  实际命中=%llu 未命中=%llu\r\n"
        "中央目录预读=%llu 字节   POS 重新校准=%llu 次\r\n",
        entryCount, totalReads, totalBytes,
        buckets[0], buckets[1], buckets[2], buckets[3], buckets[4], buckets[5], buckets[6],
        seqRuns, maxRun, seeks,
        hits,
        totalReads ? (100.0 * (double)hits / (double)totalReads) : 0.0,
        seqHits, misses,
        preloadBytes, recalibrates);
    out += tmp;

    out += "\r\n--- 按句柄明细 ---\r\n";
    out += "句柄      | 文件                                                          | 读次数        | 总字节        | b1     b2     b4     b8     b16    b17-4096 b>4096 | 顺序段  最大段  seek    命中估  实际命中  未命中\r\n";
    for (int i = 0; i < g_tableSize; i++) {
        KfsEntry* e = &g_table[i];
        if (!e->used) continue;
        const CacheStats& s = e->stats;
        _snprintf(tmp, sizeof(tmp),
            "0x%08X | %-58.58s | %14llu | %14llu | %6llu %6llu %6llu %6llu %6llu %8llu %6llu | %6llu %5u %8llu %8llu %10llu %8llu\r\n",
            (DWORD)e->handle, e->path, s.totalReads, s.totalBytes,
            s.buckets[0], s.buckets[1], s.buckets[2], s.buckets[3],
            s.buckets[4], s.buckets[5], s.buckets[6],
            s.seqRunCount + (s.curSeqRun >= 2 ? 1 : 0), s.maxSeqRun,
            s.seekCount, s.cacheHitEstimate, s.seqHits, s.misses);
        out += tmp;
        if (e->cdSize > 0) {
            _snprintf(tmp, sizeof(tmp),
                "    中央目录: [0x%llX, +0x%llX) 预读=%llu 字节 重校准=%llu 次\r\n",
                e->cdStart, e->cdSize, s.preloadBytes, s.recalibrateCount);
            out += tmp;
        }
    }

    out += "\r\n--- 已打开文件 (CreateFile 观察) ---\r\n";
    int openCount = 0;
    for (int i = 0; i < g_openHistorySize; i++)
        if (g_openHistory[i].path[0]) openCount++;
    _snprintf(tmp, sizeof(tmp), "打开文件数=%d\r\n", openCount);
    out += tmp;
    for (int i = 0; i < g_openHistorySize; i++) {
        if (g_openHistory[i].path[0]) {
            _snprintf(tmp, sizeof(tmp), "%-60.60s x%u\r\n", g_openHistory[i].path, g_openHistory[i].openCount);
            out += tmp;
        }
    }
    out += "\r\n===== 报告结束 =====\r\n";
}

static void WriteDiagReport() {
    std::string text;
    {
        EnterCriticalSection(&g_lock);
        BuildReportText(text);
        LeaveCriticalSection(&g_lock);
    }
    if (!g_kbse || !g_kbse->RealCreateFileA) return;

    HANDLE h = g_kbse->RealCreateFileA("kbee_iocache_diag.log", GENERIC_WRITE,
                                       FILE_SHARE_READ, NULL,
                                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        KBLog("IOCache: 诊断报告写入失败 (CreateFileA)");
        return;
    }
    DWORD total = (DWORD)text.size();
    DWORD off = 0;
    while (off < total) {
        DWORD written = 0;
        if (!WriteFile(h, text.c_str() + off, total - off, &written, NULL) || written == 0)
            break;
        off += written;
    }
    CloseHandle(h);
    KBLog("IOCache: 诊断报告已写入 kbee_iocache_diag.log (%u bytes)", total);
}

static DWORD WINAPI DiagThreadProc(LPVOID param) {
    (void)param;
    Sleep(25000);
    if (!g_enabled || g_shutdown) return 0;
    WriteDiagReport();
    return 0;
}

// ── 插件入口（KBEE / editor 变体）────────────────────────────────────────
// 由核心按 editor 宿主经 KBEEPlugin_Load 派发（kb.exe → KBSEPlugin_Load，
// editor.exe → KBEEPlugin_Load）。
extern "C" __declspec(dllexport) bool KBEEPlugin_Load(const KBSEInterface* kbse) {
    g_kbse = kbse;
    ReadIniConfig();

    if (!g_enabled) {
        KBLog("IOCache: disabled by ini, no callbacks registered");
        return true;
    }

    InitializeCriticalSection(&g_lock);
    KBLog("IOCache: startup mode=%s prefetch=%u small_threshold=%u arm_streak=%d "
          "per_file_max=%u total_max=%llu lazy_preload=%d (central-dir preload cache, editor/kbee, core v14)",
          g_mode == MODE_CACHE ? "cache" : "diagnose",
          g_prefetchSize, g_smallReadThreshold, g_armStreak,
          g_perFileMax, (unsigned long long)g_totalMax, g_lazyPreload ? 1 : 0);

    // 注册 core v13/v14 kfs 钩子（core 拥有全部钩子，插件只注册回调）。
    // **注册顺序铁律：read → seek → pos → close → open（open 最后）**。
    // 理由：任何收到 ArchiveOpen 回调（从而获得预读 chunk）的句柄，其打开
    // 必然发生在全部钩子安装之后 → virtPos 全程被钩子跟踪 → serve 无需每次
    // 校验。加载窗口期（钩子未装齐）打开的归档收不到 open 回调 → 无 chunk →
    // 永不 serve；miss 路径的 POS 重新校准兜底保证正确性。
    bool regRead  = kbse->RegisterKfsReadCallback
                    ? kbse->RegisterKfsReadCallback(OnKfsRead) : false;
    bool regSeek  = kbse->RegisterKfsSeekCallback
                    ? kbse->RegisterKfsSeekCallback(OnKfsSeek) : false;
    bool regPos   = kbse->RegisterKfsPosQueryCallback
                    ? kbse->RegisterKfsPosQueryCallback(OnKfsPosQuery) : false;
    bool regClose = kbse->RegisterKfsCloseCallback
                    ? kbse->RegisterKfsCloseCallback(OnKfsClose) : false;
    bool regOpen  = kbse->RegisterArchiveOpenCallback
                    ? kbse->RegisterArchiveOpenCallback(OnKfsArchiveOpen) : false;
    if (kbse->RegisterCreateFileWCallback) kbse->RegisterCreateFileWCallback(OnCreateFileW);
    if (kbse->RegisterCreateFileACallback) kbse->RegisterCreateFileACallback(OnCreateFileA);
    // 缺 open → 无中央目录预读 → cache 模式退化为"每次都 miss + 校验"的
    // 纯开销 → 降级只诊断。缺其他任一 → 位置不变量无法维持 → 降级只诊断。
    if (!regRead || !regSeek || !regPos || !regClose || !regOpen) {
        KBLog("IOCache: WARN kfs 钩子注册不完整 (read=%d seek=%d pos=%d close=%d open=%d) — 降级为 diagnose",
              regRead, regSeek, regPos, regClose, regOpen);
        g_mode = MODE_DIAGNOSE;
    }

    if (g_mode == MODE_DIAGNOSE) {
        g_diagThread = CreateThread(NULL, 0, DiagThreadProc, NULL, 0, NULL);
        if (g_diagThread) {
            CloseHandle(g_diagThread);   // 仅后台运行，无需持有句柄
            KBLog("IOCache: 诊断工作线程已启动 (25s 后写报告)");
        }
    }

    KBLog("IOCache: loaded");
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
    } else if (reason == DLL_PROCESS_DETACH) {
        g_shutdown = true;   // 插件一般随进程生命周期存在，不阻塞卸载
    }
    return TRUE;
}

// ── Refusal stub for the GAME (KB) load path ──────────────────────────────
// 本插件是 editor-only。若被误放进 kbse\plugins 并被核心在 kb.exe 下经
// KBSEPlugin_Load 尝试装载，此 stub 返回 false 拒绝——绝不会被当成游戏插件。
// 真实装载入口是 KBEEPlugin_Load（editor 派发）。
extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kbse) {
    (void)kbse;
    KBLog("IOCache: REFUSED to load via KBSE (editor-only plugin)");
    return false;
}
