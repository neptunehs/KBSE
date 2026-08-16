// battleuichange.cpp — 战斗进出时对多组 UI 执行 replace/restore
//
// 背景：原版 fight_start Lua 事件在"装备升级触发的战斗"中不派发（只见于
// kb.exe.c 的新战斗分支），导致基于 on_fight_start 的动态替换失效。
// 本插件改用 C 侧战斗生命周期信号：
//   - arena 表单构造 = 战斗开始 → 每组 replace
//   - map 表单构造  = 战斗退出 → 每组 restore
// 通过 uiframework.dll 导出的 UIFrame_ReplaceByFile / UIFrame_RestoreFile 执行。
//
// 配置 battleuichange.ini（与本 DLL 同目录），每行一组映射：
//   old_ui = new_ui        （旧 UI = 新 UI）
// 支持多组，"有多少读多少"。new_ui 含 \ 或 / 时视为完整路径 verbatim；
// 否则解析为 <本DLL目录>\battleuichange\data\<new_ui>（与 build_kbse.bat 部署目录一致）。

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "kblog.h"
#include "HookHelpers.h"
#define KBSE_DLL_ADAPT_VERSION 16   // built against core v16 (GetCoreVersion check)
#include "PluginAPI.h"

KBSE_EXPORT_ADAPT_VERSION();

static HMODULE g_thisModule = NULL;

static const int MAX_UI_GROUPS = 64;
static int      g_groupCount   = 0;
static char     g_uiOld[MAX_UI_GROUPS][MAX_PATH];
static char     g_uiNew[MAX_UI_GROUPS][MAX_PATH];

// uiframework.dll 导出（惰性解析，避免加载顺序依赖）
static int (*g_UIFrameReplaceByFile)(const char* name, const char* replFileName) = NULL;
static int (*g_UIFrameRestoreFile)(const char* name) = NULL;
static bool g_uiFrameResolved = false;

static bool g_bInArena = false;

static Hook  g_hookArenaCtor;
static DWORD g_addrArenaCtor       = 0;
static DWORD g_arenaCtorTrampoline = 0;

static Hook  g_hookMapCtor;
static DWORD g_addrMapCtor         = 0;
static DWORD g_mapCtorTrampoline   = 0;

#define KBSE_OFFSET_ARENA_CTOR  0xDC3E9
#define KBSE_OFFSET_MAP_CTOR    0x113DC0

// 去首尾空白（返回跳过前导空白后的指针，尾部空白原地截断）
static char* Trim(char* s) {
    char* start = s;
    while (*start == ' ' || *start == '\t') start++;
    char* end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
        end--;
    *end = '\0';
    return start;
}

// 用内置默认一组做 fallback（INI 缺失或没有任何有效组时）
static void AddDefaultGroup() {
    if (g_groupCount < MAX_UI_GROUPS) {
        strcpy_s(g_uiOld[g_groupCount], MAX_PATH, "dlg_chesspiece.ui");
        strcpy_s(g_uiNew[g_groupCount], MAX_PATH, "dlg_chesspiece.ui.new");
        g_groupCount++;
        KBLog("BattleUiChange: using built-in default group: dlg_chesspiece.ui = dlg_chesspiece.ui.new");
    }
}

static void ReadIniConfig() {
    char iniPath[MAX_PATH];
    GetModuleFileNameA(g_thisModule, iniPath, MAX_PATH);
    char* lastSlash = strrchr(iniPath, '\\');
    if (!lastSlash) return;
    strcpy_s(lastSlash + 1, MAX_PATH - (lastSlash - iniPath + 1), "battleuichange.ini");

    FILE* f = NULL;
    if (fopen_s(&f, iniPath, "r") != 0 || !f) {
        KBLog("BattleUiChange: WARNING cannot open config %s (using built-in default)", iniPath);
        AddDefaultGroup();
        return;
    }

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        // 注释 / 空行
        char* l = Trim(line);
        if (*l == '\0' || *l == ';' || *l == '#')
            continue;

        // 按第一个 '=' 切分 key/value，各自去空白
        char* eq = strchr(l, '=');
        if (!eq) {
            KBLog("BattleUiChange: WARNING skip line (no '='): %s", l);
            continue;
        }
        *eq = '\0';
        char* key = Trim(l);
        char* val = Trim(eq + 1);
        if (*key == '\0') {
            KBLog("BattleUiChange: WARNING skip line (empty old ui name): %s", val);
            continue;
        }
        if (*val == '\0') {
            KBLog("BattleUiChange: WARNING skip line (empty new ui name): %s", key);
            continue;
        }

        if (g_groupCount >= MAX_UI_GROUPS) {
            KBLog("BattleUiChange: WARNING group limit %d reached, line skipped: %s", MAX_UI_GROUPS, key);
            continue;
        }

        // 重复旧 ui：后写覆盖（last-wins）
        int idx = -1;
        for (int i = 0; i < g_groupCount; i++) {
            if (strcmp(g_uiOld[i], key) == 0) { idx = i; break; }
        }
        if (idx >= 0) {
            KBLog("BattleUiChange: overridden old ui '%s' (was '%s' -> now '%s')",
                key, g_uiNew[idx], val);
            strcpy_s(g_uiNew[idx], MAX_PATH, val);
        } else {
            strcpy_s(g_uiOld[g_groupCount], MAX_PATH, key);
            strcpy_s(g_uiNew[g_groupCount], MAX_PATH, val);
            g_groupCount++;
        }
    }
    fclose(f);

    if (g_groupCount == 0) {
        KBLog("BattleUiChange: WARNING config had no valid groups, using built-in default");
        AddDefaultGroup();
    }
}

// value 是否含路径分隔符（\ 或 /）→ 视为完整路径 verbatim
static bool IsFullPath(const char* value) {
    return (strchr(value, '\\') != NULL) || (strchr(value, '/') != NULL);
}

// 计算 new_ui 最终传给 UIFrame_ReplaceByFile 的路径。
// 本插件"总是传完整路径"：含分隔符 → verbatim；否则 → <本DLL目录>\battleuichange\data\<value>
// （与 build_kbse.bat 部署到 battleuichange\data\ 的布局一致）
static void BuildNewUiPath(const char* newName, char* outPath, int outSize) {
    if (IsFullPath(newName)) {
        strcpy_s(outPath, outSize, newName);
        return;
    }
    char modPath[MAX_PATH];
    DWORD len = GetModuleFileNameA(g_thisModule, modPath, MAX_PATH);
    if (len == 0 || outSize <= 0) return;
    char* p = strrchr(modPath, '\\');
    if (!p) return;
    *(p + 1) = '\0';
    strcat_s(modPath, MAX_PATH, "battleuichange\\data\\");
    strcat_s(modPath, MAX_PATH, newName);
    strcpy_s(outPath, outSize, modPath);
}

// 惰性解析 uiframework 导出。缓存解析失败结果（不反复尝试）。
static void ResolveUiFramework() {
    if (g_uiFrameResolved) return;
    g_uiFrameResolved = true;

    HMODULE hUf = GetModuleHandleA("uiframework.dll");
    if (!hUf) {
        KBLog("BattleUiChange: WARNING uiframework.dll not loaded, cannot replace UI");
        return;
    }
    g_UIFrameReplaceByFile = (int (*)(const char*, const char*))
        GetProcAddress(hUf, "UIFrame_ReplaceByFile");
    g_UIFrameRestoreFile = (int (*)(const char*))
        GetProcAddress(hUf, "UIFrame_RestoreFile");
    if (!g_UIFrameReplaceByFile || !g_UIFrameRestoreFile) {
        KBLog("BattleUiChange: WARNING uiframework exports UIFrame_ReplaceByFile/RestoreFile not found");
        return;
    }
    KBLog("BattleUiChange: uiframework exports resolved");
}

static void OnBattleEnter() {
    if (g_bInArena) return;
    g_bInArena = true;
    KBLog("BattleUiChange: ARENA form created - battle started (%d ui group(s))", g_groupCount);

    ResolveUiFramework();
    if (!g_UIFrameReplaceByFile) return;

    for (int i = 0; i < g_groupCount; i++) {
        char uiPath[MAX_PATH];
        BuildNewUiPath(g_uiNew[i], uiPath, MAX_PATH);
        // replace 前预检 new_ui 文件存在性：缺失则 KBLog 警告并跳过该组（不中断其他组）
        if (GetFileAttributesA(uiPath) == INVALID_FILE_ATTRIBUTES) {
            KBLog("BattleUiChange: WARNING new ui file not found, group %d skipped: %s", i + 1, uiPath);
            continue;
        }
        int r = g_UIFrameReplaceByFile(g_uiOld[i], uiPath);
        KBLog("BattleUiChange: replace group %d (%s -> %s) result %d", i + 1, g_uiOld[i], uiPath, r);
    }
}

static void OnBattleExit() {
    if (!g_bInArena) return;
    g_bInArena = false;
    KBLog("BattleUiChange: MAP form created - battle ended (%d ui group(s))", g_groupCount);

    ResolveUiFramework();
    if (!g_UIFrameRestoreFile) return;

    for (int i = 0; i < g_groupCount; i++) {
        int r = g_UIFrameRestoreFile(g_uiOld[i]);
        KBLog("BattleUiChange: restore group %d (%s) result %d", i + 1, g_uiOld[i], r);
    }
}

extern "C" void AcknowledgeArenaCtor() {
    OnBattleEnter();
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

extern "C" void AcknowledgeMapCtor() {
    OnBattleExit();
}

static void __declspec(naked) HookedMapCtor() {
    __asm {
        push eax
        push ecx
        push edx
        call AcknowledgeMapCtor
        pop  edx
        pop  ecx
        pop  eax
        jmp  dword ptr [g_mapCtorTrampoline]
    }
}

// 检测目标地址是否已被其他插件安装了 5 字节 JMP（byte[0]==0xE9）。
// battlespeed.cpp 与本插件 hook 相同的 arena/map ctor 地址；HookHelpers 对已存在
// 的 JMP 会把它当"原始字节"保存并链式转发（spec game-form-hooking.md 记录为
// 已知例外，实际运行时两个 trampoline 都能正确触发）。这里仅记录告警便于日后
// 排查，不改变安装行为、不禁用功能。内存读取用 SEH 保护（异常派发期不可靠）。
static bool IsAlreadyHooked(DWORD addr) {
    if (!addr) return false;
    BYTE b = 0;
    __try { b = *(volatile BYTE*)addr; }
    __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    return (b == 0xE9);
}

static bool InstallGameHooks() {
    HMODULE hKb = GetModuleHandleA("kb.exe");
    if (!hKb) {
        KBLog("BattleUiChange: WARNING kb.exe not found, game hooks skipped");
        return false;
    }

    g_addrArenaCtor = (DWORD)hKb + KBSE_OFFSET_ARENA_CTOR;
    if (IsAlreadyHooked(g_addrArenaCtor)) {
        KBLog("BattleUiChange: arena ctor at 0x%X already hooked by another plugin (likely battlespeed); relying on trampoline chaining",
            g_addrArenaCtor);
    }
    if (g_hookArenaCtor.Install(g_addrArenaCtor, HookedArenaCtor)) {
        g_arenaCtorTrampoline = (DWORD)g_hookArenaCtor.trampoline;
        KBLog("BattleUiChange: Arena ctor hooked at 0x%X", g_addrArenaCtor);
    } else {
        KBLog("BattleUiChange: WARNING Arena ctor hook failed");
    }

    g_addrMapCtor = (DWORD)hKb + KBSE_OFFSET_MAP_CTOR;
    if (IsAlreadyHooked(g_addrMapCtor)) {
        KBLog("BattleUiChange: map ctor at 0x%X already hooked by another plugin (likely battlespeed); relying on trampoline chaining",
            g_addrMapCtor);
    }
    if (g_hookMapCtor.Install(g_addrMapCtor, HookedMapCtor)) {
        g_mapCtorTrampoline = (DWORD)g_hookMapCtor.trampoline;
        KBLog("BattleUiChange: Map ctor hooked at 0x%X", g_addrMapCtor);
    } else {
        KBLog("BattleUiChange: WARNING Map ctor hook failed");
    }

    return true;
}

static void UninstallGameHooks() {
    g_hookArenaCtor.Uninstall();
    g_hookMapCtor.Uninstall();
}

extern "C" __declspec(dllexport) bool KBSEPlugin_Load(const KBSEInterface* kbse) {
    (void)kbse;
    KBLog("BattleUiChange: KBSEPlugin_Load");
    ReadIniConfig();
    InstallGameHooks();
    KBLog("BattleUiChange: ready (%d ui group(s))", g_groupCount);
    return true;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_thisModule = hModule;
        KBLog("BattleUiChange: DLL loaded");
    } else if (reason == DLL_PROCESS_DETACH) {
        UninstallGameHooks();
    }
    return TRUE;
}