# KBSE —— 国王的恩赐：交错世界 脚本/调试扩展器

这是一个用于 **《国王的恩赐：交错世界》**（kb.exe，x86 架构）的插件框架。它通过代理 `version.dll` + 插件 DLL 的方式，钩挂（Hook）游戏函数并扩展功能。
兼容性：只兼容steam版1.3.1英文版，不兼容传奇、北方勇士、暗黑面！

全AI构建，本人什么都不懂，请各位嘴下留情。

## 架构
kb.exe → version.dll (代理/kbse_core) → kbse/plugins/*.dll

text

| 层级 | 文件 | 作用 |
|------|------|------|
| **代理 DLL** | `version.dll` | 利用 DLL 搜索顺序替代游戏自带的 `version.dll`。加载系统目录 `system32` 中的真实 `VERSION.dll`，并转发所有导出函数。 |
| **核心层** | `kbse_core.cpp` | 集中式 Hook 系统：负责所有 Win32/游戏 Hook。插件通过 `KBSEInterface` 回调进行注册。 |
| **插件层** | `kbse/plugins/*.dll` | 在启动时由核心层加载。插件**切勿**直接调用 Hook API，而应使用 `KBSEInterface` 提供的回调。 |

## 插件列表

| 插件 | 文件名 | 状态 | 说明 |
|------|--------|------|------|
| kbse_core | `kbse_core.cpp` | ✅ | 代理 DLL（`version.dll`）+ 核心 DLL（`kbse.dll`）+ Lua 函数注册 |
| uiframework | `uiframework.cpp` | ✅ | 通过 VFS 内联 Hook 动态替换 `.ui` 文件 |
| moremoney | `moremoney.cpp` | ✅ | 修复金额溢出bug |
| battlespeed | `battlespeed.cpp` | ✅ | 速度控制+自动战斗加速 |
| kbse_bigtbl | `kbse_bigtbl.cpp` | ✅ | 兵种/魔法/物品溢出补丁 |
| autohp | `autohp.cpp` | ✅ | 自动血量插件 |
| battleuichange | `battleuichange.cpp` | ✅ | 战斗 UI 替换 |
| kbse_crashlog | `kbse_crashlog.cpp` | ✅ | 崩溃 / Lua dispatch 诊断 |
| kbse_dump | `kbse_dump.cpp` | ✅ | 内存 / 状态导出工具 |
| kbse_iocache | `kbse_iocache.cpp` | ✅ | KFS 中央目录缓存 |
| kbse_saveguard | `kbse_saveguard.cpp` | ✅ | 存档快照与回滚 |
| modelformframework | `modelformframework.cpp` | ✅ | 模型 / 装备数据观测 |
| reserveutil | `reserveutil.cpp` | ✅ | 英雄窗口与预备位容量扩展 |
| buttonframework | `buttonframework.cpp` | ✅ | 通过 UI 控件事件将按钮路由到 Lua/C++ |
| kbee_bigtbl | `kbee_bigtbl.cpp` | ✅ | 编辑器：哈希表扩容 |
| kbee_crashlog | `kbee_crashlog.cpp` | ✅ | 编辑器：崩溃日志 |
| kbee_hashtable_obs | `kbee_hashtable_obs.cpp` | ✅ | 编辑器：KV/ATOM 插入观察 |
| kbee_iocache | `kbee_iocache.cpp` | ✅ | 编辑器：KFS 中央目录缓存 |

## 编译

需要 **Visual Studio 2022 生成工具**（x86）。`build_kbse.bat` 位于仓库根目录，编译 `src\` 下的源码，并部署到脚本里 `GAME_DIR` 指定的游戏目录（默认 `D:\Kings Bounty Crossworlds`）。

```
build_kbse.bat              # 编译所有激活的 kb.exe 插件
build_kbse.bat uiframework  # 编译指定插件
build_kbse.bat kbee_bigtbl  # 编辑器插件（需点名）
```

输出：`version.dll` + `kbse.dll` → 游戏根目录，`*.dll` → `kbse\plugins\`，`kbee_*.dll` → `kbee\plugins\`。

## 快速开始：uiframework 示例

1. 将替换用的 `.ui` 文件放到 `kbse\plugins\uiframework\myfile.ui.new`。
2. 在 `sessions/*/config/handlers.txt` 中注册事件处理：
fight_start=on_fight_start
fight_win=on_fight_win

text
3. 在脚本文件夹中创建 `on_handler.lua`：
```lua
function on_fight_start()
    Game.uiReplace("dlg_chesspiece.ui", "myfile.ui.new")
end
function on_fight_win()
    Game.uiRestore("dlg_chesspiece.ui")
end

特别感谢：灵感全部来源于F4SE[http://f4se.silverlock.org/]，感谢F4SE开发前辈们的伟大思路。