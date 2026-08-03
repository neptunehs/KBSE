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
| kbse_core | `kbse_core.cpp` | ✅ | 代理 DLL + 集中式 Hook 系统 + lua函数注册 |
| uiframework | `uiframework.cpp` | ✅ | 通过 VFS 内联 Hook 动态替换 `.ui` 文件 |
| moremoney | `moremoney.cpp` | ✅ | 修复金额溢出bug |
| battlespeed | `battlespeed.cpp` | ✅ | 速度控制+自动战斗加速 |
| bigtbl | `bigtbl.cpp` | ✅ | 兵种/魔法/物品溢出补丁 |
| autohp | `autohp.cpp` | ✅ | 自动血量插件 |

## 编译

需要 **Visual Studio 2022 生成工具**（x86）。
build_kbse.bat # 编译所有激活的插件
build_kbse.bat uiframework # 编译指定插件

text

输出：`version.dll` → 游戏根目录，`*.dll` → `kbse\plugins\`。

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