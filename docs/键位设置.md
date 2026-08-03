# BattleSpeed 按键配置参考

## 配置方式

编辑 `kbse\plugins\battlespeed.ini`，例如：

```
speed_up_key = 0x6B
speed_down_key = 0x6D
reset_key = 0x23
default_speed = 1.0
arenaautospeedup = 2.0
```

## 常用按键对照表

| 按键 | VK 代码（十进制） | VK 代码（十六进制） | 说明 |
|------|-------------------|---------------------|------|
| **常用键** |
| `A`–`Z` | 65–90 | `0x41`–`0x5A` | 字母键 |
| `0`–`9` | 48–57 | `0x30`–`0x39` | 数字键（主键盘） |
| 空格 | 32 | `0x20` | Space |
| 回车 | 13 | `0x0D` | Enter |
| Tab | 9 | `0x09` | |
| Esc | 27 | `0x1B` | |
| Backspace | 8 | `0x08` | |
| **功能键** |
| F1–F12 | 112–123 | `0x70`–`0x7B` | |
| **小键盘** |
| Numpad 0–9 | 96–105 | `0x60`–`0x69` | |
| Numpad + | 107 | `0x6B` | **speed_up_key** 默认值 |
| Numpad - | 109 | `0x6D` | **speed_down_key** 默认值 |
| Numpad * | 106 | `0x6A` | |
| Numpad / | 111 | `0x6F` | |
| **方向/编辑键** |
| ← ↑ → ↓ | 37–40 | `0x25`–`0x28` | 方向键 |
| Home | 36 | `0x24` | |
| End | 35 | `0x23` | **reset_key** 默认值 |
| Page Up | 33 | `0x21` | |
| Page Down | 34 | `0x22` | |
| Insert | 45 | `0x2D` | |
| Delete | 46 | `0x2E` | |
| **修饰键（不推荐用作快捷键）** |
| Shift | 16 | `0x10` | |
| Ctrl | 17 | `0x11` | |
| Alt | 18 | `0x12` | |

## 组合键（Modifier）

支持 Shift/Ctrl/Alt 作为组合键：

```ini
; Shift+= 加速
speed_up_key = 0xBB
speed_up_mod = 0x10

; Ctrl+- 减速
speed_down_key = 0xBD
speed_down_mod = 0x11

; Alt+End 重置
reset_key = 0x23
reset_mod = 0x12
```

| Modifier | VK 代码 | 说明 |
|----------|---------|------|
| 无（默认） | `0` | 不要求修饰键 |
| Shift | `0x10` | 需要同时按住 Shift |
| Ctrl | `0x11` | 需要同时按住 Ctrl |
| Alt | `0x12` | 需要同时按住 Alt |

**注意：** 如果开启了 autohp.dll，Alt 键可能不可用。

## 设置建议

| 用途 | 推荐按键 | 代码 |
|------|---------|------|
| 加速 | Numpad + 或 `=` | `0x6B` 或 `0xBB` |
| 减速 | Numpad - 或 `-` | `0x6D` 或 `0xBD` |
| 重置 | End 或 Backspace | `0x23` 或 `0x08` |

完整 VK 代码列表：[Microsoft Virtual-Key Codes](https://docs.microsoft.com/en-us/windows/win32/inputdev/virtual-key-codes)
