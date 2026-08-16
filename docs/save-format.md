# KBCW 存档格式 (Save File Format)

> 前置知识，供**存档分析器 (save analyzer)** 与**存档保护器 (kbse_saveguard)** 使用。
> 本文件记录的是**实测确认**的事实与**待逆向**的开放问题，避免后续 session 重复探测。

## 存档位置

`%USERPROFILE%\Documents\My Games\Kings Bounty Crossworlds\$save\*.sav`

（[PCGamingWiki](https://www.pcgamingwiki.com/wiki/King%27s_Bounty:_Crossworlds) 亦确认；本机实测 203 个 .sav。
注意目录名是字面量 `$save`，含美元符。）

## `.sav` = ZIP 压缩包

- 文件头 `PK\x03\x04`（local file header），末尾 `PK\x05\x06`（EOCD）。
- **恰好 3 个条目，全部 STORED（ZIP method=0，无 ZIP 层压缩）**：

| 条目 | 典型大小 | 内容 |
|---|---|---|
| `savedata` | ~1.7MB | 真实游戏状态（见下） |
| `saveinfo` | ~160KB | 存档元数据 + PNG 截图缩略图 |
| `savecrc` | 4 字节 | 游戏完整性校验值（算法待定） |

每条目带标准 ZIP CRC-32；STORED 时 CRC 直接对原始字节计算。→ 任何 ZIP 库都能解出这 3 个条目。

### `savedata` 内部结构（"slcb" 格式，待逆向）

`red_sands_debir.sav` 的 savedata 原始字节开头（实测 hex）：

```
73 6C 63 62   D7 6D 84 00   7B 8C 1A 00   78 01 EC 7D ...
└─ "slcb" ─┘  └─ u32 ─────┘  └─ u32 ─────┘  └─ zlib deflate 流 ─┘
```

- `73 6C 63 62` = magic `"slcb"`
- u32 @+4 = `0x00846DD7`（意义待逆向）
- u32 @+8 = `0x001A8C7B` = 1740411（意义待逆向，数值接近 savedata 条目大小）
- `78 01` = zlib deflate 流头；其后是压缩的序列化游戏状态

### `savecrc`（4 字节）—— **分析器首要课题**

实测 `red_sands_debir.sav`：

- `savecrc` = `FC A6 DE DA`
- CRC32(原始 savedata 字节) = `0xEAD10068` → **两者不相等**

结论：`savecrc` **不是**「原始 savedata 的简单 CRC32」。候选方向：

- CRC32(zlib 解压后的游戏状态)
- CRC32(saveinfo) 或 savedata+saveinfo 组合
- 其它多项式 / 初值 / 覆盖范围

（若游戏加载时校验 `savecrc`，则「savecrc 不符」就是游戏自己判定"坏档"的依据；
分析器应先确定该算法，即可独立于游戏复现完整性判定。）

## 写盘路径（静态分析确认）

保存例程写 savedata/saveinfo/savecrc 条目，同时写 `"slcb"` magic、`DeleteFileA(旧档)`、`MoveFileA(临时 → .sav)`：

```
写临时文件  →  DeleteFileA(旧 .sav)  →  MoveFileA(临时 → .sav)
```

**含义**：`CreateFileW` 钩子永远看不到 `.sav` 本体；要拦截存档必须钩
`DeleteFileA`（覆盖前快照）+ `MoveFileA`（写后校验）——见
`docs/centralized-hook-api.md` v15。

## 损坏分类（保护器/分析器都要区分）

1. **结构性损坏**：截断 / EOCD 缺失 / 条目 CRC 不符 → ZIP 结构校验可检测。
2. **语义损坏**：ZIP 合法但内容错（例如 iocache 喂错 KFS 字节 → 内存状态错 →
   序列化出"一致地错"的存档）。ZIP CRC 与 `savecrc` 都对得上，**无法靠校验检测，
   只能靠版本化备份 + 回滚**。

> **Warning**: 存档保护器的「写后 CRC 校验 + 自动回滚」只抓得到**结构性**坏档；
> iocache 那类**语义**坏档靠的是「覆盖前快照 + 版本化备份」兜底。别把校验当成
> 万能检测——它主要抓截断写。

## 存档保护器 (kbse_saveguard) 挂钩点

- `DeleteFileA` pre-hook：删旧档前快照 → `...\Kings Bounty Crossworlds\kbse_backup\`
  （`$save` 的**兄弟目录**，绝不放进 `$save`），每槽位滚动保留 N 份（默认 10）。
- `MoveFileA` post-hook：新档落地后 ZIP 校验 → 结构坏档自动回滚 + 英文 MessageBox。
- 启动修复：init 扫描 `$save`，EOCD 缺失的档用该槽位最新备份恢复（仅记日志）。

## 存档序列化 2MB 上限与保护器补丁（2026-08 崩溃根因，已实装）

- 游戏保存时把序列化数据写入内存输出流 `servlib::stream_output_memory_c<2097152>`
  （初始缓冲 malloc 2MB、容量字段 0x200000；内联构造于存档例程，kb.exe 偏移 `0x0CBFB0`/`0x0CBFD3` 两处 `200000h` 立即数）。
- 序列化超过 2MB 时走扩容分支（扩容例程）：调用游戏自定义堆 realloc 回调（2MB → ~4.2MB）。**realloc 返回 NULL 时游戏不检查**，直接把 NULL 存回
  缓冲指针 → 拷贝循环写 `NULL + 写指针(≈2MB)` → `0xC0000005` 闪退
  （`kbse_crash_20260816_133058.log`：写 `0x001FD593`，当时存档 ≈2.02MB）。
- realloc 失败的三种可能路径（realloc 例程）：原地扩容失败后新块 malloc 失败（OOM）、
  旧块头校验失败、堆 try-lock 竞争失败。
- 保护器对策：加载时把两处 `200000h` 立即数改成 `save_stream_capacity`（ini 配置，
  默认 8MB），正常存档不再触碰扩容路径。**写盘长度取数据指针+实际长度
  （存档例程传 buffer+pos），与容量无关**，放大容量不会污染存档内容。
  patch 前做字节校验，不匹配（kb.exe 构建不同）自动跳过并告警。

## 存档分析器 — Open Questions（本 session 未做，交接清单）

- [ ] 确定 `savecrc` 算法/覆盖范围（首要；先拿 2~3 个存档比对 savedata/saveinfo/解压后内容的 CRC）。
- [ ] 逆向 `savedata` "slcb" 格式：zlib 解压后的游戏状态结构（英雄/部队/物品/任务/地图状态）。
- [ ] 确认 `saveinfo` 字段布局（头部已观察到 time/session/game_day/game_time/location + PNG 截图）。
- [ ] 确认 u32 @+4 / u32 @+8 在 "slcb" 头中的含义（内嵌 CRC？解压后大小？）。
