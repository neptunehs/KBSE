# modelformframework 插件 — 单位模型+动画替换

## 简介

`modelformframework.dll` 提供 Lua API，允许 Lua 脚本**替换单位的模型(.bma)与动画(.bsa)**。泛用设计，不限定技能/战斗——任何能拿到单位对象（cell）的 Lua 都能调用。

插件自动加载：放到 `kbse\plugins\` 即可。**需要 core v10+**（`RegisterAnimLoadCallback`，用于 per-unit 动画覆盖）。

## Lua API（注册在 `Game` 表）

| API | 签名 | 作用 |
|---|---|---|
| `Game.bmaChange(cell, bmaname, modelnum?)` | `(cell, string, number?)` | 替换模型。atom 有编号模型（如 cyclop `model{0=..,1=..}`）→ modelnum 指定槽，不传则换全部槽；无编号 → 换激活槽 |
| `Game.bsaChange(cell, animname, bsaname)` | `(cell, string, string)` | per-unit 动画覆盖：该单位播放 `animname` 动作时改用 `bsaname` 文件 |
| `Game.bmaGet(cell, modelnum?)` | `(cell, number?) → string` | 返回当前模型名（modelnum 指定槽） |
| `Game.bsaGet(cell)` | `(cell) → string` | 返回该单位第一个动画覆盖名 |
| `Game.bmaRestore(cell)` | `(cell)` | 恢复原模型 |

`cell` = 游戏里的单位对象（`attacker`/`receiver`/`get_target()` 等），或数字 `0` = 当前施法者。

## 用法示例

```lua
-- 换模型（无编号 atom：换激活槽）
Game.bmaChange(cell, "Mutant.bma")

-- 换编号模型的指定槽
Game.bmaChange(cell, "cyclop_death.bma", 1)

-- 全套动画覆盖：每个动作单独指定 bsa
Game.bsaChange(cell, "move",   "mutant_Walking.bsa")
Game.bsaChange(cell, "attack", "mutant_Zombie_Attack.bsa")
Game.bsaChange(cell, "death",  "mutant_Standing_React_Death_Backward.bsa")
Game.bsaChange(cell, "lturn",  "mutant_Left_Turn.bsa")
Game.bsaChange(cell, "rturn",  "mutant_Right_Turn.bsa")
Game.bsaChange(cell, "damage", "mutant_Hit_Reaction.bsa")
Game.bsaChange(cell, "happy",  "mutant_Victory.bsa")
Game.bsaChange(cell, "special","mutant_Taunt.bsa")
```

**重要**：新模型必须用**新文件名**（游戏按名全局缓存网格，同名会拿回旧句柄）。动作名须与单位 atom 的 `animations` 表一致（如 demoness: move/attack/death/lturn/rturn/damage/happy/special...）。

## 实现机制（逆向已验证）

- **Lua 参数读取**：栈槽 `{type,value}` 8 字节；单位 type=2/7；数字 0=当前施法者（scripted_attack_framework 上下文，插件从 framework 单例 `0x17A3F24 → +0x14 → +0x14C/+0x150` 取当前单位列表末位）
- **cell → 单位**：`<cell>+0x40 → <that>+0x80 → client_arena_actor_c`（同游戏的 arena-actor 转换例程）；参数对象读取用游戏自己的 argument-object 读取例程，type=7 的 ArgumentTyped_t 包装再解 `+4`
- **视觉链**：`client_arena_actor_c +0x10` → atom 对象；atom `+0x9C` = 网格槽数组（每槽 1F0h `atom_engine_animmesh_c`）、`+0xA0`=数量、`+0xA4`=激活索引；部分 atom 变体（atom_static_c/atom_land_c）把槽直接放 `atom+0x90`，两条路径都换
- **换模型 = 整 MeshInstance 替换（Route C）**：渲染读的是 `[slot+0x118]`（MeshInstance_c）→ `+0xCC`（Mesh_c）。只换底层 Mesh_c 指针会保留旧材质/包围盒 → 变形/无贴图，所以整对象换：
  1. 用 mesh-instance 构造例程 (__fastcall ECX=name, EDX=flags) 建全新 MeshInstance（内部 mesh 加载例程加载 Mesh_c + 实例构建例程构建实例，refcount=1）
  2. 旧 MI = `[slot+0x118]`；新 MI lock(+1) → 写槽 → release（槽持有 refcount 1，与游戏惯例一致，槽析构例程会释放）
  3. 复制 `[newMesh+0x60]` 8 dword → `slot+0x120`（刷新 cull 包围盒，同网格构造例程构造时行为，否则新模型在旧包围盒外被剔除）
  4. `newMI+0x6C` = 旧 MI 的 submesh 可见掩码（新 Mesh_c+0x210 掩码与材质槽号可能不匹配 → 全部隐藏，复制旧掩码保证可见）
  5. 调用不透明度例程 (newMI, 1.0) 设置立即不透明度
  6. 调用碰撞重建例程 (slot) 重建碰撞（内部按全局开关门控，异常保护）
  7. 旧 MI 进延迟释放队列（至少存活一个调用窗口，渲染条目/LOD/碰撞缓存下一帧还会读它；每帧 prepare-draw 例程重读激活槽）
- **注意**：碰撞网格加载例程只加载 v2.2 ColMesh_t 到 `slot+0x140`（碰撞网格），**不能**用于 .bma 模型替换
- **换动画**：core v10+ hook 了动画播放例程（按名播动画，记录当前单位+动作）与动画加载器（按覆盖表替换 bsa 文件名）。插件通过 `RegisterAnimLoadCallback` 注册拦截回调；`bsaChange` 记录覆盖后**重放**该动画播放调用 `(body, animname, 0, 0)` —— 只有这条路径把单位接入引擎动画列表（engine+0x12450）并让逐帧状态机推进，直接挂 slot+0x150 不会动画。重放后对 RawAnimation_c 做帧区间修复（desc 链可能留下默认 [0,0] 单帧 → 冻结）
- **模型名反查**：优先用 mesh 名称读取例程 (ECX=mesh → [mesh+0x1EC]+0xC 的名字)；回退 model-name 哈希表（与 core 的 mesh-render 钩子同一查询）；再回退插件记录的覆盖表（g_modelOverrides/g_animOverrides）

## 调试日志解读

- `ModelForm: arg%d slot type=... val=0x...` — 参数槽原始 dump（排障 cell 解析）
- `ModelForm: arg%d = 0 (caster) -> cell=0x...` — cell=0 施法者解析
- `ModelForm: bmaChange unit=... body=... model=... modelnum=...` — 换模型
- `ModelForm: ApplyModelToSlot slot=0x... oldMI=0x... -> newMI=0x... model=...` — 槽整 MI 替换
- `ModelForm: bsaChange unit=... body=... anim=... -> ...` — 记录动画覆盖
- `ModelForm: AnimLoad body=0x... action=... -> ...` — 动画加载被拦截并替换（core hook 触发）
- `ModelForm: DIAG frame=... anim=0x... time=... fr=[..,..] flags=...` — 逐帧动画状态采样（bsaChange 后 30 帧，确认状态机在推进：time 递增 + fr 区间正确 = 动画在放）
- `ModelForm: RENDER mesh=...` — mesh-render 渲染回调确认换后模型进了绘制列表（前 20 条）

## 已知限制 / TBD

- 动画覆盖只在**动作播放时**生效（游戏动画系统按动作名查 bsa）。已设置的覆盖对后续该动作的所有播放生效
- `bsaGet` 返回该单位第一个覆盖名，非精确的"当前动作动画"
- **新模型必须用新文件名**（游戏按名全局缓存网格，同名会拿回旧句柄）
- 若实机发现 cell 解析失败（`arg%d type=...`），需调整 `ResolveUnit` 的解包偏移
- 网格维度/类型校验（网格校验类例程）走游戏完整流程（mesh-instance 构造 + 动画播放重放）已最大程度规避

## 战斗实测集成（red_sands 测试会话）

`D:\Kings Bounty Crossworlds\sessions\red_sands\scripts\special_attacks.lua`
`special_demoness_pentagramm()` 内置血祭变身测试：bmaChange(caster,"Mutant.bma") +
全套 bsaChange（mutant 动画包）。实测判据见 kbse.log：

- `ModelForm: bmaChange ... model=Mutant.bma` — API 被 Lua 触发
- `ModelForm: ApplyModelToSlot ... model=Mutant.bma` + `DIAG after swap ... name=Mutant.bma submesh0vis=1` — 槽已换
- `ModelForm: RENDER mesh=Mutant.bma` — 渲染确实在画新模型
- `ModelForm: AnimLoad body=... action=... -> mutant_*.bsa` — 动画被替换
- `ModelForm: DIAG frame=... time=递增 fr=[0,..]` — 动画在推进（非冻结）
