# KBSE — King's Bounty: Crossworlds Script/Debug Extender

A plugin framework for **King's Bounty: Crossworlds** (kb.exe x86). Uses a proxy `version.dll` + plugin DLLs to hook game functions and extend functionality.

Compatibility:
Only compatible with the Steam version 1.3.1 English edition.
Not compatible with Legend, Warriors of the North, or Dark Side.

Disclaimer:
This project is entirely built with AI assistance – I'm not a developer, so please be gentle with your feedback. 🙏

## Architecture

```
kb.exe → version.dll (proxy/kbse_core) → kbse/plugins/*.dll
```

| Layer | File | Role |
|-------|------|------|
| **Proxy DLL** | `version.dll` | Replaces game's `version.dll` via DLL search order. Loads real `VERSION.dll` from system32, forwards all exports. |
| **Core** | `kbse_core.cpp` | Centralized hook system: owns ALL Win32/game hooks. Plugins register callbacks via `KBSEInterface`. |
| **Plugins** | `kbse/plugins/*.dll` | Loaded by core at startup. Never hook APIs directly — use `KBSEInterface` callbacks. |

## Plugins

| Plugin | File | Status | Description |
|--------|------|--------|-------------|
| kbse_core | `kbse_core.cpp` | ✅ | Proxy DLL + centralized hook system + Lua function registration |
| uiframework | `uiframework.cpp` | ✅ | Dynamic `.ui` file replacement via VFS inline hook |
| moremoney | `moremoney.cpp` | ✅ | Fix money overflow bug |
| battlespeed | `battlespeed.cpp` | ✅ | Speed control + auto-battle acceleration |
| bigtbl | `bigtbl.cpp` | ✅ | Unit/spell/item overflow patch |
| autohp | `autohp.cpp` | ✅ | Auto-HP plugin |

## Build

Requires **Visual Studio 2022 Build Tools** (x86).

```
build_kbse.bat          # builds all active plugins
build_kbse.bat uiframework  # single target
```

Output: `version.dll` → game root, `*.dll` → `kbse\plugins\`.

## Quick Start: uiframework

1. Place replacement `.ui` file at `kbse\plugins\uiframework\myfile.ui.new`
2. Register handlers in `sessions/*/config/handlers.txt`:
   ```
   fight_start=on_fight_start
   fight_win=on_fight_win
   ```
3. Create `on_handler.lua` in scripts folder:
   ```lua
   function on_fight_start()
       Game.uiReplace("dlg_chesspiece.ui", "myfile.ui.new")
   end
   function on_fight_win()
       Game.uiRestore("dlg_chesspiece.ui")
   end
   ```

### Lua API

| Function | Description |
|----------|-------------|
| `Game.uiReplace(name, newFile)` | Replace `.ui` file content at VFS level for current session |
| `Game.uiRestore(name)` | Restore original `.ui` file content |
| `Game.uiAdd(name, content)` | *(reserved)* |
| `Game.uiDel(name)` | *(reserved)* |

## How It Works

**VFS hook** (`uiframework`): Inline hook at the game's Virtual File System load site, intercepts every `.ui` file load. Modifies the file object's data pointer in-place to serve replacement content.

**Event handlers** (`handlers.txt`): The game's engine dispatches events (`fight_start`, `fight_win`, `fight_lose`, `game_load`, etc.) to Lua functions via its event dispatcher. Mapping is in `config/handlers.txt`.

## Detailed Docs

- [Plugin API Reference](docs/centralized-hook-api.md) — all `KBSEInterface` callbacks (v1–v6)
- [uiframework Architecture](docs/uiframework-plugin.md) — VFS hook, memory model, Lua API
- [Lua VM Calling Convention](docs/lua-vm-calling-convention.md) — registering C functions, argument reading
- [Game Form Hooking](docs/game-form-hooking.md) — RTTI-based state detection


Special Thanks: All inspiration comes from F4SE [http://f4se.silverlock.org/]. Huge gratitude to the brilliant developers of F4SE for their groundbreaking ideas.