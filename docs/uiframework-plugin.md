# uiframework Plugin — Dynamic UI Replacement

## Architecture

```
Lua (arena.lua        uiframework.dll
     on_handler.lua)      

Game.uiReplace ----> g_uiReplacements
Game.uiRestore <---- map<name, {data, size,
                     origCopy, origSize, active}>

                     VFS Inline Hook
                     @ 0x84671B
                     (VFS open fn +0x3B)
                          |
                     VFS File Object
                     [4] = data ptr
                     [8] = data size
```

## VFS Inline Hook

**Target**: inside the VFS file-open function at offset +0x3B (`0x84671B`), right after a `call` to the file-object setup helper.

**Overwritten bytes**: `89 44 24 10 3b c3` (`mov [esp+0x10],eax; cmp eax,ebx`)

**Mechanism**: Intercepts EVERY `.ui` file load via VFS. Checks `g_uiReplacements` by filename.

### State Machine (per file entry)

| `active` | VFS obj data == rep.data | Hook action |
|----------|-------------------------|-------------|
| `true`  | first time | `HeapAlloc` + `memcpy` original data to `origCopy`, then replace with `rep.data` |
| `true`  | already replaced | No-op (already correct) |
| `false` | `== rep.data` (cache dirty) | Restore `origCopy` to VFS object (owned copy, never freed) |
| `false` | `!= rep.data` (new VFS load) | No-op (VFS already has original) |

`origCopy` is a `HeapAlloc` + `memcpy` copy of the original VFS data, made on the first replacement. Unlike saving a raw pointer, this copy is owned by the plugin and never freed, so it cannot become a dangling pointer.

## Lua API

All functions registered on the `Game` table via `RegisterLuaCFunction` (v5+).

### `Game.uiReplace(name, newuiname)`

- `name`: `.ui` filename (e.g. `"dlg_chesspiece.ui"`)
- `newuiname`: replacement file name, loaded from `<game>\kbse\plugins\uiframework\<newuiname>`
- Creates/replaces entry in `g_uiReplacements` with `active=true`
- Does NOT free old replacement data (VFS cache may still reference it)

### `Game.uiRestore(name)`

- Sets `active=false` on the entry (keeps it in map for hook to restore cached VFS objects)
- Does NOT free replacement data or origCopy (VFS cache may still reference them)

### `Game.uiDel(name)`

- Deactivates entry, clears exclusions and addition
- Calls `ApplyMergeNow` to immediately revert VFS data to original

### `Game.uiDelByElement(name, elementId)`

- `name`: `.ui` filename
- `elementId`: element name (e.g. `"slot_20"`)
- Removes all `gui_object_begin ... gui_object_end` blocks matching the element name
- Does NOT clear pending additions — add & del coexist (multiple mods can modify
  the same file; merge applies exclusions first, then the addition)
- Calls `ApplyMergeNow` for immediate VFS data update

### `Game.uiDelByPos(name, x1, y1, x2, y2)`

- `name`: `.ui` filename
- `x1 y1 x2 y2`: position coordinates of the UI element
- Removes blocks matching exact position
- Does NOT clear pending additions — add & del coexist (merge: exclusions first,
  then addition)
- Calls `ApplyMergeNow` for immediate VFS data update

### `Game.uiAdd(name, content, [pos])`

- `name`: `.ui` filename
- `content`: Lua string (raw `.ui` block text, e.g. `gui_object_begin...gui_object_end`)
- `pos` (optional): insertion position
  - `0` (default): insert at the end — before the file-level `gui_end`
  - `N` (≥1): insert before line N (1 = first line = very top of file)
    - line numbers past EOF also land before `gui_end` (never appended after it)
- Does NOT clear pending exclusions — add & del coexist (merge: exclusions first,
  then addition)

> Note: `pos` is a single line position (not a mode enum). `pos=1` puts new UI at
> the top of the file — this engine draws earlier-declared elements on top, so
> elements added at the bottom (e.g. `pos=0`) can be covered by upper layers.
> Multi-mod: uiAdd additions and uiDelByElement/uiDelByPos exclusions are both
> kept and both applied per file, so different mods modifying the same .ui file
> coexist. To reset a file fully use `Game.uiDel(name)` (deactivates + clears).

### `Game.uiInspect(name, [line])`

- `name`: `.ui` filename
- `line` (optional): if provided, returns that specific line (1-indexed); returns `nil` past EOF
- Without `line`: returns full content as a single Lua string
- Returns `nil` if no entry exists

### `Game.kbse_log(msg)`

Registered by kbse_core (available to all plugins). Writes `msg` to `kbse.log`.

## on_ui_load Event System

Configuration file: `<pluginDir>\uiframework\uiframeworkhandler.txt`

Format:
```
on_ui_load=func1, func2, func3
```

When a `.ui` file is loaded via VFS, each handler function is called with the filename:
```lua
function on_ui_load(filename)
    if filename ~= "hero.ui" then return end
    -- modify the UI dynamically
end
```

Handlers can call any `Game.*` API functions to modify the UI content before it's displayed. Changes take effect immediately via `ApplyMergeNow`, which rebuilds the merged VFS buffer from the original content plus exclusions/additions.

**Dispatch mechanism**: Resolved via game global chain (`0x017A3F24 → +0x14 → +0x10`). No caching — avoids stale vm_state on save-load. SEH-wrapped for safety.

## ApplyMergeNow

Called automatically by `uiAdd`, `uiDelByElement`, `uiDelByPos`. Rebuilds the merged buffer from `origCopy`:
1. Apply element exclusions (by element name)
2. Apply position exclusions (by coordinates)
3. Insert addition content (by insert mode)
4. Write merged buffer to VFS file object's data pointer

`origCopy` is captured at stub creation (first VFS hook), ensuring `ApplyMergeNow` always has data to work with even when called from Lua dispatch before the VFS replacement path runs.

## vfs handler dispatch architecture

```
VFS Hook @ 0x84671B
    │
    ├─ 1. Buffer filename (dedup)
    ├─ 2. Ensure entry exists (stub with lastFileObj)
    ├─ 3. Save origCopy from fileObj (SEH-wrapped)
    ├─ 4. DispatchUiLoadHandlers (resolve vm_state via chain) → Lua on_ui_load → Game.*
    └─ 5. Inline replacement (rebuild merged if not already set by ApplyMergeNow)
```

## Memory Model

```
rep.data      -- GameAlloc (replacement file content, never freed)
rep.origCopy  -- GameAlloc + memcpy (copy of original VFS data, null-terminated)
rep.addition  -- GameAlloc (added content, freed on next uiAdd or uiDel)
rep.mergedData -- GameAlloc (merged exclusion+addition buffer, freed on rebuild)
```
