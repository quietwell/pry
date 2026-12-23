# desktop_manage — screen inspection and input injection

The `desktop_manage` surface drives the target's interactive desktop.
Every verb funnels through the session-1 worker — the agent service
runs in session 0 and cannot see or touch the user desktop, so a
locked / logged-off box answers with an explicit error.

## 1. Verb map

| Verb | Mutating | Trust gate | Purpose |
|------|----------|-----------|---------|
| `capture` | no | — | DXGI / WGC screenshot of a display or window. |
| `displays` | no | — | Enumerate attached monitors. |
| `windows` | no | — | Window list grouped by process. |
| `window_props` | no | — | `EnumPropsExW` walk on one HWND. |
| `window_tree` | no | — | Parent / child / owner tree. |
| `window_by_thread` | no | — | Windows grouped by tid (post-fetch regroup). |
| `wait_window` | no | — | Block until a window appears, or is gone. |
| `click` | yes | `min_trust_actuator` | `SendInput` mouse click. |
| `scroll` | yes | `min_trust_actuator` | `SendInput` mouse wheel. |
| `type` | yes | `min_trust_actuator` | `SendInput` text entry. |
| `key` | yes | `min_trust_actuator` | `SendInput` key / chord ('Ctrl+C'). |

`click`, `scroll`, `type` and `key` are the injection verbs. They
route to umagent's `Input` service. An umagent installed as a service
runs in session 0, where `SendInput` reaches nobody, so it starts a
short-lived helper in the logged-in user's session for each call
(`input_version` 1; an older one refused every call).

## 2. Trust gate (click / scroll / type / key)

Input injection is an actuator in the same sense as
`process_manage(action='kill')`: it drives the target. The gate is
`security.min_trust_actuator`; below that trust level a call is
refused unless `force=true` is set.

```text
# untrusted machine, no override → refused
desktop_manage(action='click', x=100, y=200)
  → { ok:false, kind:'trust_refused',
      error:'desktop_manage.click on machine ... refused: '
             'trust=untrusted < security.min_trust_actuator=observe',
      hint:'pass force=true to override, '
           "machines_manage(action='set', trust=...) "
           'to regrade the machine, or lower the config knob' }

# force override
desktop_manage(action='click', x=100, y=200, force=True)
  → { ok:true, kind:'input_ack', action:'click', ... }
```

## 3. Session guard

Input goes to the console session (`WTSGetActiveConsoleSessionId()`).
With nobody logged on there, or while the screen is locked or shows a
UAC prompt, the call fails: Windows would accept the events and drop
them.

```text
→ { ok:false, kind:'desktop_locked',
    error:'input: the desktop is locked or shows a secure prompt; ...' }
```

## 4. `click` — mouse

```text
desktop_manage(action='click',
               x=100, y=200,          # screen space; -1,-1 = cursor as-is;
                                      # with hwnd=: inside its client area
               button='left',         # 'left'|'right'|'middle'|'x1'|'x2'
               click_count=1,         # 2 → double-click
               modifiers=0,           # bitfield: 1 shift, 2 ctrl, 4 alt, 8 win
               force=False)
  → { ok:true, kind:'input_ack', action:'click',
      x:100, y:200, button:'left', click_count:1 }
```

Behind the gate: a `click_count=2` emits `down+up+down+up` with
inter-event delays bounded by `GetDoubleClickTime()`. Modifier keys
are emitted as keyboard events wrapping the mouse events.

Coordinates are physical pixels, as `windows` and `capture` report them,
whatever the display scaling; on a monitor left of or above the primary
one they are negative.

### 4b. `scroll` — mouse wheel

```text
desktop_manage(action='scroll', dy=3, x=800, y=400)   # 3 notches down
desktop_manage(action='scroll', dy=-10, hwnd='0x50234')  # up, over that window
```

`dy > 0` scrolls down, `dx > 0` right, at most 100 notches a call. The
wheel acts on what is under the cursor: `x`,`y`, the centre of `hwnd=`,
or the cursor where it is. Notches go out one by one, a few milliseconds
apart, because Windows drops some that arrive together.

### 4c. `wait_window` — wait instead of polling

```text
desktop_manage(action='wait_window', process_name='notepad', timeout_s=40)
  → { met:true, already_there:false, waited_s:1.6, items:[{hwnd, pid, title, rect, …}] }
desktop_manage(action='wait_window', window_title='Setup', gone=true)
```

Criteria combine and match without case, as part of the name or title.
`timeout_s` is 30 by default, 50 at most; `met:false` means it ran out.

## 5. `type` — text entry

```text
desktop_manage(action='type',
               text='hello world',
               delay_ms=0,           # optional per-character sleep
               force=False)
  → { ok:true, kind:'input_ack', action:'type',
      chars:11, delay_ms:0 }
```

`SendInput` iterates the UTF-16 code points; each is translated via
`VkKeyScanW` to a VK + modifier pair and emitted as
`down-of-modifier + down+up-of-key + up-of-modifier`. Code points
outside the current keyboard layout are sent as `KEYEVENTF_UNICODE`
pairs so arbitrary Unicode makes it through. A line break is typed as
Enter.

## 6. `key` — key / chord

```text
desktop_manage(action='key', key='Ctrl+Shift+F5', force=False)
desktop_manage(action='key', key='Escape')
desktop_manage(action='key', key='Enter', repeat=3)
  → { ok:true, kind:'input_ack', action:'key',
      key:'Ctrl+Shift+F5', repeat:1 }
```

Parses `"Ctrl+Shift+F5"`-style strings into modifier VKs + one key
VK. `repeat > 1` loops the down+up that many times.

## 7. `capture` — picking a window, scale fields

`process_name=` and `window_title=` match without case, as part of the
name or title; `target_name` says which window was captured. When none
matches the answer is `window_not_found` with the visible windows to pick
from. A minimized window has nothing to capture (`window_minimized`).

Three scale fields describe how the orchestrator resized the
agent-side PNG — needed by any caller mapping image-space clicks
back to pixel space:

| Field | Type | Meaning |
|-------|------|---------|
| `native_width` | int | Width of the agent-side PNG before orchestrator resize. |
| `native_height` | int | Height of the agent-side PNG. |
| `scale_factor` | float | `width / native_width`, rounded to 6 decimals. `1.0` means the orchestrator did not resize. |

These fields are returned only on the full-detail path — see §9.2.
Pass `include_details=true` to get them back on an envelope you
plan to do coordinate math against. `scaled: bool` moves with
them.

## 8. Example — walk a crash dialog

```text
# Find the dialog (lean windows[] default).
desktop_manage(action='windows', process_name='target.exe',
               include_hidden=False)

# Capture it for visual inspection (the LLM looks at it).
desktop_manage(action='capture', mode='window', hwnd='0x00050234')

# Click the "Close" button at image-space (320, 180) — needs the
# scale math, so use include_details=true.
res = desktop_manage(action='capture', mode='window', hwnd='0x00050234',
                     max_dimension=1024, include_details=True)
sx = round(320 / res.scale_factor)
sy = round(180 / res.scale_factor)
desktop_manage(action='click', x=sx, y=sy)
```

## 9. Lean defaults — per-window + envelope

Two layers of lean on the `capture` / `windows` / `window_by_thread`
default path. Both switch on the same `include_details` opt-in.

### 9.1 Per-window field projection

Lean set — every field a multimodal caller needs to interpret the
frame and reason about windows:

| Field | Purpose |
|-------|---------|
| `hwnd` | Reuse with `window_props` / `window_tree`. |
| `pid`, `tid` | Caller correlation. |
| `process_name` | Human identification (on the group dict). |
| `title`, `class_name` | Tell windows apart. |
| `rect`, `client_rect` | Position + size; `client_rect` for drawing-area math. |
| `z_order` | Stacking order within the capture. |
| `visible`, `is_foreground`, `minimized`, `maximized` | Visibility state. |
| `dpi` | Per-window DPI for coordinate translation. |
| `found_by` | Which top-level walk saw the window (see 9.4). |

Dropped on the lean path, restored by `include_details=true`:
`process_path` (100+ char WindowsApps Appx paths), `style`, `exstyle`,
`hinstance`, `window_status`, `window_type_atom`, `cloaked`, `border`,
`show_cmd`, `normal_pos`, `parent`, `owner`, `topmost`, `layered`,
`tool_window`, `enabled`, `is_minimized`.

### 9.2 `capture` envelope housekeeping

The lean default keeps the envelope fields a caller actually reads:

| Field | Purpose |
|-------|---------|
| `kind`, `capture_mode`, `target_type`, `target_name` | Routing. |
| `width`, `height` | Pixel dimensions of the returned PNG. |
| `artifact_path` | Where to re-read the image from. |
| `total_windows`, `processes` | Window telemetry. |

Dropped on the lean path, restored by `include_details=true`:
`size_bytes` (duplicate of the on-disk file size), `sha256` (needed
only for cache keys), `filename` (duplicate of `artifact_path`'s
basename), `scaled`, `native_width`, `native_height`, `scale_factor`.
The resize trio ships on the full-detail path because that's when a
caller mapping image-space clicks back to pixel space needs it:

```text
res = desktop_manage(action='capture', max_dimension=1024,
                     include_details=True)
# image-space (ix, iy), screen-space (sx, sy):
sx = round(ix / res.scale_factor)
sy = round(iy / res.scale_factor)
desktop_manage(action='click', x=sx, y=sy)
```

### 9.3 Budget

A busy desktop capture (10+ processes, 30+ windows) drops from
~8–12 KB of per-window telemetry + ~200 B of envelope housekeeping
to ~2–3 KB in the default path. The agent still ships full details
over the wire; the orchestrator trims before the envelope, so
existing agent builds need no change.

```text
# Lean default
desktop_manage(action='capture')
  → 15-field windows[]; no sha256/size_bytes/filename/scale fields

# Opt back into the full dump (both layers)
desktop_manage(action='capture', include_details=true)
  → every field the agent observed + the envelope housekeeping
```

### 9.4 Top-level walk and immersive windows

`EnumWindows` lists only desktop apps' top-level windows (Windows 8
and later), and on 26200 a `GetWindow(GW_CHILD)` walk under the
desktop missed the same windows. So an immersive (UWP) app's
CoreWindow (GameBar.exe, StartMenuExperienceHost.exe, SearchHost.exe)
never appeared in `windows`, `window_tree` or a `capture` by `pid=`.

From `window_walk_version` 2 the agent takes the union of `EnumWindows`
and a `FindWindowExW(NULL, prev)` walk:

- each top-level window carries `found_by`: `both`, `enum_windows`,
  or `find_window_ex` (a window `EnumWindows` skipped);
- `windows` carries `top_level_walk` (`enum_windows`, `find_window_ex`,
  `union`, `find_window_ex_incomplete`) — `union - enum_windows` is
  what the old walk left out;
- `windows` and a desktop-rooted `window_tree` report `coverage`
  scope `window-walk`. It is `partial` with limit
  `immersive_windows_unlisted` on an older agent, and with
  `find_window_ex_incomplete` when the Z order changed under the
  `FindWindowExW` walk more often than it may restart.

### 9.5 Child walk and cross-process children

A `GetWindow(GW_CHILD / GW_HWNDNEXT)` walk can skip a child window that
another process owns. On 26200 GameBar.exe's full-screen CoreWindow is
a child of an explorer.exe `ApplicationFrameWindow`, and
`window_tree` on that frame listed no children.

From `window_walk_version` 3 a window's direct children are the union
of the `GetWindow` chain, a `FindWindowExW(parent, prev)` walk and
`EnumChildWindows` narrowed to direct children
(`GetAncestor(GA_PARENT) == parent`). This applies to `window_tree`
and to `windows` with `include_children`:

- a child the `GetWindow` chain missed carries `found_by`:
  `find_window_ex`, `enum_child_windows` or
  `find_window_ex+enum_child_windows`; a child without `found_by` was
  seen by `GetWindow`;
- a walk that hit its cap, or a `FindWindowExW` walk the Z order
  changed under, marks the answer `truncated`;
- `window_tree`, and `windows` with `include_children`, are `partial`
  with limit `cross_process_children_unlisted` on an older agent.

## 10. Non-goals

- No session argument. umagent's session is implicit — always the
  active interactive session.
- No raw `SendInput` passthrough. The four verbs above are the
  whole surface; a future expansion lives in a separate plan.
- No scheduled / timed macros. A caller that wants a multi-step
  recipe orchestrates it on its side.
