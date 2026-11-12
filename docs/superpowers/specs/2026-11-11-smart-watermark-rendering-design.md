# Smart Watermark Rendering Architecture

**Status:** all 10 rendering tasks are implemented through `e06bb83`, with final render-signature fix `455068f`; automated regression is green and physical validation remains open.
**Audience:** rendering, server/console, compatibility, and test reviewers.

## Current status (2026-11-12)

- `e06bb83` records the final budget/regression implementation task and `455068f` stabilizes badge-luminance render signatures. These commits establish implementation and automated regression history, not physical field evidence.
- Recorded automated results are `R`: 43/43 (`RENDERING_TESTS=43 FAILURES=0`), `S`: 24/24, and `N`: 17/17 (`CONSOLE_TESTS=17 FAILURES=0`). All four .NET Framework 3.5 product compile commands pass.
- Outstanding physical validation covers physical dual-monitor/dual-4K behavior, docking and RDP reorder/reconnect, native ULW presentation/failure recovery, actual WDA transitions and affinity races, signed SYSTEM-written HKLM propagation, and old-binary compatibility. No such field observations are claimed by the automated matrix.
- A separate evidence-retention fix remains **uncommitted** in `WatermarkServer.cs`, `templates/netguard-server.service`, and `tests/EvidenceServerTests.cs`. `NG_EVIDENCE_DAYS` defaults to 90 days, accepts 0 through 3650, and falls back to 90 when the value is above 3650; zero disables age cleanup only, while quota cleanup remains active. This work is not part of `e06bb83` or `455068f`.

## TL;DR

Keep one virtual-screen `WatermarkForm`, one ARGB frame, and one `UpdateLayeredWindow` (ULW) submission. Replace the single global watermark luminance with stable per-monitor bucket state and share at most three period bitmaps across all monitors. Extend the existing policy schema rather than adding parallel feature switches. Legacy single-monitor pixels and all existing default styles remain compatibility gates; WDA remains enabled throughout sampling.

## 1. Evidence: current defects versus field hypotheses

### Proven from the current source

- `WatermarkOverlay.cs:439,2141-2195,2647-2663` has one `_bgLuminance`, sampled across the whole virtual screen and used by one period signature. Different monitors cannot have different ink in the same frame.
- `WatermarkOverlay.cs:466-470` has exactly one period bitmap. It cannot represent dark, medium, and light monitor buckets simultaneously.
- Render identity contains virtual `Bounds`, not canonical `DeviceName + Bounds` topology (`WatermarkOverlay.cs:2613-2643`). Badge/hover lists instead depend on `Screen.AllScreens` ordinal positions. Enumeration reorder is therefore not a stable identity model.
- The 1000 ms refresh tick currently performs TopMost, WDA enforcement, and redraw together (`WatermarkOverlay.cs:663-679`), so content cadence cannot be configured independently.
- Sampling exceptions are silent, while frame and ULW failures share `redraw failed` logging (`WatermarkOverlay.cs:2141-2203,2510-2578`). Current diagnostics cannot reliably separate sample, frame, ULW, and watchdog causes.
- The console font selector replaces an unknown persisted family with `Microsoft YaHei` (`console/index.html:1672-1676`), so save/load can discard a valid custom preference before client fallback runs.
- The approved extension keys are absent from the flat-field lists, KV projection, both client parsers, and console round-trip mapping. This is a propagation gap, not a request to migrate old fields.

### Field hypotheses, not established facts

- Some Windows/driver/RDP combinations may return black or otherwise non-desktop pixels when GDI samples a virtual screen covered by a WDA-protected overlay. The source proves the unsafe trust assumption, not the frequency or exact pixels.
- Mixed-background readability complaints may be caused by the global median, but field screenshots with monitor topology and sample provenance are required to attribute them.
- Docking/RDP reorder and dual-4K disappearance may expose stale ordinal state, allocation failure, or ULW failure. No current evidence selects among those causes.

## 2. Options and decision

| Option | Benefit | Decisive cost | Decision |
|---|---|---|---|
| One virtual Form/frame/ULW, per-monitor buckets, three shared period variants | Preserves current window/WDA/watchdog model and continuous tiling | Requires disciplined clipping and stable topology state | **Adopt** |
| One Form/frame/ULW per monitor | Simple monitor-local rendering | Multiplies TopMost, WDA, ULW, watchdog, allocation, and lifecycle failure modes | Reject |
| Retain one global luminance bucket | Smallest change | Cannot fix mixed-monitor contrast | Reject |

The selected design changes tiled-watermark rendering only. It does not create per-monitor Forms.

## 3. Topology and render state

- `MonitorKey` is length-prefixed `DeviceName` plus invariant `Bounds(X,Y,Width,Height)`. `DeviceName` supplies identity; bounds disambiguate topology generations. Mirrored monitors may share bounds but not device identity.
- An immutable `TopologySnapshot` contains a canonical list sorted by `DeviceName` (ordinal, case-insensitive), then X/Y/width/height, its virtual-bounds union, and a generation. Enumeration-order-only changes produce the same canonical snapshot and do not invalidate caches.
- Display events publish a snapshot on the UI thread. Absolute coordinates, including negative origins, are converted only by `local = absolute - virtualOrigin`; no monitor is relocated to zero.
- Last-known-good buckets, sample results, and hover state are keyed by `MonitorKey`, never by list index. Removed keys are pruned. Results carrying an old generation/key are discarded.
- The frame signature includes canonical topology, each monitor's bucket, content/style, badge geometry/state, and renderer version. Bucket source is diagnostic metadata, not a render signature input: a fallback-to-trusted transition within the same bucket produces identical pixels and causes no redraw. A same-bounds reorder without identity changes also leaves it unchanged.
- The shared period signature includes content/style and bucket only. It deliberately excludes monitor identity so all monitors use the same at-most-three entries: bucket 0 (<64), 1 (64-127), or 2 (>=128).

## 4. Single-frame composition and legacy identity

1. Retain the existing virtual-screen Form, extended styles, TopMost handling, WDA owner, UI watchdog, and one ARGB frame sized to the virtual union. Submit at most one ULW for each accepted frame.
2. Build each period variant with the existing period geometry, supersampling, content box, font fallback, HTML/table layout, `MixInk`, and `adaptiveStrength`; pass bucket/style as context instead of reading one global luminance.
3. For each monitor, clip to its frame-local bounds and fill from its bucket's shared period using the same virtual-grid origin. Do not restart tiling at monitor edges. Badge clearing and left-edge repair consume the same monitor bucket context.
4. If a period is too large, copies exceed the existing limit, or period allocation fails, draw that monitor through the existing vector path with identical bucket/style. Vector fallback never changes topology or creates another window.
5. Draw badges last through the existing code and policy semantics. Badge behavior, hover actions, placement, and styling are not redesigned; its legacy whole-screen automatic-color input remains separate from per-monitor watermark buckets.
6. With one monitor, execute the legacy single-monitor path and draw order unchanged. Auto outline settings reduce to existing constants, and the single-monitor sample uses the same 128x72 bitmap, 40 points, median, and thresholds. No new clip or resampling pass is permitted in this path.
7. Commit the presented signature only after ULW succeeds. An unchanged signature performs no frame clear, period build, or ULW.

## 5. Trusted sampling, WDA, and fallback

- The UI publishes a sampling snapshot containing topology, actual applied WDA state, screenshot policy, session state, topology generation, and an **affinity/session epoch**. The epoch increments on every actual WDA affinity change and interactive-session transition, independently of topology. A low-priority worker samples monitors sequentially and reuses one small bitmap.
- A sample is trusted only when its generation/key is current, its start and end affinity/session epochs are identical and current, the desktop is interactive, dimensions and GDI operations succeed, and the overlay's **actual** affinity is non-block at both endpoints. A non-block -> block -> non-block transition during capture invalidates the result even if the final affinity is non-block. Requested `audit` alone is insufficient when a block-to-nonblock clear has failed.
- In non-block mode, each monitor uses the existing `GetDC`/HALFTONE `StretchBlt`/`LockBits` algorithm over that monitor's absolute bounds. Uniform black and white are valid samples; non-uniformity is not a trust test.
- While WDA block is active or its state is uncertain, captured pixels are untrusted and are not allowed to overwrite watermark state. The sampler never calls `SetWindowDisplayAffinity(...,0)`, never hides the overlay, and never asks another component to weaken WDA. It may skip the capture entirely.
- A trusted bucket change updates that monitor's last-known-good value and requests immediate redraw. An unchanged bucket causes no redraw. Failed/untrusted sampling uses last-known-good for that same `MonitorKey`; one monitor's failure cannot poison another's state.
- With no last-known-good and `adaptiveColor=true`, use bucket 2 and the existing unknown-luminance value 150, existing `colorRgb`/`adaptiveStrength`, and existing automatic two-tone stroke only when `wmOutline=true`. This is the guaranteed-contrast fallback **for the declared light fallback bucket** and preserves the legacy default appearance.
- Fill-only rendering cannot guarantee contrast against every possible unknown background. The fallback therefore makes no such claim and never violates `wmOutline=false` by inventing a stroke or backing plate. When `adaptiveColor=false`, per-monitor watermark sampling and adaptive fallback are skipped and `colorRgb` is used unchanged. If badge automatic background still needs luminance, retain the existing whole-screen badge sample path and cadence; do not starve or re-bucket the independent badge.
- When policy permits, initial non-block samples are primed before WDA is first applied; otherwise the explicit fallback is used. Block entry retains prior good values; successful block exit re-enables trusted sampling. Topology changes lacking history use the same explicit fallback rather than a sample from a protected frame.

## 6. Approved policy schema

| JSON / flat key | KV key | Rule and default |
|---|---|---|
| `watermarkRefreshMs` | `watermark_refresh_ms` | Integer 1000-60000; default 1000; content refresh only |
| `wmOutline` | `wm_outline` | Boolean; default false; false always suppresses every outline |
| `wmOutlineWidth` | `wm_outline_width` | Integer 0-8; 0=automatic existing `max(1.2,maxRunSize/9)` |
| `wmOutlineColorRgb` | `wm_outline_color_rgb` | `R,G,B` channels 0-255; empty=existing automatic two-tone |
| `wmOutlineAlpha` | `wm_outline_alpha` | Integer 0-255; 0=automatic existing `max(35,opacity*60/100)` |
| `fontFamily` | `font_family` | Editable preference; default `Microsoft YaHei`; existing installed-font fallback |
| `colorRgb` | `color_rgb` | Existing fill color and default `120,130,145`; unchanged |
| `adaptiveStrength` | `adaptive_strength` | Existing 0-100 mix; default 80; unchanged |
| `adaptiveColor` | `adaptive_color` | Existing boolean; true means per-monitor adaptation on new clients |

- Empty outline color selects the legacy dark/light stroke colors and existing +/-1.1 offsets. Width/alpha zero select the existing automatic formulas; nonzero width/alpha override those formulas for both automatic two-tone and custom color. Nonempty color selects one centered stroke followed by the existing fill. Custom stroke color never replaces `colorRgb`.
- The console constrains edits. Global canonicalization defaults missing/malformed new values and clamps finite numeric values to approved ranges; sparse targeted overrides preserve absence so missing fields continue to inherit global values. A malformed field is rejected independently without discarding other valid fields or replacing the last valid value with a default. RGB whitespace is normalized; empty outline color is a real reset value.
- `adaptivePerMonitor` and `fontColor` are forbidden aliases: they are not emitted, persisted, or interpreted. Existing `fontSize` and `opacity` units, defaults, and quirks are not migrated.

## 7. End-to-end propagation and console

- Add the new fields to the console policy object under `visibleWatermark`, while retaining existing top-level `adaptiveColor`. The server projection accepts both nested console shape and flat API shape and emits one canonical flat representation.
- Add fields to `BuildFlatConfigFromPolicy`, `FlatStringFields`/`FlatNumberFields`, `DefaultFlatValue`, effective-override merging, targeted upsert/recompute, policy hashes/revisions, cached heartbeat JSON, `/api/policy/get`, and `/api/effective` responses.
- Extend `BuildPolicyKvText` and both Overlay JSON/HKLM-KV parsers. Emit `wm_outline_color_rgb=` explicitly when empty; do not use the empty-suppressing helper for that reset. Existing global policy then follows the unchanged `/api/policy` -> SYSTEM service -> signed HKLM path.
- Include every new field in `BuildOverrideFlat`/`BuildEffectiveFlat`, so absent targeted fields inherit global values and present fields override them. Changes invalidate effective JSON/KV caches through existing revision mechanisms.
- Persist raw saved policies and explicitly map all new fields in `fillFormFromFlat` and `applySavedPolicy`; save-only, dispatch, targeted save, server restart, and reload must not strip them. An unknown font family round-trips verbatim and is resolved only by the client's existing fallback chain.
- Replace the font selector with an editable input plus suggestions. Add refresh interval and outline width/color/alpha controls; disabling outline disables and visually marks the dependent controls without erasing their saved values.
- Add a two-monitor preview with independent black/white/custom backgrounds, stable device labels, bounds with a negative origin, and bucket/source labels (`sample`, `last-known-good`, `fallback`). A reorder control demonstrates identity stability. It shows automatic/custom outline and font/color/strength using the same effective flat policy.
- The browser preview is a deterministic policy visualization, not a claim of GDI+ pixel equality. Existing badge preview and behavior remain unchanged.

## 8. Scheduling, errors, diagnostics, and budgets

- Content refresh uses `watermarkRefreshMs`; it no longer shares a tick with other duties. TopMost stays 300 ms, hover 200 ms, WDA enforcement 1000 ms, and UI heartbeat 500 ms. Existing heartbeat and sampling cadences remain independent.
- Startup, observed policy/HKLM changes, canonical topology changes, hover changes, and accepted luminance-bucket changes bypass the content interval. Background events only set dirty state and marshal one coalesced redraw to the UI thread.
- Invalid policy retains the last valid state. Empty topology retains the last presentable frame and never creates a zero-sized bitmap. Font failure uses existing fallback. Period failure forces vector; frame/allocation failure preserves the last OS-presented image and logs the failing dimensions.
- ULW failure records `Marshal.GetLastWin32Error`, leaves the presented signature uncommitted, and uses an independent 1 s retry with capped 5 s backoff; any dirty event retries immediately. Successful ULW resets that backoff.
- Log structured, rate-limited transitions in separate categories: `sample` (key/generation/WDA/trust/bucket source/error), `frame` (topology/dimensions/period or vector/bytes/error), `ulw` (dimensions/Win32/retry/presented sequence), and `watchdog` (stall, last UI operation, latest sample/frame/ULW sequences). Do not log captured pixels.
- Keep one managed frame sized to the virtual bounds, with allocation failure handled by the last-presented-frame rule above. Keep at most three period bitmaps under the existing 4,000,000-pixel cap **per period**; only one small sample bitmap and one transient ULW HBITMAP may coexist with them. The period cap does not apply to the virtual frame. Dispose GDI handles in `finally` and prune removed topology state.
- Dual 4K side-by-side therefore budgets 63.3 MiB for the 7680x2160x32 frame, at most 45.8 MiB for three periods, and at most 63.3 MiB transient ULW storage; there is no per-monitor frame/Form growth. These are pixel-buffer budgets, not total process working-set promises.

## 9. Compatibility and non-goals

- Old configurations receive only approved defaults. Auto outline values and one-monitor healthy rendering are byte-compatible; new clients interpret existing `adaptiveColor=true` per monitor, while old binaries keep their existing global behavior and ignore new keys.
- Loading old global, targeted, or raw saved policies requires no rewrite. The next normal save emits canonical new fields; old `fontSize`/`opacity` data is not migrated or reinterpreted.
- Non-goals: no real-time channel implementation, no badge behavior changes, no old `fontSize`/`opacity` migration, no per-monitor Forms, and no weakening of screenshot protection to improve sampling.

## 10. Deterministic acceptance matrix

Use fake clock, topology, sampler, frame factory, and ULW hooks. Pixel goldens run on a fixed Windows/GDI+ font image; operation-count and memory assertions are platform-independent.

1. **Black/white:** two monitors with trusted luminance 0 and 255 select buckets 0 and 2 in one frame/one ULW; adding luminance 96 selects bucket 1 and never creates a fourth period.
2. **Same-bounds reorder:** `DISPLAY1`/`DISPLAY2` have identical bounds but reversed enumeration. Canonical snapshot/signature, per-device last-known-good, and hover ownership remain unchanged.
3. **Negative origins:** monitors at `(-1920,0)` and `(0,0)` produce correct local clips, continuous virtual-grid phase, and no positive-origin translation.
4. **Single-monitor identity:** frozen content/sample/style produce RGBA byte equality with legacy for adaptive on/off, period and vector paths, and default outline off/on-auto.
5. **Forced vector:** exceed the period cap through a test hook; output equals the per-bucket vector reference, diagnostics state the reason, and only one frame/ULW exists.
6. **Outline matrix:** false wins over all custom values; empty color reproduces legacy two-tone pixels; custom color emits one centered stroke; width/alpha 0 select exact legacy formulas and boundary values 8/255 work.
7. **WDA trust:** mocked block and failed affinity clear reject even black samples, make zero affinity-clearing calls from sampling, and select last-known-good then fallback. Non-block uniform black/white samples are accepted.
8. **ULW failure:** injected Win32 failure preserves the previous presented image/signature, logs `ulw` rather than `frame`, retries independently, and recovers without process restart.
9. **Schema propagation:** every approved key survives console -> raw save -> flat -> targeted override/effective -> heartbeat/KV/HKLM -> both client parsers -> restart/load. Empty outline color resets automatic mode and a custom font survives.
10. **Scheduling:** at 60000 ms, TopMost/WDA/UI ticks cause no content redraw; policy, display, hover, and changed-bucket events each trigger one coalesced immediate redraw.
11. **Dual-4K budget:** 7680x2160 uses one 63.3 MiB frame, at most three period builds cold and zero warm rebuilds, one ULW per presented frame, and no retained growth after 100 repeated topology/content cycles.
12. **Fault attribution:** injected sample, frame, ULW, and UI-stall failures produce their respective categories; watchdog `lastOp` identifies the actual phase and never converts a sampling failure into a ULW report.
13. **Console dual preview:** black/white monitors, negative-origin labels, reorder, custom outline, font round-trip, and fallback labels render deterministically without altering badge controls or saved badge policy.
14. **Source-stable bucket:** fallback bucket 2 becoming a trusted bucket 2 leaves the frame signature unchanged and performs no frame clear, period build, or ULW.
15. **Affinity race:** non-block -> block -> non-block during a capture invalidates that result even when topology and final affinity are unchanged; no protected pixel becomes last-known-good.
16. **Stale topology and isolation:** an old-generation result arriving after bounds/key removal is discarded and pruned; one monitor's failed sample selects its own fallback while another monitor commits its trusted update in the same frame.
17. **Outline combinations:** empty color with width=8/alpha=255 applies those overrides to automatic two-tone; the same values with custom color produce one centered stroke; width/alpha zero retains exact legacy formulas.
18. **Sparse and malformed policy:** absent targeted fields inherit globals; malformed new fields are rejected independently while other valid fields and the previous value of the malformed field remain unchanged.
19. **Badge sampling independence:** `adaptiveColor=false` disables per-monitor watermark adaptation but preserves the legacy whole-screen sample used only by automatic badge background.
