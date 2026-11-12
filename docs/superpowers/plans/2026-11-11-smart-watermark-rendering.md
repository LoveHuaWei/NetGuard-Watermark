# Smart Watermark Rendering Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Deliver trusted per-monitor adaptive watermark rendering with stable topology identity, one virtual-screen frame/ULW presentation, complete policy/console propagation, legacy single-monitor pixel compatibility, and deterministic regression/performance coverage.

**Architecture:** Preserve the existing `WatermarkForm`, GDI+ layout engines, WDA owner, watchdog, badge renderer, and legacy single-monitor path inside `WatermarkOverlay.cs`. Add canonical topology/bucket state and a multi-monitor compositor beside that path, with at most three shared period variants and explicit style context; inject small topology/sampler/frame/presenter/clock seams only for deterministic tests. Extend the existing flat/KV/targeted/server/console policy flow in place, then validate rendering, scheduling, diagnostics, schema round trips, and dual-4K resource budgets through focused harnesses.

**Tech Stack:** C# 3 / .NET Framework 3.5 SP1, WinForms, GDI+, Win32 `UpdateLayeredWindow` and `SetWindowDisplayAffinity`; existing `WatermarkServer.cs` JSON/KV code; ES5-compatible browser JavaScript/HTML canvas; .NET 3.5 `csc.exe` custom test runner, existing .NET 8 server test project, and dependency-free Node.js built-in `assert`/`vm` console tests.

**Spec:** `docs/superpowers/specs/2026-11-11-smart-watermark-rendering-design.md`

**Status:** Tasks 1-10 are implemented through `e06bb83`, with final render-signature fix `455068f`; automated checks are green, while physical validation and post-field regression remain open.

## Current status (2026-11-12)

| Task | Recorded implementation commit |
|---|---|
| 1. Harness, topology, and bucket identity | `50b6b68` |
| 2. Trusted sampling and badge independence | `b0c434a` |
| 3. Shared periods and single-frame composition | `1a5168c` |
| 4. Scheduling, ULW retry, and diagnostics | `7bd5fd9` |
| 5. Global flat/KV schema | `33cea1c` |
| 6. Targeted overrides and client parsers | `b1c00cf` |
| 7. Custom outline semantics | `3f623eb` |
| 8. Console controls and round trips | `42b96f6` |
| 9. Dual-monitor console preview | `94b83b5`; follow-ups `4b51ea0`, `270bb8e`, `b2d9fe8` |
| 10. Regression and resource budgets | `e06bb83`; final signature fix `455068f` |

- Recorded automated evidence is `R`: 43/43 (`RENDERING_TESTS=43 FAILURES=0`), `S`: 24/24, and `N`: 17/17 (`CONSOLE_TESTS=17 FAILURES=0`), plus four successful .NET Framework 3.5 product compilations. These results do not substitute for physical field observations.
- Task 10 Steps 5-6 remain unchecked. Outstanding physical evidence includes physical dual-monitor/dual-4K behavior, dock/RDP reorder and reconnect, native ULW presentation/failure recovery, actual WDA transitions/races, signed SYSTEM-written HKLM propagation, and old-binary compatibility. The Task 9 interactive browser smoke also remains unchecked; Node tests are not browser field evidence.
- The separate evidence-days fix in `WatermarkServer.cs`, `templates/netguard-server.service`, and `tests/EvidenceServerTests.cs` is **uncommitted**. `NG_EVIDENCE_DAYS` defaults to 90, accepts 0-3650, and values above 3650 fall back to 90; zero disables only age cleanup and leaves quota cleanup active. It is not attributed to the rendering commits above.

## Global Constraints

- Compile all product C# with the .NET Framework 3.5 compiler and C# 3 syntax. Do not use optional parameters, `dynamic`, tuples, `ValueTuple`, `Array.Empty`, `IReadOnlyList<T>`, expression-bodied members, or APIs introduced after .NET 3.5. The test runner must not silently fall back to CLR 4.
- Keep exactly one virtual-screen `WatermarkForm`, one managed 32-bit ARGB virtual frame, and at most one ULW submission per accepted frame. Never create per-monitor forms or frames.
- Keep WDA enabled throughout sampling. Sampling must never call `SetWindowDisplayAffinity(..., 0)`, hide the overlay, or request another component to weaken protection. Requested `audit` is not proof of actual non-block affinity.
- Preserve the legacy single-monitor rendering branch and draw order. Its healthy RGBA output must be byte-compatible for adaptive on/off, period/vector, and default outline off/on-auto; do not add a clip or resampling pass to that branch.
- Bucket values are exactly 0 for luminance `<64`, 1 for `64-127`, and 2 for `>=128`. Unknown adaptive history resolves to bucket 2 and luminance 150. `adaptiveColor=false` uses `colorRgb` unchanged and skips per-monitor watermark sampling/fallback.
- Cache no more than three shared period bitmaps, keyed only by content/style and bucket. Each period remains under `MaxPeriodPixels = 4000000`; that cap does not apply to the virtual frame. Badge automatic-color sampling remains a separate whole-screen input.
- Convert coordinates only with `local = absolute - virtualOrigin`. Never relocate a monitor to zero or restart the virtual tiling grid at a monitor edge.
- Timer duties are independent: content uses `watermarkRefreshMs` (1000-60000, default 1000), TopMost 300 ms, hover 200 ms, WDA enforcement 1000 ms, UI heartbeat 500 ms, and ULW retry starts at 1 s then backs off 2 s, 4 s, 5 s maximum. Startup, policy, canonical topology, hover, and changed-bucket events request one coalesced immediate redraw.
- Commit a candidate render signature only after ULW succeeds. Bucket source is diagnostic metadata and is excluded from render identity. Empty topology and frame/allocation/ULW failure preserve the last OS-presented image.
- Approved additions are `watermarkRefreshMs`/`watermark_refresh_ms`, `wmOutline`/`wm_outline`, `wmOutlineWidth`/`wm_outline_width`, `wmOutlineColorRgb`/`wm_outline_color_rgb`, `wmOutlineAlpha`/`wm_outline_alpha`, and editable `fontFamily`/`font_family`. Defaults are 1000, false, 0, empty, 0, and `Microsoft YaHei`. Width ranges 0-8, alpha 0-255; zero selects the legacy automatic formulas and empty color selects legacy two-tone strokes.
- `adaptivePerMonitor` and `fontColor` are forbidden aliases. Do not emit, persist, or interpret them. Do not migrate or reinterpret existing `fontSize`, `opacity`, badge behavior, or old saved policies.
- Keep implementation in the existing large files: `WatermarkOverlay.cs`, `WatermarkServer.cs`, and `console/index.html`. New production projects and unrelated restructuring are out of scope. New files are limited to the focused tests, runner, console tests, and golden fixtures named below.
- This plan excludes the realtime Watch project and all realtime-channel implementation.
- The working-tree edits in `WatermarkGuard.cs`, `WatermarkOverlay.cs`, `WatermarkServer.cs`, `templates/netguard-server.service`, and `tests/EvidenceServerTests.cs` were an existing baseline during implementation. Do not revert, overwrite, or implicitly commit them. Any new staging step must inspect hunks and stage only reviewed changes with `git add -p` for pre-existing files; never use `git add .`, `git add -A`, or whole-file staging for those baseline files.
- The commit steps below record completed, human-gated implementation commits; they are historical evidence, not authorization to create another commit. Each recorded commit followed its listed tests and cached-diff review. Any future correction requires a new review/approval cycle and the attribution trailer.
- Pixel goldens run only on the fixed Windows/GDI+ validation image at 96 DPI with .NET 3.5 SP1 and Microsoft YaHei installed. Record the actual OS version and resolved font-file SHA-256 in `tests/golden/single-monitor-manifest.json`; operation-count, topology, policy, and buffer-budget tests remain platform-independent.

## Review Focus

- **Empty or integer-overflowing monitor bounds:** reject the candidate topology without replacing the current snapshot or allocating a zero/overflow-sized frame. Task 1 adds `Topology_EmptyAndOverflowKeepLastPresentableSnapshot`; Task 3 adds `Frame_EmptyTopologyDoesNotClearOrPresent`.
- **Conflicting nested and flat JSON fields:** a field present under `visibleWatermark` wins over the same flat field; absence still inherits and malformed targeted fields retain only their own previous value. Task 5 adds `Schema_NestedFieldPrecedesFlatField`, and Task 6 adds `Targeted_SparseAbsentMalformedAndValidFieldsAreIndependent`.
- **Null, case-variant, or length-prefix-hostile device identities:** reject null/empty device names, compare valid names ordinal case-insensitively, and keep names such as `A|1,2` and `A` collision-free. Task 1 adds `MonitorKey_LengthPrefixAndCaseSemantics`.
- **Uninstalled or Unicode custom font preferences:** preserve the preference verbatim through raw/flat/console round trips while only the client resolver chooses an installed fallback. Task 5 adds `Schema_CustomUnicodeFontRoundTripsVerbatim`; Task 8 adds `Console_UnknownUnicodeFontRoundTripsWithoutSubstitution`.
- **ULW failure during a topology resize:** retain the old presented signature/image and old presented dimensions, while retaining the candidate topology for an immediate dirty retry. Task 4 adds `Ulw_ResizeFailureKeepsPreviousPresentationAndRetriesCandidate`.

**Command convention:** Run all commands from the repository root. `R [args]` means `tests\run_watermark_rendering_tests.cmd [args]`, `S [args]` means `dotnet run --project server-dotnet\NetGuardServer.Tests.csproj [args]`, and `N [args]` means `node tests\ConsolePolicyPreviewTests.js [args]`; omit `[args]` for a full run. Expand these shortcuts exactly when executing. GREEN requires exit code 0 and the stated output.

**Commit convention:** Each final step records an already-created human-gated commit identified in Current status. The commands are retained as implementation history; do not rerun them as part of status reconciliation. Any new work must again inspect `git diff -- <task paths>`, stage only reviewed hunks, run `git diff --cached --check`, inspect the complete cached diff, and obtain human review/approval before committing. The baseline-hunk rules above apply to every task.

---
### Task 1: .NET 3.5 Harness, Canonical Topology, and Stable Bucket Identity

**Files:** Create `tests/WatermarkRenderingTests.cs` and `tests/run_watermark_rendering_tests.cmd`; modify `WatermarkOverlay.cs` (same-file rendering state near `WatermarkForm`; display publication in `OnDisplaySettingsChanged`/`UpdateVirtualScreenBounds`).

**Interfaces:** Consume existing `System.Windows.Forms.Screen`, `System.Drawing.Rectangle`, and display events; produce exactly:

```csharp
internal struct MonitorKey : IEquatable<MonitorKey>
{
    public readonly string DeviceName;
    public readonly Rectangle Bounds;
    public MonitorKey(string deviceName, Rectangle bounds);
    public string CacheKey();
}
internal sealed class TopologySnapshot
{
    public readonly System.Collections.ObjectModel.ReadOnlyCollection<MonitorKey> Monitors;
    public readonly Rectangle VirtualBounds;
    public readonly long Generation;
    public readonly string Signature;
    public Rectangle ToFrameLocal(MonitorKey monitor);
    public static TopologySnapshot Create(IList<MonitorKey> monitors, long generation);
}
internal sealed class TopologyTracker
{
    public TopologySnapshot Current { get; }
    public TopologySnapshot Publish(IList<MonitorKey> monitors);
}
internal enum BucketSource { Sample, LastKnownGood, Fallback }
internal struct MonitorBucketState
{
    public readonly int Bucket;
    public readonly int Luminance;
    public readonly BucketSource Source;
    public MonitorBucketState(int bucket, int luminance, BucketSource source);
}
internal sealed class MonitorBucketCache
{
    public bool UpdateTrusted(MonitorKey key, int luminance);
    public void MarkSampleFailed(MonitorKey key);
    public MonitorBucketState Resolve(MonitorKey key);
    public bool Contains(MonitorKey key);
    public int Count { get; }
    public void Prune(TopologySnapshot topology);
    public string RenderSignature(TopologySnapshot topology);
}
internal static class WatermarkRenderSignatures
{
    public const string RendererVersion = "smart-v1";
    public static string Frame(string contentStyle, TopologySnapshot topology,
        MonitorBucketCache buckets, string badgeGeometryAndState);
    public static string Period(string contentStyle, int bucket);
}
```
- [x] **Step 1: Create the failing .NET 3.5 harness and topology tests.** Use a parameterless delegate table, `--filter <substring>`, `Assert`, `AssertBytesEqual`, `AssertThrows<TException>`, per-test `PASS`/`FAIL`, final `RENDERING_TESTS=<passed> FAILURES=<failed>`, and exit 1 on failure. Compile production source into the same assembly for `internal` access. Add:
  - `Topology_SameBoundsEnumerationReorderKeepsSnapshotAndSignature`: two same-bounds displays, reversed enumeration; signature, generation, cache render signature stay equal and `hoverByMonitorKey[display1Key]` remains true.
  - `Topology_NegativeOriginUsesOnlyVirtualOriginTranslation`: bounds `(-1920,0,1920,1080)` plus `(0,0,1920,1080)` yield virtual `(-1920,0,3840,1080)` and local left/right `(0,0,1920,1080)`/`(1920,0,1920,1080)`.
  - `Bucket_FallbackToTrustedInSameBucketDoesNotChangeFrameSignature`: no history resolves 2/150/fallback; trusted 200 returns false, leaves frame signature unchanged, and changes source to `Sample`.
  - `MonitorKey_LengthPrefixAndCaseSemantics`: `A|1,2` and `A` do not collide; `display1` equals `DISPLAY1` ordinal case-insensitively; null/empty names throw `ArgumentException`.
  - `Topology_EmptyAndOverflowKeepLastPresentableSnapshot`: empty or Int32-overflowing union returns the prior non-empty snapshot.

`MonitorKey.CacheKey()` is invariant `DeviceName.Length + ":" + DeviceName + "|X,Y,Width,Height"`. Sort by device name ordinal case-insensitively, then X/Y/width/height; deduplicate identical keys but keep mirrored monitors with different names distinct. Create the runner with this exact behavior (quoted `%~dp0` paths):

```bat
@echo off
setlocal
set "ROOT=%~dp0.."
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v3.5\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v3.5\csc.exe"
if not exist "%CSC%" exit /b 2
if not exist "%~dp0bin" mkdir "%~dp0bin"
"%CSC%" /nologo /codepage:65001 /target:exe /platform:x86 /main:WatermarkRenderingTests /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"%~dp0bin\WatermarkRenderingTests.exe" "%ROOT%\WatermarkOverlay.cs" "%ROOT%\ConfigBaked.cs" "%~dp0WatermarkRenderingTests.cs"
if errorlevel 1 exit /b 1
"%~dp0bin\WatermarkRenderingTests.exe" %*
```
- [x] **Step 2: Run RED.** `R --filter Topology` and `R --filter Bucket_FallbackToTrusted` must fail compilation for missing topology/bucket types, return nonzero, and never report PASS.
- [x] **Step 3: Implement canonical topology and buckets.** `Publish` increments generation only for canonical changes and returns the existing object for enumeration reorder; invalid candidates retain the current non-empty snapshot. `UpdateTrusted` stores median luminance/source `Sample` and returns true only on bucket change. Failure exposes `LastKnownGood` or 2/150/`Fallback`; `Prune` removes absent keys. `Frame` includes renderer version, canonical topology, per-key bucket, content/style, and badge geometry/state, excluding source/raw luminance. `Period` includes only content/style and bucket, never monitor identity.
- [x] **Step 4: Publish on the UI thread without changing rendering.** Enumerate `Screen.AllScreens` and publish inside the existing UI `BeginInvoke`; use valid `VirtualBounds` for later bounds updates while retaining the legacy renderer. Key badge/hover dictionaries by `MonitorKey`, never enumeration index.
- [x] **Step 5: Run GREEN.** `R --filter Topology`: all topology tests PASS. `R --filter Bucket_FallbackToTrusted`: PASS with stable bucket-2 frame signature. `S`: existing server regression ends `FAILURES=0`.
- [x] **Step 6: Recorded commit.** Apply the common commit convention; stage only reviewed overlay hunks:

```bat
git add -p -- WatermarkOverlay.cs
git add -- tests/WatermarkRenderingTests.cs tests/run_watermark_rendering_tests.cmd
git commit -m "feat: add stable monitor topology and bucket identity" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 2: Trusted Per-Monitor Sampling, Affinity/Session Epochs, and Independent Badge Sampling

**Files:** Modify `WatermarkOverlay.cs` (`EnforceScreenshotPolicy`, session handlers, sampling thread, `SampleBackgroundLuminance`); test with `tests/WatermarkRenderingTests.cs` and its runner.

**Interfaces:** Consume Task 1 topology/bucket types; produce exactly:

```csharp
internal enum DisplayAffinityState { Unknown, NonBlock, Block }
internal enum SampleRejection
{
    None, StaleTopology, AffinityEpochChanged, ProtectedOrUnknown,
    NonInteractive, CaptureFailed
}
internal struct AffinitySessionSnapshot
{
    public readonly long Epoch;
    public readonly bool Interactive;
    public readonly DisplayAffinityState ActualAffinity;
    public readonly string ScreenshotPolicy;
    public AffinitySessionSnapshot(long epoch, bool interactive,
        DisplayAffinityState actualAffinity, string screenshotPolicy);
}
internal sealed class AffinitySessionTracker
{
    public AffinitySessionSnapshot Snapshot();
    public void OnAffinityApplied(DisplayAffinityState actualState);
    public void OnAffinityUnknown();
    public void OnSessionChanged(bool interactive);
}
internal sealed class SamplingSnapshot
{
    public readonly TopologySnapshot Topology;
    public readonly AffinitySessionSnapshot Affinity;
    public SamplingSnapshot(TopologySnapshot topology,
        AffinitySessionSnapshot affinity);
}
internal sealed class MonitorSampleResult
{
    public MonitorKey Key;
    public long Generation;
    public long StartEpoch;
    public long EndEpoch;
    public bool Interactive;
    public DisplayAffinityState StartAffinity;
    public DisplayAffinityState EndAffinity;
    public bool CaptureSucceeded;
    public int Luminance;
    public string Error;
}
internal static class SampleTrust
{
    public static SampleRejection Validate(MonitorSampleResult result,
        SamplingSnapshot current);
}
internal interface IMonitorPixelSampler
{
    bool TryCapture(MonitorKey monitor, Bitmap reusable128x72,
        out int medianLuminance, out string error);
}
internal sealed class MonitorSamplingWorker : IDisposable
{
    public MonitorSamplingWorker(IMonitorPixelSampler sampler,
        Func<SamplingSnapshot> currentSnapshot);
    public void RunOnce();
    public void Dispose();
}
```
- [x] **Step 1: Write failing trust/race/isolation tests.** Use fake sampling and manual affinity/session control; no real screenshot or WDA call. Add:
  - `Sample_UniformBlackAndWhiteAreTrustedInActualNonBlock`: uniform 0 and 255 produce buckets 0 and 2; no non-uniformity rejection.
  - `Sample_NonBlockBlockNonBlockDuringCaptureIsRejected`: capture starts epoch 7 non-block and ends epoch 9 non-block after Block; final actual affinity is NonBlock, epochs differ, rejection is `AffinityEpochChanged`, cache remains fallback, and affinity-clear count is zero.
  - `Sample_RequestedAuditWithFailedClearIsUntrusted`: requested `audit` with actual Block/Unknown rejects even uniform black as `ProtectedOrUnknown`, retaining previous bucket/source or 2/fallback.
  - `Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned`: generation-1 result after generation-2 bounds/removal is `StaleTopology`; removed key is absent and current key state is unchanged.
  - `Sample_OneMonitorFailureDoesNotPoisonAnother`: DISPLAY1 failure retains its state while DISPLAY2 trusted 0 becomes bucket 0/`Sample` and is attempted in the same `RunOnce`.
  - `Sample_BlockEntryRetainsLastKnownGoodAndExitReenablesSampling`: trusted 64, rejected Block capture, then trusted NonBlock 255 succeeds.
  - `Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge`: per-monitor count 0, legacy whole-screen count 1 with expected median, and watermark cache render signature unchanged.
  Also assert one reusable 128x72 bitmap for sequential multi-monitor `RunOnce`, disposal of all GDI fakes, and no pixel bytes in logs.
- [x] **Step 2: Run RED.** `R --filter Sample_` fails for missing affinity/sampler APIs or global requested-policy trust/no epochs. `R --filter Badge_AdaptiveColorFalse` fails because duties are not independently gated.
- [x] **Step 3: Implement actual affinity/session tracking and trust.** Increment epoch on every successful actual WDA transition and interactive-session transition, independently of topology. Failed clear remains Block/Unknown. Validate current generation/key, equal start/end/current epochs, interactive capture/current session, successful dimensions/GDI operations, and actual non-block at start/end/current validation. Uniform black/white are valid. Update `EnforceScreenshotPolicy` only at existing native transitions/failures; sampling never clears affinity. Session handlers publish epoch transitions on the UI thread.
- [x] **Step 4: Implement sequential per-key sampling.** `GdiMonitorPixelSampler` reuses the existing `GetDC`/HALFTONE `StretchBlt`/`LockBits` algorithm over absolute monitor bounds and the same 40-point median. The worker owns one 128x72 `Format24bppRgb` bitmap, runs below-normal priority on the existing 10-second cadence, continues after failures, and commits only trusted changes. Failed/untrusted samples mark only that key; changed buckets redraw, unchanged buckets update provenance only. Prime before first WDA only when loaded policy permits actual non-block; otherwise use fallback. Preserve `_bgLuminance` solely for legacy single-monitor and automatic badge paths.
- [x] **Step 5: Split badge sampling.** Rename only the legacy whole-screen badge entry point, preserving pixels and 10-second cadence. With `_adaptiveColor=false`, skip per-monitor watermark sampling but still sample whole screen when `_badgeBgR < 0`; never re-bucket or clear `_bgLuminance` from the per-monitor worker.
- [x] **Step 6: Run GREEN.** `R --filter Sample_`: all trust/race/stale/isolation/LKG cases PASS with zero sampler affinity clears. `R --filter Badge_AdaptiveColorFalse`: automatic badge sampling survives disabled watermark adaptation. `R`: complete current rendering suite PASS.
- [x] **Step 7: Recorded commit.** Apply the common commit convention:

```bat
git add -p -- WatermarkOverlay.cs
git add -p -- tests/WatermarkRenderingTests.cs
git commit -m "feat: trust per-monitor samples across affinity epochs" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 3: Three Shared Period Variants and Single-Frame/Vector Composition

**Files:** Modify `WatermarkOverlay.cs` (`RedrawLayeredWatermark`, period/vector helpers, frame allocation, badge clipping/hover); modify `tests/WatermarkRenderingTests.cs`; create `tests/golden/single-adaptive-period-outline-off.rgba.gz`, `single-adaptive-period-outline-auto.rgba.gz`, `single-adaptive-vector-outline-auto.rgba.gz`, `single-fixed-vector-outline-off.rgba.gz`, and `single-monitor-manifest.json` under `tests/golden/`.

**Interfaces:** Consume Tasks 1-2; produce exactly:

```csharp
internal sealed class WatermarkStyleContext
{
    public readonly int Bucket;
    public readonly int Luminance;
    public readonly bool AdaptiveColor;
    public readonly int AdaptiveStrength;
    public readonly bool Outline;
    public readonly int OutlineWidth;
    public readonly string OutlineColorRgb;
    public readonly int OutlineAlpha;
    public WatermarkStyleContext(int bucket, int luminance, bool adaptiveColor,
        int adaptiveStrength, bool outline, int outlineWidth,
        string outlineColorRgb, int outlineAlpha);
}
internal sealed class PeriodVariant : IDisposable
{
    public readonly int Bucket;
    public readonly string Signature;
    public readonly Bitmap Bitmap;
    public readonly int Scale;
    public readonly RectangleF ContentBox;
    public PeriodVariant(int bucket, string signature, Bitmap bitmap,
        int scale, RectangleF contentBox);
}
internal sealed class PeriodVariantCache : IDisposable
{
    public int Count { get; }
    public PeriodVariant GetOrBuild(int bucket, string signature,
        Func<PeriodVariant> builder);
    public void Dispose();
}
internal interface IFrameSurfaceFactory
{
    Bitmap Create(int width, int height, PixelFormat format);
}
internal interface ILayeredFramePresenter
{
    bool Present(Bitmap frame, Rectangle virtualBounds, out int win32Error);
}
internal sealed class RenderOperationStats
{
    public int FrameClearCount;
    public int PeriodBuildCount;
    public int VectorFallbackCount;
    public int UlwCallCount;
    public long PresentedSequence;
}
internal static WatermarkForm CreateRenderingTestInstance(
    TopologySnapshot topology, IFrameSurfaceFactory frameFactory,
    ILayeredFramePresenter presenter);
```
- [x] **Step 1: Add failing composition/golden tests.** Use fake frame/presenter/stats. Add:
  - `Compose_BlackWhiteMediumShareAtMostThreePeriodsInOneFrame`: trusted 0/255/96 yield buckets 0/2/1 in one 3840x1080 frame; period count <=3 and clear/ULW counts each equal accepted-frame count.
  - `Compose_SameBucketSourceTransitionDoesNoRedraw`: fallback 2 to trusted 2 with unchanged content/style/topology/badge leaves clear, period-build, and ULW counts unchanged.
  - `Compose_NegativeOriginsKeepVirtualGridPhaseAndClips`: left origin -1920; matching virtual-grid bytes cross the seam and local clips are `(0,0,1920,1080)`/`(1920,0,1920,1080)`.
  - `Compose_PeriodFailureUsesPerBucketVectorAndOneFrame`: forced `pw*ph > MaxPeriodPixels` or allocation failure matches per-bucket vector RGBA, logs category `frame` with `reason=period-cap` or `period-allocation`, keeps one live frame/one ULW, and leaves other monitors on shared periods.
  - `Compose_SingleMonitorUsesLegacyPathAndMatchesGolden`: decompress every `.rgba.gz` and compare all bytes in stored channel order with length/first-mismatch diagnostics; multi-monitor compose count is zero.
  - `Frame_EmptyTopologyDoesNotClearOrPresent`: zero clears/ULW calls and unchanged presented sequence.

Add a test-only capture mode writing uncompressed frame bytes via `GZipStream`, width/height/stride/pixel format, resolved font SHA-256, and OS version. Fixed capture input: `NETGUARD|TEST`, `fontFamily=Microsoft YaHei`, `fontSize=13`, `opacity=22`, `spacingX=380`, `spacingY=240`, `angle=-22`, `tileOffsetX=-100`, `tileOffsetY=40`, `adaptiveStrength=80`, fixed luminance 150, one 1920x1080 monitor at `(0,0)`.
- [x] **Step 2: Run RED.** `R --filter Compose_` fails for missing compositor/style APIs or global period/luminance assertions; no golden test may be waived.
- [x] **Step 3: Add seams and capture legacy goldens.** Adapt existing allocation/ULW behind `IFrameSurfaceFactory`/`ILayeredFramePresenter`, retaining native cleanup in `finally`; preserve `RedrawLegacySingleMonitorWatermark` without changing GDI calls/draw order. On the fixed image run `R --capture-legacy tests\golden`; expect all four fixtures and manifest from the seams-only legacy path. Inspect manifest/pixel hashes before continuing; this is the compatibility reference.
- [x] **Step 4: Implement style context and three-variant cache.** Add this overload while retaining the existing legacy `MixInk(...)` body:

```csharp
private void MixInk(WatermarkStyleContext context, int r, int g, int b,
    out int mr, out int mg, out int mb);
```

Use the same formulas with context luminance/adaptive values throughout multi-monitor period/vector/badge-clear/left-edge helpers, never `_bgLuminance`. Cache only buckets 0/1/2, reuse matching signatures, dispose replaced variants before ownership release, and never key by monitor. Preserve geometry, supersampling, content box, font fallback, HTML/table layout, copy limits, and 4,000,000-pixel cap. Nonadaptive rendering retains direct vector and fixed `colorRgb`.
- [x] **Step 5: Implement one-frame multi-monitor composition.** For count >1, clear/reuse one virtual ARGB frame; per canonical monitor clip to `ToFrameLocal`, fill its bucket period with the same virtual-grid origin, restore, and apply identical context to badge clearing/left-edge repair. Period-cap/copy/allocation failure invokes vector only for that monitor and records why. Allocate replacement before disposing old so failure preserves the OS image. Draw badges last with canonical key ownership; automatic badge background still uses whole-screen `_bgLuminance`. Exactly one monitor calls the unchanged legacy branch with no new composition pass.
- [x] **Step 6: Run GREEN and pixel identity.** `R --filter Compose_`: bucket sharing, seam, vector fallback, source-stable no-redraw, and one-frame/one-ULW PASS. `R --filter Compose_SingleMonitorUsesLegacyPathAndMatchesGolden`: all four golden RGBA comparisons PASS byte-for-byte on the fixed image. `R`: all current rendering/sampling tests PASS.
- [x] **Step 7: Recorded commit.** Apply the common commit convention and include the cached stat:

```bat
git add -p -- WatermarkOverlay.cs
git add -p -- tests/WatermarkRenderingTests.cs
git add -- tests/golden/single-adaptive-period-outline-off.rgba.gz tests/golden/single-adaptive-period-outline-auto.rgba.gz tests/golden/single-adaptive-vector-outline-auto.rgba.gz tests/golden/single-fixed-vector-outline-off.rgba.gz tests/golden/single-monitor-manifest.json
git diff --cached --stat
git commit -m "feat: compose per-monitor buckets in one watermark frame" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 4: Independent Scheduling, ULW Retry, and Fault-Attributed Diagnostics

**Files:** Modify `WatermarkOverlay.cs` (timers, dirty marshaling, ULW presentation, watchdog/logging); test in `tests/WatermarkRenderingTests.cs`.

**Interfaces:** Consume candidate/presented signatures, presenter/stats, and policy refresh default; produce exactly:

```csharp
internal enum RenderDirtyReason
{
    Startup, Policy, Topology, Hover, BucketChanged, ContentTick, UlwRetry
}
internal interface IRenderClock { DateTime UtcNow { get; } }
internal sealed class RenderDutyScheduler
{
    public RenderDutyScheduler(IRenderClock clock);
    public void SetContentInterval(int watermarkRefreshMs);
    public bool ConsumeContentTick();
    public void MarkDirty(RenderDirtyReason reason);
    public bool ConsumeImmediateRedraw();
    public void OnUlwFailed();
    public void OnUlwSucceeded();
    public bool ConsumeUlwRetry();
}
internal interface IRenderDiagnostics
{
    void Transition(string category, string transitionName, string structuredFields);
}
internal sealed class RenderDiagnosticSnapshot
{
    public long LatestSampleSequence;
    public long LatestFrameSequence;
    public long LatestUlwSequence;
    public long PresentedSequence;
    public string LastUiOperation;
    public string WatchdogMessage(double stallSeconds);
}
```
- [x] **Step 1: Write failing scheduling/retry/attribution tests.** Use fake clock/presenter. Add:
  - `Schedule_60000MsOtherDutiesCauseNoContentRedraw`: TopMost 300 ms, hover 200 ms, WDA 1000 ms, UI 500 ms cause zero redraws; content tick is false at 59999 ms, true at 60000 ms, with one redraw.
  - `Schedule_DirtyEventsAreImmediateAndCoalesced`: startup/policy/topology/hover/bucket changes each request immediate redraw; repeated events before `BeginInvoke` yield one redraw and only one `ConsumeImmediateRedraw=true`.
  - `Ulw_FailureKeepsPresentedSignatureAndUsesIndependentBackoff`: Win32 5 leaves presented signature/sequence unchanged; retries are 1000/2000/4000/5000/5000 ms; content tick causes no redraw; policy dirty bypasses retry immediately; success resets to 1 s and commits exactly one presented sequence.
  - `Ulw_ResizeFailureKeepsPreviousPresentationAndRetriesCandidate`: failed 3840x1080 candidate retains presented 1920x1080 bounds/signature, retains candidate topology, and topology dirty immediately retries 3840x1080.
  - `Diagnostics_SampleFrameUlwWatchdogAreDistinct`: injected failures produce exactly one each of `sample`/`frame`/`ulw`/`watchdog`, no ULW event for sample failure; frame fields include topology/dimensions/bytes/error, ULW fields win32/retry/presented/dimensions, watchdog contains `lastOp=frame-build` and sample/frame/ULW sequences, and no event contains captured pixels.
- [x] **Step 2: Run RED.** `R --filter Schedule_` fails due shared 1000 ms timer/no independent content interval. `R --filter Ulw_` fails due cleared identity/no capped retry. `R --filter Diagnostics_` fails due shared `redraw failed` logging/no phase sequences.
- [x] **Step 3: Separate timer duties and coalesce redraws.** Replace combined `_refreshTimer` duties with `_contentRefreshTimer` at validated `watermarkRefreshMs`, 1000 ms `_wdaEnforcementTimer`, and independent ULW retry. Keep TopMost 300 ms, hover 200 ms, UI heartbeat 500 ms, network jitter, and sampling cadence unchanged. Refresh updates only content timer interval and requests policy redraw. One UI dirty flag/pending-`BeginInvoke` gate coalesces all immediate reasons; background events never clear/present, and unchanged content ticks do nothing.
- [x] **Step 4: Commit presentation only on ULW success.** Keep separate candidate and presented signatures/dimensions; frame/GetHbitmap/ULW failure leaves presented values untouched. Capture Win32 error immediately after false ULW, release screen DC/memory DC/HBITMAP in `finally`, retry 1 s -> 2 s -> 4 s -> 5 s capped, reset only on success, and let dirty events bypass delay without concurrent UI renders.
- [x] **Step 5: Add structured rate-limited diagnostics.** Emit `sample`, `frame`, `ulw`, `watchdog` transitions with tested/spec fields. Log transitions once; rate-limit identical failures by category plus transition/key for 300 seconds using existing logging. Increment phase sequences at actual boundaries and presented sequence only after ULW success. Extend watchdog with `lastOp`/sequences; never misattribute sample/frame exceptions to ULW or log pixels.
- [x] **Step 6: Run GREEN.** `R --filter Schedule_`: 60000 ms independence/coalescing PASS. `R --filter Ulw_`: retry/recovery/previous-presentation/resize-race PASS. `R --filter Diagnostics_`: four categories/watchdog PASS. `R`: complete current rendering suite PASS.
- [x] **Step 7: Recorded commit.** Apply the common commit convention:

```bat
git add -p -- WatermarkOverlay.cs
git add -p -- tests/WatermarkRenderingTests.cs
git commit -m "fix: isolate watermark refresh and ULW recovery" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 5: Canonical Global Flat/KV Schema and Defaults

**Files:** Modify `WatermarkServer.cs` (`BuildFlatConfigFromPolicy`, flat lists/defaults, `BuildPolicyKvText`, cached global JSON/KV); test `tests/EvidenceServerTests.cs`.

**Interfaces:** Consume existing nested `visibleWatermark`, flat API JSON, raw saved policy storage, and global revision/cache functions; produce exactly:

```csharp
private static string PolicyFieldSource(string policyJson,
    string visibleWatermark, string currentFlat, string key);
private static int CanonicalPolicyInt(string source, string key,
    int defaultValue, int minimum, int maximum);
private static string CanonicalOutlineColor(string source);
```

`PolicyFieldSource` selects source JSON by `visibleWatermark` presence, then flat policy, current flat, or empty defaults; it is not a loosely typed parser, and presence/empty strings remain distinguishable.
- [x] **Step 1: Add failing global canonicalization/KV tests** through existing reflection helpers:
  - `Schema_LegacyPolicyReceivesOnlyApprovedDefaults`: `{}` yields refresh 1000, outline false, width 0, color empty, alpha 0, font `Microsoft YaHei`.
  - `Schema_GlobalRangesAndWhitespaceAreCanonical`: refresh 999/60001 clamps 1000/60000, width -1/99 clamps 0/8, alpha -1/999 clamps 0/255, and `" 1, 2 , 3 "` becomes `1,2,3`.
  - `Schema_MalformedGlobalNewFieldsDefaultIndependently`: malformed width/color/refresh default independently while valid alpha 255/refresh 5000 survive.
  - `Schema_NestedFieldPrecedesFlatField`: nested width 8 beats top-level width 2.
  - `Schema_CustomUnicodeFontRoundTripsVerbatim`: `自定义 Contoso Font` remains exact even when uninstalled.
  - `Schema_ForbiddenAliasesAreIgnored`: `adaptivePerMonitor`/`fontColor` never reach flat/KV or alter approved fields.
  - `Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset`: KV includes refresh 60000, outline 1, width 8, alpha 255, verbatim font, and `wm_outline_color_rgb=` when empty.
  Assert each new field occurs exactly once in canonical flat/KV and raw save/reload preserves unknown font/empty color without rewriting old `fontSize`/`opacity`.
- [x] **Step 2: Run RED.** `S -- "%TEMP%\ng-smart-schema-global"`: new schema tests FAIL because fields are absent; existing evidence tests retain prior results.
- [x] **Step 3: Implement nested-first extraction and global fields.** Read `visibleWatermark` once. Finite numerics clamp; missing/malformed new values default independently. Outline color trims three channels, requires integers 0-255 when nonempty, emits normalized RGB, and treats empty as automatic. Preserve unknown nonempty font verbatim; only missing/empty/malformed defaults. Add `watermarkRefreshMs`/`wmOutlineWidth`/`wmOutlineAlpha` to `FlatNumberFields`, `wmOutlineColorRgb` to `FlatStringFields`, retain `wmOutline` in `FlatBoolFields`, add defaults, emit canonical flat, ignore aliases, and leave existing field semantics unchanged.
- [x] **Step 4: Extend KV and cached responses.** Emit `watermark_refresh_ms`, `wm_outline_width`, `wm_outline_alpha`, and existing `wm_outline`; write `wm_outline_color_rgb=` via `StringBuilder.AppendLine`, never `KvPut`. Preserve `font_family`. Flow canonical flat unchanged through `RebuildResponseCache`, `_globalKvBytes`, hashes/revisions, `/api/policy/get`, and heartbeat JSON; no parallel schema/feature switch.
- [x] **Step 5: Run GREEN and compile.** `S -- "%TEMP%\ng-smart-schema-global-green"`: all schema/existing server tests PASS with `FAILURES=0`, explicit empty color present, aliases absent. Select `CSC` using the Framework64-then-Framework v3.5 paths from Task 1, create `tests\bin` if absent, then require exit 0/no C# 4 or API errors:

```bat
"%CSC%" /nologo /codepage:65001 /target:exe /platform:anycpu /r:System.dll /r:System.Core.dll /out:"tests\bin\WatermarkServer.SchemaCheck.exe" WatermarkServer.cs ConfigBaked.cs
```
- [x] **Step 6: Recorded commit.** Both files contain baseline work; apply the common convention and inspect every hunk:

```bat
git add -p -- WatermarkServer.cs
git add -p -- tests/EvidenceServerTests.cs
git commit -m "feat: canonicalize smart watermark policy schema" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 6: Sparse Targeted Overrides, Effective Caches, and Both Client Parsers

**Files:** Modify `WatermarkServer.cs` (targeted upsert, `BuildOverrideFlat`, `BuildEffectiveFlat`, effective/KV caches), `WatermarkOverlay.cs` (JSON/HKLM/KV parsers and initial fields), `tests/EvidenceServerTests.cs`, and `tests/WatermarkRenderingTests.cs`.

**Interfaces:** Consume Task 5 canonical fields/defaults/KV keys; produce exactly:

```csharp
// WatermarkServer.cs
private static string BuildTargetedOverrideFromPolicy(string policyJson,
    string currentFlat, string previousOverride);
private static void UpsertTargetedPolicyFromPolicy(string id, string name,
    string scope, string policyJson);
// WatermarkOverlay.cs
internal sealed class SmartWatermarkClientPolicy
{
    public int WatermarkRefreshMs;
    public bool WmOutline;
    public int WmOutlineWidth;
    public string WmOutlineColorRgb;
    public int WmOutlineAlpha;
    public string FontFamily;
    public SmartWatermarkClientPolicy();
}
internal static void ApplySmartWatermarkJsonFields(string json,
    SmartWatermarkClientPolicy state);
internal static void ApplySmartWatermarkKvField(string key, string value,
    SmartWatermarkClientPolicy state);
```
- [x] **Step 1: Add failing sparse/malformed propagation tests.** Server:
  - `Targeted_SparseAbsentMalformedAndValidFieldsAreIndependent`: global 5000/2/`1,2,3`/40/`Global Font`; width-only 8 inherits all else; later absence inherits global 2, not stale 8; malformed width retains prior 8 while valid alpha 255 and other valid fields apply.
  - `Targeted_EffectiveHashKvAndCachesChangeWithEveryNewField`: override/effective preserve each present field; changing only refresh/outline/color/alpha/font changes hash and KV; empty color remains explicitly present.
  - `Schema_EndToEndFlatTargetedHeartbeatKvRestart`: every approved key survives nested raw save -> canonical flat -> targeted/effective -> heartbeat/effective JSON -> KV/HKLM -> reload; custom font/empty color survive and aliases never appear.
  Client:
  - `Client_JsonAndKvApplySameSmartPolicy`: both adapters produce 60000/true/8/`1,2,3`/255/`自定义 Contoso Font`.
  - `Client_EmptyOutlineColorResetsAutomaticMode`: JSON empty and KV `wm_outline_color_rgb=` each reset prior custom color.
  - `Client_MalformedFieldsRetainOnlyTheirPreviousValues`: each malformed new field retains only itself while another valid field applies.
  - `Client_OutOfRangeAndForbiddenAliasValuesDoNotReplaceValidState`: out-of-range values and aliases do not replace state; unknown font names are valid.
- [x] **Step 2: Run RED.** `S -- "%TEMP%\ng-smart-targeted-red"`: sparse/malformed/effective/cache tests FAIL because absent fields default or disappear. `R --filter Client_`: missing adapters or ignored keys fail.
- [x] **Step 3: Preserve targeted absence and per-field previous values.** Keep targeted building separate from global canonicalization and reuse legacy-field diff behavior. New fields are tri-state: absent emits nothing/inherits; present valid emits canonical; malformed emits only that field's previous valid override or omits it. Later absence removes the former override; empty color is present-valid. Route HTTP through `UpsertTargetedPolicyFromPolicy` under the existing targeted lock, retaining full-flat `UpsertTargetedPolicy` compatibility. Extend override/effective with all fields; absent/invalid stored effective data uses global and empty color is never missing. Recompute effective JSON, hashes, revisions, heartbeat caches, `/api/effective`, and KV through existing mechanisms after upsert/global change/restart.
- [x] **Step 4: Apply both client parsers with last-valid semantics.** Initialize 1000/false/0/empty/0/`Microsoft YaHei`. JSON and KV adapters share strict validation but remain separately called from `ParseServerConfigResponse` and HKLM/KV loop. Parse invariant integers; malformed/out-of-range retains each previous value; normalize RGB, allow empty reset, preserve unknown nonempty font, ignore aliases. Synchronize validated fields to overlay fields only after validation. Any render-field change marks policy dirty; refresh-only change updates Task 4 content timer. Existing adaptive/color/strength behavior remains intact.
- [x] **Step 5: Run GREEN and compatibility.** `S -- "%TEMP%\ng-smart-targeted-green"`: sparse inheritance, malformed independence, effective hashes/caches/KV/restart, and all existing server tests PASS. `R --filter Client_`: JSON/KV parity, empty reset, malformed/alias last-valid behavior PASS. `R`: all rendering tests PASS.
- [x] **Step 6: Recorded commit.** Apply the common commit convention:

```bat
git add -p -- WatermarkServer.cs WatermarkOverlay.cs tests/EvidenceServerTests.cs tests/WatermarkRenderingTests.cs
git commit -m "feat: propagate smart watermark overrides to clients" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 7: Custom Outline Semantics Across Period and Vector Paths

**Files:** Modify `WatermarkOverlay.cs` (period/vector/left-edge/stamp drawing, `BuildInkGroups`, style signatures) and `tests/WatermarkRenderingTests.cs`; read but never regenerate `tests/golden/single-adaptive-period-outline-auto.rgba.gz`.

**Interfaces:** Consume validated outline fields/style context; produce exactly:

```csharp
internal struct ResolvedOutlineStyle
{
    public readonly bool Enabled;
    public readonly float Width;
    public readonly int Alpha;
    public readonly bool AutomaticTwoTone;
    public readonly int R;
    public readonly int G;
    public readonly int B;
    public ResolvedOutlineStyle(bool enabled, float width, int alpha,
        bool automaticTwoTone, int r, int g, int b);
}
internal static class WatermarkOutlineSemantics
{
    public static float Width(int configuredWidth, float maxRunSize);
    public static int Alpha(int configuredAlpha, int opacity);
    public static ResolvedOutlineStyle Resolve(WatermarkStyleContext context,
        float maxRunSize, int opacity, int fillR, int fillG, int fillB);
}
```
- [x] **Step 1: Add failing outline formula/pixel/operation tests.** Use an `IOutlineDrawSink` adapter to count common stroke/fill decisions and actual bitmap RGBA for legacy pixels; never invent a new palette. Add:
  - `Outline_FalseSuppressesEveryStroke`: false plus width 8/custom color/alpha 255 yields zero strokes in period/vector while fill remains `colorRgb`.
  - `Outline_ZeroWidthAndAlphaUseExactLegacyFormulas`: `Width(0,9f)==1.2f`, `Width(0,18f)==2.0f`, `Alpha(0,22)==35`, `Alpha(0,255)==153`.
  - `Outline_EmptyColorWithOverridesKeepsLegacyTwoToneOffsets`: width 8/alpha 255 retain legacy dark/light colors and +/-1.1 offsets with overridden width/alpha; compare to legacy-color reference RGBA.
  - `Outline_CustomColorUsesOneCenteredStrokeThenFill`: exactly one centered `DrawPath` stroke ARGB(255,1,2,3), then existing fill, no dark/light strokes.
  - `Outline_BoundariesAndBucketContextsMatchPeriodAndVector`: 0/8 width and 0/255 alpha across buckets 0/1/2 and period/forced-vector; custom stroke never replaces fill or badge colors.
  - `Outline_LegacySingleMonitorAutomaticPixelsRemainIdentical`: defaults 0/empty/0 match Task 3 auto golden byte-for-byte.
- [x] **Step 2: Run RED.** `R --filter Outline_`: formula/operation/pixel tests FAIL because overrides are unused and custom color follows automatic two-tone.
- [x] **Step 3: Implement exact outline resolution.** `Width(0,maxRunSize)` is `Math.Max(1.2f,maxRunSize/9f)`, nonzero returns configured 1-8. `Alpha(0,opacity)` is `Math.Max(35,opacity*60/100)`, nonzero returns configured 1-255. `Resolve` honors false first; empty color selects legacy two-tone/offsets, custom RGB selects one centered stroke then fill; nonzero width/alpha override both. Custom stroke never overwrites `colorRgb`. Include resolved settings in content/style/period signatures for exactly one rebuild; zero defaults remain byte-compatible.
- [x] **Step 4: Apply one helper everywhere.** Use `ResolvedOutlineStyle` in period, per-bucket vector, badge-clear/left-edge, and HTML/table stamps. Preserve fill, adaptive mixing, geometry, content-box padding, and badge outlines. False bypasses every watermark stroke even with custom values or `adaptiveColor=false`; legacy single-monitor default still matches the golden.
- [x] **Step 5: Run GREEN.** `R --filter Outline_`: false-wins, formulas, automatic/custom overrides, boundaries/buckets, and legacy pixel identity PASS. `R`: all rendering tests PASS. `S`: all server tests PASS.
- [x] **Step 6: Recorded commit.** Apply the common convention; do not stage/regenerate the legacy auto golden unless independent review proves its capture invalid:

```bat
git add -p -- WatermarkOverlay.cs
git add -p -- tests/WatermarkRenderingTests.cs
git commit -m "feat: add configurable watermark outline rendering" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 8: Editable Font, Refresh/Outline Controls, and Console Round Trips

**Files:** Modify `console/index.html` (style form, flat/saved/effective mappings, style handlers); create `tests/ConsolePolicyPreviewTests.js`.

**Interfaces:** Consume Tasks 5-6 canonical flat/nested fields; keep these browser functions in `console/index.html`:

```javascript
function normalizeOutlineColorInput(value) { /* returns "" or canonical R,G,B; throws on malformed */ }
function setOutlineControlsEnabled(enabled) { /* disables/marks controls without clearing values */ }
function applySmartWatermarkFlat(flat) { /* maps every new field into the form */ }
function buildSmartWatermarkFields() { /* returns visibleWatermark fields */ }
```
- [x] **Step 1: Create the failing dependency-free console harness.** Use only Node `fs`, `path`, `vm`, `assert`; extract inline script into a VM with minimal DOM/canvas fake and `--filter <substring>`. Expose new IDs `f_fontFamily`, `fontFamilySuggestions`, `f_watermarkRefreshMs`, `f_wmOutlineWidth`, `f_wmOutlineColorRgb`, `f_wmOutlineColorPicker`, `f_wmOutlineAlpha`, `f_outlineDependents`, plus existing badge inputs. Add:
  - `Console_UnknownUnicodeFontRoundTripsWithoutSubstitution`: `自定义 Contoso Font` survives build/save/apply/load exactly.
  - `Console_RefreshAndOutlineFieldsRoundTripThroughRawFlatAndSavedPolicy`: 60000/true/8/`1,2,3`/255 survive nested build, flat fill, saved policy, and effective preview.
  - `Console_EmptyOutlineColorAndZeroAutomaticValuesAreRealValues`: empty/0/0 survive; disabling outline does not erase values.
  - `Console_ControlsClampConstrainedEditsAndRejectMalformedIndependently`: refresh 1000/60000, width 0/8, alpha 0/255; malformed color retains previous valid color while valid refresh/alpha apply.
  - `Console_BadgePolicyIsByteEquivalentAfterSmartStyleRoundTrip`: badge fields deep-equal before/after; aliases never emitted.
- [x] **Step 2: Run RED.** `N --filter Console_` fails for missing controls/functions, unknown-font substitution, and stripped mappings.
- [x] **Step 3: Replace selector and add constrained controls.** Use ES5 editable `<input id="f_fontFamily" list="fontFamilySuggestions">` with existing suggestions in a `<datalist>`; never browser-validate installed fonts. Add refresh 1000-60000/default 1000, width 0-8/default 0, alpha 0-255/default 0, and RGB text/picker with empty text automatic. When `f_outline` is off, disable dependents with a distinct class and `aria-disabled` while retaining values; enabling restores editing. Keep the existing style card and badge controls unchanged.
- [x] **Step 4: Map every save/load/effective path.** `buildSmartWatermarkFields()` returns all approved new fields and verbatim font under `visibleWatermark`, retaining top-level `adaptiveColor`; call from `buildPolicyObject`. Explicitly map fields in `fillFormFromFlat`/`applySavedPolicy` using presence checks for zero/empty; remove unknown-font substitution. Normalize valid RGB and reject malformed fields independently. Extend effective preview with refresh, outline values, and actual saved font. Raw save-only, dispatch, targeted source, reload, and old defaults share mappings without migrating `fontSize`/`opacity` or emitting aliases.
- [x] **Step 5: Run GREEN.** `N --filter Console_`: all round-trip/font/empty-zero/malformed/disabled/alias/badge cases PASS. `S`: server schema tests PASS against identical names/defaults. `R --filter Client_`: client parsers PASS against console flat/KV names.
- [x] **Step 6: Recorded commit.** Apply the common commit convention:

```bat
git add -p -- console/index.html
git add -- tests/ConsolePolicyPreviewTests.js
git commit -m "feat: edit smart watermark style in console" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 9: Deterministic Dual-Monitor Console Preview

**Files:** Modify `console/index.html` (preview card/canvas/model/render/styles); test `tests/ConsolePolicyPreviewTests.js`.

**Interfaces:** Consume Task 8 effective flat/style values; produce exactly:

```javascript
function buildDualMonitorPreviewModel(flat, monitorInputs) { /* returns canonical model */ }
function reorderDualMonitorPreview(model) { /* reverses input order without changing identity */ }
function mixPreviewInk(flat, luminance) { /* returns deterministic preview RGB */ }
function renderDualMonitorPreview(model) { /* draws only the watermark preview canvases */ }
```

Each monitor exposes `key`, `deviceName`, absolute `bounds`, `localBounds`, `background`, `luminance`, `bucket`, and `source` (`sample`, `last-known-good`, `fallback`); model exposes `virtualBounds`, `signature`, `effectiveFlat`.
- [x] **Step 1: Add failing dual-preview tests.** Add:
  - `ConsoleDualPreview_BlackWhiteCustomAndNegativeOrigin`: DISPLAY1 `(-1920,0,1920,1080)` black 0/sample => bucket 0/local 0; DISPLAY2 `(0,0,1920,1080)` white 255/last-known-good => bucket 2/local 1920; custom luminance 96/sample => bucket 1; no history always 2/150/fallback.
  - `ConsoleDualPreview_ReorderKeepsDeviceStateAndSignature`: reversed input preserves labels, bucket/source, negative bounds, and signature.
  - `ConsoleDualPreview_OutlineFontColorStrengthUseSameEffectiveFlat`: automatic empty color gives two strokes, custom one centered, off zero; custom font/`colorRgb`/`adaptiveStrength` consumed unchanged.
  - `ConsoleDualPreview_AdaptiveFalseDoesNotRebucketOrAlterBadge`: fixed color on both monitors; preview sampling never touches badge model/controls.
  - `ConsoleDualPreview_IsDeterministicAndDisclaimsGdiEquality`: identical inputs produce identical canvas operation lists; visible note disclaims GDI+ pixel equality.
- [x] **Step 2: Run RED.** `N --filter ConsoleDualPreview_` fails because current preview has one background and no canonical model/source labels/reorder behavior.
- [x] **Step 3: Implement canonical model.** Length-prefix device/bounds keys, ordinal case-insensitive sort with bounds tie-breakers, union virtual bounds, and local bounds only by origin subtraction. Reorder cannot alter per-device state/signature; source-only changes cannot alter render signature. Use client thresholds/fallback and existing flat style. `mixPreviewInk` mirrors client formulas for visualization only; adaptive false fixes fill and synthesizes no bucket changes. Never read badge policy as buckets or mutate it.
- [x] **Step 4: Add deterministic two-monitor controls/rendering.** Add independent black/white/custom selectors, stable `\\.\DISPLAY1`/`\\.\DISPLAY2` labels, absolute bounds including `(-1920,0,1920,1080)`, bucket/source labels, and reorder button. Clip each canvas to local bounds with one virtual-grid phase across the seam. Show outline mode, font, fill, strength from `effectiveFlat`. Preserve badge preview/zoom; add visible deterministic-policy/not-GDI-equality note; use fixed/seeded samples only, never real browser screen pixels.
- [x] **Step 5: Run GREEN.** `N --filter ConsoleDualPreview_`: all model/render/reorder/style/adaptive-off/badge/determinism tests PASS. `N`: complete console harness PASS.
- [ ] **Outstanding interactive browser smoke:** In the validation browser toggle backgrounds/all source labels, reorder, switch outline off/automatic/custom, and save/reload unknown font; expect stable negative-origin two-monitor display, unchanged badge controls/policy, and no console errors. Automated Node tests do not supply this observation.
- [x] **Step 6: Recorded commit.** Apply the common commit convention:

```bat
git add -p -- console/index.html
git add -p -- tests/ConsolePolicyPreviewTests.js
git commit -m "feat: preview dual-monitor watermark policy" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---
### Task 10: Full Regression, Dual-4K Budgets, and Field Validation

**Files:** Modify rendering tests; modify server/console tests only for uncovered Tasks 5-9 assertions; modify `WatermarkOverlay.cs`, `WatermarkServer.cs`, or `console/index.html` only for defects exposed here.

**Interfaces:** Consume every Task 1-9 interface/behavior; produce exactly:

```csharp
internal sealed class RenderBufferBudget
{
    public readonly long FrameBytes;
    public readonly long MaximumPeriodBytes;
    public readonly long TransientUlwBytes;
    public RenderBufferBudget(long frameBytes, long maximumPeriodBytes,
        long transientUlwBytes);
    public static RenderBufferBudget ForTopology(TopologySnapshot topology);
}
```
- [x] **Step 1: Add final budget/repeated-cycle tests.** Add:
  - `Budget_Dual4KSingleFrameThreePeriodsAndTransientUlw`: two adjacent 3840x2160 displays yield 7680x2160; frame/transient ULW `66355200L` (63.3 MiB), maximum periods `48000000L` (45.8 MiB); one live frame/<=3 periods; cold builds <=3/warm zero; ULW count equals presented sequence and live HBITMAP <=1.
  - `Budget_OneHundredTopologyContentCyclesHaveNoRetainedGrowth`: alternate generations/content/removals; removed keys leave cache/hover; <=3 periods, one frame/form, <=1 sampler bitmap, zero DC/HBITMAP after cleanup, cache <= current monitor count, candidate+presented signatures <=2.
  - `Regression_AllCorrectedAcceptanceCasesRemainGreen`: explicitly rerun same-bucket no-redraw, affinity race, stale discard, per-monitor isolation, empty-color overrides, sparse/malformed propagation, badge adaptive=false, single-monitor pixels, and dual-4K budgets.
  Use instrumented factories for platform-independent byte/ownership assertions. On the fixed image also allocate one real 7680x2160 `Format32bppArgb` frame, verify `66355200L` bytes, dispose it, and prove previous OS presentation survives injected next-frame allocation failure. Working set is informational only.
- [x] **Step 2: Run RED for missing gates.** `R --filter Budget_` must FAIL for unimplemented ownership/count/budget assertions; if already passing, record immediate pass and inject a defect only in a scratch copy to prove harness failure, never mutating product to manufacture RED. `R --filter Regression_AllCorrectedAcceptanceCasesRemainGreen` fails on any uncovered corrected case, then fixes it minimally.
- [x] **Step 3: Fix only exposed defects.** Make smallest same-file corrections without changing interfaces, adding windows, redesigning badges, or weakening WDA. Correct a wrong test against the spec and record why; never relax byte identity, trust, schema, or budget assertions for GREEN.
- [x] **Step 4: Run the complete automated GREEN matrix.** Require exit 0 for `R`, `S`, and `N`: rendering reports `RENDERING_TESTS=<all planned tests> FAILURES=0` including four goldens/corrected cases; server and console end `FAILURES=0`, including full propagation, dual preview, and unchanged badge policy. Compile all product binaries with .NET 3.5 without `build_all.bat` or release-artifact changes. Select `CSC` as in Task 5, create the output directory, and require all four commands to exit 0:

```bat
if not exist tests\bin\release-check mkdir tests\bin\release-check
"%CSC%" /nologo /codepage:65001 /target:winexe /optimize+ /platform:x86 /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"tests\bin\release-check\WatermarkOverlay.exe" WatermarkOverlay.cs ConfigBaked.cs
"%CSC%" /nologo /codepage:65001 /target:winexe /optimize+ /platform:x86 /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /out:"tests\bin\release-check\WatermarkGuard.exe" WatermarkGuard.cs ScreenVault.cs StoragePaths.cs ConfigBaked.cs
"%CSC%" /nologo /codepage:65001 /target:exe /optimize+ /platform:x86 /r:System.dll /r:System.ServiceProcess.dll /out:"tests\bin\release-check\WatermarkService.exe" WatermarkService.cs StoragePaths.cs ConfigBaked.cs
"%CSC%" /nologo /codepage:65001 /target:exe /optimize+ /platform:anycpu /r:System.dll /r:System.Core.dll /out:"tests\bin\release-check\WatermarkServer.exe" WatermarkServer.cs ConfigBaked.cs
```

Run `git diff --check` with no whitespace errors; confirm no realtime Watch files, release artifacts, or unrelated files are staged.
- [ ] **Step 5: Execute fixed-image physical field validation.** This remains an observed-evidence gate even where deterministic tests cover the same behavior; automated GREEN results must not be copied into the table as field observations. Record observed evidence for every applicable row:

| Scenario | Actions | Required observed result |
|---|---|---|
| Legacy single monitor | Adaptive on/off, period/vector, outline off/on-auto against Task 3 goldens | Byte-identical RGBA; no additional composition pass |
| Physical dual monitor | Negative-origin left monitor; black/white/custom desktops | Correct per-device bucket/source, continuous seam grid, one form/frame/ULW |
| Dock/RDP reorder | Reorder enumeration, reconnect RDP, mirror bounds with different device names | Device-keyed LKG/hover stable; stale results discarded; no ordinal migration |
| WDA transitions | Block entry/exit, failed clear, non-block -> block -> non-block race | Protected captures never commit; zero sampler affinity clears; LKG then bucket-2 fallback |
| Fault injection | Sample, frame allocation, ULW, UI stall | Separate categories, accurate `lastOp`/sequences, last presented image retained |
| Scheduling | Set 60000 ms and inject each dirty event | TopMost/WDA/UI ticks cause no redraw; each dirty event causes one immediate coalesced redraw |
| Dual 4K soak | Two 3840x2160 monitors, cold/warm renders, 100 topology/content cycles | One 63.3 MiB frame, <=45.8 MiB periods, <=63.3 MiB transient ULW, no retained growth |
| Schema lifecycle | Save-only, dispatch, sparse targeted save, restart, console reload | New fields/custom font/empty color survive; absent inherits; malformed preserves previous field |
| HKLM/client | Inspect signed SYSTEM-written values and both JSON/KV clients | All keys exactly once; `wm_outline_color_rgb=` survives empty; old binaries ignore new keys |
| Console preview | Reorder, backgrounds, sources, outline/font/strength edits | Stable labels/bounds/source, deterministic rendering, no badge change or GDI-equality claim |
| Performance trace | Cold/warm frame/period/ULW durations and counts on fixed dual-4K image | Cold <=3 period builds, warm zero, one ULW per accepted frame; attach p50/p95; working set is not a pixel-budget metric |

Store field evidence in the review record, not pixel logs; logs contain only topology/provenance/dimensions/error metadata required by the spec.
- [ ] **Step 6: Repeat final regression after physical-field corrections.** The current automated baseline is already green (`R` 43/43, `S` 24/24, `N` 17/17, and four .NET 3.5 compiles). After the outstanding physical validation and any resulting corrections, run `R && S && N` under the command convention; all three must PASS with no skipped corrected case. Re-run all four .NET 3.5 compile commands after any C# correction.
- [x] **Step 7: Recorded implementation commit; physical validation remains open.** Apply the common convention, include status/stat, and stage only reviewed hunks; test-only changes stage only tests, leaving all unrelated baseline edits unstaged:

```bat
git status --short
git add -p -- WatermarkOverlay.cs WatermarkServer.cs console/index.html tests/WatermarkRenderingTests.cs tests/EvidenceServerTests.cs tests/ConsolePolicyPreviewTests.js
git diff --cached --stat
git commit -m "test: validate smart watermark rendering and budgets" -m "Co-Authored-By: Kimi <noreply@moonshot.cn>"
```
---

## Acceptance Traceability

| Spec acceptance item | Owning task/test |
|---|---|
| Black/white/medium, at most three periods, one frame/ULW | Task 3 `Compose_BlackWhiteMediumShareAtMostThreePeriodsInOneFrame` |
| Same-bounds reorder and stable hover/LKG | Task 1 `Topology_SameBoundsEnumerationReorderKeepsSnapshotAndSignature` |
| Negative origins and continuous grid | Tasks 1 and 3 negative-origin tests |
| Single-monitor RGBA identity | Task 3 four golden tests; Task 10 fixed-image validation |
| Forced per-bucket vector | Task 3 `Compose_PeriodFailureUsesPerBucketVectorAndOneFrame` |
| Outline false/auto/custom/formulas/boundaries | Task 7 all `Outline_*` tests |
| WDA trust, uniform samples, no affinity clear | Task 2 `Sample_*` tests |
| ULW failure/retry/recovery | Task 4 `Ulw_*` tests |
| Full schema propagation | Tasks 5, 6, and 8 schema/client/console tests |
| Independent scheduling and immediate dirty events | Task 4 `Schedule_*` tests |
| Dual-4K budget and 100-cycle retained growth | Task 10 `Budget_*` tests |
| Fault attribution/watchdog | Task 4 `Diagnostics_SampleFrameUlwWatchdogAreDistinct` |
| Console dual preview | Task 9 all `ConsoleDualPreview_*` tests |
| Same-bucket source transition no redraw | Tasks 1 and 3 source-stable tests |
| Non-block -> block -> non-block capture race | Task 2 `Sample_NonBlockBlockNonBlockDuringCaptureIsRejected` |
| Stale topology and per-monitor failure isolation | Task 2 stale/isolation tests |
| Empty color plus nonzero width/alpha | Task 7 automatic/custom override tests |
| Sparse inheritance and per-field malformed rejection | Task 6 targeted/client tests |
| Badge automatic sampling with `adaptiveColor=false` | Task 2 `Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge` |
