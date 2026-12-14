# Offline visual style continuity — implementation report

## Status and commits

- Base: `5cd9dc374b90776652a573de6d69c7ae0de52e6b`.
- Source/tests/docs commit: `df874abe49cddff471d39eaad94421d36d6ed3cc` (`feat: preserve verified offline watermark visuals`).
- This report is committed separately; no merge, push, binary signing, installer run, or packaging was performed.
- Final controller/adversarial rulings supersede the earlier machine-scoped/wider-whitelist drafts. The delivered behavior is Watch-v1-only, user-and-endpoint-scoped, and baseline-only composition.

## Delivered security and compatibility contract

- The only writer is `WatchV1Supervisor.WriteReadyFromResponse`, after the signed 200/hash-validated KV has been accepted by `WriteReady` with result `Written`. `Unchanged`, `Rejected`, pending and revoked never write a replacement. Snapshot exceptions stay in their own catch and cannot turn an accepted wire write into a supervisor failure/fallback.
- There is deliberately **no** writer in legacy `WatermarkService.cs::PolicyPullTick`; legacy devices keep today's trusted-wire behavior.
- HKLM `SOFTWARE\NetGuard\PolicyStyle` is one atomic REG_SZ under the existing key/ACL. HMAC uses SHA256(`(BakedConfig.UninstallKeyHash ?? "") + "|NetGuardPolicyStyle|v1"`), distinct from PolicyCache. No ACL/regini/install/uninstall/WDA/screenshot/vault changes were made.
- Signed fixed-LF metadata, in order: `style_version=1`, `style_identity=<normalized username>`, `style_rev`, `style_hash`, `style_high_water`, `style_endpoint=<host:port>`. None is emitted to the policy parser. Read requires the current normalized username and current endpoint to match.
- Lower rev/high-water and equal-rev/different-hash writes are refused. Dedupe/repair compares PolicyStyle itself. Revoke, explicit/404 legacy downgrade and rebind clear the value in their own best-effort catches.
- `ComposeIfBaseline` appends canonical visual lines only when normalized-LF input is exactly `WatchV1SafeBaseline.KvText` (including an already-trusted legacy wire whose pre-hmac body is exactly that baseline). Real ready KV, real legacy policy and heartbeat JSON are never composed and always outrank style.
- SafeBaseline wire bytes and all security/identity/status/endpoint fields stay frozen. Offline applied rev/hash remain 0/empty and heartbeat reporting does not claim policy compliance. The visual layer is separate from cacheSeq/rev/high-water/identity fences. Non-ready ticks re-read style so a style-only repair can reapply despite an unchanged cacheSeq; no Watch fence value changes.
- Different-user or different-endpoint reads fail closed to the fixed SafeBaseline. This is deliberate cross-identity protection, not a coverage gap.
- Only the 15 keys below are covered. In particular `badge_enabled=0` is not continued offline: the baseline badge can remain until a verified policy arrives.

## Final whitelist and validation

| Key | Accepted range / canonical behavior |
|---|---|
| `opacity` | integer 1..255 accepted for clamping; values 1..7 become **8**, 8..255 retained; <1/>255 invalid |
| `font_size`, `badge_font_size` | integer 8..60 |
| `is_bold` | exact `0` or `1` |
| `color_rgb` | three invariant integers, each 0..255 |
| `spacing_x` | integer 60..800 |
| `spacing_y` | integer 40..600 |
| `angle` | integer -45..45 |
| `line_spacing` | invariant-culture finite number 1.0..2.5 |
| `tile_offset_x`, `tile_offset_y` | integer -2000..2000 |
| `wm_outline` | exact `0` or `1` |
| `wm_outline_width` | integer 0..8 |
| `wm_outline_alpha` | integer 0..255 |
| `wm_outline_color_rgb` | three invariant integers, each 0..255 |

Everything else is excluded, including every other `badge_*`, all `adaptive_*`, `watermark_refresh_ms`, `time_format`, `font_family`, `badge_hover_action`, identity/template/dept/emp/badge text, security/vault, status/policy/endpoint and `watch_*` keys.

At **Build**, CRLF becomes LF, keys are lowercased, duplicates are last-wins, values are canonicalized, fixed-order lines are signed, and invalid/out-of-range visual lines are dropped. Excluded-only or invalid-only input returns empty and does not write. At **Read**, null/empty/CR, bad/missing/duplicate/misplaced/uppercase HMAC, wrong MAC, malformed metadata, identity/endpoint mismatch, unknown/excluded/duplicate keys, empty/malformed values and out-of-range values reject the whole snapshot; the sole numeric exception is verified opacity 1..7, canonically re-emitted as 8. No empty free-form/sentinel value is accepted in the final RGB-only whitelist, so baseline empty values remain controlled by SafeBaseline itself.

## Exact insertion points

- `WatermarkClient.PolicyCacheV1.cs:267-600`: `WatchV1StyleSnapshot`; Build at 296, verified readers at 341/346, writer at 359, clear at 383, baseline-only composers at 393/401, strict codec/range/registry helpers below.
- `WatermarkService.WatchV1.cs:1551`: rebind clear; 2149 revoke clear; 2163 legacy-downgrade clear (1175 explicit legacy); 2182-2242 accepted-ready write/current endpoint/best-effort clear helpers.
- `WatermarkOverlay.cs:2062`: form raw-text test seam; 2272-2282 rendering constructor blanks it; 2887-2922 current endpoint, baseline-only composition/trusted text helper and first-frame visual-only apply; 2969 startup-last ordering; 3014/3066 HKLM poll/startup; 4655 unchanged-cacheSeq style-only reapply; 4672 legacy fallback; 4689 ready-versus-baseline snapshot apply.
- `WatermarkGuard.cs:104`: static seam; 1160-1181 endpoint/composer/trusted text helper; 1193 HKLM startup; 1433 HTTP baseline-equivalent; 1528 legacy poll; 1595 style-only reapply; 1611 legacy fallback; 1627 ready-versus-baseline apply.
- Tests registered at `tests/WatchV1ClientTests.cs:55-63`, implementations at 1234-1560; Guard registrations at `tests/WatchV1GuardTests.cs:228-235`, implementations at 2713-2993. Fixtures blank/reset raw store and user seams; `NewOverlayForm`, `CreateRenderingTestInstance` and `ResetGuardWatchConsumer` prevent real HKLM reads and static leakage.
- Docs: `README.md:152`; `使用手册.md:111` and troubleshooting at 410.
- Forbidden files unchanged: `ConfigBaked.cs`, `build_all.bat`, `WatermarkService.cs`, `install.cmd`, `uninstall.cmd` (and no ACL/regini changes).

## RED → GREEN evidence

Initial executable RED used behavior-free compile seams, not a compile error. Logs: `offlinestyle-red-client.txt`, `offlinestyle-red-guard.txt`. Initial summaries were `WATCH_V1_CLIENT_TESTS=0 FAILURES=9` and `WATCH_V1_GUARD_TESTS=1 FAILURES=7`.

### Client / Service Watch cases

- `Style_BuildUsesTightWhitelistAndRanges`: RED `Build did not normalize...` → GREEN `PASS` (fixed-order whitelist, CRLF, metadata and exclusions).
- `Style_ClampFloorsAndRejectUnboundedValues`: RED empty canonical output → GREEN `PASS`; added one-key edge then recorded a second RED `a valid one-key snapshot was rejected` in `offlinestyle-red-single-client.txt` (`8 pass/1 fail`) → fixed minimum-line off-by-one → GREEN.
- `Style_IdentityAndEndpointMismatchFailClosed`: RED same-alice read failed → GREEN `PASS` for alice and fail-closed bob/wrong endpoint.
- `Style_ExcludedIdentitySecurityStatusKeysCannotBeInjected`: RED correctly-MAC'd excluded key escaped composition → GREEN `PASS`; all listed excluded keys reject even with valid style HMAC.
- `Style_ReaderFailsClosedOnAnyMalformedSnapshot`: RED valid fixture absent → GREEN `PASS` for tamper/CRLF/duplicates/unknown/range/hmac/watch/empty cases.
- `Style_ComposePreservesBaselineAndAppendsOnlyVisuals`: RED style not appended → GREEN `PASS`; no snapshot returns the identical baseline instance, metadata/hmac never leak, real ready KV stays unchanged.
- `Style_WriteBuildsDedupesAndSkipsInvalid`: RED first write failed → GREEN `PASS` for signed write, self-dedupe, missing-value repair, lower-rev replay refusal, invalid-only no-op and isolated clear.
- `Supervisor_StyleSnapshotAcceptedWriteSurvivesSnapshotFailure`: RED accepted 200 wrote no snapshot → GREEN `PASS`; wire precedes style, only visuals persist, injected registry failure leaves ready rev/state healthy.
- `Supervisor_StyleSnapshotFencesRejectUnchangedPendingAndRevoked`: RED seed wrote no snapshot → GREEN `PASS`; Unchanged/Rejected/pending do not write, rebind/revoke/downgrade clear, no revoked replacement write.

Final focused log: `offlinestyle-green-final-client.txt`, `WATCH_V1_CLIENT_TESTS=9 FAILURES=0`.

### Overlay / Guard cases

- `Overlay_StyleContinuityNonReadyPathsPreserveSecurity`: RED identity-pending visuals absent → GREEN `PASS` for pending/non-active/identity-mismatch; block/rev0/hash empty/emp empty/default badge text/endpoint remain fixed.
- `Overlay_StyleContinuityReadyWireWins`: RED already passed as a negative ready-precedence invariant → GREEN retained `PASS` with full ready visuals/identity/rev/hash.
- `Overlay_StyleContinuityFirstFrameAndDefaults`: RED injected first-frame visuals absent → GREEN `PASS`; blank seam retains 13/17/22 and style changes no identity/status/endpoint.
- `Guard_StyleContinuityNonReadyReadyParity`: RED tick/composition absent; fixture was then corrected to resolve Watch explicitly → GREEN `PASS`; non-ready composition re-reads style, security stays block, ready performs no style read/composition.
- `Overlay_StyleContinuityBaselineOnlyAndLegacyRecompose`: RED signed baseline poll wiped style → GREEN `PASS` for HKLM poll/startup and Watch legacy fallback; real legacy KV remains uncomposed.
- `Overlay_StyleOnlyChangeReappliesAcrossCacheSeqDedupe`: RED style-only change hidden by cacheSeq → GREEN `PASS`; same cacheSeq reapplies changed style and unchanged style still dedupes.
- `Overlay_HeartbeatRealPolicyOutranksStyle`: initial RED also exposed a fixture assumption that heartbeat JSON supports `empId`; corrected the fixture to the actual tuple/security contract → GREEN `PASS`; real opacity/font/rev/hash/security win over style.
- `Overlay_FirstFrameOrderingTrustedReadyWins`: RED pending LoadServerConfig visuals absent → GREEN `PASS`; startup-last style does not override a ready first frame and pending retains baseline security/tuple.

Final focused Guard result is included in the full suite below (`72/72`; all eight style cases pass). Existing SafeBaseline pins remained green with blank seams.

## Six required final suites

Exact summary lines from `offlinestyle-final-*.txt`:

1. `tests\run_setup_tests.cmd` → `SETUP_WIZARD_TESTS=105 FAILURES=0 LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`
2. `tests\run_watch_v1_guard_tests.cmd` → `WATCH_V1_GUARD_TESTS=72 FAILURES=0`
3. `tests\run_watch_v1_client_tests.cmd` → `WATCH_V1_CLIENT_TESTS=73 FAILURES=0`
4. `tests\run_watermark_rendering_tests.cmd` → `RENDERING_TESTS=74 FAILURES=0`
5. `node tests\ConsolePolicyPreviewTests.js` → `CONSOLE_TESTS=69 FAILURES=0`
6. `dotnet run --project server-dotnet\NetGuardServer.Tests.csproj` → `EVIDENCE_TESTS=108 FAILURES=0`

(The brief's positional `dotnet run server-dotnet\...` form returned "project not found"; the explicit `--project` form ran the same project successfully.)

Additional compatibility check: production .NET 3.5 csc lines for Overlay and Guard, without `System.Core`, both compiled successfully (`offlinestyle-prodcompile-overlay.txt`, `offlinestyle-prodcompile-guard.txt`). `build_all.bat` was not run.

## Diff check and concerns

- `git diff --check` before the source commit: **passed, no output**. It was run again after the report was added (see final report commit).
- No required test seam was dropped. Watch accepted/Unchanged/Rejected/pending/revoked/rebind/downgrade paths are driven through in-memory stores; no test writes real HKLM.
- Not run: real SYSTEM HKLM write/ACL validation, physical cold-boot camera/eye readability, signed binary/package validation. Controller retains those delivery steps. Existing ACL is reused rather than newly asserted.
- Expected boundary: Watch v1 only; same normalized user and endpoint only; only the 15 visual keys continue offline. Other users and absent/corrupt/cleared snapshots intentionally show today's fixed SafeBaseline; legacy behavior is unchanged.
