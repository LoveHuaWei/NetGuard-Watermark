# Field fixes, in-place install and XP/Win7 compatibility report

Base: `20567ab1d96c38e1c36fcf29ff5eb2c028e6eeb6`

## RED -> GREEN evidence

- `Diagnostics_StartupWatchdogWaitsForFirstPresentAndForceArms`: RED missing `WatermarkForm.ShouldArmUiWatchdog` / `ShouldLogUiWatchdogStall` -> GREEN. Before the first successful ULW present, startup work does not arm or emit a watchdog stall; the first present arms it; 30 seconds without a present force-arms it. Post-startup 3.0 s log / 4.2 s exit thresholds are unchanged.
- `Sample_NonInteractiveRejectionSkipsAuditButProtectedStillEmits`: RED `routine NonInteractive rejection emitted a server-bound sample audit` -> GREEN. `NonInteractive` now returns before `_diagnostics.Transition`; `ProtectedOrUnknown` still emits.
- `Install_InPlaceDefaultUsesScriptFolderAndSkipsWizardValidator`: RED `the in-place script-folder assignment is not AFTER the explicit-destination validator block` -> GREEN. No `/dest` assigns `DEST=%~dp0` after the explicit validator block, probes all three `bin\` executables, preserves `SRCDIR=%~dp0bin\`, and never calls the wizard validator on the in-place path. Existing pre-existing-folder `DEST_CREATED=0` rollback protection is preserved.
- `Docs_InPlaceDeliveryExcludesWizardAndKeepsOptionalDest`: RED `README quick start must document in-place install.cmd from the extracted folder` -> GREEN. README/manual now document extraction -> admin `install.cmd` -> in-place install, no wizard/config in the standard package, and optional explicit `/dest` with the build-only validator.
- Encoding proof: `templates/install.cmd` was edited as bytes with ASCII insertions and CRLF preserved; the new contract test rejects every bare LF. Existing atomic ACL tighten, write probe, source bin path, RESULT-in-body and explicit-destination validator pins remain green.
- `build_all.bat` and its build/test contracts were not changed; the wizard remains a build-time `/dest` validator but is excluded from the documented standard delivery.

## Final suite counts

- `tests\run_setup_tests.cmd`: **SETUP_WIZARD_TESTS=105 FAILURES=0**, `LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.
- `tests\run_watch_v1_guard_tests.cmd`: **WATCH_V1_GUARD_TESTS=64 FAILURES=0** (includes the new in-place install contract).
- `tests\run_watch_v1_client_tests.cmd`: **WATCH_V1_CLIENT_TESTS=64 FAILURES=0**.
- `tests\run_watermark_rendering_tests.cmd`: **RENDERING_TESTS=74 FAILURES=0** (includes both new field-fix tests).
- `node tests\ConsolePolicyPreviewTests.js`: **CONSOLE_TESTS=69 FAILURES=0**.
- Full server suite: **EVIDENCE_TESTS=108 FAILURES=0**.

## XP / Win7 compatibility audit

All DllImport declarations in Overlay, Guard, Service/Watch and the retained setup validator were reviewed, plus version-sensitive shared .NET APIs. No unguarded XP crash path was found, so no production compatibility guard was added. `Environment.Exit(7)` is unchanged.

| API | XP | Win7 | Call sites | Guard status |
|---|---|---|---|---|
| `GetDC`, `ReleaseDC` | Native | Native | `GdiMonitorPixelSampler.TryCapture`; Overlay frame code | Existing DC failure checks and release/finally; no version feature required |
| `StretchBlt`, `SetStretchBltMode`, `SetBrushOrgEx` | Native | Native | Small-bitmap luminance sampler and frame composition | Existing capture failure handling; no newer API fallback needed |
| `CreateCompatibleDC`, `DeleteDC`, `SelectObject`, `DeleteObject` | Native | Native | Overlay GDI frame code | Existing resource cleanup and failure paths |
| `UpdateLayeredWindow` | Native (Win2000+) | Native | `PresentLayeredFrame` | Existing try/catch, last-error capture and last-known-good frame retention |
| `GetCursorPos` | Native | Native | Badge hover tracking | Existing defensive UI calls; no version dependency |
| `GetCurrentProcess`, `SetProcessWorkingSetSize` | Native | Native | Overlay/Guard working-set trim | Existing try/catch and 60 s throttle; failure is nonfatal |
| **`SetWindowDisplayAffinity`** | **Unavailable** | **Native** | Overlay WDA clear at ~4021 and desired-state apply at ~4065 | **Both calls wrapped in try/catch. Failure yields `wdaOk=false`, `_wdaBlocked=false`, `_wdaEffective=false`, unknown affinity and retry/backoff. Sampling and ordinary watermark rendering continue without affinity reliance.** |
| `SetWindowPos` | Native | Native | Topmost enforcement | Existing defensive Win32 handling |
| `SetProcessDPIAware` | Export may be absent (Vista+) | Native | Overlay constructor | Wrapped in try/catch; XP continues with legacy coordinates |
| `SetErrorMode` | Native | Native | Overlay/Guard crash-dialog suppression | Wrapped in try/catch; nonfatal |
| `SetWindowsHookEx`, `UnhookWindowsHookEx`, `CallNextHookEx`, `GetModuleHandle`, `GetAsyncKeyState` | Native | Native | Guard keyboard interception | Existing hook installation/cleanup and message-pump fallbacks |
| `GetClipboardSequenceNumber`, `IsClipboardFormatAvailable`, `RegisterClipboardFormat`, `OpenClipboard`, `EmptyClipboard`, `CloseClipboard`, `GetClipboardOwner`, `GetWindowThreadProcessId` | Native | Native | Guard clipboard monitoring and owner attribution | Existing null/error checks and clipboard exception containment |
| `GetMessage`, `TranslateMessage`, `DispatchMessage`, `SetTimer` | Native | Native | Guard message pump and heartbeat | Existing watchdog/restart behavior |
| `SHGetFolderPath` | Native | Native | Service per-user LocalApplicationData resolution | HRESULT checked; empty/fallback behavior, no hardcoded Vista-only profile path |
| `WTSGetActiveConsoleSessionId`, `WTSEnumerateSessions`, `WTSQuerySessionInformation`, `WTSFreeMemory` | Native (XP/WTS) | Native | Service and Watch identity/session discovery | Return values checked; missing/unresolved sessions fail safe and buffers are freed |
| `WTSQueryUserToken`, `CloseHandle` | Native | Native | Service/Watch token and session handling | Failure checked and handles closed in finally blocks |
| `CreateProcessAsUser`, `DuplicateTokenEx`, `GetTokenInformation` | Native | Native | Session-0 to interactive-session launch and logon identity | Win32 errors checked, launch skipped safely, handles cleaned up |
| `ConvertStringSecurityDescriptorToSecurityDescriptorW` | Native | Native | Watch event restricted DACL | Boolean result checked; descriptor freed with `LocalFree` |
| `CreateEventW`, `OpenEventW`, `SetEvent`, `ResetEvent`, `LocalFree` | Native | Native | Watch local policy-change hint event | Null handles/results checked, wait-only consumer rights, descriptor freed |
| `ProcessIdToSessionId`, `GetCurrentProcessId` | Native | Native | Watch consumer session identity | Failure returns session 0/fails closed |
| `GetFileAttributesW`, `GetLongPathNameW`, `QueryDosDeviceW` | Native | Native | Retained setup destination validator | `DestValidator.Validate` catches every exception and returns Unsafe (12); overflow fails closed |
| `WebRequest`, `HttpWebRequest`, `HttpWebResponse`, `ServicePoint` | .NET 2.0/3.5 native | Same | Policy, heartbeat, error and forensic senders | Timeouts/direct-LAN behavior and WebException handling; no `HttpClient`/Task API |
| `SHA256`, `HMACSHA256`, `RijndaelManaged`, `GZipStream`, `RNGCryptoServiceProvider` | .NET 2.0/3.5 native | Same | Evidence encryption, policy HMAC and identity hashes | No post-3.5 crypto dependency; disposal follows each runtime's contract |
| `RegistryKey`, safe registry handles, custom event/DACL code | .NET 2.0/3.5 native | Same | Policy cache, install state and Watch identity | No `RegistryView`/post-.NET-4 API; explicit native HKLM paths and SDDL |
| `Environment.GetFolderPath(LocalApplicationData/CommonApplicationData)` | XP profile mappings supported | Supported | User staging, override files and machine Vault | No hardcoded `%ProgramData%` assumption; `ALLUSERSPROFILE` behavior remains XP-compatible |
| GDI+ `Bitmap.LockBits`, `InstalledFontCollection`, generic font families | Native | Native | Rendering and font fallback | Existing pixel-format checks and YaHei -> SimHei -> SimSun fallback |
| `ServiceBase`, `SessionChangeDescription`, `WindowsIdentity`, `WindowsPrincipal` | .NET 2.0/3.5 native | Same | Service lifecycle and elevation/identity checks | Existing exception-safe service behavior |
| `HashSet`, `Dictionary`, `Interlocked`, threads and standard collections | .NET 3.5 native | Same | Watch policy, identity and rendering caches | C# 3 only; no Task/async/await/LINQ/System.Text.Json dependency |

Additional script audit: the installer already uses `cacls` on XP and `icacls` on newer Windows, `schtasks` remains available on XP Pro, and the new in-place destination uses only `%~dp0`/`bin\` probes supported by cmd.exe on XP. No Vista+-only command was introduced.

## Concerns / not_run

- No GUI, real install, XP or Win7 machine was run. In-place install and compatibility results are source/byte contracts and deterministic test evidence, not field acceptance on those OS versions.
- XP cannot provide WDA black-screen capture; it degrades honestly to `wdaEffective=false` while watermarking, sampling and audit continue. No Linux/WDA equivalence is claimed.
- The standard package documentation excludes the wizard, but no release zip was rebuilt or modified in this task.

## Fix round: exit grace, renamed packages and UNC rejection

### RED -> GREEN

- `Diagnostics_StartupWatchdogWaitsForFirstPresentAndForceArms`: RED missing `ShouldExitUiWatchdogStall` -> GREEN. The new exit decision applies the same 3-second arm-age grace as logging, including the final pre-exit recheck. The concrete 4.2-second first ULW success case no longer exits immediately; a real stall after the grace still permits `Environment.Exit(7)`. Source pins bind `StartUiWatchdog` to the helper and pin the first-`ulwOk` arming site.
- `Install_InPlaceDefaultUsesScriptFolderAndSkipsWizardValidator`: RED `the in-place path does not probe custom-renamed executables AFTER loading _names.cmd` -> GREEN. Probes now run after `bin\_names.cmd` and use `!NG_OVERLAY!`, `!NG_GUARD!`, `!NG_SERVICE!`; literal standard-name probes are gone. UNC in-place exits 11 with a clear local-copy message, while explicit `/dest` remains on the validator path. The trailing-backslash trim is also pinned correctly in bytes.
- `Docs_InPlaceDeliveryExcludesWizardAndKeepsOptionalDest`: RED `README must reject UNC in-place and require copying the package locally first` -> GREEN. README/manual now reject UNC in-place and preserve explicit `/dest` to a LOCAL directory.
- `templates/install.cmd` remains GBK/CRLF with zero bare LF; all previous install contracts remain green.

### Final fix-round suites

- `tests\run_setup_tests.cmd`: **SETUP_WIZARD_TESTS=105 FAILURES=0**, `LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.
- `tests\run_watch_v1_guard_tests.cmd`: **WATCH_V1_GUARD_TESTS=64 FAILURES=0**.
- `tests\run_watch_v1_client_tests.cmd`: **WATCH_V1_CLIENT_TESTS=64 FAILURES=0**.
- `tests\run_watermark_rendering_tests.cmd`: **RENDERING_TESTS=74 FAILURES=0**.
- `node tests\ConsolePolicyPreviewTests.js`: **CONSOLE_TESTS=69 FAILURES=0**.
- Full server suite: **EVIDENCE_TESTS=108 FAILURES=0**.

No GUI or real UNC/custom-renamed installation was run; these are source/byte contracts and deterministic tests. No release artifacts were modified.
