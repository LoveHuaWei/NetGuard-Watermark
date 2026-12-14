# Task 3 — self-contained administrator push installer report

## Status and commit

- Implementation: **COMPLETE**, with the design verdict deltas incorporated.
- Implementation commit: `68064390e3e4242bc5a5a9c43a26dda1df71f1a4` (`feat: add self-contained administrator push installer`).
- Base at dispatch: `2abf6bbe85ea9b4f3eb32d3587afa74aa611ea8b`. Concurrent agents committed `e8348eae...` and `f94b09e1...` before this task's commit; this commit contains only the ten task-owned paths.
- No merge, push, real signing, packaging, or real installation was performed.
- Repository-wide gate status: **all seven suites have a fresh green result**. The console suite was transiently RED during the other owner's WIP, then passed 73/0 on a fresh rerun; both outputs are recorded below.

## Delivered files and exact insertion points

- `SingleFileInstaller.cs` (new):
  - line 18 `PayloadLayout`: the fixed 11 delivery paths, exact 12-resource-set assertion, and manifest resource name.
  - line 140 `CmdInstallerLauncher`: absolute `System32\cmd.exe`, quoted `/silent` launch, permanent working directory, and removal of inherited `NG_INSTALL_DEST`, `NG_INSTALL_UI`, `NG_INSTALL_ROOT` only.
  - line 234 `InstallerPaths`: local fixed-drive/non-root/UNC/device/metacharacter/traversal checks, SUBST rejection, reparse-point checks, and Vault/Staging overlap rejection.
  - line 451 `PayloadExtractor`: same-volume staging, streaming SHA256, >4096-byte exe checks, `File.Replace`/`File.Move`, committed-file rehash, and reverse rollback.
  - lines 579/623 `InstallLogTail` / `InstallSuccessGate`: read-only appended-tail capture and fresh `phase=pre` + `[RESULT] SUCCESS rc=0` gate.
  - line 669 `InstallerRunner`: injectable resources, identity, TEMP/default install root, and launcher; exit-code propagation and 20/21/22/23 failures.
  - line 767 `InstallerMain`: UNC self-location rejection and production composition root.
- `SingleFileInstallerManifest.cs` (new): build-time 11-line SHA256 manifest helper; rejects `bin\_names.cmd` and missing default-name payloads.
- `build_singlefile_installer.cmd` (new): standalone C# 3.5 AnyCPU console build, 11 `/resource:` inputs plus `NetGuard.Payload.payload.sha256`; renamed-build guard at line 33, resources at lines 56-67, optional CLR companion copy at line 70. It does not invoke or modify the legacy full build and does not read `ConfigBaked.cs`.
- `NetGuardClientSetup.exe.config` (new): optional CLR v2.0.50727-first/v4.0-fallback companion with `legacyUnhandledExceptionPolicy`.
- `sign_all.cmd`: line 42 mode parsing, line 61 shared certificate/sign implementation with inner-first optional bundle and `/sign-bundle`, line 69 verification with the same optional/required bundle rules. No new PowerShell file or crypto script.
- `tests/SingleFileInstallerTests.cs` + `tests/run_singlefile_installer_tests.cmd` (new): 41 tests, actual managed-resource build/inspection, fixture package `SHA256SUMS` comparisons, fake process/identity/resource/environment seams, scratch-only logs/destinations, junction fixture, and an unchanged install-log sentinel. The fixture `install.cmd` is never executed.
- `tests/SetupWizardTests.cs`: line 2189 signing target contract updated from five to six artifacts; registration updated at lines 2616/2724.
- `README.md`: one-exe terminal push, local-copy command, permanent DEST, config companion, logs, success gate, exit codes and NOT RUN at lines 115-132; old-GUI distinction at line 522; inner-first `/sign-bundle` flow at section 十九 beginning line 614.
- `使用手册.md`: section 8.1 at lines 264-289; old-GUI distinction in section 十六 at line 546; signing order in section 十八 at line 583. The existing folder-package instructions and pinned setup/install contracts remain.
- `templates/install.cmd`, `build_all.bat`, and `ConfigBaked.cs`: **unchanged**.

## RED to GREEN evidence

1. Initial RED: `tests\run_singlefile_installer_tests.cmd` returned `1`; `singlefile-red1.txt` contains `CS2001` because `SingleFileInstaller.cs` did not exist.
2. First implementation run: `singlefile-green1.txt` = `SINGLE_FILE_INSTALLER_TESTS=27 FAILURES=3 LEFTOVER_ROOTS=0`; failures were the standalone-script text contract, signing target, and docs. After those changes: `singlefile-green2.txt` = `SINGLE_FILE_INSTALLER_TESTS=30 FAILURES=0 LEFTOVER_ROOTS=0`.
3. Design-verdict RED: expanded tests returned `1`; `singlefile-verdict-red1.txt` names missing `IsUncPath`, `BuildStart`, `InstallLogTail`, and `InstallSuccessGate`.
4. After verdict implementation, `singlefile-verdict-green2.txt` = `SINGLE_FILE_INSTALLER_TESTS=40 FAILURES=1 LEFTOVER_ROOTS=0`; only the new documentation contract remained. After docs: `singlefile-verdict-green3.txt` = `SINGLE_FILE_INSTALLER_TESTS=41 FAILURES=0 LEFTOVER_ROOTS=0`.
5. Final fresh run: `verdict-final-singlefile.txt` = `SINGLE_FILE_INSTALLER_TESTS=41 FAILURES=0 LEFTOVER_ROOTS=0`; `verdict-final-setup.txt` = `SETUP_WIZARD_TESTS=105 FAILURES=0 LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.

## Final suite summary lines

Commands were run from the worktree root; cmd suites used `MSYS2_ARG_CONV_EXCL='*' cmd.exe /c ...`.

| Suite | Final output |
|---|---|
| `tests\run_singlefile_installer_tests.cmd` | `SINGLE_FILE_INSTALLER_TESTS=41 FAILURES=0 LEFTOVER_ROOTS=0` |
| `tests\run_setup_tests.cmd` | `SETUP_WIZARD_TESTS=105 FAILURES=0 LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0` |
| `tests\run_watch_v1_guard_tests.cmd` | `WATCH_V1_GUARD_TESTS=78 FAILURES=0` |
| `tests\run_watch_v1_client_tests.cmd` | `WATCH_V1_CLIENT_TESTS=73 FAILURES=0` |
| `tests\run_watermark_rendering_tests.cmd` | `RENDERING_TESTS=74 FAILURES=0` |
| `node tests/ConsolePolicyPreviewTests.js` | `CONSOLE_TESTS=73 FAILURES=0` |
| `dotnet run --project server-dotnet/NetGuardServer.Tests.csproj` | `EVIDENCE_TESTS=108 FAILURES=0` |

The first verdict-final console run caught concurrent WIP at `CONSOLE_TESTS=72 FAILURES=1`: `Fleet_DepartmentFilterCombinesAndSelectAllUsesFullFilteredSet: combined filters excluded the matching device` (`verdict-final-console.txt`). After the other owner's updates, a fresh rerun passed `CONSOLE_TESTS=73 FAILURES=0` (`verdict-final-console2.txt`). This task did not edit or stage either console-owned file. The earlier pre-concurrency console run was `CONSOLE_TESTS=69 FAILURES=0` (`final-console.txt`).

The first server invocation without `--project` was a CLI usage failure (“project not found”), not a test failure; the explicit `--project` invocation passed. The installed dotnet executable used was `C:\Users\songbinghao\AppData\Local\Microsoft\dotnet\dotnet.exe`.

## Production compile and static pipeline verification

- Exact three C# 3.5 production recipes (Overlay/Guard `/target:winexe`, Service `/target:exe`, `/optimize+ /platform:x86`) compiled to `singlefile-prod-compile/`:
  - `PROD_COMPILE overlay=0 guard=0 service=0`.
  - Final logs are `verdict-overlay.txt`, `verdict-guard.txt`, `verdict-service.txt`; only existing CS1607 and Service CS0649 warnings, no errors.
- Both embedded signing PowerShell command strings were parsed inline without execution or temporary scripts:
  - `POWERSHELL_COMMANDS_PARSED=2 ERRORS=0` (`verdict-sign-parse2.txt`).
- Fixture BundleInspect coverage verifies exact resources, resource hash == embedded manifest == shipped fixture payload bytes == fixture `SHA256SUMS`, and includes the bundle/config entries. No real signed package was claimed.
- `git diff --check`: exit `0` before staging, on the staged task patch, and after commit. No output other than Git's LF/CRLF warnings.

## Honest NOT RUN / controller handoff

- **Not run:** real `sign_all.cmd`, `/sign-bundle`, `/verify`, Authenticode status/publisher checks, or six signed `[OK] valid:` lines. No signing was requested or attempted.
- **Not run:** real package construction, zip/sidecar verification, or signed-package BundleInspect. A new `SHA256SUMS` and `DELIVERY_VALIDATION.txt` therefore do not exist in this task. On the design's current 18-entry package baseline, adding both `NetGuardClientSetup.exe` and its config yields **20 entries** (19 if the optional config is deliberately omitted). The packager must regenerate and make `DELIVERY_VALIDATION` agree with the actual `wc -l SHA256SUMS`, not copy a historical count.
- **Not run:** real `install.cmd`, HKLM registry, services, service DACL, directory/Vault ACL, WDA, evidence migration, rollback, or policy cache. Tests use fakes and scratch paths only; no real install log was written.
- **Not run:** real administrator/SYSTEM SCCM/domain/terminal push, fresh install, running-resident upgrade, injected rollback 40, second push, no-user-logged-on/deferred-to-logon, reboot persistence, or 5000-endpoint scale.
- **Not run:** XP SP3/Win7, .NET 3.5-disabled Win10/11 process launch with the companion config, XP/Win7-without-KB4474419 Authenticode behavior, real UAC/runas, high DPI, AV/SmartScreen first-seen reputation, interactive-session watermark visibility, or phone-camera legibility.
- No `build_all.bat` execution, no `ConfigBaked.cs` edit, no temporary PowerShell scripts, no merge, and no push.
