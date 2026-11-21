# Server endpoint migration + wizard auto-close report

Base: `bf1dae71ef5826fb326e6b03102817d821d90e13`

## RED -> GREEN evidence

- `Wizard_AutoClosesAfterSuccess`: RED `the wizard must own a UI-thread success countdown timer` -> GREEN after the UI-thread five-second success timer was added; standalone Feature A setup run `103/0`, final combined setup run `104/0`.
- `Policy_ServerEndpointSourceContracts`: RED `the console must contain the server endpoint input`, then `the Watch SafeBaseline must reset server_endpoint` -> GREEN after all source contracts landed.
- `Console_ServerEndpointRoundTripsAndNormalizes`: RED `the console has no #f_serverEndpoint input` -> GREEN, including save/POST, dual preview, effective display, empty and invalid normalization.
- `PolicyV1_ServerEndpointPropagatesAndNormalizes`: RED `missing flat string field: serverEndpoint` -> GREEN for default/valid/invalid global, KV, effective, targeted and Watch strict-model propagation.
- `Endpoint_StrictValidationAndSafeBaseline`: RED `the SafeBaseline lacks the empty server_endpoint reset` -> GREEN for strict parser boundaries and SafeBaseline.
- `Endpoint_ApplySwitchPersistsAndEmptyDoesNotSwitch`: RED missing `ServerEndpointFilePathOverride` -> GREEN for KV/JSON switch, persistence, empty and invalid no-op.
- `Endpoint_StartupOverrideAndInvalidFileFallsBack`: RED missing `ServerEndpointFilePathOverride` -> GREEN for valid startup file precedence and invalid-file baked fallback.
- `Endpoint_HeartbeatFailureRevertsAndResetsBackoff`: RED missing `ServerEndpointFilePathOverride` -> GREEN for baked revert, file clear, immediate backoff reset and normal baked backoff.
- `Endpoint_WatchPolicyDeliveryMigratesService`: RED compile missing `ServiceServerEndpoint` / `WatchV1Supervisor.UrlBaseOverride` -> GREEN for verified Watch policy migration, ProgramData persistence, failure fallback and immediate baked retry.

The first post-change snapshot run also exposed two test-oracle issues (empty strings project to null in NGPOL1, and the KV assertion assumed LF rather than `AppendLine` on Windows); the expectations were corrected before the green run, without weakening assertions.

## Final suites

- `tests\run_setup_tests.cmd`: **SETUP_WIZARD_TESTS=104 FAILURES=0**, `LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.
- `tests\run_watch_v1_guard_tests.cmd`: **WATCH_V1_GUARD_TESTS=60 FAILURES=0**.
- `tests\run_watch_v1_client_tests.cmd`: **WATCH_V1_CLIENT_TESTS=62 FAILURES=0** (57 baseline + 5 endpoint tests).
- `tests\run_watermark_rendering_tests.cmd`: **RENDERING_TESTS=72 FAILURES=0**.
- `node tests\ConsolePolicyPreviewTests.js`: **CONSOLE_TESTS=69 FAILURES=0** (68 baseline + 1 endpoint test).
- Extra full server verification (`server-dotnet/NetGuardServer.Tests.csproj`, all suites): **EVIDENCE_TESTS=107 FAILURES=0**, including the new endpoint test and both durable legacy recovery shapes.

## Watch v1 delivery conclusion

Watch v1 **is in migration scope**. The key is present in the strict effective model and signed Watch KV. The Service applies it only after the existing verified ready-response/cache-write path, moves subsequent Watch and heartbeat calls to the validated new URL, and persists `%ProgramData%\NetGuard\server_endpoint.txt`. The deterministic Watch test proved a signed 200 carrying `server_endpoint` changes the next Service request URL, and a subsequent transport failure restores the baked URL and deletes the override. This is not a documented limitation.

## Isolation and compatibility notes

- Initial host-dependent baseline failures were traced to tests reading the machine's real HKLM policy/install log path. Rendering-test Overlay instances now use an empty HKLM read seam, and the Guard runner sets `NG_INSTALL_ROOT` to `tests\bin`; all final suites are green without writing real install logs.
- README and 使用手册 document the five-step migration runbook, rollback/self-heal, Watch coverage and the wizard countdown. All three UTF-8 deliverables (`README.md`, `使用手册.md`, `console/index.html`) were checked to have no BOM.

## Concerns / not_run

- Per instructions, no GUI was launched and no real two-server fleet cutover was performed. Wizard timing is covered by source contracts; transport migration is covered by deterministic fake-transport tests. Real Win11 UI countdown and an actual old/new server migration remain field acceptance items.
- Older binaries that do not contain this feature ignore the new key and cannot migrate until upgraded to this build. No release artifacts were built or modified.
- No open correctness or test failures remain in the requested suites.
