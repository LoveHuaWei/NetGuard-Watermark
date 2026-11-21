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

## Fix round: complete endpoint migration coverage and recovery

### RED -> GREEN

- `PolicyV1_ServerEndpointRecoveryAcceptsImmediatelyPreviousShape`: RED `WatchV1PublishException: effective flat is missing required field: serverEndpoint` on the actual bf1dae7 shape (scope+perf+interval, only endpoint absent) -> GREEN with the third endpoint-only recovery exemption, one catch-up generation and a strict zero-growth second restart.
- `Guard_ServerEndpointMigrationAndSelfHeal`: RED missing `GuardProgram.ServerEndpointFilePathOverride` -> GREEN for policy-driven field switch, shared `%LOCALAPPDATA%\NetGuard\server_endpoint.txt` persistence, startup file precedence, invalid-file fallback, empty no-op and transport-failure baked revert/clear. Source contracts also prove Guard error/offline and Service forensic pending/upload/sync senders use the migrated endpoint.
- `Service_PolicyFailureResetsGateOnlyForTransport`: RED missing `WatermarkWindowsService.PolicyGetOverride` -> GREEN: a genuine WebException reverts and resets `_lastPolicyPull` for an immediate baked retry, while a local IOException preserves the migration and the normal gate.
- `Endpoint_HeartbeatReporterOnlyTransportFailureReverts`: RED `a signed error response cleared a valid heartbeat migration` -> GREEN: signed and unsigned responses retain the endpoint, a genuine connection failure clears it, and the next heartbeat immediately uses baked.
- `PolicyV1_ServerEndpointPropagatesAndNormalizes` KV oracle: strengthened to count `Environment.NewLine`-delimited lines and require exactly one line whose complete text is `server_endpoint=`; the negative oracle rejects `server_endpoint=unexpected-value`.

### Final fix-round suites

- `tests\run_setup_tests.cmd`: **SETUP_WIZARD_TESTS=104 FAILURES=0**, `LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.
- `tests\run_watch_v1_guard_tests.cmd`: **WATCH_V1_GUARD_TESTS=62 FAILURES=0**.
- `tests\run_watch_v1_client_tests.cmd`: **WATCH_V1_CLIENT_TESTS=63 FAILURES=0**.
- `tests\run_watermark_rendering_tests.cmd`: **RENDERING_TESTS=72 FAILURES=0**.
- `node tests\ConsolePolicyPreviewTests.js`: **CONSOLE_TESTS=69 FAILURES=0**.
- Full server suite: **EVIDENCE_TESTS=108 FAILURES=0**.

### Documentation and remaining not_run

README and 使用手册 now prominently warn that pre-feature binaries ignore `server_endpoint` and must be upgraded first; README also includes the wizard auto-close countdown. The runbook now explicitly covers Guard and Service senders, so old-server-quiet is a consistent retirement gate. No GUI or real two-server cutover was run; deterministic tests cover the added behavior. UTF-8/no-BOM checks remain clean.

## Bare-host migration keeps each client's baked port

### RED -> GREEN

- Server `PolicyV1_ServerEndpointPropagatesAndNormalizes`: RED `a bare host was rejected or rewritten instead of being preserved verbatim` -> GREEN: bare `172.16.91.34` survives global/effective/targeted flats, legacy and Watch KV with no port appended; explicit host:port behavior is unchanged and malformed values still normalize to empty.
- Client `Endpoint_StrictValidationAndSafeBaseline`: RED parameter-count failure with the new `TryParse(value, defaultPort, out host, out port)` contract -> GREEN: bare host resolves against a test-only non-8888 default port of 43210, proving no hardcoded 8888 fallback; all old-signature callers were updated.
- Client `Endpoint_ApplySwitchPersistsAndEmptyDoesNotSwitch`: RED `a bare host did not keep the client's baked port` -> GREEN: Overlay switches host while retaining `BakedConfig.ServerPort` and persists fully explicit `host:baked-port`; empty input remains a no-op and explicit host:port still wins.
- Client `Endpoint_WatchPolicyDeliveryMigratesService`: RED bare Watch policy stayed on `http://20.8.254.1:8888` instead of the new host -> GREEN: Service Watch uses the new host with its baked port and persists the resolved explicit endpoint.
- Guard `Guard_ServerEndpointMigrationAndSelfHeal`: RED `the Guard bare host did not keep BakedConfig.ServerPort` -> GREEN: Guard switches host with its baked port, persists explicit host:port and uses that endpoint on the next policy pull.
- Console `Console_ServerEndpointRoundTripsAndNormalizes`: RED `a bare host did not hydrate verbatim` -> GREEN: bare host round-trips through editor, save body, dual preview and effective display without `:8888` being appended.

### Final suites

- `tests\run_setup_tests.cmd`: **SETUP_WIZARD_TESTS=104 FAILURES=0**, `LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.
- `tests\run_watch_v1_guard_tests.cmd`: **WATCH_V1_GUARD_TESTS=62 FAILURES=0**.
- `tests\run_watch_v1_client_tests.cmd`: **WATCH_V1_CLIENT_TESTS=63 FAILURES=0**.
- `tests\run_watermark_rendering_tests.cmd`: **RENDERING_TESTS=72 FAILURES=0**.
- `node tests\ConsolePolicyPreviewTests.js`: **CONSOLE_TESTS=69 FAILURES=0**.
- Full server suite: **EVIDENCE_TESTS=108 FAILURES=0**.

### Concerns / not_run

No real custom-port fleet or two-server cutover was run. The non-8888 default-port parser test and baked-port assertions cover the semantics deterministically; production callers all pass `BakedConfig.ServerPort`, and startup files remain explicitly `host:port`. No GUI was launched and UTF-8/no-BOM checks remain clean.

## Fix round: pin non-default baked-port production paths

### RED -> GREEN

- `Endpoint_NonDefaultBakedPortDrivesOverlayAndWatch`: RED compile `ServerEndpointOverride does not contain TestBakedDefaultPortOverride` -> GREEN with the internal resolver seam at 43210. The real Overlay KV apply produces and persists `172.16.91.35:43210`; a verified Watch policy produces the next supervisor URL `http://172.16.91.35:43210` and the same persisted value. Explicit `172.16.91.35:7777` still wins in both paths.
- `Guard_BareHostUsesNonDefaultBakedPort`: RED compile `ServerEndpointOverride does not contain TestBakedDefaultPortOverride` -> GREEN: the real Guard policy round produces and persists `172.16.91.35:43210`; explicit `host:7777` wins and the following policy URL uses that explicit port.
- Production default-port arguments in Overlay apply/startup, Guard apply/startup and Service init/Watch policy paths now route through `ResolveBakedDefaultPort()`. The override is reset to zero in every test teardown, so production behavior remains `BakedConfig.ServerPort`.

### Final suites

- `tests\run_setup_tests.cmd`: **SETUP_WIZARD_TESTS=104 FAILURES=0**, `LEFTOVER_DRIVES=0 LEFTOVER_ROOTS=0`.
- `tests\run_watch_v1_guard_tests.cmd`: **WATCH_V1_GUARD_TESTS=63 FAILURES=0**.
- `tests\run_watch_v1_client_tests.cmd`: **WATCH_V1_CLIENT_TESTS=64 FAILURES=0**.
- `tests\run_watermark_rendering_tests.cmd`: **RENDERING_TESTS=72 FAILURES=0**.
- `node tests\ConsolePolicyPreviewTests.js`: **CONSOLE_TESTS=69 FAILURES=0**.
- Full server suite: **EVIDENCE_TESTS=108 FAILURES=0**.
