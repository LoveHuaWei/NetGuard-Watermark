// Watch v1 bounded asynchronous watch registry and owner fencing: the pending
// context state machine, the single-device-owner replacement rules, the fixed
// small-set monotonic deadline scheduler, and the non-blocking publisher ->
// registry notification (spec sections 7.3 and 7.4).
//
// Shared source contract: this file must compile with the .NET Framework 3.5
// C# 3 compiler (build_all.bat server target) and with the .NET 8 server
// projects. No Task/async/await, no System.Text.Json, and no post-.NET 3.5
// APIs. Everything below is pure ASCII.
//
// Design (spec 7.3 / 7.4):
//   - Every watch is one WatchV1PendingContext with the strict state machine
//     Pending -> Completing -> Completed. update, timeout, replacement,
//     identity rebind, revoke/cancel, shutdown, and write failure compete for
//     the unique completion right through Interlocked compare-exchange on the
//     context state. Exactly one winner removes the context from the index
//     and starts exactly one asynchronous write or close; every loser writes,
//     closes, or releases nothing. Write completion (success or failure) and
//     the 35 s no-disconnect-callback force close land exactly one Completed
//     terminal per context. Exactly-once means one terminal per HTTP context;
//     the network itself may still drop the response.
//   - All deadlines use the injected monotonic clock (IWatchV1MonotonicClock);
//     wall clock is never used for deadlines. A fixed small-set scheduler (one
//     System.Threading.Timer callback plus a single-flight gate, plus every
//     registry entry's opportunistic drain) serves all waiters - never one
//     thread or task per waiter - and exposes scheduler lag.
//   - The publisher notification (Publish, called inside the publisher lock)
//     only publishes the notified generation through Interlocked operations: it
//     never blocks, never takes any server or registry lock, and never wakes
//     writer threads. The drain (inside TryRegister/AdvanceClock, under the
//     registry lock only) re-reads the publisher's current state, so a pending
//     is always completed against the newest generation of its device.
//   - Registration and notification serialize on the registry lock: compare
//     tuple -> register -> re-confirm on the same lock, so a mutation that
//     commits between the comparison and the registration is caught by the
//     re-check or by the next drain - no missed wakeups.
//   - Bounds: one pending per device, 6000 pending devices world-wide (the
//     6001st distinct device gets 429 overloaded and never evicts another
//     device), 12 abnormal replacements per device per rolling 60 s (the 13th
//     gets 429 replacement_rate; a normal rebuild after a 200/204 completion
//     consumes nothing), pending lifetime at most 30 s, and a terminal write
//     is force-closed at the latest 35 s after the completion started.
//
// Lock ordering: threads take the registry lock and then may read back into
// the publisher (LookupEffective), never the reverse - the publisher's
// notification path is Interlocked-only and never takes the registry lock, so
// no lock cycle can form. No response is ever built and no writer method is
// ever called while the registry lock is held.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;

/// <summary>
/// The monotonic clock every Watch deadline is measured against. Wall clock
/// jumps (NTP steps, manual changes) never move a deadline; the wall clock is
/// only used to sign responses.
/// </summary>
public interface IWatchV1MonotonicClock
{
    long MonotonicMs { get; }
}

/// <summary>
/// Production monotonic clock over the high-resolution performance counter
/// (QueryPerformanceCounter on Windows), which is immune to wall clock steps.
/// </summary>
public sealed class WatchV1StopwatchClock : IWatchV1MonotonicClock
{
    private readonly long _start = Stopwatch.GetTimestamp();

    public long MonotonicMs
    {
        get { return (Stopwatch.GetTimestamp() - _start) * 1000L / Stopwatch.Frequency; }
    }
}

/// <summary>
/// One asynchronous response write result: invoked exactly once per
/// BeginWrite call, from any thread, with null on success or the failure.
/// The callback must be invoked without server locks held.
/// </summary>
public delegate void WatchV1WriteCallback(Exception error);

/// <summary>
/// The asynchronous response writer every pending context owns. The adapter
/// (Task 6, HTTP) owns the transport context: BeginWrite starts exactly one
/// asynchronous write and reports the single outcome through the callback;
/// Abort closes the context without any response. Both must be non-blocking -
/// no synchronous network waits. Dispose releases the transport context after
/// the terminal write or abort, exactly once per writer.
/// </summary>
public interface IWatchV1ResponseWriter : IDisposable
{
    void BeginWrite(WatchV1Response response, WatchV1WriteCallback callback);
    void Abort();
}

/// <summary>
/// Builds the terminal Watch responses. Implementations must be thread-safe
/// and must sign the responses they return. The registry only ever passes the
/// response (with its Body bytes) to the writer.
/// </summary>
public interface IWatchV1ResponseSource
{
    /// <summary>200 Changed for the device's current effective tuple.</summary>
    WatchV1Response BuildChanged(WatchV1Request request, WatchV1EffectiveTuple current);

    /// <summary>204 Unchanged: the tuple is still identical at the deadline.</summary>
    WatchV1Response BuildUnchanged(WatchV1Request request, WatchV1EffectiveTuple current);

    /// <summary>A signed error response (400/403/409/429/503).</summary>
    WatchV1Response BuildError(WatchV1Request request, int status, string errorCode, long retryAfterMs);
}

/// <summary>The Watch pending context state machine (spec 7.3).</summary>
public enum WatchV1WatchState
{
    Pending = 0,
    Completing = 1,
    Completed = 2
}

/// <summary>The one completion reason that won the terminal race.</summary>
public enum WatchV1WatchTerminal
{
    None = 0,
    Update = 1,
    Timeout = 2,
    Replaced = 3,
    IdentityReplaced = 4,
    Revoke = 5,
    Cancel = 6,
    Shutdown = 7,
    ImmediateChange = 8
}

/// <summary>
/// One Watch request parked in the registry. All identity and echo fields are
/// immutable; only the state machine field changes, through Interlocked
/// compare-exchange in the registry. A context has exactly one terminal: one
/// completion reason, at most one write, and exactly one writer release.
/// </summary>
public sealed class WatchV1PendingContext
{
    private readonly string _deviceId;
    private readonly string _clientWatchId;
    private readonly string _requestId;
    private readonly long _requestSeq;
    private readonly long _identityGeneration;
    private readonly long _registeredMonotonicMs;
    private readonly long _deadlineMonotonicMs;
    private readonly WatchV1Request _request;
    private readonly WatchV1Tuple _observedTuple;
    private readonly IWatchV1ResponseWriter _writer;

    private int _state;
    private int _terminalCount;
    private int _terminal;
    private bool _writeStarted;
    private long _writeGuardDeadlineMonotonicMs;

    internal WatchV1PendingContext(string deviceId, string clientWatchId, string requestId,
        long requestSeq, long identityGeneration, long registeredMonotonicMs, long deadlineMonotonicMs,
        WatchV1Request request, WatchV1Tuple observedTuple, IWatchV1ResponseWriter writer)
    {
        _deviceId = deviceId;
        _clientWatchId = clientWatchId;
        _requestId = requestId;
        _requestSeq = requestSeq;
        _identityGeneration = identityGeneration;
        _registeredMonotonicMs = registeredMonotonicMs;
        _deadlineMonotonicMs = deadlineMonotonicMs;
        _request = request;
        _observedTuple = observedTuple;
        _writer = writer;
    }

    public string DeviceId { get { return _deviceId; } }
    public string ClientWatchId { get { return _clientWatchId; } }
    public string RequestId { get { return _requestId; } }
    public long RequestSeq { get { return _requestSeq; } }
    public long IdentityGeneration { get { return _identityGeneration; } }
    public long RegisteredMonotonicMs { get { return _registeredMonotonicMs; } }
    public long DeadlineMonotonicMs { get { return _deadlineMonotonicMs; } }
    public WatchV1Request Request { get { return _request; } }
    public WatchV1Tuple ObservedTuple { get { return _observedTuple; } }
    public IWatchV1ResponseWriter Writer { get { return _writer; } }

    public WatchV1WatchState State
    {
        get { return (WatchV1WatchState)Thread.VolatileRead(ref _state); }
    }

    /// <summary>How many times a terminal was reached for this context: exactly 1.</summary>
    public int TerminalCount
    {
        get { return Thread.VolatileRead(ref _terminalCount); }
    }

    public WatchV1WatchTerminal Terminal
    {
        get { return (WatchV1WatchTerminal)Thread.VolatileRead(ref _terminal); }
    }

    public bool WriteStarted
    {
        get { return _writeStarted; }
    }

    internal long WriteGuardDeadlineMonotonicMs
    {
        get { return Thread.VolatileRead(ref _writeGuardDeadlineMonotonicMs); }
    }

    /// <summary>
    /// Atomically claim the unique completion right: Pending -> Completing.
    /// Exactly one caller wins; every loser must not touch the writer.
    /// </summary>
    internal bool TryBeginCompleting()
    {
        return Interlocked.CompareExchange(ref _state, (int)WatchV1WatchState.Completing,
            (int)WatchV1WatchState.Pending) == (int)WatchV1WatchState.Pending;
    }

    /// <summary>
    /// Land the single Completed terminal: Completing -> Completed. Guards
    /// against a misbehaving writer (double callback) and races the 35 s
    /// force close; exactly one of them lands.
    /// </summary>
    internal bool TryComplete()
    {
        return Interlocked.CompareExchange(ref _state, (int)WatchV1WatchState.Completed,
            (int)WatchV1WatchState.Completing) == (int)WatchV1WatchState.Completing;
    }

    /// <summary>Called by the completion winner only (CAS-guaranteed unique).</summary>
    internal void SetTerminal(WatchV1WatchTerminal terminal)
    {
        _terminal = (int)terminal;
        _terminalCount++;
    }

    internal void MarkWriteStarted()
    {
        _writeStarted = true;
    }

    internal void SetWriteGuardDeadline(long monotonicMs)
    {
        _writeGuardDeadlineMonotonicMs = monotonicMs;
    }
}

/// <summary>The outcome of one WatchV1Registry.TryRegister call.</summary>
public sealed class WatchV1RegisterResult
{
    private readonly bool _accepted;
    private readonly WatchV1PendingContext _context;
    private readonly WatchV1Response _response;
    private readonly int _status;
    private readonly string _errorCode;
    private readonly long _retryAfterMs;
    private readonly WatchV1PendingContext _replaced;
    private readonly bool _changedNewerRequestState;

    internal WatchV1RegisterResult(bool accepted, WatchV1PendingContext context, WatchV1Response response,
        int status, string errorCode, long retryAfterMs, WatchV1PendingContext replaced,
        bool changedNewerRequestState)
    {
        _accepted = accepted;
        _context = context;
        _response = response;
        _status = status;
        _errorCode = errorCode;
        _retryAfterMs = retryAfterMs;
        _replaced = replaced;
        _changedNewerRequestState = changedNewerRequestState;
    }

    /// <summary>True when this request holds (or held) the device watch slot.</summary>
    public bool Accepted { get { return _accepted; } }

    /// <summary>The new request's context; null when the request was rejected.</summary>
    public WatchV1PendingContext Context { get { return _context; } }

    /// <summary>The response written synchronously (immediate 200 or a rejection error).</summary>
    public WatchV1Response Response { get { return _response; } }

    /// <summary>0 when accepted; otherwise 400/403/409/429/503.</summary>
    public int Status { get { return _status; } }

    public string ErrorCode { get { return _errorCode; } }
    public long RetryAfterMs { get { return _retryAfterMs; } }

    /// <summary>The context this request replaced (it received the 409 watch_replaced / 409 stale_identity write).</summary>
    public WatchV1PendingContext Replaced { get { return _replaced; } }

    /// <summary>
    /// True only when this registration changed the state of the request that
    /// owned the device slot before the call (an accepted replacement). False
    /// for every rejection: an old 409 never changes the newer request.
    /// </summary>
    public bool ChangedNewerRequestState { get { return _changedNewerRequestState; } }
}

/// <summary>A snapshot of the registry counters (all low-cardinality).</summary>
public sealed class WatchV1RegistryMetrics
{
    public int PendingDevices;
    /// <summary>Final fix wave (spec 13): the age of the OLDEST parked pending (ms; 0 when none).</summary>
    public long PendingOldestAgeMs;
    public int InFlightWrites;
    public long Registered;
    public long ImmediateChanged;
    public long UpdateCompletions;
    public long TimeoutCompletions;
    public long ReplacedCompletions;
    public long IdentityReplacedCompletions;
    public long RevokeCompletions;
    public long CancelCompletions;
    public long ShutdownCompletions;
    public long WriteFailures;
    public long ForceClosedWrites;
    public long AbnormalReplacements;
    public long RejectedBadRequest;
    public long RejectedTimeoutRange;
    public long RejectedStale;
    public long RejectedOwner;
    public long RejectedOverloaded;
    public long RejectedReplacementRate;
    public long RejectedMaintenance;
    public long RejectedUnavailable;
    public long SchedulerCycles;
    public long SchedulerLagLastMs;
    public long SchedulerLagMaxMs;
    public long TerminalContexts;
}

/// <summary>
/// The bounded asynchronous Watch registry (spec 7.3/7.4). One instance per
/// server; it registers itself as an IWatchV1PublishObserver on the publisher.
/// </summary>
public sealed class WatchV1Registry : IWatchV1PublishObserver
{
    /// <summary>Spec 7.4: the global pending device bound.</summary>
    public const int MaxPendingDevices = 6000;

    /// <summary>Spec 7.4: the longest a pending context may live.</summary>
    public const long MaxPendingMs = 30000L;

    /// <summary>Spec 7.4: a terminal write is force-closed at the latest this long after completion started.</summary>
    public const long ForceCloseAfterMs = 35000L;

    /// <summary>Spec 7.4: abnormal replacements per device per rolling window.</summary>
    public const int AbnormalReplacementLimit = 12;
    public const long AbnormalReplacementWindowMs = 60000L;

    private const int SchedulerPeriodMs = 100;
    private const long ReplacementRetryAfterMs = 5000L;
    private const long OverloadedRetryAfterMs = 1000L;
    private const long MaintenanceRetryAfterMs = 1000L;

    private readonly WatchV1Publisher _publisher;
    private readonly IWatchV1ResponseSource _responses;
    private readonly IWatchV1MonotonicClock _clock;
    private readonly object _sync = new object();
    private readonly Dictionary<string, DeviceState> _devices =
        new Dictionary<string, DeviceState>(StringComparer.Ordinal);
    private readonly List<WatchV1PendingContext> _pendings = new List<WatchV1PendingContext>();
    private readonly List<WatchV1PendingContext> _completing = new List<WatchV1PendingContext>();

    private int _pendingDevices;
    private long _notifiedGeneration;
    private long _drainedGeneration;
    private bool _shutdown;
    private Timer _schedulerTimer;
    private int _timerBusy;

    // metrics (updated under _sync)
    private long _registered;
    private long _immediateChanged;
    private long _updateCompletions;
    private long _timeoutCompletions;
    private long _replacedCompletions;
    private long _identityReplacedCompletions;
    private long _revokeCompletions;
    private long _cancelCompletions;
    private long _shutdownCompletions;
    private long _writeFailures;
    private long _forceClosedWrites;
    private long _abnormalReplacements;
    private long _rejectedBadRequest;
    private long _rejectedTimeoutRange;
    private long _rejectedStale;
    private long _rejectedOwner;
    private long _rejectedOverloaded;
    private long _rejectedReplacementRate;
    private long _rejectedMaintenance;
    private long _rejectedUnavailable;
    private long _schedulerCycles;
    private long _schedulerLagLastMs;
    private long _schedulerLagMaxMs;
    private long _terminalContexts;

    public WatchV1Registry(WatchV1Publisher publisher, IWatchV1ResponseSource responses,
        IWatchV1MonotonicClock clock, bool startScheduler)
    {
        if (publisher == null) throw new ArgumentNullException("publisher");
        if (responses == null) throw new ArgumentNullException("responses");
        if (clock == null) throw new ArgumentNullException("clock");
        _publisher = publisher;
        _responses = responses;
        _clock = clock;
        publisher.RegisterObserver(this);
        if (startScheduler)
        {
            _schedulerTimer = new Timer(delegate(object state) { TimerTick(); }, null,
                SchedulerPeriodMs, SchedulerPeriodMs);
        }
    }

    public bool IsShutdown
    {
        get { lock (_sync) { return _shutdown; } }
    }

    /// <summary>Distinct devices with a pending watch (bounded by MaxPendingDevices).</summary>
    public int PendingCount
    {
        get { lock (_sync) { return _pendingDevices; } }
    }

    /// <summary>Contexts whose terminal write or close is still in flight.</summary>
    public int InFlightCount
    {
        get { lock (_sync) { return _completing.Count; } }
    }

    public WatchV1RegistryMetrics Metrics()
    {
        WatchV1RegistryMetrics metrics = new WatchV1RegistryMetrics();
        lock (_sync)
        {
            metrics.PendingDevices = _pendingDevices;
            // Final fix wave (spec 13): the age of the OLDEST parked pending (0 when none) - a
            // pending leak becomes visible in /api/watch/status without any device detail.
            if (_pendings.Count > 0)
            {
                long now = _clock.MonotonicMs;
                long oldest = 0;
                for (int i = 0; i < _pendings.Count; i++)
                {
                    long age = now - _pendings[i].RegisteredMonotonicMs;
                    if (age > oldest) oldest = age;
                }
                if (oldest < 0) oldest = 0;
                metrics.PendingOldestAgeMs = oldest;
            }
            metrics.InFlightWrites = _completing.Count;
            metrics.Registered = _registered;
            metrics.ImmediateChanged = _immediateChanged;
            metrics.UpdateCompletions = _updateCompletions;
            metrics.TimeoutCompletions = _timeoutCompletions;
            metrics.ReplacedCompletions = _replacedCompletions;
            metrics.IdentityReplacedCompletions = _identityReplacedCompletions;
            metrics.RevokeCompletions = _revokeCompletions;
            metrics.CancelCompletions = _cancelCompletions;
            metrics.ShutdownCompletions = _shutdownCompletions;
            metrics.WriteFailures = _writeFailures;
            metrics.ForceClosedWrites = _forceClosedWrites;
            metrics.AbnormalReplacements = _abnormalReplacements;
            metrics.RejectedBadRequest = _rejectedBadRequest;
            metrics.RejectedTimeoutRange = _rejectedTimeoutRange;
            metrics.RejectedStale = _rejectedStale;
            metrics.RejectedOwner = _rejectedOwner;
            metrics.RejectedOverloaded = _rejectedOverloaded;
            metrics.RejectedReplacementRate = _rejectedReplacementRate;
            metrics.RejectedMaintenance = _rejectedMaintenance;
            metrics.RejectedUnavailable = _rejectedUnavailable;
            metrics.SchedulerCycles = _schedulerCycles;
            metrics.SchedulerLagLastMs = _schedulerLagLastMs;
            metrics.SchedulerLagMaxMs = _schedulerLagMaxMs;
            metrics.TerminalContexts = _terminalContexts;
        }
        return metrics;
    }

    // --- publisher notification (runs INSIDE the publisher lock) -----------

    void IWatchV1PublishObserver.OnWatchV1Published(WatchV1PublishResult result)
    {
        Publish(result);
    }

    /// <summary>
    /// The non-blocking publisher -> registry notification. Called inside the
    /// publisher lock: it must not block, must not take any server or registry
    /// lock, and must not wake writer threads - so it only publishes the
    /// notified generation through Interlocked compare-exchange. The drain
    /// (AdvanceClock / the next registry entry) re-reads the publisher's
    /// current state, which is always at least as new as the notification, so
    /// per-device generation order is preserved and no wakeup can be missed.
    /// </summary>
    public void Publish(WatchV1PublishResult result)
    {
        if (result == null) throw new ArgumentNullException("result");
        long generation = result.Generation.Value;
        while (true)
        {
            long seen = Interlocked.Read(ref _notifiedGeneration);
            if (generation <= seen) return;
            if (Interlocked.CompareExchange(ref _notifiedGeneration, generation, seen) == seen) return;
        }
    }

    // --- registration --------------------------------------------------------

    /// <summary>
    /// Admit one authenticated Watch request. The request must already be
    /// admitted by the Task 2 store and (for identity changes) rebound in the
    /// publisher by the caller. Depending on ownership, bounds, and the tuple
    /// comparison, the outcome is: a parked pending, an immediate 200 Changed
    /// write, a replacement (the previous pending receives the 409
    /// watch_replaced / 409 stale_identity write), or a written rejection. The
    /// request's writer always receives exactly one BeginWrite and one
    /// Dispose across its lifetime; a parked pending receives them later, at
    /// its terminal.
    /// </summary>
    public WatchV1RegisterResult TryRegister(WatchV1Request request, IWatchV1ResponseWriter writer)
    {
        if (request == null) throw new ArgumentNullException("request");
        if (writer == null) throw new ArgumentNullException("writer");

        // Transport validation failures are written errors, not exceptions:
        // Task 6 pre-validates the same fields, the registry fails closed.
        if (!WatchV1Ids.ValidIdentifier(request.DeviceId) ||
            !WatchV1Ids.ValidHex32(request.ClientWatchId) ||
            !WatchV1Ids.ValidHex32(request.RequestId) ||
            request.RequestSeq < 0L)
        {
            return Reject(request, writer, 400, "bad_request", 0L, ref _rejectedBadRequest);
        }
        if (request.TimeoutMs < 1L || request.TimeoutMs > MaxPendingMs)
        {
            return Reject(request, writer, 400, "timeout_out_of_range", 0L, ref _rejectedTimeoutRange);
        }

        long now = _clock.MonotonicMs;
        RegisterDecision decision = new RegisterDecision();
        List<PendingWrite> writes = new List<PendingWrite>();
        lock (_sync)
        {
            if (_shutdown)
            {
                decision.RejectStatus = 503;
                decision.RejectCode = "maintenance";
                decision.RejectRetryAfterMs = MaintenanceRetryAfterMs;
                _rejectedMaintenance++;
            }
            else
            {
                // Opportunistic fixed drain: a publisher notification that
                // arrived while nobody advanced the clock is served here too.
                DrainNotificationsLocked(now, writes);
                DecideRegistrationLocked(request, writer, now, decision, writes);
            }
        }

        // Every write and every response build happens outside the registry
        // lock: the winners already own their contexts.
        if (decision.ReplacedContext != null)
        {
            WatchV1Response replacedResponse = decision.ReplacedContext.Terminal == WatchV1WatchTerminal.Replaced
                ? _responses.BuildError(decision.ReplacedContext.Request, 409, "watch_replaced", 0L)
                : _responses.BuildError(decision.ReplacedContext.Request, 409, "stale_identity", 0L);
            StartWrite(decision.ReplacedContext, replacedResponse);
        }
        if (decision.ImmediateTuple != null)
        {
            // 200 Changed: either the tuple already differed at registration,
            // or the same-lock re-confirmation caught a missed wakeup.
            decision.ImmediateResponse = _responses.BuildChanged(decision.Context.Request, decision.ImmediateTuple);
            StartWrite(decision.Context, decision.ImmediateResponse);
        }
        StartCollectedWrites(writes);

        if (decision.RejectStatus != 0)
        {
            WatchV1Response response = _responses.BuildError(request, decision.RejectStatus,
                decision.RejectCode, decision.RejectRetryAfterMs);
            WriteRejection(writer, response);
            return new WatchV1RegisterResult(false, null, response, decision.RejectStatus,
                decision.RejectCode, decision.RejectRetryAfterMs, decision.ReplacedContext,
                decision.ChangedNewerRequestState);
        }
        return new WatchV1RegisterResult(true, decision.Context, decision.ImmediateResponse, 0, "", 0L,
            decision.ReplacedContext, decision.ChangedNewerRequestState);
    }

    /// <summary>
    /// The whole registration decision, under the registry lock only. Every
    /// completion claim (Pending -> Completing), index change, and bound check
    /// happens here atomically; only the response build and the write start
    /// stay outside.
    /// </summary>
    private void DecideRegistrationLocked(WatchV1Request request, IWatchV1ResponseWriter writer,
        long now, RegisterDecision decision, List<PendingWrite> writes)
    {
        DeviceState device = GetDeviceState(request.DeviceId);
        if (device.Revoking)
        {
            // Fix round 1 (I3): the revocation has started but the durable tombstone has not
            // committed - no new 200 registration may start (the revoke cancel owns the device).
            // A signed 503 maintenance: signing device_revoked before the durable commit would
            // make the client write a revoked baseline for a revocation that may still fail.
            decision.RejectStatus = 503;
            decision.RejectCode = "maintenance";
            decision.RejectRetryAfterMs = MaintenanceRetryAfterMs;
            _rejectedMaintenance++;
            return;
        }
        WatchV1PendingContext old = device.Pending;

        WatchV1PendingContext replaced = null;
        WatchV1WatchTerminal replacedTerminal = WatchV1WatchTerminal.None;

        if (old != null)
        {
            if (old.ClientWatchId == request.ClientWatchId)
            {
                if (request.RequestSeq <= old.RequestSeq)
                {
                    // Older or equal sequence from the same owner: the newer
                    // request keeps the slot, completely untouched.
                    decision.RejectStatus = 409;
                    decision.RejectCode = "stale_request";
                    decision.RejectRetryAfterMs = 0L;
                    _rejectedStale++;
                    return;
                }
                if (!WithinReplacementQuotaLocked(device, now))
                {
                    // 13th abnormal replacement within the rolling minute:
                    // the pending owner keeps the slot.
                    decision.RejectStatus = 429;
                    decision.RejectCode = "replacement_rate";
                    decision.RejectRetryAfterMs = ReplacementRetryAfterMs;
                    _rejectedReplacementRate++;
                    return;
                }
                // Same owner, strictly newer sequence: one atomic replacement.
                replaced = old;
                replacedTerminal = WatchV1WatchTerminal.Replaced;
            }
            else if (request.IdentityGeneration > old.IdentityGeneration)
            {
                // Only a legal higher identityGeneration rebind may cancel the
                // previous identity's watch (Task 6 performed the rebind).
                if (!WithinReplacementQuotaLocked(device, now))
                {
                    decision.RejectStatus = 429;
                    decision.RejectCode = "replacement_rate";
                    decision.RejectRetryAfterMs = ReplacementRetryAfterMs;
                    _rejectedReplacementRate++;
                    return;
                }
                replaced = old;
                replacedTerminal = WatchV1WatchTerminal.IdentityReplaced;
            }
            else
            {
                // A different owner without a legal rebind: the pending stays
                // with its owner until completion or deadline.
                decision.RejectStatus = 409;
                decision.RejectCode = "watch_owned";
                decision.RejectRetryAfterMs = 0L;
                _rejectedOwner++;
                return;
            }
        }
        else if (_pendingDevices >= MaxPendingDevices)
        {
            // The 6001st distinct device: rejected without evicting anyone.
            decision.RejectStatus = 429;
            decision.RejectCode = "overloaded";
            decision.RejectRetryAfterMs = OverloadedRetryAfterMs;
            _rejectedOverloaded++;
            return;
        }

        if (replaced != null)
        {
            // Claim the previous context's completion right. Every Pending ->
            // Completing transition happens under _sync, so this always wins
            // here; the winner leaves the index before its write starts.
            if (replaced.TryBeginCompleting())
            {
                replaced.SetTerminal(replacedTerminal);
                RemoveFromIndexLocked(replaced);
                StampAbnormalReplacementLocked(device, now);
                decision.ReplacedContext = replaced;
                decision.ChangedNewerRequestState = true;
                if (replacedTerminal == WatchV1WatchTerminal.Replaced) _replacedCompletions++;
                else _identityReplacedCompletions++;
                replaced.SetWriteGuardDeadline(now + ForceCloseAfterMs);
                _completing.Add(replaced);
            }
            // A lost race cannot happen here (single lock); if it ever did,
            // the slot is simply free and this registers as a fresh watch.
        }

        // The tuple comparison against the current immutable generation.
        WatchV1EffectiveTuple current = _publisher.LookupEffective(request.DeviceId);
        if (current == null)
        {
            // The device has no effective tuple (unbound, or the publisher is
            // not recovered): fail closed, never park a pending.
            decision.RejectStatus = 503;
            decision.RejectCode = "unavailable";
            decision.RejectRetryAfterMs = 0L;
            _rejectedUnavailable++;
            return;
        }

        WatchV1PendingContext newContext = new WatchV1PendingContext(request.DeviceId,
            request.ClientWatchId, request.RequestId, request.RequestSeq, request.IdentityGeneration,
            now, now + request.TimeoutMs, request, CopyTuple(request.Tuple), writer);
        decision.Context = newContext;
        _registered++;

        if (TupleDiffers(current, newContext.ObservedTuple))
        {
            // Tuple differs: immediate 200 Changed, never a pending.
            newContext.TryBeginCompleting();
            newContext.SetTerminal(WatchV1WatchTerminal.ImmediateChange);
            newContext.SetWriteGuardDeadline(now + ForceCloseAfterMs);
            _completing.Add(newContext);
            _immediateChanged++;
            decision.ImmediateTuple = current;
            return;
        }

        // Tuple identical: park the pending and index it.
        device.Pending = newContext;
        _pendings.Add(newContext);
        _pendingDevices++;

        // Same-lock re-confirmation: a mutation that committed between the
        // comparison and the registration is caught here (or by the next
        // drain) - no missed wakeup.
        WatchV1EffectiveTuple recheck = _publisher.LookupEffective(request.DeviceId);
        if (recheck != null && TupleDiffers(recheck, newContext.ObservedTuple))
        {
            if (newContext.TryBeginCompleting())
            {
                newContext.SetTerminal(WatchV1WatchTerminal.Update);
                RemoveFromIndexLocked(newContext);
                newContext.SetWriteGuardDeadline(now + ForceCloseAfterMs);
                _completing.Add(newContext);
                _updateCompletions++;
                decision.ImmediateTuple = recheck;
            }
        }
    }

    /// <summary>
    /// Cancel every pending of one device: revocation (a response is written,
    /// e.g. the signed 403 device_revoked) or a client disconnect (the pending
    /// is closed without a response). Returns how many pendings were cancelled.
    /// </summary>
    public int CancelDevice(string deviceId, WatchV1Response response)
    {
        if (deviceId == null) throw new ArgumentNullException("deviceId");
        long now = _clock.MonotonicMs;
        WatchV1PendingContext pending;
        bool abortClose = false;
        lock (_sync)
        {
            DeviceState device;
            if (!_devices.TryGetValue(deviceId, out device) || device == null || device.Pending == null)
                return 0;
            pending = device.Pending;
            if (!pending.TryBeginCompleting())
                return 0; // lost to update/timeout/replacement/shutdown: nothing to do
            pending.SetTerminal(response == null ? WatchV1WatchTerminal.Cancel : WatchV1WatchTerminal.Revoke);
            RemoveFromIndexLocked(pending);
            if (response == null) _cancelCompletions++;
            else _revokeCompletions++;
            abortClose = response == null;
            if (!abortClose)
            {
                // The revoked write is a terminal write like every other one: it
                // carries the 35 s guard deadline and rides the in-flight list,
                // so a writer that never calls back is force-closed exactly once.
                pending.SetWriteGuardDeadline(now + ForceCloseAfterMs);
                _completing.Add(pending);
            }
        }
        if (abortClose)
        {
            CloseWithoutResponse(pending);
        }
        else
        {
            StartWrite(pending, response);
        }
        return 1;
    }

    /// <summary>
    /// Task 6 revocation helper: cancel the device's pending with the signed 403
    /// device_revoked built from the pending's own request (spec 5.3), so the response
    /// echoes the parked request's correlation values and is signed by that writer.
    /// </summary>
    public int CancelDeviceRevoked(string deviceId)
    {
        if (deviceId == null) throw new ArgumentNullException("deviceId");
        long now = _clock.MonotonicMs;
        WatchV1PendingContext pending;
        lock (_sync)
        {
            DeviceState device;
            if (!_devices.TryGetValue(deviceId, out device) || device == null || device.Pending == null)
                return 0;
            pending = device.Pending;
            if (!pending.TryBeginCompleting())
                return 0; // lost to update/timeout/replacement/shutdown: nothing to do
            pending.SetTerminal(WatchV1WatchTerminal.Revoke);
            RemoveFromIndexLocked(pending);
            _revokeCompletions++;
            pending.SetWriteGuardDeadline(now + ForceCloseAfterMs);
            _completing.Add(pending);
        }
        WatchV1Response response = _responses.BuildError(pending.Request, 403, "device_revoked", 0L);
        StartWrite(pending, response);
        return 1;
    }

    /// <summary>
    /// Final fix wave (final review Important 1): cancel the device's pending with a signed 409
    /// stale_identity built from the PENDING'S OWN request, path and correlation values - exactly
    /// like CancelDeviceRevoked. The pending's client validates every response against its own
    /// requestId/nonce/clientWatchId/path, so a rebind-correlated 409 (the old
    /// CancelDevice(deviceId, BuildError(rebindRequest, ...)) shape) failed the pending's own
    /// verification; the pending's own correlation makes the cancellation verifiable for it.
    /// Called by the rebind flow BEFORE the rebind mutation (spec 5.3: the old identity's pending
    /// is cancelled first), so the pending never completes with a 200 raced through the wake.
    /// </summary>
    public int CancelDeviceStale(string deviceId)
    {
        if (deviceId == null) throw new ArgumentNullException("deviceId");
        long now = _clock.MonotonicMs;
        WatchV1PendingContext pending;
        lock (_sync)
        {
            DeviceState device;
            if (!_devices.TryGetValue(deviceId, out device) || device == null || device.Pending == null)
                return 0;
            pending = device.Pending;
            if (!pending.TryBeginCompleting())
                return 0; // lost to update/timeout/replacement/shutdown: nothing to do
            pending.SetTerminal(WatchV1WatchTerminal.Revoke);
            RemoveFromIndexLocked(pending);
            _revokeCompletions++;
            pending.SetWriteGuardDeadline(now + ForceCloseAfterMs);
            _completing.Add(pending);
        }
        WatchV1Response response = _responses.BuildError(pending.Request, 409, "stale_identity", 0L);
        StartWrite(pending, response);
        return 1;
    }

    /// <summary>
    /// Stop admission immediately and close every pending context with a
    /// bounded sweep (abort + release, no responses). Idempotent.
    /// </summary>
    public void Shutdown()
    {
        Timer timer = _schedulerTimer;
        _schedulerTimer = null;
        if (timer != null)
        {
            try { timer.Dispose(); }
            catch (Exception) { }
        }
        List<WatchV1PendingContext> pendings = new List<WatchV1PendingContext>();
        lock (_sync)
        {
            _shutdown = true;
            for (int i = 0; i < _pendings.Count; i++)
            {
                WatchV1PendingContext pending = _pendings[i];
                if (!pending.TryBeginCompleting()) continue; // lost to a racing terminal
                pending.SetTerminal(WatchV1WatchTerminal.Shutdown);
                _shutdownCompletions++;
                pendings.Add(pending);
            }
            _pendings.Clear();
            foreach (KeyValuePair<string, DeviceState> pair in _devices)
            {
                if (pair.Value != null && pair.Value.Pending != null)
                {
                    pair.Value.Pending = null;
                    if (_pendingDevices > 0) _pendingDevices--;
                }
            }
        }
        for (int i = 0; i < pendings.Count; i++) CloseWithoutResponse(pendings[i]);
    }

    /// <summary>
    /// True while the device's revocation has STARTED but the durable tombstone has not committed
    /// (fix round 1 I3): RevokeDevice raises this flag FIRST; from that moment no new 200/204
    /// write may START for the device - every new TryRegister is rejected (503 maintenance) and
    /// every parked pending is HELD (the revoke cancel owns its terminal). The direct version and
    /// full-policy endpoints answer the same way through the HTTP service.
    /// </summary>
    public bool IsRevoking(string deviceId)
    {
        if (deviceId == null) return false;
        lock (_sync)
        {
            DeviceState device;
            if (!_devices.TryGetValue(deviceId, out device) || device == null) return false;
            return device.Revoking;
        }
    }

    /// <summary>
    /// Raise the per-device REVOKING flag (fix round 1 I3, spec 5.3: 吊销先于新 200 写回). Returns
    /// true when this call raised it; false when another revocation is already in flight for the
    /// device. A FAILED durable tombstone KEEPS the flag set - conservative: the device stays
    /// closed until the process restarts (the flag is in-memory) or an explicit EndRevoke.
    /// </summary>
    public bool BeginRevoke(string deviceId)
    {
        if (deviceId == null) throw new ArgumentNullException("deviceId");
        lock (_sync)
        {
            DeviceState device = GetDeviceState(deviceId);
            if (device.Revoking) return false;
            device.Revoking = true;
            return true;
        }
    }

    /// <summary>
    /// End the revoking window: after the durable tombstone committed and the pending was
    /// cancelled with the signed 403 device_revoked, the flag clears and the admission-level
    /// device_revoked owns every later request.
    /// </summary>
    public void EndRevoke(string deviceId)
    {
        if (deviceId == null) throw new ArgumentNullException("deviceId");
        lock (_sync)
        {
            DeviceState device;
            if (!_devices.TryGetValue(deviceId, out device) || device == null) return;
            device.Revoking = false;
        }
    }

    /// <summary>
    /// One scheduler cycle: fire the expired deadlines, drain the publisher
    /// notifications, force-close terminals stuck past the 35 s bound, evict
    /// stale device states, and record the scheduler lag. Called by the
    /// internal fixed timer (single-flight), by tests, and by any registry
    /// entry that wants to serve a notification promptly.
    /// </summary>
    public void AdvanceClock()
    {
        long now = _clock.MonotonicMs;
        List<PendingWrite> writes = new List<PendingWrite>();
        List<WatchV1PendingContext> forced = new List<WatchV1PendingContext>();
        lock (_sync)
        {
            _schedulerCycles++;
            DrainNotificationsLocked(now, writes);
            SweepDeadlinesLocked(now, writes);
            SweepStuckWritesLocked(now, forced);
            EvictStaleDevicesLocked(now);
            RecordSchedulerLagLocked(now);
        }
        for (int i = 0; i < forced.Count; i++)
        {
            WatchV1PendingContext pending = forced[i];
            try { pending.Writer.Abort(); }
            catch (Exception) { }
            try { pending.Writer.Dispose(); }
            catch (Exception) { }
        }
        StartCollectedWrites(writes);
    }

    // --- internals -----------------------------------------------------------

    private void TimerTick()
    {
        // Fixed small-set scheduler: one timer callback at a time (the gate
        // collapses overlaps); every waiter is served by this callback or by
        // any registry caller - never by a per-waiter thread or task.
        if (Interlocked.CompareExchange(ref _timerBusy, 1, 0) != 0) return;
        try { AdvanceClock(); }
        catch (Exception) { }
        finally
        {
            Interlocked.Exchange(ref _timerBusy, 0);
        }
    }

    /// <summary>
    /// Complete every pending whose tuple changed in a notified generation.
    /// Runs under _sync only (never under the publisher lock); the read-back
    /// into the publisher takes the publisher lock while holding _sync - the
    /// only allowed order, because the publisher never takes _sync.
    /// </summary>
    private void DrainNotificationsLocked(long now, List<PendingWrite> writes)
    {
        long latest = Interlocked.Read(ref _notifiedGeneration);
        if (latest == _drainedGeneration) return;
        _drainedGeneration = latest;
        if (_pendings.Count == 0) return;
        for (int i = _pendings.Count - 1; i >= 0; i--)
        {
            WatchV1PendingContext pending = _pendings[i];
            // Fix round 1 (I3): a revoking device's pending is HELD - no new 200/204 write may
            // start; the revoke cancel delivers the signed 403 through the pending's own writer.
            if (IsRevokingLocked(pending.DeviceId)) continue;
            WatchV1EffectiveTuple current = _publisher.LookupEffective(pending.DeviceId);
            if (current == null || !TupleDiffers(current, pending.ObservedTuple)) continue;
            if (!pending.TryBeginCompleting()) continue;
            pending.SetTerminal(WatchV1WatchTerminal.Update);
            RemovePendingAtLocked(i);
            RemoveDeviceSlotLocked(pending);
            pending.SetWriteGuardDeadline(now + ForceCloseAfterMs);
            _completing.Add(pending);
            _updateCompletions++;
            writes.Add(new PendingWrite(pending, current, true));
        }
    }

    /// <summary>Fire every deadline that has passed on the monotonic clock.</summary>
    private void SweepDeadlinesLocked(long now, List<PendingWrite> writes)
    {
        for (int i = _pendings.Count - 1; i >= 0; i--)
        {
            WatchV1PendingContext pending = _pendings[i];
            // Fix round 1 (I3): a revoking device's pending is HELD past its own deadline - no
            // 200/204 write may start while the durable tombstone is committing.
            if (IsRevokingLocked(pending.DeviceId)) continue;
            if (now < pending.DeadlineMonotonicMs) continue;
            if (!pending.TryBeginCompleting()) continue;
            pending.SetTerminal(WatchV1WatchTerminal.Timeout);
            RemovePendingAtLocked(i);
            RemoveDeviceSlotLocked(pending);
            pending.SetWriteGuardDeadline(now + ForceCloseAfterMs);
            _completing.Add(pending);
            _timeoutCompletions++;
            WatchV1EffectiveTuple current = _publisher.LookupEffective(pending.DeviceId);
            if (current == null)
            {
                // The device lost its effective tuple while pending: the
                // deadline completes with a signed unavailable error.
                writes.Add(new PendingWrite(pending, null, false));
            }
            else if (TupleDiffers(current, pending.ObservedTuple))
            {
                // The tuple changed while the pending waited: a 200, never a
                // 204 for a changed tuple.
                writes.Add(new PendingWrite(pending, current, true));
            }
            else
            {
                // 204 Unchanged: identity binding and tuple still identical.
                writes.Add(new PendingWrite(pending, current, false));
            }
        }
    }

    /// <summary>
    /// Force-close terminals stuck in Completing past the 35 s bound (runtimes
    /// without a disconnect callback may keep an aborted response, never
    /// longer). The collected contexts are aborted and released outside _sync.
    /// </summary>
    private void SweepStuckWritesLocked(long now, List<WatchV1PendingContext> forced)
    {
        for (int i = _completing.Count - 1; i >= 0; i--)
        {
            WatchV1PendingContext pending = _completing[i];
            if (now < pending.WriteGuardDeadlineMonotonicMs) continue;
            if (!pending.TryComplete()) continue;
            _completing.RemoveAt(i);
            _forceClosedWrites++;
            _terminalContexts++;
            forced.Add(pending);
        }
    }

    private void EvictStaleDevicesLocked(long now)
    {
        if (_devices.Count == 0) return;
        List<string> stale = null;
        foreach (KeyValuePair<string, DeviceState> pair in _devices)
        {
            DeviceState device = pair.Value;
            if (device == null || device.Pending != null) continue;
            bool recent = false;
            for (int i = 0; i < device.AbnormalReplacements.Count; i++)
            {
                if (now - device.AbnormalReplacements[i] < AbnormalReplacementWindowMs)
                {
                    recent = true;
                    break;
                }
            }
            if (recent) continue;
            if (stale == null) stale = new List<string>();
            stale.Add(pair.Key);
        }
        if (stale == null) return;
        for (int i = 0; i < stale.Count; i++) _devices.Remove(stale[i]);
    }

    private void RecordSchedulerLagLocked(long now)
    {
        long earliest = long.MaxValue;
        for (int i = 0; i < _pendings.Count; i++)
        {
            if (_pendings[i].DeadlineMonotonicMs < earliest) earliest = _pendings[i].DeadlineMonotonicMs;
        }
        long lag = earliest == long.MaxValue ? 0L : (now > earliest ? now - earliest : 0L);
        _schedulerLagLastMs = lag;
        if (lag > _schedulerLagMaxMs) _schedulerLagMaxMs = lag;
    }

    private void StartCollectedWrites(List<PendingWrite> writes)
    {
        for (int i = 0; i < writes.Count; i++)
        {
            WatchV1PendingContext pending = writes[i].Context;
            WatchV1Response response;
            if (writes[i].Current == null)
            {
                response = _responses.BuildError(pending.Request, 503, "unavailable", 0L);
            }
            else if (writes[i].Changed)
            {
                response = _responses.BuildChanged(pending.Request, writes[i].Current);
            }
            else
            {
                response = _responses.BuildUnchanged(pending.Request, writes[i].Current);
            }
            StartWrite(pending, response);
        }
    }

    /// <summary>
    /// Start the single terminal write of a completion winner (outside the
    /// registry lock). The winner owns the context; a synchronous throw from
    /// BeginWrite is treated as the write failure it reports.
    /// </summary>
    private void StartWrite(WatchV1PendingContext pending, WatchV1Response response)
    {
        pending.MarkWriteStarted();
        try
        {
            pending.Writer.BeginWrite(response, delegate(Exception error)
            {
                OnWriteFinished(pending, error);
            });
        }
        catch (Exception ex)
        {
            OnWriteFinished(pending, ex);
        }
    }

    private void OnWriteFinished(WatchV1PendingContext pending, Exception error)
    {
        if (!pending.TryComplete()) return; // double callback or already force-closed
        lock (_sync)
        {
            int index = _completing.IndexOf(pending);
            if (index >= 0) _completing.RemoveAt(index);
            if (error != null) _writeFailures++;
            _terminalContexts++;
        }
        try { pending.Writer.Dispose(); }
        catch (Exception) { }
    }

    private void CloseWithoutResponse(WatchV1PendingContext pending)
    {
        // Terminal close (cancel without a response, shutdown): exactly one
        // abort + release, no write. The caller won Pending -> Completing.
        pending.TryComplete();
        lock (_sync)
        {
            int index = _completing.IndexOf(pending);
            if (index >= 0) _completing.RemoveAt(index);
            _terminalContexts++;
        }
        try { pending.Writer.Abort(); }
        catch (Exception) { }
        try { pending.Writer.Dispose(); }
        catch (Exception) { }
    }

    // --- rejection and index helpers ----------------------------------------

    private WatchV1RegisterResult Reject(WatchV1Request request, IWatchV1ResponseWriter writer,
        int status, string errorCode, long retryAfterMs, ref long counter)
    {
        lock (_sync)
        {
            counter++;
        }
        WatchV1Response response = _responses.BuildError(request, status, errorCode, retryAfterMs);
        WriteRejection(writer, response);
        return new WatchV1RegisterResult(false, null, response, status, errorCode, retryAfterMs, null, false);
    }

    /// <summary>One write + one release for a rejected request (outside _sync).</summary>
    private void WriteRejection(IWatchV1ResponseWriter writer, WatchV1Response response)
    {
        try
        {
            writer.BeginWrite(response, delegate(Exception error)
            {
                try { writer.Dispose(); }
                catch (Exception) { }
            });
        }
        catch (Exception)
        {
            try { writer.Dispose(); }
            catch (Exception) { }
        }
    }

    private DeviceState GetDeviceState(string deviceId)
    {
        DeviceState device;
        if (!_devices.TryGetValue(deviceId, out device) || device == null)
        {
            device = new DeviceState();
            _devices[deviceId] = device;
        }
        return device;
    }

    /// <summary>The revoking check under _sync (fix round 1 I3).</summary>
    private bool IsRevokingLocked(string deviceId)
    {
        DeviceState device;
        if (!_devices.TryGetValue(deviceId, out device) || device == null) return false;
        return device.Revoking;
    }

    private bool WithinReplacementQuotaLocked(DeviceState device, long now)
    {
        PruneReplacementWindowLocked(device, now);
        return device.AbnormalReplacements.Count < AbnormalReplacementLimit;
    }

    private void StampAbnormalReplacementLocked(DeviceState device, long now)
    {
        device.AbnormalReplacements.Add(now);
        _abnormalReplacements++;
    }

    private void PruneReplacementWindowLocked(DeviceState device, long now)
    {
        List<long> stamps = device.AbnormalReplacements;
        int keep = 0;
        for (int i = 0; i < stamps.Count; i++)
        {
            if (now - stamps[i] < AbnormalReplacementWindowMs)
            {
                stamps[keep] = stamps[i];
                keep++;
            }
        }
        if (keep != stamps.Count) stamps.RemoveRange(keep, stamps.Count - keep);
    }

    private void RemoveFromIndexLocked(WatchV1PendingContext pending)
    {
        int index = _pendings.IndexOf(pending);
        if (index >= 0)
        {
            _pendings[index] = _pendings[_pendings.Count - 1];
            _pendings.RemoveAt(_pendings.Count - 1);
        }
        RemoveDeviceSlotLocked(pending);
    }

    private void RemoveDeviceSlotLocked(WatchV1PendingContext pending)
    {
        DeviceState device;
        if (!_devices.TryGetValue(pending.DeviceId, out device) || device == null) return;
        if (device.Pending == pending)
        {
            device.Pending = null;
            if (_pendingDevices > 0) _pendingDevices--;
        }
    }

    private void RemovePendingAtLocked(int index)
    {
        // Swap-remove: _pendings is never order-sensitive (the drain always
        // reads the publisher's current state, so per-device generation order
        // does not depend on list order).
        _pendings[index] = _pendings[_pendings.Count - 1];
        _pendings.RemoveAt(_pendings.Count - 1);
    }

    private static bool TupleDiffers(WatchV1EffectiveTuple current, WatchV1Tuple observed)
    {
        return current.PolicyId != observed.PolicyId || current.EffectiveRev != observed.EffectiveRev
            || current.EffectiveHash != observed.EffectiveHash;
    }

    private static WatchV1Tuple CopyTuple(WatchV1Tuple tuple)
    {
        WatchV1Tuple copy = new WatchV1Tuple();
        if (tuple != null)
        {
            copy.PolicyId = tuple.PolicyId;
            copy.EffectiveRev = tuple.EffectiveRev;
            copy.EffectiveHash = tuple.EffectiveHash;
        }
        return copy;
    }

    // --- internal state ------------------------------------------------------

    private sealed class DeviceState
    {
        public WatchV1PendingContext Pending;
        public bool Revoking;   // fix round 1 I3: the revocation started, the tombstone has not committed
        public readonly List<long> AbnormalReplacements = new List<long>();
    }

    private sealed class PendingWrite
    {
        public readonly WatchV1PendingContext Context;
        public readonly WatchV1EffectiveTuple Current; // null: unavailable error
        public readonly bool Changed;

        public PendingWrite(WatchV1PendingContext context, WatchV1EffectiveTuple current, bool changed)
        {
            Context = context;
            Current = current;
            Changed = changed;
        }
    }

    private sealed class RegisterDecision
    {
        public WatchV1PendingContext Context;
        public WatchV1PendingContext ReplacedContext;
        public WatchV1EffectiveTuple ImmediateTuple; // null: parked pending
        public WatchV1Response ImmediateResponse;
        public int RejectStatus;
        public string RejectCode;
        public long RejectRetryAfterMs;
        public bool ChangedNewerRequestState;
    }
}
