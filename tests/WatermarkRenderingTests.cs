using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Text;
using NetGuard.Watermark;

internal static class WatermarkRenderingTests
{
    private delegate void TestDelegate();
    private delegate void ExceptionDelegate();

    private sealed class TestEntry
    {
        public readonly string Name;
        public readonly TestDelegate Body;

        public TestEntry(string name, TestDelegate body)
        {
            Name = name;
            Body = body;
        }
    }

    private static readonly TestEntry[] Tests = new TestEntry[]
    {
        new TestEntry("Topology_SameBoundsEnumerationReorderKeepsSnapshotAndSignature", Topology_SameBoundsEnumerationReorderKeepsSnapshotAndSignature),
        new TestEntry("Topology_NegativeOriginUsesOnlyVirtualOriginTranslation", Topology_NegativeOriginUsesOnlyVirtualOriginTranslation),
        new TestEntry("Topology_EmptyAndOverflowKeepLastPresentableSnapshot", Topology_EmptyAndOverflowKeepLastPresentableSnapshot),
        new TestEntry("Topology_DeduplicatesIdenticalKeysButKeepsMirroredNames", Topology_DeduplicatesIdenticalKeysButKeepsMirroredNames),
        new TestEntry("MonitorKey_LengthPrefixAndCaseSemantics", MonitorKey_LengthPrefixAndCaseSemantics),
        new TestEntry("Bucket_FallbackToTrustedInSameBucketDoesNotChangeFrameSignature", Bucket_FallbackToTrustedInSameBucketDoesNotChangeFrameSignature),
        new TestEntry("Bucket_LastKnownGoodAndPrunePreservePerMonitorState", Bucket_LastKnownGoodAndPrunePreservePerMonitorState),
        new TestEntry("RenderSignatures_PeriodOmitsMonitorIdentityAndFrameOmitsDiagnostics", RenderSignatures_PeriodOmitsMonitorIdentityAndFrameOmitsDiagnostics),
        new TestEntry("Sample_UniformBlackAndWhiteAreTrustedInActualNonBlock", Sample_UniformBlackAndWhiteAreTrustedInActualNonBlock),
        new TestEntry("Sample_NonBlockBlockNonBlockDuringCaptureIsRejected", Sample_NonBlockBlockNonBlockDuringCaptureIsRejected),
        new TestEntry("Sample_RequestedAuditWithFailedClearIsUntrusted", Sample_RequestedAuditWithFailedClearIsUntrusted),
        new TestEntry("Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned", Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned),
        new TestEntry("Sample_OneMonitorFailureDoesNotPoisonAnother", Sample_OneMonitorFailureDoesNotPoisonAnother),
        new TestEntry("Sample_BlockEntryRetainsLastKnownGoodAndExitReenablesSampling", Sample_BlockEntryRetainsLastKnownGoodAndExitReenablesSampling),
        new TestEntry("Sample_NonInteractiveAndCaptureFailureAreRejected", Sample_NonInteractiveAndCaptureFailureAreRejected),
        new TestEntry("Sample_UnchangedBucketUpdatesProvenanceWithoutRedraw", Sample_UnchangedBucketUpdatesProvenanceWithoutRedraw),
        new TestEntry("Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge", Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge)
    };

    private static TopologySnapshot OneMonitorTopology(MonitorKey key)
    {
        return TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { key }), 1L);
    }

    private sealed class FakeCapture
    {
        public bool Succeeds;
        public int Luminance;
        public string Error;
        public Action DuringCapture;
    }

    private sealed class FakeMonitorPixelSampler : IMonitorPixelSampler, IDisposable
    {
        private readonly Dictionary<string, FakeCapture> _responses =
            new Dictionary<string, FakeCapture>(StringComparer.OrdinalIgnoreCase);
        private FakeCapture _defaultResponse;

        public readonly List<MonitorKey> Calls = new List<MonitorKey>();
        public readonly List<Bitmap> Bitmaps = new List<Bitmap>();
        public readonly List<string> Logs = new List<string>();
        public int AffinityClearCount = 0;
        public bool Disposed;

        public int Count { get { return Calls.Count; } }

        public void Respond(MonitorKey key, int luminance)
        {
            RespondWithAction(key, luminance, null);
        }

        public void RespondWithAction(MonitorKey key, int luminance, Action duringCapture)
        {
            _responses[key.DeviceName] = new FakeCapture
            {
                Succeeds = true,
                Luminance = luminance,
                Error = "",
                DuringCapture = duringCapture
            };
        }

        public void Fail(MonitorKey key, string error)
        {
            _responses[key.DeviceName] = new FakeCapture
            {
                Succeeds = false,
                Luminance = 0,
                Error = error,
                DuringCapture = null
            };
        }

        public void RespondToAny(int luminance)
        {
            _defaultResponse = new FakeCapture
            {
                Succeeds = true,
                Luminance = luminance,
                Error = "",
                DuringCapture = null
            };
        }

        public bool TryCapture(MonitorKey monitor, Bitmap reusable128x72,
            out int medianLuminance, out string error)
        {
            Calls.Add(monitor);
            Bitmaps.Add(reusable128x72);
            FakeCapture response;
            if (!_responses.TryGetValue(monitor.DeviceName, out response)) response = _defaultResponse;
            if (response == null)
            {
                medianLuminance = 0;
                error = "unexpected capture";
                Logs.Add(error);
                return false;
            }
            if (reusable128x72 == null || reusable128x72.Width != 128 || reusable128x72.Height != 72 ||
                reusable128x72.PixelFormat != PixelFormat.Format24bppRgb)
            {
                medianLuminance = 0;
                error = "invalid reusable bitmap";
                Logs.Add(error);
                return false;
            }
            if (response.DuringCapture != null) response.DuringCapture();
            medianLuminance = response.Luminance;
            error = response.Error;
            if (!response.Succeeds && !string.IsNullOrEmpty(error)) Logs.Add(error);
            return response.Succeeds;
        }

        public void Dispose()
        {
            Disposed = true;
        }
    }

    private static SamplingSnapshot CurrentSampling(TopologySnapshot topology,
        AffinitySessionTracker tracker, string screenshotPolicy)
    {
        AffinitySessionSnapshot affinity = tracker.Snapshot();
        return new SamplingSnapshot(topology, new AffinitySessionSnapshot(
            affinity.Epoch, affinity.Interactive, affinity.ActualAffinity, screenshotPolicy));
    }

    private static AffinitySessionTracker NonBlockTracker()
    {
        AffinitySessionTracker tracker = new AffinitySessionTracker();
        tracker.OnAffinityApplied(DisplayAffinityState.NonBlock);
        return tracker;
    }

    private static MonitorSampleResult CompletedResult(MonitorKey key, long generation,
        long startEpoch, long endEpoch, bool interactive, DisplayAffinityState startAffinity,
        DisplayAffinityState endAffinity, bool captureSucceeded, int luminance)
    {
        MonitorSampleResult result = new MonitorSampleResult();
        result.Key = key;
        result.Generation = generation;
        result.StartEpoch = startEpoch;
        result.EndEpoch = endEpoch;
        result.Interactive = interactive;
        result.StartAffinity = startAffinity;
        result.EndAffinity = endAffinity;
        result.CaptureSucceeded = captureSucceeded;
        result.Luminance = luminance;
        result.Error = captureSucceeded ? "" : "capture failed";
        return result;
    }

    private static void AssertBitmapDisposed(Bitmap bitmap, string message)
    {
        AssertThrows<ArgumentException>(delegate { bitmap.GetPixel(0, 0); }, message);
    }

    private static void Topology_SameBoundsEnumerationReorderKeepsSnapshotAndSignature()
    {
        Rectangle mirroredBounds = new Rectangle(0, 0, 1920, 1080);
        MonitorKey display1Key = new MonitorKey("display1", mirroredBounds);
        MonitorKey display2Key = new MonitorKey("DISPLAY2", mirroredBounds);
        TopologyTracker tracker = new TopologyTracker();
        TopologySnapshot first = tracker.Publish(new List<MonitorKey>(new MonitorKey[] { display1Key, display2Key }));
        MonitorBucketCache buckets = new MonitorBucketCache();
        buckets.UpdateTrusted(display1Key, 20);
        buckets.UpdateTrusted(display2Key, 220);
        Dictionary<MonitorKey, bool> hoverByMonitorKey = new Dictionary<MonitorKey, bool>();
        hoverByMonitorKey[display1Key] = true;
        hoverByMonitorKey[display2Key] = false;
        string firstSignature = first.Signature;
        string firstBucketSignature = buckets.RenderSignature(first);

        TopologySnapshot reordered = tracker.Publish(new List<MonitorKey>(new MonitorKey[] { display2Key, display1Key }));

        Assert(Object.ReferenceEquals(first, reordered), "enumeration reorder replaced the snapshot");
        Assert(first.Generation == 1L && reordered.Generation == first.Generation, "enumeration reorder advanced the generation");
        Assert(firstSignature == reordered.Signature, "enumeration reorder changed the topology signature");
        AssertBytesEqual(Encoding.UTF8.GetBytes(firstSignature), Encoding.UTF8.GetBytes(reordered.Signature), "topology signature bytes differ after reorder");
        Assert(firstBucketSignature == buckets.RenderSignature(reordered), "enumeration reorder changed the bucket render signature");
        Assert(hoverByMonitorKey[display1Key], "display1 hover ownership was lost after reorder");
        Assert(!hoverByMonitorKey[display2Key], "display2 hover state changed after reorder");
        Assert(first.Monitors.Count == 2, "mirrored device names were collapsed");
        Assert(first.Monitors[0].Equals(display1Key) && first.Monitors[1].Equals(display2Key), "canonical device-name ordering is unstable");
    }

    private static void Topology_NegativeOriginUsesOnlyVirtualOriginTranslation()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(-1920, 0, 1920, 1080));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 1920, 1080));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 4L);

        Assert(topology != null, "valid negative-origin topology was rejected");
        Assert(topology.VirtualBounds.Equals(new Rectangle(-1920, 0, 3840, 1080)), "virtual bounds are incorrect: " + topology.VirtualBounds);
        Assert(topology.ToFrameLocal(left).Equals(new Rectangle(0, 0, 1920, 1080)), "left monitor was not translated by the virtual origin only");
        Assert(topology.ToFrameLocal(right).Equals(new Rectangle(1920, 0, 1920, 1080)), "right monitor was incorrectly relocated to zero");
    }

    private static void Topology_EmptyAndOverflowKeepLastPresentableSnapshot()
    {
        TopologyTracker tracker = new TopologyTracker();
        MonitorKey presentableKey = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        TopologySnapshot presentable = tracker.Publish(new List<MonitorKey>(new MonitorKey[] { presentableKey }));
        Assert(presentable != null && presentable.Generation == 1L, "initial presentable topology was not published");

        TopologySnapshot afterEmpty = tracker.Publish(new List<MonitorKey>());
        TopologySnapshot afterOverflow = tracker.Publish(new List<MonitorKey>(new MonitorKey[]
        {
            new MonitorKey("DISPLAY2", new Rectangle(Int32.MinValue, 0, 20, 20)),
            new MonitorKey("DISPLAY3", new Rectangle(Int32.MaxValue - 5, 0, 20, 20))
        }));
        TopologySnapshot afterRightOverflow = tracker.Publish(new List<MonitorKey>(new MonitorKey[]
        {
            new MonitorKey("DISPLAY4", new Rectangle(Int32.MaxValue - 5, 0, 20, 20))
        }));

        Assert(Object.ReferenceEquals(presentable, afterEmpty), "empty topology replaced the last presentable snapshot");
        Assert(Object.ReferenceEquals(presentable, afterOverflow), "overflowing topology replaced the last presentable snapshot");
        Assert(Object.ReferenceEquals(presentable, afterRightOverflow), "right-edge-overflowing topology replaced the last presentable snapshot");
        Assert(afterRightOverflow.Generation == 1L, "invalid candidates advanced the generation");
        Assert(afterRightOverflow.VirtualBounds.Equals(new Rectangle(0, 0, 1920, 1080)), "invalid candidates changed presentable bounds");
    }

    private static void Topology_DeduplicatesIdenticalKeysButKeepsMirroredNames()
    {
        Rectangle bounds = new Rectangle(100, 200, 1280, 720);
        MonitorKey lower = new MonitorKey("display1", bounds);
        MonitorKey upper = new MonitorKey("DISPLAY1", bounds);
        MonitorKey mirrored = new MonitorKey("DISPLAY2", bounds);
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { mirrored, upper, lower }), 9L);

        Assert(topology != null, "valid duplicate-key topology was rejected");
        Assert(topology.Monitors.Count == 2, "identical case-variant keys were not deduplicated");
        Assert(topology.Monitors[0].Equals(lower), "canonical display1 key is missing");
        Assert(topology.Monitors[1].Equals(mirrored), "mirrored display2 key was removed");
    }

    private static void MonitorKey_LengthPrefixAndCaseSemantics()
    {
        MonitorKey hostile = new MonitorKey("A|1,2", new Rectangle(3, 4, 5, 6));
        MonitorKey plain = new MonitorKey("A", new Rectangle(1, 2, 5, 6));
        Assert(hostile.CacheKey() == "5:A|1,2|3,4,5,6", "hostile device key is not length-prefixed invariant text: " + hostile.CacheKey());
        Assert(plain.CacheKey() == "1:A|1,2,5,6", "plain device key is not length-prefixed invariant text: " + plain.CacheKey());
        Assert(hostile.CacheKey() != plain.CacheKey(), "length-prefix-hostile device names collided");

        MonitorKey lower = new MonitorKey("display1", new Rectangle(-10, 20, 30, 40));
        MonitorKey upper = new MonitorKey("DISPLAY1", new Rectangle(-10, 20, 30, 40));
        Assert(lower.Equals(upper) && upper.Equals(lower), "device-name comparison is not ordinal case-insensitive");
        Assert(lower.GetHashCode() == upper.GetHashCode(), "case-variant keys have different hash codes");
        Dictionary<MonitorKey, bool> values = new Dictionary<MonitorKey, bool>();
        values[lower] = true;
        Assert(values.ContainsKey(upper), "case-variant dictionary lookup failed");
        AssertThrows<ArgumentException>(delegate { new MonitorKey(null, Rectangle.Empty); }, "null device name was accepted");
        AssertThrows<ArgumentException>(delegate { new MonitorKey("", Rectangle.Empty); }, "empty device name was accepted");
    }

    private static void Bucket_FallbackToTrustedInSameBucketDoesNotChangeFrameSignature()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        TopologySnapshot topology = OneMonitorTopology(key);
        MonitorBucketCache buckets = new MonitorBucketCache();
        MonitorBucketState fallback = buckets.Resolve(key);
        Assert(fallback.Bucket == 2 && fallback.Luminance == 150 && fallback.Source == BucketSource.Fallback, "unknown monitor did not resolve to 2/150/Fallback");
        string before = WatermarkRenderSignatures.Frame("content-style", topology, buckets, "badge-geometry-state");

        bool bucketChanged = buckets.UpdateTrusted(key, 200);

        Assert(!bucketChanged, "trusted luminance in fallback bucket 2 reported a bucket change");
        MonitorBucketState sampled = buckets.Resolve(key);
        Assert(sampled.Bucket == 2 && sampled.Luminance == 200 && sampled.Source == BucketSource.Sample, "trusted sample did not replace diagnostic source/luminance");
        string after = WatermarkRenderSignatures.Frame("content-style", topology, buckets, "badge-geometry-state");
        Assert(before == after, "fallback-to-trusted transition within bucket 2 changed the frame signature");
        AssertBytesEqual(Encoding.UTF8.GetBytes(before), Encoding.UTF8.GetBytes(after), "bucket-2 frame signature bytes changed");
    }

    private static void Bucket_LastKnownGoodAndPrunePreservePerMonitorState()
    {
        MonitorKey first = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        MonitorKey second = new MonitorKey("DISPLAY2", new Rectangle(100, 0, 100, 100));
        MonitorBucketCache buckets = new MonitorBucketCache();
        Assert(buckets.UpdateTrusted(first, 20), "initial dark trusted sample did not change the fallback bucket");
        string sampledFrame = WatermarkRenderSignatures.Frame("style", OneMonitorTopology(first), buckets, "badge");

        buckets.MarkSampleFailed(first);
        MonitorBucketState lastKnownGood = buckets.Resolve(first);
        Assert(lastKnownGood.Bucket == 0 && lastKnownGood.Luminance == 20 && lastKnownGood.Source == BucketSource.LastKnownGood, "failed sample did not expose last-known-good state");
        Assert(sampledFrame == WatermarkRenderSignatures.Frame("style", OneMonitorTopology(first), buckets, "badge"), "sample-to-last-known-good diagnostics changed the frame signature");
        Assert(buckets.Contains(first) && buckets.Count == 1, "trusted cache membership is incorrect");
        Assert(!buckets.UpdateTrusted(first, 30), "same-bucket trusted update reported a bucket change");
        Assert(buckets.UpdateTrusted(first, 200), "dark-to-light trusted update did not report a bucket change");

        buckets.UpdateTrusted(second, 100);
        buckets.Prune(OneMonitorTopology(first));
        Assert(buckets.Contains(first) && !buckets.Contains(second) && buckets.Count == 1, "prune did not remove only absent monitor keys");
        buckets.MarkSampleFailed(second);
        MonitorBucketState pruned = buckets.Resolve(second);
        Assert(pruned.Bucket == 2 && pruned.Luminance == 150 && pruned.Source == BucketSource.Fallback, "pruned monitor retained stale history");
    }

    private static void RenderSignatures_PeriodOmitsMonitorIdentityAndFrameOmitsDiagnostics()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        MonitorBucketCache buckets = new MonitorBucketCache();
        string frame = WatermarkRenderSignatures.Frame("content-style", topology, buckets, "badge-state");
        Assert(frame.IndexOf(WatermarkRenderSignatures.RendererVersion, StringComparison.Ordinal) >= 0, "frame signature omitted the renderer version");
        Assert(frame.IndexOf(key.CacheKey(), StringComparison.Ordinal) >= 0, "frame signature omitted canonical monitor identity");
        Assert(frame != WatermarkRenderSignatures.Frame("other-content", topology, buckets, "badge-state"), "frame signature omitted content/style");
        Assert(frame != WatermarkRenderSignatures.Frame("content-style", topology, buckets, "other-badge"), "frame signature omitted badge geometry/state");

        string period = WatermarkRenderSignatures.Period("content-style", 2);
        Assert(period == WatermarkRenderSignatures.Period("content-style", 2), "period signature is nondeterministic");
        Assert(period != WatermarkRenderSignatures.Period("content-style", 1), "period signature omitted the bucket");
        Assert(period != WatermarkRenderSignatures.Period("other-content", 2), "period signature omitted content/style");
        Assert(period.IndexOf(key.DeviceName, StringComparison.OrdinalIgnoreCase) < 0, "period signature contains monitor identity");
    }

    private static void Sample_UniformBlackAndWhiteAreTrustedInActualNonBlock()
    {
        MonitorKey dark = new MonitorKey("DISPLAY1", new Rectangle(-100, 0, 100, 100));
        MonitorKey light = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { light, dark }), 3L);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.Respond(dark, 0);
        sampler.Respond(light, 255);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        int redraws = 0;
        worker.BucketChanged += delegate(MonitorKey key) { redraws++; };
        try
        {
            worker.RunOnce();
            MonitorBucketState darkState = worker.Cache.Resolve(dark);
            MonitorBucketState lightState = worker.Cache.Resolve(light);
            Assert(darkState.Bucket == 0 && darkState.Luminance == 0 && darkState.Source == BucketSource.Sample,
                "uniform black was not trusted as bucket 0/Sample");
            Assert(lightState.Bucket == 2 && lightState.Luminance == 255 && lightState.Source == BucketSource.Sample,
                "uniform white was not trusted as bucket 2/Sample");
            Assert(sampler.Count == 2 && sampler.Calls[0].Equals(dark) && sampler.Calls[1].Equals(light),
                "monitors were not sampled sequentially in canonical order");
            Assert(sampler.Bitmaps.Count == 2 && Object.ReferenceEquals(sampler.Bitmaps[0], sampler.Bitmaps[1]),
                "sequential captures did not reuse one bitmap");
            Assert(sampler.Bitmaps[0].Width == 128 && sampler.Bitmaps[0].Height == 72 &&
                sampler.Bitmaps[0].PixelFormat == PixelFormat.Format24bppRgb, "reusable bitmap dimensions/format are incorrect");
            Assert(redraws == 1, "only the fallback-to-dark bucket change should request redraw");
            Assert(sampler.AffinityClearCount == 0, "sampling cleared display affinity");
            Assert(sampler.Logs.Count == 0, "successful sampling emitted pixel/log data");
        }
        finally { worker.Dispose(); }
        Assert(sampler.Disposed, "sampler GDI fake was not disposed");
        AssertBitmapDisposed(sampler.Bitmaps[0], "worker bitmap was not disposed");
    }

    private static void Sample_NonBlockBlockNonBlockDuringCaptureIsRejected()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = new AffinitySessionTracker();
        tracker.OnAffinityApplied(DisplayAffinityState.NonBlock); // 1
        tracker.OnAffinityApplied(DisplayAffinityState.Block);    // 2
        tracker.OnAffinityApplied(DisplayAffinityState.NonBlock); // 3
        tracker.OnAffinityApplied(DisplayAffinityState.Block);    // 4
        tracker.OnAffinityApplied(DisplayAffinityState.NonBlock); // 5
        tracker.OnAffinityApplied(DisplayAffinityState.Block);    // 6
        tracker.OnAffinityApplied(DisplayAffinityState.NonBlock); // 7
        AffinitySessionSnapshot started = tracker.Snapshot();
        Assert(started.Epoch == 7 && started.ActualAffinity == DisplayAffinityState.NonBlock,
            "test fixture did not reach epoch 7 NonBlock");
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.RespondWithAction(key, 0, delegate
        {
            tracker.OnAffinityApplied(DisplayAffinityState.Block);    // 8
            tracker.OnAffinityApplied(DisplayAffinityState.NonBlock); // 9
        });
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        try { worker.RunOnce(); }
        finally { worker.Dispose(); }
        AffinitySessionSnapshot ended = tracker.Snapshot();
        Assert(ended.Epoch == 9 && ended.ActualAffinity == DisplayAffinityState.NonBlock,
            "test fixture did not finish at epoch 9 NonBlock");
        MonitorSampleResult result = CompletedResult(key, topology.Generation, started.Epoch, ended.Epoch,
            true, DisplayAffinityState.NonBlock, DisplayAffinityState.NonBlock, true, 0);
        Assert(SampleTrust.Validate(result, CurrentSampling(topology, tracker, "audit")) == SampleRejection.AffinityEpochChanged,
            "non-block -> block -> non-block race was not rejected as AffinityEpochChanged");
        MonitorBucketState state = worker.Cache.Resolve(key);
        Assert(state.Bucket == 2 && state.Luminance == 150 && state.Source == BucketSource.Fallback,
            "racy protected pixels overwrote the fallback cache");
        Assert(sampler.Count == 1 && sampler.AffinityClearCount == 0, "race test performed an affinity clear or unexpected recapture");
    }

    private static void Sample_RequestedAuditWithFailedClearIsUntrusted()
    {
        MonitorKey previous = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        MonitorKey fallback = new MonitorKey("DISPLAY2", new Rectangle(100, 0, 100, 100));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { previous, fallback }), 1L);
        AffinitySessionTracker tracker = NonBlockTracker();
        tracker.OnAffinityApplied(DisplayAffinityState.Block);
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.RespondToAny(0);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        worker.Cache.UpdateTrusted(previous, 64);
        worker.Cache.MarkSampleFailed(previous);
        try
        {
            AffinitySessionSnapshot current = tracker.Snapshot();
            MonitorSampleResult blocked = CompletedResult(previous, topology.Generation, current.Epoch, current.Epoch,
                true, DisplayAffinityState.Block, DisplayAffinityState.Block, true, 0);
            Assert(SampleTrust.Validate(blocked, CurrentSampling(topology, tracker, "audit")) == SampleRejection.ProtectedOrUnknown,
                "requested audit trusted an actual Block black capture");
            worker.RunOnce();
            MonitorBucketState previousState = worker.Cache.Resolve(previous);
            MonitorBucketState fallbackState = worker.Cache.Resolve(fallback);
            Assert(previousState.Bucket == 1 && previousState.Luminance == 64 && previousState.Source == BucketSource.LastKnownGood,
                "actual Block replaced the previous last-known-good state");
            Assert(fallbackState.Bucket == 2 && fallbackState.Luminance == 150 && fallbackState.Source == BucketSource.Fallback,
                "actual Block replaced the unknown-monitor fallback");

            tracker.OnAffinityUnknown();
            current = tracker.Snapshot();
            MonitorSampleResult unknown = CompletedResult(previous, topology.Generation, current.Epoch, current.Epoch,
                true, DisplayAffinityState.Unknown, DisplayAffinityState.Unknown, true, 0);
            Assert(SampleTrust.Validate(unknown, CurrentSampling(topology, tracker, "audit")) == SampleRejection.ProtectedOrUnknown,
                "requested audit trusted an Unknown-affinity black capture");
            worker.RunOnce();
            previousState = worker.Cache.Resolve(previous);
            Assert(previousState.Bucket == 1 && previousState.Luminance == 64 && previousState.Source == BucketSource.LastKnownGood,
                "Unknown affinity replaced the previous last-known-good state");
            Assert(sampler.Count == 0 && sampler.AffinityClearCount == 0, "protected/unknown sampling captured or cleared affinity");
        }
        finally { worker.Dispose(); }
    }

    private static void Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned()
    {
        MonitorKey oldCurrent = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        MonitorKey removed = new MonitorKey("DISPLAY2", new Rectangle(100, 0, 100, 100));
        MonitorKey newCurrent = new MonitorKey("DISPLAY1", new Rectangle(-200, 0, 120, 120));
        TopologyTracker topology = new TopologyTracker();
        TopologySnapshot generation1 = topology.Publish(new List<MonitorKey>(new MonitorKey[] { oldCurrent, removed }));
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology.Current, tracker, "audit"); });
        worker.Cache.UpdateTrusted(oldCurrent, 64);
        worker.Cache.UpdateTrusted(removed, 20);
        TopologySnapshot generation2 = null;
        sampler.RespondWithAction(oldCurrent, 0, delegate
        {
            generation2 = topology.Publish(new List<MonitorKey>(new MonitorKey[] { newCurrent }));
            worker.Cache.UpdateTrusted(newCurrent, 200);
        });
        sampler.Respond(removed, 0);
        try { worker.RunOnce(); }
        finally { worker.Dispose(); }
        Assert(generation2 != null && generation2.Generation == generation1.Generation + 1,
            "test fixture did not publish generation 2");
        MonitorSampleResult stale = CompletedResult(removed, generation1.Generation, tracker.Snapshot().Epoch,
            tracker.Snapshot().Epoch, true, DisplayAffinityState.NonBlock, DisplayAffinityState.NonBlock, true, 0);
        Assert(SampleTrust.Validate(stale, CurrentSampling(generation2, tracker, "audit")) == SampleRejection.StaleTopology,
            "removed generation-1 result was not rejected as StaleTopology");
        Assert(!worker.Cache.Contains(oldCurrent) && !worker.Cache.Contains(removed),
            "stale bounds/removed keys were not pruned");
        MonitorBucketState currentState = worker.Cache.Resolve(newCurrent);
        Assert(currentState.Bucket == 2 && currentState.Luminance == 200 && currentState.Source == BucketSource.Sample,
            "stale result changed the current monitor state");
        Assert(sampler.AffinityClearCount == 0, "stale sampling cleared affinity");
    }

    private static void Sample_OneMonitorFailureDoesNotPoisonAnother()
    {
        MonitorKey failed = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        MonitorKey healthy = new MonitorKey("DISPLAY2", new Rectangle(100, 0, 100, 100));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { failed, healthy }), 1L);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.Fail(failed, "capture failed");
        sampler.Respond(healthy, 0);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        worker.Cache.UpdateTrusted(failed, 64);
        try { worker.RunOnce(); }
        finally { worker.Dispose(); }
        MonitorBucketState failedState = worker.Cache.Resolve(failed);
        MonitorBucketState healthyState = worker.Cache.Resolve(healthy);
        Assert(failedState.Bucket == 1 && failedState.Luminance == 64 && failedState.Source == BucketSource.LastKnownGood,
            "failed monitor lost its own last-known-good state");
        Assert(healthyState.Bucket == 0 && healthyState.Luminance == 0 && healthyState.Source == BucketSource.Sample,
            "one monitor failure poisoned the healthy monitor");
        Assert(sampler.Count == 2 && sampler.Calls[0].Equals(failed) && sampler.Calls[1].Equals(healthy),
            "healthy monitor was not attempted in the same RunOnce");
        Assert(sampler.Logs.Count == 1 && sampler.Logs[0] == "capture failed",
            "sample logs contained unexpected pixel bytes or diagnostics");
        Assert(sampler.AffinityClearCount == 0, "failure isolation cleared affinity");
    }

    private static void Sample_BlockEntryRetainsLastKnownGoodAndExitReenablesSampling()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.Respond(key, 64);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        try
        {
            worker.RunOnce();
            Assert(worker.Cache.Resolve(key).Bucket == 1 && worker.Cache.Resolve(key).Source == BucketSource.Sample,
                "initial trusted 64 sample did not succeed");
            tracker.OnAffinityApplied(DisplayAffinityState.Block);
            worker.RunOnce();
            MonitorBucketState blocked = worker.Cache.Resolve(key);
            Assert(blocked.Bucket == 1 && blocked.Luminance == 64 && blocked.Source == BucketSource.LastKnownGood,
                "Block entry did not retain last-known-good");
            Assert(sampler.Count == 1, "Block entry captured protected pixels");
            tracker.OnAffinityApplied(DisplayAffinityState.NonBlock);
            sampler.Respond(key, 255);
            worker.RunOnce();
            MonitorBucketState exited = worker.Cache.Resolve(key);
            Assert(exited.Bucket == 2 && exited.Luminance == 255 && exited.Source == BucketSource.Sample,
                "successful Block exit did not re-enable trusted sampling");
            Assert(sampler.Count == 2 && sampler.AffinityClearCount == 0, "Block transition caused an affinity clear or extra capture");
        }
        finally { worker.Dispose(); }
    }

    private static void Sample_NonInteractiveAndCaptureFailureAreRejected()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = NonBlockTracker();
        tracker.OnSessionChanged(false);
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.Respond(key, 0);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        try
        {
            worker.RunOnce();
            long epoch = tracker.Snapshot().Epoch;
            MonitorSampleResult nonInteractive = CompletedResult(key, topology.Generation, epoch, epoch,
                false, DisplayAffinityState.NonBlock, DisplayAffinityState.NonBlock, true, 0);
            Assert(SampleTrust.Validate(nonInteractive, CurrentSampling(topology, tracker, "audit")) == SampleRejection.NonInteractive,
                "non-interactive capture was trusted");
            Assert(worker.Cache.Resolve(key).Source == BucketSource.Fallback && sampler.Count == 0,
                "non-interactive capture changed the cache or reached GDI");

            tracker.OnSessionChanged(true);
            sampler.Fail(key, "GDI failure");
            worker.RunOnce();
            epoch = tracker.Snapshot().Epoch;
            MonitorSampleResult failed = CompletedResult(key, topology.Generation, epoch, epoch,
                true, DisplayAffinityState.NonBlock, DisplayAffinityState.NonBlock, false, 0);
            Assert(SampleTrust.Validate(failed, CurrentSampling(topology, tracker, "audit")) == SampleRejection.CaptureFailed,
                "failed GDI capture was not rejected as CaptureFailed");
            Assert(worker.Cache.Resolve(key).Source == BucketSource.Fallback && sampler.Count == 1,
                "failed GDI capture changed fallback or was not attempted");
        }
        finally { worker.Dispose(); }
    }

    private static void Sample_UnchangedBucketUpdatesProvenanceWithoutRedraw()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.Respond(key, 64);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        int redraws = 0;
        worker.BucketChanged += delegate(MonitorKey changed) { redraws++; };
        try
        {
            worker.RunOnce();
            string before = worker.Cache.RenderSignature(topology);
            sampler.Respond(key, 65);
            worker.RunOnce();
            MonitorBucketState state = worker.Cache.Resolve(key);
            Assert(state.Bucket == 1 && state.Luminance == 65 && state.Source == BucketSource.Sample,
                "same-bucket sample did not update provenance/luminance");
            Assert(before == worker.Cache.RenderSignature(topology), "same-bucket provenance changed the render signature");
            Assert(redraws == 1, "unchanged bucket requested an extra redraw");
        }
        finally { worker.Dispose(); }
    }

    private static void Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge()
    {
        MonitorKey first = new MonitorKey("DISPLAY1", new Rectangle(-100, 0, 100, 100));
        MonitorKey second = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { first, second }), 1L);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler perMonitor = new FakeMonitorPixelSampler();
        perMonitor.RespondToAny(0);
        FakeMonitorPixelSampler badge = new FakeMonitorPixelSampler();
        badge.RespondToAny(73);
        MonitorSamplingWorker worker = new MonitorSamplingWorker(perMonitor,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        string before = worker.Cache.RenderSignature(topology);
        int badgeCommitCount = 0;
        int badgeLuminance = -1;
        BackgroundSamplingCoordinator coordinator = new BackgroundSamplingCoordinator(
            worker, badge, delegate { return CurrentSampling(topology, tracker, "audit"); },
            delegate { return false; }, delegate { return true; },
            delegate(int luminance) { badgeCommitCount++; badgeLuminance = luminance; });
        try { coordinator.RunOnce(); }
        finally { coordinator.Dispose(); }
        Assert(perMonitor.Count == 0, "adaptiveColor=false still sampled per-monitor watermarks");
        Assert(badge.Count == 1 && badgeCommitCount == 1 && badgeLuminance == 73,
            "automatic badge did not sample/commit the expected whole-screen median");
        Assert(badge.Calls[0].Bounds.Equals(topology.VirtualBounds), "badge sampler did not use whole virtual-screen bounds");
        Assert(before == worker.Cache.RenderSignature(topology), "badge sampling changed watermark cache/buckets");
        Assert(perMonitor.AffinityClearCount == 0 && badge.AffinityClearCount == 0, "badge sampling cleared affinity");
        Assert(perMonitor.Disposed && badge.Disposed, "sampling coordinator did not dispose all sampler fakes");
        AssertBitmapDisposed(badge.Bitmaps[0], "badge bitmap was not disposed");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static void AssertBytesEqual(byte[] expected, byte[] actual, string message)
    {
        if (expected == null || actual == null) throw new Exception(message + " (null byte array)");
        if (expected.Length != actual.Length) throw new Exception(message + " (length " + expected.Length + " != " + actual.Length + ")");
        for (int i = 0; i < expected.Length; i++)
        {
            if (expected[i] != actual[i]) throw new Exception(message + " (first difference at byte " + i + ")");
        }
    }

    private static void AssertThrows<TException>(ExceptionDelegate action, string message) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        catch (Exception ex)
        {
            throw new Exception(message + " (wrong exception " + ex.GetType().FullName + ")", ex);
        }
        throw new Exception(message + " (no exception)");
    }

    private static int Main(string[] args)
    {
        string filter = null;
        if (args.Length == 2 && args[0] == "--filter")
        {
            filter = args[1];
        }
        else if (args.Length != 0)
        {
            Console.WriteLine("Usage: WatermarkRenderingTests.exe [--filter <substring>]");
            return 2;
        }

        int passed = 0;
        int failed = 0;
        for (int i = 0; i < Tests.Length; i++)
        {
            TestEntry entry = Tests[i];
            if (filter != null && entry.Name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0) continue;
            try
            {
                entry.Body();
                passed++;
                Console.WriteLine("PASS " + entry.Name);
            }
            catch (Exception ex)
            {
                failed++;
                Console.WriteLine("FAIL " + entry.Name + ": " + ex.Message);
            }
        }
        Console.WriteLine("RENDERING_TESTS=" + passed + " FAILURES=" + failed);
        return failed == 0 ? 0 : 1;
    }
}
