using System;
using System.Collections.Generic;
using System.Drawing;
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
        new TestEntry("RenderSignatures_PeriodOmitsMonitorIdentityAndFrameOmitsDiagnostics", RenderSignatures_PeriodOmitsMonitorIdentityAndFrameOmitsDiagnostics)
    };

    private static TopologySnapshot OneMonitorTopology(MonitorKey key)
    {
        return TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { key }), 1L);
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
