using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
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
        new TestEntry("Outline_FalseSuppressesEveryStroke", Outline_FalseSuppressesEveryStroke),
        new TestEntry("Outline_ZeroWidthAndAlphaUseExactLegacyFormulas", Outline_ZeroWidthAndAlphaUseExactLegacyFormulas),
        new TestEntry("Outline_EmptyColorWithOverridesKeepsLegacyTwoToneOffsets", Outline_EmptyColorWithOverridesKeepsLegacyTwoToneOffsets),
        new TestEntry("Outline_CustomColorUsesOneCenteredStrokeThenFill", Outline_CustomColorUsesOneCenteredStrokeThenFill),
        new TestEntry("Outline_BoundariesAndBucketContextsMatchPeriodAndVector", Outline_BoundariesAndBucketContextsMatchPeriodAndVector),
        new TestEntry("Outline_LegacySingleMonitorAutomaticPixelsRemainIdentical", Outline_LegacySingleMonitorAutomaticPixelsRemainIdentical),
        new TestEntry("Sample_UniformBlackAndWhiteAreTrustedInActualNonBlock", Sample_UniformBlackAndWhiteAreTrustedInActualNonBlock),
        new TestEntry("Sample_NonBlockBlockNonBlockDuringCaptureIsRejected", Sample_NonBlockBlockNonBlockDuringCaptureIsRejected),
        new TestEntry("Sample_RequestedAuditWithFailedClearIsUntrusted", Sample_RequestedAuditWithFailedClearIsUntrusted),
        new TestEntry("Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned", Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned),
        new TestEntry("Sample_OneMonitorFailureDoesNotPoisonAnother", Sample_OneMonitorFailureDoesNotPoisonAnother),
        new TestEntry("Sample_BlockEntryRetainsLastKnownGoodAndExitReenablesSampling", Sample_BlockEntryRetainsLastKnownGoodAndExitReenablesSampling),
        new TestEntry("Sample_NonInteractiveAndCaptureFailureAreRejected", Sample_NonInteractiveAndCaptureFailureAreRejected),
        new TestEntry("Sample_UnchangedBucketUpdatesProvenanceWithoutRedraw", Sample_UnchangedBucketUpdatesProvenanceWithoutRedraw),
        new TestEntry("Grid_CellMediansMatch4x3HistogramBins", Grid_CellMediansMatch4x3HistogramBins),
        new TestEntry("Grid_OddSizedPixelMappingCoversBoundaryCoordinates", Grid_OddSizedPixelMappingCoversBoundaryCoordinates),
        new TestEntry("Grid_ComplexBackgroundPreservesSpatialDistribution", Grid_ComplexBackgroundPreservesSpatialDistribution),
        new TestEntry("Grid_FullScreenMedianAlgorithmUnchanged", Grid_FullScreenMedianAlgorithmUnchanged),
        new TestEntry("Grid_UntrustedOrIncompleteGridIsNotCommitted", Grid_UntrustedOrIncompleteGridIsNotCommitted),
        new TestEntry("GridCache_FirstGridCommitsAndCopyOnWriteSnapshotsAreImmutable", GridCache_FirstGridCommitsAndCopyOnWriteSnapshotsAreImmutable),
        new TestEntry("GridCache_HysteresisConfirmsMarginalChangesAndCommitsObviousChanges", GridCache_HysteresisConfirmsMarginalChangesAndCommitsObviousChanges),
        new TestEntry("GridCache_LocalSignatureStableForUniformGridAndChangesForGridCommits", GridCache_LocalSignatureStableForUniformGridAndChangesForGridCommits),
        new TestEntry("GridCache_GlobalSignatureBytesAndFrameVersionPreserved", GridCache_GlobalSignatureBytesAndFrameVersionPreserved),
        new TestEntry("GridCache_GridlessUpdateKeepsOldGridAndFailuresKeepLastKnownGood", GridCache_GridlessUpdateKeepsOldGridAndFailuresKeepLastKnownGood),
        new TestEntry("GridCache_WorkerCommitsGridThroughConfirmationAndRedrawsOnCommit", GridCache_WorkerCommitsGridThroughConfirmationAndRedrawsOnCommit),
        new TestEntry("Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge", Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge),
        new TestEntry("Compose_BlackWhiteMediumShareAtMostThreePeriodsInOneFrame", Compose_BlackWhiteMediumShareAtMostThreePeriodsInOneFrame),
        new TestEntry("Compose_SameBucketSourceTransitionDoesNoRedraw", Compose_SameBucketSourceTransitionDoesNoRedraw),
        new TestEntry("Compose_BadgeLuminanceUsesRenderedContrastThreshold", Compose_BadgeLuminanceUsesRenderedContrastThreshold),
        new TestEntry("Compose_NegativeOriginsKeepVirtualGridPhaseAndClips", Compose_NegativeOriginsKeepVirtualGridPhaseAndClips),
        new TestEntry("Compose_BadgesUseCanonicalTopologyAndHoverOwnership", Compose_BadgesUseCanonicalTopologyAndHoverOwnership),
        new TestEntry("Compose_PeriodFailureUsesPerBucketVectorAndOneFrame", Compose_PeriodFailureUsesPerBucketVectorAndOneFrame),
        new TestEntry("Compose_LocalComplexGridMatchesPerBucketReferencesPerPixel", Compose_LocalComplexGridMatchesPerBucketReferencesPerPixel),
        new TestEntry("Compose_LocalUniformGridMatchesGlobalPixels", Compose_LocalUniformGridMatchesGlobalPixels),
        new TestEntry("Compose_LocalSingleMonitorUsesCompositionPath", Compose_LocalSingleMonitorUsesCompositionPath),
        new TestEntry("Compose_LocalPeriodFailureFallsBackInsideBucketRegion", Compose_LocalPeriodFailureFallsBackInsideBucketRegion),
        new TestEntry("Compose_LocalPeriodFailureWithBadgeMatchesPerBucketReferences", Compose_LocalPeriodFailureWithBadgeMatchesPerBucketReferences),
        new TestEntry("Compose_LocalOddResolutionGridSeamsSplitExactly", Compose_LocalOddResolutionGridSeamsSplitExactly),
        new TestEntry("Compose_LocalGridChangesReuseCachedPeriodsInOneRedraw", Compose_LocalGridChangesReuseCachedPeriodsInOneRedraw),
        new TestEntry("Compose_LocalWorkerGridCommitsCoalesceIntoOneRedrawSignal", Compose_LocalWorkerGridCommitsCoalesceIntoOneRedrawSignal),
        new TestEntry("Compose_TwoMonitorSamplingRoundPresentsSingleFrame", Compose_TwoMonitorSamplingRoundPresentsSingleFrame),
        new TestEntry("Compose_SingleMonitorUsesLegacyPathAndMatchesGolden", Compose_SingleMonitorUsesLegacyPathAndMatchesGolden),
        new TestEntry("Frame_EmptyTopologyDoesNotClearOrPresent", Frame_EmptyTopologyDoesNotClearOrPresent),
        new TestEntry("Schedule_60000MsOtherDutiesCauseNoContentRedraw", Schedule_60000MsOtherDutiesCauseNoContentRedraw),
        new TestEntry("Schedule_DirtyEventsAreImmediateAndCoalesced", Schedule_DirtyEventsAreImmediateAndCoalesced),
        new TestEntry("Ulw_FailureKeepsPresentedSignatureAndUsesIndependentBackoff", Ulw_FailureKeepsPresentedSignatureAndUsesIndependentBackoff),
        new TestEntry("Ulw_ResizeFailureKeepsPreviousPresentationAndRetriesCandidate", Ulw_ResizeFailureKeepsPreviousPresentationAndRetriesCandidate),
        new TestEntry("Diagnostics_SampleFrameUlwWatchdogAreDistinct", Diagnostics_SampleFrameUlwWatchdogAreDistinct),
        new TestEntry("Diagnostics_StartupWatchdogWaitsForFirstPresentAndForceArms", Diagnostics_StartupWatchdogWaitsForFirstPresentAndForceArms),
        new TestEntry("Sample_NonInteractiveRejectionSkipsAuditButProtectedStillEmits", Sample_NonInteractiveRejectionSkipsAuditButProtectedStillEmits),
        new TestEntry("Client_JsonAndKvApplySameSmartPolicy", Client_JsonAndKvApplySameSmartPolicy),
        new TestEntry("Client_AdaptiveScopeAndPerfApplyFromJsonAndKv", Client_AdaptiveScopeAndPerfApplyFromJsonAndKv),
        new TestEntry("Client_AdaptivePolicyDrivesScopeGridAndInterval", Client_AdaptivePolicyDrivesScopeGridAndInterval),
        // 办公优先水印 Task 2 fix round 1: independently filterable adaptive-interval behaviors.
        new TestEntry("Client_AdaptivePerfSwitchRestoresConfiguredInterval", Client_AdaptivePerfSwitchRestoresConfiguredInterval),
        new TestEntry("Client_AdaptiveIntervalInvalidAndMissingKeepCurrent", Client_AdaptiveIntervalInvalidAndMissingKeepCurrent),
        new TestEntry("Client_AdaptiveKvBatchFieldOrderIsIrrelevant", Client_AdaptiveKvBatchFieldOrderIsIrrelevant),
        new TestEntry("Client_AdaptiveJsonHeartbeatZeroRedraw", Client_AdaptiveJsonHeartbeatZeroRedraw),
        new TestEntry("Client_AdaptiveIntervalClosedBoundariesApplyFromJsonAndKv", Client_AdaptiveIntervalClosedBoundariesApplyFromJsonAndKv),
        new TestEntry("Client_EmptyOutlineColorResetsAutomaticMode", Client_EmptyOutlineColorResetsAutomaticMode),
        new TestEntry("Client_MalformedFieldsRetainOnlyTheirPreviousValues", Client_MalformedFieldsRetainOnlyTheirPreviousValues),
        new TestEntry("Client_OutOfRangeAndForbiddenAliasValuesDoNotReplaceValidState", Client_OutOfRangeAndForbiddenAliasValuesDoNotReplaceValidState),
        new TestEntry("Budget_Dual4KSingleFrameThreePeriodsAndTransientUlw", Budget_Dual4KSingleFrameThreePeriodsAndTransientUlw),
        new TestEntry("Budget_OneHundredTopologyContentCyclesHaveNoRetainedGrowth", Budget_OneHundredTopologyContentCyclesHaveNoRetainedGrowth),
        new TestEntry("Audit_HeartbeatFailureDoesNotFreezeUpload", Audit_HeartbeatFailureDoesNotFreezeUpload),
        new TestEntry("Audit_UploadFailureDoesNotBlockHeartbeat", Audit_UploadFailureDoesNotBlockHeartbeat),
        new TestEntry("Regression_AllCorrectedAcceptanceCasesRemainGreen", Regression_AllCorrectedAcceptanceCasesRemainGreen)
    };

    private static TopologySnapshot OneMonitorTopology(MonitorKey key)
    {
        return TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { key }), 1L);
    }

    private sealed class FakeCapture
    {
        public bool Succeeds;
        public int Luminance;
        public int[] CellMedians;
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
            RespondWithCellsAndAction(key, luminance, UniformCells(luminance), null);
        }

        public void RespondWithCells(MonitorKey key, int luminance, int[] cellMedians)
        {
            RespondWithCellsAndAction(key, luminance, cellMedians, null);
        }

        public void RespondWithAction(MonitorKey key, int luminance, Action duringCapture)
        {
            RespondWithCellsAndAction(key, luminance, UniformCells(luminance), duringCapture);
        }

        public void RespondWithCellsAndAction(MonitorKey key, int luminance,
            int[] cellMedians, Action duringCapture)
        {
            _responses[key.DeviceName] = new FakeCapture
            {
                Succeeds = true,
                Luminance = luminance,
                CellMedians = cellMedians,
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
                CellMedians = null,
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
                CellMedians = UniformCells(luminance),
                Error = "",
                DuringCapture = null
            };
        }

        public bool TryCapture(MonitorKey monitor, Bitmap reusable128x72,
            out int medianLuminance, out int[] cellMedians, out string error)
        {
            Calls.Add(monitor);
            Bitmaps.Add(reusable128x72);
            FakeCapture response;
            if (!_responses.TryGetValue(monitor.DeviceName, out response)) response = _defaultResponse;
            if (response == null)
            {
                medianLuminance = 0;
                cellMedians = null;
                error = "unexpected capture";
                Logs.Add(error);
                return false;
            }
            if (reusable128x72 == null || reusable128x72.Width != 128 || reusable128x72.Height != 72 ||
                reusable128x72.PixelFormat != PixelFormat.Format24bppRgb)
            {
                medianLuminance = 0;
                cellMedians = null;
                error = "invalid reusable bitmap";
                Logs.Add(error);
                return false;
            }
            if (response.DuringCapture != null) response.DuringCapture();
            medianLuminance = response.Luminance;
            cellMedians = response.CellMedians;
            error = response.Error;
            if (!response.Succeeds && !string.IsNullOrEmpty(error)) Logs.Add(error);
            return response.Succeeds;
        }

        public void Dispose()
        {
            Disposed = true;
        }
    }

    // 与生产 GdiMonitorPixelSampler 看到的 LockBits 缓冲同构的可控 128x72 合成缓冲:
    // 24bppRgb、BGR 逐像素排列、stride 可含垃圾填充字节, 用于确定性验证格分箱算法。
    private sealed class SyntheticCapture
    {
        public readonly int Stride;
        public readonly byte[] Buffer;

        public SyntheticCapture(int stride)
        {
            Stride = stride;
            Buffer = new byte[stride * MonitorSampleGrid.SampleHeight];
            for (int i = 0; i < Buffer.Length; i++) Buffer[i] = 0xAB; // 填充字节必须是垃圾且被忽略
        }

        public void SetPixel(int x, int y, int r, int g, int b)
        {
            int off = y * Stride + x * 3;
            Buffer[off] = (byte)b;
            Buffer[off + 1] = (byte)g;
            Buffer[off + 2] = (byte)r;
        }

        public void SetGray(int x, int y, int gray)
        {
            SetPixel(x, y, gray, gray, gray);
        }
    }

    private static int[] UniformCells(int luminance)
    {
        int[] cells = new int[MonitorSampleGrid.CellCount];
        for (int i = 0; i < cells.Length; i++) cells[i] = luminance;
        return cells;
    }

    private sealed class FakeFrameSurfaceFactory : IFrameSurfaceFactory
    {
        private readonly List<Bitmap> _live = new List<Bitmap>();
        private readonly HashSet<string> _periodDimensions = new HashSet<string>(StringComparer.Ordinal);
        public bool FailPeriods;
        public bool FailNextPeriod;
        public bool FailNextFrame;
        public int CreateCount;
        public int PeriodCreateCount;
        public int PeriodAllocationFailureCount;
        public int FrameAllocationFailureCount;

        public FakeFrameSurfaceFactory()
        {
            _periodDimensions.Add("1140x1440");
        }

        public void TrackPeriodDimensions(int width, int height)
        {
            _periodDimensions.Add(width.ToString() + "x" + height.ToString());
        }

        public int LiveFrameCount
        {
            get
            {
                int count = 0;
                for (int i = 0; i < _live.Count; i++)
                    if (!IsDisposed(_live[i]) && !IsPeriodRequest(_live[i].Width, _live[i].Height)) count++;
                return count;
            }
        }

        public int LivePeriodCount
        {
            get
            {
                int count = 0;
                for (int i = 0; i < _live.Count; i++)
                    if (!IsDisposed(_live[i]) && IsPeriodRequest(_live[i].Width, _live[i].Height)) count++;
                return count;
            }
        }

        public long LivePeriodBytes
        {
            get
            {
                long bytes = 0;
                for (int i = 0; i < _live.Count; i++)
                    if (!IsDisposed(_live[i]) && IsPeriodRequest(_live[i].Width, _live[i].Height))
                        bytes += (long)_live[i].Width * (long)_live[i].Height * 4L;
                return bytes;
            }
        }

        public int LiveBitmapCount
        {
            get
            {
                int count = 0;
                for (int i = 0; i < _live.Count; i++) if (!IsDisposed(_live[i])) count++;
                return count;
            }
        }

        private static bool IsDisposed(Bitmap bitmap)
        {
            try { bitmap.GetPixel(0, 0); return false; }
            catch (ArgumentException) { return true; }
        }

        private bool IsPeriodRequest(int width, int height)
        {
            return _periodDimensions.Contains(width.ToString() + "x" + height.ToString());
        }

        public Bitmap Create(int width, int height, PixelFormat format)
        {
            CreateCount++;
            if (IsPeriodRequest(width, height))
            {
                PeriodCreateCount++;
                if (FailPeriods || FailNextPeriod)
                {
                    FailNextPeriod = false;
                    PeriodAllocationFailureCount++;
                    throw new OutOfMemoryException("injected period allocation failure");
                }
            }
            else if (FailNextFrame)
            {
                FailNextFrame = false;
                FrameAllocationFailureCount++;
                throw new OutOfMemoryException("injected frame allocation failure");
            }
            Bitmap bitmap = new Bitmap(width, height, format);
            _live.Add(bitmap);
            return bitmap;
        }
    }

    private sealed class FrameSnapshot
    {
        public byte[] Bytes;
        public int Width;
        public int Height;
        public int Stride;
        public PixelFormat Format;
        public Rectangle VirtualBounds;
    }

    private sealed class FakeLayeredFramePresenter : ILayeredFramePresenter
    {
        public readonly List<FrameSnapshot> Frames = new List<FrameSnapshot>();
        public readonly List<FrameSnapshot> PresentedFrames = new List<FrameSnapshot>();
        public int Win32Error = 0;
        public bool Succeeds = true;

        public FrameSnapshot LastFrame
        {
            get { return Frames.Count == 0 ? null : Frames[Frames.Count - 1]; }
        }

        public FrameSnapshot LastPresentedFrame
        {
            get { return PresentedFrames.Count == 0 ? null : PresentedFrames[PresentedFrames.Count - 1]; }
        }

        public bool Present(Bitmap frame, Rectangle virtualBounds, out int win32Error)
        {
            FrameSnapshot snapshot = CaptureFrame(frame, virtualBounds);
            Frames.Add(snapshot);
            if (Succeeds) PresentedFrames.Add(snapshot);
            win32Error = Win32Error;
            return Succeeds;
        }
    }

    // Exercises the real GDI allocation/cleanup boundary without submitting a visible native ULW.
    private sealed class InstrumentedLayeredFramePresenter : ILayeredFramePresenter
    {
        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);
        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);
        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateCompatibleDC(IntPtr hdc);
        [DllImport("gdi32.dll")]
        private static extern bool DeleteDC(IntPtr hdc);
        [DllImport("gdi32.dll")]
        private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);
        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr hObject);

        public readonly List<double> PresentMilliseconds = new List<double>();
        public int PresentCount;
        public int PresentedCount;
        public int HBitmapCallCount;
        public int LiveHBitmapCount;
        public int MaximumLiveHBitmapCount;
        public int LiveDcCount;
        public int MaximumLiveDcCount;
        public int Win32Error = 0;
        public bool Succeeds = true;
        public Rectangle LastFrameBounds = Rectangle.Empty;
        public Rectangle LastPresentedBounds = Rectangle.Empty;

        public bool Present(Bitmap frame, Rectangle virtualBounds, out int win32Error)
        {
            PresentCount++;
            win32Error = Win32Error;
            System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
            IntPtr screenDc = IntPtr.Zero;
            IntPtr memoryDc = IntPtr.Zero;
            IntPtr hBitmap = IntPtr.Zero;
            IntPtr oldBitmap = IntPtr.Zero;
            try
            {
                screenDc = GetDC(IntPtr.Zero);
                if (screenDc == IntPtr.Zero) throw new OutOfMemoryException("GetDC returned NULL");
                LiveDcCount++;
                if (LiveDcCount > MaximumLiveDcCount) MaximumLiveDcCount = LiveDcCount;
                memoryDc = CreateCompatibleDC(screenDc);
                if (memoryDc == IntPtr.Zero) throw new OutOfMemoryException("CreateCompatibleDC returned NULL");
                LiveDcCount++;
                if (LiveDcCount > MaximumLiveDcCount) MaximumLiveDcCount = LiveDcCount;
                HBitmapCallCount++;
                hBitmap = frame.GetHbitmap(Color.FromArgb(0));
                if (hBitmap == IntPtr.Zero) throw new OutOfMemoryException("GetHbitmap returned NULL");
                LiveHBitmapCount++;
                if (LiveHBitmapCount > MaximumLiveHBitmapCount) MaximumLiveHBitmapCount = LiveHBitmapCount;
                oldBitmap = SelectObject(memoryDc, hBitmap);
                LastFrameBounds = virtualBounds;
                if (Succeeds)
                {
                    PresentedCount++;
                    LastPresentedBounds = virtualBounds;
                }
                return Succeeds;
            }
            finally
            {
                if (hBitmap != IntPtr.Zero)
                {
                    if (memoryDc != IntPtr.Zero && oldBitmap != IntPtr.Zero) SelectObject(memoryDc, oldBitmap);
                    if (DeleteObject(hBitmap)) LiveHBitmapCount--;
                }
                if (memoryDc != IntPtr.Zero && DeleteDC(memoryDc)) LiveDcCount--;
                if (screenDc != IntPtr.Zero && ReleaseDC(IntPtr.Zero, screenDc) != 0) LiveDcCount--;
                elapsed.Stop();
                PresentMilliseconds.Add(elapsed.Elapsed.TotalMilliseconds);
            }
        }
    }

    private sealed class FakeRenderClock : IRenderClock
    {
        public FakeRenderClock()
        {
            UtcNow = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        }

        public DateTime UtcNow { get; set; }

        public void AdvanceMs(int milliseconds)
        {
            UtcNow = UtcNow.AddMilliseconds(milliseconds);
        }
    }

    private sealed class DiagnosticEntry
    {
        public string Category;
        public string TransitionName;
        public string Fields;
    }

    private sealed class CollectingRenderDiagnostics : IRenderDiagnostics
    {
        public readonly List<DiagnosticEntry> Entries = new List<DiagnosticEntry>();
        public readonly List<string> Messages = new List<string>();

        public void Transition(string category, string transitionName, string structuredFields)
        {
            Entries.Add(new DiagnosticEntry { Category = category, TransitionName = transitionName, Fields = structuredFields });
        }

        public void Write(string message)
        {
            Messages.Add(message);
        }

        public int Count(string category)
        {
            int count = 0;
            for (int i = 0; i < Entries.Count; i++) if (Entries[i].Category == category) count++;
            return count;
        }
    }

    private sealed class GoldenRender
    {
        public FrameSnapshot Frame;
        public int ComposeCount;
        public RenderOperationStats Stats;
        public RectangleF ContentBox;
    }

    private sealed class OutlineOperation
    {
        public string Kind;
        public int Argb;
        public float X;
        public float Y;
    }

    private sealed class RecordingOutlineDrawSink : IOutlineDrawSink
    {
        private float _x;
        private float _y;
        public readonly List<OutlineOperation> Operations = new List<OutlineOperation>();

        public void TranslateTransform(float x, float y)
        {
            _x += x;
            _y += y;
        }

        public void DrawPath(Pen pen, GraphicsPath path)
        {
            Operations.Add(new OutlineOperation { Kind = "stroke", Argb = pen.Color.ToArgb(), X = _x, Y = _y });
        }

        public void FillPath(Brush brush, GraphicsPath path)
        {
            Operations.Add(new OutlineOperation { Kind = "fill", Argb = ((SolidBrush)brush).Color.ToArgb(), X = _x, Y = _y });
        }
    }

    private sealed class BitmapOutlineDrawSink : IOutlineDrawSink
    {
        private readonly Graphics _graphics;

        public BitmapOutlineDrawSink(Graphics graphics)
        {
            _graphics = graphics;
        }

        public void TranslateTransform(float x, float y)
        {
            _graphics.TranslateTransform(x, y);
        }

        public void DrawPath(Pen pen, GraphicsPath path)
        {
            _graphics.DrawPath(pen, path);
        }

        public void FillPath(Brush brush, GraphicsPath path)
        {
            _graphics.FillPath(brush, path);
        }
    }

    private static FrameSnapshot CaptureFrame(Bitmap frame, Rectangle virtualBounds)
    {
        Rectangle rect = new Rectangle(0, 0, frame.Width, frame.Height);
        BitmapData data = frame.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            int length = Math.Abs(data.Stride) * frame.Height;
            byte[] bytes = new byte[length];
            Marshal.Copy(data.Scan0, bytes, 0, length);
            FrameSnapshot snapshot = new FrameSnapshot();
            snapshot.Bytes = bytes;
            snapshot.Width = frame.Width;
            snapshot.Height = frame.Height;
            snapshot.Stride = data.Stride;
            snapshot.Format = data.PixelFormat;
            snapshot.VirtualBounds = virtualBounds;
            return snapshot;
        }
        finally { frame.UnlockBits(data); }
    }

    private static void AssertBitmapByteLength(Bitmap bitmap, long expectedBytes, string message)
    {
        BitmapData data = bitmap.LockBits(new Rectangle(0, 0, bitmap.Width, bitmap.Height),
            ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            long actualBytes = (long)Math.Abs(data.Stride) * (long)bitmap.Height;
            Assert(data.Stride == bitmap.Width * 4 && actualBytes == expectedBytes,
                message + " (expected " + expectedBytes + ", actual " + actualBytes + ")");
        }
        finally { bitmap.UnlockBits(data); }
    }

    private static bool ContainsMonitor(TopologySnapshot topology, MonitorKey key)
    {
        if (topology == null) return false;
        for (int i = 0; i < topology.Monitors.Count; i++)
            if (topology.Monitors[i].Equals(key)) return true;
        return false;
    }

    private static void SetPrivateField(object target, string name, object value)
    {
        FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
        if (field == null) throw new Exception("missing rendering test field " + name);
        field.SetValue(target, value);
    }

    private static object GetPrivateField(object target, string name)
    {
        FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
        if (field == null) throw new Exception("missing rendering test field " + name);
        return field.GetValue(target);
    }

    private static void SetPrivateStaticField(Type target, string name, object value)
    {
        FieldInfo field = target.GetField(name, BindingFlags.Static | BindingFlags.NonPublic);
        if (field == null) throw new Exception("missing rendering test static field " + name);
        field.SetValue(null, value);
    }

    private static object GetPrivateStaticField(Type target, string name)
    {
        FieldInfo field = target.GetField(name, BindingFlags.Static | BindingFlags.NonPublic);
        if (field == null) throw new Exception("missing rendering test static field " + name);
        return field.GetValue(null);
    }

    private static RenderDutyScheduler Scheduler(WatermarkForm form)
    {
        return (RenderDutyScheduler)GetPrivateField(form, "_renderDutyScheduler");
    }

    private static RenderDiagnosticSnapshot DiagnosticSnapshot(WatermarkForm form)
    {
        return (RenderDiagnosticSnapshot)GetPrivateField(form, "_renderDiagnosticSnapshot");
    }

    private static string PresentedSignature(WatermarkForm form)
    {
        return (string)GetPrivateField(form, "_presentedRenderSig");
    }

    private static Rectangle PresentedBounds(WatermarkForm form)
    {
        return (Rectangle)GetPrivateField(form, "_presentedRenderBounds");
    }

    private static RenderOperationStats Stats(WatermarkForm form)
    {
        return (RenderOperationStats)GetPrivateField(form, "_renderOperationStats");
    }

    private static MonitorBucketCache Buckets(WatermarkForm form)
    {
        return (MonitorBucketCache)GetPrivateField(form, "_monitorBucketCache");
    }

    private static PeriodVariantCache Periods(WatermarkForm form)
    {
        return (PeriodVariantCache)GetPrivateField(form, "_periodVariantCache");
    }

    private static int ComposeCount(WatermarkForm form)
    {
        return (int)GetPrivateField(form, "_multiMonitorComposeCount");
    }

    private static List<string> FrameLogs(WatermarkForm form)
    {
        return (List<string>)GetPrivateField(form, "_frameDiagnosticLog");
    }

    private static void ConfigureFixedRendering(WatermarkForm form, bool adaptive, bool outline)
    {
        SetPrivateField(form, "_watermarkTemplate", "NETGUARD|TEST");
        SetPrivateField(form, "_fontFamily", "Microsoft YaHei");
        SetPrivateField(form, "_fontSize", 13);
        SetPrivateField(form, "_opacity", 22);
        SetPrivateField(form, "_spacingX", 380);
        SetPrivateField(form, "_spacingY", 240);
        SetPrivateField(form, "_angle", -22);
        SetPrivateField(form, "_tileOriginX", -100);
        SetPrivateField(form, "_tileOriginY", 40);
        SetPrivateField(form, "_adaptiveStrength", 80);
        SetPrivateField(form, "_adaptiveColor", adaptive);
        SetPrivateField(form, "_wmOutline", outline);
        SetPrivateField(form, "_bgLuminance", 150);
        SetPrivateField(form, "_badgeEnabled", false);
        SetPrivateField(form, "_badgeText", "");
        SetPrivateField(form, "_watermarkEnabled", true);
    }

    private static WatermarkForm CreateComposeForm(TopologySnapshot topology,
        FakeFrameSurfaceFactory factory, ILayeredFramePresenter presenter,
        bool adaptive, bool outline)
    {
        WatermarkForm form = WatermarkForm.CreateRenderingTestInstance(topology, factory, presenter);
        ConfigureFixedRendering(form, adaptive, outline);
        return form;
    }

    private static byte[] Crop(FrameSnapshot source, Rectangle crop)
    {
        int pixelSize = source.Stride / source.Width;
        byte[] result = new byte[crop.Width * crop.Height * pixelSize];
        for (int y = 0; y < crop.Height; y++)
        {
            int sourceOffset = (crop.Y + y) * source.Stride + crop.X * pixelSize;
            Array.Copy(source.Bytes, sourceOffset, result, y * crop.Width * pixelSize,
                crop.Width * pixelSize);
        }
        return result;
    }

    // ── Task 3 (局部自适应): 复杂网格帧的逐桶参考帧与期望分割 ──────────────────

    // 桶 → 参考亮度 (20→桶0 / 100→桶1 / 220→桶2)。实现用代表亮度 32/96/200; 两者在每个桶的
    // MixInk 三段 (<64 / <128 / ≥128) 内产生逐位相同的墨色, 参考帧与复杂帧像素必须一致。
    private static int BucketLuminance(int bucket)
    {
        return bucket == 0 ? 20 : (bucket == 1 ? 100 : 220);
    }

    private static int[] CellsFromBuckets(int[] buckets)
    {
        int[] cells = new int[buckets.Length];
        for (int i = 0; i < buckets.Length; i++) cells[i] = BucketLuminance(buckets[i]);
        return cells;
    }

    // 整屏同一桶参考帧: 同一拓扑逐屏均匀网格 (local 作用域) → 单 clip/单填充路径渲染整帧。
    private static FrameSnapshot RenderUniformBucketFrame(TopologySnapshot topology, int luminance,
        bool failPeriods, bool withBadge)
    {
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailPeriods = failPeriods;
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            if (withBadge)
            {
                SetPrivateField(form, "_badgeEnabled", true);
                SetPrivateField(form, "_badgeText", "B");
            }
            Buckets(form).SetScope(AdaptiveScope.Local);
            for (int i = 0; i < topology.Monitors.Count; i++)
                Buckets(form).UpdateTrusted(topology.Monitors[i], luminance, UniformCells(luminance));
            form.RedrawLayeredWatermark();
            Assert(presenter.LastFrame != null, "uniform bucket reference frame was not presented");
            return presenter.LastFrame;
        }
        finally { form.Dispose(); }
    }

    // 期望桶图 (每像素一行主序): 与简报一致的独立分割规则 —— 局部矩形整除部分均分
    // (col = lx / (W/4), row = ly / (H/3)), 末列/末行收边 Right/Bottom。不依赖实现代码。
    private static int[] ExpectedBucketsPerPixel(TopologySnapshot topology, Dictionary<MonitorKey, int[]> grids)
    {
        Rectangle bounds = topology.VirtualBounds;
        int[] map = new int[bounds.Width * bounds.Height];
        for (int m = 0; m < topology.Monitors.Count; m++)
        {
            MonitorKey key = topology.Monitors[m];
            int[] grid;
            if (!grids.TryGetValue(key, out grid) || grid == null || grid.Length != MonitorSampleGrid.CellCount)
                throw new Exception("missing grid expectation for monitor " + key.DeviceName);
            Rectangle local = topology.ToFrameLocal(key);
            int columnWidth = Math.Max(1, local.Width / MonitorSampleGrid.Columns);
            int rowHeight = Math.Max(1, local.Height / MonitorSampleGrid.Rows);
            for (int y = local.Y; y < local.Bottom; y++)
            {
                int row = Math.Min(MonitorSampleGrid.Rows - 1, (y - local.Y) / rowHeight);
                int rowBase = row * MonitorSampleGrid.Columns;
                for (int x = local.X; x < local.Right; x++)
                {
                    int column = Math.Min(MonitorSampleGrid.Columns - 1, (x - local.X) / columnWidth);
                    map[y * bounds.Width + x] = grid[rowBase + column];
                }
            }
        }
        return map;
    }

    // 复杂帧每像素 == 该格桶的整屏参考帧同位置像素: 同时证明 4x3 分割精确 (无漏格/无缝)、
    // 区域无重叠 (重叠会二次叠加 alpha)、平铺相位连续 (Region 边界与参考帧逐字节一致)。
    private static void AssertFrameMatchesBucketReferences(FrameSnapshot actual, FrameSnapshot[] references,
        int[] expectedBuckets, string message)
    {
        if (actual == null) throw new Exception(message + " (null frame)");
        if (references == null || references.Length != 3) throw new Exception(message + " (bad reference set)");
        int pixelSize = actual.Stride / actual.Width;
        for (int b = 0; b < 3; b++)
        {
            if (references[b] == null) throw new Exception(message + " (missing reference bucket " + b + ")");
            if (references[b].Bytes.Length != actual.Bytes.Length || references[b].Stride != actual.Stride)
                throw new Exception(message + " (reference bucket " + b + " has different geometry)");
        }
        for (int y = 0; y < actual.Height; y++)
        {
            int rowOffset = y * actual.Stride;
            int bucketRow = y * actual.Width;
            for (int x = 0; x < actual.Width; x++)
            {
                int bucket = expectedBuckets[bucketRow + x];
                FrameSnapshot reference = references[bucket];
                int offset = rowOffset + x * pixelSize;
                for (int byteIndex = 0; byteIndex < pixelSize; byteIndex++)
                {
                    if (actual.Bytes[offset + byteIndex] != reference.Bytes[offset + byteIndex])
                        throw new Exception(message + " (pixel (" + x + "," + y + ") byte " + byteIndex +
                            " differs from its bucket " + bucket + " reference)");
                }
            }
        }
    }


    private static void Compose_BlackWhiteMediumShareAtMostThreePeriodsInOneFrame()
    {
        MonitorKey dark = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 1080));
        MonitorKey light = new MonitorKey("DISPLAY2", new Rectangle(1280, 0, 1280, 1080));
        MonitorKey medium = new MonitorKey("DISPLAY3", new Rectangle(2560, 0, 1280, 1080));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { medium, light, dark }), 2L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            Buckets(form).UpdateTrusted(dark, 0);
            Buckets(form).UpdateTrusted(light, 255);
            Buckets(form).UpdateTrusted(medium, 96);
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(Buckets(form).Resolve(dark).Bucket == 0 && Buckets(form).Resolve(medium).Bucket == 1 &&
                Buckets(form).Resolve(light).Bucket == 2, "trusted luminance did not select buckets 0/1/2");
            Assert(Periods(form).Count <= 3 && Periods(form).Count == 3, "period variants were not shared by bucket");
            Assert(stats.PeriodBuildCount == 3, "cold black/white/medium frame did not build exactly three periods");
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1,
                "accepted multi-monitor frame did not clear/present exactly once");
            Assert(ComposeCount(form) == 1 && presenter.Frames.Count == 1 && factory.LiveFrameCount == 1,
                "composition did not retain exactly one virtual frame and one ULW submission");
            Assert(presenter.LastFrame.VirtualBounds.Equals(new Rectangle(0, 0, 3840, 1080)),
                "composed frame does not cover the 3840x1080 virtual union");

            SetPrivateField(form, "_opacity", 23);
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == 2 && stats.UlwCallCount == 2 && stats.PresentedSequence == 2,
                "clear/ULW counts do not equal the accepted-frame count");
            Assert(Periods(form).Count == 3 && stats.PeriodBuildCount == 6 && factory.LiveFrameCount == 1,
                "style replacement grew the period cache or retained a second frame");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0, "composed frame/period bitmaps leaked after form disposal");
    }

    private static void Compose_SameBucketSourceTransitionDoesNoRedraw()
    {
        MonitorKey first = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        MonitorKey second = new MonitorKey("DISPLAY2", new Rectangle(640, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { second, first }), 1L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            Assert(Buckets(form).Resolve(first).Source == BucketSource.Fallback &&
                Buckets(form).Resolve(first).Bucket == 2, "test did not start in fallback bucket 2");
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            int clears = stats.FrameClearCount;
            int builds = stats.PeriodBuildCount;
            int ulw = stats.UlwCallCount;
            long sequence = stats.PresentedSequence;
            Assert(!Buckets(form).UpdateTrusted(first, 200), "same-bucket trusted update reported a bucket change");
            Assert(Buckets(form).Resolve(first).Source == BucketSource.Sample &&
                Buckets(form).Resolve(first).Bucket == 2, "trusted provenance did not replace fallback in bucket 2");
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == clears && stats.PeriodBuildCount == builds &&
                stats.UlwCallCount == ulw && stats.PresentedSequence == sequence,
                "fallback-to-trusted transition in one bucket redrew or presented the frame");
        }
        finally { form.Dispose(); }
    }

    private static void Compose_BadgeLuminanceUsesRenderedContrastThreshold()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(640, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 1L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        InstrumentedLayeredFramePresenter presenter = new InstrumentedLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            SetPrivateField(form, "_badgeEnabled", true);
            SetPrivateField(form, "_badgeText", "B");
            SetPrivateField(form, "_badgePerMonitor", true);
            SetPrivateField(form, "_badgeBgR", -1);
            SetPrivateField(form, "_bgLuminance", 100);
            // Isolate luminance from the first layout's independent hover-projection initialization.
            SetPrivateField(form, "_badgeHoverHiddenPer", new List<bool>(new bool[] { false, false }));
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.PeriodBuildCount == 1 &&
                stats.UlwCallCount == 1 && stats.PresentedSequence == 1 && presenter.HBitmapCallCount == 1,
                "cold automatic badge frame did not clear/build/GetHbitmap/ULW exactly once");
            int clears = stats.FrameClearCount;
            int builds = stats.PeriodBuildCount;
            int ulw = stats.UlwCallCount;
            string presentedSignature = PresentedSignature(form);

            SetPrivateField(form, "_bgLuminance", 127);
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == clears && stats.PeriodBuildCount == builds &&
                stats.UlwCallCount == ulw && stats.PresentedSequence == 1 &&
                presenter.PresentCount == 1 && presenter.HBitmapCallCount == 1 &&
                PresentedSignature(form) == presentedSignature,
                "same-side badge luminance change cleared/built/GetHbitmap/ULW for unchanged pixels");

            SetPrivateField(form, "_bgLuminance", 128);
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == clears + 1 && stats.UlwCallCount == ulw + 1 &&
                stats.PresentedSequence == 2 && presenter.PresentCount == 2 &&
                presenter.PresentedCount == 2 && presenter.HBitmapCallCount == 2,
                "crossing badge luminance threshold 128 did not redraw/GetHbitmap/ULW exactly once");
            Assert(stats.PeriodBuildCount == builds,
                "badge-only contrast change rebuilt unchanged watermark periods");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0 && presenter.LiveHBitmapCount == 0 && presenter.LiveDcCount == 0,
            "badge luminance test retained bitmap/DC/HBITMAP resources");
    }

    private static void Compose_NegativeOriginsKeepVirtualGridPhaseAndClips()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(-1920, 0, 1920, 1080));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 1920, 1080));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 4L);
        Assert(topology.ToFrameLocal(left).Equals(new Rectangle(0, 0, 1920, 1080)),
            "left local clip is not (0,0,1920,1080)");
        Assert(topology.ToFrameLocal(right).Equals(new Rectangle(1920, 0, 1920, 1080)),
            "right local clip is not (1920,0,1920,1080)");
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        FrameSnapshot actual;
        try
        {
            Buckets(form).UpdateTrusted(left, 150);
            Buckets(form).UpdateTrusted(right, 150);
            form.RedrawLayeredWatermark();
            actual = presenter.LastFrame;
            Assert(actual != null && actual.VirtualBounds.Equals(new Rectangle(-1920, 0, 3840, 1080)),
                "negative-origin composition used the wrong virtual bounds");
        }
        finally { form.Dispose(); }

        MonitorKey whole = new MonitorKey("DISPLAY1", new Rectangle(-1920, 0, 3840, 1080));
        FakeFrameSurfaceFactory referenceFactory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter referencePresenter = new FakeLayeredFramePresenter();
        WatermarkForm reference = CreateComposeForm(OneMonitorTopology(whole), referenceFactory, referencePresenter, true, false);
        try
        {
            reference.RedrawLayeredWatermark();
            Assert(referencePresenter.LastFrame != null, "legacy virtual-grid reference was not presented");
            AssertBytesEqual(referencePresenter.LastFrame.Bytes, actual.Bytes,
                "negative-origin monitor clips changed virtual-grid phase or seam bytes");
        }
        finally { reference.Dispose(); }
    }

    private static void Compose_BadgesUseCanonicalTopologyAndHoverOwnership()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(-640, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 3L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            SetPrivateField(form, "_badgeEnabled", true);
            SetPrivateField(form, "_badgeText", "B");
            SetPrivateField(form, "_badgePerMonitor", true);
            form.RedrawLayeredWatermark();
            List<MonitorKey> keys = (List<MonitorKey>)GetPrivateField(form, "_badgeMonitorKeyCache");
            List<Rectangle> rects = (List<Rectangle>)GetPrivateField(form, "_badgeRectCache");
            Assert(keys != null && rects != null && keys.Count == 2 && rects.Count == 2,
                "badge layout did not use the injected two-monitor canonical topology");
            Assert(keys[0].Equals(left) && keys[1].Equals(right), "badge canonical key ownership is unstable");
            Assert(rects[0].X >= 0 && rects[0].Right <= 640 && rects[1].X >= 640 && rects[1].Right <= 1280,
                "badge rectangles were not clipped/translated into their frame-local monitors");

            Dictionary<MonitorKey, bool> hover = (Dictionary<MonitorKey, bool>)GetPrivateField(form, "_badgeHoverByMonitorKey");
            hover[left] = true;
            SetPrivateField(form, "_presentedRenderSig", "");
            form.RedrawLayeredWatermark();
            List<bool> projection = (List<bool>)GetPrivateField(form, "_badgeHoverHiddenPer");
            Assert(projection != null && projection.Count == 2 && projection[0] && !projection[1],
                "badge hover state moved to a different canonical monitor");
            Assert(Stats(form).FrameClearCount == 2 && Stats(form).UlwCallCount == 2 && presenter.Frames.Count == 2,
                "badge redraw did not retain one clear/ULW per accepted frame");
        }
        finally { form.Dispose(); }
    }

    private static void Compose_PeriodFailureUsesPerBucketVectorAndOneFrame()
    {
        MonitorKey failed = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 960, 540));
        MonitorKey shared = new MonitorKey("DISPLAY2", new Rectangle(960, 0, 960, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { shared, failed }), 1L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailNextPeriod = true;
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        FrameSnapshot actual;
        try
        {
            Buckets(form).UpdateTrusted(failed, 0);
            Buckets(form).UpdateTrusted(shared, 255);
            form.RedrawLayeredWatermark();
            actual = presenter.LastFrame;
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1 &&
                ComposeCount(form) == 1 && factory.LiveFrameCount == 1,
                "period failure created extra frame clears, frames, or ULW calls");
            Assert(stats.VectorFallbackCount == 1, "period allocation failure did not fall back only for its bucket/monitor");
            Assert(stats.PeriodBuildCount == 1 && Periods(form).Count == 1,
                "unaffected monitor did not retain its shared period variant");
            Assert(factory.PeriodAllocationFailureCount == 1, "test did not inject exactly one period allocation failure");
            Assert(actual != null, "period allocation failure prevented frame presentation");
            bool reasonFound = false;
            for (int i = 0; i < FrameLogs(form).Count; i++)
            {
                string log = FrameLogs(form)[i];
                if (log.IndexOf("category=frame", StringComparison.Ordinal) >= 0 &&
                    (log.IndexOf("reason=period-allocation", StringComparison.Ordinal) >= 0 ||
                     log.IndexOf("reason=period-cap", StringComparison.Ordinal) >= 0))
                {
                    reasonFound = true;
                    break;
                }
            }
            Assert(reasonFound, "period fallback did not record category=frame and reason=period-allocation/period-cap");
        }
        finally { form.Dispose(); }

        FakeFrameSurfaceFactory vectorFactory = new FakeFrameSurfaceFactory();
        vectorFactory.FailPeriods = true;
        FakeLayeredFramePresenter vectorPresenter = new FakeLayeredFramePresenter();
        WatermarkForm vector = CreateComposeForm(topology, vectorFactory, vectorPresenter, true, false);
        try
        {
            Buckets(vector).UpdateTrusted(failed, 0);
            Buckets(vector).UpdateTrusted(shared, 255);
            vector.RedrawLayeredWatermark();
            Assert(vectorPresenter.LastFrame != null, "per-bucket vector reference was not presented");
            AssertBytesEqual(Crop(vectorPresenter.LastFrame, new Rectangle(0, 0, 960, 540)),
                Crop(actual, new Rectangle(0, 0, 960, 540)),
                "failed bucket pixels differ from the per-bucket vector reference");
        }
        finally { vector.Dispose(); }
    }

    // Task 3: 复杂帧每像素等于同位置整屏桶参考帧 (负原点双屏 + 右屏复杂网格 + 徽标让位)。
    // 同时证明: ToFrameLocal 4x3 分割精确 (无漏格)、Region 无重叠 (alpha 一次)、
    // 平铺相位连续 (Region 边界像素与参考帧一致)、让位清除每屏一次 (清除跨全部桶)。
    private static void Compose_LocalComplexGridMatchesPerBucketReferencesPerPixel()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(-640, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 5L);
        Assert(topology.ToFrameLocal(left).Equals(new Rectangle(0, 0, 640, 540)) &&
            topology.ToFrameLocal(right).Equals(new Rectangle(640, 0, 640, 540)),
            "negative-origin frame locals are not (0,0) and (640,0)");
        int[] leftGrid = new int[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };    // 均匀桶 1 → 单填充路径
        int[] rightGrid = new int[] { 0, 0, 1, 1, 0, 1, 2, 2, 1, 2, 2, 2 };  // 复杂网格 (三桶)
        FrameSnapshot[] references = new FrameSnapshot[3];
        for (int bucket = 0; bucket < 3; bucket++)
            references[bucket] = RenderUniformBucketFrame(topology, BucketLuminance(bucket), false, true);

        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            SetPrivateField(form, "_badgeEnabled", true);
            SetPrivateField(form, "_badgeText", "B");
            Buckets(form).SetScope(AdaptiveScope.Local);
            Buckets(form).UpdateTrusted(left, 100, CellsFromBuckets(leftGrid));
            Buckets(form).UpdateTrusted(right, 100, CellsFromBuckets(rightGrid));
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1 &&
                ComposeCount(form) == 1 && stats.VectorFallbackCount == 0,
                "complex local frame did not stay exactly one clear/ULW compose frame");
            Assert(stats.PeriodBuildCount == 3 && Periods(form).Count == 3,
                "complex local frame did not build exactly the three shared bucket periods");
            Dictionary<MonitorKey, int[]> grids = new Dictionary<MonitorKey, int[]>();
            grids[left] = leftGrid;
            grids[right] = rightGrid;
            AssertFrameMatchesBucketReferences(presenter.LastFrame, references,
                ExpectedBucketsPerPixel(topology, grids),
                "complex local frame pixels differ from the per-bucket full-screen references");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0, "complex local frame leaked bitmaps after disposal");
    }

    // Task 3: 均匀网格 (全格同桶) 与 global 同像素 —— local 均匀网格必须继续走现有
    // 全屏桶单 clip/单填充路径, 不按格桶渲染。
    private static void Compose_LocalUniformGridMatchesGlobalPixels()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(640, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 1L);

        FakeFrameSurfaceFactory localFactory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter localPresenter = new FakeLayeredFramePresenter();
        WatermarkForm local = CreateComposeForm(topology, localFactory, localPresenter, true, false);
        FrameSnapshot localFrame;
        try
        {
            Buckets(local).SetScope(AdaptiveScope.Local);
            Buckets(local).UpdateTrusted(left, 100, UniformCells(100));
            Buckets(local).UpdateTrusted(right, 220, UniformCells(220));
            local.RedrawLayeredWatermark();
            localFrame = localPresenter.LastFrame;
            Assert(localFrame != null, "local uniform-grid frame was not presented");
            Assert(Stats(local).PeriodBuildCount == 2, "local uniform grid did not keep one period per bucket");
        }
        finally { local.Dispose(); }

        FakeFrameSurfaceFactory globalFactory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter globalPresenter = new FakeLayeredFramePresenter();
        WatermarkForm global = CreateComposeForm(topology, globalFactory, globalPresenter, true, false);
        try
        {
            Buckets(global).UpdateTrusted(left, 100);
            Buckets(global).UpdateTrusted(right, 220);
            global.RedrawLayeredWatermark();
            Assert(globalPresenter.LastFrame != null, "global reference frame was not presented");
            Assert(Stats(global).PeriodBuildCount == 2, "global reference did not keep one period per bucket");
            AssertBytesEqual(globalPresenter.LastFrame.Bytes, localFrame.Bytes,
                "uniform local grid pixels differ from global full-screen-bucket pixels");
        }
        finally { global.Dispose(); }
    }

    // Task 3: 单屏 local 走多屏合成路径 (ComposeCount 递增), 单屏 global 保持 legacy 单屏路径;
    // 同桶同步亮度时两条路径逐字节一致。
    private static void Compose_LocalSingleMonitorUsesCompositionPath()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 540));
        TopologySnapshot topology = OneMonitorTopology(key);

        FakeFrameSurfaceFactory localFactory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter localPresenter = new FakeLayeredFramePresenter();
        WatermarkForm local = CreateComposeForm(topology, localFactory, localPresenter, true, false);
        FrameSnapshot localFrame;
        try
        {
            Buckets(local).SetScope(AdaptiveScope.Local);
            Buckets(local).UpdateTrusted(key, 100, UniformCells(100));
            SetPrivateField(local, "_bgLuminance", 100);
            local.RedrawLayeredWatermark();
            localFrame = localPresenter.LastFrame;
            RenderOperationStats stats = Stats(local);
            Assert(localFrame != null, "local single-monitor frame was not presented");
            Assert(ComposeCount(local) == 1, "local single-monitor frame did not route through composition");
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1 &&
                stats.PeriodBuildCount == 1, "local single-monitor composition did not clear/build/present once");
        }
        finally { local.Dispose(); }

        FakeFrameSurfaceFactory legacyFactory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter legacyPresenter = new FakeLayeredFramePresenter();
        WatermarkForm legacy = CreateComposeForm(topology, legacyFactory, legacyPresenter, true, false);
        try
        {
            // Task 4: legacy 对照臂显式选择 global (默认已是 Local)。
            Buckets(legacy).SetScope(AdaptiveScope.Global);
            SetPrivateField(legacy, "_bgLuminance", 100);
            legacy.RedrawLayeredWatermark();
            Assert(ComposeCount(legacy) == 0, "global single-monitor frame left the legacy single-monitor path");
            Assert(legacyPresenter.LastFrame != null, "legacy single-monitor frame was not presented");
            AssertBytesEqual(legacyPresenter.LastFrame.Bytes, localFrame.Bytes,
                "local single-monitor composition pixels differ from the legacy single-monitor path");
        }
        finally { legacy.Dispose(); }
    }

    // Task 3: period 失败只在该桶 Region 内走矢量回退 —— 失败桶的像素等于该桶的全屏矢量参考,
    // 其余桶照常周期填充; 不能退化为每格全屏矢量平铺 (VectorFallbackCount 恰为 1)。
    private static void Compose_LocalPeriodFailureFallsBackInsideBucketRegion()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 540));
        TopologySnapshot topology = OneMonitorTopology(key);
        int[] grid = new int[] { 0, 0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2 };
        FrameSnapshot[] references = new FrameSnapshot[3];
        for (int bucket = 0; bucket < 3; bucket++)
            references[bucket] = RenderUniformBucketFrame(topology, BucketLuminance(bucket), bucket == 0, false);

        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailNextPeriod = true;   // 第一个 period 构建 (桶 0) 失败, 其余桶照常构建
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            Buckets(form).SetScope(AdaptiveScope.Local);
            Buckets(form).UpdateTrusted(key, 100, CellsFromBuckets(grid));
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1,
                "period failure frame did not stay a single clear/ULW frame");
            Assert(stats.VectorFallbackCount == 1 && stats.PeriodBuildCount == 2 && Periods(form).Count == 2,
                "period failure did not fall back for exactly one bucket region");
            Assert(factory.PeriodAllocationFailureCount == 1, "test did not inject exactly one period failure");
            Assert(presenter.LastFrame != null, "period failure frame was not presented");
            Dictionary<MonitorKey, int[]> grids = new Dictionary<MonitorKey, int[]>();
            grids[key] = grid;
            AssertFrameMatchesBucketReferences(presenter.LastFrame, references,
                ExpectedBucketsPerPixel(topology, grids),
                "period-failure frame pixels differ from per-bucket vector/period references");
            bool reasonLogged = false;
            for (int i = 0; i < FrameLogs(form).Count; i++)
            {
                if (FrameLogs(form)[i].IndexOf("reason=period-allocation", StringComparison.Ordinal) >= 0)
                { reasonLogged = true; break; }
            }
            Assert(reasonLogged, "bucket-region vector fallback did not log reason=period-allocation");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0, "period-failure frame leaked bitmaps after disposal");
    }

    // Task 3 (Minor 复审): 复杂 local 网格 + 某桶 period 失败 + 徽标让位开启。逐像素对比
    // 独立参考 (失败桶整屏 vector 参考、成功桶整屏 period 参考, 全部带同样的徽标让位),
    // 同时证明: 徽标让位清除/绘制与参考一致、修复/回退用对桶、alpha 只叠加一次 (任何
    // 桶 Region 重叠/二次修复/清除区被后填桶重铺都会让 alpha 叠两次而逐字节不等)。
    private static void Compose_LocalPeriodFailureWithBadgeMatchesPerBucketReferences()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 540));
        TopologySnapshot topology = OneMonitorTopology(key);
        int[] grid = new int[] { 0, 0, 1, 2, 0, 0, 1, 2, 0, 0, 1, 2 };
        // 独立参考: 桶 0 = 整屏 vector (period 全失败), 桶 1/2 = 整屏 period —— 同一拓扑、
        // 同一徽标让位设置; 桶 0 是失败桶, 走 vector 参考。
        FrameSnapshot[] references = new FrameSnapshot[3];
        references[0] = RenderUniformBucketFrame(topology, BucketLuminance(0), true, true);
        references[1] = RenderUniformBucketFrame(topology, BucketLuminance(1), false, true);
        references[2] = RenderUniformBucketFrame(topology, BucketLuminance(2), false, true);

        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailNextPeriod = true;   // 第一个 period 构建 (桶 0) 失败, 其余桶照常
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            SetPrivateField(form, "_badgeEnabled", true);
            SetPrivateField(form, "_badgeText", "B");
            Buckets(form).SetScope(AdaptiveScope.Local);
            Buckets(form).UpdateTrusted(key, 100, CellsFromBuckets(grid));
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1,
                "period failure with badge did not stay a single clear/ULW frame");
            Assert(stats.VectorFallbackCount == 1 && stats.PeriodBuildCount == 2 && Periods(form).Count == 2,
                "period failure with badge did not fall back for exactly one bucket region");
            Assert(factory.PeriodAllocationFailureCount == 1, "test did not inject exactly one period failure");
            Assert(presenter.LastFrame != null, "period failure with badge was not presented");
            Dictionary<MonitorKey, int[]> grids = new Dictionary<MonitorKey, int[]>();
            grids[key] = grid;
            AssertFrameMatchesBucketReferences(presenter.LastFrame, references,
                ExpectedBucketsPerPixel(topology, grids),
                "period-failure badge frame pixels differ from per-bucket vector/period references");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0, "period-failure badge frame leaked bitmaps after disposal");
    }

    // Task 3: 1365x767 奇分辨率 —— 4 列 341/341/341/342, 3 行 255/255/257; 每种桶接缝组合
    // 都出现在模式里, 逐像素对比证明末列/末行收边无缝无重叠。
    private static void Compose_LocalOddResolutionGridSeamsSplitExactly()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1365, 767));
        TopologySnapshot topology = OneMonitorTopology(key);
        int[] grid = new int[] { 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2 };
        FrameSnapshot[] references = new FrameSnapshot[3];
        for (int bucket = 0; bucket < 3; bucket++)
            references[bucket] = RenderUniformBucketFrame(topology, BucketLuminance(bucket), false, false);

        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            Buckets(form).SetScope(AdaptiveScope.Local);
            Buckets(form).UpdateTrusted(key, 150, CellsFromBuckets(grid));
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1 &&
                stats.VectorFallbackCount == 0 && stats.PeriodBuildCount == 3,
                "odd-resolution complex frame did not compose exactly once with three periods");
            Dictionary<MonitorKey, int[]> grids = new Dictionary<MonitorKey, int[]>();
            grids[key] = grid;
            AssertFrameMatchesBucketReferences(presenter.LastFrame, references,
                ExpectedBucketsPerPixel(topology, grids),
                "1365x767 odd-resolution grid split differs from the per-bucket references");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0, "odd-resolution frame leaked bitmaps after disposal");
    }

    // Task 3: 缓存命中与最多一次 coalesced redraw —— 一次采样轮提交两个屏的复杂网格产生两个
    // BucketChanged 信号, 调度器合并为恰一次重绘; 桶不变的重绘复用 period 缓存 (0 新构建)。
    private static void Compose_LocalGridChangesReuseCachedPeriodsInOneRedraw()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(640, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 1L);
        int[] leftInitial = new int[] { 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1 };
        int[] rightInitial = new int[] { 1, 1, 2, 2, 1, 1, 2, 2, 1, 1, 2, 2 };
        int[] leftChanged = new int[] { 1, 1, 2, 2, 1, 1, 2, 2, 1, 1, 2, 2 };

        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            Buckets(form).SetScope(AdaptiveScope.Local);
            Buckets(form).UpdateTrusted(left, 100, CellsFromBuckets(leftInitial));
            Buckets(form).UpdateTrusted(right, 220, CellsFromBuckets(rightInitial));
            RenderDutyScheduler scheduler = Scheduler(form);
            scheduler.MarkDirty(RenderDirtyReason.BucketChanged);   // 事件 1: left 网格提交
            scheduler.MarkDirty(RenderDirtyReason.BucketChanged);   // 事件 2: right 网格提交
            Assert(scheduler.ConsumeImmediateRedraw(), "coalesced grid commits did not yield a redraw token");
            Assert(!scheduler.ConsumeImmediateRedraw(), "coalesced grid commits yielded a second redraw token");
            form.SafeRedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1 &&
                ComposeCount(form) == 1, "coalesced grid redraw did not produce exactly one compose frame");
            Assert(stats.PeriodBuildCount == 3 && Periods(form).Count == 3,
                "cold complex frame did not build exactly one period per bucket");

            // 签名未变: 整帧短路, 不重绘 (缓存的最强命中)。ComposeCount 计的是进入合成路径的
            // 次数 (含被签名短路的那次), 帧计数 (clear/ULW/presented) 不动。
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1,
                "unchanged complex frame redrew");
            Assert(ComposeCount(form) == 2, "unchanged complex frame did not enter the composition path once");

            // left 网格再提交变化 → 一次重绘; 需要的桶 {1,2} 已全部缓存 → 0 新构建。
            Buckets(form).UpdateTrusted(left, 100, CellsFromBuckets(leftChanged));
            scheduler.MarkDirty(RenderDirtyReason.BucketChanged);
            Assert(scheduler.ConsumeImmediateRedraw(), "second grid commit did not yield a redraw token");
            form.SafeRedrawLayeredWatermark();
            Assert(stats.FrameClearCount == 2 && stats.UlwCallCount == 2 && stats.PresentedSequence == 2 &&
                ComposeCount(form) == 3, "grid-change redraw did not produce exactly one more compose frame (clears=" +
                stats.FrameClearCount + " ulw=" + stats.UlwCallCount + " presented=" + stats.PresentedSequence +
                " compose=" + ComposeCount(form) + ")");
            Assert(stats.PeriodBuildCount == 3 && Periods(form).Count == 3,
                "grid-change redraw rebuilt cached bucket periods instead of reusing them");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0, "cache-hit frame leaked bitmaps after disposal");
    }

    // Task 3: worker 级 —— 同一轮采样里两屏网格同时提交只产生每屏一个兼容 BucketChanged
    // 信号, 轮级 RoundBucketChanged 整轮最多一次并携带最后变化屏 key; 网格不变或整轮
    // 被拒的轮次不产生任何信号。
    private static void Compose_LocalWorkerGridCommitsCoalesceIntoOneRedrawSignal()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(640, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 3L);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        worker.Cache.SetScope(AdaptiveScope.Local);
        worker.Cache.SetGridConfirmation(GridConfirmationMode.Fast);
        int bucketChangedSignals = 0;
        int roundSignals = 0;
        bool roundKeySeen = false;
        MonitorKey lastRoundKey = new MonitorKey();
        worker.BucketChanged += delegate(MonitorKey changed) { bucketChangedSignals++; };
        worker.RoundBucketChanged += delegate(MonitorKey changed)
        {
            roundSignals++;
            roundKeySeen = true;
            lastRoundKey = changed;
        };
        try
        {
            // 首轮: 双屏整份网格建立 + 全屏桶 fallback 2→1 → 每屏恰一个兼容信号 +
            // 整轮恰一次轮级信号。topology 内部按 canonical 序 (DeviceName 排序:
            // DISPLAY1→DISPLAY2) 迭代, 双屏都变化时最后变化屏是 right。
            sampler.RespondWithCells(left, 100, UniformCells(100));
            sampler.RespondWithCells(right, 100, UniformCells(100));
            worker.RunOnce();
            Assert(bucketChangedSignals == 2, "first round did not emit exactly one signal per monitor");
            Assert(roundSignals == 1, "first round did not emit exactly one round-level signal");
            Assert(roundKeySeen && lastRoundKey.Equals(right),
                "first round-level signal did not carry the last changed monitor");

            // 次轮: 同一轮内两屏网格同时变复杂 → 仍每屏恰一个信号, 整轮恰一次轮级信号。
            int[] leftMixed = UniformCells(100); leftMixed[0] = 20; leftMixed[5] = 220;
            int[] rightMixed = UniformCells(100); rightMixed[2] = 220; rightMixed[7] = 20;
            sampler.RespondWithCells(left, 100, leftMixed);
            sampler.RespondWithCells(right, 100, rightMixed);
            worker.RunOnce();
            Assert(bucketChangedSignals == 4, "grid commit round did not emit one signal per changed monitor");
            Assert(roundSignals == 2, "grid commit round did not emit exactly one round-level signal");
            Assert(lastRoundKey.Equals(right),
                "second round-level signal did not carry the last changed monitor");
            RenderDutyScheduler scheduler = new RenderDutyScheduler(new FakeRenderClock());
            scheduler.MarkDirty(RenderDirtyReason.BucketChanged);
            scheduler.MarkDirty(RenderDirtyReason.BucketChanged);
            Assert(scheduler.ConsumeImmediateRedraw(), "coalesced grid signals lost the single redraw token");
            Assert(!scheduler.ConsumeImmediateRedraw(), "coalesced grid signals produced a second redraw token");

            // 第三轮: 网格不变 → 兼容与轮级信号都不增加。
            worker.RunOnce();
            Assert(bucketChangedSignals == 4, "unchanged grid round emitted extra redraw signals");
            Assert(roundSignals == 2, "unchanged grid round emitted an extra round-level signal");

            // 拒绝轮: 双屏捕获失败 → 整轮被拒, 兼容与轮级信号都不增加。
            sampler.Fail(left, "capture failed");
            sampler.Fail(right, "capture failed");
            worker.RunOnce();
            Assert(bucketChangedSignals == 4, "rejected round emitted per-monitor signals");
            Assert(roundSignals == 2, "rejected round emitted a round-level signal");
        }
        finally { worker.Dispose(); }
        Assert(sampler.Disposed, "coalescing test sampler fake was not disposed");
    }

    // Task 3: 真实窗体回归 —— 通过 AttachMonitorSamplingWorker 绑定的真实 WatermarkForm
    // (Handle 同线程创建, 不 Show/不触发 OnLoad, 不启动真实 WDA/Guard/后台采样线程),
    // 双屏同一采样轮提交两个复杂网格只呈现一帧: 逐屏 BucketChanged 2、轮级
    // RoundBucketChanged 1, 该轮 clear/ULW/presented/compose 各恰 +1。
    private static void Compose_TwoMonitorSamplingRoundPresentsSingleFrame()
    {
        MonitorKey left = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        MonitorKey right = new MonitorKey("DISPLAY2", new Rectangle(640, 0, 640, 540));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { right, left }), 3L);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        worker.Cache.SetScope(AdaptiveScope.Local);
        worker.Cache.SetGridConfirmation(GridConfirmationMode.Fast);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        int bucketChangedSignals = 0;
        int roundSignals = 0;
        worker.BucketChanged += delegate(MonitorKey changed) { bucketChangedSignals++; };
        worker.RoundBucketChanged += delegate { roundSignals++; };
        try
        {
            // 生产绑定: AttachMonitorSamplingWorker 同步 worker/缓存字段并订阅轮级重绘;
            // 之后 Buckets(form) 读到的必须就是注入 worker 的缓存。
            form.AttachMonitorSamplingWorker(worker);
            Assert(ReferenceEquals(Buckets(form), worker.Cache),
                "attach did not replace the form bucket cache with the worker cache");
            // 同线程创建真实 Handle: RequestImmediateRedraw 同步排水, 无需消息泵。
            Assert(form.Handle != IntPtr.Zero, "real form handle was not created");
            Assert(form.IsHandleCreated && !form.InvokeRequired,
                "real form handle must be created on the sampling thread");

            // 首轮: 双屏 uniform 100 → 初始帧恰一帧。
            sampler.RespondWithCells(left, 100, UniformCells(100));
            sampler.RespondWithCells(right, 100, UniformCells(100));
            worker.RunOnce();
            RenderOperationStats stats = Stats(form);
            Assert(bucketChangedSignals == 2, "first round did not emit one per-monitor signal per monitor");
            Assert(roundSignals == 1, "first round did not emit exactly one round-level signal");
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1 &&
                ComposeCount(form) == 1, "initial uniform round did not present exactly one frame (clears=" +
                stats.FrameClearCount + " ulw=" + stats.UlwCallCount + " presented=" + stats.PresentedSequence +
                " compose=" + ComposeCount(form) + ")");

            // 次轮: 双屏同一 RunOnce 变复杂网格 → 逐屏 2、轮级 1, 全帧计数各恰 +1。
            int[] leftMixed = UniformCells(100); leftMixed[0] = 20; leftMixed[5] = 220;
            int[] rightMixed = UniformCells(100); rightMixed[2] = 220; rightMixed[7] = 20;
            sampler.RespondWithCells(left, 100, leftMixed);
            sampler.RespondWithCells(right, 100, rightMixed);
            worker.RunOnce();
            Assert(bucketChangedSignals == 4, "complex round did not emit one per-monitor signal per monitor");
            Assert(roundSignals == 2, "complex round did not emit exactly one round-level signal");
            Assert(stats.FrameClearCount == 2 && stats.UlwCallCount == 2 && stats.PresentedSequence == 2 &&
                ComposeCount(form) == 2, "two-monitor sampling round did not present exactly one more frame (clears=" +
                stats.FrameClearCount + " ulw=" + stats.UlwCallCount + " presented=" + stats.PresentedSequence +
                " compose=" + ComposeCount(form) + ")");
            Assert(presenter.Frames.Count == 2,
                "two-monitor sampling round presented " + presenter.Frames.Count + " frames");
        }
        finally
        {
            form.Dispose();
            worker.Dispose();
        }
        Assert(sampler.Disposed, "real-form sampling test sampler fake was not disposed");
        Assert(factory.LiveBitmapCount == 0, "real-form sampling frame leaked bitmaps after disposal");
    }

    private static GoldenRender RenderSingleGolden(bool adaptive, bool outline, bool forceVector)
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailPeriods = forceVector;
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key), factory, presenter, adaptive, outline);
        try
        {
            // Task 4: golden 四联钉的是 legacy 单屏路径, 显式选择 global (默认已是 Local)。
            Buckets(form).SetScope(AdaptiveScope.Global);
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            Assert(presenter.LastFrame != null, "single-monitor legacy path did not present a frame");
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1,
                "single-monitor legacy path did not clear/present exactly once");
            Assert(ComposeCount(form) == 0, "single-monitor entered the multi-monitor composition pass");
            GoldenRender result = new GoldenRender();
            result.Frame = presenter.LastFrame;
            result.ComposeCount = ComposeCount(form);
            result.Stats = stats;
            return result;
        }
        finally { form.Dispose(); }
    }

    private static object OutlineCall(string name, object[] arguments)
    {
        Type semantics = typeof(WatermarkForm).Assembly.GetType("NetGuard.Watermark.WatermarkOutlineSemantics", false);
        Assert(semantics != null, "WatermarkOutlineSemantics is not implemented");
        MethodInfo method = semantics.GetMethod(name, BindingFlags.Public | BindingFlags.Static);
        Assert(method != null, "WatermarkOutlineSemantics." + name + " is not implemented");
        try { return method.Invoke(null, arguments); }
        catch (TargetInvocationException ex) { throw ex.InnerException; }
    }

    private static object ResolveOutline(bool enabled, int width, string color, int alpha, int bucket)
    {
        int luminance = bucket == 0 ? 0 : (bucket == 1 ? 96 : 255);
        WatermarkStyleContext context = new WatermarkStyleContext(bucket, luminance,
            true, 80, enabled, width, color, alpha);
        return OutlineCall("Resolve", new object[] { context, 18f, 22, 120, 130, 145 });
    }

    private static object OutlineValue(object style, string name)
    {
        FieldInfo field = style.GetType().GetField(name, BindingFlags.Public | BindingFlags.Instance);
        Assert(field != null, "ResolvedOutlineStyle." + name + " is missing");
        return field.GetValue(style);
    }

    private static int OutlineInt(object style, string name)
    {
        return (int)OutlineValue(style, name);
    }

    private static void AssertClose(float expected, float actual, string message)
    {
        Assert(Math.Abs(expected - actual) < 0.001f,
            message + " (expected " + expected + ", actual " + actual + ")");
    }

    private static void DrawResolvedOutline(IOutlineDrawSink sink, GraphicsPath path,
        Brush fill, Pen dark, Pen light, Pen custom, object style)
    {
        OutlineCall("Draw", new object[] { sink, path, fill, dark, light, custom, style });
    }

    private static GoldenRender RenderSingleOutline(bool adaptive, bool outline,
        bool forceVector, int width, string color, int alpha)
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailPeriods = forceVector;
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key), factory, presenter, adaptive, outline);
        try
        {
            // Task 4: 本夹具钉的是 legacy 单屏路径 (golden 四联), 显式选择 global。
            Buckets(form).SetScope(AdaptiveScope.Global);
            SetPrivateField(form, "_wmOutlineWidth", width);
            SetPrivateField(form, "_wmOutlineColorRgb", color);
            SetPrivateField(form, "_wmOutlineAlpha", alpha);
            form.RedrawLayeredWatermark();
            Assert(presenter.LastFrame != null, "single-monitor outline case did not present a frame");
            GoldenRender rendered = new GoldenRender();
            rendered.Frame = presenter.LastFrame;
            rendered.ComposeCount = ComposeCount(form);
            rendered.Stats = Stats(form);
            rendered.ContentBox = (RectangleF)GetPrivateField(form, "_stampContentBox");
            return rendered;
        }
        finally { form.Dispose(); }
    }

    private static void AssertMultiOutlineFallbackMatchesVector(int width, string color, int alpha)
    {
        MonitorKey failed = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 320, 240));
        MonitorKey shared = new MonitorKey("DISPLAY2", new Rectangle(320, 0, 320, 240));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(
            new MonitorKey[] { shared, failed }), 1L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.FailNextPeriod = true;
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, true);
        FrameSnapshot actual;
        try
        {
            SetPrivateField(form, "_wmOutlineWidth", width);
            SetPrivateField(form, "_wmOutlineColorRgb", color);
            SetPrivateField(form, "_wmOutlineAlpha", alpha);
            Buckets(form).UpdateTrusted(failed, 0);
            Buckets(form).UpdateTrusted(shared, 255);
            form.RedrawLayeredWatermark();
            actual = presenter.LastFrame;
            Assert(actual != null && Stats(form).VectorFallbackCount == 1 &&
                factory.PeriodAllocationFailureCount == 1,
                "custom outline test did not inject exactly one per-bucket vector fallback");
        }
        finally { form.Dispose(); }

        FakeFrameSurfaceFactory vectorFactory = new FakeFrameSurfaceFactory();
        vectorFactory.FailPeriods = true;
        FakeLayeredFramePresenter vectorPresenter = new FakeLayeredFramePresenter();
        WatermarkForm vector = CreateComposeForm(topology, vectorFactory, vectorPresenter, true, true);
        try
        {
            SetPrivateField(vector, "_wmOutlineWidth", width);
            SetPrivateField(vector, "_wmOutlineColorRgb", color);
            SetPrivateField(vector, "_wmOutlineAlpha", alpha);
            Buckets(vector).UpdateTrusted(failed, 0);
            Buckets(vector).UpdateTrusted(shared, 255);
            vector.RedrawLayeredWatermark();
            Assert(vectorPresenter.LastFrame != null, "custom per-bucket vector reference was not presented");
            AssertBytesEqual(Crop(vectorPresenter.LastFrame, new Rectangle(0, 0, 320, 240)),
                Crop(actual, new Rectangle(0, 0, 320, 240)),
                "custom fallback pixels differ from the per-bucket vector reference");
        }
        finally { vector.Dispose(); }
    }

    private static byte[] RenderBadgeOnlyOutline(int width, string color, int alpha)
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 320, 240));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key), factory, presenter, false, true);
        try
        {
            SetPrivateField(form, "_watermarkEnabled", false);
            SetPrivateField(form, "_badgeEnabled", true);
            SetPrivateField(form, "_badgeText", "B");
            SetPrivateField(form, "_wmOutlineWidth", width);
            SetPrivateField(form, "_wmOutlineColorRgb", color);
            SetPrivateField(form, "_wmOutlineAlpha", alpha);
            form.RedrawLayeredWatermark();
            Assert(presenter.LastFrame != null, "badge-only outline case did not present");
            return presenter.LastFrame.Bytes;
        }
        finally { form.Dispose(); }
    }

    private static byte[] RenderLegacyOutlineReference(object style, bool reference)
    {
        int alpha = reference ? 255 : OutlineInt(style, "Alpha");
        float width = reference ? 8f : (float)OutlineValue(style, "Width");
        using (Bitmap bitmap = new Bitmap(160, 120, PixelFormat.Format32bppArgb))
        using (Graphics graphics = Graphics.FromImage(bitmap))
        using (GraphicsPath path = new GraphicsPath())
        using (FontFamily family = new FontFamily("Microsoft YaHei"))
        using (SolidBrush fill = new SolidBrush(Color.FromArgb(22, 120, 130, 145)))
        using (Pen dark = new Pen(Color.FromArgb(alpha, 8, 12, 20), width))
        using (Pen light = new Pen(Color.FromArgb(alpha, 250, 252, 255), width))
        using (Pen custom = new Pen(Color.FromArgb(alpha, OutlineInt(style, "R"),
            OutlineInt(style, "G"), OutlineInt(style, "B")), width))
        {
            graphics.SmoothingMode = SmoothingMode.HighQuality;
            graphics.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
            path.AddString("Ag", family, (int)FontStyle.Regular,
                42f, new PointF(0f, 0f), StringFormat.GenericDefault);
            graphics.TranslateTransform(28f, 18f);
            if (reference)
            {
                graphics.TranslateTransform(1.1f, 1.1f);
                graphics.DrawPath(dark, path);
                graphics.TranslateTransform(-2.2f, -2.2f);
                graphics.DrawPath(light, path);
                graphics.TranslateTransform(1.1f, 1.1f);
                graphics.FillPath(fill, path);
            }
            else
            {
                DrawResolvedOutline(new BitmapOutlineDrawSink(graphics), path, fill, dark, light, custom, style);
            }
            return CaptureFrame(bitmap, new Rectangle(0, 0, bitmap.Width, bitmap.Height)).Bytes;
        }
    }

    private static void Outline_FalseSuppressesEveryStroke()
    {
        object style = ResolveOutline(false, 8, "1,2,3", 255, 2);
        Assert(!(bool)OutlineValue(style, "Enabled"), "outline=false did not win over custom values");
        using (GraphicsPath path = new GraphicsPath())
        using (SolidBrush fill = new SolidBrush(Color.FromArgb(22, 120, 130, 145)))
        using (Pen dark = new Pen(Color.FromArgb(255, 8, 12, 20), 8f))
        using (Pen light = new Pen(Color.FromArgb(255, 250, 252, 255), 8f))
        using (Pen custom = new Pen(Color.FromArgb(255, 1, 2, 3), 8f))
        {
            path.AddRectangle(new RectangleF(0f, 0f, 20f, 20f));
            RecordingOutlineDrawSink sink = new RecordingOutlineDrawSink();
            DrawResolvedOutline(sink, path, fill, dark, light, custom, style);
            Assert(sink.Operations.Count == 1 && sink.Operations[0].Kind == "fill" &&
                sink.Operations[0].Argb == Color.FromArgb(22, 120, 130, 145).ToArgb(),
                "outline=false emitted a stroke or replaced the fill color");
        }

        for (int vector = 0; vector <= 1; vector++)
        {
            GoldenRender expected = RenderSingleOutline(true, false, vector == 1, 0, "", 0);
            GoldenRender actual = RenderSingleOutline(true, false, vector == 1, 8, "1,2,3", 255);
            AssertBytesEqual(expected.Frame.Bytes, actual.Frame.Bytes,
                "outline=false custom values changed " + (vector == 1 ? "vector" : "period") + " pixels");
        }
        GoldenRender fixedExpected = RenderSingleOutline(false, false, true, 0, "", 0);
        GoldenRender fixedActual = RenderSingleOutline(false, false, true, 8, "1,2,3", 255);
        AssertBytesEqual(fixedExpected.Frame.Bytes, fixedActual.Frame.Bytes,
            "outline=false custom values changed adaptiveColor=false pixels");
    }

    private static void Outline_ZeroWidthAndAlphaUseExactLegacyFormulas()
    {
        AssertClose(1.2f, (float)OutlineCall("Width", new object[] { 0, 9f }), "Width(0,9) broke the legacy lower bound");
        AssertClose(2.0f, (float)OutlineCall("Width", new object[] { 0, 18f }), "Width(0,18) broke maxRunSize/9");
        Assert((int)OutlineCall("Alpha", new object[] { 0, 22 }) == 35, "Alpha(0,22) broke the legacy lower bound");
        Assert((int)OutlineCall("Alpha", new object[] { 0, 255 }) == 153, "Alpha(0,255) broke opacity*60/100");
    }

    private static void Outline_EmptyColorWithOverridesKeepsLegacyTwoToneOffsets()
    {
        object style = ResolveOutline(true, 8, "", 255, 1);
        Assert((bool)OutlineValue(style, "AutomaticTwoTone"), "empty color did not select automatic two-tone");
        AssertClose(8f, (float)OutlineValue(style, "Width"), "automatic two-tone ignored width=8");
        Assert(OutlineInt(style, "Alpha") == 255, "automatic two-tone ignored alpha=255");
        using (GraphicsPath path = new GraphicsPath())
        using (SolidBrush fill = new SolidBrush(Color.FromArgb(22, 120, 130, 145)))
        using (Pen dark = new Pen(Color.FromArgb(255, 8, 12, 20), 8f))
        using (Pen light = new Pen(Color.FromArgb(255, 250, 252, 255), 8f))
        using (Pen custom = new Pen(Color.FromArgb(255, 120, 130, 145), 8f))
        {
            path.AddRectangle(new RectangleF(0f, 0f, 20f, 20f));
            RecordingOutlineDrawSink sink = new RecordingOutlineDrawSink();
            DrawResolvedOutline(sink, path, fill, dark, light, custom, style);
            Assert(sink.Operations.Count == 3 && sink.Operations[0].Kind == "stroke" &&
                sink.Operations[1].Kind == "stroke" && sink.Operations[2].Kind == "fill",
                "automatic two-tone did not emit dark/light strokes then fill");
            Assert(sink.Operations[0].Argb == Color.FromArgb(255, 8, 12, 20).ToArgb() &&
                sink.Operations[1].Argb == Color.FromArgb(255, 250, 252, 255).ToArgb(),
                "automatic two-tone invented a new palette");
            AssertClose(1.1f, sink.Operations[0].X, "dark stroke X offset changed");
            AssertClose(1.1f, sink.Operations[0].Y, "dark stroke Y offset changed");
            AssertClose(-1.1f, sink.Operations[1].X, "light stroke X offset changed");
            AssertClose(-1.1f, sink.Operations[1].Y, "light stroke Y offset changed");
            AssertClose(0f, sink.Operations[2].X, "fill X offset changed");
            AssertClose(0f, sink.Operations[2].Y, "fill Y offset changed");
        }
        byte[] expected = RenderLegacyOutlineReference(style, true);
        byte[] actual = RenderLegacyOutlineReference(style, false);
        AssertBytesEqual(expected, actual, "automatic two-tone overrides changed legacy-color reference RGBA");
    }

    private static void Outline_CustomColorUsesOneCenteredStrokeThenFill()
    {
        object style = ResolveOutline(true, 8, "1,2,3", 255, 0);
        Assert(!(bool)OutlineValue(style, "AutomaticTwoTone"), "custom color selected automatic two-tone");
        Assert(OutlineInt(style, "R") == 1 && OutlineInt(style, "G") == 2 && OutlineInt(style, "B") == 3,
            "custom RGB was not resolved verbatim");
        using (GraphicsPath path = new GraphicsPath())
        using (SolidBrush fill = new SolidBrush(Color.FromArgb(22, 120, 130, 145)))
        using (Pen dark = new Pen(Color.FromArgb(255, 8, 12, 20), 8f))
        using (Pen light = new Pen(Color.FromArgb(255, 250, 252, 255), 8f))
        using (Pen custom = new Pen(Color.FromArgb(255, 1, 2, 3), 8f))
        {
            path.AddRectangle(new RectangleF(0f, 0f, 20f, 20f));
            RecordingOutlineDrawSink sink = new RecordingOutlineDrawSink();
            DrawResolvedOutline(sink, path, fill, dark, light, custom, style);
            Assert(sink.Operations.Count == 2 && sink.Operations[0].Kind == "stroke" &&
                sink.Operations[1].Kind == "fill", "custom outline was not exactly one stroke then fill");
            Assert(sink.Operations[0].Argb == Color.FromArgb(255, 1, 2, 3).ToArgb(),
                "custom stroke was not ARGB(255,1,2,3)");
            Assert(sink.Operations[1].Argb == Color.FromArgb(22, 120, 130, 145).ToArgb(),
                "custom stroke replaced colorRgb fill");
            AssertClose(0f, sink.Operations[0].X, "custom stroke was not centered on X");
            AssertClose(0f, sink.Operations[0].Y, "custom stroke was not centered on Y");
            AssertClose(0f, sink.Operations[1].X, "custom fill inherited an outline offset");
            AssertClose(0f, sink.Operations[1].Y, "custom fill inherited an outline offset");
        }
        GoldenRender automaticWidth = RenderSingleOutline(true, true, false, 0, "1,2,3", 255);
        GoldenRender configuredWidth = RenderSingleOutline(true, true, false, 8, "1,2,3", 255);
        Assert(configuredWidth.ContentBox.Width > automaticWidth.ContentBox.Width &&
            configuredWidth.ContentBox.Height > automaticWidth.ContentBox.Height,
            "configured width did not expand the legacy period content box");
        GoldenRender fixedFill = RenderSingleOutline(false, false, true, 0, "", 0);
        GoldenRender fixedAutomatic = RenderSingleOutline(false, true, true, 8, "", 255);
        GoldenRender fixedCustom = RenderSingleOutline(false, true, true, 8, "1,2,3", 255);
        Assert(Sha256(fixedFill.Frame.Bytes) != Sha256(fixedCustom.Frame.Bytes),
            "adaptiveColor=false custom outline emitted no stroke pixels");
        Assert(Sha256(fixedAutomatic.Frame.Bytes) != Sha256(fixedCustom.Frame.Bytes),
            "adaptiveColor=false custom outline reused automatic two-tone pixels");
    }

    private static void Outline_BoundariesAndBucketContextsMatchPeriodAndVector()
    {
        int[] widths = new int[] { 0, 8 };
        int[] alphas = new int[] { 0, 255 };
        for (int wi = 0; wi < widths.Length; wi++)
        {
            for (int ai = 0; ai < alphas.Length; ai++)
            {
                for (int bucket = 0; bucket <= 2; bucket++)
                {
                    object style = ResolveOutline(true, widths[wi], "1,2,3", alphas[ai], bucket);
                    AssertClose(widths[wi] == 0 ? 2f : 8f, (float)OutlineValue(style, "Width"),
                        "width boundary failed in bucket " + bucket);
                    Assert(OutlineInt(style, "Alpha") == (alphas[ai] == 0 ? 35 : 255),
                        "alpha boundary failed in bucket " + bucket);
                }
            }
        }
        for (int i = 0; i < 2; i++)
        {
            int width = i == 0 ? 0 : 8;
            int alpha = i == 0 ? 0 : 255;
            AssertMultiOutlineFallbackMatchesVector(width, "1,2,3", alpha);
        }
        AssertBytesEqual(RenderBadgeOnlyOutline(0, "", 0), RenderBadgeOnlyOutline(8, "1,2,3", 255),
            "custom watermark outline changed badge pixels or colors");

        MonitorKey first = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 320, 240));
        MonitorKey second = new MonitorKey("DISPLAY2", new Rectangle(320, 0, 320, 240));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { second, first }), 1L);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, true);
        try
        {
            SetPrivateField(form, "_wmOutlineWidth", 8);
            SetPrivateField(form, "_wmOutlineColorRgb", "1,2,3");
            SetPrivateField(form, "_wmOutlineAlpha", 255);
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            int clears = stats.FrameClearCount;
            int builds = stats.PeriodBuildCount;
            int ulw = stats.UlwCallCount;
            SetPrivateField(form, "_wmOutlineColorRgb", "4,5,6");
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == clears + 1 && stats.PeriodBuildCount == builds + 1 &&
                stats.UlwCallCount == ulw + 1, "outline style change did not cause exactly one rebuild/presentation");
            clears = stats.FrameClearCount;
            builds = stats.PeriodBuildCount;
            ulw = stats.UlwCallCount;
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == clears && stats.PeriodBuildCount == builds && stats.UlwCallCount == ulw,
                "unchanged outline style caused a redundant rebuild/presentation");
            string[] fields = new string[] { "_wmOutlineWidth", "_wmOutlineAlpha" };
            object[] values = new object[] { 7, 254 };
            for (int i = 0; i < fields.Length; i++)
            {
                SetPrivateField(form, fields[i], values[i]);
                form.RedrawLayeredWatermark();
                Assert(stats.FrameClearCount == clears + 1 && stats.PeriodBuildCount == builds + 1 &&
                    stats.UlwCallCount == ulw + 1, fields[i] + " did not cause exactly one rebuild/presentation");
                clears = stats.FrameClearCount;
                builds = stats.PeriodBuildCount;
                ulw = stats.UlwCallCount;
            }
        }
        finally { form.Dispose(); }
    }

    private static void Outline_LegacySingleMonitorAutomaticPixelsRemainIdentical()
    {
        GoldenRender rendered = RenderSingleOutline(true, true, false, 0, "", 0);
        string path = Path.Combine(Path.Combine("tests", "golden"), "single-adaptive-period-outline-auto.rgba.gz");
        Assert(File.Exists(path), "missing legacy automatic outline golden");
        AssertBytesEqual(ReadCompressed(path), rendered.Frame.Bytes,
            "default automatic outline changed legacy single-monitor RGBA");
        Assert(rendered.ComposeCount == 0, "legacy single-monitor case entered multi-monitor composition");
    }

    private static string Hex(byte[] bytes)
    {
        StringBuilder text = new StringBuilder(bytes.Length * 2);
        for (int i = 0; i < bytes.Length; i++) text.Append(bytes[i].ToString("x2"));
        return text.ToString();
    }

    private static string Sha256(byte[] bytes)
    {
        using (SHA256 sha = SHA256.Create()) return Hex(sha.ComputeHash(bytes));
    }

    private static string Sha256File(string path)
    {
        using (FileStream stream = File.OpenRead(path))
        using (SHA256 sha = SHA256.Create()) return Hex(sha.ComputeHash(stream));
    }

    private static byte[] ReadCompressed(string path)
    {
        using (FileStream input = File.OpenRead(path))
        using (GZipStream gzip = new GZipStream(input, CompressionMode.Decompress))
        using (MemoryStream output = new MemoryStream())
        {
            byte[] buffer = new byte[65536];
            while (true)
            {
                int read = gzip.Read(buffer, 0, buffer.Length);
                if (read <= 0) break;
                output.Write(buffer, 0, read);
            }
            return output.ToArray();
        }
    }

    private static void WriteCompressed(string path, byte[] bytes)
    {
        using (FileStream output = File.Create(path))
        using (GZipStream gzip = new GZipStream(output, CompressionMode.Compress))
            gzip.Write(bytes, 0, bytes.Length);
    }

    private static string JsonEscape(string value)
    {
        if (value == null) return "";
        return value.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private static void Compose_SingleMonitorUsesLegacyPathAndMatchesGolden()
    {
        string[] names = new string[]
        {
            "single-adaptive-period-outline-off",
            "single-adaptive-period-outline-auto",
            "single-adaptive-vector-outline-auto",
            "single-fixed-vector-outline-off"
        };
        bool[] adaptive = new bool[] { true, true, true, false };
        bool[] outline = new bool[] { false, true, true, false };
        bool[] vector = new bool[] { false, false, true, true };
        for (int i = 0; i < names.Length; i++)
        {
            GoldenRender rendered = RenderSingleGolden(adaptive[i], outline[i], vector[i]);
            string path = Path.Combine(Path.Combine("tests", "golden"), names[i] + ".rgba.gz");
            Assert(File.Exists(path), "missing required golden fixture " + path);
            byte[] expected = ReadCompressed(path);
            AssertBytesEqual(expected, rendered.Frame.Bytes, names[i] + " legacy RGBA bytes differ");
            Assert(rendered.Frame.Width == 1920 && rendered.Frame.Height == 1080 &&
                rendered.Frame.Stride == 1920 * 4 && rendered.Frame.Format == PixelFormat.Format32bppArgb,
                names[i] + " golden metadata changed");
        }
    }

    private static void Frame_EmptyTopologyDoesNotClearOrPresent()
    {
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(null, factory, presenter, true, false);
        try
        {
            RenderOperationStats stats = Stats(form);
            stats.PresentedSequence = 9L;
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == 0 && stats.PeriodBuildCount == 0 && stats.UlwCallCount == 0,
                "empty topology cleared, built periods, or called ULW");
            Assert(stats.PresentedSequence == 9L && presenter.Frames.Count == 0 && factory.CreateCount == 0 &&
                ComposeCount(form) == 0, "empty topology changed the presented sequence or allocated a frame");
        }
        finally { form.Dispose(); }
    }

    private static void Schedule_60000MsOtherDutiesCauseNoContentRedraw()
    {
        FakeRenderClock clock = new FakeRenderClock();
        RenderDutyScheduler scheduler = new RenderDutyScheduler(clock);
        scheduler.SetContentInterval(60000);
        scheduler.SetContentInterval(0);
        scheduler.SetContentInterval(60001);
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 64, 64));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key), factory, presenter, false, false);
        int redraws = 0;
        try
        {
            for (int elapsed = 100; elapsed < 60000; elapsed += 100)
            {
                clock.AdvanceMs(100);
                bool otherDuty = elapsed % 300 == 0 || elapsed % 200 == 0 ||
                    elapsed % 1000 == 0 || elapsed % 500 == 0;
                if (!otherDuty) continue;
                Assert(!scheduler.ConsumeImmediateRedraw(), "TopMost/hover/WDA/UI duty marked an immediate redraw at " + elapsed + " ms");
                Assert(!scheduler.ConsumeContentTick(), "TopMost/hover/WDA/UI duty caused content redraw at " + elapsed + " ms");
            }
            clock.AdvanceMs(99);
            Assert(!scheduler.ConsumeContentTick(), "content tick was due at 59999 ms");
            clock.AdvanceMs(1);
            if (scheduler.ConsumeContentTick())
            {
                redraws++;
                form.SafeRedrawLayeredWatermark();
            }
            Assert(redraws == 1 && Stats(form).FrameClearCount == 1 && presenter.Frames.Count == 1,
                "60000 ms content duty did not produce exactly one real redraw");
        }
        finally { form.Dispose(); }
    }

    private static void Schedule_DirtyEventsAreImmediateAndCoalesced()
    {
        FakeRenderClock clock = new FakeRenderClock();
        RenderDutyScheduler scheduler = new RenderDutyScheduler(clock);
        RenderDirtyReason[] reasons = new RenderDirtyReason[]
        {
            RenderDirtyReason.Startup, RenderDirtyReason.Policy, RenderDirtyReason.Topology,
            RenderDirtyReason.Hover, RenderDirtyReason.BucketChanged
        };
        for (int i = 0; i < reasons.Length; i++)
        {
            scheduler.MarkDirty(reasons[i]);
            Assert(scheduler.ConsumeImmediateRedraw(), reasons[i] + " did not request immediate redraw");
            Assert(!scheduler.ConsumeImmediateRedraw(), reasons[i] + " was consumed more than once");
        }

        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 64, 64));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key), factory, presenter, false, false);
        try
        {
            for (int repeat = 0; repeat < 2; repeat++)
                for (int i = 0; i < reasons.Length; i++) scheduler.MarkDirty(reasons[i]);
            int redraws = 0;
            if (scheduler.ConsumeImmediateRedraw())
            {
                redraws++;
                form.SafeRedrawLayeredWatermark();
            }
            Assert(!scheduler.ConsumeImmediateRedraw(), "coalesced events produced a second immediate token");
            Assert(redraws == 1 && Stats(form).FrameClearCount == 1 && presenter.Frames.Count == 1,
                "events repeated before BeginInvoke did not coalesce into one real redraw");
        }
        finally { form.Dispose(); }
    }

    private static void ExpectRetry(RenderDutyScheduler scheduler, FakeRenderClock clock, int delayMs)
    {
        clock.AdvanceMs(delayMs - 1);
        Assert(!scheduler.ConsumeUlwRetry(), "ULW retry fired before " + delayMs + " ms");
        clock.AdvanceMs(1);
        Assert(scheduler.ConsumeUlwRetry(), "ULW retry did not fire at " + delayMs + " ms");
    }

    private static void Ulw_FailureKeepsPresentedSignatureAndUsesIndependentBackoff()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 320, 240));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key), factory, presenter, false, false);
        FakeRenderClock clock = new FakeRenderClock();
        SetPrivateField(form, "_renderDutyScheduler", new RenderDutyScheduler(clock));
        RenderDutyScheduler scheduler = Scheduler(form);
        scheduler.SetContentInterval(60000);
        try
        {
            form.SafeRedrawLayeredWatermark();
            string presented = PresentedSignature(form);
            Rectangle presentedBounds = PresentedBounds(form);
            Assert(Stats(form).PresentedSequence == 1 && presenter.PresentedFrames.Count == 1,
                "test fixture did not commit its initial presentation");

            SetPrivateField(form, "_opacity", 23);
            presenter.Succeeds = false;
            presenter.Win32Error = 5;
            form.SafeRedrawLayeredWatermark();
            Assert(Stats(form).PresentedSequence == 1 && PresentedSignature(form) == presented &&
                PresentedBounds(form).Equals(presentedBounds) && presenter.PresentedFrames.Count == 1,
                "Win32 5 changed the presented signature, bounds, or sequence");

            int[] delays = new int[] { 1000, 2000, 4000, 5000, 5000 };
            for (int i = 0; i < delays.Length; i++)
            {
                ExpectRetry(scheduler, clock, delays[i]);
                form.SafeRedrawLayeredWatermark();
                Assert(Stats(form).PresentedSequence == 1 && PresentedSignature(form) == presented &&
                    presenter.PresentedFrames.Count == 1, "failed retry committed a presentation at index " + i);
            }

            clock.AdvanceMs(60000);
            int attempts = presenter.Frames.Count;
            Assert(!scheduler.ConsumeContentTick(), "content tick bypassed the pending ULW backoff");
            Assert(presenter.Frames.Count == attempts, "content tick caused a redraw during ULW backoff");

            scheduler.MarkDirty(RenderDirtyReason.Policy);
            Assert(scheduler.ConsumeImmediateRedraw(), "policy dirty did not bypass ULW retry immediately");
            presenter.Succeeds = true;
            form.SafeRedrawLayeredWatermark();
            Assert(Stats(form).PresentedSequence == 2 && presenter.PresentedFrames.Count == 2 &&
                PresentedSignature(form) != presented, "successful recovery did not commit exactly one candidate");

            SetPrivateField(form, "_opacity", 24);
            presenter.Succeeds = false;
            form.SafeRedrawLayeredWatermark();
            Bitmap previousManagedFrame = (Bitmap)GetPrivateField(form, "_frameBitmap");
            previousManagedFrame.Dispose();
            SetPrivateField(form, "_frameBitmap", null);
            factory.FailNextFrame = true;
            scheduler.MarkDirty(RenderDirtyReason.Policy);
            Assert(scheduler.ConsumeImmediateRedraw(), "policy dirty did not bypass the reset 1000 ms retry");
            form.SafeRedrawLayeredWatermark();
            Assert(Stats(form).PresentedSequence == 2 && factory.FrameAllocationFailureCount == 1,
                "test fixture did not inject a frame failure during immediate retry");
            ExpectRetry(scheduler, clock, 1000);
            presenter.Succeeds = true;
            form.SafeRedrawLayeredWatermark();
            Assert(Stats(form).PresentedSequence == 3 && presenter.PresentedFrames.Count == 3,
                "successful ULW did not reset retry backoff to 1000 ms");
        }
        finally { form.Dispose(); }
    }

    private static void Ulw_ResizeFailureKeepsPreviousPresentationAndRetriesCandidate()
    {
        MonitorKey original = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(original), factory, presenter, false, false);
        FakeRenderClock clock = new FakeRenderClock();
        SetPrivateField(form, "_renderDutyScheduler", new RenderDutyScheduler(clock));
        try
        {
            form.SafeRedrawLayeredWatermark();
            string presented = PresentedSignature(form);
            TopologySnapshot resized = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[]
            {
                original, new MonitorKey("DISPLAY2", new Rectangle(1920, 0, 1920, 1080))
            }), 2L);
            SetPrivateField(form, "_renderTopologyOverride", resized);
            presenter.Succeeds = false;
            presenter.Win32Error = 5;
            form.SafeRedrawLayeredWatermark();

            Assert(PresentedSignature(form) == presented &&
                PresentedBounds(form).Equals(new Rectangle(0, 0, 1920, 1080)) &&
                Stats(form).PresentedSequence == 1 && presenter.PresentedFrames.Count == 1,
                "failed 3840x1080 candidate replaced the 1920x1080 presentation");
            Assert(presenter.LastPresentedFrame.VirtualBounds.Equals(new Rectangle(0, 0, 1920, 1080)),
                "last successfully presented OS frame was not preserved");
            Assert(Object.ReferenceEquals(GetPrivateField(form, "_candidateTopology"), resized) &&
                ((Rectangle)GetPrivateField(form, "_candidateRenderBounds")).Equals(new Rectangle(0, 0, 3840, 1080)),
                "failed resize did not retain the candidate topology/dimensions");

            Scheduler(form).MarkDirty(RenderDirtyReason.Topology);
            Assert(Scheduler(form).ConsumeImmediateRedraw(), "topology dirty did not bypass resize retry delay");
            presenter.Succeeds = true;
            form.SafeRedrawLayeredWatermark();
            Assert(Stats(form).PresentedSequence == 2 && presenter.PresentedFrames.Count == 2 &&
                PresentedBounds(form).Equals(new Rectangle(0, 0, 3840, 1080)) &&
                presenter.LastPresentedFrame.VirtualBounds.Equals(new Rectangle(0, 0, 3840, 1080)),
                "topology dirty did not retry and commit the retained 3840x1080 candidate");
        }
        finally { form.Dispose(); }
    }

    private static void Diagnostics_SampleFrameUlwWatchdogAreDistinct()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 640, 540));
        TopologySnapshot topology = OneMonitorTopology(key);
        CollectingRenderDiagnostics diagnostics = new CollectingRenderDiagnostics();
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, false, false);
        SetPrivateField(form, "_renderDiagnostics", diagnostics);
        RenderDiagnosticSnapshot snapshot = DiagnosticSnapshot(form);
        string previousUiOperation = (string)GetPrivateStaticField(typeof(WatermarkForm), "_uiLastOperation");
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        sampler.Fail(key, "GDI capture failed");
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); }, diagnostics, snapshot);
        try
        {
            worker.RunOnce();
            Assert(diagnostics.Count("sample") == 1 && diagnostics.Count("ulw") == 0,
                "sample failure was missing or misattributed to ULW");

            factory.FailNextFrame = true;
            form.SafeRedrawLayeredWatermark();
            Assert(diagnostics.Count("frame") == 1 && diagnostics.Count("ulw") == 0,
                "frame failure was missing or misattributed to ULW");

            presenter.Succeeds = false;
            presenter.Win32Error = 5;
            form.SafeRedrawLayeredWatermark();
            SetPrivateStaticField(typeof(WatermarkForm), "_uiLastOperation", "frame-build");
            form.ReportUiWatchdogStall(3.5);
        }
        finally
        {
            SetPrivateStaticField(typeof(WatermarkForm), "_uiLastOperation", previousUiOperation);
            worker.Dispose();
            form.Dispose();
        }

        Assert(diagnostics.Entries.Count == 4 && diagnostics.Count("sample") == 1 &&
            diagnostics.Count("frame") == 1 && diagnostics.Count("ulw") == 1 && diagnostics.Count("watchdog") == 1,
            "injected failures did not emit exactly one sample/frame/ULW/watchdog transition");
        DiagnosticEntry sample = diagnostics.Entries[0];
        DiagnosticEntry frame = diagnostics.Entries[1];
        DiagnosticEntry ulw = diagnostics.Entries[2];
        DiagnosticEntry watchdog = diagnostics.Entries[3];
        Assert(sample.Category == "sample" && sample.Fields.IndexOf("key=", StringComparison.Ordinal) >= 0 &&
            sample.Fields.IndexOf("generation=1", StringComparison.Ordinal) >= 0 &&
            sample.Fields.IndexOf("wda=NonBlock", StringComparison.Ordinal) >= 0 &&
            sample.Fields.IndexOf("trust=CaptureFailed", StringComparison.Ordinal) >= 0 &&
            sample.Fields.IndexOf("bucketSource=Fallback", StringComparison.Ordinal) >= 0 &&
            sample.Fields.IndexOf("error=", StringComparison.Ordinal) >= 0, "sample diagnostics omitted required attribution fields");
        Assert(frame.Fields.IndexOf("topology=", StringComparison.Ordinal) >= 0 &&
            frame.Fields.IndexOf("dimensions=640x540", StringComparison.Ordinal) >= 0 &&
            frame.Fields.IndexOf("bytes=1382400", StringComparison.Ordinal) >= 0 &&
            frame.Fields.IndexOf("error=OutOfMemoryException", StringComparison.Ordinal) >= 0,
            "frame diagnostics omitted topology/dimensions/bytes/error: " + frame.Fields);
        Assert(ulw.Fields.IndexOf("win32=5", StringComparison.Ordinal) >= 0 &&
            ulw.Fields.IndexOf("retry=1000", StringComparison.Ordinal) >= 0 &&
            ulw.Fields.IndexOf("presented=0", StringComparison.Ordinal) >= 0 &&
            ulw.Fields.IndexOf("dimensions=640x540", StringComparison.Ordinal) >= 0,
            "ULW diagnostics omitted Win32/retry/presented/dimensions: " + ulw.Fields);
        Assert(watchdog.Fields.IndexOf("lastOp=frame-build", StringComparison.Ordinal) >= 0 &&
            watchdog.Fields.IndexOf("sampleSeq=1", StringComparison.Ordinal) >= 0 &&
            watchdog.Fields.IndexOf("frameSeq=2", StringComparison.Ordinal) >= 0 &&
            watchdog.Fields.IndexOf("ulwSeq=1", StringComparison.Ordinal) >= 0 &&
            watchdog.Fields.IndexOf("presentedSeq=0", StringComparison.Ordinal) >= 0,
            "watchdog diagnostics omitted lastOp or phase sequences: " + watchdog.Fields);
        for (int i = 0; i < diagnostics.Entries.Count; i++)
        {
            string fields = diagnostics.Entries[i].Fields;
            Assert(fields.IndexOf("pixels=", StringComparison.OrdinalIgnoreCase) < 0 &&
                fields.IndexOf("rgba=", StringComparison.OrdinalIgnoreCase) < 0 &&
                fields.IndexOf("DEADBEEF", StringComparison.OrdinalIgnoreCase) < 0,
                "diagnostic event contained captured pixel data");
        }

        FakeRenderClock rateClock = new FakeRenderClock();
        CollectingRenderDiagnostics rateLog = new CollectingRenderDiagnostics();
        RateLimitedRenderDiagnostics rateLimited = new RateLimitedRenderDiagnostics(rateClock, rateLog.Write);
        rateLimited.Transition("frame", "build-failed", "topology=7 dimensions=640x540 bytes=1382400 error=first");
        rateLimited.Transition("frame", "build-failed", "topology=7 dimensions=640x540 bytes=1382400 error=first");
        rateClock.AdvanceMs(299000);
        rateLimited.Transition("frame", "build-failed", "topology=7 dimensions=640x540 bytes=1382400 error=first");
        Assert(rateLog.Messages.Count == 1, "identical category/transition/key failures were not rate-limited for 300 seconds");
        rateClock.AdvanceMs(1000);
        rateLimited.Transition("frame", "build-failed", "topology=7 dimensions=640x540 bytes=1382400 error=first");
        Assert(rateLog.Messages.Count == 2, "identical failure did not become eligible after 300 seconds");
    }

    private static string ProductSourcePath(string relativeName)
    {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        for (int i = 0; i < 8; i++)
        {
            if (File.Exists(Path.Combine(dir, "WatermarkServer.cs")) &&
                File.Exists(Path.Combine(dir, "client\\WatermarkOverlay.cs")))
                return Path.Combine(Path.Combine(dir, "client"), relativeName);
            DirectoryInfo parent = Directory.GetParent(dir);
            if (parent == null) break;
            dir = parent.FullName;
        }
        throw new Exception("repository root not found");
    }

    private static bool UiDecision(string name, params object[] args)
    {
        MethodInfo method = typeof(WatermarkForm).GetMethod(name,
            BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (method == null) throw new MissingMethodException(typeof(WatermarkForm).FullName + "." + name);
        return (bool)method.Invoke(null, args);
    }

    private static void Diagnostics_StartupWatchdogWaitsForFirstPresentAndForceArms()
    {
        long startup = new DateTime(2026, 12, 8, 10, 0, 0).Ticks;
        long heartbeat = startup;
        long beforePresent = startup + 5L * TimeSpan.TicksPerSecond;
        Assert(!UiDecision("ShouldArmUiWatchdog",beforePresent, startup, 0L),
            "the watchdog armed during the startup first-frame window");
        Assert(!UiDecision("ShouldLogUiWatchdogStall",beforePresent, 0L, heartbeat),
            "a startup first-frame stall emitted the watchdog diagnostic before first present");

        long firstPresent = startup + 6L * TimeSpan.TicksPerSecond;
        long afterGrace = firstPresent + 4L * TimeSpan.TicksPerSecond;
        Assert(UiDecision("ShouldArmUiWatchdog",afterGrace, startup, firstPresent),
            "the first successful ULW present did not arm the watchdog");
        Assert(UiDecision("ShouldLogUiWatchdogStall",afterGrace, firstPresent, heartbeat),
            "a post-startup stall after first present did not emit the watchdog diagnostic");
        Assert(UiDecision("ShouldExitUiWatchdogStall",afterGrace, firstPresent, heartbeat),
            "a real post-startup stall after the arm grace did not permit the watchdog exit");

        long slowFirstPresent = startup + 4200L * TimeSpan.TicksPerMillisecond;
        long justAfterPresent = slowFirstPresent + 250L * TimeSpan.TicksPerMillisecond;
        Assert(!UiDecision("ShouldExitUiWatchdogStall",justAfterPresent, slowFirstPresent, heartbeat),
            "a successful first ULW older than 4.2s caused an immediate exit inside the arm grace");
        Assert(!UiDecision("ShouldLogUiWatchdogStall",justAfterPresent, slowFirstPresent, heartbeat),
            "a successful first ULW inside the arm grace emitted a stall log");

        long forceAt = startup + 30L * TimeSpan.TicksPerSecond;
        Assert(UiDecision("ShouldArmUiWatchdog",forceAt, startup, 0L),
            "the absolute 30-second startup force-arm cap did not fire");
        Assert(UiDecision("ShouldLogUiWatchdogStall",forceAt + 4L * TimeSpan.TicksPerSecond,
            forceAt, heartbeat), "a real startup hang after the force-arm cap did not emit");
        Assert(UiDecision("ShouldExitUiWatchdogStall",forceAt + 5L * TimeSpan.TicksPerSecond,
            forceAt, heartbeat), "a real startup hang after the force-arm cap did not permit exit");

        string source = File.ReadAllText(ProductSourcePath("WatermarkOverlay.cs"), Encoding.UTF8);
        string loop = source.Substring(source.IndexOf("private void StartUiWatchdog()", StringComparison.Ordinal));
        loop = loop.Substring(0, loop.IndexOf("private static void LogSlowRedraw", StringComparison.Ordinal));
        Assert(loop.IndexOf("if (ShouldExitUiWatchdogStall(nowTicks, armed, beat))", StringComparison.Ordinal) >= 0,
            "the production watchdog EXIT branch bypasses the arm-age grace");
        Assert(loop.IndexOf("ShouldExitUiWatchdogStall(DateTime.Now.Ticks, armed, beat2)", StringComparison.Ordinal) >= 0,
            "the final pre-exit recheck bypasses the arm-age grace");
        Assert(source.IndexOf("if (ulwOk)", StringComparison.Ordinal) >= 0 &&
            source.IndexOf("Interlocked.CompareExchange(ref _uiWatchdogArmedTicks", StringComparison.Ordinal) >= 0,
            "the production first-successful-ULW arming site is missing");
    }

    private static void Sample_NonInteractiveRejectionSkipsAuditButProtectedStillEmits()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = NonBlockTracker();
        tracker.OnSessionChanged(false);
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        CollectingRenderDiagnostics diagnostics = new CollectingRenderDiagnostics();
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); }, diagnostics,
            new RenderDiagnosticSnapshot());
        try
        {
            worker.RunOnce();
            Assert(diagnostics.Count("sample") == 0,
                "routine NonInteractive rejection emitted a server-bound sample audit");

            tracker.OnSessionChanged(true);
            tracker.OnAffinityApplied(DisplayAffinityState.Block);
            worker.RunOnce();
            Assert(diagnostics.Count("sample") == 1,
                "ProtectedOrUnknown rejection did not keep its audit emission");
            Assert(diagnostics.Entries[0].Fields.IndexOf("trust=ProtectedOrUnknown", StringComparison.Ordinal) >= 0,
                "the remaining rejection was not ProtectedOrUnknown: " + diagnostics.Entries[0].Fields);
        }
        finally { worker.Dispose(); }
    }

    private static string ActualOsVersion()
    {
        try
        {
            using (Microsoft.Win32.RegistryKey key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"))
            {
                if (key != null)
                {
                    object major = key.GetValue("CurrentMajorVersionNumber");
                    object minor = key.GetValue("CurrentMinorVersionNumber");
                    object build = key.GetValue("CurrentBuildNumber");
                    object revision = key.GetValue("UBR");
                    if (major != null && minor != null && build != null && revision != null)
                        return major.ToString() + "." + minor.ToString() + "." + build.ToString() + "." + revision.ToString();
                }
            }
        }
        catch { }
        return Environment.OSVersion.VersionString;
    }

    private static int CaptureLegacyGoldens(string directory)
    {
        Directory.CreateDirectory(directory);
        string[] names = new string[]
        {
            "single-adaptive-period-outline-off",
            "single-adaptive-period-outline-auto",
            "single-adaptive-vector-outline-auto",
            "single-fixed-vector-outline-off"
        };
        bool[] adaptive = new bool[] { true, true, true, false };
        bool[] outline = new bool[] { false, true, true, false };
        bool[] vector = new bool[] { false, false, true, true };
        StringBuilder manifest = new StringBuilder();
        manifest.Append("{\n  \"schema\": 1,\n  \"channelOrder\": \"stored-BitmapData-order\",\n");
        manifest.Append("  \"osVersion\": \"").Append(JsonEscape(ActualOsVersion())).Append("\",\n");
        string fontPath = Path.Combine(Path.Combine(Environment.GetEnvironmentVariable("windir"), "Fonts"), "msyh.ttc");
        Assert(File.Exists(fontPath), "Microsoft YaHei font file is unavailable at " + fontPath);
        manifest.Append("  \"resolvedFontFamily\": \"Microsoft YaHei\",\n  \"resolvedFontFile\": \"")
            .Append(JsonEscape(fontPath)).Append("\",\n  \"resolvedFontSha256\": \"")
            .Append(Sha256File(fontPath)).Append("\",\n  \"fixtures\": [\n");
        for (int i = 0; i < names.Length; i++)
        {
            GoldenRender rendered = RenderSingleGolden(adaptive[i], outline[i], vector[i]);
            Assert(rendered.ComposeCount == 0, "capture used multi-monitor composition for " + names[i]);
            string file = names[i] + ".rgba.gz";
            WriteCompressed(Path.Combine(directory, file), rendered.Frame.Bytes);
            string hash = Sha256(rendered.Frame.Bytes);
            manifest.Append("    {\"name\": \"").Append(file).Append("\", \"width\": ")
                .Append(rendered.Frame.Width).Append(", \"height\": ").Append(rendered.Frame.Height)
                .Append(", \"stride\": ").Append(rendered.Frame.Stride)
                .Append(", \"pixelFormat\": \"Format32bppArgb\", \"rgbaSha256\": \"")
                .Append(hash).Append("\"}");
            if (i + 1 < names.Length) manifest.Append(',');
            manifest.Append('\n');
            Console.WriteLine("CAPTURE " + file + " bytes=" + rendered.Frame.Bytes.Length + " sha256=" + hash);
        }
        manifest.Append("  ]\n}\n");
        File.WriteAllText(Path.Combine(directory, "single-monitor-manifest.json"), manifest.ToString(), new UTF8Encoding(false));
        Console.WriteLine("CAPTURE manifest=" + Path.Combine(directory, "single-monitor-manifest.json"));
        return 0;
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
        // Task 4: 显式 global 钉住 smart-v1 签名 (缓存默认已翻转为 Local)。
        MonitorBucketCache buckets = new MonitorBucketCache();
        buckets.SetScope(AdaptiveScope.Global);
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

    private static void Grid_CellMediansMatch4x3HistogramBins()
    {
        // 每格填入互不相同的灰度(含纯红/绿/蓝格), 验证 4x3 分箱互不串格且亮度公式正确;
        // 第 5 格为 384+384 双峰, 钉死格中位数与 40 点算法一致的上中位数(sorted[Count/2])约定。
        SyntheticCapture capture = new SyntheticCapture(MonitorSampleGrid.SampleWidth * 3);
        for (int cell = 0; cell < MonitorSampleGrid.CellCount; cell++)
        {
            int col = cell % MonitorSampleGrid.Columns;
            int row = cell / MonitorSampleGrid.Columns;
            int x0 = col * (MonitorSampleGrid.SampleWidth / MonitorSampleGrid.Columns);
            int y0 = row * (MonitorSampleGrid.SampleHeight / MonitorSampleGrid.Rows);
            int x1 = x0 + MonitorSampleGrid.SampleWidth / MonitorSampleGrid.Columns;
            int y1 = y0 + MonitorSampleGrid.SampleHeight / MonitorSampleGrid.Rows;
            if (cell == 5)
            {
                for (int y = y0; y < y0 + 12; y++)
                    for (int x = x0; x < x1; x++) capture.SetGray(x, y, 10);
                for (int y = y0 + 12; y < y1; y++)
                    for (int x = x0; x < x1; x++) capture.SetGray(x, y, 200);
            }
            else if (cell == 2)
            {
                for (int y = y0; y < y1; y++)
                    for (int x = x0; x < x1; x++) capture.SetPixel(x, y, 255, 0, 0); // 亮度 76
            }
            else if (cell == 6)
            {
                for (int y = y0; y < y1; y++)
                    for (int x = x0; x < x1; x++) capture.SetPixel(x, y, 0, 255, 0); // 亮度 149
            }
            else if (cell == 10)
            {
                for (int y = y0; y < y1; y++)
                    for (int x = x0; x < x1; x++) capture.SetPixel(x, y, 0, 0, 255); // 亮度 29
            }
            else
            {
                int gray = 10 * cell + 5;
                for (int y = y0; y < y1; y++)
                    for (int x = x0; x < x1; x++) capture.SetGray(x, y, gray);
            }
        }
        int[] cells = new int[MonitorSampleGrid.CellCount];
        Assert(GdiMonitorPixelSampler.TryComputeCellMedians(capture.Buffer, capture.Stride, cells),
            "single-pass grid computation failed on a valid 128x72 LockBits buffer");
        int[] expected = new int[] { 5, 15, 76, 35, 45, 200, 149, 75, 85, 95, 29, 115 };
        AssertIntsEqual(expected, cells, "4x3 cell medians did not match the per-cell histogram bins");
    }

    private static void Grid_OddSizedPixelMappingCoversBoundaryCoordinates()
    {
        // 规范映射 column = x*4/128、row = y*3/72: 先乘后除的整数语义与全部边界/末像素坐标。
        Assert(MonitorSampleGrid.CellIndex(0, 0) == 0, "top-left pixel did not map to cell 0");
        Assert(MonitorSampleGrid.CellIndex(31, 0) == 0 && MonitorSampleGrid.CellIndex(32, 0) == 1,
            "column boundary x=31/32 did not map to cells 0/1");
        Assert(MonitorSampleGrid.CellIndex(63, 0) == 1 && MonitorSampleGrid.CellIndex(64, 0) == 2,
            "column boundary x=63/64 did not map to cells 1/2");
        Assert(MonitorSampleGrid.CellIndex(95, 0) == 2 && MonitorSampleGrid.CellIndex(96, 0) == 3,
            "column boundary x=95/96 did not map to cells 2/3");
        Assert(MonitorSampleGrid.CellIndex(127, 0) == 3, "rightmost pixel did not map to column 3");
        Assert(MonitorSampleGrid.CellIndex(0, 23) == 0 && MonitorSampleGrid.CellIndex(0, 24) == 4,
            "row boundary y=23/24 did not map to cells 0/4");
        Assert(MonitorSampleGrid.CellIndex(127, 47) == 7 && MonitorSampleGrid.CellIndex(0, 48) == 8,
            "row boundary y=47/48 did not map to cells 7/8");
        Assert(MonitorSampleGrid.CellIndex(127, 71) == 11 && MonitorSampleGrid.CellIndex(96, 71) == 11,
            "bottom-right pixels did not map to cell 11");

        int[] counts = new int[MonitorSampleGrid.CellCount];
        for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
            for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++)
                counts[MonitorSampleGrid.CellIndex(x, y)]++;
        for (int i = 0; i < counts.Length; i++)
            Assert(counts[i] == 768, "cell " + i + " received " + counts[i] + " pixels instead of 768");

        // 直方图路径的归属验证: 画布全黑, 每次只把一个格的精确矩形涂白, 只有该格中位数为 255。
        for (int cell = 0; cell < MonitorSampleGrid.CellCount; cell++)
        {
            int col = cell % MonitorSampleGrid.Columns;
            int row = cell / MonitorSampleGrid.Columns;
            SyntheticCapture capture = new SyntheticCapture(MonitorSampleGrid.SampleWidth * 3);
            for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
                for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++) capture.SetGray(x, y, 0);
            for (int y = row * (MonitorSampleGrid.SampleHeight / MonitorSampleGrid.Rows);
                y < (row + 1) * (MonitorSampleGrid.SampleHeight / MonitorSampleGrid.Rows); y++)
                for (int x = col * (MonitorSampleGrid.SampleWidth / MonitorSampleGrid.Columns);
                    x < (col + 1) * (MonitorSampleGrid.SampleWidth / MonitorSampleGrid.Columns); x++)
                    capture.SetGray(x, y, 255);
            int[] cells = new int[MonitorSampleGrid.CellCount];
            Assert(GdiMonitorPixelSampler.TryComputeCellMedians(capture.Buffer, capture.Stride, cells),
                "grid computation failed for cell " + cell + " rectangle");
            for (int i = 0; i < cells.Length; i++)
                Assert(cells[i] == (i == cell ? 255 : 0),
                    "cell " + cell + " rectangle produced median " + cells[i] + " in cell " + i);
        }

        // 带垃圾填充字节的 stride(如 388)不得改变任何格中位数。
        SyntheticCapture reference = new SyntheticCapture(MonitorSampleGrid.SampleWidth * 3);
        SyntheticCapture padded = new SyntheticCapture(MonitorSampleGrid.SampleWidth * 3 + 4);
        for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
            for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++)
            {
                int gray = (x * 7 + y * 13) % 256;
                reference.SetGray(x, y, gray);
                padded.SetGray(x, y, gray);
            }
        int[] referenceCells = new int[MonitorSampleGrid.CellCount];
        int[] paddedCells = new int[MonitorSampleGrid.CellCount];
        Assert(GdiMonitorPixelSampler.TryComputeCellMedians(reference.Buffer, reference.Stride, referenceCells),
            "grid computation failed on gradient reference");
        Assert(GdiMonitorPixelSampler.TryComputeCellMedians(padded.Buffer, padded.Stride, paddedCells),
            "grid computation failed on padded stride");
        AssertIntsEqual(referenceCells, paddedCells, "padded stride changed cell medians");
    }

    private static void Grid_ComplexBackgroundPreservesSpatialDistribution()
    {
        // 复杂背景: 左暗右亮 + 中部横向条带 + 左下角覆盖 + 左上格内 288 个高亮噪点。
        SyntheticCapture capture = new SyntheticCapture(MonitorSampleGrid.SampleWidth * 3);
        for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
        {
            for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++)
            {
                int gray;
                if (y >= 24 && y < 48) gray = 100;
                else if (x < 64) gray = 18;
                else if (x < 96) gray = 230;
                else gray = 240;
                capture.SetGray(x, y, gray);
            }
        }
        for (int y = 9; y < 18; y++)
            for (int x = 0; x < 32; x++)
                capture.SetGray(x, y, 255);
        for (int y = 48; y < MonitorSampleGrid.SampleHeight; y++)
            for (int x = 0; x < 32; x++)
                capture.SetGray(x, y, 25);

        int[] cells = new int[MonitorSampleGrid.CellCount];
        Assert(GdiMonitorPixelSampler.TryComputeCellMedians(capture.Buffer, capture.Stride, cells),
            "grid computation failed on complex background");
        int[] expected = new int[] { 18, 18, 230, 240, 100, 100, 100, 100, 25, 18, 230, 240 };
        AssertIntsEqual(expected, cells, "complex background cell medians lost their spatial distribution");

        int median;
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(capture.Buffer, capture.Stride, out median),
            "full-screen median failed on complex background");
        Assert(median == 100, "complex background full-screen median expected 100 but was " + median);
    }

    private static void Grid_FullScreenMedianAlgorithmUnchanged()
    {
        // 既有 40 点算法回归钉子: 采样点 px=(gx*2+1)*128/16、py=(gy*2+1)*72/10,
        // 亮度 (r*299+g*587+b*114)/1000, 中位数取 sorted[20](40 个值的上中位数)。
        int stride = MonitorSampleGrid.SampleWidth * 3;
        int median;
        SyntheticCapture black = new SyntheticCapture(stride);
        for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
            for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++) black.SetGray(x, y, 0);
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(black.Buffer, black.Stride, out median) && median == 0,
            "all-black full-screen median expected 0");
        SyntheticCapture white = new SyntheticCapture(stride);
        for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
            for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++) white.SetGray(x, y, 255);
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(white.Buffer, white.Stride, out median) && median == 255,
            "all-white full-screen median expected 255");

        SyntheticCapture red = new SyntheticCapture(stride);
        SyntheticCapture green = new SyntheticCapture(stride);
        SyntheticCapture blue = new SyntheticCapture(stride);
        for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
            for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++)
            {
                red.SetPixel(x, y, 255, 0, 0);
                green.SetPixel(x, y, 0, 255, 0);
                blue.SetPixel(x, y, 0, 0, 255);
            }
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(red.Buffer, red.Stride, out median) && median == 76,
            "pure-red full-screen median expected 76 but was " + median);
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(green.Buffer, green.Stride, out median) && median == 149,
            "pure-green full-screen median expected 149 but was " + median);
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(blue.Buffer, blue.Stride, out median) && median == 29,
            "pure-blue full-screen median expected 29 but was " + median);

        SyntheticCapture distinct = new SyntheticCapture(stride);
        for (int gy = 0; gy < 5; gy++)
            for (int gx = 0; gx < 8; gx++)
                distinct.SetGray((gx * 2 + 1) * 128 / 16, (gy * 2 + 1) * 72 / 10, 6 * (gy * 8 + gx));
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(distinct.Buffer, distinct.Stride, out median) && median == 120,
            "distinct 40-point median expected 120 but was " + median);

        SyntheticCapture halfSplit = new SyntheticCapture(stride);
        for (int gy = 0; gy < 5; gy++)
            for (int gx = 0; gx < 8; gx++)
                halfSplit.SetGray((gx * 2 + 1) * 128 / 16, (gy * 2 + 1) * 72 / 10,
                    ((gy * 8 + gx) % 2 == 0) ? 0 : 255);
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(halfSplit.Buffer, halfSplit.Stride, out median) && median == 255,
            "20x0+20x255 median must stay the upper median 255 but was " + median);

        SyntheticCapture padded = new SyntheticCapture(stride + 4);
        for (int gy = 0; gy < 5; gy++)
            for (int gx = 0; gx < 8; gx++)
                padded.SetGray((gx * 2 + 1) * 128 / 16, (gy * 2 + 1) * 72 / 10, 6 * (gy * 8 + gx));
        Assert(GdiMonitorPixelSampler.TryComputeFullScreenMedian(padded.Buffer, padded.Stride, out median) && median == 120,
            "padded stride changed the full-screen median to " + median);
    }

    private static void Grid_UntrustedOrIncompleteGridIsNotCommitted()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        int commits = 0;
        int committedLuminance = -1;
        MonitorSampleGrid committedGrid = null;
        int redraws = 0;
        worker.SampleCommitted += delegate(MonitorKey committed, int luminance, MonitorSampleGrid grid)
        {
            commits++;
            committedLuminance = luminance;
            committedGrid = grid;
        };
        worker.BucketChanged += delegate(MonitorKey changed) { redraws++; };
        try
        {
            // A: 声称抓屏成功但没有格数据 → 不可信, 不得提交。
            sampler.RespondWithCells(key, 64, null);
            worker.RunOnce();
            Assert(commits == 0 && redraws == 0, "gridless capture was committed");
            Assert(worker.Cache.Resolve(key).Source == BucketSource.Fallback,
                "gridless capture changed the bucket cache");
            Assert(sampler.Count == 1, "gridless capture was not attempted exactly once");

            // B: 长度不完整 / 超范围格值 → 不可信, 不得提交。
            sampler.RespondWithCells(key, 64, new int[] { 64, 64, 64 });
            worker.RunOnce();
            Assert(commits == 0, "short grid was committed");
            int[] outOfRange = UniformCells(64);
            outOfRange[7] = -1;
            sampler.RespondWithCells(key, 64, outOfRange);
            worker.RunOnce();
            Assert(commits == 0, "negative cell median was committed");
            int[] tooBright = UniformCells(64);
            tooBright[11] = 256;
            sampler.RespondWithCells(key, 64, tooBright);
            worker.RunOnce();
            Assert(commits == 0, "out-of-range cell median was committed");
            Assert(worker.Cache.Resolve(key).Source == BucketSource.Fallback,
                "incomplete grid changed the bucket cache");
            Assert(sampler.Count == 4, "incomplete grids were not each attempted once");

            // B2: SampleTrust.Validate 必须独立拒绝无格/坏格结果。
            AffinitySessionSnapshot affinity = tracker.Snapshot();
            SamplingSnapshot current = CurrentSampling(topology, tracker, "audit");
            MonitorSampleResult gridless = CompletedResult(key, topology.Generation, affinity.Epoch, affinity.Epoch,
                true, DisplayAffinityState.NonBlock, DisplayAffinityState.NonBlock, true, 64);
            Assert(SampleTrust.Validate(gridless, current) == SampleRejection.CaptureFailed,
                "Validate trusted a capture without grid data");
            MonitorSampleResult badGrid = CompletedResult(key, topology.Generation, affinity.Epoch, affinity.Epoch,
                true, DisplayAffinityState.NonBlock, DisplayAffinityState.NonBlock, true, 64);
            badGrid.Grid = MonitorSampleGrid.FromCellMedians(tooBright);
            Assert(badGrid.Grid != null, "test fixture could not build the out-of-range grid");
            Assert(SampleTrust.Validate(badGrid, current) == SampleRejection.CaptureFailed,
                "Validate trusted a grid with an out-of-range cell median");

            // C: 抓屏期间 affinity epoch 变化 → 完整网格也不得提交。
            int[] goodCells = new int[MonitorSampleGrid.CellCount];
            for (int i = 0; i < goodCells.Length; i++) goodCells[i] = 20 + i;
            sampler.RespondWithCellsAndAction(key, 64, goodCells, delegate
            {
                tracker.OnAffinityApplied(DisplayAffinityState.Block);
                tracker.OnAffinityApplied(DisplayAffinityState.NonBlock);
            });
            worker.RunOnce();
            Assert(commits == 0 && redraws == 0, "grid captured across an affinity epoch change was committed");
            Assert(worker.Cache.Resolve(key).Source == BucketSource.Fallback,
                "epoch-raced grid changed the bucket cache");

            // D: 完整可信样本 → 整份网格一次提交(禁止逐格提交), 12 格数据逐格一致。
            sampler.RespondWithCells(key, 96, goodCells);
            worker.RunOnce();
            Assert(commits == 1, "trusted 12-cell grid was not committed exactly once (commits=" + commits + ")");
            Assert(committedLuminance == 96, "committed luminance expected 96 but was " + committedLuminance);
            Assert(committedGrid != null, "commit did not carry the whole grid");
            for (int i = 0; i < MonitorSampleGrid.CellCount; i++)
                Assert(committedGrid.CellMedian(i) == 20 + i,
                    "committed grid cell " + i + " expected " + (20 + i) + " but was " + committedGrid.CellMedian(i));
            Assert(worker.Cache.Resolve(key).Bucket == 1 && worker.Cache.Resolve(key).Luminance == 96 &&
                worker.Cache.Resolve(key).Source == BucketSource.Sample,
                "trusted grid sample did not update the bucket cache");
            Assert(redraws == 1, "trusted grid sample requested " + redraws + " redraws instead of 1");

            // 同桶复采样: 仍整份提交一次, 但不触发额外重绘。
            worker.RunOnce();
            Assert(commits == 2, "same-bucket resample was not committed once more");
            Assert(redraws == 1, "same-bucket resample requested an extra redraw");
        }
        finally { worker.Dispose(); }
        Assert(sampler.Disposed, "sampler fake was not disposed");
    }

    private static void GridCache_FirstGridCommitsAndCopyOnWriteSnapshotsAreImmutable()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        MonitorBucketCache buckets = new MonitorBucketCache();
        Assert(buckets.ResolveGrid(key) == null, "unknown monitor resolved a committed grid");
        Assert(buckets.UpdateTrusted(key, 100), "initial full-screen trusted update did not leave the fallback bucket");
        Assert(buckets.ResolveGrid(key) == null, "gridless trusted update committed a grid");

        // copy-on-write: 已发布快照在任何后续提交后必须原值不变, 缓存不得原地改写旧数组。
        buckets.SetGridConfirmation(GridConfirmationMode.Fast);
        buckets.SetScope(AdaptiveScope.Local);
        int[] uniformCells = UniformCells(100);
        Assert(!buckets.UpdateTrusted(key, 100, uniformCells), "uniform first grid changed the local signature");
        int[] snapshot = buckets.ResolveGrid(key);
        AssertIntsEqual(new int[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 }, snapshot,
            "first trusted grid was not committed immediately");

        int[] mixedCells = UniformCells(100);
        mixedCells[3] = 200;
        Assert(buckets.UpdateTrusted(key, 100, mixedCells), "fast grid commit did not change the local signature");
        int[] updated = buckets.ResolveGrid(key);
        Assert(!Object.ReferenceEquals(updated, snapshot), "grid commit reused the published snapshot array");
        Assert(updated[3] == 2, "fast grid commit did not commit the changed cell");
        Assert(snapshot[3] == 1, "published grid snapshot was mutated in place (copy-on-write broken)");
        AssertIntsEqual(new int[] { 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1 }, updated, "fast committed grid");

        // 全屏桶不受格桶确认规则约束: smart 档下亮度桶变化仍立即提交。
        buckets.SetGridConfirmation(GridConfirmationMode.Smart);
        Assert(buckets.UpdateTrusted(key, 250, mixedCells), "full-screen bucket change was deferred by grid confirmation");
        MonitorBucketState fullScreen = buckets.Resolve(key);
        Assert(fullScreen.Bucket == 2 && fullScreen.Luminance == 250 && fullScreen.Source == BucketSource.Sample,
            "full-screen bucket did not commit immediately under smart confirmation");
    }

    private static void GridCache_HysteresisConfirmsMarginalChangesAndCommitsObviousChanges()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));

        // A. smart 临界上越 (桶1→桶2, 129-128=1 < 16): 第一轮不提交, 连续第二轮提交。
        MonitorBucketCache smart = new MonitorBucketCache();
        smart.SetScope(AdaptiveScope.Local);
        smart.SetGridConfirmation(GridConfirmationMode.Smart);
        smart.UpdateTrusted(key, 100, UniformCells(100));
        AssertIntsEqual(new int[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 }, smart.ResolveGrid(key),
            "smart initial grid");
        int[] marginalUp = UniformCells(100); marginalUp[5] = 129;
        Assert(!smart.UpdateTrusted(key, 100, marginalUp), "marginal single-round change changed the local signature");
        Assert(smart.ResolveGrid(key)[5] == 1, "marginal single-round grid change was committed without confirmation");
        int[] pending = smart.ResolveGrid(key);
        Assert(smart.UpdateTrusted(key, 100, marginalUp), "second consecutive marginal round did not commit");
        Assert(smart.ResolveGrid(key)[5] == 2, "confirmed marginal change did not commit the new bucket");
        Assert(pending[5] == 1, "pending grid snapshot changed before confirmation");

        // B. smart 127↔129 抖动: 观测桶在提交桶/新桶间来回, 永不连续两轮相同新桶 → 永不提交。
        MonitorBucketCache flicker = new MonitorBucketCache();
        flicker.SetScope(AdaptiveScope.Local);
        flicker.SetGridConfirmation(GridConfirmationMode.Smart);
        flicker.UpdateTrusted(key, 100, UniformCells(100));
        int[] flipUp = UniformCells(100); flipUp[5] = 129;
        int[] flipBack = UniformCells(100);
        for (int round = 0; round < 4; round++)
        {
            flicker.UpdateTrusted(key, 100, flipUp);
            Assert(flicker.ResolveGrid(key)[5] == 1,
                "boundary-hovering cell was committed before two consecutive rounds (round " + round + ")");
            flicker.UpdateTrusted(key, 100, flipBack);
            Assert(flicker.ResolveGrid(key)[5] == 1,
                "boundary-hovering cell was committed after returning to the committed bucket (round " + round + ")");
        }

        // C. smart 明显上越 128 阈值: 144 (差 16) 立即提交; 143 (差 15) 临界两轮。
        MonitorBucketCache obvious = new MonitorBucketCache();
        obvious.SetScope(AdaptiveScope.Local);
        obvious.SetGridConfirmation(GridConfirmationMode.Smart);
        obvious.UpdateTrusted(key, 100, UniformCells(100));
        int[] exactThreshold = UniformCells(100); exactThreshold[0] = 144;
        Assert(obvious.UpdateTrusted(key, 100, exactThreshold), "16-beyond-threshold change did not commit immediately");
        Assert(obvious.ResolveGrid(key)[0] == 2, "obvious change did not commit the new bucket in one round");

        MonitorBucketCache justBelow = new MonitorBucketCache();
        justBelow.SetScope(AdaptiveScope.Local);
        justBelow.SetGridConfirmation(GridConfirmationMode.Smart);
        justBelow.UpdateTrusted(key, 100, UniformCells(100));
        int[] marginal143 = UniformCells(100); marginal143[0] = 143;
        Assert(!justBelow.UpdateTrusted(key, 100, marginal143), "15-beyond-threshold change committed in one round");
        Assert(justBelow.ResolveGrid(key)[0] == 1, "marginal 143 luminance was committed without two rounds");

        // D. smart 桶2 下越 128: 112 (差 16) 立即提交; 桶0 上越 64: 80 立即、79 临界两轮。
        MonitorBucketCache down = new MonitorBucketCache();
        down.SetScope(AdaptiveScope.Local);
        down.SetGridConfirmation(GridConfirmationMode.Smart);
        down.UpdateTrusted(key, 200, UniformCells(200));
        int[] down112 = UniformCells(200); down112[7] = 112;
        Assert(down.UpdateTrusted(key, 200, down112), "obvious downward change did not commit immediately");
        Assert(down.ResolveGrid(key)[7] == 1, "obvious downward change did not commit bucket 1");

        MonitorBucketCache upFromDark = new MonitorBucketCache();
        upFromDark.SetScope(AdaptiveScope.Local);
        upFromDark.SetGridConfirmation(GridConfirmationMode.Smart);
        upFromDark.UpdateTrusted(key, 20, UniformCells(20));
        int[] darkCells = UniformCells(20);
        darkCells[6] = 80;   // 80-64=16 → 明显, 立即
        darkCells[7] = 79;   // 79-64=15 → 临界, 待确认
        Assert(upFromDark.UpdateTrusted(key, 20, darkCells), "obvious bucket-0 upward change did not commit immediately");
        int[] darkGrid = upFromDark.ResolveGrid(key);
        Assert(darkGrid[6] == 1, "obvious bucket-0 upward change did not commit bucket 1");
        Assert(darkGrid[7] == 0, "marginal bucket-0 upward change committed in one round");
        int[] darkConfirm = UniformCells(20); darkConfirm[6] = 80; darkConfirm[7] = 79;
        Assert(upFromDark.UpdateTrusted(key, 20, darkConfirm), "second consecutive bucket-0 marginal round did not commit");
        Assert(upFromDark.ResolveGrid(key)[7] == 1, "confirmed bucket-0 marginal change did not commit");

        // E. fast 档: 临界值也单轮立即提交。
        MonitorBucketCache fast = new MonitorBucketCache();
        fast.SetScope(AdaptiveScope.Local);
        fast.SetGridConfirmation(GridConfirmationMode.Fast);
        fast.UpdateTrusted(key, 100, UniformCells(100));
        int[] fastMarginal = UniformCells(100); fastMarginal[9] = 129;
        Assert(fast.UpdateTrusted(key, 100, fastMarginal), "fast tier did not commit a marginal change in one round");
        Assert(fast.ResolveGrid(key)[9] == 2, "fast tier did not commit the new bucket");

        // F. eco 档与 smart 相同迟滞: 临界两轮, 明显一轮。
        MonitorBucketCache eco = new MonitorBucketCache();
        eco.SetScope(AdaptiveScope.Local);
        eco.SetGridConfirmation(GridConfirmationMode.Eco);
        eco.UpdateTrusted(key, 100, UniformCells(100));
        int[] ecoMarginal = UniformCells(100); ecoMarginal[11] = 129;
        Assert(!eco.UpdateTrusted(key, 100, ecoMarginal), "eco marginal single-round change was committed");
        Assert(eco.UpdateTrusted(key, 100, ecoMarginal), "eco second consecutive marginal round did not commit");
        Assert(eco.ResolveGrid(key)[11] == 2, "eco confirmed change did not commit");

        // G. 临界确认按"新桶"计数: 两轮中位数不同但同一新桶 → 第二轮提交。
        MonitorBucketCache sameBucket = new MonitorBucketCache();
        sameBucket.SetScope(AdaptiveScope.Local);
        sameBucket.SetGridConfirmation(GridConfirmationMode.Smart);
        sameBucket.UpdateTrusted(key, 100, UniformCells(100));
        int[] firstRound = UniformCells(100); firstRound[4] = 129;
        int[] secondRound = UniformCells(100); secondRound[4] = 135;
        Assert(!sameBucket.UpdateTrusted(key, 100, firstRound), "first marginal round committed");
        Assert(sameBucket.UpdateTrusted(key, 100, secondRound), "second-round same-bucket median did not confirm");
        Assert(sameBucket.ResolveGrid(key)[4] == 2, "confirmed same-bucket change did not commit");
    }

    private static void GridCache_LocalSignatureStableForUniformGridAndChangesForGridCommits()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        MonitorBucketCache buckets = new MonitorBucketCache();
        buckets.SetScope(AdaptiveScope.Local);
        buckets.SetGridConfirmation(GridConfirmationMode.Fast);

        // 无历史: 局部签名退化为与 global 相同的每屏格式 (只有全屏桶, 无格桶序列)。
        string noGrid = buckets.RenderSignature(topology);

        // 全格同桶: 均匀网格渲染与无网格等价 → 签名稳定, 不触发重绘。
        Assert(!buckets.UpdateTrusted(key, 200, UniformCells(200)), "uniform first grid changed the local signature");
        Assert(buckets.RenderSignature(topology) == noGrid, "uniform grid changed the local signature");

        // 签名不含原始亮度与采样来源: 同桶亮度/来源变化不得改变签名。
        buckets.UpdateTrusted(key, 199, UniformCells(199));
        Assert(buckets.RenderSignature(topology) == noGrid, "same-bucket luminance change altered the local signature");
        buckets.MarkSampleFailed(key);
        Assert(buckets.RenderSignature(topology) == noGrid, "last-known-good source change altered the local signature");

        // 局部变化: 一格提交桶变化 → 量化格桶序列进入签名。
        int[] mixed = UniformCells(200); mixed[2] = 20;
        Assert(buckets.UpdateTrusted(key, 200, mixed), "local grid commit did not change the local signature");
        string changed = buckets.RenderSignature(topology);
        Assert(changed != noGrid, "local grid commit did not change the local signature");
        Assert(changed.IndexOf("220222222222", StringComparison.Ordinal) >= 0,
            "local signature omitted the quantized grid bucket sequence");
        buckets.UpdateTrusted(key, 199, mixed);
        Assert(buckets.RenderSignature(topology) == changed, "luminance/source change altered the committed grid signature");

        // 另一格变化 → 序列变化 → 签名再次变化。
        int[] secondChange = UniformCells(200); secondChange[2] = 20; secondChange[5] = 100;
        Assert(buckets.UpdateTrusted(key, 200, secondChange), "second local grid commit did not change the local signature");
        string changedAgain = buckets.RenderSignature(topology);
        Assert(changedAgain != changed, "second local grid commit kept the old signature");
        Assert(changedAgain.IndexOf("220221222222", StringComparison.Ordinal) >= 0,
            "local signature did not reflect the new quantized grid bucket sequence");

        // 回到均匀网格: 签名恢复稳定形态 (与无网格一致)。
        Assert(buckets.UpdateTrusted(key, 200, UniformCells(200)), "uniform restoration did not change the local signature");
        Assert(buckets.RenderSignature(topology) == noGrid, "returning to a uniform grid did not restore the stable signature");
    }

    private static void GridCache_GlobalSignatureBytesAndFrameVersionPreserved()
    {
        MonitorKey first = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        MonitorKey second = new MonitorKey("DISPLAY2", new Rectangle(100, 0, 100, 100));
        TopologySnapshot topology = TopologySnapshot.Create(new List<MonitorKey>(new MonitorKey[] { second, first }), 1L);
        MonitorBucketCache buckets = new MonitorBucketCache();
        // Task 4: global 字节钉子显式选择 global (缓存默认已翻转为 Local)。
        buckets.SetScope(AdaptiveScope.Global);

        // global: 与旧版逐字节一致的手算金值 (长度前缀 key + 全屏桶, canonical 顺序)。
        buckets.UpdateTrusted(first, 20);
        buckets.UpdateTrusted(second, 200);
        buckets.MarkSampleFailed(second);
        const string expectedGlobal =
            "22:8:DISPLAY1|0,0,100,100|0|" +
            "24:8:DISPLAY2|100,0,100,100|2|";
        AssertBytesEqual(Encoding.UTF8.GetBytes(expectedGlobal), Encoding.UTF8.GetBytes(buckets.RenderSignature(topology)),
            "global render signature bytes changed");

        // 已提交的非均匀网格不得泄漏进 global 签名。
        buckets.SetGridConfirmation(GridConfirmationMode.Fast);
        int[] mixed = UniformCells(200); mixed[0] = 20;
        buckets.UpdateTrusted(first, 20, mixed);
        AssertBytesEqual(Encoding.UTF8.GetBytes(expectedGlobal), Encoding.UTF8.GetBytes(buckets.RenderSignature(topology)),
            "committed grid leaked into the global render signature");

        // 帧签名版本: global 保留 smart-v1, local 使用 smart-v2, 往返切换不改变 global 字节。
        string globalFrame = WatermarkRenderSignatures.Frame("content-style", topology, buckets, "badge-state");
        Assert(globalFrame.IndexOf("smart-v1", StringComparison.Ordinal) >= 0, "global frame signature lost smart-v1");
        Assert(globalFrame.IndexOf("smart-v2", StringComparison.Ordinal) < 0, "global frame signature contains the local version");
        buckets.SetScope(AdaptiveScope.Local);
        string localFrame = WatermarkRenderSignatures.Frame("content-style", topology, buckets, "badge-state");
        Assert(localFrame.IndexOf("smart-v2", StringComparison.Ordinal) >= 0, "local frame signature lost smart-v2");
        Assert(localFrame.IndexOf("smart-v1", StringComparison.Ordinal) < 0, "local frame signature contains the global version");
        buckets.SetScope(AdaptiveScope.Global);
        Assert(globalFrame == WatermarkRenderSignatures.Frame("content-style", topology, buckets, "badge-state"),
            "scope round trip did not restore the exact global frame signature");
        AssertBytesEqual(Encoding.UTF8.GetBytes(expectedGlobal), Encoding.UTF8.GetBytes(buckets.RenderSignature(topology)),
            "scope round trip did not restore the exact global bucket signature bytes");
    }

    private static void GridCache_GridlessUpdateKeepsOldGridAndFailuresKeepLastKnownGood()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        MonitorBucketCache buckets = new MonitorBucketCache();
        buckets.SetGridConfirmation(GridConfirmationMode.Fast);
        buckets.SetScope(AdaptiveScope.Local);
        int[] mixed = UniformCells(200); mixed[8] = 20;
        buckets.UpdateTrusted(key, 200, mixed);
        int[] committedGrid = new int[] { 2, 2, 2, 2, 2, 2, 2, 2, 0, 2, 2, 2 };
        AssertIntsEqual(committedGrid, buckets.ResolveGrid(key), "committed mixed grid");
        string gridSignature = buckets.RenderSignature(topology);

        // 采样失败: last-known-good 保留, 全屏状态与网格不动。
        buckets.MarkSampleFailed(key);
        MonitorBucketState failed = buckets.Resolve(key);
        Assert(failed.Source == BucketSource.LastKnownGood && failed.Bucket == 2 && failed.Luminance == 200,
            "MarkSampleFailed lost the last-known-good full-screen state");
        AssertIntsEqual(committedGrid, buckets.ResolveGrid(key), "MarkSampleFailed lost the committed grid");
        Assert(buckets.RenderSignature(topology) == gridSignature, "MarkSampleFailed changed the local signature");

        // 采样器不支持网格 (cellMedians=null): 只更新全屏中位数, 不清空旧网格。
        Assert(buckets.UpdateTrusted(key, 30), "gridless full-screen bucket change was not reported");
        MonitorBucketState gridless = buckets.Resolve(key);
        Assert(gridless.Bucket == 0 && gridless.Luminance == 30 && gridless.Source == BucketSource.Sample,
            "gridless trusted update did not update the full-screen median");
        AssertIntsEqual(committedGrid, buckets.ResolveGrid(key), "gridless update cleared the old grid");
        Assert(!buckets.UpdateTrusted(key, 30, new int[] { 30, 30, 30 }),
            "short cell median array reported a signature change");
        AssertIntsEqual(committedGrid, buckets.ResolveGrid(key), "short cell median array cleared the old grid");

        // Prune: 离开拓扑的监视器整条 entry (含网格) 一并清除, 在位监视器不受影响。
        MonitorKey other = new MonitorKey("DISPLAY2", new Rectangle(100, 0, 100, 100));
        buckets.UpdateTrusted(other, 200, UniformCells(200));
        Assert(buckets.ResolveGrid(other) != null, "second monitor grid was not committed");
        buckets.Prune(OneMonitorTopology(key));
        Assert(!buckets.Contains(other) && buckets.ResolveGrid(other) == null, "pruned monitor kept its grid");
        AssertIntsEqual(committedGrid, buckets.ResolveGrid(key), "prune removed the present monitor's grid");
    }

    private static void GridCache_WorkerCommitsGridThroughConfirmationAndRedrawsOnCommit()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 100, 100));
        TopologySnapshot topology = OneMonitorTopology(key);
        AffinitySessionTracker tracker = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(topology, tracker, "audit"); });
        worker.Cache.SetScope(AdaptiveScope.Local);
        worker.Cache.SetGridConfirmation(GridConfirmationMode.Smart);
        int commits = 0;
        int redraws = 0;
        worker.SampleCommitted += delegate(MonitorKey committed, int luminance, MonitorSampleGrid grid) { commits++; };
        worker.BucketChanged += delegate(MonitorKey changed) { redraws++; };
        try
        {
            // 首个可信样本: 整份网格立即建立; 全屏桶 fallback 2→1 触发一次重绘。
            sampler.RespondWithCells(key, 100, UniformCells(100));
            worker.RunOnce();
            Assert(commits == 1, "first trusted sample was not committed exactly once");
            AssertIntsEqual(new int[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 }, worker.Cache.ResolveGrid(key),
                "worker first grid");
            Assert(redraws == 1, "first sample requested " + redraws + " redraws instead of 1 (bucket 2->1)");

            // smart 临界变化: 第一轮提交事件照发但不重绘、不提交格桶; 第二轮相同新桶提交并重绘。
            int[] marginal = UniformCells(100); marginal[5] = 129;
            sampler.RespondWithCells(key, 100, marginal);
            worker.RunOnce();
            Assert(commits == 2, "marginal first round was not reported as a trusted sample");
            Assert(redraws == 1, "marginal single-round change requested a redraw");
            Assert(worker.Cache.ResolveGrid(key)[5] == 1, "marginal change was committed in one round");
            worker.RunOnce();
            Assert(commits == 3, "marginal second round was not reported as a trusted sample");
            Assert(redraws == 2, "confirmed marginal change did not request exactly one redraw");
            Assert(worker.Cache.ResolveGrid(key)[5] == 2, "confirmed marginal change did not commit the new bucket");
            AssertIntsEqual(new int[] { 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1 }, worker.Cache.ResolveGrid(key),
                "worker grid after marginal confirmation");

            // 采样失败: 缓存保留 last-known-good 网格, 不提交不重绘。
            sampler.Fail(key, "capture failed");
            worker.RunOnce();
            Assert(commits == 3 && redraws == 2, "failed capture was committed or triggered a redraw");
            Assert(worker.Cache.Resolve(key).Source == BucketSource.LastKnownGood,
                "failed capture lost the last-known-good source");
            AssertIntsEqual(new int[] { 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1 }, worker.Cache.ResolveGrid(key),
                "failed capture lost the committed grid");

            // 明显变化: 立即提交并重绘。
            int[] obvious = UniformCells(100); obvious[5] = 100;
            sampler.RespondWithCells(key, 100, obvious);
            worker.RunOnce();
            Assert(commits == 4 && redraws == 3, "obvious change did not commit and redraw immediately");
            Assert(worker.Cache.ResolveGrid(key)[5] == 1, "obvious change did not commit bucket 1");
            AssertIntsEqual(new int[] { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 }, worker.Cache.ResolveGrid(key),
                "worker grid after obvious change");

            // 全屏桶不受确认规则约束: 亮度桶变化立即提交并重绘, 网格不变不额外重绘。
            sampler.RespondWithCells(key, 250, UniformCells(100));
            worker.RunOnce();
            Assert(commits == 5, "same-bucket full-screen resample was not committed");
            MonitorBucketState fullScreen = worker.Cache.Resolve(key);
            Assert(fullScreen.Bucket == 2 && fullScreen.Luminance == 250 && fullScreen.Source == BucketSource.Sample,
                "full-screen bucket was deferred by grid confirmation rules");
            Assert(redraws == 4, "full-screen bucket change requested " + redraws + " redraws instead of one more");
        }
        finally { worker.Dispose(); }
        Assert(sampler.Disposed, "sampler fake was not disposed");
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

    private static SmartWatermarkClientPolicy ValidClientPolicy()
    {
        SmartWatermarkClientPolicy state = new SmartWatermarkClientPolicy();
        state.WatermarkRefreshMs = 5000;
        state.WmOutline = true;
        state.WmOutlineWidth = 8;
        state.WmOutlineColorRgb = "1,2,3";
        state.WmOutlineAlpha = 255;
        state.FontFamily = "Previous Custom Font";
        return state;
    }

    private static void AssertClientPolicy(SmartWatermarkClientPolicy state,
        int refresh, bool outline, int width, string color, int alpha, string font, string context)
    {
        Assert(state.WatermarkRefreshMs == refresh, context + ": refresh expected " + refresh + " but was " + state.WatermarkRefreshMs);
        Assert(state.WmOutline == outline, context + ": outline expected " + outline + " but was " + state.WmOutline);
        Assert(state.WmOutlineWidth == width, context + ": width expected " + width + " but was " + state.WmOutlineWidth);
        Assert(state.WmOutlineColorRgb == color, context + ": color expected " + color + " but was " + state.WmOutlineColorRgb);
        Assert(state.WmOutlineAlpha == alpha, context + ": alpha expected " + alpha + " but was " + state.WmOutlineAlpha);
        Assert(state.FontFamily == font, context + ": font expected " + font + " but was " + state.FontFamily);
    }

    private static void Client_JsonAndKvApplySameSmartPolicy()
    {
        SmartWatermarkClientPolicy json = new SmartWatermarkClientPolicy();
        AssertClientPolicy(json, 1000, false, 0, "", 0, "Microsoft YaHei", "JSON defaults");
        WatermarkForm.ApplySmartWatermarkJsonFields(
            "{\"watermarkRefreshMs\":60000,\"wmOutline\":true,\"wmOutlineWidth\":8," +
            "\"wmOutlineColorRgb\":\" 1, 2 , 3 \",\"wmOutlineAlpha\":255," +
            "\"fontFamily\":\"自定义 Contoso Font\"}", json);

        SmartWatermarkClientPolicy kv = new SmartWatermarkClientPolicy();
        WatermarkForm.ApplySmartWatermarkKvField("watermark_refresh_ms", "60000", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline", "1", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_width", "8", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_color_rgb", " 1, 2 , 3 ", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_alpha", "255", kv);
        WatermarkForm.ApplySmartWatermarkKvField("font_family", "自定义 Contoso Font", kv);
        AssertClientPolicy(json, 60000, true, 8, "1,2,3", 255, "自定义 Contoso Font", "JSON parity");
        AssertClientPolicy(kv, 60000, true, 8, "1,2,3", 255, "自定义 Contoso Font", "KV parity");
    }

    private static void Client_EmptyOutlineColorResetsAutomaticMode()
    {
        SmartWatermarkClientPolicy json = ValidClientPolicy();
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"wmOutlineColorRgb\":\"\"}", json);
        Assert(json.WmOutlineColorRgb == "", "JSON empty outline color did not reset automatic mode");
        AssertClientPolicy(json, 5000, true, 8, "", 255, "Previous Custom Font", "JSON empty reset");

        SmartWatermarkClientPolicy kv = ValidClientPolicy();
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_color_rgb", "", kv);
        AssertClientPolicy(kv, 5000, true, 8, "", 255, "Previous Custom Font", "KV empty reset");
    }

    private static void Client_MalformedFieldsRetainOnlyTheirPreviousValues()
    {
        string[] malformedJson = new string[] {
            "\"watermarkRefreshMs\":\"bad\"",
            "\"wmOutline\":\"bad\"",
            "\"wmOutlineWidth\":\"bad\"",
            "\"wmOutlineColorRgb\":\"1.5,2,3\"",
            "\"wmOutlineAlpha\":\"bad\"",
            "\"fontFamily\":\"\""
        };
        string[] keys = new string[] {
            "watermark_refresh_ms", "wm_outline", "wm_outline_width",
            "wm_outline_color_rgb", "wm_outline_alpha", "font_family"
        };
        string[] malformedKv = new string[] { "bad", "bad", "bad", "1.5,2,3", "bad", "" };
        for (int i = 0; i < keys.Length; i++)
        {
            SmartWatermarkClientPolicy json = ValidClientPolicy();
            string companion = i == 2 ? "\"wmOutlineAlpha\":42" : "\"wmOutlineWidth\":7";
            WatermarkForm.ApplySmartWatermarkJsonFields("{" + malformedJson[i] + "," + companion + "}", json);
            AssertClientPolicy(json, 5000, true, i == 2 ? 8 : 7, "1,2,3", i == 2 ? 42 : 255,
                "Previous Custom Font", "JSON malformed " + keys[i]);

            SmartWatermarkClientPolicy kv = ValidClientPolicy();
            WatermarkForm.ApplySmartWatermarkKvField(keys[i], malformedKv[i], kv);
            if (i == 2) WatermarkForm.ApplySmartWatermarkKvField("wm_outline_alpha", "42", kv);
            else WatermarkForm.ApplySmartWatermarkKvField("wm_outline_width", "7", kv);
            AssertClientPolicy(kv, 5000, true, i == 2 ? 8 : 7, "1,2,3", i == 2 ? 42 : 255,
                "Previous Custom Font", "KV malformed " + keys[i]);
        }
    }

    private static void Client_OutOfRangeAndForbiddenAliasValuesDoNotReplaceValidState()
    {
        SmartWatermarkClientPolicy json = ValidClientPolicy();
        WatermarkForm.ApplySmartWatermarkJsonFields(
            "{\"watermarkRefreshMs\":999,\"wmOutlineWidth\":-1,\"wmOutlineAlpha\":-1," +
            "\"wmOutlineColorRgb\":\"-1,2,3\",\"adaptivePerMonitor\":false,\"fontColor\":\"9,8,7\"}", json);
        WatermarkForm.ApplySmartWatermarkJsonFields(
            "{\"watermarkRefreshMs\":60001,\"wmOutlineWidth\":9,\"wmOutlineAlpha\":256," +
            "\"wmOutlineColorRgb\":\"256,2,3\",\"adaptivePerMonitor\":true,\"fontColor\":\"4,5,6\"}", json);
        AssertClientPolicy(json, 5000, true, 8, "1,2,3", 255, "Previous Custom Font", "JSON ranges/aliases");
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"fontFamily\":\"Unknown Not Installed Font\"}", json);
        Assert(json.FontFamily == "Unknown Not Installed Font", "JSON rejected an unknown nonempty font family");

        SmartWatermarkClientPolicy kv = ValidClientPolicy();
        WatermarkForm.ApplySmartWatermarkKvField("watermark_refresh_ms", "999", kv);
        WatermarkForm.ApplySmartWatermarkKvField("watermark_refresh_ms", "60001", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_width", "-1", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_width", "9", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_alpha", "-1", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_alpha", "256", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_color_rgb", "-1,2,3", kv);
        WatermarkForm.ApplySmartWatermarkKvField("wm_outline_color_rgb", "256,2,3", kv);
        WatermarkForm.ApplySmartWatermarkKvField("adaptivePerMonitor", "false", kv);
        WatermarkForm.ApplySmartWatermarkKvField("fontColor", "9,8,7", kv);
        AssertClientPolicy(kv, 5000, true, 8, "1,2,3", 255, "Previous Custom Font", "KV ranges/aliases");
        WatermarkForm.ApplySmartWatermarkKvField("font_family", "Unknown Not Installed Font", kv);
        Assert(kv.FontFamily == "Unknown Not Installed Font", "KV rejected an unknown nonempty font family");
    }

    private static void AssertClientAdaptive(SmartWatermarkClientPolicy policy,
        string scope, string perf, string label)
    {
        Assert(policy.AdaptiveScope == scope, label + ": adaptiveScope expected " + scope +
            " but was " + (policy.AdaptiveScope == null ? "<null>" : policy.AdaptiveScope));
        Assert(policy.AdaptivePerf == perf, label + ": adaptivePerf expected " + perf +
            " but was " + (policy.AdaptivePerf == null ? "<null>" : policy.AdaptivePerf));
    }

    // Task 4: adaptiveScope=local|global / adaptivePerf=fast|smart|eco join the shared smart
    // policy parser. Defaults are Local+Smart, JSON and KV agree, and missing or illegal
    // values preserve the current values independently.
    // 办公优先水印 Task 2: adaptiveIntervalMs (KV adaptive_interval_ms, 2000~60000, 默认 6000)
    // joins the same parser; the missing/illegal assertions below document THIS client's
    // keep-current semantics only. 旧客户端兼容是源码分析 (非执行旧二进制): pre-Task-2
    // 客户端对新键无映射 —— 未知键不改变状态, 其 smart 档是固定 4000 映射而非可配置值
    // (0bdce54 WatermarkOverlay.cs AdaptiveSamplingIntervalMs), 新键不影响其 HMAC 验签
    // (验签覆盖整段 KV 文本, 与业务键无关); 真实旧二进制执行 not_run。
    private static void Client_AdaptiveScopeAndPerfApplyFromJsonAndKv()
    {
        SmartWatermarkClientPolicy fresh = new SmartWatermarkClientPolicy();
        AssertClientAdaptive(fresh, "local", "smart", "fresh defaults");

        SmartWatermarkClientPolicy json = new SmartWatermarkClientPolicy();
        WatermarkForm.ApplySmartWatermarkJsonFields(
            "{\"adaptiveScope\":\"global\",\"adaptivePerf\":\"fast\"}", json);
        SmartWatermarkClientPolicy kv = new SmartWatermarkClientPolicy();
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_scope", "global", kv);
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_perf", "fast", kv);
        AssertClientAdaptive(json, "global", "fast", "JSON valid");
        AssertClientAdaptive(kv, "global", "fast", "KV valid");

        WatermarkForm.ApplySmartWatermarkJsonFields(
            "{\"adaptiveScope\":\"local\",\"adaptivePerf\":\"eco\"}", json);
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_scope", " local ", kv);
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_perf", " ECO ", kv);
        AssertClientAdaptive(json, "local", "eco", "JSON cross-apply");
        AssertClientAdaptive(kv, "local", "eco", "KV whitespace-tolerant cross-apply");

        // Missing keys preserve the current values independently.
        SmartWatermarkClientPolicy seeded = new SmartWatermarkClientPolicy();
        seeded.AdaptiveScope = "global";
        seeded.AdaptivePerf = "eco";
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"adaptiveScope\":\"local\"}", seeded);
        AssertClientAdaptive(seeded, "local", "eco", "JSON missing perf keeps current");
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_perf", "smart", seeded);
        AssertClientAdaptive(seeded, "local", "smart", "KV missing scope keeps current");

        // Illegal values keep the current values (JSON and KV).
        SmartWatermarkClientPolicy jsonIllegal = new SmartWatermarkClientPolicy();
        jsonIllegal.AdaptiveScope = "global";
        jsonIllegal.AdaptivePerf = "fast";
        WatermarkForm.ApplySmartWatermarkJsonFields(
            "{\"adaptiveScope\":\"region\",\"adaptivePerf\":\"turbo\"}", jsonIllegal);
        AssertClientAdaptive(jsonIllegal, "global", "fast", "JSON illegal keeps current");
        SmartWatermarkClientPolicy kvIllegal = new SmartWatermarkClientPolicy();
        kvIllegal.AdaptiveScope = "global";
        kvIllegal.AdaptivePerf = "fast";
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_scope", "region", kvIllegal);
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_perf", "fastest", kvIllegal);
        AssertClientAdaptive(kvIllegal, "global", "fast", "KV illegal keeps current");

        // 办公优先水印 Task 2: smart 采样间隔加入共享解析器 (默认 6000, 范围 2000~60000)。
        SmartWatermarkClientPolicy freshInterval = new SmartWatermarkClientPolicy();
        Assert(freshInterval.AdaptiveIntervalMs == 6000, "fresh smart interval default is not 6000");

        SmartWatermarkClientPolicy intervalJson = new SmartWatermarkClientPolicy();
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"adaptiveIntervalMs\":5000}", intervalJson);
        Assert(intervalJson.AdaptiveIntervalMs == 5000, "JSON adaptiveIntervalMs=5000 did not apply");

        SmartWatermarkClientPolicy intervalKv = new SmartWatermarkClientPolicy();
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_interval_ms", " 5000 ", intervalKv);
        Assert(intervalKv.AdaptiveIntervalMs == 5000, "KV adaptive_interval_ms=5000 did not apply");

        // 1999/60001/非数字与缺键保持现值 (JSON 与 KV 各自独立, 与其余 adaptive 字段互不影响)。
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"adaptiveIntervalMs\":1999}", intervalJson);
        Assert(intervalJson.AdaptiveIntervalMs == 5000, "JSON 1999 replaced the smart interval");
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"adaptiveIntervalMs\":60001}", intervalJson);
        Assert(intervalJson.AdaptiveIntervalMs == 5000, "JSON 60001 replaced the smart interval");
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"adaptiveIntervalMs\":\"bad\"}", intervalJson);
        Assert(intervalJson.AdaptiveIntervalMs == 5000, "a JSON non-number replaced the smart interval");
        WatermarkForm.ApplySmartWatermarkJsonFields("{\"adaptiveScope\":\"global\"}", intervalJson);
        Assert(intervalJson.AdaptiveIntervalMs == 5000,
            "a JSON policy without the interval key replaced the smart interval");

        WatermarkForm.ApplySmartWatermarkKvField("adaptive_interval_ms", "1999", intervalKv);
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_interval_ms", "60001", intervalKv);
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_interval_ms", "not-a-number", intervalKv);
        Assert(intervalKv.AdaptiveIntervalMs == 5000,
            "an illegal KV adaptive_interval_ms replaced the smart interval");
        WatermarkForm.ApplySmartWatermarkKvField("adaptive_perf", "eco", intervalKv);
        Assert(intervalKv.AdaptiveIntervalMs == 5000,
            "a KV policy without the interval key replaced the smart interval");
    }

    private static void ApplyPolicyKvLines(WatermarkForm form, string kv)
    {
        System.Reflection.MethodInfo method = typeof(WatermarkForm).GetMethod("ApplyPolicyKeyValueLines",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        if (method == null) throw new Exception("missing ApplyPolicyKeyValueLines");
        method.Invoke(form, new object[] { kv.Replace("\r\n", "\n").Split('\n') });
    }

    private static void ApplyServerConfigResponse(WatermarkForm form, string json)
    {
        System.Reflection.MethodInfo method = typeof(WatermarkForm).GetMethod("ParseServerConfigResponse",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        if (method == null) throw new Exception("missing ParseServerConfigResponse");
        method.Invoke(form, new object[] { json });
    }

    // Task 4 + 办公优先水印 Task 2: the adaptive policy keys drive MonitorBucketCache.SetScope /
    // SetGridConfirmation and the sampling interval. The runtime default is Local+Smart (scope
    // local, grid smart, interval 6000); explicit global keeps smart-v1; fast/eco map to the
    // fixed 2000/10000 and the smart interval is configurable (KV adaptive_interval_ms / JSON
    // adaptiveIntervalMs, 2000~60000, default 6000): fast/eco keep the last configured smart
    // value alive and switching back to smart restores it. Perf never routes through
    // watermarkRefreshMs or the content refresh interval, and no policy change replaces the
    // bucket cache or the sampling worker. Perf-only and interval-only JSON heartbeats request
    // NO immediate Policy redraw at all; the KV batch path keeps its existing one-shot redraw.
    // The missing-key states below document THIS client's keep-current semantics; the new
    // fixtures do not execute or emulate a pre-Task-2 binary (旧客户端兼容是源码分析:
    // 旧二进制无新键映射、smart 档固定 4000, 见 0bdce54; 真实旧二进制 not_run)。
    private static void Client_AdaptivePolicyDrivesScopeGridAndInterval()
    {
        Assert(WatermarkForm.AdaptiveSamplingIntervalMs("fast") == 2000, "fast interval is not 2000");
        Assert(WatermarkForm.AdaptiveSamplingIntervalMs("smart") == 6000, "the smart interval default is not 6000");
        Assert(WatermarkForm.AdaptiveSamplingIntervalMs("eco") == 10000, "eco interval is not 10000");

        Assert(new MonitorBucketCache().Scope == AdaptiveScope.Local,
            "a fresh bucket cache default scope is not Local");

        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        TopologySnapshot topology = OneMonitorTopology(key);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        FakeLayeredFramePresenter presenter = new FakeLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        try
        {
            Assert(Buckets(form).Scope == AdaptiveScope.Local, "fresh form scope default is not Local");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "fresh form grid confirmation default is not Smart");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 6000,
                "fresh form smart interval config is not the default 6000");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 6000,
                "fresh form sampling interval is not the smart 6000");
            string defaultFrameSignature = WatermarkRenderSignatures.Frame("style", topology, Buckets(form), "");
            Assert(defaultFrameSignature.StartsWith(
                "8:" + WatermarkRenderSignatures.LocalRendererVersion + "|", StringComparison.Ordinal),
                "the default local scope did not select the smart-v2 frame signature");

            MonitorBucketCache cacheBefore = Buckets(form);
            ApplyPolicyKvLines(form, "adaptive_scope=global\nadaptive_perf=fast\nadaptive_interval_ms=5000\n");
            // Scope changes ride the existing Policy redraw request of a policy application.
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "a scope-changing policy application did not request a Policy redraw");
            Assert(Buckets(form).Scope == AdaptiveScope.Global, "KV adaptive_scope=global did not apply");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "KV adaptive_perf=fast did not set fast grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "KV adaptive_interval_ms=5000 did not set the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 2000,
                "KV adaptive_perf=fast did not set the fast sampling interval");
            Assert(ReferenceEquals(cacheBefore, Buckets(form)),
                "an adaptive policy change replaced the bucket cache");
            Assert(WatermarkRenderSignatures.Frame("style", topology, Buckets(form), "").StartsWith(
                "8:" + WatermarkRenderSignatures.RendererVersion + "|", StringComparison.Ordinal),
                "explicit global scope did not keep the smart-v1 frame signature");

            // Perf-only change: the interval and confirmation move, the content refresh
            // scheduling (watermarkRefreshMs / scheduler content interval) does not. Switching
            // back to smart restores the last CONFIGURED value (5000) - never a fixed default
            // and never a value derived from the fast actual interval.
            int refreshMs = (int)GetPrivateField(form, "_watermarkRefreshMs");
            int contentInterval = (int)GetPrivateField(Scheduler(form), "_contentIntervalMs");
            ApplyPolicyKvLines(form, "adaptive_perf=smart\n");
            Assert(Buckets(form).Scope == AdaptiveScope.Global, "a perf-only change moved the scope");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "KV adaptive_perf=smart did not set smart grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "switching back to smart replaced the configured interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 5000,
                "switching back to smart did not restore the configured 5000");
            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "an adaptive perf change leaked into watermarkRefreshMs");
            Assert((int)GetPrivateField(Scheduler(form), "_contentIntervalMs") == contentInterval,
                "an adaptive perf change leaked into the content refresh interval");
            // KV batch redraw compatibility: a KV policy application keeps the existing
            // one-shot Policy redraw even when only perf changed.
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "a perf-only KV batch lost the existing Policy redraw");

            // smart->eco: the fixed 10000 applies; the configured smart value survives.
            ApplyPolicyKvLines(form, "adaptive_perf=eco\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Eco,
                "KV adaptive_perf=eco did not set eco grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "the eco switch replaced the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 10000,
                "KV adaptive_perf=eco did not set the eco sampling interval");
            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "the eco switch leaked into watermarkRefreshMs");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "an eco KV batch lost the existing Policy redraw");

            // eco->smart: restore again.
            ApplyPolicyKvLines(form, "adaptive_perf=smart\n");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 5000,
                "switching back from eco did not restore the configured 5000");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the smart restore KV batch lost the existing Policy redraw");

            // Interval-only change while smart: the configured value and the actual interval
            // move together; watermarkRefreshMs still does not.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=8000\n");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 8000,
                "KV adaptive_interval_ms=8000 did not set the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 8000,
                "an interval-only change while smart did not move the actual interval");
            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "an interval-only change leaked into watermarkRefreshMs");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "an interval-only KV batch lost the existing Policy redraw");

            // Field order inside one KV batch never changes the outcome (完整解析后统一应用):
            // from the same (smart, 8000) starting state both orders of {perf=fast,
            // interval=5000} agree - the smart actual interval is always the last CONFIGURED
            // value, never a static default re-read from a perf line.
            ApplyPolicyKvLines(form, "adaptive_perf=fast\nadaptive_interval_ms=5000\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "the ordered fast batch did not set fast grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "the ordered fast batch did not set the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 2000,
                "the ordered fast batch did not set the fast sampling interval");
            ApplyPolicyKvLines(form, "adaptive_interval_ms=8000\nadaptive_perf=smart\n");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 8000 &&
                (int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 8000,
                "the restore batch did not return to the configured smart 8000");
            ApplyPolicyKvLines(form, "adaptive_interval_ms=5000\nadaptive_perf=fast\n");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "the reversed-order fast batch did not set the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 2000,
                "the reversed-order fast batch did not set the fast sampling interval");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the ordered KV batches did not request their batch redraws");

            // Missing keys keep the current values; illegal values keep the current values.
            ApplyPolicyKvLines(form, "opacity=200\n");
            Assert(Buckets(form).Scope == AdaptiveScope.Global &&
                Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "an unrelated policy line moved the adaptive scope/perf");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000 &&
                (int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 2000,
                "an unrelated policy line moved the adaptive interval");
            ApplyPolicyKvLines(form, "adaptive_scope=region\nadaptive_perf=turbo\nadaptive_interval_ms=1999\n");
            Assert(Buckets(form).Scope == AdaptiveScope.Global, "an illegal adaptive_scope replaced the scope");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "an illegal adaptive_perf replaced the grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 2000,
                "adaptive_interval_ms=1999 replaced the sampling interval");
            ApplyPolicyKvLines(form, "adaptive_interval_ms=60001\n");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "adaptive_interval_ms=60001 replaced the configured smart interval");
            ApplyPolicyKvLines(form, "adaptive_interval_ms=not-a-number\n");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "a non-numeric adaptive_interval_ms replaced the configured smart interval");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the KV applications did not request their batch redraws");

            // JSON parity: the heartbeat response path applies the same keys. PERF-only and
            // interval-only JSON changes apply the interval/confirmation but request NO
            // immediate Policy redraw (no render field moved); a SCOPE change still rides the
            // Policy redraw.
            ApplyServerConfigResponse(form, "{\"adaptivePerf\":\"eco\"}");
            Assert(Buckets(form).Scope == AdaptiveScope.Global, "a perf-only JSON change moved the scope");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Eco,
                "JSON adaptivePerf=eco did not set eco grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "a perf-only JSON change moved the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 10000,
                "JSON adaptivePerf=eco did not set the eco sampling interval");
            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "a perf-only JSON change leaked into watermarkRefreshMs");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "a perf-only JSON change requested an immediate Policy redraw");
            // Interval-only JSON while fast/eco: the configured value moves, the fixed actual
            // interval does not; zero redraw, zero watermarkRefreshMs movement.
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":8000}");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Eco,
                "an interval-only JSON change moved the grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 8000,
                "JSON adaptiveIntervalMs=8000 did not set the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 10000,
                "an interval-only JSON change while eco moved the fixed sampling interval");
            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "an interval-only JSON change leaked into watermarkRefreshMs");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "an interval-only JSON change requested an immediate Policy redraw");
            // Switching back to smart with no interval field: the last configured value (8000)
            // becomes the actual interval again - THIS client's missing-key semantics; it does
            // not emulate a pre-Task-2 binary (whose smart mapping is a fixed 4000).
            ApplyServerConfigResponse(form, "{\"adaptivePerf\":\"smart\"}");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "JSON adaptivePerf=smart did not set smart grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 8000,
                "a perf-only JSON switch-back replaced the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 8000,
                "the JSON smart switch-back did not restore the configured 8000");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "a perf-only JSON switch-back requested an immediate Policy redraw");
            // Interval-only JSON while smart: config and actual move together.
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":5000}");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "JSON adaptiveIntervalMs=5000 did not set the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 5000,
                "an interval-only JSON change while smart did not move the actual interval");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "an interval-only JSON change while smart requested an immediate Policy redraw");
            ApplyServerConfigResponse(form, "{\"adaptiveScope\":\"local\",\"adaptivePerf\":\"smart\",\"adaptiveIntervalMs\":5000}");
            Assert(Buckets(form).Scope == AdaptiveScope.Local, "JSON adaptiveScope=local did not apply");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "JSON adaptivePerf=smart did not set smart grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 5000,
                "the combined JSON application did not keep the configured 5000 interval");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "a scope JSON change did not request the existing Policy redraw");
            ApplyServerConfigResponse(form, "{\"adaptiveScope\":\"near\",\"adaptivePerf\":\"rapid\",\"adaptiveIntervalMs\":1999}");
            Assert(Buckets(form).Scope == AdaptiveScope.Local, "an illegal JSON scope replaced the scope");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "an illegal JSON perf replaced the grid confirmation");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 5000,
                "an illegal JSON adaptiveIntervalMs replaced the sampling interval");
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":60001}");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "JSON 60001 replaced the configured smart interval");
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":\"bad\"}");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "a JSON non-number replaced the configured smart interval");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "an illegal JSON adaptive change requested an immediate Policy redraw");

            // Fix round 1 (生产形状): 真实心跳响应总带 InjectPolicyMeta —— 每次都是新的
            // policyRev/policyHash。perf-only 与 interval-only 心跳要应用各自字段并更新回报
            // 元数据, 但零重绘; 纯元数据心跳同样零重绘; 真实渲染字段 (scope) 同报才重新请求
            // Policy 重绘。
            ApplyServerConfigResponse(form,
                "{\"adaptivePerf\":\"eco\",\"policyRev\":4451,\"policyHash\":\"fnv-prod-a\"}");
            Assert(Buckets(form).Scope == AdaptiveScope.Local, "a production perf-only heartbeat moved the scope");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Eco,
                "a production perf-only heartbeat did not apply the perf");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 10000,
                "a production perf-only heartbeat did not set the eco sampling interval");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 5000,
                "a production perf-only heartbeat replaced the configured smart interval");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4451,
                "a production perf-only heartbeat did not update the applied rev");
            Assert((string)GetPrivateField(form, "_appliedHash") == "fnv-prod-a",
                "a production perf-only heartbeat did not update the applied hash");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "a production perf-only heartbeat with fresh rev/hash requested an immediate Policy redraw");
            // Interval-only production heartbeat (fresh rev/hash): the config moves, the fixed
            // eco actual interval and the zero-redraw guarantee hold.
            ApplyServerConfigResponse(form,
                "{\"adaptiveIntervalMs\":7000,\"policyRev\":4452,\"policyHash\":\"fnv-prod-b\"}");
            Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == 7000,
                "a production interval-only heartbeat did not apply the configured smart interval");
            Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == 10000,
                "a production interval-only heartbeat moved the fixed eco sampling interval");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4452,
                "a production interval-only heartbeat did not update the applied rev");
            Assert((string)GetPrivateField(form, "_appliedHash") == "fnv-prod-b",
                "a production interval-only heartbeat did not update the applied hash");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "a production interval-only heartbeat with fresh rev/hash requested an immediate Policy redraw");
            // A metadata-only heartbeat (no render change): the reporting values update, zero redraw.
            ApplyServerConfigResponse(form, "{\"policyRev\":4453,\"policyHash\":\"fnv-prod-c\"}");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4453,
                "a metadata-only heartbeat did not update the applied rev");
            Assert((string)GetPrivateField(form, "_appliedHash") == "fnv-prod-c",
                "a metadata-only heartbeat did not update the applied hash");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "a metadata-only heartbeat requested an immediate Policy redraw");
            // A real render field in the same heartbeat still redraws (the rev/hash update rides it).
            ApplyServerConfigResponse(form,
                "{\"adaptiveScope\":\"global\",\"policyRev\":4454,\"policyHash\":\"fnv-prod-d\"}");
            Assert(Buckets(form).Scope == AdaptiveScope.Global, "a scope heartbeat did not apply the scope");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4454,
                "a scope heartbeat did not update the applied rev");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "a scope heartbeat with fresh rev/hash lost the existing Policy redraw");
        }
        finally
        {
            form.Dispose();
        }
    }

    // 办公优先水印 Task 2 fix round 1: the key behaviors of the adaptive interval are split
    // into independently filterable tests, each with its own RED evidence (see
    // task-2-report.txt): perf switching keeps and restores the CONFIGURED smart interval,
    // illegal/missing values keep the current state, one KV batch is field-order independent,
    // JSON perf-only/interval-only heartbeats request zero redraw, and the 2000/60000 closed
    // boundaries apply through both transports.
    private static WatermarkForm NewAdaptiveIntervalForm()
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1920, 1080));
        return CreateComposeForm(OneMonitorTopology(key),
            new FakeFrameSurfaceFactory(), new FakeLayeredFramePresenter(), true, false);
    }

    private static void AssertAdaptiveInterval(WatermarkForm form, int smartIntervalMs,
        int samplingIntervalMs, string label)
    {
        Assert((int)GetPrivateField(form, "_adaptiveSmartIntervalMs") == smartIntervalMs,
            label + ": expected the configured smart interval " + smartIntervalMs);
        Assert((int)GetPrivateField(form, "_adaptiveSamplingIntervalMs") == samplingIntervalMs,
            label + ": expected the sampling interval " + samplingIntervalMs);
    }

    // smart -> fast -> smart -> eco -> smart: fast/eco apply the fixed 2000/10000 actual
    // intervals while the configured smart value survives, and every switch back to smart
    // restores the CONFIGURED value (never a static default, never a value derived from the
    // fast/eco actual interval). watermarkRefreshMs and the content refresh interval never move.
    private static void Client_AdaptivePerfSwitchRestoresConfiguredInterval()
    {
        WatermarkForm form = NewAdaptiveIntervalForm();
        try
        {
            AssertAdaptiveInterval(form, 6000, 6000, "fresh form defaults");
            int refreshMs = (int)GetPrivateField(form, "_watermarkRefreshMs");
            int contentInterval = (int)GetPrivateField(Scheduler(form), "_contentIntervalMs");

            // Establish the configured smart value 5000 while smart.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=5000\n");
            AssertAdaptiveInterval(form, 5000, 5000, "interval-only batch while smart");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the interval-only KV batch lost the existing one-shot redraw");

            // fast: the fixed 2000 applies, the configured 5000 survives.
            ApplyPolicyKvLines(form, "adaptive_perf=fast\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "the fast batch did not set fast grid confirmation");
            AssertAdaptiveInterval(form, 5000, 2000, "fast switch");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the fast KV batch lost the existing one-shot redraw");

            // back to smart: the CONFIGURED 5000 returns (not 6000, not a fast-derived value).
            ApplyPolicyKvLines(form, "adaptive_perf=smart\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "the smart restore batch did not restore smart grid confirmation");
            AssertAdaptiveInterval(form, 5000, 5000, "smart restore after fast");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the smart restore KV batch lost the existing one-shot redraw");

            // eco: the fixed 10000 applies, the configured 5000 survives.
            ApplyPolicyKvLines(form, "adaptive_perf=eco\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Eco,
                "the eco batch did not set eco grid confirmation");
            AssertAdaptiveInterval(form, 5000, 10000, "eco switch");

            // back to smart again: the configured 5000 returns once more.
            ApplyPolicyKvLines(form, "adaptive_perf=smart\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "the second smart restore batch did not restore smart grid confirmation");
            AssertAdaptiveInterval(form, 5000, 5000, "smart restore after eco");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the perf KV batches lost the existing one-shot redraw");

            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "a perf switch leaked into watermarkRefreshMs");
            Assert((int)GetPrivateField(Scheduler(form), "_contentIntervalMs") == contentInterval,
                "a perf switch leaked into the content refresh interval");
        }
        finally
        {
            form.Dispose();
        }
    }

    // Illegal values (1999/60001/non-number) and missing keys keep the current configured and
    // actual intervals on both transports (KV batch and JSON heartbeat) while smart.
    private static void Client_AdaptiveIntervalInvalidAndMissingKeepCurrent()
    {
        WatermarkForm form = NewAdaptiveIntervalForm();
        try
        {
            ApplyPolicyKvLines(form, "adaptive_interval_ms=5000\n");
            AssertAdaptiveInterval(form, 5000, 5000, "interval-only batch while smart");

            // KV illegal values keep both the configured and the actual smart interval.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=1999\n");
            AssertAdaptiveInterval(form, 5000, 5000, "KV 1999");
            ApplyPolicyKvLines(form, "adaptive_interval_ms=60001\n");
            AssertAdaptiveInterval(form, 5000, 5000, "KV 60001");
            ApplyPolicyKvLines(form, "adaptive_interval_ms=not-a-number\n");
            AssertAdaptiveInterval(form, 5000, 5000, "KV non-number");
            // A KV batch without the interval key (unrelated line) keeps the current values.
            ApplyPolicyKvLines(form, "opacity=200\n");
            AssertAdaptiveInterval(form, 5000, 5000, "KV missing key");

            // JSON illegal values keep both values (the heartbeat path).
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":1999}");
            AssertAdaptiveInterval(form, 5000, 5000, "JSON 1999");
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":60001}");
            AssertAdaptiveInterval(form, 5000, 5000, "JSON 60001");
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":\"bad\"}");
            AssertAdaptiveInterval(form, 5000, 5000, "JSON non-number");
            // A JSON heartbeat without the interval field keeps the current values.
            ApplyServerConfigResponse(form, "{\"adaptivePerf\":\"smart\"}");
            AssertAdaptiveInterval(form, 5000, 5000, "JSON missing field");
        }
        finally
        {
            form.Dispose();
        }
    }

    // Field order inside one KV batch never changes the outcome: from the same (smart, 8000)
    // starting state, {perf=fast, interval=5000} in BOTH orders ends at fast with the
    // configured 5000 and the fixed actual 2000 - the smart actual interval is always the last
    // CONFIGURED value, never a static default re-read from a perf line.
    private static void Client_AdaptiveKvBatchFieldOrderIsIrrelevant()
    {
        WatermarkForm form = NewAdaptiveIntervalForm();
        try
        {
            // Start from (smart, 8000).
            ApplyPolicyKvLines(form, "adaptive_interval_ms=8000\n");
            AssertAdaptiveInterval(form, 8000, 8000, "interval-only batch while smart");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the interval-only KV batch lost the existing one-shot redraw");

            // Perf BEFORE interval.
            ApplyPolicyKvLines(form, "adaptive_perf=fast\nadaptive_interval_ms=5000\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "the ordered fast batch did not set fast grid confirmation");
            AssertAdaptiveInterval(form, 5000, 2000, "ordered fast batch");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the ordered fast batch lost the existing one-shot redraw");

            // Re-establish the same (smart, 8000) starting state.
            ApplyPolicyKvLines(form, "adaptive_perf=smart\nadaptive_interval_ms=8000\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "the re-establish batch did not restore smart grid confirmation");
            AssertAdaptiveInterval(form, 8000, 8000, "re-established smart 8000");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the re-establish batch lost the existing one-shot redraw");

            // Interval BEFORE perf: the outcome must be identical to the ordered batch.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=5000\nadaptive_perf=fast\n");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Fast,
                "the reversed-order fast batch did not set fast grid confirmation");
            AssertAdaptiveInterval(form, 5000, 2000, "reversed-order fast batch");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the reversed-order fast batch lost the existing one-shot redraw");
        }
        finally
        {
            form.Dispose();
        }
    }

    // JSON perf-only, interval-only and switch-back heartbeats (with fresh production-shape
    // policyRev/policyHash) apply their fields and update the reporting metadata but request
    // ZERO immediate Policy redraw; a metadata-only heartbeat is also zero-redraw; a real
    // render field (scope) in the same heartbeat still rides the existing Policy redraw.
    // watermarkRefreshMs never moves for any of them.
    private static void Client_AdaptiveJsonHeartbeatZeroRedraw()
    {
        WatermarkForm form = NewAdaptiveIntervalForm();
        try
        {
            int refreshMs = (int)GetPrivateField(form, "_watermarkRefreshMs");
            int contentInterval = (int)GetPrivateField(Scheduler(form), "_contentIntervalMs");

            // Perf-only production heartbeat: eco applies (fixed 10000), the configured smart
            // value does not move, the metadata updates, ZERO redraw.
            ApplyServerConfigResponse(form,
                "{\"adaptivePerf\":\"eco\",\"policyRev\":4451,\"policyHash\":\"fnv-zr-a\"}");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Eco,
                "the production perf-only heartbeat did not apply the perf");
            AssertAdaptiveInterval(form, 6000, 10000, "production perf-only heartbeat");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4451,
                "the production perf-only heartbeat did not update the applied rev");
            Assert((string)GetPrivateField(form, "_appliedHash") == "fnv-zr-a",
                "the production perf-only heartbeat did not update the applied hash");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "the production perf-only heartbeat requested an immediate Policy redraw");

            // Interval-only production heartbeat while eco: the config moves to 7000, the
            // fixed eco actual interval does not move, ZERO redraw.
            ApplyServerConfigResponse(form,
                "{\"adaptiveIntervalMs\":7000,\"policyRev\":4452,\"policyHash\":\"fnv-zr-b\"}");
            AssertAdaptiveInterval(form, 7000, 10000, "production interval-only heartbeat");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4452,
                "the production interval-only heartbeat did not update the applied rev");
            Assert((string)GetPrivateField(form, "_appliedHash") == "fnv-zr-b",
                "the production interval-only heartbeat did not update the applied hash");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "the production interval-only heartbeat requested an immediate Policy redraw");

            // Switch back to smart with NO interval field: the configured 7000 returns as the
            // actual interval, ZERO redraw.
            ApplyServerConfigResponse(form,
                "{\"adaptivePerf\":\"smart\",\"policyRev\":4453,\"policyHash\":\"fnv-zr-c\"}");
            Assert(Buckets(form).GridConfirmation == GridConfirmationMode.Smart,
                "the JSON smart switch-back did not restore smart grid confirmation");
            AssertAdaptiveInterval(form, 7000, 7000, "production smart switch-back heartbeat");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "the production smart switch-back heartbeat requested an immediate Policy redraw");

            // Metadata-only heartbeat: the reporting values update, ZERO redraw.
            ApplyServerConfigResponse(form, "{\"policyRev\":4454,\"policyHash\":\"fnv-zr-d\"}");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4454,
                "the metadata-only heartbeat did not update the applied rev");
            Assert((string)GetPrivateField(form, "_appliedHash") == "fnv-zr-d",
                "the metadata-only heartbeat did not update the applied hash");
            Assert(!Scheduler(form).ConsumeImmediateRedraw(),
                "the metadata-only heartbeat requested an immediate Policy redraw");

            // A real render field (scope) in the same heartbeat still rides the Policy redraw.
            ApplyServerConfigResponse(form,
                "{\"adaptiveScope\":\"global\",\"policyRev\":4455,\"policyHash\":\"fnv-zr-e\"}");
            Assert(Buckets(form).Scope == AdaptiveScope.Global,
                "the scope heartbeat did not apply the scope");
            Assert((int)GetPrivateField(form, "_appliedRev") == 4455,
                "the scope heartbeat did not update the applied rev");
            Assert(Scheduler(form).ConsumeImmediateRedraw(),
                "the scope heartbeat lost the existing Policy redraw");

            Assert((int)GetPrivateField(form, "_watermarkRefreshMs") == refreshMs,
                "a JSON adaptive heartbeat leaked into watermarkRefreshMs");
            Assert((int)GetPrivateField(Scheduler(form), "_contentIntervalMs") == contentInterval,
                "a JSON adaptive heartbeat leaked into the content refresh interval");
        }
        finally
        {
            form.Dispose();
        }
    }

    // Closed boundaries: 2000 and 60000 APPLY through both transports (configured AND actual
    // smart interval), and the just-below/just-above values 1999/60001 are rejected so the
    // just-established endpoint is retained (2000 stays 2000, 60000 stays 60000).
    private static void Client_AdaptiveIntervalClosedBoundariesApplyFromJsonAndKv()
    {
        WatermarkForm form = NewAdaptiveIntervalForm();
        try
        {
            // KV lower boundary: 2000 applies.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=2000\n");
            AssertAdaptiveInterval(form, 2000, 2000, "KV 2000 closed boundary");
            // 1999 just below: the just-established endpoint 2000 is retained.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=1999\n");
            AssertAdaptiveInterval(form, 2000, 2000, "KV 1999 keeps the 2000 endpoint");
            // KV upper boundary: 60000 applies.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=60000\n");
            AssertAdaptiveInterval(form, 60000, 60000, "KV 60000 closed boundary");
            // 60001 just above: the just-established endpoint 60000 is retained.
            ApplyPolicyKvLines(form, "adaptive_interval_ms=60001\n");
            AssertAdaptiveInterval(form, 60000, 60000, "KV 60001 keeps the 60000 endpoint");

            // JSON lower boundary: 2000 applies, 1999 is rejected.
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":2000}");
            AssertAdaptiveInterval(form, 2000, 2000, "JSON 2000 closed boundary");
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":1999}");
            AssertAdaptiveInterval(form, 2000, 2000, "JSON 1999 keeps the 2000 endpoint");
            // JSON upper boundary: 60000 applies, 60001 is rejected.
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":60000}");
            AssertAdaptiveInterval(form, 60000, 60000, "JSON 60000 closed boundary");
            ApplyServerConfigResponse(form, "{\"adaptiveIntervalMs\":60001}");
            AssertAdaptiveInterval(form, 60000, 60000, "JSON 60001 keeps the 60000 endpoint");
        }
        finally
        {
            form.Dispose();
        }
    }

    private static void Budget_Dual4KSingleFrameThreePeriodsAndTransientUlw()
    {
        MonitorKey dark = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 3840, 2160));
        MonitorKey light = new MonitorKey("DISPLAY2", new Rectangle(3840, 0, 3840, 2160));
        TopologySnapshot topology = TopologySnapshot.Create(
            new List<MonitorKey>(new MonitorKey[] { light, dark }), 1L);
        Assert(topology.VirtualBounds.Equals(new Rectangle(0, 0, 7680, 2160)),
            "dual-4K topology did not produce a 7680x2160 virtual union");
        RenderBufferBudget budget = RenderBufferBudget.ForTopology(topology);
        Assert(budget.FrameBytes == 66355200L && budget.TransientUlwBytes == 66355200L,
            "dual-4K frame/transient ULW budget is not 66355200 bytes");
        Assert(budget.MaximumPeriodBytes == 48000000L,
            "three-period maximum budget is not 48000000 bytes");

        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        InstrumentedLayeredFramePresenter presenter = new InstrumentedLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        Bitmap previousFrame = null;
        string previousSignature = null;
        long previousSequence = 0L;
        int previousUlwCalls = 0;
        int previousPresentations = 0;
        try
        {
            Buckets(form).UpdateTrusted(dark, 0);
            Buckets(form).UpdateTrusted(light, 255);
            form.RedrawLayeredWatermark();
            RenderOperationStats stats = Stats(form);
            int coldBuilds = stats.PeriodBuildCount;
            Assert(coldBuilds == 2 && coldBuilds <= 3 && Periods(form).Count == 2,
                "cold dual-4K black/white frame did not build exactly its two bucket periods");
            Assert(stats.FrameClearCount == 1 && stats.UlwCallCount == 1 && stats.PresentedSequence == 1,
                "cold dual-4K frame did not clear/present exactly once");
            Assert(factory.LiveFrameCount == 1 && factory.LivePeriodCount == 2 &&
                factory.LivePeriodBytes <= budget.MaximumPeriodBytes,
                "cold dual-4K frame exceeded one frame or the three-period budget");
            previousFrame = (Bitmap)GetPrivateField(form, "_frameBitmap");
            AssertBitmapByteLength(previousFrame, 66355200L,
                "real 7680x2160 Format32bppArgb frame has the wrong byte length");

            Assert(Buckets(form).UpdateTrusted(dark, 96), "bucket-0 to bucket-1 change was not observed");
            form.RedrawLayeredWatermark();
            Assert(stats.PeriodBuildCount - coldBuilds == 1 && stats.PeriodBuildCount == 3 &&
                Periods(form).Count == 3 && factory.LivePeriodCount == 3,
                "adding medium content did not share exactly three period variants");
            Assert(factory.LiveFrameCount == 1 && stats.FrameClearCount == 2 &&
                stats.UlwCallCount == 2 && stats.PresentedSequence == 2,
                "three-bucket dual-4K render retained another frame or skipped one ULW");

            int warmClears = stats.FrameClearCount;
            int warmBuilds = stats.PeriodBuildCount;
            int warmUlw = stats.UlwCallCount;
            long warmSequence = stats.PresentedSequence;
            form.RedrawLayeredWatermark();
            Assert(stats.FrameClearCount == warmClears && stats.PeriodBuildCount == warmBuilds &&
                stats.UlwCallCount == warmUlw && stats.PresentedSequence == warmSequence,
                "warm dual-4K render rebuilt, cleared, or presented unchanged content");
            Assert(stats.UlwCallCount == stats.PresentedSequence &&
                presenter.PresentCount == stats.UlwCallCount &&
                presenter.PresentedCount == stats.PresentedSequence,
                "ULW calls do not equal the accepted/presented sequence");
            Assert(presenter.MaximumLiveHBitmapCount == 1 && presenter.LiveHBitmapCount == 0 &&
                presenter.LiveDcCount == 0,
                "dual-4K presentation leaked DC/HBITMAP resources or retained multiple HBITMAPs");

            previousSignature = PresentedSignature(form);
            previousSequence = stats.PresentedSequence;
            previousUlwCalls = stats.UlwCallCount;
            previousPresentations = presenter.PresentedCount;
            TopologySnapshot next = OneMonitorTopology(
                new MonitorKey("DISPLAY1", new Rectangle(0, 0, 3840, 2160)));
            SetPrivateField(form, "_renderTopologyOverride", next);
            factory.FailNextFrame = true;
            form.SafeRedrawLayeredWatermark();
            Assert(factory.FrameAllocationFailureCount == 1,
                "next-frame allocation failure was not injected");
            Assert(Stats(form).PresentedSequence == previousSequence &&
                Stats(form).UlwCallCount == previousUlwCalls &&
                presenter.PresentedCount == previousPresentations &&
                PresentedSignature(form) == previousSignature &&
                presenter.LastPresentedBounds.Equals(topology.VirtualBounds),
                "next-frame allocation failure replaced the previous presentation");
            Assert(Object.ReferenceEquals(previousFrame, GetPrivateField(form, "_frameBitmap")),
                "next-frame allocation failure disposed or replaced the previous managed frame");
            AssertBitmapByteLength(previousFrame, 66355200L,
                "previous dual-4K frame did not survive next-frame allocation failure");
            Assert(factory.LiveFrameCount == 1 && presenter.LiveHBitmapCount == 0 &&
                presenter.LiveDcCount == 0, "allocation failure retained another frame or native resource");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0 && presenter.LiveHBitmapCount == 0 &&
            presenter.LiveDcCount == 0, "dual-4K cleanup retained bitmap/DC/HBITMAP resources");
    }

    private static void Budget_OneHundredTopologyContentCyclesHaveNoRetainedGrowth()
    {
        MonitorKey leftA = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 320, 240));
        MonitorKey middleA = new MonitorKey("DISPLAY2", new Rectangle(320, 0, 320, 240));
        MonitorKey removed = new MonitorKey("DISPLAY3", new Rectangle(640, 0, 320, 240));
        MonitorKey leftB = new MonitorKey("DISPLAY1", new Rectangle(-320, 0, 320, 240));
        MonitorKey middleB = new MonitorKey("DISPLAY2", new Rectangle(0, 0, 320, 240));
        TopologyTracker tracker = new TopologyTracker();
        TopologySnapshot initial = tracker.Publish(new List<MonitorKey>(
            new MonitorKey[] { removed, middleA, leftA }));
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        factory.TrackPeriodDimensions(360, 540);
        InstrumentedLayeredFramePresenter presenter = new InstrumentedLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(initial, factory, presenter, true, false);
        SetPrivateField(form, "_spacingX", 120);
        SetPrivateField(form, "_spacingY", 90);
        SetPrivateField(form, "_badgeEnabled", true);
        SetPrivateField(form, "_badgeText", "B");
        SetPrivateField(form, "_badgePerMonitor", true);
        SetPrivateField(form, "_badgeHoverAction", "none");
        SetPrivateField(form, "_badgeHoverActionSeen", true);
        AffinitySessionTracker affinity = NonBlockTracker();
        FakeMonitorPixelSampler sampler = new FakeMonitorPixelSampler();
        TopologySnapshot samplingTopology = initial;
        MonitorSamplingWorker worker = new MonitorSamplingWorker(sampler,
            delegate { return CurrentSampling(samplingTopology, affinity, "audit"); });
        Dictionary<MonitorKey, bool> hover =
            (Dictionary<MonitorKey, bool>)GetPrivateField(form, "_badgeHoverByMonitorKey");
        long previousGeneration = initial.Generation;
        int maximumRetainedBitmaps = 0;
        try
        {
            for (int cycle = 0; cycle < 100; cycle++)
            {
                List<MonitorKey> monitors = new List<MonitorKey>();
                if ((cycle & 1) == 0)
                {
                    if ((cycle % 3) == 0) monitors.Add(removed);
                    monitors.Add(leftA);
                    monitors.Add(middleA);
                    if (!monitors.Contains(removed)) monitors.Add(removed);
                }
                else
                {
                    monitors.Add(middleB);
                    monitors.Add(leftB);
                }
                TopologySnapshot current = tracker.Publish(monitors);
                if (cycle > 0)
                {
                    Assert(current.Generation == previousGeneration + 1,
                        "topology/content cycle did not advance exactly one generation at " + cycle);
                }
                previousGeneration = current.Generation;
                samplingTopology = current;
                SetPrivateField(form, "_renderTopologyOverride", current);
                Buckets(form).Prune(current);
                worker.Cache.Prune(current);
                hover[removed] = true;
                for (int mi = 0; mi < current.Monitors.Count; mi++)
                {
                    int selector = (cycle + mi) % 3;
                    int luminance = selector == 0 ? 0 : (selector == 1 ? 96 : 255);
                    MonitorKey key = current.Monitors[mi];
                    Buckets(form).UpdateTrusted(key, luminance);
                    sampler.Respond(key, luminance);
                }
                worker.RunOnce();
                worker.Cache.Prune(current);
                SetPrivateField(form, "_watermarkTemplate", "NETGUARD|TEST|" + cycle.ToString());
                form.RedrawLayeredWatermark();
                if (cycle == 50)
                {
                    RenderOperationStats beforeFailure = Stats(form);
                    string stablePresented = PresentedSignature(form);
                    long stableSequence = beforeFailure.PresentedSequence;
                    int stablePresentations = presenter.PresentedCount;
                    SetPrivateField(form, "_opacity", 23);
                    presenter.Succeeds = false;
                    form.RedrawLayeredWatermark();
                    string rejectedCandidate = (string)GetPrivateField(form, "_candidateRenderSig");
                    HashSet<string> failedSignatureSlots = new HashSet<string>(StringComparer.Ordinal);
                    failedSignatureSlots.Add(rejectedCandidate);
                    failedSignatureSlots.Add(PresentedSignature(form));
                    Assert(rejectedCandidate != stablePresented && failedSignatureSlots.Count == 2 &&
                        PresentedSignature(form) == stablePresented &&
                        Stats(form).PresentedSequence == stableSequence &&
                        presenter.PresentedCount == stablePresentations,
                        "failed candidate did not occupy the separate candidate/presented slots");
                    presenter.Succeeds = true;
                    form.RedrawLayeredWatermark();
                    Assert(PresentedSignature(form) == rejectedCandidate &&
                        Stats(form).PresentedSequence == stableSequence + 1,
                        "candidate recovery did not commit exactly one accepted frame");
                }

                RenderOperationStats stats = Stats(form);
                Assert(!form.IsDisposed && factory.LiveFrameCount == 1,
                    "cycle " + cycle + " did not retain exactly one form frame");
                Assert(Periods(form).Count <= 3 && factory.LivePeriodCount <= 3 &&
                    factory.LivePeriodBytes <= 48000000L,
                    "cycle " + cycle + " exceeded three shared period variants/bytes");
                Assert(factory.LiveBitmapCount <= 4,
                    "cycle " + cycle + " retained more than one frame plus three periods");
                if (factory.LiveBitmapCount > maximumRetainedBitmaps)
                    maximumRetainedBitmaps = factory.LiveBitmapCount;
                Assert(Buckets(form).Count <= current.Monitors.Count &&
                    worker.Cache.Count <= current.Monitors.Count &&
                    hover.Count <= current.Monitors.Count,
                    "cycle " + cycle + " retained removed cache/hover keys");
                if ((cycle & 1) != 0)
                {
                    Assert(!Buckets(form).Contains(removed) && !worker.Cache.Contains(removed) &&
                        !hover.ContainsKey(removed) && !ContainsMonitor(current, removed),
                        "removed monitor survived generation pruning at cycle " + cycle);
                }
                List<MonitorKey> hoverKeys = new List<MonitorKey>(hover.Keys);
                for (int hi = 0; hi < hoverKeys.Count; hi++)
                    Assert(ContainsMonitor(current, hoverKeys[hi]),
                        "hover ownership migrated outside the current topology at cycle " + cycle);
                string candidate = (string)GetPrivateField(form, "_candidateRenderSig");
                string presentedSignature = PresentedSignature(form);
                HashSet<string> signatureSlots = new HashSet<string>(StringComparer.Ordinal);
                if (!string.IsNullOrEmpty(candidate)) signatureSlots.Add(candidate);
                if (!string.IsNullOrEmpty(presentedSignature)) signatureSlots.Add(presentedSignature);
                Assert(signatureSlots.Count <= 2 && candidate == presentedSignature,
                    "cycle " + cycle + " retained unexpected candidate/presented signature state");
                int expectedUlwFailures = cycle >= 50 ? 1 : 0;
                Assert(stats.UlwCallCount - stats.PresentedSequence == expectedUlwFailures &&
                    presenter.PresentCount == stats.UlwCallCount &&
                    presenter.PresentedCount == stats.PresentedSequence,
                    "cycle " + cycle + " diverged ULW calls from accepted frames");
                Assert(presenter.MaximumLiveHBitmapCount <= 1 &&
                    presenter.LiveHBitmapCount == 0 && presenter.LiveDcCount == 0,
                    "cycle " + cycle + " leaked DC/HBITMAP resources");
            }
            Assert(sampler.Bitmaps.Count > 0, "cycle test never allocated its sampler bitmap");
            for (int i = 1; i < sampler.Bitmaps.Count; i++)
                Assert(Object.ReferenceEquals(sampler.Bitmaps[0], sampler.Bitmaps[i]),
                    "sampling retained more than one 128x72 bitmap");
            Assert(maximumRetainedBitmaps <= 4 && Stats(form).PresentedSequence == 101 &&
                presenter.PresentedCount == 101,
                "100 cycles plus one candidate recovery did not preserve bounded retained storage");
        }
        finally
        {
            worker.Dispose();
            form.Dispose();
        }
        Assert(sampler.Disposed && sampler.Bitmaps.Count > 0, "sampler was not disposed after 100 cycles");
        AssertBitmapDisposed(sampler.Bitmaps[0], "sampler bitmap survived worker cleanup");
        Assert(factory.LiveBitmapCount == 0 && presenter.LiveHBitmapCount == 0 &&
            presenter.LiveDcCount == 0, "100-cycle cleanup retained bitmap/DC/HBITMAP resources");
    }

    // ============== Task 12 (spec 9.3): independent audit upload scheduling ==============

    /// <summary>
    /// Creates an empty temp audit directory with one sealed non-legacy segment holding the
    /// given lines (the Guard's segment file protocol: audit_queue.&lt;ticks&gt;.&lt;seq&gt;.jsonl).
    /// A sealed whole segment below the 2 MiB read bound uploads in the first round without any
    /// batching delay (达到批量阈值可立即触发).
    /// </summary>
    private static string CreateAuditTempDir(params string[] eventLines)
    {
        string dir = Path.Combine(Path.GetTempPath(), "ng-render-audit-"
            + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        if (eventLines != null && eventLines.Length > 0)
        {
            StringBuilder text = new StringBuilder();
            for (int i = 0; i < eventLines.Length; i++)
            {
                text.Append(eventLines[i]).Append("\r\n");
            }
            File.WriteAllText(Path.Combine(dir, "audit_queue.6388000000000000001.001.jsonl"),
                text.ToString(), new UTF8Encoding(false));
        }
        return dir;
    }

    /// <summary>A rendering-test form with the audit upload injection seams armed.</summary>
    private static WatermarkForm CreateAuditTestForm(string auditDir)
    {
        MonitorKey key = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 1280, 800));
        WatermarkForm form = CreateComposeForm(OneMonitorTopology(key),
            new FakeFrameSurfaceFactory(), new FakeLayeredFramePresenter(), false, false);
        form.AuditDirOverride = auditDir;
        return form;
    }

    private static void Audit_HeartbeatFailureDoesNotFreezeUpload()
    {
        string segmentPath;
        string dir = CreateAuditTempDir(
            "{\"deviceId\":\"PC-001\",\"username\":\"user-a\",\"type\":\"screenshot_attempt\",\"detail\":\"k\"}",
            "{\"deviceId\":\"PC-001\",\"username\":\"user-a\",\"type\":\"clipboard_write\",\"detail\":\"img\"}");
        segmentPath = Path.Combine(dir, "audit_queue.6388000000000000001.001.jsonl");
        try
        {
            WatermarkForm form = CreateAuditTestForm(dir);
            try
            {
                int auditPosts = 0;
                int heartbeatFailures = 0;
                form.AuditPostOverride = delegate(string json)
                {
                    auditPosts++;
                    Assert(json != null && json.Length > 0 && json[0] == '[' && json.IndexOf("screenshot_attempt") > 0,
                        "the audit upload did not carry the queued event batch: " + json);
                    return true;
                };
                form.HeartbeatPostOverride = delegate(string json)
                {
                    heartbeatFailures++;
                    return null;    // the heartbeat transport fails every round
                };

                // Two failing heartbeat rounds: the first fails and arms the heartbeat channel's
                // OWN 5..300 s backoff (the second round inside the window skips without posting).
                Assert(!form.RunHeartbeatRound(), "a failing heartbeat round reported success");
                Assert(heartbeatFailures == 1, "the first heartbeat round did not fail: " + heartbeatFailures);
                DateTime heartbeatNextTry = (DateTime)GetPrivateField(form, "_hbNextTry");
                Assert(heartbeatNextTry > DateTime.Now,
                    "the failing heartbeat did not enter its own backoff window");
                Assert(!form.RunHeartbeatRound(), "a heartbeat round inside the backoff window reported success");
                Assert(heartbeatFailures == 1,
                    "a heartbeat round inside the backoff window still posted: " + heartbeatFailures);
                // out of the backoff window: the next round fails again on its own ladder
                SetPrivateField(form, "_hbNextTry", DateTime.MinValue);
                Assert(!form.RunHeartbeatRound(), "the post-backoff heartbeat round reported success");
                Assert(heartbeatFailures == 2, "the second failing heartbeat round did not fail: " + heartbeatFailures);

                // The audit scheduler runs its OWN rounds while the heartbeat channel is down:
                // the queue non-empty trigger fires (spec 9.3: 心跳失败不冻结审计).
                form.AuditUploadTick();
                Assert(auditPosts > 0,
                    "the audit upload never fired while the heartbeat channel kept failing");
                Assert(heartbeatFailures == 2,
                    "the audit upload round disturbed the heartbeat channel");
                Assert((DateTime)GetPrivateField(form, "_hbNextTry") > DateTime.Now,
                    "the audit upload round armed the heartbeat backoff");
                Assert(!File.Exists(segmentPath),
                    "the uploaded audit segment was not removed after the 2xx round");
                DateTime auditNextTry = (DateTime)GetPrivateField(form, "_auditNextTry");
                Assert(auditNextTry == DateTime.MinValue,
                    "a successful audit round left the audit backoff armed");

                // The queue is empty now: the next round posts nothing and arms no backoff.
                form.AuditUploadTick();
                Assert(auditPosts == 1, "an empty audit queue triggered another upload");
            }
            finally
            {
                form.Dispose();
            }
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    private static void Audit_UploadFailureDoesNotBlockHeartbeat()
    {
        string segmentPath;
        string dir = CreateAuditTempDir(
            "{\"deviceId\":\"PC-001\",\"username\":\"user-a\",\"type\":\"screenshot_attempt\",\"detail\":\"k\"}");
        segmentPath = Path.Combine(dir, "audit_queue.6388000000000000001.001.jsonl");
        try
        {
            WatermarkForm form = CreateAuditTestForm(dir);
            try
            {
                int auditPosts = 0;
                int heartbeatSuccesses = 0;
                ManualResetEvent auditPostStarted = new ManualResetEvent(false);
                ManualResetEvent releaseAuditPost = new ManualResetEvent(false);
                form.AuditPostOverride = delegate(string json)
                {
                    auditPosts++;
                    auditPostStarted.Set();
                    releaseAuditPost.WaitOne(10000);    // the upload hangs mid-round
                    return false;                       // and then fails
                };
                form.HeartbeatPostOverride = delegate(string json)
                {
                    heartbeatSuccesses++;
                    return "{}";
                };

                // The in-flight audit round BLOCKS mid-upload on its own thread (exactly the
                // single in-flight round the production loop runs).
                Thread auditRound = new Thread(delegate() { form.AuditUploadTick(); });
                auditRound.IsBackground = true;
                auditRound.Start();
                Assert(auditPostStarted.WaitOne(10000), "the audit round never started its upload");

                // While the audit POST is blocked, the heartbeat rounds complete untouched
                // (spec 9.3: 心跳成功不隐式 flush, audit 失败不阻塞 heartbeat).
                Assert(form.RunHeartbeatRound(), "a blocked audit upload froze the heartbeat round");
                Assert(form.RunHeartbeatRound(), "the second heartbeat round was blocked by the audit upload");
                Assert(heartbeatSuccesses == 2, "the heartbeat rounds did not both succeed: " + heartbeatSuccesses);
                Assert((DateTime)GetPrivateField(form, "_hbNextTry") == DateTime.MinValue,
                    "the audit upload failure armed the heartbeat backoff");

                releaseAuditPost.Set();
                auditRound.Join(10000);
                Assert(auditPosts == 1, "the audit round did not complete exactly one upload attempt");
                Assert(File.Exists(segmentPath),
                    "the failed audit round removed the segment (events would be lost)");
                DateTime auditNextTry = (DateTime)GetPrivateField(form, "_auditNextTry");
                Assert(auditNextTry > DateTime.Now,
                    "the failed audit upload did not enter its own 5..300 s backoff window");

                // The independent audit backoff freezes the AUDIT channel only: a fresh
                // audit tick inside the backoff window posts nothing, the heartbeat still runs.
                int postsBeforeBackoffTick = auditPosts;
                form.AuditUploadTick();
                Assert(auditPosts == postsBeforeBackoffTick,
                    "the audit channel ignored its own backoff window");
                Assert(form.RunHeartbeatRound(), "the audit backoff window blocked the heartbeat");

                // 心跳成功不隐式 flush (spec 9.3): out of the audit backoff window, a fresh
                // queued segment + a SUCCESS heartbeat round posts NOTHING - only the audit
                // scheduler's own round uploads the batch.
                SetPrivateField(form, "_auditNextTry", DateTime.MinValue);
                SetPrivateField(form, "_auditBackoffSec", 0);
                File.WriteAllText(Path.Combine(dir, "audit_queue.6388000000000000002.001.jsonl"),
                    "{\"deviceId\":\"PC-001\",\"username\":\"user-a\",\"type\":\"clipboard_write\",\"detail\":\"img\"}\r\n",
                    new UTF8Encoding(false));
                Assert(form.RunHeartbeatRound(), "the post-backoff heartbeat round did not succeed");
                Assert(auditPosts == postsBeforeBackoffTick,
                    "a successful heartbeat round implicitly flushed the audit queue: " + auditPosts);
                form.AuditUploadTick();
                Assert(auditPosts == postsBeforeBackoffTick + 1,
                    "the audit scheduler round did not upload the fresh segment: " + auditPosts);
            }
            finally
            {
                form.Dispose();
            }
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    private static void Regression_AllCorrectedAcceptanceCasesRemainGreen()
    {
        Compose_SameBucketSourceTransitionDoesNoRedraw();
        Sample_NonBlockBlockNonBlockDuringCaptureIsRejected();
        Sample_StaleGenerationAndRemovedKeyAreDiscardedAndPruned();
        Sample_OneMonitorFailureDoesNotPoisonAnother();
        Outline_EmptyColorWithOverridesKeepsLegacyTwoToneOffsets();
        Client_MalformedFieldsRetainOnlyTheirPreviousValues();
        Badge_AdaptiveColorFalseSkipsPerMonitorButSamplesWholeScreenBadge();
        Compose_SingleMonitorUsesLegacyPathAndMatchesGolden();
        Budget_Dual4KSingleFrameThreePeriodsAndTransientUlw();
    }

    private static double Percentile(List<double> values, double percentile)
    {
        if (values.Count == 0) return 0.0;
        double[] sorted = values.ToArray();
        Array.Sort(sorted);
        int rank = (int)Math.Ceiling(percentile * sorted.Length);
        if (rank < 1) rank = 1;
        if (rank > sorted.Length) rank = sorted.Length;
        return sorted[rank - 1];
    }

    private static string Metric(double value)
    {
        return value.ToString("F2", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static double BuildPeriodForFieldTrace(WatermarkForm form, int bucket, int sample)
    {
        MethodInfo parse = typeof(WatermarkForm).GetMethod("ParseWmLines",
            BindingFlags.Instance | BindingFlags.NonPublic);
        MethodInfo build = typeof(WatermarkForm).GetMethod("BuildWatermarkPeriodVariant",
            BindingFlags.Instance | BindingFlags.NonPublic);
        Assert(parse != null && build != null, "fixed-image period trace cannot find production methods");
        string content = "NETGUARD|TRACE|" + sample.ToString();
        Array lines = (Array)parse.Invoke(form, new object[] { new string[] { content } });
        int luminance = bucket == 0 ? 0 : (bucket == 1 ? 96 : 255);
        WatermarkStyleContext context = new WatermarkStyleContext(bucket, luminance,
            true, 80, false, 0, "", 0);
        object[] arguments = new object[] {
            content, lines, "Microsoft YaHei", 22, context,
            "field-trace|" + sample.ToString() + "|" + bucket.ToString(),
            380, 480, 3, ""
        };
        System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
        PeriodVariant variant = (PeriodVariant)build.Invoke(form, arguments);
        elapsed.Stop();
        try
        {
            Assert(variant != null && variant.Bitmap != null,
                "fixed-image period build failed: " + (string)arguments[9]);
            Assert(variant.Bitmap.Width == 1140 && variant.Bitmap.Height == 1440,
                "fixed-image period trace used unexpected dimensions");
        }
        finally { if (variant != null) variant.Dispose(); }
        return elapsed.Elapsed.TotalMilliseconds;
    }

    private static int RunDual4KFieldTrace(int sampleCount)
    {
        if (sampleCount < 5 || sampleCount > 100)
            throw new ArgumentException("field trace sample count must be 5..100", "sampleCount");
        MonitorKey first = new MonitorKey("DISPLAY1", new Rectangle(0, 0, 3840, 2160));
        MonitorKey second = new MonitorKey("DISPLAY2", new Rectangle(3840, 0, 3840, 2160));
        TopologySnapshot topology = TopologySnapshot.Create(
            new List<MonitorKey>(new MonitorKey[] { second, first }), 1L);
        RenderBufferBudget budget = RenderBufferBudget.ForTopology(topology);
        FakeFrameSurfaceFactory factory = new FakeFrameSurfaceFactory();
        InstrumentedLayeredFramePresenter presenter = new InstrumentedLayeredFramePresenter();
        WatermarkForm form = CreateComposeForm(topology, factory, presenter, true, false);
        List<double> coldRedraw = new List<double>();
        List<double> warmRedraw = new List<double>();
        List<double> periodBuild = new List<double>();
        int maximumColdPeriodBuilds = 0;
        long workingSetBytes = 0;
        try
        {
            RenderOperationStats stats = Stats(form);
            for (int sample = 0; sample < sampleCount; sample++)
            {
                SetPrivateField(form, "_watermarkTemplate", "NETGUARD|FIELD|" + sample.ToString());
                Buckets(form).UpdateTrusted(first, sample % 3 == 0 ? 0 : (sample % 3 == 1 ? 96 : 255));
                Buckets(form).UpdateTrusted(second, (sample + 1) % 3 == 0 ? 0 : ((sample + 1) % 3 == 1 ? 96 : 255));
                int clearsBefore = stats.FrameClearCount;
                int buildsBefore = stats.PeriodBuildCount;
                int ulwBefore = stats.UlwCallCount;
                long presentedBefore = stats.PresentedSequence;
                System.Diagnostics.Stopwatch elapsed = System.Diagnostics.Stopwatch.StartNew();
                form.RedrawLayeredWatermark();
                elapsed.Stop();
                coldRedraw.Add(elapsed.Elapsed.TotalMilliseconds);
                int builds = stats.PeriodBuildCount - buildsBefore;
                if (builds > maximumColdPeriodBuilds) maximumColdPeriodBuilds = builds;
                Assert(builds > 0 && builds <= 3 && stats.FrameClearCount - clearsBefore == 1 &&
                    stats.UlwCallCount - ulwBefore == 1 && stats.PresentedSequence - presentedBefore == 1,
                    "cold field-trace frame did not build <=3 periods and present exactly once");
                Assert(presenter.LiveHBitmapCount == 0 && presenter.LiveDcCount == 0,
                    "cold field-trace presentation leaked native resources");

                clearsBefore = stats.FrameClearCount;
                buildsBefore = stats.PeriodBuildCount;
                ulwBefore = stats.UlwCallCount;
                presentedBefore = stats.PresentedSequence;
                elapsed = System.Diagnostics.Stopwatch.StartNew();
                form.RedrawLayeredWatermark();
                elapsed.Stop();
                warmRedraw.Add(elapsed.Elapsed.TotalMilliseconds);
                Assert(stats.FrameClearCount == clearsBefore && stats.PeriodBuildCount == buildsBefore &&
                    stats.UlwCallCount == ulwBefore && stats.PresentedSequence == presentedBefore,
                    "warm field-trace frame performed redraw/period/ULW work");
            }
            for (int sample = 0; sample < sampleCount; sample++)
                periodBuild.Add(BuildPeriodForFieldTrace(form, sample % 3, sample));
            using (System.Diagnostics.Process process = System.Diagnostics.Process.GetCurrentProcess())
                workingSetBytes = process.WorkingSet64;
            Assert(factory.LiveFrameCount == 1 && factory.LivePeriodCount <= 3 &&
                presenter.MaximumLiveHBitmapCount == 1 && stats.UlwCallCount == sampleCount &&
                stats.PresentedSequence == sampleCount && presenter.PresentedCount == sampleCount,
                "field-trace final resource/count budget failed");
        }
        finally { form.Dispose(); }
        Assert(factory.LiveBitmapCount == 0 && presenter.LiveHBitmapCount == 0 &&
            presenter.LiveDcCount == 0, "field-trace cleanup retained resources");
        Console.WriteLine("FIELD_DUAL4K topology=7680x2160 frameBytes=" + budget.FrameBytes +
            " maximumPeriodBytes=" + budget.MaximumPeriodBytes +
            " transientUlwBytes=" + budget.TransientUlwBytes + " samples=" + sampleCount);
        Console.WriteLine("FIELD_DUAL4K coldRedrawMs_p50=" + Metric(Percentile(coldRedraw, 0.50)) +
            " coldRedrawMs_p95=" + Metric(Percentile(coldRedraw, 0.95)) +
            " warmRedrawMs_p50=" + Metric(Percentile(warmRedraw, 0.50)) +
            " warmRedrawMs_p95=" + Metric(Percentile(warmRedraw, 0.95)) +
            " periodBuildMs_p50=" + Metric(Percentile(periodBuild, 0.50)) +
            " periodBuildMs_p95=" + Metric(Percentile(periodBuild, 0.95)) +
            " presenterBoundaryMs_p50=" + Metric(Percentile(presenter.PresentMilliseconds, 0.50)) +
            " presenterBoundaryMs_p95=" + Metric(Percentile(presenter.PresentMilliseconds, 0.95)));
        Console.WriteLine("FIELD_DUAL4K coldPeriodBuildsPerFrameMax=" + maximumColdPeriodBuilds +
            " warmPeriodBuilds=0 acceptedFrames=" + sampleCount + " ulwBoundaryCalls=" + presenter.PresentCount +
            " maxLiveHBitmap=" + presenter.MaximumLiveHBitmapCount + " liveHBitmapAfterCleanup=0" +
            " liveDcAfterCleanup=0 retainedBitmapsAfterCleanup=" + factory.LiveBitmapCount);
        Console.WriteLine("FIELD_DUAL4K workingSetBytes=" + workingSetBytes +
            " workingSetInformationalOnly=true nativeUlwCalled=false pixelDataLogged=false");
        return 0;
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
            if (expected[i] != actual[i]) throw new Exception(message + " (first difference at byte " + i +
                ": expected " + expected[i] + ", actual " + actual[i] + ")");
        }
    }

    private static void AssertIntsEqual(int[] expected, int[] actual, string message)
    {
        if (expected == null || actual == null) throw new Exception(message + " (null int array)");
        if (expected.Length != actual.Length) throw new Exception(message + " (length " + expected.Length + " != " + actual.Length + ")");
        for (int i = 0; i < expected.Length; i++)
        {
            if (expected[i] != actual[i]) throw new Exception(message + " (first difference at index " + i +
                ": expected " + expected[i] + ", actual " + actual[i] + ")");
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
        if (args.Length == 2 && args[0] == "--capture-legacy")
        {
            try { return CaptureLegacyGoldens(args[1]); }
            catch (Exception ex)
            {
                Console.WriteLine("CAPTURE FAILED: " + ex);
                return 1;
            }
        }
        if (args.Length == 2 && args[0] == "--field-dual4k-trace")
        {
            try { return RunDual4KFieldTrace(int.Parse(args[1])); }
            catch (Exception ex)
            {
                Console.WriteLine("FIELD_DUAL4K FAILED: " + ex);
                return 1;
            }
        }

        string filter = null;
        if (args.Length == 2 && args[0] == "--filter")
        {
            filter = args[1];
        }
        else if (args.Length != 0)
        {
            Console.WriteLine("Usage: WatermarkRenderingTests.exe [--filter <substring> | --capture-legacy <directory> | --field-dual4k-trace <5..100>]");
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
