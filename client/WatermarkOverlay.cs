// ============================================================================
// NetGuard 极简绿色免配置屏幕水印核心 (WatermarkOverlay.cs)
// 极致通用性: Win7 SP1 / Win8 / Win10 / Win11 / Windows Server 2008R2-2025 全兼容
// 核心特性:
//   1. 绝对置顶 (Absolute TopMost): 拦截 WM_WINDOWPOSCHANGING，对抗任意全屏游戏/视频/置顶应用抢占
//   2. 32位 ARGB 硬件分层图层 (UpdateLayeredWindow): 彻底根除黑边锯齿，ClearType 平滑抗锯齿
//   3. 鼠标完全点击穿透 (WS_EX_TRANSPARENT + WS_EX_LAYERED)
//   4. 硬件级底层防截屏与录屏黑屏 (WDA_MONITOR / SetWindowDisplayAffinity 动态安全调用)
//   5. 动态多屏幕与 DPI 缩放感知 (SystemEvents.DisplaySettingsChanged 自动自适应)
//   6. 离线零依赖: .NET 3.5 / 4.0 / 4.8 离线 csc.exe 一键编译
//   7. 策略热重载: 即时同步服务端的透明度、字号、文本模板、部门与色彩
// ============================================================================

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace NetGuard.Watermark
{
    internal struct MonitorKey : IEquatable<MonitorKey>
    {
        public readonly string DeviceName;
        public readonly Rectangle Bounds;

        public MonitorKey(string deviceName, Rectangle bounds)
        {
            if (string.IsNullOrEmpty(deviceName)) throw new ArgumentException("Monitor device name is required.", "deviceName");
            DeviceName = deviceName;
            Bounds = bounds;
        }

        public string CacheKey()
        {
            return DeviceName.Length.ToString(CultureInfo.InvariantCulture) + ":" + DeviceName + "|" +
                Bounds.X.ToString(CultureInfo.InvariantCulture) + "," +
                Bounds.Y.ToString(CultureInfo.InvariantCulture) + "," +
                Bounds.Width.ToString(CultureInfo.InvariantCulture) + "," +
                Bounds.Height.ToString(CultureInfo.InvariantCulture);
        }

        public bool Equals(MonitorKey other)
        {
            return string.Equals(DeviceName, other.DeviceName, StringComparison.OrdinalIgnoreCase) && Bounds.Equals(other.Bounds);
        }

        public override bool Equals(object obj)
        {
            return obj is MonitorKey && Equals((MonitorKey)obj);
        }

        public override int GetHashCode()
        {
            unchecked
            {
                int hash = StringComparer.OrdinalIgnoreCase.GetHashCode(DeviceName);
                hash = hash * 31 + Bounds.X;
                hash = hash * 31 + Bounds.Y;
                hash = hash * 31 + Bounds.Width;
                hash = hash * 31 + Bounds.Height;
                return hash;
            }
        }

        public static bool operator ==(MonitorKey left, MonitorKey right) { return left.Equals(right); }
        public static bool operator !=(MonitorKey left, MonitorKey right) { return !left.Equals(right); }
    }

    internal sealed class TopologySnapshot
    {
        public readonly System.Collections.ObjectModel.ReadOnlyCollection<MonitorKey> Monitors;
        public readonly Rectangle VirtualBounds;
        public readonly long Generation;
        public readonly string Signature;

        private TopologySnapshot(List<MonitorKey> monitors, Rectangle virtualBounds, long generation)
        {
            Monitors = monitors.AsReadOnly();
            VirtualBounds = virtualBounds;
            Generation = generation;
            StringBuilder signature = new StringBuilder();
            AppendSignaturePart(signature, VirtualBounds.X.ToString(CultureInfo.InvariantCulture) + "," +
                VirtualBounds.Y.ToString(CultureInfo.InvariantCulture) + "," +
                VirtualBounds.Width.ToString(CultureInfo.InvariantCulture) + "," +
                VirtualBounds.Height.ToString(CultureInfo.InvariantCulture));
            for (int i = 0; i < monitors.Count; i++) AppendSignaturePart(signature, monitors[i].CacheKey());
            Signature = signature.ToString();
        }

        public Rectangle ToFrameLocal(MonitorKey monitor)
        {
            return new Rectangle(monitor.Bounds.X - VirtualBounds.X, monitor.Bounds.Y - VirtualBounds.Y,
                monitor.Bounds.Width, monitor.Bounds.Height);
        }

        public static TopologySnapshot Create(IList<MonitorKey> monitors, long generation)
        {
            if (monitors == null || monitors.Count == 0) return null;
            List<MonitorKey> canonical = new List<MonitorKey>(monitors.Count);
            long left = long.MaxValue, top = long.MaxValue, right = long.MinValue, bottom = long.MinValue;
            for (int i = 0; i < monitors.Count; i++)
            {
                MonitorKey key = monitors[i];
                if (string.IsNullOrEmpty(key.DeviceName) || key.Bounds.Width <= 0 || key.Bounds.Height <= 0) return null;
                canonical.Add(key);
                left = Math.Min(left, (long)key.Bounds.X);
                top = Math.Min(top, (long)key.Bounds.Y);
                right = Math.Max(right, (long)key.Bounds.X + key.Bounds.Width);
                bottom = Math.Max(bottom, (long)key.Bounds.Y + key.Bounds.Height);
            }
            long width = right - left, height = bottom - top;
            if (left < Int32.MinValue || left > Int32.MaxValue || top < Int32.MinValue || top > Int32.MaxValue ||
                right < Int32.MinValue || right > Int32.MaxValue || bottom < Int32.MinValue || bottom > Int32.MaxValue ||
                width <= 0 || width > Int32.MaxValue || height <= 0 || height > Int32.MaxValue) return null;

            canonical.Sort(delegate(MonitorKey a, MonitorKey b)
            {
                int result = StringComparer.OrdinalIgnoreCase.Compare(a.DeviceName, b.DeviceName);
                if (result != 0) return result;
                result = a.Bounds.X.CompareTo(b.Bounds.X);
                if (result != 0) return result;
                result = a.Bounds.Y.CompareTo(b.Bounds.Y);
                if (result != 0) return result;
                result = a.Bounds.Width.CompareTo(b.Bounds.Width);
                if (result != 0) return result;
                result = a.Bounds.Height.CompareTo(b.Bounds.Height);
                if (result != 0) return result;
                return StringComparer.Ordinal.Compare(a.DeviceName, b.DeviceName);
            });
            int write = 0;
            for (int read = 0; read < canonical.Count; read++)
            {
                if (write > 0 && canonical[write - 1].Equals(canonical[read])) continue;
                canonical[write] = canonical[read];
                write++;
            }
            if (write < canonical.Count) canonical.RemoveRange(write, canonical.Count - write);
            return new TopologySnapshot(canonical, new Rectangle((int)left, (int)top, (int)width, (int)height), generation);
        }

        private static void AppendSignaturePart(StringBuilder target, string value)
        {
            target.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value).Append('|');
        }
    }

    internal sealed class TopologyTracker
    {
        private TopologySnapshot _current;
        public TopologySnapshot Current { get { return _current; } }

        public TopologySnapshot Publish(IList<MonitorKey> monitors)
        {
            long generation = _current == null ? 1L : _current.Generation + 1L;
            TopologySnapshot candidate = TopologySnapshot.Create(monitors, generation);
            if (candidate == null) return _current;
            if (_current != null && string.Equals(_current.Signature, candidate.Signature, StringComparison.Ordinal)) return _current;
            _current = candidate;
            return _current;
        }
    }

    internal enum BucketSource { Sample, LastKnownGood, Fallback }

    /// <summary>自适应亮度分桶的作用域: global=现有每屏一桶路径; local=4x3 局部网格路径。</summary>
    internal enum AdaptiveScope { Global, Local }

    /// <summary>格桶确认档位: fast=1 轮立即提交; smart/eco=明显变化立即, 临界变化连续两轮相同新桶。</summary>
    internal enum GridConfirmationMode { Fast, Smart, Eco }

    internal struct MonitorBucketState
    {
        public readonly int Bucket;
        public readonly int Luminance;
        public readonly BucketSource Source;

        public MonitorBucketState(int bucket, int luminance, BucketSource source)
        {
            Bucket = bucket;
            Luminance = luminance;
            Source = source;
        }
    }

    internal sealed class MonitorBucketCache
    {
        private const int ObviousGridChangeDistance = 16;

        private sealed class Entry
        {
            public int Luminance;
            public BucketSource Source;
            // 已提交格桶快照 (null=尚无网格历史)。数组 copy-on-write: 发布后缓存不再原地改写,
            // ResolveGrid 直接把该数组作为不可变快照交出, 任何后续提交都会分配新数组。
            public int[] CommittedBuckets;
            // 最近一次观测格桶 (仅缓存内部使用, 用于"连续两轮相同新桶"判定)。
            public int[] ObservedBuckets;
            // 每格连续确认计数: 连续观测到同一非提交桶的轮数; 观测桶回到提交桶时清零。
            public int[] ConfirmationCounts;
        }

        private readonly object _sync = new object();
        private readonly Dictionary<MonitorKey, Entry> _entries = new Dictionary<MonitorKey, Entry>();
        // Task 4: 新运行时默认 local (4x3 局部网格); 显式 global 保持 smart-v1 单屏 golden 路径。
        private AdaptiveScope _scope = AdaptiveScope.Local;
        private GridConfirmationMode _gridConfirmation = GridConfirmationMode.Smart;

        public AdaptiveScope Scope
        {
            get { lock (_sync) { return _scope; } }
        }

        public void SetScope(AdaptiveScope scope)
        {
            lock (_sync) { _scope = scope; }
        }

        public GridConfirmationMode GridConfirmation
        {
            get { lock (_sync) { return _gridConfirmation; } }
        }

        public void SetGridConfirmation(GridConfirmationMode mode)
        {
            lock (_sync) { _gridConfirmation = mode; }
        }

        public bool UpdateTrusted(MonitorKey key, int luminance)
        {
            return UpdateTrusted(key, luminance, null);
        }

        public bool UpdateTrusted(MonitorKey key, int luminance, int[] cellMedians)
        {
            int median = Math.Max(0, Math.Min(255, luminance));
            int bucket = BucketFor(median);
            lock (_sync)
            {
                int previousBucket = ResolveLocked(key).Bucket;
                Entry entry;
                if (!_entries.TryGetValue(key, out entry))
                {
                    entry = new Entry();
                    _entries.Add(key, entry);
                }
                entry.Luminance = median;
                entry.Source = BucketSource.Sample;
                bool fullScreenChanged = previousBucket != bucket;
                // 全屏桶始终立即提交; 格桶按 fast/smart/eco 确认规则提交。
                bool gridSignatureChanged = false;
                if (cellMedians != null && cellMedians.Length == MonitorSampleGrid.CellCount)
                    gridSignatureChanged = UpdateGridLocked(entry, cellMedians);
                // 采样器不支持网格 (null/长度不符): 只更新全屏中位数, 保留旧网格 (last-known-good)。
                return fullScreenChanged ||
                    (_scope == AdaptiveScope.Local && gridSignatureChanged);
            }
        }

        public void MarkSampleFailed(MonitorKey key)
        {
            lock (_sync)
            {
                Entry entry;
                if (_entries.TryGetValue(key, out entry)) entry.Source = BucketSource.LastKnownGood;
            }
        }

        public MonitorBucketState Resolve(MonitorKey key)
        {
            lock (_sync) { return ResolveLocked(key); }
        }

        /// <summary>
        /// 已提交格桶的不可变快照 (12 项, 行主序, 每项 0/1/2); 无网格历史时返回 null。
        /// 数组 copy-on-write: 返回后缓存不再原地改写, 调用方只读。
        /// </summary>
        public int[] ResolveGrid(MonitorKey key)
        {
            lock (_sync)
            {
                Entry entry;
                if (!_entries.TryGetValue(key, out entry)) return null;
                return entry.CommittedBuckets;
            }
        }

        public bool Contains(MonitorKey key)
        {
            lock (_sync) { return _entries.ContainsKey(key); }
        }

        public int Count { get { lock (_sync) { return _entries.Count; } } }

        public void Prune(TopologySnapshot topology)
        {
            if (topology == null) return;
            HashSet<MonitorKey> present = new HashSet<MonitorKey>();
            for (int i = 0; i < topology.Monitors.Count; i++) present.Add(topology.Monitors[i]);
            lock (_sync)
            {
                List<MonitorKey> removed = null;
                foreach (MonitorKey key in _entries.Keys)
                {
                    if (present.Contains(key)) continue;
                    if (removed == null) removed = new List<MonitorKey>();
                    removed.Add(key);
                }
                if (removed == null) return;
                for (int i = 0; i < removed.Count; i++) _entries.Remove(removed[i]);
            }
        }

        public string RenderSignature(TopologySnapshot topology)
        {
            if (topology == null) return "";
            lock (_sync) { return RenderSignatureLocked(topology); }
        }

        /// <summary>
        /// Task 3: 单锁同时读取 scope 与桶签名 —— Frame 的版本选择 (smart-v1/v2) 与签名正文
        /// 不再分两次加锁, scope 翻转瞬间不会产出版本头与格桶段不一致的签名串。
        /// </summary>
        public string RenderSignature(TopologySnapshot topology, out AdaptiveScope scope)
        {
            lock (_sync)
            {
                scope = _scope;
                if (topology == null) return "";
                return RenderSignatureLocked(topology);
            }
        }

        private string RenderSignatureLocked(TopologySnapshot topology)
        {
            StringBuilder signature = new StringBuilder();
            bool local = _scope == AdaptiveScope.Local;
            for (int i = 0; i < topology.Monitors.Count; i++)
            {
                MonitorKey key = topology.Monitors[i];
                MonitorBucketState state = ResolveLocked(key);
                AppendSignaturePart(signature, key.CacheKey());
                signature.Append(state.Bucket.ToString(CultureInfo.InvariantCulture)).Append('|');
                if (!local) continue;
                // local: 追加量化格桶序列 (只含桶号, 不含原始亮度或采样来源)。
                // 均匀网格/无网格不追加 —— 与 global 渲染等价, 防止无谓重绘。
                Entry entry;
                if (!_entries.TryGetValue(key, out entry)) continue;
                string grid = GridSignaturePartLocked(entry);
                if (grid.Length > 0) signature.Append(grid).Append('|');
            }
            return signature.ToString();
        }

        // 用一份新的可信格观测更新 entry 的网格状态, 返回"签名可见的网格部分"是否变化。
        // 确认规则: 首个网格立即建立; 之后格桶变化按档位确认 —— fast 立即; smart/eco 明显变化
        // (新中位数越过提交桶边界 ≥16) 立即, 临界变化 (<16) 需连续两轮观测到同一新桶。
        private bool UpdateGridLocked(Entry entry, int[] cellMedians)
        {
            string before = GridSignaturePartLocked(entry);
            int[] oldCommitted = entry.CommittedBuckets;
            int[] oldObserved = entry.ObservedBuckets;
            int[] oldConfirmations = entry.ConfirmationCounts;
            bool firstGrid = oldCommitted == null;

            int[] observed = new int[MonitorSampleGrid.CellCount];
            int[] confirmations = new int[MonitorSampleGrid.CellCount];
            int[] committed = firstGrid ? new int[MonitorSampleGrid.CellCount] : (int[])oldCommitted.Clone();
            bool committedChanged = false;

            for (int i = 0; i < MonitorSampleGrid.CellCount; i++)
            {
                int median = cellMedians[i] < 0 ? 0 : (cellMedians[i] > 255 ? 255 : cellMedians[i]);
                int observedBucket = BucketFor(median);
                observed[i] = observedBucket;
                confirmations[i] = 0;

                if (firstGrid)
                {
                    // 冷启动不是"变化": 首个完整网格立即建立初始已提交状态。
                    committed[i] = observedBucket;
                    committedChanged = true;
                    continue;
                }

                int committedBucket = oldCommitted[i];
                if (observedBucket == committedBucket) continue;   // 与提交桶一致: 等待清零

                bool immediate = _gridConfirmation == GridConfirmationMode.Fast ||
                    IsObviousGridChange(committedBucket, median);
                int consecutive = 1;
                if (oldObserved != null && oldConfirmations != null && oldObserved[i] == observedBucket)
                    consecutive = oldConfirmations[i] + 1;
                if (immediate || consecutive >= 2)
                {
                    committed[i] = observedBucket;
                    committedChanged = true;
                }
                else
                {
                    confirmations[i] = consecutive;   // 临界待确认: 记录连续轮数
                }
            }

            if (committedChanged) entry.CommittedBuckets = committed;   // copy-on-write: 换新数组
            entry.ObservedBuckets = observed;
            entry.ConfirmationCounts = confirmations;

            string after = GridSignaturePartLocked(entry);
            return !string.Equals(before, after, StringComparison.Ordinal);
        }

        // "明显变化": 新格中位数已越过提交桶的边界 (离开提交桶时跨越的第一条阈值, 上越 64/128、
        // 下越 128/64) 至少 ObviousGridChangeDistance; 距边界不足 16 属临界变化 (如中位数在 128
        // 附近抖动), 需连续两轮相同新桶确认, 防止桶号闪烁。
        private static bool IsObviousGridChange(int committedBucket, int median)
        {
            if (committedBucket == 0) return median - 64 >= ObviousGridChangeDistance;
            if (committedBucket == 2) return 128 - median >= ObviousGridChangeDistance;
            return median - 128 >= ObviousGridChangeDistance ||
                64 - median >= ObviousGridChangeDistance;
        }

        // 签名可见的网格部分: 非均匀网格返回 12 位桶数字 (行主序), 均匀网格/无网格返回 ""
        // (均匀网格渲染与全屏桶路径等价, 与无网格共用同一签名形态)。
        private static string GridSignaturePartLocked(Entry entry)
        {
            int[] committed = entry.CommittedBuckets;
            if (committed == null) return "";
            bool uniform = true;
            for (int i = 1; i < committed.Length; i++)
            {
                if (committed[i] != committed[0]) { uniform = false; break; }
            }
            if (uniform) return "";
            StringBuilder grid = new StringBuilder(MonitorSampleGrid.CellCount);
            for (int i = 0; i < committed.Length; i++) grid.Append((char)('0' + committed[i]));
            return grid.ToString();
        }

        private MonitorBucketState ResolveLocked(MonitorKey key)
        {
            Entry entry;
            if (!_entries.TryGetValue(key, out entry)) return new MonitorBucketState(2, 150, BucketSource.Fallback);
            return new MonitorBucketState(BucketFor(entry.Luminance), entry.Luminance, entry.Source);
        }

        private static int BucketFor(int luminance)
        {
            if (luminance < 64) return 0;
            if (luminance < 128) return 1;
            return 2;
        }

        private static void AppendSignaturePart(StringBuilder target, string value)
        {
            target.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value).Append('|');
        }
    }

    internal static class WatermarkRenderSignatures
    {
        public const string RendererVersion = "smart-v1";          // global (legacy) 帧签名版本
        public const string LocalRendererVersion = "smart-v2";     // local (4x3 网格) 帧签名版本

        public static string Frame(string contentStyle, TopologySnapshot topology,
            MonitorBucketCache buckets, string badgeGeometryAndState)
        {
            // Task 3: scope 与桶签名单锁合并读取 (缓存内部一致), 版本头与格桶段不会错位。
            AdaptiveScope scope = AdaptiveScope.Global;
            string bucketSignature = "";
            if (buckets != null) bucketSignature = buckets.RenderSignature(topology, out scope);
            bool local = scope == AdaptiveScope.Local;
            StringBuilder signature = new StringBuilder();
            AppendSignaturePart(signature, local ? LocalRendererVersion : RendererVersion);
            AppendSignaturePart(signature, topology == null ? "" : topology.Signature);
            AppendSignaturePart(signature, bucketSignature);
            AppendSignaturePart(signature, contentStyle);
            AppendSignaturePart(signature, badgeGeometryAndState);
            return signature.ToString();
        }

        public static string Period(string contentStyle, int bucket)
        {
            StringBuilder signature = new StringBuilder();
            AppendSignaturePart(signature, contentStyle);
            signature.Append(bucket.ToString(CultureInfo.InvariantCulture));
            return signature.ToString();
        }

        private static void AppendSignaturePart(StringBuilder target, string value)
        {
            if (value == null) { target.Append("-1:"); return; }
            target.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value).Append('|');
        }
    }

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
            DisplayAffinityState actualAffinity, string screenshotPolicy)
        {
            Epoch = epoch;
            Interactive = interactive;
            ActualAffinity = actualAffinity;
            ScreenshotPolicy = screenshotPolicy;
        }
    }

    internal sealed class AffinitySessionTracker
    {
        private readonly object _sync = new object();
        private long _epoch;
        private bool _interactive = true;
        private DisplayAffinityState _actualAffinity = DisplayAffinityState.Unknown;

        public AffinitySessionSnapshot Snapshot()
        {
            lock (_sync)
            {
                return new AffinitySessionSnapshot(_epoch, _interactive, _actualAffinity, "");
            }
        }

        public void OnAffinityApplied(DisplayAffinityState actualState)
        {
            lock (_sync)
            {
                _actualAffinity = actualState;
                _epoch++;
            }
        }

        public void OnAffinityUnknown()
        {
            lock (_sync)
            {
                _actualAffinity = DisplayAffinityState.Unknown;
                _epoch++;
            }
        }

        public void OnSessionChanged(bool interactive)
        {
            lock (_sync)
            {
                if (_interactive == interactive) return;
                _interactive = interactive;
                _epoch++;
            }
        }
    }

    internal sealed class SamplingSnapshot
    {
        public readonly TopologySnapshot Topology;
        public readonly AffinitySessionSnapshot Affinity;

        public SamplingSnapshot(TopologySnapshot topology, AffinitySessionSnapshot affinity)
        {
            Topology = topology;
            Affinity = affinity;
        }
    }

    /// <summary>
    /// 不可变的 4x3 局部格中位亮度数据。格索引按行主序: index = row * Columns + column,
    /// 其中 column = x * Columns / SampleWidth、row = y * Rows / SampleHeight(128x72 采样位图)。
    /// 构造时深拷贝一次, 之后任何人(含测试 fake)都无法改写已提交的格数据。
    /// </summary>
    internal sealed class MonitorSampleGrid
    {
        public const int Columns = 4;
        public const int Rows = 3;
        public const int SampleWidth = 128;
        public const int SampleHeight = 72;
        public const int CellCount = Columns * Rows;

        private readonly int[] _cellMedians;

        public MonitorSampleGrid(int[] cellMedians)
        {
            if (cellMedians == null) throw new ArgumentNullException("cellMedians");
            if (cellMedians.Length != CellCount)
                throw new ArgumentException("cellMedians must contain exactly " + CellCount + " entries");
            _cellMedians = new int[CellCount];
            for (int i = 0; i < CellCount; i++) _cellMedians[i] = cellMedians[i];
        }

        public int CellMedian(int index) { return _cellMedians[index]; }

        public int CellMedian(int column, int row)
        {
            return _cellMedians[row * Columns + column];
        }

        // 采样位图像素 (x, y) 所属格索引: column = x*Columns/SampleWidth、row = y*Rows/SampleHeight
        // (128/4=32、72/3=24 恰好整除, 但保持先乘后除的整数写法以固定边界语义)。
        public static int CellIndex(int x, int y)
        {
            return (y * Rows / SampleHeight) * Columns + x * Columns / SampleWidth;
        }

        // 采样器输出的格数组转成不可变网格; 长度不符(含 null)时返回 null, 由信任校验拒绝。
        public static MonitorSampleGrid FromCellMedians(int[] cellMedians)
        {
            if (cellMedians == null || cellMedians.Length != CellCount) return null;
            return new MonitorSampleGrid(cellMedians);
        }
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
        public MonitorSampleGrid Grid;
        public string Error;
    }

    internal static class SampleTrust
    {
        public static SampleRejection Validate(MonitorSampleResult result, SamplingSnapshot current)
        {
            if (current == null || current.Topology == null) return SampleRejection.StaleTopology;
            if (result == null || result.Generation != current.Topology.Generation ||
                !ContainsKey(current.Topology, result.Key)) return SampleRejection.StaleTopology;
            if (result.StartEpoch != result.EndEpoch || result.StartEpoch != current.Affinity.Epoch)
                return SampleRejection.AffinityEpochChanged;
            if (!result.Interactive || !current.Affinity.Interactive) return SampleRejection.NonInteractive;
            if (result.StartAffinity != DisplayAffinityState.NonBlock ||
                result.EndAffinity != DisplayAffinityState.NonBlock ||
                current.Affinity.ActualAffinity != DisplayAffinityState.NonBlock)
                return SampleRejection.ProtectedOrUnknown;
            if (!result.CaptureSucceeded || result.Luminance < 0 || result.Luminance > 255)
                return SampleRejection.CaptureFailed;
            // 格数据完整性: 可信样本必须携带完整 12 项且各格均在 [0,255] 的格中位数。
            if (!HasCompleteGrid(result))
                return SampleRejection.CaptureFailed;
            return SampleRejection.None;
        }

        private static bool HasCompleteGrid(MonitorSampleResult result)
        {
            MonitorSampleGrid grid = result.Grid;
            if (grid == null) return false;
            for (int i = 0; i < MonitorSampleGrid.CellCount; i++)
            {
                int median = grid.CellMedian(i);
                if (median < 0 || median > 255) return false;
            }
            return true;
        }

        internal static bool ContainsKey(TopologySnapshot topology, MonitorKey key)
        {
            if (topology == null) return false;
            for (int i = 0; i < topology.Monitors.Count; i++)
            {
                if (topology.Monitors[i].Equals(key)) return true;
            }
            return false;
        }
    }

    internal interface IMonitorPixelSampler
    {
        // 一次抓屏同时输出: 全屏 40 点中位数 medianLuminance + 12 项格中位数 cellMedians
        // (行主序 index = row * 4 + column)。成功时 cellMedians 为 12 项 [0,255]; 失败时为 null。
        bool TryCapture(MonitorKey monitor, Bitmap reusable128x72,
            out int medianLuminance, out int[] cellMedians, out string error);
    }

    internal sealed class MonitorSamplingWorker : IDisposable
    {
        private readonly object _runSync = new object();
        private readonly IMonitorPixelSampler _sampler;
        private readonly Func<SamplingSnapshot> _currentSnapshot;
        private readonly IRenderDiagnostics _diagnostics;
        private readonly RenderDiagnosticSnapshot _diagnosticSnapshot;
        private readonly MonitorBucketCache _cache = new MonitorBucketCache();
        private readonly Bitmap _bitmap = new Bitmap(128, 72, PixelFormat.Format24bppRgb);
        private bool _disposed;

        internal event Action<MonitorKey> BucketChanged;
        // 办公优先 Task 3: 轮级合并信号 —— 整轮采样结束后, 任一屏桶变化则最多触发一次并
        // 携带最后变化屏 key; 无变化或整轮被拒不触发。窗体重绘只订阅它, 逐屏 BucketChanged
        // 保留为兼容信号 (不再由窗体直接请求重绘)。
        internal event Action<MonitorKey> RoundBucketChanged;
        // 完整样本可信时, 整份网格随一次提交一起发出(逐格提交是被禁止的)。
        internal event Action<MonitorKey, int, MonitorSampleGrid> SampleCommitted;
        internal MonitorBucketCache Cache { get { return _cache; } }

        public MonitorSamplingWorker(IMonitorPixelSampler sampler, Func<SamplingSnapshot> currentSnapshot)
            : this(sampler, currentSnapshot, null, null)
        {
        }

        internal MonitorSamplingWorker(IMonitorPixelSampler sampler, Func<SamplingSnapshot> currentSnapshot,
            IRenderDiagnostics diagnostics, RenderDiagnosticSnapshot diagnosticSnapshot)
        {
            if (sampler == null) throw new ArgumentNullException("sampler");
            if (currentSnapshot == null) throw new ArgumentNullException("currentSnapshot");
            _sampler = sampler;
            _currentSnapshot = currentSnapshot;
            _diagnostics = diagnostics;
            _diagnosticSnapshot = diagnosticSnapshot;
        }

        public void RunOnce()
        {
            lock (_runSync)
            {
                if (_disposed) return;
                SamplingSnapshot listed = _currentSnapshot();
                if (listed == null || listed.Topology == null) return;
                // 办公优先 Task 3: 逐屏桶变化只做记录, 循环结束后整轮最多触发一次
                // RoundBucketChanged (携带最后变化屏 key), 让一次采样轮只换来一帧。
                bool roundBucketChanged = false;
                MonitorKey roundLastChangedKey = new MonitorKey();
                for (int i = 0; i < listed.Topology.Monitors.Count; i++)
                {
                    MonitorKey key = listed.Topology.Monitors[i];
                    SamplingSnapshot start = _currentSnapshot();
                    if (start == null || start.Topology == null) continue;
                    MonitorSampleResult result = new MonitorSampleResult();
                    result.Key = key;
                    result.Generation = start.Topology.Generation;
                    result.StartEpoch = start.Affinity.Epoch;
                    result.Interactive = start.Affinity.Interactive;
                    result.StartAffinity = start.Affinity.ActualAffinity;
                    result.Luminance = 0;
                    result.Error = "";
                    int[] capturedCellMedians = null;
                    if (start.Affinity.Interactive && start.Affinity.ActualAffinity == DisplayAffinityState.NonBlock)
                    {
                        try
                        {
                            int luminance;
                            int[] cellMedians;
                            string error;
                            result.CaptureSucceeded = _sampler.TryCapture(key, _bitmap, out luminance, out cellMedians, out error);
                            result.Luminance = luminance;
                            result.Error = error;
                            result.Grid = MonitorSampleGrid.FromCellMedians(cellMedians);
                            capturedCellMedians = cellMedians;
                        }
                        catch (Exception ex)
                        {
                            result.CaptureSucceeded = false;
                            result.Error = ex.GetType().Name;
                        }
                    }
                    else
                    {
                        result.CaptureSucceeded = false;
                        result.Error = start.Affinity.Interactive ? "protected or unknown" : "noninteractive";
                    }

                    SamplingSnapshot current = _currentSnapshot();
                    if (current == null || current.Topology == null) continue;
                    result.EndEpoch = current.Affinity.Epoch;
                    result.EndAffinity = current.Affinity.ActualAffinity;
                    result.Interactive = result.Interactive && current.Affinity.Interactive;
                    if (_diagnosticSnapshot != null)
                        Interlocked.Increment(ref _diagnosticSnapshot.LatestSampleSequence);
                    SampleRejection rejection = SampleTrust.Validate(result, current);
                    if (rejection == SampleRejection.None)
                    {
                        bool changed = _cache.UpdateTrusted(key, result.Luminance, capturedCellMedians);
                        try { if (SampleCommitted != null) SampleCommitted(key, result.Luminance, result.Grid); } catch { }
                        if (changed)
                        {
                            roundBucketChanged = true;
                            roundLastChangedKey = key;
                            try { if (BucketChanged != null) BucketChanged(key); } catch { }
                        }
                    }
                    else
                    {
                        _cache.Prune(current.Topology);
                        if (SampleTrust.ContainsKey(current.Topology, key)) _cache.MarkSampleFailed(key);
                        EmitSampleFailure(key, result, current, rejection);
                    }
                }
                if (roundBucketChanged)
                {
                    try { if (RoundBucketChanged != null) RoundBucketChanged(roundLastChangedKey); } catch { }
                }
            }
        }

        private void EmitSampleFailure(MonitorKey key, MonitorSampleResult result,
            SamplingSnapshot current, SampleRejection rejection)
        {
            // Lock/disconnect is an EXPECTED protective rejection: LastKnownGood stays on
            // screen. It is not a client error and must not become server audit noise.
            if (rejection == SampleRejection.NonInteractive) return;
            if (_diagnostics == null) return;
            string error = result.Error == null ? "" : result.Error.Replace("\r", " ").Replace("\n", " ");
            MonitorBucketState state = _cache.Resolve(key);
            long generation = current == null || current.Topology == null ? 0L : current.Topology.Generation;
            string fields = "key=" + key.CacheKey() +
                " generation=" + generation.ToString(CultureInfo.InvariantCulture) +
                " wda=" + result.EndAffinity +
                " trust=" + rejection +
                " bucketSource=" + state.Source +
                " error=" + error;
            try { _diagnostics.Transition("sample", "rejected", fields); } catch { }
        }

        public void Dispose()
        {
            lock (_runSync)
            {
                if (_disposed) return;
                _disposed = true;
                _bitmap.Dispose();
                IDisposable sampler = _sampler as IDisposable;
                if (sampler != null) sampler.Dispose();
            }
        }
    }

    internal sealed class BackgroundSamplingCoordinator : IDisposable
    {
        private readonly object _runSync = new object();
        private readonly MonitorSamplingWorker _watermarkWorker;
        private readonly IMonitorPixelSampler _badgeSampler;
        private readonly Func<SamplingSnapshot> _currentSnapshot;
        private readonly Func<bool> _adaptiveColor;
        private readonly Func<bool> _automaticBadge;
        private readonly Action<int> _commitBadgeLuminance;
        private readonly Bitmap _badgeBitmap = new Bitmap(128, 72, PixelFormat.Format24bppRgb);
        private bool _disposed;

        public BackgroundSamplingCoordinator(MonitorSamplingWorker watermarkWorker,
            IMonitorPixelSampler badgeSampler, Func<SamplingSnapshot> currentSnapshot,
            Func<bool> adaptiveColor, Func<bool> automaticBadge, Action<int> commitBadgeLuminance)
        {
            if (watermarkWorker == null) throw new ArgumentNullException("watermarkWorker");
            if (badgeSampler == null) throw new ArgumentNullException("badgeSampler");
            if (currentSnapshot == null) throw new ArgumentNullException("currentSnapshot");
            if (adaptiveColor == null) throw new ArgumentNullException("adaptiveColor");
            if (automaticBadge == null) throw new ArgumentNullException("automaticBadge");
            if (commitBadgeLuminance == null) throw new ArgumentNullException("commitBadgeLuminance");
            _watermarkWorker = watermarkWorker;
            _badgeSampler = badgeSampler;
            _currentSnapshot = currentSnapshot;
            _adaptiveColor = adaptiveColor;
            _automaticBadge = automaticBadge;
            _commitBadgeLuminance = commitBadgeLuminance;
        }

        public void RunOnce()
        {
            lock (_runSync)
            {
                if (_disposed) return;
                if (_adaptiveColor()) _watermarkWorker.RunOnce();
                if (_automaticBadge()) SampleWholeScreenBadgeLuminance();
            }
        }

        private void SampleWholeScreenBadgeLuminance()
        {
            SamplingSnapshot start = _currentSnapshot();
            if (start == null || start.Topology == null || !start.Affinity.Interactive ||
                start.Affinity.ActualAffinity != DisplayAffinityState.NonBlock) return;
            MonitorKey wholeScreen = new MonitorKey("WHOLE_SCREEN", start.Topology.VirtualBounds);
            int luminance;
            int[] badgeCellMedians;
            string error;
            bool captured;
            try { captured = _badgeSampler.TryCapture(wholeScreen, _badgeBitmap, out luminance, out badgeCellMedians, out error); }
            catch { return; }
            SamplingSnapshot current = _currentSnapshot();
            if (!captured || luminance < 0 || luminance > 255 || current == null || current.Topology == null ||
                current.Topology.Generation != start.Topology.Generation ||
                current.Affinity.Epoch != start.Affinity.Epoch || !current.Affinity.Interactive ||
                current.Affinity.ActualAffinity != DisplayAffinityState.NonBlock) return;
            _commitBadgeLuminance(luminance);
        }

        public void Dispose()
        {
            lock (_runSync)
            {
                if (_disposed) return;
                _disposed = true;
                _badgeBitmap.Dispose();
                _watermarkWorker.Dispose();
                IDisposable sampler = _badgeSampler as IDisposable;
                if (sampler != null) sampler.Dispose();
            }
        }
    }

    internal sealed class GdiMonitorPixelSampler : IMonitorPixelSampler
    {
        private const uint SRCCOPY = 0x00CC0020;
        private const int HALFTONE = 4;

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool StretchBlt(IntPtr hdcDest, int xDest, int yDest, int wDest, int hDest,
            IntPtr hdcSrc, int xSrc, int ySrc, int wSrc, int hSrc, uint rop);

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern int SetStretchBltMode(IntPtr hdc, int mode);

        [DllImport("gdi32.dll", ExactSpelling = true)]
        private static extern bool SetBrushOrgEx(IntPtr hdc, int x, int y, IntPtr lppt);

        public bool TryCapture(MonitorKey monitor, Bitmap reusable128x72,
            out int medianLuminance, out int[] cellMedians, out string error)
        {
            medianLuminance = 0;
            cellMedians = null;
            error = "";
            if (reusable128x72 == null || reusable128x72.Width != 128 || reusable128x72.Height != 72 ||
                reusable128x72.PixelFormat != PixelFormat.Format24bppRgb ||
                monitor.Bounds.Width <= 0 || monitor.Bounds.Height <= 0)
            {
                error = "invalid capture dimensions";
                return false;
            }
            IntPtr screenDc = GetDC(IntPtr.Zero);
            if (screenDc == IntPtr.Zero)
            {
                error = "GetDC failed";
                return false;
            }
            try
            {
                using (Graphics g = Graphics.FromImage(reusable128x72))
                {
                    IntPtr dstDc = g.GetHdc();
                    try
                    {
                        if (SetStretchBltMode(dstDc, HALFTONE) == 0 || !SetBrushOrgEx(dstDc, 0, 0, IntPtr.Zero) ||
                            !StretchBlt(dstDc, 0, 0, 128, 72, screenDc, monitor.Bounds.X, monitor.Bounds.Y,
                                monitor.Bounds.Width, monitor.Bounds.Height, SRCCOPY))
                        {
                            error = "StretchBlt failed";
                            return false;
                        }
                    }
                    finally { g.ReleaseHdc(dstDc); }
                }
                BitmapData bd = reusable128x72.LockBits(new Rectangle(0, 0, 128, 72),
                    ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
                try
                {
                    int stride = bd.Stride;
                    if (bd.Width != 128 || bd.Height != 72 || stride <= 0)
                    {
                        error = "LockBits layout failed";
                        return false;
                    }
                    int bytes = stride * 72;
                    byte[] buf = new byte[bytes];
                    Marshal.Copy(bd.Scan0, buf, 0, bytes);
                    if (!TryComputeFullScreenMedian(buf, stride, out medianLuminance))
                    {
                        error = "sample points unavailable";
                        return false;
                    }
                    cellMedians = new int[MonitorSampleGrid.CellCount];
                    if (!TryComputeCellMedians(buf, stride, cellMedians))
                    {
                        medianLuminance = 0;
                        cellMedians = null;
                        error = "grid cells unavailable";
                        return false;
                    }
                    return true;
                }
                finally { reusable128x72.UnlockBits(bd); }
            }
            catch (Exception ex)
            {
                medianLuminance = 0;
                cellMedians = null;
                error = ex.GetType().Name;
                return false;
            }
            finally { ReleaseDC(IntPtr.Zero, screenDc); }
        }

        // 既有全屏 40 点中位数算法(逐字节保持不变, 仅从 TryCapture 原位提取为可测试的纯函数):
        // 5x8 网格采样点, 取 40 个亮度值的上中位数(sorted[Count/2])。
        internal static bool TryComputeFullScreenMedian(byte[] buf, int stride, out int medianLuminance)
        {
            medianLuminance = 0;
            if (buf == null || stride <= 0) return false;
            int bytes = buf.Length;
            List<int> lums = new List<int>(40);
            for (int gy = 0; gy < 5; gy++)
            {
                int py = (gy * 2 + 1) * 72 / 10;
                for (int gx = 0; gx < 8; gx++)
                {
                    int px = (gx * 2 + 1) * 128 / 16;
                    int off = py * stride + px * 3;
                    if (off + 2 >= bytes) continue;
                    int b = buf[off];
                    int gg = buf[off + 1];
                    int r = buf[off + 2];
                    lums.Add((r * 299 + gg * 587 + b * 114) / 1000);
                }
            }
            if (lums.Count != 40)
            {
                return false;
            }
            lums.Sort();
            medianLuminance = lums[lums.Count / 2];
            return true;
        }

        // 在同一次 LockBits 缓冲上单趟扫描全部 128x72=9216 像素, 按
        // column = x*4/128、row = y*3/72 归入 12 格直方图并取每格上中位数。
        internal static bool TryComputeCellMedians(byte[] buf, int stride, int[] cellMedians)
        {
            if (buf == null || cellMedians == null ||
                cellMedians.Length != MonitorSampleGrid.CellCount ||
                stride < MonitorSampleGrid.SampleWidth * 3 ||
                buf.Length < stride * MonitorSampleGrid.SampleHeight)
            {
                return false;
            }
            int bytes = buf.Length;
            int[] histograms = new int[MonitorSampleGrid.CellCount * 256];
            for (int y = 0; y < MonitorSampleGrid.SampleHeight; y++)
            {
                int rowOff = y * stride;
                for (int x = 0; x < MonitorSampleGrid.SampleWidth; x++)
                {
                    int off = rowOff + x * 3;
                    if (off + 2 >= bytes) continue;
                    int b = buf[off];
                    int gg = buf[off + 1];
                    int r = buf[off + 2];
                    int lum = (r * 299 + gg * 587 + b * 114) / 1000;
                    histograms[MonitorSampleGrid.CellIndex(x, y) * 256 + lum]++;
                }
            }
            for (int cell = 0; cell < MonitorSampleGrid.CellCount; cell++)
            {
                int total = 0;
                for (int v = 0; v < 256; v++) total += histograms[cell * 256 + v];
                if (total == 0) return false;
                // 上中位数(sorted[Count/2]): 累计计数首次超过 total/2 的亮度值。
                int half = total / 2;
                int running = 0;
                int median = -1;
                for (int v = 0; v < 256; v++)
                {
                    running += histograms[cell * 256 + v];
                    if (running > half)
                    {
                        median = v;
                        break;
                    }
                }
                if (median < 0) return false;
                cellMedians[cell] = median;
            }
            return true;
        }
    }

    internal sealed class SmartWatermarkClientPolicy
    {
        public int WatermarkRefreshMs;
        public bool WmOutline;
        public int WmOutlineWidth;
        public string WmOutlineColorRgb;
        public int WmOutlineAlpha;
        public string FontFamily;
        public string AdaptiveScope;
        public string AdaptivePerf;
        public int AdaptiveIntervalMs;

        public SmartWatermarkClientPolicy()
        {
            WatermarkRefreshMs = 1000;
            WmOutline = false;
            WmOutlineWidth = 0;
            WmOutlineColorRgb = "";
            WmOutlineAlpha = 0;
            FontFamily = "Microsoft YaHei";
            // Task 4: 新运行时默认 Local+Smart; 显式 global 保持 smart-v1 单屏 golden 路径。
            AdaptiveScope = "local";
            AdaptivePerf = "smart";
            // 办公优先水印 Task 2: smart 采样间隔默认 6000ms (范围 2000~60000)。
            AdaptiveIntervalMs = 6000;
        }
    }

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
            string outlineColorRgb, int outlineAlpha)
        {
            Bucket = bucket;
            Luminance = luminance;
            AdaptiveColor = adaptiveColor;
            AdaptiveStrength = adaptiveStrength;
            Outline = outline;
            OutlineWidth = outlineWidth;
            OutlineColorRgb = outlineColorRgb;
            OutlineAlpha = outlineAlpha;
        }
    }

    internal interface IOutlineDrawSink
    {
        void TranslateTransform(float x, float y);
        void DrawPath(Pen pen, GraphicsPath path);
        void FillPath(Brush brush, GraphicsPath path);
    }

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
            bool automaticTwoTone, int r, int g, int b)
        {
            Enabled = enabled;
            Width = width;
            Alpha = alpha;
            AutomaticTwoTone = automaticTwoTone;
            R = r;
            G = g;
            B = b;
        }
    }

    internal static class WatermarkOutlineSemantics
    {
        public static float Width(int configuredWidth, float maxRunSize)
        {
            if (configuredWidth > 0) return Math.Min(8, configuredWidth);
            return Math.Max(1.2f, maxRunSize / 9f);
        }

        public static int Alpha(int configuredAlpha, int opacity)
        {
            if (configuredAlpha > 0) return Math.Min(255, configuredAlpha);
            return Math.Max(35, opacity * 60 / 100);
        }

        public static ResolvedOutlineStyle Resolve(WatermarkStyleContext context,
            float maxRunSize, int opacity, int fillR, int fillG, int fillB)
        {
            bool enabled = context != null && context.Outline;
            int configuredWidth = context == null ? 0 : context.OutlineWidth;
            int configuredAlpha = context == null ? 0 : context.OutlineAlpha;
            int r = fillR, g = fillG, b = fillB;
            bool automaticTwoTone = true;
            string configuredColor = context == null ? "" : context.OutlineColorRgb;
            if (!string.IsNullOrEmpty(configuredColor))
            {
                string[] channels = configuredColor.Split(',');
                int cr, cg, cb;
                if (channels.Length == 3 &&
                    int.TryParse(channels[0], out cr) && int.TryParse(channels[1], out cg) &&
                    int.TryParse(channels[2], out cb) &&
                    cr >= 0 && cr <= 255 && cg >= 0 && cg <= 255 && cb >= 0 && cb <= 255)
                {
                    automaticTwoTone = false;
                    r = cr; g = cg; b = cb;
                }
            }
            return new ResolvedOutlineStyle(enabled, Width(configuredWidth, maxRunSize),
                Alpha(configuredAlpha, opacity), automaticTwoTone, r, g, b);
        }

        public static void DrawOutline(IOutlineDrawSink sink, GraphicsPath path,
            Pen darkPen, Pen lightPen, Pen customPen, ResolvedOutlineStyle style)
        {
            if (!style.Enabled) return;
            if (style.AutomaticTwoTone)
            {
                sink.TranslateTransform(1.1f, 1.1f);
                sink.DrawPath(darkPen, path);
                sink.TranslateTransform(-2.2f, -2.2f);
                sink.DrawPath(lightPen, path);
                sink.TranslateTransform(1.1f, 1.1f);
            }
            else
            {
                sink.DrawPath(customPen, path);
            }
        }

        public static void Draw(IOutlineDrawSink sink, GraphicsPath path, Brush fill,
            Pen darkPen, Pen lightPen, Pen customPen, ResolvedOutlineStyle style)
        {
            DrawOutline(sink, path, darkPen, lightPen, customPen, style);
            sink.FillPath(fill, path);
        }
    }

    internal sealed class GdiOutlineDrawSink : IOutlineDrawSink
    {
        private readonly Graphics _graphics;

        public GdiOutlineDrawSink(Graphics graphics)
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

    internal sealed class PeriodVariant : IDisposable
    {
        public readonly int Bucket;
        public readonly string Signature;
        public readonly Bitmap Bitmap;
        public readonly int Scale;
        public readonly RectangleF ContentBox;

        public PeriodVariant(int bucket, string signature, Bitmap bitmap,
            int scale, RectangleF contentBox)
        {
            Bucket = bucket;
            Signature = signature;
            Bitmap = bitmap;
            Scale = scale;
            ContentBox = contentBox;
        }

        public void Dispose()
        {
            if (Bitmap != null) Bitmap.Dispose();
        }
    }

    internal sealed class PeriodVariantCache : IDisposable
    {
        private readonly Dictionary<int, PeriodVariant> _variants = new Dictionary<int, PeriodVariant>();

        public int Count { get { return _variants.Count; } }

        public PeriodVariant GetOrBuild(int bucket, string signature,
            Func<PeriodVariant> builder)
        {
            if (bucket < 0 || bucket > 2) throw new ArgumentOutOfRangeException("bucket");
            if (builder == null) throw new ArgumentNullException("builder");
            PeriodVariant previous;
            if (_variants.TryGetValue(bucket, out previous) && previous != null &&
                string.Equals(previous.Signature, signature, StringComparison.Ordinal))
                return previous;

            PeriodVariant built = builder();
            if (built == null) return null;
            if (built.Bucket != bucket || built.Bitmap == null)
            {
                try { built.Dispose(); } catch { }
                throw new InvalidOperationException("Period variant ownership or bucket is invalid.");
            }
            _variants[bucket] = built;
            if (previous != null) { try { previous.Dispose(); } catch { } }
            return built;
        }

        public void Dispose()
        {
            List<PeriodVariant> owned = new List<PeriodVariant>(_variants.Values);
            _variants.Clear();
            for (int i = 0; i < owned.Count; i++)
                if (owned[i] != null) { try { owned[i].Dispose(); } catch { } }
        }
    }

    internal interface IFrameSurfaceFactory
    {
        Bitmap Create(int width, int height, PixelFormat format);
    }

    internal interface ILayeredFramePresenter
    {
        bool Present(Bitmap frame, Rectangle virtualBounds, out int win32Error);
    }

    internal sealed class RenderBufferBudget
    {
        public readonly long FrameBytes;
        public readonly long MaximumPeriodBytes;
        public readonly long TransientUlwBytes;

        public RenderBufferBudget(long frameBytes, long maximumPeriodBytes,
            long transientUlwBytes)
        {
            FrameBytes = frameBytes;
            MaximumPeriodBytes = maximumPeriodBytes;
            TransientUlwBytes = transientUlwBytes;
        }

        public static RenderBufferBudget ForTopology(TopologySnapshot topology)
        {
            if (topology == null) throw new ArgumentNullException("topology");
            long frameBytes = checked((long)topology.VirtualBounds.Width *
                (long)topology.VirtualBounds.Height * 4L);
            return new RenderBufferBudget(frameBytes, 3L * 4000000L * 4L, frameBytes);
        }
    }

    internal sealed class RenderOperationStats
    {
        public int FrameClearCount;
        public int PeriodBuildCount;
        public int VectorFallbackCount;
        public int UlwCallCount;
        public long PresentedSequence;
    }

    internal enum RenderDirtyReason
    {
        Startup, Policy, Topology, Hover, BucketChanged, ContentTick, UlwRetry
    }

    internal interface IRenderClock { DateTime UtcNow { get; } }

    internal sealed class SystemRenderClock : IRenderClock
    {
        public DateTime UtcNow { get { return DateTime.UtcNow; } }
    }

    internal sealed class RenderDutyScheduler
    {
        private readonly object _sync = new object();
        private readonly IRenderClock _clock;
        private int _contentIntervalMs = 1000;
        private DateTime _nextContentAt;
        private bool _immediateDirty;
        private bool _retryScheduled;
        private DateTime _retryAt;
        private int _nextRetryDelayMs = 1000;
        private int _lastRetryDelayMs;

        public RenderDutyScheduler(IRenderClock clock)
        {
            if (clock == null) throw new ArgumentNullException("clock");
            _clock = clock;
            _nextContentAt = clock.UtcNow.AddMilliseconds(_contentIntervalMs);
        }

        public void SetContentInterval(int watermarkRefreshMs)
        {
            if (watermarkRefreshMs < 1000 || watermarkRefreshMs > 60000) return;
            lock (_sync)
            {
                if (_contentIntervalMs == watermarkRefreshMs) return;
                _contentIntervalMs = watermarkRefreshMs;
                _nextContentAt = _clock.UtcNow.AddMilliseconds(_contentIntervalMs);
            }
        }

        public bool ConsumeContentTick()
        {
            lock (_sync)
            {
                DateTime now = _clock.UtcNow;
                if (now < _nextContentAt) return false;
                _nextContentAt = now.AddMilliseconds(_contentIntervalMs);
                return !_immediateDirty && !_retryScheduled;
            }
        }

        public void MarkDirty(RenderDirtyReason reason)
        {
            lock (_sync) { _immediateDirty = true; }
        }

        public bool ConsumeImmediateRedraw()
        {
            lock (_sync)
            {
                if (!_immediateDirty) return false;
                _immediateDirty = false;
                return true;
            }
        }

        public void OnUlwFailed()
        {
            lock (_sync)
            {
                _lastRetryDelayMs = _nextRetryDelayMs;
                _retryAt = _clock.UtcNow.AddMilliseconds(_lastRetryDelayMs);
                _retryScheduled = true;
                _nextRetryDelayMs = Math.Min(5000, _nextRetryDelayMs * 2);
            }
        }

        public void OnUlwSucceeded()
        {
            lock (_sync)
            {
                _retryScheduled = false;
                _nextRetryDelayMs = 1000;
                _lastRetryDelayMs = 0;
            }
        }

        public bool ConsumeUlwRetry()
        {
            lock (_sync)
            {
                if (!_retryScheduled) return false;
                DateTime now = _clock.UtcNow;
                if (now < _retryAt) return false;
                _retryAt = now.AddMilliseconds(_lastRetryDelayMs);
                return true;
            }
        }

        internal int LastUlwRetryDelayMs
        {
            get { lock (_sync) { return _lastRetryDelayMs; } }
        }
    }

    internal interface IRenderDiagnostics
    {
        void Transition(string category, string transitionName, string structuredFields);
    }

    internal sealed class RateLimitedRenderDiagnostics : IRenderDiagnostics
    {
        private readonly object _sync = new object();
        private readonly IRenderClock _clock;
        private readonly Action<string> _write;
        private readonly Dictionary<string, DateTime> _lastWritten = new Dictionary<string, DateTime>(StringComparer.Ordinal);

        public RateLimitedRenderDiagnostics(IRenderClock clock, Action<string> write)
        {
            if (clock == null) throw new ArgumentNullException("clock");
            if (write == null) throw new ArgumentNullException("write");
            _clock = clock;
            _write = write;
        }

        public void Transition(string category, string transitionName, string structuredFields)
        {
            string fields = structuredFields == null ? "" : structuredFields;
            string key = category + "|" + transitionName + "|" + RateLimitKey(fields);
            DateTime now = _clock.UtcNow;
            lock (_sync)
            {
                DateTime previous;
                if (_lastWritten.TryGetValue(key, out previous) && now >= previous &&
                    (now - previous).TotalSeconds < 300) return;
                _lastWritten[key] = now;
            }
            _write("category=" + category + " transition=" + transitionName + " " + fields);
        }

        private static string RateLimitKey(string fields)
        {
            string[] names = new string[] { "key=", "topology=", "dimensions=" };
            for (int i = 0; i < names.Length; i++)
            {
                int start = fields.IndexOf(names[i], StringComparison.Ordinal);
                if (start < 0) continue;
                start += names[i].Length;
                int end = fields.IndexOf(' ', start);
                return end < 0 ? fields.Substring(start) : fields.Substring(start, end - start);
            }
            return "";
        }
    }

    internal sealed class RenderDiagnosticSnapshot
    {
        public long LatestSampleSequence;
        public long LatestFrameSequence;
        public long LatestUlwSequence;
        public long PresentedSequence;
        public string LastUiOperation = "startup";

        public string WatchdogMessage(double stallSeconds)
        {
            return "uiStall=" + stallSeconds.ToString("F1", CultureInfo.InvariantCulture) + "s" +
                " lastOp=" + (LastUiOperation == null ? "" : LastUiOperation) +
                " sampleSeq=" + Interlocked.Read(ref LatestSampleSequence).ToString(CultureInfo.InvariantCulture) +
                " frameSeq=" + Interlocked.Read(ref LatestFrameSequence).ToString(CultureInfo.InvariantCulture) +
                " ulwSeq=" + Interlocked.Read(ref LatestUlwSequence).ToString(CultureInfo.InvariantCulture) +
                " presentedSeq=" + Interlocked.Read(ref PresentedSequence).ToString(CultureInfo.InvariantCulture);
        }
    }

    public class WatermarkForm : Form
    {
        // Window Extended Styles
        private const int WS_EX_TOPMOST     = 0x00000008; // 强制绝对置顶
        private const int WS_EX_TRANSPARENT = 0x00000020; // 鼠标点击完全穿透
        private const int WS_EX_TOOLWINDOW  = 0x00000080; // 任务栏与 Alt+Tab 隐藏
        private const int WS_EX_LAYERED     = 0x00080000; // 分层透明窗口 (32位 ARGB 硬件混合)
        private const int WS_EX_NOACTIVATE  = 0x08000000; // 不抢夺输入焦点

        // Window Messages for TopMost Assertion
        private const int WM_WINDOWPOSCHANGING = 0x0046;
        private const int WM_WINDOWPOSCHANGED  = 0x0047;
        private const int WM_ACTIVATEAPP       = 0x001C;
        private const int WM_DISPLAYCHANGE     = 0x007E;

        private static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
        private const uint SWP_NOMOVE       = 0x0002;
        private const uint SWP_NOSIZE       = 0x0001;
        private const uint SWP_NOACTIVATE   = 0x0010;
        private const uint SWP_SHOWWINDOW   = 0x0040;

        private const byte AC_SRC_OVER = 0x00;
        private const byte AC_SRC_ALPHA = 0x01;
        private const uint ULW_ALPHA = 0x00000002;
        private const uint WDA_MONITOR = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT
        {
            public int x;
            public int y;
            public POINT(int x, int y) { this.x = x; this.y = y; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SIZE
        {
            public int cx;
            public int cy;
            public SIZE(int cx, int cy) { this.cx = cx; this.cy = cy; }
        }

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct BLENDFUNCTION
        {
            public byte BlendOp;
            public byte BlendFlags;
            public byte SourceConstantAlpha;
            public byte AlphaFormat;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINDOWPOS
        {
            public IntPtr hwnd;
            public IntPtr hwndInsertAfter;
            public int x;
            public int y;
            public int cx;
            public int cy;
            public uint flags;
        }

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool UpdateLayeredWindow(IntPtr hwnd, IntPtr hdcDst, ref POINT pptDst, ref SIZE psize, IntPtr hdcSrc, ref POINT pptSrc, uint crKey, [In] ref BLENDFUNCTION pblend, uint dwFlags);

        [DllImport("user32.dll")]
        private static extern bool GetCursorPos(ref POINT lpPoint);

        // v2.25 工作集回收: 全屏 32 位位图(1080p 约 9MB, 4K 约 33MB)在每次重绘时分配,
        // GC 回收后页面往往仍挂在进程工作集里, 任务管理器看起来就是"内存占用高"。
        // 空闲时把工作集还给系统 (页面进入待命列表, 需要时再换入), 明显降低可见占用。
        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetProcessWorkingSetSize(IntPtr hProcess, IntPtr min, IntPtr max);

        private static DateTime _lastTrim = DateTime.MinValue;

        private static long CurrentWorkingSetMB()
        {
            try { using (System.Diagnostics.Process p = System.Diagnostics.Process.GetCurrentProcess()) return p.WorkingSet64 / (1024 * 1024); }
            catch { return 0; }
        }

        /// <summary>把工作集还给系统 (仅在占用超过阈值时执行, 避免频繁换页拖慢重绘)。</summary>
        private static void TrimWorkingSetIfLarge(long thresholdMb)
        {
            try
            {
                // v2.26: 旧实现没有间隔判断, 每秒重绘后都会 SetProcessWorkingSetSize,
                //        把刚画好的整屏位图页换出、下一秒再换入; Win7 机械盘上反而卡。
                if ((DateTime.Now - _lastTrim).TotalSeconds < 60) return;
                if (CurrentWorkingSetMB() < thresholdMb) return;
                SetProcessWorkingSetSize(GetCurrentProcess(), (IntPtr)(-1), (IntPtr)(-1));
                _lastTrim = DateTime.Now;
            }
            catch { }
        }

        // ── FIX-C: UI 心跳 / 卡死看门狗 / 后台工作集回收 ──────────────────────
        /// <summary>UI 线程每进入一个可能阻塞的步骤前打点; 看门狗据此区分"在忙"和"卡死"。</summary>
        private static void BeatUi(string operation)
        {
            try
            {
                // 只有 UI 线程的心跳才算数；SystemEvents 在独立线程触发，
                // 若让它打点，UI 真卡死时会被事件线程"伪装"成存活。
                if (_uiThreadId != 0 && Thread.CurrentThread.ManagedThreadId != _uiThreadId) return;
                lock (_uiWatchLock) { _uiLastOperation = operation; }
                Interlocked.Exchange(ref _uiHeartbeatTicks, DateTime.Now.Ticks);
            }
            catch { }
        }

        /// <summary>工作集回收放到线程池, 绝不在 UI 线程调用 SetProcessWorkingSetSize(Win7 机械盘会卡数秒)。</summary>
        private static void QueueWorkingSetTrim(long thresholdMb)
        {
            try
            {
                if ((DateTime.Now - _lastTrimQueuedAt).TotalSeconds < 60) return;
                _lastTrimQueuedAt = DateTime.Now;
                if (Interlocked.CompareExchange(ref _trimInFlight, 1, 0) != 0) return;
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try { TrimWorkingSetIfLarge(thresholdMb); }
                    catch { }
                    finally { Interlocked.Exchange(ref _trimInFlight, 0); }
                });
            }
            catch { try { Interlocked.Exchange(ref _trimInFlight, 0); } catch { } }
        }

        /// <summary>后台刷新 IP/MAC 缓存; 网络枚举(VPN/禁用网卡/慢 DHCP)在 Win7 可能阻塞数秒, 不能上 UI 线程。</summary>
        private static void QueueNetworkInfoRefresh()
        {
            try
            {
                DateTime now = DateTime.Now;
                if (now < _netNextRefreshTry) return;
                if (Interlocked.CompareExchange(ref _netRefreshInFlight, 1, 0) != 0) return;
                _netNextRefreshTry = now.AddSeconds(30);   // 失败重试间隔, 防止慢网卡上每秒重试
                ThreadPool.QueueUserWorkItem(delegate
                {
                    try
                    {
                        NetworkInterface nic = FindPrimaryNic();
                        string ip = "127.0.0.1";
                        string mac = "00:00:00:00:00:00";
                        bool found = false;
                        if (nic != null)
                        {
                            try
                            {
                                foreach (UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                                {
                                    if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                                    if (IPAddress.IsLoopback(ua.Address)) continue;
                                    if (ua.Address.ToString().StartsWith("169.254.")) continue;
                                    ip = ua.Address.ToString();
                                    break;
                                }
                                string raw = nic.GetPhysicalAddress() == null ? "" : nic.GetPhysicalAddress().ToString();
                                if (!string.IsNullOrEmpty(raw) && raw.Length >= 12)
                                {
                                    mac = string.Format("{0}:{1}:{2}:{3}:{4}:{5}",
                                        raw.Substring(0, 2), raw.Substring(2, 2), raw.Substring(4, 2),
                                        raw.Substring(6, 2), raw.Substring(8, 2), raw.Substring(10, 2));
                                }
                                found = true;
                            }
                            catch { }
                        }
                        lock (_netLock)
                        {
                            if (found)
                            {
                                _cachedIp = ip;
                                _cachedMac = mac;
                                _cachedNetAt = DateTime.Now;
                            }
                            else if (string.IsNullOrEmpty(_cachedIp))
                            {
                                // 没有可用网卡时保留回退值, 但 30s 后继续探测 (网络恢复后自动更新)
                                _cachedIp = "127.0.0.1";
                                _cachedMac = "00:00:00:00:00:00";
                                _cachedNetAt = DateTime.MinValue;
                            }
                        }
                    }
                    catch { }
                    finally { Interlocked.Exchange(ref _netRefreshInFlight, 0); }
                });
            }
            catch { try { Interlocked.Exchange(ref _netRefreshInFlight, 0); } catch { } }
        }

        internal static bool ShouldArmUiWatchdog(long nowTicks, long startupTicks, long armedTicks)
        {
            if (armedTicks > 0) return true;
            return startupTicks > 0 && nowTicks >= startupTicks &&
                nowTicks - startupTicks >= 30L * TimeSpan.TicksPerSecond;
        }

        internal static bool ShouldLogUiWatchdogStall(long nowTicks, long armedTicks, long heartbeatTicks)
        {
            if (armedTicks <= 0 || heartbeatTicks <= 0 || nowTicks < armedTicks) return false;
            if (nowTicks - armedTicks < 3L * TimeSpan.TicksPerSecond) return false;
            return nowTicks - heartbeatTicks >= 3L * TimeSpan.TicksPerSecond;
        }

        internal static bool ShouldExitUiWatchdogStall(long nowTicks, long armedTicks, long heartbeatTicks)
        {
            if (armedTicks <= 0 || heartbeatTicks <= 0 || nowTicks < armedTicks) return false;
            if (nowTicks - armedTicks < 3L * TimeSpan.TicksPerSecond) return false;
            return nowTicks - heartbeatTicks >= (long)(HangExitSeconds * TimeSpan.TicksPerSecond);
        }

        /// <summary>UI 卡死看门狗: 后台每 250ms 检查一次心跳; 早于 Windows 5s 未响应判定主动退出。</summary>
        private void StartUiWatchdog()
        {
            if (Interlocked.Exchange(ref _uiWatchdogStarted, 1) == 1) return;
            BeatUi("startup");
            try
            {
                Thread t = new Thread(delegate()
                {
                    while (!_uiWatchdogStop)
                    {
                        try
                        {
                            Thread.Sleep(250);
                            if (_uiSessionLocked) continue;
                            long nowTicks = DateTime.Now.Ticks;
                            long suppress = Interlocked.Read(ref _uiWatchdogSuppressUntilTicks);
                            if (nowTicks < suppress) continue;
                            long armed = Interlocked.Read(ref _uiWatchdogArmedTicks);
                            if (armed == 0 && ShouldArmUiWatchdog(nowTicks,
                                Interlocked.Read(ref _uiWatchdogStartupTicks), armed))
                            {
                                // Absolute startup cap: no first present in 30s means a REAL hang.
                                armed = DateTime.Now.Ticks;
                                Interlocked.Exchange(ref _uiWatchdogArmedTicks, armed);
                            }
                            if (armed == 0) continue; // first ULW present (or the 30s cap) not reached
                            long beat = Interlocked.Read(ref _uiHeartbeatTicks);
                            if (beat == 0) continue;
                            double stall = (nowTicks - beat) / (double)TimeSpan.TicksPerSecond;
                            if (stall <= 0) continue;
                            // 不在此处用 BeatUi 伪装"恢复": 否则 >60s 的真卡死会被永久掩盖。
                            // 睡眠/休眠由 PowerModeChanged 提前给 30s 宽限；无事件的时钟跳变
                            // 宁可让 Guard/Service 快速重启，也不留下一个卡死的透明窗口。
                            if (ShouldLogUiWatchdogStall(nowTicks, armed, beat) &&
                                Interlocked.Exchange(ref _uiHangLogged, 1) == 0)
                            {
                                string fields = BuildWatchdogFields(stall);
                                // 写日志放线程池: 若 UI 卡在磁盘 I/O, 看门狗不能被同一磁盘再卡住
                                ThreadPool.QueueUserWorkItem(delegate
                                {
                                    EmitRenderDiagnostic("watchdog", "stall", fields);
                                });
                            }
                            if (ShouldExitUiWatchdogStall(nowTicks, armed, beat))
                            {
                                // 退出前再确认一次: 若刚恢复心跳就放过; 真卡死则由 Guard/Service 2s 内复活
                                long beat2 = Interlocked.Read(ref _uiHeartbeatTicks);
                                if (ShouldExitUiWatchdogStall(DateTime.Now.Ticks, armed, beat2))
                                {
                                    try { Environment.Exit(7); } catch { }
                                }
                            }
                        }
                        catch { }
                    }
                });
                t.IsBackground = true;
                t.Name = "NetGuardUiWatchdog";
                try { t.Priority = ThreadPriority.AboveNormal; } catch { } // 抢在 Windows 5s 判定前执行
                t.Start();
            }
            catch { }
        }

        /// <summary>慢重绘诊断: 只在 >2s 时异步记一条, 不影响 UI。</summary>
        private static void LogSlowRedraw(double elapsedMs)
        {
            try
            {
                if ((DateTime.Now - _lastSlowRedrawLog).TotalSeconds < 300) return;
                _lastSlowRedrawLog = DateTime.Now;
                double ms = elapsedMs;
                ThreadPool.QueueUserWorkItem(delegate { AppendAuditLog("overlay_error.log", "slow redraw " + (int)ms + "ms"); });
            }
            catch { }
        }

        [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll", ExactSpelling = true)]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CreateCompatibleDC(IntPtr hDC);

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool DeleteDC(IntPtr hdc);

        [DllImport("gdi32.dll", ExactSpelling = true)]
        private static extern IntPtr SelectObject(IntPtr hDC, IntPtr hObject);

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool DeleteObject(IntPtr hObject);

        [DllImport("user32.dll")]
        private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        // FIX-C: 抑制 Win7/WER 的"程序已停止工作/未响应"系统弹窗; 崩溃由 Guard/Service 静默复活。
        [DllImport("kernel32.dll")]
        private static extern uint SetErrorMode(uint uMode);
        private const uint SEM_FAILCRITICALERRORS = 0x0001;
        private const uint SEM_NOGPFAULTERRORBOX = 0x0002;

        /// <summary>供 Program.Main 在创建任何窗口前调用; 只影响本进程, 不弹系统崩溃/无响应框。</summary>
        public static void SuppressSystemErrorDialogs()
        {
            try { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); } catch { }
        }

        // FIX-B B-2: 亮度采样改为"一次 StretchBlt 缩到小位图 + LockBits 批量读", 不再逐点 GetPixel(屏幕DC)
        private const uint SRCCOPY = 0x00CC0020;
        private const int HALFTONE = 4;

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool StretchBlt(IntPtr hdcDest, int xDest, int yDest, int wDest, int hDest,
            IntPtr hdcSrc, int xSrc, int ySrc, int wSrc, int hSrc, uint rop);

        [DllImport("gdi32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern int SetStretchBltMode(IntPtr hdc, int mode);

        [DllImport("gdi32.dll", ExactSpelling = true)]
        private static extern bool SetBrushOrgEx(IntPtr hdc, int x, int y, IntPtr lppt);

        private System.Windows.Forms.Timer _contentRefreshTimer;
        private System.Windows.Forms.Timer _wdaEnforcementTimer;
        private System.Windows.Forms.Timer _ulwRetryTimer;
        private System.Windows.Forms.Timer _heartbeatTimer;
        private System.Windows.Forms.Timer _topmostGuardTimer;
        private System.Windows.Forms.Timer _badgeHoverTimer;

        private string _serverIp = "127.0.0.1";
        private int _serverPort = 8888;
        private string _bakedServerIp = "127.0.0.1";
        private int _bakedServerPort = 8888;
        private bool _serverEndpointOverrideActive = false;
        internal string ServerEndpointFilePathOverride = null;
        private string _watermarkTemplate = "{username} | {dept} | {ip} | {time}";
        // v3.0.8: 时间格式 (策略键 time_format / JSON timeFormat, 默认到分钟); 非法/空格式回退秒级默认
        private string _timeFormat = "yyyy-MM-dd HH:mm";
        // v3.0.10: 全局行距乘数 1.0~2.5 (策略键 line_spacing / JSON lineSpacing, 默认 1.45 = 旧版 size*1.45)
        private float _lineSpacing = 1.45f;
        private string _dept = "核心业务研发部";
        private string _empId = "";
        private int _opacity = 22; // 默认高雅微透 (0~255)，丝滑抗锯齿
        private int _fontSize = 13;
        private string _fontFamily = "Microsoft YaHei";
        private bool _isBold = false;
        private int _colorR = 120;
        private int _colorG = 130;
        private int _colorB = 145;
        private int _spacingX = 380;
        // v2.29.5: 平铺网格起始位置 (策略 tileOffsetX/Y; 默认保持历史 -100/40 不变)
        private int _tileOriginX = -100;
        private int _tileOriginY = 40;
        // v2.29.5: 自适应反差强度 0~100 (80 = 旧版 4:1 混合; 100 = 纯反差目标色, 深色屏最醒目)
        private int _adaptiveStrength = 80;
        // Task 4: 自适应作用域与性能档位 (KV adaptive_scope/adaptive_perf, JSON adaptiveScope/adaptivePerf;
        // 默认 local/smart)。scope 只切换 MonitorBucketCache.SetScope, perf 只改采样间隔与格确认档位,
        // 均不重启/替换采样 worker 或桶缓存。
        private string _adaptiveScope = "local";
        private string _adaptivePerf = "smart";
        // 办公优先水印 Task 2: smart 档采样间隔可配置 (KV adaptive_interval_ms / JSON
        // adaptiveIntervalMs, 默认 6000ms, 范围 2000~60000)。_adaptiveSmartIntervalMs 保存"最后
        // smart 配置"; 实际采样间隔 _adaptiveSamplingIntervalMs 在 smart 档取该配置、fast/eco 档取
        // 固定映射 (2000/10000), 切回 smart 恢复配置值, 绝不从 fast/eco 实际值反推。
        // volatile: 策略应用改, 采样线程每轮读取。
        private int _adaptiveSmartIntervalMs = 6000;
        private volatile int _adaptiveSamplingIntervalMs = 6000;
        private int _spacingY = 240;
        private int _angle = -22;

        // ── 右上角标语模块 (v2.9) — 与平铺水印相互独立的第二个控制模块 ──
        // 平铺水印在标语区域自动让位, 避免互相遮挡; 标语有自己的内容/字号/颜色/边距。
        private bool _badgeEnabled = true;
        private string _badgeText = "泄露必究，拍照留痕";
        private int _badgeFontSize = 17;
        private int _badgeR = 178, _badgeG = 34, _badgeB = 34;   // 警示暗红
        private int _badgeMarginRight = 40;                      // 默认留 40px; 允许 0=贴右边缘
        private int _badgeMarginTop = 14;
        // Position is expressed in thousandths of the available screen travel, so policy
        // behaves consistently across resolutions and multi-monitor sizes. -1 keeps legacy top-right.
        private int _badgePosX = -1, _badgePosY = -1;
        private int _badgeBgAlpha = 80;                          // 底色条透明度 (0=无底色)
        private int _badgeTextAlpha = 235;                       // v2.10 标语文字透明度 (0~255)
        private int _badgeBgR = -1, _badgeBgG = -1, _badgeBgB = -1; // v2.10 底纹颜色, -1=自动反差
        // 标语悬停暂时隐藏 (策略键 badge_hide_on_hover, 默认开启): 鼠标移入标语底纹区域时
        // 暂时隐藏标语 (底纹+文字), 平铺水印铺回该角; 移开恢复。Overlay 窗口 WS_EX_TRANSPARENT
        // 鼠标穿透收不到鼠标消息, 由 _badgeHoverTimer 每 200ms 轮询 GetCursorPos 判定。
        // v3.0.13: 该字段降级为"旧策略兼容回退" —— 仅当策略从未下发过 badge_hover_action 键
        // 时经 EffectiveHoverAction() 生效 (false=等效 none, true=等效 hide); 新策略下被忽略,
        // 不再作为悬停行为总开关门控 hover tick。
        private bool _badgeHideOnHover = true;
        // v3.0.9: 标语悬停行为 (策略键 badge_hover_action / JSON badgeHoverAction, 默认 hide):
        //   hide = 悬停暂时隐藏标语、水印铺回该角 (历史行为);
        //   move = 悬停时标语绘制/让位改用对角镜像位置 (悬停判定锚仍用源位置, 防振荡);
        //   none = 悬停无任何动作。非法值一律按 hide。
        // v3.0.13: 一旦策略下发过该键即成为悬停行为唯一裁决者 (见 EffectiveHoverAction)。
        private string _badgeHoverAction = "hide";
        // v3.0.13: 策略是否曾下发 badge_hover_action / badgeHoverAction 键 (粘性标记, 判定
        // 新策略 vs 旧策略; 一经置位不再复位, 与其余策略字段的热重载持久语义一致)。
        private bool _badgeHoverActionSeen = false;
        // v3.0.8: 标语每显示器一份 (策略键 badge_per_monitor / JSON badgePerMonitor, 默认开启);
        // 关闭时回退旧版"虚拟屏单份"逻辑。仅影响区域计算/绘制, 与悬停隐藏相互独立。
        private bool _badgePerMonitor = true;
        // v3.0.16: 每屏独立悬停态。持久状态按 MonitorKey 保存, Screen.AllScreens 枚举顺序
        // 不再拥有悬停/标语区域身份; List 仅是按 canonical topology 生成的当帧渲染投影。
        private readonly TopologyTracker _topologyTracker = new TopologyTracker();
        // 办公优先 Task 3: 采样 worker 与桶缓存改由 AttachMonitorSamplingWorker 统一赋值
        // (生产构造与真实窗体回归共用同一绑定方法)。生产构造在创建 worker 后立即绑定;
        // 测试构造默认持有独立 MonitorBucketCache, 需要 worker 的用例显式 Attach 注入。
        private MonitorBucketCache _monitorBucketCache;
        private readonly AffinitySessionTracker _affinitySessionTracker = new AffinitySessionTracker();
        private MonitorSamplingWorker _monitorSamplingWorker;
        private readonly BackgroundSamplingCoordinator _samplingCoordinator;
        private readonly Dictionary<MonitorKey, bool> _badgeHoverByMonitorKey = new Dictionary<MonitorKey, bool>();
        private readonly Dictionary<MonitorKey, Rectangle> _badgeRectByMonitorKey = new Dictionary<MonitorKey, Rectangle>();
        private List<MonitorKey> _badgeMonitorKeyCache = null;       // 与 _badgeRectCache 同序的 canonical key 投影
        private List<bool> _badgeHoverHiddenPer = null;              // 仅 UI 线程; 每屏字典/单屏旧逻辑的渲染投影
        private List<Rectangle> _badgeRectCache = null;              // 最近一次重绘的标语区域列表 (位图本地坐标; null=无标语)
        // 背景自适应变色: 依据屏幕背景亮度自动切换深色/浅色墨水，并附加反向描边光晕,
        // 保证水印在任何明暗背景下都不会完全融入背景 (目视可见) 且不干扰正常阅读。
        private bool _adaptiveColor = true;
        // v3.0.17: 平铺水印描边开关 (策略键 wm_outline / JSON wmOutline, 默认关)。
        // 自适应双色描边 alpha 有 35 下限, 低透明度 (如 22) 时描边比填充还显眼, 造成
        // "字体发粗/中空"观感; 关闭后自适应绘制只保留单遍填充, 内容盒 pad 同步收窄。
        // 仅影响平铺水印, 右上角标语的反差描边是独立模块不受此开关影响。
        private bool _wmOutline = false;
        private int _wmOutlineWidth = 0;
        private string _wmOutlineColorRgb = "";
        private int _wmOutlineAlpha = 0;
        private bool _watermarkEnabled = true;
        // v2.26: 由后台线程每 3 秒采样; 只读缓存, 绝不在 UI 线程做 420 次 GetPixel。
        private volatile int _bgLuminance = -1; // 最近一次采样的屏幕背景中位亮度 (0~255), -1 表示未采样

        // ── v2.7 策略版本 / 截图管控 ──────────────────────────
        private int _appliedRev = 0;                // 已应用的策略版本号 (心跳回报服务端)
        private string _appliedHash = "";           // 已应用的策略指纹
        private string _screenshotPolicy = "audit";
        private string _lastWdaPolicy = "";
        private bool _wdaBlocked = false;
 // 截图管控: block/audit/watermark/allow
        private string _auditQueuePath = "";        // audit_queue.jsonl (审计事件待上传队列)
        private bool _respawned = false;            // 由守护进程复活拉起 (首个心跳上报 tamperEvent)
        private string _lastHklmPolicyText = null;  // v2.16: 最近一次见到的注册表策略文本 (变化检测)

        // ── FIX-A 批次A (audit-overlay) 新增状态 ──────────────────────────────
        // FIX OVL-02/OVL-03: WDA 状态闸门 + 心跳回报"防截屏是否真生效"
        private bool _wdaEffective = true;               // 心跳 JSON 上报 (block 且 WDA 失败时为 false)
        private DateTime _lastWdaRestartLog = DateTime.MinValue;
        private DateTime _lastWdaUnsupportedLog = DateTime.MinValue;
        // FIX OVL-05: 心跳/审计上传加固 (在途互斥 + 指数退避 5s→300s)
        private static int _hbInFlight = 0;
        private int _hbBackoffSec = 0;   // 0=当前 5s, 失败翻倍到 300s
        private DateTime _hbNextTry = DateTime.MinValue;
        private int _auditBackoffSec = 0;   // 0=当前 5s, 失败翻倍到 300s
        private DateTime _auditNextTry = DateTime.MinValue;

        // ── Task 12 (spec 9.3): 审计上传独立调度 + 测试注入缝 ──────────────────────
        // 审计上传拥有独立 queue signal/scheduler/单在途/退避, 与心跳完全解耦:
        // 心跳成功不再隐式 flush (RunHeartbeatRound 绝不触碰审计), 心跳失败不冻结审计,
        // 审计失败不阻塞心跳。审计队列在 audit\ 目录 (Guard 进程追加段文件), 跨进程没有
        // 内存信号可拿, ≤AuditQueuePollMs 的目录轮询就是 queue signal (队列非空最多 5 秒
        // 触发); 一个封口且 ≤512KB/≤1000 事件的段即一个完整批次, 在同一轮立即上传
        // (达到批量阈值可立即触发), 失败按本通道自己的 5→300s 指数退避。
        private int _auditUploadInFlight = 0;               // 单在途 (loop 线程与测试线程互斥)
        private volatile bool _auditUploadRunning = false;  // AuditUploadLoop 退出标志
        private AutoResetEvent _auditUploadSignal = null;   // queue signal: 立即唤醒轮询线程
        private Thread _auditUploadThread = null;           // 有且仅有一个后台调度线程
        internal const int AuditQueuePollMs = 5000;         // 队列非空触发上界 (spec 9.3)
        // 测试注入缝 (生产永远为 null: 走真实 HttpWebRequest 与安装目录)。
        internal Func<string, string> HeartbeatPostOverride = null;   // json → 响应文本; null=失败
        internal Func<string, bool> AuditPostOverride = null;        // json 数组 → 2xx?
        internal Func<string> HklmPolicyTextOverride = null;          // 测试隔离真实 HKLM；生产为 null
        internal Func<string> StyleSnapshotTextOverride = null;       // 测试隔离 PolicyStyle；生产为 null
        internal string AuditDirOverride = null;                      // 审计目录覆盖

        // ── v3.5 Task 13 (Watch v1): 本地签名缓存消费状态 (spec 8.3/8.4/9.1/10.2) ──
        // full-bundle 门控默认 Legacy: 只有本地存在【验签通过的 v1 wire】(只有 Service 侧
        // bundle 门控通过后才写出) 才进入 Watch 模式 —— Service 独占策略网络与认证心跳,
        // Overlay 不再以心跳应用/覆盖策略, 只由本机 cache/event 驱动 UI 线程重绘;
        // Task 12 的独立审计上传调度照旧工作, 与策略拉取/心跳互不耦合。
        private WatchV1BundleMode _bundleMode = WatchV1BundleMode.Legacy;
        private WatchV1CacheReader _watchCacheReader;
        private IWatchV1PolicyCacheStore _watchCacheReaderStore;   // 缓存 reader 绑定的持久层实例
        private long _watchAppliedCacheSeq = -1;       // 最近一次已应用的 v1 cacheSeq
        private bool _watchAppliedInteractive = true;  // 最近一次应用时的会话活动态
        private bool _watchAppliedIdentityMatch = false;   // Task 14: 最近一次应用时本机身份是否匹配 wire
        private string _lastWatchLegacyText = null;   // Watch 模式下最近一次消费的 legacy wire 文本
        private Thread _watchCacheThread = null;       // Watch 模式专属: 事件提示 + 2 秒轮询循环
        private volatile bool _watchCacheLoopRunning = false;

        /// <summary>Task 13: 当前 bundle 模式 (LoadServerConfig 时解析一次; 运行期通道决策不再翻转)。</summary>
        internal WatchV1BundleMode BundleMode
        {
            get { return _bundleMode; }
            set { _bundleMode = value; }
        }

        /// <summary>Task 13: 策略缓存持久层测试缝 (null = 生产 HKLM 单值)。测试永不写 HKLM。</summary>
        internal IWatchV1PolicyCacheStore WatchCacheStoreOverride = null;

        /// <summary>Task 13: 本机提示事件名测试缝 (null = Global\NetGuardPolicyCacheChanged)。</summary>
        internal string WatchEventNameOverride = null;

        /// <summary>
        /// Task 13: 签名缓存验签读取器。本地 HMAC 密钥与 v2.15 旧路径同源派生
        /// (PolicyHmacKey), 与网络设备密钥严格分离 (spec 11.4)。缓存 reader 绑定
        /// 当前持久层: 生产 (无测试缝) 只建一次; 测试缝切换持久层时按存储实例重建。
        /// </summary>
        private WatchV1CacheReader WatchCacheReader()
        {
            IWatchV1PolicyCacheStore store = WatchCacheStoreOverride != null
                ? WatchCacheStoreOverride
                : (_watchCacheReaderStore != null ? _watchCacheReaderStore : new WatchV1RegistryPolicyCacheStore());
            if (_watchCacheReader == null || !object.ReferenceEquals(_watchCacheReaderStore, store))
            {
                _watchCacheReader = new WatchV1CacheReader(store, PolicyHmacKey());
                _watchCacheReaderStore = store;
            }
            return _watchCacheReader;
        }

        /// <summary>
        /// Task 13 (spec 10.2): 启动时解析一次 full-bundle 门控 (验签 v1 wire => Watch,
        /// 其余一律 Legacy 保留旧通道)。
        /// </summary>
        private void ResolveWatchBundleMode()
        {
            _bundleMode = WatchV1BundleGate.ResolveConsumerMode(WatchCacheReader());
        }

        /// <summary>
        /// Task 13: 发布本 Overlay 的 Watch 消费者 capability marker (供 Service 侧 bundle
        /// 门控读取; 旧版 Overlay 永远不写)。幂等尽力而为。
        /// </summary>
        private void PublishWatchConsumerCapability()
        {
            try
            {
                string dir = AppDomain.CurrentDomain.BaseDirectory;
                dir = Path.Combine(dir, "audit");
                WatchV1ConsumerCapability.WriteMarker(dir, WatchV1ConsumerCapability.OverlayComponent);
            }
            catch { }
        }
        // FIX-B B-1: 全屏帧缓冲复用 + 周期位图(tile)缓存 + 渲染签名短路
        private Bitmap _frameBitmap = null;              // 全屏 ARGB 帧缓冲, 尺寸变化才重建
        private Bitmap _periodBitmap = null;             // 一个周期的平铺位图 (spacingX × 2*spacingY, 可能含超采样)
        private string _periodSig = "";                  // 周期位图渲染签名
        private int _periodScale = 1;                    // v3.0: 周期位图超采样倍数 (≤13px 字体取 3)
        private string _candidateRenderSig = "";
        private Rectangle _candidateRenderBounds = Rectangle.Empty;
        private TopologySnapshot _candidateTopology = null;
        private string _presentedRenderSig = "";
        private Rectangle _presentedRenderBounds = Rectangle.Empty;
        private TopologySnapshot _presentedTopology = null;
        private RectangleF _stampContentBox = RectangleF.Empty; // 单块文字内容(含描边/旋转)包围盒
        private List<WmBorder> _wmBorders = null;   // v3.0.11.1: HTML 表格边框 (含粗度/颜色; 块坐标系, 与 wl 同帧; 旧管线为 null)
        private List<WmCellBg> _wmCellBgs = null;   // v3.0.11.1: HTML 单元格背景矩形 (块坐标系, 与 wl 同帧; 旧管线为 null)
        private const long MaxPeriodPixels = 4000000;    // 周期位图像素上限 (≈16MB), 超出回退矢量绘制
        private IFrameSurfaceFactory _frameSurfaceFactory = null;
        private ILayeredFramePresenter _layeredFramePresenter = null;
        private TopologySnapshot _renderTopologyOverride = null;
        private bool _renderTopologyOverrideSet = false;
        private readonly RenderOperationStats _renderOperationStats = new RenderOperationStats();
        private readonly PeriodVariantCache _periodVariantCache = new PeriodVariantCache();
        private int _multiMonitorComposeCount = 0;
        private readonly List<string> _frameDiagnosticLog = new List<string>();
        private int _watermarkRefreshMs = 1000;
        private IRenderClock _renderClock;
        private RenderDutyScheduler _renderDutyScheduler;
        private RenderDiagnosticSnapshot _renderDiagnosticSnapshot;
        private IRenderDiagnostics _renderDiagnostics;
        private readonly object _renderDirtySync = new object();
        private bool _redrawInvokePending;
        private bool _topologyUpdatePending;
        // FIX-B B-3 (OVL-08): WDA 调用去重 —— 已应用状态 + 失败 30s 退避
        private string _wdaAppliedPolicy = "";           // ""=未知 / "block" / "none"
        private DateTime _wdaRetryAt = DateTime.MinValue;

        // ── FIX-C (现场 Win7 偶发"应用程序无响应") ────────────────────────────
        // 1) 网络信息改后台线程刷新, UI 只读缓存; 2) 工作集回收移出 UI 线程;
        // 3) UI 看门狗: 心跳 >3s 记日志, >4.2s 主动退出, 早于 Windows 5s 的"未响应"判定,
        //    由 Guard/Service 2s 内复活, 用户不再看到卡死窗口; 4) 抑制 WER 弹窗。
        private System.Windows.Forms.Timer _uiBeatTimer;
        private static long _uiHeartbeatTicks = 0;                 // UI 线程心跳 (DateTime.Ticks, Interlocked)
        private static string _uiLastOperation = "startup";        // 最后进入的 UI 操作, 卡死时定位
        private static readonly object _uiWatchLock = new object();
        private static volatile bool _uiWatchdogStop = false;
        private static long _uiWatchdogArmedTicks = 0;             // 首次 ULW 成功呈现后开始计时; 0=未武装
        private static long _uiWatchdogStartupTicks = 0;           // OnLoad 起点: 30s 无首次呈现则强制武装
        private static long _uiWatchdogSuppressUntilTicks = 0;     // 睡眠唤醒/切会话宽限
        private static int _uiHangLogged = 0;                      // 一次卡死只写一条详细日志
        private static int _uiWatchdogStarted = 0;
        private static int _uiThreadId = 0;                       // 创建窗体/消息泵的 UI 线程 id
        private static volatile bool _uiSessionLocked = false;    // 锁屏/断开会话期间不判卡死
        private static int _trimInFlight = 0;                      // 工作集回收在途
        private static DateTime _lastTrimQueuedAt = DateTime.MinValue;
        private static int _netRefreshInFlight = 0;                // 网络信息后台刷新在途
        private static DateTime _netNextRefreshTry = DateTime.MinValue;
        private const int NetworkCacheSeconds = 300;               // IP/MAC 缓存 5 分钟
        private const double HangLogSeconds = 3.0;                 // 卡死 3s 写 overlay_error.log
        private const double HangExitSeconds = 4.2;                // 卡死 4.2s 主动退出 (Windows 5s 弹窗)
        private static DateTime _lastSlowRedrawLog = DateTime.MinValue;

        // v2.17: XP compatibility - Windows XP has no "Microsoft YaHei" installed and
        // GDI+ silently substitutes an arbitrary default when the family is missing
        // (Chinese glyphs can degrade to boxes). We probe the installed font list once
        // per preference value and fall back YaHei -> SimHei -> SimSun, so the
        // watermark always renders real glyphs on every OS / locale.
        private static string _fontPrefCached = "\u0001";
        private static string _fontResolvedCached = "SimSun";
        // v3.0.11: HTML 多字体 run 会交替切换 family, 单槽缓存每换一次都要重枚举已装字体;
        // 加一个小字典 (≤16 项, 溢出清空) 消除多字体模板下的重复枚举开销。结果与原逻辑一致。
        private static Dictionary<string, string> _fontResolveCache = new Dictionary<string, string>();

        private static string ResolveFontFamily(string preferred)
        {
            try
            {
                string pref = string.IsNullOrEmpty(preferred) ? "Microsoft YaHei" : preferred;
                if (pref == _fontPrefCached) return _fontResolvedCached;
                string cachedHit = null;
                lock (_fontResolveCache)
                {
                    string hit;
                    if (_fontResolveCache.TryGetValue(pref, out hit)) cachedHit = hit;
                }
                if (cachedHit != null) return cachedHit;
                string[] candidates = new string[] { pref, "Microsoft YaHei", "微软雅黑", "SimHei", "黑体", "SimSun", "宋体" };
                string pick = null;
                try
                {
                    using (System.Drawing.Text.InstalledFontCollection ifc = new System.Drawing.Text.InstalledFontCollection())
                    {
                        foreach (string cand in candidates)
                        {
                            if (string.IsNullOrEmpty(cand)) continue;
                            foreach (System.Drawing.FontFamily ff in ifc.Families)
                            {
                                if (string.Equals(ff.Name, cand, StringComparison.OrdinalIgnoreCase)) { pick = cand; break; }
                            }
                            if (pick != null) break;
                        }
                    }
                }
                catch { }
                if (pick == null) pick = System.Drawing.FontFamily.GenericSansSerif.Name;
                _fontPrefCached = pref;
                _fontResolvedCached = pick;
                lock (_fontResolveCache)
                {
                    if (_fontResolveCache.Count >= 16) _fontResolveCache.Clear();
                    _fontResolveCache[pref] = pick;
                }
                return pick;
            }
            catch { return "SimSun"; }
        }

        private void InitializeRenderScheduling(bool writeAuditLogs)
        {
            _renderClock = new SystemRenderClock();
            _renderDutyScheduler = new RenderDutyScheduler(_renderClock);
            _renderDiagnosticSnapshot = new RenderDiagnosticSnapshot();
            if (writeAuditLogs)
            {
                _renderDiagnostics = new RateLimitedRenderDiagnostics(_renderClock,
                    delegate(string message) { AppendAuditLog("overlay_error.log", message); });
            }
        }

        private WatermarkForm(TopologySnapshot topology, IFrameSurfaceFactory frameFactory,
            ILayeredFramePresenter presenter)
        {
            InitializeRenderScheduling(false);
            _monitorBucketCache = new MonitorBucketCache();
            _renderTopologyOverride = topology;
            _renderTopologyOverrideSet = true;
            _frameSurfaceFactory = frameFactory;
            _layeredFramePresenter = presenter;
        }

        internal static WatermarkForm CreateRenderingTestInstance(
            TopologySnapshot topology, IFrameSurfaceFactory frameFactory,
            ILayeredFramePresenter presenter)
        {
            if (frameFactory == null) throw new ArgumentNullException("frameFactory");
            if (presenter == null) throw new ArgumentNullException("presenter");
            return new WatermarkForm(topology, frameFactory, presenter)
            {
                HklmPolicyTextOverride = delegate { return ""; },
                StyleSnapshotTextOverride = delegate { return ""; }
            };
        }

        // 办公优先 Task 3: 生产构造与真实窗体回归共用的采样绑定 —— 同步注入 worker 并把
        // _monitorBucketCache 指向 worker.Cache。窗体重绘只订阅轮级 RoundBucketChanged
        // (整轮最多一次, 携带最后变化屏 key), 不再由逐屏 BucketChanged 直接请求重绘。
        internal void AttachMonitorSamplingWorker(MonitorSamplingWorker worker)
        {
            if (worker == null) throw new ArgumentNullException("worker");
            _monitorSamplingWorker = worker;
            _monitorBucketCache = worker.Cache;
            worker.SampleCommitted += delegate(MonitorKey key, int luminance, MonitorSampleGrid grid)
            {
                // The global value remains only the legacy single-monitor input. Multi-monitor
                // watermark buckets live exclusively in MonitorBucketCache.
                TopologySnapshot topology = _topologyTracker.Current;
                if (topology != null && topology.Monitors.Count == 1 && topology.Monitors[0].Equals(key))
                    _bgLuminance = luminance;
            };
            worker.RoundBucketChanged += delegate(MonitorKey key)
            {
                RequestImmediateRedraw(RenderDirtyReason.BucketChanged);
            };
        }

        private void RequestImmediateRedraw(RenderDirtyReason reason)
        {
            _renderDutyScheduler.MarkDirty(reason);
            lock (_renderDirtySync)
            {
                if (reason == RenderDirtyReason.Topology) _topologyUpdatePending = true;
                if (_redrawInvokePending || !this.IsHandleCreated) return;
                _redrawInvokePending = true;
            }
            try
            {
                if (this.InvokeRequired) this.BeginInvoke((MethodInvoker)DrainImmediateRedraw);
                else DrainImmediateRedraw();
            }
            catch
            {
                lock (_renderDirtySync) { _redrawInvokePending = false; }
            }
        }

        private void DrainImmediateRedraw()
        {
            bool updateTopology;
            lock (_renderDirtySync)
            {
                _redrawInvokePending = false;
                updateTopology = _topologyUpdatePending;
                _topologyUpdatePending = false;
            }
            TopologySnapshot previousTopology = null;
            if (updateTopology)
            {
                previousTopology = _topologyTracker.Current;
                UpdateVirtualScreenBounds();
            }
            if (_contentRefreshTimer != null && _contentRefreshTimer.Interval != _watermarkRefreshMs)
                _contentRefreshTimer.Interval = _watermarkRefreshMs;
            bool redraw = _renderDutyScheduler.ConsumeImmediateRedraw();
            if (updateTopology && !Object.ReferenceEquals(previousTopology, _topologyTracker.Current)) redraw = true;
            if (redraw) SafeRedrawLayeredWatermark();
        }

        public WatermarkForm()
        {
            InitializeRenderScheduling(true);
            _monitorSamplingWorker = new MonitorSamplingWorker(new GdiMonitorPixelSampler(), CurrentSamplingSnapshot,
                _renderDiagnostics, _renderDiagnosticSnapshot);
            AttachMonitorSamplingWorker(_monitorSamplingWorker);
            _samplingCoordinator = new BackgroundSamplingCoordinator(_monitorSamplingWorker,
                new GdiMonitorPixelSampler(), CurrentSamplingSnapshot,
                delegate { return _adaptiveColor; }, delegate { return _badgeBgR < 0; },
                delegate(int luminance) { _bgLuminance = luminance; });

            // 0. 开启高 DPI 感知 (Windows 7/8/10/11 通用，防止 125%/150% 缩放导致虚拟全屏像素错位)
            try { SetProcessDPIAware(); } catch { }

            // FIX-C: 先启动 UI 卡死看门狗 (OnLoad 前只观察/不武装), 并预热 IP/MAC 后台缓存
            _uiThreadId = Thread.CurrentThread.ManagedThreadId;
            StartUiWatchdog();
            QueueNetworkInfoRefresh();

            // 1. 窗口基础样式: 无边框、全屏透明、置顶、无焦点
            this.FormBorderStyle = FormBorderStyle.None;
            this.ShowInTaskbar = false;
            this.TopMost = true;
            this.StartPosition = FormStartPosition.Manual;

            // 2. 覆盖当前所有外接显示器 (多屏幕虚拟全屏)
            UpdateVirtualScreenBounds();

            // 3. 监听系统屏幕分辨率变更及插拔显示器事件 (多显示器/投影仪自适应)
            try
            {
                // v2.26: SystemEvents 在自己的线程触发, 直接 SetBounds/UpdateLayeredWindow
                //        不是线程安全的; 统一切回 UI 线程, 避免插投影仪/RDP 时卡死。
                SystemEvents.DisplaySettingsChanged += delegate { OnDisplaySettingsChanged(); };
            }
            catch { }

            // FIX-C: 睡眠唤醒/解锁时给看门狗 30s 宽限, 防止系统挂起期间被误判为 UI 卡死
            try
            {
                SystemEvents.PowerModeChanged += delegate(object s, PowerModeChangedEventArgs e)
                {
                    if (e.Mode == PowerModes.Resume)
                    {
                        Interlocked.Exchange(ref _uiWatchdogSuppressUntilTicks, DateTime.Now.Ticks + 30L * TimeSpan.TicksPerSecond);
                        BeatUi("resume");
                    }
                };
                SystemEvents.SessionSwitch += delegate(object s, SessionSwitchEventArgs e)
                {
                    if (e.Reason == SessionSwitchReason.SessionUnlock)
                    {
                        PublishSessionState(true);
                        Interlocked.Exchange(ref _uiWatchdogSuppressUntilTicks, DateTime.Now.Ticks + 15L * TimeSpan.TicksPerSecond);
                        BeatUi("unlock");
                    }
                    else if (e.Reason == SessionSwitchReason.SessionLock ||
                             e.Reason == SessionSwitchReason.ConsoleDisconnect ||
                             e.Reason == SessionSwitchReason.RemoteDisconnect)
                    {
                        // 锁屏/RDP 断开时桌面线程可能长时间不泵消息, 看门狗不得误杀
                        PublishSessionState(false);
                        BeatUi("session-locked");
                    }
                    else if (e.Reason == SessionSwitchReason.ConsoleConnect ||
                             e.Reason == SessionSwitchReason.RemoteConnect)
                    {
                        PublishSessionState(true);
                        Interlocked.Exchange(ref _uiWatchdogSuppressUntilTicks, DateTime.Now.Ticks + 15L * TimeSpan.TicksPerSecond);
                        BeatUi("session-connected");
                    }
                };
            }
            catch { }

            // 4. 读取本地 server_config.txt 配置 + 服务端策略持久化缓存 (断网容灾)
            LoadServerConfig();

            // 4a. v3.5 Task 13 (Watch v1): 发布本 Overlay 的 capability marker; Watch 模式启动
            //     本地签名缓存消费线程 (事件提示 + 2 秒轮询, 驱动 UI 线程重绘)。Legacy 模式
            //     不启动该线程 —— 策略继续由心跳响应驱动 (v2.16 行为不变)。
            PublishWatchConsumerCapability();
            if (_bundleMode == WatchV1BundleMode.Watch) StartWatchCacheLoop();

            // 4b. 由守护看门狗复活拉起时, 首个心跳上报 tamperEvent (服务端控制台告警)
            try
            {
                string[] bootArgs = Environment.GetCommandLineArgs();
                if (bootArgs != null)
                {
                    foreach (string a in bootArgs)
                    {
                        if (!string.IsNullOrEmpty(a) && a.ToLower().IndexOf("respawn") >= 0) { _respawned = true; break; }
                    }
                }
            }
            catch { }

            // 4c. v2.26: 取消 TCP 长连。5000 台每台一条阻塞长连会占满服务端线程池,
            //     且服务端首包是全网默认配置, 会把定向策略冲掉; 改由心跳 (≤6s) 拉取
            //     该终端自己的有效策略。这里只保留后台采样线程。
            try
            {
                Thread sampleThread = new Thread(delegate()
                {
                    while (true)
                    {
                        try { _samplingCoordinator.RunOnce(); } catch { }
                        // Task 4 + 办公优先 Task 2: 采样周期按档位读取 (fast=2000 / smart=可配置, 默认
                        // 6000 / eco=10000); 档位/间隔切换只改这一处间隔, 线程/优先级/worker/缓存都不动。
                        // 背景亮度是慢变量。
                        int interval = _adaptiveSamplingIntervalMs;
                        if (interval < 500) interval = 500;
                        try { Thread.Sleep(interval); } catch { Thread.Sleep(interval); }
                    }
                });
                sampleThread.IsBackground = true;
                sampleThread.Name = "NetGuardBgSample";
                // FIX-B B-2: 采样线程降为低优先级, 不跟办公机前台应用抢 CPU
                try { sampleThread.Priority = ThreadPriority.BelowNormal; } catch { }
                sampleThread.Start();
            }
            catch { }

            // 5. 内容刷新、截图保护与 ULW 重试使用彼此独立的定时职责。
            _contentRefreshTimer = new System.Windows.Forms.Timer();
            _contentRefreshTimer.Interval = _watermarkRefreshMs;
            _contentRefreshTimer.Tick += delegate(object s, EventArgs e)
            {
                BeatUi("content-refresh");
                if (_renderDutyScheduler.ConsumeContentTick()) SafeRedrawLayeredWatermark();
            };
            _contentRefreshTimer.Start();

            _wdaEnforcementTimer = new System.Windows.Forms.Timer();
            _wdaEnforcementTimer.Interval = 1000;
            _wdaEnforcementTimer.Tick += delegate(object s, EventArgs e)
            {
                BeatUi("screenshot");
                EnforceScreenshotPolicy();
            };
            _wdaEnforcementTimer.Start();

            _ulwRetryTimer = new System.Windows.Forms.Timer();
            _ulwRetryTimer.Interval = 1000;
            _ulwRetryTimer.Tick += delegate(object s, EventArgs e)
            {
                BeatUi("ulw-retry");
                if (_renderDutyScheduler.ConsumeUlwRetry()) SafeRedrawLayeredWatermark();
            };

            // 6. 极速置顶守护定时器 (300ms 快速巡检，对抗任务管理器、CAD、全屏播放器置顶抢占)
            _topmostGuardTimer = new System.Windows.Forms.Timer();
            _topmostGuardTimer.Interval = 300;
            _topmostGuardTimer.Tick += delegate(object s, EventArgs e)
            {
                BeatUi("topmost");
                EnforceTopMost();
            };
            _topmostGuardTimer.Start();

            // 7. 定时向内网服务端异步上报心跳 (4500ms~6000ms 动态抖动，消除 5000+ 终端惊群效应)
            Random rnd = new Random();
            _heartbeatTimer = new System.Windows.Forms.Timer();
            _heartbeatTimer.Interval = 4500 + rnd.Next(0, 1500);
            _heartbeatTimer.Tick += delegate(object s, EventArgs e)
            {
                _heartbeatTimer.Interval = 4500 + rnd.Next(0, 1500);
                BeatUi("heartbeat");
                // v2.25 空闲兜底: 工作集偏高时回收一次; FIX-C 移到线程池, 不在 UI 线程做 SetProcessWorkingSetSize
                QueueWorkingSetTrim(60 + CachedFrameMB());
                AsyncSyncWithServer();
            };
            _heartbeatTimer.Start();

            // 7b. Task 12 (spec 9.3): 审计上传独立调度线程 —— 有且仅有一个后台线程,
            //     不挂在心跳成功上 (心跳失败不冻结审计, 审计失败不阻塞心跳),
            //     队列非空最多 AuditQueuePollMs 触发一次, 失败按 5→300s 指数退避。
            StartAuditUploadScheduler();

            // FIX-C: 500ms UI 心跳; 只做 Interlocked, 几乎零开销
            _uiBeatTimer = new System.Windows.Forms.Timer();
            _uiBeatTimer.Interval = 500;
            _uiBeatTimer.Tick += delegate(object s, EventArgs e)
            {
                BeatUi("beat");
            };
            _uiBeatTimer.Start();

            // 标语悬停隐藏巡检: 200ms 轮询 GetCursorPos (鼠标穿透窗口收不到鼠标消息); 与重绘
            // 同在 UI 线程, GetCursorPos 为微秒级调用, tick 保持轻量。
            _badgeHoverTimer = new System.Windows.Forms.Timer();
            _badgeHoverTimer.Interval = 200;
            _badgeHoverTimer.Tick += delegate(object s, EventArgs e)
            {
                BeatUi("badge-hover");
                // v3.0.13: 悬停行为由 EffectiveHoverAction() 单一裁决:
                //   none = 不判定/不翻转/不重绘 (tick 检测到进出也保持静止);
                //   hide/move = 照常翻转每屏悬停态并重绘。
                // _badgeHideOnHover 不再门控本 tick (旧策略回退语义由 EffectiveHoverAction 内部消化)。
                if (EffectiveHoverAction() == "none" || _badgeRectCache == null || _badgeRectCache.Count == 0)
                {
                    // none 模式或无标语区域: 任一屏仍处悬停态则全部复位并恢复显示 (hide/move 热切 none 的收尾)
                    bool anyHidden = false;
                    if (_badgeHoverHiddenPer != null)
                    {
                        for (int bi = 0; bi < _badgeHoverHiddenPer.Count; bi++)
                        {
                            if (_badgeHoverHiddenPer[bi]) { anyHidden = true; break; }
                        }
                    }
                    if (!anyHidden)
                    {
                        foreach (bool hidden in _badgeHoverByMonitorKey.Values)
                        {
                            if (hidden) { anyHidden = true; break; }
                        }
                    }
                    if (anyHidden)
                    {
                        List<MonitorKey> keys = new List<MonitorKey>(_badgeHoverByMonitorKey.Keys);
                        for (int ki = 0; ki < keys.Count; ki++) _badgeHoverByMonitorKey[keys[ki]] = false;
                        if (_badgeHoverHiddenPer != null)
                            for (int bi = 0; bi < _badgeHoverHiddenPer.Count; bi++) _badgeHoverHiddenPer[bi] = false;
                        RequestImmediateRedraw(RenderDirtyReason.Hover);
                    }
                    return;
                }
                // GetCursorPos 返回绝对屏幕坐标 (多屏可为负), 标语缓存 rect 为位图本地坐标
                // (原点=虚拟屏左上角), 相减换算; 失败按"不在区域内"处理。
                bool changed = false;
                try
                {
                    POINT pt = new POINT(0, 0);
                    if (GetCursorPos(ref pt))
                    {
                        TopologySnapshot topology = _topologyTracker.Current;
                        Rectangle vs = topology == null ? SystemInformation.VirtualScreen : topology.VirtualBounds;
                        int lx = pt.x - vs.X, ly = pt.y - vs.Y;
                        if (_badgeMonitorKeyCache != null)
                        {
                            // 只按稳定 key 更新所属显示器; 枚举重排不会搬动其他显示器的悬停态。
                            for (int ki = 0; ki < _badgeMonitorKeyCache.Count; ki++)
                            {
                                MonitorKey key = _badgeMonitorKeyCache[ki];
                                Rectangle rect;
                                if (!_badgeRectByMonitorKey.TryGetValue(key, out rect)) continue;
                                bool hidden;
                                if (!_badgeHoverByMonitorKey.TryGetValue(key, out hidden)) hidden = false;
                                bool inside = rect.Contains(lx, ly);
                                if (inside != hidden)
                                {
                                    _badgeHoverByMonitorKey[key] = inside;
                                    changed = true;
                                }
                            }
                        }
                        else
                        {
                            // badge_per_monitor=false 保留旧版虚拟屏单份语义; index 0 不代表显示器身份。
                            if (_badgeHoverHiddenPer == null || _badgeHoverHiddenPer.Count != 1)
                                _badgeHoverHiddenPer = new List<bool>(new bool[] { false });
                            bool inside = _badgeRectCache[0].Contains(lx, ly);
                            if (inside != _badgeHoverHiddenPer[0])
                            {
                                _badgeHoverHiddenPer[0] = inside;
                                changed = true;
                            }
                        }
                    }
                }
                catch { }
                if (changed)
                {
                    SyncBadgeHoverProjection(_badgeMonitorKeyCache);
                    RequestImmediateRedraw(RenderDirtyReason.Hover);
                }
            };
            _badgeHoverTimer.Start();

            // 启动时小幅抖动延迟异步上报 (0~1000ms)，打散开机瞬时峰值
            ThreadPool.QueueUserWorkItem(delegate
            {
                Thread.Sleep(rnd.Next(100, 1000));
                AsyncSyncWithServer();
            });
        }

        private SamplingSnapshot CurrentSamplingSnapshot()
        {
            AffinitySessionSnapshot affinity = _affinitySessionTracker.Snapshot();
            return new SamplingSnapshot(_topologyTracker.Current, new AffinitySessionSnapshot(
                affinity.Epoch, affinity.Interactive, affinity.ActualAffinity, _screenshotPolicy));
        }

        private void PublishSessionState(bool interactive)
        {
            try
            {
                // Preserve the watchdog's immediate lock view, but publish sampling epochs on UI.
                _uiSessionLocked = !interactive;
                if (Thread.CurrentThread.ManagedThreadId != _uiThreadId)
                {
                    if (!this.IsHandleCreated) return;
                    this.BeginInvoke((MethodInvoker)delegate { _affinitySessionTracker.OnSessionChanged(interactive); });
                    return;
                }
                _affinitySessionTracker.OnSessionChanged(interactive);
            }
            catch { }
        }

        /// <summary>v2.26: 显示器/会话变化统一回 UI 线程处理, 避免跨线程 SetBounds/UpdateLayeredWindow。</summary>
        private void OnDisplaySettingsChanged()
        {
            RequestImmediateRedraw(RenderDirtyReason.Topology);
        }

        private TopologySnapshot PublishTopology()
        {
            List<MonitorKey> monitors = new List<MonitorKey>();
            Screen[] screens = Screen.AllScreens;
            for (int i = 0; i < screens.Length; i++) monitors.Add(new MonitorKey(screens[i].DeviceName, screens[i].Bounds));
            TopologySnapshot topology = _topologyTracker.Publish(monitors);
            if (topology == null) return null;

            _monitorBucketCache.Prune(topology);
            HashSet<MonitorKey> present = new HashSet<MonitorKey>();
            for (int i = 0; i < topology.Monitors.Count; i++) present.Add(topology.Monitors[i]);
            List<MonitorKey> removed = null;
            foreach (MonitorKey key in _badgeHoverByMonitorKey.Keys)
            {
                if (present.Contains(key)) continue;
                if (removed == null) removed = new List<MonitorKey>();
                removed.Add(key);
            }
            if (removed != null)
                for (int i = 0; i < removed.Count; i++) _badgeHoverByMonitorKey.Remove(removed[i]);
            removed = null;
            foreach (MonitorKey key in _badgeRectByMonitorKey.Keys)
            {
                if (present.Contains(key)) continue;
                if (removed == null) removed = new List<MonitorKey>();
                removed.Add(key);
            }
            if (removed != null)
                for (int i = 0; i < removed.Count; i++) _badgeRectByMonitorKey.Remove(removed[i]);
            return topology;
        }

        private void UpdateVirtualScreenBounds()
        {
            try
            {
                TopologySnapshot topology = PublishTopology();
                Rectangle bounds = topology == null ? SystemInformation.VirtualScreen : topology.VirtualBounds;
                if (bounds.Width > 0 && bounds.Height > 0)
                {
                    this.SetBounds(bounds.X, bounds.Y, bounds.Width, bounds.Height);
                }
            }
            catch { }
        }

        private void EnforceTopMost()
        {
            try
            {
                BeatUi("topmost");
                // Win+D "显示桌面" 会把全屏覆盖窗最小化 —— 守护巡检立即还原并重新钉在顶层
                if (this.WindowState == FormWindowState.Minimized)
                {
                    this.WindowState = FormWindowState.Normal;
                    UpdateVirtualScreenBounds();
                    RequestImmediateRedraw(RenderDirtyReason.Topology);
                }
                SetWindowPos(this.Handle, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
            }
            catch { }
        }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                // 关键: 赋予强制置顶、鼠标穿透、分层透明、无任务栏、无焦点特性
                cp.ExStyle |= (WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
                return cp;
            }
        }

        /// <summary>
        /// 核心消息循环拦截: 当任意第三方软件试图抢占置顶或修改本窗体 Z-Order 时，
        /// 强制锁定 hwndInsertAfter 为 HWND_TOPMOST，确保永不被压入下层。
        /// </summary>
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_WINDOWPOSCHANGING)
            {
                try
                {
                    WINDOWPOS wp = (WINDOWPOS)Marshal.PtrToStructure(m.LParam, typeof(WINDOWPOS));
                    wp.hwndInsertAfter = HWND_TOPMOST;
                    wp.flags &= ~(uint)0x0004; // 确保不被移除 TOPMOST 标志
                    Marshal.StructureToPtr(wp, m.LParam, true);
                }
                catch { }
            }
            else if (m.Msg == WM_ACTIVATEAPP || m.Msg == WM_DISPLAYCHANGE)
            {
                BeatUi("wndproc");
                EnforceTopMost();
            }

            base.WndProc(ref m);
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);

            // OnLoad only records the startup origin. The first successful ULW present arms
            // the watchdog; a 30s no-present cap still catches a genuine startup hang later.
            Interlocked.Exchange(ref _uiWatchdogStartupTicks, DateTime.Now.Ticks);
            BeatUi("loaded");

            // Prime real pixels only while the loaded policy permits an actually unprotected window.
            // A block startup keeps the explicit per-monitor fallback and never weakens WDA.
            _affinitySessionTracker.OnSessionChanged(!_uiSessionLocked);
            if (_screenshotPolicy != "block" && !_wdaBlocked && _wdaAppliedPolicy.Length == 0)
            {
                _affinitySessionTracker.OnAffinityApplied(DisplayAffinityState.NonBlock);
                try { _samplingCoordinator.RunOnce(); } catch { }
            }

            // v2.7: 按服务端截图管控策略启用/解除硬件级防截屏 (block=捕获变黑, 其余=截图自带水印)
            EnforceScreenshotPolicy();

            EnforceTopMost();
            RequestImmediateRedraw(RenderDirtyReason.Startup);
            StartGuardWatchdog();
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            // FIX-C: 退出前停掉所有定时器/看门狗, 避免进程退出阶段误判
            _uiWatchdogStop = true;
            try { if (_uiBeatTimer != null) _uiBeatTimer.Stop(); } catch { }
            try { if (_contentRefreshTimer != null) _contentRefreshTimer.Stop(); } catch { }
            try { if (_wdaEnforcementTimer != null) _wdaEnforcementTimer.Stop(); } catch { }
            try { if (_ulwRetryTimer != null) _ulwRetryTimer.Stop(); } catch { }
            try { if (_topmostGuardTimer != null) _topmostGuardTimer.Stop(); } catch { }
            try { if (_heartbeatTimer != null) _heartbeatTimer.Stop(); } catch { }
            try { if (_badgeHoverTimer != null) _badgeHoverTimer.Stop(); } catch { }
            try { if (_samplingCoordinator != null) _samplingCoordinator.Dispose(); } catch { }
            base.OnFormClosed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { if (_periodVariantCache != null) _periodVariantCache.Dispose(); } catch { }
                try { if (_periodBitmap != null) _periodBitmap.Dispose(); } catch { }
                _periodBitmap = null;
                try { if (_frameBitmap != null) _frameBitmap.Dispose(); } catch { }
                _frameBitmap = null;
            }
            base.Dispose(disposing);
        }

        /// <summary>
        /// v2.7 反向看门狗: Guard 进程被终止后 2 秒内静默拉起, 与 Guard 形成
        /// 互为守护闭环; SYSTEM 服务层再守护两者, 普通用户无法从任务管理器
        /// 杀出持久缺口。
        /// </summary>
        private void StartGuardWatchdog()
        {
            System.Threading.Thread t = new System.Threading.Thread(new System.Threading.ThreadStart(delegate()
            {
                // v2.20: Guard 名字从构建期烧入的配置取, 支持改名部署 (缺省回退原名)
                string guardName = "WatermarkGuard.exe";
                string guardProc = "WatermarkGuard";
                try { if (!string.IsNullOrEmpty(BakedConfig.GuardExe)) guardName = BakedConfig.GuardExe; } catch { }
                try { if (!string.IsNullOrEmpty(BakedConfig.GuardProc)) guardProc = BakedConfig.GuardProc; } catch { }
                string guardPath = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, guardName);
                while (true)
                {
                    try
                    {
                        if (System.IO.File.Exists(guardPath))
                        {
                            // v2.18: 按完整路径校验, 同名空壳进程不再能骗过反向看门狗
                            bool running = false;
                            string want = null;
                            try { want = System.IO.Path.GetFullPath(guardPath); } catch { }
                            System.Diagnostics.Process[] procs = System.Diagnostics.Process.GetProcessesByName(guardProc);
                            for (int i = 0; i < procs.Length; i++)
                            {
                                try
                                {
                                    bool pathOk = true;
                                    if (want != null)
                                    {
                                        try
                                        {
                                            string actual = procs[i].MainModule == null ? null : procs[i].MainModule.FileName;
                                            if (!string.IsNullOrEmpty(actual))
                                                pathOk = string.Equals(System.IO.Path.GetFullPath(actual), want, StringComparison.OrdinalIgnoreCase);
                                        }
                                        catch { }
                                    }
                                    if (pathOk) { running = true; break; }
                                }
                                catch { }
                                finally { try { procs[i].Dispose(); } catch { } }
                            }
                            if (!running)
                            {
                                System.Diagnostics.ProcessStartInfo pi = new System.Diagnostics.ProcessStartInfo(guardPath);
                                pi.UseShellExecute = false;
                                pi.CreateNoWindow = true;
                                pi.WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden;
                                System.Diagnostics.Process.Start(pi);
                            }
                        }
                    }
                    catch { }
                    System.Threading.Thread.Sleep(2000);
                }
            }));
            t.IsBackground = true;
            t.Start();
        }

        private string _lastAppliedStyleBaselineKv = null;   // separate from every Watch cacheSeq/rev fence

        private string CurrentStyleEndpoint()
        {
            return (_serverIp ?? "") + ":" + _serverPort.ToString(CultureInfo.InvariantCulture);
        }

        private string ComposeStyleIfBaseline(string kv)
        {
            if (StyleSnapshotTextOverride != null)
            {
                string raw;
                try { raw = StyleSnapshotTextOverride(); } catch { return kv; }
                return WatchV1StyleSnapshot.ComposeIfBaseline(kv, raw, CurrentStyleEndpoint());
            }
            return WatchV1StyleSnapshot.ComposeIfBaseline(kv, CurrentStyleEndpoint());
        }

        /// <summary>
        /// True only for the exact frozen SafeBaseline KV (bare, or the trusted legacy
        /// form with its single trailing #hmac= line). Mirrors the shared composer's
        /// IsExactBaseline so a real trusted KV is never mistaken for a baseline.
        /// </summary>
        private static bool IsExactBaselinePolicyText(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            string normalized = text.Replace("\r\n", "\n");
            if (normalized.IndexOf('\r') >= 0) return false;
            if (string.Equals(normalized, WatchV1SafeBaseline.KvText, StringComparison.Ordinal)) return true;
            int hmac = normalized.LastIndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal);
            return hmac > 0
                && normalized.Substring(0, hmac) == WatchV1SafeBaseline.KvText
                && normalized.IndexOf(WatchV1PolicyCacheWire.HmacLinePrefix, StringComparison.Ordinal) == hmac
                && normalized[normalized.Length - 1] != '\n';
        }

        private void ApplyVerifiedPolicyText(string text)
        {
            string composed = ComposeStyleIfBaseline(text);
            // The style dedupe fence describes ONLY the last applied composed SafeBaseline.
            // A real HMAC-trusted KV (legacy-wire fallback, HKLM poll or startup) must
            // invalidate it; otherwise the next pending/revoked/identity-mismatched wire
            // with an unchanged cacheSeq would skip the SafeBaseline reset and leave the
            // previous policy (including its identity/rev/hash) applied and reported.
            // No cacheSeq/rev/interactive/identity fence is touched here.
            _lastAppliedStyleBaselineKv = IsExactBaselinePolicyText(text) ? composed : null;
            ApplyPolicyKeyValueLines(composed.Replace("\r\n", "\n").Split('\n'));
        }

        internal void ApplyStyleContinuityBaseline()
        {
            // A real signed policy (including a ready first-frame wire) always outranks style.
            if (_appliedRev != 0 || !string.IsNullOrEmpty(_appliedHash)) return;
            string composed = ComposeStyleIfBaseline(WatchV1SafeBaseline.KvText);
            if (composed == WatchV1SafeBaseline.KvText || composed == _lastAppliedStyleBaselineKv) return;
            string canonicalStyleOnly = composed.Substring(WatchV1SafeBaseline.KvText.Length);
            ApplyPolicyKeyValueLines(canonicalStyleOnly.Split('\n'));
            _lastAppliedStyleBaselineKv = composed;
        }

        /// <summary>
        /// v2.7 配置装载优先级: server_config.txt (安装基线) → policy_cache.txt (服务端最后一次下发的持久化)。
        /// 彻底修复"服务器端数值没有存入本地、重启后回退默认"的问题。
        /// </summary>
        private void LoadServerConfig()
        {
            try
            {
                // v2.16k: 审计队列写入 audit 子目录 (install.cmd 已授权 Users 可写)
                try
                {
                    string auditDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit");
                    if (!Directory.Exists(auditDir)) Directory.CreateDirectory(auditDir);
                }
                catch { }
                _auditQueuePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit\\audit_queue.jsonl");
            }
            catch { }
            // v2.14: 构建期固化参数 (build_all.bat Step 0 编译进 exe) 作为最低基线。
            // v2.15: 所有本地策略文件必须携带 HMAC-SHA256 签名 (密钥编译进 exe),
            //        无签名/验签失败一律删除并上报 tamperEvent —— 员工手改透明度/模板
            //        不再生效。HKLM 注册表副本由 SYSTEM 服务验证提升, 普通用户只读,
            //        作为最高优先可信源兜底 (文件被删/被改均无法绕过)。
            ApplyBakedConfig();
            // v2.16: 策略文件彻底退役 —— 遗留 policy_cache.txt / server_config.txt 发现即删,
            // 唯一持久层为 HKLM\\SOFTWARE\\NetGuard\\PolicyCache (SYSTEM 服务写入, 普通用户只读)
            try
            {
                string legacyCache = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "policy_cache.txt");
                if (File.Exists(legacyCache)) File.Delete(legacyCache);
                string legacySrvCfg = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "server_config.txt");
                if (File.Exists(legacySrvCfg)) File.Delete(legacySrvCfg);
            }
            catch { }
            // v3.5 Task 13 (Watch v1): 先解析 full-bundle 门控再装载初始策略 ——
            // Watch 模式只消费本地签名缓存 (验签快照 / SafeBaseline / 非活动会话冻结基线),
            // 零网络请求; Legacy 模式保持 v2.16 行为逐字节不变。
            ResolveWatchBundleMode();
            if (_bundleMode == WatchV1BundleMode.Watch)
            {
                RunWatchCacheTick();   // 初始装载: 验签快照消费 (无新 wire 时为无操作)
            }
            else
            {
                _lastHklmPolicyText = ReadHklmPolicyText();
                ApplyHklmPolicyCache();
            }
            // Watch cold boot: re-apply ONLY the separate visual layer after startup policy load.
            // The method is a no-op for a real ready tuple and for an absent/mismatched snapshot.
            if (_bundleMode == WatchV1BundleMode.Watch) ApplyStyleContinuityBaseline();
        }

        /// <summary>
        /// v2.15 策略签名密钥: 由构建期固化的卸载密码 MD5 派生 (员工不可见, 编译进 exe)。
        /// </summary>
        private static byte[] PolicyHmacKey()
        {
            string material = (BakedConfig.UninstallKeyHash == null ? "" : BakedConfig.UninstallKeyHash) + "|NetGuardPolicyCache|v2.16";
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
                return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
        }

        /// <summary>
        /// v2.15 对策略文本计算 HMAC-SHA256 (hex)。裸调用不用 using 的 IDisposable 语义歧义。
        /// </summary>
        private static string PolicyHmacHex(string content)
        {
            try
            {
                System.Security.Cryptography.HMACSHA256 h = new System.Security.Cryptography.HMACSHA256(PolicyHmacKey());
                byte[] code = h.ComputeHash(Encoding.UTF8.GetBytes(content == null ? "" : content));
                h.Clear();
                StringBuilder sb = new StringBuilder(code.Length * 2);
                foreach (byte b in code) sb.Append(b.ToString("x2"));
                return sb.ToString();
            }
            catch { return ""; }
        }

        /// <summary>
        /// v2.15 带签名校验的策略文件装载。验签失败 => 删除文件 + 标记篡改上报。
        /// </summary>
        /// <summary>
        /// v2.16 运行期注册表轮询: SYSTEM 服务每 30 秒把最新服务端策略写入 HKLM,
        /// Overlay 在心跳里检测值变化, 验签通过后立即应用 —— 策略更新延迟 <= 心跳间隔+30s。
        /// </summary>
        private void CheckHklmPolicyUpdate()
        {
            try
            {
                string text = HklmPolicyTextOverride == null ? ReadHklmPolicyText() : HklmPolicyTextOverride();
                if (string.IsNullOrEmpty(text) || text == _lastHklmPolicyText) return;
                _lastHklmPolicyText = text;
                if (!IsPolicyTextTrusted(text)) return;
                ApplyVerifiedPolicyText(text);
            }
            catch { }
        }

        /// <summary>
        /// v2.16 读取 HKLM\\SOFTWARE\\NetGuard\\PolicyCache (普通用户只读)。
        /// </summary>
        private static string ReadHklmPolicyText()
        {
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard"))
                {
                    if (k == null) return "";
                    object v = k.GetValue("PolicyCache");
                    return v == null ? "" : v.ToString();
                }
            }
            catch { return ""; }
        }

        /// <summary>
        /// v2.15 校验策略文本: 末行必须是 #hmac=xx (对其余全文的 HMAC-SHA256)。
        /// trimTrailing=true 时会容忍行尾差异 (写盘时 CRLF/读回一致即可)。
        /// </summary>
        private static bool IsPolicyTextTrusted(string text)
        {
            try
            {
                if (string.IsNullOrEmpty(text)) return false;
                int idx = text.LastIndexOf("#hmac=", StringComparison.Ordinal);
                if (idx < 0) return false;
                string body = text.Substring(0, idx);
                string mac = text.Substring(idx + 6).Trim();
                if (mac.Length != 64) return false;
                string calc = PolicyHmacHex(body);
                return calc.Length == 64 && calc == mac;
            }
            catch { return false; }
        }

        /// <summary>
        /// v2.15 应用 HKLM\SOFTWARE\NetGuard\PolicyCache (SYSTEM 服务验证提升的可信副本)。
        /// 普通用户对 HKLM 无写权限, 文件级篡改/删除均无法绕过此层。
        /// </summary>
        private void ApplyHklmPolicyCache()
        {
            try
            {
                string text = HklmPolicyTextOverride == null ? ReadHklmPolicyText() : HklmPolicyTextOverride();
                if (string.IsNullOrEmpty(text) || !IsPolicyTextTrusted(text)) return;
                ApplyVerifiedPolicyText(text);
            }
            catch { }
        }

        private static string SmartJsonValue(string json, string key)
        {
            int start = MiniJson.FindJsonValueStart(json, key);
            if (start < 0) return null;
            if (json[start] == '"') return MiniJson.ExtractJsonString(json, key);
            int end = start;
            while (end < json.Length && json[end] != ',' && json[end] != '}' &&
                json[end] != '\r' && json[end] != '\n' && json[end] != ' ' && json[end] != '\t') end++;
            return json.Substring(start, end - start);
        }

        private static bool TrySmartPolicyInt(string raw, int minimum, int maximum, out int value)
        {
            return int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out value) &&
                value >= minimum && value <= maximum;
        }

        private static bool TrySmartPolicyBool(string raw, out bool value)
        {
            value = false;
            string normalized = (raw ?? "").Trim().ToLowerInvariant();
            if (normalized == "true" || normalized == "1" || normalized == "on") { value = true; return true; }
            if (normalized == "false" || normalized == "0" || normalized == "off") return true;
            return false;
        }

        private static bool TrySmartOutlineColor(string raw, out string normalized)
        {
            normalized = "";
            if (raw == null) return false;
            string value = raw.Trim();
            if (value.Length == 0) return true;
            string[] channels = value.Split(',');
            if (channels.Length != 3) return false;
            int[] rgb = new int[3];
            for (int i = 0; i < channels.Length; i++)
                if (!TrySmartPolicyInt(channels[i].Trim(), 0, 255, out rgb[i])) return false;
            normalized = rgb[0].ToString(CultureInfo.InvariantCulture) + "," +
                rgb[1].ToString(CultureInfo.InvariantCulture) + "," + rgb[2].ToString(CultureInfo.InvariantCulture);
            return true;
        }

        // Task 4 + 办公优先 Task 2: perf 档位 → 固定采样间隔 (fast=2000/eco=10000); smart 档可配置
        // (默认 6000, 见 _adaptiveSmartIntervalMs), 该返回值仅供无配置上下文的默认映射使用。
        // perf 不经过 WatermarkRefreshMs 或内容刷新调度 (那是 wm 的职责)。
        internal static int AdaptiveSamplingIntervalMs(string perf)
        {
            if (perf == "fast") return 2000;
            if (perf == "eco") return 10000;
            return 6000;
        }

        // Task 4: perf 档位 → 格桶确认档位 (fast=立即, smart=明显变化立即+临界两轮, eco=同 smart)。
        internal static GridConfirmationMode AdaptiveGridConfirmation(string perf)
        {
            if (perf == "fast") return GridConfirmationMode.Fast;
            if (perf == "eco") return GridConfirmationMode.Eco;
            return GridConfirmationMode.Smart;
        }

        /// <summary>
        /// Task 4: 应用自适应作用域 (local=4x3 局部网格 / global=每屏一桶)。只切换现有
        /// MonitorBucketCache 的 scope, 不替换缓存/worker; 后续重绘由调用方既有的
        /// RenderDirtyReason.Policy 重绘携带 (签名头 smart-v1/v2 随 scope 切换)。
        /// </summary>
        private void ApplyAdaptiveScope(string scope)
        {
            _adaptiveScope = scope;
            MonitorBucketCache buckets = _monitorBucketCache;
            if (buckets != null) buckets.SetScope(scope == "global" ? AdaptiveScope.Global : AdaptiveScope.Local);
        }

        /// <summary>
        /// 办公优先水印 Task 2: 统一应用性能档位与 smart 采样间隔。smartIntervalMs 是"最后
        /// smart 配置" (2000~60000; 缺键/非法值由解析层保持现值后原样传回); 实际采样间隔
        /// smart 档取该配置, fast/eco 档取固定映射, 绝不从 fast/eco 实际值反推 smart 配置。
        /// 只改采样间隔 (线程每轮可见) 与格桶确认档位, 绝不经过 WatermarkRefreshMs/内容刷新
        /// 调度, 不重启采样线程。
        /// </summary>
        private void ApplyAdaptiveSettings(string perf, int smartIntervalMs)
        {
            _adaptivePerf = perf;
            _adaptiveSmartIntervalMs = smartIntervalMs;
            _adaptiveSamplingIntervalMs = perf == "smart" ? smartIntervalMs : AdaptiveSamplingIntervalMs(perf);
            MonitorBucketCache buckets = _monitorBucketCache;
            if (buckets != null) buckets.SetGridConfirmation(AdaptiveGridConfirmation(perf));
        }

        private static void ApplySmartPolicyField(string key, string raw, SmartWatermarkClientPolicy state)
        {
            int number;
            bool boolean;
            string text;
            if (key == "watermarkRefreshMs")
            {
                if (TrySmartPolicyInt(raw, 1000, 60000, out number)) state.WatermarkRefreshMs = number;
            }
            else if (key == "wmOutline")
            {
                if (TrySmartPolicyBool(raw, out boolean)) state.WmOutline = boolean;
            }
            else if (key == "wmOutlineWidth")
            {
                if (TrySmartPolicyInt(raw, 0, 8, out number)) state.WmOutlineWidth = number;
            }
            else if (key == "wmOutlineColorRgb")
            {
                if (TrySmartOutlineColor(raw, out text)) state.WmOutlineColorRgb = text;
            }
            else if (key == "wmOutlineAlpha")
            {
                if (TrySmartPolicyInt(raw, 0, 255, out number)) state.WmOutlineAlpha = number;
            }
            else if (key == "fontFamily")
            {
                text = (raw ?? "").Trim();
                if (text.Length > 0) state.FontFamily = text;
            }
            // Task 4: 自适应作用域/性能档位 (local|global / fast|smart|eco); 缺键或非法值保持现值。
            else if (key == "adaptiveScope")
            {
                text = (raw ?? "").Trim().ToLowerInvariant();
                if (text == "local" || text == "global") state.AdaptiveScope = text;
            }
            else if (key == "adaptivePerf")
            {
                text = (raw ?? "").Trim().ToLowerInvariant();
                if (text == "fast" || text == "smart" || text == "eco") state.AdaptivePerf = text;
            }
            // 办公优先水印 Task 2: smart 采样间隔 (2000~60000, 默认 6000); 缺键或非法值保持现值。
            else if (key == "adaptiveIntervalMs")
            {
                if (TrySmartPolicyInt(raw, 2000, 60000, out number)) state.AdaptiveIntervalMs = number;
            }
        }

        internal static void ApplySmartWatermarkJsonFields(string json,
            SmartWatermarkClientPolicy state)
        {
            if (state == null || string.IsNullOrEmpty(json)) return;
            string[] keys = new string[] {
                "watermarkRefreshMs", "wmOutline", "wmOutlineWidth", "wmOutlineColorRgb", "wmOutlineAlpha",
                "adaptiveScope", "adaptivePerf", "adaptiveIntervalMs"
            };
            for (int i = 0; i < keys.Length; i++)
                if (MiniJson.HasJsonField(json, keys[i])) ApplySmartPolicyField(keys[i], SmartJsonValue(json, keys[i]), state);
            int fontStart = MiniJson.FindJsonValueStart(json, "fontFamily");
            if (fontStart >= 0 && fontStart < json.Length && json[fontStart] == '"')
                ApplySmartPolicyField("fontFamily", MiniJson.ExtractJsonString(json, "fontFamily"), state);
        }

        internal static void ApplySmartWatermarkKvField(string key, string value,
            SmartWatermarkClientPolicy state)
        {
            if (state == null || key == null) return;
            string canonical = null;
            switch (key.Trim().ToLowerInvariant())
            {
                case "watermark_refresh_ms": canonical = "watermarkRefreshMs"; break;
                case "wm_outline": canonical = "wmOutline"; break;
                case "wm_outline_width": canonical = "wmOutlineWidth"; break;
                case "wm_outline_color_rgb": canonical = "wmOutlineColorRgb"; break;
                case "wm_outline_alpha": canonical = "wmOutlineAlpha"; break;
                case "font_family": canonical = "fontFamily"; break;
                case "adaptive_scope": canonical = "adaptiveScope"; break;
                case "adaptive_perf": canonical = "adaptivePerf"; break;
                case "adaptive_interval_ms": canonical = "adaptiveIntervalMs"; break;
                default: return; // aliases and unknown keys never mutate approved state
            }
            ApplySmartPolicyField(canonical, value, state);
        }

        /// <summary>
        /// v2.16b 直接应用策略行数组 (HKLM 注册表副本 / 运行期轮询共用解析核心)。
        /// </summary>
        private void ApplyPolicyKeyValueLines(string[] lines)
        {
            if (lines == null) return;
            try
            {
                SmartWatermarkClientPolicy smart = new SmartWatermarkClientPolicy();
                smart.WatermarkRefreshMs = _watermarkRefreshMs;
                smart.WmOutline = _wmOutline;
                smart.WmOutlineWidth = _wmOutlineWidth;
                smart.WmOutlineColorRgb = _wmOutlineColorRgb;
                smart.WmOutlineAlpha = _wmOutlineAlpha;
                smart.FontFamily = _fontFamily;
                // Task 4 + 办公优先 Task 2: 作用域/档位/间隔从当前生效值播种; 缺键或非法值保持现值。
                smart.AdaptiveScope = _adaptiveScope;
                smart.AdaptivePerf = _adaptivePerf;
                smart.AdaptiveIntervalMs = _adaptiveSmartIntervalMs;
                bool explicitShot = false;
                foreach (string line in lines)
                {
                    string trimmed = line.Trim();
                    if (trimmed.StartsWith("#") || trimmed.StartsWith(";") || trimmed.Length < 3) continue;
                    int eq = trimmed.IndexOf('=');
                    if (eq <= 0) continue;
                    string key = trimmed.Substring(0, eq).Trim().ToLower();
                    string val = trimmed.Substring(eq + 1).Trim();
                    ApplySmartWatermarkKvField(key, val, smart);
                    if (key == "server_endpoint") ApplyServerEndpointPolicy(val);
                    else if (key == "opacity") { int v; if (int.TryParse(val, out v) && v >= 1 && v <= 255) _opacity = v; }
                    else if (key == "font_size") { int v; if (int.TryParse(val, out v) && v >= 8 && v <= 60) _fontSize = v; }
                    else if (key == "is_bold") _isBold = (val == "1" || val.ToLower() == "true");
                    else if (key == "template") { if (val.Length > 0) _watermarkTemplate = val; }
                    // v3.0.8: 时间格式 (剥换行双保险, 过滤花括号防 {time} 二次展开)
                    else if (key == "time_format") { val = val.Replace("\r", "").Replace("\n", ""); if (val.Length > 0 && val.Length <= 32 && val.IndexOf('{') < 0 && val.IndexOf('}') < 0) _timeFormat = val; }
                    // v3.0.10: 全局行距 1.0~2.5 (默认 1.45); 非法/缺值保持现值
                    else if (key == "line_spacing") { double v; if (double.TryParse(val, NumberStyles.Float, CultureInfo.InvariantCulture, out v)) { if (v < 1.0) v = 1.0; if (v > 2.5) v = 2.5; _lineSpacing = (float)v; } }
                    else if (key == "dept") { if (val.Length > 0) _dept = val; }
                    else if (key == "emp_id") { _empId = val; }
                    else if (key == "color_rgb")
                    {
                        string[] rgb = val.Split(',');
                        if (rgb.Length == 3)
                        {
                            int r, g2, b;
                            // P2-2: 各通道钳 0~255 (照 badge_color 钳制写法) —— 越界值经 Color.FromArgb
                            // 抛 ArgumentException, 与 P0-1 同款整帧冻结; 非法值保持现值不变。
                            if (int.TryParse(rgb[0].Trim(), out r) && int.TryParse(rgb[1].Trim(), out g2) && int.TryParse(rgb[2].Trim(), out b)
                                && r >= 0 && r <= 255 && g2 >= 0 && g2 <= 255 && b >= 0 && b <= 255)
                            {
                                _colorR = r; _colorG = g2; _colorB = b;
                            }
                        }
                    }
                    else if (key == "spacing_x") { int v; if (int.TryParse(val, out v) && v >= 60 && v <= 2000) _spacingX = v; }
                    else if (key == "spacing_y") { int v; if (int.TryParse(val, out v) && v >= 40 && v <= 2000) _spacingY = v; }
                    else if (key == "angle") { int v; if (int.TryParse(val, out v) && v >= -90 && v <= 90) _angle = v; }
                    // v2.29.5: 平铺起始位置与自适应强度
                    else if (key == "tile_offset_x") { int v; if (int.TryParse(val, out v) && v >= -2000 && v <= 2000) _tileOriginX = v; }
                    else if (key == "tile_offset_y") { int v; if (int.TryParse(val, out v) && v >= -2000 && v <= 2000) _tileOriginY = v; }
                    else if (key == "adaptive_strength") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 100) _adaptiveStrength = v; }
                    // ── 右上角标语模块 (v2.9): 独立配置键 ──
                    else if (key == "badge_enabled") _badgeEnabled = (val == "1" || val.ToLower() == "true");
                    else if (key == "badge_hide_on_hover") _badgeHideOnHover = (val == "1" || val.ToLower() == "true");
                    // v3.0.8: 标语每显示器一份 (1/true=开启; 默认开启, 仅 0/false 关闭)
                    else if (key == "badge_per_monitor") _badgePerMonitor = (val == "1" || val.ToLower() == "true");
                    // v3.0.9: 标语悬停行为 (hide/move/none, 非法值一律按 hide)
                    // v3.0.13: 收到该键即粘性标记新策略, _badgeHoverAction 成为唯一裁决者
                    else if (key == "badge_hover_action") { _badgeHoverAction = NormalizeBadgeHoverAction(val); _badgeHoverActionSeen = true; }
                    else if (key == "badge_text") { if (val.Length > 0 && val.Length <= 64) _badgeText = val; }
                    else if (key == "badge_font_size") { int v; if (int.TryParse(val, out v) && v >= 8 && v <= 60) _badgeFontSize = v; }
                    else if (key == "badge_color")
                    {
                        string[] bp = val.Split(',');
                        int br2, bg2, bb2;
                        if (bp.Length == 3 && int.TryParse(bp[0].Trim(), out br2) && int.TryParse(bp[1].Trim(), out bg2) && int.TryParse(bp[2].Trim(), out bb2)
                            && br2 >= 0 && br2 <= 255 && bg2 >= 0 && bg2 <= 255 && bb2 >= 0 && bb2 <= 255)
                        { _badgeR = br2; _badgeG = bg2; _badgeB = bb2; }
                    }
                    else if (key == "badge_margin_right") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 800) _badgeMarginRight = v; }
                    else if (key == "badge_margin_top") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 400) _badgeMarginTop = v; }
                    else if (key == "badge_pos_x") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 1000) _badgePosX = v; }
                    else if (key == "badge_pos_y") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 1000) _badgePosY = v; }
                    else if (key == "badge_bg_alpha") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 255) _badgeBgAlpha = v; }
                    // v2.10: 标语文字透明度与底纹颜色
                    else if (key == "badge_text_alpha") { int v; if (int.TryParse(val, out v) && v >= 0 && v <= 255) _badgeTextAlpha = v; }
                    else if (key == "badge_bg_color")
                    {
                        string[] bp2 = val.Split(',');
                        int br3, bg3, bb3;
                        if (bp2.Length == 3 && int.TryParse(bp2[0].Trim(), out br3) && int.TryParse(bp2[1].Trim(), out bg3) && int.TryParse(bp2[2].Trim(), out bb3)
                            && br3 >= 0 && br3 <= 255 && bg3 >= 0 && bg3 <= 255 && bb3 >= 0 && bb3 <= 255)
                        { _badgeBgR = br3; _badgeBgG = bg3; _badgeBgB = bb3; }
                        else if (val.Length == 0) { _badgeBgR = -1; _badgeBgG = -1; _badgeBgB = -1; }
                    }
                    else if (key == "adaptive_color") _adaptiveColor = (val == "1" || val.ToLower() == "true");
                    else if (key == "watermark_enabled") _watermarkEnabled = (val == "1" || val.ToLower() == "true");
                    else if (key == "policy_rev") { int v; if (int.TryParse(val, out v) && v >= 0) _appliedRev = v; }
                    else if (key == "policy_hash") _appliedHash = val;
                    else if (key == "screenshot_policy")
                    {
                        if (val == "block" || val == "audit" || val == "watermark" || val == "allow")
                        {
                            _screenshotPolicy = val;
                            explicitShot = true;
                        }
                    }
                    else if (key == "anti_capture")
                    {
                        // 旧版兼容: 仅在未显式给出 screenshot_policy 时把 anti_capture 映射为四级策略
                        if (!explicitShot) _screenshotPolicy = (val == "1" || val.ToLower() == "true") ? "block" : "watermark";
                    }
                }
                if (smart.WatermarkRefreshMs != _watermarkRefreshMs)
                {
                    _watermarkRefreshMs = smart.WatermarkRefreshMs;
                    if (_renderDutyScheduler != null) _renderDutyScheduler.SetContentInterval(smart.WatermarkRefreshMs);
                }
                _wmOutline = smart.WmOutline;
                _wmOutlineWidth = smart.WmOutlineWidth;
                _wmOutlineColorRgb = smart.WmOutlineColorRgb;
                _wmOutlineAlpha = smart.WmOutlineAlpha;
                _fontFamily = smart.FontFamily;
                // Task 4 + 办公优先 Task 2: scope 只切缓存作用域 (Policy 重绘随之携带签名头切换);
                // perf/间隔在完整状态解析后统一应用 (字段顺序无关): perf 只改采样间隔与格确认,
                // 间隔只改 smart 配置与 (smart 档的) 实际值, 均不触发内容刷新, 不替换 worker/缓存。
                if (smart.AdaptiveScope != _adaptiveScope) ApplyAdaptiveScope(smart.AdaptiveScope);
                if (smart.AdaptivePerf != _adaptivePerf || smart.AdaptiveIntervalMs != _adaptiveSmartIntervalMs)
                    ApplyAdaptiveSettings(smart.AdaptivePerf, smart.AdaptiveIntervalMs);
                RequestImmediateRedraw(RenderDirtyReason.Policy);
            }
            catch { }
        }

        /// <summary>
        /// v2.14 应用构建期固化的连接参数 (ConfigBaked.cs 编译进本 exe)。
        /// </summary>
        private string ServerEndpointFilePath()
        {
            if (!string.IsNullOrEmpty(ServerEndpointFilePathOverride)) return ServerEndpointFilePathOverride;
            return Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NetGuard"), "server_endpoint.txt");
        }

        private void ApplyServerEndpointPolicy(string value)
        {
            if (string.IsNullOrEmpty(value)) return; // empty/unset means keep the current endpoint
            string host;
            int port;
            if (!ServerEndpointOverride.TryParse(value, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port)) return;
            if (_serverIp == host && _serverPort == port) return;
            _serverIp = host;
            _serverPort = port;
            _serverEndpointOverrideActive = true;
            ServerEndpointOverride.SaveOverride(ServerEndpointFilePath(), host, port);
        }

        private bool RevertServerEndpointToBaked()
        {
            if (!_serverEndpointOverrideActive) return false;
            _serverIp = _bakedServerIp;
            _serverPort = _bakedServerPort;
            _serverEndpointOverrideActive = false;
            ServerEndpointOverride.ClearOverride(ServerEndpointFilePath());
            return true;
        }

        private void ApplyBakedConfig()
        {
            try
            {
                _bakedServerIp = "127.0.0.1";
                _bakedServerPort = 8888;
                if (!string.IsNullOrEmpty(BakedConfig.ServerIp)) _bakedServerIp = BakedConfig.ServerIp;
                if (BakedConfig.ServerPort > 0 && BakedConfig.ServerPort < 65536) _bakedServerPort = BakedConfig.ServerPort;
                _serverIp = _bakedServerIp;
                _serverPort = _bakedServerPort;
                _serverEndpointOverrideActive = false;
                string overrideValue = ServerEndpointOverride.LoadOverride(ServerEndpointFilePath());
                string host;
                int port;
                if (ServerEndpointOverride.TryParse(overrideValue, ServerEndpointOverride.ResolveBakedDefaultPort(), out host, out port))
                {
                    _serverIp = host;
                    _serverPort = port;
                    _serverEndpointOverrideActive = true;
                }
            }
            catch { }
        }

        /// <summary>
        /// v2.7 核心: 服务端下发的策略立即原子落盘 (临时文件 + 替换), 断网或重启后仍保持最后策略。
        /// </summary>
        /// <summary>v2.9 右上角标语底条用圆角矩形路径</summary>
        private static GraphicsPath RoundedRectPath(Rectangle r, float radius)
        {
            GraphicsPath p = new GraphicsPath();
            float d = radius * 2f;
            if (d > r.Width) d = r.Width;
            if (d > r.Height) d = r.Height;
            p.AddArc(r.X, r.Y, d, d, 180f, 90f);
            p.AddArc(r.Right - d, r.Y, d, d, 270f, 90f);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0f, 90f);
            p.AddArc(r.X, r.Bottom - d, d, d, 90f, 90f);
            p.CloseFigure();
            return p;
        }

        /// <summary>v3.0.9: 标语悬停行为白名单 (hide/move/none), 其余值一律按 hide。</summary>
        private static string NormalizeBadgeHoverAction(string value)
        {
            string v = (value == null ? "" : value).Trim().ToLower();
            if (v == "move" || v == "none") return v;
            return "hide";
        }

        /// <summary>
        /// v3.0.13: 悬停行为单一裁决者 (hover tick / 布局 / 绘制共用此值, 消除双开关冗余)。
        ///   新策略 (曾下发 badge_hover_action / badgeHoverAction 键, _badgeHoverActionSeen=true):
        ///     _badgeHoverAction (hide/move/none) 独裁, _badgeHideOnHover 被完全忽略;
        ///   旧策略 (从未下发过该键): 按 _badgeHideOnHover 回退映射 —— false=等效 none,
        ///     true=等效 hide (旧字段默认 true, 与旧版"默认隐藏"行为一致)。
        /// </summary>
        private string EffectiveHoverAction()
        {
            if (_badgeHoverActionSeen) return _badgeHoverAction;
            return _badgeHideOnHover ? "hide" : "none";
        }

        /// <summary>
        /// v3.0.9: 按 posX/posY 计算标语区域列表 (源位置与 move 镜像位置共用):
        ///   posX/posY &lt; 0 且 == -1 (源)   = margin 分支 (右上, marginRight/marginTop);
        ///   posX/posY == -2 (move 镜像哨兵) = 对角 margin 分支 (左下: 左 margin 用 _badgeMarginRight,
        ///                                     下 margin 用 _badgeMarginTop, 与源角对称);
        ///   posX/posY ∈ [0,1000]            = 千分比定位 (move 镜像时调用方已传 1000-p)。
        /// </summary>
        private List<Rectangle> ComputeBadgeRects(Rectangle bounds, int bw, int bh, int posX, int posY,
            out List<MonitorKey> monitorKeys)
        {
            List<Rectangle> rects = new List<Rectangle>();
            monitorKeys = null;
            try
            {
                if (_badgePerMonitor)
                {
                    monitorKeys = new List<MonitorKey>();
                    TopologySnapshot topology = CurrentRenderingTopology();
                    if (topology != null)
                    {
                        for (int i = 0; i < topology.Monitors.Count; i++) monitorKeys.Add(topology.Monitors[i]);
                    }
                    else
                    {
                        Screen[] screens = Screen.AllScreens;
                        for (int i = 0; i < screens.Length; i++) monitorKeys.Add(new MonitorKey(screens[i].DeviceName, screens[i].Bounds));
                    }
                    for (int i = 0; i < monitorKeys.Count; i++)
                    {
                        MonitorKey key = monitorKeys[i];
                        Rectangle mon = topology == null
                            ? new Rectangle(key.Bounds.X - bounds.X, key.Bounds.Y - bounds.Y, key.Bounds.Width, key.Bounds.Height)
                            : topology.ToFrameLocal(key);
                        int bx = posX < 0 ? (posX == -2 ? _badgeMarginRight : mon.Width - bw - _badgeMarginRight) : (int)Math.Round((mon.Width - bw) * (posX / 1000.0));
                        int by = posY < 0 ? (posY == -2 ? mon.Height - bh - _badgeMarginTop : _badgeMarginTop) : (int)Math.Round((mon.Height - bh) * (posY / 1000.0));
                        if (bx < 0) bx = 0; if (by < 0) by = 0;
                        rects.Add(new Rectangle(mon.X + Math.Min(bx, Math.Max(0, mon.Width - bw)),
                            mon.Y + Math.Min(by, Math.Max(0, mon.Height - bh)), bw, bh));
                    }
                }
                else
                {
                    int bx = posX < 0 ? (posX == -2 ? _badgeMarginRight : bounds.Width - bw - _badgeMarginRight) : (int)Math.Round((bounds.Width - bw) * (posX / 1000.0));
                    int by = posY < 0 ? (posY == -2 ? bounds.Height - bh - _badgeMarginTop : _badgeMarginTop) : (int)Math.Round((bounds.Height - bh) * (posY / 1000.0));
                    if (bx < 0) bx = 0; if (by < 0) by = 0;
                    rects.Add(new Rectangle(Math.Min(bx, Math.Max(0, bounds.Width - bw)), Math.Min(by, Math.Max(0, bounds.Height - bh)), bw, bh));
                }
            }
            catch { rects.Clear(); monitorKeys = null; }
            return rects;
        }

        private void UpdateBadgeMonitorState(List<MonitorKey> monitorKeys, List<Rectangle> sourceRects)
        {
            if (monitorKeys == null || monitorKeys.Count != sourceRects.Count)
            {
                _badgeHoverByMonitorKey.Clear();
                _badgeRectByMonitorKey.Clear();
                return;
            }
            _badgeRectByMonitorKey.Clear();
            HashSet<MonitorKey> present = new HashSet<MonitorKey>();
            for (int i = 0; i < monitorKeys.Count; i++)
            {
                MonitorKey key = monitorKeys[i];
                present.Add(key);
                _badgeRectByMonitorKey[key] = sourceRects[i];
                if (!_badgeHoverByMonitorKey.ContainsKey(key)) _badgeHoverByMonitorKey[key] = false;
            }
            List<MonitorKey> removed = null;
            foreach (MonitorKey key in _badgeHoverByMonitorKey.Keys)
            {
                if (present.Contains(key)) continue;
                if (removed == null) removed = new List<MonitorKey>();
                removed.Add(key);
            }
            if (removed != null)
                for (int i = 0; i < removed.Count; i++) _badgeHoverByMonitorKey.Remove(removed[i]);
        }

        private void SyncBadgeHoverProjection(List<MonitorKey> monitorKeys)
        {
            if (monitorKeys == null)
            {
                if (_badgeHoverHiddenPer == null || _badgeHoverHiddenPer.Count != 1)
                    _badgeHoverHiddenPer = new List<bool>(new bool[] { false });
                return;
            }
            List<bool> projection = new List<bool>(monitorKeys.Count);
            for (int i = 0; i < monitorKeys.Count; i++)
            {
                bool hidden;
                if (!_badgeHoverByMonitorKey.TryGetValue(monitorKeys[i], out hidden)) hidden = false;
                projection.Add(hidden);
            }
            _badgeHoverHiddenPer = projection;
        }

        private static string JsonEsc(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            return value.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "").Replace("\n", "\\n");
        }

        private void AsyncSyncWithServer()
        {
            // FIX OVL-05 (契约 C10-HTTP): 在途互斥, 上一发未回时本轮直接跳过,
            // 避免服务端卡顿时每 4.5~6 秒堆一个阻塞线程。Task 12 (spec 9.3): 心跳成功
            // 不再隐式 flush 审计 - 审计上传有自己独立的 queue signal/scheduler/单在途/
            // 退避 (AuditUploadLoop), 心跳线程绝不等待任何审计 POST。
            ThreadPool.QueueUserWorkItem(delegate(object state)
            {
                RunHeartbeatRound();
            });
        }

        /// <summary>
        /// Task 12 (spec 9.3): one heartbeat round - the transport POST, the response parse and
        /// this channel's OWN 5..300 s failure backoff (FIX OVL-05). Returns true only for a 2xx
        /// round. Runs on a pool thread in production (AsyncSyncWithServer) and directly in tests;
        /// the audit upload NEVER runs inside this round (审计与心跳互不阻塞).
        /// </summary>
        internal bool RunHeartbeatRound()
        {
            if (Interlocked.Exchange(ref _hbInFlight, 1) == 1) return false;
            try
            {
                if (DateTime.Now < _hbNextTry) return false;   // FIX OVL-05: 退避中
                string respText = null;
                try
                {
                    // v2.7: 心跳扩展 —— 回报已应用策略版本/指纹/截图策略, 服务端据此计算"策略达标率";
                    //        防篡改复活拉起时附带 tamperEvent 告警
                    // v3.0.2: _policyTamper 死分支移除 (v2.15 文件策略退役后从不置位);
                    // tamperEvent 仅保留"被守护复活拉起"这一真实告警
                    string tamperNote = _respawned ? "guard-respawn" : "";
                    string tamperPart = tamperNote.Length > 0 ? ",\"tamperEvent\":true,\"tamperNote\":\"" + tamperNote + "\"" : "";
                    // FIX OVL-03 (契约 C4): 末尾追加 wdaEffective, 让服务端知道 block 是否真生效
                    string jsonBody = string.Format(
                        "{{\"deviceId\":\"{0}\",\"hostname\":\"{1}\",\"ip\":\"{2}\",\"mac\":\"{3}\",\"username\":\"{4}\",\"status\":\"online\",\"os\":\"Windows\",\"osVersion\":\"{5}\",\"agentVersion\":\"3.0\",\"appliedRev\":{6},\"appliedHash\":\"{7}\",\"screenshotPolicy\":\"{8}\"{9},\"wdaEffective\":{10}}}",
                        JsonEsc(Environment.MachineName), JsonEsc(Environment.MachineName), JsonEsc(GetLocalIP()), JsonEsc(GetLocalMac()), JsonEsc(Environment.UserName),
                        JsonEsc(Environment.OSVersion.VersionString), _appliedRev, JsonEsc(_appliedHash), _screenshotPolicy, tamperPart,
                        _wdaEffective ? "true" : "false");
                    respText = PostHeartbeat(jsonBody);
                    // v3.5 Task 13 (spec 9.1): Watch 模式心跳只上报在线状态 —— 服务端把
                    // policyWatchV1 设备的 unsigned/legacy 心跳隔离在兼容命名空间, 响应体
                    // 绝不能再应用/覆盖本地 Watch cache 策略; 策略只由本机 cache/event 驱动。
                    if (respText != null && _bundleMode != WatchV1BundleMode.Watch) ParseServerConfigResponse(respText);
                    if (respText != null && _respawned) _respawned = false;
                }
                catch
                {
                    // 纯内网脱机容灾：网络不通时不影响本地水印守护
                    respText = null;
                }
                if (respText == null)
                {
                    if (RevertServerEndpointToBaked())
                    {
                        _hbBackoffSec = 0;
                        _hbNextTry = DateTime.MinValue;
                        return false;
                    }
                    _hbBackoffSec = Math.Min(300, (_hbBackoffSec <= 0 ? 5 : _hbBackoffSec * 2));
                    _hbNextTry = DateTime.Now.AddSeconds(_hbBackoffSec);
                    return false;
                }
                _hbBackoffSec = 0;              // 成功复位退避
                _hbNextTry = DateTime.MinValue;
                return true;
            }
            finally
            {
                Interlocked.Exchange(ref _hbInFlight, 0);
            }
        }

        /// <summary>
        /// FIX OVL-05: POST 一次心跳并读取响应体; 只有 HTTP 2xx 返回响应文本, 其余 (含异常) 返回 null。
        /// Task 12: HeartbeatPostOverride 是测试注入缝 (生产为 null, 走真实 HttpWebRequest)。
        /// </summary>
        private string PostHeartbeat(string jsonBody)
        {
            if (HeartbeatPostOverride != null)
            {
                return HeartbeatPostOverride(jsonBody);
            }
            string url = string.Format("http://{0}:{1}/api/clients/heartbeat", _serverIp, _serverPort);
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Timeout = 2000;
            // FIX OVL-05 (契约 C10-HTTP): 纯内网强制直连 (否则 IE 代理/WPAD 会让
            // 内网请求失败或极慢); 响应体读取单独限时, 否则服务端卡住时阻塞 300 秒。
            req.Proxy = null;
            req.ReadWriteTimeout = 3000;
            req.KeepAlive = false;
            byte[] data = Encoding.UTF8.GetBytes(jsonBody);
            req.ContentLength = data.Length;
            using (Stream stream = req.GetRequestStream())
            {
                stream.Write(data, 0, data.Length);
            }
            using (HttpWebResponse res = (HttpWebResponse)req.GetResponse())
            using (StreamReader reader = new StreamReader(res.GetResponseStream(), Encoding.UTF8))
            {
                // FIX OVL-05: 非 2xx 视为失败 (进入退避), 不应用响应体
                int code = (int)res.StatusCode;
                if (code < 200 || code >= 300) throw new WebException("heartbeat http status " + code);
                return reader.ReadToEnd();
            }
        }

        /// <summary>
        /// v2.7 服务端策略应答解析 (心跳响应 / TCP 实时推送)。
        /// 旧实现用 IndexOf 裸找键值, 数字与布尔字段 (opacity/fontSize/spacing/rotation/isBold) 永远解析失败,
        /// 导致"服务端改什么终端都用默认值"; 现改用 MiniJson 稳健提取器, 全字段生效并持久化本地。
        /// </summary>
        private void ParseServerConfigResponse(string json)
        {
            if (string.IsNullOrEmpty(json) || json.Length < 8) return;
            try
            {
                bool changed = false;
                SmartWatermarkClientPolicy smart = new SmartWatermarkClientPolicy();
                smart.WatermarkRefreshMs = _watermarkRefreshMs;
                smart.WmOutline = _wmOutline;
                smart.WmOutlineWidth = _wmOutlineWidth;
                smart.WmOutlineColorRgb = _wmOutlineColorRgb;
                smart.WmOutlineAlpha = _wmOutlineAlpha;
                smart.FontFamily = _fontFamily;
                // Task 4 + 办公优先 Task 2: 作用域/档位/间隔从当前生效值播种; 缺键或非法值保持现值。
                smart.AdaptiveScope = _adaptiveScope;
                smart.AdaptivePerf = _adaptivePerf;
                smart.AdaptiveIntervalMs = _adaptiveSmartIntervalMs;
                ApplySmartWatermarkJsonFields(json, smart);
                if (MiniJson.HasJsonField(json, "serverEndpoint"))
                    ApplyServerEndpointPolicy(MiniJson.ExtractJsonString(json, "serverEndpoint"));
                if (smart.WatermarkRefreshMs != _watermarkRefreshMs)
                {
                    _watermarkRefreshMs = smart.WatermarkRefreshMs;
                    if (_renderDutyScheduler != null) _renderDutyScheduler.SetContentInterval(smart.WatermarkRefreshMs);
                }
                if (smart.WmOutline != _wmOutline || smart.WmOutlineWidth != _wmOutlineWidth ||
                    smart.WmOutlineColorRgb != _wmOutlineColorRgb || smart.WmOutlineAlpha != _wmOutlineAlpha)
                {
                    _wmOutline = smart.WmOutline;
                    _wmOutlineWidth = smart.WmOutlineWidth;
                    _wmOutlineColorRgb = smart.WmOutlineColorRgb;
                    _wmOutlineAlpha = smart.WmOutlineAlpha;
                    changed = true;
                }
                if (smart.FontFamily != _fontFamily) { _fontFamily = smart.FontFamily; changed = true; }
                // Task 4/5 + 办公优先 Task 2: scope 是渲染字段 (签名头 smart-v1/v2 与单/多屏路径切换),
                // 变化计入 changed 走既有 Policy 重绘; perf 与 smart 间隔在完整状态解析后统一应用
                // (字段顺序无关), 只改采样间隔与格确认 (采样线程与缓存各自立即可见), 应用但绝不请求
                // 一次性 Policy 重绘, 也不进入 changed 触发的 HKLM 轮询 —— JSON 心跳的 perf-only 与
                // interval-only 变化零重绘。KV 批处理路径 (ApplyPolicyKeyValueLines) 保持既有的
                // 一次性 Policy 重绘不变。
                bool adaptiveScopeChanged = smart.AdaptiveScope != _adaptiveScope;
                bool adaptiveSettingsChanged = smart.AdaptivePerf != _adaptivePerf ||
                    smart.AdaptiveIntervalMs != _adaptiveSmartIntervalMs;
                if (adaptiveScopeChanged) ApplyAdaptiveScope(smart.AdaptiveScope);
                if (adaptiveSettingsChanged) ApplyAdaptiveSettings(smart.AdaptivePerf, smart.AdaptiveIntervalMs);
                if (adaptiveScopeChanged) changed = true;

                // ── 策略版本号与指纹: 服务端每次下发 +1, 终端感知后回报 ──
                // Fix round 1: 元数据只更新回报值 (_appliedRev/_appliedHash), 不再计入 changed ——
                // 生产心跳 (InjectPolicyMeta 每次都带新 rev/hash) 的 perf-only/纯元数据轮次保持
                // 零重绘; 只有真实渲染字段变化才触发 CheckHklmPolicyUpdate/Policy 重绘。
                // KV 批处理路径 (ApplyPolicyKeyValueLines) 不受影响, 始终一次性重绘。
                double revNum = MiniJson.ExtractJsonNumber(json, "policyRev");
                if (!double.IsNaN(revNum))
                {
                    int rev = (int)revNum;
                    if (rev >= 0 && rev != _appliedRev) _appliedRev = rev;
                }
                string srvHash = MiniJson.ExtractJsonString(json, "policyHash");
                if (srvHash.Length > 0 && srvHash != _appliedHash) _appliedHash = srvHash;

                // ── 截图管控策略 (block / audit / watermark / allow) ──
                string shot = MiniJson.ExtractJsonString(json, "screenshotPolicy").Trim().ToLower();
                if (shot.Length > 0 && shot != _screenshotPolicy &&
                    (shot == "block" || shot == "audit" || shot == "watermark" || shot == "allow"))
                {
                    _screenshotPolicy = shot;
                    changed = true;
                    try { this.BeginInvoke((MethodInvoker)delegate { EnforceScreenshotPolicy(); }); } catch { }
                }

                double opNum = MiniJson.ExtractJsonNumber(json, "opacity");
                if (!double.IsNaN(opNum))
                {
                    int op = (int)Math.Round(opNum);
                    if (op >= 1 && op <= 255 && op != _opacity) { _opacity = op; changed = true; }
                }

                double fsNum = MiniJson.ExtractJsonNumber(json, "fontSize");
                if (!double.IsNaN(fsNum))
                {
                    int fs = (int)Math.Round(fsNum);
                    if (fs >= 8 && fs <= 60 && fs != _fontSize) { _fontSize = fs; changed = true; }
                }

                if (MiniJson.HasJsonField(json, "fontWeight"))
                {
                    bool bold = MiniJson.ExtractJsonString(json, "fontWeight").Trim().ToLower() == "bold";
                    if (bold != _isBold) { _isBold = bold; changed = true; }
                }
                else if (MiniJson.HasJsonField(json, "isBold"))
                {
                    bool bold2 = MiniJson.ExtractJsonBool(json, "isBold");
                    if (bold2 != _isBold) { _isBold = bold2; changed = true; }
                }

                string rgb = MiniJson.ExtractJsonString(json, "colorRgb");
                if (rgb.Length > 0)
                {
                    string[] parts = rgb.Split(',');
                    if (parts.Length == 3)
                    {
                        int r, g2, b;
                        // P2-2: 各通道钳 0~255 (照 KV 通道同款写法), 越界/非法值不应用 (与 P0-1 同款冻结根因)
                        if (int.TryParse(parts[0].Trim(), out r) && int.TryParse(parts[1].Trim(), out g2) && int.TryParse(parts[2].Trim(), out b)
                            && r >= 0 && r <= 255 && g2 >= 0 && g2 <= 255 && b >= 0 && b <= 255)
                        {
                            if (r != _colorR || g2 != _colorG || b != _colorB) { _colorR = r; _colorG = g2; _colorB = b; changed = true; }
                        }
                    }
                }

                double sxNum = MiniJson.ExtractJsonNumber(json, "spacingX");
                if (!double.IsNaN(sxNum)) { int v = (int)Math.Round(sxNum); if (v >= 60 && v <= 2000 && v != _spacingX) { _spacingX = v; changed = true; } }

                double syNum = MiniJson.ExtractJsonNumber(json, "spacingY");
                if (!double.IsNaN(syNum)) { int v = (int)Math.Round(syNum); if (v >= 40 && v <= 2000 && v != _spacingY) { _spacingY = v; changed = true; } }

                double angNum = MiniJson.ExtractJsonNumber(json, "angle");
                if (!double.IsNaN(angNum)) { int v = (int)Math.Round(angNum); if (v >= -90 && v <= 90 && v != _angle) { _angle = v; changed = true; } }

                // v2.29.5: 平铺起始位置与自适应强度
                double toxNum = MiniJson.ExtractJsonNumber(json, "tileOffsetX");
                if (!double.IsNaN(toxNum)) { int v = (int)Math.Round(toxNum); if (v >= -2000 && v <= 2000 && v != _tileOriginX) { _tileOriginX = v; changed = true; } }

                double toyNum = MiniJson.ExtractJsonNumber(json, "tileOffsetY");
                if (!double.IsNaN(toyNum)) { int v = (int)Math.Round(toyNum); if (v >= -2000 && v <= 2000 && v != _tileOriginY) { _tileOriginY = v; changed = true; } }

                double adsNum = MiniJson.ExtractJsonNumber(json, "adaptiveStrength");
                if (!double.IsNaN(adsNum)) { int v = (int)Math.Round(adsNum); if (v >= 0 && v <= 100 && v != _adaptiveStrength) { _adaptiveStrength = v; changed = true; } }

                string tpl = MiniJson.ExtractJsonString(json, "template");
                if (tpl.Length > 0 && tpl != _watermarkTemplate) { _watermarkTemplate = tpl; changed = true; }

                // v3.0.8: 时间格式 (剥换行双保险, 过滤花括号防 {time} 二次展开)
                string tfmt = MiniJson.ExtractJsonString(json, "timeFormat");
                tfmt = tfmt.Replace("\r", "").Replace("\n", "");
                if (tfmt.Length > 0 && tfmt.Length <= 32 && tfmt.IndexOf('{') < 0 && tfmt.IndexOf('}') < 0 && tfmt != _timeFormat) { _timeFormat = tfmt; changed = true; }

                // v3.0.10: 全局行距 lineSpacing 1.0~2.5 (默认 1.45); 非法/缺值保持现值
                double lsNum = MiniJson.ExtractJsonNumber(json, "lineSpacing");
                if (!double.IsNaN(lsNum))
                {
                    double lsV = lsNum;
                    if (lsV < 1.0) lsV = 1.0;
                    if (lsV > 2.5) lsV = 2.5;
                    float lsF = (float)lsV;
                    if (lsF != _lineSpacing) { _lineSpacing = lsF; changed = true; }
                }

                string dept = MiniJson.ExtractJsonString(json, "dept");
                if (dept.Length > 0 && dept != _dept) { _dept = dept; changed = true; }

                if (MiniJson.HasJsonField(json, "adaptiveColor"))
                {
                    bool ad = MiniJson.ExtractJsonBool(json, "adaptiveColor");
                    if (ad != _adaptiveColor) { _adaptiveColor = ad; changed = true; }
                }
                if (MiniJson.HasJsonField(json, "watermarkEnabled"))
                {
                    bool wm = MiniJson.ExtractJsonBool(json, "watermarkEnabled");
                    if (wm != _watermarkEnabled) { _watermarkEnabled = wm; changed = true; }
                }
                // ── 右上角标语模块 (v2.9): 独立 JSON 字段, 不影响平铺水印任何参数 ──
                if (MiniJson.HasJsonField(json, "badgeEnabled"))
                {
                    bool be = MiniJson.ExtractJsonBool(json, "badgeEnabled");
                    if (be != _badgeEnabled) { _badgeEnabled = be; changed = true; }
                }
                if (MiniJson.HasJsonField(json, "badgeHideOnHover"))
                {
                    bool bhh = MiniJson.ExtractJsonBool(json, "badgeHideOnHover");
                    if (bhh != _badgeHideOnHover) { _badgeHideOnHover = bhh; changed = true; }
                }
                // v3.0.8: 标语每显示器一份 (JSON 字段 badgePerMonitor)
                if (MiniJson.HasJsonField(json, "badgePerMonitor"))
                {
                    bool bpm = MiniJson.ExtractJsonBool(json, "badgePerMonitor");
                    if (bpm != _badgePerMonitor) { _badgePerMonitor = bpm; changed = true; }
                }
                // v3.0.9: 标语悬停行为 (JSON 字段 badgeHoverAction, hide/move/none; 非法值回退 hide)
                // v3.0.13: 收到该字段即粘性标记新策略, _badgeHoverAction 成为唯一裁决者
                if (MiniJson.HasJsonField(json, "badgeHoverAction"))
                {
                    string bha = NormalizeBadgeHoverAction(MiniJson.ExtractJsonString(json, "badgeHoverAction"));
                    if (!_badgeHoverActionSeen) { _badgeHoverActionSeen = true; changed = true; }
                    if (bha != _badgeHoverAction) { _badgeHoverAction = bha; changed = true; }
                }
                string btxt = MiniJson.ExtractJsonString(json, "badgeText");
                if (btxt.Length > 0 && btxt.Length <= 64 && btxt != _badgeText) { _badgeText = btxt; changed = true; }
                double bfs = MiniJson.ExtractJsonNumber(json, "badgeFontSize");
                if (!double.IsNaN(bfs)) { int v = (int)Math.Round(bfs); if (v >= 8 && v <= 60 && v != _badgeFontSize) { _badgeFontSize = v; changed = true; } }
                string brgb = MiniJson.ExtractJsonString(json, "badgeColorRgb");
                if (brgb.Length > 0)
                {
                    string[] parts = brgb.Split(',');
                    if (parts.Length == 3)
                    {
                        int r, g2, b;
                        if (int.TryParse(parts[0].Trim(), out r) && int.TryParse(parts[1].Trim(), out g2) && int.TryParse(parts[2].Trim(), out b)
                            && r >= 0 && r <= 255 && g2 >= 0 && g2 <= 255 && b >= 0 && b <= 255)
                        {
                            if (r != _badgeR || g2 != _badgeG || b != _badgeB) { _badgeR = r; _badgeG = g2; _badgeB = b; changed = true; }
                        }
                    }
                }
                double bmr = MiniJson.ExtractJsonNumber(json, "badgeMarginRight");
                if (!double.IsNaN(bmr)) { int v = (int)Math.Round(bmr); if (v >= 0 && v <= 800 && v != _badgeMarginRight) { _badgeMarginRight = v; changed = true; } }
                double bmt = MiniJson.ExtractJsonNumber(json, "badgeMarginTop");
                if (!double.IsNaN(bmt)) { int v = (int)Math.Round(bmt); if (v >= 0 && v <= 400 && v != _badgeMarginTop) { _badgeMarginTop = v; changed = true; } }
                double bpx = MiniJson.ExtractJsonNumber(json, "badgePosX");
                if (!double.IsNaN(bpx)) { int v = (int)Math.Round(bpx); if (v >= 0 && v <= 1000 && v != _badgePosX) { _badgePosX = v; changed = true; } }
                double bpy = MiniJson.ExtractJsonNumber(json, "badgePosY");
                if (!double.IsNaN(bpy)) { int v = (int)Math.Round(bpy); if (v >= 0 && v <= 1000 && v != _badgePosY) { _badgePosY = v; changed = true; } }
                double bba = MiniJson.ExtractJsonNumber(json, "badgeBgAlpha");
                if (!double.IsNaN(bba)) { int v = (int)Math.Round(bba); if (v >= 0 && v <= 255 && v != _badgeBgAlpha) { _badgeBgAlpha = v; changed = true; } }
                // v2.10: 标语文字透明度与底纹颜色 (空串=恢复自动反差)
                double bta = MiniJson.ExtractJsonNumber(json, "badgeTextAlpha");
                if (!double.IsNaN(bta)) { int v = (int)Math.Round(bta); if (v >= 0 && v <= 255 && v != _badgeTextAlpha) { _badgeTextAlpha = v; changed = true; } }
                if (MiniJson.HasJsonField(json, "badgeBgColorRgb"))
                {
                    string bcol2 = MiniJson.ExtractJsonString(json, "badgeBgColorRgb").Trim();
                    int nbgR = _badgeBgR, nbgG = _badgeBgG, nbgB = _badgeBgB;
                    string[] bparts = bcol2.Split(',');
                    int br4, bg4, bb4;
                    if (bparts.Length == 3 && int.TryParse(bparts[0].Trim(), out br4) && int.TryParse(bparts[1].Trim(), out bg4) && int.TryParse(bparts[2].Trim(), out bb4)
                        && br4 >= 0 && br4 <= 255 && bg4 >= 0 && bg4 <= 255 && bb4 >= 0 && bb4 <= 255)
                    { nbgR = br4; nbgG = bg4; nbgB = bb4; }
                    else if (bcol2.Length == 0) { nbgR = -1; nbgG = -1; nbgB = -1; }
                    if (nbgR != _badgeBgR || nbgG != _badgeBgG || nbgB != _badgeBgB) { _badgeBgR = nbgR; _badgeBgG = nbgG; _badgeBgB = nbgB; changed = true; }
                }

                if (changed)
                {
                    CheckHklmPolicyUpdate(); // v2.16: 持久化转 HKLM, 注册表有更新则即时应用
                    RequestImmediateRedraw(RenderDirtyReason.Policy);
                }
            }
            catch { }
        }

        // ── FIX OVL-02/OVL-03/OVL-11: audit 目录日志与 WDA 重启闸门辅助 ──────────
        /// <summary>FIX OVL-02/03/11: 写 audit\ 下的状态日志; 失败静默 (日志不能影响水印)。</summary>
        private static void AppendAuditLog(string fileName, string message)
        {
            try
            {
                string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit");
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, fileName),
                    "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] " + message + "\r\n", Encoding.UTF8);
            }
            catch { }
        }

        private void EmitRenderDiagnostic(string category, string transitionName, string structuredFields)
        {
            if (_renderDiagnostics == null) return;
            try { _renderDiagnostics.Transition(category, transitionName, structuredFields); } catch { }
        }

        private string BuildWatchdogFields(double stallSeconds)
        {
            string operation;
            lock (_uiWatchLock) { operation = _uiLastOperation; }
            _renderDiagnosticSnapshot.LastUiOperation = operation;
            string fields = _renderDiagnosticSnapshot.WatchdogMessage(stallSeconds);
            try
            {
                fields += " policy=" + (_screenshotPolicy == null ? "?" : _screenshotPolicy) +
                    " screen=" + SystemInformation.VirtualScreen.Width + "x" + SystemInformation.VirtualScreen.Height +
                    " ws=" + CurrentWorkingSetMB() + "MB";
            }
            catch { }
            return fields;
        }

        internal void ReportUiWatchdogStall(double stallSeconds)
        {
            EmitRenderDiagnostic("watchdog", "stall", BuildWatchdogFields(stallSeconds));
        }

        private static string DiagnosticError(Exception ex)
        {
            if (ex == null) return "";
            return (ex.GetType().Name + ": " + ex.Message).Replace("\r", " ").Replace("\n", " ");
        }

        private static long FrameBytes(Rectangle bounds)
        {
            if (bounds.Width <= 0 || bounds.Height <= 0) return 0L;
            return (long)bounds.Width * (long)bounds.Height * 4L;
        }

        private string FrameDiagnosticFields(string error)
        {
            TopologySnapshot topology = _candidateTopology;
            Rectangle bounds = _candidateRenderBounds;
            return "topology=" + (topology == null ? "none" : topology.Generation.ToString(CultureInfo.InvariantCulture) + ":" + topology.Signature) +
                " dimensions=" + bounds.Width.ToString(CultureInfo.InvariantCulture) + "x" + bounds.Height.ToString(CultureInfo.InvariantCulture) +
                " bytes=" + FrameBytes(bounds).ToString(CultureInfo.InvariantCulture) +
                " frameSeq=" + Interlocked.Read(ref _renderDiagnosticSnapshot.LatestFrameSequence).ToString(CultureInfo.InvariantCulture) +
                " error=" + (error == null ? "" : error.Replace("\r", " ").Replace("\n", " "));
        }

        /// <summary>FIX OVL-02: block→audit 清 WDA 失败时的重启闸门文件 (10 分钟最多重启一次)。</summary>
        private static string WdaRestartMarkerPath()
        {
            try { return Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit"), "wda_restart.marker"); }
            catch { return ""; }
        }

        private static DateTime GetWdaRestartMarkerTime()
        {
            try
            {
                string p = WdaRestartMarkerPath();
                if (p.Length > 0 && File.Exists(p)) return File.GetLastWriteTime(p);
            }
            catch { }
            return DateTime.MinValue;
        }

        private static bool TouchWdaRestartMarker()
        {
            try
            {
                string p = WdaRestartMarkerPath();
                if (p.Length == 0) return false;
                Directory.CreateDirectory(Path.GetDirectoryName(p));
                File.WriteAllText(p, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"), Encoding.UTF8);
                return true;
            }
            catch { return false; }
        }

        /// <summary>
        /// v2.7 截图管控执行器: 按 _screenshotPolicy 动态开关硬件级 WDA 保护。
        ///   block    → 叠加层受 WDA_MONITOR 保护, 任何 GDI/DXGI 捕获输出为纯黑 (完全不能截图)
        ///   audit    → 截图放行 + 水印 + 事件上报
        ///   watermark→ 截图放行但强制自带水印 (默认企业 DLP 模式)
        ///   allow    → 完全放开, 仅保留水印显示
        /// </summary>
        private void EnforceScreenshotPolicy()
        {
            try
            {
                if (!this.IsHandleCreated) return;
                if (_lastWdaPolicy != _screenshotPolicy)
                {
                    _lastWdaPolicy = _screenshotPolicy;
                    try
                    {
                        string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit");
                        Directory.CreateDirectory(dir);
                        File.AppendAllText(Path.Combine(dir, "overlay_policy.log"),
                            "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] screenshot_policy=" + _screenshotPolicy + "\r\n", Encoding.UTF8);
                    }
                    catch { }
                }
                bool wantBlock = _screenshotPolicy == "block";
                if (!wantBlock && _wdaBlocked && DateTime.Now >= _wdaRetryAt)
                {
                    // FIX OVL-02 (契约 C4): 先原地清除 WDA; 只有清除失败才允许"换干净窗口",
                    // 且用 audit\wda_restart.marker 做 10 分钟闸门, 根除每 3~4 秒自杀的永久
                    // 重启循环 (HKLM 与心跳策略口径不一致时, 旧逻辑会无限循环)。
                    // FIX-B B-3: 清除失败后 30 秒才重试, 不再每秒调用 SetWindowDisplayAffinity。
                    bool cleared = false;
                    try { cleared = SetWindowDisplayAffinity(this.Handle, 0); } catch { }
                    if (cleared)
                    {
                        _wdaBlocked = false;
                        _wdaEffective = true;
                        _wdaAppliedPolicy = "none";
                        _affinitySessionTracker.OnAffinityApplied(DisplayAffinityState.NonBlock);
                        _wdaRetryAt = DateTime.MinValue;
                        AppendAuditLog("overlay_wda.log", "block->audit cleared");
                    }
                    else
                    {
                        _wdaAppliedPolicy = "block";
                        _affinitySessionTracker.OnAffinityUnknown();
                        _wdaRetryAt = DateTime.Now.AddSeconds(30);
                        DateTime markerAt = GetWdaRestartMarkerTime();
                        bool canRestart = (markerAt == DateTime.MinValue) || ((DateTime.Now - markerAt).TotalMinutes >= 10);
                        if (canRestart)
                        {
                            // FIX OVL-02: 闸门文件写不进去就绝不退出, 否则会退化成旧版"每 3~4 秒
                            // 自杀一次"的无限重启循环 (audit 目录权限异常时)。
                            if (TouchWdaRestartMarker())
                            {
                                AppendAuditLog("overlay_wda.log", "block->audit clear failed; restarting overlay for clean WDA window (10min gate)");
                                try { Environment.Exit(0); } catch { }
                            }
                            else
                            {
                                AppendAuditLog("overlay_wda.log", "block->audit clear failed; marker not writable, keep running");
                            }
                        }
                        else if ((DateTime.Now - _lastWdaRestartLog).TotalMinutes >= 10)
                        {
                            _lastWdaRestartLog = DateTime.Now;
                            AppendAuditLog("overlay_wda.log", "block->audit clear failed; restart suppressed by 10min marker, keep running");
                        }
                    }
                }
                // FIX-B B-3 (OVL-08): 只有"期望状态 != 已应用状态"且退避到期才调用 WDA;
                // 稳态下每秒巡检不再触碰 SetWindowDisplayAffinity (旧实现每秒都调一次)。
                string wdaDesired = wantBlock ? "block" : "none";
                if (wdaDesired != _wdaAppliedPolicy && DateTime.Now >= _wdaRetryAt)
                {
                    bool wdaOk = false;
                    try { wdaOk = SetWindowDisplayAffinity(this.Handle, wantBlock ? WDA_MONITOR : 0); } catch { }
                    if (wantBlock)
                    {
                        _wdaBlocked = wdaOk;
                        // FIX OVL-03 (契约 C4): WDA 失败不再静默 —— 写日志, 并让心跳上报
                        // wdaEffective=false, 服务端才能看出"block 策略未真正生效"。
                        _wdaEffective = wdaOk;
                        if (wdaOk)
                        {
                            _wdaAppliedPolicy = "block";
                            _affinitySessionTracker.OnAffinityApplied(DisplayAffinityState.Block);
                            _wdaRetryAt = DateTime.MinValue;
                        }
                        else
                        {
                            _wdaAppliedPolicy = "";
                            _affinitySessionTracker.OnAffinityUnknown();
                            _wdaRetryAt = DateTime.Now.AddSeconds(30);   // FIX-B B-3: 失败 30s 退避
                            if ((DateTime.Now - _lastWdaUnsupportedLog).TotalMinutes >= 10)
                            {
                                _lastWdaUnsupportedLog = DateTime.Now;
                                AppendAuditLog("overlay_wda.log", "WDA unsupported/failed (block ineffective)");
                            }
                        }
                    }
                    else
                    {
                        _wdaEffective = true;
                        _wdaBlocked = false;
                        if (wdaOk)
                        {
                            _wdaAppliedPolicy = "none";
                            _affinitySessionTracker.OnAffinityApplied(DisplayAffinityState.NonBlock);
                            _wdaRetryAt = DateTime.MinValue;
                        }
                        else
                        {
                            _wdaAppliedPolicy = "";
                            _affinitySessionTracker.OnAffinityUnknown();
                            _wdaRetryAt = DateTime.Now.AddSeconds(30);
                        }
                    }
                }
            }
            catch { }
        }

        // ── FIX OVL-06 (契约 C1): 审计队列"分段"上传端 ──────────────────────────
        // 目录 <安装目录>\audit\; 文件 audit_queue.<ticks>.<seq>.jsonl 由 Guard 唯一写入,
        // legacy audit_queue.jsonl 视为最旧段 (Guard 不再追加); Overlay 是唯一上传者:
        // 每次心跳成功后按 legacy → ticks 升序枚举, 单轮最多 3 段 / 合计 ≤512KB,
        // HTTP 2xx 才删段, 失败停止本轮并按 5s→300s 指数退避; 不再使用 .sending。
        private class AuditSegment
        {
            public string Path = "";
            public bool IsLegacy = false;
            public long Ticks = 0;
            public int Seq = 0;
        }

        private static DateTime _lastAuditSkipLog = DateTime.MinValue;

        private static string AuditDirPath()
        {
            try { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit"); }
            catch { return ""; }
        }

        /// <summary>FIX OVL-06: 枚举待上传段 (legacy 最旧, 其后按 ticks/seq 升序)。</summary>
        private static List<AuditSegment> ListAuditSegments(string dir, string legacyPath)
        {
            List<AuditSegment> list = new List<AuditSegment>();
            try
            {
                try
                {
                    if (!string.IsNullOrEmpty(legacyPath) && File.Exists(legacyPath))
                    {
                        AuditSegment ls = new AuditSegment();
                        ls.Path = legacyPath;
                        ls.IsLegacy = true;
                        list.Add(ls);
                    }
                }
                catch { }
                string[] files = Directory.GetFiles(dir, "audit_queue.*.jsonl");
                for (int i = 0; i < files.Length; i++)
                {
                    string name = Path.GetFileName(files[i]);
                    Match m = Regex.Match(name, "^audit_queue\\.(\\d+)\\.(\\d{3})\\.jsonl$", RegexOptions.IgnoreCase);
                    if (!m.Success) continue;
                    AuditSegment seg = new AuditSegment();
                    seg.Path = files[i];
                    try { seg.Ticks = long.Parse(m.Groups[1].Value); } catch { continue; }
                    try { seg.Seq = int.Parse(m.Groups[2].Value); } catch { continue; }
                    list.Add(seg);
                }
                list.Sort(delegate(AuditSegment a, AuditSegment b)
                {
                    if (a.IsLegacy != b.IsLegacy) return a.IsLegacy ? -1 : 1;
                    if (a.Ticks != b.Ticks) return a.Ticks < b.Ticks ? -1 : 1;
                    if (a.Seq != b.Seq) return a.Seq < b.Seq ? -1 : 1;
                    return 0;
                });
            }
            catch { }
            return list;
        }

        /// <summary>FIX OVL-06: 段内是否至少有一行合法 JSON 事件 (决定"预算不足时不能删段")。</summary>
        private static bool HasAnyAuditLine(string content)
        {
            try
            {
                if (string.IsNullOrEmpty(content)) return false;
                int pos = 0;
                while (pos < content.Length)
                {
                    int nl = content.IndexOf('\n', pos);
                    int end = nl < 0 ? content.Length : nl;
                    string line = content.Substring(pos, end - pos).Trim();
                    pos = nl < 0 ? content.Length : nl + 1;
                    if (line.Length >= 2 && line[0] == '{' && line[line.Length - 1] == '}') return true;
                }
            }
            catch { }
            return false;
        }

        /// <summary>FIX OVL-06: 段在"读取→上传"期间是否未被 Guard 追加过 (由大小/修改时间判定)。</summary>
        private static bool AuditSegmentUnchanged(string path, long expectedLen, DateTime expectedMtime)
        {
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists) return true;
                if (expectedLen > 0 && fi.Length != expectedLen) return false;
                if (expectedMtime != DateTime.MinValue && fi.LastWriteTime != expectedMtime) return false;
                return true;
            }
            catch { return false; }
        }

        /// <summary>
        /// FIX OVL-06: 仅当段在读取后没有被追加过才删除/回写, 避免"读完快照→删除"之间
        /// Guard 刚追加的事件被连带删掉 (丢审计事件); 有变化则留到下一轮重传 (允许重复)。
        /// </summary>
        private static void TryRemoveAuditSegmentIfUnchanged(string path, long expectedLen, DateTime expectedMtime)
        {
            if (!AuditSegmentUnchanged(path, expectedLen, expectedMtime)) return;
            TryRemoveAuditSegment(path);
        }

        /// <summary>FIX OVL-06: 删除已上传段; 删除失败用 .done 改名兜底 (失败忽略, 下轮会重发)。</summary>
        private static void TryRemoveAuditSegment(string path)
        {
            try { File.Delete(path); return; } catch { }
            try { File.Move(path, path + ".done"); } catch { }
        }

        /// <summary>FIX OVL-06: 超大 legacy 段分片上传后, 把未上传的尾部写回原文件。</summary>
        private static void RewriteAuditSegmentRemainder(string path, int consumedChars)
        {
            string tmp = path + ".tmp";
            try
            {
                using (StreamReader sr = new StreamReader(path, Encoding.UTF8))
                using (StreamWriter sw = new StreamWriter(tmp, false, new UTF8Encoding(false)))
                {
                    char[] buf = new char[65536];
                    long left = consumedChars;
                    while (left > 0)
                    {
                        int n = sr.Read(buf, 0, (int)Math.Min((long)buf.Length, left));
                        if (n <= 0) break;
                        left -= n;
                    }
                    int m;
                    while ((m = sr.Read(buf, 0, buf.Length)) > 0) sw.Write(buf, 0, m);
                }
                try { File.Replace(tmp, path, null); }
                catch
                {
                    try { File.Delete(path); } catch { }
                    try { File.Move(tmp, path); } catch { }
                }
            }
            catch
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        /// <summary>FIX OVL-05: POST 一批审计事件; 只有 HTTP 2xx 返回 true。
        /// Task 12: AuditPostOverride 是测试注入缝 (生产为 null, 走真实 HttpWebRequest)。</summary>
        private bool PostAuditEvents(string jsonArray)
        {
            if (AuditPostOverride != null)
            {
                return AuditPostOverride(jsonArray);
            }
            string url = string.Format("http://{0}:{1}/api/audit/events", _serverIp, _serverPort);
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Timeout = 5000;
            // FIX OVL-05 (契约 C10-HTTP): 纯内网强制直连 + 响应体读取限时
            req.Proxy = null;
            req.ReadWriteTimeout = 3000;
            req.KeepAlive = false;
            byte[] data = Encoding.UTF8.GetBytes(jsonArray);
            req.ContentLength = data.Length;
            using (Stream stream = req.GetRequestStream())
            {
                stream.Write(data, 0, data.Length);
            }
            using (HttpWebResponse res = (HttpWebResponse)req.GetResponse())
            {
                int code = (int)res.StatusCode;
                return code >= 200 && code < 300;
            }
        }

        /// <summary>
        /// FIX OVL-06 (契约 C1): 审计事件分段上传。避免旧实现 .sending 改名残留导致
        /// "审计事件永久静默停止上传"的死锁, 也避免整文件无上限重发打爆服务端。
        /// Task 12 (spec 9.3): 由 AuditUploadTick 在独立调度线程调用 (不再挂在心跳成功上);
        /// 语义不变 —— 批次/删除/回写/退避与 FIX OVL-06 完全一致, 不改变证据内容。
        /// </summary>
        private void FlushAuditQueue()
        {
            try
            {
                if (DateTime.Now < _auditNextTry) return;              // FIX OVL-06: 退避中
                string dir = AuditDirOverride != null ? AuditDirOverride : AuditDirPath();
                if (dir.Length == 0 || !Directory.Exists(dir)) return;
                string legacyPath = string.IsNullOrEmpty(_auditQueuePath)
                    ? Path.Combine(dir, "audit_queue.jsonl") : _auditQueuePath;
                List<AuditSegment> segs = ListAuditSegments(dir, legacyPath);
                if (segs.Count == 0) return;
                int segBudget = 3;                                     // 单轮最多 3 段
                long byteBudget = 512 * 1024;                          // 单轮合计 ≤512KB
                int used = 0;
                for (int i = 0; i < segs.Count; i++)
                {
                    if (used >= segBudget || byteBudget <= 0) break;
                    AuditSegment seg = segs[i];
                    string content = "";
                    bool wholeFile = false;                            // true=整个文件内容都读进了 content
                    long segLen = 0;                                   // FIX OVL-06: 读时快照, 删/回写前复核
                    DateTime segMtime = DateTime.MinValue;
                    try
                    {
                        FileInfo fi = new FileInfo(seg.Path);
                        if (!fi.Exists || fi.Length <= 0) { TryRemoveAuditSegment(seg.Path); continue; }
                        segLen = fi.Length;
                        try { segMtime = fi.LastWriteTime; } catch { }
                        if (fi.Length <= 2 * 1024 * 1024)
                        {
                            content = File.ReadAllText(seg.Path, Encoding.UTF8);
                            wholeFile = true;
                        }
                        else
                        {
                            // 历史遗留的超大 legacy 段: 只读前 2M 字符, 剩余尾部成功后再写回
                            using (FileStream fs = new FileStream(seg.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                            using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                            {
                                char[] bigBuf = new char[2 * 1024 * 1024];
                                int n = sr.Read(bigBuf, 0, bigBuf.Length);
                                content = n > 0 ? new string(bigBuf, 0, n) : "";
                            }
                        }
                    }
                    catch { continue; }

                    if (string.IsNullOrEmpty(content)) { TryRemoveAuditSegment(seg.Path); continue; }

                    bool needPartial = false;                          // 段装不下时必须分片(仅已封口/legacy 允许)
                    if (!seg.IsLegacy)
                    {
                        // FIX OVL-06: 非 legacy 段优先整段上传 (Guard 可能仍在追加, 不重写它);
                        // 单批受契约限制: ≤剩余字节预算 且 ≤1000 事件 (服务端超限返回 413)。
                        if (!wholeFile)
                        {
                            if ((DateTime.Now - _lastAuditSkipLog).TotalMinutes >= 10)
                            {
                                _lastAuditSkipLog = DateTime.Now;
                                AppendAuditLog("overlay_error.log", "audit segment too large, skipped: " + Path.GetFileName(seg.Path));
                            }
                            continue;
                        }
                        StringBuilder one = new StringBuilder("[");
                        int n1 = 0;
                        int p1 = 0;
                        while (p1 < content.Length)
                        {
                            int nl1 = content.IndexOf('\n', p1);
                            int end1 = nl1 < 0 ? content.Length : nl1;
                            string ln1 = content.Substring(p1, end1 - p1).Trim();
                            p1 = nl1 < 0 ? content.Length : nl1 + 1;
                            if (ln1.Length < 2 || ln1[0] != '{' || ln1[ln1.Length - 1] != '}') continue;
                            if (n1 > 0) one.Append(",");
                            one.Append(ln1);
                            n1++;
                        }
                        if (n1 == 0) { TryRemoveAuditSegment(seg.Path); continue; }
                        one.Append("]");
                        long segBytes = Encoding.UTF8.GetByteCount(content);
                        if (n1 <= 1000 && segBytes <= byteBudget)
                        {
                            bool ok1 = false;
                            try { ok1 = PostAuditEvents(one.ToString()); } catch { ok1 = false; }
                            if (!ok1)
                            {
                                _auditBackoffSec = Math.Min(300, (_auditBackoffSec <= 0 ? 5 : _auditBackoffSec * 2));
                                _auditNextTry = DateTime.Now.AddSeconds(_auditBackoffSec);
                                return;
                            }
                            _auditBackoffSec = 0;
                            _auditNextTry = DateTime.MinValue;
                            // FIX OVL-06: 上传期间若 Guard 又追加了事件则不删, 下轮重传(允许重复)
                            TryRemoveAuditSegmentIfUnchanged(seg.Path, segLen, segMtime);
                            used++;
                            byteBudget -= segBytes;
                            continue;
                        }
                        // 装不下: 仅当该段已"封口"(60 秒内无改动, Guard 大概率已换段)才允许
                        // 分片上传 + 就地回写剩余行; 否则留到下一轮, 绝不改写正在追加的段。
                        if (segMtime == DateTime.MinValue || (DateTime.Now - segMtime).TotalSeconds < 60) continue;
                        needPartial = true;
                    }

                    // legacy 段 或 已封口的非 legacy 段: 按本轮字节预算/事件数取完整行,
                    // 成功后就地写回未上传的剩余行 (legacy 由 Overlay 独占, 封口段已不再追加)。
                    if (seg.IsLegacy || needPartial)
                    {
                        // FIX OVL-06: 混版过渡期旧版 Guard 仍可能往 legacy 追加; 等文件静默
                        // 30 秒再处理, 避免"读完快照 → 回写/删除"之间丢掉刚追加的事件。
                        if (seg.IsLegacy)
                        {
                            DateTime legacyMtime = DateTime.MinValue;
                            try { legacyMtime = File.GetLastWriteTime(seg.Path); } catch { }
                            if ((DateTime.Now - legacyMtime).TotalSeconds < 30) continue;
                        }
                        StringBuilder arr = new StringBuilder("[");
                        int evCount = 0;
                        long takenBytes = 0;
                        int consumedChars = 0;
                        int pos = 0;
                        while (pos < content.Length)
                        {
                            int nl = content.IndexOf('\n', pos);
                            int lineEnd = nl < 0 ? content.Length : nl;
                            string line = content.Substring(pos, lineEnd - pos).Trim();
                            pos = nl < 0 ? content.Length : nl + 1;
                            if (line.Length < 2 || line[0] != '{' || line[line.Length - 1] != '}') { consumedChars = pos; continue; }
                            int need = Encoding.UTF8.GetByteCount(line) + 1;
                            if ((takenBytes + need) > byteBudget || evCount >= 1000) break;
                            if (evCount > 0) arr.Append(",");
                            arr.Append(line);
                            evCount++;
                            takenBytes += need;
                            consumedChars = pos;
                        }
                        if (evCount == 0)
                        {
                            // 预算被前几段耗尽导致一行都放不下: 绝不能删段(会丢事件), 停本轮, 下轮预算重置
                            if (HasAnyAuditLine(content)) break;
                            TryRemoveAuditSegment(seg.Path);   // 空段/非法内容, 与旧实现一致直接清掉
                            continue;
                        }
                        arr.Append("]");
                        bool ok = false;
                        try { ok = PostAuditEvents(arr.ToString()); } catch { ok = false; }
                        if (!ok)
                        {
                            // FIX OVL-06: 非 2xx 一律不删段; 停止本轮并指数退避
                            _auditBackoffSec = Math.Min(300, (_auditBackoffSec <= 0 ? 5 : _auditBackoffSec * 2));
                            _auditNextTry = DateTime.Now.AddSeconds(_auditBackoffSec);
                            return;
                        }
                        _auditBackoffSec = 0;
                        _auditNextTry = DateTime.MinValue;
                        used++;
                        byteBudget -= takenBytes;
                        bool complete = wholeFile && consumedChars >= content.Length;
                        if (complete)
                        {
                            // FIX OVL-06: 上传期间若被追加过则不删, 下轮重传(允许重复), 绝不丢事件
                            TryRemoveAuditSegmentIfUnchanged(seg.Path, segLen, segMtime);
                        }
                        else if (AuditSegmentUnchanged(seg.Path, segLen, segMtime))
                        {
                            RewriteAuditSegmentRemainder(seg.Path, consumedChars);
                        }
                    }
                }
            }
            catch { }
        }

        /// <summary>
        /// Task 12 (spec 9.3): 审计上传的独立 queue signal/scheduler/单在途/退避。
        /// SignalAuditQueue 唤醒调度线程立即检查队列 (进程内未来的审计生产者与测试用);
        /// 跨进程的 Guard 追加段文件没有内存信号, ≤AuditQueuePollMs 的轮询就是触发上界。
        /// </summary>
        internal void SignalAuditQueue()
        {
            AutoResetEvent signal = _auditUploadSignal;
            if (signal != null)
            {
                try { signal.Set(); } catch { }
            }
        }

        /// <summary>
        /// Task 12 (spec 9.3): 一个审计调度轮。队列探测即目录段枚举 (FlushAuditQueue 内部),
        /// 单在途互斥保证同一时刻最多一个上传轮; 退避窗口内本轮直接空转。测试直接驱动
        /// 本方法 (确定性), 生产由 AuditUploadLoop 在唯一后台线程上按 ≤AuditQueuePollMs 轮询。
        /// 返回 true 表示本轮真正执行了一次上传尝试 (含"队列空"的空轮), false 表示在途互斥跳过。
        /// </summary>
        internal bool AuditUploadTick()
        {
            if (Interlocked.Exchange(ref _auditUploadInFlight, 1) == 1) return false;   // 单在途
            try
            {
                FlushAuditQueue();
                return true;
            }
            finally
            {
                Interlocked.Exchange(ref _auditUploadInFlight, 0);
            }
        }

        /// <summary>
        /// Task 12 (spec 9.3): 审计上传调度线程 —— 有且仅有一个后台线程 (不是无界线程池)。
        /// 每轮先尝试一次上传 (启动时积压段立即被看到), 然后 ≤AuditQueuePollMs 等待 queue
        /// signal; 心跳线程/心跳失败与本循环完全无关 (审计与心跳可并行, 互不冻结)。
        /// </summary>
        private void AuditUploadLoop()
        {
            while (_auditUploadRunning)
            {
                try { AuditUploadTick(); } catch { }
                AutoResetEvent signal = _auditUploadSignal;
                if (signal == null || !_auditUploadRunning) break;
                try { signal.WaitOne(AuditQueuePollMs); } catch { }
            }
        }

        // ══════════ v3.5 Task 13 (Watch v1): 本地签名缓存消费循环 (spec 8.3/8.4) ══════════

        /// <summary>
        /// Task 13 (spec 8.4): 启动 Watch 模式专属的本地缓存消费线程 (幂等)。事件提示
        /// (Global\NetGuardPolicyCacheChanged 只读等待, 消费者绝不 reset) + WaitOne 2 秒
        /// 超时兜底 —— 事件只是提示, 丢失由固定 2 秒轮询补齐, 绝不用网络请求补齐。
        /// IsBackground=true: 进程退出不被消费线程拖住。
        /// </summary>
        private void StartWatchCacheLoop()
        {
            if (_watchCacheThread != null) return;
            _watchCacheLoopRunning = true;
            Thread loop = new Thread(WatchCacheLoop);
            loop.IsBackground = true;
            loop.Name = "watch-cache-consumer";
            _watchCacheThread = loop;
            try { loop.Start(); }
            catch { _watchCacheThread = null; _watchCacheLoopRunning = false; }
        }

        private void WatchCacheLoop()
        {
            WatchV1PolicyEvent hintEvent = null;
            while (_watchCacheLoopRunning)
            {
                try
                {
                    if (hintEvent == null)
                    {
                        hintEvent = WatchV1PolicyEvent.TryOpenConsumerEvent(WatchEventName());
                    }
                    if (hintEvent != null)
                    {
                        hintEvent.WaitOne(WatchV1PolicyEvent.ConsumerPollIntervalMs);   // 提示等待, 2 秒超时兜底
                    }
                    else
                    {
                        Thread.Sleep(WatchV1PolicyEvent.ConsumerPollIntervalMs);
                    }
                    RunWatchCacheTick();
                }
                catch { }
            }
        }

        /// <summary>Task 13: 本机提示事件名 (生产为 Global\NetGuardPolicyCacheChanged)。</summary>
        private string WatchEventName()
        {
            return string.IsNullOrEmpty(WatchEventNameOverride)
                ? WatchV1PolicyEvent.ProductionName
                : WatchEventNameOverride;
        }

        /// <summary>
        /// Task 13: 读取策略缓存 wire (测试缝优先, 生产为 HKLM 单值)。
        /// </summary>
        private string ReadPolicyCacheWire()
        {
            if (WatchCacheStoreOverride != null)
            {
                try
                {
                    string wire = WatchCacheStoreOverride.Load();
                    return wire == null ? "" : wire;
                }
                catch { return ""; }
            }
            return ReadHklmPolicyText();
        }

        /// <summary>
        /// Task 13 (spec 8.3/8.4): Watch 模式的一次本地消费。唤醒后重新读取完整缓存并验签
        /// (绝不信任事件内容), 比较 cacheSeq 与会话活动态; ready 且活动会话应用 wire 的业务 KV
        /// 并封送 UI 线程立即重绘, pending/revoked 或非活动会话应用同一固定 SafeBaseline (上一
        /// 用户的 badge_pos/emp_id 等绝不残留); 验签失败一律失败关闭 (保持最后已应用内容)。
        /// Task 14 (spec 8.3): 快照的明文 watch_username/watch_session_id 与本机规范化
        /// Environment.UserName+会话比较, 缺失或不匹配一律同一固定 SafeBaseline —— Service
        /// 停机也绝不能让 B 会话应用 A 的 ready KV; 匹配态翻转回来时同一 cacheSeq 重新消费。
        /// 本地没有 v1 wire 时 (Service 侧回滚旧版), 沿用旧验签逻辑消费 legacy wire ——
        /// 依旧零网络请求。返回 true 表示应用了新的本地缓存内容。
        /// internal: guard 测试逐 tick 驱动。
        /// </summary>
        internal bool RunWatchCacheTick()
        {
            if (_bundleMode != WatchV1BundleMode.Watch) return false;
            try
            {
                WatchV1CacheSnapshot snapshot = WatchCacheReader().ReadVerified();
                if (snapshot != null)
                {
                    bool interactive = !_uiSessionLocked;
                    bool identityMatches = WatchV1ConsumerIdentity.MatchesLocalIdentity(snapshot);
                    if (snapshot.CacheSeq == _watchAppliedCacheSeq
                        && interactive == _watchAppliedInteractive
                        && identityMatches == _watchAppliedIdentityMatch)
                    {
                        if (snapshot.State == WatchV1CacheState.Ready && interactive && identityMatches)
                            return false;   // a real ready KV is never composed with style
                        string recomposed = ComposeStyleIfBaseline(WatchV1SafeBaseline.KvText);
                        if (recomposed == _lastAppliedStyleBaselineKv) return false;
                        ApplyPolicyKeyValueLines(recomposed.Replace("\r\n", "\n").Split('\n'));
                        _lastAppliedStyleBaselineKv = recomposed;
                        return true;   // style-only repair/change; every Watch fence stays unchanged
                    }
                    ApplyWatchSnapshot(snapshot, interactive, identityMatches);
                    _watchAppliedCacheSeq = snapshot.CacheSeq;
                    _watchAppliedInteractive = interactive;
                    _watchAppliedIdentityMatch = identityMatches;
                    return true;
                }
                // 没有 v1 wire: 旧服务端的 legacy wire (或空) —— 旧验签消费路径, 依旧零网络
                string text = ReadPolicyCacheWire();
                if (string.IsNullOrEmpty(text) || text == _lastWatchLegacyText) return false;
                _lastWatchLegacyText = text;
                if (!IsPolicyTextTrusted(text)) return false;
                ApplyVerifiedPolicyText(text);
                return true;
            }
            catch
            {
                return false;   // 消费失败保持最后已应用内容 (失败关闭)
            }
        }

        /// <summary>
        /// Task 13 (spec 8.3): 应用一条验签通过的快照。ready、活动会话且身份匹配应用完整业务 KV;
        /// identity-pending/revoked、非活动会话或身份不匹配应用同一固定 SafeBaseline —— wire 的
        /// KV 块本身即逐字节等于 SafeBaseline (Task 8 冻结契约), 这里仍显式从常量取, 永不信任
        /// pending/revoked 状态或他人会话下的 wire 业务内容; 非活动会话绝不消费活动用户专属内容,
        /// 身份不匹配时同理, 同样冻结 SafeBaseline。
        /// ApplyPolicyKeyValueLines 内部已封送 UI 线程立即重绘 (RenderDirtyReason.Policy)。
        /// </summary>
        private void ApplyWatchSnapshot(WatchV1CacheSnapshot snapshot, bool interactive, bool identityMatches)
        {
            bool consumeReady = snapshot.State == WatchV1CacheState.Ready && interactive && identityMatches;
            string kv = consumeReady ? snapshot.Kv : ComposeStyleIfBaseline(WatchV1SafeBaseline.KvText);
            _lastAppliedStyleBaselineKv = consumeReady ? null : kv;
            ApplyPolicyKeyValueLines(kv.Replace("\r\n", "\n").Split('\n'));
        }

        /// <summary>
        /// Task 12 (spec 9.3): 启动独立审计上传调度线程 (生产 WatermarkForm() 构造里, 心跳
        /// 定时器之后调用; 幂等)。IsBackground=true: 进程退出不被审计上传拖住。
        /// </summary>
        private void StartAuditUploadScheduler()
        {
            if (_auditUploadThread != null) return;
            _auditUploadSignal = new AutoResetEvent(false);
            _auditUploadRunning = true;
            Thread loop = new Thread(AuditUploadLoop);
            loop.IsBackground = true;
            loop.Name = "audit-upload";
            _auditUploadThread = loop;
            try { loop.Start(); } catch { _auditUploadThread = null; _auditUploadRunning = false; }
        }

        private string ReplaceVariable(string template, string varName, string realValue)
        {
            if (string.IsNullOrEmpty(template)) return "";
            string val = realValue == null ? "" : realValue;
            return Regex.Replace(template, "\\{" + Regex.Escape(varName) + "\\}", delegate(Match m) { return val; }, RegexOptions.IgnoreCase);
        }

        // Background sampling is split between MonitorSamplingWorker (per-monitor watermarks)
        // and BackgroundSamplingCoordinator.SampleWholeScreenBadgeLuminance (legacy badge input).
        // Both use GdiMonitorPixelSampler's existing 128x72 HALFTONE/40-point median algorithm;
        // the same single StretchBlt/LockBits pass now also emits the 4x3 MonitorSampleGrid.

        /// <summary>
        /// FIX OVL-11: 重绘异常兜底 —— 单帧失败 (内存不足/显卡驱动异常/虚拟屏异常大) 只记限流
        /// 日志并保持上一帧, 绝不让异常静默把水印打挂; 日志 1 次/5 分钟, 避免写爆磁盘。
        /// </summary>
        internal void SafeRedrawLayeredWatermark()
        {
            try
            {
                RedrawLayeredWatermark();
            }
            catch (Exception ex)
            {
                _renderDiagnosticSnapshot.LastUiOperation = "frame-build";
                EmitRenderDiagnostic("frame", "build-failed", FrameDiagnosticFields(DiagnosticError(ex)));
            }
        }

        /// <summary>
        /// 核心渲染：使用 32位 ARGB 硬件分层图层 (UpdateLayeredWindow) 进行 ClearType 抗锯齿平滑渲染。
        /// 彻底根除 Windows 传统 ColorKey 产生的黑边、锯齿与点阵残影！
        /// </summary>
        /// <summary>
        /// 核心渲染：使用 32位 ARGB 硬件分层图层 (UpdateLayeredWindow) 进行 ClearType 抗锯齿平滑渲染。
        /// FIX-B B-1 (OVL-04) 性能改造, 视觉与旧实现逐像素一致:
        ///   1) 渲染签名短路: 无时间模板未被改动时整帧不重绘 (只保留置顶/WDA 巡检);
        ///      含 {time} 时签名含秒级时间, 只在秒变化时重绘;
        ///   2) 全屏帧缓冲复用: 尺寸不变就复用同一张 Bitmap, 每帧只 Clear, 不再每秒 new 8MB;
        ///   3) 周期位图平铺: 只把"两块水印"(spacingX × 2*spacingY 的周期)渲染一次, 再用
        ///      TextureBrush 轴对齐 1:1 填充整屏 —— 42 块矢量绘制降为 1 次周期渲染 + 1 次填充,
        ///      且不经过旋转重采样, 文字清晰度与旧实现完全一致。
        /// </summary>
        private TopologySnapshot CurrentRenderingTopology()
        {
            return _renderTopologyOverrideSet ? _renderTopologyOverride : _topologyTracker.Current;
        }

        public void RedrawLayeredWatermark()
        {
            TopologySnapshot topology = CurrentRenderingTopology();
            if (topology == null || topology.Monitors.Count == 0) return;
            // Task 3 (统一局部合成): 单屏 global 继续走 legacy 单屏路径; local 作用域 (单屏/多屏)
            // 统一走多屏合成路径 —— 单屏 local 也要按格桶分桶渲染。
            bool localScope = _monitorBucketCache != null && _monitorBucketCache.Scope == AdaptiveScope.Local;
            if (topology.Monitors.Count == 1 && !localScope) RedrawLegacySingleMonitorWatermark(topology);
            else RedrawMultiMonitorWatermark(topology);
        }

        private void RedrawLegacySingleMonitorWatermark(TopologySnapshot topology)
        {
            RedrawWatermarkFrame(topology, false);
        }

        private void RedrawMultiMonitorWatermark(TopologySnapshot topology)
        {
            _multiMonitorComposeCount++;
            RedrawWatermarkFrame(topology, true);
        }

        private void RedrawWatermarkFrame(TopologySnapshot topology, bool multiMonitor)
        {
            BeatUi("frame-build");
            _renderDiagnosticSnapshot.LastUiOperation = "frame-build";
            DateTime redrawStarted = DateTime.Now;
            Rectangle bounds = topology.VirtualBounds;
            if (bounds.Width <= 0 || bounds.Height <= 0) return;
            _candidateTopology = topology;
            _candidateRenderBounds = bounds;
            _candidateRenderSig = "";

            // ── FIX-B B-1: 先算文本与参数, 组成渲染签名; 签名未变化则整帧短路 ──
            string curUser = Environment.UserName;
            string curHost = Environment.MachineName;
            string curIp = GetLocalIP();
            string curMac = GetLocalMac();
            // v3.0.8: 时间格式可配 (time_format, 默认 yyyy-MM-dd HH:mm); 非法/空格式回退秒级默认。
            // 无秒格式下 displayText 每分钟才变化, 渲染签名 (displayText 为首项) 自动把重绘降为每分钟一次。
            DateTime curNow = DateTime.Now;
            string curTime;
            try
            {
                if (string.IsNullOrEmpty(_timeFormat)) curTime = curNow.ToString("yyyy-MM-dd HH:mm:ss");
                else curTime = curNow.ToString(_timeFormat);
            }
            catch (FormatException)   // 非法格式字符: 回退默认秒级格式
            {
                curTime = curNow.ToString("yyyy-MM-dd HH:mm:ss");
            }
            string curEmpId = string.IsNullOrEmpty(_empId) ? ("EMP-" + Math.Abs(curUser.GetHashCode() % 90000 + 10000)) : _empId;
            string curDept = string.IsNullOrEmpty(_dept) ? "核心业务研发部" : _dept;

            string displayText = _watermarkTemplate;
            displayText = ReplaceVariable(displayText, "username", curUser);
            displayText = ReplaceVariable(displayText, "user", curUser);
            displayText = ReplaceVariable(displayText, "empId", curEmpId);
            displayText = ReplaceVariable(displayText, "empid", curEmpId);
            displayText = ReplaceVariable(displayText, "dept", curDept);
            displayText = ReplaceVariable(displayText, "department", curDept);
            displayText = ReplaceVariable(displayText, "ip", curIp);
            displayText = ReplaceVariable(displayText, "mac", curMac);
            displayText = ReplaceVariable(displayText, "deviceId", curHost);
            displayText = ReplaceVariable(displayText, "deviceid", curHost);
            displayText = ReplaceVariable(displayText, "host", curHost);
            displayText = ReplaceVariable(displayText, "hostname", curHost);
            displayText = ReplaceVariable(displayText, "time", curTime);
            displayText = ReplaceVariable(displayText, "timestamp", curTime);

            int safeOpacity = Math.Max(1, Math.Min(255, _opacity));
            string[] lines = displayText.Replace("\\n", "\n").Split(new char[] { '\n' });
            // v3.0.11: 模板含 '<' 走 HTML 子集引擎 (先建解析树, 布局在拿到 Graphics 后做);
            // 否则走旧标记管线 (v3.0.10 ParseWmLines 零变化)。displayText (含标记/HTML) 已是
            // 整帧/周期签名首项, 内容变化自动触发重绘, 无需新增签名项。
            bool htmlMode = displayText.IndexOf('<') >= 0;
            HNode htmlRoot = null;
            WmLine[] wl = null;
            if (htmlMode)
            {
                htmlRoot = ParseHtmlTree(displayText);
                wl = new WmLine[0];   // 布局在下方 (需 Graphics 测量; 签名短路时直接返回)
            }
            else
            {
                wl = ParseWmLines(lines);
            }
            // v2.17: resolve against installed fonts (XP has no YaHei; falls back to SimHei/SimSun)
            string targetFontFamily = ResolveFontFamily(_fontFamily);

            string renderSig = multiMonitor
                ? BuildMultiMonitorRenderSignature(displayText, targetFontFamily, topology)
                : BuildRenderSignature(displayText, bounds, targetFontFamily);
            _candidateRenderSig = renderSig;
            if (renderSig == _presentedRenderSig && _frameBitmap != null
                && _frameBitmap.Width == bounds.Width && _frameBitmap.Height == bounds.Height)
            {
                // 画面内容与上一帧完全一致 (无时间模板/同一秒内重复调用): 不重绘、不 ULW
                return;
            }

            Interlocked.Increment(ref _renderDiagnosticSnapshot.LatestFrameSequence);
            Bitmap bitmap = EnsureFrameBitmap(bounds);
            if (bitmap == null) return;

            using (Graphics g = Graphics.FromImage(bitmap))
            {
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit; // 消除一切黑边锯齿，丝滑文字抗锯齿！
                g.Clear(Color.Transparent);   // FIX-B B-1: 复用帧缓冲必须先清空
                _renderOperationStats.FrameClearCount++;

                // v3.0.11: HTML 布局 (块坐标已含全部定位; 边框/单元格背景矩形存 _wmBorders/_wmCellBgs, 与文字同帧)
                List<WmBorder> wmBorders = null;
                List<WmCellBg> wmCellBgs = null;
                if (htmlMode)
                {
                    WmFontCache layoutFonts = new WmFontCache(targetFontFamily);
                    try { wl = LayoutHtmlBlocks(htmlRoot, g, layoutFonts, out wmBorders, out wmCellBgs); }
                    finally { layoutFonts.DisposeAll(); }
                }
                _wmBorders = wmBorders;
                _wmCellBgs = wmCellBgs;

                // v3.0.10: 逐行行高 (行内最大 run 字号 × _lineSpacing)/累计行起点/总高 totalH —— 纯算术, 不依赖 Graphics
                float totalH = ComputeLineOffsets(wl);

                // ── 右上角标语区域计算 (v2.9) ──
                // v3.0.8: badge_per_monitor 开启时按 canonical MonitorKey 拓扑逐屏各算一份
                // (每屏位图本地坐标 = 屏 Bounds - 虚拟屏原点; 比例换算/钳制改用该屏宽高);
                // 关闭时保持旧版虚拟屏单份逻辑。枚举重排只改变输入顺序, 不改变 key/投影顺序。
                // v3.0.16: move 模式按"每屏独立悬停态"逐屏替换镜像位置 —— 悬停屏换该屏自己的
                // 1000-posX/1000-posY (margin 分支换该屏对角), 未悬停屏保持源位置; 不再全局替换。
                // badgeSourceRects 始终存源位置 (hover tick 判定锚), 防止"标语移走后判定锚跟着动"的振荡。
                string hovAction = EffectiveHoverAction();
                List<Rectangle> badgeSourceRects = new List<Rectangle>();
                List<Rectangle> badgeRects = new List<Rectangle>();
                List<MonitorKey> badgeMonitorKeys = null;
                if (_badgeEnabled && _badgeText != null && _badgeText.Length > 0)
                {
                    Font bf = null;
                    try
                    {
                        bf = new Font(targetFontFamily, _badgeFontSize, FontStyle.Bold);
                        SizeF ts = g.MeasureString(_badgeText, bf);
                        int bPadX = 16, bPadY = 9;
                        int bw = (int)ts.Width + bPadX * 2 + 6, bh = (int)ts.Height + bPadY * 2;
                        badgeSourceRects = ComputeBadgeRects(bounds, bw, bh, _badgePosX, _badgePosY, out badgeMonitorKeys);
                        badgeRects = new List<Rectangle>(badgeSourceRects);
                        UpdateBadgeMonitorState(badgeMonitorKeys, badgeSourceRects);
                        SyncBadgeHoverProjection(badgeMonitorKeys);
                        if (hovAction == "move" && _badgeHoverHiddenPer != null)
                        {
                            // 镜像公式: 比例定位 0~1000 取 1000-p; margin 分支用哨兵 -2 换到对角 margin
                            List<MonitorKey> mirroredKeys;
                            List<Rectangle> mirrored = ComputeBadgeRects(bounds, bw, bh,
                                _badgePosX < 0 ? -2 : 1000 - _badgePosX,
                                _badgePosY < 0 ? -2 : 1000 - _badgePosY, out mirroredKeys);
                            // 逐屏替换: 只把悬停屏换成该屏自己的镜像 rect (mirrored 与源按 canonical key 顺序同长)
                            if (mirrored.Count == badgeSourceRects.Count)
                            {
                                for (int bi = 0; bi < badgeRects.Count; bi++)
                                {
                                    if (bi < _badgeHoverHiddenPer.Count && _badgeHoverHiddenPer[bi])
                                        badgeRects[bi] = mirrored[bi];
                                }
                            }
                        }
                    }
                    catch { badgeSourceRects.Clear(); badgeRects.Clear(); }
                    finally { if (bf != null) bf.Dispose(); }
                }

                // 悬停状态维护: 缓存源位置供 hover 定时器判定; 每屏字典按 MonitorKey 保留状态,
                // badge 禁用/文字为空时清空; 单份虚拟屏标语继续使用一个旧版 bool 投影。
                if (badgeRects.Count == 0)
                {
                    _badgeRectCache = null;
                    _badgeMonitorKeyCache = null;
                    _badgeHoverHiddenPer = null;
                    _badgeHoverByMonitorKey.Clear();
                    _badgeRectByMonitorKey.Clear();
                }
                else
                {
                    _badgeRectCache = badgeSourceRects;
                    _badgeMonitorKeyCache = badgeMonitorKeys;
                    SyncBadgeHoverProjection(_badgeMonitorKeyCache);
                }
                // 让位集合: 逐屏组装, 集合内容/顺序与绘制 rects 完全一致 ——
                //   hide  + 悬停屏 = 不入集合 (水印铺回该角, 其余屏照常让位);
                //   move  + 悬停屏 = 该屏镜像 rect (对角让位, 水印在源角铺回);
                //   未悬停屏 (含 none 模式) = 源 rect (水印让位)。
                List<Rectangle> badgeSkipRects = null;
                if (badgeRects.Count > 0)
                {
                    badgeSkipRects = new List<Rectangle>(badgeRects.Count);
                    if (hovAction == "hide")
                    {
                        for (int bi = 0; bi < badgeRects.Count; bi++)
                        {
                            bool hidden = _badgeHoverHiddenPer != null && bi < _badgeHoverHiddenPer.Count && _badgeHoverHiddenPer[bi];
                            if (!hidden) badgeSkipRects.Add(badgeRects[bi]);
                        }
                    }
                    else
                    {
                        // move: badgeRects[bi] 已是"悬停屏=镜像 / 未悬停屏=源"; none: 全部源 rect
                        for (int bi = 0; bi < badgeRects.Count; bi++) badgeSkipRects.Add(badgeRects[bi]);
                    }
                }

                // ── FIX-B B-1: 周期位图渲染 + TextureBrush 一次平铺 ──
                if (_watermarkEnabled)
                {
                    if (multiMonitor)
                    {
                        DrawMultiMonitorWatermark(g, topology, displayText, wl, targetFontFamily,
                            safeOpacity, totalH, badgeSkipRects);
                    }
                    else
                    {
                    bool periodOk = EnsureWatermarkPeriod(displayText, wl, targetFontFamily, safeOpacity);
                    if (periodOk && _periodBitmap != null)
                    {
                        if (!_stampContentBox.IsEmpty)
                        {
                            using (TextureBrush tb = new TextureBrush(_periodBitmap, WrapMode.Tile))
                            {
                                // 与旧实现 x 起点 -100 / y 起点 40 对齐; 周期 = spacingX × 2*spacingY
                                // P1-1: 先缩后移 (M = S×T, 图案点 p → p/s + t), 锚点落在 1x 坐标 t,
                                // 与矢量路径/让位清除/左缘修复的坐标系一致。旧顺序 M = T×S 把锚点映射到
                                // t/s (默认字号 ≤13 → scale=3 的所有部署必现), 让位清除框与实际图案
                                // 错位 t·(1-1/s) 像素。这是 b46919a 环绕副本修复的同族残留 —— 两处矩阵
                                // 不同: 周期位图内 pg 平移用 Append 是因为 pg 已带默认 Prepend 的
                                // ScaleTransform(s); 此处 brush 无预置变换, 缩放 Prepend 再平移 Append
                                // 得到同样结构 (平移按 1x 世界坐标应用)。
                                // s=1 时跳过缩放调用, M = T 与现状逐位一致。
                                if (_periodScale > 1)
                                    tb.ScaleTransform(1f / _periodScale, 1f / _periodScale, System.Drawing.Drawing2D.MatrixOrder.Prepend); // v3.0: 超采样缩回 (先缩)
                                tb.TranslateTransform((float)_tileOriginX, (float)_tileOriginY, System.Drawing.Drawing2D.MatrixOrder.Append);  // 后移 (1x 世界坐标)
                                g.FillRectangle(tb, 0, 0, bounds.Width, bounds.Height);
                            }
                            ClearSkippedWatermarkTiles(g, bounds, badgeSkipRects, totalH);
                            RepairLeftEdgeTiles(g, bounds, badgeSkipRects, wl, targetFontFamily, safeOpacity, totalH);
                        }
                    }
                    else
                    {
                        DrawWatermarkTilesByVector(g, bounds, badgeSkipRects, wl, targetFontFamily, safeOpacity, totalH);
                    }
                    }
                }

                // ── 右上角标语绘制 (v2.9): 独立模块, 平铺水印已在此区域让位 ──
                // v3.0.8: 多屏标语 —— 底纹+文字按 badgeRects 逐屏绘制; 与单 rect 无关的
                // bPadX/bPadY/bgr/描边色等提到循环外只算一次, 循环内只做 per-rect 的坐标绘制。
                // v3.0.16: 每屏独立悬停态 —— hide+悬停屏只跳过本屏绘制, 其余屏照常绘制;
                // move 悬停屏 badgeRects 已是该屏对角镜像位置, 照常绘制。
                if (badgeRects.Count > 0)
                {
                    Font bfont = null;
                    try
                    {
                        bfont = new Font(targetFontFamily, _badgeFontSize, FontStyle.Bold);
                        int bPadX = 16, bPadY = 9;
                        // 底色条: v2.10 管理员可指定颜色; 未指定(-1)时按屏幕亮度自动取反差深/浅色
                        int bgr, bgg, bgb;
                        if (_badgeBgR < 0)
                        {
                            int bgLum2 = _bgLuminance < 0 ? 150 : _bgLuminance;
                            bool darkScr = bgLum2 < 128;
                            bgr = darkScr ? 22 : 248; bgg = darkScr ? 26 : 248; bgb = darkScr ? 34 : 250;
                        }
                        else { bgr = Math.Max(0, Math.Min(255, _badgeBgR)); bgg = Math.Max(0, Math.Min(255, _badgeBgG)); bgb = Math.Max(0, Math.Min(255, _badgeBgB)); }
                        // 文字: 标语自有颜色 + 管理员可调透明度 (v2.10) + 反差描边, 保证深/浅色背景下都清晰
                        float emSize2 = bfont.Size * (g.DpiX / 72f);
                        Color bcol = Color.FromArgb(Math.Max(0, Math.Min(255, _badgeTextAlpha)), Math.Max(0, Math.Min(255, _badgeR)), Math.Max(0, Math.Min(255, _badgeG)), Math.Max(0, Math.Min(255, _badgeB)));
                        int blum = (_badgeR * 299 + _badgeG * 587 + _badgeB * 114) / 1000;
                        int boR = blum >= 128 ? 15 : 250, boG = blum >= 128 ? 18 : 250, boB = blum >= 128 ? 24 : 252;
                        for (int bi = 0; bi < badgeRects.Count; bi++)
                        {
                            // v3.0.16: hide + 该屏悬停 → 只跳过本屏 (其余屏照常画, 不再整体隐藏)
                            if (hovAction == "hide" && _badgeHoverHiddenPer != null
                                && bi < _badgeHoverHiddenPer.Count && _badgeHoverHiddenPer[bi]) continue;
                            Rectangle badgeRect = badgeRects[bi];
                            // badgeBgAlpha=0 与控制台“无底色”语义一致: 底纹和边框都不绘制;
                            // 文字及其独立反差描边仍按 badgeTextAlpha 正常绘制。
                            if (_badgeBgAlpha > 0)
                            {
                                using (GraphicsPath rp = RoundedRectPath(badgeRect, 8f))
                                using (SolidBrush bgBrush = new SolidBrush(Color.FromArgb(Math.Max(0, Math.Min(255, _badgeBgAlpha)), bgr, bgg, bgb)))
                                using (Pen borderPen = new Pen(Color.FromArgb(Math.Min(255, _badgeBgAlpha + 60), bgr, bgg, bgb), 1f))
                                {
                                    g.FillPath(bgBrush, rp);
                                    g.DrawPath(borderPen, rp);
                                }
                            }
                            using (GraphicsPath gp = new GraphicsPath())
                            using (SolidBrush tb = new SolidBrush(bcol))
                            using (Pen op = new Pen(Color.FromArgb(Math.Min(150, Math.Max(0, _badgeTextAlpha)), boR, boG, boB), Math.Max(1.4f, _badgeFontSize / 8f)))
                            {
                                gp.AddString(_badgeText, bfont.FontFamily, (int)bfont.Style, emSize2,
                                    new PointF(badgeRect.X + bPadX, badgeRect.Y + bPadY), StringFormat.GenericDefault);
                                g.DrawPath(op, gp);
                                g.FillPath(tb, gp);
                            }
                        }
                    }
                    catch { }
                    finally { if (bfont != null) bfont.Dispose(); }
                }
            }

            // 调用 Windows 底层 UpdateLayeredWindow API 进行无锯齿硬件合成
            int ulwErr = 0;
            string presentationError = "";
            bool ulwOk = false;
            BeatUi("ulw-present");
            _renderDiagnosticSnapshot.LastUiOperation = "ulw-present";
            Interlocked.Increment(ref _renderDiagnosticSnapshot.LatestUlwSequence);
            try
            {
                if (_layeredFramePresenter != null) _renderOperationStats.UlwCallCount++;
                ulwOk = PresentLayeredFrame(bitmap, bounds, out ulwErr);
            }
            catch (Exception ex)
            {
                presentationError = DiagnosticError(ex);
                try { if (ulwErr == 0) ulwErr = Marshal.GetLastWin32Error(); } catch { }
            }

            if (ulwOk)
            {
                // Only the FIRST real present ends the startup window; repeated presents
                // never move the arm baseline or suppress a later genuine UI stall.
                Interlocked.CompareExchange(ref _uiWatchdogArmedTicks, DateTime.Now.Ticks, 0L);
                _renderOperationStats.PresentedSequence++;
                Interlocked.Increment(ref _renderDiagnosticSnapshot.PresentedSequence);
                _presentedRenderSig = renderSig;
                _presentedRenderBounds = bounds;
                _presentedTopology = topology;
                _renderDutyScheduler.OnUlwSucceeded();
                StopUlwRetryTimer();
                // v2.25: 重绘刚用完一整张屏幕位图, 若工作集明显偏高就还给系统
                // FIX-B Lead 集成调整: 帧缓冲常驻后工作集基线抬高 ~8MB(1080p)~33MB(4K);
                // 固定阈值会导致每 60 秒把帧缓冲换出、下一帧再换入(老机械盘一次明显 I/O)。
                // 阈值改为 60MB + 帧缓冲大小, 只回收真正的异常增长。
                // FIX-C: 工作集回收移到线程池, 避免 UI 线程 SetProcessWorkingSetSize 在 Win7 机械盘上卡数秒
                QueueWorkingSetTrim(60 + CachedFrameMB());
                try
                {
                    double elapsed = (DateTime.Now - redrawStarted).TotalMilliseconds;
                    if (elapsed > 2000) LogSlowRedraw(elapsed);
                }
                catch { }
            }
            else
            {
                _renderDutyScheduler.OnUlwFailed();
                RestartUlwRetryTimer();
                string fields = "win32=" + ulwErr.ToString(CultureInfo.InvariantCulture) +
                    " retry=" + _renderDutyScheduler.LastUlwRetryDelayMs.ToString(CultureInfo.InvariantCulture) +
                    " presented=" + Interlocked.Read(ref _renderDiagnosticSnapshot.PresentedSequence).ToString(CultureInfo.InvariantCulture) +
                    " dimensions=" + bounds.Width.ToString(CultureInfo.InvariantCulture) + "x" + bounds.Height.ToString(CultureInfo.InvariantCulture) +
                    " ulwSeq=" + Interlocked.Read(ref _renderDiagnosticSnapshot.LatestUlwSequence).ToString(CultureInfo.InvariantCulture);
                if (presentationError.Length > 0) fields += " error=" + presentationError;
                EmitRenderDiagnostic("ulw", "present-failed", fields);
            }
        }

        private void RestartUlwRetryTimer()
        {
            if (_ulwRetryTimer == null) return;
            try
            {
                _ulwRetryTimer.Stop();
                _ulwRetryTimer.Interval = 1000;
                _ulwRetryTimer.Start();
            }
            catch { }
        }

        private void StopUlwRetryTimer()
        {
            try { if (_ulwRetryTimer != null) _ulwRetryTimer.Stop(); } catch { }
        }

        private bool PresentLayeredFrame(Bitmap bitmap, Rectangle bounds, out int win32Error)
        {
            if (_layeredFramePresenter != null)
                return _layeredFramePresenter.Present(bitmap, bounds, out win32Error);

            win32Error = 0;
            IntPtr screenDc = IntPtr.Zero;
            IntPtr memDc = IntPtr.Zero;
            IntPtr hBitmap = IntPtr.Zero;
            IntPtr oldBitmap = IntPtr.Zero;
            try
            {
                screenDc = GetDC(IntPtr.Zero);
                if (screenDc == IntPtr.Zero)
                {
                    win32Error = Marshal.GetLastWin32Error();
                    return false;
                }
                memDc = CreateCompatibleDC(screenDc);
                if (memDc == IntPtr.Zero)
                {
                    win32Error = Marshal.GetLastWin32Error();
                    return false;
                }
                hBitmap = bitmap.GetHbitmap(Color.FromArgb(0)); // 纯透明 Alpha 底色
                if (hBitmap == IntPtr.Zero)
                {
                    win32Error = Marshal.GetLastWin32Error();
                    return false;
                }
                oldBitmap = SelectObject(memDc, hBitmap);

                SIZE size = new SIZE(bounds.Width, bounds.Height);
                POINT pointSource = new POINT(0, 0);
                POINT topPos = new POINT(bounds.X, bounds.Y);
                BLENDFUNCTION blend = new BLENDFUNCTION();
                blend.BlendOp = AC_SRC_OVER;
                blend.BlendFlags = 0;
                blend.SourceConstantAlpha = 255;
                blend.AlphaFormat = AC_SRC_ALPHA;

                _renderOperationStats.UlwCallCount++;
                bool ulwOk = UpdateLayeredWindow(this.Handle, screenDc, ref topPos, ref size,
                    memDc, ref pointSource, 0, ref blend, ULW_ALPHA);
                if (!ulwOk) win32Error = Marshal.GetLastWin32Error();
                return ulwOk;
            }
            catch
            {
                try { if (win32Error == 0) win32Error = Marshal.GetLastWin32Error(); } catch { }
                return false;
            }
            finally
            {
                if (hBitmap != IntPtr.Zero)
                {
                    if (memDc != IntPtr.Zero && oldBitmap != IntPtr.Zero) SelectObject(memDc, oldBitmap);
                    DeleteObject(hBitmap);
                }
                if (memDc != IntPtr.Zero) DeleteDC(memDc);
                if (screenDc != IntPtr.Zero) ReleaseDC(IntPtr.Zero, screenDc);
            }
        }

        /// <summary>FIX-B Lead: 当前帧缓冲占用 MB (未分配返回 0), 用于动态工作集回收阈值。</summary>
        private long CachedFrameMB()
        {
            try
            {
                if (_frameBitmap == null) return 0;
                return ((long)_frameBitmap.Width * (long)_frameBitmap.Height * 4L) / (1024L * 1024L);
            }
            catch { return 0; }
        }

        private Bitmap CreateFrameSurface(int width, int height, PixelFormat format)
        {
            if (_frameSurfaceFactory != null) return _frameSurfaceFactory.Create(width, height, format);
            return new Bitmap(width, height, format);
        }

        /// <summary>FIX-B B-1: 全屏帧缓冲复用 (尺寸变化才重建), 避免每秒 new 8MB 位图。</summary>
        private Bitmap EnsureFrameBitmap(Rectangle bounds)
        {
            if (_frameBitmap == null || _frameBitmap.Width != bounds.Width || _frameBitmap.Height != bounds.Height)
            {
                // Allocate the replacement first. Allocation failure retains the last OS-presented image.
                Bitmap replacement = CreateFrameSurface(bounds.Width, bounds.Height, PixelFormat.Format32bppArgb);
                if (replacement == null) throw new OutOfMemoryException("Frame surface factory returned null.");
                Bitmap previous = _frameBitmap;
                _frameBitmap = replacement;
                if (previous != null) { try { previous.Dispose(); } catch { } }
            }
            return _frameBitmap;
        }

        /// <summary>FIX-B B-1: 整帧渲染签名 (文本/参数/虚拟屏/亮度分桶/徽标), 未变化则跳过重绘。</summary>
        private string BuildRenderSignature(string displayText, Rectangle bounds, string fontFamily)
        {
            StringBuilder sb = new StringBuilder(256);
            sb.Append(displayText).Append('\n')
              .Append(bounds.X).Append(',').Append(bounds.Y).Append(',').Append(bounds.Width).Append(',').Append(bounds.Height).Append('\n')
              .Append(_opacity).Append(',').Append(_fontSize).Append(',').Append(_isBold).Append(',').Append(fontFamily).Append('\n')
              .Append(_watermarkEnabled).Append('\n')
              .Append(_colorR).Append(',').Append(_colorG).Append(',').Append(_colorB).Append('\n')
              .Append(_spacingX).Append(',').Append(_spacingY).Append(',').Append(_angle).Append(',').Append(_adaptiveColor).Append(',').Append(_wmOutline).Append(',')
              .Append(_wmOutlineWidth).Append(',').Append(_wmOutlineColorRgb).Append(',').Append(_wmOutlineAlpha).Append(',')
              .Append(_lineSpacing.ToString(CultureInfo.InvariantCulture)).Append('\n')
              .Append(_tileOriginX).Append(',').Append(_tileOriginY).Append(',').Append(_adaptiveStrength).Append('\n')
              .Append(LuminanceBucket()).Append('\n')
              .Append(_badgeEnabled).Append(',').Append(_badgeText).Append(',').Append(_badgeFontSize).Append('\n')
              .Append(_badgeR).Append(',').Append(_badgeG).Append(',').Append(_badgeB).Append('\n')
              .Append(_badgeMarginRight).Append(',').Append(_badgeMarginTop).Append(',')
              .Append(_badgePosX).Append(',').Append(_badgePosY).Append('\n')   // v3.0.2: 比例定位入签名
              .Append(_badgeBgAlpha).Append(',').Append(_badgeTextAlpha).Append('\n')
              .Append(_badgeBgR).Append(',').Append(_badgeBgG).Append(',').Append(_badgeBgB).Append('\n')
              .Append(_badgeHideOnHover).Append(',').Append(_badgePerMonitor).Append(',')
              .Append(_badgeHoverAction).Append(',')
              .Append(_badgeHoverActionSeen);   // v3.0.13: 新旧策略语义切换 (粘性标记翻转) 也触发重绘
            // v3.0.16: canonical key 顺序的悬停投影入签名; 同一 key 的状态不随枚举重排移动。
            if (_badgeHoverHiddenPer != null)
            {
                for (int i = 0; i < _badgeHoverHiddenPer.Count; i++)
                {
                    sb.Append(',').Append(_badgeHoverHiddenPer[i] ? '1' : '0');
                }
            }
            return sb.ToString();
        }

        /// <summary>FIX-B B-1: 周期位图渲染签名 (只含影响平铺画面的参数)。</summary>
        private string BuildPeriodSig(string displayText, string fontFamily)
        {
            return displayText + "|" + _opacity + "|" + _fontSize + "|" + _isBold + "|" + fontFamily + "|" +
                   _colorR + "," + _colorG + "," + _colorB + "|" + _spacingX + "|" + _spacingY + "|" +
                   _angle + "|" + _adaptiveColor + "|" + _wmOutline + "|" +
                   _wmOutlineWidth + "|" + (_wmOutlineColorRgb ?? "") + "|" + _wmOutlineAlpha + "|" + LuminanceBucket() + "|" +
                   _tileOriginX + "|" + _tileOriginY + "|" + _adaptiveStrength + "|" +
                   _lineSpacing.ToString(CultureInfo.InvariantCulture);
        }

        /// <summary>FIX-B B-1: 亮度分桶 (P2-1: 三档, 与 MixInk 的 64/128 双阈值对齐 —— &lt;64 极深 / 64~127 深 / ≥128 浅)。</summary>
        private int LuminanceBucket()
        {
            int lum = _bgLuminance;
            if (lum < 0) return -1;
            if (lum < 64) return 0;
            if (lum < 128) return 1;
            return 2;
        }

        /// <summary>
        /// FIX-B B-1: 渲染一个周期的平铺位图 = spacingX × 2*spacingY。
        /// 周期内按原布局画 2 行 (行 0 x 偏移 0; 行 1 x 偏移 spacingX/2, y 偏移 spacingY), 并对
        /// 文字做 -2..+2 格的环绕副本 —— 旋转文字会跨格, 画上环绕副本才能像旧实现那样无缝平铺。
        /// 返回 false 表示周期过大 (极端间距配置), 由调用方回退旧的逐块矢量绘制。
        /// </summary>
        /// <summary>
        /// v2.29.5: 自适应墨色统一计算 —— 周期位图/矢量回退/左缘修复三处共用, 消除旧版三处复制。
        /// 改进:
        ///   1. 策略键 adaptive_strength (0~100, 默认 80 = 旧版 4:1 混合): 品牌色与
        ///      反差目标色的混合比例, 可调到 100 让深色屏上水印更"白"更醒目;
        ///   2. 极深背景 (中位亮度 &lt; 64, 如深蓝/深黑桌面) 自动把有效强度提到 ≥92
        ///      并用更白的目标色 —— 修复"深蓝背景下浅蓝灰水印发糊看不清"的现场反馈。
        /// </summary>
        /// <summary>
        /// v3.0.10: 墨色混合公式参数化 —— 把任意 (r,g,b) 按 adaptive_strength 与反差目标色混合
        /// (关闭 _adaptiveColor 时原样返回入参)。ComputeAdaptiveInk 与 run 级颜色共用。
        /// </summary>
        private void MixInk(int r, int g, int b, out int mr, out int mg, out int mb)
        {
            mr = r; mg = g; mb = b;
            if (!_adaptiveColor) return;
            int lum = _bgLuminance < 0 ? 150 : _bgLuminance;
            bool darkScreen = lum < 128;
            int inkR = darkScreen ? 240 : 52;
            int inkG = darkScreen ? 246 : 62;
            int inkB = darkScreen ? 255 : 84;
            int s = _adaptiveStrength;
            if (darkScreen && lum < 64)
            {
                // 极深背景: 强制高反差 (不受较低的自定义强度拖累)
                if (s < 92) s = 92;
                inkR = 248; inkG = 251; inkB = 255;
            }
            if (s < 0) s = 0;
            if (s > 100) s = 100;
            mr = (inkR * s + r * (100 - s)) / 100;
            mg = (inkG * s + g * (100 - s)) / 100;
            mb = (inkB * s + b * (100 - s)) / 100;
        }

        private void MixInk(WatermarkStyleContext context, int r, int g, int b,
            out int mr, out int mg, out int mb)
        {
            mr = r; mg = g; mb = b;
            if (context == null || !context.AdaptiveColor) return;
            int lum = context.Luminance < 0 ? 150 : context.Luminance;
            bool darkScreen = lum < 128;
            int inkR = darkScreen ? 240 : 52;
            int inkG = darkScreen ? 246 : 62;
            int inkB = darkScreen ? 255 : 84;
            int s = context.AdaptiveStrength;
            if (darkScreen && lum < 64)
            {
                if (s < 92) s = 92;
                inkR = 248; inkG = 251; inkB = 255;
            }
            if (s < 0) s = 0;
            if (s > 100) s = 100;
            mr = (inkR * s + r * (100 - s)) / 100;
            mg = (inkG * s + g * (100 - s)) / 100;
            mb = (inkB * s + b * (100 - s)) / 100;
        }

        private void ComputeAdaptiveInk(WatermarkStyleContext context,
            out int mainR, out int mainG, out int mainB)
        {
            MixInk(context, _colorR, _colorG, _colorB, out mainR, out mainG, out mainB);
        }

        private int OutlineAlpha(WatermarkStyleContext context, int safeOpacity)
        {
            int configured = context == null ? _wmOutlineAlpha : context.OutlineAlpha;
            int safeOpacity2 = Math.Max(1, Math.Min(255, safeOpacity));
            return WatermarkOutlineSemantics.Alpha(configured, safeOpacity2);
        }

        private float OutlinePenWidth(WatermarkStyleContext context, WmLine[] wl)
        {
            int configured = context == null ? _wmOutlineWidth : context.OutlineWidth;
            return WatermarkOutlineSemantics.Width(configured, MaxRunSize(wl));
        }

        private WatermarkStyleContext LegacyOutlineContext()
        {
            return new WatermarkStyleContext(LuminanceBucket(), _bgLuminance,
                _adaptiveColor, _adaptiveStrength, _wmOutline, _wmOutlineWidth,
                _wmOutlineColorRgb, _wmOutlineAlpha);
        }

        /// <summary>全局墨色 (v3.0.10: 内部即 MixInk(全局品牌色), 现行为不变)。</summary>
        private void ComputeAdaptiveInk(out int mainR, out int mainG, out int mainB)
        {
            MixInk(_colorR, _colorG, _colorB, out mainR, out mainG, out mainB);
        }

        /// <summary>
        /// v3.0.2: 平铺网格起点归一化 —— 把任意 tileOffset 归一到 (-spacing, 0] 区间。
        /// TextureBrush 路径 (WrapMode.Tile) 天然向四周无限平铺, 视觉锚点等价于
        /// origin mod spacing; 矢量回退路径只能从起点向上铺, 若策略给了大正值偏移
        /// (解析上限 ±2000), 低分辨率屏会出现整屏漏铺。归一化后两路径视觉一致。
        /// </summary>
        private int NormalizedTileStart(int origin, int spacing)
        {
            if (spacing <= 0) return origin;
            int r = origin % spacing;
            if (r > 0) r -= spacing;   // C# 取模向零截断, 归一到 (-spacing, 0]
            return r;
        }

        // ── v3.0.10: 富文本行内片段 (run) 样式 (行内配对标记语法) ───────────────
        /// <summary>
        /// 行内片段: 文本/字号/加粗/颜色 (-1=用全局自适应墨色) + 排版结果 (行内前进量 X/片段宽 W)。
        /// Brush 为渲染期解析的该片段填充画刷 (BuildInkGroups 按颜色分组时赋值)。
        /// </summary>
        private class WmRun
        {
            public string Text = "";
            public float Size = 13f;
            public bool Bold = false;
            // v3.0.11: HTML 行内样式扩展 (旧标记管线不产生这些值, 默认全关 = 行为不变)
            public bool Italic = false;
            public bool Underline = false;
            public bool Strike = false;
            public string FontFamily = null;   // null = 用全局字体
            public int Cr = -1, Cg = -1, Cb = -1;  // -1 = 用全局自适应墨色
            public int BgR = -1, BgG = -1, BgB = -1;   // -1 = 无高亮背景
            public float X = 0f;   // 行内前进量 (相对行起点的块坐标系 x)
            public float W = 0f;   // MeasureString 片段宽
            public Brush Brush = null;  // 渲染期: 所属颜色组的填充画刷 (非自适应 DrawString 用)
        }

        /// <summary>单行: 片段序列/对齐 + 排版结果(行宽/对齐偏移/行起点/行高)。</summary>
        private class WmLine
        {
            public List<WmRun> Runs = new List<WmRun>();
            public int Align = 0;      // 0=left 1=center 2=right
            public bool Abs = false;   // v3.0.11: true = HTML 引擎已填绝对 X/LineOff/LineHeight (跳过对齐/行高重算)
            public float W = 0f;       // 行总宽 (各 run 累加)
            public float X = 0f;       // 对齐 x 偏移 (旋转前的块坐标系)
            public float LineOff = 0f; // 行 y 起点 (累计偏移)
            public float LineHeight = 0f;
        }

        /// <summary>行字体缓存: 按 (family,size,bold,italic,underline) 去重, 同参数复用同一个 Font; DisposeAll 统一释放。</summary>
        private class WmFontCache
        {
            private class WmFontItem
            {
                public string Family;
                public FontStyle Style;
                public Font Font;
            }
            public string DefaultFamily;
            private List<WmFontItem> _items = new List<WmFontItem>();
            public WmFontCache(string family) { DefaultFamily = family; }
            public Font Get(string family, float size, bool bold, bool italic, bool underline)
            {
                string fam = string.IsNullOrEmpty(family) ? DefaultFamily : ResolveFontFamily(family);
                FontStyle st = FontStyle.Regular;
                if (bold) st |= FontStyle.Bold;
                if (italic) st |= FontStyle.Italic;
                if (underline) st |= FontStyle.Underline;
                for (int i = 0; i < _items.Count; i++)
                {
                    WmFontItem it = _items[i];
                    if (it != null && it.Font != null && it.Font.Size == size && it.Style == st &&
                        string.Equals(it.Family, fam, StringComparison.OrdinalIgnoreCase)) return it.Font;
                }
                Font nf = null;
                try { nf = new Font(fam, size, st); }
                catch { nf = new Font(ResolveFontFamily(null), size, st); }
                WmFontItem ni = new WmFontItem();
                ni.Family = fam;
                ni.Style = st;
                ni.Font = nf;
                _items.Add(ni);
                return nf;
            }
            public void DisposeAll()
            {
                for (int i = 0; i < _items.Count; i++)
                {
                    try { if (_items[i] != null && _items[i].Font != null) _items[i].Font.Dispose(); } catch { }
                }
                _items.Clear();
            }
        }

        /// <summary>
        /// v3.0.10: 行内配对标记 (run) 解析 —— 栈式扫描:
        ///   [size=N] (压栈, N 钳 8~60; 解析失败标记整体忽略)、[b] (压栈)、[color=R,G,B] (压栈, 各通道钳 0~255; 解析失败按普通文本);
        ///   [/size]/[/b]/[/color] (弹栈恢复, 空栈忽略不产生文本); 未知标记 (如 [foo]) 与未知闭合标记按普通文本;
        ///   行首 [left]/[center]/[right] 仍为行级对齐 (连续 strip, 只消费这三个);
        ///   v3.0.9 兼容: 行首 [size=N]/[b] 无闭合 → 栈未闭合到行尾自动收束, 天然作用于行尾;
        ///   文本按当前栈顶样式收集为 run 序列, 相邻同样式 run 自动合并。
        /// </summary>
        private WmLine[] ParseWmLines(string[] lines)
        {
            WmLine[] wl = new WmLine[lines.Length];
            for (int i = 0; i < lines.Length; i++)
            {
                WmLine l = new WmLine();
                string s = lines[i];
                l.Align = 0;
                // 行首对齐标记: 连续 strip, 只消费 [left]/[center]/[right]; 其余交给行内扫描器
                while (s.Length >= 3 && s[0] == '[')
                {
                    int close = s.IndexOf(']');
                    if (close <= 1) break;
                    string tag = s.Substring(1, close - 1).Trim().ToLower();
                    if (tag == "left") l.Align = 0;
                    else if (tag == "center") l.Align = 1;
                    else if (tag == "right") l.Align = 2;
                    else break;
                    s = s.Substring(close + 1);
                }
                // 行内配对标记: 栈式扫描 (size/bold/color 三个独立维度栈)
                List<float> sizeStack = new List<float>();
                List<bool> boldStack = new List<bool>();
                List<int> colStack = new List<int>();   // 每 3 项一组 (R,G,B), 栈顶组 = 末尾 3 项
                StringBuilder sb = new StringBuilder(s.Length);
                int p = 0;
                while (p < s.Length)
                {
                    if (s[p] == '[')
                    {
                        int close = s.IndexOf(']', p + 1);
                        string tag = (close > p + 1) ? s.Substring(p + 1, close - p - 1).Trim().ToLower() : null;
                        bool consumed = false;
                        if (tag != null && tag.Length > 0 && tag[0] == '/')
                        {
                            string ct = tag.Substring(1);
                            if (ct == "size" || ct == "b" || ct == "color")
                            {
                                FlushWmText(l, sb, sizeStack, boldStack, colStack);
                                if (ct == "size") { if (sizeStack.Count > 0) sizeStack.RemoveAt(sizeStack.Count - 1); }
                                else if (ct == "b") { if (boldStack.Count > 0) boldStack.RemoveAt(boldStack.Count - 1); }
                                else { if (colStack.Count >= 3) colStack.RemoveRange(colStack.Count - 3, 3); }
                                consumed = true;
                            }
                        }
                        else if (tag == "b")
                        {
                            FlushWmText(l, sb, sizeStack, boldStack, colStack);
                            boldStack.Add(true);
                            consumed = true;
                        }
                        else if (tag != null && tag.StartsWith("size="))
                        {
                            int v;
                            if (int.TryParse(tag.Substring(5).Trim(), out v))
                            {
                                FlushWmText(l, sb, sizeStack, boldStack, colStack);
                                if (v < 8) v = 8;
                                if (v > 60) v = 60;
                                sizeStack.Add((float)v);
                            }
                            // size= 标记解析失败也整体消费: 静默忽略 (与控制台 JS 解析器镜像一致)
                            consumed = true;
                        }
                        else if (tag != null && tag.StartsWith("color="))
                        {
                            string[] cp = tag.Substring(6).Split(',');
                            if (cp.Length == 3)
                            {
                                int r2, g2, b2;
                                if (int.TryParse(cp[0].Trim(), out r2) && int.TryParse(cp[1].Trim(), out g2) && int.TryParse(cp[2].Trim(), out b2))
                                {
                                    FlushWmText(l, sb, sizeStack, boldStack, colStack);
                                    if (r2 < 0) r2 = 0; if (r2 > 255) r2 = 255;
                                    if (g2 < 0) g2 = 0; if (g2 > 255) g2 = 255;
                                    if (b2 < 0) b2 = 0; if (b2 > 255) b2 = 255;
                                    colStack.Add(r2); colStack.Add(g2); colStack.Add(b2);
                                    consumed = true;
                                }
                            }
                            // 解析失败: 按普通文本 (任务指定, JS 镜像一致)
                        }
                        if (consumed) { p = close + 1; continue; }
                        // 未知标记/解析失败: 按普通文本逐字符累计
                    }
                    sb.Append(s[p]);
                    p++;
                }
                // 行尾自动收束: 未闭合栈作废, 剩余文本按当前栈顶样式成 run (空 run 跳过)
                FlushWmText(l, sb, sizeStack, boldStack, colStack);
                wl[i] = l;
            }
            return wl;
        }

        /// <summary>v3.0.10: 当前栈顶生效样式 (栈空回退全局默认; 颜色栈空 = -1 全局墨色)。</summary>
        private void CurWmStyle(List<float> szSt, List<bool> bSt, List<int> cSt,
                                out float size, out bool bold, out int cr, out int cg, out int cb)
        {
            size = (szSt.Count > 0) ? szSt[szSt.Count - 1] : (float)_fontSize;
            bold = (bSt.Count > 0) ? bSt[bSt.Count - 1] : _isBold;
            if (cSt.Count >= 3) { cr = cSt[cSt.Count - 3]; cg = cSt[cSt.Count - 2]; cb = cSt[cSt.Count - 1]; }
            else { cr = -1; cg = -1; cb = -1; }
        }

        /// <summary>v3.0.10: 清空文本缓冲为 run —— 按当前栈顶样式追加, 相邻同样式 run 合并。</summary>
        private void FlushWmText(WmLine l, StringBuilder sb, List<float> szSt, List<bool> bSt, List<int> cSt)
        {
            if (sb.Length == 0) return;
            float sz; bool bd; int cr, cg, cb;
            CurWmStyle(szSt, bSt, cSt, out sz, out bd, out cr, out cg, out cb);
            string text = sb.ToString();
            sb.Length = 0;
            if (l.Runs.Count > 0)
            {
                WmRun prev = l.Runs[l.Runs.Count - 1];
                if (prev.Size == sz && prev.Bold == bd && prev.Cr == cr && prev.Cg == cg && prev.Cb == cb)
                {
                    prev.Text += text;
                    return;
                }
            }
            WmRun r = new WmRun();
            r.Text = text;
            r.Size = sz;
            r.Bold = bd;
            r.Cr = cr; r.Cg = cg; r.Cb = cb;
            l.Runs.Add(r);
        }

        // ════════════════════════════════════════════════════════════════════════
        // v3.0.11: HTML 子集解析 + 布局引擎 (控制台 contentEditable 模板序列化)
        // 子集契约 (与控制台序列化器一致):
        //   块级: <p>/<div> (style: text-align / line-height / margin-left)、
        //         <table style="border-width:Npx; border-color:#rrggbb"> 含 <tr>/<td rowspan="N" colspan="N"
        //         (td style="background-color:#rrggbb" = 单元格底色; 缺省边框 1px 组墨色)
        //   行内: <b>/<strong>、<i>/<em>、<u>、<s>/<strike>/<del>、
        //         <span style="font-size:NNpx; color:...; font-family:...; background-color:...">、<br>
        //   实体: &lt; &gt; &amp; &quot; &nbsp; (+ 数字 &#NN;)
        //   未知标签: unwrap 保文本; 嵌套样式继承 (span 套 span 取内层覆盖)
        // 输出: WmLine[] (Abs=true, X/LineOff/LineHeight/run.X 全部填好) + 边框/单元格背景矩形列表 (块坐标系)
        // ════════════════════════════════════════════════════════════════════════

        private const float HtmlBlockGap = 6f;   // 块间垂直间距

        private class HNode
        {
            public string Tag = "";                 // 小写标签名; "" = 文本节点
            public string Text = "";                // 文本节点内容 (已实体解码)
            public Dictionary<string, string> Attrs = null;   // 属性 (键小写)
            public List<HNode> Children = new List<HNode>();
            public HNode Parent = null;
            public bool IsTextNode() { return Tag.Length == 0; }
        }

        private static bool HtmlTagKnown(string tag)
        {
            return tag == "p" || tag == "div" || tag == "table" || tag == "tr" || tag == "td" ||
                   tag == "b" || tag == "strong" || tag == "i" || tag == "em" || tag == "u" ||
                   tag == "s" || tag == "strike" || tag == "del" || tag == "span" || tag == "br";
        }

        private static bool HtmlIsInlineTag(string tag)
        {
            return tag == "b" || tag == "strong" || tag == "i" || tag == "em" || tag == "u" ||
                   tag == "s" || tag == "strike" || tag == "del" || tag == "span" || tag == "br";
        }

        /// <summary>v3.0.11: 实体解码 (&lt; &gt; &amp; &quot; &nbsp; 与数字 &#NN;)。</summary>
        private static string HtmlDecodeEntities(string s)
        {
            if (s.IndexOf('&') < 0) return s;
            StringBuilder sb = new StringBuilder(s.Length);
            int i = 0;
            while (i < s.Length)
            {
                char c = s[i];
                if (c == '&')
                {
                    int semi = s.IndexOf(';', i + 1);
                    if (semi > i + 1 && semi - i <= 12)
                    {
                        string ent = s.Substring(i + 1, semi - i - 1);
                        if (ent == "lt") { sb.Append('<'); i = semi + 1; continue; }
                        if (ent == "gt") { sb.Append('>'); i = semi + 1; continue; }
                        if (ent == "amp") { sb.Append('&'); i = semi + 1; continue; }
                        if (ent == "quot") { sb.Append('"'); i = semi + 1; continue; }
                        if (ent == "nbsp") { sb.Append('\u00A0'); i = semi + 1; continue; }
                        if (ent.Length > 1 && ent[0] == '#')
                        {
                            int code;
                            if (int.TryParse(ent.Substring(1), out code) && code > 0 && code <= 0x10FFFF)
                            {
                                // P2-6: 超 BMP 实体码 (代理区/高位区) 不处理代理对, 统一钳制为替换字符 U+FFFD
                                if (code > 0xFFFF) code = 0xFFFD;
                                sb.Append((char)code);
                                i = semi + 1;
                                continue;
                            }
                        }
                    }
                }
                sb.Append(c);
                i++;
            }
            return sb.ToString();
        }

        /// <summary>v3.0.11: 文本缓冲落为文本节点 (实体解码; 相邻文本节点合并)。</summary>
        private static void FlushHtmlText(HNode parent, StringBuilder tb)
        {
            if (tb.Length == 0) return;
            string txt = HtmlDecodeEntities(tb.ToString());
            tb.Length = 0;
            if (txt.Length == 0) return;
            if (parent.Children.Count > 0)
            {
                HNode last = parent.Children[parent.Children.Count - 1];
                if (last.IsTextNode()) { last.Text += txt; return; }
            }
            HNode t = new HNode();
            t.Text = txt;
            t.Parent = parent;
            parent.Children.Add(t);
        }

        /// <summary>v3.0.11: 属性串解析 (name[="value"] 序列, 键小写; 重复键取首个)。</summary>
        private static Dictionary<string, string> ParseHtmlAttrs(string s)
        {
            Dictionary<string, string> d = new Dictionary<string, string>();
            int i = 0;
            while (i < s.Length)
            {
                while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == '/')) i++;
                int ns = i;
                while (i < s.Length && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' && s[i] != '/') i++;
                string name = s.Substring(ns, i - ns).ToLower();
                while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
                string val = "";
                if (i < s.Length && s[i] == '=')
                {
                    i++;
                    while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
                    if (i < s.Length && (s[i] == '"' || s[i] == '\''))
                    {
                        char q = s[i];
                        i++;
                        int vs = i;
                        while (i < s.Length && s[i] != q) i++;
                        val = s.Substring(vs, i - vs);
                        if (i < s.Length) i++;
                    }
                    else
                    {
                        int vs = i;
                        while (i < s.Length && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' && s[i] != '/') i++;
                        val = s.Substring(vs, i - vs);
                    }
                }
                if (name.Length > 0 && !d.ContainsKey(name)) d.Add(name, val);
                if (i < s.Length && s[i] == '/') i++;
            }
            return d;
        }

        /// <summary>
        /// v3.0.11: 标签汤扫描 → 节点树。白名单外标签 unwrap (只消费标签, 内容进父级);
        /// 未知闭合标签忽略; <br> 恒为空节点; 自闭合标签不压栈。
        /// </summary>
        private static HNode ParseHtmlTree(string html)
        {
            HNode root = new HNode();
            root.Tag = "#root";
            List<HNode> stack = new List<HNode>();
            stack.Add(root);
            StringBuilder tb = new StringBuilder();
            int pos = 0;
            while (pos < html.Length)
            {
                char c = html[pos];
                if (c == '<')
                {
                    int gt = html.IndexOf('>', pos + 1);
                    if (gt > pos + 1)
                    {
                        string raw = html.Substring(pos + 1, gt - pos - 1);
                        FlushHtmlText(stack[stack.Count - 1], tb);
                        if (raw.Length > 0 && raw[0] == '/')
                        {
                            string name = raw.Substring(1).Trim().ToLower();
                            int cut = name.IndexOf(' ');
                            if (cut > 0) name = name.Substring(0, cut);
                            if (name.Length > 0 && HtmlTagKnown(name))
                            {
                                for (int k = stack.Count - 1; k >= 1; k--)
                                {
                                    if (stack[k].Tag == name)
                                    {
                                        if (k == stack.Count - 1)
                                        {
                                            // v3.0.11.2: 正常闭合只弹栈, 节点保留在树中。
                                            // 旧逻辑把闭合节点本身剔除、子内容上提且不摘除原引用,
                                            // 导致 td/tr/table/div 逐层复制、树爆炸, 表格网格完全错乱。
                                            stack.RemoveAt(stack.Count - 1);
                                        }
                                        else
                                        {
                                            // 标签汤恢复: 未闭合的中间节点子内容并入匹配节点
                                            // (匹配节点保留), 空壳节点从其父节点摘除。
                                            for (int m = k + 1; m < stack.Count; m++)
                                            {
                                                for (int t2 = 0; t2 < stack[m].Children.Count; t2++)
                                                {
                                                    stack[m].Children[t2].Parent = stack[k];
                                                    stack[k].Children.Add(stack[m].Children[t2]);
                                                }
                                                if (stack[m].Parent != null) stack[m].Parent.Children.Remove(stack[m]);
                                            }
                                            stack.RemoveRange(k + 1, stack.Count - k - 1);
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        else
                        {
                            string name = raw;
                            int sp = 0;
                            while (sp < name.Length && name[sp] != ' ' && name[sp] != '\t' && name[sp] != '\r' && name[sp] != '\n' && name[sp] != '/') sp++;
                            string tag = name.Substring(0, sp).ToLower();
                            string rest = name.Substring(sp).Trim();
                            bool selfClose = false;
                            if (rest.EndsWith("/")) { rest = rest.Substring(0, rest.Length - 1).TrimEnd(); selfClose = true; }
                            if (HtmlTagKnown(tag))
                            {
                                HNode n = new HNode();
                                n.Tag = tag;
                                n.Parent = stack[stack.Count - 1];
                                if (rest.Length > 0) n.Attrs = ParseHtmlAttrs(rest);
                                stack[stack.Count - 1].Children.Add(n);
                                if (!selfClose && tag != "br") stack.Add(n);
                            }
                        }
                        pos = gt + 1;
                        continue;
                    }
                }
                tb.Append(c);
                pos++;
            }
            FlushHtmlText(stack[stack.Count - 1], tb);
            return root;
        }

        /// <summary>v3.0.11: style="k:v;k:v" 解析 (键小写, 值保原文; 非法项跳过)。</summary>
        private static Dictionary<string, string> ParseHtmlStyle(string style)
        {
            if (string.IsNullOrEmpty(style)) return null;
            Dictionary<string, string> d = new Dictionary<string, string>();
            string[] items = style.Split(';');
            for (int i = 0; i < items.Length; i++)
            {
                string it = items[i].Trim();
                if (it.Length == 0) continue;
                int col = it.IndexOf(':');
                if (col <= 0) continue;
                string k = it.Substring(0, col).Trim().ToLower();
                string v = it.Substring(col + 1).Trim();
                if (k.Length == 0) continue;
                if (!d.ContainsKey(k)) d.Add(k, v);
            }
            return d;
        }

        /// <summary>v3.0.11: 沿祖先链取第一个 style 属性中的指定 CSS 属性 (块级继承)。</summary>
        private static string HtmlCssProp(HNode n, string prop)
        {
            for (HNode cur = n; cur != null; cur = cur.Parent)
            {
                if (cur.Attrs != null && cur.Attrs.ContainsKey("style"))
                {
                    Dictionary<string, string> st = ParseHtmlStyle(cur.Attrs["style"]);
                    if (st != null && st.ContainsKey(prop)) return st[prop];
                }
            }
            return null;
        }

        /// <summary>v3.0.11: 仅读节点自身 style 中的 CSS 属性, 不沿祖先链 —— 用于 background-color 等非继承属性。</summary>
        private static string HtmlOwnCssProp(HNode n, string prop)
        {
            if (n.Attrs != null && n.Attrs.ContainsKey("style"))
            {
                Dictionary<string, string> st = ParseHtmlStyle(n.Attrs["style"]);
                if (st != null && st.ContainsKey(prop)) return st[prop];
            }
            return null;
        }

        /// <summary>v3.0.11: CSS px 数值解析 ("13px"/"13" → 13; 非法返回 def)。</summary>
        private static float ParseCssPx(string v, float def)
        {
            if (string.IsNullOrEmpty(v)) return def;
            string t = v.Trim().ToLower();
            if (t.EndsWith("px")) t = t.Substring(0, t.Length - 2).Trim();
            if (t.Length == 0) return def;
            double dv;
            if (double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out dv)) return (float)dv;
            return def;
        }

        /// <summary>v3.0.11: CSS 颜色解析 (#rgb / #rrggbb / rgb(r,g,b)); 失败返回 false。</summary>
        private static bool TryParseCssColor(string v, out int r, out int g, out int b)
        {
            r = 0; g = 0; b = 0;
            if (string.IsNullOrEmpty(v)) return false;
            string t = v.Trim().ToLower();
            if (t.Length == 4 && t[0] == '#')
            {
                int c;
                if (!int.TryParse(t.Substring(1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out c)) return false;
                r = ((c >> 8) & 0xF) * 17;
                g = ((c >> 4) & 0xF) * 17;
                b = (c & 0xF) * 17;
                return true;
            }
            if (t.Length == 7 && t[0] == '#')
            {
                int c;
                if (!int.TryParse(t.Substring(1), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out c)) return false;
                r = (c >> 16) & 0xFF;
                g = (c >> 8) & 0xFF;
                b = c & 0xFF;
                return true;
            }
            if (t.StartsWith("rgb(") && t.EndsWith(")"))
            {
                string[] parts = t.Substring(4, t.Length - 5).Split(',');
                if (parts.Length == 3)
                {
                    int r2, g2, b2;
                    if (int.TryParse(parts[0].Trim(), out r2) && int.TryParse(parts[1].Trim(), out g2) && int.TryParse(parts[2].Trim(), out b2)
                        && r2 >= 0 && r2 <= 255 && g2 >= 0 && g2 <= 255 && b2 >= 0 && b2 <= 255)
                    {
                        r = r2; g = g2; b = b2;
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>v3.0.11: CSS font-family 解析 (取首项 + 剥引号)。</summary>
        private static string CleanCssFamily(string v)
        {
            if (string.IsNullOrEmpty(v)) return "";
            int c = v.IndexOf(',');
            string f = (c > 0) ? v.Substring(0, c) : v;
            f = f.Trim();
            if (f.Length >= 2 && ((f[0] == '"' && f[f.Length - 1] == '"') || (f[0] == '\'' && f[f.Length - 1] == '\'')))
                f = f.Substring(1, f.Length - 2).Trim();
            return f;
        }

        /// <summary>v3.0.11: td rowspan/colspan (int 钳 1~8, 非法/缺省回退)。</summary>
        private static int HtmlSpan(HNode n, string attr, int def)
        {
            if (n.Attrs != null && n.Attrs.ContainsKey(attr))
            {
                int v;
                if (int.TryParse(n.Attrs[attr].Trim(), out v))
                {
                    if (v < 1) v = 1;
                    if (v > 8) v = 8;
                    return v;
                }
            }
            return def;
        }

        /// <summary>v3.0.11: text-align 白名单 (left/center/right; 其余按 left)。</summary>
        private static int ParseHtmlAlign(string v)
        {
            if (v == null) return 0;
            string t = v.Trim().ToLower();
            if (t == "center") return 1;
            if (t == "right") return 2;
            return 0;
        }

        /// <summary>v3.0.11.3: td vertical-align 白名单 (top/middle/bottom; center→middle, inherit/非法按 top)。</summary>
        private static int ParseHtmlVertAlign(string v)
        {
            if (v == null) return 0;
            string t = v.Trim().ToLower();
            if (t == "middle" || t == "center") return 1;
            if (t == "bottom") return 2;
            return 0;   // top / inherit / 其他值一律顶部
        }

        /// <summary>v3.0.11: HTML line-height 解析 (数字=乘数 0.6~4; px=绝对行高 8~300; 无=全局 _lineSpacing)。</summary>
        private float HtmlLineHeight(string lh, float maxRun)
        {
            if (lh == null) return maxRun * _lineSpacing;
            string t = lh.Trim().ToLower();
            if (t.EndsWith("px"))
            {
                float px = ParseCssPx(t, maxRun);
                if (px < 8f) px = 8f;
                if (px > 300f) px = 300f;
                return px;
            }
            double mul;
            if (double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out mul))
            {
                if (mul < 0.6) mul = 0.6;
                if (mul > 4.0) mul = 4.0;
                return maxRun * (float)mul;
            }
            return maxRun * _lineSpacing;
        }

        /// <summary>v3.0.11: 行内样式栈 (HTML 布局用; 默认值来自全局策略)。</summary>
        private class HtmlRunStyle
        {
            public float Size = 13f;
            public bool Bold = false;
            public bool Italic = false;
            public bool Underline = false;
            public bool Strike = false;
            public string Family = null;   // null = 全局字体
            public int Cr = -1, Cg = -1, Cb = -1;
            public int BgR = -1, BgG = -1, BgB = -1;
            public HtmlRunStyle Clone()
            {
                HtmlRunStyle s = new HtmlRunStyle();
                s.Size = Size; s.Bold = Bold; s.Italic = Italic; s.Underline = Underline; s.Strike = Strike;
                s.Family = Family; s.Cr = Cr; s.Cg = Cg; s.Cb = Cb; s.BgR = BgR; s.BgG = BgG; s.BgB = BgB;
                return s;
            }
        }

        private HtmlRunStyle NewHtmlRunStyle()
        {
            HtmlRunStyle s = new HtmlRunStyle();
            s.Size = _fontSize;
            s.Bold = _isBold;
            return s;
        }

        /// <summary>v3.0.11: 相邻 run 合并判定 (全样式字段一致)。</summary>
        private static bool HtmlRunSameStyle(WmRun prev, HtmlRunStyle s)
        {
            return prev.Size == s.Size && prev.Bold == s.Bold && prev.Italic == s.Italic &&
                   prev.Underline == s.Underline && prev.Strike == s.Strike &&
                   prev.FontFamily == s.Family &&
                   prev.Cr == s.Cr && prev.Cg == s.Cg && prev.Cb == s.Cb &&
                   prev.BgR == s.BgR && prev.BgG == s.BgG && prev.BgB == s.BgB;
        }

        /// <summary>v3.0.11: 行构建器 —— 文本缓冲 + run 列表; FlushRun 按当前样式落 run (相邻同样式合并)。</summary>
        private class HtmlLineBuilder
        {
            public StringBuilder Sb = new StringBuilder();
            public HtmlRunStyle Cur = new HtmlRunStyle();
            public List<WmRun> Runs = new List<WmRun>();
            public bool HasContent() { return Runs.Count > 0 || Sb.Length > 0; }
            public void FlushRun()
            {
                if (Sb.Length == 0) return;
                string t = Sb.ToString();
                Sb.Length = 0;
                if (Runs.Count > 0)
                {
                    WmRun prev = Runs[Runs.Count - 1];
                    if (HtmlRunSameStyle(prev, Cur))
                    {
                        prev.Text += t;
                        return;
                    }
                }
                WmRun r = new WmRun();
                r.Text = t;
                r.Size = Cur.Size;
                r.Bold = Cur.Bold;
                r.Italic = Cur.Italic;
                r.Underline = Cur.Underline;
                r.Strike = Cur.Strike;
                r.FontFamily = Cur.Family;
                r.Cr = Cur.Cr; r.Cg = Cur.Cg; r.Cb = Cur.Cb;
                r.BgR = Cur.BgR; r.BgG = Cur.BgG; r.BgB = Cur.BgB;
                Runs.Add(r);
            }
            public void Break(List<WmLine> lines)
            {
                FlushRun();
                WmLine l = new WmLine();
                l.Abs = true;
                for (int i = 0; i < Runs.Count; i++) l.Runs.Add(Runs[i]);
                lines.Add(l);
                Runs.Clear();
            }
            public void BreakIfContent(List<WmLine> lines)
            {
                if (!HasContent()) return;
                Break(lines);
            }
        }

        /// <summary>
        /// v3.0.11: 行内流展平 —— 文本/行内标记 → runs (栈式样式继承), <br> 断行;
        /// 嵌套 <p>/<div>/<table> 在行内流中断行降级 (嵌套表格不画边框, 局限见报告)。
        /// P2-9: depth 上限 128, 超限降级为纯文本 (防畸形嵌套把调用栈打爆)。
        /// </summary>
        private static void FlattenHtmlNodes(List<HNode> nodes, HtmlRunStyle style, HtmlLineBuilder lb, List<WmLine> lines, int depth)
        {
            if (depth > 128) { FlattenHtmlNodesTextOnly(nodes, lb); return; }   // P2-9: 深度超限 → 纯文本
            lb.Cur = style;
            for (int i = 0; i < nodes.Count; i++)
            {
                HNode n = nodes[i];
                if (n.IsTextNode())
                {
                    lb.Sb.Append(n.Text);
                    continue;
                }
                string tag = n.Tag;
                if (tag == "br")
                {
                    lb.Break(lines);
                    continue;
                }
                if (tag == "b" || tag == "strong")
                {
                    lb.FlushRun();
                    HtmlRunStyle s2 = style.Clone();
                    s2.Bold = true;
                    FlattenHtmlNodes(n.Children, s2, lb, lines, depth + 1);
                    lb.FlushRun();
                    lb.Cur = style;
                    continue;
                }
                if (tag == "i" || tag == "em")
                {
                    lb.FlushRun();
                    HtmlRunStyle s2 = style.Clone();
                    s2.Italic = true;
                    FlattenHtmlNodes(n.Children, s2, lb, lines, depth + 1);
                    lb.FlushRun();
                    lb.Cur = style;
                    continue;
                }
                if (tag == "u")
                {
                    lb.FlushRun();
                    HtmlRunStyle s2 = style.Clone();
                    s2.Underline = true;
                    FlattenHtmlNodes(n.Children, s2, lb, lines, depth + 1);
                    lb.FlushRun();
                    lb.Cur = style;
                    continue;
                }
                if (tag == "s" || tag == "strike" || tag == "del")
                {
                    lb.FlushRun();
                    HtmlRunStyle s2 = style.Clone();
                    s2.Strike = true;
                    FlattenHtmlNodes(n.Children, s2, lb, lines, depth + 1);
                    lb.FlushRun();
                    lb.Cur = style;
                    continue;
                }
                if (tag == "span")
                {
                    lb.FlushRun();
                    HtmlRunStyle s2 = style.Clone();
                    ApplySpanStyle(n, s2);
                    FlattenHtmlNodes(n.Children, s2, lb, lines, depth + 1);
                    lb.FlushRun();
                    lb.Cur = style;
                    continue;
                }
                if (tag == "p" || tag == "div")
                {
                    lb.BreakIfContent(lines);
                    FlattenHtmlNodes(n.Children, style, lb, lines, depth + 1);
                    lb.BreakIfContent(lines);
                    continue;
                }
                if (tag == "table")
                {
                    lb.BreakIfContent(lines);
                    FlattenHtmlTableText(n, style, lb, lines);
                    lb.BreakIfContent(lines);
                    continue;
                }
                // td/tr 等不应出现在行内流 (解析器保证), 兜底递归
                FlattenHtmlNodes(n.Children, style, lb, lines, depth + 1);
            }
        }

        /// <summary>P2-9: 深度超限降级 —— 迭代式收集子树纯文本 (标签全弃, 文档序, 自身不递归)。</summary>
        private static void FlattenHtmlNodesTextOnly(List<HNode> nodes, HtmlLineBuilder lb)
        {
            List<HNode> pending = new List<HNode>();
            for (int i = nodes.Count - 1; i >= 0; i--) pending.Add(nodes[i]);
            while (pending.Count > 0)
            {
                HNode n = pending[pending.Count - 1];
                pending.RemoveAt(pending.Count - 1);
                if (n == null) continue;
                if (n.IsTextNode()) { lb.Sb.Append(n.Text); continue; }
                for (int i = n.Children.Count - 1; i >= 0; i--) pending.Add(n.Children[i]);
            }
        }

        /// <summary>v3.0.11: <span style> 应用到行内样式 (font-size 钳 8~60; 内层覆盖外层)。</summary>
        private static void ApplySpanStyle(HNode n, HtmlRunStyle s)
        {
            if (n.Attrs == null || !n.Attrs.ContainsKey("style")) return;
            Dictionary<string, string> st = ParseHtmlStyle(n.Attrs["style"]);
            if (st == null) return;
            string v;
            if (st.TryGetValue("font-size", out v))
            {
                float px = ParseCssPx(v, s.Size);
                if (px < 8f) px = 8f;
                if (px > 60f) px = 60f;
                s.Size = px;
            }
            if (st.TryGetValue("color", out v))
            {
                int r, g, b;
                if (TryParseCssColor(v, out r, out g, out b)) { s.Cr = r; s.Cg = g; s.Cb = b; }
            }
            if (st.TryGetValue("font-family", out v))
            {
                string f = CleanCssFamily(v);
                if (f.Length > 0) s.Family = f;
            }
            if (st.TryGetValue("background-color", out v))
            {
                int r, g, b;
                if (TryParseCssColor(v, out r, out g, out b)) { s.BgR = r; s.BgG = g; s.BgB = b; }
            }
        }

        /// <summary>v3.0.11: td 内嵌套表格降级 —— 各单元格文本按格断行 (不画嵌套边框, 布局限制)。</summary>
        private static void FlattenHtmlTableText(HNode table, HtmlRunStyle style, HtmlLineBuilder lb, List<WmLine> lines)
        {
            for (int i = 0; i < table.Children.Count; i++)
            {
                HNode tr = table.Children[i];
                if (tr.IsTextNode() || tr.Tag != "tr") continue;
                for (int j = 0; j < tr.Children.Count; j++)
                {
                    HNode td = tr.Children[j];
                    if (td.IsTextNode() || td.Tag != "td") continue;
                    FlattenHtmlNodes(td.Children, style, lb, lines, 0);   // 单元格内容 = 全新行内流, 深度从 0 计
                    lb.BreakIfContent(lines);
                }
            }
        }

        /// <summary>v3.0.11: 收集 <tr> 下的 <td> (其余节点忽略; 未知标签已被解析器 unwrap)。</summary>
        private static List<HNode> CollectTds(HNode tr)
        {
            List<HNode> tds = new List<HNode>();
            for (int i = 0; i < tr.Children.Count; i++)
            {
                HNode n = tr.Children[i];
                if (!n.IsTextNode() && n.Tag == "td") tds.Add(n);
            }
            return tds;
        }

        /// <summary>v3.0.11: 逐 run MeasureString 填 r.W/r.X, 返回行宽 (HTML 布局专用)。</summary>
        private static float MeasureRuns(Graphics g, WmFontCache fonts, WmLine l)
        {
            float w = 0f;
            for (int j = 0; j < l.Runs.Count; j++)
            {
                WmRun r = l.Runs[j];
                Font f = fonts.Get(r.FontFamily, r.Size, r.Bold, r.Italic, r.Underline);
                SizeF sz = g.MeasureString(r.Text, f);
                r.W = sz.Width;
                r.X = w;
                w += sz.Width;
            }
            l.W = w;
            return w;
        }

        /// <summary>
        /// v3.0.11: 段落块布局 —— 行内样式展平为 runs, 按 <br> 分行; 行高/对齐/缩进块内局部计算
        /// (行高 = 行内最大 run 字号 × 行距; 对齐相对块宽; margin-left 缩进)。
        /// </summary>
        private float LayoutHtmlParagraph(List<HNode> nodes, HNode styleSrc, Graphics g, WmFontCache fonts,
                                          List<WmLine> outLines, float y0)
        {
            HNode src = styleSrc;
            if (src == null && nodes.Count > 0) src = nodes[0].Parent;
            int align = ParseHtmlAlign(HtmlCssProp(src, "text-align"));
            float marginLeft = 0f;
            string ml = HtmlCssProp(src, "margin-left");
            if (ml != null)
            {
                float v = ParseCssPx(ml, 0f);
                if (v < 0f) v = 0f;
                if (v > 400f) v = 400f;
                marginLeft = v;
            }
            string lh = HtmlCssProp(src, "line-height");
            List<WmLine> plines = new List<WmLine>();
            HtmlLineBuilder lb = new HtmlLineBuilder();
            FlattenHtmlNodes(nodes, NewHtmlRunStyle(), lb, plines, 0);   // 段落块 = 全新行内流, 深度从 0 计
            lb.BreakIfContent(plines);
            float blockW = 0f;
            for (int i = 0; i < plines.Count; i++)
            {
                WmLine l = plines[i];
                float w = MeasureRuns(g, fonts, l);
                if (w > blockW) blockW = w;
                float maxRun = _fontSize;
                for (int j = 0; j < l.Runs.Count; j++) { if (l.Runs[j].Size > maxRun) maxRun = l.Runs[j].Size; }
                l.LineHeight = (lh == null) ? maxRun * _lineSpacing : HtmlLineHeight(lh, maxRun);
            }
            float y = y0;
            for (int i = 0; i < plines.Count; i++)
            {
                WmLine l = plines[i];
                l.Align = align;
                float xoff = (align == 1) ? (blockW - l.W) / 2f : (align == 2) ? (blockW - l.W) : 0f;
                l.X = marginLeft + xoff;
                l.LineOff = y;
                outLines.Add(l);
                y += l.LineHeight;
            }
            return y;
        }

        private class HtmlCell
        {
            public HNode Node;
            public int Row = 0, Col = 0, RowSpan = 1, ColSpan = 1;
            public List<WmLine> Lines = new List<WmLine>();
            public float ContentW = 0f, ContentH = 0f;
            public float CellX = 0f, CellY = 0f, CellW = 0f, CellH = 0f;
            public int Align = 0;
            public int VertAlign = 0;   // v3.0.11.3: 0=top 1=middle 2=bottom (td vertical-align)
        }

        /// <summary>
        /// v3.0.11: 表格块布局 —— rowspan/colspan 网格化 (每行找第一个空位放置, 占位 span 区域);
        /// 列宽 = 各列单元格内容最大行宽 + 8px 内边距×2 (跨列格宽均摊到所跨各列);
        /// 单元格高 = 行内容高 (行内最大字号×行距) + 8px 内边距×2; 行高 = 该行各单元格最大高
        /// (跨行格不足时差额补到最后一行); 文字水平按单元格 text-align,
        /// 垂直按 td vertical-align (top/middle/bottom, 缺省 top; v3.0.11.3)。
        /// v3.0.11.1: 表格属性 —— <table style> border-width (数字 px, 钳 0~4, 缺省 1) /
        /// border-color (#rrggbb, 缺省 = 组墨色) 作用于该表全部边框矩形; <td style>
        /// background-color (#rrggbb, 缺省 = 无) 产出单元格背景矩形 (整格含内边距)。
        /// 产出: 单元格文本行 (Abs 定位) + 边框矩形列表 (块坐标系, 含合并格) + 单元格背景矩形列表。
        /// </summary>
        private float LayoutHtmlTable(HNode table, Graphics g, WmFontCache fonts,
                                      List<WmLine> outLines, List<WmBorder> borders, List<WmCellBg> cellBgs, float y0)
        {
            List<List<HNode>> rows = new List<List<HNode>>();
            for (int i = 0; i < table.Children.Count; i++)
            {
                HNode c = table.Children[i];
                if (c.IsTextNode()) continue;
                if (c.Tag == "tr") { rows.Add(CollectTds(c)); }
                else if (c.Tag == "td")
                {
                    List<HNode> one = new List<HNode>();
                    one.Add(c);
                    rows.Add(one);
                }
            }
            int nRows = rows.Count;
            if (nRows == 0) return y0;
            // 1) 网格放置
            List<HtmlCell> cells = new List<HtmlCell>();
            List<List<int>> grid = new List<List<int>>();
            for (int r = 0; r < nRows; r++)
            {
                List<HNode> tds = rows[r];
                int col = 0;
                for (int t = 0; t < tds.Count; t++)
                {
                    while (true)
                    {
                        while (grid.Count <= r) grid.Add(new List<int>());
                        while (grid[r].Count <= col) grid[r].Add(-1);
                        if (grid[r][col] < 0) break;
                        col++;
                    }
                    HtmlCell cell = new HtmlCell();
                    cell.Node = tds[t];
                    cell.Row = r;
                    cell.Col = col;
                    cell.RowSpan = HtmlSpan(tds[t], "rowspan", 1);
                    cell.ColSpan = HtmlSpan(tds[t], "colspan", 1);
                    // P0-1: rowspan 钳制到实际剩余行数 (effSpan = max(1, min(RowSpan, nRows-Row)))。
                    // 不钳制时网格占位把 grid 扩到 nRows 之外, 后续 rowH[Row..Row+RowSpan-1] /
                    // rowH[Row+RowSpan-1] (行高补差) 与 CellH 行高求和全部越界 IndexOutOfRange ——
                    // 帧缓冲已 Clear 而 UpdateLayeredWindow 未执行, 屏幕永久冻结旧画面。
                    // colspan 无同类越界: colW/nCols 由 grid 各行实际宽度导出, 且网格放置循环已把
                    // grid[Row].Count 扩到 Col+ColSpan (下方 while grid[rr].Count < col+ColSpan),
                    // 列宽均摊/格宽求和上界恒 < nCols, 故 colspan 保持原值。
                    cell.RowSpan = Math.Max(1, Math.Min(cell.RowSpan, nRows - r));
                    for (int rr = r; rr < r + cell.RowSpan; rr++)
                    {
                        while (grid.Count <= rr) grid.Add(new List<int>());
                        while (grid[rr].Count < col + cell.ColSpan) grid[rr].Add(-1);
                        for (int cc = col; cc < col + cell.ColSpan; cc++) grid[rr][cc] = cells.Count;
                    }
                    cells.Add(cell);
                    col += cell.ColSpan;
                }
            }
            int nCols = 0;
            for (int i = 0; i < grid.Count; i++) { if (grid[i].Count > nCols) nCols = grid[i].Count; }
            // 2) 单元格内容展平 + 测量 (内容宽 = 行内最大 run 宽和; 内容高 = 各行行高之和)
            for (int c = 0; c < cells.Count; c++)
            {
                HtmlCell cell = cells[c];
                cell.Align = ParseHtmlAlign(HtmlCssProp(cell.Node, "text-align"));
                cell.VertAlign = ParseHtmlVertAlign(HtmlCssProp(cell.Node, "vertical-align"));
                string clh = HtmlCssProp(cell.Node, "line-height");
                List<WmLine> clines = new List<WmLine>();
                HtmlLineBuilder lb = new HtmlLineBuilder();
                FlattenHtmlNodes(cell.Node.Children, NewHtmlRunStyle(), lb, clines, 0);   // 单元格内容 = 全新行内流, 深度从 0 计
                lb.BreakIfContent(clines);
                cell.Lines = clines;
                float cw = 0f, ch = 0f;
                for (int i = 0; i < clines.Count; i++)
                {
                    WmLine l = clines[i];
                    float w = MeasureRuns(g, fonts, l);
                    if (w > cw) cw = w;
                    float maxRun = _fontSize;
                    for (int j = 0; j < l.Runs.Count; j++) { if (l.Runs[j].Size > maxRun) maxRun = l.Runs[j].Size; }
                    l.LineHeight = (clh == null) ? maxRun * _lineSpacing : HtmlLineHeight(clh, maxRun);
                    ch += l.LineHeight;
                }
                cell.ContentW = cw;
                cell.ContentH = ch;
            }
            // 3) 列宽 (跨列均摊); 4) 行高 (跨行不足补最后一行)
            float[] colW = new float[nCols];
            for (int c = 0; c < cells.Count; c++)
            {
                HtmlCell cell = cells[c];
                float cellW = cell.ContentW + 16f;
                float per = cellW / (float)cell.ColSpan;
                for (int cc = cell.Col; cc < cell.Col + cell.ColSpan; cc++)
                {
                    if (per > colW[cc]) colW[cc] = per;
                }
            }
            float[] rowH = new float[nRows];
            for (int c = 0; c < cells.Count; c++)
            {
                HtmlCell cell = cells[c];
                if (cell.RowSpan != 1) continue;
                float h = cell.ContentH + 16f;
                if (h > rowH[cell.Row]) rowH[cell.Row] = h;
            }
            for (int c = 0; c < cells.Count; c++)
            {
                HtmlCell cell = cells[c];
                if (cell.RowSpan <= 1) continue;
                float sum = 0f;
                for (int rr = cell.Row; rr < cell.Row + cell.RowSpan; rr++) sum += rowH[rr];
                float need = cell.ContentH + 16f;
                if (sum < need) rowH[cell.Row + cell.RowSpan - 1] += need - sum;
            }
            // 5) 位置: 列累计 x / 行累计 y (表格左上 = (0, y0))
            float[] colX = new float[nCols];
            float curX = 0f;
            for (int cc = 0; cc < nCols; cc++) { colX[cc] = curX; curX += colW[cc]; }
            float[] rowY = new float[nRows];
            float curY = 0f;
            for (int rr = 0; rr < nRows; rr++) { rowY[rr] = curY; curY += rowH[rr]; }
            float tableH = curY;
            // v3.0.11.1: 表格边框属性 (<table style="border-width:Npx; border-color:#rrggbb">)
            //   border-width: 数字 px, 钳 0~4, 缺省/非法 = 1; border-color: #rrggbb, 缺省/非法 = -1 (组墨色)
            int tableBw = 1;
            int tbr = -1, tbg = -1, tbb = -1;
            string bwv = HtmlCssProp(table, "border-width");
            if (bwv != null)
            {
                float bwf = ParseCssPx(bwv, 1f);
                if (bwf < 0f) bwf = 0f;
                if (bwf > 4f) bwf = 4f;
                tableBw = (int)(bwf + 0.5f);
            }
            string bcv = HtmlCssProp(table, "border-color");
            if (bcv != null)
            {
                int r2, g2, b2;
                if (TryParseCssColor(bcv, out r2, out g2, out b2)) { tbr = r2; tbg = g2; tbb = b2; }
            }
            // 6) 边框矩形 (含合并格) + 单元格内容定位 (顶部对齐, 左右 8px 内边距)
            for (int c = 0; c < cells.Count; c++)
            {
                HtmlCell cell = cells[c];
                float w = 0f;
                for (int cc = cell.Col; cc < cell.Col + cell.ColSpan; cc++) w += colW[cc];
                float h = 0f;
                for (int rr = cell.Row; rr < cell.Row + cell.RowSpan; rr++) h += rowH[rr];
                cell.CellX = colX[cell.Col];
                cell.CellY = rowY[cell.Row];
                cell.CellW = w;
                cell.CellH = h;
                WmBorder bd = new WmBorder();
                bd.Rect = new RectangleF(cell.CellX, y0 + cell.CellY, w, h);
                bd.Width = tableBw;
                bd.Cr = tbr; bd.Cg = tbg; bd.Cb = tbb;
                borders.Add(bd);
                // v3.0.11.1: td background-color → 单元格背景矩形 (整格含内边距, 与边框矩形同几何)
                // P2-4: 只读 td 自身 style 的 background-color (CSS 中 background 不继承 ——
                // 祖先 div/table 的底色不该把整表染红; text-align/line-height 仍走 HtmlCssProp 继承链)
                if (cellBgs != null)
                {
                    string bgsv = HtmlOwnCssProp(cell.Node, "background-color");
                    if (bgsv != null)
                    {
                        int r3, g3, b3;
                        if (TryParseCssColor(bgsv, out r3, out g3, out b3))
                        {
                            WmCellBg bg = new WmCellBg();
                            bg.Rect = bd.Rect;
                            bg.R = r3; bg.G = g3; bg.B = b3;
                            cellBgs.Add(bg);
                        }
                    }
                }
            }
            for (int c = 0; c < cells.Count; c++)
            {
                HtmlCell cell = cells[c];
                float innerW = cell.CellW - 16f;
                if (innerW < 0f) innerW = 0f;
                // v3.0.11.3: 文字行起始 y —— top=顶+8 内边距(缺省, 旧行为不变);
                // middle=内容块在整格内垂直居中 (跨行格 = 整个合并区域居中); bottom=底-8;
                // ContentH=0 (空格格) 回退 top 语义。
                float ly;
                if (cell.VertAlign == 1 && cell.ContentH > 0f)
                    ly = y0 + cell.CellY + (cell.CellH - cell.ContentH) / 2f;
                else if (cell.VertAlign == 2 && cell.ContentH > 0f)
                    ly = y0 + cell.CellY + cell.CellH - cell.ContentH - 8f;
                else
                    ly = y0 + cell.CellY + 8f;
                for (int i = 0; i < cell.Lines.Count; i++)
                {
                    WmLine l = cell.Lines[i];
                    float xoff = (cell.Align == 1) ? (innerW - l.W) / 2f : (cell.Align == 2) ? (innerW - l.W) : 0f;
                    if (xoff < 0f) xoff = 0f;
                    l.Align = cell.Align;
                    l.X = cell.CellX + 8f + xoff;
                    l.LineOff = ly;
                    outLines.Add(l);
                    ly += l.LineHeight;
                }
            }
            return y0 + tableH;
        }

        /// <summary>v3.0.11.2: HTML 布局总入口 —— 顶层容器分块 (table / p / div / 隐式行内段), 块间 6px 垂直堆叠。</summary>
        private WmLine[] LayoutHtmlBlocks(HNode root, Graphics g, WmFontCache fonts,
                                          out List<WmBorder> borders, out List<WmCellBg> cellBgs)
        {
            borders = new List<WmBorder>();
            cellBgs = new List<WmCellBg>();
            List<WmLine> outLines = new List<WmLine>();
            float y = LayoutHtmlContainer(root, g, fonts, outLines, borders, cellBgs, 0f, 0);   // 顶层容器深度 0
            // 尾垫行: 记录整块总高 (Abs 行, 无 run, 供 ComputeLineOffsets 返回 totalH)
            WmLine tail = new WmLine();
            tail.Abs = true;
            tail.LineOff = y;
            tail.LineHeight = 0f;
            outLines.Add(tail);
            WmLine[] result = new WmLine[outLines.Count];
            for (int i = 0; i < outLines.Count; i++) result[i] = outLines[i];
            return result;
        }

        /// <summary>v3.0.11.2: 容器子块单元 (段落块 / 表格或嵌套容器块)。</summary>
        private class HtmlBlockItem
        {
            public List<HNode> Inline = null;   // 段落块: 连续文本/行内节点
            public HNode Node = null;           // 块级节点: table / p / div (及错位 tr/td)
            public static HtmlBlockItem Paragraph(List<HNode> nodes)
            {
                HtmlBlockItem it = new HtmlBlockItem();
                it.Inline = nodes;
                return it;
            }
            public static HtmlBlockItem Block(HNode n)
            {
                HtmlBlockItem it = new HtmlBlockItem();
                it.Node = n;
                return it;
            }
        }

        /// <summary>
        /// v3.0.11.2: 容器子块递归布局 —— div/p 内的 table 走 LayoutHtmlTable, 嵌套 div/p 递归,
        /// 文字段走段落; 子块按序垂直堆叠 (块间 6px)。两遍: 先按 x=0 布局各子块量出宽度,
        /// 再按容器 text-align 把每个子块在容器宽 (blockW) 内水平定位。text-align/line-height
        /// 沿祖先链继承 (HtmlCssProp), 容器样式自动成为子块默认样式。
        /// P2-9: depth 上限 128, 超限降级为纯文本段落 (防畸形嵌套容器把调用栈打爆)。
        /// </summary>
        private float LayoutHtmlContainer(HNode container, Graphics g, WmFontCache fonts,
                                          List<WmLine> outLines, List<WmBorder> borders, List<WmCellBg> cellBgs,
                                          float y0, int depth)
        {
            // P2-9: 深度超限 → 子树全部文本按普通段落布局 (样式取容器继承链, 边框/底色放弃)
            if (depth > 128)
            {
                List<HNode> flat = new List<HNode>();
                CollectHtmlTextNodes(container.Children, flat);
                return LayoutHtmlParagraph(flat, container, g, fonts, outLines, y0);
            }
            // 1) 收集子块 (块间空白文本跳过)
            List<HtmlBlockItem> items = new List<HtmlBlockItem>();
            List<HNode> inlineBuf = new List<HNode>();
            for (int i = 0; i < container.Children.Count; i++)
            {
                HNode n = container.Children[i];
                if (n.IsTextNode() || HtmlIsInlineTag(n.Tag))
                {
                    if (n.IsTextNode() && n.Text.Trim().Length == 0 && inlineBuf.Count == 0) continue;
                    inlineBuf.Add(n);
                    continue;
                }
                if (inlineBuf.Count > 0)
                {
                    items.Add(HtmlBlockItem.Paragraph(inlineBuf));
                    inlineBuf = new List<HNode>();
                }
                if (n.Tag == "table" || n.Children.Count > 0) items.Add(HtmlBlockItem.Block(n));
            }
            if (inlineBuf.Count > 0) items.Add(HtmlBlockItem.Paragraph(inlineBuf));

            // 2) 第一遍: 各子块在 x=0 布局到临时缓冲, 量块宽/块高
            List<List<WmLine>> blockLines = new List<List<WmLine>>();
            List<List<WmBorder>> blockBorders = new List<List<WmBorder>>();
            List<List<WmCellBg>> blockBgs = new List<List<WmCellBg>>();
            List<float> blockWs = new List<float>();
            List<float> blockHs = new List<float>();
            for (int i = 0; i < items.Count; i++)
            {
                HtmlBlockItem it = items[i];
                List<WmLine> tl = new List<WmLine>();
                List<WmBorder> tb = new List<WmBorder>();
                List<WmCellBg> tbg = new List<WmCellBg>();
                if (it.Inline != null)
                {
                    LayoutHtmlParagraph(it.Inline, container, g, fonts, tl, 0f);
                }
                else if (it.Node.Tag == "table")
                {
                    LayoutHtmlTable(it.Node, g, fonts, tl, tb, tbg, 0f);
                }
                else
                {
                    // 嵌套 p/div (及错位 tr/td): 递归容器布局
                    LayoutHtmlContainer(it.Node, g, fonts, tl, tb, tbg, 0f, depth + 1);
                }
                float w = 0f, h = 0f;
                for (int li = 0; li < tl.Count; li++)
                {
                    WmLine l = tl[li];
                    float right = l.X + l.W;
                    if (right > w) w = right;
                    float bottom = l.LineOff + l.LineHeight;
                    if (bottom > h) h = bottom;
                }
                for (int bi = 0; bi < tb.Count; bi++)
                {
                    if (tb[bi].Rect.Right > w) w = tb[bi].Rect.Right;
                    if (tb[bi].Rect.Bottom > h) h = tb[bi].Rect.Bottom;
                }
                blockLines.Add(tl);
                blockBorders.Add(tb);
                blockBgs.Add(tbg);
                blockWs.Add(w);
                blockHs.Add(h);
            }

            // 3) 第二遍: 容器宽 = 最宽子块; 按容器 text-align 水平定位, 按序垂直堆叠
            float containerW = 0f;
            for (int i = 0; i < blockWs.Count; i++) { if (blockWs[i] > containerW) containerW = blockWs[i]; }
            int align = ParseHtmlAlign(HtmlCssProp(container, "text-align"));
            float y = y0;
            for (int i = 0; i < items.Count; i++)
            {
                if (i > 0) y += HtmlBlockGap;
                float dx = 0f;
                if (align == 1) dx = (containerW - blockWs[i]) / 2f;
                else if (align == 2) dx = containerW - blockWs[i];
                if (dx < 0f) dx = 0f;
                float dy = y;
                List<WmLine> tl = blockLines[i];
                for (int li = 0; li < tl.Count; li++)
                {
                    WmLine l = tl[li];
                    l.X += dx;
                    l.LineOff += dy;
                    outLines.Add(l);
                }
                List<WmBorder> tb = blockBorders[i];
                for (int bi = 0; bi < tb.Count; bi++)
                {
                    WmBorder bd = tb[bi];
                    bd.Rect = new RectangleF(bd.Rect.X + dx, bd.Rect.Y + dy, bd.Rect.Width, bd.Rect.Height);
                    borders.Add(bd);
                }
                List<WmCellBg> tbg = blockBgs[i];
                for (int bi = 0; bi < tbg.Count; bi++)
                {
                    WmCellBg bg = tbg[bi];
                    bg.Rect = new RectangleF(bg.Rect.X + dx, bg.Rect.Y + dy, bg.Rect.Width, bg.Rect.Height);
                    cellBgs.Add(bg);
                }
                y += blockHs[i];
            }
            return y;
        }

        /// <summary>P2-9: 深度超限降级 —— 迭代式收集子树全部文本节点 (文档序, 自身不递归)。</summary>
        private static void CollectHtmlTextNodes(List<HNode> nodes, List<HNode> flat)
        {
            List<HNode> pending = new List<HNode>();
            for (int i = nodes.Count - 1; i >= 0; i--) pending.Add(nodes[i]);
            while (pending.Count > 0)
            {
                HNode n = pending[pending.Count - 1];
                pending.RemoveAt(pending.Count - 1);
                if (n == null) continue;
                if (n.IsTextNode()) { flat.Add(n); continue; }
                for (int i = n.Children.Count - 1; i >= 0; i--) pending.Add(n.Children[i]);
            }
        }

        /// <summary>v3.0.10: 行高 = 行内最大 run 字号 × _lineSpacing, 累计行起点 LineOff; 返回总高 totalH (纯算术, 不依赖 Graphics)。</summary>
        private float ComputeLineOffsets(WmLine[] wl)
        {
            float y = 0f;
            for (int i = 0; i < wl.Length; i++)
            {
                if (wl[i].Abs)   // v3.0.11: HTML 引擎行 (LineOff/LineHeight 已定, 跳过重算)
                {
                    float bottom = wl[i].LineOff + wl[i].LineHeight;
                    if (bottom > y) y = bottom;
                    continue;
                }
                float maxRun = _fontSize;   // 空行保底: 沿用全局字号 (旧版空文本行行高行为)
                for (int j = 0; j < wl[i].Runs.Count; j++)
                {
                    if (wl[i].Runs[j].Size > maxRun) maxRun = wl[i].Runs[j].Size;
                }
                wl[i].LineHeight = maxRun * _lineSpacing;
                wl[i].LineOff = y;
                y += wl[i].LineHeight;
            }
            return y;
        }

        /// <summary>
        /// v3.0.10: 行对齐偏移 —— 逐 run MeasureString 累加得行宽 l.W 与每 run 行内前进量 r.X;
        /// 块宽 maxW = 各行最大宽; left=0 / center=(maxW-l.W)/2 / right=maxW-l.W,
        /// 偏移加在旋转前的块坐标系 (即 AddString/DrawString 的 x)。返回 maxW。
        /// </summary>
        private static float ComputeAlignOffsets(Graphics g, WmFontCache fonts, WmLine[] wl)
        {
            float maxW = 0f;
            for (int i = 0; i < wl.Length; i++)
            {
                WmLine l = wl[i];
                if (l.Abs) continue;   // v3.0.11: HTML 行已定位 (X/W/r.X 由布局引擎填好)
                float w = 0f;
                for (int j = 0; j < l.Runs.Count; j++)
                {
                    WmRun r = l.Runs[j];
                    SizeF sz = g.MeasureString(r.Text, fonts.Get(r.FontFamily, r.Size, r.Bold, r.Italic, r.Underline));
                    r.W = sz.Width;
                    r.X = w;
                    w += sz.Width;
                }
                l.W = w;
                if (w > maxW) maxW = w;
            }
            for (int i = 0; i < wl.Length; i++)
            {
                WmLine l = wl[i];
                if (l.Abs) continue;   // v3.0.11: HTML 行 X 已定
                if (l.Align == 1) l.X = (maxW - l.W) / 2f;
                else if (l.Align == 2) l.X = maxW - l.W;
                else l.X = 0f;
            }
            return maxW;
        }

        /// <summary>v3.0.10: 逐 run 构建整块文字路径 (emSize/LineOff/对齐偏移/行内前进量逐 run 生效)。</summary>
        private static GraphicsPath BuildWmPath(Graphics g, WmFontCache fonts, WmLine[] wl)
        {
            return AppendWmRuns(new GraphicsPath(), g, fonts, wl, int.MinValue, 0, 0);
        }

        /// <summary>
        /// v3.0.10: 把 wl 的 run 追加进 gp —— kr=int.MinValue 表示全部 run; kr&lt;0 表示仅全局墨色 run
        /// (Cr=-1); kr&gt;=0 表示仅颜色等于 (kr,kg,kb) 的 run。返回 gp 便于链式调用。
        /// </summary>
        private static GraphicsPath AppendWmRuns(GraphicsPath gp, Graphics g, WmFontCache fonts, WmLine[] wl,
                                                 int kr, int kg, int kb)
        {
            for (int i = 0; i < wl.Length; i++)
            {
                WmLine l = wl[i];
                for (int j = 0; j < l.Runs.Count; j++)
                {
                    WmRun r = l.Runs[j];
                    if (kr != int.MinValue)
                    {
                        if (kr < 0) { if (r.Cr >= 0) continue; }
                        else if (r.Cr != kr || r.Cg != kg || r.Cb != kb) continue;
                    }
                    Font f = fonts.Get(r.FontFamily, r.Size, r.Bold, r.Italic, r.Underline);
                    float emSize = f.Size * (g.DpiX / 72f);
                    gp.AddString(r.Text, f.FontFamily, (int)f.Style, emSize, new PointF(l.X + r.X, l.LineOff), StringFormat.GenericDefault);
                }
            }
            return gp;
        }

        /// <summary>v3.0.10: 块内最大 run 字号 (无 run 返回 0, 调用方用 Math.Max 保底)。</summary>
        private static float MaxRunSize(WmLine[] wl)
        {
            float m = 0f;
            for (int i = 0; i < wl.Length; i++)
            {
                for (int j = 0; j < wl[i].Runs.Count; j++)
                {
                    if (wl[i].Runs[j].Size > m) m = wl[i].Runs[j].Size;
                }
            }
            return m;
        }

        /// <summary>v3.0.11.1: 表格边框矩形 (块坐标系) —— 粗度 0~4 (0=不描线) + 自定义颜色 (Cr<0=组墨色)。</summary>
        private class WmBorder
        {
            public RectangleF Rect = RectangleF.Empty;
            public int Width = 1;                    // 0 = 无边框 (不进绘制, 仍参与内容盒 Union)
            public int Cr = -1, Cg = -1, Cb = -1;    // -1 = 组墨色 (v3.0.11 现状)
        }

        /// <summary>v3.0.11.1: 边框绘制单元 —— 按 (粗度,原始颜色) 分桶的一条路径 + 解析好的 Pen (BuildInkGroups 期构建, 随组释放)。</summary>
        private class WmBorderDraw
        {
            public int Width = 0;
            public int Cr = -1, Cg = -1, Cb = -1;    // 桶键 (MixInk 前的原始颜色; -1=组墨色)
            public GraphicsPath Gp = null;
            public Pen Pen = null;
        }

        /// <summary>v3.0.11.1: 单元格背景矩形 (td background-color, 块坐标系, 整格含内边距)。</summary>
        private class WmCellBg
        {
            public RectangleF Rect = RectangleF.Empty;
            public int R = 0, G = 0, B = 0;
        }

        /// <summary>v3.0.10: 按颜色分组的绘制单元 —— 组墨色 (MixInk 后)、填充/描边画刷与 (自适应模式) 该组文字路径。</summary>
        private class WmInkGroup
        {
            public int KeyR = -1, KeyG = -1, KeyB = -1;   // 颜色键: KeyR<0 = 全局墨色组
            public int InkR, InkG, InkB;                  // MixInk 后的实际墨色
            public GraphicsPath Gp = null;                // 该组 run 的文字路径 (自适应或非自适应 outline=true 时构建)
            public SolidBrush Fill = null;
            public SolidBrush Dark = null;                // 描边底色 (固定, 与旧实现一致)
            public SolidBrush Light = null;               // 描边亮色 (固定, 与旧实现一致)
            public Pen DarkPen = null;
            public Pen LightPen = null;
            public Pen CustomPen = null;
            public ResolvedOutlineStyle OutlineStyle;
            public List<WmBorderDraw> BorderDraws = null;   // v3.0.11.1: 表格边框绘制单元 (仅第一组; per-table 粗度/颜色分桶)
            public void Dispose()
            {
                try { if (Fill != null) Fill.Dispose(); } catch { }
                try { if (Dark != null) Dark.Dispose(); } catch { }
                try { if (Light != null) Light.Dispose(); } catch { }
                try { if (DarkPen != null) DarkPen.Dispose(); } catch { }
                try { if (LightPen != null) LightPen.Dispose(); } catch { }
                try { if (CustomPen != null) CustomPen.Dispose(); } catch { }
                try { if (Gp != null) Gp.Dispose(); } catch { }
                if (BorderDraws != null)
                {
                    for (int i = 0; i < BorderDraws.Count; i++)
                    {
                        if (BorderDraws[i] == null) continue;
                        try { if (BorderDraws[i].Gp != null) BorderDraws[i].Gp.Dispose(); } catch { }
                        try { if (BorderDraws[i].Pen != null) BorderDraws[i].Pen.Dispose(); } catch { }
                    }
                    BorderDraws = null;
                }
            }
        }

        /// <summary>
        /// v3.0.10: 墨色分组构建 —— 按 run 颜色键 (Cr&lt;0 归全局组, 否则 (Cr,Cg,Cb) 各成一组) 去重,
        /// 每组算 MixInk 墨色 + fill/dark/light 画刷 + 描边 pen (penWidth 按块内最大字号),
        /// 自适应模式或非自适应 outline=true 时为每组构建过滤文字路径, 并把每个 run 的 Brush 指到所属组填充画刷。返回组列表
        /// (组数 = 去重颜色数, 通常 1~3)。
        /// </summary>
        private List<WmInkGroup> BuildInkGroups(Graphics g, WmFontCache fonts, WmLine[] wl,
                                                int fillAlpha, int outlineAlpha, bool buildTextPath,
                                                List<WmBorder> borders)
        {
            return BuildInkGroups(g, fonts, wl, fillAlpha, outlineAlpha, buildTextPath, borders, null);
        }

        private List<WmInkGroup> BuildInkGroups(Graphics g, WmFontCache fonts, WmLine[] wl,
                                                int fillAlpha, int outlineAlpha, bool buildTextPath,
                                                List<WmBorder> borders, WatermarkStyleContext context)
        {
            WatermarkStyleContext outlineContext = context ?? LegacyOutlineContext();
            float maxRunSize = MaxRunSize(wl);
            // 1) 收集去重颜色键 (首次出现顺序)
            List<int> keys = new List<int>();   // 每组 3 项: R,G,B (全局组 -1,-1,-1)
            for (int i = 0; i < wl.Length; i++)
            {
                for (int j = 0; j < wl[i].Runs.Count; j++)
                {
                    WmRun r = wl[i].Runs[j];
                    int kr = (r.Cr < 0) ? -1 : r.Cr;
                    int kg = (r.Cr < 0) ? -1 : r.Cg;
                    int kb = (r.Cr < 0) ? -1 : r.Cb;
                    bool found = false;
                    for (int k = 0; k + 2 < keys.Count; k += 3)
                    {
                        if (keys[k] == kr && keys[k + 1] == kg && keys[k + 2] == kb) { found = true; break; }
                    }
                    if (!found) { keys.Add(kr); keys.Add(kg); keys.Add(kb); }
                }
            }
            if (keys.Count == 0) { keys.Add(-1); keys.Add(-1); keys.Add(-1); }   // 无 run: 保底一组
            // 2) 每组: MixInk 墨色 + 画刷/pen + (adaptive) 过滤路径
            List<WmInkGroup> groups = new List<WmInkGroup>();
            for (int k = 0; k + 2 < keys.Count; k += 3)
            {
                int kr = keys[k], kg = keys[k + 1], kb = keys[k + 2];
                WmInkGroup grp = new WmInkGroup();
                grp.KeyR = kr; grp.KeyG = kg; grp.KeyB = kb;
                if (kr < 0)
                {
                    if (context == null) ComputeAdaptiveInk(out grp.InkR, out grp.InkG, out grp.InkB);
                    else ComputeAdaptiveInk(context, out grp.InkR, out grp.InkG, out grp.InkB);
                }
                else if (context == null) MixInk(kr, kg, kb, out grp.InkR, out grp.InkG, out grp.InkB);
                else MixInk(context, kr, kg, kb, out grp.InkR, out grp.InkG, out grp.InkB);
                grp.Fill = new SolidBrush(Color.FromArgb(fillAlpha, grp.InkR, grp.InkG, grp.InkB));
                grp.OutlineStyle = WatermarkOutlineSemantics.Resolve(outlineContext, maxRunSize,
                    fillAlpha, grp.InkR, grp.InkG, grp.InkB);
                grp.Dark = new SolidBrush(Color.FromArgb(grp.OutlineStyle.Alpha, 8, 12, 20));
                grp.Light = new SolidBrush(Color.FromArgb(grp.OutlineStyle.Alpha, 250, 252, 255));
                grp.DarkPen = new Pen(grp.Dark, grp.OutlineStyle.Width);
                grp.LightPen = new Pen(grp.Light, grp.OutlineStyle.Width);
                if (!grp.OutlineStyle.AutomaticTwoTone)
                {
                    grp.CustomPen = new Pen(Color.FromArgb(grp.OutlineStyle.Alpha,
                        grp.OutlineStyle.R, grp.OutlineStyle.G, grp.OutlineStyle.B), grp.OutlineStyle.Width);
                }
                if (buildTextPath)
                {
                    grp.Gp = AppendWmRuns(new GraphicsPath(), g, fonts, wl, kr, kg, kb);
                }
                // v3.0.11.1: 表格边框只挂第一组 —— per-table 粗度 (0=不画, 1~4px) 与颜色
                // (缺省=组墨色; 自定义色走 MixInk 与彩色 run 一致), 按 (粗度,原始颜色) 分桶。
                // 缺省表 (全部 1px 组墨色) = 单桶, 与 v3.0.11 的单路径单 pen 逐位一致。
                // 刻意不进文字 gp: FillPath 会把闭合矩形填实盖住单元格内容, 边框必须独立成路径只描不填。
                if (groups.Count == 0 && borders != null && borders.Count > 0)
                {
                    List<WmBorderDraw> draws = new List<WmBorderDraw>();
                    for (int bi = 0; bi < borders.Count; bi++)
                    {
                        WmBorder b = borders[bi];
                        if (b == null || b.Width <= 0) continue;   // 0 = 无边框: 只留内容盒 Union, 不描线
                        RectangleF rect = b.Rect;
                        if (rect.Width <= 0f || rect.Height <= 0f) continue;   // 退化矩形 (0 宽/高) 不画
                        WmBorderDraw hit = null;
                        for (int di = 0; di < draws.Count; di++)
                        {
                            WmBorderDraw d = draws[di];
                            if (d.Width == b.Width && d.Cr == b.Cr && d.Cg == b.Cg && d.Cb == b.Cb) { hit = d; break; }
                        }
                        if (hit == null)
                        {
                            int pr, pg2, pb;
                            if (b.Cr >= 0)
                            {
                                if (context == null) MixInk(b.Cr, b.Cg, b.Cb, out pr, out pg2, out pb);
                                else MixInk(context, b.Cr, b.Cg, b.Cb, out pr, out pg2, out pb);
                            }
                            else { pr = grp.InkR; pg2 = grp.InkG; pb = grp.InkB; }
                            hit = new WmBorderDraw();
                            hit.Width = b.Width;
                            hit.Cr = b.Cr; hit.Cg = b.Cg; hit.Cb = b.Cb;
                            hit.Gp = new GraphicsPath();
                            hit.Pen = new Pen(Color.FromArgb(fillAlpha, pr, pg2, pb), (float)b.Width);
                            draws.Add(hit);
                        }
                        hit.Gp.AddRectangle(rect);
                    }
                    if (draws.Count > 0) grp.BorderDraws = draws;
                }
                groups.Add(grp);
            }
            // 3) 每个 run 的填充画刷指向所属组 (非自适应 DrawString 直接取用)
            for (int i = 0; i < wl.Length; i++)
            {
                for (int j = 0; j < wl[i].Runs.Count; j++)
                {
                    WmRun r = wl[i].Runs[j];
                    r.Brush = null;
                    for (int gi = 0; gi < groups.Count; gi++)
                    {
                        WmInkGroup grp = groups[gi];
                        bool hit = (grp.KeyR < 0) ? (r.Cr < 0) : (r.Cr == grp.KeyR && r.Cg == grp.KeyG && r.Cb == grp.KeyB);
                        if (hit) { r.Brush = grp.Fill; break; }
                    }
                }
            }
            return groups;
        }

        /// <summary>v3.0.10: 释放颜色分组 (画刷/pen/路径)。</summary>
        private static void DisposeInkGroups(List<WmInkGroup> groups)
        {
            if (groups == null) return;
            for (int i = 0; i < groups.Count; i++)
            {
                if (groups[i] != null) groups[i].Dispose();
            }
        }

        private bool EnsureWatermarkPeriod(string displayText, WmLine[] wl, string fontFamily, int safeOpacity)
        {
            try
            {
                int pw = Math.Max(1, _spacingX);
                int ph = Math.Max(1, _spacingY * 2);
                if ((long)pw * (long)ph > MaxPeriodPixels) return false;   // 周期过大: 回退矢量绘制
                // FIX-B B-1: 非自适应模式旧实现是纯 DrawString (单帧仅十几 ms), 周期方案反而更慢,
                // 直接走矢量回退, 避免办公机上的性能回退。
                if (!_adaptiveColor) return false;
                // v3.0: 小字号超采样 —— ≤13px 文字在抗锯齿后边缘发糊 (现场反馈 10 号字体不清晰),
                // 周期位图按 3 倍尺寸渲染、合成时缩回, 边缘清晰度显著提升; 总像素仍受
                // MaxPeriodPixels 约束, 超限自动退回 1 倍 (与旧渲染一致)。
                int scale = (_fontSize <= 13) ? 3 : 1;
                if (scale > 1 && (long)pw * scale * (ph * scale) > MaxPeriodPixels) scale = 1;
                string sig = BuildPeriodSig(displayText, fontFamily) + "|x" + scale;
                if (_periodBitmap != null && sig == _periodSig && _periodBitmap.Width == pw * scale && _periodBitmap.Height == ph * scale)
                    return true;   // FIX-B B-1: 周期位图复用 (尺寸固定就不每秒 new)

                // ── 墨色分组/描边 (v3.0.10: 按 run 颜色键分组, 全局组走 ComputeAdaptiveInk, 彩色 run 走 MixInk) ──
                int safeOpacity2 = Math.Max(1, Math.Min(255, safeOpacity));
                int outlineAlpha = OutlineAlpha(null, safeOpacity2);
                float penWidth = OutlinePenWidth(null, wl);   // 按块内最大字号 (不再用全局 _fontSize)

                // v3.0.9: 逐行字号字体按 (size,bold) 去重复用, 全部用完统一释放 (照文件既有 try/finally 惯例)
                WmFontCache wmFonts = new WmFontCache(fontFamily);
                try
                {
                    if (_periodBitmap == null || _periodBitmap.Width != pw * scale || _periodBitmap.Height != ph * scale)
                    {
                        if (_periodBitmap != null) { try { _periodBitmap.Dispose(); } catch { } _periodBitmap = null; }
                        _periodBitmap = CreateFrameSurface(pw * scale, ph * scale, PixelFormat.Format32bppArgb);
                    }
                    _periodScale = scale;
                    using (Graphics pg = Graphics.FromImage(_periodBitmap))
                    {
                        pg.SmoothingMode = SmoothingMode.HighQuality;
                        pg.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        pg.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        pg.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                        // v3.0.9: 对齐偏移在未加缩放变换的坐标系测量 (等比缩放保持相对布局不变), 再启用超采样坐标系
                        float blockW = ComputeAlignOffsets(pg, wmFonts, wl);
                        if (scale > 1) pg.ScaleTransform((float)scale, (float)scale); // v3.0: 超采样坐标系

                        GraphicsPath gp = null;
                        try
                        {
                            RectangleF ink;
                            if (_adaptiveColor)
                            {
                                // v3.0.9: 逐行 emSize/lineOff/对齐偏移
                                gp = BuildWmPath(pg, wmFonts, wl);
                                ink = gp.GetBounds();
                            }
                            else
                            {
                                // v3.0.9: 非自适应分支同步适配逐行排版 (当前被 !_adaptiveColor 短路, 保持语义一致)
                                float blockH = (wl.Length > 0) ? wl[wl.Length - 1].LineOff + wl[wl.Length - 1].LineHeight : 0f;
                                ink = new RectangleF(0f, 0f, blockW, blockH);
                            }
                            // v3.0.11: 表格边框并入内容盒 (边框矩形为块坐标系, 与文字同帧)。
                            // v3.0.11.1: width=0 的边框矩形 (无边框表) 仍参与 Union —— 其几何
                            // 与 v3.0.11 完全一致 (Union 只影响内容盒/让位清除区, 不进像素)。
                            if (_wmBorders != null)
                            {
                                for (int bi = 0; bi < _wmBorders.Count; bi++)
                                    ink = RectangleF.Union(ink, _wmBorders[bi].Rect);
                            }
                            // P2-7: run 高亮背景矩形 (高=LineHeight, 块坐标系, 与 DrawWmHighlights 同几何)
                            // 一并并入内容盒 —— 高亮矩形常比文字路径宽/高 (整行高亮), 不并入会被周期位图
                            // 边缘裁掉, 且让位清除区 (ClearSkippedWatermarkTiles 按 _stampContentBox) 漏清残留。
                            for (int li = 0; li < wl.Length; li++)
                            {
                                WmLine hl = wl[li];
                                for (int j = 0; j < hl.Runs.Count; j++)
                                {
                                    WmRun hr = hl.Runs[j];
                                    if (hr.BgR < 0 || hr.W <= 0f) continue;
                                    ink = RectangleF.Union(ink, new RectangleF(hl.X + hr.X, hl.LineOff, hr.W, hl.LineHeight));
                                }
                            }
                            if (ink.Width <= 0f || ink.Height <= 0f)
                            {
                                pg.Clear(Color.Transparent);
                                _stampContentBox = RectangleF.Empty;
                                _periodSig = sig;
                                return true;
                            }
                            // v3.0.17: 描边关闭时不画描边两遍, 自适应 pad 降为 3f (与矢量回退一致),
                            // 内容盒/让位清除区/左缘修复区同步收窄。
                            float pad = (_adaptiveColor && _wmOutline) ? (float)Math.Ceiling(penWidth + 1.1f + 3f) : 3f;
                            RectangleF exp = RectangleF.FromLTRB(ink.Left - pad, ink.Top - pad, ink.Right + pad, ink.Bottom + pad);
                            _stampContentBox = RotateBounds(exp, _angle);
                            // FIX-B B-1: 周期预合成与逐块绘制在"块几乎不重叠"时视觉一致 (仅抗锯齿边缘
                            // 有 ≤1 LSB 合成舍入差异, 截图对比不可见)。一旦块与相邻块重叠超过 15%
                            // (大字号/小间距/特殊角度), 半透明叠加顺序差异会变明显, 回退矢量绘制保证完全一致。
                            if (_stampContentBox.Width > (float)pw * 1.15f || _stampContentBox.Height > (float)_spacingY * 1.15f)
                                return false;

                            pg.Clear(Color.Transparent);
                            List<WmInkGroup> groups = BuildInkGroups(pg, wmFonts, wl, safeOpacity2, outlineAlpha, true, _wmBorders);
                            try
                            {
                                // 周期内两行: 行 0 (x 偏移 0, y 偏移 0), 行 1 (x 偏移 spacingX/2, y 偏移 spacingY)
                                int[] ox = new int[] { 0, pw / 2 };
                                int[] oy = new int[] { 0, _spacingY };
                                int copies = 0;
                                // v3.0.2 修复(P0): 超采样时 pg 带着 scale 变换, 循环内不能用
                                // ResetTransform() (它会把缩放也清掉, 从第 2 个环绕副本起全部
                                // 画成 1x 错位小块)。改为快照基准矩阵(含 scale), 每次迭代恢复。
                                System.Drawing.Drawing2D.Matrix baseXform = pg.Transform;
                                try
                                {
                                for (int r = 0; r < 2; r++)
                                {
                                    // 按"文字实际包围盒跨几格"精确计算环绕副本范围:
                                    //   ox + i*pw + Right > 0  =>  i > (-ox - Right)/pw
                                    //   ox + i*pw + Left  < pw =>  i < (pw - ox - Left)/pw
                                    int iLo = (int)Math.Floor((-ox[r] - _stampContentBox.Right) / (double)pw) + 1;
                                    int iHi = (int)Math.Ceiling((pw - ox[r] - _stampContentBox.Left) / (double)pw) - 1;
                                    int jLo = (int)Math.Floor((-oy[r] - _stampContentBox.Bottom) / (double)ph) + 1;
                                    int jHi = (int)Math.Ceiling((ph - oy[r] - _stampContentBox.Top) / (double)ph) - 1;
                                    if (iLo > iHi || jLo > jHi) continue;   // 该行完全落在周期外 (理论不会发生)
                                    copies += (iHi - iLo + 1) * (jHi - jLo + 1);
                                    if (copies > 36) return false;   // 极端配置: 回退矢量绘制
                                    for (int i = iLo; i <= iHi; i++)
                                    {
                                        for (int j = jLo; j <= jHi; j++)
                                        {
                                            float shiftX = ox[r] + i * pw;
                                            float shiftY = oy[r] + j * ph;
                                            // 只画与周期位图相交的环绕副本 (文字跨格时保证无缝拼接)
                                            if (shiftX + _stampContentBox.Right <= 0f) continue;
                                            if (shiftY + _stampContentBox.Bottom <= 0f) continue;
                                            if (shiftX + _stampContentBox.Left >= pw) continue;
                                            if (shiftY + _stampContentBox.Top >= ph) continue;
                                            pg.Transform = baseXform;
                                            // v3.0.11.2: 平移必须用 MatrixOrder.Append (在缩放之前、按世界坐标应用)。
                                            // 旧代码 Prepend 会把 shift 落在设备坐标 (×scale 的位图坐标), 超采样
                                            // (scale=3) 时环绕副本/奇数行的实际屏幕偏移只有预期的 1/scale ——
                                            // 间距 380 变 126.7 (≈现场测得的 ~115px), 副本重叠、左侧密集右侧空白。
                                            pg.TranslateTransform(shiftX, shiftY, System.Drawing.Drawing2D.MatrixOrder.Append);
                                            pg.RotateTransform(_angle);
                                            DrawWatermarkStamp(pg, _adaptiveColor, _wmOutline, wl, wmFonts, groups, _wmCellBgs);
                                        }
                                    }
                                }
                                }
                                finally { try { baseXform.Dispose(); } catch { } }
                            }
                            finally { DisposeInkGroups(groups); }
                            _periodSig = sig;
                            return true;
                        }
                        finally { if (gp != null) { try { gp.Dispose(); } catch { } } }
                    }
                }
                finally { wmFonts.DisposeAll(); }
            }
            catch { return false; }
        }

        private string BuildWatermarkContentStyleSignature(string displayText, string fontFamily)
        {
            return displayText + "|" + _opacity + "|" + _fontSize + "|" + _isBold + "|" + fontFamily + "|" +
                _watermarkEnabled + "|" + _colorR + "," + _colorG + "," + _colorB + "|" +
                _spacingX + "|" + _spacingY + "|" + _angle + "|" + _adaptiveColor + "|" + _wmOutline + "|" +
                _wmOutlineWidth + "|" + (_wmOutlineColorRgb ?? "") + "|" + _wmOutlineAlpha + "|" +
                _tileOriginX + "|" + _tileOriginY + "|" + _adaptiveStrength + "|" +
                _lineSpacing.ToString(CultureInfo.InvariantCulture);
        }

        private string BuildMultiMonitorRenderSignature(string displayText, string fontFamily,
            TopologySnapshot topology)
        {
            StringBuilder badge = new StringBuilder(192);
            badge.Append(_badgeEnabled).Append(',').Append(_badgeText).Append(',').Append(_badgeFontSize).Append('\n')
                .Append(_badgeR).Append(',').Append(_badgeG).Append(',').Append(_badgeB).Append('\n')
                .Append(_badgeMarginRight).Append(',').Append(_badgeMarginTop).Append(',')
                .Append(_badgePosX).Append(',').Append(_badgePosY).Append('\n')
                .Append(_badgeBgAlpha).Append(',').Append(_badgeTextAlpha).Append('\n')
                .Append(_badgeBgR).Append(',').Append(_badgeBgG).Append(',').Append(_badgeBgB).Append('\n')
                .Append(_badgeHideOnHover).Append(',').Append(_badgePerMonitor).Append(',')
                .Append(_badgeHoverAction).Append(',').Append(_badgeHoverActionSeen);
            if (_badgeEnabled && _badgeBgR < 0) badge.Append(',').Append((_bgLuminance < 0 ? 150 : _bgLuminance) < 128);
            if (_badgeHoverHiddenPer != null)
            {
                for (int i = 0; i < _badgeHoverHiddenPer.Count; i++)
                    badge.Append(',').Append(_badgeHoverHiddenPer[i] ? '1' : '0');
            }
            return WatermarkRenderSignatures.Frame(BuildWatermarkContentStyleSignature(displayText, fontFamily),
                topology, _monitorBucketCache, badge.ToString());
        }

        private PeriodVariant BuildWatermarkPeriodVariant(string displayText, WmLine[] wl,
            string fontFamily, int safeOpacity, WatermarkStyleContext context, string signature,
            int pw, int ph, int scale, out string failureReason)
        {
            failureReason = "";
            Bitmap bitmap = null;
            bool ownershipTransferred = false;
            try
            {
                bitmap = CreateFrameSurface(pw * scale, ph * scale, PixelFormat.Format32bppArgb);
                int safeOpacity2 = Math.Max(1, Math.Min(255, safeOpacity));
                int outlineAlpha = OutlineAlpha(context, safeOpacity2);
                float penWidth = OutlinePenWidth(context, wl);
                WmFontCache wmFonts = new WmFontCache(fontFamily);
                try
                {
                    using (Graphics pg = Graphics.FromImage(bitmap))
                    {
                        pg.SmoothingMode = SmoothingMode.HighQuality;
                        pg.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        pg.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        pg.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
                        float blockW = ComputeAlignOffsets(pg, wmFonts, wl);
                        if (scale > 1) pg.ScaleTransform((float)scale, (float)scale);

                        GraphicsPath gp = null;
                        try
                        {
                            RectangleF ink;
                            if (context.AdaptiveColor)
                            {
                                gp = BuildWmPath(pg, wmFonts, wl);
                                ink = gp.GetBounds();
                            }
                            else
                            {
                                float blockH = (wl.Length > 0) ? wl[wl.Length - 1].LineOff + wl[wl.Length - 1].LineHeight : 0f;
                                ink = new RectangleF(0f, 0f, blockW, blockH);
                            }
                            if (_wmBorders != null)
                            {
                                for (int bi = 0; bi < _wmBorders.Count; bi++)
                                    ink = RectangleF.Union(ink, _wmBorders[bi].Rect);
                            }
                            for (int li = 0; li < wl.Length; li++)
                            {
                                WmLine hl = wl[li];
                                for (int j = 0; j < hl.Runs.Count; j++)
                                {
                                    WmRun hr = hl.Runs[j];
                                    if (hr.BgR < 0 || hr.W <= 0f) continue;
                                    ink = RectangleF.Union(ink, new RectangleF(hl.X + hr.X, hl.LineOff, hr.W, hl.LineHeight));
                                }
                            }
                            if (ink.Width <= 0f || ink.Height <= 0f)
                            {
                                pg.Clear(Color.Transparent);
                                PeriodVariant empty = new PeriodVariant(context.Bucket, signature, bitmap,
                                    scale, RectangleF.Empty);
                                ownershipTransferred = true;
                                return empty;
                            }
                            float pad = (context.AdaptiveColor && context.Outline) ? (float)Math.Ceiling(penWidth + 1.1f + 3f) : 3f;
                            RectangleF exp = RectangleF.FromLTRB(ink.Left - pad, ink.Top - pad, ink.Right + pad, ink.Bottom + pad);
                            RectangleF contentBox = RotateBounds(exp, _angle);
                            if (contentBox.Width > (float)pw * 1.15f || contentBox.Height > (float)_spacingY * 1.15f)
                            {
                                failureReason = "period-copy";
                                return null;
                            }

                            pg.Clear(Color.Transparent);
                            List<WmInkGroup> groups = BuildInkGroups(pg, wmFonts, wl, safeOpacity2,
                                outlineAlpha, true, _wmBorders, context);
                            try
                            {
                                int[] ox = new int[] { 0, pw / 2 };
                                int[] oy = new int[] { 0, _spacingY };
                                int copies = 0;
                                System.Drawing.Drawing2D.Matrix baseXform = pg.Transform;
                                try
                                {
                                    for (int r = 0; r < 2; r++)
                                    {
                                        int iLo = (int)Math.Floor((-ox[r] - contentBox.Right) / (double)pw) + 1;
                                        int iHi = (int)Math.Ceiling((pw - ox[r] - contentBox.Left) / (double)pw) - 1;
                                        int jLo = (int)Math.Floor((-oy[r] - contentBox.Bottom) / (double)ph) + 1;
                                        int jHi = (int)Math.Ceiling((ph - oy[r] - contentBox.Top) / (double)ph) - 1;
                                        if (iLo > iHi || jLo > jHi) continue;
                                        copies += (iHi - iLo + 1) * (jHi - jLo + 1);
                                        if (copies > 36)
                                        {
                                            failureReason = "period-copy";
                                            return null;
                                        }
                                        for (int i = iLo; i <= iHi; i++)
                                        {
                                            for (int j = jLo; j <= jHi; j++)
                                            {
                                                float shiftX = ox[r] + i * pw;
                                                float shiftY = oy[r] + j * ph;
                                                if (shiftX + contentBox.Right <= 0f) continue;
                                                if (shiftY + contentBox.Bottom <= 0f) continue;
                                                if (shiftX + contentBox.Left >= pw) continue;
                                                if (shiftY + contentBox.Top >= ph) continue;
                                                pg.Transform = baseXform;
                                                pg.TranslateTransform(shiftX, shiftY, System.Drawing.Drawing2D.MatrixOrder.Append);
                                                pg.RotateTransform(_angle);
                                                DrawWatermarkStamp(pg, context.AdaptiveColor, context.Outline,
                                                    wl, wmFonts, groups, _wmCellBgs);
                                            }
                                        }
                                    }
                                }
                                finally { try { baseXform.Dispose(); } catch { } }
                            }
                            finally { DisposeInkGroups(groups); }
                            PeriodVariant built = new PeriodVariant(context.Bucket, signature, bitmap, scale, contentBox);
                            ownershipTransferred = true;
                            return built;
                        }
                        finally { if (gp != null) { try { gp.Dispose(); } catch { } } }
                    }
                }
                finally { wmFonts.DisposeAll(); }
            }
            catch
            {
                failureReason = "period-allocation";
                return null;
            }
            finally
            {
                if (!ownershipTransferred && bitmap != null) { try { bitmap.Dispose(); } catch { } }
            }
        }

        private void RecordPeriodFallback(MonitorKey key, WatermarkStyleContext context, string reason)
        {
            string safeReason = string.IsNullOrEmpty(reason) ? "period-allocation" : reason;
            string fields = "reason=" + safeReason + " bucket=" + context.Bucket + " key=" + key.CacheKey();
            string message = "category=frame transition=period-fallback " + fields;
            if (_frameDiagnosticLog.Count >= 32) _frameDiagnosticLog.RemoveAt(0);
            _frameDiagnosticLog.Add(message);
            EmitRenderDiagnostic("frame", "period-fallback", fields);
        }

        private void DrawMultiMonitorWatermark(Graphics g, TopologySnapshot topology,
            string displayText, WmLine[] wl, string fontFamily, int safeOpacity, float totalH,
            List<Rectangle> badgeSkipRects)
        {
            Rectangle bounds = topology.VirtualBounds;
            string contentStyle = BuildWatermarkContentStyleSignature(displayText, fontFamily);
            Dictionary<int, string> failedBuckets = new Dictionary<int, string>();
            bool localScope = _monitorBucketCache != null && _monitorBucketCache.Scope == AdaptiveScope.Local;
            int pw = Math.Max(1, _spacingX);
            int ph = Math.Max(1, _spacingY * 2);
            for (int mi = 0; mi < topology.Monitors.Count; mi++)
            {
                MonitorKey key = topology.Monitors[mi];
                MonitorBucketState state = _monitorBucketCache.Resolve(key);
                WatermarkStyleContext context = new WatermarkStyleContext(state.Bucket, state.Luminance,
                    _adaptiveColor, _adaptiveStrength, _wmOutline, _wmOutlineWidth, _wmOutlineColorRgb, _wmOutlineAlpha);
                Rectangle local = topology.ToFrameLocal(key);
                Region oldClip = g.Clip;
                try
                {
                    // Task 3 (局部自适应): local 作用域且该屏已提交非均匀网格 → 该屏按格桶 Region 合成。
                    // 无网格/均匀网格/非自适应 → 保持现有"全屏桶单 clip/单填充"路径 (与签名一致,
                    // 均匀网格的签名不含格桶, 渲染也不得依赖格桶)。
                    int[] grid = localScope ? _monitorBucketCache.ResolveGrid(key) : null;
                    if (grid != null && context.AdaptiveColor && !IsUniformGrid(grid))
                    {
                        DrawMonitorGridRegions(g, bounds, key, local, grid, displayText, wl, fontFamily,
                            safeOpacity, totalH, badgeSkipRects, contentStyle, failedBuckets, pw, ph);
                        continue;
                    }
                    g.SetClip(local, CombineMode.Replace);
                    if (!context.AdaptiveColor)
                    {
                        DrawWatermarkTilesByVector(g, bounds, badgeSkipRects, wl, fontFamily,
                            safeOpacity, totalH, context);
                        continue;
                    }

                    string failureReason;
                    PeriodVariant variant = ResolvePeriodVariant(context, contentStyle, displayText, wl,
                        fontFamily, safeOpacity, failedBuckets, pw, ph, out failureReason);
                    if (variant != null)
                    {
                        if (!variant.ContentBox.IsEmpty)
                        {
                            FillPeriodTiling(g, variant, bounds);
                            ClearSkippedWatermarkTiles(g, bounds, badgeSkipRects, totalH, variant.ContentBox);
                            RepairLeftEdgeTiles(g, bounds, badgeSkipRects, wl, fontFamily, safeOpacity,
                                totalH, variant.ContentBox, context);
                        }
                    }
                    else
                    {
                        _renderOperationStats.VectorFallbackCount++;
                        RecordPeriodFallback(key, context, failureReason);
                        DrawWatermarkTilesByVector(g, bounds, badgeSkipRects, wl, fontFamily,
                            safeOpacity, totalH, context);
                    }
                }
                finally
                {
                    try { g.Clip = oldClip; } catch { }
                    try { oldClip.Dispose(); } catch { }
                }
            }
        }

        /// <summary>
        /// Task 3: period 变体获取/构建 (按桶缓存, 失败按桶记录) —— 原 DrawMultiMonitorWatermark
        /// 的内联块提取为单屏单桶路径与复杂网格路径共用, 语句行为逐条保持。
        /// </summary>
        private PeriodVariant ResolvePeriodVariant(WatermarkStyleContext context, string contentStyle,
            string displayText, WmLine[] wl, string fontFamily, int safeOpacity,
            Dictionary<int, string> failedBuckets, int pw, int ph, out string failureReason)
        {
            PeriodVariant variant = null;
            failureReason = "";
            if (!failedBuckets.TryGetValue(context.Bucket, out failureReason))
            {
                failureReason = "";
                if ((long)pw * (long)ph > MaxPeriodPixels)
                {
                    failureReason = "period-cap";
                }
                else
                {
                    int scale = (_fontSize <= 13) ? 3 : 1;
                    if (scale > 1 && (long)pw * scale * (ph * scale) > MaxPeriodPixels) scale = 1;
                    string signature = WatermarkRenderSignatures.Period(contentStyle, context.Bucket) + "|x" + scale;
                    try
                    {
                        string buildReason = "";
                        variant = _periodVariantCache.GetOrBuild(context.Bucket, signature,
                            delegate
                            {
                                PeriodVariant built = BuildWatermarkPeriodVariant(displayText, wl,
                                    fontFamily, safeOpacity, context, signature, pw, ph, scale, out buildReason);
                                if (built != null) _renderOperationStats.PeriodBuildCount++;
                                return built;
                            });
                        failureReason = buildReason;
                    }
                    catch { failureReason = "period-allocation"; }
                }
                if (variant == null)
                {
                    if (string.IsNullOrEmpty(failureReason)) failureReason = "period-allocation";
                    failedBuckets[context.Bucket] = failureReason;
                }
            }
            return variant;
        }

        /// <summary>
        /// Task 3: 现有 TextureBrush 平铺序列 (缩放 Prepend + 平移 Append, 锚定帧全局相位) ——
        /// 单屏单桶路径与复杂网格逐桶 Region 共用; 任意 clip 只做掩蔽, 平铺相位与整屏填充连续。
        /// </summary>
        private void FillPeriodTiling(Graphics g, PeriodVariant variant, Rectangle bounds)
        {
            using (TextureBrush tb = new TextureBrush(variant.Bitmap, WrapMode.Tile))
            {
                if (variant.Scale > 1)
                    tb.ScaleTransform(1f / variant.Scale, 1f / variant.Scale, System.Drawing.Drawing2D.MatrixOrder.Prepend);
                tb.TranslateTransform((float)_tileOriginX, (float)_tileOriginY, System.Drawing.Drawing2D.MatrixOrder.Append);
                g.FillRectangle(tb, 0, 0, bounds.Width, bounds.Height);
            }
        }

        /// <summary>
        /// Task 3 (局部自适应): 复杂网格单屏合成 —— 把屏局部矩形精确切成 4x3=12 格 (末列/末行
        /// 收边, 无缝无重叠), 按桶合并为最多 3 个 Region; 每桶用代表亮度上下文取同一 period cache
        /// (最多三份) 填充, period 失败只在该桶 Region 内走现有矢量回退 (不是每格全屏矢量平铺)。
        /// 全部桶填完后, 让位清除与左缘修复每屏各恰执行一次, 补画使用该屏左缘所在格的对应桶。
        /// </summary>
        private void DrawMonitorGridRegions(Graphics g, Rectangle bounds, MonitorKey key, Rectangle local,
            int[] grid, string displayText, WmLine[] wl, string fontFamily, int safeOpacity, float totalH,
            List<Rectangle> badgeSkipRects, string contentStyle, Dictionary<int, string> failedBuckets,
            int pw, int ph)
        {
            Rectangle[] cells = SplitMonitorGridCells(local);
            Region[] bucketRegions = new Region[3];
            try
            {
                for (int i = 0; i < cells.Length; i++)
                {
                    int bucket = ClampGridBucket(grid[i]);
                    if (bucketRegions[bucket] == null) bucketRegions[bucket] = new Region(cells[i]);
                    else bucketRegions[bucket].Union(cells[i]);
                }
                // 填充全部在清除之前: 后填的桶不会覆盖已让位清除的区 (清除每屏恰一次, 在下方执行)。
                RectangleF contentBox = RectangleF.Empty;
                for (int bucket = 0; bucket < 3; bucket++)
                {
                    if (bucketRegions[bucket] == null) continue;
                    WatermarkStyleContext context = GridBucketStyleContext(bucket);
                    g.SetClip(bucketRegions[bucket], CombineMode.Replace);
                    string failureReason;
                    PeriodVariant variant = ResolvePeriodVariant(context, contentStyle, displayText, wl,
                        fontFamily, safeOpacity, failedBuckets, pw, ph, out failureReason);
                    if (variant != null)
                    {
                        if (!variant.ContentBox.IsEmpty)
                        {
                            FillPeriodTiling(g, variant, bounds);
                            if (contentBox.IsEmpty) contentBox = variant.ContentBox;
                        }
                    }
                    else
                    {
                        _renderOperationStats.VectorFallbackCount++;
                        RecordPeriodFallback(key, context, failureReason);
                        DrawWatermarkTilesByVector(g, bounds, badgeSkipRects, wl, fontFamily,
                            safeOpacity, totalH, context);
                    }
                }
                if (!contentBox.IsEmpty)
                {
                    // 每屏恰一次: 让位清除 + 左缘修复 (clip 收回整屏; 三桶共用同一内容盒)。
                    // 补画上下文取该屏左缘中点所在格的桶 —— 对应桶, 不恢复全屏统一色。
                    g.SetClip(local, CombineMode.Replace);
                    ClearSkippedWatermarkTiles(g, bounds, badgeSkipRects, totalH, contentBox);
                    RepairLeftEdgeTiles(g, bounds, badgeSkipRects, wl, fontFamily, safeOpacity, totalH,
                        contentBox, GridBucketStyleContext(ClampGridBucket(GridBucketAtLeftEdge(local, cells, grid))));
                }
            }
            finally
            {
                for (int i = 0; i < bucketRegions.Length; i++)
                {
                    if (bucketRegions[i] != null) { try { bucketRegions[i].Dispose(); } catch { } }
                }
            }
        }

        /// <summary>
        /// Task 3: 4x3 精确分割 (行主序, 与 MonitorSampleGrid 一致): 整除部分均分, 末列/末行收边到
        /// Right/Bottom —— 12 格并集恰为整屏且两两无重叠 (每像素只被一个 Region 填充, alpha 不叠加),
        /// 负原点屏的局部矩形同样成立 (纯局部坐标加法; 平铺相位由 FillPeriodTiling 的帧级锚点保证不变)。
        /// </summary>
        private static Rectangle[] SplitMonitorGridCells(Rectangle local)
        {
            Rectangle[] cells = new Rectangle[MonitorSampleGrid.CellCount];
            int columnWidth = local.Width / MonitorSampleGrid.Columns;
            int rowHeight = local.Height / MonitorSampleGrid.Rows;
            for (int row = 0; row < MonitorSampleGrid.Rows; row++)
            {
                int y = local.Y + row * rowHeight;
                int height = row == MonitorSampleGrid.Rows - 1 ? local.Bottom - y : rowHeight;
                for (int column = 0; column < MonitorSampleGrid.Columns; column++)
                {
                    int x = local.X + column * columnWidth;
                    int width = column == MonitorSampleGrid.Columns - 1 ? local.Right - x : columnWidth;
                    cells[row * MonitorSampleGrid.Columns + column] = new Rectangle(x, y, width, height);
                }
            }
            return cells;
        }

        private static int ClampGridBucket(int bucket)
        {
            if (bucket < 0) return 0;
            if (bucket > 2) return 2;
            return bucket;
        }

        private static bool IsUniformGrid(int[] grid)
        {
            if (grid == null || grid.Length != MonitorSampleGrid.CellCount) return true;
            for (int i = 1; i < grid.Length; i++)
            {
                if (grid[i] != grid[0]) return false;
            }
            return true;
        }

        /// <summary>
        /// Task 3: 桶 → 代表亮度 32/96/200。桶内任意中位数与代表亮度的墨色逐位相同 (MixInk 只按
        /// &lt;64 / &lt;128 / ≥128 三段决定反差目标色与强度), 按桶渲染不依赖未保存的原始格亮度。
        /// </summary>
        private WatermarkStyleContext GridBucketStyleContext(int bucket)
        {
            int luminance = bucket == 0 ? 32 : (bucket == 1 ? 96 : 200);
            return new WatermarkStyleContext(bucket, luminance, _adaptiveColor, _adaptiveStrength,
                _wmOutline, _wmOutlineWidth, _wmOutlineColorRgb, _wmOutlineAlpha);
        }

        /// <summary>
        /// Task 3: 左缘修复的"对应桶" —— 修复带位于帧左缘 (RepairLeftEdgeTiles 的 band 以帧 x=0
        /// 起, 进入本屏的一侧即本屏左缘), 取本屏左缘中点所在格的桶。归一化平铺起点恒 ≤0, 该修复
        /// 分支为 v3.0.2 前兼容残留不触发; 但一旦触发也按对应桶补画, 不退回全屏统一色。
        /// </summary>
        private static int GridBucketAtLeftEdge(Rectangle local, Rectangle[] cells, int[] grid)
        {
            int probeX = local.X;
            int probeY = local.Y + local.Height / 2;
            for (int i = 0; i < cells.Length; i++)
            {
                if (cells[i].Contains(probeX, probeY)) return grid[i];
            }
            return grid[0];
        }

        /// <summary>FIX-B B-1: 计算矩形绕原点旋转 angle 度后的包围盒 (角度与 GDI+ 一致: 正=顺时针)。</summary>
        private static RectangleF RotateBounds(RectangleF r, float angle)
        {
            double rad = angle * Math.PI / 180.0;
            double cos = Math.Cos(rad), sin = Math.Sin(rad);
            double minX = double.MaxValue, minY = double.MaxValue, maxX = double.MinValue, maxY = double.MinValue;
            for (int k = 0; k < 4; k++)
            {
                double x = (k == 0 || k == 3) ? r.Left : r.Right;
                double y = (k < 2) ? r.Top : r.Bottom;
                double rx = x * cos - y * sin;
                double ry = x * sin + y * cos;
                if (rx < minX) minX = rx;
                if (rx > maxX) maxX = rx;
                if (ry < minY) minY = ry;
                if (ry > maxY) maxY = ry;
            }
            return RectangleF.FromLTRB((float)minX, (float)minY, (float)maxX, (float)maxY);
        }

        /// <summary>
        /// FIX-B B-1: 原样复刻旧实现的"一块水印"绘制 (自适应=双色描边+填充; 非自适应=DrawString)。
        /// 调用方负责 Translate/Rotate 与 ResetTransform; 本方法只依赖当前变换。
        /// v3.0.10: 自适应分支按颜色分组 gp 三段绘制 (每组 gp 用该组墨色的 brush/描边, 组间文字不重叠);
        /// 非自适应分支逐 run DrawString (run.Brush 已按颜色分组解析)。签名由 (gp, darkPen, lightPen, fillBrush)
        /// 改为 (groups)。
        /// v3.0.11.1: 绘制顺序 = 单元格背景 (td bg × 全局 alpha 30%) → run 高亮背景 → 文字 →
        /// 删除线 → 表格边框 (groups[0].BorderDraws, per-table 粗度/颜色分桶)。
        /// v3.0.17: outline=false 时自适应分支跳过两遍描边 (dark/light DrawPath 及其平移),
        /// 只做单遍 FillPath —— 字又细又实, 消除低透明度下描边 alpha 下限 35 造成的发粗/中空感;
        /// outline=true 与旧实现逐位一致。非自适应分支仍用 DrawString 填充, 自动颜色
        /// 复用相同双色路径描边, 自定义颜色使用单遍居中描边; outline=false 保持旧 DrawString 单遍填充不变。
        /// </summary>
        private static void DrawWatermarkStamp(Graphics target, bool adaptive, bool outline, WmLine[] wl, WmFontCache fonts,
                                               List<WmInkGroup> groups, List<WmCellBg> cellBgs)
        {
            // v3.0.11: 高亮背景 (run 背景色 × 全局 alpha 30%) 先于文字; 删除线与表格边框后于文字。
            // 旧标记管线的 run 无背景/删除线 (字段默认关), cellBgs 为 null —— 行为与 v3.0.10 完全一致。
            DrawWmCellBgs(target, groups, cellBgs);
            DrawWmHighlights(target, wl);
            IOutlineDrawSink outlineSink = new GdiOutlineDrawSink(target);
            if (adaptive)
            {
                if (groups != null)
                {
                    for (int gi = 0; gi < groups.Count; gi++)
                    {
                        WmInkGroup grp = groups[gi];
                        if (grp == null || grp.Gp == null) continue;
                        WatermarkOutlineSemantics.Draw(outlineSink, grp.Gp, grp.Fill,
                            grp.DarkPen, grp.LightPen, grp.CustomPen, grp.OutlineStyle);
                    }
                }
            }
            else
            {
                // 非自适应保留原 DrawString 填充; 自定义描边居中绘制, 不改变既有填充。
                if (outline && groups != null)
                {
                    for (int gi = 0; gi < groups.Count; gi++)
                    {
                        WmInkGroup grp = groups[gi];
                        if (grp == null || grp.OutlineStyle.AutomaticTwoTone) continue;
                        if (grp.Gp == null)
                            grp.Gp = AppendWmRuns(new GraphicsPath(), target, fonts, wl, grp.KeyR, grp.KeyG, grp.KeyB);
                        WatermarkOutlineSemantics.DrawOutline(outlineSink, grp.Gp,
                            grp.DarkPen, grp.LightPen, grp.CustomPen, grp.OutlineStyle);
                    }
                }
                // 非自适应保留原 DrawString 填充; wmOutline=true 时仅增加同一套双色反差描边。
                // outline=false 不构建 Gp, 也不进入本循环, 旧非自适应像素与开销保持不变。
                if (outline && groups != null)
                {
                    for (int gi = 0; gi < groups.Count; gi++)
                    {
                        WmInkGroup grp = groups[gi];
                        if (grp == null || grp.Gp == null || !grp.OutlineStyle.AutomaticTwoTone) continue;
                        WatermarkOutlineSemantics.DrawOutline(outlineSink, grp.Gp,
                            grp.DarkPen, grp.LightPen, grp.CustomPen, grp.OutlineStyle);
                    }
                }
                for (int li = 0; li < wl.Length; li++)
                {
                    WmLine l = wl[li];
                    for (int j = 0; j < l.Runs.Count; j++)
                    {
                        WmRun r = l.Runs[j];
                        target.DrawString(r.Text, fonts.Get(r.FontFamily, r.Size, r.Bold, r.Italic, r.Underline), r.Brush, l.X + r.X, l.LineOff);
                    }
                }
            }
            DrawWmStrikes(target, wl);
            if (groups != null)
            {
                for (int gi = 0; gi < groups.Count; gi++)
                {
                    WmInkGroup grp = groups[gi];
                    if (grp == null || grp.BorderDraws == null) continue;
                    for (int bi = 0; bi < grp.BorderDraws.Count; bi++)
                    {
                        WmBorderDraw d = grp.BorderDraws[bi];
                        if (d == null || d.Gp == null || d.Pen == null) continue;
                        target.DrawPath(d.Pen, d.Gp);
                    }
                }
            }
        }

        /// <summary>v3.0.11.1: 单元格背景层 (td background-color; 最先绘制; alpha = 全局 fill alpha × 30%, 与高亮同透明度策略)。</summary>
        private static void DrawWmCellBgs(Graphics target, List<WmInkGroup> groups, List<WmCellBg> cellBgs)
        {
            if (cellBgs == null || cellBgs.Count == 0) return;
            int a = 80;
            if (groups != null && groups.Count > 0 && groups[0].Fill is SolidBrush)
            {
                int fillA = ((SolidBrush)groups[0].Fill).Color.A;
                a = fillA * 30 / 100;
            }
            if (a < 1) a = 1;
            if (a > 255) a = 255;
            for (int i = 0; i < cellBgs.Count; i++)
            {
                WmCellBg bg = cellBgs[i];
                if (bg.Rect.Width <= 0f || bg.Rect.Height <= 0f) continue;
                using (SolidBrush hb = new SolidBrush(Color.FromArgb(a, bg.R, bg.G, bg.B)))
                    target.FillRectangle(hb, bg.Rect.X, bg.Rect.Y, bg.Rect.Width, bg.Rect.Height);
            }
        }

        /// <summary>v3.0.11: 高亮背景矩形 (run BgR>=0; 覆盖整行高; alpha = 组 fill alpha 的 30%)。</summary>
        private static void DrawWmHighlights(Graphics target, WmLine[] wl)
        {
            for (int li = 0; li < wl.Length; li++)
            {
                WmLine l = wl[li];
                for (int j = 0; j < l.Runs.Count; j++)
                {
                    WmRun r = l.Runs[j];
                    if (r.BgR < 0 || r.W <= 0f) continue;
                    int a = 80;
                    if (r.Brush is SolidBrush)
                    {
                        int fillA = ((SolidBrush)r.Brush).Color.A;
                        a = fillA * 30 / 100;
                    }
                    if (a < 1) a = 1;
                    if (a > 255) a = 255;
                    using (SolidBrush hb = new SolidBrush(Color.FromArgb(a, r.BgR, r.BgG, r.BgB)))
                        target.FillRectangle(hb, l.X + r.X, l.LineOff, r.W, l.LineHeight);
                }
            }
        }

        /// <summary>v3.0.11: 删除线 (run 文字中线, 颜色同 run 墨色, 1px)。</summary>
        private static void DrawWmStrikes(Graphics target, WmLine[] wl)
        {
            for (int li = 0; li < wl.Length; li++)
            {
                WmLine l = wl[li];
                for (int j = 0; j < l.Runs.Count; j++)
                {
                    WmRun r = l.Runs[j];
                    if (!r.Strike || r.W <= 0f || !(r.Brush is SolidBrush)) continue;
                    float midY = l.LineOff + r.Size * 0.52f;
                    using (Pen sp = new Pen(((SolidBrush)r.Brush).Color, 1f))
                        target.DrawLine(sp, l.X + r.X, midY, l.X + r.X + r.W, midY);
                }
            }
        }

        /// <summary>
        /// FIX-B B-1: 回退路径 (周期位图过大时) —— 完整复刻旧实现: 逐块 Translate/Rotate 后画一块水印。
        /// 只把 GraphicsPath 提出来复用, 画面与旧实现一致, 仅用于极端间距配置。
        /// </summary>
        private void DrawWatermarkTilesByVector(Graphics g, Rectangle bounds, List<Rectangle> badgeRects, WmLine[] wl,
                                                string fontFamily, int safeOpacity, float totalH)
        {
            DrawWatermarkTilesByVector(g, bounds, badgeRects, wl, fontFamily, safeOpacity, totalH, null);
        }

        private void DrawWatermarkTilesByVector(Graphics g, Rectangle bounds, List<Rectangle> badgeRects, WmLine[] wl,
                                                string fontFamily, int safeOpacity, float totalH,
                                                WatermarkStyleContext context)
        {
            bool adaptive = context == null ? _adaptiveColor : context.AdaptiveColor;
            bool outline = context == null ? _wmOutline : context.Outline;
            // v3.0.10: 墨色分组 (全局组 ComputeAdaptiveInk / 彩色 run MixInk), penWidth 按块内最大字号
            int safeOpacity2 = Math.Max(1, Math.Min(255, safeOpacity));
            int outlineAlpha = OutlineAlpha(context, safeOpacity2);

            // v3.0.9: 逐行字号字体按 (size,bold) 去重复用, 全部用完统一释放 (照文件既有 try/finally 惯例)
            WmFontCache wmFonts = new WmFontCache(fontFamily);
            try
            {
                // v3.0.9: 对齐偏移在未旋转/平移的块坐标系测量 (与绘制时 AddString/DrawString 的 x 一致)
                ComputeAlignOffsets(g, wmFonts, wl);
                List<WmInkGroup> groups = BuildInkGroups(g, wmFonts, wl, safeOpacity2, outlineAlpha, adaptive || outline, _wmBorders, context);
                try
                {
                    int rowIdx = 0;
                    int normStartY = NormalizedTileStart(_tileOriginY, _spacingY);   // v3.0.2: 起点归一化
                    for (int y = normStartY; y < bounds.Height + 180; y += _spacingY)
                    {
                        int offsetX = (rowIdx % 2 == 0) ? 0 : (_spacingX / 2);
                        for (int x = NormalizedTileStart(_tileOriginX + offsetX, _spacingX); x < bounds.Width + 220; x += _spacingX)
                        {
                            // v2.9: 平铺水印在右上角标语区域让位, 避免互相遮挡 (v3.0.8: 多屏标语, 命中任一屏即让位)
                            // v3.0.9: 块高改用逐行排版总高 totalH (原 lineSpacing*lines.Length)
                            if (badgeRects != null && badgeRects.Count > 0)
                            {
                                Rectangle tileRect = new Rectangle(x - 10, y - 10, _spacingX + 20, (int)totalH + 20);
                                bool badgeHit = false;
                                for (int bi = 0; bi < badgeRects.Count; bi++)
                                {
                                    if (tileRect.IntersectsWith(badgeRects[bi])) { badgeHit = true; break; }
                                }
                                if (badgeHit) continue;
                            }
                            g.TranslateTransform(x, y);
                            g.RotateTransform(_angle);
                            DrawWatermarkStamp(g, adaptive, outline, wl, wmFonts, groups, _wmCellBgs);
                            g.ResetTransform();
                        }
                        rowIdx++;
                    }
                }
                finally { DisposeInkGroups(groups); }
            }
            finally { wmFonts.DisposeAll(); }
        }

        /// <summary>
        /// FIX-B B-1: 复刻旧实现的"右上角让位": 旧代码按 tileRect 与徽标相交就整块跳过,
        /// 这里把被跳过块的**实际内容包围盒**(含旋转溢出)用 SourceCopy 清成透明, 效果完全一致。
        /// </summary>
        private void ClearSkippedWatermarkTiles(Graphics g, Rectangle bounds, List<Rectangle> badgeRects, float totalH)
        {
            ClearSkippedWatermarkTiles(g, bounds, badgeRects, totalH, _stampContentBox);
        }

        private void ClearSkippedWatermarkTiles(Graphics g, Rectangle bounds, List<Rectangle> badgeRects,
                                                float totalH, RectangleF contentBox)
        {
            if (badgeRects == null || badgeRects.Count == 0 || contentBox.IsEmpty) return;
            try
            {
                CompositingMode oldMode = g.CompositingMode;
                g.CompositingMode = CompositingMode.SourceCopy;
                try
                {
                    using (SolidBrush clearBrush = new SolidBrush(Color.Transparent))
                    {
                        int rowIdx = 0;
                        int normStartY = NormalizedTileStart(_tileOriginY, _spacingY);   // v3.0.2: 起点归一化
                        for (int y = normStartY; y < bounds.Height + 180; y += _spacingY)
                        {
                            int offsetX = (rowIdx % 2 == 0) ? 0 : (_spacingX / 2);
                            for (int x = NormalizedTileStart(_tileOriginX + offsetX, _spacingX); x < bounds.Width + 220; x += _spacingX)
                            {
                                // v3.0.9: 块高改用逐行排版总高 totalH (最小改法: 原 lineCount 形参改为直接传 totalH)
                                Rectangle tileRect = new Rectangle(x - 10, y - 10, _spacingX + 20, (int)totalH + 20);
                                // v3.0.8: 多屏标语 —— 与任一标语 rect 相交的块才清除让位
                                bool badgeHit = false;
                                for (int bi = 0; bi < badgeRects.Count; bi++)
                                {
                                    if (tileRect.IntersectsWith(badgeRects[bi])) { badgeHit = true; break; }
                                }
                                if (!badgeHit) continue;
                                RectangleF cb = new RectangleF(x + contentBox.X - 1f, y + contentBox.Y - 1f,
                                                               contentBox.Width + 2f, contentBox.Height + 2f);
                                g.FillRectangle(clearBrush, cb);
                            }
                            rowIdx++;
                        }
                    }
                }
                finally { g.CompositingMode = oldMode; }
            }
            catch { }
        }

        /// <summary>
        /// FIX-B B-1: 旧实现是"从 x = -100 + offset 起始的有限列"网格 (不会画更左的列);
        /// 周期平铺是无限网格, 奇数行会在 x &lt; 90 处多出一列残影, 且该残影会与本行第一列内容
        /// 在半透明层面重叠 —— 不能简单清空。这里先清"残影覆盖区", 再把第一列块用矢量补画回来
        /// (裁剪到残影区, 避免重复叠加), 使左边缘与旧实现逐像素一致。
        /// </summary>
        private void RepairLeftEdgeTiles(Graphics g, Rectangle bounds, List<Rectangle> badgeRects, WmLine[] wl, string fontFamily,
                                         int safeOpacity, float totalH)
        {
            RepairLeftEdgeTiles(g, bounds, badgeRects, wl, fontFamily, safeOpacity, totalH, _stampContentBox, null);
        }

        private void RepairLeftEdgeTiles(Graphics g, Rectangle bounds, List<Rectangle> badgeRects, WmLine[] wl, string fontFamily,
                                         int safeOpacity, float totalH, RectangleF contentBox,
                                         WatermarkStyleContext context)
        {
            bool adaptive = context == null ? _adaptiveColor : context.AdaptiveColor;
            bool outline = context == null ? _wmOutline : context.Outline;
            if (contentBox.IsEmpty) return;
            // v3.0.9: 逐行字号字体按 (size,bold) 去重复用, 全部用完统一释放 (照文件既有 try/finally 惯例)
            WmFontCache wmFonts = new WmFontCache(fontFamily);
            try
            {
                // v3.0.9: 对齐偏移在未旋转/平移的块坐标系测量 (与绘制时 AddString/DrawString 的 x 一致)
                ComputeAlignOffsets(g, wmFonts, wl);
                // v3.0.10: 墨色分组 (全局组 ComputeAdaptiveInk / 彩色 run MixInk), penWidth 按块内最大字号
                int safeOpacity2 = Math.Max(1, Math.Min(255, safeOpacity));
                int outlineAlpha = OutlineAlpha(context, safeOpacity2);
                List<WmInkGroup> groups = BuildInkGroups(g, wmFonts, wl, safeOpacity2, outlineAlpha, adaptive || outline, _wmBorders, context);
                try
                {
                    using (SolidBrush clearBrush = new SolidBrush(Color.Transparent))
                    {
                        CompositingMode oldMode = g.CompositingMode;
                        try
                        {
                            int rowIdx = 0;
                            int normStartY2 = NormalizedTileStart(_tileOriginY, _spacingY);   // v3.0.2: 起点归一化
                            for (int y = normStartY2; y < bounds.Height + 180; y += _spacingY)
                            {
                                int offsetX = (rowIdx % 2 == 0) ? 0 : (_spacingX / 2);
                                int firstOrigin = NormalizedTileStart(_tileOriginX + offsetX, _spacingX);
                                // 归一化后起点恒 ≤0 (NormalizedTileStart 归一到 (-spacing, 0]), 此分支为 v3.0.2 前的兼容残留
                                if (firstOrigin > 0)
                                {
                                    // 残影右边界 = 上一列块内容右边界 (可能与本行第一列内容重叠)
                                    float extraEnd = firstOrigin - _spacingX + contentBox.Right;
                                    if (extraEnd > 0f)
                                    {
                                        RectangleF band = new RectangleF(0f, y + contentBox.Y,
                                                                         extraEnd, contentBox.Height);
                                        // 1) 清掉残影 + 被它污染的合法内容
                                        g.CompositingMode = CompositingMode.SourceCopy;
                                        g.FillRectangle(clearBrush, band);
                                        // 2) 把本行第一列块补画回来 (只画在残影区内, 避免重复叠加);
                                        //    若该块本来会被"标语让位"跳过, 则不能补画, 否则标语区会多出水印。
                                        g.CompositingMode = oldMode;
                                        // v3.0.9: 块高改用逐行排版总高 totalH (原 lineSpacing*lines.Length)
                                        Rectangle tileRect = new Rectangle(firstOrigin - 10, y - 10,
                                            _spacingX + 20, (int)totalH + 20);
                                        // v3.0.8: 多屏标语 —— 与任一标语 rect 相交即视为让位, 不能补画
                                        bool badgeSkip = false;
                                        if (badgeRects != null)
                                        {
                                            for (int bi = 0; bi < badgeRects.Count; bi++)
                                            {
                                                if (tileRect.IntersectsWith(badgeRects[bi])) { badgeSkip = true; break; }
                                            }
                                        }
                                        if (!badgeSkip)
                                        {
                                            Region oldClip = g.Clip;
                                            try
                                            {
                                                g.SetClip(band, context == null ? CombineMode.Replace : CombineMode.Intersect);
                                                g.TranslateTransform(firstOrigin, y);
                                                g.RotateTransform(_angle);
                                                DrawWatermarkStamp(g, adaptive, outline, wl, wmFonts, groups, _wmCellBgs);
                                                g.ResetTransform();
                                            }
                                            finally
                                            {
                                                g.Clip = oldClip;
                                                try { oldClip.Dispose(); } catch { }
                                            }
                                        }
                                    }
                                }
                                rowIdx++;
                            }
                        }
                        finally { g.CompositingMode = oldMode; }
                    }
                }
                finally { DisposeInkGroups(groups); }
            }
            finally { wmFonts.DisposeAll(); }
        }

        // v2.26: IP/MAC 缓存 60 秒, 且不再调用 Dns.GetHostEntry。
        // 旧实现每秒重绘都在 UI 线程做一次 DNS 解析; 内网没有 DNS/断网时
        // GetHostEntry 可能阻塞数秒, 直接把 Overlay 卡成"未响应"。
        private static readonly object _netLock = new object();
        private static string _cachedIp = null;
        private static string _cachedMac = null;
        private static DateTime _cachedNetAt = DateTime.MinValue;

        /// <summary>选出主用网卡: 优先有默认网关、有非 169.254 IPv4 的 Up 网卡。</summary>
        private static NetworkInterface FindPrimaryNic()
        {
            NetworkInterface fallback = null;
            try
            {
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    try
                    {
                        if (nic.OperationalStatus != OperationalStatus.Up) continue;
                        if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                        if (nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                        IPInterfaceProperties props = nic.GetIPProperties();
                        bool hasV4 = false;
                        foreach (UnicastIPAddressInformation ua in props.UnicastAddresses)
                        {
                            if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                            if (IPAddress.IsLoopback(ua.Address)) continue;
                            if (ua.Address.ToString().StartsWith("169.254.")) continue;
                            hasV4 = true;
                            break;
                        }
                        if (!hasV4) continue;
                        if (props.GatewayAddresses != null && props.GatewayAddresses.Count > 0) return nic;
                        if (fallback == null) fallback = nic;
                    }
                    catch { }
                }
            }
            catch { }
            return fallback;
        }

        private string GetLocalIP()
        {
            try
            {
                string cached;
                bool stale;
                lock (_netLock)
                {
                    cached = _cachedIp;
                    stale = string.IsNullOrEmpty(cached) || (DateTime.Now - _cachedNetAt).TotalSeconds >= NetworkCacheSeconds;
                }
                // FIX-C: UI 线程只读缓存; 到期/首次由后台线程枚举网卡, 绝不在 UI 线程阻塞数秒
                if (stale) QueueNetworkInfoRefresh();
                return string.IsNullOrEmpty(cached) ? "127.0.0.1" : cached;
            }
            catch { return "127.0.0.1"; }
        }

        private string GetLocalMac()
        {
            try
            {
                string cached;
                bool stale;
                lock (_netLock)
                {
                    cached = _cachedMac;
                    stale = string.IsNullOrEmpty(cached) || (DateTime.Now - _cachedNetAt).TotalSeconds >= NetworkCacheSeconds;
                }
                if (stale) QueueNetworkInfoRefresh();
                return string.IsNullOrEmpty(cached) ? "00:00:00:00:00:00" : cached;
            }
            catch { return "00:00:00:00:00:00"; }
        }

        // Keep the session entry on WatermarkForm while retaining the original
        // Program bootstrap verbatim (mutex, WER handlers, config and WinForms Run).
        [STAThread]
        public static int RunSession()
        {
            return Program.RunSession();
        }
    }

    /// <summary>
    /// v2.7 轻量 JSON 提取器: 字符串/数字/布尔全支持, 带转义与空白容忍。
    /// 替代旧 IndexOf 裸解析 —— 那是"策略永远默认值"的直接根因之一。
    /// </summary>
    public static class MiniJson
    {
        public static int FindJsonValueStart(string json, string key)
        {
            if (string.IsNullOrEmpty(json) || string.IsNullOrEmpty(key)) return -1;
            string needle = "\"" + key + "\"";
            int searchFrom = 0;
            while (true)
            {
                int idx = json.IndexOf(needle, searchFrom, StringComparison.Ordinal);
                if (idx < 0) return -1;
                int cursor = idx + needle.Length;
                while (cursor < json.Length && (json[cursor] == ' ' || json[cursor] == '\t' || json[cursor] == '\r' || json[cursor] == '\n')) cursor++;
                if (cursor >= json.Length || json[cursor] != ':') { searchFrom = idx + 1; continue; }
                cursor++;
                while (cursor < json.Length && (json[cursor] == ' ' || json[cursor] == '\t' || json[cursor] == '\r' || json[cursor] == '\n')) cursor++;
                if (cursor >= json.Length) return -1;
                return cursor;
            }
        }

        public static string ExtractJsonString(string json, string key)
        {
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0 || start >= json.Length || json[start] != '"') return "";
                StringBuilder sb = new StringBuilder();
                int i = start + 1;
                while (i < json.Length)
                {
                    char c = json[i];
                    if (c == '\\')
                    {
                        if (i + 1 >= json.Length) break;
                        char n = json[i + 1];
                        if (n == 'n') sb.Append('\n');
                        else if (n == 'r') sb.Append('\r');
                        else if (n == 't') sb.Append('\t');
                        else if (n == 'u' && i + 5 < json.Length)
                        {
                            int code;
                            if (int.TryParse(json.Substring(i + 2, 4), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out code))
                            {
                                sb.Append((char)code);
                                i += 6;
                                continue;
                            }
                            else sb.Append(n);
                        }
                        else sb.Append(n);
                        i += 2;
                        continue;
                    }
                    if (c == '"') break;
                    sb.Append(c);
                    i++;
                }
                return sb.ToString();
            }
            catch { return ""; }
        }

        public static double ExtractJsonNumber(string json, string key)
        {
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0) return double.NaN;
                if (json[start] == '"')
                {
                    string sv = ExtractJsonString(json, key);
                    double dv;
                    if (double.TryParse(sv, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out dv)) return dv;
                    return double.NaN;
                }
                int end = start;
                while (end < json.Length && "-+.eE0123456789".IndexOf(json[end]) >= 0) end++;
                double val;
                if (double.TryParse(json.Substring(start, end - start), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out val)) return val;
                return double.NaN;
            }
            catch { return double.NaN; }
        }

        public static bool ExtractJsonBool(string json, string key)
        {
            try
            {
                int start = FindJsonValueStart(json, key);
                if (start < 0) return false;
                if (json[start] == '"')
                {
                    string sv = ExtractJsonString(json, key).ToLower();
                    return sv == "true" || sv == "1" || sv == "on";
                }
                int remain = json.Length - start;
                if (remain >= 4)
                {
                    return string.Compare(json, start, "true", 0, 4, StringComparison.OrdinalIgnoreCase) == 0;
                }
                return false;
            }
            catch { return false; }
        }

        public static bool HasJsonField(string json, string key)
        {
            return FindJsonValueStart(json, key) >= 0;
        }
    }

    static class Program
    {
        // FIX OVL-01 (契约 C3): 单实例互斥提为静态字段, 防止 GC 回收句柄把单实例保护弄丢
        private static Mutex _overlayMutex = null;

        /// <summary>
        /// v2.14 启动时自注册构建期固化的卸载密码 (MD5) 到 HKLM,
        /// 替代旧的 .uninstall_key 落地文件。无管理员权限时静默跳过
        /// (服务模式下由 SYSTEM 级 Service 必然完成注册)。
        /// </summary>
        private static void TryRegisterUninstallKey()
        {
            try
            {
                string hash = BakedConfig.UninstallKeyHash;
                if (string.IsNullOrEmpty(hash) || hash.Length < 16) return;
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey("SOFTWARE\\NetGuard", true))
                {
                    if (k == null)
                    {
                        using (Microsoft.Win32.RegistryKey ck = Microsoft.Win32.Registry.LocalMachine.CreateSubKey("SOFTWARE\\NetGuard")) { }
                        return; // 本轮无权限/创建失败时由下一次启动或 Service 完成
                    }
                    if (k.GetValue("UninstallKey") == null) k.SetValue("UninstallKey", hash);
                }
            }
            catch { }
        }

        /// <summary>
        /// FIX OVL-01 (契约 C3): 判断本会话是否已有"合法的"水印实例在运行。
        /// 按合并后的 WatermarkClient 进程名枚举, 排除自身; MainModule 路径可读且与本 exe 完全一致
        /// 才算合法 (不可读视为不合法) —— 同名空壳/互斥占位都无法骗过它。
        /// </summary>
        private static bool LegitOverlayRunning()
        {
            try
            {
                string procName = "WatermarkClient";
                string selfPath = null;
                try { selfPath = System.IO.Path.GetFullPath(System.Windows.Forms.Application.ExecutablePath); } catch { }
                int selfId = -1;
                try { using (System.Diagnostics.Process self = System.Diagnostics.Process.GetCurrentProcess()) selfId = self.Id; } catch { }
                System.Diagnostics.Process[] procs = System.Diagnostics.Process.GetProcessesByName(procName);
                for (int i = 0; i < procs.Length; i++)
                {
                    try
                    {
                        if (procs[i].Id == selfId) continue;
                        string actual = null;
                        try { actual = procs[i].MainModule == null ? null : procs[i].MainModule.FileName; } catch { actual = null; }
                        if (string.IsNullOrEmpty(actual)) continue;   // 路径不可读 => 不合法
                        if (selfPath != null &&
                            string.Equals(System.IO.Path.GetFullPath(actual), selfPath, StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                    catch { }
                    finally { try { procs[i].Dispose(); } catch { } }
                }
            }
            catch { }
            return false;
        }

        [STAThread]
        public static int RunSession()
        {
            // FIX-C: 禁止 Win7/WER 弹出"程序已停止工作/未响应"对话框; 崩溃由 Guard/Service 静默复活。
            WatermarkForm.SuppressSystemErrorDialogs();

            // v2.7b 单实例互斥: 服务与守护同时复活时避免图层叠加变深 (Local\ 前缀 = 按会话隔离, 多用户/RDS 兼容)
            // FIX OVL-01 (契约 C3): 互斥提为静态字段 + GC.KeepAlive, 防止 GC 回收句柄后单实例保护失效;
            // createdNew==false 时不再直接退出 —— 先校验已有实例是否本目录的合法 Overlay,
            // 若只是同名互斥被占位, 记录一次并继续运行, 避免普通用户长期关闭水印。
            try
            {
                bool createdNew;
                _overlayMutex = new System.Threading.Mutex(true, "Local\\NetGuard_Watermark_Client", out createdNew);
                GC.KeepAlive(_overlayMutex);
                if (!createdNew)
                {
                    if (LegitOverlayRunning()) return 0;   // 真的已有水印在运行, 直接退出
                    try
                    {
                        File.AppendAllText(LogPath("overlay_error.log"),
                            "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] mutex occupied, no legit overlay instance found; continue running\r\n",
                            Encoding.UTF8);
                    }
                    catch { }
                }
            }
            catch { }
            TryRegisterUninstallKey(); // v2.14: 固化卸载密钥自注册 (无权限时静默跳过)

            // v2.14b: Win7 加固 —— UI 线程异常只写日志绝不弹 ThreadExceptionDialog;
            // 后台线程异常写 overlay_error.log 后由 Guard/Service 看门狗复活, 全程无弹窗
            try
            {
                Application.ThreadException += new System.Threading.ThreadExceptionEventHandler(delegate(object s, System.Threading.ThreadExceptionEventArgs e)
                {
                    try
                    {
                        File.AppendAllText(LogPath("overlay_error.log"),
                            "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] ui: " + e.Exception.ToString() + "\r\n", Encoding.UTF8);
                    }
                    catch { }
                });
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                AppDomain.CurrentDomain.UnhandledException += new UnhandledExceptionEventHandler(delegate(object s, UnhandledExceptionEventArgs e)
                {
                    try
                    {
                        File.AppendAllText(LogPath("overlay_error.log"),
                            "[" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "] unhandled: " +
                            (e.ExceptionObject == null ? "null" : e.ExceptionObject.ToString()) + "\r\n", Encoding.UTF8);
                    }
                    catch { }
                });
            }
            catch { }

            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.Run(new WatermarkForm());
            }
            catch (Exception ex)
            {
                try
                {
                    string logFile = LogPath("client_error.log");
                    File.AppendAllText(logFile, string.Format("[{0:yyyy-MM-dd HH:mm:ss}] 启动异常: {1}\r\n", DateTime.Now, ex.ToString()));
                }
                catch { }
            }
            return 0;
        }

        // v2.20: 日志统一写到 audit 子目录 (install.cmd 已授权 Users 可写),
        // 主目录收紧为"用户只读"以防 exe 被替换 —— 主目录已不能再写日志。
        private static string LogPath(string name)
        {
            try
            {
                string dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "audit");
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                return Path.Combine(dir, name);
            }
            catch { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, name); }
        }

    }
}
