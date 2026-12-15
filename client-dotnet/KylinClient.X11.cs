using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace NetGuard.Kylin
{
    public sealed class KylinRect { public int X; public int Y; public int Width; public int Height; }
    public sealed class KylinX11Output { public string Name; public int X; public int Y; public int Width; public int Height; }
    public sealed class KylinX11Session
    {
        public bool Connected;            // false 时 FailureReason 非空
        public string FailureReason;      // "" 当 Connected；如 "xauth-unreadable"、"display-open-failed"、"font-missing"
        public IReadOnlyList<KylinX11Output> Outputs;
    }
    public sealed class KylinCaptureFrame { public int Width; public int Height; public int Stride; public byte[] Bgra; }
    public sealed class KylinDrawCommand
    {
        public int X; public int Y; public int AngleDegrees;   // -45..45
        public string Text; public string FontFamily;          // FontFamily 空 → 实现端默认链
        public int FontSize; public bool Bold;
        public int R; public int G; public int B; public int Alpha;   // 0..255
        public int OutlineWidth; public int OutlineAlpha; public int OutlineR; public int OutlineG; public int OutlineB;
    }
    public sealed class KylinVisualFrame
    {
        public IReadOnlyList<KylinDrawCommand> Commands;
        public string OutputName; // null/empty = broadcast to every output window; otherwise exact ordinal match
    }
    public interface IX11Screen : IDisposable
    {
        KylinX11Session Connect(string displayName, string xauthorityPath);
        // 只读枚举当前 XRandR 输出集；守护每轮重绘先读它再规划瓦片，输出/分辨率变化
        // 在下一轮重绘生效（计划 Task 4 裁定 F11：不做 XRandR 事件监听，延迟上限=重绘节拍）。
        // null/空 = 当前连接读不到输出（瞬时失败或已断开），调用方沿用 Connect 快照兜底。
        KylinX11Output[] TryReadOutputs();
        void Present(KylinVisualFrame frame);   // 每输出一个 override-redirect 窗口；先清后画
        void Raise();                           // 置顶 tick（守护周期调用）
        // rect 使用 root 窗口坐标；planner 的输出局部 rect 必须先由调用方加 output.X/Y。
        int SampleLuminance(KylinRect rect);    // 0..255；未连接时抛 InvalidOperationException
        KylinCaptureFrame CaptureFullScreen();  // root 窗口 BGRA 全屏帧（含水印 override-redirect 窗口）；未连接时抛
        bool IsConnected { get; }
        // 最近一次失败原因；成功 Connect/Present 清空，断连与 Dispose 后保留到调用方读取。
        string FailureReason { get; }
    }
    public interface IX11Clipboard
    {
        // Read-only TARGETS monitoring on the daemon's X connection. This never owns,
        // replaces, clears or otherwise intercepts the CLIPBOARD selection.
        bool TryHasImageTarget();
    }

    public interface ICaptureEngine
    {
        // Production encoding belongs to the engine; disconnected/capture failure returns null.
        byte[] CapturePng();
    }

    public static class KylinCaptureSha
    {
        public static string Sha256Hex(byte[] png)
        {
            if (png == null) throw new ArgumentNullException("png");
            byte[] hash;
            using (SHA256 algorithm = SHA256.Create()) hash = algorithm.ComputeHash(png);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
    }

    public sealed class KylinCaptureTrigger
    {
        private const int MaxQueued = 4;
        private readonly string _screenshotPolicy;
        private readonly Queue<string> _pending = new Queue<string>();
        private string _lastSha = "";
        private DateTime _lastShaAt = DateTime.MinValue;

        public KylinCaptureTrigger(string screenshotPolicy)
        {
            _screenshotPolicy = screenshotPolicy;
        }

        public bool ShouldCapture(bool hasImage, string imageSha, DateTime now)
        {
            if (_screenshotPolicy == "allow" || !hasImage) return false;
            // Mirror ScreenVault: only the same SHA inside a strictly-less-than
            // 30-second window is suppressed; a different SHA fires immediately.
            if (imageSha == _lastSha && (now - _lastShaAt).TotalSeconds < 30) return false;
            _lastSha = imageSha;
            _lastShaAt = now;
            while (_pending.Count >= MaxQueued) _pending.Dequeue();
            _pending.Enqueue(imageSha);
            return true;
        }

        public bool TryDequeue(out string imageSha)
        {
            if (_pending.Count == 0)
            {
                imageSha = null;
                return false;
            }
            imageSha = _pending.Dequeue();
            return true;
        }
    }

    public interface IX11ScreenFactory { IX11Screen Create(); }
}
