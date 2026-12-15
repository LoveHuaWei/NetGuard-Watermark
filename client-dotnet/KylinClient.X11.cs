using System;
using System.Collections.Generic;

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
        void Present(KylinVisualFrame frame);   // 每输出一个 override-redirect 窗口；先清后画
        void Raise();                           // 置顶 tick（守护周期调用）
        // rect 使用 root 窗口坐标；planner 的输出局部 rect 必须先由调用方加 output.X/Y。
        int SampleLuminance(KylinRect rect);    // 0..255；未连接时抛 InvalidOperationException
        KylinCaptureFrame CaptureFullScreen();  // root 窗口 BGRA 全屏帧（含水印 override-redirect 窗口）；未连接时抛
        bool IsConnected { get; }
        // 最近一次失败原因；成功 Connect/Present 清空，断连与 Dispose 后保留到调用方读取。
        string FailureReason { get; }
    }
    public interface IX11ScreenFactory { IX11Screen Create(); }
}
