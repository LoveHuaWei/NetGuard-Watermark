using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace NetGuard.Kylin
{
    public sealed class KylinX11ScreenFactory : IX11ScreenFactory
    {
        internal IX11Screen Current { get; private set; }

        public IX11Screen Create()
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                Current = null;
                return null;
            }
            Current = new KylinX11Screen();
            return Current;
        }
    }

    internal sealed class KylinX11Screen : IX11Screen, IX11Clipboard
    {
        private const string FontMissing = "font-missing";
        private const string DefaultCjkFamily = "Noto Sans CJK SC";
        private const string GenericFamily = "sans-serif";
        private const string FontProbeText = "NetGuard 麒麟水印 0123456789";
        private const int ShapeSet = 0;
        private const int ShapeInput = 2;
        private const int ShapeBounding = 0;
        private const int Unsorted = 0;
        private const int ZPixmap = 2;
        private const int TrueColor = 4;
        private const int InputOutput = 1;
        private const int AllocNone = 0;
        private const int FcMatchPattern = 0;
        private const int FcResultMatch = 0;
        private const int FcWeightRegular = 80;
        private const int FcWeightBold = 200;
        private const int SelectionNotify = 31;
        private const int ClipboardPollTimeoutMs = 100;
        private const int PictOpOver = 3;
        private const string RenderFilterGood = "good";
        private const ulong XaAtom = 4;
        private const long CwBackPixel = 1L << 1;
        private const long CwBorderPixel = 1L << 3;
        private const long CwOverrideRedirect = 1L << 9;
        private const long CwColormap = 1L << 13;

        private static readonly object ErrorGate = new object();
        private static readonly Dictionary<IntPtr, KylinX11Screen> ErrorScreens =
            new Dictionary<IntPtr, KylinX11Screen>();
        private static readonly XErrorHandler ErrorDispatcher = DispatchXError;
        private static bool _errorHandlerInstalled;

        private readonly object _gate = new object();
        private readonly List<WindowState> _windows = new List<WindowState>();
        private List<KylinX11Output> _outputs = new List<KylinX11Output>();
        private IntPtr _display;
        private IntPtr _screen;
        private ulong _root;
        private ulong _clipboardWindow;
        private int _screenNumber;
        private int _screenWidth;
        private int _screenHeight;
        private bool _connected;
        private bool _disposed;
        private bool _protocolError;
        private string _windowFailureReason;
        private string _failureReason = "";

        public bool IsConnected
        {
            get { lock (_gate) return _connected && _display != IntPtr.Zero; }
        }

        public string FailureReason
        {
            get { lock (_gate) return _failureReason; }
        }

        internal static string ProbeLibraries()
        {
            if (!OperatingSystem.IsLinux()) return "n/a-linux-only";
            return ProbeLibraries(TryLoadLibrary, NativeLibrary.Free);
        }

        internal static string ProbeLibraries(Func<string, IntPtr> load, Action<IntPtr> free)
        {
            if (load == null) throw new ArgumentNullException("load");
            if (free == null) throw new ArgumentNullException("free");
            string[] libraries = new string[]
            {
                LibX11, LibXext, LibXrandr, LibXrender, LibXft, LibFontconfig
            };
            List<IntPtr> handles = new List<IntPtr>();
            try
            {
                for (int i = 0; i < libraries.Length; i++)
                {
                    IntPtr handle = load(libraries[i]);
                    if (handle == IntPtr.Zero) return "missing:" + libraries[i];
                    handles.Add(handle);
                }
                return "loaded";
            }
            finally
            {
                for (int i = 0; i < handles.Count; i++)
                {
                    try { free(handles[i]); } catch { }
                }
            }
        }

        private static IntPtr TryLoadLibrary(string name)
        {
            try
            {
                IntPtr handle;
                return NativeLibrary.TryLoad(name, out handle) ? handle : IntPtr.Zero;
            }
            catch (DllNotFoundException) { return IntPtr.Zero; }
            catch (EntryPointNotFoundException) { return IntPtr.Zero; }
            catch (BadImageFormatException) { return IntPtr.Zero; }
        }

        public KylinX11Session Connect(string displayName, string xauthorityPath)
        {
            lock (_gate)
            {
                if (_disposed) return FailConnect("disposed");
                CloseNative();
                string libraryStatus = ProbeLibraries();
                if (libraryStatus.StartsWith("missing:", StringComparison.Ordinal))
                    return FailConnect("x11-libs-missing");
                try
                {
                    if (!string.IsNullOrEmpty(xauthorityPath))
                    {
                        using (File.Open(xauthorityPath, FileMode.Open, FileAccess.Read, FileShare.Read)) { }
                    }
                }
                catch (Exception)
                {
                    return FailConnect("xauth-unreadable");
                }

                string oldXauthority = Environment.GetEnvironmentVariable("XAUTHORITY");
                try
                {
                    if (!string.IsNullOrEmpty(xauthorityPath))
                        Environment.SetEnvironmentVariable("XAUTHORITY", xauthorityPath);
                    _display = XOpenDisplay(string.IsNullOrEmpty(displayName) ? null : displayName);
                }
                catch (DllNotFoundException) { return FailConnect("x11-libs-missing"); }
                catch (EntryPointNotFoundException) { return FailConnect("x11-libs-missing"); }
                catch (BadImageFormatException) { return FailConnect("x11-libs-missing"); }
                catch (Exception) { return FailConnect("display-open-failed"); }
                finally
                {
                    try { Environment.SetEnvironmentVariable("XAUTHORITY", oldXauthority); } catch { }
                }

                if (_display == IntPtr.Zero) return FailConnect("display-open-failed");
                try
                {
                    InstallErrorHandler();
                    _screen = XDefaultScreenOfDisplay(_display);
                    _screenNumber = XDefaultScreen(_display);
                    _root = XRootWindowOfScreen(_screen);
                    _screenWidth = XWidthOfScreen(_screen);
                    _screenHeight = XHeightOfScreen(_screen);
                    if (_screen == IntPtr.Zero || _root == 0 || _screenWidth <= 0 || _screenHeight <= 0)
                        return FailConnect("display-open-failed");

                    if (FcInit() == 0 || FcConfigGetCurrent() == IntPtr.Zero)
                        return FailConnect(FontMissing);
                    IntPtr probe = OpenFont("", 13, false, FontProbeText);
                    if (probe == IntPtr.Zero) return FailConnect(FontMissing);
                    XftFontClose(_display, probe);

                    List<KylinX11Output> outputs = ReadOutputs();
                    if (outputs == null) return FailConnect("outputs-unavailable");
                    if (outputs.Count == 0) return FailConnect("outputs-missing");
                    XSync(_display, 0);
                    if (_protocolError) return FailConnect(_failureReason);
                    _outputs = outputs;
                    _connected = true;
                    _protocolError = false;
                    _failureReason = "";
                    return new KylinX11Session
                    {
                        Connected = true,
                        FailureReason = "",
                        Outputs = _outputs.ToArray()
                    };
                }
                catch (DllNotFoundException) { return FailConnect("x11-libs-missing"); }
                catch (EntryPointNotFoundException) { return FailConnect("x11-libs-missing"); }
                catch (BadImageFormatException) { return FailConnect("x11-libs-missing"); }
                catch (Exception)
                {
                    return FailConnect("x11-connect-failed");
                }
            }
        }

        public void Present(KylinVisualFrame frame)
        {
            lock (_gate)
            {
                if (!IsConnected) return;
                if (_protocolError)
                {
                    FailPresent(_failureReason);
                    return;
                }
                Dictionary<string, IntPtr> fonts = new Dictionary<string, IntPtr>(StringComparer.Ordinal);
                string failure = null;
                try
                {
                    List<KylinX11Output> outputs = ReadOutputs();
                    if (outputs == null) failure = "outputs-unavailable";
                    else
                    {
                        // F11 ruling (plan Task 4): no XRandR event listening. Present
                        // re-reads outputs and rebuilds windows on every call, so the root
                        // dimensions cached for CaptureFullScreen/SampleLuminance also
                        // follow resolution changes at the redraw cadence; an out-of-bounds
                        // sample degrades via the protocol-error path into the existing
                        // reconnect handling.
                        _screenWidth = XWidthOfScreen(_screen);
                        _screenHeight = XHeightOfScreen(_screen);
                        if (!PrepareFonts(frame, fonts)) failure = FontMissing;
                        else if (!EnsureWindows(outputs)) failure = _windowFailureReason ?? "window-create-failed";
                        else
                        {
                            for (int i = 0; i < _windows.Count; i++)
                            {
                                if (!ShouldDrawOutput(frame, _windows[i].Output)) continue;
                                if (!DrawWindow(_windows[i], frame, fonts))
                                {
                                    failure = "draw-failed";
                                    break;
                                }
                            }
                            if (failure == null)
                            {
                                XSync(_display, 0);
                                if (_protocolError) failure = _failureReason;
                                else
                                {
                                    _outputs = outputs;
                                    _failureReason = "";
                                }
                            }
                        }
                    }
                }
                catch (Exception) { failure = "present-failed"; }
                finally
                {
                    if (_display != IntPtr.Zero)
                    {
                        foreach (IntPtr font in fonts.Values)
                        {
                            if (font == IntPtr.Zero) continue;
                            try { XftFontClose(_display, font); } catch { }
                        }
                    }
                }
                if (failure != null) FailPresent(failure);
            }
        }

        internal static bool ShouldDrawOutput(KylinVisualFrame frame, KylinX11Output output)
        {
            if (frame == null || string.IsNullOrEmpty(frame.OutputName)) return true;
            return output != null && string.Equals(frame.OutputName, output.Name, StringComparison.Ordinal);
        }

        public void Raise()
        {
            lock (_gate)
            {
                if (!IsConnected) return;
                try
                {
                    for (int i = 0; i < _windows.Count; i++) XRaiseWindow(_display, _windows[i].Window);
                    XFlush(_display);
                    XSync(_display, 0);
                    if (_protocolError) FailPresent(_failureReason);
                }
                catch (Exception) { FailPresent("raise-failed"); }
            }
        }

        // Coordinate contract: rect is in root-window coordinates. KylinTilePlanner emits
        // output-local rectangles, so the daemon must add output.X/output.Y before calling.
        // A translated rectangle that still crosses the root edge is clipped, never shifted.
        public int SampleLuminance(KylinRect rect)
        {
            lock (_gate)
            {
                if (!IsConnected) throw new InvalidOperationException("X11 screen is not connected");
                if (rect == null || rect.Width <= 0 || rect.Height <= 0) return 128;
                long left = Math.Max(0, rect.X);
                long top = Math.Max(0, rect.Y);
                long right = Math.Min(_screenWidth, (long)rect.X + rect.Width);
                long bottom = Math.Min(_screenHeight, (long)rect.Y + rect.Height);
                if (right <= left || bottom <= top) return 128;
                KylinCaptureFrame frame = CaptureRect((int)left, (int)top,
                    (int)(right - left), (int)(bottom - top));
                if (frame == null || frame.Bgra == null || frame.Bgra.Length == 0) return 128;
                long luminance = 0;
                long count = 0;
                for (int y = 0; y < frame.Height; y++)
                {
                    int row = y * frame.Stride;
                    for (int x = 0; x < frame.Width; x++)
                    {
                        int offset = row + x * 4;
                        luminance += (299 * frame.Bgra[offset + 2]
                            + 587 * frame.Bgra[offset + 1]
                            + 114 * frame.Bgra[offset]) / 1000;
                        count++;
                    }
                }
                return count == 0 ? 128 : (int)(luminance / count);
            }
        }

        public KylinCaptureFrame CaptureFullScreen()
        {
            lock (_gate)
            {
                if (!IsConnected) throw new InvalidOperationException("X11 screen is not connected");
                return CaptureRect(0, 0, _screenWidth, _screenHeight);
            }
        }

        public bool TryHasImageTarget()
        {
            lock (_gate)
            {
                if (!IsConnected || _protocolError) return false;
                IntPtr targetsData = IntPtr.Zero;
                try
                {
                    ulong clipboard = XInternAtom(_display, "CLIPBOARD", 1);
                    ulong targets = XInternAtom(_display, "TARGETS", 1);
                    if (clipboard == 0 || targets == 0 || XGetSelectionOwner(_display, clipboard) == 0)
                        return false;
                    if (_clipboardWindow == 0)
                    {
                        // An unmapped one-pixel window is sufficient as the SelectionNotify
                        // requestor. It is never shown and never becomes selection owner.
                        _clipboardWindow = XCreateSimpleWindow(_display, _root, 0, 0, 1, 1, 0, 0, 0);
                        if (_clipboardWindow == 0) return false;
                    }
                    ulong property = XInternAtom(_display, "_NETGUARD_CLIPBOARD_TARGETS", 0);
                    if (property == 0) return false;

                    // Discard only stale SelectionNotify events for our private requestor;
                    // unrelated watermark/application events remain in the X queue.
                    XEvent selectionEvent;
                    while (XCheckTypedWindowEvent(_display, _clipboardWindow, SelectionNotify,
                        out selectionEvent) != 0) { }
                    XDeleteProperty(_display, _clipboardWindow, property);
                    if (XConvertSelection(_display, clipboard, targets, property, _clipboardWindow, 0) == 0)
                        return false;
                    XSync(_display, 0);
                    if (_protocolError) return false;

                    bool notified = false;
                    for (int waited = 0; waited < ClipboardPollTimeoutMs; waited++)
                    {
                        if (XCheckTypedWindowEvent(_display, _clipboardWindow, SelectionNotify,
                            out selectionEvent) != 0)
                        {
                            notified = true;
                            break;
                        }
                        if (_protocolError) return false;
                        System.Threading.Thread.Sleep(1);
                    }
                    if (!notified || _protocolError || selectionEvent.Requestor != _clipboardWindow
                        || selectionEvent.Selection != clipboard || selectionEvent.Target != targets
                        || selectionEvent.Property == 0) return false;

                    ulong actualType;
                    int actualFormat;
                    ulong itemCount;
                    ulong bytesAfter;
                    // Bound TARGETS to 1024 32-bit quantities. A partial/oversized reply
                    // is ignored rather than allocating or reading beyond this request.
                    if (XGetWindowProperty(_display, _clipboardWindow, property, 0, 1024, 1, XaAtom,
                        out actualType, out actualFormat, out itemCount, out bytesAfter,
                        out targetsData) != 0 || _protocolError) return false;
                    if (actualType != XaAtom || actualFormat != 32 || bytesAfter != 0
                        || targetsData == IntPtr.Zero) return false;

                    // Xlib represents format-32 properties as unsigned long arrays on LP64.
                    for (ulong i = 0; i < itemCount; i++)
                    {
                        if (i > int.MaxValue / 8) return false;
                        ulong atom = (ulong)Marshal.ReadInt64(targetsData, checked((int)i * 8));
                        if (atom == 0) continue;
                        IntPtr namePointer = XGetAtomName(_display, atom);
                        if (namePointer == IntPtr.Zero)
                        {
                            if (_protocolError) return false;
                            continue;
                        }
                        try
                        {
                            string name = Marshal.PtrToStringAnsi(namePointer);
                            if (_protocolError) return false;
                            if (name != null && name.StartsWith("image/", StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                        finally
                        {
                            XFree(namePointer);
                        }
                        if (_protocolError) return false;
                    }
                    return !_protocolError;
                }
                catch (Exception) { return false; }
                finally
                {
                    if (targetsData != IntPtr.Zero)
                    {
                        try { XFree(targetsData); } catch { }
                    }
                }
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                try { CloseNative(); } catch { }
            }
        }

        private KylinX11Session FailConnect(string reason)
        {
            _failureReason = reason;
            CloseNative();
            return new KylinX11Session
            {
                Connected = false,
                FailureReason = reason,
                Outputs = new KylinX11Output[0]
            };
        }

        private void FailPresent(string reason)
        {
            _failureReason = reason;
            CloseNative();
        }

        private void InstallErrorHandler()
        {
            lock (ErrorGate)
            {
                ErrorScreens[_display] = this;
                if (!_errorHandlerInstalled)
                {
                    XSetErrorHandler(ErrorDispatcher);
                    _errorHandlerInstalled = true;
                }
            }
        }

        private static int DispatchXError(IntPtr display, ref XErrorEvent error)
        {
            try
            {
                KylinX11Screen screen;
                lock (ErrorGate) ErrorScreens.TryGetValue(display, out screen);
                if (screen != null) screen.RecordXError(error);
            }
            catch { }
            // Never allow an unmanaged callback exception or Xlib's default exit path
            // to terminate the daemon. The next XSync boundary surfaces FailureReason.
            return 0;
        }

        private void RecordXError(XErrorEvent error)
        {
            lock (_gate)
            {
                _protocolError = true;
                _failureReason = "x11-error-" + error.ErrorCode.ToString(CultureInfo.InvariantCulture)
                    + "-serial-" + error.Serial.ToString(CultureInfo.InvariantCulture);
            }
        }

        private void CloseNative()
        {
            _connected = false;
            if (_display != IntPtr.Zero)
            {
                for (int i = 0; i < _windows.Count; i++)
                {
                    try { DestroyWindow(_windows[i]); } catch { }
                }
                if (_clipboardWindow != 0)
                {
                    try { XDestroyWindow(_display, _clipboardWindow); } catch { }
                }
                try { XCloseDisplay(_display); } catch { }
                finally
                {
                    lock (ErrorGate) ErrorScreens.Remove(_display);
                }
            }
            _windows.Clear();
            _clipboardWindow = 0;
            _display = IntPtr.Zero;
            _screen = IntPtr.Zero;
            _root = 0;
            _protocolError = false;
            _windowFailureReason = null;
            _outputs = new List<KylinX11Output>();
        }

        public KylinX11Output[] TryReadOutputs()
        {
            lock (_gate)
            {
                if (!IsConnected) return null;
                try
                {
                    List<KylinX11Output> outputs = ReadOutputs();
                    return outputs == null ? null : outputs.ToArray();
                }
                catch (Exception) { return null; }
            }
        }

        private List<KylinX11Output> ReadOutputs()
        {
            IntPtr resourcesPointer = IntPtr.Zero;
            try
            {
                resourcesPointer = XRRGetScreenResourcesCurrent(_display, _root);
                if (resourcesPointer == IntPtr.Zero) return null;
                XrrScreenResources resources = Marshal.PtrToStructure<XrrScreenResources>(resourcesPointer);
                if (resources.Outputs == IntPtr.Zero || resources.OutputCount < 0) return null;
                List<KylinX11Output> result = new List<KylinX11Output>();
                for (int i = 0; i < resources.OutputCount; i++)
                {
                    ulong outputId = (ulong)Marshal.ReadInt64(resources.Outputs, i * 8);
                    IntPtr outputPointer = IntPtr.Zero;
                    IntPtr crtcPointer = IntPtr.Zero;
                    try
                    {
                        outputPointer = XRRGetOutputInfo(_display, resourcesPointer, outputId);
                        if (outputPointer == IntPtr.Zero) continue;
                        XrrOutputInfo output = Marshal.PtrToStructure<XrrOutputInfo>(outputPointer);
                        if (output.Connection != 0 || output.Crtc == 0) continue;
                        crtcPointer = XRRGetCrtcInfo(_display, resourcesPointer, output.Crtc);
                        if (crtcPointer == IntPtr.Zero) continue;
                        XrrCrtcInfo crtc = Marshal.PtrToStructure<XrrCrtcInfo>(crtcPointer);
                        if (crtc.Width == 0 || crtc.Height == 0) continue;
                        string name = output.Name == IntPtr.Zero ? "output-" + i.ToString(CultureInfo.InvariantCulture)
                            : Marshal.PtrToStringAnsi(output.Name);
                        result.Add(new KylinX11Output
                        {
                            Name = string.IsNullOrEmpty(name) ? "output-" + i.ToString(CultureInfo.InvariantCulture) : name,
                            X = crtc.X,
                            Y = crtc.Y,
                            Width = (int)crtc.Width,
                            Height = (int)crtc.Height
                        });
                    }
                    finally
                    {
                        if (crtcPointer != IntPtr.Zero) XRRFreeCrtcInfo(crtcPointer);
                        if (outputPointer != IntPtr.Zero) XRRFreeOutputInfo(outputPointer);
                    }
                }
                return result;
            }
            finally
            {
                if (resourcesPointer != IntPtr.Zero) XRRFreeScreenResources(resourcesPointer);
            }
        }

        private bool EnsureWindows(List<KylinX11Output> outputs)
        {
            _windowFailureReason = null;
            for (int i = _windows.Count - 1; i >= 0; i--)
            {
                WindowState state = _windows[i];
                bool found = false;
                for (int j = 0; j < outputs.Count; j++)
                {
                    if (SameOutput(state.Output, outputs[j])) { found = true; break; }
                }
                if (!found)
                {
                    DestroyWindow(state);
                    _windows.RemoveAt(i);
                }
            }
            for (int i = 0; i < outputs.Count; i++)
            {
                bool found = false;
                for (int j = 0; j < _windows.Count; j++)
                {
                    if (SameOutput(_windows[j].Output, outputs[i])) { found = true; break; }
                }
                if (!found)
                {
                    WindowState state = CreateWindow(outputs[i]);
                    if (state == null) return false;
                    _windows.Add(state);
                }
            }
            return true;
        }

        private static bool SameOutput(KylinX11Output left, KylinX11Output right)
        {
            return left.Name == right.Name && left.X == right.X && left.Y == right.Y
                && left.Width == right.Width && left.Height == right.Height;
        }

        private bool HasCompositor()
        {
            // EWMH compositor ownership is a selection, not a root-window property.
            // _NET_WM_CM_S<n> is screen-specific; no owner means depth-24 fallback.
            ulong atom = XInternAtom(_display, "_NET_WM_CM_S"
                + _screenNumber.ToString(CultureInfo.InvariantCulture), 1);
            return atom != 0 && XGetSelectionOwner(_display, atom) != 0;
        }

        private WindowState CreateWindow(KylinX11Output output)
        {
            WindowState state = new WindowState { Output = output, Display = _display };
            try
            {
                XVisualInfo visualInfo = new XVisualInfo();
                bool argb = HasCompositor()
                    && XMatchVisualInfo(_display, _screenNumber, 32, TrueColor, out visualInfo) != 0
                    && visualInfo.Visual != IntPtr.Zero;
                state.IsArgb = argb;
                state.Depth = argb ? 32 : XDefaultDepthOfScreen(_screen);
                if (argb)
                {
                    state.Visual = visualInfo.Visual;
                    state.Colormap = XCreateColormap(_display, _root, state.Visual, AllocNone);
                    state.OwnsColormap = state.Colormap != 0;
                    if (!state.OwnsColormap)
                    {
                        _windowFailureReason = "colormap-create-failed";
                        return null;
                    }
                    XSetWindowAttributes attributes = new XSetWindowAttributes
                    {
                        BackgroundPixel = 0,
                        BorderPixel = 0,
                        OverrideRedirect = 1,
                        Colormap = state.Colormap
                    };
                    state.Window = XCreateWindow(_display, _root, output.X, output.Y,
                        (uint)output.Width, (uint)output.Height, 0, 32, InputOutput, state.Visual,
                        new UIntPtr((ulong)(CwBackPixel | CwBorderPixel | CwOverrideRedirect | CwColormap)),
                        ref attributes);
                }
                else
                {
                    // Depth-24 fallback: an opaque override-redirect window is clipped
                    // to text bounds below; no compositor or ARGB visual is required.
                    state.Visual = XDefaultVisualOfScreen(_screen);
                    if (state.Visual == IntPtr.Zero || XDefaultDepthOfScreen(_screen) < 24)
                    {
                        _windowFailureReason = "visual-unavailable";
                        return null;
                    }
                    state.Colormap = XDefaultColormapOfScreen(_screen);
                    state.Window = XCreateSimpleWindow(_display, _root, output.X, output.Y,
                        (uint)output.Width, (uint)output.Height, 0, 0, 0);
                    XSetWindowAttributes attributes = new XSetWindowAttributes { OverrideRedirect = 1 };
                    XChangeWindowAttributes(_display, state.Window, new UIntPtr((ulong)CwOverrideRedirect), ref attributes);
                }
                if (state.Window == 0 || state.Visual == IntPtr.Zero)
                {
                    _windowFailureReason = "window-create-failed";
                    DestroyWindow(state);
                    return null;
                }
                state.Draw = XftDrawCreate(_display, state.Window, state.Visual, state.Colormap);
                if (state.Draw == IntPtr.Zero)
                {
                    _windowFailureReason = "xft-draw-create-failed";
                    DestroyWindow(state);
                    return null;
                }
                XShapeCombineRectangles(_display, state.Window, ShapeInput, 0, 0,
                    IntPtr.Zero, 0, ShapeSet, Unsorted);
                XMapWindow(_display, state.Window);
                XRaiseWindow(_display, state.Window);
                return state;
            }
            catch (Exception)
            {
                if (_windowFailureReason == null) _windowFailureReason = "window-create-failed";
                try { DestroyWindow(state); } catch { }
                return null;
            }
        }

        private void DestroyWindow(WindowState state)
        {
            if (state == null || _display == IntPtr.Zero) return;
            if (state.Draw != IntPtr.Zero) XftDrawDestroy(state.Draw);
            state.Draw = IntPtr.Zero;
            if (state.Window != 0) XDestroyWindow(_display, state.Window);
            state.Window = 0;
            if (state.OwnsColormap && state.Colormap != 0) XFreeColormap(_display, state.Colormap);
            state.Colormap = 0;
            state.OwnsColormap = false;
        }

        private bool PrepareFonts(KylinVisualFrame frame, Dictionary<string, IntPtr> fonts)
        {
            if (frame == null || frame.Commands == null) return true;
            for (int i = 0; i < frame.Commands.Count; i++)
            {
                KylinDrawCommand command = frame.Commands[i];
                if (command == null || string.IsNullOrEmpty(command.Text)) continue;
                string key = FontCacheKey(command);
                if (fonts.ContainsKey(key)) continue;
                IntPtr font = OpenFont(command.FontFamily, FontSize(command), command.Bold, command.Text);
                if (font == IntPtr.Zero) return false;
                fonts.Add(key, font);
            }
            return true;
        }

        private IntPtr OpenFont(string requestedFamily, int size, bool bold, string text)
        {
            string[] candidates = new string[] { requestedFamily, DefaultCjkFamily, GenericFamily };
            HashSet<string> attempted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < candidates.Length; i++)
            {
                string family = candidates[i];
                if (string.IsNullOrEmpty(family) || !attempted.Add(family)) continue;
                if (!FontconfigMatchSupports(family, size, bold, text)) continue;
                string name = EscapeFontFamily(family) + ":pixelsize="
                    + size.ToString(CultureInfo.InvariantCulture) + ":weight="
                    + (bold ? FcWeightBold : FcWeightRegular).ToString(CultureInfo.InvariantCulture);
                IntPtr font = XftFontOpenName(_display, name);
                if (font == IntPtr.Zero) continue;
                if (XftSupportsText(font, text)) return font;
                XftFontClose(_display, font);
            }
            return IntPtr.Zero;
        }

        private bool FontconfigMatchSupports(string family, int size, bool bold, string text)
        {
            IntPtr pattern = IntPtr.Zero;
            IntPtr charset = IntPtr.Zero;
            IntPtr match = IntPtr.Zero;
            try
            {
                IntPtr config = FcConfigGetCurrent();
                if (config == IntPtr.Zero) return false;
                pattern = FcPatternCreate();
                charset = FcCharSetCreate();
                if (pattern == IntPtr.Zero || charset == IntPtr.Zero) return false;
                List<uint> scalars = UnicodeScalars(text);
                for (int i = 0; i < scalars.Count; i++)
                {
                    if (FcCharSetAddChar(charset, scalars[i]) == 0) return false;
                }
                if (FcPatternAddString(pattern, "family", family) == 0
                    || FcPatternAddDouble(pattern, "pixelsize", size) == 0
                    || FcPatternAddInteger(pattern, "weight", bold ? FcWeightBold : FcWeightRegular) == 0
                    || FcPatternAddCharSet(pattern, "charset", charset) == 0) return false;
                if (FcConfigSubstitute(config, pattern, FcMatchPattern) == 0) return false;
                FcDefaultSubstitute(pattern);
                int result;
                match = FcMatch(config, pattern, out result);
                return match != IntPtr.Zero && result == FcResultMatch;
            }
            finally
            {
                if (match != IntPtr.Zero) FcPatternDestroy(match);
                if (pattern != IntPtr.Zero) FcPatternDestroy(pattern);
                if (charset != IntPtr.Zero) FcCharSetDestroy(charset);
            }
        }

        private bool XftSupportsText(IntPtr font, string text)
        {
            List<uint> scalars = UnicodeScalars(text);
            for (int i = 0; i < scalars.Count; i++)
            {
                if (XftCharExists(_display, font, scalars[i]) == 0) return false;
            }
            return scalars.Count != 0;
        }

        private bool DrawWindow(WindowState state, KylinVisualFrame frame, Dictionary<string, IntPtr> fonts)
        {
            XClearArea(_display, state.Window, 0, 0, 0, 0, 0);
            List<XRectangle> depth24Bounds = new List<XRectangle>();
            if (frame != null && frame.Commands != null)
            {
                for (int i = 0; i < frame.Commands.Count; i++)
                {
                    KylinDrawCommand command = frame.Commands[i];
                    if (command == null || string.IsNullOrEmpty(command.Text)) continue;
                    IntPtr font = fonts[FontCacheKey(command)];
                    if (!DrawCommand(state, command, font)) return false;
                    if (!state.IsArgb) depth24Bounds.Add(TextBounds(command, font));
                }
            }
            if (!state.IsArgb)
            {
                XRectangle[] usable = new List<XRectangle>(depth24Bounds).FindAll(
                    delegate(XRectangle rect) { return rect.Width != 0 && rect.Height != 0; }).ToArray();
                GCHandle pinned = GCHandle.Alloc(usable, GCHandleType.Pinned);
                try
                {
                    XShapeCombineRectangles(_display, state.Window, ShapeBounding, 0, 0,
                        usable.Length == 0 ? IntPtr.Zero : pinned.AddrOfPinnedObject(), usable.Length,
                        ShapeSet, Unsorted);
                }
                finally { if (pinned.IsAllocated) pinned.Free(); }
            }
            XRaiseWindow(_display, state.Window);
            return true;
        }

        private bool DrawCommand(WindowState state, KylinDrawCommand command, IntPtr font)
        {
            // Per renderproto.txt (§SetPictureTransform, fetched from
            // cgit.freedesktop.org/xorg/proto/xorgproto): a picture transform only has
            // defined semantics when the picture is used as the SOURCE or MASK operand,
            // and it "maps from destination pixel geometry back to the source pixel
            // geometry". XftDrawStringUtf8 composites INTO the Xft draw picture, so that
            // destination picture must stay transform-free. Angle 0 keeps the direct Xft
            // path; rotated tiles go through a per-tile offscreen source picture.
            if (command.AngleDegrees == 0) return DrawCommandUnrotated(state, command, font);
            return DrawCommandRotated(state, command, font);
        }

        private bool DrawCommandUnrotated(WindowState state, KylinDrawCommand command, IntPtr font)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(command.Text);
            return DrawTileText(state, state.Draw, command, font, utf8,
                command.X, command.Y + FontSize(command));
        }

        private bool DrawCommandRotated(WindowState state, KylinDrawCommand command, IntPtr font)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(command.Text);
            XGlyphInfo extents;
            XftTextExtentsUtf8(_display, font, utf8, utf8.Length, out extents);
            KylinTileSourceLayout layout;
            if (!TryTileSourceLayout(command, extents, out layout)) return false;
            // Same box TextBounds uses for the depth-24 shape, so the composite region
            // and the shaped window stay consistent for the same command.
            XRectangle bounds = TextBounds(command, font);
            ulong pixmap = XCreatePixmap(_display, state.Window, (uint)layout.Width,
                (uint)layout.Height, (uint)state.Depth);
            if (pixmap == 0) return false;
            bool drawn = false;
            ulong picture = 0;
            try
            {
                if (!ClearPixmap(pixmap, layout.Width, layout.Height)) return false;
                IntPtr draw = XftDrawCreate(_display, pixmap, state.Visual, state.Colormap);
                if (draw == IntPtr.Zero) return false;
                try
                {
                    if (!DrawTileText(state, draw, command, font, utf8,
                        layout.PenX, layout.PenY + FontSize(command))) return false;
                }
                finally { XftDrawDestroy(draw); }
                picture = CreateTilePicture(state, pixmap);
                if (picture == 0) return false;
                XRenderSetPictureFilter(_display, picture, RenderFilterGood, IntPtr.Zero, 0);
                // Source-side per-tile anchor: the text is rasterized unrotated in the
                // pixmap, and this source transform rotates it about the tile's own
                // (command.X, command.Y) position while compositing. The destination
                // (Xft draw) picture receives no transform.
                XTransform transform = RotationTransform(command.AngleDegrees, command.X, command.Y,
                    layout.PenX, layout.PenY, bounds.X, bounds.Y);
                XRenderSetPictureTransform(_display, picture, ref transform);
                ulong destination = XftDrawPicture(state.Draw);
                if (destination == 0) return false;
                // Pixels sampled outside the pixmap are transparent (repeat None), so the
                // composite only lands where the rotated tile actually is.
                XRenderComposite(_display, PictOpOver, picture, 0, destination,
                    0, 0, 0, 0, bounds.X, bounds.Y, (uint)bounds.Width, (uint)bounds.Height);
                drawn = true;
            }
            finally
            {
                if (picture != 0)
                {
                    try { XRenderFreePicture(_display, picture); } catch { }
                }
                try { XFreePixmap(_display, pixmap); } catch { }
            }
            return drawn;
        }

        private bool DrawTileText(WindowState state, IntPtr draw, KylinDrawCommand command,
            IntPtr font, byte[] utf8, int originX, int baseline)
        {
            int outline = Math.Max(0, Math.Min(32, command.OutlineWidth));
            if (outline > 0 && command.OutlineAlpha > 0)
            {
                XftColor outlineColor;
                if (!AllocColor(state, command.OutlineR, command.OutlineG, command.OutlineB,
                    command.OutlineAlpha, out outlineColor)) return false;
                try
                {
                    for (int dy = -1; dy <= 1; dy++)
                    {
                        for (int dx = -1; dx <= 1; dx++)
                        {
                            if (dx == 0 && dy == 0) continue;
                            XftDrawStringUtf8(draw, ref outlineColor, font,
                                originX + dx * outline, baseline + dy * outline, utf8, utf8.Length);
                        }
                    }
                }
                finally { XftColorFree(_display, state.Visual, state.Colormap, ref outlineColor); }
            }

            XftColor color;
            if (!AllocColor(state, command.R, command.G, command.B, command.Alpha, out color)) return false;
            try
            {
                XftDrawStringUtf8(draw, ref color, font, originX, baseline, utf8, utf8.Length);
            }
            finally { XftColorFree(_display, state.Visual, state.Colormap, ref color); }
            return true;
        }

        // XGCValues defaults foreground to 0, which is transparent for the ARGB tile
        // pixmap and matches the black window background of the depth-24 fallback.
        private bool ClearPixmap(ulong pixmap, int width, int height)
        {
            IntPtr gc = IntPtr.Zero;
            try
            {
                gc = XCreateGC(_display, pixmap, 0, IntPtr.Zero);
                if (gc == IntPtr.Zero) return false;
                XFillRectangle(_display, pixmap, gc, 0, 0, (uint)width, (uint)height);
                return !_protocolError;
            }
            finally
            {
                if (gc != IntPtr.Zero)
                {
                    try { XFreeGC(_display, gc); } catch { }
                }
            }
        }

        private ulong CreateTilePicture(WindowState state, ulong pixmap)
        {
            IntPtr format = XRenderFindVisualFormat(_display, state.Visual);
            if (format == IntPtr.Zero) return 0;
            return XRenderCreatePicture(_display, pixmap, format, 0, IntPtr.Zero);
        }

        private XRectangle TextBounds(KylinDrawCommand command, IntPtr font)
        {
            byte[] utf8 = Encoding.UTF8.GetBytes(command.Text);
            XGlyphInfo extents;
            XftTextExtentsUtf8(_display, font, utf8, utf8.Length, out extents);
            int size = FontSize(command);
            int outline = Math.Max(0, Math.Min(32, command.OutlineWidth));
            int width = Math.Max(1, extents.XOff + 2 * size + 2 * outline);
            int height = Math.Max(1, extents.Height + 2 * size + 2 * outline);
            int left = command.X - size - outline;
            int top = command.Y - size - outline;
            // The tile rotates about its own anchor (command.X, command.Y), matching the
            // source-side RotationTransform; the depth-24 window shape must cover the
            // same rotated box the composite paints.
            return RotatedBounds(left, top, width, height, command.AngleDegrees,
                command.X, command.Y);
        }

        internal static XRectangle RotatedBounds(int x, int y, int width, int height, int angle,
            int anchorX, int anchorY)
        {
            double radians = angle * Math.PI / 180.0;
            double cos = Math.Cos(radians);
            double sin = Math.Sin(radians);
            int[] xs = new int[] { x - anchorX, x + width - anchorX, x + width - anchorX, x - anchorX };
            int[] ys = new int[] { y - anchorY, y - anchorY, y + height - anchorY, y + height - anchorY };
            double minX = double.MaxValue, minY = double.MaxValue;
            double maxX = double.MinValue, maxY = double.MinValue;
            for (int i = 0; i < 4; i++)
            {
                double rx = xs[i] * cos - ys[i] * sin;
                double ry = xs[i] * sin + ys[i] * cos;
                minX = Math.Min(minX, rx); maxX = Math.Max(maxX, rx);
                minY = Math.Min(minY, ry); maxY = Math.Max(maxY, ry);
            }
            return MakeRectangle(anchorX + (int)Math.Floor(minX), anchorY + (int)Math.Floor(minY),
                anchorX + (int)Math.Ceiling(maxX), anchorY + (int)Math.Ceiling(maxY));
        }

        private static XRectangle MakeRectangle(int left, int top, int right, int bottom)
        {
            int clampedLeft = Math.Max(short.MinValue, Math.Min(short.MaxValue, left));
            int clampedTop = Math.Max(short.MinValue, Math.Min(short.MaxValue, top));
            int width = Math.Max(0, Math.Min(ushort.MaxValue, right - left));
            int height = Math.Max(0, Math.Min(ushort.MaxValue, bottom - top));
            return new XRectangle
            {
                X = (short)clampedLeft,
                Y = (short)clampedTop,
                Width = (ushort)width,
                Height = (ushort)height
            };
        }

        private static bool AllocColor(WindowState state, int red, int green, int blue, int alpha, out XftColor color)
        {
            XRenderColor render = new XRenderColor
            {
                Red = To16(red),
                Green = To16(green),
                Blue = To16(blue),
                Alpha = To16(alpha)
            };
            return XftColorAllocValue(state.Display, state.Visual, state.Colormap, ref render, out color) != 0;
        }

        private static ushort To16(int value)
        {
            int clamped = Math.Max(0, Math.Min(255, value));
            return (ushort)(clamped * 257);
        }

        private KylinCaptureFrame CaptureRect(int x, int y, int width, int height)
        {
            IntPtr imagePointer = IntPtr.Zero;
            KylinCaptureFrame frame = null;
            string failure = null;
            try
            {
                XSync(_display, 0);
                if (_protocolError) failure = _failureReason;
                else
                {
                    imagePointer = XGetImage(_display, _root, x, y, (uint)width, (uint)height,
                        ulong.MaxValue, ZPixmap);
                    if (_protocolError) failure = _failureReason;
                    else if (imagePointer == IntPtr.Zero) failure = "capture-failed";
                    else
                    {
                        XImage image = Marshal.PtrToStructure<XImage>(imagePointer);
                        frame = ConvertImage(image);
                        if (frame == null) failure = "capture-convert-failed";
                    }
                }
            }
            catch (Exception) { failure = "capture-failed"; }

            if (imagePointer != IntPtr.Zero)
            {
                // Every successful XGetImage result reaches this single cleanup exactly
                // once, including conversion and protocol-error paths. Clear first so
                // a destruction failure can never cause a second attempt.
                IntPtr destroy = imagePointer;
                imagePointer = IntPtr.Zero;
                try { XDestroyImage(destroy); }
                catch (Exception) { failure = "capture-destroy-failed"; }
            }
            if (failure != null)
            {
                FailPresent(failure);
                return null;
            }
            return frame;
        }

        private static KylinCaptureFrame ConvertImage(XImage image)
        {
            if (image.Data == IntPtr.Zero || image.Width <= 0 || image.Height <= 0
                || image.BytesPerLine <= 0) return null;
            int bytesPerPixel;
            if (image.BitsPerPixel == 32) bytesPerPixel = 4;
            else if (image.BitsPerPixel == 24) bytesPerPixel = 3;
            else if (image.BitsPerPixel == 16) bytesPerPixel = 2;
            else if (image.BitsPerPixel == 8) bytesPerPixel = 1;
            else return null;
            long minimumStride = (long)image.Width * bytesPerPixel;
            if (image.BytesPerLine < minimumStride) return null;
            int stride = checked(image.Width * 4);
            byte[] bgra = new byte[checked((long)stride * image.Height)];
            byte[] row = new byte[image.BytesPerLine];
            for (int y = 0; y < image.Height; y++)
            {
                Marshal.Copy(image.Data + y * image.BytesPerLine, row, 0, row.Length);
                for (int x = 0; x < image.Width; x++)
                {
                    ulong pixel = ReadPixel(row, x * bytesPerPixel, bytesPerPixel, image.ByteOrder);
                    int offset = y * stride + x * 4;
                    bgra[offset] = ScaleChannel(pixel, image.BlueMask);
                    bgra[offset + 1] = ScaleChannel(pixel, image.GreenMask);
                    bgra[offset + 2] = ScaleChannel(pixel, image.RedMask);
                    bgra[offset + 3] = 255;
                }
            }
            return new KylinCaptureFrame { Width = image.Width, Height = image.Height, Stride = stride, Bgra = bgra };
        }

        private static ulong ReadPixel(byte[] row, int offset, int size, int byteOrder)
        {
            ulong value = 0;
            if (byteOrder == 0)
            {
                for (int i = size - 1; i >= 0; i--) value = (value << 8) | row[offset + i];
            }
            else
            {
                for (int i = 0; i < size; i++) value = (value << 8) | row[offset + i];
            }
            return value;
        }

        private static byte ScaleChannel(ulong pixel, ulong mask)
        {
            if (mask == 0) return 0;
            int shift = 0;
            while ((mask & 1UL) == 0) { mask >>= 1; shift++; }
            ulong value = (pixel >> shift) & mask;
            return (byte)((value * 255UL + mask / 2UL) / mask);
        }

        // Offscreen geometry for one rotated tile. The pixmap pads the ink box with the
        // same size+outline margin TextBounds uses, so every glyph (and the outline
        // offsets) stay inside the rasterized area.
        internal sealed class KylinTileSourceLayout
        {
            internal int Width;
            internal int Height;
            internal int Pad;
            internal int PenX;
            internal int PenY;
        }

        // XCreatePixmap dimensions are CARD16 and the daemon renders hundreds of tiles
        // per redraw; caps keep a pathological policy from asking the server for an
        // absurd offscreen allocation. Exceeding them degrades honestly via draw-failed.
        private const int MaxTileSourceEdge = 16383;
        private const long MaxTileSourcePixels = 1L << 23;

        internal static bool TryTileSourceLayout(KylinDrawCommand command, XGlyphInfo extents,
            out KylinTileSourceLayout layout)
        {
            layout = null;
            if (command == null || string.IsNullOrEmpty(command.Text)) return false;
            int size = FontSize(command);
            int outline = Math.Max(0, Math.Min(32, command.OutlineWidth));
            int pad = size + outline;
            long width = Math.Max(0, (int)extents.XOff) + 2L * pad;
            long height = Math.Max(0, (int)extents.Height) + 2L * pad;
            if (width < 1 || height < 1) return false;
            if (width > MaxTileSourceEdge || height > MaxTileSourceEdge) return false;
            if (width * height > MaxTileSourcePixels) return false;
            layout = new KylinTileSourceLayout
            {
                Width = (int)width,
                Height = (int)height,
                Pad = pad,
                PenX = pad,
                PenY = pad
            };
            return true;
        }

        // Source transform for one rotated tile, in renderproto semantics: it maps
        // destination pixel geometry back to the source pixmap. A pixmap point p is
        // shown at destination anchor + R(angle)·(p − pen), so the text rasterized at
        // the pen appears rotated about the tile's own anchor position. Render reads
        // the matrix as tx = m00·x + m01·y + m02 (column vector, 16.16 fixed point),
        // with the composite's source rectangle origin left at (0,0). Verified against
        // renderproto.txt §SetPictureTransform/§Source and Mask Transformations and the
        // pixman/cairo matrix conventions (xorgproto renderproto.txt, pixman-image.c
        // compute_image_info, cairo-matrix.c _cairo_matrix_to_pixman_matrix).
        internal static XTransform RotationTransform(int angleDegrees, int anchorX, int anchorY,
            int sourcePenX, int sourcePenY, int destBoxX, int destBoxY)
        {
            double radians = Math.Max(-45, Math.Min(45, angleDegrees)) * Math.PI / 180.0;
            double cos = Math.Cos(radians);
            double sin = Math.Sin(radians);
            double relX = destBoxX - anchorX;
            double relY = destBoxY - anchorY;
            return new XTransform
            {
                M00 = ToFixed(cos),
                M01 = ToFixed(sin),
                M02 = ToFixed(sourcePenX + cos * relX + sin * relY),
                M10 = ToFixed(-sin),
                M11 = ToFixed(cos),
                M12 = ToFixed(sourcePenY - sin * relX + cos * relY),
                M20 = 0,
                M21 = 0,
                M22 = ToFixed(1.0)
            };
        }

        private static int ToFixed(double value)
        {
            return (int)Math.Round(value * 65536.0, MidpointRounding.AwayFromZero);
        }

        private static int FontSize(KylinDrawCommand command)
        {
            return Math.Max(1, Math.Min(256, command.FontSize));
        }

        private static string FontCacheKey(KylinDrawCommand command)
        {
            return (command.FontFamily ?? "") + "\u001f"
                + FontSize(command).ToString(CultureInfo.InvariantCulture) + "\u001f"
                + (command.Bold ? "1" : "0") + "\u001f" + command.Text;
        }

        private static string EscapeFontFamily(string family)
        {
            return family.Replace("\\", "\\\\").Replace(":", "\\:");
        }

        private static List<uint> UnicodeScalars(string text)
        {
            List<uint> result = new List<uint>();
            if (string.IsNullOrEmpty(text)) return result;
            for (int i = 0; i < text.Length; i++)
            {
                char current = text[i];
                if (char.IsHighSurrogate(current) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    result.Add((uint)char.ConvertToUtf32(current, text[++i]));
                }
                else if (char.IsSurrogate(current)) result.Add(0xfffd);
                else result.Add(current);
            }
            return result;
        }

        private sealed class WindowState
        {
            internal KylinX11Output Output;
            internal ulong Window;
            internal IntPtr Draw;
            internal IntPtr Visual;
            internal ulong Colormap;
            internal bool OwnsColormap;
            internal bool IsArgb;
            internal int Depth;
            internal IntPtr Display;

            internal WindowState()
            {
                IsArgb = false;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XSetWindowAttributes
        {
            internal ulong BackgroundPixmap;
            internal ulong BackgroundPixel;
            internal ulong BorderPixmap;
            internal ulong BorderPixel;
            internal int BitGravity;
            internal int WinGravity;
            internal int BackingStore;
            internal ulong BackingPlanes;
            internal ulong BackingPixel;
            internal int SaveUnder;
            internal long EventMask;
            internal long DoNotPropagateMask;
            internal int OverrideRedirect;
            internal ulong Colormap;
            internal ulong Cursor;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XVisualInfo
        {
            internal IntPtr Visual;
            internal ulong VisualId;
            internal int Screen;
            internal int Depth;
            internal int Class;
            internal ulong RedMask;
            internal ulong GreenMask;
            internal ulong BlueMask;
            internal int ColormapSize;
            internal int BitsPerRgb;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XrrScreenResources
        {
            internal ulong Timestamp;
            internal ulong ConfigTimestamp;
            internal int CrtcCount;
            internal IntPtr Crtcs;
            internal int OutputCount;
            internal IntPtr Outputs;
            internal int ModeCount;
            internal IntPtr Modes;
            internal int MinWidth;
            internal int MinHeight;
            internal int MaxWidth;
            internal int MaxHeight;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XrrOutputInfo
        {
            internal ulong Timestamp;
            internal ulong Crtc;
            internal IntPtr Name;
            internal int NameLen;
            internal ulong MmWidth;
            internal ulong MmHeight;
            internal ushort Connection;
            internal ushort SubpixelOrder;
            internal int Ncrtc;
            internal IntPtr Crtcs;
            internal int Nclone;
            internal IntPtr Clones;
            internal int Nmode;
            internal int Npreferred;
            internal IntPtr Modes;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XrrCrtcInfo
        {
            internal ulong Timestamp;
            internal int X;
            internal int Y;
            internal uint Width;
            internal uint Height;
            internal ulong Mode;
            internal ushort Rotation;
            internal int OutputCount;
            internal IntPtr Outputs;
            internal ushort Rotations;
            internal IntPtr Possible;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XImage
        {
            internal int Width;
            internal int Height;
            internal int XOffset;
            internal int Format;
            internal IntPtr Data;
            internal int ByteOrder;
            internal int BitmapUnit;
            internal int BitmapBitOrder;
            internal int BitmapPad;
            internal int Depth;
            internal int BytesPerLine;
            internal int BitsPerPixel;
            internal ulong RedMask;
            internal ulong GreenMask;
            internal ulong BlueMask;
            internal IntPtr Obdata;
            internal IntPtr CreateImage;
            internal IntPtr DestroyImage;
            internal IntPtr GetPixel;
            internal IntPtr PutPixel;
            internal IntPtr SubImage;
            internal IntPtr AddPixel;
        }

        [StructLayout(LayoutKind.Explicit, Size = 192)]
        internal struct XEvent
        {
            // XEvent is a 24-long union on LP64. These offsets project its
            // XSelectionEvent member; the full union size is retained for XNextEvent-style APIs.
            [FieldOffset(0)] internal int Type;
            [FieldOffset(32)] internal ulong Owner;
            [FieldOffset(40)] internal ulong Requestor;
            [FieldOffset(48)] internal ulong Selection;
            [FieldOffset(56)] internal ulong Target;
            [FieldOffset(64)] internal ulong Property;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XErrorEvent
        {
            internal int Type;
            internal IntPtr Display;
            internal ulong ResourceId;
            internal ulong Serial;
            internal byte ErrorCode;
            internal byte RequestCode;
            internal byte MinorCode;
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int XErrorHandler(IntPtr display, ref XErrorEvent error);

        [StructLayout(LayoutKind.Sequential)]
        internal struct XRenderColor
        {
            internal ushort Red;
            internal ushort Green;
            internal ushort Blue;
            internal ushort Alpha;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XftColor
        {
            internal ulong Pixel;
            internal XRenderColor Color;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XTransform
        {
            internal int M00, M01, M02;
            internal int M10, M11, M12;
            internal int M20, M21, M22;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XGlyphInfo
        {
            internal ushort Width;
            internal ushort Height;
            internal short X;
            internal short Y;
            internal short XOff;
            internal short YOff;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct XRectangle
        {
            internal short X;
            internal short Y;
            internal ushort Width;
            internal ushort Height;
        }

        private const string LibX11 = "libX11.so.6";
        private const string LibXext = "libXext.so.6";
        private const string LibXrandr = "libXrandr.so.2";
        private const string LibXrender = "libXrender.so.1";
        private const string LibXft = "libXft.so.2";
        private const string LibFontconfig = "libfontconfig.so.1";

        [DllImport(LibX11)] private static extern IntPtr XOpenDisplay([MarshalAs(UnmanagedType.LPStr)] string displayName);
        [DllImport(LibX11)] private static extern int XCloseDisplay(IntPtr display);
        [DllImport(LibX11)] private static extern IntPtr XSetErrorHandler(XErrorHandler handler);
        [DllImport(LibX11)] private static extern ulong XInternAtom(IntPtr display,
            [MarshalAs(UnmanagedType.LPStr)] string atomName, int onlyIfExists);
        [DllImport(LibX11)] private static extern ulong XGetSelectionOwner(IntPtr display, ulong atom);
        [DllImport(LibX11)] private static extern int XConvertSelection(IntPtr display, ulong selection,
            ulong target, ulong property, ulong requestor, ulong time);
        [DllImport(LibX11)] private static extern int XCheckTypedWindowEvent(IntPtr display, ulong window,
            int eventType, out XEvent eventReturn);
        [DllImport(LibX11)] private static extern int XGetWindowProperty(IntPtr display, ulong window,
            ulong property, long longOffset, long longLength, int delete, ulong requestedType,
            out ulong actualType, out int actualFormat, out ulong itemCount, out ulong bytesAfter,
            out IntPtr propertyData);
        [DllImport(LibX11)] private static extern int XDeleteProperty(IntPtr display, ulong window, ulong property);
        [DllImport(LibX11)] private static extern IntPtr XGetAtomName(IntPtr display, ulong atom);
        [DllImport(LibX11)] private static extern int XFree(IntPtr data);
        [DllImport(LibX11)] private static extern IntPtr XDefaultScreenOfDisplay(IntPtr display);
        [DllImport(LibX11)] private static extern int XDefaultScreen(IntPtr display);
        [DllImport(LibX11)] private static extern ulong XRootWindowOfScreen(IntPtr screen);
        [DllImport(LibX11)] private static extern int XWidthOfScreen(IntPtr screen);
        [DllImport(LibX11)] private static extern int XHeightOfScreen(IntPtr screen);
        [DllImport(LibX11)] private static extern IntPtr XDefaultVisualOfScreen(IntPtr screen);
        [DllImport(LibX11)] private static extern int XDefaultDepthOfScreen(IntPtr screen);
        [DllImport(LibX11)] private static extern ulong XDefaultColormapOfScreen(IntPtr screen);
        [DllImport(LibX11)] private static extern ulong XCreateSimpleWindow(IntPtr display, ulong parent, int x, int y,
            uint width, uint height, uint borderWidth, ulong border, ulong background);
        [DllImport(LibX11)] private static extern ulong XCreateWindow(IntPtr display, ulong parent, int x, int y,
            uint width, uint height, uint borderWidth, int depth, uint windowClass, IntPtr visual,
            UIntPtr valueMask, ref XSetWindowAttributes attributes);
        [DllImport(LibX11)] private static extern int XChangeWindowAttributes(IntPtr display, ulong window,
            UIntPtr valueMask, ref XSetWindowAttributes attributes);
        [DllImport(LibX11)] private static extern ulong XCreateColormap(IntPtr display, ulong window, IntPtr visual, int alloc);
        [DllImport(LibX11)] private static extern int XFreeColormap(IntPtr display, ulong colormap);
        [DllImport(LibX11)] private static extern int XMatchVisualInfo(IntPtr display, int screen, int depth,
            int visualClass, out XVisualInfo visualInfo);
        [DllImport(LibX11)] private static extern int XMapWindow(IntPtr display, ulong window);
        [DllImport(LibX11)] private static extern int XRaiseWindow(IntPtr display, ulong window);
        [DllImport(LibX11)] private static extern int XDestroyWindow(IntPtr display, ulong window);
        [DllImport(LibX11)] private static extern ulong XCreatePixmap(IntPtr display, ulong drawable,
            uint width, uint height, uint depth);
        [DllImport(LibX11)] private static extern int XFreePixmap(IntPtr display, ulong pixmap);
        [DllImport(LibX11)] private static extern IntPtr XCreateGC(IntPtr display, ulong drawable,
            ulong valueMask, IntPtr values);
        [DllImport(LibX11)] private static extern int XFreeGC(IntPtr display, IntPtr gc);
        [DllImport(LibX11)] private static extern int XFillRectangle(IntPtr display, ulong drawable,
            IntPtr gc, int x, int y, uint width, uint height);
        [DllImport(LibX11)] private static extern int XClearArea(IntPtr display, ulong window, int x, int y,
            uint width, uint height, int exposures);
        [DllImport(LibX11)] private static extern int XSync(IntPtr display, int discard);
        [DllImport(LibX11)] private static extern int XFlush(IntPtr display);
        [DllImport(LibX11)] private static extern IntPtr XGetImage(IntPtr display, ulong drawable, int x, int y,
            uint width, uint height, ulong planeMask, int format);
        // Consumer Xutil.h exposes XDestroyImage as a function-pointer macro, while
        // libX11 itself builds ImUtil.c with XUTIL_DEFINE_FUNCTIONS and exports the
        // extern function. P/Invoke therefore resolves this real libX11.so.6 symbol.
        [DllImport(LibX11)] private static extern int XDestroyImage(IntPtr image);

        [DllImport(LibXext)] private static extern void XShapeCombineRectangles(IntPtr display, ulong window,
            int destinationKind, int xOffset, int yOffset, IntPtr rectangles, int rectangleCount,
            int operation, int ordering);

        [DllImport(LibXrandr)] private static extern IntPtr XRRGetScreenResourcesCurrent(IntPtr display, ulong window);
        [DllImport(LibXrandr)] private static extern IntPtr XRRGetOutputInfo(IntPtr display, IntPtr resources, ulong output);
        [DllImport(LibXrandr)] private static extern IntPtr XRRGetCrtcInfo(IntPtr display, IntPtr resources, ulong crtc);
        [DllImport(LibXrandr)] private static extern void XRRFreeScreenResources(IntPtr resources);
        [DllImport(LibXrandr)] private static extern void XRRFreeOutputInfo(IntPtr outputInfo);
        [DllImport(LibXrandr)] private static extern void XRRFreeCrtcInfo(IntPtr crtcInfo);

        [DllImport(LibXrender)] private static extern void XRenderSetPictureTransform(IntPtr display,
            ulong picture, ref XTransform transform);
        [DllImport(LibXrender)] private static extern IntPtr XRenderFindVisualFormat(IntPtr display,
            IntPtr visual);
        [DllImport(LibXrender)] private static extern ulong XRenderCreatePicture(IntPtr display,
            ulong drawable, IntPtr format, ulong valueMask, IntPtr attributes);
        [DllImport(LibXrender)] private static extern int XRenderFreePicture(IntPtr display, ulong picture);
        [DllImport(LibXrender)] private static extern int XRenderSetPictureFilter(IntPtr display,
            ulong picture, [MarshalAs(UnmanagedType.LPStr)] string filter, IntPtr parameters, int count);
        [DllImport(LibXrender)] private static extern void XRenderComposite(IntPtr display, int op,
            ulong source, ulong mask, ulong destination, int sourceX, int sourceY, int maskX, int maskY,
            int destinationX, int destinationY, uint width, uint height);

        [DllImport(LibXft)] private static extern IntPtr XftDrawCreate(IntPtr display, ulong drawable,
            IntPtr visual, ulong colormap);
        [DllImport(LibXft)] private static extern void XftDrawDestroy(IntPtr draw);
        [DllImport(LibXft)] private static extern ulong XftDrawPicture(IntPtr draw);
        [DllImport(LibXft)] private static extern IntPtr XftFontOpenName(IntPtr display,
            [MarshalAs(UnmanagedType.LPStr)] string name);
        [DllImport(LibXft)] private static extern void XftFontClose(IntPtr display, IntPtr font);
        [DllImport(LibXft)] private static extern int XftCharExists(IntPtr display, IntPtr font, uint ucs4);
        [DllImport(LibXft)] private static extern void XftDrawStringUtf8(IntPtr draw, ref XftColor color,
            IntPtr font, int x, int y, byte[] text, int length);
        [DllImport(LibXft)] private static extern void XftTextExtentsUtf8(IntPtr display, IntPtr font,
            byte[] text, int length, out XGlyphInfo extents);
        [DllImport(LibXft)] private static extern int XftColorAllocValue(IntPtr display, IntPtr visual,
            ulong colormap, ref XRenderColor renderColor, out XftColor result);
        [DllImport(LibXft)] private static extern void XftColorFree(IntPtr display, IntPtr visual,
            ulong colormap, ref XftColor color);

        [DllImport(LibFontconfig)] private static extern int FcInit();
        [DllImport(LibFontconfig)] private static extern IntPtr FcConfigGetCurrent();
        [DllImport(LibFontconfig)] private static extern IntPtr FcPatternCreate();
        [DllImport(LibFontconfig)] private static extern void FcPatternDestroy(IntPtr pattern);
        [DllImport(LibFontconfig)] private static extern int FcPatternAddString(IntPtr pattern,
            [MarshalAs(UnmanagedType.LPStr)] string property, [MarshalAs(UnmanagedType.LPStr)] string value);
        [DllImport(LibFontconfig)] private static extern int FcPatternAddDouble(IntPtr pattern,
            [MarshalAs(UnmanagedType.LPStr)] string property, double value);
        [DllImport(LibFontconfig)] private static extern int FcPatternAddInteger(IntPtr pattern,
            [MarshalAs(UnmanagedType.LPStr)] string property, int value);
        [DllImport(LibFontconfig)] private static extern IntPtr FcCharSetCreate();
        [DllImport(LibFontconfig)] private static extern void FcCharSetDestroy(IntPtr charset);
        [DllImport(LibFontconfig)] private static extern int FcCharSetAddChar(IntPtr charset, uint ucs4);
        [DllImport(LibFontconfig)] private static extern int FcPatternAddCharSet(IntPtr pattern,
            [MarshalAs(UnmanagedType.LPStr)] string property, IntPtr charset);
        [DllImport(LibFontconfig)] private static extern int FcConfigSubstitute(IntPtr config,
            IntPtr pattern, int kind);
        [DllImport(LibFontconfig)] private static extern void FcDefaultSubstitute(IntPtr pattern);
        [DllImport(LibFontconfig)] private static extern IntPtr FcMatch(IntPtr config, IntPtr pattern, out int result);
    }
}
