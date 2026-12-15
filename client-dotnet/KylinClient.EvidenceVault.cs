using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using NetGuard.Guard;

namespace NetGuard.Kylin
{
    /// <summary>Pure-BCL PNG encoding for BGRA X11 capture frames.</summary>
    public static class KylinPng
    {
        private static readonly byte[] Signature =
            new byte[] { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a };
        private static readonly uint[] CrcTable = BuildCrcTable();

        public static byte[] Encode(int width, int height, byte[] bgra, int stride)
        {
            if (width <= 0) throw new ArgumentOutOfRangeException("width");
            if (height <= 0) throw new ArgumentOutOfRangeException("height");
            if (bgra == null) throw new ArgumentNullException("bgra");
            int packedStride = checked(width * 4);
            if (stride < packedStride) throw new ArgumentException("stride is shorter than one BGRA row", "stride");
            long required = checked((long)stride * height);
            if (required > bgra.LongLength) throw new ArgumentException("BGRA buffer is shorter than stride * height", "bgra");

            byte[] scanlines = new byte[checked(height * (1 + width * 3))];
            for (int y = 0; y < height; y++)
            {
                int source = y * stride;
                int destination = y * (1 + width * 3);
                scanlines[destination++] = 0;
                for (int x = 0; x < width; x++)
                {
                    scanlines[destination++] = bgra[source + 2];
                    scanlines[destination++] = bgra[source + 1];
                    scanlines[destination++] = bgra[source];
                    source += 4;
                }
            }

            byte[] zlib;
            using (MemoryStream stream = new MemoryStream())
            {
                // DeflateStream writes the raw DEFLATE payload. PNG's zlib wrapper
                // supplies its own header and the Adler-32 of the filtered scanlines.
                stream.WriteByte(0x78);
                stream.WriteByte(0x01);
                using (DeflateStream deflate = new DeflateStream(stream, CompressionMode.Compress, true))
                    deflate.Write(scanlines, 0, scanlines.Length);
                WriteBigEndian(stream, Adler32(scanlines));
                zlib = stream.ToArray();
            }

            using (MemoryStream png = new MemoryStream())
            {
                png.Write(Signature, 0, Signature.Length);
                byte[] ihdr = new byte[13];
                WriteBigEndian(ihdr, 0, (uint)width);
                WriteBigEndian(ihdr, 4, (uint)height);
                ihdr[8] = 8;
                ihdr[9] = 2;
                WriteChunk(png, "IHDR", ihdr);
                WriteChunk(png, "IDAT", zlib);
                WriteChunk(png, "IEND", new byte[0]);
                return png.ToArray();
            }
        }

        private static void WriteChunk(Stream output, string type, byte[] data)
        {
            byte[] typeBytes = Encoding.ASCII.GetBytes(type);
            WriteBigEndian(output, (uint)data.Length);
            output.Write(typeBytes, 0, typeBytes.Length);
            output.Write(data, 0, data.Length);
            uint crc = 0xffffffff;
            for (int i = 0; i < typeBytes.Length; i++) crc = StepCrc(crc, typeBytes[i]);
            for (int i = 0; i < data.Length; i++) crc = StepCrc(crc, data[i]);
            WriteBigEndian(output, ~crc);
        }

        private static uint StepCrc(uint crc, byte value)
        {
            return CrcTable[(crc ^ value) & 0xff] ^ (crc >> 8);
        }

        private static uint[] BuildCrcTable()
        {
            uint[] table = new uint[256];
            for (uint i = 0; i < table.Length; i++)
            {
                uint value = i;
                for (int bit = 0; bit < 8; bit++)
                    value = (value & 1) != 0 ? 0xedb88320U ^ (value >> 1) : value >> 1;
                table[i] = value;
            }
            return table;
        }

        private static uint Adler32(byte[] bytes)
        {
            const uint Mod = 65521;
            const int Nmax = 5552;
            uint a = 1;
            uint b = 0;
            int offset = 0;
            while (offset < bytes.Length)
            {
                int count = Math.Min(Nmax, bytes.Length - offset);
                for (int i = 0; i < count; i++)
                {
                    a += bytes[offset + i];
                    b += a;
                }
                a %= Mod;
                b %= Mod;
                offset += count;
            }
            return (b << 16) | a;
        }

        private static void WriteBigEndian(Stream stream, uint value)
        {
            stream.WriteByte((byte)(value >> 24));
            stream.WriteByte((byte)(value >> 16));
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }

        private static void WriteBigEndian(byte[] bytes, int offset, uint value)
        {
            bytes[offset] = (byte)(value >> 24);
            bytes[offset + 1] = (byte)(value >> 16);
            bytes[offset + 2] = (byte)(value >> 8);
            bytes[offset + 3] = (byte)value;
        }
    }

    public sealed class KylinX11Capture : ICaptureEngine
    {
        private readonly Func<IX11Screen> _screenProvider;

        public KylinX11Capture(IX11Screen screen)
            : this(() => screen)
        {
        }

        internal KylinX11Capture(Func<IX11Screen> screenProvider)
        {
            _screenProvider = screenProvider ?? throw new ArgumentNullException("screenProvider");
        }

        public byte[] CapturePng()
        {
            try
            {
                IX11Screen screen = _screenProvider();
                if (screen == null) return null;
                KylinCaptureFrame frame = screen.CaptureFullScreen();
                if (frame == null) return null;
                return KylinPng.Encode(frame.Width, frame.Height, frame.Bgra, frame.Stride);
            }
            catch (Exception) { return null; }
        }
    }

    /// <summary>Delegates clipboard monitoring to the factory's current session screen.</summary>
    internal sealed class KylinX11ClipboardForwarder : IX11Clipboard
    {
        private readonly Func<IX11Screen> _screenProvider;

        internal KylinX11ClipboardForwarder(Func<IX11Screen> screenProvider)
        {
            _screenProvider = screenProvider ?? throw new ArgumentNullException("screenProvider");
        }

        public bool TryHasImageTarget()
        {
            try
            {
                IX11Clipboard clipboard = _screenProvider() as IX11Clipboard;
                return clipboard != null && clipboard.TryHasImageTarget();
            }
            catch (Exception) { return false; }
        }
    }

    public sealed class KylinEvidenceVault
    {
        private const int VaultFileMode = 384; // 0600
        private readonly string _root;
        private readonly IPosixPermissions _permissions;
        private readonly Func<DateTime> _clock;
        private readonly Func<byte[]> _randomTwoBytes;

        public KylinEvidenceVault(KylinPolicyStore store, IPosixPermissions permissions,
            Func<DateTime> clock, Func<byte[]> randomTwoBytes)
        {
            if (store == null) throw new ArgumentNullException("store");
            _permissions = permissions ?? throw new ArgumentNullException("permissions");
            _clock = clock ?? throw new ArgumentNullException("clock");
            _randomTwoBytes = randomTwoBytes;
            _root = Path.Combine(store.MachineDataRoot, "vault");
        }

        public string Store(byte[] png, byte[] key, DateTime now)
        {
            string year = now.ToString("yyyy", CultureInfo.InvariantCulture);
            string month = now.ToString("MM", CultureInfo.InvariantCulture);
            string day = now.ToString("dd", CultureInfo.InvariantCulture);
            string suffix = Hex(RandomTwoBytes());
            string fileName = "NG_" + now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture)
                + "_" + suffix + ".ngs";
            string directory = Path.Combine(_root, year, month, day);
            Directory.CreateDirectory(directory);
            string fullPath = Path.Combine(directory, fileName);
            byte[] envelope = EvidenceCrypto.Encrypt(png, key, null);
            File.WriteAllBytes(fullPath, envelope);
            _permissions.SetMode(fullPath, VaultFileMode);
            return "vault\\" + year + "\\" + month + "\\" + day + "\\" + fileName;
        }

        public void Prune(KylinEvidencePolicy policy)
        {
            if (policy == null || !Directory.Exists(_root)) return;
            try
            {
                string[] files = Directory.GetFiles(_root, "*.ngs", SearchOption.AllDirectories);
                if (policy.VaultDays > 0)
                {
                    DateTime cutoff = _clock().AddDays(-policy.VaultDays);
                    for (int i = 0; i < files.Length; i++)
                    {
                        try
                        {
                            if (File.GetLastWriteTime(files[i]) < cutoff) File.Delete(files[i]);
                        }
                        catch { }
                    }
                    files = Directory.GetFiles(_root, "*.ngs", SearchOption.AllDirectories);
                }

                long budget = (long)policy.VaultMaxMb * 1024 * 1024;
                long total = TotalBytes(files);
                if (budget > 0 && total > budget)
                {
                    // Fixed-width yyyy/MM/dd paths sort in oldest-date-first order.
                    Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < files.Length && total > budget; i++)
                    {
                        try
                        {
                            long size = new FileInfo(files[i]).Length;
                            File.Delete(files[i]);
                            total -= size;
                        }
                        catch { }
                    }
                }
                CleanupEmptyDateDirectories();
            }
            catch { }
        }

        private static long TotalBytes(IEnumerable<string> files)
        {
            long total = 0;
            foreach (string file in files)
            {
                try { total += new FileInfo(file).Length; }
                catch { }
            }
            return total;
        }

        private void CleanupEmptyDateDirectories()
        {
            try
            {
                string[] years = Directory.GetDirectories(_root);
                for (int y = 0; y < years.Length; y++)
                {
                    string[] months = Directory.GetDirectories(years[y]);
                    for (int m = 0; m < months.Length; m++)
                    {
                        string[] days = Directory.GetDirectories(months[m]);
                        for (int d = 0; d < days.Length; d++) DeleteIfEmpty(days[d]);
                        DeleteIfEmpty(months[m]);
                    }
                    DeleteIfEmpty(years[y]);
                }
            }
            catch { }
        }

        private static void DeleteIfEmpty(string directory)
        {
            try
            {
                if (Directory.GetFiles(directory).Length == 0
                    && Directory.GetDirectories(directory).Length == 0) Directory.Delete(directory);
            }
            catch { }
        }

        private byte[] RandomTwoBytes()
        {
            if (_randomTwoBytes != null)
            {
                byte[] injected = _randomTwoBytes();
                if (injected == null || injected.Length != 2)
                    throw new InvalidOperationException("vault random source must return exactly two bytes");
                return injected;
            }
            byte[] bytes = new byte[2];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
            return bytes;
        }

        private static string Hex(byte[] bytes)
        {
            StringBuilder text = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
                text.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return text.ToString();
        }
    }
}
