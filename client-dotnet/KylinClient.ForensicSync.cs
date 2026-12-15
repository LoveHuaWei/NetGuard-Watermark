using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace NetGuard.Kylin
{
    /// <summary>Uploads at most one unchanged NGSV1 ciphertext file per scheduled tick.</summary>
    public sealed class KylinForensicUploader
    {
        private const int MaxCiphertextBytes = 8 * 1024 * 1024;
        private const int MinimumNgsBytes = 22;
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);

        private readonly string _vaultRoot;
        private readonly KylinCredential _credential;
        private readonly string _urlBase;
        private readonly Func<string, byte[], string> _postOctet;
        private readonly Func<DateTime> _clock;
        private readonly Random _jitter;
        private DateTime _nextSyncAt = DateTime.MinValue;

        public KylinForensicUploader(KylinPolicyStore store, KylinCredential credential, string urlBase,
            Func<string, byte[], string> postOctet, Func<DateTime> clock)
        {
            if (store == null) throw new ArgumentNullException("store");
            _credential = credential ?? throw new ArgumentNullException("credential");
            _postOctet = postOctet ?? throw new ArgumentNullException("postOctet");
            _clock = clock ?? throw new ArgumentNullException("clock");
            _vaultRoot = Path.Combine(store.MachineDataRoot, "vault");
            _urlBase = string.IsNullOrWhiteSpace(urlBase) ? null : urlBase.TrimEnd('/');
            _jitter = new Random(Environment.TickCount ^ (_credential.DeviceId ?? "").GetHashCode());
        }

        // The daemon surfaces this without adding logging to the pinned transport seam.
        internal string LastMessage { get; private set; }

        public void SyncTick()
        {
            LastMessage = null;
            if (_urlBase == null) return;
            if (string.IsNullOrWhiteSpace(_credential.DeviceId))
            {
                LastMessage = "skipped: credential deviceId is missing";
                return;
            }

            DateTime now;
            try { now = _clock(); }
            catch (Exception ex)
            {
                LastMessage = "clock failed: " + ex.Message;
                return;
            }
            if (_nextSyncAt == DateTime.MinValue)
            {
                _nextSyncAt = now.AddSeconds(_jitter.Next(300, 3601));
                return;
            }
            if (now < _nextSyncAt) return;
            _nextSyncAt = now.AddMinutes(15);

            try
            {
                if (!Directory.Exists(_vaultRoot)) return;
                string[] files = Directory.GetFiles(_vaultRoot, "*.ngs", SearchOption.AllDirectories);
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < files.Length; i++)
                {
                    string file = files[i];
                    string relative = RelativeVaultPath(file);
                    if (File.Exists(file + ".sent")) continue;

                    long length;
                    try { length = new FileInfo(file).Length; }
                    catch (Exception ex)
                    {
                        LastMessage = "skipped " + relative + ": " + ex.Message;
                        continue;
                    }
                    if (length > MaxCiphertextBytes)
                    {
                        LastMessage = "skipped oversize " + relative + " (" + length + " bytes)";
                        continue;
                    }
                    if (length < MinimumNgsBytes)
                    {
                        LastMessage = "skipped truncated " + relative;
                        continue;
                    }

                    byte[] ciphertext;
                    try { ciphertext = File.ReadAllBytes(file); }
                    catch (Exception ex)
                    {
                        LastMessage = "skipped unreadable " + relative + ": " + ex.Message;
                        continue;
                    }
                    if (ciphertext.LongLength > MaxCiphertextBytes)
                    {
                        LastMessage = "skipped oversize " + relative
                            + " (" + ciphertext.LongLength + " bytes)";
                        continue;
                    }
                    if (ciphertext.Length < MinimumNgsBytes)
                    {
                        LastMessage = "skipped truncated " + relative;
                        continue;
                    }

                    string sha;
                    using (SHA256 hash = SHA256.Create())
                        sha = LowerHex(hash.ComputeHash(ciphertext));
                    string url = _urlBase + "/api/forensic/sync?device="
                        + Uri.EscapeDataString(_credential.DeviceId)
                        + "&path=" + Uri.EscapeDataString(relative)
                        + "&sha256=" + Uri.EscapeDataString(sha);
                    string response;
                    try { response = _postOctet(url, ciphertext); }
                    catch (Exception ex) { response = null; LastMessage = "upload failed for " + relative + ": " + ex.Message; }

                    bool success = !string.IsNullOrEmpty(response)
                        && response.IndexOf("\"success\":true", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (success)
                    {
                        try
                        {
                            File.WriteAllText(file + ".sent",
                                now.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture), Utf8);
                            _nextSyncAt = now.AddSeconds(_jitter.Next(900, 2701));
                        }
                        catch (Exception ex)
                        {
                            LastMessage = "marker write failed for " + relative + ": " + ex.Message;
                            _nextSyncAt = now.AddSeconds(_jitter.Next(900, 3601));
                        }
                    }
                    else
                    {
                        if (LastMessage == null) LastMessage = "upload rejected for " + relative;
                        _nextSyncAt = now.AddSeconds(_jitter.Next(900, 3601));
                    }
                    return; // At most one image is attempted per tick, including transport failure.
                }
            }
            catch (Exception ex)
            {
                LastMessage = "sync failed: " + ex.Message;
                _nextSyncAt = now.AddSeconds(_jitter.Next(900, 3601));
            }
        }

        private string RelativeVaultPath(string file)
        {
            string root = _vaultRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string relative = file.Substring(root.Length)
                .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                .Replace('/', '\\');
            return "vault\\" + relative;
        }

        private static string LowerHex(byte[] bytes)
        {
            StringBuilder text = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
                text.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return text.ToString();
        }
    }

    /// <summary>Production octet-stream POST adapter; errors stay in the response for retry handling.</summary>
    internal static class KylinHttpOctetPost
    {
        internal static string Post(string url, byte[] body)
        {
            try
            {
                if (body == null) return "ERR:request body is missing";
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(url);
                request.Method = "POST";
                request.ContentType = "application/octet-stream";
                request.Timeout = 30000;
                request.ReadWriteTimeout = 30000;
                request.KeepAlive = false;
                request.ContentLength = body.LongLength;
                using (Stream output = request.GetRequestStream())
                    output.Write(body, 0, body.Length);
                using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                using (StreamReader reader = new StreamReader(response.GetResponseStream(), Encoding.UTF8))
                    return reader.ReadToEnd();
            }
            catch (Exception ex) { return "ERR:" + ex.Message; }
        }
    }
}
