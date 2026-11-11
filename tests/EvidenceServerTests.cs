using System;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

internal static class EvidenceServerTests
{
    private static int _passed;
    private static int _failed;
    private static Type ServerType { get { return typeof(NetGuard.Server.Program); } }

    private static MethodInfo RequiredMethod(string name, Type[] signature)
    {
        MethodInfo method = ServerType.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static, null, signature, null);
        if (method == null) throw new MissingMethodException(ServerType.FullName, name + "(" + string.Join(",", Array.ConvertAll(signature, t => t.Name)) + ")");
        return method;
    }

    private static void WriteFixture(string path, int bytes, DateTime lastWriteUtc)
    {
        File.WriteAllBytes(path, new byte[bytes]);
        File.SetLastWriteTimeUtc(path, lastWriteUtc);
        File.WriteAllText(path + ".meta.json", "{\"fixture\":true}", Encoding.UTF8);
        File.SetLastWriteTimeUtc(path + ".meta.json", lastWriteUtc);
    }

    private static void MetadataWriterProducesCompleteSidecar(string root)
    {
        MethodInfo method = RequiredMethod("AppendEvidenceIndexAtPath", new Type[] {
            typeof(string), typeof(string), typeof(string), typeof(string), typeof(string), typeof(int), typeof(string)
        });
        string dir = Path.Combine(root, "metadata");
        Directory.CreateDirectory(dir);
        method.Invoke(null, new object[] { dir, "PC-001__NG-001.png", "PC-001", "10.66.0.1", "clipboard", 1234, "abc123" });
        string text = File.ReadAllText(Path.Combine(dir, "PC-001__NG-001.png.meta.json"), Encoding.UTF8);
        Assert(text.Contains("\"device\":\"PC-001\""), "device missing");
        Assert(text.Contains("\"ip\":\"10.66.0.1\""), "IP missing");
        Assert(text.Contains("\"category\":\"clipboard\""), "category missing");
        Assert(text.Contains("\"bytes\":1234"), "byte count missing");
        Assert(text.Contains("\"sha256\":\"abc123\""), "SHA-256 missing");
        Assert(text.Contains("\"time\":"), "time missing");
        Pass("metadata writer produces complete sidecar");
    }

    private static void UploadMetadataUsesHeartbeatAndCiphertext(string root)
    {
        Type identityType = ServerType.GetNestedType("EndpointIdentity", BindingFlags.NonPublic);
        MethodInfo heartbeat = RequiredMethod("RecordClientHeartbeat", new Type[] { typeof(string), identityType });
        heartbeat.Invoke(null, new object[] {
            "{\"deviceId\":\"PC-001\",\"hostname\":\"PC-001\",\"ip\":\"10.66.0.1\",\"mac\":\"02:00:00:66:00:01\",\"username\":\"evidence.user\",\"status\":\"online\"}", null
        });
        MethodInfo audit = RequiredMethod("AppendAuditEvents", new Type[] { typeof(string), typeof(bool).MakeByRefType() });
        object[] auditArgs = new object[] {
            "[{\"deviceId\":\"PC-001\",\"username\":\"evidence.user\",\"type\":\"shot_archived\",\"shotId\":\"NG-001\",\"detail\":\"source=clipboard\",\"time\":\"2026-11-11 12:00:00\"}]", false
        };
        audit.Invoke(null, auditArgs);

        MethodInfo method = RequiredMethod("AppendEvidenceUploadMetadata", new Type[] {
            typeof(string), typeof(string), typeof(string), typeof(string), typeof(string), typeof(int), typeof(byte[])
        });
        string dir = Path.Combine(root, "upload-metadata");
        Directory.CreateDirectory(dir);
        byte[] encrypted = new byte[] { 1, 2, 3, 4 };
        method.Invoke(null, new object[] { dir, "PC-001__NG-001.png", "PC-001", "NG-001", "192.0.2.1", 1234, encrypted });
        string text = File.ReadAllText(Path.Combine(dir, "PC-001__NG-001.png.meta.json"), Encoding.UTF8);
        Assert(text.Contains("\"id\":\"PC-001__NG-001.png\""), "evidence id missing");
        Assert(text.Contains("\"device\":\"PC-001\""), "device missing");
        Assert(text.Contains("\"ip\":\"10.66.0.1\""), "heartbeat IP was not preferred");
        Assert(text.Contains("\"category\":\"clipboard\""), "category missing");
        Assert(text.Contains("\"bytes\":1234"), "byte count missing");
        string expectedSha;
        using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            expectedSha = BitConverter.ToString(sha.ComputeHash(encrypted)).Replace("-", "").ToLowerInvariant();
        Assert(text.Contains("\"sha256\":\"" + expectedSha + "\""), "ciphertext SHA-256 missing or plaintext hash used");
        int timeAt = text.IndexOf("\"time\":\"", StringComparison.Ordinal);
        Assert(timeAt >= 0, "timestamp missing");
        string timeText = text.Substring(timeAt + 8, 19);
        DateTime parsed;
        Assert(DateTime.TryParse(timeText, out parsed), "timestamp is not parseable");
        Pass("upload metadata uses heartbeat IP and ciphertext SHA-256");

        method.Invoke(null, new object[] { dir, "PC-OTHER__NG-OTHER.png", "PC-OTHER", "NG-OTHER", "192.0.2.2", 1234, encrypted });
        string fallback = File.ReadAllText(Path.Combine(dir, "PC-OTHER__NG-OTHER.png.meta.json"), Encoding.UTF8);
        Assert(fallback.Contains("\"ip\":\"192.0.2.2\""), "connection IP fallback missing");
        Pass("upload metadata falls back to connection IP");
    }

    private static void RetentionDeletesOnlyExpiredEvidence(string root)
    {
        MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
        string dir = Path.Combine(root, "retention");
        Directory.CreateDirectory(dir);
        string oldFile = Path.Combine(dir, "old91.png");
        string recentFile = Path.Combine(dir, "recent89.png");
        WriteFixture(oldFile, 10, DateTime.UtcNow.AddDays(-91));
        WriteFixture(recentFile, 10, DateTime.UtcNow.AddDays(-89));
        method.Invoke(null, new object[] { dir, 1024L * 1024L, 90 });
        Assert(!File.Exists(oldFile), "91-day evidence was not deleted");
        Assert(!File.Exists(oldFile + ".meta.json"), "expired sidecar was not deleted");
        Assert(File.Exists(recentFile), "89-day evidence was deleted incorrectly");
        Assert(File.Exists(recentFile + ".meta.json"), "recent sidecar was deleted incorrectly");
        Pass("retention deletes 91-day evidence and preserves 89-day evidence");
    }

    private static void QuotaStillDeletesOldestFirst(string root)
    {
        MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
        string dir = Path.Combine(root, "quota");
        Directory.CreateDirectory(dir);
        string oldFile = Path.Combine(dir, "old.png");
        string newFile = Path.Combine(dir, "new.png");
        WriteFixture(oldFile, 60, DateTime.UtcNow.AddDays(-2));
        WriteFixture(newFile, 60, DateTime.UtcNow.AddDays(-1));
        method.Invoke(null, new object[] { dir, 100L, 90 });
        Assert(!File.Exists(oldFile), "quota did not delete oldest evidence");
        Assert(!File.Exists(oldFile + ".meta.json"), "quota did not delete oldest sidecar");
        Assert(File.Exists(newFile), "quota deleted newer evidence incorrectly");
        Pass("quota still deletes oldest evidence first");
    }

    private static void ConcurrentTrimsDoNotOverdelete(string root)
    {
        MethodInfo method = RequiredMethod("TrimEvidenceDir", new Type[] { typeof(string), typeof(long), typeof(int) });
        for (int round = 0; round < 20; round++)
        {
            string dir = Path.Combine(root, "concurrent-" + round);
            Directory.CreateDirectory(dir);
            for (int i = 0; i < 40; i++)
                WriteFixture(Path.Combine(dir, "shot-" + i.ToString("D2") + ".png"), 60, DateTime.UtcNow.AddDays(-10).AddSeconds(i));
            using (ManualResetEvent start = new ManualResetEvent(false))
            {
                Exception[] errors = new Exception[2];
                Thread[] workers = new Thread[2];
                for (int w = 0; w < workers.Length; w++)
                {
                    int lane = w;
                    workers[w] = new Thread(delegate()
                    {
                        try { start.WaitOne(); method.Invoke(null, new object[] { dir, 39L * 60L, 90 }); }
                        catch (Exception ex) { errors[lane] = ex; }
                    });
                    workers[w].Start();
                }
                start.Set();
                for (int w = 0; w < workers.Length; w++) workers[w].Join();
                if (errors[0] != null) throw errors[0];
                if (errors[1] != null) throw errors[1];
            }
            int remaining = Directory.GetFiles(dir, "*.png").Length;
            Assert(remaining == 39, "concurrent trims deleted " + (40 - remaining) + " files; exactly one was required (round " + round + ")");
            Assert(File.Exists(Path.Combine(dir, "shot-39.png")), "newest evidence was deleted incorrectly");
        }
        Pass("concurrent trims never delete more than quota requires");
    }

    private static void DuplicateUploadRefreshesRetention(string root)
    {
        MethodInfo method = RequiredMethod("WriteEvidencePngAtomically", new Type[] { typeof(string), typeof(byte[]), typeof(string).MakeByRefType() });
        string dir = Path.Combine(root, "duplicate");
        Directory.CreateDirectory(dir);
        string target = Path.Combine(dir, "duplicate.png");
        byte[] png = new byte[] { 1, 2, 3, 4 };
        File.WriteAllBytes(target, png);
        File.SetLastWriteTimeUtc(target, DateTime.UtcNow.AddDays(-91));
        object[] args = new object[] { target, png, null };
        bool saved = (bool)method.Invoke(null, args);
        Assert(saved, "idempotent duplicate upload failed: " + args[2]);
        Assert(File.GetLastWriteTimeUtc(target) > DateTime.UtcNow.AddMinutes(-1), "duplicate upload did not refresh retention timestamp");
        Pass("duplicate upload refreshes retention timestamp");
    }

    private static void Run(Action test)
    {
        try { test(); }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine("FAIL " + ex.GetType().Name + ": " + ex.Message);
        }
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private static void Pass(string name)
    {
        _passed++;
        Console.WriteLine("PASS " + name);
    }

    public static void Main(string[] args)
    {
        string root = args.Length > 0 ? args[0] : Path.Combine(Path.GetTempPath(), "netguard-evidence-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Run(delegate { MetadataWriterProducesCompleteSidecar(root); });
        Run(delegate { UploadMetadataUsesHeartbeatAndCiphertext(root); });
        Run(delegate { RetentionDeletesOnlyExpiredEvidence(root); });
        Run(delegate { QuotaStillDeletesOldestFirst(root); });
        Run(delegate { ConcurrentTrimsDoNotOverdelete(root); });
        Run(delegate { DuplicateUploadRefreshesRetention(root); });
        Console.WriteLine("EVIDENCE_TESTS=" + _passed + " FAILURES=" + _failed);
        Environment.ExitCode = _failed == 0 ? 0 : 1;
    }
}
