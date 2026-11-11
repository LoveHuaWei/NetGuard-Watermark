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

    private static object SchemaReadStaticField(string name)
    {
        FieldInfo field = ServerType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (field == null) throw new MissingFieldException(ServerType.FullName, name);
        return field.GetValue(null);
    }

    private static string SchemaUiPoliciesJson
    {
        get { return (string)SchemaReadStaticField("_uiPoliciesJson"); }
        set { WriteStaticField("_uiPoliciesJson", value); }
    }

    private static System.Collections.IList SchemaUiPolicyObjects(string json)
    {
        return (System.Collections.IList)RequiredMethod("SplitTopLevelJsonObjects", new Type[] { typeof(string) })
            .Invoke(null, new object[] { json });
    }

    private static void SchemaSaveUiPolicy(string json)
    {
        RequiredMethod("SaveUiPolicies", new Type[] { typeof(string) }).Invoke(null, new object[] { json });
    }

    private static string FlatPolicy(string policyJson, string currentFlat)
    {
        return (string)RequiredMethod("BuildFlatConfigFromPolicy", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { policyJson, currentFlat });
    }

    private static string PolicyKv(string json)
    {
        return (string)RequiredMethod("BuildPolicyKvText", new Type[] { typeof(string) })
            .Invoke(null, new object[] { json });
    }

    private static string PolicyValue(string json, string key)
    {
        return (string)RequiredMethod("ExtractJsonVal", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { json, key });
    }

    private static int Occurrences(string text, string token)
    {
        int count = 0;
        int at = 0;
        while (true)
        {
            at = text.IndexOf(token, at, StringComparison.Ordinal);
            if (at < 0) return count;
            count++;
            at += token.Length;
        }
    }

    private static int KvLineCount(string kv, string prefix)
    {
        int count = 0;
        string[] lines = kv.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
            if (lines[i].StartsWith(prefix, StringComparison.Ordinal)) count++;
        return count;
    }

    private static bool HasKvLine(string kv, string expected)
    {
        string[] lines = kv.Replace("\r\n", "\n").Split('\n');
        for (int i = 0; i < lines.Length; i++)
            if (string.Equals(lines[i], expected, StringComparison.Ordinal)) return true;
        return false;
    }

    private static void AssertSingleCanonicalFields(string flat, string kv)
    {
        string[] flatKeys = new string[] {
            "watermarkRefreshMs", "wmOutline", "wmOutlineWidth", "wmOutlineColorRgb", "wmOutlineAlpha", "fontFamily"
        };
        string[] kvKeys = new string[] {
            "watermark_refresh_ms=", "wm_outline=", "wm_outline_width=", "wm_outline_color_rgb=", "wm_outline_alpha=", "font_family="
        };
        for (int i = 0; i < flatKeys.Length; i++)
            Assert(Occurrences(flat, "\"" + flatKeys[i] + "\"") == 1,
                "canonical flat key is missing or duplicated: " + flatKeys[i]);
        for (int i = 0; i < kvKeys.Length; i++)
            Assert(KvLineCount(kv, kvKeys[i]) == 1,
                "canonical KV key is missing or duplicated: " + kvKeys[i]);
        Assert(Occurrences(flat, "adaptivePerMonitor") == 0 && Occurrences(kv, "adaptivePerMonitor") == 0,
            "forbidden adaptivePerMonitor alias reached canonical output");
        Assert(Occurrences(flat, "fontColor") == 0 && Occurrences(kv, "fontColor") == 0,
            "forbidden fontColor alias reached canonical output");
    }

    private static void AssertPolicyValue(string flat, string key, string expected)
    {
        string actual = PolicyValue(flat, key);
        Assert(actual == expected, key + " expected " + expected + " but was " + actual);
    }

    private static void WriteStaticField(string name, object value)
    {
        FieldInfo field = ServerType.GetField(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (field == null) throw new MissingFieldException(ServerType.FullName, name);
        field.SetValue(null, value);
    }

    private static void Schema_LegacyPolicyReceivesOnlyApprovedDefaults()
    {
        string flat = FlatPolicy("{}", "{}");
        AssertPolicyValue(flat, "watermarkRefreshMs", "1000");
        AssertPolicyValue(flat, "wmOutline", "false");
        AssertPolicyValue(flat, "wmOutlineWidth", "0");
        AssertPolicyValue(flat, "wmOutlineColorRgb", "");
        AssertPolicyValue(flat, "wmOutlineAlpha", "0");
        AssertPolicyValue(flat, "fontFamily", "Microsoft YaHei");
        AssertSingleCanonicalFields(flat, PolicyKv(flat));
        Pass("Schema_LegacyPolicyReceivesOnlyApprovedDefaults");
    }

    private static void Schema_GlobalRangesAndWhitespaceAreCanonical()
    {
        string low = FlatPolicy("{\"watermarkRefreshMs\":999,\"wmOutlineWidth\":-1,\"wmOutlineAlpha\":-1,\"wmOutlineColorRgb\":\" 1, 2 , 3 \"}", "{}");
        AssertPolicyValue(low, "watermarkRefreshMs", "1000");
        AssertPolicyValue(low, "wmOutlineWidth", "0");
        AssertPolicyValue(low, "wmOutlineAlpha", "0");
        AssertPolicyValue(low, "wmOutlineColorRgb", "1,2,3");
        AssertSingleCanonicalFields(low, PolicyKv(low));

        string high = FlatPolicy("{\"watermarkRefreshMs\":60001,\"wmOutlineWidth\":99,\"wmOutlineAlpha\":999}", "{}");
        AssertPolicyValue(high, "watermarkRefreshMs", "60000");
        AssertPolicyValue(high, "wmOutlineWidth", "8");
        AssertPolicyValue(high, "wmOutlineAlpha", "255");
        AssertSingleCanonicalFields(high, PolicyKv(high));
        Pass("Schema_GlobalRangesAndWhitespaceAreCanonical");
    }

    private static void Schema_MalformedGlobalNewFieldsDefaultIndependently()
    {
        string malformed = FlatPolicy("{\"watermarkRefreshMs\":\"bad\",\"wmOutlineWidth\":\"bad\",\"wmOutlineColorRgb\":\"1.5,2,3\",\"wmOutlineAlpha\":255}", "{}");
        AssertPolicyValue(malformed, "watermarkRefreshMs", "1000");
        AssertPolicyValue(malformed, "wmOutlineWidth", "0");
        AssertPolicyValue(malformed, "wmOutlineColorRgb", "");
        AssertPolicyValue(malformed, "wmOutlineAlpha", "255");
        AssertSingleCanonicalFields(malformed, PolicyKv(malformed));

        string validSurvives = FlatPolicy("{\"watermarkRefreshMs\":5000,\"wmOutlineWidth\":\"bad\",\"wmOutlineColorRgb\":\"256,2,3\",\"wmOutlineAlpha\":255}", "{}");
        AssertPolicyValue(validSurvives, "watermarkRefreshMs", "5000");
        AssertPolicyValue(validSurvives, "wmOutlineWidth", "0");
        AssertPolicyValue(validSurvives, "wmOutlineColorRgb", "");
        AssertPolicyValue(validSurvives, "wmOutlineAlpha", "255");
        AssertSingleCanonicalFields(validSurvives, PolicyKv(validSurvives));

        string nonFinite = FlatPolicy("{\"watermarkRefreshMs\":\"NaN\",\"wmOutlineWidth\":\"Infinity\",\"wmOutlineAlpha\":\"-Infinity\"}", "{}");
        AssertPolicyValue(nonFinite, "watermarkRefreshMs", "1000");
        AssertPolicyValue(nonFinite, "wmOutlineWidth", "0");
        AssertPolicyValue(nonFinite, "wmOutlineAlpha", "0");
        AssertSingleCanonicalFields(nonFinite, PolicyKv(nonFinite));
        Pass("Schema_MalformedGlobalNewFieldsDefaultIndependently");
    }

    private static void Schema_NestedFieldPrecedesFlatField()
    {
        string flat = FlatPolicy("{\"visibleWatermark\":{\"wmOutlineWidth\":8},\"wmOutlineWidth\":2}", "{}");
        AssertPolicyValue(flat, "wmOutlineWidth", "8");
        AssertSingleCanonicalFields(flat, PolicyKv(flat));
        Pass("Schema_NestedFieldPrecedesFlatField");
    }

    private static void Schema_CustomUnicodeFontRoundTripsVerbatim()
    {
        string original = SchemaUiPoliciesJson;
        const string raw = "{\"id\":\"pol-schema-font\",\"fontSize\":23,\"opacity\":0.2,\"visibleWatermark\":{\"fontFamily\":\"自定义 Contoso Font\",\"wmOutlineColorRgb\":\"\"}}";
        try
        {
            SchemaUiPoliciesJson = "[]";
            SchemaSaveUiPolicy(raw);
            SchemaUiPoliciesJson = "[]";
            RequiredMethod("LoadUiPolicies", Type.EmptyTypes).Invoke(null, null);
            System.Collections.IList loaded = SchemaUiPolicyObjects(SchemaUiPoliciesJson);
            Assert(loaded.Count == 1, "raw custom-font policy did not survive save/reload");
            string reloaded = (string)loaded[0];
            Assert(reloaded == raw, "raw save rewrote custom font, empty color, fontSize, or opacity");
            Assert(Occurrences(reloaded, "\"fontSize\":23") == 1 && Occurrences(reloaded, "\"opacity\":0.2") == 1,
                "legacy fontSize/opacity raw values were migrated");

            string flat = FlatPolicy(reloaded, "{}");
            AssertPolicyValue(flat, "fontFamily", "自定义 Contoso Font");
            AssertPolicyValue(flat, "wmOutlineColorRgb", "");
            AssertPolicyValue(flat, "fontSize", "23");
            AssertPolicyValue(flat, "opacity", "51");
            string kv = PolicyKv(flat);
            Assert(HasKvLine(kv, "font_family=自定义 Contoso Font"), "custom Unicode font did not reach KV verbatim");
            Assert(HasKvLine(kv, "wm_outline_color_rgb="), "empty outline color was not preserved in KV");
            AssertSingleCanonicalFields(flat, kv);
            Pass("Schema_CustomUnicodeFontRoundTripsVerbatim");
        }
        finally { SchemaUiPoliciesJson = original; }
    }

    private static void Schema_ForbiddenAliasesAreIgnored()
    {
        string flat = FlatPolicy("{\"visibleWatermark\":{\"adaptivePerMonitor\":false,\"fontColor\":\"1,2,3\"},\"adaptivePerMonitor\":false,\"fontColor\":\"4,5,6\",\"adaptiveColor\":true,\"colorRgb\":\"9,8,7\",\"watermarkRefreshMs\":5000}", "{}");
        AssertPolicyValue(flat, "adaptiveColor", "true");
        AssertPolicyValue(flat, "colorRgb", "9,8,7");
        AssertPolicyValue(flat, "watermarkRefreshMs", "5000");
        AssertSingleCanonicalFields(flat, PolicyKv(flat));
        Pass("Schema_ForbiddenAliasesAreIgnored");
    }

    private static void Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset()
    {
        object oldCurrent = SchemaReadStaticField("_currentConfigJson");
        object oldJsonBytes = SchemaReadStaticField("_cachedConfigBytes");
        object oldKvBytes = SchemaReadStaticField("_globalKvBytes");
        try
        {
            string flat = FlatPolicy("{\"visibleWatermark\":{\"watermarkRefreshMs\":60000,\"wmOutline\":true,\"wmOutlineWidth\":8,\"wmOutlineColorRgb\":\"\",\"wmOutlineAlpha\":255,\"fontFamily\":\"自定义 Contoso Font\"}}", "{\"wmOutlineColorRgb\":\"9,8,7\",\"fontFamily\":\"Current Font\"}");
            AssertPolicyValue(flat, "watermarkRefreshMs", "60000");
            AssertPolicyValue(flat, "wmOutline", "true");
            AssertPolicyValue(flat, "wmOutlineWidth", "8");
            AssertPolicyValue(flat, "wmOutlineColorRgb", "");
            AssertPolicyValue(flat, "wmOutlineAlpha", "255");
            AssertPolicyValue(flat, "fontFamily", "自定义 Contoso Font");

            WriteStaticField("_currentConfigJson", flat);
            RequiredMethod("RebuildResponseCache", Type.EmptyTypes).Invoke(null, null);
            string cachedJson = Encoding.UTF8.GetString((byte[])SchemaReadStaticField("_cachedConfigBytes"));
            string cachedKv = Encoding.UTF8.GetString((byte[])SchemaReadStaticField("_globalKvBytes"));
            Assert(HasKvLine(cachedKv, "watermark_refresh_ms=60000"), "cached KV refresh missing");
            Assert(HasKvLine(cachedKv, "wm_outline=1"), "cached KV outline flag missing");
            Assert(HasKvLine(cachedKv, "wm_outline_width=8"), "cached KV outline width missing");
            Assert(HasKvLine(cachedKv, "wm_outline_alpha=255"), "cached KV outline alpha missing");
            Assert(HasKvLine(cachedKv, "font_family=自定义 Contoso Font"), "cached KV font missing");
            Assert(HasKvLine(cachedKv, "wm_outline_color_rgb="), "explicit empty outline reset missing from cached KV");
            AssertSingleCanonicalFields(cachedJson, cachedKv);
            Pass("Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset");
        }
        finally
        {
            WriteStaticField("_currentConfigJson", oldCurrent);
            WriteStaticField("_cachedConfigBytes", oldJsonBytes);
            WriteStaticField("_globalKvBytes", oldKvBytes);
        }
    }

    public static void Main(string[] args)
    {
        string root = args.Length > 0 ? args[0] : Path.Combine(Path.GetTempPath(), "netguard-evidence-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Run(delegate { Schema_LegacyPolicyReceivesOnlyApprovedDefaults(); });
        Run(delegate { Schema_GlobalRangesAndWhitespaceAreCanonical(); });
        Run(delegate { Schema_MalformedGlobalNewFieldsDefaultIndependently(); });
        Run(delegate { Schema_NestedFieldPrecedesFlatField(); });
        Run(delegate { Schema_CustomUnicodeFontRoundTripsVerbatim(); });
        Run(delegate { Schema_ForbiddenAliasesAreIgnored(); });
        Run(delegate { Schema_KvEmitsAllFieldsAndExplicitEmptyOutlineReset(); });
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
