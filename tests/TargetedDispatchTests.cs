using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;

internal static class TargetedDispatchTests
{
    private static int _passed;
    private static int _failed;
    private static Type ServerType { get { return typeof(NetGuard.Server.Program); } }
    private const BindingFlags StaticFlags = BindingFlags.NonPublic | BindingFlags.Static;

    private static MethodInfo Method(string name, Type[] signature)
    {
        MethodInfo method = ServerType.GetMethod(name, StaticFlags, null, signature, null);
        if (method == null) throw new MissingMethodException(ServerType.FullName, name);
        return method;
    }

    private static object ReadField(string name)
    {
        FieldInfo field = ServerType.GetField(name, StaticFlags);
        if (field == null) throw new MissingFieldException(ServerType.FullName, name);
        return field.GetValue(null);
    }

    private static void WriteField(string name, object value)
    {
        FieldInfo field = ServerType.GetField(name, StaticFlags);
        if (field == null) throw new MissingFieldException(ServerType.FullName, name);
        field.SetValue(null, value);
    }

    private static Type Nested(string name)
    {
        Type type = ServerType.GetNestedType(name, BindingFlags.NonPublic);
        if (type == null) throw new MissingMemberException(ServerType.FullName, name);
        return type;
    }

    private static object NewRule(string id, string scope, string flat)
    {
        Type type = Nested("SelectionScopeRule");
        object rule = Activator.CreateInstance(type, true);
        type.GetField("Id").SetValue(rule, id);
        type.GetField("Name").SetValue(rule, id + " name");
        type.GetField("Scope").SetValue(rule, scope);
        type.GetField("ScopeArr").SetValue(rule, Method("ParseScope", new Type[] { typeof(string) })
            .Invoke(null, new object[] { scope }));
        type.GetField("FlatJson").SetValue(rule, flat);
        return rule;
    }

    private static IList NewRuleList()
    {
        return (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(Nested("SelectionScopeRule")));
    }

    private static object Compose(IList rules, string policyId, IList<string> ids,
        string mode, bool steal, string newName, string newFlat)
    {
        MethodInfo compose = Method("ComposeSelectionScopes", new Type[] {
            typeof(List<>).MakeGenericType(Nested("SelectionScopeRule")), typeof(string),
            typeof(IList<string>), typeof(string), typeof(bool), typeof(string), typeof(string)
        });
        return compose.Invoke(null, new object[] { rules, policyId, ids, mode, steal, newName, newFlat });
    }

    private static object Member(object value, string name)
    {
        if (value == null) throw new Exception("cannot read " + name + " from null");
        FieldInfo field = value.GetType().GetField(name);
        if (field == null) throw new MissingFieldException(value.GetType().FullName, name);
        return field.GetValue(value);
    }

    private static string TextMember(object value, string name)
    {
        object member = Member(value, name);
        if (member is byte[]) return Encoding.UTF8.GetString((byte[])member);
        return member == null ? null : Convert.ToString(member);
    }

    private static string[] ScopeOf(object rule)
    {
        return (string[])Method("ParseScope", new Type[] { typeof(string) })
            .Invoke(null, new object[] { TextMember(rule, "Scope") });
    }

    private static bool HasToken(object rule, string token)
    {
        return Array.IndexOf(ScopeOf(rule), token) >= 0;
    }

    private static string Dispatch(string body, out int status)
    {
        object[] args = new object[] { body, "dispatch-test-admin", 0 };
        string json = (string)Method("HandleTargetedDispatch", new Type[] {
            typeof(string), typeof(string), typeof(int).MakeByRefType()
        }).Invoke(null, args);
        status = (int)args[2];
        return json;
    }

    private static object NewTargeted(string id, string name, string scope, string flat, int rev)
    {
        Type type = Nested("TargetedPolicy");
        object policy = Activator.CreateInstance(type, true);
        type.GetField("Id").SetValue(policy, id);
        type.GetField("Name").SetValue(policy, name);
        type.GetField("Scope").SetValue(policy, scope);
        type.GetField("ScopeArr").SetValue(policy, Method("ParseScope", new Type[] { typeof(string) })
            .Invoke(null, new object[] { scope }));
        type.GetField("FlatJson").SetValue(policy, flat);
        type.GetField("Rev").SetValue(policy, rev);
        type.GetField("Hash").SetValue(policy, "old-hash");
        type.GetField("UpdatedAt").SetValue(policy, "old-time");
        return policy;
    }

    private static IList TargetedList()
    {
        return (IList)ReadField("_targetedPolicies");
    }

    private static void ResetState()
    {
        const string global = "{\"dept\":\"global\",\"template\":\"{username}\",\"fontSize\":20,\"opacity\":100,\"screenshotPolicy\":\"audit\",\"watermarkEnabled\":true}";
        WriteField("_currentConfigJson", global);
        WriteField("_policyRev", 10);
        WriteField("_policyHash", NetGuard.Server.Program.ComputePolicyHash(global));
        WriteField("_policyUpdatedAt", "2026-12-14 00:00:00");
        WriteField("_watchPolicyPublisher", null);
        WriteField("_uiPoliciesJson", "[" +
            "{\"id\":\"pol-a\",\"name\":\"Alpha\",\"visibleWatermark\":{\"fontSize\":31}}," +
            "{\"id\":\"pol-b\",\"name\":\"Beta\",\"visibleWatermark\":{\"fontSize\":32}}," +
            "{\"id\":\"pol-c\",\"name\":\"Gamma\",\"visibleWatermark\":{\"fontSize\":33}}]" );
        IList rules = (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(Nested("TargetedPolicy")));
        rules.Add(NewTargeted("pol-a", "Alpha", "dept:finance\nPC-OLD", "{\"fontSize\":31}", 4));
        rules.Add(NewTargeted("pol-b", "Beta", "PC-B\nhost:lab-", "{\"fontSize\":32}", 5));
        rules.Add(NewTargeted("pol-c", "Gamma", "ip:10.20.", "{\"fontSize\":33}", 6));
        WriteField("_targetedPolicies", rules);
        Method("RebuildResponseCache", Type.EmptyTypes).Invoke(null, null);
        string root = Environment.GetEnvironmentVariable("NG_DATA_ROOT");
        string[] names = new string[] { "watermark_policies.json", "watermark_policy_ui.json", "watermark_policy_history.jsonl", "policy_state.json" };
        for (int i = 0; i < names.Length; i++)
        {
            string path = Path.Combine(root, names[i]);
            if (File.Exists(path)) File.Delete(path);
        }
    }

    private static void ComposeMergesWithoutMutatingInput()
    {
        ResetState();
        IList rules = NewRuleList();
        object target = NewRule("pol-a", "dept:finance\nPC-OLD", "{\"fontSize\":31}");
        object other = NewRule("pol-b", "PC-B\nhost:lab-", "{\"fontSize\":32}");
        rules.Add(target); rules.Add(other);
        object plan = Compose(rules, "pol-a", new List<string> { " PC-NEW ", "pc-new", "PC-OLD" },
            "assign", false, null, null);
        Assert(Member(plan, "Error") == null, "valid merge returned an error");
        IList planned = (IList)Member(plan, "Rules");
        Assert(HasToken(planned[0], "dept:finance") && HasToken(planned[0], "pc-old") && HasToken(planned[0], "pc-new"),
            "merge did not preserve legacy tokens and accumulate exact deviceIds");
        Assert(TextMember(planned[0], "FlatJson") == "{\"fontSize\":31}", "compose changed sparse FlatJson");
        Assert(TextMember(target, "Scope") == "dept:finance\nPC-OLD" && TextMember(other, "Scope") == "PC-B\nhost:lab-",
            "compose mutated its input rules");
        Assert((int)Member(plan, "Count") == 2 && (int)Member(plan, "ScopeCount") == 3,
            "deduplicated selection or scope count is wrong");
        Pass("ComposeMergesWithoutMutatingInput");
    }

    private static void ConflictIsAtomicAndStealMovesExactlyOnce()
    {
        ResetState();
        int before = (int)ReadField("_policyRev");
        string conflict = Dispatch("{\"policyId\":\"pol-a\",\"deviceIds\":[\"PC-B\"],\"mode\":\"assign\"}", out int status);
        Assert(status == 409 && conflict.Contains("\"error\":\"conflict\"") && conflict.Contains("\"ruleId\":\"pol-b\""),
            "steal=false did not return a detailed 409 conflict: " + conflict);
        Assert((int)ReadField("_policyRev") == before && TextMember(TargetedList()[0], "Scope") == "dept:finance\nPC-OLD" &&
            TextMember(TargetedList()[1], "Scope") == "PC-B\nhost:lab-", "conflict mutated state");
        Assert(!File.Exists(Path.Combine(Environment.GetEnvironmentVariable("NG_DATA_ROOT"), "watermark_policies.json")),
            "conflict wrote the targeted policy file");

        string ok = Dispatch("{\"policyId\":\"pol-a\",\"deviceIds\":[\"PC-B\"],\"mode\":\"assign\",\"steal\":true}", out status);
        Assert(status == 200 && ok.Contains("\"success\":true") && ok.Contains("\"ruleId\":\"pol-b\"") && ok.Contains("\"rev\":11"),
            "steal response is incomplete: " + ok);
        IList rules = TargetedList();
        Assert((int)ReadField("_policyRev") == before + 1, "one batch did not bump rev exactly once");
        Assert(TextMember(rules[0], "Id") == "pol-a" && TextMember(rules[1], "Id") == "pol-b" && TextMember(rules[2], "Id") == "pol-c",
            "batch reordered targeted rules");
        Assert(HasToken(rules[0], "pc-b") && !HasToken(rules[1], "pc-b") && HasToken(rules[1], "host:lab-"),
            "steal did not preserve one-device/one-rule membership or legacy tokens");
        Assert((int)Member(rules[0], "Rev") == 11 && (int)Member(rules[1], "Rev") == 11 && (int)Member(rules[2], "Rev") == 6,
            "affected rules did not share the new rev or an unaffected rule was changed");
        Assert(TextMember(rules[0], "FlatJson") == "{\"fontSize\":31}" && TextMember(rules[1], "FlatJson") == "{\"fontSize\":32}",
            "batch froze or reprojected sparse overrides");
        Assert(TextMember(rules[0], "FlatBytes").Contains("\"policyRev\":11") && TextMember(rules[1], "KvBytes").Contains("policy_rev=11"),
            "heartbeat/KV effective bytes were not rebuilt");
        string history = File.ReadAllText(Path.Combine(Environment.GetEnvironmentVariable("NG_DATA_ROOT"), "watermark_policy_history.jsonl"));
        Assert(history.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries).Length == 1 && history.Contains("pc-b"),
            "batch did not append exactly one history row with the new scope");
        Pass("ConflictIsAtomicAndStealMovesExactlyOnce");
    }

    private static void NewRuleAndUnassignPreserveDefaultsAndUiOriginal()
    {
        ResetState();
        IList existing = TargetedList();
        existing.RemoveAt(0);
        string originalUi = (string)ReadField("_uiPoliciesJson");
        string created = Dispatch("{\"policyId\":\"pol-a\",\"deviceIds\":[\"PC-X\"],\"mode\":\"assign\",\"steal\":false}", out int status);
        Assert(status == 200 && created.Contains("\"scopeCount\":1"), "saved policy could not create its one targeted rule: " + created);
        IList rules = TargetedList();
        Assert(rules.Count == 3 && TextMember(rules[2], "Id") == "pol-a" && TextMember(rules[2], "FlatJson").Contains("fontSize"),
            "new rule was not appended safely from its saved policy");
        Assert((string)ReadField("_uiPoliciesJson") == originalUi &&
            !File.Exists(Path.Combine(Environment.GetEnvironmentVariable("NG_DATA_ROOT"), "watermark_policy_ui.json")),
            "selection dispatch wrote the UI policy originals");

        string unassigned = Dispatch("{\"deviceIds\":[\"PC-X\",\"PC-B\"],\"mode\":\"unassign\"}", out status);
        Assert(status == 200 && unassigned.Contains("\"success\":true"), "unassign failed: " + unassigned);
        Assert(!HasToken(rules[2], "pc-x") && !HasToken(rules[0], "pc-b") && HasToken(rules[0], "host:lab-") && HasToken(rules[1], "ip:10.20."),
            "unassign removed group defaults or left an exact deviceId behind");
        Pass("NewRuleAndUnassignPreserveDefaultsAndUiOriginal");
    }

    private static void InvalidIdsAndLimitsFailClosed()
    {
        ResetState();
        IList rules = NewRuleList();
        rules.Add(NewRule("pol-a", "dept:keep", "{}"));
        List<string> invalid = new List<string> { "", "bad id", "host:pc", "bad|id", "bad,id", "bad;id", "bad\nid", new string('x', 129) };
        object plan = Compose(rules, "pol-a", invalid, "assign", false, null, null);
        Assert(Convert.ToString(Member(plan, "Error")) == "invalid_device_id" && ((IList)Member(plan, "InvalidDeviceIds")).Count == invalid.Count,
            "invalid deviceIds were not individually rejected and reported");
        Assert(TextMember(rules[0], "Scope") == "dept:keep", "invalid ids changed the source scope");

        List<string> tooMany = new List<string>();
        for (int i = 0; i < 1001; i++) tooMany.Add("pc-" + i);
        plan = Compose(rules, "pol-a", tooMany, "assign", false, null, null);
        Assert(Convert.ToString(Member(plan, "Error")) == "selection_too_large", "1001 ids were accepted");

        List<string> accumulated = new List<string>();
        accumulated.Add("dept:keep");
        for (int i = 0; i < 4999; i++) accumulated.Add("pc-" + i);
        IList fullRules = NewRuleList();
        fullRules.Add(NewRule("pol-a", string.Join("\n", accumulated.ToArray()), "{}"));
        plan = Compose(fullRules, "pol-a", new List<string> { "pc-4999" }, "assign", false, null, null);
        Assert(Member(plan, "Error") == null && (int)Member(plan, "ScopeCount") == 5001,
            "5000 exact deviceIds plus a legacy group token should be accepted after repeated batches");
        plan = Compose(fullRules, "pol-a", new List<string> { "pc-4999", "pc-overflow" }, "assign", false, null, null);
        Assert(Convert.ToString(Member(plan, "Error")) == "selection_too_large", "5001 exact deviceIds were accepted");

        IList sixtyFour = NewRuleList();
        for (int i = 0; i < 64; i++) sixtyFour.Add(NewRule("pol-" + i, "pc-" + i, "{}"));
        plan = Compose(sixtyFour, "pol-new", new List<string> { "pc-new" }, "assign", false, "New", "{}");
        Assert(Convert.ToString(Member(plan, "Error")) == "selection_too_large", "65th targeted rule was accepted");
        plan = Compose(sixtyFour, "pol-0", new List<string> { "pc-new" }, "assign", false, null, null);
        Assert(Member(plan, "Error") == null, "existing rule at the 64-rule boundary was rejected");
        Pass("InvalidIdsAndLimitsFailClosed");
    }

    private static void DispatchRouteRemainsAdminOnly()
    {
        ResetState();
        bool isPublic = (bool)Method("IsPublicEndpoint", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { "/api/targeted/dispatch", "POST" });
        bool watchRoute = NetGuard.Server.Program.WatchV1IsHttpRoute("/api/targeted/dispatch", "POST", "");
        Assert(!isPublic && !watchRoute, "dispatch escaped the admin gate or entered the Watch HMAC route table");
        string missing = Dispatch("{\"policyId\":\"missing\",\"deviceIds\":[\"PC-1\"],\"mode\":\"assign\"}", out int status);
        Assert(status == 400 && missing.Contains("policy_not_found"), "unknown saved policy was accepted");
        Pass("DispatchRouteRemainsAdminOnly");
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

    private static void Run(Action test)
    {
        try { test(); }
        catch (Exception ex)
        {
            if (ex is TargetInvocationException && ex.InnerException != null) ex = ex.InnerException;
            _failed++;
            Console.WriteLine("FAIL " + ex.GetType().Name + ": " + ex.Message);
        }
    }

    private static int RunSuite(string root)
    {
        if (root == null) root = Path.Combine(Path.GetTempPath(), "netguard-targeted-dispatch-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        Environment.SetEnvironmentVariable("NG_DATA_ROOT", root);
        Run(ComposeMergesWithoutMutatingInput);
        Run(ConflictIsAtomicAndStealMovesExactlyOnce);
        Run(NewRuleAndUnassignPreserveDefaultsAndUiOriginal);
        Run(InvalidIdsAndLimitsFailClosed);
        Run(DispatchRouteRemainsAdminOnly);
        Console.WriteLine("TARGETED_DISPATCH_TESTS=" + _passed + " FAILURES=" + _failed);
        return _failed == 0 ? 0 : 1;
    }

    public static int Main(string[] args)
    {
        bool dispatch = false;
        string root = null;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--suite" && i + 1 < args.Length && args[i + 1] == "TargetedDispatch") dispatch = true;
            else if (!args[i].StartsWith("-", StringComparison.Ordinal) && (i == 0 || args[i - 1] != "--suite")) root = args[i];
        }
        if (dispatch) return RunSuite(root);
        return EvidenceServerTests.Main(args);
    }
}
