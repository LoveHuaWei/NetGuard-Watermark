// v3.2 组织架构测试: CSV 导入 / 复合标签派生 / 层级部门定向匹配。
// 与 TargetedDispatchTests 相同的反射模式访问 NetGuard.Server.Program 私有静态成员。

using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using NetGuard.Server;

internal static class OrgPolicyTests
{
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

    private static object NewRule(string id, string scope, string flat)
    {
        Type type = ServerType.GetNestedType("SelectionScopeRule", BindingFlags.NonPublic);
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
        return (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(
            ServerType.GetNestedType("SelectionScopeRule", BindingFlags.NonPublic)));
    }

    private static object NewTargeted(string id, string name, string scope, string flat, int rev)
    {
        Type type = ServerType.GetNestedType("TargetedPolicy", BindingFlags.NonPublic);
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
        return (IList)Activator.CreateInstance(typeof(List<>).MakeGenericType(
            ServerType.GetNestedType("TargetedPolicy", BindingFlags.NonPublic)));
    }

    private static object MakeIdentity(string deviceId, string hostname, string username, string reportedIp, string remoteIp)
    {
        return Method("MakeEndpointIdentity", new Type[] {
            typeof(string), typeof(string), typeof(string), typeof(string), typeof(string)
        }).Invoke(null, new object[] { deviceId, hostname, username, reportedIp, remoteIp });
    }

    private static object ResolveFor(object identity)
    {
        return Method("ResolveTargetedPolicy", new Type[] {
            ServerType.GetNestedType("EndpointIdentity", BindingFlags.NonPublic)
        }).Invoke(null, new object[] { identity });
    }

    private static string ImportCsv(string csv, out int departments, out int groups, out int members)
    {
        object[] args = new object[] { csv, 0, 0, 0 };
        string err = (string)Method("ImportOrgCsv", new Type[] {
            typeof(string), typeof(int).MakeByRefType(), typeof(int).MakeByRefType(), typeof(int).MakeByRefType()
        }).Invoke(null, args);
        departments = (int)args[1];
        groups = (int)args[2];
        members = (int)args[3];
        return err;
    }

    private static string OrgTagFor(string username)
    {
        return (string)Method("OrgTagFor", new Type[] { typeof(string) })
            .Invoke(null, new object[] { username });
    }

    private static string ApplyOrgTag(string username, string deviceId)
    {
        return (string)Method("ApplyOrgTag", new Type[] { typeof(string), typeof(string) })
            .Invoke(null, new object[] { username, deviceId });
    }

    private static void Expect(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    internal static void Register(List<EvidenceServerTests.TestEntry> tests)
    {
        tests.Add(new EvidenceServerTests.TestEntry("Org_ImportValidCsvCountsAndDerivesTag", "Org", Org_ImportValidCsvCountsAndDerivesTag));
        tests.Add(new EvidenceServerTests.TestEntry("Org_ImportRejectsInvalidRows", "Org", Org_ImportRejectsInvalidRows));
        tests.Add(new EvidenceServerTests.TestEntry("Org_UnknownUsernameHasNoTag", "Org", Org_UnknownUsernameHasNoTag));
        tests.Add(new EvidenceServerTests.TestEntry("Org_HierarchicalDeptPolicyMatching", "Org", Org_HierarchicalDeptPolicyMatching));
        tests.Add(new EvidenceServerTests.TestEntry("Org_ImportPersistsStateFile", "Org", Org_ImportPersistsStateFile));
    }

    private static object SaveTargeted()
    {
        return ReadField("_targetedPolicies");
    }

    private static void RestoreTargeted(object saved)
    {
        WriteField("_targetedPolicies", saved);
        // 组织名单用产品自身的 ClearOrgState 清空 (类型安全), 并复位加载标记
        Method("ClearOrgState", new Type[0]).Invoke(null, null);
    }

    private static void Org_ImportValidCsvCountsAndDerivesTag()
    {
        string csv = "部门,小组,用户名\n研发部,一组,zhang.san\n研发部,二组,li.si\n市场部,一组,wang.wu\n";
        int deps, grps, mems;
        string err = ImportCsv(csv, out deps, out grps, out mems);
        Expect(err == null, "valid csv returned error: " + err);
        Expect(deps == 2, "departments expected 2, got " + deps);
        Expect(grps == 3, "groups expected 3, got " + grps);
        Expect(mems == 3, "members expected 3, got " + mems);
        Expect(OrgTagFor("zhang.san") == "研发部/一组", "composite tag wrong: " + OrgTagFor("zhang.san"));
        Expect(OrgTagFor("li.si") == "研发部/二组", "composite tag wrong for group 2");
        Expect(OrgTagFor("nobody") == "", "unknown username must have no tag");
        EvidenceServerTests.Pass("Org_ImportValidCsvCountsAndDerivesTag");
    }

    private static void Org_ImportRejectsInvalidRows()
    {
        int d, g, m;
        string e1 = ImportCsv("部门,小组,用户名\n研发部,一组,a\n研发部,一组,a\n", out d, out g, out m);
        Expect(e1 != null && e1.Contains("重复"), "duplicate username must be rejected: " + e1);
        string e2 = ImportCsv("研发部,一组\n", out d, out g, out m);
        Expect(e2 != null && e2.Contains("三列"), "two-column row must be rejected: " + e2);
        string e3 = ImportCsv("研发部/一组,一组,a\n", out d, out g, out m);
        Expect(e3 != null && e3.Contains("部门名非法"), "slash in dept must be rejected: " + e3);
        string e4 = ImportCsv("", out d, out g, out m);
        Expect(e4 == "empty", "empty csv must report empty");
        // 表头行 (首行 部门,小组,用户名) 被跳过 —— 纯表头 = 没有数据行
        string e5 = ImportCsv("部门,小组,用户名\n", out d, out g, out m);
        Expect(e5 == "没有数据行", "header-only csv must report no rows");
        EvidenceServerTests.Pass("Org_ImportRejectsInvalidRows");
        EnsureEmptyOrg();
    }

    private static void Org_UnknownUsernameHasNoTag()
    {
        EnsureEmptyOrg();
        Expect(OrgTagFor("ghost.user") == "", "unknown username must have no tag");
        Expect((string)ApplyOrgTag("ghost.user", "d-org-x") == "", "apply for unknown username must be no-op");
        // 有名单但用户名不在名单内: 同样零标签
        object[] args = new object[] { "部门,小组,用户名\n研发部,一组,zhang\n", 0, 0, 0 };
        Method("ImportOrgCsv", new Type[] {
            typeof(string), typeof(int).MakeByRefType(), typeof(int).MakeByRefType(), typeof(int).MakeByRefType()
        }).Invoke(null, args);
        Expect(OrgTagFor("other.user") == "", "unlisted username must have no tag");
        Expect((string)ApplyOrgTag("other.user", "d-org-y") == "", "unlisted username apply must be no-op");
        EvidenceServerTests.Pass("Org_UnknownUsernameHasNoTag");
    }

    private static void EnsureEmptyOrg()
    {
        Method("ClearOrgState", new Type[0]).Invoke(null, null);
    }

    private static void Org_HierarchicalDeptPolicyMatching()
    {
        EnsureEmptyOrg();
        object savedPolicies = SaveTargeted();
        try
        {
            object[] args = new object[] { "部门,小组,用户名\n研发部,一组,zhang\n", 0, 0, 0 };
            Method("ImportOrgCsv", new Type[] {
                typeof(string), typeof(int).MakeByRefType(), typeof(int).MakeByRefType(), typeof(int).MakeByRefType()
            }).Invoke(null, args);

            // 心跳路径: ApplyOrgTag 为设备设置复合部门标签
            string tag = ApplyOrgTag("zhang", "d-org-1");
            Expect(tag == "研发部/一组", "apply tag wrong: " + tag);
            string stored = (string)Method("LookupDeptTag", new Type[] { typeof(string) })
                .Invoke(null, new object[] { "d-org-1" });
            Expect(stored == "研发部/一组", "dept tag store wrong: " + stored);

            object identity = MakeIdentity("d-org-1", "PC-RD-1", "zhang", "10.0.0.5", "10.0.0.5");
            IList rules = TargetedList();
            rules.Add(NewTargeted("pol-group", "pol-group", "dept:研发部/一组", "{\"fontSize\":31}", 1));
            rules.Add(NewTargeted("pol-dept", "pol-dept", "dept:研发部", "{\"fontSize\":32}", 2));
            rules.Add(NewTargeted("pol-other", "pol-other", "dept:研发部/二组", "{\"fontSize\":33}", 3));
            WriteField("_targetedPolicies", rules);

            // 第 3.5 轮: 精确小组令牌优先
            object hit = ResolveFor(identity);
            Expect(hit != null, "expected a targeted policy hit");
            string hitId = (string)hit.GetType().GetField("Id").GetValue(hit);
            Expect(hitId == "pol-group", "group-exact policy must win, got " + hitId);

            // 去掉小组精确策略 -> 第 3.6 轮层级匹配命中部门策略
            IList deptOnly = TargetedList();
            deptOnly.Add(NewTargeted("pol-dept", "pol-dept", "dept:研发部", "{\"fontSize\":32}", 2));
            deptOnly.Add(NewTargeted("pol-other", "pol-other", "dept:研发部/二组", "{\"fontSize\":33}", 3));
            WriteField("_targetedPolicies", deptOnly);
            object hit2 = ResolveFor(identity);
            Expect(hit2 != null, "expected dept-level hit");
            string hit2Id = (string)hit2.GetType().GetField("Id").GetValue(hit2);
            Expect(hit2Id == "pol-dept", "dept-level policy must match hierarchy, got " + hit2Id);

            // 其他小组的策略不得命中
            IList otherOnly = TargetedList();
            otherOnly.Add(NewTargeted("pol-other", "pol-other", "dept:研发部/二组", "{\"fontSize\":33}", 3));
            WriteField("_targetedPolicies", otherOnly);
            object hit3 = ResolveFor(identity);
            Expect(hit3 == null, "other group policy must not match");
        }
        finally
        {
            RestoreTargeted(savedPolicies);
            // 清掉测试期间写入的部门标签
            WriteField("_deptTags", new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        }
        EvidenceServerTests.Pass("Org_HierarchicalDeptPolicyMatching");
    }

    private static void Org_ImportPersistsStateFile()
    {
        EnsureEmptyOrg();
        object[] args = new object[] { "部门,小组,用户名\n市场部,一组,wang\n", 0, 0, 0 };
        Method("ImportOrgCsv", new Type[] {
            typeof(string), typeof(int).MakeByRefType(), typeof(int).MakeByRefType(), typeof(int).MakeByRefType()
        }).Invoke(null, args);
        string statePath = (string)Method("DataPath", new Type[] { typeof(string) })
            .Invoke(null, new object[] { "watermark_org.json" });
        Expect(File.Exists(statePath), "org state file must be written");
        string text = File.ReadAllText(statePath, Encoding.UTF8);
        Expect(text.Contains("wang") && text.Contains("市场部"), "org state content wrong");
        Expect(text.Contains("\"members\":[{"), "org state must use members array shape");
        EvidenceServerTests.Pass("Org_ImportPersistsStateFile");
    }
}
