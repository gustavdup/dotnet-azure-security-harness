"""3.3.1 group Y (final review F-06, F-08): two more ways to leave NuGet Audit without data, and the
removed-security-test compare reading custom test attributes and ignoring tests kept only as text."""
import pytest

from harnesslib import guards as G
from harnesslib import scanners as S

# --------------------------------------------------------------------------- F-06


def test_nuget_org_disabled_by_key_without_clear_is_named():
    cfg = """<configuration>
  <packageSources><add key="local" value="./packages" /></packageSources>
  <disabledPackageSources><add key="nuget.org" value="true" /></disabledPackageSources>
</configuration>"""
    out = G.nuget_config_problems({"NuGet.Config": cfg})
    assert len(out) == 1 and "switches nuget.org off" in out[0] and "no vulnerability data" in out[0]


def test_nuget_org_disabled_with_only_a_disabled_section_is_named():
    cfg = '<configuration><disabledPackageSources><add key="nuget.org" value="true" /></disabledPackageSources></configuration>'
    assert G.nuget_config_problems({"nuget.config": cfg})


@pytest.mark.parametrize("cfg", [
    '<configuration><packageSources><add key="local" value="./packages" /></packageSources></configuration>',
    '<configuration><disabledPackageSources><add key="local" value="true" /></disabledPackageSources></configuration>',
    '<configuration><disabledPackageSources><add key="nuget.org" value="false" /></disabledPackageSources></configuration>',
    # nuget.org switched off, but an audit source has the data
    '<configuration><disabledPackageSources><add key="nuget.org" value="true" /></disabledPackageSources>'
    '<auditSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></auditSources></configuration>',
    # nuget.org off by its default key, added again under another key
    '<configuration><packageSources><add key="org2" value="https://api.nuget.org/v3/index.json" /></packageSources>'
    '<disabledPackageSources><add key="nuget.org" value="true" /></disabledPackageSources></configuration>',
])
def test_configs_that_keep_nuget_org_are_not_named(cfg):
    assert G.nuget_config_problems({"NuGet.Config": cfg}) == []


def test_restore_config_file_is_named_in_msbuild_and_rsp_files():
    props = "<Project><PropertyGroup><RestoreConfigFile>build/feeds.xml</RestoreConfigFile></PropertyGroup></Project>"
    out = G.nuget_audit_problems({"Directory.Build.props": props}, set())
    assert len(out) == 1 and "RestoreConfigFile" in out[0] and out[0].startswith("Directory.Build.props:1 ")
    assert G.nuget_audit_problems({"Directory.Build.rsp": "-p:RestoreConfigFile=build/feeds.xml\n"}, set())


# --------------------------------------------------------------------------- F-08


def test_a_custom_fact_attribute_is_a_test():
    src = """
namespace App.SecurityTests;
public class TenantTests
{
    [MultiTenantFact]
    public void tenant_A_cannot_read_tenant_B() { }

    [RetryTheoryAttribute(3)]
    [InlineData(1)]
    public void retried(int x) { }

    [Fact]
    public void plain() { }

    [TestInitialize]
    public void setup() { }

    [TestCaseSource(nameof(Cases))]
    public void not_matched_by_name_alone() { }
}
"""
    assert S.test_names(src) == {"TenantTests.tenant_A_cannot_read_tenant_B", "TenantTests.retried", "TenantTests.plain"}


def test_a_test_kept_only_as_text_in_a_string_does_not_count():
    gutted = '''
public class LoginTests
{
    const string Old = @"[Fact] public void anonymous_call_is_rejected() { Assert.Equal(401, Call()); }";
    const string Older = "[Fact] public void tenant_check() { }";
}
public class Other { [Fact] public void anonymous_call_is_rejected() { } }
'''
    assert S.test_names(gutted) == {"Other.anonymous_call_is_rejected"}


def test_a_removed_custom_attribute_test_is_found():
    base = "public class T { [MultiTenantFact] public void tenant_A_cannot_read_tenant_B() { } }"
    head = "public class T { }"
    assert S.removed_tests(S.test_names(base), S.test_names(head), set()) == ["T.tenant_A_cannot_read_tenant_B"]
