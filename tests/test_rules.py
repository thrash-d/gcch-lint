import json
import subprocess
import sys
from pathlib import Path

from gcch_lint.cli import main
from gcch_lint.rules import fix_text, scan_text


def ids(findings):
    return [f.rule_id for f in findings]


def test_graph_and_login_hosts():
    text = 'Invoke-RestMethod "https://graph.microsoft.com/v1.0/users"\n$auth = "https://login.microsoftonline.com/$tid"\n'
    findings = scan_text(text, "a.ps1", "usgov")
    assert ids(findings) == ["GL001", "GL002"]
    assert findings[0].fix == "graph.microsoft.us"


def test_dod_graph_host():
    findings = scan_text("https://graph.microsoft.com/v1.0/me", "a.py", "usgovdod")
    assert findings[0].fix == "dod-graph.microsoft.us"


def test_already_gov_hosts_are_clean():
    text = "graph.microsoft.us login.microsoftonline.us contoso.sharepoint.us api.security.microsoft.us"
    assert scan_text(text, "a.py", "usgov") == []


def test_suffix_hosts_keep_the_tenant_part():
    findings = scan_text("https://contoso-admin.sharepoint.com", "a.ps1", "usgov")
    assert findings[0].fix == "contoso-admin.sharepoint.us"
    assert scan_text("see sharepoint.com", "a.md", "usgov") == []


def test_defender_api_is_not_confused_with_portal():
    findings = scan_text("https://api.security.microsoft.com/api/incidents", "a.py", "usgov")
    assert ids(findings) == ["GL022"]


def test_no_fix_when_there_is_no_safe_swap():
    findings = scan_text("https://outlook.office365.com/EWS/Exchange.asmx", "a.cs", "usgovdod")
    assert findings[0].fix is None


def test_ignore_comment():
    assert scan_text("$u = 'https://graph.microsoft.com' # gcch-lint: ignore", "a.ps1", "usgov") == []


def test_cmdlets_without_cloud():
    text = "Connect-MgGraph -Scopes User.Read.All\nConnect-ExchangeOnline -UserPrincipalName a@b.us\n"
    findings = scan_text(text, "a.ps1", "usgov")
    assert ids(findings) == ["PS001", "PS002"]
    assert "-Environment USGov" in findings[0].message


def test_cmdlets_with_cloud_are_clean():
    text = (
        "Connect-MgGraph -Environment USGov\n"
        "Connect-ExchangeOnline -ExchangeEnvironmentName O365USGovGCCHigh\n"
        "Connect-AzAccount -Environment AzureUSGovernment\n"
        "Connect-MicrosoftTeams -TeamsEnvironmentName TeamsGCCH\n"
    )
    assert scan_text(text, "a.ps1", "usgov") == []


def test_backtick_continuation_and_splatting():
    text = "Connect-MgGraph -ClientId $id `\n    -Environment USGov\nConnect-AzAccount @params\n"
    assert scan_text(text, "a.ps1", "usgov") == []


def test_cmdlet_rules_only_apply_to_powershell():
    assert scan_text("Connect-MgGraph", "notes.md", "usgov") == []


def test_cmdlet_in_comment_is_ignored():
    assert scan_text("# run Connect-MgGraph first", "a.ps1", "usgov") == []


def test_fix_text_rewrites_and_keeps_line_endings():
    text = "a = 'https://graph.microsoft.com'\r\nb = 'https://contoso.sharepoint.com'\r\n"
    new_text, count = fix_text(text, "usgov")
    assert count == 2
    assert new_text == "a = 'https://graph.microsoft.us'\r\nb = 'https://contoso.sharepoint.us'\r\n"


def test_fix_skips_hosts_without_replacement():
    new_text, count = fix_text("https://graph.windows.net", "usgov")
    assert count == 0 and new_text == "https://graph.windows.net"


def test_cli_exit_codes_and_sarif(tmp_path: Path, capsys):
    clean = tmp_path / "clean.ps1"
    clean.write_text("Connect-MgGraph -Environment USGov\n", encoding="utf-8")
    assert main([str(clean)]) == 0

    dirty = tmp_path / "dirty.ps1"
    dirty.write_text("Invoke-RestMethod https://graph.microsoft.com/v1.0/me\n", encoding="utf-8")
    capsys.readouterr()
    assert main([str(dirty), "--format", "sarif"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["results"][0]["ruleId"] == "GL001"


def test_cli_fix_in_place(tmp_path: Path):
    script = tmp_path / "s.py"
    script.write_text("URL = 'https://graph.microsoft.com/v1.0/me'\n", encoding="utf-8")
    assert main([str(tmp_path), "--fix"]) == 0
    assert "graph.microsoft.us" in script.read_text(encoding="utf-8")


def test_module_runs_as_script(tmp_path: Path):
    result = subprocess.run([sys.executable, "-m", "gcch_lint", "--version"], capture_output=True, text=True, check=True)
    assert "gcch-lint" in result.stdout
