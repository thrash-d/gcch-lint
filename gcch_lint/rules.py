"""Endpoint and cmdlet rules for the US Government clouds.

Sources for every mapping are listed in docs/sources.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CLOUDS = ("usgov", "usgovdod")


@dataclass(frozen=True)
class HostRule:
    rule_id: str
    host: str
    service: str
    # Replacement host per cloud. None means there's no safe one-to-one swap.
    usgov: str | None
    usgovdod: str | None
    # True when the host appears as a suffix after a tenant or resource name.
    suffix: bool = False

    def replacement(self, cloud: str) -> str | None:
        return self.usgov if cloud == "usgov" else self.usgovdod


HOST_RULES: tuple[HostRule, ...] = (
    HostRule("GL001", "graph.microsoft.com", "Microsoft Graph", "graph.microsoft.us", "dod-graph.microsoft.us"),
    HostRule("GL002", "login.microsoftonline.com", "Entra ID sign-in", "login.microsoftonline.us", "login.microsoftonline.us"),
    HostRule("GL003", "login.windows.net", "Entra ID sign-in (legacy host)", "login.microsoftonline.us", "login.microsoftonline.us"),
    HostRule("GL004", "graph.windows.net", "Azure AD Graph (retired, move to Microsoft Graph)", None, None),
    HostRule("GL010", "outlook.office365.com", "Exchange Online", "outlook.office365.us", None),
    HostRule("GL011", "outlook.office.com", "Exchange Online", "outlook.office365.us", None),
    HostRule(
        "GL012", "ps.compliance.protection.outlook.com", "Security & Compliance PowerShell", "ps.compliance.protection.office365.us", None
    ),
    HostRule("GL013", "manage.office.com", "Office 365 Management Activity API", "manage.office365.us", "manage.protection.apps.mil"),
    HostRule(
        "GL020",
        "api.securitycenter.microsoft.com",
        "Defender for Endpoint API",
        "api-gov.securitycenter.microsoft.us",
        "api-gov.securitycenter.microsoft.us",
    ),
    HostRule(
        "GL021",
        "api.securitycenter.windows.com",
        "Defender for Endpoint API (legacy host)",
        "api-gov.securitycenter.microsoft.us",
        "api-gov.securitycenter.microsoft.us",
    ),
    HostRule("GL022", "api.security.microsoft.com", "Defender XDR API", "api-gov.security.microsoft.us", "api-gov.security.microsoft.us"),
    HostRule("GL023", "security.microsoft.com", "Defender portal", "security.microsoft.us", "security.apps.mil"),
    HostRule("GL030", "management.azure.com", "Azure Resource Manager", "management.usgovcloudapi.net", "management.usgovcloudapi.net"),
    HostRule("GL031", "portal.azure.com", "Azure portal", "portal.azure.us", "portal.azure.us"),
    HostRule("GL032", "api.loganalytics.io", "Log Analytics query API", "api.loganalytics.us", "api.loganalytics.us"),
    HostRule("GL033", "monitor.azure.com", "Azure Monitor", "monitor.azure.us", "monitor.azure.us"),
    HostRule("GL034", "vault.azure.net", "Key Vault", "vault.usgovcloudapi.net", "vault.usgovcloudapi.net", suffix=True),
    HostRule("GL035", "blob.core.windows.net", "Blob storage", "blob.core.usgovcloudapi.net", "blob.core.usgovcloudapi.net", suffix=True),
    HostRule("GL040", "sharepoint.com", "SharePoint Online", "sharepoint.us", None, suffix=True),
)

# A host match must not be part of a longer name on either side, except the
# leading label of suffix rules such as contoso.sharepoint.com.
_HOST_PATTERNS = {
    rule.rule_id: re.compile(
        (r"(?<![\w-])((?:[\w-]+\.)*)" if rule.suffix else r"(?<![\w.-])()") + re.escape(rule.host) + r"(?![\w-])",
        re.IGNORECASE,
    )
    for rule in HOST_RULES
}


@dataclass(frozen=True)
class CmdletRule:
    rule_id: str
    cmdlet: str
    # Any of these parameters means the connection already names a cloud.
    params: tuple[str, ...]
    usgov: str
    usgovdod: str

    def suggestion(self, cloud: str) -> str:
        return self.usgov if cloud == "usgov" else self.usgovdod


CMDLET_RULES: tuple[CmdletRule, ...] = (
    CmdletRule(
        "PS001", "Connect-MgGraph", ("-Environment", "-EnvironmentName", "-NationalCloud"), "-Environment USGov", "-Environment USGovDoD"
    ),
    CmdletRule(
        "PS002",
        "Connect-ExchangeOnline",
        ("-ExchangeEnvironmentName", "-ConnectionUri"),
        "-ExchangeEnvironmentName O365USGovGCCHigh",
        "-ExchangeEnvironmentName O365USGovDoD",
    ),
    CmdletRule(
        "PS003",
        "Connect-IPPSSession",
        ("-ConnectionUri",),
        "-ConnectionUri https://ps.compliance.protection.office365.us/powershell-liveid/ "
        "-AzureADAuthorizationEndpointUri https://login.microsoftonline.us/organizations",
        "-ConnectionUri <DoD URI from Microsoft docs> -AzureADAuthorizationEndpointUri https://login.microsoftonline.us/organizations",
    ),
    CmdletRule(
        "PS004",
        "Connect-AzAccount",
        ("-Environment", "-EnvironmentName"),
        "-Environment AzureUSGovernment",
        "-Environment AzureUSGovernment",
    ),
    CmdletRule(
        "PS005", "Connect-MicrosoftTeams", ("-TeamsEnvironmentName",), "-TeamsEnvironmentName TeamsGCCH", "-TeamsEnvironmentName TeamsDOD"
    ),
    CmdletRule(
        "PS006", "Connect-PnPOnline", ("-AzureEnvironment",), "-AzureEnvironment USGovernmentHigh", "-AzureEnvironment USGovernmentDoD"
    ),
)

_CMDLET_PATTERNS = {rule.rule_id: re.compile(r"(?<![\w-])" + re.escape(rule.cmdlet) + r"(?![\w-])", re.IGNORECASE) for rule in CMDLET_RULES}

POWERSHELL_SUFFIXES = (".ps1", ".psm1", ".psd1")


@dataclass
class Finding:
    rule_id: str
    path: str
    line: int
    column: int
    message: str
    fix: str | None = None


def scan_hosts(text: str, path: str, cloud: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if "gcch-lint: ignore" in line:
            continue
        for rule in HOST_RULES:
            for match in _HOST_PATTERNS[rule.rule_id].finditer(line):
                prefix = match.group(1)
                if rule.suffix and not prefix:
                    continue
                new_host = rule.replacement(cloud)
                fix = prefix + new_host if new_host else None
                hint = f"use {fix}" if fix else "no one-to-one replacement, check the docs"
                findings.append(
                    Finding(
                        rule.rule_id,
                        path,
                        line_no,
                        match.start() + 1,
                        f"{rule.service}: commercial host {match.group(0)}, {hint}",
                        fix,
                    )
                )
    return findings


def _logical_lines(text: str):
    """Yield (first line number, joined text), joining backtick-continued PowerShell lines."""
    buffer: list[str] = []
    start = 1
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = line_no
        stripped = line.rstrip()
        if stripped.endswith("`"):
            buffer.append(stripped[:-1])
            continue
        buffer.append(line)
        yield start, " ".join(buffer)
        buffer = []
    if buffer:
        yield start, " ".join(buffer)


def scan_cmdlets(text: str, path: str, cloud: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in _logical_lines(text):
        code = line.split("#", 1)[0]
        if "gcch-lint: ignore" in line:
            continue
        for rule in CMDLET_RULES:
            match = _CMDLET_PATTERNS[rule.rule_id].search(code)
            if not match:
                continue
            rest = code[match.end() :]
            # Splatted parameters can't be checked statically.
            if re.search(r"(?<![\w])@\w", rest):
                continue
            if any(re.search(re.escape(p) + r"\b", rest, re.IGNORECASE) for p in rule.params):
                continue
            findings.append(
                Finding(
                    rule.rule_id,
                    path,
                    line_no,
                    match.start() + 1,
                    f"{rule.cmdlet} has no cloud set, so it connects to commercial. Add {rule.suggestion(cloud)}",
                )
            )
    return findings


def scan_text(text: str, path: str, cloud: str) -> list[Finding]:
    findings = scan_hosts(text, path, cloud)
    if path.lower().endswith(POWERSHELL_SUFFIXES):
        findings.extend(scan_cmdlets(text, path, cloud))
    findings.sort(key=lambda f: (f.line, f.column))
    return findings


def fix_text(text: str, cloud: str) -> tuple[str, int]:
    """Swap every host that has a one-to-one replacement. Returns the new text and the swap count."""
    count = 0
    out_lines = []
    for line in text.splitlines(keepends=True):
        if "gcch-lint: ignore" in line:
            out_lines.append(line)
            continue
        for rule in HOST_RULES:
            new_host = rule.replacement(cloud)
            if not new_host:
                continue

            def swap(match: re.Match, new_host: str = new_host, rule: HostRule = rule) -> str:
                nonlocal count
                if rule.suffix and not match.group(1):
                    return match.group(0)
                count += 1
                return match.group(1) + new_host

            line = _HOST_PATTERNS[rule.rule_id].sub(swap, line)
        out_lines.append(line)
    return "".join(out_lines), count
