# gcch-lint

Finds commercial Microsoft cloud endpoints and cloud-less `Connect-*` calls in scripts and code that need to run in Microsoft 365 GCC High or DoD.

A script written for commercial Microsoft 365 usually breaks in GCC High because it calls `graph.microsoft.com` instead of `graph.microsoft.us`, or runs `Connect-MgGraph` without `-Environment USGov`. This tool finds those spots and can rewrite the safe ones.

## Install

You need Python 3.10 or later. It has no dependencies.

```sh
pip install .
```

## Use

```sh
gcch-lint path/to/scripts
gcch-lint path/to/scripts --cloud usgovdod
gcch-lint path/to/scripts --fix
gcch-lint path/to/scripts --format sarif > gcch-lint.sarif
```

- `--cloud` picks the target: `usgov` is GCC High (the default) and `usgovdod` is DoD.
- `--fix` rewrites hosts in place when there's a one-to-one replacement. It never touches `Connect-*` calls, because those need a parameter, not a host swap.
- `--format` prints `text`, `json`, or `sarif`. SARIF works with GitHub code scanning.
- The exit code is 1 when anything is found, so it can fail a CI job.

Example output:

```text
src/Get-Users.ps1:12:5: PS001 Connect-MgGraph has no cloud set, so it connects to commercial. Add -Environment USGov
src/Get-Users.ps1:20:31: GL001 Microsoft Graph: commercial host graph.microsoft.com, use graph.microsoft.us
```

## What it checks

Hosts, in every text file it scans:

| Rule | Commercial host | GCC High | DoD |
|---|---|---|---|
| GL001 | graph.microsoft.com | graph.microsoft.us | dod-graph.microsoft.us |
| GL002 | login.microsoftonline.com | login.microsoftonline.us | login.microsoftonline.us |
| GL003 | login.windows.net | login.microsoftonline.us | login.microsoftonline.us |
| GL004 | graph.windows.net | Retired. Move to Microsoft Graph | Same |
| GL010 | outlook.office365.com | outlook.office365.us | Check the docs |
| GL011 | outlook.office.com | outlook.office365.us | Check the docs |
| GL012 | ps.compliance.protection.outlook.com | ps.compliance.protection.office365.us | Check the docs |
| GL013 | manage.office.com | manage.office365.us | manage.protection.apps.mil |
| GL020 | api.securitycenter.microsoft.com | api-gov.securitycenter.microsoft.us | api-gov.securitycenter.microsoft.us |
| GL021 | api.securitycenter.windows.com | api-gov.securitycenter.microsoft.us | api-gov.securitycenter.microsoft.us |
| GL022 | api.security.microsoft.com | api-gov.security.microsoft.us | api-gov.security.microsoft.us |
| GL023 | security.microsoft.com | security.microsoft.us | security.apps.mil |
| GL030 | management.azure.com | management.usgovcloudapi.net | management.usgovcloudapi.net |
| GL031 | portal.azure.com | portal.azure.us | portal.azure.us |
| GL032 | api.loganalytics.io | api.loganalytics.us | api.loganalytics.us |
| GL033 | monitor.azure.com | monitor.azure.us | monitor.azure.us |
| GL034 | *.vault.azure.net | *.vault.usgovcloudapi.net | *.vault.usgovcloudapi.net |
| GL035 | *.blob.core.windows.net | *.blob.core.usgovcloudapi.net | *.blob.core.usgovcloudapi.net |
| GL040 | *.sharepoint.com | *.sharepoint.us | Check the docs |

`Connect-*` calls, in `.ps1`, `.psm1`, and `.psd1` files:

| Rule | Cmdlet | GCC High parameter |
|---|---|---|
| PS001 | Connect-MgGraph | `-Environment USGov` |
| PS002 | Connect-ExchangeOnline | `-ExchangeEnvironmentName O365USGovGCCHigh` |
| PS003 | Connect-IPPSSession | `-ConnectionUri` and `-AzureADAuthorizationEndpointUri` |
| PS004 | Connect-AzAccount | `-Environment AzureUSGovernment` |
| PS005 | Connect-MicrosoftTeams | `-TeamsEnvironmentName TeamsGCCH` |
| PS006 | Connect-PnPOnline | `-AzureEnvironment USGovernmentHigh` |

A call that uses splatting (`@params`) is skipped, because the parameters can't be read without running the script.

Each mapping links to its Microsoft source in [docs/sources.md](docs/sources.md).

## Skip a line

Add `gcch-lint: ignore` anywhere on the line. Use it for lines that list both clouds on purpose, such as a table that maps each cloud to its endpoints.

```powershell
$hosts = @{ Global = 'graph.microsoft.com'; USGov = 'graph.microsoft.us' } # gcch-lint: ignore
```

## Limits

- It reads text. It doesn't follow variables, so a host built from parts, such as `"graph." + $suffix`, isn't found.
- A clean result means no known commercial hosts were found. It doesn't mean the feature exists in GCC High. Some Graph endpoints and features aren't available there at all.
- GCC (moderate) uses the commercial endpoints, so don't run this on GCC code.

## Test

```sh
pip install pytest
python -m pytest
```

## License

MIT
