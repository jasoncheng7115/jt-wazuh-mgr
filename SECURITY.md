# Security Policy

[English](SECURITY.md) | [繁體中文](SECURITY-zh-TW.md) | [日本語](SECURITY-ja.md)

## Supported Versions

Only the latest released version of **jt-wazuh-mgr** receives security
updates. Please always run the newest version before reporting an issue.

| Version | Supported          |
|---------|--------------------|
| 1.8.x   | :white_check_mark: |
| < 1.8   | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not open a public GitHub
issue**. Instead, report it privately using GitHub's
[private vulnerability reporting](https://github.com/jasoncheng7115/jt-wazuh-mgr/security/advisories/new)
(Security → Report a vulnerability), or contact the maintainer
[@jasoncheng7115](https://github.com/jasoncheng7115).

Please include:
- A description of the vulnerability and its impact
- Steps to reproduce (proof of concept if possible)
- Affected version(s)
- Any suggested remediation

You can expect an initial response within a few business days. Once the issue is
confirmed, a fix will be prepared and released, and you will be credited in the
release notes unless you prefer to remain anonymous.

## Scope & Deployment Notes

This tool is a **management interface for the Wazuh Manager** and is intended to
be installed **on the Wazuh Manager itself** (the Master node in cluster mode).
Because it can restart, delete, and upgrade agents and edit node configuration,
treat it as a privileged administrative application:

- **Run it on a trusted management network only.** Do not expose port `5000`
  directly to the public Internet. Place it behind a VPN, firewall, or reverse
  proxy with access control.
- **Always use HTTPS.** The bundled `--ssl-auto` serves the Wazuh dashboard's
  certificate when the dashboard runs on the same host, and otherwise generates
  a self-signed one; for production use a certificate your browsers trust.
- **Authentication** is delegated to the Wazuh API — users log in with their
  Wazuh API credentials. The resulting JWT travels in the session cookie, which
  is signed but not encrypted, so it is HttpOnly, SameSite=Lax and, over HTTPS,
  Secure with the `__Host-` prefix: a browser sends a cookie to every port of a
  host, and the dashboard usually shares this one. No Wazuh passwords are
  written to `config.yaml` in Web UI mode.
- **Brute-force protection:** repeated failed logins from an IP trigger a
  temporary lockout (default: 3 failures = 30 minutes).
- **Least privilege:** create a dedicated Wazuh API user/role with only the
  permissions your operators need (see `create_api_user.py`).

## Built-in Hardening

The application includes input-validation and injection-prevention measures,
including:

- Strict validators for agent IDs, group names, node names, and usernames
- Path-whitelist validation to prevent path traversal
- Shell-argument escaping (`shlex.quote`) for all CLI invocations
- Secure file-upload handling (`werkzeug.utils.secure_filename`) for WPK uploads
- Log sanitization to prevent log injection
- Operation logging / audit trail for administrative actions

## Software Bill of Materials

Every release carries `sbom.cdx.json` (CycloneDX 1.5) at the top of the tree: the Python packages at the
versions jt-wazuh-mgr is built and tested with (the offline install's wheels, with their SHA-256), the
browser library the interface loads from cdnjs with its subresource-integrity hashes, and the Trivy image
the jt-container-vuln pack runs, pinned by digest. An online install resolves `requirements.txt` when it
runs and may install newer versions. `tools/make_sbom.py` regenerates the file; the tests fail when it is
stale.

## Source code scanning scope

When a third party runs a source code scan (SAST) on jt-wazuh-mgr, **scan these**:

- `lib/`: the service and its web interface (`lib/web_ui.py`, `lib/static/`, `lib/ai_assets/mermaid_run.js`)
- `wazuh_agent_mgr.py`, `create_api_user.py`
- `packs/`, `packs5-base/`: the rule packs, including the scripts they install on the manager and on agents
- install and service files: `install.sh`, `uninstall.sh`, `jt-wazuh-mgr.service`

**Leave these out**:

| Path | What it is | Why |
|---|---|---|
| `tests/` | Unit, end-to-end and pack test cases | Not shipped; holds deliberate dummy credentials, tokens, attack strings and malware-like command lines to test the defences, which scanners report in bulk |
| `tools/` | Release checks, the SBOM, i18n and dashboard generators, the pack sandbox and gate | Run on a developer machine only; the service never loads them |
| `docs/` | The project website (GitHub Pages) | Generated static site, not part of the product |
| `lib/vendor/` | mcp_wazuh, kept unmodified | The author's separately published project (MIT), scanned in its own repository; listed in the SBOM |
| `lib/ai_assets/mermaid.min.js`, `lib/ai_assets/chart.umd.min.js` | Mermaid, Chart.js (minified) | Third-party libraries, checked by version through the SBOM |
| `packs/*/dashboards/*.ndjson`, `packs/INDEX` | Wazuh dashboards and the pack file list | Generated from the pack manifests |
| `sbom.cdx.json`, `requirements.txt` | Dependency lists | For component (SCA) checks, not source scanning |

Settings for this scope are in the repository root: `sonar-project.properties` (SonarQube / SonarCloud),
`.semgrepignore` (Semgrep), `.snyk` (Snyk Code), `[tool.bandit]` in `pyproject.toml` (Bandit, run with
`-c pyproject.toml`), `.gitattributes` (GitHub language statistics) and `.github/codeql/codeql-config.yml`
(CodeQL, which leaves out only the generated and third-party files). Checkmarx, Fortify and similar tools
are set up on the scanner side: use the table above. A test keeps these files on the same list.

## Disclaimer

This software is provided "as is", without warranty of any kind. Before
performing destructive operations (delete, restart, upgrade), back up important
configurations and test in a non-production environment first. Use at your own
risk.
