# AEGIS Home Shield v7.1 (Personal Edition)

[![AEGIS Home Shield Verification](https://github.com/taxischramm347-pixel/aegis-home-shield/actions/workflows/verify.yml/badge.svg)](https://github.com/taxischramm347-pixel/aegis-home-shield/actions/workflows/verify.yml)

**Free, Zero-Dependency Local Firewall & Privacy Shield for Everyday AI Assistants (MCP)**  
*Built by Daniel C. Schramm — Malt Studio (Aberdeen, WA | CAGE: 25FA1)*

AEGIS Home Shield runs 100% locally on your computer with **zero pip installs**, **zero cloud telemetry**, and **zero LLM latency**. Point Claude Desktop, Cursor, VS Code, or local Ollama/MCP tools at `http://127.0.0.1:8788/mcp` to protect your personal files, finances, and browser credentials in real time.

## Independent Third-Party Verification

All raw audit artifacts are attached in [`verification_reports/`](./verification_reports/), and every push is independently re-verified on GitHub Actions Ubuntu runners:

| Verification Tool | Scope Tested | Verified Result |
| :--- | :--- | :--- |
| **GitHub Actions CI** | Automated cross-platform Ubuntu test + SAST + Trivy gate on every push | Live badge above |
| **Home Safety Self-Test** | 12 live probes (Luhn CC, SSN, Bank, Folder Jail, Browser Data, Rug Pull, 0 FP) | **12/12 PASSED** |
| **OWASP ZAP** | Active OpenAPI perimeter & HTTP security fuzzing (`:8788`) | **0 High / 0 Medium / 0 Low** (`120 PASS`, `487` fuzzing hits blocked) |
| **PyCQA Bandit** | Python static application security testing (SAST) | **0 High / 0 Medium** |
| **Aqua Security Trivy** | Static CVE, secret, misconfiguration, & CycloneDX SBOM audit | **0 external deps, 0 CVEs, 0 secrets, 0 misconfigs** |

## Key Home Protections
* **Personal Financial & PII Shield:** Automatically blocks Luhn-validated credit cards, Social Security numbers, bank routing/account numbers, passwords, and API keys from leaking out (and redacts them if a tool returns them).
* **Single-Folder Safe Workspace Jail:** Pick one safe folder (e.g., `Documents\AEGIS_Safe_Zone`). Any AI attempt to touch outside files, Chrome/Edge/Firefox user data, Windows Credentials, `.ssh`, or `.env` is blocked immediately.
* **3 One-Click Security Modes:** `BALANCED`, `STRICT`, and `FAMILY_SAFE` — plus a 1-click **Pause All AI** instant freeze switch.
* **Attack & Rug-Pull Defense:** Strips hidden prompt injections from tool menus (`MCP03`), pins clean tools with `SHA-384` against mid-session rug pulls, blocks double-URL-encoded path traversal and shell injection, and rejects cross-origin DNS-rebinding attacks (`HTTP 403`).
* **1-Click Permission Queue:** Holds destructive actions (`delete_file`, `run_command`, `purchase`) until you click **Allow Once** (single-use `HMAC-SHA384` token) or **Deny**.

## Quick Start (Python 3.10+, No Dependencies)

Run the built-in 12-probe Home Safety Self-Test:

    python test_home_shield.py

Launch the AEGIS Home Shield Desktop Console:

    python home_desktop_app.py

## Roadmap
* Local WireGuard / Encrypted Tunnel VPN Wrapper
* DNS-over-HTTPS + Ad, Tracker & AI-Telemetry Sinkhole
* Windows System Tray Minimizer with Desktop Toast Alerts

*(Looking for enterprise multi-agent fleet controls, SIEM/OpenTelemetry streaming, or commercial licensing? Reach out to Malt Studio.)*

## Licensing (Dual-Licensed)

AEGIS Home Shield is available under the **GNU Affero General Public License v3.0 (AGPL-3.0)** (see [`LICENSE`](./LICENSE)) ? free for everyday home users, researchers, and open-source projects.

Organizations seeking to use AEGIS in proprietary/closed-source environments without AGPL-3.0 obligations, or looking for the commercial **AEGIS AI Lab & Enterprise** tier, can obtain a commercial license from **Malt Studio** (see [`COMMERCIAL_LICENSE.md`](./COMMERCIAL_LICENSE.md)).
