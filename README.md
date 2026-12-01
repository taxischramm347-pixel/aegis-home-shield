# AEGIS Home Shield v7.1 (Personal Edition)

**Free, Zero-Dependency Local Firewall & Privacy Shield for Everyday AI Assistants (MCP)**
*Built by Daniel C. Schramm — Malt Studio (Aberdeen, WA | CAGE: 25FA1)*

AEGIS Home Shield runs 100% locally on your computer with **zero pip installs**, **zero cloud telemetry**, and **zero LLM latency**. Point Claude Desktop, Cursor, VS Code, or local Ollama/MCP tools at `http://127.0.0.1:8788/mcp` to protect your personal files, finances, and browser credentials in real time.

## Key Home Protections
* **Personal Financial & PII Shield:** Automatically blocks Luhn-validated credit cards, Social Security numbers, bank routing/account numbers, passwords, and API keys from leaking out (and redacts them if a tool returns them).
* **Single-Folder Safe Workspace Jail:** Pick one safe folder (e.g., `Documents\AEGIS_Safe_Zone`). Any AI attempt to touch outside files, Chrome `Login Data`, `.ssh`, or `.env` is blocked immediately.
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
