<p align="center">
  <img src="docs/images/redteamsimmer-logo.png" alt="RedTeamSimmer Logo" width="200">
</p>

<p align="center">
  <img src="docs/images/redteamsimmer-wordmark.svg" alt="REDTEAMSIMMER" width="420">
</p>

<p align="center">
  <strong>The UI You've Always Wanted for Atomic Red Team</strong><br>
A Web Based Adversary Emulation Platform and Atomic Red Team Test Orchestration.
</p>

<p align="center">
  <a href="https://github.com/breachsimrange/redteamsimmer/releases"><img src="https://img.shields.io/badge/version-1.1.0-blue?style=flat-square" alt="Version"></a>
  <a href="https://github.com/breachsimrange/redteamsimmer/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-GPLv3-green?style=flat-square" alt="License"></a>
  <a href="https://attack.mitre.org/resources/updates/updates-april-2026/"><img src="https://img.shields.io/badge/MITRE_ATT%26CK-v19.1-red?style=flat-square" alt="MITRE ATT&CK v19.1"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/go-1.20%2B-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.20+"></a>
  <a href="https://github.com/breachsimrange/redteamsimmer/stargazers"><img src="https://img.shields.io/github/stars/breachsimrange/redteamsimmer?style=flat-square" alt="Stars"></a>
  <a href="https://x.com/breachsimrange"><img src="https://img.shields.io/badge/X-@breachsimrange-000000?style=flat-square&logo=x&logoColor=white" alt="X"></a>
</p>

---

## Overview

**RedTeamSimmer** is an open-source, web based adversary emulation platform providing a modern UI for orchestrating Atomic Red Team tests across enterprise Windows, Linux and macOS environments. It was initially created for 'Mastering Breach and Adversarial Attack Simulation' training at DEF CON Trainings. Traditional atomic tests execution demands memorizing PowerShell syntax, manually managing prerequisites per endpoint, and collecting scattered results with no centralized visibility. RedTeamSimmer solves this with a lightweight central server, cross-platform agents (a Go agent for Windows and a Python agent for Linux/macOS), a real-time web interface, and a built-in AI assistant - enabling security teams to execute MITRE ATT&CK mapped techniques in few clicks. Operators deploy agents to multiple endpoints, browse the full ATT&CK catalog, run tests with automatic prerequisite handling, and monitor live color-coded output from a single dashboard - or simply ask the AI assistant to find and run techniques, manage agents, and read back results in plain English (bring your own Claude, OpenAI, or OpenAI-compatible key). 

RedTeamSimmer bridges the gap between complex adversary emulation tooling and practical usability - giving you the power of Atomic Red Team with a clean, intuitive interface.

It also ships with adversary emulation plans modelled using Atomic Red Team for real threat actors including APT28, APT3, APT41, FIN7, Lazarus Group, and Wizard Spider for multi-stage attack simulations. Detection rule mappings for Sigma, Splunk, and Elastic Security help blue teams identify coverage gaps and validate alerting. A full operations history provides a complete audit trail for compliance. Designed for red teamers, blue teamers, purple team exercises, EDR/AV testing, and training.

RedTeamSimmer is created and maintained by the [BreachSimRange](https://breachsimrange.io) team. The original RedTeamSimmer was created by @abhijithbr. [@abhijithbr](https://x.com/abhijithbr) 

---

## Presented At

RedTeamSimmer has been presented at the following security conferences, where the platform's adversary emulation capabilities and live atomic test execution were demonstrated to the community:

- **DEF CON Singapore 2026 Demo Labs** - first public presentation
- **Black Hat USA 2026 Arsenal**
- **Black Hat Europe 2026 Arsenal** - upcoming
- **Black Hat MEA Arsenal 2027** - upcoming

---

## What's New in v1.1.0

Cross-platform support is the headline of this release - RedTeamSimmer now runs atomic tests on **Linux and macOS**, not just Windows.

- **Linux / macOS agent** - a new Python agent (`agent/linux/`) runs alongside the Go Windows agent. It parses Atomic Red Team YAML and executes `sh`/`bash` tests via `subprocess`, with no PowerShell required.
- **Platform-aware technique catalog** - the technique browser and execution now target a selected platform (Windows / Linux / macOS), reading the matching Atomic Red Team index.
- **Platform-aware emulation plans** - built-in threat-actor plans carry both Windows and Linux tests (grounded in documented threat intel), and each plan runs only the tests applicable to the selected agent's OS.
- **MITRE ATT&CK v19.1** - updated to the April 2026 matrix.
- **Built-in AI Assistant** - a new chat assistant that operates the platform in natural language. It drives live platform tools to list agents, find and run atomic tests, and read back operation results - and works with your own Anthropic (Claude), OpenAI, or OpenAI-compatible API key, configured under Configuration -> AI Assistant.

See [docs/UPDATES.md](docs/UPDATES.md) for the full changelog.

---

## Features

### 1. MITRE ATT&CK Integration

RedTeamSimmer organizes all atomic tests by MITRE ATT&CK tactics, making it easy to navigate and select techniques for execution.

- **Tactic-Based Navigation** - Tests are grouped under their respective MITRE ATT&CK v19 tactics (Initial Access, Execution, Persistence, Privilege Escalation, Stealth, Defense Impairment, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact). v19 (April 2026) split the legacy Defense Evasion tactic into Stealth (TA0005) and Defense Impairment (TA0112) - see [docs/UPDATES.md](docs/UPDATES.md) for the full migration notes.
- **Technique Details** - View full technique descriptions, supported platforms, executor types, and elevation requirements before execution
- **Sub-Technique Support** - Properly handles sub-techniques (e.g., T1059.001 PowerShell under T1059 Command and Scripting Interpreter)
- **ATT&CK Links** - Direct links to MITRE ATT&CK documentation for each technique

### 2. AI Assistant

Chat with a built-in AI assistant that operates the platform for you in plain English - no need to memorize technique IDs or click through every menu.

- **Agentic Tool Use** - The assistant calls live platform tools (`list_agents`, `search_techniques`, `execute_tests`, `list_operations`, `get_operation_report`, `get_task_history`, `delete_agent`) so it always works from real data and never invents agents, technique IDs, or results
- **Natural-Language Execution** - Ask it to find and run techniques against a chosen agent; it resolves the technique ID and test index, checks the agent's OS, and confirms with you before executing (destructive actions like agent deletion require explicit confirmation)
- **Bring Your Own Model** - Works with Anthropic (Claude), OpenAI, or any OpenAI-compatible endpoint; set your provider and API key under **Configuration -> AI Assistant**
- **Local Key Storage** - API keys are stored in the local server settings and are never exposed back to the browser

### 3. Multi-Agent Architecture

Deploy lightweight agents on target systems and orchestrate test execution remotely from the central server.

- **Windows Agent (Go)** - Compiled, standalone binary with no external dependencies; runs tests via Invoke-AtomicRedTeam/PowerShell
- **Linux & macOS Agent (Python)** - Lightweight Python agent (`agent/linux/`) that parses atomic YAML and runs `sh`/`bash` tests directly with `subprocess` - no PowerShell required (only dependency is PyYAML)
- **Agent Registration** - Agents automatically register with the server and report system information (hostname, username, OS, architecture)
- **AV Detection** - Agents detect 60+ antivirus/EDR products including CrowdStrike, SentinelOne, Carbon Black, Defender, and more
- **Configurable Polling** - Adjustable poll intervals and jitter timing for stealth
- **Startup Persistence** - Optional persistence via registry, scheduled tasks, or startup folder (Windows agent)
- **Remote Shutdown** - Clean agent removal with full artifact cleanup

> **Note:** Both agents speak the same server protocol and appear together in the web UI. Set **Target Platform** on the execution page to match each agent's OS - the technique catalog and execution target the selected platform. See [`agent/linux/README.md`](agent/linux/README.md) for the Linux/macOS agent.

### 4. Live Execution Output

Test output streams in real time as the agent executes, not after completion, so you can watch prerequisites run, the main command fire, and cleanup trigger as it happens. Output types - stdout, stderr, and agent messages - can be toggled independently to cut noise. Each test phase is separated by decorative log banners, timed individually, and the exit code surfaces immediately on completion.

### 5. Prerequisite Management

Atomic tests often need tools or files in place before they execute. RedTeamSimmer parses the YAML test definition, runs the `prereq_command` to check whether dependencies are already satisfied, and if not, runs `get_prereq_command` to install them. A re-verification step confirms the prerequisites are in place before the main command fires. If you want to skip this - for example when you have already staged the target - the UI exposes a manual override to run the test directly.

### 6. Threat Actor Emulation Plans

RedTeamSimmer ships with pre-built emulation plans modelled on real-world APT tradecraft. Each plan chains together Atomic Red Team tests mapped to the techniques documented in the corresponding MITRE ATT&CK group profile, so you execute the actor's kill chain in sequence rather than running isolated techniques. Plans are JSON-defined, fully editable, and extensible - you can modify ordering, add or remove techniques, or build your own from scratch using the custom plan builder.

**Included Plans:**

| Threat Actor | Origin | Focus |
|--------------|--------|-------|
| **APT28 (Fancy Bear)** | Russia - GRU Unit 26165 | Government espionage, election interference, credential harvesting |
| **APT3 (Gothic Panda)** | China - MSS | Aerospace, defence, and telecom targeting |
| **APT41 (Wicked Panda)** | China - dual-use | Hybrid espionage and financially motivated intrusions |
| **FIN7 (Carbanak)** | Financially motivated (eCrime) | POS malware, retail and hospitality breach patterns |
| **Lazarus Group** | North Korea - RGB | Financial theft, destructive attacks, cryptocurrency operations |
| **Wizard Spider** | Financially motivated (eCrime) | Ryuk/Conti ransomware kill chains, credential access, lateral movement |

Each plan includes the attack chain ordering, `-GetPrereqs` flags for test dependencies, and MITRE technique IDs for ATT&CK Navigator layer export. Execution runs techniques sequentially across one or more agents with full output captured per step.

### 7. Dashboard & Reporting

The dashboard gives you a single view of active agents with online/offline status, total emulations executed, technique coverage count, success and failure statistics, recent task history, and a failed operations list for quick triage.

Three chart types visualise the operational picture - a doughnut chart for task status distribution, a bar chart for tactic coverage, and a pie chart for agent status breakdown.

The MITRE ATT&CK Heatmap renders executed techniques against the ATT&CK matrix with colour-coded status (completed, failed, running, pending), click-through to detailed output, and live updates as operations progress.

### 8. View Details Modal

The details modal is where you drill into a single technique execution. The execution summary shows the technique ID, exit code, and duration at a glance, followed by a parsed breakdown of test name, description, executor, and platform. Input arguments are displayed in both their raw form (with variable placeholders) and resolved form (with actual values), so you can see exactly what ran. The prerequisite, main command, and cleanup sections each display their own output streams with syntax highlighting. Cleanup commands are shown for reference but not auto-executed. External links route to MITRE ATT&CK, SigmaHQ, and the Atomic Red Team repository for further investigation.

### 9. Detection Rules Integration

Every executed technique is correlated against detection rules from three sources:

- **Sigma Rules** - generic detections convertible to any SIEM format
- **Splunk Queries** - ready-to-use SPL queries
- **Elastic Rules** - detections for Elastic Security

Rules are matched automatically against the technique ID, with a count summary per technique and expandable views for full query content. Direct links route to the upstream rule repositories. The rule database is local and offline, so no external API calls fire during execution - useful when running in restricted or air-gapped environments.

### 10. Operations Management

The operations view lists every operation with status, progress, and timestamps. Running operations can be paused, resumed, or stopped from the interface. Progress is shown as a percentage completion bar, and clicking into any operation opens the full execution timeline with a per-technique results table (status, duration, exit codes) and a filterable log view for debugging specific runs.

### 11. File Drop System

When an emulation requires specific technique folders on the target, the server bundles them into a ZIP archive and distributes to the selected agents. Agents confirm successful extraction before execution begins, and the staged files are removed after the test completes or when the agent shuts down cleanly.

### 12. Agent Management

The agent list shows every registered agent with status indicators alongside hostname, username, OS, architecture, and last-seen time. AV detection results are displayed per agent so you can see exactly which security products are installed on the target. Agent configuration - startup persistence, jitter timing, metadata - can be modified from the UI without redeploying the binary. The remote shutdown action cleanly removes the agent along with its artifacts: registry entries, scheduled tasks, and dropped files.

---

## How the AI Assistant Works

The AI Assistant lets you operate RedTeamSimmer in plain English - "list my agents", "find a PowerShell execution test and run it on the Windows box", "show me the results of the last operation". Under the hood it is a server-side **agentic tool-use loop**, not a plain chatbot: the model is given live access to the platform through a fixed set of tools and works from real data.

### Setup

1. Open **Configuration -> AI Assistant** in the web UI.
2. Choose a **provider**: Anthropic (Claude), OpenAI, or any OpenAI-compatible endpoint (set a custom base URL).
3. Paste your **API key** and optionally pin a **model** (leave blank to use the provider default).
4. Click **Test** to confirm the key and model respond, then start chatting from the assistant panel.

Keys are written to the local server settings only. They are never sent back to the browser - the UI sees just a `has_key` flag and a masked preview (`sk-a...PwAA`).

### Default models

| Provider | Default model |
|----------|---------------|
| Anthropic | `claude-sonnet-5-5` |
| OpenAI | `gpt-4o` |
| Custom (OpenAI-compatible) | your `custom_model` value |

### The request loop

For every message you send, the server:

1. Builds the request from your chat history, a system prompt that establishes the authorized adversary-emulation context, and the tool schemas.
2. Sends it to your configured provider/model.
3. If the model asks to call a tool, the server **executes that tool against the live platform**, feeds the result back into the conversation, and repeats - up to a bounded number of steps (8) to prevent loops.
4. When the model returns a final text answer instead of a tool call, that reply is shown to you.

The assistant can call these tools:

| Tool | Purpose |
|------|---------|
| `list_agents` | Enrolled agents with status, OS, hostname, user, last-seen |
| `search_techniques` | Find Atomic Red Team tests by text, technique ID, or tactic (platform-aware) |
| `execute_tests` | Queue atomic tests on one or more online agents |
| `list_operations` | List active or historical operations |
| `get_operation_report` | Full detail and execution logs for one operation |
| `get_task_history` | Recent task history across agents |
| `rename_agent` / `delete_agent` | Manage agents (deletion is destructive) |

Because every answer is grounded in these tool results, the assistant does not invent agent IDs, technique IDs, or outcomes. Before running anything it resolves the technique ID and test index, checks the target agent's OS matches the test platform, and confirms with you first; destructive actions such as deleting an agent require explicit confirmation.

### Under the hood: plain REST, no SDK, no MCP

The integration is deliberately lightweight and provider-agnostic:

- **Direct HTTPS REST calls** - the server talks to each provider over plain HTTP with Python `requests`; there is **no vendor SDK** to install or pin. Anthropic requests go to `POST https://api.anthropic.com/v1/messages`; OpenAI and OpenAI-compatible endpoints go to `POST {base_url}/chat/completions`.
- **No MCP** - the tools are **not** external MCP servers. They use each provider's native tool-calling feature (Anthropic `tools` / OpenAI `functions`), defined once as provider-neutral JSON Schemas and translated per provider at request time.
- **In-process tool execution** - when the model requests a tool, the server runs the matching **internal Python function** against the same SQLite store and execution pipeline the web UI uses (listing agents, searching the Atomic catalog, queueing executions). The model orchestrates the platform's existing code; it is never given shell access or an external tool endpoint.
- **Server-side keys** - API keys live in the server's `app_settings` table and are substituted into the provider request on the server. The browser only ever receives a `has_key` flag and a masked preview.

The practical upshot: swapping providers or models is a configuration change, not a code change, and the only inputs that shape model behavior are the chosen model, the system prompt, and the tool schemas.

### Choosing a model

Not every model handles an offensive-security tool context the same way. The Anthropic default is **Sonnet 5.5** because it reliably engages with the authorized-emulation workflow. Some larger models are more conservative and may return a **model-level safety refusal** ("The AI model declined this request (safety refusal)") even for routine requests on this platform - if you hit that, switch to a model that supports authorized security testing (Sonnet or Haiku work well).

### Troubleshooting

- **"The AI model declined this request (safety refusal)."** - The model refused at its own safety layer. Switch to a different model (e.g. `claude-sonnet-5-5`) under Configuration -> AI Assistant.
- **"Anthropic API 401 / invalid x-api-key" (or the OpenAI equivalent).** - The stored API key is missing, revoked, or expired. Paste a fresh key and re-test.
- **Empty or error reply.** - Use the **Test** button; it reports the provider's actual status so you can tell an auth error from a model issue.

---

## Architecture

![Architecture](docs/architecture.png)

---

## Documentation

Detailed guides live in separate files:

- **[Installation](docs/INSTALLATION.md)** - prerequisites, Docker and direct setup, Go toolchain, agent build, detection rules, and PowerShell modules.
- **[Quick Start](docs/QUICKSTART.md)** - start the server, log in, deploy an agent, and run your first test.
- **[Deployment](docs/DEPLOYMENT.md)** - running the server as a systemd service.
- **[Configuration](docs/CONFIGURATION.md)** - server and agent settings, and production TLS.
- **[Troubleshooting](docs/TROUBLESHOOTING.md)** - common issues and fixes.
- **[Contributing](CONTRIBUTING.md)** - how to contribute, development setup, and code style.
- **[Recent Updates](docs/RECENT_UPDATES.md)** - MITRE ATT&CK v19.1 migration summary (full notes in [docs/UPDATES.md](docs/UPDATES.md)).

---

## Screenshots

<p align="center">
  <img src="docs/images/login.png" alt="RedTeamSimmer login screen" width="90%">
  <br>
  <sub><b>Login</b> - secure session-based access to the console</sub>
</p>

<br>

<p align="center">
  <img src="docs/images/emulation-plans.png" alt="Threat-actor emulation plans view" width="90%">
  <br>
  <sub><b>Emulation Plans</b> - threat-actor plans with per-agent, platform-aware test selection</sub>
</p>

---

## Author and Organization

### Abhijith "Abx" B R

Security researcher and passionate about building tools for the offensive cybersecurity community. Founder of [BreachSimRange](https://breachsimrange.io) and [Adversary Village](https://adversaryvillage.org).

### BreachSimRange

[BreachSimRange](https://breachsimrange.io) is an offensive security consulting and training company. Our mission is to simplify offensive cyber security operations and breach simulation, ensuring effortless cyber security solutions for all. Trust us to make your cyber defenses stronger, easier, and more effective. 

---

## Contributors

<table>
  <tr>
    <td align="left">
      <strong>Abhijith "Abx" B R</strong><br>
      Author &amp; Project Lead<br>
      BreachSimRange<br>
      <a href="https://linkedin.com/in/abhijith-b-r">LinkedIn</a> &nbsp;•&nbsp;
      <a href="https://twitter.com/abhijithbr">Twitter</a>
    </td>
  </tr>
</table>

<em>Want to see your name here? <a href="CONTRIBUTING.md">Contribute to the project!</a></em>

---

## Acknowledgments

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) by Red Canary - The foundation of this platform
- [MITRE ATT&CK](https://attack.mitre.org/) - Framework for adversary tactics and techniques
- [SigmaHQ](https://github.com/SigmaHQ/sigma) - Generic detection rules
- [Elastic Detection Rules](https://github.com/elastic/detection-rules) - Elastic Security rules
- [AttackRuleMap](https://github.com/krdmnbrk/AttackRuleMap) - ATT&CK to detection rule mapping

---

## Disclaimer

**This tool is intended for authorized security testing and educational purposes only.**

Unauthorized access to computer systems is illegal. Always obtain proper authorization before conducting any security assessments. The author and BreachSimRange are not responsible for misuse of this tool.

---

## License

RedTeamSimmer is licensed under the **GNU General Public License v3.0 (GPLv3)**.

```
Copyright (C) 2026 BreachSimRange

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
```

See the [LICENSE](LICENSE) file for the full license text.

### What GPLv3 Means for You

- **Free to use, modify, and self-host** for any purpose, including commercial internal use
- **Modifications must be shared** under GPLv3 if you distribute the software
- **Cannot be combined with proprietary code** in a distributed product
- **Patent grant** - contributors grant patent rights for the code they contribute
- **No warranty** - the software is provided as-is


### Contributor License Agreement

Contributions to RedTeamSimmer require signing a Contributor License Agreement (CLA). The CLA grants BreachSimRange the right to use contributed code under both GPLv3 and the commercial license. This keeps the project sustainable and allows the dual-licensing model to work.

The CLA is signed automatically via **CLA Assistant** on your first pull request - no separate paperwork required.

**Third-Party Licenses:**
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) - MIT License (Red Canary)
- [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) - MIT License (Red Canary)

---

<p>
  <strong>Version 1.1.0</strong><br>
  Made with ❤️ for the security community.
</p>

