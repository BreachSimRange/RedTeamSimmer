# RedTeamSimmer Linux/macOS Agent (Python)

RedTeamSimmer ships **two separate agents**:

| Platform | Agent | Engine |
|----------|-------|--------|
| Windows | `agent/` (Go) | Invoke-AtomicRedTeam via PowerShell |
| **Linux / macOS** | **`agent/linux/` (this, Python)** | **parses atomic YAML and runs `sh`/`bash` with `subprocess` — no PowerShell needed** |

This agent speaks the same server protocol as the Windows agent (`/api/register`,
`/api/poll`, `/api/report`, `/api/agent/confirm_file`), so it shows up in the
web UI like any other agent and is driven the same way.

## Requirements

- Python 3.7+
- `PyYAML` (the only third-party dependency)

```bash
cd agent/linux
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

## Configure

Either pass flags, set environment variables, or edit a config file.

**Config file** (recommended) — copy the example and edit it:

```bash
cp agent_config.example.json agent_config.json
# set server_url and token (token must equal the server's ATOMICC2_ADMIN_TOKEN)
```

**Environment variables:** `RTS_SERVER`, `RTS_TOKEN`, `RTS_AGENT_ID`.

## Run

```bash
python3 rts_agent.py --server http://YOUR_SERVER_IP:5000 --token ChangeThisAdminToken!
# or, with agent_config.json present:
python3 rts_agent.py
```

The resolved settings (including a stable `agent_id`) are written back to
`agent_config.json`. The agent registers, then polls for tasks. When you run a
test from the UI against this agent (with **Target platform = Linux**), the
server drops the atomic bundle, the agent extracts it into `./atomics/`, runs
the `sh`/`bash` executor, and streams output + results back to the server.

Run as **root** (or with `sudo`) for tests whose `elevation_required` is true.

## Build a standalone binary (optional)

To ship a single file with no Python install on the target:

```bash
pip install pyinstaller
pyinstaller --onefile --name rts-agent-linux rts_agent.py
# produces dist/rts-agent-linux
```

## Notes & limitations

- Only `sh` and `bash` executors run; `manual` tests are reported as *skipped*,
  and any `command_prompt`/`powershell` executor on a Linux test is skipped.
- Only tests whose `supported_platforms` include the agent's OS are executed;
  the server already filters the catalog by platform before dropping the bundle.
- Input arguments use their YAML `default` values with `#{var}` /
  `PathToAtomicsFolder` substitution.
- Prerequisites run only when you choose **Get Prerequisites** in the UI
  (a separate `get_prereqs` task), mirroring the Windows agent.
