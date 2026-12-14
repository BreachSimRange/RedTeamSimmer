#!/usr/bin/env python3
"""
RedTeamSimmer Linux/macOS Agent
================================

A pure-Python agent that executes Atomic Red Team tests on Linux and macOS,
wire-compatible with the RedTeamSimmer server's agent protocol (the same
/api/register, /api/poll, /api/report and /api/agent/confirm_file endpoints the
Go Windows agent uses).

Unlike the Windows agent (which drives Invoke-AtomicRedTeam via PowerShell),
this agent parses the atomic test YAML itself and runs the sh/bash executors
with Python's subprocess - no PowerShell required on the target.

Only dependency: PyYAML (pip install -r requirements.txt).

Usage:
    python3 rts_agent.py --server http://SERVER:5000 --token YOURTOKEN --id myhost
    # or configure agent_config.json and just: python3 rts_agent.py
"""

import argparse
import getpass
import json
import os
import platform
import socket
import subprocess
import sys
import time
import uuid
import zipfile
from urllib import request as urlrequest
from urllib.error import URLError, HTTPError

try:
    import yaml
except ImportError:
    sys.stderr.write("[!] PyYAML is required. Install with: pip install -r requirements.txt\n")
    sys.exit(1)

MITRE_VERSION = "19.1"
CONFIG_FILE = os.environ.get("RTS_CONFIG", "agent_config.json")
ATOMICS_DIR = os.path.abspath("./atomics")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
def load_config():
    cfg = {
        "server_url": "http://127.0.0.1:5000",
        "token": "ChangeThisAdminToken!",
        "agent_id": "",
        "poll_interval": 7,
        "filedrop_poll": 5,
    }
    # File config (persisted agent_id etc.)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg.update({k: v for k, v in (json.load(f) or {}).items() if v not in (None, "")})
        except Exception as e:
            print(f"[!] Could not read {CONFIG_FILE}: {e}")
    # Environment overrides
    for env, key in (("RTS_SERVER", "server_url"), ("RTS_TOKEN", "token"), ("RTS_AGENT_ID", "agent_id")):
        if os.environ.get(env):
            cfg[key] = os.environ[env]
    # CLI overrides
    ap = argparse.ArgumentParser(description="RedTeamSimmer Linux/macOS agent")
    ap.add_argument("--server", help="Server base URL, e.g. http://host:5000")
    ap.add_argument("--token", help="Shared agent token (server ADMIN_TOKEN)")
    ap.add_argument("--id", help="Agent id (defaults to hostname)")
    ap.add_argument("--poll-interval", type=int, help="Task poll interval (seconds)")
    args = ap.parse_args()
    if args.server:
        cfg["server_url"] = args.server
    if args.token:
        cfg["token"] = args.token
    if args.id:
        cfg["agent_id"] = args.id
    if args.poll_interval:
        cfg["poll_interval"] = args.poll_interval

    cfg["server_url"] = cfg["server_url"].rstrip("/")
    if not cfg["agent_id"]:
        cfg["agent_id"] = socket.gethostname() or f"linux-{uuid.uuid4().hex[:8]}"

    # Persist resolved config (so agent_id is stable across restarts).
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass
    return cfg


CFG = {}  # populated in main()


def self_platform():
    return "macos" if platform.system().lower() == "darwin" else "linux"


# ---------------------------------------------------------------------------
# HTTP helpers (stdlib only)
# ---------------------------------------------------------------------------
def _request(method, path, body=None, auth=True, timeout=30, raw=False):
    url = CFG["server_url"] + path
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if auth:
        headers["X-AGENT-TOKEN"] = CFG["token"]
    req = urlrequest.Request(url, data=data, headers=headers, method=method)
    with urlrequest.urlopen(req, timeout=timeout) as resp:
        payload = resp.read()
        if raw:
            return resp.status, payload
        try:
            return resp.status, json.loads(payload.decode("utf-8")) if payload else {}
        except Exception:
            return resp.status, {}


def post_report(body, retries=3):
    """POST to /api/report with retries (live logs, outputs, results, final)."""
    for attempt in range(retries):
        try:
            _request("POST", f"/api/report/{CFG['agent_id']}", body=body, timeout=10)
            return True
        except Exception as e:
            if attempt == retries - 1:
                print(f"[!] report failed after retries: {e}")
            time.sleep(0.1)
    return False


def send_live_log(task_id, line, agent_comment=False, output_type=""):
    body = {
        "task_id": task_id,
        "output": line,
        "partial": True,
        "timestamp": int(time.time() * 1000),
    }
    if agent_comment:
        body["agent_comment"] = True
    if output_type:
        body["output_type"] = output_type
    post_report(body)
    print(line)


# ---------------------------------------------------------------------------
# Registration & polling
# ---------------------------------------------------------------------------
def register():
    info = {
        "hostname": socket.gethostname() or "unknown",
        "username": getpass.getuser() or "unknown",
        "os": self_platform(),
        "arch": platform.machine(),
        "kernel": platform.release(),
        "mitre_version": MITRE_VERSION,
        "agent_type": "python",
    }
    body = {"id": CFG["agent_id"], "token": CFG["token"], "info": info}
    try:
        status, _ = _request("POST", "/api/register", body=body, auth=False, timeout=15)
        print(f"[*] Registered with server as: {CFG['agent_id']} ({self_platform()})")
    except HTTPError as e:
        print(f"[!] register failed: HTTP {e.code} (check token)")
    except URLError as e:
        print(f"[!] register failed: {e}")


def poll_loop():
    print(f"[*] Polling {CFG['server_url']} every {CFG['poll_interval']}s …")
    while True:
        try:
            status, pkg = _request("GET", f"/api/poll/{CFG['agent_id']}", timeout=20)
            if pkg.get("status") == "task" and pkg.get("task"):
                handle_task(pkg["task"])
        except HTTPError as e:
            print(f"[!] poll HTTP {e.code}")
        except Exception as e:
            print(f"[!] poll error: {e}")
        time.sleep(CFG["poll_interval"])


def handle_task(task):
    task_id = str(task.get("id") or "")
    task_type = str(task.get("type") or "")
    print(f"[*] Received task: {task_id} | Type: {task_type}")
    try:
        if task_type == "filedrop":
            handle_filedrop(task, task_id)
        elif task_type == "execute":
            handle_execute(task, task_id)
        elif task_type == "get_prereqs":
            handle_get_prereqs(task, task_id)
        elif task_type == "shutdown":
            handle_shutdown(task_id)
        elif task_type == "update_config":
            handle_update_config(task, task_id)
        else:
            print(f"[!] Unknown task type: {task_type}")
    except Exception as e:
        import traceback
        traceback.print_exc()
        post_report({"task_id": task_id, "output": f"agent error: {e}", "status": "failed"})


# ---------------------------------------------------------------------------
# File drop (download + unzip atomic bundle, then confirm)
# ---------------------------------------------------------------------------
def confirm_file_drop(task_id):
    try:
        _request("POST", "/api/agent/confirm_file",
                 body={"agentId": CFG["agent_id"], "taskId": task_id}, timeout=15)
        print(f"[*] Confirmed extraction for task: {task_id}")
    except Exception as e:
        print(f"[!] confirm_file error: {e}")


def handle_filedrop(task, task_id):
    fname = str(task.get("file") or "")
    if not fname:
        post_report({"task_id": task_id, "output": "ERROR: Missing file parameter", "status": "failed"})
        return
    os.makedirs(ATOMICS_DIR, exist_ok=True)
    url = f"/uploads/{CFG['agent_id']}/{fname}"
    dest = os.path.join(ATOMICS_DIR, fname)
    print(f"[*] Downloading bundle: {CFG['server_url']}{url}")
    try:
        status, payload = _request("GET", url, auth=False, timeout=120, raw=True)
        with open(dest, "wb") as f:
            f.write(payload)
    except Exception as e:
        post_report({"task_id": task_id, "output": f"ERROR: download failed: {e}", "status": "failed"})
        return

    print(f"[*] Downloaded {len(payload)} bytes, extracting …")
    try:
        _safe_unzip(dest, ATOMICS_DIR)
    except Exception as e:
        post_report({"task_id": task_id, "output": f"ERROR: unzip failed: {e}", "status": "failed"})
        return
    finally:
        try:
            os.remove(dest)
        except OSError:
            pass

    confirm_file_drop(task_id)
    post_report({"task_id": task_id, "output": "Filedrop processed successfully", "status": "completed"})


def _safe_unzip(zip_path, dest_dir):
    """Extract a zip, rejecting entries that escape dest_dir (zip-slip guard)."""
    dest_dir = os.path.abspath(dest_dir)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            target = os.path.abspath(os.path.join(dest_dir, member))
            if target != dest_dir and not target.startswith(dest_dir + os.sep):
                raise ValueError(f"unsafe zip entry: {member}")
        zf.extractall(dest_dir)


# ---------------------------------------------------------------------------
# Atomic YAML resolution
# ---------------------------------------------------------------------------
def find_yaml_for_technique(tid):
    base = tid.split(".")[0]
    candidates = [
        os.path.join(ATOMICS_DIR, tid, f"{tid}.yaml"),
        os.path.join(ATOMICS_DIR, base, f"{base}.yaml"),
        os.path.join(ATOMICS_DIR, base, f"{tid}.yaml"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def load_atomic(tid):
    path = find_yaml_for_technique(tid)
    if not path:
        return None
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def resolve_vars(text, args):
    if not text:
        return text
    r = str(text)
    for token in ("#{PathToAtomicsFolder}", "${PathToAtomicsFolder}",
                  "$PathToAtomicsFolder", "PathToAtomicsFolder"):
        r = r.replace(token, ATOMICS_DIR)
    # Atomic Red Team only references inputs as #{argname} - never as $argname
    # or ${argname}. Substituting the $-forms would clobber shell variables that
    # legitimately share an input's name (bash scripts are full of ${var}), and
    # os.path.expandvars would rewrite any $var/${var} - including shell-local
    # variables - to the process environment (or empty). Only the #{...} form is
    # substituted; the target shell expands its own variables.
    for key, val in args.items():
        r = r.replace("#{%s}" % key, str(val))
    return r


def build_input_args(test):
    args = {}
    for name, spec in (test.get("input_arguments") or {}).items():
        default = "" if not isinstance(spec, dict) else spec.get("default", "")
        args[name] = resolve_vars(str(default if default is not None else ""), args)
    return args


# ---------------------------------------------------------------------------
# Command execution
# ---------------------------------------------------------------------------
def _executor_argv(executor_name, command):
    name = (executor_name or "").lower()
    if name == "bash":
        return ["bash", "-c", command]
    if name in ("sh", ""):
        return ["sh", "-c", command]
    # Linux atomics occasionally mark command_prompt/powershell; not runnable here.
    return None


def run_command(command, executor_name, task_id, label=""):
    """Run a resolved command; stream output as live logs; return result dict."""
    start = time.time()
    result = {"command": command, "exit_code": 0, "stdout_lines": [], "stderr_lines": [], "execution_time": 0.0}
    argv = _executor_argv(executor_name, command)
    if argv is None:
        msg = f"[SKIP] Executor '{executor_name}' not supported on {self_platform()} agent"
        send_live_log(task_id, msg, True)
        result["exit_code"] = 1
        result["stderr_lines"] = [msg]
        return result
    if label:
        send_live_log(task_id, f"[{label}] executor={executor_name}", False)
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=600)
        result["exit_code"] = proc.returncode
        out = (proc.stdout or "").rstrip("\n")
        err = (proc.stderr or "").rstrip("\n")
        if out:
            lines = out.split("\n")
            result["stdout_lines"] = lines
            for ln in lines[:15]:
                send_live_log(task_id, "  " + ln, False, "stdout")
            if len(lines) > 15:
                send_live_log(task_id, f"  … and {len(lines) - 15} more lines", False)
        if err:
            elines = err.split("\n")
            result["stderr_lines"] = elines
            for ln in elines[:15]:
                send_live_log(task_id, "  [STDERR] " + ln, False, "stderr")
    except subprocess.TimeoutExpired:
        result["exit_code"] = 124
        result["stderr_lines"] = ["command timed out after 600s"]
        send_live_log(task_id, "[!] Command timed out (600s)", True)
    except Exception as e:
        result["exit_code"] = 1
        result["stderr_lines"] = [str(e)]
        send_live_log(task_id, f"[!] Execution error: {e}", True)
    result["execution_time"] = round(time.time() - start, 3)
    return result


def send_command_output(task_id, tid, test_number, command_type, cmd_result):
    body = {
        "task_id": task_id,
        "result_type": "command_output",
        "technique_id": tid,
        "test_number": test_number,
        "command_type": command_type,
        "command": cmd_result["command"][:500],
        "exit_code": cmd_result["exit_code"],
        "execution_time": cmd_result["execution_time"],
        "timestamp": int(time.time()),
        "partial": True,
    }
    if cmd_result["stdout_lines"]:
        body["stdout"] = "\n".join(cmd_result["stdout_lines"])
        body["stdout_line_count"] = len(cmd_result["stdout_lines"])
    if cmd_result["stderr_lines"]:
        body["stderr"] = "\n".join(cmd_result["stderr_lines"])
        body["stderr_line_count"] = len(cmd_result["stderr_lines"])
    post_report(body)


def send_test_result(task_id, tid, test_number, test_name, status, main_cmd, start_ts, end_ts, errors):
    body = {
        "task_id": task_id,
        "result_type": "test_execution",
        "technique_id": tid,
        "test_number": test_number,
        "test_name": test_name,
        "status": status,
        "duration": round(end_ts - start_ts, 3),
        "start_time": int(start_ts),
        "end_time": int(end_ts),
        "partial": True,
        "mitre_version": MITRE_VERSION,
    }
    if main_cmd and main_cmd.get("command"):
        body["main_command"] = {
            "command": main_cmd["command"][:500],
            "exit_code": main_cmd["exit_code"],
            "execution_time": main_cmd["execution_time"],
            "stdout_lines": len(main_cmd["stdout_lines"]),
            "stderr_lines": len(main_cmd["stderr_lines"]),
            "has_errors": main_cmd["exit_code"] != 0 or bool(main_cmd["stderr_lines"]),
        }
    if errors:
        body["errors"] = errors
    post_report(body)


# ---------------------------------------------------------------------------
# Execute task
# ---------------------------------------------------------------------------
def _iter_techniques(task):
    techs = task.get("techniques") or []
    for t in techs:
        if isinstance(t, dict):
            yield t


def handle_execute(task, task_id):
    plat = self_platform()
    techs = list(_iter_techniques(task))
    send_live_log(task_id, "[AGENT] ═══════════════════════════════════════════════", False)
    send_live_log(task_id, f"[AGENT] Starting execution of {len(techs)} atomic test(s) on {plat}", True)
    send_live_log(task_id, "[AGENT] ═══════════════════════════════════════════════", False)

    summary = []
    for idx, tech in enumerate(techs):
        tid = str(tech.get("id") or "")
        test_index = _to_int(tech.get("test_index"), 0)
        test_name = str(tech.get("test_name") or tech.get("name") or "")
        send_live_log(task_id, "", False)
        send_live_log(task_id, f"[AGENT] ╔══ TEST {idx + 1}/{len(techs)}: {tid} #{test_index} — {test_name}", False)

        start_ts = time.time()
        status, main_cmd, errors = _run_single_test(task_id, tid, test_index, plat)
        end_ts = time.time()
        send_test_result(task_id, tid, str(test_index), test_name, status, main_cmd, start_ts, end_ts, errors)
        if main_cmd:
            send_command_output(task_id, tid, str(test_index), "main", main_cmd)
        summary.append(f"{tid}#{test_index}={status}")

    send_live_log(task_id, "", False)
    send_live_log(task_id, "[AGENT] Execution completed", True)
    post_report({"task_id": task_id, "output": "Execution complete: " + ", ".join(summary), "status": "completed"})


def _run_single_test(task_id, tid, test_index, plat):
    doc = load_atomic(tid)
    if not doc:
        msg = f"[ERROR] No atomic YAML found on disk for {tid}"
        send_live_log(task_id, msg, True)
        return "failed", None, [msg]
    tests = doc.get("atomic_tests") or []
    if test_index < 0 or test_index >= len(tests):
        msg = f"[ERROR] test index {test_index} out of range ({len(tests)} tests)"
        send_live_log(task_id, msg, True)
        return "failed", None, [msg]

    test = tests[test_index]
    supported = [str(p).lower() for p in (test.get("supported_platforms") or [])]
    if supported and plat not in supported:
        msg = f"[SKIP] Test does not support {plat} (platforms: {supported})"
        send_live_log(task_id, msg, True)
        return "skipped", None, [msg]

    executor = test.get("executor") or {}
    ename = str(executor.get("name") or "").lower()
    if ename == "manual":
        send_live_log(task_id, "[SKIP] Manual test - requires operator intervention", True)
        return "skipped", None, ["manual test"]

    if executor.get("elevation_required") and not _is_elevated():
        send_live_log(task_id, "[WARNING] Test requires root but agent is not elevated; it may fail", True)

    args = build_input_args(test)
    command = resolve_vars(executor.get("command", ""), args)
    if not command.strip():
        send_live_log(task_id, "[!] No command defined for this test", True)
        return "failed", None, ["no command"]

    send_live_log(task_id, "[OUTPUT] ───────────────── MAIN COMMAND ─────────────────", False)
    main_cmd = run_command(command, ename, task_id, label="MAIN")

    # Cleanup (best-effort, not failure-affecting)
    cleanup = executor.get("cleanup_command")
    if cleanup:
        send_live_log(task_id, "[OUTPUT] ───────────────── CLEANUP ─────────────────", False)
        run_command(resolve_vars(cleanup, args), ename, task_id, label="CLEANUP")

    status = "completed" if main_cmd["exit_code"] == 0 else "failed"
    return status, main_cmd, (main_cmd["stderr_lines"] if status == "failed" else [])


# ---------------------------------------------------------------------------
# Prerequisites task
# ---------------------------------------------------------------------------
def handle_get_prereqs(task, task_id):
    plat = self_platform()
    techs = list(_iter_techniques(task))
    send_live_log(task_id, "[AGENT] GETTING PREREQUISITES", True)
    all_ok = True
    for idx, tech in enumerate(techs):
        tid = str(tech.get("id") or "")
        test_index = _to_int(tech.get("test_index"), 0)
        test_name = str(tech.get("test_name") or tech.get("name") or "")
        send_live_log(task_id, f"[PREREQ] ({idx + 1}/{len(techs)}) {tid} #{test_index}: {test_name}", True)
        if not _get_prereqs_for_test(task_id, tid, test_index, plat):
            all_ok = False
    status = "completed" if all_ok else "partial"
    send_live_log(task_id, "[AGENT] Prerequisite check finished", True)
    post_report({"task_id": task_id, "output": "Prerequisites check completed", "status": status})


def _get_prereqs_for_test(task_id, tid, test_index, plat):
    doc = load_atomic(tid)
    if not doc:
        send_live_log(task_id, f"[ERROR] YAML not found for {tid}", True)
        return False
    tests = doc.get("atomic_tests") or []
    if test_index >= len(tests):
        send_live_log(task_id, f"[ERROR] test index {test_index} out of range", True)
        return False
    test = tests[test_index]
    deps = test.get("dependencies") or []
    if not deps:
        send_live_log(task_id, "[*] No prerequisites defined", False)
        return True
    dep_executor = str(test.get("dependency_executor_name")
                       or (test.get("executor") or {}).get("name") or "sh").lower()
    if dep_executor in ("command_prompt", "cmd", "powershell", "powershell_core", "pwsh"):
        dep_executor = "sh"
    args = build_input_args(test)
    ok = True
    for i, dep in enumerate(deps):
        desc = dep.get("description", "").strip().replace("\n", " ")
        send_live_log(task_id, f"  [dep {i + 1}] {desc[:120]}", False)
        check = dep.get("prereq_command")
        getcmd = dep.get("get_prereq_command")
        met = False
        if check:
            res = run_command(resolve_vars(check, args), dep_executor, task_id, label="PREREQ-CHECK")
            met = res["exit_code"] == 0
        if not met and getcmd:
            send_live_log(task_id, "  [dep] installing prerequisite …", False)
            res = run_command(resolve_vars(getcmd, args), dep_executor, task_id, label="PREREQ-GET")
            # re-check if possible
            if check:
                res2 = run_command(resolve_vars(check, args), dep_executor, task_id, label="PREREQ-RECHECK")
                met = res2["exit_code"] == 0
            else:
                met = res["exit_code"] == 0
        elif not check and not getcmd:
            met = True
        if not met:
            ok = False
            send_live_log(task_id, "  [dep] prerequisite NOT met", True)
    return ok


# ---------------------------------------------------------------------------
# Misc tasks
# ---------------------------------------------------------------------------
def handle_shutdown(task_id):
    send_live_log(task_id, "[AGENT] Shutdown requested - exiting", True)
    post_report({"task_id": task_id, "output": "Agent shutting down", "status": "completed"})
    os._exit(0)


def handle_update_config(task, task_id):
    # Persist any provided config fields (interval, etc.) and ack.
    changed = task.get("params") or ""
    post_report({"task_id": task_id, "output": f"Config update acknowledged: {changed}", "status": "completed"})


def _is_elevated():
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def _to_int(v, default=0):
    try:
        return int(str(v))
    except Exception:
        return default


# ---------------------------------------------------------------------------
def main():
    global CFG
    CFG = load_config()
    os.makedirs(ATOMICS_DIR, exist_ok=True)
    print("=" * 60)
    print("  RedTeamSimmer Linux/macOS Agent (Python)")
    print(f"  Server : {CFG['server_url']}")
    print(f"  Agent  : {CFG['agent_id']}  ({self_platform()})")
    print("=" * 60)
    register()
    try:
        poll_loop()
    except KeyboardInterrupt:
        print("\n[*] Interrupted - exiting.")


if __name__ == "__main__":
    main()
