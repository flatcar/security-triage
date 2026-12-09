import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from security_triage import cli
from security_triage.console import NullProgressLogger
from security_triage.debug import DebugLogger
from security_triage.models import (
    RELEVANCE_SYSTEM_PROMPT,
    FoundryModelsClient,
    ModelConfigError,
    PiModelsClient,
    RoutingModelClient,
)
from security_triage.pi import PiTriage

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Pi requires Linux")


def _executable(tmp_path, code):
    executable = tmp_path / "fake-pi"
    executable.write_text(f"#!{sys.executable}\n{code}", encoding="utf-8")
    executable.chmod(0o700)
    return str(executable)


@pytest.mark.parametrize(
    "response,status", [('{"decision":{}}', 0), ("[]", 0), ("{}", 1), ("", 0)]
)
def test_pi_transport_isolates_context_and_rejects_bad_results(
    tmp_path, monkeypatch, response, status
):
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-inherit")
    executable = _executable(
        tmp_path,
        f"""
import json, os, sys
from pathlib import Path
assert "GITHUB_TOKEN" not in os.environ
assert "--no-context-files" in sys.argv and "--no-extensions" in sys.argv
assert sys.argv[sys.argv.index("--mode") + 1] == "text"
assert Path("system-prompt.txt").read_text().startswith({RELEVANCE_SYSTEM_PROMPT!r})
assert json.loads(Path("evidence.json").read_text()) == {{"task": "test"}}
config = Path(os.environ["PI_CODING_AGENT_DIR"]) / "models.json"
assert os.environ["TRIAGE_API_TOKEN"] not in config.read_text()
print({response!r})
print("STACKIT 401: " + os.environ["TRIAGE_API_TOKEN"] + "\\n" + "x"*3000, file=sys.stderr)
sys.exit({status})
""",
    )
    runner = PiTriage(
        executable,
        str(tmp_path),
        "https://example.test/openai/v1/chat/completions",
        "test-model",
        "secret-token",
    )
    if status or not response:
        with pytest.raises(RuntimeError, match="STACKIT 401") as error:
            runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
        assert "secret-token" not in str(error.value)
        assert "[REDACTED]" in str(error.value)
        assert len(str(error.value)) < 2100
    elif response == "[]":
        with pytest.raises(ValueError, match="JSON object"):
            runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
    else:
        assert runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"}) == json.loads(
            response
        )


def test_pi_changes_only_relevance_and_preserves_prompt_contract(tmp_path, monkeypatch):
    executable = _executable(tmp_path, "")
    monkeypatch.setenv("FOUNDRY_BEARER_TOKEN", "test-token")
    monkeypatch.setenv("STACKIT_API_TOKEN", "stackit-token")
    monkeypatch.setenv("STACKIT_MODEL", "test-stackit-model")
    args = cli.build_parser().parse_args(
        [
            "discovery",
            "--model",
            "foundry",
            "--foundry-endpoint",
            "https://example.test/openai/v1",
            "--pi-command",
            executable,
            "--pi-scripts-dir",
            str(tmp_path),
        ]
    )
    routed = cli._model_client(args, DebugLogger(), NullProgressLogger())
    assert isinstance(routed, RoutingModelClient)
    assert isinstance(routed.primary, PiModelsClient)
    assert isinstance(routed.extraction, FoundryModelsClient)
    assert routed.primary.pi_triage is not None
    assert routed.extraction.deployment != "test-stackit-model"
    assert routed.metadata()["primary_provider"] == "stackit"
    assert routed.metadata()["primary_model"] == "test-stackit-model"
    assert routed.primary.pi_triage.token == "stackit-token"
    assert routed.primary.endpoint == (
        "https://api.openai-compat.model-serving.eu01.onstackit.cloud/v1"
    )
    complete = MagicMock(return_value={"decision": {"action": "needs_manual_review"}})
    monkeypatch.setattr(routed.primary.pi_triage, "complete", complete)
    routed.decide_relevance({"source": "test"})
    prompt, payload = complete.call_args.args
    assert prompt == RELEVANCE_SYSTEM_PROMPT
    assert payload["evidence_bundle"] == {"source": "test"}
    assert set(payload["required_output"]) == {"flatcar_relevance", "decision"}
    monkeypatch.delenv("STACKIT_API_TOKEN")
    with pytest.raises(ModelConfigError, match="STACKIT_API_TOKEN"):
        cli._model_client(args, DebugLogger(), NullProgressLogger())


@pytest.mark.parametrize("completion", ["cancel", "exit", "deadline"])
def test_supervisor_reaps_detached_tools_after_pi_hang_or_exit(tmp_path, completion):
    pid_file = tmp_path / "tool.pid"
    executable = _executable(
        tmp_path,
        f"""
import signal, subprocess, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
tool = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                        start_new_session=True)
Path({str(pid_file)!r}).write_text(str(tool.pid))
{"sys.exit(7)" if completion == "exit" else "time.sleep(60)"}
""",
    )
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; from security_triage.pi_supervisor import supervise; "
            "sys.exit(supervise(sys.argv[1:], timeout=2))",
            executable,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        try:
            deadline = time.monotonic() + 10
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert pid_file.exists()
            if completion == "cancel":
                process.terminate()
            _, stderr = process.communicate(timeout=10)
            assert process.returncode == (7 if completion == "exit" else 124), stderr
            with pytest.raises(ProcessLookupError):
                os.kill(int(pid_file.read_text()), 0)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
            if pid_file.exists():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass


def test_terminating_discovery_caller_stops_pi_and_detached_tools(tmp_path):
    pids = tmp_path / "pids"
    executable = _executable(
        tmp_path,
        f"""
import os, signal, subprocess, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
tool = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                        start_new_session=True)
Path({str(pids)!r}).write_text(f"{{os.getpid()}} {{tool.pid}}")
time.sleep(60)
""",
    )
    with subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import sys; from security_triage.pi import PiTriage; "
            "PiTriage(sys.argv[1], sys.argv[2], 'https://example.test/openai/v1/chat/completions', "
            "'test-model', 'test-token').complete('Return JSON', {})",
            executable,
            str(tmp_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as caller:
        try:
            deadline = time.monotonic() + 10
            while not pids.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert pids.exists()
            pi_pid, tool_pid = map(int, pids.read_text().split())
            caller.terminate()
            caller.wait(timeout=5)
            deadline = time.monotonic() + 6
            while Path(f"/proc/{tool_pid}").exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert not Path(f"/proc/{tool_pid}").exists()
            assert not Path(f"/proc/{pi_pid}").exists()
        finally:
            if caller.poll() is None:
                caller.terminate()
                caller.wait(timeout=5)
            if pids.exists():
                for pid in map(int, pids.read_text().split()):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
