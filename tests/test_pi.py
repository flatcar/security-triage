import json
import os
import signal
import subprocess
import sys
import time
from unittest.mock import MagicMock

import pytest

from security_triage import cli
from security_triage.console import NullProgressLogger
from security_triage.debug import DebugLogger
from security_triage.models import (
    RELEVANCE_SYSTEM_PROMPT,
    FoundryModelsClient,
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
assert os.environ["TRIAGE_FOUNDRY_TOKEN"] not in config.read_text()
print({response!r})
print("Foundry 401: " + os.environ["TRIAGE_FOUNDRY_TOKEN"] + "\\n" + "x"*3000, file=sys.stderr)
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
        with pytest.raises(RuntimeError, match="Foundry 401") as error:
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
    assert isinstance(routed.primary, FoundryModelsClient)
    assert isinstance(routed.extraction, FoundryModelsClient)
    assert routed.primary.pi_triage is not None
    assert routed.extraction.pi_triage is None
    complete = MagicMock(return_value={"decision": {"action": "needs_manual_review"}})
    monkeypatch.setattr(routed.primary.pi_triage, "complete", complete)
    routed.primary.prompt_cache = MagicMock()
    routed.decide_relevance({"source": "test"})
    prompt, payload = complete.call_args.args
    assert prompt == RELEVANCE_SYSTEM_PROMPT
    assert payload["evidence_bundle"] == {"source": "test"}
    assert set(payload["required_output"]) == {"flatcar_relevance", "decision"}
    routed.primary.prompt_cache.key.assert_not_called()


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
