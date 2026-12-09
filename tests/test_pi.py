import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import MagicMock

import pytest

from security_triage import cli
from security_triage.console import NullProgressLogger
from security_triage.debug import DebugLogger
from security_triage.models import (
    RELEVANCE_SYSTEM_PROMPT,
    FoundryModelsClient,
    GitHubModelsClient,
    ModelConfigError,
    RoutingModelClient,
)
from security_triage.pi import PiTriage, _final_response


def _events(text, stop="stop", aborted=False):
    return "\n".join(
        json.dumps(event, ensure_ascii=False)
        for event in [
            {
                "type": "message_end",
                "message": {
                    "role": "assistant",
                    "stopReason": stop,
                    "content": [{"type": "text", "text": text}],
                },
            },
            {"type": "agent_settled", "aborted": aborted},
        ]
    )


@pytest.mark.parametrize(
    "output",
    [
        "",
        _events("{}", stop="toolUse"),
        _events("{}", stop="error"),
        _events("{}", aborted=True),
        _events("not JSON"),
        _events("[]"),
        _events("{}").split("\n")[0],
        _events("{}") + "\n" + _events("{}").split("\n")[0],
    ],
)
def test_pi_rejects_failed_or_incomplete_responses(output):
    with pytest.raises(ValueError):
        _final_response(output)


def test_pi_uses_final_assistant_after_tools_and_preserves_unicode():
    output = (
        _events("investigating", stop="toolUse")
        + '\n{"type":"tool_execution_end","result":{"content":[]}}\n'
        + _events('{"reason":"first\u2028second"}')
    )
    assert _final_response(output) == {"reason": "first\u2028second"}


@pytest.mark.skipif(sys.platform != "linux", reason="Pi triage requires Linux")
def test_pi_process_uses_fresh_context_and_kills_process_group(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda command: "/bin/pi")
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-inherit")
    monkeypatch.setenv("AZURE_CONFIG_DIR", "must-not-inherit")
    process = MagicMock()
    process.pid = 12345
    process.returncode = 0
    process.communicate.return_value = (_events("{}"), "")
    process.__enter__.return_value = process

    def popen(command, **kwargs):
        workspace = kwargs["cwd"]
        assert command[command.index("--tools") + 1] == "read,bash"
        for flag in (
            "--no-context-files",
            "--no-extensions",
            "--no-mcp",
            "--no-skills",
            "--no-session",
        ):
            assert flag in command
        assert kwargs["start_new_session"] is True
        assert "GITHUB_TOKEN" not in kwargs["env"]
        assert "AZURE_CONFIG_DIR" not in kwargs["env"]
        assert kwargs["env"]["TRIAGE_FOUNDRY_TOKEN"] == "test-token"
        assert Path(kwargs["env"]["HOME"]).is_relative_to(workspace)
        assert (
            (workspace / "system-prompt.txt")
            .read_text()
            .startswith(RELEVANCE_SYSTEM_PROMPT + "\n\n")
        )
        assert json.loads((workspace / "evidence.json").read_text()) == {"task": "test"}
        config = json.loads(
            (Path(kwargs["env"]["PI_CODING_AGENT_DIR"]) / "models.json").read_text()
        )
        assert "test-token" not in json.dumps(config)
        assert (
            config["providers"]["triage-foundry"]["apiKey"] == "$TRIAGE_FOUNDRY_TOKEN"
        )
        return process

    monkeypatch.setattr(subprocess, "Popen", popen)
    killpg = MagicMock()
    monkeypatch.setattr(os, "killpg", killpg)
    runner = PiTriage(
        "pi",
        str(tmp_path),
        "https://example.test/openai/v1/chat/completions",
        "test-model",
        "test-token",
    )
    assert runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"}) == {}
    killpg.assert_called_once_with(12345, signal.SIGTERM)
    process.communicate.side_effect = [
        subprocess.TimeoutExpired("pi", 620),
        ("", ""),
    ]
    with pytest.raises(subprocess.TimeoutExpired):
        runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
    assert killpg.call_count == 2
    process.communicate.side_effect = [
        subprocess.TimeoutExpired("pi", 620),
        subprocess.TimeoutExpired("pi", 10),
        ("", ""),
    ]
    with pytest.raises(subprocess.TimeoutExpired):
        runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
    assert killpg.call_args.args == (12345, signal.SIGKILL)
    process.communicate.side_effect = None
    process.returncode = 1
    with pytest.raises(RuntimeError, match="status 1"):
        runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})


@pytest.mark.skipif(sys.platform != "linux", reason="Pi triage requires Linux")
def test_only_relevance_uses_pi_and_keeps_original_contract(tmp_path, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda command: "/bin/pi")
    monkeypatch.setenv("FOUNDRY_BEARER_TOKEN", "test-token")
    args = cli.build_parser().parse_args(
        [
            "discovery",
            "--model",
            "foundry",
            "--foundry-endpoint",
            "https://example.test/openai/v1",
            "--foundry-api-version",
            "v1",
            "--pi-command",
            "pi",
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
    assert routed.metadata()["triage_harness"] == "pi"
    calls = []

    def complete(prompt, payload):
        calls.append((prompt, payload))
        return {"decision": {"action": "needs_manual_review"}}

    monkeypatch.setattr(routed.primary.pi_triage, "complete", complete)
    routed.primary.prompt_cache = MagicMock()
    routed.decide_relevance({"source": "test advisory"})
    routed.primary.prompt_cache.key.assert_not_called()
    assert calls[0][0] == RELEVANCE_SYSTEM_PROMPT
    original = GitHubModelsClient(token="test-token")
    monkeypatch.setattr(
        original,
        "_complete_json",
        lambda task, prompt, payload: complete(prompt, payload),
    )
    original.decide_relevance({"source": "test advisory"})
    assert calls[0] == calls[1]
    for version in ("2024-06-01", "preview"):
        with pytest.raises(ModelConfigError, match="OpenAI v1"):
            FoundryModelsClient(
                bearer_token="test-token",
                endpoint="https://example.test",
                api_version=version,
                pi_command="pi",
                pi_scripts_dir=str(tmp_path),
            )


@pytest.mark.parametrize(
    "options, error",
    [
        (["--pi-command", "pi"], "--model foundry"),
        (["--model", "foundry", "--pi-scripts-dir", "."], "requires --pi-command"),
        (
            ["--model", "foundry", "--model-fixture", "fixture", "--pi-command", "pi"],
            "without --model-fixture",
        ),
    ],
)
def test_pi_cli_rejects_unsupported_combinations(options, error):
    args = cli.build_parser().parse_args(["discovery", *options])
    with pytest.raises(ValueError, match=error):
        cli._model_client(args, DebugLogger(), NullProgressLogger())


@pytest.mark.skipif(sys.platform != "linux", reason="Pi triage requires Linux")
@pytest.mark.parametrize("completion", ["cancel", "exit", "deadline"])
def test_supervisor_reaps_detached_tool_when_pi_hangs_or_exits(
    tmp_path, monkeypatch, completion
):
    pid_file = tmp_path / "detached-tool.pid"
    executable = tmp_path / "unresponsive-pi"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import signal, subprocess, sys, time\n"
        "from pathlib import Path\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "tool = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
        f"Path({str(pid_file)!r}).write_text(str(tool.pid))\n"
        + ("sys.exit(7)\n" if completion == "exit" else "time.sleep(60)\n"),
        encoding="utf-8",
    )
    executable.chmod(0o700)
    communicate = subprocess.Popen.communicate

    def shorten_timeout(process, input=None, timeout=None):
        if timeout == 620 and completion == "cancel":
            deadline = time.monotonic() + 10
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert pid_file.exists()
            raise subprocess.TimeoutExpired(process.args, timeout)
        return communicate(process, input=input, timeout=timeout)

    monkeypatch.setattr(subprocess.Popen, "communicate", shorten_timeout)
    try:
        runner = PiTriage(
            str(executable),
            str(tmp_path),
            "https://example.test/openai/v1/chat/completions",
            "test-model",
            "test-token",
        )
        if completion == "deadline":
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys; from security_triage.pi_supervisor import supervise; "
                    "sys.exit(supervise(sys.argv[1:], timeout=1))",
                    str(executable),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert result.returncode == 124, result.stderr
        elif completion == "exit":
            with pytest.raises(RuntimeError, match="status 7"):
                runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
        else:
            with pytest.raises(subprocess.TimeoutExpired):
                runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
        with pytest.raises(ProcessLookupError):
            os.kill(int(pid_file.read_text()), 0)
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("pi") is None,
    reason="Pi CLI requires Linux",
)
@pytest.mark.parametrize("timeout_tool", [False, True])
def test_real_pi_foundry_stream_executes_tool_and_returns_json(
    tmp_path, monkeypatch, timeout_tool
):
    """Exercise the pinned CLI without sending code or credentials to a provider."""
    requests = []
    pid_file = tmp_path / "tool.pid"
    tool_command = (
        f"echo $$ > {shlex.quote(str(pid_file))}; exec sleep 60"
        if timeout_tool
        else "printf checked"
    )
    communicate = subprocess.Popen.communicate

    def time_out_running_tool(process, input=None, timeout=None):
        if timeout == 620:
            deadline = time.monotonic() + 10
            while not pid_file.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert pid_file.exists(), "Pi never started the bash tool"
            raise subprocess.TimeoutExpired(process.args, timeout)
        return communicate(process, input=input, timeout=timeout)

    if timeout_tool:
        monkeypatch.setattr(subprocess.Popen, "communicate", time_out_running_tool)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append((self.path, self.headers["Authorization"], payload))
            if len(requests) == 1:
                delta = {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "index": 0,
                            "id": "call_test",
                            "type": "function",
                            "function": {
                                "name": "bash",
                                "arguments": json.dumps({"command": tool_command}),
                            },
                        }
                    ],
                }
                finish = "tool_calls"
            else:
                delta = {
                    "role": "assistant",
                    "content": '{"decision":{"action":"needs_manual_review"}}',
                }
                finish = "stop"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for content, reason in [(delta, None), ({}, finish)]:
                chunk = {
                    "id": "chatcmpl-test",
                    "object": "chat.completion.chunk",
                    "created": 1,
                    "model": "test-model",
                    "choices": [
                        {"index": 0, "delta": content, "finish_reason": reason}
                    ],
                }
                self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever)
    thread.start()
    try:
        runner = PiTriage(
            "pi",
            str(tmp_path),
            f"http://127.0.0.1:{server.server_port}/openai/v1/chat/completions",
            "test-model",
            "test-token",
        )
        if timeout_tool:
            with pytest.raises(subprocess.TimeoutExpired):
                runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
            pid = int(pid_file.read_text())
            state = subprocess.run(
                ["ps", "-o", "stat=", "-p", str(pid)],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            assert not state or state.startswith("Z"), "Pi left its bash tool alive"
            return
        result = runner.complete(RELEVANCE_SYSTEM_PROMPT, {"task": "test"})
        assert result["decision"]["action"] == "needs_manual_review"
        assert len(requests) == 2
        for path, authorization, payload in requests:
            assert path == "/openai/v1/chat/completions"
            assert authorization == "Bearer test-token"
            assert payload["model"] == "test-model"
            assert "temperature" not in payload
            assert {tool["function"]["name"] for tool in payload["tools"]} == {
                "read",
                "bash",
            }
        assert any(
            message["role"] == "tool" and "checked" in message["content"]
            for message in requests[1][2]["messages"]
        )
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
        if pid_file.exists():
            try:
                os.killpg(int(pid_file.read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass
