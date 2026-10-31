"""Generated Claude Code / Claude Desktop configuration: correct shape, never a credential."""
from __future__ import annotations

import argparse
import json
import sys

import pytest

from toolshield.sentinel.clients import (SERVER_NAME, TOKEN_ENV, claude_code, claude_desktop, client_fragment,
                                         generate, write_fragment)
from toolshield.sentinel.identity import issue, token_path


@pytest.fixture()
def state(tmp_path):
    issue(tmp_path / "state", ("claude-code", "claude-desktop"))
    return tmp_path / "state"


def tokens(state):
    return [token_path(state, label).read_text().strip() for label in ("claude-code", "claude-desktop")]


def test_claude_code_config_is_http_with_env_expanded_header_and_no_credential(state):
    config = claude_code(8767, state)
    server = config["option_b_mcp_json"]["mcp_json"]["mcpServers"][SERVER_NAME]
    assert server == {"type": "http", "url": "http://127.0.0.1:8767/mcp",
                      "headers": {"Authorization": f"Bearer ${{{TOKEN_ENV}}}"}}
    assert config["tool_name_in_claude_code"] == f"mcp__{SERVER_NAME}__summary__get_project_summary"
    command = config["option_a_claude_mcp_add"]["powershell"]
    assert command.startswith(f"claude mcp add --transport http --scope local {SERVER_NAME} http://127.0.0.1:8767/mcp")
    assert str(token_path(state, "claude-code").resolve()) in command  # read from the file at run time
    rendered = json.dumps(config)
    assert not any(token in rendered for token in tokens(state))


def test_claude_desktop_config_launches_bridge_with_token_file_and_no_credential(state):
    config = claude_desktop(8767, state)
    entry = config["claude_desktop_config"]["mcpServers"][SERVER_NAME]
    assert entry["command"] == str(__import__("pathlib").Path(sys.executable).absolute())
    assert entry["args"][:2] == ["-m", "toolshield.sentinel.bridge"]
    assert entry["args"][entry["args"].index("--url") + 1] == "http://127.0.0.1:8767/mcp"
    assert entry["args"][entry["args"].index("--token-file") + 1] == str(token_path(state, "claude-desktop").resolve())
    assert set(entry) == {"command", "args", "env"}  # the keys Desktop documents
    assert config["config_file"].endswith("claude_desktop_config.json")
    rendered = json.dumps(config)
    assert not any(token in rendered for token in tokens(state))


@pytest.fixture()
def profile(tmp_path, monkeypatch):
    """A fake Windows profile, so no test reads the real Desktop installation."""
    roaming, local = tmp_path / "Roaming", tmp_path / "Local"
    roaming.mkdir()
    local.mkdir()
    monkeypatch.setenv("APPDATA", str(roaming))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    return roaming, local


def _place(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}", encoding="utf-8")
    return path


def test_desktop_paths_default_to_the_documented_location_when_nothing_is_installed(state, profile):
    roaming, _ = profile
    config = claude_desktop(8767, state)
    assert config["config_file"] == str(roaming / "Claude" / "claude_desktop_config.json")
    assert config["config_file_found"] is False
    assert config["logs"] == str(roaming / "Claude" / "logs" / f"mcp-server-{SERVER_NAME}.log")


def test_desktop_paths_find_the_msix_claude_data_layout(state, profile):
    """Observed with the Microsoft Store build 4.4212: user data in Claude-Data, logs in Local\\Claude\\logs."""
    roaming, local = profile
    _place(roaming / "Claude" / "claude_desktop_config.json")  # a stale classic file must not win
    msix = _place(local / "Claude-Data" / "claude_pzs8sxrjxfjjc" / "claude_desktop_config.json")
    (local / "Claude" / "logs").mkdir(parents=True)
    config = claude_desktop(8767, state)
    assert config["config_file"] == str(msix) and config["config_file_found"] is True
    assert config["logs"] == str(local / "Claude" / "logs" / f"mcp-server-{SERVER_NAME}.log")


def test_desktop_paths_find_the_virtualized_and_classic_layouts(state, profile):
    roaming, local = profile
    classic = _place(roaming / "Claude" / "claude_desktop_config.json")
    assert claude_desktop(8767, state)["config_file"] == str(classic)
    virtualized = _place(local / "Packages" / "Claude_pzs8sxrjxfjjc" / "LocalCache" / "Roaming" / "Claude"
                         / "claude_desktop_config.json")
    config = claude_desktop(8767, state)
    assert config["config_file"] == str(virtualized) and config["config_file_found"] is True


def test_each_client_gets_its_own_credential(state):
    assert "claude-code.token" in claude_code(8767, state)["option_a_claude_mcp_add"]["powershell"]
    desktop = claude_desktop(8767, state)["claude_desktop_config"]["mcpServers"][SERVER_NAME]["args"]
    assert desktop[-1].endswith("claude-desktop.token")


def test_missing_credentials_and_bad_inputs_fail_clearly(tmp_path, state):
    with pytest.raises(ValueError, match="sentinel init"):
        claude_desktop(8767, tmp_path / "nothing-here")
    with pytest.raises(ValueError):
        generate("cursor", 8767, state)
    with pytest.raises(ValueError):
        claude_code(80, state)


def test_fragment_file_is_written_once_and_never_overwritten(state, tmp_path):
    config = generate("claude-desktop", 8767, state)
    out = tmp_path / "desktop-fragment.json"
    write_fragment(config, out)
    assert json.loads(out.read_text()) == client_fragment(config)
    with pytest.raises(FileExistsError):
        write_fragment(config, out)


def test_cli_config_action(state):
    from toolshield.sentinel.cli import execute
    result = execute(argparse.Namespace(action="config", client="claude-code", port=8800, state_dir=str(state), out=None))
    assert result["url"] == "http://127.0.0.1:8800/mcp"
    assert not any(token in json.dumps(result) for token in tokens(state))
