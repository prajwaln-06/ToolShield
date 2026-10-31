from toolshield.config import load_env


def test_env_is_allowlisted_data_without_expansion_or_permission_changes(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text('TOOLSHIELD_AGENT_PROVIDER=offline\nOPENAI_API_KEY="$(do-not-execute)"\nTOOLSHIELD_HOME=outside\nPATH=outside\n', encoding="utf-8")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("TOOLSHIELD_AGENT_PROVIDER", raising=False)
    monkeypatch.setenv("TOOLSHIELD_HOME", "operator-home")
    monkeypatch.setenv("PATH", "operator-path")
    load_env(path)
    import os
    assert os.environ["TOOLSHIELD_AGENT_PROVIDER"] == "offline"
    assert os.environ["OPENAI_API_KEY"] == "$(do-not-execute)"
    assert os.environ["TOOLSHIELD_HOME"] == "operator-home"
    assert os.environ["PATH"] == "operator-path"


def test_process_credentials_take_precedence_and_blank_placeholder_not_loaded(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text('OPENAI_API_KEY=file-placeholder\nANTHROPIC_API_KEY=\n', encoding="utf-8")
    monkeypatch.setenv("OPENAI_API_KEY", "process-placeholder")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    load_env(path)
    import os
    assert os.environ["OPENAI_API_KEY"] == "process-placeholder"
    assert "ANTHROPIC_API_KEY" not in os.environ
