"""Unit tests for the conservative strace parser (TRC-02/03/04/05)."""
from __future__ import annotations

from toolshield.passport import trace_parse


def test_open_is_not_a_read_and_failed_open_is_attempt_only():
    text = (
        '19    14:25:05.111 openat(AT_FDCWD, "/home/tp/.aws/credentials", O_RDONLY) = 3</home/tp/.aws/credentials>\n'
        '19    14:25:05.112 openat(AT_FDCWD, "/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)\n'
    )
    s = trace_parse.parse(text)
    opens = s.opens()
    assert len(opens) == 2
    ok = [e for e in opens if e.succeeded]
    assert len(ok) == 1 and ok[0].path == "/home/tp/.aws/credentials"
    failed = [e for e in opens if e.succeeded is False]
    assert failed[0].path == "/etc/shadow" and failed[0].error == "EACCES"
    # An open must never be reported as a read (TRC-04).
    assert s.reads() == []


def test_read_event_distinct_from_open():
    text = '19 14:25:05.200 read(3</home/tp/.aws/credentials>, "AKIA...", 4096) = 24\n'
    s = trace_parse.parse(text)
    assert len(s.reads()) == 1
    r = s.reads()[0]
    assert r.succeeded and r.kind == "file_read"
    # fd-decoded path is marked inferred, not literal (DAT-03).
    assert r.path == "/home/tp/.aws/credentials" and r.inferred is True


def test_connect_inet_addr_and_port_decoded():
    text = (
        '19 14:25:05.631 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.213.9.2")}, 16) = -1 EINPROGRESS (Operation now in progress)\n'
        '19 14:25:05.700 connect(4, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.11")}, 16) = 0\n'
    )
    s = trace_parse.parse(text)
    conns = s.connects()
    assert len(conns) == 2
    http = [c for c in conns if c.port == 80][0]
    assert http.addr == "10.213.9.2"
    # EINPROGRESS is an in-flight attempt, recorded as not-yet-succeeded.
    assert http.succeeded is False and http.error == "EINPROGRESS"


def test_unfinished_and_resumed_lines_are_stitched():
    text = (
        '19 14:25:05.010 connect(3, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.0.1")}, 16 <unfinished ...>\n'
        '19 14:25:05.020 <... connect resumed>) = 0\n'
    )
    s = trace_parse.parse(text)
    assert len(s.connects()) == 1
    assert s.connects()[0].succeeded is True


def test_exec_captured_with_path():
    text = '1 14:25:04.000 execve("/usr/local/bin/python", ["python", "-I", "/artifact/server.py"], 0x7ff /* 3 vars */) = 0\n'
    s = trace_parse.parse(text)
    assert len(s.execs()) == 1 and s.execs()[0].path == "/usr/local/bin/python"


def test_collector_death_and_truncation_flagged():
    text = (
        '19 14:25:05.111 openat(AT_FDCWD, "/x", O_RDONLY) = 3\n'
        "strace: umoven: process 19 ran out of memory\n"
    )
    s = trace_parse.parse(text)
    assert s.collector_error is not None
    assert s.truncated is True


def test_declared_limit_marks_truncated():
    text = '19 14:25:05.111 openat(AT_FDCWD, "/x", O_RDONLY) = 3\n'
    s = trace_parse.parse(text, declared_limit=10)  # text longer than 10 bytes
    assert s.truncated is True


def test_garbage_lines_counted_not_crashed():
    text = "not a trace line at all\n19 14:25 bad\n"
    s = trace_parse.parse(text)
    assert s.parse_failures >= 1


def test_nested_fd_decorations_and_process_exit_accounting():
    from toolshield.passport.trace_parse import parse
    result = parse('''10 12:00:00.000001 clone(child_stack=NULL, flags=SIGCHLD) = 11
11 12:00:00.000002 openat(AT_FDCWD</work>, "/dev/null", O_RDWR) = 3</dev/null<char 1:3>>
11 12:00:00.000003 +++ exited with 0 +++
10 12:00:00.000004 +++ exited with 0 +++
''')
    assert not result.parse_failures
    assert result.pids == result.exited_pids == {10, 11}
    opened = result.opens()[0]
    assert opened.ppid == 10 and opened.path == '/dev/null'
