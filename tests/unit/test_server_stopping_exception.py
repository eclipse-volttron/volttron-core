"""An exception that stops the server reaches the configured log as well as stderr (volttron-core#397).

Before, ``_main()`` caught only ``KeyboardInterrupt``: Python printed the traceback to stderr and nothing was logged,
so with ``-l FILE`` the log file just stopped.
"""
import logging
import os
import subprocess
import sys

import pytest

from volttron.server import logs, run_server


@pytest.fixture(autouse=True)
def clean_logging():
    """The previous logging state comes back after each test. Each start below removes the root logger's handlers
    first, pytest's capture handler included, so only what the start configures counts as configured logging."""
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)
    yield
    for handler in root.handlers:
        handler.close()
    root.handlers[:] = saved[0]
    root.setLevel(saved[1])


def failing_start(configure):
    def start():
        logging.getLogger().handlers[:] = []
        configure()
        raise RuntimeError("cannot set up the poetry project")
    return start


def test_exception_is_logged_to_the_log_file_and_re_raised(tmp_path, monkeypatch):
    path = tmp_path / "volttron.log"
    monkeypatch.setattr(run_server, "run_server", failing_start(lambda: logs.log_to_file(str(path), handler_class=logging.FileHandler)))
    with pytest.raises(RuntimeError, match="cannot set up the poetry project"):
        run_server._main()
    text = path.read_text()
    assert "VOLTTRON stopped: cannot set up the poetry project" in text
    assert "Traceback (most recent call last)" in text


def test_exception_is_not_logged_when_logging_goes_to_stderr(monkeypatch):
    monkeypatch.setattr(run_server, "run_server", failing_start(lambda: logs.log_to_file(sys.stderr)))
    logged = []
    monkeypatch.setattr(run_server._log, "exception", lambda *args, **kwargs: logged.append(args))
    with pytest.raises(RuntimeError):
        run_server._main()
    assert logged == []


def test_exception_before_logging_is_configured_is_not_logged(monkeypatch):
    monkeypatch.setattr(run_server, "run_server", failing_start(lambda: None))
    logged = []
    monkeypatch.setattr(run_server._log, "exception", lambda *args, **kwargs: logged.append(args))
    with pytest.raises(RuntimeError):
        run_server._main()
    assert logged == []


@pytest.mark.parametrize("error", [SystemExit(3), KeyboardInterrupt()])
def test_exit_and_interrupt_are_not_logged(tmp_path, monkeypatch, error):
    path = tmp_path / "volttron.log"

    def start():
        logging.getLogger().handlers[:] = []
        logs.log_to_file(str(path), handler_class=logging.FileHandler)
        raise error

    monkeypatch.setattr(run_server, "run_server", start)
    if isinstance(error, SystemExit):
        with pytest.raises(SystemExit):
            run_server._main()
    else:
        run_server._main()
    assert "VOLTTRON stopped" not in path.read_text()


def test_only_stderr_stream_handlers_count_as_stderr(tmp_path):
    root = logging.getLogger()
    root.handlers[:] = []
    assert not logs.logging_only_to_stderr()
    logs.log_to_file(sys.stderr)
    assert logs.logging_only_to_stderr()
    logs.log_to_file(str(tmp_path / "x.log"), handler_class=logging.FileHandler)
    assert not logs.logging_only_to_stderr()
    root.handlers[:] = []
    logs.log_to_file(sys.stdout)
    assert not logs.logging_only_to_stderr()


def start_failing_server(tmp_path, *args):
    """``volttron --dev`` in a directory without a pyproject.toml: a ValueError after logging is configured."""
    env = dict(os.environ, VOLTTRON_HOME=str(tmp_path / "home"))
    env.pop("SKIP_VOLTTRON_CONFIG", None)
    return subprocess.run([sys.executable, "-m", "volttron.server", "--dev", *args], cwd=tmp_path, env=env,
                          capture_output=True, text=True, timeout=120)


def test_failing_start_with_a_log_file(tmp_path):
    path = tmp_path / "volttron.log"
    result = start_failing_server(tmp_path, "-l", str(path))
    assert result.returncode != 0
    text = path.read_text()
    assert "VOLTTRON stopped" in text and "Traceback (most recent call last)" in text and "ValueError" in text
    assert result.stderr.count("Traceback (most recent call last)") == 1


def test_failing_start_without_a_log_file(tmp_path):
    result = start_failing_server(tmp_path)
    assert result.returncode != 0
    assert result.stderr.count("Traceback (most recent call last)") == 1
    assert "VOLTTRON stopped" not in result.stderr


def test_failing_start_logging_to_stdout(tmp_path):
    result = start_failing_server(tmp_path, "-l", "-")
    assert result.returncode != 0
    assert "VOLTTRON stopped" in result.stdout and "Traceback (most recent call last)" in result.stdout
    assert result.stderr.count("Traceback (most recent call last)") == 1
