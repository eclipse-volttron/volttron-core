"""Server logging is configured once, from the parsed options with the config file included (volttron-core#362).

Before, a hand-written scan of sys.argv in volttron.server.__main__ recognised only ``-l PATH`` and ``-v``, and the
argparse-based setup in run_server never ran because a handler already existed, so every other form was ignored.
"""
import json
import logging

import pytest

from volttron.server import logs
from volttron.server.run_server import configure_server_logging, parse_server_args
from volttron.server.server_options import ServerOptions


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "volttron_home"
    home.mkdir()
    monkeypatch.setenv("VOLTTRON_HOME", str(home))
    monkeypatch.delenv("SKIP_VOLTTRON_CONFIG", raising=False)
    return home


@pytest.fixture(autouse=True)
def clean_logging():
    """Each test gets the previous state of the root logger back. ``configure`` runs the real code on a root logger
    that has only what the test installed: pytest's own capture handlers are set aside, because they would count as
    configured logging."""
    root = logging.getLogger()
    saved = (root.handlers[:], root.level)
    yield
    for handler in root.handlers:
        if handler not in saved[0]:
            handler.close()
    root.handlers[:] = saved[0]
    root.setLevel(saved[1])


def configure(home, args=(), config=None, keep_handlers=False):
    if config is not None:
        (home / "config").write_text(config)
    cfg = home / "config"
    options = ServerOptions(config_file=cfg) if cfg.exists() else ServerOptions(volttron_home=home)
    opts = parse_server_args(list(args), options, home)
    root = logging.getLogger()
    if not keep_handlers:       # pytest's own capture handlers would count as configured logging
        root.handlers[:] = [h for h in root.handlers if isinstance(h, logs.EarlyLogBuffer)]
    configure_server_logging(opts)
    return logging.getLogger()


def file_handler(root):
    files = [h for h in root.handlers if isinstance(h, logging.FileHandler)]
    assert len(files) == 1, root.handlers
    return files[0]


@pytest.mark.parametrize("form", ["-l {}", "-l{}", "--log={}", "--log {}"])
def test_every_log_option_form_writes_the_file(home, tmp_path, form):
    path = tmp_path / "out.log"
    root = configure(home, form.format(path).split(" "))
    assert file_handler(root).baseFilename == str(path)


def test_log_from_the_config_file(home, tmp_path):
    path = tmp_path / "from-config.log"
    root = configure(home, config=f"[volttron]\nlog = {path}\n")
    assert file_handler(root).baseFilename == str(path)


@pytest.mark.parametrize("args, level", [
    ([], logging.WARNING), (["-vv"], logging.DEBUG), (["--verboseness", "10"], logging.DEBUG),
    (["--monitor"], logging.INFO), (["-vv", "-q", "-q"], logging.WARNING), (["-q"], logging.ERROR),
])
def test_level_follows_every_verbosity_option(home, args, level):
    assert configure(home, args).level == level


def test_verbosity_from_the_config_file(home):
    assert configure(home, config="[volttron]\nverboseness = 10\n").level == logging.DEBUG


def test_records_logged_before_configuration_are_replayed_at_the_configured_level(home, tmp_path):
    logs.install_early_log_buffer()
    early = logging.getLogger("volttron.test.early")
    early.debug("early debug")
    early.warning("early warning")
    path = tmp_path / "out.log"
    configure(home, ["-l", str(path)])    # WARNING
    text = path.read_text()
    assert "early warning" in text and "early debug" not in text
    assert logs.early_log_buffer() is None


def test_log_config_excludes_verbosity_and_log(home, tmp_path):
    conf = tmp_path / "logging.ini"
    conf.write_text("[loggers]\nkeys=root\n")
    for args in (["-L", str(conf), "-v"], ["-L", str(conf), "-l", str(tmp_path / "x.log")]):
        with pytest.raises(SystemExit) as exit:
            configure(home, args)
        assert exit.value.code == 2


def test_records_logged_before_configuration_survive_log_config(home, tmp_path):
    """--log-config replaces every root handler, the early buffer included; its records are still replayed, through
    the handlers and levels that file sets."""
    out = tmp_path / "from_file.log"
    conf = tmp_path / "logging.json"
    conf.write_text(json.dumps({
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"plain": {"format": "%(levelname)s %(message)s"}},
        "handlers": {"file": {"class": "logging.FileHandler", "level": "INFO", "formatter": "plain",
                              "filename": str(out)}},
        "root": {"level": "INFO", "handlers": ["file"]},
    }))
    logs.install_early_log_buffer()
    early = logging.getLogger("volttron.test.early_conf")
    early.debug("early debug")
    early.info("early info")
    early.warning("early warning")
    configure(home, ["-L", str(conf)])
    for handler in logging.getLogger().handlers:
        handler.flush()
    text = out.read_text()
    assert "early info" in text and "early warning" in text and "early debug" not in text
    assert logs.early_log_buffer() is None


def test_logging_configured_by_an_embedding_program_is_kept(home):
    """A program that runs the server and has configured logging itself keeps its handlers: none is added."""
    root = logging.getLogger()
    root.handlers[:] = [h for h in root.handlers if isinstance(h, logs.EarlyLogBuffer)]
    mine = logging.NullHandler()
    root.addHandler(mine)
    configure(home, ["-v"], keep_handlers=True)
    assert [h for h in root.handlers if not isinstance(h, logs.EarlyLogBuffer)] == [mine]


def test_a_bad_log_config_replays_the_start_up_records_once_and_exits(home, tmp_path, capsys):
    conf = tmp_path / "logging.json"
    conf.write_text(json.dumps({"version": 2}))          # dictConfig refuses it
    logs.install_early_log_buffer()
    logging.getLogger("volttron.test.early_bad").warning("early record")
    with pytest.raises(SystemExit) as exc_info:
        configure(home, ["-L", str(conf)])
    assert exc_info.value.code == 1
    err = capsys.readouterr().err
    assert err.count("early record") == 1
    assert logs.early_log_buffer() is None
