"""The server's command line and config file, as parse_server_args reads them (volttron-core#306).

These record today's behaviour so the replacement of the subclassed argparse can be checked against it. Where the
replacement is meant to change something, the test says so.
"""
import logging
import os

import pytest

from volttron.server.run_server import parse_server_args
from volttron.server.server_options import ServerOptions
from volttron.utils import get_version

# build_arg_parser refuses to run as root (it exits 77), so the parser cannot be built there.
pytestmark = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                                reason="the server's argument parser exits 77 when run as root")

CONFIG = "[volttron]\ninstance-name = fromconfig\naddress = tcp://127.0.0.1:1111\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "volttron_home"
    home.mkdir()
    (home / "platform-lookup.key").write_text("secret\n")    # federation needs a password file
    (home / "platform-lookup.key").chmod(0o600)
    monkeypatch.setenv("VOLTTRON_HOME", str(home))
    monkeypatch.delenv("SKIP_VOLTTRON_CONFIG", raising=False)
    return home


def parse(home, args=(), config=None):
    cfg = home / "config"
    if config is not None:
        cfg.write_text(config)
    options = ServerOptions(config_file=cfg) if cfg.exists() else ServerOptions(volttron_home=home)
    return parse_server_args(list(args), options, home)


@pytest.mark.parametrize("args, level", [
    ([], 30), (["-v"], 20), (["-vv"], 10), (["-vvq"], 20), (["-q"], 40), (["--verboseness", "10"], 10),
])
def test_verbosity(home, args, level):
    assert parse(home, args).verboseness == level


@pytest.mark.parametrize("args", [["-l", "X"], ["-lX"], ["--log=X"], ["--log", "X"]])
def test_every_log_form_parses(home, args):
    assert parse(home, args).log == "X"


def test_monitor_and_its_abbreviation(home):
    # The server parser accepts abbreviations; vctl's does not.
    assert parse(home, ["--monitor"]).monitor and parse(home, ["--mon"]).monitor


def test_config_file_values_are_used(home):
    opts = parse(home, config=CONFIG)
    assert opts.instance_name == "fromconfig"
    assert list(dict.fromkeys(opts.address)) == ["tcp://127.0.0.1:1111"]


@pytest.mark.parametrize("written, value", [('"my inst"', "my inst"), ("'my inst'", "my inst"), ("my inst", "my inst"),
                                            ('"half', '"half')])
def test_surrounding_quotes_are_removed_from_config_values(home, written, value):
    # One matching pair only; the value is not split, so a value cannot add options.
    assert parse(home, config=f"[volttron]\ninstance-name = {written}\n").instance_name == value


def test_a_quoted_address_is_the_address(home):
    opts = parse(home, config='[volttron]\naddress = "tcp://127.0.0.1:1111"\n')
    assert list(dict.fromkeys(opts.address)) == ["tcp://127.0.0.1:1111"]


@pytest.mark.parametrize("line", ["address =", "instance-name =", 'instance-name = ""'])
def test_a_config_option_that_takes_a_value_needs_one(home, line, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, config=f"[volttron]\n{line}\n")
    assert exc_info.value.code == 2
    assert "expects a value" in capsys.readouterr().err


def test_command_line_wins_for_single_values(home):
    assert parse(home, ["--instance-name", "cli"], config=CONFIG).instance_name == "cli"


def test_command_line_addresses_are_added_to_the_config_addresses(home):
    # Combined, config first (volttron-core#372 proposes replacing instead). Today the config's address appears
    # twice; ServerOptions.update() removes the duplicate.
    opts = parse(home, ["--address", "tcp://127.0.0.1:2222"], config=CONFIG)
    assert list(dict.fromkeys(opts.address)) == ["tcp://127.0.0.1:1111", "tcp://127.0.0.1:2222"]


# What a boolean in the config file means. Before the argparse server any value but a few false spellings was true,
# so "off" and typos meant on.
@pytest.mark.parametrize("value, expected", [
    *[(value, True) for value in ("True", "true", "TRUE", "yes", "on", "1", "t", "y", "")],
    *[(value, False) for value in ("False", "false", "FALSE", "no", "0", "f", "n")],
    ("off", False),
])
def test_config_booleans(home, value, expected):
    opts = parse(home, config=f"[volttron]\nenable-federation = {value}\nautostart = {value}\n")
    assert opts.enable_federation is expected and opts.autostart is expected


def test_a_config_boolean_that_is_not_one_stops_with_file_and_key(home, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, config="[volttron]\nautostart = banana\n")
    assert exc_info.value.code == 2 and "autostart" in capsys.readouterr().err


def test_a_flag_without_an_inverse_can_be_switched_off_in_the_config(home):
    assert parse(home, config="[volttron]\nmonitor = False\n").monitor is False


def test_boolean_flags_override_the_config(home):
    opts = parse(home, ["--disable-federation", "--no-autostart"],
                 config="[volttron]\nenable-federation = True\nautostart = True\n")
    assert opts.enable_federation is False and opts.autostart is False


def test_unknown_config_key_stops_with_file_and_key(home, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, config="[volttron]\nnot-a-key = 1\n")
    assert exc_info.value.code == 2
    err = capsys.readouterr().err
    assert str(home / "config") in err and "unknown option: not-a-key" in err


def test_other_sections_are_ignored(home):
    opts = parse(home, config="[volttron]\ninstance-name = a\n[web]\nbind-web-address = http://127.0.0.1:1\n")
    assert opts.instance_name == "a" and not hasattr(opts, "bind_web_address")


def test_explicit_config_file(home):
    other = home / "other.cfg"
    other.write_text("[volttron]\ninstance-name = viaflag\n")
    assert parse(home, ["-c", str(other)]).instance_name == "viaflag"


def test_skip_volttron_config_skips_only_the_parser_pass(home, monkeypatch):
    # ServerOptions still reads the file, so its values remain the defaults; the parser does not read it again.
    monkeypatch.setenv("SKIP_VOLTTRON_CONFIG", "1")
    opts = parse(home, config=CONFIG)
    assert opts.instance_name == "fromconfig"
    assert opts.address == ["tcp://127.0.0.1:1111"]
    parse(home, config="[volttron]\nnot-a-key = 1\n")         # an unknown key stops only the parser's pass


def test_agent_isolation_mode_from_the_command_line_or_config(home):
    assert parse(home, ["--agent-isolation-mode", "True"]).agent_isolation_mode is True
    assert parse(home, config="[volttron]\nagent-isolation-mode = False\n").agent_isolation_mode is False


def test_agent_isolation_mode_is_off_by_default(home):
    # volttron-core#373: the boolean default used to be compared with the string 'False'.
    assert parse(home).agent_isolation_mode is False


@pytest.mark.parametrize("flag", ["--help", "--version"])
def test_help_and_version_exit_cleanly(home, flag, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, [flag])
    assert exc_info.value.code == 0
    assert capsys.readouterr().out


def test_help_starts_with_the_usage_line(home, capsys):
    with pytest.raises(SystemExit):
        parse(home, ["--help"])
    assert capsys.readouterr().out.startswith("usage: ")


def test_version_prints_the_installed_version(home, capsys):
    with pytest.raises(SystemExit):
        parse(home, ["--version"])
    assert capsys.readouterr().out.split()[-1] == get_version()


def test_unknown_option_stops(home, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, ["--not-an-option"])
    assert exc_info.value.code == 2 and "--not-an-option" in capsys.readouterr().err


def test_a_missing_config_file_stops_and_names_it(home, capsys):
    missing = home / "missing.cfg"
    with pytest.raises(SystemExit) as exc_info:
        parse(home, ["-c", str(missing)])
    assert exc_info.value.code == 2 and str(missing) in capsys.readouterr().err


def test_log_level_sets_the_named_logger(home):
    logger = logging.getLogger("volttron.test_server_args.log_level")
    try:
        parse(home, ["--log-level", f"{logger.name}:DEBUG"])
        assert logger.level == logging.DEBUG
    finally:
        logger.setLevel(logging.NOTSET)


def test_log_level_rejects_an_unknown_level(home, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, ["--log-level", "volttron.test_server_args:NOPE"])
    assert exc_info.value.code == 2 and "NOPE" in capsys.readouterr().err


# Agent isolation mode and authentication are applied when the platform starts.

@pytest.fixture
def restore_umask():
    old = os.umask(0o022)
    yield
    os.umask(old)


@pytest.mark.parametrize("value, mode, umask", [(True, "True", 0o007), ("True", "True", 0o007), (False, "False", 0o022),
                                                ("False", "False", 0o022)])
def test_agent_isolation_mode_is_applied_and_reported(value, mode, umask, restore_umask, caplog):
    import types
    from volttron.server.run_server import apply_security_modes
    opts = types.SimpleNamespace(agent_isolation_mode=value, auth_enabled=True)
    with caplog.at_level(logging.INFO, logger="volttron.server.run_server"):
        apply_security_modes(opts)
    assert opts.agent_isolation_mode == mode
    assert os.umask(0o022) == umask
    messages = [r for r in caplog.records if "isolation mode" in r.getMessage()]
    assert bool(messages) == (mode == "True")
    assert all(r.levelno == logging.INFO for r in messages)         # applied configuration, not a warning


@pytest.mark.parametrize("auth_enabled", [True, False])
def test_disabled_authentication_is_warned_about(auth_enabled, restore_umask, caplog):
    import types
    from volttron.server.run_server import apply_security_modes
    opts = types.SimpleNamespace(agent_isolation_mode=False, auth_enabled=auth_enabled)
    with caplog.at_level(logging.WARNING, logger="volttron.server.run_server"):
        apply_security_modes(opts)
    assert any("Authentication is DISABLED" in r.getMessage() for r in caplog.records) == (not auth_enabled)


def test_auth_disabled_flag_disables_authentication(home):
    assert getattr(parse(home), "auth_enabled", None) is None       # not given: the server options' value stands
    assert parse(home, ["--auth-disabled"]).auth_enabled is False
