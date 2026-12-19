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


# Agent isolation mode is applied when the platform starts.

@pytest.fixture
def restore_umask():
    old = os.umask(0o022)
    yield
    os.umask(old)


@pytest.mark.parametrize("value, mode, umask", [(True, "True", 0o007), ("True", "True", 0o007), (False, "False", 0o022),
                                                ("False", "False", 0o022)])
def test_agent_isolation_mode_is_applied_and_reported(value, mode, umask, restore_umask, caplog):
    import types
    from volttron.server.run_server import apply_agent_isolation_mode
    opts = types.SimpleNamespace(agent_isolation_mode=value)
    with caplog.at_level(logging.INFO, logger="volttron.server.run_server"):
        apply_agent_isolation_mode(opts)
    assert opts.agent_isolation_mode == mode
    assert os.umask(0o022) == umask
    messages = [r for r in caplog.records if "isolation mode" in r.getMessage()]
    assert bool(messages) == (mode == "True")
    assert all(r.levelno == logging.INFO and "umask 007" in r.getMessage() for r in messages)
    assert not any("own users" in r.getMessage() for r in messages)       # it sets the umask, not agent users


class _Stop(Exception):
    pass


def test_start_up_applies_agent_isolation_mode(tmp_path, monkeypatch, restore_umask):
    """start_volttron_process applies the mode before anything else it does with the options; the run is stopped at
    the next step the test controls."""
    import types
    from volttron.server import run_server
    monkeypatch.chdir(tmp_path)

    def stop(*args, **kwargs):
        raise _Stop

    monkeypatch.setattr(run_server.cli, "expandall", stop)
    opts = types.SimpleNamespace(volttron_home=tmp_path, enable_federation=False, address=["tcp://127.0.0.1:1"],
                                 agent_isolation_mode=True)
    with pytest.raises(_Stop):
        run_server.start_volttron_process(opts)
    assert opts.agent_isolation_mode == "True"
    assert os.umask(0o022) == 0o007


# The server does not start without its authentication service (volttron-core#411), so asking for none is an error.

@pytest.mark.parametrize("args", [["--auth-disabled"]])
def test_auth_disabled_flag_is_refused(home, args, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, args)
    assert exc_info.value.code == 2
    assert "authentication cannot be disabled" in capsys.readouterr().err


@pytest.mark.parametrize("line", ["auth-enabled = False", "auth-enabled = false", "auth-enabled = no"])
def test_auth_enabled_false_in_a_config_file_is_refused(home, line, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parse(home, config=f"[volttron]\n{line}\n")
    assert exc_info.value.code == 2
    assert "authentication cannot be disabled" in capsys.readouterr().err


def test_auth_enabled_is_accepted(home):
    assert getattr(parse(home, ["--auth-enabled"]), "auth_enabled") is True
    assert parse(home, config="[volttron]\nauth-enabled = True\n").auth_enabled is True
    (home / "config").unlink()
    assert getattr(parse(home), "auth_enabled", None) is None       # not given: the server options' value stands


# Config file details.

def test_a_quoted_value_may_contain_comment_characters(home):
    opts = parse(home, config='[volttron]\ninstance-name = "my #1 site"   # a comment\n')
    assert opts.instance_name == "my #1 site"
    assert parse(home, config="[volttron]\ninstance-name = plain   # a comment\n").instance_name == "plain"
    assert parse(home, config="[volttron]\ninstance-name = 'a ; b'\n").instance_name == "a ; b"


def test_quoted_addresses_on_repeated_lines_are_each_unquoted(home):
    opts = parse(home, config='[volttron]\naddress = "tcp://127.0.0.1:1111"\naddress = \'tcp://127.0.0.1:2222\'\n')
    assert list(dict.fromkeys(opts.address)) == ["tcp://127.0.0.1:1111", "tcp://127.0.0.1:2222"]


def test_none_in_a_config_file_means_not_set_for_both_readers(home):
    opts = parse(home, config="[volttron]\ninstance-name = None\n")
    assert ServerOptions(config_file=home / "config").instance_name is None
    assert opts.instance_name is None


def test_config_option_in_a_config_file_is_refused(home, tmp_path, capsys):
    other = tmp_path / "other.conf"
    other.write_text("[volttron]\ninstance-name = included\n")
    with pytest.raises(SystemExit) as exc_info:
        parse(home, config=f"[volttron]\nconfig = {other}\n")
    assert exc_info.value.code == 2
    assert "option not allowed in a config file" in capsys.readouterr().err


def test_dash_c_wins_over_the_home_config(home, tmp_path):
    other = tmp_path / "other.conf"
    other.write_text("[volttron]\ninstance-name = fromdashc\n")
    assert parse(home, ["-c", str(other)], config=CONFIG).instance_name == "fromdashc"
    assert parse(home, ["-c", str(other), "--instance-name", "cli"], config=CONFIG).instance_name == "cli"


@pytest.mark.parametrize("make", ["missing", "directory"])
def test_log_config_must_be_an_existing_file(home, tmp_path, make, capsys):
    target = tmp_path / "logging.ini"
    if make == "directory":
        target.mkdir()
    with pytest.raises(SystemExit) as exc_info:
        parse(home, ["-L", str(target)])
    assert exc_info.value.code == 2
    assert "--log-config file not found" in capsys.readouterr().err


def test_stored_options_read_back_unchanged(home):
    """ServerOptions.store() quotes what a comment character would cut, so the next start reads the same values."""
    options = ServerOptions(config_file=home / "config")
    options.instance_name = "my #1 site"
    options.address = ["tcp://127.0.0.1:1111"]
    options.store()
    assert "my #1 site" in (home / "config").read_text()
    assert ServerOptions(config_file=home / "config").instance_name == "my #1 site"
    assert parse(home).instance_name == "my #1 site"


def test_the_message_bus_config_writer_quotes_the_instance_name_too(home, monkeypatch):
    """store_message_bus_config rewrites the config at start with the instance name; it must read back unchanged."""
    from volttron.utils import ClientContext
    from volttron.utils.messagebus import store_message_bus_config
    monkeypatch.setattr(ClientContext, "__volttron_home__", None)     # cached by whichever test ran first
    (home / "config").write_text("[volttron]\naddress = tcp://127.0.0.1:1111\n")
    store_message_bus_config("zmq", "my #1 site")
    assert parse(home).instance_name == "my #1 site"
    assert ServerOptions(config_file=home / "config").instance_name == "my #1 site"
