"""vctl's command line, as build_parser reads it (volttron-core#306).

These record today's behaviour so the replacement of the subclassed argparse can be checked against it.
"""
import pytest

from volttron.client.commands.control import build_parser


@pytest.fixture
def parser(tmp_path, monkeypatch):
    monkeypatch.setenv("VOLTTRON_HOME", str(tmp_path))
    return build_parser(str(tmp_path))


def test_defaults(parser):
    opts = parser.parse_args(["status"])
    assert opts.command == "status" and opts.func.__name__ == "status_agents"
    assert opts.timeout == 120.0 and opts.json is False and opts.verboseness == 30


@pytest.mark.parametrize("args", [["-t", "5", "status"], ["status", "-t", "5"]])
def test_global_option_before_or_after_the_command(parser, args):
    assert parser.parse_args(args).timeout == 5.0


def test_verbosity_combines(parser):
    assert parser.parse_args(["-vvq", "status"]).verboseness == 20


def test_json_is_a_top_level_option(parser):
    assert parser.parse_args(["--json", "status"]).json is True
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["status", "--json"])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("args", [["--json", "install", "x"], ["install", "x", "--json"]])
def test_install_json_in_either_place(parser, args):
    opts = parser.parse_args(args)
    assert opts.json is True and opts.func.__name__ == "install_agent_vctl"


def test_install_json_defaults_off(parser):
    assert parser.parse_args(["install", "x"]).json is False


def test_abbreviations_are_rejected(parser):
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["--tim", "5", "status"])
    assert exc_info.value.code == 2


def test_errors_print_the_message_then_the_full_help(parser, capsys):
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["nosuchcmd"])
    assert exc_info.value.code == 2
    out = capsys.readouterr()
    assert out.err.startswith("error:") and "invalid choice: 'nosuchcmd'" in out.err
    assert "usage:" in out.out and "commands:" in out.out


def test_core_commands_are_registered(parser, vctl_commands):
    commands = vctl_commands(parser)
    assert {"status", "install", "start", "stop", "config", "rpc", "publish", "subscribe", "shutdown"} <= commands


def test_global_options_go_before_the_command(parser, capsys):
    # A top-level option after the command is not the command's option. vctl status has no -v of its own.
    assert parser.parse_args(["-v", "status"]).verboseness == 20
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["status", "-v"])
    assert exc_info.value.code == 2
    assert "unrecognized arguments: -v" in capsys.readouterr().err


def test_the_parser_alone_supplies_the_global_defaults(parser):
    """A caller of build_parser(...).parse_args() gets address, timeout and debug without any helper."""
    opts = parser.parse_args(["status"])
    assert (opts.address, opts.timeout, opts.debug) == (None, 120.0, False)


def test_global_defaults_do_not_override_values_given_before_or_after_the_command(parser):
    opts = parser.parse_args(["--timeout", "5", "--debug", "status"])
    assert (opts.timeout, opts.debug) == (5.0, True)
    assert parser.parse_args(["status", "--timeout", "7"]).timeout == 7.0
