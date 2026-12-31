# -*- coding: utf-8 -*- {{{
# ===----------------------------------------------------------------------===
#
#                 Installable Component of Eclipse VOLTTRON
#
# ===----------------------------------------------------------------------===
#
# Copyright 2022 Battelle Memorial Institute
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not
# use this file except in compliance with the License. You may obtain a copy
# of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.
#
# ===----------------------------------------------------------------------===
# }}}

from gevent import monkey

from volttron.types import MessageBusStopHandler

monkey.patch_socket()
monkey.patch_ssl()
import subprocess
import argparse
import importlib
from importlib import metadata
import logging
import logging.config
import os
import resource
import stat
import sys
from logging import handlers
from pathlib import Path
from typing import Iterable

import gevent

from volttron.server import aip
from volttron.utils import cli
from volttron.server.containers import service_repo
from volttron.server.environment import (environment_dependencies, environment_project, local_archive_installs,
                                         names_in, poetry_command, poetry_environment)
from volttron.server.environment_changes import EnvironmentChangesRefused, reconcile_environment
from volttron.server.logs import (LogLevelAction, configure_logging, early_log_buffer, log_to_file,
                                  logging_configured, logging_only_to_stderr, replay_early_logs)
from volttron.server.server_options import ServerOptions, split_names
from volttron.utils import ClientContext as cc, is_volttron_running
from volttron.utils import (get_version, store_message_bus_config)
from volttron.utils.persistance import load_create_store

_log = logging.getLogger(os.path.basename(sys.argv[0]) if __name__ == "__main__" else __name__)

# No need for str after python 3.8
VOLTTRON_INSTANCES_PATH = Path("~/.volttron_instances").expanduser().resolve()


def run_server():
    """Start the main volttron process.

    Typically, this function is used from main.py and just uses the argparser's
    Options arguments as inputs.   It also can be called with a dictionary.  In
    that case the dictionaries keys are mapped into a value that acts like the
    args options.
    """
    from volttron.types.blinker_events import volttron_home_set_evnt

    os.environ['VOLTTRON_SERVER'] = "1"
    volttron_home = Path(os.environ.get("VOLTTRON_HOME", "~/.volttron")).expanduser()
    os.environ["VOLTTRON_HOME"] = volttron_home.as_posix()

    if is_volttron_running(volttron_home=volttron_home.as_posix()):
        sys.stderr.write(f"Another VOLTTRON instance is already running using this VOLTTRON home {volttron_home}\n")
        sys.exit(1)

    # Raise events that the volttron_home has been set.
    volttron_home_set_evnt.send(run_server)

    if volttron_home.joinpath("config").exists():
        service_repo.add_instance(ServerOptions, ServerOptions(config_file=volttron_home.joinpath("config")))
    else:
        service_repo.add_instance(ServerOptions, ServerOptions(volttron_home=volttron_home))

    server_options: ServerOptions = service_repo.resolve(ServerOptions)

    if server_options.messagebus is None:
        raise ValueError("Message Bus Not Found")

    opts = parse_server_args(sys.argv[1:], server_options, volttron_home)
    # Before anything else runs (storing the options, the poetry project), so its errors reach the configured log.
    configure_server_logging(opts)
    dev_mode = opts.dev_mode
    # One-shot decisions about a changed environment: never kept in the server options or stored with them.
    accept_env_changes = opts.__dict__.pop("accept_env_changes", False)
    repair_missing = opts.__dict__.pop("repair_missing", False)
    # Update the server options with the command line parameter options.
    server_options.update(opts)
    server_options.store()

    # create poetry project and poetry lock file in VOLTTRON_HOME
    if dev_mode:
        if not (server_options.poetry_project_path / "pyproject.toml").exists():
            raise ValueError("VOLTTRON is run with --dev but unable to find pyproject.toml is current directory - "
                             f"{server_options.poetry_project_path}")
    else:
        setup_poetry_project(server_options.poetry_project_path, server_options.poetry_project_exclude)
        try:
            reconcile_environment(server_options.poetry_project_path, accept=accept_env_changes,
                                  repair=repair_missing)
        except EnvironmentChangesRefused as e:
            _log.error(str(e))
            sys.exit(1)

    start_volttron_process(server_options)


def parse_server_args(args: list[str], server_options: ServerOptions, volttron_home: Path) -> argparse.Namespace:
    """Parse the server's command line, with ``$VOLTTRON_HOME/config`` read as well unless ``SKIP_VOLTTRON_CONFIG``
    is set. A single-valued option given on the command line takes precedence over the config file's; ``--address``
    is combined with the config file's addresses instead."""
    parser = build_arg_parser(server_options)
    args = list(args)
    # Config files become arguments placed before the command line, so the command line wins for single values and
    # lists such as --address combine, config first: $VOLTTRON_HOME/config, then any -c/--config file.
    files = []
    conf = os.path.join(volttron_home, "config")
    if os.path.exists(conf) and "SKIP_VOLTTRON_CONFIG" not in os.environ:
        files.append(conf)
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("-c", "--config", action="append", default=[])
    files += pre.parse_known_args(args)[0].config
    from_files = []
    for file in files:
        from_files += cli.config_args(parser, file, sections=(None, "volttron"))
    opts = parser.parse_args(from_files + args)
    if hasattr(opts, "config"):
        del opts.config
    if getattr(opts, "address", None):
        opts.address = list(dict.fromkeys(opts.address))    # once each, in order
    # Comma- or space-separated, from the command line and the config file; once each, in order.
    opts.poetry_project_exclude = list(dict.fromkeys(name for value in opts.poetry_project_exclude
                                                     for name in split_names(value)))
    if opts.log_config:
        if opts.verboseness != logging.WARNING:
            parser.error("cannot specify both --log-config and --verbose/--quiet/--verboseness; set the verbosity "
                         "in the logging config file")
        if opts.log:
            parser.error("cannot specify both --log and --log-config; set the log file in the logging config file")
        path = Path(cli.expandall(opts.log_config))
        if not path.is_file():
            parser.error(f"--log-config file not found: {path}")
        opts.log_config = path.absolute().as_posix()
    # The server does not start without its authentication service (volttron-core#411); say so here, naming the
    # option, instead of failing later inside the start-up. ``server_options`` holds what the home config file says.
    if getattr(opts, "auth_enabled", server_options.auth_enabled) is False:
        parser.error("authentication cannot be disabled (--auth-disabled, or auth-enabled = False in a config file): "
                     "the server does not start without its authentication service (volttron-core#411)")
    # A mode of operation given as a value (True/False) on the command line or in the config file, or the parser's
    # boolean default (volttron-core#373).
    try:
        opts.agent_isolation_mode = cli.as_bool(opts.agent_isolation_mode)
    except ValueError:
        parser.error(f"--agent-isolation-mode expects True or False, not {opts.agent_isolation_mode!r}")
    return opts


def setup_poetry_project(python_project_path: Path, exclude: Iterable[str] = ()):
    """Lock the poetry project in ``python_project_path``, creating it first from the running environment if there is
    none. ``exclude`` names distributions to leave out of a new project."""
    toml = python_project_path / "pyproject.toml"
    lock = python_project_path / "poetry.lock"
    if toml.is_file():
        # try running poetry command to see if python version in pyproject.toml matches the current activated
        # environments python's version
        # ideally if toml exists poetry.lock file should also exist.
        # Run poetry lock. It will error if there is python version mismatch.
        # If python version is right, create lock file or completes successfully without doing anything
            cmd = poetry_command("lock", "--directory", python_project_path.as_posix())
            p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env=poetry_environment())
            stdout, stderr = p.communicate()  # Use p2's output directly
            if p.returncode != 0:
                # ideally we are expecting only a python version mismatch
                errors = stderr.decode().strip().splitlines()
                if "Current Python version" in errors[0] and "is not allowed by the project" in errors[0]:
                    _log.error(errors[0])
                    _log.error("pyproject.toml already exists but the current python version"
                               f"({sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}) does not "
                               "match the project's required version.\n"
                               f"You can point to a new VOLTTRON_HOME or delete pyproject.toml (and poetry.lock) in the "
                               f"current VOLTTRON_HOME directory and restart VOLTTRON to recreate the project for the "
                               f"current python version")
                else:
                    _log.error(errors)
                sys.exit(1)
            else:
                # all is well with existing poetry project return
                return

    # No project yet: record the environment as installed (editable checkouts and directory installs as path
    # dependencies, git installs at their commit, everything else at its version), so locking resolves to the
    # environment and installs nothing. Adding packages one at a time used to resolve each editable checkout's
    # dependencies afresh and upgrade the environment under the platform.
    distributions = list(metadata.distributions())
    project = environment_project(distributions, exclude)
    python_project_path.mkdir(parents=True, exist_ok=True)
    toml.write_text(project)
    _log.info(f"Locking the poetry project {toml}, created from the environment of {sys.executable}")
    p = subprocess.run(poetry_command("lock", "--no-interaction", "--directory", python_project_path.as_posix()),
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, env=poetry_environment())
    if p.returncode == 0:
        for name in local_archive_installs(distributions, exclude):
            _log.warning(f"{name} was installed from a local file, so this VOLTTRON instance records it by version. "
                         f"If the package index does not have that version, install it with vctl install-lib "
                         f"<wheel> (which keeps a copy in $VOLTTRON_HOME/wheelhouse), or leave it out with "
                         f"poetry-project-exclude.")
        return
    toml.unlink(missing_ok=True)
    lock.unlink(missing_ok=True)
    output = "\n".join(part.strip() for part in (p.stderr, p.stdout) if part.strip())
    named = names_in(output, environment_dependencies(distributions, exclude))
    raise RuntimeError(f"Unable to lock the poetry project for the environment of {sys.executable}, so "
                       f"{toml} and {lock.name} were removed. Distributions in poetry's message: "
                       f"{', '.join(named) or 'none recognised'}. Fix the environment, or leave distributions out of "
                       f"the project with poetry-project-exclude in the [volttron] section of $VOLTTRON_HOME/config. "
                       f"Poetry's message:\n{output}")


def configure_server_logging(opts):
    """Configure logging once, from the parsed options (config file included), and replay the records __main__
    buffered until now (volttron-core#362)."""
    if opts.log:
        opts.log = cli.expandall(opts.log)
    if opts.log_config:
        opts.log_config = cli.expandall(opts.log_config)

    buffer = early_log_buffer()     # --log-config replaces every root handler, this one included; keep it to replay
    # Configure logging from the parsed options, config file included (volttron-core#362). __main__ only buffers the
    # records logged before this point; an embedding program that configured logging itself keeps its handlers.
    if not logging_configured():
        level = max(1, opts.verboseness)
        if opts.monitor and level > logging.INFO:
            level = logging.INFO

        if opts.log is None:
            log_to_file(sys.stderr, level)
        elif opts.log == "-":
            log_to_file(sys.stdout, level)
        elif opts.log:
            log_to_file(opts.log, level, handler_class=handlers.WatchedFileHandler)
        else:
            log_to_file(None, 100, handler_class=logging.NullHandler)

    if opts.log_config:
        # with open(opts.log_config, "r") as f:
        #     for line in f.readlines():
        #         _log.info(line.rstrip())

        error = configure_logging(opts.log_config)

        if error:
            replay_early_logs(buffer)
            _log.error("{}: {}".format(*error))
            sys.exit(1)

    replay_early_logs(buffer)


def apply_agent_isolation_mode(opts):
    """Agent isolation mode sets the server's umask to 007 (files it creates are not readable by others). It is applied
    configuration, so it is logged at INFO. It does not run agents as separate users: that is the ``secure-agent-users``
    setting (``ClientContext.is_secure_mode``). The value goes to the environment as ``AGENT_ISOLATION_MODE``."""
    if cli.as_bool(opts.agent_isolation_mode):
        _log.info("VOLTTRON starting in agent isolation mode: umask 007")
        os.umask(0o007)
        opts.agent_isolation_mode = "True"
    else:
        opts.agent_isolation_mode = "False"


def start_volttron_process(options: ServerOptions):
    opts = options
    # Change working dir
    os.chdir(opts.volttron_home)

    if opts.enable_federation:
        if not opts.address or len(opts.address) == 0:
            _log.error("Cannot enable federation: no external address available.")
            _log.error("Use --address to specify an external address for other platforms to connect to.")
            _log.error("Federation will not be enabled.")
            # Disable federation to prevent further attempts
            opts.enable_federation = False
            sys.exit(1)


    # vip_address is meant to be a list so make it so.
    if not isinstance(opts.address, list):
        opts.address = [opts.address]
    if early_log_buffer() is not None:    # started without run_server (embedded or tests)
        configure_server_logging(opts)

    apply_agent_isolation_mode(opts)

    logging.getLogger("watchdog.observers.inotify_buffer").setLevel(logging.INFO)

    opts.address = [cli.expandall(addr) for addr in opts.address]
    opts.local_address = cli.expandall(opts.local_address)

    opts.messagebus = cli.expandall(opts.messagebus)

    os.environ["MESSAGEBUS"] = opts.messagebus
    os.environ["AGENT_ISOLATION_MODE"] = opts.agent_isolation_mode
    if opts.instance_name is None:
        if len(opts.address) > 0:
            opts.instance_name = opts.address[0]

    _log.debug("opts.instancename {}".format(opts.instance_name))
    if opts.instance_name:
        store_message_bus_config(opts.messagebus, opts.instance_name)
    else:
        # if there is no _instance_name given get_platform_instance_name will
        # try to retrieve from config or default a value and store it in the config
        cc.get_instance_name()

    # Log configuration options
    if getattr(opts, "show_config", False):
        _log.info("volttron version: {}".format(get_version()))
        for name, value in sorted(vars(opts).items()):
            _log.info("%s: %s" % (name, str(repr(value))))

    # Increase open files resource limit to max or 8192 if unlimited
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)

    except OSError:
        _log.exception("error getting open file limits")
    else:
        if soft != hard and soft != resource.RLIM_INFINITY:
            try:
                limit = 8192 if hard == resource.RLIM_INFINITY else hard
                resource.setrlimit(resource.RLIMIT_NOFILE, (limit, hard))
            except OSError:
                _log.exception("error setting open file limits")
            else:
                _log.debug(
                    "open file resource limit increased from %d to %d",
                    soft,
                    limit,
                )
        _log.debug("open file resource limit %d to %d", soft, hard)

    # import all essential volttron types
    from volttron.loader import load_subclasses, find_subpackages

    if opts.auth_enabled:
        # Shouldn't default VolttronAuthService impl of AuthService also be loaded dynamically?
        # If so it should be moved to volttron.auth and not be in volttron.services.auth
        #import volttron.services.auth
        # Load the package
        auth_pkg = importlib.import_module('volttron.types.auth')
        # Access the __all__ attribute
        base_auth_classes = getattr(auth_pkg, '__all__', None)
        # load classes from volttron-lib-auth + any packages defined by additional libraries
        for cls in base_auth_classes:
            load_subclasses('volttron.types.auth.'+cls, "volttron.auth")

    aip_platform = service_repo.resolve(aip.AIPplatform)
    aip_platform.setup()
    opts.aip = aip_platform

    # Check for secure mode/permissions on VOLTTRON_HOME directory
    mode = os.stat(opts.volttron_home).st_mode
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        _log.warning("insecure mode on directory: %s", opts.volttron_home)

    external_address_file = os.path.join(opts.volttron_home, "external_address.json")
    _log.debug("external_address_file file %s", external_address_file)

    if opts.agent_monitor_frequency:
        try:
            int(opts.agent_monitor_frequency)
        except ValueError as e:
            raise ValueError("agent-monitor-frequency should be integer "
                             "value. Units - seconds. This determines how "
                             "often the platform checks for any crashed agent "
                             "and attempts to restart. {}".format(e))

    pid_file = os.path.join(opts.volttron_home.as_posix(), "VOLTTRON_PID")
    try:
        _log.debug("********************************************************************")
        _log.debug("VOLTTRON PLATFORM RUNNING ON {} MESSAGEBUS".format(opts.messagebus))
        _log.debug("********************************************************************")
        from volttron.server.decorators import start_service_agents
        from volttron.services.config_store.config_store_service import \
            ConfigStoreService
        from volttron.services.control.control_service import ControlService
        from volttron.services.health.health_service import HealthService
        if 'web' in opts.services:
            try:
                from volttron.services.web.platform_web_service import PlatformWebService
            except ModuleNotFoundError as e:
                missing_module = e.name or str(e)
                _log.warning('Platform Web Service is configured but could not be imported.'
                             f' Missing module: {missing_module}.'
                             f' Check that volttron-lib-web and its dependencies are all installed.')

        from volttron.types.known_host import \
            KnownHostProperties as known_host_properties
        from volttron.utils import jsonapi

        spawned_greenlets = []

        # TODO Replace with module level zmq that holds all of the zmq bits in order to start and
        #  run the message bus regardless of whether it's zmq or rmq.

        from volttron.types import MessageBus
        # A message bus is required, if we don't have one installed then this will definitely fail.
        mb: MessageBus = service_repo.resolve(MessageBus) # type: ignore
        auth_service = None
        # TODO move this to laoder code
        if options.auth_enabled:
            from volttron.types.auth import Authenticator
            from volttron.types.auth.auth_service import AuthService
            authenticator = service_repo.resolve(Authenticator)
            auth_service = service_repo.resolve(AuthService)

        # First load auth_service so that config_store can use
        # auth service to wrap protected_rpcs
        if auth_service is not None:
            event = gevent.event.Event()
            task = gevent.spawn(auth_service.core.run, event)
            event.wait()
            del event
            spawned_greenlets.append(task)

        config_store = service_repo.resolve(ConfigStoreService)
        event = gevent.event.Event()
        task = gevent.spawn(config_store.core.run, event)
        event.wait()
        del event
        spawned_greenlets.append(task)

        class StopHandler(MessageBusStopHandler):

            def message_bus_shutdown(self):
                for spawned_task in spawned_greenlets:
                    spawned_task.kill(block=False)

        mb.set_stop_handler(StopHandler())

        # from volttron.server.decorators import get_messagebus_class
        # MessageBusClass = get_messagebus_class()
        # # Allows registration agents to callbacks for peers
        # notifier = ServicePeerNotifier()
        #
        # mb = MessageBusClass(opts, notifier, tracker, protected_topics, external_address_file, config_store.core.stop)

        mb.start()
        elapsed_time = 0
        while elapsed_time < 30:
            if mb.is_running():
                break
            gevent.sleep(1)
            elapsed_time += 1

        # if address is already bound to another instance mb start will fail.
        if not mb.is_running():
            sys.stderr.write("Messagebus did not start within the timeout period. Please check logs\n")
            sys.exit(1)

        # The instance file is where we are going to record the instance and
        # its details according to
        if VOLTTRON_INSTANCES_PATH.is_file():
            instances = jsonapi.loads(VOLTTRON_INSTANCES_PATH.open().read())
        else:
            instances = {}

        # Trim instances from instance file.
        # Need to use list here because we are going to potentially decrease the size of the dictionary so
        # we need to be careful about the iteration.
        for k in list(instances):
            try:
                # Raises OSError if the pid is not found note this will not actually kill the process.
                # https://stackoverflow.com/questions/568271/how-to-check-if-there-exists-a-process-with-a-given-pid-in-python/6940314#6940314
                os.kill(instances[k]['pid'], 0)
            except OSError:
                del instances[k]

        this_instance = instances.get(opts.volttron_home.as_posix(), {})
        this_instance["pid"] = os.getpid()
        this_instance["version"] = get_version()

        # note vip_address is a list
        this_instance["address"] = opts.address
        this_instance["volttron-home"] = opts.volttron_home.as_posix()
        this_instance["start-args"] = sys.argv[1:]
        instances[opts.volttron_home.as_posix()] = this_instance

        external_address_file = os.path.join(opts.volttron_home, "external_address.json")
        _log.debug("external_address_file file %s", external_address_file)

        with VOLTTRON_INSTANCES_PATH.open("w") as fp:
            fp.write(jsonapi.dumps(instances))

        # TODO - health service should register callback with messagebus to keep track of peer add and remove
        # health_service = service_repo.resolve(HealthService)
        # event = gevent.event.Event()
        # task = gevent.spawn(health_service.core.run, event)
        # event.wait()
        # del event
        # spawned_greenlets.append(task)
        # mb._notifier.register_peer_callback(health_service.peer_added,
        #                                     health_service.peer_dropped)

        spawned_greenlets.extend(start_service_agents())

        # # # TODO Key discovery agent add in.
        # # # KeyDiscoveryAgent(
        # # #     address=address,
        # # #     serverkey=publickey,
        # # #     identity=KEY_DISCOVERY,
        # # #     external_address_config=external_address_file,
        # # #     setup_mode=opts.setup_mode,
        # # #     bind_web_address=opts.bind_web_address,
        # # #     enable_store=False,
        # # #     message_bus="zmq",
        # # # ),
        # # ]

        # Auto-start agents now that all services are up
        if opts.autostart:
            for name, error in opts.aip.autostart():
                _log.error("error starting {!r}: {}\n".format(name, error))

        # Done with all start up process write a PID file

        with open(pid_file, "w+") as f:
            f.write(str(os.getpid()))

        if opts.enable_federation:
            # Touch the file to cause a reload for the watcher.
            fedfile = opts.volttron_home / "federation_config.json"
            fedfile.touch()

        _log.debug("Finished Startup of Platform.")

        # Wait for any service to stop, signaling exit
        try:
            gevent.wait(spawned_greenlets, count=1)
            _log.info("Some core service gevent stopped. shutting down. "
                      "This happens when vctl shutdown --platform is called")
        except KeyboardInterrupt:
            # When user hit ctrl+C to kill foreground volttron process it end here
            _log.info("SIGINT received; shutting down")
            control_service = service_repo.resolve(ControlService)
            # force a clean shutdown so that federation service message cache
            # gets persisted
            control_service.core.connection.send_vip("", "quit")
            gevent.wait(spawned_greenlets, count=1)
        except Exception as e:
            _log.exception(f"Unexpected Exception raised in VOLTTRON: {e}")
            _log.error("Stopping message bus and killing greenlets")
            # This should call the stop handler which in turn kills spawned greenlets
            # so shouldn't need a separate finally for killing spawned greenlets
            mb.stop()
    except Exception as e:
        _log.error(e)
        import traceback
        _log.error(traceback.print_exc())
    finally:
        _log.debug("AIP finally")
        # Stop the authenticator so its inproc socket and greenlet are released
        # cleanly rather than waiting for process exit.
        if options.auth_enabled:
            try:
                from volttron.types.auth import Authenticator
                _authenticator = service_repo.resolve(Authenticator)
                _authenticator.stop()
            except Exception:
                _log.exception("Failed to stop authenticator cleanly")
        opts.aip.finish()
        instance_file = str(VOLTTRON_INSTANCES_PATH)
        try:
            instances = load_create_store(instance_file)
            instances.pop(opts.volttron_home, None)
            instances.sync()
            if os.path.exists(pid_file):
                os.remove(pid_file)
        except Exception:
            _log.warning(f"Unable to load {VOLTTRON_INSTANCES_PATH}")
        _log.info("********************************************************************")
        _log.info("VOLTTRON PLATFORM HAS SHUTDOWN")
        _log.info("********************************************************************")


def build_arg_parser(options: ServerOptions) -> argparse.ArgumentParser:
    """
    Builds and returns an argument parser.

    :return: The argument parser.
    :rtype: argparse.ArgumentParser
    """

    from volttron.server.server_options import ServerOptions
    from volttron.types.events import volttron_home_set_evnt
    # This is set only to restrict the log level for the below packages,  not to make it more verbose
    # REASON: for enduser using -v or -vv, their intention is to see debug/info logs from agents and in that
    # usecase we don't want message bus or other server modules to flood the logs.
    # Developers who want to debug server should use logging config yml for fine grained control.
    default_levels_for_modules = {
        "volttron.server.decorators": logging.WARNING,
        "volttron.server.containers": logging.INFO,
        "volttron.loader": logging.WARNING,
        "volttron.server.run_server": logging.INFO,
        "volttron.client.decorators": logging.INFO,
        "volttron.messagebus": logging.INFO,
        "volttron.client.vip.agent.subsystems": logging.INFO,
        "volttron.auth": logging.WARNING,
        "volttron.services": logging.INFO,
    }
    [logging.getLogger(k).setLevel(v) for k, v in default_levels_for_modules.items()]

    volttron_home = os.path.normpath(cli.expandall(os.environ.get("VOLTTRON_HOME", "~/.volttron")))
    os.environ["VOLTTRON_HOME"] = volttron_home

    argv = sys.argv

    # Refuse to run as root
    if not getattr(os, "getuid", lambda: -1)():
        sys.stderr.write("%s: error: refusing to run as root to prevent "
                         "potential damage.\n" % os.path.basename(argv[0]))
        sys.exit(77)

    # Setup option parser
    parser = argparse.ArgumentParser(
        prog=os.path.basename(argv[0]),
        add_help=False,
        description="VOLTTRON platform service",
        usage="%(prog)s [OPTION]...",
        argument_default=argparse.SUPPRESS,
        epilog="Boolean options, which take no argument, may be inversed by "
        "prefixing the option with no- (e.g. --autostart may be "
        "inversed using --no-autostart).",
    )
    parser.add_argument(
        "-c",
        "--config",
        metavar="FILE",
        help="read configuration from FILE",
    )
    parser.add_argument(
        "-l",
        "--log",
        metavar="FILE",
        default=None,
        help="send log output to FILE instead of stderr",
    )
    parser.add_argument(
        "-L",
        "--log-config",
        metavar="FILE",
        help="read logging configuration from FILE",
    )
    parser.add_argument(
        "--log-level",
        metavar="LOGGER:LEVEL",
        action=LogLevelAction,
        help="override default logger logging level",
    )
    parser.add_argument(
        "--monitor",
        action="store_true",
        help="monitor and log connections (implies -v)",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action=cli.AddConstAction,
        const=10,
        dest="verboseness",
        help="decrease logger verboseness; may be used multiple times",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action=cli.AddConstAction,
        const=-10,
        dest="verboseness",
        help="increase logger verboseness; may be used multiple times",
    )
    parser.add_argument(
        "--verboseness",
        type=int,
        metavar="LEVEL",
        default=logging.WARNING,
        help="set logger verboseness",
    )
    parser.add_argument("--messagebus",
                        type=str,
                        default=options.messagebus,
                        help="The message bus to use during startup.")
    # parser.add_argument("--auth-service",
    #                     type=str,
    #                     default=options.auth_service,
    #                     help="The auth service to use for authentication of clients.")
    # parser.add_argument("--authentication-class",
    #                     type=str,
    #                     default=options.authentication_class,
    #                     help="Class used with the AuthService for authentication")
    # parser.add_argument("--authorization-class",
    #                     type=str,
    #                     default=options.authorization_class,
    #                     help="Class used with the AuthService for authorization")
    # parser.add_argument(
    #    '--volttron-home', env_var='VOLTTRON_HOME', metavar='PATH',
    #    help='VOLTTRON configuration directory')
    parser.add_argument("--auth-enabled",
                        action="store_true",
                        dest="auth_enabled",
                        help=argparse.SUPPRESS)
    parser.add_argument("--auth-disabled", action="store_false", dest="auth_enabled", help=argparse.SUPPRESS)
    parser.add_argument("--show-config", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dev",
                        action="store_true",
                        dest="dev_mode",
                        default=False,
                        help="development mode with poetry environment to build volttron libraries from source/pypi")
    parser.add_argument("--accept-env-changes",
                        action="store_true",
                        default=False,
                        help="when packages in the current Python environment were downgraded, installed from "
                        "another source or moved to another git commit since this VOLTTRON instance recorded them, "
                        "keep the environment, record it for the instance and start (compatible upgrades and "
                        "removals of packages nothing needs are recorded without this). The opposite direction of "
                        "--repair-missing; both may be given")
    parser.add_argument("--repair-missing",
                        action="store_true",
                        default=False,
                        help="when packages this VOLTTRON instance records are not installed in the current Python "
                        "environment, install them again as recorded, including those nothing requires (without "
                        "this, those nothing requires are dropped from the record, and the start is refused if "
                        "another package requires one). The opposite direction of --accept-env-changes; both may "
                        "be given")
    parser.add_argument("--poetry-project-exclude",
                        metavar="NAMES",
                        action="append",
                        default=[],
                        help="distributions (comma- or space-separated; may be repeated) to leave out of the poetry "
                        "project created from the environment on the first start")

    parser.add_argument("-h", "--help", action="help", default=argparse.SUPPRESS,
                        help="show this help message and exit")
    parser.add_argument("--version", action="version", default=argparse.SUPPRESS,
                        version="%(prog)s " + str(get_version()), help="show program's version number and exit")

    agents = parser.add_argument_group("agent options")
    agents.add_argument(
        "--autostart",
        action="store_true",
        help="automatically start enabled agents and services",
    )
    agents.add_argument(
        "--no-autostart",
        action="store_false",
        dest="autostart",
        help=argparse.SUPPRESS,
    )

    agents.add_argument(
        "--address",
        metavar="MESSAGE_BUS_ADDR",
        action="append",
        default=[],
        help="Address for binding to the message bus. Required for Federation.",
    )
    agents.add_argument(
        "--local-address",
        metavar="ZMQADDR",
        help="ZeroMQ URL to bind for local agent VIP connections",
    )

    agents.add_argument(
        "--instance-name",
        default=options.instance_name,
        help="The name of the VOLTTRON instance this command is starting up.",
    )
    agents.add_argument(
        "--enable-federation",
        action="store_true",
        help="Enable platform federation for connecting multiple VOLTTRON instances",
    )
    agents.add_argument(
        "--enable-federation-cache",
        action="store_true",
        help="Enable caching for federation messages. Ignored if federation is not enabled",
    )
    agents.add_argument(
        "--federation-cache-limit-gb",
        default=None,
        help="Set a limit in gb for federation cache if federation cache is enabled. Ignored otherwise",
    )
    agents.add_argument(
        "--federation-cache-limit-hours",
        default=None,
        help="Set a limit in hours for how long messages intended for external instances should be in held in cache."
             "Ignored if federation cache is not enabled",
    )
    agents.add_argument(
        "--disable-federation",
        action="store_false",
        dest="enable_federation",
        help=argparse.SUPPRESS,
    )
    agents.add_argument(
        "--disable-federation-cache",
        action="store_false",
        dest="enable_federation_cache",
        help=argparse.SUPPRESS,
    )
    agents.add_argument(
        "--federation-url",
        default=None,
        help="URL of federation registry service to connect to. Requires --address to be specified.",
    )
    # TODO: Determine if we need this
    # agents.add_argument(
    #     "--msgdebug",
    #     action="store_true",
    #     help="Route all messages to an agent while debugging.",
    # )
    # agents.add_argument(
    #     "--setup-mode",
    #     action="store_true",
    #     help="Setup mode flag for setting up authorization of external platforms.",
    # )
    agents.add_argument(
        "--agent-monitor-frequency",
        default=600,
        help="How often should the platform check for crashed agents and "
        "attempt to restart. Units=seconds. Default=600",
    )
    agents.add_argument(
        "--agent-isolation-mode",
        default=False,
        help="Set the server's umask to 007 so files it creates are not "
        "accessible to other users. This does not create separate agent users; "
        "use the secure-agent-users config option for that",
    )

    agents.add_argument("--server-messagebus-id", default="vip.server", help="A connection from the server")

    ipc = "ipc://%s$VOLTTRON_HOME/run/" % ("@" if sys.platform.startswith("linux") else "")

    parser.set_defaults(log=None,
                        log_config=None,
                        monitor=False,
                        verboseness=logging.WARNING,
                        volttron_home=options.volttron_home,
                        autostart=True,
                        address=options.address,
                        local_address=ipc + "vip.socket",
                        instance_name=options.instance_name,
                        resource_monitor=True,
                        msgdebug=None,
                        setup_mode=False,
                        agent_isolation_mode=False,
                        server_messagebus_id="vip.server",
                        enable_federation=False,
                        federation_url=None)

    return parser


# def main(argv=sys.argv):
#     import coloredlogs

#     from volttron.server.server_options import ServerOptions
#     from volttron.types.events import volttron_home_set_evnt
#     from volttron.utils.logs import setup_logging

#     # Refuse to run as root
#     if not getattr(os, "getuid", lambda: -1)():
#         sys.stderr.write("%s: error: refusing to run as root to prevent "
#                          "potential damage.\n" % os.path.basename(argv[0]))
#         sys.exit(77)

#     default_levels_for_modules = {
#         "volttron.server.decorators": logging.WARNING,
#         "volttron.server.containers": logging.INFO,
#         "volttron.loader": logging.WARNING,
#         "volttron.server.run_server": logging.INFO,
#         "volttron.client.decorators": logging.INFO,
#         "volttron.messagebus.zmq.socket": logging.INFO
#     }
#     [logging.getLogger(k).setLevel(v) for k, v in default_levels_for_modules.items()]

#     volttron_home = os.path.normpath(
#         cli.expandall(os.environ.get("VOLTTRON_HOME", "~/.volttron")))
#     os.environ["VOLTTRON_HOME"] = volttron_home

#     #load_volttron_packages()
#     # Setup option parser
#     parser = config.ArgumentParser(
#         prog=os.path.basename(argv[0]),
#         add_help=False,
#         description="VOLTTRON platform service",
#         usage="%(prog)s [OPTION]...",
#         argument_default=argparse.SUPPRESS,
#         epilog="Boolean options, which take no argument, may be inversed by "
#         "prefixing the option with no- (e.g. --autostart may be "
#         "inversed using --no-autostart).",
#     )
#     parser.add_argument(
#         "-c",
#         "--config",
#         metavar="FILE",
#         action="parse_config",
#         ignore_unknown=False,
#         sections=[None, "volttron"],
#         help="read configuration from FILE",
#     )
#     parser.add_argument(
#         "-l",
#         "--log",
#         metavar="FILE",
#         default=None,
#         help="send log output to FILE instead of stderr",
#     )
#     parser.add_argument(
#         "-L",
#         "--log-config",
#         metavar="FILE",
#         help="read logging configuration from FILE",
#     )
#     parser.add_argument(
#         "--log-level",
#         metavar="LOGGER:LEVEL",
#         action=LogLevelAction,
#         help="override default logger logging level",
#     )
#     parser.add_argument(
#         "--monitor",
#         action="store_true",
#         help="monitor and log connections (implies -v)",
#     )
#     parser.add_argument(
#         "-q",
#         "--quiet",
#         action="add_const",
#         const=10,
#         dest="verboseness",
#         help="decrease logger verboseness; may be used multiple times",
#     )
#     parser.add_argument(
#         "-v",
#         "--verbose",
#         action="add_const",
#         const=-10,
#         dest="verboseness",
#         help="increase logger verboseness; may be used multiple times",
#     )
#     parser.add_argument(
#         "--verboseness",
#         type=int,
#         metavar="LEVEL",
#         default=logging.WARNING,
#         help="set logger verboseness",
#     )
#     # parser.add_argument(
#     #    '--volttron-home', env_var='VOLTTRON_HOME', metavar='PATH',
#     #    help='VOLTTRON configuration directory')
#     parser.add_argument("--show-config", action="store_true", help=argparse.SUPPRESS)
#     parser.add_help_argument()
#     parser.add_version_argument(version="%(prog)s " + str(get_version()))

#     agents = parser.add_argument_group("agent options")
#     agents.add_argument(
#         "--autostart",
#         action="store_true",
#         inverse="--no-autostart",
#         help="automatically start enabled agents and services",
#     )
#     agents.add_argument(
#         "--no-autostart",
#         action="store_false",
#         dest="autostart",
#         help=argparse.SUPPRESS,
#     )
#     agents.add_argument(
#         "--address",
#         metavar="ZMQADDR",
#         action="append",
#         default=[],
#         help="ZeroMQ URL to bind for VIP connections",
#     )
#     agents.add_argument(
#         "--local-address",
#         metavar="ZMQADDR",
#         help="ZeroMQ URL to bind for local agent VIP connections",
#     )
#     agents.add_argument(
#         "--instance-name",
#         default=None,
#         help="The name of the instance that will be reported to "
#         "VOLTTRON central.",
#     )
#     agents.add_argument(
#         "--msgdebug",
#         action="store_true",
#         help="Route all messages to an agent while debugging.",
#     )
#     agents.add_argument(
#         "--setup-mode",
#         action="store_true",
#         help="Setup mode flag for setting up authorization of external platforms.",
#     )
#     parser.add_argument(
#         "--messagebus",
#         action="store",
#         default="zmq",
#         dest="messagebus",
#         help="set message to be used. valid values are zmq and rmq",
#     )
#     agents.add_argument(
#         "--agent-monitor-frequency",
#         default=600,
#         help="How often should the platform check for crashed agents and "
#         "attempt to restart. Units=seconds. Default=600",
#     )
#     agents.add_argument(
#         "--agent-isolation-mode",
#         default=False,
#         help="Require that agents run with their own users (this requires "
#         "running scripts/secure_user_permissions.sh as sudo)",
#     )

#     # XXX: re-implement control options
#     # on
#     # control.add_argument(
#     #    '--allow-root', action='store_true', inverse='--no-allow-root',
#     #    help='allow root to connect to control socket')
#     # control.add_argument(
#     #    '--no-allow-root', action='store_false', dest='allow_root',
#     #    help=argparse.SUPPRESS)
#     # control.add_argument(
#     #    '--allow-users', action='store_list', metavar='LIST',
#     #    help='users allowed to connect to control socket')
#     # control.add_argument(
#     #    '--allow-groups', action='store_list', metavar='LIST',
#     #    help='user groups allowed to connect to control socket')

#     ipc = "ipc://%s$VOLTTRON_HOME/run/" % ("@" if sys.platform.startswith("linux") else "")

#     parser.set_defaults(
#         log=None,
#         log_config=None,
#         monitor=False,
#         verboseness=logging.WARNING,
#         volttron_home=volttron_home,
#         autostart=True,
#         address=[],
#         local_address=ipc + "vip.socket",
#         _instance_name=None,
#     # allow_root=False,
#     # allow_users=None,
#     # allow_groups=None,
#         verify_agents=True,
#         resource_monitor=True,
#     # mobility=True,
#         msgdebug=None,
#         setup_mode=False,
#     # Type of underlying message bus to use - ZeroMQ or RabbitMQ
#         messagebus="zmq",
#     )

#     # Parse and expand options
#     args = argv[1:]
#     conf = os.path.join(volttron_home, "config")
#     if os.path.exists(conf) and "SKIP_VOLTTRON_CONFIG" not in os.environ:
#         # command line args get preference over same args in config file
#         args = args + ["--config", conf]
#     logging.getLogger().setLevel(logging.NOTSET)
#     opts = parser.parse_args(args)

#     load_messagebus_module(opts.messagebus)

#     start_volttron_process(opts)


def _main():
    """Entry point for scripts."""
    try:
        sys.exit(run_server())
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        # Python prints the traceback to stderr on the way out; put it in the configured log as well, unless that log
        # is stderr itself (volttron-core#397).
        if logging_configured() and not logging_only_to_stderr():
            _log.exception(f"VOLTTRON stopped: {exc}")
        raise


if __name__ == "__main__":
    _main()
