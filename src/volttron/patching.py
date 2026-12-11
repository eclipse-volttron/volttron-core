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
"""The gevent monkey patching every VOLTTRON process applies: the server, agents (through ``volttron.client``) and
vctl.

VOLTTRON needs ``socket``, ``ssl`` and ``os`` cooperative, and ``subprocess`` with ``os``: since gevent 25.8.1 the
patched ``os`` closes pipe ends through the hub, so an unpatched ``subprocess.Popen`` blocks reading its error pipe
for a close the blocked hub never performs, and every subprocess call hangs. Threads stay real threads, and ``time``
is not patched: code that must not block the hub uses ``gevent.sleep``.

This module imports only ``gevent.monkey``, so it can run before anything else is imported.
"""
from gevent import monkey

__all__ = ["PATCHED", "monkey_patch"]

# The modules patched, in the order gevent patches them.
PATCHED = ("socket", "ssl", "os", "subprocess")


def monkey_patch() -> None:
    """Patch the modules in :data:`PATCHED` that are not patched yet. Safe to call more than once, and from code
    that another VOLTTRON entry point has already patched (the server uses the client)."""
    for name in PATCHED:
        if not monkey.is_module_patched(name):
            getattr(monkey, f"patch_{name}")()
