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

import os
from pathlib import Path

import gevent
import pytest

from volttron.utils import ClientContext


@pytest.fixture
def undocontext():
    """Start and end without a cached VOLTTRON_HOME. ClientContext caches the first home it is asked for, and other
    test modules (test_certs, the vctl plugin tests) ask with a temporary one, so a test that expects a different
    home must not inherit theirs."""
    ClientContext.__volttron_home__ = None
    yield
    ClientContext.__volttron_home__ = None


def test_default_VOLTTRON_HOME(undocontext, monkeypatch, tmp_path):
    monkeypatch.delenv("VOLTTRON_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))       # the default home is created: not in the real home directory
    # must be ~/.volttron as default
    path = Path("~/.volttron").expanduser().resolve()

    assert str(path) == ClientContext.get_volttron_home()
    assert Path(path).exists()


def test_can_use_VOLTTRON_HOME_DIR(create_volttron_home_fun_scope, monkeypatch, undocontext):

    original_volttron_home = create_volttron_home_fun_scope
    monkeypatch.setenv("VOLTTRON_HOME", original_volttron_home)

    volttron_home = ClientContext.get_volttron_home()

    assert original_volttron_home == volttron_home
    assert Path(volttron_home).exists()


def test_change_VOLTTRON_HOME_raises_exception(create_volttron_home_fun_scope, monkeypatch,
                                               undocontext):

    volttron_home = ClientContext.get_volttron_home()

    monkeypatch.setenv("VOLTTRON_HOME", "~/differnt_vhome")

    with pytest.raises(ValueError):
        other_vhome = ClientContext.get_volttron_home()

    monkeypatch.setenv("VOLTTRON_HOME", volttron_home)

    assert volttron_home == ClientContext.get_volttron_home()


def test_context_in_gevent(create_volttron_home_fun_scope, monkeypatch, undocontext):

    # random volttron_home
    my_original = create_volttron_home_fun_scope

    def in_gevent():
        nonlocal my_original
        changed = "/tmp/volttron/test/t1"
        monkeypatch.setenv("VOLTTRON_HOME", changed)
        with pytest.raises(ValueError):
            ClientContext.get_volttron_home()
        # if we got here then we know we raised an error like it
        # was supposed to happen, so reset the VOLTTRON_HOME back
        # to what it was originally.
        monkeypatch.setenv("VOLTTRON_HOME", my_original)
        # make sure the path didn't get created during this.
        assert not os.path.exists(changed)

    monkeypatch.setenv("VOLTTRON_HOME", my_original)
    original = ClientContext.get_volttron_home()
    assert my_original == original

    glet = gevent.spawn(in_gevent)

    gevent.joinall([glet])
    assert my_original == ClientContext.get_volttron_home()
