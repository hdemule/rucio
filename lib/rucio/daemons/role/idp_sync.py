# Copyright European Organization for Nuclear Research (CERN) since 2012
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""
Role-IdP-Sync is a daemon to synchronise the role assignments of the accounts with an identity provider (IdP).
"""

import logging
import threading
from typing import TYPE_CHECKING, Optional

import rucio.db.sqla.util
from rucio.common import exception
from rucio.common.logging import setup_logging
from rucio.daemons.common import HeartbeatHandler, run_daemon

if TYPE_CHECKING:
    from types import FrameType

graceful_stop = threading.Event()
DAEMON_NAME = 'role-idp-sync'


def run_once(heartbeat_handler: HeartbeatHandler, **_kwargs) -> None:
    """
    One iteration of the daemon: synchronise the role assignments of the accounts with the IdP.
    """
    _, _, logger = heartbeat_handler.live()
    # TODO: fetch the roles of the accounts from the IdP and apply them with rucio.core.role.sync_account_roles_from_idp
    logger(logging.INFO, 'The synchronisation with the IdP is not implemented yet, nothing to do')


def stop(signum: Optional[int] = None, frame: Optional["FrameType"] = None) -> None:
    """
    Graceful exit.
    """
    graceful_stop.set()


def run(once: bool = False, sleep_time: int = 3600) -> None:
    """
    Starts up the Role-IdP-Sync daemon.
    """
    setup_logging(process_name=DAEMON_NAME)

    if rucio.db.sqla.util.is_old_db():
        raise exception.DatabaseException('Database was not updated, daemon won\'t start')

    run_daemon(
        once=once,
        graceful_stop=graceful_stop,
        executable=DAEMON_NAME,
        partition_wait_time=0,
        sleep_time=sleep_time,
        run_once_fnc=run_once,
    )
