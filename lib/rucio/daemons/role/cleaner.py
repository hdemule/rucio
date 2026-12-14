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
Role-Cleaner is a daemon to remove the expired role assignments of every account.
"""

import logging
import threading
from typing import TYPE_CHECKING, Optional

import rucio.db.sqla.util
from rucio.common import exception
from rucio.common.logging import setup_logging
from rucio.core.role import clean_expired_account_roles, is_rbac_enabled
from rucio.daemons.common import HeartbeatHandler, run_daemon
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import db_session

if TYPE_CHECKING:
    from types import FrameType

graceful_stop = threading.Event()
DAEMON_NAME = 'role-cleaner'


def run_once(heartbeat_handler: HeartbeatHandler, **_kwargs) -> None:
    """
    One iteration of the daemon: remove the expired role assignments of every account.
    """
    _, _, logger = heartbeat_handler.live()

    if not is_rbac_enabled():
        logger(logging.INFO, 'RBAC is disabled, nothing to clean')
        return

    with db_session(DatabaseOperationType.WRITE) as session:
        report = clean_expired_account_roles(session=session)

    for removed in report['removed']:
        logger(logging.DEBUG, 'Removed the role %s of the account %s, expired on %s', removed['role'], removed['account'], removed['expires_at'])
    logger(logging.INFO, report['summary'])


def stop(signum: Optional[int] = None, frame: Optional["FrameType"] = None) -> None:
    """
    Graceful exit.
    """
    graceful_stop.set()


def run(once: bool = False, sleep_time: int = 86400) -> None:
    """
    Starts up the Role-Cleaner daemon.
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
