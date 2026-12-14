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
Role-Policy-Sync is a daemon to synchronise the roles of Rucio with the roles defined by the policy package.
"""

import logging
import threading
from typing import TYPE_CHECKING, Optional

import rucio.db.sqla.util
from rucio.common import exception
from rucio.common.logging import setup_logging
from rucio.core import permission
from rucio.core.role import is_rbac_enabled, sync_roles_from_policy_package
from rucio.daemons.common import HeartbeatHandler, run_daemon
from rucio.db.sqla.constants import DatabaseOperationType
from rucio.db.sqla.session import db_session

if TYPE_CHECKING:
    from types import FrameType

graceful_stop = threading.Event()
DAEMON_NAME = 'role-policy-sync'


def run_once(heartbeat_handler: HeartbeatHandler, **_kwargs) -> None:
    """
    One iteration of the daemon: synchronise the roles of Rucio with the roles defined by the policy package.
    """
    _, _, logger = heartbeat_handler.live()

    if not is_rbac_enabled():
        logger(logging.INFO, 'RBAC is disabled, nothing to synchronise')
        return

    roles = permission.get_roles()
    if not roles:
        # without this check, the synchronisation would delete every role which is not locked
        logger(logging.INFO, 'The policy package defines no role (no policy package, no role module, or no role in it), nothing to synchronise')
        return

    for role, definition in sorted(roles.items()):
        logger(logging.INFO, 'The policy package defines the role %s: %s', role, definition['description'] or '(no description)')

    with db_session(DatabaseOperationType.WRITE) as session:
        report = sync_roles_from_policy_package(session=session)

    for role in report['created']:
        logger(logging.INFO, 'Created the role %s', role)
    for updated in report['updated']:
        logger(logging.INFO, 'Updated the description of the role %s: %s -> %s', updated['role'], updated['previous_description'], updated['description'])
    for role in report['deleted']:
        logger(logging.INFO, 'Deleted the role %s', role)
    for granted in report['permissions_granted']:
        logger(logging.INFO, 'Granted the role %s the DID permission %s on %s', granted['role'], granted['operations'], granted['did_pattern'])
    for updated in report['permissions_updated']:
        logger(logging.INFO, 'Updated the DID permission of the role %s on %s: %s -> %s', updated['role'], updated['did_pattern'], updated['previous_operations'], updated['operations'])
    for removed in report['permissions_removed']:
        logger(logging.INFO, 'Removed the DID permission %s of the role %s on %s', removed['operations'], removed['role'], removed['did_pattern'])
    for role in report['permissions_not_applied']:
        logger(logging.WARNING, 'The policy package lists DID permissions for the locked role %s, which are not applied: unlock the role to let the policy package manage them', role)
    logger(logging.INFO, report['summary'])


def stop(signum: Optional[int] = None, frame: Optional["FrameType"] = None) -> None:
    """
    Graceful exit.
    """
    graceful_stop.set()


def run(once: bool = False, sleep_time: int = 86400) -> None:
    """
    Starts up the Role-Policy-Sync daemon.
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
