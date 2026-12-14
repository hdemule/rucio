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

Each run, it lists the users of the IdP through SCIM (RFC 7644), and gives each active user's Rucio account
the roles named by the user's groups directly below a roles group: membership of `data-management/roles/admin` gives
the role `admin`. The account of a user is the one holding its OIDC identity (`SUB=<SCIM id>, ISS=<issuer>`);
if several accounts hold it, only its default account is synchronised, and this is reported as an error.
The daemon never creates an account, an identity or a scope: a user without an account is skipped.

Settings, in rucio.cfg:

- [rbac] idp_issuer: the entry of [oidc] idpsecrets of the IdP. Its client (`client_id`, `client_secret`)
  must be allowed the client_credentials grant and the scim:read scope at the IdP. Unset: nothing is done.
- [rbac] idp_roles_group: the IdP group whose subgroups are the roles.
- [rbac] idp_users_group (optional): only the members of this IdP group are synchronised, the roles of
  the other accounts are left alone.

Any error of the IdP aborts the run before anything is written, so the roles stay as they are until the next
run. The synchronisation of each account, done by `rucio.core.role.sync_account_roles_from_idp`, is its own
transaction: an account failing does not undo the others.
"""

import json
import logging
import threading
from typing import TYPE_CHECKING, Any, Optional

import requests

import rucio.db.sqla.util
from rucio.common import exception
from rucio.common.config import config_get
from rucio.common.logging import setup_logging
from rucio.core.account import get_account
from rucio.core.identity import get_default_account, list_accounts_for_identity
from rucio.core.oidc import oidc_identity_string
from rucio.core.role import is_rbac_enabled, list_roles, sync_account_roles_from_idp
from rucio.daemons.common import HeartbeatHandler, run_daemon
from rucio.db.sqla.constants import AccountStatus, DatabaseOperationType, IdentityType
from rucio.db.sqla.session import db_session

if TYPE_CHECKING:
    from types import FrameType

graceful_stop = threading.Event()
DAEMON_NAME = 'role-idp-sync'

REQUEST_TIMEOUT = (10, 30)
SCIM_PAGE_SIZE = 100


def _get_idp_settings() -> Optional[dict[str, str]]:
    """
    Read which IdP to synchronise the role assignments with, and how to reach it.

    :returns: None if no IdP is configured (`idp_issuer` of section `rbac` unset), otherwise the 'issuer' URL of
              the IdP, the 'client_id' and 'client_secret' of its client, the 'roles_group', and the
              'users_group' ('' to synchronise every user).
    :raises ConfigurationError: If the IdP is configured but `idp_roles_group` is missing, or idpsecrets.json
                                cannot be read or has no usable entry for it.
    """
    issuer_key = config_get('rbac', 'idp_issuer', raise_exception=False, default=None)
    if not issuer_key:
        return None

    roles_group = (config_get('rbac', 'idp_roles_group', raise_exception=False, default=None) or '').strip().strip('/')
    if not roles_group:
        raise exception.ConfigurationError("Option 'idp_roles_group' of section 'rbac' must be set along with 'idp_issuer'.")
    users_group = (config_get('rbac', 'idp_users_group', raise_exception=False, default=None) or '').strip().strip('/')

    idpsecrets = config_get('oidc', 'idpsecrets', raise_exception=False, default=None)
    if not idpsecrets:
        raise exception.ConfigurationError("Option 'idpsecrets' of section 'oidc' must be set to synchronise the roles with an IdP.")
    try:
        with open(idpsecrets) as idpsecrets_file:
            entry = json.load(idpsecrets_file)[issuer_key]
        # the secrets are stripped, as a value stored with a trailing newline is easily missed
        settings = {'issuer': entry['issuer'], 'client_id': entry['client_id'].strip(), 'client_secret': entry['client_secret'].strip()}
    except (OSError, ValueError) as error:
        raise exception.ConfigurationError("Cannot read %s: %s" % (idpsecrets, error))
    except (KeyError, TypeError, AttributeError):
        raise exception.ConfigurationError("%s has no entry '%s' with an 'issuer', a 'client_id' and a 'client_secret'." % (idpsecrets, issuer_key))

    settings['roles_group'] = roles_group
    settings['users_group'] = users_group
    return settings


def _get_token(issuer: str, client_id: str, client_secret: str) -> str:
    """
    Get an access token allowed to read the users of the IdP, by the OAuth2 client credentials grant.

    :raises requests.RequestException: If the IdP cannot be reached or refuses the client.
    :raises RucioException: If the IdP answers without a token endpoint or without a token.
    """
    response = requests.get(issuer.rstrip('/') + '/.well-known/openid-configuration', timeout=REQUEST_TIMEOUT)
    response.raise_for_status()
    token_endpoint = response.json().get('token_endpoint')
    if not token_endpoint:
        raise exception.RucioException('The IdP %s publishes no token endpoint.' % issuer)

    response = requests.post(token_endpoint,
                             data={'grant_type': 'client_credentials', 'client_id': client_id, 'client_secret': client_secret, 'scope': 'scim:read'},
                             timeout=REQUEST_TIMEOUT)
    response.raise_for_status()
    token = response.json().get('access_token')
    if not token:
        raise exception.RucioException('The IdP %s gave no access token to the client %s.' % (issuer, client_id))
    return token


def _list_idp_users(issuer: str, token: str) -> list[dict[str, Any]]:
    """
    List all the users of the IdP, page by page, through SCIM.

    :raises requests.RequestException: If a page cannot be read: the listing is complete or there is none.
    :raises RucioException: If a page is not a SCIM list response.
    """
    users: list[dict[str, Any]] = []
    start_index = 1
    while True:
        response = requests.get(issuer.rstrip('/') + '/scim/Users',
                                headers={'Authorization': 'Bearer %s' % token},
                                params={'startIndex': start_index, 'count': SCIM_PAGE_SIZE},
                                timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        page = response.json()
        resources = page.get('Resources', []) if isinstance(page, dict) else None
        if not isinstance(resources, list) or not all(isinstance(user, dict) and user.get('id') for user in resources):
            raise exception.RucioException('The IdP %s answered the listing of its users with something else than SCIM users.' % issuer)
        if not resources:
            return users
        users.extend(resources)
        start_index += len(resources)
        if start_index > page.get('totalResults', len(users)):
            return users


def _user_groups(user: dict[str, Any]) -> list[str]:
    """The groups of an IdP user, by their full path (e.g. 'data-management/roles/admin')."""
    return [group.get('display', '') for group in user.get('groups') or [] if isinstance(group, dict)]


def _user_roles(user: dict[str, Any], roles_group: str) -> list[str]:
    """The roles of an IdP user: its groups directly below the roles group ('data-management/roles/admin' gives 'admin')."""
    prefix = roles_group + '/'
    return sorted({group[len(prefix):] for group in _user_groups(user) if group.startswith(prefix) and '/' not in group[len(prefix):] and group[len(prefix):]})


def _user_name(user: dict[str, Any]) -> str:
    """The name of an IdP user, its SCIM id if it has none."""
    return user.get('userName') or user['id']


def _role_problem(role: str, known_roles: dict[str, dict[str, Any]]) -> Optional[str]:
    """Why a role supplied by the IdP cannot be given by the IdP to an account, None if it can."""
    if role not in known_roles:
        return 'does not exist in Rucio'
    if not known_roles[role]['assignable']:
        return 'not assignable in Rucio'
    return None


def _describe_changes(report: dict[str, Any]) -> str:
    """What the synchronisation did to the assignments of an account, in one line."""
    def _role(entry: dict[str, Any]) -> str:
        return entry['role'] if entry['expires_at'] is None else '%s (until %s)' % (entry['role'], entry['expires_at'])

    parts = []
    if report['added']:
        parts.append('added ' + ', '.join(_role(entry) for entry in report['added']))
    removed = ['%s (expired)' % entry['role'] for entry in report['removed_expired']] + \
              ['%s (no longer supplied)' % entry['role'] for entry in report['removed_unsupplied']]
    if removed:
        parts.append('removed ' + ', '.join(removed))
    for entry in report['updated']:
        parts.append('expiry of %s changed from %s to %s' % (entry['role'], entry['previous_expires_at'] or 'never', entry['expires_at'] or 'never'))
    return '; '.join(parts)


def _describe_warnings(report: dict[str, Any]) -> str:
    """What the synchronisation could not do to the assignments of an account, in one line."""
    parts = ['%s is not assignable in Rucio, left alone' % entry['role'] for entry in report['held_back']]
    parts += ['%s does not exist in Rucio, not assigned' % role for role in report['unknown']]
    parts += ['%s is supplied with an expiry date already past (%s), ignored' % (entry['role'], entry['expires_at']) for entry in report['ignored_expired']]
    return '; '.join(parts)


def _sync_user(user: dict[str, Any], issuer: str, roles_group: str, warnings: list[tuple[str, str]], errors: list[tuple[str, str]]) -> Optional[dict[str, Any]]:
    """
    Synchronise the role assignments of the account holding the OIDC identity of an IdP user with its groups.

    A user whose account is not synchronised is added, with the reason, to the warnings or to the errors.

    :returns: The report of :func:`rucio.core.role.sync_account_roles_from_idp`, None if the user's account was not synchronised.
    """
    identity = oidc_identity_string(user['id'], issuer)
    roles = _user_roles(user, roles_group)

    with db_session(DatabaseOperationType.READ) as session:
        accounts = list_accounts_for_identity(identity, IdentityType.OIDC, session=session)
    if not accounts:
        warnings.append((_user_name(user), 'no Rucio account holds the identity %s, skipped' % identity))
        return None
    account = accounts[0]
    if len(accounts) > 1:
        # a Rucio identity may be mapped to several accounts (e.g. a personal and a group account): giving all of them
        # the roles of the person would give them to everyone using a shared account, so only the account the identity
        # logs into is synchronised, chosen as at an OIDC login
        with db_session(DatabaseOperationType.READ) as session:
            account = get_default_account(identity, IdentityType.OIDC, oldest_if_none=True, session=session)
        errors.append((_user_name(user), 'the identity %s is mapped to several accounts (%s): the roles could not be synchronised for all of them, only for its default account %s'
                       % (identity, ', '.join(sorted(str(holder) for holder in accounts)), account)))

    with db_session(DatabaseOperationType.WRITE) as session:
        status = get_account(account, session=session).status
        if status != AccountStatus.ACTIVE:
            warnings.append((str(account), 'the account is %s, skipped' % status.name))
            return None
        return sync_account_roles_from_idp(account, roles, session=session)


def run_once(heartbeat_handler: HeartbeatHandler, **_kwargs) -> None:
    """
    One iteration of the daemon: synchronise the role assignments of the accounts with the IdP.
    """
    _, _, logger = heartbeat_handler.live()

    if not is_rbac_enabled():
        logger(logging.INFO, 'RBAC is disabled, nothing to synchronise')
        return

    settings = _get_idp_settings()
    if settings is None:
        logger(logging.INFO, "No IdP configured (option 'idp_issuer' of section 'rbac'), nothing to synchronise")
        return
    issuer, roles_group, users_group = settings['issuer'], settings['roles_group'], settings['users_group']

    # everything is read from the IdP before anything is written: an IdP failing aborts the run here
    token = _get_token(issuer, settings['client_id'], settings['client_secret'])
    users = _list_idp_users(issuer, token)
    active_users = [user for user in users if user.get('active', False)]
    selected_users = [user for user in active_users if not users_group or users_group in _user_groups(user)]
    logger(logging.INFO, 'Synchronising the roles with the subgroups of %s at %s%s: %d user(s), %d active, %d selected',
           roles_group, issuer, ', for the members of %s' % users_group if users_group else '',
           len(users), len(active_users), len(selected_users))

    if users_group and active_users and not selected_users:
        # more likely a misspelt group than a group without any member
        seen = sorted({group for user in active_users for group in _user_groups(user) if group})
        raise exception.ConfigurationError("The group '%s' (option 'idp_users_group' of section 'rbac') has none of the %d active users of the IdP as a member; their groups are: %s"
                                           % (users_group, len(active_users), ', '.join(seen)))

    logger(logging.INFO, 'Selected users: %s', ', '.join(sorted(_user_name(user) for user in selected_users)) or 'none')

    # how many of the selected users the IdP supplies each role to, and whether Rucio lets the IdP give it
    supplied: dict[str, int] = {}
    for user in selected_users:
        for role in _user_roles(user, roles_group):
            supplied[role] = supplied.get(role, 0) + 1
    with db_session(DatabaseOperationType.READ) as session:
        known_roles = {entry['role']: entry for entry in list_roles(session=session)}
    logger(logging.INFO, 'Roles supplied by the IdP:%s', '' if supplied else ' none')
    for role, count in sorted(supplied.items()):
        problem = _role_problem(role, known_roles)
        if problem:
            logger(logging.WARNING, '  - %s (%d user(s)) /!\\ %s', role, count, problem)
        else:
            logger(logging.INFO, '  - %s (%d user(s))', role, count)

    reports: list[dict[str, Any]] = []
    warnings: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    for user in selected_users:
        if graceful_stop.is_set():
            break
        try:
            report = _sync_user(user, issuer, roles_group, warnings, errors)
        except Exception as error:
            errors.append((_user_name(user), 'cannot be synchronised: %s' % error))
            continue
        if report is not None:
            reports.append(report)
            if _describe_warnings(report):
                warnings.append((report['account'], _describe_warnings(report)))
    reports.sort(key=lambda report: report['account'])
    changed = [report for report in reports if _describe_changes(report)]

    logger(logging.INFO, 'Summary: %d of %d synchronised account(s) changed', len(changed), len(reports))
    for label, count, level in (
            ('assignments added', sum(len(report['added']) for report in reports), logging.INFO),
            ('assignments removed', sum(len(report['removed_expired']) + len(report['removed_unsupplied']) for report in reports), logging.INFO),
            ('expiry dates changed', sum(len(report['updated']) for report in reports), logging.INFO),
            ('warnings', len(warnings), logging.WARNING),
            ('errors', len(errors), logging.ERROR)):
        logger(level if count else logging.INFO, '  %-21s %d', label + ':', count)

    # what was done, then, at DEBUG, the details and the accounts left as they were
    logger(logging.INFO, 'Changes:%s', '' if changed else ' none')
    for report in reports:
        changes = _describe_changes(report)
        if changes:
            logger(logging.INFO, '  - %s: %s', report['account'], changes)
            for line in report['messages'][1:]:
                if line.strip() and line != report['summary']:
                    logger(logging.DEBUG, '      %s', line.strip())
        else:
            logger(logging.DEBUG, '  - %s: unchanged, holds %s', report['account'], ', '.join(entry['role'] for entry in report['current']) or 'no role')

    for title, entries, level in (('Warnings', warnings, logging.WARNING), ('Errors', errors, logging.ERROR)):
        if entries:
            logger(level, '%s:', title)
            for name, text in sorted(entries):
                logger(level, '  - %s: %s', name, text)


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
