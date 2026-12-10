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

import json
import logging
import threading
from typing import TYPE_CHECKING, Optional

import rucio.db.sqla.util
from rucio.common import exception
from rucio.common.config import config_get
from rucio.common.logging import setup_logging
from rucio.core.role import is_rbac_enabled
from rucio.daemons.common import HeartbeatHandler, run_daemon

if TYPE_CHECKING:
    from types import FrameType

graceful_stop = threading.Event()
DAEMON_NAME = 'role-idp-sync'

# ----------------------------------------------------------------------------------------------
# PLAN: how the synchronisation with the IdP is to work (only step 1 is implemented)
#
# The daemon replaces the role part of the IAM -> Rucio cron job: it assigns and removes the roles of
# accounts which already exist, it never creates an account, an identity or a scope.
#
# 1. Configuration [done, see `_get_idp_settings`]
#    - rucio.cfg, section [rbac]: `idp_issuer`, the entry of [oidc] idpsecrets to use (as [oidc]
#      admin_issuer), and `idp_roles_group`, the IdP group whose subgroups are the roles.
#    - idpsecrets.json, entry `idp_issuer`: its "issuer" URL and its "SCIM" client, registered at the IdP
#      with the client_credentials grant and the scim:read scope (granted by an IdP admin).
#    - Not configured: the daemon does nothing. Misconfigured: it raises, run_daemon logs it every run.
#
# 2. Token: OAuth2 client credentials grant
#    - GET {issuer}/.well-known/openid-configuration -> "token_endpoint" (rather than assuming {issuer}/token).
#    - POST token_endpoint: grant_type=client_credentials, client_id, client_secret, scope=scim:read
#      -> "access_token", valid ~1h: one token per run is enough.
#    - With `requests`, already a dependency of Rucio, with a timeout, and raise_for_status().
#
# 3. Users: SCIM (RFC 7644), GET {issuer}/scim/Users?startIndex=1&count=100, "Authorization: Bearer <token>"
#    - Paginated: follow startIndex until it passes "totalResults"; a page failing fails the whole run.
#    - Each user: "id" (in IAM, the "sub" of its tokens), "active", "groups": [{"display": "rucio/roles/admin"}, ...]
#      (IAM names a subgroup by its full path).
#
# 4. Groups -> roles
#    - The roles of a user are its groups directly below `idp_roles_group`: "rucio/roles/admin" -> "admin".
#      A deeper group ("rucio/roles/admin/x") or a group elsewhere is ignored.
#    - An inactive user ("active": false) supplies no role.
#    - The role names must be those of Rucio: an unknown or non-assignable role is reported and left
#      alone by sync_account_roles_from_idp (rucio.core.role).
#
# 5. User -> Rucio account: its OIDC identity
#    - identity = rucio.core.oidc.oidc_identity_string(user["id"], issuer), i.e. "SUB=<id>, ISS=<issuer>",
#      the issuer byte for byte (trailing slash included).
#    - accounts = rucio.core.identity.list_accounts_for_identity(identity, IdentityType.OIDC, session=...)
#    - No account: skip the user, creating accounts is not this daemon's job.
#
# 6. Apply: rucio.core.role.sync_account_roles_from_idp(account, roles, session=...) per account, in its
#    own write session (db_session(DatabaseOperationType.WRITE)), so that one account failing does not undo
#    the others; log its report["summary"] (and report["messages"] at DEBUG).
#
# 7. Accounts gone from the IdP [to decide]
#    - The OIDC identities of this issuer in Rucio which no SCIM user matched (user deleted from the IdP):
#      synchronise their accounts with no role. Only after a complete listing, see 8.
#
# 8. Safety: a bad answer of the IdP must never look like "nobody has a role"
#    - Any error of the IdP (token refused, a page failing, a malformed answer) aborts the run before any
#      write: the roles stay as they are and run_daemon retries at the next run.
#    - Refuse an empty listing when Rucio holds OIDC identities of this issuer (as the cron job refuses a
#      group filter matching no user).
#    - Never log the client secret nor the token.
#
# 9. Several replicas [later, optional]
#    - Share the users between the workers with heartbeat_handler.live() (worker_number, total_workers),
#      e.g. by a hash of the SCIM id, as other daemons do; one replica is enough for a few thousand users.
#
# 10. Tests
#    - tests/test_daemons.py already checks the daemon refuses an old database.
#    - Unit tests of steps 2-6 with the HTTP calls faked (monkeypatched requests, canned SCIM pages), and
#      the role assignments checked in the database, including the safety rules of 8.
#
# 11. Trying it in the dev environment
#    - docker compose --profile iam up -d: IAM at https://indigoiam/, whose "SCIM" client (rucio_scim)
#      has client_credentials and scim:read already; rucio_default.cfg sets idp_issuer = indigoiam and
#      idp_roles_group = rucio/roles.
#    - In the IAM web UI (as admin), create the groups rucio, rucio/roles and rucio/roles/<role> for
#      roles defined in Rucio, and add the admin user to some of them.
#    - tools/bootstrap_tests.py links the IAM admin ("SUB=73f16d93-2441-4a50-88ff-85360d78c6b5,
#      ISS=https://indigoiam/") to the root account: its roles follow the admin's groups.
#    - rucio-role-idp-sync --run-once, then rucio role account list (or list_account_roles) for root.
#
# 12. Deployment (rucio-k8s)
#    - A Deployment running RUCIO_DAEMON=role-idp-sync with the idp-clients secret mounted at
#      /opt/rucio/etc/idpsecrets.json (as the other daemons), and RUCIO_CFG_RBAC_IDP_ISSUER /
#      RUCIO_CFG_RBAC_IDP_ROLES_GROUP set; its "SCIM" entry must hold a client with scim:read (it may be
#      the login client, as the cron job uses today).
#    - Then drop the rbacRolesGroup part of the IAM sync cron job.
# ----------------------------------------------------------------------------------------------


def _get_idp_settings() -> Optional[dict[str, str]]:
    """
    Read which IdP to synchronise the role assignments with, and how to reach it, see step 1 of the plan above.

    :returns: None if no IdP is configured (`idp_issuer` of section `rbac` unset), otherwise the 'issuer' URL of
              the IdP, the 'client_id' and 'client_secret' of its SCIM client, and the 'roles_group'.
    :raises ConfigurationError: If the IdP is configured but `idp_roles_group` is missing, or idpsecrets.json
                                cannot be read or has no usable entry for it.
    """
    issuer_key = config_get('rbac', 'idp_issuer', raise_exception=False, default=None)
    if not issuer_key:
        return None

    roles_group = (config_get('rbac', 'idp_roles_group', raise_exception=False, default=None) or '').strip().strip('/')
    if not roles_group:
        raise exception.ConfigurationError("Option 'idp_roles_group' of section 'rbac' must be set along with 'idp_issuer'.")

    idpsecrets = config_get('oidc', 'idpsecrets', raise_exception=False, default=None)
    if not idpsecrets:
        raise exception.ConfigurationError("Option 'idpsecrets' of section 'oidc' must be set to synchronise the roles with an IdP.")
    try:
        with open(idpsecrets) as idpsecrets_file:
            entry = json.load(idpsecrets_file)[issuer_key]
        settings = {'issuer': entry['issuer'], 'client_id': entry['SCIM']['client_id'], 'client_secret': entry['SCIM']['client_secret']}
    except (OSError, ValueError) as error:
        raise exception.ConfigurationError("Cannot read %s: %s" % (idpsecrets, error))
    except (KeyError, TypeError):
        raise exception.ConfigurationError("%s has no entry '%s' with an 'issuer' and a 'SCIM' client ('client_id' and 'client_secret')." % (idpsecrets, issuer_key))

    settings['roles_group'] = roles_group
    return settings


def run_once(heartbeat_handler: HeartbeatHandler, **_kwargs) -> None:
    """
    One iteration of the daemon: synchronise the role assignments of the accounts with the IdP, see the plan above.
    """
    _, _, logger = heartbeat_handler.live()

    if not is_rbac_enabled():
        logger(logging.INFO, 'RBAC is disabled, nothing to synchronise')
        return

    settings = _get_idp_settings()
    if settings is None:
        logger(logging.INFO, "No IdP configured (option 'idp_issuer' of section 'rbac'), nothing to synchronise")
        return

    logger(logging.INFO, 'Would synchronise the roles with the subgroups of %s at %s, through the SCIM client %s: not implemented yet',
           settings['roles_group'], settings['issuer'], settings['client_id'])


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
