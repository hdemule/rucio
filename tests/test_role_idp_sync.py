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

import json
import logging

import pytest
import requests
from sqlalchemy import delete, update

from rucio.common.exception import ConfigurationError, RucioException
from rucio.common.utils import generate_uuid
from rucio.core import role as core_role
from rucio.core.account import update_account
from rucio.core.identity import add_account_identity
from rucio.core.oidc import oidc_identity_string
from rucio.daemons.role import idp_sync
from rucio.db.sqla import models
from rucio.db.sqla.constants import AccountStatus, DatabaseOperationType, IdentityType
from rucio.db.sqla.session import db_session

ISSUER = 'https://iam.example.org/'
TOKEN_ENDPOINT = 'https://iam.example.org/token'
ENTRY = {'issuer': ISSUER, 'client_id': 'login', 'client_secret': 'login-secret\n', 'SCIM': {'client_id': 'scim', 'client_secret': 'scim-secret'}}
ROLES_GROUP = 'data-management/roles'
USERS_GROUP = 'data-management'


@pytest.fixture
def idp_config(monkeypatch, tmp_path):
    """Serve the given options of sections 'rbac' and 'oidc' to the daemon, with an idpsecrets.json holding the given entries."""
    def configure(rbac, idpsecrets=None):
        options = {('rbac', key): value for key, value in rbac.items()}
        if idpsecrets is not None:
            path = tmp_path / 'idpsecrets.json'
            path.write_text(json.dumps(idpsecrets))
            options[('oidc', 'idpsecrets')] = str(path)
        monkeypatch.setattr(idp_sync, 'config_get', lambda section, option, **_kwargs: options.get((section, option)))
    return configure


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self.payload, self.status_code = payload, status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError('%d error' % self.status_code)

    def json(self):
        return self.payload


class FakeIdP:
    """An IdP answering the OpenID discovery, the client credentials grant and the SCIM listing of its users, in pages."""

    def __init__(self, users, page_size=2):
        self.users, self.page_size = users, page_size
        self.token_requests, self.pages_served = [], 0
        self.failing = None  # 'token' or 'users' to make the IdP fail there

    def get(self, url, headers=None, params=None, timeout=None):
        assert timeout
        if url == ISSUER + '.well-known/openid-configuration':
            return FakeResponse({'issuer': ISSUER, 'token_endpoint': TOKEN_ENDPOINT})
        assert url == ISSUER + 'scim/Users'
        assert headers == {'Authorization': 'Bearer the-token'}
        if self.failing == 'users' and self.pages_served:
            return FakeResponse({}, status_code=503)
        self.pages_served += 1
        start = params['startIndex'] - 1
        count = min(params['count'], self.page_size)
        return FakeResponse({'totalResults': len(self.users), 'startIndex': start + 1, 'Resources': self.users[start:start + count]})

    def post(self, url, data=None, timeout=None):
        assert (url, timeout) == (TOKEN_ENDPOINT, idp_sync.REQUEST_TIMEOUT)
        self.token_requests.append(data)
        if self.failing == 'token':
            return FakeResponse({'error': 'invalid_client'}, status_code=401)
        return FakeResponse({'access_token': 'the-token', 'scope': data['scope']})


def scim_user(groups=(), active=True, sub=None):
    """A user as listed by SCIM, with the full path of its groups."""
    return {'id': sub or generate_uuid(), 'active': active, 'userName': 'user', 'groups': [{'display': group, 'value': generate_uuid()} for group in groups]}


@pytest.fixture
def idp(monkeypatch):
    """Make the daemon talk to a fake IdP holding the given users."""
    def serve(users, page_size=2):
        fake = FakeIdP(users, page_size)
        monkeypatch.setattr(idp_sync.requests, 'get', fake.get)
        monkeypatch.setattr(idp_sync.requests, 'post', fake.post)
        return fake
    return serve


class FakeHeartbeatHandler:
    """Stand for the heartbeat handler of run_daemon, keeping the lines the daemon logs."""

    def __init__(self):
        self.lines = []

    def live(self):
        return 0, 1, lambda level, msg, *args: self.lines.append((level, msg % args if args else msg))

    def logged(self, level):
        return [line for line_level, line in self.lines if line_level == level]

    def summary(self):
        """The summary of the run: its first line, then each count by its label."""
        lines = [line for _, line in self.lines]
        start = next(index for index, line in enumerate(lines) if line.startswith('Summary: '))
        counts = {}
        for line in lines[start + 1:]:
            if not line.startswith('  ') or line.startswith('  - '):
                break
            label, count = line.strip().rsplit(':', 1)
            counts[label] = int(count)
        return lines[start], counts


@pytest.fixture
def rbac(monkeypatch):
    monkeypatch.setattr(idp_sync, 'is_rbac_enabled', lambda: True)


@pytest.fixture
def roles():
    """Three roles for the test, committed so that the daemon sees them, removed afterwards with their assignments."""
    names = ['idp-sync-%s' % generate_uuid()[:12] for _ in range(3)]
    with db_session(DatabaseOperationType.WRITE) as session:
        for name in names:
            core_role.add_role(name, locked=False, session=session)
    yield names
    with db_session(DatabaseOperationType.WRITE) as session:
        session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role.in_(names)))
        session.execute(delete(models.Roles).where(models.Roles.role.in_(names)))


@pytest.fixture
def idp_account(random_account_factory):
    """An account holding the OIDC identity of an IdP user and the given roles, committed so that the daemon sees it."""
    def make(sub, roles=(), default=False):
        account = random_account_factory()
        with db_session(DatabaseOperationType.WRITE) as session:
            add_account_identity(oidc_identity_string(sub, ISSUER), IdentityType.OIDC, account, 'user@example.org', default=default, session=session)
            for role in roles:
                core_role.add_account_role(account, role, session=session)
        return account
    return make


def held_roles(account):
    with db_session(DatabaseOperationType.READ) as session:
        return sorted(entry['role'] for entry in core_role.list_account_roles(account, session=session))


def test_get_idp_settings_not_configured(idp_config):
    """ROLE (DAEMON): Without 'idp_issuer', no IdP is configured and the daemon has nothing to synchronise."""
    idp_config({})
    assert idp_sync._get_idp_settings() is None


@pytest.mark.parametrize('users_group, expected', [(None, ''), ('/data-management/', 'data-management')])
def test_get_idp_settings(idp_config, users_group, expected):
    """ROLE (DAEMON): The IdP is reached through the client of its idpsecrets.json entry, and the groups are given without surrounding slashes."""
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': '/data-management/roles/', 'idp_users_group': users_group}, idpsecrets={'iam': ENTRY})
    assert idp_sync._get_idp_settings() == {'issuer': ISSUER, 'client_id': 'login', 'client_secret': 'login-secret', 'roles_group': 'data-management/roles', 'users_group': expected}


@pytest.mark.parametrize('rbac_options, idpsecrets', [
    ({'idp_issuer': 'iam'}, {'iam': ENTRY}),
    ({'idp_issuer': 'iam', 'idp_roles_group': ' / '}, {'iam': ENTRY}),
    ({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, None),
    ({'idp_issuer': 'other', 'idp_roles_group': ROLES_GROUP}, {'iam': ENTRY}),
    ({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, {'iam': {key: value for key, value in ENTRY.items() if key != 'client_secret'}}),
    ({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, ['not', 'a', 'mapping']),
], ids=['no roles group', 'empty roles group', 'no idpsecrets', 'no entry', 'no client secret', 'malformed idpsecrets'])
def test_get_idp_settings_misconfigured(idp_config, rbac_options, idpsecrets):
    """ROLE (DAEMON): An IdP configured without a roles group, or without a usable idpsecrets.json entry, is refused."""
    idp_config(rbac_options, idpsecrets)
    with pytest.raises(ConfigurationError):
        idp_sync._get_idp_settings()


def test_user_roles():
    """ROLE (DAEMON): The roles of an IdP user are its groups directly below the roles group, deeper or other groups are ignored."""
    user = scim_user(['data-management', 'data-management/roles', 'data-management/roles/admin', 'data-management/roles/user', 'data-management/roles/user/x', 'data-management/rolesx/y', 'other/roles/z', 'data-management/roles/admin'])
    assert idp_sync._user_roles(user, ROLES_GROUP) == ['admin', 'user']
    assert idp_sync._user_roles({'id': 'x'}, ROLES_GROUP) == []


def test_list_idp_users(idp):
    """ROLE (DAEMON): The users of the IdP are listed page by page, with a token of the client credentials grant restricted to scim:read."""
    users = [scim_user() for _ in range(5)]
    fake = idp(users, page_size=2)

    token = idp_sync._get_token(ISSUER, 'login', 'login-secret')
    assert idp_sync._list_idp_users(ISSUER, token) == users

    assert fake.token_requests == [{'grant_type': 'client_credentials', 'client_id': 'login', 'client_secret': 'login-secret', 'scope': 'scim:read'}]
    assert fake.pages_served == 3


@pytest.mark.parametrize('page', [[], {'Resources': 'not a list'}, {'Resources': [{'userName': 'no id'}]}])
def test_list_idp_users_malformed(monkeypatch, page):
    """ROLE (DAEMON): An answer of the IdP which is not a SCIM listing aborts the listing."""
    monkeypatch.setattr(idp_sync.requests, 'get', lambda *_args, **_kwargs: FakeResponse(page))
    with pytest.raises(RucioException):
        idp_sync._list_idp_users(ISSUER, 'the-token')


def test_run_once(rbac, idp_config, idp, idp_account, roles):
    """ROLE (DAEMON): The roles of the active members of the users group follow their IdP groups; the other accounts are left alone, and users without an account are skipped."""
    first, second, third = roles
    member, outsider, inactive, without_account = (generate_uuid() for _ in range(4))
    idp([
        scim_user([USERS_GROUP, '%s/%s' % (ROLES_GROUP, first), '%s/%s' % (ROLES_GROUP, second), 'other/%s' % third], sub=member),
        scim_user(['%s/%s' % (ROLES_GROUP, first)], sub=outsider),
        scim_user([USERS_GROUP], active=False, sub=inactive),
        scim_user([USERS_GROUP, '%s/%s' % (ROLES_GROUP, first)], sub=without_account),
    ])
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP, 'idp_users_group': USERS_GROUP}, idpsecrets={'iam': ENTRY})
    member_account = idp_account(member, roles=[third])
    outsider_account = idp_account(outsider, roles=[third])
    inactive_account = idp_account(inactive, roles=[third])

    handler = FakeHeartbeatHandler()
    idp_sync.run_once(handler)

    assert held_roles(member_account) == sorted([first, second])
    assert held_roles(outsider_account) == [third]
    assert held_roles(inactive_account) == [third]
    info = handler.logged(logging.INFO)
    assert 'Selected users: user, user' in info
    assert '  - %s (2 user(s))' % first in info and '  - %s (1 user(s))' % second in info
    assert handler.summary() == ('Summary: 1 of 1 synchronised account(s) changed',
                                 {'assignments added': 2, 'assignments removed': 1, 'expiry dates changed': 0, 'warnings': 1, 'errors': 0})
    assert '  - %s: added %s; removed %s (no longer supplied)' % (member_account, ', '.join(sorted([first, second])), third) in info
    assert handler.logged(logging.WARNING)[-2:] == ['Warnings:', '  - user: no Rucio account holds the identity %s, skipped' % oidc_identity_string(without_account, ISSUER)]
    assert not handler.logged(logging.ERROR)


def test_run_once_role_warnings(rbac, idp_config, idp, idp_account, roles):
    """ROLE (DAEMON): A role supplied by the IdP which does not exist in Rucio, or is not assignable, is flagged, and so is an account it is held back for."""
    first, _, _ = roles
    sub, unknown = generate_uuid(), 'idp-sync-unknown-%s' % generate_uuid()[:8]
    with db_session(DatabaseOperationType.WRITE) as session:
        session.execute(update(models.Roles).where(models.Roles.role == first).values(assignable=False))
    idp([scim_user(['%s/%s' % (ROLES_GROUP, first), '%s/%s' % (ROLES_GROUP, unknown)], sub=sub)])
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, idpsecrets={'iam': ENTRY})
    account = idp_account(sub)

    handler = FakeHeartbeatHandler()
    idp_sync.run_once(handler)

    assert held_roles(account) == []
    warnings = handler.logged(logging.WARNING)
    assert '  - %s (1 user(s)) /!\\ not assignable in Rucio' % first in warnings
    assert '  - %s (1 user(s)) /!\\ does not exist in Rucio' % unknown in warnings
    assert '  - %s: %s is not assignable in Rucio, left alone; %s does not exist in Rucio, not assigned' % (account, first, unknown) in warnings
    assert handler.summary() == ('Summary: 0 of 1 synchronised account(s) changed',
                                 {'assignments added': 0, 'assignments removed': 0, 'expiry dates changed': 0, 'warnings': 1, 'errors': 0})
    assert 'Changes: none' in handler.logged(logging.INFO)


def test_run_once_every_user(rbac, idp_config, idp, idp_account, roles):
    """ROLE (DAEMON): Without a users group, every active user of the IdP is synchronised, and an account whose roles are right is left as it is."""
    first, _, third = roles
    in_sync, outsider = generate_uuid(), generate_uuid()
    idp([scim_user(['%s/%s' % (ROLES_GROUP, first)], sub=in_sync), scim_user([], sub=outsider)])
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, idpsecrets={'iam': ENTRY})
    in_sync_account = idp_account(in_sync, roles=[first])
    outsider_account = idp_account(outsider, roles=[third])

    handler = FakeHeartbeatHandler()
    idp_sync.run_once(handler)

    assert held_roles(in_sync_account) == [first]
    assert held_roles(outsider_account) == []
    # nothing changed for the account already in sync, so its report stays at DEBUG
    assert not [line for line in handler.logged(logging.INFO) if str(in_sync_account) in line]


def test_run_once_accounts_to_review(rbac, idp_config, idp, idp_account, roles):
    """ROLE (DAEMON): Of the accounts holding an identity, only its default account is synchronised, as an error; an account which is not active is not synchronised; the others still are."""
    first, _, third = roles
    shared, suspended, fine = generate_uuid(), generate_uuid(), generate_uuid()
    idp([scim_user(['%s/%s' % (ROLES_GROUP, first)], sub=sub) for sub in (shared, suspended, fine)])
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, idpsecrets={'iam': ENTRY})
    shared_accounts = [idp_account(shared, roles=[third]), idp_account(shared, roles=[third], default=True)]
    suspended_account = idp_account(suspended, roles=[third])
    with db_session(DatabaseOperationType.WRITE) as session:
        update_account(suspended_account, 'status', AccountStatus.SUSPENDED, session=session)
    fine_account = idp_account(fine)

    handler = FakeHeartbeatHandler()
    try:
        idp_sync.run_once(handler)
    finally:
        # only an active account can be removed once the test is over
        with db_session(DatabaseOperationType.WRITE) as session:
            update_account(suspended_account, 'status', AccountStatus.ACTIVE, session=session)

    assert [held_roles(account) for account in shared_accounts] == [[third], [first]]
    assert held_roles(suspended_account) == [third]
    assert held_roles(fine_account) == [first]
    _, counts = handler.summary()
    assert (counts['warnings'], counts['errors']) == (1, 1)
    assert '  - %s: the account is SUSPENDED, skipped' % suspended_account in handler.logged(logging.WARNING)
    errors = handler.logged(logging.ERROR)
    assert errors[-2] == 'Errors:'
    assert errors[-1].endswith('could not be synchronised for all of them, only for its default account %s' % shared_accounts[1])


@pytest.mark.parametrize('failing', ['token', 'users'])
def test_run_once_idp_failing(rbac, idp_config, idp, idp_account, roles, failing):
    """ROLE (DAEMON): An IdP failing aborts the run before anything is written: the roles stay as they are."""
    first, _, third = roles
    sub = generate_uuid()
    fake = idp([scim_user(['%s/%s' % (ROLES_GROUP, first)], sub=sub)] + [scim_user() for _ in range(3)], page_size=2)
    fake.failing = failing
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP}, idpsecrets={'iam': ENTRY})
    account = idp_account(sub, roles=[third])

    with pytest.raises(requests.HTTPError):
        idp_sync.run_once(FakeHeartbeatHandler())

    assert held_roles(account) == [third]


def test_run_once_users_group_without_member(rbac, idp_config, idp):
    """ROLE (DAEMON): A users group none of the active users is a member of is taken for a misspelt group and refused."""
    idp([scim_user(['data-management/roles/x'])])
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP, 'idp_users_group': 'data-managment'}, idpsecrets={'iam': ENTRY})
    with pytest.raises(ConfigurationError, match='data-management/roles/x'):
        idp_sync.run_once(FakeHeartbeatHandler())


@pytest.mark.parametrize('rbac_enabled, configured', [(False, True), (True, False)])
def test_run_once_nothing_to_do(monkeypatch, idp_config, idp, rbac_enabled, configured):
    """ROLE (DAEMON): With RBAC disabled, or without an IdP configured, the IdP is not even asked."""
    monkeypatch.setattr(idp_sync, 'is_rbac_enabled', lambda: rbac_enabled)
    fake = idp([scim_user()])
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': ROLES_GROUP} if configured else {}, idpsecrets={'iam': ENTRY})

    idp_sync.run_once(FakeHeartbeatHandler())

    assert fake.token_requests == [] and fake.pages_served == 0
