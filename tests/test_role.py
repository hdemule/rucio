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

import logging
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select

from rucio.common.constants import ADMIN_ROLE, RBAC_WARNING_HEADER
from rucio.common.exception import (
    AccessDenied,
    AccountNotFound,
    Duplicate,
    ErrorLoadingPolicyPackage,
    InputValidationError,
    RoleAssignmentDisabled,
    RoleAssignmentNotFound,
    RoleInUse,
    RoleLocked,
    RoleNotFound,
    RolePermissionsManaged,
    RoleReserved,
)
from rucio.common.types import InternalAccount
from rucio.common.utils import generate_uuid
from rucio.core import permission
from rucio.core import role as core_role
from rucio.core.identity import add_account_identity, del_account_identity, del_identity
from rucio.core.permission import generic
from rucio.db.sqla import models
from rucio.db.sqla.constants import DidOperationType, IdentityType, RolePermissionType
from rucio.gateway import role as gw_role
from rucio.tests.common import auth, headers, loginhdr, vohdr

pytestmark = pytest.mark.noparallel(reason='synchronises the roles shared by the whole instance with a policy package')

RESERVED_ROLE_DESCRIPTION = 'Reserved for testing.'


# the function reading the RBAC flag, kept before the `rbac` fixture replaces it in every test
IS_RBAC_ENABLED = core_role.is_rbac_enabled


@pytest.fixture(autouse=True)
def rbac(request, monkeypatch):
    """
    Switch RBAC on for the test, whatever the configuration of the instance, or off for a test parametrised
    with `@pytest.mark.parametrize('rbac', [False], indirect=True)`. The flag is restored once the test is over.
    """
    enabled = getattr(request, 'param', True)
    monkeypatch.setattr(core_role, 'is_rbac_enabled', lambda: enabled)
    # the policy cannot be switched to RBAC through the configuration yet, see `generic._use_roles`
    monkeypatch.setattr(generic, '_use_roles', lambda: enabled)
    return enabled


@pytest.fixture
def reserved_role(monkeypatch, db_session):
    """Reserve a new role for the test, create it as the migration would, and remove it again afterwards together with its account assignments."""
    role = 'reserved-%s' % generate_uuid()
    monkeypatch.setattr(core_role, 'RESERVED_ROLES', [role])
    db_session.add(models.Roles(role=role, description=RESERVED_ROLE_DESCRIPTION, assignable=False, locked=True))
    db_session.commit()
    yield role
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role == role))
    db_session.execute(delete(models.Roles).where(models.Roles.role == role))
    db_session.commit()


def _get_role(role, session):
    return next(entry for entry in core_role.list_roles(session=session) if entry['role'] == role)


def test_admin_is_reserved():
    """ROLE (CORE): The admin role is reserved."""
    assert core_role.is_role_reserved('admin')


def test_admin_role_exists(db_session):
    """ROLE (CORE): The admin role comes with the schema, locked, not assignable, and with the description the migration gives it."""
    admin = _get_role('admin', db_session)
    assert (admin['description'], admin['assignable'], admin['locked'], admin['reserved']) == ('Rucio administrator.', False, True, True)


def test_add_reserved_role(db_session):
    """ROLE (CORE): A reserved role cannot be added."""
    with pytest.raises(RoleReserved):
        core_role.add_role('admin', session=db_session)


def test_add_duplicate_role(policy_role, db_session):
    """ROLE (CORE): A role which already exists cannot be added again."""
    with pytest.raises(Duplicate):
        core_role.add_role(policy_role, session=db_session)


def test_update_locked_role(policy_role, db_session):
    """ROLE (CORE): A locked role can only have its description or assignable state changed when forced, but can always be unlocked."""
    core_role.update_role(policy_role, locked=True, session=db_session)
    for changes in ({'description': 'changed'}, {'assignable': False}):
        with pytest.raises(RoleLocked):
            core_role.update_role(policy_role, session=db_session, **changes)
    assert _get_role(policy_role, db_session)['description'] is None

    assert core_role.update_role(policy_role, description='changed', force=True, session=db_session)['description'] == 'changed'
    assert core_role.update_role(policy_role, locked=False, session=db_session)['locked'] is False
    assert core_role.update_role(policy_role, assignable=False, session=db_session)['assignable'] is False


def test_delete_locked_role(policy_role, db_session):
    """ROLE (CORE): A locked role can only be deleted when forced."""
    core_role.update_role(policy_role, locked=True, session=db_session)
    with pytest.raises(RoleLocked):
        core_role.delete_role(policy_role, session=db_session)
    assert _get_role(policy_role, db_session)

    core_role.delete_role(policy_role, force=True, session=db_session)
    assert all(entry['role'] != policy_role for entry in core_role.list_roles(session=db_session))


def test_delete_role_in_use(policy_role, random_account, db_session):
    """ROLE (CORE): A role still assigned to an account can only be deleted when forced, which also removes its assignments."""
    core_role.add_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(RoleInUse):
        core_role.delete_role(policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == {policy_role}

    core_role.delete_role(policy_role, force=True, session=db_session)
    assert _held_roles(random_account, db_session) == set()
    assert all(entry['role'] != policy_role for entry in core_role.list_roles(session=db_session))


def test_account_role_not_assignable(policy_role, random_account, db_session):
    """ROLE (CORE): A role which is not assignable can only be assigned to, or removed from, an account when forced."""
    core_role.update_role(policy_role, assignable=False, session=db_session)
    with pytest.raises(RoleAssignmentDisabled):
        core_role.add_account_role(random_account, policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == set()

    core_role.add_account_role(random_account, policy_role, force=True, session=db_session)
    with pytest.raises(RoleAssignmentDisabled):
        core_role.delete_account_role(random_account, policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == {policy_role}

    core_role.delete_account_role(random_account, policy_role, force=True, session=db_session)
    assert _held_roles(random_account, db_session) == set()


def test_account_role_not_found(policy_role, random_account, db_session):
    """ROLE (CORE): A role which is not assigned to an account can neither be removed from it nor have its dates set."""
    with pytest.raises(RoleAssignmentNotFound):
        core_role.delete_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(RoleAssignmentNotFound):
        core_role.set_account_role_dates(random_account, policy_role, expires_at=None, session=db_session)


@pytest.mark.parametrize('dates', [
    {'activates_at': 'not a date'},
    {'expires_at': 'not a date'},
    {'expires_at': 42},
])
def test_account_role_invalid_date(policy_role, random_account, db_session, dates):
    """ROLE (CORE): A date of a role assignment which is not a date Rucio understands is refused, when assigning the role and when setting its dates."""
    with pytest.raises(InputValidationError):
        core_role.add_account_role(random_account, policy_role, session=db_session, **dates)
    assert _held_roles(random_account, db_session) == set()

    core_role.add_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(InputValidationError):
        core_role.set_account_role_dates(random_account, policy_role, session=db_session, **dates)


def test_account_role_expires_before_activation(policy_role, random_account, db_session):
    """ROLE (CORE): A role assignment must activate before it expires, when assigning the role and when setting its dates one at a time, but its whole period can be moved at once."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    for expires_at in (now - timedelta(days=1), now):
        with pytest.raises(InputValidationError):
            core_role.add_account_role(random_account, policy_role, activates_at=now, expires_at=expires_at, session=db_session)
    assert _held_roles(random_account, db_session) == set()

    core_role.add_account_role(random_account, policy_role, activates_at=now, expires_at=now + timedelta(days=1), session=db_session)
    with pytest.raises(InputValidationError):
        core_role.set_account_role_expires_at(random_account, policy_role, now - timedelta(days=1), session=db_session)
    with pytest.raises(InputValidationError):
        core_role.set_account_role_activates_at(random_account, policy_role, now + timedelta(days=2), session=db_session)

    later = {'activates_at': now + timedelta(days=2), 'expires_at': now + timedelta(days=3)}
    assert core_role.set_account_role_dates(random_account, policy_role, session=db_session, **later) == later


@pytest.mark.parametrize('with_timezone', [
    lambda utc: utc.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=2))),
    lambda utc: utc.replace(tzinfo=timezone.utc).astimezone(timezone(timedelta(hours=-5))).isoformat(),
], ids=['datetime', 'ISO 8601 string'])
def test_account_role_date_with_timezone(policy_role, random_account, db_session, with_timezone):
    """ROLE (CORE): A date with a timezone is stored as the UTC time it stands for, and can be checked against a date without one, when assigning the role and when setting its dates."""
    def stored_dates():
        [entry] = core_role.list_account_roles(random_account, session=db_session)
        return {'activates_at': entry['activates_at'], 'expires_at': entry['expires_at']}

    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    # only expires_at has a timezone: it is checked against the default activates_at, which has none
    core_role.add_account_role(random_account, policy_role, expires_at=with_timezone(now + timedelta(days=1)), session=db_session)
    assert stored_dates()['expires_at'] == now + timedelta(days=1)

    assert core_role.set_account_role_expires_at(random_account, policy_role, with_timezone(now + timedelta(days=2)), session=db_session) == now + timedelta(days=2)
    assert stored_dates()['expires_at'] == now + timedelta(days=2)

    later = {'activates_at': now + timedelta(days=3), 'expires_at': now + timedelta(days=4)}
    assert core_role.set_account_role_dates(random_account, policy_role, session=db_session, **{date: with_timezone(value) for date, value in later.items()}) == later
    assert stored_dates() == later


@pytest.fixture
def admin_role_holder(random_account, db_session):
    """An account holding the admin role, but not the 'admin' account attribute, which loses the role again afterwards."""
    core_role.add_account_role(random_account, ADMIN_ROLE, force=True, session=db_session)
    yield random_account
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    core_role.delete_account_role(random_account, ADMIN_ROLE, force=True, session=db_session)


@pytest.mark.parametrize('rbac', [True, False], indirect=True)
def test_admin_role_holder_is_admin(admin_role_holder, random_account_factory, db_session, rbac):
    """ROLE (CORE): An account holding the admin role is an admin of the generic policy with RBAC, but not without it; an account holding no role never is."""
    assert generic._is_admin(admin_role_holder, db_session) is rbac
    assert not generic._is_admin(random_account_factory(), db_session)


def test_perm_list_account_roles(random_account_factory, db_session):
    """ROLE (CORE): In the generic policy, an account can list its own roles, but not those of another account."""
    account, other = random_account_factory(), random_account_factory()
    assert generic.perm_list_account_roles(account, {'account': account}, db_session)
    assert not generic.perm_list_account_roles(account, {'account': other}, db_session)


def test_perm_list_role_permissions(policy_role, random_account, db_session):
    """ROLE (CORE): In the generic policy, an account can list the permissions of a role only while it holds it."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    assert not generic.perm_list_role_permissions(random_account, {'role': policy_role}, db_session)

    core_role.add_account_role(random_account, policy_role, activates_at=now - timedelta(days=2), expires_at=now - timedelta(days=1), session=db_session)
    assert not generic.perm_list_role_permissions(random_account, {'role': policy_role}, db_session)

    core_role.set_account_role_expires_at(random_account, policy_role, None, session=db_session)
    assert generic.perm_list_role_permissions(random_account, {'role': policy_role}, db_session)


@pytest.mark.parametrize('file_config_mock', [{'removes': [('rbac', 'enabled')], 'overrides': [('common', 'multi_vo', 'False')]}], indirect=True)
@pytest.mark.parametrize('caches_mock', [{'caches_to_mock': ['rucio.core.config.REGION']}], indirect=True)
@pytest.mark.parametrize('core_config_mock, enabled', [
    ({'table_content': []}, False),
    ({'table_content': [('rbac', 'enabled', 'True')]}, True),
    ({'table_content': [('rbac', 'enabled', 'False')]}, False),
], indirect=['core_config_mock'])
def test_is_rbac_enabled_from_config_table(file_config_mock, core_config_mock, caches_mock, enabled):
    """ROLE (CORE): Without an 'enabled' option in the configuration file, RBAC is enabled by the config table only, and off by default."""
    assert IS_RBAC_ENABLED() is enabled


@pytest.mark.parametrize('file_config_mock', [{'overrides': [('rbac', 'enabled', 'True'), ('common', 'multi_vo', 'False')]}], indirect=True)
@pytest.mark.parametrize('caches_mock', [{'caches_to_mock': ['rucio.core.config.REGION']}], indirect=True)
@pytest.mark.parametrize('core_config_mock', [{'table_content': []}], indirect=True)
def test_is_rbac_enabled_from_config_file(file_config_mock, core_config_mock, caches_mock):
    """ROLE (CORE): RBAC can be enabled in the configuration file, without any config table entry."""
    assert IS_RBAC_ENABLED() is True


@pytest.mark.parametrize('file_config_mock', [{'overrides': [('rbac', 'enabled', 'True'), ('common', 'multi_vo', 'True')]}], indirect=True)
@pytest.mark.parametrize('caches_mock', [{'caches_to_mock': ['rucio.core.config.REGION']}], indirect=True)
@pytest.mark.parametrize('core_config_mock', [{'table_content': []}], indirect=True)
def test_is_rbac_enabled_multi_vo(file_config_mock, core_config_mock, caches_mock, caplog):
    """ROLE (CORE): RBAC is never enabled in a multi-VO instance, even if configured so, and a warning tells it."""
    core_role._warn_rbac_multi_vo.cache_clear()
    with caplog.at_level(logging.WARNING, logger=core_role.LOGGER.name):
        assert IS_RBAC_ENABLED() is False
    assert 'does not support multi-VO' in caplog.text


def test_unknown_role(db_session):
    """ROLE (CORE): A role which does not exist can neither be updated nor deleted, and has no accounts to list."""
    role = 'missing-%s' % generate_uuid()
    with pytest.raises(RoleNotFound):
        core_role.update_role(role, description='changed', session=db_session)
    with pytest.raises(RoleNotFound):
        core_role.delete_role(role, session=db_session)
    with pytest.raises(RoleNotFound):
        core_role.list_role_accounts(role, session=db_session)


def test_list_role_accounts(policy_role, random_account_factory, db_session):
    """ROLE (CORE): The accounts of a role are listed with the dates of their assignment."""
    assert core_role.list_role_accounts(policy_role, session=db_session) == []
    first, second = random_account_factory(), random_account_factory()
    expires_at = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0) + timedelta(days=1)
    core_role.add_account_role(first, policy_role, session=db_session)
    core_role.add_account_role(second, policy_role, expires_at=expires_at, session=db_session)

    entries = {entry['account']: entry for entry in core_role.list_role_accounts(policy_role, session=db_session)}
    assert set(entries) == {first, second}
    assert entries[first]['expires_at'] is None
    assert entries[second]['expires_at'] == expires_at


@pytest.mark.parametrize('missing_role', [False, True])
def test_add_account_role_unknown_account(policy_role, vo, db_session, missing_role):
    """ROLE (CORE): A role cannot be assigned to an account which does not exist, whether or not the role exists."""
    account = InternalAccount('missing%s' % generate_uuid()[:8], vo=vo)
    role = 'missing-%s' % generate_uuid() if missing_role else policy_role
    with pytest.raises(AccountNotFound):
        core_role.add_account_role(account, role, session=db_session)


def test_add_account_role_unknown_role(random_account, db_session):
    """ROLE (CORE): A role which does not exist cannot be assigned to an account."""
    with pytest.raises(RoleNotFound):
        core_role.add_account_role(random_account, 'missing-%s' % generate_uuid(), session=db_session)
    assert _held_roles(random_account, db_session) == set()


def test_add_account_role_twice(policy_role, random_account, db_session):
    """ROLE (CORE): The same role cannot be assigned twice to an account, and the first assignment is kept."""
    core_role.add_account_role(random_account, policy_role, session=db_session)
    with pytest.raises(Duplicate):
        core_role.add_account_role(random_account, policy_role, session=db_session)
    assert _held_roles(random_account, db_session) == {policy_role}


@pytest.mark.parametrize('description', [42, ['description'], {'text': 'description'}])
def test_add_role_invalid_description(db_session, description):
    """ROLE (CORE): A role description which is not a string is refused, and the role is not added."""
    role = 'invalid-%s' % generate_uuid()
    with pytest.raises(InputValidationError):
        core_role.add_role(role, description=description, session=db_session)
    assert all(entry['role'] != role for entry in core_role.list_roles(session=db_session))


def test_empty_date_clears_it(policy_role, random_account, db_session):
    """ROLE (CORE): An empty date string means no date: the assignment does not expire, or it is active from now on."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    core_role.add_account_role(random_account, policy_role, activates_at=now - timedelta(days=2), expires_at=now + timedelta(days=1), session=db_session)

    assert core_role.set_account_role_expires_at(random_account, policy_role, '', session=db_session) is None
    assert core_role.set_account_role_expires_at(random_account, policy_role, '  ', session=db_session) is None
    before = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    activates_at = core_role.set_account_role_activates_at(random_account, policy_role, '', session=db_session)
    assert before <= activates_at <= datetime.now(timezone.utc).replace(tzinfo=None)


@pytest.mark.parametrize('force', [False, True])
def test_delete_reserved_role(reserved_role, db_session, force):
    """ROLE (CORE): A reserved role cannot be deleted, even forced."""
    with pytest.raises(RoleReserved):
        core_role.delete_role(reserved_role, force=force, session=db_session)
    assert _get_role(reserved_role, db_session)


@pytest.mark.parametrize('changes', [{'description': 'changed'}, {'locked': False}, {'locked': True}, {'description': 'changed', 'assignable': True}])
@pytest.mark.parametrize('force', [False, True])
def test_update_reserved_role(reserved_role, db_session, changes, force):
    """ROLE (CORE): A reserved role cannot have anything but its assignable state changed, even forced."""
    before = _get_role(reserved_role, db_session)
    with pytest.raises(RoleReserved):
        core_role.update_role(reserved_role, force=force, session=db_session, **changes)
    assert _get_role(reserved_role, db_session) == before


def test_update_reserved_role_assignable(reserved_role, db_session):
    """ROLE (CORE): A reserved role can have its assignable state changed, and stays locked."""
    updated = core_role.update_role(reserved_role, assignable=True, session=db_session)
    assert updated['assignable'] is True
    assert updated['locked'] is True


@pytest.mark.parametrize('force', [False, True])
def test_add_reserved_role_permission(reserved_role, db_session, force):
    """ROLE (CORE): A reserved role cannot be granted a permission, even forced."""
    with pytest.raises(RoleReserved):
        core_role.add_role_permission(reserved_role, RolePermissionType.DID, {'did_pattern': 'user.*', 'operations': [DidOperationType.READ]}, force=force, session=db_session)
    assert core_role.list_role_permissions(reserved_role, session=db_session) == []


@pytest.mark.parametrize('force', [False, True])
def test_delete_reserved_role_permission(reserved_role, db_session, force):
    """ROLE (CORE): A reserved role cannot have a permission removed, even forced."""
    with pytest.raises(RoleReserved):
        core_role.delete_role_permission(reserved_role, RolePermissionType.DID, {'did_pattern': 'user.*'}, force=force, session=db_session)


def test_list_account_roles_reserved_role(reserved_role, db_session, root_account):
    """ROLE (CORE): A reserved role is flagged as such among the roles of an account."""
    core_role.add_account_role(root_account, reserved_role, force=True, session=db_session)
    try:
        entries = [entry for entry in core_role.list_account_roles(root_account, session=db_session) if entry['role'] == reserved_role]
        assert [entry['reserved'] for entry in entries] == [True]
    finally:
        core_role.delete_account_role(root_account, reserved_role, force=True, session=db_session)


@pytest.mark.parametrize('activates_in, expires_in, active', [
    (None, None, True),
    (timedelta(days=-1), timedelta(days=1), True),
    (timedelta(days=-2), timedelta(days=-1), False),
    (timedelta(days=1), None, False),
])
def test_has_account_active_role(reserved_role, db_session, root_account, activates_in, expires_in, active):
    """ROLE (CORE): An account only holds a role through an assignment which is active: activated already and not expired yet."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    assert not core_role.has_account_active_role(root_account, reserved_role, session=db_session)
    core_role.add_account_role(root_account, reserved_role, activates_at=None if activates_in is None else now + activates_in,
                               expires_at=None if expires_in is None else now + expires_in, force=True, session=db_session)
    try:
        assert core_role.has_account_active_role(root_account, reserved_role, session=db_session) is active
    finally:
        core_role.delete_account_role(root_account, reserved_role, force=True, session=db_session)


def _policy_package_roles(session):
    """The roles currently known to Rucio, so that a synchronisation leaves the other roles alone."""
    return {entry['role']: {'description': entry['description']} for entry in core_role.list_roles(session=session)}


@pytest.fixture
def role_factory(db_session):
    """
    Name roles for the test, added unless `add` is False, and remove them afterwards with their permissions and account assignments.

    Request it after the accounts of the test: its cleaning ends the transaction of the test, which may still hold
    uncommitted changes to their assignments, before they are removed.
    """
    roles = []

    def make(add=True, **kwargs):
        role = 'policy-%s' % generate_uuid()
        roles.append(role)
        if add:
            core_role.add_role(role, **{'locked': False, **kwargs}, session=db_session)
        return role

    yield make
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role.in_(roles)))
    db_session.execute(delete(models.Roles).where(models.Roles.role.in_(roles)))
    db_session.commit()


@pytest.mark.parametrize('dry_run', [False, True])
def test_sync_roles_from_policy_package(random_account, role_factory, db_session, monkeypatch, dry_run):
    """
    ROLE (CORE): Synchronising with the policy package creates the roles it defines, updates the description of the unlocked ones,
    deletes the unlocked ones it does not define with their permissions and assignments, and leaves the locked ones alone;
    a dry run only reports it.
    """
    created, updated, unchanged, deleted = role_factory(add=False), role_factory(description='before'), role_factory(description='same'), role_factory()
    locked_defined, locked_undefined = role_factory(description='locked', locked=True), role_factory(locked=True)
    core_role.add_account_role(random_account, deleted, session=db_session)
    core_role.add_role_permission(deleted, RolePermissionType.DID, {'did_pattern': 'mock:sync*', 'operations': ['read']}, session=db_session)
    roles = _policy_package_roles(db_session)
    del roles[deleted], roles[locked_undefined]
    roles.update({created: {'description': 'new'}, updated: {'description': 'after'}, locked_defined: {'description': 'changed'}})
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    report = core_role.sync_roles_from_policy_package(dry_run=dry_run, session=db_session)

    assert report['dry_run'] is dry_run
    assert (report['created'], report['deleted']) == ([created], [deleted])
    assert report['updated'] == [{'role': updated, 'previous_description': 'before', 'description': 'after'}]
    assert unchanged in report['unchanged'] and {locked_defined, locked_undefined} <= set(report['locked'])
    assert report['summary']

    descriptions = {entry['role']: entry['description'] for entry in core_role.list_roles(session=db_session)}
    assert (descriptions[unchanged], descriptions[locked_defined]) == ('same', 'locked') and locked_undefined in descriptions
    permissions = db_session.execute(select(models.RoleDidPermissionAssociation).where(models.RoleDidPermissionAssociation.role == deleted)).all()
    if dry_run:
        assert created not in descriptions and descriptions[updated] == 'before'
        assert _held_roles(random_account, db_session) == {deleted} and permissions
    else:
        created_role = _get_role(created, db_session)
        assert descriptions[updated] == 'after' and (created_role['description'], created_role['assignable'], created_role['locked']) == ('new', True, False)
        assert deleted not in descriptions and _held_roles(random_account, db_session) == set() and not permissions


@pytest.mark.parametrize('dry_run', [False, True])
def test_sync_roles_from_policy_package_reserved_role(reserved_role, db_session, monkeypatch, dry_run):
    """ROLE (CORE): Synchronising with a policy package which redefines a reserved role leaves it untouched."""
    before = _get_role(reserved_role, db_session)
    roles = _policy_package_roles(db_session)
    roles[reserved_role] = {'description': 'redefined by the policy package'}
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    assert reserved_role in core_role.sync_roles_from_policy_package(dry_run=dry_run, session=db_session)['reserved']
    assert _get_role(reserved_role, db_session) == before


@pytest.mark.parametrize('dry_run', [False, True])
def test_sync_roles_from_policy_package_missing_reserved_role(reserved_role, db_session, monkeypatch, dry_run):
    """ROLE (CORE): Synchronising with a policy package which does not define a reserved role keeps it."""
    roles = _policy_package_roles(db_session)
    roles.pop(reserved_role)
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    assert reserved_role in core_role.sync_roles_from_policy_package(dry_run=dry_run, session=db_session)['reserved']
    assert _get_role(reserved_role, db_session)


def _did_permissions(role, session):
    return {entry['did_pattern']: entry['operations'] for entry in core_role.list_role_permissions(role, session=session) if entry['type'] == RolePermissionType.DID.value}


@pytest.mark.parametrize('dry_run', [False, True])
def test_sync_roles_from_policy_package_did_permissions(role_factory, db_session, monkeypatch, dry_run):
    """
    ROLE (CORE): Synchronising with the policy package gives an unlocked role listing 'did_permissions' exactly these: each pattern listed gets
    exactly the operations listed, and the other DID permissions of the role are removed, even if granted from within Rucio; a dry run only reports it.
    """
    role = role_factory()
    for did_pattern, operations in [('mock:kept*', ['read']), ('mock:changed*', ['read']), ('mock:unlisted*', ['read', 'write'])]:
        core_role.add_role_permission(role, RolePermissionType.DID, {'did_pattern': did_pattern, 'operations': operations}, session=db_session)
    roles = _policy_package_roles(db_session)
    roles[role]['did_permissions'] = [
        {'did_pattern': 'mock:kept*', 'operations': ['read']},
        {'did_pattern': 'mock:changed*', 'operations': ['write']},
        {'did_pattern': 'mock:new*', 'operations': []},
    ]
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    report = core_role.sync_roles_from_policy_package(dry_run=dry_run, session=db_session)

    assert report['permissions_granted'] == [{'role': role, 'type': 'did', 'did_pattern': 'mock:new*', 'operations': '---'}]
    assert report['permissions_updated'] == [{'role': role, 'type': 'did', 'did_pattern': 'mock:changed*', 'operations': 'rw-', 'previous_operations': 'r--'}]
    assert report['permissions_removed'] == [{'role': role, 'type': 'did', 'did_pattern': 'mock:unlisted*', 'operations': 'rw-'}]
    if dry_run:
        assert _did_permissions(role, db_session) == {'mock:kept*': ['read'], 'mock:changed*': ['read'], 'mock:unlisted*': ['read', 'write']}
    else:
        assert _did_permissions(role, db_session) == {'mock:kept*': ['read'], 'mock:changed*': ['read', 'write'], 'mock:new*': []}


def test_sync_roles_from_policy_package_did_permission_dropped(role_factory, db_session, monkeypatch):
    """ROLE (CORE): A DID permission the policy package stops listing for a role is removed by the next synchronisation."""
    role = role_factory()
    roles = _policy_package_roles(db_session)
    roles[role]['did_permissions'] = [{'did_pattern': 'mock:a*', 'operations': ['read']}, {'did_pattern': 'mock:b*', 'operations': ['read']}]
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)
    core_role.sync_roles_from_policy_package(session=db_session)
    assert _did_permissions(role, db_session) == {'mock:a*': ['read'], 'mock:b*': ['read']}

    roles[role]['did_permissions'] = [{'did_pattern': 'mock:a*', 'operations': ['read']}]
    report = core_role.sync_roles_from_policy_package(session=db_session)

    assert report['permissions_removed'] == [{'role': role, 'type': 'did', 'did_pattern': 'mock:b*', 'operations': 'r--'}]
    assert _did_permissions(role, db_session) == {'mock:a*': ['read']}


@pytest.mark.parametrize('dry_run', [False, True])
def test_sync_roles_from_policy_package_did_permissions_of_other_roles(role_factory, db_session, monkeypatch, dry_run):
    """
    ROLE (CORE): Synchronising with the policy package grants its DID permissions to a role it creates and removes them all from a role listing
    none, but leaves alone those of a role which does not list 'did_permissions', and those of a locked role, which it reports as not applied.
    """
    created = role_factory(add=False)
    emptied, locked, not_listed = role_factory(), role_factory(locked=True), role_factory()
    for role in (emptied, locked, not_listed):
        core_role.add_role_permission(role, RolePermissionType.DID, {'did_pattern': 'mock:held*', 'operations': ['read']}, force=True, session=db_session)
    roles = _policy_package_roles(db_session)
    roles[created] = {'description': None, 'did_permissions': [{'did_pattern': 'mock:new*', 'operations': ['read']}]}
    roles[emptied]['did_permissions'] = []
    roles[locked]['did_permissions'] = []
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    report = core_role.sync_roles_from_policy_package(dry_run=dry_run, session=db_session)

    assert report['permissions_granted'] == [{'role': created, 'type': 'did', 'did_pattern': 'mock:new*', 'operations': 'r--'}]
    assert report['permissions_removed'] == [{'role': emptied, 'type': 'did', 'did_pattern': 'mock:held*', 'operations': 'r--'}]
    assert report['permissions_not_applied'] == [locked]
    assert _did_permissions(locked, db_session) == _did_permissions(not_listed, db_session) == {'mock:held*': ['read']}
    assert _did_permissions(emptied, db_session) == ({'mock:held*': ['read']} if dry_run else {})
    if not dry_run:
        assert _did_permissions(created, db_session) == {'mock:new*': ['read']}


def test_role_permissions_managed_by_policy_package(role_factory, db_session, monkeypatch, caplog):
    """
    ROLE (CORE): The DID permissions of an unlocked role listing 'did_permissions' in the policy package can be granted or removed from
    within Rucio only with force, with a warning, and the next synchronisation reverts the change; those of a role not listing them,
    and those of a locked role, which is not synchronised, are not concerned.
    """
    managed, not_listed, locked = role_factory(), role_factory(), role_factory(locked=True)
    core_role.add_role_permission(managed, RolePermissionType.DID, {'did_pattern': 'mock:held*', 'operations': ['read']}, session=db_session)
    roles = _policy_package_roles(db_session)
    roles[managed]['did_permissions'] = [{'did_pattern': 'mock:held*', 'operations': ['read']}]
    roles[locked]['did_permissions'] = []
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    with pytest.raises(RolePermissionsManaged):
        core_role.add_role_permission(managed, RolePermissionType.DID, {'did_pattern': 'mock:new*', 'operations': ['read']}, session=db_session)
    with pytest.raises(RolePermissionsManaged):
        core_role.delete_role_permission(managed, RolePermissionType.DID, {'did_pattern': 'mock:held*'}, session=db_session)
    assert _did_permissions(managed, db_session) == {'mock:held*': ['read']}

    caplog.clear()
    core_role.add_role_permission(managed, RolePermissionType.DID, {'did_pattern': 'mock:new*', 'operations': ['read']}, force=True, session=db_session)
    core_role.delete_role_permission(managed, RolePermissionType.DID, {'did_pattern': 'mock:held*'}, force=True, session=db_session)
    assert _did_permissions(managed, db_session) == {'mock:new*': ['read']}
    assert sum('reverts it' in record.getMessage() for record in caplog.records) == 2

    report = core_role.sync_roles_from_policy_package(session=db_session)
    assert report['permissions_granted'] == [{'role': managed, 'type': 'did', 'did_pattern': 'mock:held*', 'operations': 'r--'}]
    assert report['permissions_removed'] == [{'role': managed, 'type': 'did', 'did_pattern': 'mock:new*', 'operations': 'r--'}]
    assert _did_permissions(managed, db_session) == {'mock:held*': ['read']}

    core_role.add_role_permission(not_listed, RolePermissionType.DID, {'did_pattern': 'mock:new*', 'operations': ['read']}, session=db_session)
    core_role.delete_role_permission(not_listed, RolePermissionType.DID, {'did_pattern': 'mock:new*'}, session=db_session)
    core_role.add_role_permission(locked, RolePermissionType.DID, {'did_pattern': 'mock:new*', 'operations': ['read']}, force=True, session=db_session)
    core_role.delete_role_permission(locked, RolePermissionType.DID, {'did_pattern': 'mock:new*'}, force=True, session=db_session)
    assert _did_permissions(not_listed, db_session) == _did_permissions(locked, db_session) == {}


def test_list_roles_permissions_managed(random_account, reserved_role, role_factory, db_session, monkeypatch):
    """
    ROLE (CORE): The roles, also those of an account, are listed with whether the policy package manages their DID permissions:
    only for an unlocked role whose definition lists 'did_permissions', even an empty list, not for a locked or a reserved role.
    """
    managed, not_listed, locked = role_factory(), role_factory(), role_factory(locked=True)
    roles = _policy_package_roles(db_session)
    roles[managed]['did_permissions'] = []
    roles[locked]['did_permissions'] = []
    roles[reserved_role]['did_permissions'] = []
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)
    expected = {managed: True, not_listed: False, locked: False, reserved_role: False}

    listed = {entry['role']: entry['permissions_managed'] for entry in core_role.list_roles(session=db_session)}
    assert {role: listed[role] for role in expected} == expected

    for role in expected:
        core_role.add_account_role(random_account, role, force=True, session=db_session)
    assert {entry['role']: entry['permissions_managed'] for entry in core_role.list_account_roles(random_account, session=db_session)} == expected

    # unlocking the locked role lets the policy package manage its DID permissions
    core_role.update_role(locked, locked=False, session=db_session)
    assert _get_role(locked, db_session)['permissions_managed']


@pytest.mark.parametrize('did_patterns', [['mock:*raw'], ['mock', 'mock:*']], ids=['invalid', 'same once normalised'])
def test_sync_roles_from_policy_package_invalid_did_permissions(role_factory, db_session, monkeypatch, did_patterns):
    """ROLE (CORE): Synchronising with a policy package listing an invalid DID pattern, or the same one twice once normalised, is refused."""
    role = role_factory()
    roles = _policy_package_roles(db_session)
    roles[role]['did_permissions'] = [{'did_pattern': did_pattern, 'operations': ['read']} for did_pattern in did_patterns]
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles)

    with pytest.raises(InputValidationError):
        core_role.sync_roles_from_policy_package(session=db_session)


@pytest.mark.parametrize('dry_run', [False, True])
@pytest.mark.parametrize('as_list', [False, True])
def test_sync_account_roles_from_idp(random_account, role_factory, db_session, dry_run, as_list):
    """ROLE (CORE): Synchronising with an IdP removes the expired and the unsupplied assignments, assigns the new roles and updates the expiry dates; a dry run only reports it."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    expired, unsupplied, updated, unchanged, added = (role_factory() for _ in range(5))
    unknown = role_factory(add=False)
    _assign_expired(random_account, expired, db_session)
    core_role.add_account_role(random_account, unsupplied, session=db_session)
    core_role.add_account_role(random_account, updated, expires_at=now + timedelta(days=1), session=db_session)
    core_role.add_account_role(random_account, unchanged, session=db_session)
    before = core_role.list_account_roles(random_account, session=db_session)
    supplied = {updated: now + timedelta(days=2), unchanged: None, added: now + timedelta(days=3), unknown: None}
    if as_list:
        supplied = [role if expires_at is None else {'role': role, 'expires_at': expires_at} for role, expires_at in supplied.items()]

    report = core_role.sync_account_roles_from_idp(random_account, supplied, dry_run=dry_run, session=db_session)

    assert (report['account'], report['dry_run']) == (random_account.external, dry_run)
    assert [entry['role'] for entry in report['removed_expired']] == [expired]
    assert report['removed_unsupplied'] == [{'role': unsupplied, 'expires_at': None}]
    assert report['added'] == [{'role': added, 'expires_at': now + timedelta(days=3)}]
    assert report['updated'] == [{'role': updated, 'previous_expires_at': now + timedelta(days=1), 'expires_at': now + timedelta(days=2)}]
    assert report['unchanged'] == [{'role': unchanged, 'expires_at': None}]
    assert (report['unknown'], report['held_back'], report['ignored_expired']) == ([unknown], [], [])
    assert report['messages'][-1] == report['summary']

    if dry_run:
        assert core_role.list_account_roles(random_account, session=db_session) == before
    else:
        held = {entry['role']: entry['expires_at'] for entry in core_role.list_account_roles(random_account, session=db_session)}
        assert held == {updated: now + timedelta(days=2), unchanged: None, added: now + timedelta(days=3)}


def test_sync_account_roles_from_idp_not_assignable(random_account, role_factory, db_session):
    """ROLE (CORE): Synchronising with an IdP leaves a role which is not assignable alone: it is neither assigned nor removed, even when expired, and keeps its expiry date."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    expired, unsupplied, updated, supplied = (role_factory(assignable=False) for _ in range(4))
    _assign_expired(random_account, expired, db_session)
    core_role.add_account_role(random_account, unsupplied, force=True, session=db_session)
    core_role.add_account_role(random_account, updated, expires_at=now + timedelta(days=1), force=True, session=db_session)
    before = core_role.list_account_roles(random_account, session=db_session)

    report = core_role.sync_account_roles_from_idp(random_account, {updated: now + timedelta(days=2), supplied: None}, session=db_session)

    assert sorted(entry['role'] for entry in report['held_back']) == sorted([expired, unsupplied, updated, supplied])
    assert report['removed_expired'] == report['removed_unsupplied'] == report['added'] == report['updated'] == []
    assert core_role.list_account_roles(random_account, session=db_session) == before


def test_sync_account_roles_from_idp_supplied_expired(random_account, role_factory, db_session):
    """ROLE (CORE): Synchronising with an IdP ignores an expiry date which has already passed, or which is not after the activation date: the role is not assigned, or keeps its expiry date."""
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    new, held, activating = role_factory(), role_factory(), role_factory()
    core_role.add_account_role(random_account, held, expires_at=now + timedelta(days=1), session=db_session)
    core_role.add_account_role(random_account, activating, activates_at=now + timedelta(days=2), expires_at=now + timedelta(days=3), session=db_session)
    before = core_role.list_account_roles(random_account, session=db_session)

    supplied = {new: now - timedelta(days=1), held: now - timedelta(days=1), activating: now + timedelta(days=1)}
    report = core_role.sync_account_roles_from_idp(random_account, supplied, session=db_session)

    assert sorted(entry['role'] for entry in report['ignored_expired']) == sorted([new, held, activating])
    assert report['removed_unsupplied'] == report['added'] == report['updated'] == []
    assert core_role.list_account_roles(random_account, session=db_session) == before


@pytest.mark.parametrize('roles', ['analysts', 42, [42], [{'expires_at': None}], [{'role': ' '}], {'analysts': 'not a date'}])
def test_sync_account_roles_from_idp_invalid_roles(random_account, db_session, roles):
    """ROLE (CORE): Synchronising with an IdP refuses roles which are not a mapping or a list of names and {'role', 'expires_at'} entries."""
    with pytest.raises(InputValidationError):
        core_role.sync_account_roles_from_idp(random_account, roles, session=db_session)


def test_sync_account_roles_from_idp_unknown_account(vo, db_session):
    """ROLE (CORE): Synchronising the roles of an account which does not exist is refused, the account also being given by name."""
    with pytest.raises(AccountNotFound):
        core_role.sync_account_roles_from_idp('unknown%s' % generate_uuid()[:8], [], vo=vo, session=db_session)


def test_add_reserved_role_rest(rest_client, auth_token):
    """ROLE (REST): Adding a reserved role is refused with 403."""
    response = rest_client.post('/roles/admin', headers=headers(auth(auth_token)), json={})
    assert response.status_code == 403


@pytest.mark.parametrize('definition, expected', [
    ({'description': 'no filter disabled'}, frozenset()),
    ({'disable_filters': []}, frozenset()),
    ({'disable_filters': ['list_scopes', ' list_content ']}, frozenset({'list_scopes', 'list_content'})),
])
def test_parse_roles_disable_filters(definition, expected):
    """ROLE (CORE): A policy package role disables no filter, unless it names them in its 'disable_filters'."""
    roles = permission._parse_roles([dict(definition, name='user')], 'policy.role')
    assert roles['user']['disable_filters'] == expected


@pytest.mark.parametrize('disable_filters', ['list_scopes', [''], ['list_scopes', 42], {'list_scopes': True}])
def test_parse_roles_invalid_disable_filters(disable_filters):
    """ROLE (CORE): A policy package role whose 'disable_filters' is not a list of filter names is refused."""
    with pytest.raises(ErrorLoadingPolicyPackage):
        permission._parse_roles([{'name': 'user', 'disable_filters': disable_filters}], 'policy.role')


@pytest.mark.parametrize('definition, expected', [
    ({}, None),
    ({'did_permissions': []}, []),
    ({'did_permissions': [
        {'pattern': ' data:* ', 'operations': 'r'},
        {'pattern': 'data:raw*', 'operations': 'wr'},
        {'pattern': 'data:tmp*', 'operations': 'drw'},
        {'pattern': 'data:secret*', 'operations': 'NONE'},
    ]}, [
        {'did_pattern': 'data:*', 'operations': ['read']},
        {'did_pattern': 'data:raw*', 'operations': ['read', 'write']},
        {'did_pattern': 'data:tmp*', 'operations': ['read', 'write', 'delete']},
        {'did_pattern': 'data:secret*', 'operations': []},
    ]),
], ids=['not listed', 'no permission', 'permissions'])
def test_parse_roles_did_permissions(definition, expected):
    """ROLE (CORE): A policy package role lists its DID permissions with the letters of the CLI, or 'none'; without 'did_permissions' it lists none (None)."""
    assert permission._parse_roles([dict(definition, name='user')], 'policy.role')['user']['did_permissions'] == expected


@pytest.mark.parametrize('definition', [
    {'did_permissions': 'data:*'},
    {'did_permissions': ['data:*']},
    {'did_permissions': [{'pattern': 'data:*'}]},
    {'did_permissions': [{'pattern': 'data:*', 'operations': 'r', 'expires_at': None}]},
    {'did_permissions': [{'pattern': ' ', 'operations': 'r'}]},
    {'did_permissions': [{'pattern': 'data:*', 'operations': ''}]},
    {'did_permissions': [{'pattern': 'data:*', 'operations': 'rw-'}]},
    {'did_permissions': [{'pattern': 'data:*', 'operations': 'x'}]},
    {'did_permissions': [{'pattern': 'data:*', 'operations': ['read']}]},
    {'did_permissions': [{'pattern': 'data:*', 'operations': 'r'}, {'pattern': 'data:*', 'operations': 'rw'}]},
], ids=['permissions not a list', 'permission not a mapping', 'no operations', 'unknown key', 'empty pattern',
        'empty operations', 'dashes', 'unknown letter', 'operations as a list', 'pattern twice'])
def test_parse_roles_invalid_did_permissions(definition):
    """ROLE (CORE): A policy package role whose DID permissions are malformed is refused."""
    with pytest.raises(ErrorLoadingPolicyPackage):
        permission._parse_roles([dict(definition, name='user')], 'policy.role')


@pytest.fixture
def policy_role_module(monkeypatch):
    """Serve a fake policy package with an empty role module, and an empty role cache, for the test."""
    role_module = types.ModuleType('fake_policy.role')
    monkeypatch.setitem(sys.modules, 'fake_policy', types.ModuleType('fake_policy'))
    monkeypatch.setitem(sys.modules, 'fake_policy.role', role_module)
    monkeypatch.setattr(permission, '_get_policy_package_name', lambda: 'fake_policy')
    monkeypatch.setattr(permission, 'role_definitions', None)
    monkeypatch.setattr(permission, 'disabled_filters', None)
    return role_module


@pytest.mark.parametrize('attribute, getter', [
    ('disable_filters_for_all_roles', permission.get_disabled_filters_for_all_roles),
    ('disable_filters_for_all_accounts', permission.get_disabled_filters_for_all_accounts),
])
@pytest.mark.parametrize('attributes, expected', [
    ({}, frozenset()),
    ({'disable_filters': []}, frozenset()),
    ({'disable_filters': ['list_scopes', ' get_scopes ']}, frozenset({'list_scopes', 'get_scopes'})),
    ({'roles': [{'name': 'user'}], 'disable_filters': ['list_scopes']}, frozenset({'list_scopes'})),
])
def test_load_disabled_filters_for_all(policy_role_module, attribute, getter, attributes, expected):
    """ROLE (CORE): A policy package disables no filter for all roles or all accounts, unless its role module names them in the matching attribute, with or without roles."""
    for name, value in attributes.items():
        setattr(policy_role_module, attribute if name == 'disable_filters' else name, value)
    assert getter() == expected


def test_load_disabled_filters_for_all_are_independent(policy_role_module):
    """ROLE (CORE): The filters disabled for all roles and for all accounts are loaded separately."""
    policy_role_module.disable_filters_for_all_roles = ['list_scopes']
    policy_role_module.disable_filters_for_all_accounts = ['get_scopes']
    assert permission.get_disabled_filters_for_all_roles() == frozenset({'list_scopes'})
    assert permission.get_disabled_filters_for_all_accounts() == frozenset({'get_scopes'})


@pytest.mark.parametrize('attribute', ['disable_filters_for_all_roles', 'disable_filters_for_all_accounts'])
@pytest.mark.parametrize('disable_filters', ['list_scopes', [''], ['list_scopes', 42], {'list_scopes': True}])
def test_load_invalid_disabled_filters_for_all(policy_role_module, attribute, disable_filters):
    """ROLE (CORE): A policy package whose filters disabled for all roles or all accounts are not a list of filter names is refused."""
    setattr(policy_role_module, attribute, disable_filters)
    with pytest.raises(ErrorLoadingPolicyPackage):
        permission.get_roles()


@pytest.mark.parametrize('roles', [
    {'analysts': {'description': 'Analysts', 'disable_filters': ['list_scopes']}, 'production': {}},
    [{'name': ' analysts ', 'description': 'Analysts', 'disable_filters': ['list_scopes']}, {'name': 'production'}],
], ids=['mapping', 'sequence'])
def test_load_roles(policy_role_module, roles):
    """ROLE (CORE): The roles are loaded from the role module of the policy package, as a mapping of name to definition or as a list of definitions carrying their name."""
    policy_role_module.roles = roles
    assert permission.get_roles() == {
        'analysts': {'description': 'Analysts', 'disable_filters': frozenset({'list_scopes'}), 'did_permissions': None},
        'production': {'description': None, 'disable_filters': frozenset(), 'did_permissions': None},
    }


@pytest.mark.parametrize('missing', ['policy package', 'role module', 'roles'])
def test_load_no_roles(policy_role_module, monkeypatch, missing):
    """ROLE (CORE): Without a policy package, without a role module in it, or without roles in that module, there are no policy roles and no disabled filter."""
    if missing == 'policy package':
        monkeypatch.setattr(permission, '_get_policy_package_name', lambda: None)
    elif missing == 'role module':
        monkeypatch.delitem(sys.modules, 'fake_policy.role')
    assert permission.get_roles() == {}
    assert permission.get_disabled_filters_for_all_roles() == permission.get_disabled_filters_for_all_accounts() == frozenset()


@pytest.mark.parametrize('roles', [
    'analysts', 42, [42], {'analysts': 'Analysts'}, [{'description': 'no name'}], [{'name': ' '}], [{'name': 'analysts'}, {'name': ' analysts '}],
], ids=['string', 'number', 'definition not a mapping', 'mapping to a definition not a mapping', 'no name', 'empty name', 'defined twice'])
def test_load_invalid_roles(policy_role_module, roles):
    """ROLE (CORE): A policy package whose role definitions are malformed is refused."""
    policy_role_module.roles = roles
    with pytest.raises(ErrorLoadingPolicyPackage):
        permission.get_roles()


def _stub_disabled_filters(monkeypatch, roles=None, all_roles=frozenset(), all_accounts=frozenset()):
    """Stub the filters the policy package disables for some roles, for all roles and for all accounts."""
    monkeypatch.setattr(core_role.permission, 'get_roles', lambda: roles or {})
    monkeypatch.setattr(core_role.permission, 'get_disabled_filters_for_all_roles', lambda: all_roles)
    monkeypatch.setattr(core_role.permission, 'get_disabled_filters_for_all_accounts', lambda: all_accounts)


@pytest.fixture
def policy_role(db_session):
    """Add a new role for the test, and remove it again afterwards together with its account assignments."""
    role = 'policy-%s' % generate_uuid()
    core_role.add_role(role, locked=False, session=db_session)
    yield role
    # a failing test may leave the transaction aborted, which would make the cleaning fail too
    db_session.rollback()
    db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role == role))
    db_session.execute(delete(models.Roles).where(models.Roles.role == role))
    db_session.commit()


@pytest.mark.parametrize('disable_filters, expires_at, disabled', [
    (frozenset({'list_scopes'}), None, True),
    (frozenset({'list_scopes'}), datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=1), True),
    (frozenset({'list_scopes'}), datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1), False),
    (frozenset({'list_content'}), None, False),
    (frozenset(), None, False),
])
def test_is_filter_disabled(policy_role, db_session, root_account, monkeypatch, disable_filters, expires_at, disabled):
    """ROLE (CORE): A filter is only disabled by a role which disables it and which the account holds through an assignment which has not expired yet."""
    _stub_disabled_filters(monkeypatch, roles={policy_role: {'description': None, 'disable_filters': disable_filters}})
    assert not core_role.is_filter_disabled(root_account, 'list_scopes', session=db_session)

    core_role.add_account_role(root_account, policy_role, expires_at=expires_at, activates_at=None if expires_at is None else expires_at - timedelta(days=1), session=db_session)
    assert core_role.is_filter_disabled(root_account, 'list_scopes', session=db_session) is disabled


def test_is_filter_disabled_reserved_role(reserved_role, db_session, random_account, monkeypatch):
    """ROLE (CORE): A reserved role never disables a filter, even if the policy package says so for it or for all roles."""
    _stub_disabled_filters(monkeypatch, roles={reserved_role: {'description': None, 'disable_filters': frozenset({'list_scopes'})}}, all_roles=frozenset({'list_scopes'}))
    core_role.add_account_role(random_account, reserved_role, force=True, session=db_session)
    try:
        assert not core_role.is_filter_disabled(random_account, 'list_scopes', session=db_session)
    finally:
        core_role.delete_account_role(random_account, reserved_role, force=True, session=db_session)


@pytest.mark.parametrize('disabled_filters, expires_at, disabled', [
    (frozenset({'list_scopes'}), None, True),
    (frozenset({'list_scopes'}), datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=1), True),
    (frozenset({'list_scopes'}), datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=1), False),
    (frozenset({'list_content'}), None, False),
    (frozenset(), None, False),
])
def test_is_filter_disabled_for_all_roles(policy_role, random_account, db_session, monkeypatch, disabled_filters, expires_at, disabled):
    """ROLE (CORE): A filter disabled for all roles is disabled for every account holding a role which does not disable it itself, but not for an account holding no role."""
    _stub_disabled_filters(monkeypatch, roles={policy_role: {'description': None, 'disable_filters': frozenset()}}, all_roles=disabled_filters)
    assert not core_role.is_filter_disabled(random_account, 'list_scopes', session=db_session)

    core_role.add_account_role(random_account, policy_role, expires_at=expires_at, activates_at=None if expires_at is None else expires_at - timedelta(days=1), session=db_session)
    assert core_role.is_filter_disabled(random_account, 'list_scopes', session=db_session) is disabled


@pytest.mark.parametrize('disabled_filters, disabled', [
    (frozenset({'list_scopes'}), True),
    (frozenset({'list_content'}), False),
    (frozenset(), False),
])
def test_is_filter_disabled_for_all_accounts(random_account, db_session, monkeypatch, disabled_filters, disabled):
    """ROLE (CORE): A filter disabled for all accounts is disabled for every account, even for an account holding no role at all."""
    _stub_disabled_filters(monkeypatch, all_accounts=disabled_filters)
    assert not core_role.list_account_roles(random_account, session=db_session)
    assert core_role.is_filter_disabled(random_account, 'list_scopes', session=db_session) is disabled


@pytest.mark.parametrize('disable_filters, all_roles, all_accounts, expected', [
    (frozenset(), frozenset(), frozenset(), {}),
    (frozenset({'list_scopes', 'list_dids'}), frozenset(), frozenset(), {'role': ['list_dids', 'list_scopes']}),
    (frozenset(), frozenset({'list_scopes'}), frozenset(), {'all_roles': ['list_scopes']}),
    (frozenset(), frozenset(), frozenset({'list_scopes'}), {'all_accounts': ['list_scopes']}),
    (frozenset({'list_scopes'}), frozenset({'list_content'}), frozenset({'list_dids'}),
     {'role': ['list_scopes'], 'all_roles': ['list_content'], 'all_accounts': ['list_dids']}),
])
def test_list_roles_filters_disabled_by(policy_role, reserved_role, random_account, db_session, monkeypatch, disable_filters, all_roles, all_accounts, expected):
    """ROLE (CORE): The roles, also those of an account, are listed with the filters disabled for their holders, by where they come from; a reserved role never has any."""
    _stub_disabled_filters(monkeypatch, roles={policy_role: {'description': None, 'disable_filters': disable_filters},
                                               reserved_role: {'description': None, 'disable_filters': frozenset({'list_scopes'})}},
                           all_roles=all_roles, all_accounts=all_accounts)
    listed = {entry['role']: entry['filters_disabled_by'] for entry in core_role.list_roles(session=db_session)}
    assert listed[policy_role] == expected
    assert listed[reserved_role] == {}

    core_role.add_account_role(random_account, policy_role, session=db_session)
    [entry] = core_role.list_account_roles(random_account, session=db_session)
    assert entry['filters_disabled_by'] == expected


@pytest.mark.parametrize('rbac, expected', [(True, []), (False, [{'scope': None}])], indirect=['rbac'])
def test_unfiltered_listing_yields_every_item(db_session, root_account, rbac, expected):
    """ROLE (CORE): Without RBAC, a listing is not filtered: every item is yielded, even one whose scope would be refused."""
    items = [{'scope': None}]
    assert list(permission.filter_scopes(items, root_account, 'list_scopes', session=db_session)) == expected
    assert permission.scope_filter(root_account, 'list_scopes', session=db_session)(None) is bool(expected)


@pytest.fixture
def new_role(db_session):
    """The name of a role the test adds through the REST API: it is removed afterwards, with its permissions and assignments."""
    role = 'rest-%s' % generate_uuid()
    yield role
    db_session.rollback()
    try:
        core_role.delete_role(role, force=True, session=db_session)
    except RoleNotFound:
        pass
    db_session.commit()


@pytest.fixture
def user_token(rest_client, random_account, long_vo, db_session):
    """A token of a new account, which holds no role and is no admin."""
    identity, password = 'rest-%s' % generate_uuid(), 'secret'
    add_account_identity(identity, IdentityType.USERPASS, random_account, 'rest@email.com', password=password, session=db_session)
    db_session.commit()
    response = rest_client.get('/auth/userpass', headers=headers(loginhdr(random_account.external, identity, password), vohdr(long_vo)))
    assert response.status_code == 200
    yield response.headers['X-Rucio-Auth-Token']
    db_session.rollback()
    del_account_identity(identity, IdentityType.USERPASS, random_account, session=db_session)
    del_identity(identity, IdentityType.USERPASS, session=db_session)
    db_session.commit()


def _role_names(rest_client, token):
    response = rest_client.get('/roles/', headers=headers(auth(token)))
    assert response.status_code == 200
    return {role['role'] for role in response.get_json()}


def test_roles_rest(rest_client, auth_token, new_role):
    """ROLE (REST): Roles are added, listed, updated and deleted through /roles/<role>."""
    response = rest_client.post(f'/roles/{new_role}', headers=headers(auth(auth_token)), json={'description': 'REST role', 'locked': False})
    assert response.status_code == 201
    assert new_role in _role_names(rest_client, auth_token)

    response = rest_client.put(f'/roles/{new_role}', headers=headers(auth(auth_token)), json={'description': 'changed', 'assignable': False})
    assert response.status_code == 200
    role = next(role for role in rest_client.get('/roles/', headers=headers(auth(auth_token))).get_json() if role['role'] == new_role)
    assert (role['description'], role['assignable'], role['locked']) == ('changed', False, False)

    response = rest_client.delete(f'/roles/{new_role}', headers=headers(auth(auth_token)), json={})
    assert response.status_code == 200
    assert new_role not in _role_names(rest_client, auth_token)


def test_role_errors_rest(rest_client, auth_token, new_role, random_account):
    """ROLE (REST): Adding, updating and deleting a role report invalid input (400), a locked role (403), an unknown role (404) and conflicts (409)."""
    def call(method, path, body):
        return getattr(rest_client, method)(path, headers=headers(auth(auth_token)), json=body).status_code

    assert call('post', f'/roles/{new_role}', {'description': 42}) == 400
    # a role is locked unless told otherwise
    assert call('post', f'/roles/{new_role}', {}) == 201
    assert call('post', f'/roles/{new_role}', {}) == 409
    assert call('put', f'/roles/{new_role}', {'description': 'changed'}) == 403
    assert call('delete', f'/roles/{new_role}', {}) == 403
    assert call('put', f'/roles/{new_role}', {'description': 'changed', 'force': True}) == 200

    assert call('put', '/roles/unknown-%s' % generate_uuid(), {'description': 'changed'}) == 404
    assert call('delete', '/roles/unknown-%s' % generate_uuid(), {}) == 404

    assert call('put', f'/roles/{new_role}', {'locked': False}) == 200
    assert call('post', f'/roles/{new_role}/accounts/{random_account.external}', {}) == 201
    assert call('delete', f'/roles/{new_role}', {}) == 409
    assert call('delete', f'/roles/{new_role}', {'force': True}) == 200


@pytest.mark.parametrize('rbac', [True, False], indirect=True)
def test_rbac_status_rest(rest_client, auth_token, rbac):
    """ROLE (REST): /roles/status tells whether RBAC is enabled, and while it is not, every role endpoint warns that roles grant nothing."""
    for path in ('/roles/status', '/roles/'):
        response = rest_client.get(path, headers=headers(auth(auth_token)))
        assert response.status_code == 200
        assert (RBAC_WARNING_HEADER in response.headers) is not rbac
    assert rest_client.get('/roles/status', headers=headers(auth(auth_token))).get_json() == {'enabled': rbac}


def test_role_permissions_rest(rest_client, auth_token, policy_role, db_session):
    """ROLE (REST): Permissions are granted, listed and revoked through /roles/<role>/permissions, with 400, 404 and 409 errors."""
    db_session.commit()
    path = f'/roles/{policy_role}/permissions'

    response = rest_client.post(f'{path}/did', headers=headers(auth(auth_token)), json={'did_pattern': 'mock:rest*', 'operations': ['write']})
    assert response.status_code == 201
    response = rest_client.get(path, headers=headers(auth(auth_token)))
    assert response.status_code == 200
    assert response.get_json() == [{'type': 'did', 'did_pattern': 'mock:rest*', 'operations': ['read', 'write']}]

    response = rest_client.delete(f'{path}/did', headers=headers(auth(auth_token)), json={'did_pattern': 'mock:rest*'})
    assert response.status_code == 200
    assert response.get_json()['removed'] == 1
    assert rest_client.get(path, headers=headers(auth(auth_token))).get_json() == []

    def status(method, permission_path, body):
        return getattr(rest_client, method)(permission_path, headers=headers(auth(auth_token)), json=body).status_code

    assert status('delete', f'{path}/did', {'did_pattern': 'mock:rest*'}) == 404
    assert status('post', f'{path}/did', {'did_pattern': 'mock:re*st', 'operations': ['read']}) == 400
    assert status('post', f'{path}/unknown', {'did_pattern': 'mock:rest*', 'operations': ['read']}) == 400
    assert status('post', '/roles/unknown-%s/permissions/did' % generate_uuid(), {'did_pattern': 'mock:rest*', 'operations': ['read']}) == 404
    assert rest_client.get('/roles/unknown-%s/permissions' % generate_uuid(), headers=headers(auth(auth_token))).status_code == 404


def test_role_accounts_rest(rest_client, auth_token, policy_role, random_account, db_session):
    """ROLE (REST): Roles are assigned to accounts, listed, given new dates and removed through /roles/<role>/accounts/<account>."""
    db_session.commit()
    account = random_account.external
    path = f'/roles/{policy_role}/accounts'

    def status(method, account_path, body):
        return getattr(rest_client, method)(account_path, headers=headers(auth(auth_token)), json=body).status_code

    assert status('post', f'{path}/{account}', {'expires_at': 'not a date'}) == 400
    assert status('post', f'{path}/unknown{generate_uuid()[:8]}', {}) == 404
    assert status('post', f'{path}/{account}', {}) == 201
    assert status('post', f'{path}/{account}', {}) == 409

    response = rest_client.get(path, headers=headers(auth(auth_token)))
    assert response.status_code == 200
    assignment, = response.get_json()
    assert assignment['account'] == account and assignment['expires_at'] is None

    assert status('put', f'{path}/{account}', {}) == 400
    assert status('put', f'{path}/{account}', {'expires_at': '2099-01-01T00:00:00'}) == 200
    assignment, = rest_client.get(path, headers=headers(auth(auth_token))).get_json()
    assert assignment['expires_at'] is not None

    assert status('delete', f'{path}/{account}', {}) == 200
    assert status('delete', f'{path}/{account}', {}) == 404
    assert status('put', f'{path}/{account}', {'expires_at': None}) == 404
    assert rest_client.get('/roles/unknown-%s/accounts' % generate_uuid(), headers=headers(auth(auth_token))).status_code == 404

    # a role which is not assignable is only assigned or removed with force
    assert status('put', f'/roles/{policy_role}', {'assignable': False}) == 200
    assert status('post', f'{path}/{account}', {}) == 403
    assert status('post', f'{path}/{account}', {'force': True}) == 201
    assert status('delete', f'{path}/{account}', {}) == 403


@pytest.mark.usefixtures('generic_permission_policy')
def test_account_roles_rest(rest_client, auth_token, user_token, policy_role, random_account, random_account_factory, db_session):
    """ROLE (REST): /roles/accounts/<account> lists the roles of an account, '@me' standing for the issuer, which may not list those of another account."""
    core_role.add_account_role(random_account, policy_role, session=db_session)
    core_role.add_role_permission(policy_role, RolePermissionType.DID, {'did_pattern': 'mock:rest*', 'operations': ['read']}, session=db_session)
    db_session.commit()

    response = rest_client.get('/roles/accounts/@me', headers=headers(auth(user_token)))
    assert response.status_code == 200
    listed = response.get_json()
    assert listed['account'] == random_account.external
    assert [role['role'] for role in listed['roles']] == [policy_role]
    assert 'permissions' not in listed

    response = rest_client.get('/roles/accounts/@me?detail=true', headers=headers(auth(user_token)))
    assert response.get_json()['permissions'] == [{'role': policy_role, 'type': 'did', 'did_pattern': 'mock:rest*', 'operations': ['read']}]

    response = rest_client.get(f'/roles/accounts/{random_account.external}', headers=headers(auth(auth_token)))
    assert response.status_code == 200
    assert response.get_json()['account'] == random_account.external

    other = random_account_factory()
    assert rest_client.get(f'/roles/accounts/{other.external}', headers=headers(auth(user_token))).status_code == 403


def test_sync_account_roles_rest(rest_client, auth_token, policy_role, random_account, db_session):
    """ROLE (REST): PUT /roles/accounts/<account> synchronises the roles of an account with those supplied by an IdP, a dry run only reporting it, with 400 and 404 errors."""
    db_session.commit()
    path = f'/roles/accounts/{random_account.external}'

    def sync(body, account_path=path):
        return rest_client.put(account_path, headers=headers(auth(auth_token)), json=body)

    def held_roles():
        return [entry['role'] for entry in rest_client.get(path, headers=headers(auth(auth_token))).get_json()['roles']]

    response = sync({'roles': [policy_role], 'dry_run': True})
    assert response.status_code == 200
    report = response.get_json()
    assert report['dry_run'] is True and [entry['role'] for entry in report['added']] == [policy_role] and report['summary']
    assert held_roles() == []

    response = sync({'roles': {policy_role: '2099-01-01T00:00:00'}})
    assert response.status_code == 200
    assert response.get_json()['dry_run'] is False and held_roles() == [policy_role]

    assert sync({'roles': 'not a list'}).status_code == 400
    assert sync({'roles': []}, f'/roles/accounts/unknown{generate_uuid()[:8]}').status_code == 404
    assert sync({'roles': []}).status_code == 200
    assert held_roles() == []


def test_sync_roles_from_policy_package_rest(rest_client, auth_token, role_factory, db_session, monkeypatch):
    """ROLE (REST): PUT /roles/ synchronises the roles with the policy package, a dry run only reporting it."""
    created, deleted = role_factory(add=False), role_factory()
    db_session.commit()

    def get_roles():
        # the roles known at the time of the call, so that the roles of other tests are left alone
        roles = _policy_package_roles(db_session)
        roles.pop(deleted, None)
        roles[created] = {'description': 'new'}
        return roles
    monkeypatch.setattr(core_role.permission, 'get_roles', get_roles)

    def sync(body):
        return rest_client.put('/roles/', headers=headers(auth(auth_token)), json=body)

    def known_roles():
        return {entry['role'] for entry in rest_client.get('/roles/', headers=headers(auth(auth_token))).get_json()}

    response = sync({'dry_run': True})
    assert response.status_code == 200
    report = response.get_json()
    assert report['dry_run'] is True and (report['created'], report['deleted']) == ([created], [deleted]) and report['summary']
    assert deleted in known_roles() and created not in known_roles()

    response = sync(None)
    assert response.status_code == 200
    report = response.get_json()
    assert report['dry_run'] is False and (report['created'], report['deleted']) == ([created], [deleted])
    assert created in known_roles() and deleted not in known_roles()


def test_sync_roles_from_policy_package_errors_rest(rest_client, auth_token, role_factory, db_session, monkeypatch):
    """ROLE (REST): PUT /roles/ reports a policy package which cannot be loaded, or defines invalid DID permissions, as a server error (500), changing nothing."""
    def unloadable():
        raise ErrorLoadingPolicyPackage('fake_policy', 'The role module is malformed.')
    monkeypatch.setattr(core_role.permission, 'get_roles', unloadable)
    response = rest_client.put('/roles/', headers=headers(auth(auth_token)), json={'dry_run': True})
    assert response.status_code == 500 and response.get_json()['ExceptionClass'] == 'ErrorLoadingPolicyPackage'

    role = role_factory(description='before')
    db_session.commit()

    def invalid():
        roles = _policy_package_roles(db_session)
        roles[role] = {'description': 'after', 'did_permissions': [{'did_pattern': 'mock:*raw', 'operations': ['read']}]}
        return roles
    monkeypatch.setattr(core_role.permission, 'get_roles', invalid)
    response = rest_client.put('/roles/', headers=headers(auth(auth_token)), json={})
    assert response.status_code == 500 and response.get_json()['ExceptionClass'] == 'InputValidationError'
    assert _get_role(role, db_session)['description'] == 'before'


def test_sync_roles_from_policy_package_route():
    """ROLE (REST): PUT /roles/ synchronises with the policy package, while a GET there lists the roles and a PUT on a role updates it."""
    from rucio.web.rest.flaskapi.v1.roles import make_doc
    adapter = make_doc().url_map.bind('localhost')
    assert adapter.match('/roles/', method='PUT')[0] == 'roles.policy_roles'
    assert adapter.match('/roles/', method='GET')[0] == 'roles.role_list'
    assert adapter.match('/roles/sync', method='PUT') == ('roles.role', {'role_name': 'sync'})


@pytest.mark.usefixtures('generic_permission_policy')
def test_role_management_refused_rest(rest_client, user_token, policy_role, random_account, db_session):
    """ROLE (REST): An account which is neither root nor an admin may not manage the roles (403)."""
    db_session.commit()
    account = random_account.external
    calls = [
        ('get', '/roles/', None),
        ('post', '/roles/rest-%s' % generate_uuid(), {}),
        ('put', f'/roles/{policy_role}', {'description': 'changed'}),
        ('delete', f'/roles/{policy_role}', {}),
        ('get', f'/roles/{policy_role}/permissions', None),
        ('post', f'/roles/{policy_role}/permissions/did', {'did_pattern': 'mock:rest*', 'operations': ['read']}),
        ('delete', f'/roles/{policy_role}/permissions/did', {'did_pattern': 'mock:rest*'}),
        ('get', f'/roles/{policy_role}/accounts', None),
        ('post', f'/roles/{policy_role}/accounts/{account}', {}),
        ('put', f'/roles/{policy_role}/accounts/{account}', {'expires_at': None}),
        ('delete', f'/roles/{policy_role}/accounts/{account}', {}),
        ('delete', '/roles/accounts/expired', {'dry_run': True}),
        ('put', f'/roles/accounts/{account}', {'roles': [], 'dry_run': True}),
        ('put', '/roles/', {'dry_run': True}),
    ]
    for method, path, body in calls:
        response = getattr(rest_client, method)(path, headers=headers(auth(user_token)), json=body)
        assert response.status_code == 403, (method, path)


@pytest.mark.usefixtures('generic_permission_policy')
@pytest.mark.parametrize('call', [
    lambda account, role, vo: gw_role.list_roles(issuer=account, vo=vo),
    lambda account, role, vo: gw_role.add_role('gateway-%s' % generate_uuid(), issuer=account, vo=vo),
    lambda account, role, vo: gw_role.update_role(role, issuer=account, description='changed', vo=vo),
    lambda account, role, vo: gw_role.delete_role(role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.list_role_accounts(role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.add_account_role(account, role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.delete_account_role(account, role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.set_account_role_activates_at(account, role, None, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.set_account_role_expires_at(account, role, None, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.set_account_role_dates(account, role, issuer=account, expires_at=None, vo=vo),
    lambda account, role, vo: gw_role.clean_expired_account_roles(issuer=account, dry_run=True, vo=vo),
    lambda account, role, vo: gw_role.sync_account_roles(account, [], issuer=account, dry_run=True, vo=vo),
    lambda account, role, vo: gw_role.sync_roles_from_policy_package(issuer=account, dry_run=True, vo=vo),
    lambda account, role, vo: gw_role.list_role_permissions(role, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.add_role_permission(role, RolePermissionType.DID, {'did_pattern': 'mock:gw*', 'operations': ['read']}, issuer=account, vo=vo),
    lambda account, role, vo: gw_role.delete_role_permission(role, RolePermissionType.DID, {'did_pattern': 'mock:gw*'}, issuer=account, vo=vo),
], ids=['list_roles', 'add_role', 'update_role', 'delete_role', 'list_role_accounts', 'add_account_role', 'delete_account_role',
        'set_account_role_activates_at', 'set_account_role_expires_at', 'set_account_role_dates', 'clean_expired_account_roles', 'sync_account_roles',
        'sync_roles_from_policy_package', 'list_role_permissions', 'add_role_permission', 'delete_role_permission'])
@pytest.mark.parametrize('rbac', [True, False], indirect=True)
def test_role_management_refused_gateway(policy_role, random_account, db_session, vo, rbac, call):
    """ROLE (GATEWAY): Each role management function refuses an account which is neither root nor an admin, with RBAC enabled or not."""
    db_session.commit()
    with pytest.raises(AccessDenied):
        call(random_account.external, policy_role, vo)


def _assign_expired(account, role, session):
    """Assign a role to an account through an assignment which expired yesterday."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    core_role.add_account_role(account, role, activates_at=now - timedelta(days=2), expires_at=now - timedelta(days=1), force=True, session=session)


def _held_roles(account, session):
    return {entry['role'] for entry in core_role.list_account_roles(account, session=session)}


@pytest.mark.parametrize('dry_run', [False, True])
def test_clean_expired_account_roles(policy_role, reserved_role, random_account_factory, db_session, dry_run):
    """ROLE (CORE): Cleaning removes the expired assignments of every account, whatever the role, but keeps the valid ones; a dry run only reports them."""
    first, second = random_account_factory(), random_account_factory()
    valid_role = 'valid-%s' % generate_uuid()
    core_role.add_role(valid_role, session=db_session)
    try:
        _assign_expired(first, policy_role, db_session)
        _assign_expired(second, reserved_role, db_session)
        core_role.add_account_role(second, valid_role, session=db_session)

        report = core_role.clean_expired_account_roles(dry_run=dry_run, session=db_session)

        assert report['dry_run'] is dry_run
        removed = {(entry['account'], entry['role']) for entry in report['removed']}
        assert {(first.external, policy_role), (second.external, reserved_role)} <= removed
        assert all(role != valid_role for _, role in removed)
        if dry_run:
            assert _held_roles(first, db_session) == {policy_role}
            assert _held_roles(second, db_session) == {reserved_role, valid_role}
        else:
            assert _held_roles(first, db_session) == set()
            assert _held_roles(second, db_session) == {valid_role}
    finally:
        db_session.execute(delete(models.AccountRoleAssociation).where(models.AccountRoleAssociation.role.in_([valid_role, reserved_role])))
        db_session.execute(delete(models.Roles).where(models.Roles.role == valid_role))
        db_session.commit()


def test_clean_expired_account_roles_route():
    """ROLE (REST): DELETE /roles/accounts/expired cleans, while a GET or PUT there still reaches an account named 'expired'."""
    from rucio.web.rest.flaskapi.v1.roles import make_doc
    adapter = make_doc().url_map.bind('localhost')
    assert adapter.match('/roles/accounts/expired', method='DELETE')[0] == 'roles.expired_account_roles'
    assert adapter.match('/roles/accounts/expired', method='GET') == ('roles.account_roles', {'account': 'expired'})
    assert adapter.match('/roles/accounts/expired', method='PUT') == ('roles.account_roles', {'account': 'expired'})
