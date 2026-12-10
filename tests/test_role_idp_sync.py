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

import pytest

from rucio.common.exception import ConfigurationError
from rucio.daemons.role import idp_sync

ISSUER = 'https://iam.example.org/'
ENTRY = {'issuer': ISSUER, 'client_id': 'login', 'client_secret': 'login-secret', 'SCIM': {'client_id': 'scim', 'client_secret': 'scim-secret'}}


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


def test_get_idp_settings_not_configured(idp_config):
    """ROLE (DAEMON): Without 'idp_issuer', no IdP is configured and the daemon has nothing to synchronise."""
    idp_config({})
    assert idp_sync._get_idp_settings() is None


def test_get_idp_settings(idp_config):
    """ROLE (DAEMON): The IdP is reached through the SCIM client of its idpsecrets.json entry, and the roles group is given without surrounding slashes."""
    idp_config({'idp_issuer': 'iam', 'idp_roles_group': '/rucio/roles/'}, idpsecrets={'iam': ENTRY})
    assert idp_sync._get_idp_settings() == {'issuer': ISSUER, 'client_id': 'scim', 'client_secret': 'scim-secret', 'roles_group': 'rucio/roles'}


@pytest.mark.parametrize('rbac, idpsecrets', [
    ({'idp_issuer': 'iam'}, {'iam': ENTRY}),
    ({'idp_issuer': 'iam', 'idp_roles_group': ' / '}, {'iam': ENTRY}),
    ({'idp_issuer': 'iam', 'idp_roles_group': 'rucio/roles'}, None),
    ({'idp_issuer': 'other', 'idp_roles_group': 'rucio/roles'}, {'iam': ENTRY}),
    ({'idp_issuer': 'iam', 'idp_roles_group': 'rucio/roles'}, {'iam': {key: value for key, value in ENTRY.items() if key != 'SCIM'}}),
    ({'idp_issuer': 'iam', 'idp_roles_group': 'rucio/roles'}, ['not', 'a', 'mapping']),
], ids=['no roles group', 'empty roles group', 'no idpsecrets', 'no entry', 'no SCIM client', 'malformed idpsecrets'])
def test_get_idp_settings_misconfigured(idp_config, rbac, idpsecrets):
    """ROLE (DAEMON): An IdP configured without a roles group, or without a usable idpsecrets.json entry, is refused."""
    idp_config(rbac, idpsecrets)
    with pytest.raises(ConfigurationError):
        idp_sync._get_idp_settings()
