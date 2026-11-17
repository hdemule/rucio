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

# Role Definitions
#
# Each role has a "name", an optional "description" and optional "did_permissions".
#
# DID permissions (optional), applied by the role-policy-sync daemon to the roles which are not locked:
#
# "did_permissions": [{"pattern": DID pattern, "operations": letters}, ...]
#     operations: letters among r(ead), w(rite) and d(elete), as in `rucio role permission add`, or "none" for no
#     operation. They are levels, d includes w which includes r: "w" grants the same as "rw".
#     A role listing "did_permissions" has its DID permissions managed by the policy package: each synchronisation
#     gives every pattern listed exactly these operations and removes the DID permissions of the role not listed.
#     Changing them from within Rucio (`rucio role permission did add/remove`) needs --force, and the next
#     synchronisation reverts it. To manage the DID permissions of a role from within Rucio, lock the role, or
#     remove its "did_permissions" from here.
#     With "did_permissions": [] the role is left with no DID permission at all.
#     Without "did_permissions", the DID permissions of the role are managed from within Rucio and never touched.
#     A locked role is never synchronised: the DID permissions listed for it are not applied, and the daemon warns.
#
# See `rucio role permission list ROLE` for the permissions a role holds in the database.
roles = [
    {
        "name": "user",
        "description": "Reads scope archive and its DIDs, except those whose name starts with secret. Writes to scope atlas and its DIDs. Deletes DIDs of scope physics.",
        "did_permissions": [
            {'pattern': 'archive:*', 'operations': 'r'},
            {'pattern': 'archive:secret*', 'operations': 'none'},
            {'pattern': 'atlas:*', 'operations': 'rw'},
            {'pattern': 'physics:*', 'operations': 'rwd'},
        ]
    },
    {
        "name": "moderator",
        "description": "Reads the DIDs of scope physics and curates their metadata, except their project and the provenance of the raw files.",
        "did_permissions": [
            {'pattern': '*', 'operations': 'r'},
        ]
    },
    {
        "name": "superuser",
        "description": "Reads every DID of every scope, with all its metadata.",
    },
]
