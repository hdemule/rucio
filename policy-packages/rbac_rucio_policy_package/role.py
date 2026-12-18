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
# Example of a role 'user' that reads everything except the files in scope 'secret' 
#     {
#         "name": "user",
#         "description": "...",
#         "did_permissions": [ 
#             {'pattern': '*:*', 'operations': 'r'},
#             {'pattern': 'secret:*', 'operations: 'none'}
#         ]
#     },
#
# "did_permissions": [{"pattern": DID pattern, "operations": letters}, ...]
#     operations: letters among r(ead), w(rite) and d(elete), as in `rucio role permission add`, or "none" for no
#     operation. They are levels, d includes w which includes r: "w" grants the same as "rw".
#     A role listing "did_permissions" has its DID permissions managed by the policy package: each synchronisation
#     gives every pattern listed exactly these operations and removes the DID permissions of the role not listed,
#     and they can no longer be granted or removed from within Rucio (`rucio role permission add/remove`).
#     With "did_permissions": [] the role is left with no DID permission at all.
#     Without "did_permissions", the DID permissions of the role are managed from within Rucio and never touched.
#     A locked role is never synchronised: the DID permissions listed for it are not applied, and the daemon warns.

roles = [
    {
        "name": "user",
        "description": "Reads scope archive and its DIDs, except those whose name starts with secret. Writes to scope atlas and its DIDs. Deletes DIDs of scope user-scratch.",
        "did_permissions": [
            {'pattern': 'archive:*', 'operations': 'r'},
            {'pattern': 'archive:secret*', 'operations': 'none'},
            {'pattern': 'atlas:*', 'operations': 'rw'},
            {'pattern': 'user-scratch:*', 'operations': 'rwd'},
        ]
    },
    {
        "name": "moderator",
        "description": "Reads everything and writes anywhere.",
        "did_permissions": [
            {'pattern': '*:*', 'operations': 'rw'},
        ]
    },
    {
        "name": "did-viewer",
        "description": "Reads everything.",
        "did_permissions": [
            {'pattern': '*:*', 'operations': 'r'},
        ]
    },
]
