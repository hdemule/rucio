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

# Role Definitions and Filter Customization
#
# By default, every listing below filters out the items whose scope the account may not READ
# (through a role, scope ownership or admin/root privileges). A role disables a filter by naming
# it in its "disable_filters": the accounts holding that role (through an assignment which has
# not expired yet) then get the listing unfiltered. A role without "disable_filters" disables
# nothing, and a filter is disabled as soon as one role of the account disables it.
#
# A filter can be disabled at three levels, from the most specific to the most general:
#   1. "disable_filters" of a role                => accounts holding that role.
#   2. "disable_filters_for_all_roles"            => accounts holding AT LEAST ONE role, whichever it is.
#   3. "disable_filters_for_all_accounts"         => EVERY account, EVEN ACCOUNTS WITHOUT ANY ROLE.
# A filter is disabled for an account as soon as one of the levels which applies to it disables it.
# Levels 2 and 3 are defined and described below the roles.
#
# Scopes (rucio.gateway.scope)
# list_scopes                               => allow the user with the role to list all scopes.
# get_scopes                                => allow the user with the role to list all scopes of an account.
# list_scopes_with_account                  => allow the user with the role to list all scopes with their owner.
#
# DIDs (rucio.gateway.did)
# list_dids                                 => allow the user with the role to list, recursively, all DIDs in the content of an authorized collection.
# list_new_dids                             => allow the user with the role to list all new DIDs.
# list_content                              => allow the user with the role to list all the content of an authorized collection.
# list_content_history                      => allow the user with the role to list all the content history of an authorized collection.
# list_files                                => allow the user with the role to list all files of an authorized collection.
# bulk_list_files                           => allow the user with the role to list all files of several authorized collections.
# scope_list                                => allow the user with the role to list all DIDs in, and below, an authorized scope.
# get_dataset_by_guid                       => allow the user with the role to get all datasets holding a GUID.
# list_parent_dids                          => allow the user with the role to list all parents of an authorized DID.
# list_archive_content                      => allow the user with the role to list all the content of an authorized archive.
#
# Replicas (rucio.gateway.replica, rucio.core.replica)
# list_replicas                             => allow the user with the role to list all replicas, and their parents, of authorized DIDs.
# get_did_from_pfns                         => allow the user with the role to resolve all PFNs to their DID.
# list_datasets_per_rse                     => allow the user with the role to list all datasets on an RSE.
# get_suspicious_files                      => allow the user with the role to list all suspicious files.
# list_bad_replicas_status                  => allow the user with the role to list all bad replicas.
#
# Rules (rucio.gateway.rule)
# list_replication_rules                    => allow the user with the role to list all replication rules.
# list_associated_replication_rules_for_file => allow the user with the role to list all rules protecting an authorized file, including the rules on its parents.
#
# Locks (rucio.gateway.lock)
# get_dataset_locks_by_rse                  => allow the user with the role to list all dataset locks on an RSE.
# get_replica_locks_for_rule_id             => allow the user with the role to list all replica locks of an authorized rule.
#
# Example:
#     {
#         "name": "user",
#         "description": "...",
#         "disable_filters": ["list_scopes", "list_content"],
#     },

# DID permissions (optional), applied by the role-policy-sync daemon to the roles which are not locked:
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
#
# See `rucio role permission list ROLE` for the permissions a role holds in the database.
roles = [
    {
        "name": "user",
        "description": "Reads scope archive and its DIDs, except those whose name starts with secret. Writes to scope atlas and its DIDs. Deletes DIDs of scope physics.",
        "disable_filters": [],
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
        "disable_filters": [],
        "did_permissions": [
            {'pattern': '*', 'operations': 'r'},
        ]
    },
    {
        "name": "scope-viewer",
        "description": "This role deactivates the default filtering of scopes, allowing any user to see all scopes.",
        "disable_filters": ["list_scopes", "get_scopes", "list_scopes_with_account"],
        "did_permissions": []  # explicitly set to [] to avoid any internal permission management
    },
]

# Filters disabled for every account holding AT LEAST ONE role, whichever role it is.
# Example:
#     disable_filters_for_all_roles = ["list_scopes"]
disable_filters_for_all_roles = []

# Filters disabled for EVERY account, regardless of its roles.
# Example:
#     disable_filters_for_all_accounts = ["list_scopes", "get_scopes"]
disable_filters_for_all_accounts = []
