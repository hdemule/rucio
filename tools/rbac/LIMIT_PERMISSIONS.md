# RBAC limit permissions

How the storage limits of roles work, and how they combine with the standard Rucio account limits. They only apply
when RBAC is enabled: with RBAC off, only the account limits count.

```bash
rucio role permission limit add ROLE RSE_EXPRESSION... --local SIZE    # one RSE per expression, e.g. CERN-EOS-DISK
rucio role permission limit add ROLE RSE_EXPRESSION... --global SIZE   # an expression matching several RSEs, e.g. 'tier=1'
rucio role permission limit remove ROLE RSE_EXPRESSION... [--local] [--global]
rucio role permission list ROLE [--detail]                             # shows your usage against the limits
```

`SIZE` is a number of bytes (`10000`), a size with a decimal unit (`10GB`), or `infinity`/`inf` for no cap.
Only root and admins may set limits.

---

## 1. The rules

1. **Account limits are untouched** and keep working as in standard Rucio.
2. **A role limit is local or global**: a *local* limit caps the usage on **one** RSE, a *global* limit caps the usage
   **summed** over the RSEs its expression matches.
3. **Within one role:** an RSE is writable only if a **local** limit of the role covers it, and only while **every
   global limit of that role** covering it has room. A global limit alone grants nothing.
4. **Across roles:** on a given RSE, **the role leaving the most space wins**. The global limits of one role never
   restrict another role.
5. **Roles vs account:** on a given RSE, the account limits or the best role apply, **whichever leaves the most
   space**. They are never summed or mixed, so a role can only add to what the account limits allow.
6. **Limits are personal:** each holder of a role gets the whole limit, measured against its own account usage.
7. **Exempt:** root, accounts with the `admin` attribute, and holders of the `admin` role are never limited.

Only roles held through an **active** assignment (started, not expired) count.

## 2. Local vs global

| | Local limit | Global limit |
|---|---|---|
| Expression when set | must match **exactly one** RSE | must match **at least two** RSEs |
| Stored as | the RSE id, resolved once | the expression, **re-resolved every time** it is applied |

- A missing **account** limit means 0 bytes; a missing **role** limit means the role is ignored on that RSE.
- `-1` (`ROLE_QUOTA_NOCAP`) means no cap. `0` means "nothing through this role", but takes nothing away from the
  account limits or other roles.
- Setting a limit again overwrites it. Removing without `--local`/`--global` removes both kinds.

## 3. How the space on an RSE is computed

Limits are checked by the RSE selector (`lib/rucio/core/rse_selector.py`) when a rule is created or re-evaluated,
like the account limits. For each RSE:

1. **Per role** with a local limit on the RSE: space = `min(local limit − usage on the RSE, global limit − usage summed
   over its RSEs, for each global limit of that role covering the RSE)`.
2. **Best role** = the one with the most space.
3. **Account vs role:** the role replaces the account limits on this RSE only if it leaves **strictly more** space. In
   that case the account's global limits are not looked at for this RSE.

In the selector, after the account limits are computed as in standard Rucio, this is all it takes (simplified):

```python
# lib/rucio/core/rse_selector.py, RSESelector.__init__, for each RSE
role_quota = core_role.rse_quota_left(role_quota_grants, rse_id, usages)  # best role, or None if no role covers the RSE
if role_quota is not None:
    role_space_left = min(role_quota.local_left, *role_quota.global_left)
    account_space_left = min(local_quota_left, *global_quota_left)
    if role_space_left > max(account_space_left, 0):
        local_quota_left, global_quota_left = role_quota  # the role leaves more: its limits replace the account's here
```

Then the standard selection applies: a file goes to an RSE only if `quota_left > size` (an exact fit is refused).

## 4. Example

Role `user` has: local 5 MB on RSE1, local 10 MB on RSE2 and RSE3, local 1000 MB on RSE_USERDISK, and global 10 MB on
`dev_rse=True` (RSE1–3). alice holds `user`, has no account limit, and uses 3 MB on RSE1 and 4 MB on RSE2:

| RSE | Local left | Global left (10 − 7) | Space for alice |
|---|---|---|---|
| RSE1 | 2 MB | 3 MB | **2 MB** |
| RSE2 | 6 MB | 3 MB | **3 MB** |
| RSE3 | 10 MB | 3 MB | **3 MB** |
| RSE_USERDISK | 1000 MB | not covered | **1000 MB** |

With account limits too (alice uses 3 GB on RSE1, 4 GB on RSE2):

| Account | Role A | Role B | Space on RSE1 |
|---|---|---|---|
| local 100 GB | local 5 GB | — | 97 GB: the account leaves more |
| local 100 GB | local 200 GB | — | 197 GB: the role leaves more |
| none | local 20 GB, global 8 GB on `RSE1\|RSE2` | local 6 GB | 3 GB: A leaves 1, B leaves 3 |
| none | local 5 GB | global 1 GB on `RSE1\|RSE2` | 2 GB: B's global only binds B |
| none | global 10 GB on `tier=1` | — | 0: no local limit, no offer |

## 5. Notes

- **Usage** is the standard `account_usage` (per account and RSE, updated by abacus-account): not per role, and not
  real time.
- **Usage can exceed a limit** (e.g. after lowering it): nothing is deleted, new writes are just refused. The CLI shows
  `>100% used`.
- **A local limit follows its RSE**, a global limit follows its expression: an RSE tagged later joins it at once. A
  global expression matching no RSE is ignored.
