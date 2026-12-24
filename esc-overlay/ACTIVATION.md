# Source-owned package diversion activation — pending review and live proof

This supersedes the proposed unit override for production. The older staging
mode remains source-only. Production preparation uses `prepare.py
--package-diversion`: no vendor unit or drop-in is written. It stages the
reviewed binary, both runtime modules, config and an isolated-Python wrapper.

Debian's [dpkg-divert documentation](https://manpages.debian.org/trixie/dpkg/dpkg-divert.1.en.html)
defines LOCAL diversion for all package versions; explicit `--rename` refuses
an existing destination. The owner diverts `/usr/bin/lldap` to
`/usr/lib/lldap-esc/lldap.distrib` and places the wrapper at the original path.
The wrapper forwards every original argument unchanged, including arguments
from a future package unit. Selection is keyed on the vendor executable's
SHA-256, the vendor unit and the drop-ins, never on the dpkg version string.
An unchanged verified baseline selects the reviewed fork. A version-only change
(identical bytes, unit and drop-ins) also keeps the fork and logs
`reason: vendor_version_changed_same_bytes` with `package_version_change`
`{from, to}` in the selector's JSON status line; record it in the receipt with
`rebaseline.py rebaseline` below. New package bytes or unit/drop-in contract
drift selects the CURRENT trusted package executable, logging atomic API
`PENDING`, and the fleet `lldap-overlay-fork-fallback` finding pages. No nonatomic
credential provisioning fallback exists. This preserves package availability;
it does not promise automatic future atomic-feature convergence.

`activate.py` is a root-only owner, not a generic arbitrary-file installer. It
requires the explicit reviewed bundle manifest digest, fixed release paths,
new destination files and no preexisting diversion. Runtime and bundle ancestor
ownership/modes are checked. It records created file device/inode/uid/mode/hash
and the exact LOCAL diversion. Rollback verifies the current matching wrapper
before interruption and again before deletion, then restores the CURRENT vendor
binary through the matching diversion. Rollback retains backups and normally
retains release files. For a rebaselined receipt, rollback removes only
receipt-owned release files after verifying vendor availability. There is no
directory sweep, database restore or automatic cleanup.

## Target facts and backup decision still required

The deployment uses PostgreSQL, not the SQLite unit-test fixture. Native
config/process observations, exact endpoint/database and version readback are
kept in the private operational record. Native pg_dump/pg_restore must match
the actual server major version. Prior SQLite unit tests establish source behavior only. The mandatory
private PostgreSQL17 test covers marker policy, trigger-induced complete
rollback and concurrent-reader invisibility on the actual backend family.

The supported native config path is `/etc/lldap/lldap_config.toml`; the owner verifies the
running process actually names it and honors its existing `LLDAP_DATABASE_URL`
environment override if present. Native config ancestry is opened with anchored
no-symlink directory descriptors; its declared service UID must match both the
unit and running process. Root/service-owned configuration is preserved without
changing existing permissions. Group/world-writable authority refuses the read.
Preflight requires the reviewed PostgreSQL major17 and schema11; automatic
datastore migration is not authorized. Credential material stays in process memory
and child PG environment, never command arguments, receipts or diagnostics.
The consistent PostgreSQL custom archive is created exclusively0600. Its
incomplete inode/mode/path/retention receipt is fsynced before any sensitive
dump bytes; failed dump/readback states retain positive ownership and hashes.
Explicit versioned PostgreSQL17 tools prevent mixed-client wrapper selection,
and pg_restore list readback must pass. Unsupported DSN options fail closed.

A NEW exact backup path and explicit timezone-qualified future retention
deadline require operator approval. Retention approved for unrelated rollback
material does not authorize this backup. No default, timer or deletion is
introduced. The proposed directory is `/var/lib/lldap-esc/backups`; the final
filename includes the reviewed bundle digest. Its parent must already exist
as an approved root-owned safe directory before activation. No backup has been
created by this source preparation.

## Root orchestration and hard exit conditions

Before interruption, root revalidates the registered node/guest/pmxcfs binding
and existing independent raw-key parent-root→guest fallback in the private
preflight record. No guest key grant follows from the parent fallback.
Verify current native admin and LDAP controls before acting; refresh the actual
package, effective unit, drop-in contract, DB authority and host-key bindings.
Prepare the reviewed bundle and read its digest back. Source-owned `preflight_artifact.py`
checks final hash, x86_64/GLIBC and installed libraries without executing the
artifact. Only explicit `--execute-version` executes hash-checked sealed-memory
bytes with `--version`; it never starts a service or writes config.

Activation journals intent, stages immutable release files, masks only
`lldap.service` at runtime, stops it, verifies intentional-off, creates the
approved consistent backup, registers the exact diversion and creates the
wrapper without clobbering. It unmasks/starts that same service and requires it
active. Any handled failure restores the baseline package path and availability
or fails loudly with the retained owner receipt for the independently verified
fallback. A process kill or host failure can require owner receipt reconciliation;
this is not a claim of cross-process crash-atomicity. Never clear an unknown
mask/diversion or delete an unrecorded path to force recovery.

Service-active is `active_pending_authenticated_controls`. Root must run real
native admin/LDAP and new GraphQL allowed/denied/atomic marker controls before
creating the three approved nonhuman identities or issuing any credentials.
A failed control invokes the owned rollback. The backup is not restored over
later directory changes. All users, memberships/history and existing schema are
preserved. No key, grant, cadence, timeout or unrelated service changes here.

## Re-baselining a packaging-only vendor revision

A package-version-only update keeps the reviewed fork running without this
step; re-baselining records the transition. Use the active deployment's owner receipt
and the independently reviewed SHA-256 digests of the diverted package
executable and current `deployment.json`. Run the following as root:

```sh
python3 esc-overlay/rebaseline.py rebaseline --receipt "$receipt" \
  --package-version "$new_version" --expected-package-sha256 "$vendor_sha" \
  --expected-deployment-sha256 "$deployment_sha"
```

The installed version must equal the requested version. The operation checks
the receipt's file identities and the exact LOCAL diversion, then verifies
the vendor executable, vendor unit, drop-ins and reviewed artifact. Changed
vendor executable bytes require a reviewed fork rebuild. The operation
records the version transition and makes
`deployment.json.<previous_sha256>.prev` a receipt-owned file. It prints the
resulting runtime selection as JSON and does not stop or restart services.

The watchdog can run `python3 esc-overlay/rebaseline.py status --release "$release"`
to read one JSON line with these fields:

| Field | Value |
| --- | --- |
| `package_version` | Installed LLDAP package version from dpkg |
| `baseline_package_version` | Package version recorded in the release |
| `selection` | Runtime selector status object, including its `selection` field |
| `instances` | Object keyed by running `lldap.service` and `lldap@*.service` unit name. Each value has `pid`, `executable` (null if unreadable) and `running` (`reviewed_fork`, `vendor` or `unknown`). |

Exit 0 means the selector chose `reviewed_fork`, no unrecorded version change
is pending (`selection.package_version_change` absent) and every running
instance uses the reviewed artifact. Exit 3 means that condition was not met;
a fork selection carrying `package_version_change` asks for a re-baseline, not
a restart. A
probe error adds an `error` field and also exits 3. After re-baselining, use
this probe to verify the executable after each rolling restart.

## Upgrading the runtime without a rebuild

A reviewed change to `runtime.py` or `divert_runtime.py` reaches a running deployment without
rebuilding the fork. Run from a root-owned trunk checkout (every ancestor root-owned, not group- or
world-writable), as root:

```sh
python3 -I esc-overlay/rebaseline.py upgrade-runtime --receipt "$receipt" \
  --expected-artifact-sha256 "$artifact_sha" --expected-deployment-sha256 "$deployment_sha"
```

It reads the release `/usr/bin/lldap` points at, refuses unless that wrapper is byte-identical to
the one `prepare.py` writes and is receipt-owned, and refuses unless the release artifact and its
contract match both digests. It stages `/opt/lldap-esc/releases/<id>/`, where `<id>` is the
SHA-256 of the artifact, contract and runtime digests, holding the SAME artifact bytes, the SAME
`deployment.json` and this checkout's runtime modules. Every staged file is receipt-owned as it is
created. The staged `runtime.py` itself must select the reviewed fork before anything points at it.
Any failure up to here removes the staged files and leaves the tree and receipt unchanged.

The wrapper is then rewritten to the new release by one `rename(2)` in `/usr/bin`, so it is never
absent or partial. The receipt gains `release` and a `runtime_upgrades` event. If the receipt
cannot be saved, the original wrapper inode is renamed back. The previous release stays in place,
receipt-owned, as the rollback target. Running processes keep their old executable until restarted:
restart `lldap.service` and `lldap@N` one at a time. `rebaseline.py status`, with no `--release`,
follows the wrapper and exits 0 only when every instance runs the new release's `lldap`.

`rebaseline.py rollback-runtime --receipt "$receipt"` reverses the latest upgrade with the same
single rename, records a `rollback` event and deletes nothing. Restart the instances again to take
effect. `rebaseline` after an upgrade targets the release in the receipt's `release` field.

## Replacing only the reviewed binary

A reviewed fix inside the fork reaches a running deployment without rebuilding the
package and without touching the vendor package, its unit or its drop-ins. Run from a
root-owned trunk checkout, as root:

```sh
python3 -I esc-overlay/rebaseline.py upgrade-artifact --receipt "$receipt" \
  --artifact "$new_binary" --expected-new-artifact-sha256 "$new_sha" \
  --expected-artifact-sha256 "$artifact_sha" --expected-deployment-sha256 "$deployment_sha"
```

It makes every refusal `upgrade-runtime` makes: root authority, the exact LOCAL
diversion, a receipt-owned wrapper byte-identical to the one `prepare.py` writes, a
receipt-owned running release, and both digests of the current artifact and contract.
`--artifact` must then be an absolute path to a regular file that is not a symlink, its
bytes must hash to `--expected-new-artifact-sha256`, and that digest must differ from
`--expected-artifact-sha256`. The bytes hashed are the bytes staged; the file is not read
twice.

The new release `/opt/lldap-esc/releases/<id>/` holds that binary at mode 0555, this
checkout's runtime modules, and a `deployment.json` equal to the current one except
`artifact_sha256`. `<id>` is the SHA-256 of the new artifact, contract and runtime
digests, computed as `upgrade-runtime` computes it. Before anything points at it, the
staged `runtime.py` must select the reviewed fork against the vendor package, unit and
drop-ins installed now; any refusal removes the staged files and leaves the tree and
receipt unchanged. Only then does one `rename(2)` move the wrapper, and an
`upgrade-artifact` event recording both artifact digests is saved. If the receipt cannot
be saved, the original wrapper inode is renamed back. Nothing installed by the vendor
package is written.

Restart `lldap.service` and each `lldap@N` one at a time, confirming each with
`rebaseline.py status`. An instance that has not been restarted keeps running the
previous release's binary, which the probe names in `instances`. `rebaseline` and
`status` follow the receipt's `release` field and work immediately.

The way back is `rebaseline.py rollback-runtime --receipt "$receipt"`: the same single
rename points the wrapper at the previous release, whose old binary and old contract are
still receipt-owned and in place, and records a `rollback` event. Nothing is deleted.
Restart the instances again to take effect. The same binary can go live again afterwards:
the release staged before is used when every file in it is byte-identical to what would be
staged, and any difference is refused.

A power loss leaves the wrapper on one complete release, the old or the new one. The switch is
written into the receipt as `pending_switch` before the rename, and the next `upgrade-runtime`,
`upgrade-artifact` or `rollback-runtime` settles it by what the wrapper really is. Until then
`rebaseline` can refuse with an identity mismatch. An interrupted staging is resumed by running
the same command again. A half-written staged file is refused by name: remove that one file by
hand, it is not in the receipt. A leftover `/usr/bin/.lldap-wrapper-*` is unused and may go.

## Upgrading both the vendor package and the reviewed fork

This section applies when the vendor package changes too. Moving from the 0.6.3 fork to
the 0.6.4 fork under an unchanged vendor package needs only `upgrade-artifact` above.
Moving both requires a fresh deployment contract.
`prepare.py --package-diversion` can stage that contract from the reviewed fork
artifact and the target vendor package version, executable digest, unit digest
and reviewed drop-in digests. These are bundle inputs. The selector checks the
installed vendor executable, unit and drop-ins each time the wrapper runs.
While the wrapper still points at the old contract, a start after vendor bytes
change selects the vendor executable and reports `atomic_api: PENDING`.

The current commands cover different operations. `activate.py` requires the
target package already installed and an unused diversion. `rebaseline.py
rebaseline` requires unchanged vendor bytes, unit, drop-ins and artifact.
`upgrade-runtime` copies the active artifact and deployment contract, and
`rollback-runtime` switches the wrapper alone. `upgrade-artifact` replaces only the
reviewed artifact. None of these runtime commands changes the installed package. The missing operation is an owner-checked transition of
the package and the wrapper to a matching new contract, with service starts
inhibited across the transition and recovery to a matching old contract.

That transition must preserve the following order:

1. Stage the reviewed bundle and recovery inputs before installing the vendor
   package. Verify the new package and fork digests, the expected unit and
   drop-ins, and the compatibility and recovery checks for the datastore.
2. Verify ownership of the current receipt, wrapper and LOCAL diversion. Control
   starts of `lldap.service` and every affected `lldap@*.service`, including
   starts or restarts requested by the package maintainer scripts. Hold that
   protection through the package and wrapper updates.
3. Install the vendor package under the retained diversion and verify the
   actual package version, diverted executable, unit and drop-ins. Prove the
   staged contract selects the reviewed fork against those installed inputs.
   Switch the owned wrapper and record the new release in the receipt before
   allowing a start.
4. Start or restart the expected instances one at a time. Check each expected
   unit's running executable and the selector result in `rebaseline.py status`,
   then run authenticated HTTP and LDAP controls. If the transition fails,
   keep starts inhibited until the package inputs and the receipt-owned wrapper
   again match a verified contract. Pointing at the old release with the new
   vendor bytes still selects the vendor.

This sequence bounds the missing operation. The repository has no command that
implements it. Hold the vendor upgrade until the complete transition, including
package-driven service starts and recovery, has been exercised together.

## Reproducible reviewed build

Gate payloads have no Git metadata. `scripts/run-verified-activation-build.sh`
fetches the explicit reviewed commit from the fixed owning repository into a
NEW checkout. The owning build script requires clean index/worktree/untracked
state and exact actual Git-tree equality before output or compilation. It
records commit/tree from Git, hashes every tracked input and retains full native
workspace, private PostgreSQL, backup, Python and mutation logs beside the Linux
artifact/schema/checksums. Caller text alone cannot establish source attribution.

## One-off retained backup expiration (source preparation)

`expire_backup.py` accepts exactly one approved absolute backup path, its deployment receipt, and the identical approved UTC deadline. It refuses early execution, untrusted receipt/ancestors, mismatched path/deadline, and changed inode/mode/hash. Complete and positively journalled incomplete archives use the same ownership check. Unknown or concurrently changing material is retained with a failure; no directory sweep or database restore exists. The caller must triage any such failure against the approved deadline.

`render_expiration_units.py` writes a new staging directory containing one root oneshot service and one absolute UTC `OnCalendar` event with `Persistent=true` for a missed event. It installs/enables nothing. Use the deployment's actual fsynced receipt path and approved backup/deadline; do not reuse another retention decision. Root must review/install the pair before creating the live backup. Retain the receipt after deletion; no periodic timer or automatic receipt cleanup is introduced. Source-generated units do not establish live scheduling or expiration coverage.

Expiration first fsyncs a target-bound `expiration_pending` record containing the archive identity, exact path/deadline and operation ID. Only then may it unlink. A failure after unlink reports correlated reconciliation required and never claims the archive remains. A retry reconciles absence only from this positive persisted intent, or completes a previously written final record after a directory-fsync failure; it unlinks no second path. A reappearing archive after recorded completion is refused. The pre-unlink journal guard has a behavioral removal mutation.

### Device renumbering

An LXC remount renumbers `st_dev`. Inode, hash, mode and uid do not change. Measured on CT103170 on 2026-11-29: every receipt file moved from device 164 to 166 with all other fields identical, and the rebaseline correctly refused. `rebaseline.py` now compares the identity without the device. It requires each recorded device to map to exactly one current device and refuses any merge of formerly distinct devices. It re-pins the current device in the receipt, recorded as `device_renumbered` on the rebaseline event, which also lets `activate.py rollback`'s identity checks pass again after a reboot.
