# Legacy update inventory

Use a signed media digest with installer and initial package receipts to
name a fixture. Read the actual root, boot selection, package state and
independent control records before classifying a running installation.

| Release | ISO SHA-256 | Initial installer/runtime |
| --- | --- | --- |
| alpha-1 | 968778ebc58b194ade4da888bc5a042143e7cbc0e3029e697c | 0.2.3-5 / 0.1.0-10 |
| alpha-2 | 172eaf3aead88557ee27221a4acc9539f0c3f822ca8a7ae6129835ac2052e51f | 0.2.3-6 / 0.1.0-12 |
| alpha-3 | c379bcc56f6c4d0e8cae6d9ac9080d3495ce5daf3d4788ddf6b6297e1e9313cd | 0.2.3-12 / 0.1.0-23, policy/backend release 193 |
| alpha-4 | 8fabdc931ff1f155d866b4e80237de4179ecd3bca30ef5685f140d3f91f636e8 | Initial release candidate, held after qualification |
| alpha-4 | cbe7fac2284df6c527017a464f3437f21a5949c3136b814cd2c58155385a5ff6 | 0.2.3-13 / 0.1.0-27, policy/backend release 197 |
| alpha-4 | 616f517e84e6618cb3b93750801fd632a4a0c42d3e38b79a2319700753f5ab0c | 0.2.3-15 / 0.1.0-32, policy/backend release 199 |

The alpha-1 and alpha-2 published configurations describe staged rolling.
Treat older TUF and bridge roots as separate retained installation histories
unless independent evidence links their booted roots to one of these media.
Pre-alpha ISO builds and similarly numbered alpha releases are distinct
baselines.

| State | Read-only detection |
| --- | --- |
| Legacy TUF enrolled | Read the schema-1 root-owned /etc/enzimos/updates.json. Explicit tuf-cohort or the supported legacy schema selects TUF if bridge activation is absent. Resolve the configured local trust/root and state paths. Validate the admitted channel sequence, expiry, package authority and independent update-admission.json against the root-local cohort under /var/lib/enzimos-update-cohort. |
| Legacy TUF missing, blocked or stale | Missing config defaults to TUF in the current decoder. Classify availability separately using enrollment, service/timer state, shared admission and installed per-root inventory. A retained TUF root can disagree with the shared admission sequence. Some early second applies leave an uncertain backend job paired with a native failed-before-change receipt. |
| Bridge in place | Legacy TUF source, safe /usr/share/enzimos/migration.json and Settings symlink to /usr/lib/enzimos-migration/enzimos-settings select migration. Check package ownership, both native executable paths and bridge manifest version, then distinguish a merely active bridge from a staged migration trial. |
| Rolling fresh | Strict schema 1 with source rolling, configured signature-checked enzimos-os and enzimos databases, original installer root bound to the regular and LTS entries. Initial root can exist before a generation catalog does. |
| Rolling prepared, trial or confirmed | The same rolling selector applies to the staged root. Match the actual selected entry and running root with publication and catalog evidence. A prepared result or loader default alone cannot establish confirmation. |
| Fallback, interrupted or unsupported | Read the effective source in the booted root. Keep the selected/default/one-shot identities separate. Treat unresolved apply, publication, birth, retirement and recovery journals as fencing inputs. Unknown schema, missing evidence, mismatched identities and unsupported storage require review. |

## Read the records without resuming them

Inspect the running system before invoking any repair command. Capture Pacman
inventory and effective repo list, /proc/cmdline, boot ID and mount identities
for root, /boot, the control mount and /etc/pacman.d/gnupg. Read Btrfs subvolume
UUID, ID, path, read-only flag and creation time. On UEFI capture bootctl status,
bootctl list, loader.conf, the BLS entries and efibootmgr -v. On BIOS capture the
Limine configuration and explicit root selector. Match loader entries and both
payloads to their actual hashes, Secure Boot policy and independent recovery
path. Read systemd jobs and update and confirmation journals. A stopped service,
old log entry or absent lock cannot prove no writes.

Read these records under /var/lib/enzimos-control after confirming its mount.

| Record | Evidence |
| --- | --- |
| generation-registry/catalog.json | Schema-1 rows are preparing or ready. Ready rows bind both kernels, payloads, exact root and inventory. Match the first/last later-boot confirmation and entry fingerprints. A tombstone preserves ordinal and artifact identity. No old ordinal or boot UUID provides a trustworthy date. |
| boot-publications/*.json and ESP enzimos/generations/*/READY.json | Compare complete and interrupted publications with selector and entry readback. Distinguish the staged root, the separately materialized fallback, and entries left by earlier tools. |
| root-births/*.json, boot-stage/*.json, module-views/*.json | Validate exact birth, stage phase and mounted identities, including namespace and origin boot of a module view. Pending or partial records hold a reference. |
| update-applies/*.json | Correlate native admission, transaction and completion with System1 job ID/progress, package DB/log and boot publication evidence. Carry any uncertainty into the migration fence. |
| boot-retirements/*.json and root-retirements/*.json | Distinguish prepared, in-flight, deleted awaiting completion, completed and staged offline work by phase, next_step, inflight, exact targets and receipt hash. An unreferenced candidate is different from deletion in progress. Never reclaim while references are unresolved. |
| recovery-images/ and generation-pins/ | Protect active, pending, predecessor and recovery references and validate recovery artifacts outside the root. |

Read rolling-apply.json and updates/rolling-status.json on independent
control. Compare root-local /var/lib/enzimos/last-update.json, the legacy
request-specific transaction-complete and fallback receipts, and System1 operation
records as corroboration. A root rollback may restore stale root-local records
while leaving shared control intact. Classify both authority and lifecycle
before choosing a migration route. The matching existing recovery path owns
reconciliation. Read-only inspection grants no authority to publish, retire or
switch source.

### Receipt progression

- A rolling apply result of prepared-not-rebooted or prepared-manual-boot is
  bound to the origin boot ID. Reconcile boot-publications and both entry
  hashes to know whether it is armed. The currently running entry can still
  be the original one even after the recorded default changes. Under BIOS, a
  manual trial choice can be pending. Confirmation needs a different boot ID
  and observed root UUID, inventory and kernel agreement.
- A legacy TUF native record moves through intent, resolved, stage-recorded,
  fallback-born, fallback-published, rebound, view-entered, worker-starting,
  worker-complete, view-restored, transaction-recorded, new-published and
  complete. The supported terminal refusal cases include failed-before-change
  and failed-after-fallback. A no-op can complete directly from resolved. A
  record around worker-starting can be ambiguous. Verify the matched stage,
  fallback and actual package evidence before unwinding.
- Boot retirement has prepared, executing and complete phases. Root retirement
  also records deleted and abandoned, and supports a coordinated schema with
  a staged offline boot. A zero next_step value with no in-flight operation
  is different from a receipt at step zero with a deletion already in flight.
  Retain exact old catalog, pin and root evidence until all sides agree.
