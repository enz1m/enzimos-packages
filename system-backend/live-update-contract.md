# Live updates and dated restore points

Live updates are how enzimOS installs updates. System1 advertises
`live_updates` in `GetCapabilities`. Until the installation has switched from
the earlier staged updater, it offers only `live-adopt`, and
`Query live-updates` returns `mode: "switching"` with the recorded adoption
state. Once switched, Settings reads `Query live-updates` and runs the
`live-update-check`, `live-update-apply`, `live-restore-try`,
`live-restore-keep`, `live-restore-confirm`, `live-update-repair` and
`live-restore-prune` operations through the usual plan, polkit-authorized
submit and status steps. The staged `update-apply`, `update-recovery`,
`boot-retire` and `root-retire-*` operations are no longer offered.

Pacman's required signatures authenticate the enzimOS databases and packages.
Once a TUF release epoch has been enrolled, its sequence watermark keeps the
epoch admission required for every later transaction.
The contract test models the ledger's wire records.

## Ownership

| Resource | Owner and boundary |
| --- | --- |
| Root, package files and local Pacman DB | Pacman writes the selected live root and its local DB as one full dependency transaction. The snapshot contains both. Relocated DBs and separately mounted package trees require a qualified adapter or preflight refusal. |
| Independent control | The managed coordinator owns its versioned mode marker, transaction ledger, restore catalog, pending activation and retention receipts on verified control storage outside root rollback. Recovery uses the same identities and protocol version. |
| Repository trust | The verifier supplies one immutable TUF release epoch with the hashes of both enzimOS databases, their signatures, and covered archives and signatures. Keep monotonic trust and the Pacman keyring outside root rollback. Arch inputs retain normal Pacman signature policy. |
| Boot volume and selectors | The privileged publisher owns writes to enzimOS boot files and managed defaults. Expose a read-only ESP to the transaction and redirect boot-writing hooks to private staging. Verify volume identity, signed artifacts, entry files and readback after flush. Preserve foreign entries and explicit overrides. |
| Running kernel | Keep a verified read-only view of its modules and needed firmware at their normal lookup paths until a new boot is verified. The managed transaction and its hooks need a private view of the writable package trees. |
| Restore point cleanup | One coordinator owns this lifecycle. Snapper home history, external backups, independent recovery and firmware updates keep their own policies. |
| Foreign Arch | A standalone Pacman provider uses the host's config, repositories, package authority and regular hooks. Host boot, storage, snapshot and recovery ownership stays with the host. |

The supported managed commit uses a narrow adapter at the resolved libalpm
transaction boundary. Keep Pacman's resolver, file conflict checks, scriptlets,
hooks and database lock. Verify the actual resolved set of additions,
replacements and removals, effective sync databases, and exact archive and
signature bytes under that lock. Use protected epoch caches and pin verified
inputs until libalpm consumes them. Local archives go through the same
boundary. A local replacement of a covered package must match its admitted
artifact or use separately authenticated maintenance. A hook's NeedsTargets
input identifies matched names or paths. It cannot authorize archive bytes.
If supported CLI invocation cannot reach this boundary, managed CLI commits
stay disabled.

Settings binds approval to the plan, inventory, repositories, effective config,
trust epoch and exact operations. Checks resolve using disposable sync DBs.
Apply re-resolves under the real lock and sends a changed plan back to review.
When only Arch sync databases moved, apply re-checks once and continues if the
enzimOS databases, the predicted restart or sign-out, and the removals are
unchanged.
Pin the executing worker and compatible hook protocol across self-updates.
The supervised job survives Settings closing. Cancellation is available before
the irreversible boundary.

The preflight acquires the operation lock without waiting while libalpm holds
its DB lock. It writes the intent and safe boot evidence, then releases the
operation lock. Other storage and boot writers acquire the operation lock and
defer on a Pacman lock or unfinished intent. No path waits for the Pacman lock
while holding the operation lock. Only the bound transaction's finalizer may
advance its record. Queries, sync-only, empty and download-only work leave
restore ownership untouched. Legacy, installer and independent recovery
exemptions require separately verified contexts.

## Durable ledger

Use a distinct versioned namespace on independently mounted control. Tie each
record to the installation and origin boot, transaction ID, exact Btrfs root,
review digest and original selector state. Record schema version and protocol
fence before activating managed mode. Modes are legacy, migration trial and
managed. Cutover requires verified boot, selected root, package inventory,
recovery compatibility, trust continuity and hook readiness. Save the original
selectors and exact new artifacts before arming a trial. Failed trials preserve
the old route. Pin the migration predecessor through the first protected update
and successful cold boot. Legacy boot requires a verified inspection or recovery
fence or isolated control. An unfenced entry blocks managed coexistence.

| Checkpoint | Durable evidence required to advance |
| --- | --- |
| Intent | Bound approval and admitted inputs, origin boot/root, existing selectors, and stable job identity. Preflight checks mount identity, ESP reserve, Btrfs data/metadata and independent recovery. |
| Snapshot verified | Read-only subvolume UUID, ID, path and source identity, inventory digest, both entries and their payloads, and the saved point selected as the safe default with selector readback. |
| Commit entered | Verified snapshot evidence and transaction authorization. Persist before package changes can begin. |
| Packages observed | Reconciled local inventory and transaction log, including scriptlet/hook errors and observed change. Process exit and post-hook presence alone are insufficient. |
| Boot ready | Both regular and LTS entry and payload identities validated against the new live root. Ordinary changes can reuse verified boot material. |
| Published | Readback of the live default, with the verified previous restore point retained. |

Publish bounded records atomically with file and parent directory durability,
readback and identity checks. Replay idempotent publication only with exact
matches. Reconcile package evidence after resolving DB lock ownership. A proven
no-change intent can restore its original selector. An uncertain or partial
commit leaves the safe default, retains readable evidence and refuses further
writes pending repair or restore. Never expire Pacman's lock based on age. Track
pending activation against the verified selected next-boot payload, including
later updates while activation is pending.

Keep catalog entries independent of transaction completion. Record a
persistent sequence, a trusted UTC timestamp with provenance, reason, update
outcome, inventory fingerprint and both entry and payload identities. A signed
UKI binds the exact root path and embedded options. Match trust and PCR policy
per entry. A fallback with a different policy key may use the passphrase route
while its entry remains authorized. Settings localizes the UTC value and labels
unknown dates as unavailable. Use the sequence to break ties and for age if the
clock jumps. A legacy ordinal or boot UUID cannot supply a calendar date.

Budget boot bytes for both kernels, recovery, staged writes and one interrupted
transaction from real allocation and exact payloads. Protect at least one
bootable predecessor and recovery. Keep the newest three points when possible,
plus protected references. Exclude current, default, one-shot, pending, recovery,
migration and mounted references across namespaces from retirement. Remove and
verify entries first, then unreferenced payloads, then the exact subvolume.
Resume by durable step and observed identity. Hide partial removals from the
bootable list and expose their repair state. Restore clones the original
read-only snapshot, excludes preview writes and promotes after verifying the
trial. Preview fences the normal root, swap, package commits and automatic
mutators. Its shared home is writable for the desktop session; personal-file
changes persist. Preview explains that system changes are temporary.

## Settings projection

Use a bounded, versioned response and discover the capability before calling
it. Preserve legacy methods through migration. Managed restore capability
requires a verified boot/storage/mode contract. Plain Pacman reports check and
reviewed full update on supported foreign Arch systems. Distinguish an
unavailable provider from a ready provider with no updates. Diagnostics return
stable reason codes and redacted IDs. Clients localize copy and receive no
private keys, arbitrary paths or command authority.

| State | Projection |
| --- | --- |
| Idle, checking, up to date | Last check and last successful update when known. |
| Available, stale review | Package before/after, removals, download bytes, predicted activation if known and authorization needed. Changed inputs require fresh review. |
| In progress | Downloading, verifying, saving restore point, installing and finishing. For terminal transactions indicate external ownership, with read-only progress where available. |
| Applied | Last successful timestamp and any outstanding activation reason. |
| Failed before writes | Specific cause and retry or review. Space refusals identify removable points when permitted. |
| Interrupted or boot repair required | Saved point and bootability, repair or verified restore action, and diagnostics. Routine restart is suppressed when boot safety is unresolved. |

Each managed restore row exposes stable ID, display time and its provenance,
reason, associated update result and package details when available,
bootability, both flavor unlock requirements, and pin/removal eligibility.
Preview actions require validated active snapshot identity. Use one-shot only
where qualified. On firmware with manual trial selection return the exact menu
entry. Permanent restore and return to current are distinct operations.

Persist activation reasons with the affected process, session or boot and
report the strongest outstanding action. Request system restart for verified
changes affecting the selected kernel, early boot or an unrefreshable
boot-critical process. Request sign-out for affected compositor, Shell, portals
or desktop processes. Offer app or reviewed service restart for mapped code or
replaced processes where targeted restart is supported. Derive action from
actual package, boot and process evidence. An unused alternate kernel or a
tool-only change can finish without system restart. A foreign provider can
recommend restart from host evidence. Clear outstanding reasons only after
observing the corresponding activation.

The foreign provider uses a fixed root-owned worker for a full upgrade. Apply
requires local caller-bound polkit, a coherent re-resolve and the host's
existing signature policy. Accept no caller-supplied command, config path,
repositories, environment, flags or package list. Unsupported prompts and
conflicts require manual intervention with ordinary Pacman.
