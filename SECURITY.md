# Security

Found a hole in garrett, the Sentinel service or the way they are installed and updated? Good. That is exactly the kind of thing this project wants to know about.

## How to report it

If the hole could be used against machines that run garrett before a fix is out, report it privately: [report a vulnerability](https://github.com/gary23w/sentinels/security/advisories/new). Only the maintainers see that report.

Anything else, [open an issue](https://github.com/gary23w/sentinels/issues/new/choose).

Please include:

- the version (`garrett version` prints it);
- the system it runs on;
- what you did, what you expected and what happened.

## What it covers

- the agent in `rust/`;
- the service in `server/`;
- the installers and packages in `packaging/`, `deploy/` and `debian/`;
- the update path: the site's update list, its signature and the signed apt repository.

## Fixes

A fix ships as a new release. Installed agents pick it up on their own unless `UPDATE=off` is set in their configuration file.

## Temporary directory trust

The one-file installer creates each payload directory exclusively and never deletes or reuses a pre-existing candidate. Its public process ID and bounded counter distinguish collisions. They are not secrets. Exhausting the candidates causes an error without changing those existing paths.

On Unix, normal installation canonicalizes the temporary base selected by the operating system, including a configured `TMPDIR` and aliases such as macOS `/tmp` to `/private/tmp`. Every resolved ancestor must be a root-owned directory. A group-writable or other-writable ancestor is accepted only when it is root-owned and sticky. The payload directory is created with mode `0700` in the same operation that establishes it. Safe configured temporary volumes are retained. An unsafe hierarchy is refused before a payload directory is made.

On Windows, exclusive creation avoids child-path reuse while the operating system selects the temporary base and supplies its inherited ACLs. This change does not authenticate an arbitrary parent directory or establish a UAC security boundary. The selected base and its ancestors must already have trusted permissions. `--extract` writes into the destination explicitly chosen by the caller and does not run an installer.

## Service data and keys

The service encrypts case details, model analysis and saved learning or memory values with `DATA_KEY`. Its database also contains readable metadata, including device labels, addresses, case titles, states and audit records. The native agent's saved credentials and local case files rely on operating-system permissions. Protect database exports, native state and backups accordingly.

The installed Unix service restricts its configuration to root and the service group and its data directory to the service account. Its operator CLI sends the bearer header to curl over standard input so the token is absent from curl's process arguments. An administrator or the running service can still read the keys it needs.

The Windows service installer uses the operating system's ProgramData location, refuses reparse paths, unexpected owners and multiply-linked data files, and checks changes through file handles. It replaces the complete data DACL and verifies Administrators ownership before writing secrets. Only SYSTEM, Administrators and LOCAL SERVICE receive access. Legacy files owned by the actual elevated installer or by LOCAL SERVICE remain eligible for repair. New configuration, certificate and wizard-answer files receive the private policy when they are created. The ProgramData hierarchy must already be trusted.

Repairing an unsafe existing directory cannot revoke handles already opened or make copied keys private again. Treat previously exposed configuration as compromised and plan credential rotation and encrypted-data migration. Changing `DATA_KEY` alone makes retained evidence unreadable. Keep a consistent database backup and its original configuration or key in separately protected recovery storage. No installer automatically changes an existing `DATA_KEY`.

The service-wrapper regressions use synthetic fixtures and never invoke an installed service. Run `python3 packaging/service/test-cli.py` as Linux root to check authenticated CLI requests from an unrelated observer UID. Run `powershell -NoProfile -File packaging\service\test-data.ps1 -FixtureRoot <scratch directory>` in an elevated Windows shell to check ACL repair, private creation and refused path redirection. The Windows test's `-Mode unelevated` separately checks that an actual unelevated caller is rejected.

Existing service operators must rerun the updated service installer to receive these wrapper and permission repairs. The native agent's automatic updater replaces agent binaries only. Rerunning the installer preserves the existing configuration, certificates, database and `DATA_KEY`; unsafe paths or unexpected owners are refused for operator review.
