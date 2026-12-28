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
