# Dependency security patches

These are the official crates.io source releases used by the existing lockfile.
Their Rust source, build scripts, and tests are unchanged. Only the normalized
`Cargo.toml` files have local changes; `Cargo.toml.orig` records the original
upstream manifests. Registry cache markers and nested lockfiles are excluded.
The netwatch distribution omits license files, so its upstream MIT and Apache
license texts are included here as well.

| Crate | Local manifest change | Removed advisory cause |
| --- | --- | --- |
| postcard 1.1.3 | Disable default `heapless-cas`; callers use alloc/std APIs | `heapless 0.7` → `atomic-polyfill` (RUSTSEC-2023-0089) |
| netwatch 0.20.3 | Remove unused direct `chrono`; disable WMI's default date feature | Windows `chrono` (RUSTSEC-2026-0543) |
| iroh-services 2.0.0 | Use `portmapper 0.20.2`, already used by iroh 1.6 | `portmapper 0.19` → `netwatch 0.19` → `netlink-packet-core 0.8` → `paste` (RUSTSEC-2024-0436) |

`atomic-polyfill` was an embedded-target dependency in the lockfile, not an active
dependency of the supported desktop targets. Chrono was active on Windows; paste
was active in the old Linux network stack. All three are removed from the resolved
graph, rather than ignored in the advisory policy.

No Pigeons public API, Iroh identity, SSH framing, serialization implementation,
or telemetry opt-in behavior changes. The netwatch WMI queries use no date types.
The public `portmapper` library module is identical between 0.19.3 and 0.20.2.

Cargo only applies `[patch.crates-io]` from the workspace root. Projects consuming
Pigeons as a dependency must apply these same three patches at their root and
refresh their lockfile; Pigeons' own root patches do not propagate. Point the
patches at these directories in a pinned checkout, or at the pinned Pigeons Git
revision containing them. Retain the patched versions when resolving dependencies;
a newer registry version may otherwise win over the local patch.

Remove each patch when an official compatible release removes its cause, after
checking the complete target graph and running
`cargo deny --locked check --deny warnings advisories` without advisory ignores.
In particular, postcard 1.2 still defaults to legacy
heapless, and unpatched netwatch 0.20.3 still enables chrono, so those version bumps alone
do not resolve the findings.

Primary sources:

- <https://crates.io/crates/postcard/1.1.3>
- <https://crates.io/crates/netwatch/0.20.2>
- <https://crates.io/crates/iroh-services/2.0.0>
- <https://github.com/n0-computer/net-tools>
- <https://github.com/ohadravid/wmi-rs/blob/v0.18.4/Cargo.toml>
- <https://rustsec.org/advisories/RUSTSEC-2023-0089.html>
- <https://rustsec.org/advisories/RUSTSEC-2026-0543.html>
- <https://rustsec.org/advisories/RUSTSEC-2024-0436.html>
The netwatch 0.20.3 source is extracted from
`https://static.crates.io/crates/netwatch/netwatch-0.20.3.crate`, SHA-256
`e3e277344dc7e07c1e91ed254bf5cbc944feb2ab523caa9a7067de21ac6a0c18`.
Iroh 1.6 requires netwatch ^0.20.3, so the same manifest-only security changes
were carried forward from 0.20.2. Every Rust source, build script, and test is
identical to that official archive. Only the normalized manifest is patched;
nested Cargo.lock and registry VCS metadata are omitted, and the existing
upstream license texts are retained.
