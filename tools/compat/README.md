# Historical release checks

Run the candidate's CLI and console on Linux x86_64 with OpenSSL 3.5 or later.
Use Python 3.11 or later with the [independent verifier's dependencies](../../verifiers/python/requirements.txt).
For example, from the repository root after building the Linux packages, run

```sh
/opt/python-verifier/bin/python -B tools/compat/release.py build/package-release/bin
```

The script downloads the two Linux x86_64 tarballs from
[v0.0.6-alpha](https://github.com/Cirraya-LLC/Kanhe/releases/tag/v0.0.6-alpha).
For an offline run, add `--previous-packages DIR` with both original archives in
that directory. Both modes check the same SHA-256 pins before opening each archive.
Update the version and both pins together when changing the baseline. Verify the
new artifacts and release provenance independently before changing the pins.

The test uses disposable data in `build/` with fresh keys. It never starts a server.

- Issue and export a record with the previous CLI. Check the ledger, record,
  checkpoint, state commitment, disclosure and attachment in both CLIs and
  the independent Python verifier. All three must reject truncated evidence,
  a changed field or attachment, and the wrong ledger.
- Compare an old snapshot to a clean replay. Interrupt two candidate writers
  at exact file offsets with a per-process file size limit. Recreate a missing
  and a torn sync record from the bytes of a real append. Recovery must keep
  exactly the acknowledged log and accept the next write. Damage to a committed
  record must stop the open.
- Recreate the four vault states around publication of a new encryption key.
  Each restart must recover the exact original attachment.
- Restore an old sealed backup with and without the storage upgrade. Verify
  both backup formats in memory against the original ledger identity and
  entry count. Check key identities, the new recovery code, old reader refusal and
  rollback from the untouched original backup.

These cases exercise process termination and specific on-disk states.
They do not simulate physical disk failures or a machine losing power.

## Apple silicon installers

The [release workflow](../../.github/workflows/release.yml) checks the same
macOS package on two fresh runners. One installs it directly. The other
first checks the pinned SHA-256 of the previous installer, installs it and
creates an order with an attachment, a checkpoint and a search index. After
the upgrade, [the package check](../package/macos/check.py) reopens the
ledger and index and verifies the original evidence and attachment.
Update the previous installer URL, version and digest in the workflow
alongside the Linux pins when advancing the baseline.

Both runners compare the installed app and tools to the tarball. They run
the unpacked compiler and start the portable console in a separate directory,
then check the installed desktop launcher, local first-run API and
[embedded files](console_web.py) against the source and WebAssembly build.
These checks use an isolated home and a test opener. Finder, Gatekeeper
and notarization are outside their scope.

## Compile-only CPU checks

On a Linux x86-64 host with CMake 3.28+, Ninja, GCC 16 and Clang 23, run
`python3 -B tools/compat/cpu.py`. The test compiles tiny objects for the
supported x86-64 profiles with both compilers and the AArch64 profiles with
Clang's cross target. It checks the portable default and reset, the compiler
options actually applied to each target, and rejection of invalid combinations.
It never executes code targeting a different CPU. See the [CPU profile and
measurement guide](../../bench/README.md) to test a deployment build and
compare throughput, processor time and resident memory.
