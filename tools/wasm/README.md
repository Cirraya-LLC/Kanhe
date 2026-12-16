# Rebuilding the browser verifier

A reviewer should be able to start from a known revision and check the
program that reads a proof. The [release workflow](../../.github/workflows/release.yml)
builds the browser code twice on separate runners. A comparison job checks
all four **unsigned files** byte for byte before either native package job
may use them.

| Output of [build.sh](build.sh) | Used by |
| --- | --- |
| `kanhe-verify.html` | Standalone page with code, arithmetic and translations embedded |
| `kanhe-verifier.js` | Node.js verifier and conformance tests |
| `kanhe-console.mjs` | JavaScript interface embedded by the native console |
| `kanhe-console.wasm` | Local proof, statement and approval checks in the console |

## Review an existing release

Obtain the release and expected source revision through a channel you trust.
For a release that contains the comparison manifest, download
`kanhe-verify.html`, `verifier-builds.json` and `SHA256SUMS`. Work in a
directory reserved for those files. Before opening the page, check its
provenance with a trusted [GitHub CLI](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

```sh
for file in kanhe-verify.html verifier-builds.json SHA256SUMS
do
    gh attestation verify "$file" --repo Cirraya-LLC/Kanhe || exit 1
done
```

Check the repository, workflow, tag and full source revision in the verified
provenance. The expected workflow is `.github/workflows/release.yml`. Confirm
that the manifest's `commit` matches the source revision you chose and
`builds_compared` is 2. Check the actual local file against the page's entry.
For example, set `COMMIT` to that independently confirmed revision.

```sh
python3 - "$COMMIT" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

manifest = json.loads(Path("verifier-builds.json").read_bytes())
page = Path("kanhe-verify.html").read_bytes()
actual = {"bytes": len(page), "sha256": hashlib.sha256(page).hexdigest()}
if (not page or manifest["builds_compared"] != 2 or manifest["commit"] != sys.argv[1]
        or manifest["files"]["kanhe-verify.html"] != actual):
    raise SystemExit("Unexpected page or source revision")
print(actual)
PY
```

With **all** listed assets present, also run `sha256sum -c SHA256SUMS`.
If only the page and manifest were downloaded, the complete list will also
report the absent platform packages. Older releases may have only checksums
and provenance. Check what the selected tag actually shipped.

## Rebuild twice

Use two disposable build environments, each with a new source checkout at
the same full commit. Use independent writable build directories and caches.
Inspect the source, flags and scripts before executing them. The provided
Linux installation scripts install packages and write under `/opt`. Run
them in the dedicated Debian build environment used by the release workflow.

The SDK version and its installer revision are fixed in
[install-emscripten.sh](../../.github/scripts/install-emscripten.sh).
[build-openssl.sh](build-openssl.sh) verifies the OpenSSL archive hash before
extraction. [CMake](../../cmake/KanheDependencies.cmake) checks the other
source archives. Keep the SDK's Node.js on `PATH` for the compressed range
circuit. Use the same inputs on both sides, including the circuit checked
into the chosen source revision.

```sh
# Run once in each clean Linux environment, from its repository root.
.github/scripts/install-linux-tools.sh
.github/scripts/install-emscripten.sh
. /opt/emsdk/emsdk_env.sh
git rev-parse HEAD
git status --porcelain
emcc --version
node --version
cmake --version
SOURCE_DATE_EPOCH=0 tools/wasm/build.sh build/wasm
```

The revision must match `COMMIT` and the tracked source must be clean.
For a second local build, use a fresh checkout in a differently named
directory. The build pins UTC and the C locale and sets a reproducible
clock. CMake maps absolute project and build paths out of embedded source
locations. This includes error messages compiled from library headers.
The OpenSSL build cache changes with the script, compiler identity and
build epoch. Always start clean for an independent rebuild.

Copy the four named outputs of each builder into separate directories.
Leave them unchanged. On a review machine holding the expected source, run

```sh
python3 -B tools/wasm/compare.py build/first build/second --commit "$COMMIT" \
    > build/verifier-builds.json
```

Check the exit status before using the JSON. The [comparator](compare.py)
rejects missing, empty and non-regular files, symbolic links, and two paths
to the same file. It checks bounded blocks and reports the first mismatched
block's starting offset. An equal size alone is insufficient. It records
the SHA-256 and byte count of every matching file. `--commit` labels the
result with a caller-supplied revision. The comparator cannot discover what
source a builder actually used.

For a mismatch, keep both files. Record the first differing offset with
`cmp` and compare the source revision, SDK and Node versions, OpenSSL stamp,
compiler switches, embedded paths, build clock and every dependency hash.
Recreate each build from an empty directory. Never normalize a difference
in the finished page to make a release pass.

## Test the exact bytes

After making the WebAssembly build, configure the native console with
`-DKANHE_CONSOLE_WASM_DIR="$PWD/build/wasm"`. Follow the
[build instructions](../../README.md#building) for the native binaries.
With Playwright and Chromium installed as in the [browser job](../../.github/workflows/ci.yml),
run the following from the source root.

```sh
python3 -B tools/wasm/test_compare.py
REQUIRE_BROWSER=1 tests/browser/run.sh build/gcc-debug/bin/kanhe build/wasm
```

The browser tests compare evidence and policy decisions to native reports,
exercise unreadable and replaced files and check approvals in separate
browser profiles. They also open the [operator tour](../../examples/trust-workflow/tour.html)
with networking disabled.

## What the checks establish

Tagged builds request [artifact attestations](https://github.com/actions/attest)
for each builder's outputs. The comparison job supplies the page and manifest
to packaging. The draft-release job attests the resulting assets and sums.
A manual run on a branch produces artifacts for inspection. It does not
publish a release. The Linux job also [checks earlier data](../compat/README.md).

Two matching builds demonstrate reproducibility for the tested inputs.
Both hosted jobs still rely on the same repository, workflow and hosting
provider. Rebuilding at an independent organization and authenticating that
builder's report adds a separate source of evidence. See the
[two-builder exercise](../../examples/verify-build/README.md). None of
these checks establishes that the shared source or compiler is free of bugs,
or that every native installer is reproducible.
