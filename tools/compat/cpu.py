#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya
"""Compile the CPU profile matrix on Linux x86-64 without running target instructions."""

import argparse
import json
from pathlib import Path
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
X86 = {
    "epyc-7002": "znver2", "epyc-7003": "znver3", "epyc-9004": "znver4", "epyc-9005": "znver5",
    "xeon-haswell": "haswell", "xeon-broadwell": "broadwell", "xeon-skylake": "skylake-avx512",
    "xeon-gold-6138": "skylake-avx512", "xeon-cascade-lake": "cascadelake",
    "xeon-cooper-lake": "cooperlake", "xeon-ice-lake": "icelake-server",
    "xeon-sapphire-rapids": "sapphirerapids", "xeon-emerald-rapids": "emeraldrapids",
    "xeon-granite-rapids": "graniterapids", "xeon-sierra-forest": "sierraforest",
}
ARM = ("armv8-a", "armv8.2-a", "armv9-a", "cortex-a72", "cortex-a76",
       "neoverse-n1", "neoverse-n2", "neoverse-v1", "neoverse-v2", "neoverse-v3",
       "apple-m1", "apple-m2", "apple-m3", "apple-m4", "apple-m5")

PROJECT = """
cmake_minimum_required(VERSION 3.28)
project(CPUCheck LANGUAGES CXX)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
include(KanheCompilerOptions)
include(KanheCPU)
add_library(probe OBJECT probe.cpp)
kanhe_target_defaults(probe)
add_library(kanhe_crypto_longfellow OBJECT range.cpp)
kanhe_target_defaults(kanhe_crypto_longfellow)
add_library(dependency OBJECT dependency.cpp)
"""


def run(*args, rejection=None):
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    output = result.stdout + result.stderr
    if rejection:
        if result.returncode == 0 or rejection not in output:
            raise RuntimeError(f"expected {rejection!r} for {args[-1]}\n{output}")
    elif result.returncode != 0:
        raise RuntimeError(output)


def matrix(source, compiler, arm=False):
    # Reuse the cache so stale results or flags survive into the next test.
    build = source / ("arm" if arm else Path(compiler).name)
    configure = ["cmake", "-S", source, "-B", build, "-G", "Ninja", "-Werror=dev",
                 f"-DCMAKE_MODULE_PATH={ROOT / 'cmake'}", f"-DCMAKE_CXX_COMPILER={compiler}",
                 "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY", "-DKANHE_WARNINGS_AS_ERRORS=ON"]
    if arm:
        configure += ["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64",
                      "-DCMAKE_CXX_COMPILER_TARGET=aarch64-linux-gnu"]
        flags = {p: ("-march=" if p.startswith("armv") else "-mcpu=") + p for p in ARM}
    else:
        flags = {"native": "-march=native", **{p: "-march=" + cpu for p, cpu in X86.items()}}

    # The first configure uses the default. The last clears a selected ISA.
    for profile, flag in [(None, None), *flags.items(), ("portable", None)]:
        probe = "int cpu_probe;\n"
        if profile in X86:
            avx512 = X86[profile] not in ("znver2", "znver3", "haswell", "broadwell", "sierraforest")
            probe += f"#if !defined(__AVX2__) || defined(__AVX512F__) != {int(avx512)}\n"
            probe += "#error Unexpected x86 vector extensions\n#endif\n"
        (source / "probe.cpp").write_text(probe)
        run(*configure, *([f"-DKANHE_CPU={profile}"] if profile else []))
        commands = json.loads((build / "compile_commands.json").read_text())
        for entry in commands:
            options = [s for s in shlex.split(entry["command"]) if s.startswith(("-march=", "-mcpu="))]
            expected = [flag] if flag and Path(entry["file"]).name == "probe.cpp" else []
            if options != expected:
                raise RuntimeError(f"{profile} got {options} instead of {expected} for {entry['file']}")
        run("cmake", "--build", build, "--parallel", "2")

    other = "epyc-9005" if arm else "neoverse-v2"
    run(*configure, f"-DKANHE_CPU={other}", rejection="is unsupported")
    if arm:
        run(*configure, "-DKANHE_CPU=native", rejection="cross-compiling")
    else:
        for invalid in ("", "epyc-9999", "-march=native", "native;-mavx2"):
            run(*configure, f"-DKANHE_CPU={invalid}", rejection="Unknown KANHE_CPU")
        run(*configure, "-DCMAKE_CXX_FLAGS=-m32", "-DKANHE_CPU=epyc-7003", rejection="is unsupported")
        run(*configure, "-DCMAKE_CXX_FLAGS=", "-DCMAKE_OSX_ARCHITECTURES=x86_64;arm64",
            "-DKANHE_CPU=native", rejection="requires one native")
        run(*configure, "-DCMAKE_OSX_ARCHITECTURES=", "-DEMSCRIPTEN=1", "-DKANHE_CPU=native",
            rejection="requires one native")
    print(f"PASS {compiler} {'AArch64' if arm else 'x86-64'} profiles, isolation and rejections")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gcc", default="g++")
    parser.add_argument("--clang", default="clang++-23")
    args = parser.parse_args()
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="compat-cpu-", dir=ROOT / "build") as tmp:
        source = Path(tmp)
        (source / "CMakeLists.txt").write_text(PROJECT)
        for name in ("range", "dependency"):
            (source / (name + ".cpp")).write_text(f"int {name};\n")
        matrix(source, args.gcc)
        matrix(source, args.clang)
        matrix(source, args.clang, arm=True)


if __name__ == "__main__":
    main()
