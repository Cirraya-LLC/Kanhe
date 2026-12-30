# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Cirraya

# Keep byte order and newlines exactly as supplied.
file(READ "${INPUT}" bytes HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${bytes}")
file(CONFIGURE OUTPUT "${OUTPUT}" CONTENT "${bytes}\n" @ONLY)
