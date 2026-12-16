// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Cirraya

// A small JavaScript interface over the WebAssembly verifier. Works in
// browsers and in Node.js; expects the Emscripten factory `KanheVerifier`.
//
//   const verifier = await createKanheVerifier();
//   const report = verifier.verify(bundleBytes, {
//     ledgerId: "<64 hex digits>",             // learned out of band
//     // policy: trustPolicyBytes,             // in place of separate trust settings
//     witnesses: [publicKeyFileBytes],         // trusted witness keys
//     timestampRoots: [certificateFileBytes],  // trusted time-stamp authorities' roots
//     attachments: { "report.pdf": pdfBytes }, // contents to check
//     trustNodes: [{ ledger: "<64 hex digits>", name: "HK Trust" }], // trust nodes believed
//     distrust: ["ed25519@2035-01-01"],        // algorithms not relied on from a date (spec v0.21)
//     rangeContext: "<2 to 128 hex digits>",   // a challenge every range proof must carry (spec v0.22)
//   });
//   report.verified  // true or false; report.error explains a failure
//
// A W3C Verifiable Credential issued from a Kanhe record (spec/credentials.md):
//   const where = verifier.credentialAddresses(jwsBytes); // {evidence, did_document, status_list, ledger}
//   const report = verifier.verifyCredential(jwsBytes, evidenceBytes, {
//     didDocument: didJsonBytes, statusList: statusListJwsBytes, // when fetched
//     ledgerId, witnesses, timestampRoots, trustNodes, distrust, rangeContext, // as for verify
//   });
// The credential, the DID document, and the status list are best given as the
// bytes read or fetched (a Uint8Array), which are checked as `kanhe credential
// verify` checks its files: line ends after a JWS are not part of it, and
// nothing else is taken off or replaced. Text is taken as its UTF-8.

async function createKanheVerifier(factory) {
  const module = await (factory || KanheVerifier)();

  function withBytes(bytes, use) {
    const pointer = module._malloc(Math.max(bytes.length, 1));
    if (!pointer) throw new Error("out of WebAssembly memory");
    try {
      module.HEAPU8.set(bytes, pointer);
      return use(pointer, bytes.length);
    } finally {
      if (pointer) module._free(pointer);
    }
  }

  // Bytes as given, text as its UTF-8.
  function bytesOf(input) {
    return typeof input === "string" ? new TextEncoder().encode(input) : input;
  }

  function withString(text, use) {
    const size = module.lengthBytesUTF8(text) + 1;
    const pointer = module._malloc(size);
    if (!pointer) throw new Error("out of WebAssembly memory");
    try {
      module.stringToUTF8(text, pointer, size);
      return use(pointer);
    } finally {
      if (pointer) module._free(pointer);
    }
  }

  function read(resultPointer) {
    if (!resultPointer) throw new Error("out of WebAssembly memory");
    try {
      return JSON.parse(module.UTF8ToString(resultPointer));
    } finally {
      if (resultPointer) module._kanhe_free(resultPointer);
    }
  }

  // Sets the options; a problem's report, or null.
  function configure(options) {
    module._kanhe_reset();
    if (options.ledgerId) {
      const ok = withString(options.ledgerId.trim().toLowerCase(), (p) => module._kanhe_set_expected_ledger(p));
      if (ok !== 0) {
        return { verified: false, error: "the expected ledger id must be 64 hex digits" };
      }
    }
    for (const witness of options.witnesses || []) {
      if (withBytes(witness, (p, n) => module._kanhe_add_witness(p, n)) !== 0) {
        return { verified: false, error: "a witness key file is not a Kanhe public key" };
      }
    }
    for (const vkey of options.networkWitnesses || []) {
      if (withString(vkey.trim(), (p) => module._kanhe_add_network_witness(p)) !== 0) {
        return { verified: false, error: "a network witness's verifier key is not one: " + vkey };
      }
    }
    for (const root of options.timestampRoots || []) {
      if (withBytes(root, (p, n) => module._kanhe_add_timestamp_root(p, n)) !== 0) {
        return { verified: false, error: "a time-stamp authority's root is not a certificate (PEM or DER)" };
      }
    }
    for (const node of options.trustNodes || []) {
      const ok = withString(node.ledger.trim().toLowerCase(), (ledger) =>
        withString(node.name, (name) => module._kanhe_add_trust_node(ledger, name)));
      if (ok !== 0) {
        return { verified: false, error: "a trust node is a ledger id (64 hex digits) and a name" };
      }
    }
    // Each ALG@YYYY-MM-DD (spec v0.21, section 11.1): ALG is ed25519, ecdsa,
    // sm2, rsa, ml-dsa-44, ml-dsa-65, ml-dsa-87, or classical (every one but
    // ML-DSA). The verifier refuses an unknown algorithm, a date that is none,
    // and an algorithm named twice, directly or through classical.
    for (const entry of options.distrust || []) {
      if (withString(entry.trim(), (p) => module._kanhe_add_distrust(p)) !== 0) {
        return { verified: false, error: "the distrust option takes ALG@YYYY-MM-DD, ALG one of ed25519, ecdsa, sm2, " +
                 "rsa, ml-dsa-44, ml-dsa-65, ml-dsa-87, or classical, each algorithm once: " + entry };
      }
    }
    // A challenge the reader gave the prover (spec v0.22, section 11.3): 1 to
    // 64 bytes in hex. Every range proof the evidence carries must then carry
    // exactly it; evidence without range proofs meets it, and proves nothing.
    if (options.rangeContext) {
      const hex = options.rangeContext.trim().toLowerCase();
      if (withString(hex, (p) => module._kanhe_set_range_context(p)) !== 0) {
        return { verified: false, error: "the range proofs' challenge must be 1 to 64 bytes in hex (2 to 128 hex digits): " +
                 options.rangeContext };
      }
    }
    for (const [name, content] of Object.entries(options.attachments || {})) {
      withString(name, (namePointer) =>
        withBytes(content, (p, n) => module._kanhe_add_attachment(namePointer, p, n)));
    }
    return null;
  }

  function verify(bundle, options = {}) {
    const problem = configure(options);
    if (problem) return problem;
    const check = (policy, size) => read(withBytes(bundle, (p, n) => module._kanhe_verify(p, n, policy, size)));
    if (options.policy == null) return check(0, 0);
    if (!(options.policy instanceof Uint8Array) || options.policy.length > 1048576) {
      return { verified: false, error: "a policy must be a byte array up to 1 MiB" };
    }
    const result = withBytes(options.policy, check);
    if (result.preflight) result.preflight.evaluated_at = new Date().toISOString();
    return result;
  }

  function credentialAddresses(credential) {
    return read(withBytes(bytesOf(credential), (p, n) => module._kanhe_credential_addresses(p, n)));
  }

  function verifyCredential(credential, evidence, options = {}) {
    if (options.policy != null) {
      return { verified: false, error: "a record policy cannot verify a credential" };
    }
    const problem = configure(options);
    if (problem) return problem;
    const optional = (input, use) => (input == null ? use(0, 0) : withBytes(bytesOf(input), use));
    return read(withBytes(bytesOf(credential), (c, cn) =>
      withBytes(evidence, (b, n) =>
        optional(options.didDocument, (d, dn) =>
          optional(options.statusList, (l, ln) => module._kanhe_verify_credential(c, cn, b, n, d, dn, l, ln))))));
  }

  return { version: module.UTF8ToString(module._kanhe_version()), verify, credentialAddresses, verifyCredential };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { createKanheVerifier };
}
