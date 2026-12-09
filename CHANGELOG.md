<!--
Copyright (c) 2026 Truestamp, Inc.
SPDX-License-Identifier: Apache-2.0
-->

# Changelog

## Unreleased

- JCS is the [rfc8785](https://hex.pm/packages/rfc8785) package's, called directly, and
  `Truestamp.Verify.JCS` is gone. rfc8785 needs Erlang/OTP 29.1 and Elixir 1.20.2 or later,
  so this library now does too; CI tests those versions beside the ones `.tool-versions`
  pins, and no longer tests OTP 27 or 28.
- The reader follows the parsing rules as truestamp-verification now states them. J5
  refuses a number whose nearest binary64 value is -0, such as `-0`, `-0.0` or `-1e-400`,
  since JCS writes -0 as `0` (RFC 8785, erratum 7920); it was read as 0. J3 refuses a
  string, member names included, that holds one of the 66 noncharacters, written as itself
  or escaped, with the new sub_reason `noncharacter`, since JCS is defined only over I-JSON
  (RFC 7493), which excludes them; they were accepted, and rfc8785 refuses to write them.
- CONSTRUCTIONS_ACCEPTED holds a third text, 032062ae, now the current one: its `checks`
  row says a Merkle walk starts from a computed hash and walks with the carried leaf index,
  tree size and path. The drand text, cc0cc252, becomes an earlier text and stays accepted
  beside the genesis text, c0d70826. Follows truestamp-verification at
  ee445d5c3be5abad8563e31f5ad16eb4df6948be and passes its 580 cases (485 offline, 95
  online), among them the 24 new sameness cases of the drand text, which cover every sound
  proof, drand ones included. The 3.8 size test now reads the octets reference mode saves
  from section 7.3 instead of naming them.
- A proof issued under the genesis constructions text, c0d70826, carried in full or by
  reference, verifies again; since truestamp-verification 4ae4d527 every such proof failed
  `construction_mismatch`. CONSTRUCTIONS_ACCEPTED is still compiled from every file under
  `spec/constructions/`, which now holds that text again beside the current one, cc0cc252.
  The tests check section 7.3 as it now reads: the prefixed hashes of every text against the
  registry, the rows of the current text alone, and each earlier text 7.3 names. Follows
  truestamp-verification at 9a3fb66e26edba83fbd0d74c964d46a10946288e and passes its 556
  cases (461 offline, 95 online), the 16 new sameness cases of the genesis text among them.
- drand, the League of Entropy's beacon, is an entropy source (`Truestamp.Verify.Chains.Drand`),
  checked by the signature method of SPEC.md section 6.5, which this library names in its
  claim of conformance (`Conformance.drand_method/0`): at DERIVE, offline and online alike,
  each drand object's `signature` is checked by DrandVerify (`Truestamp.Verify.DrandVerify`,
  over drand-ex's BLS12-381 check) under the public key of the chain the run's drand entropy
  pin names, failing `drand_signature_invalid` with the step that refused it. A round that
  verifies gives its round time as a candidate for the submitted-after edge, with the basis
  `drand_round_signed`, so an offline run can draw that edge. SOURCES makes no drand read and
  gives a drand object no row, and step 0 needs no drand source. The drand pins of
  `spec/drand-chains.json` pass the load checks of section 6.5 when they compile
  (`Truestamp.Verify.Spec.DrandChains`). The conformance runner compares each case with
  `expected`, never `expected_read`, and compares the edges of an offline case whose proof
  carries a drand object. drand-ex is a new runtime dependency, a GitHub dependency whose NIF
  builds from source, so compiling this library needs Rust 1.85 or later and a C compiler.
- `Conformance.output_options/2` takes the vectors directory, to read whether a case's proof
  carries a drand object, and its option `online?` is now `edges?`;
  `Steps.Derive.checks/4` takes the run's entropy pins; `Edge` has `signed_by`, and an edge
  that rests on no read has a nil `source` and `fetched_at` and no `sources`.
- Follows truestamp-verification at 4ae4d5279421f6c0f2c5ff7f17312660d3e5b146, and passes its
  540 cases (445 offline, 95 online), each compared with `expected`: `@verification_ref`,
  `priv/spec/`, `priv/spec.source` and the walkthrough's vectors move to that commit.
- The first version: every check of the Truestamp proof specification, offline and online,
  passing every conformance case of truestamp-verification at the pinned commit.
- `livebooks/walkthrough.livemd`, with a **Run in Livebook** button in the README: the
  library and the vectors are each installed at a pinned commit, so it runs in any Livebook.
- Rows and bare rejections keep their message's id and assigns, so a stored one renders
  again through another message module (`Row.render/2`, `Rejection.render/2`); a
  `configuration_error` names the check of step 0 that failed, with its chain and network.
- A message module that faults, and a fault at VERDICT or while the report is written, give
  the documented fault outcome, never a raise; the public chain rules never raise on a value
  SHAPE would refuse; step 0's identity reads run at once.
- The Bitcoin evidence checks fail the OP_RETURN check of an entry with no epoch record
  (the message `bitcoin_no_epoch_record`); a message module's text that is not UTF-8 is a
  fault; `apply_expected_hash/2` on a report whose own EXPECTED_HASH faulted makes the step
  again.
- One commitment entry, `genesis.bitcoin` object or entropy object can be judged outside a
  run with the run's own read rules: `Online.Rule.new/2` takes a reader and its `:source`,
  `:network`, `:part`, `:top_level?` and `:deadline`, and `Online.Rule.confirm_identity/2`
  makes step 0's identity read for one source, its network one the specification names for
  the chain; `Online.Rule.unconfirmed/1` gives the outcome a run gives an entry against a
  source left unconfirmed. Their docs name the offline checks a run makes first.
- A cached best-chain Bitcoin block at a height stands when its meta's `tip_height` is at
  least that height plus BITCOIN_FINALITY, as SPEC.md 10.4 allows; one with no tip, or a
  shorter one, is refused.
- Follows truestamp-verification at 2aeabe4dde6c3ac2e5f898057ef35ccc34de4a6e, and passes its
  484 cases (395 offline, 89 online): `@verification_ref`, `priv/spec/`, `priv/spec.source`
  and the walkthrough's vectors move to that commit. The compiled pin holds Truestamp's
  production key, 77e51f02, so offline under `prod` a sound production proof that key signed
  is `:internally_consistent`, attributed to `"truestamp"`, and a proof that carries any
  other key fails KEY_BINDING with `key_binding_failed`. A keyring file or configured
  keyring that holds a non-production key, the staging key 0df0ebbb among them, is refused
  under `prod` (`configuration_error`, the load check `:nonproduction_key`); read online,
  such a keyring is a failed read, and KEY_BINDING fails with `keyring_unavailable`.
  `Conformance.output/2` gives a report's code where a case's expected output gives one
  (`Conformance.output_options/1`), and `Conformance.compare/3` compares it. The docs follow
  its text: a `txoutproof`'s walk reaches every flag octet, the bits after the last one used
  zero; an answer is judged on the fields its rule reads at that point; a conformance case
  names no keyring origin; an outcome that ends `skip source_unreachable` is settled by its
  last read, and a read that gave no answer is stamped with the time it was tried; an edge's
  k-th source is that of its row's k-th passing outcome.
- plug_crypto, which only the tests use (through plug), moves from 2.2.0 to 2.2.1 for a
  security advisory (EEF-CVE-2026-105963).
- `Readers.Replay` names a network's one source `:replay`, an atom no source name can
  spell, so a source a case names `"replay"` reads only the records that name it.
- `Readers.HTTP.new/1` takes NIST's one source with any number of options, and still
  refuses two NIST sources.
- Esplora's and Bitcoin Core's best-chain block at a height whose second call gives no
  usable answer or not found is found with the first call's hash alone, as SPEC.md 10.4
  says, and with that call's meta; an answer that breaks J2 to J6 in any member, a
  `difficulty` of 2^53 or more among them, is no usable answer.
- A row's `cached` is false, never null, for an outcome or a read with no answer, and its
  `fetched_at` the time the read was tried, by the verifier's clock; an outcome with no
  candidate is settled by the last read made, whatever it answered, and by the identity
  read only for a source asked nothing else. An unreachable reason is an ASCII128 that says
  why, such as `HTTP 503`, never an Elixir term, in each read and in each identity note.
- A read the rule judges to give no usable answer is written as one, as SPEC.md 10.4 says:
  a found answer that lacks a field the read uses, which leaves its outcome `skip
  source_unreachable`, and an identity answer not found or with no identity in its form,
  are `cached` false with the time they were tried, by the verifier's clock, never their
  reader's meta.
- A run keeps no unreachable answer, as SPEC.md 10.4 says: a later row that needs the same
  read reads again, and uses that answer.
- The engine marks each read that gave no usable answer as its rule judges it:
  `Online.Rule.read/3` marks every unreachable answer, and a rule marks a found answer that
  lacks a field the read uses with the new `Online.Rule.unusable/2`, which ends `skip
  source_unreachable`; `Online.Rule.Outcome` lists the marked reads in `unusable`. A row
  writes exactly those reads `cached` false with the time they were tried, whatever the
  outcome's code, and a run keeps none of their answers, so a later read of the same object
  reaches the reader again, as SPEC.md 10.4 says no cache keeps the answer.
- `Readers.Replay` counts as a source only a named source whose identity read the file
  holds.
