# Changelog

All notable changes to this project will be documented in this file. See [standard-version](https://github.com/conventional-changelog/standard-version) for commit guidelines.

## [0.25.0](https://github.com/tari-project/tari-crypto/compare/v0.24.1...v0.25.0) (2026-12-09)

### Breaking

* `tari_utilities` is updated to 0.11 and re-exported, so its breaking changes reach downstream crates ([#255](https://github.com/tari-project/tari-crypto/issues/255)): `Hex::to_hex` on key types (and `hex::to_hex`) returns `Result<String, HexError>`; hex decoding rejects `+`/`-` signs and any non-hex character; `MessageFormat::from_binary`/`from_json` reject trailing data, and `from_binary`/`from_base64` reject input over 4 MiB. Migration: handle the `Result`, or use `to_hex_trimmed` for display.
* `DomainSeparatedHasher` no longer implements `digest::FixedOutput`. Migration: replace `finalize_fixed` with `Digest::finalize` or the inherent `finalize()`, and `FixedOutput::finalize_into` with `Digest::finalize_into`; outputs are identical. The `Digest` impl requires the inner digest to be `Digest + FixedOutputReset` rather than just `FixedOutput`, so generic code bounded on `D: FixedOutput` must bound on `D: Digest + FixedOutputReset` instead (RustCrypto digests such as `Blake2b` satisfy it).
* `DomainSeparatedHasher` no longer implements `digest::Update`, whose `update` fed raw bytes to the inner digest with no length prefix. Migration: there is no output-compatible replacement on the hasher. `Digest::update` and the inherent `update` length-prefix the data, so switching to them changes every resulting hash, which is a consensus change wherever those hashes are stored or verified. Callers that must reproduce the old outputs need to add the domain tag to the inner digest with `DomainSeparation::add_domain_separation_tag` and feed it the raw bytes themselves.
* `DomainSeparatedHasher`'s `Default` impl now requires `D: Digest, M: DomainSeparation` instead of `D: Default, M: Default`, and is equal to `new()`: its output is now domain tagged. Likewise a hasher reused after `finalize_into_reset` now starts from the domain tag instead of an empty digest. Migration: hashes previously produced via `Default` or after `finalize_into_reset` were untagged; re-derive any stored ones, and use `new()` explicitly where you construct hashers.
* The inherent `DomainSeparatedHasher::finalize_into_reset` now requires `D: Digest + FixedOutputReset`. Migration: none for digests from the RustCrypto crates, which all implement `Digest`.
* `SchnorrSignature` `Add` impls now require the same domain type `H` on both operands and return `SchnorrSignature<P, K, H>`. Migration: add signatures of the same domain; annotate the result with that domain instead of the default one.
* `SchnorrSignature::{verify_challenge_scalar, verify_raw_uniform, verify_raw_canonical, verify}` return `false`, and `SchnorrSignature::{sign_raw_uniform, sign_raw_canonical}` return `InvalidChallenge`, for a zero challenge. Migration: none for hashed challenges (probability 2^-252); callers passing raw challenges must not pass zero.
* `CommitmentSignature::{sign, verify, verify_challenge}` reject a zero challenge (`InvalidChallenge` / `false`). Migration: as above.
* `DiffieHellmanSharedSecret::new` returns `Result<_, DiffieHellmanError>` and rejects an identity public key or shared secret. Migration: handle the error, e.g. treat it as an invalid peer key.
* `DiffieHellmanSharedSecret::from_canonical_bytes` returns `DiffieHellmanError` instead of `ByteArrayError` and rejects the identity encoding. Migration: match `DiffieHellmanError::ByteArray { source }` for the previous error.
* `CompressedKey::new` returns `Result<_, ByteArrayError>` and requires exactly 32 bytes. Migration: handle the error, or use `CompressedKey::new_from_pk` when you hold a public key.
* `PedersenCommitmentFactory::new` returns `Result<_, CommitmentError>` and rejects `G == H` or identity generators. Migration: handle the error; `PedersenCommitmentFactory::default()` is unchanged.
* `CommitmentSignatureError` has a new `InvalidOpening` variant, returned by `CommitmentSignature::sign_message{,_with_nonces}` when the secrets do not open the given commitment. Migration: add a match arm where `CommitmentSignatureError` is matched exhaustively.
* `CommitmentError` has a new `InvalidGenerators { reason }` variant. Migration: add a match arm where `CommitmentError` is matched exhaustively.
* `DeterministicRandomizer::next_bounded_u64(0)` returns `Err` instead of panicking. Migration: none unless you relied on the panic.

### Fixed / Added

* The inherent `DomainSeparatedHasher::finalize_into_reset` re-adds the domain tag after reset (the `Digest` trait's `finalize_into_reset` is fixed the same way but cannot be called, as the hasher does not implement `FixedOutputReset`), and `Default` is implemented manually as `new()`, so both are domain tagged (see Breaking). Outputs of `new`, `new_with_label`, the inherent `update`/`chain`/`finalize`/`digest` and the `Digest` impl are unchanged.
* Debug builds assert that a hash domain neither contains a `.v<digits>.` segment nor ends with `.v<digits>`, the patterns that make the tag encoding ambiguous. Labels are not restricted.
* `CommitmentSignature::{sign_message, sign_message_with_nonces, verify_message, challenge_scalar, construct_domain_separated_challenge}` bind the public nonce, commitment and message under the new `com.tari.commitment_signature` domain (`CommitmentSigChallenge`). `sign_message{,_with_nonces}` check that the secrets open the commitment. The domain is fixed, so callers include their own context in the message or build a per-application challenge.
* Batch Schnorr verification rejects a zero challenge, matching single verification.
* `Mac` implements constant-time `ConstantTimeEq` and `PartialEq`, and gains `Mac::verify(&[u8])`.
* `DomainSeparatedHash` implements `Zeroize`. Zeroized on drop: the output hash that `DerivedKeyDomain::generate` reduces into the key (not the digest's internal state), the byte buffer `RistrettoSecretKey::from_canonical_bytes` owns (best effort: curve25519-dalek's `Scalar::from_canonical_bytes` takes the array by value, so that argument copy is not wiped), and the scalar vectors in the Bulletproofs+ mask conversions that are not handed to upstream by value.
* `CompressedKey::zeroize` also drops the cached decompressed point.
* `CompressedKey` formatting can no longer panic; docs on `CompressedKey` and `CompressedCommitment` state that point validation is lazy.
* `RangeProofService::verify` logs failures from untrusted proofs at debug level instead of error.
* Documented the RNG requirement of `CommitmentAndPublicKeySignature::verify` and `verify_batch_with_rng`, and the empty-batch behaviour of batch verification.
* `scripts/file_license_check.sh` uses `mktemp` instead of a fixed `/tmp` path.
* CI hardening: read-only workflow tokens, `persist-credentials: false`, SHA-pinned actions, version-pinned tool installs, `rustsec/audit-check` on PRs, and a new `supply-chain` job running `cargo deny check` and `cargo vet --locked`.
* `deny.toml` migrated to the cargo-deny 0.20 schema; cargo-vet exemptions regenerated, and `tari_crypto` itself is treated as first-party so release version bumps need no exemption.
* `Cargo.lock` is committed and CI builds use `--locked`.
* Dependabot updates GitHub Actions and Cargo dependencies weekly.
* `upper_bound_commitment` / `upper_bound_witness` helpers in `ristretto::bulletproofs_plus` to prove `v <= u64::MAX` alongside a non-zero minimum value promise ([GHSA-ff77-75hv-4fq9](https://github.com/tari-project/tari-crypto/security/advisories/GHSA-ff77-75hv-4fq9)). Upgrading does not by itself enforce `v <= u64::MAX`: consumers must derive `C_upper` themselves with `upper_bound_commitment` and require the extra statement, which is a consensus-rule change for them.
* Range-proof docs corrected: a proof with minimum value promise `M` attests to `[M; M + 2^64 - 1]`, not `[M; 2^64 - 1]` ([GHSA-ff77-75hv-4fq9](https://github.com/tari-project/tari-crypto/security/advisories/GHSA-ff77-75hv-4fq9)).
* `tari_bulletproofs_plus` bumped to 0.5.4, which validates folding rounds before transcript work and caps the round count at deserialization (the set of proofs that verify is unchanged).

### Dependencies

* `tari_utilities` 0.10 → 0.11 ([#255](https://github.com/tari-project/tari-crypto/issues/255))
* `tari_bulletproofs_plus` 0.5.3 → 0.5.4 ([#271](https://github.com/tari-project/tari-crypto/issues/271))
* `curve25519-dalek` now requires 5.1.0 (RUSTSEC-2026-0620) ([#273](https://github.com/tari-project/tari-crypto/issues/273))
* `snafu` 0.7 → 0.9 ([#267](https://github.com/tari-project/tari-crypto/issues/267))
* Dev-dependencies: `criterion` 0.8 ([#266](https://github.com/tari-project/tari-crypto/issues/266)), `sha2` 0.11.3 ([#268](https://github.com/tari-project/tari-crypto/issues/268), [#273](https://github.com/tari-project/tari-crypto/issues/273)); unused `bincode` removed ([#265](https://github.com/tari-project/tari-crypto/issues/265))
* Lockfile updated for RustSec advisories in `serde_json` and `curve25519-dalek` ([#272](https://github.com/tari-project/tari-crypto/issues/272))

### [0.24.1](https://github.com/tari-project/tari-crypto/compare/v0.24.0...v0.24.1) (2026-10-21)

### Features

* adds integer to secret key conversions ([#247](https://github.com/tari-project/tari-crypto/issues/247)) ([5cab0cb](https://github.com/tari-project/tari-crypto/commit/5cab0cb3fbb77fa03cec7556108c0b26f47a4a74))
* add CompressedKey::from_canonical_bytes_validated ([#253](https://github.com/tari-project/tari-crypto/issues/253)) ([fc16642](https://github.com/tari-project/tari-crypto/commit/fc16642be44d129d69d20db83dc0092e12b3abfb))

## [0.24.0](https://github.com/tari-project/tari-crypto/compare/v0.23.4...v0.24.0) (2026-10-02)


### ⚠ BREAKING CHANGES

* return errors instead of Ok(false) from mask and opening checks (#251)

### Bug Fixes

* return errors instead of Ok(false) from mask and opening checks ([#251](https://github.com/tari-project/tari-crypto/issues/251)) ([c2a8b89](https://github.com/tari-project/tari-crypto/commit/c2a8b897478c1caa7b70546ec4334c29d3710f7f))

### [0.23.4](https://github.com/tari-project/tari-crypto/compare/v0.23.3...v0.23.4) (2026-09-24)

### Features

* vartime batch Schnorr verification ([#249](https://github.com/tari-project/tari-crypto/issues/249))

### [0.23.3](https://github.com/tari-project/tari-crypto/compare/v0.23.2...v0.23.3) (2026-09-07)

## [0.22.0](https://github.com/tari-project/tari-crypto/compare/v0.21.0...v0.22.0) (2025-01-28)


### ⚠ BREAKING CHANGES

* compressed keys (#239)
* remove onecell (#238)

### Features

* compressed keys ([#239](https://github.com/tari-project/tari-crypto/issues/239)) ([697d61f](https://github.com/tari-project/tari-crypto/commit/697d61f794306acb56778b2b0aa0e93795fdbcf3))
* remove onecell ([#238](https://github.com/tari-project/tari-crypto/issues/238)) ([0458d45](https://github.com/tari-project/tari-crypto/commit/0458d451a2924977307632ddbda7959aecf71ec4))

## [0.21.0](https://github.com/tari-project/tari-crypto/compare/v0.20.3...v0.21.0) (2024-10-10)


### Features

* use constant-time equality checking for DHKE ([#232](https://github.com/tari-project/tari-crypto/issues/232)) ([2a1715a](https://github.com/tari-project/tari-crypto/commit/2a1715a588953b2d21030f4019bf5565272a51d8))
* upgrade dependencies tari utilities to 0.8 and borsh to 1.5

### [0.20.3](https://github.com/tari-project/tari-crypto/compare/v0.20.1...v0.20.3) (2024-07-02)


### Features

* Include Add CAPK and Schnorr signatures together

### [0.20.2](https://github.com/tari-project/tari-crypto/compare/v0.20.1...v0.20.2) (2024-06-28)


### Features

* Adds public constructor for DHKE


### [0.20.1](https://github.com/tari-project/tari-crypto/compare/v0.20.0...v0.20.1) (2024-05-09)


### Features

* add constant-time trait bounds ([#219](https://github.com/tari-project/tari-crypto/issues/219)) ([a6cef07](https://github.com/tari-project/tari-crypto/commit/a6cef074ad874eddd8d018da1475df14fd5220c1)), closes [/github.com/dalek-cryptography/curve25519-dalek/blob/ba737a379071191158bacfa6d138f6249b12fc09/curve25519-dalek/src/scalar.rs#L296-L300](https://github.com/tari-project//github.com/dalek-cryptography/curve25519-dalek/blob/ba737a379071191158bacfa6d138f6249b12fc09/curve25519-dalek/src/scalar.rs/issues/L296-L300) [/github.com/dalek-cryptography/curve25519-dalek/blob/ba737a379071191158bacfa6d138f6249b12fc09/curve25519-dalek/src/ristretto.rs#L822-L826](https://github.com/tari-project//github.com/dalek-cryptography/curve25519-dalek/blob/ba737a379071191158bacfa6d138f6249b12fc09/curve25519-dalek/src/ristretto.rs/issues/L822-L826) [#139](https://github.com/tari-project/tari-crypto/issues/139)
* Upgrade dalek dependency

### Bug Fixes

* reject identity keys and commitments in signatures ([#217](https://github.com/tari-project/tari-crypto/issues/217)) ([e755b26](https://github.com/tari-project/tari-crypto/commit/e755b26d4da6cef8eb00023a1fdcc923fc71870f))

## [0.20.0](https://github.com/tari-project/tari-crypto/compare/v0.19.0...v0.20.0) (2023-12-06)

### Features
* Upgrade borsh to 1.2 official
* Add std feature flag to add std support.



## [0.19.0](https://github.com/tari-project/tari-crypto/compare/v0.18.0...v0.19.0) (2023-11-02)


### ⚠ BREAKING CHANGES

* Changes the commitment and secret key APIs.
* This changes the way that scalars are produced from
byte arrays, modifies the `SecretKey` trait and corresponding
`RistrettoSecretKey` implementation, and updates the Schnorr signature
API.

### Features

* differentiate scalar parsing from byte arrays ([#194](https://github.com/tari-project/tari-crypto/issues/194)) ([f9b6cb8](https://github.com/tari-project/tari-crypto/commit/f9b6cb8f7a7c6a41373b935ac8293331422f2266)), closes [/github.com/tari-project/tari-crypto/blob/053119f2110aaf3089c7b9df96f50b8cc8d3217a/src/ristretto/ristretto_keys.rs#L90-L100](https://github.com/tari-project//github.com/tari-project/tari-crypto/blob/053119f2110aaf3089c7b9df96f50b8cc8d3217a/src/ristretto/ristretto_keys.rs/issues/L90-L100) [#189](https://github.com/tari-project/tari-crypto/issues/189)
* simplify zeroizing and add test to DHKE ([#197](https://github.com/tari-project/tari-crypto/issues/197)) ([1e6f603](https://github.com/tari-project/tari-crypto/commit/1e6f60319d483bb504bead04c4f8e37a6734b770)), closes [#196](https://github.com/tari-project/tari-crypto/issues/196)


### Bug Fixes

* improve zeroizing support ([#209](https://github.com/tari-project/tari-crypto/issues/209)) ([ff1c393](https://github.com/tari-project/tari-crypto/commit/ff1c39363218d65711f62ddcdee58ce1c9001460)), closes [#204](https://github.com/tari-project/tari-crypto/issues/204)

## [0.18.0](https://github.com/tari-project/tari-crypto/compare/v0.17.0...v0.18.0) (2023-08-10)


### ⚠ BREAKING CHANGES

* enable no_std support for tari_crypto (#191)
* move the WASM and FFI builds to seperate Repos (#193)

### Features

* enable no_std support for tari_crypto ([#191](https://github.com/tari-project/tari-crypto/issues/191)) ([a0e9765](https://github.com/tari-project/tari-crypto/commit/a0e9765d2b96a3f8c3bdb5c3c80ff3afd26ce97b))
* fix new_generator ([#192](https://github.com/tari-project/tari-crypto/issues/192)) ([0d463b0](https://github.com/tari-project/tari-crypto/commit/0d463b064e6e41c1c0d1ff2064afa0b3f7f6bac9))
* move the WASM and FFI builds to seperate Repos ([#193](https://github.com/tari-project/tari-crypto/issues/193)) ([053119f](https://github.com/tari-project/tari-crypto/commit/053119f2110aaf3089c7b9df96f50b8cc8d3217a))
* remove unused dalek rangeproof ([#184](https://github.com/tari-project/tari-crypto/issues/184)) ([d21cd37](https://github.com/tari-project/tari-crypto/commit/d21cd377616776743b6e33552000cfc9fc06c0bd))
* update dependancies ([#185](https://github.com/tari-project/tari-crypto/issues/185)) ([4c2424f](https://github.com/tari-project/tari-crypto/commit/4c2424f2f0426f9ad4a55a9ed35ecd29fe87e0c7))
* zeroize temporary scalar byte array ([#188](https://github.com/tari-project/tari-crypto/issues/188)) ([2147522](https://github.com/tari-project/tari-crypto/commit/2147522916cc5649ad6c96bcd3a66af439dddaf2))

## [0.17.0](https://github.com/tari-project/tari-crypto/compare/v0.16.12...v0.17.0) (2023-06-13)


### ⚠ BREAKING CHANGES

* expose secret key length as a constant (#181)

### Features

* expose secret key length as a constant ([#181](https://github.com/tari-project/tari-crypto/issues/181)) ([90ad63d](https://github.com/tari-project/tari-crypto/commit/90ad63d0517e2513644cfca2df5a93b7e93d6667))

### [0.16.12](https://github.com/tari-project/tari-crypto/compare/v0.16.11...v0.16.12) (2023-04-13)


### Features

* `RistrettoSecretKey` inversion ([#173](https://github.com/tari-project/tari-crypto/issues/173)) ([9b990a3](https://github.com/tari-project/tari-crypto/commit/9b990a32a7195b3410665cc1969d90ca5960dbee))

### [0.16.9](https://github.com/tari-project/tari-crypto/compare/v0.16.8...v0.16.9) (2023-04-03)


### Features

* require secret keys to be zeroized on drop ([#171](https://github.com/tari-project/tari-crypto/issues/171)) ([a8b9479](https://github.com/tari-project/tari-crypto/commit/a8b947986c59b6566a0832a936c1f6573a462384)), closes [#147](https://github.com/tari-project/tari-crypto/issues/147)

### [0.16.8](https://github.com/tari-project/tari-crypto/compare/v0.16.7...v0.16.8) (2023-03-09)


### Features

* add partialeq and eq trait derivation to domain separated hasher ([#169](https://github.com/tari-project/tari-crypto/issues/169)) ([00f5975](https://github.com/tari-project/tari-crypto/commit/00f59758b10d1e618711252dbeae8d6bf1ce40b1))

### [0.16.7](https://github.com/tari-project/tari-crypto/compare/v0.16.6...v0.16.7) (2023-03-08)


### Features

* add missing methods to Commitment signature ([#167](https://github.com/tari-project/tari-crypto/issues/167)) ([e43fb45](https://github.com/tari-project/tari-crypto/commit/e43fb45d7f291f5fa3bc3215926d511875cba44d))
* qual of life improvements for pubkey display ([#164](https://github.com/tari-project/tari-crypto/issues/164)) ([1a71aff](https://github.com/tari-project/tari-crypto/commit/1a71affea781fee5bce45818b19a5e3ea796be43)), closes [#68](https://github.com/tari-project/tari-crypto/issues/68)


### Bug Fixes

* source coverage workflow ([#165](https://github.com/tari-project/tari-crypto/issues/165)) ([b075db3](https://github.com/tari-project/tari-crypto/commit/b075db359eb7294abc089529ad094430fa60d6b2))
* typo in docstring ([#166](https://github.com/tari-project/tari-crypto/issues/166)) ([1998432](https://github.com/tari-project/tari-crypto/commit/19984322e5e9736dc48cd83700be62f7f0e3567e))

### [0.16.6](https://github.com/tari-project/tari-crypto/compare/v0.16.5...v0.16.6) (2023-01-04)


### Features

* deterministic pseudorandom operations ([#140](https://github.com/tari-project/tari-crypto/issues/140)) ([306cf1b](https://github.com/tari-project/tari-crypto/commit/306cf1be8fa12f95cb3ca2d7a8a6c77e47cf3feb))
* use pre-computation tables for extended commitment factory with extension degree = 1 ([#158](https://github.com/tari-project/tari-crypto/issues/158)) ([0d816e4](https://github.com/tari-project/tari-crypto/commit/0d816e4a3522e3b4ea1cae43616fb168e2364000))


### Bug Fixes

* make schnorr sig impls more general ([#155](https://github.com/tari-project/tari-crypto/issues/155)) ([656fe7a](https://github.com/tari-project/tari-crypto/commit/656fe7a3ac77f3b9bf0f8178cc6a1481099336bc))
* use updated range proof API ([#160](https://github.com/tari-project/tari-crypto/issues/160)) ([be0a491](https://github.com/tari-project/tari-crypto/commit/be0a491e719c89ff025fe96673efb480d19452f8))

### [0.16.5](https://github.com/tari-project/tari-crypto/compare/v0.16.4...v0.16.5) (2022-11-24)


### Features

* relax zeroize ([#157](https://github.com/tari-project/tari-crypto/issues/157)) ([270f568](https://github.com/tari-project/tari-crypto/commit/270f5681ee29de303e11ffd5d5c05b1cb1c8407e))

### [0.16.4](https://github.com/tari-project/tari-crypto/compare/v0.16.3...v0.16.4) (2022-11-24)


### Bug Fixes

* serialization of RistrettoSecretKey ([#156](https://github.com/tari-project/tari-crypto/issues/156)) ([a51d55f](https://github.com/tari-project/tari-crypto/commit/a51d55f71651a014dd6cd8a7722a85da6c6b3ae2))

### [0.16.3](https://github.com/tari-project/tari-crypto/compare/v0.16.2...v0.16.3) (2022-11-23)


### Features

* add Borsh ([#150](https://github.com/tari-project/tari-crypto/issues/150)) ([4a4b633](https://github.com/tari-project/tari-crypto/commit/4a4b633699124b17dfb9163c125db7c403d58404))


### Bug Fixes

* remove 2 unnecessary allocations in batch_mul ([#154](https://github.com/tari-project/tari-crypto/issues/154)) ([ea33445](https://github.com/tari-project/tari-crypto/commit/ea3344585b28f5b5449d90b718f1c64929768937))

### [0.16.2](https://github.com/tari-project/tari-crypto/compare/v0.16.1...v0.16.2) (2022-11-21)


### Features

* update tari_utilities and tests ([#152](https://github.com/tari-project/tari-crypto/issues/152)) ([c61cd00](https://github.com/tari-project/tari-crypto/commit/c61cd0049b91505664e79fe0f5db34c0babbec8a))

### [0.16.1](https://github.com/tari-project/tari-crypto/compare/v0.16.0...v0.16.1) (2022-11-17)

## [0.16.0](https://github.com/tari-project/tari-crypto/compare/v0.15.7...v0.16.0) (2022-11-14)


### ⚠ BREAKING CHANGES

* improve signature api  (#145)

### Features

* functionality to work with `Hidden` types ([#148](https://github.com/tari-project/tari-crypto/issues/148)) ([086d164](https://github.com/tari-project/tari-crypto/commit/086d164d792b471bc13b88e1d577fd5c32ed4d45))
* improve signature api  ([#145](https://github.com/tari-project/tari-crypto/issues/145)) ([27a9472](https://github.com/tari-project/tari-crypto/commit/27a947295fbb69db9ac9d04818c122b697ca92da))


### Bug Fixes

* resolve wasm deprecation warnings ([#146](https://github.com/tari-project/tari-crypto/issues/146)) ([b65f1cd](https://github.com/tari-project/tari-crypto/commit/b65f1cda2087f87e883652283b183a2321b12d22))

### [0.15.7](https://github.com/tari-project/tari-crypto/compare/v0.15.6...v0.15.7) (2022-10-27)


### Features

* add `Zeroize` support to key types, and create new shared secret type ([#137](https://github.com/tari-project/tari-crypto/issues/137)) ([532ccc0](https://github.com/tari-project/tari-crypto/commit/532ccc0f583d601d7ba2bb7f98f9b7355f7f5c4f))
* add deepsource config ([c658619](https://github.com/tari-project/tari-crypto/commit/c658619558c6373f9423f80165c522c5e47d3e0c))
* add new commitment signature to use complete representation proof ([#131](https://github.com/tari-project/tari-crypto/issues/131)) ([e02fa0f](https://github.com/tari-project/tari-crypto/commit/e02fa0fbaf08b75332a32e6d326415d6e08478b5))
* use precomputation for default commitments ([#136](https://github.com/tari-project/tari-crypto/issues/136)) ([acdcee6](https://github.com/tari-project/tari-crypto/commit/acdcee6dc493b79277354f73815dd52f24c21def)), closes [#135](https://github.com/tari-project/tari-crypto/issues/135)


### Bug Fixes

* include wasm features only if required ([#134](https://github.com/tari-project/tari-crypto/issues/134)) ([8b77df3](https://github.com/tari-project/tari-crypto/commit/8b77df31060e243c57406ced43dcd711cddd5a0b))

### [0.15.6](https://github.com/tari-project/tari-crypto/compare/v0.15.5...v0.15.6) (2022-10-04)


### Features

* port dalek ([#132](https://github.com/tari-project/tari-crypto/issues/132)) ([0f99276](https://github.com/tari-project/tari-crypto/commit/0f9927634d0b6b8cb05cdb599a996a74cdd49bd4))

### [0.15.5](https://github.com/tari-project/tari-crypto/compare/v0.15.4...v0.15.5) (2022-08-29)


### Features

* **hashing:** eager implement common traits ([#129](https://github.com/tari-project/tari-crypto/issues/129)) ([3f72eb6](https://github.com/tari-project/tari-crypto/commit/3f72eb67bcd9ec2657bb6e2c204ca8ee77c2e1fe))


### Bug Fixes

* zeroize temp fields during serializing ([#126](https://github.com/tari-project/tari-crypto/issues/126)) ([e13c556](https://github.com/tari-project/tari-crypto/commit/e13c556155a7d018dc658d81bbf50d91d11e01c2))

### [0.15.4](https://github.com/tari-project/tari-crypto/compare/v0.15.3...v0.15.4) (2022-08-03)

* Removed trailing dot in domain tag if an empty label is provided to `DomainSeparatedHasher::new_with_label`



### [0.15.3](https://github.com/tari-project/tari-crypto/compare/v0.15.2...v0.15.3) (2022-07-28)


### Features

* synchronize the standard digest `new()` with `domain separated hasher::new()` ([#123](https://github.com/tari-project/tari-crypto/issues/123)) ([2f86219](https://github.com/tari-project/tari-crypto/commit/2f862195d8bf4d25ca30076bd66028461beb8627))

## [0.15.0](https://github.com/tari-project/tari-crypto/compare/v0.14.0...v0.15.0) (2022-07-04)


### ⚠ BREAKING CHANGES

BREAKING CHANGE: `Blake256` no longer re-exposed under the `common` mod and must be imported as `hash::blake2::Blake256`
BREAKING CHANGE: `avx2` and `simd` features have been removed. Use `simd_backend` instead
BREAKING CHANGE: `macros` mod is now private
BREAKING CHANGE: Various constants have been made private
BREAKING CHANGE: `DalekRangeProofService` moved from `ristretto::dalek_range_proof` to `ristretto`
BREAKING CHANGE: `ristretto_com_sig` and `ristretto_sig` mods have been made private. The structs and methods inside were already re-exposed under `ristretto`

### Features

* hashing api ([#106](https://github.com/tari-project/tari-crypto/issues/106)) ([fcb02af](https://github.com/tari-project/tari-crypto/commit/fcb02af03e68f0eacffd9db78cb786a0985bbc96))


### Bug Fixes

* remove unneeded pub uses ([#94](https://github.com/tari-project/tari-crypto/issues/94)) ([b81f1bb](https://github.com/tari-project/tari-crypto/commit/b81f1bbe72b217be379fcd8250ab403f06af741b))

## [0.14.0](https://github.com/tari-project/tari-crypto/compare/v0.13.2...v0.14.0) (2022-06-24)


### ⚠ BREAKING CHANGES

* - any project based on a specific commitment in `tari_crypto` needs to be updated, as a commitment for the same value and blinding factor will now yield a different commitment. This was a necessary change as as described below.


### Features

* change to nums constants ([#111](https://github.com/tari-project/tari-crypto/issues/111)) ([04d5d1e](https://github.com/tari-project/tari-crypto/commit/04d5d1e739c328f4b4ba2ea5088d217529deeacd))

### [0.13.3](https://github.com/tari-project/tari-crypto/compare/v0.13.2...v0.13.3) (2022-06-23)


### Features

* add bulletproof_plus to wasm ([#107](https://github.com/tari-project/tari-crypto/issues/107)) ([62cb98d](https://github.com/tari-project/tari-crypto/commit/62cb98d7e94e4324bf7077105ee3d517cc3a5254))
* add simple bulletproofs plus interface([#105](https://github.com/tari-project/tari-crypto/issues/105)) ([4f9500c](https://github.com/tari-project/tari-crypto/commit/4f9500c9bd3a346c4d045f79139961b6344c1968))

### [0.13.2](https://github.com/tari-project/tari-crypto/compare/v0.13.1...v0.13.2) (2022-06-15)


### Features

* add extended range proofs ([#102](https://github.com/tari-project/tari-crypto/issues/102)) ([b7f7761](https://github.com/tari-project/tari-crypto/commit/b7f77612d9903d70a0770e017a60288149ba6597))

### [0.13.1](https://github.com/tari-project/tari-crypto/compare/v0.13.0...v0.13.1) (2022-06-13)


### Features

* add extended ristretto commitment factory and pedersen generators ([#99](https://github.com/tari-project/tari-crypto/issues/99)) ([9a579f6](https://github.com/tari-project/tari-crypto/commit/9a579f6029c3ef3513887ef69dafe96152d073f3))

## [0.13.0](https://github.com/tari-project/tari-crypto/compare/v0.12.5...v0.13.0) (2022-04-29)


### ⚠ BREAKING CHANGES

* changes method signature of RistrettoComSig::sign to pass in references (#91)

### Bug Fixes

* clippy lints ([#93](https://github.com/tari-project/tari-crypto/issues/93)) ([fa0d728](https://github.com/tari-project/tari-crypto/commit/fa0d7286e941b06038a10de5adead415339d4603))
* adds clippy lints config and fix lints ([#91](https://github.com/tari-project/tari-crypto/issues/91)) ([5de3d45](https://github.com/tari-project/tari-crypto/commit/5de3d45661386d5c6af9ebbc2c5af9fe62fca1ed))

### [0.12.2](https://github.com/tari-project/tari-crypto/compare/v0.12.1...v0.12.2) (2022-03-25)

### Bug Fixes

- lock bulletproof repo to correct version ([4650715](https://github.com/tari-project/tari-crypto/commit/465071528e26f0913f19d4297f3c05b0b4f21e41))

### [0.12.1](https://github.com/tari-project/tari-crypto/compare/v0.12.0...v0.12.1) (2022-03-14)

### Features

- allow custom hash parameters to be specified ([#84](https://github.com/tari-project/tari-crypto/issues/84)) ([5b412d0](https://github.com/tari-project/tari-crypto/commit/5b412d04ebc9a0bb0149a7dbf5ebf3c6116261c3))

### Bug Fixes

- **ci:** fix invalid env syntax ([#79](https://github.com/tari-project/tari-crypto/issues/79)) ([053e64e](https://github.com/tari-project/tari-crypto/commit/053e64ea1eea16c582df8b506d024326e075b876))
- code coverage only works on nightly ([#78](https://github.com/tari-project/tari-crypto/issues/78)) ([a3ceaa9](https://github.com/tari-project/tari-crypto/commit/a3ceaa9a72debf7428cce2618fe6828ad66ff0b9))
- ensure ExecutionStack cannot exceed MAX_STACK_SIZE ([#65](https://github.com/tari-project/tari-crypto/issues/65)) ([1b74d94](https://github.com/tari-project/tari-crypto/commit/1b74d944218587dd0fa60bc75db2eca1d5d7057d))

### [0.11.0](https://github.com/tari-project/tari-crypto/compare/v0.10.0...v0.11.0) (2021-09-06)

### General

- All dependencies to use the digest 0.9 traits and APIs.

Clients of this generally only need to update the `result` method to
`finalize`; and obviously make use of the v0.9 `digest::Digest` trait
where necessary.

As a result, the deprecated k12, sha3 and Blake3 objects have been removed.
Methods and functins that need a hasher are all generic over `Digest`.

We retain the convenience wrapper over `VarBlake2B` to produce 256 bit
hashes and implement the necessary sub-traits to support `digest::Digest`.

### Bug Fixes

- remove extra compress call during pubkey::deserialize ([#56](https://github.com/tari-project/tari-crypto/issues/56)) ([8864b5a2](https://github.com/tari-project/tari-crypto/commit/8864b5a20bd55c8e075be67b132daebe22762e0c))

### [0.10.0](https://github.com/tari-project/tari-crypto/compare/v0.2.0...v0.10.0) (2021-07-05)

- Support stable rust

Updated dependencies such that Rust stable 1.53 is now supported.
The optimised avx_2 option will NOT rust on stable because there's
still an unstable feature on subtle-ng. BUT this feature is actually
for doc generation and has been removed from Rust. As soon as subtle-ng
merges https://github.com/dalek-cryptography/subtle/pull/85, avx2 will
probably be supported on stable as well.

### [0.2.0](https://github.com/tari-project/tari-crypto/compare/v0.2.0) (2020-02-07)

### General

- WASM and crate version now match. Eliminate that confusion.

### WASM module

- Breaking change: `KeyRing.sign` doesn't take a nonce any more. It's not needed, and why risk someone re-using it?
- New method: `key_utils.sign` to sign keys not in the key ring
- New module: Commitments
