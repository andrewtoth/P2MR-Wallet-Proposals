```
  BIP: ?
  Title: Multi-Scheme Key Derivation
  Authors: TODO
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0 OR MIT
```

## Abstract

This document standardizes key derivation for multiple signature algorithms from a single seed. Each signature algorithm derives its own hierarchical deterministic tree, from the seed with a domain separated tag.

Key derivation generalizes the parts specific to a signature algorithm, so each algorithm defines those parts in its own document.

## Background

[BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki) defines a hierarchy of keys belonging to the secp256k1 group derived from a seed. Its public key derivation derives child public keys from a parent public key alone, which lets watch-only wallets (as well as other use cases) generate addresses without the private key.

Path standards built on BIP32 recommend tree layouts for each output type and/or application specific use case. [BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki) defines the purpose, coin type, account, change and index levels.
[BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [BIP84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) use that layout for nested SegWit, native SegWit and Taproot outputs.

Other standards use BIP32 style derivation on other signing algorithms and cryptographic constructions. [SLIP-10](https://github.com/satoshilabs/slips/blob/master/slip-0010.md) applies BIP32 to other elliptic curves (e.g. ed25519) and gives each curve its own master key by keying the master HMAC with a per-curve string. [SLIP-21](https://github.com/satoshilabs/slips/blob/master/slip-0021.md) derives uniform symmetric keys by label rather than by child key index.

Newer multi-scheme derivation constructions, such as [Project Eleven's](https://www.projecteleven.com/blog/generating-post-quantum-keypairs-from-a-single-24word-seed-phrase), only derive keys for cryptographic schemes that do not have keys that exceed 64 bytes (i.e. the output of HMAC-SHA512) and separate the signing algorithm keys past the BIP44 account level. This means an exported secp256k1 account key or master key may leak the secrets of unrelated signing algorithms.

Other signing algorithms may not be compatible with BIP32 out of the gate. Some algorithms may require additional key material than what HMAC-SHA512 can produce (e.g. P-521). Others do not support public key derivation (e.g. hash-based digital signature algorithms). And lastly, group operations specific to secp256k1 may impose security concerns if used in combination with other algorithms. Users may need to create multiple disjoint spending paths that use different signing algorithms or hybrid spending paths using different signing algorithms.

This document generalizes BIP32 to address these concerns.

## Design Rationale

- Wallets derive keys for new algorithms from their existing seed.
- Standardize how keys are to be expanded.
- Some signing algorithms MAY support unhardened derivation, while others do not under the same wallet setup.
- One output can combine a static key, reused across addresses, with keys derived fresh per address. Nothing in this document precludes either.
- Keys derived for distinct cryptographic schemes MUST be domain separated such that a leaked key for one scheme does not impact another scheme.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" are to be interpreted as described in RFC 2119.

As standard conversion functions, we assume:

### Notation

- ser32(i): serialize a 32-bit unsigned integer i as a 4-byte sequence, most significant byte first.
- Variables postfixed with *_par* are parent related key material.
- || denotes byte array concatenation.
- A string in double quotes denotes its UTF-8 encoding as a byte array.
- The function x[i:j], where x is a byte array and i, j ≥ 0, returns a (j - i)-byte array with a copy of the i-th byte (inclusive) to the j-th byte (exclusive) of x.
- The function *len(x)*, where *x* is a byte array, returns the length of *x* in bytes.

### Overview

Every signing algorithm derives its own master key from the same seed. Each master node is domain separated using a tag specific to the signing algorithm.

This document does not assume specific cryptographic schemes. Instead, it generalizes parts of BIP32 that are specific to secp256k1.

This construction diverges from BIP32 in the following ways:

- We remove the modular reduction step and any group arithmetic (functions [CKDpriv](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#private-parent-key--private-child-key) and [CKDpub](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#public-parent-key--public-child-key) in BIP32) and replace that with two generic combine steps.
- We use a [customizable extendable output function(cXOF)](#customizable-extendable-output-function-cxof) to stretch the output to the required length.
- We define a new extended key serialization and encoding.
- The chaincode is no longer required for hardened derivation.[^no-hardened-chain-code]
- Unhardened derivation is optionally defined.
- Master keys use a different domain seperation tag.[^master-domain-separation]

### Customizable Extendable Output Function (cXOF)

We utilize xSHA256 defined in BIP-??? as a customizable extendable-output function (cXOF).[^xsha256-not-hkdf]
Each kind of derivations step defines its own tag, depending on the derivation step.
Each tag starts with "MSKD/" and MUST be followed by something custom to the step.

#### InstantiateCXOF

Input:

- The tag string *tag*: string
- The input data *data*: a byte array. encoded differently depending on the derivation step (master, hardened, unhardened)
- The optional salt *salt*: a 32-byte array

The algorithm *InstantiateCXOF(tag, data, salt)* is defined as:

- If *salt* is given, let *data = salt || data*.
- Let *ctr = 0*.
- Return the xSHA256 instance *(tag, data, ctr)*.

#### Read

Input:

- The xSHA256 instance *cxof*: an instance returned by *InstantiateCXOF*
- The output length *n*: a non-negative integer

The algorithm *Read(cxof, n)* is defined as:

- Let *out* be the empty byte array.
- While *len(out) < n*:
  - Fail if *ctr ≥ 2<sup>32</sup>*.[^xsha256-upper-bound]
  - Let *out = out || hash<sub>tag</sub>(ser32(len(data)) || data || ser32(ctr))*.
  - Let *ctr = ctr + 1*.
- Return *out[0:n]*.

*Read* updates the counter of *cxof*, so each call starts at the next counter block. Output from previous calls MUST NOT be returned by subsequent calls.
Bytes of the last block beyond *n* are discarded and no later call returns them.[^xof-rejection-sampling]

### Master Key Generation

Every algorithm derives its master from the seed, with a distinct algorithm specific tag.[^master-domain-separation]

Input:

- The seed *S*: a byte array with *16 ≤ len(S) ≤ 64*, as in BIP32
- The algorithm identifier *alg_id*: a 32 bit integer

The algorithm *MasterKeyGen(S, alg_id)* is defined as:

- Let *n_key* be the *n_key* of the profile for *alg_id*.
- Let *tag = "master-derivation" || ser32(alg_id)*.
- Let *cxof = InstantiateCXOF(tag, S)*.
- Let *sk_m = ToKey(Read(cxof, n_key))*; fail if that fails.
- If the profile for *alg_id* has unhardened support, let *salt_m = Read(cxof, 32)* and return *(sk_m, salt_m)*.
- Return *sk_m*.

*sk_m* is the algorithm specific master secret key.

### Child Key Derivation

#### CKDprivHardenedOnly: Hardened Only Child Key Derivation

This function derives a child extended secret key from a parent extended secret key, for profiles without unhardened support.
Keys of these profiles have no salt.

Input:

- The algorithm identifier *alg_id*: 32 bit integer
- The parent secret key *sk_par*: a *len_sk*-byte array, defined by the profile
- The child index *i*: 32 bit integer

The algorithm *CKDprivHardenedOnly(sk_par, i, alg_id)* is defined as:

- Fail if the profile for *alg_id* has unhardened support.
- Fail if *i < 2<sup>31</sup>*.
- Let *n_tweak* be the *n_tweak* of the profile for *alg_id*.
- Let *tag = "ckdpriv-hardened-only" || ser32(alg_id)*.
- Let *cxof = InstantiateCXOF(tag, sk_par || ser32(i))*.
- Let *I = Read(cxof, n_tweak)*.
- Let *sk_i = CombineSecret(sk_par, I)*.
- Return *sk_i*.

#### CKDpriv: Private Child Key Derivation

This function derives an extended child secret key from an extended parent secret key, for profiles with unhardened support.
Every key of these profiles has a salt (which plays the role of the BIP-32 chaincode).
Hardened children do not use the parent salt.[^no-hardened-chain-code]

Input:

- The algorithm identifier *alg_id*: 32 bit integer
- The parent secret key *sk_par*: a *len_sk*-byte array, defined by the profile
- The parent salt *salt_par*: a 32-byte array
- The child index *i*: 32 bit integer

The algorithm *CKDpriv((sk_par, salt_par), i, alg_id)* is defined as:

- Fail if the profile for *alg_id* has no unhardened support.
- Let *n_tweak* be the *n_tweak* of the profile for *alg_id*.
- If *i ≥ 2<sup>31</sup>* (hardened child):
  - Let *tag = "ckdpriv" || ser32(alg_id)*.
  - Let *cxof = InstantiateCXOF(tag, sk_par || ser32(i))*.
- Else (unhardened child):
  - Let *tag = "ckdpub" || ser32(alg_id)*.
  - Let *cxof = InstantiateCXOF(tag, PublicKey(sk_par) || ser32(i), salt_par)*.
- Let *I = Read(cxof, n_tweak)*.
- Let *sk_i = CombineSecret(sk_par, I)*.
- Let *salt_i = Read(cxof, 32)*.
- Return *(sk_i, salt_i)*.

#### CKDpub: Unhardened Child Key Derivation

Derive the next child extended public key from the parent extended public key and parent salt.
This function MUST only be called when the algorithm profile allows for unhardened derivation.
This function MUST be called with a 32-byte salt (which plays the role of the BIP-32 chaincode).

Input:

- The algorithm identifier *alg_id*: a 32 bit integer
- The parent public key *pk_par*: a *len_pk*-byte array, defined by the profile
- The parent salt *salt_par*: a 32-byte array
- The child index *i*: a 32 bit integer

The algorithm *CKDpub((pk_par, salt_par), i, alg_id)* is defined as:

- Fail if the profile for *alg_id* has no unhardened support.
- Fail if *i ≥ 2<sup>31</sup>*.
- Let *n_tweak* be the *n_tweak* of the profile for *alg_id*.
- Let *tag = "ckdpub" || ser32(alg_id)*.
- Let *cxof = InstantiateCXOF(tag, pk_par || ser32(i), salt_par)*.
- Let *I = Read(cxof, n_tweak)*.
- Let *pk_i = CombinePublic(pk_par, I)*.
- Let *salt_i = Read(cxof, 32)*.
- Return *(pk_i, salt_i)*.

*CombinePublic(PublicKey(sk_par), I)* MUST equal *PublicKey(CombineSecret(sk_par, I))*.

### Algorithm Profiles

A profile defines key derivation for one parameter set of one algorithm.
Two parameter sets of the same algorithm that produce different public keys from the same secret MUST use different *alg_id* values.

Each profile MUST specify the following.

| Field | Meaning |
| --- | --- |
| *alg_id* | 4-byte identifier, unique per signing algorithm |
| *n_key* | Number of bytes read from the cXOF for the master secret key, greater than 0 |
| *n_tweak* | Number of bytes read from the cXOF for each child key, greater than 0 |
| *len_sk* | Length of the secret key encoding in bytes |
| *len_pk* | Length of the public key encoding in bytes |
| *ToKey* | define how to compute a *len_sk*-byte secret key from *n_key* bytes read from the cXOF |
| *PublicKey* | define how to convert secret key to public key |
| *CombineSecret* | Combine parent secret key material with *n_tweak* bytes read from the cXOF to create child secret key |
| *KeyIdentifier* | define how to compute the 20-byte key identifier |
| Unhardened support | define *CombinePublic*, or "unsupported" |
| *CombinePublic* | Combine parent public key material with *n_tweak* bytes read from the cXOF to create child public key |

#### PublicKey

Input:

- The secret key *sk*: a *len_sk*-byte array, defined by the profile

The algorithm *PublicKey(sk)* is defined by the profile. It returns the public key as a *len_pk*-byte array.

#### CombineSecret

Input:

- The parent secret key *sk_par*: a *len_sk*-byte array, defined by the profile
- The pseudo random bytes *I*: a byte array of *n_tweak* length, the first bytes read from the cXOF

The function *CombineSecret(sk_par, I)* is defined by the profile. It returns the child secret key as a *len_sk*-byte array.
The function MAY fail. // TODO: what to do on failure conditions

#### CombinePublic

Input:

- The parent public key *pk_par*: a *len_pk*-byte array, defined by the profile
- The pseudo random bytes *I*: a byte array of *n_tweak* length, the first bytes read from the cXOF

The function *CombinePublic(pk_par, I)* is defined by the profile, only if the profile has unhardened support. It returns the child public key as a *len_pk*-byte array.
The function MAY fail. // TODO: what to do on failure conditions

#### KeyIdentifier

A key identifier lets software match an extended key to its parent without deriving it (e.g. the parent fingerprint in [Extended Key Serialization](#extended-key-serialization)).
A matching identifier does not establish that one key is the parent of another, and software MUST NOT rely on it alone.

The application chooses whether key identifiers are computed from the secret key or the public key.[^generic-key-identifier]
Profiles MUST define at least one of these functions.

##### SecretKeyIdentifier

This function computes a key identifier from a secret key.

Input:

- The secret key *sk*: a *len_sk*-byte array, defined by the profile

The algorithm *SecretKeyIdentifier(sk)* is defined by the profile. It returns the key identifier as a 20-byte array.

##### PublicKeyIdentifier

This function computes a key identifier from a public key.

Input:

- The public key *pk*: a *len_pk*-byte array, defined by the profile

The algorithm *PublicKeyIdentifier(pk)* is defined by the profile. It returns the key identifier as a 20-byte array.

### Extended Key Serialization

This document defines a new extended key serialization and encoding.
An extended key serializes to the following bytes, in order.

| Bytes | Field | Notes |
| --- | --- | --- |
| 1 | version | |
| 4 | *alg_id* | Defined by the profile |
| 1 | depth | as in BIP32 |
| 4 | parent fingerprint | as in [KeyIdentifier](#keyidentifier), *0x00000000* for an algorithm master |
| 4 | child number | *ser32(i)* for child index *i*, *0x00000000* for an algorithm master |
| 32 | salt | Only present when the profile has unhardened support, for both secret and public keys |
| *len_sk* | key data | The length of the secret key encoding |
| *len_pk* | key data | The length of the public key encoding |

The extended key is encoded with Bech32m ([BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)) under the 1023-character limit that [BIP352](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki) defines.[^why-bech32m]

This document defines version 0. Future upgrades will require a new version.

We define the following human readable prefixes, which separate mainnet and testnet.

// TODO: Regtest? Signet?

| HRP | Network | Holds |
| --- | --- | --- |
| `xsk` | mainnet | extended secret key, any profile |
| `xpk` | mainnet | extended public key, profiles with unhardened support only |
| `txsk` | testnet | extended secret key, any profile |
| `txpk` | testnet | extended public key, profiles with unhardened support only |

#### Decoding rules

A decoder MUST reject the key if any of the following holds.

- The version is not *0x00*.
- The *alg_id* is unknown.
- The HRP is public and the profile has no unhardened support. Hardened-only profiles have no extended public key.
- The key data is not *len_sk* bytes for a secret HRP
- The key data is not *len_pk* bytes for a public HRP
- The profile reports the key data as invalid.

## Backwards Compatibility

Seeds, BIP39 mnemonics, the BIP32 master key and the BIP32 master fingerprint are unchanged. Standardized purposes and paths are not affected. Older wallets SHOULD reject the new extended key types and cannot derive keys, by design.

## Signing Profile Registry

TODO Add table

## Security Considerations

### extended public keys

TODO:  extended public keys using bip32 as is should be considered as sensitive as the private keys.

## Reference Implementation

TODO

## Test Vectors

TODO

## Footnotes

[^master-domain-separation]: **Why domain separate at the master node?**  
    Domain separating each algorithm at the master node keeps every algorithm's tree independent of every other algorithm's keys, including the BIP32 secp256k1 tree. A break of secp256k1 together with an exported BIP32 xpub reveals nothing about any profile specific tree, because no algorithm tree derives from a secp256k1 key.
    There is also no assurance that wallets currently have not exported a master level xpub -- although most hardware wallets blacklist specific paths. And a weakness in secp256k1 would potentially compromise future signature algorithms derived from the same seed.

[^why-bech32m]:
    Bech32m gives every extended key a human readable prefix that names its type and network, and a BCH checksum that detects common transcription errors.
    BIP32 gets prefixes such as `xpub` by choosing version bytes for a fixed 78-byte payload, but with variable length key data the leading Base58 characters change with the length.
    Base58 conversion also takes quadratic time in the input length, and its 4-byte checksum lacks the error detection guarantees of a BCH code.

[^xsha256-upper-bound]: The counter is 4 bytes, so you get 2 to the 32 blocks. And Each block is 32 bytes.

[^xsha256-not-hkdf]: **Why is xSHA256 used instead of HKDF?**  
    HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) is a standard way to derive keys from secret inputs, but it is slower.
    It computes HMAC once to process the input (that is already uniformally random, so the extract step is redundant) and once more for every output block, and each HMAC takes at least two calls of the SHA-512 compression function.

[^xof-rejection-sampling]:
    A profile whose secret key derivation may need rejection sampling, or any other method that needs more pseudo random bytes than *n_key* or *n_tweak*, can call *Read* again on the same cXOF.
    Each call hashes counter values that no earlier call used, so its output is independent of the one before it.

[^generic-key-identifier]: **Why allow a key identifier computed from the secret key?**  
    Generating the public key from secret key material may be computationally expensive for some signing algorithms (e.g. hash-based digital signature).

[^no-hardened-chain-code]: **Why does hardened derivation not use a chain code?**  
    The chain code removes the 1:1 correspondence between parent and child keys.
    For example, if a parent public key is shared, its child public keys are not determined by the parent public key alone.
    This matters for public keys, which are shared and revealed openly. Secret keys are only computed and used during signing and are not shared. Therefore a chain code adds no secrecy to hardened derivation.
