# 02 — Android hardware key attestation: server-side verification (Python)

Research brief for Spare's validator: the anti-emulator / anti-duplicate gate. Written 8 Dec 2026.
Tested prototype (parser, chain verifier, synthetic chain generator, cryptography only) is in
`research/02-attestation-prototype/keyattest.py` and `fakechain.py`. Both pass against Google's real device chains and synthetic negative cases (see §6).

## Sources and versions checked (8 Dec 2026)

| Source | What I read | Version / date |
|---|---|---|
| AOSP `hardware/interfaces/security/keymint/aidl/.../KeyCreationResult.aidl`, `Tag.aidl`, `SecurityLevel.aidl`, `Algorithm/KeyPurpose/EcCurve/KeyOrigin/Digest.aidl` | Raw source, `refs/heads/main` via googlesource `?format=TEXT` | main as of 8 Dec 2026. **Note: AOSP main still documents attestationVersion 400.** The v500 schema exists only in the docs below. |
| source.android.com/docs/security/features/keystore/attestation | Schema v1 to v500, tags, provisioning-info extension | Live page, no date shown |
| developer.android.com/privacy-and-security/security-key-attestation | Roots, status list schema, expiry rules, RKP note | Live page |
| `https://android.googleapis.com/attestation/root` | Fetched live | `Last-Modified: 29 Jul 2025`, `Cache-Control: public, max-age=86400`, 2 PEMs |
| `https://android.googleapis.com/attestation/status` | Fetched live | `Last-Modified: 04 Dec 2026`, `max-age=86400`, 1,848 entries |
| github.com/android/keyattestation (Kotlin, **Google's recommended verifier now**) | `Verifier.kt`, `Extension.kt`, `provider/KeyAttestationCertPath*.kt`, `ConstraintConfig.kt`, `GoogleRevocationList.kt`, `testdata/` | main @ 2 Dec 2026, release v0.4 (13 Oct 2026) |
| github.com/google/android-key-attestation (the old sample) | Repo metadata | **Archived**, last push 11 Jun 2025. Do not use it as a reference. |
| AOSP `frameworks/base/.../DevicePolicyManager.java` | `generateKeyPair`, `ID_TYPE_*` | main, 8 Dec 2026 |
| Local Python | `cryptography 47.0.0` (has `verify_directly_issued_by`, `not_valid_*_utc`). PyPI: `pyasn1 0.6.5`, `pyasn1-modules 0.4.2`, `asn1crypto 1.5.1` | 8 Dec 2026 |

---

## 1. The attestation extension and the KeyDescription schema

**OID `1.3.6.1.4.1.11129.2.1.17`**, non-critical. The extension value (`extnValue` contents) is a DER `KeyDescription`. In Python, `cert.extensions.get_extension_for_oid(oid).value` is `x509.UnrecognizedExtension` and `.value.value` holds the raw DER bytes.

There is a second Google extension, **`1.3.6.1.4.1.11129.2.1.30` (provisioning info, CBOR)**. It sits on the RKP attestation certificate (chain index 1), never on the leaf.

### KeyDescription (identical shape for every version since 3; only names and the AuthorizationList differ)

```asn1
KeyDescription ::= SEQUENCE {
  attestationVersion        INTEGER,        -- 1,2,3,4,100,200,300,400,500
  attestationSecurityLevel  SecurityLevel,  -- ENUMERATED
  keyMintVersion            INTEGER,        -- "keymasterVersion" for v1-4 (values 2,3,4,41)
  keyMintSecurityLevel      SecurityLevel,  -- "keymasterSecurityLevel" v1-4, "keymintSecurityLevel" v100-300
  attestationChallenge      OCTET STRING,   -- up to 128 bytes (Tag.aidl: larger -> INVALID_INPUT_LENGTH)
  uniqueId                  OCTET STRING,   -- empty unless INCLUDE_UNIQUE_ID (system apps only)
  softwareEnforced          AuthorizationList,
  hardwareEnforced          AuthorizationList   -- named "teeEnforced" in old Keymaster-era docs
}
SecurityLevel ::= ENUMERATED { Software(0), TrustedEnvironment(1), StrongBox(2) }
RootOfTrust ::= SEQUENCE {
  verifiedBootKey   OCTET STRING,  -- SHA-256 of vbmeta key if locked, 32 zero bytes if unlocked
  deviceLocked      BOOLEAN,
  verifiedBootState VerifiedBootState,
  verifiedBootHash  OCTET STRING   -- absent in v1 and v2 (SEQUENCE has 3 elements)
}
VerifiedBootState ::= ENUMERATED { Verified(0), SelfSigned(1), Unverified(2), Failed(3) }
```

Field names do not matter in DER. Parse by **position**: exactly 8 elements.

| attestationVersion | HAL |
|---|---|
| 1 / 2 / 3 / 4 | Keymaster 2.0 / 3.0 / 4.0 / 4.1 |
| 100 / 200 / 300 / 400 | KeyMint 1.0 / 2.0 / 3.0 / 4.0 |
| **500** | KeyMint 5.0. Observed on Android 17 (Pixel "frankel", sdk37, Nov 2026). Only change: new `mlDsaVariant [11]`. |

### AuthorizationList: every element is `[tag] EXPLICIT <type> OPTIONAL`

Tags ≥ 31 use the high-tag-number form. For example, `[704]` is encoded as `BF 85 40 <len>` (verified against a real cert).

| Tag | Name | Type | Since | Where it appears in practice |
|---|---|---|---|---|
| 1 | purpose | SET OF INTEGER (KeyPurpose: ENCRYPT 0, DECRYPT 1, SIGN 2, VERIFY 3, WRAP_KEY 5, AGREE_KEY 6, ATTEST_KEY 7) | | hw |
| 2 | algorithm | INTEGER (RSA 1, EC 3, AES 32, 3DES 33, HMAC 128) | | hw |
| 3 | keySize | INTEGER | | hw |
| 4 / 5 / 6 | blockMode / digest (NONE 0, MD5 1, SHA1 2, SHA-2-224 3, -256 4, -384 5, -512 6) / padding | SET OF INTEGER | | hw |
| 10 | ecCurve | INTEGER (P-224 0, P-256 1, P-384 2, P-521 3, 25519 4) | | hw |
| 11 | mlDsaVariant | INTEGER | **v500** | hw |
| 200 | rsaPublicExponent | INTEGER | | hw |
| 203 | mgfDigest | SET OF INTEGER | v100 | hw |
| 303 | rollbackResistance | NULL | v3 (v2 used **703 rollbackResistant**) | hw |
| 305 | earlyBootOnly | NULL | v100 | hw |
| 400 / 401 / 402 / 405 | activeDateTime / originationExpire / usageExpire / usageCountLimit | INTEGER | | |
| 503 | noAuthRequired | NULL | | hw |
| 504 / 505 / 506 | userAuthType / authTimeout / allowWhileOnBody | | | hw |
| 507 / 508 / 509 | trustedUserPresenceReq / trustedConfirmationReq / unlockedDeviceReq | NULL | v3 | |
| 701 | creationDateTime | INTEGER (ms since epoch) | | **sw** |
| 702 | origin | INTEGER (GENERATED 0, DERIVED 1, IMPORTED 2, RESERVED 3, SECURELY_IMPORTED 4) | | hw |
| **704** | **rootOfTrust** | RootOfTrust | | **hw** |
| **705** | osVersion | INTEGER, `MMmmpp` (Android 17 → `170000`) | | hw |
| **706** | osPatchLevel | INTEGER, `YYYYMM` | | hw |
| **709** | attestationApplicationId | OCTET STRING containing DER (below), max 1 KiB | v2 | **sw always** ("Cannot be hardware-enforced", Tag.aidl) |
| 710–717 | attestationIdBrand / Device / Product / **Serial** / **Imei** / Meid / Manufacturer / **Model** | OCTET STRING (ASCII) | v2 | hw, **only when requested** |
| 718 / 719 | vendorPatchLevel / bootPatchLevel | INTEGER `YYYYMMDD` | v3 | hw |
| 720 | deviceUniqueAttestation | NULL | v4 | hw (StrongBox only; see pitfalls) |
| 723 | attestationIdSecondImei | OCTET STRING | v300 | hw |
| 724 | moduleHash | OCTET STRING (SHA-256 of DER `Modules ::= SET OF SEQUENCE{packageName OCTET STRING, version INTEGER}`) | v400 | **sw** (observed in v500 Pixel cert) |

Tags 7, 8 and 502 never appear in attestations.

```asn1
AttestationApplicationId ::= SEQUENCE {
  packageInfoRecords SET OF SEQUENCE { packageName OCTET STRING, version INTEGER },
  signatureDigests   SET OF OCTET STRING   -- SHA-256 of each APK signing cert
}
```

**softwareEnforced vs hardwareEnforced.** The docs give no per-tag table. The real chains I decoded show this split:
- sw = {701, 709, 724}
- hw = everything else listed above (purpose, algorithm, keySize, digest, ecCurve, noAuthRequired, origin, rootOfTrust, osVersion, osPatchLevel, vendor/bootPatchLevel, all attestationId*)

`softwareEnforced` is written by Android itself, so it is only trustworthy when `rootOfTrust` says locked + Verified. Old Keymaster 2 devices are reported to put osVersion/patch levels in sw. That last point is **unverified**, so read each field from hw first and fall back to sw.

### Two parsing gotchas, taken from Google's own verifier source

- **Tags can arrive out of order** on real devices. `Extension.kt` builds a tag→value map and only logs `"AuthorizationList tags should appear in ascending order"`. Its testdata includes `invalid/tags_not_in_ascending_order.pem`.
- **Non-DER BOOLEAN** in `RootOfTrust.deviceLocked` (any non-zero byte instead of `0xFF`) is tolerated and logged.

A strict schema decoder (pyasn1 with `asn1Spec`, asn1crypto `Sequence` specs) rejects both cases, so Spare would fail genuine phones.

**Unknown tags:** Google's library **rejects** them (`UNKNOWN_TAG_NUMBER`). My recommendation for Spare is to keep unknown tags as raw bytes and flag them for review instead of rejecting. Every new KeyMint release adds tags (11 and 724 are recent), and Spare should not brick Android 18 phones overnight.

---

## 2. SecurityLevel, and what fakes produce

- `Software(0)`: KeyMint runs in Android userspace. `TrustedEnvironment(1)`: TEE (TrustZone etc.). `StrongBox(2)`: discrete secure element. Google's default policy is `NOT_SOFTWARE`: `attestationSecurityLevel == keyMintSecurityLevel` and neither is Software.
- **Android Emulator / software Keystore**: SecurityLevel Software. The chain ends in *"Android Keystore Software Attestation Root"*, whose private key is published in AOSP. Google's marlin/sdk29 testdata shows this 3-cert shape with **no rootOfTrust in hw**. My verifier rejects it at the root pin (`UNTRUSTED_ROOT`).
- **Cuttlefish / custom builds** can report TrustedEnvironment, but they chain to a non-Google root. **Unverified for Cuttlefish specifically.** The root pin is the gate in every case.
- **Unlocked bootloader** (real phone, rooted): the chain is still valid to the Google root. RootOfTrust shows `deviceLocked=false`, `verifiedBootState=Unverified(2)`, `verifiedBootKey = 32×0x00`. Google's own Pixel 8a testdata (akita/sdk34) is exactly this case. RKP `vb_state` reports `orange`.
- **Locked bootloader with a custom-signed OS** (e.g. GrapheneOS): `deviceLocked=true`, `SelfSigned(1)`, and verifiedBootKey is the ROM's key.
- **Leaked factory keybox** (TrickyStore-style spoofers): a *fully valid* TEE attestation claiming locked + Verified, which software can sign on any machine. Only revocation, RKP-only policy, or behavioural detection catches this. See §5 and §7.

---

## 3. Google roots, pinning, and chain shapes

`GET https://android.googleapis.com/attestation/root` returns a JSON array of 2 PEMs. I parsed both on 8 Dec 2026:

| Root | Key | Validity | SHA-256(SPKI DER) |
|---|---|---|---|
| `SERIALNUMBER=f92009e853b6b045` (cert serial `f1c172a699eaf51d`) | RSA-4096 | 2022-03-20 → 2042-03-15 | `feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae` |
| `CN=Key Attestation CA1, OU=Android, O=Google LLC, C=US` (serial `84a9d0297b0eb58ae7ff0e80de760605`) | **EC P-384**, ecdsa-with-SHA384 | 2025-07-17 → 2035-07-15 | `3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec` |

- **The RSA root was re-issued four times (2016, 2019, 2021, 2022) with the same key and subject.** Devices ship whichever cert version they have. For example, Pixel RKP chains in testdata end in the 2019 cert (serial `d50ff25ba3f2d6b3`). **So pin by SPKI hash, never by certificate bytes or fingerprint.** My verifier accepted every real RSA-rooted chain with the single RSA SPKI pin.
- **New ECDSA root:** developer.android.com says it *"will begin signing attestation certificate chains on February 1, 2026"*. Third-party sources (bayton.org) say RKP devices moved to it **exclusively from 10 Apr 2026**, while factory-keyed devices keep the RSA root indefinitely. Google testdata from Feb and Nov 2026 (tegu sdk36, frankel sdk37) confirms `Droid CA2` is now issued by Key Attestation CA1. **Trust both roots.**
- Hard-code both SPKI pins in the validator. Fetch `/attestation/root` daily only to *alert* on changes, never to auto-trust.

**Chain shapes** (leaf first, as `KeyStore.getCertificateChain()` returns them). Verified on real testdata:

```
RKP (Android 12+, mandatory-only for devices launching with Android 16):
 [0] CN=Android Keystore Key        serial 1, 1970-01-01..2048-01-01, has .17 (KeyDescription)
 [1] O=TEE|StrongBox, CN=<32 hex>   EC P-256, ~9-14 day validity, has .30 (provisioning info)
 [2] CN=Droid CA3, O=Google LLC     EC P-256, ~70 day validity, signed ecdsa-with-SHA384
 [3] CN=Droid CA2, O=Google LLC     EC P-384, multi-year (RSA-root-signed one valid to 2037;
                                    CA1-signed ones 2026-02-09..2029-02-08)
 [4] root (RSA f92009e853b6b045 or EC Key Attestation CA1)
Factory (keybox):
 [0] leaf  [1] attestation cert  [2] intermediate(s) with SERIALNUMBER=... in subject  [n] RSA root
```

The library distinguishes the two by the **intermediate subject**. `CN=Droid CA2, O=Google LLC` means RKP. A `SERIALNUMBER` RDN means factory. For RKP, the security level is also stated in cert[1]'s `O=` ("TEE" or "StrongBox"), and it must equal the KeyDescription level.

**Provisioning info (.30), CBOR map, documented keys:**
- `1` certs_issued: approximate number in the last 30 days. Google says a value *"greater than average by some orders of magnitude"* signals abuse.
- `4` validated_attested_entity: "TEE"/"STRONG_BOX"
- `6` is_lost_device
- `7` system_patch_level
- `8` vb_state: green/yellow/orange/red

The map is unversioned. Real Pixel certs also carry **undocumented** keys `2` (bool), `3` ("Google"), and `5` (a nested map with "APPROVED" and the build fingerprint). Do not depend on those. Observed certs_issued values were 8–128 for test phones.

---

## 4. Revocation / status list

`GET https://android.googleapis.com/attestation/status` returns `{"entries": {"<serial>": {"status": ..., "reason"?: ..., "expires"?: "YYYY-MM-DD", "comment"?: ...}}}`.
- `status` ∈ `REVOKED` | `SUSPENDED`.
- `reason` ∈ `UNSPECIFIED, KEY_COMPROMISE, CA_COMPROMISE, SUPERSEDED, SOFTWARE_FLAW`.
- The key is the cert's X.509 **serialNumber as lowercase hex with leading zeros stripped** (schema pattern `^[a-f1-9][a-f0-9]*$`). In Python that is `format(cert.serial_number, "x")`.
- **Pitfall from Google's note:** many keys look like decimal numbers (e.g. `6681152659205225093`). They are still hex. Never use `str(serial)`.
- It is not the subject `SERIALNUMBER` attribute.

Live snapshot, 8 Dec 2026: 1,848 entries, all `REVOKED` (1,822 KEY_COMPROMISE, 26 SOFTWARE_FLAW), 0 SUSPENDED, no `expires`/`comment` used. Key length is 16–32 hex chars. `Cache-Control: public, max-age=86400`, Last-Modified 4 Dec 2026.

**Changes in 2025–2026:**
- The format and URL are unchanged.
- Google's Kotlin lib commit of 12 Nov 2026, *"Treat SUSPENDED as REVOKED"*. Do the same.
- RKP keys can be revoked per device, and Google says key leaks affect only factory keys, not RKP.
- The legacy CRL distribution point in the 2016 root (`.../attestation/crl/`) is superseded. Use only `/status`.

**Policy:**
- Check **every** cert in the chain, root included.
- Honour `max-age` (refresh every 24h; refreshing hourly is harmless).
- Keep the last good copy. If the list is older than ~72h, stop admitting *new* devices.
- On every refresh, **re-check the stored chain serials of already-admitted phones**, and drop any phone that is newly revoked.

---

## 5. The verification algorithm Spare's validator should run

Inputs: chain (DER list, leaf first), the challenge Spare issued, the requested ID flags, and now.

1. **Shape.** Require 3 ≤ len ≤ 8 (Google requires ≥ 3). Require leaf first. Reject anything else instead of re-ordering, because the agent is Spare's own code.
2. **Root pin.** `sha256(SPKI(chain[-1]))` must be in the 2-pin set. Reject the software root explicitly, with its own reason code.
3. **Signatures + name chaining.** For each i, `chain[i].verify_directly_issued_by(chain[i+1])`; the root verifies itself. In cryptography ≥ 40 this checks the issuer name and the signature (RSA PKCS#1 v1.5 and ECDSA both work; tested).
   - Do **not** use `cryptography.x509.verification.PolicyBuilder`. It applies the WebPKI/RFC 5280 profile (basicConstraints, EKU, leaf validity), and attestation chains violate that profile by design.
4. **Validity.**
   - Skip the leaf: its dates are set on the device (1970→2048 default).
   - Intermediates: notBefore ≤ now. Note that attestation-cert notBefore can be *earlier* than its issuer's notBefore, which is backdating seen in real Pixel chains. Check each cert's own window only.
   - notAfter: enforce for **RKP** chains. **Ignore expiry for factory chains**, per Google: *"continue trusting certificates that chain to the root with the subject SERIALNUMBER=f92009e853b6b045, regardless of certificate validity period"*.
   - **Consequence:** RKP chains expire in about 2 weeks. A stored chain cannot be re-verified later with "now". Record the verification time and the challenge's block height.
5. **Revocation**, as in §4.
6. **Extension placement.** The leaf, and only the leaf, carries `.17`. Anything else is `CHAIN_EXTENDED_WITH_FAKE_ATTESTATION_EXTENSION` in Google's terms: an attacker appending their own cert under a genuine one. (Google's docs phrase it as "the first occurrence nearest the root". With the exactly-one rule the two are equivalent.) If `.30` is present, it must be on cert[1].
7. **Parse KeyDescription** with the tolerant parser. Exactly 8 top-level fields. RootOfTrust has 3 or 4 fields.
8. **Challenge.** Compare `attestationChallenge` byte-for-byte with what Spare issued. To make it verifiable by *every* validator without a shared server, derive it as `challenge = SHA-256("spare/attest/v1" ‖ miner_hotkey ‖ device_slot ‖ block_hash_at_height_h)` (32 bytes, under the 128-byte cap). Accept it only if h is within the last N blocks. Then any validator can check freshness and binding to the hotkey.
9. **Unique leaf.** The leaf serial is always 1, so use `sha256(SPKI(leaf))` and reject repeats (replay).
10. **Policy on parsed fields** (all from `hardwareEnforced` unless noted):
    - `attestationSecurityLevel == keyMintSecurityLevel ∈ {1, 2}`. For RKP, it must also equal cert[1] `O=`.
    - `origin == 0` (GENERATED). `purpose` ⊇ {SIGN(2)}. `algorithm == EC(3)` and `ecCurve == P_256(1)` (Spare's agent generates exactly this).
    - `rootOfTrust` present; `deviceLocked == true`; `verifiedBootState == Verified(0)`. SelfSigned is optional policy: reject it at launch.
    - `verifiedBootKey`: log it per model. **Gotcha:** Google's Pixel 9 Pro testdata (caiman sdk36) reports locked + Verified **with an all-zero verifiedBootKey**. Treat zeros-with-Verified as a flag, not an automatic reject, until real fleet data says otherwise.
    - `osPatchLevel` (YYYYMM) is no older than a floor, e.g. 24 months, configurable. The same goes for vendor/bootPatchLevel (YYYYMMDD, which can be absent). Old patch levels mean public TEE exploits.
    - `attestationApplicationId` (sw) contains Spare's agent package name and Spare's release signing-cert SHA-256. This proves the Spare agent made the key, and is only meaningful because of the locked/Verified check.
    - **ID attestation:** if Spare requested `ID_TYPE_SERIAL`, then `attestationIdSerial` **must be present** and model/manufacturer/brand must be present too (BASE_INFO is implied). If an ID field is present that Spare did not request, reject the attestation as inconsistent. Fold the requested flags into the challenge preimage.
    - Provisioning info (RKP): `is_lost_device == true` → reject. `vb_state == "orange"` → reject. Flag `certs_issued` that is orders of magnitude above the fleet median.
11. **Bind the session to the key.** Store `leaf_spki`. During every hidden test job and paid session, require the agent to sign validator nonces with this hardware key (SHA256withECDSA). Verify with the stored public key.

**Common pitfalls (summary):**
- Pinning cert bytes instead of SPKI.
- Trusting only the RSA root, which broke RKP phones after April 2026.
- Decimal serials in the status lookup.
- Expiring factory chains.
- Not expiring RKP chains.
- Reading the extension from the wrong cert.
- Strict DER parsing.
- Trusting softwareEnforced on unlocked phones.
- Requesting `ID_TYPE_INDIVIDUAL_ATTESTATION` / `deviceUniqueAttestation`. Tag.aidl says those chains end in a **manufacturer-specific self-signed root**, not Google's, so never request them.
- Leaked factory keyboxes are fully valid until Google revokes them, which usually takes days and can take longer.
- **Play Integrity is a separate product.** Its server verdict comes from a Google API, is tied to Play distribution and quotas, and is not part of key attestation. At most, treat it as an optional extra signal.

---

## 6. Python implementation plan

**Decision: depend only on `cryptography` (≥ 42; 47.0.0 tested). Use a ~150-line hand-written DER TLV reader instead of pyasn1/asn1crypto.**
- Pro: tolerant exactly where Google is tolerant (tag order, BOOLEAN), strict everywhere else, no schema-version branching, and one fewer dependency in the validator.
- Con: you own the parser, so fuzz it (Hypothesis) and cap sizes and element counts.
- cryptography 47 also ships an experimental declarative `cryptography.hazmat.asn1`. I would not rely on it yet: it is new, and I did not verify ENUMERATED or high-tag support.

Module layout: `spare/attestation/{der.py, keydesc.py, chain.py, revocation.py, policy.py, fixtures/}`.

**Core parser** (excerpt; full tested code in the prototype folder):

```python
def read_tlv(buf, pos=0):
    b0 = buf[pos]; pos += 1
    cls, constructed, tag = b0 >> 6, bool(b0 & 0x20), b0 & 0x1F
    if tag == 0x1F:                      # high tag number, e.g. [704] = BF 85 40
        tag = 0
        while True:
            b = buf[pos]; pos += 1
            tag = (tag << 7) | (b & 0x7F)
            if not b & 0x80: break
    ln = buf[pos]; pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if not 1 <= n <= 4: raise AttestationError("ASN1", "bad length")
        ln = int.from_bytes(buf[pos:pos+n], "big"); pos += n
    end = pos + ln
    if end > len(buf): raise AttestationError("ASN1", "overflow")
    return TLV(cls, constructed, tag, buf[pos:end], buf[start:end]), end

def parse_authorization_list(t):          # SEQUENCE of [n] EXPLICIT x  ->  dict
    out, last = {"_tags_in_order": True, "_unknown": {}}, -1
    for el in children(t):
        if el.cls != 2: raise AttestationError("ASN1", "not context-tagged")
        if el.tag <= last: out["_tags_in_order"] = False      # tolerate, log
        last = el.tag
        (v,) = children(el)                                    # EXPLICIT -> one inner TLV
        if el.tag in INT_TAGS:   out[INT_TAGS[el.tag]] = as_int(v)
        elif el.tag in SET_TAGS: out[SET_TAGS[el.tag]] = sorted(as_int(x) for x in children(v))
        elif el.tag in NULL_TAGS: out[NULL_TAGS[el.tag]] = True
        elif el.tag in BYTES_TAGS: out[BYTES_TAGS[el.tag]] = as_octets(v)
        elif el.tag == 704: out["rootOfTrust"] = parse_root_of_trust(v)
        else: out["_unknown"][el.tag] = v.raw
    return out
```

**Chain core:**

```python
GOOGLE_ROOT_SPKI_SHA256 = {
  "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae": "google-rsa-f92009e853b6b045",
  "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec": "google-ec-key-attestation-ca1",
}
chain = [x509.load_der_x509_certificate(d) for d in chain_der]
if spki_sha256(chain[-1]) not in pins: raise AttestationError("UNTRUSTED_ROOT")
kind = "RKP" if any(cn(c) == "Droid CA2" and o(c) == "Google LLC" for c in chain[1:-1]) else "FACTORY"
for i, c in enumerate(chain):
    c.verify_directly_issued_by(chain[i + 1] if i + 1 < len(chain) else chain[-1])
    if i > 0:
        if c.not_valid_before_utc > now: raise AttestationError("NOT_YET_VALID")
        if c.not_valid_after_utc < now and kind == "RKP": raise AttestationError("EXPIRED")
if any(format(c.serial_number, "x") in revoked for c in chain): raise AttestationError("REVOKED")
for i, c in enumerate(chain):
    if (i == 0) != any(e.oid == OID_KEY_DESCRIPTION for e in c.extensions):
        raise AttestationError("EXTENSION_PLACEMENT")
kd = parse_key_description(chain[0].extensions.get_extension_for_oid(OID_KEY_DESCRIPTION).value.value)
if kd.challenge != expected_challenge: raise AttestationError("CHALLENGE_MISMATCH")
```

**Results against real chains** (Google `android/keyattestation/testdata`, Apache-2.0; clock frozen to inside each chain's window):

| Fixture | Result |
|---|---|
| frankel sdk37 | RKP via CA1, v500, TEE, os 170000, patch 202611, locked/Verified |
| caiman sdk36 TEE + StrongBox | RKP via RSA root, v400/v300, locked/Verified, zero vbKey |
| akita sdk34 | RKP, v300, **unlocked/Unverified**, IMEI attested (example for a negative policy test) |
| marlin sdk29 | `UNTRUSTED_ROOT` (software root) |
| frankel at real "now" (8 Dec 2026) | `EXPIRED: cert 1`, which shows RKP expiry is live |

**Vendor these PEMs as golden fixtures, with a frozen clock.**

**Synthetic chains for unit tests.** `fakechain.py` builds fake root (P-384) → `Droid CA2` → `Droid CA3` → `O=TEE` (with a `.30` ext) → leaf (with a hand-encoded KeyDescription). `openssl asn1parse` shows it byte-structurally identical to a real Pixel extension. Key encoder pieces:

```python
def explicit(tag_no, inner):              # [n] EXPLICIT, context, constructed
    if tag_no < 31: head = bytes([0xA0 | tag_no])
    else:
        g, t = [], tag_no
        while True:
            g.insert(0, t & 0x7F); t >>= 7
            if not t: break
        head = bytes([0xBF]) + bytes([x | 0x80 for x in g[:-1]] + [g[-1]])
    return head + _len(len(inner)) + inner

rot = der_seq(der_octets(sha256(b"oem").digest()), der_bool(True), der_enum(0), der_octets(sha256(b"img").digest()))
hw  = [(1, der_set(der_int(2), der_int(3))), (2, der_int(3)), (3, der_int(256)), (5, der_set(der_int(4))),
       (10, der_int(1)), (503, der_null()), (702, der_int(0)), (704, rot), (705, der_int(160000)),
       (706, der_int(202611)), (713, der_octets(b"SERIAL123")), (718, der_int(20261105)), (719, der_int(20261105))]
kd = der_seq(der_int(400), der_enum(1), der_int(400), der_enum(1), der_octets(challenge), der_octets(b""),
             authorization_list(sw), authorization_list(hw))
leaf = (x509.CertificateBuilder().subject_name(Name([CN "Android Keystore Key"])).issuer_name(att_name)
        .public_key(leaf_key.public_key()).serial_number(1)
        .not_valid_before(datetime(1970,1,1,tzinfo=UTC)).not_valid_after(datetime(2048,1,1,tzinfo=UTC))
        .add_extension(x509.UnrecognizedExtension(OID_KEY_DESCRIPTION, kd), critical=False)
        .sign(att_key, hashes.SHA256()))
```

The verifier takes `trusted_roots=` so tests pin the fake root. Negative tests that pass today: wrong challenge, revoked serial (hex), untrusted root, RKP expiry (+60 days), swapped chain order, `.17` on a non-leaf cert, short chain, unlocked device (parses, then policy rejects), and out-of-order tags (accepted with a flag).

Tests still to add: BOOLEAN `0x01`, unknown tag, v1/v2 3-field RootOfTrust, oversized/indefinite lengths, fuzzing, and a factory-shaped chain (SERIALNUMBER intermediate, expired) that must still pass.

**Android side (for the agent team):** the agent is device owner, so it can call:

```java
dpm.generateKeyPair(admin, "EC",
    new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setAttestationChallenge(challenge).build(),
    ID_TYPE_BASE_INFO | ID_TYPE_SERIAL)          // 1 | 2. IMEI = 4, MEID = 8. INDIVIDUAL = 16: never
```

- Per `DevicePolicyManager` source, SERIAL/IMEI/MEID are allowed only for the device owner, an org-owned profile owner, or their delegate.
- It throws `UnsupportedOperationException` if ID attestation is unsupported. Check `isDeviceIdAttestationSupported()` first and report support up front.
- Generate the identity key in user 0, not in the ephemeral renter user, so the key survives session wipes.

---

## 7. What attestation cannot prove, and mitigations

| Gap | Why | Mitigation |
|---|---|---|
| **That the attested phone is the one serving the session** (relay: 1 real phone attests or signs for N emulators) | Attestation proves where a key lives, not where a screen stream comes from | Sign every hidden-job nonce, screenshot hash and heartbeat with the attested key. Run latency/throughput challenges that a remote signing oracle cannot meet for many streams at once. Hidden jobs should exercise real hardware (camera, sensors, SIM/radio, GPU) and check results. |
| **Uniqueness across miners without ID attestation** | Factory attestation keys are shared across device batches. RKP keys rotate (~2-week attestation certs) and are per app. | Require serial ID attestation (the agent is device owner). Dedupe on `device_id = SHA-256("spare/device/v1" ‖ 0 ‖ manufacturer ‖ 0 ‖ model ‖ 0 ‖ serial)`, published on registration, with first registration winning and conflicts flagged. Secondary signal: the same RKP cert[1] public key seen under two hotkeys means the same phone. |
| **"Stored only as a hash" does not anonymise** | Serials, and especially IMEIs (TAC + 6 digits + Luhn), are brute-forceable, and anyone holding the serial can link the hash | Never use IMEI. Hash the serial with domain separation, and say plainly that this is dedupe, not anonymity. A keyed HMAC is only possible if a single party (the gateway) does the dedupe. |
| **Phones without ID attestation** (`isDeviceIdAttestationSupported()==false`, or IDs destroyed with `destroyAttestationIds`) | Optional feature. **Vendor coverage is unverified.** Pixels support it (testdata shows IMEI attested). | Lower trust tier (smaller availability pay) or exclude. Measure coverage on the actual target models before launch. |
| **Leaked factory keyboxes / TEE exploits** | Produce valid attestations until revoked | Prefer RKP chains. Weight factory-chain phones lower or require RKP for models that support it. Enforce a patch-level floor. Re-check revocation daily. Flag the same factory attestation cert[1] appearing with many serials. |
| **Runtime compromise after boot** | RootOfTrust is boot-time state; a kernel exploit later does not change it | Re-attest with a fresh challenge at every session start and daily. The agent's own integrity checks and the always-on VPN filter remain necessary. |
| **Country / location, ownership, "not a rented farm phone"** | Nothing in the chain covers these | Multi-validator RTT measurements, SIM MCC/MNC via the device-owner TelephonyManager, IP geolocation consistency. Accept that these signals are probabilistic. |
| **Freshness for other validators** | RKP certs expire in about 2 weeks; a gateway-issued challenge is not publicly checkable | Use the block-hash-derived challenge (§5 step 8) and verify "as of" that block time. |

## Unverified or open items

- Cuttlefish/emulator TrustedEnvironment behaviour. Not needed for the decision, because the root pin decides.
- Whether Keymaster 2 devices place osVersion/patch in sw.
- ID-attestation coverage on Samsung/Xiaomi/etc.
- The exact rule for devices launching with Android 13–15 (Google states RKP-only "for devices that launch with Android 16", and calls Android 15 RKP "optional").
- Meaning of the undocumented provisioning-info CBOR keys 2, 3 and 5.
- Ambiguous docs: whether locked + Verified with an all-zero verifiedBootKey (seen in Google's Pixel 9 Pro testdata) also happens on retail phones.
