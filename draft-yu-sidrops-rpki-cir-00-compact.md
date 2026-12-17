---
title: "A Profile for Resource Public Key Infrastructure (RPKI) Canonical Input Representation (CIR)"
abbrev: "RPKI Canonical Input Representation"
docname: draft-yu-sidrops-rpki-cir-00
category: std
submissionType: IETF
ipr: trust200902
area: Operations and Management
workgroup: SIDROPS
keyword:
  - RPKI
  - Relying Party
  - Canonical Input Representation
  - Manifest

author:
  -
    ins: Y. Yu
    name: Yirong Yu
    organization: Zhongguancun Laboratory
    email: yuyr@mail.zgclab.edu.cn
    city: Beijing
    country: China
  -
    ins: L. Qin
    name: Lancheng Qin
    organization: Zhongguancun Laboratory
    email: qinlc@mail.zgclab.edu.cn
    city: Beijing
    country: China
  -
    ins: Y. Su
    name: Yingying Su
    organization: Zhongguancun Laboratory
    email: suyy@mail.zgclab.edu.cn
    city: Beijing
    country: China
  -
    ins: D. Li
    name: Dan Li
    organization: Tsinghua University
    email: tolidan@tsinghua.edu.cn
    city: Beijing
    country: China

normative:
  RFC4055:
  RFC5652:
  RFC6268:
  RFC6480:
  RFC6487:
  RFC6488:
  RFC9286:
  I-D.ietf-sidrops-rpki-ccr:
  ITU.X680:
    title: "Information technology - Abstract Syntax Notation One (ASN.1): Specification of basic notation"
    author:
      - org: ITU-T
    date: "2021-02"
    seriesinfo:
      ITU-T: "Recommendation X.680"
  ITU.X690:
    title: "Information technology - ASN.1 encoding rules: Specification of Basic Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)"
    author:
      - org: ITU-T
    date: "2021-02"
    seriesinfo:
      ITU-T: "Recommendation X.690"

informative:
  RFC6481:
  RFC6713:
  RFC6811:
  RFC6838:
  RFC8182:
  RFC8416:
  RFC8630:
  RFC9691:
  RFC9697:
  RFC9981:
  CURE:
    title: "The CURE to Vulnerabilities in RPKI Validation"
    author:
      - ins: D. Mirdita
        name: Donika Mirdita
      - ins: H. Schulmann
        name: Haya Schulmann
      - ins: N. Vogel
        name: Niklas Vogel
      - ins: M. Waidner
        name: Michael Waidner
    date: "2024"
    seriesinfo:
      NDSS: "Symposium 2024"
      DOI: "10.14722/ndss.2024.241093"
  FAULT-DRAFTS:
    title: "The Fault in Our Drafts: Vulnerabilities in RPKI Specification and Software"
    author:
      - ins: O. Jacobsen
      - ins: T. Kirsch
      - ins: H. Schulmann
      - ins: N. Vogel
      - ins: M. Waidner
    date: "2026"
    seriesinfo:
      IEEE: "Symposium on Security and Privacy"
---

--- abstract

This document specifies a Canonical Input Representation (CIR) content type for use with the Resource Public Key Infrastructure (RPKI). CIR is an optional, Distinguished Encoding Rules (DER) encoded diagnostic format encapsulated in a Cryptographic Message Syntax (CMS) `ContentInfo` container that complements the Canonical Cache Representation (CCR) on the input side of Relying Party (RP) processing. Representing each Certification Authority (CA) publication point by its manifest, a CIR record captures candidate publication points in the raw download view, failed fetches and fallback selections, and publication points adopted for object validation, enabling interoperable discrepancy attribution across RPs without modifying existing RPKI protocols.

--- middle

# Introduction {#sec-intro}

Independently implemented Resource Public Key Infrastructure (RPKI) {{RFC6480}} Relying Parties (RPs) regularly produce divergent validation outputs from the global RPKI repository system {{CURE}} {{FAULT-DRAFTS}}, causing inconsistent BGP origin validation decisions {{RFC6811}}. While the Canonical Cache Representation (CCR) {{I-D.ietf-sidrops-rpki-ccr}} standardizes RP validation outputs so discrepancies are straightforward to detect, output comparison alone cannot locate where divergence arose: candidate objects that fail checks or trigger fallback are discarded before output generation, erasing whether two RPs observed different repository bytes, made different fallback choices from identical data, or validated identical inputs differently.

Existing metadata and external archives cannot supply this evidence. In RRDP {{RFC8182}}, session identifiers and serial numbers are not content-addressed and have corresponded to different object contents {{RFC9697}}, while rsync provides no version identifiers. Cache fallback (Section 6.6 of {{RFC9286}}) further masks distinct root causes—such as a network failure versus a manifest rule rejection {{RFC9981}}—behind identical retained objects, and public archives reflect only an external collector's vantage point rather than the bytes held by a specific RP run.

This document defines the RPKI Canonical Input Representation (CIR) as an optional, standalone input-side counterpart to CCR. CIR does not modify RPKI publication, synchronization, or validation protocols; it provides a deterministic, DER-encoded diagnostic export format for attributing cross-RP discrepancies.

{::boilerplate bcp14-tagged}

This document uses the terminology of {{RFC6480}}, {{RFC9286}}, and {{I-D.ietf-sidrops-rpki-ccr}}. In addition, **raw download view** refers to the unverified local mapping from object URIs to raw bytes materialized after repository synchronization, prior to tree traversal or cryptographic verification; **previously cached objects** refers to the historically validated manifest and publication point files retained per CA for fallback upon a failed fetch (Section 6.6 of {{RFC9286}}), distinct from the final CCR cache state.

# Conceptual Overview {#sec-overview}

In each run, an RP executes three logical stages: **Observation** (materializing raw repository files locally), **Selection** (deciding per CA publication point whether to adopt newly fetched data, fall back to previously cached objects, or abandon the publication point), and **Validation** (verifying signatures, paths, and payload constraints over adopted objects). CIR captures three corresponding input categories alongside configured Trust Anchors:

1. **Fetched Publication Points (`fetchedPublicationPoints`):** All candidate `.mft` files in the raw download view after synchronization, annotated with local file consistency problems against each manifest's `fileList`.
2. **Failed Fetches (`failedFetches`):** Every traversed CA publication point experiencing a failed fetch (Section 6 of {{RFC9286}}), recording the CA certificate, standardized failure reason, any rejected candidate manifest, and any retained fallback manifest.
3. **Adopted Publication Points (`adoptedPublicationPoints`):** Every traversed CA publication point whose manifest passed publication-point checks, or was retained via fallback, and was adopted as input for payload validation, together with its parent traversal link.

CIR represents each CA publication point by its manifest's verbatim rsync URI and raw-byte digest. Because a manifest commits cryptographically to every issued file at that publication point, manifest-level representation provides **transport independence** across RRDP and rsync, **publication-point attribution granularity**, and **direct correspondence with CCR's `ManifestState`**. Trust Anchor certificates belong to no publication point and are recorded separately in `trustAnchors`.

The three categories are recorded completely and independently and satisfy:

~~~
adopted = fetched - untraversed - failed + fallback
~~~

Untraversed entries in `fetchedPublicationPoints` result from upstream CA certificate validation failures, orphaned local remnants, or a parent CA falling back to an older manifest that omits a newly issued child CA. Under {{RFC9286}} all-or-nothing semantics, an individual non-CA signed object failing validation does not remove its publication point from `adoptedPublicationPoints` (object outcomes appear in CCR), whereas a subordinate CA certificate failing validation prevents traversal of its child publication point.

`fetchedPublicationPoints` and `adoptedPublicationPoints` each carry a summary `digest` for fast comparison. Comparing two RPs' CIR records alongside their CCRs classifies output discrepancies into four cases:

* **Observation (`fetchedPublicationPoints.digest` differs):** Compare `fetchedPublicationPoints` and `problems` to distinguish version skew from incomplete downloads.
* **Selection (`fetchedPublicationPoints.digest` matches, `failedFetches` differs):** Both RPs held identical raw candidates but diverged in manifest checks or fallback choices; inspect `reason`, `failed`, and `fallback`.
* **Upstream Validation (both above match, `adoptedPublicationPoints.digest` differs):** An upstream CA certificate validated differently or traversed via another parent path; reconstruct the traversal tree via `parentManifestHash` to pinpoint the diverging parent publication point without external archives.
* **Object Validation (both digests and `failedFetches` match, CCR differs):** Both RPs delivered identical publication points to validation; inspect reference timestamps, local overrides such as SLURM {{RFC8416}}, or payload validation logic.

Within a single RP run, the `point.manifestHash` set in `adoptedPublicationPoints` SHOULD match the manifest hashes in the bound CCR's `ManifestState` as a built-in self-consistency check.

# The Canonical Input Representation (CIR) Content Type {#sec-content-type}

Aligning with CCR {{I-D.ietf-sidrops-rpki-ccr}}, a serialized CIR object MUST be encapsulated in a Distinguished Encoding Rules (DER) {{ITU.X690}} encoded Cryptographic Message Syntax (CMS) `ContentInfo` structure {{RFC5652}} {{RFC6268}}:

* `contentType` MUST be `id-ct-rpkiCanonicalInputRepresentation` (`1.2.840.113549.1.9.16.1.TBD`).
* `content` MUST carry the DER-encoded `RpkiCanonicalInputRepresentation` value.

Like CCR, CIR uses bare `ContentInfo` framing for self-identification rather than CMS `SignedData`.

# The Canonical Input Representation Content {#sec-content}

This section defines the normative Abstract Syntax Notation One (ASN.1) {{ITU.X680}} module for `RpkiCanonicalInputRepresentation` and specifies the semantics, digest calculation, and canonicalization rules for each field.

~~~ asn.1
RPKI-CIR-2026
  { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
    pkcs-9(9) id-smime(16) id-mod(0) id-mod-rpkiCIR-2026(TBD) }

DEFINITIONS IMPLICIT TAGS ::=
BEGIN

IMPORTS
  CONTENT-TYPE
  FROM CryptographicMessageSyntax-2010  -- [RFC6268]
    { iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
      pkcs-9(9) smime(16) modules(0) id-mod-cms-2009(58) } ;

ct-rpkiCanonicalInputRepresentation CONTENT-TYPE ::= {
    TYPE RpkiCanonicalInputRepresentation
    IDENTIFIED BY id-ct-rpkiCanonicalInputRepresentation
}

id-ct-rpkiCanonicalInputRepresentation OBJECT IDENTIFIER ::= {
    iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
    pkcs-9(9) id-smime(16) id-ct(1) cir(TBD)
}

RpkiCanonicalInputRepresentation ::= SEQUENCE {
    version                 [0] INTEGER DEFAULT 0,
    hashAlg                     OBJECT IDENTIFIER,
    producedAt                  GeneralizedTime,
    ccrHash                 [1] Digest OPTIONAL,
    trustAnchors                SEQUENCE OF TrustAnchorInput,
    fetchedPublicationPoints    FetchedPublicationPoints,
    failedFetches               FailedFetches,
    adoptedPublicationPoints    AdoptedPublicationPoints
}

TrustAnchorInput ::= SEQUENCE {
    ski                         SubjectKeyIdentifier,
    certificate             [0] ObjectRef OPTIONAL
}

FetchedPublicationPoints ::= SEQUENCE {
    digest                      Digest,
    publicationPoints           SEQUENCE OF FetchedPublicationPoint
}

FetchedPublicationPoint ::= SEQUENCE {
    point                       PublicationPointRef,
    problems                [0] SEQUENCE OF FileProblem OPTIONAL
}

FileProblem ::= SEQUENCE {
    uri                         URI,
    kind                        ProblemKind,
    heldHash                [0] Digest OPTIONAL
}

ProblemKind ::= ENUMERATED {
    missing(0),
    hashMismatch(1),
    unparseable(2)
}

FailedFetches ::= SEQUENCE OF FailedFetch

FailedFetch ::= SEQUENCE {
    caCertificate               ObjectRef,
    reason                      FetchFailureReason,
    failed                  [0] PublicationPointRef OPTIONAL,
    fallback                [1] PublicationPointRef OPTIONAL
}

FetchFailureReason ::= ENUMERATED {
    unavailable(0),
    invalid(1),
    stale(2),
    incomplete(3)
}

AdoptedPublicationPoints ::= SEQUENCE {
    digest                      Digest,
    publicationPoints           SEQUENCE OF AdoptedPublicationPoint
}

AdoptedPublicationPoint ::= SEQUENCE {
    point                       PublicationPointRef,
    parentManifestHash      [0] Digest OPTIONAL
}

PublicationPointRef ::= SEQUENCE {
    manifestUri                 URI,
    manifestHash                Digest
}

ObjectRef ::= SEQUENCE {
    uri                         URI,
    hash                        Digest
}

SubjectKeyIdentifier ::= OCTET STRING (SIZE(20))

Digest ::= OCTET STRING (SIZE(32))

URI ::= IA5String (SIZE(1..MAX))

END
~~~
{: sourcecode-markers="true"}

## `version` {#sec-version}

The version number of the `RpkiCanonicalInputRepresentation` syntax. For this specification, `version` MUST be `0` and, per DER rules for `DEFAULT` values, MUST be omitted in the encoding.

## `hashAlg` {#sec-hashalg}

The object identifier of the digest algorithm used for all `Digest` values in the CIR object. In version `0`, `hashAlg` MUST be `id-sha256` (`2.16.840.1.101.3.4.2.1`) {{RFC4055}}.

## `producedAt` {#sec-producedat}

The UTC timestamp at which the CIR record was generated, encoded as a DER `GeneralizedTime` accurate to whole seconds without fractional seconds and terminated by `"Z"` (`YYYYMMDDHHMMSSZ`). `producedAt` is excluded from the digest calculations of `fetchedPublicationPoints` and `adoptedPublicationPoints`.

## `ccrHash` {#sec-ccrhash}

An OPTIONAL digest binding this CIR record to the CCR record from the same validation run. When a CCR record is generated for the same run, `ccrHash` SHOULD be present and MUST equal the `hashAlg` digest of the complete DER-encoded CCR `ContentInfo` object. `ccrHash` is excluded from the category digest calculations.

## `trustAnchors` {#sec-trust-anchors}

A `SEQUENCE OF TrustAnchorInput` containing one entry for each configured Trust Anchor (configured via Trust Anchor Locators (TALs) {{RFC8630}} or updated via Trust Anchor Key (TAK) rollovers {{RFC9691}}):

* `ski`: The 20-octet `SubjectKeyIdentifier` of the Trust Anchor public key, computed as the 160-bit SHA-1 hash of the `subjectPublicKey` BIT STRING value per Section 4.8.2 of {{RFC6487}}. This identifier is independent of local TAL file formatting and aligns with CCR's `TrustAnchorState`.
* `certificate`: An OPTIONAL `ObjectRef` identifying the self-signed TA certificate used as input during the run. If no TA certificate was available, this field MUST be omitted.

Because TA certificates are not listed on any manifest (whereas TAK signed objects are published on the TA's manifest and appear in normal publication point entries), `trustAnchors` is included in the digest calculations of both `fetchedPublicationPoints` and `adoptedPublicationPoints`.

## `fetchedPublicationPoints` {#sec-fetched}

Contains a summary `digest` and `publicationPoints`, a `SEQUENCE OF FetchedPublicationPoint` listing every candidate manifest present in the RP's raw download view upon completion of synchronization.

Implementations MUST identify candidate manifests by the `.mft` filename suffix without performing cryptographic signature verification or certificate tree traversal. Unparseable or corrupted `.mft` files MUST still be included using the digest of their raw held bytes. If a repository is materialized more than once during a single run, every evaluated candidate manifest MUST be listed. Transport selection, RRDP session/serial values, and synchronization error codes are excluded.

Each `FetchedPublicationPoint` contains:

* `point`: The `PublicationPointRef` of the candidate manifest.
* `problems`: An OPTIONAL `SEQUENCE OF FileProblem` capturing local file inconsistencies so that missing or corrupted payload files are not masked by matching manifest hashes.

To populate `problems`, the RP parses the CMS wrapper {{RFC6488}} and Manifest payload {{RFC9286}} without verifying signatures and compares each entry in `fileList` against the raw download view:

* If a listed file is absent, record `FileProblem` with `uri` set to its full rsync URI, `kind` set to `missing(0)`, and `heldHash` omitted.
* If a listed file is present but its raw-byte digest differs from the manifest entry, record `uri`, `kind` set to `hashMismatch(1)`, and `heldHash` set to the digest of the locally held raw bytes.
* If the candidate manifest cannot be parsed sufficiently to extract `fileList`, record a single `FileProblem` with `uri` set to `manifestUri`, `kind` set to `unparseable(2)`, and `heldHash` omitted.

Files not listed on any candidate manifest MUST NOT be recorded. When no consistency problems exist, `problems` MUST be omitted.

`fetchedPublicationPoints.digest` MUST be computed using `hashAlg` over the concatenation of the complete DER encoding of `trustAnchors` and the complete DER encoding of `fetchedPublicationPoints.publicationPoints` (including any `problems` fields).

## `failedFetches` {#sec-failed}

A `SEQUENCE OF FailedFetch` recording one entry per failed candidate evaluation on a traversed CA publication point under Section 6 of {{RFC9286}}. Each `FailedFetch` contains:

* `caCertificate`: The `ObjectRef` of the CA certificate whose publication point experienced the failed fetch.
* `reason`: A `FetchFailureReason` classifying the failure:
  * `unavailable(0)`: No new candidate manifest could be obtained or read for this run (including sync failures where the raw download view retained prior state).
  * `invalid(1)`: A candidate manifest was obtained but failed structural, CMS, signature, EE certificate, CRL revocation, manifest number, or filename validation checks.
  * `stale(2)`: The candidate manifest passed structural and cryptographic checks, but the validation time is before `thisUpdate` or after `nextUpdate`.
  * `incomplete(3)`: The candidate manifest was valid and current, but one or more listed files were missing or failed hash verification, or the applicable CRL was omitted.
* `failed`: An OPTIONAL `PublicationPointRef` identifying the rejected candidate manifest.
* `fallback`: An OPTIONAL `PublicationPointRef` identifying the previously cached manifest adopted in place of current data.

When multiple failure conditions apply simultaneously, implementations MUST assign `reason` in the strict precedence order `unavailable`, `invalid`, `stale`, `incomplete`. {{tab-failed-fetch}} summarizes field population across operational cases.

| Case | `reason` | `failed` | `fallback` |
|---|---|---|---|
| Sync failed, old used | `unavailable` | Omitted | Old manifest |
| New rejected, fallback | `invalid`, `stale`, or `incomplete` | New manifest | Old manifest |
| New rejected, no cache | `invalid`, `stale`, or `incomplete` | New manifest | Omitted |
| None fetched, no cache | `unavailable` | Omitted | Omitted |
| New manifest adopted | *(No entry)* | -- | -- |
{: #tab-failed-fetch title="Populating FailedFetch Fields"}

If multiple distinct candidate manifests are rejected for the same CA in one run (e.g., across RRDP and rsync fallback), a separate `FailedFetch` entry MUST be recorded for each rejected candidate. When no failed fetches occur, `failedFetches` MUST be encoded as an empty sequence.

## `adoptedPublicationPoints` {#sec-adopted}

Contains a summary `digest` and `publicationPoints`, a `SEQUENCE OF AdoptedPublicationPoint` recording every CA publication point adopted during certificate tree traversal—both newly fetched manifests passing publication-point checks and previously cached manifests retained via fallback. Untraversed publication points and publication points abandoned with no usable fallback MUST NOT be included.

Each `AdoptedPublicationPoint` contains:

* `point`: The `PublicationPointRef` of the adopted manifest.
* `parentManifestHash`: An OPTIONAL `Digest` recording the `point.manifestHash` of the adopted parent publication point from which the RP traversed into `point`.

For a root publication point reached directly from a Trust Anchor certificate in `trustAnchors`, `parentManifestHash` MUST be omitted. For every subordinate publication point, `parentManifestHash` MUST be present and MUST equal the `point.manifestHash` of the adopted parent entry in `adoptedPublicationPoints` whose subordinate CA certificate led to `point` (if multiple valid parent paths exist, record the parent actually traversed).

`adoptedPublicationPoints.digest` MUST be computed using `hashAlg` over the concatenation of the complete DER encoding of `trustAnchors` and the complete DER encoding of `adoptedPublicationPoints.publicationPoints` (including `parentManifestHash`).

## Reference Types and Canonicalization Rules {#sec-canonical}

CIR uses two elementary reference types: `PublicationPointRef` (`manifestUri` and `manifestHash`) for manifests, and `ObjectRef` (`uri` and `hash`) exclusively for TA certificates in `trustAnchors` and CA certificates in `failedFetches`. Two references with identical URIs but different hashes MUST be treated as distinct entries.

To ensure identical input evidence yields identical digests and encodings across independent implementations, producers MUST enforce the following rules:

1. **Deterministic Ordering:** Repeating collections MUST NOT contain duplicate elements. Digested collections MUST be sorted in ascending unsigned byte order, aligning with CCR {{I-D.ietf-sidrops-rpki-ccr}}:
   * `fetchedPublicationPoints.publicationPoints` and `adoptedPublicationPoints.publicationPoints` MUST be sorted by `point.manifestHash`, breaking ties by `point.manifestUri` in ASCII byte order and, for `adoptedPublicationPoints`, then by `parentManifestHash` (omitted ordered before present).
   * `trustAnchors` MUST be sorted by `ski`, breaking ties by `certificate.hash` and `certificate.uri` if present.
   * `problems` within a `FetchedPublicationPoint` MUST be sorted by `uri` in ASCII byte order.
   * `failedFetches` is excluded from digest calculations and has no ordering requirement beyond uniqueness.
2. **Raw-Byte Hashing:** All digests (`manifestHash`, `parentManifestHash`, `hash`, `heldHash`) MUST be computed over the exact raw bytes held by the RP without parsing and re-encoding, even for malformed objects.
3. **Verbatim URIs:** All `URI` values MUST preserve the exact published character sequence without case folding, percent-encoding normalization, or path rewriting.
4. **Empty Collections:** Any `OPTIONAL` collection (`problems`) with zero elements MUST be omitted rather than encoded as an empty sequence. Any non-optional collection (`trustAnchors`, `publicationPoints`, `failedFetches`) with zero elements MUST be encoded as an empty DER `SEQUENCE` (`0x30 0x00`).

# Operational Considerations {#sec-ops}

TBD.

# Security Considerations {#sec-security}

TBD.

# IANA Considerations {#sec-iana}

## SMI Security for S/MIME Registries {#sec-iana-smime}

IANA is requested to allocate the following object identifiers referencing this document:

* In the "SMI Security for S/MIME Module Identifier" registry (`1.2.840.113549.1.9.16.0`): `TBD` for `id-mod-rpkiCIR-2026` ({{sec-content}}).
* In the "SMI Security for S/MIME CMS Content Type" registry (`1.2.840.113549.1.9.16.1`): `TBD` for `id-ct-rpkiCanonicalInputRepresentation` ({{sec-content-type}} and {{sec-content}}).

## Media Types {#sec-iana-media}

IANA is requested to register two media types in the "Media Types" registry per {{RFC6838}}, mirroring CCR {{I-D.ietf-sidrops-rpki-ccr}}:

* **`application/rpki-cir`** — Type/Subtype: `application`/`rpki-cir`; Parameters: N/A; Encoding: binary (DER-encoded ASN.1 in CMS `ContentInfo`); Security: {{sec-security}}; Interoperability/Fragment: N/A; Specification: This document; Applications: RPKI RP implementations, operators, and diagnostic tools exchanging canonical input records; Magic number: N/A; File extension: `.cir`; Macintosh type: N/A; Contact: IETF SIDROPS Working Group (`sidrops@ietf.org`); Intended usage: COMMON (Restrictions: N/A); Author/Change controller: IETF SIDROPS Working Group / IETF.
* **`application/rpki-cir+gzip`** — Type/Subtype: `application`/`rpki-cir+gzip`; Parameters: N/A; Encoding: binary (gzip-compressed `application/rpki-cir`); Security: {{sec-security}} and {{RFC6713}}; Interoperability/Fragment: N/A; Specification: This document; Applications: RPKI RP implementations, operators, and diagnostic tools archiving or transferring compressed canonical input records; Magic number: `0x1f, 0x8b`; File extension: `.cir.gz`; Macintosh type: N/A; Contact: IETF SIDROPS Working Group (`sidrops@ietf.org`); Intended usage: COMMON (Restrictions: N/A); Author/Change controller: IETF SIDROPS Working Group / IETF.

## RPKI Repository Name Schemes {#sec-iana-ext}

IANA is requested to register the filename extension `.cir` for "Canonical Input Representation" (referencing this document) in the "RPKI Repository Name Schemes" registry {{RFC6481}}.

--- back

# Acknowledgements
{:numbered="false"}

The authors would like to thank members of the IETF SIDROPS Working Group for discussions on RPKI Relying Party consistency and canonical cache representations.
