---
title: "A Canonical Input Representation (CIR) for Resource Public Key Infrastructure (RPKI) Relying Parties"
abbrev: "RPKI Canonical Input Representation"
docname: draft-tbd-sidrops-rpki-cir-00
category: std
ipr: trust200902
area: ops
workgroup: SIDROPS
keywords:
  - RPKI
  - relying party
  - canonical input representation
  - manifest
  - validation discrepancy
---

# Abstract

Independently implemented and operated Resource Public Key Infrastructure (RPKI) Relying Parties (RPs) frequently derive different validated outputs from the global RPKI repository system. While the Canonical Cache Representation (CCR) enables direct comparison of RP validation outputs to detect discrepancies, output comparison alone cannot determine where a discrepancy arose. Because rejected and failed candidate objects are discarded prior to output generation, an output representation preserves no record of whether two RPs observed different repository data, made different fallback selections from identical data, or validated identical inputs differently.

This document specifies the RPKI Canonical Input Representation (CIR), an optional, Distinguished Encoding Rules (DER) encoded diagnostic format encapsulated in a Cryptographic Message Syntax (CMS) `ContentInfo` container that complements CCR on the input side. Representing each publication point by its manifest, a CIR record captures three categories of evidence for a single RP validation run: the publication points present in the RP's raw download view, the publication points where a failed fetch occurred together with the resulting fallback decision, and the publication points adopted for object validation. Used alongside the CCR from the same run, CIR provides an interoperable evidence chain for locating RPKI discrepancies across implementations without modifying existing publication, synchronization, or validation protocols.

# Status of This Memo

This Internet-Draft is submitted in full conformance with the provisions of BCP 78 and BCP 79.

Internet-Drafts are working documents of the Internet Engineering Task Force (IETF). Note that other groups may also distribute working documents as Internet-Drafts. The list of current Internet-Drafts is at https://datatracker.ietf.org/drafts/current/.

Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as "work in progress."

# 1. Introduction

## 1.1. Operational Context and Output Discrepancies

Multiple independent Resource Public Key Infrastructure (RPKI) [RFC6480] Relying Party (RP) implementations are in production use across the Internet, and operators often run more than one implementation for resilience.

In practice, distinct RP implementations operating against the global RPKI repository system regularly produce divergent validation outputs. Measurements of four major RP implementations running side by side have shown differences of more than 7,000 Validated ROA Payloads (VRPs) across over 8,000 IP prefixes [CURE] [CURE-BLOG], along with dozens of undocumented behavioral differences [FAULT-DRAFTS]. Post-mortem analyses of production incidents [RIPE-2020] [RIPE-2021] confirm that such divergence directly causes routing inconsistency, where a route announcement is accepted as RPKI-valid by one router while rejected as RPKI-invalid by another router [RFC6811] within the same network or in an adjacent network.

## 1.2. The Attribution Problem

In each validation run, an RP derives routing validation outputs from global repositories through three logical stages:

* **Observation:** Synchronizing and materializing raw repository objects locally.
* **Selection:** Evaluating candidate publication points and deciding whether to adopt newly fetched data, fall back to previously cached objects, or abandon a publication point.
* **Validation:** Verifying signatures, certificate paths, and payload constraints over the adopted objects to produce final outputs.

When two RPs produce different outputs, operators and implementers must first determine whether the RPs observed different repository data, made different selection decisions from the same data, or produced different validation results from identical inputs.

The Canonical Cache Representation (CCR) [I-D.ietf-sidrops-rpki-ccr] standardizes the representation of RP validation outputs, making output discrepancies straightforward to detect. However, detecting a difference does not locate its cause. Because candidate objects that fail checks or trigger fallback are silently discarded during processing, the output state erases the fault context. Without input-side evidence, every discrepancy looks like a validator bug, forcing operators and developers to inspect incompatible, implementation-specific logs and trace code paths that may in fact be operating correctly [CURE] [FAULT-DRAFTS].

## 1.3. Limitations of Existing Information

Existing protocol metadata and external monitoring archives cannot supply this missing evidence. The global RPKI has no atomic snapshot; during a single validation run, an RP contacts hundreds of repositories incrementally and routinely retains previously cached data when errors occur.

First, repository transport identifiers do not reliably identify data content. In the RPKI Repository Delta Protocol (RRDP) [RFC8182], session identifiers and serial numbers are not content-addressed; operational incidents have been documented in which identical RRDP session and serial values corresponded to different object contents [RFC9697]. The rsync transport provides no version identifiers at all.

Second, cache fallback masks distinct root causes behind identical outputs. Suppose one RP fails to retrieve a new manifest over the network, while another retrieves it, rejects it under manifest number or filename rules [RFC9981], and falls back to an older manifest. Both RPs end up using the exact same cached objects, yet the root causes and fixes are completely different.

Third, public RPKI historical archives [RIPE-ARCHIVE] [RPKIVIEWS-RRDP] record only what an external collector observed at its own vantage point and polling schedule. They cannot prove which bytes a specific RP instance actually held or selected during a given run.

## 1.4. Scope and Goals of CIR

Investigating discrepancies across implementations involves network operators, RP software maintainers, Certification Authorities (CAs), repository operators, and measurement platforms. Proprietary debug logs cannot support automated comparison across these boundaries. Interoperable attribution requires prior agreement on canonical semantics and encoding rules, including hashing raw held bytes rather than re-encoded structures, preserving URIs verbatim, enforcing deterministic set ordering, and encoding empty sets uniformly so that implementation conventions do not generate false mismatches.

This document defines the Canonical Input Representation (CIR) to supply the input-side counterpart to CCR. CIR does not alter RPKI publication, repository synchronization, or certificate and object validation procedures. It defines an optional, self-contained DER-encoded export format that enables deterministic comparison of what an RP observed, where fetch failures and fallbacks occurred, and which publication points entered validation.

# 2. Requirements Language and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

This document uses the terminology of [RFC6480], [RFC9286], and [I-D.ietf-sidrops-rpki-ccr]. In addition, the following terms apply:

* **Publication Point:** The repository location holding the set of RPKI signed objects, certificates, and Certificate Revocation Lists (CRLs) published by a single CA instance and enumerated by that CA's manifest [RFC9286].
* **Raw Download View:** The logical mapping from object URIs to raw bytes held locally by an RP upon completion of repository synchronization, prior to certificate tree traversal or cryptographic verification.
* **Previously Cached Objects:** The historically validated manifest and associated publication point objects retained per CA by an RP for fallback use upon a failed fetch as specified in Section 6.6 of [RFC9286]. This term is distinct from the final validated cache state represented by CCR at the end of a validation run.
* **Failed Fetch:** An unsuccessful attempt to acquire a complete, valid, and current set of publication point objects as defined in Section 6 of [RFC9286].

# 3. Conceptual Model

## 3.1. Three Categories of Input Evidence

A CIR record captures three categories of input evidence for a single validation run, aligned with the boundaries between observation, selection, and validation:

1. **Fetched Publication Points (`fetchedPublicationPoints`):** All candidate publication points present in the RP's raw download view after synchronization.
2. **Failed Fetches (`failedFetches`):** Every traversed CA publication point where the RP could not adopt current repository data, recording the failure reason, any rejected candidate manifest, and any fallback manifest selected from previously cached objects.
3. **Validated Publication Points (`validatedPublicationPoints`):** Every traversed CA publication point whose manifest passed publication-point checks and was formally adopted as input for payload object validation.

In this document, `validatedPublicationPoints` denotes publication points whose manifests were accepted to supply objects to the validator, rather than a post-validation set of individual signed objects.

Because `fetchedPublicationPoints` and `validatedPublicationPoints` typically contain tens of thousands of entries, each carries a digest for fast comparison: when digests match, the entire category can be skipped; when digests differ, the underlying sets are compared to isolate differing publication points. Under normal operating conditions, `failedFetches` contains few or no entries and is compared directly entry by entry without a separate digest.

## 3.2. Representing Publication Points by Manifests

CIR uses the publication point as its unit of representation. In the RPKI, each CA publication point contains a manifest that enumerates the filename and cryptographic hash of every issued file at that publication point, including the CRL, Route Origin Authorizations (ROAs), Autonomous System Provider Authorizations (ASPAs), and subordinate CA certificates. A manifest's rsync URI identifies the publication point, and the cryptographic hash of the manifest's raw bytes commits to the entire publication point's contents. CIR therefore represents each publication point by a reference to its manifest.

Under steady-state operation, a publication point corresponds to a single manifest reference. When multiple candidate manifests exist simultaneously at the same publication point, such as during a manifest filename transition or across multiple materializations within one run, each candidate manifest is recorded as a distinct entry. Trust Anchors, configured via Trust Anchor Locators (TALs) [RFC8630] or updated via Trust Anchor Key (TAK) rollovers [RFC9691], together with their self-signed Trust Anchor (TA) certificates, do not belong to any publication point and are recorded separately by public key identifier and certificate reference. By contrast, TAK signed objects themselves are published at the TA's own publication point and listed on the TA's manifest, and are therefore covered by normal publication point entries.

Representing publication points by manifests provides three architectural properties:

* **Transport Independence:** Objects distributed via RRDP carry rsync URIs in RPKI certificates and manifests. Whether an RP retrieves data via RRDP snapshots, RRDP deltas, or rsync, two RPs holding the same manifest and consistent underlying files produce identical CIR entries.
* **Publication-Point Attribution Granularity:** Because all three categories reference publication points uniformly, set differences between two CIR records directly identify the specific publication points and processing stage where divergence occurred.
* **Correspondence with CCR:** CCR summarizes a validated cache using a set of manifest instances. Using manifest hashes in CIR allows direct entry-by-entry correlation between CIR and CCR.

## 3.3. Logical Data Layers in an RP

The three CIR categories correspond to three logical data layers in RP processing:

* **Raw Download View:** The unverified files materialized from repositories. When synchronization with a repository fails during a run, this view typically retains the files materialized during a prior run.
* **Fallback Cache:** The CA-scoped store of previously cached objects verified in earlier runs and consulted only when a failed fetch occurs.
* **Adopted Input Baseline:** The set of manifests selected across all traversed CAs during the current run, drawn either from newly fetched data or from the fallback cache.

Many RP implementations already maintain a separation between unverified synchronized data and verified state, allowing CIR generation with minimal architectural overhead. However, CIR defines a logical export model and does not mandate a specific internal storage layout.

## 3.4. Fetched Publication Points and File Consistency

`fetchedPublicationPoints` records whether two RPs observed the same candidate publication points after synchronization. Generation scans `.mft` objects in the raw download view without performing signature verification or certificate tree traversal. Every candidate manifest in the raw download view is listed, regardless of whether it is subsequently adopted, rejected, or never reached during traversal. Transport protocol selection, RRDP session and serial numbers, and synchronization error codes are excluded.

Comparing manifest hashes alone is insufficient to establish identical observation. One RP might hold an intact manifest alongside a truncated or missing ROA file, whereas another RP holds both the identical manifest and the complete ROA file. If only manifest hashes were recorded, both RPs would appear to have observed identical data, and the first RP's subsequent fallback would be misattributed to a selection rule difference. Each entry in `fetchedPublicationPoints` therefore carries an optional list of file consistency problems identifying files listed in the manifest that are missing from the raw download view or whose held byte hashes do not match the manifest file list. Detecting these problems requires only parsing the manifest file list and hashing local files, without cryptographic verification.

## 3.5. Failed Fetches and Fallback Decisions

Section 6 of [RFC9286] defines a fetch as an operation to acquire the complete set of files at the publication point indicated by the `id-ad-rpkiManifest` Subject Information Access (SIA) pointer of a CA certificate. Under Sections 6.2 through 6.6 of [RFC9286], a failed fetch occurs for a traversed CA instance whenever any of the following conditions holds:

* No manifest is available, or the candidate manifest fails structural, signature, End-Entity (EE) certificate, sequence number, or filename validation checks;
* The candidate manifest's EE certificate is revoked on the applicable CRL, or the CRL issued by that CA is omitted from the manifest;
* The candidate manifest is outside its validity interval; or
* One or more files listed on the candidate manifest are missing locally or fail hash comparison against the manifest.

Upon a failed fetch, Section 6.6 of [RFC9286] specifies that the RP should continue to use previously cached objects for that CA instance until they expire or are replaced by a subsequent successful fetch.

`failedFetches` records one entry per failed candidate evaluation on a traversed CA, capturing the CA certificate reference, one of four standardized failure reasons (`unavailable`, `invalid`, `stale`, or `incomplete`), the failed candidate manifest if present, and the fallback manifest if retained.

Together, `fetchedPublicationPoints` and `failedFetches` separate data availability from validation policy. When repository synchronization fails and the raw download view retains a prior manifest, that prior manifest still appears in `fetchedPublicationPoints`, while `failedFetches` records an entry with reason `unavailable` and the retained manifest as `fallback`. This explicitly distinguishes an RP that never obtained new repository data (`unavailable`) from an RP that obtained new data and rejected it (`invalid`, `stale`, or `incomplete`).

## 3.6. Validated Publication Points

`validatedPublicationPoints` records the manifest ultimately adopted for every CA publication point reached during certificate tree traversal, whether newly fetched or retained via fallback. Publication points that were not traversed, as well as publication points abandoned because a failed fetch occurred with no usable fallback, are excluded.

Under the all-or-nothing publication point semantics of [RFC9286], adopting a manifest implies adopting every file listed on it; individual payload objects therefore need not be enumerated in CIR. Once a manifest is adopted, the validation failure of an individual non-CA signed object listed on that manifest does not remove the publication point from `validatedPublicationPoints`; object-level outcomes are captured in CCR. Conversely, if a subordinate CA certificate listed on an adopted manifest fails validation, the child publication point designated by that subordinate CA certificate is not traversed and consequently does not appear in `validatedPublicationPoints`.

RPKI publication URIs do not reflect the certificate hierarchy, particularly when delegated CAs host repositories under independent domains. Each entry in `validatedPublicationPoints` therefore also records the manifest hash of the parent publication point from which the RP traversed into it, omitting this link only for root publication points directly under a Trust Anchor certificate. Recording parent linkage captures the RP's actual publication-point traversal tree directly in CIR, enabling tools to collapse omitted downstream subtrees and locate a diverging parent-child edge without retrieving raw manifests or certificates from an archive.

## 3.7. Relationship Among Categories and Interaction with CCR

Each of the three CIR categories is recorded completely and independently so readers do not need to derive one section from another. Conceptually, the categories satisfy the following set relationship:

```
validated = fetched - untraversed - failed + fallback
```

Untraversed publication points present in the raw download view arise from three sources:

1. An upstream CA certificate failed validation, preventing traversal of its entire subordinate subtree.
2. An orphaned publication point remains in local storage after no valid parent certificate references it.
3. A parent CA experienced a failed fetch and fell back to an older manifest; in accordance with Section 6.6 of [RFC9286], newly issued subordinate CAs appearing only in the rejected newer manifest are not traversed until a subsequent fetch succeeds.

CIR is specified as a standalone companion specification to CCR [I-D.ietf-sidrops-rpki-ccr] rather than an extension to CCR for two reasons:

* **Distinct Semantics:** CCR represents post-validation cache state; two RPs that derive identical validated outputs produce identical CCRs. CIR captures pre-validation observation and selection evidence, which can differ substantially even when two RPs produce identical CCRs.
* **Decoupled Export:** CCR is suited to lightweight routine state monitoring and router-cache auditing, whereas CIR retains unverified candidates and diagnostic failure records. Separating the specifications allows operators to configure CIR export frequency and retention independently.

At the data level, CIR can optionally record the hash of the CCR file from the same validation run in `ccrHash`, allowing tools to confirm that both files come from the same run without requiring any changes to CCR. Both formats represent publication points via manifests: while CCR's `ManifestState` records a flat set of manifest instances, `validatedPublicationPoints` additionally preserves the parent-child traversal tree across publication points, and its set of adopted manifest hashes mirrors CCR's `ManifestState` as a built-in self-consistency check for a single RP run. Together, CIR and CCR trace a continuous evidence chain from fetched publication points, through failed fetches and adopted publication points, to CCR manifest state and final VRPs.

# 4. CIR Specification

This section specifies the fields, semantics, digest inputs, and canonicalization rules of a CIR object. Appendix A provides the normative ASN.1 module.

## 4.1. Basic Reference Types

CIR defines two elementary object reference structures:

* **`PublicationPointRef`:** Consists of `manifestUri` and `manifestHash`. `manifestUri` is the verbatim rsync publication URI of the manifest identifying the publication point, and `manifestHash` is the digest of the manifest's raw DER bytes.
* **`ObjectRef`:** Consists of `uri` and `hash`, used exclusively to reference TA certificates in `trustAnchors` and issuing CA certificates in `failedFetches`.

Two references with identical URIs but different hashes MUST be treated as distinct entries.

## 4.2. CMS Encapsulation and Top-Level Structure

Aligning with CCR [I-D.ietf-sidrops-rpki-ccr], a serialized CIR object MUST be encapsulated in a DER-encoded Cryptographic Message Syntax (CMS) `ContentInfo` structure [RFC5652] [RFC6268] as follows:

* `contentType` MUST be `id-ct-rpkiCanonicalInputRepresentation` (`1.2.840.113549.1.9.16.1.TBD`).
* `content` MUST carry the `RpkiCanonicalInputRepresentation` value.

Like CCR, a CIR object uses bare `ContentInfo` framing for self-identification rather than CMS `SignedData`. The logical hierarchy is as follows:

```
ContentInfo
 +-- contentType  id-ct-rpkiCanonicalInputRepresentation
 +-- content      RpkiCanonicalInputRepresentation
    +-- version                 INTEGER (DEFAULT 0)
    +-- hashAlg                 OBJECT IDENTIFIER
    +-- producedAt              GeneralizedTime
    +-- ccrHash                 Digest (OPTIONAL)
    +-- trustAnchors            SEQUENCE OF TrustAnchorInput
    +-- fetchedPublicationPoints FetchedPublicationPoints
    |  +-- digest               Digest
    |  +-- publicationPoints    SEQUENCE OF FetchedPublicationPoint
    +-- failedFetches           SEQUENCE OF FailedFetch
    +-- validatedPublicationPoints ValidatedPublicationPoints
       +-- digest               Digest
       +-- publicationPoints    SEQUENCE OF ValidatedPublicationPoint
```

In version `0` of this specification, `hashAlg` MUST be `id-sha256` (`2.16.840.1.101.3.4.2.1`) [RFC4055]. `producedAt` records the UTC timestamp at which the CIR record was generated. When a CCR record is generated for the same validation run, `ccrHash` SHOULD be present and MUST contain the digest of the complete DER-encoded CCR `ContentInfo` object.

Neither `producedAt` nor `ccrHash` is included in the calculation of `fetchedPublicationPoints.digest` or `validatedPublicationPoints.digest`.

## 4.3. Trust Anchors (`trustAnchors`)

`trustAnchors` contains one `TrustAnchorInput` entry for each configured Trust Anchor:

* `ski`: The 20-octet `SubjectKeyIdentifier` of the Trust Anchor public key, computed as the 160-bit SHA-1 hash of the value of the `subjectPublicKey` BIT STRING in accordance with Section 4.8.2 of [RFC6487]. This identifier is derivable directly from the configured TAL [RFC8630] or active Trust Anchor key [RFC9691] even when no TA certificate is obtained, is unaffected by local TAL file formatting, and aligns directly with CCR's `TrustAnchorState`.
* `certificate`: An OPTIONAL `ObjectRef` identifying the TA certificate used as input during the validation run. If no TA certificate was available, this field MUST be omitted.

Because TA certificates are not listed on any manifest, `trustAnchors` is included in the digest computations of both `fetchedPublicationPoints` and `validatedPublicationPoints`.

## 4.4. Fetched Publication Points (`fetchedPublicationPoints`)

`fetchedPublicationPoints` contains a summary `digest` and `publicationPoints`, a list of `FetchedPublicationPoint` entries covering every candidate manifest present in the RP's raw download view upon completion of synchronization.

Implementations MUST identify candidate manifests in the raw download view by the `.mft` filename suffix without performing cryptographic signature verification or certificate tree traversal. Corrupted or unparseable `.mft` files MUST still be included using the digest of their raw held bytes. If a repository is materialized more than once during a single run, every manifest evaluated as a candidate during the run MUST be listed.

Each `FetchedPublicationPoint` entry contains:

* `point`: The `PublicationPointRef` of the candidate manifest.
* `problems`: An OPTIONAL list of `FileProblem` entries recording local file inconsistencies relative to the manifest's `fileList`.

To populate `problems`, the RP parses the CMS wrapper [RFC6488] and Manifest payload [RFC9286] of the candidate manifest without verifying signatures, and compares each entry in `fileList` against the raw download view:

* If a listed file is absent from the raw download view, a `FileProblem` entry MUST be recorded with `uri` set to the file's full rsync URI, `kind` set to `missing(0)`, and `heldHash` omitted.
* If a listed file is present in the raw download view but the digest of its raw bytes differs from the hash recorded in the manifest, a `FileProblem` entry MUST be recorded with `uri` set to the file's full rsync URI, `kind` set to `hashMismatch(1)`, and `heldHash` set to the digest of the locally held raw bytes.
* If the candidate manifest itself cannot be parsed sufficiently to extract its `fileList`, a single `FileProblem` entry MUST be recorded with `uri` set to the manifest's own `manifestUri`, `kind` set to `unparseable(2)`, and `heldHash` omitted.

Files present in the raw download view that are not listed on any candidate manifest are ignored by validation under [RFC9286] and MUST NOT be recorded in `problems`. When a candidate manifest has no consistency problems, the `problems` field MUST be omitted.

## 4.5. Failed Fetches (`failedFetches`)

`failedFetches` records a `FailedFetch` entry for each traversed CA publication point that experienced a failed fetch under Section 6.6 of [RFC9286]. Each entry contains:

* `caCertificate`: The `ObjectRef` of the CA certificate whose publication point experienced the failed fetch.
* `reason`: A `FetchFailureReason` value classifying the failure:
  * `unavailable(0)`: No new candidate manifest could be obtained or read for this run, including cases where repository synchronization failed and the raw download view retained prior state.
  * `invalid(1)`: A candidate manifest was obtained but failed structural, CMS, signature, EE certificate, CRL revocation, manifest number, or filename validation checks.
  * `stale(2)`: The candidate manifest passed structural and cryptographic validation checks, but the validation time is before `thisUpdate` or after `nextUpdate`.
  * `incomplete(3)`: The candidate manifest was valid and current, but one or more files listed on it were missing or failed hash verification, or the CA's applicable CRL was omitted from the manifest.
* `failed`: An OPTIONAL `PublicationPointRef` identifying the rejected candidate manifest.
* `fallback`: An OPTIONAL `PublicationPointRef` identifying the previously cached manifest adopted in place of current data.

If a candidate manifest satisfies multiple failure conditions simultaneously, implementations MUST assign `reason` according to the strict precedence order `unavailable`, `invalid`, `stale`, `incomplete`, selecting the earliest applicable value.

The following table summarizes how `reason`, `failed`, and `fallback` in a `FailedFetch` entry are populated across operational cases for a traversed CA.

| Case | `reason` | `failed` | `fallback` |
|---|---|---|---|
| Sync failed, old used | `unavailable` | Omitted | Old manifest |
| New rejected, fallback | `invalid`, `stale`, or `incomplete` | New manifest | Old manifest |
| New rejected, no cache | `invalid`, `stale`, or `incomplete` | New manifest | Omitted |
| None fetched, no cache | `unavailable` | Omitted | Omitted |
| New manifest adopted | *(No entry)* | -- | -- |

If an RP evaluates and rejects multiple candidate manifests for the same CA within a single run, such as an invalid candidate from RRDP followed by a distinct invalid candidate from an rsync fallback attempt, a separate `FailedFetch` entry MUST be recorded for each rejected candidate using the same `caCertificate`. When no failed fetches occur during a run, `failedFetches` MUST be encoded as an empty sequence.

## 4.6. Validated Publication Points (`validatedPublicationPoints`)

`validatedPublicationPoints` contains a summary `digest` and `publicationPoints`, a list of `ValidatedPublicationPoint` entries recording every CA publication point adopted during certificate tree traversal together with its parent traversal link.

Both newly fetched manifests that passed publication-point checks and previously cached manifests adopted via fallback after a failed fetch MUST be included. Publication points that were not reached during certificate tree traversal, or that were abandoned with no usable fallback, MUST NOT be included.

Each `ValidatedPublicationPoint` entry contains:

* `point`: The `PublicationPointRef` of the adopted manifest.
* `parentManifestHash`: An OPTIONAL `Digest` recording the `manifestHash` of the parent publication point from which the RP traversed into `point`.

For a root publication point reached directly from a Trust Anchor certificate in `trustAnchors`, `parentManifestHash` MUST be omitted. For every subordinate publication point, `parentManifestHash` MUST be present and MUST equal the `point.manifestHash` of the adopted parent publication point in `validatedPublicationPoints` whose subordinate CA certificate led to `point`. If multiple valid parent paths exist to the same publication point, the RP MUST record the parent publication point actually traversed during validation.

## 4.7. Digest Calculation

Both `fetchedPublicationPoints.digest` and `validatedPublicationPoints.digest` are computed using the hash algorithm identified by `hashAlg`:

* `fetchedPublicationPoints.digest` MUST be computed over the concatenation of the complete DER encoding of `trustAnchors` and the complete DER encoding of `fetchedPublicationPoints.publicationPoints`, including any `problems` fields present on those entries.
* `validatedPublicationPoints.digest` MUST be computed over the concatenation of the complete DER encoding of `trustAnchors` and the complete DER encoding of `validatedPublicationPoints.publicationPoints`, including any `parentManifestHash` fields present on those entries.

Both digests are deterministically recomputable from the contents of the CIR object itself.

## 4.8. Canonicalization Rules

To guarantee that identical input evidence yields identical digests and consistent encodings across independent implementations, producers MUST enforce the following rules:

1. **Deterministic Ordering:** Repeating collections MUST NOT contain duplicate elements. Collections included in digest computations MUST be sorted in ascending unsigned byte order as follows, aligning with the ordering conventions of CCR [I-D.ietf-sidrops-rpki-ccr]:
   * `fetchedPublicationPoints.publicationPoints` and `validatedPublicationPoints.publicationPoints` MUST be sorted by `point.manifestHash`, breaking ties by `point.manifestUri` in ASCII byte order and, for `validatedPublicationPoints`, then by `parentManifestHash`, with an omitted `parentManifestHash` ordered before a present value.
   * `trustAnchors` MUST be sorted by `ski`, breaking ties by `certificate.hash` and `certificate.uri` if present.
   * `problems` within a `FetchedPublicationPoint` MUST be sorted by `uri` in ASCII byte order.
   * `failedFetches` is excluded from digest calculations and has no ordering requirement beyond element uniqueness.
2. **Raw-Byte Hashing:** All object digests (`manifestHash`, `parentManifestHash`, `hash`, and `heldHash`) MUST be computed over the exact raw bytes held by the RP. Implementations MUST NOT parse and re-encode an object prior to hashing, even if the object is malformed or non-conformant.
3. **Verbatim URIs:** All `URI` fields MUST preserve the exact character sequence as published in certificates, TALs, TAK objects, or manifests, without case folding, percent-encoding normalization, or path rewriting.
4. **Empty Collections:** Any `OPTIONAL` collection (`problems`) that contains zero elements MUST be omitted entirely rather than encoded as an empty sequence. Any non-optional collection (`trustAnchors`, `publicationPoints`, `failedFetches`) that contains zero elements MUST be encoded as an empty DER `SEQUENCE` (`0x30 0x00`).
5. **Timestamp Format:** `producedAt` MUST be encoded as a DER `GeneralizedTime` in UTC, accurate to whole seconds without fractional seconds and terminated by `"Z"` (`YYYYMMDDHHMMSSZ`).

# 5. Discrepancy Attribution and Operational Considerations

## 5.1. Comparing CIR Records

To attribute an output discrepancy between two RPs, an analyst compares their corresponding CIR records by first checking `fetchedPublicationPoints.digest`, `failedFetches`, and `validatedPublicationPoints.digest`. Categories that match require no further inspection; categories that differ classify the discrepancy into one of four cases:

* **Observation Discrepancy (`fetchedPublicationPoints.digest` differs):** Compare the entries in `fetchedPublicationPoints` to find differing publication points and inspect `problems` to distinguish version skew from incomplete downloads. Next, investigate repository reachability, CDN synchronization, polling timing, and transport behavior.
* **Selection Discrepancy (`fetchedPublicationPoints.digest` matches, `failedFetches` differs):** Both RPs held identical raw candidates but made different adoption or fallback choices. Compare `reason`, `failed`, and `fallback` for the differing CAs to identify divergence in manifest validation or cache retention rules.
* **Upstream Validation Discrepancy (both above match, `validatedPublicationPoints.digest` differs):** An upstream CA certificate validated differently on the two RPs, causing its subordinate subtree to be traversed on one RP and skipped on the other, or a publication point was reached via a different parent path. Reconstruct the traversal trees using `parentManifestHash` to collapse omitted downstream subtrees and locate the root differing edge; its `parentManifestHash` directly identifies the adopted parent publication point in `validatedPublicationPoints` where subordinate CA certificate validation diverged, without retrieving raw manifests or certificates from an archive.
* **Object Validation Discrepancy (both digests and `failedFetches` match, CCR differs):** Both RPs delivered identical publication point inputs to object validation. Inspect validation reference timestamps, local override policies such as SLURM [RFC8416], software versions, and signed object validation logic.

When both `fetchedPublicationPoints` and `failedFetches` differ simultaneously, comparison SHOULD begin with `fetchedPublicationPoints`. Additional `FailedFetch` entries carrying reason `unavailable` typically follow directly from missing or stale synchronization state and therefore reflect an underlying observation discrepancy.

In addition, for any single RP run, the set of `point.manifestHash` values in `validatedPublicationPoints` SHOULD match the set of manifest hashes recorded in the bound CCR's `ManifestState`. A mismatch within a single RP instance indicates an internal state-accounting or export defect in that RP.

Appendix B illustrates this attribution workflow with a concrete manifest fallback scenario.

## 5.2. Operational Considerations

### 5.2.1. Pairing Records Across Asynchronous RPs

Independently operated RPs do not synchronize their polling intervals or completion timestamps. When comparing CIR records from two RPs whose `producedAt` timestamps differ by several minutes, normal repository publications occurring during the intervening window will appear as transient differences in `fetchedPublicationPoints`.

Operators and monitoring platforms comparing asynchronous RPs SHOULD pair records with the closest `producedAt` timestamps and evaluate discrepancies across consecutive polling cycles. Publication-point differences in `fetchedPublicationPoints` that converge on the next polling cycle generally represent normal propagation skew, whereas differences that persist across multiple cycles or appear under deterministic repository replay indicate substantive operational or implementation divergence.

### 5.2.2. Generation Cost, Size, and Retention

Because RP implementations already read candidate files and compute SHA-256 digests during routine repository synchronization and manifest verification, generating a CIR record requires only sorting cached references and serializing DER structures, without additional cryptographic signature operations.

At current global RPKI scale of tens of thousands of publication points, an uncompressed CIR record occupies several megabytes and compresses substantially with general-purpose algorithms such as gzip or Zstandard. Because CIR is an optional diagnostic artifact, operators MAY either export CIR alongside every validation run using a rolling retention window such as 24 to 72 hours for post-incident forensics, or retain lightweight top-level digests (`producedAt`, `ccrHash`, `fetchedPublicationPoints.digest`, and `validatedPublicationPoints.digest`) routinely and archive full CIR payloads only when cross-RP CCR divergence or non-empty `failedFetches` events occur.

# 6. Security Considerations

CIR is a read-only diagnostic export format. It does not modify RP validation logic, trust anchor management, or router delivery protocols such as the RPKI-Router Protocol [RFC8210], and therefore introduces no new attack surface into route origin or path validation decisions. Nevertheless, generating, storing, and sharing CIR records entails operational security and privacy considerations.

## 6.1. Disclosure of Local Configuration and Topology

`trustAnchors` and `fetchedPublicationPoints` expose the Subject Key Identifiers of all configured Trust Anchors, the URIs of TA certificates, and every publication point URI present in the RP's raw download view. For operators deploying private RPKI trust anchors or internal publication points, sharing unredacted CIR records externally can reveal internal network naming and routing policy topology.

## 6.2. Exposure of Fallback State and Implementation Fingerprints

`failedFetches` and `validatedPublicationPoints` reveal the exact historical cached manifests on which an RP is currently relying, as well as the specific validation rules under which candidate manifests were rejected. Real-time public exposure of CIR records could allow an adversary to identify when a target operator's RP is pinned to stale cached data [STALLORIS] or to fingerprint its exact RP software version and policy strictness.

## 6.3. Access Control and Transport Integrity

Because of the configuration and operational state revealed by CIR, RP implementations SHOULD NOT expose CIR exports on unauthenticated public endpoints by default. When CIR files are exchanged across administrative domains for collaborative troubleshooting, operators SHOULD use authenticated and encrypted channels.

A CIR object as defined in this document carries no digital signature; its internal digests and `ccrHash` support fast comparison and accidental corruption detection, not cryptographic origin authentication. Where integrity and authenticity across untrusted storage or transport are required, operators MUST rely on secure transport protocols or external cryptographic signatures.

## 6.4. Processing of Unverified Repository Inputs

Generating `fetchedPublicationPoints` requires scanning and structurally parsing candidate `.mft` files from the raw download view without prior signature verification in order to populate `problems`. Implementations MUST enforce strict bounds on ASN.1 parsing depth, object size, and the number of entries in a manifest file list when constructing CIR records so that malformed or maliciously crafted repository files cannot trigger excessive memory allocation or denial of service during diagnostic export.

# 7. IANA Considerations

## 7.1. SMI Security for S/MIME Module Identifier

IANA is requested to allocate an object identifier in the "SMI Security for S/MIME Module Identifier" registry (`1.2.840.113549.1.9.16.0`) for the ASN.1 module defined in Appendix A:

| Decimal | Description | References |
|---|---|---|
| TBD | `id-mod-rpkiCIR-2026` | This document, Appendix A |

## 7.2. SMI Security for S/MIME CMS Content Type

IANA is requested to allocate an object identifier in the "SMI Security for S/MIME CMS Content Type" registry (`1.2.840.113549.1.9.16.1`) for the CIR content type:

| Decimal | Description | References |
|---|---|---|
| TBD | `id-ct-rpkiCanonicalInputRepresentation` | This document, Section 4.2 and Appendix A |

## 7.3. Media Types

IANA is requested to register two media types in the "Media Types" registry in accordance with [RFC6838], mirroring the uncompressed and gzip-compressed media types defined for CCR [I-D.ietf-sidrops-rpki-ccr].

### 7.3.1. `application/rpki-cir`

* **Type name:** `application`
* **Subtype name:** `rpki-cir`
* **Required parameters:** N/A
* **Optional parameters:** N/A
* **Encoding considerations:** binary (DER-encoded ASN.1 wrapped in CMS `ContentInfo`)
* **Security considerations:** See Section 6 of this document.
* **Interoperability considerations:** N/A
* **Published specification:** This document.
* **Applications that use this media type:** RPKI Relying Party implementations, operators, and monitoring tools exchanging canonical input diagnostic records.
* **Fragment identifier considerations:** N/A
* **Additional information:**
  * Magic number(s): N/A
  * File extension(s): `.cir`
  * Macintosh file type code(s): N/A
* **Person & email address to contact for further information:** IETF SIDROPS Working Group (`sidrops@ietf.org`)
* **Intended usage:** COMMON
* **Restrictions on usage:** N/A
* **Author:** IETF SIDROPS Working Group
* **Change controller:** IETF

### 7.3.2. `application/rpki-cir+gzip`

* **Type name:** `application`
* **Subtype name:** `rpki-cir+gzip`
* **Required parameters:** N/A
* **Optional parameters:** N/A
* **Encoding considerations:** binary (gzip-compressed `application/rpki-cir`)
* **Security considerations:** See Section 6 of this document and [RFC6713].
* **Interoperability considerations:** N/A
* **Published specification:** This document.
* **Applications that use this media type:** RPKI Relying Party implementations, operators, and monitoring tools archiving or transferring compressed canonical input diagnostic records.
* **Fragment identifier considerations:** N/A
* **Additional information:**
  * Magic number(s): First two octets are `0x1f, 0x8b`
  * File extension(s): `.cir.gz`
  * Macintosh file type code(s): N/A
* **Person & email address to contact for further information:** IETF SIDROPS Working Group (`sidrops@ietf.org`)
* **Intended usage:** COMMON
* **Restrictions on usage:** N/A
* **Author:** IETF SIDROPS Working Group
* **Change controller:** IETF

## 7.4. RPKI Repository Name Schemes

IANA is requested to register the `.cir` file extension in the "RPKI Repository Name Schemes" registry [RFC6481]:

| Filename Extension | RPKI Object | Reference |
|---|---|---|
| `.cir` | Canonical Input Representation | This document |

# 8. References

## 8.1. Normative References

* **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, DOI 10.17487/RFC2119, March 1997, <https://www.rfc-editor.org/info/rfc2119>.
* **[RFC4055]** Schaad, J., Kaliski, B., and R. Housley, "Additional Algorithms and Identifiers for RSA Cryptography for use in the Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile", RFC 4055, DOI 10.17487/RFC4055, June 2005, <https://www.rfc-editor.org/info/rfc4055>.
* **[RFC5652]** Housley, R., "Cryptographic Message Syntax (CMS)", STD 70, RFC 5652, DOI 10.17487/RFC5652, September 2009, <https://www.rfc-editor.org/info/rfc5652>.
* **[RFC6268]** Schaad, J. and S. Turner, "Additional New ASN.1 Modules for the Cryptographic Message Syntax (CMS) and the Public Key Infrastructure Using X.509 (PKIX)", RFC 6268, DOI 10.17487/RFC6268, July 2011, <https://www.rfc-editor.org/info/rfc6268>.
* **[RFC6480]** Lepinski, M. and S. Kent, "An Infrastructure to Support Secure Internet Routing", RFC 6480, DOI 10.17487/RFC6480, February 2012, <https://www.rfc-editor.org/info/rfc6480>.
* **[RFC6487]** Huston, G., Michaelson, G., and R. Loomans, "A Profile for X.509 PKIX Resource Certificates", RFC 6487, DOI 10.17487/RFC6487, February 2012, <https://www.rfc-editor.org/info/rfc6487>.
* **[RFC6488]** Lepinski, M., Chi, A., and S. Kent, "Signed Object Template for the Resource Public Key Infrastructure (RPKI)", RFC 6488, DOI 10.17487/RFC6488, February 2012, <https://www.rfc-editor.org/info/rfc6488>.
* **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, DOI 10.17487/RFC8174, May 2017, <https://www.rfc-editor.org/info/rfc8174>.
* **[RFC9286]** Austein, R., Huston, G., Kent, S., and M. Lepinski, "Manifests for the Resource Public Key Infrastructure (RPKI)", RFC 9286, DOI 10.17487/RFC9286, June 2022, <https://www.rfc-editor.org/info/rfc9286>.
* **[I-D.ietf-sidrops-rpki-ccr]** Snijders, J., Bakker, B., Bruijnzeels, T., and T. Buehler, "A Profile for Resource Public Key Infrastructure (RPKI) Canonical Cache Representation (CCR)", Work in Progress, Internet-Draft, draft-ietf-sidrops-rpki-ccr-11, July 2026.
* **[ITU.X680]** ITU-T, "Information technology - Abstract Syntax Notation One (ASN.1): Specification of basic notation", ITU-T Recommendation X.680, February 2021.
* **[ITU.X690]** ITU-T, "Information technology - ASN.1 encoding rules: Specification of Basic Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)", ITU-T Recommendation X.690, February 2021.

## 8.2. Informative References

* **[RFC6481]** Huston, G., Loomans, R., and G. Michaelson, "A Profile for Resource Certificate Repository Structure", RFC 6481, DOI 10.17487/RFC6481, February 2012, <https://www.rfc-editor.org/info/rfc6481>.
* **[RFC6713]** Levine, J., "The 'application/zlib' and 'application/gzip' Media Types", RFC 6713, DOI 10.17487/RFC6713, August 2012, <https://www.rfc-editor.org/info/rfc6713>.
* **[RFC6811]** Mohapatra, P., Scudder, J., Ward, D., Bush, R., and R. Austein, "BGP Prefix Origin Validation", RFC 6811, DOI 10.17487/RFC6811, January 2013, <https://www.rfc-editor.org/info/rfc6811>.
* **[RFC6838]** Freed, N., Klensin, J., and T. Hansen, "Media Type Specifications and Registration Procedures", BCP 13, RFC 6838, DOI 10.17487/RFC6838, January 2013, <https://www.rfc-editor.org/info/rfc6838>.
* **[RFC8182]** Bruijnzeels, T., Muravskiy, O., Weber, B., and R. Austein, "The RPKI Repository Delta Protocol (RRDP)", RFC 8182, DOI 10.17487/RFC8182, July 2017, <https://www.rfc-editor.org/info/rfc8182>.
* **[RFC8210]** Bush, R. and R. Austein, "The Resource Public Key Infrastructure (RPKI) to Router Protocol, Version 1", RFC 8210, DOI 10.17487/RFC8210, September 2017, <https://www.rfc-editor.org/info/rfc8210>.
* **[RFC8416]** Ma, D., Mandelberg, D., and T. Bruijnzeels, "Simplified Local Internet Number Resource Management with the RPKI (SLURM)", RFC 8416, DOI 10.17487/RFC8416, August 2018, <https://www.rfc-editor.org/info/rfc8416>.
* **[RFC8630]** Huston, G., Weiler, S., Michaelson, G., Kent, S., and T. Bruijnzeels, "Resource Public Key Infrastructure (RPKI) Trust Anchor Locator", RFC 8630, DOI 10.17487/RFC8630, August 2019, <https://www.rfc-editor.org/info/rfc8630>.
* **[RFC9691]** Martinez, C., Michaelson, G., Harrison, T., Bruijnzeels, T., and R. Austein, "A Profile for Resource Public Key Infrastructure (RPKI) Trust Anchor Keys (TAKs)", RFC 9691, DOI 10.17487/RFC9691, December 2024, <https://www.rfc-editor.org/info/rfc9691>.
* **[RFC9697]** Snijders, J. and T. de Kock, "Detecting RPKI Repository Delta Protocol (RRDP) Session Desynchronization", RFC 9697, DOI 10.17487/RFC9697, December 2024, <https://www.rfc-editor.org/info/rfc9697>.
* **[RFC9981]** Harrison, T., Michaelson, G., and J. Snijders, "Resource Public Key Infrastructure (RPKI) Manifest Number Handling", RFC 9981, DOI 10.17487/RFC9981, May 2026, <https://www.rfc-editor.org/info/rfc9981>.
* **[CURE]** Mirdita, D., Schulmann, H., Vogel, N., and M. Waidner, "The CURE to Vulnerabilities in RPKI Validation", NDSS Symposium 2024, DOI 10.14722/ndss.2024.241093.
* **[CURE-BLOG]** Vogel, N., et al., "Crashing the party - vulnerabilities in RPKI relying party software", APNIC Blog, 1 March 2024, <https://blog.apnic.net/2024/03/01/crashing-the-party-vulnerabilities-in-rpki-rp-software/>.
* **[FAULT-DRAFTS]** Jacobsen, O., Kirsch, T., Schulmann, H., Vogel, N., and M. Waidner, "The Fault in Our Drafts: Vulnerabilities in RPKI Specification and Software", IEEE Symposium on Security and Privacy, 2026.
* **[RIPE-2020]** RIPE NCC, "Lessons Learned on Improving RPKI", RIPE Labs, May 2020, <https://labs.ripe.net/author/nathalie_nathalie/lessons-learned-on-improving-rpki/>.
* **[RIPE-2021]** RIPE NCC, "RPKI Outage Post-Mortem", RIPE Routing Working Group Mailing List, 8 January 2021, <https://www.ripe.net/ripe/mail/archives/routing-wg/2021-January/004219.html>.
* **[RIPE-ARCHIVE]** RIPE NCC, "RPKI Repository Archive Dataset Description", <https://github.com/RIPE-NCC/internet-dataset-descriptions/blob/main/rpki-repo-archive.md>.
* **[RPKIVIEWS-RRDP]** Snijders, J., "Introducing the RPKIViews Raw RRDP Archive", IETF SIDROPS Mailing List, April 2026.
* **[STALLORIS]** Hlavacek, T., Jeitner, P., Mirdita, D., Shulman, H., and M. Waidner, "Stalloris: RPKI Downgrade Attack", 31st USENIX Security Symposium, pp. 4455-4471, August 2022.

# Appendix A. ASN.1 Module

This appendix is normative.

```asn1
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
    validatedPublicationPoints  ValidatedPublicationPoints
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

ValidatedPublicationPoints ::= SEQUENCE {
    digest                    Digest,
    publicationPoints         SEQUENCE OF ValidatedPublicationPoint
}

ValidatedPublicationPoint ::= SEQUENCE {
    point                     PublicationPointRef,
    parentManifestHash    [0] Digest OPTIONAL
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
```

# Appendix B. Worked Example: Manifest Renaming and Fallback

This appendix is informative.

Consider a CA (`CA-X`) that changes its manifest filename while resetting the manifest number in the new manifest (`new.mft`). `RP-1` implements the updated manifest handling rules of [RFC9981] and adopts `new.mft`. `RP-2` enforces legacy rules, treats the reset manifest number under the new filename as invalid, rejects `new.mft`, and falls back to a previously cached manifest (`old.mft`). Both RPs synchronize during the same window and hold identical files in their raw download views, including both `new.mft` and the lingering `old.mft`. The following table summarizes the resulting CIR fields for `CA-X`.

| CIR Field | RP-1 | RP-2 |
|---|---|---|
| `fetched` (`CA-X` entries) | `new.mft`, `old.mft` | `new.mft`, `old.mft` |
| `fetched` digest | `H1` | `H1` (equal) |
| `failedFetches` | Empty | `CA-X`: `invalid`, failed `new.mft`, fallback `old.mft` |
| `validated` (`CA-X` entry) | `new.mft` | `old.mft` |
| `validated` digest | `V1` | `V2` (not equal) |

Comparing the two records immediately yields matching `fetchedPublicationPoints.digest` values (`H1`), ruling out network unreachability, RRDP mirror inconsistency, or truncated downloads. The difference in `failedFetches` classifies the discrepancy as a **Selection Discrepancy** and pinpoints `CA-X`, the `invalid` rejection of `new.mft`, and the fallback to `old.mft`, directing investigation straight to manifest filename and number handling rules.

By contrast, if `RP-2` had instead failed to retrieve `new.mft` due to a network timeout and continued using `old.mft`, both RPs would have produced the exact same output difference as above, yet `fetchedPublicationPoints.digest` would differ and `RP-2` would record `reason: unavailable` with `failed` omitted, directing troubleshooting toward repository connectivity and synchronization scheduling.

# Appendix C. Design Trade-offs and Open Issues

*Note to RFC Editor: Please remove this appendix before publication.*

This initial specification prioritizes a self-contained data model and straightforward comparison semantics. Feedback from the working group and RP implementers is sought on the following areas for potential refinement in future revisions:

* **Compact and Differential Encoding:** Listing full publication point sets independently in `fetchedPublicationPoints`, `validatedPublicationPoints`, and an accompanying CCR keeps each category self-contained and simple to inspect, at the cost of repeating unchanged publication point references. Future revisions could introduce a shared manifest table or differential encoding relative to `validatedPublicationPoints` or CCR.
* **Raw Download View Garbage-Collection Boundaries:** RP implementations vary in when they purge unreferenced or orphaned files from local storage, which can affect untraversed `.mft` entries in `fetchedPublicationPoints`. Implementation experience will inform whether `fetchedPublicationPoints` should distinguish active repository candidates from unreferenced local remnants or specify filtering rules prior to export.
* **Candidate TA Certificates During TAK Rollovers:** Using `ski` in `TrustAnchorInput` identifies the active Trust Anchor key without depending on local `.tal` file bytes. However, during an in-band Trust Anchor Key (TAK) rollover acceptance window [RFC9691], an RP may concurrently fetch a candidate successor TA certificate while still validating with the predecessor TA certificate. Future revisions can evaluate whether observed candidate TA certificates should be recorded separately from the TA certificate used for validation.
* **Transport-Layer Diagnostics:** Metadata such as the transport protocol used per repository, RRDP session and serial numbers, and transport-level fallback events are excluded from content digests because they do not represent data differences, but could be added in an optional diagnostic extension block.
* **Finer-Grained Failure Subcodes:** While the four primary `FetchFailureReason` values ensure deterministic classification, optional secondary subcodes could distinguish specific `invalid` causes such as signature verification failure, EE certificate revocation, or manifest number decrease or reset.
* **Non-Strict Partial Adoption Semantics:** If an implementation operating outside strict [RFC9286] rules discards individual corrupted objects while still adopting unaffected objects from the same publication point, additional annotations would be needed to express partial publication-point adoption.
