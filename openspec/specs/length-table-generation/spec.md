# length-table-generation Specification

## Purpose

Make length tables reproducible and let independent offline consumers reuse x86 selection and layout rules.

## Requirements

### Requirement: Verified reference inputs
The offline generator SHALL verify pinned Zydis and Zycore revisions, input hashes and both profile settings before publication. It MUST record source versions, schema version, profile settings, provenance and required attribution.

#### Scenario: Reference drift
- **WHEN** an input is absent, modified or inconsistent with the manifest
- **THEN** generation fails with the offending input identified and published files unchanged

### Requirement: Reusable offline rules
A versioned export MUST retain mode, ordered selection, legality constraints, field layout and source definition references before length-specific merging. Independent consumers SHALL be able to join each path to the pinned metadata without parsing Lendiza headers or linking either decoder.

#### Scenario: Different instructions share a length
- **WHEN** two source paths share a length rule but have distinct definitions
- **THEN** a second test consumer can recover both references and join their mnemonic, ISA and operand definitions even if the length table shares a leaf

#### Scenario: Unsupported schema or rule
- **WHEN** a consumer encounters an incompatible schema, unknown selector or unresolved conflict
- **THEN** it rejects the input with a diagnostic identifying the version or source path

### Requirement: Deterministic length tables
The Lendiza emitter SHALL produce reproducible tables containing only selection, validity and length data. Ordinary builds and installed headers MUST work independently of the generator, Zydis, Xendiza and offline metadata.

#### Scenario: Freshness check
- **WHEN** identical verified inputs are processed in two separate directories
- **THEN** generated outputs are byte-identical and a read-only check reports stale, missing or obsolete outputs without modifying them

### Requirement: Differential acceptance
The audit MUST account for every reference path in both profiles, report justified unreachable paths separately and compare production results against independent Zydis decoding. Missing evidence, skipped required checks, unexplained gaps, mismatches and false successes MUST fail the alignment gate.

#### Scenario: Equal lengths conceal different paths
- **WHEN** multiple valid paths yield equal lengths
- **THEN** each retains its own coverage evidence including mode, bytes, path, expected and observed result

#### Scenario: Regressed production table
- **WHEN** a selector is lost or a length rule accepts a reserved encoding
- **THEN** coverage reconciliation or negative probes fail and report a reproducible case
