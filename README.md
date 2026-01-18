# AuditorScore

A decentralized security auditor reputation system built on the Stacks blockchain using Clarity smart contracts. This system tracks audit completion rates, vulnerability findings accuracy, and client feedback with multi-signature credibility verification.

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Technical Specifications](#technical-specifications)
- [Installation](#installation)
- [Usage Examples](#usage-examples)
- [Contract Functions](#contract-functions)
- [Deployment Guide](#deployment-guide)
- [Security Notes](#security-notes)
- [License](#license)

## Overview

AuditorScore provides a trustless reputation system for security auditors in the blockchain ecosystem. Clients can verify an auditor's track record before engaging their services, while auditors can build verifiable on-chain credentials based on their performance metrics.

The contract implements a comprehensive scoring system that considers:
- Audit completion rates
- Vulnerability finding accuracy (confirmed vs. reported)
- Client feedback across multiple dimensions
- Multi-signature verification by trusted parties

## Features

### Auditor Registration and Profiles
- Self-registration for security auditors
- Comprehensive profile tracking including total audits, completion rates, and verification status
- On-chain credential building over time

### Audit Lifecycle Management
- Full audit lifecycle tracking: Pending, In-Progress, Completed, Disputed
- Project-specific audit records with client association
- Vulnerability reporting with severity categorization (Low, Medium, High, Critical)

### Reputation Scoring System
- Weighted composite reputation score (0-10000 scale)
  - 30% Audit completion rate
  - 40% Vulnerability accuracy rate
  - 30% Client ratings
- Real-time calculation based on historical performance

### Client Feedback System
- Multi-dimensional feedback: overall rating, accuracy, timeliness, communication
- 1-5 scale ratings with text feedback support
- Self-feedback prevention to maintain integrity

### Multi-Signature Verification
- Trusted verifier network managed by contract owner
- Minimum 2 signatures required for auditor verification
- Verification status displayed in auditor profiles

### Vulnerability Tracking
- Detailed severity breakdown (Low, Medium, High, Critical)
- Client confirmation of reported vulnerabilities
- Accuracy metrics based on confirmed findings

## Technical Specifications

| Specification | Value |
|--------------|-------|
| Blockchain | Stacks |
| Language | Clarity |
| Version | 1.0.0 |
| Min Signatures | 2 |
| Rating Scale | 1-5 |
| Reputation Scale | 0-10000 |

### Error Codes

| Code | Constant | Description |
|------|----------|-------------|
| u1001 | ERR-NOT-AUTHORIZED | Caller lacks required permissions |
| u1002 | ERR-AUDITOR-EXISTS | Auditor already registered |
| u1003 | ERR-AUDITOR-NOT-FOUND | Auditor not found in registry |
| u1004 | ERR-AUDIT-NOT-FOUND | Audit record does not exist |
| u1005 | ERR-INVALID-RATING | Rating value out of valid range |
| u1006 | ERR-ALREADY-VERIFIED | Auditor already verified |
| u1007 | ERR-INSUFFICIENT-SIGNATURES | Not enough verification signatures |
| u1008 | ERR-ALREADY-SIGNED | Verifier has already signed |
| u1009 | ERR-INVALID-STATUS | Invalid audit status transition |
| u1010 | ERR-SELF-FEEDBACK | Cannot provide self-feedback |
| u1011 | ERR-AUDIT-NOT-COMPLETED | Audit must be completed first |
| u1012 | ERR-VERIFIER-EXISTS | Verifier already registered |
| u1013 | ERR-VERIFIER-NOT-FOUND | Verifier not found |
| u1014 | ERR-INVALID-SEVERITY | Invalid severity level |

### Audit Status Constants

| Status | Value | Description |
|--------|-------|-------------|
| STATUS-PENDING | u0 | Audit created, not started |
| STATUS-IN-PROGRESS | u1 | Audit actively underway |
| STATUS-COMPLETED | u2 | Audit finished |
| STATUS-DISPUTED | u3 | Audit under dispute |

### Vulnerability Severity Levels

| Severity | Value |
|----------|-------|
| SEVERITY-LOW | u1 |
| SEVERITY-MEDIUM | u2 |
| SEVERITY-HIGH | u3 |
| SEVERITY-CRITICAL | u4 |

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) (v1.0.0 or higher)
- [Node.js](https://nodejs.org/) (v16 or higher)
- [npm](https://www.npmjs.com/) or [yarn](https://yarnpkg.com/)

### Setup

1. Clone the repository:
```bash
git clone https://github.com/your-org/AuditorScore.git
cd AuditorScore
```

2. Install dependencies:
```bash
cd AuditorScore_contract
npm install
```

3. Run tests:
```bash
clarinet test
```

4. Start local development console:
```bash
clarinet console
```

## Usage Examples

### Registering as an Auditor

```clarity
;; Any principal can register as an auditor
(contract-call? .AuditorScore register-auditor)
```

### Creating an Audit (as a Client)

```clarity
;; Client creates an audit engagement with a registered auditor
(contract-call? .AuditorScore create-audit
  'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM
  "DeFi Protocol Security Audit")
```

### Auditor Workflow

```clarity
;; 1. Start the audit
(contract-call? .AuditorScore start-audit u1)

;; 2. Report vulnerabilities found (low, medium, high, critical)
(contract-call? .AuditorScore report-vulnerabilities u1 u3 u2 u1 u0)

;; 3. Complete the audit
(contract-call? .AuditorScore complete-audit u1)
```

### Client Feedback

```clarity
;; After audit completion, client confirms vulnerabilities
(contract-call? .AuditorScore confirm-vulnerabilities u1 u5)

;; Client submits detailed feedback
(contract-call? .AuditorScore submit-feedback
  u1           ;; audit-id
  u5           ;; overall rating (1-5)
  u4           ;; accuracy score (1-5)
  u5           ;; timeliness score (1-5)
  u4           ;; communication score (1-5)
  "Excellent audit, thorough analysis and clear reporting")
```

### Querying Auditor Reputation

```clarity
;; Get comprehensive reputation score
(contract-call? .AuditorScore get-auditor-reputation
  'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

;; Returns:
;; {
;;   completion-rate: u9500,      ;; 95%
;;   accuracy-rate: u8700,        ;; 87%
;;   average-rating: u8400,       ;; 4.2/5 scaled
;;   reputation-score: u8820,     ;; Composite score
;;   is-verified: true,
;;   total-audits: u20
;; }
```

### Multi-Sig Verification (Contract Owner and Verifiers)

```clarity
;; Contract owner adds verifiers
(contract-call? .AuditorScore add-verifier 'ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG)

;; Verifiers sign to verify an auditor
(contract-call? .AuditorScore sign-auditor-verification
  'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)
```

## Contract Functions

### Public Functions

| Function | Parameters | Description |
|----------|------------|-------------|
| `register-auditor` | None | Register caller as a new auditor |
| `add-verifier` | `(verifier principal)` | Add a trusted verifier (owner only) |
| `remove-verifier` | `(verifier principal)` | Remove a verifier (owner only) |
| `create-audit` | `(auditor principal, project-name string-ascii)` | Create new audit engagement |
| `start-audit` | `(audit-id uint)` | Start a pending audit (auditor only) |
| `report-vulnerabilities` | `(audit-id uint, low uint, medium uint, high uint, critical uint)` | Report findings by severity |
| `complete-audit` | `(audit-id uint)` | Mark audit as completed (auditor only) |
| `confirm-vulnerabilities` | `(audit-id uint, confirmed-count uint)` | Confirm reported vulnerabilities (client only) |
| `submit-feedback` | `(audit-id uint, rating uint, accuracy-score uint, timeliness-score uint, communication-score uint, feedback-text string-ascii)` | Submit client feedback |
| `sign-auditor-verification` | `(auditor principal)` | Sign verification for auditor (verifier only) |
| `dispute-audit` | `(audit-id uint)` | Dispute an audit (client only) |

### Read-Only Functions

| Function | Parameters | Returns |
|----------|------------|---------|
| `get-auditor` | `(auditor principal)` | Auditor profile data |
| `get-auditor-reputation` | `(auditor principal)` | Computed reputation metrics |
| `get-audit` | `(audit-id uint)` | Audit record details |
| `get-audit-feedback` | `(audit-id uint)` | Feedback for specific audit |
| `is-active-verifier` | `(verifier principal)` | Boolean verifier status |
| `get-verifier` | `(verifier principal)` | Verifier details |
| `get-verification-signature` | `(auditor principal, verifier principal)` | Signature status |
| `get-total-auditors` | None | Total registered auditors count |
| `get-current-audit-id` | None | Current audit ID counter |
| `get-auditor-audit-count` | `(auditor principal)` | Number of audits for auditor |
| `get-auditor-audit-at-index` | `(auditor principal, index uint)` | Audit ID at specific index |
| `get-min-signatures` | None | Minimum signatures required |
| `get-contract-owner` | None | Contract owner principal |

## Deployment Guide

### Local Development (Devnet)

1. Configure `Clarinet.toml` with deployment settings:
```toml
[contracts.AuditorScore]
path = "contracts/AuditorScore.clar"
```

2. Deploy to local devnet:
```bash
clarinet integrate
```

### Testnet Deployment

1. Configure your wallet in `settings/Testnet.toml`

2. Deploy using Clarinet:
```bash
clarinet deployment generate --testnet
clarinet deployment apply --testnet
```

### Mainnet Deployment

1. Ensure thorough testing on testnet
2. Configure mainnet settings in `settings/Mainnet.toml`
3. Deploy:
```bash
clarinet deployment generate --mainnet
clarinet deployment apply --mainnet
```

### Post-Deployment Setup

1. Add initial verifiers:
```clarity
(contract-call? .AuditorScore add-verifier 'VERIFIER_PRINCIPAL_1)
(contract-call? .AuditorScore add-verifier 'VERIFIER_PRINCIPAL_2)
```

2. Verify contract deployment:
```clarity
(contract-call? .AuditorScore get-contract-owner)
(contract-call? .AuditorScore get-min-signatures)
```

## Security Notes

### Access Control
- Contract owner privileges are immutable once deployed (set to deployer's principal)
- Only the contract owner can add or remove verifiers
- Auditors can only modify their own audit records
- Clients can only provide feedback on their own audit engagements

### Data Integrity
- Self-feedback is explicitly prevented to avoid rating manipulation
- Vulnerability confirmation is restricted to clients who commissioned the audit
- Rating values are bounded (1-5) to ensure consistent scoring

### Multi-Signature Security
- Minimum of 2 signatures required for auditor verification
- Verifiers cannot sign twice for the same auditor
- Verifier removal does not affect existing signatures

### Best Practices
- Review all function calls before signing transactions
- Verify contract address before interacting
- Monitor audit status transitions for unexpected changes
- Use appropriate gas limits for complex operations

### Limitations
- Contract owner cannot be changed after deployment
- Audit records are permanent and cannot be deleted
- Dispute resolution is not automated and requires off-chain coordination

### Audit Recommendations
- Conduct independent security audit before mainnet deployment
- Test all edge cases on testnet
- Implement monitoring for unusual activity patterns

## License

MIT License - See LICENSE file for details.

---

Built on [Stacks](https://www.stacks.co/) using [Clarity](https://docs.stacks.co/clarity/overview)
