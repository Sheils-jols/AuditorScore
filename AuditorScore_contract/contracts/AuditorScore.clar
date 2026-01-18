;; title: AuditorScore
;; version: 1.0.0
;; summary: Security auditor reputation tracking system
;; description: Tracks audit completion rates, vulnerability findings accuracy,
;;              and client feedback with multi-sig credibility verification

;; ==================== CONSTANTS ====================

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u1001))
(define-constant ERR-AUDITOR-EXISTS (err u1002))
(define-constant ERR-AUDITOR-NOT-FOUND (err u1003))
(define-constant ERR-AUDIT-NOT-FOUND (err u1004))
(define-constant ERR-INVALID-RATING (err u1005))
(define-constant ERR-ALREADY-VERIFIED (err u1006))
(define-constant ERR-INSUFFICIENT-SIGNATURES (err u1007))
(define-constant ERR-ALREADY-SIGNED (err u1008))
(define-constant ERR-INVALID-STATUS (err u1009))
(define-constant ERR-SELF-FEEDBACK (err u1010))
(define-constant ERR-AUDIT-NOT-COMPLETED (err u1011))
(define-constant ERR-VERIFIER-EXISTS (err u1012))
(define-constant ERR-VERIFIER-NOT-FOUND (err u1013))
(define-constant ERR-INVALID-SEVERITY (err u1014))

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; Multi-sig threshold (minimum signatures required)
(define-constant MIN-SIGNATURES u2)

;; Audit status constants
(define-constant STATUS-PENDING u0)
(define-constant STATUS-IN-PROGRESS u1)
(define-constant STATUS-COMPLETED u2)
(define-constant STATUS-DISPUTED u3)

;; Vulnerability severity levels
(define-constant SEVERITY-LOW u1)
(define-constant SEVERITY-MEDIUM u2)
(define-constant SEVERITY-HIGH u3)
(define-constant SEVERITY-CRITICAL u4)

;; ==================== DATA VARIABLES ====================

;; Counter for audit IDs
(define-data-var audit-id-nonce uint u0)

;; Total number of registered auditors
(define-data-var total-auditors uint u0)

;; ==================== DATA MAPS ====================

;; Auditor profile data
(define-map auditors
  { auditor: principal }
  {
    registered-at: uint,
    total-audits: uint,
    completed-audits: uint,
    total-vulnerabilities-found: uint,
    confirmed-vulnerabilities: uint,
    total-rating-points: uint,
    rating-count: uint,
    is-verified: bool,
    verification-signatures: uint
  }
)

;; Audit record
(define-map audits
  { audit-id: uint }
  {
    auditor: principal,
    client: principal,
    project-name: (string-ascii 64),
    status: uint,
    started-at: uint,
    completed-at: uint,
    vulnerabilities-reported: uint,
    vulnerabilities-confirmed: uint,
    severity-breakdown: { low: uint, medium: uint, high: uint, critical: uint }
  }
)

;; Client feedback for audits
(define-map audit-feedback
  { audit-id: uint }
  {
    rating: uint,
    accuracy-score: uint,
    timeliness-score: uint,
    communication-score: uint,
    feedback-text: (string-ascii 256),
    submitted-at: uint
  }
)

;; Multi-sig verifiers list
(define-map verifiers
  { verifier: principal }
  { is-active: bool, added-at: uint }
)

;; Tracks which verifiers have signed for an auditor's verification
(define-map verification-signatures
  { auditor: principal, verifier: principal }
  { signed: bool, signed-at: uint }
)

;; Auditor's audits lookup (for pagination)
(define-map auditor-audit-index
  { auditor: principal, index: uint }
  { audit-id: uint }
)

;; Count of audits per auditor
(define-map auditor-audit-count
  { auditor: principal }
  { count: uint }
)

;; ==================== PRIVATE FUNCTIONS ====================

;; Check if caller is contract owner
(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

;; Check if caller is a verifier
(define-private (is-verifier (caller principal))
  (match (map-get? verifiers { verifier: caller })
    verifier-data (get is-active verifier-data)
    false
  )
)

;; Generate new audit ID
(define-private (generate-audit-id)
  (let ((new-id (+ (var-get audit-id-nonce) u1)))
    (var-set audit-id-nonce new-id)
    new-id
  )
)

;; Calculate completion rate (returns percentage * 100 for precision)
(define-private (calculate-completion-rate (completed uint) (total uint))
  (if (is-eq total u0)
    u0
    (/ (* completed u10000) total)
  )
)

;; Calculate accuracy rate (returns percentage * 100 for precision)
(define-private (calculate-accuracy-rate (confirmed uint) (reported uint))
  (if (is-eq reported u0)
    u0
    (/ (* confirmed u10000) reported)
  )
)

;; ==================== PUBLIC FUNCTIONS ====================

;; Register a new auditor
(define-public (register-auditor)
  (let ((caller tx-sender))
    (asserts! (is-none (map-get? auditors { auditor: caller })) ERR-AUDITOR-EXISTS)
    (map-set auditors
      { auditor: caller }
      {
        registered-at: stacks-block-height,
        total-audits: u0,
        completed-audits: u0,
        total-vulnerabilities-found: u0,
        confirmed-vulnerabilities: u0,
        total-rating-points: u0,
        rating-count: u0,
        is-verified: false,
        verification-signatures: u0
      }
    )
    (map-set auditor-audit-count { auditor: caller } { count: u0 })
    (var-set total-auditors (+ (var-get total-auditors) u1))
    (ok true)
  )
)

;; Add a verifier (only contract owner)
(define-public (add-verifier (verifier principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? verifiers { verifier: verifier })) ERR-VERIFIER-EXISTS)
    (map-set verifiers
      { verifier: verifier }
      { is-active: true, added-at: stacks-block-height }
    )
    (ok true)
  )
)

;; Remove a verifier (only contract owner)
(define-public (remove-verifier (verifier principal))
  (begin
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-some (map-get? verifiers { verifier: verifier })) ERR-VERIFIER-NOT-FOUND)
    (map-set verifiers
      { verifier: verifier }
      { is-active: false, added-at: stacks-block-height }
    )
    (ok true)
  )
)

;; Create a new audit engagement
(define-public (create-audit (auditor principal) (project-name (string-ascii 64)))
  (let (
    (caller tx-sender)
    (audit-id (generate-audit-id))
    (auditor-data (unwrap! (map-get? auditors { auditor: auditor }) ERR-AUDITOR-NOT-FOUND))
    (current-count (default-to { count: u0 } (map-get? auditor-audit-count { auditor: auditor })))
  )
    (map-set audits
      { audit-id: audit-id }
      {
        auditor: auditor,
        client: caller,
        project-name: project-name,
        status: STATUS-PENDING,
        started-at: stacks-block-height,
        completed-at: u0,
        vulnerabilities-reported: u0,
        vulnerabilities-confirmed: u0,
        severity-breakdown: { low: u0, medium: u0, high: u0, critical: u0 }
      }
    )
    ;; Update auditor stats
    (map-set auditors
      { auditor: auditor }
      (merge auditor-data { total-audits: (+ (get total-audits auditor-data) u1) })
    )
    ;; Update audit index
    (map-set auditor-audit-index
      { auditor: auditor, index: (get count current-count) }
      { audit-id: audit-id }
    )
    (map-set auditor-audit-count
      { auditor: auditor }
      { count: (+ (get count current-count) u1) }
    )
    (ok audit-id)
  )
)

;; Start an audit (auditor only)
(define-public (start-audit (audit-id uint))
  (let (
    (audit-data (unwrap! (map-get? audits { audit-id: audit-id }) ERR-AUDIT-NOT-FOUND))
  )
    (asserts! (is-eq (get auditor audit-data) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status audit-data) STATUS-PENDING) ERR-INVALID-STATUS)
    (map-set audits
      { audit-id: audit-id }
      (merge audit-data { status: STATUS-IN-PROGRESS })
    )
    (ok true)
  )
)

;; Report vulnerabilities found during audit
(define-public (report-vulnerabilities
  (audit-id uint)
  (low uint)
  (medium uint)
  (high uint)
  (critical uint))
  (let (
    (audit-data (unwrap! (map-get? audits { audit-id: audit-id }) ERR-AUDIT-NOT-FOUND))
    (total-vulns (+ low (+ medium (+ high critical))))
  )
    (asserts! (is-eq (get auditor audit-data) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status audit-data) STATUS-IN-PROGRESS) ERR-INVALID-STATUS)
    (map-set audits
      { audit-id: audit-id }
      (merge audit-data {
        vulnerabilities-reported: total-vulns,
        severity-breakdown: { low: low, medium: medium, high: high, critical: critical }
      })
    )
    (ok true)
  )
)

;; Complete an audit (auditor only)
(define-public (complete-audit (audit-id uint))
  (let (
    (audit-data (unwrap! (map-get? audits { audit-id: audit-id }) ERR-AUDIT-NOT-FOUND))
    (auditor-data (unwrap! (map-get? auditors { auditor: (get auditor audit-data) }) ERR-AUDITOR-NOT-FOUND))
  )
    (asserts! (is-eq (get auditor audit-data) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status audit-data) STATUS-IN-PROGRESS) ERR-INVALID-STATUS)
    (map-set audits
      { audit-id: audit-id }
      (merge audit-data {
        status: STATUS-COMPLETED,
        completed-at: stacks-block-height
      })
    )
    ;; Update auditor completed count
    (map-set auditors
      { auditor: tx-sender }
      (merge auditor-data {
        completed-audits: (+ (get completed-audits auditor-data) u1),
        total-vulnerabilities-found: (+ (get total-vulnerabilities-found auditor-data) (get vulnerabilities-reported audit-data))
      })
    )
    (ok true)
  )
)

;; Confirm vulnerabilities (client only) - tracks accuracy
(define-public (confirm-vulnerabilities (audit-id uint) (confirmed-count uint))
  (let (
    (audit-data (unwrap! (map-get? audits { audit-id: audit-id }) ERR-AUDIT-NOT-FOUND))
    (auditor-data (unwrap! (map-get? auditors { auditor: (get auditor audit-data) }) ERR-AUDITOR-NOT-FOUND))
  )
    (asserts! (is-eq (get client audit-data) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status audit-data) STATUS-COMPLETED) ERR-AUDIT-NOT-COMPLETED)
    (asserts! (<= confirmed-count (get vulnerabilities-reported audit-data)) ERR-INVALID-RATING)
    (map-set audits
      { audit-id: audit-id }
      (merge audit-data { vulnerabilities-confirmed: confirmed-count })
    )
    ;; Update auditor's confirmed vulnerabilities
    (map-set auditors
      { auditor: (get auditor audit-data) }
      (merge auditor-data {
        confirmed-vulnerabilities: (+ (get confirmed-vulnerabilities auditor-data) confirmed-count)
      })
    )
    (ok true)
  )
)

;; Submit client feedback for completed audit
(define-public (submit-feedback
  (audit-id uint)
  (rating uint)
  (accuracy-score uint)
  (timeliness-score uint)
  (communication-score uint)
  (feedback-text (string-ascii 256)))
  (let (
    (audit-data (unwrap! (map-get? audits { audit-id: audit-id }) ERR-AUDIT-NOT-FOUND))
    (auditor-data (unwrap! (map-get? auditors { auditor: (get auditor audit-data) }) ERR-AUDITOR-NOT-FOUND))
  )
    (asserts! (is-eq (get client audit-data) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status audit-data) STATUS-COMPLETED) ERR-AUDIT-NOT-COMPLETED)
    (asserts! (not (is-eq (get auditor audit-data) tx-sender)) ERR-SELF-FEEDBACK)
    ;; Validate ratings are between 1-5
    (asserts! (and (>= rating u1) (<= rating u5)) ERR-INVALID-RATING)
    (asserts! (and (>= accuracy-score u1) (<= accuracy-score u5)) ERR-INVALID-RATING)
    (asserts! (and (>= timeliness-score u1) (<= timeliness-score u5)) ERR-INVALID-RATING)
    (asserts! (and (>= communication-score u1) (<= communication-score u5)) ERR-INVALID-RATING)

    (map-set audit-feedback
      { audit-id: audit-id }
      {
        rating: rating,
        accuracy-score: accuracy-score,
        timeliness-score: timeliness-score,
        communication-score: communication-score,
        feedback-text: feedback-text,
        submitted-at: stacks-block-height
      }
    )
    ;; Update auditor rating
    (map-set auditors
      { auditor: (get auditor audit-data) }
      (merge auditor-data {
        total-rating-points: (+ (get total-rating-points auditor-data) rating),
        rating-count: (+ (get rating-count auditor-data) u1)
      })
    )
    (ok true)
  )
)

;; Sign verification for an auditor (multi-sig)
(define-public (sign-auditor-verification (auditor principal))
  (let (
    (auditor-data (unwrap! (map-get? auditors { auditor: auditor }) ERR-AUDITOR-NOT-FOUND))
    (existing-sig (map-get? verification-signatures { auditor: auditor, verifier: tx-sender }))
  )
    (asserts! (is-verifier tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (get is-verified auditor-data)) ERR-ALREADY-VERIFIED)
    (asserts! (or (is-none existing-sig) (not (get signed (unwrap-panic existing-sig)))) ERR-ALREADY-SIGNED)

    (map-set verification-signatures
      { auditor: auditor, verifier: tx-sender }
      { signed: true, signed-at: stacks-block-height }
    )
    (let ((new-sig-count (+ (get verification-signatures auditor-data) u1)))
      (map-set auditors
        { auditor: auditor }
        (merge auditor-data {
          verification-signatures: new-sig-count,
          is-verified: (>= new-sig-count MIN-SIGNATURES)
        })
      )
      (ok new-sig-count)
    )
  )
)

;; Dispute an audit (client only)
(define-public (dispute-audit (audit-id uint))
  (let (
    (audit-data (unwrap! (map-get? audits { audit-id: audit-id }) ERR-AUDIT-NOT-FOUND))
  )
    (asserts! (is-eq (get client audit-data) tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (or
      (is-eq (get status audit-data) STATUS-IN-PROGRESS)
      (is-eq (get status audit-data) STATUS-COMPLETED)
    ) ERR-INVALID-STATUS)
    (map-set audits
      { audit-id: audit-id }
      (merge audit-data { status: STATUS-DISPUTED })
    )
    (ok true)
  )
)

;; ==================== READ-ONLY FUNCTIONS ====================

;; Get auditor profile
(define-read-only (get-auditor (auditor principal))
  (map-get? auditors { auditor: auditor })
)

;; Get auditor's reputation score (composite score 0-10000)
(define-read-only (get-auditor-reputation (auditor principal))
  (match (map-get? auditors { auditor: auditor })
    auditor-data
    (let (
      (completion-rate (calculate-completion-rate
        (get completed-audits auditor-data)
        (get total-audits auditor-data)))
      (accuracy-rate (calculate-accuracy-rate
        (get confirmed-vulnerabilities auditor-data)
        (get total-vulnerabilities-found auditor-data)))
      (avg-rating (if (is-eq (get rating-count auditor-data) u0)
        u0
        (/ (* (get total-rating-points auditor-data) u2000) (get rating-count auditor-data))))
      ;; Weighted score: 30% completion, 40% accuracy, 30% ratings
      (weighted-score (/ (+
        (* completion-rate u30)
        (* accuracy-rate u40)
        (* avg-rating u30)
      ) u100))
    )
      (some {
        completion-rate: completion-rate,
        accuracy-rate: accuracy-rate,
        average-rating: avg-rating,
        reputation-score: weighted-score,
        is-verified: (get is-verified auditor-data),
        total-audits: (get total-audits auditor-data)
      })
    )
    none
  )
)

;; Get audit details
(define-read-only (get-audit (audit-id uint))
  (map-get? audits { audit-id: audit-id })
)

;; Get audit feedback
(define-read-only (get-audit-feedback (audit-id uint))
  (map-get? audit-feedback { audit-id: audit-id })
)

;; Check if principal is a verifier
(define-read-only (is-active-verifier (verifier principal))
  (is-verifier verifier)
)

;; Get verifier status
(define-read-only (get-verifier (verifier principal))
  (map-get? verifiers { verifier: verifier })
)

;; Get verification signature status
(define-read-only (get-verification-signature (auditor principal) (verifier principal))
  (map-get? verification-signatures { auditor: auditor, verifier: verifier })
)

;; Get total number of auditors
(define-read-only (get-total-auditors)
  (var-get total-auditors)
)

;; Get current audit ID counter
(define-read-only (get-current-audit-id)
  (var-get audit-id-nonce)
)

;; Get auditor's audit count
(define-read-only (get-auditor-audit-count (auditor principal))
  (default-to { count: u0 } (map-get? auditor-audit-count { auditor: auditor }))
)

;; Get auditor's audit by index
(define-read-only (get-auditor-audit-at-index (auditor principal) (index uint))
  (map-get? auditor-audit-index { auditor: auditor, index: index })
)

;; Get minimum signatures required for verification
(define-read-only (get-min-signatures)
  MIN-SIGNATURES
)

;; Get contract owner
(define-read-only (get-contract-owner)
  CONTRACT-OWNER
)
