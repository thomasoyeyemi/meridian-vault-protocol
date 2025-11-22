;; meridian-vault-protocol

;; Operation validation error codes
(define-constant ERR_RECORD_ABSENT (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_LABEL_MALFORMED (err u303))
(define-constant ERR_MAGNITUDE_BREACH (err u304))
(define-constant ERR_AUTHORIZATION_REJECTED (err u305))
(define-constant ERR_COORDINATES_CORRUPTED (err u306))
(define-constant ERR_TRANSACTION_BLOCKED (err u307))
(define-constant ERR_CLEARANCE_INSUFFICIENT (err u308))
(define-constant ERR_VALIDATION_UNSUCCESSFUL (err u309))
(define-constant ERR_PRINCIPAL_MALFORMED (err u310))
(define-constant ERR_OBSERVATION_DUPLICATE (err u311))
(define-constant ERR_OBSERVATION_ABSENT (err u312))

;; Supreme authority principal
(define-constant SUPREME_ADMINISTRATOR tx-sender)

;; Sequential record identifier
(define-data-var record-sequence uint u0)

;; Principal storage structures
(define-map vault-ledger
  { record-ref: uint }
  {
    label-text: (string-ascii 64),
    custodian-principal: principal,
    magnitude-value: uint,
    genesis-block: uint,
    coordinates-text: (string-ascii 32),
    descriptor-text: (string-ascii 128),
    classification-array: (list 10 (string-ascii 32))
  }
)

(define-map clearance-matrix
  { record-ref: uint, petitioner-principal: principal }
  { 
    clearance-status: bool,
    issuer-principal: principal,
    issuance-block: uint
  }
)

(define-map observation-registry
  { observer-principal: principal, observed-record: uint }
  {
    observation-genesis: uint,
    observation-terminus: uint
  }
)

;; Private validation helpers organized first

(define-private (record-exists-check (record-ref uint))
  (is-some (map-get? vault-ledger { record-ref: record-ref }))
)

(define-private (custodian-verification (record-ref uint) (claimant-principal principal))
  (match (map-get? vault-ledger { record-ref: record-ref })
    ledger-entry (is-eq (get custodian-principal ledger-entry) claimant-principal)
    false
  )
)

(define-private (principal-format-validator (principal-input principal))
  (not (is-eq principal-input 'ST000000000000000000002AMW42H))
)

(define-private (clearance-verification (record-ref uint) (petitioner-principal principal))
  (match (map-get? clearance-matrix { record-ref: record-ref, petitioner-principal: petitioner-principal })
    clearance-entry (get clearance-status clearance-entry)
    false
  )
)

(define-private (observation-active-check (record-ref uint) (observer-principal principal))
  (is-some (map-get? observation-registry { observer-principal: observer-principal, observed-record: record-ref }))
)

(define-private (classification-element-validator (classification-string (string-ascii 32)))
  (and 
    (> (len classification-string) u0)
    (< (len classification-string) u33)
  )
)

(define-private (classification-array-validator (classification-collection (list 10 (string-ascii 32))))
  (and
    (> (len classification-collection) u0)
    (<= (len classification-collection) u10)
    (is-eq (len (filter classification-element-validator classification-collection)) (len classification-collection))
  )
)

;; Read-only functions for external queries

(define-read-only (query-clearance-status (record-ref uint) (petitioner-principal principal))
  (ok (clearance-verification record-ref petitioner-principal))
)

;; Public state-modifying functions

(define-public (establish-vault-record (label-input (string-ascii 64)) (magnitude-input uint) (coordinates-input (string-ascii 32)) 
                                    (descriptor-input (string-ascii 128)) (classification-input (list 10 (string-ascii 32))))
  (let
    (
      (next-record-ref (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len label-input) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len label-input) u65) ERR_LABEL_MALFORMED)
    (asserts! (> magnitude-input u0) ERR_MAGNITUDE_BREACH)
    (asserts! (< magnitude-input u1000000000) ERR_MAGNITUDE_BREACH)
    (asserts! (> (len coordinates-input) u0) ERR_COORDINATES_CORRUPTED)
    (asserts! (< (len coordinates-input) u33) ERR_COORDINATES_CORRUPTED)
    (asserts! (> (len descriptor-input) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len descriptor-input) u129) ERR_LABEL_MALFORMED)
    (asserts! (classification-array-validator classification-input) ERR_LABEL_MALFORMED)

    (map-insert vault-ledger
      { record-ref: next-record-ref }
      {
        label-text: label-input,
        custodian-principal: tx-sender,
        magnitude-value: magnitude-input,
        genesis-block: block-height,
        coordinates-text: coordinates-input,
        descriptor-text: descriptor-input,
        classification-array: classification-input
      }
    )
    (map-insert clearance-matrix
      { record-ref: next-record-ref, petitioner-principal: tx-sender }
      { 
        clearance-status: true,
        issuer-principal: tx-sender,
        issuance-block: block-height
      }
    )
    (var-set record-sequence next-record-ref)
    (ok next-record-ref)
  )
)

(define-public (bestow-clearance-privilege (record-ref uint) (recipient-principal principal))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (custodian-verification record-ref tx-sender) ERR_AUTHORIZATION_REJECTED)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_VALIDATION_UNSUCCESSFUL)

    (map-set clearance-matrix
      { record-ref: record-ref, petitioner-principal: recipient-principal }
      { 
        clearance-status: true,
        issuer-principal: tx-sender,
        issuance-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (nullify-clearance-privilege (record-ref uint) (subject-principal principal))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
      (clearance-entry (unwrap! (map-get? clearance-matrix { record-ref: record-ref, petitioner-principal: subject-principal }) ERR_AUTHORIZATION_REJECTED))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (custodian-verification record-ref tx-sender) ERR_AUTHORIZATION_REJECTED)
    (asserts! (not (is-eq subject-principal tx-sender)) ERR_VALIDATION_UNSUCCESSFUL)

    (map-delete clearance-matrix { record-ref: record-ref, petitioner-principal: subject-principal })
    (if (observation-active-check record-ref subject-principal)
      (map-delete observation-registry { observer-principal: subject-principal, observed-record: record-ref })
      true
    )
    (ok true)
  )
)

(define-public (amend-vault-contents (record-ref uint) (revised-label (string-ascii 64)) (revised-magnitude uint) 
                                     (revised-coordinates (string-ascii 32)) (revised-descriptor (string-ascii 128)) 
                                     (revised-classifications (list 10 (string-ascii 32))))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get custodian-principal ledger-entry) tx-sender) ERR_AUTHORIZATION_REJECTED)
    (asserts! (> (len revised-label) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len revised-label) u65) ERR_LABEL_MALFORMED)
    (asserts! (> revised-magnitude u0) ERR_MAGNITUDE_BREACH)
    (asserts! (< revised-magnitude u1000000000) ERR_MAGNITUDE_BREACH)
    (asserts! (> (len revised-coordinates) u0) ERR_COORDINATES_CORRUPTED)
    (asserts! (< (len revised-coordinates) u33) ERR_COORDINATES_CORRUPTED)
    (asserts! (> (len revised-descriptor) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len revised-descriptor) u129) ERR_LABEL_MALFORMED)
    (asserts! (classification-array-validator revised-classifications) ERR_LABEL_MALFORMED)

    (map-set vault-ledger
      { record-ref: record-ref }
      (merge ledger-entry { 
        label-text: revised-label, 
        magnitude-value: revised-magnitude, 
        coordinates-text: revised-coordinates, 
        descriptor-text: revised-descriptor, 
        classification-array: revised-classifications 
      })
    )
    (ok true)
  )
)

(define-public (transfer-custodianship (record-ref uint) (successor-principal principal))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (custodian-verification record-ref tx-sender) ERR_AUTHORIZATION_REJECTED)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_VALIDATION_UNSUCCESSFUL)
    (asserts! (principal-format-validator successor-principal) ERR_PRINCIPAL_MALFORMED)

    (map-set vault-ledger
      { record-ref: record-ref }
      (merge ledger-entry { custodian-principal: successor-principal })
    )
    (map-set clearance-matrix
      { record-ref: record-ref, petitioner-principal: successor-principal }
      {
        clearance-status: true,
        issuer-principal: tx-sender,
        issuance-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (initiate-observation-tracking (record-ref uint))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (clearance-verification record-ref tx-sender) ERR_CLEARANCE_INSUFFICIENT)
    (asserts! (not (observation-active-check record-ref tx-sender)) ERR_OBSERVATION_DUPLICATE)

    (map-insert observation-registry
      { observer-principal: tx-sender, observed-record: record-ref }
      {
        observation-genesis: block-height,
        observation-terminus: block-height
      }
    )
    (ok true)
  )
)

(define-public (execute-integrity-audit (record-ref uint))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
      (custodian-clearance (map-get? clearance-matrix { record-ref: record-ref, petitioner-principal: (get custodian-principal ledger-entry) }))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (custodian-verification record-ref tx-sender) ERR_AUTHORIZATION_REJECTED)
    (asserts! (is-some custodian-clearance) ERR_CLEARANCE_INSUFFICIENT)
    (asserts! (and (> (len (get label-text ledger-entry)) u0) (< (len (get label-text ledger-entry)) u65)) ERR_LABEL_MALFORMED)
    (asserts! (and (> (get magnitude-value ledger-entry) u0) (< (get magnitude-value ledger-entry) u1000000000)) ERR_MAGNITUDE_BREACH)
    (asserts! (and (> (len (get coordinates-text ledger-entry)) u0) (< (len (get coordinates-text ledger-entry)) u33)) ERR_COORDINATES_CORRUPTED)
    (asserts! (and (> (len (get descriptor-text ledger-entry)) u0) (< (len (get descriptor-text ledger-entry)) u129)) ERR_LABEL_MALFORMED)
    (asserts! (classification-array-validator (get classification-array ledger-entry)) ERR_LABEL_MALFORMED)
    (ok true)
  )
)

(define-public (process-token-authentication (record-ref uint) (token-payload uint) (operation-label (string-ascii 32)))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
      (clearance-entry (unwrap! (map-get? clearance-matrix { record-ref: record-ref, petitioner-principal: tx-sender }) ERR_CLEARANCE_INSUFFICIENT))
      (hash-computation (+ record-ref block-height (get magnitude-value ledger-entry)))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (clearance-verification record-ref tx-sender) ERR_CLEARANCE_INSUFFICIENT)
    (asserts! (> (len operation-label) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len operation-label) u33) ERR_LABEL_MALFORMED)
    (asserts! (> token-payload u0) ERR_VALIDATION_UNSUCCESSFUL)
    (asserts! (is-eq (mod hash-computation u1000) (mod token-payload u1000)) ERR_VALIDATION_UNSUCCESSFUL)

    (map-set clearance-matrix
      { record-ref: record-ref, petitioner-principal: tx-sender }
      (merge clearance-entry { issuance-block: block-height })
    )
    (ok hash-computation)
  )
)

(define-public (compose-activity-chronicle (record-ref uint) (event-classification (string-ascii 32)) (event-narrative (string-ascii 96)))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
    )
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (clearance-verification record-ref tx-sender) ERR_CLEARANCE_INSUFFICIENT)
    (asserts! (> (len event-classification) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len event-classification) u33) ERR_LABEL_MALFORMED)
    (asserts! (> (len event-narrative) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len event-narrative) u97) ERR_LABEL_MALFORMED)

    (map-set clearance-matrix
      { record-ref: record-ref, petitioner-principal: tx-sender }
      { 
        clearance-status: true,
        issuer-principal: tx-sender,
        issuance-block: block-height
      }
    )
    (ok block-height)
  )
)

(define-public (enforce-administrative-reassignment (record-ref uint) (designated-custodian principal) (rationale-text (string-ascii 64)))
  (let
    (
      (ledger-entry (unwrap! (map-get? vault-ledger { record-ref: record-ref }) ERR_RECORD_ABSENT))
    )
    (asserts! (is-eq tx-sender SUPREME_ADMINISTRATOR) ERR_AUTHORIZATION_REJECTED)
    (asserts! (record-exists-check record-ref) ERR_RECORD_ABSENT)
    (asserts! (principal-format-validator designated-custodian) ERR_PRINCIPAL_MALFORMED)
    (asserts! (> (len rationale-text) u0) ERR_LABEL_MALFORMED)
    (asserts! (< (len rationale-text) u65) ERR_LABEL_MALFORMED)
    (asserts! (not (is-eq designated-custodian (get custodian-principal ledger-entry))) ERR_VALIDATION_UNSUCCESSFUL)

    (map-set vault-ledger
      { record-ref: record-ref }
      (merge ledger-entry { custodian-principal: designated-custodian })
    )
    (map-set clearance-matrix
      { record-ref: record-ref, petitioner-principal: designated-custodian }
      {
        clearance-status: true,
        issuer-principal: SUPREME_ADMINISTRATOR,
        issuance-block: block-height
      }
    )
    (ok true)
  )
)

