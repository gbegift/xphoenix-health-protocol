;; xphoenix-health-protocol

;; Primary system administrator designation
(define-constant vault-overseer tx-sender)

;; Operational response definitions for system failures and validations
(define-constant ERR_RECORD_TOO_LARGE (err u304))
(define-constant ERR_INVALID_CREDENTIALS (err u305))
(define-constant ERR_UNKNOWN_HEALTHCARE_ENTITY (err u306))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_MALFORMED_INPUT (err u303))
(define-constant ERR_INVALID_CLASSIFICATION (err u307))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u308))

;; Core medical record entity structure for comprehensive patient data management
(define-map clinical-vault-records
  { record-key: uint }
  {
    patient-code: (string-ascii 64),
    healthcare-entity: principal,
    data-payload-size: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access control matrix for secure record permissions
(define-map vault-access-permissions
  { record-key: uint, accessor-principal: principal }
  { granted-access: bool }
)

;; Global record tracking counter for system-wide indexing
(define-data-var total-vault-records uint u0)

;; Internal validation function for individual classification tag integrity
(define-private (verify-classification-tag (tag-entry (string-ascii 32)))
  (and 
    (> (len tag-entry) u0)
    (< (len tag-entry) u33)
  )
)

;; Comprehensive validation routine for classification tag collections
(define-private (verify-classification-list (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter verify-classification-tag tag-collection)) (len tag-collection))
  )
)

;; Utility function to verify record existence within the vault system
(define-private (record-exists-in-vault? (record-key uint))
  (is-some (map-get? clinical-vault-records { record-key: record-key }))
)

;; Authorization verification for healthcare entity access to specific records
(define-private (validate-entity-access-rights? (record-key uint) (entity-principal principal))
  (match (map-get? clinical-vault-records { record-key: record-key })
    vault-record (is-eq (get healthcare-entity vault-record) entity-principal)
    false
  )
)

;; Data payload size extraction utility for records
(define-private (extract-record-payload-size (record-key uint))
  (default-to u0
    (get data-payload-size
      (map-get? clinical-vault-records { record-key: record-key })
    )
  )
)

;; Primary record creation interface for healthcare entities
(define-public (create-medical-vault-entry 
  (patient-code (string-ascii 64))
  (data-payload-size uint)
  (medical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-key (+ (var-get total-vault-records) u1))
    )
    (asserts! (> (len patient-code) u0) ERR_MALFORMED_INPUT)
    (asserts! (< (len patient-code) u65) ERR_MALFORMED_INPUT)
    (asserts! (> data-payload-size u0) ERR_RECORD_TOO_LARGE)
    (asserts! (< data-payload-size u1000000000) ERR_RECORD_TOO_LARGE)
    (asserts! (> (len medical-notes) u0) ERR_MALFORMED_INPUT)
    (asserts! (< (len medical-notes) u129) ERR_MALFORMED_INPUT)
    (asserts! (verify-classification-list classification-tags) ERR_INVALID_CLASSIFICATION)

    (map-insert clinical-vault-records
      { record-key: new-record-key }
      {
        patient-code: patient-code,
        healthcare-entity: tx-sender,
        data-payload-size: data-payload-size,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-tags: classification-tags
      }
    )

    (map-insert vault-access-permissions
      { record-key: new-record-key, accessor-principal: tx-sender }
      { granted-access: true }
    )

    (var-set total-vault-records new-record-key)
    (ok new-record-key)
  )
)

;; Interface for retrieving complete record count from vault system
(define-public (get-total-vault-record-count)
  (ok (var-get total-vault-records))
)

;; Record metadata update functionality for authorized healthcare entities
(define-public (modify-vault-record-data 
  (record-key uint)
  (updated-patient-code (string-ascii 64))
  (updated-payload-size uint)
  (updated-medical-notes (string-ascii 128))
  (updated-classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-in-vault? record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get healthcare-entity existing-record) tx-sender) ERR_INVALID_CREDENTIALS)
    (asserts! (> (len updated-patient-code) u0) ERR_MALFORMED_INPUT)
    (asserts! (< (len updated-patient-code) u65) ERR_MALFORMED_INPUT)
    (asserts! (> updated-payload-size u0) ERR_RECORD_TOO_LARGE)
    (asserts! (< updated-payload-size u1000000000) ERR_RECORD_TOO_LARGE)
    (asserts! (> (len updated-medical-notes) u0) ERR_MALFORMED_INPUT)
    (asserts! (< (len updated-medical-notes) u129) ERR_MALFORMED_INPUT)
    (asserts! (verify-classification-list updated-classification-tags) ERR_INVALID_CLASSIFICATION)

    (map-set clinical-vault-records
      { record-key: record-key }
      (merge existing-record { 
        patient-code: updated-patient-code, 
        data-payload-size: updated-payload-size, 
        medical-notes: updated-medical-notes, 
        classification-tags: updated-classification-tags 
      })
    )
    (ok true)
  )
)

;; Healthcare entity reassignment functionality for record ownership transfer
(define-public (transfer-record-ownership (record-key uint) (target-healthcare-entity principal))
  (let
    (
      (current-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists-in-vault? record-key) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get healthcare-entity current-record) tx-sender) ERR_INVALID_CREDENTIALS)

    (map-set clinical-vault-records
      { record-key: record-key }
      (merge current-record { healthcare-entity: target-healthcare-entity })
    )
    (ok true)
  )
)

;; Classification tag retrieval interface for specific vault records
(define-public (fetch-record-classification-tags (record-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get classification-tags vault-record))
  )
)

;; Healthcare entity information extraction for specified records
(define-public (get-record-healthcare-entity (record-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get healthcare-entity vault-record))
  )
)

;; Record creation timestamp retrieval functionality
(define-public (fetch-record-creation-timestamp (record-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get creation-block vault-record))
  )
)

;; Data payload size query interface for vault records
(define-public (get-record-data-payload-size (record-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get data-payload-size vault-record))
  )
)

;; Medical notes extraction functionality for authorized access
(define-public (retrieve-record-medical-notes (record-key uint))
  (let
    (
      (vault-record (unwrap! (map-get? clinical-vault-records { record-key: record-key }) ERR_RECORD_NOT_FOUND))
    )
    (ok (get medical-notes vault-record))
  )
)

;; Access permission verification system for vault records
(define-public (check-vault-access-status (record-key uint) (requesting-principal principal))
  (let
    (
      (access-record (unwrap! (map-get? vault-access-permissions { record-key: record-key, accessor-principal: requesting-principal }) ERR_UNAUTHORIZED_ACCESS))
    )
    (ok (get granted-access access-record))
  )
)

