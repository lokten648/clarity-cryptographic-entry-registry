;; Cryptographic-Entry-Management-System

;; System response error constants
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_STRING_LENGTH (err u403))
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_NUMERIC_BOUNDS_VIOLATION (err u404))
(define-constant ERR_ENTRY_DUPLICATE (err u402))
(define-constant ERR_RESTRICTED_OPERATION (err u400))
(define-constant ERR_INVALID_TAG_FORMAT (err u407))
(define-constant ERR_AUTHENTICATION_REQUIRED (err u408))
(define-constant ERR_INVALID_OPERATOR (err u406))

;; Deployment authority principal
(define-constant contract-deployer tx-sender)

;; Global entry counter
(define-data-var registry-entry-count uint u0)

;; Core data structure for content entries
(define-map content-registry-vault
  { entry-key: uint }
  {
    resource-name: (string-ascii 64),
    controller-principal: principal,
    size-metric: uint,
    timestamp-created: uint,
    category-label: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Authorization mapping for entry access control
(define-map authorization-registry
  { entry-key: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Verify entry existence by key identifier
(define-private (entry-exists-check (entry-key uint))
  (is-some (map-get? content-registry-vault { entry-key: entry-key }))
)

;; Transfer controller rights to new principal
(define-public (reassign-entry-controller (entry-key uint) (new-controller-principal principal))
  (let
    (
      (current-entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get controller-principal current-entry-record) tx-sender) ERR_NOT_AUTHORIZED)

    (map-set content-registry-vault
      { entry-key: entry-key }
      (merge current-entry-record { controller-principal: new-controller-principal })
    )
    (ok true)
  )
)

;; Authorize principal for entry access
(define-public (authorize-entry-access (entry-key uint) (authorized-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get controller-principal entry-record) tx-sender) ERR_NOT_AUTHORIZED)

    (ok true)
  )
)

;; Revoke principal authorization for entry
(define-public (revoke-entry-access (entry-key uint) (authorized-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq (get controller-principal entry-record) tx-sender) ERR_NOT_AUTHORIZED)

    (ok true)
  )
)

;; Update existing entry with new values
(define-public (modify-registry-entry 
  (entry-key uint)
  (new-resource-name (string-ascii 64))
  (new-size-metric uint)
  (new-category-label (string-ascii 128))
  (new-tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get controller-principal current-entry-record) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-resource-name) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len new-resource-name) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (> new-size-metric u0) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (< new-size-metric u1000000000) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (> (len new-category-label) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len new-category-label) u129) ERR_INVALID_STRING_LENGTH)
    (asserts! (tag-list-validator new-tag-list) ERR_INVALID_TAG_FORMAT)

    (map-set content-registry-vault
      { entry-key: entry-key }
      (merge current-entry-record { 
        resource-name: new-resource-name, 
        size-metric: new-size-metric, 
        category-label: new-category-label, 
        tag-list: new-tag-list 
      })
    )
    (ok true)
  )
)

;; Verify entry data integrity against expected values
(define-public (validate-entry-integrity (entry-key uint) (expected-size-metric uint))
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
      (actual-size-metric (get size-metric entry-record))
      (auth-exists (is-some (map-get? authorization-registry { entry-key: entry-key, authorized-principal: tx-sender })))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (or (is-eq (get controller-principal entry-record) tx-sender) auth-exists) ERR_NOT_AUTHORIZED)
    (asserts! (> expected-size-metric u0) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (< expected-size-metric u1000000000) ERR_NUMERIC_BOUNDS_VIOLATION)

    (asserts! (is-eq actual-size-metric expected-size-metric) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (> (len (get resource-name entry-record)) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (> (get timestamp-created entry-record) u0) ERR_INVALID_STRING_LENGTH)

    (ok { 
      integrity-valid: true, 
      size-matches: (is-eq actual-size-metric expected-size-metric),
      timestamp-valid: (> (get timestamp-created entry-record) u0)
    })
  )
)

;; Apply security freeze to entry
(define-public (apply-entry-freeze (entry-key uint) (freeze-justification (string-ascii 128)))
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get controller-principal entry-record) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len freeze-justification) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len freeze-justification) u129) ERR_INVALID_STRING_LENGTH)
    (ok true)
  )
)

;; Activate emergency response protocol
(define-public (trigger-emergency-protocol 
  (entry-key uint) 
  (emergency-code (string-ascii 32))
  (priority-level uint)
)
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (or (is-eq (get controller-principal entry-record) tx-sender) (is-eq contract-deployer tx-sender)) ERR_NOT_AUTHORIZED)
    (asserts! (> (len emergency-code) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len emergency-code) u33) ERR_INVALID_STRING_LENGTH)
    (asserts! (and (>= priority-level u1) (<= priority-level u5)) ERR_NUMERIC_BOUNDS_VIOLATION)

    (map-set content-registry-vault
      { entry-key: entry-key }
      (merge entry-record { 
        category-label: (concat "EMERGENCY_PROTOCOL_" emergency-code),
        size-metric: (+ (get size-metric entry-record) priority-level)
      })
    )

    (map-delete authorization-registry { entry-key: entry-key, authorized-principal: tx-sender })

    (ok { 
      protocol-active: true, 
      emergency-code: emergency-code, 
      priority-level: priority-level,
      activation-timestamp: block-height
    })
  )
)

;; Execute comprehensive validation sequence
(define-public (execute-validation-sequence 
  (entry-key uint)
  (checksum-value uint)
  (validation-token (string-ascii 32))
)
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
      (computed-checksum (+ (get size-metric entry-record) (len (get resource-name entry-record))))
      (auth-record (map-get? authorization-registry { entry-key: entry-key, authorized-principal: tx-sender }))
      (authorized (default-to false (get has-access auth-record)))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (or authorized (is-eq (get controller-principal entry-record) tx-sender)) ERR_NOT_AUTHORIZED)
    (asserts! (> checksum-value u0) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (< checksum-value u999999999) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (> (len validation-token) u5) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len validation-token) u33) ERR_INVALID_STRING_LENGTH)

    (asserts! (is-eq computed-checksum checksum-value) ERR_NUMERIC_BOUNDS_VIOLATION)

    (asserts! (> (get timestamp-created entry-record) (- block-height u1000)) ERR_INVALID_STRING_LENGTH)

    (ok { 
      validation-successful: true,
      checksum-match: (is-eq computed-checksum checksum-value),
      token-applied: validation-token,
      validation-block: block-height,
      validator-principal: tx-sender
    })
  )
)

;; Process multiple authorization changes in batch
(define-public (batch-authorization-update 
  (entry-key uint) 
  (principal-list (list 5 principal)) 
  (grant-status bool)
)
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
      (principal-count (len principal-list))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get controller-principal entry-record) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> principal-count u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (<= principal-count u5) ERR_INVALID_STRING_LENGTH)

    (ok (map batch-authorization-helper principal-list))
  )
)


;; Validate tag list meets structural requirements
(define-private (tag-list-validator (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter single-tag-validator tag-list)) (len tag-list))
  )
)

;; Validate individual tag structure and length
(define-private (single-tag-validator (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Authorization helper for batch processing
(define-private (batch-authorization-helper (authorized-principal principal))
  (map-set authorization-registry
    { entry-key: u1, authorized-principal: authorized-principal }
    { has-access: true }
  )
)

;; Record creation for audit purposes
(define-public (record-audit-trail 
  (entry-key uint) 
  (operation-type (string-ascii 32))
  (operation-metadata (string-ascii 64))
)
  (let
    (
      (entry-record (unwrap! (map-get? content-registry-vault { entry-key: entry-key }) ERR_ENTRY_NOT_FOUND))
      (auth-record (map-get? authorization-registry { entry-key: entry-key, authorized-principal: tx-sender }))
      (authorized (default-to false (get has-access auth-record)))
    )
    (asserts! (entry-exists-check entry-key) ERR_ENTRY_NOT_FOUND)
    (asserts! (or authorized (is-eq (get controller-principal entry-record) tx-sender)) ERR_NOT_AUTHORIZED)
    (asserts! (> (len operation-type) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len operation-type) u33) ERR_INVALID_STRING_LENGTH)
    (asserts! (> (len operation-metadata) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len operation-metadata) u65) ERR_INVALID_STRING_LENGTH)

    (ok { 
      logged: true,
      principal-actor: tx-sender,
      operation-type: operation-type,
      operation-metadata: operation-metadata,
      block-timestamp: block-height,
      entry-key: entry-key
    })
  )
)

;; Initialize new registry entry with validation
(define-public (register-new-content 
  (resource-name (string-ascii 64))
  (size-metric uint)
  (category-label (string-ascii 128))
  (tag-list (list 10 (string-ascii 32)))
)
  (let
    (
      (next-entry-key (+ (var-get registry-entry-count) u1))
    )
    (asserts! (> (len resource-name) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len resource-name) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (> size-metric u0) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (< size-metric u1000000000) ERR_NUMERIC_BOUNDS_VIOLATION)
    (asserts! (> (len category-label) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len category-label) u129) ERR_INVALID_STRING_LENGTH)
    (asserts! (tag-list-validator tag-list) ERR_INVALID_TAG_FORMAT)

    (map-insert content-registry-vault
      { entry-key: next-entry-key }
      {
        resource-name: resource-name,
        controller-principal: tx-sender,
        size-metric: size-metric,
        timestamp-created: block-height,
        category-label: category-label,
        tag-list: tag-list
      }
    )

    (map-insert authorization-registry
      { entry-key: next-entry-key, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set registry-entry-count next-entry-key)
    (ok next-entry-key)
  )
)



