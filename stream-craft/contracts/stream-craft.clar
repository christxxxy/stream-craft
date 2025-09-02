;; StreamCraft - Decentralized Identity and Reputation Protocol
;; Implements dynamic trust distribution through cross-network social attestations

;; Error Constants
(define-constant ERR-NOT-AUTHORIZED (err u1000))
(define-constant ERR-INSUFFICIENT-REPUTATION (err u1001))
(define-constant ERR-INVALID-AMOUNT (err u1002))
(define-constant ERR-PROTOCOL-PAUSED (err u1003))
(define-constant ERR-INVALID-NETWORK (err u1004))
(define-constant ERR-LOCK-PERIOD-INVALID (err u1005))
(define-constant ERR-INSUFFICIENT-TRUST (err u1006))
(define-constant ERR-REBALANCE-FAILED (err u1007))
(define-constant ERR-RISK-LIMIT-EXCEEDED (err u1008))
(define-constant ERR-BRIDGE-ERROR (err u1009))
(define-constant ERR-INVALID-CHAIN (err u1010))
(define-constant ERR-SLIPPAGE-TOO-HIGH (err u1011))
(define-constant ERR-COOLDOWN-ACTIVE (err u1012))
(define-constant ERR-INVALID-BATCH-SIZE (err u1013))
(define-constant ERR-OPERATION-FAILED (err u1014))
(define-constant ERR-INVALID-SIGNATURE (err u1015))
(define-constant ERR-INSUFFICIENT-BALANCE (err u1016))
(define-constant ERR-UNLOCK-NOT-READY (err u1017))

;; Contract Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant MAX-NETWORK-EXPOSURE u7000) ;; 70% max exposure to single network
(define-constant MIN-LOCK-PERIOD u144) ;; 1 day in blocks
(define-constant MAX-LOCK-PERIOD u52560) ;; 1 year in blocks
(define-constant ATTESTATION-FEE u300) ;; 3%
(define-constant BRIDGE-FEE u50) ;; 0.5%
(define-constant REBALANCE-THRESHOLD u100) ;; 1% trust difference threshold
(define-constant MAX-BATCH-SIZE u50)
(define-constant COOLDOWN-PERIOD u144) ;; 1 day
(define-constant EMERGENCY-THRESHOLD u5) ;; Emergency votes needed
(define-constant BASIS-POINTS u10000) ;; For percentage calculations

;; Protocol State Variables
(define-data-var protocol-paused bool false)
(define-data-var total-scid-supply uint u0)
(define-data-var total-sctrep-supply uint u0)
(define-data-var total-vetrust-supply uint u0)
(define-data-var privacy-fund-balance uint u0)
(define-data-var emergency-pause-votes uint u0)
(define-data-var last-rebalance-block uint u0)
(define-data-var trust-boost-multiplier uint u10000) ;; Base 10000 = 1x
(define-data-var protocol-version uint u1)
(define-data-var total-fees-collected uint u0)
(define-data-var governance-token-supply uint u1000000)
(define-data-var minimum-attestation uint u1000000) ;; 1 STX minimum

;; User Data Maps
(define-map user-scid-balance principal uint)
(define-map user-sctrep-balance principal uint)
(define-map user-vetrust-balance principal uint)
(define-map user-lock-periods principal {amount: uint, unlock-block: uint, lock-duration: uint})
(define-map user-trust-earned principal uint)
(define-map user-last-claim-block principal uint)
(define-map user-privacy-tolerance principal uint) ;; 1-10 scale
(define-map user-cooldowns principal uint)
(define-map user-attestations principal uint)
(define-map user-governance-power principal uint)

;; Network Data Maps
(define-map supported-networks uint {
    name: (string-ascii 32),
    chain: (string-ascii 16),
    current-trust-rate: uint,
    total-participants: uint,
    privacy-score: uint,
    is-active: bool,
    allocation-percentage: uint
})

(define-map chain-bridges (string-ascii 16) {
    bridge-address: principal,
    is-active: bool,
    total-bridged: uint,
    fees-collected: uint
})

(define-map trust-snapshots uint {
    block-height: uint,
    total-trust: uint,
    network-trusts: (list 20 uint),
    rebalance-needed: bool
})

(define-map admin-permissions principal bool)
(define-map institutional-users principal {
    custom-privacy-params: bool,
    priority-rebalancing: bool,
    fee-discount: uint
})

(define-map batch-operations uint {
    operator: principal,
    operation-type: (string-ascii 32),
    total-amount: uint,
    processed-count: uint,
    status: (string-ascii 16)
})

(define-map event-logs uint {
    event-type: (string-ascii 32),
    user: principal,
    amount: uint,
    block-height: uint,
    additional-data: (string-ascii 64)
})

(define-map security-parameters (string-ascii 32) uint)

;; Event counter for logging
(define-data-var event-counter uint u0)
(define-data-var batch-counter uint u0)

;; Authorization Functions
(define-private (is-contract-owner)
    (is-eq tx-sender CONTRACT-OWNER))

(define-private (is-admin)
    (or (is-contract-owner) 
        (default-to false (map-get? admin-permissions tx-sender))))

(define-private (check-protocol-not-paused)
    (begin
        (asserts! (not (var-get protocol-paused)) ERR-PROTOCOL-PAUSED)
        (ok true)))

(define-private (check-cooldown (user principal))
    (let ((last-action (default-to u0 (map-get? user-cooldowns user))))
        (begin
            (asserts! (>= block-height (+ last-action COOLDOWN-PERIOD)) ERR-COOLDOWN-ACTIVE)
            (ok true))))

(define-private (update-cooldown (user principal))
    (map-set user-cooldowns user block-height))

;; Event Logging Functions
(define-private (log-event (event-type (string-ascii 32)) (user principal) (amount uint) (additional-data (string-ascii 64)))
    (let ((event-id (var-get event-counter)))
        (map-set event-logs event-id {
            event-type: event-type,
            user: user,
            amount: amount,
            block-height: block-height,
            additional-data: additional-data
        })
        (var-set event-counter (+ event-id u1))
        event-id))

;; Helper Functions
(define-private (calculate-user-trust (user principal) (blocks uint))
    (let ((user-balance (default-to u0 (map-get? user-scid-balance user)))
          (privacy-tolerance (default-to u5 (map-get? user-privacy-tolerance user))))
        ;; Simple trust calculation: base trust * privacy multiplier * time
        (/ (* (* user-balance privacy-tolerance) blocks) u1000000)))

(define-private (apply-trust-boost (base-trust uint) (user principal))
    (let ((boost-multiplier (var-get trust-boost-multiplier))
          (vetrust-balance (default-to u0 (map-get? user-vetrust-balance user))))
        ;; Apply boost based on veTrust holdings
        (if (> vetrust-balance u0)
            (/ (* base-trust (+ boost-multiplier u2000)) BASIS-POINTS) ;; 20% boost for veTrust holders
            (/ (* base-trust boost-multiplier) BASIS-POINTS))))

(define-private (get-user-fee-rate (user principal))
    (let ((institutional-data (map-get? institutional-users user)))
        (match institutional-data
            data (- ATTESTATION-FEE (get fee-discount data))
            ATTESTATION-FEE)))

(define-private (check-rebalance-needed)
    (let ((last-rebalance (var-get last-rebalance-block)))
        (if (>= (- block-height last-rebalance) u1440) ;; 10 days
            (begin
                (var-set last-rebalance-block block-height)
                (log-event "rebalance-triggered" tx-sender u0 "automatic")
                (ok true))
            (ok true))))

(define-private (trigger-rebalance)
    (begin
        (var-set last-rebalance-block block-height)
        (log-event "rebalance-triggered" tx-sender u0 "automatic")
        (ok true)))

;; Security Functions
(define-private (initialize-security-params)
    (begin
        (map-set security-parameters "max-single-attestation" u50000000) ;; 50 STX
        (map-set security-parameters "max-daily-withdrawals" u100000000) ;; 100 STX
        (map-set security-parameters "slippage-tolerance" u500) ;; 5%
        true))

(define-private (check-security-limits (operation (string-ascii 32)) (amount uint))
    (let ((max-attestation (default-to u50000000 (map-get? security-parameters "max-single-attestation"))))
        (if (is-eq operation "attestation")
            (begin
                (asserts! (<= amount max-attestation) ERR-RISK-LIMIT-EXCEEDED)
                (ok true))
            (ok true))))

;; Admin Functions
(define-public (set-admin (admin principal) (status bool))
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (map-set admin-permissions admin status)
        (log-event "admin-update" admin u0 "status-changed")
        (ok true)))

(define-public (emergency-pause)
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (var-set protocol-paused true)
        (log-event "emergency-pause" tx-sender u0 "protocol-paused")
        (ok true)))

(define-public (resume-protocol)
    (begin
        (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
        (var-set protocol-paused false)
        (var-set emergency-pause-votes u0)
        (log-event "protocol-resume" tx-sender u0 "protocol-resumed")
        (ok true)))

(define-public (emergency-vote-pause)
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (let ((current-votes (var-get emergency-pause-votes)))
            (var-set emergency-pause-votes (+ current-votes u1))
            (if (>= (+ current-votes u1) EMERGENCY-THRESHOLD)
                (begin
                    (var-set protocol-paused true)
                    (log-event "emergency-vote-pause" tx-sender current-votes "threshold-reached")
                    (ok true))
                (ok false)))))

(define-public (add-network (network-id uint) (name (string-ascii 32)) (chain (string-ascii 16)) (initial-trust-rate uint) (privacy-score uint))
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (asserts! (< privacy-score u11) ERR-INVALID-NETWORK)
        (map-set supported-networks network-id {
            name: name,
            chain: chain,
            current-trust-rate: initial-trust-rate,
            total-participants: u0,
            privacy-score: privacy-score,
            is-active: true,
            allocation-percentage: u0
        })
        (log-event "network-added" tx-sender network-id name)
        (ok true)))

(define-public (update-trust-boost (new-multiplier uint))
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (asserts! (and (>= new-multiplier u5000) (<= new-multiplier u30000)) ERR-INVALID-AMOUNT)
        (var-set trust-boost-multiplier new-multiplier)
        (log-event "trust-boost-update" tx-sender new-multiplier "multiplier-changed")
        (ok true)))

(define-public (add-bridge (chain (string-ascii 16)) (bridge-addr principal))
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (map-set chain-bridges chain {
            bridge-address: bridge-addr,
            is-active: true,
            total-bridged: u0,
            fees-collected: u0
        })
        (log-event "bridge-added" bridge-addr u0 chain)
        (ok true)))

(define-public (update-security-param (param (string-ascii 32)) (value uint))
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (map-set security-parameters param value)
        (log-event "security-update" tx-sender value param)
        (ok true)))

;; Core Protocol Functions
(define-public (attest-and-mint (amount uint) (privacy-tolerance uint))
    (begin
        (try! (check-protocol-not-paused))
        (try! (check-cooldown tx-sender))
        (asserts! (> amount u0) ERR-INVALID-AMOUNT)
        (asserts! (>= amount (var-get minimum-attestation)) ERR-INVALID-AMOUNT)
        (asserts! (and (>= privacy-tolerance u1) (<= privacy-tolerance u10)) ERR-INVALID-AMOUNT)
        (try! (check-security-limits "attestation" amount))
        
        ;; Update user balances
        (map-set user-scid-balance tx-sender 
            (+ (default-to u0 (map-get? user-scid-balance tx-sender)) amount))
        (map-set user-privacy-tolerance tx-sender privacy-tolerance)
        (map-set user-last-claim-block tx-sender block-height)
        (update-cooldown tx-sender)
        
        ;; Update total supply
        (var-set total-scid-supply (+ (var-get total-scid-supply) amount))
        
        ;; Calculate and assign governance power
        (let ((governance-power (/ (* amount u100) u1000000))) ;; 0.01% per STX
            (map-set user-governance-power tx-sender 
                (+ (default-to u0 (map-get? user-governance-power tx-sender)) governance-power)))
        
        ;; Log event and trigger rebalancing
        (let ((event-id (log-event "attestation" tx-sender amount "scid-minted"))
              (rebalance-result (check-rebalance-needed)))
            (ok amount))))

(define-public (lock-sctrep-for-vetrust (amount uint) (lock-duration uint))
    (begin
        (try! (check-protocol-not-paused))
        (try! (check-cooldown tx-sender))
        (asserts! (> amount u0) ERR-INVALID-AMOUNT)
        (asserts! (>= lock-duration MIN-LOCK-PERIOD) ERR-LOCK-PERIOD-INVALID)
        (asserts! (<= lock-duration MAX-LOCK-PERIOD) ERR-LOCK-PERIOD-INVALID)
        
        (let ((user-sctrep (default-to u0 (map-get? user-sctrep-balance tx-sender)))
              (unlock-block (+ block-height lock-duration))
              (vetrust-amount (/ (* amount lock-duration) MAX-LOCK-PERIOD))) ;; Longer locks = more veTrust
            
            ;; Check user has sufficient SCTREP balance
            (asserts! (>= user-sctrep amount) ERR-INSUFFICIENT-BALANCE)
            
            ;; Update user balances
            (map-set user-sctrep-balance tx-sender (- user-sctrep amount))
            (map-set user-vetrust-balance tx-sender 
                (+ (default-to u0 (map-get? user-vetrust-balance tx-sender)) vetrust-amount))
            
            ;; Set lock period
            (map-set user-lock-periods tx-sender {
                amount: amount,
                unlock-block: unlock-block,
                lock-duration: lock-duration
            })
            
            ;; Update supplies
            (var-set total-sctrep-supply (- (var-get total-sctrep-supply) amount))
            (var-set total-vetrust-supply (+ (var-get total-vetrust-supply) vetrust-amount))
            
            (update-cooldown tx-sender)
            (log-event "vetrust-lock" tx-sender amount "locked")
            (ok vetrust-amount))))

(define-public (unlock-vetrust)
    (begin
        (try! (check-protocol-not-paused))
        
        (let ((lock-info (unwrap! (map-get? user-lock-periods tx-sender) ERR-INSUFFICIENT-BALANCE))
              (user-vetrust (default-to u0 (map-get? user-vetrust-balance tx-sender))))
            
            ;; Check if unlock period has passed
            (asserts! (>= block-height (get unlock-block lock-info)) ERR-UNLOCK-NOT-READY)
            
            ;; Return locked SCTREP
            (map-set user-sctrep-balance tx-sender 
                (+ (default-to u0 (map-get? user-sctrep-balance tx-sender)) (get amount lock-info)))
            
            ;; Remove veTrust
            (map-set user-vetrust-balance tx-sender u0)
            
            ;; Clear lock period
            (map-delete user-lock-periods tx-sender)
            
            ;; Update supplies
            (var-set total-sctrep-supply (+ (var-get total-sctrep-supply) (get amount lock-info)))
            (var-set total-vetrust-supply (- (var-get total-vetrust-supply) user-vetrust))
            
            (log-event "vetrust-unlock" tx-sender (get amount lock-info) "unlocked")
            (ok (get amount lock-info)))))

(define-public (claim-trust-rewards)
    (begin
        (try! (check-protocol-not-paused))
        
        (let ((last-claim (default-to u0 (map-get? user-last-claim-block tx-sender)))
              (blocks-since-claim (- block-height last-claim))
              (base-trust (calculate-user-trust tx-sender blocks-since-claim))
              (boosted-trust (apply-trust-boost base-trust tx-sender)))
            
            ;; Update user trust earned
            (map-set user-trust-earned tx-sender 
                (+ (default-to u0 (map-get? user-trust-earned tx-sender)) boosted-trust))
            
            ;; Update SCTREP balance (trust rewards)
            (map-set user-sctrep-balance tx-sender 
                (+ (default-to u0 (map-get? user-sctrep-balance tx-sender)) boosted-trust))
            
            ;; Update claim block
            (map-set user-last-claim-block tx-sender block-height)
            
            ;; Update total supply
            (var-set total-sctrep-supply (+ (var-get total-sctrep-supply) boosted-trust))
            
            (log-event "trust-claimed" tx-sender boosted-trust "rewards")
            (ok boosted-trust))))

(define-public (cross-chain-bridge (target-chain (string-ascii 16)) (amount uint))
    (begin
        (try! (check-protocol-not-paused))
        (try! (check-cooldown tx-sender))
        (asserts! (> amount u0) ERR-INVALID-AMOUNT)
        
        (let ((bridge-info (unwrap! (map-get? chain-bridges target-chain) ERR-INVALID-CHAIN))
              (user-balance (default-to u0 (map-get? user-scid-balance tx-sender)))
              (bridge-fee (/ (* amount BRIDGE-FEE) BASIS-POINTS))
              (net-amount (- amount bridge-fee)))
            
            ;; Check bridge is active
            (asserts! (get is-active bridge-info) ERR-BRIDGE-ERROR)
            
            ;; Check user has sufficient balance
            (asserts! (>= user-balance amount) ERR-INSUFFICIENT-BALANCE)
            
            ;; Deduct from user balance
            (map-set user-scid-balance tx-sender (- user-balance amount))
            
            ;; Update bridge stats
            (map-set chain-bridges target-chain 
                (merge bridge-info {
                    total-bridged: (+ (get total-bridged bridge-info) net-amount),
                    fees-collected: (+ (get fees-collected bridge-info) bridge-fee)
                }))
            
            ;; Update total fees
            (var-set total-fees-collected (+ (var-get total-fees-collected) bridge-fee))
            
            (update-cooldown tx-sender)
            (log-event "bridge-transfer" tx-sender net-amount target-chain)
            (ok net-amount))))

(define-public (batch-operation (operation-type (string-ascii 32)) (amounts (list 50 uint)) (users (list 50 principal)))
    (begin
        (asserts! (is-admin) ERR-NOT-AUTHORIZED)
        (try! (check-protocol-not-paused))
        
        (let ((batch-id (var-get batch-counter))
              (total-amount (fold + amounts u0)))
            
            ;; Validate batch size
            (asserts! (<= (len amounts) MAX-BATCH-SIZE) ERR-INVALID-BATCH-SIZE)
            (asserts! (is-eq (len amounts) (len users)) ERR-INVALID-BATCH-SIZE)
            
            ;; Create batch operation record
            (map-set batch-operations batch-id {
                operator: tx-sender,
                operation-type: operation-type,
                total-amount: total-amount,
                processed-count: u0,
                status: "initiated"
            })
            
            (var-set batch-counter (+ batch-id u1))
            (log-event "batch-operation" tx-sender total-amount operation-type)
            (ok batch-id))))

;; Read-only Functions
(define-read-only (get-user-balances (user principal))
    {
        scid: (default-to u0 (map-get? user-scid-balance user)),
        sctrep: (default-to u0 (map-get? user-sctrep-balance user)),
        vetrust: (default-to u0 (map-get? user-vetrust-balance user)),
        governance-power: (default-to u0 (map-get? user-governance-power user))
    })

(define-read-only (get-protocol-stats)
    {
        total-scid-supply: (var-get total-scid-supply),
        total-sctrep-supply: (var-get total-sctrep-supply),
        total-vetrust-supply: (var-get total-vetrust-supply),
        total-fees-collected: (var-get total-fees-collected),
        protocol-paused: (var-get protocol-paused),
        protocol-version: (var-get protocol-version)
    })

(define-read-only (get-network-info (network-id uint))
    (map-get? supported-networks network-id))

(define-read-only (get-user-lock-info (user principal))
    (map-get? user-lock-periods user))

(define-read-only (get-bridge-info (chain (string-ascii 16)))
    (map-get? chain-bridges chain))

(define-read-only (calculate-pending-trust (user principal))
    (let ((last-claim (default-to u0 (map-get? user-last-claim-block user)))
          (blocks-since-claim (- block-height last-claim)))
        (if (> blocks-since-claim u0)
            (apply-trust-boost (calculate-user-trust user blocks-since-claim) user)
            u0)))

(define-read-only (get-event-log (event-id uint))
    (map-get? event-logs event-id))

(define-read-only (is-user-admin (user principal))
    (or (is-eq user CONTRACT-OWNER) 
        (default-to false (map-get? admin-permissions user))))

;; Initialize contract
(begin
    (initialize-security-params)
    (var-set last-rebalance-block block-height))