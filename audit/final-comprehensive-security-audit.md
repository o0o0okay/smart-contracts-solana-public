# TruFin Solana Staker — Final Comprehensive Security Audit

**Audit date:** 2026-12-19 (UTC)  
**Target repository:** `TruFin-io/smart-contracts-solana-public`  
**Target commit:** `c90a46f5d14d1af199762937e3be1e529c281ad5`  
**Working branch:** `arena/0bdc00de-smart-contracts-solana-public`  
**Program ID in source:** `6EZAJVrNQdnBJU6ULxXSDaEoK6fN7C3iXTCkZKRWDdGM`  
**Upstream Stake Pool source reviewed:** `solana-program/stake-pool` v2.2.0, commit `600c4a92286a7ec06404cc03172c10269068396a`  
**Upstream SPL Token processor source reviewed:** commit `dfb260231c761be7d9c8b63728e770a102b86495`

## 1. Executive conclusion

This is an independent, source-focused review of the target checkout, its documented configuration, the existing integer ledger, a public client example, and selected pinned SPL Stake Pool / SPL Token processor paths. No deployed account state was queried, and no build, local-validator/LiteSVM test, transaction simulation, or public-chain activity was performed. Consequently, source-level attack conditions must not be mistaken for findings demonstrated against a currently deployed instance.

The review identifies two conditional concerns:

1. **F-01 — donation/very-small-supply share-price edge with no enforced minimum output:** the Staker forwards plain SPL `DepositSol` and does not let the depositor enforce `minimum_pool_tokens_out`. The pinned upstream calculation has a 1:1 bootstrap branch when either total lamports or pool-token supply is zero, and uses integer truncation otherwise. A first depositor may therefore receive shares against assets already present without corresponding supply. The existing ledger illustrates sensitive sequences, but does not establish that this state or a victim loss occurred in production. The single final classification for F-01 is **`LOW-CONFIDENCE POTENTIAL`**.
2. **F-02 — first-initializer authority capture:** `initialize_staker` initializes the singleton access PDA without requiring the configured owner or stake manager to sign. If that PDA is still uninitialized, any first caller can select both authorities. Repository prose says the live program is initialized, but no deployed-state verification was authorized or performed. F-02 is therefore conditional and is not asserted as an active deployed vulnerability.

**No confirmed Critical or High vulnerability is established by this review.** No theft, realized loss, unauthorized mainnet action, or production exploit is claimed. The concerns above require state-/deployment-specific verification, and the share-price concern additionally requires a reproducible, permitted local execution before impact or bounty eligibility can be asserted.

Other examined areas—authority transitions, whitelist and third-party claims, CPI account validation, stake/validator lifecycle, withdrawal routes, checked integer arithmetic, and the prior ledger’s reconciliation—did not produce another independently substantiated exploitable finding. Operational concentration, validator configuration, pool liquidity, fee configuration, initialization procedures, and external-program behavior remain relevant trust and residual-risk boundaries.

## 2. Scope, method, and evidence limits

### Included

- Every exported Staker instruction and its implementation in `programs/staker/src/lib.rs` and `programs/staker/src/instructions/{initialize,setters,whitelist,third_party_whitelist,staking,validators}.rs`.
- State layouts, PDA seeds, Anchor account constraints, authorization checks, error handling, and arithmetic relevant to the reviewed flows (`state/types.rs`, `checks.rs`, `constants.rs`, `error.rs`).
- Deposit/withdraw share accounting and selected upstream Stake Pool v2.2.0 paths, including `process_deposit_sol`, `process_withdraw_stake`, token minting, and related state calculations; selected SPL Token `MintTo` validation.
- The repository README/configuration, public integration evidence recorded in `audit/phase3.11-report.md`, and an independent reconciliation of `audit/phase3.10-ledger.csv`.
- The source’s security metadata link and the live public TruYields Immunefi information/scope pages as retrieved on the audit date.

### Not performed / not established

- No RPC request, account read, cluster query, transaction, wallet action, asset transfer, deployment inspection, or access to private triage history.
- No `cargo test`, Anchor build, TypeScript test, LiteSVM run, exploit PoC execution, or source-to-binary reproducibility check. `cargo`, `rustc`, `anchor`, and `bun` are absent; `node_modules/` and `target/` are absent.
- No finding is based on a presumed live fee, seed, pool supply, token balance, whitelist, program upgrade authority, or validator configuration. Where deployment state matters, it is expressly `NOT VERIFIED`.
- No cost, rent, transaction-fee, or priority-fee estimates are offered. Model net flows are arithmetic only and are not realized P&L.

Evidence terms: **SOURCE VERIFIED** means confirmed in the target or pinned upstream source; **REPOSITORY-DOCUMENTED** means asserted in repository documentation but not independently established on chain; **NOT VERIFIED** means deployment/runtime facts were not checked.

## 3. Findings summary

| ID | Severity / status | Classification | Short description |
|---|---|---|---|
| F-01 | Unscored; conditional economic risk | **`LOW-CONFIDENCE POTENTIAL`** | Bootstrap / donation-sensitive share accounting combined with amount-only Staker deposit CPI and no user-enforced minimum share output. No production state or loss established. |
| F-02 | Conditional high-impact deployment hazard; not confirmed active | Potential, only if the singleton access PDA is uninitialized | Any caller can perform the first initialization and choose `owner` and `stake_manager`; configured authorities do not sign. README says initialization is complete, but this was not checked against deployment state. |

**Confirmed findings: 0. Confirmed Critical: 0. Confirmed High: 0.** F-02 describes a serious conditional failure mode, not evidence that an attacker can currently initialize or control the stated deployed program. F-01 is not given a severity rating because exploitability and loss are not demonstrated.

## 4. F-01 — Bootstrap/donation-sensitive share pricing without enforced minimum output

**Classification (exactly one): `LOW-CONFIDENCE POTENTIAL`**  
**Severity:** Unscored; actual exploitability/impact not established.  
**Affected source:** `programs/staker/src/instructions/staking.rs:136–198, 350–422`; upstream `processor.rs` `process_deposit_sol`; upstream `state.rs` `calc_pool_tokens_for_deposit` and fee helpers.  
**Bounty status:** Not determined; see Section 10.

### Source behavior

- Staker checks that the user signed, the user-status PDA is `Whitelisted`, and the singleton access account is not paused. It refreshes Stake Pool accounting through permissionless `UpdateStakePoolBalance`, then invokes Stake Pool instruction discriminator `14` (`DepositSol`) with an amount. The validator-directed deposit uses the same plain deposit CPI, adds stake-account rent to the deposit, and then invokes the stake increase path.
- Neither Staker deposit instruction accepts a minimum pool-token output. The Staker CPI does not use upstream `DepositSolWithSlippage` (whose upstream processor checks an optional minimum before transferring lamports and minting).
- In the pinned upstream source, `calc_pool_tokens_for_deposit` returns the deposit amount when `total_lamports == 0` **or** `pool_token_supply == 0`; otherwise it computes `floor(deposit_lamports × pool_token_supply / total_lamports)` using checked `u128` intermediate arithmetic. Upstream deposit processing rounds the deposit-fee calculation up, rejects a user output of zero, and—when a slippage variant supplies a minimum—checks it before the SOL transfer and token mints. The ordinary variant has no minimum to check.
- The Staker’s pre-deposit update is material: unsolicited lamports in the pool reserve are folded into current pool accounting before the subsequent deposit. A stale reserve-balance window is therefore not a supported basis for this finding. The concern is the economics of the state the refreshed pool reports, especially an unrepresented donation/asset balance or extremely small supply, not a failure to refresh.

### Preconditions and plausible impact

A user must be eligible to deposit through the whitelist (or the account must otherwise be admitted by the trusted onboarding process). A share-price attack also needs a favorable bootstrap/near-bootstrap state and a transaction sequence in which an economically meaningful amount is captured or another depositor receives materially fewer shares than expected. The target source provides no minimum-output argument to bind the user’s execution to a pre-sign quote. It does **not** follow that every donation is theft: a donation can legitimately accrue to existing share holders, and a user may intentionally accept the execution-time price.

The prior PHASE 3.10 model assumes a 1:1 seed with seed tokens held by the modeled attacker, then a donation and a 5% reward-fee update, followed by deposits and withdrawals. That is a deliberately sensitive mathematical scenario, not a demonstrated live pool state. The existing README documents a 1 SOL seed practice and states that the seed is kept for the pool’s life; it also states that the Staker does not enforce a minimum seed or lock. Documentation does not verify the current supply, seed ownership, deposit/epoch/withdrawal fee settings, or whether any real depositor was adversely affected.

The public example reviewed in PHASE 3.11 constructs a fixed-amount deposit without an explicit expected-share minimum. No retail UI was established, and no conclusion is made about any wallet’s generic transaction preview or other client’s pre-sign simulation. A quote or simulation alone would not enforce an on-chain minimum.

### PoC design and status

**Not executed.** A safe local proof should initialize a fresh local pool under explicit, recorded assumptions; create the bootstrap/donation state using permitted local instructions; invoke the Staker deposit and compare its received pool-token amount to a same-state upstream slippage-protected deposit with an intentionally chosen minimum; then add a second depositor and withdraw under the pinned source’s rules. It should record exact integer inputs/outputs, check mint supply and all account balances, and demonstrate whether the first depositor’s advantage is merely a transfer of a modeled donation or a loss from another depositor. Tests should include both zero-supply and nonzero-supply bootstrap cases, fee rounding boundaries, pool-update ordering, and failure rollback. Do not run this on mainnet or public testnet: the published program rules prohibit that testing.

### Remediation

Prefer a Staker instruction that accepts and forwards `minimum_pool_tokens_out` to SPL `DepositSolWithSlippage`, and expose a client quote/minimum with a user-selected tolerance. Separately, establish bootstrap ownership and initial supply atomically, prevent arbitrary unrepresented donations from granting the first minter an unintended windfall (for example, with a locked seed or virtual offset if suitable to the design), and test exact integer edge cases. A client-side simulation is useful feedback but is not a substitute for enforced minimum output.

## 5. F-02 — Unauthenticated first initialization can select all control authorities

**Status:** Source-confirmed condition; current deployment applicability `NOT VERIFIED`.  
**Severity:** High-impact if a relevant instance is uninitialized; not scored as a confirmed active vulnerability.  
**Affected source:** `programs/staker/src/instructions/initialize.rs:7–67`; `Access` / `Agent` / `StakeManager` definitions in `programs/staker/src/state/types.rs`.

### Source behavior and exploit path

`InitializeStaker` uses `init` for the singleton `[b"access"]` PDA and creates the initial owner Agent PDA and StakeManager PDA. Its `signer` is required to sign and pays rent, but `owner_info` and `stake_manager_info` are unchecked `AccountInfo`s, not signers. The handler copies those keys directly into `access.owner` and `access.stake_manager`. There is no allowlist, deployment-authority check, expected-key constraint, or signature requirement for either selected authority. As a result, if the access PDA is uninitialized, a first caller can supply keys they control and initialize the program with those authorities. The PDA’s `init` constraint prevents a second successful initialization once it exists.

The selected owner receives an Agent PDA and can use the owner-authorized administration surface. The selected stake manager can use the stake-management contexts. This is privileged role capture; it is not, by itself, proof that user assets can be transferred to the attacker. The exact resulting impact depends on the deployed Stake Pool authority wiring and what operations those privileges permit.

### Deployment condition and reconciliation

The target README and an inline source comment assert that the live program is already initialized and characterize initialization as a trusted, one-time deployment step. Those assertions are repository-documented only. No RPC or account query was made, so the initialized state of the singleton for any cluster, the relevant program deployment, and its upgradeability are unverified. If the target instance’s PDA is already initialized, this first-call path is closed for that instance; this report does not claim an attacker can reinitialize it. If not, an attacker able to submit the first transaction can choose the control keys. The bounty’s listed Solana testnet asset must be evaluated independently; a statement about one instance would not establish another’s state.

### PoC design and remediation

**Not executed.** A safe local test can start from a fresh program deployment, let an arbitrary payer call `initialize_staker` with attacker-controlled owner/manager keys that do not sign, then assert the stored keys and demonstrate that subsequent privileged checks accept those keys. A second initialization should fail. This is an isolated local test only.

Make initialization atomic with the trusted deployment transaction and verify the resulting PDA before exposing the program, or require a trusted initializer/deployer signature and constrain the expected owner and manager keys. Publish deployment/initialization verification as an operational control. The existing prose that initialization is trusted should not substitute for a program-level check or auditable deployment evidence.

## 6. Source review: authority and PDA/account controls

### Instruction inventory

| Exported instruction(s) | Required authority / principal gate | Review disposition |
|---|---|---|
| `initialize_staker` | Any signing payer can call once; configured owner/manager are not required to sign | Conditional F-02; safe only after trusted first initialization. |
| `pause`, `unpause` | Current owner signer | State transition is constrained to the opposite current pause state. |
| `set_pending_owner`, `claim_ownership` | Current owner sets; pending owner signs claim | Two-step ownership transfer; claim clears pending key and ensures new owner Agent marker. |
| `set_stake_manager` | Current owner signer | Creates new manager marker, closes old marker, updates manager key. |
| `add_agent`, `remove_agent` | Existing agent signer | Owner is protected; self-removal is prohibited and removing an agent requires another agent. |
| `add_user_to_whitelist`, `add_user_to_blacklist`, `clear_user_status` | Existing regular agent signer | Agent-controlled status changes on the user PDA; no non-agent status mutation found. |
| `add_third_party_agent`, `remove_third_party_agent` | Existing regular agent signer | Custodian registry is controlled by regular agents. Removal does not itself clear user status/claim. |
| `third_party_add_user_to_whitelist`, `third_party_add_user_to_blacklist`, `third_party_clear_user_status` | Registered custodian signer and, where applicable, its matching user claim | Custodian actions are restricted to claimed users; custodian cannot clear a blacklist. |
| `agent_release_third_party_user` | Existing regular agent signer | Can close a claim without altering user status, including an orphaned claim. |
| `deposit` | Signed user, whitelisted status, unpaused Staker | Calls balance update then plain `DepositSol`; no minimum output. |
| `deposit_to_specific_validator` | Signed user, whitelisted status, unpaused Staker | Same minimum-output limitation; validates active validator stake and uses caller-selected seeds before staking. |
| `add_validator`, `remove_validator` | Current owner signer | Stake Pool mutations are delegated to fixed upstream program using Staker `staker` PDA. |
| `increase_validator_stake`, `decrease_validator_stake` | Stake-manager signer with matching PDA | Delegated to fixed upstream program; active-stake guard applies to increase; reviewed seed/authority checks found no independent exploit. |
| User withdrawal | None in Staker | No Staker withdrawal export; users exit through the Stake Pool’s `WithdrawStake` path, subject to source and cooldown constraints. |

### Admin and stake-management roles

- Owner-gated pause/unpause, pending-owner setting, stake-manager rotation, validator add/remove, and related calls require the `access` PDA and compare the signing key to the stored owner. Ownership transfer is two-step: current owner sets a pending key; that pending key must sign `claim_ownership`. Claiming creates the new owner’s Agent marker if needed. Stake-manager operations derive a `stake_manager` PDA from the signer. These checks are consistently visible in the reviewed contexts.
- `AddAgent` requires an existing agent marker, not the owner key itself. The owner is created as an agent on initialization and cannot be removed. Removal requires another agent and rejects removing the owner or oneself. This protects against self-removing the final agent but makes agents trusted whitelist administrators.
- `SetStakeManager` creates the replacement role PDA, closes the prior manager PDA with rent returned to the owner, and updates the key in `Access`. The new manager key is not required to sign at rotation time; this is a conscious handoff-style authority choice, not an outsider privilege because the owner authorizes it.
- Authority accounts are program PDAs with fixed seeds (`access`, `agent`, `stake_manager`, user and third-party markers); `Account<T>` validates ownership/discriminator, and relevant contexts constrain seeds and bumps. Raw external accounts are passed to SPL CPIs, where relevant state/address relationships are checked by the called program. See Section 7 for that boundary.

### Whitelist and custodian model

- Deposits require the user’s status PDA to be `Whitelisted`; unlisted users do not have an open deposit path. The normal user status is keyed by user pubkey. A regular agent can whitelist, blacklist, or clear a status. These are intentionally high-trust administrator functions.
- Third-party custodians must first be registered by a regular agent. A custodian can onboard a user only when the user is unclaimed and in the permitted status, and creates a `ThirdPartyUser` ownership claim. A custodian can modify only its own claimed user; it cannot clear a blacklist. A regular agent can release any custodian claim, including an orphaned one, while status changes remain separately controlled. Removing a custodian does not implicitly modify all users’ status/claims; the README documents this operational cleanup behavior.
- These mechanisms can create administrative exclusion or onboarding errors; no permissionless bypass, unauthorized user status mutation, or exploitable claim takeover was substantiated in the reviewed source. Trusted-agent key compromise/abuse is outside the nonprivileged attacker model and, under the current bounty scope rules, impacts requiring privileged-address access are excluded absent privilege-modifying code.

### Account and signer caveats

Several stake-pool and stake accounts are intentionally `AccountInfo` rather than Anchor-typed accounts. Most are validated by the fixed Stake Pool CPI and/or explicit program/sysvar address constraints. The account metas passed to the CPI are derived from the supplied AccountInfos, and the CPI’s own deserialization, PDA, owner, reserve/mint, validator-list, and authority checks form an important security boundary. This review traced the deposit/mint and selected validator-management paths; it did not prove every deployed pool’s configuration. No vulnerability was found merely because a field is `CHECK`/`AccountInfo` when the downstream instruction verifies it.

## 7. Deposit, withdrawal, accounting, and CPI boundary

### Deposit sequence

The ordinary Staker deposit requires a signed, whitelisted user and an unpaused access PDA. It calls permissionless Stake Pool `UpdateStakePoolBalance` before `DepositSol`, passing the stake-pool account, withdraw-authority PDA, validator list, reserve, manager fee token account, pool mint, and classic SPL Token program. This intentionally incorporates external reserve lamports before price calculation. It then signs only for the Staker’s deposit-authority PDA; the user signs the SOL transfer. The validator-specific flow also checks the supplied validator stake’s owner and active delegation before the CPI, includes rent in the SOL deposit amount, and uses caller-provided transient/ephemeral seeds for the follow-on stake operation.

The target pins the Stake Pool program ID in `constants.rs` (`SPoo1Ku8…` normally; a different configured program under the `devnet` feature). It pins the token program to classic SPL Token for these wrapper paths. The `DepositSol` CPI checks the Stake Pool account owner/state, withdraw authority, optional SOL deposit authority, pool mint, reserve, stake-pool token-program ID, system program, manager fee account, and pool update freshness. It rejects zero user token output. SPL Token `MintTo` checks the destination token account is initialized/unfrozen, has the requested mint, and that the mint authority matches the signed PDA; supply and balance arithmetic is checked. This review found no demonstrated account-substitution path that steals a victim’s tokens through the deposit CPI. A payer can intentionally direct their own minted tokens to an account they nominate, which is a user-authorized destination choice.

### Withdrawals and exit liquidity

The Staker exposes **no user withdrawal instruction**. Users exit through the Stake Pool program’s `WithdrawStake` path. The repository’s test/documentation evidence says the pool withdraw authority is the program’s PDA, making direct user `WithdrawSol` unavailable under the intended configuration. A successful `WithdrawStake` burns pool tokens, creates/splits stake to a user-owned stake account, and the user must deactivate the stake and wait for the normal cooldown before withdrawing liquid SOL. Therefore “withdrawn amount” in examples means stake value, not immediate liquid SOL. Actual production account settings and current liquid reserve are unverified.

The upstream withdraw path derives the lamports amount from the post-fee token amount using integer division; fee rounding and the selected stake source can affect output. SPL’s manager-fee-account special handling, reserve/validator minimums, epoch freshness, and source selection can make small withdrawals fail. Failed Solana instructions roll back atomically: no tokens are burned, no SOL is paid, and no fee transfer from that failed call is realized. This is not a lost-fee claim.

### Validator lifecycle and external stake CPI

- `AddValidator` is owner-authorized, funds the reserve with the calculated stake-account rent/minimum amount, and invokes upstream `AddValidatorToPool` signed by the Staker’s fixed `staker` PDA. `RemoveValidator` is owner-authorized and invokes upstream removal with the same PDA. The upstream pool remains the authority on validator-list membership, stake-account PDAs, validator vote addresses, and removal eligibility.
- Increase/decrease are stake-manager-authorized, use the `staker` PDA signer, fixed Stake Pool program ID, and fixed Stake/Clock/StakeHistory/StakeConfig account IDs. Caller-supplied transient and ephemeral seeds avoid a fixed poisoned address; when a transient is active, the seed recorded in the validator list must be used. The target checks the validator stake account is stake-program-owned, decodes to a delegated stake state, and is not deactivating before operations that could strand a transient. This prevents the reviewed invalid/deactivated-validator stall path.
- `deposit_to_specific_validator` is available to any whitelisted user by design. Its own documentation and prior repository review describe a transient/rebalancing delay and operational retry conditions. The caller bears SOL/rent costs and the action is subject to Stake Pool checks; no user-fund theft was demonstrated. Stale validator lists, no-merge updates, epoch boundaries, poisoned/refilled addresses, and maintenance bots remain operational risks. Current code’s variable seeds allow clients to route around poisoned transient/ephemeral addresses, but correct seed selection and fresh validator-list data remain client responsibilities.

The upstream SPL Stake Pool program is a critical external trust boundary. The pinned source’s checked account processing and integer math were reviewed only along relevant deposit, mint, and withdrawal paths, not re-audited in full. An upstream vulnerability is not attributed to TruFin without separate evidence; the missing deposit minimum is in the wrapper choice, not an upstream arithmetic flaw.

## 8. Economic and integer-only analysis; prior ledger reconciliation

### Rounding-sensitive paths

All claims here concern integer formulas, not floating-point estimates:

- Upstream deposit gross pool tokens are `deposit_lamports` at the zero-assets/zero-supply branch; otherwise `floor(deposit_lamports × pool_token_supply / total_lamports)`. User shares are gross shares less the SOL deposit fee. Stake Pool `Fee::apply` rounds its fee up using checked `u128` arithmetic. Referral allocation from an already-rounded fee uses integer division. Exact outcomes therefore vary at one-token boundaries.
- Upstream withdrawal conversion uses `floor(pool_tokens × total_lamports / pool_token_supply)` for lamports (with a zero-result branch). Withdrawal fees are calculated in pool tokens and round up. The withdraw amount is then subject to account/source constraints, pool freshness and the minimum remaining stake/reserve constraints. A mathematically positive claim is not proof a call can execute at a particular time.
- Per-call fee ceilings and burns are non-linear. Repeating a one-/two-token withdrawal can yield a different total than aggregating tokens into one withdrawal. Pool-token ownership/authority remains necessary to consolidate; a common aggregator cannot assume it may transfer holders’ shares without their authorization.

### Independent check of `phase3.10-ledger.csv`

The existing artifact was not changed. This turn independently parsed all 1,728 rows and verified the following row-wise identities; every check passed all 1,728 rows:

1. Pre-withdrawal user/manager/referral token balances reconcile to modeled supply.
2. Post-withdrawal remaining balances reconcile to modeled pool-token supply.
3. Initial assets plus donation and successful deposits reconcile to modeled withdrawal outputs plus residual pool lamports; failed calls contribute zero output.
4. Gross deposit shares less fees reconcile to user shares; manager plus referral allocations reconcile to total deposit fees.
5. Opening manager balance plus only actually received withdrawal fees reconcile to closing manager balance.
6. Each modeled failed attacker withdrawal leaves the attacker token balance unchanged, pays zero lamports, and does not transfer that failed call’s fee.

**Rows and model dimensions:** 1,728 rows = six models (`A`, `B`, `C`, `D`, `D-AGG`, `E`) × eight deposit-fee settings × six seeds × six donation amounts. All row keys are unique. The ledger labels all rows `NOT EXECUTED` and withdrawal feasibility `NOT VERIFIABLE`.

**Artifact discrepancy retained:** `audit/phase3.10-ledger-notes.md` says 1,440 rows and omits `D-AGG`; the CSV has 1,728 rows and includes six complete 288-row model groups. The notes file was not edited. In 288 one-lamport-seed rows, `attacker_withdraw_fee_tokens` records a nominal fee of one token despite a modeled failed call. The actual manager withdrawal-fee receipt is zero for that failed attacker call; the token remains and output is zero. The prior PHASE 3.11 report records the same interpretation. Do not report these as lost tokens or collected failed-call fees.

**Illustrative modeled row only:** model C, seed `1,000` lamports, donation `2,000,000,000` lamports, 0% modeled deposit fee: attacker output `2,801,063,853` lamports; victim output `1,399,129,993` lamports; modeled attacker net flow before costs `+801,062,853` lamports and victim net flow before costs `−952,471,711` lamports. These are ledger arithmetic, not proceeds, theft, victim loss, or P&L. They rely on the model’s order, fees, ownership, and withdrawal assumptions; no execution, account state, or cost data validates them. Model D versus D-AGG also exposes separate-call versus aggregate fee-rounding sensitivity, not an observed user behavior.

## 9. Integration, build artifacts, and runtime status

PHASE 3.11’s repository review found the public `TruFin-io/examples` `solana-staking` example hard-codes the target program ID and TruStake pool accounts and builds fixed-amount deposit/withdrawal transactions. It did not show an explicit expected-share output field or pre-sign minimum in the inspected deposit builder. It is an example integration, not proof of retail usage, production UI, or wallet behavior. The public withdrawal path returns stake subject to deactivation/cooldown, not immediate SOL. These prior findings were carried forward; no consumer product or on-chain adoption is asserted.

The following pre-existing build artifact hashes were inventoried but not rebuilt or matched against target source in this review:

- `staker-builds/staker-anchor.so`: `8a80e41a6694f869d5ef18794f0e2de6edd6930987b05e03a9c7997e11ef8a10`
- `staker-builds/staker-verify.so`: `1b34881a12a684e53a01bad7e22efed79b1c2c2bd2add54de9064d1273fd2c02`
- `staker-builds/staker.json`: `8244da610ee68bfe76fde641a6ef050c32d7701ffad5bc071fd59b29d34b5d78`
- `spl_stake_pool.so` test fixture: `71f5918f08cb9314b814ca6ffce4bf31ffbb7887bbd7e87cf0b79907ebc71ba3`
- `mpl_token_metadata.so` test fixture: `31f0a627dba051a938de650464e55cc5397a4be0fd496929c1f9cf02fe5e9011`

The fixture README identifies the Stake Pool fixture as dumped on 2026-11-16 and records the corresponding hash. Hashes establish file identity only; they do not prove runtime deployment identity, reproducibility, or correspondence to this commit.

**PoC/runtime status:** no PoC was executed; no test/build/runtime command was run. The above F-01/F-02 local-test designs are proposals only. Existing test source was inspected where relevant, but source tests are not execution evidence.

## 10. Immunefi eligibility and disclosure scope

The target `security_txt!` metadata links to TruYields’ Immunefi program, resolving a material gap in PHASE 3.11: its conclusion that no official bounty terms had been identified is superseded by the live linked program page retrieved on 2026-12-19. This is a reconciliation of public information, not an assertion that any report qualifies or has been submitted.

The retrieved [TruYields Immunefi information page](https://immunefi.com/bug-bounty/trufin/information/#top) states a maximum bounty of USD 20,000, rewards in USDC, KYC for payout, and PoC required for every severity. Its [scope page](https://immunefi.com/bug-bounty/trufin/scope/#top) lists both the Solana Staker/whitelist GitHub repository and a Solana testnet program asset. It lists direct theft of user funds, permanent/temporary freezing, insolvency, and other specified impacts; it excludes external-library bugs, best-practice recommendations, several centralization/privileged-address impacts, and lack-of-liquidity impacts. The page prohibits testing on mainnet or public testnet and directs testing to local forks. Responsible publication is approval-required. The program describes itself as focused primarily on user-fund loss and follows Primacy of Rules.

| Question | Assessment from the public program rules and this review |
|---|---|
| Is the repository asset in scope? | **Yes, listed:** the Solana Staker/whitelist GitHub repository is an in-scope asset. The page separately lists a testnet program; the target’s deployed state was not queried. |
| Is missing slippage protection by itself eligible? | **Not shown as eligible.** Best-practice recommendations are expressly out of scope. A missing minimum output without a demonstrated in-scope impact may be rejected as a best-practice report. |
| Could a demonstrated share-price attack qualify? | **Potentially, not determined.** A reproducible direct theft/loss impact against an in-scope asset could map to an in-scope impact, but the current model is not proof of theft or impact. Program triage controls final eligibility. |
| Does F-01 presently meet PoC/impact requirements? | **No determination; no PoC exists.** Program rules require a PoC even for low severities. No runtime or deployed state was established. |
| Is initialization takeover in scope? | The GitHub asset is listed, but current initialization state and a qualifying impact are unverified. Any claim must identify the affected listed asset and demonstrate an in-scope impact; source-only authority capture is not a bounty outcome. |
| Are the upstream SPL calculations a TruFin bug? | No upstream arithmetic defect was established. The identified wrapper behavior is its use of the non-slippage variant. External-library impacts are excluded by the program’s listed rules. |
| Safe reproduction / disclosure constraints? | Do not test on mainnet or public testnet. Use only an authorized local fork/local validator and follow the program’s PoC and approval-required publication terms. No report was submitted and no contact was made in this audit. |
| Previous submission / duplicate status? | `NOT VERIFIABLE`; no private triage history was accessed. No duplicate claim is made. |

The organization-level security contact documented elsewhere in the repository and the source metadata’s email differ. The linked Immunefi page is the relevant public bounty source for program scope/reward terms; contact-method differences do not invalidate or prove a bounty submission. Public program information is time-sensitive and should be rechecked before any future submission.

## 11. Reconciled prior findings and rejected interpretations

- **F-01 retained with one final classification:** remains `LOW-CONFIDENCE POTENTIAL`, not confirmed. The ledger is a controlled integer model; it does not show a live attacker, actual victim, deployed supply, or realized loss. The target’s seed policy is documentation, not an on-chain invariant.
- **Whitelist prerequisite retained:** arbitrary outsiders cannot use the Staker deposit contexts unless admitted as whitelisted; an agent/custodian’s eligibility path is authority-gated. No claim that “any outsider can deposit” is made.
- **No slippage argument confirmed:** plain `DepositSol` is used in both Staker deposit routes, despite the upstream slippage-protected variant. That is a verified interface limitation, not by itself proof of a vulnerable quote or user loss.
- **SPL arithmetic bug rejected:** selected pinned upstream calculations use checked wide intermediates, explicit rounding, token-output-zero checks, and slippage checks in the alternate instruction. No upstream arithmetic vulnerability was found in the paths reviewed.
- **Failed one-token withdrawal loss rejected:** the ledger models atomic failure. The token remains, SOL output is zero, and the attempted fee is not received. Fees in a reverted call are not a user loss or realized manager receipt.
- **Ledger cash-flow-as-P&L rejected:** modeled net flow is before costs and excludes actual withdrawal feasibility; it cannot be described as theft, profit, or realized victim loss.
- **Aggregation claim qualified:** the 500-user aggregation comparison is mathematical. Share consolidation requires owner/delegate authority or consent; no public aggregator was established.
- **Seed/fee/deployment claims qualified:** repository README/configuration describes seed retention and fee practices, but no live balances, manager settings, epoch fee, or authorities were queried.
- **Consumer-UI claims rejected as unsupported:** the inspected example lacks a minimum-output parameter; this does not establish what every production interface or wallet displays.
- **Validator transient denial claim narrowed:** known stale-list/epoch/transient operational conditions can delay or fail operations, but no separate exploitable permanent denial finding was established. Current caller-supplied seeds and active-stake checks address the reviewed fixed-PDA poisoning and deactivated-validator failure modes.

## 12. Remediation and operational priorities

1. Add an enforced minimum pool-token output to each SOL deposit entry point and route to the upstream slippage-protected instruction; add integer edge tests for bootstrap, donations, deposit-fee ceilings, near-zero output, and transaction rollback.
2. Make initial authority selection cryptographically controlled or deployment-atomic, verify the singleton PDA before public availability, and keep auditable proof of initialization for each in-scope deployment.
3. Verify and publish the actual seed/supply/fee and Stake Pool authority configuration through an authorized deployment process. Do not infer that README settings are live settings.
4. Ensure clients quote integer expected output and explain that validator-directed deposits include stake-account rent and that `WithdrawStake` returns stake, not instant-liquid SOL. Client-only checks do not replace on-chain minimum output.
5. Keep validator-maintenance clients synchronized to the live validator list and recorded transient seed, use fresh caller-supplied ephemeral/transient seeds, and document retry/deactivation behavior. No cost numbers are estimated here.
6. For any bounty reproduction, use a local fork/local validator only, preserve exact source and assumptions, produce a complete PoC and impact demonstration, and follow the current approval-required disclosure policy.

## 13. Final audit record

- **Target identity:** commit `c90a46f5d14d1af199762937e3be1e529c281ad5`; branch `arena/0bdc00de-smart-contracts-solana-public`; program ID verified against source.
- **Tree state at audit close:** no tracked-file diff was present at initial inspection. The existing `audit/` directory was already untracked. This task created only `audit/final-comprehensive-security-audit.md`; earlier audit files and all production/dependency files were left untouched. The delivered report remains in the pre-existing untracked audit directory.
- **Severity counts:** confirmed Critical **0**; confirmed High **0**; confirmed Medium **0**; confirmed Low **0**. One unscored low-confidence potential economic concern (F-01) and one conditional high-impact initialization hazard (F-02) are documented; neither is asserted as an active, confirmed deployment exploit.
- **PoCs:** F-01 local PoC design documented, **not executed**; F-02 local initialization test design documented, **not executed**. No exploit transaction was constructed or sent.
- **Build/tests/runtime:** not executed (required toolchains/dependencies unavailable). Binary artifacts were hashed only; source-to-binary identity is unverified.
- **RPC/deployment:** not performed; initialized access PDA, live fee/seed/supply, deployment identity and upgradeability are `NOT VERIFIED`.
- **Residual risks:** F-01’s economics and F-02’s applicability depend on unverified deployment/state facts; Stake Pool/Solana runtime behavior beyond the selected pinned source paths is outside this source review; privileged key governance, client behavior, market/liquidity conditions, epoch operations, and live validator/pool configuration were not independently tested.
