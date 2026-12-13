# Postfiatd Escrow and Payment-Channel Report

Pinned source: postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. Harness: 222 cases, 0 failures,
222 distinct digests, 222 distinct vectors. Inventory regeneration from pinned git objects (CI workflow) must
diff empty against the committed copy.

## Findings

### C1

Six tx types EscrowCreate/Finish/Cancel codes 1/2/4 and PaymentChannelCreate/Fund/Claim 13/14/15; fields per macro.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/detail/transactions.macro#L66

Evidence: inventory transactions.

### C2

Ledger entries ltESCROW 0x0075 and ltPAYCHAN 0x0078.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/detail/ledger_entries.macro#L347

Evidence: inventory entries.

### C3

EscrowCreate preflight: amount>0, at least one timeout, CancelAfter strictly after FinishAfter, fix1571 requires FinishAfter or Condition.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L158

Evidence: escrow_create_preflight.

### C4

Only preimageSha256 conditions/fulfillments deserialize; prefix/threshold/RSA/Ed25519 return unsupported_type, so CryptoConditionsSuite gate in create is unreachable for non-preimage types (deserialize fails first as temMALFORMED).

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/conditions/detail/Condition.cpp#L203

Evidence: condition_type.

### C5

Preimage fingerprint is SHA-256(payload), cost is payload length, max preimage 128, condition size predicate checks remaining slice after outer preamble against 128 and fulfillment declared length against 256 (maximum-size predicate only, passing at 0/1; original buffer <2 bytes separately fails buffer_empty/short_preamble); match requires type+cost+fingerprint equality.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/conditions/detail/PreimageSha256.h#L124

Evidence: preimage_fingerprint/cost.

### C6

EscrowFinish extra fee is base*(32+fulfillmentSize/16) integer division.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L702

Evidence: finish_extra_fee_units.

### C7

fix1571 finish: now must be >FinishAfter and <=CancelAfter; cancel requires CancelAfter present and now>CancelAfter. At now==CancelAfter finish is allowed, cancel is not.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L1055

Evidence: escrow_finish/cancel_time.

### C8

EscrowCreate time check fix1571 allows mark==parentCloseTime despite comment saying strictly greater; pre-fix rejected equality.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L459

Evidence: escrow_create_time.

### C9

Finish condition must be identical to ledger condition; presence mismatch or invalid fulfillment is tecCRYPTOCONDITION_ERROR; preflight condition/fulfillment must pair.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L1122

Evidence: finish_condition_presence.

### C10

Token escrow transfer rate uses min(locked,current); when neither party is issuer and rate!=parity, fee deducted from locked amount (final=amount/rate exact-rational model), unlike normal payment on-top. Receiver-is-issuer returns success full amount; sender-is-issuer IOU unlock is tecINTERNAL.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L912

Evidence: escrow_transfer_rate.

### C11

EscrowCreate reserve is accountReserve(ownerCount+1); XRP also needs reserve+amount (tecUNFUNDED), token amount not added to that reserve check; owner count +1 create, -1 finish/cancel.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/Escrow.cpp#L500

Evidence: escrow_reserve/owner_count.

### C12

PayChanCreate: XRP amount>0, destination!=source, public-key type checked, SettleDelay has no preflight bound (0 allowed in model), fixPayChanCancelAfter rejects CancelAfter<close (equality allowed).

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L192

Evidence: paychan_create_*.

### C13

In doApply (after preflight/preclaim), Fund/Claim touching channel at closeTime>=CancelAfter or >=Expiration closes it before owner/permission checks; refund Amount-Balance, owner count -1.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L364

Evidence: paychan_expiry_touch/refund.

### C14

Fund expiration extension minimum is now+SettleDelay, but if existing expiration is earlier, minimum drops to existing expiration; extension can therefore shorten a later expiration down to that minimum.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L385

Evidence: paychan_fund_extend.

### C15

Claim preflight: Balance/Amount if present XRP>0 and Balance<=Amount; tfClose+tfRenew malformed; signature requires PublicKey+Balance and verifies canonical signature over CLM\0||channelID||u64BE authorized drops.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L486

Evidence: paychan_claim_preflight/auth_message.

### C16

Claim apply: destination requesting a balance payout needs signature (close-only without Balance needs none), when a signature is present in the Balance branch, supplied public key must equal channel key (temBAD_SIGNER; unsigned owner payout performs no such check), requested balance must exceed channel balance and not exceed funds (else tecUNFUNDED_PAYMENT); delta paid to destination subject to destination-existence and deposit-authorization checks (citation-only, not modelled).

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L556

Evidence: paychan_claim_apply/delta.

### C17

Owner may claim without signature; on an unexpired channel third party gets tecNO_PERMISSION (expired-channel closure in C13 happens first); a present signature is still checked/bound even for owner.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L543

Evidence: paychan_claim_apply.

### C18

Renew is owner-only and clears Expiration only (not CancelAfter); close by destination or when dry closes immediately, otherwise owner close sets Expiration=now+SettleDelay only if absent or later.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/tx/detail/PayChan.cpp#L593

Evidence: paychan_renew/close.

### C19

Claim flags tfRenew=0x00010000 tfClose=0x00020000 with claim mask under fix1543.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/TxFlags.h#L134

Evidence: paychan_claim_flags.

### C20

RPC surface account_channels, channel_authorize, channel_verify (USER).

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/rpc/detail/Handler.cpp#L92

Evidence: inventory rpc.

### C21

Feature rows include TokenEscrow, TokenEscrowV1 fix, PayChanCancelAfter, PayChanRecipientOwnerDir, CryptoConditionsSuite, and retired Escrow/PayChan/CryptoConditions.

Source: https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/detail/features.macro#L47

Evidence: inventory features (citation-backed).

## Limitations

Exact-rational transfer-rate model, not bit-exact STAmount/divideRound
rounding. Signature verification itself is predicate-modelled (message
bytes constructed exactly; no secp256k1/ed25519 verify in stdlib).
Ledger-state predicates modelled only where stated; token-escrow
trustline/MPT helper branches are citation-backed via inventory anchors.
SHA256SUMS covers only the four deterministic outputs (two logs,
inventories.json, escrow-inventory.md), not report/index/scripts;
pack provenance binds via the published pack commit. Offline mode
prints PARTIAL VERIFICATION ONLY, not the full-pass marker.
