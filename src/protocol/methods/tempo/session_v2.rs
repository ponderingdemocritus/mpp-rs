//! Non-mutating, typed TIP-1034 session inspection primitives.

use alloy::consensus::transaction::SignerRecoverable;
use alloy::eips::{Decodable2718, Encodable2718};
use alloy::primitives::{Address, TxKind, B256};
use alloy::sol_types::{SolCall, SolEvent};
use serde::Serialize;
use tempo_alloy::contracts::precompiles::ITIP20ChannelReserve;
use tempo_alloy::primitives::transaction::{TEMPO_EXPIRING_NONCE_KEY, TEMPO_TX_TYPE_ID};

use super::session::ChannelDescriptor;
use crate::protocol::traits::VerificationError;

/// Maximum amount accepted by TIP-1034's `uint96` fields.
pub const MAX_V2_AMOUNT: u128 = (1u128 << 96) - 1;

/// A parsed, typed TIP-1034 channel descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2ChannelDescriptor {
    pub payer: Address,
    pub payee: Address,
    pub operator: Address,
    pub token: Address,
    pub salt: B256,
    pub authorized_signer: Address,
    pub expiring_nonce_hash: B256,
}

impl VerifiedV2ChannelDescriptor {
    /// Parse and validate every fixed-width descriptor field.
    pub fn inspect(descriptor: &ChannelDescriptor) -> Result<Self, VerificationError> {
        fn address(field: &str, value: &str) -> Result<Address, VerificationError> {
            value.parse().map_err(|_| {
                VerificationError::invalid_payload(format!("invalid TIP-1034 descriptor {field}"))
            })
        }
        fn bytes32(field: &str, value: &str) -> Result<B256, VerificationError> {
            value.parse().map_err(|_| {
                VerificationError::invalid_payload(format!("invalid TIP-1034 descriptor {field}"))
            })
        }

        Ok(Self {
            payer: address("payer", &descriptor.payer)?,
            payee: address("payee", &descriptor.payee)?,
            operator: address("operator", &descriptor.operator)?,
            token: address("token", &descriptor.token)?,
            salt: bytes32("salt", &descriptor.salt)?,
            authorized_signer: address("authorizedSigner", &descriptor.authorized_signer)?,
            expiring_nonce_hash: bytes32("expiringNonceHash", &descriptor.expiring_nonce_hash)?,
        })
    }

    /// Compute the channel ID bound to the given escrow and chain.
    #[must_use]
    pub fn channel_id(&self, escrow: Address, chain_id: u64) -> B256 {
        super::compute_precompile_channel_id_with_escrow(
            self.payer,
            self.payee,
            self.operator,
            self.token,
            self.salt,
            self.authorized_signer,
            self.expiring_nonce_hash,
            escrow,
            chain_id,
        )
    }
}

/// Immutable facts recovered from a signed TIP-1034 management transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2ManagementTransaction {
    pub sender: Address,
    pub chain_id: u64,
    pub expiring_nonce_hash: Option<B256>,
    pub fee_payer_envelope: bool,
    pub management_call_index: usize,
    pub management_calldata: Vec<u8>,
    pub valid_before: Option<u64>,
    pub valid_after: Option<u64>,
}

impl VerifiedV2ManagementTransaction {
    /// Decode and authenticate one signed 0x76 transaction or sender-signed
    /// 0x78 fee-payer envelope without signing, broadcasting, or mutating state.
    pub fn inspect(
        transaction: &[u8],
        expected_escrow: Address,
        expected_chain_id: u64,
    ) -> Result<Self, VerificationError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| VerificationError::new("system time precedes the Unix epoch"))?
            .as_secs();
        Self::inspect_at(transaction, expected_escrow, expected_chain_id, now)
    }

    /// Deterministic variant of [`Self::inspect`] with an explicit Unix time.
    pub fn inspect_at(
        transaction: &[u8],
        expected_escrow: Address,
        expected_chain_id: u64,
        now_unix: u64,
    ) -> Result<Self, VerificationError> {
        if transaction.is_empty() {
            return Err(VerificationError::invalid_payload(
                "TIP-1034 management transaction is empty",
            ));
        }

        let (signed, fee_payer_envelope) = match transaction[0] {
            TEMPO_TX_TYPE_ID => {
                let mut input = transaction;
                let signed =
                    tempo_alloy::primitives::AASigned::decode_2718(&mut input).map_err(|_| {
                        VerificationError::invalid_payload(
                            "invalid signed TIP-1034 Tempo transaction",
                        )
                    })?;
                if signed.encoded_2718() != transaction {
                    return Err(VerificationError::invalid_payload(
                        "non-canonical signed TIP-1034 Tempo transaction",
                    ));
                }
                (signed, false)
            }
            super::TEMPO_FEE_PAYER_ENVELOPE_TYPE_ID => {
                let envelope =
                    super::FeePayerEnvelope78::decode_envelope(transaction).map_err(|_| {
                        VerificationError::invalid_payload(
                            "invalid signed TIP-1034 fee-payer envelope",
                        )
                    })?;
                if envelope.encoded_envelope() != transaction {
                    return Err(VerificationError::invalid_payload(
                        "non-canonical signed TIP-1034 fee-payer envelope",
                    ));
                }
                let signed = envelope.to_recoverable_signed();
                let recovered = signed.recover_signer().map_err(|_| {
                    VerificationError::invalid_signature(
                        "failed to recover TIP-1034 fee-payer envelope sender",
                    )
                })?;
                if recovered != envelope.sender {
                    return Err(VerificationError::credential_mismatch(
                        "TIP-1034 fee-payer envelope sender does not match its signature",
                    ));
                }
                (signed, true)
            }
            type_byte => {
                return Err(VerificationError::invalid_payload(format!(
                    "unsupported TIP-1034 transaction type 0x{type_byte:02x}"
                )))
            }
        };

        let (sender, expiring_nonce_hash) = signed
            .recover_signer_with_expiring_nonce_hash()
            .map_err(|_| {
                VerificationError::invalid_signature(
                    "failed to recover TIP-1034 management transaction sender",
                )
            })?;
        let tx = signed.tx();
        if tx.chain_id != expected_chain_id {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 transaction chain does not match the challenge",
            ));
        }
        if tx.nonce_key != TEMPO_EXPIRING_NONCE_KEY || expiring_nonce_hash.is_none() {
            return Err(VerificationError::invalid_payload(
                "TIP-1034 management transaction must use the expiring nonce key",
            ));
        }
        let valid_before = tx.valid_before.map(|value| value.get()).ok_or_else(|| {
            VerificationError::invalid_payload(
                "TIP-1034 expiring-nonce transaction is missing validBefore",
            )
        })?;
        if valid_before <= now_unix {
            return Err(VerificationError::invalid_payload(
                "TIP-1034 management transaction has expired",
            ));
        }
        if tx.valid_after.is_some_and(|value| value.get() > now_unix) {
            return Err(VerificationError::invalid_payload(
                "TIP-1034 management transaction is not yet valid",
            ));
        }
        if tx.calls.len() != 1 {
            return Err(VerificationError::invalid_payload(
                "TIP-1034 transaction must contain exactly one management call",
            ));
        }
        let management_call_index = tx.calls.len() - 1;
        let call = &tx.calls[management_call_index];
        if call.to != TxKind::Call(expected_escrow) {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 management transaction targets the wrong escrow",
            ));
        }
        if !call.value.is_zero() {
            return Err(VerificationError::invalid_payload(
                "TIP-1034 management call must not transfer native value",
            ));
        }

        Ok(Self {
            sender,
            chain_id: tx.chain_id,
            expiring_nonce_hash,
            fee_payer_envelope,
            management_call_index,
            management_calldata: call.input.to_vec(),
            valid_before: Some(valid_before),
            valid_after: tx.valid_after.map(|value| value.get()),
        })
    }
}

/// Exact fields decoded from a canonical TIP-1034 `open` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2OpenCall {
    pub payee: Address,
    pub operator: Address,
    pub token: Address,
    pub deposit: u128,
    pub salt: B256,
    pub authorized_signer: Address,
}

impl VerifiedV2OpenCall {
    /// Decode one canonical `open` call.
    pub fn decode(calldata: &[u8]) -> Result<Self, VerificationError> {
        let call = ITIP20ChannelReserve::openCall::abi_decode(calldata).map_err(|_| {
            VerificationError::invalid_payload("expected canonical TIP-1034 open calldata")
        })?;
        if call.abi_encode() != calldata {
            return Err(VerificationError::invalid_payload(
                "expected canonical TIP-1034 open calldata",
            ));
        }
        Ok(Self {
            payee: call.payee,
            operator: call.operator,
            token: call.token,
            deposit: call.deposit.to::<u128>(),
            salt: call.salt,
            authorized_signer: call.authorizedSigner,
        })
    }

    /// Decode one canonical `open` call and verify all expected immutable fields.
    pub fn inspect(calldata: &[u8], expected: &Self) -> Result<Self, VerificationError> {
        let inspected = Self::decode(calldata)?;
        if &inspected != expected {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 open calldata does not match the verified credential facts",
            ));
        }
        Ok(inspected)
    }
}

/// Fully bound, non-mutating facts for a v2 open credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2OpenFacts {
    pub channel_id: B256,
    pub descriptor: VerifiedV2ChannelDescriptor,
    pub open: VerifiedV2OpenCall,
    pub transaction: VerifiedV2ManagementTransaction,
}

/// A verified open transaction preserved byte-for-byte for the caller's
/// later broadcast or fee-payer completion step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedV2OpenTransaction {
    pub facts: VerifiedV2OpenFacts,
    pub transaction: Vec<u8>,
    pub requires_fee_payer_completion: bool,
}

/// Inspect and preserve a v2 open transaction without signing or broadcasting.
pub fn prepare_v2_open_transaction(
    transaction: &[u8],
    descriptor: VerifiedV2ChannelDescriptor,
    claimed_channel_id: B256,
    escrow: Address,
    chain_id: u64,
) -> Result<PreparedV2OpenTransaction, VerificationError> {
    let facts = VerifiedV2OpenFacts::inspect(
        transaction,
        descriptor,
        claimed_channel_id,
        escrow,
        chain_id,
    )?;
    Ok(PreparedV2OpenTransaction {
        requires_fee_payer_completion: facts.transaction.fee_payer_envelope,
        facts,
        transaction: transaction.to_vec(),
    })
}

impl VerifiedV2OpenFacts {
    pub fn inspect(
        transaction: &[u8],
        descriptor: VerifiedV2ChannelDescriptor,
        claimed_channel_id: B256,
        escrow: Address,
        chain_id: u64,
    ) -> Result<Self, VerificationError> {
        let transaction = VerifiedV2ManagementTransaction::inspect(transaction, escrow, chain_id)?;
        if transaction.sender != descriptor.payer {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 open signer does not match descriptor payer",
            ));
        }
        if transaction.expiring_nonce_hash != Some(descriptor.expiring_nonce_hash) {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 descriptor expiringNonceHash does not match the open transaction",
            ));
        }
        if descriptor.channel_id(escrow, chain_id) != claimed_channel_id {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 channelId does not match its descriptor, escrow, and chain",
            ));
        }
        let open = VerifiedV2OpenCall::decode(&transaction.management_calldata)?;
        if open.payee != descriptor.payee
            || open.operator != descriptor.operator
            || open.token != descriptor.token
            || open.salt != descriptor.salt
            || open.authorized_signer != descriptor.authorized_signer
        {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 open calldata does not match the descriptor",
            ));
        }
        Ok(Self {
            channel_id: claimed_channel_id,
            descriptor,
            open,
            transaction,
        })
    }
}

/// Exact fields decoded from a canonical TIP-1034 `topUp` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2TopUpCall {
    pub descriptor: VerifiedV2ChannelDescriptor,
    pub additional_deposit: u128,
}

impl VerifiedV2TopUpCall {
    /// Decode one canonical `topUp` call and verify descriptor and amount exactly.
    pub fn inspect(calldata: &[u8], expected: &Self) -> Result<Self, VerificationError> {
        let call = ITIP20ChannelReserve::topUpCall::abi_decode(calldata).map_err(|_| {
            VerificationError::invalid_payload("expected canonical TIP-1034 topUp calldata")
        })?;
        if call.abi_encode() != calldata {
            return Err(VerificationError::invalid_payload(
                "expected canonical TIP-1034 topUp calldata",
            ));
        }
        let inspected = Self {
            descriptor: VerifiedV2ChannelDescriptor {
                payer: call.descriptor.payer,
                payee: call.descriptor.payee,
                operator: call.descriptor.operator,
                token: call.descriptor.token,
                salt: call.descriptor.salt,
                authorized_signer: call.descriptor.authorizedSigner,
                expiring_nonce_hash: call.descriptor.expiringNonceHash,
            },
            additional_deposit: call.additionalDeposit.to::<u128>(),
        };
        if &inspected != expected {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 topUp calldata does not match the verified credential facts",
            ));
        }
        Ok(inspected)
    }
}

/// Fully bound, non-mutating facts for an exact v2 top-up credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2TopUpFacts {
    pub channel_id: B256,
    pub top_up: VerifiedV2TopUpCall,
    pub transaction: VerifiedV2ManagementTransaction,
}

/// A verified exact top-up transaction preserved byte-for-byte for later
/// broadcast or fee-payer completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedV2TopUpTransaction {
    pub facts: VerifiedV2TopUpFacts,
    pub transaction: Vec<u8>,
    pub requires_fee_payer_completion: bool,
}

/// Inspect and preserve an exact v2 top-up transaction without effects.
#[allow(clippy::too_many_arguments)]
pub fn prepare_v2_top_up_transaction(
    transaction: &[u8],
    descriptor: VerifiedV2ChannelDescriptor,
    claimed_channel_id: B256,
    additional_deposit: u128,
    escrow: Address,
    chain_id: u64,
) -> Result<PreparedV2TopUpTransaction, VerificationError> {
    let facts = VerifiedV2TopUpFacts::inspect(
        transaction,
        descriptor,
        claimed_channel_id,
        additional_deposit,
        escrow,
        chain_id,
    )?;
    Ok(PreparedV2TopUpTransaction {
        requires_fee_payer_completion: facts.transaction.fee_payer_envelope,
        facts,
        transaction: transaction.to_vec(),
    })
}

/// Exact fields authenticated from a successful v2 open receipt event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2OpenReceipt {
    pub channel_id: B256,
    pub descriptor: VerifiedV2ChannelDescriptor,
    pub deposit: u128,
}

impl VerifiedV2OpenReceipt {
    /// Require exactly one matching `ChannelOpened` event from the expected
    /// escrow and bind every emitted immutable field to the inspected open.
    pub fn inspect(
        logs: &[alloy::primitives::Log],
        escrow: Address,
        expected: &VerifiedV2OpenFacts,
    ) -> Result<Self, VerificationError> {
        let mut matches = logs.iter().filter_map(|log| {
            if log.address != escrow {
                return None;
            }
            ITIP20ChannelReserve::ChannelOpened::decode_log(log).ok()
        });
        let event = matches.next().ok_or_else(|| {
            VerificationError::transaction_failed(
                "v2 open receipt is missing its ChannelOpened event",
            )
        })?;
        if matches.next().is_some() {
            return Err(VerificationError::transaction_failed(
                "v2 open receipt contains multiple ChannelOpened events",
            ));
        }
        let event = event.data;
        if event.channelId != expected.channel_id
            || event.payer != expected.descriptor.payer
            || event.payee != expected.descriptor.payee
            || event.operator != expected.descriptor.operator
            || event.token != expected.descriptor.token
            || event.authorizedSigner != expected.descriptor.authorized_signer
            || event.salt != expected.descriptor.salt
            || event.expiringNonceHash != expected.descriptor.expiring_nonce_hash
            || event.deposit.to::<u128>() != expected.open.deposit
        {
            return Err(VerificationError::credential_mismatch(
                "v2 ChannelOpened receipt does not match the inspected credential",
            ));
        }
        Ok(Self {
            channel_id: event.channelId,
            descriptor: expected.descriptor.clone(),
            deposit: event.deposit.to::<u128>(),
        })
    }
}

/// Exact fields authenticated from a successful v2 top-up receipt event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2TopUpReceipt {
    pub channel_id: B256,
    pub additional_deposit: u128,
    pub new_deposit: u128,
}

impl VerifiedV2TopUpReceipt {
    /// Require exactly one matching `TopUp` event from the expected escrow and
    /// bind its channel and exact delta to the inspected credential.
    pub fn inspect(
        logs: &[alloy::primitives::Log],
        escrow: Address,
        expected: &VerifiedV2TopUpFacts,
    ) -> Result<Self, VerificationError> {
        let mut matches = logs.iter().filter_map(|log| {
            if log.address != escrow {
                return None;
            }
            ITIP20ChannelReserve::TopUp::decode_log(log).ok()
        });
        let event = matches.next().ok_or_else(|| {
            VerificationError::transaction_failed("v2 top-up receipt is missing its TopUp event")
        })?;
        if matches.next().is_some() {
            return Err(VerificationError::transaction_failed(
                "v2 top-up receipt contains multiple TopUp events",
            ));
        }
        let event = event.data;
        if event.channelId != expected.channel_id
            || event.payer != expected.top_up.descriptor.payer
            || event.payee != expected.top_up.descriptor.payee
            || event.additionalDeposit.to::<u128>() != expected.top_up.additional_deposit
        {
            return Err(VerificationError::credential_mismatch(
                "v2 TopUp receipt does not match the inspected credential",
            ));
        }
        Ok(Self {
            channel_id: event.channelId,
            additional_deposit: event.additionalDeposit.to::<u128>(),
            new_deposit: event.newDeposit.to::<u128>(),
        })
    }
}

/// Fully bound, canonical voucher facts for a v2 session action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedV2VoucherFacts {
    pub channel_id: B256,
    pub cumulative_amount: u128,
    pub descriptor: VerifiedV2ChannelDescriptor,
    pub signature: Vec<u8>,
    pub signer: Address,
}

impl VerifiedV2VoucherFacts {
    /// Verify descriptor identity, uint96 bounds, canonical signature encoding,
    /// and the effective payer/delegated signer without mutating session state.
    pub fn inspect(
        descriptor: VerifiedV2ChannelDescriptor,
        claimed_channel_id: B256,
        cumulative_amount: u128,
        signature: &[u8],
        escrow: Address,
        chain_id: u64,
    ) -> Result<Self, VerificationError> {
        if cumulative_amount > MAX_V2_AMOUNT {
            return Err(VerificationError::invalid_payload(
                "cumulativeAmount is outside uint96 bounds",
            ));
        }
        if descriptor.channel_id(escrow, chain_id) != claimed_channel_id {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 channelId does not match its descriptor, escrow, and chain",
            ));
        }
        let signer = if descriptor.authorized_signer.is_zero() {
            descriptor.payer
        } else {
            descriptor.authorized_signer
        };
        let valid = super::precompile_voucher::verify_precompile_voucher_signature(
            signature,
            signer,
            claimed_channel_id,
            cumulative_amount,
            escrow,
            chain_id,
        )
        .map_err(|error| VerificationError::invalid_signature(error.to_string()))?;
        if !valid {
            return Err(VerificationError::invalid_signature(
                "invalid canonical TIP-1034 voucher signature",
            ));
        }
        Ok(Self {
            channel_id: claimed_channel_id,
            cumulative_amount,
            descriptor,
            signature: signature.to_vec(),
            signer,
        })
    }
}

fn descriptor_wire(
    descriptor: &VerifiedV2ChannelDescriptor,
) -> ITIP20ChannelReserve::ChannelDescriptor {
    ITIP20ChannelReserve::ChannelDescriptor {
        payer: descriptor.payer,
        payee: descriptor.payee,
        operator: descriptor.operator,
        token: descriptor.token,
        salt: descriptor.salt,
        authorizedSigner: descriptor.authorized_signer,
        expiringNonceHash: descriptor.expiring_nonce_hash,
    }
}

/// Prepare exact canonical settle calldata as a single, unsigned escrow call.
#[must_use]
pub fn prepare_v2_settle_call(
    voucher: &VerifiedV2VoucherFacts,
    escrow: Address,
) -> tempo_alloy::primitives::transaction::Call {
    use alloy::primitives::{Bytes, U256};

    let call = ITIP20ChannelReserve::settleCall::new((
        descriptor_wire(&voucher.descriptor),
        alloy::primitives::Uint::<96, 2>::from(voucher.cumulative_amount),
        Bytes::copy_from_slice(&voucher.signature),
    ));
    tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(escrow),
        value: U256::ZERO,
        input: Bytes::from(call.abi_encode()),
    }
}

/// Resolve the exact close capture amount from durable spend and on-chain
/// settlement facts. This never substitutes the voucher's cumulative amount.
pub fn resolve_v2_close_capture(
    cumulative_amount: u128,
    spent: u128,
    settled: u128,
    deposit: u128,
) -> Result<u128, VerificationError> {
    for (field, amount) in [
        ("cumulativeAmount", cumulative_amount),
        ("spent", spent),
        ("settled", settled),
        ("deposit", deposit),
    ] {
        if amount > MAX_V2_AMOUNT {
            return Err(VerificationError::invalid_payload(format!(
                "{field} is outside uint96 bounds"
            )));
        }
    }
    if cumulative_amount < spent || cumulative_amount < settled {
        return Err(VerificationError::credential_mismatch(
            "close voucher does not cover durable spend and on-chain settlement",
        ));
    }
    let capture_amount = spent.max(settled);
    if capture_amount > deposit {
        return Err(VerificationError::amount_exceeds_deposit(
            "close capture amount exceeds on-chain deposit",
        ));
    }
    Ok(capture_amount)
}

/// Prepare exact canonical close calldata as a single, unsigned escrow call.
pub fn prepare_v2_close_call(
    voucher: &VerifiedV2VoucherFacts,
    capture_amount: u128,
    deposit: u128,
    escrow: Address,
) -> Result<tempo_alloy::primitives::transaction::Call, VerificationError> {
    use alloy::primitives::{Bytes, U256};

    if capture_amount > MAX_V2_AMOUNT || deposit > MAX_V2_AMOUNT {
        return Err(VerificationError::invalid_payload(
            "close capture or deposit is outside uint96 bounds",
        ));
    }
    if capture_amount > voucher.cumulative_amount {
        return Err(VerificationError::credential_mismatch(
            "close voucher does not cover the exact capture amount",
        ));
    }
    if capture_amount > deposit {
        return Err(VerificationError::amount_exceeds_deposit(
            "close capture amount exceeds on-chain deposit",
        ));
    }
    let call = ITIP20ChannelReserve::closeCall::new((
        descriptor_wire(&voucher.descriptor),
        alloy::primitives::Uint::<96, 2>::from(voucher.cumulative_amount),
        alloy::primitives::Uint::<96, 2>::from(capture_amount),
        Bytes::copy_from_slice(&voucher.signature),
    ));
    Ok(tempo_alloy::primitives::transaction::Call {
        to: TxKind::Call(escrow),
        value: U256::ZERO,
        input: Bytes::from(call.abi_encode()),
    })
}

impl VerifiedV2TopUpFacts {
    pub fn inspect(
        transaction: &[u8],
        descriptor: VerifiedV2ChannelDescriptor,
        claimed_channel_id: B256,
        additional_deposit: u128,
        escrow: Address,
        chain_id: u64,
    ) -> Result<Self, VerificationError> {
        if descriptor.channel_id(escrow, chain_id) != claimed_channel_id {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 channelId does not match its descriptor, escrow, and chain",
            ));
        }
        let transaction = VerifiedV2ManagementTransaction::inspect(transaction, escrow, chain_id)?;
        if transaction.sender != descriptor.payer {
            return Err(VerificationError::credential_mismatch(
                "TIP-1034 top-up signer does not match descriptor payer",
            ));
        }
        let top_up = VerifiedV2TopUpCall::inspect(
            &transaction.management_calldata,
            &VerifiedV2TopUpCall {
                descriptor,
                additional_deposit,
            },
        )?;
        Ok(Self {
            channel_id: claimed_channel_id,
            top_up,
            transaction,
        })
    }
}

/// Parse an unsigned decimal string into a TIP-1034 amount.
pub fn parse_v2_amount(value: &str, field: &str) -> Result<u128, VerificationError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(VerificationError::invalid_payload(format!(
            "{field} must be an unsigned decimal string"
        )));
    }
    let amount = value.parse::<u128>().map_err(|_| {
        VerificationError::invalid_payload(format!("{field} is outside uint96 bounds"))
    })?;
    if amount > MAX_V2_AMOUNT {
        return Err(VerificationError::invalid_payload(format!(
            "{field} is outside uint96 bounds"
        )));
    }
    Ok(amount)
}

/// Verify a credential source DID is bound to the descriptor payer and chain.
pub fn verify_v2_source(
    source: &str,
    chain_id: u64,
    payer: Address,
) -> Result<(), VerificationError> {
    let value = source
        .strip_prefix("did:pkh:eip155:")
        .ok_or_else(|| VerificationError::credential_mismatch("invalid TIP-1034 source DID"))?;
    let (source_chain, source_address) = value
        .split_once(':')
        .ok_or_else(|| VerificationError::credential_mismatch("invalid TIP-1034 source DID"))?;
    if source_address.contains(':') {
        return Err(VerificationError::credential_mismatch(
            "invalid TIP-1034 source DID",
        ));
    }
    let source_chain = source_chain
        .parse::<u64>()
        .map_err(|_| VerificationError::credential_mismatch("invalid TIP-1034 source chain"))?;
    let source_address = source_address
        .parse::<Address>()
        .map_err(|_| VerificationError::credential_mismatch("invalid TIP-1034 source address"))?;
    if source_chain != chain_id || source_address != payer {
        return Err(VerificationError::credential_mismatch(
            "TIP-1034 source is not bound to the descriptor payer and chain",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::Uint;
    use alloy::signers::{local::PrivateKeySigner, SignerSync};
    use alloy::sol_types::SolCall;
    use tempo_alloy::{
        contracts::precompiles::ITIP20ChannelReserve,
        primitives::{transaction::Call, TempoTransaction},
    };

    fn signed_management_transaction(
        signer: &PrivateKeySigner,
        escrow: Address,
        input: Vec<u8>,
    ) -> Vec<u8> {
        use alloy::eips::Encodable2718;
        use alloy::primitives::{Bytes, TxKind, U256};
        use tempo_alloy::primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

        let tx = TempoTransaction {
            chain_id: 42431,
            nonce: 7,
            nonce_key: TEMPO_EXPIRING_NONCE_KEY,
            gas_limit: 500_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_token: Some(Address::repeat_byte(0x88)),
            calls: vec![Call {
                to: TxKind::Call(escrow),
                value: U256::ZERO,
                input: Bytes::from(input),
            }],
            valid_before: std::num::NonZeroU64::new(2_000_000_000),
            ..Default::default()
        };
        let signature = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
        tx.into_signed(signature.into()).encoded_2718()
    }

    fn wire_descriptor() -> ChannelDescriptor {
        ChannelDescriptor {
            payer: Address::repeat_byte(0x11).to_string(),
            payee: Address::repeat_byte(0x22).to_string(),
            operator: Address::repeat_byte(0x33).to_string(),
            token: Address::repeat_byte(0x44).to_string(),
            salt: B256::repeat_byte(0x55).to_string(),
            authorized_signer: Address::repeat_byte(0x66).to_string(),
            expiring_nonce_hash: B256::repeat_byte(0x77).to_string(),
        }
    }

    #[test]
    fn descriptor_and_source_are_typed_and_bound() {
        let descriptor = VerifiedV2ChannelDescriptor::inspect(&wire_descriptor()).unwrap();
        assert_eq!(descriptor.payer, Address::repeat_byte(0x11));
        assert!(verify_v2_source(
            &format!("did:pkh:eip155:42431:{}", descriptor.payer),
            42431,
            descriptor.payer,
        )
        .is_ok());
        assert!(verify_v2_source(
            &format!("did:pkh:eip155:4217:{}", descriptor.payer),
            42431,
            descriptor.payer,
        )
        .is_err());
        assert!(verify_v2_source(
            &format!("did:pkh:eip155:42431:{}", Address::repeat_byte(0x99)),
            42431,
            descriptor.payer,
        )
        .is_err());
    }

    #[test]
    fn amount_parser_enforces_decimal_uint96_bounds() {
        assert_eq!(parse_v2_amount("0", "amount").unwrap(), 0);
        assert_eq!(parse_v2_amount("01", "amount").unwrap(), 1);
        assert_eq!(
            parse_v2_amount(&MAX_V2_AMOUNT.to_string(), "amount").unwrap(),
            MAX_V2_AMOUNT
        );
        for invalid in ["", "+1", "-1", "1.0", " 1"] {
            assert!(parse_v2_amount(invalid, "amount").is_err(), "{invalid}");
        }
        assert!(parse_v2_amount(&(MAX_V2_AMOUNT + 1).to_string(), "amount").is_err());
    }

    #[test]
    fn open_call_inspection_is_canonical_and_exact() {
        let expected = VerifiedV2OpenCall {
            payee: Address::repeat_byte(0x22),
            operator: Address::repeat_byte(0x33),
            token: Address::repeat_byte(0x44),
            deposit: 500,
            salt: B256::repeat_byte(0x55),
            authorized_signer: Address::repeat_byte(0x66),
        };
        let calldata = ITIP20ChannelReserve::openCall::new((
            expected.payee,
            expected.operator,
            expected.token,
            Uint::<96, 2>::from(expected.deposit),
            expected.salt,
            expected.authorized_signer,
        ))
        .abi_encode();

        assert_eq!(
            VerifiedV2OpenCall::inspect(&calldata, &expected).unwrap(),
            expected
        );
        let mut trailing = calldata.clone();
        trailing.push(0);
        assert!(VerifiedV2OpenCall::inspect(&trailing, &expected).is_err());
        assert!(VerifiedV2OpenCall::inspect(
            &calldata,
            &VerifiedV2OpenCall {
                deposit: 501,
                ..expected.clone()
            },
        )
        .is_err());
    }

    #[test]
    fn top_up_call_inspection_matches_descriptor_and_amount_exactly() {
        let descriptor = VerifiedV2ChannelDescriptor::inspect(&wire_descriptor()).unwrap();
        let wire = ITIP20ChannelReserve::ChannelDescriptor {
            payer: descriptor.payer,
            payee: descriptor.payee,
            operator: descriptor.operator,
            token: descriptor.token,
            salt: descriptor.salt,
            authorizedSigner: descriptor.authorized_signer,
            expiringNonceHash: descriptor.expiring_nonce_hash,
        };
        let expected = VerifiedV2TopUpCall {
            descriptor,
            additional_deposit: 700,
        };
        let calldata = ITIP20ChannelReserve::topUpCall::new((
            wire,
            Uint::<96, 2>::from(expected.additional_deposit),
        ))
        .abi_encode();

        assert_eq!(
            VerifiedV2TopUpCall::inspect(&calldata, &expected).unwrap(),
            expected
        );
        assert!(VerifiedV2TopUpCall::inspect(
            &calldata,
            &VerifiedV2TopUpCall {
                additional_deposit: 701,
                ..expected.clone()
            },
        )
        .is_err());
    }

    #[test]
    fn open_transaction_inspection_binds_all_v2_facts_without_effects() {
        let signer = PrivateKeySigner::random();
        let escrow = Address::repeat_byte(0xee);
        let mut descriptor = VerifiedV2ChannelDescriptor::inspect(&ChannelDescriptor {
            payer: signer.address().to_string(),
            ..wire_descriptor()
        })
        .unwrap();
        let open = VerifiedV2OpenCall {
            payee: descriptor.payee,
            operator: descriptor.operator,
            token: descriptor.token,
            deposit: 500,
            salt: descriptor.salt,
            authorized_signer: descriptor.authorized_signer,
        };
        let calldata = ITIP20ChannelReserve::openCall::new((
            open.payee,
            open.operator,
            open.token,
            Uint::<96, 2>::from(open.deposit),
            open.salt,
            open.authorized_signer,
        ))
        .abi_encode();
        let transaction = signed_management_transaction(&signer, escrow, calldata);
        let decoded =
            VerifiedV2ManagementTransaction::inspect(&transaction, escrow, 42431).unwrap();
        assert!(VerifiedV2ManagementTransaction::inspect_at(
            &transaction,
            escrow,
            42431,
            2_000_000_000,
        )
        .is_err());
        descriptor.expiring_nonce_hash = decoded.expiring_nonce_hash.unwrap();
        let channel_id = descriptor.channel_id(escrow, 42431);

        let facts = VerifiedV2OpenFacts::inspect(
            &transaction,
            descriptor.clone(),
            channel_id,
            escrow,
            42431,
        )
        .unwrap();

        assert_eq!(facts.transaction.sender, signer.address());
        assert_eq!(facts.transaction.management_call_index, 0);
        assert_eq!(facts.descriptor, descriptor);
        assert_eq!(facts.channel_id, channel_id);
        assert_eq!(facts.open.deposit, 500);

        let opened = ITIP20ChannelReserve::ChannelOpened {
            channelId: channel_id,
            payer: facts.descriptor.payer,
            payee: facts.descriptor.payee,
            operator: facts.descriptor.operator,
            token: facts.descriptor.token,
            authorizedSigner: facts.descriptor.authorized_signer,
            salt: facts.descriptor.salt,
            expiringNonceHash: facts.descriptor.expiring_nonce_hash,
            deposit: Uint::<96, 2>::from(500),
        };
        let log = alloy::primitives::Log {
            address: escrow,
            data: opened.encode_log_data(),
        };
        let receipt =
            VerifiedV2OpenReceipt::inspect(std::slice::from_ref(&log), escrow, &facts).unwrap();
        assert_eq!(receipt.channel_id, channel_id);
        assert_eq!(receipt.deposit, 500);
        assert!(VerifiedV2OpenReceipt::inspect(&[log.clone(), log], escrow, &facts).is_err());
    }

    #[test]
    fn management_inspection_authenticates_fee_payer_envelope_sender() {
        use alloy::primitives::{Bytes, Signature, TxKind, U256};
        use tempo_alloy::primitives::transaction::TEMPO_EXPIRING_NONCE_KEY;

        let signer = PrivateKeySigner::random();
        let escrow = Address::repeat_byte(0xee);
        let tx = TempoTransaction {
            chain_id: 42431,
            nonce: 9,
            nonce_key: TEMPO_EXPIRING_NONCE_KEY,
            gas_limit: 500_000,
            max_fee_per_gas: 1_000_000_000,
            max_priority_fee_per_gas: 100_000_000,
            fee_token: None,
            fee_payer_signature: Some(Signature::new(U256::ZERO, U256::ZERO, false)),
            calls: vec![Call {
                to: TxKind::Call(escrow),
                value: U256::ZERO,
                input: Bytes::from_static(&[0xaa]),
            }],
            valid_before: std::num::NonZeroU64::new(2_000_000_000),
            ..Default::default()
        };
        let signature = signer.sign_hash_sync(&tx.signature_hash()).unwrap();
        let envelope = super::super::FeePayerEnvelope78::from_signing_tx(
            tx,
            signer.address(),
            signature.into(),
        );
        let encoded = envelope.encoded_envelope();
        let inspected = VerifiedV2ManagementTransaction::inspect(&encoded, escrow, 42431).unwrap();
        assert_eq!(inspected.sender, signer.address());
        assert!(inspected.fee_payer_envelope);

        let mut forged = envelope;
        forged.sender = Address::repeat_byte(0x99);
        assert!(VerifiedV2ManagementTransaction::inspect(
            &forged.encoded_envelope(),
            escrow,
            42431,
        )
        .is_err());
    }

    #[test]
    fn top_up_transaction_inspection_rejects_wrong_exact_amount_and_chain() {
        let signer = PrivateKeySigner::random();
        let escrow = Address::repeat_byte(0xee);
        let descriptor = VerifiedV2ChannelDescriptor::inspect(&ChannelDescriptor {
            payer: signer.address().to_string(),
            ..wire_descriptor()
        })
        .unwrap();
        let channel_id = descriptor.channel_id(escrow, 42431);
        let calldata = ITIP20ChannelReserve::topUpCall::new((
            ITIP20ChannelReserve::ChannelDescriptor {
                payer: descriptor.payer,
                payee: descriptor.payee,
                operator: descriptor.operator,
                token: descriptor.token,
                salt: descriptor.salt,
                authorizedSigner: descriptor.authorized_signer,
                expiringNonceHash: descriptor.expiring_nonce_hash,
            },
            Uint::<96, 2>::from(700),
        ))
        .abi_encode();
        let transaction = signed_management_transaction(&signer, escrow, calldata);

        let facts = VerifiedV2TopUpFacts::inspect(
            &transaction,
            descriptor.clone(),
            channel_id,
            700,
            escrow,
            42431,
        )
        .unwrap();
        let topped_up = ITIP20ChannelReserve::TopUp {
            channelId: channel_id,
            payer: facts.top_up.descriptor.payer,
            payee: facts.top_up.descriptor.payee,
            additionalDeposit: Uint::<96, 2>::from(700),
            newDeposit: Uint::<96, 2>::from(1_200),
        };
        let log = alloy::primitives::Log {
            address: escrow,
            data: topped_up.encode_log_data(),
        };
        let receipt = VerifiedV2TopUpReceipt::inspect(&[log], escrow, &facts).unwrap();
        assert_eq!(receipt.additional_deposit, 700);
        assert_eq!(receipt.new_deposit, 1_200);
        assert!(VerifiedV2TopUpFacts::inspect(
            &transaction,
            descriptor.clone(),
            channel_id,
            701,
            escrow,
            42431,
        )
        .is_err());
        assert!(VerifiedV2TopUpFacts::inspect(
            &transaction,
            descriptor,
            channel_id,
            700,
            escrow,
            4217,
        )
        .is_err());
    }

    #[test]
    fn voucher_inspection_and_exact_capture_prepare_are_deterministic() {
        use alloy::sol_types::SolCall;

        let signer = PrivateKeySigner::random();
        let escrow = Address::repeat_byte(0xee);
        let descriptor = VerifiedV2ChannelDescriptor::inspect(&ChannelDescriptor {
            payer: signer.address().to_string(),
            authorized_signer: signer.address().to_string(),
            ..wire_descriptor()
        })
        .unwrap();
        let channel_id = descriptor.channel_id(escrow, 42431);
        let signing_hash = super::super::precompile_voucher_signing_hash_with_escrow(
            channel_id, 900, escrow, 42431,
        )
        .unwrap();
        let signature = signer
            .sign_hash_sync(&signing_hash)
            .unwrap()
            .as_bytes()
            .to_vec();
        let voucher = VerifiedV2VoucherFacts::inspect(
            descriptor.clone(),
            channel_id,
            900,
            &signature,
            escrow,
            42431,
        )
        .unwrap();
        assert_eq!(voucher.signer, signer.address());

        let settle = prepare_v2_settle_call(&voucher, escrow);
        let decoded_settle = ITIP20ChannelReserve::settleCall::abi_decode(&settle.input).unwrap();
        assert_eq!(decoded_settle.cumulativeAmount.to::<u128>(), 900);

        let capture = resolve_v2_close_capture(900, 600, 700, 1_000).unwrap();
        assert_eq!(capture, 700);
        let close = prepare_v2_close_call(&voucher, capture, 1_000, escrow).unwrap();
        let decoded_close = ITIP20ChannelReserve::closeCall::abi_decode(&close.input).unwrap();
        assert_eq!(decoded_close.cumulativeAmount.to::<u128>(), 900);
        assert_eq!(decoded_close.captureAmount.to::<u128>(), 700);
        assert!(prepare_v2_close_call(&voucher, 901, 1_000, escrow).is_err());
        assert!(resolve_v2_close_capture(900, 600, 700, 699).is_err());
    }
}
