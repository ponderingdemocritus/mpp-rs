//! SessionMethod trait for server-side session payment verification.
//!
//! Implementations verify session payment credentials against a typed [`SessionRequest`],
//! ensuring consistent field names (amount, unit_type, currency, recipient) across all
//! payment methods.

use crate::protocol::core::{ChallengeEcho, IntentName, MethodName, PaymentCredential, Receipt};
use crate::protocol::intents::SessionRequest;
use crate::protocol::traits::VerificationError;
use std::future::Future;

/// Result of non-mutating session credential inspection.
///
/// Inspection proves the credential envelope and method-specific facts without
/// signing or broadcasting transactions and without mutating payment or channel
/// state. Method-specific verified facts are carried in [`Self::details`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionInspection {
    /// Challenge echoed by the credential.
    pub challenge: ChallengeEcho,
    /// Inspected credential.
    pub credential: PaymentCredential,
    /// Method-specific verified facts.
    pub details: serde_json::Value,
    /// Validated payment intent.
    pub intent: IntentName,
    /// Validated payment method.
    pub method: MethodName,
    /// Parsed session request.
    pub request: SessionRequest,
    /// Optional payer identity.
    pub source: Option<String>,
}

impl SessionInspection {
    /// Build an inspection result from a credential, request, and verified facts.
    pub fn new(
        credential: &PaymentCredential,
        request: &SessionRequest,
        details: serde_json::Value,
    ) -> Self {
        Self {
            challenge: credential.challenge.clone(),
            credential: credential.clone(),
            details,
            intent: credential.challenge.intent.clone(),
            method: credential.challenge.method.clone(),
            request: request.clone(),
            source: credential.source.clone(),
        }
    }
}

/// Trait for payment methods that implement the "session" intent.
///
/// SessionMethod verifies session (pay-as-you-go) payment credentials
/// on the server side. All implementations use the same [`SessionRequest`] schema,
/// enforcing consistent field names per the IETF spec.
///
/// # Intent = Schema, Method = Implementation
///
/// - **Intent** ("session"): Defines the shared schema (`SessionRequest`)
/// - **Method** (e.g., "tempo"): Implements verification for that schema
///
/// # Examples
///
/// ## Implementing for a custom payment network
///
/// ```
/// use mpp::protocol::traits::{SessionMethod, VerificationError};
/// use mpp::protocol::core::{PaymentCredential, Receipt};
/// use mpp::protocol::intents::SessionRequest;
/// use std::future::Future;
///
/// #[derive(Clone)]
/// struct StubSessionMethod;
///
/// impl SessionMethod for StubSessionMethod {
///     fn method(&self) -> &str {
///         "stub"
///     }
///
///     fn verify_session(
///         &self,
///         credential: &PaymentCredential,
///         request: &SessionRequest,
///     ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
///         let credential = credential.clone();
///         let request = request.clone();
///         async move {
///             Err(VerificationError::new("not implemented"))
///         }
///     }
/// }
/// ```
pub trait SessionMethod: Clone + Send + Sync {
    /// Payment method identifier (e.g., "tempo", "stripe", "base").
    ///
    /// This should match the `method` field in payment challenges.
    fn method(&self) -> &str;

    /// Whether this method supports non-mutating credential inspection.
    ///
    /// Existing implementations default to the legacy combined verification
    /// lifecycle. Implementations overriding [`Self::inspect`] must return
    /// `true` so server acceptance paths inspect before applying effects.
    fn supports_inspection(&self) -> bool {
        false
    }

    /// Whether the combined legacy acceptance path should inspect this
    /// particular credential before applying effects.
    ///
    /// Methods with versioned lifecycles can override this while retaining
    /// compatibility for older credentials handled by [`Self::verify_session`].
    fn should_inspect(&self, _credential: &PaymentCredential, _request: &SessionRequest) -> bool {
        self.supports_inspection()
    }

    /// Inspect a session credential without applying payment effects.
    ///
    /// Implementations must not reserve replay keys, mutate a channel store,
    /// sign transactions, broadcast, or emit payment-success events.
    fn inspect(
        &self,
        _credential: &PaymentCredential,
        _request: &SessionRequest,
    ) -> impl Future<Output = Result<SessionInspection, VerificationError>> + Send {
        let method = self.method().to_string();
        async move {
            Err(VerificationError::new(format!(
                "{method}/session does not support non-mutating credential inspection"
            )))
        }
    }

    /// Verify a session credential against the typed request.
    ///
    /// # Arguments
    ///
    /// * `credential` - The payment credential from the client
    /// * `request` - The typed session request (parsed from challenge)
    ///
    /// # Returns
    ///
    /// * `Ok(Receipt)` - Payment was verified successfully
    /// * `Err(VerificationError)` - Verification failed
    fn verify_session(
        &self,
        credential: &PaymentCredential,
        request: &SessionRequest,
    ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send;

    /// Return method-specific details to populate in session challenges.
    ///
    /// The default implementation returns `None`. Implementations like
    /// Tempo's `SessionMethod` override this to provide `escrowContract`,
    /// `chainId`, `minVoucherDelta`, etc.
    fn challenge_method_details(&self) -> Option<serde_json::Value> {
        None
    }

    /// Optional respond hook called after successful verification.
    ///
    /// If this returns `Some(response_body)`, the request is treated as a
    /// management action (e.g., channel open, top-up, close) and the caller
    /// should return the response directly with the receipt attached.
    /// If `None`, the caller proceeds with its normal response handling.
    ///
    /// This mirrors the TypeScript SDK's `RespondFn` pattern where management
    /// responses short-circuit the normal request flow.
    ///
    /// # Arguments
    ///
    /// * `credential` - The verified payment credential
    /// * `receipt` - The receipt from successful verification
    ///
    /// # Returns
    ///
    /// * `Some(serde_json::Value)` - Management response body (caller should return 200/204)
    /// * `None` - No management response; caller handles response normally
    fn respond(
        &self,
        _credential: &PaymentCredential,
        _receipt: &Receipt,
    ) -> Option<serde_json::Value> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::core::{ChallengeEcho, PaymentPayload};

    #[derive(Clone)]
    struct TestSessionMethod;

    #[allow(clippy::manual_async_fn)]
    impl SessionMethod for TestSessionMethod {
        fn method(&self) -> &str {
            "test"
        }

        fn verify_session(
            &self,
            _credential: &PaymentCredential,
            _request: &SessionRequest,
        ) -> impl Future<Output = Result<Receipt, VerificationError>> + Send {
            async { Ok(Receipt::success("test", "test_ref")) }
        }
    }

    #[test]
    fn test_session_method_name() {
        let method = TestSessionMethod;
        assert_eq!(method.method(), "test");
    }

    #[tokio::test]
    async fn test_session_method_verify() {
        let method = TestSessionMethod;
        let echo = ChallengeEcho {
            id: "test".into(),
            realm: "test.com".into(),
            method: "test".into(),
            intent: "session".into(),
            request: crate::protocol::core::Base64UrlJson::from_raw("eyJ0ZXN0IjoidmFsdWUifQ"),
            expires: None,
            digest: None,
            opaque: None,
        };
        let credential = PaymentCredential::new(echo, PaymentPayload::hash("0x123"));
        let request = SessionRequest {
            amount: "1000".into(),
            unit_type: Some("second".into()),
            currency: "usd".into(),
            ..Default::default()
        };

        let result = method.verify_session(&credential, &request).await;
        assert!(result.is_ok());
        let receipt = result.unwrap();
        assert_eq!(receipt.reference, "test_ref");
    }

    #[tokio::test]
    async fn inspection_is_explicitly_unsupported_by_legacy_methods() {
        let method = TestSessionMethod;
        let echo = ChallengeEcho {
            id: "test".into(),
            realm: "test.com".into(),
            method: "test".into(),
            intent: "session".into(),
            request: crate::protocol::core::Base64UrlJson::from_raw(
                "eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJ1c2QifQ",
            ),
            expires: None,
            digest: None,
            opaque: None,
        };
        let credential = PaymentCredential::with_source(
            echo,
            "did:pkh:eip155:1:0xabc",
            PaymentPayload::hash("0x123"),
        );
        let request = SessionRequest {
            amount: "1000".into(),
            currency: "usd".into(),
            ..Default::default()
        };

        assert!(!method.supports_inspection());
        let error = method.inspect(&credential, &request).await.unwrap_err();
        assert!(error.message.contains("does not support non-mutating"));
    }

    #[test]
    fn inspection_preserves_verified_envelope_facts() {
        let echo = ChallengeEcho {
            id: "test".into(),
            realm: "test.com".into(),
            method: "test".into(),
            intent: "session".into(),
            request: crate::protocol::core::Base64UrlJson::from_raw(
                "eyJhbW91bnQiOiIxMDAwIiwiY3VycmVuY3kiOiJ1c2QifQ",
            ),
            expires: None,
            digest: None,
            opaque: None,
        };
        let credential = PaymentCredential::with_source(
            echo,
            "did:pkh:eip155:1:0xabc",
            PaymentPayload::hash("0x123"),
        );
        let request = SessionRequest {
            amount: "1000".into(),
            currency: "usd".into(),
            ..Default::default()
        };
        let inspection = SessionInspection::new(
            &credential,
            &request,
            serde_json::json!({"action": "voucher", "channelId": "0x01"}),
        );

        assert_eq!(inspection.challenge.id, "test");
        assert_eq!(inspection.method.as_str(), "test");
        assert_eq!(inspection.intent.as_str(), "session");
        assert_eq!(inspection.request.amount, "1000");
        assert_eq!(inspection.source.as_deref(), Some("did:pkh:eip155:1:0xabc"));
        assert_eq!(inspection.details["action"], "voucher");
    }
}
