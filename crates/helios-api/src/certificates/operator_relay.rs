//! The operator's in-tunnel relay to Astra: campaigns, pending operations,
//! the signing companion's exchanges and the vault.

use super::*;

/// Why a chain step was not opened: a coarse class, like every relayed answer,
/// or the sentence of a step that has not taken effect yet, which the operator
/// has to read to know what to do (F14 lot 6b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainRefusal {
    Class(TrustUpdateRefusal),
    Reason(String),
}

/// The gateway's half of the in-tunnel operator campaign (spec §8.5).
///
/// One operation per surface Astra's public origin exposes, plus the
/// opening, which that origin refuses and Astra's door serves through the
/// private channel alone (lot 5a, §5.4). Every one takes the **resolved**
/// administrator as its first argument — the identity `require_admin`
/// derived from the source VIP.
///
/// # Why this is not [`ClientRenewalRelay`]
///
/// A renewal operation belongs to a peer, and the peer's resolved key is what
/// lets the authority refuse somebody else's operation. A campaign belongs to
/// no peer: its authority is the WebAuthn assertion and the `CA-PQ`
/// signatures its objects carry. Merging the two would put a campaign behind
/// `require_peer`, which is the whole distinction §8.5 draws.
///
/// The administrator is carried for Astra's structured service log, never as
/// a permission. Nothing in this trait accepts a path, a method or a header.
#[async_trait]
pub trait OperatorCampaignRelay: Send + Sync {
    /// Reads everything waiting for an operator.
    ///
    /// The list carries no capability token: tokens are minted for the caller
    /// about to act on the operation they named, and a list that carried them
    /// would hand every reader a credential for every operation on it.
    async fn pending(
        &self,
        operator: &astra_channel::OperatorIdentity,
    ) -> Result<astra_channel::OperatorPendingList, TrustUpdateRefusal>;

    /// Reads what Astra holds of its authority state. A read: no capability
    /// token, and nothing secret in the answer.
    async fn status(
        &self,
        operator: &astra_channel::OperatorIdentity,
    ) -> Result<astra_channel::OperatorAuthorityStatus, TrustUpdateRefusal>;

    /// Reads one campaign operation.
    async fn operation(
        &self,
        operator: &astra_channel::OperatorIdentity,
        operation: &aether::certificates::encoding::Id16,
    ) -> Result<astra_channel::SigningOperationView, TrustUpdateRefusal>;

    /// Fetches what the companion has to display before it asks for a touch.
    async fn signer_request(
        &self,
        operator: &astra_channel::OperatorIdentity,
        operation: &aether::certificates::encoding::Id16,
        capability_token: &str,
    ) -> Result<astra_channel::OperatorSignerRequestResponse, TrustUpdateRefusal>;

    /// Downloads the encrypted vault this campaign names, still encrypted.
    async fn encrypted_vault(
        &self,
        operator: &astra_channel::OperatorIdentity,
        fingerprint: &aether::certificates::encoding::Fingerprint,
        capability_token: &str,
    ) -> Result<Vec<u8>, TrustUpdateRefusal>;

    /// Delivers the operator's assertion and returns what it produced.
    async fn signer_result(
        &self,
        operator: &astra_channel::OperatorIdentity,
        operation: &aether::certificates::encoding::Id16,
        capability_token: &str,
        result: Box<aether::certificates::status::AstraSignerResult>,
    ) -> Result<astra_channel::SigningOperationView, TrustUpdateRefusal>;

    /// Sends Astra the encrypted vault copy, and the credential document when
    /// one travels with it (§5.9). The vault stays encrypted: nothing here
    /// can open it, and Astra checks what it can read without a key.
    async fn vault_copy(
        &self,
        operator: &astra_channel::OperatorIdentity,
        copy: astra_channel::OperatorVaultCopy,
    ) -> Result<astra_channel::OperatorVaultCopied, TrustUpdateRefusal>;

    /// Asks Astra to publish the signed gateway transition of the epoch named,
    /// for this administrator (F14 lot 6b). Carries no capability token: the
    /// transition's own signatures are what Astra checks.
    async fn publish_gateway_transition(
        &self,
        operator: &astra_channel::OperatorIdentity,
        request: astra_channel::OperatorGatewayPublish,
    ) -> Result<astra_channel::OperatorGatewayPublished, TrustUpdateRefusal>;

    /// Asks Astra's door to open a campaign for this administrator.
    ///
    /// The door resolves the targets and appends this identity to
    /// `requested_by`; the opening confers nothing, the operator's touch does.
    async fn open(
        &self,
        operator: &astra_channel::OperatorIdentity,
        request: astra_channel::OperatorOpenRequest,
    ) -> Result<astra_channel::OperatorOpened, TrustUpdateRefusal>;

    /// Asks Astra to open the next step of the certificate chain, for this
    /// administrator (F14 lot 6b). No capability token: the step is the plan's.
    /// `expected_step` is the step the caller read; `None` acts on the current one.
    async fn chain_next(
        &self,
        operator: &astra_channel::OperatorIdentity,
        expected_step: Option<usize>,
    ) -> Result<astra_channel::OperatorChainStep, ChainRefusal>;

    /// Asks Astra to redeposit the current step of the certificate chain, once
    /// its campaign has ended, for this administrator (F14-g). Takes the same
    /// `expected_step` as [`Self::chain_next`].
    async fn chain_reopen(
        &self,
        operator: &astra_channel::OperatorIdentity,
        expected_step: Option<usize>,
    ) -> Result<astra_channel::OperatorChainStep, ChainRefusal>;

    /// Asks Astra to drop the certificate chain's plan (F14 lot 6b).
    async fn chain_abandon(
        &self,
        operator: &astra_channel::OperatorIdentity,
    ) -> Result<(), TrustUpdateRefusal>;
}

/// The administrator behind an operator route, or nothing.
///
/// `require_admin` has already resolved and checked the caller; this checks it
/// again. Not superstition: it is what makes these handlers safe to call, and
/// what keeps a future remount on the wrong router from silently turning a
/// campaign relay into a peer-reachable one. The stable WireGuard key is a log
/// identity, never a permission.
fn operator_caller(
    caller: &crate::auth::Caller,
    route: &str,
) -> Result<astra_channel::OperatorIdentity, StatusCode> {
    if !caller.admin {
        tracing::warn!(
            pair = %caller.name,
            source = %caller.source,
            route,
            "operator campaign refused: the caller is not an administrator"
        );
        return Err(StatusCode::FORBIDDEN);
    }
    if caller.dev_loopback {
        return Ok(astra_channel::OperatorIdentity::DevLoopback);
    }
    if caller.local {
        // Known limitation (ADR-003, amendment of 3 October 2026): Astra
        // ties an operator campaign to a WireGuard operator identity, which
        // the local socket does not carry. Use the tunnel for these routes.
        tracing::warn!(
            pair = %caller.name,
            route,
            "operator campaign refused: the local socket carries no WireGuard identity"
        );
        return Err(StatusCode::FORBIDDEN);
    }
    let Some(public_key) = caller.public_key.as_deref() else {
        tracing::error!(
            pair = %caller.name,
            source = %caller.source,
            route,
            "operator campaign refused: authenticated peer has no WireGuard identity"
        );
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let public_key =
        aether::certificates::encoding::WireGuardKey::parse(public_key).map_err(|error| {
            tracing::error!(
                pair = %caller.name,
                source = %caller.source,
                route,
                %error,
                "operator campaign refused: authenticated peer has an invalid WireGuard identity"
            );
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    Ok(astra_channel::OperatorIdentity::WireGuard { public_key })
}

/// One coarse refusal for everything a caller could probe with.
///
/// Unknown administrator, unparseable identifier, unknown operation, expired
/// operation, missing or out-of-scope capability: all `403`, and told apart
/// only in the gateway log before relay, or Astra's structured service log
/// after relay. A finer status here would answer «that campaign exists» to
/// whoever asked.
fn operator_refused(
    operator: &astra_channel::OperatorIdentity,
    route: &str,
    reason: &str,
) -> Response {
    tracing::warn!(operator = %operator, route, reason, "operator campaign refused");
    StatusCode::FORBIDDEN.into_response()
}

/// The answer of a gateway with no authority behind it, and why it is `503`.
///
/// Not `404`: the route exists and the administrator is right to be using it.
/// This is the one refusal on these routes allowed to be specific, because it
/// says nothing about the domain — only that this deployment has no private
/// channel to dial.
fn operator_unavailable(operator: &astra_channel::OperatorIdentity, route: &str) -> Response {
    tracing::warn!(
        operator = %operator,
        route,
        "operator campaign unavailable: this gateway has no private channel to the authority"
    );
    StatusCode::SERVICE_UNAVAILABLE.into_response()
}

/// `GET /api/certificates/operator/operations/<operation_id>`.
pub async fn operator_operation(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    axum::extract::Path(operation): axum::extract::Path<String>,
) -> Response {
    let operator = match operator_caller(&caller, "operation") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Ok(operation) = parse_operation_id(&operation) else {
        return operator_refused(&operator, "operation", "unparseable operation identifier");
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "operation");
    };
    match relay.operation(&operator, &operation).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `GET /api/certificates/operator/pending`.
///
/// On the **admin** surface, beside the other operator routes and for the same
/// reason: a campaign belongs to no peer, and letting any admitted peer
/// enumerate what the domain is about to sign is the distinction this
/// placement exists to draw.
pub async fn operator_pending(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
) -> Response {
    let operator = match operator_caller(&caller, "pending") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "pending");
    };
    match relay.pending(&operator).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `GET /api/certificates/operator/signer-requests/<operation_id>`.
pub async fn operator_signer_request(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    axum::extract::Path(operation): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let operator = match operator_caller(&caller, "signer-request") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Ok(operation) = parse_operation_id(&operation) else {
        return operator_refused(
            &operator,
            "signer-request",
            "unparseable operation identifier",
        );
    };
    let Some(token) = astra_channel::bearer_token(&headers) else {
        return operator_refused(&operator, "signer-request", "no capability token");
    };
    let token = token.to_string();
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "signer-request");
    };
    match relay.signer_request(&operator, &operation, &token).await {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `GET /api/certificates/operator/vaults/<encrypted_vault_fingerprint>`.
///
/// Served as it is held: encrypted. This gateway holds no key-slot secret and
/// no PRF output, and the fingerprint is checked against the operation's
/// **signed** request by the authority, not here.
pub async fn operator_vault(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    axum::extract::Path(fingerprint): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let operator = match operator_caller(&caller, "vault") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Ok(fingerprint) = aether::certificates::encoding::Fingerprint::parse_hex(&fingerprint)
    else {
        return operator_refused(&operator, "vault", "unparseable vault fingerprint");
    };
    let Some(token) = astra_channel::bearer_token(&headers) else {
        return operator_refused(&operator, "vault", "no capability token");
    };
    let token = token.to_string();
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "vault");
    };
    match relay.encrypted_vault(&operator, &fingerprint, &token).await {
        Ok(vault) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
            vault,
        )
            .into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `POST /api/certificates/operator/signer-results/<operation_id>`.
pub async fn operator_signer_result(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    axum::extract::Path(operation): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_caller(&caller, "signer-result") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Ok(operation) = parse_operation_id(&operation) else {
        return operator_refused(
            &operator,
            "signer-result",
            "unparseable operation identifier",
        );
    };
    let Some(token) = astra_channel::bearer_token(&headers) else {
        return operator_refused(&operator, "signer-result", "no capability token");
    };
    let token = token.to_string();
    if body.len() > astra_channel::MAX_OPERATOR_REQUEST_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let result: aether::certificates::status::AstraSignerResult = match serde_json::from_slice(
        &body,
    ) {
        Ok(value) => value,
        Err(error) => {
            let error = crate::body::unreadable(&error);
            tracing::warn!(operator = %operator, %error, "operator campaign refused: unreadable result");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "signer-result");
    };
    match relay
        .signer_result(&operator, &operation, &token, Box::new(result))
        .await
    {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `POST /api/certificates/operator/campaigns`.
///
/// The caller is an administrator before the body is read: the route sits
/// behind the `require_admin` layer, which refuses any other caller, and this
/// handler checks the flag again through `operator_caller`. The body is
/// bounded before it is parsed, and the authority is reached only with a
/// request this gateway could read. The answer is the opening; a refusal is
/// its class, the sentence staying in Astra's log.
pub async fn operator_open(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    body: Bytes,
) -> Response {
    let operator = match operator_caller(&caller, "open") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    if body.len() > astra_channel::MAX_OPERATOR_REQUEST_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let request: astra_channel::OperatorOpenRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            let error = crate::body::unreadable(&error);
            tracing::warn!(
                operator = %operator,
                %error,
                "operator campaign refused: unreadable opening"
            );
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "open");
    };
    match relay.open(&operator, request).await {
        Ok(opened) => (StatusCode::OK, Json(opened)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `GET /api/certificates/operator/status`.
///
/// On the admin surface beside the other operator routes. A read: it carries
/// no capability token and returns none. What it answers is epochs,
/// fingerprints, the revoked workstation keys and the credential document
/// Astra serves, whole. That document is public and signed.
pub async fn operator_status(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
) -> Response {
    let operator = match operator_caller(&caller, "status") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "status");
    };
    match relay.status(&operator).await {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `POST /api/certificates/operator/vault-copy`.
///
/// The caller is an administrator before the body is read, as for the opening.
/// The body is bounded by [`astra_channel::MAX_OPERATOR_VAULT_COPY_BODY_BYTES`]
/// and not by the operator result bound: a vault is larger than a result.
/// Neither the vault nor the document is logged here or relayed beyond what the
/// authority reads; a refusal is its class, the sentence staying in Astra's log.
pub async fn operator_vault_copy(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    body: Bytes,
) -> Response {
    let operator = match operator_caller(&caller, "vault-copy") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    if body.len() > astra_channel::MAX_OPERATOR_VAULT_COPY_BODY_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let copy: astra_channel::OperatorVaultCopy = match serde_json::from_slice(&body) {
        Ok(copy) => copy,
        Err(error) => {
            // The parser's message can quote the input: only that it failed.
            tracing::warn!(
                operator = %operator,
                kind = ?error.classify(),
                "operator vault copy refused: unreadable body"
            );
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "vault-copy");
    };
    match relay.vault_copy(&operator, copy).await {
        Ok(copied) => (StatusCode::OK, Json(copied)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// `POST /api/certificates/operator/gateway-identity/publish`.
///
/// The caller is an administrator before the body is read, as for the opening.
/// The body is one epoch, bounded by the operator request bound. The answer is
/// the epoch and whether the gateway confirmed the relay; a refusal is its class.
pub async fn operator_gateway_publish(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    body: Bytes,
) -> Response {
    let operator = match operator_caller(&caller, "gateway-publish") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    if body.len() > astra_channel::MAX_OPERATOR_REQUEST_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let request: astra_channel::OperatorGatewayPublish = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            let error = crate::body::unreadable(&error);
            tracing::warn!(
                operator = %operator,
                %error,
                "operator gateway publication refused: unreadable request"
            );
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "gateway-publish");
    };
    match relay.publish_gateway_transition(&operator, request).await {
        Ok(published) => (StatusCode::OK, Json(published)).into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}

/// The body of the chain routes `next` and `reopen`: the step the caller
/// expects. An empty body is the default, which acts on the current step.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorChainAsk {
    #[serde(default)]
    pub expected_step: Option<usize>,
}

/// Reads the chain route's body: empty is the default, anything else must be
/// an [`OperatorChainAsk`]. A body that is neither is a `400`.
fn chain_ask(
    route: &str,
    operator: &astra_channel::OperatorIdentity,
    body: &Bytes,
) -> Result<OperatorChainAsk, StatusCode> {
    if body.is_empty() {
        return Ok(OperatorChainAsk::default());
    }
    serde_json::from_slice(body).map_err(|error| {
        // The parser's message can quote the input: only that it failed.
        tracing::warn!(
            operator = %operator,
            route,
            kind = ?error.classify(),
            "operator chain step refused: unreadable body"
        );
        StatusCode::BAD_REQUEST
    })
}

/// `POST /api/certificates/operator/chain/next`.
///
/// The caller is an administrator before anything else is read. The body is
/// empty or `{"expected_step": n}`. A plan refusal (a step that has not taken
/// effect, or a plan that moved on) is a `409` with its sentence in the body,
/// as the gateway's own gesture refusals carry theirs; any other refusal is its
/// class.
pub async fn operator_chain_next(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    body: Bytes,
) -> Response {
    let operator = match operator_caller(&caller, "chain-next") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let ask = match chain_ask("chain-next", &operator, &body) {
        Ok(ask) => ask,
        Err(status) => return status.into_response(),
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "chain-next");
    };
    chain_answer(relay.chain_next(&operator, ask.expected_step).await)
}

/// `POST /api/certificates/operator/chain/reopen`.
///
/// Redeposits the current step once its campaign has ended. The caller, the
/// body and the answers are those of `next`.
pub async fn operator_chain_reopen(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
    body: Bytes,
) -> Response {
    let operator = match operator_caller(&caller, "chain-reopen") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let ask = match chain_ask("chain-reopen", &operator, &body) {
        Ok(ask) => ask,
        Err(status) => return status.into_response(),
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "chain-reopen");
    };
    chain_answer(relay.chain_reopen(&operator, ask.expected_step).await)
}

/// The answer of a chain step: the step, or its refusal as the operator reads it.
fn chain_answer(outcome: Result<astra_channel::OperatorChainStep, ChainRefusal>) -> Response {
    match outcome {
        Ok(step) => (StatusCode::OK, Json(step)).into_response(),
        Err(ChainRefusal::Class(refusal)) => refusal.status().into_response(),
        Err(ChainRefusal::Reason(message)) => GatewayActionRefusal::new(message).into_response(),
    }
}

/// `POST /api/certificates/operator/chain/abandon`.
///
/// Answers `204` on success. What was approved keeps its effect.
pub async fn operator_chain_abandon(
    State(s): State<AppState>,
    Extension(caller): Extension<crate::auth::Caller>,
) -> Response {
    let operator = match operator_caller(&caller, "chain-abandon") {
        Ok(operator) => operator,
        Err(status) => return status.into_response(),
    };
    let Some(relay) = s.operator_campaign.as_ref() else {
        return operator_unavailable(&operator, "chain-abandon");
    };
    match relay.chain_abandon(&operator).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(refusal) => refusal.status().into_response(),
    }
}
