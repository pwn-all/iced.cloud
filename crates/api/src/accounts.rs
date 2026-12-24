use iced_common::{generate_token, ApiError, ErrorCode};
use iced_core::AppConfig;
use iced_security::session_store_key;
use iced_storage::{AccountRepository, EphemeralStore, RateLimiter, StorageError};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

pub const ACCOUNT_SESSION_TTL_SECS: u64 = 7 * 24 * 3600; // 7 days
/// Per address. Many people can share one, but each of them signs in about once a week.
pub const ACCOUNT_SESSIONS_PER_DAY: u64 = 500;
pub const WEBAUTHN_CHALLENGE_TTL_SECS: u64 = 300; // 5 minutes

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSessionData {
    pub user_id: Uuid,
    pub handle: String,
    pub csrf_token: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountSessionResult {
    pub session_token: String,
    pub csrf_token: String,
    pub user_id: Uuid,
    pub handle: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountMeResponse {
    pub user_id: Uuid,
    pub handle: String,
    pub display_name: String,
    pub csrf_token: String,
    pub passkey_count: usize,
    pub max_link_lifetime_days: i64,
}

#[derive(Debug, Deserialize)]
pub struct RegisterStartRequest {
    pub handle: String,
    pub display_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RegisterStartResponse {
    pub state_id: String,
    pub public_key: CreationChallengeResponse,
}

#[derive(Debug, Deserialize)]
pub struct RegisterFinishRequest {
    pub state_id: String,
    pub credential: RegisterPublicKeyCredential,
    pub label: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginStartRequest {
    pub handle: String,
}

#[derive(Debug, Serialize)]
pub struct LoginStartResponse {
    pub state_id: String,
    pub public_key: RequestChallengeResponse,
}

#[derive(Debug, Deserialize)]
pub struct LoginFinishRequest {
    pub state_id: String,
    pub credential: PublicKeyCredential,
}

#[derive(Serialize, Deserialize)]
struct PendingRegistration {
    user_id: Uuid,
    handle: String,
    display_name: String,
    reg_state: PasskeyRegistration,
}

#[derive(Serialize, Deserialize)]
struct PendingLogin {
    user_id: Uuid,
    handle: String,
    auth_state: PasskeyAuthentication,
}

pub struct AccountService {
    webauthn: Webauthn,
    repo: Arc<dyn AccountRepository>,
    ephemeral: Arc<dyn EphemeralStore>,
    rate_limiter: Arc<RateLimiter>,
}

impl AccountService {
    pub fn new(
        config: &AppConfig,
        repo: Arc<dyn AccountRepository>,
        ephemeral: Arc<dyn EphemeralStore>,
        rate_limiter: Arc<RateLimiter>,
    ) -> Result<Self, ApiError> {
        let rp_origin = Url::parse(&config.webauthn_rp_origin).map_err(|_| {
            ApiError::new(
                ErrorCode::InternalError,
                "Invalid WebAuthn RP origin configuration.",
            )
        })?;
        let builder = WebauthnBuilder::new(&config.webauthn_rp_id, &rp_origin).map_err(|_| {
            ApiError::new(
                ErrorCode::InternalError,
                "Invalid WebAuthn RP configuration.",
            )
        })?;
        let webauthn = builder.rp_name("iced.cloud").build().map_err(|_| {
            ApiError::new(ErrorCode::InternalError, "Failed to initialize WebAuthn.")
        })?;

        Ok(Self {
            webauthn,
            repo,
            ephemeral,
            rate_limiter,
        })
    }

    /// Sessions stay in the store for a week, so the short windows alone let one client fill it.
    async fn check_session_budget(&self, client_ip: IpAddr) -> Result<(), ApiError> {
        let scope = "acct_session_ip_24h";
        self.rate_limiter
            .check_client_window(scope, client_ip, ACCOUNT_SESSIONS_PER_DAY, 86_400)
            .await
    }

    pub async fn register_start(
        &self,
        req: RegisterStartRequest,
        client_ip: IpAddr,
    ) -> Result<RegisterStartResponse, ApiError> {
        self.rate_limiter
            .check_client_window("acct_reg_ip", client_ip, 10, 300)
            .await?;
        self.check_session_budget(client_ip).await?;

        let handle = sanitize_handle(&req.handle)?;
        if self
            .repo
            .get_user_by_handle(&handle)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Account lookup failed."))?
            .is_some()
        {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "This account handle is already registered.",
            ));
        }

        let display_name = req
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .unwrap_or(&handle)
            .to_string();

        let user_id = Uuid::new_v4();
        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(user_id, &handle, &display_name, None)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::InternalError,
                    "Failed to start Passkey registration.",
                )
            })?;

        let state_id = generate_token();
        let pending = PendingRegistration {
            user_id,
            handle,
            display_name,
            reg_state,
        };
        let encoded = serde_json::to_string(&pending)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Serialization failed."))?;
        self.ephemeral
            .set_ex(
                &format!("wa:reg:{state_id}"),
                &encoded,
                WEBAUTHN_CHALLENGE_TTL_SECS,
            )
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?;

        Ok(RegisterStartResponse {
            state_id,
            public_key: ccr,
        })
    }

    pub async fn register_finish(
        &self,
        req: RegisterFinishRequest,
    ) -> Result<AccountSessionResult, ApiError> {
        let Some(raw) = self
            .ephemeral
            .get_del(&format!("wa:reg:{}", req.state_id))
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?
        else {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Passkey registration challenge expired or invalid.",
            ));
        };
        let pending: PendingRegistration = serde_json::from_str(&raw).map_err(|_| {
            ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Malformed challenge state.",
            )
        })?;

        let passkey = self
            .webauthn
            .finish_passkey_registration(&req.credential, &pending.reg_state)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::AuthenticationFailed,
                    "Passkey attestation verification failed.",
                )
            })?;

        let cred_id = passkey.cred_id().as_slice().to_vec();
        let pk_json = serde_json::to_value(&passkey)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to encode passkey."))?;
        let label = req
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .unwrap_or("Primary Passkey");

        // Atomically persist user + initial passkey inside a single transaction
        // so a passkey collision/failure never leaves an orphaned user handle.
        let (user, _pk) = self
            .repo
            .create_user_with_passkey(
                pending.user_id,
                &pending.handle,
                &pending.display_name,
                cred_id,
                pk_json,
                label,
            )
            .await
            .map_err(|e| match e {
                StorageError::IdCollision => ApiError::new(
                    ErrorCode::BadRequest,
                    "Handle or passkey credential already registered.",
                ),
                _ => ApiError::new(ErrorCode::InternalError, "Failed to create account."),
            })?;

        self.issue_session(user.id, user.handle, user.display_name)
            .await
    }

    pub async fn login_start(
        &self,
        req: LoginStartRequest,
        client_ip: IpAddr,
    ) -> Result<LoginStartResponse, ApiError> {
        self.rate_limiter
            .check_client_window("acct_login_ip", client_ip, 20, 300)
            .await?;
        self.check_session_budget(client_ip).await?;

        let handle = sanitize_handle(&req.handle)?;
        let Some(user) = self
            .repo
            .get_user_by_handle(&handle)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Account lookup failed."))?
        else {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Invalid account or passkey.",
            ));
        };

        let records = self
            .repo
            .list_passkeys(user.id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Passkey lookup failed."))?;
        let passkeys: Vec<Passkey> = records
            .into_iter()
            .filter_map(|r| serde_json::from_value::<Passkey>(r.passkey_json).ok())
            .collect();
        if passkeys.is_empty() {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "No passkeys registered for this account.",
            ));
        }

        let (rcr, auth_state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::InternalError,
                    "Failed to start Passkey authentication.",
                )
            })?;

        let state_id = generate_token();
        let pending = PendingLogin {
            user_id: user.id,
            handle: user.handle,
            auth_state,
        };
        let encoded = serde_json::to_string(&pending)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Serialization failed."))?;
        self.ephemeral
            .set_ex(
                &format!("wa:auth:{state_id}"),
                &encoded,
                WEBAUTHN_CHALLENGE_TTL_SECS,
            )
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?;

        Ok(LoginStartResponse {
            state_id,
            public_key: rcr,
        })
    }

    pub async fn login_finish(
        &self,
        req: LoginFinishRequest,
        old_session_token: Option<&str>,
    ) -> Result<AccountSessionResult, ApiError> {
        let Some(raw) = self
            .ephemeral
            .get_del(&format!("wa:auth:{}", req.state_id))
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?
        else {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Authentication challenge expired or invalid.",
            ));
        };
        let pending: PendingLogin = serde_json::from_str(&raw).map_err(|_| {
            ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Malformed challenge state.",
            )
        })?;

        let auth_result = self
            .webauthn
            .finish_passkey_authentication(&req.credential, &pending.auth_state)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::AuthenticationFailed,
                    "Passkey authentication verification failed.",
                )
            })?;

        // Persist updated passkey counter & backup state fail-closed so clone detection cannot be bypassed
        let records = self
            .repo
            .list_passkeys(pending.user_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Failed to load passkeys."))?;
        let mut matched_cred = false;
        for rec in records {
            let original_json = rec.passkey_json.clone();
            if let Ok(mut pk) = serde_json::from_value::<Passkey>(rec.passkey_json) {
                if let Some(changed) = pk.update_credential(&auth_result) {
                    matched_cred = true;
                    if changed || auth_result.needs_update() {
                        let updated_val = serde_json::to_value(&pk).map_err(|_| {
                            ApiError::new(ErrorCode::InternalError, "Failed to encode passkey.")
                        })?;
                        let swapped = self
                            .repo
                            .update_passkey_json_cas(
                                pending.user_id,
                                pk.cred_id().as_slice(),
                                &original_json,
                                updated_val,
                            )
                            .await
                            .map_err(|_| {
                                ApiError::new(
                                    ErrorCode::InternalError,
                                    "Failed to persist updated passkey counter.",
                                )
                            })?;
                        if !swapped {
                            return Err(ApiError::new(
                                ErrorCode::AuthenticationFailed,
                                "Passkey state changed concurrently; please retry sign-in.",
                            ));
                        }
                    }
                    break;
                }
            }
        }
        if !matched_cred {
            return Err(ApiError::new(
                ErrorCode::AuthenticationFailed,
                "Passkey credential no longer registered.",
            ));
        }

        // Session rotation: fail closed if revoking the previous session fails
        if let Some(old) = old_session_token {
            self.revoke_session(old).await?;
        }

        let user = self
            .repo
            .get_user_by_id(pending.user_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "User lookup failed."))?
            .ok_or_else(|| ApiError::new(ErrorCode::AuthenticationFailed, "Account not found."))?;

        self.issue_session(user.id, user.handle, user.display_name)
            .await
    }

    pub(crate) async fn issue_session(
        &self,
        user_id: Uuid,
        handle: String,
        display_name: String,
    ) -> Result<AccountSessionResult, ApiError> {
        let session_token = generate_token();
        let csrf_token = generate_token();
        let data = AccountSessionData {
            user_id,
            handle: handle.clone(),
            csrf_token: csrf_token.clone(),
        };
        let encoded = serde_json::to_string(&data)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Session encode failed."))?;
        self.ephemeral
            .set_ex(
                &session_store_key("acct", &session_token),
                &encoded,
                ACCOUNT_SESSION_TTL_SECS,
            )
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?;

        Ok(AccountSessionResult {
            session_token,
            csrf_token,
            user_id,
            handle,
            display_name,
        })
    }

    pub async fn validate_session(
        &self,
        session_token: &str,
        require_csrf: Option<&str>,
    ) -> Result<AccountSessionData, ApiError> {
        let Some(raw) = self
            .ephemeral
            .get(&session_store_key("acct", session_token))
            .await
            .map_err(|_| {
                ApiError::new(ErrorCode::ServiceUnavailable, "Session store unavailable.")
            })?
        else {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Account session expired or invalid.",
            ));
        };
        let data: AccountSessionData = serde_json::from_str(&raw)
            .map_err(|_| ApiError::new(ErrorCode::Unauthorized, "Malformed account session."))?;

        if let Some(csrf) = require_csrf {
            if !bool::from(data.csrf_token.as_bytes().ct_eq(csrf.as_bytes())) {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "CSRF token validation failed.",
                ));
            }
        }
        // Verify account still exists so deleting an account immediately invalidates ALL sessions!
        let exists = self
            .repo
            .get_user_by_id(data.user_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Account lookup failed."))?
            .is_some();
        if !exists {
            let _ = self
                .ephemeral
                .del(&session_store_key("acct", session_token))
                .await;
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "Account no longer exists.",
            ));
        }
        Ok(data)
    }

    pub async fn revoke_session(&self, session_token: &str) -> Result<(), ApiError> {
        self.ephemeral
            .del(&session_store_key("acct", session_token))
            .await
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "Session store unavailable; session could not be revoked.",
                )
            })
    }

    pub async fn get_me(&self, sess: &AccountSessionData) -> Result<AccountMeResponse, ApiError> {
        let user = self
            .repo
            .get_user_by_id(sess.user_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Account lookup failed."))?
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "Account no longer exists."))?;
        let passkeys = self
            .repo
            .list_passkeys(user.id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Account lookup failed."))?;

        Ok(AccountMeResponse {
            user_id: user.id,
            handle: user.handle,
            display_name: user.display_name,
            csrf_token: sess.csrf_token.clone(),
            passkey_count: passkeys.len(),
            max_link_lifetime_days: iced_links::service::REGISTERED_MAX_LIFETIME_DAYS,
        })
    }

    pub async fn delete_account(&self, user_id: Uuid, session_token: &str) -> Result<(), ApiError> {
        self.revoke_session(session_token).await?;
        self.repo
            .delete_user(user_id)
            .await
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "Account deletion failed."))?;
        Ok(())
    }
}

fn sanitize_handle(raw: &str) -> Result<String, ApiError> {
    let h = raw.trim().to_ascii_lowercase();
    if h.len() < 3 || h.len() > 32 {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "Handle must be between 3 and 32 characters.",
        ));
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(ApiError::new(
            ErrorCode::BadRequest,
            "Handle may only contain lowercase letters, numbers, underscores, and hyphens.",
        ));
    }
    Ok(h)
}
