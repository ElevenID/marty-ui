use std::sync::Arc;

use async_trait::async_trait;
use mmf_messaging::{
    DeliveryGuarantee, EventKind, Message, MessageMetadata, MessagePriority, MessageStatus,
    MessageTransport, MessagingPattern,
};
use mmf_platform::GrpcChannelFactory;
use tonic::{metadata::AsciiMetadataValue, transport::Channel, Code, Request};

use crate::{
    flow_proto::{
        flow_service_client::FlowServiceClient, BoundOidcAuthenticationResponse,
        CompleteBoundExternalOidcAuthenticationRequest, ConsumeBoundOidcAuthenticationRequest,
        StartBoundExternalOidcAuthenticationRequest, StartBoundVerificationRequest,
        ValidateBoundOidcAuthenticationRequest,
    },
    organization_proto::{
        organization_service_client::OrganizationServiceClient, GetMemberRequest,
        ResolveExternalOidcPrincipalRequest,
    },
    AuthEvent, AuthEventPublisher, CredentialVerificationFlow, CredentialVerificationStarter,
    ExternalOidcAdmission, ExternalOidcAttempt, ExternalOidcEvidence, ManagedAuthenticationContext,
    ManagedCredentialFlowBinding, ManagedCredentialPrincipalResolver, ManagedOidcAuthentication,
    ManagedOidcAuthenticationConsumer, OidcUserInfo, PortError, StartCredentialVerification,
};

const AUTH_EVENT_TOPIC: &str = "auth.events";
const SERVICE_TOKEN_HEADER: &str = "x-service-token";

#[derive(Clone)]
pub struct AuthGrpcChannelFactories {
    pub flow: GrpcChannelFactory,
    pub organization: GrpcChannelFactory,
    pub service_token: String,
}

impl AuthGrpcChannelFactories {
    pub fn connect_lazy(&self) -> Result<AuthGrpcClients, PortError> {
        Ok(AuthGrpcClients::new(
            self.flow
                .connect_lazy()
                .map_err(|error| transport_error("flow_grpc_unavailable", error))?,
            self.organization
                .connect_lazy()
                .map_err(|error| transport_error("organization_grpc_unavailable", error))?,
            self.service_token.clone(),
        ))
    }

    pub async fn connect(&self) -> Result<AuthGrpcClients, PortError> {
        let (flow, organization) =
            tokio::try_join!(self.flow.connect(), self.organization.connect())
                .map_err(|error| transport_error("auth_grpc_unavailable", error))?;
        Ok(AuthGrpcClients::new(
            flow,
            organization,
            self.service_token.clone(),
        ))
    }
}

#[derive(Clone)]
pub struct AuthGrpcClients {
    pub flow: FlowServiceClient<Channel>,
    pub organization: OrganizationServiceClient<Channel>,
    service_token: String,
}

impl AuthGrpcClients {
    #[must_use]
    pub fn new(flow: Channel, organization: Channel, service_token: impl Into<String>) -> Self {
        Self {
            flow: FlowServiceClient::new(flow),
            organization: OrganizationServiceClient::new(organization),
            service_token: service_token.into(),
        }
    }

    #[must_use]
    pub fn credential_verification(&self) -> GrpcCredentialVerificationStarter {
        GrpcCredentialVerificationStarter::new(self.flow.clone(), self.service_token.clone())
    }

    #[must_use]
    pub fn managed_credential_principals(&self) -> GrpcManagedCredentialPrincipals {
        GrpcManagedCredentialPrincipals {
            client: self.organization.clone(),
            service_token: self.service_token.clone(),
        }
    }

    #[must_use]
    pub fn managed_oidc_authentication(&self) -> GrpcManagedOidcAuthentication {
        GrpcManagedOidcAuthentication {
            client: self.flow.clone(),
            service_token: self.service_token.clone(),
            provider_registration: None,
            assurance_evidence: None,
        }
    }
}

#[derive(Clone)]
pub struct GrpcCredentialVerificationStarter {
    client: FlowServiceClient<Channel>,
    service_token: String,
}

impl GrpcCredentialVerificationStarter {
    #[must_use]
    pub fn new(client: FlowServiceClient<Channel>, service_token: impl Into<String>) -> Self {
        Self {
            client,
            service_token: service_token.into(),
        }
    }
}

#[async_trait]
impl CredentialVerificationStarter for GrpcCredentialVerificationStarter {
    async fn start(
        &self,
        request: &StartCredentialVerification,
    ) -> Result<CredentialVerificationFlow, PortError> {
        let mut client = self.client.clone();
        let response = client
            .start_bound_verification(service_request(
                credential_verification_request(request),
                &self.service_token,
            )?)
            .await
            .map_err(|status| {
                PortError::new(
                    "managed_flow_verification_start_failed",
                    format!("Flow StartBoundVerification failed with {}", status.code()),
                )
            })?
            .into_inner();
        managed_credential_verification_flow(
            response,
            &request.organization_id,
            &request.application_id,
        )
    }
}

#[must_use]
pub fn credential_verification_request(
    request: &StartCredentialVerification,
) -> StartBoundVerificationRequest {
    StartBoundVerificationRequest {
        organization_id: request.organization_id.clone(),
        application_id: request.application_id.clone(),
        callback_url: request.callback_url.clone(),
        external_reference: request.external_reference.clone(),
    }
}

pub fn managed_credential_verification_flow(
    response: crate::flow_proto::BoundVerificationResponse,
    organization_id: &str,
    application_id: &str,
) -> Result<CredentialVerificationFlow, PortError> {
    let verification = response.verification.ok_or_else(|| {
        PortError::new(
            "managed_flow_verification_response_invalid",
            "Bound verification response is missing its verification instance",
        )
    })?;
    let binding = ManagedCredentialFlowBinding {
        organization_id: response.organization_id,
        application_id: response.application_id,
        flow_definition_id: response.flow_definition_id,
        flow_definition_version: response.flow_definition_version,
        presentation_policy_id: verification.presentation_policy_id.clone(),
        policy_configuration_digest: response.policy_configuration_digest,
        binding_revision: response.binding_revision,
        require_active_membership: response.require_active_membership,
    };
    binding.validate(organization_id, application_id)?;
    if verification.flow_definition_id != binding.flow_definition_id
        || verification.instance_id.trim().is_empty()
        || (verification.request_uri.trim().is_empty()
            && verification.qr_code_data.trim().is_empty())
    {
        return Err(PortError::new(
            "managed_flow_verification_response_invalid",
            "Bound verification returned a mismatched or incomplete verification instance",
        ));
    }
    Ok(CredentialVerificationFlow {
        instance_id: verification.instance_id,
        request_uri: verification.request_uri,
        qr_code_data: verification.qr_code_data,
        managed_binding: binding,
    })
}

#[derive(Clone)]
pub struct GrpcManagedCredentialPrincipals {
    client: OrganizationServiceClient<Channel>,
    service_token: String,
}

#[async_trait]
impl ManagedCredentialPrincipalResolver for GrpcManagedCredentialPrincipals {
    async fn resolve_external_subject(
        &self,
        organization_id: &str,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<String>, PortError> {
        let response = self
            .client
            .clone()
            .resolve_external_oidc_principal(service_request(
                ResolveExternalOidcPrincipalRequest {
                    organization_id: organization_id.into(),
                    issuer: issuer.into(),
                    subject: subject.into(),
                },
                &self.service_token,
            )?)
            .await;
        let link = match response {
            Ok(response) => response.into_inner(),
            Err(status) if status.code() == Code::NotFound => return Ok(None),
            Err(status) => {
                return Err(PortError::new(
                    "external_identity_link_unavailable",
                    format!("Organization identity lookup failed: {}", status.code()),
                ));
            }
        };
        if link.organization_id != organization_id
            || link.principal_id.is_empty()
            || link.principal_id.len() > 255
            || !link
                .principal_id
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || link.principal_id.starts_with("api_key:")
        {
            return Err(PortError::new(
                "external_identity_link_invalid",
                "Organization returned a mismatched identity link",
            ));
        }
        Ok(Some(link.principal_id))
    }

    async fn resolve_existing_principal(
        &self,
        organization_id: &str,
        subject: &str,
    ) -> Result<Option<OidcUserInfo>, PortError> {
        if organization_id.is_empty() || subject.is_empty() {
            return Ok(None);
        }
        let mut client = self.client.clone();
        let member = match client
            .get_member(service_request(
                GetMemberRequest {
                    organization_id: organization_id.into(),
                    user_id: subject.into(),
                },
                &self.service_token,
            )?)
            .await
        {
            Ok(response) => response.into_inner(),
            Err(status) if status.code() == Code::NotFound => return Ok(None),
            Err(status) => {
                return Err(PortError::new(
                    "managed_principal_lookup_failed",
                    format!("Organization GetMember failed with {}", status.code()),
                ))
            }
        };
        Ok(managed_credential_principal(
            member,
            organization_id,
            subject,
        ))
    }
}

/// Convert only an exact, active membership lookup into an existing principal.
/// No account creation, email search or credential-supplied authority is involved.
#[must_use]
pub fn managed_credential_principal(
    member: crate::organization_proto::MemberResponse,
    organization_id: &str,
    subject: &str,
) -> Option<OidcUserInfo> {
    if member.organization_id != organization_id
        || member.user_id != subject
        || !member.status.eq_ignore_ascii_case("active")
        || member.email.trim().is_empty()
    {
        return None;
    }
    Some(OidcUserInfo {
        sub: member.user_id,
        email: member.email,
        email_verified: false,
        name: None,
        given_name: None,
        family_name: None,
        preferred_username: None,
        picture: None,
        locale: None,
        organization_id: Some(member.organization_id),
        organization_name: None,
        organization: None,
        roles: member.roles.into_iter().map(|role| role.name).collect(),
    })
}

#[derive(Clone)]
pub struct GrpcManagedOidcAuthentication {
    client: FlowServiceClient<Channel>,
    service_token: String,
    provider_registration: Option<marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference>,
    assurance_evidence: Option<marty_service_contracts::oidc_assurance::OidcRelyingPartyAssuranceEvidence>,
}

#[async_trait]
impl ManagedOidcAuthenticationConsumer for GrpcManagedOidcAuthentication {
    fn with_assurance_evidence(
        &self,
        evidence: &marty_service_contracts::oidc_assurance::OidcRelyingPartyAssuranceEvidence,
    ) -> Result<Arc<dyn ManagedOidcAuthenticationConsumer>, PortError> {
        if self.provider_registration.is_none() {
            return Err(PortError::new("oidc_assurance_unavailable", "Assurance requires an exact registered provider"));
        }
        let mut selected = self.clone();
        selected.assurance_evidence = Some(evidence.clone());
        Ok(Arc::new(selected))
    }

    fn for_provider_registration(
        &self,
        reference: &marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference,
    ) -> Result<Arc<dyn ManagedOidcAuthenticationConsumer>, PortError> {
        reference.validate().map_err(|message| PortError::new("oidc_provider_registration_invalid", message))?;
        let mut selected = self.clone();
        selected.provider_registration = Some(reference.clone());
        selected.assurance_evidence = None;
        Ok(Arc::new(selected))
    }

    async fn resolve_provider(
        &self,
        context: &ManagedAuthenticationContext,
    ) -> Result<crate::ManagedOidcProviderSelection, PortError> {
        let response = self.client.clone().resolve_bound_oidc_provider(service_request(
            crate::flow_proto::ResolveBoundOidcProviderRequest {
                organization_id: context.organization_id.clone(), application_id: context.application_id.clone(),
            }, &self.service_token,
        )?).await.map_err(managed_oidc_status)?.into_inner();
        let invalid = || PortError::new("oidc_provider_registration_invalid", "Flow provider selection does not match the trusted application scope");
        let reference = response.provider_registration.ok_or_else(invalid)?;
        let provider_registration = marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference {
            id: reference.id, revision: reference.revision, configuration_digest: reference.configuration_digest,
        };
        if response.organization_id != context.organization_id || response.application_id != context.application_id
            || response.binding_revision == 0 || response.client_id.is_empty() || provider_registration.validate().is_err()
        { return Err(invalid()); }
        Ok(crate::ManagedOidcProviderSelection {
            provider_registration, organization_id: response.organization_id, application_id: response.application_id,
            client_id: response.client_id, external_issuer: (!response.external_issuer.is_empty()).then_some(response.external_issuer),
            binding_revision: response.binding_revision,
            assurance: response.assurance.map(|assurance| marty_service_contracts::oidc_assurance::OidcRelyingPartyAssurance {
                schema_version: assurance.schema_version, fresh_authentication: assurance.fresh_authentication,
                native_password_totp: assurance.native_password_totp, maximum_clock_skew_seconds: assurance.maximum_clock_skew_seconds,
            }),
        })
    }

    async fn admit_external(
        &self,
        attempt: &ExternalOidcAttempt<'_>,
    ) -> Result<ExternalOidcAdmission, PortError> {
        let response = self
            .client
            .clone()
            .start_bound_external_oidc_authentication(registered_service_request(
                StartBoundExternalOidcAuthenticationRequest {
                    organization_id: attempt.context.organization_id.clone(),
                    application_id: attempt.context.application_id.clone(),
                    client_id: attempt.context.client_id.clone(),
                    issuer: attempt.issuer.into(),
                    authentication_session_id: attempt.state.into(),
                    nonce: attempt.nonce.into(),
                },
                &self.service_token,
                self.provider_registration.as_ref(),
            )?)
            .await
            .map_err(managed_oidc_status)?
            .into_inner();
        Ok(ExternalOidcAdmission {
            issuer: attempt.issuer.into(),
            flow: managed_oidc_response(response, attempt.context)?,
        })
    }

    async fn complete_external(
        &self,
        attempt: &ExternalOidcAttempt<'_>,
        admission: &ExternalOidcAdmission,
        evidence: &ExternalOidcEvidence<'_>,
    ) -> Result<ManagedOidcAuthentication, PortError> {
        admission.flow.validate(attempt.context)?;
        if admission.issuer != attempt.issuer {
            return Err(PortError::new(
                "managed_authentication_result_invalid",
                "External OIDC issuer changed during authentication",
            ));
        }
        let response = self
            .client
            .clone()
            .complete_bound_external_oidc_authentication(registered_service_request(
                CompleteBoundExternalOidcAuthenticationRequest {
                    instance_id: admission.flow.instance_id.clone(),
                    organization_id: attempt.context.organization_id.clone(),
                    application_id: attempt.context.application_id.clone(),
                    client_id: attempt.context.client_id.clone(),
                    issuer: attempt.issuer.into(),
                    authentication_session_id: attempt.state.into(),
                    nonce: attempt.nonce.into(),
                    external_subject: evidence.external_subject.into(),
                    principal_id: evidence.principal_id.into(),
                    assurance_evidence: self.assurance_evidence.as_ref().map(proto_assurance_evidence),
                },
                &self.service_token,
                self.provider_registration.as_ref(),
            )?)
            .await
            .map_err(managed_oidc_status)?
            .into_inner();
        let completed = managed_oidc_response(response, attempt.context)?;
        if completed != admission.flow {
            return Err(PortError::new(
                "managed_authentication_result_invalid",
                "Completed Flow differs from the original external admission",
            ));
        }
        Ok(completed)
    }

    async fn validate_binding(
        &self,
        context: &ManagedAuthenticationContext,
        external_issuer: Option<&str>,
        authentication: &ManagedOidcAuthentication,
    ) -> Result<bool, PortError> {
        authentication.validate(context)?;
        let response = self
            .client
            .clone()
            .validate_bound_oidc_authentication(registered_service_request(
                ValidateBoundOidcAuthenticationRequest {
                    authentication: Some(BoundOidcAuthenticationResponse {
                        instance_id: authentication.instance_id.clone(),
                        flow_definition_id: authentication.flow_definition_id.clone(),
                        flow_definition_version: authentication.flow_definition_version,
                        binding_revision: authentication.binding_revision,
                        organization_id: authentication.organization_id.clone(),
                        application_id: authentication.application_id.clone(),
                    }),
                    client_id: context.client_id.clone(),
                    external_issuer: external_issuer.unwrap_or_default().into(),
                },
                &self.service_token,
                self.provider_registration.as_ref(),
            )?)
            .await
            .map_err(managed_oidc_status)?
            .into_inner();
        Ok(response.current)
    }

    async fn consume(
        &self,
        context: &ManagedAuthenticationContext,
        nonce: &str,
        subject: &str,
    ) -> Result<ManagedOidcAuthentication, PortError> {
        let response = self
            .client
            .clone()
            .consume_bound_oidc_authentication(registered_service_request(
                ConsumeBoundOidcAuthenticationRequest {
                    organization_id: context.organization_id.clone(),
                    application_id: context.application_id.clone(),
                    client_id: context.client_id.clone(),
                    nonce: nonce.into(),
                    subject: subject.into(),
                    assurance_evidence: self.assurance_evidence.as_ref().map(proto_assurance_evidence),
                },
                &self.service_token,
                self.provider_registration.as_ref(),
            )?)
            .await
            .map_err(managed_oidc_status)?
            .into_inner();
        managed_oidc_response(response, context)
    }
}

fn managed_oidc_status(status: tonic::Status) -> PortError {
    PortError::new(
        "managed_authentication_required",
        format!("Managed OIDC Flow request failed: {}", status.code()),
    )
}

fn managed_oidc_response(
    response: BoundOidcAuthenticationResponse,
    context: &ManagedAuthenticationContext,
) -> Result<ManagedOidcAuthentication, PortError> {
    let result = ManagedOidcAuthentication {
        instance_id: response.instance_id,
        flow_definition_id: response.flow_definition_id,
        flow_definition_version: response.flow_definition_version,
        binding_revision: response.binding_revision,
        organization_id: response.organization_id,
        application_id: response.application_id,
    };
    result.validate(context)?;
    Ok(result)
}

#[derive(Clone)]
pub struct MmfAuthEventPublisher {
    transport: Arc<dyn MessageTransport>,
}

impl MmfAuthEventPublisher {
    #[must_use]
    pub fn new(transport: Arc<dyn MessageTransport>) -> Self {
        Self { transport }
    }
}

#[async_trait]
impl AuthEventPublisher for MmfAuthEventPublisher {
    async fn publish(&self, event: &AuthEvent) -> Result<(), PortError> {
        self.transport
            .publish(auth_event_message(event)?)
            .await
            .map_err(|error| transport_error("auth_event_publish_failed", error))
    }
}

pub fn auth_event_message(event: &AuthEvent) -> Result<Message, PortError> {
    let now = time::OffsetDateTime::now_utc();
    let (message_type, aggregate_id, tenant_id) = match event {
        AuthEvent::UserAuthenticated {
            user_id,
            organization_id,
            ..
        } => ("user_authenticated", user_id, organization_id.clone()),
        AuthEvent::SessionCreated {
            session_id,
            organization_id,
            ..
        } => ("session_created", session_id, organization_id.clone()),
        AuthEvent::UserLoggedOut {
            user_id,
            organization_id,
            ..
        } => ("logout", user_id, organization_id.clone()),
        AuthEvent::SessionRevoked {
            user_id,
            organization_id,
            ..
        } => ("session_revoked", user_id, organization_id.clone()),
    };
    if aggregate_id.trim().is_empty() {
        return Err(PortError::new(
            "auth_event_invalid",
            "Auth events require a non-empty aggregate ID",
        ));
    }
    let created_at_ms =
        u64::try_from(marty_service_contracts::utc_timestamp::unix_millis(now)).unwrap_or_default();
    let mut metadata = MessageMetadata::new(created_at_ms);
    metadata.tenant_id = tenant_id;
    metadata.source_service = Some("auth".into());
    metadata.partition_key = Some(aggregate_id.clone());
    metadata.ordering_key = Some(aggregate_id.clone());
    metadata.deduplication_key = Some(metadata.message_id.clone());
    Ok(Message {
        metadata,
        kind: EventKind::Domain,
        message_type: message_type.into(),
        pattern: MessagingPattern::PublishSubscribe,
        delivery_guarantee: DeliveryGuarantee::AtLeastOnce,
        priority: MessagePriority::Normal,
        status: MessageStatus::Pending,
        topic: AUTH_EVENT_TOPIC.into(),
        routing_key: message_type.into(),
        reply_to: None,
        payload: serde_json::to_value(event)
            .map_err(|error| transport_error("auth_event_invalid", error))?,
        retry_count: 0,
        max_retries: 3,
    })
}

fn transport_error(code: &str, error: impl std::fmt::Display) -> PortError {
    PortError::new(code, error.to_string())
}

fn proto_assurance_evidence(evidence: &marty_service_contracts::oidc_assurance::OidcRelyingPartyAssuranceEvidence) -> crate::flow_proto::OidcRelyingPartyAssuranceEvidence {
    crate::flow_proto::OidcRelyingPartyAssuranceEvidence {
        schema_version: evidence.schema_version, issuer: evidence.issuer.clone(), subject: evidence.subject.clone(),
        nonce_digest: evidence.nonce_digest.clone(), authentication_started_at: evidence.authentication_started_at,
        authentication_verified_at: evidence.authentication_verified_at, authenticated_at: evidence.authenticated_at,
        native_password_totp: evidence.native_password_totp.as_ref().map(|native| crate::flow_proto::OidcNativePasswordTotpEvidence {
            provider_session_id: native.provider_session_id.clone(), password_authenticated_at: native.password_authenticated_at,
            factor_authenticated_at: native.factor_authenticated_at,
        }),
    }
}

fn registered_service_request<T>(
    body: T,
    service_token: &str,
    reference: Option<&marty_service_contracts::oidc_provider_registry::OidcProviderRegistrationReference>,
) -> Result<Request<T>, PortError> {
    use marty_service_contracts::oidc_provider_registry::{PROVIDER_ID_METADATA, PROVIDER_REVISION_METADATA, PROVIDER_DIGEST_METADATA};
    let mut request = service_request(body, service_token)?;
    if let Some(reference) = reference {
        reference.validate().map_err(|message| PortError::new("oidc_provider_registration_invalid", message))?;
        for (name, value) in [
            (PROVIDER_ID_METADATA, reference.id.clone()),
            (PROVIDER_REVISION_METADATA, reference.revision.to_string()),
            (PROVIDER_DIGEST_METADATA, reference.configuration_digest.clone()),
        ] {
            request.metadata_mut().insert(name, AsciiMetadataValue::try_from(value.as_str())
                .map_err(|_| PortError::new("oidc_provider_registration_invalid", "Provider registration metadata is invalid"))?);
        }
    }
    Ok(request)
}

fn service_request<T>(body: T, service_token: &str) -> Result<Request<T>, PortError> {
    let mut token = AsciiMetadataValue::try_from(service_token).map_err(|_| {
        PortError::new(
            "grpc_service_token_invalid",
            "GRPC_SERVICE_TOKEN is not valid gRPC metadata",
        )
    })?;
    token.set_sensitive(true);
    let mut request = Request::new(body);
    request.metadata_mut().insert(SERVICE_TOKEN_HEADER, token);
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::{service_request, SERVICE_TOKEN_HEADER};

    #[test]
    fn service_requests_attach_the_configured_workload_token() {
        let request = service_request((), &"g".repeat(32)).expect("service request");

        assert_eq!(
            request
                .metadata()
                .get(SERVICE_TOKEN_HEADER)
                .expect("service token"),
            "g".repeat(32).as_str()
        );
        assert!(request
            .metadata()
            .get(SERVICE_TOKEN_HEADER)
            .expect("service token")
            .is_sensitive());
    }

    #[test]
    fn service_requests_reject_non_ascii_tokens() {
        let invalid_token = format!("{}\n{}", "g".repeat(16), "g".repeat(16));
        let error = service_request((), &invalid_token).expect_err("invalid token");

        assert_eq!(error.code, "grpc_service_token_invalid");
    }
}
