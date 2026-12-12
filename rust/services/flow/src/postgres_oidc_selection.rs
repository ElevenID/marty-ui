//! A single lock order for base authentication, provider credentials and RP
//! composition dependencies: sorted definitions, then sorted applications.

use super::*;
use crate::authentication_composition::{
    validate_composition_definition, AuthenticationCompositionPlan,
};
use crate::{ApplicationFlowBinding, ApplicationFlowBindingError, VerificationDefinitionBinding};

pub(super) struct LockedOidcSelection {
    pub binding: ApplicationFlowBinding,
    pub composition_definition: Option<FlowDefinitionRecord>,
    pub composition_plan: Option<AuthenticationCompositionPlan>,
    pub composition_credential: Option<ApplicationFlowBinding>,
    pub credential_method: Option<ApplicationFlowBinding>,
}

pub(super) async fn selected_binding(
    connection: &mut sqlx::PgConnection,
    organization: &str,
    application: &str,
) -> Result<ApplicationFlowBinding, ApplicationFlowBindingError> {
    sqlx::query("SELECT * FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2")
        .bind(organization).bind(application).fetch_optional(connection).await.map_err(storage)?
        .map(|row| super::application_binding::binding_from_row(&row)).transpose()?
        .ok_or(ApplicationFlowBindingError::Unavailable)
}

pub(super) async fn locked_selection(
    connection: &mut sqlx::PgConnection,
    organization: &str,
    application: &str,
) -> Result<LockedOidcSelection, ApplicationFlowBindingError> {
    let binding = selected_binding(connection, organization, application).await?;
    if binding.oidc.is_none() {
        return Err(ApplicationFlowBindingError::Unavailable);
    }
    lock_selection(connection, binding, false).await
}

pub(super) async fn lock_binding_write(
    connection: &mut sqlx::PgConnection,
    binding: &ApplicationFlowBinding,
) -> Result<(), ApplicationFlowBindingError> {
    lock_selection(connection, binding.clone(), true)
        .await
        .map(|_| ())
}

async fn lock_selection(
    connection: &mut sqlx::PgConnection,
    binding: ApplicationFlowBinding,
    writing: bool,
) -> Result<LockedOidcSelection, ApplicationFlowBindingError> {
    let organization = &binding.organization_id;
    let application = &binding.application_id;
    let composition_definition = binding.composition_definition_snapshot.clone();
    let composition_plan = match (
        binding
            .oidc
            .as_ref()
            .and_then(|oidc| oidc.composition.as_ref()),
        composition_definition.as_ref(),
    ) {
        (Some(reference), Some(definition)) => Some(validate_composition_definition(
            &reference.selected(organization),
            definition,
        )?),
        (None, None) => None,
        _ => return Err(ApplicationFlowBindingError::Changed),
    };
    let composition_credential = match composition_plan
        .as_ref()
        .and_then(|plan| plan.credential.as_ref())
    {
        Some(requirement) => {
            Some(selected_binding(connection, organization, &requirement.application_id).await?)
        }
        None => None,
    };
    let credential_method = match binding
        .oidc
        .as_ref()
        .and_then(|oidc| oidc.credential_method.as_ref())
    {
        Some(requirement) => {
            Some(selected_binding(connection, organization, &requirement.application_id).await?)
        }
        None => None,
    };
    let mut definitions = vec![binding.definition_snapshot.clone()];
    if let Some(definition) = &composition_definition {
        definitions.push(definition.clone());
    }
    for child in [&composition_credential, &credential_method]
        .into_iter()
        .flatten()
    {
        definitions.push(child.definition_snapshot.clone());
    }
    definitions.sort_by(|left, right| left.id.cmp(&right.id));
    for snapshot in definitions {
        let reference = VerificationDefinitionBinding {
            organization_id: organization.clone(),
            definition_id: snapshot.id.clone(),
            version: snapshot.version,
        };
        if super::application_binding::locked_definition(connection, &reference)
            .await?
            .as_ref()
            != Some(&snapshot)
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
    }
    let mut applications = vec![binding.clone()];
    for child in [&composition_credential, &credential_method]
        .into_iter()
        .flatten()
    {
        applications.push(child.clone());
    }
    applications.sort_by(|left, right| left.application_id.cmp(&right.application_id));
    for expected in applications {
        if writing && expected.application_id == *application {
            // Take the writer lock at its sorted position, including updates to
            // a previously native binding. The existing CAS still owns revision.
            sqlx::query("SELECT application_id FROM flow_service.application_flow_bindings WHERE organization_id=$1 AND application_id=$2 FOR UPDATE")
                .bind(organization).bind(application).fetch_optional(&mut *connection).await.map_err(storage)?;
        } else if super::application_binding::locked_binding(
            connection,
            organization,
            &expected.application_id,
        )
        .await?
        .as_ref()
            != Some(&expected)
        {
            return Err(ApplicationFlowBindingError::Changed);
        }
    }
    binding.validate_selection(organization, application, &binding.definition_snapshot)?;
    if let (Some(requirement), Some(child)) = (
        composition_plan
            .as_ref()
            .and_then(|plan| plan.credential.as_ref()),
        &composition_credential,
    ) {
        crate::authentication_credential::validate_selection(
            organization,
            application,
            requirement,
            child,
            &child.definition_snapshot,
        )?;
    }
    if let (Some(requirement), Some(child)) = (
        binding
            .oidc
            .as_ref()
            .and_then(|oidc| oidc.credential_method.as_ref()),
        &credential_method,
    ) {
        crate::authentication_credential::validate_selection(
            organization,
            application,
            requirement,
            child,
            &child.definition_snapshot,
        )?;
    }
    Ok(LockedOidcSelection {
        binding,
        composition_definition,
        composition_plan,
        composition_credential,
        credential_method,
    })
}
