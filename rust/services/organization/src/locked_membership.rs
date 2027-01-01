use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    authorize_forwarded_principal, postgres::PostgresOrganizationStore, ForwardedPrincipal, Member,
    OrganizationApplication, OrganizationApplicationError as AppError,
    OrganizationAuthorizationContext,
};

pub(crate) enum Error {
    MemberRead,
    RoleLock(sqlx::Error),
}

/// Lock the member, role and permission rows used by an organization write.
/// Reload after any lock wait so the decision uses the current membership.
pub(crate) async fn load(
    store: &PostgresOrganizationStore,
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    organization_id: Uuid,
) -> Result<Option<Member>, Error> {
    let Some(member) = store
        .member_by_user_and_organization_for_update_in_transaction(tx, user_id, organization_id)
        .await
        .map_err(|_| Error::MemberRead)?
    else {
        return Ok(None);
    };
    sqlx::query(
        "SELECT r.id FROM organization_service.member_roles mr
         JOIN organization_service.roles r ON r.id=mr.role_id
         WHERE mr.member_id=$1 AND r.organization_id=$2 ORDER BY r.id FOR SHARE OF mr,r",
    )
    .bind(member.id)
    .bind(organization_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(Error::RoleLock)?;
    sqlx::query(
        "SELECT p.id FROM organization_service.member_roles mr
         JOIN organization_service.roles r ON r.id=mr.role_id
         JOIN organization_service.role_permissions rp ON rp.role_id=r.id
         JOIN organization_service.permissions p ON p.id=rp.permission_id
         WHERE mr.member_id=$1 AND r.organization_id=$2 ORDER BY p.id FOR SHARE OF rp,p",
    )
    .bind(member.id)
    .bind(organization_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(Error::RoleLock)?;
    let member = store
        .member_by_user_and_organization_for_update_in_transaction(tx, user_id, organization_id)
        .await
        .map_err(|_| Error::MemberRead)?;
    Ok(member.filter(|member| {
        member
            .roles
            .iter()
            .all(|role| role.organization_id == organization_id)
    }))
}

/// One human operation. Read the native directory before acquiring a
/// transaction, then restrict each locked local check to that observation.
pub(crate) struct Actor<'a> {
    pub(crate) organization_id: Uuid,
    pub(crate) principal: &'a ForwardedPrincipal,
    pub(crate) projected: Option<Member>,
    user_id: &'a str,
}

impl<'a> Actor<'a> {
    pub(crate) async fn observe(
        app: &OrganizationApplication,
        organization_id: Uuid,
        principal: &'a ForwardedPrincipal,
        permission: &str,
    ) -> Result<Self, AppError> {
        let ForwardedPrincipal::User { user_id } = principal else {
            return Err(AppError::ActionNotAuthorized);
        };
        if user_id.is_empty() || organization_id.is_nil() {
            return Err(AppError::ActionNotAuthorized);
        }
        let projected = if app.native_directory(organization_id).is_some() {
            let current = app
                .get_membership(user_id, organization_id)
                .await?
                .ok_or(AppError::ActionNotAuthorized)?;
            authorize_forwarded_principal(
                organization_id,
                principal,
                permission,
                false,
                Some(&current),
            )
            .map_err(|_| AppError::ActionNotAuthorized)?;
            Some(current)
        } else {
            None
        };
        Ok(Self {
            organization_id,
            principal,
            projected,
            user_id,
        })
    }

    pub(crate) async fn authorize(
        &self,
        store: &PostgresOrganizationStore,
        tx: &mut Transaction<'_, Postgres>,
        owner: &str,
        permission: &str,
    ) -> Result<OrganizationAuthorizationContext, AppError> {
        let mut member = load(store, tx, self.user_id, self.organization_id)
            .await
            .map_err(|_| AppError::DirectoryUnavailable)?
            .ok_or(AppError::ActionNotAuthorized)?;
        if let Some(current) = &self.projected {
            if member.id != current.id || (current.is_owner() && owner != self.user_id) {
                return Err(AppError::ActionNotAuthorized);
            }
            member.roles.retain(|role| current.roles.contains(role));
        }
        authorize_forwarded_principal(
            self.organization_id,
            self.principal,
            permission,
            false,
            Some(&member),
        )
        .map_err(|_| AppError::ActionNotAuthorized)
    }
}
