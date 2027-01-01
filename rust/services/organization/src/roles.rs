use uuid::Uuid;

use crate::application::{OrganizationApplication, OrganizationApplicationError};
use crate::domain::{Member, Permission, Role};

impl OrganizationApplication {
    pub async fn get_role(
        &self,
        organization_id: Uuid,
        role_id: Uuid,
    ) -> Result<Option<Role>, OrganizationApplicationError> {
        Ok(self
            .store
            .role_by_id(role_id)
            .await?
            .filter(|role| role.organization_id == organization_id))
    }

    pub async fn list_roles(
        &self,
        organization_id: Uuid,
    ) -> Result<Vec<Role>, OrganizationApplicationError> {
        Ok(self.store.roles_by_organization(organization_id).await?)
    }

    pub async fn list_permissions(&self) -> Result<Vec<Permission>, OrganizationApplicationError> {
        Ok(self.store.list_permissions().await?)
    }

    pub async fn count_members_with_role(
        &self,
        organization_id: Uuid,
        role_id: Uuid,
    ) -> Result<usize, OrganizationApplicationError> {
        if self.native_directory(organization_id).is_some() {
            return Ok(self
                .members_with_role(organization_id, role_id)
                .await?
                .len());
        }
        self.get_role(organization_id, role_id)
            .await?
            .ok_or(OrganizationApplicationError::RoleNotFound(role_id))?;
        Ok(self.store.member_ids_with_role(role_id).await?.len())
    }

    pub async fn members_with_role(
        &self,
        organization_id: Uuid,
        role_id: Uuid,
    ) -> Result<Vec<Member>, OrganizationApplicationError> {
        self.get_role(organization_id, role_id)
            .await?
            .ok_or(OrganizationApplicationError::RoleNotFound(role_id))?;
        let member_ids = self.store.member_ids_with_role(role_id).await?;
        let mut members = Vec::with_capacity(member_ids.len());
        for member_id in member_ids {
            if let Some(member) = self.get_member(organization_id, member_id).await? {
                if member.roles.iter().any(|role| role.id == role_id) {
                    members.push(member);
                }
            }
        }
        Ok(members)
    }
}
