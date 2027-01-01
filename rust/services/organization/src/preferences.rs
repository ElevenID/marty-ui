use uuid::Uuid;

use crate::application::{OrganizationApplication, OrganizationApplicationError};
use crate::domain::{ConsoleContextPreference, ViewMode};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateConsolePreferencePatch {
    pub last_view_mode: Option<ViewMode>,
    pub last_active_organization_id: Option<Option<Uuid>>,
}

impl OrganizationApplication {
    pub async fn get_console_preferences(
        &self,
        user_id: &str,
    ) -> Result<ConsoleContextPreference, OrganizationApplicationError> {
        require_user_id(user_id)?;
        Ok(self
            .store
            .preference_by_user(user_id)
            .await?
            .unwrap_or(ConsoleContextPreference {
                last_view_mode: ViewMode::Applicant,
                last_active_org_id: None,
            }))
    }

    pub async fn update_console_preferences(
        &self,
        user_id: &str,
        patch: UpdateConsolePreferencePatch,
    ) -> Result<ConsoleContextPreference, OrganizationApplicationError> {
        require_user_id(user_id)?;
        Ok(self.store.patch_preference(user_id, patch).await?)
    }
}

fn require_user_id(user_id: &str) -> Result<(), OrganizationApplicationError> {
    if user_id.trim().is_empty() {
        Err(OrganizationApplicationError::InvalidCommand(
            "user_id is required",
        ))
    } else {
        Ok(())
    }
}
