//! Read-only observations of the two retained managed authentication owners.
//! An interrupted setup job need not have a complete project receipt. Inspect
//! only the already admitted owner IDs, without admitting that job, changing
//! the resource census, or creating a replacement session/receipt.

use super::*;

fn mounts_by_destination(mounts: &Value) -> Result<BTreeMap<&str, &Value>> {
    // Docker can return the same mount records in a different order on each inspect.
    let mut by_destination = BTreeMap::new();
    for mount in mounts.as_array().ok_or(REFUSED)? {
        let destination = text(&mount["Destination"])?;
        require(by_destination.insert(destination, mount).is_none())?;
    }
    Ok(by_destination)
}

impl ComposeSession {
    fn managed_auth_owner_snapshot(&self, role: &str) -> Result<Value> {
        require(
            matches!(role, "organization" | "flow")
                && !self.cleanup_only
                && self.generation_transition.is_none()
                && self.runtime_recovery_roles.is_none()
                && self.feature_producer_observation.is_none()
                && crate::installer_oidc_registry::selected(&self.inputs)?,
        )?;
        self.recheck()?;
        let prior = self.inputs.prior.as_ref().ok_or(REFUSED)?;
        let resources = prior.resources.as_ref().ok_or(REFUSED)?;
        let expected = resources.containers.get(role).ok_or(REFUSED)?;
        require(
            prior.command_succeeded
                && prior.observation_validated
                && prior.client_exit_code == Some(0)
                && prior.failure_class.is_none()
                && !expected.setup
                && expected.setup_execution.is_none()
                && expected.service == role
                && digest(&expected.id)
                && self.model["services"][role]["image"] == expected.image
                && self.hashes.get(role) == Some(&expected.config_hash)
                && self.inputs.permits_image(role, &expected.image),
        )?;
        let inspected: Vec<Value> = serde_json::from_str(
            &self
                .docker
                .run_checked_with_timeout(&["inspect", &expected.id], Duration::from_secs(15))?,
        )
        .map_err(|_| REFUSED)?;
        let [container] = inspected.as_slice() else {
            return Err(REFUSED.into());
        };
        let config = &container["Config"];
        let labels = &config["Labels"];
        let state = &container["State"];
        require(
            container["Id"] == expected.id
                && config["Image"] == expected.image
                && config["User"] == "10001:10001"
                && labels["com.docker.compose.service"] == role
                && labels["com.docker.compose.project"] == self.inputs.project
                && labels["com.docker.compose.config-hash"] == expected.config_hash
                && labels["com.docker.compose.oneoff"] == "False"
                && labels["com.docker.compose.container-number"] == "1"
                && labels[SETUP_LABEL] == "runtime"
                && labels["com.elevenid.installer.id"].is_string()
                && labels["com.elevenid.installer.id"]
                    == self.model["services"][role]["labels"]["com.elevenid.installer.id"]
                && capabilities(container["HostConfig"].get("CapAdd"))? == expected.cap_add
                && capabilities(container["HostConfig"].get("CapDrop"))? == expected.cap_drop
                && (container["HostConfig"]["ReadonlyRootfs"] == true) == expected.read_only
                && memory_limit(&container["HostConfig"]["Memory"])? == expected.memory_limit
                && config["Healthcheck"]["Test"]
                    .as_array()
                    .is_some_and(|test| !test.is_empty() && test[0] != "NONE")
                    == expected.health_required
                && state["Status"] == "running"
                && state["Running"] == true
                && state["Paused"] == false
                && state["Restarting"] == false
                && state["Dead"] == false
                && state["Pid"].as_u64().is_some_and(|pid| pid > 0)
                && container["RestartCount"].as_u64().is_some(),
        )?;
        time::OffsetDateTime::parse(
            text(&state["StartedAt"])?,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|_| REFUSED)?;
        self.live_policy(container)?;
        let declared_networks = self.model["services"][role]["networks"]
            .as_object()
            .ok_or(REFUSED)?;
        let networks = container["NetworkSettings"]["Networks"]
            .as_object()
            .ok_or(REFUSED)?;
        require(!networks.is_empty() && networks.len() == declared_networks.len())?;
        for logical in declared_networks.keys() {
            let name = text(&self.model["networks"][logical]["name"])?;
            let network_id = resources.networks.get(name).ok_or(REFUSED)?;
            require(
                networks
                    .get(name)
                    .is_some_and(|value| value["NetworkID"] == *network_id),
            )?;
        }
        let mounts = mounts_by_destination(&container["Mounts"])?;
        for mount in mounts.values() {
            if mount["Type"] == "volume" {
                require(resources.volumes.contains(text(&mount["Name"])?))?;
            }
        }
        let images: Vec<Value> = serde_json::from_str(&self.docker.run_checked_with_timeout(
            &["image", "inspect", &expected.image],
            Duration::from_secs(15),
        )?)
        .map_err(|_| REFUSED)?;
        let [image] = images.as_slice() else {
            return Err(REFUSED.into());
        };
        validate_image_digest(image, &expected.image)?;
        require(c_image(container)? == text(&image["Id"])?)?;
        self.recheck()?;
        // Health logs change during normal operation. Bind stable runtime
        // configuration and process identity instead; keep all raw fields
        // private and never place this snapshot in the status report.
        Ok(json!({
            "id":container["Id"], "image":container["Image"],
            "config":config, "host_config":container["HostConfig"],
            "mounts":mounts, "networks":container["NetworkSettings"]["Networks"],
            "network_sandbox":container["NetworkSettings"]["SandboxID"],
            "pid":state["Pid"], "started_at":state["StartedAt"],
            "restart_count":container["RestartCount"],
        }))
    }

    /// Observe one fixed owner without reconciling or accepting the rest of an
    /// interrupted project. The signed-grant caller must validate the returned
    /// response scope and treat it as diagnostics, never mutation authority.
    pub(crate) fn managed_auth_owner_status(&self, role: &str, request: &[u8]) -> Result<String> {
        require(!request.is_empty() && request.len() <= 65_536)?;
        let value = crate::installer_json::decode(request).map_err(|_| REFUSED)?;
        require(
            value["organization_id"].is_string()
                && value["organization_id"]
                    == self.model["services"][role]["environment"]["MARTY_ORG_ID"],
        )?;
        let before = self.managed_auth_owner_snapshot(role)?;
        let output = self
            .docker
            .inspect_managed_auth_owner(text(&before["id"])?, role, request);
        // Recheck even after an exec error; neither a failed read nor a client
        // timeout authorizes a retry, restart, or alternate container.
        require(self.managed_auth_owner_snapshot(role)? == before)?;
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_snapshots_ignore_order_but_reject_changes_and_duplicate_destinations() {
        let secret = json!({
            "Destination": "/run/secrets/example",
            "Source": "/private/example",
            "Type": "bind",
            "RW": false,
        });
        let volume = json!({
            "Destination": "/run/marty-redis",
            "Name": "marty-redis",
            "Type": "volume",
            "RW": true,
        });
        let before = json!([secret.clone(), volume.clone()]);
        let reordered = json!([volume.clone(), secret.clone()]);
        assert_eq!(
            mounts_by_destination(&before).unwrap(),
            mounts_by_destination(&reordered).unwrap(),
        );

        let mut writable_secret = secret.clone();
        writable_secret["RW"] = json!(true);
        let changed = json!([volume, writable_secret]);
        assert_ne!(
            mounts_by_destination(&before).unwrap(),
            mounts_by_destination(&changed).unwrap(),
        );
        assert!(mounts_by_destination(&json!([secret.clone(), secret])).is_err());
    }
}
