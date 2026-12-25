//! Complete, bounded association of wallet response items with a frozen query.
//! This is transport validation only; a consumer must authenticate every token
//! and check the selected query against the authenticated document.

use std::collections::{BTreeMap, BTreeSet};

use serde::{
    de::{MapAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::Value;

use crate::{
    Oid4vpContractError, Oid4vpEvaluationTransportV1, QueryKind, MAX_IDENTIFIER_BYTES,
    MAX_QUERY_REQUIREMENTS, MAX_TOKENS, MAX_TOKEN_BYTES,
};

#[derive(Clone, Debug, PartialEq)]
pub struct AssociatedResponseToken {
    pub query_id: String,
    pub format: String,
    pub token: String,
    pub query: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AssociatedOid4vpResponse {
    pub tokens: Vec<AssociatedResponseToken>,
    /// Counts actual response tokens, independently of later profile checks.
    pub presentation_count: usize,
}

impl Oid4vpEvaluationTransportV1 {
    pub fn associate_response(&self) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        self.validate_transport()?;
        match self.query_kind {
            QueryKind::Dcql => self.associate_dcql(false),
            QueryKind::PresentationExchange => self.associate_pe(),
        }
    }

    /// Associate the independent optional-requirement profile without weakening
    /// the legacy exact-coverage path. The requirements must come from the saved
    /// policy, not the wallet or the submitted query. Every selected token still
    /// needs authentication against the complete frozen query by the verifier.
    pub fn associate_independent_dcql_response(
        &self,
        requirements: &[(&str, bool)],
    ) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        self.associate_saved_sets(requirements, &[])
    }

    /// Associate disjoint one-of groups supplied by the saved policy. This
    /// checks structural coverage only. Authenticate the entire response before
    /// evaluating any group.
    pub fn associate_one_of_dcql_response(
        &self,
        direct: &[(&str, bool)],
        groups: &[&[&str]],
    ) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        self.associate_threshold_dcql_response(direct, &one_of_groups(groups)?)
    }

    /// The full verifier accepts exactly one complete option per required set.
    pub fn associate_threshold_dcql_response(
        &self,
        direct: &[(&str, bool)],
        groups: &[DcqlThresholdGroup<'_>],
    ) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        if groups.is_empty() {
            return Err(Oid4vpContractError::InvalidQueryDocument);
        }
        self.associate_saved_sets(direct, groups)
    }

    fn associate_saved_sets(
        &self,
        requirements: &[(&str, bool)],
        groups: &[DcqlThresholdGroup<'_>],
    ) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        self.validate_transport()?;
        let sets = saved_dcql_sets(requirements, groups)?;
        if self.query_kind != QueryKind::Dcql
            || self.query_document.get("credential_sets") != Some(&sets)
            || !self.vp_token_raw.trim().starts_with('{')
        {
            return Err(Oid4vpContractError::InvalidQueryDocument);
        }
        let entries = self.query_document["credentials"]
            .as_array()
            .ok_or(Oid4vpContractError::InvalidQueryDocument)?;
        let query_ids = entries
            .iter()
            .map(|query| nonempty(&query["id"]))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let expected_ids = requirements
            .iter()
            .map(|(id, _)| *id)
            .chain(groups.iter().flat_map(|group| group.ids.iter().copied()))
            .collect::<BTreeSet<_>>();
        if query_ids != expected_ids || entries.len() != expected_ids.len() {
            return Err(Oid4vpContractError::InvalidQueryDocument);
        }
        let associated = self.associate_dcql(true)?;
        let selected = associated
            .tokens
            .iter()
            .map(|token| token.query_id.as_str())
            .collect::<BTreeSet<_>>();
        for group in groups {
            let answered = group
                .ids
                .iter()
                .filter(|id| selected.contains(**id))
                .count();
            if answered != group.minimum {
                return Err(Oid4vpContractError::QueryCoverageMismatch);
            }
        }
        if selected.len() != associated.presentation_count
            || requirements
                .iter()
                .any(|(id, required)| *required && !selected.contains(id))
        {
            return Err(Oid4vpContractError::QueryCoverageMismatch);
        }
        Ok(associated)
    }

    fn associate_dcql(
        &self,
        allow_subset: bool,
    ) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        if self.presentation_submission.is_some() {
            return Err(Oid4vpContractError::PresentationDefinitionMismatch);
        }
        let entries = self.query_document["credentials"]
            .as_array()
            .filter(|entries| !entries.is_empty() && entries.len() <= MAX_QUERY_REQUIREMENTS)
            .ok_or(Oid4vpContractError::InvalidQueryDocument)?;
        let mut queries = BTreeMap::new();
        for query in entries {
            let id = nonempty(&query["id"])?;
            nonempty(&query["format"])?;
            if queries.insert(id.to_owned(), query).is_some() {
                return Err(Oid4vpContractError::InvalidQueryDocument);
            }
        }
        let raw = self.vp_token_raw.trim();
        let mut response = if raw.starts_with('{') {
            serde_json::from_str::<UniqueTokenMap>(raw)
                .map_err(|_| Oid4vpContractError::Deserialization)?
                .0
        } else if queries.len() == 1 {
            let token = single_token(raw)?;
            BTreeMap::from([(
                queries.keys().next().expect("one query").clone(),
                vec![token],
            )])
        } else {
            return Err(Oid4vpContractError::QueryCoverageMismatch);
        };
        if response.is_empty()
            || response.keys().any(|id| !queries.contains_key(id))
            || (!allow_subset && response.len() != queries.len())
        {
            return Err(Oid4vpContractError::QueryCoverageMismatch);
        }
        let mut tokens = Vec::new();
        let mut distinct_tokens = BTreeSet::new();
        for (id, query) in queries {
            let Some(values) = response.remove(&id) else {
                continue;
            };
            if values.is_empty() {
                return Err(Oid4vpContractError::QueryCoverageMismatch);
            }
            for token in values {
                validate_token(&token)?;
                if !distinct_tokens.insert(token.clone()) || tokens.len() == MAX_TOKENS {
                    return Err(Oid4vpContractError::QueryCoverageMismatch);
                }
                tokens.push(AssociatedResponseToken {
                    query_id: id.clone(),
                    format: nonempty(&query["format"])?.into(),
                    token,
                    query: query.clone(),
                });
            }
        }
        Ok(AssociatedOid4vpResponse {
            presentation_count: tokens.len(),
            tokens,
        })
    }

    fn associate_pe(&self) -> Result<AssociatedOid4vpResponse, Oid4vpContractError> {
        let submission = self
            .compatible_presentation_submission()?
            .ok_or(Oid4vpContractError::PresentationDefinitionMismatch)?;
        if submission.id.is_empty()
            || Some(submission.definition_id.as_str()) != self.query_document["id"].as_str()
        {
            return Err(Oid4vpContractError::PresentationDefinitionMismatch);
        }
        let entries = self.query_document["input_descriptors"]
            .as_array()
            .filter(|entries| !entries.is_empty() && entries.len() <= MAX_QUERY_REQUIREMENTS)
            .ok_or(Oid4vpContractError::InvalidQueryDocument)?;
        let mut queries = BTreeMap::new();
        for query in entries {
            if queries
                .insert(nonempty(&query["id"])?.to_owned(), query)
                .is_some()
            {
                return Err(Oid4vpContractError::InvalidQueryDocument);
            }
        }
        let raw = self.vp_token_raw.trim();
        let array = raw.starts_with('[');
        let values: Vec<String> = if array {
            serde_json::from_str(raw).map_err(|_| Oid4vpContractError::Deserialization)?
        } else {
            vec![single_token(raw)?]
        };
        if values.is_empty()
            || values.len() > MAX_TOKENS
            || values.iter().collect::<BTreeSet<_>>().len() != values.len()
        {
            return Err(Oid4vpContractError::QueryCoverageMismatch);
        }
        for token in &values {
            validate_token(token)?;
        }
        let mut used = BTreeSet::new();
        let mut tokens = Vec::new();
        for descriptor in submission.descriptor_map {
            let query = queries
                .remove(&descriptor.id)
                .ok_or(Oid4vpContractError::QueryCoverageMismatch)?;
            // Nested JWT/JSON paths need authenticated envelope evidence. The
            // current native kernels expose one credential, so reject instead
            // of guessing a nested token from unauthenticated JSON.
            if descriptor.path_nested.is_some() {
                return Err(Oid4vpContractError::CredentialBindingMismatch);
            }
            let index = if !array && descriptor.path == "$" {
                0
            } else if array {
                let raw_index = descriptor
                    .path
                    .strip_prefix("$[")
                    .and_then(|value| value.strip_suffix(']'))
                    .ok_or(Oid4vpContractError::CredentialBindingMismatch)?;
                let index = raw_index
                    .parse::<usize>()
                    .map_err(|_| Oid4vpContractError::CredentialBindingMismatch)?;
                if raw_index != index.to_string() {
                    return Err(Oid4vpContractError::CredentialBindingMismatch);
                }
                index
            } else {
                return Err(Oid4vpContractError::CredentialBindingMismatch);
            };
            let token = values
                .get(index)
                .ok_or(Oid4vpContractError::CredentialBindingMismatch)?;
            if query
                .get("format")
                .and_then(Value::as_object)
                .is_none_or(|formats| !formats.contains_key(&descriptor.format))
            {
                return Err(Oid4vpContractError::CredentialBindingMismatch);
            }
            used.insert(index);
            tokens.push(AssociatedResponseToken {
                query_id: descriptor.id,
                format: descriptor.format,
                token: token.clone(),
                query: query.clone(),
            });
        }
        if !queries.is_empty() || used.len() != values.len() {
            return Err(Oid4vpContractError::QueryCoverageMismatch);
        }
        Ok(AssociatedOid4vpResponse {
            tokens,
            presentation_count: values.len(),
        })
    }
}

/// Canonical DCQL sets for a saved policy with independent direct requirements.
/// One required conjunction plus an independently optional singleton per
/// optional requirement. This deliberately excludes all-optional policies,
/// alternative groups, and custom query-owned set semantics.
pub fn independent_dcql_credential_sets(
    requirements: &[(&str, bool)],
) -> Result<Value, Oid4vpContractError> {
    saved_dcql_sets(requirements, &[])
}

/// Build one required DCQL set per disjoint one-of group. The caller must
/// confirm that each saved group has min_satisfied equal to one.
pub fn one_of_dcql_credential_sets(
    direct: &[(&str, bool)],
    groups: &[&[&str]],
) -> Result<Value, Oid4vpContractError> {
    threshold_dcql_credential_sets(direct, &one_of_groups(groups)?)
}

#[derive(Debug)]
pub struct DcqlThresholdGroup<'a> {
    pub minimum: usize,
    pub ids: Vec<&'a str>,
}

fn one_of_groups<'a>(
    groups: &[&[&'a str]],
) -> Result<Vec<DcqlThresholdGroup<'a>>, Oid4vpContractError> {
    if groups.len() > MAX_QUERY_REQUIREMENTS {
        return Err(Oid4vpContractError::InvalidQueryDocument);
    }
    groups
        .iter()
        .map(|ids| {
            if ids.len() > MAX_QUERY_REQUIREMENTS {
                return Err(Oid4vpContractError::InvalidQueryDocument);
            }
            Ok(DcqlThresholdGroup {
                minimum: 1,
                ids: ids.to_vec(),
            })
        })
        .collect()
}

pub fn threshold_dcql_credential_sets(
    direct: &[(&str, bool)],
    groups: &[DcqlThresholdGroup<'_>],
) -> Result<Value, Oid4vpContractError> {
    if groups.is_empty() {
        return Err(Oid4vpContractError::InvalidQueryDocument);
    }
    saved_dcql_sets(direct, groups)
}

// Enumerate only the minimal satisfying combinations. Bound work before
// allocating each option, even for a combinatorially large saved policy.
fn threshold_options<'a>(
    group: &DcqlThresholdGroup<'a>,
    budget: &mut usize,
) -> Result<Vec<Vec<&'a str>>, Oid4vpContractError> {
    let mut ids = group.ids.clone();
    ids.sort_unstable();
    let k = group.minimum;
    if k == 0 || k > ids.len() {
        return Err(Oid4vpContractError::InvalidQueryDocument);
    }
    let mut indices = (0..k).collect::<Vec<_>>();
    let mut options = Vec::new();
    loop {
        *budget = budget
            .checked_sub(1)
            .ok_or(Oid4vpContractError::SizeLimit("credential_sets"))?;
        options.push(indices.iter().map(|&i| ids[i]).collect());
        let Some(pivot) = (0..k).rev().find(|&i| indices[i] < ids.len() - k + i) else {
            break;
        };
        indices[pivot] += 1;
        for i in pivot + 1..k {
            indices[i] = indices[i - 1] + 1;
        }
    }
    Ok(options)
}

fn saved_dcql_sets(
    requirements: &[(&str, bool)],
    groups: &[DcqlThresholdGroup<'_>],
) -> Result<Value, Oid4vpContractError> {
    if requirements.len() > MAX_QUERY_REQUIREMENTS || groups.len() > MAX_QUERY_REQUIREMENTS {
        return Err(Oid4vpContractError::InvalidQueryDocument);
    }
    let mut ids = BTreeSet::new();
    let mut required_ids = Vec::new();
    let mut optional_ids = Vec::new();
    let mut insert = |id: &str| {
        if id.is_empty()
            || id.len() > MAX_IDENTIFIER_BYTES
            || id.chars().any(char::is_control)
            || ids.len() >= MAX_QUERY_REQUIREMENTS
            || !ids.insert(id.to_owned())
        {
            return Err(Oid4vpContractError::InvalidQueryDocument);
        }
        Ok(())
    };
    for &(id, required) in requirements {
        insert(id)?;
        if required {
            required_ids.push(id);
        } else {
            optional_ids.push(id);
        }
    }
    if groups.is_empty() && (required_ids.is_empty() || optional_ids.is_empty()) {
        return Err(Oid4vpContractError::InvalidQueryDocument);
    }
    required_ids.sort_unstable();
    optional_ids.sort_unstable();
    let mut sets = Vec::new();
    if !required_ids.is_empty() {
        sets.push(serde_json::json!({"options": [required_ids], "required": true}));
    }
    let mut alternatives = Vec::new();
    let mut budget = MAX_QUERY_REQUIREMENTS - sets.len() - optional_ids.len();
    for group in groups {
        if group.ids.len() < 2 || group.ids.len() > MAX_QUERY_REQUIREMENTS {
            return Err(Oid4vpContractError::InvalidQueryDocument);
        }
        for &id in &group.ids {
            insert(id)?;
        }
        alternatives.push(threshold_options(group, &mut budget)?);
    }
    alternatives.sort_unstable();
    for options in alternatives {
        sets.push(serde_json::json!({"options": options, "required": true}));
    }
    sets.extend(
        optional_ids
            .into_iter()
            .map(|id| serde_json::json!({"options": [[id]], "required": false})),
    );
    let sets = Value::Array(sets);
    let encoded = serde_json::to_vec(&sets).map_err(|_| Oid4vpContractError::Serialization)?;
    if encoded.len() > crate::MAX_QUERY_DOCUMENT_BYTES {
        return Err(Oid4vpContractError::SizeLimit("credential_sets"));
    }
    Ok(sets)
}

fn nonempty(value: &Value) -> Result<&str, Oid4vpContractError> {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(Oid4vpContractError::InvalidQueryDocument)
}

fn validate_token(token: &str) -> Result<(), Oid4vpContractError> {
    if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
        Err(Oid4vpContractError::SizeLimit("vp_token"))
    } else {
        Ok(())
    }
}

fn single_token(raw: &str) -> Result<String, Oid4vpContractError> {
    if raw.starts_with('"') {
        serde_json::from_str(raw).map_err(|_| Oid4vpContractError::Deserialization)
    } else if raw.starts_with(['{', '[']) {
        Err(Oid4vpContractError::Deserialization)
    } else {
        Ok(raw.to_owned())
    }
}

struct UniqueTokenMap(BTreeMap<String, Vec<String>>);

impl<'de> Deserialize<'de> for UniqueTokenMap {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MapVisitor;
        impl<'de> Visitor<'de> for MapVisitor {
            type Value = UniqueTokenMap;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a unique map of query IDs to token arrays")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut result = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, Vec<String>>()? {
                    if result.len() >= MAX_QUERY_REQUIREMENTS || result.insert(key, value).is_some()
                    {
                        return Err(serde::de::Error::custom("duplicate or excessive query IDs"));
                    }
                }
                Ok(UniqueTokenMap(result))
            }
        }
        deserializer.deserialize_map(MapVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest_query_document;
    use serde_json::json;

    fn transport(
        kind: QueryKind,
        query: Value,
        response: &str,
        submission: Option<Value>,
    ) -> Oid4vpEvaluationTransportV1 {
        Oid4vpEvaluationTransportV1 {
            certificate_policy_bindings: Vec::new(),
            credential_authority: None,
            query_kind: kind,
            query_digest: digest_query_document(&query).unwrap(),
            query_document: query,
            presentation_submission: submission,
            vp_token_raw: response.into(),
            verifier_client_id: "https://verifier.example".into(),
            request_nonce: "nonce".into(),
        }
    }

    #[test]
    fn dcql_retains_every_item_and_requires_exact_query_coverage() {
        let query = json!({"credentials":[{"id":"employee","format":"dc+sd-jwt"},{"id":"license","format":"dc+sd-jwt"}]});
        let valid = transport(
            QueryKind::Dcql,
            query.clone(),
            r#"{"employee":["employee.one~","employee.two~"],"license":["license.one~"]}"#,
            None,
        );
        let associated = valid.associate_response().unwrap();
        assert_eq!(associated.presentation_count, 3);
        assert_eq!(
            associated
                .tokens
                .iter()
                .map(|item| item.token.as_str())
                .collect::<Vec<_>>(),
            ["employee.one~", "employee.two~", "license.one~"]
        );
        for response in [
            r#"{"employee":["employee.one~"]}"#,
            r#"{"employee":["employee.one~"],"other":["license.one~"]}"#,
            r#"{"employee":["employee.one~"],"license":[]}"#,
            r#"{"employee":["employee.one~"],"employee":["substitute~"],"license":["license.one~"]}"#,
            r#"{"employee":["same.token~"],"license":["same.token~"]}"#,
            "single.token~",
        ] {
            assert!(
                transport(QueryKind::Dcql, query.clone(), response, None)
                    .associate_response()
                    .is_err(),
                "{response}"
            );
        }
    }

    #[test]
    fn independent_optional_profile_binds_saved_requirements_and_selected_tokens() {
        let requirements = [("license", false), ("employee", true), ("badge", false)];
        let sets = independent_dcql_credential_sets(&requirements).unwrap();
        assert_eq!(
            sets,
            json!([
                {"options":[["employee"]],"required":true},
                {"options":[["badge"]],"required":false},
                {"options":[["license"]],"required":false}
            ])
        );
        let query = json!({
            "credentials":[{"id":"employee","format":"dc+sd-jwt"},{"id":"license","format":"mso_mdoc"},{"id":"badge","format":"dc+sd-jwt"}],
            "credential_sets":sets
        });
        for (response, count) in [
            (r#"{"employee":["employee~"]}"#, 1),
            (r#"{"employee":["employee~"],"license":["license"]}"#, 2),
            (
                r#"{"employee":["employee~"],"license":["license"],"badge":["badge~"]}"#,
                3,
            ),
        ] {
            let valid = transport(QueryKind::Dcql, query.clone(), response, None);
            let selected = valid
                .associate_independent_dcql_response(&requirements)
                .unwrap();
            assert_eq!(selected.presentation_count, count);
            assert_eq!(
                selected
                    .tokens
                    .iter()
                    .find(|item| item.query_id == "employee")
                    .unwrap()
                    .token,
                "employee~"
            );
            assert_eq!(valid.associate_response().is_ok(), count == 3);
        }
        for response in [
            r#"{}"#,
            r#"{"license":["license"]}"#,
            r#"{"employee":["employee~"],"unknown":["other~"]}"#,
            r#"{"employee":["employee~"],"license":[]}"#,
            r#"{"employee":["employee~","duplicate-slot~"]}"#,
            r#"{"employee":["employee~"],"employee":["substitute~"]}"#,
            r#"{"employee":["same~"],"license":["same~"]}"#,
            "employee~",
        ] {
            assert!(
                transport(QueryKind::Dcql, query.clone(), response, None)
                    .associate_independent_dcql_response(&requirements)
                    .is_err(),
                "{response}"
            );
        }
        let response = r#"{"employee":["employee~"]}"#;
        for mutation in 0..4 {
            let mut changed = query.clone();
            match mutation {
                0 => changed["credential_sets"][0]["required"] = json!(false),
                1 => changed["credential_sets"][0]["options"] = json!([["employee"], ["license"]]),
                2 => changed["credentials"][1]["id"] = json!("employee"),
                _ => {
                    changed.as_object_mut().unwrap().remove("credential_sets");
                }
            }
            assert!(transport(QueryKind::Dcql, changed, response, None)
                .associate_independent_dcql_response(&requirements)
                .is_err());
        }
        assert!(independent_dcql_credential_sets(&[("employee", false)]).is_err());
        assert!(independent_dcql_credential_sets(&[("employee", true)]).is_err());
        assert!(
            independent_dcql_credential_sets(&[("employee", true), ("employee", false)]).is_err()
        );
    }

    #[test]
    fn threshold_options_are_complete_bounded_and_policy_bound() {
        let group = |minimum| DcqlThresholdGroup {
            minimum,
            ids: vec!["c", "a", "b"],
        };
        let sets = threshold_dcql_credential_sets(&[], &[group(2)]).unwrap();
        assert_eq!(
            sets,
            json!([{"required":true,"options":[["a","b"],["a","c"],["b","c"]]}])
        );
        let credentials = ["a", "b", "c"].map(|id| json!({"id":id,"format":"dc+sd-jwt"}));
        let mut query = json!({"credentials":credentials,"credential_sets":sets});
        for raw in [
            r#"{"a":["1"],"b":["2"]}"#,
            r#"{"a":["1"],"c":["3"]}"#,
            r#"{"b":["2"],"c":["3"]}"#,
        ] {
            let valid = transport(QueryKind::Dcql, query.clone(), raw, None);
            let answer = valid.associate_threshold_dcql_response(&[], &[group(2)]);
            assert_eq!(answer.unwrap().presentation_count, 2);
        }
        for raw in [
            r#"{"a":["1"]}"#,
            r#"{"a":["1","2"]}"#,
            r#"{"a":["1"],"b":["2"],"c":["3"]}"#,
        ] {
            let invalid = transport(QueryKind::Dcql, query.clone(), raw, None);
            assert!(invalid
                .associate_threshold_dcql_response(&[], &[group(2)])
                .is_err());
        }
        query["credential_sets"][0]["options"] = json!([["a", "b"]]);
        let changed = transport(QueryKind::Dcql, query, r#"{"a":["1"],"b":["2"]}"#, None);
        assert!(changed
            .associate_threshold_dcql_response(&[], &[group(2)])
            .is_err());
        assert!(threshold_dcql_credential_sets(&[], &[group(0)]).is_err());
        assert!(threshold_dcql_credential_sets(&[], &[group(4)]).is_err());
        assert_eq!(
            threshold_dcql_credential_sets(&[], &[group(3)]).unwrap(),
            json!([{"required":true,"options":[["a","b","c"]]}])
        );
        let ids = (0..64).map(|i| i.to_string()).collect::<Vec<_>>();
        let excessive = DcqlThresholdGroup {
            minimum: 32,
            ids: ids.iter().map(String::as_str).collect(),
        };
        assert_eq!(
            threshold_dcql_credential_sets(&[], &[excessive]),
            Err(Oid4vpContractError::SizeLimit("credential_sets"))
        );
    }

    #[test]
    fn one_of_requires_each_group_and_preserves_direct_coverage() {
        let direct = [("employee", true)];
        let groups: &[&[&str]] = &[&["license", "badge"], &["permit", "card"]];
        let sets = one_of_dcql_credential_sets(&direct, groups).unwrap();
        assert_eq!(
            sets,
            json!([
                {"options":[["employee"]],"required":true},
                {"options":[["badge"],["license"]],"required":true},
                {"options":[["card"],["permit"]],"required":true}
            ])
        );
        let credentials = ["employee", "badge", "license", "permit", "card"]
            .map(|id| json!({"id":id,"format":"dc+sd-jwt"}));
        let query = json!({"credentials":credentials, "credential_sets":sets});
        let valid = transport(
            QueryKind::Dcql,
            query.clone(),
            r#"{"employee":["e"],"badge":["b"],"card":["c"]}"#,
            None,
        );
        let selected = valid
            .associate_one_of_dcql_response(&direct, groups)
            .unwrap();
        assert_eq!(selected.presentation_count, 3);
        assert!(valid.associate_response().is_err());
        assert!(valid.associate_independent_dcql_response(&direct).is_err());
        for raw in [
            r#"{"employee":["e"],"badge":["b"],"license":["l"]}"#,
            r#"{"badge":["b"],"card":["c"]}"#,
            r#"{"employee":["e"],"license":["l"],"permit":["l"]}"#,
        ] {
            let invalid = transport(QueryKind::Dcql, query.clone(), raw, None);
            assert!(invalid
                .associate_one_of_dcql_response(&direct, groups)
                .is_err());
        }
        assert!(one_of_dcql_credential_sets(&direct, &[&["employee", "badge"]]).is_err());
        assert!(one_of_dcql_credential_sets(&[], &[&["a", "b"], &["b", "c"]]).is_err());
        assert!(one_of_dcql_credential_sets(&[], &[&["a"]]).is_err());
    }

    #[test]
    fn pe_validates_definition_full_mapping_and_actual_response_paths() {
        let query = json!({"id":"definition","input_descriptors":[{"id":"employee","format":{"dc+sd-jwt":{}}},{"id":"license","format":{"dc+sd-jwt":{}}}]});
        let submission = json!({"id":"submission","definition_id":"definition","descriptor_map":[{"id":"employee","format":"dc+sd-jwt","path":"$[0]"},{"id":"license","format":"dc+sd-jwt","path":"$[1]"}]});
        let valid = transport(
            QueryKind::PresentationExchange,
            query.clone(),
            r#"["employee.token~","license.token~"]"#,
            Some(submission.clone()),
        );
        let associated = valid.associate_response().unwrap();
        assert_eq!(associated.presentation_count, 2);
        assert_eq!(associated.tokens[1].token, "license.token~");
        for mutate in 0..5 {
            let mut altered = valid.clone();
            let submission = altered.presentation_submission.as_mut().unwrap();
            match mutate {
                0 => submission["definition_id"] = json!("other"),
                1 => submission["descriptor_map"][1]["id"] = json!("employee"),
                2 => submission["descriptor_map"][1]["path"] = json!("$[0]"),
                3 => {
                    submission["descriptor_map"][0]["path_nested"] =
                        json!({"id":"employee","format":"dc+sd-jwt","path":"$.vc"})
                }
                _ => {
                    altered.vp_token_raw =
                        r#"["employee.token~","license.token~","unused.token~"]"#.into()
                }
            }
            assert!(altered.associate_response().is_err(), "mutation {mutate}");
        }
    }
}
