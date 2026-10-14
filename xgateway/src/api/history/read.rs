//! Archived rule and target views without live counters or node credentials.

use super::models::ArchivedGeneration;
use crate::api::persistence::ControlStore;
use anyhow::{Context, Result};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use std::collections::BTreeMap;

impl ControlStore {
    pub async fn load_archived_rules(&self, generation: u32) -> Result<Option<Vec<Value>>> {
        let document = self.load_archived_document(generation).await?;
        tokio::task::spawn_blocking(move || {
            document
                .map(|document| {
                    let archive: ArchivedGeneration = serde_json::from_str(&document)?;
                    Ok(archive
                        .rule_labels
                        .iter()
                        .enumerate()
                        .map(|(index, text)| rule_row(archive.generation, index as u16, text))
                        .collect())
                })
                .transpose()
        })
        .await
        .context("decode archived rule metadata task failed")?
    }
    pub async fn load_archived_target_names(
        &self,
        generation: u32,
    ) -> Result<Option<BTreeMap<u16, String>>> {
        let document = self.load_archived_document(generation).await?;
        tokio::task::spawn_blocking(move || {
            document
                .map(|document| {
                    Ok(serde_json::from_str::<ArchivedGeneration>(&document)?.target_names)
                })
                .transpose()
        })
        .await
        .context("decode archived target names task failed")?
    }
    async fn load_archived_document(&self, generation: u32) -> Result<Option<String>> {
        self.store()
            .with_connection(move |connection| {
                let document = connection
                    .query_row(
                        "SELECT document FROM rule_generation_archive WHERE generation=?1",
                        [generation],
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                Ok(document)
            })
            .await
    }
}

fn rule_row(generation: u32, index: u16, text: &str) -> Value {
    let raw_kind = text.split(',').next().unwrap_or("").trim();
    let kind = match raw_kind {
        "DOMAIN" => "domain",
        "DOMAIN-SUFFIX" => "domain_suffix",
        "DOMAIN-KEYWORD" => "domain_keyword",
        "DOMAIN-REGEX" => "domain_regex",
        "IP-CIDR" => "ip_cidr",
        "GEOIP" => "geoip",
        "GEOSITE" => "geosite",
        "RULE-SET" => "rule_set",
        "MATCH" => "final",
        _ => "unknown",
    };
    let name = text.rsplit(',').next().unwrap_or("").trim();
    let target = match name {
        "DIRECT" => json!({"type":"direct"}),
        "REJECT" => json!({"type":"reject"}),
        _ => json!({"type":"group","name":name}),
    };
    json!({"config_generation":generation,"index":index,"text":text,"kind":kind,"target":target,"counters":null})
}
