//! Isolated candidate validation, preparation, and supervisor handoff.

use super::*;

pub(in crate::runtime) fn restart_fields(old: &Config, next: &Config) -> Vec<String> {
    let mut changed = Vec::new();
    let before = old
        .lans
        .iter()
        .map(|lan| (&lan.name, (&lan.interface, lan.address)))
        .collect::<BTreeMap<_, _>>();
    let after = next
        .lans
        .iter()
        .map(|lan| (&lan.name, (&lan.interface, lan.address)))
        .collect::<BTreeMap<_, _>>();
    if before != after {
        changed.push("lans".into());
    }
    if old.wan.interface != next.wan.interface {
        changed.push("wan.interface".into());
    }
    if old.storage.path != next.storage.path {
        changed.push("storage.path".into());
    }
    if old.routing.fwmark != next.routing.fwmark {
        changed.push("routing.fwmark".into());
    }
    if old.routing.table != next.routing.table {
        changed.push("routing.table".into());
    }
    if old.dns.listen_port != next.dns.listen_port {
        changed.push("dns.listen-port".into());
    }
    if old.proxy.port_base != next.proxy.port_base {
        changed.push("proxy.port-base".into());
    }
    match (&old.api, &next.api) {
        (None, Some(_)) | (Some(_), None) => changed.push("api".into()),
        (Some(a), Some(b)) => {
            if a.listen != b.listen {
                changed.push("api.listen".into());
            }
            if a.unix_socket != b.unix_socket {
                changed.push("api.unix-socket".into());
            }
            if a.ui_directory != b.ui_directory {
                changed.push("api.ui-directory".into());
            }
            if a.allow_lan != b.allow_lan {
                changed.push("api.allow-lan".into());
            }
            if a.metrics_auth != b.metrics_auth {
                changed.push("api.metrics-auth".into());
            }
        }
        _ => (),
    }
    changed
}

pub(super) fn isolated_selector(
    snapshot: &Arc<Snapshot>,
    config: &Config,
) -> Result<Arc<Selector>> {
    let groups = Arc::new(
        snapshot
            .groups
            .prepare_reload(&config.groups, &config.nodes)?,
    );
    let registry = snapshot
        .registry
        .prepare(&group_names(config), Instant::now())?;
    Ok(Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules: snapshot.rules.clone(),
            providers: snapshot.providers.clone(),
            groups,
            registry,
            retired: snapshot.retired.clone(),
            generation: snapshot.generation,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
        sessions: SessionRegistry::new(candidates::opaque_id("diag")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    }))
}

pub(in crate::runtime) async fn prepare_frozen(
    inputs: &Inputs,
    selector: Arc<Selector>,
    bind: bool,
) -> Result<PreparedReload> {
    let previous = selector.snapshot.load_full();
    let compilation_previous = previous.clone();
    let frozen = inputs.clone();
    let next = candidates::blocking(move || {
        let previous = compilation_previous;
        let config = frozen.config.clone();
        let registry = previous
            .registry
            .prepare(&group_names(&config), Instant::now())?;
        let groups = Arc::new(
            previous
                .groups
                .prepare_reload(&config.groups, &config.nodes)?,
        );
        let rules = Arc::new(Rules::compile(
            &config.rules,
            &registry.target_map(),
            &frozen.providers,
        )?);
        let generation = previous
            .generation
            .checked_add(1)
            .context("rule generation exhausted")?;
        let mut retired = previous.retired.clone();
        for entry in &registry.removed {
            retired.insert(entry.name.clone(), previous.groups.clone());
        }
        for name in registry.target_map().keys() {
            retired.remove(name);
        }
        let next = Arc::new(Snapshot {
            config,
            rules,
            providers: frozen.providers.clone(),
            groups,
            registry,
            retired,
            generation,
        });
        struct NullSink;
        impl DnsMapSink for NullSink {
            fn upsert(&self, _: Ipv4Addr, _: &DnsIpRecord) -> Result<()> {
                Ok(())
            }
        }
        let _ = DnsState::new(
            dns_snapshot(&next),
            Arc::new(NullSink),
            Arc::new(crate::dns::DirectDnsTransport::default()),
        )?;
        Ok(next)
    })
    .await?;
    let servers = if bind {
        new_listeners(&next, selector).await?
    } else {
        Vec::new()
    };
    Ok(PreparedReload {
        previous,
        next,
        servers,
        inputs: Some(inputs.clone()),
    })
}

impl GatewayApi {
    pub(super) async fn prepare_inputs(&self, source: Source, fetch: Fetch) -> Result<Inputs> {
        let current = self.current();
        let source = candidates::freeze_source(source).await?;
        let config = match &source {
            Source::Frozen { config, .. } | Source::Effective { config, .. } => *config.clone(),
            Source::Disk(_) => unreachable!("disk source was frozen"),
        };
        let snapshot = current.clone();
        let private = candidates::blocking(move || isolated_selector(&snapshot, &config)).await?;
        candidates::prepare(
            source,
            &self.config_path,
            &state_dir(&current.config).join("providers"),
            Arc::new(ProxyDownloader::new(private)),
            fetch,
            &self.digest_key,
        )
        .await
    }
    pub(super) async fn validate(&self, command: &Command) -> Result<Value> {
        let inputs=self.prepare_inputs(Source::Disk(self.config_path.clone()),Fetch::Validate).await
            .map_err(|error|if error.to_string().contains("source_changed"){error}else{ApiError::new("config_invalid","configuration validation failed",422)
                .with_details(json!({"diagnostics":[{"phase":"prepare","code":"config_invalid","source":"config.yaml","line":null,"column":null,
                    "path":null,"severity":"error","message":"configuration or dependency is invalid"}]})).into()})?;
        let token_inputs = inputs.clone();
        let _tokens = candidates::blocking(move || candidates::token_set(&token_inputs))
            .await
            .map_err(|_| ApiError::new("config_invalid", "API token inputs are invalid", 422))?;
        let current = self.current();
        let structural = restart_fields(&current.config, &inputs.config);
        let prepared = prepare_frozen(&inputs, self.selector.clone(), false)
            .await
            .map_err(|_| {
                ApiError::new(
                    "config_invalid",
                    "configuration rules or resources are invalid",
                    422,
                )
            })?;
        let digest = inputs.digest.clone();
        let source_sha = inputs.root.sha256.clone();
        let effective = self
            .effective
            .lock()
            .map_err(|_| anyhow!("input lock poisoned"))?
            .clone();
        let difference_inputs = inputs.clone();
        let difference_current = current.clone();
        let difference = candidates::blocking(move || {
            let inputs = difference_inputs;
            let mut difference = config_diff(&difference_current.config, &inputs.config);
            difference["providers"] = json!(
                inputs
                    .provider_bytes
                    .iter()
                    .map(|(name, bytes)| json!({"name":name,
            "content_changed":effective.provider_bytes.get(name).is_none_or(|old|**old!=**bytes),
            "before_sha256":effective.provider_bytes.get(name).map(|old|candidates::sha256(old)),
            "after_sha256":candidates::sha256(bytes)}))
                    .collect::<Vec<_>>()
            );
            Ok(difference)
        })
        .await?;
        let id = self.candidates.insert(
            command.identity.actor.clone(),
            current.generation,
            inputs,
            structural.clone(),
            Some(prepared),
        )?;
        Ok(
            json!({"candidate_id":id,"base_generation":current.generation,"source_sha256":source_sha,
            "candidate_digest":digest,"expires_at":(chrono::Utc::now()+chrono::Duration::minutes(10)).to_rfc3339(),
            "restart_required":!structural.is_empty(),"restart_fields":structural,"diagnostics":[],"diff":difference}),
        )
    }
    pub(super) async fn submit(
        &self,
        mut candidate: Candidate<Option<PreparedReload>>,
        command: Command,
    ) -> Result<Value> {
        if !candidate.restart_fields.is_empty() {
            return Err(
                ApiError::new("restart_required", "configuration requires restart", 422)
                    .with_details(json!({"fields":candidate.restart_fields}))
                    .into(),
            );
        }
        candidate.inputs.verify_sources_async().await?;
        let staging_inputs = candidate.inputs.clone();
        let stage_parent = state_dir(&self.current().config).join("control-staging");
        let operation_id = command.operation.id.clone();
        let staged =
            candidates::blocking(move || staging_inputs.stage(&stage_parent, &operation_id))
                .await?;
        let stage_guard = crate::runtime::resources::StagedInputsGuard::new(staged.clone());
        let resource = self.resource_gate.clone().lock_owned().await;
        ensure!(!self.stopping.load(Ordering::Acquire), "not_ready");
        let current = self.current();
        ensure!(
            current.generation == candidate.base_generation,
            "generation_conflict"
        );
        ensure!(candidate.expires > Instant::now(), "candidate_expired");
        if candidate
            .prepared
            .as_ref()
            .is_some_and(|prepared| !Arc::ptr_eq(&prepared.previous, &current))
        {
            candidate.prepared.take();
            candidate.prepared =
                Some(prepare_frozen(&candidate.inputs, self.selector.clone(), true).await?);
        }
        if let Some(prepared) = &mut candidate.prepared
            && prepared.servers.is_empty()
        {
            prepared.servers = new_listeners(&prepared.next, self.selector.clone()).await?;
        }
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ApiReload {
                candidate,
                command,
                staged,
                _resource: resource,
                _staged: stage_guard,
                result: tx,
            })
            .await
            .map_err(|_| anyhow!("not_ready"))?;
        rx.await
            .context("configuration supervisor stopped")?
            .map_err(Into::into)
    }
}

pub(super) fn config_diff(old: &Config, next: &Config) -> Value {
    let diff = |before: Vec<String>, after: Vec<String>| {
        json!({"added":after.iter().filter(|n|!before.contains(n)).collect::<Vec<_>>(),
        "removed":before.iter().filter(|n|!after.contains(n)).collect::<Vec<_>>()})
    };
    let mut difference = json!({"nodes":diff(old.nodes.iter().map(|n|n.name.clone()).collect(),next.nodes.iter().map(|n|n.name.clone()).collect()),
        "groups":diff(group_names(old),group_names(next)),"rules":{"before_count":old.rules.len(),"after_count":next.rules.len()},
        "dns_ip_reclassification":true,"host":{"changed":!restart_fields(old,next).is_empty()}});
    difference["lans"] = diff(
        old.lans.iter().map(|lan| lan.name.clone()).collect(),
        next.lans.iter().map(|lan| lan.name.clone()).collect(),
    );
    difference["lans"]["changed"] = json!(
        next.lans
            .iter()
            .filter(|lan| old.lans.iter().any(|before| before.name == lan.name
                && (before.interface != lan.interface
                    || before.address != lan.address
                    || before.dhcp != lan.dhcp)))
            .map(|lan| &lan.name)
            .collect::<Vec<_>>()
    );
    difference["nodes"]["changed"] = json!(
        next.nodes
            .iter()
            .filter(
                |node| old.nodes.iter().any(|before| before.name == node.name
                    && node_definition_id(before) != node_definition_id(node))
            )
            .map(|n| &n.name)
            .collect::<Vec<_>>()
    );
    difference["groups"]["changed"] = json!(
        next.groups
            .iter()
            .filter(
                |group| old.groups.iter().any(|before| before.name == group.name
                    && format!("{:?}", before.kind) != format!("{:?}", group.kind))
            )
            .map(|g| &g.name)
            .collect::<Vec<_>>()
    );
    difference["rules"]["changed"] = json!(old.rules != next.rules);
    difference
}
