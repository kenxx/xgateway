//! Offline configuration validation with isolated provider downloads.

use super::*;

pub async fn check(path: &Path) -> Result<()> {
    let Source::Frozen { config, root, .. } =
        candidates::freeze_source(Source::Disk(path.to_owned())).await?
    else {
        unreachable!()
    };
    let config = *config;
    let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes)?);
    let registry = GroupRegistry::from_names(&group_names(&config), Instant::now())?;
    // A temporary selector permits provider bootstrap via configured SS nodes.
    let empty = Arc::new(Rules::compile(
        &["MATCH,DIRECT".into()],
        &BTreeMap::new(),
        &BTreeMap::new(),
    )?);
    let selector = Arc::new(Selector {
        snapshot: ArcSwap::from_pointee(Snapshot {
            config: config.clone(),
            rules: empty,
            providers: Arc::new(BTreeMap::new()),
            groups,
            registry: registry.clone(),
            retired: BTreeMap::new(),
            generation: 1,
        }),
        staging: ArcSwapOption::empty(),
        dns: Mutex::new(Weak::new()),
        sessions: crate::proxy::SessionRegistry::new(crate::api::candidates::opaque_id("inst")),
        flow_control: Arc::new(KernelFlowControl::default()),
        history: Mutex::new(BTreeMap::new()),
    });
    let inputs = candidates::prepare(
        Source::Frozen {
            config: Box::new(config.clone()),
            root,
            verify_root: true,
        },
        path,
        &state_dir(&config).join("providers"),
        Arc::new(ProxyDownloader::new(selector)),
        Fetch::Validate,
        &rand::random(),
    )
    .await?;
    candidates::blocking(move || {
        let _tokens = candidates::token_set(&inputs)?;
        let providers = inputs.providers;
        let rules = Arc::new(Rules::compile(
            &config.rules,
            &registry.target_map(),
            &providers,
        )?);
        let resolver = RulesResolver::new(rules, providers);
        for pattern in config.dns.policy.keys() {
            use crate::dns::DnsDecisionResolver;
            resolver.matches_policy(pattern, "validation.invalid")?;
        }
        Ok(())
    })
    .await
}
