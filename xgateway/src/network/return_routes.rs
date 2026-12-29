//! Destination-scoped return routing, independent of the ingress interface.
//! No route is ever installed into the main table.
use super::{
    internal_routes::{destination, route_table, rule_table, same_route},
    *,
};
use crate::config::{
    RETURN_MAIN_PRIORITY, RETURN_ROUTE_PRIORITY, RETURN_ROUTE_TABLE_BASE,
    RETURN_UNREACHABLE_PRIORITY,
};
use ipnet::Ipv4Net;
use rtnetlink::packet_route::{AddressFamily, route::RouteHeader};

#[derive(Default)]
pub(super) struct ReturnRouting {
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
}

fn make_rule(
    net: Ipv4Net,
    priority: u32,
    table: u32,
    action: RuleAction,
    suppress: Option<u32>,
) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header.family = AddressFamily::Inet;
    rule.header.dst_len = net.prefix_len();
    rule.header.action = action;
    rule.header.table = if table <= 255 { table as u8 } else { 0 };
    rule.attributes
        .push(RuleAttribute::Destination(net.network().into()));
    rule.attributes.push(RuleAttribute::Priority(priority));
    if table > 255 {
        rule.attributes.push(RuleAttribute::Table(table));
    }
    if let Some(prefix) = suppress {
        rule.attributes
            .push(RuleAttribute::SuppressPrefixLen(prefix));
    }
    rule
}

fn rule_plan(net: Ipv4Net, table: u32) -> [RuleMessage; 3] {
    // Direct and more-specific main routes win; never use the default route for
    // a matching return scope. A missing dedicated route fails closed.
    [
        make_rule(
            net,
            RETURN_UNREACHABLE_PRIORITY,
            0,
            RuleAction::Unreachable,
            None,
        ),
        make_rule(
            net,
            RETURN_MAIN_PRIORITY,
            u32::from(RouteHeader::RT_TABLE_MAIN),
            RuleAction::ToTable,
            Some(u32::from(net.prefix_len()) - 1),
        ),
        make_rule(net, RETURN_ROUTE_PRIORITY, table, RuleAction::ToTable, None),
    ]
}

fn priority(rule: &RuleMessage) -> Option<u32> {
    rule.attributes.iter().find_map(|a| match a {
        RuleAttribute::Priority(p) => Some(*p),
        _ => None,
    })
}
fn rule_destination(rule: &RuleMessage) -> Option<Ipv4Net> {
    let ip = rule.attributes.iter().find_map(|a| match a {
        RuleAttribute::Destination(IpAddr::V4(ip)) => Some(*ip),
        _ => None,
    })?;
    Ipv4Net::new(ip, rule.header.dst_len).ok()
}
fn suppress(rule: &RuleMessage) -> Option<u32> {
    rule.attributes.iter().find_map(|a| match a {
        RuleAttribute::SuppressPrefixLen(p) if *p != u32::MAX => Some(*p),
        _ => None,
    })
}
fn same_rule(actual: &RuleMessage, expected: &RuleMessage) -> bool {
    actual.header.family == expected.header.family
        && actual.header.action == expected.header.action
        && actual.header.src_len == 0
        && actual.header.tos == 0
        && actual.header.flags.is_empty()
        && rule_table(actual) == rule_table(expected)
        && rule_destination(actual) == rule_destination(expected)
        && priority(actual) == priority(expected)
        && suppress(actual) == suppress(expected)
        && actual.attributes.iter().all(|a| {
            matches!(
                a,
                RuleAttribute::Destination(_)
                    | RuleAttribute::Priority(_)
                    | RuleAttribute::Table(_)
                    | RuleAttribute::Protocol(_)
                    | RuleAttribute::SuppressPrefixLen(_)
            )
        })
}
fn rule_resource(rule: &RuleMessage) -> Option<String> {
    Some(format!(
        "return-rule:{}:{}:{}:{:?}:{:?}",
        priority(rule)?,
        rule_destination(rule)?,
        rule_table(rule),
        rule.header.action,
        suppress(rule)
    ))
}
fn route_resource(route: &RouteMessage) -> Option<String> {
    let gateway = route.attributes.iter().find_map(|a| match a {
        RouteAttribute::Gateway(rtnetlink::packet_route::route::RouteAddress::Inet(ip)) => {
            Some(*ip)
        }
        _ => None,
    })?;
    Some(format!(
        "return-route:{}:{}:{gateway}",
        route_table(route),
        destination(route)?
    ))
}
fn reserved_table(table: u32) -> bool {
    (RETURN_ROUTE_TABLE_BASE..RETURN_ROUTE_TABLE_BASE + xgateway_common::MAX_LANS).contains(&table)
}
fn reserved_rule(rule: &RuleMessage) -> bool {
    reserved_table(rule_table(rule))
        || priority(rule)
            .is_some_and(|p| (RETURN_MAIN_PRIORITY..=RETURN_UNREACHABLE_PRIORITY).contains(&p))
}
fn route_plan(net: Ipv4Net, via: Ipv4Addr, index: u32, table: u32) -> RouteMessage {
    RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(net.network(), net.prefix_len())
        .table_id(table)
        .output_interface(index)
        .gateway(via)
        .onlink()
        .build()
}

impl ReturnRouting {
    pub(super) async fn install(
        &mut self,
        handle: &Handle,
        ownership: &HostOwnership,
        resources: &mut Vec<String>,
        config: &Config,
        indices: &BTreeMap<String, u32>,
    ) -> Result<()> {
        let mut planned_routes = Vec::new();
        let mut planned_rules = Vec::new();
        for (lan, table) in config.return_route_tables() {
            let via = lan.return_gateway.expect("enabled return gateway");
            for &net in lan.effective_return_networks() {
                planned_routes.push(route_plan(net, via, indices[&lan.interface], table));
                planned_rules.extend(rule_plan(net, table));
            }
        }
        let rules = handle
            .rule()
            .get(IpVersion::V4)
            .execute()
            .try_collect::<Vec<_>>()
            .await?;
        let routes = handle
            .route()
            .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
            .execute()
            .try_collect::<Vec<_>>()
            .await?;
        // Inactive feature still refuses stale resources known to be ours. If
        // enabled, the entire reserved range and priorities must be exclusive.
        for rule in rules.iter().filter(|r| reserved_rule(r)) {
            let owned = match rule_resource(rule) {
                Some(key) => ownership.owns(&key).await?,
                None => false,
            };
            if !planned_rules
                .iter()
                .any(|expected| same_rule(rule, expected))
                && (owned || !planned_rules.is_empty())
            {
                bail!(
                    "conflicting or stale return-route policy rule; restore prior configuration and gracefully stop before changing it"
                );
            }
        }
        for route in routes.iter().filter(|r| reserved_table(route_table(r))) {
            let owned = match route_resource(route) {
                Some(key) => ownership.owns(&key).await?,
                None => false,
            };
            if !planned_routes
                .iter()
                .any(|expected| same_route(route, expected))
                && (owned || !planned_routes.is_empty())
            {
                bail!(
                    "conflicting or stale return-route table {}; restore prior configuration and gracefully stop before changing it",
                    route_table(route)
                );
            }
        }
        for wanted in &planned_routes {
            let net = destination(wanted).expect("planned destination");
            if routes.iter().any(|route| {
                route_table(route) == u32::from(RouteHeader::RT_TABLE_MAIN)
                    && destination(route) == Some(net)
                    && route.header.scope != RouteScope::Link
            }) {
                bail!(
                    "conflicting equal-prefix main route for return network {net}; use a narrower return-networks scope"
                );
            }
            let count = routes.iter().filter(|r| same_route(r, wanted)).count();
            if count > 1
                || (count == 1
                    && !ownership
                        .owns(&route_resource(wanted).expect("planned route key"))
                        .await?)
            {
                bail!("preexisting return-route entry is not exclusively owned");
            }
        }
        for wanted in &planned_rules {
            let count = rules.iter().filter(|r| same_rule(r, wanted)).count();
            if count > 1
                || (count == 1
                    && !ownership
                        .owns(&rule_resource(wanted).expect("planned rule key"))
                        .await?)
            {
                bail!("preexisting return-route rule is not exclusively owned");
            }
        }
        for wanted in planned_routes {
            let actual = routes.iter().find(|r| same_route(r, &wanted));
            let resource = route_resource(&wanted).expect("planned route key");
            ownership.claim(&resource, actual.is_some()).await?;
            resources.push(resource);
            if let Some(actual) = actual {
                self.routes.push(actual.clone());
            } else {
                handle.route().add(wanted.clone()).execute().await?;
                self.routes.push(wanted);
            }
        }
        for wanted in planned_rules {
            let actual = rules.iter().find(|r| same_rule(r, &wanted));
            let resource = rule_resource(&wanted).expect("planned rule key");
            ownership.claim(&resource, actual.is_some()).await?;
            resources.push(resource);
            if let Some(actual) = actual {
                self.rules.push(actual.clone());
            } else {
                let mut request = handle.rule().add().v4();
                *request.message_mut() = wanted.clone();
                request.execute().await?;
                self.rules.push(wanted);
            }
        }
        Ok(())
    }

    pub(super) async fn cleanup(&mut self, handle: &Handle, failures: &mut Vec<String>) {
        let mut remaining = std::mem::take(&mut self.rules);
        while let Some(rule) = remaining.pop() {
            if let Err(error) = handle.rule().del(rule.clone()).execute().await {
                let absent = handle
                    .rule()
                    .get(IpVersion::V4)
                    .execute()
                    .try_collect::<Vec<_>>()
                    .await
                    .is_ok_and(|rules| !rules.iter().any(|r| same_rule(r, &rule)));
                if !absent {
                    remaining.push(rule);
                    self.rules = remaining;
                    failures.push(error.to_string());
                    return;
                }
            }
        }
        // Preserve fail-closed routes until rule deletion can be confirmed.
        for route in std::mem::take(&mut self.routes).into_iter().rev() {
            if let Err(error) = handle.route().del(route.clone()).execute().await {
                let absent = handle
                    .route()
                    .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                    .execute()
                    .try_collect::<Vec<_>>()
                    .await
                    .is_ok_and(|routes| !routes.iter().any(|r| same_route(r, &route)));
                if !absent {
                    self.routes.push(route);
                    failures.push(error.to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destination_policy_preserves_specific_main_paths_and_fails_closed() {
        let network: Ipv4Net = "192.168.0.0/16".parse().unwrap();
        let rules = rule_plan(network, 20100);
        assert_eq!(
            rules.iter().map(priority).collect::<Vec<_>>(),
            vec![Some(104), Some(102), Some(103)]
        );
        assert_eq!(rules[0].header.action, RuleAction::Unreachable);
        assert_eq!(rule_table(&rules[1]), 254);
        assert_eq!(suppress(&rules[1]), Some(15));
        assert_eq!(rule_table(&rules[2]), 20100);
        assert!(
            rules
                .iter()
                .all(|r| rule_destination(r) == Some(network) && r.header.src_len == 0)
        );
        let route = route_plan(network, "192.168.11.1".parse().unwrap(), 7, 20100);
        assert_eq!(route_table(&route), 20100);
        assert!(route.attributes.contains(&RouteAttribute::Oif(7)));
        assert_eq!(destination(&route), Some(network));
    }
    #[test]
    fn foreign_rules_are_not_adopted() {
        let network = "10.0.0.0/8".parse().unwrap();
        let expected = rule_plan(network, 20100)[1].clone();
        let mut observed = expected.clone();
        observed.attributes.push(RuleAttribute::Protocol(
            rtnetlink::packet_route::route::RouteProtocol::Static,
        ));
        assert!(same_rule(&observed, &expected));
        observed
            .attributes
            .push(RuleAttribute::Iifname("eth0".into()));
        assert!(!same_rule(&observed, &expected));
    }
}
