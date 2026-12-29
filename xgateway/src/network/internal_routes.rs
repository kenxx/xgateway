//! LAN-scoped IPv4 routing. Never mutate the host's main routing table.
use super::*;
use crate::config::{INTERNAL_ROUTE_RULE_PRIORITY, INTERNAL_ROUTE_TABLE_BASE, LanNetwork};
use ipnet::Ipv4Net;
use rtnetlink::packet_route::route::{RouteAddress, RouteProtocol};
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct InternalRouting {
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
}

pub(super) fn rule_table(rule: &RuleMessage) -> u32 {
    rule.attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(rule.header.table))
}
pub(super) fn route_table(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(route.header.table))
}
fn rule_matches_lan(rule: &RuleMessage, lan: &LanNetwork, table: u32) -> bool {
    rule_table(rule) == table
        && rule.header.action == RuleAction::ToTable
        && rule.header.src_len == 0
        && rule.header.dst_len == 0
        && rule.header.tos == 0
        && rule.header.flags.is_empty()
        && rule
            .attributes
            .contains(&RuleAttribute::Priority(INTERNAL_ROUTE_RULE_PRIORITY))
        && rule
            .attributes
            .contains(&RuleAttribute::Iifname(lan.interface.clone()))
        && rule.attributes.iter().all(|attr| {
            matches!(
                attr,
                RuleAttribute::Priority(_)
                    | RuleAttribute::Iifname(_)
                    | RuleAttribute::Table(_)
                    | RuleAttribute::Protocol(_)
                    | RuleAttribute::SuppressPrefixLen(u32::MAX)
            )
        })
}

pub(super) fn destination(route: &RouteMessage) -> Option<Ipv4Net> {
    let address = route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Destination(RouteAddress::Inet(address)) => Some(*address),
            _ => None,
        })?;
    Ipv4Net::new(address, route.header.destination_prefix_length).ok()
}

pub(super) fn same_route(actual: &RouteMessage, expected: &RouteMessage) -> bool {
    route_table(actual) == route_table(expected)
        && destination(actual) == destination(expected)
        && actual.header.kind == expected.header.kind
        && actual.header.protocol == RouteProtocol::Static
        && actual.header.source_prefix_length == 0
        && actual.header.tos == 0
        && actual.header.scope == expected.header.scope
        && actual
            .header
            .flags
            .contains(rtnetlink::packet_route::route::RouteFlags::Onlink)
            == expected
                .header
                .flags
                .contains(rtnetlink::packet_route::route::RouteFlags::Onlink)
        && expected
            .attributes
            .iter()
            .filter(|a| !matches!(a, RouteAttribute::Table(_)))
            .all(|a| actual.attributes.contains(a))
        && actual.attributes.iter().all(|attribute| {
            matches!(
                attribute,
                RouteAttribute::Table(_)
                    | RouteAttribute::Destination(_)
                    | RouteAttribute::Gateway(_)
                    | RouteAttribute::Oif(_)
                    | RouteAttribute::Priority(0)
            )
        })
}

fn route_plan(config: &Config, lan: &LanNetwork, index: u32, table: u32) -> Vec<RouteMessage> {
    let mut routes = lan
        .internal_routes
        .iter()
        .map(|route| {
            RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(route.destination.network(), route.destination.prefix_len())
                .table_id(table)
                .output_interface(index)
                .gateway(route.via)
                .onlink()
                .build()
        })
        .collect::<Vec<_>>();
    // A more-specific connected LAN must stay connected when an internal
    // aggregate (e.g. 192.168/16) contains it. Throw falls through to main.
    for direct in &config.lans {
        if lan
            .internal_routes
            .iter()
            .any(|route| route.destination.contains(&direct.address.network()))
        {
            routes.push(
                RouteMessageBuilder::<Ipv4Addr>::new()
                    .destination_prefix(direct.address.network(), direct.address.prefix_len())
                    .table_id(table)
                    .kind(RouteType::Throw)
                    .build(),
            );
        }
    }
    routes
}

fn route_resource(table: u32, interface: &str, route: &RouteMessage) -> String {
    let gateway = route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Gateway(RouteAddress::Inet(ip)) => Some(ip.to_string()),
            _ => None,
        })
        .unwrap_or_else(|| "throw".into());
    format!(
        "internal-route:{table}:{interface}:{}:{gateway}",
        destination(route).expect("route plan has a destination")
    )
}

impl InternalRouting {
    /// Inspect entire reserved tables and priority before acquiring resources.
    /// Adopt only exact entries with the persisted ownership record.
    pub(super) async fn install(
        &mut self,
        handle: &Handle,
        ownership: &HostOwnership,
        resources: &mut Vec<String>,
        config: &Config,
        indices: &BTreeMap<String, u32>,
    ) -> Result<()> {
        let plans = config
            .internal_route_tables()
            .map(|(lan, table)| {
                (
                    lan,
                    table,
                    route_plan(config, lan, indices[&lan.interface], table),
                )
            })
            .collect::<Vec<_>>();
        let rules = handle
            .rule()
            .get(IpVersion::V4)
            .execute()
            .try_collect::<Vec<_>>()
            .await?;
        // If a daemon was killed and its configuration changed, an old owned
        // PBR rule must not silently remain active after disabling the feature.
        for rule in &rules {
            let table = rule_table(rule);
            if !(INTERNAL_ROUTE_TABLE_BASE..INTERNAL_ROUTE_TABLE_BASE + xgateway_common::MAX_LANS)
                .contains(&table)
                || !rule
                    .attributes
                    .contains(&RuleAttribute::Priority(INTERNAL_ROUTE_RULE_PRIORITY))
            {
                continue;
            }
            if let Some(interface) = rule
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RuleAttribute::Iifname(name) => Some(name),
                    _ => None,
                })
            {
                let resource =
                    format!("internal-rule:{table}:{interface}:{INTERNAL_ROUTE_RULE_PRIORITY}");
                if ownership.owns(&resource).await?
                    && !plans
                        .iter()
                        .any(|(lan, table, _)| rule_matches_lan(rule, lan, *table))
                {
                    bail!(
                        "stale owned internal-route rule for {interface}; restore prior configuration and gracefully stop before changing it"
                    );
                }
            }
        }
        if plans.is_empty() {
            return Ok(());
        }
        let routes = handle
            .route()
            .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
            .execute()
            .try_collect::<Vec<_>>()
            .await?;
        let reserved_tables = plans
            .iter()
            .map(|(_, table, _)| *table)
            .collect::<BTreeSet<_>>();
        for rule in &rules {
            if (reserved_tables.contains(&rule_table(rule))
                || rule
                    .attributes
                    .contains(&RuleAttribute::Priority(INTERNAL_ROUTE_RULE_PRIORITY)))
                && !plans
                    .iter()
                    .any(|(lan, table, _)| rule_matches_lan(rule, lan, *table))
            {
                bail!(
                    "conflicting internal-route policy rule; route table {INTERNAL_ROUTE_TABLE_BASE}..{} and priority {INTERNAL_ROUTE_RULE_PRIORITY} must be dedicated",
                    INTERNAL_ROUTE_TABLE_BASE + xgateway_common::MAX_LANS - 1
                );
            }
        }
        for route in &routes {
            if reserved_tables.contains(&route_table(route))
                && !plans
                    .iter()
                    .any(|(_, _, plan)| plan.iter().any(|expected| same_route(route, expected)))
            {
                bail!(
                    "conflicting internal-route table {}; gracefully stop xgateway before changing internal routes",
                    route_table(route)
                );
            }
        }
        // Do not populate even an otherwise empty table if a matching policy
        // rule was installed by a different owner. Avoid transiently changing
        // the behavior of that foreign rule before later claiming it.
        for (lan, table, plan) in &plans {
            let matching = rules
                .iter()
                .filter(|rule| rule_matches_lan(rule, lan, *table))
                .count();
            if matching > 1
                || (matching == 1
                    && !ownership
                        .owns(&format!(
                            "internal-rule:{table}:{}:{INTERNAL_ROUTE_RULE_PRIORITY}",
                            lan.interface
                        ))
                        .await?)
            {
                bail!(
                    "preexisting or duplicate internal-route rule for LAN {} is not exclusively owned",
                    lan.name
                );
            }
            for route in plan {
                let count = routes
                    .iter()
                    .filter(|actual| same_route(actual, route))
                    .count();
                if count > 1
                    || (count == 1
                        && !ownership
                            .owns(&route_resource(*table, &lan.interface, route))
                            .await?)
                {
                    bail!(
                        "preexisting or duplicate internal-route table entry for LAN {} is not exclusively owned",
                        lan.name
                    );
                }
            }
        }
        // Claim and install routes before publishing their lookup rules.
        for (lan, table, plan) in plans {
            for route in plan {
                let actual = routes.iter().find(|r| same_route(r, &route));
                let resource = route_resource(table, &lan.interface, &route);
                ownership.claim(&resource, actual.is_some()).await?;
                resources.push(resource);
                if let Some(actual) = actual {
                    self.routes.push(actual.clone());
                } else {
                    handle.route().add(route.clone()).execute().await?;
                    self.routes.push(route);
                }
            }
            let existing = rules.iter().find(|r| rule_matches_lan(r, lan, table));
            let resource = format!(
                "internal-rule:{table}:{}:{INTERNAL_ROUTE_RULE_PRIORITY}",
                lan.interface
            );
            ownership.claim(&resource, existing.is_some()).await?;
            resources.push(resource);
            if let Some(rule) = existing {
                self.rules.push(rule.clone());
            } else {
                let mut add = handle
                    .rule()
                    .add()
                    .v4()
                    .input_interface(lan.interface.clone())
                    .table_id(table)
                    .priority(INTERNAL_ROUTE_RULE_PRIORITY)
                    .action(RuleAction::ToTable);
                let rule = add.message_mut().clone();
                add.execute().await?;
                self.rules.push(rule);
            }
        }
        Ok(())
    }

    pub(super) async fn cleanup(&mut self, handle: &Handle, failures: &mut Vec<String>) {
        // Rules before routes, so a partially deleted table isn't used.
        for rule in std::mem::take(&mut self.rules).into_iter().rev() {
            if let Err(error) = handle.rule().del(rule.clone()).execute().await {
                let absent = handle
                    .rule()
                    .get(IpVersion::V4)
                    .execute()
                    .try_collect::<Vec<_>>()
                    .await
                    .is_ok_and(|rules| {
                        !rules.iter().any(|actual| {
                            rule_table(actual) == rule_table(&rule)
                                && rule
                                    .attributes
                                    .iter()
                                    .filter(|attr| {
                                        matches!(
                                            attr,
                                            RuleAttribute::Iifname(_) | RuleAttribute::Priority(_)
                                        )
                                    })
                                    .all(|attr| actual.attributes.contains(attr))
                        })
                    });
                if !absent {
                    self.rules.push(rule);
                    failures.push(error.to_string());
                }
            }
        }
        for route in std::mem::take(&mut self.routes).into_iter().rev() {
            if let Err(error) = handle.route().del(route.clone()).execute().await {
                // Kernel automatically removes a route if its link disappears.
                let absent = handle
                    .route()
                    .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
                    .execute()
                    .try_collect::<Vec<_>>()
                    .await
                    .is_ok_and(|routes| !routes.iter().any(|actual| same_route(actual, &route)));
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
    fn per_lan_table_preserves_direct_network_and_uses_core_for_wan_overlap() {
        let yaml = include_str!("../../../config.example.yaml").replace(
            "\n  address: 10.88.0.1/24",
            "\n  address: 10.88.0.1/24\n  internal-routes:\n    - destination: 10.0.0.0/8\n      via: 10.88.0.2",
        );
        let config = Config::parse(&yaml).unwrap();
        let (lan, table) = config.internal_route_tables().next().unwrap();
        let plan = route_plan(&config, lan, 7, table);
        assert_eq!(plan.len(), 2);
        assert!(
            plan[0]
                .attributes
                .contains(&RouteAttribute::Gateway(RouteAddress::Inet(
                    "10.88.0.2".parse().unwrap()
                )))
        );
        assert!(plan[0].attributes.contains(&RouteAttribute::Oif(7)));
        assert_eq!(destination(&plan[0]).unwrap().to_string(), "10.0.0.0/8");
        assert_eq!(plan[1].header.kind, RouteType::Throw);
        assert_eq!(destination(&plan[1]).unwrap().to_string(), "10.88.0.0/24");
        assert!(plan.iter().all(|route| route_table(route) == table));
    }
}
