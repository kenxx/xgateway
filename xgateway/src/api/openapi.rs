//! OpenAPI 3.1 management contract. Kept as JSON Schema rather than deriving
//! unbounded `Value` DTOs, so nullable observations and decimal u64s stay exact.
use serde_json::{Map, Value, json};

pub fn document() -> Value {
    let mut schemas = shared_contract()
        .as_object()
        .expect("shared API schemas")
        .clone();
    schemas.insert("Decimal".into(),json!({"type":"string","pattern":"^(0|[1-9][0-9]*)$","description":"Unsigned 64-bit decimal, never a JSON number","examples":["18446744073709551615"]}));
    schemas.insert(
        "Generation".into(),
        json!({"type":"integer","minimum":0,"maximum":4294967295u64}),
    );
    schemas.insert(
        "Auth".into(),
        object(
            &["actor", "role"],
            json!({"actor":string(),"role":{"type":"string","enum":["read","admin"]}}),
        ),
    );
    schemas.insert("Error".into(),object(&["error"],json!({"error":object(&["code","message","details","request_id"],json!({"code":error_codes(),"message":string(),"details":{},"request_id":string()}))})));
    schemas.insert("OperationError".into(),object(&["code","message","details","http_status"],json!({"code":error_codes(),"message":string(),"details":{},"http_status":{"type":"integer","minimum":400,"maximum":599}})));
    schemas.insert("Operation".into(),object(&["id","type","status","phase","actor","request_id","created_at","started_at","finished_at","base_generation","target_generation","result","error"],json!({"id":string(),"type":string(),"status":{"enum":["pending","running","succeeded","failed"]},"phase":{"enum":["queued","preparing","committing","executing","done"]},"actor":string(),"request_id":string(),"created_at":timestamp(),"started_at":nullable(timestamp()),"finished_at":nullable(timestamp()),"base_generation":nullable(reference("Generation")),"target_generation":nullable(reference("Generation")),"result":{},"error":nullable(reference("OperationError"))})));
    schemas.insert("Target".into(),json!({"oneOf":[object(&["type"],json!({"type":{"enum":["direct","reject","dns","unknown"]},"encoded_target":{"type":"integer","minimum":0,"maximum":65535}})),object(&["type","name"],json!({"type":{"const":"group"},"name":string()}))]}));
    schemas.insert(
        "ResolvedTarget".into(),
        object(
            &["type", "name"],
            json!({"type":{"enum":["node","direct","reject"]},"name":string()}),
        ),
    );
    schemas.insert("NodePreview".into(),object(&["status","node","target","candidates","missing_inputs","reason","trace"],json!({"status":{"enum":["determined","indeterminate","unavailable","not_applicable"]},"node":nullable(string()),"target":nullable(reference("ResolvedTarget")),"candidates":array(string()),"missing_inputs":array(string()),"reason":nullable(string()),"trace":array(json!({"type":"object"}))})));
    schemas.insert("Health".into(),object(&["up","latency_ms","consecutive_failures","last_checked_at","next_check_at","error"],json!({"up":nullable(json!({"type":"boolean"})),"latency_ms":nullable(json!({"type":"integer","minimum":0})),"consecutive_failures":{"type":"integer","minimum":0},"last_checked_at":nullable(timestamp()),"next_check_at":nullable(timestamp()),"error":nullable(string())})));
    schemas.insert("Group".into(),object(&["name","config_generation","type","members","status","selected","selected_source","selection_revision","resolution"],json!({"name":string(),"config_generation":reference("Generation"),"type":{"enum":["select","auto","fallback","lb"]},"members":array(string()),"default":string(),"selected":nullable(string()),"selected_source":{"enum":["api","default"]},"selection_revision":nullable(reference("Decimal")),"status":{"enum":["active","draining"]},"drain_deadline":nullable(timestamp()),"overdue":{"type":"boolean"},"safe_close_delayed":{"type":"boolean"},"listen_port":nullable(port()),"proxy_sessions_open":{"type":"integer","minimum":0},"flow_observations":json!({"type":"object"}),"resolution":reference("NodePreview"),"probe_url":string(),"interval_ms":{"type":"integer","minimum":0},"tolerance_ms":{"type":"integer","minimum":0},"strategy":{"enum":["consistent-hashing","round-robin"]},"available_members":array(string())})));
    schemas.insert("Node".into(),object(&["name","config_generation","status","definition_id","type","server","port","cipher","health","used_by"],json!({"name":string(),"config_generation":reference("Generation"),"status":{"enum":["active","draining"]},"definition_id":nullable(string()),"type":string(),"server":string(),"port":nullable(port()),"cipher":string(),"health":reference("Health"),"used_by":array(string()),"proxy_sessions_open":nullable(json!({"type":"integer","minimum":0})),"payload_from_client_total":nullable(reference("Decimal")),"payload_to_client_total":nullable(reference("Decimal"))})));
    schemas["Node"]["properties"]["proxy_counters_complete"] = json!({"type":"boolean"});
    for field in ["payload_from_client_sample", "payload_to_client_sample"] {
        schemas["Node"]["properties"][field] = nullable(reference("Decimal"));
    }
    schemas.insert("Rule".into(),object(&["index","text","kind","config_generation","target","counters"],json!({"index":{"type":"integer","minimum":0,"maximum":65535},"text":string(),"kind":{"enum":["final","domain","domain_suffix","domain_keyword","domain_regex","ip_cidr","geoip","geosite","rule_set","unknown"]},"config_generation":reference("Generation"),"target":reference("Target"),"counters":reference("RuleCounters")})));
    schemas.insert("Provider".into(),loose_object(json!({"name":string(),"type":string(),"behavior":nullable(string()),"source":json!({"type":"object","properties":{"kind":{"enum":["file","url"]},"path":nullable(string()),"url":nullable(string())}}),"via":string(),"loaded_sha256":nullable(string()),"loaded_at":nullable(timestamp()),"last_attempt_at":nullable(timestamp()),"next_update_at":nullable(timestamp()),"interval_ms":{"type":"integer","minimum":0},"entries":nullable(json!({"type":"integer","minimum":0})),"size_bytes":nullable(reference("Decimal")),"status":{"enum":["ok","stale","failed"]},"last_error":nullable(string())})));
    schemas.insert("Flow".into(),loose_object(json!({"id":string(),"kind":{"enum":["proxy_session","flow_observation"]},"protocol":{"enum":["tcp","udp"]},"client":address(),"destination":address(),"state":{"enum":["connecting","active","terminating","closed","observed"]},"created_at":nullable(timestamp()),"last_activity_at":nullable(timestamp()),"config_generation":nullable(reference("Generation")),"rule":nullable(json!({"type":"object","properties":{"index":{"type":"integer","minimum":0,"maximum":65535},"text":string()}})),"target":reference("Target"),"node":nullable(string()),"node_definition_id":nullable(string()),"domain":nullable(string()),"domain_source":nullable(string()),"attribution":{"enum":["known","unattributed"]},"payload_from_client_total":nullable(reference("Decimal")),"payload_to_client_total":nullable(reference("Decimal")),"stale_generation":nullable(json!({"type":"boolean"})),"flow_cache_present":nullable(json!({"type":"boolean"})),"can_terminate":{"type":"boolean"},"termination_unavailable_reason":nullable(string()),"first_observed_at":nullable(timestamp()),"last_observed_at":nullable(timestamp()),"cache_expires_at":nullable(timestamp())})));
    schemas.insert("DnsMapping".into(),loose_object(json!({"ip":ipv4(),"domain":nullable(string()),"target":reference("Target"),"rule":nullable(json!({"type":"object"})),"config_generation":nullable(reference("Generation")),"published_at":nullable(timestamp()),"expires_at":nullable(timestamp()),"ttl_remaining_ms":{"type":"integer","minimum":0},"conflict":{"type":"boolean"},"previous":nullable(json!({"type":"object"})),"attribution":{"enum":["known","unattributed"]}})));
    schemas.insert("DnsUpstream".into(),loose_object(json!({"name":string(),"via":string(),"servers":array(loose_object(json!({"address":string(),"up":nullable(json!({"type":"boolean"})),"last_response_at":nullable(timestamp()),"latency_ms":nullable(json!({"type":"integer","minimum":0})),"queries_total":reference("Decimal"),"timeouts_total":reference("Decimal"),"failures_total":reference("Decimal"),"counter_epoch":string()})))})));
    schemas.insert("DhcpLease".into(),loose_object(json!({"kind":{"enum":["lease","reservation","guard"]},"lease_id":nullable(string()),"mac":mac(),"ip":ipv4(),"hostname":nullable(string()),"static_binding":{"type":"boolean"},"granted_at":nullable(timestamp()),"expires_at":nullable(timestamp()),"hold_until":nullable(timestamp()),"can_revoke":{"type":"boolean"},"client_id_fingerprint":nullable(string())})));
    schemas.insert("Change".into(),loose_object(json!({"id":reference("Decimal"),"time":timestamp(),"kind":{"enum":["config","selection","provider","node","host","flow","dns","dhcp","operation"]},"action":string(),"actor":string(),"credential_revision":nullable(string()),"request_id":nullable(string()),"operation_id":nullable(string()),"config_generation":reference("Generation"),"control_revision":reference("Decimal"),"target":{},"before":{},"after":{},"outcome":{"enum":["applied","failed","interrupted","noop"]},"error":nullable(reference("OperationError"))})));
    for (name, item) in [
        ("Groups", "Group"),
        ("Nodes", "Node"),
        ("Rules", "Rule"),
        ("Providers", "Provider"),
        ("Flows", "Flow"),
        ("DnsMappings", "DnsMapping"),
        ("DnsCaches", "DnsCache"),
        ("DnsUpstreams", "DnsUpstream"),
        ("DhcpLeases", "DhcpLease"),
        ("Changes", "Change"),
    ] {
        schemas.insert(name.into(), list_schema(item));
    }
    schemas.insert(
        "LanInterface".into(),
        object(
            &["lan_id", "name", "interface", "address"],
            json!({"lan_id":string(),"name":string(),"interface":string(),"address":string()}),
        ),
    );
    schemas.insert("DhcpPool".into(), object(&["lan_id", "start", "end", "size", "active_dynamic", "active_static_in_pool", "offers", "held_by_guards", "reserved_in_pool", "unavailable_unique_ips"], json!({"lan_id":string(),"start":ipv4(),"end":ipv4(),"size":{"type":"integer","minimum":0},"active_dynamic":{"type":"integer","minimum":0},"active_static_in_pool":{"type":"integer","minimum":0},"offers":{"type":"integer","minimum":0},"held_by_guards":{"type":"integer","minimum":0},"reserved_in_pool":{"type":"integer","minimum":0},"unavailable_unique_ips":{"type":"integer","minimum":0}})));
    schemas["DhcpLease"]["properties"]["lan_id"] = string();
    schemas["DhcpLease"]["required"] = json!(["lan_id"]);
    schemas["DhcpLeases"]["properties"]["pools"] = array(reference("DhcpPool"));
    schemas["DhcpLeases"]["properties"]["pool"] = nullable(reference("DhcpPool"));
    schemas["DhcpLeases"]["description"] = json!(
        "Rows and pools are scoped by stable LAN names. Without lan, rows span all LANs and pool is null when multiple pools are returned; pools always contains each selected LAN pool."
    );
    schemas.insert("System".into(),read_object(json!({"version":string(),"git_commit":string(),"started_at":timestamp(),"uptime_ms":{"type":"integer","minimum":0},"kernel":nullable(string()),"api_version":{"const":"v1"},"config":json!({"type":"object"}),"interfaces":json!({"type":"object"}),"capabilities":json!({"type":"object","properties":{"terminate_tcp":{"type":"boolean"},"terminate_udp":{"type":"boolean"},"generation_scoped_stats":{"type":"boolean"},"candidate_commit":{"type":"boolean"},"sse_replay":{"type":"boolean"}}}),"termination_guards":json!({"type":"object"}),"events":json!({"type":"object","properties":{"epoch":string(),"pruned_through":reference("Decimal"),"published_frontier":reference("Decimal")}})})));
    schemas.insert("SystemHealth".into(),read_object(json!({"status":{"enum":["ok","degraded","failed"]},"components":json!({"type":"object","additionalProperties":{"type":"object","properties":{"status":{"enum":["ok","degraded","failed"]},"message":nullable(string()),"checked_at":nullable(timestamp())}}})})));
    schemas.insert("Host".into(),read_object(json!({"checked_at":timestamp(),"config_generation":reference("Generation"),"in_sync":nullable(json!({"type":"boolean"})),"sysctl":array(json!({"type":"object"})),"policy_routing":json!({"type":"object"}),"nftables":json!({"type":"object"}),"tc":array(json!({"type":"object"})),"termination_enforcement":json!({"type":"object"}),"bpf_maps":array(json!({"type":"object"}))})));
    schemas.insert("Config".into(),read_object(json!({"config":json!({"type":"object","description":"Current effective configuration; passwords/tokens/URL credentials omitted by schema"}),"config_generation":reference("Generation"),"loaded_at":nullable(timestamp()),"source_sha256":nullable(string()),"candidate_digest":nullable(string()),"source_error":nullable(string()),"source_changed":nullable(json!({"type":"boolean"})),"dependency_changed":nullable(json!({"type":"boolean"})),"persistent_overrides":json!({"type":"object"})})));
    schemas.insert("Stats".into(),read_object(json!({"counter_epoch":string(),"counter_since":timestamp(),"sample_started_at":timestamp(),"sample_completed_at":timestamp(),"proxy":json!({"type":"object","properties":{"sessions_open":json!({"type":"object"}),"sessions_created_total":reference("Decimal"),"sessions_closed_total":reference("Decimal"),"stale_generation_sessions_open":{"type":"integer","minimum":0},"payload_from_client_total":reference("Decimal"),"payload_to_client_total":reference("Decimal")}}),"flow_observations":json!({"type":"object"}),"dataplane":json!({"type":"object","properties":{"scope":{"const":"lan_ingress"},"packets_total":nullable(reference("Decimal")),"l3_bytes_total":nullable(reference("Decimal")),"unattributed_packets_total":nullable(reference("Decimal")),"lost_packets_total":reference("Decimal"),"lost_l3_bytes_total":reference("Decimal"),"lost_flow_observations_created_total":reference("Decimal"),"rule_counters_complete":{"type":"boolean"}}}),"dns":json!({"type":"object","properties":{"queries_total":reference("Decimal"),"cache_hits_total":reference("Decimal"),"aaaa_suppressed_total":reference("Decimal"),"decisions_total":reference("Decimal"),"decision_overflow_total":reference("Decimal"),"decision_counts_complete":{"type":"boolean"},"mapping_conflicts_total":reference("Decimal")}}),"dhcp":json!({"type":"object"}),"termination_guards":json!({"type":"object"})})));
    schemas.insert("DnsTransportAttempt".into(), object(&["server","protocol","via","node","node_definition_id","status","error_code"], json!({"server":string(),"protocol":{"enum":["tcp","udp","dot","doh"]},"via":string(),"node":nullable(string()),"node_definition_id":nullable(string()),"status":{"enum":["succeeded","failed"]},"error_code":nullable(json!({"enum":["node_selection_failed","transport_failed","diagnostic_cancelled","target_rejected"]}))})));
    schemas.insert("DnsDiagnostic".into(), loose_object(json!({"upstream":string(),"used_nodes":array(string()),"transport_attempts":array(reference("DnsTransportAttempt")),"transport_attempts_truncated":{"type":"boolean"}})));
    schemas.insert("Match".into(),read_object(json!({"input":json!({"type":"object"}),"config_generation":reference("Generation"),"control_revision":reference("Decimal"),"scope":{"enum":["ordered_rule_decision","domain_only","rule_lookup","packet_preview","diagnostic_dns_resolution"]},"match_status":{"enum":["determined","incomplete"]},"matched":nullable(json!({"type":"object"})),"missing_inputs":array(string()),"blocking_rules":array(json!({"type":"integer","minimum":0,"maximum":65535})),"target":nullable(reference("Target")),"effective_source":string(),"post_decision_action":string(),"dns_mapping":nullable(reference("DnsMapping")),"trace":array(json!({"type":"object"})),"node_preview":reference("NodePreview"),"answers":array(json!({"type":"object"})),"truncated":{"type":"boolean"},"diagnostic":reference("DnsDiagnostic")})));
    schemas["System"]["properties"]["config_memory"] = json!({"type":"object","properties":{
        "accounting":{"enum":["estimated_unique_objects"]},"budget_bytes":reference("Decimal"),"used_estimated_bytes":reference("Decimal"),"reserved_bytes":reference("Decimal"),"available_estimated_bytes":reference("Decimal"),"over_budget":{"type":"boolean"},"retained_generations":{"type":"integer","minimum":0},"retired_grace_ms":reference("Decimal"),"preparations_available":{"type":"integer","minimum":0},"reference_scan_pending":{"type":"boolean"}}});
    schemas["System"]["properties"]["interfaces"] = object(
        &["lans", "lan", "wan"],
        json!({
            "lans":array(reference("LanInterface")),
            "lan":nullable(object(&["name", "address"], json!({"name":string(),"address":string()}))),
            "wan":object(&["name"], json!({"name":string()}))
        }),
    );
    schemas["Host"]["properties"]["lan_interfaces"] = array(loose_object(
        json!({"name":string(),"interface":string(),"expected_address":string(),"address_present":nullable(json!({"type":"boolean"})),"link_up":nullable(json!({"type":"boolean"})),"address_owned":nullable(json!({"type":"boolean"})),"link_owned":nullable(json!({"type":"boolean"})),"wan_overlap":nullable(json!({"type":"boolean"})),"in_sync":nullable(json!({"type":"boolean"})),"error":nullable(string())}),
    ));
    schemas["Config"]["properties"]["config"]["properties"] = json!({"lans":array(loose_object(json!({"name":string(),"interface":string(),"address":string(),"dhcp":{"type":"object"}}))),"lan":nullable(json!({"type":"object"})),"dhcp":nullable(json!({"type":"object"}))});
    schemas.insert("EmptyRequest".into(), object(&[], json!({})));
    schemas.insert(
        "ExpectedGeneration".into(),
        object(
            &["expected_generation"],
            json!({"expected_generation":reference("Generation")}),
        ),
    );
    schemas.insert(
        "ReloadRequest".into(),
        object(
            &["candidate_id", "expected_generation"],
            json!({"candidate_id":string(),"expected_generation":reference("Generation")}),
        ),
    );
    schemas.insert("SelectionRequest".into(),object(&["member","expected_generation","expected_selection_revision"],json!({"member":string(),"expected_generation":reference("Generation"),"expected_selection_revision":reference("Decimal")})));
    schemas.insert(
        "ReconcileRequest".into(),
        object(
            &["dry_run", "expected_generation"],
            json!({"dry_run":{"type":"boolean"},"expected_generation":reference("Generation")}),
        ),
    );
    schemas.insert("FlowFilter".into(),object(&[],json!({"kind":{"const":"proxy_session"},"protocol":{"enum":["tcp","udp"]},"client_ip":ipv4(),"destination_ip":ipv4(),"target":string(),"node":string(),"config_generation":reference("Generation"),"stale":{"type":"boolean"},"state":{"enum":["connecting","active","terminating","closed"]}})));
    schemas.insert("TerminateRequest".into(),json!({"oneOf":[object(&["dry_run","ids"],json!({"dry_run":{"type":"boolean"},"ids":{"type":"array","items":string(),"minItems":1,"maxItems":1000,"uniqueItems":true}})),object(&["dry_run","expected_generation","filter","max_sessions"],json!({"dry_run":{"type":"boolean"},"expected_generation":reference("Generation"),"filter":reference("FlowFilter"),"max_sessions":{"type":"integer","minimum":1,"maximum":1000},"all":{"type":"boolean","description":"Required true for an empty filter"}}))]}));

    for name in ["Group", "Node"] {
        schemas[name]["properties"]["meta"] = reference("Meta");
    }
    let mut paths = Map::new();
    let mut traffic = read(
        "Traffic",
        vec![
            query("from", json!({"type":"integer","minimum":0}), false),
            query("to", json!({"type":"integer","minimum":0}), false),
            query(
                "interval",
                json!({"type":"integer","enum":[60,300,900,3600,86400],"default":3600}),
                false,
            ),
            query(
                "top",
                json!({"type":"integer","minimum":1,"maximum":1000,"default":100}),
                false,
            ),
            query("lan", string(), false),
            query("ip", ipv4(), false),
            query("client_id", string(), false),
            query("node", string(), false),
            query("user_id", string(), false),
            query("destination_ip", ipv4(), false),
            query("domain", string(), false),
        ],
    );
    traffic["description"] = json!(
        "Persistent LAN+IP client and selected proxy node accounting. Total bytes use LAN IPv4 L3; proxy/node bytes use client payload. Minutes retained up to 48 hours/120000 rows, hours up to 31 days/50000 rows; database pressure may shorten history. status.history_complete=false identifies queries affected by capacity pruning. Unix-second from is rounded down to a minute; requested range <=31 days, <=1440 graph points. from before the hour containing now minus 31 days is rejected with 400. Ranges starting before minute retention require interval >=3600 and expand old partial boundary hours to whole hours; returned from/to are effective bounds. User attribution is captured with samples. node filters select proxy rows only. destinations contains a separate bounded LAN IPv4 L3 breakdown by client and remote IPv4. DNS domains are collection-time candidates, not verified websites. destination_ip/domain only filter this breakdown; it is unavailable with node/user filters. Destination collection starts on upgrade, with started_at and explicit incomplete/unattributed status. top limits rankings, never totals. Lifetime counters survive history retention and daemon restarts. New identities beyond lifetime quotas contribute to durable unattributed counters with status.attribution_limited=true."
    );
    add(&mut paths, "/traffic", "get", traffic);
    for (path, schema) in [
        ("/system", "System"),
        ("/system/health", "SystemHealth"),
        ("/system/host", "Host"),
        ("/config", "Config"),
        ("/stats", "Stats"),
    ] {
        add(&mut paths, path, "get", read(schema, vec![]));
    }
    let mut auth = read("Auth", vec![]);
    auth["description"] = json!(
        "Authenticated actor and read/admin role only; no credential revision or runtime view metadata. No query parameters accepted."
    );
    add(&mut paths, "/auth", "get", auth);
    add(
        &mut paths,
        "/operations/{id}",
        "get",
        read("Operation", vec![path_param("id")]),
    );
    add(
        &mut paths,
        "/groups",
        "get",
        read(
            "Groups",
            combine(
                pagination(),
                vec![
                    enumeration("status", &["active", "draining"]),
                    enumeration("type", &["select", "auto", "fallback", "lb"]),
                    query("name", string(), false),
                ],
            ),
        ),
    );
    add(
        &mut paths,
        "/groups/{name}",
        "get",
        read(
            "Group",
            vec![
                path_param("name"),
                query("generation", reference("Generation"), false),
            ],
        ),
    );
    add(
        &mut paths,
        "/nodes",
        "get",
        read(
            "Nodes",
            combine(
                pagination(),
                vec![
                    enumeration("status", &["active", "draining"]),
                    query("up", json!({"type":"boolean"}), false),
                    enumeration("health", &["unknown"]),
                ],
            ),
        ),
    );
    add(
        &mut paths,
        "/nodes/{name}",
        "get",
        read(
            "Node",
            vec![
                path_param("name"),
                query("generation", reference("Generation"), false),
            ],
        ),
    );
    add(
        &mut paths,
        "/rules",
        "get",
        read(
            "Rules",
            combine(
                pagination(),
                vec![
                    query("generation", reference("Generation"), false),
                    query("target", string(), false),
                ],
            ),
        ),
    );
    let mut matching = read(
        "Match",
        vec![
            query("domain", string(), false),
            query("ip", ipv4(), false),
            query("client_ip", ipv4(), false),
            enumeration("protocol", &["tcp", "udp"]),
            query("dst_port", port(), false),
            query("resolve", json!({"type":"boolean","default":false}), false),
        ],
    );
    matching["description"] = json!(
        "At least domain or ip is required. resolve=true requires admin, domain, no ip; independent 5-second resolver, no cache/DNS_IP/FLOW/health/counter/RR writes. Domain-only preview with earlier IP rules is incomplete. Packet preview passes configured LAN prefixes through Linux routing; only the ingress LAN gateway at port 53 uses the DNS listener. In multiple LANs, gateway:53 requires client_ip within a configured LAN to identify ingress; otherwise match_status is incomplete, target is null, and missing_inputs contains client_ip. Non-LAN DNS/53 and proxy UDP/443 QUIC are also previewed."
    );
    matching["x-role-if-resolve"] = json!("admin");
    add(&mut paths, "/rules/match", "get", matching);
    add(
        &mut paths,
        "/rule-providers",
        "get",
        read("Providers", pagination()),
    );
    add(
        &mut paths,
        "/flows",
        "get",
        read("Flows", combine(pagination(), flow_filters())),
    );
    add(
        &mut paths,
        "/dns/mappings",
        "get",
        read(
            "DnsMappings",
            combine(
                pagination(),
                vec![
                    query("ip", ipv4(), false),
                    query("domain", string(), false),
                    query("target", string(), false),
                    query("conflict", json!({"type":"boolean"}), false),
                ],
            ),
        ),
    );
    add(
        &mut paths,
        "/dns/cache",
        "get",
        read(
            "DnsCaches",
            combine(
                pagination(),
                vec![
                    query("domain", string(), false),
                    query("type", string(), false),
                    query("upstream", string(), false),
                ],
            ),
        ),
    );
    add(
        &mut paths,
        "/dns/upstreams",
        "get",
        read("DnsUpstreams", pagination()),
    );
    add(
        &mut paths,
        "/dhcp/leases",
        "get",
        read(
            "DhcpLeases",
            combine(
                pagination(),
                vec![
                    query("lan", string(), false),
                    query("mac", mac(), false),
                    query("ip", ipv4(), false),
                    enumeration("kind", &["lease", "reservation", "guard"]),
                ],
            ),
        ),
    );
    add(
        &mut paths,
        "/changes",
        "get",
        read(
            "Changes",
            combine(
                pagination(),
                vec![
                    enumeration(
                        "kind",
                        &[
                            "config",
                            "selection",
                            "provider",
                            "node",
                            "host",
                            "flow",
                            "dns",
                            "dhcp",
                            "operation",
                        ],
                    ),
                    query("actor", string(), false),
                    query("operation_id", string(), false),
                    query("since", timestamp(), false),
                    query("until", timestamp(), false),
                ],
            ),
        ),
    );
    let mut events = read(
        "System",
        vec![
            query(
                "types",
                json!({"type":"string","description":"Comma-separated event families: config,provider,selection,node,host,flow,dns,dhcp,operation"}),
                false,
            ),
            json!({"name":"Last-Event-ID","in":"header","required":false,"schema":{"type":"string","pattern":"^[^:]+:[0-9]+$"}}),
        ],
    );
    events["responses"]["200"] = json!({"description":"Ordered durable event replay followed by live SSE. IDs are event_epoch:decimal_change_id. stream.ready/checkpoint advance watermarks; heartbeat has no ID. Buffer <=512 events/1MiB; replay <=30s; writes <=10s; resync-required closes on overflow.","content":{"text/event-stream":{"schema":{"type":"string"}}}});
    add(&mut paths, "/events", "get", events);
    for (path, request, parameters) in [
        ("/config/validate", "EmptyRequest", vec![]),
        ("/config/reload", "ReloadRequest", vec![]),
        ("/system/host/reconcile", "ReconcileRequest", vec![]),
        (
            "/groups/{name}/healthcheck",
            "ExpectedGeneration",
            vec![path_param("name")],
        ),
        (
            "/nodes/{name}/healthcheck",
            "ExpectedGeneration",
            vec![path_param("name")],
        ),
        (
            "/rule-providers/{name}/update",
            "ExpectedGeneration",
            vec![path_param("name")],
        ),
        ("/rule-providers/update", "ExpectedGeneration", vec![]),
        ("/flows/terminate", "TerminateRequest", vec![]),
    ] {
        add(&mut paths, path, "post", write(Some(request), parameters));
    }
    add(
        &mut paths,
        "/groups/{name}/selection",
        "put",
        write(Some("SelectionRequest"), vec![path_param("name")]),
    );
    add(
        &mut paths,
        "/groups/{name}/selection",
        "delete",
        write(
            None,
            vec![
                path_param("name"),
                query("expected_generation", reference("Generation"), true),
                query("expected_selection_revision", reference("Decimal"), true),
            ],
        ),
    );
    add(
        &mut paths,
        "/flows/{id}",
        "delete",
        write(None, vec![path_param("id")]),
    );
    let mut dns_delete = write(
        None,
        vec![
            query("domain", string(), false),
            query("type", string(), false),
            query("all", json!({"type":"boolean"}), false),
        ],
    );
    dns_delete["description"] = json!(
        "Exact normalized domain, optional qtype. Without domain, all=true is required; clears response cache only, revision prevents old in-flight queries reinserting cleared responses."
    );
    add(&mut paths, "/dns/cache", "delete", dns_delete);
    add(
        &mut paths,
        "/dhcp/leases/{mac}",
        "delete",
        write(
            None,
            vec![
                json!({"name":"mac","in":"path","required":true,"schema":mac()}),
                query(
                    "lan",
                    json!({"type":"string","description":"Stable LAN name. Required when multiple LANs are configured; omitted only for a single LAN."}),
                    false,
                ),
                query("expected_lease_id", string(), true),
            ],
        ),
    );
    json!({"openapi":"3.1.0","jsonSchemaDialect":"https://json-schema.org/draft/2020-12/schema","info":{"title":"xgateway management API","version":"v1","description":"API design v0.2. All writes return durable Operation; HTTP 200 with status=failed is a terminal operation failure. Cumulative u64s and revisions are decimal strings. Observations may be null. Config files remain the source of configuration; no upload/editor endpoint."},"servers":[{"url":"/api/v1"}],"security":[{"bearerAuth":[]}],"paths":paths,"components":{"securitySchemes":{"bearerAuth":{"type":"http","scheme":"bearer","description":"TCP bearer token read/admin; root UDS SO_PEERCRED identity is admin"}},"schemas":schemas}})
}
fn reference(name: &str) -> Value {
    json!({"$ref":format!("#/components/schemas/{name}")})
}
fn string() -> Value {
    json!({"type":"string"})
}
fn timestamp() -> Value {
    json!({"type":"string","format":"date-time"})
}
fn ipv4() -> Value {
    json!({"type":"string","format":"ipv4"})
}
fn mac() -> Value {
    json!({"type":"string","pattern":"^([0-9a-f]{2}:){5}[0-9a-f]{2}$"})
}
fn port() -> Value {
    json!({"type":"integer","minimum":1,"maximum":65535})
}
fn nullable(schema: Value) -> Value {
    json!({"anyOf":[schema,{"type":"null"}]})
}
fn array(schema: Value) -> Value {
    json!({"type":"array","items":schema})
}
fn object(required: &[&str], properties: Value) -> Value {
    json!({"type":"object","required":required,"properties":properties,"additionalProperties":false})
}
fn loose_object(properties: Value) -> Value {
    json!({"type":"object","properties":properties,"additionalProperties":true})
}
fn read_object(mut properties: Value) -> Value {
    properties["meta"] = reference("Meta");
    json!({"type":"object","required":["meta"],"properties":properties,"additionalProperties":true})
}
fn address() -> Value {
    object(&["ip", "port"], json!({"ip":ipv4(),"port":port()}))
}
fn shared_contract() -> Value {
    serde_json::from_str(include_str!("../../../web/src/api/contract.json"))
        .expect("valid shared API contract")
}
fn list_schema(item: &str) -> Value {
    let mut schema = shared_contract()["PageEnvelope"].clone();
    schema["properties"]["items"] = array(reference(item));
    schema
}
fn error_codes() -> Value {
    json!({"type":"string","enum":["invalid_argument","request_timeout","cursor_query_mismatch","unauthorized","forbidden","not_found","group_not_found","node_not_found","session_not_found","lease_not_found","member_not_found","generation_conflict","selection_conflict","lease_conflict","source_changed","idempotency_conflict","group_not_selectable","candidate_consumed","event_history_expired","event_epoch_mismatch","lease_static","operation_in_progress","candidate_expired","cursor_expired","session_instance_expired","config_invalid","config_apply_failed","restart_required","cannot_terminate_direct","cannot_terminate_observation","resource_limit","internal","feature_unavailable","not_ready","termination_guard_full","dependency_unavailable","interrupted"]})
}
fn query(name: &str, schema: Value, required: bool) -> Value {
    json!({"name":name,"in":"query","required":required,"schema":schema})
}
fn path_param(name: &str) -> Value {
    json!({"name":name,"in":"path","required":true,"schema":string()})
}
fn enumeration(name: &str, values: &[&str]) -> Value {
    query(name, json!({"type":"string","enum":values}), false)
}
fn pagination() -> Vec<Value> {
    vec![
        query(
            "limit",
            json!({"type":"integer","minimum":1,"maximum":1000,"default":100}),
            false,
        ),
        query(
            "cursor",
            json!({"type":"string","description":"Signed frozen snapshot cursor bound to actor/query/endpoint/instance; expires in 60s, limit may change"}),
            false,
        ),
    ]
}
fn combine(mut left: Vec<Value>, right: Vec<Value>) -> Vec<Value> {
    left.extend(right);
    left
}
fn flow_filters() -> Vec<Value> {
    vec![
        enumeration("kind", &["proxy_session", "flow_observation"]),
        enumeration("protocol", &["tcp", "udp"]),
        query("client_ip", ipv4(), false),
        query("destination_ip", ipv4(), false),
        query("target", string(), false),
        query("node", string(), false),
        query("config_generation", reference("Generation"), false),
        query("stale", json!({"type":"boolean"}), false),
        enumeration(
            "state",
            &["connecting", "active", "terminating", "closed", "observed"],
        ),
    ]
}
fn errors() -> Map<String, Value> {
    [400,401,403,404,409,410,422,429,500,501,503].into_iter().map(|status|(status.to_string(),json!({"description":"Structured API error before operation acceptance","content":{"application/json":{"schema":reference("Error")}}}))).collect()
}
fn read(schema: &str, parameters: Vec<Value>) -> Value {
    let mut responses = errors();
    responses.insert("200".into(),json!({"description":"Captured read response","headers":{"X-Request-ID":{"schema":string()},"Cache-Control":{"schema":{"const":"no-store"}}},"content":{"application/json":{"schema":reference(schema)}}}));
    if schema == "SystemHealth" {
        responses.insert("503".into(),json!({"description":"Core dataplane/storage failure","content":{"application/json":{"schema":reference("SystemHealth")}}}));
    }
    json!({"x-required-role":"read","parameters":parameters,"responses":responses})
}
fn write(body: Option<&str>, mut parameters: Vec<Value>) -> Value {
    parameters.push(query(
        "wait",
        json!({"type":"integer","minimum":0,"maximum":30,"default":0}),
        false,
    ));
    parameters.push(json!({"name":"Idempotency-Key","in":"header","required":false,"schema":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[ -~]+$"},"description":"Actor-scoped 90-day replay. Same key+method+path+business parameters/body returns original operation; wait and request ID excluded."}));
    parameters.push(json!({"name":"X-Request-ID","in":"header","required":false,"schema":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[ -~]+$"}}));
    let mut responses = errors();
    for status in ["200", "202"] {
        responses.insert(status.into(),json!({"description":if status=="200"{"Terminal operation; inspect status, including failed"}else{"Accepted pending/running operation"},"headers":{"Location":{"schema":string()},"Retry-After":{"schema":{"type":"integer"}},"X-Request-ID":{"schema":string()}},"content":{"application/json":{"schema":reference("Operation")}}}));
    }
    responses.insert("408".into(), json!({"description":"Request body exceeded the 10-second deadline before operation acceptance","content":{"application/json":{"schema":reference("Error")}}}));
    let mut operation = json!({"x-required-role":"admin","parameters":parameters,"responses":responses,"description":"Accepted writes survive client disconnect; maximum JSON body 256KiB; unknown fields and duplicate JSON keys rejected."});
    if let Some(body) = body {
        operation["requestBody"] =
            json!({"required":true,"content":{"application/json":{"schema":reference(body)}}});
    }
    operation
}
fn add(paths: &mut Map<String, Value>, path: &str, method: &str, operation: Value) {
    paths.entry(path.to_owned()).or_insert_with(|| json!({}))[method] = operation;
}

#[cfg(test)]
pub(crate) fn validate_fixture(value: &Value, name: &str) -> bool {
    let schemas = document()["components"]["schemas"].clone();
    tests::conforms(value, &schemas[name], &schemas)
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn conforms(value: &Value, schema: &Value, schemas: &Value) -> bool {
        if let Some(reference) = schema["$ref"].as_str() {
            return conforms(
                value,
                &schemas[reference.rsplit('/').next().unwrap()],
                schemas,
            );
        }
        if let Some(variants) = schema["anyOf"].as_array() {
            return variants
                .iter()
                .any(|variant| conforms(value, variant, schemas));
        }
        if let Some(variants) = schema["enum"].as_array()
            && !variants.contains(value)
        {
            return false;
        }
        match schema["type"].as_str() {
            Some("null") => value.is_null(),
            Some("boolean") => value.is_boolean(),
            Some("string") => value.as_str().is_some_and(|text| {
                schema["pattern"]
                    .as_str()
                    .is_none_or(|pattern| regex::Regex::new(pattern).unwrap().is_match(text))
            }),
            Some("integer") => value.as_u64().is_some(),
            Some("array") => value.as_array().is_some_and(|items| {
                items
                    .iter()
                    .all(|item| conforms(item, &schema["items"], schemas))
            }),
            Some("object") => value.as_object().is_some_and(|object| {
                (schema["additionalProperties"] != false
                    || object
                        .keys()
                        .all(|key| schema["properties"].get(key).is_some()))
                    && schema["required"].as_array().is_none_or(|required| {
                        required
                            .iter()
                            .all(|key| object.contains_key(key.as_str().unwrap()))
                    })
                    && schema["properties"].as_object().is_none_or(|properties| {
                        properties.iter().all(|(key, schema)| {
                            object
                                .get(key)
                                .is_none_or(|value| conforms(value, schema, schemas))
                        })
                    })
            }),
            _ => true,
        }
    }

    #[test]
    fn rendered_list_fixture_obeys_shared_contract_and_rejects_drift() {
        use crate::api::{
            snapshots::SnapshotCache,
            views::{Query, ReadMeta, ReadView},
        };
        use std::{collections::BTreeMap, sync::Arc};
        let config =
            crate::config::Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        let rules = crate::rules::Rules::compile(
            &["MATCH,DIRECT".into()],
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        let meta = ReadMeta {
            instance_id: "fixture".into(),
            config_generation: 1,
            control_revision: u64::MAX,
            observed_at: "2026-10-20T00:00:00Z".into(),
            updating: false,
        };
        let view = ReadView::new(
            meta.clone(),
            Arc::new(config),
            Arc::new(rules),
            BTreeMap::new(),
        );
        let mut page = SnapshotCache::new("fixture")
            .page(
                "admin",
                "/rules",
                &Query::new(),
                50,
                None,
                Some(view.list("/rules", &Query::new()).unwrap()),
                &meta,
            )
            .unwrap();
        let schemas = document()["components"]["schemas"].clone();
        assert!(conforms(&page, &schemas["Rules"], &schemas));
        page["items"][0]["counters"]["proxy_sessions_open"] = json!(2);
        page["items"][0]["counters"]["dns_decisions_complete"] = json!(false);
        assert!(conforms(&page, &schemas["Rules"], &schemas));
        page["items"][0]["counters"]["proxy_sessions_open"] = json!("2");
        assert!(!conforms(&page, &schemas["Rules"], &schemas));
        page["items"][0]["counters"]["proxy_sessions_open"] = json!(2);
        page["items"][0]["counters"]["dns_decisions_complete"] = json!(1);
        assert!(!conforms(&page, &schemas["Rules"], &schemas));
        page["items"][0]["counters"]["dns_decisions_complete"] = json!(false);
        page.as_object_mut().unwrap().remove("snapshot");
        assert!(!conforms(&page, &schemas["Rules"], &schemas));
    }

    #[test]
    fn dns_cache_fixture_preserves_string_answers_and_required_query_flags() {
        let record = crate::dns::DnsCacheView {
            domain: "example.test".into(),
            record_type: "A".into(),
            class: "IN".into(),
            upstream: "primary".into(),
            answers: vec!["192.0.2.1".into()],
            recursion_desired: true,
            checking_disabled: false,
            dnssec_ok: false,
            edns_present: true,
            cached_at: 1,
            expires_at: 2,
            ttl_remaining_ms: 1000,
        };
        let mut row = serde_json::to_value(record).unwrap();
        row["type"] = row.as_object_mut().unwrap().remove("record_type").unwrap();
        for name in ["cached_at", "expires_at"] {
            row[name] = json!("2026-10-20T00:00:00Z");
        }
        let schemas = shared_contract();
        assert!(conforms(&row, &schemas["DnsCache"], &schemas));
        row["answers"] = json!([42]);
        assert!(!conforms(&row, &schemas["DnsCache"], &schemas));
        row["answers"] = json!(["192.0.2.1"]);
        row.as_object_mut().unwrap().remove("edns_present");
        assert!(!conforms(&row, &schemas["DnsCache"], &schemas));
    }

    #[test]
    fn rendered_nodes_keep_sample_contract_after_detail_compaction() {
        use crate::api::views::{Query, ReadMeta, ReadView};
        use std::{collections::BTreeMap, sync::Arc};
        let config =
            crate::config::Config::parse(include_str!("../../../config.example.yaml")).unwrap();
        let node = config.nodes[0].name.clone();
        let rules = crate::rules::Rules::compile(
            &["MATCH,DIRECT".into()],
            &BTreeMap::new(),
            &BTreeMap::new(),
        )
        .unwrap();
        let mut view = ReadView::new(
            ReadMeta {
                instance_id: "fixture".into(),
                config_generation: 1,
                control_revision: 1,
                observed_at: "2026-10-20T00:00:00Z".into(),
                updating: false,
            },
            Arc::new(config),
            Arc::new(rules),
            BTreeMap::new(),
        );
        view.node_definition_ids
            .insert(node.clone(), "definition".into());
        view.node_counters.insert("definition".into(), (10, 20));
        view.node_sessions_open.insert("definition".into(), 2);
        for complete in [true, false] {
            view.proxy_counters_complete = complete;
            let rows = view.list("/nodes", &Query::new()).unwrap().items;
            let row = rows.iter().find(|row| row["name"] == node).unwrap();
            assert!(validate_fixture(row, "Node"));
            assert_eq!(row["payload_from_client_sample"], "10");
            assert_eq!(row["proxy_sessions_open"], 2);
            assert_eq!(row["proxy_counters_complete"], complete);
            assert_eq!(
                row["payload_from_client_total"],
                if complete { json!("10") } else { Value::Null }
            );
            let mut invalid = row.clone();
            invalid["payload_from_client_sample"] = json!(10);
            assert!(!validate_fixture(&invalid, "Node"));
        }
    }

    #[test]
    fn entire_contract_roles_conditions_counters_and_nullability_are_exposed() {
        let document = document();
        assert_eq!(document["openapi"], "3.1.0");
        let paths = document["paths"].as_object().unwrap();
        assert_eq!(paths.len(), 33);
        assert_eq!(
            document["paths"]["/groups/{name}/selection"]["put"]["x-required-role"],
            "admin"
        );
        assert_eq!(
            document["paths"]["/rules/match"]["get"]["x-role-if-resolve"],
            "admin"
        );
        assert_eq!(
            document["components"]["schemas"]["Decimal"]["type"],
            "string"
        );
        assert_eq!(
            document["components"]["schemas"]["Health"]["properties"]["up"]["anyOf"][1]["type"],
            "null"
        );
        assert_eq!(
            document["components"]["schemas"]["ReloadRequest"]["additionalProperties"],
            false
        );
        let codes = document["components"]["schemas"]["Error"]["properties"]["error"]["properties"]
            ["code"]["enum"]
            .as_array()
            .unwrap();
        for code in ["session_not_found", "lease_not_found"] {
            assert!(codes.contains(&json!(code)));
        }
        assert_eq!(
            document["components"]["schemas"]["DnsTransportAttempt"]["properties"]["error_code"]["anyOf"]
                [0]["enum"][2],
            "diagnostic_cancelled"
        );
        for (path, item) in paths {
            for (method, operation) in item.as_object().unwrap() {
                assert!(operation["responses"]["400"].is_object(), "{method} {path}");
                assert!(operation["x-required-role"].is_string(), "{method} {path}");
            }
        }
    }
    #[test]
    fn all_references_resolve_and_path_parameters_are_required() {
        let document = document();
        fn walk(value: &Value, document: &Value) {
            match value {
                Value::Object(map) => {
                    for (key, value) in map {
                        if key == "$ref" {
                            let name = value
                                .as_str()
                                .unwrap()
                                .strip_prefix("#/components/schemas/")
                                .unwrap();
                            assert!(
                                document["components"]["schemas"][name].is_object(),
                                "missing {name}"
                            );
                        } else {
                            walk(value, document);
                        }
                    }
                }
                Value::Array(values) => {
                    for value in values {
                        walk(value, document)
                    }
                }
                _ => {}
            }
        }
        walk(&document, &document);
        for (path, item) in document["paths"].as_object().unwrap() {
            if path.contains('{') {
                for operation in item.as_object().unwrap().values() {
                    let parameters = operation["parameters"].as_array().unwrap();
                    assert!(
                        parameters
                            .iter()
                            .any(|parameter| parameter["in"] == "path"
                                && parameter["required"] == true),
                        "missing path parameter {path}"
                    );
                }
            }
        }
    }
}
