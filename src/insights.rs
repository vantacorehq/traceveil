use crate::{Analysis, Endpoint};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

const FANOUT_WINDOW_MS: i64 = 10_000;
const MIN_FANOUT_PEERS: usize = 10;

const TOP_LIMIT: usize = 50;
pub(crate) const MIN_PERIODIC_SESSIONS: usize = 5;
pub(crate) const MAX_PERIODIC_INTERVAL_CV: f64 = 0.10;

#[derive(Debug, Clone, Serialize)]
pub struct HostInsight {
    pub ip: String,
    pub sessions: u64,
    pub unique_peers: usize,
    pub unique_peers_in: usize,
    pub unique_peers_out: usize,
    pub reciprocal_peers: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub packets_in: u64,
    pub packets_out: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolInsight {
    pub protocol: String,
    pub sessions: u64,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConversationInsight {
    pub endpoint_a: Endpoint,
    pub endpoint_b: Endpoint,
    pub protocol: String,
    pub sessions: u64,
    pub bytes: u64,
    pub packets: u64,
    pub a_to_b_bytes: u64,
    pub b_to_a_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeriodicFlowInsight {
    pub endpoint_a: Endpoint,
    pub endpoint_b: Endpoint,
    pub protocol: String,
    pub sessions: usize,
    pub mean_interval_ms: f64,
    pub coefficient_of_variation: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FanoutBurstInsight {
    pub host: String,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
    pub unique_peers: usize,
    pub sessions: usize,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphNodeInsight {
    pub ip: String,
    pub pagerank: f64,
    pub in_degree: usize,
    pub out_degree: usize,
    pub reciprocal_degree: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub component: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct GraphAnalytics {
    pub node_count: usize,
    pub directed_edge_count: usize,
    pub weak_component_count: usize,
    pub reciprocal_pair_count: usize,
    pub strongly_connected_component_count: usize,
    pub largest_strong_component_size: usize,
    pub parallel_execution: bool,
    pub pagerank_iterations: usize,
    pub pagerank_converged: bool,
    pub nodes: Vec<GraphNodeInsight>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Insights {
    pub total_events: u64,
    pub total_bytes: u64,
    pub total_packets: u64,
    pub unique_hosts: usize,
    pub unique_conversations: usize,
    pub top_talkers: Vec<HostInsight>,
    pub protocols: Vec<ProtocolInsight>,
    pub busiest_conversations: Vec<ConversationInsight>,
    pub periodic_flows: Vec<PeriodicFlowInsight>,
    pub fanout_bursts: Vec<FanoutBurstInsight>,
    pub graph: GraphAnalytics,
}

#[derive(Default)]
struct HostAccumulator {
    sessions: u64,
    peers: BTreeSet<String>,
    inbound_peers: BTreeSet<String>,
    outbound_peers: BTreeSet<String>,
    bytes_in: u64,
    bytes_out: u64,
    packets_in: u64,
    packets_out: u64,
}

#[derive(Default)]
struct ProtocolAccumulator {
    sessions: u64,
    bytes: u64,
    packets: u64,
}

#[derive(Default)]
struct ConversationAccumulator {
    sessions: u64,
    bytes: u64,
    packets: u64,
    a_to_b_bytes: u64,
    b_to_a_bytes: u64,
}

impl GraphAnalytics {
    const DAMPING: f64 = 0.85;
    const MAX_ITERATIONS: usize = 200;
    const CONVERGENCE_EPSILON: f64 = 1e-10;
    const PARALLEL_NODE_THRESHOLD: usize = 4_096;

    pub(crate) fn from_edges(edges: &[crate::HostEdge]) -> Self {
        let mut nodes = BTreeSet::new();
        let mut directed = BTreeMap::<(String, String), (u64, u64)>::new();
        for edge in edges {
            nodes.insert(edge.source.clone());
            nodes.insert(edge.target.clone());
            let totals = directed
                .entry((edge.source.clone(), edge.target.clone()))
                .or_default();
            totals.0 = totals.0.saturating_add(edge.bytes);
            totals.1 = totals.1.saturating_add(edge.sessions);
        }

        let names: Vec<String> = nodes.into_iter().collect();
        let indexes: BTreeMap<&str, usize> = names
            .iter()
            .enumerate()
            .map(|(index, name)| (name.as_str(), index))
            .collect();
        let count = names.len();
        if count == 0 {
            return Self {
                node_count: 0,
                directed_edge_count: 0,
                weak_component_count: 0,
                reciprocal_pair_count: 0,
                strongly_connected_component_count: 0,
                largest_strong_component_size: 0,
                parallel_execution: false,
                pagerank_iterations: 0,
                pagerank_converged: true,
                nodes: Vec::new(),
            };
        }

        let mut incoming = vec![Vec::<(usize, f64)>::new(); count];
        let mut outgoing_neighbors = vec![Vec::<usize>::new(); count];
        let mut outgoing_weight = vec![0.0f64; count];
        let mut in_degree = vec![0usize; count];
        let mut out_degree = vec![0usize; count];
        let mut bytes_in = vec![0u64; count];
        let mut bytes_out = vec![0u64; count];
        let mut parent: Vec<usize> = (0..count).collect();

        for ((source, target), (bytes, sessions)) in &directed {
            let from = indexes[source.as_str()];
            let to = indexes[target.as_str()];
            let weight = if *bytes > 0 {
                *bytes as f64
            } else {
                (*sessions).max(1) as f64
            };
            incoming[to].push((from, weight));
            outgoing_neighbors[from].push(to);
            outgoing_weight[from] += weight;
            out_degree[from] += 1;
            in_degree[to] += 1;
            bytes_out[from] = bytes_out[from].saturating_add(*bytes);
            bytes_in[to] = bytes_in[to].saturating_add(*bytes);
            Self::union(&mut parent, from, to);
        }

        let mut reciprocal_degree = vec![0usize; count];
        let mut reciprocal_pair_count = 0usize;
        for (source, target) in directed.keys() {
            if source < target && directed.contains_key(&(target.clone(), source.clone())) {
                let from = indexes[source.as_str()];
                let to = indexes[target.as_str()];
                reciprocal_degree[from] += 1;
                reciprocal_degree[to] += 1;
                reciprocal_pair_count += 1;
            }
        }

        for inbound_edges in &mut incoming {
            for (source, transition_probability) in inbound_edges {
                *transition_probability /= outgoing_weight[*source];
            }
        }

        let use_parallel = count >= Self::PARALLEL_NODE_THRESHOLD
            && std::thread::available_parallelism().is_ok_and(|workers| workers.get() > 1);
        let (
            rank,
            pagerank_iterations,
            pagerank_converged,
            component_lookup,
            node_roots,
            strongly_connected_component_count,
            largest_strong_component_size,
        ) = if use_parallel {
            std::thread::scope(|scope| {
                let pagerank = scope.spawn(|| Self::compute_pagerank(&incoming, &outgoing_weight));
                let (components, roots, scc_count, largest_scc) =
                    Self::compute_components(parent, &incoming, &outgoing_neighbors);
                let (rank, iterations, converged) =
                    pagerank.join().expect("PageRank worker panicked");
                (
                    rank,
                    iterations,
                    converged,
                    components,
                    roots,
                    scc_count,
                    largest_scc,
                )
            })
        } else {
            let (components, roots, scc_count, largest_scc) =
                Self::compute_components(parent, &incoming, &outgoing_neighbors);
            let (rank, iterations, converged) = Self::compute_pagerank(&incoming, &outgoing_weight);
            (
                rank,
                iterations,
                converged,
                components,
                roots,
                scc_count,
                largest_scc,
            )
        };

        let mut node_insights: Vec<GraphNodeInsight> = (0..count)
            .map(|index| {
                let root = node_roots[index];
                GraphNodeInsight {
                    ip: names[index].clone(),
                    pagerank: rank[index],
                    in_degree: in_degree[index],
                    out_degree: out_degree[index],
                    reciprocal_degree: reciprocal_degree[index],
                    bytes_in: bytes_in[index],
                    bytes_out: bytes_out[index],
                    component: component_lookup[&root],
                }
            })
            .collect();
        node_insights.sort_by(|left, right| {
            right
                .pagerank
                .total_cmp(&left.pagerank)
                .then_with(|| left.ip.cmp(&right.ip))
        });

        Self {
            node_count: count,
            directed_edge_count: directed.len(),
            weak_component_count: component_lookup.len(),
            reciprocal_pair_count,
            strongly_connected_component_count,
            largest_strong_component_size,
            parallel_execution: use_parallel,
            pagerank_iterations,
            pagerank_converged,
            nodes: node_insights,
        }
    }

    fn compute_pagerank(
        incoming: &[Vec<(usize, f64)>],
        outgoing_weight: &[f64],
    ) -> (Vec<f64>, usize, bool) {
        let count = incoming.len();
        let mut rank = vec![1.0 / count as f64; count];
        let mut converged = false;
        let mut iterations = 0;
        for iteration in 1..=Self::MAX_ITERATIONS {
            let dangling: f64 = outgoing_weight
                .iter()
                .zip(&rank)
                .filter(|(weight, _)| **weight == 0.0)
                .map(|(_, value)| *value)
                .sum();
            let base =
                (1.0 - Self::DAMPING) / count as f64 + Self::DAMPING * dangling / count as f64;
            let mut next = vec![base; count];
            for (target, inbound_edges) in incoming.iter().enumerate() {
                for (source, transition_probability) in inbound_edges {
                    next[target] += Self::DAMPING * rank[*source] * transition_probability;
                }
            }
            let delta: f64 = next
                .iter()
                .zip(&rank)
                .map(|(left, right)| (left - right).abs())
                .sum();
            rank = next;
            iterations = iteration;
            if delta <= Self::CONVERGENCE_EPSILON {
                converged = true;
                break;
            }
        }
        (rank, iterations, converged)
    }

    fn compute_components(
        mut parent: Vec<usize>,
        incoming: &[Vec<(usize, f64)>],
        outgoing_neighbors: &[Vec<usize>],
    ) -> (BTreeMap<usize, usize>, Vec<usize>, usize, usize) {
        let count = parent.len();
        let mut visited = vec![false; count];
        let mut finish_order = Vec::with_capacity(count);
        for start in 0..count {
            if visited[start] {
                continue;
            }
            visited[start] = true;
            let mut stack = vec![(start, 0usize)];
            while let Some((node, edge_index)) = stack.last().copied() {
                if edge_index < outgoing_neighbors[node].len() {
                    let next = outgoing_neighbors[node][edge_index];
                    stack.last_mut().expect("DFS stack is non-empty").1 += 1;
                    if !visited[next] {
                        visited[next] = true;
                        stack.push((next, 0));
                    }
                } else {
                    finish_order.push(node);
                    stack.pop();
                }
            }
        }

        let mut assigned = vec![false; count];
        let mut scc_count = 0usize;
        let mut largest_scc = 0usize;
        for start in finish_order.into_iter().rev() {
            if assigned[start] {
                continue;
            }
            scc_count += 1;
            let mut component_size = 0usize;
            let mut stack = vec![start];
            assigned[start] = true;
            while let Some(node) = stack.pop() {
                component_size += 1;
                for (predecessor, _) in &incoming[node] {
                    if !assigned[*predecessor] {
                        assigned[*predecessor] = true;
                        stack.push(*predecessor);
                    }
                }
            }
            largest_scc = largest_scc.max(component_size);
        }

        let mut component_minimum = BTreeMap::<usize, usize>::new();
        let mut node_roots = Vec::with_capacity(count);
        for index in 0..count {
            let root = Self::find(&mut parent, index);
            node_roots.push(root);
            component_minimum
                .entry(root)
                .and_modify(|minimum| *minimum = (*minimum).min(index))
                .or_insert(index);
        }
        let mut component_ids: Vec<(usize, usize)> = component_minimum.into_iter().collect();
        component_ids.sort_by_key(|(_, minimum)| *minimum);
        let lookup = component_ids
            .into_iter()
            .enumerate()
            .map(|(id, (root, _))| (root, id))
            .collect();
        (lookup, node_roots, scc_count, largest_scc)
    }

    fn find(parent: &mut [usize], mut node: usize) -> usize {
        let mut root = node;
        while parent[root] != root {
            root = parent[root];
        }
        while parent[node] != node {
            let next = parent[node];
            parent[node] = root;
            node = next;
        }
        root
    }

    fn union(parent: &mut [usize], left: usize, right: usize) {
        let left_root = Self::find(parent, left);
        let right_root = Self::find(parent, right);
        if left_root != right_root {
            let (low, high) = if left_root < right_root {
                (left_root, right_root)
            } else {
                (right_root, left_root)
            };
            parent[high] = low;
        }
    }
}

impl Insights {
    pub fn from_analysis(analysis: &Analysis) -> Self {
        let mut hosts: BTreeMap<String, HostAccumulator> = BTreeMap::new();
        let mut protocols: BTreeMap<String, ProtocolAccumulator> = BTreeMap::new();
        let mut conversations: BTreeMap<(Endpoint, Endpoint, String), ConversationAccumulator> =
            BTreeMap::new();
        let mut flow_times: BTreeMap<(Endpoint, Endpoint, String), Vec<i64>> = BTreeMap::new();
        let mut outbound: BTreeMap<String, Vec<(i64, String, u64)>> = BTreeMap::new();

        for session in &analysis.sessions {
            let a = &session.endpoint_a;
            let b = &session.endpoint_b;

            let host_a = hosts.entry(a.ip.clone()).or_default();
            host_a.sessions = host_a.sessions.saturating_add(1);
            host_a.peers.insert(b.ip.clone());
            host_a.bytes_out = host_a.bytes_out.saturating_add(session.a_to_b_bytes);
            host_a.bytes_in = host_a.bytes_in.saturating_add(session.b_to_a_bytes);
            host_a.packets_out = host_a.packets_out.saturating_add(session.a_to_b_packets);
            host_a.packets_in = host_a.packets_in.saturating_add(session.b_to_a_packets);

            let host_b = hosts.entry(b.ip.clone()).or_default();
            host_b.sessions = host_b.sessions.saturating_add(1);
            host_b.peers.insert(a.ip.clone());
            host_b.bytes_out = host_b.bytes_out.saturating_add(session.b_to_a_bytes);
            host_b.bytes_in = host_b.bytes_in.saturating_add(session.a_to_b_bytes);
            host_b.packets_out = host_b.packets_out.saturating_add(session.b_to_a_packets);
            host_b.packets_in = host_b.packets_in.saturating_add(session.a_to_b_packets);

            if session.a_to_b_packets > 0 {
                hosts
                    .get_mut(&a.ip)
                    .expect("host accumulator exists")
                    .outbound_peers
                    .insert(b.ip.clone());
                hosts
                    .get_mut(&b.ip)
                    .expect("host accumulator exists")
                    .inbound_peers
                    .insert(a.ip.clone());
                outbound.entry(a.ip.clone()).or_default().push((
                    session.started_at_ms,
                    b.ip.clone(),
                    session.a_to_b_bytes,
                ));
            }
            if session.b_to_a_packets > 0 {
                hosts
                    .get_mut(&b.ip)
                    .expect("host accumulator exists")
                    .outbound_peers
                    .insert(a.ip.clone());
                hosts
                    .get_mut(&a.ip)
                    .expect("host accumulator exists")
                    .inbound_peers
                    .insert(b.ip.clone());
                outbound.entry(b.ip.clone()).or_default().push((
                    session.started_at_ms,
                    a.ip.clone(),
                    session.b_to_a_bytes,
                ));
            }

            let protocol = protocols.entry(session.protocol.clone()).or_default();
            protocol.sessions = protocol.sessions.saturating_add(1);
            protocol.bytes = protocol.bytes.saturating_add(session.bytes);
            protocol.packets = protocol.packets.saturating_add(session.packets);

            let flow_key = (a.clone(), b.clone(), session.protocol.clone());
            flow_times
                .entry(flow_key.clone())
                .or_default()
                .push(session.started_at_ms);
            let conversation = conversations.entry(flow_key).or_default();
            conversation.sessions = conversation.sessions.saturating_add(1);
            conversation.bytes = conversation.bytes.saturating_add(session.bytes);
            conversation.packets = conversation.packets.saturating_add(session.packets);
            conversation.a_to_b_bytes = conversation
                .a_to_b_bytes
                .saturating_add(session.a_to_b_bytes);
            conversation.b_to_a_bytes = conversation
                .b_to_a_bytes
                .saturating_add(session.b_to_a_bytes);
        }

        let mut top_talkers: Vec<_> = hosts
            .into_iter()
            .map(|(ip, stats)| HostInsight {
                ip,
                sessions: stats.sessions,
                unique_peers: stats.peers.len(),
                unique_peers_in: stats.inbound_peers.len(),
                unique_peers_out: stats.outbound_peers.len(),
                reciprocal_peers: stats
                    .inbound_peers
                    .intersection(&stats.outbound_peers)
                    .count(),
                bytes_in: stats.bytes_in,
                bytes_out: stats.bytes_out,
                packets_in: stats.packets_in,
                packets_out: stats.packets_out,
            })
            .collect();
        let unique_hosts = top_talkers.len();
        top_talkers.sort_by_key(|host| {
            (
                Reverse(host.bytes_in.saturating_add(host.bytes_out)),
                host.ip.clone(),
            )
        });
        top_talkers.truncate(TOP_LIMIT);

        let mut protocol_stats: Vec<_> = protocols
            .into_iter()
            .map(|(protocol, stats)| ProtocolInsight {
                protocol,
                sessions: stats.sessions,
                bytes: stats.bytes,
                packets: stats.packets,
            })
            .collect();
        protocol_stats.sort_by_key(|protocol| (Reverse(protocol.bytes), protocol.protocol.clone()));

        let unique_conversations = conversations.len();
        let mut conversation_stats: Vec<_> = conversations
            .into_iter()
            .map(
                |((endpoint_a, endpoint_b, protocol), stats)| ConversationInsight {
                    endpoint_a,
                    endpoint_b,
                    protocol,
                    sessions: stats.sessions,
                    bytes: stats.bytes,
                    packets: stats.packets,
                    a_to_b_bytes: stats.a_to_b_bytes,
                    b_to_a_bytes: stats.b_to_a_bytes,
                },
            )
            .collect();
        conversation_stats.sort_by_key(|conversation| {
            (
                Reverse(conversation.bytes),
                conversation.endpoint_a.clone(),
                conversation.endpoint_b.clone(),
                conversation.protocol.clone(),
            )
        });
        conversation_stats.truncate(TOP_LIMIT);

        let mut periodic_flows = Vec::new();
        for ((endpoint_a, endpoint_b, protocol), mut timestamps) in flow_times {
            if timestamps.len() < MIN_PERIODIC_SESSIONS {
                continue;
            }
            if timestamps.windows(2).any(|pair| pair[0] > pair[1]) {
                timestamps.sort_unstable();
            }
            let intervals: Vec<f64> = timestamps
                .windows(2)
                .map(|pair| (pair[1] as i128 - pair[0] as i128) as f64)
                .collect();
            let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
            if mean <= 0.0 {
                continue;
            }
            let variance = intervals
                .iter()
                .map(|interval| {
                    let delta = interval - mean;
                    delta * delta
                })
                .sum::<f64>()
                / intervals.len() as f64;
            let coefficient_of_variation = variance.sqrt() / mean;
            if coefficient_of_variation <= MAX_PERIODIC_INTERVAL_CV {
                periodic_flows.push(PeriodicFlowInsight {
                    endpoint_a,
                    endpoint_b,
                    protocol,
                    sessions: timestamps.len(),
                    mean_interval_ms: mean,
                    coefficient_of_variation,
                });
            }
        }
        periodic_flows.sort_by(|left, right| {
            left.coefficient_of_variation
                .total_cmp(&right.coefficient_of_variation)
                .then_with(|| left.endpoint_a.cmp(&right.endpoint_a))
                .then_with(|| left.endpoint_b.cmp(&right.endpoint_b))
                .then_with(|| left.protocol.cmp(&right.protocol))
        });

        let mut fanout_bursts = Vec::new();
        for (host, mut records) in outbound {
            if records.windows(2).any(|pair| pair[0].0 > pair[1].0) {
                records.sort_by_key(|record| record.0);
            }
            let mut left = 0usize;
            let mut peer_counts = BTreeMap::<String, usize>::new();
            let mut bytes_out = 0u64;
            for (right, (timestamp, peer, bytes)) in records.iter().enumerate() {
                *peer_counts.entry(peer.clone()).or_default() += 1;
                bytes_out = bytes_out.saturating_add(*bytes);
                while (*timestamp as i128 - records[left].0 as i128) > FANOUT_WINDOW_MS as i128 {
                    let (_, old_peer, old_bytes) = &records[left];
                    let remove_peer = if let Some(count) = peer_counts.get_mut(old_peer) {
                        *count -= 1;
                        *count == 0
                    } else {
                        false
                    };
                    if remove_peer {
                        peer_counts.remove(old_peer);
                    }
                    bytes_out = bytes_out.saturating_sub(*old_bytes);
                    left += 1;
                }
                if peer_counts.len() >= MIN_FANOUT_PEERS {
                    fanout_bursts.push(FanoutBurstInsight {
                        host: host.clone(),
                        started_at_ms: records[left].0,
                        ended_at_ms: *timestamp,
                        unique_peers: peer_counts.len(),
                        sessions: right - left + 1,
                        bytes_out,
                    });
                    left = right + 1;
                    peer_counts.clear();
                    bytes_out = 0;
                }
            }
        }
        fanout_bursts.sort_by(|left, right| {
            left.started_at_ms
                .cmp(&right.started_at_ms)
                .then_with(|| left.host.cmp(&right.host))
        });

        Self {
            total_events: analysis.total_events,
            total_bytes: analysis.total_bytes,
            total_packets: analysis.total_packets,
            unique_hosts,
            unique_conversations,
            top_talkers,
            protocols: protocol_stats,
            busiest_conversations: conversation_stats,
            periodic_flows,
            fanout_bursts,
            graph: GraphAnalytics::from_edges(&analysis.edges),
        }
    }
}

#[cfg(test)]
mod timestamp_boundary_tests {
    use super::*;
    use crate::{Analysis, CaptureMetrics, Session};
    use std::collections::BTreeSet;

    #[test]
    fn fanout_windows_do_not_merge_across_the_signed_timestamp_boundary() {
        let host = "203.0.113.10";
        let mut sessions = Vec::new();
        for (base, subnet) in [(i64::MIN, "192.0.2"), (i64::MAX - 20, "198.51.100")] {
            for peer in 1..=12 {
                let timestamp = base + peer;
                sessions.push(Session {
                    protocol: "TCP".to_owned(),
                    endpoint_a: Endpoint {
                        ip: host.to_owned(),
                        port: 42_000 + peer as u16,
                    },
                    endpoint_b: Endpoint {
                        ip: format!("{subnet}.{peer}"),
                        port: 443,
                    },
                    started_at_ms: timestamp,
                    ended_at_ms: timestamp,
                    event_count: 1,
                    packets: 1,
                    bytes: 100,
                    a_to_b_packets: 1,
                    b_to_a_packets: 0,
                    a_to_b_bytes: 100,
                    b_to_a_bytes: 0,
                    flags: BTreeSet::new(),
                });
            }
        }
        let analysis = Analysis {
            sessions,
            anomalies: Vec::new(),
            edges: Vec::new(),
            total_events: 24,
            total_bytes: 2_400,
            total_packets: 24,
            metrics: CaptureMetrics::default(),
        };

        let insights = Insights::from_analysis(&analysis);
        assert_eq!(insights.fanout_bursts.len(), 2);
        assert_eq!(insights.fanout_bursts[0].started_at_ms, i64::MIN + 1);
        assert!(insights.fanout_bursts[1].started_at_ms >= i64::MAX - 20);
        assert!(insights
            .fanout_bursts
            .iter()
            .all(|burst| burst.unique_peers == 10 && burst.sessions == 10));
    }
}
