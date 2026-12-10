use crate::{Analysis, Endpoint};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

const FANOUT_WINDOW_MS: i64 = 10_000;
const MIN_FANOUT_PEERS: usize = 10;

const TOP_LIMIT: usize = 50;
const MIN_PERIODIC_SESSIONS: usize = 5;
const MAX_PERIODIC_INTERVAL_CV: f64 = 0.10;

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
                hosts.get_mut(&a.ip).expect("host accumulator exists").outbound_peers.insert(b.ip.clone());
                hosts.get_mut(&b.ip).expect("host accumulator exists").inbound_peers.insert(a.ip.clone());
                outbound.entry(a.ip.clone().or_default().push((session.started_at_ms, b.ip.clone(), session.a_to_b_bytes));
            }
            if session.b_to_a_packets > 0 {
                hosts.get_mut(&b.ip).expect("host accumulator exists").outbound_peers.insert(a.ip.clone());
                hosts.get_mut(&a.ip).expect("host accumulator exists").inbound_peers.insert(b.ip.clone());
                outbound.entry(b.ip.clone().or_default().push((session.started_at_ms, a.ip.clone(), session.b_to_a_bytes));
            }

            let protocol = protocols.entry(session.protocol.clone()).or_default();
            protocol.sessions = protocol.sessions.saturating_add(1);
            protocol.bytes = protocol.bytes.saturating_add(session.bytes);
            protocol.packets = protocol.packets.saturating_add(session.packets);

            let flow_key = (a.clone(), b.clone(), session.protocol.clone());
            flow_times.entry(flow_key.clone()).or_default().push(session.started_at_ms);
            let conversation = conversations.entry(flow_key).or_default();
            conversation.sessions = conversation.sessions.saturating_add(1);
            conversation.bytes = conversation.bytes.saturating_add(session.bytes);
            conversation.packets = conversation.packets.saturating_add(session.packets);
            conversation.a_to_b_bytes =
                conversation.a_to_b_bytes.saturating_add(session.a_to_b_bytes);
            conversation.b_to_a_bytes =
                conversation.b_to_a_bytes.saturating_add(session.b_to_a_bytes);
        }

        let mut top_talkers: Vec<_> = hosts
            .into_iter()
            .map(|(ip, stats)| HostInsight {
                ip,
                sessions: stats.sessions,
                unique_peers: stats.peers.len(),
                unique_peers_in: stats.inbound_peers.len(),
                unique_peers_out: stats.outbound_peers.len(),
                reciprocal_peers: stats.inbound_peers.intersection(&stats.outbound_peers).count(),
                bytes_in: stats.bytes_in,
                bytes_out: stats.bytes_out,
                packets_in: stats.packets_in,
                packets_out: stats.packets_out,
            })
            .collect();
        let unique_hosts = top_talkers.len();
        top_talkers.sort_by_key(|host| (
            Reverse(host.bytes_in.saturating_add(host.bytes_out)),
            host.ip.clone(),
        ));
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
        protocol_stats.sort_by_key(|protocol| (
            Reverse(protocol.bytes),
            protocol.protocol.clone(),
        ));

        let unique_conversations = conversations.len();
        let mut conversation_stats: Vec<_> = conversations
            .into_iter()
            .map(|((endpoint_a, endpoint_b, protocol), stats)| ConversationInsight {
                endpoint_a,
                endpoint_b,
                protocol,
                sessions: stats.sessions,
                bytes: stats.bytes,
                packets: stats.packets,
                a_to_b_bytes: stats.a_to_b_bytes,
                b_to_a_bytes: stats.b_to_a_bytes,
            })
            .collect();
        conversation_stats.sort_by_key(|conversation| (
            Reverse(conversation.bytes),
            conversation.endpoint_a.clone(),
            conversation.endpoint_b.clone(),
            conversation.protocol.clone(),
        ));
        conversation_stats.truncate(TOP_LIMIT);

        let mut periodic_flows = Vec::new();
        for ((endpoint_a, endpoint_b, protocol), mut timestamps) in flow_times {
            if timestamps.len() < MIN_PERIODIC_SESSIONS {
                continue;
            }
            timestamps.sort_unstable();
            let intervals: Vec<f64> = timestamps
                .windows(2)
                .map(|pair| (pair[1] - pair[0]) as f64)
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
            records.sort_by_key(|record| record.0);
            let mut left = 0usize;
            let mut peer_counts = BTreeMap::<String, usize>::new();
            let mut bytes_out = 0u64;
            for (right, (timestamp, peer, bytes)) in records.iter().enumerate() {
                *peer_counts.entry(peer.clone()).or_default() += 1;
                bytes_out = bytes_out.saturating_add(*bytes);
                while *timestamp - records[left].0 > FANOUT_WINDOW_MS {
                    let (_, old_peer, old_bytes) = &records[left];
                    let remove_peer = if let Some(count) = peer_counts.get_mut(old_peer) {
                        *count -= 1;
                        *count == 0
                    } else {
                        false
                    };
                    if remove_peer { peer_counts.remove(old_peer); }
                    bytes_out = bytes_out.saturating_sub(*old_bytes);
                    left += 1;
                }
                if peer_counts.len() >= MIN_FANOUT_PEERS {
                    fanout_bursts.push(FanoutBurstInsight { host: host.clone(), started_at_ms: records[left].0, ended_at_ms: *timestamp, unique_peers: peer_counts.len(), sessions: right - left + 1, bytes_out });
                    left = right + 1;
                    peer_counts.clear();
                    bytes_out = 0;
                }
            }
        }
        fanout_bursts.sort_by(|left, right| left.started_at_ms.cmp(&right.started_at_ms).then_with(|| left.host.cmp(&right.host)));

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
        }
    }
}
