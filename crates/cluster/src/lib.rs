//! Pair trusted peers and replicate versioned configuration snapshots.

pub mod enrollment;
pub mod pairing;
pub mod qr;

use std::collections::BTreeMap;
use std::fmt;

use kaaval_policy::security::SecurityException;
use kaaval_policy::PolicySnapshot;

/// Operating role of a Kaaval DNS node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeRole {
    /// Serves its own local rules with no cluster peer.
    Standalone,
    /// Single-writer controller distributing versioned snapshots to peers.
    Controller,
    /// Active-active DNS peer answering locally from its last-known-good snapshot.
    DnsPeer,
}

/// Stable identifier for a cluster node.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeId(String);

impl NodeId {
    pub fn new(raw: impl Into<String>) -> Option<Self> {
        let s = raw.into();
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return None;
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        Some(Self(trimmed.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Short-lived pairing challenge issued by a controller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingCode {
    pub code: String,
    pub expires_at_unix: u64,
    pub consumed: bool,
}

impl PairingCode {
    pub fn new(code: impl Into<String>, expires_at_unix: u64) -> Self {
        Self {
            code: code.into(),
            expires_at_unix,
            consumed: false,
        }
    }

    pub fn validate_and_consume(
        &mut self,
        supplied: &str,
        now_unix: u64,
    ) -> Result<(), ClusterError> {
        if self.consumed {
            return Err(ClusterError::PairingCodeUsed);
        }
        if now_unix >= self.expires_at_unix {
            return Err(ClusterError::PairingCodeExpired);
        }
        if !constant_time_eq(self.code.as_bytes(), supplied.as_bytes()) {
            return Err(ClusterError::InvalidPairingCode);
        }
        self.consumed = true;
        Ok(())
    }
}

/// Trusted identity record for a paired peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedPeer {
    pub id: NodeId,
    pub role: NodeRole,
    pub key_fingerprint: String,
    pub key_version: u32,
    pub revoked: bool,
}

/// Versioned snapshot envelope sent from the single writer to peers.
///
/// Private keys and raw query/activity history are intentionally excluded from this type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotEnvelope {
    pub schema_version: u32,
    pub writer_id: NodeId,
    pub writer_epoch: u64,
    pub revision: u64,
    pub snapshot: PolicySnapshot,
    pub threat_revision: u64,
    pub security_exceptions: Vec<SecurityException>,
}

/// Health state reported for a peer node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerHealth {
    /// Process reachable, DNS probe healthy, revision matches controller.
    Healthy,
    /// Process reachable, but revision lags behind the controller.
    Stale,
    /// Process reachable, but DNS health probe is failing.
    DegradedDns,
    /// No heartbeat received within the freshness window.
    Unreachable,
}

/// Latest heartbeat and readiness report for a peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerStatus {
    pub id: NodeId,
    pub last_heartbeat_unix: u64,
    pub applied_revision: u64,
    pub dns_healthy: bool,
}

impl PeerStatus {
    /// Classify peer health distinguishing a reachable-but-broken DNS process
    /// from an unreachable host or stale policy revision.
    pub fn classify(
        &self,
        now_unix: u64,
        max_heartbeat_age_secs: u64,
        expected_revision: u64,
    ) -> PeerHealth {
        if now_unix.saturating_sub(self.last_heartbeat_unix) > max_heartbeat_age_secs {
            return PeerHealth::Unreachable;
        }
        if !self.dns_healthy {
            return PeerHealth::DegradedDns;
        }
        if self.applied_revision < expected_revision {
            return PeerHealth::Stale;
        }
        PeerHealth::Healthy
    }
}

/// Errors produced during peer pairing, key checks, or snapshot replication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClusterError {
    PairingCodeExpired,
    PairingCodeUsed,
    InvalidPairingCode,
    UntrustedPeer(NodeId),
    RevokedPeer(NodeId),
    IncompatibleSchema { found: u32, supported: u32 },
    StaleWriterEpoch { found: u64, current: u64 },
    StaleRevision { found: u64, current: u64 },
    RevisionMismatch { envelope: u64, snapshot: u64 },
}

impl fmt::Display for ClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PairingCodeExpired => f.write_str("pairing code has expired"),
            Self::PairingCodeUsed => f.write_str("pairing code was already used"),
            Self::InvalidPairingCode => f.write_str("pairing code does not match"),
            Self::UntrustedPeer(id) => write!(f, "peer '{id}' is not trusted"),
            Self::RevokedPeer(id) => write!(f, "peer '{id}' trust has been revoked"),
            Self::IncompatibleSchema { found, supported } => write!(
                f,
                "incompatible snapshot schema {found} (supported {supported})"
            ),
            Self::StaleWriterEpoch { found, current } => {
                write!(f, "rejected stale writer epoch {found} (current {current})")
            }
            Self::StaleRevision { found, current } => {
                write!(f, "rejected stale revision {found} (current {current})")
            }
            Self::RevisionMismatch { envelope, snapshot } => write!(
                f,
                "envelope revision {envelope} does not match snapshot revision {snapshot}"
            ),
        }
    }
}

impl std::error::Error for ClusterError {}

/// Replication state machine owned by each DNS peer.
///
/// Always retains its last-known-good snapshot so it keeps answering queries
/// even when the controller is unreachable.
#[derive(Clone, Debug)]
pub struct PeerReplica {
    pub local_id: NodeId,
    pub role: NodeRole,
    pub supported_schema: u32,
    trusted_peers: BTreeMap<NodeId, TrustedPeer>,
    current_writer_epoch: u64,
    active: PolicySnapshot,
    active_threat_revision: u64,
    security_exceptions: Vec<SecurityException>,
}

impl PeerReplica {
    pub fn new(
        local_id: NodeId,
        role: NodeRole,
        supported_schema: u32,
        initial: PolicySnapshot,
    ) -> Self {
        Self {
            local_id,
            role,
            supported_schema,
            trusted_peers: BTreeMap::new(),
            current_writer_epoch: 0,
            active: initial,
            active_threat_revision: 0,
            security_exceptions: Vec::new(),
        }
    }

    pub fn active_threat_revision(&self) -> u64 {
        self.active_threat_revision
    }

    /// Return only unexpired replicated security exceptions at `now_unix` (NK-808).
    pub fn active_security_exceptions(&self, now_unix: i64) -> Vec<&SecurityException> {
        self.security_exceptions
            .iter()
            .filter(|e| e.is_active(now_unix))
            .collect()
    }

    /// True when this peer lags behind the controller's latest threat-list revision.
    pub fn is_threat_stale(&self, expected_threat_revision: u64) -> bool {
        self.active_threat_revision < expected_threat_revision
    }

    pub fn add_trusted_peer(&mut self, peer: TrustedPeer) {
        self.trusted_peers.insert(peer.id.clone(), peer);
    }

    pub fn revoke_peer(&mut self, id: &NodeId) -> bool {
        if let Some(peer) = self.trusted_peers.get_mut(id) {
            peer.revoked = true;
            return true;
        }
        false
    }

    pub fn rotate_peer_key(&mut self, id: &NodeId, new_fingerprint: String) -> bool {
        if let Some(peer) = self.trusted_peers.get_mut(id) {
            if peer.revoked {
                return false;
            }
            peer.key_fingerprint = new_fingerprint;
            peer.key_version = peer.key_version.saturating_add(1);
            return true;
        }
        false
    }

    pub fn active_snapshot(&self) -> &PolicySnapshot {
        &self.active
    }

    pub fn active_revision(&self) -> u64 {
        self.active.revision()
    }

    /// Validate an incoming snapshot envelope and atomically activate it.
    ///
    /// Rejects untrusted/revoked writers, incompatible schemas, stale epochs
    /// (preventing a partitioned old writer from overwriting newer state on rejoin),
    /// and stale/replayed revisions.
    pub fn apply_envelope(&mut self, env: SnapshotEnvelope) -> Result<u64, ClusterError> {
        let peer = self
            .trusted_peers
            .get(&env.writer_id)
            .ok_or_else(|| ClusterError::UntrustedPeer(env.writer_id.clone()))?;
        if peer.revoked {
            return Err(ClusterError::RevokedPeer(env.writer_id));
        }
        if env.schema_version != self.supported_schema {
            return Err(ClusterError::IncompatibleSchema {
                found: env.schema_version,
                supported: self.supported_schema,
            });
        }
        if env.revision != env.snapshot.revision() {
            return Err(ClusterError::RevisionMismatch {
                envelope: env.revision,
                snapshot: env.snapshot.revision(),
            });
        }
        if env.writer_epoch < self.current_writer_epoch {
            return Err(ClusterError::StaleWriterEpoch {
                found: env.writer_epoch,
                current: self.current_writer_epoch,
            });
        }
        if env.writer_epoch == self.current_writer_epoch && env.revision <= self.active.revision() {
            return Err(ClusterError::StaleRevision {
                found: env.revision,
                current: self.active.revision(),
            });
        }

        self.current_writer_epoch = env.writer_epoch;
        self.active = env.snapshot;
        self.active_threat_revision = env.threat_revision.max(self.active_threat_revision);
        self.security_exceptions = env.security_exceptions;
        Ok(self.active.revision())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaaval_core::Action;

    fn nid(s: &str) -> NodeId {
        NodeId::new(s).unwrap()
    }

    fn snap(rev: u64) -> PolicySnapshot {
        PolicySnapshot::new(rev, Action::Allow, [], []).unwrap()
    }

    #[test]
    fn pairing_code_expires_and_rejects_reuse_or_mismatch() {
        let mut code = PairingCode::new("842-193", 1000);
        assert_eq!(
            code.validate_and_consume("000-000", 500),
            Err(ClusterError::InvalidPairingCode)
        );
        assert_eq!(
            code.validate_and_consume("842-193", 1000),
            Err(ClusterError::PairingCodeExpired)
        );
        assert!(code.validate_and_consume("842-193", 999).is_ok());
        assert_eq!(
            code.validate_and_consume("842-193", 999),
            Err(ClusterError::PairingCodeUsed)
        );
    }

    #[test]
    fn replica_validates_trust_schema_epoch_and_monotonic_revision() {
        let controller = nid("ctrl-1");
        let mut replica = PeerReplica::new(nid("dns-mac"), NodeRole::DnsPeer, 1, snap(1));

        // Untrusted writer rejected.
        let env = SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller.clone(),
            writer_epoch: 1,
            revision: 2,
            snapshot: snap(2),
            threat_revision: 10,
            security_exceptions: vec![],
        };
        assert!(matches!(
            replica.apply_envelope(env.clone()),
            Err(ClusterError::UntrustedPeer(_))
        ));

        replica.add_trusted_peer(TrustedPeer {
            id: controller.clone(),
            role: NodeRole::Controller,
            key_fingerprint: "fp-v1".to_owned(),
            key_version: 1,
            revoked: false,
        });

        // Incompatible schema rejected; active revision remains 1.
        let bad_schema = SnapshotEnvelope {
            schema_version: 99,
            ..env.clone()
        };
        assert!(matches!(
            replica.apply_envelope(bad_schema),
            Err(ClusterError::IncompatibleSchema { .. })
        ));
        assert_eq!(replica.active_revision(), 1);

        // Valid update advances revision to 2.
        assert_eq!(replica.apply_envelope(env.clone()).unwrap(), 2);

        // Replayed/stale revision rejected.
        assert!(matches!(
            replica.apply_envelope(env),
            Err(ClusterError::StaleRevision { .. })
        ));

        // Partitioned old writer epoch rejected after handover to epoch 2.
        let handover = SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller.clone(),
            writer_epoch: 2,
            revision: 3,
            snapshot: snap(3),
            threat_revision: 12,
            security_exceptions: vec![],
        };
        assert_eq!(replica.apply_envelope(handover).unwrap(), 3);
        let old_writer = SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller.clone(),
            writer_epoch: 1,
            revision: 10,
            snapshot: snap(10),
            threat_revision: 99,
            security_exceptions: vec![],
        };
        assert!(matches!(
            replica.apply_envelope(old_writer),
            Err(ClusterError::StaleWriterEpoch { .. })
        ));

        // Key rotation works while active; revocation blocks future updates.
        assert!(replica.rotate_peer_key(&controller, "fp-v2".to_owned()));
        assert!(replica.revoke_peer(&controller));
        assert!(!replica.rotate_peer_key(&controller, "fp-v3".to_owned()));
        let after_revoke = SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller,
            writer_epoch: 2,
            revision: 4,
            snapshot: snap(4),
            threat_revision: 15,
            security_exceptions: vec![],
        };
        assert!(matches!(
            replica.apply_envelope(after_revoke),
            Err(ClusterError::RevokedPeer(_))
        ));
    }

    #[test]
    fn peer_health_distinguishes_broken_dns_stale_revision_and_unreachable() {
        let base = PeerStatus {
            id: nid("dns-linux"),
            last_heartbeat_unix: 1000,
            applied_revision: 5,
            dns_healthy: true,
        };
        assert_eq!(base.classify(1010, 30, 5), PeerHealth::Healthy);
        assert_eq!(base.classify(1010, 30, 6), PeerHealth::Stale);
        assert_eq!(base.classify(1050, 30, 5), PeerHealth::Unreachable);

        let broken_dns = PeerStatus {
            dns_healthy: false,
            ..base
        };
        assert_eq!(broken_dns.classify(1010, 30, 5), PeerHealth::DegradedDns);
    }

    #[test]
    fn threat_revisions_and_exception_expiry_converge_offline_and_on_reconnect() {
        use kaaval_core::{DomainName, RuleScope};
        let controller = nid("ctrl-main");
        let mut peer = PeerReplica::new(nid("dns-peer-2"), NodeRole::DnsPeer, 1, snap(1));
        peer.add_trusted_peer(TrustedPeer {
            id: controller.clone(),
            role: NodeRole::Controller,
            key_fingerprint: "fp-1".to_owned(),
            key_version: 1,
            revoked: false,
        });

        let exc = SecurityException {
            domain: DomainName::parse("fp.example").unwrap(),
            scope: RuleScope::Household,
            reason: "verified false positive".to_owned(),
            expires_at_unix: 2_000,
        };
        peer.apply_envelope(SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller.clone(),
            writer_epoch: 1,
            revision: 2,
            snapshot: snap(2),
            threat_revision: 4,
            security_exceptions: vec![exc],
        })
        .unwrap();

        // Offline peer retains protection, tracks staleness, and expires exceptions via clock.
        assert!(peer.is_threat_stale(6));
        assert_eq!(peer.active_security_exceptions(1_999).len(), 1);
        assert_eq!(peer.active_security_exceptions(2_000).len(), 0);

        // Reconnect converges monotonically.
        peer.apply_envelope(SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller,
            writer_epoch: 1,
            revision: 3,
            snapshot: snap(3),
            threat_revision: 6,
            security_exceptions: vec![],
        })
        .unwrap();
        assert!(!peer.is_threat_stale(6));
        assert_eq!(peer.active_threat_revision(), 6);
    }

    #[test]
    fn revision_mismatch_between_envelope_and_snapshot_is_rejected() {
        let controller = nid("ctrl-check");
        let mut peer = PeerReplica::new(nid("dns-mac"), NodeRole::DnsPeer, 1, snap(1));
        peer.add_trusted_peer(TrustedPeer {
            id: controller.clone(),
            role: NodeRole::Controller,
            key_fingerprint: "fp-check".to_owned(),
            key_version: 1,
            revoked: false,
        });
        let err = peer.apply_envelope(SnapshotEnvelope {
            schema_version: 1,
            writer_id: controller,
            writer_epoch: 1,
            revision: 9,
            snapshot: snap(2),
            threat_revision: 1,
            security_exceptions: vec![],
        });
        assert_eq!(
            err,
            Err(ClusterError::RevisionMismatch {
                envelope: 9,
                snapshot: 2,
            })
        );
        assert_eq!(peer.active_revision(), 1);
    }

    #[test]
    fn multi_node_partition_handover_and_stale_rejoin_cannot_overwrite_newer_revision() {
        let ctrl_a = nid("ctrl-a");
        let ctrl_b = nid("ctrl-b");

        let mut node_1 = PeerReplica::new(nid("dns-node-1"), NodeRole::DnsPeer, 2, snap(1));
        let mut node_2 = PeerReplica::new(nid("dns-node-2"), NodeRole::DnsPeer, 2, snap(1));
        for peer in [&mut node_1, &mut node_2] {
            peer.add_trusted_peer(TrustedPeer {
                id: ctrl_a.clone(),
                role: NodeRole::Controller,
                key_fingerprint: "fp-ctrl-a".to_owned(),
                key_version: 1,
                revoked: false,
            });
            peer.add_trusted_peer(TrustedPeer {
                id: ctrl_b.clone(),
                role: NodeRole::Controller,
                key_fingerprint: "fp-ctrl-b".to_owned(),
                key_version: 1,
                revoked: false,
            });
        }

        // Baseline upgrade: both nodes reach epoch 1, revision 2.
        let env_r2 = SnapshotEnvelope {
            schema_version: 2,
            writer_id: ctrl_a.clone(),
            writer_epoch: 1,
            revision: 2,
            snapshot: snap(2),
            threat_revision: 10,
            security_exceptions: vec![],
        };
        assert_eq!(node_1.apply_envelope(env_r2.clone()).unwrap(), 2);
        assert_eq!(node_2.apply_envelope(env_r2).unwrap(), 2);

        // Incompatible schema upgrade is rejected and preserves last-known-good rev 2.
        let bad_schema = SnapshotEnvelope {
            schema_version: 3,
            writer_id: ctrl_a.clone(),
            writer_epoch: 1,
            revision: 3,
            snapshot: snap(3),
            threat_revision: 11,
            security_exceptions: vec![],
        };
        assert!(matches!(
            node_1.apply_envelope(bad_schema),
            Err(ClusterError::IncompatibleSchema {
                found: 3,
                supported: 2
            })
        ));
        assert_eq!(node_1.active_revision(), 2);

        // Simulate partition: node_1 stays at epoch 1 rev 2 while writer hands over to ctrl_b (epoch 2).
        let env_r3_handover = SnapshotEnvelope {
            schema_version: 2,
            writer_id: ctrl_b.clone(),
            writer_epoch: 2,
            revision: 3,
            snapshot: snap(3),
            threat_revision: 12,
            security_exceptions: vec![],
        };
        assert_eq!(node_2.apply_envelope(env_r3_handover.clone()).unwrap(), 3);

        // Conflicting write from isolated old controller ctrl_a (epoch 1) claiming a higher revision fails on node_2.
        let conflicting_old_writer = SnapshotEnvelope {
            schema_version: 2,
            writer_id: ctrl_a.clone(),
            writer_epoch: 1,
            revision: 9,
            snapshot: snap(9),
            threat_revision: 99,
            security_exceptions: vec![],
        };
        assert!(matches!(
            node_2.apply_envelope(conflicting_old_writer.clone()),
            Err(ClusterError::StaleWriterEpoch {
                found: 1,
                current: 2
            })
        ));
        assert_eq!(node_2.active_revision(), 3);

        // Partition heals: node_1 receives epoch 2 rev 3 and converges.
        assert_eq!(node_1.apply_envelope(env_r3_handover).unwrap(), 3);

        // Once healed, node_1 also rejects stale epoch 1 writes and stale revision replays from epoch 2.
        assert!(matches!(
            node_1.apply_envelope(conflicting_old_writer),
            Err(ClusterError::StaleWriterEpoch {
                found: 1,
                current: 2
            })
        ));
        let stale_rev = SnapshotEnvelope {
            schema_version: 2,
            writer_id: ctrl_b,
            writer_epoch: 2,
            revision: 2,
            snapshot: snap(2),
            threat_revision: 12,
            security_exceptions: vec![],
        };
        assert!(matches!(
            node_1.apply_envelope(stale_rev),
            Err(ClusterError::StaleRevision {
                found: 2,
                current: 3
            })
        ));
        assert_eq!(node_1.active_revision(), 3);
        assert_eq!(node_2.active_revision(), 3);
    }
}
