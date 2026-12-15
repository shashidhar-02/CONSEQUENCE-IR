//! Typed Consequence Graph for Consequence-IR.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use cir_ir::json::JsonWriter;
use cir_ir::{EffectKind, Plan, Provenance};

/// Typed graph node categories from spec/0004-composition.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeKind {
    /// Proposed operation.
    Action,
    /// Target asset or endpoint.
    Resource,
    /// Versioned state snapshot.
    State,
    /// Direct atomic effect.
    Effect,
    /// Derived downstream consequence.
    Consequence,
    /// Accountable identity.
    Principal,
    /// Trust boundary.
    Boundary,
    /// Operational or financial obligation.
    Obligation,
}

impl NodeKind {
    /// Canonical string label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Action => "Action",
            Self::Resource => "Resource",
            Self::State => "State",
            Self::Effect => "Effect",
            Self::Consequence => "Consequence",
            Self::Principal => "Principal",
            Self::Boundary => "Boundary",
            Self::Obligation => "Obligation",
        }
    }
}

/// Typed graph edge relations from spec/0004-composition.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EdgeRelation {
    /// Causes effect or downstream consequence.
    Causes,
    /// Ordering or state dependency.
    DependsOn,
    /// Reads resource.
    Reads,
    /// Writes/mutates resource.
    Writes,
    /// Creates resource or obligation.
    Creates,
    /// Destroys resource.
    Destroys,
    /// Enables downstream action or consequence.
    Enables,
    /// Amplifies severity or exposure.
    Amplifies,
    /// Derived from effect or action.
    DerivedFrom,
    /// Authorized by principal/authority.
    AuthorizedBy,
    /// Crosses trust boundary.
    Crosses,
}

impl EdgeRelation {
    /// Canonical string label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Causes => "causes",
            Self::DependsOn => "depends_on",
            Self::Reads => "reads",
            Self::Writes => "writes",
            Self::Creates => "creates",
            Self::Destroys => "destroys",
            Self::Enables => "enables",
            Self::Amplifies => "amplifies",
            Self::DerivedFrom => "derived_from",
            Self::AuthorizedBy => "authorized_by",
            Self::Crosses => "crosses",
        }
    }
}

/// Node in the typed Consequence Graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphNode {
    /// Canonical node ID (e.g., `action:refund`, `resource:db://orders`).
    pub id: String,
    /// Node type.
    pub kind: NodeKind,
    /// Human-readable label.
    pub label: String,
    /// Provenance of node assertion.
    pub provenance: Provenance,
}

/// Directed edge in the typed Consequence Graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphEdge {
    /// Source node ID.
    pub source: String,
    /// Semantic relation.
    pub relation: EdgeRelation,
    /// Target node ID.
    pub target: String,
    /// Provenance of edge assertion.
    pub provenance: Provenance,
}

/// Deterministic, canonically ordered Consequence Graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsequenceGraph {
    /// Plan ID this graph models.
    pub plan_id: String,
    /// Canonical node map sorted by ID.
    pub nodes: BTreeMap<String, GraphNode>,
    /// Deduplicated, sorted edges.
    pub edges: BTreeSet<GraphEdge>,
}

impl ConsequenceGraph {
    /// Construct the base Consequence Graph directly from a validated `Plan`.
    pub fn from_plan(plan: &Plan) -> Self {
        let mut g = Self {
            plan_id: plan.id.clone(),
            nodes: BTreeMap::new(),
            edges: BTreeSet::new(),
        };

        let principal_id = format!("principal:{}", plan.authority.principal);
        g.add_node(GraphNode {
            id: principal_id.clone(),
            kind: NodeKind::Principal,
            label: plan.authority.principal.clone(),
            provenance: Provenance::Declared,
        });

        for (res_id, res) in &plan.resources {
            let rnode = format!("resource:{}", res_id);
            g.add_node(GraphNode {
                id: rnode.clone(),
                kind: NodeKind::Resource,
                label: format!("{} ({})", res_id, res.sensitivity.as_str()),
                provenance: Provenance::Declared,
            });
            let bnode = format!("boundary:{}", res.boundary);
            g.add_node(GraphNode {
                id: bnode.clone(),
                kind: NodeKind::Boundary,
                label: res.boundary.clone(),
                provenance: Provenance::Declared,
            });
        }

        for act in &plan.actions {
            let anode = format!("action:{}", act.id);
            g.add_node(GraphNode {
                id: anode.clone(),
                kind: NodeKind::Action,
                label: format!("{} [{}]", act.name, act.reversibility.code()),
                provenance: Provenance::Declared,
            });

            let act_principal = act
                .authority
                .as_ref()
                .map(|a| format!("principal:{}", a.principal))
                .unwrap_or_else(|| principal_id.clone());
            if let Some(a) = &act.authority {
                g.add_node(GraphNode {
                    id: act_principal.clone(),
                    kind: NodeKind::Principal,
                    label: a.principal.clone(),
                    provenance: Provenance::Declared,
                });
            }
            g.add_edge(GraphEdge {
                source: anode.clone(),
                relation: EdgeRelation::AuthorizedBy,
                target: act_principal,
                provenance: Provenance::Declared,
            });

            for dep in &act.depends_on {
                g.add_edge(GraphEdge {
                    source: anode.clone(),
                    relation: EdgeRelation::DependsOn,
                    target: format!("action:{}", dep),
                    provenance: Provenance::Declared,
                });
            }

            for src in &act.consumes_from {
                g.add_edge(GraphEdge {
                    source: format!("action:{}", src),
                    relation: EdgeRelation::Enables,
                    target: anode.clone(),
                    provenance: Provenance::Declared,
                });
            }

            for (idx, eff) in act.effects.iter().enumerate() {
                let enode = format!("effect:{}:{}", act.id, idx);
                g.add_node(GraphNode {
                    id: enode.clone(),
                    kind: NodeKind::Effect,
                    label: format!("{} -> {}", eff.kind.as_str(), eff.target),
                    provenance: eff.provenance,
                });
                g.add_edge(GraphEdge {
                    source: anode.clone(),
                    relation: EdgeRelation::Causes,
                    target: enode.clone(),
                    provenance: eff.provenance,
                });

                let rnode = format!("resource:{}", eff.target);
                g.ensure_node(GraphNode {
                    id: rnode.clone(),
                    kind: NodeKind::Resource,
                    label: eff.target.clone(),
                    provenance: eff.provenance,
                });

                let rel = match eff.kind {
                    EffectKind::Read | EffectKind::SecretAccess => EdgeRelation::Reads,
                    EffectKind::Create => EdgeRelation::Creates,
                    EffectKind::Delete => EdgeRelation::Destroys,
                    EffectKind::ExternalCommunication
                    | EffectKind::Publication
                    | EffectKind::DataEgress
                    | EffectKind::TrustBoundaryCrossing => EdgeRelation::Crosses,
                    _ => EdgeRelation::Writes,
                };
                g.add_edge(GraphEdge {
                    source: anode.clone(),
                    relation: rel,
                    target: rnode.clone(),
                    provenance: eff.provenance,
                });

                if matches!(eff.kind, EffectKind::ObligationCreated) {
                    let onode = format!("obligation:{}:{}", act.id, idx);
                    g.add_node(GraphNode {
                        id: onode.clone(),
                        kind: NodeKind::Obligation,
                        label: format!("obligation on {}", eff.target),
                        provenance: eff.provenance,
                    });
                    g.add_edge(GraphEdge {
                        source: enode,
                        relation: EdgeRelation::Creates,
                        target: onode,
                        provenance: eff.provenance,
                    });
                }
            }
        }

        g
    }

    /// Insert or replace a node.
    pub fn add_node(&mut self, node: GraphNode) {
        self.nodes.insert(node.id.clone(), node);
    }

    /// Insert a node only if absent.
    pub fn ensure_node(&mut self, node: GraphNode) {
        self.nodes.entry(node.id.clone()).or_insert(node);
    }

    /// Insert a directed edge.
    pub fn add_edge(&mut self, edge: GraphEdge) {
        self.edges.insert(edge);
    }

    /// Deterministic BFS impact traversal from a starting node ID.
    pub fn reachable_from(&self, start_id: &str) -> Vec<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.nodes.contains_key(start_id) {
            visited.insert(start_id.to_string());
            queue.push_back(start_id.to_string());
        }
        while let Some(cur) = queue.pop_front() {
            for edge in &self.edges {
                if edge.source == cur && visited.insert(edge.target.clone()) {
                    queue.push_back(edge.target.clone());
                }
            }
        }
        visited.into_iter().collect()
    }

    /// Render deterministic Graphviz DOT output.
    pub fn to_dot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "digraph consequence_ir {{");
        let _ = writeln!(&mut out, "  rankdir=LR;");
        for node in self.nodes.values() {
            let escaped = node.label.replace('"', "\\\"");
            let _ = writeln!(
                &mut out,
                "  \"{}\" [label=\"{}: {} ({})\"];",
                node.id,
                node.kind.as_str(),
                escaped,
                node.provenance.as_str()
            );
        }
        for edge in &self.edges {
            let _ = writeln!(
                &mut out,
                "  \"{}\" -> \"{}\" [label=\"{} [{}]\"];",
                edge.source,
                edge.target,
                edge.relation.as_str(),
                edge.provenance.as_str()
            );
        }
        let _ = writeln!(&mut out, "}}");
        out
    }

    /// Render deterministic JSON output.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::pretty();
        w.object(|o| {
            o.str("plan_id", &self.plan_id);
            o.field("nodes", |w| {
                w.array(|a| {
                    for node in self.nodes.values() {
                        a.item(|w| {
                            w.object(|no| {
                                no.str("id", &node.id);
                                no.str("kind", node.kind.as_str());
                                no.str("label", &node.label);
                                no.str("provenance", node.provenance.as_str());
                            });
                        });
                    }
                });
            });
            o.field("edges", |w| {
                w.array(|a| {
                    for edge in &self.edges {
                        a.item(|w| {
                            w.object(|eo| {
                                eo.str("source", &edge.source);
                                eo.str("relation", edge.relation.as_str());
                                eo.str("target", &edge.target);
                                eo.str("provenance", edge.provenance.as_str());
                            });
                        });
                    }
                });
            });
        });
        w.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cir_ir::*;
    use std::collections::BTreeMap;

    #[test]
    fn deterministic_graph_and_reachability() {
        let plan = Plan {
            schema_version: "0.1".into(),
            id: "p1".into(),
            intent: "test".into(),
            authority: Authority {
                principal: "alice".into(),
                delegate: None,
                delegator: None,
                scopes: vec![],
                resource_scope: None,
                approval: None,
                expiry: None,
                revoked: false,
            },
            freshness: None,
            budget: Budget::default(),
            resources: BTreeMap::new(),
            actions: vec![Action {
                id: "a1".into(),
                name: "read".into(),
                targets: vec!["db://users".into()],
                depends_on: vec![],
                consumes_from: vec![],
                effects: vec![Effect {
                    kind: EffectKind::Read,
                    target: "db://users".into(),
                    sensitivity: Sensitivity::Confidential,
                    data_class: Some("pii".into()),
                    magnitude: EffectMagnitude::default(),
                    temporal: TemporalKind::Immediate,
                    provenance: Provenance::Declared,
                }],
                reversibility: Reversibility::R0Observational,
                reversibility_provenance: Provenance::Declared,
                idempotency: IdempotencySpec::default(),
                preconditions: vec![],
                postconditions: vec![],
                availability_impact: AvailabilityImpact::None,
                estimated_users: 0,
                regions: vec![],
                services: vec![],
                external_boundary: false,
                authority: None,
                freshness: None,
                hints: None,
            }],
            lifecycle_state: None,
            runbook: None,
        };

        let g1 = ConsequenceGraph::from_plan(&plan);
        let g2 = ConsequenceGraph::from_plan(&plan);
        assert_eq!(g1.to_json(), g2.to_json());
        assert_eq!(g1.to_dot(), g2.to_dot());
        let reach = g1.reachable_from("action:a1");
        assert!(reach.contains(&"effect:a1:0".to_string()));
        assert!(reach.contains(&"resource:db://users".to_string()));
    }
}
