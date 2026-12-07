from __future__ import annotations

from typing import Set
import pandas as pd
import networkx as nx


def coverage_by_technique(graph: nx.DiGraph) -> pd.DataFrame:
    """Return a DataFrame with technique id and unique-rule coverage counts."""
    rows = []
    for n, d in graph.nodes(data=True):
        if d.get("node_type") == "technique":
            # find rules that map to this technique
            preds = [p for p in graph.predecessors(n) if graph.nodes[p].get("node_type") == "rule"]
            unique_rules = set(preds)
            rows.append({"technique": n, "technique_name": d.get("name"), "coverage_count": len(unique_rules), "rules": list(unique_rules)})

    df = pd.DataFrame(
        rows,
        columns=["technique", "technique_name", "coverage_count", "rules"],
    )
    return df.sort_values("coverage_count", ascending=False)


def find_unmapped_rules(graph: nx.DiGraph) -> Set[str]:
    """Return rule node ids that have no tactic and no technique mapping."""
    unmapped = set()
    for n, d in graph.nodes(data=True):
        if d.get("node_type") == "rule":
            has_tactic = any(graph.edges[n, v].get("relation") == "mapped_to_tactic" for v in graph.successors(n) if graph.nodes[v].get("node_type") == "tactic")
            has_tech = any(graph.edges[n, v].get("relation") == "mapped_to_technique" for v in graph.successors(n) if graph.nodes[v].get("node_type") == "technique")
            if not has_tactic and not has_tech:
                unmapped.add(n)
    return unmapped


def find_orphan_techniques(graph: nx.DiGraph, attack_reference=None) -> Set[str]:
    """Return techniques that exist in the graph or ATT&CK reference but have zero mapped rules."""
    orphans = set()
    # techniques present in graph
    for n, d in graph.nodes(data=True):
        if d.get("node_type") == "technique":
            preds = [p for p in graph.predecessors(n) if graph.nodes[p].get("node_type") == "rule"]
            if not preds:
                orphans.add(n)

    # optionally include techniques from attack_reference that are not in graph or have no rules
    if attack_reference is not None:
        for tech_id in attack_reference.techniques.keys():
            node_id = f"technique:{tech_id}"
            if node_id not in graph.nodes:
                orphans.add(node_id)

    return orphans
