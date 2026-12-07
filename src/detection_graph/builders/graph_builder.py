from __future__ import annotations

from typing import Iterable
import networkx as nx

from detection_graph.models.detection import DetectionRule
from detection_graph.models.attack import AttackReference


class GraphBuilder:
    """Builds a NetworkX directed graph from detection rules and ATT&CK data.

    Nodes use collision-resistant ids with prefixes:
      - `tactic:<id>`
      - `technique:<id>`
      - `rule:<provider>:<id>`
      - `product:<normalized-name>`

    Edges include explicit `relation` attributes such as `mapped_to_tactic`,
    `mapped_to_technique`, `provided_by`, and `contains_technique`.
    """

    def __init__(self, attack: AttackReference | None = None):
        self.attack = attack

    @staticmethod
    def _tactic_node_id(tactic_id: str) -> str:
        return f"tactic:{tactic_id}"

    @staticmethod
    def _technique_node_id(tech_id: str) -> str:
        return f"technique:{tech_id}"

    @staticmethod
    def _rule_node_id(rule: DetectionRule) -> str:
        # DetectionRule.id already includes provider prefix in our providers
        return f"rule:{rule.id}"

    @staticmethod
    def _product_node_id(product_name: str) -> str:
        return f"product:{product_name.lower().replace(' ', '-') }"

    def _attack_tactic_name(self, tactic_id: str) -> str:
        if self.attack is None:
            return tactic_id
        tactic = self.attack.tactics.get(tactic_id)
        return tactic.name if tactic else tactic_id

    def _attack_technique_name(self, technique_id: str) -> str:
        if self.attack is None:
            return technique_id
        technique = self.attack.techniques.get(technique_id)
        return technique.name if technique else technique_id

    def build(self, rules: Iterable[DetectionRule]) -> nx.DiGraph:
        g = nx.DiGraph()

        for rule in rules:
            rid = self._rule_node_id(rule)
            g.add_node(rid, node_type="rule", name=rule.name, severity=rule.severity, source_product=rule.source_product)

            # product node
            prod_id = self._product_node_id(rule.source_product)
            if not g.has_node(prod_id):
                g.add_node(prod_id, node_type="product", name=rule.source_product)
            g.add_edge(rid, prod_id, relation="provided_by")

            # rule -> tactics
            for t in rule.tactics:
                t_id = self._tactic_node_id(t)
                if not g.has_node(t_id):
                    g.add_node(
                        t_id,
                        node_type="tactic",
                        name=self._attack_tactic_name(t),
                    )
                elif self.attack is not None and t in self.attack.tactics:
                    g.nodes[t_id]["name"] = self._attack_tactic_name(t)
                g.add_edge(rid, t_id, relation="mapped_to_tactic")

            # rule -> techniques
            for tech in rule.techniques:
                tech_id = self._technique_node_id(tech)
                if not g.has_node(tech_id):
                    g.add_node(
                        tech_id,
                        node_type="technique",
                        name=self._attack_technique_name(tech),
                    )
                elif self.attack is not None and tech in self.attack.techniques:
                    g.nodes[tech_id]["name"] = self._attack_technique_name(tech)
                g.add_edge(rid, tech_id, relation="mapped_to_technique")

        # Optionally add tactic->technique relationships when supported by ATT&CK data
        if self.attack is not None:
            for tech_id, tech in self.attack.techniques.items():
                tech_node = self._technique_node_id(tech_id)
                for tac in tech.tactics:
                    tac_node = self._tactic_node_id(tac)
                    # Only add if both nodes exist in the graph
                    if g.has_node(tac_node) and g.has_node(tech_node):
                        g.add_edge(tac_node, tech_node, relation="contains_technique")

        return g
