from __future__ import annotations

from typing import Iterable
import networkx as nx

from detection_graph.builders.graph_builder import GraphBuilder
from detection_graph.models.attack import AttackReference
from detection_graph.analytics import coverage as analytics_module
from detection_graph.exporters import json as json_exporter
from detection_graph.exporters import graphml as graphml_exporter
from detection_graph.exporters import html as html_exporter


class DetectionGraph:
    def __init__(self, attack: AttackReference | None = None):
        self._attack = attack
        self._graph = nx.DiGraph()
        self._builder = GraphBuilder(attack=attack)

    @classmethod
    def from_attack_json(cls, path: str) -> "DetectionGraph":
        attack = AttackReference.from_json(path)
        return cls(attack=attack)

    def add_rules(self, rules: Iterable):
        g2 = self._builder.build(rules)
        self._graph = nx.compose(self._graph, g2)

    def export_json(self, path: str) -> None:
        json_exporter.export_json(self._graph, path)

    def export_graphml(self, path: str) -> None:
        graphml_exporter.export_graphml(self._graph, path)

    def export_html(self, path: str, hierarchical: bool = False, renderer: str | None = None, seed: int = 42, bundle: str = "cdn") -> None:
        html_exporter.export_html(self._graph, path, hierarchical=hierarchical, renderer=renderer, seed=seed, bundle=bundle)

    @property
    def analytics(self):
        class A:
            def __init__(self, g, attack):
                self._g = g
                self._attack = attack

            def coverage_by_technique(self):
                return analytics_module.coverage_by_technique(self._g)

            def unmapped_rules(self):
                return analytics_module.find_unmapped_rules(self._g)

            def orphan_techniques(self):
                return analytics_module.find_orphan_techniques(self._g, self._attack)

        return A(self._graph, self._attack)
