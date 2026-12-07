from __future__ import annotations

import networkx as nx


def export_graphml(graph: nx.DiGraph, path: str) -> None:
    nx.write_graphml(graph, path)
