#!/usr/bin/env python3
"""Generate an embedded offline Sigma HTML example.

Usage: python examples/generate_offline.py
Produces examples/coverage_offline.html
"""
from pathlib import Path

from detection_graph.graph import DetectionGraph
from detection_graph.providers.sentinel import SentinelProvider


def main():
    Path("examples").mkdir(exist_ok=True)
    rules = SentinelProvider.from_json("examples/try-sentinel-rules.json").get_rules()
    graph = DetectionGraph.from_attack_json("examples/try-attack-reference.json")
    graph.add_rules(rules)
    output = Path("examples/coverage_offline.html")
    graph.export_html(str(output), renderer="sigma", bundle="embed", seed=42)
    print("Wrote", output)


if __name__ == '__main__':
    main()
