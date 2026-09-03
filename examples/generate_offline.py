#!/usr/bin/env python3
"""Generate an embedded offline Sigma HTML example.

Usage: python examples/generate_offline.py
Produces examples/coverage_offline.html
"""
from pathlib import Path

from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.graph import DetectionGraph


def main():
    Path('examples').mkdir(exist_ok=True)
    sent = SentinelProvider.from_json('tests/fixtures/sentinel_rules.json').get_rules()
    defn = DefenderProvider.from_json('tests/fixtures/defender_rules.json').get_rules()
    DG = DetectionGraph.from_attack_json('tests/fixtures/attack.json')
    DG.add_rules(sent)
    DG.add_rules(defn)
    out = Path('examples/coverage_offline.html')
    DG.export_html(str(out), renderer='sigma', bundle='embed', seed=42)
    print('Wrote', out)


if __name__ == '__main__':
    main()
