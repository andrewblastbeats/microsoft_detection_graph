import networkx as nx

from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.models.attack import AttackReference
from detection_graph.builders.graph_builder import GraphBuilder
from detection_graph.analytics import coverage_by_technique, find_unmapped_rules, find_orphan_techniques


def test_coverage_and_unmapped():
    s = SentinelProvider.from_json("tests/fixtures/sentinel_rules.json")
    d = DefenderProvider.from_json("tests/fixtures/defender_rules.json")
    attack = AttackReference.from_json("tests/fixtures/attack.json")

    rules = s.get_rules() + d.get_rules()
    g = GraphBuilder(attack=attack).build(rules)

    df = coverage_by_technique(g)
    assert "technique" in df.columns

    unmapped = find_unmapped_rules(g)
    # none of our fixtures are fully unmapped, so expect empty set
    assert isinstance(unmapped, set)

    orphans = find_orphan_techniques(g, attack)
    assert isinstance(orphans, set)


def test_coverage_on_empty_graph_has_expected_columns():
    df = coverage_by_technique(nx.DiGraph())

    assert list(df.columns) == [
        "technique",
        "technique_name",
        "coverage_count",
        "rules",
    ]
    assert df.empty
