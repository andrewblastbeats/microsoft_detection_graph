from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.models.attack import AttackReference
from detection_graph.builders.graph_builder import GraphBuilder
from detection_graph.analytics import coverage_by_technique


def test_unique_rule_coverage_counts():
    s = SentinelProvider.from_json("tests/fixtures/sentinel_rules.json")
    d = DefenderProvider.from_json("tests/fixtures/defender_rules.json")
    attack = AttackReference.from_json("tests/fixtures/attack.json")

    rules = s.get_rules() + d.get_rules()
    g = GraphBuilder(attack=attack).build(rules)

    df = coverage_by_technique(g)
    # coverage_count should equal length of rules list intersection with technique preds
    for _, row in df.iterrows():
        tech_node = row["technique"]
        preds = [p for p in g.predecessors(tech_node) if g.nodes[p].get("node_type") == "rule"]
        assert row["coverage_count"] == len(set(preds))
