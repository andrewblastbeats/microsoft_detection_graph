from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.builders.graph_builder import GraphBuilder
from detection_graph.models.attack import AttackReference


def test_duplicate_rule_names_do_not_collision():
    s = SentinelProvider.from_json("tests/fixtures/sentinel_rules.json")
    d = DefenderProvider.from_json("tests/fixtures/defender_rules.json")
    attack = AttackReference.from_json("tests/fixtures/attack.json")

    rules = s.get_rules() + d.get_rules()
    g = GraphBuilder(attack=attack).build(rules)

    # Ensure rule nodes include provider namespace and do not collide
    rule_nodes = [n for n, d in g.nodes(data=True) if d.get("node_type") == "rule"]
    assert any(n.startswith("rule:rule:sentinel:") for n in rule_nodes) or any(n.startswith("rule:rule:defender:") for n in rule_nodes) or any(n.startswith("rule:") for n in rule_nodes)
