from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.providers.defender import DefenderProvider
from detection_graph.models.attack import AttackReference
from detection_graph.builders.graph_builder import GraphBuilder


def test_graph_builder_no_cartesian_product():
    sentinel = SentinelProvider.from_json("tests/fixtures/sentinel_rules.json")
    defender = DefenderProvider.from_json("tests/fixtures/defender_rules.json")
    attack = AttackReference.from_json("tests/fixtures/attack.json")

    rules = sentinel.get_rules() + defender.get_rules()
    builder = GraphBuilder(attack=attack)
    g = builder.build(rules)

    # Check that rule nodes exist
    assert any(n.startswith("rule:") for n in g.nodes)
    assert "rule:sentinel:s-1" in g.nodes
    assert not any(n.startswith("rule:rule:") for n in g.nodes)

    # Check that T1078 is present and linked correctly
    tech_node = "technique:T1078"
    tac_node = "tactic:initial-access"
    assert g.has_node(tech_node)
    assert g.has_node(tac_node)
    assert g.nodes[tech_node]["name"] == "Valid Accounts"
    assert g.nodes[tac_node]["name"] == "Initial Access"

    # tactic -> technique should exist because attack.json maps T1078 -> initial-access
    assert g.has_edge(tac_node, tech_node)

    # ensure we DO NOT create tactic:initial-access -> technique:T1059 (not mapped)
    assert not g.has_edge("tactic:initial-access", "technique:T1059")

    # rule to product edges
    assert any(e for e in g.edges(data=True) if e[2].get("relation") == "provided_by")
