from detection_graph.models.attack import AttackReference
from detection_graph.providers.sentinel import SentinelProvider
from detection_graph.builders.graph_builder import GraphBuilder
from detection_graph.models.detection import DetectionRule


def test_technique_used_by_multiple_tactics():
    # Create a small ATT&CK fixture where T1059 maps to execution and defense-evasion
    attack = AttackReference.from_json("tests/fixtures/attack.json")
    # ensure technique T1059 has multiple tactics in fixture
    tech = attack.techniques.get("T1059")
    assert tech is not None
    assert len(tech.tactics) >= 2

    s = SentinelProvider.from_json("tests/fixtures/sentinel_rules.json")
    rules = list(s.get_rules())

    # Add synthetic rules to ensure tactic nodes exist in the graph for each tactic
    for tac in tech.tactics:
        rules.append(
            DetectionRule(
                id=f"synthetic-{tac}",
                name=f"synthetic {tac}",
                source_product="synthetic",
                source_provider="synthetic",
                tactics=[tac],
                techniques=[],
            )
        )

    g = GraphBuilder(attack=attack).build(rules)

    # tactic->technique edges should exist for each tactic associated in ATT&CK
    for tac in tech.tactics:
        assert g.has_edge(f"tactic:{tac}", f"technique:{tech.id}")
