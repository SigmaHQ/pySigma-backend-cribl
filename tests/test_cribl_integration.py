"""Integration tests that run the generated filter expressions and pipelines in a Cribl Stream
instance. They are skipped unless the environment variable CRIBL_URL points to an instance, e.g.
a container started with:

    docker run -d -p 9000:9000 cribl/cribl:4.21.0

The credentials can be set with CRIBL_USERNAME and CRIBL_PASSWORD (default: admin/admin).
"""

import pytest
import yaml
from backend_cases import CASES, rule
from sigma.backends.cribl import CriblBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.cribl import cribl_pipeline

pytestmark = pytest.mark.cribl


@pytest.mark.parametrize(
    "detection,matching,not_matching",
    [(case[1], case[3], case[4]) for case in CASES],
    ids=[case[0] for case in CASES],
)
def test_cribl_filter_expression(cribl, detection, matching, not_matching):
    filter_expression = CriblBackend().convert(rule(detection))[0]
    events = matching + not_matching
    assert cribl.filter_matches(filter_expression, events) == [True] * len(matching) + [
        False
    ] * len(not_matching)


def test_cribl_flat_field_names(cribl):
    filter_expression = CriblBackend(nested_fields=False).convert(rule("""
                sel:
                    nested.field: value
                condition: sel
            """))[0]
    assert cribl.filter_matches(
        filter_expression, [{"nested.field": "value"}, {"nested": {"field": "value"}}]
    ) == [True, False]


RULES = """
title: Rule with name
id: 5013332f-8a70-4a04-bcf1-06a98a2cb8a1
name: rule_with_name
status: test
logsource:
    category: test
detection:
    sel:
        fieldA: valueA
    condition: sel
---
title: Rule's "title"
id: 6f3e2987-db24-4c78-a860-b4f4095a7095
status: test
logsource:
    category: test
detection:
    sel:
        fieldB: valueB
    condition: sel
"""


def run_rules(cribl, events, **pipeline_vars):
    conf = yaml.safe_load(
        CriblBackend(cribl_pipeline(**pipeline_vars)).convert(SigmaCollection.from_yaml(RULES))
    )
    results = cribl.run_pipeline(conf, [{**event, "n": i} for i, event in enumerate(events)])
    return sorted(results, key=lambda item: item["n"])


def test_cribl_pipeline(cribl):
    results = run_rules(
        cribl,
        [
            {"fieldA": "valueA"},
            {"fieldB": "valueB"},
            {"fieldA": "valueA", "fieldB": "valueB"},
            {"fieldA": "other"},
            {"fieldA": "valueA", "sigma_rule_id": ["previous"]},
        ],
    )
    assert [(e.get("sigma_rule_id"), e.get("sigma_rule_name")) for e in results] == [
        (["5013332f-8a70-4a04-bcf1-06a98a2cb8a1"], ["rule_with_name"]),
        (["6f3e2987-db24-4c78-a860-b4f4095a7095"], ['Rule\'s "title"']),
        (
            ["5013332f-8a70-4a04-bcf1-06a98a2cb8a1", "6f3e2987-db24-4c78-a860-b4f4095a7095"],
            ["rule_with_name", 'Rule\'s "title"'],
        ),
        (None, None),
        (["previous", "5013332f-8a70-4a04-bcf1-06a98a2cb8a1"], ["rule_with_name"]),
    ]


def test_cribl_pipeline_custom_fields(cribl):
    results = run_rules(
        cribl, [{"fieldA": "valueA"}], rule_id_field=None, rule_name_field="detections"
    )
    assert results[0]["detections"] == ["rule_with_name"]
    assert "sigma_rule_id" not in results[0]
    assert "sigma_rule_name" not in results[0]
