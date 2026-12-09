import pytest
import yaml
from sigma.backends.cribl import CriblBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaConfigurationError, SigmaTransformationError
from sigma.pipelines.cribl import (
    CriblEvalFunctionTransformation,
    CriblPipelineFinalizer,
    cribl_pipeline,
)
from sigma.processing.pipeline import ProcessingPipeline
from sigma.rule import SigmaRule

RULE_ID = "5013332f-8a70-4a04-bcf1-06a98a2cb8a1"


def rule(name=True, rule_id=True, title="Test rule") -> str:
    return f"""
title: {title}
{"id: " + RULE_ID if rule_id else ""}
{"name: test_rule" if name else ""}
status: test
logsource:
    category: test
detection:
    sel:
        fieldA: valueA
    condition: sel
"""


def convert(rules: str, pipeline: ProcessingPipeline) -> dict:
    return yaml.safe_load(CriblBackend(pipeline).convert(SigmaCollection.from_yaml(rules)))


def test_cribl_pipeline():
    assert CriblBackend(cribl_pipeline()).convert(SigmaCollection.from_yaml(rule())) == (
        """output: default
groups: {}
asyncFuncTimeout: 1000
functions:
- id: eval
  filter: /^valueA$/i.test([fieldA])
  disabled: false
  final: false
  description: 'Sigma rule: Test rule'
  conf:
    add:
    - name: sigma_rule_id
      value: '[...(sigma_rule_id || []), ''5013332f-8a70-4a04-bcf1-06a98a2cb8a1'']'
    - name: sigma_rule_name
      value: '[...(sigma_rule_name || []), ''test_rule'']'
"""
    )


def test_cribl_pipeline_multiple_rules():
    second_rule = """
title: Second rule
id: 6f3e2987-db24-4c78-a860-b4f4095a7095
logsource:
    category: test
detection:
    sel:
        fieldB: 1
    condition: sel
"""
    result = convert(rule() + "---" + second_rule, cribl_pipeline())
    assert [(f["filter"], f["conf"]["add"][0]["value"]) for f in result["functions"]] == [
        (
            "/^valueA$/i.test([fieldA])",
            "[...(sigma_rule_id || []), '5013332f-8a70-4a04-bcf1-06a98a2cb8a1']",
        ),
        (
            "fieldB == 1",
            "[...(sigma_rule_id || []), '6f3e2987-db24-4c78-a860-b4f4095a7095']",
        ),
    ]


def test_cribl_pipeline_settings():
    result = convert(
        rule(),
        cribl_pipeline(
            rule_id_field="rule_ids",
            rule_name_field="rule_names",
            output="splunk",
            async_func_timeout=500,
        ),
    )
    assert result["output"] == "splunk"
    assert result["asyncFuncTimeout"] == 500
    assert result["functions"][0]["conf"]["add"] == [
        {"name": "rule_ids", "value": f"[...(rule_ids || []), '{RULE_ID}']"},
        {"name": "rule_names", "value": "[...(rule_names || []), 'test_rule']"},
    ]


def test_cribl_pipeline_settings_from_vars_of_other_pipeline():
    result = convert(
        rule(),
        cribl_pipeline() + ProcessingPipeline.from_yaml("""
                name: Settings
                priority: 100
                vars:
                    rule_id_field: rule_ids
                    rule_name_field: null
            """),
    )
    assert result["functions"][0]["conf"]["add"] == [
        {"name": "rule_ids", "value": f"[...(rule_ids || []), '{RULE_ID}']"},
    ]


def test_cribl_pipeline_without_id_field():
    result = convert(rule(rule_id=False), cribl_pipeline(rule_id_field=None))
    assert result["functions"][0]["conf"]["add"] == [
        {"name": "sigma_rule_name", "value": "[...(sigma_rule_name || []), 'test_rule']"},
    ]


def test_cribl_pipeline_name_from_file_name(tmp_path):
    path = tmp_path / "rule_file_name.yml"
    path.write_text(rule(name=False))
    result = yaml.safe_load(
        CriblBackend(cribl_pipeline()).convert(SigmaCollection.load_ruleset([path]))
    )
    assert result["functions"][0]["conf"]["add"][1] == {
        "name": "sigma_rule_name",
        "value": "[...(sigma_rule_name || []), 'rule_file_name']",
    }


def test_cribl_pipeline_name_from_title():
    result = convert(rule(name=False, title="Rule's \\ title"), cribl_pipeline())
    assert result["functions"][0]["conf"]["add"][1] == {
        "name": "sigma_rule_name",
        "value": "[...(sigma_rule_name || []), 'Rule\\'s \\\\ title']",
    }


def test_cribl_pipeline_rule_without_id():
    with pytest.raises(SigmaTransformationError, match="has no id"):
        convert(rule(rule_id=False), cribl_pipeline())


def test_cribl_pipeline_no_fields():
    with pytest.raises(SigmaConfigurationError, match="At least one"):
        convert(rule(), cribl_pipeline(rule_id_field=None, rule_name_field=None))


@pytest.mark.parametrize("field", ["field-name", "class", "nested.field", 1])
def test_cribl_pipeline_invalid_field_name(field):
    with pytest.raises(SigmaConfigurationError, match="valid JavaScript identifier"):
        convert(rule(), cribl_pipeline(rule_name_field=field))


def test_cribl_pipeline_unknown_setting():
    with pytest.raises(SigmaConfigurationError, match="Unknown Cribl pipeline setting: foo"):
        cribl_pipeline(foo="bar")


def test_cribl_eval_function_transformation_defaults_without_pipeline():
    sigma_rule = SigmaRule.from_yaml(rule())
    assert CriblEvalFunctionTransformation().apply(sigma_rule, "fieldA == 1")["conf"]["add"][0][
        "name"
    ] == ("sigma_rule_id")


def test_cribl_eval_function_transformation_non_string_query():
    with pytest.raises(SigmaTransformationError, match="filter expression string"):
        CriblEvalFunctionTransformation().apply(SigmaRule.from_yaml(rule()), {"query": "x"})


def test_cribl_eval_function_transformation_correlation_rule():
    correlation_rule = SigmaCorrelationRule.from_yaml("""
title: Correlation
correlation:
    type: event_count
    rules:
        - test_rule
    group-by:
        - fieldA
    timespan: 1h
    condition:
        gte: 10
""")
    with pytest.raises(SigmaTransformationError, match="Only Sigma detection rules"):
        CriblEvalFunctionTransformation().apply(correlation_rule, "fieldA == 1")


def test_cribl_pipeline_finalizer_defaults_without_pipeline():
    assert yaml.safe_load(CriblPipelineFinalizer().apply([])) == {
        "output": "default",
        "groups": {},
        "asyncFuncTimeout": 1000,
        "functions": [],
    }
