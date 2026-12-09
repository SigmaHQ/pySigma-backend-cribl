from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import yaml
from sigma.correlations import SigmaCorrelationRule
from sigma.exceptions import SigmaConfigurationError, SigmaTransformationError
from sigma.pipelines.base import Pipeline
from sigma.processing.finalization import Finalizer
from sigma.processing.pipeline import ProcessingPipeline, QueryPostprocessingItem
from sigma.processing.postprocessing import QueryPostprocessingTransformation
from sigma.rule import SigmaRule

from sigma.backends.cribl.cribl import JS_IDENTIFIER, JS_RESERVED_NAMES, js_string

# Defaults of the pipeline variables that control the generation of Cribl pipelines.
CRIBL_PIPELINE_DEFAULTS: Dict[str, Any] = {
    "rule_id_field": "sigma_rule_id",  # Field that receives the ids of matching rules
    "rule_name_field": "sigma_rule_name",  # Field that receives the names of matching rules
    "output": "default",  # Output setting of the Cribl pipeline
    "async_func_timeout": 1000,  # Async function timeout of the Cribl pipeline in ms
}


def get_cribl_pipeline_var(pipeline: Optional[ProcessingPipeline], name: str) -> Any:
    """Get the value of a Cribl pipeline variable from the processing pipeline or its default."""
    pipeline_vars = pipeline.vars if pipeline is not None else {}
    return pipeline_vars.get(name, CRIBL_PIPELINE_DEFAULTS[name])


def get_rule_name(rule: SigmaRule) -> str:
    """Determine the name that identifies a rule in enriched events: the name attribute of the
    rule, the name of the rule file without its suffix or finally the rule title."""
    if rule.name:
        return rule.name
    if rule.source is not None:
        return rule.source.path.stem
    return rule.title


@dataclass
class CriblEvalFunctionTransformation(QueryPostprocessingTransformation):
    """Embed a Cribl filter expression into an Eval function that appends the identifier and the
    name of the Sigma rule to array fields of matching events. The names of these fields are
    defined by the pipeline variables *rule_id_field* and *rule_name_field*. A field is omitted
    if the corresponding variable is set to null."""

    def apply(self, rule: SigmaRule | SigmaCorrelationRule, query: Any) -> Dict[str, Any]:
        super().apply(rule, query)
        if not isinstance(rule, SigmaRule):
            raise SigmaTransformationError(
                "Only Sigma detection rules can be converted into Cribl pipeline functions."
            )
        if not isinstance(query, str):
            raise SigmaTransformationError(
                "Cribl pipeline function can only be generated from a filter expression string."
            )

        add = []
        id_field = get_cribl_pipeline_var(self._pipeline, "rule_id_field")
        name_field = get_cribl_pipeline_var(self._pipeline, "rule_name_field")
        for field in (id_field, name_field):
            if field is not None and (
                not isinstance(field, str)
                or JS_IDENTIFIER.match(field) is None
                or field in JS_RESERVED_NAMES
            ):
                raise SigmaConfigurationError(
                    f"Cribl pipeline field name '{field}' must be a valid JavaScript identifier."
                )
        if id_field is not None:
            if rule.id is None:
                raise SigmaTransformationError(
                    f"Rule '{rule.title}' has no id that could be added to matching events.",
                    source=rule.source,
                )
            add.append((id_field, str(rule.id)))
        if name_field is not None:
            add.append((name_field, get_rule_name(rule)))
        if not add:
            raise SigmaConfigurationError(
                "At least one of the pipeline variables 'rule_id_field' or 'rule_name_field' must be set."
            )

        return {
            "id": "eval",
            "filter": query,
            "disabled": False,
            "final": False,
            "description": f"Sigma rule: {rule.title}",
            "conf": {
                "add": [
                    {
                        "name": field,
                        "value": f"[...({field} || []), {js_string(value)}]",
                    }
                    for field, value in add
                ]
            },
        }


@dataclass
class CriblPipelineFinalizer(Finalizer):
    """Generate a Cribl Stream pipeline configuration (conf.yml) from pipeline functions."""

    def apply(self, queries: List[Any]) -> str:
        return yaml.safe_dump(
            {
                "output": get_cribl_pipeline_var(self._pipeline, "output"),
                "groups": {},
                "asyncFuncTimeout": get_cribl_pipeline_var(self._pipeline, "async_func_timeout"),
                "functions": queries,
            },
            sort_keys=False,
            allow_unicode=True,
            width=float("inf"),
        )


@Pipeline
def cribl_pipeline(**pipeline_vars: Any) -> ProcessingPipeline:
    """Processing pipeline that generates a complete Cribl Stream pipeline from the converted
    rules. Each rule results in an Eval function that enriches matching events with the id and
    the name of the rule.

    The following settings can be passed as keyword arguments or defined as variables (vars) of
    another processing pipeline that is used together with this one:

    * rule_id_field: field that receives the ids of matching rules (default: sigma_rule_id).
    * rule_name_field: field that receives the names of matching rules (default: sigma_rule_name).
    * output: output setting of the Cribl pipeline (default: default).
    * async_func_timeout: async function timeout of the Cribl pipeline in ms (default: 1000).

    A field isn't added if its name is set to None.
    """
    unknown = set(pipeline_vars) - set(CRIBL_PIPELINE_DEFAULTS)
    if unknown:
        raise SigmaConfigurationError(
            "Unknown Cribl pipeline setting: " + ", ".join(sorted(unknown))
        )
    return ProcessingPipeline(
        name="Cribl Stream pipeline generation",
        allowed_backends=frozenset({"cribl"}),
        priority=100,
        postprocessing_items=[
            QueryPostprocessingItem(
                identifier="cribl_eval_function",
                transformation=CriblEvalFunctionTransformation(),
            )
        ],
        finalizers=[CriblPipelineFinalizer()],
        vars=pipeline_vars,
    )
