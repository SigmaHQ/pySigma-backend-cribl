![Tests](https://github.com/thomaspatzke/pySigma-backend-cribl/actions/workflows/test.yml/badge.svg)
![Status](https://img.shields.io/badge/Status-pre--release-orange)

# pySigma Cribl Backend

This is the [Cribl Stream](https://cribl.io/stream/) backend for pySigma. It provides the package
`sigma.backends.cribl` with the `CriblBackend` class that converts Sigma rules into JavaScript
filter expressions as they are used in routes and pipeline functions of Cribl Stream.

Further, it contains the following processing pipeline in `sigma.pipelines.cribl`:

* `cribl_pipeline` (`cribl` in Sigma CLI): generates a complete Cribl Stream pipeline that enriches events with the ids
  and names of all matching Sigma rules.

Correlation rules are not supported.

This backend is currently maintained by:

* [Thomas Patzke](https://github.com/thomaspatzke/)

## Filter expressions

Without a processing pipeline, the backend generates one filter expression per rule:

```
sigma convert -t cribl --without-pipeline rule.yml
```

```javascript
/\\powershell\.exe$/i.test([Image]) && EventID == 4688
```

Notes on the generated expressions:

* String values are matched with regular expressions, which are case-insensitive unless the
  `cased` modifier is used. The expressions are tested against `[field]` instead of `field`,
  because JavaScript would test a missing field as the string `undefined`. As a consequence,
  missing fields and `null` values are handled like empty strings.
* Field names that aren't valid JavaScript identifiers are referenced via the event object, e.g.
  `__e['field-name']`.
* Dots in field names are treated as access to nested fields (`process.name` is the field `name`
  in the object `process`).
* Keywords (values that aren't bound to a field) are searched in the field `_raw`.

The backend has the following options (`-O name=value` in Sigma CLI):

* `nested_fields`: set to `false` to treat field names containing dots as names of top-level
  fields, e.g. `__e['process.name']`.
* `raw_field`: name of the field that is searched for keywords (default: `_raw`).

## Pipelines

The processing pipeline `cribl_pipeline` (identifier `cribl` in Sigma CLI) embeds the filter expression of each rule into an Eval
function and outputs the pipeline configuration as YAML. This is the content of the file
`conf.yml` of a pipeline:

```
sigma convert -t cribl -p cribl -o conf.yml rules/
```

```yaml
output: default
groups: {}
asyncFuncTimeout: 1000
functions:
- id: eval
  filter: /\\powershell\.exe$/i.test([Image]) && EventID == 4688
  disabled: false
  final: false
  description: 'Sigma rule: PowerShell Process Creation'
  conf:
    add:
    - name: sigma_rule_id
      value: '[...(sigma_rule_id || []), ''324a02b6-9412-4cee-ad8a-580a5b233303'']'
    - name: sigma_rule_name
      value: '[...(sigma_rule_name || []), ''powershell_process_creation'']'
```

The fields are arrays that contain one entry for each matching rule. The rule name is the first
available of:

1. the `name` attribute of the rule,
2. the name of the rule file without its suffix,
3. the title of the rule.

Rules must have an id unless the id field is disabled.

### Settings

| Setting              | Default           | Description                                        |
|----------------------|-------------------|----------------------------------------------------|
| `rule_id_field`      | `sigma_rule_id`   | Field that receives the ids of matching rules.     |
| `rule_name_field`    | `sigma_rule_name` | Field that receives the names of matching rules.   |
| `output`             | `default`         | Output setting of the generated pipeline.          |
| `async_func_timeout` | `1000`            | Async function timeout of the pipeline in ms.      |

A field is omitted if its name is set to `null`. The settings are variables of the processing
pipeline. With Sigma CLI they are defined in an additional pipeline file:

```yaml
name: Cribl pipeline settings
priority: 100
vars:
  rule_id_field: detection_ids
  rule_name_field: null
```

```
sigma convert -t cribl -p cribl -p settings.yml -o conf.yml rules/
```

In Python code they can be passed as parameters:

```python
from sigma.backends.cribl import CriblBackend
from sigma.pipelines.cribl import cribl_pipeline

backend = CriblBackend(cribl_pipeline(rule_id_field="detection_ids", rule_name_field=None))
```

## Testing

The unit tests run with `poetry run pytest`. Additional integration tests run the generated
filter expressions and pipelines with test events in a Cribl Stream instance. They are skipped
unless the environment variable `CRIBL_URL` is set:

```
docker run -d -p 9000:9000 cribl/cribl:4.21.0
CRIBL_URL=http://localhost:9000 poetry run pytest -m cribl
```

The credentials can be set with `CRIBL_USERNAME` and `CRIBL_PASSWORD` (default: `admin`/`admin`).
