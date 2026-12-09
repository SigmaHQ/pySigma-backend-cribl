import re
from typing import Any, ClassVar, Dict, Optional, Pattern, Tuple

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionItem,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.exceptions import SigmaValueError
from sigma.processing.pipeline import ProcessingPipeline
from sigma.types import (
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaRegularExpression,
    SigmaRegularExpressionFlag,
    SigmaString,
    SpecialChars,
)

# Names that can't be used as bare identifiers in a Cribl expression: JavaScript reserved words
# and literals as well as the globals Cribl provides to expressions.
JS_RESERVED_NAMES = frozenset("""
    await break case catch class const continue debugger default delete do else enum export
    extends false finally for function if implements import in instanceof interface let new null
    package private protected public return static super switch this throw true try typeof var
    void while with yield undefined NaN Infinity arguments eval C __e
    """.split())

JS_IDENTIFIER = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
JS_REGEX_SPECIAL = frozenset("\\^$.|?*+()[]{}/")
JS_CONTROL_CHAR_ESCAPES = {
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def escape_js_control_char(c: str) -> Optional[str]:
    """Return an escape sequence for characters that must not appear literally in a JavaScript
    string or regular expression literal, or None if the character can be used as is."""
    if c in JS_CONTROL_CHAR_ESCAPES:
        return JS_CONTROL_CHAR_ESCAPES[c]
    if ord(c) < 0x20 or ord(c) == 0x7F or c in "\u2028\u2029":
        return f"\\u{ord(c):04x}"
    return None


def js_string(s: str) -> str:
    """Convert a string into a single-quoted JavaScript string literal."""
    return (
        "'" + "".join("\\" + c if c in "\\'" else (escape_js_control_char(c) or c) for c in s) + "'"
    )


def js_regex_escape(s: str) -> str:
    """Escape a plain string for usage inside a JavaScript regular expression literal."""
    return "".join(
        "\\" + c if c in JS_REGEX_SPECIAL else (escape_js_control_char(c) or c) for c in s
    )


class CriblBackend(TextQueryBackend):
    """Cribl Stream backend. Converts Sigma rules into JavaScript filter expressions that can be
    used in routes and pipeline functions of Cribl Stream."""

    name: ClassVar[str] = "Cribl Stream backend"
    formats: Dict[str, str] = {
        "default": "Cribl Stream JavaScript filter expressions",
    }
    requires_pipeline: bool = False

    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (
        ConditionNOT,
        ConditionAND,
        ConditionOR,
    )
    group_expression: ClassVar[str] = "({expr})"

    # Boolean operators. The separator is contained in the binary operator tokens to get a NOT
    # expression without space between operator and operand.
    token_separator: str = ""
    or_token: ClassVar[str] = " || "
    and_token: ClassVar[str] = " && "
    not_token: ClassVar[str] = "!"
    eq_token: ClassVar[str] = " == "

    # String values that are not converted into regular expressions (CIDR networks)
    str_quote: ClassVar[str] = "'"
    escape_char: ClassVar[str] = "\\"
    add_escaped: ClassVar[str] = "\\"
    bool_values: ClassVar[Dict[bool, str]] = {
        True: "true",
        False: "false",
    }

    # Regular expressions are tested against [field] instead of field. The conversion of a
    # single-element array into a string results in an empty string for missing fields and null
    # values, while RegExp.test(undefined) would test against the string "undefined".
    regex_test_expression: ClassVar[str] = "/{regex}/{flags}.test([{field}])"
    re_flags: Dict[SigmaRegularExpressionFlag, str] = {
        SigmaRegularExpressionFlag.IGNORECASE: "i",
        SigmaRegularExpressionFlag.MULTILINE: "m",
        SigmaRegularExpressionFlag.DOTALL: "s",
    }

    # CIDR expressions
    cidr_expression: ClassVar[Optional[str]] = "C.Net.cidrMatch('{value}', {field})"

    # Numeric comparison operators
    compare_op_expression: ClassVar[str] = "{field} {operator} {value}"
    compare_operators: ClassVar[Dict[SigmaCompareExpression.CompareOperators, str]] = {
        SigmaCompareExpression.CompareOperators.LT: "<",
        SigmaCompareExpression.CompareOperators.LTE: "<=",
        SigmaCompareExpression.CompareOperators.GT: ">",
        SigmaCompareExpression.CompareOperators.GTE: ">=",
    }

    # Expression for comparing two event fields
    field_equals_field_expression: ClassVar[Optional[str]] = "{field1} == {field2}"
    field_equals_field_escaping_quoting: Tuple[bool, bool] = (True, True)

    # Null/None expressions: loose comparison matches null as well as missing fields.
    field_null_expression: ClassVar[str] = "{field} == null"

    # Field existence condition expressions
    field_exists_expression: ClassVar[str] = "{field} !== undefined"
    field_not_exists_expression: ClassVar[str] = "{field} === undefined"

    # Value lists are converted into chained OR/AND conditions
    convert_or_as_in: ClassVar[bool] = False
    convert_and_as_in: ClassVar[bool] = False

    def __init__(
        self,
        processing_pipeline: Optional[ProcessingPipeline] = None,
        collect_errors: bool = False,
        nested_fields: bool = True,
        raw_field: str = "_raw",
        **kwargs: Any,
    ):
        """
        :param nested_fields: if set (default), dots in field names are treated as access to nested
            fields (``a.b`` is field ``b`` in the object ``a``). Otherwise the whole field name
            is considered as name of a top-level field.
        :param raw_field: name of the field that is searched for values not bound to a field
            (keywords).
        """
        super().__init__(processing_pipeline, collect_errors, **kwargs)
        if isinstance(nested_fields, str):  # backend options passed from command line
            nested_fields = nested_fields.lower() not in ("false", "no", "0")
        self.nested_fields = nested_fields
        self.raw_field = raw_field

    # Boolean operators
    def convert_condition_not(self, cond: ConditionNOT, state: ConversionState) -> str:
        """The JavaScript NOT operator has a higher precedence than comparison operators.
        Therefore everything except function and method calls has to be grouped."""
        arg = cond.args[0]
        expr = self.convert_condition(arg, state)
        is_call = (
            isinstance(arg, ConditionValueExpression)
            or isinstance(arg, ConditionFieldEqualsValueExpression)
            and isinstance(arg.value, (SigmaString, SigmaRegularExpression, SigmaCIDRExpression))
        )
        return self.not_token + (expr if is_call else self.group_expression.format(expr=expr))

    # Field names
    def escape_and_quote_field(self, field_name: str) -> str:
        """Convert a field name into a JavaScript expression that references the field. Names that
        are valid identifiers are used as is, all other are accessed via the event object __e."""
        parts = field_name.split(".") if self.nested_fields else [field_name]
        result = []
        for i, part in enumerate(parts):
            is_identifier = JS_IDENTIFIER.match(part) is not None
            if i == 0:
                if is_identifier and part not in JS_RESERVED_NAMES:
                    result.append(part)
                else:
                    result.append(f"__e[{js_string(part)}]")
            elif is_identifier:
                result.append("." + part)
            else:
                result.append(f"[{js_string(part)}]")
        return "".join(result)

    # Strings
    def convert_str_match(
        self, field: str, s: SigmaString, case_sensitive: bool, anchored: bool = True
    ) -> str:
        """Convert the match of a field against a Sigma string into the test of a JavaScript
        regular expression. Leading and trailing multi-character wildcards are expressed by
        omission of the respective anchor."""
        parts = list(s.s)
        anchor_start = anchor_end = anchored
        while parts and parts[0] == SpecialChars.WILDCARD_MULTI:
            parts.pop(0)
            anchor_start = False
        if not parts and not anchor_start:  # value consists only of wildcards
            anchor_end = False
        while parts and parts[-1] == SpecialChars.WILDCARD_MULTI:
            parts.pop()
            anchor_end = False

        regex = "^" if anchor_start else ""
        flags = "" if case_sensitive else "i"
        for part in parts:
            if isinstance(part, str):
                regex += js_regex_escape(part)
            elif part == SpecialChars.WILDCARD_MULTI:
                regex += ".*"
            elif part == SpecialChars.WILDCARD_SINGLE:
                regex += "."
            else:
                raise SigmaValueError(
                    f"Unresolved placeholder '{part.name}' can't be converted into a Cribl expression."
                )
        if any(isinstance(part, SpecialChars) for part in parts):
            flags += "s"  # wildcards should also match line breaks
        if anchor_end:
            regex += "$"
        return self.regex_test_expression.format(
            regex=regex or "(?:)",  # an empty regular expression literal would be a comment
            flags=flags,
            field=field,
        )

    def convert_condition_field_eq_val_str(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self.convert_str_match(
            self.escape_and_quote_field(cond.field), cond.value, case_sensitive=False
        )

    def convert_condition_field_eq_val_str_case_sensitive(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self.convert_str_match(
            self.escape_and_quote_field(cond.field), cond.value, case_sensitive=True
        )

    # Regular expressions
    def convert_regex_match(self, field: str, r: SigmaRegularExpression) -> str:
        regex = ""
        escaped = False
        for c in str(r.regexp):  # escape slashes that aren't already escaped
            if c == "/" and not escaped:
                regex += "\\"
            escaped = c == "\\" and not escaped
            regex += escape_js_control_char(c) or c
        unsupported = r.flags - self.re_flags.keys()
        if unsupported:
            raise SigmaValueError(
                "Regular expression flags not supported by Cribl backend: "
                + ", ".join(sorted(flag.name for flag in unsupported))
            )
        flags = "".join(c for flag, c in self.re_flags.items() if flag in r.flags)
        return self.regex_test_expression.format(
            regex=regex or "(?:)",
            flags=flags,
            field=field,
        )

    def convert_condition_field_eq_val_re(
        self, cond: ConditionFieldEqualsValueExpression, state: ConversionState
    ) -> str:
        return self.convert_regex_match(self.escape_and_quote_field(cond.field), cond.value)

    # Values not bound to a field are searched in the raw event
    def convert_condition_val_str(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str:
        return self.convert_str_match(
            self.escape_and_quote_field(self.raw_field),
            cond.value,
            case_sensitive=False,
            anchored=False,
        )

    def convert_condition_val_num(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str:
        return self.regex_test_expression.format(
            regex=js_regex_escape(str(cond.value)),
            flags="",
            field=self.escape_and_quote_field(self.raw_field),
        )

    def convert_condition_val_re(
        self, cond: ConditionValueExpression, state: ConversionState
    ) -> str:
        return self.convert_regex_match(self.escape_and_quote_field(self.raw_field), cond.value)
