"""Conversion test cases that are shared between the unit tests and the integration tests that
run the generated expressions against a Cribl Stream instance.

Each case consists of an identifier, the detection section of a Sigma rule, the expected Cribl
filter expression, a list of events that must match and a list of events that must not match.
"""

CASES = [
    (
        "and",
        """
            sel:
                fieldA: valueA
                fieldB: valueB
            condition: sel
        """,
        "/^valueA$/i.test([fieldA]) && /^valueB$/i.test([fieldB])",
        [{"fieldA": "valueA", "fieldB": "VALUEB"}],
        [{"fieldA": "valueA"}, {"fieldA": "valueA", "fieldB": "other"}, {}],
    ),
    (
        "or",
        """
            sel1:
                fieldA: valueA
            sel2:
                fieldB: valueB
            condition: 1 of sel*
        """,
        "/^valueA$/i.test([fieldA]) || /^valueB$/i.test([fieldB])",
        [{"fieldA": "valueA"}, {"fieldB": "valueB"}],
        [{"fieldA": "valueB"}, {}],
    ),
    (
        "and_or",
        """
            sel:
                fieldA:
                    - valueA1
                    - valueA2
                fieldB:
                    - valueB1
                    - valueB2
            condition: sel
        """,
        "(/^valueA1$/i.test([fieldA]) || /^valueA2$/i.test([fieldA])) && (/^valueB1$/i.test([fieldB]) || /^valueB2$/i.test([fieldB]))",
        [{"fieldA": "valueA2", "fieldB": "valueB1"}],
        [{"fieldA": "valueA1"}, {"fieldA": "valueA1", "fieldB": "valueA1"}],
    ),
    (
        "or_and",
        """
            sel1:
                fieldA: valueA1
                fieldB: valueB1
            sel2:
                fieldA: valueA2
                fieldB: valueB2
            condition: 1 of sel*
        """,
        "/^valueA1$/i.test([fieldA]) && /^valueB1$/i.test([fieldB]) || /^valueA2$/i.test([fieldA]) && /^valueB2$/i.test([fieldB])",
        [{"fieldA": "valueA1", "fieldB": "valueB1"}, {"fieldA": "valueA2", "fieldB": "valueB2"}],
        [{"fieldA": "valueA1", "fieldB": "valueB2"}],
    ),
    (
        "not",
        """
            sel:
                fieldA: valueA
            filter_str:
                fieldB: valueB
            filter_num:
                fieldC: 1
            filter_group:
                fieldD: valueD
                fieldE: valueE
            condition: sel and not filter_str and not filter_num and not filter_group
        """,
        "/^valueA$/i.test([fieldA]) && !/^valueB$/i.test([fieldB]) && !(fieldC == 1) && !(/^valueD$/i.test([fieldD]) && /^valueE$/i.test([fieldE]))",
        [{"fieldA": "valueA"}, {"fieldA": "valueA", "fieldC": 2, "fieldD": "valueD"}],
        [
            {"fieldA": "valueA", "fieldB": "valueB"},
            {"fieldA": "valueA", "fieldC": 1},
            {"fieldA": "valueA", "fieldD": "valueD", "fieldE": "valueE"},
        ],
    ),
    (
        "not_or",
        """
            sel1:
                fieldA: valueA
            sel2:
                fieldB|cidr: 10.0.0.0/8
            condition: not 1 of sel*
        """,
        "!(/^valueA$/i.test([fieldA]) || C.Net.cidrMatch('10.0.0.0/8', fieldB))",
        [{"fieldA": "other", "fieldB": "192.168.0.1"}, {}],
        [{"fieldA": "valueA"}, {"fieldB": "10.1.2.3"}],
    ),
    (
        "string_modifiers",
        r"""
            sel:
                fieldA|startswith: 'C:\Windows\'
                fieldB|endswith: '\cmd.exe'
                fieldC|contains: ' /c '
            condition: sel
        """,
        r"/^C:\\Windows\\/i.test([fieldA]) && /\\cmd\.exe$/i.test([fieldB]) && / \/c /i.test([fieldC])",
        [{"fieldA": "c:\\windows\\system32", "fieldB": "C:\\CMD.EXE", "fieldC": "cmd /C dir"}],
        [
            {"fieldA": "D:\\C:\\Windows\\", "fieldB": "C:\\cmd.exe", "fieldC": "cmd /c dir"},
            {"fieldA": "C:\\Windows\\", "fieldB": "C:\\cmd_exe", "fieldC": "cmd /c dir"},
            {"fieldA": "C:\\Windows\\", "fieldB": "C:\\cmd.exe.bak", "fieldC": "cmd /c dir"},
            {"fieldA": "C:\\Windows\\", "fieldB": "C:\\cmd.exe", "fieldC": "cmd /cdir"},
        ],
    ),
    (
        "contains_all",
        """
            sel:
                fieldA|contains|all:
                    - foo
                    - bar
            condition: sel
        """,
        "/foo/i.test([fieldA]) && /bar/i.test([fieldA])",
        [{"fieldA": "a bar and a FOO"}],
        [{"fieldA": "only foo"}],
    ),
    (
        "wildcards",
        r"""
            sel:
                fieldA: 'a*b?c'
                fieldB: 'literal\*and\?'
                fieldC: '*'
            condition: sel
        """,
        r"/^a.*b.c$/is.test([fieldA]) && /^literal\*and\?$/i.test([fieldB]) && /(?:)/i.test([fieldC])",
        [
            {"fieldA": "a12bxc", "fieldB": "literal*and?", "fieldC": "anything"},
            {"fieldA": "a\n\nbxc", "fieldB": "LITERAL*AND?"},
        ],
        [
            {"fieldA": "a12bc", "fieldB": "literal*and?"},
            {"fieldA": "a12bxc", "fieldB": "literalXand?"},
            {"fieldA": "xa12bxc", "fieldB": "literal*and?"},
        ],
    ),
    (
        "cased",
        """
            sel:
                fieldA|cased: ValueA
                fieldB|cased|contains: ValueB
            condition: sel
        """,
        "/^ValueA$/.test([fieldA]) && /ValueB/.test([fieldB])",
        [{"fieldA": "ValueA", "fieldB": "xValueBx"}],
        [{"fieldA": "valuea", "fieldB": "xValueBx"}, {"fieldA": "ValueA", "fieldB": "xvaluebx"}],
    ),
    (
        "special_characters",
        """
            sel:
                fieldA: "it's (a) [test] {1} ^$ a|b + c."
                fieldB|contains: "line\\nbreak\\ttab"
                fieldC: "a\\u2028b"
            condition: sel
        """,
        r"/^it's \(a\) \[test\] \{1\} \^\$ a\|b \+ c\.$/i.test([fieldA]) && /line\nbreak\ttab/i.test([fieldB]) && /^a\u2028b$/i.test([fieldC])",
        [
            {
                "fieldA": "it's (a) [test] {1} ^$ a|b + c.",
                "fieldB": "a line\nbreak\ttab.",
                "fieldC": "a\u2028b",
            }
        ],
        [
            {
                "fieldA": "it's (a) [test] {1} ^$ a|b + cx",
                "fieldB": "a line\nbreak\ttab.",
                "fieldC": "a\u2028b",
            }
        ],
    ),
    (
        "empty_string",
        """
            sel:
                fieldA: ''
            condition: sel
        """,
        "/^$/i.test([fieldA])",
        [{"fieldA": ""}, {"fieldA": None}, {}],
        [{"fieldA": "value"}, {"fieldA": "undefined"}],
    ),
    (
        "missing_field_is_not_a_string",
        """
            sel:
                fieldA:
                    - undefined
                    - 'null'
            condition: sel
        """,
        "/^undefined$/i.test([fieldA]) || /^null$/i.test([fieldA])",
        [{"fieldA": "undefined"}, {"fieldA": "null"}],
        [{}, {"fieldA": None}],
    ),
    (
        "numbers_and_booleans",
        """
            sel:
                fieldA: 4688
                fieldB: true
                fieldC: '4688'
            condition: sel
        """,
        "fieldA == 4688 && fieldB == true && /^4688$/i.test([fieldC])",
        [
            {"fieldA": 4688, "fieldB": True, "fieldC": "4688"},
            {"fieldA": "4688", "fieldB": True, "fieldC": 4688},
        ],
        [
            {"fieldA": 4689, "fieldB": True, "fieldC": "4688"},
            {"fieldA": 4688, "fieldB": False, "fieldC": "4688"},
            {"fieldA": 4688, "fieldB": True, "fieldC": 46880},
        ],
    ),
    (
        "compare",
        """
            sel:
                fieldA|lt: 1
                fieldB|lte: 2
                fieldC|gt: 3
                fieldD|gte: 4
            condition: sel
        """,
        "fieldA < 1 && fieldB <= 2 && fieldC > 3 && fieldD >= 4",
        [{"fieldA": 0, "fieldB": 2, "fieldC": 4, "fieldD": 4}],
        [
            {"fieldA": 1, "fieldB": 2, "fieldC": 4, "fieldD": 4},
            {"fieldA": 0, "fieldB": 3, "fieldC": 4, "fieldD": 4},
            {"fieldA": 0, "fieldB": 2, "fieldC": 3, "fieldD": 4},
            {"fieldA": 0, "fieldB": 2, "fieldC": 4, "fieldD": 3},
            {},
        ],
    ),
    (
        "regex",
        r"""
            sel:
                fieldA|re: 'foo.*bar/[0-9]+\/x'
                fieldB|re|i|m|s: '^b.r$'
            condition: sel
        """,
        r"/foo.*bar\/[0-9]+\/x/.test([fieldA]) && /^b.r$/ims.test([fieldB])",
        [{"fieldA": "a foo-bar/12/x", "fieldB": "a\nB\nR\nc"}],
        [
            {"fieldA": "a FOO-bar/12/x", "fieldB": "bar"},
            {"fieldA": "a foo-bar/x/x", "fieldB": "bar"},
            {"fieldA": "a foo-bar/12/x", "fieldB": "baar"},
        ],
    ),
    (
        "cidr",
        """
            sel:
                fieldA|cidr:
                    - 192.168.0.0/16
                    - fe80::/10
            condition: sel
        """,
        "C.Net.cidrMatch('192.168.0.0/16', fieldA) || C.Net.cidrMatch('fe80::/10', fieldA)",
        [{"fieldA": "192.168.47.11"}, {"fieldA": "fe80::1"}],
        [{"fieldA": "192.169.0.1"}, {"fieldA": "2001:db8::1"}, {"fieldA": "no ip"}, {}],
    ),
    (
        "null",
        """
            sel:
                fieldA: null
            condition: sel
        """,
        "fieldA == null",
        [{}, {"fieldA": None}],
        [{"fieldA": ""}, {"fieldA": 0}, {"fieldA": "value"}],
    ),
    (
        "exists",
        """
            sel:
                fieldA|exists: true
                fieldB|exists: false
            condition: sel
        """,
        "fieldA !== undefined && fieldB === undefined",
        [{"fieldA": "value"}, {"fieldA": ""}],
        [{}, {"fieldA": "value", "fieldB": "value"}],
    ),
    (
        "fieldref",
        """
            sel:
                fieldA|fieldref: fieldB
            condition: sel
        """,
        "fieldA == fieldB",
        [{"fieldA": "value", "fieldB": "value"}],
        [{"fieldA": "value", "fieldB": "other"}],
    ),
    (
        "field_names",
        """
            sel:
                field-name: valueA
                nested.field: valueB
                nested.sub-field.name: valueC
                class: valueD
                field name's: valueE
                missing.nested.field: null
            condition: sel
        """,
        r"/^valueA$/i.test([__e['field-name']]) && /^valueB$/i.test([nested.field]) && /^valueC$/i.test([nested['sub-field'].name]) && /^valueD$/i.test([__e['class']]) && /^valueE$/i.test([__e['field name\'s']]) && missing.nested.field == null",
        [
            {
                "field-name": "valueA",
                "nested": {"field": "valueB", "sub-field": {"name": "valueC"}},
                "class": "valueD",
                "field name's": "valueE",
            }
        ],
        [
            {
                "field-name": "valueA",
                "nested.field": "valueB",
                "nested": {"sub-field": {"name": "valueC"}},
                "class": "valueD",
                "field name's": "valueE",
            },
            {
                "field-name": "valueA",
                "nested": {"field": "valueB", "sub-field": {"name": "valueC"}},
                "class": "other",
                "field name's": "valueE",
            },
        ],
    ),
    (
        "missing_nested_field_in_or",
        """
            sel1:
                missing.nested.field: valueA
            sel2:
                fieldB: valueB
            condition: 1 of sel*
        """,
        "/^valueA$/i.test([missing.nested.field]) || /^valueB$/i.test([fieldB])",
        [{"fieldB": "valueB"}, {"missing": {"nested": {"field": "valueA"}}}],
        [{"fieldB": "other"}],
    ),
    (
        "keywords",
        """
            keywords:
                - 'key word'
                - 'wild*card'
                - 4711
            condition: keywords
        """,
        "/key word/i.test([_raw]) || /wild.*card/is.test([_raw]) || /4711/.test([_raw])",
        [
            {"_raw": "a KEY WORD in a message"},
            {"_raw": "a wild guess about a card"},
            {"_raw": "id=4711"},
        ],
        [{"_raw": "another message"}, {"message": "key word"}, {}],
    ),
    (
        "keyword_regex",
        """
            keywords:
                - '|re': 'key\\s+word'
            condition: keywords
        """,
        r"/key\s+word/.test([_raw])",
        [{"_raw": "a key   word"}],
        [{"_raw": "a keyword"}],
    ),
]


def rule(detection: str, **attributes):
    """Build a Sigma rule collection from the detection section of a rule."""
    import textwrap

    import yaml
    from sigma.collection import SigmaCollection

    return SigmaCollection.from_dicts(
        [
            {
                "title": "Test",
                "status": "test",
                "logsource": {"category": "test_category", "product": "test_product"},
                "detection": yaml.safe_load(textwrap.dedent(detection)),
                **attributes,
            }
        ]
    )
