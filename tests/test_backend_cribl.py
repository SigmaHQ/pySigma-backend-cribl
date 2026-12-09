import pytest
from backend_cases import CASES, rule
from sigma.backends.cribl import CriblBackend
from sigma.exceptions import SigmaValueError


@pytest.fixture
def cribl_backend():
    return CriblBackend()


@pytest.mark.parametrize(
    "detection,expected", [case[1:3] for case in CASES], ids=[case[0] for case in CASES]
)
def test_cribl_conversion(cribl_backend: CriblBackend, detection, expected):
    assert cribl_backend.convert(rule(detection)) == [expected]


def test_cribl_flat_field_names():
    assert CriblBackend(nested_fields=False).convert(rule("""
                sel:
                    nested.field: valueA
                    field: valueB
                condition: sel
            """)) == ["/^valueA$/i.test([__e['nested.field']]) && /^valueB$/i.test([field])"]


@pytest.mark.parametrize("value", ["false", "no", "0", "False"])
def test_cribl_flat_field_names_backend_option_string(value):
    assert CriblBackend(nested_fields=value).nested_fields is False


def test_cribl_nested_field_names_backend_option_string():
    assert CriblBackend(nested_fields="true").nested_fields is True


def test_cribl_raw_field():
    assert (
        CriblBackend(raw_field="event.original").convert(rule("""
                keywords:
                    - keyword
                    - 123
                    - '|re': 'key.*word'
                condition: keywords
            """))
        == [
            "/keyword/i.test([event.original]) || /123/.test([event.original]) || /key.*word/.test([event.original])"
        ]
    )


def test_cribl_empty_regex(cribl_backend: CriblBackend):
    assert cribl_backend.convert(rule("""
                sel:
                    fieldA|re: ''
                condition: sel
            """)) == ["/(?:)/.test([fieldA])"]


def test_cribl_unsupported_regex_flag(cribl_backend: CriblBackend, monkeypatch):
    monkeypatch.setattr(CriblBackend, "re_flags", {})
    with pytest.raises(SigmaValueError, match="flags not supported.*IGNORECASE"):
        cribl_backend.convert(rule("""
                    sel:
                        fieldA|re|i: 'foo'
                    condition: sel
                """))


def test_cribl_unresolved_placeholder(cribl_backend: CriblBackend):
    with pytest.raises(SigmaValueError, match="Unresolved placeholder 'var'"):
        cribl_backend.convert(rule("""
                    sel:
                        fieldA|expand: '%var%'
                    condition: sel
                """))
