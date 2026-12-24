"""Every modifier that Sigma has is either supported or refused. There is no third way."""

import pytest
from sigma.modifiers import modifier_mapping

from backstop.errors import UnsupportedRuleError
from backstop.matcher import normalize

# Every modifier that pySigma knows, with one field test that uses it.
# True: the engine supports it.  False: the engine refuses it.
BOUNDARY = {
    "contains": ("Field|contains: 'a'", True),
    "startswith": ("Field|startswith: 'a'", True),
    "endswith": ("Field|endswith: 'a'", True),
    "all": ("Field|contains|all: ['a', 'b']", True),
    "re": ("Field|re: 'a'", True),
    # pySigma rewrites the value in another encoding. The result is ordinary text.
    "base64": ("Field|base64: 'a'", True),
    "wide": ("Field|wide: 'a'", True),
    "utf16": ("Field|utf16: 'a'", True),
    "utf16le": ("Field|utf16le: 'a'", True),
    "utf16be": ("Field|utf16be: 'a'", True),
    # one value in several spellings
    "base64offset": ("Field|base64offset|contains: 'a'", True),
    "windash": ("Field|windash|contains: '-a'", True),
    # flags of a regular expression
    "i": ("Field|re|i: 'a'", True),
    "ignorecase": ("Field|re|ignorecase: 'a'", True),
    "m": ("Field|re|m: 'a'", True),
    "multiline": ("Field|re|multiline: 'a'", True),
    "s": ("Field|re|s: 'a'", True),
    "dotall": ("Field|re|dotall: 'a'", True),
    # comparisons that are not "equal to this text"
    "cased": ("Field|cased: 'a'", False),
    "neq": ("Field|neq: 'a'", False),
    "exists": ("Field|exists: true", False),
    "cidr": ("Field|cidr: '10.0.0.0/8'", False),
    "fieldref": ("Field|fieldref: 'Other'", False),
    "expand": ("Field|expand: '%a%'", False),
    "lt": ("Field|lt: 5", False),
    "lte": ("Field|lte: 5", False),
    "gt": ("Field|gt: 5", False),
    "gte": ("Field|gte: 5", False),
    # one part of a timestamp
    "minute": ("Field|minute: 5", False),
    "hour": ("Field|hour: 5", False),
    "day": ("Field|day: 5", False),
    "week": ("Field|week: 5", False),
    "month": ("Field|month: 5", False),
    "year": ("Field|year: 5", False),
}


def test_the_boundary_names_every_modifier_of_pysigma():
    assert set(BOUNDARY) == set(modifier_mapping)


@pytest.mark.parametrize("modifier", list(BOUNDARY))
def test_every_modifier_is_supported_or_refused(make_rule, modifier):
    field_test, supported = BOUNDARY[modifier]
    rule = make_rule(f"selection:\n    {field_test}\ncondition: selection\n")
    if supported:
        normalize(rule)                               # must not raise
    else:
        with pytest.raises(UnsupportedRuleError):
            normalize(rule)
