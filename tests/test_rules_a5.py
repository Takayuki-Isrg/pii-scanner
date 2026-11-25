"""A5（JWT）のルールのテスト。値は実行時に生成する。"""

import random

import pytest

from pii_scanner.models import Category, Confidence
from pii_scanner.rule_engine import detect
from support.fakes import fake_jwt


@pytest.fixture
def rng():
    return random.Random(20261125)


def _a5(text):
    return [f for f in detect(text, "x.txt") if f.category is Category.A5_JWT]


@pytest.mark.parametrize(
    "template, column",
    [
        ("token = '{}'\n", 10),
        ("Authorization: Bearer {}\n", 23),
        ('{{"id_token": "{}"}}\n', 15),
        ("JWT は {}。\n", 7),
        ("末尾が句点の文: {}.\n", 10),
    ],
)
def test_detects_signed_jwt(rng, template, column):
    found = _a5(template.format(fake_jwt(rng)))
    assert [(f.line_start, f.column, f.confidence) for f in found] == [(1, column, Confidence.HIGH)]
    assert found[0].rule_id == "R-A5-JWT"


def test_detects_unsigned_jwt(rng):
    found = _a5("t=" + fake_jwt(rng, alg="none", signed=False) + "\n")
    assert [f.confidence for f in found] == [Confidence.HIGH]


def test_jwt_like_value_with_undecodable_header_is_medium():
    text = "x = eyJzzzzzzzzzz.eyJzzzzzzzzzz.abc\n"
    assert [f.confidence for f in _a5(text)] == [Confidence.MEDIUM]


def test_multiple_jwts_on_separate_lines(rng):
    text = f"a={fake_jwt(rng)}\nb\nc={fake_jwt(rng)}\n"
    assert [(f.line_start, f.column) for f in _a5(text)] == [(1, 3), (3, 3)]


@pytest.mark.parametrize(
    "text",
    [
        "例: eyJ...（JWTの例）\n",
        "header only: eyJhbGciOiJIUzI1NiJ9\n",
        "version 1.2.3\n",
        "eyJhbGciOiJIUzI1NiJ9.eyJ.abc\n",  # ペイロードが短すぎる
        "value: abcdefghij.abcdefghij.abcdefghij\n",  # eyJ で始まらない
    ],
)
def test_does_not_detect_non_jwt(text):
    assert _a5(text) == []
