"""A2（形式が決まっているトークン）、A3（汎用Secret）、A4（パスワード）のルールのテスト。

トークンや秘密の値は実行時に乱数で作る（support.fakes）。失敗時のメッセージに値が出ないよう、
比較するのは位置・確信度・ルールIDだけにする。
"""

import random
import time

import pytest

from pii_scanner.models import Category, Confidence, DetectionSettings
from pii_scanner.rule_engine import detect
from support.fakes import (
    PROVIDER_RULES,
    fake_jwt,
    fake_password,
    fake_provider_token,
    fake_secret,
    random_chars,
)
from support.leaks import find_leaks


@pytest.fixture
def rng():
    return random.Random(20261204)


def _found(text, category, settings=DetectionSettings()):
    return [f for f in detect(text, "x.txt", settings) if f.category is category]


def _a2(text):
    return _found(text, Category.A2_PROVIDER_TOKEN)


def _a3(text, settings=DetectionSettings()):
    return _found(text, Category.A3_GENERIC_SECRET, settings)


def _a4(text):
    return _found(text, Category.A4_PASSWORD)


def _summary(findings):
    return [(f.line_start, f.column, f.confidence, f.rule_id) for f in findings]


# --- A2 --------------------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(PROVIDER_RULES))
@pytest.mark.parametrize(
    "template, column",
    [
        ("TOKEN={}\n", 7),
        ('{{"token": "{}"}}\n', 12),
        ("トークンは {} です\n", 7),
        ("x\n  value: '{}' # comment\n", 11),
    ],
)
def test_detects_each_provider_format(rng, kind, template, column):
    token = fake_provider_token(rng, kind)
    found = _a2(template.format(token))
    line = template.count("\n", 0, template.index("{}")) + 1
    assert _summary(found) == [(line, column, Confidence.HIGH, PROVIDER_RULES[kind])], kind


def test_github_pat_rule_id_matches_report_example(rng):
    found = _a2(fake_provider_token(rng, "github_classic"))
    assert [f.rule_id for f in found] == ["R-A2-GITHUB-PAT"]


def test_generic_sk_key_without_marker_is_medium(rng):
    found = _a2("OPENAI_API_KEY=" + "sk-" + random_chars(rng, 48) + "\n")
    assert _summary(found) == [(1, 16, Confidence.MEDIUM, "R-A2-OPENAI-KEY")]


def test_multiple_tokens_on_one_line_are_separate(rng):
    a, b = fake_provider_token(rng, "npm"), fake_provider_token(rng, "aws_akia")
    found = _a2(f"{a} {b}\n")
    assert [(f.column, f.rule_id) for f in found] == [
        (1, "R-A2-NPM-TOKEN"), (len(a) + 2, "R-A2-AWS-ACCESS-KEY-ID")]


def test_token_with_sequential_run_is_low():
    # 説明用の例によくある「1234567890abcdef…」の並び
    token = "gh" + "p_" + "1234567890abcdefghijklmnopqrstuvwxyz"
    assert [f.confidence for f in _a2(token)] == [Confidence.LOW]


@pytest.mark.parametrize(
    "text",
    [
        "token: YOUR_API_KEY\n",
        "GITHUB_TOKEN=<token>\n",
        "GITHUB_TOKEN=${GITHUB_TOKEN}\n",
        "api_key = changeme\n",
        "gh" + "p_" + "x" * 36 + "\n",
        "gh" + "p_" + "X" * 36 + "\n",
        "gh" + "p_" + "0" * 36 + "\n",
        "gh" + "p_" + "ab" * 18 + "\n",
        "AK" + "IA" + "IOSFODNN7" + "EXAMPLE" + "\n",  # AWS のドキュメントの例
        "sk" + "_live_" + "xxxxxxxxxxxxxxxxxxxxxxxx" + "\n",
        "AI" + "za" + "YOUR_GOOGLE_API_KEY_HERE_0000000000" + "\n",
        "xo" + "xb-" + "your-slack-bot-token" + "\n",
        "npm_" + "<your-npm-token-goes-here-placeholder>" + "\n",
        "sk_test_" + "a1B2c3D4e5F6g7H8i9J0k1L2" + "\n",  # Stripe のテスト用キーは対象外
        "ghp_ の後に36文字が続く形式\n",
        "variable_ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + "\n",  # 長い識別子の一部
        "AKIA12345\n",
        "sk-ant-...\n",
    ],
)
def test_does_not_detect_placeholders_or_non_tokens(text):
    assert _a2(text) == []


def test_token_followed_by_more_word_characters_is_not_detected(rng):
    token = fake_provider_token(rng, "aws_akia")
    assert _a2(token + "Z\n") == []


def test_a2_long_line_finishes_quickly():
    text = ("gh" + "p_" + "a" * 5000 + "_") * 4 + "\n" + "AKIA" * 5000 + "\n" + "xoxb-" * 4000 + "\n"
    t0 = time.perf_counter()
    _a2(text)
    assert time.perf_counter() - t0 < 5


# --- A3 --------------------------------------------------------------------

_A3_FORMS = [
    # (テンプレート, 値の列)
    ("API_KEY={}\n", 9),
    ("client_secret: {}\n", 16),
    ('{{"auth_token": "{}"}}\n', 17),
    ('secret_key = "{}"\n', 15),
    ("apiKey='{}'\n", 9),
    ('config["api_key"] = "{}"\n', 22),
    ("$token = '{}';\n", 11),
    ('apiKey := "{}"\n', 12),
    ("'api_key' => '{}',\n", 15),
    ('token: str = "{}"\n', 15),
    ('payload = "{{\\"api_key\\": \\"{}\\"}}"\n', 28),
    ('curl -H "X-Api-Key: {}" https://api.invalid/\n', 21),
    ("Authorization_token: 'Bearer {}'\n", 30),
    ("export AWS_SECRET_ACCESS_KEY={}\n", 30),
    ("const credentials = {{ key: '{}' }};\n", 29),
    ("callback = https://app.invalid/cb?access_token={}&x=1\n", 48),
    ("SECRET_KEY = r'{}'\n", 16),
]


@pytest.mark.parametrize("template, column", _A3_FORMS)
def test_detects_generic_secret_in_common_forms(rng, template, column):
    found = _a3(template.format(fake_secret(rng)))
    assert _summary(found) == [(1, column, Confidence.MEDIUM, "R-A3-GENERIC-SECRET")]


@pytest.mark.parametrize("kind", ["github_classic", "aws_akia", "openai_project", "jwt"])
def test_value_of_known_format_is_reported_only_by_specific_rule(rng, kind):
    value = fake_jwt(rng) if kind == "jwt" else fake_provider_token(rng, kind)
    findings = detect(f"API_TOKEN = '{value}'\n", "x.txt")
    assert [f.category for f in findings] == [
        Category.A5_JWT if kind == "jwt" else Category.A2_PROVIDER_TOKEN]


def test_a2_placeholder_under_secret_key_is_not_reported_by_a3():
    assert detect("API_TOKEN = '" + "gh" + "p_" + "x" * 36 + "'\n", "x.txt") == []


def test_generic_secret_thresholds_come_from_settings(rng):
    text = f"api_key = '{fake_secret(rng, 32)}'\n"
    assert len(_a3(text)) == 1
    assert _a3(text, DetectionSettings(secret_min_length=33)) == []
    assert _a3(text, DetectionSettings(secret_min_entropy=6.0)) == []


def test_short_or_low_entropy_values_are_not_detected(rng):
    assert _a3(f"api_key = '{fake_secret(rng, 15)}'\n") == []
    assert _a3("api_key = 'aabbaabbaabbaabbaabb'\n") == []


@pytest.mark.parametrize(
    "text",
    [
        "API_KEY=${API_KEY}\n",
        "API_KEY=$API_KEY\n",
        "API_KEY=%API_KEY%\n",
        "api_key: ${{ secrets.API_KEY }}\n",
        'api_key = os.environ["API_KEY"]\n',
        'api_key = os.environ.get("API_KEY", "")\n',
        'secret = os.getenv("SECRET_KEY")\n',
        "const token = process.env.GITHUB_TOKEN;\n",
        "const key = import.meta.env.VITE_SECRET_KEY;\n",
        'secret_key = "{{ vault_secret_key }}"\n',
        "api_key = YOUR_API_KEY_HERE\n",
        "token: <token>\n",
        "secret: changeme\n",
        'api_key = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n',
        'api_key = "****************************"\n',
        "api_key = settings.SECRET_KEY_FROM_CONFIG\n",
        "token = get_token_from_server(user)\n",
        "access_token = request_access_token_value\n",
        "accessToken = currentSessionAccessToken\n",
        "SECRET_KEY = DJANGO_DEFAULT_SECRET_KEY\n",
        "def f(token=token): pass\n",
        '"secret_message": "This sentence explains how the secret value is rotated"\n',
        "token_url: https://oauth2.example.invalid/token/endpoint/v2\n",
        "key_file: /etc/ssl/private/server-key-2026.pem\n",
        'ssh_key_path = "C:\\\\keys\\\\deploy_key_production"\n',
        '"key": "settings.profile.display_name_label"\n',
        '"secret_note": "これは秘密のメモです。共有しないでください。"\n',
        "if token == 'abcdefghijklmnopqrstuv':\n",
        '    A2_PROVIDER_TOKEN = "A2_PROVIDER_TOKEN"\n',
        '    SESSION_TOKEN_KEY = "SESSION_TOKEN_STORAGE_KEY"\n',
    ],
)
def test_does_not_detect_references_placeholders_and_code(text):
    assert _a3(text) == []


def test_does_not_detect_lockfile_integrity_hashes(rng):
    import base64
    sri = "sha512-" + base64.b64encode(rng.randbytes(64)).decode()
    sri1 = "sha1-" + base64.b64encode(rng.randbytes(20)).decode()
    text = (
        f'"integrity": "{sri}",\n'
        f"  integrity {sri1}\n"
        f"resolution: {{integrity: {sri}}}\n"
        f'cache_key = "{sri}"\n'
        f"token_digest: sha256:{rng.randbytes(32).hex()}\n"
    )
    assert _a3(text) == []


def test_a3_long_inputs_finish_quickly():
    # NFR-10: 演算子のない長い識別子、閉じない引用符、大量の代入
    text = ("a" * 20000 + "\n") + ('token="' + "token=" * 3000 + "\n") + ("k=v;" * 5000 + "\n")
    t0 = time.perf_counter()
    _a3(text)
    _a4(text)
    assert time.perf_counter() - t0 < 5
