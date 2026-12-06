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
        "ghp_ の後に36文字が続く形式\n",
        "variable_ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + "\n",  # 長い識別子の一部
        "AKIA12345\n",
        "sk-ant-...\n",
    ],
)
def test_does_not_detect_placeholders_or_non_tokens(text):
    assert _a2(text) == []


@pytest.mark.parametrize("prefix", ["sk" + "_test_", "rk" + "_test_"])
def test_stripe_test_key_is_low(rng, prefix):
    # テスト用キーは実際の決済には使えないが、アカウントの情報を読めるため確信度 低で検出する（3-7）
    found = _a2("STRIPE_KEY=" + prefix + random_chars(rng, 24) + "\n")
    assert _summary(found) == [(1, 12, Confidence.LOW, "R-A2-STRIPE-TEST-KEY")]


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


def test_random_hex_value_below_general_threshold_is_detected(rng):
    # 16進数は1文字あたり最大4ビット。ランダムな値でも 3.5 を下回るため、しきい値を下げる（1-7 の評価で見つけた見逃し）
    for _ in range(200):
        value = random_chars(rng, 32, "0123456789abcdef")
        if any(c.isalpha() for c in value) and any(c.isdigit() for c in value):
            found = len(_a3(f"APP_SECRET={value}\n"))  # 失敗時のメッセージに値を出さない
            assert found == 1
    low = "034b38025b09534bd823945400920454"  # エントロピー約 3.02
    assert len(_a3(f"APP_SECRET={low}\n")) == 1
    assert _a3(f"APP_SECRET={low}\n", DetectionSettings(secret_min_entropy=3.6)) == []  # 設定から 0.5 下げた値を使う


def test_digit_only_values_keep_general_threshold():
    assert _a3("api_key = '4839201746352819'\n") == []  # 数字だけ（ID や時刻）は下げない


def test_base64_value_starting_with_slash_is_detected(rng):
    # AWS の秘密アクセスキーなど、base64 の値は「/」で始まりうる。パスとみなして除外しない
    for _ in range(50):
        value = "/" + random_chars(rng, 39, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
        if len(max(value.split("/"), key=len)) >= 16:
            found = len(_a3(f"aws_secret_access_key = {value}\n"))  # 失敗時のメッセージに値を出さない
            assert found == 1


@pytest.mark.parametrize(
    "text",
    [
        # 1-7 で Python の標準ライブラリなどを検査したときに多かった誤検出の形
        "keyword_only = arg_names[pos_count:pos_count + keyword_only_count]\n",
        "scoped_items_by_argkey = items_by_argkey[scope]\n",
        "keyword.value = self.variables_overwrite[self.scope][id]\n",
        "    pointer_tokens: list[torch.Tensor],\n",
        "client_secret: Optional[SecretStr] = None\n",
        "pattern_matcher_pass = POST_GRAD_PATTERNS[pass_name]\n",
        "POSITIONAL_OR_KEYWORD = _POSITIONAL_OR_KEYWORD_VALUE_X\n",
        "keyboard_layout_name = 'jp106-keyboard-layout-x'\n",
        "token_type = 'bare-quoted-string'\n",
        '_TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"\n',
    ],
)
def test_code_and_word_values_found_in_real_code_are_not_detected(text):
    assert _a3(text) == []


def test_hyphenated_hex_like_value_is_still_detected():
    found = len(_a3("api_token = 'a3f9c2e8-b7e1d4f0-c9a2b6e3-d1f8a7c4'\n"))
    assert found == 1  # 各部分に数字がある値は、語をつないだ値とはみなさない


@pytest.mark.parametrize("text", ["password = auth[2]\n", "self.password = config['password']\n"])
def test_subscript_password_values_are_low(text):
    assert [f.confidence for f in _a4(text)] == [Confidence.LOW]


def test_unquoted_password_with_bracket_is_still_detected(rng):
    # .env では引用符を付けないため、「[」を含むパスワードを変数の添字とみなして除外しない
    found = _a4("DB_PASSWORD=Xk2[9fjq83Lz\n") + _a4("DB_PASSWORD=hunter[2]x9\n")
    assert len(found) == 2


@pytest.mark.parametrize(
    "template",
    [
        "Authorization: Bearer {}\n",
        "curl -H 'Authorization: Bearer {}' https://api.internal/v1\n",
        '{{"headers": {{"Authorization": "bearer {}"}}}}\n',
    ],
)
def test_bearer_token_is_detected(rng, template):
    # 7-1: キー名の条件に当たらない Authorization ヘッダの値も A3 で検出する
    value = fake_secret(rng, 40)
    text = template.format(value)
    found = _a3(text)
    assert [(f.column, f.confidence) for f in found] == [(text.index(value) + 1, Confidence.MEDIUM)]


@pytest.mark.parametrize(
    "text",
    [
        'headers = {"Authorization": f"Bearer {token}"}\n',
        'headers["Authorization"] = "Bearer " + token\n',
        "Authorization: Bearer ${API_TOKEN}\n",
        "Authorization: Bearer <token>\n",
        "Authorization: Bearer YOUR_ACCESS_TOKEN_HERE\n",
        "Use a Bearer token for authentication.\n",
        "Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxx\n",
    ],
)
def test_bearer_references_and_placeholders_are_not_detected(text):
    assert _a3(text) == []


def test_bearer_value_of_known_format_is_reported_only_by_specific_rule(rng):
    text = f"Authorization: Bearer {fake_jwt(rng)}\n"
    cats = {f.category for f in detect(text, "x.http", DetectionSettings())}
    assert Category.A5_JWT in cats and Category.A3_GENERIC_SECRET not in cats


@pytest.mark.parametrize(
    "template",
    [
        "machine api.internal login deploy password {}\n",
        "machine api.internal\n  login deploy\n  password {}\n",
        "machine api.internal password {} login deploy\n",
    ],
)
def test_netrc_password_is_detected(rng, template):
    # 7-2: .netrc の形式（machine から始まる並び）のパスワード
    value = fake_password(rng)
    text = template.format(value)
    found = [f for f in _a4(text) if f.rule_id == "R-A4-NETRC"]
    assert [f.confidence for f in found] == [Confidence.MEDIUM]


@pytest.mark.parametrize(
    "text",
    [
        "Enter your password below and click OK.\n",
        "The password field must not be empty.\n",
        "machine api.internal login deploy password ${NETRC_PASSWORD}\n",
        "machine api.internal login deploy password <password>\n",
        "mysql -u root -pXk29fjq83Lz app\n",  # -p<値> は対象外（制約事項）
    ],
)
def test_netrc_like_text_without_netrc_form_is_not_detected(text):
    assert [f for f in _a4(text) if f.rule_id == "R-A4-NETRC"] == []


def test_netrc_and_bearer_long_inputs_finish_quickly():
    for text in ("machine " * 50000, "machine a login " * 50000, "Bearer " * 100000, "bearer a" * 100000):
        start = time.perf_counter()
        detect(text + "\n", "x.txt", DetectionSettings())
        assert time.perf_counter() - start < 2.0


def test_private_key_embedded_in_json_is_reported_only_by_a1(rng):
    body = random_chars(rng, 64, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
    text = f'  "private_key": "-----BEGIN PRIVATE KEY-----\\n{body}\\n{body[::-1]}\\n-----END PRIVATE KEY-----\\n",\n'
    cats = {f.category for f in detect(text, "x.json", DetectionSettings())}
    assert Category.A3_GENERIC_SECRET not in cats
    assert Category.A1_PRIVATE_KEY in cats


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


# --- A4 --------------------------------------------------------------------


@pytest.mark.parametrize(
    "template, column",
    [
        ('password = "{}"\n', 13),
        ("DB_PASSWORD={}\n", 13),
        ('{{"password": "{}"}}\n', 15),
        ("passwd: {}\n", 9),
        ("pwd='{}'\n", 6),
        ("spring.datasource.password={}\n", 28),
        ("パスワード：{}\n", 7),
        ("管理者パスワード: {}\n", 11),
        ("mysql --password={} db\n", 18),
        ("Server=db;User Id=sa;Password={};\n", 31),
        ("$pass = '{}';\n", 10),
        ("userPassword := `{}`\n", 18),
        ("password_confirmation: '{}'\n", 25),
        ("ADMIN_PASS={}\n", 12),
    ],
)
def test_detects_password_assignment(rng, template, column):
    found = _a4(template.format(fake_password(rng)))
    assert _summary(found) == [(1, column, Confidence.MEDIUM, "R-A4-PASSWORD")]


@pytest.mark.parametrize(
    "template, column",
    [
        ("DATABASE_URL=postgres://app:{}@db.internal:5432/app\n", 29),
        ("redis://:{}@cache:6379/0\n", 10),
        ('uri = "mongodb+srv://admin:{}@cluster0.invalid/"\n', 28),
        ("amqp://guest:{}@localhost//\n", 14),
    ],
)
def test_detects_password_in_connection_string(rng, template, column):
    pw = fake_password(rng)
    found = _a4(template.format(pw))
    assert _summary(found) == [(1, column, Confidence.HIGH, "R-A4-CONNECTION-STRING")]


@pytest.mark.parametrize(
    "text",
    [
        'password = "password"\n',
        "DB_PASSWORD=secret\n",
        "https://user:pass@host.invalid/\n",
    ],
)
def test_generic_word_values_are_low(text):
    assert [f.confidence for f in _a4(text)] == [Confidence.LOW]


@pytest.mark.parametrize("text", ["PASSWORD=hunter\n", "password = db_password_value\n"])
def test_unquoted_identifier_like_value_is_low(text):
    assert [f.confidence for f in _a4(text)] == [Confidence.LOW]


@pytest.mark.parametrize(
    "text",
    [
        'password = ""\n',
        "password: ''\n",
        "password:\n",
        'password: "***"\n',
        "password: ********\n",
        "PASSWORD=${DB_PASSWORD}\n",
        "PASSWORD=$DB_PASSWORD\n",
        'password: "{{ db_password }}"\n',
        "password = <your-password>\n",
        "password=changeme\n",
        "password: YOUR_PASSWORD\n",
        'password = getpass.getpass("Password: ")\n',
        'password = getpass("Password: ")\n',
        'password = input("Enter password: ")\n',
        'password = os.environ["DB_PASSWORD"]\n',
        "password = os.environ.get('DB_PASSWORD')\n",
        "const password = process.env.DB_PASSWORD;\n",
        "password = password\n",
        "password = self.password\n",
        "def login(user, password=None):\n",
        "password_min_length = 8\n",
        'PASSWORD_RESET_URL = "/accounts/reset/"\n',
        "password_file: /run/secrets/db_password\n",
        "passport_number: 12345678\n",
        'compass = "north-west-42"\n',
        "if password == 'x1!':\n",
        "PWD=/home/runner/work\n",
        "postgres://user:${DB_PASS}@host/db\n",
        "https://user:****@host.invalid/\n",
        "postgres://user@host/db\n",
        "postgresql://localhost:5432/db\n",
        "git@github.com:org/repo.git\n",
        "パスワードは別途お知らせします。\n",
        '    A4_PASSWORD = "A4_PASSWORD"\n',
        "password = your_password_here\n",
        'DB_PASSWORD="<db-password>"\n',
        "password: example-password\n",
        "PASSWORD=xxxxxxxx\n",
        "postgres://user:your_password@host/db\n",
    ],
)
def test_does_not_detect_non_passwords(text):
    assert _a4(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "password = Sample2024!\n",
        'password: "yourname123"\n',
        "DB_PASSWORD=MyExample#1\n",
        "PASSWORD=changeme123\n",
        "postgres://app:Sample2024!@db.internal/app\n",
    ],
)
def test_values_merely_containing_placeholder_words_are_low(text):
    # 「sample」「your」などを含むだけの値は、人が付けた実際のパスワードの可能性があるため、
    # 除外せずに確信度 低で検出する（3-4）
    assert [f.confidence for f in _a4(text)] == [Confidence.LOW]


@pytest.mark.parametrize(
    "text",
    [
        "passwordPolicy: strict\n",
        '_PASSWORD_SYMBOLS = "!#+-?^~"\n',
        'password_text = "hunter2!"\n',
        "admin_pass_form = Q7!kz\n",
    ],
)
def test_setting_like_password_keys_are_low(text):
    # 設定項目の名前に多い語を含むキーも、確信度 低で検出する（3-5。暫定）
    assert _summary(_a4(text)) == [(1, _summary(_a4(text))[0][1], Confidence.LOW, "R-A4-PASSWORD")]
    assert _a4(text)[0].reason.startswith("パスワードに関する設定項目")


@pytest.mark.parametrize("text", ["password_min_length = 8\n", "PASSWORD_EXPIRE_DAYS=90\n"])
def test_setting_like_password_keys_with_numbers_are_not_detected(text):
    assert _a4(text) == []


# --- 共通 ------------------------------------------------------------------


def test_findings_do_not_contain_generated_values(rng):
    """M1: 検出結果（repr と str）に、生成した値の全体・先頭・末尾が含まれない。"""
    values = [fake_provider_token(rng, kind) for kind in sorted(PROVIDER_RULES)]
    secrets = [fake_secret(rng) for _ in range(3)]
    passwords = [fake_password(rng) for _ in range(3)]
    lines = [f"token_{i}={v}" for i, v in enumerate(values)]
    lines += [f"client_secret: '{s}'" for s in secrets]
    lines += [f'password = "{passwords[0]}"', f"DB_PASSWORD={passwords[1]}",
              f"postgres://app:{passwords[2]}@db/app"]
    findings = detect("\n".join(lines) + "\n", "x.txt")
    categories = {f.category for f in findings}
    assert {Category.A2_PROVIDER_TOKEN, Category.A3_GENERIC_SECRET, Category.A4_PASSWORD} <= categories
    outputs = {"repr": repr(findings), "str": str(findings),
               "reasons": "\n".join(f.reason for f in findings)}
    assert find_leaks(outputs, values + secrets + passwords, partial_len=8) == []


def test_reasons_do_not_contain_key_names(rng):
    text = f"my_custom_api_key = '{fake_secret(rng)}'\nmy_db_password = '{fake_password(rng)}'\n"
    reasons = [f.reason for f in detect(text, "x.txt")]
    assert reasons and not any("my_custom" in r or "my_db" in r for r in reasons)
