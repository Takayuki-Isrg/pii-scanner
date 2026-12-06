"""B群（B1 メール、B2 電話番号、B3 生年月日）のルールのテスト。

個人情報に似た値は実行時に乱数で生成する（Q13）。失敗時に値が出ないよう、比較は位置・確信度・ルールIDで行う。
"""

import random

import pytest

from pii_scanner.models import Category, Confidence
from pii_scanner.rule_engine import detect
from support.fakes_personal import fake_birthdate, fake_email, fake_fixed, fake_fixed_parts, fake_mobile
from support.leaks import find_leaks

H, M, L = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW


@pytest.fixture
def rng():
    return random.Random(20261204)


def _found(text, category):
    return [(f.line_start, f.column, f.confidence, f.rule_id) for f in detect(text, "x.txt") if f.category is category]


def _col(text, value):
    return text.index(value) + 1


# --- B1 ---------------------------------------------------------------------

def _b1(text):
    return _found(text, Category.B1_EMAIL)


@pytest.mark.parametrize("template", [
    "contact: {v}\n",
    "連絡先：{v}。\n",
    '{{"email": "{v}"}}\n',
    "<a href=\"mailto:{v}\">mail</a>\n",
    "Author: Someone <{v}>\n",
])
def test_b1_detects_email(rng, template):
    value = fake_email(rng)
    text = template.format(v=value)
    assert _b1(text) == [(1, _col(text, value), H, "R-B1-EMAIL")]


@pytest.mark.parametrize("tld", ["com", "co.jp", "ne.jp", "dev", "io"])
def test_b1_detects_various_tlds(rng, tld):
    value = fake_email(rng, tld)
    assert len(_b1(f"x {value} y\n")) == 1


def test_b1_detects_multiple_on_one_line(rng):
    a, b = fake_email(rng), fake_email(rng)
    text = f"to: {a}, cc: {b}\n"
    assert _b1(text) == [(1, _col(text, a), H, "R-B1-EMAIL"), (1, _col(text, b), H, "R-B1-EMAIL")]


@pytest.mark.parametrize("domain", [
    "example.com", "example.net", "example.org", "EXAMPLE.COM", "mail.example.com",
    "foo.example", "foo.test", "foo.invalid", "foo.localhost", "dev.app.test",
])
def test_b1_ignores_reserved_domains(domain):
    assert _b1(f"mail: someone@{domain}\n") == []


@pytest.mark.parametrize("address", [
    "noreply@service-mailer.jp",
    "no-reply@service-mailer.jp",
    "NoReply@service-mailer.jp",
    "do-not-reply@service-mailer.jp",
    "12345678+someone@users.noreply.github.com",
])
def test_b1_ignores_noreply(address):
    assert _b1(f"From: {address}\n") == []


@pytest.mark.parametrize("text", [
    'src="img/icon@2x.png"\n',
    "logo@3x.webp, logo@1.5x.svg\n",
    'import x from "@types/node";\n',
    '"@scope/pkg@1.2.3"\n',
    "git clone git@gitsrv.jp:team/repo.git\n",
    "url = ssh://git@gitsrv.jp/team/repo.git\n",
    "decorator @property and @staticmethod\n",
    "メールアドレスを入力してください\n",
])
def test_b1_ignores_non_email(text):
    assert _b1(text) == []


@pytest.mark.parametrize("password", ["Xk29fjq83Lz", "Xk29!fjq83Lz", "Xk2#9fj%q83&Lz", "a.b-c_d"])
@pytest.mark.parametrize("scheme", ["postgresql", "mongodb+srv", "redis", "amqp"])
def test_b1_ignores_password_and_host_in_connection_string(scheme, password):
    # 「利用者:パスワード@ホスト」はメールアドレスの形に見えるが、A4 だけで報告する（1-7 の評価で見つけた誤検出）
    text = f"DATABASE_URL={scheme}://app:{password}@cluster0.ab1cd.mongodb.net/prod\n"
    assert _b1(text) == []


def test_b1_detects_email_in_url_query_after_path(rng):
    value = fake_email(rng)
    text = f"https://forms.internal:8443/contact?from={value}\n"
    assert [s[1] for s in _b1(text)] == [_col(text, value)]


@pytest.mark.parametrize("after", ["/srv/repo", "~/backup", "./data", "team/repo.git", "repo.git", "C\\share"])
def test_b1_ignores_scp_style_path_after_colon(rng, after):
    # 「:」の後ろがパスに見えるなら scp 形式とみなす（3-3）
    assert _b1(f"scp {fake_email(rng)}:{after}\n") == []


@pytest.mark.parametrize("after", ["Q7!kz9pw", "123456", "hunter2"])
def test_b1_email_followed_by_colon_and_non_path_is_low(rng, after):
    # 漏えいしたアカウントの一覧に多い「メールアドレス:パスワード」の形は、確信度 低で検出する（3-3）
    value = fake_email(rng)
    text = f"{value}:{after}\n"
    assert _b1(text) == [(1, 1, L, "R-B1-EMAIL")]


def test_b1_email_followed_by_colon_and_space_is_high(rng):
    value = fake_email(rng)
    text = f"担当 {value}: 連絡はこちら\n"
    assert _b1(text) == [(1, _col(text, value), H, "R-B1-EMAIL")]


# --- B2 ---------------------------------------------------------------------

def _b2(text):
    return _found(text, Category.B2_PHONE)


@pytest.mark.parametrize("prefix", ["070", "080", "090", "050"])
def test_b2_detects_hyphenated_mobile_and_ip_phone(rng, prefix):
    value = fake_mobile(rng, "-", prefix)
    text = f"TEL: {value}\n"
    assert _b2(text) == [(1, _col(text, value), H, "R-B2-PHONE")]


@pytest.mark.parametrize("area_len", [2, 3, 4, 5])
def test_b2_detects_hyphenated_fixed(rng, area_len):
    value = fake_fixed(rng, "-", area_len)
    text = f"電話番号は{value}です\n"
    assert _b2(text) == [(1, _col(text, value), H, "R-B2-PHONE")]


def test_b2_detects_parenthesized_forms(rng):
    a, b, c = fake_fixed_parts(rng, 2)
    for value in (f"({a}){b}-{c}", f"({a}) {b}-{c}", f"{a}({b}){c}"):
        text = f"代表 {value}\n"
        assert _b2(text) == [(1, _col(text, value), H, "R-B2-PHONE")]


def test_b2_space_separated_is_medium(rng):
    value = fake_mobile(rng, " ")
    text = f"phone {value}\n"
    assert _b2(text) == [(1, _col(text, value), M, "R-B2-PHONE")]


def test_b2_unseparated_mobile_confidence_depends_on_keyword(rng):
    value = fake_mobile(rng, "")
    with_kw = f"携帯: {value}\n"
    without = f"id = {value}\n"
    assert _b2(with_kw) == [(1, _col(with_kw, value), M, "R-B2-PHONE-DIGITS")]
    assert _b2(without) == [(1, _col(without, value), L, "R-B2-PHONE-DIGITS")]


def test_b2_unseparated_fixed_only_with_keyword(rng):
    value = fake_fixed(rng, "", 2)
    with_kw = f'"tel": "{value}"\n'
    assert _b2(with_kw) == [(1, _col(with_kw, value), M, "R-B2-PHONE-DIGITS")]
    assert _b2(f"order_id = {value}\n") == []
    assert _b2(f"電話\nid = {value}\n") == []  # 語が別の行にある


@pytest.mark.parametrize("text", [
    "+81-90-1234-5678\n",
    "+81 90 1234 5678\n",
    "+819012345678\n",
    "+81 (0)90-1234-5678\n",
    "+81-3-1234-5678\n",
    "+1-555-123-4567\n",
    "+44 20 7946 0958\n",
    "010-81-3-1234-5678\n",
])
def test_b2_ignores_international_format(text):
    # AC-18: 国際形式は MVP の範囲外
    assert _b2(text) == []


@pytest.mark.parametrize("text", [
    "0120-123-456\n",
    "0120-12-3456\n",
    "0800-123-4567\n",
    "0570-123-456\n",
    "電話 0120123456\n",
])
def test_b2_ignores_toll_free_and_special_numbers(text):
    assert _b2(text) == []


def test_b2_ignores_parts_of_longer_digit_runs(rng):
    mobile = fake_mobile(rng, "")
    fixed = fake_fixed(rng, "-", 2)
    for text in (
        f"tel 1{mobile}\n", f"tel {mobile}9\n",
        f"9-{fixed}\n", f"{fixed}-1\n", f"{fixed}0\n", f"a{fixed}\n", f"{fixed}x\n",
        f"{fixed}.5\n", f"v{mobile}\n", f"#{mobile}a\n",
    ):
        assert _b2(text) == [], text.index("\n")  # 失敗時に値を出さない


@pytest.mark.parametrize("text", [
    "2024-01-15\n",
    "date: 2024/01/15 12:34:56\n",
    "version 0.12.3456\n",
    "1.2.3-0123-4567\n",
    "uuid 01234567-0123-4567-89ab-0123456789ab\n",
    "090-123-4567\n",  # 10桁の携帯番号（現在は使われない）
    "03-12-3456\n",  # 桁数が足りない
    "03-1234-56789\n",
    "000-0000-0000\n",
    "tel 0000000000\n",
])
def test_b2_ignores_dates_versions_and_ids(text):
    assert _b2(text) == []


# --- B3 ---------------------------------------------------------------------

def _b3(text):
    return _found(text, Category.B3_BIRTHDATE)


def _formats(y, m, d):
    reiwa_or_heisei = ("平成", y - 1988) if y >= 1989 else ("昭和", y - 1925)
    return [
        (f"{y}-{m:02d}-{d:02d}", H),
        (f"{y}/{m}/{d}", H),
        (f"{y}.{m:02d}.{d:02d}", H),
        (f"{y}年{m}月{d}日", H),
        (f"{reiwa_or_heisei[0]}{reiwa_or_heisei[1]}年{m}月{d}日", H),
        (f"{y}{m:02d}{d:02d}", M),
    ]


@pytest.mark.parametrize("template", [
    "生年月日: {v}\n",
    "誕生日は{v}です\n",
    "{v}生まれ\n",
    "{v} 生まれ\n",
    "DOB: {v}\n",
    "Birthday = {v}\n",
    '"birth_date": "{v}",\n',
    "birthDate: '{v}'\n",
    "date_of_birth={v}\n",
    "| 生年月日 | {v} |\n",
])
def test_b3_detects_date_near_keyword(rng, template):
    y, m, d = fake_birthdate(rng)
    for value, confidence in _formats(y, m, d):
        text = template.format(v=value)
        assert _b3(text) == [(1, _col(text, value), confidence, "R-B3-BIRTHDATE")], (template, confidence)


def test_b3_detects_gannen_and_reiwa():
    for value in ("平成元年1月8日", "令和2年2月29日", "昭和64年1月7日"):
        text = f"生年月日：{value}\n"
        assert _b3(text) == [(1, _col(text, value), H, "R-B3-BIRTHDATE")]


@pytest.mark.parametrize("text", [
    "created_at: 2024-01-15\n",
    "1990-01-01\n",
    "release 2001/02/03\n",
    "birthday: null, created: 2024-01-15\n",  # 別の項目の日付
    "birthday; 2024-01-15\n",
    "生年月日\n1990-01-01\n",  # 別の行
    "生年月日の欄は空欄のままでよい。書類の提出期限は 2024-01-15 です\n",  # 遠い
    "DOB: 1990-02-30\n",  # 存在しない日
    "DOB: 1990-13-01\n",
    "DOB: 2023-02-29\n",
    "生年月日: 平成32年1月1日\n",  # 平成は31年まで
    "生年月日: 昭和0年1月1日\n",
    "DOB: 1890-01-01\n",
    "adobe: 2024-01-15\n",  # 「dob」は単語の一部
    "DOB: 12345-01-01\n",
])
def test_b3_ignores_dates_without_nearby_keyword_or_invalid(text):
    assert _b3(text) == []


# --- 値がレポートに出ないこと（M1） -------------------------------------------

def test_rendered_findings_do_not_contain_generated_values(rng):
    y, m, d = fake_birthdate(rng)
    values = [
        fake_email(rng), fake_email(rng, "com"),
        fake_mobile(rng), fake_fixed(rng), fake_mobile(rng, ""),
        f"{y}-{m:02d}-{d:02d}", f"{y}年{m}月{d}日",
    ]
    text = (
        f"mail {values[0]} / {values[1]}\n"
        f"TEL {values[2]} 代表 {values[3]}\n"
        f"id {values[4]}\n"
        f"生年月日: {values[5]}\n"
        f"誕生日 {values[6]}\n"
    )
    findings = [f for f in detect(text, "x.txt") if f.category.name.startswith("B")]
    assert len(findings) == len(values)
    rendered = "\n".join(repr(f) + str(f) for f in findings)
    assert find_leaks({"findings": rendered}, values, partial_len=8) == []


def test_long_inputs_finish_quickly():
    # NFR-10: 一致しかけて失敗する入力が長く続いても、入力の大きさに比例する程度の時間で終わる
    import time
    texts = [
        "a" * 200_000 + "@",
        "a@" + "b." * 100_000,
        "0" * 200_000,
        "03-" * 100_000,
        "1990-01-01 " * 20_000,
        "生年月日 " * 40_000,
    ]
    t0 = time.perf_counter()
    for text in texts:
        detect(text, "x.txt")
    assert time.perf_counter() - t0 < 5
