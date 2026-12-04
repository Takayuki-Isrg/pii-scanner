"""A1（秘密鍵）のルールのテスト。値は実行時に生成する。"""

import random

import pytest

from pii_scanner.models import Category, Confidence
from pii_scanner.rule_engine import detect
from support.fakes import fake_pem_private_key, fake_pgp_key_block, fake_putty_key


@pytest.fixture
def rng():
    return random.Random(20261125)


def _a1(text):
    return [f for f in detect(text, "x.txt") if f.category is Category.A1_PRIVATE_KEY]


@pytest.mark.parametrize("label", ["", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED "])
def test_detects_private_key_block_with_line_range(rng, label):
    key = fake_pem_private_key(rng, label)  # 見出し + 本文4行 + 終了行 = 6行
    found = _a1("config:\n" + key + "\nafter\n")
    assert [(f.line_start, f.line_end, f.column, f.confidence) for f in found] == [(2, 7, 1, Confidence.HIGH)]
    assert found[0].rule_id == "R-A1-PRIVATE-KEY"


def test_detects_key_with_crlf(rng):
    key = fake_pem_private_key(rng, "RSA ", newline="\r\n")
    found = _a1("a\r\n" + key + "\r\n")
    assert [(f.line_start, f.line_end, f.confidence) for f in found] == [(2, 7, Confidence.HIGH)]


def test_detects_key_escaped_in_single_line_string(rng):
    key = fake_pem_private_key(rng, newline="\\n")  # JSON や .env で改行を \n と書いた形
    found = _a1('{\n  "private_key": "' + key + '\\n"\n}\n')
    assert [(f.line_start, f.line_end, f.column, f.confidence) for f in found] == [(2, 2, 19, Confidence.HIGH)]


def test_detects_each_of_multiple_keys(rng):
    text = fake_pem_private_key(rng) + "\n\n" + fake_pem_private_key(rng, "EC ") + "\n"
    assert [(f.line_start, f.line_end) for f in _a1(text)] == [(1, 6), (8, 13)]


def test_begin_without_end_is_medium(rng):
    key = fake_pem_private_key(rng, "RSA ")
    truncated = "\n".join(key.splitlines()[:3])  # 終了行がない
    found = _a1(truncated + "\n")
    assert [(f.line_start, f.line_end, f.confidence) for f in found] == [(1, 1, Confidence.MEDIUM)]


def test_unterminated_key_followed_by_another_key(rng):
    first = "\n".join(fake_pem_private_key(rng, "RSA ").splitlines()[:2])
    text = first + "\n" + fake_pem_private_key(rng, "RSA ") + "\n"
    found = _a1(text)
    assert [(f.line_start, f.confidence) for f in found] == [(1, Confidence.MEDIUM), (3, Confidence.HIGH)]


def test_many_unterminated_begin_lines_finish_quickly():
    # NFR-10: 終了行のない開始行が大量にあっても、処理時間が入力の大きさに比例する程度で済む
    import time
    text = "-----BEGIN PRIVATE KEY-----\n" * 20000
    t0 = time.perf_counter()
    found = _a1(text)
    assert len(found) == 20000
    assert time.perf_counter() - t0 < 5


@pytest.mark.parametrize("body", ["...", "<your private key here>", ""])
def test_placeholder_block_is_still_reported_with_low_confidence(body):
    text = f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
    assert [f.confidence for f in _a1(text)] == [Confidence.LOW]


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END PUBLIC KEY-----\n",
        "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUF\n-----END CERTIFICATE-----\n",
        "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA\n-----END RSA PUBLIC KEY-----\n",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx user@host\n",
        "秘密鍵（private key）はリポジトリに置かないこと。\n",
    ],
)
def test_does_not_detect_public_keys_certificates_or_prose(text):
    assert _a1(text) == []


# --- PGP 形式 ---------------------------------------------------------------


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_detects_pgp_private_key_block(rng, newline):
    key = fake_pgp_key_block(rng, newline=newline)  # 9行
    found = _a1("x" + newline + key + newline)
    assert [(f.line_start, f.line_end, f.column, f.confidence, f.rule_id) for f in found] == [
        (2, 10, 1, Confidence.HIGH, "R-A1-PGP-PRIVATE-KEY")]


def test_detects_pgp_private_key_escaped_in_string(rng):
    key = fake_pgp_key_block(rng, newline="\\n")
    found = _a1('k = "' + key + '"\n')
    assert [(f.line_start, f.line_end, f.column, f.confidence) for f in found] == [(1, 1, 6, Confidence.HIGH)]


def test_pgp_begin_without_end_is_medium(rng):
    head = "\n".join(fake_pgp_key_block(rng).splitlines()[:5])
    assert [(f.line_start, f.confidence) for f in _a1(head + "\n")] == [(1, Confidence.MEDIUM)]


def test_pgp_placeholder_block_is_low():
    text = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n...\n-----END PGP PRIVATE KEY BLOCK-----\n"
    assert [f.confidence for f in _a1(text)] == [Confidence.LOW]


def test_does_not_detect_pgp_public_key_block(rng):
    assert _a1(fake_pgp_key_block(rng, "PUBLIC") + "\n") == []


# --- PuTTY 形式 -------------------------------------------------------------


@pytest.mark.parametrize(
    "version, encrypted, n_lines",
    [(2, False, 11), (2, True, 11), (3, False, 11), (3, True, 16)],
)
def test_detects_putty_private_key(rng, version, encrypted, n_lines):
    key = fake_putty_key(rng, version, encrypted)
    found = _a1("# key\n" + key + "\nafter\n")
    assert [(f.line_start, f.line_end, f.column, f.confidence, f.rule_id) for f in found] == [
        (2, 1 + n_lines, 1, Confidence.HIGH, "R-A1-PUTTY-PRIVATE-KEY")]


def test_detects_putty_key_with_crlf(rng):
    key = fake_putty_key(rng, 3, newline="\r\n")
    found = _a1(key + "\r\n")
    assert [(f.line_start, f.line_end, f.confidence) for f in found] == [(1, 11, Confidence.HIGH)]


def test_putty_key_without_mac_is_medium(rng):
    head = "\n".join(fake_putty_key(rng).splitlines()[:8])
    assert [(f.line_start, f.line_end, f.confidence) for f in _a1(head + "\n")] == [(1, 1, Confidence.MEDIUM)]


def test_putty_placeholder_is_low():
    text = "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\n<key>\nPrivate-MAC: <mac>\n"
    assert [f.confidence for f in _a1(text)] == [Confidence.LOW]


def test_putty_mention_in_prose_is_not_detected():
    assert _a1("PuTTY の鍵ファイル（.ppk）は PuTTY-User-Key-File で始まる。\n") == []


def test_many_unterminated_pgp_and_putty_headers_finish_quickly():
    import time
    text = ("-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + "PuTTY-User-Key-File-3: ssh-ed25519\n") * 10000
    t0 = time.perf_counter()
    assert len(_a1(text)) == 20000
    assert time.perf_counter() - t0 < 5
