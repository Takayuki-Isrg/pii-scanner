"""B群（個人情報）のルール。

B6（カード番号）は後のリリースに延期したため、ここには含めない。
日本の形式だけを対象とする（D15）。
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import date

from pii_scanner.models import Category, Confidence, DetectionSettings
from pii_scanner.rules.base import Match, Rule


def _line_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    """start と end を含む行の開始位置と終了位置（改行の手前）を返す。"""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    return line_start, (len(text) if line_end == -1 else line_end)


# --- B1 メールアドレス -----------------------------------------------------
#
# 検出しないもの（3.2節、D5、Q5、AC-17）:
#   - RFC 2606/6761 の予約ドメイン（example.com/.net/.org とそのサブドメイン、
#     TLD が .example / .test / .invalid / .localhost のもの）
#   - noreply系: ローカル部が noreply / no-reply（暫定で no_reply、donotreply、do-not-reply、
#     do_not_reply も含める。どれも返信を受けない送信専用の宛先で、個人を指さないため）と、
#     GitHub のコミット用アドレス（users.noreply.github.com）
# 誤検出を避けるための除外（暫定）:
#   - TLD がファイルの拡張子（png、js など）のもの。`icon@2x.png` のような画像名を除く。
#     ここに挙げた拡張子はどれも実在の TLD ではないため、見落としは生じない
#   - `ssh://git@host/...` のような URL の利用者部分（直前が「://」）
#   - 接続文字列 `postgresql://app:<パスワード>@host/db` のパスワード部分（直前が「スキーム://利用者:」）。
#     パスワードとホスト名がメールアドレスの形に見えるだけなので、A4 だけで報告する
#   - scp 形式の `git@host:path`。直後の「:」に続く文字列がパスに見えるもの（3-3）:
#     「/」か「\\」を含む、「~」か「.」で始まる、または「.git」で終わる
# 確信度 低（3-3。暫定）:
#   - 直後に「:」と、パスに見えない文字列が続くもの（`alice@mail.jp:hunter2` のような、
#     漏えいしたアカウントの一覧に多い「メールアドレス:パスワード」の形）
#   - npm のスコープ `@types/node` は「@」の前にローカル部がないため、正規表現に一致しない
# 確信度: 上記の除外に当たらないものはすべて高。
# 正規表現: ローカル部は区切りの直後からだけ始め（後読み）、各部分の長さに上限を付けて、
# 1か所あたりの試行を定数回に抑える（NFR-10）。

_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"(?P<local>[A-Za-z0-9._%+\-]{1,64})@"
    r"(?P<domain>(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,8}[A-Za-z]{2,63})"
    r"(?![A-Za-z0-9\-]|\.[A-Za-z0-9])"
)
_RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
_RESERVED_TLDS = frozenset({"example", "test", "invalid", "localhost"})
_NOREPLY_LOCALS = frozenset({"noreply", "no-reply", "no_reply", "donotreply", "do-not-reply", "do_not_reply"})
_NOREPLY_DOMAINS = frozenset({"users.noreply.github.com"})
_AFTER_COLON = re.compile(r"[^\s'\"`,;()\[\]<>]{1,256}")
# 直前が「スキーム://利用者:パスワードの前半」（postgresql://app:…@db.internal など）。
# パスワードに「!」「#」などがあると、メールアドレスのローカル部はその後ろから始まるため、前半も許す。
# 利用者名は「/@:」と空白を、パスワードは「/@」と空白を含まない
_URL_USERINFO_BEFORE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,31}://[^\s/@:]{0,128}:[^\s/@]{0,128}$")
_USERINFO_WINDOW = 32 + 3 + 128 + 1 + 128
_REASON_B1 = "メールアドレスの形式に一致した"
_REASON_B1_COLON = "メールアドレスの形式に一致した。直後に「:」と文字列が続く（アカウントとパスワードの組、またはscp形式の可能性）"
_FILE_EXTENSION_TLDS = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico", "avif", "tif", "tiff",
    "css", "scss", "js", "mjs", "cjs", "ts", "tsx", "jsx", "json", "map", "lock",
    "html", "htm", "txt", "yml", "yaml", "toml", "woff", "woff2", "ttf", "otf",
})


def _is_excluded_email(local: str, domain: str) -> bool:
    local = local.lower()
    domain = domain.lower()
    tld = domain.rsplit(".", 1)[-1]
    if tld in _RESERVED_TLDS or tld in _FILE_EXTENSION_TLDS:
        return True
    if any(domain == d or domain.endswith("." + d) for d in _RESERVED_DOMAINS):
        return True
    return local in _NOREPLY_LOCALS or domain in _NOREPLY_DOMAINS


def _find_emails(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _EMAIL.finditer(text):
        if _is_excluded_email(m.group("local"), m.group("domain")):
            continue
        if text[max(0, m.start() - 3):m.start()] == "://":
            continue  # URL の利用者部分
        if _URL_USERINFO_BEFORE.search(text, max(0, m.start() - _USERINFO_WINDOW), m.start()):
            continue  # URL の「利用者:パスワード@ホスト」のパスワード部分（A4 で検出する）
        if text.startswith(":", m.end()):
            rest = _AFTER_COLON.match(text, m.end() + 1)
            if rest is not None:
                if _looks_like_scp_path(rest.group()):
                    continue  # scp 形式（user@host:path）
                yield Match(m.start(), m.end(), Confidence.LOW, _REASON_B1_COLON)
                continue
        yield Match(m.start(), m.end(), Confidence.HIGH, _REASON_B1)


def _looks_like_scp_path(value: str) -> bool:
    """「:」の後ろの文字列が、scp 形式のパスに見えるか（3-3）。"""
    return "/" in value or "\\" in value or value[0] in "~." or value.endswith(".git")


# --- B2 電話番号（日本の形式のみ） -------------------------------------------
#
# 対象（3.2節）:
#   - 携帯電話（070/080/090）と IP電話（050）: 11桁。3-4-4 桁に区切ったもの
#   - 固定電話: 10桁。市外局番（0を含めて2〜5桁）と市内局番の合計が6桁、加入者番号が4桁
# 区切り: ハイフン、空白、括弧（`(03)1234-5678`、`03(1234)5678`）。区切り文字は1つの番号の中でそろえる。
# 検出しないもの:
#   - 国際形式（+81 など。D15、AC-18）。先頭が 0 でないため一致しない
#   - フリーダイヤル等（0120、0800、0570、0990、0180）。事業者の公開番号で個人を指さないため（暫定）
#   - 長い数字列の一部、日付、バージョン番号（前後に数字・英字・「-」「.」「/」が続くものは除く）
# 区切りのない数字列（暫定の扱い。IDや連番との区別が難しいため確信度を下げる）:
#   - 11桁の携帯・IP電話の番号: 同じ行の直前に電話を表す語があれば中、なければ低
#   - 10桁の固定電話の番号: 同じ行の直前に電話を表す語があるときだけ中で検出する
#     （0で始まる10桁の数字はIDなどにも多く、語がない場合まで拾うと誤検出が多すぎるため）
# 確信度: ハイフンまたは括弧で区切ったものは高、空白だけで区切ったものは中（表の数字の並びと紛れうるため）。

_PHONE_BOUNDARY_BEFORE = r"(?<![A-Za-z0-9_\-./+])"
_PHONE_BOUNDARY_AFTER = r"(?![A-Za-z0-9_]|[-./][0-9A-Za-z])"
_PHONE_SEPARATED = re.compile(
    _PHONE_BOUNDARY_BEFORE
    + r"(?:\((?P<a1>0\d{1,4})\)[ ]?(?P<b1>\d{1,4})[- ]?(?P<c1>\d{4})"
    r"|(?P<a2>0\d{1,4})\((?P<b2>\d{1,4})\)(?P<c2>\d{4})"
    r"|(?P<a3>0\d{1,4})(?P<s3>[- ])(?P<b3>\d{1,4})(?P=s3)(?P<c3>\d{4}))"
    + _PHONE_BOUNDARY_AFTER
)
_PHONE_DIGITS = re.compile(_PHONE_BOUNDARY_BEFORE + r"0\d{9,10}" + _PHONE_BOUNDARY_AFTER)
_MOBILE_PREFIXES = frozenset({"050", "070", "080", "090"})
# 固定電話の10桁としては扱わない先頭（国際電話の識別番号、11桁の番号帯、特番）
_NOT_FIXED_PREFIXES3 = frozenset({"010", "020", "050", "060", "070", "080", "090"})
_SPECIAL_PREFIXES4 = frozenset({"0120", "0800", "0570", "0990", "0180"})
_PHONE_KEYWORD = re.compile(r"(?i)電話|携帯|tel|phone|mobile|fax|ファックス|ファクス|連絡先")
_PHONE_KEYWORD_WINDOW = 20  # 数字列の直前の何文字以内に語があるか（暫定）


def _phone_kind(area: str, local: str, subscriber: str) -> str | None:
    """番号の種類（"mobile" または "fixed"）を返す。対象外なら None。"""
    digits = area + local + subscriber
    if digits[:4] in _SPECIAL_PREFIXES4:
        return None
    if len(digits) == 11 and area in _MOBILE_PREFIXES and len(local) == 4:
        return "mobile"
    if (len(digits) == 10 and len(area) + len(local) == 6 and digits[1] != "0"
            and digits[:3] not in _NOT_FIXED_PREFIXES3):
        return "fixed"
    return None


def _has_phone_keyword_before(text: str, start: int) -> bool:
    line_start, _ = _line_bounds(text, start, start)
    return _PHONE_KEYWORD.search(text, max(line_start, start - _PHONE_KEYWORD_WINDOW), start) is not None


def _find_phones_separated(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _PHONE_SEPARATED.finditer(text):
        for i in "123":
            if m.group("a" + i) is not None:
                area, local, subscriber = m.group("a" + i), m.group("b" + i), m.group("c" + i)
                break
        kind = _phone_kind(area, local, subscriber)
        if kind is None:
            continue
        only_spaces = m.group("s3") == " "
        confidence = Confidence.MEDIUM if only_spaces else Confidence.HIGH
        if kind == "mobile":
            reason = "日本の携帯電話またはIP電話の番号の形式（区切りあり）に一致した"
        else:
            reason = "日本の固定電話の番号の形式（区切りあり）に一致した"
        yield Match(m.start(), m.end(), confidence, reason)


def _find_phones_digits(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _PHONE_DIGITS.finditer(text):
        digits = m.group()
        if len(digits) == 11:
            kind = _phone_kind(digits[:3], digits[3:7], digits[7:])
        else:
            kind = _phone_kind(digits[:2], digits[2:6], digits[6:])
        if kind is None:
            continue
        keyword = _has_phone_keyword_before(text, m.start())
        if kind == "mobile":
            if keyword:
                yield Match(m.start(), m.end(), Confidence.MEDIUM,
                            "電話を表す語の近くに、区切りのない携帯電話またはIP電話の番号の形式の数字列がある")
            else:
                yield Match(m.start(), m.end(), Confidence.LOW,
                            "区切りのない数字列が携帯電話またはIP電話の番号の形式に一致した（IDなどの可能性あり）")
        elif keyword:
            yield Match(m.start(), m.end(), Confidence.MEDIUM,
                        "電話を表す語の近くに、区切りのない固定電話の番号の形式の数字列がある")


# --- B3 生年月日 ------------------------------------------------------------
#
# キーワードの近くにある日付だけを検出する。キーワードのない日付は検出しない（3.2節）。
# キーワード（大文字小文字を区別しない）: 生年月日、誕生日、生まれ、DOB、birthday、birth_date、
#   birthdate、date_of_birth（dateOfBirth なども含む）
# 近さ（暫定）: 同じ行で、キーワードの終わりから日付の始まりまで 16 文字以内（「": "」「：」「は、」などの
#   つなぎを想定）。その間に「,」「;」があれば別の項目とみなして検出しない。
#   また「1990年1月1日生まれ」のように日付の後ろにキーワードが来る形のため、日付の終わりから
#   4 文字以内にキーワードが始まる場合も検出する。
# 日付の形式: YYYY-MM-DD、YYYY/MM/DD、YYYY.MM.DD、YYYY年M月D日、和暦（明治・大正・昭和・平成・令和、元年を含む）、
#   YYYYMMDD（区切りなし）。月日は暦として正しいものだけ（2月30日などは除く）。
#   西暦は 1900〜2099 年に限る（生年月日として現実的な範囲）。
# 確信度: 区切りのある日付は高。区切りのない8桁は数値IDの可能性もあるため中。
# 範囲: 日付の部分だけ。

_BIRTH_KEYWORD = re.compile(
    r"(?i)生年月日|誕生日|生まれ|(?<![a-z])dob(?![a-z])|birth[_\- ]?(?:day|date)|date[_\- ]?of[_\- ]?birth"
)
_KEYWORD_GAP_BEFORE = 16
_KEYWORD_GAP_AFTER = 4
_KEYWORD_MAX_LEN = 13  # 「date_of_birth」の長さ
_SP = r"[ 　]?"
_DATE = re.compile(
    r"(?<!\d)(?:"
    r"(?P<y1>(?:19|20)\d{2})(?P<s1>[-/.])(?P<m1>\d{1,2})(?P=s1)(?P<d1>\d{1,2})"
    rf"|(?P<y2>(?:19|20)\d{{2}}){_SP}年{_SP}(?P<m2>\d{{1,2}}){_SP}月{_SP}(?P<d2>\d{{1,2}}){_SP}日"
    rf"|(?P<era>明治|大正|昭和|平成|令和){_SP}(?P<y3>元|\d{{1,2}}){_SP}年{_SP}(?P<m3>\d{{1,2}}){_SP}月{_SP}(?P<d3>\d{{1,2}}){_SP}日"
    r"|(?P<y4>(?:19|20)\d{2})(?P<m4>\d{2})(?P<d4>\d{2})"
    r")(?!\d)"
)
# 和暦の元年の西暦と、その元号の最終年（令和は上限を設けない）
_ERAS = {"明治": (1868, 45), "大正": (1912, 15), "昭和": (1926, 64), "平成": (1989, 31), "令和": (2019, 99)}


def _valid_date(m: re.Match[str]) -> bool:
    for i in "1234":
        if m.group("m" + i) is not None:
            month, day = int(m.group("m" + i)), int(m.group("d" + i))
            year_text = m.group("y" + i)
            break
    if m.group("era") is not None:
        first_year, last = _ERAS[m.group("era")]
        n = 1 if year_text == "元" else int(year_text)
        if not 1 <= n <= last:
            return False
        year = first_year + n - 1
    else:
        year = int(year_text)
    try:
        date(year, month, day)
    except ValueError:
        return False
    return True


def _birth_keyword_near(text: str, start: int, end: int) -> bool:
    line_start, line_end = _line_bounds(text, start, end)
    window_start = max(line_start, start - _KEYWORD_GAP_BEFORE - _KEYWORD_MAX_LEN)
    for k in _BIRTH_KEYWORD.finditer(text, window_start, start):
        gap = text[k.end():start]
        if len(gap) <= _KEYWORD_GAP_BEFORE and "," not in gap and ";" not in gap:
            return True
    after = _BIRTH_KEYWORD.search(text, end, min(line_end, end + _KEYWORD_GAP_AFTER + _KEYWORD_MAX_LEN))
    return after is not None and after.start() - end <= _KEYWORD_GAP_AFTER


def _find_birthdates(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _DATE.finditer(text):
        if not _valid_date(m) or not _birth_keyword_near(text, m.start(), m.end()):
            continue
        if m.group("y4") is not None:
            yield Match(m.start(), m.end(), Confidence.MEDIUM,
                        "生年月日を表す語の近くに、区切りのない8桁の日付がある")
        else:
            yield Match(m.start(), m.end(), Confidence.HIGH, "生年月日を表す語の近くに日付がある")


RULES: tuple[Rule, ...] = (
    Rule("R-B1-EMAIL", Category.B1_EMAIL, _find_emails),
    Rule("R-B2-PHONE", Category.B2_PHONE, _find_phones_separated),
    Rule("R-B2-PHONE-DIGITS", Category.B2_PHONE, _find_phones_digits),
    Rule("R-B3-BIRTHDATE", Category.B3_BIRTHDATE, _find_birthdates),
)
