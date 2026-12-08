"""E群（環境情報）のルール。"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator

from pii_scanner.models import Category, Confidence, DetectionSettings
from pii_scanner.rules.base import Match, Rule


# --- E1 OSユーザー名を含む絶対パス（Q11: Windows、Linux、macOS） ----------------
#
# 対象:
#   Windows: `C:\Users\<名前>`。区切りは「\」「/」、エスケープした「\\」のいずれも対象。
#            Git Bash や WSL の書き方（`/c/Users/<名前>`、`/mnt/c/Users/<名前>`）も Windows のパスとして扱う。
#            Windows のユーザー名は空白や日本語を含みうるため、空白を含む名前は後ろに区切りが続く場合だけ認める。
#   Linux:   `/home/<名前>`
#   macOS:   `/Users/<名前>`
#   Linux と macOS のユーザー名は英数字と「._-」だけとする（OSの命名規則に合わせた）。
# 検出しないもの:
#   - プレースホルダ（`<user>`、`{user}`、`%USERNAME%`、`$USER`、`${USER}`、user、username、YOUR_NAME、
#     xxx、hoge など）。記号で始まるものは名前の文字として認めないため、正規表現に一致しない
#   - 個人を指さない既定のフォルダ（Public、Default、Default User、All Users、Shared、Guest など）
#   - URL の一部（`https://host/home/...` のように直前が英数字や「/」のもの）
# 確信度: 高。ただし、CI やシステム用の共通のアカウント名（runner、ubuntu、vagrant、admin など）は、
#   個人を指さない可能性が高いため低とする（暫定。除外まではしない）。
# 範囲: パスの先頭からユーザー名の終わりまで。末尾の「.」は文の句点とみなして含めない。

_WIN_NAME_CHARS = r"[^\\/:*?\"<>|\s'`,;=(){}\[\]$%]"
_WIN_NAME = rf"{_WIN_NAME_CHARS}{{1,64}}(?:(?:[ ]{_WIN_NAME_CHARS}{{1,32}}){{1,3}}(?=[\\/]))?"
_POSIX_NAME = r"[A-Za-z0-9_][A-Za-z0-9._\-]{0,63}(?![A-Za-z0-9._\-])"
_POSIX_BEFORE = r"(?<![A-Za-z0-9_.~/\-])"

_WINDOWS_DRIVE = re.compile(
    rf"(?<![A-Za-z0-9])[A-Za-z]:(?P<sep>\\\\|\\|/)(?i:users)(?P=sep)(?P<name>{_WIN_NAME})"
)
_WINDOWS_POSIX_STYLE = re.compile(rf"{_POSIX_BEFORE}/(?:mnt/)?[A-Za-z]/(?i:users)/(?P<name>{_WIN_NAME})")
_LINUX = re.compile(rf"{_POSIX_BEFORE}/home/(?P<name>{_POSIX_NAME})")
_MACOS = re.compile(rf"{_POSIX_BEFORE}/Users/(?P<name>{_POSIX_NAME})")

_PLACEHOLDER_NAMES = frozenset({
    "user", "username", "user_name", "user-name", "usr", "name", "login", "account",
    "yourname", "your_name", "your-name", "yourusername", "your_username", "your-username",
    "youruser", "your_user", "your-user", "myname", "my_name", "myuser", "my_user",
    "me", "you", "someone", "somebody", "anyone",
    "foo", "bar", "baz", "qux", "hoge", "fuga", "piyo",
    "example", "sample", "dummy", "test", "testuser", "test_user",
    "johndoe", "john_doe", "john doe", "janedoe", "jane_doe", "jane doe", "jdoe",
})
_PLACEHOLDER_PATTERN = re.compile(r"(?i)x+|\.+|_+|-+|…+|\*+")
_DEFAULT_FOLDERS = frozenset({
    "public", "default", "default user", "all users", "defaultuser0", "shared", "guest",
    "wdagutilityaccount", "desktop.ini",
})
_SYSTEM_ACCOUNTS = frozenset({
    "runner", "runneradmin", "vagrant", "ubuntu", "ec2-user", "admin", "administrator", "pi",
    "node", "app", "docker", "git", "jenkins", "travis", "circleci", "gitlab-runner",
    "www-data", "nobody", "linuxbrew", "codespace", "vscode", "build", "buildbot", "appveyor",
})


def _user_path_confidence(name: str) -> Confidence | None:
    """ユーザー名から確信度を決める。検出しない名前なら None。"""
    lowered = name.lower()
    if lowered in _PLACEHOLDER_NAMES or lowered in _DEFAULT_FOLDERS:
        return None
    if _PLACEHOLDER_PATTERN.fullmatch(lowered):
        return None
    if lowered in _SYSTEM_ACCOUNTS:
        return Confidence.LOW
    return Confidence.HIGH


def _user_path_matches(pattern: re.Pattern[str], text: str, reason: str, low_reason: str) -> Iterator[Match]:
    for m in pattern.finditer(text):
        name = m.group("name").rstrip(".")
        if not name:
            continue
        confidence = _user_path_confidence(name)
        if confidence is None:
            continue
        end = m.start("name") + len(name)
        yield Match(m.start(), end, confidence, reason if confidence is Confidence.HIGH else low_reason)


_LOW_REASON = "OSユーザー名を含む絶対パスだが、ユーザー名がCIやシステム用の共通のアカウント名である"


def _find_windows_user_paths(text: str, settings: DetectionSettings) -> Iterator[Match]:
    reason = "OSユーザー名を含むWindowsの絶対パスである"
    yield from _user_path_matches(_WINDOWS_DRIVE, text, reason, _LOW_REASON)
    yield from _user_path_matches(_WINDOWS_POSIX_STYLE, text, reason, _LOW_REASON)


def _find_linux_user_paths(text: str, settings: DetectionSettings) -> Iterator[Match]:
    yield from _user_path_matches(_LINUX, text, "OSユーザー名を含むLinuxの絶対パス（/home配下）である", _LOW_REASON)


def _after_drive_letter(text: str, start: int) -> bool:
    """start の直前が「C:」のようなドライブ文字か。`C:/Users/...` を macOS のパスとして重ねて報告しないため。

    `/usr/bin:/Users/...` のような区切りの「:」は、直前が単語の一部なのでドライブ文字とはみなさない。
    """
    return (start >= 2 and text[start - 1] == ":" and text[start - 2].isascii() and text[start - 2].isalpha()
            and (start < 3 or not text[start - 3].isalnum()))


def _find_macos_user_paths(text: str, settings: DetectionSettings) -> Iterator[Match]:
    reason = "OSユーザー名を含むmacOSの絶対パス（/Users配下）である"
    for m in _user_path_matches(_MACOS, text, reason, _LOW_REASON):
        if not _after_drive_letter(text, m.start):
            yield m


# --- E2 IPアドレス（Q6: IPv4 のみ。グローバルとプライベートの両方） ---------------
#
# 検出しないもの（暫定）:
#   - ループバック（127.0.0.0/8）、0.0.0.0/8、255.255.255.255、文書用（192.0.2.0/24、198.51.100.0/24、
#     203.0.113.0/24）。どれも特定の環境を指さないため
#   - リンクローカル（169.254.0.0/16）、マルチキャスト（224.0.0.0/4）、予約（240.0.0.0/4）。
#     自動割り当てやプロトコルの固定値で、環境を特定する情報にならないため
#   - ネットマスク（255 で始まり、上位から1が連続するもの。例 255.255.255.0）
#   - 先頭に 0 を付けた値（01.2.3.4 など）。ipaddress が受け付けず、IPアドレスかどうか曖昧なため
#   - バージョン番号: 直前が英字（v1.2.3.4）や「-」のもの、同じ行の直前に version、ver、v、rev、release、
#     build、バージョン などの語があるもの（AssemblyVersion("1.0.0.0") など）。語は単語の先頭か、
#     キャメルケースの区切り（AssemblyVersion）に限る。conversion のような語の一部では除外しない
#   - 5つ以上の数字が「.」でつながるもの（OID など）の一部
#   - （7-3、2026-12-08）同じ行の直前40文字に、次の文脈があるもの
#     - バージョン: version を含む識別子（__version__、CMAKE_VERSION、AssemblyVersion）、Requires-Dist、
#       バージョン指定の演算子（==、>=、<=、~=、!=）の直後。単独の「<」「>」は XML の <host>…</host> に
#       当たるため対象にしない。version は語の先頭か「_」の後かキャメルケースの区切りに限る（conversion は除外しない）
#     - 仕様書の節番号: section(s)、§、chapter、specification、hyperspec。RFC と spec は、IPアドレスの説明
#       （RFC 1918）や関数名（get_addr_spec）にも現れるため対象にしない
#     - OID: oid、ObjectIdentifier、NAMESPACE_OID
#   目印の語がない節番号（XML のコメントの見出しなど）は除外できない（evaluation-phase1.md 4.3節）
# 確信度: グローバルは高。プライベート（10/8、172.16/12、192.168/16、100.64/10）は中。
#   よく知られた公開DNSサーバー（8.8.8.8 など）は、設定例として書かれることが多く個人の環境を指さないため低。

_IPV4 = re.compile(r"(?<![A-Za-z0-9_.\-])\d{1,3}(?:\.\d{1,3}){3}(?![A-Za-z0-9_]|\.\d|-[A-Za-z])")
_VERSION_CONTEXT = re.compile(
    r"(?i)(?:(?<![a-z])(?:version|v|ver|rev|revision|release|build)|(?-i:(?<=[a-z])Version)|バージョン)[\s:：=(\"'\[.]{0,4}$"
)
_VERSION_WINDOW = 24
# 7-3: バージョン・節番号・OID の文脈（同じ行の直前 _CONTEXT_WINDOW 文字のどこかにあれば除外する）
_NON_IP_CONTEXT = re.compile(
    r"(?i:(?<![a-z])version)|(?-i:(?<=[a-z])Version)|(?i:requires-dist)"
    r"|(?i:\bsections?\b|§|\bchapter\b|specification|hyperspec)"
    r"|(?i:\boid\b|objectidentifier|namespace_oid)"
)
_VERSION_OPERATOR = re.compile(r"(?:[=<>~!]=)\s*[\"']?$")
_CONTEXT_WINDOW = 40
_EXCLUDED_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
))
_PRIVATE_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
))
_PUBLIC_DNS = frozenset(ipaddress.IPv4Address(a) for a in (
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
))


def _is_netmask(addr: ipaddress.IPv4Address) -> bool:
    value = int(addr)
    if value >> 24 != 255:
        return False
    inverted = ~value & 0xFFFFFFFF
    return inverted & (inverted + 1) == 0


def _after_version_word(text: str, start: int) -> bool:
    line_start = text.rfind("\n", 0, start) + 1
    window = text[max(line_start, start - _VERSION_WINDOW):start]
    return _VERSION_CONTEXT.search(window) is not None


def _in_non_ip_context(text: str, start: int) -> bool:
    """同じ行の直前に、バージョン・仕様書の節番号・OID の文脈があるか（7-3）。"""
    line_start = text.rfind("\n", 0, start) + 1
    window = text[max(line_start, start - _CONTEXT_WINDOW):start]
    return _NON_IP_CONTEXT.search(window) is not None or _VERSION_OPERATOR.search(window) is not None


def _find_ipv4(text: str, settings: DetectionSettings) -> Iterator[Match]:
    for m in _IPV4.finditer(text):
        try:
            addr = ipaddress.IPv4Address(m.group())
        except ValueError:
            continue
        if any(addr in net for net in _EXCLUDED_NETWORKS) or _is_netmask(addr):
            continue
        if _after_version_word(text, m.start()) or _in_non_ip_context(text, m.start()):
            continue
        if addr in _PUBLIC_DNS:
            yield Match(m.start(), m.end(), Confidence.LOW,
                        "IPv4アドレスの形式に一致したが、よく知られた公開DNSサーバーのアドレスである")
        elif any(addr in net for net in _PRIVATE_NETWORKS):
            yield Match(m.start(), m.end(), Confidence.MEDIUM, "プライベートIPv4アドレスの形式に一致した")
        else:
            yield Match(m.start(), m.end(), Confidence.HIGH, "グローバルIPv4アドレスの形式に一致した")


RULES: tuple[Rule, ...] = (
    Rule("R-E1-WINDOWS-USER-PATH", Category.E1_USER_PATH, _find_windows_user_paths),
    Rule("R-E1-LINUX-USER-PATH", Category.E1_USER_PATH, _find_linux_user_paths),
    Rule("R-E1-MACOS-USER-PATH", Category.E1_USER_PATH, _find_macos_user_paths),
    Rule("R-E2-IPV4", Category.E2_IP_ADDRESS, _find_ipv4),
)
