"""E群（E1 OSユーザー名を含む絶対パス、E2 IPアドレス）のルールのテスト。

ユーザー名とIPアドレスは実行時に乱数で生成する。失敗時に値が出ないよう、比較は位置・確信度・ルールIDで行う。
"""

import random

import pytest

from pii_scanner.models import Category, Confidence
from pii_scanner.rule_engine import detect
from support.fakes_personal import fake_global_ipv4, fake_private_ipv4, fake_username
from support.leaks import find_leaks

H, M, L = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW
WIN, LINUX, MAC = "R-E1-WINDOWS-USER-PATH", "R-E1-LINUX-USER-PATH", "R-E1-MACOS-USER-PATH"


@pytest.fixture
def rng():
    return random.Random(20261204)


def _found(text, category):
    return [(f.line_start, f.column, f.confidence, f.rule_id) for f in detect(text, "x.txt") if f.category is category]


def _col(text, value):
    return text.index(value) + 1


# --- E1 ---------------------------------------------------------------------

def _e1(text):
    return _found(text, Category.E1_USER_PATH)


@pytest.mark.parametrize("path, rule_id", [
    ("C:\\Users\\{n}\\Documents\\app.log", WIN),
    ("c:\\users\\{n}", WIN),
    ("D:/Users/{n}/repo", WIN),
    ("C:\\\\Users\\\\{n}\\\\AppData", WIN),  # JSON などでエスケープした形
    ("/c/Users/{n}/repo", WIN),  # Git Bash
    ("/mnt/c/Users/{n}/repo", WIN),  # WSL
    ("/home/{n}/project/.env", LINUX),
    ("/home/{n}", LINUX),
    ("/Users/{n}/Library/Caches", MAC),
])
def test_e1_detects_user_paths(rng, path, rule_id):
    name = fake_username(rng)
    value = path.format(n=name)
    for text in (f"log_path = '{value}'\n", f"パス：{value}。\n", f"PATH=/usr/bin:{value}\n"):
        found = _e1(text)
        assert found == [(1, _col(text, value), H, rule_id)], rule_id


def test_e1_span_ends_at_user_name(rng):
    name = fake_username(rng)
    text = f"see /home/{name}.\n"
    [f] = [f for f in detect(text, "x.txt") if f.category is Category.E1_USER_PATH]
    assert f.column == text.index("/home") + 1


def test_e1_windows_name_with_space(rng):
    name = f"{fake_username(rng)} {fake_username(rng)}"
    text = f"C:\\Users\\{name}\\Desktop\n"
    assert _e1(text) == [(1, 1, H, WIN)]


def test_e1_windows_name_with_japanese(rng):
    text = "C:\\Users\\" + "".join(rng.choice("あいうえおかきくけこ") for _ in range(4)) + "\\Desktop\n"
    assert _e1(text) == [(1, 1, H, WIN)]


@pytest.mark.parametrize("name", [
    "Public", "Default", "Shared", "Guest",
    "<user>", "<username>", "{user}", "{username}", "%USERNAME%", "$USER", "${USER}",
    "username", "user", "USER", "YOUR_NAME", "your-name", "yourname", "<YOUR_NAME>",
    "xxx", "XXXX", "...", "hoge", "foo",
])
def test_e1_ignores_placeholders_and_default_folders(name):
    for text in (f"C:\\Users\\{name}\\x\n", f"/home/{name}/x\n", f"/Users/{name}/x\n", f"C:/Users/{name}/x\n"):
        assert _e1(text) == []


@pytest.mark.parametrize("name", ["Default User", "All Users", "defaultuser0", "WDAGUtilityAccount"])
def test_e1_ignores_windows_default_profiles(name):
    for text in (f"C:\\Users\\{name}\\x\n", f"C:/Users/{name}/x\n", f"/mnt/c/Users/{name}/x\n"):
        assert _e1(text) == []


@pytest.mark.parametrize("name", ["runner", "ubuntu", "vagrant", "ec2-user", "Administrator"])
def test_e1_system_accounts_are_low(name):
    assert [c for _, _, c, _ in _e1(f"/home/{name}/work\n")] == [L]
    assert [c for _, _, c, _ in _e1(f"C:\\Users\\{name}\\work\n")] == [L]


@pytest.mark.parametrize("text", [
    "https://site.jp/home/about\n",
    "https://site.jp/Users/list\n",
    "/var/www/html/index.php\n",
    "src/home/page.tsx\n",
    "./home/data\n",
    "~/projects/app\n",
    "/home/\n",
    "/home/ に置く\n",
    "C:\\Program Files\\App\n",
    "C:\\Users\\\n",
    "/usr/local/bin\n",
    "/users/abc/x\n",  # macOS の /Users は大文字で始まる
])
def test_e1_ignores_paths_without_user_name(text):
    assert _e1(text) == []


def test_e1_windows_path_is_not_also_reported_as_macos(rng):
    text = f"C:/Users/{fake_username(rng)}/repo\n"
    assert [r for _, _, _, r in _e1(text)] == [WIN]


# --- E2 ---------------------------------------------------------------------

def _e2(text):
    return _found(text, Category.E2_IP_ADDRESS)


def test_e2_detects_global_and_private(rng):
    g, p = fake_global_ipv4(rng), fake_private_ipv4(rng)
    text = f"server={g} gateway: {p}\n"
    assert _e2(text) == [(1, _col(text, g), H, "R-E2-IPV4"), (1, _col(text, p), M, "R-E2-IPV4")]


@pytest.mark.parametrize("template", [
    "http://{v}:8080/api\n",
    "ssh admin@{v}\n",
    "ホストは{v}です\n",
    "allow from {v}/24;\n",
    '"host": "{v}"\n',
    "ip={v},\n",
    "server: {v}\n",
])
def test_e2_detects_in_context(rng, template):
    value = fake_global_ipv4(rng)
    text = template.format(v=value)
    assert _e2(text) == [(1, _col(text, value), H, "R-E2-IPV4")]


@pytest.mark.parametrize("value", ["100.64.1.2", "172.16.0.5", "172.31.255.1", "192.168.0.1", "10.0.0.1"])
def test_e2_private_ranges_are_medium(value):
    assert [c for _, _, c, _ in _e2(f"ip {value}\n")] == [M]


@pytest.mark.parametrize("value", ["8.8.8.8", "1.1.1.1", "9.9.9.9"])
def test_e2_public_dns_is_low(value):
    assert [c for _, _, c, _ in _e2(f"nameserver {value}\n")] == [L]


@pytest.mark.parametrize("value", [
    "127.0.0.1", "127.1.2.3", "0.0.0.0", "255.255.255.255",
    "192.0.2.10", "198.51.100.7", "203.0.113.200",
    "169.254.169.254", "224.0.0.251", "239.255.255.250", "240.0.0.1",
    "255.255.255.0", "255.255.0.0", "255.0.0.0", "255.255.255.252", "0.0.0.255",
])
def test_e2_ignores_excluded_ranges_and_netmasks(value):
    assert _e2(f"addr {value}\n") == []


@pytest.mark.parametrize("text", [
    "v1.2.3.4\n",
    "version 1.2.3.4\n",
    "Version: 11.2.3.4\n",
    "ver. 11.2.3.4\n",
    "バージョン 11.2.3.4\n",
    '[assembly: AssemblyVersion("1.0.0.0")]\n',
    "release-11.2.3.4\n",
    "build 11.2.3.4\n",
    "11.2.3.4-beta\n",
    "oid 1.3.6.1.4.1.311\n",
    "11.2.3.4.5\n",
    "1234.5.6.7\n",
    "11.2.3.256\n",
    "011.2.3.4\n",
    "11.2.3\n",
    "a11.2.3.4\n",
])
def test_e2_ignores_versions_oids_and_invalid(text):
    assert _e2(text) == []


@pytest.mark.parametrize("text", [
    # バージョン: version を含む識別子、パッケージのバージョン指定の演算子（7-3、2026-12-08）
    '__version__ = "11.2.3.4"\n',
    'if(CMAKE_VERSION VERSION_LESS "11.2.3.4")\n',
    "Validator,ROCM_VERSION,11.2.3.4-12969\n",
    "Requires-Dist: somepkg (11.2.3.4)\n",
    "somepkg==11.2.3.4\n",
    "somepkg >= 11.2.3.4\n",
    'Specifier("~= 11.2.3.4")\n',
    "somepkg != 11.2.3.4\n",
    "somepkg<=11.2.3.4\n",
    # 仕様書の節番号
    "# the HTML 5 spec, section 11.2.3.4, doesn't allow\n",
    '# According to the specs sections "11.2.3.4 Bogus comment state"\n',
    "Consult the spec (§11.2.3.4) for more details.\n",
    "see Chapter 11.2.3.4\n",
    "Codes from Core Specification Vol 3 Part F 11.2.3.4 Error Response.\n",
    "# (cf. Hyperspec 11.2.3.4)\n",
    # OID
    'DER.encodeObjectIdentifier("11.2.3.4"),\n',
    "uuid3(NAMESPACE_OID, '11.2.3.4')\n",
    "OID: 11.2.3.4\n",
])
def test_e2_ignores_version_section_and_oid_contexts(text):
    assert _e2(text) == []


@pytest.mark.parametrize("template", [
    # 除外の文脈に似ているが、IPアドレスとして検出するもの
    "<host>{v}</host>\n",
    "if (a > {v})\n",
    "per RFC 1918 the address {v} is\n",
    'parser.get_addr_spec("star@{v}@example.com")\n',
    "inspect {v}\n",
    "sections\n{v}\n",
    "conversion of {v}\n",
])
def test_e2_detects_near_but_outside_excluded_contexts(rng, template):
    value = fake_global_ipv4(rng)
    text = template.format(v=value)
    found = _e2(text)
    assert len(found) == 1


@pytest.mark.parametrize("prefix", ["server ", "conversion = ", "subversion: ", "CONVERSION "])
def test_e2_server_keyword_is_not_version_context(rng, prefix):
    # 「version」を語の一部に含むだけの語（conversion など）では、バージョン番号とみなさない
    value = fake_global_ipv4(rng)
    text = f"{prefix}{value}\n"
    assert len(_e2(text)) == 1


# --- 値がレポートに出ないこと（M1） -------------------------------------------

def test_rendered_findings_do_not_contain_generated_values(rng):
    names = [fake_username(rng) for _ in range(3)]
    ips = [fake_global_ipv4(rng), fake_private_ipv4(rng)]
    text = (
        f"C:\\Users\\{names[0]}\\repo\n"
        f"/home/{names[1]}/.ssh\n"
        f"/Users/{names[2]}/Desktop\n"
        f"host {ips[0]} {ips[1]}\n"
    )
    findings = [f for f in detect(text, "x.txt") if f.category.name.startswith("E")]
    assert len(findings) == 5
    rendered = "\n".join(repr(f) + str(f) for f in findings)
    paths = [f"C:\\Users\\{names[0]}", f"/home/{names[1]}", f"/Users/{names[2]}"]
    assert find_leaks({"findings": rendered}, names + paths + ips, partial_len=8) == []


def test_long_inputs_finish_quickly():
    import time
    texts = [
        "C:\\Users\\" + "a" * 200_000,
        "C:\\Users\\" + "a " * 100_000,
        "/home/" * 50_000,
        "1." * 100_000,
        "1.2.3.4 " * 30_000,
        "version " * 30_000 + "11.2.3.4",
    ]
    t0 = time.perf_counter()
    for text in texts:
        detect(text, "x.txt")
    assert time.perf_counter() - t0 < 5
