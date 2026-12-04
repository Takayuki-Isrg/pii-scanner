"""config のテスト（FR-50〜54、FR-70〜72、Q3）。"""

import textwrap

import pytest

from pii_scanner.config import AllowEntry, Config, ConfigError, load_config
from pii_scanner.models import Category, DetectionSettings, ReadLimits


def _write(tmp_path, text):
    p = tmp_path / "pii-scanner.toml"
    p.write_text(textwrap.dedent(text), encoding="utf-8")
    return p


def _load(tmp_path, text):
    return load_config(_write(tmp_path, text))


def _entry_toml(**fields):
    lines = ["[[allowlist]]"]
    for k, v in fields.items():
        lines.append(f"{k} = {v}")
    return "\n".join(lines) + "\n"


# --- 初期値 ---------------------------------------------------------------


def test_none_returns_defaults():
    cfg = load_config(None)
    assert cfg == Config(ReadLimits(), DetectionSettings(), ())


def test_empty_file_returns_defaults(tmp_path):
    assert _load(tmp_path, "") == load_config(None)


def test_partial_sections_keep_other_defaults(tmp_path):
    cfg = _load(tmp_path, "[limits]\nmax_line_chars = 500\n")
    assert cfg.read_limits == ReadLimits(max_line_chars=500)
    assert cfg.detection == DetectionSettings()


# --- 正常な読み込み -------------------------------------------------------


def test_full_config(tmp_path):
    cfg = _load(
        tmp_path,
        """
        [limits]
        max_file_bytes = 1000
        max_line_chars = 200

        [detection]
        secret_min_length = 20
        secret_min_entropy = 4

        [[allowlist]]
        name = "author-contact"
        path = "LICENSE"
        category = "B1_EMAIL"

        [[allowlist]]
        name = "sample-key"
        path = "docs/example.md"
        rule_id = "R-A1-PRIVATE-KEY"

        [[allowlist]]
        name = "both"
        path = "src/a.py"
        category = "E2_IP_ADDRESS"
        rule_id = "R-E2-IPV4"
        """,
    )
    assert cfg.read_limits == ReadLimits(max_file_bytes=1000, max_line_chars=200)
    assert cfg.detection == DetectionSettings(secret_min_length=20, secret_min_entropy=4.0)
    assert isinstance(cfg.detection.secret_min_entropy, float)
    assert cfg.allowlist == (
        AllowEntry("author-contact", "LICENSE", Category.B1_EMAIL, None),
        AllowEntry("sample-key", "docs/example.md", None, "R-A1-PRIVATE-KEY"),
        AllowEntry("both", "src/a.py", Category.E2_IP_ADDRESS, "R-E2-IPV4"),
    )


def test_entropy_zero_is_allowed(tmp_path):
    cfg = _load(tmp_path, "[detection]\nsecret_min_entropy = 0.0\n")
    assert cfg.detection.secret_min_entropy == 0.0


def test_path_with_dots_inside_name_is_allowed(tmp_path):
    cfg = _load(tmp_path, _entry_toml(name='"a"', path='"dir/.env.example"', category='"B1_EMAIL"'))
    assert cfg.allowlist[0].path == "dir/.env.example"


def test_config_objects_are_frozen():
    cfg = load_config(None)
    with pytest.raises(AttributeError):
        cfg.allowlist = ()  # type: ignore[misc]


# --- 読み込みの失敗 -------------------------------------------------------


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.toml")


def test_directory_instead_of_file(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path)


def test_invalid_toml(tmp_path):
    with pytest.raises(ConfigError):
        _load(tmp_path, "[limits\nmax_file_bytes = 1\n")


def test_non_utf8_file(tmp_path):
    p = tmp_path / "c.toml"
    p.write_bytes(b'[[allowlist]]\nname = "\x82\xa0"\n')
    with pytest.raises(ConfigError):
        load_config(p)


# --- 未知のキー（値を書くキーはない。Q3） ---------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "unknown = 1\n",
        "[llm]\nenabled = true\n",
        "[limits]\nmax_bytes = 1\n",
        "[detection]\nentropy = 3.0\n",
        _entry_toml(name='"a"', path='"LICENSE"', category='"B1_EMAIL"', value='"x"'),
        _entry_toml(name='"a"', path='"LICENSE"', category='"B1_EMAIL"', pattern='"x"'),
        _entry_toml(name='"a"', path='"LICENSE"', category='"B1_EMAIL"', hash='"x"'),
    ],
)
def test_unknown_keys_are_rejected(tmp_path, text):
    with pytest.raises(ConfigError, match="未知のキー"):
        _load(tmp_path, text)


def test_error_message_does_not_contain_config_values(tmp_path):
    marker = "zz-marker-not-to-be-echoed"
    texts = [
        _entry_toml(name='"a"', path='"LICENSE"', category='"B1_EMAIL"', value=f'"{marker}"'),
        _entry_toml(name='"a"', path=f'"/{marker}"', category='"B1_EMAIL"'),
        _entry_toml(name='"a"', path='"LICENSE"', category=f'"{marker}"'),
        f'[limits]\nmax_file_bytes = "{marker}"\n',
    ]
    for text in texts:
        with pytest.raises(ConfigError) as exc:
            _load(tmp_path, text)
        assert marker not in str(exc.value)


# --- 型と範囲 -------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "limits = 1\n",
        "detection = [1]\n",
        'allowlist = "x"\n',
        "allowlist = [1]\n",
        '[limits]\nmax_file_bytes = "100"\n',
        "[limits]\nmax_file_bytes = 1.5\n",
        "[limits]\nmax_file_bytes = true\n",
        "[limits]\nmax_file_bytes = 0\n",
        "[limits]\nmax_line_chars = -1\n",
        "[detection]\nsecret_min_length = 0\n",
        "[detection]\nsecret_min_length = 16.0\n",
        '[detection]\nsecret_min_entropy = "3.5"\n',
        "[detection]\nsecret_min_entropy = false\n",
        "[detection]\nsecret_min_entropy = -0.1\n",
        "[detection]\nsecret_min_entropy = nan\n",
        "[detection]\nsecret_min_entropy = inf\n",
    ],
)
def test_wrong_types_and_ranges(tmp_path, text):
    with pytest.raises(ConfigError):
        _load(tmp_path, text)


# --- allowlist のエントリ -------------------------------------------------


@pytest.mark.parametrize(
    "fields",
    [
        dict(path='"LICENSE"', category='"B1_EMAIL"'),  # name がない
        dict(name='"a"', category='"B1_EMAIL"'),  # path がない
        dict(name='""', path='"LICENSE"', category='"B1_EMAIL"'),  # name が空
        dict(name='"  "', path='"LICENSE"', category='"B1_EMAIL"'),
        dict(name='"a"', path='""', category='"B1_EMAIL"'),  # path が空
        dict(name="1", path='"LICENSE"', category='"B1_EMAIL"'),  # name が文字列でない
        dict(name='"a"', path='["LICENSE"]', category='"B1_EMAIL"'),
        dict(name='"a"', path='"LICENSE"', category="1"),
        dict(name='"a"', path='"LICENSE"', rule_id="true"),
        dict(name='"a"', path='"LICENSE"', rule_id='""'),
        dict(name='"a"', path='"LICENSE"', category='""'),
    ],
)
def test_invalid_entry_fields(tmp_path, fields):
    with pytest.raises(ConfigError):
        _load(tmp_path, _entry_toml(**fields))


def test_entry_without_category_and_rule_id_is_rejected(tmp_path):
    with pytest.raises(ConfigError, match="category と rule_id"):
        _load(tmp_path, _entry_toml(name='"a"', path='"LICENSE"'))


@pytest.mark.parametrize("category", ['"B1_MAIL"', '"b1_email"', '"B4_NAME"', '"ALL"'])
def test_unknown_category_is_rejected(tmp_path, category):
    with pytest.raises(ConfigError, match="未知のカテゴリ"):
        _load(tmp_path, _entry_toml(name='"a"', path='"LICENSE"', category=category))


def test_duplicate_names_are_rejected(tmp_path):
    text = _entry_toml(name='"same"', path='"a.txt"', category='"B1_EMAIL"') + _entry_toml(
        name='"same"', path='"b.txt"', rule_id='"R-B1-EMAIL"'
    )
    with pytest.raises(ConfigError, match="重複"):
        _load(tmp_path, text)


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/LICENSE",
        "C:/x/LICENSE",
        "c:LICENSE",
        "\\\\\\\\server\\\\share\\\\a.txt",  # TOML のエスケープ後は \\server\share\a.txt
        "src\\\\a.py",
    ],
)
def test_absolute_or_backslash_paths_are_rejected(tmp_path, path):
    with pytest.raises(ConfigError):
        _load(tmp_path, _entry_toml(name='"a"', path=f'"{path}"', category='"B1_EMAIL"'))


@pytest.mark.parametrize("path", ["../LICENSE", "a/../b", "a/..", ".."])
def test_parent_references_are_rejected(tmp_path, path):
    with pytest.raises(ConfigError, match=r"\.\."):
        _load(tmp_path, _entry_toml(name='"a"', path=f'"{path}"', category='"B1_EMAIL"'))


@pytest.mark.parametrize("path", ["*", "*.py", "src/*", "**/a.py", "a?.py", "[ab].py", "{a,b}.py"])
def test_wildcards_are_rejected(tmp_path, path):
    with pytest.raises(ConfigError, match="ワイルドカード"):
        _load(tmp_path, _entry_toml(name='"a"', path=f'"{path}"', category='"B1_EMAIL"'))


@pytest.mark.parametrize("path", ["./LICENSE", "a//b", "src/", ".", " LICENSE", "LICENSE "])
def test_non_normalized_paths_are_rejected(tmp_path, path):
    with pytest.raises(ConfigError):
        _load(tmp_path, _entry_toml(name='"a"', path=f'"{path}"', category='"B1_EMAIL"'))
