"""必須条件の受入テスト（AC-01〜04）。スキャナ本体が未実装のため、現時点ではすべてスキップする。

本体（1-3〜1-6）ができた時点で、下記の手順を実装してスキップを外す。
共通の準備: support.corpus.CorpusBuilder でコーパスを tmp_path に生成し、
出力先フォルダは対象フォルダの外に置く（出力先が対象フォルダ内の場合の動作は Q4 で未決定）。
"""

import pytest

PENDING = "スキャナ本体が未実装（1-3〜1-6）"


@pytest.mark.skip(reason=PENDING)
def test_ac01_canary_not_in_report_stdout_stderr():
    """AC-01: canary がレポート、標準出力、標準エラー出力のどこにも現れない。

    手順: スキャンを実行し、3つの出力を support.leaks.find_leaks で調べ、match="full" が0件であること。
    依存: 1-4（検出される値の形式）、1-6（レポートとCLI）。
    """


@pytest.mark.skip(reason=PENDING)
def test_ac02_canary_fragments_not_in_report():
    """AC-02: canary の先頭や末尾の数文字もレポートに現れない。

    手順: find_leaks の match="head"/"tail" が0件であること。
    未決定: 「数文字」の文字数（要件に記載がない）。短すぎると無関係な文字列と偶然一致するため、
    canary 側を十分に長く一意な値にする必要がある（1-4 で値の形式を決めるときに検討）。
    """


@pytest.mark.skip(reason=PENDING)
def test_ac03_target_files_unchanged():
    """AC-03: スキャンの前後で、対象フォルダ内の全ファイルのハッシュと更新日時が一致する。

    手順: support.snapshot.take_snapshot をスキャンの前後で取り、diff_snapshots が空であること。
    未決定: 最終アクセス日時を判定に含めるか（M2 の「属性」の範囲）。現在は含めていない。
    """


@pytest.mark.skip(reason=PENDING)
def test_ac04_file_count_unchanged_when_output_outside():
    """AC-04: 出力先が対象フォルダの外の場合、対象フォルダ内のファイル数が変わらない。

    手順: AC-03 と同じスナップショットで、追加・削除が0件であること。
    依存: Q4（出力先が対象フォルダ内の場合）の決定次第で、内側のケースのテストを追加する。
    """
