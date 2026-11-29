"""簡易ファイル整合性監視（AIDE風）。指定パス配下のハッシュを取り、変更/追加/削除を検知する"""
import fnmatch
import glob
import hashlib
import json
import os

import dpkg_verify
import paths


def _sha256(path, chunk_size=65536):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None


# どのホストでも常に対象外にするパターン。システムが自動で作り直すキャッシュで、パッケージの更新
# （共有ライブラリのインストール→ldconfig）のたびに必ず変わる。改ざんの検知対象にする意味がない。
# config.yamlに書くとインストーラーが上書きしない既存ホストへ反映されないため、コード側に持つ
# /etc/alternatives/* はupdate-alternativesが管理するリンクで、参照先コマンド(xz等)の
# パッケージ更新のたびにハッシュが変わる（unattended-upgrade直後の誤検知を実測確認済み）。
# /etc/cups/certs/* はcupsdが起動・ジョブごとに作り直すローカル認証用の一時トークン。
BUILTIN_EXCLUDE_PATTERNS = ("*/etc/ld.so.cache", "*/etc/alternatives/*", "*/etc/cups/certs/*")


class IntegrityWatcher:
    def __init__(self, config: dict, notifier):
        self.config = config
        self.notifier = notifier
        # watch_pathsはconfig.yaml上は実パス表記（例: /etc, /home/*/.ssh）で書き、
        # Docker運用時だけHITIDS_FS_PREFIX(通常/hostfs)を前置してホスト実体を見に行く。
        self.watch_paths = [paths.resolve_fs_path(p) for p in config.get("watch_paths", [])]
        # exclude_patterns/critical_patternsは先頭が*から始まるfnmatchパターンのため
        # プレフィックスの有無に関わらずマッチするので変換不要。
        self.exclude_patterns = list(config.get("exclude_patterns", [])) + list(BUILTIN_EXCLUDE_PATTERNS)
        # config.get(key, default)は空文字("" = 未設定の意図)でもキーが存在すれば
        # そのまま返しdefaultにフォールバックしないため、明示的にorで判定する
        # （notify.pyのlog_fileで踏んだのと同じ罠）。
        self.baseline_path = config.get("baseline_path") or os.path.join(
            paths.data_dir(), "integrity_baseline.json"
        )
        # ここに一致するパスは、新規作成・削除であっても（通常はwarning止まりのところ）
        # 即座にcriticalとして扱う。SSH公開鍵はroot以外の全ユーザー分を対象にしたいので
        # watch_paths側はglobパターン（例: /home/*/.ssh）にも対応させている
        self.critical_patterns = config.get("critical_patterns", ["*/.ssh/*"])

    def _is_excluded(self, path):
        return any(fnmatch.fnmatch(path, pat) for pat in self.exclude_patterns)

    def _is_critical_path(self, path):
        return any(fnmatch.fnmatch(path, pat) for pat in self.critical_patterns)

    def _scan(self):
        result = {}
        expanded_bases = []
        for pattern in self.watch_paths:
            if any(ch in pattern for ch in "*?["):
                expanded_bases.extend(glob.glob(pattern))
            else:
                expanded_bases.append(pattern)
        for base in expanded_bases:
            if not os.path.exists(base):
                continue
            if os.path.isfile(base):
                candidates = [base]
            else:
                candidates = []
                for root, _dirs, files in os.walk(base):
                    for name in files:
                        candidates.append(os.path.join(root, name))
            for path in candidates:
                if self._is_excluded(path):
                    continue
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                digest = _sha256(path)
                if digest is None:
                    continue
                result[path] = {"hash": digest, "size": st.st_size, "mtime": st.st_mtime}
        return result

    def _load_baseline(self):
        if os.path.exists(self.baseline_path):
            try:
                with open(self.baseline_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def _save_baseline(self, data):
        os.makedirs(os.path.dirname(self.baseline_path), exist_ok=True)
        with open(self.baseline_path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def check(self):
        current = self._scan()
        baseline = self._load_baseline()

        if baseline is None:
            self._save_baseline(current)
            self.notifier.alert(
                "integrity_watch",
                f"ベースラインを新規作成しました（監視対象ファイル数: {len(current)}）",
                "info",
            )
            return

        base_paths = set(baseline.keys())
        cur_paths = set(current.keys())

        added = sorted(cur_paths - base_paths)
        changed = [p for p in sorted(cur_paths & base_paths) if current[p]["hash"] != baseline[p]["hash"]]
        # 新規・変更のうち、dpkgの記録と内容が一致する（＝パッケージ更新による正規の書き換え）ものを
        # 先に洗い出す。SSH鍵まわり(critical_patterns)は対象外にして、必ず従来どおり通知する。
        package_verified = self._package_verified(
            [p for p in added + changed if not self._is_critical_path(p)]
        )

        for path in added:
            if self._is_critical_path(path):
                self.notifier.alert(
                    "integrity_watch",
                    f"SSH関連ファイルの新規作成を検知（不正な鍵の追加の可能性）: {path}",
                    "critical",
                )
            elif path in package_verified:
                self.notifier.alert(
                    "integrity_watch",
                    f"パッケージ更新に伴う新規ファイル（dpkg検証済み）: {path}",
                    "info",
                )
            else:
                self.notifier.alert("integrity_watch", f"新規ファイルを検知: {path}", "warning")

        for path in sorted(base_paths - cur_paths):
            if self._is_critical_path(path):
                self.notifier.alert(
                    "integrity_watch",
                    f"SSH関連ファイルの削除を検知: {path}",
                    "critical",
                )
            else:
                self.notifier.alert("integrity_watch", f"ファイルの削除を検知: {path}", "warning")

        for path in changed:
            if self._is_critical_path(path):
                self.notifier.alert(
                    "integrity_watch",
                    f"SSH公開鍵ファイルの変更を検知（不正な鍵の追加/改ざんの可能性）: {path}",
                    "critical",
                )
            elif path in package_verified:
                self.notifier.alert(
                    "integrity_watch",
                    f"パッケージ更新に伴う変更（dpkg検証済み・内容が配布物と一致）: {path}",
                    "info",
                )
            else:
                self.notifier.alert(
                    "integrity_watch",
                    f"ファイル改ざんの疑い（ハッシュ不一致）: {path}",
                    "critical",
                )

        self._save_baseline(current)

    def _package_verified(self, scanned_paths):
        """スキャンしたパス（Docker運用ではプレフィックス付き）のうち、dpkgの記録と内容が
        一致するものを、スキャン時と同じ表記で返す。判定に失敗しても従来の判定に倒す。"""
        if not scanned_paths:
            return set()
        try:
            real_to_scanned = {paths.strip_fs_prefix(p): p for p in scanned_paths}
            return {real_to_scanned[r] for r in dpkg_verify.verify(list(real_to_scanned))}
        except Exception:
            return set()
