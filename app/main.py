"""hit-linux-ids エントリポイント。設定を読み込み、監視ループを回す"""
import os
import time

import yaml

import tlsfix

tlsfix.apply()

from auth_watch import AuthWatcher
from integrity import IntegrityWatcher
from notify import Notifier
from outbound_watch import OutboundWatcher
from package_watch import PackageWatcher
from procnet_watch import ProcNetWatcher
from secret_watch import SecretWatcher
from status_writer import report_status
from updater import UpdateChecker
from version import get_version
from web_watch import WebWatcher

# Docker運用では/app/config.yaml、ネイティブ運用(systemd/launchd)では
# /etc/sentinel/config.yamlを既定とする。Dockerfile/compose側は明示的に
# HITIDS_CONFIG_PATH=/app/config.yamlをセットして従来の挙動を維持する。
CONFIG_PATH = os.environ.get("HITIDS_CONFIG_PATH", "/etc/sentinel/config.yaml")


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main():
    config = load_config()
    central_config = config.get("central", {})
    notifier = Notifier(config.get("notify", {}), config.get("ai_triage", {}), central_config)
    notifier.alert("startup", f"hit-linux-ids v{get_version()} を起動しました", "info")

    watchers = []
    if config.get("auth_watch", {}).get("enabled", True):
        watchers.append(AuthWatcher(config["auth_watch"], notifier))
    if config.get("web_watch", {}).get("enabled", False) or os.environ.get("WEB_LOG_PATHS"):
        watchers.append(WebWatcher(config.get("web_watch", {}), notifier))
    if config.get("integrity_watch", {}).get("enabled", True):
        watchers.append(IntegrityWatcher(config["integrity_watch"], notifier))
    if config.get("procnet_watch", {}).get("enabled", True):
        watchers.append(ProcNetWatcher(config["procnet_watch"], notifier))
    if config.get("outbound_watch", {}).get("enabled", True):
        outbound_config = dict(config["outbound_watch"])
        # 自ホストが公開しているサービスへの「着信」を「外向き通信」と誤判定しないよう、
        # procnet_watchの既知リスニングポート一覧をそのまま継承する
        outbound_config["local_service_ports"] = config.get("procnet_watch", {}).get("known_listen_ports", [])
        watchers.append(OutboundWatcher(outbound_config, notifier))

    # 既存ホストの/etc/sentinel/config.yamlはインストーラーが上書きしないため、
    # セクションが無くても有効扱いにする（無効化したい場合だけ enabled: false を書く）
    if config.get("package_watch", {}).get("enabled", True):
        watchers.append(PackageWatcher(config.get("package_watch", {}), notifier, central_config))

    if config.get("secret_watch", {}).get("enabled", False) or os.environ.get("SECRET_WATCH_ROOTS"):
        watchers.append(SecretWatcher(config.get("secret_watch", {}), notifier))

    updater = UpdateChecker(config.get("updater", {}), notifier)

    interval = config.get("interval_seconds", 60)

    while True:
        for w in watchers:
            try:
                w.check()
            except Exception as e:  # 1つの監視の異常で全体を落とさない
                notifier.alert("main", f"{type(w).__name__} でエラー: {e}", "error")
        commands = report_status(central_config)
        if "secret_rescan" in commands:
            for w in watchers:
                if isinstance(w, SecretWatcher):
                    w.request_rescan()
                    try:
                        w.check()
                    except Exception as e:
                        notifier.alert("main", f"SecretWatcher の再走査でエラー: {e}", "error")
        updater.maybe_check()
        time.sleep(interval)


if __name__ == "__main__":
    main()
