"""PyInstaller同梱のPythonはHTTPS用のCA証明書を持たず、macOSでは
CERTIFICATE_VERIFY_FAILEDになる（更新チェック等が失敗する）。macOSのシステム
キーチェーンの証明書（社内プロキシのCAも含む）をHTTPSの既定の検証に使うよう設定する。
Linuxや証明書が取れない場合は何もしない（従来どおりの動作）。"""
import os
import platform
import ssl
import subprocess

_KEYCHAINS = [
    "/Library/Keychains/System.keychain",
    "/System/Library/Keychains/SystemRootCertificates.keychain",
]


def apply():
    if platform.system() != "Darwin" or os.environ.get("SSL_CERT_FILE"):
        return
    try:
        pem = subprocess.run(
            ["/usr/bin/security", "find-certificate", "-a", "-p", *_KEYCHAINS],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout
        if "BEGIN CERTIFICATE" not in pem:
            return
        ctx = ssl.create_default_context(cadata=pem)
    except Exception as e:  # 取れなければ従来動作のまま。監視は止めない
        print(f"[tlsfix] システム証明書を読み込めませんでした: {e}", flush=True)
        return
    ssl._create_default_https_context = lambda *a, **k: ctx
