#!/usr/bin/env bash
# SENTINEL エージェント アップデーター（macOS/launchd）
#
# 設定(config.yaml/env)は触らずに、バイナリだけを最新のGitHub Releaseへ差し替えて再起動する。
#   sudo /opt/sentinel/update-macos.sh              最新版へ更新
#   sudo /opt/sentinel/update-macos.sh --version v0.1.15
#   sudo /opt/sentinel/update-macos.sh --enable-auto  あわせて自動更新(6時間ごと)をconfig.yamlに有効化
#   --no-open  更新後にフルディスクアクセスの設定画面とFinderを開かない
# 初回は: curl -fsSL https://raw.githubusercontent.com/hit1023/sentinel/main/update-macos.sh | sudo bash
set -euo pipefail

REPO="hit1023/sentinel"
BIN="/opt/sentinel/sentinel-agent"
CONFIG="/etc/sentinel/config.yaml"
LABEL="com.hit1023.sentinel-agent"
VERSION="latest"
ENABLE_AUTO=false
OPEN_FDA=true

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --enable-auto) ENABLE_AUTO=true; shift ;;
    --no-open) OPEN_FDA=false; shift ;;
    *) echo "不明な引数: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "sudoで実行してください。" >&2; exit 1; }
[ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] || { echo "macOS(arm64)専用です。" >&2; exit 1; }

if [ "$VERSION" = "latest" ]; then
  API="https://api.github.com/repos/${REPO}/releases/latest"
else
  API="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
fi
ASSET="sentinel-agent-macos-arm64.tar.gz"
JSON="$(curl -fsSL -H 'User-Agent: sentinel-updater' "$API")"
TAG="$(printf '%s' "$JSON" | python3 -c 'import sys,json;print(json.load(sys.stdin)["tag_name"])')"
url_of() { printf '%s' "$JSON" | python3 -c 'import sys,json;n=sys.argv[1];print(next(a["browser_download_url"] for a in json.load(sys.stdin)["assets"] if a["name"]==n))' "$1"; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
curl -fsSL "$(url_of "$ASSET")" -o "$TMP/$ASSET"
curl -fsSL "$(url_of "$ASSET.sha256")" -o "$TMP/$ASSET.sha256"
EXPECTED="$(awk '{print $1}' "$TMP/$ASSET.sha256")"
ACTUAL="$(shasum -a 256 "$TMP/$ASSET" | awk '{print $1}')"
[ "$EXPECTED" = "$ACTUAL" ] || { echo "❌ SHA256不一致（期待 $EXPECTED / 実際 ${ACTUAL}）" >&2; exit 1; }
tar -xzf "$TMP/$ASSET" -C "$TMP" sentinel-agent

# 同一パス・同一inodeのまま中身だけ置き換える（フルディスクアクセスの許可がパスに紐づくため、
# 別ファイルへのmvより維持されやすい）。失敗時に備え旧バイナリは退避しておく。
cp -p "$BIN" "$BIN.prev" 2>/dev/null || true
cat "$TMP/sentinel-agent" > "$BIN"
chmod 755 "$BIN"
xattr -d com.apple.quarantine "$BIN" 2>/dev/null || true

if [ "$ENABLE_AUTO" = true ] && ! grep -q '^updater:' "$CONFIG"; then
  printf '\nupdater:\n  enabled: true\n  check_interval_seconds: 21600\n  auto_apply: true\n  github_repo: "%s"\n' "$REPO" >> "$CONFIG"
  echo "✅ 自動更新を有効化しました（${CONFIG}）"
fi

launchctl kickstart -k "system/${LABEL}"
echo "✅ ${TAG} に更新して再起動しました。ログ: tail -f /var/log/sentinel/agent.log"
echo "   フルディスクアクセスが外れた場合は、設定画面の「+」か一覧へ /opt/sentinel/sentinel-agent をドラッグして付け直してください。"
if [ "$OPEN_FDA" = true ] && [ -n "${SUDO_USER:-}" ]; then
  # /optは隠しフォルダなのでFinderで選択状態にし、フルディスクアクセスの設定画面も開く（ログインユーザーとして）
  sudo -u "$SUDO_USER" open -R "$BIN" 2>/dev/null || true
  sudo -u "$SUDO_USER" open "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles" 2>/dev/null || true
fi
