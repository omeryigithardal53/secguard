#!/usr/bin/env bash
set -e

INSTALL_DIR="$HOME/.secguard-cli"
BIN_DIR="$HOME/.local/bin"

echo "[1/3] SecGuard GitHub uzerinden indiriliyor..."
rm -rf "$INSTALL_DIR"
git clone --depth 1 https://github.com/omeryigithardal53/secguard.git "$INSTALL_DIR"

echo "[2/3] Bagimliliklar izole ortamda kuruluyor..."
python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/.venv/bin/pip" install --quiet "$INSTALL_DIR"

echo "[3/3] Komut sistem yoluna ekleniyor..."
mkdir -p "$BIN_DIR"
ln -sf "$INSTALL_DIR/.venv/bin/secguard" "$BIN_DIR/secguard"

if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "export PATH=\"\$HOME/.local/bin:\$PATH\"" >> "$HOME/.bashrc"
  [ -f "$HOME/.zshrc" ] && echo "export PATH=\"\$HOME/.local/bin:\$PATH\"" >> "$HOME/.zshrc"
fi

echo "Kurulum tamamlandi! Yeni terminalde dogrudan 'secguard --help' yazabilirsiniz."
