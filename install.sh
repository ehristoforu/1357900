#!/usr/bin/env bash
set -euo pipefail

REPO="${MIMIFY_REPO:-ehristoforu/1357900}"
VERSION="${MIMIFY_VERSION:-latest}"
INSTALL_DIR="${MIMIFY_INSTALL_DIR:-$HOME/.local/bin}"
FROM_SOURCE=0
UNINSTALL=0
MENU=1
TMP_DIR=""

fail() {
  printf '✖ Ошибка: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Установка mimify (Linux, macOS)

  curl -fsSL https://raw.githubusercontent.com/ehristoforu/1357900/main/install.sh | bash
  bash install.sh [--source] [--version vX.Y.Z] [--dir PATH] [--no-menu] [--uninstall]

Переменные: MIMIFY_REPO, MIMIFY_VERSION, MIMIFY_INSTALL_DIR, MIMIFY_SOURCE_DIR, MIMIFY_NO_MENU
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) FROM_SOURCE=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --no-menu) MENU=0; shift ;;
    --menu) MENU=1; shift ;;
    --version)
      [[ $# -ge 2 ]] || fail "--version требует значение"
      VERSION="$2"; shift 2 ;;
    --dir)
      [[ $# -ge 2 ]] || fail "--dir требует путь"
      INSTALL_DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) fail "неизвестный аргумент: $1" ;;
  esac
done

cleanup() {
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -r -- "$TMP_DIR" 2>/dev/null || true
  fi
}
trap cleanup EXIT

shell_name() {
  basename "${SHELL:-bash}"
}

rc_files() {
  local shell
  shell="$(shell_name)"
  case "$shell" in
    zsh)
      printf '%s\n' "$HOME/.zshrc" ;;
    bash)
      printf '%s\n' "$HOME/.bashrc"
      if [[ "$(uname -s)" == "Darwin" ]]; then
        printf '%s\n' "$HOME/.bash_profile"
      fi ;;
    fish)
      printf '%s\n' "$HOME/.config/fish/config.fish" ;;
    *)
      printf '%s\n' "$HOME/.profile" ;;
  esac
}

ensure_path() {
  local line
  for rc in $(rc_files); do
    mkdir -p "$(dirname "$rc")"
    if grep -Fq '# >>> mimify >>>' "$rc" 2>/dev/null; then
      continue
    fi
    if [[ "$rc" == *config.fish ]]; then
      line="fish_add_path \"$INSTALL_DIR\""
    else
      line="case \":\$PATH:\" in *\":$INSTALL_DIR:\"*) ;; *) export PATH=\"$INSTALL_DIR:\$PATH\" ;; esac"
    fi
    {
      printf '\n# >>> mimify >>>\n%s\n# <<< mimify <<<\n' "$line"
    } >> "$rc"
    printf 'PATH обновлён: %s\n' "$rc"
  done
  if [[ -d "$HOME/.config/fish" && "$(shell_name)" != "fish" ]]; then
    local fish_rc="$HOME/.config/fish/config.fish"
    if ! grep -Fq '# >>> mimify >>>' "$fish_rc" 2>/dev/null; then
      {
        printf '\n# >>> mimify >>>\nfish_add_path "%s"\n# <<< mimify <<<\n' "$INSTALL_DIR"
      } >> "$fish_rc"
    fi
  fi
}

remove_path() {
  local rc
  for rc in "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.profile" "$HOME/.config/fish/config.fish"; do
    [[ -f "$rc" ]] || continue
    grep -Fq '# >>> mimify >>>' "$rc" || continue
    sed '/^# >>> mimify >>>$/,/^# <<< mimify <<<$/d' "$rc" > "$rc.mimify.tmp"
    mv "$rc.mimify.tmp" "$rc"
  done
}

if [[ "$UNINSTALL" -eq 1 ]]; then
  if [[ -f "$INSTALL_DIR/mimify" ]]; then
    rm -f "$INSTALL_DIR/mimify"
    printf '✔ Удалён бинарник: %s\n' "$INSTALL_DIR/mimify"
  else
    printf 'Бинарник не найден: %s\n' "$INSTALL_DIR/mimify"
  fi
  rm -f "$INSTALL_DIR/LICENSE.mimify"
  remove_path
  printf 'Конфигурация сохранена: %s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/mimify"
  exit 0
fi

OS_NAME="$(uname -s)"
case "$OS_NAME" in
  Linux) PLATFORM="linux" ;;
  Darwin) PLATFORM="macos" ;;
  *) fail "неподдерживаемая ОС: $OS_NAME (поддерживаются Linux и macOS)" ;;
esac
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) fail "неподдерживаемая архитектура: $ARCH" ;;
esac

fetch() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url"
  else
    fail "нужен curl или wget"
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    return 1
  fi
}

binary=""
license_src=""
TMP_DIR="$(mktemp -d)"

if [[ "$FROM_SOURCE" -eq 1 ]]; then
  command -v cargo >/dev/null 2>&1 || fail "для --source нужен cargo"
  command -v git >/dev/null 2>&1 || fail "для --source нужен git"
  source_dir="${MIMIFY_SOURCE_DIR:-}"
  if [[ -z "$source_dir" && -f "$PWD/Cargo.toml" && -d "$PWD/clients/desktop" ]]; then
    source_dir="$PWD"
  fi
  if [[ -z "$source_dir" ]]; then
    source_dir="$TMP_DIR/src"
    if [[ "$VERSION" == "latest" ]]; then
      git clone --depth 1 "https://github.com/$REPO.git" "$source_dir"
    else
      git clone --depth 1 --branch "$VERSION" "https://github.com/$REPO.git" "$source_dir"
    fi
  fi
  printf 'Сборка mimify из исходников...\n'
  (cd "$source_dir" && cargo build --release -p mimify-cli)
  binary="$source_dir/target/release/mimify"
  [[ -f "$binary" ]] || fail "бинарник не найден после сборки: $binary"
  license_src="$source_dir/LICENSE"
else
  asset="mimify-${PLATFORM}-${ARCH}.tar.gz"
  if [[ "$VERSION" == "latest" ]]; then
    base_url="https://github.com/$REPO/releases/latest/download"
  else
    base_url="https://github.com/$REPO/releases/download/$VERSION"
  fi
  printf 'Загрузка %s...\n' "$asset"
  fetch "$base_url/$asset" "$TMP_DIR/$asset" || fail "не удалось скачать $asset (проверьте MIMIFY_REPO=$REPO и версию $VERSION)"
  if fetch "$base_url/SHA256SUMS" "$TMP_DIR/SHA256SUMS" 2>/dev/null; then
    expected="$(awk -v f="$asset" '{name=$2; sub(/^\.\//,"",name); if (name==f) {print $1; exit}}' "$TMP_DIR/SHA256SUMS")"
    if [[ -n "$expected" ]]; then
      actual="$(sha256_file "$TMP_DIR/$asset" || true)"
      if [[ -n "$actual" && "$actual" != "$expected" ]]; then
        fail "SHA256 не совпадает для $asset"
      fi
    fi
  fi
  mkdir -p "$TMP_DIR/extract"
  tar -xzf "$TMP_DIR/$asset" -C "$TMP_DIR/extract"
  binary="$(find "$TMP_DIR/extract" -type f -name mimify -print -quit)"
  [[ -n "$binary" && -f "$binary" ]] || fail "mimify не найден в архиве"
  license_src="$TMP_DIR/extract/LICENSE"
fi

mkdir -p "$INSTALL_DIR"
install -m 0755 "$binary" "$INSTALL_DIR/mimify"
if [[ -n "$license_src" && -f "$license_src" ]]; then
  install -m 0644 "$license_src" "$INSTALL_DIR/LICENSE.mimify"
fi
ensure_path

printf '\n✔ mimify установлен: %s\n' "$INSTALL_DIR/mimify"
printf '  Запуск меню: mimify\n'
printf '  Команды: mimify test · mimify tune · mimify service status · mimify run\n'
printf '  Конфиг: %s\n' "${XDG_CONFIG_HOME:-$HOME/.config}/mimify"
if ! command -v mimify >/dev/null 2>&1; then
  printf '  В текущем терминале: export PATH="%s:$PATH"\n' "$INSTALL_DIR"
fi
if [[ "$PLATFORM" == "linux" ]] && ! command -v nft >/dev/null 2>&1; then
  printf '  Packet-режим: установите nftables (например, sudo apt install nftables)\n'
fi

if [[ "$MENU" -eq 1 && -t 1 && -r /dev/tty && "${MIMIFY_NO_MENU:-0}" != "1" ]]; then
  "$INSTALL_DIR/mimify" </dev/tty || true
fi
