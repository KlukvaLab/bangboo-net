#!/bin/bash
# Локальный e2e Bangboo N.E.T.:
# 1) клон neqo + сборка neqo-server (референсный HTTP/3-сервер);
# 2) запуск neqo-server на 127.0.0.1:$PORT;
# 3) cargo test крейта (AcceptAll — успех; System — ожидаемая Tls-ошибка);
# 4) тест против публичного хоста (System, корни ОС через p11-kit).
#
# Требует собранный NSS (scripts/build-nss.sh). Рабочий каталог по умолчанию:
# ~/.cache/bangboo-net (переопределяется BANGBOO_NET_WORK).
set -euo pipefail

WORK="${BANGBOO_NET_WORK:-$HOME/.cache/bangboo-net}"
NSS_DIST="$WORK/nss-3.134/dist/Release/lib"
OSROOT="$WORK/nss-osroots-lib"
CRATE="$(cd "$(dirname "$0")/.." && pwd)"

export NSS_DIR="$WORK/nss-3.134/nss"
export NSS_PREBUILT=1
# ВАЖНО: до старта neqo-server — иначе он может подхватить системный NSS.
export LD_LIBRARY_PATH="$NSS_DIST${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# --- 1) neqo workspace + neqo-server ---
if [ ! -x "$WORK/neqo-src/target/release/neqo-server" ]; then
  git clone --depth 1 --branch v0.37.0 https://github.com/mozilla/neqo.git "$WORK/neqo-src"
  (cd "$WORK/neqo-src" && cargo build --release --bin neqo-server)
fi
SERVER="$WORK/neqo-src/target/release/neqo-server"

# --- 2) Сервер (без --qns-test: GET /N → N байт нулей) ---
PORT="${BANGBOO_TEST_SERVER_PORT:-4433}"
echo "[$(date +%T)] starting neqo-server on 127.0.0.1:$PORT"
"$SERVER" "127.0.0.1:$PORT" > "$WORK/server.log" 2>&1 &
SRVPID=$!
trap 'kill $SRVPID 2>/dev/null || true' EXIT
sleep 2

# --- 3) Тесты крейта ---
cd "$CRATE"
echo "[$(date +%T)] == e2e local tests (AcceptAll + System-reject) =="
BANGBOO_TEST_SERVER_PORT=$PORT cargo test --release --test e2e_local -- --ignored --nocapture --skip fetch_public_host 2>&1 | tail -25

# --- 4) Публичный хост: System с корнями ОС (p11-kit) ---
echo "[$(date +%T)] == public host test: System + OS roots (p11-kit) =="
LD_LIBRARY_PATH="$OSROOT:$NSS_DIST" cargo test --release --test e2e_local fetch_public_host -- --ignored --nocapture 2>&1 | tail -12

echo "[$(date +%T)] E2E_DONE"
