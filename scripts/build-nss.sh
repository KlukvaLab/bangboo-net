#!/bin/bash
# Сборка NSS 3.134 с libpkix и ckbi — обязателен для верификации сертификатов
# в Bangboo N.E.T. (nss-rs 0.16 требует NSS >= 3.134; в его дефолтной сборке
# libpkix/ckbi выключены, поэтому собираем сами).
#
# Результат:
#   $WORK/nss-3.134/dist/Release/lib  — библиотеки NSS (для NSS_DIR/NSS_PREBUILT);
#   $WORK/nss-osroots-lib              — каталог, где libnssckbi.so указывает
#                                         на p11-kit-trust.so (корни ОС).
#
# Каталог по умолчанию: ~/.cache/bangboo-net (переопределяется BANGBOO_NSS_WORK).
set -euo pipefail

WORK="${BANGBOO_NSS_WORK:-$HOME/.cache/bangboo-net}"
mkdir -p "$WORK"
cd "$WORK"

URL="https://ftp.mozilla.org/pub/security/nss/releases/NSS_3_134_RTM/src/nss-3.134-with-nspr-4.41.tar.gz"
SHA="d37c4871ec83d72f5b98450458d09eb57e068a0b148a7f7cf5f6fa928af9664f"

if [ ! -d nss-3.134/nss ]; then
  if [ ! -f nss.tar.gz ]; then
    echo "[$(date +%T)] downloading $URL"
    curl --fail -L -o nss.tar.gz "$URL"
  fi
  echo "$SHA  nss.tar.gz" | sha256sum -c -
  echo "[$(date +%T)] extracting"
  tar xzf nss.tar.gz
fi

# gyp нужен для сборки NSS: pip install gyp-next
if ! command -v gyp >/dev/null 2>&1; then
  echo "ОШИБКА: не найден gyp. Установите: pip install gyp-next" >&2
  exit 1
fi
export GYP="$(command -v gyp)"

cd "$WORK/nss-3.134/nss"
echo "[$(date +%T)] building NSS (libpkix+ckbi enabled, opt, -j$(nproc))"
bash ./build.sh -Ddisable_tests=1 -Ddisable_dbm=1 -Ddisable_fips=1 --opt --static -j "$(nproc)" 2>&1 | tail -5
echo "[$(date +%T)] NSS build OK: $WORK/nss-3.134/dist/Release/lib"

# Каталог для линковки с ОС-корнями (p11-kit вместо ckbi)
OSROOT="$WORK/nss-osroots-lib"
mkdir -p "$OSROOT"
for f in "$WORK"/nss-3.134/dist/Release/lib/*.so*; do
  ln -sf "$f" "$OSROOT/"
done
rm -f "$OSROOT/libnssckbi.so" "$OSROOT"/libnssckbi.so.*
# Allow an explicit path, otherwise search common multiarch locations.
P11KIT="${BANGBOO_P11KIT_MODULE:-}"
if [ -z "$P11KIT" ]; then
  for candidate in \
    /usr/lib/*/pkcs11/p11-kit-trust.so \
    /lib/*/pkcs11/p11-kit-trust.so \
    /usr/lib/pkcs11/p11-kit-trust.so \
    /lib/pkcs11/p11-kit-trust.so; do
    if [ -e "$candidate" ]; then
      P11KIT="$candidate"
      break
    fi
  done
fi
if [ -n "$P11KIT" ] && [ -e "$P11KIT" ]; then
  ln -sf "$P11KIT" "$OSROOT/libnssckbi.so"
  echo "[$(date +%T)] OS-roots dir: $OSROOT (libnssckbi -> p11-kit-trust.so)"
else
  echo "[$(date +%T)] p11-kit-trust не найден — OS-roots каталог не настроен (будут корни Mozilla)"
  echo "Можно задать путь через BANGBOO_P11KIT_MODULE=/path/to/p11-kit-trust.so"
fi
echo "NSS_BUILD_OK"
