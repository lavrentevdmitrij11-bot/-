#!/usr/bin/env bash
# Демонстрация без интернета: поднимаем TLS-сервер, «макет ТСПУ» и показываем,
# что детектор верно определяет слой, а desync реально обходит SNI-фильтр.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"

TLS_PORT=18443
DPI_PORT=19443
PROXY_PORT=18899
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT

python3 -m neurofree.tools.tlsserver --listen 127.0.0.1 --port "$TLS_PORT" --sni chatgpt.com --body 40000 &
PIDS+=($!)
sleep 1
python3 -m neurofree.tools.mockdpi --mode sni --upstream-host 127.0.0.1 --upstream-port "$TLS_PORT" --quiet \
  --listen-port "$DPI_PORT" &
PIDS+=($!)
sleep 1

echo "=============================================================="
echo "1) Детектор слоёв: сравнение «без обхода» и «с обходом»"
echo "=============================================================="
python3 -m neurofree doctor --host chatgpt.com --connect-override "127.0.0.1:$DPI_PORT" --insecure || true

echo "=============================================================="
echo "2) Автоподбор стратегии (probe) по макету DPI"
echo "=============================================================="
python3 -m neurofree probe --host chatgpt.com --port "$DPI_PORT" \
  --connect-override "127.0.0.1:$DPI_PORT" --insecure --attempts 1 \
  --strategy direct --strategy split1 --strategy sni1 --strategy sni2 --strategy sni-mid || true

echo "=============================================================="
echo "3) Локальный прокси: curl через neurofree"
echo "=============================================================="
python3 -m neurofree run --listen "127.0.0.1:$PROXY_PORT" --strategy sni1 --verbose \
  --connect-override "127.0.0.1:$DPI_PORT" --ignore-config &
PROXY_PID=$!
PIDS+=($PROXY_PID)
sleep 1

echo -n "с обходом (sni1): "
curl -sk -x "http://127.0.0.1:$PROXY_PORT" "https://chatgpt.com/" --max-time 10 \
  -o /dev/null -w 'HTTP %{http_code}, получено %{size_download} байт\n' || true

kill "$PROXY_PID" 2>/dev/null || true
sleep 0.5

python3 -m neurofree run --listen "127.0.0.1:$PROXY_PORT" --strategy direct \
  --connect-override "127.0.0.1:$DPI_PORT" --ignore-config &
PROXY_PID=$!
PIDS+=($PROXY_PID)
sleep 1
echo -n "без обхода (direct): "
curl -sk -x "http://127.0.0.1:$PROXY_PORT" "https://chatgpt.com/" --max-time 6 \
  -o /dev/null -w 'HTTP %{http_code}\n' 2>/dev/null || echo "обрыв соединения (это и ожидалось)"
