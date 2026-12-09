#!/bin/bash
# Обратный туннель: эта среда подключается наружу к VPS оператора.
# sshd на этой машине НЕ нужен — только исходящий SSH-клиент.
set -u

VPS_HOST="2.26.172.22"
VPS_PORT="22"
TUNNEL_USER="tunnel"
KEY="$HOME/.ssh/tunnel_key"

echo "=== [1/5] ключ ==="
if [ ! -f "$KEY" ]; then
    ssh-keygen -t ed25519 -N "" -f "$KEY" -C "tunnel@fabrika" >/dev/null 2>&1 \
        && echo "создан: $KEY" || { echo "FAIL: ssh-keygen"; exit 1; }
else
    echo "уже есть: $KEY"
fi
echo "--- публичный ключ (передать оператору) ---"
cat "$KEY.pub"

echo
echo "=== [2/5] исходящий доступ ==="
if timeout 10 bash -c "cat < /dev/null > /dev/tcp/$VPS_HOST/$VPS_PORT" 2>/dev/null; then
    echo "OK: $VPS_HOST:$VPS_PORT доступен"
else
    echo "FAIL: исходящий $VPS_HOST:$VPS_PORT закрыт"
    echo "проверьте отдельно:"
    echo "  curl -sv --max-time 10 telnet://$VPS_HOST:$VPS_PORT"
    echo "  nc -vz -w 5 $VPS_HOST $VPS_PORT"
    echo "Если закрыт — сообщите оператору, сделаем канал через 443."
    exit 2
fi

echo
echo "=== [3/5] отпечаток сервера оператора ==="
ssh-keyscan -T 10 -p "$VPS_PORT" "$VPS_HOST" 2>/dev/null | head -3 \
    || echo "WARN: keyscan не вернул ключи"

echo
echo "=== [4/5] проверка входа ==="
echo "если ключ ещё не добавлен на стороне оператора — шаг 4 пропустите"
ssh -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
    -i "$KEY" -p "$VPS_PORT" "$TUNNEL_USER@$VPS_HOST" "echo OK: вход работает" 2>&1 | tail -3

echo
echo "=== [5/5] поднять туннель (в фоне) ==="
cat <<'EOF'
После подтверждения шага 4 выполните:

  ssh -N -R 2222:localhost:22 -i ~/.ssh/tunnel_key -p 22 tunnel@2.26.172.22

Команду держать запущенной. При успехе оператор заходит к вам через
свою сторону. Здесь sshd не нужен: туннель лишь пробрасывает порт,
а исполнение команд идёт по SSH-клиенту наружу.
EOF
