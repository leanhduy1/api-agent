#!/usr/bin/env bash
# Bật hoặc tắt bộ thu SSRF, mục 420 `DECISIONS.md`.
#
#     scripts/bo_thu.sh len <mạng docker> [<mạng docker> ...]
#     scripts/bo_thu.sh xuong
#     BO_THU_TEN=<tên container> BO_THU_CONG=<cổng host> scripts/bo_thu.sh ...
#
# Bộ thu nằm TRONG mạng docker của lab, tên `bo-thu` trên mọi mạng được gắn, không trên host: mục
# 411 cho thấy firewall của host từng chặn container về gateway. Cổng đọc nhật ký chỉ mở trên
# 127.0.0.1 của host, nên container khác không đọc được qua host. Ảnh chạy là ảnh sandbox đã có,
# vì nó có sẵn python3 và repo không phải kéo thêm ảnh nào.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Tên container và cổng host đọc từ môi trường, để chạy nhiều run song song mỗi luồng một bộ thu, mục
# 432. Bí danh trong mạng lab luôn là `bo-thu`. Mặc định giữ nguyên như trước.
TEN="${BO_THU_TEN:-api-agent-bo-thu}"
ANH="${BO_THU_ANH:-api-agent-sandbox:dev}"
CONG="${BO_THU_CONG:-18089}"

case "${1:-}" in
  len)
    shift
    [ "$#" -ge 1 ] || { echo "can it nhat mot mang docker"; exit 2; }
    docker rm -f "$TEN" >/dev/null 2>&1 || true
    docker run -d --name "$TEN" --entrypoint python3 \
      -v "$ROOT/bo_thu/bo_thu.py:/bo_thu.py:ro" --tmpfs /nhat_ky \
      -p "127.0.0.1:$CONG:8080" --network "$1" --network-alias bo-thu \
      "$ANH" /bo_thu.py >/dev/null
    shift
    for mang in "$@"; do docker network connect --alias bo-thu "$mang" "$TEN"; done
    for _ in $(seq 1 30); do
      curl -fsS "http://127.0.0.1:$CONG/__nhat_ky?token=x" >/dev/null 2>&1 && { echo "bo thu len"; exit 0; }
      sleep 0.3
    done
    echo "bo thu khong len"; docker logs "$TEN" | tail -5; exit 1
    ;;
  xuong)
    docker rm -f "$TEN" >/dev/null 2>&1 || true
    echo "bo thu xuong"
    ;;
  *) echo "dung: $0 len <mang...> | xuong"; exit 2 ;;
esac
