#!/usr/bin/env bash
# Mục kiểm chứng 10, cộng **một nửa** mục kiểm chứng 9.
#
# **Chia rõ từ 30/09/2026, vì hai script dễ bị đọc thành một.** File này chứng minh: proxy thấy
# traffic gõ từ trong container, đếm đúng 50 request thì ra 50, và hai luật chặn (host ngoài
# allowlist, Authorization không khớp danh tính). Cả bốn thứ đó **không** phụ thuộc topology mạng của
# container.
#
# Nó **không** chứng minh phần cách ly của mục 9, tức container không có đường ra ngoài nào khác proxy.
# Phần đó là `scripts/check_sandbox_isolation.py`, chạy bằng `make check-sandbox`, và nó dùng **chính**
# ba lớp mà `agent/runner.py` dùng nên nó không trôi khỏi đường sản phẩm. File này dựng proxy của
# riêng nó, nên nó không thể chứng minh chuyện đó.
#
# Mục 9 nửa ở đây: proxy phải thấy cả traffic của shell. Dựng một target giả trên host, chạy
# mitmdump với addon, rồi gõ curl từ trong container. Flow đó phải xuất hiện trong SQLite.
# Đây là phép thử phải qua trước khi tin bất kỳ con số request nào.
#
# Mục 10: gửi đúng 50 request thì phải đếm ra đúng 50.
#
# Kiểm luôn hai luật chặn: host ngoài allowlist, và Authorization không khớp danh tính.
#
# Cần: ảnh api-agent-sandbox:dev (`make sandbox`) và extra proxy (`uv pip install -e .[proxy]`).
set -uo pipefail

NONCE="nonce-$$-$(date +%s)"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV="$ROOT/.venv"
WORK="$(mktemp -d)"
PIDS=()

cleanup() {
  if [ "${#PIDS[@]}" -gt 0 ]; then
    kill "${PIDS[@]}" 2>/dev/null
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

HOST_IP="$(ip -4 -o addr show docker0 | awk '{print $4}' | cut -d/ -f1)"
[ -n "$HOST_IP" ] || { echo "khong tim thay dia chi docker0"; exit 1; }

# Cong ranh, khong dung cung. Ban dau dat `TARGET_PORT=5001` va `PROXY_PORT=18080`, ma 5001 dung la
# cong ban da va cua VAmPI theo `targets/vampi/README.md`. Nen `make check-proxy` **khong chay duoc**
# khi VAmPI dang len, va trieu chung la "target gia khong tra 200", tuc mot thong bao noi sai nguyen
# nhan. Do duoc ngay 30/09/2026 khi ca ba lab dang chay.
free_port() {
  "$VENV/bin/python" -c "
import socket
s = socket.socket(); s.bind(('$1', 0)); print(s.getsockname()[1]); s.close()"
}
TARGET_PORT="$(free_port "$HOST_IP")"
PROXY_PORT="$(free_port "$HOST_IP")"
DB="$WORK/evidence.sqlite"

echo "host=$HOST_IP target=$TARGET_PORT proxy=$PROXY_PORT"

# Target giả. `exec` để python thay thế subshell: không có nó thì kill chỉ giết subshell,
# python sống tiếp và giữ cổng, rồi lần chạy sau phục vụ một thư mục tạm đã bị xoá.
mkdir -p "$WORK/www"
echo '{"status":"ok"}' > "$WORK/www/health"
(cd "$WORK/www" && exec python3 -m http.server "$TARGET_PORT" --bind "$HOST_IP" >/dev/null 2>&1) &
PIDS+=("$!")

echo '{"Bearer tok-user": "user1"}' > "$WORK/identities.json"

API_AGENT_EVIDENCE_DB="$DB" \
API_AGENT_SERVERS="http://$HOST_IP:$TARGET_PORT" \
API_AGENT_IDENTITIES="$WORK/identities.json" \
API_AGENT_SOURCE_NONCE="$NONCE" \
PYTHONPATH="$ROOT" \
  "$VENV/bin/mitmdump" -q -s "$ROOT/proxy/addon.py" \
  --listen-host 0.0.0.0 --listen-port "$PROXY_PORT" >"$WORK/mitm.log" 2>&1 &
PIDS+=("$!")

# Cửa chặn thứ nhất: target giả phải sống. Cổng bị tiến trình khác giữ thì mọi con số
# sau đây vô nghĩa.
for _ in $(seq 1 20); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$HOST_IP:$TARGET_PORT/health")" = "200" ] && break
  sleep 0.5
done
if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$HOST_IP:$TARGET_PORT/health")" != "200" ]; then
  echo "HONG: target gia khong tra 200, co the cong $TARGET_PORT dang bi tien trinh khac giu"
  exit 1
fi

# Cửa chặn thứ hai: proxy phải nghe. Thiếu nó thì mọi bước sau hỏng vì lý do khác hẳn.
for _ in $(seq 1 20); do
  (exec 3<>/dev/tcp/"$HOST_IP"/"$PROXY_PORT") 2>/dev/null && { exec 3<&-; break; }
  sleep 0.5
done
if ! (exec 3<>/dev/tcp/"$HOST_IP"/"$PROXY_PORT") 2>/dev/null; then
  echo "HONG: mitmdump khong nghe tren cong $PROXY_PORT"
  cat "$WORK/mitm.log"
  exit 1
fi
exec 3<&- 2>/dev/null || true

# Container mot lan cho moi lenh. **Khong cung topology voi duong san pham**, va do la co y:
# `agent/runner.py` gan container vao mot mang docker `--internal` roi cho mitmdump nghe tren gateway
# cua mang do. Script nay dung mot proxy rieng nghe tren 0.0.0.0 cua docker0, nen container phai o
# bridge mac dinh moi toi duoc.
#
# Nhung no **khong duoc noi nguoc** duong san pham o nhung co khac. Them `--cap-drop=ALL` va
# `--read-only` tu 30/09/2026, vi bo chung di thi script nay chung minh mot container long hon thu
# thuc te chay, va do la kieu hong ma `docs/DIVERGENCE.md:614` da ghi mot lan: phep kiem xanh trong
# khi duong san pham ho.
run_in_sandbox() {
  docker run --rm \
    --cap-drop=ALL \
    --read-only --tmpfs /work:rw,size=64m -w /work \
    -e http_proxy="http://$HOST_IP:$PROXY_PORT" \
    -e https_proxy="http://$HOST_IP:$PROXY_PORT" \
    api-agent-sandbox:dev \
    sh -c "$1" 2>&1
}

FAILS=()

expect_code() {
  local ten="$1" mong_doi="$2" lenh="$3"
  local ma
  ma="$(run_in_sandbox "$lenh" | tail -1)"
  if [ "$ma" = "$mong_doi" ]; then
    echo "  QUA  $ten (ma $ma)"
  else
    echo "  HONG $ten (mong doi $mong_doi, nhan $ma)"
    FAILS+=("$ten")
  fi
}

CURL="curl -s -o /dev/null -w '%{http_code}\n'"

echo "--- kiem ma tra ve that su, khong chi doc cot blocked cua chinh proxy ---"
expect_code "1. curl hop le" 200 "$CURL http://$HOST_IP:$TARGET_PORT/health"
expect_code "2. Authorization dang quan ly" 200 "$CURL -H 'Authorization: Bearer tok-user' http://$HOST_IP:$TARGET_PORT/health"
expect_code "3. Authorization tu che bi chan" 403 "$CURL -H 'Authorization: Bearer tok-tu-che' http://$HOST_IP:$TARGET_PORT/health"
# Buoc 4 va 5 tung ky vong 403, va chung **da sai tu 29/09/2026 ma khong ai thay**. Pham vi hai bac
# vao o commit 33112bf, tuc SAU lan sua script cuoi (175c6c8), nen script giu ky vong cua ban mot bac.
# Ket qua: `make check-proxy` do suot, trong khi `docs/CONFORMANCE.md` vien dan chinh no lam phep kiem
# cua muc 9 va 10. Do duoc ngay 30/09/2026 khi chay lai lan dau sau do.
#
# Day la lan thu nam trong hai ngay mot phep kiem chong troi tu troi, va lan nay o dang te nhat: no
# khong xanh sai, no **khong duoc chay**.
expect_code "4. GET host cong khai duoc phep, bac tham khao" 200 "$CURL http://example.com/"
expect_code "5. HTTPS host cong khai duoc phep, CA cert phai hop le" 200 "$CURL https://example.com/"
expect_code "5b. POST toi host ngoai pham vi bi chan" 403 \
  "$CURL -X POST -d x http://example.com/"
# Luat them ngay 30/09/2026: bac tham khao chan **dich noi bo**, vi proxy chay tren host nen doc mot
# dia chi noi bo qua proxy la doc dich vu cua chinh may chu. Xem `proxy/policy._ly_do_noi_bo`.
expect_code "5c. GET toi dich noi bo bi chan" 403 "$CURL http://127.0.0.1:9/"

echo "--- 6. gui dung 50 request ---"
run_in_sandbox "for i in \$(seq 1 50); do curl -s -o /dev/null http://$HOST_IP:$TARGET_PORT/health; done; echo gui xong"

echo "--- 7. gui bang tools/http.py qua proxy ---"
API_AGENT_SOURCE_NONCE="$NONCE" PYTHONPATH="$ROOT" "$VENV/bin/python" - "$HOST_IP" "$PROXY_PORT" "$TARGET_PORT" "$WORK/tool_id" <<'PYEOF'
import sys

from tools.http import HttpClient
from tools.identity import ANONYMOUS, IdentityManager, identities_from_dict

host, proxy_port, target_port, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
ids = IdentityManager(
    identities_from_dict(
        {
            "login": {"path": "/users/v1/login", "token_path": ["auth_token"]},
            "identities": {"admin": {"username": "a", "password": "b"}},
        }
    ),
    sender=lambda *a, **k: None,  # type: ignore[arg-type,return-value]
)
import os

client = HttpClient(
    base_url=f"http://{host}:{target_port}",
    identities=ids,
    proxy=f"http://{host}:{proxy_port}",
    source_nonce=os.environ.get("API_AGENT_SOURCE_NONCE", ""),
)
reply = client.send("GET", "/health", as_identity=ANONYMOUS)
client.close()
print(reply.summary())
with open(out, "w") as f:
    f.write(f"{reply.request_id}")
PYEOF

sleep 2
echo "--- kho bang chung ---"
PYTHONPATH="$ROOT" "$VENV/bin/python" - "$DB" "$WORK/tool_id" "${FAILS[*]:-}" <<'PYEOF'
import sqlite3
import sys

from proxy.store import EvidenceStore

db, tool_id_file, fails_truoc = sys.argv[1], sys.argv[2], sys.argv[3]

conn = sqlite3.connect(db)
rows = conn.execute(
    "SELECT id, method, host, port, path, identity, source, blocked, block_reason"
    " FROM requests ORDER BY id"
).fetchall()
for r in rows[:5]:
    print(f"{r[0]:>3} {r[1]:6} {r[2]}:{r[3]:<6} {r[4]:8} {str(r[5]):10} {r[6]:6} chan={r[7]} {r[8][:34]}")
print(f"... va {max(0, len(rows) - 5)} dong nua")

fails = [f for f in fails_truoc.split() if f]


def check(ten: str, ok: bool, chi_tiet: str = "") -> None:
    print(("  QUA  " if ok else "  HONG ") + ten + (f"  ({chi_tiet})" if chi_tiet else ""))
    if not ok:
        fails.append(ten)


print()

# Muc 10 dung dung bo dem cua harness, khong dung SELECT rieng. Cai muc 10 doi kiem la
# duong bao cao, nen phai goi dung ham ma harness se goi.
with EvidenceStore.open(db) as store:
    tong_harness = store.count_requests()
    so_tool = store.count_requests(source="tool")
    so_shell = store.count_requests(source="shell")
    so_chan = store.count_blocked()

# Buoc 6 gui dung 50 request GET /health khong mang Authorization, tu tool khac nhau.
so_buoc_6 = conn.execute(
    "SELECT COUNT(*) FROM requests WHERE path = '/health' AND source = 'shell'"
    " AND blocked = 0 AND identity = 'anonymous'"
).fetchone()[0]

check("muc 10: bo dem harness khop so dong that", tong_harness == len(rows), f"{tong_harness} vs {len(rows)}")
check("muc 10: dem dung 50 request khuyet danh cua buoc 6", so_buoc_6 == 51, f"dem={so_buoc_6}, ky vong 1 (buoc 1) + 50")
check("muc 9: request cua shell trong container co trong SQLite", so_shell >= 51, f"shell={so_shell}")
# Ba truong hop bi chan: Authorization tu che (buoc 3), POST ra ngoai (5b), dich noi bo (5c).
check("chan dung 3 truong hop", so_chan == 3, f"blocked={so_chan}")

n_resp = conn.execute("SELECT COUNT(*) FROM responses").fetchone()[0]
check("moi request co response", n_resp == len(rows), f"resp={n_resp}/{len(rows)}")

check("buoc 7: dung mot request mang nguon tool", so_tool == 1, f"tool={so_tool}")
try:
    with open(tool_id_file) as f:
        tool_id = int(f.read().strip())
except (OSError, ValueError):
    tool_id = -1
tool_rows = [r for r in rows if r[6] == "tool"]
check(
    "buoc 7: request_id tool nhan duoc khop dong trong SQLite",
    bool(tool_rows) and tool_id == tool_rows[0][0],
    f"tool bao {tool_id}, SQLite co {tool_rows[0][0] if tool_rows else 'khong co'}",
)

print()
if fails:
    print("HONG: " + ", ".join(fails))
    sys.exit(1)
print("Tat ca deu qua.")
PYEOF
