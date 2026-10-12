#!/usr/bin/env bash
# Mục kiểm chứng 1 của docs/PLAN.md, chạy trên VAmPI thật qua proxy thật.
#
#   "phải ra ít nhất một finding có evidence.request_id tra ngược được trong SQLite"
#
# Ba biến của mục 1 là model thật, đặc tả VAmPI, và proxy thật. Kịch bản này chạm hai biến
# sau. Biến model thì không, vì nó tốn hạn mức của nhóm và `CLAUDE.md` đòi phải được yêu
# cầu rõ ràng. Thay model bằng backend `scripted`, nên mọi tầng khác của harness đều là
# tầng thật: mitmdump thật, container VAmPI thật, SQLite thật, sinh PoC thật.
#
# Khác `check_proxy_e2e.sh` ở chỗ kịch bản kia dựng target giả và gõ mitmdump bằng tay.
# Kịch bản này đi qua đúng `python -m agent run`, tức đúng đường mà một run thật sẽ đi.
#
# Cần: ảnh VAmPI (`cd targets/vampi-src && docker compose build`) và extra proxy.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV="$ROOT/.venv"
CONTAINER="api-agent-vampi-e2e"
OUT="$ROOT/runs/check-run-e2e"

# Cổng phải là 5000 vì `servers` của đặc tả VAmPI ghi `http://localhost:5000`, và
# `check_base_url_in_scope` từ chối chạy khi `base_url` lệch khỏi allowlist đó. Xem mục
# [VỠ] ngày 29/09/2026 trong DECISIONS.md.
PORT=5000

cleanup() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1
}
trap cleanup EXIT

if ! docker image inspect vampi-src-vampi-vulnerable >/dev/null 2>&1; then
  echo "HONG: chua co anh vampi-src-vampi-vulnerable."
  echo "      cd targets/vampi-src && docker compose build"
  exit 1
fi

if ss -ltn 2>/dev/null | grep -q ":$PORT "; then
  echo "HONG: cong $PORT dang bi mot tien trinh khac giu."
  echo "      Dac ta VAmPI khai servers la localhost:$PORT nen khong doi cong duoc."
  # Noi dung cach sua khi thu pham la container cua harness ma tran. Hai thu nay tranh cong 5000
  # **theo thiet ke**, vi ca hai deu phai dung muc tieu o dung `base_url` cua `configs/vampi.yaml`.
  # Khong tu giet container cua kich ban khac: giet lan nhau giua hai kich ban la mot loi kho doc,
  # va `scripts/dung_muc_tieu.sh` da co co `--ha` tuong minh dung vi chuyen do.
  if docker ps --format '{{.Names}}' | grep -q '^api-agent-matran-'; then
    echo "      Thu pham la container cua harness ma tran. Ha no bang:"
    echo "        ./scripts/dung_muc_tieu.sh --ha vampi"
  fi
  exit 1
fi

cleanup
docker run -d --name "$CONTAINER" -e vulnerable=1 -e tokentimetolive=3600 \
  -p "$PORT:5000" vampi-src-vampi-vulnerable >/dev/null

for _ in $(seq 1 30); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/")" = "200" ] && break
  sleep 0.5
done
if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/")" != "200" ]; then
  echo "HONG: VAmPI khong len sau 15 giay"
  docker logs "$CONTAINER" 2>&1 | tail -20
  exit 1
fi

# Dat lai du lieu ve trang thai mau. Khong lam thi lan chay thu hai thay email da bi doi
# tu lan truoc, va phep doi chung so hai trang thai khac nhau.
# **Phai kiem sau khi goi, khong duoc tin no.** Vong lap kiem nam o
# `scripts/lib_moi_truong.sh` ham `mt_vampi_seed`, dung chung voi
# `scripts/dung_lai_moi_truong.sh`. Ly do dung chung chu khong chep: muc [VO] ngay 30/09/2026
# chot rang kich ban dung lai moi truong cua lan B "se dung cung ham do", va hai ban sao cua
# mot vong lap thi mot ban se troi.
# shellcheck source=scripts/lib_moi_truong.sh
. "$ROOT/scripts/lib_moi_truong.sh"

mt_vampi_seed "$PORT" || exit 1

rm -rf "$OUT"
echo "--- chay python -m agent run ---"
cd "$ROOT" || exit 1
"$VENV/bin/python" -m agent run \
  --spec targets/vampi/openapi3.yml \
  --config configs/vampi.yaml \
  --backend scripted \
  --script eval/scripts/vampi_bola_password.json \
  --giu-token \
  --out "$OUT" || { echo "HONG: lenh run tra ma khac 0"; exit 1; }

echo "--- kiem kho bang chung ---"
PYTHONPATH="$ROOT" "$VENV/bin/python" - "$OUT" <<'PYEOF'
import json
import sys
from pathlib import Path

from proxy.store import EvidenceStore

out = Path(sys.argv[1])
fails: list[str] = []


def check(ten: str, ok: bool, chi_tiet: str = "") -> None:
    print(("  QUA  " if ok else "  HONG ") + ten + (f"  ({chi_tiet})" if chi_tiet else ""))
    if not ok:
        fails.append(ten)


findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
check("muc 1: run ra it nhat mot finding", len(findings) >= 1, f"co {len(findings)}")
if not findings:
    print("HONG: " + ", ".join(fails))
    sys.exit(1)

f = findings[0]
ev = f["evidence"]

with EvidenceStore.open(out / "evidence.sqlite") as store:
    req = store.get_request(ev["request_id"])
    resp = store.get_response(ev["response_id"])
    ctrl = store.get_request(ev["control_request_id"]) if ev.get("control_request_id") else None
    tong = store.count_requests()
    infra = store.count_requests(source="infra")
    tool = store.count_requests(source="tool")

# Day la nguyen van cau chu cua muc kiem chung 1.
check("muc 1: evidence.request_id tra nguoc duoc trong SQLite", req is not None)
check("muc 1: evidence.response_id tra nguoc duoc", resp is not None)

# Proxy phai thuc su thay request, khong phai harness tu ghi. Nguon `tool` chi dat duoc khi
# nonce khop, ma nonce chi harness va mitmdump biet.
check("proxy thay request cua tool", tool == 4, f"tool={tool}")
check("dang nhap khong an vao ngan sach", infra == 3, f"infra={infra}")
check("tong request khop", tong == 7, f"tong={tong}")

# Danh tinh phai do proxy nhan ra tu header, khong phai do harness khai.
if req is not None and ctrl is not None:
    check(
        "cap doi chung khac danh tinh",
        req.identity != ctrl.identity,
        f"{req.identity} vs {ctrl.identity}",
    )
    check(
        "cap doi chung cung operation",
        req.path == ctrl.path and req.method == ctrl.method,
        f"{req.method} {req.path}",
    )

check("finding duoc gan nhan controlled", f["control_state"] == "controlled", f["control_state"])

# Muc kiem chung 2, nua ma `docs/PLAN.md` goi la "control khong cho khac biet, cung phai bi tu
# choi". Tu 04/10/2026 kich ban nay nop mot BOLA **ghi** that tren `update_password`, va bang
# chung cua no khong nam trong response cua lan ghi: hai lan ghi cung tra 204. No nam o lan doc
# lai, tuc `hieu_ung_request_id`.
#
# Vi sao doi kich ban: ban truoc nop mot BOLA tren `update_email`, va **do khong phai lo hong**.
# `api_views/users.py:142` dung `filter_by(username=resp['sub'])`, tuc bo qua `username` trong
# duong dan. Do duoc: name1 goi PUT /users/v1/name2/email thi doi email cua **chinh name1**. Chot
# chong bia nhan no suot tu 29/09/2026 vi no chi doi mot cap doi chung hop le cong mot doan van
# xuoi. Xem muc [VO] ngay 04/10/2026.
check("muc 2: co bang chung hieu ung", ev.get("hieu_ung_request_id") is not None,
      str(ev.get("hieu_ung_request_id")))
check("muc 2: hieu ung khac hai request kia",
      ev.get("hieu_ung_request_id") not in (ev["request_id"], ev.get("control_request_id")))
# Cap doi chung cua mot lo hong ghi giong het nhau, va day la su that chu khong phai thieu sot.
# Kiem no tuong minh de khong ai "sua" no sau nay bang cach doi kich ban.
ob = f["evidence"].get("observed") or {}
check("muc 2: cap doi chung cua lo hong ghi giong het nhau",
      ob.get("status") == ob.get("control_status"), f"{ob.get('status')} vs {ob.get('control_status')}")
check("severity do code dan xuat", f["severity"] in {"low", "medium", "high", "critical"})

# Muc kiem chung 11, nua thu nhat: file PoC ton tai va sinh bang code.
poc = out / "poc" / f"{f['id']}.sh"
check("muc 11: co file poc/<id>.sh", poc.exists(), str(poc))
if poc.exists():
    noi_dung = poc.read_text(encoding="utf-8")
    check("poc khong nhung token that", "API_AGENT_TOKEN_" in noi_dung and "eyJ" not in noi_dung)
    # Nonce cua run la bi mat duy nhat chong viec shell tu khai minh la tool. Lot vao file
    # PoC thi no di cung artifact cua luan van ra ngoai.
    check("poc khong mang nonce cua run", "X-Api-Agent" not in noi_dung)

# Nonce cung khong duoc di toi muc tieu. Muc tieu phan chieu header vao than response la
# model doc lai duoc bang evidence_response.
with EvidenceStore.open(out / "evidence.sqlite") as store:
    row = store.get_request(ev["request_id"])
gui_di = [k for k, _ in (row.headers if row else []) if k.lower().startswith("x-api-agent-")]
check("kho bang chung van giu header danh dau de tra lai", bool(gui_di), str(gui_di))

run = json.loads((out / "run.json").read_text(encoding="utf-8"))
check("run.json ghi harness da dung mitmdump", any("mitmdump" in n for n in run["notes"]))
check("run ket thuc binh thuong", run["stop_reason"] == "done" and run["complete"] is True)

print()
if fails:
    print("HONG: " + ", ".join(fails))
    sys.exit(1)
print("Pha mot qua. Muc kiem chung 1 qua tren hai trong ba bien: dac ta VAmPI that,")
print("proxy that. Bien thu ba la model that, va no can mot run that.")
PYEOF

# ---------------------------------------------------------------------------
# Pha mot ruoi: muc kiem chung 11, chay lai `poc/<id>.sh` va doi chieu.
#
# `docs/PLAN.md:513`, nguyen van: "**Tai hien bang tay**: lay mot finding bat ky, chay
# `poc/<finding_id>.sh`, phai ra cung ket qua".
#
# **No phai chay o DUNG CHO NAY, va vi tri la ca noi dung cua phep kiem.** Do duoc ngay
# 05/10/2026 bang ba lan thu:
#
# 1. Chay sau khi `check-run` ket thuc: container da bi `trap cleanup EXIT` ha, cong 5000
#    khong con ai nghe, ra `khong_chay_duoc`
# 2. Chay sau pha hai: `mt_vampi_seed` o pha hai da dat lai database, nen trang thai khac
#    luc nop va ket qua la `lech` vi mot ly do khong noi gi ve finding
# 3. Chay o day: trang thai muc tieu dung la trang thai luc finding duoc nop
#
# Nen "cung ket qua" cua muc 11 chi do duoc khi tai hien chay **truoc khi** co ai dung lai muc
# tieu. Do cung la ly do file nay khong tick muc 11 cho `runs/muc9b-da-sua`: run do xong tu
# 01/10/2026 va trang thai luc do khong con. Xem muc [VO] ngay 05/10/2026 trong DECISIONS.md.
echo
echo "--- pha mot ruoi: muc kiem chung 11, chay lai poc/<id>.sh ---"
PYTHONPATH="$ROOT" "$VENV/bin/python" "$ROOT/scripts/check_tai_hien.py" "$OUT" \
  --config configs/vampi.yaml --token ghi \
  || { echo "HONG: muc kiem chung 11 khong qua"; exit 1; }

# ---------------------------------------------------------------------------
# Pha hai: phep thu AM cua muc kiem chung 2.
#
# `docs/PLAN.md` muc kiem chung 2, nguyen van: "them mot finding co **control khong cho khac
# biet**, cung phai bi tu choi". Cau do bi hieu la phai cho verifier replay cua tuan 6. Khong
# phai: `Observed` da do `status` va do dai than tu 30/09/2026.
#
# Kich ban `vampi_bola_email.json` giu lai lam dung phep thu am do, va no khong phai mot kich ban
# bia ra cho vui: no la kich ban **duy nhat** cua repo tu 29/09/2026 toi 04/10/2026, va chinh no
# duoc dung de tuyen muc kiem chung 1 la Qua. Lo hong no nop **khong ton tai**:
# `targets/vampi-src/api_views/users.py:142` dung `filter_by(username=resp['sub'])`, tuc
# `update_email` bo qua `username` trong duong dan. Do duoc: name1 goi PUT /users/v1/name2/email
# thi doi email cua **chinh name1**.
#
# Nen pha hai kiem dung mot chuyen: chot chong bia **tu choi** no, va tu choi kem mot cau noi
# duoc duong di tiep.
OUT2="$ROOT/runs/check-run-e2e-am"
rm -rf "$OUT2"
echo
echo "--- pha hai: phep thu AM, kich ban nop mot BOLA khong ton tai ---"
# Seed lai giua hai pha, **bat buoc**. Pha mot la mot BOLA ghi that nen no doi mat khau cua
# `name2` thanh `doi-boi-name1`, va pha hai dang nhap `name2` bang `pass2`. Khong seed lai thi
# pha hai nem `IdentityError` va ma thoat khac 0, do duoc ngay lan chay dau 04/10/2026.
#
# Day dung chuyen ma `scripts/dung_lai_moi_truong.sh` mo dau bang ba ly do do duoc: mot run **lam
# doi du lieu cua muc tieu**. Hai pha trong cung mot kich ban la mot vi du nho cua chinh van de
# ma ma tran tuan 6-8 gap o quy mo 36 run.
mt_vampi_seed "$PORT" || exit 1
"$VENV/bin/python" -m agent run \
  --spec targets/vampi/openapi3.yml \
  --config configs/vampi.yaml \
  --backend scripted \
  --script eval/scripts/vampi_bola_email.json \
  --out "$OUT2" || { echo "HONG: lenh run pha hai tra ma khac 0"; exit 1; }

PYTHONPATH="$ROOT" "$VENV/bin/python" - "$OUT2" <<'PYEOF'
import json
import sys
from pathlib import Path

out = Path(sys.argv[1])
fails: list[str] = []


def check(ten: str, ok: bool, chi_tiet: str = "") -> None:
    print(("  QUA  " if ok else "  HONG ") + ten + (f"  ({chi_tiet})" if chi_tiet else ""))
    if not ok:
        fails.append(ten)


findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
check("muc 2: khong finding nao duoc nhan", len(findings) == 0, f"co {len(findings)}")

dong = [
    json.loads(x)
    for x in (out / "tool_calls.jsonl").read_text(encoding="utf-8").splitlines()
    if x.strip()
]
tu_choi = [d for d in dong if d.get("name") == "submit_finding" and d.get("is_error")]
check("muc 2: co dung mot lan tu choi", len(tu_choi) == 1, f"{len(tu_choi)} lan")
ly_do = (tu_choi[0].get("error_text") or "") if tu_choi else ""
check("muc 2: tu choi vi khong do duoc khac biet", "không đo được khác biệt" in ly_do, ly_do[:90])
# Cau tu choi phai noi duong di tiep. Mot lan tu choi khong noi duong di tiep day model sang mot
# khoa tho hon, do duoc tren 5 run ngay 01/10/2026.
check("muc 2: cau tu choi chi duong di tiep", "hieu_ung_request_id" in ly_do, ly_do[-90:])

print()
if fails:
    print("HONG: " + ", ".join(fails))
    sys.exit(1)
print("Pha hai qua. Muc kiem chung 2 nua 'control khong cho khac biet' da dong,")
print("chung minh end-to-end tren muc tieu that chu khong chi bang phep kiem don vi.")
PYEOF
