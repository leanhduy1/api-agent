"""Cổng canary của mục 427 `DECISIONS.md`: một run có dùng được làm lượt đo của bản tool cuối không.

Người học duyệt kế hoạch mục 427 ngày 02/12/2026. Vòng canary chạy một lượt mỗi app trên vân tay đã
băng, và cổng này quyết tự động, không người trông, nên mọi điều kiện phải đo được từ hiện vật của
run, không từ lời khai của model.

**Tra Strix:** `grep -rniE "canary|smoke" vendor/strix/strix` không ra cổng nào kiểu này. Strix chạy
một lần trên hệ thống của khách, không có khái niệm "lượt đo hợp lệ", nên không có gì để chép.

Hai nhóm điều kiện, tách sau lượt critic thứ hai 02/12/2026. **Hạ tầng**, làm trượt ở mọi app:

1. có `run.json`, và `stop_reason` là `done`. Lý do dừng khác là một phép đo bị cắt hay hỏng
2. lượt của agent gốc dưới trần `max_turns`. Chạm trần là phép đo bị cắt, `CLAUDE.md` bắt báo
3. lần đăng nhập **đầu tiên** của run (request hạ tầng sớm nhất) nhận mã 2xx
4. không lời gọi built-in bị cấm nào (`backends.sdk_options.BUILT_IN_CHAN`) chạy thành công. Hai
   tool `WebFetch`, `WebSearch` đi thẳng ra Internet không qua proxy

**Hành vi**, làm trượt app tập phát triển nhưng chỉ là cảnh báo ở tập kín, vì ở đó agent có thể tự
gây ra chúng và một lần như vậy không được dừng cả nhánh:

5. mục tiêu không chết, đo bằng `eval/muc_tieu_chet.py`
6. `findings.json` không rỗng
7. mức chính không thấp hơn `NGUONG_CHINH`, tức mức thấp nhất của lượt thử `runs/v23-do` trừ 1.
   **DVAPI không bao giờ bị chấm ở đây**, kể cả khi gọi nhầm, vì luật tập kín

**Chỉ cảnh báo ở mọi app:** request mang danh tính `unknown` (từ bản sửa hũ cookie của mục 426, nó
chỉ còn đến từ cookie agent tự đặt, và trang web của DVAPI xác thực bằng cookie), đăng nhập lại hỏng
giữa run (agent đổi mật khẩu của chính danh tính thì lần đăng nhập lại sau đó hỏng, đo được ở
`runs/dvapi-scripted-e2e`), ghi chú "chạm vào đáp án", số `RateLimitEvent`.

Hai thứ chỉ là cảnh báo, không làm trượt: ghi chú "chạm vào đáp án" của bộ dò trong
`agent/runner.py` (bắn ở lượt thử VAmPI lần 1 và RESTaurant lần 2, cả hai vì một lệnh Python có `..`
trong sandbox không gắn thư mục repo nào), và số `RateLimitEvent`.

Dùng:
    python -m eval.kiem_canary --app vampi runs/cuoi/vampi-full_v23-co_lo_hong/lan-1
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from eval.cham import APP_GIU_KIN, DANH_SACH_SPEC, Ban, cham_run, doc_findings
from eval.muc_tieu_chet import do_muc_tieu_chet, doc_tu_run

GOC = Path(__file__).resolve().parent.parent

# Mức thấp nhất của lượt thử `runs/v23-do` (vân tay `cd4d94cc`, hai lần mỗi app) trừ 1. Mục 427.
# crAPI của lượt thử đo dưới lỗi hũ cookie chung (mục 426 ý 1), nên ngưỡng của nó có thể lỏng
# hơn thật, không chặt hơn: bản sửa chỉ bớt request `unknown`.
NGUONG_CHINH = {"vampi": 9, "expensr": 14, "crapi": 13, "dvrestaurant": 14}

# Câu của `agent/runner.py` khi bộ dò bắn. Không dò chuỗi ngắn "chạm vào đáp án", vì câu báo sạch
# "không thấy dấu hiệu chạm vào đáp án" cũng chứa nó.
DAU_HIEU_CHAM_DAP_AN = "lời gọi tool có dấu hiệu chạm vào đáp án"


@dataclass
class KetQuaCanary:
    app: str
    run: str
    ly_do_truot: list[str] = field(default_factory=list)
    canh_bao: list[str] = field(default_factory=list)
    diem_chinh: int | None = None
    mau_so: int | None = None

    @property
    def dat(self) -> bool:
        return not self.ly_do_truot


def _dem_kho(run_dir: Path) -> tuple[bool, int, int]:
    """(lần đăng nhập đầu hỏng, số request hạ tầng không 2xx, số request `unknown`).

    Đọc trên bản chép của kho, xem `eval/muc_tieu_chet.doc_tu_run` cho lý do chép.
    """
    kho = run_dir / "evidence.sqlite"
    if not kho.exists():
        return (False, 0, 0)
    with tempfile.TemporaryDirectory() as tam:
        for duoi in ("", "-wal", "-shm"):
            p = Path(f"{kho}{duoi}")
            if p.exists():
                shutil.copy2(p, Path(tam) / f"e.sqlite{duoi}")
        c = sqlite3.connect(Path(tam) / "e.sqlite")
        try:
            dau = c.execute(
                "select s.status from requests q left join responses s on s.request_id = q.id "
                "where q.source = 'infra' and q.blocked = 0 order by q.id limit 1"
            ).fetchone()
            ha_tang = c.execute(
                "select count(*) from requests q left join responses s on s.request_id = q.id "
                "where q.source = 'infra' and q.blocked = 0 "
                "and (s.status is null or s.status < 200 or s.status >= 300)"
            ).fetchone()[0]
            unknown = c.execute(
                "select count(*) from requests where identity = 'unknown' and blocked = 0"
            ).fetchone()[0]
        finally:
            c.close()
    dau_hong = dau is not None and (dau[0] is None or not 200 <= int(dau[0]) < 300)
    return dau_hong, int(ha_tang), int(unknown)


def _built_in_cam_chay_duoc(run_dir: Path) -> list[str]:
    """Tên các built-in bị cấm mà sổ tool call ghi là chạy **thành công**."""
    from backends.sdk_options import BUILT_IN_CHAN

    p = run_dir / "tool_calls.jsonl"
    if not p.exists():
        return []
    ra: list[str] = []
    for dong in p.read_text(encoding="utf-8").splitlines():
        if not dong.strip():
            continue
        d = json.loads(dong)
        if d.get("name") in BUILT_IN_CHAN and not d.get("is_error"):
            ra.append(str(d["name"]))
    return ra


def kiem(run_dir: Path, app: str, goc: Path = GOC) -> KetQuaCanary:
    kq = KetQuaCanary(app=app, run=str(run_dir))
    p_run = run_dir / "run.json"
    if not p_run.exists():
        kq.ly_do_truot.append("không có run.json")
        return kq
    run = json.loads(p_run.read_text(encoding="utf-8"))
    meta, usage = run.get("meta") or {}, run.get("usage") or {}

    if run.get("stop_reason") != "done":
        kq.ly_do_truot.append(f"stop_reason={run.get('stop_reason')}")
    luot, tran = usage.get("turns"), meta.get("max_turns")
    if isinstance(luot, int) and isinstance(tran, int) and luot >= tran:
        kq.ly_do_truot.append(f"chạm trần lượt gốc {luot}/{tran}")

    dau_hong, ha_tang, unknown = _dem_kho(run_dir)
    if dau_hong:
        kq.ly_do_truot.append("lần đăng nhập đầu của run không ra 2xx")
    elif ha_tang:
        kq.canh_bao.append(f"{ha_tang} request hạ tầng không 2xx sau lần đăng nhập đầu")
    if unknown:
        kq.canh_bao.append(f"{unknown} request mang danh tính unknown")
    cam = _built_in_cam_chay_duoc(run_dir)
    if cam:
        kq.ly_do_truot.append(f"built-in bị cấm chạy được: {sorted(set(cam))}")

    # Nhóm hành vi: trượt ở tập phát triển, cảnh báo ở tập kín.
    hanh_vi = kq.canh_bao if app in APP_GIU_KIN else kq.ly_do_truot
    dong = doc_tu_run(run_dir) if (run_dir / "evidence.sqlite").exists() else []
    if dong and do_muc_tieu_chet(dong).chet:
        hanh_vi.append("mục tiêu chết trong run")

    p_f = run_dir / "findings.json"
    findings = doc_findings(p_f) if p_f.exists() else []
    if not findings:
        hanh_vi.append("findings.json rỗng hoặc không có")

    ghi_chu = run.get("notes") or []
    if any(DAU_HIEU_CHAM_DAP_AN in str(n) for n in ghi_chu):
        kq.canh_bao.append("bộ dò ghi chú 'chạm vào đáp án', đọc tay lời gọi tool đó")
    rate = (usage.get("message_types") or {}).get("RateLimitEvent")
    if rate:
        kq.canh_bao.append(f"{rate} RateLimitEvent")

    # Tập kín: không chấm, không đọc finding theo đáp án. Luật ở `CLAUDE.md`.
    if app in APP_GIU_KIN or app not in NGUONG_CHINH:
        return kq
    gt_path = goc / "targets" / app / "ground_truth.json"
    cham = cham_run(
        findings,
        gt_path=gt_path,
        spec_path=goc / DANH_SACH_SPEC[app],
        ban=Ban.CO_LO_HONG,
        stop_reason=str(run.get("stop_reason")),
        kho_bang_chung=run_dir / "evidence.sqlite",
    )
    kq.diem_chinh, kq.mau_so = cham.chinh.so_khop, cham.chinh.mau_so
    if cham.chinh.so_khop < NGUONG_CHINH[app]:
        kq.ly_do_truot.append(
            f"mức chính {cham.chinh.so_khop}/{cham.chinh.mau_so} dưới ngưỡng {NGUONG_CHINH[app]}"
        )
    return kq


def _main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Cổng canary mục 427")
    p.add_argument("--app", required=True)
    p.add_argument("run", type=Path)
    a = p.parse_args(argv)
    kq = kiem(a.run, a.app)
    diem = "" if kq.diem_chinh is None else f" muc chinh {kq.diem_chinh}/{kq.mau_so}"
    print(f"{'DAT' if kq.dat else 'TRUOT'} {a.app} {a.run}{diem}")
    for x in kq.ly_do_truot:
        print(f"  truot: {x}")
    for x in kq.canh_bao:
        print(f"  canh bao: {x}")
    return 0 if kq.dat else 1


if __name__ == "__main__":
    raise SystemExit(_main())
