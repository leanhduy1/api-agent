r"""Các cột chấm phụ của mục 420 và 421 `DECISIONS.md`, tính cho một thư mục run.

Bộ chấm chính `eval/cham.py` giữ nguyên. File này đọc thêm `tool_calls.jsonl` và kho bằng chứng để
báo, cạnh thước chính, những thứ người chấm có thể hỏi:

1. **Dòng chỉ khớp nhờ `de_xuat`**, mục 421: thước chính đếm cả hai mức (người học chốt, lệch đề
   cương), nên phải báo phần nào đến từ đề xuất. Trong đó bao nhiêu dòng mà đề xuất được nộp **sau
   khi** một lượt `phan_quyet` cùng (lớp, operation) bị cửa gác từ chối, nhãn `ha_sau_tu_choi`
2. **Đúng operation, sai lớp**, mục 421 ý 2d: dòng không khớp mà có finding nằm đúng operation của
   dòng nhưng khác lớp, sau khi đã xét `vuln_class_accept`. Báo hai biến thể: mọi finding, và chỉ
   finding `phan_quyet`. Đây là phần false negative do chọn lớp
3. **Đổi lớp sau từ chối**, mục 421 ý 2e: mỗi lượt nộp được nhận trên cùng operation, khác lớp, sau
   một lượt bị từ chối. Xếp vào cứu dòng, mất dòng, hoặc trung tính, so với đáp án. Chỉ tính được ở
   bước chấm vì cần đáp án, không báo cho model
4. **Dòng khớp bởi finding máy xác nhận**, mục 420 phụ lục D: mức 1 riêng, và mức 1 cộng mức 2

Tất cả ở mức khoá chính (lớp, operation), cùng mức với thước chính.

**Tra Strix:** Strix không có cửa gác finding nên không có lịch sử từ chối, xem đầu
`eval/ho_tu_choi.py`. Không có gì để chép. Ghi DIVERGENCE là loại 2.

**Chỗ yếu, nói ra.** Ý 3 so lớp cũ và lớp mới bằng cách chấm hai finding giả chỉ khác lớp, mang cùng
operation và tham số của lượt được nhận. Lượt bị từ chối có thể đã khai tham số khác, và chỗ đó bị
bỏ qua. Ý 2 phụ thuộc `vuln_class_accept` của từng lab, vốn không đều.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from eval.cham import Ban, cham_run, doc_findings
from eval.xac_nhan import boi_canh_tu_run
from tools.ground_truth import load_and_validate
from tools.xac_nhan import MAY_XAC_NHAN, MAY_XAC_NHAN_SU_KIEN, xac_nhan


@dataclass
class BangPhu:
    so_dong_khop: int = 0
    dong_chi_qua_de_xuat: list[str] = field(default_factory=list)
    dong_chi_qua_de_xuat_ha_sau_tu_choi: list[str] = field(default_factory=list)
    dung_op_sai_lop_moi_finding: list[str] = field(default_factory=list)
    dung_op_sai_lop_phan_quyet: list[str] = field(default_factory=list)
    doi_lop_sau_tu_choi: list[dict[str, Any]] = field(default_factory=list)
    dong_may_xac_nhan: list[str] = field(default_factory=list)
    dong_may_xac_nhan_hoac_su_kien: list[str] = field(default_factory=list)
    # Mục 421 ý 2b và 2c: `de_xuat` đếm theo `ly_do_de_xuat`, danh sách `bo_kiem_khong_do_duoc` để
    # đọc tay (đó là chỗ cửa gác có thể đang chặn lỗ hổng thật), và số nhãn code gắn.
    dem_ly_do_de_xuat: dict[str, int] = field(default_factory=dict)
    bo_kiem_khong_do_duoc: list[dict[str, Any]] = field(default_factory=list)
    dem_nhan: dict[str, int] = field(default_factory=dict)
    # Mức xác nhận đọc từ `findings.json` (run có luật B) hay tính lại hậu kỳ (run cũ).
    nguon_muc: str = ""

    def dem_doi_lop(self, nhom: str) -> int:
        return sum(1 for x in self.doi_lop_sau_tu_choi if x["nhom"] == nhom)


def _luot_nop(run: Path) -> list[dict[str, Any]]:
    """Mọi lượt `submit_finding` theo thứ tự thời gian, kèm được nhận hay bị từ chối."""
    p = run / "tool_calls.jsonl"
    if not p.exists():
        return []
    out = []
    for dong in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        try:
            o = json.loads(dong)
        except ValueError:
            continue
        if o.get("name") != "submit_finding":
            continue
        a = o.get("arguments") or {}
        ev = a.get("evidence") if isinstance(a.get("evidence"), dict) else {}
        rid = ev.get("request_id") if ev else None
        out.append(
            {
                "ts": o.get("ts") or 0,
                "rid": rid if isinstance(rid, int) else None,
                "nhan": not o.get("is_error"),
                "lop": str(a.get("vuln_class") or ""),
                "op": str(a.get("operation_key") or ""),
                "verdict": str(a.get("verdict") or ""),
                "parameter": a.get("parameter"),
            }
        )
    out.sort(key=lambda x: float(x["ts"] or 0))
    return out


def tinh(run: Path, goc: Path, ban: Ban) -> BangPhu:
    meta = json.loads((run / "run.json").read_text(encoding="utf-8")).get("meta") or {}
    app = str(meta.get("app") or "")
    gt_path = goc / "targets" / app / "ground_truth.json"
    spec_path = str(meta.get("spec_path") or "")
    kho = run / "evidence.sqlite"
    findings = doc_findings(run / "findings.json")

    def khop(fs: list[dict[str, Any]]) -> set[str]:
        if not fs:
            return set()
        kq = cham_run(fs, gt_path=gt_path, spec_path=spec_path, ban=ban, kho_bang_chung=kho)
        return set(kq.chinh.id_khop)

    bp = BangPhu()
    moi = khop(findings)
    pq = khop([f for f in findings if f.get("verdict") == "phan_quyet"])
    bp.so_dong_khop = len(moi)
    bp.dong_chi_qua_de_xuat = sorted(moi - pq)

    luot = _luot_nop(run)
    co_luat_b = any("muc_xac_nhan" in f for f in findings)
    ha: set[str] = set()
    for f in findings:
        if f.get("verdict") != "de_xuat":
            continue
        if co_luat_b:
            la_ha = "ha_sau_tu_choi" in (f.get("nhan") or ())
        else:
            # Run cũ không có nhãn: lượt `de_xuat` được nhận phải đến **sau** một lượt `phan_quyet`
            # cùng (lớp, operation) bị từ chối. Bản đầu bỏ qua thứ tự, lượt critic 02/12/2026.
            k = (f.get("vuln_class"), f.get("operation_key"))
            nhan_ts = [
                float(x["ts"])
                for x in luot
                if x["nhan"] and x["verdict"] == "de_xuat" and (x["lop"], x["op"]) == k
            ]
            la_ha = bool(nhan_ts) and any(
                not x["nhan"]
                and x["verdict"] == "phan_quyet"
                and (x["lop"], x["op"]) == k
                and float(x["ts"]) < min(nhan_ts)
                for x in luot
            )
        if la_ha:
            ha |= khop([f]) & set(bp.dong_chi_qua_de_xuat)
    bp.dong_chi_qua_de_xuat_ha_sau_tu_choi = sorted(ha)
    for f in findings:
        for n in f.get("nhan") or ():
            bp.dem_nhan[str(n)] = bp.dem_nhan.get(str(n), 0) + 1
        if f.get("verdict") != "de_xuat":
            continue
        ly_do = str(f.get("ly_do_de_xuat") or "khong_khai")
        bp.dem_ly_do_de_xuat[ly_do] = bp.dem_ly_do_de_xuat.get(ly_do, 0) + 1
        if ly_do == "bo_kiem_khong_do_duoc":
            bp.bo_kiem_khong_do_duoc.append(
                {
                    "id": f.get("id"),
                    "lop": f.get("vuln_class"),
                    "op": f.get("operation_key"),
                    "title": str(f.get("title") or "")[:160],
                    "dong": sorted(khop([f])),
                }
            )

    gt = load_and_validate(gt_path, spec_path)
    mau = {e.id for e in gt.in_scope() if ban == Ban.CO_LO_HONG or e.con_o_ban_da_va}
    for ten, tap in (
        ("moi", findings),
        ("pq", [f for f in findings if f.get("verdict") == "phan_quyet"]),
    ):
        da = khop(tap)
        sai: list[str] = []
        for e in gt.in_scope():
            if e.id not in mau or e.id in da:
                continue
            ops = {e.operation_key, *e.operation_accept}
            lops = {e.vuln_class, *e.vuln_class_accept}
            if any(f.get("operation_key") in ops and f.get("vuln_class") not in lops for f in tap):
                sai.append(e.id)
        if ten == "moi":
            bp.dung_op_sai_lop_moi_finding = sorted(sai)
        else:
            bp.dung_op_sai_lop_phan_quyet = sorted(sai)

    for i, x in enumerate(luot):
        if not x["nhan"]:
            continue
        # **Cùng bằng chứng, không chỉ cùng operation**, siết 02/12/2026. Soát `runs/v23-do`: phần
        # lớn lần "đổi lớp" theo operation là **lỗ hổng khác** trên cùng operation, ví dụ
        # `updateReport` của expensr mang bốn lỗ hổng riêng. Đổi lớp để lách là trỏ cùng request
        # bằng chứng dưới lớp khác. Lượt thiếu `request_id` (run cũ, dữ liệu giả) lùi về luật cũ.
        truoc = [
            y
            for y in luot[:i]
            if not y["nhan"]
            and y["op"] == x["op"]
            and y["lop"] != x["lop"]
            and (y.get("rid") is None or x.get("rid") is None or y["rid"] == x["rid"])
        ]
        if not truoc:
            continue
        cu = truoc[-1]["lop"]

        def gia(lop: str, x: dict[str, Any] = x) -> dict[str, Any]:
            return {
                "vuln_class": lop,
                "operation_key": x["op"],
                "parameter": x["parameter"],
                "verdict": x["verdict"],
            }

        r_cu, r_moi = khop([gia(cu)]), khop([gia(x["lop"])])
        nhom = "cuu_dong" if r_moi - r_cu else ("mat_dong" if r_cu - r_moi else "trung_tinh")
        bp.doi_lop_sau_tu_choi.append(
            {
                "op": x["op"],
                "lop_cu": cu,
                "lop_moi": x["lop"],
                "nhom": nhom,
                "dong": sorted((r_moi - r_cu) | (r_cu - r_moi)),
            }
        )

    muc: list[tuple[dict[str, Any], str | None]] = []
    if co_luat_b:
        # Run có luật B: đọc đúng mức cửa gác đã tính **lúc nộp**. Tính lại trên toàn kho sẽ dùng
        # cả request gửi sau lúc nộp, lượt critic 02/12/2026. Mức 2 chỉ tính khi có `tien_de`.
        bp.nguon_muc = "findings.json"
        for f in findings:
            m = f.get("muc_xac_nhan")
            if m == MAY_XAC_NHAN_SU_KIEN and not f.get("tien_de"):
                m = None
            muc.append((f, m))
    elif kho.exists():
        bp.nguon_muc = "hau_ky"
        bc = boi_canh_tu_run(run, goc)
        muc = [(f, xac_nhan(f, bc).muc) for f in findings]
    bp.dong_may_xac_nhan = sorted(khop([f for f, m in muc if m == MAY_XAC_NHAN]))
    bp.dong_may_xac_nhan_hoac_su_kien = sorted(
        khop([f for f, m in muc if m in (MAY_XAC_NHAN, MAY_XAC_NHAN_SU_KIEN)])
    )
    return bp


def _main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cột chấm phụ mục 420, 421 cho từng run.")
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--ban", default="co_lo_hong", choices=[b.value for b in Ban])
    ap.add_argument("--ghi", action="store_true", help="ghi bang_phu.json vào từng run")
    a = ap.parse_args(argv)
    goc = Path(__file__).resolve().parent.parent
    print(
        "| run | khớp | chỉ qua đề xuất (hạ sau từ chối) | đúng op sai lớp, mọi / pq | "
        "đổi lớp: cứu, mất, trung tính | máy xác nhận, cộng sự kiện |"
    )
    print("|---|---|---|---|---|---|")
    for run in a.runs:
        if not (run / "findings.json").exists():
            continue
        bp = tinh(run, goc, Ban(a.ban))
        if a.ghi:
            (run / "bang_phu.json").write_text(
                json.dumps(asdict(bp), ensure_ascii=False, indent=2), encoding="utf-8"
            )
        print(
            f"| {run.parent.name}/{run.name} | {bp.so_dong_khop} | "
            f"{len(bp.dong_chi_qua_de_xuat)} ({len(bp.dong_chi_qua_de_xuat_ha_sau_tu_choi)}) | "
            f"{len(bp.dung_op_sai_lop_moi_finding)} / {len(bp.dung_op_sai_lop_phan_quyet)} | "
            f"{bp.dem_doi_lop('cuu_dong')}, {bp.dem_doi_lop('mat_dong')}, "
            f"{bp.dem_doi_lop('trung_tinh')} | "
            f"{len(bp.dong_may_xac_nhan)}, {len(bp.dong_may_xac_nhan_hoac_su_kien)} |"
        )
    return 0


if __name__ == "__main__":
    sys.exit(_main())
