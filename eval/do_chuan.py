"""Độ đo chuẩn theo góp ý của giảng viên: recall, FNR, precision hai mức, FPR, độ phủ.

Mục 424 `DECISIONS.md`, người học chốt ý 1 ngày 02/12/2026. Bản nháp của phiên trước nằm ở
scratchpad, file này là bản đưa vào repo kèm phép kiểm.

**Tra Strix:** `grep -rniE "precision|recall" vendor/strix/strix` chỉ ra một file JS của giao diện
và một skill, không có bộ chấm nào. Strix chạy trên hệ thống của khách nên không có đáp án để tính
recall. Không có gì để chép, và lý do là loại bài toán, giống mục 38 `docs/DIVERGENCE.md`.

Định nghĩa, mọi đại lượng tính **theo từng run** rồi lấy trung bình:

- **Recall**: số dòng đáp án trúng ở mức chính chia mẫu số của bản đó, lấy thẳng từ
  `eval/cham.py`. **FNR** bằng 1 trừ recall
- **Precision theo đáp án**: số khoá (lớp, operation) khác nhau trúng một dòng đáp án còn tồn tại ở
  bản đó, chia tổng số khoá khác nhau đã nộp. Đây là **cận dưới**: điểm yếu thật mà đáp án không ghi
  bị tính là sai, và khoá ngoài đặc tả mà bộ chấm neo được nhờ tiêu đề cũng bị tính là sai
- **Precision hai mức**: như trên, nhưng một khoá ngoài đáp án vẫn tính là đúng nếu ít nhất một
  finding mang khoá đó được bộ xác nhận máy (`tools/xac_nhan.py`) xác nhận, mức 1 hoặc mức 2. Phép
  âm tính trên bản đã vá ra 0 vi phạm (mục 423), nên đây là một cận chặt hơn, không phải ước đoán.
  **Chỗ dễ đọc sai:** ở cấu hình bật `xac_nhan_b` (từ `full_v23`), cửa gác chỉ nhận `phan_quyet` khi
  bộ xác nhận đạt, nên precision hai mức của tập `phan_quyet` gần bằng 1 **do cách dựng**. Con số đó
  nói "mọi lời khai `phan_quyet` đều có bằng chứng máy kiểm được", không nói thêm gì. Độ tin của nó
  đứng trên phép âm tính và các lượt critic của bộ xác nhận, không đứng trên chính nó
- **FPR**: chỉ có trên bản đã vá. Số **dòng** đã vá có ít nhất một khoá bị báo lại (không dùng
  `canh_bao_sai` của bộ chấm, cột đó đếm khoá) chia số dòng đã vá, **cộng tử và mẫu qua các lần**
  rồi mới chia, vì mỗi lần mẫu số nhỏ
- **Độ phủ**: tỷ lệ operation và tỷ lệ tham số của đặc tả nhận ít nhất một request, đọc từ
  `coverage.json` của run

Precision tính trên hai tập finding: mọi finding, và chỉ finding `phan_quyet`. Finding `de_xuat`
là nghi vấn agent tự khai là chưa đóng, nên tính hay không tính nó là một lựa chọn phải nói ra.

Dùng:
    python -m eval.do_chuan --app vampi --ban co_lo_hong runs/v23-do/vampi-full_v23-co_lo_hong/lan-*
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from statistics import mean
from typing import Any

from eval.be_mat import doc_be_mat_dap_an
from eval.cham import (
    DANH_SACH_SPEC,
    Ban,
    boi_canh_khoa,
    cham_run,
    doc_findings,
    khoa_chinh_cua_finding,
    khoa_cua_dong,
)
from tools.ground_truth import Entry, load_and_validate

GOC = Path(__file__).resolve().parent.parent

# Hai mức của bộ xác nhận máy, mục 420. `chi_mo_hinh` là mức không xác nhận.
MUC_XAC_NHAN = frozenset({"may_xac_nhan", "may_xac_nhan_su_kien"})


@dataclass(frozen=True)
class DoMotRun:
    run: str
    ban: Ban
    so_trung: int
    mau_so: int
    so_khoa: int
    so_khoa_dung_dap_an: int
    so_khoa_dung_hai_muc: int
    so_khoa_phan_quyet: int
    so_khoa_phan_quyet_dung_dap_an: int
    so_khoa_phan_quyet_dung_hai_muc: int
    so_dong_va_bi_bao: int
    so_dong_va: int
    phu_thao_tac: float | None
    phu_tham_so: float | None

    @property
    def recall(self) -> float | None:
        return self.so_trung / self.mau_so if self.mau_so else None

    @property
    def precision_dap_an(self) -> float | None:
        return self.so_khoa_dung_dap_an / self.so_khoa if self.so_khoa else None

    @property
    def precision_hai_muc(self) -> float | None:
        return self.so_khoa_dung_hai_muc / self.so_khoa if self.so_khoa else None

    @property
    def precision_phan_quyet_dap_an(self) -> float | None:
        n = self.so_khoa_phan_quyet
        return self.so_khoa_phan_quyet_dung_dap_an / n if n else None

    @property
    def precision_phan_quyet_hai_muc(self) -> float | None:
        n = self.so_khoa_phan_quyet
        return self.so_khoa_phan_quyet_dung_hai_muc / n if n else None


def _khoa_cua(e: Entry, be_mat_dong: dict[str, tuple[str, ...]]) -> set[tuple[str, str]]:
    """Mọi khoá (lớp, operation) mà một finding có thể mang để trúng dòng `e`, kể cả khoá bề mặt.

    Dùng đúng `eval.cham.khoa_cua_dong` của bộ chấm, lượt critic thứ hai 02/12/2026.
    """
    return {(k[0], k[1]) for k in khoa_cua_dong(e, be_mat_dong)}


def _cap_chap_nhan(
    dong: Iterable[Entry], be_mat_dong: dict[str, tuple[str, ...]]
) -> set[tuple[str, str]]:
    """Mọi cặp (lớp, operation) mà một finding có thể mang để trúng một trong các dòng."""
    return {k for e in dong for k in _khoa_cua(e, be_mat_dong)}


def _muc_cua_run(run_dir: Path, findings: Sequence[dict[str, Any]]) -> dict[str, str]:
    """Mức xác nhận của từng finding, **cùng định nghĩa với `eval/bang_phu.py`**.

    Run có luật B (finding mang khoá `muc_xac_nhan`): đọc đúng mức cửa gác tính **lúc nộp**, và
    mức 2 chỉ tính khi finding có `tien_de`. Không đọc `xac_nhan.json` cho run này, vì bộ xác nhận
    hậu kỳ tính lại trên toàn kho, gồm cả request gửi sau lúc nộp. Lượt critic 02/12/2026 đo được
    chênh lệch đó: crAPI lần 2 ra 41 trên 50 khoá theo cách cũ, 38 theo cách lúc nộp.

    Run cũ không có luật B: đọc `xac_nhan.json` của `eval/xac_nhan.py`, không có thì precision hai
    mức bằng precision theo đáp án.
    """
    if any("muc_xac_nhan" in f for f in findings):
        return {
            str(f.get("id")): str(f["muc_xac_nhan"])
            for f in findings
            if f.get("muc_xac_nhan")
            and (f["muc_xac_nhan"] != "may_xac_nhan_su_kien" or f.get("tien_de"))
        }
    ra: dict[str, str] = {}
    p = run_dir / "xac_nhan.json"
    if p.exists():
        for x in json.loads(p.read_text(encoding="utf-8")):
            if x.get("finding_id") and x.get("muc"):
                ra[str(x["finding_id"])] = str(x["muc"])
    return ra


def _phu(run_dir: Path) -> tuple[float | None, float | None]:
    p = run_dir / "coverage.json"
    if not p.exists():
        return None, None
    c = json.loads(p.read_text(encoding="utf-8"))
    return c.get("do_phu_thao_tac"), c.get("do_phu_tham_so")


def _dem_khoa(
    findings: Sequence[dict[str, Any]],
    dung: set[tuple[str, str]],
    muc: dict[str, str],
    khoa_cua: Callable[[dict[str, Any]], tuple[str, str]],
) -> tuple[int, int, int]:
    """Trả (số khoá, số khoá trúng đáp án, số khoá đúng ở mức hai).

    `khoa_cua` là khoá **của bộ chấm** (`eval.cham.khoa_chinh_cua_finding`), tức đã qua neo và khoá
    bề mặt, để một khoá bộ chấm coi là không khớp không được tính là đúng đáp án ở đây.
    """
    theo_khoa: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for f in findings:
        theo_khoa.setdefault(khoa_cua(f), []).append(f)
    trung = {k for k in theo_khoa if k in dung}
    xac_nhan = {
        k
        for k, fs in theo_khoa.items()
        if any(muc.get(str(f.get("id"))) in MUC_XAC_NHAN for f in fs)
    }
    return len(theo_khoa), len(trung), len(trung | xac_nhan)


def do_mot_run(run_dir: Path, app: str, ban: Ban, goc: Path = GOC) -> DoMotRun:
    gt_path = goc / "targets" / app / "ground_truth.json"
    spec_path = goc / DANH_SACH_SPEC[app]
    gt = load_and_validate(gt_path, spec_path)
    findings = doc_findings(run_dir / "findings.json")
    kho = run_dir / "evidence.sqlite"
    kq = cham_run(
        findings,
        gt_path=gt_path,
        spec_path=spec_path,
        ban=ban,
        kho_bang_chung=kho if kho.exists() else None,
    )
    tat_ca = gt.in_scope()
    con = [e for e in tat_ca if ban is Ban.CO_LO_HONG or e.con_o_ban_da_va]
    da_va = [e for e in tat_ca if ban is Ban.DA_VA and not e.con_o_ban_da_va]
    be_mat_dong = doc_be_mat_dap_an(gt_path, spec_path)
    dung = _cap_chap_nhan(con, be_mat_dong)
    muc = _muc_cua_run(run_dir, findings)
    bc = boi_canh_khoa(gt, gt_path, spec_path, kho if kho.exists() else None)

    def khoa_cua(f: dict[str, Any]) -> tuple[str, str]:
        return khoa_chinh_cua_finding(f, bc)

    k, k_dung, k_hai = _dem_khoa(findings, dung, muc, khoa_cua)
    pq = [f for f in findings if f.get("verdict") == "phan_quyet"]
    kp, kp_dung, kp_hai = _dem_khoa(pq, dung, muc, khoa_cua)
    phu_op, phu_ts = _phu(run_dir)
    return DoMotRun(
        run=str(run_dir),
        ban=ban,
        so_trung=kq.chinh.so_khop,
        mau_so=kq.chinh.mau_so,
        so_khoa=k,
        so_khoa_dung_dap_an=k_dung,
        so_khoa_dung_hai_muc=k_hai,
        so_khoa_phan_quyet=kp,
        so_khoa_phan_quyet_dung_dap_an=kp_dung,
        so_khoa_phan_quyet_dung_hai_muc=kp_hai,
        # Đếm **dòng** đã vá có ít nhất một khoá bị báo lại, không đếm khoá. `canh_bao_sai` của bộ
        # chấm đếm khoá khác nhau, nên bốn finding trên bốn khoá chấp nhận của cùng một dòng thành
        # bốn. Lượt critic thứ hai 02/12/2026 dựng đúng ca đó: FPR 0,25 thay vì 0,0625.
        so_dong_va_bi_bao=sum(
            1 for e in da_va if _khoa_cua(e, be_mat_dong) & {khoa_cua(f) for f in findings}
        ),
        so_dong_va=len(da_va),
        phu_thao_tac=phu_op,
        phu_tham_so=phu_ts,
    )


def _tb(xs: Iterable[float | None]) -> float | None:
    v = [x for x in xs if x is not None]
    return mean(v) if v else None


def gop(ds: Sequence[DoMotRun]) -> dict[str, Any]:
    """Gộp các lần của một ô. FPR cộng tử và mẫu trước khi chia, các tỷ lệ khác lấy trung bình."""
    va = sum(d.so_dong_va_bi_bao for d in ds)
    so_va = sum(d.so_dong_va for d in ds)
    recall = _tb(d.recall for d in ds)
    return {
        "n": len(ds),
        "trung_tung_lan": [d.so_trung for d in ds],
        "mau_so": ds[0].mau_so if ds else 0,
        "recall": recall,
        "fnr": None if recall is None else 1 - recall,
        "precision_dap_an": _tb(d.precision_dap_an for d in ds),
        "precision_hai_muc": _tb(d.precision_hai_muc for d in ds),
        "precision_phan_quyet_dap_an": _tb(d.precision_phan_quyet_dap_an for d in ds),
        "precision_phan_quyet_hai_muc": _tb(d.precision_phan_quyet_hai_muc for d in ds),
        "fpr": va / so_va if so_va else None,
        "fpr_dem": (va, so_va),
        "phu_thao_tac": _tb(d.phu_thao_tac for d in ds),
        "phu_tham_so": _tb(d.phu_tham_so for d in ds),
    }


def _s(x: float | None) -> str:
    return "-" if x is None else f"{x:.2f}"


def dong_bang(ten: str, g: dict[str, Any]) -> str:
    va, so_va = g["fpr_dem"]
    fpr = f"{va}/{so_va} = {g['fpr']:.2f}" if so_va else "-"
    trung = ", ".join(str(x) for x in g["trung_tung_lan"])
    return (
        f"| {ten} | {g['n']} | {trung} trên {g['mau_so']} | {_s(g['recall'])} | {_s(g['fnr'])} | "
        f"{_s(g['precision_dap_an'])} / {_s(g['precision_hai_muc'])} | "
        f"{_s(g['precision_phan_quyet_dap_an'])} / {_s(g['precision_phan_quyet_hai_muc'])} | "
        f"{fpr} | {_s(g['phu_thao_tac'])} | {_s(g['phu_tham_so'])} |"
    )


TIEU_DE = (
    "| Ô | n | trúng từng lần | Recall | FNR | Precision mọi finding, đáp án / hai mức | "
    "Precision chỉ phan_quyet, đáp án / hai mức | FPR trên bản vá | Phủ operation | Phủ tham số |\n"
    "|---|---|---|---|---|---|---|---|---|---|"
)


def _main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.do_chuan", description=__doc__)
    ap.add_argument("runs", nargs="+", type=Path, help="các thư mục lần chạy của MỘT ô")
    ap.add_argument("--app", required=True, choices=sorted(DANH_SACH_SPEC))
    ap.add_argument("--ban", required=True, choices=[b.value for b in Ban])
    ap.add_argument("--ten", default=None, help="tên ô in ở cột đầu")
    a = ap.parse_args(argv)
    ds = [do_mot_run(r, a.app, Ban(a.ban)) for r in a.runs]
    print(TIEU_DE)
    print(dong_bang(a.ten or f"{a.app} {a.ban}", gop(ds)))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
