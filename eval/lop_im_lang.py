r"""Cặp **(run, dòng đáp án)** mà lớp của dòng có skill nạp nhưng run nộp 0 finding lớp ấy.

**Vì sao module này tồn tại, 12/11/2026.** Mục 358 `DECISIONS.md` đo được tín hiệu mạnh nhất của
đồ án, Fisher một phía **p = 2,18e-15**, và điều kiện thứ tư của `agent/cua_chot.py` dựng trên nó.
Nhưng con số ấy chỉ tồn tại dưới dạng **một bảng trong văn bản**: phép tính làm bằng tay trong một
scratchpad đã mất khi phiên khởi động lại. Không công cụ nào trong repo tính lại được nó, nên nó
không tra ngược được, và thước chính của nhánh `full_v17` cũng không có mức nền đọc được.

**Nó KHÁC `eval/skill_toi_chuyen_gia.py`**, và hai cái đứng cạnh nhau chứ thay nhau:

- module kia hỏi *"nhóm skill này có **tới** một chuyên gia được bung không"*, tức một câu về cách
  chia việc
- module này hỏi *"lớp này có **nộp** finding nào không"*, tức một câu về kết quả

Một lớp tới được chuyên gia mà vẫn im lặng là ca mà module này thấy và module kia không.

**Module này ĐƯỢC đọc đáp án, và đó là lý do nó nằm ở `eval/`.** Chốt thiết kế 3 của
`ban_giao/docs/KIEN_TRUC.md:37` cho phép đúng `eval/` đọc `targets/*/ground_truth.json`. Điều kiện
chặn trong `agent/cua_chot.py` thì **không** đọc đáp án, nó chỉ so danh sách skill với tập lớp đã
nộp, và `tests/test_lop_im_lang.py` khoá chuyện đó bằng một phép kiểm trên mã nguồn.

**Tra Strix, 12/11/2026: khái niệm có, cách đo thì khác.**
`vendor/strix/strix/report/coverage.py:230` `skill_coverage_gaps` tính đúng tập "lớp được trang bị
mà không ghi nhận dòng nào", nguyên văn *"Vulnerability classes an agent was equipped for but never
recorded"*. Chỗ khác: Strix dừng ở **tập** lớp và in nó thành một dòng báo cáo, còn ở đây tập ấy
được **chéo với đáp án** để ra một bảng 2 nhân 2 và một con số p. Strix không có đáp án để chéo, vì
nó chạy trên mục tiêu của khách. Đây là loại 2 mục "Phản biện Strix" của `CLAUDE.md`: chỗ Strix để
một tập hợp làm lời khai thì đồ án biến nó thành một số đo. Xem mục 70 `docs/DIVERGENCE.md`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from math import comb
from pathlib import Path
from typing import Any

from eval.cham import (
    DANH_SACH_SPEC,
    Ban,
    _skills_cua_run,
    _stop_reason_cua_run,
    cham_run,
    doc_findings,
)
from tools.prompt import lop_cua_skill

GOC = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class CapRun:
    """Một cặp (run, dòng đáp án)."""

    run: str
    dong: str
    lop: str
    trung: bool
    im_lang: bool


@dataclass(frozen=True)
class Bang2x2:
    """Bảng 2 nhân 2 cộng Fisher một phía.

    `a` là ô mà mục 358 đọc: lớp im lặng và dòng trượt.
    """

    a: int  # im lặng, trượt
    b: int  # im lặng, trúng
    c: int  # có nộp, trượt
    d: int  # có nộp, trúng

    @property
    def p_mot_phia(self) -> float:
        """Fisher một phía cho giả thuyết "im lặng thì trượt nhiều hơn".

        Tính trực tiếp bằng `math.comb`, không thêm phụ thuộc: `scipy` không nằm trong
        `requirements` và một phụ thuộc mới chỉ để một phép tính siêu hình học là đắt hơn mười
        dòng này.
        """
        a, b, c, d = self.a, self.b, self.c, self.d
        n = a + b + c + d
        r1, c1 = a + b, a + c
        if not n or not r1 or not c1:
            return 1.0
        return sum(
            comb(c1, x) * comb(n - c1, r1 - x) / comb(n, r1) for x in range(a, min(r1, c1) + 1)
        )

    def bao_cao(self) -> str:
        tong_im = self.a + self.b
        tong_nop = self.c + self.d
        return "\n".join(
            [
                f"{'':22s} {'dòng TRƯỢT':>12s} {'dòng trúng':>12s}",
                f"{'lớp im lặng':22s} {self.a:12d} {self.b:12d}",
                f"{'lớp có nộp':22s} {self.c:12d} {self.d:12d}",
                "",
                f"tỷ lệ trượt khi im lặng: {self.a / tong_im * 100:.1f} phần trăm trên {tong_im} ca"
                if tong_im
                else "không có ca im lặng nào",
                f"tỷ lệ trượt khi có nộp: {self.c / tong_nop * 100:.1f} phần trăm "
                f"trên {tong_nop} ca"
                if tong_nop
                else "không có ca nào",
                f"Fisher một phía p = {self.p_mot_phia:.3g}",
            ]
        )


def _lop_da_nop(run_dir: Path) -> set[str]:
    """Tập `vuln_class` mà run đã nộp ít nhất một finding.

    Đọc `findings.json`, tức **finding đã được cửa gác nhận**. Lượt nộp bị từ chối cố ý **không**
    tính: điều kiện chặn trong `agent/cua_chot.py` cũng đọc kho finding, nên hai bên phải đếm cùng
    một thứ, nếu không mức nền ở đây không phải mức nền của cái cửa đang chặn.
    """
    ra: set[str] = set()
    for f in doc_findings(run_dir / "findings.json"):
        lop = f.get("vuln_class")
        if isinstance(lop, str):
            ra.add(lop)
    return ra


def doc_mot_run(
    run_dir: Path,
    app: str = "vampi",
    ban: str = "co_lo_hong",
    muc: str = "chat",
    gt_path: Path | None = None,
) -> list[CapRun]:
    """Mọi cặp (run, dòng đáp án) của một run. Rỗng khi run không `done` hoặc không đọc được.

    **`muc` mặc định `"chat"`, và con số của mục 358 đến từ đúng mức đó.** Tìm ra 12/11/2026 khi
    module này tái lập bảng kia: mức chặt cho `c=52, d=382, p = 2,18e-15`, khớp nguyên văn mục
    358, còn mức chính cho `c=50, d=384, p = 1,23e-15`. Hai ô `a=17` và `b=0`, tức hai ô mà kết
    luận dựng trên, **giống nhau ở cả hai mức**. Ghi mặc định vào đây vì trước hôm nay cách sinh
    ra con số ấy không tra ngược được.

    **`gt_path` thêm 26/11/2026, mục 405.** Mặc định là đáp án hiện hành. Truyền một bản đáp án đã
    đóng băng khi cần dựng lại một bảng đo trên đáp án cũ, ví dụ bảng của mục 358.
    """
    if _stop_reason_cua_run(run_dir) != "done":
        return []
    skills = _skills_cua_run(run_dir)
    if skills is None:
        return []
    bang_lop = lop_cua_skill()
    lop_co_skill = {bang_lop[s] for s in skills if s in bang_lop}
    da_nop = _lop_da_nop(run_dir)

    if gt_path is None:
        gt_path = GOC / "targets" / app / "ground_truth.json"
    kq = cham_run(
        doc_findings(run_dir / "findings.json"),
        gt_path=gt_path,
        spec_path=GOC / DANH_SACH_SPEC[app],
        skills=skills,
        stop_reason="done",
        ban=Ban(ban),
        kho_bang_chung=run_dir / "evidence.sqlite",
    )
    trung = set((kq.chat if muc == "chat" else kq.chinh).id_khop)
    lop_cua_dong: dict[str, str] = {}
    gt: dict[str, Any] = json.loads(gt_path.read_text(encoding="utf-8"))
    for e in gt.get("entries", []):
        lop_cua_dong[str(e["id"])] = str(e["vuln_class"])

    ra: list[CapRun] = []
    # Đường dẫn tương đối tới `runs/` khi được, nếu không thì nguyên đường dẫn: `quet` nhận cả
    # đường dẫn tương đối lẫn tuyệt đối, và một `relative_to` cứng làm công cụ chết khi người dùng
    # gõ `runs/v8-vampi` thay vì đường dẫn tuyệt đối.
    try:
        ten = run_dir.resolve().relative_to(GOC / "runs").as_posix()
    except ValueError:
        ten = run_dir.as_posix()
    for dong, lop in sorted(lop_cua_dong.items()):
        # Lớp không có skill nạp là lớp **không đo được**, cùng lý lẽ `KetQuaCham.lop_khong_day`.
        if lop not in lop_co_skill:
            continue
        ra.append(CapRun(ten, dong, lop, dong in trung, lop not in da_nop))
    return ra


def bang_2x2(cap: list[CapRun]) -> Bang2x2:
    a = sum(1 for x in cap if x.im_lang and not x.trung)
    b = sum(1 for x in cap if x.im_lang and x.trung)
    c = sum(1 for x in cap if not x.im_lang and not x.trung)
    d = sum(1 for x in cap if not x.im_lang and x.trung)
    return Bang2x2(a, b, c, d)


def quet(
    thu_muc: Path,
    app: str = "vampi",
    ban: str = "co_lo_hong",
    muc: str = "chat",
    gt_path: Path | None = None,
) -> list[CapRun]:
    """Mọi cặp của mọi run nằm dưới `thu_muc`."""
    ra: list[CapRun] = []
    for rj in sorted(thu_muc.rglob("run.json")):
        ra.extend(doc_mot_run(rj.parent, app=app, ban=ban, muc=muc, gt_path=gt_path))
    return ra


def _main(argv: list[str]) -> int:
    import argparse

    p = argparse.ArgumentParser(description="Lop co skill ma im lang, cheo voi dap an")
    p.add_argument("thu_muc", nargs="+", help="mot hoac nhieu thu muc run hoac ma tran")
    p.add_argument("--app", default="vampi", choices=sorted(DANH_SACH_SPEC))
    p.add_argument("--ban", default="co_lo_hong", choices=[b.value for b in Ban])
    p.add_argument(
        "--muc",
        default="chat",
        choices=("chat", "chinh"),
        help="muc khoa cham. Mac dinh chat, vi muc 358 dung dung muc do",
    )
    p.add_argument("--cap", action="store_true", help="in tung cap im lang")
    a = p.parse_args(argv)

    cap: list[CapRun] = []
    for t in a.thu_muc:
        cap.extend(quet(Path(t), app=a.app, ban=a.ban, muc=a.muc))
    so_run = len({c.run for c in cap})
    print(f"{so_run} run `done`, {len(cap)} cap (run, dong dap an) co skill nap\n")
    print(bang_2x2(cap).bao_cao())
    if a.cap:
        print("\n--- cap im lang ---")
        for c in cap:
            if c.im_lang:
                print(f"  {c.run:52s} {c.dong} {c.lop:22s} {'TRUNG' if c.trung else 'truot'}")
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
