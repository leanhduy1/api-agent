"""CLI cho thước đo theo từng dòng đáp án. Giai đoạn E1 của làn E, 0 usd.

Phép tính nằm ở `eval.cham.thuoc_theo_dong` và `eval.cham.so_sanh_theo_dong`, module này chỉ đọc
thư mục run rồi in. Tách ra vì `eval/cham.py` có CLI nhận **một** run, còn thước này cần **nhiều**
run, và nhồi hai hình dạng đối số vào một CLI làm cả hai khó đọc.

    python -m eval.thuoc_dong --app vampi --ban co_lo_hong <run>...
    python -m eval.thuoc_dong --app vampi --ban co_lo_hong <run>... --so-voi <run>...

`--so-voi` là phép so `v1` với `v2` mà cổng E3 đọc. Nó bắt **cả chiều tụt**, thứ điểm tổng không
bắt được khi hai dòng đổi ngược chiều nhau.

**`--ban` bắt buộc**, cùng lý do `eval/cham.py` đòi nó: `run.json` không ghi bản mục tiêu, và chấm
sai bản làm đảo nghĩa mọi con số.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from eval.cham import (
    DANH_SACH_SPEC,
    MUC,
    Ban,
    KetQuaCham,
    ThuocDong,
    _skills_cua_run,
    cham_run,
    doc_findings,
    so_sanh_theo_dong,
    thuoc_theo_dong,
)

ROOT = Path(__file__).resolve().parent.parent


def _dac_ta(app: str) -> Path:
    """Đặc tả của app, lấy từ `eval.cham.DANH_SACH_SPEC`.

    **Không tự dò bằng danh sách tên file.** Bản đầu của module này dò ba tên
    `openapi3.yml`, `openapi.yaml`, `openapi.yml`, và một lượt review context sạch ngày
    07/10/2026 đo được nó **sai cho hai trong ba app**: crAPI tên `crapi-openapi-spec.json`,
    expensr tên `openapi3.json`. Đó đúng lỗi mà chú thích của `DANH_SACH_SPEC` đã ghi là hỏng thật
    ngày 04/10/2026, nguyên văn "Hai nguồn sự thật là một nguồn sẽ lệch", và tôi dựng lại nguồn
    thứ hai ngay cạnh nó.
    """
    return ROOT / DANH_SACH_SPEC[app]


def doc_meta(run_dir: Path) -> dict[str, Any]:
    """`meta` của một run, để kiểm bất biến điều kiện chạy giữa các lần lặp."""
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    return dict(run.get("meta") or {})


def cham_thu_muc(run_dir: Path, *, app: str, ban: Ban) -> KetQuaCham:
    """Chấm một thư mục run. `skills` và `stop_reason` lấy từ `run.json` chứ đoán.

    Dùng `_skills_cua_run` của `eval/cham.py` chứ tự đọc `meta["skills"]`. Bản đầu tự đọc, và một
    lượt review ngày 07/10/2026 nêu nó bỏ hai lớp bảo vệ của hàm kia: gỡ tiền tố `frameworks/`, và
    kiểm `isinstance(raw, list)`. Thiếu phép kiểm kiểu thì một `meta.skills` là **chuỗi** sẽ bị
    `set(skills)` xé thành từng ký tự, và mọi lớp lặng lẽ thành thiếu skill.
    """
    run = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    return cham_run(
        doc_findings(run_dir / "findings.json"),
        gt_path=ROOT / "targets" / app / "ground_truth.json",
        spec_path=_dac_ta(app),
        ban=ban,
        skills=_skills_cua_run(run_dir),
        stop_reason=run.get("stop_reason"),
        kho_bang_chung=run_dir / "evidence.sqlite",
    )


def _thuoc(runs: Sequence[Path], *, app: str, ban: Ban, muc: str) -> ThuocDong:
    kq = [cham_thu_muc(d, app=app, ban=ban) for d in runs]
    return thuoc_theo_dong(
        kq,
        gt_path=ROOT / "targets" / app / "ground_truth.json",
        spec_path=_dac_ta(app),
        muc=muc,
        # **Luôn** truyền `meta`, nên cửa bất biến điều kiện chạy luôn chạy ở đường CLI. Hàm kia
        # cho `meta=None` vì nó nhận `KetQuaCham`, thứ không mang `meta`, nhưng một đường vào thật
        # thì có đủ.
        meta=[doc_meta(d) for d in runs],
    )


def _main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.thuoc_dong")
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument(
        "--app", required=True, choices=["vampi", "crapi", "expensr", "dvrestaurant", "dvapi"]
    )
    ap.add_argument("--ban", required=True, choices=[b.value for b in Ban])
    ap.add_argument("--muc", default="chat", choices=list(MUC))
    ap.add_argument(
        "--so-voi",
        nargs="+",
        type=Path,
        default=None,
        metavar="RUN",
        help="Nhánh thứ hai. Có cờ này thì in phép so, tức thứ cổng E3 đọc",
    )
    a = ap.parse_args(argv)
    ban = Ban(a.ban)
    try:
        v1 = _thuoc(a.runs, app=a.app, ban=ban, muc=a.muc)
        if a.so_voi is None:
            print(v1.bao_cao())
            return 0
        v2 = _thuoc(a.so_voi, app=a.app, ban=ban, muc=a.muc)
        print(so_sanh_theo_dong(v1, v2).bao_cao())
    except (ValueError, FileNotFoundError) as exc:
        # Mã thoát 2, không 1: một cửa chặn trộn lẫn bắn ra là **kết quả đúng** của công cụ, không
        # phải một lỗi chương trình, và `make` phân biệt được hai thứ đó qua mã thoát.
        print(f"khong doc duoc: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
