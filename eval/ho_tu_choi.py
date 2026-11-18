r"""Phân **họ** các lượt `submit_finding` bị cửa gác bằng chứng từ chối.

**Vì sao module này tồn tại, 12/11/2026.** `usage.tu_choi_bang_chung` của `run.json` đã đếm **số**
lượt từ chối, và nhánh `full_v16` lấy đúng con số ấy làm thước chính, xem mục 356 `DECISIONS.md`.
Nhưng một con số tổng **giảm** có hai nghĩa trái nhau: cửa gác không còn loại oan, hoặc agent nộp ít
hơn. Tách hai nghĩa đó đòi biết lượt từ chối thuộc **họ luật nào**, và bảng họ của mục 356 là một
phép phân loại làm **bằng tay** trong một scratchpad đã mất. Một phép tính tay là một phép tính sẽ
bị bỏ, nên nó thành module.

**Phân họ bằng `error_text`, không bằng cách nộp lại.** Mục 356 phân họ bằng cách nộp lại từng
`arguments` vào `tools.finding.FindingStore` của chính run đó, và cách ấy chính xác hơn nhưng nó
đòi kho bằng chứng của run còn nguyên. Đọc `error_text` chạy được trên mọi hiện vật, kể cả run đã
bị xoá `evidence.sqlite`. **Đánh đổi phải khai:** với bốn họ nhỏ, bảng ở đây lệch mục 356 tới 3
lượt, còn họ lớn nhất `thieu_tham_so` thì **khớp đúng 35**. Xem mục 362 `DECISIONS.md`.

**Tra Strix trước khi viết, 12/11/2026: Strix KHÔNG có cửa gác finding nào**, nên không có bảng họ
nào để chép. Lệnh tra tái lập được:

    grep -rnE "reject|invalid_finding|validation_error" vendor/strix/strix/ | grep -viE "test"

Nó ra tám dòng và không dòng nào là một phép kiểm finding: chúng nói về ảnh bị model từ chối, về
provider từ chối request, và về khoá Postman. Finding của Strix đi thẳng vào báo cáo, `report/`
không có đường nào trả lại cho agent một lời từ chối, nên khái niệm "lượt nộp bị loại" chỉ tồn tại
ở repo này. Đây là loại 2 mục "Phản biện Strix" của `CLAUDE.md`: Strix để model tự khai thứ đáng
lẽ đo được.

**Thứ DUY NHẤT chép:** hình dạng *bảng ưu tiên cộng một nhánh bắt hết*, từ
`vendor/strix/strix/tools/mcp/failures.py:119` `classify`, nơi nó lấy phân loại **cụ thể nhất** rồi
rơi về `FailureInfo("unknown", ...)`. Lý do hình dạng ấy đúng ở đây: một lời từ chối có thể nhắc hai
luật, và không có nhánh bắt hết thì một thông báo mới của cửa gác sẽ **im lặng** biến mất khỏi bảng.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

# Bảng họ, **theo thứ tự ưu tiên**: lượt từ chối thuộc họ đầu tiên khớp. Thứ tự này là nội dung
# chính của module, nên mỗi dòng mang lý do nó đứng ở đó.
#
# `thieu_tham_so` đứng **đầu** vì nó là họ mà `full_v16` nhắm, và vì lời từ chối của nó cũng liệt kê
# tham số thật của operation, tức nó chứa cụm "không có trong đặc tả" mà họ `ngoai_dac_ta` dò. Đảo
# hai dòng này thì 35 lượt chuyển hộ sang họ sai.
#
# `trung_lap` và `verdict_qua_manh` đứng trước `doi_chung_khong_sach` vì lời từ chối của chúng nhắc
# chữ "đối chứng" trong phần giải thích đường ra.
HO: tuple[tuple[str, str, str], ...] = (
    (
        "thieu_tham_so",
        r"parameter '[^']*' không có trong (?:operation|đặc tả)",
        "khai tên một tham số mà operation không có. Khi chính sự THIẾU tham số ấy là lỗ hổng "
        "thì đây là một nghịch lý, và đường ra là bỏ trống trường `parameter`. Mục 356",
    ),
    (
        "trung_lap",
        r"đã có finding F-",
        "bề mặt này đã có một finding khác",
    ),
    (
        "verdict_qua_manh",
        r"chỉ được khai `verdict=",
        "khai `phan_quyet` khi chưa có cặp đối chứng",
    ),
    (
        "thu_tu_id",
        r"\*\*gửi trước\*\*|hieu_ung_request_id|`response_id` phải là số nguyên"
        r"|bo trong `response_id`|bỏ trống `response_id`",
        "id bằng chứng sai thứ tự hoặc sai kiểu",
    ),
    (
        # Họ này lộ ra nhờ nhánh bắt hết, ngay lượt chạy đầu tiên 12/11/2026, và nó KHÁC
        # `ngoai_dac_ta`: bằng chứng là một request hợp lệ của đặc tả, chỉ thuộc **operation
        # khác** với operation mà finding nói tới. Gộp hai cái lại thì mất đúng phân biệt mà
        # `eval/vi_sao_truot.py` gọi là `dung_lop_operation_khac`.
        "bang_chung_khac_operation",
        r"chứ không thuộc operation",
        "bằng chứng thuộc một operation khác operation mà finding nói tới",
    ),
    (
        "ngoai_dac_ta",
        r"thuộc không operation nào|không có trong đặc tả|`duong_dan_ngoai_dac_ta`",
        "bằng chứng trỏ tới một request ngoài đặc tả, hoặc operation_key không có trong đặc tả",
    ),
    (
        "doi_chung_khong_sach",
        r"đối chứng",
        "cặp đối chứng đổi quá một chiều, hoặc cùng danh tính, hoặc khác operation",
    ),
    (
        "header_sai",
        r"`header_lien_quan`",
        "khai một header mà request không có",
    ),
)
# Nhánh bắt hết. Một thông báo mới của cửa gác rơi vào đây chứ biến mất, xem docstring.
KHAC = "khac"


@dataclass(frozen=True)
class KetQua:
    """Kết quả phân họ cho một tập run."""

    so_run: int
    so_nop: int
    so_tu_choi: int
    ho: Counter[str]
    # Thông báo thô của mọi lượt rơi vào `khac`, để người đọc thấy ngay một họ mới.
    mau_khac: tuple[str, ...]

    @property
    def ty_le(self) -> float:
        """Phần lượt nộp bị từ chối. 0,0 khi không có lượt nộp nào."""
        return self.so_tu_choi / self.so_nop if self.so_nop else 0.0

    def bao_cao(self) -> str:
        d = [
            f"{self.so_run} run, {self.so_nop} lượt nộp, {self.so_tu_choi} bị từ chối "
            f"({self.ty_le * 100:.1f} phần trăm), {self.so_tu_choi / self.so_run:.2f} mỗi run"
            if self.so_run
            else "0 run",
        ]
        for ten, _, giai_thich in HO:
            d.append(f"  {self.ho.get(ten, 0):4d}  {ten:22s} {giai_thich[:60]}")
        d.append(f"  {self.ho.get(KHAC, 0):4d}  {KHAC:22s} chưa có họ, xem mẫu dưới")
        for m in self.mau_khac[:5]:
            d.append(f"        > {m}")
        return "\n".join(d)


def ho_cua(error_text: str) -> str:
    """Họ của một lời từ chối. `KHAC` khi không họ nào khớp."""
    for ten, mau, _ in HO:
        if re.search(mau, error_text):
            return ten
    return KHAC


def _la_done(run_dir: Path) -> bool:
    """`stop_reason` của run có phải `done`.

    **Lọc theo nó là mặc định**, vì một run bị cắt giữa đường nộp ít lượt hơn nên nó pha loãng cả
    tỷ lệ lẫn con số mỗi run, và thước chính của `full_v16` là con số **mỗi run**. Mục 356 cũng
    tính trên 41 run `done`. Không đọc được `run.json` thì coi là KHÔNG `done`, vì chiều ngược lại
    là nhận vào một hiện vật không biết hình dạng.
    """
    try:
        d = json.loads((run_dir / "run.json").read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return False
    return bool(d.get("stop_reason") == "done")


def phan_ho(thu_muc: Path, chi_done: bool = True) -> KetQua:
    """Phân họ mọi lượt `submit_finding` của mọi run nằm dưới `thu_muc`.

    `chi_done` bỏ qua run có `stop_reason != "done"`, xem `_la_done`.
    """
    so_run = so_nop = so_tu_choi = 0
    ho: Counter[str] = Counter()
    khac: list[str] = []
    for f in sorted(thu_muc.rglob("tool_calls.jsonl")):
        if chi_done and not _la_done(f.parent):
            continue
        so_run += 1
        for dong in f.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not dong.strip():
                continue
            try:
                o = json.loads(dong)
            except Exception:
                continue
            if o.get("name") != "submit_finding":
                continue
            so_nop += 1
            if not o.get("is_error"):
                continue
            so_tu_choi += 1
            t = str(o.get("error_text") or "")
            ten = ho_cua(t)
            ho[ten] += 1
            if ten == KHAC:
                khac.append(t[:120].replace("\n", " "))
    return KetQua(so_run, so_nop, so_tu_choi, ho, tuple(khac))


def _main(argv: list[str]) -> int:
    import argparse

    p = argparse.ArgumentParser(description="Phan ho cac luot submit_finding bi tu choi")
    p.add_argument("thu_muc", nargs="+", help="mot hoac nhieu thu muc run hoac ma tran")
    p.add_argument("--json", action="store_true", help="in JSON thay vi bang")
    p.add_argument(
        "--moi-run",
        action="store_true",
        help="tinh ca run stop_reason != done. Mac dinh chi tinh run done, xem _la_done",
    )
    a = p.parse_args(argv)
    for t in a.thu_muc:
        kq = phan_ho(Path(t), chi_done=not a.moi_run)
        if a.json:
            print(
                json.dumps(
                    {
                        "thu_muc": t,
                        "so_run": kq.so_run,
                        "so_nop": kq.so_nop,
                        "so_tu_choi": kq.so_tu_choi,
                        "ty_le": round(kq.ty_le, 4),
                        "ho": dict(kq.ho),
                    },
                    ensure_ascii=False,
                )
            )
        else:
            print(f"=== {t} ===")
            print(kq.bao_cao())
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
