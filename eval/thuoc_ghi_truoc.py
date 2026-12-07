r"""Đọc một ma trận theo **luật ghi trước**, bằng máy chứ bằng tay.

**Vì sao module này tồn tại, 14/11/2026.** Mục 367 `DECISIONS.md` ghi trước cách đọc ma trận B
**trước khi** nó tiêu 254 usd: thước chính là Fisher một phía trong cùng ma trận, đơn vị là một
run, alpha 0,025, cộng một thước phụ bắt buộc đi chiều ngược lại. Luật thì ghi rồi, nhưng **phép
tính** thì không có chỗ nào, nên lượt đọc đầu tiên làm nó trong một script nháp. Và nó **ra sai
ngay lần đầu**: biên dưới của giá đỡ siêu bội lấy theo một **ô** thay vì theo một **lề**, nên
bảng 5/7 so 0/7 ra p = 0,0210 thay vì 0,0105. Lệch đúng hai lần. Lần này chiều lệch là bi quan nên
nó không đổi kết luận, nhưng cùng một lỗi ở một bảng khác thì đổi, và không gì bắt được nó.

Đây là lần thứ **ba** cùng một hình dạng trong ba ngày: mục 358 tính Fisher bằng tay rồi mất
scratchpad, mục 356 phân họ lượt từ chối bằng tay rồi mất bảng, và giờ là mục 367. Hai lần trước
thành `eval/lop_im_lang.py` và `eval/ho_tu_choi.py`. Module này là lần thứ ba, và nó đóng chỗ cuối:
**phép so**.

**Tra Strix trước khi viết, 14/11/2026: Strix KHÔNG có phép kiểm thống kê nào.** Lệnh tra tái lập
được:

    grep -rniE "fisher|p_value|chi_square|binomtest|scipy|permutation" \
        --include="*.py" vendor/strix/

Nó ra **đúng một dòng**, `vendor/strix/tests/test_mcp_resilience.py:401`, và dòng đó khớp vì tên
hàm `..._explicit_http_values` chứa chuỗi `p_value`. Tức không có gì. Tra tiếp khái niệm nhánh đối
chứng:

    grep -rniE "baseline|ablation" --include="*.py" vendor/strix/strix/

Tám dòng, và mọi dòng là một trong hai thứ khác hẳn: `tools/threat_model/tools.py` nói về bản mô
hình nguy cơ mà các agent của một lượt scan dùng chung, `report/state.py:204` nói về mốc trừ của
telemetry. Strix **không có khái niệm nhánh đối chứng**, nên không có phép so nào để chép.

Đây là loại 1 mục "Phản biện Strix" của `CLAUDE.md`: **Strix giải một bài toán khác.** Nó là tool
thương mại chạy trên mục tiêu của khách, nơi câu hỏi là "có tìm được lỗ hổng không", và ở đó một
phép so với nhánh đối chứng là vô nghĩa vì không có hai lần chạy nào trên cùng một mục tiêu đáng
so. Đồ án thì là thí nghiệm có đối chứng trên một lab đứng yên, nên phép so **là** sản phẩm. Xem
mục 73 `docs/DIVERGENCE.md`.

**Thứ module này cố ý KHÔNG làm:** nó không quyết định thước nào là thước chính. Thước chính của
mỗi nhánh nằm ở `DECISIONS.md`, ghi trước, và một module tự chọn thước là đúng đường tắt mà mục
367 tồn tại để chặn. Ở đây chỉ có phép tính và ngưỡng.
"""

from __future__ import annotations

import statistics as st
from dataclasses import dataclass
from math import comb
from pathlib import Path
from typing import Any

from eval.ho_tu_choi import phan_ho
from eval.lop_im_lang import quet as quet_im_lang
from eval.troi_moc import p_hoan_vi

# Ngưỡng nhận của mục 367, và nó **không** phải 0,05. Hai phép so của ma trận B dùng chung một
# nhánh đối chứng `full`, nên ở 0,05 mỗi phép thì sai số họ là 1 - 0,95^2 = 0,0975. Đổi lại, sức
# phân biệt ở n=7 tụt từ 0,637 xuống khoảng 0,5 cho `full_v16`. Mục 367 ghi rõ đó là chỗ đánh đổi.
ALPHA_HAI_PHEP_SO = 0.025

# Chiều của phép một phía, khai ra thành tên thay vì ghim cứng trong hàm. Thêm 15/11/2026 sau khi
# mục 378 ghi trước chiều "điều trị nhiều hơn" rồi chỉ đích danh `doc_thuoc_chinh`, mà hàm ấy lúc
# đó chỉ biết chiều còn lại: nó trả p = 1,0000 cho đúng bảng của ma trận C thay vì 0,1029. Một
# phép một phía đọc sai đuôi **không báo lỗi gì**, nó chỉ ra một con số lớn và loại một hiệu ứng
# thật, nên chiều phải là một tham số bắt buộc khai, chứ một quy ước nằm trong đầu người gọi.
DOI_CHUNG_NHIEU_HON = "doi_chung_nhieu_hon"
DIEU_TRI_NHIEU_HON = "dieu_tri_nhieu_hon"
CHIEU = (DOI_CHUNG_NHIEU_HON, DIEU_TRI_NHIEU_HON)


@dataclass(frozen=True)
class BangNhiPhan:
    """Một ô của ma trận, quy về một bảng nhị phân: `trung` run trên `n` run.

    **Đơn vị là một run**, và đó là nội dung chính của mục 367. Mục 358 đếm **cặp** (run, dòng
    đáp án) nên Fisher giả định 451 ô độc lập trong khi chúng đến từ 41 run, mỗi run khoảng 11
    cặp dùng chung một agent và một cây skill.
    """

    ten: str
    trung: int
    n: int

    def __post_init__(self) -> None:
        if not 0 <= self.trung <= self.n:
            raise ValueError(f"{self.ten}: trung {self.trung} ngoai khoang 0..{self.n}")


@dataclass(frozen=True)
class KetQuaSo:
    """Một phép so hai ô trên một thước nhị phân."""

    thuoc: str
    doi_chung: BangNhiPhan
    dieu_tri: BangNhiPhan
    p: float
    alpha: float
    chieu: str = DOI_CHUNG_NHIEU_HON

    @property
    def nhan(self) -> bool:
        return self.p < self.alpha

    def bao_cao(self) -> str:
        dc, dt = self.doi_chung, self.dieu_tri
        return (
            f"thuoc `{self.thuoc}`, don vi mot run, Fisher mot phia trong cung ma tran\n"
            f"  chieu {self.chieu}\n"
            f"  {dc.ten:10s} {dc.trung}/{dc.n}\n"
            f"  {dt.ten:10s} {dt.trung}/{dt.n}\n"
            f"  p = {self.p:.4f}, alpha {self.alpha:.3f} -> "
            f"{'NHAN' if self.nhan else 'KHONG NHAN'}"
        ).replace("alpha 0.025", "alpha 0,025")


def fisher_mot_phia(a: int, b: int, c: int, d: int) -> float:
    """Fisher chính xác **một phía**, chiều "hàng 1 có nhiều `a` hơn".

    Bảng là `[[a, b], [c, d]]`. Trả về xác suất siêu bội của mọi bảng có ô trên trái **từ `a` trở
    lên** khi giữ nguyên cả bốn lề.

    **Biên của giá đỡ lấy theo LỀ, không theo ô.** `lo = max(0, c1 - r2)` chứ `max(0, c1 - b)`.
    Hai thứ đó khác nhau khi `b` nhỏ hơn `r2`, và lấy sai làm mẫu số hụt nên p phóng to. Đó là
    lỗi thật của lượt tính tay ngày 14/11/2026, xem docstring module.
    """
    n = a + b + c + d
    if n == 0:
        return 1.0
    r1, r2, c1 = a + b, c + d, a + c
    lo, hi = max(0, c1 - r2), min(r1, c1)
    mau = sum(comb(r1, x) * comb(r2, c1 - x) for x in range(lo, hi + 1))
    tu = sum(comb(r1, x) * comb(r2, c1 - x) for x in range(a, hi + 1))
    return tu / mau


def doc_thuoc_chinh(
    doi_chung: BangNhiPhan,
    dieu_tri: BangNhiPhan,
    *,
    thuoc: str,
    alpha: float = ALPHA_HAI_PHEP_SO,
    chieu: str = DOI_CHUNG_NHIEU_HON,
) -> KetQuaSo:
    """Một phép so hai ô, một phía, chiều phải khai.

    `DOI_CHUNG_NHIEU_HON` là mặc định và là chiều của mục 367: nhánh điều trị phải có **ít** ca
    hơn, vì cả hai thước ghi trước ở đó đếm một thứ **xấu**, lượt từ chối họ `thieu_tham_so` và
    cặp lớp im lặng. Giữ nó làm mặc định để mục 372 đọc lại vẫn ra đúng con số đã công bố.

    `DIEU_TRI_NHIEU_HON` là chiều của mục 378, nơi thước đếm một thứ **tốt**: run có trúng dòng
    `vampi-06` không. Mục 378 ghi trước chiều ấy mà hàm này lúc đó chưa có nó, xem mục 385.
    """
    if chieu not in CHIEU:
        raise ValueError(f"chieu {chieu!r} khong hop le, phai thuoc {CHIEU}")
    if chieu == DIEU_TRI_NHIEU_HON:
        p = fisher_mot_phia(
            dieu_tri.trung,
            dieu_tri.n - dieu_tri.trung,
            doi_chung.trung,
            doi_chung.n - doi_chung.trung,
        )
    else:
        p = fisher_mot_phia(
            doi_chung.trung,
            doi_chung.n - doi_chung.trung,
            dieu_tri.trung,
            dieu_tri.n - dieu_tri.trung,
        )
    return KetQuaSo(
        thuoc=thuoc, doi_chung=doi_chung, dieu_tri=dieu_tri, p=p, alpha=alpha, chieu=chieu
    )


def _phay(x: float, le: int = 2) -> str:
    """Số thập phân dùng dấu phẩy, vì phần chữ của repo này viết kiểu Việt."""
    return f"{x:.{le}f}".replace(".", ",")


def doc_thuoc_phu(ngoai_dc: list[int], ngoai_dt: list[int]) -> tuple[bool, str]:
    """Thước phụ bắt buộc của mục 367: `ngoai_dap_an` của điều trị **không được vượt** đối chứng.

    Nó chặn đường tắt rẻ của cả hai nhánh: nộp thêm finding rác. `full_v17` có thể nộp một finding
    cho mỗi lớp im lặng để thước chính của nó về 0, và lúc đó thước chính đo một hành vi chứ một
    cải thiện.

    **Luật ghi trước là một phép so ĐIỂM**, nên `qua` không nhìn `p`. Nhưng một lượt trượt sát mép
    mà không kèm độ nhiễu thì không đọc được, nên `p` hoán vị đi kèm trong lời giải thích. Trả về
    `True` khi không có dữ liệu, vì trượt vì không biết là trượt sai.
    """
    if not ngoai_dc or not ngoai_dt:
        return True, "KHONG BIET: thieu `ngoai_dap_an` cua mot trong hai o, nen khong khang dinh gi"
    tb_dc, tb_dt = st.mean(ngoai_dc), st.mean(ngoai_dt)
    p = p_hoan_vi([float(x) for x in ngoai_dt], [float(x) for x in ngoai_dc])
    chung = (
        f"`ngoai_dap_an` doi chung {_phay(tb_dc)} so dieu tri {_phay(tb_dt)}, "
        f"p hoán vị {_phay(p, 3)}"
    )
    if tb_dt > tb_dc:
        return False, f"TRUOT: {chung}. Luat ghi truoc la so diem, nen vuot la truot"
    return True, f"QUA: {chung}"


def run_co_cap_im_lang(thu_muc: Path, **kw: Any) -> dict[str, bool]:
    """Mỗi run dưới `thu_muc`: nó có ít nhất một cặp lớp im lặng không. Thước của `full_v17`."""
    cap = quet_im_lang(thu_muc, **kw)
    return {r: any(c.im_lang for c in cap if c.run == r) for r in sorted({c.run for c in cap})}


def run_co_ho(thu_muc: Path, ho: str) -> dict[str, int]:
    """Mỗi run dưới `thu_muc`: bao nhiêu lượt từ chối thuộc họ `ho`. Thước của `full_v16`."""
    ra: dict[str, int] = {}
    for rj in sorted(thu_muc.rglob("run.json")):
        kq = phan_ho(rj.parent, chi_done=True)
        if kq.so_run:
            ra[str(rj.parent)] = kq.ho.get(ho, 0)
    return ra
