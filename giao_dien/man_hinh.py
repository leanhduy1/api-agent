"""Vẽ trong terminal bằng mã ANSI, không thêm gói phụ thuộc nào.

**Vì sao không dùng `rich` như Strix.** `docs/DIVERGENCE.md` mục 60 đã chốt deps của repo chỉ gồm
`httpx` và `pyyaml`, và lý do vẫn đứng: thêm một gói là tăng bề mặt cài đặt của một hiện vật cả
nhóm phải dựng lại từ `uv.lock`. Những gì màn hình theo dõi cần, khung, màu, thanh tiến độ, cắt
chuỗi theo độ rộng, viết tay chưa tới trăm dòng.

**Không màu khi không phải TTY**, để dẫn đầu ra vào file log không đầy mã thoát.
"""

from __future__ import annotations

import re
import shutil
import unicodedata

RESET = "\x1b[0m"
DAM = "\x1b[1m"
MO = "\x1b[2m"
DO = "\x1b[31m"
XANH_LA = "\x1b[32m"
VANG = "\x1b[33m"
XANH = "\x1b[34m"
TIM = "\x1b[35m"
LAM = "\x1b[36m"
CAM = "\x1b[38;5;208m"

MAU_MUC = {"critical": DO + DAM, "high": CAM, "medium": VANG, "low": XANH}

# Màn hình phụ của terminal: vào thì màn hình chính được giữ nguyên, ra thì nó hiện lại. Cùng cơ chế
# `less` và `vim` dùng, nên kết quả in sau khi run xong nằm ở màn hình chính, không bị xoá.
VAO_MAN_PHU = "\x1b[?1049h\x1b[?25l"
RA_MAN_PHU = "\x1b[?25h\x1b[?1049l"
VE_DAU = "\x1b[H"
XOA_DUOI = "\x1b[J"
XOA_CUOI_DONG = "\x1b[K"

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def bo_mau(s: str) -> str:
    return _ANSI.sub("", s)


def rong(s: str) -> int:
    """Số cột chuỗi chiếm trên màn hình. Ký tự rộng đôi tính hai, dấu tổ hợp tính không."""
    n = 0
    for ch in bo_mau(s):
        if unicodedata.combining(ch):
            continue
        n += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return n


def cat(s: str, toi_da: int) -> str:
    """Cắt chuỗi **không màu** cho vừa `toi_da` cột, thêm `…` nếu bị cắt."""
    s = bo_mau(s)
    if rong(s) <= toi_da:
        return s
    ra, n = [], 0
    for ch in s:
        w = (
            0
            if unicodedata.combining(ch)
            else (2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1)
        )
        if n + w > toi_da - 1:
            break
        ra.append(ch)
        n += w
    return "".join(ra) + "…"


class But:
    """Bút vẽ: biết có tô màu hay không. Mọi chỗ vẽ gọi `but.mau(...)` thay vì tự nối mã."""

    def __init__(self, mau: bool) -> None:
        self.co_mau = mau

    def mau(self, s: str, ma: str) -> str:
        return f"{ma}{s}{RESET}" if self.co_mau and ma else s


def thanh(ti_le: float, do_dai: int, but: But, ma: str = XANH_LA) -> str:
    ti_le = max(0.0, min(1.0, ti_le))
    day = round(ti_le * do_dai)
    return but.mau("█" * day, ma) + but.mau("░" * (do_dai - day), MO)


def do_rong_man() -> int:
    return max(60, min(110, shutil.get_terminal_size((100, 30)).columns))


def dong_ke(do_dai: int, but: But, tieu_de: str = "") -> str:
    if not tieu_de:
        return but.mau("─" * do_dai, MO)
    dau = f"── {tieu_de} "
    return but.mau(dau, DAM) + but.mau("─" * max(0, do_dai - rong(dau)), MO)


def phut_giay(giay: float) -> str:
    g = max(0, int(giay))
    h, du = divmod(g, 3600)
    m, s = divmod(du, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"
