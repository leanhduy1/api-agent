"""Khoá join có **biểu diễn được** một dòng đáp án hay không. Một nguồn, hai bên dùng.

**Vì sao module này tồn tại, 11/10/2026.** Bộ chấm join finding với đáp án bằng khoá
`(vuln_class, operation_key, parameter)`. Khoá đó giả định mỗi lỗ hổng **thuộc một operation**. Đo
được: **7 trên 43** dòng không thoả giả định ấy, lỗ hổng của chúng là một **thuộc tính của app**
đang
mặc khoá của một operation. Xem mục `[VỠ]` ngày 11/10/2026 trong `DECISIONS.md`.

Tiêu chí trước đây chỉ nằm trong `scripts/soat_khoa_dap_an.py`, mà `eval/cham.py` cần nó để báo mẫu
số thứ hai. Một bộ chấm import từ `scripts/` là ngược chiều phụ thuộc, và chép tiêu chí sang là mở
một chỗ trôi. Nên nó về đây, và cả hai bên import từ đây.

**Không ở `tools/`**, dù `tools/ground_truth.py` là chỗ định nghĩa `Entry`. Lý do: `tools/` nằm
trong
phạm vi vân tay `code_sha256` của `agent/record.py:53`, nên thêm một file ở đó đổi vân tay và
làm mọi
run trước đó không so được với run sau. `eval/` thì ngoài phạm vi đó.

**Con số 7 là SÀN, không phải một phép đếm.** Bộ dò ở đây là một phép tìm cụm từ trên `notes` cộng
`title`, nên nó có **âm tính giả**. Ví dụ rõ nhất, do một lượt audit context sạch nêu: `expensr-03`
có `notes` viết *"Đây là giới hạn của khuôn, và cách đọc đúng là 'lỗ hổng trên đường dẫn của
`updateReport`'"*, và `notes` của `expensr-13` còn nói thẳng *"Cùng loại giới hạn với
`expensr-03`"*.
Nó không bị gắn cờ vì giới hạn của nó là "method đặc tả không khai", không phải "mọi operation".

Theo định nghĩa hẹp ở đây, tức "lỗ hổng là một thuộc tính của app", `expensr-03` ở **ngoài** là
đúng: nó đã có cơ chế riêng, trường `Finding.duong_dan_ngoai_dac_ta` chốt ngày 05/10/2026. Nhưng
dưới cách gọi rộng "khoá join không khớp hình dạng lỗ hổng" thì nó ở **trong**. Nói ra vì
`tests/test_soat_khoa_dap_an.py` ghim đúng một danh sách 7 id, và người đọc sau này sẽ hiểu 7 là
trọn.

**Đây là bộ TRIAGE, không phải bộ phán quyết.** Nó đọc chữ trong `notes`, và chữ không quyết định
được hình dạng của một lỗ hổng. Lượt rà đầu tiên tự chứng minh điều đó: nó gắn cờ `crapi-14` vì
notes
có cụm "mọi endpoint", mà đọc ra thì câu đó là **đối chứng** chứng minh lỗ hổng chỉ thuộc một view
thiếu decorator. Nên `DA_SOAT` ở dưới giữ kết luận của người đọc, kèm lý do trích được.
"""

from __future__ import annotations

import re
from typing import Any, Protocol

# Cụm từ trong `notes` hoặc `title` nói rằng lỗ hổng **không** thuộc một operation.
#
# **Giữ nguyên dấu tiếng Việt, và đó là một quyết định có lý do.** Bản đầu bỏ dấu cho tiện viết danh
# sách này, và một lượt review context sạch ngày 11/10/2026 chỉ ra hậu quả: `mỗi` và `mọi` cùng ra
# `moi`, mà hai từ đó nghĩa **ngược nhau**, nên một câu `notes` viết "mỗi operation một dòng" sẽ bị
# gắn cờ là "lỗ hổng ở mọi operation". So trên chữ còn dấu thì cả họ lỗi đó không tồn tại.
#
# Thứ **vẫn phải** chuẩn hoá là markdown: `notes` viết `**mọi** operation`, nên dấu đậm chen
# vào giữa cụm. Đó là bug thật của bản đầu, nó trượt ba dòng nặng nhất.
CUM_TOAN_APP = (
    "mọi operation",
    "mọi endpoint",
    "toàn app",
    "mọi chỗ",
    "tất cả operation",
    "mọi nơi",
)

# Những dòng đã bị gắn cờ, đã có người đọc, và kết luận là **không** thuộc họ. Mỗi dòng một lý do.
#
# Danh sách này là chỗ duy nhất làm cho lượt rà không phải chạy lại bằng mắt mỗi lần. Thêm một dòng
# vào đây nghĩa là đã đọc `notes` của nó và kết luận khoá **đúng** hình dạng.
DA_SOAT: dict[str, str] = {
    "crapi-14": (
        "dương tính giả. Cụm 'mọi endpoint' trong notes nằm ở câu ĐỐI CHỨNG, nguyên văn 'còn mọi "
        "endpoint khác của workshop trả 401 JWT Token required!'. Lỗ hổng thuộc đúng MỘT view "
        "thiếu `@jwt_auth_required`, `ReceiveReportView.get`, nên khoá một operation là đúng hình "
        "dạng. Soát 11/10/2026"
    ),
}


class CoNotes(Protocol):
    """Thứ tối thiểu mà hàm dưới cần. Nhận cả `Entry` lẫn một `dict` đọc thẳng từ JSON."""

    id: str
    title: str
    notes: str
    operation_accept: tuple[str, ...]


def chuan_hoa(s: str) -> str:
    """Bỏ markdown và gộp khoảng trắng. **Giữ dấu**, xem `CUM_TOAN_APP` cho lý do.

    Chỉ bỏ `*` và backtick, tức đúng hai thứ chen vào giữa một cụm từ trong văn bản của repo này.
    Không bỏ `_`, vì `operation_key` và `vuln_class` đều mang nó.
    """
    s = s.replace("*", " ").replace("`", " ").lower()
    return re.sub(r"\s+", " ", s).strip()


def dau_hieu_toan_app(e: Any) -> tuple[str, ...]:
    """Các cụm từ trong `notes` cộng `title` nói rằng lỗ hổng này không thuộc một operation."""
    chu = chuan_hoa(f"{getattr(e, 'notes', '') or ''} {getattr(e, 'title', '') or ''}")
    return tuple(c for c in CUM_TOAN_APP if c in chu)


def khoa_bieu_dien_duoc(e: Any) -> bool:
    """Khoá `(lớp, operation, tham số)` có biểu diễn được dòng này hay không.

    `False` khi dòng mang dấu hiệu lỗ hổng mức app, hoặc khi nó có `operation_accept` khác rỗng.

    **Vì sao `operation_accept` khác rỗng cũng tính là không biểu diễn được:** trường đó tồn tại để
    nới một chốt, nên một dòng cần tới nó là một dòng mà khoá chính **không** đủ. Hai dòng duy nhất
    đang dùng nó, `vampi-11` và `expensr-13`, đều là lỗ hổng mức app, nên tiêu chí này và tiêu chí
    chữ chỉ cùng một thứ nhìn từ hai phía.

    `DA_SOAT` loại trừ những dòng mà người đọc đã kết luận là dương tính giả.
    """
    if getattr(e, "id", None) in DA_SOAT:
        return True
    if getattr(e, "operation_accept", ()):
        return False
    return not dau_hieu_toan_app(e)
