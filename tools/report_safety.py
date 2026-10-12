"""Ba hàm nhỏ phải có **trước khi** viết bất kỳ exporter nào.

`docs/PLAN.md` bảng "Chép gần như nguyên văn" liệt `strix/report/writer.py` với đúng ba hàm
này và ghi lý do: "báo cáo có trích nội dung do target kiểm soát". Đó là điểm mấu chốt. Tiêu
đề finding, `differential`, và thân response đều là chuỗi mà **mục tiêu** ảnh hưởng được,
và báo cáo của đồ án sẽ đem chúng đi xa: vào CSV mở bằng Excel, vào Markdown đọc trên
GitHub, vào phụ lục luận văn.

Nguồn: `vendor/strix/strix/report/writer.py:35-53` (`csv_safe`),
`:56-66` (`safe_fence`), `:201-221` (`atomic_write_text`).

Chép ý và viết lại, ba chỗ làm khác ghi trong từng docstring.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

# Ký tự mở đầu làm bảng tính coi ô đó là công thức và **chạy** nó khi mở file.
# Nguồn: `vendor/strix/strix/report/writer.py:29`.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_BACKTICK_RUN = re.compile(r"`+")


def csv_safe(value: object) -> str:
    """Trả về `value` dưới dạng một ô CSV mà bảng tính không coi là công thức.

    Excel, LibreOffice và Sheets **thực thi** ô bắt đầu bằng `=`, `+`, `-`, `@`, tab hoặc
    carriage return. Module `csv` của Python chỉ lo escape cú pháp CSV, nó không biết gì về
    công thức, nên giá trị đó tới ô nguyên vẹn và chạy khi mở file. Đây là CWE-1236.

    Vì sao nó chạm đồ án này: tiêu đề finding và `differential` trích nội dung từ mục tiêu
    đang bị kiểm thử, tức đúng loại đầu vào mà hàm này phòng.

    Cách vá chuẩn theo OWASP là thêm một dấu nháy đơn ở đầu. Excel hiện dấu nháy đó khi mở
    `.csv` trực tiếp, đó là chuyện hình thức, điểm chính là không có gì chạy.
    """
    text = str(value)
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return "'" + text
    return text


def safe_fence(content: str) -> str:
    """Trả về hàng rào backtick mà `content` không thoát ra được.

    Theo CommonMark, một khối code có hàng rào chỉ đóng bởi một dãy backtick **dài ít nhất
    bằng** dãy mở. Nội dung do model viết hoặc do mục tiêu ảnh hưởng, ví dụ một PoC hay một
    mẩu response, có thể chứa dãy ``` của chính nó. Nên mở bằng một hàng rào dài hơn dãy
    dài nhất bên trong đúng một backtick, và không bao giờ ngắn hơn ba.

    Không thoát được nghĩa là nội dung trích từ mục tiêu không chèn được Markdown vào báo
    cáo, ví dụ một link hay một ảnh trỏ ra ngoài.
    """
    dai_nhat = max((len(m.group()) for m in _BACKTICK_RUN.finditer(content)), default=0)
    return "`" * max(3, dai_nhat + 1)


def atomic_write_text(path: Path, payload: str) -> None:
    """Ghi `payload` vào `path` qua file tạm cùng thư mục rồi đổi tên, nguyên tử.

    `newline=""` tắt dịch ký tự xuống dòng để `payload` xuống đĩa đúng từng byte.

    Một chỗ làm khác Strix: bọc `os.replace` trong `try` và dọn file tạm nếu đổi tên hỏng.
    Strix để file tạm lại. Với đồ án này thì thư mục run là artifact nộp kèm luận văn, nên
    một file `.tmp` sót lại là một câu hỏi phải trả lời lúc bảo vệ.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        newline="",
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(payload)
        tam = Path(tmp.name)
    try:
        os.replace(tam, path)
    except OSError:
        tam.unlink(missing_ok=True)
        raise
