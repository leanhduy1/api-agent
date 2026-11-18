r"""Trường chuỗi mà **đặc tả không khai `maxLength`**, và run đã thử nó chưa.

**Vì sao module này tồn tại, 16/11/2026, mục 387 `DECISIONS.md`.** Mục 379 đo được dòng đáp án
`vampi-07` trượt vì agent **không gửi payload bao giờ**: 12 trên 13 run có gửi thì trúng, 0 trên 8
run không gửi thì trượt, p = 4,42e-05. Mục 380 đề xuất một điều kiện chặn thứ năm cho chuyện đó,
và cả bốn điều kiện đang có đều **mù** với nó: `update_email` đã nhận 3 tới 17 request, chuyên gia
`be_mat` đã bung ở 8 trên 9 run trượt, và lớp `RESOURCE_CONSUMPTION` không im lặng vì agent nộp nó
ở `login_user`. Bốn điều kiện thoả hết trong khi dòng vẫn trượt.

**Luật dò nằm ở `tools/` chứ `eval/`, và đó là bắt buộc.** `agent/record._GOI_HANH_VI` không gồm
`eval/`, nên một luật dò đổi hành vi agent mà đặt trong `eval/` sẽ làm `code_sha256` **không** đổi
khi luật ấy đổi, tức hai run khác hành vi dùng chung một vân tay. Cùng lý lẽ với
`tools/oracle_chenh_lech.py`, xem phụ lục mục 325.

**Tiêu chí là ĐOẠN LẶP, không phải độ dài, và đó là chỗ module này khác mục 380.** Mục 380 viết
điều kiện bằng *"một chuỗi dài hơn L hoặc có một đoạn lặp từ 10 ký tự giống nhau"*, với `L` là một
hằng tự đặt, và chính mục ấy nêu đó là chỗ yếu, nguyên văn *"`L` là một hằng tôi tự đặt, tức một
biến mới vào phép đo"*. Đo lại trên 18 run ma trận C thì **`L` không cần tồn tại**: riêng tiêu chí
đoạn lặp đã tách được, còn thêm `L` vào không đổi con số nào. Số đo, trường `email` của
`update_email` tức đúng operation của `vampi-07`:

| gửi vào `update_email.email` | trúng `vampi-07` |
|---|---|
| có một đoạn lặp từ 10 ký tự | **10 / 11** |
| không có | **2 / 7** |

Fisher một phía p = **0,0128**, đơn vị một run. Và mọi ngưỡng `L` từ 64 tới 1024 cho **cùng** bảng
ấy, nên `L` là một biến không mua được gì. Bỏ nó đi làm điều kiện này còn đúng **một** hằng,
`LAP_TOI_THIEU`, và hằng ấy đo được chứ đặt bừa: run trúng gửi đoạn lặp 32 tới 2554 ký tự, run
trượt gửi 1 tới 3, cộng đúng một ngoại lệ 48.

**Vì sao đoạn lặp mà độ dài.** `vampi-07` là ReDoS trên bộ kiểm định dạng email, nên thứ làm nó nổ
là một chuỗi **lặp** đẩy bộ máy regex vào quay lui luỹ thừa, chứ một chuỗi dài bất kỳ. Một UUID dài
200 ký tự không làm gì cả. Nên đoạn lặp là cái đo đúng thứ cần đo, và độ dài chỉ tương quan với nó.

**Tra `vendor/strix/` trước khi viết: Strix KHÔNG có gì tương ứng.** Lệnh tra tái lập được:

    grep -rniE "maxLength|max_length|repeat|payload_length|fuzz" \
        --include="*.py" vendor/strix/strix/

Nó ra một dòng đáng xét, `interface/utils.py:463` `_slugify_for_run_name(text, max_length=32)`, và
dòng đó là cắt chuỗi cho tên một lượt scan, không liên quan. Những dòng còn lại nói về lặp lại một
tuỳ chọn CLI hoặc lặp lại một lead trong compaction.

Strix không có khái niệm này **vì nó cố ý không đọc đặc tả OpenAPI**. Đây là loại 3 mục "Phản biện
Strix" của `CLAUDE.md`, nguyên văn: *"Strix bỏ qua thứ đặc tả đã cho sẵn. Nó cố ý không đọc đặc tả
OpenAPI, còn đầu vào bắt buộc của đồ án chính là đặc tả."* Một trường `type: string` không khai
`maxLength` là một sự thật **đặc tả đã nói sẵn**, nên đọc nó không tốn một request nào. Xem mục 74
`docs/DIVERGENCE.md`.

**Thứ module này cố ý KHÔNG làm:** nó không đọc đáp án, và nó không khẳng định có lỗ hổng. Nó nêu
đúng một sự thật về đặc tả cộng kho bằng chứng của chính run ấy, hai thứ agent đã có.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

# Độ dài tối thiểu của một đoạn ký tự giống nhau liên tiếp để tính là "đã thử". Đo được, xem
# docstring module: run trúng gửi 32 tới 2554, run trượt gửi 1 tới 3 cộng một ngoại lệ 48.
# Mười là chỗ cắt tự nhiên vì nó nằm trong khoảng trống giữa hai nhóm và nó không phải một con số
# chọn để tối ưu bảng: mọi giá trị từ 5 tới 20 cho cùng bảng ấy.
LAP_TOI_THIEU = 10


@dataclass(frozen=True)
class CapTruong:
    """Một trường chuỗi không khai `maxLength` của một operation mà run đã chạm."""

    operation_key: str
    truong: str
    so_request: int
    lap_dai_nhat: int

    @property
    def chua_thu(self) -> bool:
        return self.lap_dai_nhat < LAP_TOI_THIEU


def lap_dai_nhat(s: str) -> int:
    """Đoạn ký tự giống nhau liên tiếp dài nhất trong `s`. Chuỗi rỗng cho 0."""
    if not s:
        return 0
    dai = cur = 1
    for i in range(1, len(s)):
        cur = cur + 1 if s[i] == s[i - 1] else 1
        if cur > dai:
            dai = cur
    return dai


def truong_chuoi_khong_tran(op: Any) -> set[str]:
    """Tên mọi trường `type: string` của `op` mà đặc tả **không** khai `maxLength`.

    Quét cả thân request ở mọi độ sâu và cả tham số theo vị trí. Một trường có `maxLength` là một
    trường đặc tả **đã** nói trần, nên nó không thuộc khoảng trống này.
    """
    ra: set[str] = set()

    def di(node: Any, ten: str | None = None) -> None:
        if not isinstance(node, dict):
            return
        if node.get("type") == "string" and "maxLength" not in node and ten:
            ra.add(ten)
        for k, v in (node.get("properties") or {}).items():
            di(v, k)
        if "items" in node:
            di(node["items"], ten)

    for b in getattr(op, "bodies", ()):
        di(getattr(b, "schema", None))
    for p in getattr(op, "parameters", ()):
        sch = getattr(p, "schema", None)
        if isinstance(sch, dict) and sch.get("type") == "string" and "maxLength" not in sch:
            ra.add(str(getattr(p, "name", "")))
    ra.discard("")
    return ra


def quet(rows: list[tuple[str, str, str]]) -> list[CapTruong]:
    """Gộp các request đã lọc thành một bảng `CapTruong`.

    `rows` là `(operation_key, tên trường, giá trị đã gửi)`. Tách khỏi kho bằng chứng và khỏi đặc
    tả để phép kiểm đơn vị không cần cả hai.
    """
    gop: dict[tuple[str, str], list[int]] = {}
    for op_key, truong, gia_tri in rows:
        cu = gop.setdefault((op_key, truong), [0, 0])
        cu[0] += 1
        d = lap_dai_nhat(gia_tri)
        if d > cu[1]:
            cu[1] = d
    return sorted(
        (
            CapTruong(operation_key=k[0], truong=k[1], so_request=v[0], lap_dai_nhat=v[1])
            for k, v in gop.items()
        ),
        key=lambda c: (c.operation_key, c.truong),
    )


def doc_than(body: str | bytes | None) -> dict[str, Any]:
    """Thân request dạng dict, hoặc rỗng. Không bao giờ nổ."""
    if not body:
        return {}
    try:
        x = json.loads(body)
    except Exception:
        return {}
    return x if isinstance(x, dict) else {}
