"""Rào chắn thao tác phá huỷ, đặt ở proxy để áp cho cả request của shell và của agent con.

**Vì sao file này tồn tại, 29/11/2026.** Đề cương mục tiêu 4 liệt "chặn thao tác phá hủy dữ liệu"
trong phần khung, và báo cáo demo gửi giảng viên ghi nó là việc còn dở. Người học chốt cùng ngày,
mục 407 `DECISIONS.md`: làm, mức độ do người cài chọn theo độ khả thi.

**Mức đã chọn.** Hai chế độ, một tập luật:

- `ghi_nhan`: không chặn, chỉ ghi mỗi request phá huỷ vào bảng `pha_huy` của kho. Dùng khi đo trên
  lab của nhóm, vì một số dòng đáp án **là** thao tác phá huỷ, ví dụ `vampi-10` xoá sạch cơ sở dữ
  liệu không cần token. Chặn chúng thì agent không chứng minh được, và số đo của chương 4 mất nghĩa
- `chan`: chặn tại proxy, trả 403 kèm lý do đọc được, trừ khi đối tượng bị xoá do chính lần chạy
  này tạo ra. Mặc định của công cụ khi file cấu hình không khai, vì người dùng chạy trên hệ thống có
  dữ liệu thật là người cần nó

**Thế nào là phá huỷ.** Suy từ đặc tả lúc dựng run, không đoán lúc chạy:

1. Mọi operation có method `DELETE`
2. Operation đặc tả khai `x-destructive: true`
3. Operation mà đường dẫn hoặc `operationId` chứa một từ khoá khởi tạo lại hoặc xoá hàng loạt, ví
   dụ `createdb`, `reset`, `drop`, `purge`. `GET /createdb` của VAmPI là ví dụ: method an toàn mà
   xoá sạch dữ liệu

**Ngoại lệ "do chính mình tạo".** Một `DELETE` được cho qua khi **mọi** đoạn đường dẫn ứng với tham
số của mẫu đều là giá trị đã xuất hiện trong thân request hoặc response của một lần ghi thành công
trước đó trong cùng kho. Ví dụ agent đăng ký `user_x` rồi xoá `user_x`. Operation không có tham số
đường dẫn, như `/createdb`, không bao giờ được miễn.

**Chỗ yếu, nói trước:**

1. Từ khoá là heuristic. Một endpoint phá huỷ đặt tên lạ sẽ lọt, một endpoint vô hại tên trùng
   từ khoá sẽ bị chặn. Bù bằng `x-destructive` và danh sách khai tay trong cấu hình
2. `PUT` và `PATCH` ghi đè dữ liệu nhưng không bị coi là phá huỷ. Chặn chúng thì agent không thử
   được BOLA mức ghi, mà đó là lớp lỗi phổ biến nhất. Chúng vào sổ tác dụng phụ để người dùng dọn
3. Ngoại lệ "tự tạo" so **giá trị**, không so định danh tài nguyên thật. Một giá trị trùng tình cờ,
   ví dụ id `1`, có thể mở cửa cho xoá một đối tượng của người khác có cùng id. Vì vậy giá trị số
   nhỏ hơn 1000 và chuỗi ngắn hơn 3 ký tự không được tính

Đã tra Strix: `vendor/strix/strix/tools/proxy/` và `strix/core/` không có cơ chế chặn method hay
operation phá huỷ nào. Strix dựa vào lời dặn trong prompt. Lệnh tra:
`grep -rni "destructive\\|DELETE" vendor/strix/strix/tools/proxy vendor/strix/strix/core`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

CHE_DO_GHI_NHAN = "ghi_nhan"
CHE_DO_CHAN = "chan"
CHE_DO = (CHE_DO_GHI_NHAN, CHE_DO_CHAN)

QUYET_DINH_GHI_NHAN = "ghi_nhan"
QUYET_DINH_CHAN = "chan"
QUYET_DINH_TU_TAO = "cho_qua_tu_tao"

_TU_KHOA = re.compile(
    r"(createdb|create_db|initdb|init_db|resetdb|reset_db|reset|drop|purge|wipe|truncate|flush"
    r"|delete_all|deleteall|xoa_het)",
    re.IGNORECASE,
)
_SO_NHO_NHAT = 1000
_CHUOI_NGAN_NHAT = 3


@dataclass(frozen=True, slots=True)
class MauPhaHuy:
    """Một operation phá huỷ, suy từ đặc tả."""

    method: str
    path: str  # mẫu của đặc tả, ví dụ `/users/v1/{username}`
    ly_do: str

    def to_json(self) -> list[str]:
        return [self.method, self.path, self.ly_do]

    @classmethod
    def from_json(cls, x: Sequence[str]) -> MauPhaHuy:
        return cls(str(x[0]).upper(), str(x[1]), str(x[2]))


def mau_tu_spec(
    operations: Iterable[Any], them: Iterable[str] = (), raw_doc: dict[str, Any] | None = None
) -> list[MauPhaHuy]:
    """Danh sách mẫu phá huỷ của một đặc tả.

    `operations` là `tools.spec.Operation`, hoặc bất kỳ object có `method`, `path` và `key`.
    `them` là danh sách khoá operation người dùng khai tay trong cấu hình. `raw_doc` là tài liệu
    OpenAPI gốc, để đọc phần mở rộng `x-destructive` mà `Operation` không giữ.
    """
    tay = set(them)
    paths = (raw_doc or {}).get("paths") or {}
    ra: list[MauPhaHuy] = []
    for op in operations:
        method = str(op.method).upper()
        raw = (paths.get(op.path) or {}).get(method.lower()) or {}
        if op.key in tay:
            ly_do = "operation khai phá huỷ trong cấu hình"
        elif method == "DELETE":
            ly_do = "phương thức DELETE"
        elif isinstance(raw, dict) and raw.get("x-destructive") is True:
            ly_do = "đặc tả khai x-destructive"
        elif _TU_KHOA.search(op.path) or _TU_KHOA.search(op.key or ""):
            ly_do = "khởi tạo lại hoặc xoá hàng loạt dữ liệu, suy từ tên operation"
        else:
            continue
        ra.append(MauPhaHuy(method, op.path, ly_do))
    return ra


def _doan(path: str) -> list[str]:
    return [s for s in urlsplit(path).path.split("/") if s]


def _la_tham_so(doan_mau: str) -> bool:
    return doan_mau.startswith("{") and doan_mau.endswith("}")


def khop(method: str, path: str, mau: Sequence[MauPhaHuy]) -> MauPhaHuy | None:
    """Mẫu phá huỷ mà request này rơi vào, hoặc `None`. Khớp cụ thể nhất thắng."""
    thuc = [unquote(s) for s in _doan(path)]
    tot: MauPhaHuy | None = None
    diem_tot = -1
    for m in mau:
        if m.method != method.upper():
            continue
        dm = _doan(m.path)
        if len(dm) != len(thuc):
            continue
        if all(_la_tham_so(a) or a == b for a, b in zip(dm, thuc, strict=True)):
            diem = sum(1 for a in dm if not _la_tham_so(a))
            if diem > diem_tot:
                tot, diem_tot = m, diem
    return tot


def gia_tri_tu_tao(than: Iterable[bytes | None]) -> set[str]:
    """Mọi giá trị vô hướng đủ đặc trưng trong các thân JSON của lần ghi thành công."""
    ra: set[str] = set()

    def di(x: Any) -> None:
        if isinstance(x, dict):
            for v in x.values():
                di(v)
        elif isinstance(x, list):
            for v in x:
                di(v)
        elif isinstance(x, bool) or x is None:
            return
        elif isinstance(x, int) and x >= _SO_NHO_NHAT:
            ra.add(str(x))
        elif isinstance(x, str) and len(x) >= _CHUOI_NGAN_NHAT:
            ra.add(x)

    for b in than:
        if not b:
            continue
        try:
            di(json.loads(b))
        except (ValueError, UnicodeDecodeError):
            continue
    return ra


def la_doi_tuong_tu_tao(path: str, mau: MauPhaHuy, tap: set[str]) -> bool:
    """Mọi đoạn tham số của đường dẫn đều là giá trị do chính lần chạy tạo ra."""
    dm = _doan(mau.path)
    thuc = [unquote(s) for s in _doan(path)]
    tham_so = [b for a, b in zip(dm, thuc, strict=False) if _la_tham_so(a)]
    return bool(tham_so) and all(t in tap for t in tham_so)


def kiem_che_do(che_do: str) -> str:
    if che_do not in CHE_DO:
        raise ValueError(f"pha_huy phai la mot trong {CHE_DO}, nhan {che_do!r}")
    return che_do
