"""Khoảng trống "trạng thái": thao tác ghi hay xoá mới thử ở đúng MỘT trạng thái của tài nguyên.

**Vì sao có, mục 413 `DECISIONS.md`.** Trên ba app giữ kín, một họ lỗ hổng trượt lặp lại: thao tác
đáng lẽ bị chặn khi tài nguyên đã sang một trạng thái khác (xoá báo cáo đã duyệt, sửa đơn đã giao).
Đo trên `runs/v21-do/expensr-full_v21-co_lo_hong`: ở lần chạy trượt, mọi `DELETE` báo cáo đều gửi
**trước** khi run thấy trạng thái duyệt đầu tiên, còn ở hai lần trúng thì có `DELETE` sau mốc đó.
Agent có đủ dữ kiện, chỉ không quay lại thử thao tác ghi ở trạng thái mới.

**Hai sự thật, cả hai agent đều đã có, không cái nào đến từ đáp án:**

1. Đặc tả khai một trường chuỗi có `enum` từ ba giá trị trở lên. Ba trở lên vì đó là hình dạng của
   một máy trạng thái. Enum hai giá trị thường là cờ hay kết quả (`success`, `fail`)
2. Kho bằng chứng của chính run ghi mỗi đối tượng (khoá `id`) đã mang giá trị nào của trường đó, và
   mỗi request ghi tham chiếu tới đối tượng nào ở thời điểm nào

**Nó KHÔNG khẳng định có lỗ hổng.** Nó nói một thao tác ghi đã được thử khi đối tượng ở trạng thái
A, run đã thấy đối tượng ở trạng thái B, mà thao tác đó chưa được thử ở B.

**Tra Strix trước khi viết.** `vendor/strix/strix/skills/vulnerabilities/business_logic.md` dạy
bằng chữ phép thử "state machine abuse" và "skip/reorder steps". Không có thành phần code nào tính
khoảng trống trạng thái từ dữ liệu: lệnh tra
`grep -rn "enum\\|state" vendor/strix/strix/report/coverage.py vendor/strix/strix/tools/finish/`
không ra khái niệm này. Lấy ý từ skill đó, còn phần tính bằng code là của đồ án, cùng lý lẽ với
`tools/truong_khong_tran.py`: chữ trong skill đã có mà agent vẫn bỏ, nên thứ còn thiếu là một sự
thật đo được đặt trước mặt nó lúc xin dừng.

**Chỗ yếu, nói trước:**

1. Chỉ nhận ra đối tượng qua khoá `id` trong response. App đặt tên khoá khác (`uuid`, `reportId`)
   thì đối tượng đó vô hình với module này. Chọn hẹp để ít báo nhầm
2. Trạng thái của đối tượng lấy từ lần đọc gần nhất **trước** request, nên một lần đổi trạng thái
   chưa được đọc lại thì module không biết
3. Tham chiếu tới đối tượng tìm theo giá trị: đoạn đường dẫn ứng với tham số đường dẫn, và khoá
   `x_id` của query hay thân mà `x` khớp tên đường dẫn. Một tham chiếu đặt tên lạ thì bị bỏ qua.
   Hai loại tài nguyên trùng `id` được tách bằng **họ đường dẫn** (đoạn tĩnh trước tham số đầu
   tiên), nên hai họ lồng nhau kiểu `/orders` và `/orders/return_order` coi là một loại
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

PHUONG_THUC_GHI = frozenset({"POST", "PUT", "PATCH", "DELETE"})
SO_GIA_TRI_TOI_THIEU = 3


@dataclass(frozen=True, slots=True)
class TruongTrangThai:
    ten: str
    gia_tri: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CapTrangThai:
    """Một thao tác ghi mới thử ở đúng một trạng thái, trong khi run đã thấy trạng thái khác."""

    operation_key: str
    method: str
    path: str
    truong: str
    da_thu: tuple[str, ...]
    da_thay: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation_key": self.operation_key,
            "method": self.method,
            "path": self.path,
            "truong": self.truong,
            "da_thu": list(self.da_thu),
            "da_thay": list(self.da_thay),
        }


def _duyet_schema(node: Any) -> Iterator[tuple[str, tuple[str, ...]]]:
    """Mọi cặp (tên thuộc tính, enum chuỗi) trong một schema đã nở `$ref`."""
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            for ten, con in props.items():
                if isinstance(con, dict):
                    en = con.get("enum")
                    if isinstance(en, list) and en and all(isinstance(x, str) for x in en):
                        yield str(ten), tuple(en)
        for v in node.values():
            yield from _duyet_schema(v)
    elif isinstance(node, list):
        for v in node:
            yield from _duyet_schema(v)


def truong_trang_thai(operations: Iterable[Any]) -> dict[str, TruongTrangThai]:
    """Trường trạng thái khai trong đặc tả: tên sang tập giá trị enum, từ ba giá trị trở lên.

    Đọc cả schema thân request lẫn schema response, vì một trường trạng thái có thể chỉ hiện ở
    response. Hai enum khác nhau cùng tên thì gộp tập giá trị.
    """
    gop: dict[str, set[str]] = {}
    for op in operations:
        nguon = [b.schema for b in getattr(op, "bodies", ())] + [
            r.schema for r in getattr(op, "responses", ())
        ]
        for sch in nguon:
            for ten, en in _duyet_schema(sch):
                if len(en) >= SO_GIA_TRI_TOI_THIEU:
                    gop.setdefault(ten, set()).update(en)
    return {t: TruongTrangThai(t, tuple(sorted(v))) for t, v in gop.items()}


def _doi_tuong(node: Any) -> Iterator[dict[str, Any]]:
    """Đối tượng ở **cấp ngoài cùng** của một response, không đi sâu.

    Gồm thân là một object, phần tử của thân là một mảng, và một lớp bọc: giá trị object hay mảng
    object của một thân không mang `id` (kiểu `{"orders": [...]}`). Không đi sâu hơn vì đối tượng
    lồng thường là tài nguyên **khác loại** (một báo cáo lồng người tạo của nó), và lấy trạng thái
    của nó gán cho `id` của nó là đúng chỗ đo được báo nhầm trên `runs/v21-do`.
    """
    if isinstance(node, list):
        yield from (x for x in node if isinstance(x, dict))
        return
    if not isinstance(node, dict):
        return
    yield node
    if "id" in node:
        return
    for v in node.values():
        if isinstance(v, dict):
            yield v
        elif isinstance(v, list):
            yield from (x for x in v if isinstance(x, dict))


def ho_duong_dan(op_path: str) -> tuple[str, ...]:
    """Các đoạn tĩnh của mẫu đường dẫn, đứng **trước** tham số đường dẫn đầu tiên.

    `/api/v1/reports/{id}/submit` và `/api/v1/reports` cùng họ `("api", "v1", "reports")`.
    """
    ra: list[str] = []
    for seg in op_path.strip("/").split("/"):
        if seg.startswith("{"):
            break
        if seg:
            ra.append(seg)
    return tuple(ra)


def _cung_ho(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    """Hai họ cùng loại tài nguyên khi họ này là tiền tố của họ kia."""
    n = min(len(a), len(b))
    return n > 0 and a[:n] == b[:n]


def _khoa_id(v: Any) -> str | None:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, int | str) and str(v).strip():
        return str(v)
    return None


def _goc_ten_id(ten: str) -> str:
    """`order_id` ra `order`, `reportId` ra `report`, `id` ra chuỗi rỗng."""
    for duoi in ("_id", "Id", "ID"):
        if ten.endswith(duoi) and len(ten) > len(duoi):
            return ten[: -len(duoi)].lower()
    return ""


def _ten_khop_ho(ten: str, op_path: str) -> bool:
    """Một khoá `x_id` chỉ trỏ tới tài nguyên cùng họ khi `x` khớp một đoạn tĩnh của đường dẫn.

    Đo được trên `runs/v21-do`: thân của `POST /orders` mang `coupon_id`, `user_id`, thân của
    `POST /api/v1/reports` mang `ownerId`. Đó là tham chiếu tới tài nguyên **khác loại**, và nhận
    chúng là gán trạng thái của một đơn hàng cho một mã giảm giá trùng số.
    """
    goc = _goc_ten_id(ten)
    if not goc:
        return False
    return any(
        seg.lower().startswith(goc)
        for seg in op_path.strip("/").split("/")
        if seg and "{" not in seg
    )


def tham_chieu(op_path: str, url_path: str, body: bytes) -> set[str]:
    """Giá trị trong một request có thể là `id` của một đối tượng.

    Ba nguồn: đoạn đường dẫn đứng ở vị trí `{tham_so}` của mẫu đường dẫn trong đặc tả, giá trị
    query, và trường cấp một của thân JSON. Với query và thân, chỉ nhận khoá `x_id` mà `x` khớp một
    đoạn tĩnh của đường dẫn, xem `_ten_khop_ho`.
    """
    ra: set[str] = set()
    tach = urlsplit(url_path)
    mau = [s for s in op_path.strip("/").split("/")]
    that = [s for s in tach.path.strip("/").split("/")]
    if len(mau) == len(that):
        for m, t in zip(mau, that, strict=True):
            if m.startswith("{") and m.endswith("}") and t:
                ra.add(t)
    for k, v in parse_qsl(tach.query):
        if v and (k == "id" or _ten_khop_ho(k, op_path)):
            ra.add(v)
    try:
        than = json.loads(body) if body else None
    except (ValueError, UnicodeDecodeError):
        than = None
    if isinstance(than, dict):
        # Trường `id` trần trong thân của một operation **không** có tham số đường dẫn là một lần
        # tạo mới kèm `id` tự đặt (phép thử gán thuộc tính), không phải một tham chiếu tới đối
        # tượng có sẵn. Đo được trên `runs/v21-do/expensr-full_v21-co_lo_hong`: không bỏ thì
        # `POST /api/v1/reports` hiện ở cả ba lần chạy như một khoảng trống trạng thái.
        co_tham_so_duong_dan = any(m.startswith("{") for m in mau)
        for k, v in than.items():
            k = str(k)
            if k == "id":
                if not co_tham_so_duong_dan:
                    continue
            elif not _ten_khop_ho(k, op_path):
                continue
            if (kid := _khoa_id(v)) is not None:
                ra.add(kid)
    return ra


@dataclass(slots=True)
class _TrangThaiChay:
    # (họ, trường, id) sang trạng thái đọc được gần nhất
    hien: dict[tuple[tuple[str, ...], str, str], str] = field(default_factory=dict)
    # (họ, trường) sang mọi trạng thái đã đọc được ở họ đó
    da_thay: dict[tuple[tuple[str, ...], str], set[str]] = field(default_factory=dict)
    da_thu: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    op_info: dict[str, tuple[str, str]] = field(default_factory=dict)


def quet(
    truong: dict[str, TruongTrangThai],
    su_kien: Iterable[tuple[str, Any]],
) -> list[CapTrangThai]:
    """Tính khoảng trống từ dãy sự kiện theo thứ tự thời gian.

    `su_kien` là dãy `("request", (op_key, method, op_path, url_path, body))` hoặc
    `("response", (op_path, than_json))`, xếp theo id tăng dần, mỗi response đứng sau request của
    nó. Một request ghi được tính với trạng thái **đã đọc được trước nó**, nên response của chính
    nó không đếm. "Thử ở trạng thái B" nghĩa là lúc gửi, đối tượng đã ở B.
    """
    if not truong:
        return []
    st = _TrangThaiChay()
    for loai, data in su_kien:
        if loai == "response":
            op_path_doc, than = data
            ho = ho_duong_dan(op_path_doc)
            for d in _doi_tuong(than):
                kid = _khoa_id(d.get("id"))
                if kid is None:
                    continue
                for ten, tt in truong.items():
                    v = d.get(ten)
                    if isinstance(v, str) and v in tt.gia_tri:
                        st.hien[(ho, ten, kid)] = v
                        st.da_thay.setdefault((ho, ten), set()).add(v)
        elif loai == "request":
            op_key, method, op_path, url_path, body = data
            if str(method).upper() not in PHUONG_THUC_GHI:
                continue
            ho_ghi = ho_duong_dan(op_path)
            for kid in tham_chieu(op_path, url_path, body):
                for (ho, ten, k), v in list(st.hien.items()):
                    if k != kid or not _cung_ho(ho, ho_ghi):
                        continue
                    st.da_thu.setdefault((op_key, ten), set()).add(v)
                    st.op_info[op_key] = (str(method).upper(), op_path)
    ra: list[CapTrangThai] = []
    for (op_key, ten), thu in sorted(st.da_thu.items()):
        method, path = st.op_info[op_key]
        ho_ghi = ho_duong_dan(path)
        thay: set[str] = set()
        for (ho, t), vs in st.da_thay.items():
            if t == ten and _cung_ho(ho, ho_ghi):
                thay |= vs
        if len(thu) == 1 and len(thay - thu) >= 1:
            ra.append(
                CapTrangThai(
                    operation_key=op_key,
                    method=method,
                    path=path,
                    truong=ten,
                    da_thu=tuple(sorted(thu)),
                    da_thay=tuple(sorted(thay)),
                )
            )
    return ra
