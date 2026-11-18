r"""Phần THUẦN của phép dò oracle chênh lệch: cặp request đổi đúng một trường đầu vào mà server
trả hai thông báo đóng hộp khác nhau dưới cùng mã trạng thái.

**Vì sao phần thuần nằm ở `tools/` chứ `eval/`, phụ lục mục 325 `DECISIONS.md` ngày 09/11/2026.**

`agent/record._GOI_HANH_VI` là `("agent", "backends", "tools", "proxy", "sandbox")`. **`eval` không
có trong đó**, cố ý, vì `eval/` là phép đo nên nó phải đứng ngoài `code_sha256` để thêm một thước
không làm 125 run cũ mất tính so sánh.

Nên nếu `agent/cua_chot.py` gọi thẳng `eval/oracle_chenh_lech.py` thì **sửa một luật dò sẽ đổi hành
vi của agent mà `code_sha256` không đổi**. Hai run chạy hai luật dò khác nhau khai cùng một vân
tay, và `eval/ma_tran.BAT_BIEN_GIUA_O` **không kêu**. Đó đúng lỗ hở ghi ngày 19/10/2026 về
`sandbox/Dockerfile`, nguyên văn ở `agent/record.py:59`: *"hai run cùng mã Python mà một chạy
`python:3.12-slim` và một chạy Kali có **cùng** vân tay"*.

Chia việc: file này giữ **luật dò**, `eval/oracle_chenh_lech.py` giữ **tầng hiện vật và báo cáo**,
tức đọc `evidence.sqlite`, đọc `findings.json`, dựng câu cảnh báo, CLI. Cùng khuôn với
`tools/cung_ho.py`, thứ cả hai bên dùng.

**Sáu luật, mỗi luật kèm lý do đo được.** Thiếu luật nào thì thước ra nhiễu, và cả sáu đều đã thử
thiếu một lần trong lúc hiệu chuẩn ngày 09/11/2026:

1. **Bỏ `source='infra'`.** Request 1 tới 3 của **mọi** run là lượt đăng nhập lấy danh tính do
   harness tự gửi, và chúng khác nhau đúng một trường `username` với response khác nhau đúng
   trường `auth_token`. Không lọc thì mọi run có một nhóm oracle giả ngay ở ba dòng đầu
2. **Cùng mã trạng thái.** Khác mã là hai **loại** kết cục khác nhau, và chuyện đó bình thường
3. **Cùng tập khoá thân response.** Khác tập khoá cũng là khác loại kết cục: đăng nhập thành công
   có thêm khoá `auth_token`, còn thất bại thì không
4. **Thân response khác nhau.** Giống hệt thì không có chênh lệch nào để đọc, và đó chính là hình
   dạng của **bản đã vá**: hai nhánh thất bại gộp về cùng một câu
5. **Đổi đúng MỘT trường đầu vào.** Đổi hai trường thì không quy được chênh lệch về trường nào, và
   đó chính là lý do `tools/finding.py:585` đòi cặp đối chứng đổi đúng một thứ
6. **Mọi giá trị khác nhau phía response phải ĐÓNG HỘP**, tức chính giá trị ấy xuất hiện từ hai
   lần trở lên trong run. Không có luật này thì hai lượt đăng nhập thành công của hai người dùng
   khác nhau thành một oracle, vì `auth_token` của chúng khác nhau

**Nó không biết gì về đáp án**, và đó là điều kiện để dùng được trên tập giữ kín: không chỗ nào
trong file này nhắc tên app, tên lớp lỗ hổng, hay một đường dẫn cụ thể. Khoá bằng
`tests/test_oracle_chenh_lech.py::TestKhongBietGiVeDapAn`, phép kiểm ấy soi **cả hai** file.

**Đã tra `vendor/strix/`, 09/11/2026:**

    grep -rlniE "oracle|differential|differ" vendor/strix/strix --include='*.py'
    grep -niE "oracle|differential" vendor/strix/strix/tools/proxy/tools.py

Chỗ duy nhất có chữ `differential` là `vendor/strix/strix/report/coverage.py:129`, và nó là một
**từ khoá tra văn bản** trong bảng gán nhãn lớp lỗ hổng cho báo cáo, không phải một phép tính trên
kho request. Còn `vendor/strix/strix/tools/proxy/tools.py` cho model ba tool `list_requests`,
`view_request`, `repeat_request`, tức nó **đưa kho thô cho model tự so**. Không chép, và chỗ khác
đáng ghi: đó đúng **loại 2** của luật "phản biện Strix" trong `CLAUDE.md`, một con số tính được
bằng máy mà lại đến từ lời khai của model.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# Bậc `source` của request do harness tự gửi để lấy danh tính. Xem luật 1 trong docstring.
NGUON_HA_TANG = "infra"

# Một giá trị phía response tính là **đóng hộp** khi nó xuất hiện từ ngần này lần trở lên trong
# run. Hai là ngưỡng thấp nhất có nghĩa: một giá trị chỉ xuất hiện một lần thì không phân biệt
# được "thông báo soạn sẵn" với "token sinh ra một lần".
LAN_TOI_THIEU_DONG_HOP = 2

# Từ ngần này lớp kết cục trở lên thì một operation đáng có một cặp đối chứng. Hai là ngưỡng thấp
# nhất có nghĩa: một lớp thì không có gì để so.
LOP_TOI_THIEU_DANG_CO_CAP = 2


def chuan_duong_dan(duong_dan: str) -> str:
    """Bỏ query và gộp mọi đoạn toàn chữ số thành `{id}`.

    Gộp theo id vì hai request tới `/x/1` và `/x/2` là **cùng** một operation, và phép so của thước
    này là phép so trong một operation. Không dùng `tools.spec` để nối sang `operation_key`: thước
    này phải chạy được trên một thư mục run mà không cần đặc tả, vì nó cũng dùng để chẩn đoán run
    cũ.
    """
    return re.sub(r"/\d+(?=/|$)", "/{id}", duong_dan.split("?")[0])


@dataclass(frozen=True)
class DongKho:
    """Một dòng kho đã ghép request với response. Đơn vị đầu vào của `tim_nhom`."""

    request_id: int
    method: str
    duong_dan: str
    danh_tinh: str
    nguon: str
    status: int
    than_vao: Mapping[str, Any]
    than_ra: Mapping[str, Any]


@dataclass(frozen=True)
class NhomOracle:
    """Một `(operation, danh tính, trường đầu vào, các khoá response khác nhau)` kèm mọi cặp."""

    method: str
    duong_dan: str
    danh_tinh: str
    truong_vao: str
    khoa_ra: tuple[str, ...]
    cap: tuple[tuple[int, int], ...]
    duoc_dan: bool

    def mot_dong(self) -> str:
        trang_thai = "da duoc finding dan" if self.duoc_dan else "CHUA finding nao dan"
        return (
            f"{self.method} {self.duong_dan} nhu `{self.danh_tinh}`: doi truong "
            f"`{self.truong_vao}` thi `{'`, `'.join(self.khoa_ra)}` cua response doi, "
            f"{len(self.cap)} cap, {trang_thai}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "duong_dan": self.duong_dan,
            "danh_tinh": self.danh_tinh,
            "truong_vao": self.truong_vao,
            "khoa_ra": list(self.khoa_ra),
            "so_cap": len(self.cap),
            "cap": [list(c) for c in self.cap],
            "duoc_dan": self.duoc_dan,
        }


@dataclass(frozen=True)
class LopKetCuc:
    """Số **lớp kết cục đóng hộp** mà agent đã quan sát ở một `(operation, danh tính)`.

    Khác `NhomOracle`: cái này **không** đòi cặp nào. Nó trả lời *"agent đã thấy bao nhiêu hành vi
    phân biệt được của operation này"*, còn `NhomOracle` trả lời *"agent có cặp đối chứng hợp lệ
    chưa"*.

    Hình dạng `thieu_cap_sach` là **nhóm B**, và nó là chỗ nghẽn đo được. Số đo nằm ở docstring
    module và ở mục 324 `DECISIONS.md`, không nhắc lại ở đây: thân file này phải sạch tên app và
    tên lớp lỗ hổng, và `tests/test_oracle_chenh_lech.py::TestKhongBietGiVeDapAn` khoá chuyện đó
    bằng máy. Chính nó đã bắt bản đầu của đoạn này.
    """

    method: str
    duong_dan: str
    danh_tinh: str
    so_lop: int
    co_cap_sach: bool

    @property
    def thieu_cap_sach(self) -> bool:
        return self.so_lop >= LOP_TOI_THIEU_DANG_CO_CAP and not self.co_cap_sach

    def mot_dong(self) -> str:
        return (
            f"{self.method} {self.duong_dan} nhu `{self.danh_tinh}`: {self.so_lop} lop ket cuc "
            f"phan biet duoc, "
            + ("co" if self.co_cap_sach else "KHONG co")
            + " cap doi chung doi dung mot truong"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "duong_dan": self.duong_dan,
            "danh_tinh": self.danh_tinh,
            "so_lop": self.so_lop,
            "co_cap_sach": self.co_cap_sach,
            "thieu_cap_sach": self.thieu_cap_sach,
        }


def _gia_tri_dong_hop(bang: Iterable[DongKho]) -> Counter[tuple[str, str]]:
    """Đếm `(khoá, giá trị)` của thân response trên **toàn run**, để áp luật 6.

    Chỉ đếm giá trị vô hướng: một giá trị lồng nhau không so bằng `json.dumps` được một cách ổn
    định, vì thứ tự khoá của dict phụ thuộc thứ tự chèn.
    """
    dem: Counter[tuple[str, str]] = Counter()
    for d in bang:
        for k, v in d.than_ra.items():
            if isinstance(v, str | int | float | bool) or v is None:
                dem[(k, json.dumps(v, ensure_ascii=False, sort_keys=True))] += 1
    return dem


def _dong_hop(dem: Counter[tuple[str, str]], khoa: str, gia_tri: Any) -> bool:
    v = json.dumps(gia_tri, ensure_ascii=False, sort_keys=True)
    return dem.get((khoa, v), 0) >= LAN_TOI_THIEU_DONG_HOP


def tim_nhom(bang: Sequence[DongKho], da_dan: Iterable[int] = ()) -> tuple[NhomOracle, ...]:
    """Thuần, không đọc file. Sáu luật ở docstring module được áp **đúng theo thứ tự đã ghi**."""
    ids = set(da_dan)
    # Luật 1.
    sach = [d for d in bang if d.nguon != NGUON_HA_TANG]
    dem = _gia_tri_dong_hop(sach)

    theo_op: dict[tuple[str, str, str], list[DongKho]] = defaultdict(list)
    for d in sach:
        theo_op[(d.method, chuan_duong_dan(d.duong_dan), d.danh_tinh)].append(d)

    gom: dict[tuple[str, str, str, str, tuple[str, ...]], list[tuple[int, int]]] = defaultdict(list)
    for (method, duong_dan, danh_tinh), muc in theo_op.items():
        for i in range(len(muc)):
            for j in range(i + 1, len(muc)):
                a, b = muc[i], muc[j]
                if a.status != b.status:  # luật 2
                    continue
                if set(a.than_ra) != set(b.than_ra):  # luật 3
                    continue
                if dict(a.than_ra) == dict(b.than_ra):  # luật 4
                    continue
                if set(a.than_vao) != set(b.than_vao):
                    continue
                khac_vao = [k for k in a.than_vao if a.than_vao[k] != b.than_vao[k]]
                if len(khac_vao) != 1:  # luật 5
                    continue
                khac_ra = tuple(sorted(k for k in a.than_ra if a.than_ra[k] != b.than_ra[k]))
                if not all(  # luật 6
                    _dong_hop(dem, k, a.than_ra[k]) and _dong_hop(dem, k, b.than_ra[k])
                    for k in khac_ra
                ):
                    continue
                gom[(method, duong_dan, danh_tinh, khac_vao[0], khac_ra)].append(
                    (a.request_id, b.request_id)
                )

    ra = []
    for (method, duong_dan, danh_tinh, truong_vao, khoa_ra), cap in sorted(gom.items()):
        ra.append(
            NhomOracle(
                method=method,
                duong_dan=duong_dan,
                danh_tinh=danh_tinh,
                truong_vao=truong_vao,
                khoa_ra=khoa_ra,
                cap=tuple(sorted(cap)),
                duoc_dan=any(a in ids or b in ids for a, b in cap),
            )
        )
    return tuple(ra)


def tim_lop_ket_cuc(
    bang: Sequence[DongKho], nhom: Sequence[NhomOracle] = ()
) -> tuple[LopKetCuc, ...]:
    """Thuần. Đếm lớp kết cục đóng hộp mỗi `(operation, danh tính)`. Xem `LopKetCuc`.

    **Chữ ký của một lớp kết cục bỏ mọi giá trị KHÔNG đóng hộp.** Đó là chỗ quyết định: hai lượt
    đăng nhập thành công của hai người dùng khác nhau có `auth_token` khác nhau, và nếu token vào
    chữ ký thì mỗi lượt thành công thành một lớp riêng, nên một run 20 lượt ra 20 lớp. Bỏ giá trị
    không đóng hộp thì chúng gộp lại thành **một** lớp "thành công", đúng như người đọc hiểu.
    """
    sach = [d for d in bang if d.nguon != NGUON_HA_TANG]
    dem = _gia_tri_dong_hop(sach)
    lop: dict[tuple[str, str, str], set[tuple[Any, ...]]] = defaultdict(set)
    for d in sach:
        chu_ky = (
            d.status,
            tuple(sorted(d.than_ra)),
            tuple(
                sorted(
                    (k, json.dumps(d.than_ra[k], ensure_ascii=False, sort_keys=True))
                    for k in d.than_ra
                    if _dong_hop(dem, k, d.than_ra[k])
                )
            ),
        )
        lop[(d.method, chuan_duong_dan(d.duong_dan), d.danh_tinh)].add(chu_ky)
    co_cap = {(n.method, n.duong_dan, n.danh_tinh) for n in nhom}
    return tuple(
        LopKetCuc(
            method=k[0],
            duong_dan=k[1],
            danh_tinh=k[2],
            so_lop=len(v),
            co_cap_sach=k in co_cap,
        )
        for k, v in sorted(lop.items())
    )


def doc_json(b: Any) -> Any:
    """Nhận cả `bytes` và `str`, trả `None` khi không phải JSON.

    Kho thật khai `body blob` nên sqlite trả `bytes`, nhưng cùng một cột nhận một chuỗi Python thì
    sqlite lưu nó thành TEXT và trả lại `str`. Chỉ xử `bytes` thì mọi dòng của một kho dựng trong
    phép kiểm bị bỏ, và thước trả rỗng **một cách im lặng**.
    """
    if b is None:
        return None
    try:
        if isinstance(b, str):
            return json.loads(b)
        return json.loads(bytes(b).decode("utf-8", "replace"))
    except Exception:
        return None
