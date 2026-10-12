r"""Đồ thị quan hệ tài nguyên, suy từ đặc tả OpenAPI bằng code.

Ô làn A tuần 4 của `docs/PLAN.md`. Câu của plan ở chặng 2: "Đồ thị quan hệ tài nguyên (MT3).
Suy ra từ ba nguồn theo độ tin cậy giảm dần: trùng tên trường giữa response schema của
operation này và path parameter của operation kia, cùng tên schema trong `components/schemas`,
rồi quy ước đặt tên. Đây là thứ ZAP và Schemathesis không có, nên là chỗ đáng khoe."

**Vì sao nó tính bằng code chứ để model tự dựng.** `prompts/blocks/resource_graph.md` đã dạy
model tự dựng bản đồ đó bằng đầu, và khối prompt ấy tự ghi trong chú thích rằng "đồ thị tính
bằng code là việc của tuần 4, khi `tools/` có module đồ thị thật thì khối này sẽ trỏ sang tool
đó". Lý do đổi không phải tiện: một bản đồ do model tự dựng là **lời khai**, nó không đếm được
và không lặp lại được giữa hai run, nên nó không vào bảng nào của chương 5 được. Một bản đồ
tính từ đặc tả thì hai run cùng app ra cùng một đồ thị, và nó so sánh được với công cụ khác.

Tra Strix, 04/10/2026, lệnh tra tái lập được:

    grep -rl "resource_graph\|resource_map\|endpoint_graph" vendor/strix/strix/

Ra **rỗng**. Strix không có gì tương đương, và lý do là lý do về **loại bài toán** chứ về chất
lượng: Strix cố ý không đọc đặc tả OpenAPI, nó dò từ traffic và từ mã nguồn. Không có đặc tả
thì không có `components/schemas` để so tên trường, nên nguồn tin cậy nhất của module này
không tồn tại trong thế giới của Strix. Đây đúng loại 3 mục "Phản biện Strix" của `CLAUDE.md`,
"Strix bỏ qua thứ đặc tả đã cho sẵn", và nó là một trong vài chỗ đồ án có thứ Strix không có.

**Ba nguồn, và nguồn nào cũng phải tự khai nó là nguồn nào.** `Canh.nguon` bắt buộc. Trộn một
cạnh chắc chắn với một cạnh đoán theo tên vào cùng một danh sách là chỗ hỏng tệ nhất, cùng lý
lẽ mà `vendor/strix/strix/report/coverage.py` dùng khi tách `agent_reported` khỏi
`machine_observed`: "conflating the two would be the worst possible failure".

**Chỗ yếu của module này, nói ra chứ không che.** Nó dò theo **tên**, nên nó không thấy quan hệ
nào mà đặc tả đặt tên khác nhau ở hai đầu, ví dụ response trả `owner` còn path param tên `uid`.
Nó cũng không thấy quan hệ chỉ lộ ra lúc chạy. Dấu hiệu phải mở rộng: nếu ở tuần 6 có một dòng
đáp án lớp BOLA mà đồ thị không có cạnh nào dẫn tới operation của nó, thì cách dò theo tên đang
hụt đúng chỗ nó tồn tại để phục vụ.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from tools.spec import Operation, Spec

# Ba nguồn, xếp theo độ tin cậy **giảm dần**, đúng thứ tự câu của plan. Thứ tự này không phải
# trang trí: `dung_do_thi` dùng nó để khử một cặp suy được từ nhiều nguồn, giữ nguồn mạnh nhất.
NGUON_TIN_CAY: tuple[str, ...] = ("truong_response", "ten_schema", "quy_uoc_ten")

# Tên quá phổ biến để một mình nó chứng minh quan hệ. `id` xuất hiện trong gần như mọi schema,
# nên nối theo nó mà không xét tài nguyên sẽ sinh rác nhiều hơn tín hiệu.
# Thêm `uid`, `gid`, `pk`, `slug` ngày 04/10/2026: một phép kiểm mới cho thấy `uid` lọt qua
# ngoại lệ của nguồn 1 và nối được `/community` sang `/identity`, tức đúng loại rác mà danh
# sách này tồn tại để chặn. Tiêu chí vào danh sách: tên **không nói nó thuộc tài nguyên nào**.
TEN_CHUNG = frozenset(
    {"id", "uuid", "uid", "gid", "pk", "slug", "key", "code", "name", "type", "status", "value"}
)


@dataclass(frozen=True, slots=True)
class Canh:
    """Một quan hệ: định danh `qua` ra khỏi `tu` và đi vào `den`."""

    tu: str
    den: str
    qua: str
    nguon: str

    @property
    def do_tin_cay(self) -> int:
        """Nhỏ hơn là tin cậy hơn. Dùng để sắp xếp và để khử trùng."""
        return NGUON_TIN_CAY.index(self.nguon)


@dataclass(frozen=True, slots=True)
class DoThi:
    # Tài nguyên -> danh sách khoá operation chạm tới nó.
    tai_nguyen: dict[str, tuple[str, ...]]
    # Khoá operation -> các path param của nó, kèm kiểu.
    dinh_danh: dict[str, tuple[tuple[str, str], ...]]
    canh: tuple[Canh, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tai_nguyen": {k: list(v) for k, v in self.tai_nguyen.items()},
            "dinh_danh": {k: [list(x) for x in v] for k, v in self.dinh_danh.items()},
            "canh": [{"tu": c.tu, "den": c.den, "qua": c.qua, "nguon": c.nguon} for c in self.canh],
        }

    def tom_tat(self) -> str:
        """Bản đồ dạng chữ, đủ ngắn để nhét vào prompt.

        Mỗi cạnh **in kèm nguồn**. Một cạnh suy từ quy ước đặt tên mà trông giống một cạnh suy
        từ schema sẽ làm agent tiêu ngân sách request vào một quan hệ không có thật, và nó
        không có cách nào biết để hạ mức tin.
        """
        dong: list[str] = []
        for tn in sorted(self.tai_nguyen):
            dong.append(f"## {tn}")
            for key in self.tai_nguyen[tn]:
                dd = self.dinh_danh.get(key, ())
                mo_ta = ", ".join(f"{n}:{t}" for n, t in dd) if dd else "không có định danh"
                dong.append(f"- {key} ({mo_ta})")
        if self.canh:
            dong.append("")
            dong.append("## Cạnh nối, xếp theo độ tin cậy giảm dần")
            # Gộp theo `(định danh, nguồn)` chứ in từng cạnh một.
            #
            # Vì sao: trong một tài nguyên, mọi operation trả `id` nối tới mọi operation nhận
            # `id`, nên số cạnh là **tích** chứ tổng. expensr ra 52 cạnh chỉ cho một định danh.
            # In từng cạnh thì bản tóm tắt dài O(n*m) và nó **đã vượt trần cắt chuỗi của tool**
            # một lần, đo được 6335 ký tự trên trần 6000, nên agent nhận một bản đồ đứt giữa
            # dòng mà không có đường đọc tiếp. Gộp lại thì nó dài O(n+m) và đọc dễ hơn.
            nhom: dict[tuple[str, str], tuple[set[str], set[str]]] = {}
            for c in self.canh:
                tu, den = nhom.setdefault((c.qua, c.nguon), (set(), set()))
                tu.add(c.tu)
                den.add(c.den)
            for (qua, nguon), (tu, den) in sorted(
                nhom.items(), key=lambda x: (NGUON_TIN_CAY.index(x[0][1]), x[0][0])
            ):
                dong.append(f"- `{qua}` [{nguon}]")
                dong.append(f"  - lấy được từ: {', '.join(sorted(tu))}")
                dong.append(f"  - dùng được ở: {', '.join(sorted(den))}")
        return "\n".join(dong)


def dung_do_thi(spec: Spec) -> DoThi:
    """Dựng đồ thị từ một đặc tả đã nạp.

    Không gửi request nào, nên nó chạy được trước khi target lên và chạy lại được y hệt.
    """
    # `spec.operations` chứ `[spec.by_key(k) for k in spec.keys()]`: cùng kết quả, một lượt
    # ít hơn, và `Spec.keys()` là method chứ không phải khoá dict nên cách kia còn làm ruff
    # báo nhầm SIM118.
    ops = list(spec.operations)
    bo_dau = _tien_to_chung([op.path for op in ops])

    tai_nguyen: dict[str, list[str]] = {}
    for op in ops:
        tai_nguyen.setdefault(_tai_nguyen_cua(op.path, bo_dau), []).append(op.key)

    dinh_danh = {
        op.key: tuple(
            (p.name, str(p.schema.get("type", "?"))) for p in op.parameters if p.location == "path"
        )
        for op in ops
    }

    tho = [
        *_canh_truong_response(ops, bo_dau),
        *_canh_ten_schema(ops, bo_dau),
        *_canh_quy_uoc(ops, bo_dau),
    ]

    # Khử theo cặp (tu, den, qua), giữ nguồn tin cậy nhất. Không khử thì cùng một quan hệ xuất
    # hiện hai lần với hai mức tin cậy, và bất kỳ ai đếm cạnh sẽ đếm đôi.
    tot_nhat: dict[tuple[str, str, str], Canh] = {}
    for c in tho:
        k = (c.tu, c.den, c.qua)
        cu = tot_nhat.get(k)
        if cu is None or c.do_tin_cay < cu.do_tin_cay:
            tot_nhat[k] = c

    canh = tuple(sorted(tot_nhat.values(), key=lambda c: (c.do_tin_cay, c.tu, c.den, c.qua)))
    return DoThi(
        tai_nguyen={k: tuple(v) for k, v in sorted(tai_nguyen.items())},
        dinh_danh=dinh_danh,
        canh=canh,
    )


def _doan(path: str) -> list[str]:
    """Các đoạn **cố định** của một đường dẫn, bỏ đoạn phiên bản.

    Bỏ `v1` vì nó không phải tài nguyên, và không bỏ thì `/users/v1` với `/users/v2` thành hai
    tài nguyên khác nhau trong khi chúng là cùng một thứ ở hai phiên bản.
    """
    return [
        x
        for x in path.strip("/").split("/")
        if x and not x.startswith("{") and not re.fullmatch(r"v\d+", x)
    ]


def _tien_to_chung(paths: list[str]) -> int:
    """Số đoạn đầu mà **mọi** đường dẫn của đặc tả đều có giống nhau.

    **Vì sao cần, và đây là một bug thật đã đo được 04/10/2026.** Bản đầu của
    `_tai_nguyen_cua` lấy đoạn cố định **đầu tiên**, nên với expensr, nơi mọi đường dẫn bắt đầu
    bằng `/api/v1/`, cả **16 trên 16** operation sụp về đúng một tài nguyên `/api`. Hệ quả là
    cả ba rào "cùng tài nguyên" của module này bị vô hiệu cùng lúc, và đồ thị ra **109 cạnh,
    tất cả qua `id`, tất cả mang nhãn `truong_response`** tức nguồn tin cậy **nhất**. Ví dụ
    `approveReport --id--> getItem`: id của một report trỏ vào endpoint item. Đúng con rác mà
    ngoại lệ `TEN_CHUNG` sinh ra để chặn, chỉ là rào đã bị vô hiệu trước đó.

    Một lượt review context sạch đo ra. Phép kiểm cũ không bắt được vì fixture của nó dùng
    `/users` và `/books/{id}`, không có tiền tố chung, tức nó kiểm đúng trường hợp dễ.

    Cách chữa đọc từ **chính đặc tả** chứ gõ một danh sách tiền tố cần bỏ: nếu mọi đường dẫn
    cùng bắt đầu bằng một đoạn thì đoạn đó không phân biệt được tài nguyên nào với tài nguyên
    nào, nên nó không phải tên tài nguyên. VAmPI có tiền tố chung rỗng, expensr có `api`,
    crAPI có rỗng vì nó rẽ thành `identity`, `workshop`, `community` ngay đoạn đầu.
    """
    doan = [_doan(x) for x in paths]
    doan = [d for d in doan if d]
    if len(doan) < 2:
        return 0
    n = 0
    while n < min(len(d) for d in doan) - 1:
        if len({d[n] for d in doan}) != 1:
            break
        n += 1
    return n


def _tai_nguyen_cua(path: str, bo_dau: int = 0) -> str:
    """Tên tài nguyên của một đường dẫn: đoạn cố định đầu tiên **sau tiền tố chung**.

    `/users/v1/{username}` và `/users/v1` cùng về `/users`. Với expensr thì `bo_dau=1` nên
    `/api/v1/reports/{id}` về `/reports` chứ `/api`.
    """
    d = _doan(path)[bo_dau:]
    return "/" + d[0] if d else "/"


# Độ dài tối thiểu của một khoá rút gọn. `valid` rút thành `val` thì `val` quá ngắn để một
# mình nó chứng minh quan hệ, nên khoá rút gọn chỉ dùng khi phần còn lại đủ riêng.
TOI_THIEU_RUT_GON = 4


def _chuan(ten: str) -> str:
    """Chuẩn hoá một tên: bỏ gạch, bỏ hoa thường. **Không** động tới hậu tố."""
    return re.sub(r"[^a-z0-9]", "", ten.lower())


def _khoa(ten: str) -> set[str]:
    """Các khoá so khớp của một tên: bản chuẩn hoá, cộng bản bỏ hậu tố `id` nếu có.

    **Trả về một tập chứ một chuỗi, và đó là chỗ hai bản vá trước đều hỏng.**

    Bản đầu cắt `id` mù quáng, nên `uuid` thành `uu`. Bản thứ hai chỉ cắt khi `id` có ranh
    giới (`_id`, `Id`, `ID`), và nó đúng hơn nhưng **mất đúng cặp mà module này tồn tại để
    tìm**: crAPI trả `vehicleid` ở `/community` và nhận `vehicleId` ở `/identity`, tức một bên
    có ranh giới và một bên không, nên hai bên rút gọn khác nhau và không khớp. Đo được bằng
    `tests/test_do_thi.py::TestRaoCungTaiNguyen::test_crapi_that_co_canh_toi_get_location`.

    Tập khoá giải được cả hai: `vehicleid` cho `{vehicleid, vehicle}`, `vehicleId` cũng cho
    `{vehicleid, vehicle}`, nên chúng khớp. `uuid` cho `{uuid}` vì phần còn lại `uu` ngắn hơn
    `TOI_THIEU_RUT_GON`, nên không có đường nào sinh ra `uu`.
    """
    g = _chuan(ten)
    ra = {g}
    if g.endswith("id") and len(g) - 2 >= TOI_THIEU_RUT_GON:
        ra.add(g[:-2])
    return ra


def _truong_response(op: Operation) -> set[str]:
    ra: set[str] = set()
    for r in op.responses:
        ra.update(r.field_names())
    return ra


def _canh_truong_response(ops: list[Operation], bo_dau: int = 0) -> list[Canh]:
    """Nguồn 1, tin cậy nhất: tên trường trong response của A **đúng bằng** path param của B.

    So tên **nguyên văn** chứ không chuẩn hoá. Nguồn này tồn tại để chắc chắn, nên nó không
    được nhận một cặp chỉ gần giống nhau. Phần gần giống là việc của nguồn 3, và nguồn 3 tự
    khai nó đang đoán.

    **Một ngoại lệ, và nó là chỗ bản đầu của hàm này sai:** với tên trong `TEN_CHUNG` thì trùng
    nguyên văn **không** đủ, phải cùng tài nguyên. Lý do đo được trên chính phép kiểm: `/users`
    trả một trường tên `id` và `/books/{id}` nhận path param tên `id`, hai tên bằng nhau từng
    ký tự nhưng chúng nói về hai thứ khác nhau. Không có ngoại lệ này thì nguồn **tin cậy
    nhất** lại là nguồn sinh rác nhiều nhất, vì `id` có mặt trong gần như mọi schema.
    """
    ra: list[Canh] = []
    for a in ops:
        truong = _truong_response(a)
        if not truong:
            continue
        for b in ops:
            if a.key == b.key:
                continue
            cung_tai_nguyen = _tai_nguyen_cua(a.path, bo_dau) == _tai_nguyen_cua(b.path, bo_dau)
            for pp in b.path_params:
                if pp not in truong:
                    continue
                if pp.lower() in TEN_CHUNG and not cung_tai_nguyen:
                    continue
                ra.append(Canh(tu=a.key, den=b.key, qua=pp, nguon="truong_response"))
    return ra


def _canh_ten_schema(ops: list[Operation], bo_dau: int = 0) -> list[Canh]:
    """Nguồn 2: tên trường của A trùng path param của B sau khi chuẩn hoá, **cùng tài nguyên**.

    Plan gọi nguồn này là "cùng tên schema trong `components/schemas`". Ở đây nó cài theo tên
    trường đã chuẩn hoá chứ theo tên schema, và chỗ đó là một **chỗ đi khác plan có chủ ý**:
    `tools/spec.Spec` giải tham chiếu `$ref` ngay lúc nạp (`_expand`), nên tới lúc này tên
    schema **không còn tồn tại** trong cây. Giữ lại tên schema sẽ phải sửa `spec.py` ở chỗ mọi
    thành phần khác đang dùng, đổi lấy một nguồn tin cậy trung bình. Không đáng.

    Thứ thay thế giữ đúng tinh thần "chắc hơn quy ước, lỏng hơn nguyên văn": chuẩn hoá tên rồi
    so, nhưng **bắt buộc cùng tài nguyên**, nên nó không nối bừa qua hai nhánh đường dẫn.
    """
    ra: list[Canh] = []
    for a in ops:
        truong: dict[str, str] = {}
        for t in _truong_response(a):
            for k in _khoa(t):
                truong.setdefault(k, t)
        if not truong:
            continue
        for b in ops:
            if a.key == b.key:
                continue
            cung = _tai_nguyen_cua(a.path, bo_dau) == _tai_nguyen_cua(b.path, bo_dau)
            for pp in b.path_params:
                chung = _khoa(pp) & set(truong)
                if not chung:
                    continue
                g = sorted(chung)[0]
                if truong[g] == pp:
                    continue
                # Khác tài nguyên thì chỉ nhận khi tên đã chuẩn hoá **đủ riêng**: không nằm
                # trong `TEN_CHUNG` và dài từ 4 ký tự. Đây là chỗ nới ra ngày 04/10/2026 sau
                # một lượt review đo được rằng chuỗi BOLA kinh điển của crAPI **không có cạnh
                # nào dẫn tới**: `/community` trả `vehicleid`, `/identity` nhận `vehicleId`,
                # hai tên chỉ khác hoa thường nên nguồn 1 trượt, và rào cùng tài nguyên chặn
                # nốt nguồn 2. Một đồ thị bỏ sót đúng chuỗi mà nó tồn tại để phục vụ thì nó
                # không phục vụ gì.
                if not cung and (g in TEN_CHUNG or len(g) < TOI_THIEU_RUT_GON):
                    continue
                ra.append(Canh(tu=a.key, den=b.key, qua=pp, nguon="ten_schema"))
    return ra


def _canh_quy_uoc(ops: list[Operation], bo_dau: int = 0) -> list[Canh]:
    """Nguồn 3, lỏng nhất: quy ước đặt tên, và nó **chỉ chạy trong cùng một tài nguyên**.

    Trường hợp điển hình: `/users` trả `user_id`, `/users/{id}` nhận `id`. Chuẩn hoá thì
    `user_id` thành `user` còn `id` thành `id`, nên hai bên không khớp theo tên. Cái khớp là
    **tên tài nguyên**: `id` nằm dưới `/users` thì nó là `user` cộng `id`.

    **Điều kiện cùng tài nguyên không nới được**, và đây là chỗ một đồ thị dò theo tên sinh rác
    nhiều nhất. `id` là tên phổ biến nhất trong mọi đặc tả, nên bỏ điều kiện đó thì `/users`
    trả `id` sẽ nối sang `/books/{id}`, agent đi thử và nhận 404, tốn ngân sách request mà
    không học được gì. Có phép kiểm khoá chiều này.
    """
    ra: list[Canh] = []
    for b in ops:
        tn = _tai_nguyen_cua(b.path, bo_dau)
        goc = _chuan(tn.lstrip("/"))
        if not goc:
            continue
        for pp in b.path_params:
            if not (_khoa(pp) & TEN_CHUNG) and pp.lower() not in TEN_CHUNG:
                continue
            for a in ops:
                if a.key == b.key or _tai_nguyen_cua(a.path, bo_dau) != tn:
                    continue
                for t in _truong_response(a):
                    # `user_id` cho khoá `user`, mà tài nguyên là `users`. Nhận cả dạng số
                    # nhiều, vì đặc tả hay đặt đường dẫn số nhiều và trường số ít.
                    if _khoa(t) & {goc, goc.rstrip("s")}:
                        ra.append(Canh(tu=a.key, den=b.key, qua=pp, nguon="quy_uoc_ten"))
    return ra
