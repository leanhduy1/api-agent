"""Khớp finding với đáp án bằng **bề mặt ngoài đặc tả**, cho những lớp mà neo operation là đoán.

**Vì sao module này tồn tại, đo 09/11/2026.** Cửa nộp của lớp `INVENTORY` mở từ 01/11/2026: một
finding về một đường dẫn không khai trong đặc tả nộp được khi nó khai đường dẫn thật vào
`duong_dan_ngoai_dac_ta`. Nhưng `operation_key` của finding đó vẫn là một operation agent **đoán**
là "gần nhất", và khoá join của `eval/cham.py` vẫn là `(lớp, operation, tham số)`. Nên một dòng đáp
án `INVENTORY` chỉ khớp khi agent và người soát đáp án **tình cờ** chọn cùng một neo. Ca thật,
đọc được trên đĩa: `runs/e4-expensr/expensr-full_v5-co_lo_hong/lan-2` nộp đúng lỗ hổng của
`expensr-03`, method `PUT` không khai trên `/api/v1/reports/{id}`, mà neo vào `getReport` chứ
`updateReport`, nên trượt. Cùng một đường dẫn, hai operation.

**Cách làm:** dòng đáp án khai bề mặt của nó vào một trường tuỳ chọn `be_mat_ngoai_dac_ta`, mỗi
phần tử là một khuôn `METHOD /khuôn/{biến}`. Bộ chấm thay khoá `(lớp, neo, tham số)` của một finding
bằng `(lớp, "@" + khuôn, None)` **khi và chỉ khi** chuỗi finding khai khớp một khuôn của đáp án.
Không khớp khuôn nào thì khoá giữ nguyên như cũ, nên một bảng đáp án chưa khai trường này chấm ra
đúng con số cũ.

**Đọc trường từ JSON thô ở đây, không thêm vào `tools.ground_truth.Entry`.** `tools/` nằm trong
vân tay `code_sha256` của `agent/record.py`, và bộ chấm chạy **sau** run nên không có lý do đổi vân
tay hành vi của agent. Cái giá: trường này được kiểm ở đây chứ ở `tools.ground_truth.validate`, nên
`scripts/` nào kiểm đáp án bằng `load_and_validate` sẽ không thấy nó. `TestBonBangDapAnThat` trong
`make check` là chỗ bù.

Tra Strix trước khi viết, 09/11/2026: Strix không có bộ chấm, nhưng nó có một định nghĩa về "cùng
một vị trí" của hai finding, ở `vendor/strix/strix/report/dedupe.py:74` *"Same affected
component/endpoint/file"* và `:105` *"target, endpoint, method: Exact location of vulnerability"*.
Tức Strix định danh vị trí bằng **endpoint cộng method**, không bằng operation của một đặc tả nó
không đọc. Lấy đúng ý đó cho bề mặt ngoài đặc tả, vì ở đó operation không tồn tại. Cơ chế so thì
**không** chép: Strix so bằng một lượt LLM, còn đây là con số đo nên phải so bằng mã.
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from tools.spec import Spec

# Tên trường trong `ground_truth.json`.
TRUONG = "be_mat_ngoai_dac_ta"

# Lớp nào đáp án được khai bề mặt. **Phải nằm trong** tập lớp mà `tools/finding.py` cho khai
# `duong_dan_ngoai_dac_ta`, kiểm bằng hành vi ở
# `tests/test_cham_be_mat.py::TestTapLopKhopVoiCuaNop`. Tới 02/12/2026 hai tập bằng nhau. Từ mục
# 423 cửa nộp nhận mọi lớp, còn tập này giữ nguyên, nên finding lớp khác ngoài đặc tả chấm theo
# operation neo như dòng đáp án của nó ghi.
LOP_CO_BE_MAT = frozenset({"INVENTORY"})

# Tiền tố của phần operation trong khoá bề mặt. Không operation_key nào của bốn đặc tả bắt đầu bằng
# nó, và validator đáp án đòi mọi `operation_key` thuộc đặc tả, nên khoá bề mặt không va được khoá
# operation.
TIEN_TO = "@"

_METHOD = re.compile(r"^[A-Za-z]+$")


class BeMatError(ValueError):
    """Trường `be_mat_ngoai_dac_ta` của đáp án sai khuôn hoặc sai nghĩa."""


def _la_bien(doan: str) -> bool:
    return len(doan) > 2 and doan.startswith("{") and doan.endswith("}") and "{" not in doan[1:-1]


def _tach(chuoi: str) -> tuple[str | None, list[str]] | None:
    """`"PUT /a/{id}?x=1"` thành `("PUT", ["a", "{id}"])`. Đường dẫn trơ cho method `None`.

    Bỏ query và fragment, cùng luật với `tools.finding._chuan_hoa_be_mat`: một bề mặt là một
    endpoint, không phải một lần gọi. Gộp gạch chéo lặp và bỏ gạch chéo cuối, cùng cách
    `tools.spec.Spec.match_request` coi `/console/` là `/console`. Bản đầu không làm vậy, và một
    lượt review context sạch ngày 09/11/2026 chỉ ra hệ quả: khai `GET /console/` qua được cửa nộp
    mà không bao giờ khớp khuôn `GET /console`.
    """
    phan = (chuoi or "").strip().split()
    if len(phan) == 1:
        method, duong = None, phan[0]
    elif len(phan) == 2:
        method, duong = phan[0], phan[1]
        if not _METHOD.match(method):
            return None
        method = method.upper()
    else:
        return None
    duong = duong.split("?", 1)[0].split("#", 1)[0]
    if not duong.startswith("/"):
        return None
    # Bỏ đoạn rỗng: một bước lo cả gạch chéo lặp lẫn gạch chéo cuối.
    return method, [d for d in duong.split("/") if d != ""]


def khop_khuon(khai: str, khuon: str) -> bool:
    """Một bề mặt có khớp một khuôn của đáp án không.

    `{biến}` khớp đúng **một** đoạn. Bề mặt là đường dẫn trơ thì nửa method là ký tự đại diện.
    """
    a = _tach(khai)
    b = _tach(khuon)
    if a is None or b is None or b[0] is None:
        return False
    if a[0] is not None and a[0] != b[0]:
        return False
    da, db = a[1], b[1]
    if len(da) != len(db):
        return False
    return all(_la_bien(y) or x == y for x, y in zip(da, db, strict=False))


def _mau_vi_du(doan: list[str]) -> str:
    return "/" + "/".join("x" if _la_bien(d) else d for d in doan)


def doc_be_mat_dap_an(gt_path: str | Path, spec_path: str | Path) -> dict[str, tuple[str, ...]]:
    """`{id dòng: (khuôn, ...)}` cho mọi dòng **trong phạm vi** có khai trường. Sai thì ném.

    Bốn phép kiểm, cả bốn vì trường này **tăng** tử số:

    1. Lớp của dòng thuộc `LOP_CO_BE_MAT`, nếu không thì agent không bao giờ nộp được finding khớp
    2. Khuôn đủ method, và mỗi đoạn hoặc là chữ thường hoặc là **trọn** một `{biến}` có tên. `{}`
       và `{ten}.json` bị từ chối, vì `khop_khuon` coi chúng là chữ nên chúng chết lặng
    3. Đặc tả **không** khai bề mặt đó, nếu không thì nó không phải bề mặt ngoài đặc tả và cửa nộp
       cũng sẽ không nhận một finding khai nó
    4. Hai dòng không khai cùng một khuôn, so sau khi bỏ tên biến, vì `{id}` và `{rid}` là một khuôn
    """
    raw = json.loads(Path(gt_path).read_text(encoding="utf-8"))
    spec = Spec.from_file(spec_path)
    ra: dict[str, tuple[str, ...]] = {}
    da_thay: dict[str, str] = {}
    for d in raw.get("entries", []):
        if not isinstance(d, dict) or TRUONG not in d:
            continue
        if not d.get("in_scope", True):
            continue
        id_ = str(d.get("id"))
        ds = d[TRUONG]
        if not isinstance(ds, list) or not ds:
            raise BeMatError(f"{id_}: `{TRUONG}` phải là danh sách khác rỗng")
        lop = str(d.get("vuln_class"))
        if lop not in LOP_CO_BE_MAT:
            raise BeMatError(
                f"{id_}: `{TRUONG}` chỉ dùng cho lớp {sorted(LOP_CO_BE_MAT)}, dòng này là {lop!r}. "
                f"Cửa nộp không cho lớp đó khai đường dẫn, nên dòng sẽ không bao giờ khớp"
            )
        khuon_dong: list[str] = []
        for k in ds:
            t = _tach(str(k))
            if (
                t is None
                or t[0] is None
                or any(("{" in x or "}" in x) and not _la_bien(x) for x in t[1])
            ):
                raise BeMatError(f"{id_}: khuôn {k!r} phải có dạng `METHOD /duong/{{bien}}`")
            if spec.match_request(t[0], _mau_vi_du(t[1])) is not None:
                raise BeMatError(
                    f"{id_}: khuôn {k!r} có trong đặc tả, nên nó không phải bề mặt ngoài đặc tả"
                )
            chuan = f"{t[0]} /{'/'.join(t[1])}"
            khoa_trung = f"{t[0]} /{'/'.join('{}' if _la_bien(x) else x for x in t[1])}"
            if khoa_trung in da_thay:
                raise BeMatError(f"{id_}: khuôn {chuan!r} trùng với dòng {da_thay[khoa_trung]}")
            da_thay[khoa_trung] = id_
            khuon_dong.append(chuan)
        ra[id_] = tuple(khuon_dong)
    return ra


def doc_be_mat_that(kho: str | Path | None) -> dict[int, str]:
    """`{request_id: "METHOD /duong/dan"}` đọc từ `evidence.sqlite`, **trên một bản chép**.

    Đây là nửa thứ hai của bản sửa sau review 09/11/2026: khoá bề mặt lấy từ **request bằng
    chứng**, không từ chuỗi agent khai. Lý do: `tools.finding._must_match_operation` trả về ngay khi
    request thuộc đúng operation đã khai, nên nhánh so `duong_dan_ngoai_dac_ta` với request thật
    **không chạy**. Một cặp id trên `GET /users/v1/alice` nộp được ba finding khai ba bề mặt khác
    nhau, và nếu bộ chấm tin chuỗi khai thì cả ba khớp ba dòng. Review tái lập được đúng ca đó.

    Không có kho thì trả rỗng, tức **không cấp khoá bề mặt nào**: thiếu bằng chứng thì không nới
    tử số. Chép rồi mới mở vì cùng lý do `eval/muc_tieu_chet.doc_tu_run`.
    """
    if kho is None:
        return {}
    p = Path(kho)
    if not p.exists():
        return {}
    # Không ném: bộ chấm chạy trong `eval/ma_tran.cham_tu_thu_muc`, và một ngoại lệ ở đó làm ma trận
    # **chạy lại** một run đã xong. Kho đọc không được thì không cấp khoá bề mặt, tức fail closed.
    try:
        return _doc_kho(p)
    except (sqlite3.Error, OSError, ValueError):
        return {}


def _doc_kho(p: Path) -> dict[int, str]:
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for x in p.parent.glob(p.name + "*"):
            shutil.copy(x, tmp / x.name)
        con = sqlite3.connect(tmp / p.name)
        try:
            return {
                int(i): f"{str(m).upper()} {duong!s}"
                for i, m, duong in con.execute(
                    "select id, method, path from requests where blocked = 0"
                )
            }
        finally:
            con.close()


def mau_theo_lop(
    lop_cua_dong: Mapping[str, tuple[str, ...]], mau_gt: Mapping[str, tuple[str, ...]]
) -> dict[str, tuple[str, ...]]:
    """Khuôn của đáp án, xếp theo **lớp** mà dòng mang khuôn nhận.

    Bản đầu duyệt khuôn của mọi dòng bất kể lớp, nên một finding `MISCONFIGURATION` khớp khuôn của
    một dòng `INVENTORY` thì mất khoá neo cũ mà không được khoá nào thay, tức một khớp **đang có**
    biến mất. Review 09/11/2026 tái lập được trên cặp `expensr-03` cùng `expensr-13`.
    """
    ra: dict[str, set[str]] = {}
    for id_, khuon in mau_gt.items():
        for lop in lop_cua_dong.get(id_, ()):
            ra.setdefault(lop, set()).update(khuon)
    return {lop: tuple(sorted(k)) for lop, k in ra.items()}


def khoa_be_mat_cua_finding(
    f: Mapping[str, Any],
    mau_cua_lop: Mapping[str, tuple[str, ...]],
    be_mat_that: Mapping[int, str],
) -> tuple[str, str, None] | None:
    """Khoá bề mặt của finding, hoặc `None` để giữ khoá neo cũ.

    Ba điều kiện, cả ba phải đúng:

    1. Finding **khai** `duong_dan_ngoai_dac_ta`, tức nó tự nhận là nói về một bề mặt ngoài đặc tả
    2. Bề mặt **thật** của `evidence.request_id`, đọc từ kho, khớp một khuôn của lớp finding
    3. Chuỗi khai cũng khớp **chính khuôn đó**, để một finding khai bề mặt này mà bằng chứng rơi vào
       bề mặt khác không được nhận

    Duyệt khuôn theo thứ tự đã sắp, để hai lần chấm cùng dữ liệu ra cùng một khoá.
    """
    khai = f.get("duong_dan_ngoai_dac_ta")
    if not khai:
        return None
    ev = f.get("evidence")
    rid = ev.get("request_id") if isinstance(ev, dict) else None
    if not isinstance(rid, int) or isinstance(rid, bool):
        return None
    that = be_mat_that.get(rid)
    if that is None:
        return None
    lop = str(f.get("vuln_class", ""))
    for khuon in mau_cua_lop.get(lop, ()):
        if khop_khuon(that, khuon) and khop_khuon(str(khai), khuon):
            return (lop, TIEN_TO + khuon, None)
    return None


def khoa_be_mat_cua_dong(
    lop_cua_dong: tuple[str, ...], khuon: tuple[str, ...]
) -> list[tuple[str, str, None]]:
    """Mọi khoá bề mặt một dòng đáp án nhận, mỗi lớp nhân mỗi khuôn."""
    return [(lop, TIEN_TO + k, None) for lop in lop_cua_dong for k in khuon]
