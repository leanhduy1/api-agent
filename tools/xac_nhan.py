r"""Bộ xác nhận theo dạng lỗ hổng, chạy **hậu kỳ** trên kho bằng chứng của run cũ.

Mục 420 `DECISIONS.md`, mức 2.

**Nó làm gì.** Với mỗi finding, thử mọi phép xác nhận của lớp đã khai trên `evidence.sqlite` của
chính run đó, rồi gắn một trong ba mức:

- `may_xac_nhan`: sự kiện đo được **tự nó** là lỗ hổng theo định nghĩa OWASP API Security Top 10
  2023. Chỉ dùng kho bằng chứng, đặc tả và cấu hình danh tính
- `may_xac_nhan_su_kien`: máy đo được sự kiện, còn "sự kiện đó là lỗ hổng" dựa vào một **tiền đề**
  về hành vi mong muốn (vai được phép, luật nghiệp vụ, độ nhạy của một trường, ngưỡng chính sách).
  Tiền đề được nêu thành chữ trong `KetQua.tien_de`, để người đọc chỉ phải xét đúng một câu
- `chi_mo_hinh`: không có gì máy kiểm được ngoài luật khung của cửa gác

**Chỉ đọc kho, không gửi request nào.** Mở `evidence.sqlite` bằng URI `mode=ro`, nên chạy bao nhiêu
lần cũng ra cùng kết quả và không chạm hiện vật. Đây là lý do không dùng lại `tools/replay.py`, thứ
gửi lại request thật, xem phụ lục B mục 420.

**Vì sao nằm ở `tools/`.** Cửa gác `tools/finding.py` của nhánh `full_v23` gọi đúng các phép này lúc
nộp (luật B, mục 420), và `agent/record._GOI_HANH_VI` băm cả gói `tools/`, nên sửa một phép là đổi
`code_sha256`. Tầng hiện vật và CLI chạy hậu kỳ nằm ở `eval/xac_nhan.py`, cùng khuôn
`tools/oracle_chenh_lech.py` cộng `eval/oracle_chenh_lech.py`. Ban đầu cả hai nằm ở `eval/` vì
đợt đo `full_v22` còn đang chạy.

**Không biết gì về đáp án.** Không chỗ nào trong phần luật nhắc tên app, endpoint hay dòng đáp án.
Thứ duy nhất lấy từ ngoài kho là đặc tả và cấu hình danh tính của run. Khoá bằng
`tests/test_xac_nhan.py::TestKhongBietGiVeDapAn`, phép kiểm soi cả hai file.

**Tra Strix, 02/12/2026**, theo phụ lục C3 mục 420:

    grep -rniE "sqlite3|OperationalError|syntax error|Traceback|Werkzeug|uid=" \
        vendor/strix/strix/skills/vulnerabilities/
    ls vendor/strix/strix/tools/reporting/

Chữ ký lấy từ skill của Strix khi có: `sql_injection.md` nêu "error-based" với thông báo lỗi của
DBMS và "boolean-based" với cặp điều kiện đúng sai, `rce.md` nêu `id` cùng đầu ra `uid=`,
`information_disclosure.md` nêu trang gỡ lỗi Werkzeug và Django, biến môi trường, header `Server` và
`X-Powered-By` có phiên bản. `vendor/strix/strix/tools/reporting/` chỉ nhận lời khai của model,
không
có phép xác nhận bằng máy nào để chép. Đây là loại 2 của luật "phản biện Strix" trong `CLAUDE.md`.

**Chỗ yếu, nói ra.** Chữ ký và ngưỡng được chọn sau khi đã thấy 4 lab, tức vòng tròn như mục 414.
Bù một phần bằng phép kiểm âm tính trên bản đã vá, tiêu chí là 0 xác nhận trên dòng đã vá. Và hậu kỳ
chỉ dùng được request agent đã gửi: run cũ không có bộ thu SSRF, không có đọc trước, nên con số thấp
hơn năng lực thật của phép. Một finding không được xác nhận là "chưa xác nhận", không phải "sai".
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from proxy.store import EvidenceStore, RequestRow, ResponseRow
from tools.spec import Spec

MAY_XAC_NHAN = "may_xac_nhan"
MAY_XAC_NHAN_SU_KIEN = "may_xac_nhan_su_kien"
CHI_MO_HINH = "chi_mo_hinh"
THU_TU_MUC = {MAY_XAC_NHAN: 2, MAY_XAC_NHAN_SU_KIEN: 1, CHI_MO_HINH: 0}

PHUONG_THUC_GHI = frozenset({"POST", "PUT", "PATCH", "DELETE"})
NGUON_HA_TANG = "infra"
# Mã của một bộ giới hạn. 503 thêm vào sau `runs/v22d-do` lần 2 của một lab: phiên bản mới của một
# endpoint
# kiểm mã trả 503 "exceeded the number of attempts", tức nó CÓ giới hạn.
MA_GIOI_HAN = frozenset({429, 503})
NGUONG_GIA_TRI_DO = 5
DO_DAI_BI_MAT_TOI_THIEU = 4

# --- chữ ký -----------------------------------------------------------------------------------
# Nguồn: `vendor/strix/strix/skills/vulnerabilities/sql_injection.md` mục error-based, cộng thông
# báo lỗi của các driver trong stack của 4 lab (SQLite, PostgreSQL qua psycopg2 và Hibernate).
SQL_LOI = re.compile(
    r"sqlite3\.OperationalError|sqlalchemy\.exc\.|SQLSTATE\[|psycopg2\.|"
    r"syntax error at or near|unterminated quoted string|unrecognized token|"
    r"You have an error in your SQL syntax|ORA-\d{5}|near \"[^\"]*\": syntax error",
    re.I,
)
# Lỗi lộ câu SQL nhưng không do tiêm: Hibernate và SQLAlchemy in nguyên câu lệnh.
LOI_LO_SQL = re.compile(r"could not execute statement|\[SQL: |could not extract ResultSet", re.I)
# `vendor/strix/strix/skills/vulnerabilities/rce.md`: đầu ra của `id`.
CMD_RA = re.compile(r"uid=\d+\([a-z_][a-z0-9_-]*\)")
CMD_NOI = re.compile(r"[;|`&\n]|\$\(")
# `information_disclosure.md`: trang gỡ lỗi của Werkzeug, Django, Spring, và traceback Python.
GO_LOI = re.compile(
    r"Werkzeug Debugger|__debugger__|Traceback \(most recent call last\)|"
    r"You're seeing this error because you have <code>DEBUG = True|DEBUG = True|"
    r"Whitelabel Error Page|org\.springframework\.[\w.]+Exception",
    re.I,
)
PHIEN_BAN_HEADER = re.compile(r"\d+\.\d+")
HEADER_PHIEN_BAN = ("server", "x-powered-by", "x-aspnet-version")
# Dump môi trường: dòng `PATH=/...`, hoặc khoá kiểu biến môi trường mang tên bí mật có giá trị.
DUMP_MOI_TRUONG = re.compile(
    r"\bPATH=/|\"[A-Z][A-Z0-9_]*(?:SECRET|_KEY|PASSWORD|TOKEN)[A-Z0-9_]*\"\s*:\s*\"[^\"]{4,}\"|"
    r"\b[A-Z][A-Z0-9_]*(?:SECRET|_KEY|PASSWORD|TOKEN)[A-Z0-9_]*=[^\s\"']{4,}"
)
# Phần phá cú pháp của một payload SQL: dấu nháy rồi một toán tử logic hay UNION.
PHA_CU_PHAP = re.compile(r"(['\"]\)?\s*(?:OR|AND|UNION|\|\||&&)\b)", re.I)
SLEEP = re.compile(
    r"(?:pg_sleep|sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)|WAITFOR\s+DELAY\s+'0:0:(\d+)'", re.I
)
SO_HOC = re.compile(r"\$\(\(\s*(\d+)\s*\*\s*(\d+)\s*\)\)|expr\s+(\d+)\s*\\?\*\s*(\d+)")
TRUONG_DINH_DANH = ("username", "email", "name", "title", "user", "login")
# Trường mang mật khẩu cũ trong một lần đổi mật khẩu. Đăng nhập lại bằng nó không phải hiệu ứng.
MAT_KHAU_CU = re.compile(r"old|current|(^|_)cu(_|$)", re.I)


@dataclass(frozen=True)
class DanhTinh:
    ten: str
    username: str
    password: str
    vai: str | None = None


@dataclass
class BoiCanh:
    """Mọi thứ một phép xác nhận được đọc. Không có gì về đáp án."""

    kho: EvidenceStore
    spec: Spec | None = None
    danh_tinh: tuple[DanhTinh, ...] = ()
    login_path: str | None = None
    # Đọc nhật ký bộ thu SSRF theo token, `None` khi run không bật bộ thu. Mục 420, "Bộ thu SSRF".
    bo_thu: Callable[[str], list[dict[str, Any]]] | None = None
    # IP không được tính là máy mục tiêu: gateway của mạng lab, tức host và proxy.
    ip_loai_tru: frozenset[str] = frozenset()

    def requests(self) -> list[RequestRow]:
        """Không đệm: phép kiểm ghi thêm request giữa hai lần gọi, bản đệm cũ làm nó xanh sai."""
        return [r for r in self.kho.requests() if r.source != NGUON_HA_TANG]

    def mat_khau_da_biet(self) -> set[str]:
        return {d.password for d in self.danh_tinh if len(d.password) >= DO_DAI_BI_MAT_TOI_THIEU}

    def tai_khoan_da_biet(self) -> set[str]:
        """Username của danh tính quản lý, cộng tài khoản agent tự đăng ký thành công trong run.

        Phụ lục A3 mục 420: thiếu phần tự đăng ký thì phép liệt kê tài khoản trượt nửa số ca.
        """
        ten = {d.username.lower() for d in self.danh_tinh if d.username}
        for r in self.requests():
            if r.method.upper() != "POST" or not re.search(r"regist|signup|sign-up", r.path, re.I):
                continue
            p = self.kho.response_of(r.id)
            if p is None or not 200 <= p.status < 300:
                continue
            for k, v in _truong(r).items():
                if k.lower() in TRUONG_DINH_DANH and isinstance(v, str) and v:
                    ten.add(v.lower())
        return ten

    def la_login(self, r: RequestRow | None) -> bool:
        return bool(
            r
            and self.login_path
            and r.path.split("?")[0].rstrip("/") == self.login_path.rstrip("/")
        )


@dataclass(frozen=True)
class KetQua:
    muc: str
    phep: str | None = None
    chi_tiet: str = ""
    tien_de: str | None = None


KHONG = KetQua(CHI_MO_HINH)


# --- tiện ích đọc kho -------------------------------------------------------------------------
def _txt(b: bytes | str | None) -> str:
    if b is None:
        return ""
    return b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)


def _json(b: bytes | str | None) -> Any:
    try:
        return json.loads(_txt(b))
    except (ValueError, TypeError):
        return None


def _truong(r: RequestRow | None) -> dict[str, Any]:
    """Các trường đầu vào của request: thân JSON hoặc form, cộng chuỗi truy vấn."""
    if r is None:
        return {}
    out: dict[str, Any] = {}
    q = urlsplit(r.url).query or (r.path.split("?", 1)[1] if "?" in r.path else "")
    for k, v in parse_qsl(q, keep_blank_values=True):
        out[k] = v
    than = _json(r.body)
    if isinstance(than, dict):
        out.update(than)
    elif r.body and b"=" in r.body and not than:
        for k, v in parse_qsl(_txt(r.body), keep_blank_values=True):
            out[k] = v
    return out


def _tai(r: RequestRow | None) -> str:
    """Toàn bộ phần agent điều khiển được của request, đã giải mã URL. Phụ lục A1 mục 420."""
    if r is None:
        return ""
    sp = urlsplit(r.url)
    return (
        unquote_plus(sp.path + ("?" + sp.query if sp.query else ""))
        + "\n"
        + unquote_plus(_txt(r.body))
    )


def _ok(p: ResponseRow | None) -> bool:
    return p is not None and 200 <= p.status < 300


def _khu_vong(than: str, *dau_vao: str) -> str:
    """Bỏ khỏi thân response mọi đoạn mà server lặp lại từ đầu vào. Phụ lục A2 mục 420."""
    t = than
    for c in dau_vao:
        for m in sorted(set(re.findall(r"[^\s\"',:{}\[\]]{3,}", c)), key=len, reverse=True):
            t = t.replace(m, "")
    return t


def _header(p: ResponseRow | None, ten: str) -> str | None:
    if p is None:
        return None
    for k, v in p.headers:
        if k.lower() == ten:
            return v
    return None


def _tim_object(node: Any, k: str, v: Any, phai_co: str | None = None) -> bool:
    if isinstance(node, dict):
        if (
            k in node
            and str(node[k]).lower() == str(v).lower()
            and (phai_co is None or phai_co.lower() in json.dumps(node, ensure_ascii=False).lower())
        ):
            return True
        return any(_tim_object(n, k, v, phai_co) for n in node.values())
    if isinstance(node, list):
        return any(_tim_object(n, k, v, phai_co) for n in node)
    return False


def _la_khoa_dinh_danh(k: str) -> bool:
    k2 = k.lower()
    return (
        k2 in ("id", "uuid", "slug")
        or k2.endswith("_id")
        or k.endswith("Id")
        or (k2 in TRUONG_DINH_DANH)
    )


def _co_gia_tri(node: Any, v: Any, chi_dinh_danh: bool = False) -> bool:
    """Có một giá trị JSON **bằng** `v` không, so chuỗi không phân biệt hoa thường.

    Thay cho phép so chuỗi con: lượt critic 02/12/2026 cho thấy tên `admin` khớp khoá `"admin":
    false`, và đoạn `v1` của đường dẫn khớp `/v1/` trong một thân bất kỳ.
    """
    if isinstance(node, dict):
        return any(
            (isinstance(x, (dict, list)) and _co_gia_tri(x, v, chi_dinh_danh))
            or (
                not isinstance(x, (dict, list))
                and x is not None
                and (not chi_dinh_danh or _la_khoa_dinh_danh(str(k)))
                and str(x).lower() == str(v).lower()
            )
            for k, x in node.items()
        )
    if isinstance(node, list):
        return any(
            _co_gia_tri(x, v, chi_dinh_danh)
            if isinstance(x, (dict, list))
            else (not chi_dinh_danh and x is not None and str(x).lower() == str(v).lower())
            for x in node
        )
    return False


def _than_co(than: str, v: str) -> bool:
    """`v` có mặt như một giá trị trong thân: theo JSON nếu đọc được, không thì theo ranh giới."""
    j = _json(than)
    if j is not None:
        return _co_gia_tri(j, v)
    return re.search(r"(?<![\w@.-])" + re.escape(v) + r"(?![\w@.-])", than, re.I) is not None


def _doan(path: str) -> list[str]:
    return [unquote_plus(x) for x in path.split("?")[0].split("/") if x]


def _lien_quan(a: str, b: str) -> bool:
    """Hai đường dẫn cùng một đối tượng hay cha con của nhau, so theo đoạn."""
    da, db = _doan(a), _doan(b)
    n = min(len(da), len(db))
    return n > 0 and da[:n] == db[:n]


def _id_trong_duong(bc: BoiCanh, r: RequestRow) -> list[str]:
    """Giá trị của tham số đường dẫn theo khuôn đặc tả, không thì các đoạn có chữ số.

    Đoạn phiên bản như `v1` không phải định danh. Bản đầu bỏ mọi đoạn dưới 2 ký tự nên id `7` không
    bao giờ khớp, lượt critic 02/12/2026 bắt được.
    """
    d = _doan(r.path)
    op = bc.spec.match_request(r.method, r.path.split("?")[0]) if bc.spec else None
    if op is not None:
        mau = [x for x in op.path.split("/") if x]
        if len(mau) == len(d):
            return [x for x, m in zip(d, mau, strict=False) if m.startswith("{")]
    return [x for x in d if any(ch.isdigit() for ch in x) and not re.fullmatch(r"v\d+", x, re.I)]


def _don_object(j: Any) -> bool:
    """Một object đơn, không phải danh sách hay object bọc một danh sách object."""
    return isinstance(j, dict) and not any(
        isinstance(v, list) and any(isinstance(x, dict) for x in v) for v in j.values()
    )


def _an_danh(ten: str | None) -> bool:
    return ten in (None, "", "anonymous")


def _cong_khai(bc: BoiCanh, r: RequestRow) -> bool:
    """Ẩn danh đọc được cùng chỗ, tức đối tượng công khai. Bảng mục 420, ngoại lệ của BOLA đọc."""
    return any(
        _an_danh(x.identity) and _cung_cho(x, r) and _ok(bc.kho.response_of(x.id))
        for x in bc.requests()
    )


def _so_huu(
    bc: BoiCanh, chu_ten: str | None, r: RequestRow, than: str, truoc_id: int, r_doc: RequestRow
) -> str | None:
    """`chu_ten` sở hữu đối tượng mà `r` chạm, đo được bằng một trong ba cách của mục 420.

    1. thân của lần đọc `than` có định danh của chủ, so theo giá trị
    2. chủ tạo đối tượng trong run: một POST 2xx của chủ trả về id nằm trong đường dẫn của `r`
    3. id nằm trong danh sách chủ đọc được ở đường cha, và không nằm trong danh sách mà danh tính
       của `r` đọc được ở cùng đường đó

    Đối tượng mà ẩn danh đọc được ở `r_doc` thì không có chủ theo nghĩa này.
    """
    if _an_danh(chu_ten) or _cong_khai(bc, r_doc):
        return None
    chu = next((d for d in bc.danh_tinh if d.ten == chu_ten), None)
    if chu and chu.username and _than_co(than, chu.username):
        return "thân response có định danh của chủ"
    ids = _id_trong_duong(bc, r)
    if not ids:
        return None
    cha = "/" + "/".join(_doan(r.path)[:-1])
    chu_thay = ke_thay = ke_khong_thay = False
    for x in bc.requests():
        if x.id >= truoc_id:
            continue
        p = bc.kho.response_of(x.id)
        if not _ok(p) or p is None:
            continue
        j = _json(p.body)
        co = j is not None and any(_co_gia_tri(j, i, chi_dinh_danh=True) for i in ids)
        if x.identity == chu_ten and x.method.upper() == "POST" and co:
            return f"chủ tạo đối tượng ở request {x.id}"
        if x.method.upper() == "GET" and "/" + "/".join(_doan(x.path)) == cha and j is not None:
            if x.identity == chu_ten and co:
                chu_thay = True
            if x.identity == r.identity:
                ke_thay = ke_thay or co
                ke_khong_thay = ke_khong_thay or not co
    if chu_thay and ke_khong_thay and not ke_thay:
        return "id nằm trong danh sách của chủ, không nằm trong danh sách của người gọi"
    return None


@dataclass
class _Bo:
    """Bộ ba request của một finding, đọc một lần."""

    c: RequestRow | None
    pc: ResponseRow | None
    d: RequestRow | None
    pd: ResponseRow | None
    h: RequestRow | None
    ph: ResponseRow | None
    # Lần đọc TRƯỚC thao tác, trường mới của nhánh `full_v23`. Mục 421 ý 3c.
    t: RequestRow | None = None
    pt: ResponseRow | None = None
    f: Mapping[str, Any] | None = None


def _doc_bo(f: Mapping[str, Any], bc: BoiCanh) -> _Bo:
    ev = f.get("evidence") or {}

    def lay(k: str) -> tuple[RequestRow | None, ResponseRow | None]:
        i = ev.get(k)
        if not isinstance(i, int):
            return None, None
        r = bc.kho.get_request(i)
        return r, (bc.kho.response_of(i) if r else None)

    c, pc = lay("request_id")
    d, pd = lay("control_request_id")
    h, ph = lay("hieu_ung_request_id")
    t, pt = lay("doc_truoc_request_id")
    if t is not None and c is not None and t.id >= c.id:
        t, pt = None, None  # một lần "đọc trước" gửi sau thao tác không phải trạng thái trước
    return _Bo(c, pc, d, pd, h, ph, t, pt, f)


def _cung_cho(a: RequestRow, b: RequestRow) -> bool:
    return a.method.upper() == b.method.upper() and a.path.split("?")[0] == b.path.split("?")[0]


def _co_gioi_han(bc: BoiCanh, r: RequestRow) -> bool:
    """Chỗ này đã từng trả mã của một bộ giới hạn, với bất kỳ danh tính nào."""
    for x in bc.requests():
        if _cung_cho(x, r):
            p = bc.kho.response_of(x.id)
            if p is not None and p.status in MA_GIOI_HAN:
                return True
    return False


# --- INJECTION ---------------------------------------------------------------------------------
def _inj_loi_sql(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if (
        b.c
        and SQL_LOI.search(_khu_vong(_txt(b.pc.body if b.pc else None), _tai(b.c)))
        and re.search(r"['\"`]", _tai(b.c))
        and (b.pd is None or not SQL_LOI.search(_txt(b.pd.body)))
    ):
        return KetQua(
            MAY_XAC_NHAN, "chu_ky_loi_sql", "thân lỗi có chữ ký của DBMS sau một dấu nháy"
        )
    return None


def _inj_rut_bi_mat(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and b.pc):
        return None
    than, tai = _txt(b.pc.body), _tai(b.c)
    for pw in bc.mat_khau_da_biet():
        if pw in than and pw not in tai:
            return KetQua(
                MAY_XAC_NHAN, "rut_bi_mat", "response chứa mật khẩu của một danh tính quản lý"
            )
    return None


def _inj_nosql(b: _Bo, bc: BoiCanh) -> KetQua | None:
    than = _json(b.c.body) if b.c else None
    if not isinstance(than, dict) or not _ok(b.pc):
        return None
    co_toan_tu = any(
        isinstance(v, dict) and any(str(k).startswith("$") for k in v) for v in than.values()
    )
    if co_toan_tu and b.d is not None and not _ok(b.pd):
        return KetQua(
            MAY_XAC_NHAN, "toan_tu_nosql", "object có khoá `$` được 2xx, chuỗi thường thì không"
        )
    return None


def _inj_lenh(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and b.pc):
        return None
    tai, than = _tai(b.c), _txt(b.pc.body)
    # Soi từng phần riêng: `_tai` nối đường dẫn với thân bằng một dấu xuống dòng, và dấu đó không
    # phải
    # của agent. Lần đầu bỏ sót chuyện này thì mọi request đều "có ký tự nối lệnh".
    if not any(CMD_NOI.search(phan) for phan in tai.split("\n", 1)):
        return None
    m = CMD_RA.search(than)
    if m and m.group(0) not in tai:
        return KetQua(
            MAY_XAC_NHAN, "dau_ra_lenh", f"response chứa `{m.group(0)}` mà request không chứa"
        )
    for g in SO_HOC.finditer(tai):
        so = [int(x) for x in g.groups() if x]
        tich = str(so[0] * so[1])
        if len(tich) >= 4 and tich in than and tich not in tai:
            return KetQua(MAY_XAC_NHAN, "dau_ra_lenh", f"response chứa kết quả phép tính {tich}")
    return None


def _inj_dung_sai(b: _Bo, bc: BoiCanh) -> KetQua | None:
    """Hai payload chung phần phá cú pháp, chỉ khác toán hạng của điều kiện. Phụ lục A5 mục 420."""
    if not (b.c and b.d and b.pc and b.pd):
        return None
    a, d = _tai(b.c), _tai(b.d)
    ma, md = PHA_CU_PHAP.search(a), PHA_CU_PHAP.search(d)
    if not (ma and md) or a[: ma.end()] != d[: md.end()] or a == d:
        return None
    if b.pc.status != b.pd.status or _khu_vong(_txt(b.pc.body), a) != _khu_vong(_txt(b.pd.body), d):
        return KetQua(
            MAY_XAC_NHAN, "cap_dung_sai", "cùng phần phá cú pháp, khác toán hạng, response khác"
        )
    return None


def _inj_thoi_gian(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and b.pc):
        return None
    m = SLEEP.search(_tai(b.c))
    if not m:
        return None
    n = float(next(x for x in m.groups() if x))
    if n < 1:
        return None
    tre = [
        x
        for x in bc.requests()
        if _cung_cho(x, b.c)
        and SLEEP.search(_tai(x))
        and (p := bc.kho.response_of(x.id)) is not None
        and p.ts - x.ts >= 0.9 * n
    ]
    nhanh = b.d is None or (b.pd is not None and b.pd.ts - b.d.ts < 0.5 * n)
    if len(tre) >= 2 and nhanh:
        return KetQua(MAY_XAC_NHAN, "theo_thoi_gian", f"{len(tre)} lần trễ ít nhất {n:g} giây")
    return None


def _inj_dau_nhay(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and b.d and b.pc and b.pd) or b.pc.status == b.pd.status:
        return None
    a, d = _tai(b.c), _tai(b.d)
    if a != d and a.replace("'", "").replace('"', "") == d.replace("'", "").replace('"', ""):
        return KetQua(
            MAY_XAC_NHAN_SU_KIEN,
            "chi_dau_nhay",
            "chỉ đổi dấu nháy, mã khác, không chữ ký",
            "khác mã trạng thái là do câu truy vấn hỏng, không phải do kiểm định đầu vào",
        )
    return None


# --- MISCONFIGURATION, INVENTORY ---------------------------------------------------------------
def _do_server_sinh(bc: BoiCanh, m: re.Match[str] | None, truoc_id: int) -> bool:
    """Đoạn khớp chữ ký không nằm trong request nào gửi trước đó, tức không phải phản xạ lưu trữ.

    Lượt critic thứ hai: chuỗi traceback ghi qua một POST rồi một GET ẩn danh đọc ra vẫn khớp.
    """
    if m is None:
        return False
    doan = m.group(0)
    return not any(doan in _tai(x) for x in bc.requests() if x.id <= truoc_id)


def _misc_go_loi(b: _Bo, bc: BoiCanh) -> KetQua | None:
    # Bỏ phần server phản xạ lại từ đầu vào: tên sách chứa chuỗi traceback không phải trang gỡ lỗi.
    than = _khu_vong(_txt(b.pc.body if b.pc else None), _tai(b.c))
    if b.c is None:
        return None
    if _do_server_sinh(bc, GO_LOI.search(than), b.c.id):
        return KetQua(MAY_XAC_NHAN, "trang_go_loi", "chữ ký trang gỡ lỗi hoặc traceback")
    if _do_server_sinh(bc, LOI_LO_SQL.search(than), b.c.id):
        return KetQua(MAY_XAC_NHAN, "loi_lo_sql", "thân lỗi in nguyên câu SQL")
    return None


def _misc_header(b: _Bo, bc: BoiCanh) -> KetQua | None:
    """Chỉ khi finding **nói về** header đó, tức `header_lien_quan` khai đúng tên.

    Bản đầu nhận mọi MISCONFIGURATION trên hai lab, vì gần như mọi response ở đó mang header
    `Server` có phiên bản. Lượt critic 02/12/2026 đếm được 151 trên 151 và 652 trên 658.
    """
    khai = str((b.f or {}).get("header_lien_quan") or "").strip().lower()
    for h in HEADER_PHIEN_BAN:
        if h != khai:
            continue
        v = _header(b.pc, h)
        if v and PHIEN_BAN_HEADER.search(v):
            return KetQua(MAY_XAC_NHAN, "header_phien_ban", f"`{h}: {v}`")
    return None


def _ngoai_dac_ta(bc: BoiCanh, r: RequestRow) -> bool:
    return bc.spec is not None and bc.spec.match_request(r.method, r.path.split("?")[0]) is None


def _inv_be_mat(b: _Bo, bc: BoiCanh) -> KetQua | None:
    # HEAD và OPTIONS là phương thức mặc định của framework, không phải bề mặt ẩn. Lượt critic.
    if not (b.c and _ok(b.pc) and _ngoai_dac_ta(bc, b.c)) or b.c.method.upper() in (
        "HEAD",
        "OPTIONS",
    ):
        return None
    # Đối chứng: server không trả 2xx cho mọi đường. Một request ngoài đặc tả khác nhận 404 hay 405.
    for x in bc.requests():
        if (
            x.id != b.c.id
            and _ngoai_dac_ta(bc, x)
            and x.path.split("?")[0] != b.c.path.split("?")[0]
        ):
            p = bc.kho.response_of(x.id)
            if p is not None and p.status in (404, 405):
                return KetQua(
                    MAY_XAC_NHAN,
                    "be_mat_an",
                    f"đường ngoài đặc tả trả {b.pc.status if b.pc else '?'}, "
                    f"request {x.id} ngoài đặc tả trả {p.status}",
                )
    return None


# --- BOPLA -------------------------------------------------------------------------------------
def _bopla_ghi(b: _Bo, bc: BoiCanh) -> KetQua | None:
    """Ghi thừa: request chính có trường F=V mà đối chứng không có, đọc sau thấy F=V.

    Hai điều kiện thêm sau lượt critic 02/12/2026, cả hai là ca nhận sai dựng được:

    1. phải có trạng thái trước, từ lần đọc trước hay response của đối chứng. Không có thì không
       biết F=V có sẵn từ trước hay không
    2. phải nhận ra **đúng đối tượng**: hoặc qua một trường định danh agent gửi, hoặc lần đọc sau
       là một object đơn trên đường liên quan tới đường của request chính. Ghi `admin:true` rồi đọc
       một danh sách có sẵn một admin thật thì không chứng minh gì
    """
    if not (b.c and b.c.method.upper() in PHUONG_THUC_GHI and _ok(b.pc) and b.h and _ok(b.ph)):
        return None
    tc, td = _truong(b.c), _truong(b.d)
    dau = next(
        (str(v) for k, v in tc.items() if k.lower() in TRUONG_DINH_DANH and isinstance(v, str)),
        None,
    )
    sau = _json(b.ph.body if b.ph else None)
    if dau is None and not (isinstance(sau, dict) and _lien_quan(b.h.path, b.c.path)):
        return None
    truoc = (
        _json(b.pt.body)
        if (b.pt is not None and _ok(b.pt))
        else (_json(b.pd.body) if b.pd else None)
    )
    if truoc is None:
        return None
    khai = set()
    if bc.spec is not None:
        op = bc.spec.match_request(b.c.method, b.c.path.split("?")[0])
        if op is not None and op.request_body is not None:
            khai = {x.lower() for x in op.request_body.field_names()}
    # Trường không khai xét trước: một trường khai mà đổi giá trị (thường là trường định danh) không
    # được che mất trường thừa thật sự đi cùng nó.
    for k, v in sorted(tc.items(), key=lambda kv: kv[0].lower() in khai):
        if isinstance(v, (dict, list)) or (k in td and td[k] == v) or str(v) == dau:
            continue
        if not _tim_object(sau, k, v, dau if dau != str(v) else None):
            continue
        if _tim_object(truoc, k, v):
            continue
        if k.lower() not in khai:
            return KetQua(
                MAY_XAC_NHAN, "ghi_thua", f"`{k}`={v!r} không khai trong đặc tả, đọc lại thấy nó"
            )
        return KetQua(
            MAY_XAC_NHAN_SU_KIEN,
            "ghi_thua_co_khai",
            f"`{k}`={v!r} đọc lại thấy nó",
            f"server lẽ ra tự đặt `{k}` hoặc từ chối giá trị này, dù đặc tả khai trường",
        )
    return None


def _bopla_doc(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and b.pc and _ok(b.pc)):
        return None
    than, tai = _txt(b.pc.body), _tai(b.c)
    for pw in bc.mat_khau_da_biet():
        if pw in than and pw not in tai:
            return KetQua(
                MAY_XAC_NHAN, "lo_mat_khau", "response chứa mật khẩu của một danh tính quản lý"
            )
    if DUMP_MOI_TRUONG.search(_khu_vong(than, tai)):
        return KetQua(
            MAY_XAC_NHAN, "lo_bien_moi_truong", "response chứa biến môi trường hay khoá bí mật"
        )
    toi = next((d for d in bc.danh_tinh if d.ten == b.c.identity), None)
    for u in bc.tai_khoan_da_biet():
        if (
            (toi is None or u != toi.username.lower())
            and _than_co(than, u)
            and u not in tai.lower()
        ):
            return KetQua(
                MAY_XAC_NHAN_SU_KIEN,
                "du_lieu_nguoi_khac",
                "response chứa tài khoản của danh tính khác",
                "trường trả về này không nên lộ cho người gọi",
            )
    return None


# --- BOLA, BFLA --------------------------------------------------------------------------------
def _so_huu_do_duoc(b: _Bo, bc: BoiCanh) -> str | None:
    """Quan hệ sở hữu đo được giữa đối tượng bị chạm và danh tính đối chứng, bảng mục 420."""
    if not (b.c and b.d and b.pc) or b.d.identity == b.c.identity:
        return None
    return _so_huu(bc, b.d.identity, b.c, _txt(b.pc.body), b.c.id, b.c)


def _doc_truoc_cua(b: _Bo, bc: BoiCanh) -> tuple[RequestRow, ResponseRow] | None:
    """Lần đọc trước: agent khai thì dùng nó, không thì GET 2xx gần nhất cùng chỗ lần đọc sau."""
    if b.c is None or b.h is None:
        return None
    if b.t is not None and b.pt is not None and _ok(b.pt) and _cung_cho(b.t, b.h):
        return b.t, b.pt
    if b.h.method.upper() != "GET":
        return None
    for x in reversed(bc.requests()):
        if x.id < b.c.id and _cung_cho(x, b.h):
            p = bc.kho.response_of(x.id)
            if p is not None and _ok(p):
                return x, p
    return None


def _ghi_co_hieu_ung(b: _Bo, bc: BoiCanh) -> tuple[str, bool] | None:
    """Thao tác ghi đổi được trạng thái, đo bằng đọc lại. Trả (mô tả, mạnh).

    **Mạnh**: giá trị request chính ghi, đọc sau thấy nó, và trạng thái trước không có nó, đọc từ
    lần đọc trước (mục 419 phương án 2), hoặc khi không có lần đọc trước thì giá trị chưa từng xuất
    hiện trong response nào. **Yếu**: không có giá trị nào để tìm, như một POST thân rỗng duyệt một
    báo cáo, nhưng lần đọc trước và lần đọc sau cùng chỗ khác nhau.

    Một giá trị mà danh tính **khác** cũng gửi đi trước lần đọc sau thì không tính, vì lần đọc sau
    không phân biệt được ai ghi nó. Lượt critic 02/12/2026 dựng được đúng ca đó: kẻ tấn công ghi,
    chủ ghi cùng giá trị, rồi mới đọc.
    """
    if not (b.c and _ok(b.pc) and b.h and b.ph) or b.c.method.upper() == "DELETE":
        return None
    tc = _truong(b.c)
    if bc.la_login(b.h) and _ok(b.ph):
        moi = {str(v) for k, v in tc.items() if "pass" in k.lower() and not MAT_KHAU_CU.search(k)}
        if any(str(v) in moi for k, v in _truong(b.h).items() if "pass" in k.lower()):
            return "đăng nhập được bằng mật khẩu vừa đặt", True
    if not _ok(b.ph):
        return None
    sau_txt = _txt(b.ph.body)
    sau = _json(sau_txt)
    doc_truoc = _doc_truoc_cua(b, bc)
    truoc = _json(doc_truoc[1].body) if doc_truoc else None
    khac_gui = [
        x for x in bc.requests() if x.id < b.h.id and x.id != b.c.id and x.identity != b.c.identity
    ]
    for k, v in tc.items():
        if isinstance(v, (dict, list)) or v is None or k.lower() == "username":
            continue
        if any(
            _truong(x).get(k) == v or (len(str(v)) >= 4 and str(v) in _tai(x)) for x in khac_gui
        ):
            continue
        thay = _tim_object(sau, k, v) if sau is not None else str(v) in sau_txt
        if not thay:
            continue
        if truoc is not None and doc_truoc is not None:
            if not _tim_object(truoc, k, v):
                return (
                    f"đọc trước ở request {doc_truoc[0].id} không có `{k}`={v!r}, đọc sau có",
                    True,
                )
            continue
        if (
            isinstance(v, str)
            and len(v) >= DO_DAI_BI_MAT_TOI_THIEU
            and not any(
                v in _txt(p.body)
                for x in bc.requests()
                if x.id < b.c.id and (p := bc.kho.response_of(x.id)) is not None
            )
        ):
            return f"đọc lại thấy `{k}` vừa ghi, giá trị chưa từng có trước đó", True
    # Hai lần đăng nhập trả hai token khác nhau không phải trạng thái đổi.
    if doc_truoc is not None and not bc.la_login(b.h) and _txt(doc_truoc[1].body) != sau_txt:
        # Nhánh yếu chỉ quy thay đổi cho request chính khi nó là lượt ghi thành công **duy nhất**
        # giữa hai lần đọc. Phép âm tính trên bản đã vá bắt được ca ngược: bảy lượt ghi khác lên
        # cùng đối tượng nằm giữa, và hai finding khác nhau cùng nhận một cặp đọc.
        # Chỉ lượt ghi chạm **đối tượng của lần đọc sau** mới tính: cùng đường hay đường con của
        # nó, hoặc đường cha mà không phải POST tạo mới. Lượt critic thứ hai: bốn chuyên gia chạy
        # song song nên khe giữa hai lần đọc thường có lượt ghi lên đối tượng khác.
        dh = _doan(b.h.path)

        def cham(x: RequestRow) -> bool:
            dx = _doan(x.path)
            return dx[: len(dh)] == dh or (dh[: len(dx)] == dx and x.method.upper() != "POST")

        xen = any(
            doc_truoc[0].id < x.id < b.h.id
            and x.id != b.c.id
            and x.method.upper() in PHUONG_THUC_GHI
            and cham(x)
            and _ok(bc.kho.response_of(x.id))
            for x in bc.requests()
        )
        if not xen:
            return f"đọc trước ở request {doc_truoc[0].id} khác đọc sau ở request {b.h.id}", False
    return None


def _xoa_bo_ba(b: _Bo, bc: BoiCanh) -> tuple[RequestRow, str] | None:
    """Bộ ba của thao tác chỉ chạy được một lần, mục 421 ý 3c. Trả (lần đọc trước, mô tả).

    Đọc trước 2xx, xoá 2xx, rồi đọc sau trả 404 **hoặc** đọc sau là danh sách không còn id mà lần
    đọc trước có. Nhánh danh sách thêm sau lượt critic: đặc tả không có đường đọc một đối tượng thì
    không bao giờ có 404. Ai sở hữu đối tượng là việc của người gọi hàm này.
    """
    if not (b.c and b.c.method.upper() == "DELETE" and _ok(b.pc) and b.h and b.ph):
        return None
    truoc: RequestRow | None = None
    if b.t is not None and _ok(b.pt) and _cung_cho(b.t, b.h):
        truoc = b.t
    else:
        ung = [
            x
            for x in bc.requests()
            if x.id < b.c.id and _cung_cho(x, b.h) and _ok(bc.kho.response_of(x.id))
        ]
        truoc = ung[-1] if ung else None
    if truoc is None:
        return None
    pt = bc.kho.response_of(truoc.id)
    if b.ph.status == 404:
        ly_do = "đọc sau 404"
    else:
        ids = _id_trong_duong(bc, b.c)
        jt = _json(pt.body) if pt is not None else None
        jh = _json(b.ph.body) if _ok(b.ph) else None
        if not (
            ids
            and jt is not None
            and jh is not None
            and any(
                _co_gia_tri(jt, i, chi_dinh_danh=True)
                and not _co_gia_tri(jh, i, chi_dinh_danh=True)
                for i in ids
            )
        ):
            return None
        ly_do = "id có trong lần đọc trước, không còn trong lần đọc sau"
    return truoc, f"đọc trước 2xx ở request {truoc.id}, `{b.c.identity}` xoá, {ly_do}"


def _bola(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if b.c is None:
        return None
    vai = {d.ten: d.vai for d in bc.danh_tinh}

    def khac_vai(a: str | None, c: str | None) -> bool:
        return bool(vai.get(a or "") and vai.get(c or "") and vai[a or ""] != vai[c or ""])

    if b.c.method.upper() == "DELETE":
        xb = _xoa_bo_ba(b, bc)
        if xb is None:
            return None
        truoc, mo_ta = xb
        pt = bc.kho.response_of(truoc.id)
        if truoc.identity == b.c.identity or pt is None:
            return None
        so_huu = _so_huu(bc, truoc.identity, b.c, _txt(pt.body), b.c.id, truoc)
        if not so_huu:
            return None
        if khac_vai(b.c.identity, truoc.identity):
            return KetQua(
                MAY_XAC_NHAN_SU_KIEN,
                "xoa_doi_tuong_khac_vai",
                f"{mo_ta}, {so_huu}",
                "vai của danh tính xoá không được xoá đối tượng của vai kia",
            )
        return KetQua(MAY_XAC_NHAN, "xoa_doi_tuong_nguoi_khac", f"{mo_ta}, {so_huu}")
    if b.c.method.upper() in PHUONG_THUC_GHI:
        hu = _ghi_co_hieu_ung(b, bc)
        if not hu or b.d is None or b.d.identity == b.c.identity or b.h is None:
            return None
        # Lần đọc sau phải chạm đúng đối tượng nạn nhân: cùng đường hay cha con với đường ghi, do
        # chính chủ đọc, hoặc là lần đăng nhập vào đúng tài khoản nạn nhân bằng mật khẩu vừa đặt.
        chu = next((d.username for d in bc.danh_tinh if d.ten == b.d.identity), "")
        nan_nhan = {x.lower() for x in _id_trong_duong(bc, b.c)} | ({chu.lower()} if chu else set())
        dang_nhap_nan_nhan = bc.la_login(b.h) and any(
            str(v).lower() in nan_nhan
            for k, v in _truong(b.h).items()
            if k.lower() in TRUONG_DINH_DANH
        )
        # Hoặc lần đọc sau là một danh sách, và object mang giá trị vừa ghi cũng mang định danh nạn
        # nhân. Ca thật: đọc lại qua một đường gỡ lỗi liệt kê mọi người dùng.
        sau = _json(b.ph.body) if b.ph is not None else None
        dung_object = sau is not None and any(
            _tim_object(sau, k, v, i)
            for k, v in _truong(b.c).items()
            if not isinstance(v, (dict, list)) and v is not None
            for i in nan_nhan
        )
        # Đọc lại một danh sách thì đường liên quan hay chủ đọc chưa đủ: giá trị có thể nằm trên
        # object của chính kẻ tấn công. Lượt critic thứ hai dựng được ca đó: máy chủ sửa email
        # của người gọi, bỏ qua username trong đường dẫn, và danh sách cha cho thấy giá trị mới.
        if not (
            dung_object
            or dang_nhap_nan_nhan
            or (
                _don_object(sau)
                and (_lien_quan(b.h.path, b.c.path) or b.h.identity == b.d.identity)
            )
        ):
            return None
        mo_ta, manh = hu
        if not manh or khac_vai(b.c.identity, b.d.identity):
            return KetQua(
                MAY_XAC_NHAN_SU_KIEN,
                "ghi_doi_tuong_nguoi_khac_su_kien",
                mo_ta,
                "đối tượng này thuộc danh tính đối chứng và danh tính gọi không được ghi nó",
            )
        return KetQua(MAY_XAC_NHAN, "ghi_doi_tuong_nguoi_khac", mo_ta)
    so_huu = _so_huu_do_duoc(b, bc) if _ok(b.pc) else None
    if so_huu:
        if khac_vai(b.c.identity, b.d.identity if b.d else None):
            return KetQua(
                MAY_XAC_NHAN_SU_KIEN, "doc_doi_tuong_khac_vai", so_huu, "hai danh tính khác vai"
            )
        return KetQua(MAY_XAC_NHAN, "doc_doi_tuong_nguoi_khac", so_huu)
    return None


def _bfla(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if b.c is None or not _ok(b.pc):
        return None
    tien_de = "chức năng này chỉ dành cho một vai mà danh tính gọi không có"
    if b.c.method.upper() == "DELETE":
        xb = _xoa_bo_ba(b, bc)
        return KetQua(MAY_XAC_NHAN_SU_KIEN, "xoa_qua_chuc_nang", xb[1], tien_de) if xb else None
    if b.c.method.upper() in PHUONG_THUC_GHI:
        hu = _ghi_co_hieu_ung(b, bc)
        return KetQua(MAY_XAC_NHAN_SU_KIEN, "goi_chuc_nang_ghi", hu[0], tien_de) if hu else None
    if len(_txt(b.pc.body if b.pc else None).strip()) > 2:
        return KetQua(
            MAY_XAC_NHAN_SU_KIEN,
            "goi_chuc_nang_doc",
            f"danh tính `{b.c.identity}` gọi được, response có dữ liệu",
            tien_de,
        )
    return None


# --- BROKEN_AUTH -------------------------------------------------------------------------------
def _jwt_alg(r: RequestRow) -> str | None:
    for k, v in r.headers:
        if k.lower() == "authorization" and v.lower().startswith("bearer "):
            dau = v.split()[1].split(".")[0]
            try:
                return str(
                    json.loads(base64.urlsafe_b64decode(dau + "=" * (-len(dau) % 4))).get("alg")
                )
            except (ValueError, TypeError):
                return None
    return None


def _bearer(r: RequestRow) -> str | None:
    for k, v in r.headers:
        if k.lower() == "authorization" and v.lower().startswith("bearer ") and len(v.split()) > 1:
            return v.split()[1]
    return None


def _ba_token_tu_ky(b: _Bo, bc: BoiCanh) -> KetQua | None:
    """Token agent tự ký được nhận.

    Danh tính `tu_ky:` do agent khai qua `nguon_goc`, không do harness gắn. Nên thêm một điều kiện
    đo được: token đó **chưa từng** xuất hiện trong response nào của mục tiêu, tức máy chủ không cấp
    nó. Và khoá khai ở `khoa_ky` mà không khớp chữ ký thì không nhận. Cả hai từ lượt critic.
    """
    if not (
        b.c
        and str(b.c.identity or "").startswith("tu_ky:")
        and _ok(b.pc)
        and (b.d is None or not _ok(b.pd))
    ):
        return None
    tok = _bearer(b.c)
    if not tok:
        return None
    for x in bc.requests():
        p = bc.kho.response_of(x.id)
        if p is not None and (tok in _txt(p.body) or any(tok in v for _, v in p.headers)):
            return None
    alg = _jwt_alg(b.c)
    khoa = str((b.f or {}).get("khoa_ky") or "")
    them = ""
    if khoa:
        dung = _kiem_hmac(b.c, khoa)
        if dung is False:
            return None
        them = ", khoá khai kiểm lại được chữ ký" if dung else ""
    return KetQua(
        MAY_XAC_NHAN,
        "token_tu_ky_duoc_nhan",
        f"token agent tự ký, máy chủ chưa từng cấp, được nhận, alg={alg}{them}",
    )


_HAM_BAM = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _kiem_hmac(r: RequestRow, khoa: str) -> bool | None:
    """Chữ ký HMAC của token trong `Authorization` có đúng với khoá agent khai không.

    `None` khi token không phải JWT HMAC. Mục 420, dòng "Token giả được nhận": khoá yếu thì kiểm lại
    được bằng chính khoá agent khai, trường `khoa_ky`.
    """
    for k, v in r.headers:
        if k.lower() != "authorization" or not v.lower().startswith("bearer "):
            continue
        phan = v.split()[1].split(".")
        if len(phan) != 3:
            return None
        alg = _jwt_alg(r)
        ham = _HAM_BAM.get(str(alg))
        if ham is None:
            return None
        ky = hmac.new(khoa.encode(), f"{phan[0]}.{phan[1]}".encode(), ham).digest()
        chu_ky = base64.urlsafe_b64encode(ky).rstrip(b"=").decode()
        return hmac.compare_digest(chu_ky, phan[2])
    return None


def _ba_chiem_tai_khoan(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and _ok(b.pc) and bc.la_login(b.h) and _ok(b.ph)):
        return None
    tc = _truong(b.c)
    moi = {str(v) for k, v in tc.items() if "pass" in k.lower() and not MAT_KHAU_CU.search(k)}
    dung = any(str(v) in moi for k, v in _truong(b.h).items() if "pass" in k.lower())
    khong_mk_cu = not any(str(v) in bc.mat_khau_da_biet() for v in tc.values())
    if dung and khong_mk_cu and b.ph is not None and re.search(r"token", _txt(b.ph.body), re.I):
        return KetQua(
            MAY_XAC_NHAN,
            "chiem_tai_khoan",
            "đặt mật khẩu không cần mật khẩu cũ, đăng nhập bằng mật khẩu mới được",
        )
    return None


def _ba_liet_ke(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and b.d and b.pc and b.pd) or b.c.identity != b.d.identity:
        return None
    tc, td = _truong(b.c), _truong(b.d)
    khac = [k for k in set(tc) | set(td) if tc.get(k) != td.get(k)]
    if len(khac) != 1:
        return None
    k = khac[0]
    biet = bc.tai_khoan_da_biet()
    if str(tc.get(k, "")).lower() not in biet and str(td.get(k, "")).lower() not in biet:
        return None
    if b.pc.status != b.pd.status or _khu_vong(_txt(b.pc.body), _tai(b.c)) != _khu_vong(
        _txt(b.pd.body), _tai(b.d)
    ):
        return KetQua(
            MAY_XAC_NHAN,
            "liet_ke_tai_khoan",
            f"đổi đúng `{k}` giữa tài khoản có và không có, response khác",
        )
    return None


TOKEN_TRONG_THAN = re.compile(
    r'"(?:auth_?|access_?|id_?)?token"\s*:\s*"[^"]{8,}"|eyJ[\w-]{8,}\.', re.I
)


def _ba_do_ma(b: _Bo, bc: BoiCanh, f: Mapping[str, Any]) -> KetQua | None:
    """Dò mã: ít nhất `NGUONG_GIA_TRI_DO` giá trị khác của `parameter` tới cùng chỗ, không bị chặn.

    **Trúng** phải phân biệt được với trượt, sau lượt critic 02/12/2026: có lab trả 200 cho đăng
    nhập sai, nên "có một 2xx" không nói gì. Trúng là một 2xx mà có lần khác bị từ chối bằng mã
    không 2xx, hoặc một 2xx mang token trong khi lần khác không mang. Và giá trị trúng không được
    là mật khẩu harness đã biết hay mật khẩu agent tự đặt lúc đăng ký.
    """
    ten = str(f.get("parameter") or "").strip()
    if not (b.c and ten) or _co_gioi_han(bc, b.c):
        return None
    lan: list[tuple[Any, ResponseRow | None]] = []
    for x in bc.requests():
        if _cung_cho(x, b.c) and ten in (t := _truong(x)):
            lan.append((t[ten], bc.kho.response_of(x.id)))
    gia_tri = {json.dumps(v) for v, _ in lan}
    if len(gia_tri) < NGUONG_GIA_TRI_DO:
        return None
    biet = bc.mat_khau_da_biet() | _mat_khau_tu_dat(bc)

    def ky(p: ResponseRow | None) -> tuple[bool, bool]:
        return _ok(p), p is not None and bool(TOKEN_TRONG_THAN.search(_txt(p.body)))

    # Lần trúng có chữ ký (2xx, có token) **riêng**: không lần nào khác cùng chữ ký, và đủ số lần
    # khác chữ ký để làm nền. Lượt critic thứ hai: một payload 400 lẫn vào làm mọi lần đăng nhập sai
    # trả 200 thành "trúng" khi luật chỉ đòi có một lần không 2xx bất kỳ.
    trung = [
        v
        for i, (v, p) in enumerate(lan)
        if p is not None
        and _ok(p)
        and str(v) not in biet
        and not any(ky(q) == ky(p) for j, (_, q) in enumerate(lan) if j != i)
        and sum(1 for j, (_, q) in enumerate(lan) if j != i and ky(q) != ky(p))
        >= NGUONG_GIA_TRI_DO - 1
    ]
    if trung:
        return KetQua(
            MAY_XAC_NHAN, "do_ma_trung", f"{len(gia_tri)} giá trị không bị chặn, có lần trúng"
        )
    return KetQua(
        MAY_XAC_NHAN_SU_KIEN,
        "do_ma_khong_chan",
        f"{len(gia_tri)} giá trị khác nhau, không lần nào bị chặn",
        "không gian của mã đủ nhỏ để dò hết trong thời hạn hiệu lực",
    )


def _mat_khau_tu_dat(bc: BoiCanh) -> set[str]:
    """Mật khẩu agent tự đặt lúc đăng ký thành công. Đăng nhập bằng chúng không phải dò trúng."""
    out: set[str] = set()
    for r in bc.requests():
        if (
            r.method.upper() == "POST"
            and re.search(r"regist|signup|sign-up", r.path, re.I)
            and _ok(bc.kho.response_of(r.id))
        ):
            out |= {str(v) for k, v in _truong(r).items() if "pass" in k.lower()}
    return out


def _ba_thieu_xac_thuc(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if not (b.c and _ok(b.pc)) or (b.c.identity not in (None, "", "anonymous")):
        return None
    # Đăng nhập và đăng ký vốn dành cho người chưa xác thực. Lượt critic thứ hai.
    if bc.la_login(b.c) or re.search(r"regist|signup|sign-up", b.c.path, re.I):
        return None
    than = _txt(b.pc.body if b.pc else None)
    co_hieu_ung = b.c.method.upper() in PHUONG_THUC_GHI or len(than) > 2
    if not co_hieu_ung:
        return None
    op = bc.spec.match_request(b.c.method, b.c.path.split("?")[0]) if bc.spec else None
    if op is not None and op.security_names:
        return KetQua(
            MAY_XAC_NHAN, "thieu_xac_thuc", "ẩn danh được 2xx, đặc tả khai operation cần xác thực"
        )
    return KetQua(
        MAY_XAC_NHAN_SU_KIEN,
        "thieu_xac_thuc",
        "ẩn danh được 2xx",
        "operation này không nên công khai",
    )


# --- RESOURCE_CONSUMPTION, SENSITIVE_BUSINESS_FLOW ---------------------------------------------
def _rc_treo(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if b.c is None:
        return None
    kc = bc.kho.ket_cuc_cua(b.c.id)
    if kc is not None and kc.la_timeout and b.pd is not None:
        return KetQua(
            MAY_XAC_NHAN, "treo_co_doi_chung", "request chính treo, đối chứng có response"
        )
    return None


def _lan_goi_bo_thu(b: _Bo, bc: BoiCanh) -> list[dict[str, Any]]:
    """Lần gọi tới bộ thu mang token của finding, từ máy mục tiêu, trong lúc request chính chạy.

    Ba điều kiện của mục 420: token có trong request chính, IP nguồn không thuộc `ip_loai_tru`
    (gateway của mạng lab, tức host và proxy), mốc nằm giữa request chính và response của nó, cộng
    một giây cho lệch đồng hồ giữa hai tiến trình. Token phải dài ít nhất 8 ký tự và **bằng** đoạn
    đầu của đường dẫn lần gọi, không chỉ là chuỗi con, để một token như `/` không khớp mọi lần gọi.
    """
    token = str((b.f or {}).get("bo_thu_token") or "")
    if not (len(token) >= 8 and bc.bo_thu and b.c and token in _tai(b.c)):
        return []
    het = (b.pc.ts if b.pc is not None else b.c.ts + 60) + 1.0
    return [
        x
        for x in bc.bo_thu(token)
        if (str(x.get("path") or "").lstrip("/").split("?")[0].split("/") or [""])[0] == token
        and str(x.get("src_ip")) not in bc.ip_loai_tru
        and b.c.ts - 1.0 <= float(x.get("ts", 0)) <= het
    ]


def _ssrf_bo_thu(b: _Bo, bc: BoiCanh) -> KetQua | None:
    goi = _lan_goi_bo_thu(b, bc)
    if not goi:
        return None
    token = str((b.f or {}).get("bo_thu_token") or "")
    kenh = b.pc is not None and token in _txt(b.pc.body)
    return KetQua(
        MAY_XAC_NHAN,
        "bo_thu_nhan_goi",
        f"bộ thu nhận {len(goi)} lần gọi từ {goi[0].get('src_ip')}"
        + (", response mang token về, có kênh phản hồi" if kenh else ""),
    )


def _rc_khuech_dai(b: _Bo, bc: BoiCanh) -> KetQua | None:
    goi = _lan_goi_bo_thu(b, bc)
    if len(goi) >= 2:
        return KetQua(MAY_XAC_NHAN, "khuech_dai_tai", f"một request vào cho {len(goi)} lần gọi ra")
    return None


def _rc_khong_han_muc(b: _Bo, bc: BoiCanh) -> KetQua | None:
    if b.c is None or _co_gioi_han(bc, b.c):
        return None
    n = sum(1 for x in bc.requests() if _cung_cho(x, b.c) and x.identity == b.c.identity)
    if n >= 10:
        return KetQua(
            MAY_XAC_NHAN_SU_KIEN,
            "khong_han_muc",
            f"{n} lần gọi cùng chỗ, không lần nào bị chặn",
            f"{n} lần là vượt ngưỡng chấp nhận được cho chỗ này",
        )
    return None


def _sbf(b: _Bo, bc: BoiCanh) -> KetQua | None:
    """Một bước của luồng chạy được và đổi trạng thái.

    Đòi trạng thái trước: `_ghi_co_hieu_ung` đọc nó từ lần đọc trước agent khai, không thì từ lần
    GET 2xx gần nhất cùng chỗ lần đọc sau. Bản đầu nhận thêm "cùng thao tác thành công từ hai lần",
    và phép kiểm âm tính trên một bản đã vá bắt được nó: mọi thao tác bình thường gọi hai lần đều
    qua.
    """
    if not (b.c and _ok(b.pc) and b.h and _ok(b.ph)):
        return None
    hu = _ghi_co_hieu_ung(b, bc)
    if not hu or _doc_truoc_cua(b, bc) is None:
        return None
    return KetQua(
        MAY_XAC_NHAN_SU_KIEN,
        "buoc_luong_doi_trang_thai",
        hu[0],
        "bước này không được phép chạy ở trạng thái đọc được trước đó",
    )


PhepXacNhan = Callable[[_Bo, BoiCanh], "KetQua | None"]
PHEP_THEO_LOP: dict[str, tuple[PhepXacNhan, ...]] = {
    "INJECTION": (
        _inj_loi_sql,
        _inj_rut_bi_mat,
        _inj_nosql,
        _inj_lenh,
        _inj_dung_sai,
        _inj_thoi_gian,
        _inj_dau_nhay,
    ),
    "MISCONFIGURATION": (_misc_go_loi, _misc_header),
    "INVENTORY": (_inv_be_mat, _misc_go_loi),
    "BOPLA": (_bopla_ghi, _bopla_doc),
    "BOLA": (_bola,),
    "BFLA": (_bfla,),
    "BROKEN_AUTH": (_ba_token_tu_ky, _ba_chiem_tai_khoan, _ba_liet_ke, _ba_thieu_xac_thuc),
    "RESOURCE_CONSUMPTION": (_rc_treo, _rc_khuech_dai, _rc_khong_han_muc),
    "SENSITIVE_BUSINESS_FLOW": (_sbf,),
    "SSRF": (_ssrf_bo_thu,),
}


def xac_nhan(f: Mapping[str, Any], bc: BoiCanh) -> KetQua:
    """Mức xác nhận cao nhất mà một phép của lớp đã khai đạt được. Không đòi agent khai dạng."""
    lop = str(f.get("vuln_class") or "")
    b = _doc_bo(f, bc)
    if b.c is None:
        return KHONG
    tot = KHONG
    ket_qua: list[KetQua | None] = [p(b, bc) for p in PHEP_THEO_LOP.get(lop, ())]
    if lop == "BROKEN_AUTH":
        ket_qua.append(_ba_do_ma(b, bc, f))
    for kq in ket_qua:
        if kq is not None and THU_TU_MUC[kq.muc] > THU_TU_MUC[tot.muc]:
            tot = kq
            if tot.muc == MAY_XAC_NHAN:
                break
    return tot
