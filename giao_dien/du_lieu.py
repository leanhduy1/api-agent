"""Đọc một thư mục run thành dữ liệu cho báo cáo và cho màn hình theo dõi.

**Chỉ đọc, không bao giờ ghi vào thư mục run.** Kho bằng chứng mở bằng `mode=ro`, cùng cách
`eval/` đã dùng, xem `docs/DIVERGENCE.md` mục 62. Mọi con số báo cáo in ra phải truy được về một
trong năm file dưới đây, đúng dấu hiệu sai thứ hai của mục 401 `DECISIONS.md`:

- `run.json`: cấu hình, đồng hồ, số lượt, số request, chi phí
- `findings.json`: danh sách lỗ hổng
- `coverage.json`: độ phủ từng operation
- `evidence.sqlite`: request và response nguyên văn
- `poc/<id>.sh`: lệnh tái hiện do code sinh

Ngoài năm file ấy, file đặc tả ở `meta.spec_path` được đọc **chỉ** để lấy tên, phiên bản và
`servers` cho trang bìa. Không con số nào của báo cáo đến từ nó, kể cả mẫu số operation, vốn lấy từ
`coverage.json`.

**Che bí mật trước khi bất cứ thứ gì rời module này.** Kho bằng chứng chứa token và mật khẩu
nguyên văn. Báo cáo là thứ được gửi đi, nên `che_bi_mat` chạy trên mọi header và mọi thân mà
module này trả ra, chứ để từng chỗ in tự nhớ mà che. Dấu hiệu sai thứ ba của mục 401.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Tên header mang bí mật. So không phân biệt hoa thường. Ngoài danh sách này, mọi header có tên
# khớp `_KHOA_BI_MAT` cũng bị che, nên `X-Access-Token` và `X-Csrf-Token` không lọt. Bản đầu chỉ so
# tên chính xác, và một lượt review context sạch tái lập được hai token lọt qua hai header tên lạ.
_HEADER_BI_MAT = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "proxy-authorization",
    }
)

# Khoá JSON hay tên trường form mà giá trị bị che. Khớp một phần tên, không phân biệt hoa
# thường, nên `auth_token`, `accessToken`, `user_password` đều bị che. Giữ **tên** trường lại, vì
# với lỗ hổng lộ dữ liệu chính việc trường ấy có mặt là bằng chứng.
_KHOA_BI_MAT = re.compile(r"pass|secret|token|api[_-]?key|credential|private", re.IGNORECASE)

# Một JWT, đủ hay thiếu phần. Che cả khi nó nằm trong chuỗi tự do, ví dụ trong lời kể của model.
# Nhận cả đoạn bị cắt kiểu `eyJhbGciOiJIUzI1NiIs...` lẫn dạng đầu vào của `john` có chữ ký hex sau
# dấu `#`, vì cả hai đều đã xuất hiện trong lời kể của agent trên run thật ngày 15/11/2026.
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){0,2}(?:#[0-9a-fA-F]{16,})?")

# Khoá mang **định danh** chứ bí mật. Một giá trị từng nằm dưới khoá này **trong request** thì không
# đưa vào tập bí mật, để một mật khẩu trùng tên tài khoản không làm báo cáo che mất mọi tên tài
# khoản.
_KHOA_DINH_DANH = re.compile(r"^(user(name)?|login|email|name|id)$", re.IGNORECASE)

# Giá trị ngắn hơn mức này không vào tập bí mật. Bốn ký tự trở xuống thì che theo chuỗi sẽ xoá cả
# những từ thường gặp trong văn, và một mật khẩu ngắn như vậy vẫn được che theo khoá.
BI_MAT_TOI_THIEU = 5

# Độ sâu tối đa khi duyệt một thân JSON để che. Sâu hơn thì phần bên trong thay bằng một dòng báo.
# **Vì sao có trần, đo được.** Chuyên gia `RESOURCE_CONSUMPTION` được dạy gửi JSON lồng sâu, và
# `runs/moc-c2d604c1/vampi-full-co_lo_hong/lan-6` request 157 là một thân lồng **2000 tầng**. Bản
# đầu duyệt đệ quy nên nổ `RecursionError`, làm cả báo cáo lẫn màn hình theo dõi chết, và run ấy
# không bao giờ ra được báo cáo. Một lượt review context sạch tái lập được.
SAU_TOI_DA = 64

# Thân dài hơn mức này thì cắt khi trình bày. Báo cáo là để người đọc, nguyên văn đầy đủ vẫn nằm
# trong kho bằng chứng.
THAN_TOI_DA = 2500

# Gán bí mật trong văn bản tự do, kiểu `SECRET = "Brrf9BD3vhjzr2biuY2n"` của trang debugger
# Werkzeug.
# Một lượt phản biện đọc báo cáo tìm thấy hai bí mật như vậy in nguyên văn trong khi mật khẩu thì bị
# che, tức chính sách che không nhất quán.
_GAN_BI_MAT = re.compile(
    r"(?i)\b([A-Za-z_]*(?:secret|passw(?:or)?d|token|api_?key)[A-Za-z_]*)(\s*[:=]\s*)"
    r"([\"'])([^\"'\n]{4,})\3"
)


class BoChe:
    """Che bí mật trong chuỗi tự do: mọi JWT, mọi phép gán bí mật, và mọi giá trị trong một tập bí
    mật đã biết.

    Tập bí mật rút từ **chính kho bằng chứng** của run, xem `KhoBangChung._rut_bi_mat`: giá trị của
    mọi trường bí mật trong mọi request và response, JSON hay form, cộng giá trị của mọi header bí
    mật. Lý do phải che theo giá trị chứ chỉ theo khoá: đo trên
    `runs/v18-vampi/vampi-full-co_lo_hong/lan-1` ngày 17/11/2026, bản che theo khoá để lọt mật khẩu
    lab **22 lần**, vì agent trích nó vào lời kể, và vì một lỗ hổng SQL injection trả mật khẩu dưới
    khoá `email` vốn không phải khoá bí mật.

    **Nhãn che là `[REDACTED-n]`, đánh số theo thứ tự xuất hiện trong một bộ che.** Cùng số nghĩa
    là cùng giá trị, nên người đọc vẫn thấy request 15 ghi và request 18 đọc lại **cùng** một mật
    khẩu. Bản trước dùng sáu ký tự sha256, `•••• #e6c3da`, và một lượt phản biện theo chuẩn
    YesWeHack chỉ ra hai chỗ yếu: nó không phải quy ước người đọc báo cáo bảo mật quen, và với mật
    khẩu yếu thì sáu ký tự băm vẫn dò từ điển ngược được. Số thứ tự không mang gì của giá trị.
    """

    def __init__(self, bi_mat: frozenset[str] = frozenset()) -> None:
        self.bi_mat = bi_mat
        self._so: dict[str, int] = {}
        # Dài trước ngắn, để một bí mật là chuỗi con của bí mật khác không che dở dang.
        ds = sorted((b for b in bi_mat if len(b) >= BI_MAT_TOI_THIEU), key=len, reverse=True)
        self._re = re.compile("|".join(re.escape(b) for b in ds)) if ds else None

    def nhan(self, gia_tri: str) -> str:
        """Nhãn cho một giá trị bí mật. Cùng giá trị luôn ra cùng nhãn trong một bộ che."""
        if gia_tri not in self._so:
            self._so[gia_tri] = len(self._so) + 1
        return f"[REDACTED-{self._so[gia_tri]}]"

    def __call__(self, s: str) -> str:
        s = _JWT.sub(lambda m: self.nhan(m.group(0)), s)
        s = _GAN_BI_MAT.sub(
            lambda m: m.group(1) + m.group(2) + m.group(3) + self.nhan(m.group(4)) + m.group(3), s
        )
        if self._re is not None:
            s = self._re.sub(lambda m: self.nhan(m.group(0)), s)
        return s


_CHE_JWT = BoChe()


def che_chuoi(s: str) -> str:
    """Che mọi JWT trong một chuỗi tự do. Không biết tập bí mật nào, dùng khi chưa có kho."""
    return _CHE_JWT(s)


# Che theo **ngữ cảnh**: một chuỗi đứng ngay sau chữ mật khẩu, token hay khoá. Chỉ dùng khi kho bằng
# chứng hỏng và tập bí mật rỗng. Nó là heuristic nên bắt sót và bắt nhầm được, vì vậy báo cáo dùng
# nó cho **tiêu đề** và ẩn hẳn lời kể dài.
_NGU_CANH = re.compile(
    r"(?i)(pass(?:word)?|passwd|mật khẩu|token|secret|khoá|key)(\s*[:=]\s*|\s+là\s+|\s+)"
    r"([`\"']?)([^\s`\"',;]{4,})"
)


def che_ngu_canh(s: str, che: BoChe = _CHE_JWT) -> str:
    return _NGU_CANH.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + che.nhan(m.group(4)), s)


def _la_ten_bi_mat(ten: str) -> bool:
    return ten.lower() in _HEADER_BI_MAT or bool(_KHOA_BI_MAT.search(ten))


def _che_json(x: Any, che: BoChe, sau: int = 0) -> Any:
    if sau > SAU_TOI_DA:
        return f"… (lồng sâu hơn {SAU_TOI_DA} tầng, xem kho bằng chứng)"
    if isinstance(x, dict):
        return {
            k: (
                che.nhan(json.dumps(v, ensure_ascii=False) if not isinstance(v, str) else v)
                if _KHOA_BI_MAT.search(str(k)) and v not in (None, "", [], {})
                else _che_json(v, che, sau + 1)
            )
            for k, v in x.items()
        }
    if isinstance(x, list):
        return [_che_json(v, che, sau + 1) for v in x]
    if isinstance(x, str):
        return che(x)
    return x


def _doc_form(s: str) -> list[tuple[str, str]] | None:
    """Các cặp của một thân `application/x-www-form-urlencoded`, hoặc `None` nếu không phải.

    Đoán theo hình dạng chứ theo `Content-Type`, vì cột `headers` có thể thiếu. Một chuỗi có khoảng
    trắng hay xuống dòng thì không phải form đã mã hoá.
    """
    from urllib.parse import parse_qsl

    if "=" not in s or any(c in s for c in " \n\r\t"):
        return None
    try:
        cap = parse_qsl(s, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    return cap or None


def _doc_than_cau_truc(s: str) -> tuple[str, Any]:
    """`("json", obj)`, `("form", cặp)`, hoặc `("chu", s)`. Không bao giờ nổ."""
    try:
        return ("json", json.loads(s))
    except (json.JSONDecodeError, ValueError, RecursionError):
        pass
    form = _doc_form(s)
    if form is not None:
        return ("form", form)
    return ("chu", s)


def che_than(body: bytes | str | None, che: BoChe = _CHE_JWT) -> str:
    """Thân request hay response đã che bí mật, dạng chữ dễ đọc, đã cắt nếu quá dài.

    JSON thì in đẹp và che theo khoá. Form thì che theo tên trường. Còn lại chỉ che theo giá trị,
    tức JWT cộng tập bí mật của kho.
    """
    if body is None:
        return ""
    s = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body
    if not s.strip():
        return ""
    kieu, x = _doc_than_cau_truc(s)
    if kieu == "json":
        try:
            ra = json.dumps(_che_json(x, che), ensure_ascii=False, indent=2)
        except RecursionError:
            ra = che(s)
    elif kieu == "form":
        ra = "&".join(
            f"{k}={che.nhan(v) if _KHOA_BI_MAT.search(k) and v else che(v)}" for k, v in x
        )
    else:
        ra = che(s)
    if len(ra) > THAN_TOI_DA:
        ra = ra[:THAN_TOI_DA] + f"\n… (cắt, còn {len(ra) - THAN_TOI_DA} ký tự trong kho bằng chứng)"
    return ra


# Header nội bộ của harness, gắn vào mỗi request để quy nguồn gửi, xem `proxy/`. Chúng không phải
# một phần của lỗ hổng nên báo cáo bỏ.
_HEADER_AN_TIEN_TO = "x-api-agent-"
# Header truyền tải chỉ gây nhiễu khi người đọc dán request vào Burp Repeater. Chuẩn YesWeHack:
# "Strip session tokens, real user data (PII), unrelated headers". `User-Agent` lộ thư viện HTTP
# của harness chứ nói gì về lỗ hổng.
_HEADER_AN = frozenset(
    {"connection", "accept-encoding", "accept", "user-agent", "content-length", "date"}
)

Headers = list[tuple[str, str]]


def _che_gia_tri_header(k: str, v: str, che: BoChe) -> str:
    """Che giá trị của một header bí mật, **giữ** tên lược đồ như `Bearer` cho dễ đọc."""
    v = v.strip()
    if " " in v and k.lower() in ("authorization", "proxy-authorization"):
        luoc_do, gt = v.split(" ", 1)
        return f"{luoc_do} {che.nhan(gt.strip())}"
    return che.nhan(v)


def che_header(headers: Headers, che: BoChe = _CHE_JWT) -> Headers:
    return [
        (k, _che_gia_tri_header(k, v, che) if _la_ten_bi_mat(k) else che(v))
        for k, v in headers
        if not k.lower().startswith(_HEADER_AN_TIEN_TO) and k.lower() not in _HEADER_AN
    ]


def _doc_header(raw: str | None) -> Headers:
    """Mọi cặp header, **giữ cả cặp trùng tên**.

    Bản đầu trả một dict, nên hai `Set-Cookie` chỉ còn cái cuối, và giá trị của cái đầu không vào
    tập bí mật. Đếm được 203 response có header trùng tên trên kho crAPI, nên đây là nhánh có thật.
    """
    if not raw:
        return []
    try:
        x = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return []
    if isinstance(x, dict):
        return [(str(k), str(v)) for k, v in x.items()]
    if isinstance(x, list):
        return [(str(p[0]), str(p[1])) for p in x if isinstance(p, list | tuple) and len(p) == 2]
    return []


def _gia_tri_header(ten: str, v: str) -> list[str]:
    """Các mẩu bí mật trong một header: cả giá trị, phần sau tên lược đồ, và từng giá trị cookie."""
    ra = [v.strip()]
    if " " in v.strip():
        ra.append(v.strip().split(" ", 1)[1].strip())
    if ten.lower() in ("cookie", "set-cookie"):
        phan = v.split(";") if ten.lower() == "cookie" else v.split(";")[:1]
        for x in phan:
            if "=" in x:
                ra.append(x.split("=", 1)[1].strip())
    return ra


@dataclass(frozen=True)
class CapHttp:
    """Một cặp request và response đã che bí mật, sẵn để trình bày."""

    request_id: int
    method: str
    url: str
    path: str
    danh_tinh: str
    req_headers: Headers
    req_body: str
    status: int | None
    resp_headers: Headers
    resp_body: str
    # Khi không có response: loại và chi tiết của kết cục proxy ghi, ví dụ `timeout`. Bản trước in
    # "HTTP None" và một lượt phản biện chỉ ra người đọc sẽ tưởng báo cáo hỏng.
    ket_cuc: str = ""

    @property
    def dong_request(self) -> str:
        """Dòng đầu của request thô, dán thẳng vào Burp Repeater được."""
        from urllib.parse import urlsplit

        u = urlsplit(self.url)
        dich = (u.path or "/") + (f"?{u.query}" if u.query else "")
        return f"{self.method} {dich} HTTP/1.1"

    @property
    def host(self) -> str:
        from urllib.parse import urlsplit

        return urlsplit(self.url).netloc


class KhoBangChung:
    """Đọc `evidence.sqlite` ở chế độ chỉ đọc.

    Kho **thiếu** là chuyện thường, run vừa khởi động chưa gửi request nào, nên mọi truy vấn trả
    rỗng. Kho **có mà hỏng** thì khác: `loi` khác rỗng, và người gọi phải nói ra. Lý do tách hai ca:
    bản đầu gộp chúng, nên một kho hỏng làm màn hình in `request 0` như thể là số đo, tập bí mật
    rỗng nên mật khẩu lọt qua dòng "suy nghĩ", còn báo cáo thì nổ `DatabaseError` thô. Một lượt
    review context sạch tái lập cả ba từ cùng một file hỏng.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.loi = ""
        self._conn: sqlite3.Connection | None = None
        if path.exists():
            try:
                self._conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
                self._conn.execute("SELECT 1 FROM requests LIMIT 1").fetchall()
            except sqlite3.Error as e:
                self.loi = f"kho bằng chứng không đọc được: {e}"
                if self._conn is not None:
                    self._conn.close()
                self._conn = None
        self.che = BoChe(self._rut_bi_mat())

    @property
    def hong(self) -> bool:
        return bool(self.loi)

    @property
    def co_du_lieu(self) -> bool:
        """Kho có mặt và đọc được. Sai thì số request phải lùi về `run.json`."""
        return self._conn is not None

    def _rut_bi_mat(self) -> frozenset[str]:
        """Mọi giá trị bí mật đã đi qua proxy, để che chúng ở **mọi** chỗ của báo cáo.

        Duyệt bằng ngăn xếp chứ đệ quy, xem `SAU_TOI_DA`. `tu_request` phân biệt hai chiều: khoá
        định danh chỉ được đọc từ **request**, vì response là thứ mục tiêu kiểm soát, và một lỗ hổng
        lộ dữ liệu trả bí mật dưới khoá bất kỳ. Đo được trên run thật: SQL injection ở `login_user`
        trả mật khẩu dưới khoá `email`, và bản đầu của luật này coi nó là định danh rồi để lọt.
        """
        if self._conn is None:
            return frozenset()
        bi_mat: set[str] = set()
        dinh_danh: set[str] = set()

        def ghi(k: str, v: Any, tu_request: bool) -> None:
            if isinstance(v, bool) or not isinstance(v, str | int | float):
                return
            if _KHOA_BI_MAT.search(k):
                bi_mat.add(str(v))
            elif tu_request and _KHOA_DINH_DANH.match(k):
                dinh_danh.add(str(v))

        def di(goc: Any, tu_request: bool) -> None:
            ngan: list[Any] = [goc]
            while ngan:
                x = ngan.pop()
                if isinstance(x, dict):
                    for k, v in x.items():
                        ghi(str(k), v, tu_request)
                        ngan.append(v)
                elif isinstance(x, list):
                    ngan.extend(x)

        try:
            rows = self._conn.execute(
                "SELECT r.headers, r.body, s.headers, s.body FROM requests r "
                "LEFT JOIN responses s ON s.request_id = r.id"
            ).fetchall()
        except sqlite3.Error as e:
            self.loi = f"kho bằng chứng không đọc được: {e}"
            return frozenset()
        for h1, b1, h2, b2 in rows:
            for h in (h1, h2):
                for k, v in _doc_header(h):
                    if _la_ten_bi_mat(k):
                        bi_mat.update(_gia_tri_header(k, v))
            for b, tu_request in ((b1, True), (b2, False)):
                if not b:
                    continue
                s = b.decode("utf-8", errors="replace") if isinstance(b, bytes) else str(b)
                kieu, x = _doc_than_cau_truc(s)
                if kieu == "json":
                    di(x, tu_request)
                elif kieu == "form":
                    for k, v in x:
                        ghi(k, v, tu_request)
        return frozenset(x for x in bi_mat - dinh_danh if len(x) >= BI_MAT_TOI_THIEU)

    def dong(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def cap(self, request_id: int | None) -> CapHttp | None:
        if self._conn is None or request_id is None:
            return None
        try:
            r = self._conn.execute(
                "SELECT id, method, url, path, identity, headers, body, blocked, block_reason "
                "FROM requests WHERE id = ?",
                (int(request_id),),
            ).fetchone()
            if r is None:
                return None
            s = self._conn.execute(
                "SELECT status, headers, body FROM responses WHERE request_id = ? "
                "ORDER BY id LIMIT 1",
                (int(request_id),),
            ).fetchone()
        except (sqlite3.Error, ValueError, TypeError):
            return None
        if s:
            ket_cuc = ""
        elif r[7]:
            ket_cuc = self.che(f"bị proxy chặn, {r[8]}" if r[8] else "bị proxy chặn")
        else:
            ket_cuc = self._ket_cuc(int(r[0]))
        return CapHttp(
            request_id=int(r[0]),
            method=str(r[1]),
            url=self.che(str(r[2])),
            path=str(r[3]),
            danh_tinh=str(r[4] or "anonymous"),
            req_headers=che_header(_doc_header(r[5]), self.che),
            req_body=che_than(r[6], self.che),
            status=int(s[0]) if s else None,
            resp_headers=che_header(_doc_header(s[1]), self.che) if s else [],
            resp_body=che_than(s[2], self.che) if s else "",
            ket_cuc=ket_cuc,
        )

    def _ket_cuc(self, request_id: int) -> str:
        if self._conn is None:
            return ""
        try:
            r = self._conn.execute(
                "SELECT loai, chi_tiet FROM ket_cuc WHERE request_id = ? ORDER BY id LIMIT 1",
                (request_id,),
            ).fetchone()
        except sqlite3.Error:
            # Kho cũ chưa có bảng `ket_cuc`.
            return ""
        if r is None:
            return ""
        return self.che(f"{r[0]}: {r[1]}" if r[1] else str(r[0]))

    def duong_dang_nhap(self) -> str:
        """`METHOD path` của request đăng nhập harness gửi, tức cách lấy token cho danh tính."""
        if self._conn is None:
            return ""
        try:
            r = self._conn.execute(
                "SELECT method, path FROM requests WHERE source = 'infra' ORDER BY id LIMIT 1"
            ).fetchone()
        except sqlite3.Error:
            return ""
        return f"{r[0]} {r[1]}" if r else ""

    def request_ghi(self) -> list[tuple[str, str, int, tuple[str, ...]]]:
        """Request ghi agent đã gửi và được mục tiêu nhận, gộp theo `(method, path)`.

        Chỉ nhìn **phương thức**, nên một `GET` có tác dụng phụ, như `GET /createdb` của VAmPI vốn
        dựng lại cả cơ sở dữ liệu, không vào danh sách. Báo cáo nói rõ giới hạn ấy. Bỏ đường đăng
        nhập của harness, vì đăng nhập không đổi dữ liệu.
        """
        if self._conn is None:
            return []
        try:
            rows = self._conn.execute(
                "SELECT r.method, r.path, COUNT(*), GROUP_CONCAT(DISTINCT "
                "COALESCE(r.identity, 'anonymous')) FROM requests r "
                "JOIN responses s ON s.request_id = r.id "
                "WHERE r.source != 'infra' AND r.tier = 'target' AND r.blocked = 0 "
                "AND r.method IN ('POST', 'PUT', 'PATCH', 'DELETE') "
                "AND s.status BETWEEN 200 AND 299 "
                "AND r.path NOT IN (SELECT path FROM requests WHERE source = 'infra') "
                "GROUP BY r.method, r.path ORDER BY COUNT(*) DESC, r.path"
            ).fetchall()
        except sqlite3.Error:
            return []
        return [
            (str(m), str(pth), int(n), tuple(sorted(str(dt or "").split(","))))
            for m, pth, n, dt in rows
        ]

    def bang_chung_tac_dung_phu(self) -> dict[tuple[str, str], list[tuple[int, str | None]]]:
        """`(method, path)` sang danh sách `(request_id, lý do phá huỷ)` của sổ tác dụng phụ.

        Cùng tiêu chí với `proxy.store.EvidenceStore.tac_dung_phu`, mục 407 `DECISIONS.md`: request
        ghi 2xx, cộng request rơi vào rào chắn phá huỷ mà không bị chặn, kể cả `GET`. Kho cũ không
        có bảng `pha_huy` thì chỉ còn phần request ghi.
        """
        if self._conn is None:
            return {}
        try:
            co_bang = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pha_huy'"
            ).fetchone()
            join = "LEFT JOIN pha_huy p ON p.request_id = r.id" if co_bang else ""
            ly_do = "p.ly_do" if co_bang else "NULL"
            them = "OR p.request_id IS NOT NULL" if co_bang else ""
            rows = self._conn.execute(
                f"SELECT r.id, r.method, r.path, {ly_do} FROM requests r "
                f"JOIN responses s ON s.request_id = r.id {join} "
                "WHERE r.source != 'infra' AND r.tier = 'target' AND r.blocked = 0 AND ("
                "(r.method IN ('POST', 'PUT', 'PATCH', 'DELETE') AND s.status BETWEEN 200 AND 299) "
                f"{them}) ORDER BY r.id"
            ).fetchall()
        except sqlite3.Error:
            return {}
        ra: dict[tuple[str, str], list[tuple[int, str | None]]] = {}
        for rid, m, pth, ld in rows:
            ra.setdefault((str(m), str(pth)), []).append(
                (int(rid), None if ld is None else str(ld))
            )
        return ra

    def url_dau_tien(self) -> str:
        """URL của request **đã gửi** tới mục tiêu đầu tiên. Rỗng nếu chưa có."""
        if self._conn is None:
            return ""
        try:
            r = self._conn.execute(
                "SELECT url FROM requests WHERE tier = 'target' AND blocked = 0 ORDER BY id LIMIT 1"
            ).fetchone()
        except sqlite3.Error:
            return ""
        return str(r[0]) if r else ""

    def dem_request(self) -> tuple[int, int]:
        """`(agent gửi tới mục tiêu, bị chặn)`.

        Bỏ nguồn `infra`, tức các lần đăng nhập do **harness** gửi để lấy token. Đo được trên
        `runs/v18-vampi/vampi-full-co_lo_hong/lan-1`: kho có 148 request nguồn `tool` cộng 7 nguồn
        `infra`, và `run.json` ghi `usage.requests = 148`. Bản đầu đếm cả hai nên in 155.
        """
        if self._conn is None:
            return (0, 0)
        try:
            gui, chan = self._conn.execute(
                "SELECT COALESCE(SUM(blocked = 0), 0), COALESCE(SUM(blocked), 0) "
                "FROM requests WHERE tier = 'target' AND source != 'infra'"
            ).fetchone()
        except sqlite3.Error:
            return (0, 0)
        return (int(gui or 0), int(chan or 0))

    def request_gan_nhat(self, n: int) -> list[tuple[float, str, str, str, int | None]]:
        """`n` request bậc `target` mới nhất: `(ts, method, path, danh tính, status)`."""
        if self._conn is None:
            return []
        try:
            rows = self._conn.execute(
                "SELECT r.ts, r.method, r.path, r.identity, "
                "(SELECT status FROM responses s WHERE s.request_id = r.id ORDER BY s.id LIMIT 1) "
                "FROM requests r WHERE r.tier = 'target' AND r.blocked = 0 "
                "AND r.source != 'infra' ORDER BY r.id DESC LIMIT ?",
                (n,),
            ).fetchall()
        except sqlite3.Error:
            return []
        return [
            (float(t), str(m), str(p), str(i or "anonymous"), int(s) if s is not None else None)
            for t, m, p, i, s in rows
        ]

    def danh_tinh_da_dung(self) -> list[str]:
        """Mọi danh tính agent đã gửi request dưới nó, kể cả khuyết danh."""
        if self._conn is None:
            return []
        try:
            rows = self._conn.execute(
                "SELECT DISTINCT COALESCE(identity, 'anonymous') FROM requests "
                "WHERE tier = 'target' AND source != 'infra'"
            ).fetchall()
        except sqlite3.Error:
            return []
        return sorted(str(r[0]) for r in rows)

    def cac_request(self) -> list[tuple[float, str, str, str, str, bytes, int | None]]:
        """Mọi request agent đã gửi tới mục tiêu: `(ts, method, url, path, danh tính, thân, mã)`.

        Dùng cho ma trận độ phủ kiểm thử, `giao_dien/do_phu_kiem.py`. Bỏ nguồn `infra` và request
        bị chặn, cùng luật với `dem_request`. `mã` là mã trạng thái của response đầu tiên, `None`
        khi không có response.
        """
        if self._conn is None:
            return []
        try:
            rows = self._conn.execute(
                "SELECT r.ts, r.method, r.url, r.path, COALESCE(r.identity, 'anonymous'), r.body, "
                "(SELECT status FROM responses s WHERE s.request_id = r.id ORDER BY s.id LIMIT 1) "
                "FROM requests r WHERE r.tier = 'target' AND r.blocked = 0 AND r.source != 'infra' "
                "ORDER BY r.id"
            ).fetchall()
        except sqlite3.Error:
            return []
        return [
            (
                float(t),
                str(m),
                str(u),
                str(pth),
                str(dt),
                b if isinstance(b, bytes) else b"",
                int(st) if st is not None else None,
            )
            for t, m, u, pth, dt, b, st in rows
        ]

    def cap_method_path(self) -> list[tuple[str, str]]:
        """Mọi `(method, path)` đã gửi tới mục tiêu, để tính độ phủ operation lúc run đang chạy."""
        if self._conn is None:
            return []
        try:
            rows = self._conn.execute(
                "SELECT DISTINCT method, path FROM requests "
                "WHERE tier = 'target' AND blocked = 0 AND source != 'infra'"
            ).fetchall()
        except sqlite3.Error:
            return []
        return [(str(m), str(p)) for m, p in rows]


def la_dict(x: Any) -> dict[str, Any]:
    """`x` nếu là dict, ngược lại dict rỗng. Hiện vật của run là JSON do tiến trình khác ghi, nên
    mọi trường đều có thể thiếu hoặc sai kiểu, và báo cáo không được nổ vì thế."""
    return x if isinstance(x, dict) else {}


def la_list(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []


def _doc_json(path: Path, mac_dinh: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return mac_dinh


def _gio(s: Any) -> datetime | None:
    if not s:
        return None
    if isinstance(s, int | float):
        return datetime.fromtimestamp(float(s), tz=UTC)
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


@dataclass
class DuLieuRun:
    """Mọi thứ báo cáo cần, đọc từ một thư mục run."""

    thu_muc: Path
    run: dict[str, Any]
    findings: list[dict[str, Any]]
    coverage: dict[str, Any]
    kho: KhoBangChung
    spec_tieu_de: str = ""
    spec_phien_ban: str = ""
    spec_servers: tuple[str, ...] = ()
    spec_so_operation: int = 0
    # Đối tượng `tools.spec.Spec` của đặc tả, để khớp request vào operation. `None` khi file đặc tả
    # không còn trên máy này, lúc đó ma trận độ phủ chỉ dựng được từ `coverage.json`.
    spec: Any = None
    loi_doc: list[str] = field(default_factory=list)
    goc: Path = field(default_factory=Path.cwd)

    @property
    def la_lab(self) -> bool:
        """Mục tiêu là một app lab có thư mục riêng ở `targets/`, tức cố tình cài lỗ hổng."""
        app = str(self.meta.get("app") or "")
        return bool(app) and (self.goc / "targets" / app).is_dir()

    # ------------------------------------------------------------------ trường suy ra

    @property
    def meta(self) -> dict[str, Any]:
        m = self.run.get("meta")
        return m if isinstance(m, dict) else {}

    @property
    def usage(self) -> dict[str, Any]:
        u = self.run.get("usage")
        return u if isinstance(u, dict) else {}

    @property
    def run_id(self) -> str:
        return str(self.meta.get("run_id") or self.thu_muc.name)

    @property
    def bat_dau(self) -> datetime | None:
        return _gio(self.meta.get("started_at"))

    @property
    def ket_thuc(self) -> datetime | None:
        return _gio(self.run.get("updated_at"))

    @property
    def findings_chinh(self) -> list[dict[str, Any]]:
        """Finding không bị đánh dấu trùng. Trùng thì đã có một bản gốc trong danh sách."""
        return [f for f in self.findings if not f.get("duplicate_of")]

    def cap_bang_chung(self, f: dict[str, Any]) -> dict[str, CapHttp | None]:
        ev = la_dict(f.get("evidence"))
        return {
            "chung_minh": self.kho.cap(ev.get("request_id")),
            "doi_chung": self.kho.cap(ev.get("control_request_id")),
            "hieu_ung": self.kho.cap(ev.get("hieu_ung_request_id")),
        }

    @property
    def che(self) -> BoChe:
        return self.kho.che

    def poc(self, fid: str, duoi: str) -> str:
        p = self.thu_muc / "poc" / f"{fid}.{duoi}"
        try:
            return self.che(p.read_text(encoding="utf-8"))
        except OSError:
            return ""


def doc_run(thu_muc: str | Path, *, goc_repo: Path | None = None) -> DuLieuRun:
    """Đọc một thư mục run. File thiếu thì ghi vào `loi_doc` và đi tiếp, không nổ.

    Một run bị cắt giữa chừng vẫn phải ra được báo cáo, vì người dùng cần biết đã tìm ra gì trước
    lúc dừng. Strix làm đúng chuyện này, `report/state.py` `hydrate_from_run_dir`.
    """
    d = Path(thu_muc)
    loi: list[str] = []
    run = _doc_json(d / "run.json", {})
    if not run:
        loi.append("thiếu hoặc hỏng run.json")
    findings = _doc_json(d / "findings.json", [])
    if not isinstance(findings, list):
        loi.append("findings.json không phải một danh sách")
        findings = []
    coverage = _doc_json(d / "coverage.json", {})
    if not isinstance(coverage, dict):
        coverage = {}
    du = DuLieuRun(
        thu_muc=d,
        run=run if isinstance(run, dict) else {},
        findings=[f for f in findings if isinstance(f, dict)],
        coverage=coverage,
        kho=KhoBangChung(d / "evidence.sqlite"),
        loi_doc=loi,
        goc=goc_repo or Path.cwd(),
    )
    if du.kho.loi:
        loi.append(du.kho.loi)
    _doc_spec(du, goc_repo or Path.cwd())
    return du


def _doc_spec(du: DuLieuRun, goc: Path) -> None:
    spec_path = du.meta.get("spec_path")
    if not spec_path:
        return
    p = Path(str(spec_path))
    if not p.is_absolute():
        p = goc / p
    if not p.exists():
        du.loi_doc.append(f"không thấy đặc tả {spec_path}")
        return
    try:
        from tools.spec import Spec

        s = Spec.from_file(p)
    except Exception as e:
        du.loi_doc.append(f"không đọc được đặc tả: {e}")
        return
    du.spec = s
    du.spec_tieu_de = s.title
    du.spec_phien_ban = s.version
    du.spec_servers = s.servers
    du.spec_so_operation = len(s.operations)
