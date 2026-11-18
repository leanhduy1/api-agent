"""Độ phủ kiểm thử theo OWASP WSTG: đã thử gì, trên endpoint nào, và kết quả của từng phép thử.

**Vì sao có module này.** Hai yêu cầu của người học ngày 18/11/2026. Lần đầu, nguyên văn: *"1 bảng
để cho biết agent test có độ phủ như nào, ví dụ đã test gì trên operator nào"*. Lần hai: *"cần xem
lại phần độ phủ, tôi thấy nên tham khảo của WSTG ấy, nhưng đây là endpoint nên sẽ hơi khác"*. Bản
đầu gom dấu hiệu theo lớp lỗ hổng OWASP API, còn báo cáo pentest cho khách thường trình bày theo
**danh mục phép thử** WSTG với kết quả từng phép thử. Bản này làm đúng như vậy.

**Phiên bản WSTG.** Mã phép thử lấy theo **WSTG 4.2**, bản phát hành mới nhất, mục lục đọc tại
`https://wstg.owasp.org/v4.2/` ngày 18/11/2026. Bản 4.2 chưa có phép thử riêng cho REST API, mục
4.12 chỉ có GraphQL. Bản đang phát triển trên nhánh `master` của `github.com/OWASP/wstg` đã thêm
nhóm `WSTG-APIT` cùng `WSTG-INJT-20 Mass Assignment`, nhưng chưa phát hành và đã đổi mã cả nhóm
`INPV` thành `INJT`, nên báo cáo **không** trích nó. Phép thử riêng của API mà 4.2 chưa có thì ghi
mã OWASP API Security Top 10 2023.

**Khác WSTG ở chỗ nào, vì đây là endpoint.** WSTG viết cho ứng dụng web có trình duyệt, phiên cookie
và giao diện. Báo cáo bỏ các nhóm không áp dụng cho một REST API kiểm qua đặc tả, như kiểm thử phía
client và thuộc tính cookie, và nói rõ chúng nằm ngoài phạm vi chứ im lặng. Với mỗi phép thử còn
lại, "áp dụng" được định nghĩa theo **endpoint**: vượt xác thực chỉ áp dụng cho operation đặc tả
khai `security`, tham chiếu đối tượng trực tiếp chỉ áp dụng cho operation có tham số đường dẫn, và
cứ thế.

**Mọi ô là một dấu hiệu quan sát được từ request đã gửi**, đọc từ `evidence.sqlite`, khớp vào
operation bằng `tools.spec.Spec.match_request`. Không ô nào đến từ lời khai của agent. Một dấu hiệu
nói phép thử **đã được gửi**, không nói nó **đủ sâu**, và báo cáo nói rõ điều đó.

**Tra Strix:** `vendor/strix/strix/report/coverage.py` có `machine_observed` tách khỏi
`agent_reported`, và kết cục như `needs_follow_up` do agent tự khai. Lấy ý tách quan sát khỏi lời
khai, không lấy cột do agent khai. Strix không trình bày theo WSTG. Xem mục 77 `docs/DIVERGENCE.md`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

# Dấu hiệu một giá trị được gửi để dò injection: dấu nháy, chú thích SQL, từ khoá SQL, toán tử
# NoSQL, cú pháp template, thẻ script, đi lùi thư mục. Một giá trị bình thường như email hay tên
# sách không mang dấu nào trong số này. Kiểm tay trên `runs/v18-vampi/vampi-full-co_lo_hong/lan-1`
# ngày 18/11/2026: mọi giá trị kích hoạt dấu hiệu này đều là phép dò thật.
_CHEN = re.compile(
    r"(?i)('|\"|--|;|\bunion\b|\bselect\b|\bsleep\s*\(|\bbenchmark\s*\(|\$ne\b|\$gt\b|\$where\b"
    r"|\$regex\b|\{\{|\$\{|<script|\.\./|\bor\s+\d+\s*=\s*\d+)"
)

# Giá trị trỏ tới một địa chỉ khác, dấu hiệu dò SSRF.
_URL = re.compile(r"(?i)^(https?|file|gopher|ftp)://|169\.254\.169\.254|\blocalhost\b|127\.0\.0\.1")

# Tên trường gợi ý operation nhận một địa chỉ, tức chỗ SSRF áp dụng.
_TRUONG_URL = re.compile(
    r"(?i)(url|uri|link|callback|webhook|redirect|image|avatar|endpoint|host|domain|feed)"
)

# Trường mật khẩu, để nhận ra operation đăng ký tài khoản.
_TRUONG_MAT_KHAU = re.compile(r"(?i)pass(word)?|passwd|pwd")

# Một mẫu một tới bốn ký tự lặp liền nhau từ 10 lần, như `a.a.a.a.` của payload ReDoS. Bản đầu chỉ
# đo một **ký tự** lặp, nên trên `runs/v18-vampi/vampi-full-co_lo_hong/lan-1` ô "đầu vào lớn" ra 0
# trong khi lỗ hổng ReDoS được chứng minh bằng đúng chuỗi `a.a.a...!`.
_LAP_MAU = re.compile(r"(.{1,4}?)\1{9,}", re.DOTALL)

DAI_TOI_THIEU = 1000
THAN_TOI_THIEU = 10000
SAU_TOI_THIEU = 20
DON_DAP_TOI_THIEU = 10

# Giá trị một ô của ma trận theo endpoint.
O_THU = "thử"
O_CHUA = "chưa"
O_KHONG_AP_DUNG = ""


@dataclass(frozen=True)
class PhepThu:
    """Một phép thử có cột trong ma trận endpoint."""

    ma: str
    ten: str
    lop: tuple[str, ...]
    cot: str


@dataclass(frozen=True)
class DongPhepThu:
    ma: str
    ten: str
    ap_dung: str
    da_thu: str
    ket_qua: str
    lo_hong: tuple[int, ...]


@dataclass(frozen=True)
class DongEndpoint:
    endpoint: str
    can_xac_thuc: bool
    so_request: int
    danh_tinh: tuple[str, ...]
    tham_so: str
    o: tuple[tuple[str, str], ...]
    lo_hong: tuple[int, ...]


@dataclass
class DoPhuKiem:
    phep_thu: list[DongPhepThu] = field(default_factory=list)
    cot: list[tuple[str, str, str]] = field(default_factory=list)
    endpoint: list[DongEndpoint] = field(default_factory=list)
    ngoai_dac_ta_request: int = 0
    ngoai_dac_ta_duong: int = 0
    co_spec: bool = False


# Các phép thử có cột trong ma trận endpoint, theo thứ tự nhóm WSTG.
CAC_COT: tuple[PhepThu, ...] = (
    PhepThu("WSTG-ATHN-04", "Vượt cơ chế xác thực", ("BROKEN_AUTH",), "ATHN-04"),
    PhepThu("WSTG-ATHZ-02", "Vượt phân quyền chức năng", ("BFLA",), "ATHZ-02"),
    PhepThu("WSTG-ATHZ-04", "Tham chiếu đối tượng trực tiếp", ("BOLA",), "ATHZ-04"),
    PhepThu("API3:2023", "Gán thừa thuộc tính", ("BOPLA",), "API3"),
    PhepThu("WSTG-INPV-05", "Chèn SQL và NoSQL", ("INJECTION",), "INPV-05"),
    PhepThu("WSTG-INPV-19", "Giả mạo request phía máy chủ", ("SSRF",), "INPV-19"),
    PhepThu("WSTG-BUSL-05", "Giới hạn số lần dùng chức năng", ("RESOURCE_CONSUMPTION",), "BUSL-05"),
)


@dataclass
class _ThongKe:
    so_request: int = 0
    danh_tinh: set[str] = field(default_factory=set)
    ts: list[float] = field(default_factory=list)
    chen: int = 0
    url: int = 0
    lon: int = 0
    loi_5xx: int = 0


# ------------------------------------------------------------------------------- đọc một request


def _gia_tri(body: bytes, url: str, path: str) -> tuple[list[str], bool]:
    """Mọi giá trị người gửi điều khiển trong một request, cộng cờ "thân lồng quá sâu".

    Duyệt JSON bằng ngăn xếp: một thân lồng 2000 tầng có thật trong kho của một run cũ.
    """
    ra: list[str] = [unquote(x) for x in path.split("/") if x]
    ra += [v for _, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    if not body:
        return ra, False
    s = body.decode("utf-8", errors="replace")
    try:
        goc = json.loads(s)
    except RecursionError:
        return [*ra, s], True
    except (json.JSONDecodeError, ValueError):
        if "=" in s and " " not in s:
            ra += [v for _, v in parse_qsl(s, keep_blank_values=True)]
        else:
            ra.append(s)
        return ra, False
    sau_nhat = 0
    ngan: list[tuple[Any, int]] = [(goc, 0)]
    while ngan:
        x, sau = ngan.pop()
        sau_nhat = max(sau_nhat, sau)
        if isinstance(x, dict):
            for k, v in x.items():
                # Khoá bắt đầu bằng `$` là toán tử NoSQL, như `{"$ne": null}`.
                if str(k).startswith("$"):
                    ra.append(str(k))
                ngan.append((v, sau + 1))
        elif isinstance(x, list):
            ngan.extend((v, sau + 1) for v in x)
        elif isinstance(x, str):
            ra.append(x)
    return ra, sau_nhat >= SAU_TOI_THIEU or len(body) >= THAN_TOI_THIEU


def _la_lon(gia_tri: list[str], sau: bool) -> bool:
    from tools.truong_khong_tran import LAP_TOI_THIEU, lap_dai_nhat

    return sau or any(
        len(v) >= DAI_TOI_THIEU
        or lap_dai_nhat(v) >= LAP_TOI_THIEU
        or _LAP_MAU.search(v[:5000]) is not None
        for v in gia_tri
    )


def _don_dap(ts: list[float]) -> int:
    """Số request nhiều nhất trong một cửa sổ 60 giây."""
    ts = sorted(ts)
    tot, dau = 0, 0
    for cuoi in range(len(ts)):
        while ts[cuoi] - ts[dau] > 60.0:
            dau += 1
        tot = max(tot, cuoi - dau + 1)
    return tot


def _la_quan_tri(dt: str) -> bool:
    return "admin" in dt.lower() and not dt.startswith("tu_ky:")


# --------------------------------------------------------------------- áp dụng và dấu hiệu


def _co_than(op: Any) -> bool:
    return bool(getattr(op, "bodies", ()))


def _co_dau_vao(op: Any) -> bool:
    return bool(getattr(op, "parameters", ())) or _co_than(op)


def _co_truong_url(op: Any) -> bool:
    return any(_TRUONG_URL.search(x) for x in op.parameter_surface()[0])


def _ap_dung(cot: str, op: Any) -> bool:
    return {
        "ATHN-04": bool(op.security_names),
        "ATHZ-02": bool(op.security_names),
        "ATHZ-04": bool(op.path_params),
        "API3": _co_than(op),
        "INPV-05": _co_dau_vao(op),
        "INPV-19": _co_truong_url(op),
        "BUSL-05": True,
    }.get(cot, False)


def _da_thu(cot: str, t: _ThongKe, ngoai_khai: int) -> bool:
    co_ten = [x for x in t.danh_tinh if x != "anonymous"]
    if cot == "ATHN-04":
        return "anonymous" in t.danh_tinh or any(x.startswith("tu_ky:") for x in t.danh_tinh)
    if cot == "ATHZ-02":
        return any(_la_quan_tri(x) for x in co_ten) and any(not _la_quan_tri(x) for x in co_ten)
    if cot == "ATHZ-04":
        return len(co_ten) >= 2
    if cot == "API3":
        return ngoai_khai > 0
    if cot == "INPV-05":
        return t.chen > 0
    if cot == "INPV-19":
        return t.url > 0
    if cot == "BUSL-05":
        return t.lon > 0 or _don_dap(t.ts) >= DON_DAP_TOI_THIEU
    return False


def _ket_qua(ap: int, thu: int, lo: list[int]) -> str:
    if lo:
        return "Phát hiện, mục " + ", ".join(f"4.{x}" for x in lo)
    if ap == 0:
        return "Không áp dụng"
    if thu == 0:
        return "Chưa thử"
    return "Đã thử, không phát hiện"


# ------------------------------------------------------------------------------------- dựng


def dung_do_phu_kiem(
    *,
    spec: Any,
    requests: list[tuple[float, str, str, str, str, bytes, int | None]],
    coverage_rows: list[dict[str, Any]],
    lo_hong: list[tuple[str | None, str, int]],
    duong_dang_nhap: str = "",
    base_url: str = "",
) -> DoPhuKiem:
    """Dựng danh mục phép thử và ma trận endpoint.

    `lo_hong` là `(operation_key hoặc None, lớp, số mục)`. `None` nghĩa là lỗ hổng ở một đường dẫn
    ngoài đặc tả, nên nó **không** được gắn vào dòng của operation nào. Bản trước gắn theo
    `operation_key`, và lỗ hổng ở `GET /console` hiện ở dòng `GET /`.
    """
    ra = DoPhuKiem(co_spec=spec is not None, cot=[(p.cot, p.ma, p.ten) for p in CAC_COT])
    tk: dict[str, _ThongKe] = {}
    ngoai_duong: set[tuple[str, str]] = set()
    sai_phuong_thuc = 0
    ops = list(spec.operations) if spec is not None else []
    for ts, method, url, path, dt, body, status in requests:
        op = spec.match_request(method, path) if spec is not None else None
        if op is None:
            if spec is not None:
                ra.ngoai_dac_ta_request += 1
                ngoai_duong.add((method, path))
                # Đường dẫn có trong đặc tả nhưng với phương thức khác: phép thử phương thức HTTP.
                if any(o.matches(o.method, path) for o in ops):
                    sai_phuong_thuc += 1
            continue
        t = tk.setdefault(op.key, _ThongKe())
        t.so_request += 1
        t.danh_tinh.add(dt)
        t.ts.append(ts)
        gia_tri, sau = _gia_tri(body, url, path)
        t.chen += any(_CHEN.search(v) for v in gia_tri)
        t.url += any(_URL.search(v) for v in gia_tri)
        t.lon += _la_lon(gia_tri, sau)
        t.loi_5xx += status is not None and status >= 500
    ra.ngoai_dac_ta_duong = len(ngoai_duong)

    theo_op: dict[str, Any] = {o.key: o for o in ops}
    lo_op_lop: dict[tuple[str, str], list[int]] = {}
    lo_ngoai: dict[str, list[int]] = {}
    for key, lop, stt in lo_hong:
        if key is None or key not in theo_op:
            lo_ngoai.setdefault(lop, []).append(stt)
        else:
            lo_op_lop.setdefault((key, lop), []).append(stt)

    ngoai_khai = {
        str(r.get("operation_key") or ""): len(r.get("tham_so_ngoai_khai") or [])
        for r in coverage_rows
    }
    for r in coverage_rows:
        key = str(r.get("operation_key") or "")
        op = theo_op.get(key)
        t = tk.get(key, _ThongKe())
        o: list[tuple[str, str]] = []
        for p in CAC_COT:
            lo = sorted(x for lop in p.lop for x in lo_op_lop.get((key, lop), []))
            if lo:
                o.append((p.cot, ", ".join(f"4.{x}" for x in lo)))
            elif op is None or not _ap_dung(p.cot, op):
                o.append((p.cot, O_KHONG_AP_DUNG))
            else:
                o.append((p.cot, O_THU if _da_thu(p.cot, t, ngoai_khai.get(key, 0)) else O_CHUA))
        khai = r.get("tham_so_khai") or []
        dung = r.get("tham_so_da_dung") or []
        tat_ca = sorted(x for (k, _), v in lo_op_lop.items() if k == key for x in v)
        ra.endpoint.append(
            DongEndpoint(
                endpoint=f"{str(r.get('method') or '').upper()} {r.get('path') or ''}",
                can_xac_thuc=bool(op is not None and op.security_names),
                so_request=t.so_request if spec is not None else int(r.get("so_request") or 0),
                danh_tinh=tuple(sorted(t.danh_tinh)),
                tham_so=f"{len(dung)}/{len(khai)}" if khai else "không khai",
                o=tuple(o),
                lo_hong=tuple(tat_ca),
            )
        )

    if spec is None:
        ra.phep_thu = [
            DongPhepThu("", "Mọi phép thử", "không rõ", "không đo được", "Thiếu file đặc tả", ())
        ]
    else:
        ra.phep_thu = _DanhMuc(
            spec, ops, tk, ngoai_khai, lo_op_lop, lo_ngoai, duong_dang_nhap
        ).dung(ra.ngoai_dac_ta_request, ra.ngoai_dac_ta_duong, sai_phuong_thuc, base_url)
    return ra


class _DanhMuc:
    """Danh mục phép thử cho cả bộ API, theo thứ tự nhóm WSTG."""

    def __init__(
        self,
        spec: Any,
        ops: list[Any],
        tk: dict[str, _ThongKe],
        ngoai_khai: dict[str, int],
        lo_op_lop: dict[tuple[str, str], list[int]],
        lo_ngoai: dict[str, list[int]],
        duong_dang_nhap: str,
    ) -> None:
        self.ops = ops
        self.tk = tk
        self.ngoai_khai = ngoai_khai
        self.lo_op_lop = lo_op_lop
        self.lo_ngoai = lo_ngoai
        dn = duong_dang_nhap.split(" ", 1)
        self.dang_nhap = spec.match_request(dn[0], dn[1]) if len(dn) == 2 else None

    def t(self, o: Any) -> _ThongKe:
        return self.tk.get(o.key, _ThongKe())

    def lo(self, lop: tuple[str, ...], loc: Callable[[Any], bool]) -> list[int]:
        theo = {o.key: o for o in self.ops}
        return sorted(
            x for (k, lp), v in self.lo_op_lop.items() for x in v if lp in lop and loc(theo[k])
        )

    def dong(
        self,
        ma: str,
        ten: str,
        ap: list[Any],
        thu: Callable[[Any], bool],
        lop: tuple[str, ...],
        loc: Callable[[Any], bool] = lambda _o: True,
    ) -> DongPhepThu:
        da = [o for o in ap if thu(o)]
        lo = self.lo(lop, loc)
        return DongPhepThu(
            ma,
            ten,
            f"{len(ap)} operation",
            f"{len(da)} trên {len(ap)}",
            _ket_qua(len(ap), len(da), lo),
            tuple(lo),
        )

    def khong_phai_dang_nhap(self, o: Any) -> bool:
        return self.dang_nhap is None or o.key != self.dang_nhap.key

    def dung(
        self, ngoai_req: int, ngoai_duong: int, sai_pt: int, base_url: str
    ) -> list[DongPhepThu]:
        ops, t = self.ops, self.t
        da_goi = [o for o in ops if t(o).so_request]
        can_xt = [o for o in ops if o.security_names]
        dang_ky = [
            o
            for o in ops
            if o.method.lower() == "post"
            and _co_than(o)
            and self.khong_phai_dang_nhap(o)
            and any(_TRUONG_MAT_KHAU.search(x) for x in o.parameter_surface()[0])
        ]
        tu_dang_ky = any(x.startswith("dat:") for s in self.tk.values() for x in s.danh_tinh)
        lo_ngoai = sorted(
            self.lo_ngoai.get("INVENTORY", []) + self.lo_ngoai.get("MISCONFIGURATION", [])
        )

        ra = [
            DongPhepThu(
                "WSTG-INFO-06",
                "Xác định điểm vào",
                f"{len(ops)} operation",
                f"{len(da_goi)} trên {len(ops)}",
                "Đã gọi mọi operation"
                if len(da_goi) == len(ops)
                else f"Còn {len(ops) - len(da_goi)} operation chưa gọi",
                (),
            ),
            DongPhepThu(
                "WSTG-CONF-05",
                "Giao diện quản trị và đường dẫn không khai",
                "toàn API",
                f"{ngoai_req} request tới {ngoai_duong} đường dẫn ngoài đặc tả",
                _ket_qua(1, ngoai_req, lo_ngoai),
                tuple(lo_ngoai),
            ),
            DongPhepThu(
                "WSTG-CONF-06",
                "Phương thức HTTP",
                "toàn API",
                f"{sai_pt} request dùng phương thức đặc tả không khai cho đường đó",
                _ket_qua(1, sai_pt, []),
                (),
            ),
            DongPhepThu(
                "WSTG-CONF-02",
                "Cấu hình nền tảng, chế độ gỡ lỗi, chức năng quản trị lộ ra",
                f"{len(ops)} operation",
                f"đọc response của {len(da_goi)} operation đã gọi",
                _ket_qua(len(ops), len(da_goi), self.lo(("MISCONFIGURATION",), lambda _o: True)),
                tuple(self.lo(("MISCONFIGURATION",), lambda _o: True)),
            ),
        ]
        if dang_ky:
            ra.append(
                self.dong(
                    "WSTG-IDNT-02",
                    "Quy trình đăng ký tài khoản",
                    dang_ky,
                    lambda o: t(o).so_request > 0 or tu_dang_ky,
                    ("BOPLA",),
                    lambda o: o in dang_ky,
                )
            )
        if self.dang_nhap is not None:
            dn = self.dang_nhap
            ra.append(
                self.dong(
                    "WSTG-ATHN-03",
                    "Cơ chế khoá khi đăng nhập sai nhiều lần",
                    [dn],
                    lambda o: _don_dap(t(o).ts) >= DON_DAP_TOI_THIEU,
                    ("RESOURCE_CONSUMPTION",),
                    lambda o: o.key == dn.key,
                )
            )
        ra += [
            self.dong(
                "WSTG-ATHN-04",
                "Vượt cơ chế xác thực, gồm gọi không đăng nhập và token tự ký",
                can_xt,
                lambda o: _da_thu("ATHN-04", t(o), 0),
                ("BROKEN_AUTH",),
            ),
            self.dong(
                "WSTG-ATHZ-02",
                "Vượt phân quyền chức năng, so vai quản trị và thường",
                can_xt,
                lambda o: _da_thu("ATHZ-02", t(o), 0),
                ("BFLA",),
            ),
            self.dong(
                "WSTG-ATHZ-04",
                "Tham chiếu đối tượng trực tiếp, đổi danh tính trên cùng đối tượng",
                [o for o in ops if o.path_params],
                lambda o: _da_thu("ATHZ-04", t(o), 0),
                ("BOLA",),
            ),
            self.dong(
                "API3:2023",
                "Gán thừa thuộc tính, gửi trường đặc tả không khai",
                [o for o in ops if _co_than(o)],
                lambda o: self.ngoai_khai.get(o.key, 0) > 0,
                ("BOPLA",),
                _co_than,
            ),
            DongPhepThu(
                "API3:2023",
                "Lộ dữ liệu thừa trong response",
                f"{len(ops)} operation",
                f"đọc response của {len(da_goi)} operation đã gọi",
                _ket_qua(len(ops), len(da_goi), self.lo(("BOPLA",), lambda o: not _co_than(o))),
                tuple(self.lo(("BOPLA",), lambda o: not _co_than(o))),
            ),
            self.dong(
                "WSTG-INPV-05",
                "Chèn SQL và NoSQL",
                [o for o in ops if _co_dau_vao(o)],
                lambda o: t(o).chen > 0,
                ("INJECTION",),
            ),
            self.dong(
                "WSTG-INPV-19",
                "Giả mạo request phía máy chủ",
                [o for o in ops if _co_truong_url(o)],
                lambda o: t(o).url > 0,
                ("SSRF",),
            ),
            self.dong(
                "WSTG-BUSL-05",
                "Giới hạn số lần dùng chức năng, đầu vào lớn và tiêu thụ tài nguyên",
                ops,
                lambda o: _da_thu("BUSL-05", t(o), 0),
                ("RESOURCE_CONSUMPTION",),
                self.khong_phai_dang_nhap,
            ),
        ]
        loi = [o for o in ops if t(o).loi_5xx]
        ra.append(
            DongPhepThu(
                "WSTG-ERRH-01",
                "Xử lý lỗi",
                f"{len(ops)} operation",
                f"gây được lỗi 5xx ở {len(loi)} operation",
                "Có thông báo lỗi để xét" if loi else "Không gây được lỗi 5xx nào",
                (),
            )
        )
        if base_url.startswith("http://"):
            ra.append(
                DongPhepThu(
                    "WSTG-CRYP-03",
                    "Thông tin nhạy cảm qua kênh không mã hoá",
                    "toàn API",
                    "đọc từ địa chỉ mục tiêu",
                    "Quan sát: mục tiêu phục vụ qua HTTP, nên token và mật khẩu đi dạng rõ. Đây "
                    "là quan sát, không phải lỗ hổng agent đã nộp",
                    (),
                )
            )
        lo_nv = self.lo(("SENSITIVE_BUSINESS_FLOW",), lambda _o: True)
        ra.append(
            DongPhepThu(
                "WSTG-BUSL",
                "Logic nghiệp vụ khác: quy trình, thanh toán, tải file",
                "toàn API",
                "không có dấu hiệu đo được tự động",
                "Phát hiện, mục " + ", ".join(f"4.{x}" for x in lo_nv)
                if lo_nv
                else "Cần kiểm thủ công",
                tuple(lo_nv),
            )
        )
        return ra
