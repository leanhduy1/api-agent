"""Trình hướng dẫn `api-agent init`: đọc đặc tả, dò sẵn thứ dò được, hỏi phần còn lại.

**Nguyên tắc: đặc tả đã nói thì đừng hỏi.** Trước lô này người dùng viết tay cả khối `login`:
đường dẫn, khuôn thân request, đường tới token, khuôn header. Cả bốn thứ đặc tả OpenAPI đều đã khai,
ở `paths`, `requestBody`, `responses` và `components.securitySchemes`. Thứ đặc tả **không** nói
được chỉ có hai: tài khoản thử nghiệm và ngân sách. Nên trình hướng dẫn hỏi đúng hai thứ đó, cộng
một câu xác nhận quyền kiểm thử.

**Vì sao phải có ít nhất hai tài khoản cùng vai.** Lớp lỗ hổng ưu tiên của đồ án là BOLA, và phép
chứng minh của nó **là** một cặp request đổi đúng danh tính, xem
`tools/finding.LOP_DOI_THAO_TAC_XAY_RA`.
Một tài khoản thì agent không có ai để đối chứng, và mọi finding phân quyền sẽ dừng ở mức nghi vấn.
Câu hỏi nói rõ lý do ấy cho người dùng.

**Tra Strix:** Strix không hỏi gì cả, chỉ nhận `--target`, xem
`vendor/strix/strix/interface/cli_args.py:119-126`. Nó kiểm hộp đen nên không cần danh tính. Đồ án
cần, nên không có gì để chép ở pha này. Loại 1 mục "Phản biện Strix" của `CLAUDE.md`.

Hàm dò tách khỏi hàm hỏi, để phép kiểm chạy được mà không cần bàn phím.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from giao_dien import ho_so as hs
from giao_dien.du_lieu import la_dict

_DUONG_DANG_NHAP = re.compile(r"login|signin|sign-in|auth|token|session", re.IGNORECASE)
_TRUONG_MAT_KHAU = re.compile(r"^pass(word)?$|password|passwd|pwd", re.IGNORECASE)
_TRUONG_TAI_KHOAN = re.compile(r"^(user(name)?|login|email|e-mail|name|account)$", re.IGNORECASE)
_TRUONG_TOKEN = re.compile(r"token|jwt|access", re.IGNORECASE)


@dataclass(frozen=True)
class CoCheXacThuc:
    ten: str
    kieu: str
    mo_ta: str
    ho_tro: bool


@dataclass(frozen=True)
class UngVienDangNhap:
    method: str
    path: str
    operation_key: str
    truong_tai_khoan: str
    truong_mat_khau: str
    token_path: tuple[str, ...]
    diem: int
    content_type: str = "application/json"


@dataclass
class TomTatDacTa:
    tieu_de: str
    phien_ban: str
    servers: tuple[str, ...]
    so_operation: int
    so_can_xac_thuc: int
    co_che: list[CoCheXacThuc] = field(default_factory=list)
    dang_nhap: list[UngVienDangNhap] = field(default_factory=list)

    @property
    def header_mac_dinh(self) -> str:
        """Khuôn header cho token. Harness gửi nó dưới `Authorization`, xem `tools/identity`."""
        for c in self.co_che:
            if c.kieu == "http" and "bearer" in c.mo_ta.lower():
                return "Bearer {token}"
        return "Bearer {token}"


def _co_che(ten: str, raw: Any) -> CoCheXacThuc:
    if not isinstance(raw, dict):
        return CoCheXacThuc(ten, "?", "không đọc được", False)
    kieu = str(raw.get("type") or "?")
    if kieu == "http":
        scheme = str(raw.get("scheme") or "")
        fmt = str(raw.get("bearerFormat") or "")
        mo_ta = f"HTTP {scheme}" + (f", {fmt}" if fmt else "")
        return CoCheXacThuc(ten, kieu, mo_ta, scheme.lower() == "bearer")
    if kieu == "apiKey":
        return CoCheXacThuc(ten, kieu, f"khoá API ở {raw.get('in')} `{raw.get('name')}`", False)
    if kieu == "oauth2":
        return CoCheXacThuc(ten, kieu, "OAuth 2.0", False)
    return CoCheXacThuc(ten, kieu, kieu, False)


def _token_path(op: Any) -> tuple[str, ...]:
    """Đường tới token trong response 2xx của operation đăng nhập, từ schema.

    Rỗng nếu không thấy.
    """
    for r in getattr(op, "responses", ()):
        if not str(r.status).startswith("2"):
            continue
        sch = r.schema if isinstance(r.schema, dict) else {}
        props = la_dict(sch.get("properties"))
        for k in props:
            if _TRUONG_TOKEN.search(str(k)):
                return (str(k),)
        # Một tầng lồng, kiểu `{"data": {"token": ...}}`.
        for k, v in props.items():
            sub = v.get("properties") if isinstance(v, dict) else None
            if isinstance(sub, dict):
                for k2 in sub:
                    if _TRUONG_TOKEN.search(str(k2)):
                        return (str(k), str(k2))
    return ()


def do_dang_nhap(spec: Any) -> list[UngVienDangNhap]:
    """Các operation trông như đăng nhập, điểm cao trước. Không ứng viên nào thì rỗng."""
    ra: list[UngVienDangNhap] = []
    for op in spec.operations:
        if op.method.lower() != "post":
            continue
        body = op.request_body
        if body is None or not isinstance(body.schema, dict):
            continue
        props = body.schema.get("properties")
        if not isinstance(props, dict):
            continue
        mk = next((str(k) for k in props if _TRUONG_MAT_KHAU.search(str(k))), "")
        tk = next((str(k) for k in props if _TRUONG_TAI_KHOAN.match(str(k))), "")
        if not mk or not tk:
            continue
        diem = 1
        if _DUONG_DANG_NHAP.search(op.path) or _DUONG_DANG_NHAP.search(op.operation_id):
            diem += 2
        tp = _token_path(op)
        if tp:
            diem += 2
        if re.search(r"regist|signup|sign-up|create", op.path + op.operation_id, re.IGNORECASE):
            diem -= 2
        ra.append(
            UngVienDangNhap(op.method.upper(), op.path, op.key, tk, mk, tp, diem, body.content_type)
        )
    return sorted(ra, key=lambda u: (-u.diem, u.path))


def tom_tat(spec: Any) -> TomTatDacTa:
    return TomTatDacTa(
        tieu_de=spec.title,
        phien_ban=spec.version,
        servers=tuple(spec.servers),
        so_operation=len(spec.operations),
        so_can_xac_thuc=sum(1 for op in spec.operations if op.security_names),
        co_che=[_co_che(k, v) for k, v in spec.security_schemes.items()],
        dang_nhap=do_dang_nhap(spec),
    )


# Dấu hiệu trong đặc tả cho biết framework phía máy chủ. Chỉ connexion để lại dấu trong đặc tả, vì
# nó **đọc** đặc tả để định tuyến, qua các khoá mở rộng `x-openapi-router-controller` và
# `x-bearerInfoFunc`. Ba framework còn lại không để dấu nào, nên phải hỏi người dùng.
_DAU_FRAMEWORK: dict[str, tuple[str, ...]] = {
    "flask_connexion": ("x-openapi-router-controller", "x-bearerInfoFunc", "x-apikeyInfoFunc"),
}


def cac_framework(goc: Path | None = None) -> list[str]:
    """Tên các skill framework có sẵn ở `skills/frameworks/`."""
    d = (goc or Path(__file__).resolve().parents[1]) / "skills" / "frameworks"
    return sorted(x.stem for x in d.glob("*.md"))


def goi_y_framework(spec_text: str) -> tuple[str, ...]:
    return tuple(k for k, dau in _DAU_FRAMEWORK.items() if any(x in spec_text for x in dau))


def ten_app(tieu_de: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", tieu_de.lower()).strip("_")
    return s[:40] or "muc_tieu"


@dataclass(frozen=True)
class TaiKhoan:
    ten: str
    username: str
    password: str


def dung_ho_so(
    *,
    spec_path: str,
    app: str,
    base_url: str,
    dang_nhap: UngVienDangNhap,
    header: str,
    tai_khoan: list[TaiKhoan],
    max_turns: int,
    max_concurrent: int,
    frameworks: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Hồ sơ theo đúng hình dạng `configs/<app>.yaml`, cộng khoá `spec`."""
    return {
        "app": app,
        "spec": spec_path,
        "base_url": base_url,
        "frameworks": list(frameworks),
        "max_turns": max_turns,
        "max_concurrent_subagents": max_concurrent,
        "identities": {
            "login": {
                "method": dang_nhap.method,
                "path": dang_nhap.path,
                "body": {
                    dang_nhap.truong_tai_khoan: "{username}",
                    dang_nhap.truong_mat_khau: "{password}",
                },
                "token_path": list(dang_nhap.token_path or ("token",)),
                "header": header,
                # Ghi tường minh, kể cả khi là JSON, vì `tools/identity.py` đọc khoá này để chọn
                # `data=` hay `json=`. Bản đầu không ghi nên trình hướng dẫn không sinh nổi một hồ
                # sơ dùng được cho app đăng nhập bằng form như dvrestaurant.
                "content_type": dang_nhap.content_type,
            },
            "identities": {
                t.ten: {"username": t.username, "password": t.password} for t in tai_khoan
            },
        },
    }


# ------------------------------------------------------------------------------- phần hỏi


Nhap = Callable[[str], str]
In = Callable[[str], None]


def _hoi(nhap: Nhap, cau: str, mac_dinh: str = "") -> str:
    goi_y = f" [{mac_dinh}]" if mac_dinh else ""
    tl = nhap(f"{cau}{goi_y}: ").strip()
    return tl or mac_dinh


def _hoi_so(nhap: Nhap, in_ra: In, cau: str, mac_dinh: int, *, nho_nhat: int = 1) -> int:
    while True:
        tl = _hoi(nhap, cau, str(mac_dinh))
        try:
            n = int(tl)
        except ValueError:
            in_ra(f"  cần một số nguyên, nhận {tl!r}")
            continue
        if n < nho_nhat:
            in_ra(f"  cần từ {nho_nhat} trở lên")
            continue
        return n


def chay_hoi(
    spec_path: str,
    *,
    nhap: Nhap = input,
    in_ra: In = print,
    ra: str | None = None,
) -> Path:
    """Hỏi từng bước rồi ghi hồ sơ. Trả đường dẫn hồ sơ đã ghi."""
    from proxy.supervisor import ScopeError, check_base_url_in_scope
    from tools.spec import Spec

    spec = Spec.from_file(spec_path)
    tt = tom_tat(spec)

    in_ra("")
    in_ra(f"Đặc tả: {tt.tieu_de} {tt.phien_ban}".rstrip())
    in_ra(f"  {tt.so_operation} operation, {tt.so_can_xac_thuc} cái đòi xác thực")
    in_ra(f"  máy chủ khai: {', '.join(tt.servers) or 'không khai'}")
    for c in tt.co_che:
        in_ra(f"  cơ chế xác thực `{c.ten}`: {c.mo_ta}" + ("" if c.ho_tro else ", CHƯA hỗ trợ"))
    in_ra("")

    # 1. Mục tiêu
    in_ra("Bước 1/5. Địa chỉ mục tiêu")
    in_ra("  Phải nằm trong `servers` của đặc tả, vì proxy chặn mọi host khác.")
    while True:
        base_url = _hoi(nhap, "  base_url", tt.servers[0] if tt.servers else "")
        try:
            check_base_url_in_scope(base_url, tt.servers)
            break
        except ScopeError as e:
            in_ra(f"  không dùng được: {e}")
    app = _hoi(nhap, "  tên ngắn cho mục tiêu", ten_app(tt.tieu_de))
    co_san = cac_framework()
    goi_y = goi_y_framework(Path(spec_path).read_text(encoding="utf-8", errors="replace"))
    in_ra(f"  Framework phía máy chủ nạp thêm tri thức riêng. Có sẵn: {', '.join(co_san)}.")
    if goi_y:
        in_ra(f"  Đặc tả có dấu hiệu của {', '.join(goi_y)}.")
    while True:
        tl = _hoi(
            nhap, "  framework, cách nhau bằng dấu phẩy, bỏ trống nếu không biết", ",".join(goi_y)
        )
        frameworks = tuple(x.strip() for x in tl.split(",") if x.strip())
        la = [x for x in frameworks if x not in co_san]
        if not la:
            break
        in_ra(f"  không có skill cho: {', '.join(la)}")

    # 2. Đăng nhập
    in_ra("")
    in_ra("Bước 2/5. Cách đăng nhập")
    if tt.dang_nhap:
        u = tt.dang_nhap[0]
        in_ra(
            f"  Dò được: {u.method} {u.path}, tài khoản ở `{u.truong_tai_khoan}`, mật khẩu ở "
            f"`{u.truong_mat_khau}`, token ở `{'.'.join(u.token_path) or 'chưa rõ'}`"
        )
        dung = _hoi(nhap, "  Dùng cách này? (c/k)", "c").lower().startswith("c")
    else:
        in_ra("  Không dò được operation đăng nhập nào trong đặc tả.")
        dung = False
    if not dung:
        path = _hoi(nhap, "  đường dẫn đăng nhập, ví dụ /auth/login")
        tk = _hoi(nhap, "  tên trường tài khoản trong thân request", "username")
        mk = _hoi(nhap, "  tên trường mật khẩu", "password")
        tp = _hoi(
            nhap, "  đường tới token trong response, các tầng cách nhau bằng dấu chấm", "token"
        )
        kieu = _hoi(nhap, "  kiểu thân request, json hoặc form", "json").lower()
        ct = "application/x-www-form-urlencoded" if kieu.startswith("form") else "application/json"
        u = UngVienDangNhap("POST", path, "", tk, mk, tuple(tp.split(".")), 0, ct)
    elif not u.token_path:
        tp = _hoi(nhap, "  đường tới token trong response", "token")
        u = dataclasses.replace(u, token_path=tuple(tp.split(".")))
    header = _hoi(nhap, "  khuôn header Authorization", tt.header_mac_dinh)

    # 3. Tài khoản
    in_ra("")
    in_ra("Bước 3/5. Tài khoản thử nghiệm")
    in_ra("  Cần ít nhất HAI tài khoản cùng vai thường: lỗ hổng BOLA chỉ chứng minh được bằng")
    in_ra("  cách cho tài khoản B đụng vào dữ liệu của tài khoản A. Thêm một tài khoản quản trị")
    in_ra("  nếu có, để thử phân quyền mức chức năng.")
    in_ra("  Mật khẩu nên ghi dạng ${TEN_BIEN}: nó được đọc từ biến môi trường lúc chạy và không")
    in_ra("  bao giờ nằm trong file hồ sơ.")
    so = _hoi_so(nhap, in_ra, "  số tài khoản", 3, nho_nhat=1)
    if so < 2:
        in_ra("  Cảnh báo: một tài khoản thì mọi lỗ hổng phân quyền sẽ dừng ở mức nghi vấn.")
    tai_khoan: list[TaiKhoan] = []
    goi_y_ten = ["user1", "user2", "admin"]
    for i in range(so):
        ten = _hoi(
            nhap, f"  tài khoản {i + 1}, tên danh tính", goi_y_ten[i] if i < 3 else f"user{i + 1}"
        )
        un = _hoi(nhap, "    username")
        pw = _hoi(nhap, "    mật khẩu", "${" + hs.ten_bien_mat_khau(ten) + "}")
        if "${" not in pw:
            in_ra("    Cảnh báo: mật khẩu sẽ được ghi rõ vào file hồ sơ.")
        tai_khoan.append(TaiKhoan(ten, un, pw))

    # 4. Ngân sách
    in_ra("")
    in_ra("Bước 4/5. Ngân sách")
    # Số đo trên 30 run `done` của ma trận D, `runs/v18-vampi`, 16-17/11/2026: lượt 56 tới 179 trung
    # vị 98,5, thời gian 19 tới 58 phút trung vị 31. Đo lại nếu cấu hình mặc định đổi.
    in_ra("  Đo trên 30 đợt VAmPI: 56 tới 179 lượt, trung vị 99, chạy 19 tới 58 phút, trung vị 31.")
    max_turns = _hoi_so(nhap, in_ra, "  trần số lượt", 300)
    max_conc = _hoi_so(nhap, in_ra, "  số agent con chạy song song tối đa", 4)

    # 5. Xác nhận quyền
    in_ra("")
    in_ra("Bước 5/5. Xác nhận phạm vi")
    in_ra(f"  Công cụ sẽ gửi request tấn công thật tới {base_url}.")
    in_ra("  Chỉ kiểm thử hệ thống bạn sở hữu hoặc được uỷ quyền bằng văn bản.")
    xn = _hoi(nhap, "  Gõ 'dong y' để xác nhận mục tiêu thuộc quyền kiểm thử của bạn")
    if xn.strip().lower() not in {"dong y", "đồng ý"}:
        raise hs.LoiHoSo("chưa xác nhận phạm vi, không ghi hồ sơ")

    ho_so = dung_ho_so(
        spec_path=str(spec_path),
        app=app,
        base_url=base_url,
        dang_nhap=u,
        header=header,
        tai_khoan=tai_khoan,
        max_turns=max_turns,
        max_concurrent=max_conc,
        frameworks=frameworks,
    )
    dich = Path(ra) if ra else hs.THU_MUC_MAC_DINH / f"{app}.yaml"
    hs.ghi(ho_so, dich)
    bien = sorted(hs.bien_can(ho_so))
    in_ra("")
    in_ra(f"Đã ghi hồ sơ: {dich}")
    if bien:
        in_ra("Đặt các biến môi trường này trước khi chạy:")
        for b in bien:
            in_ra(f"  export {b}=...")
    in_ra(f"Rồi kiểm trước:  api-agent check --profile {dich}")
    in_ra(f"Và chạy:         api-agent scan --profile {dich}")
    return dich
