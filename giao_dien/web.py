"""Giao diện web của api-agent: cấu hình, kiểm trước, theo dõi trực tiếp và xem kết quả.

**Vì sao có module này:** mục 403 `DECISIONS.md`. Người học muốn chỉ mở công cụ trên terminal, còn
mọi việc khác làm trên web. `api-agent` không kèm lệnh con thì gọi `chay_web`.

**Không đụng lõi.** Máy chủ chạy `python -m agent run` như một tiến trình con, đúng như
`api-agent scan`, và mọi số trên trang đọc từ thư mục run qua `theo_doi.doc_anh_chup`. Gói này nằm
ngoài `agent.record._GOI_HANH_VI`, nên `code_sha256` không đổi.

**An toàn của một cổng cục bộ khởi chạy được tấn công thật:**

1. Chỉ nghe `127.0.0.1`
2. Token ngẫu nhiên trong URL in ở terminal, đổi lấy cookie `HttpOnly; SameSite=Strict` tên gắn
   theo cổng. Không cookie thì mọi đường đều trả 403. Chép từ
   `vendor/strix/strix/interface/viewer/server.py:108-145, 480-523`
3. Header `Host` phải là `127.0.0.1:<cổng>` hoặc `localhost:<cổng>`, chặn DNS rebinding
4. Request `POST` phải là `application/json` và nếu có `Origin` thì phải đúng gốc của máy chủ,
   chặn một trang lạ gửi form tới cổng này
5. Content-Security-Policy chỉ cho script của chính máy chủ. Báo cáo nhúng trong trang không chạy
   script nào

Ba điểm 3 tới 5 là chỗ siết hơn Strix, mục 79 `docs/DIVERGENCE.md`.

**Mật khẩu** gõ trên web chỉ ở trong bộ nhớ của tiến trình này. Hồ sơ ghi `${TEN_BIEN}`, và lúc chạy
`ho_so.vat_lieu_hoa` thay vào một file tạm 0600 rồi xoá, cùng đường với CLI.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from giao_dien import ho_so as hs
from giao_dien.du_lieu import la_dict

GOC = Path(__file__).resolve().parents[1]
TINH = Path(__file__).with_name("web_tinh")
CONG_MAC_DINH = 8765
THAN_TOI_DA = 1_000_000
_TEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
_TEN_APP = re.compile(r"^[a-z0-9][a-z0-9_-]{0,60}$")
FILE_BAO_CAO = {"pentest_report.html": "text/html; charset=utf-8", "pentest_report.md": None}
TINH_CHO_PHEP = {
    "app.js": "text/javascript; charset=utf-8",
    "app.css": "text/css; charset=utf-8",
}

CSP_APP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "frame-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
# Báo cáo nhúng trong iframe: CSS nội tuyến, không script, không tải gì.
CSP_BAO_CAO = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"


class LoiApi(Exception):
    def __init__(self, status: HTTPStatus, loi: str, them: dict[str, Any] | None = None) -> None:
        super().__init__(loi)
        self.status = status
        self.loi = loi
        self.them = them or {}


# ------------------------------------------------------------------------------- đợt quét


@dataclass
class DotQuet:
    id: str
    thu_muc: Path
    spec: Any
    app: str
    muc_tieu: str
    base_url: str
    model: str
    max_turns: int
    t0: float = field(default_factory=time.time)
    trang_thai: str = "dang_chay"
    p: subprocess.Popen[str] | None = None
    so_lan_dung: int = 0
    loi: deque[str] = field(default_factory=lambda: deque(maxlen=40))
    # Có trần: không ai đọc sự kiện tiến độ của lõi ở đây, và một run dài nhồi hàng nghìn dòng.
    su_kien: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=200))
    # Bấm "Dừng an toàn" trước khi tiến trình con kịp khởi động. `_chay` gửi tín hiệu ngay khi có.
    dung_som: bool = False
    ket_qua: dict[str, Any] | None = None
    t_xong: float | None = None
    _anh: tuple[float, dict[str, Any]] | None = None


def _popen(lenh: list[str], cwd: Path) -> subprocess.Popen[str]:
    return subprocess.Popen(
        lenh,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        # Nhóm tiến trình riêng, cùng lý do với `theo_doi.chay_va_theo_doi`: Ctrl-C ở terminal của
        # máy chủ không được rơi thẳng xuống tiến trình con, mà đi qua lần dừng có kiểm soát.
        start_new_session=True,
    )


def ten_danh_tinh(dt: str) -> str:
    """Tên danh tính cho người đọc. `dat:` và `tu_ky:` là tiền tố nội bộ của harness."""
    if dt == "anonymous":
        return "khuyết danh"
    if dt.startswith("dat:"):
        return f"{dt[4:]} (tự đăng ký)"
    if dt.startswith("tu_ky:"):
        return f"{dt[6:]} (token tự ký)"
    return dt


def bo_ma_lop(tieu_de: str, lop: str) -> str:
    """Bỏ mã lớp ở đầu tiêu đề agent đặt, vì trang đã hiện nhãn lớp ngay cạnh."""
    if lop and tieu_de.startswith(lop):
        s = tieu_de[len(lop) :].lstrip(" :-")
        s = re.sub(r"^(trên|ở|tại|qua)\s+", "", s)
        # Không viết hoa chữ đầu: phần còn lại thường mở bằng tên operation như `get_order_byID`.
        return s or tieu_de
    return tieu_de


def anh_chup_json(dot: DotQuet) -> dict[str, Any]:
    from giao_dien.theo_doi import doc_anh_chup
    from giao_dien.tri_thuc import MUC, NHAN_MUC, tri_thuc

    a = doc_anh_chup(dot.thu_muc, spec=dot.spec)
    thu_tu = {m: i for i, m in enumerate(MUC)}
    lo_hong = sorted(a.lo_hong, key=lambda x: thu_tu.get(x.muc, 99))
    dem = {m: sum(1 for x in lo_hong if x.muc == m) for m in MUC}
    return {
        "luot": a.luot,
        "max_turns": dot.max_turns,
        "request": a.request,
        "request_chan": a.request_chan,
        "op_cham": a.op_cham,
        "op_tong": a.op_tong,
        "chuyen_gia": len(a.agent_con),
        "chuyen_gia_dang_chay": len(a.agent_dang_chay),
        "danh_tinh": sorted(ten_danh_tinh(x) for x in a.danh_tinh),
        "dem": [{"muc": m, "nhan": NHAN_MUC[m], "so": dem[m]} for m in MUC],
        "lo_hong": [
            {
                "id": x.id,
                "muc": x.muc,
                "nhan_muc": NHAN_MUC.get(x.muc, x.muc),
                "lop": tri_thuc(x.lop).ngan or x.lop,
                "tieu_de": bo_ma_lop(x.tieu_de, x.lop),
                "nghi_van": x.phan_quyet != "phan_quyet",
            }
            for x in lo_hong
        ],
        "hoat_dong": [
            {
                "gio": time.strftime("%H:%M:%S", time.localtime(h.ts)),
                "ai": ten_danh_tinh(h.agent),
                "viec": h.noi_dung,
            }
            for h in reversed(a.hoat_dong)
        ],
        # Lời agent viết theo Markdown. Bỏ dấu đậm và dấu tiêu đề, vì trang hiện nó như chữ thường.
        "suy_nghi": re.sub(r"\*\*|(^|\s)#{1,6}\s", " ", " ".join(a.suy_nghi.split()))[:400].strip(),
        "loi_kho": a.loi_kho,
    }


def tom_tat_ket_qua(bc: Any, id_run: str) -> dict[str, Any]:
    from giao_dien.bao_cao import _cau_chi_phi, _cau_dung
    from giao_dien.tri_thuc import MUC, NHAN_MUC

    dem = bc.dem()
    return {
        "hoan_tat": bool(bc.hoan_tat),
        "cau_dung": "" if bc.hoan_tat else _cau_dung(bc),
        "muc_tieu": bc.muc_tieu,
        "base_url": bc.base_url,
        "dem": [{"muc": m, "nhan": NHAN_MUC[m], "so": dem[m]} for m in MUC],
        "tong": len(bc.phat_hien),
        "xac_nhan": sum(bc.dem(phan_quyet="phan_quyet").values()),
        "thoi_luong": bc.thoi_luong,
        "so_request": bc.so_request,
        "luot": bc.luot,
        "chi_phi": _cau_chi_phi(bc),
        "html": f"/bao-cao/{id_run}/pentest_report.html",
        "md": f"/bao-cao/{id_run}/pentest_report.md",
    }


def _servers_rong(servers: Any) -> bool:
    """`servers` không khai domain nào dùng được: thiếu hẳn, rỗng, hoặc mọi `url` đều rỗng/trắng.

    VAmPI tự phục vụ `openapi.json` với `servers: [{"url": ""}]` — có mặt, đúng kiểu `list[dict]`,
    nhưng `url` trắng. Chỉ kiểm `not servers` sẽ bỏ sót đúng ca này. Xem `_tai_spec_tu_url`.
    """
    if not isinstance(servers, list) or not servers:
        return True
    return all(not isinstance(s, dict) or not str(s.get("url") or "").strip() for s in servers)


# ------------------------------------------------------------------------------- ứng dụng


class UngDung:
    """Trạng thái và các API. Tách khỏi lớp HTTP để kiểm được không cần mở cổng."""

    def __init__(
        self,
        goc: Path = GOC,
        *,
        khoi_chay: Callable[[list[str], Path], subprocess.Popen[str]] = _popen,
        kiem: Callable[..., list[Any]] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.goc = goc
        self.thu_muc_ho_so = goc / "profiles"
        self.thu_muc_run = goc / "runs" / "scan"
        self.token = secrets.token_urlsafe(32)
        self.cong = 0
        self.khoa = threading.Lock()
        self.dot: DotQuet | None = None
        self._khoi_chay = khoi_chay
        self._kiem = kiem
        self._env = os.environ if env is None else env

    # ----------------------------------------------------------------- đường dẫn và tên

    def _duong_spec(self, raw: str) -> Path:
        raw = raw.strip()
        if not raw:
            raise LoiApi(HTTPStatus.BAD_REQUEST, "chưa nhập đường dẫn đặc tả")
        # Thêm 30/11/2026: một URL thì tải về trước, xem `_tai_spec_tu_url`. Đa số mục tiêu khai
        # `base_url` kèm đúng đường phục vụ đặc tả của nó (VAmPI là một ví dụ,
        # `http://localhost:5000/openapi.json` trả 200 thật), và trước dòng này ô nhập chỉ nhận
        # đường dẫn file nên gõ thẳng URL đó luôn báo "không thấy file", dù mục tiêu có phục vụ
        # thật.
        if raw.startswith(("http://", "https://")):
            return self._tai_spec_tu_url(raw)
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = self.goc / p
        if not p.is_file():
            raise LoiApi(HTTPStatus.BAD_REQUEST, f"không thấy file {raw}")
        return p

    def _tai_spec_tu_url(self, url: str) -> Path:
        """Tải đặc tả qua HTTP(S), lưu vào một file cục bộ, trả đường dẫn file đó.

        **Lưu ra đĩa rồi trả `Path`, không trả nội dung thẳng.** Mọi chỗ dùng `spec` sau điểm
        này — hồ sơ ghi ra YAML (`giao_dien/khoi_tao.dung_ho_so`), báo cáo
        (`giao_dien/bao_cao.py`), một lần `python -m agent run` thật — đều cầm một **đường dẫn
        file**, không phải một URL. `tools/spec.Spec.from_file` cố ý chỉ đọc file: đó là lõi đo
        đạc, phải đọc được không cần mạng. Tải một lần ở đây là chỗ duy nhất cần biết tới URL, mọi
        chỗ còn lại không đổi.

        **Tên file theo hash của URL, không theo tên hồ sơ.** Lúc gọi hàm này (ô xem trước lúc
        nhập, trước khi đặt tên hồ sơ) thường **chưa** có tên hồ sơ. Theo hash thì gọi lại cùng
        URL (người dùng gõ xong rồi sửa chỗ khác trong form) ghi đè đúng file cũ, không rải thêm
        file mới ra `profiles/` mỗi lần xem trước.

        **Không giới hạn host, cố ý.** Công cụ này tồn tại để gửi request thật tới mục tiêu người
        dùng khai, và bước sau (`api_ho_so_ghi`) còn gửi hẳn request tấn công tới chính host đó.
        Chặn SSRF ở đây mà không chặn ở bước sau là một ổ khoá không khoá cửa nào.

        **`servers` rỗng thì điền từ chính domain đã tải, không hơn.** Thêm 30/11/2026, sau khi
        VAmPI đo được tự phục vụ `openapi.json` với `servers: [{"url": ""}]` — đặc tả không khai
        gì, nên `check_base_url_in_scope` rút allowlist ra **tập rỗng** và chặn mọi `base_url`,
        kể cả đúng. Domain bạn vừa tải đặc tả **từ đó** là thứ gần sự thật nhất mà không ai phải
        gõ tay. Chỉ điền khi **không có** entry `servers` nào mang `url` khác rỗng — một đặc tả
        đã khai rõ (dù khác domain bạn đang tải) thì giữ nguyên, vì đó có thể là một lệch thật mà
        allowlist phải bắt được, không phải chỗ cần tự đoán hộ. Xem `_servers_rong`.
        """
        import httpx
        import yaml

        thu_muc = self.thu_muc_ho_so / "dac_ta_tu_url"
        thu_muc.mkdir(parents=True, exist_ok=True)
        ten = hashlib.sha256(url.encode("utf-8")).hexdigest()[:24]
        duoi = ".yaml" if url.split("?", 1)[0].lower().endswith((".yaml", ".yml")) else ".json"
        dich = thu_muc / f"{ten}{duoi}"
        try:
            r = httpx.get(url, timeout=10.0, follow_redirects=True)
        except httpx.HTTPError as e:
            raise LoiApi(HTTPStatus.BAD_REQUEST, f"không tải được {url}: {e}") from e
        if r.status_code != HTTPStatus.OK:
            raise LoiApi(HTTPStatus.BAD_REQUEST, f"{url} trả mã {r.status_code}, cần 200")
        if len(r.content) > THAN_TOI_DA:
            raise LoiApi(
                HTTPStatus.BAD_REQUEST,
                f"đặc tả tải từ {url} nặng hơn {THAN_TOI_DA} byte, không nhận",
            )
        than = r.content
        try:
            doc = json.loads(than)
            la_json = True
        except json.JSONDecodeError:
            try:
                doc = yaml.safe_load(than)
                la_json = False
            except yaml.YAMLError:
                doc = None
                la_json = False
        if isinstance(doc, dict) and _servers_rong(doc.get("servers")):
            goc = urlsplit(url)
            doc["servers"] = [{"url": f"{goc.scheme}://{goc.netloc}"}]
            than = (
                json.dumps(doc, ensure_ascii=False, indent=2).encode("utf-8")
                if la_json
                else yaml.safe_dump(doc, allow_unicode=True).encode("utf-8")
            )
        dich.write_bytes(than)
        return dich

    def _hien_spec(self, p: Path) -> str:
        """Ghi vào hồ sơ đường tương đối nếu được, vì đường tuyệt đối mang tên tài khoản máy."""
        try:
            return str(p.resolve().relative_to(self.goc.resolve()))
        except ValueError:
            return str(p)

    def _file_ho_so(self, ten: str) -> Path:
        if not _TEN_APP.match(ten):
            raise LoiApi(HTTPStatus.BAD_REQUEST, "tên hồ sơ chỉ gồm chữ thường, số, `_` và `-`")
        return self.thu_muc_ho_so / f"{ten}.yaml"

    def _thu_muc_run(self, id_run: str) -> Path:
        if not _TEN.match(id_run):
            raise LoiApi(HTTPStatus.NOT_FOUND, "không có đợt chạy này")
        d = self.thu_muc_run / id_run
        if not d.is_dir() or d.resolve().parent != self.thu_muc_run.resolve():
            raise LoiApi(HTTPStatus.NOT_FOUND, "không có đợt chạy này")
        return d

    def _env_voi(self, ho_so: dict[str, Any], mat_khau: Any) -> dict[str, str]:
        """Biến môi trường cộng mật khẩu gõ trên web, theo tên biến của từng danh tính."""
        env = dict(self._env)
        if isinstance(mat_khau, dict):
            for ten, gia_tri in mat_khau.items():
                if isinstance(gia_tri, str) and gia_tri:
                    env[hs.ten_bien_mat_khau(str(ten))] = gia_tri
        return env

    # ----------------------------------------------------------------- đặc tả và hồ sơ

    def api_dac_ta(self, body: dict[str, Any]) -> dict[str, Any]:
        from giao_dien.khoi_tao import cac_framework, goi_y_framework, ten_app, tom_tat
        from tools.spec import Spec

        p = self._duong_spec(str(body.get("spec") or ""))
        try:
            spec = Spec.from_file(str(p))
        except Exception as e:
            raise LoiApi(HTTPStatus.BAD_REQUEST, f"không đọc được đặc tả: {e}") from e
        tt = tom_tat(spec)
        return {
            "spec": self._hien_spec(p),
            "tieu_de": tt.tieu_de,
            "phien_ban": tt.phien_ban,
            "so_operation": tt.so_operation,
            "so_can_xac_thuc": tt.so_can_xac_thuc,
            "servers": list(tt.servers),
            "co_che": [{"ten": c.ten, "mo_ta": c.mo_ta, "ho_tro": c.ho_tro} for c in tt.co_che],
            "dang_nhap": [
                {
                    "method": u.method,
                    "path": u.path,
                    "truong_tai_khoan": u.truong_tai_khoan,
                    "truong_mat_khau": u.truong_mat_khau,
                    "token_path": ".".join(u.token_path),
                    "content_type": u.content_type,
                }
                for u in tt.dang_nhap
            ],
            "header": tt.header_mac_dinh,
            "app": ten_app(tt.tieu_de),
            "frameworks": cac_framework(self.goc),
            "goi_y_framework": list(goi_y_framework(p.read_text("utf-8", errors="replace"))),
        }

    def api_ho_so_ds(self) -> dict[str, Any]:
        ra = []
        for p in sorted(self.thu_muc_ho_so.glob("*.yaml")):
            try:
                h = hs.doc(p)
            except hs.LoiHoSo:
                continue
            ra.append(
                {
                    "ten": p.stem,
                    "app": h.get("app"),
                    "base_url": h.get("base_url"),
                    "spec": h.get("spec"),
                }
            )
        return {"ho_so": ra}

    def api_ho_so_doc(self, ten: str) -> dict[str, Any]:
        p = self._file_ho_so(ten)
        try:
            h = hs.doc(p)
        except hs.LoiHoSo as e:
            raise LoiApi(HTTPStatus.NOT_FOUND, str(e)) from e
        ids = la_dict(h.get("identities"))
        login = la_dict(ids.get("login"))
        body = la_dict(login.get("body"))
        tk = next((k for k, v in body.items() if v == "{username}"), "username")
        mk = next((k for k, v in body.items() if v == "{password}"), "password")
        tai_khoan = []
        for ten_dt, raw in la_dict(ids.get("identities")).items():
            v = la_dict(raw)
            bien = hs.ten_bien_mat_khau(str(ten_dt))
            tai_khoan.append(
                {
                    "ten": ten_dt,
                    "username": v.get("username", ""),
                    "co_trong_env": bien in self._env,
                }
            )
        return {
            "ten": ten,
            "spec": h.get("spec"),
            "base_url": h.get("base_url"),
            "app": h.get("app"),
            "frameworks": h.get("frameworks") or [],
            "dang_nhap": {
                "method": login.get("method", "POST"),
                "path": login.get("path", ""),
                "truong_tai_khoan": tk,
                "truong_mat_khau": mk,
                "token_path": ".".join(login.get("token_path") or ["token"]),
                "content_type": login.get("content_type", "application/json"),
            },
            "header": login.get("header", "Bearer {token}"),
            "tai_khoan": tai_khoan,
            "max_turns": h.get("max_turns", 300),
            "max_concurrent": h.get("max_concurrent_subagents", 4),
        }

    def api_ho_so_ghi(self, body: dict[str, Any]) -> dict[str, Any]:
        from giao_dien.khoi_tao import TaiKhoan, UngVienDangNhap, cac_framework, dung_ho_so
        from proxy.supervisor import ScopeError, check_base_url_in_scope
        from tools.spec import Spec

        if body.get("xac_nhan_pham_vi") is not True:
            raise LoiApi(HTTPStatus.BAD_REQUEST, "chưa xác nhận mục tiêu thuộc quyền kiểm thử")
        p_spec = self._duong_spec(str(body.get("spec") or ""))
        spec = Spec.from_file(str(p_spec))
        base_url = str(body.get("base_url") or "").strip()
        try:
            check_base_url_in_scope(base_url, spec.servers)
        except ScopeError as e:
            raise LoiApi(HTTPStatus.BAD_REQUEST, f"địa chỉ mục tiêu: {e}") from e
        app = str(body.get("app") or "").strip()
        p = self._file_ho_so(app)
        if p.exists() and body.get("ghi_de") is not True:
            raise LoiApi(HTTPStatus.CONFLICT, f"đã có hồ sơ {app}", {"ton_tai": True})
        co_san = set(cac_framework(self.goc))
        fw = tuple(str(x) for x in body.get("frameworks") or [])
        if la := [x for x in fw if x not in co_san]:
            raise LoiApi(HTTPStatus.BAD_REQUEST, f"không có tri thức cho framework {', '.join(la)}")
        dn = la_dict(body.get("dang_nhap"))
        path = str(dn.get("path") or "").strip()
        if not path.startswith("/"):
            raise LoiApi(HTTPStatus.BAD_REQUEST, "đường dẫn đăng nhập phải bắt đầu bằng /")
        u = UngVienDangNhap(
            str(dn.get("method") or "POST").upper(),
            path,
            "",
            str(dn.get("truong_tai_khoan") or "username"),
            str(dn.get("truong_mat_khau") or "password"),
            tuple(x for x in str(dn.get("token_path") or "token").split(".") if x),
            0,
            "application/x-www-form-urlencoded"
            if str(dn.get("content_type") or "").startswith("application/x-www-form")
            else "application/json",
        )
        tai_khoan = []
        da_co: set[str] = set()
        for t in body.get("tai_khoan") or []:
            if not isinstance(t, dict):
                continue
            ten = str(t.get("ten") or "").strip()
            un = str(t.get("username") or "").strip()
            if not ten or not un:
                continue
            if not re.match(r"^[A-Za-z0-9_-]{1,40}$", ten) or ten in da_co:
                raise LoiApi(
                    HTTPStatus.BAD_REQUEST, f"tên danh tính `{ten}` không hợp lệ hoặc trùng"
                )
            da_co.add(ten)
            tai_khoan.append(TaiKhoan(ten, un, "${" + hs.ten_bien_mat_khau(ten) + "}"))
        if not tai_khoan:
            raise LoiApi(HTTPStatus.BAD_REQUEST, "cần ít nhất một tài khoản thử nghiệm")

        def so(k: str, mac_dinh: int) -> int:
            v = body.get(k)
            if v is None or v == "":
                return mac_dinh
            try:
                n = int(v)
            except (TypeError, ValueError) as e:
                raise LoiApi(HTTPStatus.BAD_REQUEST, f"`{k}` phải là số nguyên") from e
            if n < 1:
                raise LoiApi(HTTPStatus.BAD_REQUEST, f"`{k}` phải từ 1 trở lên")
            return n

        ho_so = dung_ho_so(
            spec_path=self._hien_spec(p_spec),
            app=app,
            base_url=base_url,
            dang_nhap=u,
            header=str(body.get("header") or "Bearer {token}"),
            tai_khoan=tai_khoan,
            max_turns=so("max_turns", 300),
            max_concurrent=so("max_concurrent", 4),
            frameworks=fw,
        )
        hs.ghi(ho_so, p)
        return {"ten": app}

    # ----------------------------------------------------------------- kiểm trước và quét

    def _ham_kiem(self) -> Callable[..., list[Any]]:
        if self._kiem is not None:
            return self._kiem
        from giao_dien.kiem_truoc import kiem

        return kiem

    def api_kiem(self, body: dict[str, Any]) -> dict[str, Any]:
        from giao_dien.kiem_truoc import DAT, HONG

        ten = str(body.get("ho_so") or "")
        p = self._file_ho_so(ten)
        try:
            h = hs.doc(p)
        except hs.LoiHoSo as e:
            raise LoiApi(HTTPStatus.NOT_FOUND, str(e)) from e
        backend = "scripted" if body.get("backend") == "scripted" else "agent_sdk"
        # Bước kiểm đọc `spec` tương đối theo thư mục hiện hành, nên `chay_web` đặt nó về gốc repo
        # **một lần** lúc khởi động. Không `chdir` ở đây, vì thư mục hiện hành là của cả tiến trình
        # và máy chủ xử lý nhiều request song song.
        kq = self._ham_kiem()(p, backend=backend, env=self._env_voi(h, body.get("mat_khau")))
        dong = [
            {
                "ten": k.ten.replace("`", ""),
                "trang_thai": k.trang_thai,
                "chi_tiet": _gon_chi_tiet(k.ten, k.chi_tiet),
                "cach_sua": k.cach_sua.replace("`", ""),
            }
            for k in kq
            # Dòng "Hồ sơ" chỉ nhiễu khi đạt. Khi nó hỏng thì `kiem` trả đúng một dòng ấy, và bỏ nó
            # đi là bảng rỗng kèm câu "có bước kiểm hỏng" mà không nói hỏng gì.
            if not (k.ten == "Hồ sơ" and k.trang_thai == DAT)
        ]
        return {"dong": dong, "co_hong": any(k.trang_thai == HONG for k in kq)}

    def api_quet(self, body: dict[str, Any]) -> dict[str, Any]:
        from eval.cham import APP_GIU_KIN
        from giao_dien.cli import lenh_agent_run
        from tools.spec import Spec

        with self.khoa:
            if self.dot is not None and self.dot.trang_thai in {
                "dang_chay",
                "dang_dung",
                "dung_bao_cao",
            }:
                raise LoiApi(HTTPStatus.CONFLICT, "đang có một đợt quét chạy", {"id": self.dot.id})
            ten = str(body.get("ho_so") or "")
            p = self._file_ho_so(ten)
            try:
                h = hs.doc(p)
            except hs.LoiHoSo as e:
                raise LoiApi(HTTPStatus.NOT_FOUND, str(e)) from e
            backend = "scripted" if body.get("backend") == "scripted" else "agent_sdk"
            # `script` đi thẳng vào dòng lệnh của tiến trình con, nên chỉ nhận một file có thật
            # trong `eval/scripts/`, và chỉ cùng backend `scripted`.
            script = body.get("script")
            if script is not None:
                kb = (self.goc / str(script)).resolve()
                if (
                    backend != "scripted"
                    or kb.parent != (self.goc / "eval" / "scripts").resolve()
                    or not kb.is_file()
                ):
                    raise LoiApi(
                        HTTPStatus.BAD_REQUEST,
                        "kịch bản phải là một file trong eval/scripts/ và đi cùng backend scripted",
                    )
            app = str(h.get("app") or ten)
            giu_kin = backend == "agent_sdk" and app in APP_GIU_KIN
            if giu_kin and body.get("cho_phep_giu_kin") is not True:
                raise LoiApi(
                    HTTPStatus.CONFLICT,
                    f"{app} thuộc tập giữ kín của đồ án, docs/PLAN_CAI_THIEN.md:54. Cần đánh dấu "
                    "xác nhận và một mục DECISIONS.md ghi trước",
                )
            kq = self.api_kiem({**body, "ho_so": ten})
            if kq["co_hong"]:
                raise LoiApi(HTTPStatus.CONFLICT, "có bước kiểm hỏng, chưa chạy", kq)
            env = self._env_voi(h, body.get("mat_khau"))
            try:
                hs.mo_rong(h, env)
            except hs.LoiHoSo as e:
                raise LoiApi(HTTPStatus.BAD_REQUEST, str(e)) from e
            spec_path = (self.goc / str(h["spec"])).resolve()
            spec = Spec.from_file(str(spec_path))
            id_run = f"{app}-{time.strftime('%Y%m%d-%H%M%S')}"
            thu_muc = self.thu_muc_run / id_run
            dot = DotQuet(
                id=id_run,
                thu_muc=thu_muc,
                spec=spec,
                app=app,
                muc_tieu=f"{spec.title} {spec.version}".strip(),
                base_url=str(h["base_url"]),
                model=str(h.get("model") or "claude-opus-5"),
                max_turns=int(h.get("max_turns") or 300),
            )
            self.dot = dot

        def lenh(cfg: Path) -> list[str]:
            return lenh_agent_run(
                spec_path=spec_path,
                cfg=cfg,
                backend=backend,
                out=thu_muc.resolve(),
                script=str((self.goc / str(script)).resolve()) if script else None,
                giu_kin=giu_kin,
            )

        threading.Thread(target=self._chay, args=(dot, h, env, lenh), daemon=True).start()
        return {"id": id_run}

    def _chay(
        self,
        dot: DotQuet,
        ho_so: dict[str, Any],
        env: Mapping[str, str],
        lenh: Callable[[Path], list[str]],
    ) -> None:
        """Luồng nền của một đợt quét. Mọi đường ra đều để lại `xong` hoặc `hong`.

        Bản đầu để `import` lười và `mkdir` ngoài mọi `try`. Một ngoại lệ ở đó giết luồng, đợt quét
        đứng ở `dang_chay` mãi, trang hỏi trạng thái tới hết đời tab, và mọi đợt quét sau trả 409.
        Một lượt review context sạch tái lập bằng cách để `runs/scan` là một file.
        """
        try:
            self._chay_than(dot, ho_so, env, lenh)
        except BaseException as e:
            dot.loi.append(f"lỗi không lường trước: {type(e).__name__}: {e}")
            # Tiến trình con đã khởi động thì đừng để nó mồ côi.
            if dot.p is not None and dot.p.poll() is None:
                dung_an_toan(dot)
            dot.trang_thai = "hong"
        finally:
            if dot.trang_thai not in {"xong", "hong"}:
                dot.trang_thai = "hong"
            dot.t_xong = time.time()

    def _chay_than(
        self,
        dot: DotQuet,
        ho_so: dict[str, Any],
        env: Mapping[str, str],
        lenh: Callable[[Path], list[str]],
    ) -> None:
        from giao_dien.bao_cao import ghi_bao_cao
        from giao_dien.theo_doi import _cho_het, _doc_stderr

        dot.thu_muc.parent.mkdir(parents=True, exist_ok=True)
        try:
            with hs.vat_lieu_hoa(ho_so, env) as cfg:
                p = self._khoi_chay(lenh(cfg), self.goc)
                dot.p = p
                if dot.dung_som:
                    dung_an_toan(dot)
                luong = []
                if p.stderr is not None:
                    luong.append(
                        threading.Thread(
                            target=_doc_stderr, args=(p.stderr, dot.su_kien, dot.loi), daemon=True
                        )
                    )
                if p.stdout is not None:
                    out = p.stdout
                    luong.append(threading.Thread(target=lambda: [None for _ in out], daemon=True))
                for t in luong:
                    t.start()
                _cho_het(p)
                for t in luong:
                    t.join(timeout=2.0)
        except Exception as e:
            dot.loi.append(f"không chạy được: {type(e).__name__}: {e}")
        dot.trang_thai = "dung_bao_cao"
        try:
            if (dot.thu_muc / "run.json").exists():
                _, _, bc = ghi_bao_cao(dot.thu_muc, goc_repo=self.goc)
                dot.ket_qua = tom_tat_ket_qua(bc, dot.id)
                dot.trang_thai = "xong"
            else:
                dot.trang_thai = "hong"
        except Exception as e:
            dot.loi.append(f"không dựng được báo cáo: {type(e).__name__}: {e}")
            dot.trang_thai = "hong"

    def api_dot(self, id_run: str) -> dict[str, Any]:
        dot = self.dot
        if dot is None or dot.id != id_run:
            # Không phải đợt đang chạy của phiên này: trả kết quả nếu run đã có.
            return {"id": id_run, "trang_thai": "xong", "ket_qua": self.api_ket_qua(id_run)}
        ra: dict[str, Any] = {
            "id": dot.id,
            "trang_thai": dot.trang_thai,
            "muc_tieu": dot.muc_tieu,
            "base_url": dot.base_url,
            "model": dot.model,
            "giay": round((dot.t_xong or time.time()) - dot.t0),
        }
        if dot.trang_thai in {"dang_chay", "dang_dung"}:
            bay_gio = time.monotonic()
            if dot._anh is None or bay_gio - dot._anh[0] > 0.8:
                try:
                    dot._anh = (bay_gio, anh_chup_json(dot))
                except Exception as e:
                    dot._anh = (bay_gio, {"loi_kho": f"không đọc được thư mục run: {e}"})
            ra["anh"] = dot._anh[1]
        if dot.trang_thai == "xong":
            ra["ket_qua"] = dot.ket_qua
        if dot.trang_thai == "hong":
            ra["loi"] = list(dot.loi)[-12:]
        return ra

    def api_dung(self, id_run: str) -> dict[str, Any]:
        dot = self.dot
        if dot is None or dot.id != id_run or dot.trang_thai in {"xong", "hong"}:
            raise LoiApi(HTTPStatus.NOT_FOUND, "không có đợt quét đang chạy với mã này")
        if dot.p is None:
            # Bấm trước khi tiến trình con kịp khởi động. Bản đầu trả 404 ở đây, và nút trên trang
            # tắt luôn, nên cách duy nhất còn lại để dừng một run thật là Ctrl-C ở terminal.
            dot.dung_som = True
            dot.trang_thai = "dang_dung"
        else:
            dung_an_toan(dot)
        return {"trang_thai": dot.trang_thai}

    def api_runs(self) -> dict[str, Any]:
        ra = []
        if self.thu_muc_run.is_dir():
            ds = sorted(
                (d for d in self.thu_muc_run.iterdir() if (d / "run.json").exists()),
                key=lambda d: d.stat().st_mtime,
                reverse=True,
            )[:30]
            for d in ds:
                try:
                    rj = json.loads((d / "run.json").read_text("utf-8"))
                    fs = json.loads((d / "findings.json").read_text("utf-8"))
                except (OSError, ValueError):
                    rj, fs = {}, []
                so = sum(1 for f in fs if isinstance(f, dict) and not f.get("duplicate_of"))
                ra.append(
                    {
                        "id": d.name,
                        "app": rj.get("app") or d.name.rsplit("-", 2)[0],
                        "gio": time.strftime("%d/%m %H:%M", time.localtime(d.stat().st_mtime)),
                        "ket_thuc": rj.get("stop_reason") or "",
                        "so_lo_hong": so if isinstance(fs, list) else 0,
                    }
                )
        dot = self.dot
        dang = dot.id if dot is not None and dot.trang_thai not in {"xong", "hong"} else None
        return {"runs": ra, "dang_chay": dang}

    def api_ket_qua(self, id_run: str) -> dict[str, Any]:
        from giao_dien.bao_cao import dung_bao_cao, ghi_bao_cao
        from giao_dien.du_lieu import doc_run

        d = self._thu_muc_run(id_run)
        if not (d / "run.json").exists():
            raise LoiApi(HTTPStatus.NOT_FOUND, "đợt chạy chưa có run.json")
        if not (d / "pentest_report.html").exists():
            _, _, bc = ghi_bao_cao(d, goc_repo=self.goc)
        else:
            du = doc_run(d, goc_repo=self.goc)
            try:
                bc = dung_bao_cao(du)
            finally:
                du.kho.dong()
        return tom_tat_ket_qua(bc, id_run)

    def file_bao_cao(self, id_run: str, ten: str) -> tuple[bytes, str | None]:
        if ten not in FILE_BAO_CAO:
            raise LoiApi(HTTPStatus.NOT_FOUND, "không có file này")
        d = self._thu_muc_run(id_run)
        p = d / ten
        # Không đi theo symlink: thư mục run do tiến trình `agent run` ghi, không phải do trang này.
        if p.is_symlink() or not p.is_file() or p.resolve().parent != d.resolve():
            raise LoiApi(HTTPStatus.NOT_FOUND, "báo cáo chưa được dựng")
        return p.read_bytes(), FILE_BAO_CAO[ten]


def _gon_chi_tiet(ten: str, chi_tiet: str) -> str:
    """Bỏ chi tiết nhiễu khỏi bảng kiểm trên web, mục 403 `DECISIONS.md`.

    Dấu backtick là cách CLI đánh dấu tên, trên web nó hiện nguyên văn nên bỏ đi.
    """
    if ten == "Docker" and "sha256:" in chi_tiet:
        return "ảnh sandbox có sẵn"
    return chi_tiet.replace("`", "")


def dung_an_toan(dot: DotQuet) -> None:
    """Lần đầu gửi `SIGINT` để `agent/runner.py` ghi xong `run.json`, lần hai gửi `SIGTERM`.

    Cùng luật với Ctrl-C ở `theo_doi.chay_va_theo_doi`, xem bẫy `S-38` trong `CLAUDE.md`.
    """
    if dot.p is None or dot.p.poll() is not None:
        return
    dot.so_lan_dung += 1
    dot.trang_thai = "dang_dung"
    dot.p.send_signal(signal.SIGINT if dot.so_lan_dung == 1 else signal.SIGTERM)


# ------------------------------------------------------------------------------- HTTP


def _bang(a: str, b: str) -> bool:
    """So token không lộ thời gian. So bằng byte: `compare_digest` trên chuỗi ném `TypeError` khi
    có ký tự ngoài ASCII, và `/?t=%C3%A9` từ bất kỳ trang nào cũng gửi được tới đây."""
    return secrets.compare_digest(a.encode("utf-8", "surrogatepass"), b.encode("utf-8"))


def _trang_tu_choi() -> bytes:
    return (
        "<!doctype html><meta charset='utf-8'><title>api-agent</title>"
        "<p style='font-family:sans-serif;margin:2em'>Mở bằng đường dẫn có token in ở terminal "
        "khi chạy <code>api-agent</code>.</p>"
    ).encode()


def tao_handler(ud: UngDung) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "api-agent"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            # Im lặng: dòng log mặc định in cả URL, mà URL đầu tiên mang token.
            return

        # ------------------------------------------------------------- kiểm request

        def _ten_cookie(self) -> str:
            return f"api_agent_phien_{ud.cong}"

        def _host_hop_le(self) -> bool:
            hop_le = {f"127.0.0.1:{ud.cong}", f"localhost:{ud.cong}"}
            if ud.cong == 80:
                # Trình duyệt bỏ cổng mặc định khỏi `Host`.
                hop_le |= {"127.0.0.1", "localhost"}
            return self.headers.get("Host", "") in hop_le

        def _co_phien(self) -> bool:
            for manh in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = manh.strip().partition("=")
                if k == self._ten_cookie():
                    return _bang(v, ud.token)
            return False

        def _gui(
            self,
            status: HTTPStatus,
            noi_dung: bytes,
            loai: str,
            *,
            csp: str = CSP_APP,
            them: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", loai)
            self.send_header("Content-Length", str(len(noi_dung)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", csp)
            for k, v in (them or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(noi_dung)

        def _json(self, status: HTTPStatus, x: Any) -> None:
            self._gui(status, json.dumps(x, ensure_ascii=False).encode(), "application/json")

        def _cam(self) -> None:
            self._gui(HTTPStatus.FORBIDDEN, _trang_tu_choi(), "text/html; charset=utf-8")

        # ------------------------------------------------------------- GET

        def do_GET(self) -> None:
            if not self._host_hop_le():
                self._cam()
                return
            u = urlsplit(self.path)
            if u.path == "/":
                t = (parse_qs(u.query).get("t") or [""])[0]
                if t and _bang(t, ud.token):
                    # Đổi token lấy cookie rồi chuyển về `/`, để token rời thanh địa chỉ.
                    self._gui(
                        HTTPStatus.SEE_OTHER,
                        b"",
                        "text/plain",
                        them={
                            "Location": "/",
                            "Set-Cookie": f"{self._ten_cookie()}={ud.token}; Path=/; HttpOnly; "
                            "SameSite=Strict",
                        },
                    )
                    return
            if not self._co_phien():
                self._cam()
                return
            try:
                self._get(u.path)
            except LoiApi as e:
                self._json(e.status, {"loi": e.loi, **e.them})
            except BrokenPipeError:
                return
            except Exception as e:
                print(
                    f"api-agent web: lỗi xử lý {u.path}: {type(e).__name__}: {e}", file=sys.stderr
                )
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"loi": "lỗi nội bộ của máy chủ"})

        def _get(self, path: str) -> None:
            if path == "/":
                self._gui(
                    HTTPStatus.OK, (TINH / "index.html").read_bytes(), "text/html; charset=utf-8"
                )
                return
            ten = path.lstrip("/")
            if ten in TINH_CHO_PHEP:
                self._gui(HTTPStatus.OK, (TINH / ten).read_bytes(), TINH_CHO_PHEP[ten])
                return
            phan = [x for x in path.split("/") if x]
            if len(phan) == 3 and phan[0] == "bao-cao":
                noi_dung, loai = ud.file_bao_cao(phan[1], phan[2])
                if loai is None:
                    self._gui(
                        HTTPStatus.OK,
                        noi_dung,
                        "text/markdown; charset=utf-8",
                        them={"Content-Disposition": f'attachment; filename="{phan[1]}.md"'},
                    )
                else:
                    self._gui(
                        HTTPStatus.OK,
                        noi_dung,
                        loai,
                        csp=CSP_BAO_CAO,
                        them={"X-Frame-Options": "SAMEORIGIN"},
                    )
                return
            if path == "/api/ho-so":
                self._json(HTTPStatus.OK, ud.api_ho_so_ds())
            elif len(phan) == 3 and phan[:2] == ["api", "ho-so"]:
                self._json(HTTPStatus.OK, ud.api_ho_so_doc(phan[2]))
            elif path == "/api/runs":
                self._json(HTTPStatus.OK, ud.api_runs())
            elif len(phan) == 3 and phan[:2] == ["api", "dot"]:
                self._json(HTTPStatus.OK, ud.api_dot(phan[2]))
            elif len(phan) == 3 and phan[:2] == ["api", "ket-qua"]:
                self._json(HTTPStatus.OK, ud.api_ket_qua(phan[2]))
            else:
                raise LoiApi(HTTPStatus.NOT_FOUND, "không có đường này")

        # ------------------------------------------------------------- POST

        def do_POST(self) -> None:
            if not self._host_hop_le() or not self._co_phien():
                self._cam()
                return
            goc_hop_le = {f"http://127.0.0.1:{ud.cong}", f"http://localhost:{ud.cong}"}
            origin = self.headers.get("Origin")
            if origin is not None and origin not in goc_hop_le:
                self._cam()
                return
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"loi": "cần application/json"})
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > THAN_TOI_DA:
                self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"loi": "thân request quá lớn"})
                return
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                self._json(HTTPStatus.BAD_REQUEST, {"loi": "thân request không phải JSON"})
                return
            if not isinstance(body, dict):
                self._json(HTTPStatus.BAD_REQUEST, {"loi": "thân request phải là một object"})
                return
            path = urlsplit(self.path).path
            phan = [x for x in path.split("/") if x]
            try:
                if path == "/api/dac-ta":
                    self._json(HTTPStatus.OK, ud.api_dac_ta(body))
                elif path == "/api/ho-so":
                    self._json(HTTPStatus.OK, ud.api_ho_so_ghi(body))
                elif path == "/api/kiem":
                    self._json(HTTPStatus.OK, ud.api_kiem(body))
                elif path == "/api/quet":
                    self._json(HTTPStatus.OK, ud.api_quet(body))
                elif len(phan) == 4 and phan[:2] == ["api", "dot"] and phan[3] == "dung":
                    self._json(HTTPStatus.OK, ud.api_dung(phan[2]))
                else:
                    raise LoiApi(HTTPStatus.NOT_FOUND, "không có đường này")
            except LoiApi as e:
                self._json(e.status, {"loi": e.loi, **e.them})
            except BrokenPipeError:
                return
            except Exception as e:
                print(f"api-agent web: lỗi xử lý {path}: {type(e).__name__}: {e}", file=sys.stderr)
                self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"loi": "lỗi nội bộ của máy chủ"})

    return Handler


def mo_may_chu(ud: UngDung, cong: int = CONG_MAC_DINH) -> ThreadingHTTPServer:
    """Mở cổng trên `127.0.0.1`. Cổng bận thì lấy một cổng trống."""
    handler = tao_handler(ud)
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", cong), handler)
    except OSError:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    ud.cong = int(httpd.server_address[1])
    return httpd


def _ngat(_so: int, _khung: Any) -> None:
    raise KeyboardInterrupt


def bat_tin_hieu() -> None:
    """SIGTERM và SIGHUP đi cùng đường với Ctrl-C: dừng an toàn đợt quét rồi mới thoát.

    Đợt quét chạy trong một session riêng, nên nếu máy chủ chết vì đóng terminal hay `kill`, tiến
    trình `agent run` vẫn chạy tiếp mồ côi và không ai dựng báo cáo cho nó. SIGINT cũng đặt lại về
    mặc định, vì tiến trình khởi động ở nền từ shell không tương tác thừa hưởng SIGINT bị bỏ qua.
    """
    signal.signal(signal.SIGINT, signal.default_int_handler)
    for s in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, _ngat)


def chay_web(cong: int = CONG_MAC_DINH, *, mo_trinh_duyet: bool = True) -> int:
    ud = UngDung()
    # Đường dẫn tương đối trong hồ sơ, như `spec`, đọc theo gốc repo, giống `api-agent scan`.
    os.chdir(ud.goc)
    bat_tin_hieu()
    httpd = mo_may_chu(ud, cong)
    url = f"http://127.0.0.1:{ud.cong}/?t={ud.token}"
    # `flush`: khi stdout là pipe hay file log, Python đệm theo khối và dòng URL có token không hiện
    # ra cho tới khi máy chủ tắt. Gặp thật ngày 18/11/2026 lúc chạy máy chủ ở nền.
    # Một lời gọi duy nhất, để chỉ có một chỗ `flush` phải giữ và phép đột biến chạm đúng nó.
    print(
        f"api-agent đang chạy trên trình duyệt:\n  {url}\n"
        "Ctrl-C để tắt. Nếu đang có đợt quét, nó được dừng an toàn và vẫn ra báo cáo.",
        flush=True,
    )
    if mo_trinh_duyet:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        dot = ud.dot
        if dot is not None and dot.p is not None and dot.p.poll() is None:
            print("\nĐang dừng đợt quét, chờ ghi kết quả. Ctrl-C lần nữa để dừng gấp.")
            dung_an_toan(dot)
            while dot.trang_thai not in {"xong", "hong"}:
                try:
                    time.sleep(0.5)
                except KeyboardInterrupt:
                    dung_an_toan(dot)
            if dot.trang_thai == "xong":
                print(f"Báo cáo: runs/scan/{dot.id}/pentest_report.html")
    finally:
        httpd.server_close()
    return 0
