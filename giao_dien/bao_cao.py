"""Báo cáo kiểm thử bảo mật, `pentest_report.html` và `pentest_report.md`, từ một thư mục run.

**Hai chuẩn, một cho nội dung và một cho bố cục.**

1. **Nội dung từng lỗ hổng theo chuẩn YesWeHack**, skill `ywh-write` cùng danh sách `ai-slop.md`
   của `ywh-triage`: mô tả ngắn, request thô dán thẳng vào Burp Repeater, các bước tái hiện đánh số
   với điều kiện tiên quyết, tác động chỉ nêu thứ đã chứng minh, bỏ khắc phục chung chung và bỏ đoạn
   định nghĩa OWASP. Skill ấy viết cho report bug bounty một lỗ hổng, còn đây là báo cáo pentest
   nhiều lỗ hổng gửi người vận hành, nên giữ một phần tóm tắt ngắn ở đầu.
2. **Bố cục tổng của báo cáo Strix**, đọc trên một báo cáo Strix chạy
   trên OWASP Juice Shop: tóm tắt, phạm vi và cách làm, từng
   lỗ hổng, rồi khuyến nghị.

**Bản thứ hai, 18/11/2026.** Bản đầu bị một lượt phản biện context sạch đọc từ góc người dùng và
chấm chưa giao được: 57 trang PDF cho 12 lỗ hổng vì lời kể của agent in hai lần, không lỗ hổng nào
tái hiện được chỉ từ báo cáo, phần tác động và khắc phục là văn mẫu theo lớp không khớp lỗ hổng,
một endpoint ghi sai, và giao diện "bị AI quá" vì bìa gradient, dải ô số và badge bo tròn. Xem phụ
chú thứ ba mục 401 `DECISIONS.md`.

**Ba chỗ cố ý khác Strix**, cả ba ở `docs/DIVERGENCE.md` mục 75:

1. **Tóm tắt do code viết**, đúng `docs/PLAN.md:359`. Strix để model viết bốn mục rồi dán nguyên
   văn, `vendor/strix/strix/report/state.py:654-666`
2. **Không có CVSS.** Mức là hàm thuần của lớp cộng trạng thái đối chứng, `tools/finding.py:85-91`
3. **Bằng chứng đọc từ `evidence.sqlite`** theo id finding trỏ tới, không từ lời kể. Lời kể của
   agent vẫn có, nguyên văn, trong một khối gập

**Chỗ chưa làm được, và vì sao.** Lượt phản biện đề xuất tách mô tả của agent thành ba trường, lỗ
hổng là gì, tìm ra thế nào, tự phản biện. Việc ấy phải sửa tool `submit_finding` trong `tools/`,
tức đổi `code_sha256`, và ma trận E của mục 400 đang dừng ở vân tay `54bae7af`. Nên ở đây chỉ lấy
một hai câu đầu của mô tả, phần còn lại vào khối gập.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from giao_dien.do_phu_kiem import DoPhuKiem, dung_do_phu_kiem
from giao_dien.du_lieu import CapHttp, DuLieuRun, che_ngu_canh, doc_run, la_dict, la_list
from giao_dien.phan_tich import Khoi, PhanTich, dich, phan_tich_agent
from giao_dien.tri_thuc import MUC, NHAN_CO_SO, NHAN_MUC, NHAN_PHAN_QUYET, hang_muc, tri_thuc

# Cấu hình prompt mà công cụ dùng khi người dùng không chọn. Đổi từ `full` sang `full_v20` ngày
# 26/11/2026, người học chốt, mục 405 `DECISIONS.md`. Đổi tiếp sang `full_v21` ngày 29/11/2026, phụ
# chú mục 406, sau 9 lần chạy VAmPI đều 11/11. Nhánh mốc `full` của phép đo giữ nguyên.
CAU_HINH_MAC_DINH = "full_v21"

TEN_HTML = "pentest_report.html"
TEN_MD = "pentest_report.md"

# Mô tả ngắn lấy từ mô tả của agent: tối đa hai câu, tối đa ngần này ký tự. Chuẩn YesWeHack: "1-3
# sentences. What the bug is, factual and specific".
MO_TA_SO_CAU = 2
MO_TA_TOI_DA = 420

# Thân response dài hơn mức này thì cắt khi hiện trong một bước tái hiện. Một response 64 KB của
# trang debugger từng chiếm gần một trang PDF.
THAN_HIEN_TOI_DA = 1200

# Lớp mà `parameter` không phải nguyên nhân. In nó ra làm người đọc tưởng phải lọc đầu vào ấy, như
# một lỗi bật debug từng mang "Tham số: `book_title`".
LOP_KHONG_IN_THAM_SO = frozenset({"MISCONFIGURATION", "INVENTORY"})

# Lớp mà phép chứng minh là đổi danh tính, nên kiểm lại sau khi sửa là "bên kia bị từ chối".
LOP_PHAN_QUYEN = frozenset({"BOLA", "BFLA", "BOPLA"})

AN_KHI_KHO_HONG = (
    "Ẩn vì kho bằng chứng của đợt chạy không đọc được, nên không che được bí mật trong lời kể."
)

NHAN_DUNG: dict[str, str] = {
    "done": "hoàn tất",
    "budget": "hết ngân sách request",
    "max_turns": "chạm trần lượt",
    "refusal": "model từ chối",
    "error": "lỗi hoặc bị dừng giữa chừng",
    "dang_chay": "đang chạy hoặc bị giết",
}

# Khối gập cho câu agent kể quy trình nội bộ của công cụ, luật L4 của `giao_dien/phan_tich.py`. Giữ
# chứ không xoá: nó có giá trị cho người nghiên cứu công cụ, chỉ không có giá trị cho người vá lỗi.
TEN_QUY_TRINH = "Ghi chú quy trình của công cụ, do agent viết"

_TRUY_CAP_KHACH = frozenset({"Không cần đăng nhập", "Không cần tài khoản, dùng token tự ký"})


# ---------------------------------------------------------------------------------------- mô hình


@dataclass(frozen=True)
class Buoc:
    """Một bước tái hiện: một câu hành động và một cặp request, response."""

    so: int
    viec: str
    cap: CapHttp


@dataclass(frozen=True)
class PhatHien:
    stt: int
    id: str
    tieu_de: str
    tieu_de_agent: str
    muc: str
    phan_quyet: str
    lop: str
    endpoint: str
    tham_so: str
    truy_cap: str
    mo_ta: str
    da_chung_minh: str
    dieu_kien: str
    buoc: tuple[Buoc, ...]
    dung_chung_voi: int | None
    kiem_lai: str
    # Phân tích của agent, tách và lọc theo `giao_dien/phan_tich.py`.
    phan_tich: PhanTich
    khac_biet_agent: str
    poc_file: str


@dataclass(frozen=True)
class DongDoPhu:
    endpoint: str
    so_request: int
    danh_tinh: tuple[str, ...]
    ket_cuc: str
    lop_da_bao: tuple[str, ...]


@dataclass
class BaoCao:
    """Toàn bộ nội dung báo cáo, thuần dữ liệu. Mọi số ở đây đọc từ hiện vật của run."""

    run_id: str
    muc_tieu: str
    base_url: str
    la_lab: bool
    spec_tep: str
    spec_servers: tuple[str, ...]
    so_operation_dac_ta: int
    so_operation_da_cham: int
    so_request: int
    so_request_bi_chan: int
    so_request_ngoai_dac_ta: int
    danh_tinh: tuple[str, ...]
    duong_dang_nhap: str
    request_ghi: list[tuple[str, str, int, tuple[str, ...]]]
    # Sổ tác dụng phụ có bằng chứng, `(method, path)` sang `(request_id, lý do phá huỷ)`. Mục 407.
    tac_dung_phu: dict[tuple[str, str], list[tuple[int, str | None]]]
    bat_dau: datetime | None
    ket_thuc: datetime | None
    stop_reason: str
    hoan_tat: bool
    model: str
    cau_hinh: str
    backend: str
    luot: int
    tool_calls: int
    agent_con: int
    so_chuyen_gia: int | None
    co_tool: bool
    kho_hong: bool
    chi_phi_usd: float | None
    tinh_tien: str
    code_sha: str
    prompt_sha: str
    phat_hien: list[PhatHien]
    do_phu: list[DongDoPhu]
    do_phu_kiem: DoPhuKiem = field(default_factory=DoPhuKiem)
    loi_doc: list[str] = field(default_factory=list)

    def dem(self, *, phan_quyet: str | None = None) -> dict[str, int]:
        ra = {m: 0 for m in MUC}
        for p in self.phat_hien:
            if phan_quyet is not None and p.phan_quyet != phan_quyet:
                continue
            if p.muc in ra:
                ra[p.muc] += 1
        return ra

    @property
    def muc_rui_ro(self) -> str:
        """Mức cao nhất trong các finding **đã xác nhận**. Không có thì `""`."""
        xac_nhan = [p.muc for p in self.phat_hien if p.phan_quyet == "phan_quyet"]
        return min(xac_nhan, key=hang_muc) if xac_nhan else ""

    @property
    def so_khong_can_dang_nhap(self) -> int:
        return sum(1 for p in self.phat_hien if p.truy_cap in _TRUY_CAP_KHACH)

    @property
    def so_op_mot_danh_tinh(self) -> int:
        return sum(1 for r in self.do_phu if r.so_request and len(r.danh_tinh) == 1)

    @property
    def so_op_cham_khong_bao(self) -> int:
        return sum(1 for r in self.do_phu if r.ket_cuc == "cham_khong_bao")

    @property
    def lop_khong_ghi_nhan(self) -> list[str]:
        from tools.finding import VULN_CLASSES

        co = {p.lop for p in self.phat_hien}
        return [lop for lop in VULN_CLASSES if lop not in co]

    @property
    def thoi_luong(self) -> str:
        if not self.bat_dau or not self.ket_thuc:
            return "không rõ"
        giay = max(0, int((self.ket_thuc - self.bat_dau).total_seconds()))
        h, du = divmod(giay, 3600)
        m, s = divmod(du, 60)
        return f"{h} giờ {m} phút" if h else f"{m} phút {s} giây"


# ----------------------------------------------------------------------------------- dựng mô hình


def _gio(d: datetime | None) -> str:
    """Giờ UTC có nhãn.

    Bản đầu in giờ máy không nhãn trong khi header `Date` của response là GMT, nên bìa và bằng
    chứng lệch 7 giờ mà không ai nói.
    """
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if d else "không rõ"


def truy_cap(danh_tinh: str) -> str:
    """Quyền tối thiểu đã dùng để chứng minh, đọc từ danh tính của request chứng minh."""
    if danh_tinh in ("", "anonymous"):
        return "Không cần đăng nhập"
    if danh_tinh.startswith("tu_ky:"):
        return "Không cần tài khoản, dùng token tự ký"
    if danh_tinh.startswith("dat:"):
        return "Tài khoản tự đăng ký được"
    if "admin" in danh_tinh.lower():
        return "Tài khoản quản trị"
    return "Tài khoản người dùng"


def _hang_truy_cap(t: str) -> int:
    return 0 if t in _TRUY_CAP_KHACH else (1 if t == "Tài khoản tự đăng ký được" else 2)


def _thuong(s: str) -> str:
    return s[:1].lower() + s[1:]


_HET_CAU = re.compile(r"(?<=[.!?])\s+(?=[A-ZÀ-Ỹ`\"(*])")


def mo_ta_ngan(s: str) -> str:
    """Một hai câu đầu của một đoạn văn do agent viết, gộp khoảng trắng, cắt ở `MO_TA_TOI_DA`.

    Báo cáo đưa **tiêu đề agent đặt** vào đây trước, rồi mới lùi về mô tả. Lý do đo được trên
    `runs/v18-vampi/vampi-full-co_lo_hong/lan-1`: mô tả của agent đôi khi mở bằng một câu dẫn kiểu
    "Chuỗi suy luận. Tín hiệu: ...", tức hai câu đầu không nói lỗ hổng là gì, còn tiêu đề thì luôn
    là một câu cụ thể về lỗ hổng.
    """
    s = " ".join(s.split())
    if not s:
        return ""
    ra = " ".join(_HET_CAU.split(s)[:MO_TA_SO_CAU])
    if ra[-1:] not in ".!?…":
        ra += "."
    if len(ra) > MO_TA_TOI_DA:
        ra = ra[:MO_TA_TOI_DA].rsplit(" ", 1)[0] + " …"
    return dich(ra)


def _endpoint(f: dict[str, object], ban_do: dict[str, tuple[str, str]], cap: CapHttp | None) -> str:
    """Endpoint để hiện. Đường dẫn ngoài đặc tả thì in đường đã gửi thật.

    Bản đầu in theo `operation_key`, nên một lỗ hổng ở `GET /console` hiện thành `GET /`, và lập
    trình viên mở route `/` sẽ không thấy gì để sửa.
    """
    ngoai = str(f.get("duong_dan_ngoai_dac_ta") or "")
    if ngoai:
        return ngoai
    key = str(f.get("operation_key") or "")
    if key in ban_do:
        m, p = ban_do[key]
        return f"{m.upper()} {p}"
    if cap is not None:
        return f"{cap.method} {cap.path}"
    return key or "không rõ"


def _tieu_de(lop: str, endpoint: str, tham_so: str) -> str:
    """Tiêu đề do code đặt, khuôn YesWeHack `<lớp> ở <vị trí> qua <tham số>`, dưới 100 ký tự."""
    t = f"{tri_thuc(lop).ngan} ở {endpoint}"
    if tham_so:
        t += f", tham số {tham_so}"
    return t[:100]


def _kq(c: CapHttp) -> str:
    if c.status is not None:
        return f"HTTP {c.status}"
    return f"không có trả lời, {(c.ket_cuc or 'không rõ lý do').rstrip('.')}"


def _buoc(cap: dict[str, CapHttp | None]) -> tuple[Buoc, ...]:
    """Các bước theo đúng thứ tự gửi, vì với lỗ hổng ghi thì thứ tự là một phần bằng chứng."""
    p, c, h = cap.get("chung_minh"), cap.get("doi_chung"), cap.get("hieu_ung")
    ds: list[tuple[int, str, CapHttp]] = []
    if p is not None:
        ds.append((p.request_id, f"Gửi request với danh tính `{p.danh_tinh}`.", p))
    if c is not None:
        viec = (
            f"Đối chứng: gửi cùng request với danh tính `{c.danh_tinh}`."
            if _cung_request(p, c)
            else f"Đối chứng: gửi `{c.method} {c.path}` với danh tính `{c.danh_tinh}`."
        )
        ds.append((c.request_id, viec, c))
    if h is not None:
        ds.append((h.request_id, "Đọc lại để thấy hiệu ứng của thao tác trên.", h))
    ds.sort(key=lambda x: x[0])
    return tuple(Buoc(i, viec, cp) for i, (_, viec, cp) in enumerate(ds, start=1))


def _cung_request(a: CapHttp | None, b: CapHttp | None) -> bool:
    """Hai request giống nhau trừ danh tính. Chỉ khi đó mới được gọi là "cùng request".

    Bản đầu so method và path, nên một đối chứng khác thân request, như hai payload email khác độ
    dài, hay khác hẳn đường dẫn, vẫn được kể là "cùng request".
    """
    return (
        a is not None
        and b is not None
        and (a.method, a.path, a.req_body) == (b.method, b.path, b.req_body)
    )


def _so_buoc(buoc: tuple[Buoc, ...], cap: CapHttp | None) -> int:
    return next((b.so for b in buoc if cap is not None and b.cap is cap), 0)


def _da_chung_minh(cap: dict[str, CapHttp | None], buoc: tuple[Buoc, ...], co_so: str) -> str:
    """Tác động **đã chứng minh**, rút từ bằng chứng. Không câu nào là văn mẫu theo lớp."""
    p, c, h = cap.get("chung_minh"), cap.get("doi_chung"), cap.get("hieu_ung")
    if p is None:
        return "Không đọc được request chứng minh trong kho bằng chứng."
    ra = f"Danh tính `{p.danh_tinh}` gửi `{p.method} {p.path}` và nhận {_kq(p)}"
    if c is not None and _cung_request(p, c):
        ra += f". Cùng request với danh tính `{c.danh_tinh}` nhận {_kq(c)}"
    elif c is not None:
        ra += (
            f". Request đối chứng `{c.method} {c.path}` với danh tính `{c.danh_tinh}` nhận {_kq(c)}"
        )
    if h is not None:
        ra += f". Request đọc lại ở bước {_so_buoc(buoc, h)} dùng để xác nhận hiệu ứng"
    ra += "."
    if co_so in NHAN_CO_SO:
        ra += f" Căn cứ xác nhận: {_thuong(NHAN_CO_SO[co_so])}."
    return ra


def _dieu_kien(buoc: tuple[Buoc, ...], duong_dang_nhap: str) -> str:
    dt = list(dict.fromkeys(b.cap.danh_tinh for b in buoc))
    if not dt:
        return ""
    ra = (
        "Danh tính dùng trong các bước: "
        + ", ".join(f"`{x}` ({_thuong(truy_cap(x))})" for x in dt)
        + "."
    )
    if duong_dang_nhap and any(
        truy_cap(x) in ("Tài khoản người dùng", "Tài khoản quản trị") for x in dt
    ):
        ra += f" Token của tài khoản lấy qua `{duong_dang_nhap}`."
    if any(x.startswith("tu_ky:") for x in dt):
        ra += " Token tự ký được tạo bằng khoá agent đã dò ra, xem ghi chú của agent."
    return ra


def _kiem_lai(lop: str, cap: dict[str, CapHttp | None], buoc: tuple[Buoc, ...]) -> str:
    """Cách kiểm lại sau khi sửa, cụ thể tới bước và mã trạng thái."""
    p, c, h = cap.get("chung_minh"), cap.get("doi_chung"), cap.get("hieu_ung")
    if p is None:
        return ""
    sp = _so_buoc(buoc, p)
    if p.status is None:
        return f"Lặp lại bước {sp}: máy chủ phải trả lời trong thời gian bình thường."
    if lop in LOP_PHAN_QUYEN and c is not None:
        return (
            f"Lặp lại bước {sp} với danh tính `{p.danh_tinh}`: máy chủ phải từ chối, ví dụ 403 "
            f"hoặc 404. Bước {_so_buoc(buoc, c)} với `{c.danh_tinh}` vẫn phải thành công."
        )
    if h is not None:
        return (
            f"Lặp lại các bước trên: request đọc lại ở bước {_so_buoc(buoc, h)} không được thấy "
            f"thay đổi do bước {sp} gây ra."
        )
    return f"Lặp lại bước {sp}: kết quả phải khác HTTP {p.status} như ghi ở trên."


def _base_url(du: DuLieuRun) -> str:
    """Gốc URL của mục tiêu, lấy từ request **đã gửi thật** đầu tiên, rồi mới tới `servers`."""
    m = re.match(r"^(https?://[^/]+)", du.kho.url_dau_tien())
    if m:
        return m.group(1)
    return du.spec_servers[0] if du.spec_servers else "không rõ"


def dung_bao_cao(du: DuLieuRun) -> BaoCao:
    rows = la_list(du.coverage.get("o"))
    ban_do: dict[str, tuple[str, str]] = {}
    danh_tinh: set[str] = set()
    do_phu: list[DongDoPhu] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        key = str(r.get("operation_key") or "")
        ban_do[key] = (str(r.get("method") or ""), str(r.get("path") or ""))
        dt = tuple(str(x) for x in (r.get("danh_tinh_da_dung") or []))
        danh_tinh.update(dt)
        do_phu.append(
            DongDoPhu(
                endpoint=f"{ban_do[key][0].upper()} {ban_do[key][1]}",
                so_request=int(r.get("so_request") or 0),
                danh_tinh=dt,
                ket_cuc=str(r.get("ket_cuc") or ""),
                lop_da_bao=tuple(str(x) for x in (r.get("lop_da_bao") or [])),
            )
        )

    duong_dang_nhap = du.kho.duong_dang_nhap()
    tam: list[tuple[tuple[int, int, int, str], dict[str, object], dict[str, CapHttp | None]]] = []
    for f in du.findings_chinh:
        cap = du.cap_bang_chung(f)
        p = cap.get("chung_minh")
        khoa = (
            hang_muc(str(f.get("severity") or "")),
            _hang_truy_cap(truy_cap(p.danh_tinh if p is not None else "")),
            0 if f.get("verdict") == "phan_quyet" else 1,
            str(f.get("id") or ""),
        )
        tam.append((khoa, f, cap))
    tam.sort(key=lambda x: x[0])

    phat_hien: list[PhatHien] = []
    da_in: dict[tuple[int, int], int] = {}
    for stt, (_, f, cap) in enumerate(tam, start=1):
        fid = str(f.get("id") or f"F-{stt}")
        ev = la_dict(f.get("evidence"))
        lop = str(f.get("vuln_class") or "")
        p, c = cap.get("chung_minh"), cap.get("doi_chung")
        endpoint = _endpoint(f, ban_do, p)
        tham_so = "" if lop in LOP_KHONG_IN_THAM_SO else str(f.get("parameter") or "")
        buoc = _buoc(cap)
        # Hai finding neo vào cùng một cặp request thì in bằng chứng một lần và trỏ chéo. Bản đầu
        # in y nguyên hai lần.
        khoa_bc = (p.request_id if p else -stt, c.request_id if c else -1)
        dung_chung = da_in.get(khoa_bc)
        if dung_chung is None:
            da_in[khoa_bc] = stt
        tieu_de_agent = " ".join(str(f.get("title") or "").split())
        if du.kho.hong:
            tieu_de_agent = che_ngu_canh(du.che(tieu_de_agent), du.che)
            mo_ta = khac_biet = AN_KHI_KHO_HONG
            phan_tich = PhanTich(phan_tich=(Khoi(AN_KHI_KHO_HONG),))
        else:
            tieu_de_agent = du.che(tieu_de_agent)
            ghi_chu = du.che(str(f.get("description") or ""))
            khac_biet = du.che(str(ev.get("differential") or ""))
            mo_ta = mo_ta_ngan(tieu_de_agent) or mo_ta_ngan(ghi_chu)
            # Số các request in nguyên văn ở bước tái hiện, để luật L1 bỏ câu chỉ nhắc lại chúng.
            id_da_in = {b.cap.request_id for b in buoc}
            phan_tich = phan_tich_agent(ghi_chu, id_da_in)
        phat_hien.append(
            PhatHien(
                stt=stt,
                id=fid,
                tieu_de=_tieu_de(lop, endpoint, tham_so),
                tieu_de_agent=tieu_de_agent,
                muc=str(f.get("severity") or ""),
                phan_quyet=str(f.get("verdict") or ""),
                lop=lop,
                endpoint=endpoint,
                tham_so=tham_so,
                truy_cap=truy_cap(p.danh_tinh if p is not None else ""),
                mo_ta=mo_ta,
                da_chung_minh=_da_chung_minh(cap, buoc, str(f.get("co_so_phan_quyet") or "")),
                dieu_kien=_dieu_kien(buoc, duong_dang_nhap),
                buoc=buoc,
                dung_chung_voi=dung_chung,
                kiem_lai=_kiem_lai(lop, cap, buoc),
                phan_tich=phan_tich,
                khac_biet_agent=khac_biet,
                poc_file=f"poc/{fid}.sh" if (du.thu_muc / "poc" / f"{fid}.sh").exists() else "",
            )
        )

    # Lỗ hổng ở đường dẫn ngoài đặc tả không gắn vào operation nào, xem `dung_do_phu_kiem`.
    lo_hong = [
        (
            None if f.get("duong_dan_ngoai_dac_ta") else str(f.get("operation_key") or ""),
            ph.lop,
            ph.stt,
        )
        for (_, f, _cap), ph in zip(tam, phat_hien, strict=True)
    ]
    do_phu_kiem = dung_do_phu_kiem(
        spec=du.spec,
        requests=du.kho.cac_request(),
        coverage_rows=[r for r in rows if isinstance(r, dict)],
        lo_hong=lo_hong,
        duong_dang_nhap=duong_dang_nhap,
        base_url=_base_url(du),
    )

    gui, chan = du.kho.dem_request()
    u, m = du.usage, du.meta
    ngoai = du.coverage.get("ngoai_dac_ta")
    chi_phi = u.get("cost_usd")
    spec_path = str(m.get("spec_path") or "")
    return BaoCao(
        run_id=du.run_id,
        muc_tieu=f"{du.spec_tieu_de} {du.spec_phien_ban}".strip()
        or str(m.get("app") or "không rõ"),
        base_url=_base_url(du),
        la_lab=du.la_lab,
        spec_tep=Path(spec_path).name if spec_path else "không rõ",
        spec_servers=du.spec_servers,
        # Mẫu số từ `coverage.json` chứ từ file đặc tả trên đĩa, để dựng lại báo cáo cho run cũ
        # sau khi sửa đặc tả không đổi mẫu số của run cũ.
        so_operation_dac_ta=len(rows) or du.spec_so_operation,
        so_operation_da_cham=sum(1 for r in rows if isinstance(r, dict) and r.get("cham")),
        # Số request đã TỚI mục tiêu, từ kho. `usage.requests` đếm cả lần bị chặn,
        # `proxy/store.py:406`, nên chỉ dùng khi không có kho.
        so_request=gui if du.kho.co_du_lieu else int(u.get("requests") or 0),
        so_request_bi_chan=chan,
        # `eval/do_phu.py:148`: một SỐ request không khớp operation nào, không phải danh sách.
        so_request_ngoai_dac_ta=len(ngoai) if isinstance(ngoai, list) else int(ngoai or 0),
        danh_tinh=tuple(sorted(danh_tinh)),
        duong_dang_nhap=duong_dang_nhap,
        request_ghi=du.kho.request_ghi(),
        tac_dung_phu=du.kho.bang_chung_tac_dung_phu(),
        bat_dau=du.bat_dau,
        ket_thuc=du.ket_thuc,
        stop_reason=str(du.run.get("stop_reason") or ""),
        hoan_tat=bool(du.run.get("complete")),
        model=str(m.get("model") or ""),
        cau_hinh=str(m.get("config_name") or ""),
        backend=str(m.get("backend") or ""),
        luot=int(u.get("turns") or 0),
        tool_calls=int(u.get("tool_calls") or 0),
        agent_con=int(u.get("subagents") or 0),
        so_chuyen_gia=int(m["so_chuyen_gia"]) if isinstance(m.get("so_chuyen_gia"), int) else None,
        co_tool=m.get("with_tools") is not False,
        kho_hong=du.kho.hong,
        chi_phi_usd=float(chi_phi) if isinstance(chi_phi, int | float) else None,
        tinh_tien=str(m.get("tinh_tien") or ""),
        code_sha=str(m.get("code_sha256") or "")[:12],
        prompt_sha=str(m.get("prompt_sha256") or "")[:12],
        phat_hien=phat_hien,
        do_phu=do_phu,
        do_phu_kiem=do_phu_kiem,
        loi_doc=list(du.loi_doc),
    )


# ------------------------------------------------------------------------------ câu chữ dùng chung


def nhan_muc_cao_nhat(bc: BaoCao) -> str:
    if bc.muc_rui_ro:
        return NHAN_MUC[bc.muc_rui_ro]
    return "chưa có lỗ hổng nào được xác nhận" if bc.phat_hien else "không ghi nhận lỗ hổng"


def cau_tom_tat(bc: BaoCao) -> list[str]:
    """Hai ba câu mở đầu. Mọi số là một trường của `BaoCao`."""
    xn = sum(bc.dem(phan_quyet="phan_quyet").values())
    ra = []
    if bc.la_lab:
        ra.append(
            f"Mục tiêu {bc.muc_tieu} là một ứng dụng cố tình cài lỗ hổng, chạy trong lab của nhóm."
        )
    ra.append(
        f"Đợt kiểm thử tự động ghi nhận {len(bc.phat_hien)} lỗ hổng, {xn} lỗ hổng đã xác nhận bằng "
        f"bằng chứng đo được. {bc.so_khong_can_dang_nhap} lỗ hổng khai thác được mà không cần một "
        "tài khoản nào."
    )
    if bc.phat_hien:
        ra.append(
            "Mức trong bảng là mức tự động theo lớp lỗ hổng, chưa tính tác động riêng của từng lỗ "
            "hổng. Khi xếp thứ tự sửa, cột truy cập cần có quan trọng ngang cột mức."
        )
    return ra


def phuong_phap(bc: BaoCao) -> tuple[str, ...]:
    """Cách làm, dựng theo cấu hình **thật** của run.

    Đọc ba trường của `run.json`: `so_chuyen_gia` bằng 0 ở `minimal` và `no_coordination`,
    `with_tools` là `False` ở `no_tools`. Bản đầu in cố định nên khai sai cho các ô ấy.
    """
    cau: list[str] = []
    if bc.co_tool:
        cau.append(
            "Agent đọc đặc tả OpenAPI để lập danh sách operation, tham số và cơ chế xác thực, rồi "
            "gửi request qua một proxy ghi lại nguyên văn mọi request và response."
        )
    else:
        cau.append(
            "Đợt này tắt bộ công cụ riêng của agent. Mọi request vẫn đi qua một proxy ghi "
            "nguyên văn."
        )
    if bc.so_chuyen_gia:
        cau.append(
            f"Việc được chia cho các agent chuyên gia theo lớp lỗ hổng, {bc.agent_con} lượt."
        )
    elif bc.so_chuyen_gia == 0:
        cau.append("Một agent duy nhất làm toàn bộ đợt kiểm thử.")
    ra = [
        " ".join(cau),
        "Một lỗ hổng chỉ được ghi nhận khi nó trỏ tới request và response có thật trong kho bằng "
        "chứng. Lỗ hổng phân quyền chỉ được xác nhận khi có request đối chứng đổi đúng danh tính "
        "và code đo được khác biệt. Lỗ hổng không đạt điều kiện ấy để ở mức nghi vấn.",
    ]
    if bc.cau_hinh and bc.cau_hinh != CAU_HINH_MAC_DINH:
        ra.append(
            f"Đợt này chạy cấu hình `{bc.cau_hinh}`, khác cấu hình mặc định "
            f"`{CAU_HINH_MAC_DINH}`, xem "
            f"`prompts/configs/{bc.cau_hinh}.json`."
        )
    return tuple(ra)


CHU_GIAI_MA_TRAN = (
    'Mỗi ô: số mục là có lỗ hổng ở endpoint đó, xem mục ấy. "thử" là có dấu hiệu phép thử mà '
    'không phát hiện. "chưa" là phép thử áp dụng cho endpoint nhưng không thấy dấu hiệu nào. Ô '
    "trống là không áp dụng."
)


def chu_giai_cot(dp: DoPhuKiem) -> str:
    """Nghĩa của từng mã cột, mỗi mã một câu."""
    return "Mã cột: " + " ".join(f"{c} là {_thuong(ten)} ({ma})." for c, ma, ten in dp.cot)


def cau_do_phu(bc: BaoCao) -> list[str]:
    """Đoạn mở mục độ phủ. Nói rõ các ô là dấu hiệu đã gửi, không phải bảo đảm đã kiểm đủ."""
    dp = bc.do_phu_kiem
    ra = [
        f"Agent đã gọi {bc.so_operation_da_cham} trên {bc.so_operation_dac_ta} operation của đặc "
        f"tả, cộng {dp.ngoai_dac_ta_request or bc.so_request_ngoai_dac_ta} request tới đường dẫn "
        "ngoài đặc tả.",
        "Danh mục theo OWASP WSTG 4.2. Bản 4.2 chưa có phép thử riêng cho REST API, nên phép thử "
        "API mà nó chưa có thì ghi mã OWASP API Security Top 10 2023. Các nhóm WSTG viết cho trình "
        "duyệt, như kiểm thử phía client và thuộc tính cookie, nằm ngoài phạm vi kiểm thử một API "
        "qua đặc tả.",
        "Mỗi ô là một dấu hiệu quan sát được từ request đã gửi, đọc từ kho bằng chứng, không phải "
        "lời agent tự khai. Nó cho biết phép thử đã được gửi, không cho biết phép thử đã đủ sâu.",
    ]
    if not dp.co_spec:
        ra.append("Thiếu file đặc tả trên máy dựng báo cáo, nên các cột phép thử không đo được.")
    return ra


def gioi_han(bc: BaoCao) -> list[str]:
    ra = [
        "Đây là kiểm thử tự động. Nó không thay cho một đợt đánh giá thủ công.",
        "Tiêu đề và lớp của từng lỗ hổng do agent chọn. Agent có thể tìm đúng lỗ hổng mà gọi sai "
        "lớp, và mức nghiêm trọng đi theo lớp.",
    ]
    if bc.so_op_mot_danh_tinh:
        ra.append(
            f"{bc.so_op_mot_danh_tinh} operation chỉ được gọi bằng một danh tính, nên ở đó các lỗ "
            "hổng phân quyền cần đối chứng chưa được thử, dù operation được tính là đã gọi."
        )
    if bc.lop_khong_ghi_nhan:
        ra.append(
            "Không ghi nhận lỗ hổng thuộc các lớp "
            + ", ".join(tri_thuc(x).ngan for x in bc.lop_khong_ghi_nhan)
            + ". Không ghi nhận không có nghĩa đã loại trừ."
        )
    return ra


# Câu này phải khớp đúng luật ở `tools/finding.py:689-693`: mức gốc theo lớp, và **chỉ** mức gốc
# cao hoặc nghiêm trọng mới hạ một bậc khi thiếu đối chứng.
THANG_MUC = (
    "Mức nghiêm trọng được gán theo luật cố định, không phải do model tự phán: mỗi lớp lỗ hổng có "
    "một mức gốc theo bảng dưới, và lỗ hổng có mức gốc cao hoặc nghiêm trọng mà không kèm request "
    "đối chứng thì hạ một bậc. Đây không phải điểm CVSS. Lớp lỗ hổng do agent chọn, nên một lỗ "
    "hổng bị gán sai lớp mang theo mức của lớp sai."
)


def muc_goc() -> list[tuple[str, str]]:
    """`[(lớp, mức gốc)]` đọc từ `tools.finding.SEVERITY_BASE`, xếp nghiêm trọng trước."""
    from tools.finding import SEVERITY_BASE

    return sorted(SEVERITY_BASE.items(), key=lambda kv: (hang_muc(kv[1]), kv[0]))


def _cau_chi_phi(bc: BaoCao) -> str:
    if bc.backend == "scripted":
        return "0, backend scripted phát lại kịch bản viết sẵn và không gọi model nào"
    if bc.chi_phi_usd is None:
        return "không rõ"
    if bc.tinh_tien == "subscription":
        return f"{bc.chi_phi_usd:.2f} usd, quy đổi theo đơn giá API, không phải tiền đã trả"
    return f"{bc.chi_phi_usd:.2f} usd"


def _cau_dung(bc: BaoCao) -> str:
    return NHAN_DUNG.get(bc.stop_reason, bc.stop_reason or "không rõ")


def _lop_co_mat(bc: BaoCao) -> list[str]:
    tot: dict[str, int] = {}
    for p in bc.phat_hien:
        tot[p.lop] = min(tot.get(p.lop, 99), hang_muc(p.muc))
    return sorted(tot, key=lambda lop: (tot[lop], lop))


def _request_tho(c: CapHttp) -> str:
    dong = [c.dong_request, *(f"{k}: {v}" for k, v in c.req_headers)]
    if c.req_body:
        dong += ["", c.req_body]
    return "\n".join(dong)


def _response_tho(c: CapHttp) -> str:
    if c.status is None:
        return f"(không có response: {c.ket_cuc or 'không rõ lý do'})"
    dong = [f"HTTP/1.1 {c.status}", *(f"{k}: {v}" for k, v in c.resp_headers)]
    than = c.resp_body
    if len(than) > THAN_HIEN_TOI_DA:
        than = than[:THAN_HIEN_TOI_DA] + "\n… (cắt, bản đầy đủ trong kho bằng chứng)"
    if than:
        dong += ["", than]
    return "\n".join(dong)


# ------------------------------------------------------------------------------------- Markdown


def _fence(s: str, ngon: str = "") -> str:
    from tools.report_safety import safe_fence

    rao = safe_fence(s)
    return f"{rao}{ngon}\n{s}\n{rao}"


def _o_md(s: str) -> str:
    """Giá trị cho một ô bảng Markdown: `|` phải thoát, nếu không nó tách thành một cột mới."""
    return s.replace("|", "\\|")


def _md_phat_hien(p: PhatHien) -> list[str]:
    t = tri_thuc(p.lop)
    phan_loai = ", ".join(x for x in (t.owasp, *t.cwe) if x) or "không có"
    d = [f"### 4.{p.stt}. {p.tieu_de}", "", "| | |", "|---|---|"]
    d += [
        f"| Mức | {NHAN_MUC.get(p.muc, p.muc)}, theo lớp {t.ngan} |",
        f"| Trạng thái | {NHAN_PHAN_QUYET.get(p.phan_quyet, p.phan_quyet)} |",
        f"| Endpoint | `{p.endpoint}` |",
    ]
    if p.tham_so:
        d.append(f"| Tham số | `{p.tham_so}` |")
    d += [f"| Truy cập cần có | {p.truy_cap} |", f"| Phân loại | {phan_loai} |", ""]
    if p.mo_ta:
        d += [f"**Mô tả.** {p.mo_ta}", ""]
    d += [f"**Đã chứng minh.** {p.da_chung_minh}", ""]
    pt = p.phan_tich
    for ten, khoi in (
        ("Phân tích kỹ thuật", pt.phan_tich),
        ("Các giả thuyết đã loại trừ", pt.gia_thuyet),
    ):
        if khoi:
            d += [f"**{ten}**, do agent viết.", ""]
            for k in khoi:
                d += [k.dan, ""] if k.dan else []
                d += [f"{n}. {x}" for n, x in enumerate(k.muc, 1)] + ([""] if k.muc else [])
    for ten, cau in (
        ("Tác động suy luận, chưa đo trong đợt chạy này", pt.suy_luan),
        ("Điều làm đổi mức nghiêm trọng", pt.doi_muc),
    ):
        if cau:
            d += [f"**{ten}**, do agent viết.", ""]
            d += [x for c in cau for x in (c, "")]
    d += ["**Tái hiện.**", ""]
    if p.dung_chung_voi is not None:
        d += [f"Các bước giống mục 4.{p.dung_chung_voi}.", ""]
    else:
        if p.dieu_kien:
            d += [p.dieu_kien, ""]
        for b in p.buoc:
            d += [f"{b.so}. {b.viec} Kết quả: {_kq(b.cap)}.", ""]
            d += [_fence(_request_tho(b.cap), "http"), "", _fence(_response_tho(b.cap), "http"), ""]
    if p.poc_file:
        d += [f"Script tái hiện: `{p.poc_file}` trong thư mục đợt chạy.", ""]
    if p.kiem_lai:
        d += [f"**Kiểm lại sau khi sửa.** {p.kiem_lai}", ""]
    if p.khac_biet_agent:
        d += ["<details><summary>Diễn biến kiểm thử, do agent kể, nguyên văn</summary>", ""]
        d += [p.khac_biet_agent, "", "</details>", ""]
    if pt.quy_trinh:
        d += [f"<details><summary>{TEN_QUY_TRINH}</summary>", ""]
        d += [x for c in pt.quy_trinh for x in (c, "")] + ["</details>", ""]
    return d


def _so_muc(stt: tuple[int, ...]) -> str:
    return ", ".join(f"4.{x}" for x in stt)


def _md_do_phu(bc: BaoCao) -> list[str]:
    dp = bc.do_phu_kiem
    d = [
        "## 5. Độ phủ kiểm thử",
        "",
        " ".join(cau_do_phu(bc)),
        "",
        "### 5.1. Danh mục phép thử",
        "",
        "| Mã | Phép thử | Áp dụng | Đã thử | Kết quả |",
        "|---|---|---|---|---|",
    ]
    d += [f"| {r.ma} | {r.ten} | {r.ap_dung} | {r.da_thu} | {r.ket_qua} |" for r in dp.phep_thu]
    d += [
        "",
        "### 5.2. Ma trận endpoint và phép thử",
        "",
        CHU_GIAI_MA_TRAN,
        "",
        "| Endpoint | Request | Tham số | " + " | ".join(c for c, _, _ in dp.cot) + " | Lỗ hổng |",
        "|---|---|---|" + "---|" * len(dp.cot) + "---|",
    ]
    for e in dp.endpoint:
        xt = ", cần xác thực" if e.can_xac_thuc else ""
        o = " | ".join(gt for _, gt in e.o)
        d.append(
            f"| `{e.endpoint}`{xt} | {e.so_request} | {e.tham_so} | {o} | "
            f"{_so_muc(e.lo_hong) or 'không'} |"
        )
    d += ["", chu_giai_cot(dp), ""]
    return d


def in_md(bc: BaoCao) -> str:
    d: list[str] = ["# Báo cáo kiểm thử bảo mật API", "", "| | |", "|---|---|"]
    d += [
        f"| Mục tiêu | {_o_md(bc.muc_tieu)}, `{bc.base_url}` |",
        f"| Thời gian | {_gio(bc.bat_dau)} tới {_gio(bc.ket_thuc)}, {bc.thoi_luong} |",
        f"| Mức cao nhất đã xác nhận | {nhan_muc_cao_nhat(bc)} |",
        "| Thực hiện | api-agent, kiểm thử tự động |",
        f"| Mã đợt chạy | `{bc.run_id}` |",
        "",
    ]
    if not bc.hoan_tat:
        d += [
            f"> Đợt chạy kết thúc sớm, {_cau_dung(bc)}. Dưới đây là phần đã tìm ra trước lúc dừng.",
            "",
        ]
    if bc.kho_hong:
        d += [f"> Kho bằng chứng hỏng. {AN_KHI_KHO_HONG}", ""]

    d += ["## 1. Tóm tắt", "", " ".join(cau_tom_tat(bc)), ""]
    if bc.phat_hien:
        d += ["| # | Mức | Lỗ hổng | Truy cập cần có | Trạng thái |", "|---|---|---|---|---|"]
        d += [
            f"| {p.stt} | {NHAN_MUC.get(p.muc, p.muc)} | {_o_md(p.tieu_de)} | {p.truy_cap} | "
            f"{NHAN_PHAN_QUYET.get(p.phan_quyet, p.phan_quyet)} |"
            for p in bc.phat_hien
        ]
        d.append("")

    d += ["## 2. Dữ liệu đợt kiểm đã ghi vào hệ thống", ""]
    if bc.tac_dung_phu:
        d += [
            "Các request dưới đây có thể đã đổi dữ liệu của mục tiêu. Công cụ không tự dọn. "
            "Nên dọn dữ liệu thử nghiệm trước khi dùng lại môi trường, đối chiếu từng request "
            "bằng số thứ tự bằng chứng.",
            "",
            "| Request | Số lần | Bằng chứng | Ghi chú |",
            "|---|---|---|---|",
            *[
                f"| `{m} {p}` | {len(ds)} | {_ds_bang_chung(ds)} | {_ghi_chu_pha_huy(ds)} |"
                for (m, p), ds in bc.tac_dung_phu.items()
            ],
            "",
            "Danh sách gồm mọi request ghi được mục tiêu nhận, cộng các request rơi vào rào chắn "
            "phá huỷ kể cả `GET`. Danh sách đầy đủ ở `tac_dung_phu.json`.",
            "",
        ]
    else:
        d += ["Không có request ghi nào được mục tiêu chấp nhận.", ""]

    d += ["## 3. Phạm vi và cách làm", "", "| | |", "|---|---|"]
    d += [
        f"| Đặc tả | `{bc.spec_tep}`, {bc.so_operation_dac_ta} operation |",
        f"| Operation đã gọi | {bc.so_operation_da_cham} trên {bc.so_operation_dac_ta} |",
        f"| Request tới mục tiêu | {bc.so_request}, bị proxy chặn {bc.so_request_bi_chan} |",
        f"| Danh tính | {', '.join(f'`{x}`' for x in bc.danh_tinh) or 'không rõ'} |",
        "",
    ]
    d += [x + "\n" for x in phuong_phap(bc)]
    d += ["Giới hạn:", "", *[f"- {x}" for x in gioi_han(bc)], ""]

    d += ["## 4. Chi tiết từng lỗ hổng", ""]
    if not bc.phat_hien:
        d += ["Không ghi nhận lỗ hổng nào.", ""]
    for p in bc.phat_hien:
        d += _md_phat_hien(p)

    d += _md_do_phu(bc)

    lop = _lop_co_mat(bc)
    if lop:
        d += [
            "## Phụ lục A. Hướng dẫn khắc phục theo lớp",
            "",
            "Hướng dẫn chung cho từng lớp có mặt trong báo cáo, theo OWASP API Security Top 10 "
            "2023. Cách xác nhận một bản sửa nằm ở mục kiểm lại của từng lỗ hổng.",
            "",
        ]
        for x in lop:
            t = tri_thuc(x)
            muc = ", ".join(f"4.{p.stt}" for p in bc.phat_hien if p.lop == x)
            d += [
                f"**{t.ten}**, mục {muc}. {t.owasp_url}",
                "",
                *[f"- {k}" for k in t.khac_phuc],
                "",
            ]

    d += [
        "## Phụ lục B. Thang mức nghiêm trọng",
        "",
        THANG_MUC,
        "",
        "| Lớp | Mức gốc |",
        "|---|---|",
    ]
    d += [f"| {tri_thuc(x).ten} | {NHAN_MUC.get(m, m)} |" for x, m in muc_goc()] + [""]

    d += ["## Phụ lục C. Thông tin đợt chạy", "", "| | |", "|---|---|"]
    d += [
        f"| Kết thúc | {_cau_dung(bc)} |",
        f"| Model | `{bc.model}`, cấu hình `{bc.cau_hinh}`, backend `{bc.backend}` |",
        f"| Lượt, lời gọi tool | {bc.luot}, {bc.tool_calls} |",
        f"| Chi phí | {_cau_chi_phi(bc)} |",
        f"| Vân tay code, prompt | `{bc.code_sha}`, `{bc.prompt_sha}` |",
        "",
        "Giá trị bí mật trong báo cáo được thay bằng `[REDACTED-n]`, cùng số là cùng giá trị. Giá "
        "trị thật nằm trong `evidence.sqlite` của thư mục đợt chạy, ví dụ thân của request số 15:",
        "",
        _fence('sqlite3 evidence.sqlite "SELECT body FROM requests WHERE id = 15"', "bash"),
        "",
    ]
    if bc.loi_doc:
        d += ["Ghi chú khi dựng báo cáo: " + ". ".join(bc.loi_doc) + ".", ""]
    return "\n".join(d)


# ----------------------------------------------------------------------------------------- HTML


def _e(s: object) -> str:
    return html.escape(str(s), quote=True)


def _md_dong(s: str) -> str:
    """Markdown trong một dòng: `mã` và **đậm**.

    Thoát HTML **trước**, rồi mới thay cú pháp, nên một chuỗi do mục tiêu kiểm soát, ví dụ thân
    response mà agent trích vào lời kể, không chèn được thẻ nào vào trang.
    """
    x = _e(s)
    x = re.sub(r"`([^`]+)`", r"<code>\1</code>", x)
    x = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", x)
    return x.replace("\n", "<br>")


def _md_nho(s: str) -> str:
    """Văn nhiều đoạn do agent viết. Mỗi đoạn một `<p>`, trong đoạn dùng `_md_dong`."""
    return "".join(f"<p>{_md_dong(d)}</p>" for d in re.split(r"\n\s*\n", s.strip()) if d.strip())


def _muc_html(muc: str) -> str:
    return f'<span class="sev sev-{_e(muc)}">{_e(NHAN_MUC.get(muc, muc or "không rõ"))}</span>'


# CSS ở file riêng và được **nhúng**: báo cáo là một file tự chứa, gửi đi một mình vẫn hiện đúng.
_CSS = (Path(__file__).with_name("bao_cao.css")).read_text(encoding="utf-8")


def _html_phat_hien(p: PhatHien) -> list[str]:
    t = tri_thuc(p.lop)
    phan_loai = (
        f'<a href="{_e(t.owasp_url)}">{_e(t.owasp)}</a>' + "".join(f", {_e(c)}" for c in t.cwe)
        if t.owasp
        else "không có"
    )
    h = [
        f'<section class="lo-hong" id="{_e(p.id)}">',
        f"<h3>4.{p.stt}. {_e(p.tieu_de)}</h3>",
        '<table class="thong-tin">',
        f"<tr><th>Mức</th><td>{_muc_html(p.muc)}, theo lớp {_e(t.ngan)}</td></tr>",
        "<tr><th>Trạng thái</th>"
        f"<td>{_e(NHAN_PHAN_QUYET.get(p.phan_quyet, p.phan_quyet))}</td></tr>",
        f"<tr><th>Endpoint</th><td><code>{_e(p.endpoint)}</code></td></tr>",
    ]
    if p.tham_so:
        h.append(f"<tr><th>Tham số</th><td><code>{_e(p.tham_so)}</code></td></tr>")
    h += [
        f"<tr><th>Truy cập cần có</th><td>{_e(p.truy_cap)}</td></tr>",
        f"<tr><th>Phân loại</th><td>{phan_loai}</td></tr></table>",
    ]
    if p.mo_ta:
        h.append(
            f'<p><strong>Mô tả.</strong> <span class="van-agent">{_md_dong(p.mo_ta)}</span></p>'
        )
    h.append(f"<p><strong>Đã chứng minh.</strong> {_md_dong(p.da_chung_minh)}</p>")
    pt = p.phan_tich
    for ten, khoi in (
        ("Phân tích kỹ thuật", pt.phan_tich),
        ("Các giả thuyết đã loại trừ", pt.gia_thuyet),
    ):
        if khoi:
            h.append(f'<h4>{ten} <span class="phu">do agent viết</span></h4>')
            for k in khoi:
                if k.dan:
                    h.append(f'<p class="van-agent">{_md_dong(k.dan)}</p>')
                if k.muc:
                    h.append('<ol class="van-agent">')
                    h += [f"<li>{_md_dong(x)}</li>" for x in k.muc]
                    h.append("</ol>")
    for ten, cau in (
        ("Tác động suy luận, chưa đo trong đợt chạy này", pt.suy_luan),
        ("Điều làm đổi mức nghiêm trọng", pt.doi_muc),
    ):
        if cau:
            h.append(f'<h4>{ten} <span class="phu">do agent viết</span></h4>')
            h += [f'<p class="van-agent">{_md_dong(x)}</p>' for x in cau]
    h.append("<h4>Tái hiện</h4>")
    if p.dung_chung_voi is not None:
        h.append(f"<p>Các bước giống mục 4.{p.dung_chung_voi}.</p>")
    else:
        if p.dieu_kien:
            h.append(f"<p>{_md_dong(p.dieu_kien)}</p>")
        h.append('<ol class="buoc">')
        for b in p.buoc:
            h.append(
                f"<li><p>{_md_dong(b.viec)} Kết quả: {_e(_kq(b.cap))}.</p>"
                f"<pre>{_e(_request_tho(b.cap))}</pre><pre>{_e(_response_tho(b.cap))}</pre></li>"
            )
        h.append("</ol>")
    if p.poc_file:
        h.append(
            f'<p class="phu">Script tái hiện: <code>{_e(p.poc_file)}</code> trong thư mục '
            "đợt chạy.</p>"
        )
    if p.kiem_lai:
        h.append(f"<p><strong>Kiểm lại sau khi sửa.</strong> {_md_dong(p.kiem_lai)}</p>")
    if p.khac_biet_agent:
        h += [
            "<details><summary>Diễn biến kiểm thử, do agent kể, nguyên văn</summary>",
            f'<div class="van-agent">{_md_nho(p.khac_biet_agent)}</div></details>',
        ]
    if pt.quy_trinh:
        h.append(f"<details><summary>{TEN_QUY_TRINH}</summary>")
        h += [f'<p class="van-agent">{_md_dong(x)}</p>' for x in pt.quy_trinh]
        h.append("</details>")
    h.append("</section>")
    return h


def _html_so_muc(bc: BaoCao, stt: tuple[int, ...]) -> str:
    if not stt:
        return "không"
    return ", ".join(f'<a href="#{_e(bc.phat_hien[x - 1].id)}">4.{x}</a>' for x in stt)


def _html_do_phu(bc: BaoCao) -> list[str]:
    dp = bc.do_phu_kiem
    h = [
        "<h2>5. Độ phủ kiểm thử</h2>",
        f"<p>{_e(' '.join(cau_do_phu(bc)))}</p>",
        "<h3>5.1. Danh mục phép thử</h3>",
        "<table><tr><th>Mã</th><th>Phép thử</th><th>Áp dụng</th><th>Đã thử</th>"
        "<th>Kết quả</th></tr>",
    ]
    for r in dp.phep_thu:
        kq = _e(r.ket_qua)
        if r.lo_hong:
            kq = "Phát hiện, mục " + _html_so_muc(bc, r.lo_hong)
        h.append(
            f'<tr><td class="nw">{_e(r.ma)}</td><td>{_e(r.ten)}</td><td>{_e(r.ap_dung)}</td>'
            f"<td>{_e(r.da_thu)}</td><td>{kq}</td></tr>"
        )
    h += [
        "</table>",
        "<h3>5.2. Ma trận endpoint và phép thử</h3>",
        f'<p class="phu">{_e(CHU_GIAI_MA_TRAN)}</p>',
        '<table class="ma-tran"><tr><th>Endpoint</th><th>Request</th><th>Tham số</th>'
        + "".join(f'<th title="{_e(ma)}, {_e(ten)}">{_e(c)}</th>' for c, ma, ten in dp.cot)
        + "<th>Lỗ hổng</th></tr>",
    ]
    for e in dp.endpoint:
        xt = '<br><span class="phu">cần xác thực</span>' if e.can_xac_thuc else ""
        o = ""
        for _, gt in e.o:
            lop_o = "o-lo" if gt[:1].isdigit() else ("o-chua" if gt == "chưa" else "")
            o += f'<td class="o {lop_o}">{_e(gt)}</td>'
        h.append(
            f"<tr><td><code>{_e(e.endpoint)}</code>{xt}</td><td>{e.so_request}</td>"
            f"<td>{_e(e.tham_so)}</td>{o}<td>{_html_so_muc(bc, e.lo_hong)}</td></tr>"
        )
    h += [
        "</table>",
        f'<p class="phu">{_e(chu_giai_cot(dp))}</p>',
    ]
    return h


def in_html(bc: BaoCao) -> str:
    h: list[str] = [
        '<!doctype html><html lang="vi"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Báo cáo kiểm thử API, {_e(bc.muc_tieu)}</title><style>{_CSS}</style></head><body>",
        '<main class="trang">',
        "<header><h1>Báo cáo kiểm thử bảo mật API</h1>",
        '<table class="thong-tin">',
        f"<tr><th>Mục tiêu</th><td>{_e(bc.muc_tieu)}, <code>{_e(bc.base_url)}</code></td></tr>",
        f"<tr><th>Thời gian</th><td>{_e(_gio(bc.bat_dau))} tới {_e(_gio(bc.ket_thuc))}, "
        f"{_e(bc.thoi_luong)}</td></tr>",
        f"<tr><th>Mức cao nhất đã xác nhận</th><td>{_e(nhan_muc_cao_nhat(bc))}</td></tr>",
        "<tr><th>Thực hiện</th><td>api-agent, kiểm thử tự động</td></tr>",
        f"<tr><th>Mã đợt chạy</th><td><code>{_e(bc.run_id)}</code></td></tr></table></header>",
    ]
    if not bc.hoan_tat:
        h.append(
            f'<p class="luu-y">Đợt chạy kết thúc sớm, {_e(_cau_dung(bc))}. Dưới đây là phần đã tìm '
            "ra trước lúc dừng.</p>"
        )
    if bc.kho_hong:
        h.append(f'<p class="luu-y">Kho bằng chứng hỏng. {_e(AN_KHI_KHO_HONG)}</p>')

    h += ["<h2>1. Tóm tắt</h2>", f"<p>{_e(' '.join(cau_tom_tat(bc)))}</p>"]
    if bc.phat_hien:
        h.append(
            "<table><tr><th>#</th><th>Mức</th><th>Lỗ hổng</th><th>Truy cập cần có</th>"
            "<th>Trạng thái</th></tr>"
        )
        h += [
            f'<tr><td>{p.stt}</td><td>{_muc_html(p.muc)}</td><td><a href="#{_e(p.id)}">'
            f"{_e(p.tieu_de)}</a></td><td>{_e(p.truy_cap)}</td>"
            f'<td class="nw">{_e(NHAN_PHAN_QUYET.get(p.phan_quyet, p.phan_quyet))}</td></tr>'
            for p in bc.phat_hien
        ]
        h.append("</table>")

    h.append("<h2>2. Dữ liệu đợt kiểm đã ghi vào hệ thống</h2>")
    if bc.tac_dung_phu:
        h += [
            "<p>Các request dưới đây có thể đã đổi dữ liệu của mục tiêu. Công cụ không tự dọn. Nên "
            "dọn dữ liệu thử nghiệm trước khi dùng lại môi trường, đối chiếu từng request bằng số "
            "thứ tự bằng chứng.</p>",
            "<table><tr><th>Request</th><th>Số lần</th><th>Bằng chứng</th><th>Ghi chú</th></tr>",
            *[
                f"<tr><td><code>{_e(m)} {_e(p)}</code></td><td>{len(ds)}</td>"
                f"<td>{_e(_ds_bang_chung(ds))}</td><td>{_e(_ghi_chu_pha_huy(ds))}</td></tr>"
                for (m, p), ds in bc.tac_dung_phu.items()
            ],
            "</table>",
            '<p class="phu">Gồm mọi request ghi được mục tiêu nhận, cộng các request rơi vào rào '
            "chắn phá huỷ kể cả <code>GET</code>. Danh sách đầy đủ ở "
            "<code>tac_dung_phu.json</code>.</p>",
        ]
    else:
        h.append("<p>Không có request ghi nào được mục tiêu chấp nhận.</p>")

    h += [
        "<h2>3. Phạm vi và cách làm</h2>",
        '<table class="thong-tin">',
        f"<tr><th>Đặc tả</th><td><code>{_e(bc.spec_tep)}</code>, {bc.so_operation_dac_ta} "
        "operation</td></tr>",
        f"<tr><th>Operation đã gọi</th><td>{bc.so_operation_da_cham} trên "
        f"{bc.so_operation_dac_ta}</td></tr>",
        f"<tr><th>Request tới mục tiêu</th><td>{bc.so_request}, bị proxy chặn "
        f"{bc.so_request_bi_chan}</td></tr>",
        f"<tr><th>Danh tính</th><td>{_e(', '.join(bc.danh_tinh) or 'không rõ')}</td></tr>",
        "</table>",
        *[f"<p>{_md_dong(x)}</p>" for x in phuong_phap(bc)],
        "<p>Giới hạn:</p><ul>",
        *[f"<li>{_md_dong(x)}</li>" for x in gioi_han(bc)],
        "</ul>",
        "<h2>4. Chi tiết từng lỗ hổng</h2>",
    ]
    if not bc.phat_hien:
        h.append("<p>Không ghi nhận lỗ hổng nào.</p>")
    for p in bc.phat_hien:
        h += _html_phat_hien(p)

    h += _html_do_phu(bc)

    lop = _lop_co_mat(bc)
    if lop:
        h += [
            "<h2>Phụ lục A. Hướng dẫn khắc phục theo lớp</h2>",
            "<p>Hướng dẫn chung cho từng lớp có mặt trong báo cáo, theo OWASP API Security Top 10 "
            "2023. Cách xác nhận một bản sửa nằm ở mục kiểm lại của từng lỗ hổng.</p>",
        ]
        for x in lop:
            t = tri_thuc(x)
            muc = ", ".join(
                f'<a href="#{_e(p.id)}">4.{p.stt}</a>' for p in bc.phat_hien if p.lop == x
            )
            h.append(
                f'<h3>{_e(t.ten)}</h3><p class="phu">Mục {muc}. '
                f'<a href="{_e(t.owasp_url)}">{_e(t.owasp)}</a></p><ul>'
            )
            h += [f"<li>{_md_dong(k)}</li>" for k in t.khac_phuc]
            h.append("</ul>")

    h += [
        "<h2>Phụ lục B. Thang mức nghiêm trọng</h2>",
        f"<p>{_e(THANG_MUC)}</p>",
        "<table><tr><th>Lớp</th><th>Mức gốc</th></tr>",
        *[f"<tr><td>{_e(tri_thuc(x).ten)}</td><td>{_muc_html(m)}</td></tr>" for x, m in muc_goc()],
        "</table>",
        "<h2>Phụ lục C. Thông tin đợt chạy</h2>",
        '<table class="thong-tin">',
        f"<tr><th>Kết thúc</th><td>{_e(_cau_dung(bc))}</td></tr>",
        f"<tr><th>Model</th><td><code>{_e(bc.model)}</code>, cấu hình <code>{_e(bc.cau_hinh)}"
        f"</code>, backend <code>{_e(bc.backend)}</code></td></tr>",
        f"<tr><th>Lượt, lời gọi tool</th><td>{bc.luot}, {bc.tool_calls}</td></tr>",
        f"<tr><th>Chi phí</th><td>{_e(_cau_chi_phi(bc))}</td></tr>",
        f"<tr><th>Vân tay code, prompt</th><td><code>{_e(bc.code_sha)}</code>, "
        f"<code>{_e(bc.prompt_sha)}</code></td></tr></table>",
        "<p>Giá trị bí mật trong báo cáo được thay bằng <code>[REDACTED-n]</code>, cùng số là cùng "
        "giá trị. Giá trị thật nằm trong <code>evidence.sqlite</code> của thư mục đợt chạy, ví dụ "
        "thân của request số 15:</p>",
        '<pre>sqlite3 evidence.sqlite "SELECT body FROM requests WHERE id = 15"</pre>',
    ]
    if bc.loi_doc:
        h.append(f'<p class="phu">Ghi chú khi dựng báo cáo: {_e(". ".join(bc.loi_doc))}.</p>')
    h += [
        '<p class="phu cuoi">Báo cáo do api-agent dựng từ hiện vật của đợt chạy. Số liệu, tiêu đề, '
        "các bước tái hiện và mục đã chứng minh do code viết. Mô tả và ghi chú của từng lỗ hổng do "
        "agent viết.</p>",
        "</main></body></html>",
    ]
    return "\n".join(h)


# ----------------------------------------------------------------------------------------- ghi


def ghi_bao_cao(thu_muc: str | Path, *, goc_repo: Path | None = None) -> tuple[Path, Path, BaoCao]:
    """Dựng và ghi `pentest_report.html` cùng `pentest_report.md` vào chính thư mục run."""
    from tools.report_safety import atomic_write_text

    du = doc_run(thu_muc, goc_repo=goc_repo)
    try:
        bc = dung_bao_cao(du)
    finally:
        du.kho.dong()
    d = Path(thu_muc)
    p_html, p_md = d / TEN_HTML, d / TEN_MD
    atomic_write_text(p_html, in_html(bc))
    atomic_write_text(p_md, in_md(bc))
    return p_html, p_md, bc


def _ds_bang_chung(ds: list[tuple[int, str | None]], toi_da: int = 12) -> str:
    """Số thứ tự request trong kho, ví dụ `#12, #15`. Dài quá thì cắt và nói còn bao nhiêu."""
    so = [f"#{r}" for r, _ in ds]
    if len(so) <= toi_da:
        return ", ".join(so)
    return ", ".join(so[:toi_da]) + f" và {len(so) - toi_da} request khác"


def _ghi_chu_pha_huy(ds: list[tuple[int, str | None]]) -> str:
    ly_do = sorted({ld for _, ld in ds if ld})
    return f"Thao tác phá huỷ: {', '.join(ly_do)}" if ly_do else ""
