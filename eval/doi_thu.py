"""Chấm công cụ đối chứng, Schemathesis và OWASP ZAP, trên cùng đáp án với agent.

Mục 407 `DECISIONS.md`, điều 4: bảng ánh xạ từ loại cảnh báo của từng công cụ sang lớp lỗ hổng
**viết xong và commit trước khi chạy công cụ đó lần đầu**. Hai bảng `SCHEMATHESIS` và `ZAP` dưới đây
là bảng đó. Phần đọc file báo cáo của từng công cụ viết sau, vì nó chỉ đổi định dạng chứ không đổi
điểm.

**Khoá so khớp.** Một cảnh báo trúng một dòng đáp án khi lớp nó được ánh xạ sang thuộc
`vuln_class` cộng `vuln_class_accept` của dòng đó, và operation của nó, suy ra từ method cộng path
bằng `tools.spec.Spec.match_request`, thuộc `operation_key` cộng `operation_accept`. Không xét
`parameter`, vì cả hai công cụ không nói tham số nào là gốc. Đây là mức `chinh` của bộ chấm agent,
`eval.cham.khoa_chinh`, nên khi so phải so với mức chính của agent chứ không với mức chặt.

**Hai mức ánh xạ.** `chat` chỉ nhận loại cảnh báo mà bản thân nó đã nói đúng lớp lỗ hổng. `rong`
nhận thêm những loại chỉ là dấu hiệu, ví dụ mọi lỗi 5xx đều tính là có thể injection. Báo cả hai.
Mức rộng là cận trên rộng rãi cho công cụ đối chứng, để chương 4 không bị nói là chấm ép đối thủ.

**Đọc tay sau khi chấm.** Mỗi dòng trúng phải đọc lại cảnh báo gốc và ghi có thật sự chứng minh lỗ
hổng của dòng đó hay không. Máy chỉ ghép khoá, giống bộ chấm agent.

Đã tra Strix: `vendor/strix/docs/tools/sandbox.mdx:35` chỉ liệt ZAP là một công cụ có sẵn trong
sandbox, Strix không có phép so với công cụ ngoài nào. Lệnh tra:
`grep -rli "schemathesis\\|zaproxy\\|owasp zap" vendor/strix`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tools.ground_truth import Entry, GroundTruth
from tools.spec import Spec

MUC = ("chat", "rong")

# Schemathesis 4.34.4, tên check lấy từ `schemathesis run --help`.
# Giá trị: (lớp ở mức chặt, lớp thêm ở mức rộng). Tập rỗng nghĩa là cảnh báo không thuộc lớp bảo mật
# nào của đáp án, vẫn đếm vào tổng số cảnh báo để báo độ ồn.
SCHEMATHESIS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    # Endpoint khai bảo mật mà nhận request không token hoặc token sai
    "ignored_auth": (frozenset({"BROKEN_AUTH"}), frozenset({"BFLA"})),
    # Một danh tính đọc được đối tượng do danh tính khác tạo
    "object_level_authorization": (frozenset({"BOLA"}), frozenset()),
    # Lỗi 5xx. Chặt chỉ khi thân response lộ debugger Werkzeug, xem `_LA_DEBUGGER`.
    # Rộng thì mọi 5xx đều tính là có thể injection
    "not_a_server_error": (frozenset(), frozenset({"INJECTION"})),
    # Thời gian response vượt `--max-response-time`, dấu hiệu tiêu tốn tài nguyên như ReDoS
    "max_response_time": (frozenset({"RESOURCE_CONSUMPTION"}), frozenset()),
    # Nhận dữ liệu sai schema. Rộng thì coi là có thể gán trường thừa
    "negative_data_rejection": (frozenset(), frozenset({"BOPLA"})),
}

# Lỗi 5xx kèm trang debugger là đúng lỗ hổng cấu hình `debug=True`, nên nó vào mức chặt.
_LA_DEBUGGER = re.compile(r"Traceback \(most recent call last\)|werkzeug|Werkzeug Debugger")

# OWASP ZAP, mã `pluginId` của quy tắc quét. Danh sách tra từ https://www.zaproxy.org/docs/alerts/
_ZAP_INJECTION = frozenset(
    {
        "40018",
        "40019",
        "40020",
        "40021",
        "40022",
        "40024",
        "40027",  # SQL injection các loại
        "90019",
        "90020",
        "90021",
        "90035",
        "90036",
        "40009",  # code, OS, XPath, SSTI, SSI
        "40012",
        "40014",
        "40016",
        "40017",  # XSS
        "6",
        "7",
        "40003",
        "90023",
        "40043",  # path traversal, RFI, CRLF, XXE, log4shell
    }
)
_ZAP_DEBUG = frozenset({"90022", "10023"})  # Application Error Disclosure, Debug Error Messages
_ZAP_CAU_HINH_RONG = frozenset(
    {"10021", "10020", "10038", "10049", "10036", "10037", "10027", "10096", "10055", "10063"}
)
ZAP: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    **{p: (frozenset({"INJECTION"}), frozenset()) for p in _ZAP_INJECTION},
    **{p: (frozenset({"MISCONFIGURATION"}), frozenset()) for p in _ZAP_DEBUG},
    **{p: (frozenset(), frozenset({"MISCONFIGURATION"})) for p in _ZAP_CAU_HINH_RONG},
}

# Burp Suite Professional, API-only scan. Thêm 29/11/2026 khi người học đổi ZAP sang Burp, mục 409
# `DECISIONS.md`, và **ghi trước khi chạy Burp lần đầu**. Burp đặt tên issue bằng chữ chứ không bằng
# mã ổn định trong kết quả MCP, nên khoá là **tên issue** và bảng là danh sách khuôn regex theo thứ
# tự, khuôn đầu tiên khớp thắng. Tên tra từ https://portswigger.net/kb/issues. Cùng tinh thần với
# ZAP: injection, XSS, path traversal, XXE vào mức chặt, cảnh báo header và lộ thông tin chỉ vào
# mức rộng.
BURP_QUY_TAC: tuple[tuple[re.Pattern[str], frozenset[str], frozenset[str]], ...] = (
    # Bổ sung trước lần quét đầu, sau khi đọc danh sách 174 phép kiểm của cấu hình Deep trong
    # `configs/doi_thu/burp_phep_kiem_deep.txt`. Chưa có kết quả Burp nào lúc thêm ba dòng này.
    # "Broken access control" của Burp so response khi gỡ phiên, tương tự `ignored_auth` của
    # Schemathesis, nên cùng cách xếp: chặt là xác thực hỏng, rộng thêm hai lớp phân quyền
    (
        re.compile(r"broken access control", re.I),
        frozenset({"BROKEN_AUTH"}),
        frozenset({"BFLA", "BOLA"}),
    ),
    # Lộ mã nguồn và chế độ gỡ lỗi bật là cấu hình sai thật
    (
        re.compile(r"source code disclosure|debugging enabled", re.I),
        frozenset({"MISCONFIGURATION"}),
        frozenset(),
    ),
    # JWT: chữ ký không kiểm, chấp nhận alg none, khoá HMAC yếu. Đúng lớp xác thực hỏng
    (re.compile(r"^jwt\b", re.I), frozenset({"BROKEN_AUTH"}), frozenset()),
    # Tương tác dịch vụ ngoài qua Collaborator là dấu hiệu SSRF
    (
        re.compile(r"external service interaction|out-of-band resource load", re.I),
        frozenset({"SSRF"}),
        frozenset(),
    ),
    # Injection phía máy chủ, trừ những loại chỉ chạm trình duyệt hoặc header
    (
        re.compile(r"client-side|dom-based|header injection|css injection|html injection", re.I),
        frozenset(),
        frozenset({"INJECTION"}),
    ),
    (
        re.compile(
            r"injection|cross-site scripting|path traversal|file path manipulation"
            r"|server-side include|deserialization",
            re.I,
        ),
        frozenset({"INJECTION"}),
        frozenset(),
    ),
    # CORS tin mọi origin là cấu hình sai thật
    (
        re.compile(r"cross-origin resource sharing: arbitrary origin", re.I),
        frozenset({"MISCONFIGURATION"}),
        frozenset(),
    ),
    # Lộ dữ liệu: email, IP nội bộ, số thẻ. Rộng thì coi là lộ trường dữ liệu
    (re.compile(r"disclosed|password returned", re.I), frozenset(), frozenset({"BOPLA"})),
    # Header, cache, kiểu nội dung, thông báo lỗi, phiên bản phần mềm: chỉ mức rộng
    (
        re.compile(
            r"strict transport security|content type|cacheable|unencrypted|cross-origin"
            r"|frameable|clickjacking|error message|software version|server header"
            r"|cookie|cross-site scripting filter",
            re.I,
        ),
        frozenset(),
        frozenset({"MISCONFIGURATION"}),
    ),
)


def lop_burp(ten: str) -> tuple[frozenset[str], frozenset[str]]:
    """(lớp mức chặt, lớp thêm ở mức rộng) cho một tên issue của Burp. Khuôn đầu tiên khớp thắng."""
    for khuon, chat, rong in BURP_QUY_TAC:
        if khuon.search(ten):
            return chat, rong
    return frozenset(), frozenset()


@dataclass(frozen=True, slots=True)
class CanhBao:
    """Một cảnh báo của công cụ đối chứng, đã chuẩn hoá."""

    cong_cu: str  # "schemathesis", "zap" hoặc "burp"
    loai: str  # tên check của Schemathesis hoặc pluginId của ZAP
    method: str
    path: str
    chi_tiet: str = ""  # thân response hoặc mô tả, dùng cho `_LA_DEBUGGER` và đọc tay


def lop_cua(cb: CanhBao, muc: str) -> frozenset[str]:
    """Các lớp lỗ hổng mà cảnh báo này được tính, ở mức `chat` hoặc `rong`."""
    if muc not in MUC:
        raise ValueError(f"muc phai la mot trong {MUC}, nhan {muc!r}")
    if cb.cong_cu == "burp":
        chat, rong = lop_burp(cb.loai)
        # Như Schemathesis: bằng chứng là trang debugger Werkzeug thì đúng lỗ hổng `debug=True`
        if _LA_DEBUGGER.search(cb.chi_tiet):
            chat = chat | {"MISCONFIGURATION"}
        return chat if muc == "chat" else chat | rong
    bang = SCHEMATHESIS if cb.cong_cu == "schemathesis" else ZAP
    chat, rong = bang.get(cb.loai, (frozenset(), frozenset()))
    if (
        cb.cong_cu == "schemathesis"
        and cb.loai == "not_a_server_error"
        and _LA_DEBUGGER.search(cb.chi_tiet)
    ):
        chat = chat | {"MISCONFIGURATION"}
    return chat if muc == "chat" else chat | rong


@dataclass
class KetQua:
    muc: str
    mau_so: int
    trung: dict[str, list[CanhBao]] = field(default_factory=dict)  # id dòng -> cảnh báo trúng
    # có lớp bảo mật mà không trúng dòng nào
    ngoai_dap_an: list[CanhBao] = field(default_factory=list)
    khong_bao_mat: int = 0  # cảnh báo không mang lớp bảo mật nào
    khong_khop_operation: int = 0  # method cộng path không ánh xạ được về đặc tả

    @property
    def so_trung(self) -> int:
        return len(self.trung)


def _mau_so(gt: GroundTruth, da_va: bool) -> tuple[Entry, ...]:
    trong = gt.in_scope()
    return tuple(e for e in trong if e.con_o_ban_da_va) if da_va else trong


def cham(
    gt: GroundTruth, spec: Spec, canh_bao: Iterable[CanhBao], *, muc: str, da_va: bool = False
) -> KetQua:
    """Ghép từng cảnh báo với đáp án theo khoá (lớp, operation)."""
    dong = _mau_so(gt, da_va)
    kq = KetQua(muc=muc, mau_so=len(dong))
    for cb in canh_bao:
        lop = lop_cua(cb, muc)
        if not lop:
            kq.khong_bao_mat += 1
            continue
        op = spec.match_request(cb.method.upper(), cb.path)
        if op is None:
            kq.khong_khop_operation += 1
            kq.ngoai_dap_an.append(cb)
            continue
        trung_dong = False
        for e in dong:
            lop_dong = {e.vuln_class, *e.vuln_class_accept}
            op_dong = {e.operation_key, *e.operation_accept}
            if lop & lop_dong and op.key in op_dong:
                kq.trung.setdefault(e.id, []).append(cb)
                trung_dong = True
        if not trung_dong:
            kq.ngoai_dap_an.append(cb)
    return kq


# ---- Đọc báo cáo của từng công cụ. Viết sau khi thấy định dạng, không đổi điểm. ----


def doc_schemathesis(duong: str | Path) -> list[CanhBao]:
    """Đọc file sự kiện `--report ndjson` của Schemathesis 4.x.

    Mỗi check có `status` khác `success` trong một sự kiện `ScenarioFinished` là một cảnh báo.
    Lỗi mạng (`NonFatalError`, ví dụ hết giờ đọc) **không** phải cảnh báo, vì Schemathesis không
    báo nó là lỗi của API. Đếm riêng bằng `loi_mang_schemathesis`.
    """
    ra: list[CanhBao] = []
    for dong in Path(duong).read_text(encoding="utf-8").splitlines():
        if not dong.strip():
            continue
        su_kien = json.loads(dong)
        xong = su_kien.get("ScenarioFinished")
        if not xong:
            continue
        rec = xong.get("recorder") or {}
        ca = rec.get("cases") or {}
        tuong_tac = rec.get("interactions") or {}
        for cid, ds in (rec.get("checks") or {}).items():
            for ch in ds:
                if ch.get("status") == "success":
                    continue
                v = (ca.get(cid) or {}).get("value") or {}
                ra.append(
                    CanhBao(
                        cong_cu="schemathesis",
                        loai=str(ch.get("name")),
                        method=str(v.get("method", "")),
                        path=str(v.get("path", "")),
                        chi_tiet=_than_response(tuong_tac.get(cid)),
                    )
                )
    return ra


def loi_mang_schemathesis(duong: str | Path) -> list[str]:
    """Nhãn operation của mọi `NonFatalError`, để báo cạnh số cảnh báo."""
    ra = []
    for dong in Path(duong).read_text(encoding="utf-8").splitlines():
        if '"NonFatalError"' in dong:
            e = json.loads(dong)["NonFatalError"]
            ra.append(f"{e.get('label')}: {(e.get('value') or {}).get('type')}")
    return ra


def _than_response(tt: Any) -> str:
    if not isinstance(tt, dict):
        return ""
    resp = tt.get("response") or {}
    body = resp.get("content", resp.get("body"))
    if isinstance(body, dict) and "$base64" in body:
        import base64

        return base64.b64decode(body["$base64"]).decode("utf-8", "replace")[:20000]
    return str(body or "")[:20000]


def doc_zap(duong: str | Path) -> list[CanhBao]:
    """Đọc file `-J` JSON của `zap-api-scan.py`.

    Một `instance` của một alert là một cảnh báo. Path lấy từ URI, bỏ chuỗi truy vấn.
    """
    from urllib.parse import unquote, urlsplit

    d = json.loads(Path(duong).read_text(encoding="utf-8"))
    ra: list[CanhBao] = []
    for site in d.get("site", []):
        for al in site.get("alerts", []):
            for inst in al.get("instances", []):
                u = urlsplit(inst.get("uri", ""))
                ra.append(
                    CanhBao(
                        cong_cu="zap",
                        loai=str(al.get("pluginid")),
                        method=str(inst.get("method", "GET")),
                        path=unquote(u.path),
                        chi_tiet=f"{al.get('alert')} | {inst.get('evidence', '')}",
                    )
                )
    return ra


def doc_burp(duong: str | Path) -> list[CanhBao]:
    """Đọc `burp_issues.jsonl` do `scripts/doc_burp_mcp.py` ghi, mỗi dòng một issue của MCP Burp.

    Method và path lấy từ dòng đầu của request bằng chứng đầu tiên. Issue không kèm request, ví dụ
    "Unencrypted communications", lấy path từ `baseUrl` với method GET. `chi_tiet` là thân mọi
    response bằng chứng nối lại, để `_LA_DEBUGGER` xét đúng như với Schemathesis.
    """
    from urllib.parse import unquote, urlsplit

    ra: list[CanhBao] = []
    for dong in Path(duong).read_text(encoding="utf-8").splitlines():
        if not dong.strip():
            continue
        it = json.loads(dong)
        rr = it.get("requestResponses") or []
        method, path = "GET", unquote(urlsplit(str(it.get("baseUrl", ""))).path) or "/"
        if rr and rr[0].get("request"):
            dau = str(rr[0]["request"]).split("\r\n", 1)[0].split(" ")
            if len(dau) >= 2:
                method, path = dau[0], unquote(urlsplit(dau[1]).path)
        than = "\n".join(str(x.get("response") or "").split("\r\n\r\n", 1)[-1] for x in rr)
        ra.append(CanhBao("burp", str(it.get("name", "")), method, path, than))
    return ra


def tom_tat(kq: Sequence[KetQua]) -> str:
    dong = []
    for k in kq:
        dong.append(
            f"muc {k.muc}: trung {k.so_trung}/{k.mau_so} ({', '.join(sorted(k.trung))}), "
            f"ngoai dap an {len(k.ngoai_dap_an)}, khong bao mat {k.khong_bao_mat}"
        )
    return "\n".join(dong)


def cham_thu_muc(
    thu_muc: str | Path, *, gt: GroundTruth, spec: Spec, da_va: bool
) -> dict[str, Any]:
    """Chấm một lần chạy của công cụ đối chứng, trả dict để in hoặc ghi JSON."""
    d = Path(thu_muc)
    nd = sorted(d.glob("*.ndjson"))
    if nd:
        cb = doc_schemathesis(nd[0])
        loi_mang = loi_mang_schemathesis(nd[0])
    elif (d / "zap.json").exists():
        cb = doc_zap(d / "zap.json")
        loi_mang = []
    elif (d / "burp_issues.jsonl").exists():
        cb = doc_burp(d / "burp_issues.jsonl")
        loi_mang = []
    else:
        raise FileNotFoundError(f"khong thay bao cao trong {d}")
    ra: dict[str, Any] = {
        "thu_muc": str(d),
        "so_canh_bao": len(cb),
        "so_canh_bao_khac_nhau": len({(c.loai, c.method, c.path) for c in cb}),
        "loi_mang": len(loi_mang),
    }
    for muc in MUC:
        kq = cham(gt, spec, cb, muc=muc, da_va=da_va)
        ra[muc] = {
            "trung": kq.so_trung,
            "mau_so": kq.mau_so,
            "dong_trung": {
                k: sorted({f"{c.loai} {c.method} {c.path}" for c in v}) for k, v in kq.trung.items()
            },
            "ngoai_dap_an": sorted({f"{c.loai} {c.method} {c.path}" for c in kq.ngoai_dap_an}),
        }
    return ra


def _main(argv: Sequence[str] | None = None) -> int:
    import argparse

    from tools.ground_truth import load_and_validate

    ap = argparse.ArgumentParser(description="Cham cong cu doi chung tren dap an")
    ap.add_argument("thu_muc", nargs="+", help="thu muc lan-N cua mot lan chay")
    ap.add_argument("--app", default="vampi")
    ap.add_argument("--da-va", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    goc = Path(__file__).resolve().parents[1]
    spec_path = {"vampi": "targets/vampi/openapi3.yml"}[a.app]
    gt = load_and_validate(goc / f"targets/{a.app}/ground_truth.json", goc / spec_path)
    spec = Spec.from_file(goc / spec_path)
    kq = [cham_thu_muc(t, gt=gt, spec=spec, da_va=a.da_va) for t in a.thu_muc]
    if a.json:
        print(json.dumps(kq, ensure_ascii=False, indent=1))
        return 0
    for k in kq:
        print(k["thu_muc"])
        print(
            f"  canh bao {k['so_canh_bao']}, khac nhau {k['so_canh_bao_khac_nhau']}, "
            f"loi mang {k['loi_mang']}"
        )
        for muc in MUC:
            m = k[muc]
            print(f"  {muc}: trung {m['trung']}/{m['mau_so']} {m['dong_trung']}")
            print(f"        ngoai dap an {len(m['ngoai_dap_an'])}: {m['ngoai_dap_an']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
