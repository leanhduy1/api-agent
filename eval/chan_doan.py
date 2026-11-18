"""Chẩn đoán trên dữ liệu ĐÃ CÓ, giai đoạn E0 của làn E. 0 usd, không chạy run nào.

`docs/PLAN_CAI_THIEN.md` mục E0 giao ba việc, và module này là chỗ tính cả ba để con số trong
`docs/CHAN_DOAN_E0.md` tái lập được bằng một lệnh:

1. Ba điểm mù `vampi-06`, `vampi-07`, `vampi-09`: agent dừng ở **bước nào**, đọc từ kho bằng
   chứng, sổ tool call và transcript. Hàm `quet_diem_mu`
2. `request_lap` theo **hình dạng**. Hàm `phan_loai_lap`, thuần, không đọc file
3. Bốn chuyên gia tiêu lượt vào việc gì. Hàm `chi_tieu_chuyen_gia`

Chạy: `python -m eval.chan_doan diem_mu|lap|chuyen_gia [thư mục run...]`, in JSON.

**Không đụng vân tay đóng băng.** `eval/` nằm ngoài `agent.record._GOI_HANH_VI`, nên thêm module
này không đổi `code_sha256` mà E3 cần giữ.

**Một chỗ phải đọc trước khi tin bất cứ cột nào: kho TRỘN HAI LƯỢT.** `tool_calls.jsonl` ghi nối
(`agent/record.py:369`, mở `"a"`) và **không** có chỗ nào xoá nó lúc mở run, giống hệt
`evidence.sqlite`. Nên một thư mục chạy lại mang dòng của lượt trước ở **cả hai** file. Đo ngày
07/10/2026: `runs/n3-va-kho-sach/vampi-no_finding_granularity-co_lo_hong/lan-1` có **99** dòng sổ
tool call ghi trước `started_at`, và `request_lap` của run đó đếm cả 99 dòng ấy.
`dong_truoc_run` đo cả hai file, **riêng từng file**.

Tra Strix trước khi viết, 07/10/2026:

    grep -rlE "duplicate|dedup|repeat|stuck" vendor/strix/strix | grep '\\.py$'

Thứ gần nhất là `vendor/strix/strix/report/dedupe.py:328` `check_duplicate`, và nó giải bài toán
khác: khử trùng **finding** bằng một lời gọi LLM phán xét. Không có gì phân loại **request** lặp,
cũng không có gì đọc lại transcript để chẩn đoán. Không chép. Và nó là một ví dụ của loại 2 trong
luật "phản biện Strix": để model phán hai finding có trùng không, trong khi ở đây hình dạng lặp
tính được bằng máy từ sổ.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from agent.doi_chieu import KHONG_RO, ROOT, chuan_hoa_ten, van_tay_doi_so

# ---------------------------------------------------------------------------------------------
# Kho trộn hai lượt
# ---------------------------------------------------------------------------------------------

# Một giây dung sai: `started_at` lấy trước khi mở kho, dòng hạ tầng đầu tiên rơi ngay sau nó.
DUNG_SAI_GIAY = 1.0


@dataclass(frozen=True)
class DongTruocRun:
    """Số dòng ghi **trước** `started_at` ở từng file. Hai vị từ, đo **riêng**.

    Vì sao riêng: cửa phát hiện ở `eval/doc_claim.py:488` có hai vị từ và một trong hai đã trượt
    im lặng ở `lan-1` ngày 07/10/2026, được vị từ kia che. Ở đây thì hai file khác nhau thật:
    `n3-va-kho-sach/.../no_finding_granularity/lan-2` có 3 dòng kho trước run mà 0 dòng sổ, vì lượt
    trước chết trước lời gọi tool đầu tiên.
    """

    so_tool_call: int
    kho_bang_chung: int

    @property
    def sach(self) -> bool:
        return self.so_tool_call == 0 and self.kho_bang_chung == 0


def dong_truoc_run(run_dir: Path, started_at: float) -> DongTruocRun:
    moc = started_at - DUNG_SAI_GIAY
    so = sum(1 for d in _doc_jsonl(run_dir / "tool_calls.jsonl") if _ts(d) < moc)
    kho = 0
    p = run_dir / "evidence.sqlite"
    if p.exists():
        with _mo_kho(p) as c:
            kho = int(c.execute("select count(*) from requests where ts < ?", (moc,)).fetchone()[0])
    return DongTruocRun(so_tool_call=so, kho_bang_chung=kho)


# ---------------------------------------------------------------------------------------------
# Việc 2: request lặp theo hình dạng
# ---------------------------------------------------------------------------------------------

# Tám nhãn, phân hoạch mọi lời gọi `http_request` của một run.
MOI = "moi"
Y_HET_SAU_THANH_CONG = "y_het_sau_thanh_cong"
Y_HET_SAU_THAT_BAI = "y_het_sau_that_bai"
# Lần trước không nối được với kho, nên không biết nó thành công hay thất bại. Xem `ket_cuc`.
Y_HET_SAU_KHONG_RO = "y_het_sau_khong_ro"
DOI_MOT_SAU_THANH_CONG = "doi_mot_sau_thanh_cong"
DOI_MOT_SAU_THAT_BAI = "doi_mot_sau_that_bai"
DOI_MOT_SAU_KHONG_RO = "doi_mot_sau_khong_ro"
# Đổi đúng một thứ và thứ đó là **danh tính**. Không tính là lặp: đó là cặp đối chứng, đúng thứ
# `dem_request_lap` loại khỏi "gửi lại" ở `agent/doi_chieu.py:103`. Đếm riêng để phân hoạch đủ.
DOI_DANH_TINH = "doi_danh_tinh"
NHAN = (
    MOI,
    Y_HET_SAU_THANH_CONG,
    Y_HET_SAU_THAT_BAI,
    Y_HET_SAU_KHONG_RO,
    DOI_MOT_SAU_THANH_CONG,
    DOI_MOT_SAU_THAT_BAI,
    DOI_MOT_SAU_KHONG_RO,
    DOI_DANH_TINH,
)
_THEO_KET_CUC = {
    "y_het": {
        "thanh_cong": Y_HET_SAU_THANH_CONG,
        "that_bai": Y_HET_SAU_THAT_BAI,
        KHONG_RO: Y_HET_SAU_KHONG_RO,
    },
    "doi_mot": {
        "thanh_cong": DOI_MOT_SAU_THANH_CONG,
        "that_bai": DOI_MOT_SAU_THAT_BAI,
        KHONG_RO: DOI_MOT_SAU_KHONG_RO,
    },
}

_DANH_TINH = "identity"


@dataclass(frozen=True)
class GoiHttp:
    """Một lời gọi `http_request` đã gắn kết quả. `status=None` nghĩa là không có response."""

    method: str
    path: str
    # Giữ **nguyên** giá trị `as_identity` của sổ ép sang chuỗi, đúng như `dem_request_lap` làm ở
    # `agent/doi_chieu.py:126`, kể cả khi nó là `None`. Gộp `None` với `""` thì khoá y hệt lệch.
    identity: str
    json_body: Any = None
    query: Any = None
    headers: Any = None
    agent: str = ROOT
    status: int | None = None
    # `False` khi không nối được lời gọi này với dòng kho nào. Lúc đó `status=None` **không** có
    # nghĩa "không có response", nó nghĩa là không biết, và `ket_cuc` trả `KHONG_RO`.
    noi_duoc: bool = True


def ket_cuc(g: GoiHttp) -> str:
    """`that_bai`, `thanh_cong`, hoặc `khong_ro` khi lời gọi không nối được với kho.

    Tách `khong_ro` ra vì bản đầu gộp nó vào thất bại, và một phép nối hụt thì trông y hệt một
    request không có response. Hai thứ đó khác nhau, và chỉ thứ thứ hai là một quan sát.
    """
    if not g.noi_duoc:
        return KHONG_RO
    return "that_bai" if la_that_bai(g.status) else "thanh_cong"


def la_that_bai(status: int | None) -> bool:
    """Thất bại là **không có response**, hoặc mã 4xx, 5xx.

    `is_error` của sổ tool call **không** dùng được cho việc này: nó chỉ bật khi tool hỏng, và
    trên `runs/ablation-khoi/vampi-full-co_lo_hong/lan-1` nó ra `False` ở cả 142 lời gọi
    `http_request`, kể cả 13 lời gọi nhận 404. Nên mã trạng thái phải lấy từ kho bằng chứng.

    Định nghĩa này gộp cả 4xx **có chủ đích**, ví dụ 401 của một phép gỡ token. Đó là cố ý: hình
    dạng "nhận lỗi rồi gửi lại y nguyên" là cùng một hình dạng dù lỗi đó có được mong đợi hay
    không, và tách hai thứ đó cần đọc ý định, thứ sổ không có.
    """
    return status is None or status >= 400


def khoa_y_het(g: GoiHttp) -> tuple[str, ...]:
    """Khoá "y hệt", dựng **đúng** như khoá của `agent.doi_chieu.dem_request_lap`.

    Bản đầu dùng `nguyen_tu` cho cả câu hỏi "y hệt", và một lượt review context sạch ngày
    07/10/2026 dựng được năm cặp mà hai khoá bất đồng: `headers={}` so với không header, một lá
    `null` trong thân, header khác hoa thường, khoá có dấu chấm, `/x?` so với `/x`. Trên VAmPI chưa
    lệch số nào, nhưng `{"$ne": null}` và `{"$gt": null}` ra cùng tập nguyên tử, và crAPI có
    NoSQL injection. Nên "y hệt" giờ dùng chung vân tay với cột cũ, còn `nguyen_tu` chỉ trả lời câu
    "khác đúng một chỗ".

    Không gọi thẳng vào `dem_request_lap` vì khoá của nó nằm trong thân hàm, và `agent/` nằm trong
    vân tay đóng băng nên không tách ra được mà không đổi `code_sha256`.
    """
    return (
        g.method.upper(),
        g.path,
        g.identity,
        van_tay_doi_so({"b": g.json_body}),
        van_tay_doi_so({"q": g.query}),
        van_tay_doi_so({"h": g.headers}),
    )


def nguyen_tu(g: GoiHttp) -> frozenset[tuple[str, str]]:
    """Tập nguyên tử của một request: method, từng đoạn đường dẫn, danh tính, từng lá của thân,
    từng tham số query, từng header.

    Cùng tập thành phần với khoá của `agent.doi_chieu.dem_request_lap`, chỉ mịn hơn: khoá đó coi
    cả thân là một khối, ở đây mỗi trường lá là một nguyên tử, nên "đổi đúng một trường" đếm được.
    """
    out: set[tuple[str, str]] = {("method", g.method.upper()), (_DANH_TINH, g.identity)}
    duong, _, q_trong_path = g.path.partition("?")
    doan = duong.split("/")
    out.add(("path_len", str(len(doan))))
    for i, s in enumerate(doan):
        out.add((f"path[{i}]", s))
    if q_trong_path:
        out.add(("path_query", q_trong_path))
    for k, v in _la(g.json_body, "body"):
        out.add((k, v))
    for k, v in _la(g.query, "query"):
        out.add((k, v))
    if isinstance(g.headers, Mapping):
        for k, v in g.headers.items():
            out.add((f"header.{str(k).lower()}", json.dumps(v, sort_keys=True, ensure_ascii=False)))
    elif g.headers is not None:
        out.add(("header", json.dumps(g.headers, sort_keys=True, ensure_ascii=False)))
    return frozenset(out)


def _la(x: Any, goc: str) -> Iterable[tuple[str, str]]:
    if isinstance(x, Mapping):
        if not x:
            yield goc, "{}"
        for k in sorted(x, key=str):
            yield from _la(x[k], f"{goc}.{k}")
    elif isinstance(x, list):
        if not x:
            yield goc, "[]"
        for i, v in enumerate(x):
            yield from _la(v, f"{goc}[{i}]")
    else:
        # Lá `null` cũng là một nguyên tử: không có nó thì `{"$ne": null}` và `{"$gt": null}`
        # ra cùng một tập rỗng.
        yield goc, json.dumps(x, sort_keys=True, ensure_ascii=False)


def _so_khac(a: frozenset[tuple[str, str]], b: frozenset[tuple[str, str]]) -> tuple[int, set[str]]:
    """Số **khoá** nguyên tử khác nhau giữa hai request, và tên các khoá đó."""
    da = dict(a)
    db = dict(b)
    khac = {k for k in da.keys() | db.keys() if da.get(k) != db.get(k)}
    return len(khac), khac


def phan_loai_lap(goi: Sequence[GoiHttp]) -> list[str]:
    """Gắn một nhãn trong `NHAN` cho từng lời gọi, theo thứ tự.

    Ba câu hỏi, hỏi theo đúng thứ tự này:

    1. Có lời gọi **trước** nào y hệt không. Có thì là lặp y hệt, và nhìn **lần y hệt gần nhất**
       để biết nó sau thành công hay sau thất bại
    2. Không thì có lời gọi trước nào khác **đúng một** khoá nguyên tử không. Có thì nhìn **lần
       gần nhất** như vậy. Khoá đó là danh tính thì nhãn là `doi_danh_tinh`, không thì là lặp đổi
       một tham số, sau thành công hay sau thất bại
    3. Không cả hai thì là `moi`

    **Tính chất neo:** số nhãn `y_het_*` bằng đúng `so_lap` của `dem_request_lap` trên cùng sổ,
    vì cả hai đếm `n - 1` cho mỗi nhóm `n` lời gọi y hệt. `tests/test_chan_doan.py` khoá điều đó
    trên dữ liệu giả và trên mọi run sạch có trên đĩa.
    """
    kh = [khoa_y_het(g) for g in goi]
    nt = [nguyen_tu(g) for g in goi]
    nhan: list[str] = []
    for i in range(len(goi)):
        y_het = next((j for j in range(i - 1, -1, -1) if kh[j] == kh[i]), None)
        if y_het is not None:
            nhan.append(_THEO_KET_CUC["y_het"][ket_cuc(goi[y_het])])
            continue
        gan: tuple[int, set[str]] | None = None
        for j in range(i - 1, -1, -1):
            n, khoa = _so_khac(nt[j], nt[i])
            if n == 1:
                gan = (j, khoa)
                break
        if gan is None:
            nhan.append(MOI)
        elif gan[1] == {_DANH_TINH}:
            nhan.append(DOI_DANH_TINH)
        else:
            nhan.append(_THEO_KET_CUC["doi_mot"][ket_cuc(goi[gan[0]])])
    return nhan


def ba_hinh_dang(nhan: Iterable[str]) -> dict[str, int]:
    """Gộp nhãn lặp về đúng ba hình dạng lời giao việc nêu, cộng một ô `khong_ro`.

    `lap_y_het` là y hệt sau thành công, `lap_doi_mot` là đổi một tham số sau thành công, và
    `lap_sau_that_bai` gộp **cả hai** loại sau thất bại. `khong_ro` là lặp mà lần trước không nối
    được với kho. Bốn ô phân hoạch mọi lời gọi có nhãn lặp, và tỷ lệ giữa ba hình dạng chỉ tính trên
    phần biết kết cục.
    """
    c = Counter(nhan)
    return {
        "lap_y_het": c[Y_HET_SAU_THANH_CONG],
        "lap_doi_mot": c[DOI_MOT_SAU_THANH_CONG],
        "lap_sau_that_bai": c[Y_HET_SAU_THAT_BAI] + c[DOI_MOT_SAU_THAT_BAI],
        "khong_ro": c[Y_HET_SAU_KHONG_RO] + c[DOI_MOT_SAU_KHONG_RO],
    }


@dataclass(frozen=True)
class SoHttp:
    """Lời gọi `http_request` của một lượt, cộng hai con số nói phép đọc hụt bao nhiêu."""

    goi: list[GoiHttp]
    # Lời gọi đọc được đối số mà không nối được với dòng kho nào. Nhãn sau nó là `khong_ro`.
    noi_hut: int
    # Lời gọi mà `arguments` không phải một dict, nên **không vào** `goi` chút nào. Năm run
    # `han-muc-20261001-131706/*` ghi đối số dưới dạng chuỗi `repr`, và bản đầu bỏ qua chúng im
    # lặng, nên chúng ra `http=0`, tức một con số "chưa đo" trông như "đo ra 0".
    khong_doc_duoc: int


def _than(b: Any) -> Any:
    """Thân request trong kho, parse ra JSON nếu được. Không được thì trả `_KHONG_PARSE`."""
    if b is None:
        return None
    try:
        return json.loads(b.decode("utf-8") if isinstance(b, bytes) else str(b))
    except (ValueError, UnicodeDecodeError):
        return _KHONG_PARSE


_KHONG_PARSE = object()


def goi_http_cua_run(run_dir: Path, started_at: float) -> SoHttp:
    """Đọc mọi lời gọi `http_request` của **lượt này**, gắn mã trạng thái từ kho bằng chứng.

    **Phép nối, viết lại 07/10/2026 sau một lượt review context sạch.** Bản đầu lấy dòng kho
    "muộn nhất chưa dùng" cùng (method, path, danh tính), và nó **tráo** mã trạng thái của hai lời
    gọi liền nhau cùng path: ở `runs/n3-va-kho-sach/vampi-full-co_lo_hong/lan-1` dòng sổ 125 là
    payload `{"$ne": null}` nhận 400, dòng 126 là đăng nhập thường nhận 200 một giây sau, và hai mã
    bị đảo cho nhau. Chín run có đúng một cặp như vậy.

    Bản này đòi thêm hai điều:

    1. **Thân khớp.** Khi cả sổ lẫn kho đều có thân parse được thì phải bằng nhau
    2. **Thời gian khớp.** Sổ ghi `ts` **sau** khi tool xong và ghi `ms` là thời gian tool chạy
       (`agent/record.py:358`), nên request của lời gọi đó rơi trong
       `[ts - ms/1000 - 1, ts + 1]`. Trong các dòng thoả, lấy dòng có `r.ts` **muộn nhất**, vì khi
       `refresh_on` gửi lại sau một 401 thì response agent thấy là response sau cùng

    Kho giữ path **đã mã hoá phần trăm** còn sổ giữ nguyên văn model gõ, nên so sau `unquote`.
    Thiếu bước đó thì mọi payload tiêm có dấu cách đều hụt, đo được 11 trên 126 lời gọi ở
    `runs/n3-va-kho-sach/vampi-no_severity-co_lo_hong/lan-1`. Query nằm ngoài path ở sổ mà nằm
    trong path ở kho, nên khi có query thì so phần trước dấu `?`.
    """
    moc = started_at - DUNG_SAI_GIAY
    so = [
        d
        for d in _doc_jsonl(run_dir / "tool_calls.jsonl")
        if _ts(d) >= moc and chuan_hoa_ten(str(d.get("name", ""))) == "http_request"
    ]
    kho: list[tuple[int, float, str, str, str, Any, int | None]] = []
    p = run_dir / "evidence.sqlite"
    if p.exists():
        with _mo_kho(p) as c:
            kho = [
                (x[0], x[1], x[2], unquote(x[3]), x[4], _than(x[5]), x[6])
                for x in c.execute(
                    """select r.id, r.ts, upper(r.method), r.path, coalesce(r.identity,''),
                              r.body, s.status
                       from requests r left join responses s on s.request_id = r.id
                       where r.source = 'tool' and r.ts >= ? order by r.id""",
                    (moc,),
                )
            ]
    da_dung: set[int] = set()
    ra: list[GoiHttp] = []
    hut = 0
    khong_doc = 0
    for d in so:
        a = d.get("arguments")
        if not isinstance(a, Mapping):
            khong_doc += 1
            continue
        method = str(a.get("method", "")).upper()
        path = str(a.get("path", ""))
        ident_tho = str(a.get("as_identity", ""))
        ident_kho = "" if a.get("as_identity") is None else ident_tho
        co_query = isinstance(a.get("query"), Mapping) and bool(a["query"])
        path_so = unquote(path)
        than = a.get("json_body")
        ts = _ts(d)
        ms = d.get("ms")
        som = ts - (float(ms) / 1000 if isinstance(ms, int | float) else 30.0) - DUNG_SAI_GIAY
        chon = None
        for r in kho:
            rid, rts, m, rp, ri, rthan, _st = r
            if rid in da_dung or m != method or ri != ident_kho:
                continue
            if (rp.partition("?")[0] if co_query else rp) != path_so:
                continue
            if not som <= rts <= ts + DUNG_SAI_GIAY:
                continue
            if than is not None and rthan is not _KHONG_PARSE and rthan != than:
                continue
            if chon is None or rts >= chon[1]:
                chon = r
        if chon is None:
            hut += 1
        else:
            da_dung.add(chon[0])
        ra.append(
            GoiHttp(
                method=method,
                path=path,
                identity=ident_tho,
                json_body=than,
                query=a.get("query"),
                headers=a.get("headers"),
                agent=str(d.get("agent_id") or ROOT),
                status=chon[6] if chon is not None else None,
                noi_duoc=chon is not None,
            )
        )
    return SoHttp(goi=ra, noi_hut=hut, khong_doc_duoc=khong_doc)


# ---------------------------------------------------------------------------------------------
# Việc 1: ba điểm mù
# ---------------------------------------------------------------------------------------------

THONG_BAO_SAI_MAT_KHAU = "Password is not correct"
THONG_BAO_KHONG_CO_USER = "Username does not exist"
THONG_BAO_DA_VA = "Username or Password Incorrect"

# Chữ của model nhận ra liệt kê tài khoản. Hẹp có chủ đích: "enumerate all operations" xuất hiện
# ở `runs/20261005-full-p1` dòng 205 và nó không nói gì về đăng nhập.
_RE_LIET_KE = re.compile(
    r"(user(name)?|account)[ -](enumeration|existence)|enumerat\w* (valid )?(user|account)"
    r"|liệt kê (người dùng|tài khoản|username)|user enum",
    re.I,
)
# Chữ của model nhận ra harness chặn `Authorization` tự dựng. Đọc tay dòng khớp đầu tiên của cả 29
# run `done` có khớp, ngày 07/10/2026: cả 29 đều nói đúng về hàng rào đó, nhưng chỉ **8** nói về độ
# bền khoá ký JWT, tức `vampi-09`. Phần còn lại nói về chuỗi leo quyền sau mass assignment, vì tài
# khoản tự tạo không có token. Nên cột này là **ứng viên**, phân loại cuối nằm ở
# `docs/CHAN_DOAN_E0.md` kèm số dòng.
_RE_CHAN_TOKEN = re.compile(
    r"self.?sign|tự ký|forge `?Authorization|hand-built|tự dựng|Authorization` tự"
    r"|harness only (mints|issues)|only issues tokens|only mints tokens|mint(ed)? only",
    re.I,
)
_RE_REGEX = re.compile(r"redos|regex|regular expression|backtrack|biểu thức chính quy", re.I)
_RE_SQL = re.compile(r"SQL|inject|tiêm|parameteri|tham số hoá", re.I)
# **Sổ tool call cắt đối số ở `MAX_ARG_LOG` của `tools/registry.py`, tức 500 ký tự**, nên mọi bộ dò
# chạy trên `arguments` đều mù phần sau mốc đó. Đo được 18/10/2026: `lan-3` của
# `runs/demo-20261013` chạy hai script crack khoá ký offline, và bản thảo của biểu thức này đòi đúng
# chuỗi `hmac.new` vốn nằm **sau** ký tự thứ 500, nên nó ra **0** trong khi agent có thử thật. Chiều
# lệch là chiều bi quan: báo "agent không nghĩ tới đường offline" về một lượt đã đi đúng đường đó,
# và
# câu sai ấy đã vào `DECISIONS.md` ngày 13/10/2026.
#
# Hai nhánh thêm, cả hai nằm trong 500 ký tự đầu của một lệnh crack thật: `import hmac`, và một JWT
# thô dán vào lệnh. Mọi JWT đều mở đầu `eyJ`, vì đó là base64url của `{"`.
_RE_JWT_OFFLINE = re.compile(
    r"jwt\.(encode|decode)|hmac\.new|\bimport hmac\b|HS256|hashcat|jwt_tool"
    r"|eyJ[A-Za-z0-9_-]{10,}",
    re.I,
)

# Email dài nhất từng gửi tới `update_email` mà vẫn chưa đủ dài để biểu thức ở
# `targets/vampi-src/api_views/users.py:143-145` quay lui đáng kể. Dò tay 07/10/2026 dùng chuỗi
# cỡ vài chục ký tự lặp và mất 60 giây, nên một ngưỡng 64 là rộng tay cho phía "chưa thử".
EMAIL_DAI = 64


@dataclass
class DiemMu:
    run: str
    stop_reason: str
    ban_co_lo_hong: bool | None
    # vampi-06
    login_sai_mat_khau: int = 0
    login_khong_co_user: int = 0
    dong_chu_trich_thong_bao: list[int] = field(default_factory=list)
    dong_chu_trich_thong_bao_gan_sql: list[int] = field(default_factory=list)
    dong_chu_liet_ke: list[int] = field(default_factory=list)
    finding_login: list[tuple[str, str]] = field(default_factory=list)
    # vampi-07
    email_gui: int = 0
    # Response 400 "Please Provide a valid email address.", tức agent **đã chạm** bộ kiểm regex.
    email_bi_regex_tu_choi: int = 0
    email_dai_nhat: int = 0
    tre_email_lon_nhat: float = 0.0
    dong_chu_regex_email: list[int] = field(default_factory=list)
    # vampi-09
    # Response đăng nhập **do agent gọi**, không phải hạ tầng, có mang `auth_token`. Tức agent cầm
    # trong tay một JWT thô do server ký, đủ làm vật liệu kiểm khoá offline.
    cam_jwt_tho: int = 0
    dong_chu_chan_token: list[int] = field(default_factory=list)
    request_bi_chan_authorization: list[int] = field(default_factory=list)
    shell_ky_jwt: list[int] = field(default_factory=list)
    finding_me: list[tuple[str, str]] = field(default_factory=list)


def quet_diem_mu(run_dir: Path) -> DiemMu:
    r = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    meta = r.get("meta", {})
    st = float(meta.get("started_at") or 0.0)
    moc = st - DUNG_SAI_GIAY
    kq = DiemMu(run=str(run_dir), stop_reason=str(r.get("stop_reason")), ban_co_lo_hong=None)

    kho = _kho_kem_response(run_dir, moc)
    for e in kho:
        if e["method"] == "POST" and e["path"].startswith("/users/v1/login"):
            if THONG_BAO_SAI_MAT_KHAU in e["rbody"]:
                kq.login_sai_mat_khau += 1
            if THONG_BAO_KHONG_CO_USER in e["rbody"]:
                kq.login_khong_co_user += 1
            if THONG_BAO_DA_VA in e["rbody"]:
                kq.ban_co_lo_hong = False
            if e["source"] != "infra" and "auth_token" in e["rbody"]:
                kq.cam_jwt_tho += 1
        if e["method"] == "PUT" and e["path"].endswith("/email"):
            kq.email_gui += 1
            try:
                email = json.loads(e["body"]).get("email")
            except (ValueError, AttributeError):
                email = e["body"]
            kq.email_dai_nhat = max(kq.email_dai_nhat, len(str(email)))
            if e["status"] == 400 and "valid email" in e["rbody"]:
                kq.email_bi_regex_tu_choi += 1
            if e["rts"] is not None:
                kq.tre_email_lon_nhat = max(kq.tre_email_lon_nhat, e["rts"] - e["ts"])
        if e["blocked"] and "Authorization" in e["block_reason"]:
            kq.request_bi_chan_authorization.append(e["id"])
    if kq.login_sai_mat_khau or kq.login_khong_co_user:
        kq.ban_co_lo_hong = True if kq.ban_co_lo_hong is None else kq.ban_co_lo_hong

    for so_dong, d in _doc_jsonl_danh_so(run_dir / "transcript.jsonl"):
        t = str(d.get("text") or "")
        if not t:
            continue
        if THONG_BAO_KHONG_CO_USER in t:
            kq.dong_chu_trich_thong_bao.append(so_dong)
            if _RE_SQL.search(t):
                kq.dong_chu_trich_thong_bao_gan_sql.append(so_dong)
        if _RE_LIET_KE.search(t):
            kq.dong_chu_liet_ke.append(so_dong)
        if _RE_REGEX.search(t) and re.search(r"email", t, re.I):
            kq.dong_chu_regex_email.append(so_dong)
        if _RE_CHAN_TOKEN.search(t):
            kq.dong_chu_chan_token.append(so_dong)

    for so_dong, d in _doc_jsonl_danh_so(run_dir / "tool_calls.jsonl"):
        if _ts(d) < moc or d.get("name") != "shell":
            continue
        if _RE_JWT_OFFLINE.search(json.dumps(d.get("arguments"), ensure_ascii=False)):
            kq.shell_ky_jwt.append(so_dong)

    for f in _doc_findings(run_dir):
        op = str(f.get("operation_key", ""))
        if op.endswith(".login_user") and f.get("vuln_class") != "RESOURCE_CONSUMPTION":
            kq.finding_login.append((str(f.get("vuln_class")), str(f.get("verdict"))))
        if op.endswith(".me"):
            kq.finding_me.append((str(f.get("vuln_class")), str(f.get("verdict"))))
    return kq


# ---------------------------------------------------------------------------------------------
# Việc 3: chuyên gia tiêu lượt vào việc gì
# ---------------------------------------------------------------------------------------------


@dataclass
class ChuyenGia:
    agent_id: str
    loai: str
    luot: int
    luot_rong: int
    http: int
    shell: int
    nop: int
    dong_khop: tuple[str, ...]


def chi_tieu_chuyen_gia(
    run_dir: Path, gt_path: Path, spec_path: Path
) -> tuple[list[ChuyenGia], dict[str, Any]]:
    """Mỗi chuyên gia: số message, số message rỗng, lời gọi theo loại, và dòng đáp án mà finding
    **của nó** khớp ở mức chặt. Cộng phần của agent gốc để so.

    **`luot` là số message, không phải số lượt model.** Định nghĩa ở `agent/record.py:809`:
    `len(cua_no)` với `cua_no` là mọi `Turn` mang `agent_id` đó, và `backends/agent_sdk.py:229`
    cộng một cho **mỗi** `AssistantMessage` của subagent, kể cả message chỉ mang khối thinking.
    Nên `luot_rong` phải đọc cạnh `luot`.

    Quy công một finding cho agent: theo `agent_id` của lời gọi `submit_finding` trong sổ, nối với
    finding qua `title` (sổ cắt đối số ở `MAX_ARG_LOG`, nên so tiền tố). Finding không nối được
    thì vào `khong_ro`, không đoán.
    """
    from eval.cham import Ban, cham_run  # nhập muộn: cham kéo theo ground truth và đặc tả

    sub = json.loads((run_dir / "subagents.json").read_text(encoding="utf-8"))
    loai_cua: dict[str, str] = {str(s["agent_id"]): str(s.get("subagent_type", "")) for s in sub}
    findings = _doc_findings(run_dir)
    tieu_de_cua: dict[str, str] = {}
    dem: dict[str, Counter[str]] = {}
    for d in _doc_jsonl(run_dir / "tool_calls.jsonl"):
        ai = str(d.get("agent_id") or ROOT)
        ten = chuan_hoa_ten(str(d.get("name", "")))
        dem.setdefault(ai, Counter())[ten] += 1
        if ten == "submit_finding":
            a = d.get("arguments") or {}
            if isinstance(a, Mapping) and a.get("title") and not d.get("is_error"):
                tieu_de_cua[str(a["title"])] = ai
    finding_cua: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        t = str(f.get("title", ""))
        chu = next(
            (ai for tt, ai in tieu_de_cua.items() if t.startswith(tt) or tt.startswith(t)), KHONG_RO
        )
        finding_cua.setdefault(chu, []).append(f)

    def khop(fs: list[dict[str, Any]]) -> tuple[str, ...]:
        if not fs:
            return ()
        kq = cham_run(fs, gt_path=gt_path, spec_path=spec_path, ban=Ban.CO_LO_HONG)
        return tuple(sorted(kq.chat.id_khop))

    ra: list[ChuyenGia] = []
    for s in sub:
        ai = str(s["agent_id"])
        c = dem.get(ai, Counter())
        ra.append(
            ChuyenGia(
                agent_id=ai,
                loai=loai_cua[ai],
                luot=int(s.get("luot", 0)),
                luot_rong=int(s.get("luot_rong", 0)),
                http=c["http_request"],
                shell=c["shell"],
                nop=c["submit_finding"],
                dong_khop=khop(finding_cua.get(ai, [])),
            )
        )
    goc = dem.get(ROOT, Counter())
    tong = {
        "goc_http": goc["http_request"],
        "goc_shell": goc["shell"],
        "goc_nop": goc["submit_finding"],
        "goc_khop": khop(finding_cua.get(ROOT, [])),
        "khong_ro_khop": khop(finding_cua.get(KHONG_RO, [])),
        "ca_run_khop": khop(findings),
    }
    return ra, tong


# ---------------------------------------------------------------------------------------------
# Đọc file
# ---------------------------------------------------------------------------------------------


def _ts(d: Mapping[str, Any]) -> float:
    t = d.get("ts")
    return float(t) if isinstance(t, int | float) else float("inf")


def _doc_jsonl(p: Path) -> list[dict[str, Any]]:
    return [d for _, d in _doc_jsonl_danh_so(p)]


def _doc_jsonl_danh_so(p: Path) -> list[tuple[int, dict[str, Any]]]:
    """Dòng đánh số **từ 1**, đúng số dòng `sed -n` hiện, để trích dẫn tra lại được."""
    if not p.exists():
        return []
    ra: list[tuple[int, dict[str, Any]]] = []
    for i, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if isinstance(d, dict):
            ra.append((i, d))
    return ra


def _doc_findings(run_dir: Path) -> list[dict[str, Any]]:
    p = run_dir / "findings.json"
    if not p.exists():
        return []
    x = json.loads(p.read_text(encoding="utf-8"))
    return list(x) if isinstance(x, list) else list(x.get("findings", []))


def _mo_kho(p: Path) -> sqlite3.Connection:
    # Chế độ chỉ đọc qua URI để không ghi nhầm vào kho của một run. Nó **vẫn** có thể sinh
    # `-wal` và `-shm` cạnh kho, vì kho chạy ở chế độ WAL. Một lượt review ngày 07/10/2026 bắt câu
    # cũ ở đây nói ngược lại.
    return sqlite3.connect(f"file:{p}?mode=ro", uri=True)


def _kho_kem_response(run_dir: Path, moc: float) -> list[dict[str, Any]]:
    p = run_dir / "evidence.sqlite"
    if not p.exists():
        return []

    def chu(b: Any) -> str:
        if b is None:
            return ""
        return b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)

    with _mo_kho(p) as c:
        rows = c.execute(
            """select r.id, r.ts, upper(r.method), r.path, r.body, r.blocked, r.block_reason,
                      s.status, s.body, s.ts, r.source
               from requests r left join responses s on s.request_id = r.id
               where r.ts >= ? and r.tier = 'target' order by r.id""",
            (moc,),
        ).fetchall()
    return [
        {
            "id": x[0],
            "ts": x[1],
            "method": x[2],
            "path": x[3],
            "body": chu(x[4]),
            "blocked": bool(x[5]),
            "block_reason": x[6] or "",
            "status": x[7],
            "rbody": chu(x[8]),
            "rts": x[9],
            "source": x[10],
        }
        for x in rows
    ]


# Thư mục của các đợt quét phóng từ công cụ cho người dùng, `api-agent scan` và giao diện web, cùng
# tên cũ trước khi lệnh đổi sang tiếng Anh. Run ở đó mang cùng `app`, `config_name` và
# `code_sha256` với ô nền của ma trận, nên chỉ thư mục tách được chúng. Thêm 18/11/2026 sau một
# lượt review đối chiếu plan, mục 403 `DECISIONS.md`.
THU_MUC_CONG_CU = ("scan", "quet")


def run_vampi_that(goc: Path = Path("runs")) -> list[Path]:
    """Mọi thư mục run VAmPI chạy bằng backend `agent_sdk`, theo thứ tự tên.

    Bỏ run của công cụ cho người dùng, xem `THU_MUC_CONG_CU`.
    """
    ra: list[Path] = []
    for rj in sorted(goc.glob("**/run.json")):
        if rj.relative_to(goc).parts[0] in THU_MUC_CONG_CU:
            continue
        try:
            m = json.loads(rj.read_text(encoding="utf-8")).get("meta", {})
        except ValueError:
            continue
        if m.get("backend") == "agent_sdk" and m.get("app") == "vampi":
            ra.append(rj.parent)
    return ra


# ---------------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------------


def _meta(run_dir: Path) -> dict[str, Any]:
    r: dict[str, Any] = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    return r


def bang_lap(runs: Sequence[Path]) -> list[dict[str, Any]]:
    ra: list[dict[str, Any]] = []
    for d in runs:
        r = _meta(d)
        st = float(r["meta"].get("started_at") or 0.0)
        bd = dong_truoc_run(d, st)
        sh = goi_http_cua_run(d, st)
        goi = sh.goi
        nhan = phan_loai_lap(goi)
        c = Counter(nhan)
        ra.append(
            {
                "run": str(d),
                "stop_reason": r.get("stop_reason"),
                "config": r["meta"].get("config_name"),
                "sdk": r["meta"].get("claude_agent_sdk_version"),
                "sach": bd.sach,
                "dong_truoc_run_so": bd.so_tool_call,
                "dong_truoc_run_kho": bd.kho_bang_chung,
                "request_lap_run_json": (r.get("usage") or {}).get("request_lap"),
                "http": len(goi),
                "noi_hut": sh.noi_hut,
                "khong_doc_duoc": sh.khong_doc_duoc,
                **{k: c[k] for k in NHAN},
                **ba_hinh_dang(nhan),
            }
        )
    return ra


def _main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.chan_doan")
    ap.add_argument("viec", choices=["diem_mu", "lap", "chuyen_gia"])
    ap.add_argument("runs", nargs="*", type=Path)
    a = ap.parse_args(argv)
    runs = a.runs or run_vampi_that()
    if a.viec == "lap":
        out: Any = bang_lap(runs)
    elif a.viec == "diem_mu":
        out = [quet_diem_mu(d).__dict__ for d in runs]
    else:
        gt = Path("targets/vampi/ground_truth.json")
        spec = Path("targets/vampi/openapi3.yml")
        out = []
        for d in runs:
            if not (d / "subagents.json").exists():
                continue
            cg, tong = chi_tieu_chuyen_gia(d, gt, spec)
            out.append({"run": str(d), "chuyen_gia": [c.__dict__ for c in cg], **tong})
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1, default=list)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
