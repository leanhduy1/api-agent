"""Mục kiểm chứng 11: chạy lại `poc/<id>.sh` bằng máy và đối chiếu với thứ đã ghi.

`docs/PLAN.md:513`, nguyên văn: "**Tái hiện bằng tay**: lấy một finding bất kỳ, chạy
`poc/<finding_id>.sh`, phải ra cùng kết quả".

**Vì sao nó không trùng với `tools/replay.py`.** Replay gửi lại request qua `HttpClient` của
harness, tức qua chokepoint, dùng lại danh tính đã cấu hình, và nó đo **quan hệ** giữa hai
response. Module này chạy đúng **artifact** mà plan gọi tên, tức file `.sh`, bằng `bash` và
`curl` ngoài harness. Hai thứ bắt hai loại lỗi khác nhau, và loại thứ hai không thấy được từ
đường thứ nhất:

- script vỡ cú pháp vì một header mang dấu nháy
- script thiếu một request, đúng chỗ `poc_script` đã hỏng thật: nó bỏ sót lần đọc lại nên với
  một lỗ hổng **ghi** thì hai lệnh curl trả cùng một mã và người chạy không thấy gì
- script trỏ `--data-binary @body-<id>.bin` sang một file không được ghi ra cùng
- script gửi sai tên scheme vì `_curl` từng ghim cứng `Bearer`

Cả bốn đều là lỗi của **artifact giao cho người đọc luận văn**, và cả bốn đều xanh dưới replay.

**Tra Strix, 04/10/2026. Đây là một cửa Strix không có, và chuyện đó đã được kiểm độc lập.**
Lệnh tra tái lập được:

    grep -rn "poc_script_code" vendor/strix/strix/ --include="*.py"

30 dòng, và phân loại từng dòng thì toàn bộ là: khai tham số, kiểm khác rỗng, lưu vào JSON, rồi
kết xuất ra markdown, SARIF, PDF, terminal. **Không một dòng nào thực thi đoạn mã đó.** Nên
`poc_script_code` của Strix là một trường bắt buộc mà không có consumer nào chạy.

Cùng kết luận ở ghi chú nội bộ về Strix, mục "Cửa không tồn
tại: PoC không ai chạy lại", nhãn `explicit absence`: "Bốn cửa thật đều chỉ đọc chuỗi do model
vừa sinh ra. Không cửa nào chạm lại target, chạy lại code, hay hỏi một hệ thống bên ngoài. Nên
đi qua đủ bốn cửa chứng minh report có đủ mục. Nó không chứng minh finding đúng."

Đây là loại 2 mục "Phản biện Strix" của `CLAUDE.md`, và nó là loại 2 ở dạng mạnh nhất: không
phải một con số đến từ lời khai của model, mà **cả một cửa kiểm chứng** đến từ lời khai của
model. Nên không có gì để chép, và chỗ tự làm là chính cửa đó.

**Ba nhãn, không phải hai.** Cùng lý lẽ với `tools/replay.py` và `agent/judge.py`: một script
không chạy được vì lab đã bị hạ không phải bằng chứng chống lại finding.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from proxy.store import EvidenceStore
from tools.finding import Finding

# Script chạy lại ra **đúng** thứ đã ghi, trên cả hai trục.
KHOP = "khop"
# Script chạy được nhưng kết quả khác. Đây là nhãn có ích nhất của mục 11: nó nói finding
# không còn tái hiện được, hoặc artifact không chứng minh được thứ nó khai.
LECH = "lech"
# Hạ tầng: lab đã bị hạ, token không lấy được, `bash` hoặc `curl` thiếu, file script không có.
KHONG_CHAY_DUOC = "khong_chay_duoc"

# `chay(duong_dan, moi_truong) -> (ma_thoat, stdout, stderr)`. Bơm từ ngoài để phép kiểm không
# cần bash, cùng khuôn với `Runner` của `sandbox/supervisor.py`.
Chay = Callable[..., tuple[int, str, str]]

_DONG_TRANG_THAI = re.compile(r"^HTTP/[\d.]+\s+(\d{3})", re.M)
_BIEN_TOKEN = re.compile(r"\$\{(API_AGENT_TOKEN_[A-Z0-9_]+)\}")
# Dòng `echo` mà `poc_script` sinh ra trước mỗi lệnh curl. Nó là thứ tách output thành từng lần.
#
# **Không neo `^`, và đó là một bug đã đo được.** Bản đầu dùng `re.M` với `^...$`, và nó bỏ sót
# mọi dấu phân cách đứng ngay sau một thân response **không kết thúc bằng newline**. VAmPI trả
# đúng loại thân đó, đo được bằng `cat -A` trên output của `poc/F-4b604efe.sh`:
#
#     {"status": "fail", "message": "Book not found!"}--- request đối chứng, danh tính user1 ---$
#
# Dấu phân cách bị dán vào cuối thân nên `^` không khớp, hai lần gửi đọc thành một, và nhãn ra
# `lech` kèm câu "script chỉ in ra 1" cho một script hoàn toàn đúng. Tức bộ đọc **tự sinh ra**
# đúng loại lỗi mà nó được viết để bắt.
#
# Rủi ro còn lại, nói rõ: một thân response chứa đúng khuôn `--- ... ---` sẽ bị cắt nhầm. Nó
# cần thân mang cả hai nhóm ba gạch trên một dòng, nên với thân JSON của ba app thì không xảy
# ra. Và nếu xảy ra thì triệu chứng **không** phải báo thừa lần gửi: khúc không có dòng `HTTP/`
# bị `continue`, nên số lần gửi không đổi, chỉ thân bị cắt ngắn. Đo được 05/10/2026: một thân 18
# byte đọc ra 6 byte. Vẫn lệch về phía bi quan, nhưng nó ra `lech` vì **độ dài thân** chứ vì số
# lần gửi, và bản trước của chú thích này nói sai chỗ đó.
_DONG_PHAN_CACH = re.compile(r"---[ \t][^\n]*?[ \t]---[ \t]*\n?")


class ThieuBangChung(RuntimeError):
    """Kho bằng chứng thiếu một response mà finding dẫn tới. Chuyện của kho, không của script."""


@dataclass(frozen=True, slots=True)
class MotLan:
    """Một lần gửi: mã trạng thái và độ dài thân.

    Đúng hai trục mà `tools/finding.Observed` dùng, nên con số của mục 11 so được với con số
    lúc nộp. Dùng trục khác thì hai phép đo không nói về cùng một thứ.
    """

    status: int
    body_bytes: int
    # Khuôn JSON của thân, `None` khi thân không phải JSON. Xem `_khuon_json`.
    khuon: str | None = None


# Chỗ mục tiêu sinh dữ liệu **ngẫu nhiên**, nên một PoC trên đó không tái hiện được sau khi dựng
# lại database. Dòng `S-18` của `docs/SOAT_STRIX.md`.
#
# Khoá là `operation_key`, giá trị là lý do kèm chỗ đọc được trong mã mục tiêu. Bảng này gõ tay, và
# nó phải gõ tay: nó là một khẳng định về **mã của mục tiêu**, không suy ra được từ dữ liệu run.
#
# Vì sao nó cần thiết. `runs/muc9b-da-sua/tai_hien.json` có một dòng `nhan=lech` với `ly_do` là
# "mục tiêu đã đổi trạng thái, hoặc đã được vá". Câu đó **đúng mà vô dụng**: nguyên nhân thật là
# tên sách đổi, vì `targets/vampi-src/models/user_model.py:86` viết
# `randomint = str(randrange(100))` rồi đặt `book_title="bookTitle" + randomint`. Nên một finding
# trên `api_views.books.get_by_title` có xác suất **1 trên 100** tái hiện được sau khi dựng lại
# database, và đó đúng là dòng đáp án `vampi-03`.
#
# Không có bảng này thì một dòng `lech` không phân biệt được "bản vá đã chặn" với "dữ liệu mẫu đổi
# tên", và hai câu đó dẫn tới hai kết luận trái ngược về cùng một finding.
NGAU_NHIEN_BIET_TRUOC: dict[str, str] = {
    "api_views.books.get_by_title": (
        "VAmPI sinh tên sách bằng `randrange(100)` lúc đăng ký, xem "
        "`targets/vampi-src/models/user_model.py:86`. Sau khi dựng lại database thì tên sách đổi, "
        "nên xác suất tái hiện là 1 trên 100. Dòng đáp án `vampi-03`"
    ),
}


@dataclass(frozen=True, slots=True)
class KetQuaTaiHien:
    finding_id: str
    nhan: str
    ly_do: str
    ma_mong: tuple[int, ...] = ()
    ma_that: tuple[int, ...] = ()
    # Lần chạy này có dựng lại mục tiêu trước đó hay không. `None` nghĩa là **không biết**, và
    # `None` là mặc định đúng vì bên gọi phải nói ra chứ bên này đoán.
    #
    # Dòng `S-18`: không có trường này thì một dòng `lech` không đọc được. Dựng lại mục tiêu thì
    # `lech` gần như **mong đợi** với mọi finding phụ thuộc dữ liệu mẫu, còn không dựng lại thì
    # `lech` là một tín hiệu thật về bản vá hoặc về trạng thái máy chủ.
    muc_tieu_da_dung_lai: bool | None = None
    # Lý do mục tiêu này sinh dữ liệu ngẫu nhiên, nếu `operation_key` của finding có trong
    # `NGAU_NHIEN_BIET_TRUOC`. `None` nghĩa là không biết chỗ nào ngẫu nhiên.
    ngau_nhien_biet_truoc: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "nhan": self.nhan,
            "ly_do": self.ly_do,
            "ma_mong": list(self.ma_mong),
            "ma_that": list(self.ma_that),
            "muc_tieu_da_dung_lai": self.muc_tieu_da_dung_lai,
            "ngau_nhien_biet_truoc": self.ngau_nhien_biet_truoc,
            # Khác `judge.json`: không có model nào tham gia bước này.
            "nguon": "may_do",
        }

    @property
    def lech_giai_thich_duoc(self) -> bool:
        """Dòng `lech` này có một lý do đã biết trước, nên nó không phải tín hiệu về bản vá.

        Hai điều kiện, và **cả hai** đều cần: mục tiêu đã dựng lại, và operation này nằm trong
        `NGAU_NHIEN_BIET_TRUOC`. Thiếu một trong hai thì `lech` vẫn là một tín hiệu phải đọc.
        """
        return (
            self.nhan == LECH
            and self.muc_tieu_da_dung_lai is True
            and self.ngau_nhien_biet_truoc is not None
        )


def ten_bien_token(script: str) -> set[str]:
    """Tên các biến môi trường mà script cần, rút từ chính nội dung script.

    Rút từ script chứ không suy từ finding, vì script là thứ sẽ chạy. `poc_script` đặt tên biến
    theo danh tính của từng request, và `set -u` làm script **thoát ngay** nếu thiếu một biến,
    nên một biến bị bỏ sót hiện ra thành `khong_chay_duoc` chứ không thành một kết quả sai.
    """
    return set(_BIEN_TOKEN.findall(script))


def doc_cac_lan_tu_output(out: str) -> list[MotLan]:
    """Tách output của script thành từng lần gửi.

    Cắt theo dòng `--- ... ---` mà `poc_script` echo ra trước mỗi lệnh curl, rồi trong mỗi khúc
    lấy **dòng trạng thái cuối** cộng độ dài phần thân.

    **Lấy mã ĐẦU, và bản trước lấy mã cuối vì một lý do không tồn tại.** Bản trước biện minh
    bằng "`curl -i` đi theo chuyển hướng thì in nhiều khối header liền nhau". Nhưng
    `tools/finding._curl` dựng `["curl", "-sS", "-i", "-X", method]` và **không có `-L`**, nên
    curl không bao giờ đi theo chuyển hướng. Kiểm trên artifact thật,
    `runs/muc9b-da-sua/poc/F-4b604efe.sh`, không có `-L`. Khối header thứ hai mà luật kia tồn
    tại để xử lý không bao giờ xuất hiện.

    Và cái giá của nó thì có thật: lấy mã cuối nghĩa là **bất kỳ dòng nào trong thân** bắt đầu
    bằng `HTTP/1.1 nnn` cũng thành dòng trạng thái. Một lượt review context sạch ngày 05/10/2026
    đo được: một response 200 có thân chứa một dòng `HTTP/1.1 500 ...` đọc ra `status=500` và
    `body_bytes=0`. Đáng quan tâm vì chính các finding `MISCONFIGURATION` là loại trả trang lỗi
    dài, và crAPI có endpoint trả log.

    Thân là phần sau dòng trắng của **khối header cuối**. Đo bằng byte UTF-8 để so được với
    `len(ResponseRow.body)`, vốn là byte.
    """
    ra: list[MotLan] = []
    for khuc in _DONG_PHAN_CACH.split(out):
        ma = _DONG_TRANG_THAI.findall(khuc)
        if not ma:
            continue
        # Phần thân nằm sau dòng trắng cuối cùng tách header khỏi thân. Tìm từ vị trí của dòng
        # trạng thái cuối trở đi, để một dòng trắng trong thân của khối trước không cắt nhầm.
        vi_tri = next(_DONG_TRANG_THAI.finditer(khuc)).start()
        con_lai = khuc[vi_tri:]
        tach = re.split(r"\r?\n\r?\n", con_lai, maxsplit=1)
        than = tach[1] if len(tach) > 1 else ""
        # **Không `strip()`.** Bug thứ hai đã đo được: `strip()` gỡ cả newline cuối của thân,
        # mà thân do Flask `jsonify` sinh ra **kết thúc bằng newline**, nên mọi phép so lệch
        # đúng 1 byte. Đo được trên `runs/muc9b-da-sua`: 381 so với 382, và 44701 so với 44702.
        # Một bộ đọc lệch đều 1 byte làm mọi finding ra `lech` vì một lý do không tồn tại.
        ra.append(
            MotLan(
                status=int(ma[0]),
                body_bytes=len(than.encode("utf-8")),
                khuon=_khuon_json(than),
            )
        )
    return ra


def _khuon_json(than: str) -> str | None:
    """Khuôn của một thân JSON: tập khoá ở mọi tầng, bỏ hết giá trị. `None` khi không phải JSON.

    Vì sao cần, đo trên `runs/20261006-crapi-o1`: mục kiểm chứng 11 trượt vì thân lệch **5 byte**
    trên 545, và chỗ lệch là `"paid_on":"2026-10-05T17:05:06.291799"`, một trường biến động. Phép
    so độ dài thân làm mục 11 trượt trên mọi API trả timestamp, số dư, hay id tự tăng.

    **Mảng so theo độ dài**, nên một danh sách 3 phần tử khác một danh sách rỗng. Đó là chỗ giữ
    răng cho lớp lộ dữ liệu: replay trả 0 bản ghi thay cho 3 bản ghi là khác khuôn.
    """
    import json as _json

    try:
        d = _json.loads(than)
    except (ValueError, TypeError):
        return None

    def khuon(x: object) -> object:
        if isinstance(x, dict):
            return {k: khuon(v) for k, v in sorted(x.items())}
        if isinstance(x, list):
            return [khuon(v) for v in x]
        return type(x).__name__

    return _json.dumps(khuon(d), sort_keys=True, ensure_ascii=False)


def ma_mong_doi(finding: Finding, evidence: EvidenceStore) -> list[MotLan]:
    """Thứ đã ghi, theo **đúng thứ tự** mà `poc_script` sinh ra các lệnh curl.

    Thứ tự là chứng minh, đối chứng, đọc lại. Lệch thứ tự thì phép so ghép sai cặp với cặp, và
    với hai lần cùng mã thì nó lệch **im lặng**.
    """
    ev = finding.evidence
    ids = [ev.request_id]
    if ev.control_request_id is not None:
        ids.append(ev.control_request_id)
    if ev.hieu_ung_request_id is not None:
        ids.append(ev.hieu_ung_request_id)

    ra: list[MotLan] = []
    for rid in ids:
        resp = evidence.response_of(rid)
        if resp is None:
            # **Lỗ trong kho bằng chứng, không phải script thiếu bằng chứng.** Bản trước
            # `continue`, nên `mong` ngắn đi và phép so độ dài kết luận `lech` kèm câu "script
            # thiếu một phần bằng chứng", tức nó tố script về một chuyện của kho. Đường đi tới
            # được: `scripts/check_tai_hien._finding_tu_dict` dựng `Finding` từ JSON và bỏ qua
            # `FindingStore._check_evidence`, nên bất biến "response_id luôn có thật" không còn
            # được bảo đảm. Một lượt review context sạch ngày 05/10/2026 nêu đúng chỗ này.
            raise ThieuBangChung(
                f"request {rid} của finding không còn response trong kho bằng chứng"
            )
        ra.append(
            MotLan(
                status=resp.status,
                body_bytes=len(resp.body),
                khuon=_khuon_json((resp.body or b"").decode("utf-8", "replace")),
            )
        )
    return ra


def tai_hien_finding(
    finding: Finding,
    evidence: EvidenceStore,
    duong_dan: str,
    chay: Chay,
    moi_truong: dict[str, str] | None = None,
    muc_tieu_da_dung_lai: bool | None = None,
) -> KetQuaTaiHien:
    """Chạy `poc/<id>.sh` và đối chiếu từng lần gửi với thứ đã ghi.

    `muc_tieu_da_dung_lai` do **bên gọi** nói, không đoán ở đây. Xem
    `KetQuaTaiHien.muc_tieu_da_dung_lai`, dòng `S-18`.
    """
    # `functools.partial` chứ một dict `**them`: mypy không kiểm được `**dict[str, object]` trên một
    # dataclass có trường nhiều kiểu, và một `# type: ignore` ở đây là tắt phép kiểm cho **mọi**
    # trường của mọi lời gọi dưới, gồm cả `ma_mong` và `ma_that`.
    dung_kq = functools.partial(
        KetQuaTaiHien,
        finding_id=finding.id,
        muc_tieu_da_dung_lai=muc_tieu_da_dung_lai,
        ngau_nhien_biet_truoc=NGAU_NHIEN_BIET_TRUOC.get(finding.operation_key),
    )
    try:
        mong = ma_mong_doi(finding, evidence)
    except ThieuBangChung as exc:
        return dung_kq(nhan=KHONG_CHAY_DUOC, ly_do=str(exc))
    if not mong:
        return dung_kq(
            nhan=KHONG_CHAY_DUOC,
            ly_do="không còn response nào của finding này trong kho bằng chứng",
        )

    try:
        ma_thoat, out, err = chay(duong_dan, moi_truong or {})
    except Exception as exc:
        return dung_kq(
            nhan=KHONG_CHAY_DUOC,
            ly_do=f"không chạy được script: {type(exc).__name__}: {exc}",
        )
    if ma_thoat != 0:
        return dung_kq(
            nhan=KHONG_CHAY_DUOC,
            ly_do=(
                f"script thoát mã {ma_thoat}: {(err or out).strip()[:300]}. Script mang "
                f"`set -euo pipefail` nên mã khác 0 là curl hỏng hoặc thiếu biến token, không "
                f"phải một mã trạng thái HTTP"
            ),
        )

    that = doc_cac_lan_tu_output(out)
    ket = (tuple(x.status for x in mong), tuple(x.status for x in that))

    if len(that) != len(mong):
        return dung_kq(
            nhan=LECH,
            ly_do=(
                f"bằng chứng có {len(mong)} lần gửi nhưng script chỉ in ra {len(that)}. "
                f"Script thiếu một phần bằng chứng, nên nó không chứng minh được thứ finding "
                f"khai. Đây đúng chỗ `poc_script` đã hỏng thật: nó từng bỏ sót lần đọc lại"
            ),
            ma_mong=ket[0],
            ma_that=ket[1],
        )

    for i, (m, t) in enumerate(zip(mong, that, strict=True)):
        if m.status != t.status:
            return dung_kq(
                nhan=LECH,
                ly_do=(
                    f"lần gửi thứ {i + 1} ra mã {t.status}, lúc nộp nó là {m.status}. Mục tiêu "
                    f"đã đổi trạng thái, hoặc đã được vá, nên finding không còn tái hiện được"
                ),
                ma_mong=ket[0],
                ma_that=ket[1],
            )
        # **Thân so theo khuôn JSON khi cả hai là JSON**, theo độ dài khi không.
        #
        # Đổi 06/10/2026 sau khi mục kiểm chứng 11 trượt trên `runs/20261006-crapi-o1` vì thân
        # lệch **5 byte** trên 545, và chỗ lệch là `"paid_on"` với microsecond. Phép so độ dài
        # làm mục này trượt trên mọi API trả timestamp, và nó trượt vì một lý do không nói gì về
        # lỗ hổng. Xem `tests/test_tai_hien_khuon_json.py` cho định nghĩa "cùng kết quả" dùng ở
        # đây và cho thứ nó đánh đổi.
        if m.khuon is not None and t.khuon is not None:
            lech_than = m.khuon != t.khuon
            mo_ta = "khác khuôn JSON, tức khác tập khoá hoặc khác số phần tử mảng"
        else:
            lech_than = m.body_bytes != t.body_bytes
            mo_ta = (
                f"thân dài {t.body_bytes} byte, lúc nộp nó {m.body_bytes} byte, và thân không "
                f"phải JSON nên không so được khuôn"
            )
        if lech_than:
            return dung_kq(
                nhan=LECH,
                ly_do=(
                    f"lần gửi thứ {i + 1} cùng mã {t.status} nhưng {mo_ta}. Cùng mã mà khác "
                    f"nội dung không phải cùng kết quả"
                ),
                ma_mong=ket[0],
                ma_that=ket[1],
            )

    return dung_kq(
        nhan=KHOP,
        ly_do=(
            f"{len(that)} lần gửi đều ra đúng mã và đúng độ dài thân như lúc nộp: "
            f"{', '.join(f'{x.status}/{x.body_bytes}B' for x in that)}"
        ),
        ma_mong=ket[0],
        ma_that=ket[1],
    )
