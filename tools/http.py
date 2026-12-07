"""Tool HTTP: đường chính thức để agent gửi request tới mục tiêu.

Không phải con đường duy nhất, vì agent có shell và gõ được `curl`. Đó là lý do kho bằng
chứng đặt ở proxy chứ không đặt ở đây, xem `proxy/store.py`. Tool này chỉ là lớp tiện
dụng bọc quanh proxy, cộng thêm ba việc mà `curl` không tự làm:

- Nhận `as_identity` chứ không nhận header `Authorization` thô. Agent chọn *ai* gửi, không
  chọn *gửi cái gì* ở chỗ xác thực. Đây là điều kiện để phép đối chứng đổi danh tính và
  ablation một danh tính có nghĩa
- Tự làm mới token và gửi lại đúng một lần khi mục tiêu trả một mã trong `refresh_on`, mặc
  định là 401 và khai theo app ở `configs/<app>.yaml`
- Tự đánh dấu nguồn là `tool`, để câu hỏi của tuần 3, agent dùng shell vào việc gì, đếm
  được bằng một phép đếm trên SQLite

Id bằng chứng lấy từ header do addon proxy gắn vào response. Không tra ngược SQLite, vì
tra ngược thì phải đoán dòng nào là của mình và sẽ đoán sai ngay khi có hai request chạy
song song.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

from tools.budget import BudgetExhausted, BudgetTracker
from tools.identity import ANONYMOUS, IdentityManager

HEADER_SOURCE = "X-Api-Agent-Source"
HEADER_KIND = "X-Api-Agent-Kind"
HEADER_REQUEST_ID = "X-Api-Agent-Request-Id"
HEADER_RESPONSE_ID = "X-Api-Agent-Response-Id"

DEFAULT_MAX_BODY = 4_000


class HttpToolError(Exception):
    """Agent gọi sai. Nội dung viết cho model đọc và tự sửa."""


@dataclass(frozen=True, slots=True)
class HttpReply:
    """Thứ model nhận được sau một lần gửi.

    `body_preview` có thể đã bị cắt, nhưng thân đầy đủ vẫn nằm nguyên trong SQLite và tra
    được bằng `response_id`. Nhờ vậy cắt bớt cho gọn context không làm mất bằng chứng.
    """

    status: int
    headers: list[tuple[str, str]]
    body_preview: str
    body_bytes: int
    truncated: bool
    identity: str
    request_id: int | None
    response_id: int | None
    budget_notice: str | None = None

    def summary(self) -> str:
        cat = " (đã cắt bớt)" if self.truncated else ""
        dong = (
            f"{self.status}, {self.body_bytes} byte, gửi dưới danh tính {self.identity!r}, "
            f"request_id={self.request_id}, response_id={self.response_id}{cat}"
        )
        ghi_chu = self.summary_ghi_chu()
        return f"{dong}\n{ghi_chu}" if ghi_chu else dong

    def summary_ghi_chu(self) -> str:
        """Phần **văn xuôi dặn dò** của `summary`, tách khỏi phần số đo được.

        Tách ra vì `agent/tools.py` nay trả kết quả `http_request` dưới dạng JSON có cấu
        trúc: các trường đo được thành khoá riêng, còn đoạn này là một khoá `ghi_chu`. Xem
        `tools/noi_dung_ngoai.py` về lý do không nối chúng thành một đoạn văn nữa.

        Trả chuỗi rỗng khi không có gì để dặn, và bên gọi bỏ khoá đó đi.
        """
        phan: list[str] = []
        y_nghia = classify_status(self.status)
        if y_nghia:
            cho = retry_after_seconds(self.headers)
            if cho is not None:
                y_nghia = f"{y_nghia} Mục tiêu nói chờ {cho:.0f} giây (header Retry-After)."
            phan.append(y_nghia)
        if self.budget_notice:
            phan.append(self.budget_notice)
        return "\n".join(phan)


# Phân loại thất bại HTTP. Nhãn này đi vào cùng chuỗi mà model đọc.
#
# **Luật một dòng, sửa ngày 30/09/2026: code nói thứ code biết, prompt nói thứ phải làm.**
#
# Bản đầu của bảng này trộn hai thứ. Nó vừa nói mã nghĩa là gì, vừa dặn cách phân biệt nguyên nhân
# và dặn đừng kết luận gì, ví dụ "Kiểm bằng cách gọi một operation mà danh tính này chắc chắn có
# quyền" và "Đừng kết luận gì về phân quyền từ mã này". Lý do ghi lúc đó là "rẻ hơn hẳn một đoạn
# prompt dặn dò", và lý do đó đúng về token nhưng sai về phép đo.
#
# Vì sao sai: phần dặn dò là **phương pháp luận**, và nó đi qua đường tool nên nó có trong **mọi**
# cấu hình có tool, kể cả `minimal`. Mà `minimal` là cấu hình sàn, và `docs/PLAN.md` nói nếu tuần 8
# còn chỗ thì "cái đáng chạy tiếp là chỉ dẫn tối giản, vì chỉ nó trả lời được câu hỏi phương pháp
# luận có tác dụng gì". Một cấu hình sàn mà vẫn nhận phần cốt của phương pháp luận qua tool thì nó
# không phải sàn, và hiệu số đo được **nhỏ hơn** phần phương pháp luận thật sự đóng góp.
#
# Ranh giới đang dùng, và nó kiểm được: code chỉ nói thứ **code biết**, gồm mã số và nghĩa của nó
# theo HTTP, header `Retry-After` nếu có, và chuyện một response có thể do chính proxy của harness
# sinh ra. Code **không** biết nguyên nhân nào đúng trong tình huống cụ thể, nên mọi câu về cách
# phân biệt nguyên nhân và mọi câu về việc nên kết luận gì đã chuyển hết sang
# `prompts/blocks/response_misreading.md`, nơi ablation gỡ được.
#
# Xem mục ngày 30/09/2026 trong `DECISIONS.md`.
_Y_NGHIA = {
    401: "CHƯA XÁC THỰC theo HTTP.",
    403: "BỊ TỪ CHỐI theo HTTP.",
    404: "KHÔNG THẤY theo HTTP.",
    405: "SAI METHOD theo HTTP. Header `Allow` nếu có thì liệt method mà đường dẫn này nhận.",
    408: "HẾT GIỜ ở phía máy chủ.",
    429: "HẠN MỨC theo HTTP.",
    500: "LỖI MÁY CHỦ.",
    # Hai mã dưới đây là chỗ code **có** biết thêm một chuyện mà model không biết: request của
    # harness đi qua một proxy, nên một lỗi cổng có thể là của proxy chứ không của mục tiêu. Đó là
    # sự thật về đường truyền, không phải lời dặn về cách kiểm thử, nên nó ở lại đây.
    502: "LỖI CỔNG. Request này đi qua proxy của harness, nên nó có thể là lỗi proxy chứ không "
    "phải lỗi của mục tiêu.",
    503: "KHÔNG SẴN SÀNG.",
    504: "HẾT GIỜ Ở CỔNG. Cũng có thể là proxy của harness, không phải mục tiêu.",
}


def head_tail(text: str, max_chars: int) -> str:
    """Cắt giữ **cả đầu và cuối**, không chỉ đầu.

    Lấy ý từ `vendor/strix/strix/tools/output_store.py:76-124`. Strix cắt theo dòng và theo
    byte với một phần dành cho thông báo, ở đây đơn giản hơn vì thân response thường là JSON
    một dòng.

    Vì sao đáng đổi: con trỏ phân trang, tổng số bản ghi, và chuỗi lỗi SQL gần như luôn nằm
    ở **cuối** thân response. Giữ mỗi phần đầu nghĩa là một phát hiện ở ký tự 4050 biến mất,
    rồi `tools/finding.py` từ chối finding đó vì không dựng được bằng chứng, và triệu chứng
    trông như agent bỏ sót.

    Chỗ cắt nói rõ còn bao nhiêu và đọc tiếp bằng cách nào, để model không đoán.
    """
    if len(text) <= max_chars:
        return text
    bao = "\n[... đã cắt {n} ký tự ở giữa, dùng evidence_response để đọc đủ ...]\n"
    # Trừ chỗ cho chính dòng thông báo trước khi chia đôi.
    con_lai = max(2, max_chars - len(bao.format(n=len(text))))
    dau = con_lai // 2
    cuoi = con_lai - dau
    return text[:dau] + bao.format(n=len(text) - dau - cuoi) + text[len(text) - cuoi :]


def retry_after_seconds(headers: Sequence[tuple[str, str]]) -> float | None:
    """Số giây phải chờ, đọc từ header `Retry-After`.

    Nguồn ý: `vendor/strix/strix/tools/mcp/failures.py`, chỗ nó parse `Retry-After` ở cả hai
    dạng mà RFC 9110 cho phép, số giây và mốc thời gian HTTP-date.

    Đây là chỗ tôi bỏ lỡ khi viết `classify_status`: nhãn cũ bảo model "chờ rồi thử lại"
    nhưng không nói chờ **bao lâu**, trong khi chính mục tiêu đã nói trong header. Không đọc
    nó thì model đoán, và đoán ngắn quá thì ăn thêm một 429 tốn ngân sách, đoán dài quá thì
    phí thời gian của run.
    """
    for ten, gia_tri in headers:
        if ten.lower() != "retry-after":
            continue
        raw = gia_tri.strip()
        try:
            return max(0.0, float(raw))
        except ValueError:
            pass
        try:
            from email.utils import parsedate_to_datetime

            moc = parsedate_to_datetime(raw)
        except (TypeError, ValueError):
            return None
        if moc.tzinfo is None:
            moc = moc.replace(tzinfo=UTC)
        return max(0.0, (moc - datetime.now(UTC)).total_seconds())
    return None


def classify_status(status: int) -> str:
    """Một dòng giải thích mã trạng thái, hoặc chuỗi rỗng nếu nó không cần giải thích."""
    if status in _Y_NGHIA:
        return _Y_NGHIA[status]
    if 200 <= status < 300:
        return ""
    if 300 <= status < 400:
        # Chuyện "tool không tự đi theo" là sự thật về **harness**, không phải lời dặn, nên nó ở
        # lại. Phần "một 302 lặng lẽ làm hỏng phép đối chứng" là phương pháp luận và đã chuyển sang
        # `prompts/blocks/response_misreading.md`.
        return "CHUYỂN HƯỚNG. Tool không tự đi theo, có chủ ý."
    if 400 <= status < 500:
        return "LỖI PHÍA CLIENT."
    return "LỖI PHÍA MÁY CHỦ."


class HttpClient:
    def __init__(
        self,
        base_url: str,
        identities: IdentityManager,
        proxy: str | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
        source_nonce: str = "",
        budget: BudgetTracker | None = None,
        refresh_on: Sequence[int] = (401,),
    ) -> None:
        self._identities = identities
        # Mã nào thì làm mới token rồi gửi lại. Mặc định chỉ 401. Khai theo app ở
        # `configs/<app>.yaml` vì đây là tri thức về mục tiêu, không về harness: dịch vụ
        # `identity` của crAPI trả **404** khi token thiếu hoặc sai, nên trên nửa app đó nhánh
        # chỉ bắt 401 sẽ không bao giờ chạy. Xem mục `[ĐỀ XUẤT]` ngày 30/09/2026 trong
        # `DECISIONS.md`.
        self._refresh_on = frozenset(refresh_on)
        # Ngân sách đếm từ kho bằng chứng của proxy, nên nó tính cả request do agent gõ
        # `curl` trong shell. Trần theo request là đơn vị mà đề cương mục 5.2 đòi.
        self._budget = budget
        # Nonce sinh mỗi run, chỉ tiến trình này biết. Agent gõ curl trong container không
        # đọc được nó, nên không tự khai được mình là tool.
        self._source_nonce = source_nonce
        # Số lần **gửi**, không phải số lời gọi tool. Hai con số đó khác nhau đúng ở nhánh
        # `refresh_on`: một lời gọi gặp mã trong tập đó gửi hai lần nên để lại hai dòng
        # `source=tool` trong kho bằng chứng. Xem `TestDemSoLanGui` ở `tests/test_refresh_on.py`.
        self._so_lan_gui = 0
        # Số lần gửi **ném**, tức không để lại dòng nào trong kho bằng chứng. Đếm riêng chứ không
        # gộp: phép 8 của `scripts/kiem_muc9b.py` là một đẳng thức giữa `tool_sends` và số dòng
        # `source=tool`, nên một lần kết nối hỏng gộp vào `so_lan_gui` làm phép đó đỏ vì một lý
        # do không liên quan tới chokepoint. Lỗi thật, xem `TestDemSoLanGuiKhiHong`.
        self._so_lan_gui_hong = 0
        self._client = httpx.Client(
            base_url=base_url,
            proxy=proxy,
            transport=transport,
            timeout=timeout,
            # Không theo chuyển hướng: một 302 lặng lẽ làm hỏng phép đối chứng, vì hai
            # danh tính có thể bị đẩy đi hai nơi khác nhau. Để model tự quyết đi tiếp.
            follow_redirects=False,
        )

    @property
    def so_lan_gui_hong(self) -> int:
        """Số lần gửi ném, tức không có dòng nào trong kho bằng chứng tương ứng."""
        return self._so_lan_gui_hong

    @property
    def so_lan_gui(self) -> int:
        """Tổng số request đã gửi tới mục tiêu từ tool này, kể cả lần gửi lại sau khi làm mới.

        Đây là con số đem so với số dòng `source=tool` của kho bằng chứng. Số **lời gọi tool**
        không so được, vì nhánh `refresh_on` gửi hai lần cho một lời gọi.
        """
        return self._so_lan_gui

    def close(self) -> None:
        self._client.close()

    def send(
        self,
        method: str,
        path: str,
        *,
        as_identity: str,
        query: dict[str, str] | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        max_body: int = DEFAULT_MAX_BODY,
    ) -> HttpReply:
        extra = _check_headers(headers or {}, self._identities)
        if self._budget is not None:
            # Kiểm trước khi gửi. Kiểm sau thì request thứ 301 đã đi rồi.
            try:
                self._budget.check()
            except BudgetExhausted as exc:
                raise HttpToolError(
                    f"{exc}. Không gửi thêm request nào. Nộp những finding đã chứng minh "
                    f"được, rồi kết thúc."
                ) from exc

        # Lấy header trước khi gửi: danh tính sai thì hỏng ở đây, chưa request nào rời máy.
        auth = self._identities.auth_header(as_identity)

        reply = self._send_once(method, path, query, json_body, extra, auth)

        if reply.status_code in self._refresh_on and as_identity != ANONYMOUS:
            # Token hết hạn là chuyện thường trong một run dài. Làm mới và gửi lại đúng
            # một lần. Nếu vẫn hỏng thì đó là kết quả thật, có thể chính là một finding.
            #
            # Tập mã đến từ cấu hình app chứ không hardcode, vì mã mà một API dùng để nói
            # "token của bạn không dùng được" khác nhau theo mục tiêu. Đo được trên crAPI:
            # dịch vụ `identity` trả **404** cho token thiếu hoặc sai, và trả 401 cho một
            # đường dẫn không tồn tại, tức đảo đúng hai mã so với kỳ vọng.
            #
            # Giá của việc thêm một mã vào tập này: mọi response mang mã đó cũng kéo theo một
            # lần đăng nhập cộng một lần gửi lại. `RunMeta.refresh_on` ghi tập này vào
            # `run.json` chính vì thế, nó đổi số request của run.
            #
            # Kiểm trần **lại** trước khi gửi lần hai. Trước đó một lời gọi tool kiểm trần
            # đúng một lần rồi gửi tới ba request: lần đầu, request làm mới token, và lần
            # gửi lại. Nghĩa là trần vượt được khoảng ba lần, và `usage.requests` đọc từ kho
            # bằng chứng sẽ lớn hơn `max_requests` trong cùng một `run.json`.
            if self._budget is not None:
                try:
                    self._budget.check()
                except BudgetExhausted as exc:
                    # Nêu `request_id` của lần gửi đầu: dòng bằng chứng đó **đã** nằm trong
                    # SQLite và đã trả tiền ngân sách, nên bỏ nó đi là mất một request đã mua.
                    # Chuyện này xảy ra đúng một lần mỗi run, ở request cuối.
                    # Hai id đọc từ header mà proxy gắn vào response, cùng đường mà
                    # `_to_reply` dùng. Thiếu header nghĩa là request không đi qua proxy, và
                    # lúc đó `None` là thông tin đúng chứ không phải chỗ để đoán.
                    raise HttpToolError(
                        f"{exc}. Lần gửi đầu nhận {reply.status_code} và không còn ngân "
                        f"sách để làm mới token rồi gửi lại. Lần gửi đầu vẫn dùng được làm "
                        f"bằng chứng: request_id={_int_header(reply, HEADER_REQUEST_ID)}, "
                        f"response_id={_int_header(reply, HEADER_RESPONSE_ID)}."
                    ) from exc
            auth = self._identities.refresh(as_identity)
            reply = self._send_once(method, path, query, json_body, extra, auth)

        notice = self._budget.notice() if self._budget is not None else None
        return _to_reply(reply, as_identity, max_body, notice)

    def _send_once(
        self,
        method: str,
        path: str,
        query: dict[str, str] | None,
        json_body: Any,
        extra: dict[str, str],
        auth: str | None,
    ) -> httpx.Response:
        send_headers = dict(extra)
        if self._source_nonce:
            send_headers[HEADER_SOURCE] = self._source_nonce
            send_headers[HEADER_KIND] = "tool"
        if auth is not None:
            send_headers["Authorization"] = auth
        # Tăng bộ đếm **sau** khi `request` trả về. Tăng trước thì nó đếm lần **thử**, và một
        # lần kết nối hỏng vào bộ đếm mà không vào kho bằng chứng, làm phép 8 đỏ sai lý do.
        try:
            ra = self._client.request(
                method.upper(), path, params=query, json=json_body, headers=send_headers
            )
        except Exception:
            self._so_lan_gui_hong += 1
            raise
        finally:
            # **Không giữ cookie giữa hai lần gửi.** httpx mặc định giữ một hũ cookie cho cả
            # client, tức cho **mọi** danh tính. Đo ngày 02/12/2026 trên DVAPI: đăng nhập trả
            # `Set-Cookie: auth=<token>`, và mọi request sau đó, kể cả request mang danh tính khác
            # hay ẩn danh, đều gửi kèm cookie ấy. Proxy ghi request ẩn danh thành `unknown`, cửa
            # gác từ chối `unknown` trong cặp đối chứng, và endpoint nào đọc cookie thì request
            # "ẩn danh" thực ra đã đăng nhập. Agent muốn gửi cookie thì đặt header `Cookie` tường
            # minh. Strix cũng không giữ cookie ngầm: mỗi request dựng từ header agent khai,
            # `vendor/strix/strix/tools/proxy/tools.py:382` và `caido_api.py:312`.
            self._client.cookies.clear()
        self._so_lan_gui += 1
        return ra


def _check_headers(headers: dict[str, str], identities: IdentityManager) -> dict[str, str]:
    """Chặn hai đường đưa credential vào ngoài `as_identity`.

    Đường thứ hai là đường lách thật đã tìm ra: đọc token từ kho bằng chứng rồi gửi nó qua
    một header khác, ví dụ `X-Auth-Token`. Nhiều API nhận đúng header đó, nên khác biệt trong
    response là thật, chỉ có nguyên nhân là giả, và một finding BOLA bịa vượt được cả năm
    phép kiểm của `tools/finding.py`.
    """
    for name, value in headers.items():
        if name.lower().startswith("x-api-agent-"):
            # Header đánh dấu nguồn của harness. Đặt được nó nghĩa là tự khai mình là
            # `infra`, mà `infra` không ăn vào trần ngân sách, tức trần thành vô hạn. Trước
            # đó chuyện này chỉ thoát nhờ may: httpx giữ cả hai bản khác hoa thường và addon
            # tình cờ lấy bản cuối. Một lớp bảo vệ dựa vào thứ tự duyệt không phải lớp bảo vệ.
            raise HttpToolError(
                f"không được tự đặt header {name!r}. Tiền tố X-Api-Agent- dành cho harness "
                f"dùng để phân biệt request của tool với request của shell"
            )
        if name.lower() == "authorization":
            raise HttpToolError(
                "không được tự đặt header Authorization. Dùng tham số as_identity để chọn "
                "danh tính. Proxy cũng sẽ chặn request mang Authorization không khớp danh "
                "tính nào đang quản lý"
            )
        if identities.contains_secret(str(value)):
            raise HttpToolError(
                f"header {name!r} mang credential của một danh tính đang quản lý. Đưa "
                f"credential qua tham số as_identity, đừng gửi nó ở chỗ khác. Gửi ở chỗ khác "
                f"làm phép đối chứng đổi danh tính mất nghĩa, và proxy cũng sẽ chặn"
            )
    return dict(headers)


def _to_reply(
    resp: httpx.Response, identity: str, max_body: int, budget_notice: str | None = None
) -> HttpReply:
    raw = resp.content or b""
    text = raw.decode("utf-8", errors="replace")
    truncated = len(text) > max_body
    return HttpReply(
        status=resp.status_code,
        headers=[(k, v) for k, v in resp.headers.multi_items()],
        body_preview=head_tail(text, max_body),
        body_bytes=len(raw),
        truncated=truncated,
        identity=identity,
        request_id=_int_header(resp, HEADER_REQUEST_ID),
        response_id=_int_header(resp, HEADER_RESPONSE_ID),
        budget_notice=budget_notice,
    )


def _int_header(resp: httpx.Response, name: str) -> int | None:
    """Thiếu header thì trả None chứ không đoán.

    Thiếu nghĩa là request không đi qua proxy, và lúc đó nói "không có id" là thông tin
    đúng và đáng báo động, còn bịa ra một số thì làm hỏng cả chuỗi bằng chứng.
    """
    raw = resp.headers.get(name)
    if raw is None:
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value or None
