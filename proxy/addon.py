"""Addon mitmproxy. Chokepoint của mọi traffic đi ra trong một run.

Mỏng có chủ ý. Mọi luật nằm ở `proxy/policy.py` và mọi việc ghi nằm ở `proxy/store.py`,
nên file này chỉ nối dây. Cái gì test được thì đã nằm ở hai file kia.

Chạy:

    mitmdump -s proxy/addon.py --set block_global=false

Cấu hình qua biến môi trường, vì `mitmdump` không truyền tham số vào script:

- `API_AGENT_EVIDENCE_DB`: đường dẫn file SQLite của run
- `API_AGENT_SERVERS`: các server URL của đặc tả, ngăn bằng dấu phẩy
- `API_AGENT_IDENTITIES`: đường dẫn file JSON ánh xạ header `Authorization` sang tên
  danh tính. Không đặt thì mọi request mang `Authorization` đều bị chặn

Giới hạn đã biết ở chặng 1: container đi qua proxy bằng biến `http_proxy`, nên
`curl --noproxy` và socket thuần lách được. Chặng 3 siết bằng iptables REDIRECT. Xem mục
kiểm chứng 12 của `docs/PLAN.md`.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from proxy.policy import (
    TIER_TARGET,
    Decision,
    Identities,
    allowlist_from_servers,
    check_authorization,
    check_target,
    doi_allowlist_khong_rong,
)
from proxy.store import EvidenceStore

# Khoá tự đặt trên flow.metadata để nối request với response của chính nó.
log = logging.getLogger(__name__)

META_REQUEST_ID = "api_agent_request_id"

# Proxy gắn id bằng chứng vào response trả về. Nhờ vậy tool HTTP biết ngay id của request
# vừa gửi mà không phải tra ngược SQLite và đoán xem dòng nào là của mình, chuyện sẽ sai
# ngay khi có hai request chạy song song.
# Loại request, chỉ đọc sau khi nonce đã khớp. Nonce chứng minh request đến từ harness, còn
# loại thì phân biệt request dò (`tool`) với request hạ tầng (`infra`, tức đăng nhập và làm
# mới token). Ngân sách chỉ đếm request dò.
HEADER_KIND = "X-Api-Agent-Kind"

HEADER_REQUEST_ID = "X-Api-Agent-Request-Id"
HEADER_RESPONSE_ID = "X-Api-Agent-Response-Id"


def _da_lap_ket_noi(flow: Any) -> bool:
    """Bắt tay TCP tới mục tiêu đã xong hay chưa, đọc từ `flow.server_conn`.

    `True` nghĩa là request **đã tới** mục tiêu, nên một flow chết ở trạng thái đó là *"mục tiêu
    không trả lời"*. `False` nghĩa là chưa nối được, tức mục tiêu chết hoặc mạng hỏng.

    **Chiều an toàn là `False`**, và nó quyết định nhãn: thiếu thuộc tính, `server_conn` là `None`,
    hay bất kỳ lỗi nào khi đọc đều cho `loi` chứ `timeout`. Lý do: `loai="timeout"` là nhãn **mở
    cửa** cho căn cứ `treo_doi_chung` ở `tools/finding.py`, nên đoán sai về phía mở cửa là tạo một
    bằng chứng từ một sự cố hạ tầng. `mitmproxy/connection.py:290` khai
    `timestamp_tcp_setup: float | None`.
    """
    try:
        sc = getattr(flow, "server_conn", None)
        return getattr(sc, "timestamp_tcp_setup", None) is not None
    except Exception:
        return False


class EvidenceAddon:
    def __init__(
        self,
        store: EvidenceStore,
        servers: list[str],
        identities: Identities | IdentityFile,
        response_factory: Callable[[int, str], Any] | None = None,
        source_nonce: str = "",
    ) -> None:
        self._store = store
        self._allowlist = allowlist_from_servers(servers)
        # Nổ ở đây, lúc dựng addon, chứ để run đi tới cuối rồi ra 0 request. Xem
        # `doi_allowlist_khong_rong` về hình dạng của chỗ hỏng, dòng `W-39`.
        doi_allowlist_khong_rong(self._allowlist, servers)
        self._identities = identities
        self._response_factory = response_factory or _mitmproxy_response
        # Nonce sinh mỗi run, chỉ tiến trình harness biết. Không có nó thì agent chỉ cần
        # `curl -H 'X-Api-Agent-Source: tool'` là tự khai mình là tool, và con số "agent
        # dùng shell vào việc gì" của tuần 3 không chống được đối thủ.
        self._source_nonce = source_nonce

    def request(self, flow: Any) -> None:
        req = flow.request
        headers = [(k, v) for k, v in req.headers.items(multi=True)]
        auth = req.headers.get("Authorization")
        cookie = req.headers.get("Cookie")

        than = req.content or b""
        decision = self._evaluate(
            req.pretty_host,
            req.port,
            auth,
            cookie,
            headers,
            method=req.method,
            has_body=bool(than),
        )
        identity = decision.identity if decision.allowed else None

        # Ghi có thể hỏng, nhưng lệnh chặn thì không được hỏng theo. mitmproxy nuốt mọi
        # exception ném ra từ hook này, nên một lỗi ghi sẽ lặng lẽ biến một request đáng
        # chặn thành một request đi thẳng ra ngoài.
        try:
            request_id: int | None = self._store.record_request(
                method=req.method,
                url=req.pretty_url,
                host=req.pretty_host,
                port=req.port,
                path=req.path,
                identity=identity,
                headers=headers,
                body=req.content or b"",
                source=self._source_of(headers),
                tier=decision.tier,
                blocked=not decision.allowed,
                block_reason=decision.reason,
            )
        except Exception:
            request_id = None
        flow.metadata[META_REQUEST_ID] = request_id

        # Gỡ header đánh dấu **sau** khi đã dùng nó để tính nguồn, **trước** khi request rời
        # proxy. Không gỡ thì nonce của run đi tới mục tiêu. Mục tiêu nào phản chiếu header
        # vào thân response, chuyện thường gặp ở endpoint debug và trang lỗi, là nonce nằm
        # trong `responses.body`, và model đọc lại được bằng `evidence_response`. Có nonce
        # rồi thì shell tự khai `infra`, mà `infra` không bị đếm vào trần, tức ngân sách
        # thành vô hạn. `identities.redact()` không che được vì nó chỉ biết token danh tính.
        for ten in list(req.headers.keys()):
            if ten.lower().startswith("x-api-agent-"):
                del req.headers[ten]

        if not decision.allowed:
            # Trả 403 tại chỗ, request không bao giờ rời proxy. Thân response nói rõ lý do
            # để model đọc được và tự sửa, giống luật của tools/registry.py.
            flow.response = self._response_factory(403, decision.reason)

    def response(self, flow: Any) -> None:
        request_id = flow.metadata.get(META_REQUEST_ID)
        if request_id is None:
            return
        resp = flow.response
        # `resp.content` đã được mitmproxy giải nén. Giữ nguyên header `Content-Encoding`
        # bên cạnh thân đã giải nén thì kho bằng chứng tự mâu thuẫn, và người đọc lại DB
        # sau này không biết tin cái nào.
        body, resp_headers = _decoded_body(resp)
        try:
            response_id = self._store.record_response(
                request_id=int(request_id),
                status=resp.status_code,
                headers=resp_headers,
                body=body,
            )
        except Exception:
            # mitmproxy nuốt exception từ hook. Không bọc thì hai header id không được gắn,
            # `tools/http.py` nhận None, và model không nộp được finding mà không hiểu vì sao.
            log.exception("khong ghi duoc response cho request_id=%s", request_id)
            return
        resp.headers[HEADER_REQUEST_ID] = str(request_id)
        resp.headers[HEADER_RESPONSE_ID] = str(response_id)

    def error(self, flow: Any) -> None:
        r"""Ghi kết cục khi một flow chết mà chưa có response.

        **Addon trước hôm nay có đúng hai hook, `request` và `response`.** Nên mọi lần gửi không
        nhận được response đi qua kho bằng chứng mà **không để lại dấu nào ngoài một dòng
        `requests` mồ côi**, và ba nguyên nhân rất khác nhau trông giống hệt: mục tiêu treo, proxy
        chết, tiến trình bị giết.

        Đã kiểm mitmproxy có gọi hook này: `mitmproxy/proxy/layers/http/__init__.py:708` phát
        `HttpErrorHook` khi flow bị giết bởi một trong hai đầu, và `:739` phát nó cho một
        `ResponseProtocolError` khi response chưa xong, kèm chú thích nguyên văn *"We don't want to
        trigger both a response hook and an error hook"*. `flow.metadata` là của chính đối tượng
        flow nên `META_REQUEST_ID` vẫn còn.

        **Phân `timeout` với `loi` bằng một phép ĐO, không bằng chữ của `flow.error`.** Bản đầu
        của hook này đọc chữ, `loai = "timeout" if "timeout" in thap or "timed out" in thap`, và
        **hai lượt review context sạch độc lập** ngày 12/10/2026 cùng chỉ ra rằng nhãn đó **đảo**.
        Đã kiểm trên mitmproxy 12.2.3 trong `.venv`: tập chuỗi mà nó nhét vào `flow.error.msg` ở
        nhánh này là `"Client disconnected."`, `"Client disconnected before receiving entire
        response."`, `"Client closed connection before completing request headers: ..."`,
        `"Connection killed."`, `"killed"`, `"peer closed connection"`, `"server closed
        connection"`. **Không chuỗi nào chứa `timeout` hay `timed out`.**

        Vì sao: trần thời gian nằm ở **client của chính agent**, `tools/http.py:210` mặc định 20
        giây. Khi mục tiêu treo thì httpx của agent hết trần trước và đóng kết nối, nên mitmproxy
        thấy **client ngắt**, không thấy một timeout nào của riêng nó. Chiều ngược lại còn tệ hơn:
        đường duy nhất cho nhãn `timeout` theo chữ là lỗi **mở** kết nối, nơi mitmproxy truyền
        thông điệp của OS kiểu `"[Errno 110] Connection timed out"`. Tức đúng một sự cố **hạ tầng**
        lại là thứ duy nhất mở được cửa bằng chứng, còn ca cần nhận thì bị gán `loi` và
        `tools/finding.py` từ chối nó.

        Phép đo thay thế: **kết nối tới mục tiêu đã lập được hay chưa.** `flow.server_conn
        .timestamp_tcp_setup` khác `None` nghĩa là bắt tay TCP đã xong, tức request **đã tới** mục
        tiêu và mục tiêu **không trả lời**. Đó đúng là nghĩa của "treo" mà lớp
        `RESOURCE_CONSUMPTION` cần. Chưa lập được kết nối thì mục tiêu chết hoặc mạng hỏng, và đó
        là `loi`.

        Giữ nguyên văn `flow.error` vào `chi_tiet` **cùng** với nhãn đã chọn, để phép phân loại này
        kiểm lại được từ hiện vật. Nhãn sai còn đọc được, mất nguyên văn thì không.
        """
        request_id = flow.metadata.get(META_REQUEST_ID)
        if request_id is None:
            return
        msg = ""
        err = getattr(flow, "error", None)
        if err is not None:
            msg = str(getattr(err, "msg", "") or err)
        loai = "timeout" if _da_lap_ket_noi(flow) else "loi"
        try:
            self._store.record_ket_cuc(request_id=int(request_id), loai=loai, chi_tiet=msg[:500])
        except Exception:
            # mitmproxy nuốt exception từ hook, cùng lý do với `response`.
            log.exception("khong ghi duoc ket cuc cho request_id=%s", request_id)

    def _evaluate(
        self,
        host: str,
        port: int,
        auth: str | None,
        cookie: str | None = None,
        headers: list[tuple[str, str]] | None = None,
        method: str = "GET",
        has_body: bool = False,
    ) -> Decision:
        target = check_target(host, port, self._allowlist, method=method, has_body=has_body)
        if not target.allowed:
            return target

        # Danh tính chỉ xét ở bậc mục tiêu. Ở bậc tham khảo thì không có danh tính nào để
        # khớp, và chặn vì "Authorization lạ" sẽ chặn luôn việc đọc một trang tài liệu có
        # yêu cầu token của chính nó. Bù lại bậc tham khảo đã bị giới hạn ở method an toàn
        # và không thân request, nên nó không gửi được credential của lab đi đâu.
        if target.tier != TIER_TARGET:
            return target

        ids = (
            self._identities.current()
            if isinstance(self._identities, IdentityFile)
            else self._identities
        )
        auth_quyet = check_authorization(auth, ids, cookie, headers)
        # `check_authorization` không biết gì về bậc, nên gắn lại cho đúng.
        return replace(auth_quyet, tier=target.tier)

    def _source_of(self, headers: list[tuple[str, str]]) -> str:
        """Phân biệt request của tool với request của shell.

        Header đánh dấu phải mang đúng nonce của run. Agent có shell nên header trần là
        giả mạo được, mà đây lại đúng hướng model có động cơ đi: tự khai là tool để trông
        như đang dùng đường chính thức.
        """
        khop = False
        loai = "tool"
        # Header trùng tên là dấu hiệu có người chèn thêm một bản của chính header đánh dấu.
        # `tools/http.py` đặt `X-Api-Agent-Kind` bằng chữ hoa còn model gửi được bản chữ
        # thường qua tham số `headers`, httpx giữ cả hai, và ai thắng chỉ phụ thuộc chiều
        # duyệt của vòng lặp này. Đó là một lớp bảo vệ ngẫu nhiên. Thấy trùng thì coi như
        # không tin được, vì `infra` không bị đếm vào trần ngân sách.
        da_thay: set[str] = set()
        trung = False
        for name, value in headers:
            thap = name.lower()
            if thap in ("x-api-agent-source", HEADER_KIND.lower()):
                if thap in da_thay:
                    trung = True
                da_thay.add(thap)
            if thap == "x-api-agent-source":
                khop = bool(self._source_nonce) and value.strip() == self._source_nonce
            elif thap == HEADER_KIND.lower():
                loai = value.strip().lower()
        if trung or not khop:
            return "shell"
        return loai if loai in ("tool", "infra") else "tool"


def _decoded_body(resp: Any) -> tuple[bytes, list[tuple[str, str]]]:
    headers = [(k, v) for k, v in resp.headers.items(multi=True)]
    try:
        body = resp.content or b""
    except ValueError:
        # Content-Encoding hỏng. Giữ byte thô còn hơn mất cả dòng response.
        return bytes(resp.raw_content or b""), headers
    bo = {"content-encoding", "content-length"}
    return body, [(k, v) for k, v in headers if k.lower() not in bo]


def _mitmproxy_response(status: int, reason: str) -> Any:
    from mitmproxy import http

    return http.Response.make(
        status,
        json.dumps({"blocked_by": "api-agent proxy", "reason": reason}, ensure_ascii=False),
        {"Content-Type": "application/json; charset=utf-8"},
    )


class IdentityFile:
    """Bảng danh tính đọc lại từ đĩa mỗi khi file đổi.

    Nạp một lần lúc khởi động là một bẫy chết người: `IdentityManager.refresh()` sinh token
    mới sau mỗi 401, và từ lúc đó proxy chặn chính agent của mình bằng 403. Triệu chứng
    trông y hệt một lỗi phân quyền của target, nên model rất dễ nộp một finding bịa.
    """

    def __init__(self, path: str | None) -> None:
        self._path = Path(path) if path else None
        self._mtime: float | None = None
        self._cache = Identities({})

    def current(self) -> Identities:
        if self._path is None or not self._path.exists():
            return self._cache
        mtime = self._path.stat().st_mtime
        if mtime != self._mtime:
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                self._cache = Identities({str(k): str(v) for k, v in raw.items()})
                self._mtime = mtime
            except (OSError, json.JSONDecodeError, TypeError, AttributeError):
                # Giữ bảng cũ. Đọc trúng lúc file đang ghi dở thì thà dùng bản cũ còn hơn
                # chặn mọi request vì tưởng không có danh tính nào.
                pass
        return self._cache

    def call(self, call: object) -> object:  # pragma: no cover - không dùng
        raise NotImplementedError


# mitmdump nạp biến `addons` ở mức module.
if os.environ.get("API_AGENT_EVIDENCE_DB"):
    _ctx = EvidenceStore.open(os.environ["API_AGENT_EVIDENCE_DB"])
    addons = [
        EvidenceAddon(
            store=_ctx.__enter__(),
            servers=[s for s in os.environ.get("API_AGENT_SERVERS", "").split(",") if s],
            identities=IdentityFile(os.environ.get("API_AGENT_IDENTITIES")),
            source_nonce=os.environ.get("API_AGENT_SOURCE_NONCE", ""),
        )
    ]
