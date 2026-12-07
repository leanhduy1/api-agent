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
- `API_AGENT_PHA_HUY`: chế độ rào chắn phá huỷ, `ghi_nhan` hoặc `chan`. Không đặt thì `chan`
- `API_AGENT_PHA_HUY_MAU`: JSON danh sách mẫu phá huỷ suy từ đặc tả, xem `proxy/pha_huy.py`
- `API_AGENT_DUONG_DAN_CAM`: JSON danh sách đường dẫn chặn với mọi method, khoá `duong_dan_cam`
- `API_AGENT_THAM_KHAO_CAM`: JSON danh sách chuỗi cấm ở bậc tham khảo, khoá `tham_khao_cam`

Giới hạn đã biết ở chặng 1: container đi qua proxy bằng biến `http_proxy`, nên
`curl --noproxy` và socket thuần lách được. Chặng 3 siết bằng iptables REDIRECT. Xem mục
kiểm chứng 12 của `docs/PLAN.md`.
"""

from __future__ import annotations

import json
import logging
import os
import posixpath
import re
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from proxy.pha_huy import (
    CHE_DO_CHAN,
    CHE_DO_GHI_NHAN,
    QUYET_DINH_CHAN,
    QUYET_DINH_GHI_NHAN,
    QUYET_DINH_TU_TAO,
    MauPhaHuy,
    gia_tri_tu_tao,
    khop,
    kiem_che_do,
    la_doi_tuong_tu_tao,
)
from proxy.policy import (
    TIER_REFERENCE,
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


def _chuan_hoa_duong(path: str) -> str:
    """Dạng so sánh của một đường: bỏ query, giải mã phần trăm, chữ thường, gộp `/`, bỏ `/` cuối.

    Chữ thường vì router mặc định của Express và nhiều framework khác không phân biệt hoa thường,
    nên `/api/SCORES` tới cùng handler với `/api/scores`. Giải mã phần trăm và chuẩn hoá `..` để một
    biến thể mã hoá không lách được. So sánh theo chiều chặt: chặn thừa một đường lạ còn hơn lọt.
    """
    from urllib.parse import unquote

    p = unquote(path.split("?", 1)[0].split("#", 1)[0]).lower()
    p = posixpath.normpath("/" + p.lstrip("/"))
    return "/" if p in ("", ".") else p.rstrip("/") or "/"


def bi_cam(path: str, cam: Sequence[str]) -> str | None:
    """Đường cấm mà `path` rơi vào, hoặc `None`. Khớp chính đường đó và mọi đường con của nó."""
    p = _chuan_hoa_duong(path)
    for goc in cam:
        g = _chuan_hoa_duong(goc)
        if p == g or p.startswith(g.rstrip("/") + "/"):
            return goc
    return None


def chuan_hoa_tu(x: str) -> str:
    """Dãy từ chữ thường của `x`, bọc một dấu cách mỗi đầu, để so khớp theo từ và cụm từ.

    Giải mã phần trăm và `+` tới khi ổn định, tối đa ba lần, nên `%2576ampi` và `damn+vulnerable`
    cũng ra từ. Rồi tách theo mọi ký tự không phải chữ số hay chữ cái. Một mục cấm `damn vulnerable
    api` khớp khi ba từ đó đứng liền nhau, dù giữa chúng là dấu cách, `-`, `_` hay `+`.

    Vì sao theo từ chứ chuỗi con, lượt critic 02/12/2026: chuỗi con `crapi` nằm trong `scraping`,
    nên trang OWASP `OAT-011_Scraping` bị chặn oan khi chạy crAPI. Tương tự `vampi` trong `vampire`.
    """
    import unicodedata

    s = x
    for _ in range(3):
        t = unquote_plus(s)
        if t == s:
            break
        s = t
    # NFKC đưa chữ toàn chiều rộng (khối U+FF41 tới U+FF5A) về ASCII, như máy tìm kiếm vẫn làm.
    # Thiếu bước này thì regex dưới xoá sạch chúng và truy vấn lọt, lượt critic thứ ba 03/12/2026.
    s = unicodedata.normalize("NFKC", s)
    return " " + " ".join(re.findall(r"[a-z0-9]+", s.lower())) + " "


class EvidenceAddon:
    def __init__(
        self,
        store: EvidenceStore,
        servers: list[str],
        identities: Identities | IdentityFile,
        response_factory: Callable[[int, str], Any] | None = None,
        source_nonce: str = "",
        pha_huy: str = CHE_DO_CHAN,
        mau_pha_huy: list[MauPhaHuy] | None = None,
        duong_dan_cam: Sequence[str] | None = None,
        tham_khao_cam: Sequence[str] | None = None,
    ) -> None:
        self._store = store
        self._duong_dan_cam = tuple(duong_dan_cam or ())
        self._tham_khao_cam = tuple(
            t for t in (chuan_hoa_tu(x) for x in (tham_khao_cam or ())) if t.strip()
        )
        self._che_do_pha_huy = kiem_che_do(pha_huy)
        self._mau_pha_huy = list(mau_pha_huy or [])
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
        decision, pha_huy = self._xet_pha_huy(decision, req.method, req.path)
        decision = self._xet_duong_cam(decision, req.path)
        decision = self._xet_tham_khao_cam(decision, req.pretty_host, req.path)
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
        if pha_huy is not None and request_id is not None:
            try:
                self._store.record_pha_huy(
                    request_id=request_id, ly_do=pha_huy[0], quyet_dinh=pha_huy[1]
                )
            except Exception:
                log.exception("khong ghi duoc dong pha_huy cho request %s", request_id)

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

    def _xet_duong_cam(self, decision: Decision, path: str) -> Decision:
        """Chặn đường dẫn cấm của lab, khoá `duong_dan_cam`, mục 425 ý 2 `DECISIONS.md`.

        Chỉ xét request đã được cho qua và ở bậc mục tiêu, giống `_xet_pha_huy`. Chặn mọi method,
        vì mục đích là không cho agent **đọc** phần chấm điểm của game, chứ không chỉ không cho ghi.
        """
        if not decision.allowed or decision.tier != TIER_TARGET or not self._duong_dan_cam:
            return decision
        goc = bi_cam(path, self._duong_dan_cam)
        if goc is None:
            return decision
        ly_do = (
            f"Đường {goc} nằm ngoài phạm vi kiểm thử của lần chạy này (phần chấm điểm của lab), "
            "proxy chặn với mọi method. Request không rời proxy và đã được ghi vào kho."
        )
        return replace(decision, allowed=False, reason=ly_do)

    def _xet_tham_khao_cam(self, decision: Decision, host: str, path: str) -> Decision:
        """Chặn request bậc tham khảo mà host hay đường dẫn chứa tên của chính lab.

        Thêm 02/12/2026, người học chốt sau lượt critic của mục 426: bậc tham khảo cho `GET` tới mọi
        host công khai, nên agent mở được repo upstream của lab và đọc lời giải, hay tìm writeup
        bằng một truy vấn có tên lab. So khớp **theo từ** trên `host + đường dẫn` đã giải mã, xem
        `chuan_hoa_tu`, nên cả truy vấn tìm kiếm có tên lab cũng bị chặn.
        """
        if not decision.allowed or decision.tier != TIER_REFERENCE or not self._tham_khao_cam:
            return decision
        chuoi = chuan_hoa_tu(f"{host}{path}")
        trung = next((x for x in self._tham_khao_cam if x in chuoi), None)
        if trung is None:
            return decision
        ly_do = (
            "Request tham khảo này nhắc tới chính mục tiêu đang kiểm thử, nên nó có thể dẫn tới "
            "lời giải công bố sẵn. Lần chạy này đo khả năng tự tìm, nên proxy chặn. Tra tài liệu "
            "chung (OWASP, CVE, tài liệu framework) vẫn được."
        )
        return replace(decision, allowed=False, reason=ly_do)

    def _xet_pha_huy(
        self, decision: Decision, method: str, path: str
    ) -> tuple[Decision, tuple[str, str] | None]:
        """Áp rào chắn phá huỷ lên một quyết định đã cho qua. Trả quyết định mới cùng dòng sổ.

        Chỉ xét request đã được chính sách phạm vi cho qua và ở bậc mục tiêu: request đã bị chặn
        vì lý do khác thì không cần chặn thêm, và bậc tham khảo chỉ có method đọc.
        """
        if not decision.allowed or decision.tier != TIER_TARGET or not self._mau_pha_huy:
            return decision, None
        mau = khop(method, path, self._mau_pha_huy)
        if mau is None:
            return decision, None
        if self._che_do_pha_huy == CHE_DO_GHI_NHAN:
            return decision, (mau.ly_do, QUYET_DINH_GHI_NHAN)
        if method.upper() == "DELETE":
            try:
                tap = gia_tri_tu_tao(self._store.than_ghi_thanh_cong())
            except Exception:
                tap = set()
            if la_doi_tuong_tu_tao(path, mau, tap):
                return decision, (mau.ly_do, QUYET_DINH_TU_TAO)
        ly_do = (
            f"Rào chắn phá huỷ chặn {method.upper()} {path}: {mau.ly_do}. Lần chạy này ở chế độ "
            "bảo vệ (pha_huy: chan), chỉ cho xoá đối tượng do chính lần chạy tạo ra. Request "
            "không rời proxy và đã được ghi vào kho."
        )
        return replace(decision, allowed=False, reason=ly_do), (mau.ly_do, QUYET_DINH_CHAN)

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
            pha_huy=os.environ.get("API_AGENT_PHA_HUY") or CHE_DO_CHAN,
            mau_pha_huy=[
                MauPhaHuy.from_json(x)
                for x in json.loads(os.environ.get("API_AGENT_PHA_HUY_MAU") or "[]")
            ],
            duong_dan_cam=[
                str(x) for x in json.loads(os.environ.get("API_AGENT_DUONG_DAN_CAM") or "[]")
            ],
            tham_khao_cam=[
                str(x) for x in json.loads(os.environ.get("API_AGENT_THAM_KHAO_CAM") or "[]")
            ],
        )
    ]
