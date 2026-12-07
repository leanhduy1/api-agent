"""Đăng ký tool cho model. Đây là chỗ `tools/` gặp backend.

Ba luật của bề mặt này:

1. **Mọi kết quả đều bị chặn kích thước.** Không chỉ `http.py`. Inventory operation của crAPI
   sau khi nở `allOf` đủ lớn để phá context trong một lời gọi. Strix chặn ở tầng bọc tool cho
   mọi tool, xem `vendor/strix/strix/agents/factory.py:142-153`
2. **Bị cắt thì luôn có đường đọc lại.** Cắt mà không có đường tra là mất bằng chứng: một
   phát hiện đúng ở ký tự thứ 4050 của một response sẽ bị `finding.py` từ chối vì model không
   dựng được evidence. Cách chỉ đường lấy từ `vendor/strix/strix/tools/output_store.py:23-26`
3. **Cắt giữ cả đầu và cuối.** Con trỏ phân trang và chuỗi lỗi SQL gần như luôn ở cuối thân
   response, xem `vendor/strix/strix/tools/output_store.py:76-124`
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from proxy.store import EvidenceStore
from sandbox.supervisor import EXEC_TIMEOUT
from tools.cung_ho import co_hoi_mo_rong
from tools.do_thi import dung_do_thi
from tools.finding import (
    FindingRejected,
    FindingStore,
    LyDoDeXuat,
    VerdictName,
    VulnClassName,
)
from tools.http import HttpClient, HttpToolError
from tools.identity import ANONYMOUS, NGUON_GOC, IdentityError, IdentityManager
from tools.noi_dung_ngoai import boc_ket_qua
from tools.registry import Registry, ToolError
from tools.spec import AUTH_KHAI, Spec

MAX_RESULT = 6_000


TRAN_HEADER = 1_500
"""Trần ký tự cho phần header của một response. Một response thường có 5 tới 15 header, khoảng
300 tới 800 ký tự. Trần này chặn trường hợp mục tiêu gửi về hàng trăm header để phá context."""

_TIEN_TO_HEADER_HARNESS = "x-api-agent-"


def _header_response(headers: Sequence[tuple[str, str]], che: Any) -> str:
    """Header của một response dưới dạng `Tên: giá trị`, mỗi header một dòng, đã che token.

    **Vì sao có, mục 412 `[VỠ]` của `DECISIONS.md`:** trước 01/12/2026 hai tool đọc response
    chỉ trả thân, nên một lỗ hổng chỉ lộ ở header (`X-Powered-By` lộ phiên bản, `Set-Cookie`
    thiếu cờ, CORS mở) là thứ agent không đọc được, trừ khi shell ra được mạng để `curl -i`.
    Cửa gác thì có trường `header_lien_quan` và tra header đó trong kho, tức thiết kế đã giả định
    agent thấy header.

    Tra Strix: `vendor/strix/strix/tools/proxy/caido_api.py:224-252` trả **mọi** header trong kết
    quả tool, không lọc theo danh sách. Làm theo đúng hướng đó, và **không** dùng một danh sách
    header "đáng chú ý" cố định, vì danh sách như vậy là chỗ nhồi tri thức về lỗ hổng vào harness.
    Chỉ bỏ header `X-Api-Agent-*` do proxy của harness gắn, vì chúng nói về harness chứ không về
    mục tiêu, và id bằng chứng đã có ở phần harness.

    `che` là hàm che token, `IdentityManager.redact`. `Set-Cookie` hay một header phản chiếu có
    thể mang token của một danh tính đang quản lý, và lộ nó là lộ credential cho model.
    """
    dong = [f"{k}: {v}" for k, v in headers if not k.lower().startswith(_TIEN_TO_HEADER_HARNESS)]
    text = str(che("\n".join(dong)))
    if len(text) > TRAN_HEADER:
        text = text[:TRAN_HEADER] + f"\n[... cắt bớt {len(text) - TRAN_HEADER} ký tự header ...]"
    return text


def cap(text: str, limit: int = MAX_RESULT, cach_doc_lai: str = "") -> str:
    """Cắt một kết quả tool, giữ cả đầu và cuối, và nói rõ cách lấy phần còn lại."""
    if len(text) <= limit:
        return text
    ghi_chu = f"\n\n[... cắt bớt {len(text) - limit} ký tự ...]\n\n"
    if cach_doc_lai:
        ghi_chu = f"\n\n[... cắt bớt {len(text) - limit} ký tự. {cach_doc_lai} ...]\n\n"
    con = limit - len(ghi_chu)
    if con <= 0:
        return text[:limit]
    dau = con // 2
    duoi = con - dau
    return text[:dau] + ghi_chu + text[-duoi:]


def build_registry(
    spec: Spec,
    http: HttpClient,
    findings: FindingStore,
    evidence: EvidenceStore,
    identities: IdentityManager,
    record: Any = None,
    sandbox: Any = None,
    tool_them: Sequence[str] = (),
    canh_muc_tieu: Any = None,
    ngan_sach: Any = None,
    bo_thu: Any = None,
) -> Registry:
    """Dựng sổ tool cho một run.

    Nhận mọi thứ từ ngoài chứ không tự tạo, để test được và để mỗi run có kho bằng chứng
    riêng.

    `sandbox` là một `sandbox.supervisor.SandboxHandle` đang chạy, hoặc `None`. Có nó thì sổ tool
    có thêm tool `shell`. Không có thì **không** có tool nào chạy được lệnh, và đó là trạng thái
    đúng chứ không phải trạng thái thiếu: shell của agent chỉ tồn tại khi có container để chạy nó
    trong đó. Xem `sandbox/supervisor.py` và mục `[ĐỀ XUẤT]` ngày 30/09/2026 trong `DECISIONS.md`.
    """
    # Sổ tool call đi qua `observer` của `Registry`, vì đó là chỗ duy nhất mọi tool đi qua. Bốn chỗ
    # cần cái sổ này, xem docstring của `Registry.__init__`, và ba trong bốn là dấu hiệu sai đã viết
    # ra mà trước 30/09/2026 **không có cách đo**.
    reg = Registry(observer=record.add_tool_call if record is not None else None)
    # Bỏ danh tính giả `_none` mà `runner` tạo cho trường hợp không có credential. Phơi nó ra
    # thì model gọi `as_identity="_none"`, tốn một request và một lượt cho một danh tính không
    # có thật.
    ten_danh_tinh = [*(n for n in identities.names() if not n.startswith("_")), ANONYMOUS]

    def danh_tinh_dung_duoc() -> list[str]:
        """Tính **mỗi lần gọi**, vì `khai_token_tu_ky` thêm tên trong lúc run đang chạy.

        Bản đầu dùng danh sách tĩnh dựng lúc build, nên một danh tính vừa khai xong bị chính
        `http_request` từ chối với câu "không có danh tính", tức harness chặn đúng cái nó vừa cho
        phép. Xem `tests/test_tu_ky.py`.
        """
        try:
            them = list(identities.names_tu_ky())
        except AttributeError:
            them = []
        return [*ten_danh_tinh, *them]

    @reg.tool("spec_operations", "Liệt kê mọi operation trong đặc tả OpenAPI")
    def spec_operations() -> str:
        """Bản đồ operation của mục tiêu.

        Trả về mỗi operation một dòng: khoá, method, đường dẫn, tham số, và có cần xác thực
        hay không. Dùng khoá này cho mọi tool khác.
        """
        dong = []
        for op in spec.operations:
            tham_so = ", ".join(f"{p.name}:{p.location}" for p in op.parameters) or "không có"
            auth = ",".join(op.security_names) or (
                "không khai" if op.auth_khai == "khong_khai" else "tường minh không cần"
            )
            co_than = "có" if op.bodies else "không"
            dong.append(
                f"{op.key} | {op.method.upper()} {op.path} | tham số: {tham_so} "
                f"| thân: {co_than} | auth: {auth}"
            )
        dau = f"{len(spec.operations)} operation, servers: {', '.join(spec.servers)}"
        return cap(
            dau + "\n" + "\n".join(dong),
            cach_doc_lai="dùng spec_operation để xem chi tiết một operation",
        )

    @reg.tool("resource_graph", "Đồ thị quan hệ tài nguyên, suy từ đặc tả bằng code")
    def resource_graph() -> str:
        """Bản đồ quan hệ: tài nguyên nào, định danh nào, và định danh đi từ đâu tới đâu.

        Một cạnh `A --x--> B` nghĩa là response của A trả về `x` và B nhận `x` làm tham số
        đường dẫn, nên bạn **không cần đoán** `x`, bạn đi lấy nó từ A.

        Mỗi cạnh kèm nguồn suy ra nó, xếp theo độ tin cậy giảm dần: `truong_response` là trùng
        tên nguyên văn, `ten_schema` là trùng sau khi chuẩn hoá và cùng tài nguyên,
        `quy_uoc_ten` là đoán theo quy ước đặt tên. Cạnh `quy_uoc_ten` có thể sai, thử một lần
        rồi bỏ nếu nhận 404.
        """
        return cap(
            dung_do_thi(spec).tom_tat(),
            cach_doc_lai="dùng spec_operation để xem chi tiết một operation trong đồ thị",
        )

    @reg.tool("spec_operation", "Chi tiết một operation: schema tham số, thân, và response")
    def spec_operation(operation_key: str) -> str:
        """Chi tiết đầy đủ của một operation.

        Args:
            operation_key: Khoá operation lấy từ spec_operations.
        """
        if operation_key not in spec:
            raise ToolError(
                f"không có operation {operation_key!r}. Dùng spec_operations để lấy khoá đúng"
            )
        op = spec.by_key(operation_key)
        payload: dict[str, Any] = {
            "key": op.key,
            "method": op.method.upper(),
            "path": op.path,
            "deprecated": op.deprecated,
            # `null` khi đặc tả không nói gì, để model không đọc nhầm thành `security: []` tường
            # minh. Chuỗi `security: []` đó chính là thứ `lan-2` ngày 13/10/2026 đã trích sai.
            "security": (
                None if op.auth_khai == "khong_khai" else [list(r.schemes) for r in op.security]
            ),
            "auth_khai": AUTH_KHAI[op.auth_khai],
            "parameters": [
                {"name": p.name, "in": p.location, "required": p.required, "schema": p.schema}
                for p in op.parameters
            ],
            "bodies": [
                {"content_type": b.content_type, "required": b.required, "schema": b.schema}
                for b in op.bodies
            ],
            "responses": [
                {"status": r.status, "content_type": r.content_type, "fields": r.field_names()}
                for r in op.responses
            ],
        }
        return cap(json.dumps(payload, ensure_ascii=False, indent=2))

    @reg.tool("identities", "Liệt kê các danh tính dùng được cho tham số as_identity")
    def list_identities() -> str:
        """Tên các danh tính đang quản lý."""
        return ", ".join(danh_tinh_dung_duoc())

    @reg.tool("khai_token_tu_ky", "Khai một token bạn cầm được, để gửi được nó qua proxy")
    def khai_token_tu_ky(ten: str, token: str, nguon_goc: str, ly_do: str) -> str:
        """Khai một token bạn cầm được, rồi dùng tên trả về làm as_identity.

        Hai cảnh dùng nó, và `nguon_goc` phân biệt chúng:

        - `nguon_goc="tu_ky"`: bạn **tự ký** token, ví dụ sau khi suy ra khoá ký từ hành vi của
          mục tiêu. Tên trả về mang tiền tố `tu_ky:`
        - `nguon_goc="muc_tieu_cap"`: token do **mục tiêu cấp**, cho một tài khoản bạn tự đăng ký.
          Tên trả về mang tiền tố `dat:`

        Khai đúng nguồn gốc là bắt buộc, vì kho bằng chứng ghi tên này, và một finding dựa trên
        token tự ký là một loại bằng chứng khác hẳn một finding dựa trên token lấy hợp lệ.

        Không dùng cho token của một danh tính đang quản lý: thứ đó phải gửi qua as_identity của
        chính danh tính ấy.

        Phép đối chứng đúng là **cùng request, đổi danh tính**: gửi một lần dưới anonymous và một
        lần dưới tên trả về, rồi so hai response.

        Args:
            ten: Tên ngắn cho danh tính này, chữ thường, số, gạch ngang hoặc gạch dưới.
            token: Giá trị token. Chỉ phần token, không gồm chữ Bearer.
            nguon_goc: `tu_ky` nếu bạn tự ký, `muc_tieu_cap` nếu mục tiêu cấp nó.
            ly_do: Một câu nói token này lấy từ đâu, ví dụ khoá nào và tìm ra bằng cách nào.
        """
        if nguon_goc not in NGUON_GOC:
            raise ToolError(f"nguon_goc phải là một trong {sorted(NGUON_GOC)}, nhận {nguon_goc!r}")
        if not (ly_do or "").strip():
            raise ToolError(
                "phải nêu ly_do, tức token này dựng từ đâu. Một token tự ký không có nguồn gốc "
                "thì finding dựa trên nó không tra ngược được"
            )
        try:
            day_du = identities.khai_tu_ky(ten, token, nguon_goc)
        except IdentityError as exc:
            raise ToolError(str(exc)) from exc
        return (
            f"đã khai {day_du!r}. Dùng as_identity={day_du!r} để gửi request dưới token này. "
            f"Kho bằng chứng ghi cột identity là {day_du!r}, nên nó phân biệt được với danh tính "
            f"đang quản lý, và tiền tố nói rằng nguồn gốc của token này là {nguon_goc!r}"
        )

    @reg.tool(
        "http_request",
        "Gửi một request HTTP tới mục tiêu dưới một danh tính. Kết quả có trạng thái, header và "
        "thân của response",
    )
    def http_request(
        method: str,
        path: str,
        as_identity: str,
        query: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """Gửi request và trả về trạng thái, header, thân response, và id bằng chứng.

        Args:
            method: Phương thức HTTP, ví dụ GET hoặc POST.
            path: Đường dẫn tương đối so với base URL của mục tiêu, không phải URL đầy đủ.
            as_identity: Tên danh tính gửi request. Dùng tool identities để xem danh sách.
            query: Tham số query dạng object.
            json_body: Thân request dạng JSON.
            headers: Header phụ. Không đặt Authorization ở đây, dùng as_identity.
        """
        dung_duoc = danh_tinh_dung_duoc()
        if as_identity not in dung_duoc:
            raise ToolError(f"không có danh tính {as_identity!r}. Đang có: {', '.join(dung_duoc)}")
        try:
            reply = http.send(
                method,
                path,
                as_identity=as_identity,
                query=query,
                json_body=json_body,
                headers=headers,
            )
        except HttpToolError as exc:
            tin = canh_muc_tieu.tin_moi() if canh_muc_tieu is not None else None
            raise ToolError(f"{exc}. {tin}" if tin else str(exc)) from exc

        than = cap(
            reply.body_preview,
            cach_doc_lai=f"dùng evidence_response với response_id={reply.response_id}",
        )
        # Tách lời harness khỏi thân response, xem `tools/noi_dung_ngoai.py`. Bản trước nối
        # `reply.summary()` với `than` bằng hai dấu xuống dòng, và hai dấu xuống dòng là thứ
        # mục tiêu gõ ra được, nên mục tiêu dựng lại được đúng khuôn dòng `request_id=...`.
        return boc_ket_qua(
            harness={
                "status": reply.status,
                "body_bytes": reply.body_bytes,
                "identity": reply.identity,
                "request_id": reply.request_id,
                "response_id": reply.response_id,
                "truncated": reply.truncated,
                "ghi_chu": reply.summary_ghi_chu(),
                "cach_doc_het": f"evidence_response với response_id={reply.response_id}",
                **(
                    {"muc_tieu": tin}
                    if canh_muc_tieu is not None and (tin := canh_muc_tieu.tin_moi())
                    else {}
                ),
            },
            ngoai={
                "header_response": _header_response(reply.headers, identities.redact),
                "than_response": than,
            },
            tran=MAX_RESULT,
        )

    @reg.tool(
        "evidence_timeout",
        "Liệt kê các lần gửi đã TREO, tức không nhận được response trong trần thời gian",
    )
    def evidence_timeout(limit: int = 10) -> str:
        """Các request mang kết cục `timeout`, mới nhất trước.

        **Vì sao tool này cần tồn tại:** `request_id` về cho bạn qua **header của response**, nên
        một lần gửi bị treo thì bạn không có cách nào biết id của nó. Mà với lớp
        `RESOURCE_CONSUMPTION`, chính lần treo đó **là** bằng chứng. Tool này là đường duy nhất
        lấy được id ấy để nộp.

        Cách dùng: sau khi một `http_request` báo treo, gọi tool này để lấy `request_id`, rồi nộp
        finding với `request_id` đó, **bỏ trống `response_id`**, và kèm `control_request_id` cùng
        `control_response_id` của một lần gửi **cùng operation** với đầu vào bình thường **đã
        nhận được** response. Cặp đó là phép đối chứng: cùng chỗ, một bên trả lời, một bên không.

        Args:
            limit: Số dòng tối đa trả về.
        """
        rows = evidence.request_timeout(gioi_han=max(1, min(int(limit), 50)))
        # Mọi trường ở đây do **harness** tự ghi, không có byte nào của mục tiêu, nên `ngoai`
        # rỗng. Đường dẫn thì agent tự gửi đi nên nó cũng không phải nội dung ngoài.
        return boc_ket_qua(
            harness={
                "so_lan_treo": len(rows),
                "treo": [
                    {"request_id": rid, "method": method, "path": path, "luc": ts}
                    for rid, method, path, ts in rows
                ],
                "ghi_chu": (
                    "nộp request_id của một dòng ở đây làm `request_id`, bỏ trống `response_id`, "
                    "kèm cặp `control_*` cùng operation đã nhận được response"
                ),
            },
            ngoai={},
            tran=MAX_RESULT,
        )

    @reg.tool("evidence_response", "Đọc lại header và thân response đầy đủ từ kho bằng chứng")
    def evidence_response(response_id: int, offset: int = 0, limit: int = MAX_RESULT) -> str:
        """Lấy một đoạn thân response đã lưu.

        Args:
            response_id: Id response do http_request trả về.
            offset: Vị trí ký tự bắt đầu đọc.
            limit: Số ký tự tối đa trả về.
        """
        row = evidence.get_response(response_id)
        if row is None:
            raise ToolError(f"không có response_id={response_id} trong kho bằng chứng")
        # Che mọi token đang quản lý. Không che thì `evidence_response(response_id=1)` trả
        # về thân response đăng nhập, tức bearer token của mọi danh tính, và model chỉ cần
        # hai lời gọi tool là có đủ credential để gửi ở một header khác.
        text = identities.redact(row.body.decode("utf-8", errors="replace"))
        offset = max(0, offset)
        doan = text[offset : offset + max(1, min(limit, MAX_RESULT))]
        het = offset + len(doan) >= len(text)
        # Cùng lý do với `http_request`: bản trước nối `status ...` với `doan` bằng hai dấu
        # xuống dòng, nên mục tiêu dựng lại được cả dòng đầu lẫn dấu `[còn nữa, ...]`.
        return boc_ket_qua(
            harness={
                "status": row.status,
                "tong_ky_tu": len(text),
                "offset": offset,
                "het": het,
                "offset_tiep": None if het else offset + len(doan),
            },
            ngoai={
                "header_response": _header_response(row.headers, identities.redact),
                "than_response": doan,
            },
            tran=MAX_RESULT,
        )

    # `description` là thứ **duy nhất** model đọc được, docstring thì không tới, xem
    # `Registry.tool`. Nên câu về lỗ hổng ghi phải nằm ở đây: thiếu nó thì model gặp một lần từ
    # chối "không đo được khác biệt" mà không biết đường đi tiếp, và loạt 5 run ngày 01/10/2026 đã
    # cho thấy model phản ứng với một lần từ chối bằng cách hạ xuống một khoá thô hơn.
    def _nop_va_ghi(payload: dict[str, Any]) -> str:
        """Phần chung của hai chữ ký `submit_finding`: nộp, ghi đĩa ngay, dựng câu trả về."""
        try:
            finding = findings.submit(payload)
        except FindingRejected as exc:
            raise ToolError(str(exc)) from exc

        # Ghi ra đĩa ngay. Đợi cuối run thì một lần kill hoặc OOM ở phút 39 là mất sạch một
        # run tốn hạn mức của nhóm.
        if record is not None:
            try:
                record.add_finding(finding, evidence)
            except Exception as exc:
                record.note(f"không ghi được {finding.id} ngay: {exc}")

        trung = f", trùng với {finding.duplicate_of}" if finding.duplicate_of else ""
        them = ""
        if finding.muc_xac_nhan:
            them += f", {finding.muc_xac_nhan} ({finding.phep_xac_nhan})"
        if finding.ghi_chu:
            them += f". {finding.ghi_chu}"
        return (
            f"đã nhận {finding.id}: {finding.vuln_class} trên {finding.operation_key}, "
            f"mức {finding.severity}, {finding.control_state}{trung}{them}"
        )

    if not findings.xac_nhan_b:

        @reg.tool(
            "submit_finding",
            "Nộp một finding kèm bằng chứng trỏ vào request thật. Với lỗ hổng **ghi**, ví dụ đổi "
            "mật khẩu người khác, hai response của lần ghi thường giống hệt nhau nên chúng không "
            "chứng minh được gì: gửi thêm một lần **đọc lại** cho thấy trạng thái đã đổi, rồi nộp "
            "id của nó qua hieu_ung_request_id và hieu_ung_response_id.",
        )
        def submit_finding(
            title: str,
            vuln_class: VulnClassName,
            operation_key: str,
            verdict: VerdictName,
            description: str,
            differential: str,
            request_id: int,
            response_id: int | None = None,
            parameter: str | None = None,
            header_lien_quan: str | None = None,
            duong_dan_ngoai_dac_ta: str | None = None,
            control_request_id: int | None = None,
            control_response_id: int | None = None,
            hieu_ung_request_id: int | None = None,
            hieu_ung_response_id: int | None = None,
        ) -> str:
            """Nộp finding. Mọi id phải do http_request trả về, code sẽ tra lại từng cái.

            Args:
                title: Tiêu đề một dòng.
                vuln_class: Lớp lỗ hổng, một trong danh sách đóng theo OWASP API Top 10.
                operation_key: Khoá operation mà lỗ hổng nằm ở đó.
                verdict: phan_quyet nếu đã chứng minh, de_xuat nếu chỉ là nghi vấn.
                description: Diễn giải ngắn.
                differential: Khác biệt quan sát được giữa hai lần gửi.
                request_id: Id request chứng minh.
                response_id: Id response của request đó. **Để trống khi request chứng minh đã
                    treo**, tức không có response nào: lấy request_id của lần treo bằng
                    evidence_timeout, và trỏ control_* vào một lần gửi bình thường cùng
                    operation. Mọi trường hợp khác đều phải có response_id.
                parameter: Tên tham số bị lợi dụng, để trống nếu lỗ hổng ở mức operation. **Không
                    dùng cho header HTTP**, header đi vào `header_lien_quan`.
                header_lien_quan: Tên header HTTP mà finding nói về, ví dụ Server, X-Powered-By,
                    Authorization. Phải là header **có thật** trong request hoặc response bạn vừa
                    trỏ tới, code sẽ tra lại. Để trống nếu finding không nói về một header.
                control_request_id: Id request đối chứng, cùng request chỉ đổi danh tính.
                control_response_id: Id response của request đối chứng.
                hieu_ung_request_id: Id request **đọc lại** cho thấy trạng thái đã đổi. Cần cho lỗ
                    hổng ghi, nơi hai response của lần ghi giống hệt nhau nên chúng không chứng minh
                    được gì. Phải là một request khác hai request trên.
                hieu_ung_response_id: Id response của request đọc lại đó.
                duong_dan_ngoai_dac_ta: Chỉ cho lớp INVENTORY. Method cộng đường dẫn thật mà bạn
                    gọi được nhưng đặc tả không khai, ví dụ "GET /ui/". Lúc đó operation_key là
                    operation đã khai gần nhất mà bạn suy ra đường dẫn đó từ nó.
            """
            payload: dict[str, Any] = {
                "title": title,
                "vuln_class": vuln_class,
                "operation_key": operation_key,
                "verdict": verdict,
                "description": description,
                "parameter": parameter,
                "header_lien_quan": header_lien_quan,
                "duong_dan_ngoai_dac_ta": duong_dan_ngoai_dac_ta,
                "evidence": {
                    "request_id": request_id,
                    "response_id": response_id,
                    "differential": differential,
                },
            }
            if control_request_id is not None:
                payload["evidence"]["control_request_id"] = control_request_id
            if control_response_id is not None:
                payload["evidence"]["control_response_id"] = control_response_id
            if hieu_ung_request_id is not None:
                payload["evidence"]["hieu_ung_request_id"] = hieu_ung_request_id
            if hieu_ung_response_id is not None:
                payload["evidence"]["hieu_ung_response_id"] = hieu_ung_response_id

            return _nop_va_ghi(payload)
    else:

        @reg.tool(
            "submit_finding",
            "Nộp một finding kèm bằng chứng trỏ vào request thật. Cửa gác đọc kho và thử mọi hình "
            "dạng bằng chứng của lớp bạn khai: `phan_quyet` chỉ nhận khi một hình dạng khớp, và "
            "hình dạng mức sự kiện cần thêm `tien_de`. Lỗ hổng ghi cần lần đọc sau qua "
            "hieu_ung_request_id, thao tác chỉ chạy một lần như xoá cần cả lần đọc trước qua "
            "doc_truoc_request_id. `de_xuat` phải mang `ly_do_de_xuat`.",
        )
        def submit_finding(
            title: str,
            vuln_class: VulnClassName,
            operation_key: str,
            verdict: VerdictName,
            description: str,
            differential: str,
            request_id: int,
            response_id: int | None = None,
            parameter: str | None = None,
            header_lien_quan: str | None = None,
            duong_dan_ngoai_dac_ta: str | None = None,
            control_request_id: int | None = None,
            control_response_id: int | None = None,
            hieu_ung_request_id: int | None = None,
            hieu_ung_response_id: int | None = None,
            doc_truoc_request_id: int | None = None,
            doc_truoc_response_id: int | None = None,
            tien_de: str | None = None,
            ly_do_de_xuat: LyDoDeXuat | None = None,
            khoa_ky: str | None = None,
            bo_thu_token: str | None = None,
        ) -> str:
            """Nộp finding. Mọi id phải do http_request trả về, code sẽ tra lại từng cái.

            Args:
                title: Tiêu đề một dòng.
                vuln_class: Lớp lỗ hổng, một trong danh sách đóng theo OWASP API Top 10.
                operation_key: Khoá operation mà lỗ hổng nằm ở đó.
                verdict: phan_quyet khi khuyết tật đã quan sát thấy trên request thật, tức bằng
                    chứng đạt một hình dạng cửa gác nhận. de_xuat khi chưa. Tác động nhỏ không
                    phải lý do để de_xuat, nó thuộc severity.
                description: Diễn giải ngắn, kể cả tác động mở rộng.
                differential: Khác biệt quan sát được giữa các lần gửi.
                request_id: Id request chứng minh.
                response_id: Id response của request đó. Để trống chỉ khi request đã treo.
                parameter: Tên tham số bị lợi dụng, để trống nếu lỗ hổng ở mức operation.
                header_lien_quan: Tên header HTTP mà finding nói về, phải có thật trong lượt đó.
                duong_dan_ngoai_dac_ta: Method cộng đường dẫn thật mà đặc tả không khai, ví dụ
                    "GET /ui/", cho mọi lớp. operation_key là operation đã khai gần nhất. Mỗi
                    (lớp, bề mặt) nộp một lần.
                control_request_id: Id request đối chứng.
                control_response_id: Id response của request đối chứng.
                hieu_ung_request_id: Id request đọc SAU thao tác, cho thấy trạng thái đã đổi.
                hieu_ung_response_id: Id response của lần đọc sau.
                doc_truoc_request_id: Id request đọc TRƯỚC thao tác, cho thấy trạng thái trước.
                doc_truoc_response_id: Id response của lần đọc trước.
                tien_de: Một câu nói hành vi mong muốn mà máy không biết, ví dụ vai nào được gọi
                    chức năng này. Bắt buộc khi bằng chứng chỉ đạt mức sự kiện.
                ly_do_de_xuat: Bắt buộc khi verdict là de_xuat, một giá trị của tập đóng.
                khoa_ky: Khoá bạn dùng để tự ký token, khi đoán ra hay đọc được nó.
                bo_thu_token: Token của URL lấy từ tool bo_thu_url, cho SSRF.
            """
            payload: dict[str, Any] = {
                "title": title,
                "vuln_class": vuln_class,
                "operation_key": operation_key,
                "verdict": verdict,
                "description": description,
                "parameter": parameter,
                "header_lien_quan": header_lien_quan,
                "duong_dan_ngoai_dac_ta": duong_dan_ngoai_dac_ta,
                "tien_de": tien_de,
                "ly_do_de_xuat": ly_do_de_xuat,
                "khoa_ky": khoa_ky,
                "bo_thu_token": bo_thu_token,
                "evidence": {
                    "request_id": request_id,
                    "response_id": response_id,
                    "differential": differential,
                },
            }
            for k, v in (
                ("control_request_id", control_request_id),
                ("control_response_id", control_response_id),
                ("hieu_ung_request_id", hieu_ung_request_id),
                ("hieu_ung_response_id", hieu_ung_response_id),
                ("doc_truoc_request_id", doc_truoc_request_id),
                ("doc_truoc_response_id", doc_truoc_response_id),
            ):
                if v is not None:
                    payload["evidence"][k] = v
            return _nop_va_ghi(payload)

    if bo_thu is not None:

        @reg.tool(
            "bo_thu_url",
            "Cấp một URL của bộ thu SSRF nằm trong mạng lab, kèm token. Đặt URL vào tham số nghi "
            "SSRF, rồi khai token ở `bo_thu_token` khi nộp finding: cửa gác xác nhận khi bộ thu "
            "thấy một lần gọi mang token từ máy mục tiêu trong lúc request đó chạy.",
        )
        def bo_thu_url() -> str:
            """Mục 420 `DECISIONS.md`. Sandbox không tới được bộ thu, nên tự gọi thử là vô ích."""
            url, token = bo_thu.cap_url()
            return json.dumps({"url": url, "bo_thu_token": token}, ensure_ascii=False)

    if "do_phu_con_thieu" in tool_them:

        @reg.tool(
            "do_phu_con_thieu",
            "Liệt các operation CÙNG HỌ mà bạn đã đóng một lớp lỗ hổng ở nơi khác nhưng chưa "
            "thử ở đây",
        )
        def do_phu_con_thieu() -> str:
            """Sổ sách của chính bạn: bạn đã đóng lớp nào ở đâu, và chưa thử nó ở đâu.

            Nó **không** nói chỗ nào có lỗ hổng. Nó nói chỗ nào **bạn chưa thử**, tính từ ba thứ
            máy đọc được: đặc tả, các finding bạn đã nộp, và các request bạn đã gửi.

            Hai operation **cùng họ** khi đường dẫn của chúng chia sẻ tiền tố bỏ đi đoạn cuối, và
            đoạn là tham số đường dẫn thì bỏ luôn. Ví dụ `/users/v1/login`,
            `/users/v1/register` và `/users/v1/{username}/password` cùng một họ.

            Một lớp tính là **đã đóng** ở một operation khi bạn đã nộp finding `phan_quyet` ở đó.
            Một `de_xuat` không tính, vì nó nghĩa là bạn chưa đóng được.

            Gọi nó sau khi đã đóng được vài finding, và trước khi kết thúc. Một lỗ hổng có thật ở
            operation này thường có thật ở operation cùng luồng, và đó là chỗ dễ bỏ sót nhất.
            """
            da_cham: set[str] = set()
            for r in evidence.requests():
                if getattr(r, "blocked", False):
                    continue
                op = spec.match_request(r.method, r.path)
                if op is not None:
                    da_cham.add(op.key)
            fs = [
                {
                    "vuln_class": f.vuln_class,
                    "operation_key": f.operation_key,
                    "verdict": f.verdict,
                }
                for f in findings.all()
            ]
            co_hoi = [c for c in co_hoi_mo_rong(spec, fs, da_cham) if not c.da_nop]
            if not co_hoi:
                return (
                    "Không chỗ nào còn thiếu theo phép này. Hoặc bạn chưa đóng được lớp nào, "
                    "hoặc mọi operation cùng họ đã được thử cùng lớp đó."
                )
            dong = [
                "Mỗi dòng: bạn đã đóng lớp này ở một operation, mà chưa nộp gì lớp đó ở "
                "operation cùng họ.",
                "",
                "| lớp | đã đóng ở | chưa thử ở | đã gửi request tới đó chưa |",
                "|---|---|---|---|",
            ]
            for c in sorted(co_hoi, key=lambda x: (x.lop, x.op_goc, x.op_ho)):
                dong.append(
                    f"| {c.lop} | {c.op_goc} | {c.op_ho} | {'có' if c.da_cham else 'chưa'} |"
                )
            return cap("\n".join(dong))

    if sandbox is not None:
        # Mô tả dài hơn mọi tool khác, và có lý do. `Registry.tool` chỉ đưa **chuỗi này** cho
        # model, docstring bên dưới thì không tới. Hai dữ kiện trong đây model không thể biết từ
        # chỗ nào khác: mục tiêu không ở `localhost` của container, và hệ thống file là chỉ đọc
        # ngoài `/work`. Thiếu dữ kiện thứ nhất thì agent gõ `curl localhost:5000`, nhận connection
        # refused, và kết luận mục tiêu không chạy.
        @reg.tool(
            "shell",
            "Chạy một lệnh shell bằng `sh -c` trong một container Kali, **không** trên máy chủ "
            "điều phối. "
            "CÓ: curl, jq, python3, ripgrep, xxd, file, nmap, ncat, sqlmap, nuclei, ffuf, "
            "subfinder, naabu, john, hashcat. Danh sách từ ở `/usr/share/wordlists/`, gồm "
            "`rockyou.txt` đã giải nén. Template nuclei ở `/opt/nuclei-templates`. "
            "KHÔNG CÓ, đừng thử: sudo, cài gói, node, npm, go, trình duyệt, jwt_tool, httpx, "
            "katana, gospider, arjun, semgrep, interactsh-client. Container **không ra được "
            "Internet**, nên mọi lệnh cần tải gì từ mạng sẽ hỏng. "
            "**Bốn điều phải biết trước khi gọi một công cụ quét, cả bốn đã đo:** "
            "(1) `ffuf` và `nuclei` **không** đọc biến môi trường proxy, nên chúng sẽ báo network "
            'unreachable trừ khi bạn truyền tay: `ffuf -x "$http_proxy"` và '
            '`nuclei -proxy "$http_proxy"`. curl và sqlmap thì tự đọc, không cần cờ. '
            "**Tuyệt đối không dùng `sqlmap --ignore-proxy`**: nó đi vòng chỗ ghi bằng chứng, nên "
            "request sẽ không có id nào và cũng không tới được mục tiêu. "
            "(2) `nuclei` phải luôn có **`-ni`**. Mặc định nó gọi ra các máy chủ OAST ngoài như "
            "`oast.pro`, tức ngoài phạm vi kiểm thử, và chúng bị chặn. `nuclei` nhận thẳng đặc tả "
            "bằng `-im openapi`, đó là cách dùng nó đúng việc ở đây. "
            f"(3) Một lệnh bị hạ sau **{int(EXEC_TIMEOUT)} giây** và trả mã 124. Nên giới hạn "
            "phạm vi và đặt `-rate`, `-t`, `--threads`, `-timeout` cho vừa, chứ quét cả app trong "
            "một lệnh. "
            "(4) Request của công cụ quét **ăn vào cùng ngân sách** với request của bạn, và đây "
            "là chỗ dễ kết thúc một run nhất. Đo được qua chính proxy này: `sqlmap --level 1` trên "
            "MỘT tham số tốn **26** request, `nuclei` hai template bằng `-id` tốn **6**, còn "
            "`ffuf` trên cả `dirb/small.txt` tốn **959**, tức gấp ba toàn bộ ngân sách của một run "
            "VAmPI. Nên cắt danh sách bằng `head -N ... | ffuf -w -`, hoặc dựng ứng viên từ chính "
            "đặc tả. Xem ngân sách còn lại trước khi gọi. "
            "(5) Danh sách từ: `/usr/share/wordlists/dirb/common.txt` 4.614 dòng, `small.txt` 959, "
            "và `rockyou.txt` 14 triệu dòng **chỉ** dùng cho mật khẩu và khoá ký, không dùng dò "
            "đường dẫn. "
            f"(6) Kết quả của bạn bị cắt ở {MAX_RESULT} ký tự, giữ cả đầu và cuối. Với output dài "
            "thì **ghi ra file rồi đọc lại phần cần**, đừng để nó bị cắt: "
            "`<lệnh> > /work/out.txt 2>&1; tail -40 /work/out.txt`, rồi `grep` hoặc `sed -n` trên "
            "`/work/out.txt` để lấy đúng dòng bạn muốn. Cách này giữ được toàn bộ output trong "
            "container mà không tiêu chỗ trong hội thoại. "
            "**Khôi phục khoá ký HMAC thì dùng `john --format=HMAC-SHA256`, không dùng hashcat**: "
            "mode JWT của hashcat chết ở kernel OpenCL trong container này. "
            "Chỉ `/work` ghi được, cỡ 64MB, phần còn lại chỉ đọc, và container không chứa mã nguồn "
            "hay dữ liệu của mục tiêu. "
            "**Dùng đúng URL mà đặc tả khai trong `servers`, kể cả `localhost`**, ví dụ "
            "`curl -i http://localhost:5000/`. Container không nối thẳng tới mục tiêu, nó đi qua "
            "một proxy, và proxy chạy ở chỗ nối được. Đừng đổi tên host, vì proxy nhận diện mục "
            "tiêu bằng đúng tên host của `servers`: đổi nó thì request bị xếp ngoài phạm vi và "
            "không dùng làm bằng chứng được. "
            "**Cách lấy id của một request gửi từ đây, bắt buộc nếu bạn muốn nộp nó làm bằng "
            "chứng:** proxy thêm hai header vào mỗi response, `X-Api-Agent-Request-Id` cho "
            "`request_id` và `X-Api-Agent-Response-Id` cho `response_id` của submit_finding. "
            "`curl -s` **không in header nào**, nên dùng `curl -i`, hoặc lấy riêng hai số đó bằng "
            "`curl -s -D - -o /dev/null <url> | grep -i x-api-agent`. Không đọc hai header này thì "
            "công bạn bỏ ra ở đây không thành bằng chứng nào được, vì cửa nộp finding tra lại từng "
            "id. Kết quả luôn mang mã thoát.",
        )
        def shell(command: str) -> str:
            """Chạy một lệnh shell.

            Lệnh chạy trong một container Linux tối giản, **không** trên máy chủ điều phối.
            Container
            có `curl`, `jq`, `python3`, và một thư mục ghi được là `/work`. Phần còn lại của hệ
            thống file là chỉ đọc, và nó **không** chứa mã nguồn hay dữ liệu của mục tiêu.

            **Thân docstring này KHÔNG tới model.** `tools/registry.py` chốt rằng `description`
            của `@reg.tool` là thứ duy nhất của phần mô tả mà model đọc được, cộng phần `Args:`.
            Nên mọi thứ model **phải** biết nằm ở `description` ngay trên, và phần dưới đây là ghi
            chú cho người đọc code.

            Ghi ra đây vì chỗ này đã hỏng thật: bản trước của thân docstring bảo dùng
            `host.docker.internal`, trong khi `description` bảo dùng đúng tên host của `servers`,
            tức `localhost`. Hai câu ngược nhau, và câu sai là câu người đọc code thấy trước.

            Mục tiêu nghe trên máy chủ, không trong container này, nhưng agent **vẫn gọi
            `localhost`**: proxy nhận diện mục tiêu bằng đúng tên host của `servers`, nên đổi tên
            host là tự đẩy request ra ngoài phạm vi.

            Về id của request gửi từ đây: proxy đặt `X-Api-Agent-Request-Id` và
            `X-Api-Agent-Response-Id` lên mỗi response, xem `proxy/addon.py`. Đo ngày 06/10/2026
            trên 11 run: **644** request `source=shell` và chỉ **17** được một finding dẫn tới, với
            `20261005-crapi-full` là 110 trên 0. Nguyên nhân là `description` cũ hứa "có id tra lại
            được" mà không nói id ở đâu, và ví dụ của nó dùng `curl -s`, tức đúng dòng lệnh **ẩn**
            header cần. Đã sửa cả hai. Xem `tests/test_shell_noi_duoc_id.py` cho dấu hiệu phải xét
            lại.

            Kết quả luôn mang mã thoát. Mã 124 nghĩa là lệnh vượt thời gian cho phép và đã bị hạ.

            Args:
                command: Lệnh shell, chạy bằng `sh -c`.
            """
            from sandbox.supervisor import SandboxError

            # Trần request cho cả shell, mục 416 `DECISIONS.md`, `docs/RAO_CAN_TOOL.md` mục 2.4.
            # Trước đó trần chỉ được kiểm trong `http_request`, nên `runs/v22-do` expensr lần 2 gửi
            # 353 request trên trần 320 qua shell, và từ request 304 trở đi agent không còn nhận
            # lời nhắc ngân sách nào vì lời nhắc cũng chỉ gắn vào kết quả `http_request`.
            # Kiểm TRƯỚC khi chạy: một lệnh đang chạy thì không dừng giữa chừng được, nên một lượt
            # `ffuf` bắt đầu sát trần vẫn có thể vượt một ít. Đó là chỗ hở còn lại.
            if ngan_sach is not None and ngan_sach.exhausted():
                raise ToolError(
                    f"hết ngân sách request: đã gửi {ngan_sach.used()} trên trần "
                    f"{ngan_sach.plan.max_requests}. Không chạy thêm lệnh nào đi tới mục tiêu. "
                    "Nộp những finding đã chứng minh được, rồi kết thúc."
                )
            try:
                ket = str(sandbox.exec(command))
            except SandboxError as exc:
                raise ToolError(str(exc)) from exc
            nhac = ngan_sach.notice() if ngan_sach is not None else None
            return f"{ket}\n\n{nhac}" if nhac else ket

    return reg
