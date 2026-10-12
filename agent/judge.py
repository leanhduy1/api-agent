r"""Validator judge, kiểu B1. Một lượt model với context sạch, chấm một finding.

Ô làn A tuần 5. `docs/PLAN.md:121` nguyên văn: "Sau khi một finding được nộp, code gọi một lượt
model mới với context sạch, chỉ thấy finding cộng cặp request và response thô lấy từ log, câu
hỏi duy nhất là bằng chứng này có đỡ được kết luận này không. Một lượt, khoảng 5K token."

**Vì sao nó nằm ở `agent/` chứ `tools/`.** `CLAUDE.md` mô tả `tools/` là "module Python thuần,
không biết gì về LLM", mà judge gọi model. Nó cũng không thuộc `backends/`: nó **dùng** một
backend chứ không phải một backend.

**Vì sao kiểu B chứ kiểu A**, theo `docs/PLAN.md:123`: judge phải không thấy lịch sử của agent
đã tìm ra finding, nếu không nó bị chính lập luận đó dẫn dắt. Subagent kiểu Strix thừa kế trọn
lịch sử của cha nên không dùng được cho việc này. Và mọi finding phải được chấm, không phải chỉ
những finding mà model nhớ ra là nên chấm.

Context sạch cài bằng ba thứ: một `system` riêng không liên quan prompt của run, một `task` dựng
từ **dữ liệu thô trong kho bằng chứng** chứ từ transcript, và một sổ tool **rỗng**.

**Mặc định TẮT.** Mỗi finding tốn thêm một lượt model, và `CLAUDE.md` chốt "không chạy run thật
nếu không được bảo". Bật bằng cờ cấu hình, xem `agent/runner.py`.

Tra Strix, 04/10/2026, lệnh tra tái lập được:

    grep -rn "fail open\|except Exception" vendor/strix/strix/report/dedupe.py

Strix có một lượt LLM tương tự cho khử trùng lặp, và nó **fail open**: lỗi thì coi như không
trùng. `docs/PLAN.md:128` đã ghi lại chuyện đó. Ở đây **cố ý đi ngược**, xem `KHONG_RO`.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from backends.base import Budget
from proxy.store import EvidenceStore
from tools.finding import Finding
from tools.noi_dung_ngoai import boc_ket_qua
from tools.registry import Registry

# Trạng thái thứ ba, và nó là chỗ đi khác Strix.
#
# Judge tồn tại để bắt cảnh báo sai. **Fail open** sang "có ủng hộ" biến mọi lỗi hạ tầng thành
# một phiếu thuận: một run mà model judge bị rate limit sẽ khai 100 phần trăm finding được ủng
# hộ, và con số đó đi thẳng vào chương 5. **Fail closed** sang "không ủng hộ" cũng sai, nó biến
# lỗi hạ tầng thành bằng chứng chống lại finding.
#
# Nên mọi đường hỏng về đây, và trạng thái này phải **đếm riêng** chứ không gộp vào bên nào.
# Một tỷ lệ `khong_ro` cao là dấu hiệu judge không chạy được, chứ không phải một kết quả.
KHONG_RO = "khong_ro"

HOP_LE = ("co", "khong", KHONG_RO)

SYSTEM = """Bạn chấm **một** bằng chứng, không đi dò thêm.

Bạn nhận một kết luận về lỗ hổng, cộng cặp request và response **thô** lấy từ nhật ký. Bạn
không thấy và không cần thấy quá trình tìm ra nó.

Câu hỏi duy nhất: **bằng chứng dưới đây có đỡ được kết luận này không?**

Trả lời đúng một khối JSON, không gì khác sau nó:

    {"ung_ho": "co" hoặc "khong", "ly_do": "một câu"}

`co` nghĩa là cặp request và response này, tự nó, đủ để một người đọc kết luận như vậy.
`khong` nghĩa là không đủ, kể cả khi kết luận có thể đúng vì một lý do khác. Thiếu phép đối
chứng, thiếu dấu hiệu quyền sở hữu, hay response không chứa thứ mà kết luận nói tới, đều là
`khong`.

Đừng rộng lượng. Một kết luận đúng mà bằng chứng không đỡ nổi vẫn là `khong`."""

# Cắt thân request và response. Một response HTML dài vài trăm KB sẽ nuốt trọn ngân sách token
# của lượt chấm, và plan đã định cỡ lượt này khoảng 5K token.
CAT_THAN = 2_000


@dataclass(frozen=True, slots=True)
class PhanQuyetJudge:
    finding_id: str
    ung_ho: str
    ly_do: str
    loi: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "ung_ho": self.ung_ho,
            "ly_do": self.ly_do,
            "loi": self.loi,
            # Nói ra nguồn, cùng lý lẽ với `eval/do_phu.py` và với
            # `vendor/strix/strix/report/coverage.py`: đây là **lời khai của một model**, không
            # phải một phép đo. Nó bắt lớp lỗi mà verifier replay tất định không bắt được, và
            # nó cũng sai được theo cách mà một phép replay thì không.
            "nguon": "model_tu_khai",
        }


def dung_cau_hoi(finding: Finding, evidence: EvidenceStore) -> str:
    """Câu hỏi cho judge, dựng từ **dữ liệu thô trong kho** chứ từ transcript.

    Có cả `description` của finding, vì đó chính là kết luận đang được chấm. Không có lịch sử
    hội thoại, không có lập luận trung gian, không có finding nào khác.
    """
    req = evidence.get_request(finding.evidence.request_id)
    # `Evidence.response_id` là `int | None` từ 12/10/2026: `None` nghĩa là lần gửi đã **treo**,
    # tức chính cái treo đó là bằng chứng. Và `get_response` vẫn trả `None` được ngay cả với một
    # id có thật, nếu kho bằng chứng mở từ thư mục khác. Xử cả hai chỗ bằng cùng một nhánh.
    resp = (
        evidence.get_response(finding.evidence.response_id)
        if finding.evidence.response_id is not None
        else None
    )
    phan = [
        "## Kết luận cần chấm",
        f"- Lớp lỗ hổng: {finding.vuln_class}",
        f"- Operation: {finding.operation_key}",
        f"- Tham số: {finding.parameter or 'không nêu'}",
        f"- Tiêu đề: {finding.title}",
        f"- Mô tả: {finding.description}",
        "",
        "## Request",
        _mo_ta_request(req),
        "",
        "## Response",
        _mo_ta_response(resp),
    ]
    return "\n".join(phan)


def cham_mot_finding(
    finding: Finding,
    evidence: EvidenceStore,
    backend: Any,
) -> PhanQuyetJudge:
    """Chấm một finding bằng một lượt model, context sạch.

    `backend` giữ đúng giao diện `backends.base.Backend`, nên phép kiểm chạy nó bằng
    `scripted` và không tốn hạn mức.
    """
    if evidence.get_request(finding.evidence.request_id) is None:
        # Không có bằng chứng trong kho thì không có gì để chấm, và **đừng tốn một lượt model**
        # để hỏi về một thứ không tồn tại. Trường hợp này đáng lẽ không xảy ra, vì
        # `FindingStore` đã từ chối finding có `request_id` không tồn tại, nhưng một kho bằng
        # chứng mở từ thư mục khác thì vẫn vào được đây.
        return PhanQuyetJudge(
            finding_id=finding.id,
            ung_ho=KHONG_RO,
            ly_do="không tìm thấy request trong kho bằng chứng",
            loi=f"request_id {finding.evidence.request_id} không có trong kho",
        )

    try:
        ra = backend.run(
            system=SYSTEM,
            task=dung_cau_hoi(finding, evidence),
            # Sổ tool **rỗng**. Judge chỉ trả lời, không dò thêm: trao tool là trao cho nó một
            # đường tự thuyết phục, và lúc đó nó không còn chấm cặp bằng chứng được giao nữa.
            registry=_khong_tool(),
            # Một lượt, đúng câu plan. Trần tool call là 0 vì không có tool nào.
            budget=Budget(max_turns=1, max_tool_calls=0),
        )
    except Exception as exc:
        return PhanQuyetJudge(
            finding_id=finding.id,
            ung_ho=KHONG_RO,
            ly_do="lượt chấm không chạy được",
            loi=f"{type(exc).__name__}: {exc}",
        )

    return _doc_phan_quyet(finding.id, str(getattr(ra, "final_text", "") or ""))


def _khong_tool() -> Registry:
    return Registry()


def _doc_phan_quyet(finding_id: str, text: str) -> PhanQuyetJudge:
    """Đọc khối JSON **cuối cùng** trong câu trả lời.

    Cuối cùng chứ đầu tiên: model hay viết một đoạn suy nghĩ rồi mới tới kết luận, và trong
    đoạn đó có thể có một khối JSON ví dụ. Khối cuối là khối nó chốt.
    """
    khoi = re.findall(r"\{[^{}]*\}", text, flags=re.S)
    for tho in reversed(khoi):
        try:
            d = json.loads(tho)
        except ValueError:
            continue
        if not isinstance(d, dict) or "ung_ho" not in d:
            continue
        gt = str(d.get("ung_ho", "")).strip().lower()
        if gt not in ("co", "khong"):
            # Một giá trị lạ **không** được đoán về gần nhất. "co le" không phải "co".
            break
        return PhanQuyetJudge(
            finding_id=finding_id, ung_ho=gt, ly_do=str(d.get("ly_do", "")).strip()
        )
    return PhanQuyetJudge(
        finding_id=finding_id,
        ung_ho=KHONG_RO,
        ly_do="không đọc được phán quyết từ câu trả lời",
        loi=f"câu trả lời dài {len(text)} ký tự, không có khối JSON hợp lệ",
    )


# **Vì sao hai hàm dưới bọc JSON chứ nối chuỗi, sửa 06/10/2026 sau một lượt review context sạch.**
#
# Bản trước nối `["HTTP 403", "<header>: <value>", "", <thân response>]` bằng `"\n".join(...)`. Thân
# response là byte của **mục tiêu**, nên một thân chứa
#
#     HTTP 200
#     Content-Length: 1234
#
#     {...}
#
# dựng lại được nguyên khuôn mô tả response ngay bên dưới bản thật, và judge không có cách nào biết
# dòng nào của ai.
#
# **Nặng hơn chỗ cùng loại ở `agent/tools.py` một bậc**, và đó là lý do nó được sửa cùng ngày dù
# `tools/noi_dung_ngoai.py` sinh ra cho chỗ kia: đầu ra của đường này là `judge.json`, tức một
# **phán quyết đi vào số đo**, chứ chỉ là context làm việc của agent. Một mô tả response bị mục tiêu
# dựng thêm là một lần judge chấm trên dữ liệu bịa.
#
# Phép kiểm chống trôi của `tests/test_noi_dung_ngoai.py` bản đầu **chỉ quét `agent/tools.py`** nên
# nó không thấy chỗ này. Đã nới sang `agent/judge.py` và `sandbox/supervisor.py`.
def _mo_ta_request(req: Any) -> str:
    if req is None:
        return "(không có)"
    headers: dict[str, str] = {}
    for k, v in req.headers:
        # Không đưa giá trị token vào câu hỏi. Nó không giúp chấm được gì, và `CLAUDE.md` chốt
        # rằng thứ gửi ra ngoài chỉ chứa cái cần về mặt kỹ thuật. Tên header thì giữ, vì
        # "request này có mang Authorization hay không" là một dữ kiện để chấm.
        headers[k] = (
            "<có, giá trị đã ẩn>" if k.lower() in ("authorization", "cookie", "x-api-key") else v
        )
    return boc_ket_qua(
        harness={
            "method": req.method,
            "url": req.url,
            "danh_tinh": req.identity or "khuyết danh",
        },
        ngoai={"headers": headers, "than_request": _than(req.body)},
    )


def _mo_ta_response(resp: Any) -> str:
    if resp is None:
        return "(không có response, request chưa nhận được trả lời)"
    return boc_ket_qua(
        harness={"status": resp.status},
        ngoai={"headers": dict(resp.headers), "than_response": _than(resp.body)},
    )


def _than(body: bytes) -> str:
    if not body:
        return ""
    try:
        s = body.decode("utf-8", errors="replace")
    except Exception:  # pragma: no cover
        return f"<{len(body)} byte nhị phân>"
    if len(s) > CAT_THAN:
        return s[:CAT_THAN] + f"\n... (cắt, tổng {len(s)} ký tự)"
    return s
