"""Backend chạy bằng `claude-agent-sdk`.

Phần dịch message tách thành hàm thuần `translate`, test được mà không cần gọi model. Phần
lái vòng lặp mỏng và **chưa từng chạy với model thật**, vì mỗi run tốn hạn mức của nhóm và
theo `CLAUDE.md` thì phải được yêu cầu rõ ràng. Xem ghi chú treo trong `PROGRESS.md`.

Ba bẫy đã biết, luật khoá ở `backends/sdk_options.py` và có phép kiểm ở
`tests/test_agent_sdk_options.py`:

- `allowed_tools` phải có `Agent`, tắt hết built-in là tắt luôn tool `Agent`
- chi phí lấy từ `ResultMessage.total_cost_usd` và `.model_usage`, không phải `.usage`
- hạ `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS` xuống 4, mặc định 20 làm nhiễu số đo

Đã xác nhận trên SDK 0.2.161: `ResultMessage` có `total_cost_usd`, `model_usage`, `usage`,
`stop_reason`, `num_turns`. `AssistantMessage` có `parent_tool_use_id`, tức đếm được subagent.
`stop_reason` là `str | None`, nên **cơ chế** đọc tỷ lệ từ chối có, còn giá trị cụ thể khi bị
từ chối thì phải xác nhận ở run thật đầu tiên.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import itertools
import json
import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio.to_thread

from backends.base import (
    Budget,
    RunResult,
    SuKienTask,
    ToolCall,
    ToolCaller,
    ToolResult,
    Turn,
    Usage,
)
from backends.sdk_options import (
    build_env,
    build_options,
    chuyen_gia_definitions,
    cost_from_result,
)

log = logging.getLogger(__name__)

# Tên MCP server. Tool phơi cho model dưới dạng `mcp__<tên>__<tool>`, đúng hình dạng mà
# `docs/PLAN.md` giả định.
SERVER_NAME = "api_agent"


@dataclass(slots=True)
class Translated:
    transcript: list[Turn]
    usage: Usage
    stop_reason: str
    final_text: str
    # Dãy sự kiện vòng đời subagent do SDK phát ra, theo đúng thứ tự. Xem
    # `backends/base.SuKienTask` và `tests/test_su_kien_task.py`.
    task_events: tuple[SuKienTask, ...] = ()
    # Dãy mốc hạn mức theo đúng thứ tự SDK phát ra. `Usage.han_muc` là bản gộp của nó, còn dãy
    # này giữ **trục thời gian**, vì câu "hạn mức siết dần trong ngày" là một câu về thời gian.
    han_muc_moc: tuple[dict[str, Any], ...] = ()


def _su_kien_task(loai: str, msg: Any) -> SuKienTask:
    """Rút một `SuKienTask` từ một message vòng đời của SDK.

    Đọc bằng `getattr` chứ không theo từng lớp, vì bốn lớp `Task*Message` mang các tập trường
    khác nhau và SDK có thể thêm trường. Thiếu trường thì để `None`, **không** để chuỗi rỗng:
    rỗng và "không có" là hai chuyện, và `status` rỗng đọc thành một trạng thái tên là rỗng.
    """

    def doc(ten: str) -> str | None:
        gia_tri = getattr(msg, ten, None)
        return str(gia_tri) if gia_tri is not None else None

    du_lieu = getattr(msg, "usage", None)
    return SuKienTask(
        loai=loai,
        task_id=doc("task_id") or "",
        tool_use_id=doc("tool_use_id"),
        status=doc("status"),
        description=doc("description"),
        task_type=doc("task_type"),
        last_tool_name=doc("last_tool_name"),
        summary=doc("summary"),
        usage=dict(du_lieu) if isinstance(du_lieu, dict) else None,
    )


def _token_tu_rieng_usage(result: Any) -> int | None:
    """Tổng token đọc từ **riêng** `ResultMessage.usage`, hoặc `None` khi không đọc được.

    Chỉ dùng cho mục kiểm chứng 7, không dùng để báo cáo. Xem `Usage.usage_only_tokens`.

    `usage` của SDK là một dict khoá **snake_case**, khác `model_usage` vốn camelCase. Hai hình
    dạng khác nhau trong cùng một message, và đọc nhầm một bên ra số 0 im lặng, đúng lỗi mà
    `cost_from_result` đã mắc một lần với `model_usage`. Nhận cả dict lẫn object để không phụ
    thuộc một phiên bản SDK.

    **Phải cộng cả token cache, và bỏ nó làm bất đẳng thức của mục 7 TỰ ĐÚNG.** Một lượt review
    context sạch ngày 05/10/2026 bắt được: `cost_from_result` ở `backends/sdk_options.py:288-293`
    cộng `inputTokens + cacheCreationInputTokens + cacheReadInputTokens`, còn bản đầu của hàm này
    chỉ cộng `input_tokens + output_tokens`. Claude Code luôn bật prompt caching và `cache_read`
    thường lớn hơn `input_tokens` hàng chục lần, nên một run **không có subagent nào** vẫn thoả
    `usage_only_tokens < input_tokens + output_tokens`, chỉ vì hai bên đếm hai tập trường khác
    nhau.

    Đó đúng hình dạng mà chú thích của `Usage.usage_only_tokens` cảnh báo cho số 0, nguyên văn:
    "0 làm phép so luôn đúng, tức mục 7 tự qua mà không chứng minh gì". Và mọi fixture đều đặt
    cache bằng 0 nên phép kiểm không thấy được.
    """
    u = getattr(result, "usage", None)
    if u is None:
        return None

    def doc(ten: str) -> int | None:
        gia_tri = u.get(ten) if isinstance(u, dict) else getattr(u, ten, None)
        return gia_tri if isinstance(gia_tri, int) else None

    # Đúng **cùng tập trường** với `cost_from_result`, chỉ khác tên khoá. Hai bên đếm hai tập
    # khác nhau thì bất đẳng thức của mục 7 nói về chênh lệch tập trường chứ về subagent.
    ten = (
        "input_tokens",
        "output_tokens",
        "cache_creation_input_tokens",
        "cache_read_input_tokens",
    )
    gia_tri = [doc(x) for x in ten]
    if all(x is None for x in gia_tri):
        return None
    return sum(x or 0 for x in gia_tri)


def turn_tu_message(msg: Any) -> Turn:
    """Dựng một `Turn` từ **đúng một** `AssistantMessage`.

    Tách ra khỏi `translate` để **hai đường** dùng chung một phép dựng: đường cuối run của
    `translate`, và đường ghi tăng dần của `AgentSdkBackend._collect`. Dòng `S-20` của
    `docs/SOAT_STRIX.md` là lý do đường thứ hai tồn tại, và một bản sao chép hai lần logic này sẽ
    trôi khỏi nhau mà không ai thấy. `tests/test_transcript_tang_dan.py` khoá chuyện hai đường cho
    cùng kết quả.

    Message của subagent mang `parent_tool_use_id`. Đọc **trước** khi dựng `Turn`, vì
    `Turn.agent_id` cần nó và sổ tool call đối chiếu theo trường đó.
    """
    text, calls, loai_khoi = _split_content(getattr(msg, "content", []) or [])
    cha = getattr(msg, "parent_tool_use_id", None)
    return Turn(
        text=text,
        calls=tuple(calls),
        agent_id=str(cha) if cha else None,
        block_types=loai_khoi,
    )


def translate(messages: list[Any]) -> Translated:
    """Đổi dãy message của SDK thành `Turn` và `Usage`.

    Hàm thuần, không gọi mạng. Đây là chỗ mọi số đo của một run được rút ra, nên nó là chỗ
    đáng test nhất trong cả file.
    """
    transcript: list[Turn] = []
    usage = Usage()
    stop_reason = "error"
    final_text = ""
    # Đếm subagent theo tập id, không theo số message: một subagent sinh ra nhiều lượt.
    id_subagent: set[str] = set()
    # Từ chối đếm theo lượt, khử trùng, vì `ResultMessage` phản chiếu lượt cuối.
    tu_choi_theo_luot: set[str] = set()
    ket_qua_tu_choi = False

    task_events: list[SuKienTask] = []
    han_muc_moc: list[dict[str, Any]] = []

    for msg in messages:
        loai = type(msg).__name__
        # Đếm **trước** mọi nhánh xử, nên một lớp message chưa ai xử vẫn để lại dấu. Xem
        # `backends/base.Usage.message_types`.
        usage.message_types[loai] = usage.message_types.get(loai, 0) + 1

        if loai.startswith("Task") and loai.endswith("Message"):
            task_events.append(_su_kien_task(loai, msg))
            continue

        if loai == "RateLimitEvent":
            moc = _doc_han_muc(msg)
            if moc is not None:
                han_muc_moc.append(moc)
                _gop_han_muc(usage.han_muc, moc)
            continue

        if loai == "ConversationResetMessage":
            usage.conversation_resets += 1
            continue

        if loai == "MirrorErrorMessage":
            usage.mirror_errors += 1
            continue

        if loai == "AssistantMessage":
            luot = turn_tu_message(msg)
            text, calls, cha = luot.text, list(luot.calls), luot.agent_id
            transcript.append(luot)
            usage.tool_calls += len(calls)
            if text:
                final_text = text

            if cha:
                id_subagent.add(str(cha))
                usage.subagent_tool_calls += len(calls)
                if not text and not calls:
                    # Message của subagent không mang chữ cũng không mang lời gọi. Đếm riêng chứ
                    # không bỏ: xem `Usage.subagent_turns_rong`.
                    usage.subagent_turns_rong += 1
                # Đếm **riêng** lượt của subagent. Trước đó mọi lượt cộng vào cùng một số,
                # nên hai cấu hình khác số subagent có `turns` không so được: cấu hình 4
                # subagent trông như chạy nhiều lượt hơn trong khi agent gốc có thể chạy ít
                # hơn hẳn. Mà `turns` là một cột của mục 5.2.
                usage.subagent_turns += 1
            else:
                usage.turns += 1

            if getattr(msg, "stop_reason", None) == "refusal":
                tu_choi_theo_luot.add(str(getattr(msg, "message_id", "") or id(msg)))

        elif loai == "UserMessage":
            # Kết quả tool về trong `UserMessage.content` dưới dạng `ToolResultBlock`. Bỏ
            # nhánh này thì `Turn.results` luôn rỗng và `tool_errors` là hằng số 0 trong mọi
            # `run.json`, tức cột duy nhất phân biệt "agent gọi tool sai liên tục" với
            # "agent làm việc trơn" bị chết.
            results = _tool_results(getattr(msg, "content", []) or [])
            for r in results:
                # Gắn vào lượt **sở hữu** `tool_use_id`, không vào lượt vừa thêm. Với bốn chuyên
                # gia chạy song song thì giữa lúc gọi và lúc kết quả về có lượt của agent khác
                # chen vào được, và `transcript[-1]` lúc đó là lượt sai.
                vt = next(
                    (
                        i
                        for i in range(len(transcript) - 1, -1, -1)
                        if any(c.id == r.call_id for c in transcript[i].calls)
                    ),
                    len(transcript) - 1 if transcript else None,
                )
                if vt is None:
                    continue
                chu = transcript[vt]
                # **`agent_id=chu.agent_id` bắt buộc.** `Turn` là frozen dataclass và `agent_id`
                # có mặc định `None`, nên dựng lại mà bỏ trường đó là xoá nhãn và lượt của
                # subagent thành `root`. Lỗi thật, một lượt review context sạch ngày 04/10/2026
                # tìm ra: mọi lượt subagent có kết quả tool đi liền sau đều mất nhãn, **không
                # cảnh báo gì**, và nó sai đúng chiều làm con số của agent gốc lớn hơn thật. Xem
                # `tests/test_agent_sdk_translate.py::TestKetQuaToolKhongLamMatAgentId`.
                transcript[vt] = Turn(
                    text=chu.text,
                    calls=chu.calls,
                    results=(*chu.results, r),
                    agent_id=chu.agent_id,
                    # **`block_types=chu.block_types` bắt buộc**, cùng lý do với `agent_id` ở
                    # ngay trên. Mỗi trường thêm vào `Turn` là một trường chỗ này quên được, và
                    # quên thì không có gì báo lỗi: `Turn` có mặc định cho nó.
                    block_types=chu.block_types,
                )
            usage.tool_errors += sum(1 for r in results if r.is_error)
            # Từ chối của chốt chống bịa, tách riêng khỏi `tool_errors`. Khớp theo `call_id` để
            # biết lời gọi nào là `submit_finding`. **Không** lọc theo agent gốc, khác
            # `agent_blocks`: một chuyên gia bịa cũng là bịa, và bốn chuyên gia của
            # `runs/20261005-full-p4` gọi 134 trong tổng số lời gọi tool của run đó.
            # **Tra tên trên CẢ `transcript`, không trên một lượt.** Bản đầu dùng `chu.calls`, và
            # nó sai hai lần cùng lúc, một lượt review context sạch ngày 05/10/2026 tìm ra:
            #
            # 1. `chu` được gán **bên trong** vòng `for r in results`, nên một `UserMessage` không
            #    mang `ToolResultBlock` nào cho `results` rỗng, vòng không chạy, và dòng này ném
            #    `UnboundLocalError`. Lớp message đó có thật: `UserMessage.origin` của SDK nói nó
            #    được đặt trên "injected turns (task notifications, ...)". Tức một run thật có
            #    subagent sẽ **chết** ở đây, sau khi đã tiêu hạn mức, và triệu chứng trông như bug
            #    của backend chứ của chỗ này
            # 2. `chu` sau vòng là lượt sở hữu kết quả **cuối cùng** được xử, nên kết quả thuộc
            #    lượt khác tra ra `""` và không được đếm. Chú thích ở dòng 213 nói chính tình
            #    huống đó xảy ra với bốn chuyên gia chạy song song, tức cấu hình của ma trận
            #
            # Đo được sau khi sửa: hai kết quả của hai lượt về trong cùng một `UserMessage` cho 2,
            # bản trước cho 1, và đảo thứ tự thì bản trước cho 0.
            ten_theo_id = {c.id: c.name for t in transcript for c in t.calls}
            usage.tu_choi_bang_chung += sum(
                1
                for r in results
                if r.is_error and _la_submit_finding(ten_theo_id.get(r.call_id, ""))
            )

        elif loai == "ResultMessage":
            stop_reason = _stop_reason_of(msg)
            if getattr(msg, "stop_reason", None) == "refusal":
                # `ResultMessage.stop_reason` phản chiếu lượt cuối, nên một lần từ chối
                # thường xuất hiện ở cả `AssistantMessage` cuối lẫn đây. Đếm hai lần là tỷ
                # lệ từ chối của mục 5.2 gấp đôi.
                ket_qua_tu_choi = True
            cost = cost_from_result(msg)
            usage.usage_only_tokens = _token_tu_rieng_usage(msg)
            usage.cost_usd = cost.total_usd
            usage.input_tokens = cost.input_tokens
            usage.output_tokens = cost.output_tokens
            usage.input_tokens_tuoi = cost.input_tokens_tuoi
            usage.input_tokens_cache_ghi = cost.input_tokens_cache_ghi
            usage.input_tokens_cache_doc = cost.input_tokens_cache_doc
            usage.cost_reliable = cost.reliable
            usage.ly_do_dung_chi_tiet = _ly_do_dung_chi_tiet(msg)
            if getattr(msg, "result", None):
                final_text = str(msg.result)

    usage.subagents = len(id_subagent)
    # Đếm theo **tên khối**, đúng câu `docs/PLAN.md:509` viết. Xem `Usage.agent_blocks`.
    #
    # `t.agent_id is None` nghĩa là lượt của **agent gốc**, và nó bắt buộc: `transcript` chứa cả
    # lượt của subagent, mà `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=2` cho phép subagent gọi tiếp
    # `Agent`. Thiếu điều kiện này thì con số không còn là "số lần agent gốc gọi" như docstring
    # của `Usage.agent_blocks` khai. Một lượt review context sạch ngày 05/10/2026 bắt được.
    usage.agent_blocks = sum(
        1 for t in transcript if t.agent_id is None for c in t.calls if c.name == "Agent"
    )
    # Trong số đó, bao nhiêu hỏng. Khớp theo `call_id` chứ theo vị trí, vì một lượt mang nhiều lời
    # gọi và `results` không bảo đảm cùng thứ tự với `calls`. Xem `Usage.agent_blocks_loi` cho lý
    # do cột này tồn tại: không có nó thì dấu hiệu sai của `E-072` cho dương tính giả.
    usage.agent_blocks_loi = sum(
        1
        for t in transcript
        if t.agent_id is None
        for c in t.calls
        if c.name == "Agent"
        for r in t.results
        if r.call_id == c.id and r.is_error
    )
    # Tin nhắn gửi cho một chuyên gia đang chạy. Đếm ở **mọi tầng**, khác `agent_blocks` vốn chỉ
    # đếm của agent gốc: một chuyên gia nhắn cho chuyên gia khác cũng là chỉ thị không ghi ở đâu.
    usage.tin_nhan_dieu_phoi = sum(
        1 for t in transcript for c in t.calls if c.name == "SendMessage"
    )
    usage.refusals = len(tu_choi_theo_luot) or (1 if ket_qua_tu_choi else 0)
    usage.refusal_categories = [_refusal_category(None) for _ in range(usage.refusals)]
    return Translated(
        transcript=transcript,
        usage=usage,
        stop_reason=stop_reason,
        final_text=final_text,
        task_events=tuple(task_events),
        han_muc_moc=tuple(han_muc_moc),
    )


def _doc_han_muc(msg: Any) -> dict[str, Any] | None:
    """Rút một mốc hạn mức từ `RateLimitEvent`, hoặc `None` khi message không mang gì đọc được.

    Đọc bằng `getattr` chứ không theo lớp, cùng lý do với `_su_kien_task`: `RateLimitInfo` của
    bản 0.2.161 khai tám trường và SDK thêm trường là chuyện bình thường. Thiếu thì để `None`,
    **không** để 0: "chưa tiêu gì" và "không đo được" là hai chuyện khác nhau, và chính chỗ lẫn
    hai thứ đó là lý do `runs/20261005-crapi-p4` không trả lời được câu nó phải trả lời.
    """
    info = getattr(msg, "rate_limit_info", None)
    if info is None:
        return None
    ut = getattr(info, "utilization", None)
    return {
        "loai": str(getattr(info, "rate_limit_type", None) or "khong_ro"),
        "status": str(getattr(info, "status", "") or "khong_ro"),
        "utilization": float(ut) if isinstance(ut, (int, float)) else None,
        "resets_at": getattr(info, "resets_at", None),
        "overage_status": getattr(info, "overage_status", None),
    }


def _gop_han_muc(o: dict[str, dict[str, Any]], moc: dict[str, Any]) -> None:
    """Gộp một mốc vào bản tổng theo cửa sổ hạn mức. Sửa tại chỗ."""
    loai = moc["loai"]
    ut = moc["utilization"]
    cu = o.get(loai)
    if cu is None:
        o[loai] = {
            "dau": ut,
            "cuoi": ut,
            "cao_nhat": ut,
            "tieu_trong_run": 0.0 if ut is not None else None,
            "so_su_kien": 1,
            "trang_thai_cuoi": moc["status"],
            "resets_at": moc["resets_at"],
        }
        return
    cu["so_su_kien"] += 1
    cu["trang_thai_cuoi"] = moc["status"]
    if moc["resets_at"] is not None:
        cu["resets_at"] = moc["resets_at"]
    if ut is None:
        return
    cu["cuoi"] = ut
    # `dau` có thể còn `None` nếu mốc đầu thiếu `utilization`. Lúc đó mốc này là mốc đầu đọc
    # được, và hiệu số tính từ đó, chứ không tính từ 0.
    if cu["dau"] is None:
        cu["dau"] = ut
    cu["cao_nhat"] = ut if cu["cao_nhat"] is None else max(cu["cao_nhat"], ut)
    cu["tieu_trong_run"] = cu["cuoi"] - cu["dau"]


def _split_content(content: list[Any]) -> tuple[str, list[ToolCall], tuple[str, ...]]:
    """Tách một message thành chữ, lời gọi tool, và **tên lớp của mọi khối**.

    Giá trị thứ ba thêm ngày 04/10/2026. Hai giá trị đầu bỏ im lặng mọi khối không thuộc hai
    loại đã biết, nên `runs/muc9b` khai 302 lượt subagent với 3 lời gọi tool mà không ai nói
    được 299 lượt kia mang gì. Xem `backends/base.Turn.block_types` và mục `[ĐỀ XUẤT]` ngày
    04/10/2026 trong `DECISIONS.md`.
    """
    text_parts: list[str] = []
    calls: list[ToolCall] = []
    types: list[str] = []
    for block in content:
        loai = type(block).__name__
        types.append(loai)
        if loai == "TextBlock":
            text_parts.append(str(getattr(block, "text", "")))
        elif loai == "ToolUseBlock":
            calls.append(
                ToolCall(
                    id=str(getattr(block, "id", "")),
                    name=str(getattr(block, "name", "")),
                    arguments=dict(getattr(block, "input", {}) or {}),
                )
            )
    return "\n".join(p for p in text_parts if p).strip(), calls, tuple(types)


# Bốn trường của `ResultMessage` nói **vì sao** một run dừng, chi tiết hơn `stop_reason`. Kiểm bằng
# `dataclasses.fields(ResultMessage)` trên SDK 0.2.161, và `tests/test_ly_do_dung_chi_tiet.py` khoá
# chiều đó lại để bản sửa không đọc bốn tên không tồn tại rồi xanh mãi mãi.
_TRUONG_LY_DO = ("api_error_status", "terminal_reason", "errors", "permission_denials")


def _ly_do_dung_chi_tiet(msg: Any) -> dict[str, Any]:
    """Nguyên văn thứ SDK khai về lý do dừng. `{}` nghĩa là SDK không khai gì.

    **Vì sao cần, dòng `S-14`, nguồn `lessons/_src/strix-07.body` mục 06.** Bài đó nêu "Hết credit ở
    phía provider và hết ngân sách do Strix tự quản là hai cơ chế ở hai tầng, và chỉ cơ chế thứ hai
    được phản ánh vào cờ". Ở đây `_stop_reason_of` quy mọi lỗi không phải `refusal` về `"error"`.

    Đo trước khi sửa: một lượt grep ba trong bốn tên trên `runs/*/run.json` ra **0** ở mọi run, và
    docstring của `_refusal_category` **gọi tên ba trong bốn** rồi không đọc cái nào.
    `runs/20261005-crapi-p4` cho thấy hậu quả: `stop_reason="error"` với `turns=0` và `cost_usd=0`,
    trong khi sổ của nó có 356 dòng và kho có 384 request. Ba nguyên nhân khác nhau, provider cắt,
    hạn mức hết, một bug của harness, nhận cùng một chữ.

    **Không đổi `stop_reason`**, vì sáu giá trị đó là từ vựng mà `eval/muc8.py`, `eval/cham.py` và
    `scripts/soat_run.py` đã khoá, nên đổi chúng là đổi một biến của mục 5.2. Trường này nằm
    **cạnh** nó.

    Bỏ khoá rỗng chứ giữ chúng với giá trị rỗng: một dict đầy khoá rỗng làm mọi run `done` mang bốn
    cột vô nghĩa, và lúc đó cột này thành nhiễu.
    """
    ra: dict[str, Any] = {}
    for ten in _TRUONG_LY_DO:
        gia_tri = getattr(msg, ten, None)
        if gia_tri in (None, "", [], {}):
            continue
        ra[ten] = gia_tri
    return ra


def bo_ghi_nen_context(duong: Path) -> Callable[[dict[str, Any]], None]:
    """Bộ ghi cho hook `PreCompact`, một dòng JSON mỗi lần SDK nén context. Dòng `S-15`.

    **Tạo file rỗng ngay**, không chờ sự kiện đầu tiên. Lý do là một chỗ phân biệt thật: một file
    rỗng nghĩa là "đã nối và chưa nén lần nào", còn file **không tồn tại** nghĩa là "chưa ai nối".
    Hai trạng thái đó dẫn tới hai kết luận khác nhau về một recall thấp ở run dài, và một thư mục
    run không phân biệt được chúng là một thư mục không trả lời được câu hỏi.

    Cùng khuôn `bo_ghi_stderr` ngay dưới: nối từng dòng, mở rồi đóng mỗi lần, không ném. Mở rồi
    đóng vì cùng lý do với `Record.ghi_turn_ngay`, tức một handle mở để dòng cuối trong buffer lúc
    tiến trình bị giết.
    """
    with contextlib.suppress(OSError):
        duong.touch(exist_ok=True)

    def ghi(ban_ghi: dict[str, Any]) -> None:
        with (
            contextlib.suppress(OSError, TypeError, ValueError),
            duong.open("a", encoding="utf-8") as f,
        ):
            f.write(json.dumps(ban_ghi, ensure_ascii=False) + "\n")

    return ghi


def bo_ghi_stderr(duong: Path) -> Callable[[str], None]:
    """Bộ ghi stderr của tiến trình con SDK, nối vào một file cạnh `run.json`.

    **Ra file chứ ra màn hình**, vì một run thật chạy hàng chục phút trong nền nên stderr phải đọc
    lại được sau. Cùng lý lẽ với `mitmdump.log`.

    **Không bao giờ ném.** Nó chạy trên đường callback của SDK, nên một lỗi ở đây sẽ giết một run
    tốn hạn mức của nhóm để đổi lấy một dòng log. Cùng lý lẽ với `Registry.call` bắt mọi lỗi của
    `observer`.

    Mở và đóng file ở **mỗi dòng** chứ không giữ một handle: callback có thể được gọi từ một luồng
    khác, và một handle mở suốt run là một chỗ mất dòng nếu tiến trình bị giết. Số dòng stderr của
    một run khoẻ là rất nhỏ nên chi phí mở lại không đáng kể, còn run hỏng thì đúng lúc cần từng
    dòng.

    **Tạo file rỗng ngay, thêm 06/10/2026 tối, cùng lý lẽ với `bo_ghi_nen_context` ngay trên.** Bản
    trước chỉ tạo file khi có dòng đầu tiên, nên "vắng file" **nhập nhằng** giữa hai kết luận khác
    nhau: một run khoẻ không có dòng stderr nào, và một run mà **chưa ai nối** bộ ghi. Đo được ngay
    trong phiên thêm nó: `ls runs/*/sdk-stderr.log` ra **0 file** trên 23 thư mục run, kể cả run
    `20261006-vampi-full-sdk` vừa chạy qua đúng đường này và `stop_reason=done`.

    Chuyện đó làm hỏng đúng thứ dòng `S-25` tồn tại để sửa. `S-25` nói hai run khói chết với
    `ProcessError` kèm câu "Check stderr output for details" mà không ai bắt stderr. Nếu lần sau một
    run lại chết như thế và thư mục **không có** `sdk-stderr.log`, thì người đọc không phân biệt
    được
    "SDK không in gì ra stderr" với "bộ ghi không được nối ở đường chạy đó". Nay file rỗng nghĩa là
    đã nối, và vắng file nghĩa là một chỗ hỏng.
    """
    with contextlib.suppress(OSError):
        duong.parent.mkdir(parents=True, exist_ok=True)
        duong.touch(exist_ok=True)

    def ghi(dong: str) -> None:
        try:
            duong.parent.mkdir(parents=True, exist_ok=True)
            with duong.open("a", encoding="utf-8") as f:
                f.write(dong.rstrip("\n") + "\n")
        except Exception:
            log.debug("khong ghi duoc stderr cua SDK", exc_info=True)

    return ghi


def _stop_reason_of(msg: Any) -> str:
    """Quy `stop_reason` của SDK về từ vựng của `backends/base.py`."""
    raw = getattr(msg, "stop_reason", None)
    if raw == "refusal":
        return "refusal"
    if getattr(msg, "is_error", False):
        return "error"
    subtype = getattr(msg, "subtype", "")
    if subtype in ("error_max_turns", "error_during_execution"):
        # `max_turns` chứ không `budget`: xem chú thích của `StopReason` ở `backends/base.py`.
        return "max_turns" if subtype == "error_max_turns" else "error"
    return "done"


def _tool_results(content: list[Any]) -> list[ToolResult]:
    ra: list[ToolResult] = []
    for block in content:
        if type(block).__name__ != "ToolResultBlock":
            continue
        noi_dung = getattr(block, "content", "")
        if isinstance(noi_dung, list):
            noi_dung = " ".join(
                str(getattr(b, "text", b.get("text", "") if isinstance(b, dict) else ""))
                for b in noi_dung
            )
        ra.append(
            ToolResult(
                call_id=str(getattr(block, "tool_use_id", "")),
                content=str(noi_dung),
                is_error=bool(getattr(block, "is_error", False)),
            )
        )
    return ra


def _la_submit_finding(ten: str) -> bool:
    """Tên tool có phải `submit_finding`, nhận cả dạng trần và dạng có tiền tố MCP.

    Hai dạng vì hai backend: `scripted` gọi bằng tên trần, còn `agent_sdk` bọc `tools/` thành MCP
    server nên SDK thấy `mcp__api_agent__submit_finding`. Một phép so chỉ nhận một dạng sẽ ra 0
    trên đúng một backend **mà không báo gì**, cùng hình dạng với mục `[VỠ]` ngày 04/10/2026 về
    hai không gian id làm sổ tool call ghi đôi.

    So bằng hậu tố chứ bằng danh sách tiền tố cứng, vì tên server MCP là tham số của
    `backends/sdk_options.py` và nó đổi được mà chỗ này không biết.
    """
    return ten == "submit_finding" or ten.endswith("__submit_finding")


def _refusal_category(msg: Any) -> str:
    """Nhóm từ chối.

    SDK 0.2.161 **không có** trường `stop_details` trên `ResultMessage` hay
    `AssistantMessage`, đã kiểm bằng `hasattr`. Nên cơ chế đọc *nhóm* từ chối hiện không
    tồn tại, và ghi `unknown` là ghi đúng sự thật. Nếu cần nhóm thì phải lấy từ
    `ResultMessage.errors`, `api_error_status`, hoặc `terminal_reason`, và phải xác nhận ở
    một run thật trước khi tin.
    """
    return "unknown"


# Biến môi trường mà `tests/conftest.py` đặt cho cả tiến trình pytest và mọi tiến trình con của nó.
# Thêm 02/12/2026 sau khi một phép kiểm của `tests/test_ma_tran.py` khởi động **một run thật trên
# crAPI**, có gọi model, chạy 2 phút rưỡi trước khi bị giết tay. Nguyên nhân: phép kiểm dựa vào cổng
# tập giữ kín để dừng trước lượt model đầu, và khi tập giữ kín đổi (mục 425 `DECISIONS.md`) thì cổng
# không còn chặn app đó. Một phép kiểm không được phép tốn hạn mức chỉ vì một hằng số đổi.
CAM_MODEL_THAT = "API_AGENT_CAM_MODEL_THAT"


def _chan_model_that(ham_query: Any) -> None:
    """Từ chối gọi `query` thật của SDK khi đang chạy dưới pytest.

    Hàm giả mà phép kiểm vá vào `claude_agent_sdk.query` thì đi qua, vì nó không thuộc module của
    SDK. Chỉ hàm thật mới gửi request tới model.
    """
    if os.environ.get(CAM_MODEL_THAT) != "1":
        return
    if str(getattr(ham_query, "__module__", "")).startswith("claude_agent_sdk"):
        raise RuntimeError(
            f"{CAM_MODEL_THAT}=1: tien trinh nay chay duoi pytest va khong duoc goi model that. "
            "Mot phep kiem da di toi backend agent_sdk that, nghia la cong chan no da khong chan."
        )


class AgentSdkBackend:
    def __init__(
        self,
        model: str,
        registry: ToolCaller,
        max_concurrent_subagents: int = 4,
        with_tools: bool = True,
        with_shell: bool = True,
        proxy_url: str | None = None,
        cwd: str | None = None,
        expert_prompts: dict[str, str] | None = None,
        ghi_turn: Callable[[Turn], None] | None = None,
    ) -> None:
        self._model = model
        self._registry = registry
        self._with_tools = with_tools
        self._with_shell = with_shell
        # Thư mục làm việc của tiến trình agent, đặt ra ngoài repo để `Bash` không `ls` thấy
        # `targets/<app>/ground_truth.json`. Xem `backends/sdk_options.build_options`.
        self._cwd = cwd
        # Prompt của từng subagent chuyên gia, rỗng nếu cấu hình không mang khối `coordination`.
        # Dựng ở `agent/runner._prompt_chuyen_gia` chứ không ở đây, vì nó cần `configs/<app>.yaml`
        # để biết skill framework, mà backend không nên biết gì về app.
        self._expert_prompts = expert_prompts or {}
        self._tool_counter = ToolCallCounter()
        self._env = build_env(max_concurrent=max_concurrent_subagents, proxy_url=proxy_url)
        # Dãy message của run đang chạy, giữ **trên instance** chứ trong một biến cục bộ của
        # `_collect`. Đây là chỗ sửa một lỗi đã mất một run thật: hạn mức phiên giết
        # `runs/20261005-crapi-p4` ở phút 30, exception bay lên từ `_collect`, và 356 lượt đã
        # nhận đi theo nó. Xem `TestCuuSoDoKhiBackendNem`.
        self._messages: list[Any] = []
        # Kết quả dựng được từ phần đã nhận, kể cả khi run ném. `agent/runner.py` đọc trường này
        # trong khối `finally` của nó.
        self.ket_qua_tam: RunResult | None = None
        # Nơi nhận từng `Turn` **ngay khi** nó tới, để một tiến trình bị giết vẫn để lại phần đã
        # ghi. `None` thì không ghi tăng dần, và `luu_transcript` cuối run vẫn là đường chính.
        # Dòng `S-20`, xem vòng lặp của `_collect`.
        self._ghi_turn = ghi_turn

    def run(
        self,
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
    ) -> RunResult:
        """Chạy một run, và **luôn** để lại `ket_qua_tam` kể cả khi SDK ném.

        Hình dạng `finally` rồi `raise` lại lấy từ `vendor/strix/strix/core/runner.py:648-667`:
        Strix bắt `BaseException`, ghi trạng thái qua `coordinator.set_status(..., "failed")`,
        rồi `raise`, và khối `finally` của nó gọi `coordinator._maybe_snapshot()` để chốt ảnh
        trạng thái trên **mọi** đường ra. Lấy đúng hình dạng đó, không chép cấu trúc: trạng thái
        ở đây không phải một cây agent do harness tự giữ, nó là dãy message đã nhận từ CLI.

        Vì sao nó đáng có: một exception ở đây gần như luôn là **hạn mức**, tức thứ không sửa
        được bằng cách chạy lại ngay. Bỏ phần đã nhận là trả giá hai lần cho cùng một lần siết.
        """
        self._messages = []
        self.ket_qua_tam = None
        try:
            asyncio.run(self._collect(system, task, registry, budget))
        finally:
            # Dựng kết quả trong `finally`, nên đường ném và đường thành công đi qua **cùng**
            # một chỗ. Hai nhánh riêng thì nhánh ít chạy là nhánh sai, và nhánh ít chạy ở đây
            # đúng là nhánh của run bị hạn mức giết.
            ra = translate(self._messages)
            self.ket_qua_tam = RunResult(
                stop_reason=ra.stop_reason,  # type: ignore[arg-type]
                final_text=ra.final_text,
                usage=ra.usage,
                transcript=ra.transcript,
                task_events=ra.task_events,
                han_muc_moc=ra.han_muc_moc,
            )
        return self.ket_qua_tam

    async def _collect(
        self, system: str, task: str, registry: ToolCaller, budget: Budget
    ) -> list[Any]:
        from claude_agent_sdk import ClaudeAgentOptions, create_sdk_mcp_server, query

        _chan_model_that(query)
        tools, counter = _sdk_tools(registry, budget)
        self._tool_counter = counter
        server = create_sdk_mcp_server(name=SERVER_NAME, tools=tools)
        ten_tool = [f"mcp__{SERVER_NAME}__{n}" for n in registry.names()]

        # Dựng cấu hình ở một chỗ duy nhất, `build_options`. Các phép kiểm ở
        # `tests/test_agent_sdk_options.py` khoá đúng hàm này, nên luật không lệch giữa
        # đường test và đường sản phẩm.
        opts = build_options(
            allowed_tools=ten_tool,
            model=self._model,
            with_tools=self._with_tools,
            system_prompt=system,
            # **Prompt đi qua file, không qua argv.** `MAX_ARG_STRLEN` là 131.072 byte và prompt
            # của crAPI là 144.037, nên đường argv làm run crAPI chết trước lượt model đầu tiên.
            # Đo ngày 05/10/2026, xem `TestPromptDiQuaFileKhongQuaArgv`.
            #
            # Đặt cạnh `agent-cwd` chứ **trong** nó: `cwd` là thư mục làm việc của tiến trình
            # agent, và dù built-in `Read` cùng `Bash` đã bị gỡ khỏi `allowed_tools`, không có lý
            # do để đặt một file của harness vào đúng thư mục agent ghi được.
            #
            # Nó cũng là một hiện vật có ích: `prompt_sha256` nói hai run cùng prompt hay không,
            # còn file này nói prompt đó **là gì**.
            system_prompt_path=(
                str(Path(self._cwd).parent / "system_prompt.txt") if self._cwd else None
            ),
            with_shell=self._with_shell,
            max_turns=budget.max_turns,
            cwd=self._cwd,
            # stderr của tiến trình con SDK, ghi ra `sdk-stderr.log` cạnh `run.json`. Dòng `S-25`:
            # hai run khói chết với `ProcessError` kèm câu "Check stderr output for details" mà
            # không ai bắt stderr, nên hai hình dạng hỏng khác nhau không phân biệt được.
            #
            # `self._cwd` là `runs/<id>/agent-cwd`, nên `.parent` là thư mục run. Đặt cạnh
            # `run.json` chứ **trong** `agent-cwd`, cùng lý lẽ với `system_prompt.txt` ngay trên:
            # không có lý do để đặt một file của harness vào đúng thư mục agent ghi được.
            ghi_stderr=(
                bo_ghi_stderr(Path(self._cwd).parent / "sdk-stderr.log") if self._cwd else None
            ),
            # Bản ghi mỗi lần SDK nén context, dòng `S-15`. Đặt cạnh `run.json` chứ trong
            # `agent-cwd`, cùng lý lẽ với `sdk-stderr.log` ngay trên.
            #
            # **Chưa chứng minh được trên một run thật**: nén chỉ nổ khi context gần trần nên không
            # run nào của `make check` chạm được nó. File rỗng nghĩa là **chưa đo được**, khác file
            # không tồn tại nghĩa là chưa ai nối. Đó là lý do tạo file sẵn ở
            # `bo_ghi_nen_context` chứ chỉ ghi khi có sự kiện.
            ghi_nen_context=(
                bo_ghi_nen_context(Path(self._cwd).parent / "nen_context.jsonl")
                if self._cwd
                else None
            ),
            # Cửa chốt trước khi agent gốc dừng, xem `agent/cua_chot.py`.
            chan_khi_dung=(
                getattr(registry, "cua_chot", None).tin_chan  # type: ignore[union-attr]
                if getattr(registry, "cua_chot", None) is not None
                else None
            ),
            # Ghi lại chuyên gia đã bung, **lúc đang chạy**, để cửa chốt nêu được nhóm skill chưa
            # tới agent nào. Xem mục 320 `DECISIONS.md`. `None` khi không có cửa chốt, để không
            # nối một hook không ai đọc.
            ghi_chuyen_gia=(
                getattr(registry, "ghi_chuyen_gia_da_bung", None)
                if getattr(registry, "cua_chot", None) is not None
                else None
            ),
            # Tên tool của chuyên gia phải là tên **đã gắn tiền tố MCP**, giống agent gốc. Dùng
            # tên trần thì SDK không khớp được và chuyên gia chạy với tay không.
            agents=(
                chuyen_gia_definitions(
                    self._expert_prompts,
                    model=self._model,
                    allowed_tools=ten_tool,
                    max_turns=budget.max_turns,
                )
                if self._expert_prompts and self._with_tools
                else None
            ),
        )
        options = ClaudeAgentOptions(
            mcp_servers={SERVER_NAME: server} if self._with_tools else {},
            # Môi trường tối thiểu, không đổ nguyên `os.environ` vào tiến trình agent. Giữ
            # lại đúng những biến cần để chạy được, phần còn lại của máy không liên quan tới
            # thí nghiệm và không nên đi vào đó.
            # Chỉ `self._env`. Đổ `os.environ` vào đây hoàn tác một fix của SDK:
            # `subprocess_cli.py` cố ý lọc `CLAUDECODE` để tiến trình con không tưởng mình
            # chạy lồng trong Claude Code, mà `options.env` được trộn sau bước lọc đó.
            env=self._env,
            **opts,
        )

        async for msg in query(prompt=task, options=options):
            self._messages.append(msg)
            # **Ghi tăng dần, dòng `S-20`.** `Record.luu_transcript` chạy một lần lúc kết thúc run
            # và nó nằm trong khối `finally` của `agent/runner.py`, nên một tiến trình bị **giết**
            # mất trọn transcript, trong khi `tool_calls.jsonl` thì còn vì nó được nối từng dòng.
            # Đúng chuyện bẫy `S-38` đã gây ra thật: một `timeout 600` giết run ở phút 10 và để
            # lại một thư mục run không có transcript nào.
            #
            # Docstring của `luu_transcript` nêu lý do chọn `jsonl` là "một run bị kill vẫn để lại
            # phần đã ghi". Trước hôm nay câu đó **không có hiệu lực**, và đường này làm nó đúng.
            # `suppress`: không được giết run vì một lần ghi hiện vật hỏng. Mất đường tăng dần
            # thì `luu_transcript` cuối run vẫn ghi đủ.
            if self._ghi_turn is not None and type(msg).__name__ == "AssistantMessage":
                with contextlib.suppress(Exception):
                    self._ghi_turn(turn_tu_message(msg))
        return self._messages


class ToolCallCounter:
    """Đếm tool call cho cả run, dùng chung giữa mọi tool.

    Đếm ở đây chứ không đếm trong `Registry`, vì trần là thuộc tính của **một run** còn
    `Registry` thì không biết gì về run. Và dùng chung một bộ đếm cho mọi tool, vì trần là
    tổng số lời gọi chứ không phải hạn mức từng tool.
    """

    def __init__(self) -> None:
        self._n = 0
        self._khoa = threading.Lock()

    def take(self) -> int:
        """Tăng rồi trả về số đã dùng, **nguyên tử**.

        Có khoá vì `_wrap_one` chạy trong nhiều luồng sau khi chuyển sang
        `anyio.to_thread.run_sync`, và bốn subagent gọi tool cùng lúc là chuyện bình thường.
        Không khoá thì hai luồng đọc cùng một số và trần bị vượt lặng lẽ.
        """
        with self._khoa:
            self._n += 1
            return self._n

    @property
    def used(self) -> int:
        return self._n


def _sdk_tools(
    registry: ToolCaller, budget: Budget | None = None
) -> tuple[list[Any], ToolCallCounter]:
    """Bọc từng tool của `Registry` thành `SdkMcpTool`.

    Schema lấy từ `Registry.tool_specs()`, tức cùng một nguồn với schema dùng ở chỗ khác.
    Thân tool là hàm đồng bộ nên nó chạy trong luồng riêng qua `anyio.to_thread.run_sync`,
    không chạy thẳng trong event loop của MCP server.
    """
    from claude_agent_sdk import tool as sdk_tool

    ra: list[Any] = []
    counter = ToolCallCounter()
    for spec in registry.tool_specs():
        ra.append(_wrap_one(sdk_tool, spec, registry, budget, counter))
    return ra, counter


def _wrap_one(
    sdk_tool: Any,
    spec: dict[str, Any],
    registry: ToolCaller,
    budget: Budget | None = None,
    counter: ToolCallCounter | None = None,
) -> Any:
    ten = spec["name"]
    dem = itertools.count()

    @sdk_tool(ten, spec["description"], spec["inputSchema"])  # type: ignore[untyped-decorator]
    async def handler(args: dict[str, Any]) -> dict[str, Any]:
        # Trần số tool call cưỡng chế **ở đây**, không ở vòng lặp. Với backend thật thì
        # vòng lặp nằm trong SDK và harness không thấy nó, nên trước đó `max_tool_calls`
        # chỉ `ScriptedBackend` tôn trọng, tức nó là một trần chỉ tồn tại trong test. Một
        # trần chỉ có trong test còn tệ hơn không có trần, vì `run.json` vẫn khai nó.
        if budget is not None and counter is not None:
            da_dung = counter.take()
            if da_dung > budget.max_tool_calls:
                return {
                    "content": [
                        {
                            "type": "text",
                            "text": (
                                f"hết trần tool call: đã dùng {da_dung - 1}/"
                                f"{budget.max_tool_calls}. Dừng mở hướng mới, chỉ đóng "
                                f"những nghi vấn đang dở bằng thứ đã có trong kho bằng chứng"
                            ),
                        }
                    ],
                    "is_error": True,
                }

        # `registry.call` là hàm đồng bộ, và nó gửi request HTTP thật nên có thể mất vài
        # giây. Gọi thẳng trong coroutine này thì nó **chặn event loop** của MCP server, nên
        # 4 subagent bị tuần tự hoá. Hệ quả cho phép đo: mục kiểm chứng 8 so cấu hình 1 và 4
        # subagent rồi kết luận "song song không làm hỏng đối chứng", trong khi thật ra
        # không có gì chạy song song cả.
        ket_qua: ToolResult = await anyio.to_thread.run_sync(
            functools.partial(
                registry.call,
                ToolCall(id=f"{ten}-{next(dem)}", name=ten, arguments=dict(args)),
            )
        )
        # Khoá là `is_error`, không phải `isError`. `create_sdk_mcp_server.run_tool` đọc
        # `result.get("is_error", False)`, nên viết camelCase là mọi lỗi tool được báo về
        # cho model như một kết quả thành công.
        return {
            "content": [{"type": "text", "text": ket_qua.content}],
            "is_error": ket_qua.is_error,
        }

    return handler
