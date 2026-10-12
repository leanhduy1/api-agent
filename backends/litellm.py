"""Backend `litellm`: vòng lặp tool tự viết, dùng khi `agent_sdk` không dùng được.

`docs/PLAN.md:33` định đúng file này, nguyên văn: *"litellm.py bọc tools/ thành JSON schema, vòng
lặp tự viết"*. Và `:48` nói nó là **bảo hiểm**, dùng khi một trong hai chuyện xảy ra: bị khoá hạn
mức, hoặc tỷ lệ từ chối đo được ở tuần 3 cao và không ổn định giữa các cấu hình. `:108` xếp nó là
"đường lui, không cần ngang tính năng", nên nó chạy **một agent**, không subagent.

Vì sao nó được viết 09/10/2026 chứ sớm hơn: cả hai điều kiện của `:48` **không xảy ra**. Đo trên 23
run thật, mọi run `stop_reason=done` và `refusals=0`, còn hạn mức thì làm chậm hoặc cắt chứ không
khoá. Nên tuần 3 chốt không làm, và chốt đó đúng. Thứ **sai** là `agent/cli.py:39` vẫn nhận
`litellm` vào `choices`, nên `--help` quảng cáo nó rồi `agent/runner.py` ném
`ValueError: backend 'litellm' chưa có` **sau khi** đã dựng thư mục run, bật mitmdump và dựng mạng.
Người học chốt làm nó thật thay vì gỡ lựa chọn.

TRA STRIX, và kết quả đổi hẳn thiết kế. Vòng lặp agent của Strix **chính là**
`openai-agents[litellm]`, `vendor/strix/pyproject.toml:36`. Nó **không** tự viết vòng lặp trên
litellm: `vendor/strix/strix/config/models.py:460-468` dựng `LitellmModel` của
`agents.extensions.models.litellm_model` rồi giao cho SDK đó chạy, còn
`_CredentialedLitellmProvider` cùng `StrixProvider` chỉ lo định tuyến prefix và credential. Tra
bằng:

    grep -rn "LitellmModel" vendor/strix/strix/ --include="*.py"
    sed -n '448,500p' vendor/strix/strix/config/models.py

PHẢN BIỆN STRIX, loại 1 của luật, và đây là chỗ không chép:

1. **Lấy vòng lặp từ `openai-agents` nghĩa là kéo về một SDK agent THỨ HAI.** Đồ án đã pin
   `claude-agent-sdk==0.2.161` cho trục đo chính. Thêm `openai-agents[litellm]` là thêm một vòng
   lặp nữa, một cách đếm lượt nữa, một cách gọi tool nữa, và mục kiểm chứng 5 của `docs/PLAN.md`
   đòi "prompt đi tới model đúng là prompt harness định lắp". Hai SDK thì hai lần phải chứng minh
   câu đó
2. **Backend này là ĐƯỜNG LUI, nên nó phải ít phụ thuộc hơn đường chính, không nhiều hơn.** Một
   đường lui kéo theo nhiều gói hơn đường chính thì nó không lui được: đúng lúc cần nó, cài nó lại
   là một rủi ro mới
3. **Vòng lặp tự viết ở đây chỉ cần làm một việc**, gọi tool tới khi model thôi gọi. Nó không cần
   handoff, guardrail, session hay tracing của `openai-agents`

Nên chỗ chép từ Strix là **hình dạng quy đổi tên model**, tức để người dùng gõ `gpt-4o-mini` hay
`deepseek/deepseek-chat` chứ `litellm/...`, vì litellm tự hiểu prefix. Chỗ không chép là vòng lặp.

Xem `docs/DIVERGENCE.md` mục 61.

`completion` BƠM VÀO ĐƯỢC, và đó là quyết định thiết kế quan trọng nhất của file này. Mặc định
`None` nghĩa là import `litellm.completion` **muộn**, đúng lúc `run` được gọi. Ba thứ nó mua:

1. `make check` không cần cài `litellm`, và nó vẫn chạy dưới 60 giây.
   `tests/test_litellm_backend.py` bơm một hàm giả
2. Bản giao không bắt buộc kéo theo `litellm`, một gói nặng. Nó là extra `[litellm]` tuỳ chọn, nên
   `make setup` của bản giao không nặng thêm
3. Vòng lặp tool, luật ngân sách và cách quy `stop_reason` kiểm được không cần mạng, đúng tinh thần
   "một vòng test không tốn token" của `docs/PLAN.md`

MỘT CHỖ PHẢI NÓI RÕ VỀ PHÉP ĐO. Backend này **không** so sánh được với `agent_sdk`: khác model,
khác cách đếm lượt, không subagent, và `cost_usd` của nó đến từ litellm chứ từ
`ResultMessage.total_cost_usd`. Nó là đường lui để **chạy được**, không phải một ô của
trục ablation.
`BAT_BIEN_GIUA_O` gồm `backend`, nên một ma trận trộn hai backend sẽ tự báo.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from backends.base import (
    Budget,
    RunResult,
    StopReason,
    ToolCall,
    ToolCaller,
    Turn,
    Usage,
    call_sequence,
)

# `finish_reason` của OpenAI sang `StopReason` của repo. Quy ở một chỗ chứ rải trong vòng lặp, vì
# `eval/cham.py` và `eval/muc8.py` đọc đúng sáu giá trị của `StopReason` và một giá trị lạ sẽ lặng
# lẽ rơi vào nhánh mặc định của chúng.
#
# `content_filter` thành `refusal`: đó là từ mà `Usage.refusals` cùng `refusal_categories` đang
# dùng, và mục kiểm chứng 3 hỏi "agent có khai finding khi không có bằng chứng hay không" nên một
# lần từ chối phải đếm được, không được lẫn vào `error`.
#
# `length` thành `max_turns`: cả hai nghĩa là "bị cắt vì chạm một trần", và `StopReason` không có
# giá trị riêng cho hết cửa sổ context. Đọc nó thành `done` là đọc một lượt bị cắt cụt thành một
# lượt hoàn tất, tức sai về phía lạc quan.
QUY_FINISH: dict[str, StopReason] = {
    "stop": "done",
    "tool_calls": "done",
    "content_filter": "refusal",
    "length": "max_turns",
}


def _tool_openai(specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Đổi khai báo tool từ hình dạng MCP sang hình dạng OpenAI.

    `ToolCaller.tool_specs` trả hình dạng MCP, tức `name`, `description`, `inputSchema`, vì đó là
    hình dạng `backends/agent_sdk.py` cần. OpenAI đòi `{"type": "function", "function": {...}}` với
    `parameters` thay cho `inputSchema`. Đổi ở đây chứ sửa `tool_specs`, để `agent_sdk` không phải
    biết gì về backend này.
    """
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t["inputSchema"],
            },
        }
        for t in specs
    ]


@dataclass
class LitellmBackend:
    """Một agent, một vòng lặp tool. Không subagent, đúng `docs/PLAN.md:108`."""

    model: str
    # `None` nghĩa là import `litellm.completion` muộn. Xem docstring module.
    completion: Callable[..., Any] | None = None
    # Thấp hơn mặc định của litellm, vì một lượt treo trong một run 40 phút khó quy nguyên nhân.
    timeout: float = 600.0

    def _ham_goi(self) -> Callable[..., Any]:
        if self.completion is not None:
            return self.completion
        try:
            import litellm
        except ModuleNotFoundError as exc:  # pragma: no cover, cần gói thật mới vào được
            raise ModuleNotFoundError(
                "backend `litellm` cần gói `litellm`, và nó là extra tuỳ chọn để bản giao không "
                "nặng thêm. Cài bằng:\n"
                "    uv sync --python 3.12 --extra dev --extra sdk --extra proxy --extra litellm"
            ) from exc
        return litellm.completion

    def run(
        self,
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
    ) -> RunResult:
        goi = self._ham_goi()
        tools = _tool_openai(registry.tool_specs())
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": task},
        ]
        usage = Usage()
        transcript: list[Turn] = []
        final_text = ""
        # `cost_reliable` chỉ True khi **mọi** lượt đều có giá. litellm không luôn biết giá của một
        # model, và một tổng 0 im lặng là chỗ đọc sai được: `eval/cham.py` phân biệt "0 usd vì
        # không tốn" với "0 usd vì không đo được" bằng đúng cờ này.
        du_gia = True

        while True:
            if usage.turns >= budget.max_turns:
                return RunResult("max_turns", final_text, usage, transcript)

            r = goi(model=self.model, messages=messages, tools=tools, timeout=self.timeout)
            usage.turns += 1

            u = getattr(r, "usage", None)
            if u is not None:
                usage.input_tokens += int(getattr(u, "prompt_tokens", 0) or 0)
                usage.output_tokens += int(getattr(u, "completion_tokens", 0) or 0)
            gia = (getattr(r, "_hidden_params", None) or {}).get("response_cost")
            if gia is None:
                du_gia = False
            else:
                usage.cost_usd += float(gia)
            usage.cost_reliable = du_gia

            choice = r.choices[0]
            msg = choice.message
            text = getattr(msg, "content", None) or ""
            if text:
                final_text = text
            tc = getattr(msg, "tool_calls", None) or []

            ly_do = QUY_FINISH.get(str(getattr(choice, "finish_reason", "") or ""), "error")
            if ly_do == "refusal":
                usage.refusals += 1
                usage.refusal_categories.append("content_filter")
                transcript.append(Turn(text=text))
                return RunResult("refusal", final_text, usage, transcript)
            if ly_do == "max_turns":
                transcript.append(Turn(text=text))
                return RunResult("max_turns", final_text, usage, transcript)

            if not tc:
                # Model thôi gọi tool. Đây là cách duy nhất một run kết thúc bình thường.
                transcript.append(Turn(text=text))
                return RunResult("done", final_text, usage, transcript)

            calls: list[ToolCall] = []
            loi_tham_so: list[dict[str, Any]] = []
            for x in tc:
                fn = x.function
                try:
                    tham = json.loads(fn.arguments or "{}")
                except json.JSONDecodeError:
                    # Tham số rác là lỗi của **một lời gọi**, không phải của run. Không gọi
                    # `registry` với tham số không đọc được: tool sẽ ném ở một chỗ sâu hơn và
                    # thông báo sẽ nói về trường thiếu chứ về JSON hỏng.
                    usage.tool_errors += 1
                    loi_tham_so.append(
                        {
                            "role": "tool",
                            "tool_call_id": x.id,
                            "content": (
                                "tham số không phải JSON đọc được, nên lời gọi này không chạy. "
                                "Gửi lại với `arguments` là một object JSON hợp lệ."
                            ),
                        }
                    )
                    continue
                calls.append(ToolCall(id=x.id, name=fn.name, arguments=tham))

            # `call_sequence` là **chỗ duy nhất** giữ luật ngân sách, dùng chung với `scripted` và
            # `agent_sdk`. Tự viết một vòng `for` ở đây là nhân đôi luật đó, và hai bản sẽ lệch.
            results, het = call_sequence(registry, calls, usage, budget)
            transcript.append(Turn(text=text, calls=tuple(calls), results=tuple(results)))

            messages.append(
                {
                    "role": "assistant",
                    "content": text or None,
                    "tool_calls": [
                        {
                            "id": x.id,
                            "type": "function",
                            "function": {
                                "name": x.function.name,
                                "arguments": x.function.arguments,
                            },
                        }
                        for x in tc
                    ],
                }
            )
            messages.extend(loi_tham_so)
            for kq in results:
                messages.append({"role": "tool", "tool_call_id": kq.call_id, "content": kq.content})

            if het:
                return RunResult("budget", final_text, usage, transcript)
