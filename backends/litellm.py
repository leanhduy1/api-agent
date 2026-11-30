"""Backend `litellm`: vòng lặp tool tự viết, dùng khi `agent_sdk` không dùng được.

`docs/PLAN.md:33` định đúng file này, nguyên văn: *"litellm.py bọc tools/ thành JSON schema, vòng
lặp tự viết"*. Và `:48` nói nó là **bảo hiểm**, dùng khi một trong hai chuyện xảy ra: bị khoá hạn
mức, hoặc tỷ lệ từ chối đo được ở tuần 3 cao và không ổn định giữa các cấu hình. `:108` xếp nó là
"đường lui, không cần ngang tính năng", nên nhánh một-agent (`LitellmBackend`) chạy **một** agent,
không subagent.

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
khác cách đếm lượt, và `cost_usd` của nó đến từ litellm chứ từ `ResultMessage.total_cost_usd`. Nó
là đường lui để **chạy được**, không phải một ô của trục ablation.
`BAT_BIEN_GIUA_O` gồm `backend`, nên một ma trận trộn hai backend sẽ tự báo.

THÊM 30/11/2026: `LitellmCoordBackend`, điều phối động qua tool tự dựng `giao_viec`.

Vì sao thêm: người dùng khối này muốn đường `litellm` dùng được **đủ hai tầng** agent-gốc/chuyên-
gia như `agent_sdk`, không chỉ một agent đơn như `LitellmBackend` ở trên. `agent_sdk` đạt hai tầng
đó nhờ cơ chế subagent có sẵn của `claude-agent-sdk` (tool `Agent`, xem `backends/agent_sdk.py`);
litellm không có cơ chế tương đương. Ở đây dựng một tool tên `giao_viec` mà vòng lặp của agent gốc
tự chặn: gọi `giao_viec` thì chạy một **sub-loop litellm** riêng cho chuyên gia đó, trên **cùng**
registry/evidence/budget (prompt chuyên gia lấy từ `tools.prompt.load_expert`, đã bỏ khối điều
phối nên chuyên gia không giao việc tiếp), rồi trả văn bản cuối của chuyên gia làm kết quả tool cho
agent gốc đọc tiếp. Để tái dùng vòng lặp một-agent cho cả agent gốc và từng chuyên gia, thân vòng
lặp của `LitellmBackend.run` được rút ra thành `_chay_mot_agent`, nhận `tools`/`la_subagent`/
`giao_viec` làm tham số thay vì cố định.

Ba chỗ khác `agent_sdk`, phải nói rõ để không ai đọc nhầm nó ngang hàng:

1. **Tuần tự, không song song.** Vòng lặp xử lý tool call theo thứ tự, nên hai lời `giao_viec`
   trong một lượt chạy lần lượt chứ không cùng lúc. Khối prompt `coordination.md` nói "chạy song
   song tối đa bốn", nói dối model trên đường này, nên có khối riêng
   `prompts/blocks/coordination_litellm.md` và cấu hình riêng
   `prompts/configs/full_coord_litellm.json`
2. **Lượt chuyên gia đếm vào `usage.subagent_turns`**, lượt agent gốc vào `usage.turns`, cùng quy
   ước với `agent_sdk`. Trần `max_turns` tính trên **tổng** hai số, không phải riêng `turns`
3. **Chuyên gia không giao việc tiếp được.** Sub-loop của nó nhận `giao_viec=None`, nên sổ tool
   của nó không có `giao_viec`, chặn đệ quy

Cùng lúc mang theo `_goi_co_retry`: số lần thử lại khi nhà cung cấp trả lỗi **nhất thời** (429 quá
hạn mức, 500/502/503/504 lỗi tạm phía nhà cung cấp, gồm cả kiểu 503 "high demand" mà một số nhà
cung cấp tự gọi là tạm thời), lùi theo cấp số nhân, chặn trần ở 30 giây. Một sub-loop chuyên gia
cũng đi qua cùng cơ chế này vì nó gọi chung `_goi_co_retry`, nên một chuyên gia không chết oan vì
một lỗi mà nhà cung cấp tự nhận là tạm thời. Dùng `time.sleep` thủ công chứ `tenacity` của litellm,
để đường lui không kéo thêm một phụ thuộc nữa.

`backend` trong `run.json` ghi `litellm_coord`, tách khỏi `litellm` một-agent và `agent_sdk` khi
đếm số: không cột nào trộn ba giá trị đó mà không tự báo, vì `BAT_BIEN_GIUA_O` vẫn gồm `backend`.

Và giữ đúng câu ở trên: **đường thật của litellm chưa chạy lần nào trong bản này.** Tool `giao_viec`
không đổi điều đó, nó chỉ là một hình dạng vòng lặp thêm; chưa có bằng chứng run thật nào — kể cả
một-agent hay điều phối — đi qua nó.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from backends.base import (
    Budget,
    RunResult,
    StopReason,
    ToolCall,
    ToolCaller,
    ToolResult,
    Turn,
    Usage,
    call_sequence,
)

log = logging.getLogger(__name__)

# Mã HTTP mà `_goi_co_retry` coi là **nhất thời**, tức thử lại có nghĩa. 429 quá hạn mức, còn lại
# là lỗi tạm phía nhà cung cấp. Không gồm 400/401/403/404: những lỗi đó thử lại cũng y nguyên.
_MA_THU_LAI = frozenset({429, 500, 502, 503, 504})

# Tên tool giao việc của `LitellmCoordBackend`. Model gốc gọi nó để giao một phần việc cho một
# chuyên gia. Đây là bản litellm của tool `Agent` mà claude-agent-sdk cung cấp sẵn cho `agent_sdk`.
TEN_TOOL_GIAO_VIEC = "giao_viec"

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


def _tool_giao_viec_spec(ten_chuyen_gia: Sequence[str]) -> dict[str, Any]:
    """Khai báo OpenAI của tool `giao_viec` cho agent gốc.

    `enum` của `chuyen_gia` khoá đúng các tên có thật, để model không gõ một tên không tồn tại rồi
    nhận lỗi muộn. Mô tả ngắn: chi tiết cách dùng nằm ở khối prompt `coordination_litellm`, không
    nhồi vào đây, cùng lý do `agent/tools.py` để phần dạy việc ở prompt chứ ở mô tả tool.
    """
    return {
        "type": "function",
        "function": {
            "name": TEN_TOOL_GIAO_VIEC,
            "description": (
                "Giao một phần việc cho một chuyên gia. Chuyên gia khởi đầu với context sạch, chỉ "
                "biết những gì bạn viết trong `nhiem_vu`, và mang sẵn tri thức về đúng nhóm lỗ "
                "hổng của nó. Nó chạy tới khi xong rồi trả lại tóm tắt cho bạn."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "chuyen_gia": {"type": "string", "enum": list(ten_chuyen_gia)},
                    "nhiem_vu": {
                        "type": "string",
                        "description": (
                            "Lời giao đầy đủ: khoá operation cụ thể, danh tính nào dùng để làm gì, "
                            "thứ bạn đã biết, và chuyên gia được nộp finding hay chỉ báo cáo lại."
                        ),
                    },
                },
                "required": ["chuyen_gia", "nhiem_vu"],
            },
        },
    }


@dataclass
class LitellmBackend:
    """Một agent, một vòng lặp tool. Không subagent, đúng `docs/PLAN.md:108`.

    `run` chỉ còn là lớp vỏ gọi `_chay_mot_agent` một lần. Thân vòng lặp nằm ở đó để
    `LitellmCoordBackend` tái dùng được cho cả agent gốc và từng chuyên gia, xem docstring module.
    """

    model: str
    # `None` nghĩa là import `litellm.completion` muộn. Xem docstring module.
    completion: Callable[..., Any] | None = None
    # Thấp hơn mặc định của litellm, vì một lượt treo trong một run 40 phút khó quy nguyên nhân.
    timeout: float = 600.0
    # Số lần thử lại cho mỗi lượt khi nhà cung cấp trả lỗi **nhất thời** (503 "high demand", 429,
    # 500). litellm tự lùi theo cấp số nhân giữa các lần, xem `_goi_co_retry`. Chỉ áp cho đường
    # litellm thật, đường bơm `completion` giả không đụng tới vì hàm giả không ném lỗi có
    # `status_code`.
    num_retries: int = 5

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

    def _goi_co_retry(self, goi: Callable[..., Any], **kw: Any) -> Any:
        """Gọi `goi` và thử lại khi nhà cung cấp trả lỗi **nhất thời**.

        Lỗi nhất thời nhận ra qua `status_code` thuộc {429, 500, 502, 503, 504}: 429 là quá hạn
        mức, còn lại là lỗi tạm của phía nhà cung cấp. Lùi theo cấp số nhân, chặn trần ở 30 giây.
        Lỗi **không** nhất thời, ví dụ 400 sai tham số hay 401 sai khoá, ném thẳng ra ngay vì thử
        lại không đổi được gì.

        Dùng `time.sleep` chứ `tenacity`, để đường lui không kéo thêm một phụ thuộc. Xem docstring
        module về `LitellmCoordBackend`: một sub-loop chuyên gia gọi đúng hàm này nên nó cũng được
        thử lại, không chỉ agent gốc.
        """
        lan = 0
        while True:
            try:
                return goi(**kw)
            except Exception as exc:
                ma = getattr(exc, "status_code", None)
                if ma not in _MA_THU_LAI or lan >= self.num_retries:
                    raise
                cho = min(2.0 * (2**lan), 30.0)
                lan += 1
                log.warning(
                    "litellm trả %s, thử lại lần %d/%d sau %.0fs",
                    ma,
                    lan,
                    self.num_retries,
                    cho,
                )
                time.sleep(cho)

    def run(
        self,
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
    ) -> RunResult:
        goi = self._ham_goi()
        usage = Usage()
        usage.cost_reliable = True  # lạc quan; chỉ hạ xuống False khi gặp một lượt không có giá
        transcript: list[Turn] = []
        try:
            stop, final_text = self._chay_mot_agent(
                goi,
                system=system,
                task=task,
                registry=registry,
                budget=budget,
                usage=usage,
                transcript=transcript,
            )
        except Exception as exc:
            # Nhà cung cấp ném một lỗi **không** nhất thời (hết số dư, sai tham số, khoá hỏng), hoặc
            # retry đã cạn. `usage` và `transcript` được `_chay_mot_agent` cập nhật tại chỗ nên tới
            # đây chúng giữ đúng số đã làm được. Trả `RunResult("error", ...)` thay vì ném, để
            # `agent/record` ghi `run.json` với số thật thay vì turns=0. Ghi rõ nguyên nhân ra log.
            log.error("backend litellm dừng vì lỗi không hồi được: %s", exc)
            return RunResult("error", "", usage, transcript)
        return RunResult(stop, final_text, usage, transcript)

    def _chay_mot_agent(
        self,
        goi: Callable[..., Any],
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
        usage: Usage,
        transcript: list[Turn],
        tools: list[dict[str, Any]] | None = None,
        la_subagent: bool = False,
        giao_viec: Callable[[str, str], str] | None = None,
    ) -> tuple[StopReason, str]:
        """Một vòng lặp tool cho **một** agent, với context riêng của nó.

        `usage`, `transcript` và `budget` **dùng chung** với lời gọi: nhờ vậy nhiều lượt chuyên gia
        của `LitellmCoordBackend` cộng dồn lượt, tool-call, token và chi phí vào cùng một bộ đếm,
        đúng nghĩa "chung ngân sách". `messages` thì **riêng** mỗi lượt, vì mỗi chuyên gia vào việc
        với một context sạch và một lăng kính riêng, đó là cả lý do của việc chia việc.

        `tools` để `None` thì lấy đúng sổ tool của `registry`. `LitellmCoordBackend` truyền vào một
        sổ **có thêm** tool `giao_viec` cho agent gốc, và sổ **không có** nó cho chuyên gia, để
        chuyên gia không giao việc tiếp (chống đệ quy). `la_subagent=True` đếm lượt vào
        `subagent_turns` thay vì `turns`, giữ đúng nghĩa "turns là lượt của agent gốc" mà
        `backends/base.Usage` chốt. `giao_viec` là handler xử lý một lời gọi `giao_viec` của model.

        Trả về `(stop_reason, final_text)`. Cờ `usage.cost_reliable` do lời gọi ngoài đặt `True`
        một lần ở đầu run, và ở đây **chỉ hạ xuống False** khi gặp một lượt không có giá, nên nó
        dính xuyên cả agent gốc lẫn mọi sub-loop mà không cần tham số riêng.
        """
        if tools is None:
            tools = _tool_openai(registry.tool_specs())
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system},
            {"role": "user", "content": task},
        ]
        final_text = ""

        while True:
            # Trần lượt tính trên **tổng** lượt gốc cộng subagent, vì cả hai tiêu chung một trần.
            if usage.turns + usage.subagent_turns >= budget.max_turns:
                return "max_turns", final_text

            r = self._goi_co_retry(
                goi, model=self.model, messages=messages, tools=tools, timeout=self.timeout
            )
            if la_subagent:
                usage.subagent_turns += 1
            else:
                usage.turns += 1

            u = getattr(r, "usage", None)
            if u is not None:
                usage.input_tokens += int(getattr(u, "prompt_tokens", 0) or 0)
                usage.output_tokens += int(getattr(u, "completion_tokens", 0) or 0)
            gia = (getattr(r, "_hidden_params", None) or {}).get("response_cost")
            if gia is None:
                # `cost_reliable` chỉ True khi **mọi** lượt của **cả run** đều có giá. litellm
                # không luôn biết giá của một model, và một tổng 0 im lặng là chỗ đọc sai được:
                # `eval/cham.py` phân biệt "0 usd vì không tốn" với "0 usd vì không đo được" bằng
                # đúng cờ này. Chỉ hạ, không bao giờ nâng lại, xem docstring hàm.
                usage.cost_reliable = False
            else:
                usage.cost_usd += float(gia)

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
                return "refusal", final_text
            if ly_do == "max_turns":
                transcript.append(Turn(text=text))
                return "max_turns", final_text

            if not tc:
                # Model thôi gọi tool. Đây là cách duy nhất một lượt agent kết thúc bình thường.
                transcript.append(Turn(text=text))
                return "done", final_text

            # Tách lời gọi thành ba loại: tham số hỏng, giao việc, và tool thường. Kết quả gom về
            # một map theo `tool_call_id` để dựng lại đúng thứ tự `tc` trong `messages`.
            ket_qua: dict[str, str] = {}
            calls_thuong: list[ToolCall] = []
            calls_giao: list[ToolCall] = []
            for x in tc:
                fn = x.function
                try:
                    tham = json.loads(fn.arguments or "{}")
                except json.JSONDecodeError:
                    # Tham số rác là lỗi của **một lời gọi**, không phải của run. Không gọi
                    # `registry` với tham số không đọc được: tool sẽ ném ở một chỗ sâu hơn và
                    # thông báo sẽ nói về trường thiếu chứ về JSON hỏng.
                    usage.tool_errors += 1
                    ket_qua[x.id] = (
                        "tham số không phải JSON đọc được, nên lời gọi này không chạy. "
                        "Gửi lại với `arguments` là một object JSON hợp lệ."
                    )
                    continue
                c = ToolCall(id=x.id, name=fn.name, arguments=tham)
                if giao_viec is not None and fn.name == TEN_TOOL_GIAO_VIEC:
                    calls_giao.append(c)
                else:
                    calls_thuong.append(c)

            # Giao việc **không** đi qua `call_sequence` và **không** tính vào trần tool-call: nó
            # không gửi request HTTP nào, các request thật của chuyên gia tiêu trần qua
            # `call_sequence` của chính sub-loop. Mỗi lời giao chạy một chuyên gia rồi lấy văn bản
            # cuối làm kết quả.
            for c in calls_giao:
                ten_cg = str(c.arguments.get("chuyen_gia", ""))
                nhiem_vu = str(c.arguments.get("nhiem_vu", ""))
                assert giao_viec is not None  # calls_giao chỉ có khi giao_viec không None
                ket_qua[c.id] = giao_viec(ten_cg, nhiem_vu)

            # `call_sequence` là **chỗ duy nhất** giữ luật ngân sách, dùng chung với `scripted` và
            # `agent_sdk`. Tự viết một vòng `for` ở đây là nhân đôi luật đó, và hai bản sẽ lệch.
            results, het = call_sequence(registry, calls_thuong, usage, budget)
            for kq in results:
                ket_qua[kq.call_id] = kq.content

            calls_all = tuple(calls_giao + calls_thuong)
            results_all = tuple(
                ToolResult(call_id=c.id, content=ket_qua.get(c.id, ""), is_error=False)
                for c in calls_all
            )
            transcript.append(Turn(text=text, calls=calls_all, results=results_all))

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
            # Dựng message `tool` theo đúng thứ tự `tc`, mỗi lời gọi một kết quả, bất kể nó là
            # lỗi tham số, giao việc, hay tool thường.
            for x in tc:
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": x.id,
                        "content": ket_qua.get(x.id, "(không có kết quả)"),
                    }
                )

            if het:
                return "budget", final_text


@dataclass
class LitellmCoordBackend(LitellmBackend):
    """litellm **điều phối động**: agent gốc tự quyết giao việc cho chuyên gia qua tool `giao_viec`.

    Khác một vòng lặp litellm đơn, ở đây agent gốc chạy với **đủ prompt gồm khối điều phối**
    (`coordination_litellm`), và nó **tự chọn** khi nào, giao cho ai, giao việc gì, dựa trên thứ nó
    thấy. Cơ chế: vòng lặp của agent gốc chặn mọi lời gọi `giao_viec`, chạy chuyên gia tương ứng
    như một **sub-loop litellm** trên **cùng** registry/evidence/budget (prompt chuyên gia lấy từ
    `tools.prompt.load_expert`, đã bỏ khối điều phối nên chuyên gia không giao việc tiếp), rồi trả
    văn bản cuối của chuyên gia làm kết quả tool cho agent gốc đọc.

    **Ba chỗ khác `agent_sdk`, nói rõ ở docstring module:** tuần tự không song song, lượt chuyên
    gia đếm vào `subagent_turns` riêng, chuyên gia không giao việc tiếp.

    `backend` trong `run.json` ghi `litellm_coord`, tách khỏi `litellm` một-agent và `agent_sdk`
    khi đếm số.
    """

    # {tên chuyên gia: system prompt}. Rỗng thì không có ai để giao, backend lui về một agent như
    # `LitellmBackend` (và tool `giao_viec` không được phơi ra).
    expert_prompts: dict[str, str] | None = None

    def run(
        self,
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
    ) -> RunResult:
        goi = self._ham_goi()
        usage = Usage()
        usage.cost_reliable = True  # lạc quan; chỉ hạ xuống False khi gặp một lượt không có giá
        transcript: list[Turn] = []
        experts = self.expert_prompts or {}

        tools_goc = _tool_openai(registry.tool_specs())
        if not experts:
            # Không có chuyên gia: không phơi `giao_viec`, chạy đúng như một agent thường.
            try:
                stop, final_text = self._chay_mot_agent(
                    goi,
                    system=system,
                    task=task,
                    registry=registry,
                    budget=budget,
                    usage=usage,
                    transcript=transcript,
                    tools=tools_goc,
                )
            except Exception as exc:
                log.error("litellm_coord (không chuyên gia) dừng vì lỗi: %s", exc)
                return RunResult("error", "", usage, transcript)
            return RunResult(stop, final_text, usage, transcript)

        def giao_viec(ten_cg: str, nhiem_vu: str) -> str:
            sys_cg = experts.get(ten_cg)
            if sys_cg is None:
                # Tên sai: trả lỗi cho agent gốc đọc rồi giao lại, không ném. Cùng kỷ luật với
                # `tools/registry.py`: lỗi của một lời gọi là thông tin, không phải sự cố của run.
                co = ", ".join(experts)
                return f"không có chuyên gia tên {ten_cg!r}. Đang có: {co}"
            log.info("litellm_coord: agent gốc giao việc cho chuyên gia %r", ten_cg)
            stop_cg, ket_cg = self._chay_mot_agent(
                goi,
                system=sys_cg,
                task=nhiem_vu,
                registry=registry,
                budget=budget,
                usage=usage,
                transcript=transcript,
                # Sổ tool **không** `giao_viec`: chuyên gia không giao tiếp (chống đệ quy).
                tools=_tool_openai(registry.tool_specs()),
                la_subagent=True,
                giao_viec=None,
            )
            return f"[chuyên gia {ten_cg} kết thúc: {stop_cg}]\n{ket_cg}"

        tools_goc_co_giao = [*tools_goc, _tool_giao_viec_spec(list(experts))]
        try:
            stop, final_text = self._chay_mot_agent(
                goi,
                system=system,
                task=task,
                registry=registry,
                budget=budget,
                usage=usage,
                transcript=transcript,
                tools=tools_goc_co_giao,
                la_subagent=False,
                giao_viec=giao_viec,
            )
        except Exception as exc:
            log.error("litellm_coord dừng vì lỗi không hồi được: %s", exc)
            return RunResult("error", "", usage, transcript)
        return RunResult(stop, final_text, usage, transcript)
