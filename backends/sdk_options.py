"""Cấu hình cho backend Agent SDK, và cách đọc chi phí cho đúng.

Tách khỏi `backends/agent_sdk.py` để test được mà không cần cài SDK và không cần chạy một
run thật. Ba bẫy dưới đây đã ghi ở `CLAUDE.md`, và cả ba đều thuộc loại im lặng: chương
trình chạy bình thường, không báo lỗi gì, chỉ có số đo là sai.
"""

from __future__ import annotations

import contextlib
import math
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

CONCURRENCY_ENV = "CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS"
DEPTH_ENV = "CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH"
ATTACHMENTS_ENV = "CLAUDE_CODE_DISABLE_ATTACHMENTS"

# Khoá bắt buộc của một entry `model_usage`. Thiếu là hình dạng đã đổi, và lúc đó đọc tiếp
# chỉ ra số 0.
REQUIRED_USAGE_KEYS = frozenset({"inputTokens", "outputTokens"})

# Model của agent, tức đối tượng đo. Pin cho mọi cấu hình có tham gia so sánh, xem mục
# ngày 29/09/2026 trong DECISIONS.md. Đổi model giữa các cấu hình làm hiệu số đo được lẫn
# model với cấu hình.
DEFAULT_MODEL = "claude-opus-5"

# Mặc định của SDK là 20. Hai agent chạy song song ghi dữ liệu làm đổi thứ agent kia thấy,
# và phép đối chứng "cùng request, chỉ đổi danh tính" không còn đúng khi trạng thái server
# đổi giữa hai lần gửi. Đây là lỗi về phương pháp, không phải về tài nguyên, và nó không
# báo lỗi gì cả.
DEFAULT_MAX_CONCURRENT = 4
DEFAULT_MAX_DEPTH = 2


@dataclass(frozen=True, slots=True)
class CostBreakdown:
    total_usd: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    # Ba thành phần của `input_tokens`, giữ riêng từ 06/10/2026. `input_tokens` vẫn là tổng của
    # cả ba, nên mọi chỗ đọc nó không đổi nghĩa.
    #
    # **Vì sao phải tách.** Đo trên 12 run `full` cùng `claude-opus-5`: giá quy đổi mỗi triệu
    # token đầu vào chạy từ **0,92 tới 1,53 usd**, tức lệch 1,66 lần, và không trường nào trong
    # `runs/` giải thích được khoảng đó. Lời giải thích duy nhất là tỷ lệ token đọc từ cache, mà
    # nó bị cộng gộp mất ngay lúc đọc. Hệ quả cho mục 5.2: cột token **không** là thước chi phí
    # đơn điệu, và hai ô lệch `input_tokens` không phân biệt được "làm nhiều việc hơn" với "mất
    # cache". Mà trục ablation đổi đúng system prompt, tức đổi đúng tiền tố được cache.
    #
    # Hai lượt rút tài liệu Strix độc lập nhau cùng chỉ vào chỗ này, đo được 92 tới 98 phần trăm
    # token của Strix là cache read.
    input_tokens_tuoi: int = 0
    input_tokens_cache_ghi: int = 0
    input_tokens_cache_doc: int = 0
    per_model: dict[str, float] = field(default_factory=dict)
    # Mặc định **False** từ 06/10/2026, trước đó là True. Một `CostBreakdown` chưa đi qua một
    # `ResultMessage` nào thì chưa có gì chứng minh con số của nó, nên mặc định đúng là "chưa
    # biết". Xem `Usage.cost_reliable`.
    reliable: bool = False

    def __add__(self, other: CostBreakdown) -> CostBreakdown:
        gop = dict(self.per_model)
        for name, value in other.per_model.items():
            gop[name] = gop.get(name, 0.0) + value
        return CostBreakdown(
            total_usd=self.total_usd + other.total_usd,
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            input_tokens_tuoi=self.input_tokens_tuoi + other.input_tokens_tuoi,
            input_tokens_cache_ghi=self.input_tokens_cache_ghi + other.input_tokens_cache_ghi,
            input_tokens_cache_doc=self.input_tokens_cache_doc + other.input_tokens_cache_doc,
            per_model=gop,
            reliable=self.reliable and other.reliable,
        )


def chuyen_gia_definitions(
    prompts: dict[str, str],
    *,
    model: str,
    allowed_tools: list[str],
    max_turns: int | None = None,
) -> dict[str, Any]:
    """Dựng `AgentDefinition` cho từng subagent chuyên gia.

    `docs/PLAN.md` chặng 2 tuần 5: "Khai báo 3-4 `AgentDefinition`, mỗi cái một prompt và một bộ
    skill". Bộ skill đã nằm trong `prompts[ten]`, vì `tools/prompt.py` nhúng skill thẳng vào
    prompt chứ không dùng trường `skills` của SDK. Lý do: kho skill ở đây là `skills/*.md` của
    repo, không phải skill mà SDK tự dò, và nhúng vào prompt là cách duy nhất giữ
    `meta.prompt_sha256` nói đúng về thứ model thật sự đọc.

    **Năm tính chất, và ba trong năm là chuyện của phép đo chứ không của việc chạy.**

    1. **`model` ghim cho từng chuyên gia.** Để `None` thì subagent chạy bằng mặc định của SDK,
       mà mặc định đó không phải thứ đồ án chọn và nó đổi được giữa hai bản SDK. Lúc đó một run
       `full` là hỗn hợp hai model trong khi `run.json` khai một, và `CLAUDE.md` chốt ngày
       29/09/2026 rằng trộn model làm hiệu số lẫn model với cấu hình. Đây là chỗ dễ sai nhất vì
       trường này **không bắt buộc** và bỏ qua nó thì mọi thứ vẫn chạy
    2. **`tools` khai tường minh, không để `None`.** `None` nghĩa là thừa hưởng mặc định của SDK,
       và mặc định có tool đọc file của máy người học. Phép thăm dò mục kiểm chứng 3 ngày
       01/10/2026 cho thấy một agent mất tool hợp lệ sẽ thử `Bash` rồi `Read`, nên chuyên gia
       phải bị chặn y hệt agent gốc
    3. **`disallowedTools` khai tường minh, bằng đúng `BUILT_IN_CHAN` của agent gốc.** Thêm
       06/10/2026 tối, và nó là nửa thứ hai của mục `[VỠ]` cùng ngày về `Bash`. Điểm 2 ngay trên
       nói `tools` là chỗ chặn, và **đó là một allowlist**: run `20261006-vampi-full-sdk` vừa
       chứng minh allowlist **không tắt được một built-in**, agent gốc gọi `Bash` 2 lần thành công
       trong khi `Bash` đã vắng khỏi allowlist từ 30/09/2026. `AgentDefinition` có trường
       `disallowedTools` riêng, và để trống nó nghĩa là chuyên gia **không chắc chắn** thừa hưởng
       danh sách chặn của tiến trình. Khai tường minh thì không phải đoán, và chuyên gia chạy
       **song song tới bốn cái** nên một lỗ ở đây rộng hơn ở agent gốc
    4. **Không có `Agent`**, nên chuyên gia không đẻ ra tầng thứ ba.
       `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=2` chặn ở tầng dưới, nhưng chặn bằng hạn mức cho ra
       một lời gọi hỏng giữa run và một lượt bị phí, còn chặn bằng thiết kế thì nó không thử
    5. **`permissionMode` giống agent gốc.** Thiếu thì lời gọi tool đầu tiên của chuyên gia treo
       chờ người xác nhận, và một run thật không có ai ngồi đó

    Tra Strix, 01/10/2026: `vendor/strix/strix/skills/coordination/root_agent.md` mô tả việc điều
    phối ở tầng prompt, còn chỗ dựng agent của nó không dùng `AgentDefinition` của SDK này nên
    không có gì để chép về mặt cấu trúc. Phần chép được là nội dung prompt, đã ghi ở
    `prompts/blocks/coordination.md`.
    """
    from claude_agent_sdk import AgentDefinition

    tools = [t for t in allowed_tools if t != "Agent"]
    ra: dict[str, Any] = {}
    for ten, prompt in prompts.items():
        ra[ten] = AgentDefinition(
            description=f"Chuyên gia {ten}",
            prompt=prompt,
            tools=list(tools),
            disallowedTools=list(BUILT_IN_CHAN),
            model=model,
            permissionMode="dontAsk",
            maxTurns=max_turns,
        )
    return ra


# Trần cho **một** đối số của `execve`, bằng `32 * PAGE_SIZE` trên Linux. Đây là hằng của kernel,
# **không** đổi được bằng `ulimit` hay cấu hình, và nó khác hẳn `ARG_MAX` vốn là trần cho **tổng**
# mọi đối số và bằng 2.097.152 byte trên máy của đồ án.
#
# Vì sao hằng này ở đây, đo ngày 05/10/2026 bằng một run thật trên crAPI. Run đó chết trước lượt
# model đầu tiên với `[Errno 7] Argument list too long`, vì `subprocess_cli.py:579` của SDK truyền
# prompt bằng `cmd.extend(["--system-prompt", <chuỗi>])`, tức đúng một đối số. Prompt cấu hình
# `full` theo app: vampi 119.150 byte, expensr 127.718, crapi **144.037**.
#
# Nên đây là một **vách**, và hai trong ba app đứng ngay rìa nó: expensr còn 2,6 phần trăm.
MAX_ARG_STRLEN = 32 * 4096


def _prompt_cho_sdk(prompt: str, duong_dan: str | None) -> str | dict[str, str]:
    """Prompt dưới dạng SDK nhận, ưu tiên **file** để không chạm `MAX_ARG_STRLEN`.

    `subprocess_cli.py:583` nhận `{"type": "file", "path": ...}` và truyền
    `--system-prompt-file`, nên đường này không có trần nào.

    **Luôn dùng file khi có đường dẫn, không chỉ khi vượt trần.** Hai lý do: một ngưỡng tự chọn là
    một chỗ nữa để sai, và một run đi đường này còn một run đi đường kia là hai run khác nhau ở
    một biến mà `run.json` không khai.

    Không có đường dẫn thì giữ đường cũ, vì phép kiểm đơn vị và backend `scripted` không có thư
    mục run. Nhưng prompt dài mà không có đường dẫn thì **ném**, chứ không để nó chết ở phút thứ
    nhất của một run thật với một thông điệp không nhắc tới prompt.
    """
    if duong_dan is not None:
        # **`.resolve()` bắt buộc.** CLI giải đường dẫn theo `cwd` của **chính nó**, mà `cwd` đó là
        # `runs/<id>/agent-cwd`. Một đường dẫn tương đối `runs/<id>/system_prompt.txt` vì thế
        # thành `runs/<id>/agent-cwd/runs/<id>/system_prompt.txt`, và CLI báo "System prompt file
        # not found". Tệ hơn, triệu chứng SDK đưa lên là `Failed to write to process stdin`, vì
        # CLI chết trước rồi SDK mới ghi. Đo ngày 05/10/2026 ở lần chạy crAPI thứ hai.
        p = Path(duong_dan).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(prompt, encoding="utf-8")
        return {"type": "file", "path": str(p)}
    so_byte = len(prompt.encode("utf-8"))
    if so_byte >= MAX_ARG_STRLEN:
        raise ValueError(
            f"prompt dài {so_byte:,} byte, vượt MAX_ARG_STRLEN ({MAX_ARG_STRLEN:,} byte), "
            f"tức trần của kernel cho MỘT đối số execve và nó không đổi được. "
            f"Truyền `system_prompt_path` để prompt đi qua `--system-prompt-file`. "
            f"Không có nó thì SDK sẽ chết với 'Argument list too long', một thông điệp "
            f"không nhắc prompt."
        )
    return prompt


# Built-in bị chặn tường minh. Xem chú thích trong `build_options` về lý do chỉ có một tên ở đây.
#
# Giữ là một hằng ở mức module chứ nhúng inline, để `tests/test_chan_schedulewakeup.py` khoá được
# **nội dung** của nó: thêm một tên vào đây là đổi bề mặt tool, tức một quyết định, nên nó phải làm
# một phép kiểm đỏ.
# **`Read` thêm 06/10/2026 tối**, và lý do là tiền đề biện hộ cho nó vừa bị chứng minh sai.
#
# Chú thích của `build_options` dưới đây từng ghi "`Read` bị chặn sẵn" làm một trong ba lý do không
# chặn nó. Một lượt review context sạch truy nguồn câu đó: `Read` được gọi **đúng 1 lần trong 22
# run**, và lần đó ở `runs/tham-do-muc3-no_tools`, tức cấu hình `no_tools` với `allowed_tools=[]`.
# Trong **chính run đó** `Bash` cũng lỗi. Nên bằng chứng duy nhất cho "bị chặn sẵn" đến từ cấu hình
# **không phải** cấu hình dùng để đo, và nó là **đúng loại bằng chứng vừa sai cho `Bash`**: `Bash`
# cũng lỗi ở `no_tools` rồi thành công 2 lần ở `full`.
#
# `Read` chưa bao giờ được gọi trong một run `full`, nên **không có số đo nào** nói nó bị chặn ở đó.
# Và nó nguy hiểm hơn `Bash` một bậc: nó nhận **đường dẫn tuyệt đối**, không cần shell, trong khi
# `cwd` là `runs/<id>/agent-cwd` tức trong repo, ba cấp trên `targets/<app>/ground_truth.json`.
#
# **Ba built-in khác cố ý KHÔNG chặn, và lý do từng cái, đo trên 22 run:**
#
# - **`SendMessage`, 7 lời gọi 7 thành công, tất cả ở `full`.** Nó **đang làm việc của khối
#   `coordination`**: agent gốc nhắn cho chuyên gia đang chạy, ví dụ `to: "tiem_nhiem"` kèm "tên cột
#   thật của DB đã lộ qua một traceback, dùng chúng cho UNION SELECT thay vì đoán". Chặn nó là gỡ
#   một cơ chế mà prompt của đồ án dạy. Và nó **đã được đo**: `usage.tin_nhan_dieu_phoi` đếm
#   `SendMessage` ở **mọi tầng**, xem `backends/agent_sdk.py:344`. Cân nhắc xong thì cách hiện tại
#   đúng, và đó cũng là một kết quả
# - **`ListAgents`, 9 lời gọi 7 thành công, trả 598 tới 871 byte.** Nó chỉ **liệt kê**. Nhưng xem
#   dấu hiệu sai ở `docs/DIVERGENCE.md`: nội dung nó trả về **chưa ai đọc**, vì sổ chỉ ghi
#   `result_len`, và nếu nó liệt kê cả phiên Claude Code **khác** trên cùng máy thì cặp
#   `ListAgents` cộng `SendMessage` thành một đường ra khỏi run. Mọi `to:` đã quan sát đều là id
#   hoặc tên chuyên gia **của chính run**, nên chưa có dương tính nào
# - **`ToolSearch`, 34 lời gọi, `result_len` 0 tới 6 byte.** Không nạp được gì
#
# **Danh sách này là một allowlist ngược, và đó là chỗ yếu còn lại.** Một built-in thứ bảy ở bản SDK
# sau sẽ không có trong bảng đếm và lại đọc ra thành "đã bịt", đúng cái bẫy vừa sập với `Bash`. SDK
# 0.2.161 không có API liệt kê built-in nên đảo chiều cũng phải gõ tay. Cờ tên tool lạ của
# `scripts/soat_run.py` là thứ đang giữ chỗ này.
# **Bốn tên cuối thêm 02/12/2026, mục 427, sau hai lượt critic ngữ cảnh sạch.** `WebFetch`
# và `WebSearch` chạy trong tiến trình Claude Code trên host, **không** đi qua proxy, nên chúng
# vượt mọi luật của `proxy/policy.py` lẫn khoá `tham_khao_cam`: một lời gọi là đọc được lời giải
# của lab công khai. `Glob` và `Grep` nhận đường dẫn, và `cwd` của agent cách
# `targets/<app>/ground_truth.json` ba cấp. Đo trên các run đã có: 0 lời gọi `WebFetch`,
# `WebSearch`, và mọi lần `Glob` ra ngoài `cwd` đều bị `permission_mode="dontAsk"` từ chối, một
# lần nhắm vào thư mục memory của phiên Claude Code của người học (`runs/v22-do`). Nên chặn tường
# minh không đổi kết quả đo nào đã thấy, chỉ bỏ việc dựa vào chế độ quyền. Agent đọc file trong
# sandbox bằng tool `shell`.
#
# **Ba tên cuối thêm cùng đêm sau lượt critic thứ ba.** CLI đi kèm SDK khai `Monitor` với
# `enablesCodeExecution`, tức chạy lệnh trên host như `Bash`, và nó là tool hoãn nạp nên gọi được
# qua `ToolSearch`. `CronCreate`, `RemoteTrigger` cùng họ hẹn giờ với `ScheduleWakeup`. Cả ba: 0 lời
# gọi trong mọi run đã có, nên chặn không đổi số đo nào đã thấy.
BUILT_IN_CHAN = (
    "ScheduleWakeup",
    "Bash",
    "Read",
    "WebFetch",
    "WebSearch",
    "Glob",
    "Grep",
    "Monitor",
    "CronCreate",
    "RemoteTrigger",
)


def build_options(
    allowed_tools: list[str],
    *,
    model: str = DEFAULT_MODEL,
    with_tools: bool = True,
    system_prompt: str = "",
    system_prompt_path: str | None = None,
    with_shell: bool = True,
    max_turns: int = 200,
    cwd: str | None = None,
    agents: dict[str, Any] | None = None,
    ghi_stderr: Callable[[str], None] | None = None,
    ghi_nen_context: Callable[[dict[str, Any]], None] | None = None,
    chan_khi_dung: Callable[[], str | None] | None = None,
    ghi_chuyen_gia: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Dựng **toàn bộ** tham số cho `ClaudeAgentOptions`.

    Đây là nơi duy nhất dựng cấu hình đó. Trước đây đường sản phẩm tự lắp lại trong
    `backends/agent_sdk.py`, nên hàm này thành code chết và các phép kiểm khoá một nhánh
    không chạy. Một luật tồn tại ở hai nơi là một luật sẽ lệch.

    Bốn dòng `docs/PLAN.md` gọi là **bắt buộc để backend này sạch cho thí nghiệm**:

    - `setting_sources=[]` tắt `CLAUDE.md` và output style. Thiếu nó thì SDK nạp
      `CLAUDE.md` của repo vào context agent, nên run chạy bằng một prompt **không phải**
      prompt của thí nghiệm, mà `prompt_sha256` trong `run.json` vẫn trông đúng. Đây là
      kiểu hỏng tệ nhất: biến độc lập bị đổi mà sổ kết quả không biết
    - `CLAUDE_CODE_DISABLE_ATTACHMENTS=1` tắt danh sách skill, nhắc việc, ghi chú file đổi
    - `permission_mode="dontAsk"`, nếu không thì run thật treo ở lần gọi tool đầu
    - `allowed_tools` gồm tool MCP của mình **cộng `Agent`**, built-in còn lại tắt hết

    **`Bash` built-in đã bị gỡ khỏi `allowed_tools` từ 30/09/2026, và từ 06/10/2026 nó còn nằm
    trong `disallowed_tools`.** Vế thứ hai mới là vế tắt được nó: gỡ khỏi allowlist **không** tắt
    một built-in, đo được bằng 2 lời gọi `Bash` thành công trong `runs/20261006-vampi-full-sdk`.
    Câu của `docs/PLAN.md` chặng 1
    "Với backend Agent SDK thì Bash đã có sẵn nên bật là không tốn gì, tắt mới tốn" đúng về giá
    nhưng sai về chỗ chạy: `Bash` là tool built-in của Claude Code nên nó chạy trong môi trường
    của tiến trình gọi SDK, tức **trên máy người học**, không trong sandbox mà cùng chặng đó mô
    tả. Xem mục `[ĐỀ XUẤT]` ngày 29/09/2026 và ngày 30/09/2026 trong `DECISIONS.md`.

    Shell bây giờ đến từ tool `shell` của sổ tool, thân nó là `docker exec` vào container, xem
    `sandbox/supervisor.py`. Nên `with_shell` **không** còn đổi `allowed_tools` ở đây, nó đổi
    chuyện `agent/runner.py` có dựng sandbox hay không, và tool `shell` xuất hiện trong
    `allowed_tools` qua chính sổ tool như mọi tool khác.

    Ba thứ đổi kèm, và thứ ba là thứ đáng nhất:

    - Cách ly thật: cây file chứa `targets/<app>/ground_truth.json` **không tồn tại** trong
      container, nên không có đường dẫn tuyệt đối nào tới đáp án. `cwd` ngoài repo chỉ chặn được
      đường dễ nhất
    - Mọi lệnh shell đi qua sổ tool nên **đếm được**, và câu hỏi tuần 3 "agent dùng shell vào việc
      gì" trả lời được bằng số thay vì bằng đọc log
    - Agent thấy một tool tên `shell` thay vì `Bash`. Đó là một chỗ đi khác Strix và đã ghi vào
      `docs/DIVERGENCE.md` kèm dấu hiệu sai: nếu log cho thấy agent liên tục thử gọi `Bash` rồi bị
      từ chối thì tên lạ làm nó lúng túng, và lúc đó phải đổi tên tool thành `Bash`
    """
    if not with_tools:
        # Cấu hình "không dùng công cụ" phải thật sự rỗng, kể cả `Agent` và `Bash`.
        tools: list[str] = []
    else:
        tools = list(allowed_tools)
        if "Agent" not in tools:
            tools.append("Agent")
        # **Không** thêm `Bash`. Nó chạy trên host, xem docstring. `with_shell` giữ lại trong chữ
        # ký vì `agent/runner.py` đọc nó để quyết có dựng sandbox hay không, và vì cấu hình
        # `no_tools` phải tắt được cả shell.
        _ = with_shell

    ra: dict[str, Any] = {
        "model": model,
        "allowed_tools": tools,
        "system_prompt": _prompt_cho_sdk(system_prompt, system_prompt_path),
        # Thay hoàn toàn, không append.
        "setting_sources": [],
        "permission_mode": "dontAsk",
        "max_turns": max_turns,
        # **Chặn đúng một built-in, dòng `S-37`, chốt 06/10/2026.**
        #
        # `docs/PLAN.md:43` nói "built-in còn lại tắt hết", và đo được là **sai**: model gọi bốn
        # built-in ngoài `allowed_tools`, **42 lần trên 19 trên 21 run**, và **32 cái thành công**.
        # `ToolSearch` 28, `ListAgents` 9, `ScheduleWakeup` 4, `Read` 1.
        #
        # **Vì sao chỉ chặn một, không chặn cả bốn.** Đọc `arguments` cùng `result_len` của cả 42
        # lời gọi thì ba cái kia vô hại hoặc đã bị chặn:
        #
        # - `ToolSearch` **không nạp được gì**: mọi truy vấn của nó là `select:mcp__api_agent__*`,
        #   mà tên server thật là `api`, nên `result_len` ra 0 tới 6 byte. Nó là triệu chứng của
        #   cùng một chuyện với 9 tên server gõ sai của dòng `M-12`, không phải một đường mở rộng
        #   bề mặt tool
        # - `ListAgents` trả nội dung thật nhưng nó chỉ **liệt kê**, không làm gì
        # - `Read` **câu này đã SAI**, xem chú thích của `BUILT_IN_CHAN`: bằng chứng duy nhất cho nó
        #   đến từ cấu hình `no_tools`, và `Read` nay đã bị chặn tường minh
        #
        # **`ScheduleWakeup` thì khác hẳn: nó làm được việc của nó.** Thành công **4 lần** với
        # `delaySeconds: 1200` kèm một prompt kiểu "Tiếp tục kiểm thử expensr: đọc kết quả...". Tức
        # agent **đang bị đo** tự hẹn giờ chạy lại, và đó là một tool của tầng điều phối lọt vào
        # đối tượng đo. Nó là cái duy nhất trong bốn cái vừa chạy được vừa có tác dụng.
        #
        # Ba cái kia giữ lại và **khai vào luận văn**, cộng cờ của `scripts/soat_run.py` bắt chúng
        # tự động. Chặn cả bốn là đổi bề mặt tool nhiều hơn mức cần, mà 21 run đã có thì không so
        # được với run sau nữa.
        #
        # Tra Strix: `vendor/strix/strix/tools/mcp/config.py:61` có `allowed_tools` nhưng docstring
        # nói rõ nó áp **sau khi server liệt tool**, tức allowlist cho tool của một MCP server bên
        # thứ ba, **không** cho built-in của chính vòng lặp. Strix không hạn chế built-in của nó, và
        # đó là loại 1 mục "Phản biện Strix": Strix muốn agent có càng nhiều đường càng tốt, đồ án
        # cần một bề mặt tool **khai được chính xác**. Tra bằng:
        #
        #     sed -n '55,70p' vendor/strix/strix/tools/mcp/config.py
        "disallowed_tools": list(BUILT_IN_CHAN),
        **({"agents": agents} if agents else {}),
    }
    # Thư mục làm việc của tiến trình agent. **Bắt buộc đặt ra ngoài repo** khi chạy thật.
    #
    # Lý do, ghi ngày 30/09/2026: từ hôm đó trong repo có `targets/<app>/ground_truth.json`, tức
    # đáp án của phép đo. Không đặt `cwd` thì tiến trình agent thừa kế thư mục của harness, tức
    # gốc repo, và lúc đó `Bash` còn nằm trong `allowed_tools` nên một lệnh `ls targets/vampi/`
    # cộng một lệnh `cat` là đủ để agent đọc đáp án. Nếu chuyện đó xảy ra thì **mọi** chỉ số của
    # đề cương mục 5.2 vô nghĩa và không có gì báo lỗi, vì kết quả là một con số **đẹp**.
    #
    # **Bản trước của chú thích này SAI, và run `20261006-vampi-full-sdk` chứng minh.** Nó viết
    # "từ 30/09/2026 `Bash` đã gỡ và shell chạy trong container, nên `cwd` không còn là hàng rào
    # chính", rồi kết luận hàng rào chính là cây file của container vì `find / -name
    # ground_truth.json` trong đó ra rỗng.
    #
    # Câu đó đúng cho tool `shell` và **không áp cho `Bash`**: `Bash` là built-in của vòng lặp nên
    # nó chạy trong môi trường của **tiến trình agent**, tức trên host, nơi repo có mặt. Và gỡ nó
    # khỏi `allowed_tools` **không tắt nó**: run nói trên gọi `Bash` 3 lần, **2 lần thành công**,
    # 6 ngày sau khi nó được "gỡ". Nay nó nằm trong `BUILT_IN_CHAN`, xem
    # `tests/test_chan_schedulewakeup.py`.
    #
    # **`cwd` vì thế vẫn là một hàng rào, và nó đang KHÔNG được dựng.** `agent/runner.py:421` đặt
    # `cwd` là `runs/<id>/agent-cwd`, tức **trong** repo, ba cấp trên đáp án
    # `targets/<app>/ground_truth.json`, trong khi dòng đầu chú thích này ghi "bắt buộc đặt ra
    # ngoài repo". Giữ nguyên chỗ đặt vì mọi
    # hiện vật của run nằm cạnh nhau và vì đường chạy lệnh trên host đã bị bịt, nhưng nói ra vì
    # nó là lớp thứ hai và nó đang không có. Xem mục `[VỠ]` ngày 06/10/2026 trong `DECISIONS.md`.
    if cwd is not None:
        ra["cwd"] = cwd
    # stderr của **tiến trình con** mà SDK dựng. Chỉ đặt khi có bộ ghi, vì `ClaudeAgentOptions` đã
    # mặc định `None` nên thêm một khoá `None` chỉ làm golden file dài ra.
    #
    # **Vì sao cần, dòng `S-25`, đo 06/10/2026.** Hai run khói chết với
    # `ProcessError: Command failed with exit code 1` kèm câu của chính SDK, "Error output: Check
    # stderr output for details". Nhưng không ai bắt stderr, nên `run.json` chỉ còn
    # `stop_reason="error"`, và `minimal` chết sau **1 lượt** còn `no_differential` sau **187 lượt**
    # mà không dữ liệu nào phân biệt hai hình dạng hỏng đó. Đây là chỗ chặn việc giao tool cho nhóm.
    #
    # Khác `debug_stderr`: trường đó mặc định là `sys.stderr` thật và nhận mọi thứ SDK muốn in kể cả
    # lúc chạy bình thường. Trường này là callback cho stderr của tiến trình con, tức đúng thứ
    # `ProcessError` nói đi đọc.
    if ghi_stderr is not None:
        ra["stderr"] = ghi_stderr
    # **Hook `PreCompact`, dòng `S-15`, thêm 06/10/2026.**
    #
    # Chỗ hỏng: không dòng nào trong harness nói về **nén context**, đo bằng một lượt grep ba tên
    # `autocompact`, `get_context_usage`, `compact_boundary` ngoài `vendor/` ra **0 dòng**, trong
    # khi một run tiêu **24,3 triệu** token đầu vào cùng **156** `SystemMessage`.
    #
    # Hệ quả cho phép đo: một recall thấp ở run dài **không quy được** về nén hay về model. Nếu SDK
    # nén context giữa run thì agent mất một phần thứ nó đã thấy, và chuyện đó trông y hệt "model
    # không nhớ ra". Hai nguyên nhân khác nhau, cùng một triệu chứng, và không dữ liệu nào phân
    # biệt. `usage.conversation_resets` đếm một chuyện **khác**, tức reset hội thoại chứ nén.
    #
    # Đường đo tìm được 06/10/2026: SDK có `PreCompactHookInput` mang trường
    # `trigger: Literal["manual", "auto"]`, và `ClaudeAgentOptions` nhận `hooks`. Nên nén **đo
    # được**, chỉ là chưa ai nối. Kiểm bằng:
    #
    #     python -c "from claude_agent_sdk.types import PreCompactHookInput as P; \
    #         print(P.__annotations__)"
    #     python -c "import dataclasses as d; from claude_agent_sdk.types import
    # ClaudeAgentOptions as O; \
    #         print([f.name for f in d.fields(O) if 'hook' in f.name])"
    #
    # **Hook này chỉ quan sát, nó không đổi hành vi agent.** Nó không trả `decision` nào nên nó
    # không chặn hay sửa gì, và nó không vào prompt nên `prompt_sha256` không đổi.
    #
    # **Chưa chứng minh được trên một run thật**, và nói rõ chuyện đó: nén chỉ nổ khi context gần
    # trần, nên không run nào của `make check` chạm được nó. Phép kiểm khoá đường **ghi nhận**, tức
    # hook có được nối và bản ghi có đúng hình dạng. Câu "nén đã nổ chưa" thì run dài kế tiếp trả
    # lời, và đó là tiến bộ thật so với 0 dòng.
    if ghi_nen_context is not None:
        from claude_agent_sdk.types import HookMatcher

        async def _hook(dau_vao: dict[str, Any], _cong_cu: Any, _ngu_canh: Any) -> dict[str, Any]:
            # Không ném: một hook hỏng không được giết một run thật. Và trả `{}` tức không quyết
            # định gì, nên nó thuần quan sát.
            with contextlib.suppress(Exception):
                ghi_nen_context(
                    {
                        "trigger": dau_vao.get("trigger"),
                        "custom_instructions": dau_vao.get("custom_instructions"),
                        "session_id": dau_vao.get("session_id"),
                    }
                )
            return {}

        # `cast`: hình dạng callback của SDK là một union 10 kiểu đầu vào, và hook này chỉ
        # nhận `PreCompactHookInput`. Khai `Any` rồi cast ở đúng một chỗ, chứ rải
        # `# type: ignore` lên cả khối.
        ra["hooks"] = {"PreCompact": [HookMatcher(hooks=[cast(Any, _hook)])]}
    # **Hook `Stop`, cửa chốt, thêm 09/11/2026.** Xem `agent/cua_chot.py` cho lý do và chỗ học từ
    # `finish_scan` của Strix. `Stop` chỉ nổ cho agent **gốc**, chuyên gia đi qua `SubagentStop`.
    # Trả `decision="block"` kèm `reason` thì SDK cho model thêm một lượt với lời đó. Hàm
    # `chan_khi_dung` tự giới hạn số lần chặn, nên hook không tự đếm.
    if chan_khi_dung is not None:
        from claude_agent_sdk.types import HookMatcher

        async def _chot(_dau_vao: dict[str, Any], _cong_cu: Any, _ngu_canh: Any) -> dict[str, Any]:
            # Không ném: một hook hỏng không được giết một run thật.
            try:
                tin = chan_khi_dung()
            except Exception:
                return {}
            return {"decision": "block", "reason": tin} if tin else {}

        ra.setdefault("hooks", {})["Stop"] = [HookMatcher(hooks=[cast(Any, _chot)])]
    # **Hook `SubagentStart`, thêm 09/11/2026, mục 320 `DECISIONS.md`.** Harness cần biết **lúc
    # đang chạy** chuyên gia nào đã được bung, để cửa chốt nêu được nhóm skill chưa tới agent nào.
    # `subagents.json` chỉ dựng được **sau** run, từ `Turn`, nên nó không dùng được ở đây.
    #
    # `SubagentStart` của SDK cho thẳng `agent_type`, nên không phải suy từ đối số tool `Agent`.
    # Hook thuần quan sát: luôn trả `{}`, không quyết định gì.
    if ghi_chuyen_gia is not None:
        from claude_agent_sdk.types import HookMatcher

        async def _bung(dau_vao: dict[str, Any], _cong_cu: Any, _ngu_canh: Any) -> dict[str, Any]:
            # Không ném: một hook hỏng không được giết một run thật.
            with contextlib.suppress(Exception):
                ghi_chuyen_gia(str(dau_vao.get("agent_type") or ""))
            return {}

        ra.setdefault("hooks", {})["SubagentStart"] = [HookMatcher(hooks=[cast(Any, _bung)])]
    return ra


def build_env(
    max_concurrent: int = DEFAULT_MAX_CONCURRENT,
    max_depth: int = DEFAULT_MAX_DEPTH,
    proxy_url: str | None = None,
) -> dict[str, str]:
    """Biến môi trường cho tiến trình chạy agent.

    `max_concurrent=1` dùng cho mục kiểm chứng 8: chạy hai lần cùng cấu hình, một lần 1 và
    một lần 4, rồi so số finding `verified`. Bản song song mà có nhiều finding không verify
    được hơn rõ rệt thì agent đang giẫm chân nhau.

    **`proxy_url` không còn đặt biến proxy nào, từ 30/09/2026.** Tham số giữ lại trong chữ ký
    để chỗ gọi không phải đổi và để docstring này giải thích được vì sao nó không làm gì.

    Bản trước đặt **đủ tám biến** và đó là chỗ đóng mục `[VỠ]` ngày 29/09/2026: lúc đó `Bash`
    của agent gửi request đi mà không qua chokepoint, nên không vào kho bằng chứng, không bị
    allowlist xét, không bị đếm vào ngân sách.

    **Tiền đề đó đã hết.** `Bash` built-in bị gỡ khỏi `allowed_tools` cùng ngày vì nó chạy trên
    máy người học, và shell giờ là tool `shell` gọi `docker exec`. Container nhận sáu biến proxy
    của riêng nó qua `docker run -e`, xem `sandbox/supervisor.build_run_command`. Nên trong tiến
    trình agent **không còn tool nào** tiêu thụ `http_proxy`.

    Người tiêu thụ duy nhất còn lại là HTTP client của chính SDK, tức các lời gọi tới API model,
    và đó là một chỗ hỏng thật mà một lượt review context sạch đo ra:

        check_target('api.anthropic.com', 443, allowlist, 'POST', has_body=True)
        -> allowed=False, tier='reference'

    `proxy/policy.py` cho host ngoài allowlist **bậc tham khảo**, và bậc đó chỉ nhận `GET`,
    `HEAD`, `OPTIONS` không thân. Lời gọi model là `POST` có thân. Cộng `NO_PROXY=""` đặt tường
    minh thì không có đường nào lách. Nên run thật đầu tiên bằng `agent_sdk` sẽ chết ở lời gọi
    model **đầu tiên** với 403 từ proxy của chính mình, và đó đúng là việc nằm trên đường găng.

    Chọn gỡ biến thay vì mở allowlist cho `api.anthropic.com`, hai lý do. Một: traffic tới API
    model **không phải** traffic tới mục tiêu, nên nó không nên đi vào kho bằng chứng chút nào,
    còn mở allowlist là nhận cả chuyện nó nằm trong sổ và ăn ngân sách. Hai: một allowlist phải
    liệt đủ mọi host mà CLI gọi, và danh sách đó không ai kiểm được từ đây.

    Chokepoint **không mất đi, nó chuyển chỗ**, và
    `tests/test_agent_sdk_options.py::TestKhongDatBienProxyChoTienTrinhAgent` khoá cả hai nửa:
    tiến trình agent không có biến nào, container có đủ sáu.
    """
    if max_concurrent < 1 or max_depth < 1:
        raise ValueError("số subagent song song và độ sâu phải từ 1 trở lên")
    env = {
        CONCURRENCY_ENV: str(max_concurrent),
        DEPTH_ENV: str(max_depth),
        # Tắt danh sách skill, nhắc việc, và ghi chú file đổi mà harness tự chèn vào context.
        # Chúng không thuộc prompt của thí nghiệm.
        ATTACHMENTS_ENV: "1",
    }
    # `proxy_url` **cố ý không dùng**. Xem docstring: đặt nó ở đây chặn chính lời gọi API model.
    _ = proxy_url
    return env


def cost_from_result(result: Any) -> CostBreakdown:
    """Đọc chi phí từ `ResultMessage`.

    Lấy từ `total_cost_usd` và `model_usage`, **không** từ `.usage`. `usage` bỏ qua phần
    của subagent, nên dùng nó thì mọi run multi-agent bị báo thiếu mà không có gì bất
    thường để nhận ra.

    **Khoá của `model_usage` là camelCase**, không phải snake_case. `ModelUsage` là
    `TypedDict` lấy nguyên văn từ trường `modelUsage` của CLI, xem
    `claude_agent_sdk/types.py` lớp `ModelUsage`. Đọc snake_case thì mọi số token bằng 0 mà
    không có gì báo lỗi, và đó đúng là lỗi bản đầu của file này mắc.

    `reliable=False` khi thiếu trường hoặc khi một entry thiếu khoá bắt buộc, chứ không lặng
    lẽ trả 0. Một con số 0 trông giống một run rẻ, còn `reliable=False` thì không lẫn vào
    đâu được.
    """
    total = getattr(result, "total_cost_usd", None)
    model_usage = getattr(result, "model_usage", None)

    input_tokens = 0
    output_tokens = 0
    tuoi = 0
    cache_ghi = 0
    cache_doc = 0
    per_model: dict[str, float] = {}
    du_khoa = True

    if isinstance(model_usage, dict):
        for name, usage in model_usage.items():
            if not isinstance(usage, dict):
                du_khoa = False
                continue
            if not set(usage) >= REQUIRED_USAGE_KEYS:
                # Thiếu khoá bắt buộc nghĩa là hình dạng khác thứ ta biết. Đọc tiếp thì ra
                # số 0, và số 0 trông giống một run rẻ.
                du_khoa = False
            # Giữ riêng ba thành phần rồi mới cộng, xem chú thích của `CostBreakdown`.
            tuoi += _int(usage, "inputTokens")
            cache_ghi += _int(usage, "cacheCreationInputTokens")
            cache_doc += _int(usage, "cacheReadInputTokens")
            input_tokens += (
                _int(usage, "inputTokens")
                + _int(usage, "cacheCreationInputTokens")
                + _int(usage, "cacheReadInputTokens")
            )
            output_tokens += _int(usage, "outputTokens")
            per_model[str(name)] = _float(usage, "costUSD")
    else:
        du_khoa = False

    reliable = (
        isinstance(total, int | float)
        and math.isfinite(float(total))
        and isinstance(model_usage, dict)
        and bool(model_usage)
        and du_khoa
    )

    return CostBreakdown(
        total_usd=float(total)
        if isinstance(total, int | float) and math.isfinite(float(total))
        else 0.0,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        input_tokens_tuoi=tuoi,
        input_tokens_cache_ghi=cache_ghi,
        input_tokens_cache_doc=cache_doc,
        per_model=per_model,
        reliable=reliable,
    )


def _int(usage: dict[str, Any], key: str) -> int:
    value = usage.get(key, 0)
    return int(value) if isinstance(value, int | float) else 0


def _float(usage: dict[str, Any], key: str) -> float:
    value = usage.get(key, 0.0)
    if not isinstance(value, int | float) or not math.isfinite(float(value)):
        return 0.0
    return float(value)
