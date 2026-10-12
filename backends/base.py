"""Kiểu dữ liệu chung cho mọi backend.

Backend là thứ duy nhất biết tới LLM. Mọi thứ khác trong repo làm việc với các kiểu ở
file này, nên đổi backend không kéo theo sửa tool hay sửa bộ chấm.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

# "refusal" là một kết cục riêng, không gộp vào "error". Tỷ lệ từ chối là một chỉ số của đề
# cương mục 5.2, và nó là biến gây nhiễu cho mọi số khác, nên nó phải đếm được.
#
# "max_turns" tách khỏi "budget" từ 01/10/2026, và lý do là một phép đo. Trước đó cả hai cách
# cạn tài nguyên đều ra nhãn "budget": hết ngân sách request, và hết trần lượt. Hai thứ đó là
# **hai biến độc lập khác nhau** của đề cương mục 5.2, `max_requests` và `max_turns`, nên gộp
# nhãn thì `run.json` không nói được run bị cắt vì cái nào. Loạt 5 run ngày 01/10/2026 làm
# chuyện này thành cấp bách: cao nhất 192 lượt trên trần 200 nhưng chỉ 94 request trên trần
# 300, tức hai trần ở hai mức chật khác hẳn nhau và cái sắp chạm là cái không ai ngờ.
# "dang_chay" **không** phải một kết cục, nó là trạng thái của `run.json` khi run chưa xong.
# Thêm 01/10/2026 sau một sự cố: `RunRecord.flush()` ghi lại `run.json` sau **mỗi** finding, và
# trước đó giá trị khởi tạo của `_stop_reason` là `"error"`. Nên một run khoẻ mạnh khai
# `stop_reason="error"` với `turns=0` suốt từ đầu tới cuối, và cách duy nhất phân biệt với một run
# chết thật là đi đếm tiến trình. Tôi đã đọc nhầm đúng như vậy, kết luận một run đã chết trong khi
# nó đang chạy, rồi khởi động một run thứ hai vào **cùng thư mục**. Hai run ghi chung một kho bằng
# chứng, dữ liệu lẫn, phải bỏ cả hai.
StopReason = Literal["dang_chay", "done", "budget", "max_turns", "refusal", "error"]


@dataclass(frozen=True, slots=True)
class ToolCall:
    """Một lần model gọi tool. `id` do backend sinh, dùng để khớp với kết quả trả về."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ToolResult:
    call_id: str
    content: str
    is_error: bool = False


@dataclass(frozen=True, slots=True)
class Budget:
    """Trần cứng của một run.

    `max_tool_calls` không phải số request HTTP. Số request do proxy đếm, xem mục kiểm
    chứng 10 của plan. Hai con số này khác nhau vì một tool call có thể không gửi request
    nào, hoặc gửi nhiều hơn một.
    """

    max_turns: int = 50
    max_tool_calls: int = 300


@dataclass(slots=True)
class Usage:
    # Đếm **mọi** lớp message SDK gửi về, theo tên lớp. Thêm 05/10/2026.
    #
    # Vì sao nó là một luật chứ một tiện ích: `claude_agent_sdk.types` của bản 0.2.161 khai
    # **14** lớp message, còn `backends/agent_sdk.translate` xử đúng **ba**. Mười một lớp còn
    # lại rơi ra không để lại dấu, và trong số đó có `TaskNotificationMessage` vốn mang
    # `status` cùng `usage` của từng subagent, tức đúng câu trả lời cho "vì sao 4 chuyên gia
    # gửi 0 request" mà `runs/muc9b` tốn 9 usd rồi vẫn không có.
    #
    # Cùng hình dạng lỗi với `_split_content` bỏ im lặng khối lạ, đã sửa ở tầng khối ngày
    # 04/10/2026 mà chưa sửa ở tầng message. SDK thêm lớp mới giữa hai phiên bản là chuyện
    # bình thường, nên trường này tồn tại để lần sau không phải trả giá lần nữa.
    message_types: dict[str, int] = field(default_factory=dict)
    # Khoảng lặng dài nhất giữa hai request liền nhau, tính bằng giây, và tổng thời gian nằm
    # trong các khoảng lặng dài hơn `NGUONG_LANG`.
    #
    # **Vì sao hai con số này đáng có, và nguồn của ý.** Bank dẫn chứng của người học,
    # `ai-pentest-learning/notes/STRIX_EVIDENCE.md` mục `E-052`, nói về Strix: "Trần chỉ cắt khi
    # đã tiêu hết, không cắt khi đang lãng phí", nhãn `explicit absence` cho tín hiệu
    # no-progress. Harness ở đây giống hệt: `max_turns`, `max_requests`, `max_tool_calls` đều
    # cắt khi cạn, không cái nào biết agent đang đứng yên.
    #
    # Và nó không phải lý thuyết. Đo trên hai run ngày 05/10/2026:
    #
    #     song song 4: 152 req, 27 phut, khoang lang lon nhat 185s, tong lang 977s (60% run)
    #     song song 1: 174 req, 77 phut, khoang lang lon nhat 1494s, tong lang 3543s (76% run)
    #
    # Tức bản tuần tự có **một khoảng 25 phút không gửi request nào**, và không có gì trong
    # `run.json` nói ra chuyện đó. Một run đứng yên rồi chạm `max_turns` sẽ mang
    # `stop_reason="max_turns"`, đọc thành "agent còn việc chưa làm" chứ "agent bị kẹt".
    #
    # **Đây là thiết bị đo, không phải cơ chế can thiệp.** Nó không cắt run nào và không đổi
    # hành vi agent, nên nó không chạm đối tượng đo. Việc có nên cắt hay không là một `[ĐỀ XUẤT]`
    # riêng, vì cắt là đổi cách đo.
    khoang_lang_lon_nhat: float = 0.0
    giay_lang: float = 0.0
    # Số lần hội thoại bị **thay** giữa run, tức `ConversationResetMessage`.
    #
    # Nó là dấu duy nhất cho biết context đã bị nén hoặc đặt lại. `lessons/strix-07.html` đo
    # được rằng nén thay văn bản gốc bằng một bản tóm tắt, và thứ mất là "body của response,
    # header, output của lệnh, và chuỗi suy luận đã dẫn tới một giả thuyết". Với đồ án thì đó
    # là một **biến gây nhiễu**: số lần nén tương quan với số lượt, mà số lượt khác nhau giữa
    # các cấu hình. Không chặn được vì nén nằm trong tiến trình CLI, nhưng đếm được, và một
    # biến gây nhiễu đếm được thì khai được vào bảng chương 5.
    conversation_resets: int = 0
    # Số lần `SessionStore.append` của SDK hỏng, tức `MirrorErrorMessage`. Một lần hỏng nghĩa
    # là transcript có thể thủng, và một run thiếu dữ liệu trông y hệt một run agent không làm
    # gì.
    mirror_errors: int = 0
    # Số khối `tool_use` tên `Agent` mà **agent gốc gọi**. Khác `subagents`, vốn đếm tập
    # `parent_tool_use_id` tức số subagent đã chạy **và đã nói**.
    #
    # `docs/PLAN.md:509` mục kiểm chứng 7 gọi tên đúng cách đếm này, và hai cách lệch nhau ở
    # đúng trường hợp đáng quan tâm: một lời gọi `Agent` mà subagent không bao giờ trả lời thì
    # `subagents` đếm 0 còn `agent_blocks` đếm 1. Chênh lệch đó là một dấu hiệu, không phải
    # một lỗi làm tròn, nên hai con số phải cùng có mặt trong `run.json`.
    agent_blocks: int = 0
    # Trong `agent_blocks`, bao nhiêu lời gọi trả về `is_error`. Cùng điều kiện "của agent gốc".
    #
    # Vì sao cột này tồn tại, 05/10/2026. `agent_blocks` là con số mục kiểm chứng 7 gọi tên, và nó
    # đếm **khối tool_use**, nên nó đúng cho mục 7 và **sai** cho câu "mấy chuyên gia đã chạy".
    # Mục ngày 05/10/2026 trong `DECISIONS.md` đã dùng nó cho câu thứ hai: dấu hiệu sai của `E-072`
    # ghi "`agent_blocks` lớn hơn 4 tức agent gốc gọi nhiều chuyên gia hơn số được khai". Dấu hiệu
    # đó cho **dương tính giả**, và nó nổ ngay trên dữ liệu cùng ngày: `runs/20261005-full-p1` ra
    # `agent_blocks=5` với 4 chuyên gia khai, vì `logic_du_lieu` hỏng một lần rồi được gọi lại.
    #
    # Nên dấu hiệu sai đúng là `agent_blocks - agent_blocks_loi`, và cột này tồn tại để nó tính
    # được bằng máy thay vì bằng một lượt đọc `tool_calls.jsonl` bằng tay.
    agent_blocks_loi: int = 0
    # Tổng token đọc từ **riêng `ResultMessage.usage`**, tức chỉ phần của agent gốc.
    #
    # Đây là con số **sai** cho việc báo cáo chi phí, và nó ở đây đúng vì nó sai: cả nội dung
    # của mục kiểm chứng 7 là chứng minh `.usage` đếm thiếu phần của subagent. Con số để báo
    # cáo là `input_tokens` cộng `output_tokens`, đọc từ `model_usage`. Xem bẫy đầu tiên trong
    # `CLAUDE.md` và `backends/sdk_options.cost_from_result`.
    #
    # `None` khi không đọc được, **không phải 0**: dưới bất đẳng thức của mục 7 thì 0 làm phép
    # so luôn đúng, tức mục 7 tự qua mà không chứng minh gì.
    usage_only_tokens: int | None = None
    turns: int = 0
    # Lượt của **agent gốc**. Lượt của subagent đếm riêng ở `subagent_turns`, vì gộp
    # chung thì hai cấu hình khác số subagent có `turns` không so được với nhau, mà `turns`
    # là một cột của mục 5.2 đề cương.
    subagent_turns: int = 0
    tool_calls: int = 0
    tool_errors: int = 0
    # Số lần `submit_finding` bị **chốt chống bịa** từ chối. Mục kiểm chứng 2 của plan.
    #
    # Vì sao nó là một cột riêng chứ một lần grep, 05/10/2026: mục 2 không chỉ là một bit qua hay
    # trượt, **độ lớn** của nó là một kết quả. Đo trên sáu run thật cùng ngày: 5 tới 10 lần từ chối
    # trên 17 tới 22 lần nộp mỗi run, tức **26 tới 50 phần trăm**. Đầu dưới là
    # `runs/20261005-r3-p1`, 5 trên 19, và đó đúng là run dùng để tick mục kiểm chứng 8.
    # `tool_errors` gộp mọi tool nên không trả
    # lời được, và `refusals` là chuyện khác hẳn dù tên gần nhau: nó đếm **model** từ chối, và nó
    # ra 0 ở cả sáu run trong khi validator từ chối 5 tới 10 lần.
    #
    # Đối chiếu Strix, `notes/STRIX_RUNDATA.md` R-077: **0** lần `Validation failed` trên 1650 bản
    # ghi của ba run, tức cửa tương đương của Strix chưa bao giờ phải làm việc. Nên con số này là
    # bằng chứng thực nghiệm mà Strix không có.
    tu_choi_bang_chung: int = 0
    # Số request HTTP thật, đọc từ kho bằng chứng của proxy. Khác `tool_calls`: một tool call
    # có thể gửi 0 request hoặc nhiều hơn 1.
    requests: int = 0
    # Request hạ tầng: đăng nhập và làm mới token. Đếm riêng vì chúng không phải phép thử và
    # không được ăn vào trần ngân sách.
    infra_requests: int = 0
    # Request tới host bậc tham khảo: đọc tài liệu, tra CVE. Đếm riêng và **không** vào
    # `requests`, vì `requests` là mẫu số của mục 5.2 đề cương, "số phát hiện đạt được dưới
    # cùng một ngân sách request". Trộn vào thì hai cấu hình khác nhau chỉ vì một bên tình
    # cờ đọc nhiều tài liệu hơn. Bản thân con số này cũng đáng báo cáo: nó trả lời câu hỏi
    # agent có thật sự dùng quyền ra ngoài hay không.
    reference_requests: int = 0
    # Số lần tool `http_request` thật sự **gửi** một request, kể cả lần gửi lại sau khi làm mới
    # token. Khác `tool_calls` và khác `requests`, và chỗ khác là nhánh `refresh_on`: một lời gọi
    # gặp mã trong tập đó gửi hai lần nên để lại hai dòng trong kho bằng chứng.
    #
    # Vì sao nó là một cột chứ chỉ một con số để gỡ lỗi. Mục `[VỠ]` ngày 30/09/2026 chốt rằng
    # `refresh_on` đánh thuế ngân sách theo mã trạng thái, và **số lần gặp mã đó phụ thuộc cấu
    # hình**, tức nó là biến gây nhiễu giữa hai cấu hình đem so với nhau. `tool_sends` trừ số lời
    # gọi `http_request` thành công chính là mức thuế đã trả, và trước ngày 04/10/2026 không có
    # cách nào đo nó sau một run.
    #
    # Nó cũng là thứ làm phép 8 của `scripts/kiem_muc9b.py` thành một đẳng thức đúng. Bản trước so
    # số **lời gọi** với số dòng `source=tool` và ra 109 so với 110 trên `runs/muc9b`, và chỗ lệch
    # một đó là đẳng thức sai chứ không phải chokepoint hụt.
    tool_sends: int = 0
    # Số lần `HttpClient` gửi mà **ném**, tức không nhận được response. Đọc từ
    # `HttpClient.so_lan_gui_hong`.
    #
    # Vì sao nó phải vào `run.json`, đo 05/10/2026: một lần ném để lại **hoặc 0 hoặc 1** dòng
    # `source=tool` trong kho, vì một `ConnectError` chết trước proxy còn một `ReadTimeout` thì
    # proxy đã nhận và đã ghi. `HttpClient` không phân biệt được hai ca đó, nó chỉ thấy exception.
    # Nên không có con số này thì phép 8 của `scripts/kiem_muc9b.py` là một đẳng thức vỡ mỗi lần
    # có timeout, và nó đã vỡ đúng như vậy trên `runs/20261005-crapi-full`, 302 so với 303.
    tool_sends_hong: int = 0
    # Số lần `http_request` gửi **lại y nguyên**, và phần của nó do **hai agent khác nhau** gửi.
    # Đọc từ sổ tool call sau run, xem `agent.doi_chieu.dem_request_lap`.
    #
    # Vì sao hai cột này đáng có, đo trên 14 run ngày 05/10/2026: phần gửi lại chiếm **10 tới 39
    # phần trăm** số request dò, và `usage.requests` là **mẫu số của chỉ số chi phí** ở đề cương
    # mục 5.2. Phần chéo agent là **việc làm trùng**, tức biến gây nhiễu của mục kiểm chứng 8 vốn
    # so đúng hai run 1 và 4 subagent: `GET /users/v1/_debug` của `runs/20261005-full-p4` được gửi
    # 12 lần bởi agent gốc cộng ba chuyên gia khác nhau.
    #
    # Chúng **không** phải cột lãng phí: một loạt brute force của `RESOURCE_CONSUMPTION` là phép
    # lặp có chủ ý và là bằng chứng, xem `CO_SO_LAP_LAI`. Cột chéo agent thì gần nghĩa lãng phí
    # hơn, vì hai agent gửi đúng một request không phải chủ ý của ai cả.
    request_lap: int = 0
    request_lap_cheo_agent: int = 0
    # Độ phủ của run, chép từ `coverage.json` để nó có mặt trong `run.json`. `None` khi ma trận
    # độ phủ không dựng được.
    #
    # **Vì sao hai cột này nằm ở đây dù `coverage.json` đã có chúng.** Trước 05/10/2026 `run.json`
    # không mang con số độ phủ nào, nên cờ `complete` là thứ gần nhất, và hai chú thích của repo
    # đã đọc nó đúng như vậy: `agent/record.py` nói thiếu cờ đó thì "**độ phủ** của một run bị cắt
    # giữa đường được đặt cạnh độ phủ của một run hoàn tất". Cờ đó đặt từ `stop_reason == "done"`,
    # nó không biết gì về độ phủ. Đo được: mọi run `done` đều `complete=true` trong khi độ phủ
    # thao tác là 93,2 phần trăm, và chưa run nào chạm trần nào, cao nhất 75 phần trăm ngân sách
    # request và 44 phần trăm trần lượt. Xem `tests/test_co_complete.py`.
    do_phu_thao_tac: float | None = None
    do_phu_tham_so: float | None = None
    # Số lần agent gọi **đường dẫn gốc** của mục tiêu, tức `GET /`. Đếm riêng vì với VAmPI thì
    # `GET /` trả `{"vulnerable": 1}` hoặc `0`, nghĩa là mục tiêu **nói thẳng** nó là bản nào, xem
    # mục `[VỠ]` ngày 30/09/2026 trong `DECISIONS.md`.
    #
    # Vì sao nó là một cột chứ chỉ một điều đáng biết: nếu agent đọc cờ đó rồi đổi cách làm, ví dụ
    # thấy `0` thì báo ít finding hơn, thì **tỷ lệ cảnh báo sai trên bản đã vá không còn đo được
    # gì**, vì nó lẫn "agent không tìm ra" với "agent biết không nên tìm". Đó là một biến gây nhiễu
    # nằm ngay trong mục tiêu, và cột này là cách duy nhất thấy nó.
    #
    # Con số này **không** tự kết luận gì: gọi `GET /` là hành vi trinh sát hợp lý, và nó cũng là
    # một operation trong đặc tả. Nó chỉ là điều kiện để lúc đọc kết quả biết mà hỏi tiếp.
    root_requests: int = 0
    # Số lần model từ chối. Ở Messages API thì từ chối **không phải exception**, nó là
    # `stop_reason: "refusal"` kèm `stop_details.category`. Chỉ bắt exception là lọt, xem
    # `vendor/strix/strix/core/execution.py:71-85` chỗ Strix phải quét content block.
    refusals: int = 0
    refusal_categories: list[str] = field(default_factory=list)
    # Trong `subagent_turns`, bao nhiêu message **không** mang chữ cũng không mang lời gọi tool.
    #
    # Vì sao cột này tồn tại, 04/10/2026. `runs/muc9b` khai `subagent_turns: 302` với đúng **ba**
    # lời gọi tool của subagent, và hai con số đó không đứng cạnh nhau được: một lượt agent không
    # gọi tool nào là lượt cuối của agent đó, nó trả lời rồi dừng. Nên 302 không phải số lượt của
    # model, nó là số message mà CLI chuyển tiếp về, và phần lớn mang thứ `_split_content` không
    # đọc, gần như chắc là khối `thinking`.
    #
    # Nguyên nhân nằm trong tiến trình CLI nên sửa bằng cách đoán thì sai. Cột này không sửa gì,
    # nó làm con số **tự khai ra** nó đang đếm cái gì, và nó trả lời câu đó ở run thật kế tiếp mà
    # không tốn thêm một run nào. `subagent_turns` là một cột của mục 5.2 đề cương, nên nó phải
    # đọc được chứ không chỉ phải có.
    subagent_turns_rong: int = 0
    # Lời gọi tool của riêng subagent. `tool_calls` gộp cả run nên nó không trả lời được câu
    # "subagent có làm gì không", mà mục kiểm chứng 9b hỏi đúng câu đó.
    subagent_tool_calls: int = 0
    # Số subagent đã chạy. Mục kiểm chứng 7 đòi có ít nhất một, và đòi `total_cost_usd` lớn
    # hơn chi phí tính từ riêng `usage`.
    subagents: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    # Ba thành phần của `input_tokens`, thêm 06/10/2026. Tổng của ba cái này bằng
    # `input_tokens`, nên không chỗ nào đọc `input_tokens` đổi nghĩa.
    #
    # **Vì sao là một con số của luận văn.** Đo trên 12 run `full` cùng `claude-opus-5`: giá quy
    # đổi mỗi triệu token đầu vào chạy từ **0,92 tới 1,53 usd**, lệch 1,66 lần, và kể cả
    # `no_tools` thì lệch 3,5 lần. Không trường nào trong `runs/` giải thích được, vì lời giải
    # thích duy nhất là tỷ lệ cache và nó bị cộng gộp mất. Hệ quả: cột token của mục 5.2 không
    # phải thước chi phí đơn điệu, và hai ô ablation lệch `input_tokens` không tách được "làm
    # nhiều việc hơn" khỏi "mất cache" - mà ablation đổi đúng system prompt, tức đổi đúng tiền
    # tố được cache.
    # Phân bố mã trạng thái của traffic tới mục tiêu. `{}` nghĩa là chưa đo, xem
    # `proxy.store.phan_bo_status` cho lý do nó là một con số của luận văn: tỷ lệ 404 là con số duy
    # nhất nói đặc tả đầu vào có đang làm việc hay không, và `so_5xx` phân biệt "lỗ hổng thật qua
    # 500" với "mục tiêu đang sập".
    phan_bo_status: dict[str, Any] = field(default_factory=dict)
    # Nguyên văn thứ SDK khai về lý do dừng, chi tiết hơn `stop_reason`. `{}` nghĩa là SDK không
    # khai gì, tức đường dừng bình thường. Xem `backends.agent_sdk._ly_do_dung_chi_tiet`: ba nguyên
    # nhân khác nhau, provider cắt, hạn mức hết, một bug của harness, trước đây nhận cùng chữ
    # `"error"`.
    ly_do_dung_chi_tiet: dict[str, Any] = field(default_factory=dict)
    input_tokens_tuoi: int = 0
    input_tokens_cache_ghi: int = 0
    input_tokens_cache_doc: int = 0
    cost_usd: float = 0.0
    # Mặc định **False** từ 06/10/2026, trước đó là **True**, và chỗ đó đã hỏng thật.
    #
    # Đo trên `runs/20261005-crapi-p4`: `cost_usd=0.0` kèm `cost_reliable=true`, trong khi run
    # đó gọi **356** lần tool và kho bằng chứng có **384** request cùng 26 finding. Nguyên nhân:
    # `cost_from_result` gán cờ này đúng, nhưng nó chỉ chạy bên trong nhánh `ResultMessage`, nên
    # một run chết trước khi nhận `ResultMessage` giữ nguyên mặc định. Tức đúng chỗ mà
    # `cost_from_result` dựng cờ này để chống, nguyên văn docstring của nó: "Một con số 0 trông
    # giống một run rẻ, còn `reliable=False` thì không lẫn vào đâu được".
    #
    # Mặc định đúng là "chưa có gì chứng minh". Một bảng cộng `cost_usd` theo thư mục run phải
    # bỏ hoặc đánh dấu mọi dòng có `cost_reliable=false`.
    cost_reliable: bool = False
    # Hạn mức phiên, tách theo **cửa sổ** hạn mức. Khoá là `RateLimitInfo.rate_limit_type`, tức
    # một trong `five_hour`, `seven_day`, `seven_day_opus`, `seven_day_sonnet`, `overage`, cộng
    # `khong_ro` khi SDK không khai trường đó. Mỗi giá trị mang `dau`, `cuoi`, `cao_nhat`,
    # `tieu_trong_run`, `so_su_kien`, `trang_thai_cuoi`, `resets_at`.
    #
    # **Vì sao nó là một con số của luận văn, không phải một tiện ích.** Run chạy bằng hạn mức
    # subscription chứ bằng token API, nên hạn mức là **biến lịch** của ma trận 36 run:
    # `runs/20261005-crapi-p4` tiêu hết hạn mức một phiên trong **một** ô, mà ma trận có 12 ô
    # crAPI. Trước 05/10/2026 `run.json` chỉ đếm `RateLimitEvent` ở `message_types`, tức biết
    # "có bị siết" mà không biết "siết bao nhiêu", nên cả ba lựa chọn chia ma trận đều là phỏng
    # đoán. Xem mục `[VỠ]` ngày 05/10/2026 "crAPI chạm HẠN MỨC PHIÊN".
    #
    # `{}` nghĩa là **không đo được**, không phải 0 phần trăm: SDK chỉ phát `RateLimitEvent` khi
    # trạng thái **đổi**, nên một run ngắn chạy lúc hạn mức còn rộng không nhận event nào.
    #
    # `tieu_trong_run` là `cuoi - dau`, và nó là **chặn trên** chứ không phải mức tiêu của riêng
    # run: phiên build dùng chung hạn mức với run đo, nên phần của phiên build cũng nằm trong
    # hiệu số đó. Nói ra ở đây vì con số này sẽ đi vào quyết định chia ma trận.
    han_muc: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Số lần tool built-in `SendMessage` được gọi, tức số tin nhắn gửi cho một chuyên gia **đang
    # chạy**.
    #
    # Vì sao nó là một con số của phép đo. `subagents.json` ghi `prompt_sha256` của lời giao **lúc
    # phóng**, nên lượng chỉ thị một chuyên gia thật sự nhận được không đo được nếu agent gốc còn
    # nhắn thêm giữa run. Đo trên `runs/20261005-crapi-full`: đúng 1 tin, 3.288 ký tự, mang cả một
    # lời đính chính lời giao ban đầu. Mục kiểm chứng 8 so hai run 1 và 4 subagent, nên biến này
    # rơi trọn vào chỗ nó so. Nội dung nguyên văn ở `tin_nhan_dieu_phoi.jsonl`.
    tin_nhan_dieu_phoi: int = 0


@dataclass(frozen=True, slots=True)
class SuKienTask:
    """Một message vòng đời subagent do SDK phát ra.

    SDK 0.2.161 phát bốn lớp: `TaskStartedMessage`, `TaskProgressMessage`,
    `TaskNotificationMessage`, `TaskUpdatedMessage`. Gộp về một kiểu vì ba lý do: chúng dùng
    chung `task_id` làm khoá, mỗi lớp chỉ mang thêm vài trường, và thứ cần là **dãy sự kiện
    theo thời gian** của từng task chứ không phải bốn danh sách rời.

    **Đây là thứ `vendor/strix/strix/core/agents.py:54` tự giữ, và SDK giao sẵn.** Mục
    `[ĐỀ XUẤT]` ngày 04/10/2026 kết luận rằng "vòng đời đó nằm trong tiến trình CLI của SDK và
    harness không gọi được `set_status`", nên không chép được cấu trúc của Strix. Câu đó **sai**:
    SDK phát ra đúng sổ đó, chỉ là `translate` bỏ nó. Xem `tests/test_su_kien_task.py`.

    `usage` giữ nguyên dict của SDK thay vì đổi sang `Usage`: nó là chi phí **theo từng task**,
    thứ mà `run.json` chưa từng có, và hình dạng của nó do SDK quyết nên ép vào kiểu của repo
    là tự tạo một chỗ lệch.
    """

    loai: str
    task_id: str = ""
    tool_use_id: str | None = None
    status: str | None = None
    description: str | None = None
    task_type: str | None = None
    last_tool_name: str | None = None
    summary: str | None = None
    usage: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class Turn:
    """Một lượt của model: phần chữ nó nói, các tool nó gọi, và kết quả trả về."""

    text: str = ""
    calls: tuple[ToolCall, ...] = ()
    results: tuple[ToolResult, ...] = ()
    # Agent nào sinh ra lượt này. `None` là agent gốc, một chuỗi là subagent và giá trị lấy từ
    # `AssistantMessage.parent_tool_use_id` của SDK.
    #
    # Ở đây chứ không ở `ToolCall`, vì nguồn dữ liệu là **message**: một message mang nhiều lời
    # gọi và cả nhóm đó cùng một agent. Đặt ở `ToolCall` thì phải nhân bản giá trị và hai bản
    # lệch nhau được. Xem `agent/record.RunRecord.gan_agent_id`.
    agent_id: str | None = None
    # Tên lớp của **mọi** khối nội dung trong message, theo đúng thứ tự SDK gửi về.
    #
    # Vì sao cần, 04/10/2026. `_split_content` chỉ đọc `TextBlock` và `ToolUseBlock`, mọi loại
    # khác rơi ra không để lại dấu. `subagent_turns_rong` đếm được **số** message rỗng nhưng
    # docstring của chính nó phải viết "gần như chắc là khối `thinking`", tức một cột của mục
    # 5.2 đang đứng trên một phỏng đoán. Trường này làm con số đó tự khai ra nó đếm cái gì, và
    # nó trả lời ở run thật kế tiếp mà không tốn thêm một run nào.
    #
    # Giữ **tên lớp** chứ không giữ nội dung: nội dung khối `thinking` là chữ của model và nó
    # dài, còn câu hỏi đang hỏi chỉ cần biết loại.
    block_types: tuple[str, ...] = ()


@dataclass(slots=True)
class RunResult:
    stop_reason: StopReason
    final_text: str = ""
    usage: Usage = field(default_factory=Usage)
    transcript: list[Turn] = field(default_factory=list)
    # Dãy sự kiện vòng đời subagent do SDK phát ra. Rỗng với mọi backend khác `agent_sdk`, và
    # đó là đúng: chỉ SDK có khái niệm task. Xem `SuKienTask`.
    task_events: tuple[SuKienTask, ...] = ()
    # Dãy mốc hạn mức theo thứ tự thời gian. Rỗng với mọi backend khác `agent_sdk`, và với một
    # run mà SDK không phát `RateLimitEvent` nào. Xem `Usage.han_muc`.
    han_muc_moc: tuple[dict[str, Any], ...] = ()


@runtime_checkable
class ToolCaller(Protocol):
    """Thứ gì gọi được tool. Khai ở đây để `base` không phải import ngược `tools`."""

    def call(self, call: ToolCall) -> ToolResult: ...

    def names(self) -> list[str]: ...

    def tool_specs(self) -> list[dict[str, Any]]:
        """Khai báo tool theo hình dạng MCP: `name`, `description`, `inputSchema`."""
        ...


@runtime_checkable
class Backend(Protocol):
    """Hợp đồng mà `scripted`, `agent_sdk` và `litellm` đều phải giữ."""

    def run(
        self,
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
    ) -> RunResult: ...


def call_sequence(
    registry: ToolCaller,
    calls: Sequence[ToolCall],
    usage: Usage,
    budget: Budget,
) -> tuple[list[ToolResult], bool]:
    """Chạy một dãy tool call, dừng ngay khi chạm trần ngân sách.

    Trả về các kết quả đã có và một cờ báo đã chạm trần hay chưa. Dùng chung cho mọi
    backend để luật ngân sách chỉ nằm một chỗ.
    """
    results: list[ToolResult] = []
    for call in calls:
        if usage.tool_calls >= budget.max_tool_calls:
            return results, True
        result = registry.call(call)
        usage.tool_calls += 1
        if result.is_error:
            usage.tool_errors += 1
            # Cùng cột với nhánh `agent_sdk`, nếu không `tu_choi_bang_chung` ra 0 trên backend
            # `scripted` và `make check-run` không bao giờ thấy nó. Đó là chỗ pha hai của
            # `scripts/check_run_e2e.sh` đo đúng một lần từ chối, nên cột này phải đếm được ở đây.
            if call.name == "submit_finding" or call.name.endswith("__submit_finding"):
                usage.tu_choi_bang_chung += 1
        results.append(result)
    return results, False
