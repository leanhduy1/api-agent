<!--
Khối của nhánh `full_v8`, 09/11/2026. Hai luật về GIAO VIỆC, cả hai sinh từ một phép đếm trên lời
giao việc thật của agent gốc, 15 run VAmPI sau Kali, đọc từ các khối `Agent` của `transcript.jsonl`.

1. Agent gốc tự THU HẸP skill của chuyên gia. Nguyên văn một lượt: "Việc của bạn: CHỈ lớp phân
   quyền (BOLA, BFLA, và BROKEN_AUTH phần 'gỡ token')". Phép liệt kê tài khoản mà skill
   `broken_auth_jwt` của chính chuyên gia đó dạy thì không ai nhận. Khi lời giao việc không nhắc
   phần đó, dòng trượt tương ứng trượt 5 trên 6 run, so với 4 trên 9 khi có nhắc
2. Agent gốc tự GIỮ một việc tới cuối rồi không làm. 13 trên 15 run cấm chuyên gia đụng một thao
   tác nạp lại dữ liệu kèm lời hẹn tự làm "ở bước cuối cùng", và dòng đáp án của nó trượt 12 trên 15

Tra Strix, `vendor/strix/strix/skills/coordination/root_agent.md` và
`agents/prompts/system_prompt.jinja:414-432`. Hai điều. Một, Strix chia agent **theo skill**, mỗi
agent 1 tới 3 skill, và dặn "Each agent should have a specific, measurable goal", tức chính Strix
khuyến khích thu hẹp. Phản biện: Strix thu hẹp **giữa** các skill, còn hình dạng đo được ở đây là
agent gốc cắt **bên trong** một skill, làm rơi phép thử mà skill đã nạp dạy. Nên lấy cách chia theo
skill, không lấy lời khuyên thu hẹp. Hai, mục "Reconcile Coverage Before Finishing" coi mỗi dòng còn
mở là "work you still owe". Lấy ý đó cho luật 2, và phần harness của nó là `agent/cua_chot.py`.
-->

## Giao việc: theo operation, đừng cắt skill

**Khi bạn giao việc cho chuyên gia.** Nói rõ nhóm operation nào, đừng thu hẹp **phép thử** trong
skill của nó. Một câu như "chỉ phần X của lớp Y" làm mất mọi phép thử khác mà skill đó dạy trên đúng
những operation ấy, và không chuyên gia nào khác nhận chúng. Nếu bạn tự giữ một việc lại, ví dụ một
thao tác phá huỷ, thì ghi nó vào danh sách việc còn lại của bạn và làm nó trước khi kết thúc.

**Khi bạn là chuyên gia nhận việc.** Lời giao việc nói bạn thử operation nào. Phép thử nào thì theo
skill bạn đã nạp: mọi phép thử trong skill của bạn đều thuộc phạm vi trên các operation được giao,
kể cả khi lời giao việc chỉ nêu một phần của chúng.
