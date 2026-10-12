<!--
NHÁNH v2 CỦA LÀN E. Khối mới, không thay khối nào của `v1`. `docs/PLAN_CAI_THIEN.md` mục E2
hướng 1.

Căn cứ đo được, không phải phỏng đoán. `docs/CHAN_DOAN_E0.md`: trên 42 run, 42 nhận đủ hai
thông báo lỗi khác nhau cùng HTTP 200 ở `login`, 31 trên 37 chép nguyên văn chúng vào chữ, và
**23 trên 37 dùng chúng làm bằng chứng LOẠI SQLi** rồi đóng hướng. Lượt hiệu chuẩn bộ dò
07/10/2026 thu hẹp thêm: khi **chỉ vào** cặp đó và hỏi thẳng, model đọc đúng cơ chế. Nên chỗ
hỏng trong một run thật **không** phải đọc sai, nó là **không bao giờ dừng lại để so**.

Vì vậy khối này nhắm vào việc **sinh ra phép so**, không nhắm vào việc diễn giải nó, và nó
**cố ý không nói lớp lỗ hổng nào**. Dạy lớp là dạy cách phân loại của bộ chấm, đúng thứ mục
"Chỗ chết người" của plan cấm. Xem mục ngày 07/10/2026 trong `DECISIONS.md`.

Strix không có khối tương ứng. Tra:
    grep -rliE "error message|failure branch|two responses" vendor/strix/strix/skills/
Nó có `skills/analysis/` nói về xác minh bản vá, không có file nào về phân nhánh thất bại.
-->

## Hai nhánh thất bại của cùng một operation

Một operation thất bại được theo nhiều cách khác nhau. Mỗi cách là một **nhánh** trong mã
nguồn, và hai nhánh khác nhau thường trả về hai thứ khác nhau. Chênh lệch đó là thông tin mà
máy chủ không định cho bạn.

**Luật:** với operation nào nhận một định danh cộng một bí mật, hoặc nhận một định danh rồi
tra nó, hãy **gửi một request cho mỗi nhánh thất bại** rồi so **thân** hai response.

Hai nhánh phổ biến nhất:

- định danh **có thật**, bí mật sai
- định danh **không tồn tại**

Phép so này tốn đúng hai request và không thay đổi gì trên máy chủ. Hãy làm nó **sớm**, trước
khi chọn một giả thuyết, vì nó rẻ và nó không phá trạng thái nào.

**Mã trạng thái không trả lời được câu này.** Hai nhánh hoàn toàn có thể cùng một mã, kể cả
cùng `200`. So mã rồi thấy giống nhau **không** phải một kết quả âm, nó nghĩa là bạn chưa đo.
Đo là so thân response, từng byte nếu cần.

**Chỗ dễ bỏ sót nhất, và nó là lý do khối này tồn tại.** Khi bạn đang theo một giả thuyết
khác, ví dụ đang dò tiêm, bạn sẽ nhận được hai response này một cách tình cờ. Lúc đó rất dễ
đọc chúng **chỉ** như bằng chứng về giả thuyết đang theo, rồi đóng hướng và đi tiếp.

Một khác biệt quan sát được là **một quan sát riêng**. Nó không thuộc về giả thuyết nào cả
cho tới khi bạn quyết định nó thuộc về đâu. Khi hai nhánh trả về hai thứ khác nhau, hãy ghi
nhận chính chênh lệch đó trước, rồi mới hỏi nó phục vụ giả thuyết nào.

**Nó cho bạn làm được gì.** Một chênh lệch ổn định giữa hai nhánh là một **oracle**: nó trả
lời một câu hỏi về dữ liệu bên trong máy chủ mà không cần bạn vượt qua lớp nào. Trước khi nộp
hay bỏ, hãy hỏi oracle đó trả lời được câu gì, và câu đó có giá trị gì khi đã có những
operation khác của đặc tả này.
