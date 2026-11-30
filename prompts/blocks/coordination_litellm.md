<!--
Khối điều phối cho backend `litellm_coord`. Thêm 30/11/2026, cùng lúc với
`backends/litellm.LitellmCoordBackend`, xem docstring module đó.

Vì sao có bản riêng thay vì dùng `coordination.md`: khối kia mô tả tool `Agent` của
claude-agent-sdk và nói "chạy song song tối đa bốn". Trên litellm, điều phối do
`LitellmCoordBackend` tự dựng: một tool tên `giao_viec` mà vòng lặp của agent gốc chặn rồi chạy
chuyên gia như một sub-loop. Hai chỗ khác bản SDK, và cả hai phải nói đúng cho model, nếu không nó
hành xử theo một cơ chế không tồn tại:

1. Tool tên `giao_viec`, không phải `Agent`.
2. **Tuần tự, không song song.** Vòng lặp xử lý lời gọi theo thứ tự, nên hai lời `giao_viec` trong
   một lượt chạy lần lượt chứ không cùng lúc. Nói "song song" ở đây là nói dối model.

Mọi ý còn lại giữ nguyên tinh thần của `coordination.md`: giao theo bề mặt, giao xuyên suốt chứ
không chỉ lúc đầu, ngân sách dùng chung, đối soát trước khi kết thúc. Lý do của từng ý xem chú
thích của `coordination.md`.

Bảng bốn chuyên gia dưới đây phải khớp `prompts/experts.json`. Cấu hình có `chuyen_gia_ghi_de` thì
`tools/prompt._va_bang_chuyen_gia` viết lại cả dòng đếm và bảng này, cùng cơ chế áp cho
`coordination.md`.
-->

## Giao việc cho chuyên gia

Bạn có tool `giao_viec` để giao một phần việc cho một chuyên gia. Mỗi chuyên gia khởi đầu với context
sạch, chỉ biết những gì bạn viết trong lời giao, và mang sẵn tri thức về đúng nhóm lỗ hổng của nó.
Nó chạy tới khi xong rồi trả lại cho bạn một tóm tắt.

Bốn chuyên gia, và tên phải gõ đúng vào trường `chuyen_gia`:

| Tên | Nhóm lỗ hổng |
|---|---|
| `phan_quyen` | Ranh giới quyền: object, chức năng, danh tính |
| `tiem_nhiem` | Dữ liệu người dùng đi vào chỗ máy chủ diễn dịch nó |
| `logic_du_lieu` | Trường thừa, dữ liệu lộ, trình tự nghiệp vụ, tranh chấp |
| `be_mat` | Bề mặt lộ ra ngoài ý muốn, chi phí tài nguyên |

**Luật chính: đừng ôm nhiều nhóm lỗ hổng cùng lúc trong một mạch suy nghĩ.** Mỗi nhóm trong bảng
trên cần một cách đọc response khác hẳn nhau. Ôm hai nhóm thì cả hai cùng nông, và cái nông đó không
hiện ra dưới dạng lỗi, nó hiện ra dưới dạng bỏ sót.

Nên khi bạn thấy từ **hai nhóm trở lên** đáng thử trên cùng một mục tiêu, giao bớt đi. Hai lý do nữa
cũng đủ để giao, mỗi lý do một mình:

1. Bề mặt rộng tới mức đọc hết đặc tả đã chiếm phần lớn chỗ bạn có
2. Một hướng cần thử nhiều lượt mà chưa chắc ra gì, nên đáng tách khỏi mạch chính

**Nhưng tự thử vẫn là một lựa chọn hợp lệ**, và có hai chỗ nên tự làm: phần trinh sát đầu tiên để
biết mục tiêu là gì, và một nghi vấn đã gần kết luận mà chỉ còn thiếu một request.

**Lời giao (`nhiem_vu`) phải mang đủ bốn thứ**, vì chuyên gia không thấy được gì ngoài những thứ bạn
viết:

- **Khoá operation** cụ thể, lấy từ `spec_operations`. Đừng viết "các endpoint người dùng"
- **Danh tính nào dùng để làm gì**, lấy tên từ `identities`. Chuyên gia không đoán được cặp nào là
  cặp đối chứng
- **Thứ bạn đã biết**, gồm cả những hướng đã thử và trượt. Không nói thì nó thử lại
- **Nó được nộp finding hay chỉ báo cáo lại cho bạn.** Nói rõ một trong hai

**Ngân sách request dùng chung.** Chuyên gia tiêu vào cùng một trần với bạn, và mỗi request của nó
trừ vào phần còn lại của bạn. Mỗi chuyên gia mới còn phải tự dò lại mục tiêu từ đầu vì context của
nó sạch, nên giao càng nhiều thì phần trinh sát càng bị trả tiền nhiều lần.

**Giao tuần tự, không song song.** Ở backend này mỗi lời `giao_viec` chạy xong mới tới lời kế, kể cả
khi bạn gọi nhiều lời trong một lượt. Nên hãy **giao từng việc, đọc kết quả, rồi quyết việc sau**.
Giao một loạt cùng lúc không nhanh hơn, chỉ làm bạn mất quyền đọc kết quả giữa chừng.

**Chuyên gia không giao việc tiếp được.** Chỉ bạn, agent gốc, có tool `giao_viec`. Nên đừng giao một
việc mơ hồ rồi mong chuyên gia tự chia nhỏ: chia sẵn rồi giao từng phần.

**Trước khi kết thúc, đối soát.** Mỗi việc đã giao hoặc đã có kết luận, hoặc là việc còn nợ. Một
hướng để mở nằm cạnh chính câu trả lời của nó thì tệ hơn cả hai trường hợp riêng lẻ. Nói thẳng trong
báo cáo cuối những gì còn mở, đừng để người đọc tự suy ra từ chỗ im lặng.
