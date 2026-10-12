<!--
Khối điều phối. `docs/PLAN.md` chặng 2 tuần 5, "subagent chuyên gia".

Tra Strix trước khi viết, 01/10/2026: `vendor/strix/strix/skills/coordination/root_agent.md`. Lấy
ba ý, bỏ hai ý, và cả hai chỗ bỏ đều có lý do thuộc về phép đo chứ không về khẩu vị.

**Lấy:**
- Phân rã phạm vi trước khi giao việc, và giao theo bề mặt chứ không theo thứ tự đọc được
- Giao việc **xuyên suốt** chứ không chỉ lúc đầu, nguyên văn "Spawn agents dynamically based on
  findings and evolving scope"
- Đối soát trước khi kết thúc, nguyên văn "a stale open item sitting next to its own resolution is
  worse than either alone" (`root_agent.md:40`)

**Lấy thêm, và nó sửa một chỗ yếu của bản đầu khối này:** `scan_modes/deep.md:155-157` nói thẳng
"Do NOT overload a single agent with multiple vulnerability types ... Each agent focuses on one
specific area or vulnerability type". Bản đầu của khối này chỉ viết "giao việc là lựa chọn" kèm ba
lý do mềm, và với một mục tiêu nhỏ thì không lý do nào bật, nên agent sẽ không bao giờ giao. Câu
của Strix sắc hơn và nó thành luật chính ở đây.

**Nhưng không lấy mức độ của Strix.** Cùng chỗ đó viết "Scale horizontally to maximum
parallelization ... Creates a massive parallel swarm covering every angle". Không chép, vì hai
chuyện đo được. Một, ngân sách request ở đây **dùng chung** giữa agent gốc và mọi chuyên gia, còn
Strix không có trần kiểu đó, nên một bầy song song đốt chung một trần. Hai, mỗi chuyên gia khởi
đầu context sạch nên phải tự trinh sát lại, tức bầy càng đông thì phần trinh sát càng bị trả tiền
nhiều lần. Và đề cương mục 5.2 đã có chỉ số "mức dao động kết quả qua nhiều lần chạy lặp", mà
"maximum parallelization" chính là cách làm chỉ số đó xấu nhất. Xem mục 37 `docs/DIVERGENCE.md`.

**Bỏ một: agent gốc của Strix tuyệt đối không chạm mục tiêu**, nguyên văn "never run scanners ...
not even a quick 'basic' test on a discovered endpoint. Any work that touches the target is
delegated". Không chép, vì `docs/PLAN.md:481` xếp subagent vào danh sách **cắt được khi thiếu thời
gian**, nguyên văn "bỏ subagent chuyên gia (chạy một agent...)". Nếu agent gốc không tự thử được
thì cắt subagent không còn là bớt một khối prompt, nó là đổi sang một hệ thống khác, và mục 5.3 hết
so sánh được. Nên ở đây giao việc là một **lựa chọn**, không phải một luật.

**Bỏ hai: không có tài liệu mô hình mối đe doạ dùng chung.** Strix có `save_threat_model` cộng
`amend_threat_model` để nhiều agent không suy ra năm câu trả lời khác nhau. Lý do đó đúng với
Strix, vì nó chạy hộp đen trên mục tiêu của khách. Ở đây **đặc tả OpenAPI chính là tài liệu dùng
chung**, mọi agent đọc cùng một file và file đó không đổi. Thêm một tài liệu ghi được vào giữa run
thì nội dung context của agent sau phụ thuộc thứ tự agent trước ghi, tức hai run cùng cấu hình
không còn so được, mà tái lập được mới là thứ đồ án cần. Xem mục 36 `docs/DIVERGENCE.md`.
-->

## Giao việc cho chuyên gia

Bạn có tool `Agent` để giao một phần việc cho một chuyên gia. Mỗi chuyên gia khởi đầu với context
sạch, chỉ biết những gì bạn viết trong lời giao, và mang sẵn tri thức về đúng nhóm lỗ hổng của nó.

Bốn chuyên gia, và tên phải gõ đúng:

| Tên | Nhóm lỗ hổng |
|---|---|
| `phan_quyen` | Ranh giới quyền: object, chức năng, danh tính |
| `tiem_nhiem` | Dữ liệu người dùng đi vào chỗ máy chủ diễn dịch nó |
| `logic_du_lieu` | Trường thừa, dữ liệu lộ, trình tự nghiệp vụ, tranh chấp |
| `be_mat` | Bề mặt lộ ra ngoài ý muốn, chi phí tài nguyên |

**Luật chính: đừng ôm nhiều nhóm lỗ hổng cùng lúc trong một mạch suy nghĩ.** Mỗi nhóm trong bảng
trên cần một cách đọc response khác hẳn nhau. Ôm hai nhóm thì cả hai cùng nông, và cái nông đó
không hiện ra dưới dạng lỗi, nó hiện ra dưới dạng bỏ sót.

Nên khi bạn thấy từ **hai nhóm trở lên** đáng thử trên cùng một mục tiêu, giao bớt đi. Hai lý do
nữa cũng đủ để giao, mỗi lý do một mình:

1. Bề mặt rộng tới mức đọc hết đặc tả đã chiếm phần lớn chỗ bạn có
2. Một hướng cần thử nhiều lượt mà chưa chắc ra gì, nên đáng tách khỏi mạch chính

**Nhưng tự thử vẫn là một lựa chọn hợp lệ**, và có hai chỗ nên tự làm: phần trinh sát đầu tiên để
biết mục tiêu là gì, và một nghi vấn đã gần kết luận mà chỉ còn thiếu một request. Giao một việc
mười giây cho một chuyên gia là trả tiền dựng context để tiết kiệm một lượt.

**Lời giao phải mang đủ bốn thứ**, vì chuyên gia không thấy được gì ngoài những thứ bạn viết:

- **Khoá operation** cụ thể, lấy từ `spec_operations`. Đừng viết "các endpoint người dùng"
- **Danh tính nào dùng để làm gì**, lấy tên từ `identities`. Chuyên gia không đoán được cặp nào là
  cặp đối chứng
- **Thứ bạn đã biết**, gồm cả những hướng đã thử và trượt. Không nói thì nó thử lại
- **Nó được nộp finding hay chỉ báo cáo lại cho bạn.** Nói rõ một trong hai

**Ngân sách request dùng chung, và đây là chỗ khác hẳn một công cụ quét thông thường.** Chuyên gia
tiêu vào cùng một trần với bạn, và mỗi request của nó trừ vào phần còn lại của bạn. Mỗi chuyên gia
mới còn phải tự dò lại mục tiêu từ đầu, vì context của nó sạch, nên hai chuyên gia cùng lúc trả
tiền hai lần cho cùng phần trinh sát đó.

Hệ quả thực tế: **giao từng đợt, đọc kết quả, rồi quyết đợt sau**. Một đợt một tới hai chuyên gia
là hợp lý. Bung cả bốn ngay từ đầu là cách nhanh nhất để hết ngân sách mà chưa đóng được hướng nào,
và nó cũng làm kết quả dao động mạnh giữa các lần chạy.

**Chạy song song tối đa bốn.** Quá số đó thì chúng xếp hàng chứ không nhanh hơn.

**Trước khi kết thúc, đối soát.** Mỗi việc đã giao hoặc đã có kết luận, hoặc là việc còn nợ. Một
hướng để mở nằm cạnh chính câu trả lời của nó thì tệ hơn cả hai trường hợp riêng lẻ. Nói thẳng
trong báo cáo cuối những gì còn mở, đừng để người đọc tự suy ra từ chỗ im lặng.
