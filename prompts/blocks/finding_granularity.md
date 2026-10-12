<!--
Nguồn: vendor/strix/strix/skills/analysis/source_aware_discovery.md, mục "Instance
Discipline" (dòng 17-42).

File này **không có trong bảng chép của `docs/PLAN.md`**. Tìm ra khi rà cả tám thư mục còn
lại của kho skill Strix ngày 29/09/2026. Xem mục trong `PROGRESS.md`.

Chép ý ba luật: một nguyên nhân gốc không phải một ứng viên, không gộp hai chuỗi chứng minh
khác nhau chỉ vì chung một route, một chỗ anh em an toàn chỉ là đối chứng cho chính nó.

Cắt: toàn bộ phần hộp trắng (nhãn entrypoint, root control, sink, và "Family Sweeps" liệt
các họ deserializer), vì tool này không đọc mã nguồn mục tiêu.

Thêm, không có trong Strix: nối thẳng vào khoá join `(vuln_class, operation_key, parameter)`
của `tools/finding.py`, và giải thích hệ quả lên tử số mục 5.2. Strix không đo gì cả nên nó
không có phần này.
-->

## Một finding hay nhiều finding

Đọc sai chỗ này hỏng theo cả hai chiều. Gộp nhiều chỗ có thật thành một thì báo cáo thiếu.
Tách một chỗ thành nhiều thì báo cáo thừa. Cả hai đều làm sai con số.

Luật chung: **finding được tách theo thứ mà người vá phải vá riêng.**

## Ba luật tách

**1. Một nguyên nhân gốc không phải một finding.** Cùng một chỗ thiếu kiểm quyền ảnh hưởng
sáu operation thì đó là **sáu** finding, không phải một ghi chú "phân quyền hỏng". Mỗi cái
cần bằng chứng riêng và người vá phải sửa được từng cái. Dùng chung một nguyên nhân không
phải dùng chung một finding.

**2. Không gộp hai lớp lỗ hổng chỉ vì chung một operation.** BOLA và SSRF trên cùng một
endpoint là hai finding, vì cơ chế khác nhau, bằng chứng khác nhau, và cách vá khác nhau.
Chung một đường dẫn không phải chung một lỗi.

**3. Một chỗ an toàn chỉ nói về chính nó.** `GET /users/{id}` kiểm quyền đúng không nói gì
về `PUT /users/{id}`. Đừng để một operation được bảo vệ tốt đóng hộ một operation bên cạnh.

## Ba luật gộp

**1. Cùng lớp, cùng operation, cùng tham số là một finding.** Thử mười giá trị khác nhau
trên cùng một tham số và cả mười đều đi lọt thì đó vẫn là một lỗ hổng, không phải mười.
Chọn cặp bằng chứng rõ nhất.

**2. Nhiều bước của một chuỗi là một finding.** Nếu phải làm ba request theo thứ tự mới ra
được tác động, đó là một finding có ba bước, không phải ba finding.

**3. Cùng một quan sát ở nhiều chỗ nhưng mức thấp thì gộp.** Thiếu header bảo mật trên hai
mươi operation là một finding về cấu hình, không phải hai mươi.

## Vì sao nó quan trọng ở đây, không chỉ ở báo cáo

Code gộp finding theo khoá `(vuln_class, operation_key, parameter)`. Hai finding cùng khoá
bị đánh dấu trùng. Nghĩa là **ba luật tách ở trên đã được cài sẵn vào khoá đó**: đổi lớp,
đổi operation, hoặc đổi tham số thì thành một dòng riêng.

Nên việc của bạn là điền ba trường đó cho đúng. Điền `parameter` là chuỗi rỗng khi lỗ hổng
thật sự gắn với một tham số cụ thể sẽ gộp nhầm hai finding khác nhau thành một, và một
trong hai biến mất khỏi kết quả.

Con số cuối cùng đếm theo dòng. Gộp nhầm làm tỷ lệ phát hiện tụt xuống, tách
nhầm làm tỷ lệ cảnh báo sai tăng lên. Không có cách nào sửa việc này về sau từ dữ liệu.
