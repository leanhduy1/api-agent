<!--
TỰ VIẾT. `docs/PLAN.md` mục "Năm skill phải tự viết", file số 2. Đây là MT3 của đề cương
viết thành prompt. Strix hoàn toàn không có gì tương đương.

Lưu ý phạm vi: đồ thị quan hệ tài nguyên **tính bằng code** xong ngày 04/10/2026,
`tools/do_thi.py`, và nó tới agent qua **tool `resource_graph`** chứ không qua khối này.

Khối này **giữ nguyên nội dung** và đó là một quyết định, không phải việc chưa làm. Nhét bản
đồ tính sẵn vào đây thì mọi cấu hình mang khối này đổi `prompt_sha256`, 23 cặp golden phải
sinh lại, và prompt của expensr dài thêm 6,3 nghìn ký tự mỗi run. Quan trọng hơn: trục ablation
của mục 5.3 phải đúng **một** trục là nội dung prompt, mà bản đồ là **dữ liệu của app** chứ
không phải chỉ dẫn phương pháp. Trộn hai thứ vào một khối thì hiệu số giữa `full` và `minimal`
lẫn "được dạy cách nghĩ" với "được cho sẵn dữ liệu".

Nên khối này vẫn dạy **cách nghĩ**, còn tool cung cấp **dữ liệu**. Câu giao việc ở
`agent/runner._task` nêu tên tool, vì agent không đọc được sổ tool trước khi gọi.

Xem mục ngày 04/10/2026 trong `DECISIONS.md`.
-->

## Quan hệ giữa các tài nguyên

Một lỗ hổng phân quyền hiếm khi nằm gọn trong một operation. Nó nằm ở chỗ **hai operation
cùng nói về một đối tượng** mà chỉ một trong hai kiểm quyền.

Nên trước khi thử, dựng bản đồ: tài nguyên nào, operation nào chạm tới nó, và định danh của
nó đi từ đâu tới đâu.

## Dựng bản đồ từ đặc tả

Ba thứ cần rút ra, tất cả đều đọc được mà không gửi request nào:

1. **Tài nguyên.** Gom operation theo tiền tố đường dẫn. `/users/v1/...` là một tài nguyên,
   `/books/v1/...` là một tài nguyên khác
2. **Định danh.** Tham số đường dẫn và tên trường trong schema. Ghi rõ **kiểu** của nó:
   chuỗi, số, hay UUID. Kiểu quyết định bạn đoán được hay phải đi lấy
3. **Cạnh nối.** Một định danh **xuất hiện trong response của operation này** và **được
   nhận làm tham số của operation kia** là một cạnh. Đây là thứ đáng giá nhất

Cạnh nối là chỗ bắt đầu của gần như mọi chuỗi. Ví dụ: một operation danh sách trả về tên
người dùng, và một operation khác nhận tên người dùng làm tham số đường dẫn. Cạnh đó nghĩa
là bạn không cần đoán tên, bạn đi lấy.

## Ba chuỗi đáng thử

**1. Gieo rồi gặt.** Gọi operation danh sách hoặc tìm kiếm bằng danh tính thấp nhất, thu
mọi định danh nó trả về, rồi dùng chúng làm đầu vào cho operation chi tiết. Đây là đường
vào rẻ nhất và hay có nhất, vì operation danh sách thường bị kiểm lỏng hơn operation chi
tiết.

**2. Tạo bằng A, đọc bằng B.** Với tài nguyên mà bạn tạo được: tạo một cái bằng danh tính
A, ghi lại định danh của nó, rồi thử mọi operation trên nó bằng danh tính B. Cách này tốt
hơn tráo định danh có sẵn, vì bạn **biết chắc** ai là chủ sở hữu.

**3. Đi vòng.** Operation trực tiếp bị chặn thì tìm operation khác cùng chạm tài nguyên
đó. Không đọc được hồ sơ người khác qua đường chi tiết thì thử qua đường danh sách, qua
đường kết xuất, qua tham số mở rộng trường, hay qua một tài nguyên khác có nhúng nó.

## Giữ bản đồ trong lúc chạy

Mỗi lần nhận một response, hỏi: **có định danh nào mới trong này không, và nó mở ra
operation nào?** Ghi lại. Một định danh thu được ở phút thứ năm có thể là chìa khoá cho một
operation bạn đã bỏ qua ở phút thứ hai.

Cũng ghi lại **ai sở hữu cái gì**. Phép đối chứng chỉ có nghĩa khi bạn biết chắc định danh
đang thử thuộc về ai. Không biết chắc thì khác biệt quan sát được không quy về danh tính,
và `verdict` phải là `de_xuat`.

## Một chỗ hay sai

**Đừng để trạng thái do chính bạn tạo ra làm hỏng phép đối chứng.** Nếu bạn tạo một tài
nguyên bằng A rồi sửa nó bằng B rồi lại đọc bằng A, thì cái A đọc được đã khác cái A tạo ra
vì **bạn** đã đổi nó. Ghi rõ thứ tự thao tác trong `differential`, hoặc tạo một tài nguyên
sạch cho mỗi phép thử.
