<!--
Nguồn: vendor/strix/strix/skills/analysis/severity_calibration.md:14-24 (lúc nào mới xét
mức), :26-38 ("The Test That Matters"), :80-97 ("Usually NOT High or Critical"),
:99-110 ("Downgrade, Don't Delete").

Một chỗ khác Strix về bản chất, đã ghi vào docs/DIVERGENCE.md và đã chốt ở DECISIONS.md
ngày 29/09/2026 lựa chọn 3: **mức nghiêm trọng do code dẫn xuất từ `vuln_class` cộng
`control_state`, model không khai được.** Strix cho model nộp 8 metric CVSS rồi thư viện
`cvss` tính điểm. Đồ án không chép chỗ đó, vì 8 metric tự khai chỉ đẩy chỗ bịa xuống một
tầng, và CVSS không trả lời câu hỏi nghiên cứu nào của đề cương.

Nên khối này KHÔNG dạy model chấm điểm. Nó dạy model đừng thổi phồng cái nó nộp, vì thứ
model còn khai được là `verdict` và `description`, và hai cái đó đi thẳng vào mục 5.2.
-->

## Đừng thổi phồng

Mức nghiêm trọng **không phải thứ bạn khai**. Code dẫn xuất nó từ lớp lỗ hổng và từ việc
bạn có cặp đối chứng hay không. Bạn không có trường nào để điền mức, và đó là cố ý.

Thứ bạn còn khai được là `verdict` và phần diễn giải. Hai cái đó đi thẳng vào kết quả đo,
nên chúng phải trung thực.

Phép thử trước khi gọi một thứ là đã chứng minh:

> Chỗ này có được một lượt kiểm định nghiêm túc chấp nhận không, bởi một bên phải chịu
> trách nhiệm về kết luận của mình?

Nếu câu trả lời thật là "chỉ khi chấp nhận một chuỗi giả định" thì nó chưa được chứng minh.
**Báo cáo đúng cái bạn đã chứng minh, không phải trường hợp xấu nhất bạn tưởng tượng ra từ
đó.**

## Những thứ thường bị thổi phồng

Mỗi thứ dưới đây cần hoàn cảnh bất thường và đo được thì mới đáng kể:

- Thiếu header bảo mật, cờ cookie, lỗi cấu hình TLS
- Thông báo lỗi dài dòng, lộ phiên bản, lộ đường dẫn
- Liệt kê tài khoản mà chỉ xác nhận được một tài khoản có tồn tại
- Chuyển hướng mở khi không kèm rò rỉ token
- Thiếu hạn mức khi chưa chứng minh được tác động
- "Có thể thành vấn đề nếu ghép với vài giả định chưa chứng minh"
- Bất cứ thứ gì đã đòi sẵn quyền quản trị. Kẻ tấn công đã có quyền đó rồi thì finding thêm
  được rất ít

## Hạ xuống, đừng xoá đi

Một nghi vấn hoá ra bị ràng buộc thì hạ `verdict` xuống `de_xuat` và nói rõ ràng buộc là
gì. Chỉ nội bộ, chỉ vai cao gọi được, hay một điều kiện hẹp đều là lý do hạ xuống. Chúng
không phải lý do giấu finding đi.

Ngược lại cũng đúng: thiếu bằng chứng về cách triển khai làm giảm độ chắc chắn của bạn,
không làm mức nghiêm trọng thấp đi. Đừng coi "tôi không xác nhận được operation này gọi
được khi chưa đăng nhập" như thể nó là "operation này chỉ nội bộ".

## Lúc nào mới xét

Xét mức **sau** khi đã dựng xong bằng chứng và đã chạy lượt cãi ngược ở phần đóng nghi vấn,
không bao giờ xét trước. Mức nghiêm trọng là một kết luận, không phải một vị trí xuất phát.
