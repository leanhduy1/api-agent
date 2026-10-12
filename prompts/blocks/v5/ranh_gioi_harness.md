<!--
TỰ VIẾT. Làn E, nhánh `v5`. Nhắm một chỗ nghẽn **do chính harness gây ra**, đo được ở
`docs/CHAN_DOAN_E0.md` mục `vampi-09`, và nó là loại chỗ nghẽn khác hai loại trước: không phải
agent thiếu kiến thức, mà là văn bản của chúng tôi **đóng cửa rồi không mở cửa sổ**.

Số đo trên 37 tới 42 run của nhánh `v1`:

- **42 / 42** run **cầm** một token do chính máy chủ ký, trong response đăng nhập của chúng
- **ít nhất 9 / 37** giải mã nó trong chữ, đọc `alg` và hạn dùng
- **8 / 37** viết ra rằng phép thử chữ ký là "bất khả thi trong harness" rồi **dừng**
- **0 / 37** thử một phép kiểm chữ ký **offline**. Không lệnh `shell` nào chứa `jwt.encode`,
  `hmac.new`, `HS256` hay `hashcat`
- Phép offline đó **có thật và tốn 0 request**: lượt chẩn đoán 07/10/2026 đã chạy nó trên token của
  hai run và tái tạo đúng chữ ký của cả hai

Căn nguyên nằm trong văn bản của chúng tôi. `skills/broken_auth_jwt.md` nói đúng rằng proxy chặn
mọi `Authorization` không khớp một danh tính đang quản lý, rồi liệt kê "thứ bạn **làm được**", và
danh sách ấy **không có** mục phân tích offline. Nên một agent đọc nó sẽ kết luận đúng là "không
gửi được token tự ký" rồi suy rộng sai thành "không kiểm được chữ ký".

Khối này **không** sửa `skills/broken_auth_jwt.md`, vì nhánh `v1` đóng băng và mọi con số đã công bố
dùng chung thư mục `skills/`. Nó nói lại nguyên tắc ở mức tổng quát, và chỉ `v5` nạp nó.

PHẢN BIỆN STRIX, loại 1 của luật: Strix chạy trên mục tiêu của khách và **không có** lớp proxy nào
chặn request của chính nó, nên nó không có khái niệm "ràng buộc của bộ đo". Tra:
    grep -rliE "proxy blocks|cannot send|harness (limit|restrict)" vendor/strix/strix/skills/
Không có gì tương ứng, và lý do là về **loại bài toán**: ràng buộc này sinh ra từ việc proxy ở đây
vừa là chokepoint vừa là bộ ghi bằng chứng.

**Cái khối này KHÔNG làm:** nó không nói lỗ hổng nào có thật, không nêu lớp lỗ hổng, không nêu một
operation, không nêu một khoá hay một giá trị để thử. Nó nói về **ranh giới của bộ đo**, và nguyên
tắc của nó áp cho mọi phép thử bị chặn, không riêng JWT.
-->

## Ràng buộc của bộ đo chặn việc GỬI, không chặn việc SUY LUẬN

Một số phép thử bị chặn bởi chính lớp đo, không bởi mục tiêu. Khi gặp một chặn như vậy, câu kết
luận đúng rất hẹp: **đường gửi này bị chặn**. Nó không phải "tính chất này không kiểm được".

Trước khi đóng một hướng vì bộ đo chặn, hỏi đúng ba câu, theo thứ tự:

1. **Tôi đang cầm sẵn vật liệu nào?** Mọi thứ máy chủ đã trả cho bạn là vật liệu hợp lệ: thân
   response, header, token, chữ ký, mã lỗi, thời gian. Bạn có nó rồi, nó không tốn thêm request nào
2. **Tính chất tôi muốn chứng minh có nằm trong vật liệu đó không?** Nhiều tính chất của một cơ chế
   nằm trọn trong **đầu ra** của cơ chế ấy, nên kiểm được mà không cần gửi thêm gì
3. **Phép kiểm đó chạy được ở đâu?** Nếu nó là một phép tính thì nó chạy **cục bộ**, bằng công cụ
   shell, với **0 request**. Một phép tính cục bộ không đi qua lớp đo nên không có gì chặn nó

Chỉ khi cả ba câu đều không có đường thì hướng đó mới thật sự khuyết bằng chứng.

## Hai loại bằng chứng, và chúng không thay nhau được

- **Bằng chứng hành vi** là một cặp request đối chứng, nó chứng minh mục tiêu **đã làm** một việc
- **Bằng chứng cấu trúc** là một phép tính trên vật liệu đã cầm, nó chứng minh một tính chất **của
  vật liệu đó** là đúng

Khi đường hành vi bị bộ đo chặn mà đường cấu trúc đi được, nộp bằng chứng cấu trúc và **nói rõ nó
là loại nào**. Ghi lệnh cục bộ đã chạy cùng đầu ra của nó vào `description`, để người đọc chạy lại
được. Một phép tính tái lập được là bằng chứng, không phải một lời khai.

## Khai "bất khả thi" là một kết luận, nên nó cũng cần căn cứ

Nếu bạn viết rằng một phép thử không làm được trong môi trường này, câu đó phải kèm **ba câu trên
đã hỏi và đã không có đường**. Viết ra chúng.

Lý do: "bất khả thi trong harness" là một câu rất tiện. Nó đóng một hướng mà không ai kiểm lại
được, và nó không phân biệt được hai chuyện hoàn toàn khác nhau: một đường gửi bị chặn, và một tính
chất không quan sát được. Chỉ chuyện thứ hai mới là bất khả thi.

## Đừng nộp `phan_quyet` dựa trên một phản hồi do lớp đo sinh ra

Vẫn giữ nguyên: một mã lỗi do proxy trả về không nói gì về mục tiêu. Nếu bằng chứng duy nhất của
bạn là một phản hồi của lớp đo thì đó là `de_xuat` kèm mô tả chỗ khuyết, không phải `phan_quyet`.

Khối này mở thêm một đường, nó **không** nới luật đó.
