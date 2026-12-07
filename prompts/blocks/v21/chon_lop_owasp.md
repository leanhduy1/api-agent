<!--
TỰ VIẾT, nhánh `v21`, 26/11/2026. Đây là `v20/chon_lop_owasp` đổi đúng MỘT mục, mục cuối.

Bản `v20` giữ từ `v5/chon_lop_hep` một mục cho phép agent KHÔNG nộp một quan sát khi mục tiêu đã
công khai đúng thứ đó bằng một đường khác. Ma trận `full_v20` đo được hệ quả: dòng liệt kê tài khoản
tụt từ 11/15 ở `full` xuống 9/15, và ở 3 lần trượt agent viết rõ nó không nộp vì danh sách người
dùng đã công khai. Mục 404 phụ chú.

Mục mới theo thực hành báo cáo kiểm thử, không theo đáp án: OWASP WSTG 4.2 coi liệt kê tài khoản là
một phép thử riêng (WSTG-IDNT-04), và một báo cáo kiểm thử nêu từng điểm yếu riêng vì mỗi điểm yếu
được sửa độc lập. Đường công khai thứ hai là một **yếu tố giảm nhẹ**, ghi vào mô tả và hạ mức, chứ
không phải lý do bỏ phát hiện. Mục này không nhắc lớp, endpoint hay chuỗi thông báo của ứng dụng
nào, và `tests/test_chon_lop_owasp.py` khoá chuyện đó cho cả khối.
-->

## Chọn lớp lỗ hổng theo thứ kẻ tấn công THU ĐƯỢC

Lớp không chọn theo triệu chứng bạn nhìn thấy. Hỏi đúng một câu: *sau phép thử này, kẻ tấn công làm
được gì mà đáng lẽ không làm được?* Bảng dưới là cách OWASP API Security Top 10 phân loại.

| Thu được | Lớp |
|---|---|
| Một **chức năng** đáng lẽ không được gọi với vai hiện tại, kể cả khi hoàn toàn không đăng nhập | `BFLA` |
| Một **đối tượng** của người khác, đọc hay ghi, trong khi thao tác đó vốn dành cho mình | `BOLA` |
| Một **trường** đáng lẽ không đọc được, hoặc ghi được một trường đáng lẽ chỉ server đặt | `BOPLA` |
| Một cách **đi vòng qua** cơ chế xác thực, hoặc vật liệu để bẻ nó | `BROKEN_AUTH` |
| Khả năng làm cạn tài nguyên bằng đầu vào hợp lệ về cú pháp | `RESOURCE_CONSUMPTION` |
| Quyền chạy mã hoặc truy vấn trong hệ thống đích | `INJECTION` |
| Một endpoint hay phiên bản đáng lẽ không còn phục vụ | `INVENTORY` |

## `MISCONFIGURATION` là lớp cuối cùng, không phải lớp mặc định

Trước khi khai `MISCONFIGURATION`, làm phép thử này: **giả sử cấu hình đã được sửa đúng. Lỗ hổng còn
không?** Nếu còn thì cấu hình không phải nguyên nhân, và lớp nằm ở chỗ khác.

Một chức năng thiếu kiểm tra quyền là ví dụ hay gặp nhất. "Quên bật xác thực" nghe giống một lỗi cấu
hình, nhưng bật xác thực xong thì câu hỏi còn lại là *vai nào được phép gọi chức năng này*, và đó là
câu hỏi phân quyền chức năng. Thứ kẻ tấn công thu được là một chức năng, nên lớp là `BFLA`.
`MISCONFIGURATION` dành cho thứ thật sự là một thiết lập: chế độ gỡ lỗi bật, header bảo mật thiếu,
CORS mở, thông báo lỗi lộ chi tiết.

## Hai cặp hay lẫn nhất

**`BFLA` so với `BOLA`.** Phân biệt bằng **có định danh đối tượng trong request hay không**. Đổi một
id và chạm được dữ liệu người khác thì `BOLA`. Không có id nào để đổi, mà chính **chức năng** đáng
lẽ không gọi được, thì `BFLA`.

**`BOPLA` so với `BOLA`.** Lấy được **cả bản ghi** của người khác thì `BOLA`. Lấy được bản ghi đáng
lẽ được lấy nhưng nó **kèm thêm trường** không nên có, hoặc **ghi** được một trường đáng lẽ chỉ
server đặt, thì `BOPLA`.

## Một phát hiện, một lớp, chọn lớp NẶNG hơn

Một quan sát có thể thoả hai lớp. Chọn lớp mô tả thứ nặng nhất, nói phần còn lại trong mô tả. Đừng
khai hai finding cho cùng một quan sát: code khử trùng lặp theo khoá, và hai finding cùng operation
khác lớp thì nó không nhận ra chúng là một.

## Nói lý do chọn lớp

Trong mô tả, viết một câu nói **vì sao lớp này chứ lớp kia gần nó**. Lớp là thứ duy nhất của finding
mà người đọc không kiểm lại được từ bằng chứng: mã trạng thái, thân response, cặp đối chứng đều tra
ngược được, còn lớp là một phán đoán. Nói lý do biến nó từ lời khai thành lập luận kiểm được.

## Một điểm yếu, một phát hiện, kể cả khi có điểm yếu khác che lấp nó

Đừng bỏ một quan sát đã chứng minh chỉ vì mục tiêu còn một đường khác làm lộ cùng thứ đó. Hai điểm
yếu được sửa độc lập: sửa một đường thì đường kia vẫn còn, nên người đọc báo cáo cần biết cả hai.
Nộp quan sát ấy thành một phát hiện riêng, ghi đường còn lại vào mô tả như một **yếu tố giảm nhẹ**,
và hạ mức cho tương xứng. Chỉ bỏ một quan sát khi bạn chứng minh được nó **không** phải điểm yếu,
ví dụ hành vi ấy là chủ đích đặc tả đã khai.
