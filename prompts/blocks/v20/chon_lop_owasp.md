<!--
TỰ VIẾT, nhánh `v20`, 25/11/2026. Đây là `v5/chon_lop_hep` CẮT THÊM hai câu, theo một lượt phản biện
context sạch cùng ngày.

Lượt phản biện chỉ ra rằng `v5/chon_lop_hep` có một ví dụ và một câu khớp gần nguyên văn một dòng
đáp án của tập phát triển: ví dụ "một thao tác phá huỷ gọi được khi chưa đăng nhập", và câu "một
thao tác tác động lên toàn bộ dữ liệu gần như luôn là BFLA". Cả hai được viết SAU khi thấy lỗi gán
nhãn trên chính ứng dụng ấy, nên chúng là học thuộc chứ phương pháp. Khối này bỏ cả hai.

Phần giữ lại chỉ là phân loại của OWASP API Security Top 10 2023, nói bằng câu hỏi "kẻ tấn công thu
được gì". Nguồn: định nghĩa API1 (BOLA), API3 (BOPLA), API5 (BFLA), API2 (Broken Authentication),
API4 (Unrestricted Resource Consumption), API8 (Security Misconfiguration), API9 (Improper Inventory
Management), https://owasp.org/API-Security/editions/2023/en/0x11-t10/. Định nghĩa API5 của OWASP
nói rõ BFLA gồm cả trường hợp người dùng **khuyết danh** gọi được chức năng đáng lẽ đòi quyền, nên
luật "gọi được khi chưa đăng nhập vẫn là BFLA nếu thứ thu được là một chức năng" là định nghĩa của
OWASP, không phải suy từ đáp án.

Phép kiểm `tests/test_chon_lop_owasp.py` khoá khối này không nhắc tên ứng dụng, endpoint, tên trường
hay chuỗi thông báo của bất kỳ ứng dụng thử nghiệm nào.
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

## Và một chỗ KHÔNG áp luật này

Nếu bạn kết luận rằng một quan sát **không đáng nộp** vì mục tiêu đã công khai đúng thứ đó bằng một
đường khác, thì kết luận ấy là một phán đoán bảo mật, và nó đứng trên luật chọn lớp. Ghi nó vào chữ
kèm đường công khai mà bạn đã thấy, rồi đi tiếp. Đừng nộp một finding chỉ để đủ lớp.
