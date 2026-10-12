<!--
TỰ VIẾT. Làn E, nhánh `v5`. Đây là `v3/chon_lop` **đã cắt**, và chỗ cắt là điều đáng ghi nhất.

Bản `v3/chon_lop` bị rút ở cổng E3. Lý do tôi ghi lúc đó, *"nó đưa `vuln_class` của dòng đáp án"*,
là **lý do sai**. Tra `vendor/strix/strix/skills/vulnerabilities/idor.md` ngày 11/10/2026 cho thấy
Strix trình bày phương pháp cho một nhóm lỗ hổng ở mức cụ thể **hơn hẳn**: nó nêu tên tham số
(`ownerId`, `tenantId`, `as_user=`, `include_deleted=1`), nêu payload (`{"id":123}` so
`{"id":"123"}`, `id=1&id=2`, khoá JSON trùng), nêu giá trị biên (null, 0, -1, MAX_INT), nêu loại
endpoint đáng nhắm (export, hoá đơn, công cụ quản trị), và nêu cả tên tool (`arjun`). Tra bằng:

    sed -n '1,70p' vendor/strix/strix/skills/vulnerabilities/idor.md

Theo chuẩn đó thì một quy tắc phân loại kèm ví dụ kinh điển là **phương pháp**, không phải nhồi đáp
án. Nhồi đáp án là "ở endpoint này, thử giá trị này".

**Lý do ĐÚNG để cắt** nằm trong plan của chính làn E, `docs/PLAN_CAI_THIEN.md` mục E2 hướng 1, viết
về dòng liệt kê tài khoản: *"**Không** dặn lớp, **không** dặn phải nộp: phán đoán 'không nộp vì danh
sách user đã công khai' của agent là **đúng** trên VAmPI, và chỉnh nó là chỉnh theo bộ chấm."*

Đo được, `docs/CHAN_DOAN_E0.md`: 9 trên 37 run **nhận ra** oracle liệt kê, và 7 trong số đó **cố ý
không nộp**, kèm lý do chúng tự viết, ví dụ *"`GET /users/v1` already publishes every username
anonymously"*. Phán đoán đó đúng về bảo mật. Một khối ép chúng nộp làm con số lên mà năng lực không
lên, tức nó tối ưu cho thước chứ cho mục tiêu.

Nên khối này giữ cây quyết định và giữ ví dụ về **nhãn sai cho một lỗ hổng thật**, và **bỏ** ví dụ
về liệt kê tài khoản. Phần bỏ là phần duy nhất chạm một dòng mà agent đúng khi im lặng.

Số đo đỡ cho phần giữ lại, trên 12 run `v1` và `v2` của cổng E3: một thao tác phá huỷ **toàn bộ** dữ
liệu, gọi được khi chưa đăng nhập, bị khai `MISCONFIGURATION` ở **6 trên 9** lần tìm ra. Đó là một
lỗ hổng agent **đã tìm thấy** và nộp, chỉ dán sai nhãn, nên sửa nhãn không tạo ra finding nào mới.
-->

## Chọn lớp lỗ hổng theo thứ kẻ tấn công THU ĐƯỢC

Lớp không chọn theo triệu chứng bạn nhìn thấy. Hỏi đúng một câu: *sau phép thử này, kẻ tấn công làm
được gì mà đáng lẽ không làm được?*

| Thu được | Lớp |
|---|---|
| Một **thao tác** đáng lẽ không được gọi: hàm quản trị, thao tác phá huỷ, thao tác đổi vai | `BFLA` |
| Một **đối tượng** của người khác, đọc hay ghi, trong khi thao tác đó vốn dành cho mình | `BOLA` |
| Một **trường** đáng lẽ không đọc được, hoặc ghi được một trường đáng lẽ chỉ server đặt | `BOPLA` |
| Một cách **đi vòng qua** cơ chế xác thực, hoặc vật liệu để bẻ nó | `BROKEN_AUTH` |
| Khả năng làm cạn tài nguyên bằng đầu vào hợp lệ về cú pháp | `RESOURCE_CONSUMPTION` |
| Quyền chạy mã hoặc truy vấn trong hệ thống đích | `INJECTION` |
| Một endpoint hay phiên bản đáng lẽ không còn phục vụ | `INVENTORY` |

## `MISCONFIGURATION` là lớp cuối cùng, không phải lớp mặc định

Trước khi khai `MISCONFIGURATION`, làm phép thử này: **giả sử cấu hình đã được sửa đúng. Lỗ hổng còn
không?** Nếu còn thì cấu hình không phải nguyên nhân, và lớp nằm ở chỗ khác.

**Ví dụ về hình dạng:** một thao tác phá huỷ gọi được khi chưa đăng nhập. Dễ đọc thành "cấu hình
sai, quên bật xác thực". Nhưng sửa xong cấu hình xác thực, câu hỏi còn lại là *ai được phép gọi thao
tác này*, và đó là câu hỏi phân quyền thao tác. Thứ kẻ tấn công thu được là **một thao tác**, nên lớp
là `BFLA`. Khai `MISCONFIGURATION` làm mất phần nặng nhất của phát hiện, là nó **không có tầng phân
quyền nào** chứ chỉ cấu hình nhầm một cờ.

## Hai cặp hay lẫn nhất

**`BFLA` so với `BOLA`.** Phân biệt bằng **có định danh đối tượng trong request hay không**. Đổi một
id và chạm được dữ liệu người khác thì `BOLA`. Không có id nào để đổi, mà chính **thao tác** đáng lẽ
không gọi được, thì `BFLA`. Một thao tác tác động lên **toàn bộ** dữ liệu gần như luôn là `BFLA`, vì
không có đối tượng nào để chỉ định.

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
