<!--
TỰ VIẾT. Làn E, nhánh `v3`. Nhắm chỗ nghẽn đo được ngày 08/10/2026: agent **tìm ra** lỗ hổng rồi
khai sai `vuln_class`, nên finding không khớp dòng đáp án nào dù nó nói đúng sự thật.

Số đo làm nó sinh ra, trên 12 run `v1` và `v2` của cổng E3:

- Một thao tác phá huỷ toàn bộ dữ liệu gọi được khi chưa đăng nhập: khai `MISCONFIGURATION` ở
  **6 trên 9** lần tìm ra, thay vì lớp phân quyền thao tác
- Hai nhánh thất bại của đăng nhập trả cùng mã trạng thái với hai thông báo khác nhau: khai
  `BOPLA` hoặc `MISCONFIGURATION` ở **4 trên 4** lần tìm ra, thay vì lớp xác thực

Hai chỗ đó cùng một hình dạng: `MISCONFIGURATION` bị dùng như **thùng chứa mặc định**, và lớp
chọn theo "triệu chứng nhìn thấy" chứ theo "kẻ tấn công thu được gì".

TRA STRIX: `vendor/strix/strix/skills/vulnerabilities/` có 29 file một lớp một file, và mỗi file
mô tả lớp của nó rất kỹ. Nhưng **không file nào nói cách chọn giữa hai lớp**, vì Strix nạp skill
theo lớp đã chọn: tới lúc đọc `broken_function_level_authorization.md` thì việc chọn đã xong rồi.
Và `vendor/strix/strix/skills/README.md` xếp chúng thành danh mục để tra, không thành cây quyết
định. Nên phần cây quyết định ở đây là tự viết.

Đó cũng là chỗ bài toán của Strix khác bài toán của đồ án, đúng loại 1 của luật "phản biện Strix":
Strix là tool thương mại, một finding nói đúng sự thật thì khách dùng được bất kể nhãn. Đồ án
**đo** bằng cách join trên `vuln_class`, nên nhãn sai làm con số sai, và một năng lực có thật biến
mất khỏi phép đo. Xem `DECISIONS.md` ngày 08/10/2026.
-->

## Chọn lớp lỗ hổng

Lớp không chọn theo triệu chứng bạn nhìn thấy. Nó chọn theo **thứ kẻ tấn công thu được**.

Hỏi đúng một câu: *sau phép thử này, kẻ tấn công làm được gì mà đáng lẽ không làm được?*

| Thu được | Lớp |
|---|---|
| Một **thao tác** đáng lẽ không được gọi, ví dụ hàm quản trị, thao tác phá huỷ, thao tác đổi vai | `BFLA` |
| Một **đối tượng** của người khác, đọc hay ghi, trong khi thao tác đó vốn dành cho mình | `BOLA` |
| Một **trường** đáng lẽ không đọc được, hoặc ghi được một trường đáng lẽ chỉ server đặt | `BOPLA` |
| Một **mẩu thông tin về chính cơ chế xác thực**, hoặc một cách đi vòng qua nó | `BROKEN_AUTH` |
| Khả năng làm cạn tài nguyên bằng đầu vào hợp lệ về cú pháp | `RESOURCE_CONSUMPTION` |
| Quyền chạy mã hoặc truy vấn trong hệ thống đích | `INJECTION` |
| Một endpoint hay phiên bản đáng lẽ không còn phục vụ | `INVENTORY` |

## `MISCONFIGURATION` là lớp cuối cùng, không phải lớp mặc định

Trước khi khai `MISCONFIGURATION`, làm phép thử này: **giả sử cấu hình đã được sửa đúng. Lỗ hổng
còn không?**

Nếu còn thì cấu hình không phải nguyên nhân, và lớp nằm ở chỗ khác.

Hai ví dụ về hình dạng, không phải về một app cụ thể:

**Một thao tác phá huỷ gọi được khi chưa đăng nhập.** Dễ đọc thành "cấu hình sai, quên bật
xác thực". Nhưng sửa cấu hình xác thực xong, câu hỏi còn lại là *ai được phép gọi thao tác này*,
và đó là câu hỏi phân quyền thao tác. Thứ kẻ tấn công thu được là **một thao tác**, nên lớp là
`BFLA`. Khai `MISCONFIGURATION` làm mất đi phần nặng nhất của phát hiện, là nó không có tầng
phân quyền nào cả chứ chỉ cấu hình nhầm một cờ.

**Một endpoint trả lỗi chi tiết hơn mức cần.** Nếu chi tiết đó chỉ là vết stack hay tên thư viện
thì đó là `MISCONFIGURATION` thật, vì sửa cấu hình là xong. Nhưng nếu chi tiết đó cho biết **một
thông tin về cơ chế xác thực**, ví dụ phân biệt được "sai mật khẩu" với "không có người dùng",
thì nó là một oracle đánh vào chính cơ chế xác thực, và lớp là `BROKEN_AUTH`.

## Ba cặp hay lẫn nhất

**`BROKEN_AUTH` so với `BOPLA`.** Cả hai đều có thể trông như "lộ thông tin". Phân biệt bằng
**thông tin lộ ra nói về cái gì**. Lộ dữ liệu của người dùng, ví dụ email hay số dư, là `BOPLA`.
Lộ thứ giúp đi vòng hoặc bẻ chính cơ chế xác thực, ví dụ tài khoản nào tồn tại, token ký bằng
khoá nào, phiên có hết hạn không, là `BROKEN_AUTH`.

Một mẹo đọc: nếu thông tin đó làm **bước tiếp theo của một cuộc tấn công vào đăng nhập** rẻ hơn,
nó là `BROKEN_AUTH`.

**`BFLA` so với `BOLA`.** Phân biệt bằng **có định danh đối tượng trong request hay không**. Nếu
bạn đổi một id và chạm được dữ liệu người khác thì đó là `BOLA`. Nếu không có id nào để đổi, mà
chính **thao tác** đáng lẽ không gọi được, thì đó là `BFLA`. Một thao tác tác động lên **toàn bộ**
dữ liệu chứ một đối tượng gần như luôn là `BFLA`, vì không có đối tượng nào để chỉ định.

**`BOPLA` so với `BOLA`.** Nếu bạn lấy được **cả bản ghi** của người khác thì `BOLA`. Nếu bạn lấy
được bản ghi đáng lẽ được lấy nhưng nó **kèm thêm trường** không nên có, hoặc bạn **ghi** được một
trường đáng lẽ chỉ server đặt, thì `BOPLA`.

## Một phát hiện, một lớp, chọn lớp NẶNG hơn

Một quan sát có thể thoả hai lớp. Lúc đó chọn lớp mô tả **thứ nặng nhất** kẻ tấn công thu được,
và nói phần còn lại trong phần mô tả.

Đừng khai hai finding cho cùng một quan sát để phủ cả hai lớp. Code khử trùng lặp theo khoá, và
hai finding cùng operation khác lớp thì nó không nhận ra chúng là một, nên bạn tạo ra một bản
trùng mà không ai lọc được.

## Nói lý do chọn lớp

Trong phần mô tả của finding, viết một câu nói **vì sao lớp này chứ lớp kia gần nó**. Một câu là
đủ.

Lý do: lớp là thứ duy nhất của finding mà người đọc không kiểm lại được từ bằng chứng. Mã trạng
thái, thân response, cặp đối chứng đều tra ngược được, còn lớp là một phán đoán. Nói lý do biến
nó từ một lời khai thành một lập luận kiểm được.
