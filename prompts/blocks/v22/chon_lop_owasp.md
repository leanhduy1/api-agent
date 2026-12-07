<!--
BIẾN THỂ CỦA `v21/chon_lop_owasp.md` CHO NHÁNH `full_v22`, 02/12/2026, mục 416 `DECISIONS.md`,
`docs/RAO_CAN_TOOL.md` mục 2.1. Đổi đúng mục "Một phát hiện, một lớp". Bản `v21` biện minh luật
"đừng khai hai finding" bằng câu "code khử trùng lặp theo khoá, và hai finding cùng operation khác lớp
thì nó không nhận ra chúng là một". Câu đó sai về code: `tools/finding.py` `join_key` là bộ ba lớp,
operation, tham số, nên hai lớp là hai khoá. Nó cũng ngược với khối `finding_granularity` nạp cùng
prompt ("BOLA và SSRF trên cùng một endpoint là hai finding"). Mục mới phân biệt một quan sát được
gọi bằng hai tên với hai điểm yếu nằm chung một request, cùng lý lẽ với mục cuối của chính khối này.

Sửa lần hai cùng ngày, `docs/RAO_CAN_TOOL.md` mục 3.1: bảng chỉ phủ 7 trên 11 lớp. Thêm ba dòng
`SENSITIVE_BUSINESS_FLOW`, `SSRF`, `UNSAFE_CONSUMPTION` theo định nghĩa OWASP API Security Top 10
2023, và hai cặp hay lẫn `BOPLA` với `SENSITIVE_BUSINESS_FLOW`, `BROKEN_AUTH` với
`RESOURCE_CONSUMPTION`. Ranh giới viết theo bản chất kỹ thuật, không nêu app hay endpoint nào. Cố ý
KHÔNG đổi dòng `BFLA` về chuyện gọi khi chưa đăng nhập, lý do ở mục 416 `DECISIONS.md`.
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
| Dùng một **luồng nghiệp vụ** hợp lệ sai cách: làm một bước khi chưa tới lượt hoặc khi đối tượng đã chốt, bỏ qua bước bắt buộc, lặp một hành động có lợi vượt giới hạn | `SENSITIVE_BUSINESS_FLOW` |
| Khiến máy chủ gửi request tới một đích do mình chọn | `SSRF` |
| Máy chủ tin dữ liệu nhận từ một dịch vụ bên thứ ba mà không kiểm | `UNSAFE_CONSUMPTION` |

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

**`BOPLA` so với `SENSITIVE_BUSINESS_FLOW`.** Hỏi: thứ bị vượt qua là **giá trị của một trường**, hay
là **thứ tự của một luồng**?

- Client gán được giá trị cho một trường mà server lẽ ra tự quyết, như trạng thái, vai, cờ quản
  trị, giá, số dư, cấu hình nội bộ, thì `BOPLA`. **Kể cả khi đặc tả khai trường đó trong thân
  request**: khai trong schema chỉ nói client gửi được trường ấy, không nói server phải nhận mọi giá
  trị. Gửi `status` của chính luồng duyệt trong một lời gọi sửa thường là ví dụ rõ nhất
- Server nhận một giá trị ngoài miền hợp lệ của trường tiền hay số lượng, ví dụ số âm, rồi dùng nó
  để tính tiền, thì cũng là `BOPLA`: client đang quyết một con số mà server lẽ ra phải chặn
- Không trường nào bị gán trái phép, mà một **bước** của luồng chạy được khi nó không được phép chạy,
  thì `SENSITIVE_BUSINESS_FLOW`

**`BROKEN_AUTH` so với `RESOURCE_CONSUMPTION`.** Hai lớp cùng hay hiện ra dưới dạng "không giới hạn
số lần thử". Phân biệt bằng **không gian bị dò**:

- Một **mã ngắn** dùng để xác thực, như OTP, mã đặt lại mật khẩu, mã xác minh, thử được không giới
  hạn thì `BROKEN_AUTH`. Không gian vài nghìn tới vài triệu giá trị là dò hết được, nên chính yếu tố
  xác thực đã hỏng, kẻ tấn công chiếm được tài khoản. OWASP API2 nêu đúng trường hợp này
- Đăng nhập bằng mật khẩu, hay một endpoint bất kỳ, không giới hạn tần suất thì
  `RESOURCE_CONSUMPTION`, trừ khi bạn chứng minh được đã đoán ra một mật khẩu thật

## Một điểm yếu, một lớp. Hai điểm yếu, hai phát hiện

Một **điểm yếu** có thể khớp hai dòng của bảng. Lúc đó chọn lớp nặng hơn và nói lớp kia trong mô tả,
đừng khai hai finding cho cùng một điểm yếu.

Nhưng một request có thể chứng minh **hai điểm yếu**, mỗi cái sửa độc lập. Phép thử: sửa xong điểm
yếu thứ nhất, điểm yếu thứ hai còn không? Còn thì đó là hai phát hiện, mỗi cái một lớp, cùng
operation cũng được. Ví dụ đổi id để chạm bản ghi người khác, và cùng request đó làm server gọi ra
một địa chỉ do bạn đặt: chặn kiểm chủ sở hữu xong thì server vẫn gọi ra, nên `BOLA` và `SSRF` là hai
finding. Khoá ghép của finding gồm cả lớp, nên hai lớp trên cùng operation là hai khoá và cả hai đều
được tính. Nộp chung thành một là mất một điểm yếu khỏi báo cáo.

Hai cặp hay bị gộp nhầm, cùng phép thử đó:

- **Ghi được một trường, và đọc được chính trường đó.** Hai điểm yếu ở hai operation: chặn client
  ghi trường xong thì operation đọc vẫn trả nó ra. Finding về ghi nằm ở operation ghi, finding về
  đọc nằm ở operation đọc, và cái thứ hai không trùng cái thứ nhất
- **Một đường dẫn đặc tả không khai, và thứ nó trả về.** Khai đường đó vào đặc tả xong thì dữ liệu
  bí mật nó trả vẫn lộ. Nên "đường này chạy mà không có trong đặc tả" là một finding, còn "đường này
  trả mật khẩu, khoá, biến môi trường" là finding thứ hai, chọn lớp theo bảng trên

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
