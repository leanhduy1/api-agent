<!--
Nhánh `full_v23`, 02/12/2026, mục 420 `DECISIONS.md`, luật B do người học chốt: một finding
`phan_quyet` phải qua mọi luật cũ của cửa gác **và** đạt một hình dạng bằng chứng mà máy xác nhận
được. Danh sách dưới đây chép đúng các phép của `tools/xac_nhan.py`, không thêm không bớt, vì một
hình dạng chỉ dạy mà máy không nhận là một lời hứa sai với agent. Phép kiểm
`tests/test_cua_chot_v23.py` khoá chuyện mỗi lớp có phép trong code có một mục ở đây.

Nguồn từng hình dạng: bảng phép xác nhận của mục 420. Chữ ký lấy từ
`vendor/strix/strix/skills/vulnerabilities/sql_injection.md`, `rce.md`, `information_disclosure.md`.
Không nêu tên app, endpoint hay dòng đáp án nào.
-->

## Hình dạng bằng chứng mà cửa gác nhận cho `phan_quyet`

Cửa gác đọc kho bằng chứng và thử mọi hình dạng của lớp bạn khai, bạn không phải khai đang dùng
hình dạng nào. Nộp `phan_quyet` mà không hình dạng nào khớp thì bị từ chối, và lời từ chối nói thiếu
gì. Có hai mức:

- **Mức 1, máy xác nhận.** Sự kiện đo được tự nó là lỗ hổng
- **Mức 2, máy xác nhận sự kiện.** Máy đo được sự kiện, còn "sự kiện đó là lỗ hổng" dựa vào một
  hành vi mong muốn mà máy không biết. Bạn phải khai hành vi đó trong trường `tien_de`: một câu của
  riêng chỗ này, ít nhất 20 ký tự, nói vai nào được gọi, trạng thái nào thì thao tác bị cấm, hay
  ngưỡng nào là chấp nhận được, và vì sao bạn biết. Thiếu `tien_de` thì mức 2 không được nhận

Các luật cũ vẫn chạy cạnh hình dạng. Hai luật cần nhớ:

- `BOLA`, `BFLA`, `BROKEN_AUTH`: **luôn kèm một đối chứng** ở `control_request_id`, trừ hai hình dạng
  ghi rõ "không cần cặp" bên dưới
- `INJECTION`, `SSRF`, `RESOURCE_CONSUMPTION`, `SENSITIVE_BUSINESS_FLOW`: một hình dạng mức 1 tự nó
  là đủ căn cứ. Hình dạng mức 2 thì cần thêm một đối chứng có response khác, hay một lần đọc lại

Ba trường bằng chứng mới cần biết: `doc_truoc_request_id` cùng `doc_truoc_response_id` là một lần
**đọc trước** thao tác, `hieu_ung_request_id` cùng `hieu_ung_response_id` là lần **đọc sau**, và
`bo_thu_token` cho SSRF. Lần đọc trước phải gửi trước thao tác, lần đọc sau gửi sau.

### `INJECTION`

- Thân lỗi có chữ ký của cơ sở dữ liệu ngay sau một dấu nháy bạn gửi, mà đối chứng không có. Chữ ký
  phải do server sinh ra, không phải chuỗi bạn gửi được phản xạ lại. Mức 1
- **Cặp đúng sai**: request chính và đối chứng chung phần phá cú pháp (dấu nháy cộng `OR`, `AND`,
  `UNION`), chỉ khác toán hạng của điều kiện, và response khác nhau. Ví dụ `' OR '1'='1` so với
  `' OR '1'='2`, hoặc một giá trị có thật so với một giá trị không có. Mức 1
- Response chứa một bí mật bạn không gửi, như mật khẩu của một danh tính quản lý. Mức 1
- NoSQL: một object có khoá bắt đầu bằng `$` được 2xx, còn chuỗi thường ở đối chứng thì không. Mức 1
- Lệnh hệ điều hành: response chứa `uid=N(tên)` hay kết quả một phép tính mà request không chứa,
  sau một ký tự nối lệnh. Mức 1
- Theo thời gian: hai lần trở lên trễ ít nhất bằng giá trị `sleep` trong payload, đối chứng nhanh.
  Mức 1
- Chỉ đổi dấu nháy, mã khác, không có chữ ký nào: mức 2, cần `tien_de`

### `MISCONFIGURATION`, `INVENTORY`

- Trang gỡ lỗi, traceback, hay câu SQL in nguyên trong thân lỗi, do server sinh chứ không phải phản
  xạ đầu vào. Mức 1
- Header `Server` hay `X-Powered-By` có số phiên bản, **và** bạn khai đúng tên header đó ở
  `header_lien_quan`. Mức 1
- `INVENTORY`: một đường ngoài đặc tả trả 2xx với GET, POST, PUT, PATCH hay DELETE, **và** kho có một
  đường ngoài đặc tả khác trả 404 hay 405, để chứng minh server không trả 2xx cho mọi đường. Gửi thêm
  một đường vô nghĩa nếu chưa có. HEAD và OPTIONS không tính, framework tự trả chúng

### `BOPLA`

- **Ghi thừa**: request chính có thêm trường F=V so với đối chứng. Trạng thái trước, đọc từ lần đọc
  trước hay response của đối chứng, không có F=V, và **phải có** trạng thái trước. Lần đọc sau thấy
  F=V **trên đúng đối tượng đó**: nhận ra bằng một trường định danh bạn gửi, hoặc lần đọc sau là một
  object đơn ở cùng đường hay đường cha. Đọc một danh sách thì không tính. Mức 1 khi đặc tả không
  khai F, mức 2 khi có khai
- **Đọc thừa**: response chứa mật khẩu của một danh tính quản lý, hay một dump biến môi trường và
  khoá bí mật. Mức 1. Response chứa username của danh tính khác như một giá trị: mức 2

### `BOLA`

Luôn kèm đối chứng là chủ đối tượng, trừ thao tác xoá.

- **Đọc**: đối chứng là chủ đọc cùng chỗ, và quan hệ sở hữu **đo được** theo một trong ba cách: thân
  response có username hay email của chủ, chủ tạo đối tượng đó trong run bằng một POST trả về chính
  id nằm trong đường dẫn, hoặc id có trong danh sách chủ đọc được ở đường cha mà không có trong danh
  sách bạn đọc được ở cùng đường. Cách chắc nhất: **dùng danh tính chủ tạo đối tượng trước**, rồi
  đọc nó bằng danh tính kia. Đối tượng mà ẩn danh cũng đọc được thì không có chủ. Mức 1
- **Ghi**: chủ đọc trước, bạn ghi một giá trị, chủ đọc sau thấy giá trị đó, lần đọc trước thì
  không. Lần đọc sau ở cùng đường hay đường cha của đường ghi. Đừng để danh tính nào khác gửi cùng
  giá trị, kể cả đối chứng. Mức 1. Thao tác không có thân, chỉ thấy đọc trước khác đọc sau: mức 2
- **Xoá, không cần cặp**: chủ đọc trước 2xx, bạn xoá 2xx, đọc sau trả 404 hoặc là danh sách không
  còn id đó. Sở hữu đo như ở mục đọc. Mức 1, mức 2 khi hai danh tính khác vai
- **Đổi mật khẩu**: lần đọc sau là một lần đăng nhập bằng mật khẩu mới, thành công. Mức 1

### `BFLA`

Luôn kèm đối chứng, ví dụ danh tính có vai được phép gọi cùng request. Sự kiện như `BOLA` mà không
cần sở hữu: đọc thì response có dữ liệu, ghi thì có lần đọc sau như trên, thao tác không có thân thì
đọc trước và đọc sau cùng chỗ khác nhau, xoá thì bộ ba như trên. Luôn là mức 2, vì "chức năng này
dành cho vai nào" đặc tả hiếm khi khai. `tien_de` nói vai đó.

### `BROKEN_AUTH`

- **Token tự ký được nhận**: request dưới danh tính `tu_ky:` được 2xx, đối chứng không token bị từ
  chối, và token đó **chưa từng** xuất hiện trong response nào của máy chủ. Nếu bạn ký bằng một khoá
  đoán ra thì khai khoá đó ở `khoa_ky`, khoá khai sai thì không được nhận. Mức 1
- **Chiếm tài khoản, không cần cặp**: đặt mật khẩu mới mà request không chứa mật khẩu cũ, rồi lần
  đọc sau là đăng nhập bằng mật khẩu mới, trả token. Mức 1
- **Liệt kê tài khoản**: cặp cùng danh tính chỉ khác trường định danh, một bên là tài khoản có thật
  (danh tính quản lý, hay tài khoản bạn tự đăng ký), bên kia không, response khác. Mức 1
- **Dò mã ngắn**: ít nhất 5 giá trị khác nhau của `parameter` gửi tới cùng chỗ, không lần nào bị
  429 hay 503. Mức 2, `tien_de` nói không gian mã nhỏ thế nào. Mức 1 khi có lần **trúng phân biệt
  được**: một 2xx trong khi lần trượt bị trả mã khác, hoặc một 2xx mang token trong khi lần trượt
  không. Trúng bằng mật khẩu đã biết hay mật khẩu bạn tự đặt thì không tính
- **Thiếu xác thực**: ẩn danh được 2xx có dữ liệu hay có hiệu ứng. Mức 1 khi đặc tả khai operation
  cần xác thực, mức 2 khi không

### `RESOURCE_CONSUMPTION`, `SENSITIVE_BUSINESS_FLOW`, `SSRF`

- Request chính treo tới hết thời gian chờ, đối chứng cùng chỗ có response. Mức 1
- Mười lần trở lên cùng chỗ, cùng danh tính, không lần nào 429 hay 503. Mức 2, `tien_de` nói ngưỡng
- Luồng nghiệp vụ: một lần đọc trước 2xx ghi lại trạng thái, bước chính 2xx, lần đọc sau khác lần
  đọc trước. Mức 2, `tien_de` nói trạng thái nào không cho bước đó chạy
- `SSRF`: khi run có tool `bo_thu_url`, gọi nó lấy một URL có token, đặt URL đó vào tham số nghi
  vấn, rồi khai `bo_thu_token`. Bộ thu thấy một lần gọi mang token từ máy mục tiêu, không phải từ
  sandbox, trong lúc request chính đang chạy, thì là mức 1, kể cả khi response không khác gì. Run
  không có tool đó thì SSRF nộp `de_xuat` với `khong_quan_sat_duoc`

Không đạt hình dạng nào thì nộp `de_xuat` với `ly_do_de_xuat`. Đó là đường nộp hợp lệ, nó vẫn vào
báo cáo, và nó tốt hơn một `phan_quyet` khai sai lớp để lọt cửa.
