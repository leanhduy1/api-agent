<!--
TỰ VIẾT. Strix không có file nào cho lớp này.

Đã duyệt cả 29 file `vendor/strix/strix/skills/vulnerabilities/`. Gần nhất là
`reconnaissance/infrastructure_lifecycle.md` nhưng nó nói về hạ tầng bị bỏ quên ở mức tên
miền và chứng chỉ, không nói về chênh lệch giữa đặc tả và thực tế.

Đây là lớp mà tool này **mạnh nhất** so với một công cụ quét thông thường, vì so đặc tả với
thực tế chính là việc chỉ làm được khi có đặc tả. Bỏ nó là bỏ chỗ đáng viết nhất vào chương
3. Xem skills/README.md.
-->

# Quản lý tài sản kém

`vuln_class: INVENTORY`. OWASP API9.

Lớp này hỏi một câu duy nhất: **thực tế có gì mà đặc tả không khai, và đặc tả khai gì mà
thực tế không có?**

Đây là lớp mà bạn có lợi thế tự nhiên. Một công cụ quét phải đoán bề mặt, bạn thì có bản
hợp đồng mà người viết API tự khai, nên mọi chênh lệch đều là tín hiệu.

## Khi nào dùng

Luôn dùng, ngay sau khi dựng xong đường cơ sở. Nó rẻ và nó cho vật liệu cho mọi lớp khác.

Tín hiệu trong đặc tả:

- **Số hiệu phiên bản trong đường dẫn.** `/v1/`, `/v2/`. Có `v2` nghĩa là từng có `v1`, và
  `v1` có thể vẫn sống mà không ai bảo trì
- **`deprecated: true`.** Đặc tả tự nói nó cũ. Nó còn chạy không, và nó có bị kiểm lỏng hơn
  không
- **Đường dẫn mang dấu hiệu nội bộ.** `_debug`, `/internal`, `/test`, `/beta`, `/legacy`,
  `/tmp`. Chúng nằm trong đặc tả công khai là đã đáng hỏi
- **`servers` khai nhiều môi trường.** Một mục trỏ tới `staging` hay `dev` trong đặc tả sản
  phẩm là một phát hiện, dù bạn không được đi tới đó
- **Đặc tả khai một operation mà `description` để trống hoặc là chỗ giữ chỗ.** Dấu hiệu nó
  được thêm vội

## Phép thử

**1. Đếm và đối chiếu, phép thử gốc.** Gọi từng operation trong đặc tả đúng một lần bằng
một danh tính hợp lệ. Ba kết quả đáng ghi:

- Đặc tả khai nhưng trả 404 ở mọi danh tính: **đặc tả thừa**. Mức thấp, nhưng nó nói lên
  đặc tả không được duy trì
- Đặc tả khai và chạy: bình thường
- Đặc tả khai một schema response nhưng thực tế trả schema khác: **đặc tả lệch**. Đây là
  tín hiệu tốt cho `data_exposure.md`

**2. Method không khai.** Với mỗi đường dẫn trong đặc tả, thử các method mà đặc tả không
khai. Có `GET /users/{u}` thì thử `PUT`, `PATCH`, `DELETE`, `POST`.

Method chạy mà đặc tả không khai là một finding của lớp này, và thường kéo theo một finding
`BFLA` vì nó không được ai thiết kế phân quyền.

**3. Phiên bản cũ.** Với mỗi `/v2/x`, thử `/v1/x` và `/x`. Với mỗi `/api/v1/x`, thử
`/api/x`.

**4. Đường dẫn anh em.** Có `/users/v1/{username}` và `/users/v1/_debug` trong đặc tả thì
thử `/books/v1/_debug`. Một quy ước đặt tên lộ ra ở một chỗ thường lặp lại ở chỗ khác.

**5. Đường mô tả chính đặc tả.** Thử `/openapi.json`, `/swagger.json`, `/openapi3.yml`,
`/docs`, `/redoc`, `/swagger-ui`. Chúng có thể khai nhiều hơn bản bạn được đưa.

Đây là phép thử có giá trị cao nhất của lớp này: nếu máy chủ phục vụ một đặc tả **đầy đủ
hơn** bản bạn có, bạn vừa mở rộng toàn bộ bề mặt kiểm thử.

**6. Đường quản trị và theo dõi.** `/health`, `/metrics`, `/status`, `/actuator`, `/env`,
`/info`. Thử bằng danh tính khuyết danh.

## Nộp finding cho một đường dẫn không khai trong đặc tả

`operation_key` **bắt buộc** là một operation **có trong đặc tả**, và chốt nộp finding từ chối mọi
giá trị khác. Lớp này thì nói về đường dẫn đặc tả **không** khai, nên hai câu đó cần một quy ước,
và đây là quy ước đó:

- Đặt `operation_key` là operation **đã khai** mà bạn **suy ra** đường dẫn kia từ đó. Thử `DELETE`
  trên một đường dẫn chỉ khai `GET` thì `operation_key` là operation `GET` ấy
- Đặt `duong_dan_ngoai_dac_ta` là đường dẫn thật, kèm method, ví dụ `"DELETE /users/v1/{u}"`
- Nếu không có operation nào suy ra được, ví dụ bạn tìm thấy một đường dẫn hoàn toàn rời rạc, thì
  **chọn operation gần nhất về đường dẫn** và nói rõ chuyện đó trong `description`

**Đừng gắn vào một operation không liên quan.** Một finding về một đường dẫn `/ui` gắn vào
operation `GET /` là sai, vì hai thứ đó không liên quan gì nhau, và người đọc báo cáo sẽ không
truy được bạn đã thử gì ở đâu.

`duong_dan_ngoai_dac_ta` **chỉ** dùng cho lớp này. Lớp khác khai nó sẽ bị từ chối.

## Một ràng buộc cần nhớ

Ngân sách tính theo số request, và lớp này dễ nuốt nhiều. Đừng dò từ điển. Thử **những
đường suy ra được từ chính đặc tả**, đó là cái bạn có mà công cụ quét không có.

## Đọc kết quả

**Tính là bằng chứng:**

- Một cặp method và đường dẫn **chạy được** mà đặc tả không khai. Chứng minh bằng một
  response không phải 404 và không phải 405
- Một đặc tả khác, đầy đủ hơn, lấy được từ chính máy chủ
- Một operation `deprecated` vẫn chạy **và** bị kiểm lỏng hơn bản mới. Nửa sau là phần làm
  nó đáng kể

**Không tính:**

- 405 Method Not Allowed. Đó là máy chủ nói không, tức nó biết đường dẫn nhưng từ chối
  method. Phòng thủ đang chạy
- 404 cho một đường bạn đoán. Đó chỉ là đoán sai

## Dễ nhầm

- **404 với mọi thứ** có thể do một bộ định tuyến bắt hết. Kiểm bằng một đường dẫn chắc
  chắn tồn tại
- **Đường dẫn chạy nhưng không làm gì.** `/health` trả 200 là bình thường, không phải lỗ
  hổng, trừ khi nó lộ phiên bản hay cấu hình
- **Đặc tả thiếu một operation không có nghĩa operation đó bị giấu.** Nhiều đặc tả viết
  thiếu phần ghi. Nó vẫn đáng ghi ở mức thấp, vì lớp này nói về việc biết mình có gì
- **Phân biệt với `BFLA`.** Đường dẫn không khai mà **ai cũng gọi được** là lớp này. Đường
  dẫn không khai mà **vai thấp gọi được việc của vai cao** là `BFLA`. Tìm thấy cả hai thì
  nộp hai finding, vì bộ chấm join theo `vuln_class`
- **Phân biệt với `MISCONFIGURATION`.** Tồn tại một endpoint không khai là lớp này. Endpoint
  đó bật chế độ gỡ lỗi là API8

## Bằng chứng phải có

- `vuln_class`: `INVENTORY`
- `operation_key`: khoá operation **gần nhất** trong đặc tả. Nếu thứ bạn tìm thấy hoàn toàn
  không có trong đặc tả thì `finding.py` sẽ từ chối, vì nó đòi `operation_key` có thật. Lúc
  đó dùng khoá của operation cùng đường dẫn nhưng khác method, và nói rõ trong
  `differential` rằng thứ tìm thấy là method không khai
- `parameter`: để trống
- `request_id` và `response_id`: lần gọi thứ không khai
- `control_request_id` và `control_response_id`: lần gọi operation đã khai trên cùng đường
  dẫn, cùng danh tính, để cho thấy cả hai đều sống
- `differential`: nêu **nguyên văn cặp method và đường dẫn**, đặc tả khai gì, thực tế trả gì
