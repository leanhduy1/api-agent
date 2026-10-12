<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/nosql_injection.md

Chép gần nguyên các payload ở "MongoDB Authentication Bypass" và "Blind Data Extraction via
$regex", vì chúng là cú pháp chứ không phải văn phong, và chép cả mục "False Positives" vì
bốn dòng ở đó đúng và khó nghĩ ra lại.

Cắt: phần `$where` và `mapReduce` chạy JavaScript phía máy chủ, phần CouchDB và Elasticsearch,
và phần tiêm vào pipeline `$lookup`. Ba lab của đồ án không dùng chúng. Lý do cắt chung ghi
ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc từ đặc tả, và luật đối chứng payload
lành tính giống `sql_injection.md`.
-->

# Tiêm NoSQL

`vuln_class: INJECTION`. Cùng lớp với tiêm SQL, khác cơ chế.

Điểm khác cốt lõi so với SQL: ở đây bạn không phá cú pháp chuỗi, bạn **đổi kiểu của giá
trị**. Một trường đáng lẽ là chuỗi trở thành một object chứa toán tử.

## Khi nào dùng

- **Operation đăng nhập nhận JSON.** Bề mặt kinh điển của lớp này
- **Tham số lọc đi thẳng vào truy vấn.** `filter`, `query`, `where`, `q`
- **Schema khai `type: string` nhưng không khai `additionalProperties: false`** ở đối tượng
  chứa nó. Nghĩa là đặc tả không hứa sẽ từ chối một object ở vị trí đó
- **Dấu hiệu cho biết phía sau là MongoDB.** Trường `_id`, id dạng 24 ký tự hex, thông báo
  lỗi nhắc `mongoose` hay `MongoError`
- **Operation nhận cả JSON lẫn form.** Dạng form có cú pháp ngoặc riêng, và nó hay đi qua
  một bộ parse khác

## Phép thử

**1. Toán tử thay chuỗi, ở operation đăng nhập.**

```json
{"username": {"$ne": null}, "password": {"$ne": null}}
```

Khớp tài liệu đầu tiên có cả hai trường khác null, thường là người dùng đầu tiên.

Biến thể đáng thử:

```json
{"username": "admin", "password": {"$gt": ""}}
{"username": {"$regex": ".*"}, "password": {"$gt": ""}}
{"username": {"$in": ["admin", "administrator", "root"]}, "password": {"$gt": ""}}
```

**2. Dạng form.** Nếu operation nhận `application/x-www-form-urlencoded`:

```
username[$ne]=invalid&password[$ne]=invalid
```

**3. Cặp đối chứng.** Cùng hình dạng với tiêm SQL: payload thật đối chiếu payload lành
tính, cùng danh tính.

- Lần chính: `{"username": {"$ne": null}, "password": {"$ne": null}}`
- Lần đối chứng: `{"username": "khong-ton-tai", "password": "sai"}`

**4. Rút từng ký tự bằng `$regex`.** Khi response không trả nội dung nhưng phân biệt được
đúng sai:

```json
{"username": "admin", "password": {"$regex": "^a"}}
{"username": "admin", "password": {"$regex": "^b"}}
```

Tốn nhiều request. Ngân sách tính theo request nên cân nhắc: chứng minh được lỗ hổng tồn
tại thường đã đủ, không cần rút hết mật khẩu.

**5. Toán tử ở chỗ khác ngoài đăng nhập.** Thử `{"$ne": null}` ở mọi tham số lọc.

## Đọc kết quả

**Tính là bằng chứng:**

- Đăng nhập được **và nhận về token dùng được**. Gọi thêm một operation bằng token đó để
  chứng minh
- Truy vấn lọc trả về nhiều dòng hơn hẳn khi gửi toán tử, so với giá trị thường

**Không tính:** mã 200 một mình ở operation đăng nhập. Phải có token và token phải dùng
được.

## Dễ nhầm

Bốn dòng dưới đây chép ý từ Strix vì chúng đúng và khó nghĩ ra lại:

- **Query builder ép kiểu chuỗi trước khi dựng truy vấn.** Mongoose bật `strict` sẽ làm
  object toán tử thành `[object Object]` và nó không khớp gì cả
- **Bộ lọc gỡ khoá bắt đầu bằng `$`** trước khi tới driver. Đó là phòng thủ đúng
- **Endpoint nhận JSON nhưng ép `password` thành chuỗi.** Object toán tử thành chuỗi và
  không có tác dụng
- **Khác biệt trong response do lỗi kiểm tra đầu vào**, không do toán tử chạy. Đọc kỹ thân
  response: lỗi validation khác hẳn một lần đăng nhập thành công

Thêm hai chỗ riêng của tool này:

- **Nhận 200 với `auth_token` rỗng hay `null`** không phải đăng nhập thành công. Kiểm bằng
  cách gọi tiếp một operation cần xác thực
- **Proxy chặn `Authorization` lạ.** Lấy được token bằng tiêm thì bạn **không** gửi thẳng
  nó qua header được. Ghi lại chuyện đó trong `description` như một chỗ khuyết bằng chứng,
  và chứng minh bằng chính nội dung response của lần đăng nhập

## Bằng chứng phải có

- `vuln_class`: `INJECTION`
- `operation_key`: khoá của operation
- `parameter`: **tên trường nhận toán tử**, ví dụ `password`. Bắt buộc
- `request_id` và `response_id`: lần gửi payload toán tử
- `control_request_id` và `control_response_id`: lần gửi giá trị chuỗi bình thường, cùng
  danh tính
- `differential`: payload nào, response nào, và bằng chứng token dùng được nếu là vượt xác
  thực
