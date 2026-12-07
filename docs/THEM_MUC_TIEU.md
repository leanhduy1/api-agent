# Thêm một mục tiêu mới

Tool chạy sẵn trên năm lab: VAmPI, crAPI, expensr, Damn Vulnerable RESTaurant, DVAPI. Tài liệu này nói
cách thêm một lab mới.

**Ràng buộc không nới:** mục tiêu phải là lab **bạn tự vận hành**. Allowlist của proxy rút từ mảng
`servers` của chính đặc tả, nên trỏ nó vào một hệ thống của bên thứ ba là vừa sai luật vừa làm mọi
bằng chứng mất nghĩa. Xem mục "Phạm vi" của `README.md`.

## Năm bước, và bước 4 là bước hay bị bỏ

### 1. Đặt đặc tả OpenAPI vào `targets/<app>/`

```
targets/<app>/
  openapi3.json      hoặc .yml
  README.md          cách dựng lab, cổng, tài khoản mẫu
```

Hai điều kiện của đặc tả, và cả hai kiểm được trước khi chạy:

- **`servers` phải mang đúng host và cổng lab đang chạy.** Đây là nguồn duy nhất của allowlist. Nếu
  nó ghi `https://api.example.com` trong khi lab ở `http://localhost:8088` thì mọi request bị proxy
  chặn, và triệu chứng trông như mục tiêu chết
- **`operationId` phải có và phải duy nhất.** Khoá đối chiếu của tool là
  `(vuln_class, operation_key, parameter)`, và `operation_key` lấy từ `operationId`. Thiếu nó thì
  hai finding ở hai endpoint khác nhau có thể gộp thành một

Đặc tả sinh **từ chính app** là chiều tốt nhất, vì `servers` khi đó mang đúng cổng đã chạy lúc xuất.

### 2. Viết `configs/<app>.yaml`

Khuôn tối thiểu:

```yaml
app: <ten-app>
base_url: http://localhost:<cong>

identities:
  login:
    path: /api/v1/auth/login
    body:
      email: "{username}"
      password: "{password}"
    token_path: [accessToken]
    header: "Bearer {token}"
  identities:
    user1:
      username: alice@lab.test
      password: Password123!
    user2:
      username: bob@lab.test
      password: Password123!
    admin:
      username: admin@lab.test
      password: Password123!

max_turns: 300
```

**Bốn chỗ đáng cân nhắc, không phải chỗ gõ cho xong:**

| trường | vì sao |
|---|---|
| `base_url` | phải khớp `servers` của đặc tả. Lệch một cổng là mọi request bị chặn |
| `identities` | **ít nhất hai danh tính cùng vai**. Đó là cặp đối chứng của `BOLA`, và thiếu nó thì lớp đó không chứng minh được. Thêm một danh tính khác vai cho `BFLA`. **Đọc mục ngay dưới: vai KHÔNG có trường để khai** |
| `token_path` | đường dẫn tới token trong thân response đăng nhập, dạng danh sách khoá. Nó đi theo **từng khoá lồng nhau**, nên token ở `result.access.token` khai là `[result, access, token]` |
| `header` | **giá trị** của header, không phải tên header. Tên là `Authorization` và nó **cố định trong mã**, không khai được. Nên `"Token {token}"` cho ra `Authorization: Token <token>`. Nếu app của bạn dùng một header tên khác, ví dụ `X-Auth-Token`, thì phải sửa mã chứ không phải khai ở đây |
| `refresh_on` | mã nào thì làm mới token rồi gửi lại đúng một lần. Mặc định chỉ `401`. crAPI cần thêm `404`. **Nếu app của bạn dùng một mã lạ thì đọc mục "Mã trạng thái lạ" dưới** |

### Vai của tài khoản KHÔNG có trường để khai, và tên là tín hiệu duy nhất

Thêm 12/10/2026 sau một lượt đánh giá tài liệu bằng agent context sạch. Đây là chỗ thiếu nặng nhất
của bản trước: nó dặn *"ít nhất hai danh tính cùng vai"* mà **không nói vai khai vào đâu**, và câu
trả lời là **không khai vào đâu được**.

`RunConfig` không có trường `roles`. Mỗi danh tính chỉ nhận `username` và `password`. Và tool
`identities` trả về cho model **đúng một chuỗi tên** cách nhau bởi dấu phẩy, không kèm vai.

**Hệ quả: model phải suy vai từ CÁI TÊN bạn đặt.** Nên tên danh tính là một phần của thiết kế phép
thử, không phải nhãn cho bạn dễ nhớ. Quy ước ba app có sẵn đang dùng:

| tên | nghĩa |
|---|---|
| `user1`, `user2` | **cặp cùng vai**, dùng cho đối chứng `BOLA` |
| `admin` | vai quản trị |
| `finance`, `user3`, và tên vai khác | vai khác, dùng cho `BFLA` |

**Đặt tên theo người thật, ví dụ `ann`, `ben`, `mod`, là một cái bẫy.** Model không có cách nào biết
`ann` và `ben` cùng vai, nên nó có thể ghép `ann` với `mod` làm cặp đối chứng. Lúc đó mọi finding
`BOLA` của app đó hỏng theo cách **im lặng**: agent chọn sai cặp, finding ra `de_xuat`, và không gì
báo lỗi.

Nếu bạn muốn giữ tên thật thì **thông tin vai phải vào một chỗ model đọc được**, và chỗ duy nhất
đang có là một khối prompt hoặc một skill. Chú thích YAML **không** tới model.

`frameworks` thì **chỉ khai khi đã đo**. Khai `spring_boot` vì app dùng Spring Boot là chưa đủ: một
skill framework mang những dấu nhận diện đo trên **một** app cụ thể, và chúng có thể là đặc tính của
app đó chứ không phải của framework. Để trống nếu chưa đo.

### 3. Đăng ký app vào BỐN chỗ, không một chỗ

```python
DANH_SACH_SPEC = {
    "vampi": "targets/vampi/openapi3.yml",
    "crapi": "targets/crapi/crapi-openapi-spec.json",
    "expensr": "targets/expensr/openapi3.json",
    "<app>": "targets/<app>/openapi3.json",
}
```

Bỏ bước này thì `python -m agent run` vẫn chạy được, nhưng ma trận đo đạc không biết app mới.

**Ba chỗ nữa, và bản trước của tài liệu này bỏ sót cả ba.** Thêm 12/10/2026 sau một lượt đánh giá
bằng agent context sạch, nó tìm ra bằng `grep` chứ không phải bằng đọc tài liệu.

**(a) Ba danh sách `choices` gõ cứng trong `eval/`:**

```bash
grep -rn 'choices=\["vampi"' eval/
# eval/thuoc_dong.py, eval/dung_cho.py, eval/bo_do.py
```

Cả ba hardcode `["vampi", "crapi", "expensr"]`, nên `make thuoc-dong APP=<app-moi>` và
`make dung-cho APP=<app-moi>` bị `argparse` từ chối trước khi chạy một dòng nào.

**(b) Nhánh `case` ở cuối `scripts/dung_lai_moi_truong.sh`**, không chỉ hàm `dung_lai_<app>` ở bước
4. Thiếu nó thì hàm bạn viết không bao giờ được gọi.

**(c) Nhánh `case` của `scripts/dung_muc_tieu.sh`**, nếu bạn muốn
`./scripts/dung_muc_tieu.sh <app>` chạy. Đây là lệnh mà `README.md` dạy làm lệnh dựng mục tiêu
chuẩn, nên thiếu nó thì quickstart của app mới không theo cùng khuôn với ba app có sẵn.

### 4. Dựng lab, và dựng LẠI ĐƯỢC

Thêm một nhánh vào `scripts/dung_lai_moi_truong.sh`. Hàm của bạn phải làm được **cả ba** việc:

1. dựng lab từ trạng thái sạch, kể cả khi volume cũ còn đó
2. chờ tới khi nó **trả lời thật**, không chỉ tới khi cổng mở
3. **quan sát được** rằng dữ liệu đã đúng, rồi in ra điều đã quan sát

Việc thứ ba là việc hay bị bỏ, và nó là việc quan trọng nhất. Một lượt dựng lab báo thành công mà
không quan sát gì sẽ để bạn chạy phép đo trên dữ liệu bẩn của lượt trước. Hai bẫy thật đã sập:

- **Seed chỉ chạy lại khi bảng rỗng.** Không có `down -v` thì volume cũ sống sót, lệnh thành công mà
  dữ liệu vẫn bẩn
- **Ảnh docker cũ được dùng lại.** Với app có mã nguồn trong repo, thiếu `--build` thì bạn sửa mã
  rồi dựng lại và vẫn đang chạy **mã cũ**, trong khi lượt dò nói "đã qua" vì nó đo đúng bản cũ

Khuôn của expensr là bản đáng chép nhất: nó `down -v`, `up -d --build`, chờ `/auth/login` trả lời,
rồi đăng nhập **cả ba** danh tính và in ra số bản ghi đếm được.

### Mã trạng thái lạ của app ảnh hưởng BA chỗ, `refresh_on` chỉ lo một

Thêm 12/10/2026. Giả sử app của bạn trả HTTP **419** khi token hết hạn thay vì 401. `refresh_on:
[419]` lo được việc làm mới token. Hai chỗ còn lại **không có trường config**, và bạn phải biết
chúng tồn tại:

1. **Bảng nghĩa mã HTTP gắn nhãn cho model**, `tools/http.py`. Nó có 401, 403, 404, 405, 408, 429,
   500, 502, 503, 504. Một mã ngoài danh sách đó đi tới model **không kèm lời giải thích nào**, nên
   mã lỗi thường gặp nhất của app bạn lại là mã duy nhất model không được dạy nghĩa
2. **Nhánh phân loại hạ tầng của `tools/replay.py`.** Nó coi 5xx, cộng 401 và 403 trên phương thức
   ghi, là `khong_chay_duoc` tức sự cố hạ tầng. Với mã 419 thì hai lần gửi lại cùng trả 419 vì token
   hết hạn sẽ ra nhãn `khong_tai_hien`, tức **bằng chứng chống lại finding**, trong khi sự thật là
   một lỗi vận hành

Hai chỗ đó đòi sửa mã. Nếu bạn chưa muốn sửa thì **ít nhất phải biết hai nhãn đó sai**, và đừng đưa
chúng vào bảng kết quả.

### 5. Kiểm trước khi chạy thật

```bash
./scripts/dung_lai_moi_truong.sh <app>
python -m agent run --spec targets/<app>/openapi3.json --config configs/<app>.yaml \
  --backend scripted --script eval/scripts/<mot-kich-ban>.json --out runs/thu
```

Lượt `scripted` **không tốn hạn mức** và nó kiểm được bốn thứ: đặc tả nạp được, allowlist đúng,
danh tính đăng nhập được, và kho bằng chứng ghi được. Chỉ sau khi nó xanh thì mới `--backend
agent_sdk`.

**Định dạng file kịch bản**, thêm 12/10/2026 vì bản trước viết `--script eval/scripts/<...>.json`
như thể bạn đã biết nó là gì. Nó là một **danh sách JSON**, mỗi phần tử là một lượt, mỗi lượt có một
danh sách `calls`:

```json
[
  {"calls": [{"name": "spec_operations", "arguments": {}}]},
  {"calls": [{"name": "http_request", "arguments": {
      "method": "GET", "path": "/report/v1/3", "as_identity": "user2"}}]},
  {"calls": [{"name": "submit_finding", "arguments": {
      "title": "...", "vuln_class": "BOLA", "operation_key": "getReport",
      "verdict": "phan_quyet", "parameter": "id",
      "description": "...", "differential": "...",
      "request_id": 2, "response_id": 2,
      "control_request_id": 3, "control_response_id": 3}}]}
]
```

**`name` phải là tên tool thật**, và `arguments` phải khớp chữ ký của nó. Chép khuôn từ bốn file có
sẵn trong `eval/scripts/`, mỗi app một file.

**Chỗ dễ sai nhất:** các `request_id` trong `submit_finding` là **id do proxy cấp**, đếm theo thứ tự
request thật đi qua, **không** phải số thứ tự lượt trong file. Nên bạn phải chạy một lần, đọc
`evidence.sqlite` xem id thật là mấy, rồi sửa lại kịch bản. Một kịch bản sai id sẽ bị cửa bằng chứng
từ chối, và câu từ chối nói đúng id nào không tra ra.

## Nếu bạn muốn ĐO trên app mới, không chỉ chạy

Cần thêm một file đáp án `targets/<app>/ground_truth.json`. Mỗi dòng là một lỗ hổng bạn **biết chắc
có**, mang khoá `(vuln_class, operation_key, parameter)` cộng `notes` giải thích vì sao.

Hai chuyện phải biết trước khi viết nó:

1. **Khoá đó giả định mỗi lỗ hổng thuộc MỘT operation.** Đo trên ba app có sẵn: 7 trên 43 dòng
   không thoả giả định ấy, vì lỗ hổng của chúng là một thuộc tính của app. Chúng dùng trường
   `operation_accept` để nới, và bộ chấm báo thêm một mẫu số thứ hai chỉ gồm các dòng mà khoá
   **biểu diễn được**
2. **Viết đáp án sau khi đã chạy tool là tự chấm điểm cho mình.** Nếu bạn muốn một con số trả lời
   được câu "tool có tổng quát hoá không" thì viết đáp án **trước**, và đừng chạy app đó trong lúc
   còn sửa prompt hay skill
