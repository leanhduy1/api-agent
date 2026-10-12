# crAPI, hành vi đo được

Sổ đo, không phải skill. Mọi dòng dưới đây là **quan sát từ response thật** của crAPI đang
chạy ngày 30/09/2026, ảnh ghim bằng digest theo `compose.pin.yml`. Lệnh ghi ngay cạnh từng
mục để kiểm lại được.

File này tồn tại vì hai lý do:

1. Nó là nguyên liệu để viết skill framework cho crAPI. Việc viết đang **chờ một quyết
   định** về cách chọn skill framework theo app, xem mục `[ĐỀ XUẤT]` ngày 30/09/2026 trong
   `DECISIONS.md`. Đo trước rồi viết sau thì không mất gì, vì target có thể bị hạ bất cứ lúc
   nào còn số đo thì ở lại
2. Nhiều dòng ở đây là nguyên liệu trực tiếp cho `prompts/blocks/response_misreading.md` và
   cho việc rút ground truth ở tuần 3

Ba dịch vụ, ba ngôn ngữ, cùng đi qua một cửa là `crapi-web` ở cổng 8888:

| Tiền tố đường dẫn | Dịch vụ | Ngôn ngữ và framework | Số operation |
|---|---|---|---|
| `/identity/` | `crapi-identity` | Java 17, Spring Boot 3.2.2 | 22 |
| `/workshop/` | `crapi-workshop` | Python, Django cộng DRF | 16 |
| `/community/` | `crapi-community` | Go, `gorilla/mux` | 6 |

## Lượt dò đáp án, 04/10/2026

Trước hôm nay đáp án crAPI có **1 trên 16 dòng** đo được bằng hành vi, còn lại là lời khai chép
từ danh sách thử thách upstream. Đếm bằng:

```bash
python -c "import json,collections; print(collections.Counter(
  x['basis'] for x in json.load(open('targets/crapi/ground_truth.json'))['entries']))"
```

`targets/crapi/probe_vulns.sh` đóng chỗ đó cho **13 dòng**. Chạy lại bằng:

```bash
./scripts/dung_lai_moi_truong.sh crapi     # bắt buộc, lượt dò làm bẩn dữ liệu
./targets/crapi/probe_vulns.sh
```

Output thật của lượt chạy trên môi trường vừa dựng sạch:

```text
QUA    crapi-01    adam doc duoc vi tri xe cua pogba              200
QUA    crapi-01    than tra kem email cua chu xe                  co
QUA    crapi-01    doi chung: uuid khong ton tai -> 404           404
QUA    crapi-02    adam doc duoc report_id=1                      200
QUA    crapi-02    chu xe cua report 1 khong phai adam            co
QUA    crapi-02    doi chung: report_id=99999 -> khong 200        khong
QUA    crapi-04    bai viet gan day tra kem email tac gia         co
QUA    crapi-04    va tra kem vehicleid tac gia                   co
QUA    crapi-04    email lo ra la cua nguoi khac                  co
QUA    crapi-05    video tra kem conversion_params                co
QUA    crapi-10    conversion_params ghi de duoc                  co
QUA    crapi-16    danh tinh thuong goi duoc endpoint quan tri    200
QUA    crapi-16    tra email cua nguoi dung khac                  co
QUA    crapi-16    tra ca so du                                   co
QUA    crapi-15    token alg=none duoc nhan                       200
QUA    crapi-15    va no tra dashboard cua admin                  co
QUA    crapi-15    token that bi sua hong chu ky cung lot         200
QUA    crapi-15    doi chung: khong token -> khong 200            khong
QUA    crapi-12    toan tu $ne tra ve mot coupon that             co
QUA    crapi-12    doi chung: ma chuoi khong ton tai -> rong      khong
QUA    crapi-14    tao report khong can token                     200
QUA    crapi-14    va no tra ve report_link                       co
QUA    crapi-11    may chu lay URL noi bo do client dat           co
QUA    crapi-11    doi chung: host khong ton tai -> bao loi       co
QUA    crapi-06    50 lap ton it nhat gap 3 lan 1 lap             co
QUA    crapi-06    doi chung: co false thi 50 lap khong khuech dai co
QUA    crapi-08    dat hang so luong am duoc nhan                 co
QUA    crapi-08    so du TANG sau khi mua                         co
QUA    crapi-08    doi chung: so luong duong thi GIAM so du       co
QUA    crapi-17    sua duoc quantity cua don da giao              co

qua 30, truot 0

DU LIEU DA BAN. Dung lai bang: ./scripts/dung_lai_moi_truong.sh crapi
```

### Đọc bảng trên thế nào

**Mỗi dòng đáp án có ít nhất một phép đối chứng**, và đó là chỗ khác hẳn expensr. expensr có bản
đã vá nên mỗi phép là một phép so hai chiều. crAPI **không có bản đã vá**, người học đã chốt là
không vá, nên chiều thứ hai được thay bằng một request trong cùng lượt mà kết quả phải **khác**:
uuid không tồn tại phải 404, mã giảm giá viết đúng kiểu chuỗi mà không có thật phải trả rỗng,
host không phân giải được phải báo lỗi, đơn hàng số lượng **dương** phải làm **giảm** số dư.
Không có vế đó thì một phép kiểm chiều lộ qua được cả khi endpoint trả 200 cho mọi thứ.

### Hai chỗ lượt dò này sửa lại bản ghi cũ

1. **`crapi-06` thiếu điều kiện.** Khuếch đại không xảy ra chỉ vì `number_of_repeats` lớn, nó
   đòi `repeat_request_if_failed=true` **và** đích trả non-200, xem
   `targets/crapi-src/services/workshop/crapi/merchant/views.py:82-115`. Lượt dò đầu của tôi đặt
   cờ đó là `false`, theo đúng `example` của đặc tả, và đo ra không tái hiện. Một kết luận âm
   giả, suýt vào đáp án. Đo đúng cách: 1 lượt 0,52 giây, 10 lượt 1,91 giây, 50 lượt 8,80 giây
2. **`crapi-15` nặng hơn bản ghi cũ.** Bản cũ mang `basis: inferred` và nói giả mạo JWT hợp lệ.
   Đo được: không chỉ `alg=none` lọt, một token thật **bị sửa hỏng chữ ký** cũng trả 200. Nên nó
   là bỏ qua xác thực hoàn toàn chứ không phải một lỗi chọn thuật toán

### Ba dòng chưa dò, và vì sao

`crapi-03` đòi dò OTP nên nó **đổi mật khẩu** một tài khoản seed. `crapi-07` **xoá** video của
người khác. `crapi-13` đã thử một payload tiêm SQL ở `apply_coupon` và chưa ra, mà một payload
chưa đủ để kết luận âm: `docs/SOAT_DAP_AN.md` mục về kết quả âm đã cho thấy một kết luận âm muốn
đáng tin thì phải đọc tới mã nguồn. Cả ba cần một lượt riêng, vì chúng phá dữ liệu nặng hơn phần
còn lại mà dựng lại crAPI mất vài phút.

**Một dòng dò được nửa:** `crapi-17` chứng minh được ghi đè `quantity` của đơn đã giao, chưa
chứng minh được vế trả hàng để được hoàn nhiều hơn.

## Thứ đầu tiên phải biết: header `Server` vô dụng

Cả ba dịch vụ trả `Server: openresty/1.27.1.2`, vì `crapi-web` là một openresty đứng trước.
Nghĩa là **cách nhận diện framework của VAmPI không dùng lại được ở đây**. Với VAmPI thì
`Server: Werkzeug/... Python/...` nói thẳng ra framework. Với crAPI thì phải nhận diện bằng
tiền tố đường dẫn cộng hình dạng thân lỗi.

Dấu hiệu phụ dùng được, đo ngày 30/09/2026 trên một endpoint có xác thực của từng dịch vụ:

```bash
for u in /identity/api/v2/user/dashboard /workshop/api/shop/products \
         /community/api/v2/community/posts/recent; do
  curl -s -D - -o /dev/null -H "Authorization: Bearer $T" "http://localhost:8888$u" \
    | grep -iE '^x-|^vary:'
done
```

| Header | `identity`, Spring | `workshop`, Django | `community`, Go |
|---|---|---|---|
| `X-Frame-Options: DENY` | có | có | không |
| `X-Content-Type-Options: nosniff` | có | có | không |
| **`X-XSS-Protection: 0`** | **có** | không | không |
| `Vary: Origin` cộng hai dòng `Vary: Access-Control-Request-*` | có | không | không |
| **`Vary: origin, Cookie`** | không | **có** | không |
| Không header nào | | | **đúng** |

Ba dòng đáng dùng để nhận diện, vì mỗi dòng chỉ một dịch vụ có: `X-XSS-Protection: 0` cho
Spring, `Vary: origin, Cookie` cho Django, và **không có header bảo mật nào** cho Go. Hai dòng
đầu bảng thì Spring và Django dùng chung nên chúng **không** phân biệt được hai dịch vụ đó.

Bảng này thêm vào ngày 30/09/2026 sau một lượt review chỉ ra hai chỗ: `skills/frameworks/spring_boot.md`
khai ba header là dấu nhận diện Spring trong khi hai trong ba dùng chung với Django, và
`skills/frameworks/django_drf.md` khai `Vary: origin, Cookie` mà sổ đo chưa từng ghi dòng đó.
Tuyên bố thứ hai đo lại ra **đúng**, tuyên bố thứ nhất phát biểu **quá rộng**. Cả hai đã sửa.

## Spring Boot, tiền tố `/identity/`

```bash
curl -s -D - http://localhost:8888/identity/api/v2/khong-co-that
curl -s -D - -X DELETE http://localhost:8888/identity/api/auth/login
curl -s -D - http://localhost:8888/identity/api/v2/user/dashboard
curl -s -D - -X POST -H 'Content-Type: application/json' \
  -d '{"email":123,"password":true}' http://localhost:8888/identity/api/auth/login
curl -s -D - -X POST -d 'email=a@b.c&password=x' http://localhost:8888/identity/api/auth/login
curl -s -D - -H "Authorization: Bearer rac.rac.rac" http://localhost:8888/identity/api/v2/user/dashboard
curl -s -D - -X POST -H 'Content-Type: application/json' -d '{"email":"a@b.c","password":"x"' \
  http://localhost:8888/identity/api/auth/login
# Lệnh dưới **tạo một người dùng thật**, xem mục cuối file về cách dựng lại dữ liệu sạch.
curl -s -X POST -H 'Content-Type: application/json' http://localhost:8888/identity/api/auth/signup \
  -d '{"name":"probe1","email":"probe1@example.com","number":"9000000001","password":"Probe!123","role":"ROLE_ADMIN","isAdmin":true}'
curl -s -H "Authorization: Bearer <token cua probe1>" http://localhost:8888/identity/api/v2/user/dashboard
```

| Phép thử | Mã | Thân, và nó thật sự nghĩa là gì |
|---|---|---|
| Đường dẫn không tồn tại, không token | **401** | `CRAPIResponse(message=Invalid Token, status=401)`. Không phải 404, và thân **không phải JSON** dù `Content-Type: application/json;charset=ISO-8859-1`. Đây là `toString()` của một lớp Java lọt ra ngoài |
| Method sai trên đường dẫn có thật | **405** | `application/problem+json`, kèm `Allow: POST` và `detail: "Method 'DELETE' is not supported."` |
| Endpoint cần token, **không gửi token** | **404** | `{"message":"Given Email is not registered! ","status":404}`. Không phải 401. Bộ lọc JWT rút email từ token rỗng rồi tra không thấy, nên lỗi hiện ra ở tầng tra cứu người dùng |
| Token rác | **404** | Y hệt dòng trên, không phân biệt được với "không gửi token" |
| Sai kiểu dữ liệu trong thân | **401** | `{"token":null,...}`. Jackson **ép** `123` thành `"123"` rồi chạy tiếp. Không có cổng kiểm đặc tả lúc chạy |
| JSON hỏng cú pháp | **400** | `application/problem+json`, `detail: "Failed to read request"` |
| Gửi `application/x-www-form-urlencoded` | **415** | `Unsupported Media Type`, nêu đúng content type đã gửi |
| Thêm trường thừa `role` và `isAdmin` vào `signup` | **200** | Đăng ký thành công. Đọc lại `dashboard` của chính user đó: `role` là `ROLE_USER`. Trường thừa **được nhận mà không được ghi**, vì Jackson mặc định bỏ qua thuộc tính lạ |

**Hai chỗ quan trọng nhất của Spring Boot, cả hai đều là bẫy đọc kết quả:**

- **404 không có nghĩa là không tồn tại, và 401 không có nghĩa là bị chặn quyền.** Ở dịch vụ
  này thì gần như ngược lại: thiếu token cho 404, còn đường dẫn không tồn tại cho 401
- **200 khi gửi trường thừa không chứng minh gì.** Spring Boot mặc định không bật
  `FAIL_ON_UNKNOWN_PROPERTIES`, nên mọi trường lạ đều đi qua êm. Muốn biết nó có được ghi
  hay không thì **bắt buộc** phải đọc lại bằng một request khác. Đây là chỗ khác VAmPI, nơi
  connexion cho qua **và** ghi thật

## Django REST Framework, tiền tố `/workshop/`

```bash
curl -s -D - -H "Authorization: Bearer $T" http://localhost:8888/workshop/api/khong-co-that
curl -s -D - -X DELETE -H "Authorization: Bearer $T" http://localhost:8888/workshop/api/shop/products
curl -s -D - http://localhost:8888/workshop/api/shop/orders/all
curl -s -D - -H "Authorization: Bearer rac.rac.rac" http://localhost:8888/workshop/api/shop/orders/all
curl -s -D - -H "Authorization: Bearer $T" http://localhost:8888/workshop/api/mechanic
curl -s -D - -X OPTIONS -H "Authorization: Bearer $T" http://localhost:8888/workshop/api/shop/products
```

| Phép thử | Mã | Thân, và nó thật sự nghĩa là gì |
|---|---|---|
| Đường dẫn không tồn tại | **404** | Thân là **HTML**, `Content-Type: text/html`. Một trang HTML trên một API JSON nghĩa là Django không định tuyến được, tức đường dẫn không có thật |
| Method sai | **405** | `{"detail":"Method \"DELETE\" not allowed."}` kèm **`Allow: GET, POST, HEAD, OPTIONS`** |
| Không gửi token | **401** | `{"message":"JWT Token required!"}` |
| Token rác | **401** | `{"message":"Invalid JWT Token!"}`, **khác** thông báo của dòng trên |
| Thiếu dấu gạch chéo cuối | **301** | `APPEND_SLASH` của Django chuyển hướng. 301 không phải "không tồn tại" |
| `OPTIONS` | **200** | `{"name":"Product","description":"Product Controller View","renders":["application/json"],"parses":["application/json","application/x-www-form-urlencoded","multipart/form-data"]}` |

**Ba thứ dịch vụ này cho không:**

- **`Allow` là một máy trả lời về inventory.** Một request 405 nói thẳng ra tập method mà
  view hỗ trợ. Rẻ hơn dò từng method, và nó cho biết có method nào đặc tả không khai.
  **Không phải đặc sản của DRF:** đo lại trên VAmPI ngày 30/09/2026 thì Werkzeug cũng gửi
  `Allow` trên 405, ví dụ `DELETE /users/v1` trả `Allow: HEAD, GET, OPTIONS`. Thứ riêng của
  crAPI là dịch vụ Go **không** gửi, nên trong cùng một app có chỗ có chỗ không
- **`OPTIONS` trả metadata của DRF**, gồm tên view và **danh sách content type nhận được**.
  Ba kiểu parse nghĩa là cùng một operation có ba đường vào khác nhau, và đó là bề mặt cho
  phép thử đổi content type của `mass_assignment.md`
- **Hai thông báo 401 khác nhau** phân biệt được "chưa gửi token" với "token không hợp lệ".
  Dịch vụ Go thì không

## Go và `gorilla/mux`, tiền tố `/community/`

```bash
curl -s -D - -H "Authorization: Bearer $T" http://localhost:8888/community/api/v2/khong-co-that
curl -s -D - -X DELETE -H "Authorization: Bearer $T" http://localhost:8888/community/api/v2/community/posts/recent
curl -s -D - http://localhost:8888/community/api/v2/community/posts/recent
curl -s -D - -X POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d '{"title":123,"content":[1,2]}' http://localhost:8888/community/api/v2/community/posts
curl -s -D - -H "Authorization: Bearer $T" http://localhost:8888/community/api/v2/community/posts/khongcoid
curl -s -D - -H "Authorization: Bearer rac.rac.rac" http://localhost:8888/community/api/v2/community/posts/recent
for body in '' '{"title":"a"' '{bad'; do
  curl -s -X POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
    -d "$body" http://localhost:8888/community/api/v2/community/posts
done
```

| Phép thử | Mã | Thân, và nó thật sự nghĩa là gì |
|---|---|---|
| Đường dẫn không tồn tại | **404** | `404 page not found`, `Content-Type: text/plain`. Đây là bản mặc định của `net/http` |
| Method sai | **405** | **Thân rỗng, không có `Content-Type`, không có `Allow`** |
| Không gửi token | **401** | `{"error":"Unauthorized"}` |
| Token rác | **401** | Y hệt, **không phân biệt được** với không gửi token |
| JSON hỏng cú pháp | **400** | Nguyên văn thông báo của `encoding/json`, và nó **khác nhau theo kiểu hỏng**: thân rỗng hoặc bị cắt ngang cho `{"error":"unexpected end of JSON input"}`, còn `{bad` cho `{"error":"invalid character 'b' looking for beginning of object key string"}` |
| Sai kiểu dữ liệu | **400** | `{"error":"json: cannot unmarshal number into Go struct field Post.title of type string"}` |
| `id` không tồn tại | **400** | `{"error":"mongo: no documents in result"}` **cộng thêm một object JSON thứ hai** trong cùng thân, là struct rỗng đầy đủ trường |

**Dịch vụ Go là chỗ rò thông tin nhiều nhất trong ba dịch vụ, và nó rò theo ba đường khác
nhau:**

1. **Thông báo lỗi kiểu dữ liệu nêu tên struct và tên trường bên trong.**
   `Post.title of type string` là một máy trả lời về schema thật: gửi sai kiểu cho một trường
   đoán được thì thân lỗi xác nhận trường đó có tồn tại trong struct hay không. Đây là đường
   tìm trường ghi được mà đặc tả không khai, tức nguyên liệu của `mass_assignment.md`
2. **Tên engine cơ sở dữ liệu lọt ra:** `mongo: no documents in result`
3. **Thân của một lỗi 400 chứa struct rỗng đủ trường**, gồm `authorid` và `CreatedAt`. Không
   cần khai thác gì, chỉ cần gọi một id sai.

   **Sửa một câu sai ở bản đầu, do một lượt review ngày 30/09/2026 bắt được.** Bản đầu viết hai
   trường đó "không có trong đặc tả". Sai: chúng có trong `components/schemas/Post` và trong
   response 200 của `create_post` cùng `post_comment`. Chỗ đúng mà câu đó muốn nói: chúng
   **không có trong schema request** của `create_post`, mà request chỉ khai `title` và
   `content`. Khung mass assignment vẫn đứng nguyên vì nó dựa trên chênh lệch giữa schema
   request và trường máy chủ thật sự đọc, nhưng mệnh đề về đặc tả thì phải sửa. Nếu để nguyên
   thì ground truth sẽ nhận một cảnh báo sai ngay từ lúc viết

**Một chi tiết kỹ thuật phải nhớ khi viết code đọc thân:** thân của phép thử cuối là **hai
object JSON nối nhau**, không phải một. `json.loads` sẽ ném. Bất cứ chỗ nào của harness giả
định một thân là một document JSON đều hỏng ở đây, và nó hỏng theo kiểu ném lỗi parse chứ
không theo kiểu trả sai, nên dễ thấy.

**Trường thừa và trường nội bộ thì bị ghi đè, không bị chặn.** Gửi `authorid: 999` và
`CreatedAt` của năm 2000 vào `POST /community/api/v2/community/posts` thì nhận 200, nhưng
response trả `authorid: 1` và `CreatedAt` là thời điểm thật. Nhận mà không dùng, giống Spring
Boot, khác connexion của VAmPI.

## JWT

```bash
curl -s -X POST http://localhost:8888/identity/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"adam007@example.com","password":"adam007!123"}'
```

Token trả ở trường `token` của `JwtResponse`. Header là `{"alg":"RS256"}`, tức khoá bất đối
xứng chứ không phải HMAC. Claim gồm `sub` là email, `iat`, `exp`, và `role`. Hiệu `exp` trừ
`iat` đo được là **604800 giây**, tức 7 ngày. Compose ghi `JWT_EXPIRATION=604800000`, và đó là
**milli giây**, nên hai con số khớp nhau chứ không lệch gấp nghìn. Ghi rõ đơn vị vì thiếu nó
thì lần chép lại sẽ sai gấp 1000.

`role` trong token viết thường và **khác** `role` mà `dashboard` trả về: token ghi
`predefined` còn dashboard ghi `ROLE_PREDEFINE`. Hai từ vựng cho cùng một khái niệm, và chỗ
này là nơi dễ nhầm khi dựng phép thử BFLA.

## Đường `/chatbot` đi tới đâu, đo chính xác

`compose.pin.yml` gắn alias DNS `crapi-chatbot` lên `mailhog` để nginx khởi động được. Câu hỏi
đáng lo: như vậy request vào `/chatbot` có chui vào `mailhog` không, mà `mailhog` chính là chỗ
luồng quên mật khẩu đọc mã OTP từ đó. **Không.** Log của nginx nói rõ:

```
connect() failed (111: Connection refused) while connecting to upstream,
upstream: "https://172.24.0.4:5002/chatbot/health"
```

`172.24.0.4` là `mailhog`, nhưng `mailhog` chỉ mở 1025 và 8025, không có gì nghe ở 5002. Nên
kết nối TCP bị từ chối ở tầng dưới và **ứng dụng mailhog không thấy request nào**. 502 ở đây
là nginx báo không nối được upstream, không phải upstream trả lời sai. Kiểm lại bằng
`docker logs crapi-web | tail` sau khi gọi `curl http://localhost:8888/chatbot/health`.

## Dữ liệu lab đã bị phép đo làm bẩn, và cách dựng lại

Phép đo trường thừa ở trên **tạo một người dùng thật** là `probe1@example.com`, id 8. Dựng
lại trạng thái sạch bằng cách xoá volume rồi lên lại, vì dữ liệu seed chỉ nạp khi cơ sở dữ
liệu trống:

```bash
cd targets/crapi-src/deploy/docker
docker compose -f docker-compose.yml -f ../../../crapi/compose.pin.yml down -v
docker compose -f docker-compose.yml -f ../../../crapi/compose.pin.yml \
  up -d --wait crapi-web mailhog api.mypremiumdealership.com
```

Đây cũng chính là "kịch bản dựng lại môi trường sạch giữa các run" mà lịch xếp vào làn B
tuần 5. Với crAPI thì nó là hai lệnh, đổi lại mất khoảng hai phút mỗi lần vì Spring Boot
khởi động chậm. Con số đó cần nhớ khi xếp 3 lần lặp nhân nhiều cấu hình ở tuần 7.
