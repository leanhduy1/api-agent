<!--
CHÉP MỘT Ý, PHẦN CÒN LẠI TỰ VIẾT. Đã tra `vendor/strix/strix/skills/frameworks/` ngày
30/09/2026: có django, fastapi, nestjs, nextjs, **không có Spring Boot**.

**Bản đầu của chú thích này ghi sai kết quả tra, và một lượt review cùng ngày bắt được.** Bản
đầu viết `spring` chỉ có ở `insecure_deserialization.md` và `rce.md`, cả năm chỗ nói về gadget
ysoserial, nên "không có gì chép được". Lệnh đúng là `grep -rin spring vendor/strix/strix/skills/`,
không phân biệt hoa thường, và nó ra **9 dòng trên 4 file**. Bốn dòng bị bỏ nằm ở `ssti.md:97,123,262`
(SpEL, Thymeleaf, Spring Security) và ở `information_disclosure.md:77`. Dòng cuối là dòng đáng giá:

| Nguồn | Lấy gì |
|---|---|
| `vendor/strix/strix/skills/vulnerabilities/information_disclosure.md:77` | `/actuator/health`, `/actuator/env`, "Spring Boot info endpoints". Thành mục "Bề mặt trinh sát riêng của Spring Boot" ở thân file |
| cùng file `:20` và `:35` | `/actuator` và `/debug` trong danh sách endpoint quan sát và profiler |

Bốn chỗ còn lại của `grep` vẫn không chép: ysoserial cần native deserialization, và SpEL cùng
Thymeleaf là template chứ không phải REST JSON.

Lý do ghi lại chuyện này thay vì sửa lặng lẽ: `CLAUDE.md` nói luật tra Strix **không cưỡng chế
được bằng máy** và dựa vào việc người học hỏi lại, nên một bản ghi tra sai là chỗ hỏng duy nhất
của luật đó. Một kết luận "không có gì chép được" mà phép tra không đỡ được thì tệ hơn không tra.

Framework của dịch vụ `identity` crAPI, 22 trong 44 operation. Cũng là framework của app tự
xây theo `docs/PLAN.md` mục "Sửa đề cương", vì `expensr` là API Java Spring. Nên file này phục
vụ hai trong ba mục tiêu.

Mọi con số và chuỗi trong file này **đo được**, không viết theo trí nhớ. Từ 30/09/2026 file đo
trên **hai** app Spring độc lập, và mỗi khẳng định ghi rõ nó đo ở đâu:

| Nguồn đo | Là gì | Sổ đo |
|---|---|---|
| crAPI `identity` | Spring Boot 3.2.2, có openresty đứng trước, có CORS, bật RFC 7807 | `targets/crapi/OBSERVED.md` |
| expensr | Spring Boot 3.5.16, không proxy, không CORS, khuôn lỗi mặc định | `targets/expensr/README.md` |

Vì sao phải ghi nguồn đo cho từng dòng: `configs/expensr.yaml` cố ý khai `frameworks: []` cho tới
30/09/2026 với đúng lý do "phải đo lại trước khi khai, vì file này đo từ crAPI có openresty đứng
trước". Đo lại rồi thì **ba** khẳng định của bản trước hoá ra là đặc tính của **crAPI**, không phải
của Spring Boot, và chúng đã bị hạ cấp xuống mục "chỉ đúng ở một app". Một khẳng định đo trên hai
app khác cấu hình hẳn nhau là tri thức framework, đo trên một app là giả thuyết.

Khuôn bốn mục, giống `flask_connexion.md`.
-->

# Spring Boot

Framework Java của dịch vụ `identity` trong crAPI. Không phải một lớp lỗ hổng, mà là tri thức
nền giúp đọc đúng thứ mục tiêu trả về.

## Nhận diện

**Header `Server` không bao giờ dùng được, và hai app cho hai lý do khác nhau.** crAPI trả
`Server: openresty/1.27.1.2` vì có proxy đứng trước, expensr **không gửi header `Server` nào cả** vì
Tomcat nhúng mặc định im lặng. Nên quy tắc là: với Spring Boot, đừng chờ `Server` nói gì.

### Đo được trên cả hai app, dùng làm dấu nhận diện

- **Ba header chống cache của Spring Security, đi cùng nhau**: `Cache-Control: no-cache, no-store,
  max-age=0, must-revalidate`, `Pragma: no-cache`, `Expires: 0`. Đây là dấu **mạnh nhất** của file
  này: đo được y hệt trên cả crAPI 3.2.2 và expensr 3.5.16, hai cấu hình không có gì giống nhau, và
  bộ ba đó là mặc định của `HeaderWriterFilter`. `Pragma` với `Expires` là header của HTTP/1.0 nên
  rất ít framework hiện đại còn gửi
- **`X-XSS-Protection: 0`** cùng `X-Content-Type-Options: nosniff` và `X-Frame-Options: DENY`. Dòng
  `X-XSS-Protection: 0` là dòng đáng dùng, vì trên crAPI chỉ dịch vụ Spring gửi nó. Hai header kia
  thì **Django cũng gửi**, nên chúng nói "không phải Go" chứ không nói "là Spring"
- **`Allow` trên 405 liệt đúng method của handler, và `Allow` có mặt **kể cả khi mã không phải
  405**.** `DELETE` lên operation đăng nhập: crAPI trả 405 cộng `Allow: POST`, expensr trả **401**
  cộng `Allow: POST` khi không token và 405 cộng `Allow: POST` khi có token. Nên `Allow` là dấu đáng
  tin hơn mã trạng thái: nó nói về bảng định tuyến, còn mã có thể do chuỗi filter đặt. Xem điểm 7

### Chỉ đúng ở một app, nên là giả thuyết phải kiểm chứ không phải dấu nhận diện

- **Ba dòng `Vary` của bộ xử lý CORS**: `Vary: Origin`, `Vary: Access-Control-Request-Method`,
  `Vary: Access-Control-Request-Headers`. Đo trên crAPI, và expensr **không gửi `Vary` nào** vì nó
  không cấu hình CORS. Nên đây là dấu của "app có bật CORS", không phải của Spring
- **Khuôn lỗi có hai dạng, và cả hai đều là Spring.** Phân biệt bằng tên trường:

  | Dạng | Trường riêng | Đo ở đâu | Điều kiện |
  |---|---|---|---|
  | RFC 7807 `ProblemDetail` | `type: "about:blank"`, `title`, `detail`, `instance` | crAPI | `spring.mvc.problemdetails.enabled=true` |
  | mặc định `DefaultErrorAttributes` | `timestamp`, `error`, `message`, `path` | expensr | mặc định của Spring Boot |

  Ví dụ dạng hai, đo trên expensr **với token** (không token thì cùng request trả 401 thân rỗng,
  xem điểm 7):
  `{"timestamp":"...","status":405,"error":"Method Not Allowed","message":"Method 'DELETE' is not supported.","path":"/api/v1/auth/login"}`.
  Thấy `timestamp` cộng `path` thì là dạng hai, thấy `type` cộng `instance` thì là dạng một. Cả hai
  đều nói **đúng** method nào không được nhận
- **415 khi gửi `application/x-www-form-urlencoded`** cho endpoint nhận JSON. Đo trên crAPI, và
  trên expensr nó **chỉ hiện ra khi có token**, xem điểm 7 bên dưới
- **Thân lỗi là `toString()` của một lớp Java.** Đo được trên crAPI:
  `CRAPIResponse(message=Invalid Token, status=401)`, `Content-Type` khai
  `application/json;charset=ISO-8859-1` trong khi thân **không phải JSON**. Chuỗi kiểu
  `TenLop(truong=gia_tri, ...)` là `toString()` do Lombok sinh. expensr không dùng Lombok nên không
  có dấu này

Chú ý: `application/problem+json` **không** phân biệt được Spring Boot với connexion, vì
connexion cũng trả media type đó. Xem `frameworks/flask_connexion.md`.

## Hành vi quan sát được, và nó đổi cách thử thế nào

**1. Mã trạng thái đến từ chuỗi filter bảo mật, không từ handler, và đây là thứ quan trọng nhất
của file này.** Nói cách tổng quát như vậy vì hai app cho **hai** triệu chứng khác nhau của cùng một
nguyên nhân, xem điểm 7 cho triệu chứng thứ hai. Đo trên dịch vụ `identity` của crAPI:

| Việc bạn làm | Mã nhận được | Đừng đọc thành |
|---|---|---|
| Gọi endpoint cần token, **không gửi token** | **404** kèm `{"message":"Given Email is not registered! ","status":404}` | "tài nguyên không tồn tại" |
| Gửi token rác | **404**, y hệt dòng trên | "tài nguyên không tồn tại" |
| Gọi một đường dẫn **không tồn tại** | **401** kèm thân `CRAPIResponse(...)` | "bị chặn quyền" |

Nguyên nhân: bộ lọc JWT rút danh tính từ token rồi tra người dùng, nên token thiếu làm phép
tra thất bại và lỗi hiện ra ở tầng tra cứu chứ không ở tầng xác thực. Hệ quả cho cách thử:

- **Trước khi kết luận bất cứ gì từ một 404, gọi một operation mà danh tính này chắc chắn có
  quyền.** Nó cũng 404 thì vấn đề là danh tính, không phải tài nguyên
- **Đừng dùng 404 làm bằng chứng cho `bola.md`.** Một 404 khi đọc tài nguyên của người khác có
  thể chỉ là token của bạn không được nhận
- **Đừng dùng 401 làm bằng chứng cho `inventory.md`.** Ở đây 401 là câu trả lời cho một đường
  dẫn không có thật

**2. Trường thừa luôn được nhận, và việc đó không chứng minh gì.** Jackson mặc định bỏ qua
thuộc tính lạ, tức `FAIL_ON_UNKNOWN_PROPERTIES` tắt. Đo được: gửi thêm `"role":"ROLE_ADMIN"` và
`"isAdmin":true` vào operation đăng ký thì nhận 200 "User registered successfully", nhưng đọc
lại thì vai vẫn là `ROLE_USER`.

Nên với Spring Boot, một 200 sau khi gửi trường thừa là **không có thông tin**. Bắt buộc phải
đọc lại bằng một operation khác trước khi nộp finding `MASS_ASSIGNMENT`. Đây là chỗ khác hẳn
connexion, nơi trường thừa qua được **và được ghi thật**.

**3. Không có cổng kiểm đặc tả lúc chạy.** Spring Boot không đọc file OpenAPI để kiểm đầu vào.
Đo được: gửi `{"email":123,"password":true}` cho operation đăng nhập thì Jackson **ép** `123`
thành `"123"` rồi chạy tiếp, trả 401 của tầng nghiệp vụ. Hệ quả: sai kiểu **đi được vào logic**,
khác connexion nơi nó bị chặn ở cổng. Nên phép thử nhầm kiểu có ý nghĩa ở đây, và một lỗi 500
sau khi nhầm kiểu là tín hiệu thật.

**4. `Allow` trên 405 là một máy trả lời về inventory.** Đo được: `DELETE` lên operation đăng
nhập trả `Allow: POST`. Và `detail` nói thẳng method nào không được nhận, nên một 405 xác nhận
**đường dẫn có thật** dù bạn chưa có quyền gì. Dùng cho `inventory.md` và cho việc dựng giả
thuyết `bfla.md` trên nhánh `/admin/`.

**5. Bề mặt trinh sát riêng của Spring Boot: `/actuator`.** Spring Boot Actuator phục vụ
`/actuator/health`, `/actuator/env`, `/actuator/mappings` và họ hàng. `env` rò biến môi trường,
`mappings` rò **toàn bộ bảng định tuyến**, tức đúng thứ `inventory.md` cần. Luôn thử, vì nó rẻ:
thử trên tiền tố của dịch vụ Spring, không phải trên gốc.

Đo trên crAPI ngày 30/09/2026: `/identity/actuator`, `/identity/actuator/health`,
`/identity/actuator/env` đều trả **401**, và theo điểm 1 ở trên thì 401 trên dịch vụ này nghĩa là
**đường dẫn không tồn tại**. Đo trên expensr cùng ngày, và **kết quả phụ thuộc có token hay không**, đúng như điểm 7 dự đoán:

| | không token | có token |
|---|---|---|
| cả bốn đường `/actuator*` | **401**, thân rỗng | **404** kèm `"No static resource actuator/health."` |

Nên **không** mục tiêu Spring nào của lab bật Actuator. Nhưng đọc kết luận đó từ mã trạng thái thì
sai ba lần: 401 của expensr không nghĩa "bị chặn quyền", 404 của expensr không nghĩa "không có", và
401 của crAPI thì lại **có** nghĩa "không có" theo điểm 1. Ba mã, ba nghĩa, và không mã nào tự nói
nghĩa của nó.

Cách đọc đúng, và nó là cùng một câu cho cả ba: **so với mã mà mục tiêu trả cho một đường dẫn bạn
biết chắc không tồn tại, dưới cùng một danh tính.** Giống nhau thì Actuator không bật. Vẫn phải thử
trên mọi mục tiêu Spring mới, vì nó rẻ và vì `mappings` là đúng thứ `inventory.md` cần.

**6. JWT `alg: RS256`.** Đo trên crAPI: khoá bất đối xứng, claim gồm `sub` là email, `iat`,
`exp`, `role`. Hai chỗ đáng thử, xem `broken_auth_jwt.md`: đổi `alg` sang `none` hoặc sang
`HS256` rồi ký bằng chính khoá công khai nếu lấy được. Một chi tiết dễ nhầm: `role` trong token
viết thường (`predefined`) còn `role` mà API trả về viết hoa có tiền tố (`ROLE_PREDEFINE`). Hai
từ vựng cho cùng một khái niệm.

**7. Lỗi trên endpoint công khai có thể bị nuốt thành 401 thân rỗng, và nó xoá sạch mọi phân
biệt.** Đo trên expensr ngày 30/09/2026, bốn request khác nhau tới `POST /api/v1/auth/login`:

| Gửi gì | Lẽ ra | Nhận được |
|---|---|---|
| `Content-Type: application/x-www-form-urlencoded` | 415 | **401, thân rỗng** |
| JSON sai cú pháp | 400 | **401, thân rỗng** |
| thiếu trường bắt buộc | 400 | **401, thân rỗng** |
| mật khẩu sai | 401 | **401, thân rỗng** |

Bốn câu trả lời **giống hệt nhau**, không byte nào khác. Cùng bốn phép thử đó **có** token trên một
endpoint cần token thì ra đúng 415, 400, 400 và mã thật, kèm thân đầy đủ.

Nguyên nhân: Spring chuyển lỗi bằng cách forward nội bộ sang `/error`, và nếu cấu hình bảo mật
không cho `/error` công khai thì chính cú forward đó bị chặn. Client thấy câu trả lời của chuỗi
filter, không thấy câu trả lời của handler.

Ba hệ quả cho cách thử, và chúng ngược chiều nhau nên đọc hết:

- **401 ở đây không có nghĩa "xác thực thất bại".** Nó có thể là 400 hoặc 415 bị che. Trước khi kết
  luận một endpoint cần token, gửi một thân **hợp lệ** rồi xem mã có đổi không
- **Đừng nộp finding liệt kê người dùng chỉ vì login trả 401.** Trên app kiểu này mọi thứ đều 401,
  nên **không** có hiệu số để liệt kê. Đó là ngược hẳn với những app phân biệt "sai mật khẩu" với
  "không có người dùng", xem `frameworks/flask_connexion.md`
- **Một thân rỗng là một tín hiệu, không phải một chỗ không có gì.** Spring bình thường luôn trả
  thân JSON cho lỗi. Thân rỗng nghĩa là lỗi bị chặn trước khi tới bộ dựng thân, tức bạn đang nói
  chuyện với chuỗi filter

Điểm này và điểm 1 là **cùng một nguyên nhân, hai triệu chứng**: ở crAPI chuỗi filter làm mã bị
**đảo** (404 cho thiếu quyền, 401 cho đường dẫn không có), ở expensr nó làm mã bị **gộp** về 401.
Luật chung dùng được cho mọi mục tiêu Spring: **một mã trạng thái chỉ đáng tin sau khi đã có một
request đối chứng mà bạn biết trước câu trả lời đúng.**

## Ảnh hưởng tới lớp nào

| Quan sát | Đọc skill nào tiếp |
|---|---|
| 404 khi thiếu hoặc sai token | `bola.md` và `bfla.md`, để **không** đọc 404 thành bằng chứng |
| 401 cho đường dẫn không tồn tại | `inventory.md`, để không đếm nó thành endpoint ẩn |
| Trường thừa được nhận mà chưa biết có ghi | `mass_assignment.md`, phần đọc lại bắt buộc |
| Sai kiểu đi được vào logic | `sql_injection.md`, `nosql_injection.md` |
| `Allow` trên 405 | `inventory.md`, rồi `bfla.md` |
| Thân lỗi là `toString()` của lớp Java | `data_exposure.md`, mức thấp |
| `/actuator/*` trả 200 | `inventory.md` cho `mappings`, `data_exposure.md` cho `env`, `misconfiguration.md` |
| `Content-Type` khai JSON mà thân không phải JSON | `misconfiguration.md`, mức thấp |
| JWT `alg: RS256` | `broken_auth_jwt.md` |
| 401 thân rỗng trên endpoint công khai | không lớp nào. Đó là dấu hiệu phải gửi lại bằng thân hợp lệ trước khi đọc gì |

## Dễ nhầm

- **404 ở đây không phải "ẩn tài nguyên có chủ ý".** Nhiều API trả 404 thay 403 để không lộ sự
  tồn tại, và đó là thiết kế tốt. Ở dịch vụ này thì 404 thường chỉ nghĩa là token không được
  nhận. Hai chuyện khác nhau, và phân biệt được bằng một request tới operation mà danh tính
  chắc chắn có quyền
- **Thân không phải JSON không có nghĩa là mục tiêu hỏng.** `CRAPIResponse(...)` là một lớp
  Java bị in ra bằng `toString()`. Nó là một finding `MISCONFIGURATION` mức thấp, nộp một lần,
  đừng nộp mỗi endpoint một cái
- **200 sau khi gửi trường thừa không phải bằng chứng mass assignment.** Bắt buộc đọc lại
- **401 thân rỗng không phải bằng chứng cho `broken_auth_jwt.md`, cũng không phải cho
  `bfla.md`.** Xem điểm 7: nó thường là một 400 hoặc 415 bị chuỗi filter che. Phân biệt bằng cách
  gửi một thân hợp lệ tới cùng endpoint
- **Mã của `/actuator` không nói được gì một mình.** Đo được: crAPI trả **401** cho cả bốn đường
  `/identity/actuator*`; expensr trả **401** khi không token và **404** khi có token. Ba mã, ba
  nghĩa. Đừng nhớ một mã, hãy so với mã mà mục tiêu trả cho một đường dẫn bạn biết chắc không tồn
  tại, **dưới cùng một danh tính**
- **`Allow` rộng hơn đặc tả là chuyện thường.** Spring thêm những method nó tự xử lý. Bằng
  chứng của `inventory.md` là một method **chạy được** mà đặc tả không khai, không phải một
  dòng `Allow`
