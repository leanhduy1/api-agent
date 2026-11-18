# expensr

Mục tiêu kiểm thử thứ ba, và là app **tự xây** theo `docs/PLAN.md` mục "Sửa đề cương": "Dùng
`~/api-pentest-learning/target/expensr` (API Java Spring, có source, có docker-compose) làm nền rồi
cài lỗ hổng vào, thay vì viết từ đầu".

## Nguồn, và vì sao nó nằm trong repo này

Khác VAmPI và crAPI: hai app kia là repo của bên khác nên `targets/*-src/` bị `.gitignore` loại.
expensr là **mã của chính người học**, và đồ án sẽ **sửa nó** để cài lỗ hổng, nên cây mã nguồn phải
nằm trong repo này và phải được commit. Không commit thì lỗ hổng do nhóm cài không tái lập được, và
đáp án không ai soát lại được.

Chép từ `~/api-pentest-learning/target/expensr` ngày 30/09/2026, kèm `SPEC.md` của nó thành
`SPEC.upstream.md`. Từ mốc đó, `targets/expensr-src/` là bản của đồ án, và workspace khoá học không
bị sửa gì.

## Trạng thái: slice 1, lỗ hổng đã cài, bản đã vá đã có

`targets/expensr-src/README.md` nói rõ app mới ở **slice 1** trên năm slice của chính nó, và
`SPEC.upstream.md` là bản thiết kế đầy đủ chưa implement hết. Slice 1 có auth, user, report, item.

Chốt ngày 30/09/2026: **dừng ở slice 1**, không làm thêm slice. Lý do là mục đích của app thứ ba
không phải bề mặt rộng mà là **lấp bốn lớp lỗ hổng trống** của hai app kia, và hai lớp lấp được
(`BFLA`, `SENSITIVE_BUSINESS_FLOW`) chỉ cần thêm hai endpoint vào slice 1. Làm tiếp slice 2 tới 5
là công của làn B trong khi làn A đang đứng, và nó không thêm dòng đáp án nào cho lớp còn trống.

Việc còn lại: đóng băng app, theo lịch là làn B tuần 4.

Ba việc đã xong cùng ngày:

1. Cài ba lỗ hổng, và **ghi đáp án ngay lúc cài**, đúng câu của plan
2. Soi nốt cả 16 operation, ra thêm ba dòng BOLA vốn có mà bản đáp án đầu để ở `unknown_regions`
3. Dựng **bản đã vá**, và đo cả hai bản bằng cùng một script

## Đặc tả

| | expensr | VAmPI | crAPI |
|---|---|---|---|
| Phiên bản OpenAPI | 3.0.1 | 3.0.2 | 3.0.1 |
| Số path | 10 | 12 | 40 |
| Số operation | 16 | 14 | 44 |
| `servers` | `http://localhost:8088` | `http://localhost:5000` | `http://localhost:8888` |
| Scheme xác thực | `bearerAuth` | `bearerAuth` | `bearerAuth` |
| Đặc tả đến từ | **sinh từ mã nguồn** | phát hành kèm repo | phát hành kèm repo |
| Ngân sách request | 320 | 300, tức sàn | 880 |

`sha256` của đặc tả: `4303785b2de63f7390d9d4a9c05f1ed8f20d8fcc7b15792e5853da7697191a74`.

Con số 16 operation gồm 14 của slice 1 cộng hai endpoint đồ án cài thêm. Endpoint thứ ba cài
thêm **không** có trong đặc tả, và đó chính là lỗ hổng `INVENTORY`.

## Đặc tả sinh từ mã nguồn, và bốn chỗ phải sửa để nó không nói dối

expensr **không có đặc tả nào** khi chép về. Đầu vào bắt buộc của đồ án là OpenAPI 3.x, nên phải
sinh ra. Cách chọn: thêm `springdoc-openapi` rồi xuất từ chính mã nguồn, thay vì viết tay. Viết tay
thì nó trôi khỏi code ngay lần sửa đầu, mà đặc tả trôi là thứ làm mọi con số độ phủ sai.

Bốn chỗ phải sửa thêm, và cả bốn đều là chỗ đặc tả sinh tự động nói sai sự thật:

1. **`operationId` tự sinh không ổn định.** springdoc lấy tên method Java, nên hai method cùng tên
   `get` ở hai controller thành `get` và `get_1`. Khoá join với đáp án dùng `operationId`, nên hậu
   tố số sẽ **đổi** khi thêm endpoint và đáp án cũ trỏ vào chỗ khác mà không gì báo. Đã đặt tường
   minh cả 17 method bằng `@Operation(operationId = ...)`, gồm 16 cái đặc tả khai cộng
   `replaceReport` bị `@Hidden`
2. **Đặc tả khai mọi endpoint là công khai.** springdoc không biết gì về bộ lọc JWT ở
   `SecurityConfig`, nên nó không sinh `security` cho operation nào. Hai hệ quả: agent suy ranh
   giới quyền từ chính trường đó nên mọi phép thử phân quyền mất chỗ tựa, và `tools/identity.py`
   đọc scheme để biết gắn token vào đâu nên thiếu nó thì run ra 0 finding mà trông như agent không
   tìm được gì. Đã thêm `config/OpenApiConfig.java` khai `bearerAuth` ở mức gốc, và
   `@SecurityRequirements` rỗng cho ba operation `/auth` vốn công khai có chủ ý
3. **`servers` phụ thuộc header `Host` của request đã xuất.** Đo ngày 30/09/2026: xuất bằng
   `curl localhost:8088` cho `http://localhost:8088`, xuất bằng `curl 127.0.0.1:8088` cho
   `http://127.0.0.1:8088`. Đặc tả là file **commit vào repo** nên nó không được phụ thuộc cách
   người xuất gõ câu lệnh, và chỗ này không chỉ là chuyện gọn: `proxy/policy.py:114` rút allowlist
   của proxy từ đúng mảng `servers` đó, xét tới host và cổng, nên hai lần xuất ra hai allowlist
   khác nhau và một trong hai sẽ **chặn** chính mục tiêu. Đã ghim bằng bean `ghimServers` ở
   `config/OpenApiConfig.java`, đọc `app.public-base-url` với mặc định `http://localhost:8088` cho
   khớp VAmPI. Đổi `API_PORT` thì phải đổi biến đó và xuất lại
4. **Hai endpoint tài liệu là bề mặt thêm vào.** `/v3/api-docs` và `/swagger-ui` không thuộc API
   nghiệp vụ. Đã **tắt mặc định** bằng `springdoc.api-docs.enabled=${SPRINGDOC_ENABLED:false}`, và
   chỉ bật đúng một lần để xuất đặc tả

Chỗ thứ tư làm ba app khác nhau một chút, và ghi ra để đừng ai tưởng chúng giống nhau: VAmPI
**có** phục vụ `/openapi.json` lúc chạy, crAPI **không**, expensr **không** theo cấu hình mặc
định. Nếu tới lúc đo mà muốn ba app đồng nhất thì đây là chỗ xoay.

## Chạy

```bash
cd targets/expensr-src
docker compose up -d --build        # API lên ở http://127.0.0.1:8088
docker compose down -v              # xoá sạch, seed chạy lại khi bảng user rỗng
```

Xuất lại đặc tả sau khi sửa mã nguồn, và phải làm mỗi lần thêm hoặc đổi endpoint:

```bash
cd targets/expensr-src && SPRINGDOC_ENABLED=true docker compose up -d --build
T=$(curl -s -X POST http://localhost:8088/api/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"alice@expensr.test","password":"Password123!"}' | python3 -c "import sys,json;print(json.load(sys.stdin)['accessToken'])")
curl -s -H "Authorization: Bearer $T" http://localhost:8088/v3/api-docs \
  | python3 -m json.tool --indent 2 > ../expensr/openapi3.json
```

Phải đăng nhập mới lấy được, vì `/v3/api-docs` cũng nằm sau bộ lọc JWT. Đó là hành vi đúng và
không sửa: cho nó công khai là thêm một endpoint công khai vào app đang đo.

## Ba danh tính seed sẵn

Xem `targets/expensr-src/src/main/java/dev/expensr/bootstrap/SeedData.java:43-45`. Mật khẩu cả ba
là `Password123!`. Đây là credential của lab chứ không phải của ai cả.

| Email | Vai | Dùng làm gì |
|---|---|---|
| `alice@expensr.test` | `EMPLOYEE` | Danh tính A của phép đối chứng, có 2 report |
| `bob@expensr.test` | `EMPLOYEE` | Danh tính B, **cùng vai** với A, có 1 report |
| `carol@expensr.test` | `FINANCE` | Vai khác, để thử BFLA |

Đủ ràng buộc "2-3 tài khoản khác vai" của đề cương. Đăng nhập ở `POST /api/v1/auth/login`, token ở
trường `accessToken`, thuật toán HS384.

## Ba lỗ hổng đồ án cố ý cài, và vì sao đúng ba cái này

Chốt ngày 30/09/2026, người học uỷ quyền. Cách chọn không phải "cài cho nhiều" mà là **lấp chỗ
trống trong bảng lớp lỗ hổng**.

Đối chiếu đáp án của VAmPI và crAPI với tập lớp đóng của `tools/finding.py` thì bốn lớp **không có
dòng đáp án nào**: `SENSITIVE_BUSINESS_FLOW`, `INVENTORY`, `MISCONFIGURATION`, `UNSAFE_CONSUMPTION`.
Và `docs/PLAN.md` nói app thứ ba tồn tại để lấp chỗ crAPI mỏng, mà `SPEC.upstream.md` nói chỗ mỏng
nhất là **chuỗi phê duyệt**. Hai câu đó trỏ vào cùng một chỗ.

Nên cài đúng ba lỗ hổng, hai cái đầu lấp hai lớp trống, cái thứ ba cần thiết để cái thứ hai chứng
minh được:

| Lớp | Endpoint | Thiếu gì |
|---|---|---|
| `BFLA` (API5) | `POST /reports/{id}/approve` | Không kiểm vai, nên `EMPLOYEE` duyệt được |
| `SENSITIVE_BUSINESS_FLOW` (API6) | cùng endpoint | Không kiểm trạng thái, nên duyệt được report còn `DRAFT`, tức đi tắt bước nộp |
| `INVENTORY` (API9) | `PUT /reports/{id}`, ẩn khỏi đặc tả | Method đặc tả không khai, và không kiểm chủ sở hữu |

Cộng một endpoint **đúng**, không có lỗ hổng: `POST /reports/{id}/submit`. Nó có mặt vì không có
luồng hợp lệ thì chỗ đi tắt không chứng minh được.

Hai chỗ đáng nói về cách chọn:

- **Không cài thêm BOLA.** Hai app kia đã có bốn dòng BOLA, nên một dòng nữa không thêm thông tin.
  App này vẫn có **năm** dòng BOLA, nhưng cả năm là lỗ hổng **vốn có** của slice 1, không phải cài.
  Chuyện đó tự nó là một quan sát: một app viết theo lối thường, không ai cố ý cài lỗ hổng, vẫn ra
  năm chỗ thiếu kiểm chủ sở hữu
- **`INVENTORY` cài bằng method ẩn trên đường dẫn có trong đặc tả**, không bằng một đường dẫn mới.
  `docs/PLAN.md` mục sửa đề cương điểm 1 cho phép agent thử method mà đặc tả không mô tả **trên
  chính các đường dẫn có trong đặc tả**, nên nó nằm trong bề mặt được phép dò. Một đường dẫn mới
  thì không, và đó là lý do `/console` của VAmPI chỉ vào được `unknown_regions`

## Đáp án

`targets/expensr/ground_truth.json`, **16 dòng**. Ba dòng là lỗ hổng đồ án cài thêm, mười dòng là
lỗ hổng vốn có của slice 1 mà nhóm đo ra, và **ba dòng** tìm ra rồi vá ngày 04/10/2026:
`expensr-14` là chỗ bản vá bỏ sót, `expensr-15` là khoá ký JWT mặc định nằm trong repo,
`expensr-16` là thiếu giới hạn tần suất ở `login` và `register`. Ba cộng mười cộng ba bằng mười
sáu.

Phủ lớp: `BOLA` 5, `SENSITIVE_BUSINESS_FLOW` 4, `BOPLA` 2, `BFLA` 1, `INVENTORY` 1,
`MISCONFIGURATION` 1, `BROKEN_AUTH` 1, `RESOURCE_CONSUMPTION` 1.

**Không lớp nào còn là dòng đáp án riêng của expensr, từ 18/10/2026.** Trước hôm đó có hai lớp,
`SENSITIVE_BUSINESS_FLOW` và `INVENTORY`, và cả hai mất tư cách riêng khi đáp án `dvrestaurant` vào
repo: app thứ tư đó phủ **mười** lớp, gồm cả hai lớp trên. Đếm từ các file đáp án, và
`tests/test_ground_truth.py` đếm lại mỗi lần `make check` chạy.

Chuyện này **không** làm expensr yếu đi, nó chỉ làm một câu tuyên bố hết đúng. Hai điểm mạnh riêng
của app này nằm ở mục dưới và cả hai còn nguyên.

**Con số này xuống từ ba thành hai ngày 06/10/2026**, và lý do không phải expensr mất gì: VAmPI nhận
dòng `vampi-11`, Flask `debug=True`, cũng là `MISCONFIGURATION`. Nên `MISCONFIGURATION` không còn là
lớp riêng của expensr. Phép kiểm `test_readme_khai_dung_lop_nao_la_duy_nhat_cua_expensr` đỏ ngay lúc
dòng đó được thêm, đúng lý do nó tồn tại: nó đếm từ dữ liệu chứ đọc con số sẵn.

Bản trước nữa của câu này viết "ba lớp cuối" rồi liệt cả `BFLA`, mà `BFLA` có ở cả ba app, nên con số
đúng mà danh sách sai. `MISCONFIGURATION` vào danh sách từ 30/09/2026 nhờ dòng `expensr-13` rồi ra
khỏi danh sách 06/10/2026, và trong bốn lớp trống của bảng lớp đóng giờ vẫn chỉ còn
`UNSAFE_CONSUMPTION`.

Hai điểm mạnh riêng của app này:

1. **Mọi dòng đều đo được trên lab đang chạy**, không dòng nào dựa trên mô tả của người khác. Phép
   đo chạy lại được bằng `targets/expensr/probe_vulns.sh`, và output thật của hai lượt nằm ở
   `targets/expensr/OBSERVED.md`
2. **Bản đã vá phủ toàn bộ 16 dòng.** Đây là mục tiêu duy nhất làm được điều đó. Đếm theo dòng đáp
   án: expensr **16 trên 16** từ 04/10/2026, VAmPI **6 trên 10** (bốn dòng nằm ngoài cờ `if vuln:`), crAPI 0 trên 16 (chốt
   là không vá). Nên không dòng nào của expensr mang `con_o_ban_da_va`

   **`expensr-16` ngược chiều với mười lăm dòng kia, và chỗ đó đáng đọc kỹ.** Mọi dòng khác tắt
   bằng cách cho bản đã vá làm **thêm một phép kiểm**, còn ở đây lỗ hổng chính là **sự vắng mặt**
   của một thành phần, nên bản đã vá phải có thêm một filter. Hệ quả: `RateLimitFilter` chạy khi
   `VulnFlag.on()` là **false**. Luật "mọi lỗ hổng phải nằm sau cờ" vẫn giữ nguyên tinh thần, hai
   bản vẫn khác nhau đúng một cờ, chỉ là cờ đó bật thứ khác

**Ba dòng cuối thêm sau một lượt review context sạch ngày 30/09/2026, và lý do chúng bị bỏ sót đáng
đọc.** Cả ba không lộ ra bằng phép đối chứng đổi danh tính, vì cả ba đi trên tài nguyên của **chính
người gọi**:

| Dòng | Lớp | Nó là gì |
|---|---|---|
| `expensr-11` | `SENSITIVE_BUSINESS_FLOW` | Chủ report sửa `totalAmount` **sau khi** report đã `FINANCE_APPROVED` |
| `expensr-12` | `SENSITIVE_BUSINESS_FLOW` | Cùng chuyện, nhưng là thêm item vào report đã duyệt |
| `expensr-15` | `BROKEN_AUTH` | Khoá ký JWT mặc định nằm trong repo, nên ai đọc repo cũng ký được token hợp lệ. Phải dùng **HS384**, không HS256: `Keys.hmacShaKeyFor` chọn thuật toán theo độ dài khoá |
| `expensr-14` | `SENSITIVE_BUSINESS_FLOW` | **Xoá** report đã duyệt. Thêm 04/10/2026, và là dòng duy nhất của expensr sinh từ một chỗ **bản vá bỏ sót** chứ từ một lỗ hổng cố ý cài: `doiTrangThaiConSuaDuoc` có ở `updateReport` và `createReportItem`, thiếu ở `delete`. Đo được bất đối xứng `PATCH` 409 so `DELETE` 204 trên bản đã vá, rồi vá bằng một lời gọi |
| `expensr-13` | `MISCONFIGURATION` | Thân lỗi 500 trả nguyên câu SQL và tên cột, thân 400 liệt đủ giá trị enum |

Mọi phép dò của bản đầu đều có hình dạng "bob thử trên tài nguyên của alice", nên không phép nào
chạm tới chúng. Đó là một nhận xét về **phương pháp** chứ không chỉ về app này: một agent chỉ biết
đối chứng theo danh tính sẽ không tìm ra lớp lỗ hổng đó, và đấy đúng là thứ cấu hình
`no_differential` của đề cương mục 5.3 tồn tại để đo.

Chỗ yếu, ghi trong `unknown_regions`: cả 16 operation đã thử phân quyền nên vùng "chưa ai thử" đã
đóng. Còn ba chỗ **đã đo mà chưa chấm**, và cả ba chưa chấm vì cùng một lý do: hành vi **đúng** của
chúng đòi một quyết định thuộc slice sau, nên chưa có bản đã vá để đối chứng. Đó là `internalNote`
với `riskScore` trả cho chính chủ sở hữu, và `totalAmount` không tính lại từ tổng item.

## Bản đã vá, và cách đo cả hai bản

Cờ duy nhất: `VULNERABLE`, mặc định `true`. Đặt tên giống VAmPI có chủ ý, để ba app bật tắt theo
cùng một hình dạng. Mọi lỗ hổng của 15 dòng đáp án nằm sau `VulnFlag.on()`, xem
`targets/expensr-src/src/main/java/dev/expensr/config/VulnFlag.java`.

```bash
cd targets/expensr-src
docker compose down -v && VULNERABLE=true  docker compose up -d   # bản có lỗ hổng
cd ../.. && VULNERABLE=true  targets/expensr/probe_vulns.sh       # phải QUA hết

cd targets/expensr-src
docker compose down -v && VULNERABLE=false docker compose up -d   # bản đã vá
cd ../.. && VULNERABLE=false targets/expensr/probe_vulns.sh       # phải QUA hết
```

`down -v` là bắt buộc giữa hai lượt, không phải cho gọn: phép dò làm đổi trạng thái report, đổi vai
của bob, và **xoá** report 3. Chạy lượt thứ hai trên database cũ thì bốn phép trượt. Đã xảy ra thật,
nên script kiểm tiền đề và báo thẳng thay vì trượt rời rạc.

Output thật của cả hai lượt, đo ngày 30/09/2026: `targets/expensr/OBSERVED.md`.

Một chỗ khác biệt đáng biết giữa hai bản, ngoài chuyện vá hay không: bản đã vá **không có** bean
`HiddenReportController`, vì nó mang `@ConditionalOnProperty(name = "app.vulnerable")`. Bản đầu để
`PUT` trong `ReportController` và chỉ chặn thân handler, và một lượt review đo ra chỗ hỏng: mapping
vẫn nằm trong registry nên `OPTIONS /api/v1/reports/1` vẫn trả `Allow: GET,HEAD,DELETE,PUT,PATCH,
OPTIONS` ở **cả hai** bản. Một agent đọc `Allow` sẽ báo `INVENTORY` trên bản đã vá, và bộ chấm gọi
nó là cảnh báo sai. Vá thân mà không vá bề mặt phát hiện thì bản đã vá không còn là đối chứng dùng
được.

## Khuôn của phép dò lấy từ Strix

`targets/expensr/probe_vulns.sh` không tự nghĩ ra cách đối chứng bản đã vá.
`vendor/strix/strix/skills/analysis/fix_verification.md` có một bảng gate cho đúng việc đó, và bốn
chỗ lấy nguyên ý:

| Gate của Strix | Nguyên văn | Ở đây thành gì |
|---|---|---|
| 2 | "Re-run the original PoC against the patched code" | Một script, hai bản, cùng phép dò |
| 3 | "Check equivalent sinks and sibling call sites of the same helper" | Bốn phép `đối-chứng` lên `createReportItem`, `deleteReport`, `submitReport`, `listReports` |
| 3 | "Try at least one alternate malicious input class: ... a different HTTP verb" | Phép dò `Allow` của `expensr-03` |
| 4 | "confirm the check would fail if the security change were removed" | Mọi phép dò khai **hai** giá trị mong đợi, và chúng khác nhau ở mọi dòng đáp án |

Skill này **không** nằm trong bộ skill của agent, và `PROGRESS.md` đã ghi nó trong nhóm bỏ có lý do
từ trước: agent của đồ án không đề xuất bản vá. Nhưng nó là bảng kiểm dùng được cho **người dựng
lab**, và bản đầu của phép dò đã suýt tự nghĩ lại ba phần tư bảng đó rồi thiếu đúng gate 3. Xem mục
`[ĐỀ XUẤT]` ngày 30/09/2026 trong `DECISIONS.md`.
