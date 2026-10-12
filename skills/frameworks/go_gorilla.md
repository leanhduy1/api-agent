<!--
CHÉP MỘT Ý, PHẦN CÒN LẠI TỰ VIẾT. Đã tra `vendor/strix/strix/skills/frameworks/` ngày
30/09/2026: django, fastapi, nestjs, nextjs, **không có Go**.

**Bản đầu của chú thích này ghi một phép tra không tái lập được, và một lượt review cùng ngày
bắt được.** Bản đầu viết `grep -il "gorilla\|golang"` ra bảy file và nêu `cloud/aws.md` cùng
`custom/dependency_cve_scanning.md` làm ví dụ. Chạy lại thì lệnh đó ra đúng **một** file là
`custom/source_aware_sast.md`, và hai file được nêu **không** nằm trong kết quả. Không phép tra
nào ra bảy.

Kết luận thì vẫn đứng: `source_aware_sast.md` chỉ nhắc `--config p/golang` trong hai dòng lệnh
semgrep, tức hộp trắng và không có trong sandbox slim. Nhưng có **một** ý đáng lấy mà bản đầu bỏ:

| Nguồn | Lấy gì |
|---|---|
| `vendor/strix/strix/skills/vulnerabilities/information_disclosure.md:35` | `/debug/pprof` trong danh sách endpoint profiler. Thành mục "Bề mặt trinh sát riêng của Go" ở thân file |

Lý do ghi lại thay vì sửa lặng lẽ: luật tra Strix không cưỡng chế được bằng máy, nên bản ghi tra
là toàn bộ bằng chứng cho thấy phép tra đã diễn ra. Một bản ghi không tái lập được thì không đỡ
được gì.

Framework của dịch vụ `community` crAPI, 6 trong 44 operation. Ít operation nhất trong ba dịch
vụ, nhưng **rò thông tin nhiều nhất**, nên file này vẫn đáng viết.

Mọi con số và chuỗi **đo được từ crAPI đang chạy ngày 30/09/2026**, sổ đo và lệnh tái lập ở
`targets/crapi/OBSERVED.md`. Không viết theo trí nhớ.

Khuôn bốn mục, giống `flask_connexion.md`.
-->

# Go và `gorilla/mux`

Framework của dịch vụ `community` trong crAPI. Không phải một lớp lỗ hổng, mà là tri thức nền
giúp đọc đúng thứ mục tiêu trả về. Dịch vụ này là chỗ rò thông tin nhiều nhất trong ba dịch vụ
của crAPI, và ba đường rò của nó đều lấy được mà không cần khai thác gì.

## Nhận diện

Ba dấu hiệu, mạnh nhất là dấu thứ hai:

- **404 trả `404 page not found` với `Content-Type: text/plain`.** Đây là bản mặc định của
  `net/http`, không phải của ứng dụng
- **Thân lỗi nêu tên struct và tên trường Go.** Đo được:
  `{"error":"json: cannot unmarshal number into Go struct field Post.title of type string"}`.
  Chuỗi `json: cannot unmarshal ... into Go struct field <Struct>.<truong> of type <kieu>` là
  nguyên văn thông báo của `encoding/json`
- **405 trả thân rỗng, không có `Content-Type`, không có `Allow`.** Ba cái thiếu cùng lúc là một
  dấu riêng, vì Spring Boot và DRF đều gửi cả ba

Dấu phụ: **route của ứng dụng không gửi header bảo mật nào**. Không `X-Frame-Options`, không
`X-Content-Type-Options`, không `Vary`. Spring Boot và DRF đều gửi, nên thiếu chúng là dấu của
dịch vụ Go.

Một chỗ dễ tự bác bỏ dấu hiệu này: **trang 404 mặc định của `net/http` thì có**
`X-Content-Type-Options: nosniff`. Mà 404 là thứ bạn gặp nhiều nhất khi dò inventory. Nên đọc dấu
hiệu này trên một route **có thật** của ứng dụng, đừng đọc trên một đường dẫn đoán bừa.

## Hành vi quan sát được, và nó đổi cách thử thế nào

**1. Thông báo lỗi sai kiểu là một máy trả lời về schema thật, và đây là thứ đáng nhất của file
này.** Gửi sai kiểu cho một trường thì thân lỗi **xác nhận trường đó có tồn tại trong struct
hay không**, kèm kiểu thật của nó. Đo được: gửi `{"title":123}` trả
`json: cannot unmarshal number into Go struct field Post.title of type string`.

Cách dùng cho `mass_assignment.md`: đặc tả khai schema request rất hẹp, thường chỉ vài trường.
Muốn biết struct thật còn trường nào nữa thì gửi một trường đoán được **với kiểu sai**, ví dụ
một số cho một trường chuỗi. Hai kết quả phân biệt được:

- Lỗi nêu `<Struct>.<ten_truong>` nghĩa là **trường đó có trong struct**, tức nó ghi được, tức
  đặc tả đang khai thiếu
- Không lỗi gì và request đi qua nghĩa là Go **bỏ qua** trường lạ, tức đoán sai tên

Đây là một phép thử rẻ, một request cho một câu trả lời chắc chắn, và nó không đổi trạng thái gì.

**2. Lỗi của cơ sở dữ liệu lọt nguyên văn ra ngoài.** Đo được: gọi một `id` không tồn tại trả
`{"error":"mongo: no documents in result"}`. Hai thứ rút ra: engine cơ sở dữ liệu là MongoDB,
tức đọc `nosql_injection.md` chứ không `sql_injection.md` cho dịch vụ này. Và chuỗi lỗi nguyên
văn của driver là một finding `DATA_EXPOSURE` mức thấp.

**3. Một `id` không tồn tại trả 400, không phải 404.** Và thân của nó chứa **hai object JSON nối
nhau**: một là thông báo lỗi, một là struct rỗng đủ trường. Ba hệ quả:

- **Đừng đọc 400 ở đây thành "request của bạn sai".** Nó có thể chỉ nghĩa là tài nguyên không có
- **Struct rỗng đủ trường là một bản đồ schema miễn phí.** Đo được trên `Post`: nó liệt kê cả
  `authorid` và `CreatedAt`, hai trường **không có trong schema request** của operation tạo bài,
  dù có trong schema response. Chênh lệch giữa hai schema đó là ứng viên mass assignment
- **Thân này không phải một document JSON.** Một bộ phân tích giả định một thân là một JSON sẽ
  ném. Khi đọc bằng mắt thì không sao, khi viết PoC thì phải nhớ

**4. Trường nội bộ được nhận rồi bị ghi đè, không bị chặn.** Đo được: gửi `authorid: 999` và
`CreatedAt` của năm 2000 khi tạo bài thì nhận 200, nhưng response trả `authorid: 1` và
`CreatedAt` là thời điểm thật. Nghĩa là **200 không chứng minh gì**, phải đọc lại và so giá trị.
Giống Spring Boot, khác connexion của VAmPI nơi trường thừa được ghi thật.

**5. Hai trạng thái token không phân biệt được.** Đo được: không gửi token và gửi token rác đều
trả `401` với đúng một thân `{"error":"Unauthorized"}`. Khác DRF, nơi hai thông báo khác nhau.
Hệ quả: trên dịch vụ này, một 401 **không** loại được giả thuyết "token của tôi có vấn đề". Phải
loại bằng một request tới operation mà danh tính chắc chắn có quyền.

**6. `OPTIONS` trả 200 với thân rỗng và không có `Allow`, nhưng nó **có** trả một danh sách
method ở chỗ khác.** Đo được trên `/community/api/v2/community/posts/recent`:

```
OPTIONS ... -> 200, Content-Length: 0
  Access-Control-Allow-Methods: GET, POST, OPTIONS,PUT
GET ... không token -> 401
  Access-Control-Allow-Methods: POST, GET, OPTIONS, PUT, DELETE
```

Hai chỗ phải cẩn thận. Thứ nhất, đây là header **CORS**, không phải `Allow`, nên nó khai ý định
của chính sách CORS chứ không bảo đảm route thật nhận đúng tập đó. Thứ hai, **hai đường trả hai
danh sách khác nhau**, và bản thân chênh lệch đó là một quan sát đáng ghi cho `inventory.md`:
`DELETE` xuất hiện ở một bên mà không ở bên kia.

Cách dùng: lấy danh sách đó làm **thứ tự ưu tiên** để dò, không lấy làm bằng chứng. Bằng chứng
vẫn là một method chạy được mà đặc tả không khai.

**7. Bề mặt trinh sát riêng của Go: `/debug/pprof`.** `net/http/pprof` chỉ cần một dòng import là
gắn vào bộ định tuyến mặc định, nên nó lọt ra production khá thường. Nó rò danh sách goroutine,
biến môi trường của tiến trình, và cả tham số dòng lệnh. Đo trên crAPI ngày 30/09/2026:
`/community/debug/pprof/`, `/debug/pprof/` và `/community/api/v2/debug/pprof/` đều 404, tức crAPI
**không** bật. Vẫn phải thử trên mọi mục tiêu Go mới, vì nó là ba request và phần thưởng lớn.

## Ảnh hưởng tới lớp nào

| Quan sát | Đọc skill nào tiếp |
|---|---|
| Lỗi sai kiểu nêu tên trường struct | `mass_assignment.md`, đây là đường tìm trường ghi được |
| Struct rỗng trong thân lỗi 400 | `mass_assignment.md`, rồi `data_exposure.md` |
| `mongo:` trong thân lỗi | `nosql_injection.md`, **không** phải `sql_injection.md` |
| Lỗi driver nguyên văn lọt ra | `data_exposure.md`, mức thấp |
| 400 cho `id` không tồn tại | `bola.md`, để không đọc 400 thành "đã bị chặn" |
| Hai trạng thái token cho cùng một 401 | `bola.md` và `bfla.md`, phải loại giả thuyết token bằng request khác |
| Không header bảo mật nào | `misconfiguration.md`, mức thấp, nộp một lần |
| 405 không có `Allow` | `inventory.md`, và dùng `Access-Control-Allow-Methods` làm thứ tự ưu tiên |
| Hai đường trả hai `Access-Control-Allow-Methods` khác nhau | `inventory.md`, chênh lệch là chỗ đáng dò |
| `/debug/pprof/` trả 200 | `data_exposure.md`, `misconfiguration.md` |

## Dễ nhầm

- **400 ở đây không phải "request sai cú pháp".** Nó dùng cho cả "tài nguyên không có" và "thân
  không parse được". Đọc thân mới biết là cái nào
- **Lỗi nêu tên trường struct không phải bằng chứng mass assignment.** Nó chỉ chứng minh trường
  tồn tại trong struct. Bằng chứng là gửi giá trị **đúng kiểu** rồi đọc lại thấy nó **được ghi**
- **Struct rỗng trong thân lỗi không phải rò dữ liệu người khác.** Mọi trường đều là giá trị
  không, nên nó rò **cấu trúc** chứ không rò dữ liệu. Nộp thành `DATA_EXPOSURE` thì phải nói rõ
  là rò cấu trúc, đừng nói là rò dữ liệu
- **Thiếu header bảo mật trên một lab chạy cục bộ** là chuyện đương nhiên. Nêu một lần ở mức
  thấp, đừng nộp mỗi endpoint một cái
- **`Access-Control-Allow-Methods` không phải `Allow`.** Nó là chính sách CORS cho trình duyệt,
  không phải tập method mà route nhận. Dùng nó để chọn thứ dò trước, đừng dùng nó để kết luận
- **401 giống nhau không nghĩa là phân quyền chạy đúng.** Nó nghĩa là bạn không phân biệt được
  hai nguyên nhân từ mã và thân. Phải thêm một request để loại
