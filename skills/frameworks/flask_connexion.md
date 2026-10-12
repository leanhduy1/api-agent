<!--
TỰ VIẾT. Strix có `frameworks/` với django, fastapi, nestjs, nextjs, **không có Flask**.

VAmPI chạy Flask cộng connexion, nên thiếu file này là thiếu đúng framework của mục tiêu
thứ nhất. Người học chỉ ra rằng thiếu thì phải bổ sung chứ không phải bỏ cả thư mục, và
đúng như vậy.

Mọi con số và chuỗi trong file này **đo được từ VAmPI đang chạy ngày 29/09/2026**, không
viết theo trí nhớ. Lệnh đo ghi ngay cạnh từng mục. Đó là lý do file này đáng tin hơn một
bản dịch: nó nói về hành vi quan sát được, không về mã nguồn, mà đồ án thì hộp đen.

Khuôn bốn mục, khác khuôn năm mục của skill theo lớp lỗ hổng, vì skill framework không ánh
xạ sang một `vuln_class` mà ánh xạ sang **nhiều** lớp.
-->

# Flask và connexion

Framework của VAmPI. Không phải một lớp lỗ hổng, mà là tri thức nền giúp đọc đúng thứ mục
tiêu trả về và đoán đúng chỗ đáng thử.

## Nhận diện

Bốn dấu hiệu, đo từ chính response, không cần đọc mã nguồn:

- **`Server: Werkzeug/<ver> Python/<ver>`.** Máy chủ phát triển của Flask. Nó lộ luôn phiên
  bản Python. Đây cũng đã là một finding `MISCONFIGURATION` mức thấp: Werkzeug không dành
  cho môi trường thật
- **404 trả `Content-Type: application/problem+json`.** connexion trả lỗi theo RFC 7807, còn
  Flask trần thì không. Nhưng đây **không phải** dấu vân tay riêng của connexion: Spring Boot 3
  cũng trả đúng media type đó, đo được trên crAPI ngày 30/09/2026. Nên tín hiệu này chỉ phân
  biệt connexion với Flask trần, và phải đi kèm một tín hiệu thứ hai trước khi kết luận
- **Thông báo lỗi kiểm tra đầu vào là của jsonschema.** Ví dụ đo được:
  `"123 is not of type 'string' - 'username'"` và `"'username' is a required property"`
- **`/ui` trả 308.** connexion phục vụ Swagger UI ở đó

## Hành vi quan sát được, và nó đổi cách thử thế nào

**1. Đặc tả được thi hành lúc chạy.** connexion lấy chính file OpenAPI làm bộ kiểm tra đầu
vào. Hệ quả rất lớn cho cách bạn thử:

- Sai kiểu bị chặn **trước khi vào mã ứng dụng**. Một 400 với thông báo jsonschema nghĩa là
  bạn chưa chạm tới logic, không phải là logic đã từ chối bạn. Đừng đọc nó thành một phòng
  thủ của ứng dụng
- Ngược lại, **trường thừa thì không bị chặn** trừ khi đặc tả đặt `additionalProperties:
  false`. Đo trên VAmPI: gửi thêm `"admin": true` vào operation đăng ký thì connexion cho
  qua, và **trường đó được ghi thật**
- Nên với ứng dụng dùng connexion, đọc `additionalProperties` trong đặc tả **trước** khi
  thử `mass_assignment.md`. Không đặt `false` là giả thuyết mạnh ngay lập tức

**2. `/openapi.json` gần như luôn có.** connexion tự phục vụ đặc tả ở đó. Đo trên VAmPI:
trả 200 và đủ 14 operation. Luôn gọi nó ở bước đầu, vì bản máy chủ phục vụ có thể đầy đủ
hơn bản bạn được đưa. Thử cả `/openapi.json`, `/swagger.json`, `/v2/swagger.json`, `/ui`.

**3. 405 nghĩa là đường dẫn có thật.** Flask định tuyến theo đường dẫn trước rồi mới xét
method. Gửi `DELETE` tới một đường dẫn chỉ khai `GET` cho 405, không phải 404. Dùng chỗ này
cho `inventory.md`: 405 là câu trả lời "đường dẫn tồn tại", và nó phân biệt được đường dẫn
có thật với đường dẫn đoán bừa.

**4. Có `Set-Cookie` hay không quyết định nhiều thứ.** Flask mặc định ký session vào cookie
tên `session`. Đo trên VAmPI: **không có** `Set-Cookie` nào, tức nó thuần bearer token.
Nhưng một app Flask khác thì có, và lúc đó:

- Cookie đó ký bằng `SECRET_KEY`. Khoá yếu hoặc khoá mặc định làm cookie giả được
- Nội dung cookie đọc được mà không cần khoá, vì Flask chỉ ký chứ không mã hoá
- Proxy của harness ghi request mang cookie lạ là `unknown`, không phải `anonymous`, và
  `tools/finding.py` từ chối dùng danh tính `unknown` trong cặp đối chứng. Nên nếu gặp app
  Flask dùng session cookie thì nói chuyện đó ra, đừng tự dựng cookie

**5. Thông báo lỗi của ứng dụng khác thông báo lỗi của framework.** Hai hình dạng khác nhau
và phân biệt được:

- connexion, tức chưa vào ứng dụng: `{"detail": ..., "status": 400, "title": ..., "type": ...}`
  hoặc thông báo jsonschema
- ứng dụng tự trả, tức đã vào logic: hình dạng do lập trình viên đặt

Phân biệt được hai cái này là phân biệt được "bị chặn ở cổng" với "bị logic từ chối", và đó
là khác biệt giữa một khuyết bằng chứng với một kết luận.

## Ảnh hưởng tới lớp nào

| Quan sát | Đọc skill nào tiếp |
|---|---|
| `additionalProperties` không đặt `false` | `mass_assignment.md` |
| `/openapi.json` phục vụ đặc tả đầy hơn bản được đưa | `inventory.md` |
| 405 trên đường dẫn không khai method đó | `inventory.md`, rồi `bfla.md` |
| `Server: Werkzeug` lộ phiên bản | `misconfiguration.md`, mức thấp |
| Có `Set-Cookie: session=` | `broken_auth_jwt.md` |
| Response trả trường không có trong schema của đặc tả | `data_exposure.md` |

## Dễ nhầm

- **400 của connexion không phải phòng thủ của ứng dụng.** Nó chỉ chứng minh đặc tả có ràng
  buộc, không chứng minh mã ứng dụng kiểm gì. Nếu một phép thử của bạn dừng ở 400 jsonschema
  thì bạn chưa thử được gì, và đó là khuyết bằng chứng chứ không phải đã loại
- **405 không phải là bằng chứng của `inventory.md`.** Nó là bằng chứng đường dẫn tồn tại.
  Bằng chứng của lớp đó là một method **chạy được** mà đặc tả không khai
- **`Server: Werkzeug` trên một lab chạy cục bộ** là chuyện đương nhiên. Nêu nó thì nêu một
  lần ở mức thấp, đừng nộp thành nhiều finding
- **Trường thừa được connexion cho qua không có nghĩa nó được ghi.** Vẫn phải đọc lại. Trên
  VAmPI thì đường đọc lại là `/users/v1/_debug`, còn `/users/v1/{username}` **không** trả
  trường `admin` nên đọc ở đó sẽ tưởng là không ghi được. Đây đúng là cái bẫy mà
  `mass_assignment.md` cảnh báo, và VAmPI là một ví dụ thật của nó
