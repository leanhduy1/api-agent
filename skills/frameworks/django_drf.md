<!--
CHÉP Ý TƯỞNG, VIẾT LẠI. Đã tra `vendor/strix/strix/skills/frameworks/django.md` (214 dòng)
ngày 30/09/2026. Đây là file framework duy nhất của Strix khớp một mục tiêu của đồ án, vì dịch
vụ `workshop` của crAPI chạy Django cộng DRF.

Lấy bốn ý, và chúng thành bốn gạch đầu dòng ở mục "Bốn chỗ đáng thử" của thân file. Ánh xạ
sang nguồn, ghi ở đây chứ **không** ghi trong thân file, vì `tools/prompt.py` chỉ gỡ chú thích
HTML: để chuỗi `vendor/strix` lọt vào thân là để model đọc một đoạn nói về chỗ mình khác Strix
chỗ nào, và trả tiền token cho nó mỗi run.

| Ý trong thân file | Nguồn |
|---|---|
| `permission_classes` thiếu theo từng action | `vendor/strix/strix/skills/frameworks/django.md:62-66`, mục "Permission Class Gaps" |
| Serializer trả và nhận trường không khai | cùng file `:112-116`, mục "DRF Serializers" |
| `?ordering=` không có danh sách trắng | cùng file `:88-90`, mục "DRF Filter Backends" |
| API phiên bản cũ yếu hơn | cùng file `:158`, mục "Bypass Techniques" |

Bốn ý đó là hộp đen quan sát được nên dùng được ở đây.

Bỏ phần lớn còn lại, vì nó giải một bài toán khác: CSRF với session cookie, template và SSTI,
`/admin/`, Django Channels và WebSocket, `SECRET_KEY` ký cookie, cộng cả mục Tooling khuyên
`semgrep`, `bandit`, `pip-audit`, `ast-grep`. Đồ án là hộp đen trên một API JSON dùng bearer
token, và sandbox slim không có công cụ nào trong số đó. Đây là ví dụ của mục "Strix giải một
bài toán khác" trong `CLAUDE.md`.

Mọi con số và chuỗi **đo được từ crAPI đang chạy ngày 30/09/2026**, sổ đo ở
`targets/crapi/OBSERVED.md`. Phần lấy từ Strix là **ý**, không phải số.

Khuôn bốn mục, giống `flask_connexion.md`.
-->

# Django REST Framework

Framework của dịch vụ `workshop` trong crAPI, 16 trong 44 operation. Không phải một lớp lỗ
hổng, mà là tri thức nền giúp đọc đúng thứ mục tiêu trả về và biết chỗ nào đáng thử.

## Nhận diện

**Header `Server` không dùng được** nếu có proxy đứng trước, đo trên crAPI là
`openresty/1.27.1.2` cho cả ba dịch vụ. Bốn dấu hiệu dùng được:

- **404 trả thân HTML** với `Content-Type: text/html`, nội dung là trang "Not Found" của
  Django. Một trang HTML trên một API JSON nghĩa là Django không định tuyến được
- **`Vary: origin, Cookie`** trên response của view có xác thực, đúng một dòng như vậy. `Cookie`
  xuất hiện vì DRF khai session authentication trong danh sách, dù mục tiêu dùng bearer token.
  Đây là dòng đáng dùng nhất, vì Spring Boot gửi `Vary` thành ba dòng riêng và không có `Cookie`.
  Còn `X-Frame-Options` với `X-Content-Type-Options` thì **cả hai framework đều gửi**, nên chúng
  không phân biệt được
- **405 trả `{"detail":"Method \"DELETE\" not allowed."}`.** Khoá `detail` cộng dấu ngoặc kép
  quanh tên method là khuôn của `rest_framework.exceptions`
- **`OPTIONS` trả metadata.** Đo được:
  `{"name":"Product","description":"Product Controller View","renders":["application/json"],"parses":["application/json","application/x-www-form-urlencoded","multipart/form-data"]}`.
  Đây là `SimpleMetadata` của DRF và không framework nào khác trả thứ này

## Hành vi quan sát được, và nó đổi cách thử thế nào

**1. `OPTIONS` là một lượt trinh sát miễn phí, và nó nói ba thứ.** Một request cho: tên view,
mô tả do lập trình viên viết, và **danh sách content type nhận được**. Ba kiểu parse nghĩa là
cùng một operation có ba đường vào khác nhau, mà đặc tả chỉ khai một là JSON. Hai việc rút ra:

- Phép thử đổi content type của `mass_assignment.md` có bề mặt thật ở đây. Cùng một trường gửi
  bằng `multipart/form-data` đi qua một bộ parse khác, và bộ đó có thể không cùng luật kiểm
- Tên view và mô tả là tri thức về cấu trúc bên trong, lấy được mà không cần quyền gì

**2. `Allow` trên 405 nói thẳng tập method của view.** Đo được: `DELETE` lên danh sách sản phẩm
trả `Allow: GET, POST, HEAD, OPTIONS`. Rẻ hơn dò từng method. Nhưng nó **không** phải đặc sản
của DRF: Werkzeug cũng gửi, đo trên VAmPI. Thứ riêng của crAPI là dịch vụ Go không gửi, nên
trong cùng một app có chỗ có chỗ không.

**3. Hai thông báo 401 khác nhau, và chúng phân biệt được hai trạng thái.** Đo được:
`{"message":"JWT Token required!"}` khi không gửi token, `{"message":"Invalid JWT Token!"}` khi
token sai. Đây là middleware tự viết của crAPI chứ không phải bản mặc định của DRF, vốn trả
`{"detail":"Authentication credentials were not provided."}`. Dùng nó để loại giả thuyết "token
hết hạn" trước khi kết luận về phân quyền.

**4. Thiếu dấu gạch chéo cuối cho 301, không phải 404.** `APPEND_SLASH` của Django chuyển
hướng. Ba hệ quả:

- **301 không phải "không tồn tại".** Nó xác nhận đường dẫn có thật
- Tool HTTP ở đây **không tự theo chuyển hướng**, có chủ ý, nên một 301 là kết quả cuối cùng bạn
  thấy. Gửi lại với dấu gạch chéo đúng
- Đếm request: một lần theo chuyển hướng bằng tay là **hai** request trong ngân sách

**5. Bốn chỗ đáng thử, riêng cho DRF.**

- **Quyền khai theo từng action, nên nó thiếu theo từng action.** Một ViewSet có thể bảo vệ
  `list` mà quên `destroy` hoặc quên một action tự thêm. Phép thử: với mỗi đường dẫn, thử
  **mọi** method mà `Allow` khai, đừng chỉ thử method đặc tả khai
- **Serializer khai `__all__` thì trả và nhận cùng một bộ trường.** Response trả trường mà đặc
  tả không khai là dấu hiệu, và thường cùng trường đó cũng **nhận** được khi gửi lên
- **Tham số sắp xếp thường không có danh sách trắng.** Thử `?ordering=` với một tên cột không có
  trong đặc tả. Một thông báo lỗi nêu tên cột thật là rò cấu trúc bảng.

  **Đo trên crAPI ngày 30/09/2026 thì đây là đường chết, và cách nó chết mới là chỗ đáng nhớ:**
  `?ordering=khongcocot`, `?ordering=-id` và không truyền gì cho **ba thân response giống hệt
  nhau từng byte**. View không gắn `OrderingFilter`, nên tham số bị bỏ qua lặng lẽ. Một 200 không
  đổi ở đây **không** phải "không có danh sách trắng", nó là "tham số không được đọc". Đọc nhầm
  hai cái đó là một cảnh báo sai cho `sql_injection.md`
- **Phiên bản cũ của cùng một endpoint thường yếu hơn.** crAPI có sẵn cặp như
  `/identity/api/auth/v3/check-otp` cạnh `v2`, và `v4.0/user/login-with-token` cạnh `v2.7`. Cùng
  chức năng, hai phiên bản, chính sách có thể khác

## Ảnh hưởng tới lớp nào

| Quan sát | Đọc skill nào tiếp |
|---|---|
| `OPTIONS` khai nhiều `parses` | `mass_assignment.md`, phần đổi content type |
| `Allow` rộng hơn method đặc tả khai | `inventory.md`, rồi `bfla.md` |
| Hai thông báo 401 khác nhau | `bola.md` và `bfla.md`, để loại giả thuyết token |
| 301 do thiếu dấu gạch chéo | `inventory.md`, và nhớ nó tốn hai request |
| Response trả trường không có trong schema | `data_exposure.md`, rồi `mass_assignment.md` |
| `?ordering=` nhận tên cột lạ | `sql_injection.md` |
| Hai phiên bản cùng chức năng | `bfla.md`, `business_flow.md` |
| Tên view và mô tả lộ qua `OPTIONS` | `data_exposure.md`, mức thấp |

## Dễ nhầm

- **Thân HTML không phải lỗi của mục tiêu.** Nó là trang 404 của Django, và nó nghĩa là đường
  dẫn không khớp định tuyến. Đừng đọc nó thành "máy chủ lỗi"
- **`Vary: Cookie` không chứng minh mục tiêu dùng session.** DRF khai session authentication
  trong danh sách mặc định và thêm header đó, dù luồng thật là bearer token
- **`OPTIONS` trả 200 không phải một lỗ hổng.** Đó là hành vi mặc định của DRF. Nó là nguồn
  thông tin, không phải finding. Nộp nó thành `MISCONFIGURATION` là một cảnh báo sai
- **405 xác nhận đường dẫn, không xác nhận method không khai.** Bằng chứng của `inventory.md` là
  một method **chạy được** mà đặc tả không khai
- **Một 404 của DRF khác một 404 của Django.** `{"detail":"Not found."}` dạng JSON nghĩa là view
  đã chạy và không tìm thấy đối tượng, tức đường dẫn có thật. Thân HTML nghĩa là định tuyến
  không khớp. Hai chuyện khác nhau và phân biệt được bằng `Content-Type`
