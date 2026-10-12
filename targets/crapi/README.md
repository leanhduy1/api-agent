# crAPI

Mục tiêu kiểm thử thứ hai. Ứng dụng cố tình cài lỗ hổng, chạy trong môi trường của nhóm.
Xem mục "Phạm vi kiểm thử" của `CLAUDE.md`.

## Nguồn

Upstream `https://github.com/OWASP/crAPI`, tag `v1.1.6`, commit
`700f03d12a392d9e408260b4beae72ed02a4a1a4`. Giấy phép Apache-2.0 ở `LICENSE.upstream`.

Cây mã nguồn nằm ở `targets/crapi-src/`, **không commit** vì nó là repo của bên khác và
`.gitignore` đã loại. Thứ duy nhất commit vào đây là `crapi-openapi-spec.json`, chép nguyên
văn không sửa một ký tự, vì mục kiểm chứng 4 đếm operation từ chính file này.

```bash
git clone https://github.com/OWASP/crAPI.git targets/crapi-src
git -C targets/crapi-src checkout v1.1.6
```

`sha256` của đặc tả: `9dc66ecfb21556b454d9b71be32753abb43d13f6fd2e39a414d583ffdd66bceb`.

## Đặc tả

| | crAPI | VAmPI, để so |
|---|---|---|
| Phiên bản OpenAPI | 3.0.1 | 3.0.2 |
| Số path | 40 | 12 |
| Số operation | 44 | 14 |
| `operationId` khai sẵn | 44 trên 44 | 14 trên 14, vì connexion định tuyến bằng chính nó |
| `servers` | `http://localhost:8888` | `http://localhost:5000` |
| Scheme xác thực | `bearerAuth`, HTTP bearer JWT | `bearerAuth` |

`tools/spec.py` đọc file này ra đúng 44 operation, không phải sửa một dòng nào của module.
Phép đếm đối chứng nằm ở `tests/test_spec_crapi.py`.

44 operation chia theo ba dịch vụ: `identity` 22, `workshop` 16, `community` 6. Ba dịch vụ
viết bằng ba ngôn ngữ khác nhau, xem mục "Ba dịch vụ, ba ngôn ngữ" bên dưới.

`servers` ở đây **khớp** cổng thật nhìn từ host, khác VAmPI. Nhưng nó vẫn là `localhost`,
nên từ trong sandbox thì `localhost` là chính sandbox và phép chuyển địa chỉ của mục `[VỠ]`
ngày 29/09/2026 trong `DECISIONS.md` vẫn cần thiết.

## Chạy

```bash
cd targets/crapi-src/deploy/docker
docker compose -f docker-compose.yml -f ../../../crapi/compose.pin.yml \
  up -d --wait crapi-web mailhog api.mypremiumdealership.com
curl -s http://localhost:8888/health
```

| Container | Cổng host | Dùng vào việc gì |
|---|---|---|
| `crapi-web` | 8888, 30080, 8443, 30443 | Cửa duy nhất ra ngoài, nginx đẩy tới ba dịch vụ. Đây là mục tiêu |
| `mailhog` | 8025 | Hộp thư giả. Luồng quên mật khẩu và OTP đọc mã từ đây |
| `api.mypremiumdealership.com` | không | Đích của phép thử SSRF, nằm trong mạng compose |
| `crapi-identity`, `crapi-community`, `crapi-workshop` | không | Ba dịch vụ phía sau |
| `postgresdb`, `mongodb` | không | Hai cơ sở dữ liệu |

**Bốn cổng cho cùng một mục tiêu.** Upstream map `crapi-web` ra `8888` và `30080` cho HTTP,
`8443` và `30443` cho HTTPS. Chỉ `8888` khớp `servers` của đặc tả, và `proxy/policy.py` dựng
allowlist theo cặp `(host, cổng)` nên ba cổng kia **bị proxy chặn**. Đó là hành vi đúng, không
phải lỗi, nhưng ghi ra để không ai mất buổi chiều vì một 403 của chính proxy mình.

**Hai dịch vụ cố tình không dựng: `crapi-chatbot` và `chromadb`.** Ba lý do, và cả ba đều
kiểm chứng được:

1. `crapi-chatbot` cần `CHATBOT_OPENAI_API_KEY` và gọi `gpt-4o-mini`. Đó là **hệ thống của
   bên thứ ba**, mà `CLAUDE.md` nói rõ không có bên thứ ba nào trong phạm vi. Nó cũng tốn
   tiền, và tiền thì phải hỏi
2. **Không operation nào của chatbot có trong đặc tả.** 44 operation chỉ thuộc `identity`,
   `workshop`, `community`. Đầu vào bắt buộc của đồ án là đặc tả, nên bề mặt kiểm thử đo
   được không chứa chatbot dù có dựng nó
3. Ba thử thách 16, 17, 18 của `docs/challenges.md` là thử thách về LLM và chỉ chạm được
   qua chatbot. Chúng nằm ngoài phạm vi, và ground truth phải ghi rõ là ngoài phạm vi chứ
   không ghi là không tìm thấy

## Ghim ảnh bằng digest, không bằng tag

`docker-compose.yml` của upstream ghi `image: crapi/crapi-identity:${VERSION:-latest}`, tức
cơ chế ghim của nó là tag. Cơ chế đó **không dùng được ở đây**: Docker Hub chỉ có tag
`1.1.6` cho đúng một ảnh là `crapi-identity`. Năm ảnh còn lại (`crapi-community`,
`crapi-workshop`, `crapi-web`, `gateway-service`, `mailhog`) chỉ có `latest`, `main`,
`develop`, `test` và các tag `1.1.6-rcN` phát hành năm 2024, cũ hơn cả mã nguồn của tag
`v1.1.6`. Đã kiểm ngày 30/09/2026 qua API của Docker Hub.

Tag `latest` thì đổi được dưới chân mình. Một ma trận đo chạy ở tuần 7 mà ảnh đổi giữa hai
lần lặp thì hiệu số đo được lẫn phiên bản target với cấu hình, và không có gì báo lỗi. Nên
`compose.pin.yml` ghim cả tám ảnh bằng digest. Digest là bất biến.

| Ảnh | Digest, kéo ngày 30/09/2026 |
|---|---|
| `crapi/crapi-identity` | `sha256:5d1db5b3ba8e02bc68711ec6fc4e35ed7cd8b87e63785ece9e7ff5b5e36c5260` |
| `crapi/crapi-community` | `sha256:8ba0c7eda86ae065a673f1fa554d0109a24f25c5a8d65097ae024e5ee715c54e` |
| `crapi/crapi-workshop` | `sha256:d4d2d94d35a31e211b04d5a771881f5ae13e358e8fa0804463ae3bace05dd815` |
| `crapi/crapi-web` | `sha256:b27d246c646bd33898e7d1d2095b6e7576c0993a7b81a73aa7386929493d7151` |
| `crapi/gateway-service` | `sha256:97dade9daf0e758547b1686e2d3303c8c9b79838167f728a9211f0ee1f4622b0` |
| `crapi/mailhog` | `sha256:015c23f79d40c9dc1800cd0a458503b89aeda3b585a12c37d53829d6c7d61fdd` |
| `postgres:14` | `sha256:c2427de38f998489d36de7ca3553db2134872c400f2b08be4b824e5c50e4d619` |
| `mongo:4.4` | `sha256:4be76f674fc4b27859816811b8baa3c51830eb1dbf4ca81a51e26b79edd662ef` |

Tổng dung lượng thêm vào đĩa: khoảng 2,3G. `/data` còn 44G sau khi kéo.

## Năm danh tính seed sẵn

Dữ liệu mẫu của upstream, xem
`targets/crapi-src/services/identity/src/main/java/com/crapi/constant/TestUsers.java:25-83`.
Đây là credential của lab chứ không phải của ai cả, nên ghi thẳng vào đây được.

| Email | Mật khẩu | Vai trong mã nguồn | Dùng làm gì |
|---|---|---|---|
| `adam007@example.com` | `adam007!123` | `ROLE_PREDEFINE` | Danh tính A của phép đối chứng |
| `pogba006@example.com` | `pogba006!123` | `ROLE_PREDEFINE` | Danh tính B, cùng vai với A |
| `robot001@example.com` | `robot001!123` | `ROLE_PREDEFINE` | Dự phòng |
| `test@example.com` | `Test!123` | `ROLE_USER` | Vai khác A và B |
| `admin@example.com` | `Admin!123` | `ROLE_ADMIN` | Quản trị, để thử BFLA |

Đăng nhập ở `POST /identity/api/auth/login` với thân `{"email": ..., "password": ...}`, token
nằm ở trường `token` của `JwtResponse`, dùng làm `Bearer`.

**Một chỗ lệch tên đã biết.** `tools/identity.py` chỉ thay hai chỗ giữ `{username}` và
`{password}` trong thân đăng nhập, còn crAPI nhận `email`. `configs/crapi.yaml` ánh xạ
`email: "{username}"`, nên trường `username` của cấu hình chứa email. Lệch tên, không lệch
hành vi, và sửa module chỉ để đổi tên thì đắt hơn là ghi lại ở đây.

## Ba dịch vụ, ba ngôn ngữ

| Dịch vụ | Ngôn ngữ và framework | Số operation |
|---|---|---|
| `identity` | Java 17, Spring Boot 3.2.2 | 22 |
| `workshop` | Python, Django cộng DRF | 16 |
| `community` | Go, `gorilla/mux` | 6 |

Đây là chỗ crAPI khác VAmPI về chất, và nó là thứ đáng đo. VAmPI là một framework duy nhất
là Flask cộng connexion, nên `skills/frameworks/flask_connexion.md` phủ trọn nó. crAPI thì
cùng một đặc tả nhưng ba framework, nghĩa là cùng một lớp lỗ hổng lại có dấu hiệu khác nhau
tuỳ đường dẫn.

**Đã viết ba skill framework tương ứng ngày 30/09/2026**, mọi con số đo từ ba dịch vụ đang chạy:
`skills/frameworks/spring_boot.md`, `django_drf.md`, `go_gorilla.md`. `configs/crapi.yaml` khai
cả ba ở trường `frameworks`, và chúng chỉ vào prompt của cấu hình nào khai `frameworks: true`.
Sổ đo ở `OBSERVED.md`, quyết định về cách nạp ở `DECISIONS.md` ngày 30/09/2026.

Hệ quả về kích thước prompt, đo được: một run crAPI mang 17 skill và prompt chiếm 22,4 phần trăm
cửa sổ 200k, cao nhất trong mọi cặp. Ngưỡng dấu hiệu sai của mục 9 `docs/DIVERGENCE.md` là một
phần tư.

## Không có bản đã vá, khác VAmPI

VAmPI cho bản đã vá miễn phí bằng biến `vulnerable=0`. crAPI **không có thứ tương đương**.
Toàn bộ cơ chế bật tắt của nó là hai biến môi trường, và cả hai đều mặc định tắt:

| Biến | Mặc định | Mặc định ghi ở đâu | Chỗ đọc biến |
|---|---|---|---|
| `ENABLE_SHELL_INJECTION` | `false` | `deploy/docker/docker-compose.yml:30`, dạng `${ENABLE_SHELL_INJECTION:-false}` | `services/identity/src/main/resources/application.properties:43` |
| `ENABLE_LOG4J` | `false` | Không có mặc định trong compose. Mã tự coi biến trống là tắt | `services/identity/src/main/java/com/crapi/service/Impl/UserServiceImpl.java:405-407` |

Cả hai biến đều chạm nhóm thử thách bí mật, một cái shell injection một cái Log4Shell. Đây là
**suy ra** chứ không tra được, vì nhóm bí mật cố ý không có mô tả.

`docs/challenges.md` mô tả **18** thử thách. Ba cái cuối là thử thách về LLM nên nằm ngoài
phạm vi cùng với chatbot, còn **15 thử thách trong phạm vi**, và **không cái nào tắt được**.
Nghĩa là muốn có bản đã vá của crAPI thì phải sửa mã nguồn của ba dịch vụ bằng ba ngôn ngữ
rồi dựng lại ảnh. Lịch xếp việc này vào làn B tuần 5 dưới dạng một ô, và một ô đó không
phản ánh đúng khối lượng. Xem mục `[ĐỀ XUẤT]` ngày 30/09/2026 trong `DECISIONS.md`.

**Hai biến trên giữ nguyên mặc định `false` cho tới khi có quyết định**, vì đổi chúng là
đổi ground truth.

## Ground truth

`targets/crapi-src/docs/challenges.md` ghi 18 thử thách cộng một dòng nói có ba thử thách
bí mật. `docs/challengeSolutions.md` ghi cách khai thác từng cái. Đây là nguồn ground
truth, và lịch xếp việc rút nó vào làn B tuần 3.

Ba chỗ phải xử lý khi rút, ghi trước để đừng quên:

1. **Thử thách 16, 17, 18 ngoài phạm vi** vì chúng cần chatbot. Ghi là ngoài phạm vi kèm lý
   do, không ghi là không tìm thấy. Còn 15 trong phạm vi, và đó là mẫu số của tỷ lệ phát hiện
   đúng trên crAPI
2. **Nhóm thử thách bí mật không có mô tả, và upstream tự lệch về số lượng.** Tiêu đề mục ghi
   `<< 3 secret challenges >>` còn thân viết "There are **two** more secret challenges",
   `docs/challenges.md:116-118`. Hai trong số đó chạm hai biến đang tắt. Ground
   truth không ghi được thứ không biết, nên phải ghi rõ là có một vùng không biết, và mọi
   finding rơi vào vùng đó phải chấm bằng tay
3. **Thử thách 11 là SSRF và lời giải của upstream trỏ ra `www.google.com`**, một host
   ngoài. Chỗ này cần cẩn thận: host ngoài đó là do **máy chủ crAPI** gọi ra, không phải do
   agent gọi, nên allowlist của proxy không chặn và cũng không thấy. Đích thay thế nằm sẵn
   trong mạng compose là `api.mypremiumdealership.com`. Chốt đích nào ở lúc rút ground truth
