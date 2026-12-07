# Hướng dẫn sử dụng

Tài liệu này dành cho người **dùng** api-agent: quét một REST API trong lab của mình và nhận một báo
cáo. Cài đặt và đăng nhập Claude ở `README.md`, mục "Cài một lần". Làm xong mục đó thì quay lại đây.

Có hai cách dùng, cho ra cùng một kết quả:

| cách | khi nào |
|---|---|
| **Giao diện web** | cách chính. Gõ một lệnh, mọi bước còn lại làm trên trình duyệt |
| **Dòng lệnh** | khi cần chạy bằng script hoặc trên máy không có trình duyệt |

## Trước khi bắt đầu

Cần bốn thứ:

1. **Đã chạy `make setup`** và đã đăng nhập Claude, xem `README.md`
2. **Docker đang chạy**, vì agent làm việc trong một container cách ly
3. **Mục tiêu đang chạy** và bạn có quyền kiểm thử nó. Với năm app lab có sẵn (VAmPI, crAPI, expensr,
   Damn Vulnerable RESTaurant, DVAPI): `./scripts/dung_muc_tieu.sh vampi co_lo_hong`, hoặc
   `./scripts/dung_lai_moi_truong.sh crapi`
4. **File đặc tả OpenAPI 3.x** của mục tiêu, JSON hoặc YAML. Năm app lab có sẵn đặc tả trong
   `targets/<app>/`

## Giao diện web

### Mở

```bash
.venv/bin/api-agent
```

Terminal in ra một đường dẫn dạng `http://127.0.0.1:8765/?t=...` rồi tự mở trình duyệt. Chỉ đường
dẫn có token này mở được trang, nên nếu trình duyệt không tự mở thì chép nguyên đường dẫn ấy. Mở
`http://127.0.0.1:8765/` không kèm token sẽ thấy trang báo từ chối, đó là hành vi đúng.

Hai tuỳ chọn: `--port 9000` để đổi cổng, `--no-browser` để không tự mở trình duyệt. Cổng bận thì
máy chủ tự lấy một cổng trống và in cổng đó ra.

Để tắt, bấm Ctrl-C ở terminal. Nếu đang có một đợt quét, nó được dừng an toàn và vẫn ra báo cáo.
Đóng cửa sổ terminal cũng đi đúng đường đó.

### Trang đầu

Ba thứ: nút **Quét mới**, danh sách **hồ sơ đã lưu** để dùng lại cấu hình của một mục tiêu, và danh
sách **đợt chạy gần đây** để xem lại báo cáo cũ. Nếu có một đợt quét đang chạy, trang đầu có đường
dẫn tới nó.

### Quét mới, từng bước

**1. Đặc tả OpenAPI.** Nhập đường dẫn tới file đặc tả, tương đối theo thư mục của api-agent, ví dụ
`targets/vampi/openapi3.yml`, hoặc đường dẫn tuyệt đối. Bấm **Đọc đặc tả**. Trang hiện tên API, số
operation, số operation cần xác thực và cơ chế xác thực. Cơ chế nào ghi "chưa hỗ trợ" thì các
operation dùng nó sẽ chỉ được thử ở mức khuyết danh.

**2. Mục tiêu.**

- **Địa chỉ**: điền sẵn từ `servers` của đặc tả. Nó **phải** nằm trong `servers`, vì proxy chặn mọi
  host khác. Nếu app của bạn chạy ở cổng khác với đặc tả thì sửa `servers` của đặc tả, đừng tìm
  cách nới proxy
- **Tên hồ sơ**: tên ngắn, chữ thường, dùng làm tên file hồ sơ và tên thư mục kết quả
- **Tri thức theo framework**: nếu biết máy chủ viết bằng gì thì đánh dấu, agent được nạp thêm hiểu
  biết riêng về framework đó. Dòng ghi "gợi ý" là framework dò được từ đặc tả

**3. Đăng nhập.** Các ô điền sẵn từ operation đăng nhập mà công cụ dò được trong đặc tả. Kiểm lại:

| ô | nghĩa | ví dụ VAmPI |
|---|---|---|
| Phương thức, Đường dẫn | request đăng nhập | `POST`, `/users/v1/login` |
| Kiểu thân | JSON hay form | JSON |
| Trường tài khoản, Trường mật khẩu | tên hai khoá trong thân request | `username`, `password` |
| Đường tới token | khoá chứa token trong response, tầng lồng cách nhau bằng dấu chấm | `auth_token` |

Mục **Nâng cao** có khuôn header, mặc định `Bearer {token}`.

**4. Tài khoản thử nghiệm.** Cần **ít nhất hai tài khoản cùng vai thường**: lỗ hổng truy cập chéo,
tức BOLA, chỉ chứng minh được bằng cách cho tài khoản B đụng vào dữ liệu của tài khoản A. Thêm một
tài khoản quản trị nếu có, để thử phân quyền theo chức năng. Một tài khoản thì mọi lỗ hổng phân
quyền dừng ở mức nghi vấn.

Mật khẩu gõ ở đây **chỉ nằm trong bộ nhớ của máy chủ** trong phiên này. File hồ sơ ghi
`${API_AGENT_USER1_PASSWORD}` thay cho mật khẩu thật. Nếu đã đặt biến môi trường đó trước khi mở
api-agent thì để trống ô mật khẩu, ô sẽ ghi "lấy từ biến môi trường".

**5. Giới hạn.** **Trần số lượt** chặn một đợt chạy quá dài. Tham khảo: VAmPI, 14 operation, dùng
trung vị 99 lượt và 31 phút. Đặc tả nhiều operation hơn cần nhiều lượt hơn. Mục **Nâng cao** có số
chuyên gia chạy song song, mặc định 4.

**6. Phạm vi.** Đánh dấu ô xác nhận bạn sở hữu mục tiêu hoặc được uỷ quyền bằng văn bản. Không đánh
dấu thì không lưu được hồ sơ.

Bấm **Lưu hồ sơ và kiểm trước**. Hồ sơ ghi vào `profiles/<tên>.yaml`. Nếu tên đã có, trang hỏi có
ghi đè không.

**7. Kiểm trước khi chạy.** Bước này không gọi model nào. Mỗi dòng một phép kiểm:

| dòng | hỏng thì làm gì |
|---|---|
| Đặc tả | sửa đường dẫn hoặc file đặc tả |
| Phạm vi | đặt địa chỉ trùng một mục của `servers` |
| Biến môi trường | gõ mật khẩu trên trang, hoặc đặt biến được nêu tên |
| Mục tiêu | mục tiêu không trả lời, dựng nó bằng `scripts/dung_muc_tieu.sh` |
| Đăng nhập từng tài khoản | sai mật khẩu, sai trường, hoặc sai đường tới token |
| Docker | chạy `make sandbox` để dựng ảnh container |
| Model | đăng nhập Claude, xem `README.md` |

Dấu ✓ là đạt, dấu ! là cảnh báo, dấu ✗ là hỏng. Còn một dòng ✗ thì nút **Bắt đầu quét** bị khoá.
Sửa xong bấm **Kiểm lại**. Sửa bất cứ ô cấu hình nào sau khi kiểm thì phải lưu và kiểm lại.

Bấm **Bắt đầu quét**. Đợt quét gửi request tấn công thật tới mục tiêu và dùng hạn mức model của tài
khoản Claude đang đăng nhập.

### Trong lúc quét

| khối | cho biết |
|---|---|
| Đầu trang | mục tiêu, model, thời gian đã chạy |
| Tiến độ | lượt đã dùng trên trần, số operation của đặc tả đã được gọi, số request, số chuyên gia, các danh tính đã dùng |
| Lỗ hổng | đếm theo mức, và từng lỗ hổng ngay khi agent nộp. Nhãn "nghi vấn" là lỗ hổng agent đề xuất mà bằng chứng chưa đủ để công cụ xác nhận |
| Hoạt động gần đây | dòng **Agent** là điều agent đang nghĩ, bên dưới là các request và việc gần nhất |

"Khuyết danh" là request không kèm token. "Tự đăng ký" là tài khoản agent tự tạo trong lúc thử.
"Token tự ký" là token agent tự ký khi khoá ký của mục tiêu đoán được.

Mọi con số trên trang đọc từ thư mục kết quả của đợt chạy, không phải lời agent tự khai. Mật khẩu và
token xuất hiện trên trang đều đã được che.

Nút **Dừng an toàn** dừng đợt quét mà vẫn giữ mọi kết quả đã có. Agent được báo dừng, ghi xong thư
mục kết quả, rồi trang tự chuyển sang báo cáo. Một đợt quét có thể mất từ vài chục phút tới hơn một
giờ, tuỳ kích thước đặc tả. Có thể đóng tab trong lúc chờ: đợt quét vẫn chạy, và mở lại từ trang
đầu.

### Kết quả

Trang kết quả có một khung tóm tắt: đếm lỗ hổng theo mức, số lỗ hổng đã xác nhận bằng bằng chứng,
thời gian, số request, số lượt và chi phí. Chi phí ghi rõ khi nó là số **quy đổi** theo đơn giá API
chứ không phải tiền đã trả, trường hợp chạy bằng gói subscription.

Bên dưới là báo cáo đầy đủ, mở được ở tab mới hoặc tải bản Markdown. Báo cáo gồm:

1. **Tóm tắt**: bảng mọi lỗ hổng, mức, quyền truy cập cần có, trạng thái
2. **Dữ liệu đợt kiểm đã ghi vào hệ thống**: các request ghi đã được mục tiêu chấp nhận. Dọn chúng
   trước khi dùng lại môi trường
3. **Phạm vi và cách làm**
4. **Chi tiết từng lỗ hổng**: điều đã chứng minh, phân tích kỹ thuật, các giả thuyết đã loại trừ,
   các bước tái hiện bằng request và response thật dán được vào Burp Repeater, và cách kiểm lại sau
   khi sửa
5. **Độ phủ kiểm thử theo OWASP WSTG 4.2**: đã thử gì, trên endpoint nào, kết quả từng phép thử
6. **Phụ lục**: hướng dẫn khắc phục theo lớp, thang mức nghiêm trọng, thông tin đợt chạy

Mọi tệp của đợt chạy nằm trong `runs/scan/<tên>-<thời điểm>/`: báo cáo `pentest_report.html` và
`.md`, kho bằng chứng `evidence.sqlite` chứa nguyên văn mọi request và response, script tái hiện
trong `poc/`, và danh sách lỗ hổng gốc `findings.json`. Đọc `docs/DOC_KET_QUA.md` trước khi đếm bất
cứ con số nào từ `findings.json`.

## Dòng lệnh

Bốn lệnh, làm đúng các bước của giao diện web:

```bash
.venv/bin/api-agent init  --spec targets/vampi/openapi3.yml     # hỏi từng bước, ghi profiles/vampi.yaml
export API_AGENT_USER1_PASSWORD=... API_AGENT_USER2_PASSWORD=...
.venv/bin/api-agent check --profile profiles/vampi.yaml         # kiểm trước, không gọi model
.venv/bin/api-agent scan  --profile profiles/vampi.yaml         # quét, có màn hình theo dõi
.venv/bin/api-agent report runs/scan/vampi-20261118-2300        # dựng lại báo cáo cho một đợt chạy
```

`scan` tự kiểm trước, hỏi xác nhận, hiện màn hình theo dõi trong terminal, rồi tự dựng báo cáo.
Ctrl-C một lần là dừng an toàn. Thêm `--yes` để bỏ câu xác nhận khi chạy bằng script.

Chạy thử toàn bộ luồng **không tốn hạn mức model** trên VAmPI:

```bash
.venv/bin/api-agent scan --profile profiles/vampi.yaml \
  --backend scripted --script eval/scripts/vampi_bola_password.json
```

Backend `scripted` phát lại một kịch bản viết sẵn, nên nó cho biết cài đặt và môi trường đã đúng
chứ không cho biết gì về năng lực của agent.

## Sự cố thường gặp

| triệu chứng | nguyên nhân và cách sửa |
|---|---|
| Trang báo "Mở bằng đường dẫn có token" | mở thiếu token. Chép nguyên đường dẫn in ở terminal |
| Trang mở bằng địa chỉ IP trong mạng LAN bị từ chối | máy chủ chỉ nhận `127.0.0.1` và `localhost`, có chủ ý |
| Dòng "Mục tiêu" hỏng | app chưa chạy hoặc chạy ở cổng khác với `servers`. Xem `docker ps` |
| "Đăng nhập" hỏng mà mật khẩu đúng | sai tên trường hoặc sai đường tới token ở bước 3. Gửi thử request đăng nhập bằng `curl` để xem response thật |
| "Docker" hỏng | chạy `make sandbox` |
| Đợt quét dừng ngay lượt đầu, lỗi nói về xác thực | chưa đăng nhập Claude, xem `README.md` |
| Kết quả có ít lỗ hổng phân quyền, toàn "nghi vấn" | thiếu tài khoản thứ hai cùng vai, xem bước 4 |

Các bẫy sâu hơn, mỗi bẫy kèm triệu chứng gây hiểu nhầm của nó, ở `docs/XU_LY_SU_CO.md`.

## An toàn

- Chỉ kiểm thử hệ thống bạn sở hữu hoặc được uỷ quyền bằng văn bản. Proxy của công cụ chặn mọi host
  ngoài `servers` của đặc tả, xem `README.md` mục "Phạm vi"
- Máy chủ web chỉ nghe `127.0.0.1`. Chỉ đường dẫn có token mới mở được trang, và trang chỉ chạy
  script của chính nó
- Mật khẩu không bao giờ được ghi vào file hồ sơ hay thư mục kết quả. Lúc chạy, nó nằm trong một
  file tạm chỉ chủ máy đọc được, và file đó bị xoá ngay khi đợt quét kết thúc
- Báo cáo che mật khẩu và token bằng `[REDACTED-n]`, cùng số là cùng giá trị. Giá trị thật vẫn nằm
  trong `evidence.sqlite`, nên đừng gửi thư mục kết quả cho người ngoài
