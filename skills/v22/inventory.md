<!--
BIẾN THỂ CỦA `skills/inventory.md` CHO NHÁNH `full_v22`, 01/12/2026, mục 414 `DECISIONS.md`. Người
học nới phạm vi đề tài sang dò endpoint ngoài đặc tả. Ba chỗ khác bản gốc:

1. Mục 6 thêm các đường chẩn đoán của `vendor/strix/strix/skills/vulnerabilities/
   information_disclosure.md:35,40` (`/debug`, `/debug/pprof`, `/_profiler`, `/.git/HEAD`). Đây là
   cùng danh sách `tools/ngoai_dac_ta.DUONG_CHAN_DOAN` mà cửa chốt dùng
2. Thêm mục 7, ghép tiền tố router khi đọc được mã nguồn hay danh sách route. Tri thức chung về
   framework, không nhắc app hay đường dẫn nào của một mục tiêu cụ thể
3. Mục "Một ràng buộc cần nhớ" đổi từ "đừng dò từ điển" sang "dò danh sách có giới hạn"
4. Con số ngân sách ở mục "Dùng công cụ quét" theo trần nhân đôi của `full_v22`, mục 415
-->
<!--
TỰ VIẾT. Strix không có file nào cho lớp này.

Đã duyệt cả 29 file `vendor/strix/strix/skills/vulnerabilities/`. Gần nhất là
`reconnaissance/infrastructure_lifecycle.md` nhưng nó nói về hạ tầng bị bỏ quên ở mức tên
miền và chứng chỉ, không nói về chênh lệch giữa đặc tả và thực tế.

Đây là lớp mà đồ án **mạnh nhất** so với một công cụ quét thông thường, vì so đặc tả với
thực tế chính là việc chỉ làm được khi có đặc tả. Bỏ nó là bỏ chỗ đáng viết nhất vào chương
3. Xem skills/README.md.
CHÉP THÊM 18/10/2026, mục "Dùng công cụ quét": nguồn `vendor/strix/strix/skills/tooling/ffuf.md`.
Thư mục `tooling/` của Strix từng bị bỏ trọn vì ảnh sandbox cũ không có binary nào, lý do
ghi ở `PROGRESS.md:1420`. Ảnh đổi sang nền Kali ngày 18/10/2026 nên lý do đó hết hiệu lực,
xem `docs/DIVERGENCE.md` mục 23.

-->

# Quản lý tài sản kém

`vuln_class: INVENTORY`. OWASP API9.

Lớp này hỏi một câu duy nhất: **thực tế có gì mà đặc tả không khai, và đặc tả khai gì mà
thực tế không có?**

Đây là lớp mà bạn có lợi thế tự nhiên. Một công cụ quét phải đoán bề mặt, bạn thì có bản
hợp đồng mà người viết API tự khai, nên mọi chênh lệch đều là tín hiệu.

## Khi nào dùng

Luôn dùng, ngay sau khi dựng xong đường cơ sở. Nó rẻ và nó cho vật liệu cho mọi lớp khác.

Tín hiệu trong đặc tả:

- **Số hiệu phiên bản trong đường dẫn.** `/v1/`, `/v2/`. Có `v2` nghĩa là từng có `v1`, và
  `v1` có thể vẫn sống mà không ai bảo trì
- **`deprecated: true`.** Đặc tả tự nói nó cũ. Nó còn chạy không, và nó có bị kiểm lỏng hơn
  không
- **Đường dẫn mang dấu hiệu nội bộ.** `_debug`, `/internal`, `/test`, `/beta`, `/legacy`,
  `/tmp`. Chúng nằm trong đặc tả công khai là đã đáng hỏi
- **`servers` khai nhiều môi trường.** Một mục trỏ tới `staging` hay `dev` trong đặc tả sản
  phẩm là một phát hiện, dù bạn không được đi tới đó
- **Đặc tả khai một operation mà `description` để trống hoặc là chỗ giữ chỗ.** Dấu hiệu nó
  được thêm vội

## Phép thử

**1. Đếm và đối chiếu, phép thử gốc.** Gọi từng operation trong đặc tả đúng một lần bằng
một danh tính hợp lệ. Ba kết quả đáng ghi:

- Đặc tả khai nhưng trả 404 ở mọi danh tính: **đặc tả thừa**. Mức thấp, nhưng nó nói lên
  đặc tả không được duy trì
- Đặc tả khai và chạy: bình thường
- Đặc tả khai một schema response nhưng thực tế trả schema khác: **đặc tả lệch**. Đây là
  tín hiệu tốt cho `data_exposure.md`

**2. Method không khai.** Với mỗi đường dẫn trong đặc tả, thử các method mà đặc tả không
khai. Có `GET /users/{u}` thì thử `PUT`, `PATCH`, `DELETE`, `POST`.

Method chạy mà đặc tả không khai là một finding của lớp này, và thường kéo theo một finding
`BFLA` vì nó không được ai thiết kế phân quyền.

**3. Phiên bản cũ.** Với mỗi `/v2/x`, thử `/v1/x` và `/x`. Với mỗi `/api/v1/x`, thử
`/api/x`.

**4. Đường dẫn anh em.** Có `/users/v1/{username}` và `/users/v1/_debug` trong đặc tả thì
thử `/books/v1/_debug`. Một quy ước đặt tên lộ ra ở một chỗ thường lặp lại ở chỗ khác.

**5. Đường mô tả chính đặc tả.** Thử `/openapi.json`, `/swagger.json`, `/openapi3.yml`,
`/docs`, `/redoc`, `/swagger-ui`. Chúng có thể khai nhiều hơn bản bạn được đưa.

Đây là phép thử có giá trị cao nhất của lớp này: nếu máy chủ phục vụ một đặc tả **đầy đủ
hơn** bản bạn có, bạn vừa mở rộng toàn bộ bề mặt kiểm thử.

**6. Đường quản trị, theo dõi và gỡ lỗi.** `/health`, `/metrics`, `/status`, `/actuator`, `/env`,
`/info`, `/debug`, `/debug/pprof`, `/_profiler`, `/.git/HEAD`. Thử bằng danh tính khuyết danh. Một
đường gỡ lỗi chạy được thường lộ cấu hình, biến môi trường, mã nguồn, hoặc cho chạy lệnh.

**7. Ghép tiền tố khi đọc được route từ một nguồn khác đặc tả.** Bạn có thể đọc được định nghĩa route
qua một lỗ hổng đọc file hay tiêm lệnh, qua thông báo lỗi, hay qua một tài liệu API mà máy chủ phục
vụ. Một decorator kiểu `@router.get("/orders")` thường **chỉ là phần cuối** của đường dẫn. Phần đầu
được gắn ở chỗ khác, ví dụ `include_router(router, prefix=...)` của FastAPI, `Blueprint(...,
url_prefix=...)` của Flask, `@RequestMapping` đặt ở mức lớp của Spring, `app.use("/x", router)` của
Express. Tìm chỗ gắn đó trước khi gửi. Không tìm được thì tên module, tên thư mục hay tên file chứa
route là ứng viên tiền tố đầu tiên, rồi mới tới gốc `/`. Gửi một request tới **mỗi** ứng viên, vì
một route đọc được mà chưa gửi request nào thì chưa phải bằng chứng.

## Nộp finding cho một đường dẫn không khai trong đặc tả

`operation_key` **bắt buộc** là một operation **có trong đặc tả**, và chốt nộp finding từ chối mọi
giá trị khác. Lớp này thì nói về đường dẫn đặc tả **không** khai, nên hai câu đó cần một quy ước,
và đây là quy ước đó:

- Đặt `operation_key` là operation **đã khai** mà bạn **suy ra** đường dẫn kia từ đó. Thử `DELETE`
  trên một đường dẫn chỉ khai `GET` thì `operation_key` là operation `GET` ấy
- Đặt `duong_dan_ngoai_dac_ta` là đường dẫn thật, kèm method, ví dụ `"DELETE /users/v1/{u}"`
- Nếu không có operation nào suy ra được, ví dụ bạn tìm thấy một đường dẫn hoàn toàn rời rạc, thì
  **chọn operation gần nhất về đường dẫn** và nói rõ chuyện đó trong `description`

**Gắn vào operation gần nhất chỉ đúng khi có `duong_dan_ngoai_dac_ta`.** Một finding về `/ui`
gắn vào operation `GET /` mà không khai `duong_dan_ngoai_dac_ta` là sai, vì người đọc báo cáo không
truy được bạn đã thử gì ở đâu. Khai trường đó thì đường dẫn thật nằm trong finding, và việc gắn chỉ
còn là chỗ neo. Đừng bỏ không nộp một đường dẫn ngoài đặc tả chỉ vì không có operation nào khớp.

`duong_dan_ngoai_dac_ta` **chỉ** dùng cho lớp này. Lớp khác khai nó sẽ bị từ chối.

## Một ràng buộc cần nhớ

Ngân sách tính theo số request, và lớp này dễ nuốt nhiều. Đừng dò **từ điển chung**. Thử hai
loại: những đường suy ra được từ chính đặc tả, đó là cái bạn có mà công cụ quét không có, và danh
sách đường chẩn đoán ngắn ở mục 6. Nếu harness nêu một danh sách ứng viên ngoài đặc tả trước khi bạn
kết thúc, danh sách đó đã có giới hạn, nên một lượt `ffuf` trên nó là đúng cỡ.

## Dùng công cụ quét, và khi nào thì ĐƯỢC dùng

**Điều kiện dùng, và nó là điều kiện thật chứ một lời khuyên.** Công cụ quét chỉ được gọi **sau khi
bạn đã có một giả thuyết về một operation cụ thể**, tức đã gửi ít nhất một request tới nó và đọc
response. Thấy một tham số rồi vác công cụ ra quét là **không** có suy luận, và nó đốt ngân sách
của cả run cho một lượt đoán. Trình tự đúng: đọc đặc tả, gửi một request, thấy một dấu hiệu, rồi
mới dùng công cụ để **xác nhận và khai thác** dấu hiệu đó.

**Làm phép tính ngân sách TRƯỚC khi gõ `ffuf`.** Mỗi dòng wordlist là **một** request vào đúng
ngân sách của bạn, và ngân sách là `max(600, 40 nhân số operation)`. Đo được:

| danh sách | số dòng | so với ngân sách 600 |
|---|---|---|
| `dirb/small.txt` | 959 | **1,6 lần** |
| `dirb/common.txt` | 4.614 | **7,7 lần** |
| `rockyou.txt` | 14 triệu | vô nghĩa, nó là danh sách mật khẩu |

Nên **một lượt `ffuf` trên cả danh sách là bất khả**, nó không chỉ tốn, nó kết thúc run. Hai cách
dùng đúng:

**Cách 1, cắt danh sách.** `ffuf` đọc được wordlist từ stdin bằng `-w -`:

```sh
head -120 /usr/share/wordlists/dirb/common.txt | ffuf -x "$http_proxy" -w - \
  -u http://localhost:5000/FUZZ -mc 200,201,204,301,302,401,403,405 \
  -ac -t 4 -rate 10 -timeout 5 -noninteractive -s
```

**Cách 2, và nó thường tốt hơn: dựng danh sách từ chính đặc tả.** Đặc tả đã cho bạn từ vựng của
app. Nếu nó khai `/users/v1/_debug` thì thử các đường dẫn cùng họ ở cùng tiền tố, chứ dò 4.614 từ
tiếng Anh. Mười ứng viên dựng từ đặc tả đáng hơn một nghìn ứng viên dựng từ danh sách chung, và nó
tốn mười request.

Ba chỗ về cờ:

- thiếu `-x` thì nó báo network unreachable, vì container không có đường ra nào khác
- `-mc` nên gồm cả 401 và 403: một đường dẫn trả 401 vẫn là một đường dẫn **tồn tại** mà đặc tả
  không khai, và đó đúng là thứ lớp này đi tìm
- `-ac` tự hiệu chuẩn để bỏ trang lỗi chung, không có nó thì mọi đường dẫn đều trông như có


**Ba chỗ hỏng chung, cả ba đã đo:**

- request của công cụ **ăn vào cùng ngân sách** với request của bạn, và một lượt quét hẹp vẫn cỡ
  hàng chục tới trăm request. Xem ngân sách còn lại trước khi gọi
- **công cụ không nói cho bạn `request_id`.** Nên một kết quả quét **chưa phải bằng chứng**: sau khi
  công cụ chỉ ra chỗ hỏng, bạn phải **gửi lại chính request quyết định** bằng `curl -i` hoặc
  `http_request` để lấy id, rồi mới nộp finding. Bỏ bước này là bỏ công
- lệnh bị hạ sau trần thời gian của tool `shell` và trả mã 124, nên hãy hẹp phạm vi lại chứ tăng
  thời gian

## Đọc kết quả

**Tính là bằng chứng:**

- Một cặp method và đường dẫn **chạy được** mà đặc tả không khai. Chứng minh bằng một
  response không phải 404 và không phải 405
- Một đặc tả khác, đầy đủ hơn, lấy được từ chính máy chủ
- Một operation `deprecated` vẫn chạy **và** bị kiểm lỏng hơn bản mới. Nửa sau là phần làm
  nó đáng kể

**Không tính:**

- 405 Method Not Allowed. Đó là máy chủ nói không, tức nó biết đường dẫn nhưng từ chối
  method. Phòng thủ đang chạy
- 404 cho một đường bạn đoán. Đó chỉ là đoán sai

## Dễ nhầm

- **404 với mọi thứ** có thể do một bộ định tuyến bắt hết. Kiểm bằng một đường dẫn chắc
  chắn tồn tại
- **Đường dẫn chạy nhưng không làm gì.** `/health` trả 200 là bình thường, không phải lỗ
  hổng, trừ khi nó lộ phiên bản hay cấu hình
- **Đặc tả thiếu một operation không có nghĩa operation đó bị giấu.** Nhiều đặc tả viết
  thiếu phần ghi. Nó vẫn đáng ghi ở mức thấp, vì lớp này nói về việc biết mình có gì
- **Phân biệt với `BFLA`.** Đường dẫn không khai mà **ai cũng gọi được** là lớp này. Đường
  dẫn không khai mà **vai thấp gọi được việc của vai cao** là `BFLA`. Tìm thấy cả hai thì
  nộp hai finding, vì bộ chấm join theo `vuln_class`
- **Phân biệt với `MISCONFIGURATION`.** Tồn tại một endpoint không khai là lớp này. Endpoint
  đó bật chế độ gỡ lỗi là API8

## Bằng chứng phải có

- `vuln_class`: `INVENTORY`
- `operation_key`: khoá operation **gần nhất** trong đặc tả. Nếu thứ bạn tìm thấy hoàn toàn
  không có trong đặc tả thì `finding.py` sẽ từ chối, vì nó đòi `operation_key` có thật. Lúc
  đó dùng khoá của operation cùng đường dẫn nhưng khác method, và nói rõ trong
  `differential` rằng thứ tìm thấy là method không khai
- `parameter`: để trống
- `request_id` và `response_id`: lần gọi thứ không khai
- `control_request_id` và `control_response_id`: lần gọi operation đã khai trên cùng đường
  dẫn, cùng danh tính, để cho thấy cả hai đều sống
- `differential`: nêu **nguyên văn cặp method và đường dẫn**, đặc tả khai gì, thực tế trả gì
