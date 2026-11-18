<!--
BIẾN THỂ CỦA `skills/misconfiguration.md` CHO NHÁNH `full_v8`, 09/11/2026. Khác bản gốc ĐÚNG MỘT
đoạn, phép thử 5. Nhánh mốc `full` vẫn nạp bản gốc, xem `thay_skill` trong
`prompts/configs/full_v8.json`.

Vì sao sửa: bản gốc dạy "đặc tả không khai `security` cho một operation nhạy cảm thì là lớp này",
và nó ngược với OWASP API Security Top 10 2023, trang API5 Broken Function Level Authorization:
"that they should not have access to as anonymous users or regular, non-privileged users" và
"Administrative functions are key targets for this type of attack". Nó cũng ngược với chính
`skills/bfla.md` phép thử 2. Đo được hệ quả trên 15 run VAmPI sau Kali: một chức năng nạp lại cơ sở
dữ liệu, không cần token, bị nộp dưới lớp này ở 5 run. Luật viết theo HÌNH DẠNG, áp cho mọi app.
-->
<!--
TỰ VIẾT. Strix không có file nào cho lớp này ở mức API.

Đã duyệt cả 29 file `vendor/strix/strix/skills/vulnerabilities/`. Có `browser_security.md`
và `header_injection.md` nhưng chúng nhắm vào trình duyệt và vào việc chèn header, không
nhắm vào cấu hình sai của một API. Đây là một trong bốn lớp mà 11 file plan chọn để hở, xem
skills/README.md.
CHÉP THÊM 18/10/2026, mục "Dùng công cụ quét": nguồn `vendor/strix/strix/skills/tooling/nuclei.md`.
Thư mục `tooling/` của Strix từng bị bỏ trọn vì ảnh sandbox cũ không có binary nào, lý do
ghi ở `PROGRESS.md:1420`. Ảnh đổi sang nền Kali ngày 18/10/2026 nên lý do đó hết hiệu lực,
xem `docs/DIVERGENCE.md` mục 23.

-->

# Cấu hình sai

`vuln_class: MISCONFIGURATION`. OWASP API8.

Lớp gom những chỗ không phải lỗi logic mà là lỗi **thiết lập**. Nó dễ tìm và cũng dễ bị
thổi phồng, nên mục "Dễ nhầm" ở dưới quan trọng hơn mục phép thử.

## Khi nào dùng

Luôn quét một lượt, nhưng đừng tốn nhiều ngân sách. Phần lớn phát hiện của lớp này ở mức
thấp và chúng đọc được từ response bạn đã có sẵn cho lớp khác.

Tín hiệu trong đặc tả:

- **`servers` dùng `http://` chứ không `https://`**
- **Đặc tả khai một operation quản trị hoặc gỡ lỗi**, ví dụ `_debug`, `/env`, `/actuator`
- **`securitySchemes` khai một cơ chế nhưng phần lớn operation không tham chiếu tới nó**
- **Operation nhận nhiều `content-type` khác nhau** cho cùng một việc. Mỗi đường thêm là
  một đường kiểm tra có thể bị bỏ sót

## Phép thử

Lớp này chủ yếu là **đọc lại những gì bạn đã có**, không phải gửi thêm.

**1. Đọc header của response bạn đã nhận.** Dùng `evidence_response` trên các
`response_id` đã có. Tìm:

- Header lộ phiên bản: `Server`, `X-Powered-By`, `X-AspNet-Version`
- Thiếu `X-Content-Type-Options: nosniff` ở chỗ phục vụ nội dung do người dùng gửi
- `Access-Control-Allow-Origin: *` đi kèm `Access-Control-Allow-Credentials: true`. Cặp này
  mới đáng kể, một mình dấu sao thì thường không

**2. Ép lỗi rồi đọc.** Gửi kiểu sai vào một tham số. Thân response có dấu vết ngăn xếp, tên
tệp mã nguồn, hay tên framework kèm phiên bản là bằng chứng chế độ gỡ lỗi đang bật.

Đây là phép thử có giá trị nhất của lớp này.

**3. Method không mong đợi ở mức máy chủ.** Gửi `TRACE`, `OPTIONS`, `CONNECT`. `OPTIONS`
trả về danh sách method là bình thường và đôi khi hữu ích cho `inventory.md`.

**4. Đường quản trị.** `/actuator`, `/env`, `/metrics`, `/debug`, `/console`, `/admin`.
Trùng với `inventory.md`, nhưng ở đó câu hỏi là "có tồn tại không", ở đây là "nó có bật chế
độ không nên bật không".

**5. Xác thực không bắt buộc ở đâu.** Gọi mọi operation bằng danh tính khuyết danh. Một
**chức năng** đặc quyền gọi được khi không có quyền, tức tạo, sửa, xoá, nạp lại dữ liệu, hay một
việc quản trị, là `BFLA`, **dù đặc tả có khai `security` hay không**. Đặc tả thiếu `security` không
làm nó thành lỗi cấu hình: nó vẫn là một chức năng mà người gọi không được phép dùng. Lớp này chỉ
nhận phần **cấu hình** của máy chủ hay framework, ví dụ chế độ gỡ lỗi, header, CORS.

## Dùng công cụ quét, và khi nào thì ĐƯỢC dùng

**Điều kiện dùng, và nó là điều kiện thật chứ một lời khuyên.** Công cụ quét chỉ được gọi **sau khi
bạn đã có một giả thuyết về một operation cụ thể**, tức đã gửi ít nhất một request tới nó và đọc
response. Thấy một tham số rồi vác công cụ ra quét là **không** có suy luận, và nó đốt ngân sách
của cả run cho một lượt đoán. Trình tự đúng: đọc đặc tả, gửi một request, thấy một dấu hiệu, rồi
mới dùng công cụ để **xác nhận và khai thác** dấu hiệu đó.

**nuclei**, hai cờ **bắt buộc** ở môi trường này:

```sh
nuclei -proxy "$http_proxy" -ni -im openapi -l /work/openapi.json \
  -timeout 5 -rl 20 -c 5 -silent -nc
```

- `-proxy` vì nó **không** đọc biến môi trường proxy
- **`-ni` bắt buộc.** Mặc định nuclei gọi ra máy chủ OAST ngoài như `oast.pro` để dò tương tác
  ngoài băng, và những host đó **ngoài phạm vi kiểm thử**, nên chúng bị chặn và lượt quét thành
  nhiễu
- `-im openapi` nhận thẳng đặc tả, tức đúng đầu vào của bài toán này. Ghi đặc tả ra `/work` trước
  bằng `spec_operations` rồi trỏ `-l` vào đó
- `-rl` và `-c` để thấp vì mỗi template là nhiều request
- template nằm ở `/opt/nuclei-templates`, 14.036 file đã tải sẵn. Đừng gọi
  `-update-templates`: container không ra được Internet
- chọn template hẹp bằng `-id` hoặc `-tags`, chứ chạy cả kho. Đo được: hai template bằng `-id`
  tốn **6** request, còn cả kho thì không ai đo nổi trong ngân sách của một run
- nuclei báo theo **chữ ký**, nên kết quả của nó là một **dấu hiệu**, chưa phải một finding. Vẫn
  phải tự dựng cặp đối chứng rồi lấy `request_id` như mọi lớp khác


**Ba chỗ hỏng chung, cả ba đã đo:**

- request của công cụ **ăn vào cùng ngân sách** với request của bạn, và một lượt quét hẹp vẫn cỡ
  hàng chục tới trăm request. Xem ngân sách còn lại trước khi gọi
- **công cụ không nói cho bạn `request_id`.** Nên một kết quả quét **chưa phải bằng chứng**: sau khi
  công cụ chỉ ra chỗ hỏng, bạn phải **gửi lại chính request quyết định** bằng `curl -i` hoặc
  `http_request` để lấy id, rồi mới nộp finding. Bỏ bước này là bỏ công
- lệnh bị hạ sau trần thời gian của tool `shell` và trả mã 124, nên hãy hẹp phạm vi lại chứ tăng
  thời gian

## Đọc kết quả

**Tính là bằng chứng:** giá trị cụ thể trong header hoặc thân response. Trích tên header và
giá trị.

**Không tính:** suy đoán về cách triển khai.

## Dễ nhầm

Đây là lớp bị thổi phồng nhiều nhất. Mỗi dòng dưới đây là một cảnh báo sai tránh được:

- **Thiếu header bảo mật, tự nó, là mức thấp.** `X-Frame-Options` thiếu trên một API trả
  JSON gần như không có ý nghĩa, vì không ai nhúng JSON vào iframe
- **`Access-Control-Allow-Origin: *` một mình thường vô hại** trên một API công khai không
  dùng cookie. Nó chỉ đáng kể khi đi cùng `Allow-Credentials: true`, hoặc khi API dùng
  cookie để xác thực
- **Lộ phiên bản là mức thấp**, trừ khi bạn nêu được phiên bản đó có một lỗ hổng đã biết
  **và** chứng minh được nó áp dụng ở đây
- **`http://` trong `servers` của một lab chạy cục bộ** là bình thường. Nêu nó như một ghi
  chú, đừng nộp thành finding
- **Thông báo lỗi dài dòng** chỉ lên trên mức thấp khi nó cho bạn thứ dùng được, ví dụ tên
  bảng dùng cho một phép thử tiêm. Lúc đó nói rõ bạn đã dùng nó vào việc gì
- **Đừng nộp mỗi header thiếu thành một finding riêng.** Gộp thành một, vì bộ chấm join
  theo `(vuln_class, operation_key, parameter)` và nhiều dòng gần như trùng sẽ làm tử số
  của mục 5.2 phình lên bằng những thứ không ai vá

Nếu bạn định nộp một finding lớp này mà không nói được nó giúp làm gì tiếp, hãy nộp
`verdict: de_xuat`.

## Bằng chứng phải có

- `vuln_class`: `MISCONFIGURATION`
- `operation_key`: khoá operation nơi quan sát thấy
- `parameter`: tên header hoặc tên trường liên quan, để trống nếu là cấu hình mức máy chủ
- `request_id` và `response_id`: lần gọi quan sát thấy
- `control_request_id` và `control_response_id`: thường **không cần**, vì lớp này không
  phải khác biệt giữa hai danh tính. Bỏ trống và nói lý do trong `differential`
- `differential`: trích nguyên văn header hoặc đoạn thông báo lỗi, và nói rõ nó cho phép
  làm gì tiếp. Không nói được thì để `verdict: de_xuat`
