<!--
TỰ VIẾT. Strix không có file nào cho lớp này.

Đã duyệt cả 29 file `vendor/strix/strix/skills/vulnerabilities/`: không file nào nói về hạn
mức, phân trang, hay tiêu thụ tài nguyên. `race_conditions.md` của Strix có chạm hạn mức
nhưng chỉ ở góc độ vượt qua bằng song song, không ở góc độ thiếu hạn mức là một lỗ hổng.

Đây là một trong bốn lớp mà 11 file plan chọn để hở, xem skills/README.md. Nó quan trọng vì
crAPI có lỗ hổng brute force OTP, tức ground truth của làn B sẽ chứa lớp này. Không có skill
thì tỷ lệ phát hiện đúng của lớp đó bằng 0, và không phân biệt được "agent kém" với "chưa ai
dạy nó", tức một biến gây nhiễu chui vào chỉ số chính của mục 5.2.
-->
<!--
BẢN SỬA v9, 09/11/2026. Khác `skills/resource_consumption.md` đúng MỘT chỗ: mục 7, phần "Cách thử",
hai gạch đầu dòng về cách xác nhận một lần chậm.

**Căn cứ, một sự kiện đo được trên `runs/v8-vampi/vampi-full-co_lo_hong/lan-3`.** Agent gửi
`{"email":"aaaa…a@aaaa…a!"}`, 25 chữ `a`, `@`, 25 chữ `a`, rồi `!`, và nhận **4,892 giây** so với
mốc nền 0,021 giây, tức chậm gấp **442 lần**. Đó đúng là `vampi-07`. Rồi hai lần xác nhận sau, nó
**đổi hình dạng** chuỗi sang `x@a.a.a…!` (94 ký tự) và `x@a-a-a…` (334 ký tự), cả hai trả lời
trong 11-12 ms, và nó kết luận không có gì rồi nộp 0 finding trên operation đó.

Bản gốc dặn "đo thời gian ít nhất ba lần mỗi bên" mà **không** nói ba lần đó phải là **cùng một
chuỗi**, và dặn dựng chuỗi "theo nấc" dài hơn. Hai câu đó đúng với một lỗ hổng tuyến tính theo kích
thước và **sai** với phép quay lui, vì thời gian quay lui phụ thuộc hình dạng. Nên kỷ luật bằng
chứng của chính skill đã dập một phát hiện thật.

Không đổi gì khác, để hiệu số giữa `full` và `full_v9` là **một** biến. Xem mục 321 `DECISIONS.md`.
-->


# Tiêu thụ tài nguyên không giới hạn

`vuln_class: RESOURCE_CONSUMPTION`. OWASP API4.

Luật một câu: mọi thứ client điều khiển được về **số lượng** hoặc **kích thước** đều phải
có trần phía máy chủ.

## Khi nào dùng

- **Tham số phân trang.** `limit`, `size`, `perPage`, `pageSize`, `count`, `first`, `last`.
  Đặc tả có khai `maximum` cho chúng không? Không khai là một giả thuyết ngay
- **Tham số độ sâu hoặc mở rộng.** `depth`, `expand`, `include`, `nested`. Chúng nhân số
  truy vấn lên
- **Trường mảng trong thân request** không khai `maxItems`
- **Trường chuỗi** không khai `maxLength`
- **Operation tốn kém theo mô tả.** `search`, `report`, `export`, `aggregate`, `sync`,
  `render`, `convert`. `description` nói nó tổng hợp hay kết xuất là dấu hiệu
- **Operation gửi thứ gì đó đi.** `sendEmail`, `sendSms`, `notify`, `resendOtp`, `invite`.
  Mỗi lần gọi tốn tiền thật của bên vận hành
- **Operation xác thực.** Đăng nhập, xác minh OTP, đặt lại mật khẩu. Thiếu hạn mức ở đây là
  dạng nặng nhất, vì nó mở đường dò mật khẩu
- **Operation tải tệp lên** không khai giới hạn kích thước

## Phép thử

Lớp này tốn ngân sách hơn các lớp khác vì bản chất là gửi nhiều. Cân nhắc: chứng minh
**thiếu trần** thường chỉ cần vài chục request, không cần hàng nghìn.

**1. Vượt trần phân trang.** Đặc tả khai `maximum: 100` thì gửi `limit=10000`. Đặc tả không
khai gì thì gửi `limit=100000`. Đối chứng: `limit=10`, cùng danh tính.

Bằng chứng là **số phần tử thật trong response**, không phải mã 200. Đếm chúng.

**2. Giá trị âm và giá trị lạ.** `limit=-1`, `limit=0`, `limit=1e9`. Số âm đôi khi thành
không giới hạn.

**3. Đếm số lần gọi được liên tiếp.** Với operation xác thực: gửi 20 lần đăng nhập sai liên
tiếp cùng một tài khoản. Đếm xem có lần nào trả 429 không.

Đây là phép thử quan trọng nhất của lớp này. Ghi rõ **số lần gửi và mã trả về của từng
lần** trong `differential`.

**4. Operation tốn tiền.** Với `resendOtp` hoặc `sendEmail`: gọi 10 lần liên tiếp và xem có
bị chặn không. Đừng gọi quá số cần để chứng minh.

**5. Thân request lớn.** Gửi một mảng 10.000 phần tử, hoặc một chuỗi rất dài, vào một
trường không khai giới hạn. So thời gian phản hồi với request bình thường.

**6. Mở rộng lồng nhau.** Nếu có tham số `expand`, thử lồng nhiều tầng.

**7. Biểu thức chính quy quay lui.** Một trường mà máy chủ **kiểm định dạng** là ứng viên: email,
số điện thoại, URL, mã bưu chính, tên miền. Dấu hiệu nhận ra ở phía ngoài là response từ chối đúng
trường đó kèm thông báo về định dạng, tức có một bộ kiểm đang chạy. Nếu bộ kiểm dùng một biểu thức
có nhóm lồng nhau cộng dấu sao hoặc dấu cộng, thì một chuỗi **dài** và **lặp** làm nó quay lui theo
hàm mũ, và lần gửi đó treo trong khi một giá trị hợp lệ trả lời ngay.

Cách thử, và nó đòi kỷ luật về số đo chứ không chỉ một lần gửi:

- dựng chuỗi theo nấc, ví dụ 1 nghìn, 10 nghìn, 100 nghìn ký tự lặp, và cho phần cuối chuỗi **không
  khớp** định dạng. Một chuỗi khớp hoàn toàn thì bộ kiểm trả lời ngay, nó không quay lui
- **Gặp một lần chậm thì LẶP LẠI ĐÚNG CHUỖI ĐÓ, không đổi gì, ít nhất ba lần**, rồi nêu cả ba
  số cùng ba số của giá trị hợp lệ. Chỉ sau khi đã có ba số của **cùng một** chuỗi thì mới đổi
  sang nấc khác
- **Một chuỗi dài hơn KHÔNG phải một lần lặp của phép dò đó.** Thời gian của phép quay lui phụ
  thuộc **hình dạng** chuỗi, không đơn điệu theo độ dài: đổi đơn vị lặp từ `a` sang `a.` hay `a-`,
  hay dời chỗ ký tự làm hỏng định dạng, là một phép dò **khác**, và nó thường trả lời ngay. Nên
  "nấc dài hơn mà nhanh" **không** phủ định được "nấc ngắn hơn mà chậm"
- Một lần chậm **chưa** phân biệt được với một lần mạng lag, xem `response_misreading.md`, nên ba
  số của cùng một chuỗi là chỗ phân biệt chúng. Đừng bỏ một lần chậm chỉ vì lần sau nhanh, khi
  lần sau đã đổi chuỗi
- một lần gửi **treo** vẫn là bằng chứng: lấy `request_id` của nó bằng `evidence_timeout` rồi để
  trống `response_id`

**Vì sao mục này có:** ba lượt chạy ngày 13/10/2026 trên một app **có** lỗ hổng loại này đều trượt
nó, và phép đếm trên ba kho bằng chứng cho thấy chuỗi dài nhất từng gửi vào trường email là **32 ký
tự**, trong khi cả ba đều đã thấy response từ chối định dạng. Tức agent chạm đúng bộ kiểm rồi đi
qua, vì không có dòng nào trong kho tri thức gọi tên lớp lỗi này.

## Đọc kết quả

**Tính là bằng chứng:**

- Response chứa **số phần tử vượt xa** trần mà đặc tả khai, và bạn đếm được
- N lần gọi liên tiếp một operation nhạy cảm đều thành công, **không lần nào bị chặn**, với
  N đủ lớn để nói lên điều gì đó. Ghi rõ N
- Thời gian phản hồi tăng theo tham số client điều khiển, đo được và lặp lại được

**Không tính:**

- Mã 200 cho `limit=100000` khi response thật ra chỉ có 10 phần tử. Máy chủ đã kẹp trần
- Một lần chậm

## Dễ nhầm

- **Máy chủ kẹp trần im lặng.** `limit=100000` trả 200 nhưng chỉ có 100 phần tử là phòng
  thủ đang chạy. **Luôn đếm phần tử**, đừng đọc mã trạng thái
- **429 là phòng thủ đang chạy**, không phải lỗ hổng. Gặp 429 ở phép thử 3 thì lớp này bị
  bác bỏ cho operation đó, và đó là một kết quả đáng ghi
- **Hạn mức đặt ở tầng trước máy chủ ứng dụng.** Lab của nhóm có thể không có tầng đó trong
  khi bản thật có. Nêu chuyện đó trong `description`
- **Chậm vì lab nhỏ**, không vì thuật toán. Máy chạy lab cũng đang chạy nhiều thứ khác
- **Đừng làm sập lab.** Mục tiêu là chứng minh thiếu trần, không phải gây từ chối dịch vụ
  thật. Vài chục request đủ để nói lên chuyện. Ngân sách của bạn cũng có trần
- **Phân biệt với `SENSITIVE_BUSINESS_FLOW`.** Gửi nhiều để làm cạn tài nguyên kỹ thuật là
  lớp này. Gửi nhiều để vượt một hạn mức **nghiệp vụ**, ví dụ dùng mã giảm giá hai lần, là
  API6

## Bằng chứng phải có

- `vuln_class`: `RESOURCE_CONSUMPTION`
- `operation_key`: khoá của operation
- `parameter`: tên tham số điều khiển số lượng, ví dụ `limit`. Để trống nếu lỗ hổng là
  thiếu hạn mức số lần gọi chứ không gắn với tham số nào
- `request_id` và `response_id`: lần gửi vượt trần, hoặc lần gửi cuối của loạt. **Nếu lần gửi đó
  treo**, tức mục tiêu không trả lời trong trần thời gian, thì không có `response_id`: lấy
  `request_id` bằng `evidence_timeout` và **để trống** `response_id`
- `control_request_id` và `control_response_id`: lần gửi giá trị bình thường, cùng danh tính
- `differential`: **số đếm được**. Bao nhiêu phần tử trả về so với bao nhiêu yêu cầu, hoặc
  bao nhiêu lần gọi liên tiếp không bị chặn. Lớp này đo bằng số, nên `differential` không có
  số là không đủ
