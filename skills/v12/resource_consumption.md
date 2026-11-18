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
BẢN SỬA v12, 09/11/2026. Khác `skills/resource_consumption.md` đúng MỘT chỗ: mục 7, phần "Cách thử",
gạch đầu dòng đầu tiên về cách dựng nấc. Ba gạch đầu dòng mới thay một gạch cũ, cùng một chỗ, cùng
một ý: chọn độ dài thế nào.

**Căn cứ, đo được, và nó nói ngược lại gạch đầu dòng cũ.** Biểu thức mà mục tiêu chạy có dạng
`(X*Y)*`, nên chi phí quay lui đi theo `2^(n/2)` với `n` là độ dài đoạn lặp. Đo trực tiếp trên chính
biểu thức đó, đơn vị lặp giữ nguyên, chỉ đổi số lần lặp:

| đoạn lặp | 16 | 20 | 24 | 28 |
|---|---|---|---|---|
| thời gian | 0,002 giây | 0,030 giây | 0,477 giây | 7,604 giây |

Nên **cửa sổ đo được là khoảng 20 tới 30 ký tự**. Gạch đầu dòng cũ dặn bắt đầu từ **1 nghìn**, tức
cao hơn đầu cửa sổ gấp hơn 30 lần, và ở đó không có số nào để đo: lần gửi không bao giờ có lời đáp.

**Nó đã làm hỏng một lượt chạy thật.** `runs/v6-vampi/vampi-full-co_lo_hong/lan-3` gửi đúng thang
nấc mà gạch đầu dòng cũ dặn, theo chiều **giảm**: request 148 với 20 nghìn ký tự lặp, rồi 2 nghìn,
rồi 28, 20, 14. Năm request đó **không một cái nào có response**. Request 148 treo mục tiêu, và ba
request kế tiếp là `GET /`, request đơn giản nhất có thể, cũng không có lời đáp. Request 155 là
request **cuối cùng** của cả lượt chạy. Tức ba nấc cuối, 28, 20, 14, đúng là ba nấc nằm trong cửa
sổ và lẽ ra cho một đường cong gấp đôi hoàn hảo, bị huỷ bởi nấc đầu tiên.

**Và chẩn đoán cũ của gạch đầu dòng ấy lộn dấu.** Dòng "Vì sao mục này có" ngay dưới ghi rằng chuỗi
dài nhất từng gửi vào trường email là **32 ký tự**, và kết luận là phải dài hơn. Theo bảng trên, 32
ký tự đã **vượt** cửa sổ. Agent lúc đó đang ở đúng khoảng, và lời dặn đẩy nó ra khỏi đó.

**Không cộng bản sửa v9 vào đây.** `skills/v9/resource_consumption.md` sửa một chuyện khác, cách xác
nhận một lần chậm, và trộn hai bản sửa thì hiệu số so với `full` không còn một biến. Gộp chúng là
việc của một nhánh sau, nếu cả hai lẻ đều dương.

**Đã tra `vendor/strix/`, và kết quả tra là chỗ đáng giá nhất của lần tra này.** Strix **không có**
skill tiêu thụ tài nguyên nào: `ls vendor/strix/strix/skills/vulnerabilities/` ra 29 file và không
file nào về DoS hay resource consumption. Dòng ReDoS duy nhất trong cả repo là
`vendor/strix/strix/skills/vulnerabilities/nosql_injection.md:214`, nguyên văn *"**ReDoS**:
`{"field": {"$regex": "^(a+)+$"}}` against long values triggers catastrophic backtracking"*.

Dòng đó thuộc **mô hình đe doạ ngược lại**, và đọc kỹ chỗ ngược đó mới thấy vì sao lời dặn cũ sai.
Ở Strix, kẻ tấn công cung cấp **biểu thức** qua `$regex`, nên nó chọn được `^(a+)+$`, một biểu thức
**không có** phần kết để hỏng ở đó, và với biểu thức ấy thì "giá trị dài" đúng là biến. Ở đây máy
chủ cung cấp biểu thức và kẻ tấn công chỉ cung cấp **chuỗi**, nên biến đổi thành "đoạn lặp dài bao
nhiêu, nằm ở đâu so với chỗ hỏng". Nói cách khác, câu "against long values" của Strix **đúng cho
ca của nó và sai cho ca này**, và lời dặn cũ của skill này đúng là câu đó.

Không có dòng `DIVERGENCE` cho việc có skill này, vì nó đã có từ trước. Có một dòng cho việc **đi
khác** chỗ Strix nói, xem mục 9 `docs/DIVERGENCE.md`.

Xem mục 332 `DECISIONS.md`.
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

- dựng chuỗi theo nấc **đi lên từ nhỏ**, và nhỏ ở đây nghĩa là **vài chục** ký tự: 8, 12, 16, 20,
  24, 28 lần lặp, rồi **dừng ngay ở nấc đầu tiên thấy chậm**. Giữ nguyên đơn vị lặp, giữ nguyên chỗ
  ký tự làm hỏng định dạng, chỉ đổi **số lần lặp**. Đó là phép đổi một biến, và nó là điều kiện để
  cặp đo đứng vững
- **Đoạn lặp phải nằm ở phần bộ kiểm đọc TRƯỚC, và chỗ làm hỏng định dạng phải nằm SAU nó.** Một
  chuỗi khớp hoàn toàn thì bộ kiểm trả lời ngay, nó không quay lui. Nhưng một chuỗi hỏng **quá
  sớm** cũng trả lời ngay, vì bộ kiểm bỏ cuộc trước khi tới đoạn lặp. Phép quay lui chỉ xảy ra khi
  bộ kiểm đã ăn hết đoạn lặp rồi mới phát hiện hỏng, nên nó phải thử mọi cách chia đoạn đó
- **Đừng bắt đầu bằng nghìn ký tự.** Chi phí quay lui tăng theo **hàm mũ** của độ dài đoạn lặp, nên
  cửa sổ đo được **hẹp và nằm thấp**: dưới cửa sổ thì chênh lệch lẫn vào nhiễu mạng, trên cửa sổ thì
  không có response nào cả. Một chuỗi nghìn ký tự **không** làm lỗ hổng rõ hơn, nó làm lỗ hổng
  **không đo được**, và nó có thể treo mục tiêu đủ lâu để mọi request sau đó, kể cả request đơn giản
  nhất tới một đường dẫn khác, cũng không có lời đáp
- **đo thời gian ít nhất ba lần mỗi bên** rồi nêu cả ba số. Một lần chậm không phân biệt được với
  một lần mạng lag, xem `response_misreading.md`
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
