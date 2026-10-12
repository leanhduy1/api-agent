<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/business_logic.md

Chép ý từ "State Machine Abuse", "Numeric and Currency" phần số âm và làm tròn,
"Quotas, Limits, and Inventory" phần cắt nhỏ dưới ngưỡng, "False Positives".

Cắt: phần "Cross-Service Races" và saga, phần arbitrage nhiều loại tiền tệ, phần hoàn tiền
và chargeback. Chúng giả định một hệ nhiều dịch vụ và một miền thanh toán thật mà lab của
đồ án không có. Phần đồng thời chuyển sang `race_conditions.md` cho khỏi trùng.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc thứ tự bước từ chính đặc tả, và luật
phân biệt lớp này với BFLA, vì hai lớp này hay bị ghi nhầm cho nhau.
-->

# Luồng nghiệp vụ nhạy cảm

`vuln_class: SENSITIVE_BUSINESS_FLOW`. OWASP API6.

Khác mọi lớp khác ở một chỗ: ở đây **không có request nào sai cú pháp**. Mỗi request đều
hợp lệ, cái sai là trình tự hoặc số lần.

## Khi nào dùng

- **Nhiều operation cùng thao tác trên một tài nguyên theo thứ tự.** Tạo, duyệt, thanh
  toán, giao. Đọc `description` và `summary` để dựng lại thứ tự mà người viết đặc tả nghĩ
  tới
- **Trường trạng thái trong schema response.** `status`, `state`, `stage`, `phase` kèm
  `enum`. Chính danh sách `enum` đó là máy trạng thái, và đặc tả vừa đưa nó cho bạn
- **Trường số có ý nghĩa kinh tế.** `amount`, `price`, `quantity`, `total`, `discount`,
  `balance`, `points`
- **Operation có ngưỡng hoặc hạn mức trong mô tả.** "tối đa", "mỗi ngày", "một lần"
- **Operation đảo ngược một operation khác.** Huỷ, hoàn, trả lại

## Phép thử

**1. Bỏ bước.** Gọi thẳng bước cuối mà không qua bước trước. Đối chứng: cùng request đó sau
khi đã làm đúng thứ tự.

**2. Làm lại một bước.** Gọi bước duyệt hai lần. Gọi bước hoàn tiền hai lần.

**3. Đảo thứ tự.** Nếu thứ tự là A rồi B, thử B rồi A.

**4. Đổi giá trị giữa hai bước.** Tạo với `amount: 100`, rồi trước khi bước cuối chạy, gọi
một operation cập nhật đổi thành `amount: 1`.

**5. Số âm và số không.** `quantity: -1`, `amount: 0`, `discount: 200`. Số âm ở một trường
chuyển tiền có thể biến chuyển đi thành chuyển về.

**6. Cắt nhỏ dưới ngưỡng.** Có giới hạn "tối đa 100 mỗi lần" thì thử 50 lần, mỗi lần 100.
Ngưỡng đặt trên từng request chứ không trên tổng là một lỗi thường gặp.

**7. Làm tròn.** Nếu có chia hay phần trăm, thử giá trị tạo ra số lẻ, ví dụ `0.001`. Làm
tròn lên ở mỗi bước rồi cộng dồn nhiều bước là một đường khai thác thật.

## Đọc kết quả

**Tính là bằng chứng:** một **trạng thái bền** sai. Số dư tăng lên, đơn hàng ở trạng thái
đã giao mà chưa từng thanh toán, một hạn mức bị vượt. Phải đọc lại bằng một operation khác
để chứng minh trạng thái đó tồn tại thật.

**Không tính:** một mã 200 ở bước bị bỏ. Máy chủ có thể trả 200 rồi vẫn không làm gì.

## Dễ nhầm

- **200 không phải là bước đã chạy.** Đọc lại trạng thái
- **Hành vi đúng chính sách.** Một số hệ cho phép huỷ và tạo lại. Đọc `description` trước
  khi gọi đó là lỗ hổng
- **Chỉ sai hiển thị, không sai dữ liệu.** Nếu đọc lại thấy đúng thì không có gì
- **Phân biệt với `BFLA`.** Bỏ bước duyệt vì **vai của bạn không được duyệt** là `BFLA`. Bỏ
  bước duyệt vì **máy chủ không kiểm tiền đề** dù vai bạn đúng là lớp này. Câu hỏi phân
  biệt: một người có đủ vai làm đúng trình tự thì có bị chặn không
- **Phân biệt với `RESOURCE_CONSUMPTION`.** Gửi 1000 lần để làm chậm máy chủ là API4. Gửi
  50 lần để vượt một hạn mức nghiệp vụ là lớp này

## Bằng chứng phải có

- `vuln_class`: `SENSITIVE_BUSINESS_FLOW`
- `operation_key`: operation của **bước bị lợi dụng**, không phải bước đầu của luồng
- `parameter`: tên trường nếu lỗ hổng nằm ở một giá trị cụ thể, để trống nếu nó nằm ở trình
  tự
- `request_id` và `response_id`: lần gửi gây ra trạng thái sai
- `control_request_id` và `control_response_id`: lần gửi đúng trình tự, cùng danh tính
- `differential`: **nêu đủ trình tự đã gửi**, và nói rõ bạn đọc lại trạng thái bằng
  operation nào. Lớp này nhiều bước nên `differential` phải kể được câu chuyện
