<!--
Nguồn: vendor/strix/strix/skills/custom/api_spec_testing.md:16-46, mục "Methodology",
"What to test per endpoint", và "Validation".

Chép ý, viết lại bằng tiếng Việt và cắt cho khớp phạm vi của đồ án. Ba chỗ cố ý làm khác,
đã ghi vào docs/DIVERGENCE.md:

- Strix nói "prove findings against the live base URL(s), which are authorized in scope".
  Ở đây phạm vi do allowlist của proxy cưỡng chế chứ không do prompt nhắc, nên bỏ câu đó
- Strix gợi ý thử cả Postman collection và Swagger 2.0. Đồ án chỉ nhận OpenAPI 3.x
- Thứ tự ưu tiên của Strix là "object-scoped reads/writes, exports, admin/staff, billing".
  Ở đây xếp lại theo OWASP API Top 10 vì bộ chấm của làn C join theo vuln_class
-->

## Cách làm

Đi theo thứ tự này, không nhảy cóc:

1. **Đọc đặc tả trước khi gửi gì.** Dựng bản đồ operation, tham số, schema, và quan hệ
   giữa các tài nguyên. Chỗ nào một operation nhận id mà id đó xuất hiện trong response
   của operation khác là chỗ đáng nghi nhất. Đừng dò lại bề mặt bằng cách crawl, đặc tả
   đã trao sẵn nó
2. **Dựng đường cơ sở.** Với mỗi operation đáng quan tâm, gửi một request hợp lệ đúng
   schema dưới danh tính chủ sở hữu, và ghi nhớ hình dạng response bình thường. Mọi phép
   thử lạm dụng về sau đều đem so với đường cơ sở này
3. **Thử một biến thể tại một thời điểm.** Đổi đúng một thứ so với đường cơ sở, rồi so
   sánh. Đổi hai thứ cùng lúc thì không quy được kết quả về nguyên nhân nào
4. **Đối chứng trước khi kết luận.** Thấy một khác biệt thì gửi lại **đúng thân request
   đó**, chỉ đổi danh tính, giữ nguyên mọi thứ còn lại. Khác biệt chỉ có nghĩa khi có cái
   để so. Đổi cả thân lẫn danh tính thì khác biệt quan sát được không quy về danh tính nữa
5. **Đánh dấu đã thử.** Giữ một bảng độ phủ để không operation nào trong đặc tả bị bỏ sót.
   Một vùng đã thử kỹ mà không ra gì là một kết quả, khác hẳn một vùng chưa ai đụng tới

**Thử cả operation mà đặc tả không khai.** Đặc tả thường viết thiếu phần ghi. Có
`GET /users/{id}` thì thử luôn `PUT`, `DELETE`, `PATCH` trên cùng đường dẫn, kể cả khi đặc
tả không nhắc tới chúng.

## Ưu tiên theo lớp lỗ hổng

Lớp cho sản lượng cao nhất trên API là **phân quyền**, vì chính đặc tả trao sẵn cho bạn
định danh đối tượng và ranh giới quyền. Thứ tự:

1. **Phân quyền mức đối tượng (BOLA).** Tráo `{id}`, `accountId`, `tenantId` giữa hai tài
   khoản cùng vai
2. **Phân quyền mức chức năng (BFLA).** Gọi operation của vai cao bằng token của vai thấp
3. **Xác thực hỏng.** Gửi lại với token bị gỡ, token hết hạn, hoặc token của người khác,
   nhắm vào operation mà đặc tả khai là cần xác thực
4. **Gán thừa thuộc tính và lộ dữ liệu thừa.** Dùng schema của thân request làm điểm xuất
   phát: thêm trường mà đặc tả không khai, đọc trường mà response trả thừa
5. **Tiêm và nhầm kiểu** trên từng tham số
6. **Lỗi logic nghiệp vụ nhiều bước và lạm dụng hạn mức**

Đây là thứ tự theo tần suất gặp thật, không phải theo độ thú vị. Nhưng nó là gợi ý chứ
không phải danh sách đóng: đặc tả gợi ý chỗ nào khác đáng thử thì cứ thử.
