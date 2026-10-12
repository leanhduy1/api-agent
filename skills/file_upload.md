<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/insecure_file_uploads.md

Chép ý từ phần kiểm kiểu tệp dựa vào phần mở rộng, phần lẫn lộn `Content-Type`, phần đường
dẫn lưu trữ, và mục "False Positives".

Cắt: phần bộ chuyển đổi ảnh (ImageMagick, ghostscript), phần polyglot, phần zip slip và
giải nén, phần quét virus. Ba lab của đồ án không có bộ chuyển đổi nào, và các kỹ thuật đó
đòi công cụ dựng tệp mà ảnh sandbox không có.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc từ `requestBody` kiểu multipart trong
đặc tả, và luật chọn `vuln_class` cho lớp này vì nó không có mục riêng trong OWASP API.
-->

# Tải tệp lên không an toàn

`vuln_class: INJECTION`. Không có mục riêng trong OWASP API Top 10 2023. Dùng `INJECTION`
vì cơ chế là đưa nội dung do kẻ tấn công kiểm soát vào chỗ máy chủ sẽ diễn giải.

Nếu điều bạn chứng minh được chỉ là ghi đè tệp của người khác thì lớp đúng là `BOLA`, không
phải lớp này. Cơ chế quyết định lớp.

## Khi nào dùng

- **`requestBody` có `content: multipart/form-data`** với một trường `type: string,
  format: binary`. Tín hiệu trực tiếp, đọc thẳng từ đặc tả
- **Tên trường gợi tệp.** `file`, `upload`, `attachment`, `avatar`, `image`, `document`,
  `photo`
- **Operation có `filename` trong schema.** Nếu client đặt được tên tệp thì đó là ứng viên
  cho đường dẫn
- **Một operation đọc lại tệp đã tải.** Không có đường đọc lại thì phần lớn phép thử ở đây
  không chứng minh được gì

Không có operation nào như vậy trong đặc tả thì **bỏ qua lớp này**, đừng tốn ngân sách.

## Phép thử

**1. Kiểu tệp không mong đợi.** Tải một tệp `.html` hoặc `.svg` lên chỗ nhận ảnh. Đối
chứng: tải một ảnh hợp lệ, cùng danh tính.

**2. Sai lệch giữa phần mở rộng và nội dung.** Đặt tên `anh.png` nhưng nội dung là HTML.
Và ngược lại: nội dung ảnh hợp lệ nhưng tên `x.html`.

**3. `Content-Type` sai.** Khai `image/png` cho nội dung HTML.

**4. Đường dẫn trong tên tệp.** `../../x.txt`, `..%2f..%2fx.txt`. Chỉ tính là bằng chứng
khi đọc lại được tệp ở chỗ không nên có nó.

**5. Ghi đè tệp người khác.** Tải lên bằng B với tên tệp trùng tệp của A, rồi đọc lại bằng
A. Nếu được thì lớp là `BOLA`.

**6. Đọc lại và xem cách phục vụ.** Đọc header `Content-Type` và
`Content-Disposition` của response khi tải tệp về. `Content-Type: text/html` không kèm
`Content-Disposition: attachment` là một phát hiện có ý nghĩa.

**7. Kích thước.** Tải một tệp rất lớn. Nếu không có giới hạn thì lớp là
`RESOURCE_CONSUMPTION`, không phải lớp này.

## Đọc kết quả

**Tính là bằng chứng:** tệp tải lên được **đọc lại** và máy chủ phục vụ nó theo cách nguy
hiểm, hoặc nó nằm ở một đường dẫn mà tên tệp của bạn quyết định.

**Không tính:** chỉ tải lên thành công. Rất nhiều hệ nhận mọi tệp rồi mới xử lý an toàn khi
phục vụ.

## Dễ nhầm

- **Tệp lưu lại nhưng không bao giờ phục vụ lại.** Không có đường đọc lại thì không có tác
  động, và đó là một thiết kế hợp lệ
- **Luôn phục vụ kèm `Content-Disposition: attachment` và `X-Content-Type-Options: nosniff`.**
  Đó là phòng thủ đúng, dù tệp là HTML
- **Tên tệp bị đổi thành một chuỗi ngẫu nhiên.** Đường dẫn do máy chủ quyết thì phép thử 4
  và 5 không áp dụng
- **200 không phải là đã lưu.** Đọc lại để chắc

## Bằng chứng phải có

- `vuln_class`: `INJECTION`, hoặc `BOLA` nếu cơ chế là ghi đè tệp người khác
- `operation_key`: khoá của operation tải lên
- `parameter`: tên trường nhận tệp, hoặc `filename` nếu lỗ hổng nằm ở tên tệp
- `request_id` và `response_id`: lần tải lên
- `control_request_id` và `control_response_id`: lần tải một tệp hợp lệ, cùng danh tính
- `differential`: nói rõ **bạn đọc lại bằng operation nào** và máy chủ phục vụ nó thế nào.
  Không có phần đọc lại thì `verdict` là `de_xuat`
