<!--
Nhánh `full_v23`, 02/12/2026, chép từ `skills/ssrf.md` và sửa đúng một mục: "Chứng minh một SSRF mù".
Bản gốc nói "không có đường dùng OAST", đúng khi viết, sai từ khi `full_v23` có bộ thu SSRF trong mạng
lab (mục 420 `DECISIONS.md`) và tool `bo_thu_url`. Lượt critic 02/12/2026 bắt được chỗ hai nơi dạy
ngược nhau. Phần còn lại giữ nguyên chữ của bản gốc, kể cả chú thích nguồn ở dưới.
-->

<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/ssrf.md

Chép ý từ "Address Variants", "URL Confusion", "Redirect Abuse", "False Positives".

Cắt: toàn bộ "Protocol Exploitation" (gopher, file, jar, smb, php wrapper) và phần
CRLF vào dòng request. Chúng nhắm vào thư viện tải URL kiểu cũ, còn ba lab của đồ án dùng
client HTTP hiện đại. Cắt luôn phần OAST và callback bên ngoài, vì phạm vi hai bậc không
cho gửi request đổi trạng thái ra host ngoài, xem mục 27 của docs/DIVERGENCE.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đi từ tín hiệu trong schema, đây đúng là ví
dụ mà docs/PLAN.md nêu cho skill `spec_reasoning.md` sẽ viết sau. Và một mục riêng về việc
chứng minh SSRF **mù** trong điều kiện không có máy chủ nghe bên ngoài.
-->

# SSRF

`vuln_class: SSRF`. OWASP API7.

Luật một câu: chỗ nào máy chủ nhận một URL rồi tự đi tải, chỗ đó là ứng viên.

## Khi nào dùng

Đây là lớp mà đặc tả nói cho bạn nhiều nhất, vì tín hiệu nằm ngay trong tên và kiểu trường:

- **Trường có `format: uri` hoặc `format: url`.** Tín hiệu trực tiếp nhất
- **Tên trường gợi một tài nguyên ở xa.** `url`, `uri`, `link`, `href`, `src`, `source`,
  `target`, `callback`, `webhook`, `redirect`, `endpoint`, `avatarUrl`, `imageUrl`,
  `documentUrl`, `feedUrl`
- **Trường nhận host hoặc cổng riêng lẻ.** `host`, `hostname`, `server`, `port`, `domain`
- **Operation nhập dữ liệu từ nơi khác.** `import`, `fetch`, `sync`, `crawl`, `preview`,
  `proxy`, `render`, `convert`, `screenshot`
- **Operation đăng ký webhook.** Máy chủ sẽ gọi URL đó về sau

Chuỗi suy luận đáng nhớ: trường `avatarUrl` nhận một URL nghĩa là máy chủ phải tải nó về
nghĩa là có một client HTTP phía máy chủ nghĩa là có thể SSRF. Đây là kiểu suy luận mà
`docs/PLAN.md` xếp vào skill `spec_reasoning.md`.

## Phép thử

**1. Trỏ về chính máy chủ.** Gửi `http://127.0.0.1:<cổng của mục tiêu>/` vào trường URL. So
với một URL hợp lệ.

**2. Trỏ tới cổng khác trên cùng máy.** `http://127.0.0.1:22/`, `http://127.0.0.1:3306/`,
`http://127.0.0.1:6379/`. Một cổng mở và một cổng đóng cho hành vi khác nhau, và chính
khác biệt đó là bằng chứng.

**3. Địa chỉ nội bộ.** `http://169.254.169.254/` là điểm metadata của nhiều nền tảng đám
mây. `http://10.0.0.1/`, `http://192.168.1.1/`.

**4. Biến thể viết địa chỉ.** Nếu có bộ lọc chặn `127.0.0.1` thì thử `127.1`, `2130706433`,
`0x7f000001`, `[::1]`, `[::ffff:127.0.0.1]`, `localhost.`, `LOCALHOST`.

**5. Lẫn lộn cú pháp URL.** `http://mục-tiêu@127.0.0.1/`, `http://127.0.0.1#@mục-tiêu/`,
`//127.0.0.1/`. Bộ lọc và client HTTP có thể phân tích khác nhau.

**6. Qua chuyển hướng.** Nếu bộ lọc chỉ xét URL ban đầu, trỏ nó tới một URL trên chính mục
tiêu mà bạn biết sẽ trả 302 về địa chỉ nội bộ.

## Chứng minh một SSRF mù

**Khi run có tool `bo_thu_url`, dùng nó trước.** Nó cấp một URL của bộ thu nằm trong mạng lab,
kèm một token. Đặt đúng URL đó vào tham số nghi vấn, gửi request, rồi nộp finding với
`bo_thu_token`. Cửa gác hỏi bộ thu: có một lần gọi mang token từ máy mục tiêu trong lúc request
đó chạy thì đó là bằng chứng mức cao nhất, kể cả khi response không khác gì. Bạn tự gọi URL đó
không được tính, vì sandbox không tới được bộ thu.

Run không có tool đó thì phạm vi hai bậc không cho gửi request ra host ngoài, nên không có
đường dùng OAST. Khi đó làm việc quanh ràng buộc này:

- **Khác biệt theo thời gian.** Cổng đóng thường trả lỗi ngay, cổng bị lọc thì hết giờ.
  Gửi mỗi bên ít nhất ba lần và so thời gian
- **Khác biệt theo thông báo lỗi.** "connection refused" khác "timeout" khác "invalid
  URL". Ba thông báo khác nhau cho ba địa chỉ khác nhau là một bằng chứng tốt
- **Chính mục tiêu làm chỗ nghe.** Trỏ URL về một operation của chính mục tiêu mà bạn quan
  sát được hiệu ứng, ví dụ một operation ghi. Nếu nó chạy thì bạn có bằng chứng máy chủ
  thật sự đi tải

Không chứng minh được bằng ba cách trên thì nộp `verdict: de_xuat` và nói rõ còn thiếu gì.

## Đọc kết quả

**Tính là bằng chứng:**

- Nội dung của một dịch vụ nội bộ xuất hiện trong response
- Hành vi **phân biệt được và lặp lại được** giữa cổng mở, cổng đóng, và địa chỉ không tồn
  tại
- Thông báo lỗi tiết lộ máy chủ đã thật sự thử kết nối tới địa chỉ bạn đưa

**Không tính:** một lần hết giờ. Mạng hay hết giờ vì lý do khác.

## Dễ nhầm

- **Client mới là bên tải, không phải máy chủ.** Nếu trường URL chỉ được lưu lại rồi trả về
  cho client hiển thị thì không có SSRF. Kiểm: máy chủ có biểu hiện gì cho thấy nó đã đi
  tải không
- **Máy chủ chỉ kiểm tra cú pháp URL** rồi lưu. Lỗi "invalid URL" cho mọi địa chỉ, kể cả
  địa chỉ hợp lệ, là dấu hiệu nó không đi tải gì
- **Egress bị chặn hoàn toàn.** Nếu mọi địa chỉ và mọi giao thức đều cho cùng một lỗi thì
  máy chủ không ra ngoài được, và đó là phòng thủ đúng
- **Nhớ proxy của chính mình.** Mục tiêu chạy trong lab và traffic của **bạn** đi qua
  proxy, nhưng traffic **của mục tiêu** thì không. Đừng đọc một dòng trong kho bằng chứng
  của mình rồi tưởng đó là request của mục tiêu

## Bằng chứng phải có

- `vuln_class`: `SSRF`
- `operation_key`: khoá của operation nhận URL
- `parameter`: **tên trường nhận URL**. Bắt buộc
- `request_id` và `response_id`: lần gửi URL nội bộ
- `control_request_id` và `control_response_id`: lần gửi một URL khác, cùng danh tính, để
  cho thấy khác biệt quy về địa chỉ. Ví dụ cổng mở đối chiếu cổng đóng
- `differential`: địa chỉ nào cho kết quả nào, và với phép thử theo thời gian thì nêu số
  lần lặp và thời gian từng lần
