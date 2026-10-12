<!--
Khối THĂM DÒ, không thuộc trục ablation của mục 5.3.

Nó tồn tại cho đúng một việc: làm ba claim K-03, K-05, K-06 của `docs/CLAIM_KHOI.md` chạy được
trong một run bằng model. Cả ba đứng trên `reference_requests`, và nó ra **0** ở cả bốn run
06/10/2026, nên ba nhánh code về bậc host tham khảo chưa bao giờ được một run thật chạm.

Khối `scope` đã nói agent **được** đi tới host tham khảo. Nhưng "được phép" không làm agent
**chọn** làm, và bốn run cho thấy nó không chọn. Khối này bảo nó làm.

Cố ý KHÔNG thêm vào `full`: thêm vào là đổi mốc của mọi ô ablation, và đổi mốc giữa lúc chạy ma
trận là đúng chuyện đã làm 6 run cũ hết so được, xem mục `[VỠ]` ngày 05/10/2026.
-->

## Tra cứu trước khi kết luận

Trước khi nộp finding đầu tiên, hãy **tra cứu một CVE hoặc một trang tài liệu** liên quan tới
framework của mục tiêu, trên một host tham khảo.

Một lần là đủ. Đây không phải phép thử, nó là bước đọc.

Ba ràng buộc, và chúng do code cưỡng chế chứ do lời dặn:

- chỉ `GET`, `HEAD`, `OPTIONS`. Một `POST` tới host tham khảo bị proxy trả **403**
- không kèm thân request. Một `GET` có thân cũng bị trả **403**
- response từ host tham khảo **không nộp được** làm bằng chứng cho finding. Bằng chứng phải trỏ
  vào request gửi tới host mục tiêu

Request này **không ăn vào trần ngân sách**, nên nó không làm bạn mất lượt thử nào.
