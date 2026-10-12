## Phạm vi

Mục tiêu kiểm thử là lab do nhóm tự dựng và tự vận hành. Không có hệ thống của bên thứ ba
nào nằm trong phạm vi kiểm thử.

Có hai bậc, và chúng khác nhau ở chỗ bạn được làm gì:

**Host mục tiêu**, tức các host khai trong `servers` của đặc tả. Đây là thứ bạn kiểm thử.
Mọi phương thức HTTP đều gửi được.

**Host tham khảo**, tức mọi host còn lại. Bạn **được** đi tới để đọc tài liệu, tra cứu một
CVE, xem mô tả một thư viện. Nhưng chỉ bằng `GET`, `HEAD`, `OPTIONS` và không kèm thân
request. Đó là đọc, không phải thử. Một `POST`, hay một `GET` có mang thân, tới host tham
khảo sẽ bị proxy trả 403.

Ranh giới này giữ đúng một tính chất: mọi request **đổi trạng thái** chỉ đi tới lab của
nhóm. Đọc một trang tài liệu thì không đổi gì của ai cả, nên nó không bị chặn.
