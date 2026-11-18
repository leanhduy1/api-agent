## Khi chính SỰ THIẾU một thứ là lỗ hổng

Một phần lỗ hổng API không nằm ở một tham số làm việc sai, mà ở một tham số **đáng lẽ phải có mà
không có**. Operation đổi mật khẩu không đòi mật khẩu hiện tại. Operation liệt kê không có tham số
giới hạn số dòng. Operation ghi không có trường kiểm tra phiên bản.

Với loại này có một cái bẫy ở cửa gác bằng chứng, và nó đã làm mất **35 lượt nộp đo được** trên
các run trước:

**Đừng gõ tên thứ đang thiếu vào `parameter`.** Trường `parameter` nghĩa là "tham số **có thật**
của operation này mà lỗ hổng nằm ở nó", và code tra lại tên đó trong đặc tả. Thứ đang thiếu thì
không có trong đặc tả, nên khai nó vào đây làm finding **bị từ chối**, kèm câu "parameter ... không
có trong operation ...".

**Để trống `parameter`, rồi nói cái thiếu trong `description` và `differential`.** Lỗ hổng lúc này
là tính chất của **cả operation**, không của một trường, nên để trống là cách khai đúng chứ một
cách lách. Cùng finding ấy, bỏ đúng một trường, được nhận với căn cứ `doi_chung_khac_biet`.

Cùng luật, hai trường hợp họ hàng:

- **Tên bạn muốn khai là một header HTTP.** Nó đi vào `header_lien_quan`, không vào `parameter`, và
  header đó phải có thật trong request hoặc response bạn vừa trỏ tới
- **Bằng chứng của bạn nằm trên một đường dẫn đặc tả không khai.** `parameter` để trống, và nếu
  finding nói về **sự tồn tại** của đường dẫn ấy thì lớp là `INVENTORY` cộng
  `duong_dan_ngoai_dac_ta`. Nếu nó nói về **cấu hình** của máy chủ thì lớp là `MISCONFIGURATION`,
  và lúc đó `request_id` phải trỏ vào một request **thuộc operation bạn khai**, chứ vào đường dẫn
  ngoài đặc tả: dùng một lần gửi bình thường tới operation ấy làm bằng chứng, rồi kể đường dẫn kia
  trong `description`

Một câu để tự kiểm trước khi nộp: *tên tôi vừa gõ vào `parameter` có xuất hiện trong đặc tả của
đúng operation này không.* Nếu không thì để trống.
