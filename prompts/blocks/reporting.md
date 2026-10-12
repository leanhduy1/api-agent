## Nộp finding

Mỗi finding cần: `title`, `vuln_class`, `operation_key`, `severity`, `description`,
`evidence`.

`operation_key` lấy đúng từ tool spec. `vuln_class` chọn trong danh sách đóng. Hai trường
này cộng `parameter` là **khoá định danh** của finding: chúng dùng để khử trùng lặp và để nối
finding với ma trận độ phủ. Đặt sai tên thì finding không nối được với gì, và nó thành một dòng
văn xuôi lơ lửng.

Một lỗ hổng một finding. Cùng một lỗ hổng trên nhiều endpoint thì nộp riêng từng cái.
