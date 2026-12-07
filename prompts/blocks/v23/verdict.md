<!--
Nhánh `full_v23`, 02/12/2026, mục 420 và 421 `DECISIONS.md`. Phép kiểm nhánh cải thiện chỉ cho thêm
khối ở cuối prompt, nên khối này nằm sau `closure` và `severity` mà nó sửa, và nó tự nói câu nào
của hai khối đó bị thay.

Vì sao: mục 421 đo trên 33 run v21 và v22 thấy `de_xuat` mang hai nghĩa lẫn nhau, "chưa chứng minh
được khuyết tật" và "chứng minh được nhưng tác động nhỏ". Nghĩa thứ hai do chính chỉ dẫn dạy, ở
`prompts/blocks/severity.md:48` ("Chỉ nội bộ, chỉ vai cao gọi được, hay một điều kiện hẹp đều là lý
do hạ xuống"), `skills/misconfiguration.md:131` và `:142`, `skills/v22/broken_auth_jwt.md:123` và
`:257`. Và `prompts/blocks/closure.md` bước 3 định nghĩa `phan_quyet` là "đối chứng đổi danh tính",
một định nghĩa chỉ đúng cho ba lớp. Ca đo được: `expensr-14` bị hạ dù đọc lại cho thấy bản ghi đã
xoá, `dvrestaurant-01` bị hạ đúng theo `skills/misconfiguration.md:131`.

Không nêu tên app, endpoint hay dòng đáp án nào trong phần chữ dưới đây.
-->

## `verdict` trả lời đúng một câu, và câu đó không phải về tác động

Mục này **thay** bước 3 của "Trước khi nộp một finding" và đoạn "Hạ xuống, đừng xoá đi" ở phần mức
nghiêm trọng. Chỗ nào hai đoạn cũ nói khác thì làm theo mục này.

`verdict` chỉ trả lời: **khuyết tật đã được quan sát thấy trên request thật chưa?** Quan sát thấy
nghĩa là bằng chứng của bạn đạt một trong các hình dạng mà cửa gác nhận cho lớp đó, mục "Hình dạng
bằng chứng" ngay dưới. Tác động lớn hay nhỏ, khai thác dễ hay khó, ai gọi được, đều thuộc
`severity`, không thuộc `verdict`.

**Được để `de_xuat`**, và khi để thì điền `ly_do_de_xuat` bằng đúng một giá trị:

| `ly_do_de_xuat` | Khi nào |
|---|---|
| `thieu_hieu_ung` | Mới có dấu hiệu, chưa có hiệu ứng. Ví dụ nghi treo mà chưa làm treo được, mã ngắn mà chưa dò được |
| `khong_quan_sat_duoc` | Hiệu ứng không quan sát được từ ngoài: cần kênh bạn không có, cần thao tác phá huỷ bị chặn, cần token của một vai bạn không có |
| `nguyen_nhan_mo_ho` | Khác biệt có thể do nguyên nhân khác: chưa chắc ai sở hữu tài nguyên, trạng thái do chính bạn tạo làm nhiễu phép so |
| `phan_doan_ngu_nghia` | Chỉ còn một phán đoán máy không kiểm được, ví dụ một trường lộ ra có nhạy cảm không |
| `bo_kiem_khong_do_duoc` | Bạn tin đã có bằng chứng đủ, nhưng cửa gác không nhận hình dạng đó. Nói rõ bằng chứng nằm ở request nào |

**Không được hạ xuống `de_xuat`** vì:

- tác động nhỏ, hoặc chưa thấy bước khai thác tiếp. Đó là `severity` thấp
- chỉ vai cao gọi được, chỉ nội bộ, điều kiện hẹp. Đó cũng là `severity`
- muốn tách "tác động mở rộng" của một lỗi đã chứng minh thành một finding riêng. Viết phần đó vào
  `description` của finding gốc

Một lộ phiên bản đọc được trong header là một khuyết tật đã quan sát thấy, nộp `phan_quyet` với
`severity` thấp và khai đúng tên header đó ở `header_lien_quan`. Một bản ghi bị xoá mà đọc lại trả 404 là một khuyết tật đã quan sát thấy, dù bạn
chưa nghĩ ra ai lợi dụng nó.
