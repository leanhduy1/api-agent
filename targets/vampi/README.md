# VAmPI

Mục tiêu kiểm thử thứ nhất. Ứng dụng cố tình cài lỗ hổng, chạy trong môi trường của nhóm.
Xem mục "Phạm vi kiểm thử" của `CLAUDE.md`.

## Nguồn

Upstream `https://github.com/erev0s/VAmPI`, commit `f16052dce83f05847133ec98f01c5193a41de7d8`
ngày 07/04/2026. Giấy phép ở `LICENSE.upstream`.

Cây mã nguồn nằm ở `targets/vampi-src/`, **không commit** vì nó là repo của bên khác và
`.gitignore` đã loại. Thứ duy nhất commit vào đây là `openapi3.yml`, chép nguyên văn không
sửa một ký tự, vì mục kiểm chứng 4 đếm operation từ chính file này và một file đã sửa thì
không còn chứng minh được gì.

Dựng lại cây mã nguồn:

```bash
git clone https://github.com/erev0s/VAmPI.git targets/vampi-src
git -C targets/vampi-src checkout f16052dce83f05847133ec98f01c5193a41de7d8
```

## Chạy

```bash
cd targets/vampi-src && docker compose up -d
curl -s http://localhost:5002/createdb    # bản vulnerable, nạp dữ liệu mẫu
curl -s http://localhost:5001/createdb    # bản secure
```

| Container | Cổng host | `vulnerable` | Dùng vào việc gì |
|---|---|---|---|
| `vampi-vulnerable` | 5002 | 1 | Đo tỷ lệ phát hiện đúng |
| `vampi-secure` | 5001 | 0 | Đo tỷ lệ cảnh báo sai trên bản đã vá |

Bản đã vá có sẵn từ upstream qua biến môi trường `vulnerable=0`, không phải tự vá. Lịch ở
`docs/PLAN.md` xếp việc dựng bản đã vá vào làn B tuần 5, với VAmPI thì nó xong luôn từ
tuần 1.

**`createdb` đặt lại toàn bộ dữ liệu.** Gọi nó giữa các run là cách dựng lại môi trường
sạch, tức việc mà lịch xếp vào làn B tuần 5. Gọi nó *trong* một run thì phá phép đối chứng,
vì trạng thái server đổi giữa hai lần gửi.

## Ba danh tính

Dữ liệu mẫu của upstream, xem `targets/vampi-src/models/user_model.py:98-101`. Đây là
credential của lab chứ không phải của ai cả, nên ghi thẳng vào đây được.

| Tên | Mật khẩu | Vai |
|---|---|---|
| `name1` | `pass1` | thường |
| `name2` | `pass2` | thường |
| `admin` | `pass1` | quản trị |

Đủ cho ràng buộc "2-3 tài khoản khác vai" của đề cương, và đủ cho phép đối chứng đổi danh
tính: hai tài khoản thường cùng vai để thử BOLA, một tài khoản quản trị để thử BFLA.

Đăng nhập trả JWT ở `POST /users/v1/login`, trường `auth_token`, dùng làm `Bearer`.

## Chỗ đặc tả không khớp thực tế

`servers` trong `openapi3.yml` ghi `http://localhost:5000`, là cổng **bên trong** container.
Cổng nhìn thấy từ ngoài là 5001 và 5002, và từ trong sandbox thì `localhost` lại là chính
sandbox. Nghĩa là không thể lấy `servers` làm địa chỉ mục tiêu, cũng không lấy một mình nó
làm allowlist của proxy. Xem mục `[VỠ]` ngày 29/09/2026 trong `DECISIONS.md`.
