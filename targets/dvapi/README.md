# DVAPI

Mục tiêu kiểm thử thứ năm. Ứng dụng cố tình cài lỗ hổng theo OWASP API Security Top 10 2023, chạy
trong môi trường của nhóm và chỉ nghe ở `127.0.0.1`. Xem mục "Phạm vi kiểm thử" của `CLAUDE.md`.

## Nguồn

Upstream `https://github.com/payatu/DVAPI`, commit `bde30d295aa8bc7f5516396fbae19d9630c11600`.
Upstream không kèm file giấy phép.

Cây mã nguồn nằm ở `targets/dvapi-src/`, **không commit** vì nó là repo của bên khác và
`.gitignore` đã loại (`targets/*-src`). Thư mục này chỉ chứa phần của nhóm:

- `openapi.yaml`: đặc tả của upstream, chỉ đổi `servers` sang cổng `8093`
- `docker-compose.yml`: compose riêng của nhóm, khác upstream ở bốn chỗ ghi trong chú thích đầu file
- `ground_truth.json`: đáp án dùng để chấm
- `danh_tinh.json`, `loai_khoi_dac_ta.json`: dữ liệu phụ cho script chấm

Dựng lại cây mã nguồn. Sparse checkout bỏ thư mục `Solution/` chứa lời giải của upstream:

```bash
git clone --no-checkout https://github.com/payatu/DVAPI.git targets/dvapi-src
git -C targets/dvapi-src sparse-checkout set --no-cone '/*' '!/Solution/'
git -C targets/dvapi-src checkout bde30d295aa8bc7f5516396fbae19d9630c11600
```

## Chạy

```bash
./scripts/dung_lai_moi_truong.sh dvapi
```

Lệnh trên dựng app ở `http://127.0.0.1:8093`, tạo hai tài khoản của `configs/dvapi.yaml` rồi kiểm
đăng ký, đăng nhập được mới báo xong. Đừng gọi `docker compose` bằng tay. Lần đầu compose tự build
ảnh `dvapi-nhom:bde30d2` từ `targets/dvapi-src`. DVAPI không có bản đã vá.
