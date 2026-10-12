## Danh tính

Chọn danh tính bằng tham số `as_identity`, không bao giờ tự dựng header `Authorization`.

Ba tầng đều chặn việc đó: tool từ chối, proxy trả 403, và danh tính là nơi duy nhất sinh
ra token. Tự ký token không làm bạn đi xa hơn, chỉ làm hỏng phép đối chứng.

`anonymous` là một danh tính hợp lệ. Thử một endpoint khi chưa đăng nhập là một phép thử
thật, không phải lỗi.
