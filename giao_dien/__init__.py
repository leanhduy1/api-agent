"""Lớp trải nghiệm người dùng: trước, trong và sau một run. Xem mục 401 `DECISIONS.md`.

**Gói này cố ý nằm NGOÀI `agent/record._GOI_HANH_VI`**, nên sửa nó không đổi `code_sha256` và
không đổi hành vi agent. Nó nói chuyện với lõi qua đúng ba giao diện máy đã có:

1. dòng lệnh `python -m agent run`
2. sự kiện JSON của cờ `--tien-do-json`, ra stderr
3. thư mục run: `run.json`, `findings.json`, `coverage.json`, `evidence.sqlite`, `poc/`

`tests/test_giao_dien_tach_biet.py` khoá chuyện không gói nào trong `_GOI_HANH_VI` import gói này.
"""
