# Expensr — Slice 1

API duyệt chi phí nội bộ, cố ý có lỗ hổng, dùng làm lab white-box của khóa học.

Chỉ chạy local. Không bao giờ expose ra internet. Cả hai cổng đều bind vào `127.0.0.1`.

Thiết kế đầy đủ nằm ở `target/SPEC.md`. Slice 1 mới implement phần auth, user, report và item.

## Yêu cầu

Chỉ cần Docker. Java và Maven được cài bên trong image lúc build, máy host không cần JDK.

## Chạy

```bash
cd target/expensr
docker compose up -d --build
```

API lên ở `http://127.0.0.1:8088`.

Cổng mặc định là 8088 chứ không phải 8080, vì 8080 thường đã bị Burp chiếm. Muốn đổi thì đặt biến môi trường:

```bash
API_PORT=9000 DB_PORT=5555 docker compose up -d
```

Dừng và xóa sạch dữ liệu:

```bash
docker compose down -v
```

Xóa volume là cách reset lab về trạng thái gốc. Seed data chỉ chạy khi bảng user còn rỗng.

## Tài khoản seed

Mật khẩu của cả ba đều là `Password123!`.

| Email | Vai trò | Có gì |
|---|---|---|
| `alice@expensr.test` | EMPLOYEE | 2 report, report đầu có 3 item |
| `bob@expensr.test` | EMPLOYEE | 1 report, 1 item |
| `carol@expensr.test` | FINANCE | 1 report |

Module 1 chỉ dùng alice và bob. Vai trò FINANCE của carol chưa có tác dụng gì ở slice 1, nó tồn tại sẵn để slice 3 dùng tiếp.

## Endpoints

```text
POST   /api/v1/auth/register
POST   /api/v1/auth/login
POST   /api/v1/auth/refresh
GET    /api/v1/me
PATCH  /api/v1/me
GET    /api/v1/reports
POST   /api/v1/reports
GET    /api/v1/reports/{id}
PATCH  /api/v1/reports/{id}
DELETE /api/v1/reports/{id}
GET    /api/v1/reports/{id}/items
POST   /api/v1/reports/{id}/items
GET    /api/v1/items/{id}
PATCH  /api/v1/items/{id}
```

Không có Swagger, không có tài liệu API. Đó là cố ý, vì Module 1 và Module 3 cần luyện tự dựng inventory.

## Lấy token nhanh

```bash
curl -s -X POST http://127.0.0.1:8088/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@expensr.test","password":"Password123!"}'
```

Dùng `Authorization: Bearer <accessToken>` cho mọi endpoint khác.

Access token sống 15 phút, refresh token sống 7 ngày và bị xoay vòng sau mỗi lần dùng.

## Đưa vào Burp

Trỏ Burp proxy vào cổng của nó như bình thường, rồi gửi request tới `http://127.0.0.1:8088`. Vì target không dùng TLS nên không cần cài CA certificate.

Thêm `127.0.0.1:8088` vào scope để HTTP history không bị lẫn.

## NIÊM PHONG CHO MODULE 1

Trong suốt Module 1, **không mở thư mục `src/`**.

Module 1 là vòng assessment hộp đen đầu tiên của khóa. Bạn chỉ có URL và hai tài khoản. Đọc source trước là tự bỏ đi bài tập giá trị nhất trong toàn khóa, và không lấy lại được.

Hết Module 1 mới mở ra đối chiếu, xem suy luận của mình đúng tới đâu và bỏ sót cái gì.

Từ Module 2 trở đi thì ngược lại, source là công cụ chính.

## Sau khi đã mở source

Cấu trúc để đọc theo Module 2:

```text
config/SecurityConfig.java     nơi rule request-level sống
security/JwtAuthFilter.java    identity được thiết lập ở đâu
security/JwtService.java       token được ký và kiểm ra sao
web/*Controller.java           bảng route và handler
web/dto/*.java                 tầng binding
domain/*.java                  entity và quan hệ
repo/*.java                    tầng truy cập dữ liệu
bootstrap/SeedData.java        dữ liệu mẫu
```

Ghi mọi thứ tìm được vào `target/VULN_LEDGER.md`.

## Cảnh báo

Ứng dụng này thiếu kiểm tra authorization ở nhiều chỗ, và điều đó là cố ý. Không dùng lại bất kỳ đoạn code nào ở đây cho dự án thật.
