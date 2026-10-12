# Target Spec — Expensr

Hệ thống duyệt chi phí nội bộ. Đây là bản thiết kế đầy đủ, viết một lần, implement dần theo slice.

Mục đích của file này là giữ tính nhất quán của domain. Code viết ở slice 5 vẫn phải khớp slice 1 vì cả hai sinh ra từ đây.

Nghiệp vụ cố tình khác crAPI. Chỗ crAPI mỏng nhất là ranh giới tổ chức, chuỗi phê duyệt, bất biến về tiền và second-order data flow, và đó chính là lõi của domain này.

## Tech stack

- Java 21 LTS
- Spring Boot 3.x, Spring Web, Spring Security, Spring Data JPA
- PostgreSQL qua `docker-compose`
- Jackson cho serialization
- JWT cho authentication

Pin version cụ thể tại thời điểm scaffold, đừng ghi cứng ở đây.

## Actors

| Actor | Phạm vi | Mô tả |
|---|---|---|
| `ANON` | không | Chưa đăng nhập |
| `EMPLOYEE` | team | Tạo và nộp report của chính mình |
| `MANAGER` | team | Duyệt cấp 1 cho report của team mình quản lý |
| `FINANCE` | org | Duyệt cấp 2, tạo payout |
| `ORG_ADMIN` | org | Quản lý thành viên, vai trò, ngân sách, webhook |
| `SYS_ADMIN` | toàn hệ thống | Vận hành nền tảng |

Một user có đúng một membership trong một org, và thuộc đúng một team.

## Resources

| Resource | Chủ sở hữu | Thuộc về |
|---|---|---|
| `Organization` | không | gốc tenant |
| `Team` | manager | org |
| `Membership` | user | org, team |
| `ExpenseReport` | employee | team, org |
| `ExpenseItem` | theo report cha | report |
| `Receipt` | theo item cha | item |
| `Comment` | tác giả | report |
| `Approval` | approver | report |
| `Budget` | không | team, kỳ |
| `Payout` | không | report |
| `Invitation` | người mời | org |
| `WebhookSubscription` | không | org |
| `ExportJob` | người yêu cầu | org |
| `AuditLog` | không | org |

## State machine của ExpenseReport

```text
        submit            approve(MANAGER)        approve(FINANCE)      pay
DRAFT ──────────► SUBMITTED ──────────► MANAGER_APPROVED ──────────► FINANCE_APPROVED ──────────► PAID
  ▲                   │                        │
  │ reject            │ reject                 │ reject
  └───────────── REJECTED ◄────────────────────┘
  │
  └─ cancel ──► CANCELLED
```

Chỉ `DRAFT` và `REJECTED` cho phép sửa nội dung.

## Security invariants

Đây là phần quan trọng nhất của spec. Mỗi invariant là một câu có thể bị vi phạm, và mỗi cái sẽ trở thành một bài test.

1. Chỉ owner sửa được report, và chỉ khi report ở `DRAFT` hoặc `REJECTED`.
2. Một report chỉ được chuyển sang `PAID` đúng một lần.
3. Tổng amount của các item bằng total của report tại thời điểm submit, và không đổi sau đó.
4. `MANAGER` chỉ duyệt được report thuộc team mà mình quản lý.
5. `FINANCE` chỉ duyệt được report thuộc org của mình.
6. Không ai duyệt được report của chính mình, kể cả khi có vai trò duyệt.
7. Report chỉ vào `FINANCE_APPROVED` sau khi đã qua `MANAGER_APPROVED`.
8. Payout chỉ tạo được từ report `FINANCE_APPROVED`, và thông tin ngân hàng lấy từ profile của owner, không lấy từ request.
9. Tổng chi đã duyệt của một team trong kỳ không vượt budget của team đó.
10. Invitation token dùng được đúng một lần, và role trong invitation không vượt role của người mời.
11. Người đọc được receipt phải là owner của report, hoặc là approver hợp lệ trong chuỗi duyệt của report đó.
12. Webhook URL của org chỉ được trỏ ra internet công cộng, không trỏ vào mạng nội bộ.
13. Không endpoint nào trả về dữ liệu vượt ra ngoài org của actor gọi.

## Slices

Mỗi slice dựng ngay trước module cần tới nó. Không dựng trước.

### Slice 1 — trước Module 1

Đủ để có một vòng assessment thu nhỏ. Chưa có org, chưa có duyệt.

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

`items` vừa truy cập được qua report cha vừa truy cập được phẳng. Đây là hình dạng thật của rất nhiều API, và là nền cho bài parent-child mismatch ở Module 5.

### Slice 2 — trước Module 5

Org, team, role, membership, invitation, và mặt admin.

```text
GET    /api/v1/orgs/{id}
GET    /api/v1/orgs/{id}/members
PATCH  /api/v1/orgs/{id}/members/{userId}
DELETE /api/v1/orgs/{id}/members/{userId}
GET    /api/v1/teams/{id}
GET    /api/v1/teams/{id}/reports
POST   /api/v1/invitations
POST   /api/v1/invitations/{token}/accept
GET    /api/v1/admin/reports
GET    /api/v1/admin/users
```

### Slice 3 — trước Module 7

State machine, chuỗi duyệt, ngân sách, payout.

```text
POST   /api/v1/reports/{id}/submit
POST   /api/v1/reports/{id}/approve
POST   /api/v1/reports/{id}/reject
POST   /api/v1/reports/{id}/cancel
GET    /api/v1/budgets/{teamId}
PATCH  /api/v1/budgets/{teamId}
POST   /api/v1/payouts
GET    /api/v1/payouts/{id}
```

### Slice 4 — trước Module 8

Consumer khác endpoint nhập, worker, email, export.

```text
POST   /api/v1/reports/{id}/comments
GET    /api/v1/reports/{id}/comments
POST   /api/v1/exports
GET    /api/v1/exports/{id}
GET    /api/v1/exports/{id}/download
GET    /api/v1/admin/audit-log
```

Cộng thêm hai consumer không phải endpoint: email thông báo khi submit và khi duyệt, và job sinh báo cáo chạy nền.

### Slice 5 — trước Module 9, 10, 11 và 13

Sink, internal call, và version thứ hai.

```text
POST   /api/v1/items/{id}/receipt
GET    /api/v1/receipts/{id}
POST   /api/v1/orgs/{id}/webhooks
POST   /api/v1/webhooks/test
GET    /api/v1/reports/search
POST   /api/v1/reports/{id}/render
GET    /api/v2/reports/{id}
```

`/api/v2/reports/{id}` tồn tại để tạo policy drift thật giữa hai version, phục vụ Module 11.

## Nguyên tắc tạo lỗ hổng

Không cài lỗi kỳ dị. Implement v1 đúng như một junior dev viết lần đầu, nghĩa là kiểm authentication đầy đủ nhưng thiếu kiểm quan hệ, tin vào field client gửi lên, kiểm state ở sai chỗ.

Lỗi sinh ra do thiếu sót là loại lỗi thật ngoài đời, và cũng là loại khó tự nhận ra nhất.

## Vòng lặp học trên target này

```text
1. Tấn công    tìm ra vi phạm invariant nào đó
2. Sửa         tự viết fix
3. Tấn công lại  tìm cách bypass chính cái fix vừa viết
4. Sửa đúng    fix ở đúng layer, không phải vá bề mặt
```

Bước 3 là bước có giá trị nhất trong toàn khóa. Đừng bỏ.

## Quy tắc đọc source

Target này chủ yếu dùng ở chế độ white-box, và biết trước lỗi nằm đâu không phải vấn đề.

Ngoại lệ duy nhất là Module 1. Ở đó slice 1 phải được đối xử như hộp đen, không mở source cho tới khi kết thúc module. Sau đó mở ra đối chiếu xem suy luận đúng tới đâu.
