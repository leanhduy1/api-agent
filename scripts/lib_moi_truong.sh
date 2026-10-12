#!/usr/bin/env bash
# Hàm dùng chung để dựng lại môi trường sạch cho ba mục tiêu. `source` vào, không chạy thẳng.
#
# Dùng bởi `scripts/dung_lai_moi_truong.sh` và `scripts/check_run_e2e.sh`. Lý do tách ra: mục
# `[VỠ]` ngày 30/09/2026 chốt rằng "kịch bản dựng lại môi trường của làn B tuần 5 sẽ dùng cùng hàm
# đó", tức cùng vòng lặp kiểm sau `createdb`. Hai bản sao của một vòng lặp thì một bản sẽ trôi.
#
# **Luật chung của mọi hàm ở đây: chỉ trả 0 sau một quan sát, không sau một mã thoát.** Đây không
# phải sự cẩn thận thừa. `GET /createdb` của VAmPI trả 200 trong khi thiếu tài khoản quản trị,
# đo được 1 lần trên 40, và `docker compose up` trả 0 trước khi ứng dụng nhận request. Cả hai đều
# là "lệnh chạy xong" mà không phải "môi trường sẵn sàng".
#
# Tra Strix trước khi viết, ngày 01/10/2026: **không có gì tương ứng, và đó là kết luận đúng chứ
# không phải chỗ bỏ sót.** Tra bằng:
#
#   grep -rniE "reset the (environment|target)|between runs|clean state|teardown" vendor/strix/strix/
#   grep -rniE "idempoten|state pollution|contaminat" vendor/strix/strix/skills/ vendor/strix/strix/core/
#
# Mọi dòng khớp thuộc đúng hai loại: teardown sandbox **của chính Strix**
# (`core/execution.py:710`, `runtime/docker_client.py:287`), và nội dung lớp lỗ hổng nói về
# idempotency **của mục tiêu** (`skills/vulnerabilities/business_logic.md`). Không dòng nào nói về
# việc đưa mục tiêu về trạng thái sạch giữa hai lần chạy. Hợp lý: Strix chạy trên hệ thống của
# khách nên nó không có quyền đó. Đồ án thì mục tiêu là lab tự dựng, và phép đo lặp 3 lần của tuần
# 6-8 vô nghĩa nếu lần 2 chạy trên dữ liệu mà lần 1 để lại. Đây là loại 1 mục "Phản biện Strix"
# của `CLAUDE.md`: Strix giải một bài toán khác.
#
# Một bẫy đã tránh, ghi vì `CLAUDE.md` nêu đích danh nó: `vendor/strix/strix/runtime/caido_bootstrap.py`
# dò sẵn sàng bằng một request thật, và chép sang thì hỏng vì request dò thành dòng số 1 của
# `evidence.sqlite`. Ở đây **không hỏng**, vì kịch bản này chạy trước run và không đi qua proxy,
# nên request dò của nó không vào kho bằng chứng nào. Điều kiện đó phải giữ: đừng gọi các hàm này
# từ bên trong một run.

mt_bao() { printf '  %s\n' "$*"; }
mt_hong() { printf 'HONG: %s\n' "$*" >&2; }

# mt_cho <url> <so_giay> <ten> -> 0 khi máy chủ trả bất kỳ mã HTTP nào
#
# Đợi máy chủ **trả lời**, không đợi nó trả 200. Một 401 hay 404 cũng là trả lời, và với expensr thì
# mọi đường dẫn trừ `/auth` đều nằm sau bộ lọc JWT nên 200 không phải dấu hiệu dùng được.
mt_cho() {
  local url="$1" giay="$2" ten="$3" i=0
  while [ "$i" -lt "$giay" ]; do
    if curl -s -o /dev/null -m 3 "$url" 2>/dev/null; then
      [ "$i" -eq 0 ] || mt_bao "$ten tra loi sau ${i}s"
      return 0
    fi
    i=$((i + 1))
    sleep 1
  done
  mt_hong "$ten khong tra loi sau ${giay}s: $url"
  return 1
}

# mt_vampi_seed <cong> -> 0 khi database có đúng ba người dùng seed và một trong số đó là `admin`
#
# `GET /createdb` hỏng khoảng 1 lần trên 40 và khi hỏng thì **mất tài khoản quản trị**, nên mọi
# phép thử BFLA của run đó vô nghĩa mà không gì báo. Nguyên nhân ở `models/user_model.py:87` cộng
# `models/books_model.py:9`: mỗi user seed một sách tên `"bookTitle" + randrange(100)`, mà
# `book_title` khai `unique=True` toàn cục, nên ba lần rút từ 100 giá trị trùng khoảng 3 phần trăm
# và `IntegrityError` ném ở user thứ ba, đúng là `admin`. Xem mục `[VỠ]` ngày 30/09/2026.
#
# Gặp lại thật ngày 01/10/2026 ngay lần gọi đầu của phiên, nên con số 1 trên 40 không phải lý thuyết.
mt_vampi_seed() {
  local cong="$1" lan ma danh_sach so_user
  for lan in 1 2 3 4 5; do
    ma="$(curl -s -o /dev/null -w '%{http_code}' -m 20 "http://localhost:$cong/createdb")"
    danh_sach="$(curl -s -m 10 "http://localhost:$cong/users/v1")"
    so_user="$(printf '%s' "$danh_sach" | grep -o '"username"' | wc -l | tr -d ' ')"
    if [ "$ma" = "200" ] && [ "$so_user" = "3" ] && printf '%s' "$danh_sach" | grep -q '"admin"'; then
      [ "$lan" = "1" ] || mt_bao "(cong $cong: createdb phai goi lai $lan lan)"
      return 0
    fi
    mt_bao "cong $cong: createdb lan $lan khong sach: ma=$ma so_user=$so_user"
    sleep 2
  done
  mt_hong "cong $cong: createdb khong cho ra du lieu seed sach sau 5 lan."
  mt_hong "      Xem muc [VO] ngay 30/09/2026 trong DECISIONS.md"
  return 1
}
