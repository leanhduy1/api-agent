#!/usr/bin/env bash
# Dựng lại môi trường sạch cho một mục tiêu, hoặc cho cả ba.
#
# `docs/PLAN.md:461`, ô tuần 5 làn B: "Kịch bản dựng lại môi trường sạch giữa các run".
#
# Vì sao nó phải là một kịch bản chứ không phải ba dòng trong README. Phép đo của tuần 6-8 lặp mỗi
# cấu hình 3 lần, và mỗi lần chạy **làm đổi dữ liệu của mục tiêu**. Ba chỗ đã đo được chuyện đó:
#
# 1. VAmPI: sau một run, `name1` thành `admin@mail.com` và có thêm người dùng `moi1`
# 2. expensr: `probe_vulns.sh` đổi trạng thái report, đổi vai của `bob`, và **xoá** report 3, nên
#    chạy hai lượt trên cùng một database thì lượt sau trượt. Xảy ra thật ngày 30/09/2026
# 3. VAmPI bản đã vá: một phép thử BOLA đổi mật khẩu người khác lại đổi mật khẩu của **chính kẻ
#    gửi**, nên harness tự khoá danh tính của nó giữa run. Xem mục `[VỠ]` ngày 30/09/2026
#
# Nếu lần 2 chạy trên dữ liệu lần 1 để lại thì ba lần lặp không còn là ba phép đo độc lập, và độ
# lệch chuẩn tính ra được sẽ nhỏ hơn thật vì một lý do không liên quan tới agent.
#
# Tra Strix: không có gì tương ứng, lý do và lệnh tra ghi ở đầu `scripts/lib_moi_truong.sh`.
#
# Dùng:
#   ./scripts/dung_lai_moi_truong.sh vampi
#   ./scripts/dung_lai_moi_truong.sh expensr          # mặc định bản có lỗ hổng
#   VULNERABLE=false ./scripts/dung_lai_moi_truong.sh expensr
#   ./scripts/dung_lai_moi_truong.sh crapi            # chậm, vài phút
#   ./scripts/dung_lai_moi_truong.sh tat_ca
#
# Mã thoát 0 nghĩa là **đã quan sát thấy** môi trường ở trạng thái seed, không phải "lệnh chạy xong".
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib_moi_truong.sh
. "$ROOT/scripts/lib_moi_truong.sh"

VULNERABLE="${VULNERABLE:-true}"

dung_lai_vampi() {
  echo "=== VAmPI ==="
  # Không `down -v`: dữ liệu của VAmPI nằm trong SQLite bên trong container và `createdb` dựng lại
  # toàn bộ, nên dựng lại container chỉ tốn thêm thời gian. Đổi lại phải tin `createdb`, mà nó
  # không tin được, nên `mt_vampi_seed` kiểm sau mỗi lần gọi.
  ( cd "$ROOT/targets/vampi-src" && docker compose up -d >/dev/null 2>&1 ) || {
    mt_hong "khong khoi dong duoc VAmPI"; return 1; }
  mt_cho "http://localhost:5002/" 60 "VAmPI 5002" || return 1
  mt_cho "http://localhost:5001/" 60 "VAmPI 5001" || return 1
  mt_vampi_seed 5002 || return 1
  mt_vampi_seed 5001 || return 1
  mt_bao "5002 va 5001: dung 3 nguoi dung seed, co admin"
}

dung_lai_expensr() {
  echo "=== expensr (VULNERABLE=$VULNERABLE) ==="
  # `down -v` bắt buộc: seed chỉ chạy lại khi bảng user rỗng, xem
  # `targets/expensr-src/src/main/java/dev/expensr/bootstrap/SeedData.java`. Không có `-v` thì
  # volume cũ sống sót và seed không chạy, tức lệnh thành công mà dữ liệu vẫn bẩn.
  #
  # `--build` thêm 04/10/2026, cùng loại bẫy dịch lên một tầng. expensr là app **có mã nguồn
  # trong repo**, khác VAmPI và crAPI vốn chạy từ ảnh dựng sẵn. Không có cờ này thì
  # `docker compose up -d` dùng lại ảnh cũ, nên sửa một file Java rồi dựng lại môi trường sẽ
  # báo "moi truong sach, da quan sat duoc" trong khi **đang chạy mã cũ**. Đo được hôm nay:
  # `RateLimitFilter` mới thêm không có trong container sau một lượt dựng lại, và lượt dò vẫn
  # nói QUA vì nó đo đúng bản cũ.
  #
  # Giá: một lần build Maven khi mã đã đổi, đo được 29 giây. Khi mã không đổi thì nó là một lần
  # trúng cache, vì `Dockerfile` tách `dependency:go-offline` ra một tầng riêng trước `COPY src`.
  ( cd "$ROOT/targets/expensr-src" \
      && docker compose down -v >/dev/null 2>&1 \
      && VULNERABLE="$VULNERABLE" docker compose up -d --build >/dev/null 2>&1 ) || {
    mt_hong "khong dung lai duoc expensr"; return 1; }
  mt_cho "http://localhost:8088/api/v1/auth/login" 120 "expensr" || return 1

  local base="http://localhost:8088/api/v1" pw='Password123!' ai tok i
  local -a token=()
  for ai in alice bob carol; do
    # **Thử lại có giới hạn**, không fail ngay lần đầu. Đo được ngày 04/10/2026: `mt_cho` chờ
    # `/auth/login` **trả lời**, và Tomcat trả lời 405 cho GET **trước khi** `SeedData` commit
    # xong, nên lần đăng nhập ngay sau đó trượt. Kịch bản báo "seed chua chay hoac volume cu con
    # song" trong khi nguyên nhân là một chỗ chập, và chạy lại 8 giây sau thì xanh.
    #
    # Vì sao nó tốn hơn một bất tiện: với ma trận 36 run của tuần 6-8 thì mỗi ô bắt đầu bằng một
    # lần dựng lại, và một lần chập cho ra một run **chạy trên database chưa seed**. Lúc đó mọi
    # con số của run đó vô nghĩa mà không có gì báo lỗi, vì app vẫn trả lời bình thường.
    #
    # Chờ tới 30 giây **tính theo sleep**, đủ xa so với 4 giây đo được. Trần thật lớn hơn, vì mỗi
    # lượt còn có `curl -m 10`, nên xấu nhất là 30 cộng 600 giây. Hạ `-m` xuống 3 cho vòng này:
    # một lần đăng nhập lành mạnh mất dưới một giây, và một lần treo 10 giây ở đây không mang
    # thêm thông tin nào. Một lượt review ngày 04/10/2026 đếm ra trần thật khác trần ghi.
    tok=""
    for i in $(seq 1 60); do
      tok="$(curl -s -m 3 -X POST "$base/auth/login" -H 'Content-Type: application/json' \
        -d "{\"email\":\"$ai@expensr.test\",\"password\":\"$pw\"}" \
        | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["accessToken"])
except Exception: pass')"
      [ -n "$tok" ] && break
      sleep 0.5
    done
    if [ -z "$tok" ]; then
      mt_hong "expensr: khong dang nhap duoc $ai sau 30 giay, seed chua chay hoac volume cu con song"
      return 1
    fi
    token+=("$tok")
  done

  # Ba quan sát, mỗi cái nhắm một cách bẩn **đã xảy ra thật**, không phải cách bẩn tưởng tượng.
  # `probe_vulns.sh` xoá report 3, đổi trạng thái report 1 và đổi vai của bob sang FINANCE.
  #
  # Dùng token của **bob**, tức chủ của report 3, không dùng token của alice. Đây là một bug đã
  # xảy ra thật, tìm ra ngày 04/10/2026: bản trước hỏi `$base/reports/3` bằng `${token[0]}` là
  # alice, và trên **bản đã vá** thì BOLA đã được vá nên alice nhận **403**. Hệ quả:
  # `VULNERABLE=false ./scripts/dung_lai_moi_truong.sh expensr` **luôn** báo hỏng trên một môi
  # trường sạch, kèm câu "database da bi mot luot do chay qua", tức nó chỉ người đọc sang một
  # nguyên nhân không có. Và nó chỉ hỏng ở bản đã vá, tức ở đúng nửa mà phép đo tỷ lệ cảnh báo
  # sai của tuần 6-8 cần. Hỏi bằng chủ sở hữu thì phép kiểm đúng trên **cả hai** bản, vì quyền
  # của chủ không đổi theo cờ `vulnerable`.
  local ma
  ma="$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Authorization: Bearer ${token[1]}" "$base/reports/3")"
  [ "$ma" = "200" ] || { mt_hong "expensr: bob khong doc duoc report 3 cua chinh minh (ma=$ma), database da bi mot luot do chay qua"; return 1; }
  curl -s -m 10 -H "Authorization: Bearer ${token[1]}" "$base/me" | grep -q 'EMPLOYEE' || {
    mt_hong "expensr: vai cua bob khong con la EMPLOYEE, database da bi mot luot do chay qua"; return 1; }
  mt_bao "ba danh tinh dang nhap duoc, report 3 con, bob van EMPLOYEE"
}

dung_lai_crapi() {
  echo "=== crAPI ==="
  mt_bao "cham, vai phut: crAPI co bay container va hai co so du lieu"
  local deploy="$ROOT/targets/crapi-src/deploy/docker"
  local -a cf=(-f docker-compose.yml -f "$ROOT/targets/crapi/compose.pin.yml")
  ( cd "$deploy" && docker compose "${cf[@]}" down -v >/dev/null 2>&1 \
      && docker compose "${cf[@]}" up -d --wait \
           crapi-web mailhog api.mypremiumdealership.com >/dev/null 2>&1 ) || {
    mt_hong "khong dung lai duoc crAPI"; return 1; }
  mt_cho "http://localhost:8888/health" 180 "crAPI" || return 1

  # Đăng nhập một danh tính seed. `/health` chỉ nói nginx sống, nó không nói identity service đã
  # nạp xong `TestUsers.java`, và hai chuyện đó cách nhau khá lâu trên crAPI.
  local tok
  tok="$(curl -s -m 20 -X POST http://localhost:8888/identity/api/auth/login \
    -H 'Content-Type: application/json' \
    -d '{"email":"adam007@example.com","password":"adam007!123"}' \
    | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["token"])
except Exception: pass')"
  [ -n "$tok" ] || { mt_hong "crAPI: khong dang nhap duoc adam007, du lieu seed chua nap xong"; return 1; }
  mt_bao "/health tra loi va adam007 dang nhap duoc"
}

case "${1:-}" in
  vampi)   dung_lai_vampi ;;
  expensr) dung_lai_expensr ;;
  crapi)   dung_lai_crapi ;;
  tat_ca)  dung_lai_vampi && dung_lai_expensr && dung_lai_crapi ;;
  *)
    echo "dung: $0 <vampi|expensr|crapi|tat_ca>" >&2
    echo "  VULNERABLE=false $0 expensr   # ban da va" >&2
    exit 2 ;;
esac
ket=$?
[ "$ket" = "0" ] && echo "moi truong sach, da quan sat duoc." || echo "KHONG sach, xem dong HONG o tren." >&2
exit "$ket"
