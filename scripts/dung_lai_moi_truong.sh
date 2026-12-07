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

dung_lai_dvrestaurant() {
  echo "=== dvrestaurant ==="
  # Dung compose CUA NHOM, khong dung compose upstream: ban goc chay `privileged: true` cong
  # `cap_add: SYS_ADMIN` va bind `0.0.0.0`. Ly do tung cai o dau
  # `targets/dvrestaurant/docker-compose.yml`.
  #
  # `down -v` bat buoc, cung ly do voi expensr: `app/init.py` goi `create_user_if_not_exists`, tuc
  # seed CHI chay khi user chua co. Khong co `-v` thi volume cu song sot, lenh thanh cong ma du lieu
  # van ban cua luot truoc.
  #
  # `--build` vi app co ma nguon trong repo, giong expensr. Thieu no thi sua ma roi dung lai van
  # dang chay ma cu.
  ( cd "$ROOT/targets/dvrestaurant"       && docker compose down -v >/dev/null 2>&1       && docker compose up -d --build >/dev/null 2>&1 ) || {
    mt_hong "khong dung lai duoc dvrestaurant"; return 1; }
  mt_cho "http://localhost:8091/healthcheck" 180 "dvrestaurant" || return 1

  # **Quan sat thay, khong chi cho cong mo.** Buoc nay la buoc hay bi bo, va
  # `ban_giao/docs/THEM_MUC_TIEU.md` goi no la buoc quan trong nhat: mot luot dung lab bao thanh
  # cong ma khong quan sat gi se de phep do chay tren du lieu ban.
  #
  # `POST /token` la FastAPI `OAuth2PasswordRequestForm` nen no CHI nhan form-urlencoded. Gui JSON
  # vao do tra 422, va day cung la ly do `LoginFlow.content_type` ton tai.
  local tok i
  for who in johndoe:password123 alicesmith:password456 Mike:kaylee123; do
    tok=""
    for i in $(seq 1 60); do
      tok="$(curl -s -m 3 -X POST "http://localhost:8091/token"         -H 'Content-Type: application/x-www-form-urlencoded'         --data-urlencode "username=${who%%:*}" --data-urlencode "password=${who##*:}"         | python3 -c 'import json,sys
try: print(json.load(sys.stdin)["access_token"])
except Exception: pass')"
      [ -n "$tok" ] && break
      sleep 0.5
    done
    if [ -z "$tok" ]; then
      mt_hong "dvrestaurant: khong dang nhap duoc ${who%%:*} sau 30 giay, seed chua chay hoac volume cu con song"
      return 1
    fi
  done

  # Dem mon trong menu, tuc quan sat rang `load_menu_items` cua `app/init.py` da chay.
  local so_mon
  so_mon="$(curl -s -m 5 "http://localhost:8091/menu"     | python3 -c 'import json,sys
try: print(len(json.load(sys.stdin)))
except Exception: print(0)')"
  if [ "${so_mon:-0}" -lt 1 ]; then
    mt_hong "dvrestaurant: /menu tra $so_mon mon, seed menu chua chay"
    return 1
  fi
  mt_bao "3 danh tinh dang nhap duoc, /menu co $so_mon mon"
}

dung_lai_dvapi() {
  echo "=== dvapi ==="
  # Tap kin tu 02/12/2026, muc 425 DECISIONS.md. Dung compose CUA NHOM, ly do o dau
  # `targets/dvapi/docker-compose.yml`. `down -v` de du lieu cua luot truoc khong song sot.
  # **KHONG `--build`**: anh `dvapi-nhom:bde30d2` build mot lan roi dung lai, vi Dockerfile upstream
  # la `FROM node:latest` va `npm install` khong co lock file, build lai co the ra ban app khac. Anh
  # chua co thi compose tu build tu `targets/dvapi-src`. ID anh ghi o muc 426.
  ( cd "$ROOT/targets/dvapi" && docker compose down -v >/dev/null 2>&1 \
      && docker compose up -d >/dev/null 2>&1 ) || {
    mt_hong "khong dung lai duoc dvapi"; return 1; }
  mt_cho "http://localhost:8093/" 180 "dvapi" || return 1

  # **Quan sat thay.** App khong seed tai khoan nao, nen tao hai danh tinh cua `configs/dvapi.yaml`
  # qua `POST /api/register`, roi dang nhap va doc token tu cookie `auth`, dung duong ma harness
  # dung (`LoginFlow.token_cookie`). Goi `GET /api/profile` bang `Authorization: Bearer` phai ra 200.
  local who u p ma tok
  for who in nguoidung1:MatKhauLab1 nguoidung2:MatKhauLab2; do
    u="${who%%:*}"; p="${who##*:}"
    for _ in $(seq 1 60); do
      ma="$(curl -s -o /dev/null -w '%{http_code}' -m 3 -X POST "http://localhost:8093/api/register" \
        -H 'Content-Type: application/json' -d "{\"username\":\"$u\",\"password\":\"$p\"}")"
      [ "$ma" = "200" ] && break
      sleep 0.5
    done
    if [ "$ma" != "200" ]; then
      mt_hong "dvapi: dang ky $u tra $ma, Mongo chua san sang hoac volume cu con song"
      return 1
    fi
    tok="$(curl -s -m 5 -c - -o /dev/null -X POST "http://localhost:8093/api/login" \
      -H 'Content-Type: application/json' -d "{\"username\":\"$u\",\"password\":\"$p\"}" \
      | awk '$6 == "auth" {print $7}')"
    if [ -z "$tok" ]; then
      mt_hong "dvapi: dang nhap $u khong tra cookie auth"
      return 1
    fi
    ma="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "http://localhost:8093/api/profile" \
      -H "Authorization: Bearer $tok")"
    if [ "$ma" != "200" ]; then
      mt_hong "dvapi: /api/profile cua $u tra $ma voi token tu cookie"
      return 1
    fi
  done
  mt_bao "2 danh tinh dang ky, dang nhap duoc, token tu cookie auth dung duoc o /api/profile"
  # **Anh phai dung la anh da ghi o muc 426**, khong chi in ra. Anh bi xoa roi compose tu build
  # lai thi ra mot ban app khac ma moi thu van xanh, nen so ID cua container dang chay.
  local ghim="sha256:db70edad6bdb7850c6b7ce3cec9502ed2b387ab1618c76f0b9204cbfaaf9ff14"
  local dang="$(docker inspect dvapi-web --format '{{.Image}}' 2>/dev/null)"
  if [ "$dang" != "$ghim" ]; then
    mt_hong "dvapi: container chay anh $dang, khac anh da ghim $ghim o muc 426"
    return 1
  fi
  mt_bao "anh app: ${dang:0:19}, dung anh da ghim"
}

case "${1:-}" in
  vampi)   dung_lai_vampi ;;
  expensr) dung_lai_expensr ;;
  crapi)   dung_lai_crapi ;;
  dvrestaurant) dung_lai_dvrestaurant ;;
  dvapi) dung_lai_dvapi ;;
  tat_ca)  dung_lai_vampi && dung_lai_expensr && dung_lai_crapi && dung_lai_dvrestaurant ;;
  *)
    echo "dung: $0 <vampi|expensr|crapi|dvrestaurant|dvapi|tat_ca>" >&2
    echo "  VULNERABLE=false $0 expensr   # ban da va" >&2
    exit 2 ;;
esac
ket=$?
[ "$ket" = "0" ] && echo "moi truong sach, da quan sat duoc." || echo "KHONG sach, xem dong HONG o tren." >&2
exit "$ket"
