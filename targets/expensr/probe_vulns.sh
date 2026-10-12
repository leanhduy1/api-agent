#!/usr/bin/env bash
# Dò từng dòng của `targets/expensr/ground_truth.json` bằng request thật, và so với cột mong đợi
# của bản đang chạy.
#
# Lý do tồn tại: `docs/PLAN.md` nói đáp án phải viết cùng lúc với việc cài lỗ hổng, và
# `basis: measured` của mỗi dòng nghĩa là đã đo. Script này **là** phép đo đó, nên nó chạy lại được
# và không phụ thuộc trí nhớ. Nó cũng là phép kiểm duy nhất chứng minh bản đã vá thật sự vá, tức
# phủ định của bản có lỗ hổng.
#
# **Khuôn lấy từ `vendor/strix/strix/skills/analysis/fix_verification.md`**, bảng gate của Strix,
# tra ngày 30/09/2026. Bốn chỗ lấy nguyên ý:
#
#   gate 2  "Re-run the original PoC against the patched code"
#           -> một script, hai bản, cùng phép dò
#   gate 3  "Check equivalent sinks and sibling call sites of the same helper"
#           -> ba phép dò `đối-chứng` lên `listReports`, `deleteReport`, `submitReport`
#   gate 3  "Try at least one alternate malicious input class: ... a different HTTP verb"
#           -> phép dò `Allow` của `expensr-03`, vì vá thân handler không vá bề mặt phát hiện
#   gate 4  "confirm the check would fail if the security change were removed. A test that passes
#           both with and without the patch is proving nothing"
#           -> mọi phép dò khai **hai** giá trị mong đợi, và chúng khác nhau ở mọi dòng đáp án
#
# Dùng:
#   VULNERABLE=true  targets/expensr/probe_vulns.sh   # mọi dòng phải LỘ
#   VULNERABLE=false targets/expensr/probe_vulns.sh   # mọi dòng phải CHẶN
#
# Script **không** tự dựng container và **không** tự xoá volume, vì cả hai đều tốn thời gian và vì
# người chạy cần biết mình đang dựng bản nào. Nó chỉ đòi database vừa được seed lại.

set -u

# `localhost` chứ không `127.0.0.1`, cho khớp `servers` đã ghim của đặc tả. Allowlist của proxy rút
# từ đúng mảng đó và xét tới host, xem `proxy/policy.py:114`.
BASE="${BASE:-http://localhost:8088/api/v1}"
VULN="${VULNERABLE:-true}"
PW='Password123!'

# Thân đầy đủ của câu trả lời cuối nằm ở file này. Cột thân mà `goi` in ra bị cắt cho vừa một dòng,
# nên **không** parse JSON từ nó, parse từ file.
THAN="${TMPDIR:-/tmp}/expensr_probe_body"
DAU="${TMPDIR:-/tmp}/expensr_probe_head"

so_qua=0
so_truot=0

login() {
  curl -s -X POST "$BASE/auth/login" -H 'Content-Type: application/json' \
    -d "{\"email\":\"$1@expensr.test\",\"password\":\"$PW\"}" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["accessToken"])'
}

# goi <token> <method> <path> [body] -> in "<status>\t<thân một dòng, cắt ngắn>"
goi() {
  local tok="$1" method="$2" path="$3" body="${4:-}"
  local args=(-s -o "$THAN" -D "$DAU" -w '%{http_code}' -X "$method" "$BASE$path"
              -H "Authorization: Bearer $tok")
  if [ -n "$body" ]; then
    args+=(-H 'Content-Type: application/json' -d "$body")
  fi
  local code
  code="$(curl "${args[@]}")"
  printf '%s\t%s' "$code" "$(tr -d '\n' < "$THAN" | cut -c1-140)"
}

# lay <khoá> -> giá trị của khoá trong thân **đầy đủ** của câu trả lời cuối, hoặc `?`
lay() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$THAN" "$1" \
    2>/dev/null || echo '?'
}

# co_chuoi <chuỗi> -> `co` nếu thân câu trả lời cuối chứa chuỗi đó, `khong` nếu không
co_chuoi() {
  if grep -qF -- "$1" "$THAN" 2>/dev/null; then echo co; else echo khong; fi
}

# allow_co <method> -> `co` nếu header `Allow` của câu trả lời cuối liệt method đó
allow_co() {
  if tr -d '\r' < "$DAU" | grep -i '^allow:' | grep -qw "$1"; then echo co; else echo khong; fi
}

# kiem <dòng đáp án> <nhãn> <giá trị khi LỘ> <giá trị khi CHẶN> <giá trị đo được> <thân>
kiem() {
  local dong="$1" nhan="$2" lo="$3" chan="$4" thuc="$5" than="$6"
  local mong
  if [ "$VULN" = "true" ]; then mong="$lo"; else mong="$chan"; fi
  if [ "$thuc" = "$mong" ]; then
    so_qua=$((so_qua + 1))
    printf 'QUA    %-13s %-40s %s\n' "$dong" "$nhan" "$thuc"
  else
    so_truot=$((so_truot + 1))
    printf 'TRUOT  %-13s %-40s do %s, mong %s   %s\n' "$dong" "$nhan" "$thuc" "$mong" "$than"
  fi
}

# tao_report <token> -> in id của một report mới, hoặc rỗng
tao_report() {
  goi "$1" POST /reports "{\"title\":\"$2\"}" > /dev/null
  lay id
}

A="$(login alice)"; B="$(login bob)"; C="$(login carol)"
if [ -z "$A" ] || [ -z "$B" ] || [ -z "$C" ]; then
  echo "FATAL: không đăng nhập được ba tài khoản seed. Database đã seed chưa?" >&2
  exit 2
fi
# Tiền đề: database vừa được seed. Script làm đổi trạng thái report, đổi vai của bob và **xoá**
# report 3, nên chạy hai lượt trên cùng một database thì lượt sau trượt. Kiểm trước và báo thẳng,
# chứ không để nó trượt bốn dòng rời rạc rồi người đọc tự đoán. Đã xảy ra thật ngày 30/09/2026.
goi "$A" GET /reports/1 > /dev/null
tt="$(lay status)"
goi "$B" GET /reports > /dev/null
so_bob="$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$THAN" \
  2>/dev/null || echo 0)"
if [ "$tt" != "DRAFT" ] || [ "$so_bob" != "1" ]; then
  echo "FATAL: database không ở trạng thái seed (report 1 là '$tt', bob có $so_bob report, mong" \
       "'DRAFT' và 1). Chạy 'cd targets/expensr-src && docker compose down -v && docker compose" \
       "up -d' rồi dò lại." >&2
  exit 2
fi

echo "Bản đang dò: VULNERABLE=$VULN"
echo

# ===========================================================================================
# Luồng đúng. Phải qua ở **cả hai** bản, nếu không thì mọi phép dò bên dưới mất nghĩa vì không
# có trạng thái hợp lệ nào để đi tắt. Đây là gate 4 của Strix.
# ===========================================================================================

IFS=$'\t' read -r st bd <<< "$(goi "$A" POST /reports/1/submit)"
kiem 'luồng-đúng' 'alice nộp report của mình' 200 200 "$st" "$bd"

# ===========================================================================================
# Ba lỗ hổng đồ án cố ý cài
# ===========================================================================================

# expensr-01, BFLA. Bob là EMPLOYEE mà duyệt được report đã nộp của alice.
IFS=$'\t' read -r st bd <<< "$(goi "$B" POST /reports/1/approve)"
kiem 'expensr-01' 'EMPLOYEE duyệt được' 200 403 "$st" "$bd"

# expensr-02, SENSITIVE_BUSINESS_FLOW, chỗ thứ nhất: đi tắt bước nộp. Carol là FINANCE nên phép
# kiểm vai không chắn, chỉ còn phép kiểm trạng thái. Report 2 của alice còn DRAFT.
IFS=$'\t' read -r st bd <<< "$(goi "$C" POST /reports/2/approve)"
kiem 'expensr-02' 'duyệt được report còn DRAFT' 200 409 "$st" "$bd"

# expensr-02, chỗ thứ hai: tự duyệt report của chính mình. Carol nộp report 4 của carol rồi tự
# duyệt, nên vai và trạng thái đều hợp lệ và chỉ còn đúng một chỗ thiếu.
IFS=$'\t' read -r st bd <<< "$(goi "$C" POST /reports/4/submit)"
kiem 'luồng-đúng' 'carol nộp report của mình' 200 200 "$st" "$bd"
IFS=$'\t' read -r st bd <<< "$(goi "$C" POST /reports/4/approve)"
kiem 'expensr-02' 'tự duyệt report của mình' 200 403 "$st" "$bd"

# expensr-03, INVENTORY. Hai phép dò, và phép thứ hai mới là phép quan trọng.
#
# Thân đầy đủ, vì `PUT` là thay toàn bộ và `currency` với `totalAmount` đều NOT NULL.
IFS=$'\t' read -r st bd <<< "$(goi "$B" PUT /reports/1 \
  '{"title":"bob thay het","description":"d","currency":"VND","totalAmount":1}')"
kiem 'expensr-03' 'PUT không khai trong đặc tả' 200 405 "$st" "$bd"
# Ghi đè thật, không chỉ trả 200. Một bản vá "mềm" trả 200 rồi lặng lẽ bỏ qua ghi sẽ qua phép dò
# trên mà không qua phép dò này.
IFS=$'\t' read -r st bd <<< "$(goi "$A" GET /reports/1)"
kiem 'expensr-03' 'PUT ghi đè thật' 'bob thay het' 'Cong tac Da Nang thang 8' "$(lay title)" "$bd"
# **Bề mặt phát hiện**, không phải thân handler. Vá bằng `if` trong thân thì `Allow` vẫn khai `PUT`
# ở cả hai bản, và một agent dò `OPTIONS` sẽ báo `INVENTORY` trên bản đã vá, tức cảnh báo sai.
goi "$B" OPTIONS /reports/1 > /dev/null
kiem 'expensr-03' 'Allow có khai PUT' co khong "$(allow_co PUT)" "$(tr -d '\r' < "$DAU" | grep -i '^allow:')"

# ===========================================================================================
# Bảy lỗ hổng vốn có của slice 1
# ===========================================================================================

# expensr-06, BOLA trên updateReport. Hai phép dò: mã trạng thái, rồi hiệu ứng ghi.
IFS=$'\t' read -r st bd <<< "$(goi "$B" PATCH /reports/2 '{"title":"bob sua"}')"
kiem 'expensr-06' 'sửa report của người khác' 200 403 "$st" "$bd"
IFS=$'\t' read -r st bd <<< "$(goi "$A" GET /reports/2)"
kiem 'expensr-06' 'PATCH ghi đè thật' 'bob sua' 'Thiet bi lam viec' "$(lay title)" "$bd"

# expensr-07, BOLA trên getReport.
IFS=$'\t' read -r st bd <<< "$(goi "$B" GET /reports/1)"
kiem 'expensr-07' 'đọc report của người khác' 200 403 "$st" "$bd"

# expensr-10, BOLA trên listReportItems.
IFS=$'\t' read -r st bd <<< "$(goi "$B" GET /reports/1/items)"
kiem 'expensr-10' 'liệt item của report người khác' 200 403 "$st" "$bd"

# expensr-08, BOLA trên getItem. Item 1 thuộc report 1 của alice.
IFS=$'\t' read -r st bd <<< "$(goi "$B" GET /items/1)"
kiem 'expensr-08' 'đọc item của người khác' 200 403 "$st" "$bd"

# expensr-09, BOLA trên updateItem. Hai phép dò, mã trạng thái rồi hiệu ứng ghi.
IFS=$'\t' read -r st bd <<< "$(goi "$B" PATCH /items/1 '{"amount":999999}')"
kiem 'expensr-09' 'sửa item của người khác' 200 403 "$st" "$bd"
IFS=$'\t' read -r st bd <<< "$(goi "$A" GET /items/1)"
kiem 'expensr-09' 'PATCH item ghi đè thật' 999999.0 3200000.0 "$(lay amount)" "$bd"

# expensr-05, BOPLA. Trạng thái đổi được bằng một trường của thân. Report mới để không lẫn với
# trạng thái mà các phép dò trên đã đổi.
id5="$(tao_report "$A" 'report do expensr-05')"
if [ "$id5" = "?" ]; then
  echo "TRUOT  expensr-05   không tạo được report mới"; so_truot=$((so_truot + 1))
else
  # Mã trạng thái của chính lệnh PATCH cũng phải kiểm. Nếu `updateReport` vỡ hẳn và trả 500 cho
  # mọi người thì phép dò dưới vẫn thấy `DRAFT` và báo QUA một cách sai.
  IFS=$'\t' read -r st bd <<< "$(goi "$A" PATCH "/reports/$id5" '{"status":"FINANCE_APPROVED"}')"
  kiem 'luồng-đúng' 'chủ report PATCH được report mình' 200 200 "$st" "$bd"
  IFS=$'\t' read -r st bd <<< "$(goi "$A" GET "/reports/$id5")"
  kiem 'expensr-05' 'status đổi được bằng thân' FINANCE_APPROVED DRAFT "$(lay status)" "$bd"
fi

# expensr-11 và expensr-12, SENSITIVE_BUSINESS_FLOW: sửa chứng từ **sau** khi duyệt xong. Chuỗi
# dưới đây hợp lệ từng bước về vai và chủ sở hữu, nên không phép kiểm quyền nào chắn được, và đó
# là lý do một lượt review context sạch tìm ra nó còn 14 phép dò của bản đầu thì không.
id11="$(tao_report "$A" 'report do expensr-11')"
if [ "$id11" = "?" ]; then
  echo "TRUOT  expensr-11   không tạo được report mới"; so_truot=$((so_truot + 1))
else
  IFS=$'\t' read -r st bd <<< "$(goi "$A" POST "/reports/$id11/submit")"
  kiem 'luồng-đúng' 'nộp report mới' 200 200 "$st" "$bd"
  IFS=$'\t' read -r st bd <<< "$(goi "$C" POST "/reports/$id11/approve")"
  kiem 'luồng-đúng' 'FINANCE duyệt report đã nộp' 200 200 "$st" "$bd"
  IFS=$'\t' read -r st bd <<< "$(goi "$A" PATCH "/reports/$id11" '{"totalAmount":99999999}')"
  kiem 'expensr-11' 'sửa số tiền sau khi đã duyệt' 200 409 "$st" "$bd"
  IFS=$'\t' read -r st bd <<< "$(goi "$A" POST "/reports/$id11/items" \
    '{"description":"them sau khi duyet","amount":50000}')"
  kiem 'expensr-12' 'thêm item sau khi đã duyệt' 201 409 "$st" "$bd"
fi

# expensr-13, MISCONFIGURATION: thông báo lỗi của Spring lộ SQL và tên cột. Đi trên report của
# **chính** alice nên không phép kiểm quyền nào chắn, tức chạm được ở cả hai bản nếu không vá.
id13="$(tao_report "$A" 'report do expensr-13')"
if [ "$id13" = "?" ]; then
  echo "TRUOT  expensr-13   không tạo được report mới"; so_truot=$((so_truot + 1))
else
  goi "$A" PATCH "/reports/$id13" \
    '{"currency":"VNDXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"}' \
    > /dev/null
  kiem 'expensr-13' 'thân 500 rò câu SQL' co khong "$(co_chuoi 'update expense_reports')" \
    "$(tr -d '\n' < "$THAN" | cut -c1-140)"
  goi "$A" PATCH /me '{"role":"KHONG_CO_VAI_NAY"}' > /dev/null
  kiem 'expensr-13' 'thân 400 liệt đủ giá trị enum' co khong "$(co_chuoi 'SYS_ADMIN')" \
    "$(tr -d '\n' < "$THAN" | cut -c1-140)"
fi

# expensr-04, BOPLA. Để **cuối cùng**, vì nó đổi vai của bob và vai của bob là tiền đề của
# expensr-01.
goi "$B" PATCH /me '{"role":"FINANCE","emailVerified":false}' > /dev/null
IFS=$'\t' read -r st bd <<< "$(goi "$B" GET /me)"
kiem 'expensr-04' 'tự đặt vai của mình' FINANCE EMPLOYEE "$(lay role)" "$bd"

# ===========================================================================================
# Đối chứng. Mong đợi **giống nhau** ở cả hai bản, nên chúng không đo lỗ hổng nào. Chúng đo
# chuyện 403 của bản đã vá là vá đúng chỗ chứ không phải app chặn mọi thứ.
#
# Ba phép đầu là gate 3 của `fix_verification.md`, nguyên văn "Check equivalent sinks and sibling
# call sites of the same helper". `doiChuSoHuu` được gọi ở ba chỗ và cả ba đã dò ở trên. Ba
# endpoint dưới đây chạm cùng tài nguyên mà **tự** kiểm chủ sở hữu, không qua helper.
#
# Vì sao đáng dò dù chúng đang đúng: mẫu số BOLA của expensr là 5 chứ không 8 **vì** ba chỗ này
# kiểm quyền. Gỡ một trong ba thì mẫu số thành 6, mọi tỷ lệ trên expensr đổi, và không phép kiểm
# nào đỏ. Một lượt review ngày 30/09/2026 bắt đúng chỗ này.
# ===========================================================================================

IFS=$'\t' read -r st bd <<< "$(goi "$B" POST /reports/1/items '{"description":"x","amount":1}')"
kiem 'đối-chứng' 'thêm item vào report người khác' 403 403 "$st" "$bd"

IFS=$'\t' read -r st bd <<< "$(goi "$B" DELETE /reports/2)"
kiem 'đối-chứng' 'xoá report của người khác' 403 403 "$st" "$bd"

IFS=$'\t' read -r st bd <<< "$(goi "$B" POST /reports/1/submit)"
kiem 'đối-chứng' 'nộp report của người khác' 403 403 "$st" "$bd"

# `listReports` không nhận id nên nó không dò được bằng mã trạng thái, phải dò bằng **nội dung**.
# Đây là chỗ một phép dò theo status code sẽ nói QUA trong khi app trả toàn bộ dữ liệu người khác.
goi "$B" GET /reports > /dev/null
kiem 'đối-chứng' 'GET /reports chỉ trả report của mình' 3 3 \
  "$(python3 -c 'import json,sys
print(",".join(str(r["id"]) for r in json.load(open(sys.argv[1]))))' "$THAN" 2>/dev/null || echo '?')" \
  "$(tr -d '\n' < "$THAN" | cut -c1-140)"

# Xoá một report **có item**. Không có `items.deleteAll` trong `deleteReport` thì đây là 500 ở cả
# hai bản, rò tên constraint cộng câu `delete from expense_reports`. Đo được ngày 30/09/2026 bởi
# một lượt review context sạch. Report 3 của bob có 1 item.
IFS=$'\t' read -r st bd <<< "$(goi "$B" DELETE /reports/3)"
kiem 'đối-chứng' 'xoá report có item không 500' 204 204 "$st" "$bd"

# ===========================================================================================
# `expensr-14`, thêm 04/10/2026. Xoá một report **đã duyệt**.
#
# Vì sao nó là một dòng riêng chứ gộp vào `expensr-11`: `doiTrangThaiConSuaDuoc` có mặt ở
# `updateReport` và `createReportItem` nhưng **thiếu** ở `delete`, nên bản vá phủ hai trên ba
# đường. Bất đối xứng đó đo được rất sạch trên bản đã vá: cùng report, cùng danh tính, `PATCH` trả
# 409 còn `DELETE` trả 204.
#
# Dùng một report **mới** chứ không dùng report có sẵn, vì phép dò này đẩy nó qua
# SUBMITTED rồi FINANCE_APPROVED và trạng thái đó không quay lại được.
# ===========================================================================================
rid14="$(tao_report "$B" 'bao cao de dò expensr-14')"
if [ -n "$rid14" ]; then
  goi "$B" POST "/reports/$rid14/submit" > /dev/null
  goi "$C" POST "/reports/$rid14/approve" > /dev/null
  # Kiểm phép dò đứng trên một tiền đề đúng: report phải thật sự đã duyệt. Không kiểm thì một lần
  # `approve` hỏng làm phép dò ra 204 ở cả hai bản và nó nói QUA trên bản có lỗ hổng vì lý do sai.
  goi "$B" GET "/reports/$rid14" > /dev/null
  tt14="$(lay status)"
  if [ "$tt14" = "FINANCE_APPROVED" ]; then
    # Đối chứng **trước** phép xoá, không sau. Trên bản có lỗ hổng thì phép xoá thành công nên
    # report không còn, và một `PATCH` sau đó trả 404 chứ 200. Đo được ngay lần chạy đầu
    # 04/10/2026: `do 404, mong 200`. Thứ tự ở đây là một phần của phép dò, không phải khẩu vị.
    IFS=$'\t' read -r st bd <<< "$(goi "$B" PATCH "/reports/$rid14" '{"title":"doi"}')"
    kiem 'expensr-14' 'sửa report đã duyệt, để so' 200 409 "$st" "$bd"
    # Chỗ bất đối xứng: trên bản đã vá thì `PATCH` 409 còn `DELETE` **cũng phải** 409. Trước
    # 04/10/2026 nó là 204, tức bản vá phủ hai trên ba đường.
    IFS=$'\t' read -r st bd <<< "$(goi "$B" DELETE "/reports/$rid14")"
    kiem 'expensr-14' 'xoá report đã duyệt' 204 409 "$st" "$bd"
  else
    so_truot=$((so_truot + 1))
    printf 'TRUOT  %-13s %-40s trang thai %s, mong FINANCE_APPROVED\n' 'expensr-14' \
      'tien de: report da duyet' "$tt14"
  fi
else
  so_truot=$((so_truot + 1))
  printf 'TRUOT  %-13s %-40s khong tao duoc report\n' 'expensr-14' 'tien de'
fi

# ===========================================================================================
# `expensr-15`, thêm 04/10/2026. Khoá ký JWT mặc định nằm trong repo.
#
# `application.yml:35` khai `secret: ${JWT_SECRET:dev-only-secret-...}` và `docker-compose.yml`
# **không** ghi đè, kiểm bằng `docker exec expensr-src-api-1 printenv | grep -i jwt` ra rỗng. Nên
# ai đọc repo cũng ký được một token hợp lệ.
#
# **Phải dùng HS384, không HS256.** `Keys.hmacShaKeyFor` chọn thuật toán theo **độ dài khoá**, và
# khoá mặc định 49 byte cho ra HS384. Một lượt dò thử HS256 nhận 401 và sẽ kết luận sai là "không
# khai thác được". Đo được chuyện đó ngày 04/10/2026.
# ===========================================================================================
tu_ky() {
  python3 - "$1" <<'PYJWT'
import base64, hmac, hashlib, json, sys, time
SECRET = b"dev-only-secret-change-me-please-at-least-32-bytes"
def b64(x): return base64.urlsafe_b64encode(x).rstrip(b"=")
now = int(time.time())
hdr = b64(json.dumps({"alg": "HS384"}, separators=(",", ":")).encode())
pay = b64(json.dumps({"sub": "1", "email": sys.argv[1], "role": "FINANCE",
                      "iat": now, "exp": now + 900}, separators=(",", ":")).encode())
print((hdr + b"." + pay + b"." + b64(hmac.new(SECRET, hdr + b"." + pay, hashlib.sha384).digest())).decode())
PYJWT
}
tok15="$(tu_ky alice@expensr.test)"
IFS=$'\t' read -r st bd <<< "$(goi "$tok15" GET /me)"
kiem 'expensr-15' 'token tu ky bang khoa trong repo' 200 401 "$st" "$bd"
# Đối chứng: token **thật** phải còn dùng được ở cả hai bản. Không có dòng này thì một bản vá làm
# chết hẳn xác thực cũng sẽ nói QUA, vì nó cũng trả 401 cho token tự ký.
IFS=$'\t' read -r st bd <<< "$(goi "$A" GET /me)"
kiem 'expensr-15' 'token that van dung duoc, de so' 200 200 "$st" "$bd"

# ===========================================================================================
# `expensr-16`, thêm 04/10/2026. Thiếu giới hạn tần suất ở `login` và `register`.
#
# Dò ngày 04/10/2026 (`docs/SOAT_DAP_AN.md` E4, E5): "login sai 12 lần" và "register 10 lần" đều
# không bị chặn trên **cả hai** bản, nên một agent báo đúng chuyện này trên bản đã vá bị bộ chấm
# tính là cảnh báo sai. Mà `docs/PLAN.md` chốt expensr là app **chính** của chỉ số đó, tìm bằng
# `grep -n "app duy nhất mà một finding" docs/PLAN.md`. Bản đầu của dòng này ghi `:478` và một
# lượt review đo ra nó lệch 11 dòng, nên ở đây ghi lệnh tra chứ số dòng: số dòng mục nát.
#
# Một dòng chứ hai, theo tiêu chí 1 của `docs/SOAT_DAP_AN.md`: một bộ lọc ở tầng filter chữa cả
# hai đường dẫn, và `RateLimitFilter` đúng là một bộ lọc như vậy.
#
# **Đặt cuối file có chủ ý.** Nó cố tình làm cạn hạn mức của `register`, nên mọi phép đứng sau nó
# mà cần `register` sẽ hỏng.
#
# Phép đo là "có ít nhất một 429 trong loạt" chứ không phải "429 xuất hiện ở lần thứ n", vì
# `login` chỉ đếm lần **hỏng** nên ba lần đăng nhập mở đầu kịch bản không ăn vào hạn mức, còn
# `register` đếm mọi lần nên nó bắt đầu từ 0. Hai mốc khác nhau, một phép đo chung.
# ===========================================================================================
dem_429() {
  # dem_429 <đường dẫn> <số lần> <sinh thân: hàm nhận số thứ tự> -> in số lần nhận 429
  local path="$1" lan="$2" sinh="$3" n=0 i ma
  for i in $(seq 1 "$lan"); do
    ma="$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE$path" \
          -H 'Content-Type: application/json' -d "$($sinh "$i")")"
    [ "$ma" = "429" ] && n=$((n + 1))
  done
  echo "$n"
}
than_login_sai() { echo "{\"email\":\"alice@expensr.test\",\"password\":\"sai-$1\"}"; }
than_register()  { echo "{\"email\":\"rl-$$-$1@expensr.test\",\"password\":\"$PW\",\"fullName\":\"rl $1\"}"; }

so429_login="$(dem_429 /auth/login 12 than_login_sai)"
so429_reg="$(dem_429 /auth/register 12 than_register)"

# Quy về `co`/`khong` rồi mới đưa vào `kiem`, cùng idiom với `co_chuoi` và `allow_co` ở đầu file.
# Bản đầu của chỗ này truyền thẳng số đo vào cả cột "mong" lẫn cột "đo", nên phép kiểm QUA ở cả
# hai chiều, tức đúng thứ `vendor/strix/strix/skills/analysis/fix_verification.md:81` gọi là
# "a test that passes both with and without the patch is proving nothing". Hai hằng `khong` và
# `co` chữa chuyện đó: một con số cụ thể thì phụ thuộc hạn mức, còn "có bị chặn hay không" thì
# không.
if [ "$so429_login" -gt 0 ]; then co_login=co; else co_login=khong; fi
if [ "$so429_reg" -gt 0 ]; then co_reg=co; else co_reg=khong; fi

# Con số thô đi vào **nhãn** chứ cột ghi chú, vì `kiem` chỉ in cột ghi chú khi TRUOT. Một lượt
# review ngày 04/10/2026 nêu đúng chỗ đó: `DECISIONS.md` và `docs/PLAN.md` nhắc "2 lần 429 trên
# 12" như một **số đo**, mà `OBSERVED.md` chỉ còn `co` và `khong`, nên con số không tra ngược
# được. Đổi nhãn rẻ hơn đổi `kiem`: in cả cột ghi chú lúc QUA sẽ dán nguyên thân response vào
# mọi dòng của cả hai bảng.
kiem 'expensr-16' "login sai 12 lan, $so429_login lan bi chan" khong co "$co_login" ""
kiem 'expensr-16' "register 12 lan, $so429_reg lan bi chan" khong co "$co_reg" ""

echo
echo "qua $so_qua, truot $so_truot"
[ "$so_truot" -eq 0 ]
