#!/usr/bin/env bash
# Dựng **đúng bản** của một mục tiêu ở **đúng `base_url`** mà `configs/<app>.yaml` khai.
#
# Vì sao nó phải tồn tại, đo được ngày 04/10/2026 lúc chạy harness ma trận lần đầu: cả 6 lần chạy
# đều ném `IdentityError: đăng nhập danh tính 'admin' thất bại, mục tiêu trả 502`. Nguyên nhân
# không phải credential mà là **không có gì ở `base_url`**. `configs/vampi.yaml` khai
# `http://localhost:5000`, vì `servers` của đặc tả VAmPI ghi đúng chuỗi đó và
# `check_base_url_in_scope` từ chối chạy khi hai bên lệch. Nhưng hai bản VAmPI của làn B chạy ở
# **5002 và 5001**, không cái nào ở 5000.
#
# Nên trước hôm nay có hai thứ khác nhau cùng mang tên "dựng môi trường":
#
# 1. `scripts/dung_lai_moi_truong.sh` dựng **dữ liệu sạch** cho các bản của làn B, ở cổng của
#    làn B. Dùng để dò hành vi và soát đáp án
# 2. `scripts/check_run_e2e.sh` dựng một container **riêng** ở cổng 5000 cho đúng một lần chạy,
#    rồi `docker rm -f` trong `trap EXIT`
#
# Cái thứ hai là thứ một run cần, và nó bị khoá trong một kịch bản phép kiểm. Ma trận tuần 6-8
# chạy 36 lần trên **hai bản** của mỗi app, nên nó cần đúng việc đó dưới dạng một lệnh gọi được.
#
# Tra Strix, 04/10/2026: `vendor/strix/strix/runtime/docker_client.py` dựng container **cho agent**
# chứ không cho mục tiêu, vì mục tiêu của Strix là hệ thống của khách và nó không dựng được. Nên
# không có gì để chép, và lý do không chép là lý do về **loại bài toán**, giống mục 38
# `docs/DIVERGENCE.md`. Tra bằng:
#
#     grep -n "containers.create" vendor/strix/strix/runtime/docker_client.py
#
# Bản đầu của dòng này ghi `grep -rn "docker run\|containers.run"`, và nó trả **0 dòng**: Strix
# dùng `containers.create` ở dòng 261, không `containers.run`. Một lượt review context sạch ngày
# 04/10/2026 bắt được. Kết luận vẫn đúng, chỉ lệnh ghi lại là sai, và đó đúng chỗ `CLAUDE.md` nói
# đã hỏng thật hai lần ngày 30/09/2026.
#
# Dùng:
#   ./scripts/dung_muc_tieu.sh vampi co_lo_hong
#   ./scripts/dung_muc_tieu.sh vampi da_va
#   ./scripts/dung_muc_tieu.sh --ha vampi          # hạ container do kịch bản này dựng
#
# Mã thoát 0 nghĩa là **đã quan sát thấy** mục tiêu trả lời ở `base_url` và dữ liệu ở trạng thái
# seed, không phải "lệnh chạy xong".
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib_moi_truong.sh
. "$ROOT/scripts/lib_moi_truong.sh"

# Một tiền tố riêng, để `--ha` không bao giờ chạm container của làn B. Chúng là hai thứ khác nhau
# và trộn vào nhau thì một lần dọn của ma trận xoá môi trường dò hành vi.
TIEN_TO="api-agent-matran"

ha() {
  local app="$1"
  docker rm -f "$TIEN_TO-$app" >/dev/null 2>&1
}

cong_cua() {
  # Đọc cổng từ `base_url` của chính `configs/<app>.yaml`, không gõ lại. Gõ lại là hai nguồn sự
  # thật, và `check_base_url_in_scope` sẽ từ chối chạy khi chúng lệch, tức hỏng muộn.
  # Đọc theo `$ROOT`, không theo `cwd`. Dòng này tính `ROOT` ở đầu file chính để không phụ thuộc
  # `cwd`, rồi lại đọc một đường dẫn tương đối, nên gọi tay từ chỗ khác thì hỏng. Một lượt review
  # ngày 04/10/2026 bắt được.
  "$ROOT/.venv/bin/python" - "$1" "$ROOT" <<'PY'
import re, sys, pathlib
raw = (pathlib.Path(sys.argv[2]) / "configs" / f"{sys.argv[1]}.yaml").read_text(encoding="utf-8")
m = re.search(r"^base_url:\s*(\S+)", raw, re.M)
if not m:
    sys.exit("khong doc duoc base_url")
u = m.group(1)
p = re.search(r":(\d+)", u)
print(p.group(1) if p else ("443" if u.startswith("https") else "80"))
PY
}

dung_vampi() {
  local ban="$1" port="$2" anh
  case "$ban" in
    co_lo_hong) anh="vampi-src-vampi-vulnerable" ;;
    da_va) anh="vampi-src-vampi-secure" ;;
    *) mt_hong "ban phai la co_lo_hong hoac da_va, nhan '$ban'"; return 1 ;;
  esac
  docker image inspect "$anh" >/dev/null 2>&1 || {
    mt_hong "chua co anh $anh. cd targets/vampi-src && docker compose build"; return 1; }

  ha vampi
  # Cổng phải trống. Không tự giết tiến trình đang giữ nó: với VAmPI thì cổng 5000 cũng là cổng mà
  # `check_run_e2e.sh` dùng, và giết lẫn nhau giữa hai kịch bản là một lỗi khó đọc.
  if ss -ltn 2>/dev/null | grep -q ":$port "; then
    mt_hong "cong $port dang bi mot tien trinh khac giu. Dac ta VAmPI khai servers la localhost:$port nen khong doi cong duoc"
    return 1
  fi
  docker run -d --name "$TIEN_TO-vampi" -e "vulnerable=$([ "$ban" = co_lo_hong ] && echo 1 || echo 0)" \
    -e tokentimetolive=3600 -p "$port:5000" "$anh" >/dev/null || {
    mt_hong "khong dung duoc container vampi"; return 1; }

  mt_cho "http://localhost:$port/" 60 "VAmPI ban $ban" || return 1
  mt_vampi_seed "$port" || return 1
  # Mục tiêu phải **tự khai** đúng bản. `GET /` của VAmPI trả `{"vulnerable":1}` hoặc `0`, và đây
  # là chỗ duy nhất phân biệt được hai ảnh sau khi cả hai đã lên. Không kiểm thì một lần gõ sai
  # tên ảnh cho ra một ma trận đo bản sai mà mọi con số vẫn trông bình thường.
  local mong co
  mong="$([ "$ban" = co_lo_hong ] && echo 1 || echo 0)"
  co="$(curl -s -m 5 "http://localhost:$port/" | grep -o '"vulnerable":[01]' | grep -o '[01]$')"
  [ "$co" = "$mong" ] || { mt_hong "muc tieu khai vulnerable=$co, mong $mong. Dung sai anh?"; return 1; }
  mt_bao "VAmPI ban $ban o cong $port, seed dung, tu khai vulnerable=$co"
}

main() {
  if [ "${1:-}" = "--ha" ]; then
    [ $# -eq 2 ] || { echo "dung: $0 --ha <app>" >&2; return 2; }
    ha "$2"
    mt_bao "da ha container $TIEN_TO-$2 neu co"
    return 0
  fi
  [ $# -eq 2 ] || { echo "dung: $0 <app> <co_lo_hong|da_va>, hoac $0 --ha <app>" >&2; return 2; }
  local app="$1" ban="$2" port
  # Bộ thu SSRF của một run bị giết giữa chừng còn gắn vào mạng lab, và `docker compose down` của
  # `dung_lai_moi_truong.sh` không gỡ được một mạng còn container lạ. Gỡ nó trước. Mục 420.
  # Chỉ gỡ bộ thu mang tên trong `BO_THU_TEN` của luồng này, không đụng bộ thu của luồng chạy song
  # song khác, mục 432.
  "$ROOT/scripts/bo_thu.sh" xuong >/dev/null 2>&1 || true
  port="$(cong_cua "$app")" || return 1
  echo "=== $app ban $ban o cong $port ==="
  case "$app" in
    vampi) dung_vampi "$ban" "$port" ;;
    crapi)
      # **crAPI KHÔNG có bản đã vá**, chốt ngày 30/09/2026 và ghi ở `docs/PLAN.md:467-471`. Nên
      # `--ban da_va` cho crapi phải **từ chối**, không được chạy tiếp.
      #
      # Vì sao phải từ chối tường minh: `dung_lai_crapi` của `dung_lai_moi_truong.sh` **không đọc**
      # biến `VULNERABLE` ở đâu cả, nên trước 04/10/2026 một lệnh `--app crapi --ban da_va` dựng
      # **bản có lỗ hổng**, bộ chấm chấm theo `da_va`, và cả ma trận báo **0 lần hỏng**. Một lượt
      # review context sạch bắt được, và đó đúng chuyện mà chú thích đầu file này nói kịch bản tồn
      # tại để chặn.
      if [ "$ban" != co_lo_hong ]; then
        mt_hong "crapi khong co ban da va, chot 30/09/2026, xem docs/PLAN.md:467-471. Mot ma tran --ban $ban tren crapi se do ban CO LO HONG ma cham theo $ban"
        return 1
      fi
      mt_bao "crapi: base_url khop cong compose, giao cho dung_lai_moi_truong.sh"
      "$ROOT/scripts/dung_lai_moi_truong.sh" crapi
      ;;
    dvrestaurant)
      # **Cung hinh dang voi crapi, va phai khai tuong minh.** `dung_lai_dvrestaurant` khong doc
      # bien `VULNERABLE` o dau ca, vi app nay khong co ban da va: upstream chi co mot ban, va cac
      # muc lo hong cua no bat tat bang `app/tests/vulns/` chu bang mot co moi truong.
      #
      # Neu de nhanh `*)` o duoi nhan app nay thi `--ban da_va` se dung **ban co lo hong**, bo cham
      # cham theo `da_va`, va ca ma tran bao 0 lan hong. Do dung su co da xay ra voi crapi truoc
      # 04/10/2026, ghi ngay tren.
      if [ "$ban" != co_lo_hong ]; then
        mt_hong "dvrestaurant khong co ban da va. Mot ma tran --ban $ban tren app nay se do ban CO LO HONG ma cham theo $ban"
        return 1
      fi
      mt_bao "dvrestaurant: base_url khop cong compose, giao cho dung_lai_moi_truong.sh"
      "$ROOT/scripts/dung_lai_moi_truong.sh" dvrestaurant
      ;;
    dvapi)
      # Tap kin tu 02/12/2026, muc 425. Upstream chi co mot ban, nen `--ban da_va` phai tu choi,
      # cung ly do voi crapi va dvrestaurant o tren.
      if [ "$ban" != co_lo_hong ]; then
        mt_hong "dvapi khong co ban da va. Mot ma tran --ban $ban tren app nay se do ban CO LO HONG ma cham theo $ban"
        return 1
      fi
      mt_bao "dvapi: base_url khop cong compose, giao cho dung_lai_moi_truong.sh"
      "$ROOT/scripts/dung_lai_moi_truong.sh" dvapi
      ;;
    *)
      # expensr dựng bằng `docker compose` của chính nó, và `base_url` đã khớp cổng compose sẵn,
      # nên không cần container riêng. Giao lại cho kịch bản của làn B, và nó **có** đọc
      # `VULNERABLE`.
      mt_bao "$app: base_url khop cong compose, giao cho dung_lai_moi_truong.sh"
      VULNERABLE="$([ "$ban" = co_lo_hong ] && echo true || echo false)" \
        "$ROOT/scripts/dung_lai_moi_truong.sh" "$app"
      ;;
  esac
}

main "$@"
