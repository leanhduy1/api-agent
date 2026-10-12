#!/usr/bin/env bash
# Rà và dọn container sandbox cùng mạng docker mồ côi của harness này.
#
# **Vì sao nó tồn tại, bẫy `S-38` ngày 06/10/2026.** Một run bị `timeout` giết nên khối `finally`
# của `agent/runner.py` không chạy, và nó để lại **một container sandbox sống 47 phút** cộng **hai
# mạng docker mồ côi**. Phát hiện cuối phiên, và chỉ vì người học hỏi lại "còn shell chạy mà".
#
# Lần đầu rà, tôi chỉ đếm tiến trình `agent run` rồi báo "không còn gì chạy". Câu đó **đúng mà
# thiếu**: tiến trình thì hết, container và mạng thì còn. Nên bước rà phải gồm **ba** lệnh, không
# một, và `SESSION.md` nay ghi cả ba.
#
# Hai lý do phải dọn, không chỉ một:
#
# 1. Một container sandbox còn sống là một tiến trình có mạng và có `/work` ghi được, chiếm RAM và
#    chiếm tên. `SandboxHandle` đặt `--name api-agent-sandbox-<hex>` nên tên không trùng, nhưng
#    `docker ps` thành một danh sách không ai đọc được
# 2. **Mạng mồ côi là chỗ nguy hơn.** `sandbox/supervisor.py` đã ghi lý do: pool địa chỉ của docker
#    có hạn, và khi nó cạn thì `docker network create --internal` hỏng, lúc đó run **mất cách ly
#    mạng im lặng** chứ không báo lỗi. Tức một chỗ rò tài nguyên biến thành một chỗ hỏng phép đo
#
# Mặc định **chỉ rà, không xoá**. Thêm `--xoa` thì nó dọn thật. Chọn chiều này vì một container
# đang sống có thể là của một run **đang chạy**, và xoá nó là giết một run thật.
#
# Tra Strix trước khi viết, 06/10/2026: `vendor/strix/strix/runtime/docker_client.py` dựng container
# cho **agent** và dọn trong `__aexit__` của chính nó, nó không có kịch bản rà ngoài tiến trình. Lý
# do là loại bài toán: Strix chạy một agent một container, còn ở đây một run dựng **một container
# cộng một mạng** và mạng là thứ `docker network prune` không dọn hộ khi nó còn endpoint. Tra bằng:
#
#     grep -n "containers.create\|network" vendor/strix/strix/runtime/docker_client.py

set -uo pipefail

# **Kiểm docker trước, thêm 06/10/2026 sau một lượt review.** Không có nó thì `docker ... 2>/dev/null`
# chôn cả lỗi "command not found", `mapfile` nhận rỗng, và script in `sach, khong co gi phai don` rồi
# thoát 0. Một bước rà tự động sẽ đọc đó là "đã dọn".
if ! command -v docker >/dev/null 2>&1; then
  echo "KHONG CO DOCKER tren may nay, khong ra duoc container lan mang."
  echo "Mot luot ra khong co docker KHONG phai mot luot ra sach."
  exit 2
fi

XOA=0
[ "${1:-}" = "--xoa" ] && XOA=1

echo "--- tien trinh cua harness ---"
ps -eo pid,etime,cmd | grep -E "[a]gent run|[m]itmdump" || echo "  khong con tien trinh nao"

echo
echo "--- container sandbox ---"
mapfile -t HOP < <(docker ps -a --format '{{.Names}}\t{{.Status}}' 2>/dev/null | grep -i '^api-agent-sandbox' || true)
if [ ${#HOP[@]} -eq 0 ]; then
  echo "  khong con container nao"
else
  printf '  %s\n' "${HOP[@]}"
fi

echo
echo "--- mang docker cua harness ---"
mapfile -t MANG < <(docker network ls --format '{{.Name}}' 2>/dev/null | grep -i '^api-agent-sandbox-net' || true)
if [ ${#MANG[@]} -eq 0 ]; then
  echo "  khong con mang nao"
else
  printf '  %s\n' "${MANG[@]}"
fi

TONG=$(( ${#HOP[@]} + ${#MANG[@]} ))
echo
if [ "$TONG" -eq 0 ]; then
  echo "sach, khong co gi phai don"
  exit 0
fi

if [ "$XOA" -eq 0 ]; then
  echo "con $TONG thu. Chay lai voi --xoa de don, SAU KHI chac khong co run nao dang chay."
  echo "Kiem bang lenh dau tien o tren: mot run dang chay thi co tien trinh \`agent run\`."
  # Mã thoát 1 để một lượt rà tự động thấy được. Không phải lỗi, là "còn thứ phải xem".
  exit 1
fi

echo "--- dang don ---"
for h in "${HOP[@]}"; do
  ten="${h%%$'\t'*}"
  docker rm -f "$ten" >/dev/null 2>&1 && echo "  da xoa container $ten" || echo "  KHONG xoa duoc $ten"
done
# Mạng xoá **sau** container, vì một mạng còn endpoint thì `docker network rm` từ chối.
for m in "${MANG[@]}"; do
  docker network rm "$m" >/dev/null 2>&1 && echo "  da xoa mang $m" || echo "  KHONG xoa duoc $m"
done

echo
echo "--- ra lai ---"
# **`|| true` bắt buộc, sửa 06/10/2026.** `grep -c` trả **mã thoát 1 khi đếm ra 0**, và
# `set -o pipefail` nâng cái đó thành mã thoát của pipeline. Đây là lệnh cuối của script, nên bản
# trước **thoát 1 đúng lúc nó dọn xong sạch** và thoát 0 khi còn sót. Tức `make don-sandbox XOA=1`
# đỏ đúng lúc nó thành công. Một lượt review context sạch bắt được. Tái lập bản cũ:
#
#     bash -c 'set -uo pipefail; echo hi | grep -ci "^nomatch"'; echo $?
#
# ra `0` rồi `1`.
con_hop=$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep -ci '^api-agent-sandbox' || true)
con_mang=$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -ci '^api-agent-sandbox-net' || true)
echo "  container con: $con_hop"
echo "  mang con: $con_mang"
# Dọn xong mà còn sót thì đó là cờ đỏ thật, và đó là chiều đúng của mã thoát.
[ "$con_hop" -eq 0 ] && [ "$con_mang" -eq 0 ]
