"""Bộ canh mục tiêu: mục tiêu thôi trả lời giữa run thì khởi động lại nó, ghi sự kiện, báo agent.

**Vì sao file này tồn tại, 09/11/2026.** 11 trên 15 run VAmPI sau Kali kết thúc trên một mục tiêu
đã chết, mất 27 tới 84 phần trăm thời gian, cả 11 ghi `stop_reason="done"`. Lô 01/11/2026 chọn chỉ
đo chuyện đó và hoãn lựa chọn "dựng lại mục tiêu giữa run" vì lo một run thành hai đoạn không so
được. Uỷ quyền 09/11/2026 đặt mục tiêu là gỡ mọi rào cản phía harness, và đo xong thì đây là rào
cản lớn nhất: sau mốc chết không dòng đáp án nào thử được.

**Vì sao lo ngại của lô 01/11 nhẹ hơn nó nghe.** `docker restart` giữ nguyên hệ tệp của container,
nên dữ liệu, tài khoản và khoá ký token còn nguyên. Thứ mất là tiến trình đang kẹt, đúng thứ cần
mất. `request_id` trước và sau vẫn nói về cùng một thực thể dữ liệu.

**Ba lựa chọn thiết kế, và chỗ yếu của từng cái:**

1. **Dò thẳng từ host, không qua proxy.** Proxy là bộ ghi bằng chứng, nên một request dò qua nó sẽ
   thành một dòng của `evidence.sqlite` và đẩy lệch mọi `request_id`. Đúng bài học khi tra
   `vendor/strix/strix/runtime/caido_bootstrap.py:41-42` ngày 29/09/2026, ghi ở `CLAUDE.md`
2. **Ba lần hỏng liên tiếp, chu kỳ 15 giây, tức khoảng 45 giây không trả lời.** Dài hơn trần 20
   giây của `tools/http.py`, nên một request treo hợp lệ của lớp `RESOURCE_CONSUMPTION` vẫn ghi
   được kết cục `timeout` trước khi tiến trình bị thay. Chỗ yếu: 45 giây là một khoảng mất trắng
   mỗi lần, và một phép thử treo lâu hơn 45 giây mà vẫn đang đo thì bị cắt
3. **Trần số lần khởi động lại**, mặc định 10. Một mục tiêu hỏng hẳn thì dừng cứu, để run kết thúc
   như trước chứ quay vòng

Tra Strix, 09/11/2026: `grep -rniE "restart|health|watchdog" vendor/strix/strix/runtime/` chỉ ra
sức khoẻ của **sandbox của agent** và phép dò sẵn sàng lúc khởi động, không có gì theo dõi mục tiêu
trong lúc quét. Phản biện, cùng lời `eval/muc_tieu_chet.py`: mục tiêu của Strix là hệ thống của
khách, nó không có quyền khởi động lại, và một mục tiêu chết là sự cố của khách. Ở đây mục tiêu là
lab của nhóm và là **thiết bị đo**, nên bài toán này chỉ có ở đây.
"""

from __future__ import annotations

import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

BIEN_CONTAINER = "API_AGENT_MUC_TIEU_CONTAINER"

NGUONG = 3
CHU_KY = 15.0
TRAN = 10
TIMEOUT_DO = 5.0
CHO_SAN_SANG = 60.0


class CanhMucTieu:
    """Phần luật tách khỏi phần mạng, để phép kiểm gọi `buoc()` mà không cần luồng hay docker."""

    def __init__(
        self,
        *,
        do: Callable[[], bool],
        khoi_dong_lai: Callable[[], bool],
        nguong: int = NGUONG,
        tran: int = TRAN,
        dong_ho: Callable[[], float] = time.time,
    ) -> None:
        self._do = do
        self._khoi_dong_lai = khoi_dong_lai
        self._nguong = nguong
        self._tran = tran
        self._dong_ho = dong_ho
        self._hong = 0
        self._su_kien: list[dict[str, Any]] = []
        self._chua_bao: list[str] = []
        self._khoa = threading.Lock()

    def buoc(self) -> None:
        """Một lần dò. Đủ ngưỡng hỏng liên tiếp và còn trong trần thì khởi động lại."""
        try:
            song = bool(self._do())
        except Exception:
            song = False
        if song:
            self._hong = 0
            return
        self._hong += 1
        if self._hong >= self._nguong and len(self._su_kien) < self._tran:
            bat_dau = self._dong_ho()
            try:
                ok = bool(self._khoi_dong_lai())
            except Exception:
                ok = False
            with self._khoa:
                self._su_kien.append(
                    {
                        "ts": bat_dau,
                        "lan": len(self._su_kien) + 1,
                        "thanh_cong": ok,
                        "giay": round(self._dong_ho() - bat_dau, 3),
                    }
                )
                if ok:
                    self._chua_bao.append(
                        "LƯU Ý CỦA HARNESS: mục tiêu ngừng trả lời khoảng "
                        f"{int(self._nguong * CHU_KY)} giây nên harness đã khởi động lại "
                        "tiến trình của nó. Dữ liệu và tài khoản còn nguyên. Request nào treo "
                        "trước mốc này vẫn có trong kho bằng chứng và tra được bằng "
                        "evidence_timeout. Nếu một phép thử của bạn làm mục tiêu treo thì nó đã "
                        "là bằng chứng, đừng lặp lại nó"
                    )
            self._hong = 0

    def tin_moi(self) -> str | None:
        """Lời báo cho agent về lần khởi động lại chưa báo, mỗi lời đúng một lần."""
        with self._khoa:
            if not self._chua_bao:
                return None
            return self._chua_bao.pop(0)

    def su_kien(self) -> list[dict[str, Any]]:
        with self._khoa:
            return [dict(x) for x in self._su_kien]

    @contextmanager
    def chay_nen(self, chu_ky: float = CHU_KY) -> Iterator[CanhMucTieu]:
        dung = threading.Event()

        def vong() -> None:
            while not dung.wait(chu_ky):
                self.buoc()

        t = threading.Thread(target=vong, name="canh-muc-tieu", daemon=True)
        t.start()
        try:
            yield self
        finally:
            dung.set()
            t.join(timeout=chu_ky + TIMEOUT_DO + 1)


def _do_truc_tiep(base_url: str) -> bool:
    """Bất kỳ response HTTP nào cũng là sống. Không qua proxy, `trust_env=False`."""
    import httpx

    try:
        httpx.get(base_url, timeout=TIMEOUT_DO, trust_env=False)
        return True
    except httpx.HTTPError:
        return False


def _khoi_dong_lai_docker(ten: str, base_url: str) -> bool:
    # `unpause` trước, bỏ qua lỗi: một container đang `pause` thì `restart` từ chối. Không gặp trong
    # run thật, cần cho phép kiểm trên Docker dùng `pause` để giả lập treo.
    subprocess.run(["docker", "unpause", ten], capture_output=True, text=True, timeout=30)
    r = subprocess.run(
        ["docker", "restart", "-t", "2", ten], capture_output=True, text=True, timeout=60
    )
    if r.returncode != 0:
        return False
    het = time.time() + CHO_SAN_SANG
    while time.time() < het:
        if _do_truc_tiep(base_url):
            return True
        time.sleep(1.0)
    return False


def tu_moi_truong(base_url: str, moi_truong: Mapping[str, str]) -> CanhMucTieu | None:
    """Bật khi biến `API_AGENT_MUC_TIEU_CONTAINER` khai tên container. Không khai thì tắt."""
    ten = (moi_truong.get(BIEN_CONTAINER) or "").strip()
    if not ten:
        return None
    return CanhMucTieu(
        do=lambda: _do_truc_tiep(base_url),
        khoi_dong_lai=lambda: _khoi_dong_lai_docker(ten, base_url),
    )
