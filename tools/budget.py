"""Ngân sách của một run, tính theo số request HTTP.

Đơn vị là **request**, không phải tool call và không phải đô la. Ba lý do:

1. Đề cương mục 5.2 đo "số phát hiện đạt được dưới cùng một ngân sách request"
2. Một tool call có thể gửi 0 request hoặc nhiều hơn 1, nên đếm tool call không so được
3. Trần đô la không dùng được trên gói Max. Strix gặp đúng bức tường này và chọn cách tắt
   tiền: `vendor/strix/strix/report/state.py:205-206` đặt `zero_cost = auth_mode ==
   "subscription"`, rồi `vendor/strix/strix/report/usage.py:65-69` trả chi phí 0.0. Nghĩa là
   toàn bộ cơ chế ngân sách của nó chết lặng, token vẫn đếm nhưng trần không bao giờ chạm

Số request lấy từ `proxy/store.py`, tức từ chính kho bằng chứng, chứ không từ một biến đếm
trong tiến trình agent. Proxy là nơi duy nhất thấy được mọi request, kể cả request do agent
gõ `curl` trong shell.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

# Ba ngưỡng cảnh báo model. Lấy cùng bậc với `vendor/strix/strix/core/hooks.py:26-28`, nhưng
# mỗi ngưỡng chỉ báo một lần. Strix chèn lại ở mọi lượt sau khi đã qua bậc, và với một run
# dài thì đó là hàng chục lần nhắc cùng một chuyện, tốn context mà không thêm thông tin.
# Ngưỡng giữa là 0.80, tức **còn 20 phần trăm**, khớp đúng luật plan đã viết trong
# `budget_discipline.md`: "Khi còn 20 phần trăm thì dừng mở hướng mới và chỉ đóng những
# candidate đang dở". Strix dùng 0.85, nhưng con số của plan là con số vào skill nên nó thắng.
THRESHOLDS = (0.70, 0.80, 0.95)

PER_OPERATION = 20
FLOOR = 300


class BudgetExhausted(Exception):
    """Hết ngân sách request. Không phải lỗi, là một kết cục hợp lệ của run."""


@dataclass(frozen=True, slots=True)
class BudgetPlan:
    max_requests: int
    reserve: float = 0.0

    @classmethod
    def for_operations(
        cls,
        so_operation: int,
        per_operation: int = PER_OPERATION,
        floor: int = FLOOR,
        reserve: float = 0.0,
    ) -> BudgetPlan:
        """Trần theo công thức của plan: 20 nhân số operation, sàn 300.

        Trần phải là hàm của đặc tả, không phải của cấu hình, để mọi cấu hình chạy trên cùng
        một app đều có cùng trần. Thiếu điều đó thì hiệu số giữa hai cấu hình lẫn cả chênh
        lệch ngân sách vào trong.
        """
        if so_operation < 1:
            raise ValueError("đặc tả phải có ít nhất một operation để tính ngân sách")
        return cls(max_requests=max(floor, per_operation * so_operation), reserve=reserve)

    @property
    def explore_limit(self) -> int:
        """Trần cho phần dò. Phần dự trữ để lại cho judge, khử trùng lặp, và tổng hợp.

        Strix giữ lại 10% cho đúng việc này, xem `vendor/strix/strix/core/hooks.py:29`, và
        lý do nằm ngay trong lời cảnh báo của nó: agent gốc phải còn ngân sách để viết báo
        cáo cuối.
        """
        return self.max_requests - int(self.max_requests * self.reserve)


@dataclass(slots=True)
class BudgetTracker:
    plan: BudgetPlan
    count: Callable[[], int]
    _da_bao: set[float] = field(default_factory=set)

    def used(self) -> int:
        return self.count()

    def remaining(self) -> int:
        return max(0, self.plan.max_requests - self.used())

    def fraction(self) -> float:
        return self.used() / self.plan.max_requests if self.plan.max_requests else 1.0

    def exhausted(self) -> bool:
        return self.used() >= self.plan.max_requests

    def explore_exhausted(self) -> bool:
        return self.used() >= self.plan.explore_limit

    def check(self) -> None:
        if self.exhausted():
            raise BudgetExhausted(
                f"hết ngân sách request: đã gửi {self.used()} trên trần {self.plan.max_requests}"
            )

    def notice(self) -> str | None:
        """Lời nhắc mang số sống, mỗi ngưỡng đúng một lần.

        Trả về None khi chưa qua ngưỡng mới. Người gọi gắn nó vào kết quả tool, tức model
        thấy đúng lúc nó đang tiêu, chứ không phải trong một system prompt tĩnh.
        """
        phan = self.fraction()
        qua = [t for t in THRESHOLDS if phan >= t and t not in self._da_bao]
        if not qua:
            return None
        cao_nhat = max(qua)
        for t in qua:
            self._da_bao.add(t)

        nhan = {0.70: "CHÚ Ý", 0.80: "GẤP", 0.95: "SẮP HẾT"}[cao_nhat]
        con_lai = self.remaining()
        return (
            f"[{nhan}] Ngân sách request: đã gửi {self.used()} trên {self.plan.max_requests} "
            f"({int(phan * 100)} phần trăm), còn {con_lai}. Hết là run dừng ngay dù đang làm "
            f"dở. Dừng mở hướng mới, đóng các candidate đang có bằng một lần đối chứng."
        )
