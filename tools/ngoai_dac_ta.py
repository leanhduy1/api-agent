"""Đường dẫn NGOÀI đặc tả mà một run nên thử, và những đường run chưa thử.

**Vì sao có, mục 414 `DECISIONS.md`.** Người học nới phạm vi đề tài ngày 01/12/2026 sang dò
endpoint ngoài đặc tả. Trên Damn Vulnerable RESTaurant, ba dòng đáp án nằm ở đường dẫn đặc tả không
khai, và ở hai trên ba lần chạy agent thử `/docs`, `/redoc`, `/metrics`, `/admin` mà không thử đường
gỡ lỗi nào.

**Chỉ một nguồn ứng viên: `DUONG_CHAN_DOAN`, danh sách cố định.** Mỗi đường lấy từ một nguồn có
trước hôm nay, ghi ngay cạnh: `vendor/strix/strix/skills/vulnerabilities/information_disclosure.md`
dòng 35, 40, 52, 76, 77, và mục 5, 6 của `skills/inventory.md` (có từ commit `5b02e02` trở về
trước). Không thêm một đường nào ngoài hai nguồn đó, để danh sách không thành chỗ nhồi đáp án.

**Bản đầu có nguồn thứ hai và đã bỏ, 02/12/2026, người học chốt.** Nguồn đó dựng ứng viên từ danh
từ trong schema, ra tới 154 đường trên crAPI. Đo trên `runs/v22-do`, phần dò ngoài đặc tả tốn 67-97
request trên expensr và khoảng 155 trên crAPI, và expensr lần 2 vượt trần rồi không gửi request
`PUT` nào vào report, tức phép thử ra `expensr-03` bị đẩy ra. Nó cũng là luật nghĩ ra sau khi thấy
đáp án. Xem mục 414.

**Tra Strix:** `vendor/strix/strix/skills/tooling/ffuf.md` dạy dò bằng từ điển chung, và
`information_disclosure.md` liệt đường chẩn đoán bằng chữ. Strix không có thành phần nào đếm đường
nào đã thử.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

# Danh sách cố định, mỗi dòng ghi nguồn. Xem docstring module.
DUONG_CHAN_DOAN: tuple[str, ...] = (
    # vendor/strix/strix/skills/vulnerabilities/information_disclosure.md:35
    "/actuator",
    "/debug",
    "/debug/pprof",
    "/_profiler",
    # information_disclosure.md:40, `/.git/` và tệp HEAD của nó
    "/.git/HEAD",
    # information_disclosure.md:52
    "/api-docs",
    "/openapi.json",
    "/swagger",
    # information_disclosure.md:76-77
    "/metrics",
    "/actuator/env",
    "/actuator/health",
    # skills/inventory.md mục 5
    "/swagger.json",
    "/openapi3.yml",
    "/docs",
    "/redoc",
    "/swagger-ui",
    # skills/inventory.md mục 6
    "/health",
    "/status",
    "/env",
    "/info",
)


@dataclass(frozen=True, slots=True)
class UngVien:
    duong_dan: str
    nguon: str  # luôn "co_dinh", giữ trường để dạng dữ liệu trong `run.json` không đổi

    def to_dict(self) -> dict[str, Any]:
        return {"duong_dan": self.duong_dan, "nguon": self.nguon}


def ung_vien(operations: Iterable[Any]) -> list[UngVien]:
    """Danh sách cố định, bỏ những đường mà chính đặc tả đã khai."""
    ops = list(operations)
    trong_dac_ta = {str(op.path).rstrip("/") or "/" for op in ops}
    ra: list[UngVien] = []
    da: set[str] = set()
    for p in DUONG_CHAN_DOAN:
        if p not in trong_dac_ta and p not in da:
            ra.append(UngVien(p, "co_dinh"))
            da.add(p)
    return ra


def chuan_hoa(duong_dan: str) -> str:
    """Bỏ query và dấu `/` cuối để so một request với một ứng viên."""
    p = duong_dan.split("?", 1)[0].split("#", 1)[0]
    return p.rstrip("/") or "/"


def chua_thu(ds: Iterable[UngVien], da_gui: Iterable[str]) -> list[UngVien]:
    """Ứng viên chưa nhận request nào, bất kể method, bất kể gửi bằng tool hay shell."""
    gui = {chuan_hoa(p) for p in da_gui}
    return [u for u in ds if chuan_hoa(u.duong_dan) not in gui]
