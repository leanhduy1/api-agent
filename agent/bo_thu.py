"""Bật bộ thu SSRF cho một run và đọc nhật ký của nó, mục 420 `DECISIONS.md`.

Bộ thu là một container nhỏ trong mạng docker của lab, dựng bằng `scripts/bo_thu.sh`, kiểm bằng
`make check-bo-thu`. Module này chỉ làm ba việc cho `agent/runner.py`:

1. bật bộ thu lúc mở run, gắn vào các mạng mà `configs/<app>.yaml` khai ở `bo_thu_mang`
2. cho cửa gác một hàm đọc nhật ký theo token, qua cổng chỉ mở trên 127.0.0.1 của host, và tập IP
   gateway của các mạng đó, tức host và proxy, để cửa gác không tính chúng là máy mục tiêu
3. lúc đóng run, chép toàn bộ nhật ký vào `bo_thu.jsonl` của thư mục run rồi tắt bộ thu, để bộ xác
   nhận hậu kỳ đọc lại được mà không cần container còn sống

Tra Strix: `vendor/strix/strix/skills/vulnerabilities/ssrf.md:126-128` dùng `interactsh-client`
chạy trong sandbox và một tên miền `oast.fun` ngoài Internet. Không chép: lab không có đường ra
ngoài, và bộ thu chạy trong sandbox thì không phân biệt được lần gọi của máy mục tiêu với lần gọi
của chính agent. Ở đây bộ thu nằm trong mạng lab, sandbox không tới được, `make check-bo-thu`
phép 4.
"""

from __future__ import annotations

import json
import os
import subprocess
import urllib.request
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

CONG = 18089
TEN_TRONG_LAB = "bo-thu"


def cong_host() -> int:
    """Cổng đọc nhật ký trên 127.0.0.1 của host, lấy từ `BO_THU_CONG`, mặc định `CONG`.

    Thêm 05/12/2026, mục 432 `DECISIONS.md`: chạy nhiều run song song thì mỗi luồng một bộ thu, mỗi
    bộ thu một cổng host và một tên container (`BO_THU_TEN`, đọc ở `scripts/bo_thu.sh`). Bí danh
    trong mạng lab vẫn là `bo-thu`, nên URL agent thấy không đổi.
    """
    return int(os.environ.get("BO_THU_CONG") or CONG)


@dataclass
class BoThu:
    mang: tuple[str, ...]
    ip_loai_tru: frozenset[str] = frozenset()
    token_da_cap: list[str] = field(default_factory=list)
    cong: int = CONG

    def doc(self, token: str) -> list[dict[str, Any]]:
        """Các lần gọi mang `token`. Rỗng khi bộ thu không trả lời: chiều an toàn là không nhận.

        Chỉ nhận token do chính `cap_url` cấp trong run này. Lượt critic 02/12/2026: bộ thu lọc theo
        chuỗi con, nên một token như `/` khớp mọi lần gọi.
        """
        if token not in self.token_da_cap:
            return []
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{self.cong}/__nhat_ky?token={token}", timeout=5
            ) as f:
                out = json.loads(f.read())
        except (OSError, ValueError):
            return []
        return out if isinstance(out, list) else []

    def cap_url(self) -> tuple[str, str]:
        token = uuid.uuid4().hex[:16]
        self.token_da_cap.append(token)
        return f"http://{TEN_TRONG_LAB}:8080/{token}", token

    def tat_ca(self) -> list[dict[str, Any]]:
        try:
            with urllib.request.urlopen(
                f"http://127.0.0.1:{self.cong}/__nhat_ky?tat_ca=1", timeout=5
            ) as f:
                out = json.loads(f.read())
        except (OSError, ValueError):
            return []
        return out if isinstance(out, list) else []


def _gateway(mang: str) -> set[str]:
    r = subprocess.run(
        ["docker", "network", "inspect", mang], capture_output=True, text=True, check=False
    )
    if r.returncode != 0:
        return set()
    try:
        cau_hinh = json.loads(r.stdout)[0]["IPAM"]["Config"] or []
    except (ValueError, KeyError, IndexError):
        return set()
    return {str(c["Gateway"]) for c in cau_hinh if c.get("Gateway")}


@contextmanager
def bat_bo_thu(mang: tuple[str, ...], goc: Path, thu_muc_run: Path) -> Iterator[BoThu]:
    """Bật bộ thu, trả `BoThu`, và lúc thoát chép nhật ký vào `bo_thu.jsonl` rồi tắt nó.

    Bật hỏng thì ném, vì một run `full_v23` không có bộ thu là một run đo SSRF khác hẳn, và chạy
    tiếp thì lẫn hai điều kiện đo vào một ô.
    """
    # Chốt tên và cổng lúc bật, rồi dùng đúng bộ đó lúc tắt. Môi trường của tiến trình có thể đổi
    # giữa hai mốc, và tắt theo môi trường lúc thoát là tắt nhầm bộ thu của luồng khác. Mục 432.
    cong = cong_host()
    moi_truong = {
        **os.environ,
        "BO_THU_CONG": str(cong),
        "BO_THU_TEN": os.environ.get("BO_THU_TEN") or "api-agent-bo-thu",
    }
    r = subprocess.run(
        [str(goc / "scripts" / "bo_thu.sh"), "len", *mang],
        capture_output=True,
        text=True,
        check=False,
        env=moi_truong,
    )
    if r.returncode != 0:
        raise RuntimeError(f"không bật được bộ thu SSRF: {(r.stdout + r.stderr).strip()[-300:]}")
    loai: set[str] = set()
    for m in mang:
        loai |= _gateway(m)
    bt = BoThu(mang=mang, ip_loai_tru=frozenset(loai), cong=cong)
    try:
        yield bt
    finally:
        (thu_muc_run / "bo_thu_meta.json").write_text(
            json.dumps(
                {"mang": list(mang), "ip_loai_tru": sorted(loai), "token_da_cap": bt.token_da_cap}
            ),
            encoding="utf-8",
        )
        with (thu_muc_run / "bo_thu.jsonl").open("w", encoding="utf-8") as f:
            for o in bt.tat_ca():
                f.write(json.dumps(o, ensure_ascii=False) + "\n")
        subprocess.run(
            [str(goc / "scripts" / "bo_thu.sh"), "xuong"],
            capture_output=True,
            check=False,
            env=moi_truong,
        )
