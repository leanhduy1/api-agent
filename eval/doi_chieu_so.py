"""Đối chiếu `run.json` với kho bằng chứng của chính run đó.

Dòng `Q-13` của `docs/SOAT_STRIX.md`: mọi bước sau run đọc `meta` và `usage` từ `run.json`, mà
**không phép nào** đối chiếu hai sổ đó với `evidence.sqlite`. Hai sổ có hai tác giả khác nhau:

- `run.json` do tiến trình harness ghi, và `usage` của nó rút từ `translate` **lúc kết thúc run**
- `evidence.sqlite` do **proxy** ghi, từng dòng, ngay khi request đi qua

Nên khi tiến trình harness chết giữa đường, sổ thứ nhất đứng ở giá trị khởi tạo còn sổ thứ hai
vẫn đúng. Và lúc đó mọi con số đọc từ `run.json` là con số của một run **không xảy ra**.

**Chỗ hỏng đo được, 06/10/2026.** Bất biến `usage.requests + infra + reference == count(*)` giữ ở
**24 trên 25** thư mục run đã commit. Thư mục trượt là `runs/20261006-vampi-minimal-chandoan`:

    stop_reason = dang_chay
    usage.turns = 0
    usage.requests = 0
    count(*) trong evidence.sqlite = 45, trong đó 41 là request thật

Tức run đó **đã gửi 41 request** còn `run.json` khai 0. Đây đúng vân tay của bẫy `S-38`: một
`timeout` giết run nên khối `finally` không chạy, và thư mục run thành "một hiện vật hỏng trông
giống một run chết sớm". Module này làm nó **trông giống một hiện vật hỏng**, tức đọc được.

**Tra Strix, 06/10/2026.** Strix có hai kênh ghi nhận và cũng không đối chiếu chúng, mục ngày
05/10/2026 trong `DECISIONS.md` đã ghi lại chuyện đó. Nhưng ở đây tính chất ấy là **hệ quả của
thiết kế** chứ một chỗ bỏ sót: đồ án cố ý đặt kho bằng chứng ở proxy để "câu hỏi request này đi
đường nào biến mất", `docs/PLAN.md:246`, nên hai kênh phải khớp và chuyện chúng khớp là một phép
kiểm được. Strix không có chokepoint nên nó không có phép kiểm này để mà làm. Tra bằng:

    grep -rn "list_requests" vendor/strix/strix/tools/proxy/ | head
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

# `stop_reason` nghĩa là run **chưa** đi qua khối ghi sổ cuối. Với chúng thì lệch là chuyện
# **mong đợi**, và điều phải khẳng định là lệch đó được **nói ra**, không phải nó không tồn tại.
STOP_CHUA_XONG = frozenset({"dang_chay", "error"})


@dataclass(frozen=True, slots=True)
class KetQuaDoiChieu:
    run: str
    stop_reason: str
    usage_requests: int | None
    infra: int
    reference: int
    tong_kho: int
    # `None` nghĩa là không kiểm được, ví dụ `run.json` thiếu `usage.requests`.
    lech: int | None

    @property
    def khop(self) -> bool:
        return self.lech == 0

    @property
    def chua_xong(self) -> bool:
        return self.stop_reason in STOP_CHUA_XONG

    @property
    def nghiem_trong(self) -> bool:
        """Lệch **và** run tự khai là đã xong. Đây là ca không giải thích được.

        Lệch trên một run `dang_chay` thì giải thích được bằng chính `stop_reason`. Lệch trên một
        run `done` nghĩa là hai sổ của cùng một run nói hai chuyện khác nhau mà không ai biết.
        """
        return self.lech not in (0, None) and not self.chua_xong

    def dong(self) -> str:
        lech = "khong kiem duoc" if self.lech is None else str(self.lech)
        return (
            f"{self.run:40} stop={self.stop_reason:10} usage.req={self.usage_requests} "
            f"infra={self.infra} ref={self.reference} kho={self.tong_kho} lech={lech}"
        )


def _dem(con: sqlite3.Connection, cau: str) -> int:
    try:
        row = con.execute(cau).fetchone()
    except sqlite3.OperationalError:
        # Kho của run cũ thiếu cột, ví dụ `tier` thêm sau. Trả 0 chứ ném: một thư mục run cũ không
        # đọc được không được làm cả lượt đối chiếu hỏng, và `lech` sẽ nói ra chuyện đó.
        return 0
    return int(row[0]) if row else 0


def doi_chieu_mot_run(thu_muc: str | Path) -> KetQuaDoiChieu | None:
    """Đối chiếu một thư mục run. `None` nghĩa là thư mục không đủ hai sổ để so."""
    d = Path(thu_muc)
    rj, db = d / "run.json", d / "evidence.sqlite"
    if not rj.exists() or not db.exists():
        return None
    noi_dung = json.loads(rj.read_text(encoding="utf-8"))
    usage = noi_dung.get("usage") or {}
    req = usage.get("requests")
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        tong = _dem(con, "SELECT COUNT(*) FROM requests")
        infra = _dem(con, "SELECT COUNT(*) FROM requests WHERE source='infra'")
        ref = _dem(con, "SELECT COUNT(*) FROM requests WHERE tier='reference'")
    finally:
        con.close()
    lech = None if not isinstance(req, int) else tong - (req + infra + ref)
    return KetQuaDoiChieu(
        run=d.name,
        stop_reason=str(noi_dung.get("stop_reason", "?")),
        usage_requests=req if isinstance(req, int) else None,
        infra=infra,
        reference=ref,
        tong_kho=tong,
        lech=lech,
    )


def doi_chieu_moi_run(goc: str | Path = "runs") -> list[KetQuaDoiChieu]:
    """Đối chiếu mọi thư mục run dưới `goc`, xếp theo tên."""
    ra = [doi_chieu_mot_run(d) for d in sorted(Path(goc).iterdir()) if d.is_dir()]
    return [x for x in ra if x is not None]


def bao_cao(ket_qua: list[KetQuaDoiChieu]) -> str:
    khop = [x for x in ket_qua if x.khop]
    nghiem = [x for x in ket_qua if x.nghiem_trong]
    chua = [x for x in ket_qua if x.lech not in (0, None) and x.chua_xong]
    d = [
        f"Đối chiếu {len(ket_qua)} thư mục run: {len(khop)} khớp, "
        f"{len(nghiem)} lệch **không giải thích được**, {len(chua)} lệch do run chưa xong.",
        "",
    ]
    for nhan, nhom in (("LECH KHONG GIAI THICH DUOC", nghiem), ("lech, run chua xong", chua)):
        if nhom:
            d.append(f"{nhan}:")
            d += [f"  {x.dong()}" for x in nhom]
            d.append("")
    return "\n".join(d).rstrip() + "\n"


def main(argv: list[str]) -> int:
    goc = argv[1] if len(argv) > 1 else "runs"
    ket_qua = doi_chieu_moi_run(goc)
    print(bao_cao(ket_qua), end="")
    # Mã thoát khác 0 **chỉ** cho lệch không giải thích được. Một run `dang_chay` lệch là chuyện
    # đã biết và nó không được làm lượt kiểm thành đỏ mãi mãi.
    return 1 if any(x.nghiem_trong for x in ket_qua) else 0


if __name__ == "__main__":
    import sys

    raise SystemExit(main(sys.argv))
