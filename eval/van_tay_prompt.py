"""Bảng ánh xạ cấu hình sang `prompt_sha256`, sinh bằng máy cho phụ lục chương 5.

**Vì sao tồn tại, 09/11/2026.** `docs/PLAN_CAI_THIEN.md:32` nói nhánh mốc v1, tức cấu hình `full`,
"Không sửa một ký tự". Phiên 09/11/2026 đo được là nó đã chạy dưới **nhiều** `prompt_sha256`, nên
câu đó không còn đúng và chương 5 phải khai. Người học chốt cùng ngày: khai trung thực, không chạy
lại 65 run.

Một bảng gõ tay không chứng minh được gì ở đây, cùng lý lẽ với `tests/test_conformance.py`: file
dựng để chống trôi cũng trôi, và nó trôi về phía lạc quan. Nên bảng này sinh từ **hiện vật run**.

**Đơn vị là cặp (cấu hình, app).** Bản đầu của phép đo đếm theo cấu hình một mình và ra "10 vân tay
trên 65 run", và con số đó **trộn hai nguyên nhân**: `agent/runner.py:291` lắp prompt bằng
`assemble(prompt_cfg, config.frameworks)`, còn `frameworks` đến từ `configs/<app>.yaml`, nên cùng
một cấu hình chạy trên hai app **phải** cho hai vân tay. Đếm theo cặp thì `full` trên VAmPI là 4 vân
tay trên 42 run, crAPI 2 trên 6, expensr 2 trên 7, và cả 20 cặp còn lại đúng một vân tay mỗi cặp.
Chiều kết luận không đổi, chỗ trôi vẫn là chính nhánh mốc, nhưng độ lớn thì bản đầu nói quá.

**Cột `hiện tại` dùng đường sản phẩm, không dùng hằng số.** `van_tay_hien_tai` gọi đúng hai lời gọi
của `agent/runner.py:291` và `:331`. Nhờ vậy bảng nói được "chạy lại hôm nay sẽ ra nhóm nào", mà
một bảng chỉ kể quá khứ thì không trả lời được.

**Đã tra `vendor/strix/`, và kết quả tra khác bản đầu của chú thích này.** Bản đầu viết "Strix băm
prompt để cache", và nó **sai**: `grep -rn "sha256\\|prompt_hash" vendor/strix/strix/llm/
vendor/strix/strix/agents/` ra **0 dòng**, tức Strix không băm prompt ở đâu. Chỗ nó thật sự dùng
sha256 là `vendor/strix/strix/report/sarif.py:1028`, băm **một finding** thành
`partialFingerprints` để khử trùng lặp giữa các lượt quét, tức băm **đầu ra** chứ đầu vào.

Khác vì mục tiêu khác, đúng loại lệch mà mục "Strix giải một bài toán khác" của `CLAUDE.md` nói
tới: Strix cần biết hai finding có phải một, đồ án cần biết hai **run** có so được với nhau. Không
có dòng `DIVERGENCE` cho nó, vì đây không phải đi khác Strix mà là làm một thứ Strix không cần.

**Chỗ yếu, nói trước:** bảng đọc `runs/` của máy đang chạy, nên nó không thấy run đã xoá hoặc chưa
chép về. Một cặp vắng mặt ở bảng nghĩa là "máy này không có hiện vật", không phải "chưa chạy".
"""

from __future__ import annotations

import collections
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

TRUONG = "prompt_sha256"
NGAN = 8


def _ngay(luc: str) -> str:
    """`meta.started_at` là epoch thực, ví dụ `1791343598.27921`. Đổi sang ngày đọc được.

    Không ném: một giá trị lạ trả về nguyên văn, vì một ô thời gian xấu không đáng làm cả bảng
    không in ra. Giờ địa phương, vì bảng đi kèm một dòng `DECISIONS.md` ghi theo giờ địa phương.
    """
    try:
        import datetime

        return datetime.datetime.fromtimestamp(float(luc)).strftime("%d/%m/%Y")
    except (TypeError, ValueError, OSError, OverflowError):
        return luc


@dataclass(frozen=True)
class NhomVanTay:
    """Một vân tay prompt cùng số run mang nó."""

    van_tay: str
    so_run: int
    tu: str
    den: str
    la_hien_tai: bool


@dataclass(frozen=True)
class DongBang:
    """Một cặp (cấu hình, app) cùng các vân tay prompt nó đã chạy dưới."""

    cau_hinh: str
    app: str
    nhom: tuple[NhomVanTay, ...]
    hien_tai_ngoai_bang: bool

    @property
    def so_van_tay(self) -> int:
        return len(self.nhom)

    @property
    def so_run(self) -> int:
        return sum(n.so_run for n in self.nhom)

    @property
    def troi(self) -> bool:
        """Cùng một cấu hình trên cùng một app mà hơn một prompt, tức đã trôi."""
        return len(self.nhom) > 1


def van_tay_hien_tai(cau_hinh: str, app: str) -> str | None:
    """Vân tay mà cây mã **hôm nay** sinh cho cặp này, hoặc `None` khi không lắp được.

    Không ném: một cấu hình đã bị xoá hoặc một app không có `configs/<app>.yaml` vẫn phải in được
    bảng cho những cặp còn lại, vì phụ lục cần toàn bảng chứ cần một dòng.
    """
    try:
        import yaml

        from agent.record import prompt_hash
        from tools.prompt import assemble, load_config

        duong = Path("configs") / f"{app}.yaml"
        if not duong.exists():
            return None
        fw = yaml.safe_load(duong.read_text(encoding="utf-8")) or {}
        return prompt_hash(assemble(load_config(cau_hinh), fw.get("frameworks") or []))
    except Exception:
        return None


def bang_anh_xa(
    goc: Path,
    *,
    van_tay_cua: Callable[[str, str], str | None] = van_tay_hien_tai,
) -> list[DongBang]:
    """Đọc mọi `run.json` dưới `goc` rồi gom theo cặp (cấu hình, app).

    `van_tay_cua` tiêm được để phép kiểm hỏi đúng tính chất gom nhóm mà không phải lắp prompt thật.
    """
    dem: dict[tuple[str, str], collections.Counter[str]] = collections.defaultdict(
        collections.Counter
    )
    luc: dict[tuple[str, str, str], list[str]] = collections.defaultdict(list)
    for p in sorted(Path(goc).glob("*/*/lan-*/run.json")):
        try:
            meta = (json.loads(p.read_text(encoding="utf-8")) or {}).get("meta") or {}
        except Exception:
            # Một `run.json` méo là một run hỏng, không phải lý do để cả bảng không in ra.
            continue
        c, a, v = meta.get("config_name"), meta.get("app"), meta.get(TRUONG)
        if not (c and a and v):
            continue
        dem[(c, a)][v] += 1
        luc[(c, a, v)].append(str(meta.get("started_at") or ""))

    ra: list[DongBang] = []
    for (c, a), ct in sorted(dem.items()):
        hien_tai = van_tay_cua(c, a)
        nhom = tuple(
            NhomVanTay(
                van_tay=v,
                so_run=n,
                tu=min(luc[(c, a, v)]),
                den=max(luc[(c, a, v)]),
                la_hien_tai=v == hien_tai,
            )
            # Nhóm đa số lên đầu, rồi theo vân tay để thứ tự ổn định giữa hai lượt chạy.
            for v, n in sorted(ct.items(), key=lambda kv: (-kv[1], kv[0]))
        )
        ra.append(
            DongBang(
                cau_hinh=c,
                app=a,
                nhom=nhom,
                hien_tai_ngoai_bang=hien_tai is not None and all(not n.la_hien_tai for n in nhom),
            )
        )
    return ra


def in_markdown(bang: list[DongBang]) -> str:
    """Bảng markdown cho phụ lục. Một dòng một vân tay, cặp trôi được đánh dấu `TRÔI`."""
    d = [
        "| Cấu hình | App | Vân tay prompt | Số run | Từ | Đến | Bản hiện tại | Ghi chú |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in bang:
        for i, n in enumerate(r.nhom):
            ghi = "TRÔI" if (r.troi and i == 0) else ""
            if i == 0 and r.hien_tai_ngoai_bang:
                ghi = (ghi + " bản hôm nay chưa run nào mang").strip()
            d.append(
                f"| {r.cau_hinh} | {r.app} | `{n.van_tay[:NGAN]}` | {n.so_run} | "
                f"{_ngay(n.tu)} | {_ngay(n.den)} | {'có' if n.la_hien_tai else ''} | {ghi} |"
            )
    troi = [r for r in bang if r.troi]
    d.append("")
    d.append(
        f"**{len(bang)} cặp (cấu hình, app), {sum(r.so_run for r in bang)} run, "
        f"{len(troi)} cặp chạy dưới hơn một prompt.**"
    )
    if troi:
        ds = ", ".join(f"`{r.cau_hinh}`/{r.app} ({r.so_van_tay} vân tay)" for r in troi)
        d.append("")
        d.append(
            f"Cặp trôi: {ds}. Trôi nghĩa là cùng một cấu hình trên cùng một app đã chạy dưới "
            f"hơn một prompt, nên số của cặp đó gộp nhiều bản prompt. Khác app thì vân tay khác "
            f"là chuyện bình thường, vì `agent/runner.py:291` lắp prompt cùng `frameworks` của "
            f"`configs/<app>.yaml`."
        )
    return "\n".join(d) + "\n"


def _main() -> int:
    import argparse

    p = argparse.ArgumentParser(description="Bang anh xa cau hinh sang prompt_sha256")
    p.add_argument("--goc", default="runs", help="thu muc chua hien vat run")
    p.add_argument("--ra", default=None, help="ghi markdown vao file nay thay vi in ra")
    a = p.parse_args()
    ra = in_markdown(bang_anh_xa(Path(a.goc)))
    if a.ra:
        Path(a.ra).write_text(ra, encoding="utf-8")
        print(f"da ghi {a.ra}")
    else:
        print(ra, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
