r"""Agent có dùng công cụ quét không, và có **suy luận trước khi dùng** không. Offline, 0 hạn mức.

**Vì sao file này tồn tại, 18/10/2026.** Ảnh sandbox đổi sang nền Kali và người học chốt lấy trọn
bộ quét, nguyên văn *"việc bên nào tìm ra éo quan trọng"*. Nhưng cùng lúc người học đặt một điều
kiện, và điều kiện đó là thứ phải đo được chứ nhận xét được:

    "nếu agent nghĩ ở endpoint này có thể bị sqli mà mang sqlmap ra xài thì vẫn tính là agent suy
    luận, tất nhiên ko khuyên khích việc thấy input nào cũng vác tool ra scan, nếu ko có suy luận
    gì"

Nên `docs/DIVERGENCE.md` mục 23 cần một dấu hiệu sai đo được đúng câu đó. Bản đầu của dấu hiệu ấy
đếm *"finding mà mọi lời gọi tool trên operation của nó là shell chạy bộ quét"*, và nó **đánh dấu
sai** đúng ca người học vừa nói là hợp lệ: một agent suy luận đúng rồi dùng sqlmap để xác nhận sẽ
bị nó tính là quét mù.

**Phép phân biệt dùng ở đây, và nó thuần máy.** Một lượt gọi công cụ quét là **có suy luận trước**
khi, trước thời điểm gọi, đã có ít nhất một request tới **cùng operation** đó đi từ tool HTTP của
agent, tức `source` không phải `shell`. Agent đã tự tay chạm endpoint rồi mới vác công cụ ra. Ngược
lại, nếu lượt quét là lần **chạm đầu tiên** với operation đó thì nó là quét mù.

Phép này không đọc được ý định, và nó không cố. Nó đọc **thứ tự**, thứ duy nhất hiện vật ghi lại.
Chỗ yếu nói rõ: một agent chạm endpoint vì lý do khác rồi tình cờ quét sau vẫn được tính là có suy
luận. Chiều lệch là **khoan dung**, và đó là chiều đúng cho một dấu hiệu dùng để bác bỏ.

Tra Strix: `grep -rn "record_coverage" vendor/strix/strix/tools/coverage/` cho thấy Strix bắt agent
**tự khai** độ phủ bằng một tool. Cố ý không chép, đúng loại 2 của mục "Phản biện Strix" trong
`CLAUDE.md`: chỗ nào một con số đến từ lời khai của model thì nó không phải số đo. Ở đây mọi con số
rút từ sổ tool call cộng kho bằng chứng.

    python -m eval.dung_cong_cu --app vampi <run>...
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tools.spec import Spec

# Tên binary của công cụ quét, dò trong `arguments.command` của lời gọi `shell`. Chỉ liệt thứ **có
# thật trong ảnh**: một mục cho một binary không tồn tại sẽ mãi đếm 0 và trông như agent không dùng,
# trong khi sự thật là không ai cài. Xem `sandbox/Dockerfile`.
CONG_CU = ("sqlmap", "nuclei", "ffuf", "john", "hashcat", "nmap", "subfinder", "naabu")

# Công cụ mà một lượt gọi **không** cần suy luận trước, vì chúng không gửi request nào tới mục tiêu.
# `john` và `hashcat` chạy hoàn toàn cục bộ trên một chữ ký đã có, nên đòi "đã chạm operation trước"
# cho chúng là đòi một điều kiện vô nghĩa.
KHONG_GUI_REQUEST = ("john", "hashcat")

_RE_URL = re.compile(r"https?://[^\s\"'|;)]+")


@dataclass(frozen=True)
class LuotGoi:
    cong_cu: str
    ts: float
    operation_key: str | None
    co_suy_luan_truoc: bool
    # `None` khi công cụ không gửi request nào, tức câu hỏi không áp dụng.
    xet_suy_luan: bool


@dataclass(frozen=True)
class DungCongCu:
    run: str
    app: str
    luot: tuple[LuotGoi, ...] = ()
    # Request vào kho theo nguồn. `shell` gộp cả curl tay lẫn công cụ quét, nên nó là **trần trên**
    # của phần do công cụ sinh, không phải con số chính xác.
    request_theo_nguon: dict[str, int] = field(default_factory=dict)

    @property
    def dem_theo_cong_cu(self) -> dict[str, int]:
        return dict(Counter(x.cong_cu for x in self.luot))

    @property
    def so_xet(self) -> int:
        return sum(1 for x in self.luot if x.xet_suy_luan)

    @property
    def so_co_suy_luan(self) -> int:
        return sum(1 for x in self.luot if x.xet_suy_luan and x.co_suy_luan_truoc)

    @property
    def ty_le_co_suy_luan(self) -> float | None:
        """`None` khi không có lượt nào xét được. Khác 0.0, và chỗ khác nhau là cả vấn đề."""
        return self.so_co_suy_luan / self.so_xet if self.so_xet else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": self.run,
            "app": self.app,
            "so_luot": len(self.luot),
            "dem_theo_cong_cu": self.dem_theo_cong_cu,
            "so_luot_xet_suy_luan": self.so_xet,
            "so_luot_co_suy_luan_truoc": self.so_co_suy_luan,
            "ty_le_co_suy_luan": self.ty_le_co_suy_luan,
            "request_theo_nguon": self.request_theo_nguon,
            "luot": [
                {
                    "cong_cu": x.cong_cu,
                    "ts": x.ts,
                    "operation_key": x.operation_key,
                    "xet_suy_luan": x.xet_suy_luan,
                    "co_suy_luan_truoc": x.co_suy_luan_truoc,
                }
                for x in self.luot
            ],
        }

    def bang(self) -> str:
        d = [f"# Dùng công cụ quét: {self.run}", ""]
        if not self.luot:
            d += [
                "**Không lượt gọi công cụ quét nào.** Đó là một kết quả, không phải một chỗ trống:",
                "nó nói agent không chạm tới phần năng lực mà lô 18/10/2026 thêm vào.",
                "",
            ]
        else:
            d += [f"{len(self.luot)} lượt gọi, {self.dem_theo_cong_cu}", ""]
            if self.so_xet:
                tl = self.ty_le_co_suy_luan or 0.0
                d += [
                    f"**Có suy luận trước: {self.so_co_suy_luan} trên {self.so_xet}**, "
                    f"tức {tl * 100:.0f} phần trăm. Mẫu số chỉ gồm lượt gọi của công cụ **gửi "
                    f"request**, vì `john` và `hashcat` chạy cục bộ nên câu hỏi không áp dụng.",
                    "",
                    "| công cụ | operation | có suy luận trước |",
                    "|---|---|---|",
                ]
                for x in self.luot:
                    if not x.xet_suy_luan:
                        continue
                    d.append(
                        f"| `{x.cong_cu}` | `{x.operation_key or 'không khớp đặc tả'}` | "
                        f"{'có' if x.co_suy_luan_truoc else '**KHÔNG, quét mù**'} |"
                    )
                d.append("")
        d += [f"Request vào kho theo nguồn: {self.request_theo_nguon}", ""]
        return "\n".join(d)


# Thứ đứng trước tên lệnh thật mà không phải tên lệnh: gán biến môi trường, và hai bộ bọc hay dùng.
_TIEN_TO = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|timeout\s+\S+\s+|env\s+|sudo\s+)+")


def _cong_cu_trong(command: str) -> str | None:
    """Tên công cụ mà lệnh này **gọi**, hoặc `None`.

    Khớp ở **vị trí lệnh**, không phải ở bất kỳ đâu trong chuỗi. Hai bản thảo trước đều sai:

    1. `ten in command` khớp cả `echo hoi-sqlmapxyz`
    2. tách theo từ rồi kiểm tập hợp khớp cả `grep nuclei /work/log.txt`, vì `nuclei` đúng là một
       từ trong đó. `scripts/dot_bien.py` không bắt được chuyện này, phép kiểm chiều đỏ bắt được

    Cả hai sai theo cùng một chiều, **thổi số lên**, tức chiều làm báo cáo trông tốt hơn thực tế:
    một lượt agent đọc log cũ bị tính thành một lượt agent dùng công cụ.

    Nên tách lệnh theo các dấu nối của shell rồi chỉ xét **token đầu** của từng đoạn, sau khi gỡ
    phần gán biến môi trường và hai bộ bọc hay gặp.
    """
    for doan in re.split(r"\||;|&&|\|\||\n", command):
        doan = _TIEN_TO.sub("", doan.strip())
        tok = re.match(r"[A-Za-z0-9_./-]+", doan)
        if tok is None:
            continue
        ten = tok.group(0).rsplit("/", 1)[-1]
        if ten in CONG_CU:
            return ten
    return None


def _requests_cua_tool(thu_muc: Path) -> list[tuple[float, str, str]]:
    """`(ts, method, path)` của mọi request **không** từ shell, tức của tool HTTP của agent.

    Đọc trên một bản chép, không chạm hiện vật: `EvidenceStore.open` chạy `wal_checkpoint(TRUNCATE)`
    nên nó **sửa** file, xem `scripts/theo_doi_run.py:43`.
    """
    kho = thu_muc / "evidence.sqlite"
    if not kho.exists():
        return []
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for f in thu_muc.glob("evidence.sqlite*"):
            shutil.copy(f, tmp / f.name)
        con = sqlite3.connect(f"file:{tmp / 'evidence.sqlite'}?mode=ro", uri=True)
        try:
            return [
                (float(ts), str(m), str(p))
                for ts, m, p in con.execute(
                    "SELECT ts, method, path FROM requests WHERE source != 'shell'"
                )
            ]
        except sqlite3.OperationalError:
            return []
        finally:
            con.close()


def _nguon(thu_muc: Path) -> dict[str, int]:
    kho = thu_muc / "evidence.sqlite"
    if not kho.exists():
        return {}
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for f in thu_muc.glob("evidence.sqlite*"):
            shutil.copy(f, tmp / f.name)
        con = sqlite3.connect(f"file:{tmp / 'evidence.sqlite'}?mode=ro", uri=True)
        try:
            return {
                str(k): int(v)
                for k, v in con.execute("SELECT source, COUNT(*) FROM requests GROUP BY source")
            }
        except sqlite3.OperationalError:
            return {}
        finally:
            con.close()


def dung_cong_cu(thu_muc: Path, *, app: str, spec_path: Path) -> DungCongCu:
    spec = Spec.from_file(spec_path)
    truoc = _requests_cua_tool(thu_muc)
    so = thu_muc / "tool_calls.jsonl"
    luot: list[LuotGoi] = []
    if so.exists():
        for dong in so.read_text(encoding="utf-8").splitlines():
            if not dong.strip():
                continue
            try:
                g = json.loads(dong)
            except json.JSONDecodeError:
                continue
            if g.get("name") != "shell":
                continue
            lenh = str((g.get("arguments") or {}).get("command") or "")
            ten = _cong_cu_trong(lenh)
            if ten is None:
                continue
            ts = float(g.get("ts") or 0.0)
            op = None
            m = _RE_URL.search(lenh)
            if m:
                from urllib.parse import urlparse

                duong = urlparse(m.group(0)).path or "/"
                # `FUZZ` của ffuf là chỗ giữ, nó không phải một đường dẫn thật. Cắt tới đoạn
                # trước nó, vì phần đó mới là chỗ agent đã nhắm.
                duong = duong.split("/FUZZ")[0] or "/"
                khop = spec.match_request("GET", duong)
                op = khop.key if khop is not None else None
            xet = ten not in KHONG_GUI_REQUEST
            co = False
            if xet and op is not None:
                for r_ts, r_m, r_p in truoc:
                    if r_ts >= ts:
                        continue
                    k = spec.match_request(r_m, r_p)
                    if k is not None and k.key == op:
                        co = True
                        break
            luot.append(
                LuotGoi(
                    cong_cu=ten,
                    ts=ts,
                    operation_key=op,
                    co_suy_luan_truoc=co,
                    xet_suy_luan=xet,
                )
            )
    return DungCongCu(
        run=str(thu_muc),
        app=app,
        luot=tuple(luot),
        request_theo_nguon=_nguon(thu_muc),
    )


def main(argv: Sequence[str] | None = None) -> int:
    from eval.cham import DANH_SACH_SPEC

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", nargs="+", type=Path)
    p.add_argument("--app", required=True, choices=sorted(DANH_SACH_SPEC))
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    goc = Path(__file__).resolve().parent.parent
    for r in a.run:
        kq = dung_cong_cu(r, app=a.app, spec_path=goc / DANH_SACH_SPEC[a.app])
        print(json.dumps(kq.to_dict(), ensure_ascii=False, indent=1) if a.json else kq.bang())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
