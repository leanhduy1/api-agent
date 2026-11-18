r"""Nhánh mốc `full` có tự trôi theo thời gian không, và một mức nền gộp có an toàn không.

**Vì sao module này tồn tại, 13/11/2026.** Bốn ngưỡng ghi trước của đồ án đã chết vì cùng một
nguyên nhân, và lần nào cũng phát hiện muộn: mục 349, 350, 356 và 361 đều dựng một **mức nền tuyệt
đối** rút từ lịch sử, rồi so nhánh điều trị chống nó. Mục 366 đo được rằng nhánh mốc `full` tự trôi
theo hai cơ chế, nên mọi mức nền loại ấy là một con số của thời điểm chứ của nhánh:

- `meta.prompt_sha256` của `full` đổi **3 lần**, vì ràng buộc "không sửa nhánh mốc" có hiệu lực sau
  hai lần đổi đầu
- `meta.code_sha256` đổi **14 lần**, 7 lần trong riêng giai đoạn prompt đứng yên. Đây là cơ chế bị
  bỏ sót, vì `tu_choi_bang_chung` do **cửa gác của harness** sinh ra chứ do prompt, nên đóng băng
  prompt không đóng băng được số đo

Trước hôm nay con số của mục 366 nằm trong một scratchpad, cùng đường đi của mục 358 và 356. Module
này làm nó tra ngược được, và quan trọng hơn: nó in **cảnh báo** khi một mức nền gộp không an toàn,
để phiên sau không gộp lại lần thứ năm.

**Nó khác `eval/doc_claim.py:503` ở phạm vi, và hai cái đứng cạnh nhau chứ thay nhau.** Chỗ kia đã
cảnh báo đúng chuyện này **trong một ma trận**, nguyên văn "các ô KHÔNG so được với nhau", và nó
được dựng sau một lượt review 05/10/2026. Chỗ hở là phạm vi **giữa các ma trận**: khi một ngưỡng
gộp v6 cộng v8 cộng v13 lại thành một mức nền, không gì đọc `code_sha256` của chúng. Mục 361 gộp 17
run như thế, và 11 run hợp lệ khác bị bỏ sót mà không ai thấy.

**Tra Strix, 13/11/2026: khái niệm không có, và lý do thì đọc được.**
Lệnh tra: `grep -rin "baseline\|drift\|regress" vendor/strix`. Chỗ duy nhất gần giống là
`vendor/strix/strix/report/state.py:204` `_telemetry_llm_usage_baseline`, và nó là một mốc **trong
một run** để trừ usage khi hồi sinh, xem `state.py:542`. Strix không có khái niệm so phiên bản tool
của chính nó giữa các run, và đó là hợp lý cho nó: nó chạy một lần trên mục tiêu của khách, không
chạy lại cùng một cấu hình 28 lần để lấy mức nền. Đây là loại 1 mục "Phản biện Strix" của
`CLAUDE.md`: Strix tối ưu cho "tìm được nhiều lỗ hổng", đồ án cần "đo được chính xác", và phiên bản
tool trôi là chuyện chỉ bên thứ hai phải trả giá. Xem mục 71 `docs/DIVERGENCE.md`.
"""

from __future__ import annotations

import itertools
import json
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eval.cham import (
    DANH_SACH_SPEC,
    Ban,
    KetQuaCham,
    _skills_cua_run,
    _stop_reason_cua_run,
    cham_run,
    doc_findings,
)

GOC = Path(__file__).resolve().parent.parent

# Số cách chia tối đa còn liệt kê hết. Trên ngưỡng này chuyển sang lấy mẫu có hạt giống cố định,
# vì một phép kiểm phải cho cùng một con số mỗi lần chạy.
TRAN_LIET_KE = 200_000
HAT_GIONG = 366
SO_LAN_LAY_MAU = 20_000


@dataclass(frozen=True)
class MotRun:
    """Một run của nhánh đang soi, cộng giá trị của thước và hai vân tay."""

    run: str
    ma_tran: str
    luc: float
    prompt_sha: str
    code_sha: str
    gia_tri: float


# Thước đọc trực tiếp từ `run.json`, không cần chấm. Tách ra vì chấm 28 run tốn vài giây, và phần
# lớn câu hỏi về trôi không cần tới đáp án.
THUOC_RUN: dict[str, Callable[[dict[str, Any]], float]] = {
    "tu_choi_bang_chung": lambda d: float(d.get("usage", {}).get("tu_choi_bang_chung", 0)),
    "tool_calls": lambda d: float(d.get("usage", {}).get("tool_calls", 0)),
    "cost_usd": lambda d: float(d.get("usage", {}).get("cost_usd", 0.0)),
    "findings_total": lambda d: float(d.get("findings_total", 0)),
    "turns": lambda d: float(d.get("usage", {}).get("turns", 0)),
}

# Thước cần bộ chấm. `dong:<id>` xử lý riêng trong `_gia_tri_cham`, vì nó nhận tham số.
THUOC_CHAM: dict[str, Callable[[KetQuaCham], float]] = {
    "diem_chat": lambda kq: float(kq.chat.so_khop),
    "diem_chinh": lambda kq: float(kq.chinh.so_khop),
}


def ten_thuoc() -> list[str]:
    """Mọi tên thước gọi được, cộng khuôn `dong:<id>`."""
    return [*sorted(THUOC_RUN), *sorted(THUOC_CHAM), "dong:<id dap an>"]


def _gia_tri_cham(run_dir: Path, thuoc: str, app: str, ban: str) -> float | None:
    """Giá trị của một thước cần chấm. `None` khi run không chấm được."""
    skills = _skills_cua_run(run_dir)
    if skills is None:
        return None
    kq = cham_run(
        doc_findings(run_dir / "findings.json"),
        gt_path=GOC / "targets" / app / "ground_truth.json",
        spec_path=GOC / DANH_SACH_SPEC[app],
        skills=skills,
        stop_reason="done",
        ban=Ban(ban),
        kho_bang_chung=run_dir / "evidence.sqlite",
    )
    if thuoc.startswith("dong:"):
        # Nhị phân: run này có trúng dòng đáp án ấy ở mức chặt không. Đây là thước mà mục 350 và
        # 361 dùng, nên nó phải đọc được bằng máy.
        return 1.0 if thuoc[len("dong:") :] in set(kq.chat.id_khop) else 0.0
    return THUOC_CHAM[thuoc](kq)


def quet(
    goc: Path | None = None,
    cau_hinh: str = "full",
    app: str = "vampi",
    thuoc: str = "tu_choi_bang_chung",
    ban: str = "co_lo_hong",
    prompt_sha: str | None = None,
) -> list[MotRun]:
    """Mọi run `done` của một cấu hình, sắp theo thời gian.

    Lọc đúng ba điều kiện mà một phép so cần: `stop_reason == "done"`, `meta.app` khớp, và
    `meta.backend == "agent_sdk"`. Điều kiện thứ ba là chỗ dễ quên nhất: hai ma trận
    `ma-tran-ba-app` và `ma-tran-thu` chạy backend `scripted`, nên `tu_choi_bang_chung` của chúng
    bằng 0 **bằng xây dựng** chứ vì cửa gác, và gộp chúng vào mức nền kéo mức nền xuống.

    `prompt_sha` lọc theo 8 ký tự đầu, để hỏi được câu "trong riêng giai đoạn prompt đứng yên".
    """
    goc = goc or GOC
    thu = f"-{cau_hinh}-{ban}"
    ra: list[MotRun] = []
    for rj in sorted((goc / "runs").rglob("run.json")):
        s = rj.parent.as_posix()
        if thu not in s:
            continue
        d = json.loads(rj.read_text(encoding="utf-8"))
        m = d.get("meta", {}) or {}
        if _stop_reason_cua_run(rj.parent) != "done":
            continue
        if m.get("app") != app or m.get("backend") != "agent_sdk":
            continue
        psha = str(m.get("prompt_sha256", ""))[:8]
        if prompt_sha and psha != prompt_sha[:8]:
            continue
        if thuoc in THUOC_RUN:
            gt: float | None = THUOC_RUN[thuoc](d)
        else:
            gt = _gia_tri_cham(rj.parent, thuoc, app, ban)
        if gt is None:
            continue
        try:
            ten = rj.parent.resolve().relative_to(goc.resolve() / "runs").as_posix()
        except ValueError:
            ten = rj.parent.as_posix()
        ra.append(
            MotRun(
                run=ten,
                ma_tran=ten.split("/")[0],
                luc=float(d.get("updated_at", 0.0)),
                prompt_sha=psha,
                code_sha=str(m.get("code_sha256", ""))[:8],
                gia_tri=gt,
            )
        )
    ra.sort(key=lambda r: r.luc)
    return ra


def p_hoan_vi(som: Sequence[float], muon: Sequence[float]) -> float:
    """p một phía cho giả thuyết "nửa sớm lớn hơn nửa muộn", tức "số đo trôi xuống".

    Liệt kê hết mọi cách chia khi còn liệt kê được, nếu không lấy mẫu với hạt giống cố định. Không
    thêm phụ thuộc: cùng lý lẽ `eval/lop_im_lang.py`, `scipy` không nằm trong `requirements`.

    Chiều của phép kiểm **không** nói trôi là tốt hay xấu, nó chỉ nói có trôi hay không. Gọi với
    hai tham số đổi chỗ thì ra chiều ngược lại.
    """
    n, m = len(som), len(muon)
    if not n or not m:
        return 1.0
    tat = [*som, *muon]
    obs = sum(som) / n - sum(muon) / m

    def lon_hon(idx: tuple[int, ...]) -> bool:
        s = set(idx)
        a = sum(tat[i] for i in idx)
        b = sum(tat[i] for i in range(n + m) if i not in s)
        return a / n - b / m >= obs - 1e-12

    from math import comb

    if comb(n + m, n) <= TRAN_LIET_KE:
        cach = list(itertools.combinations(range(n + m), n))
        return sum(1 for i in cach if lon_hon(i)) / len(cach)
    rng = random.Random(HAT_GIONG)
    dat = 0
    for _ in range(SO_LAN_LAY_MAU):
        idx = tuple(rng.sample(range(n + m), n))
        if lon_hon(idx):
            dat += 1
    return dat / SO_LAN_LAY_MAU


@dataclass(frozen=True)
class KetQuaTroi:
    """Một phép chia đôi theo thời gian, cộng câu trả lời "mức nền gộp có an toàn không"."""

    thuoc: str
    runs: tuple[MotRun, ...]
    som: tuple[float, ...]
    muon: tuple[float, ...]

    @property
    def tb_som(self) -> float:
        return sum(self.som) / len(self.som) if self.som else 0.0

    @property
    def tb_muon(self) -> float:
        return sum(self.muon) / len(self.muon) if self.muon else 0.0

    @property
    def p_xuong(self) -> float:
        """p cho chiều "trôi xuống"."""
        return p_hoan_vi(self.som, self.muon)

    @property
    def p_len(self) -> float:
        """p cho chiều "trôi lên"."""
        return p_hoan_vi(self.muon, self.som)

    @property
    def p(self) -> float:
        """p của chiều quan sát được, tức chiều nhỏ hơn trong hai chiều."""
        return min(self.p_xuong, self.p_len)

    @property
    def so_prompt_sha(self) -> int:
        return len({r.prompt_sha for r in self.runs})

    @property
    def so_code_sha(self) -> int:
        return len({r.code_sha for r in self.runs})

    @property
    def gop_duoc(self) -> bool:
        """Mức nền gộp qua tập run này có an toàn không.

        Ba điều kiện, và **mọi** điều kiện phải đạt. Hai điều đầu là về vân tay, tức về chuyện
        "cùng một thứ đang được đo", và điều thứ ba là về số đo.

        **Điều kiện thứ ba yếu ở tập nhỏ, và nó yếu theo chiều biết trước.** `p` nhỏ nhất mà phép
        hoán vị 3 so 3 đạt được là 1 trên 20, tức đúng 0,05, nên một chiều trôi hoàn hảo trên 6
        run **không** bật được cảnh báo. Đó là lý do hai điều kiện vân tay đứng trước: chúng không
        phụ thuộc cỡ mẫu, và ở tập nhỏ chúng là thứ duy nhất còn bảo vệ. Một tập 6 run cùng một
        vân tay code thì gộp được, và đó là câu trả lời đúng: 6 run cùng một cây code **là** cùng
        một thứ.
        """
        return self.so_prompt_sha <= 1 and self.so_code_sha <= 1 and self.p >= 0.05

    def bao_cao(self) -> str:
        d = [
            f"thước `{self.thuoc}`, {len(self.runs)} run `done`, "
            f"{self.so_prompt_sha} vân tay prompt, {self.so_code_sha} vân tay code",
            "",
            f"{len(self.som)} run sớm nhất:  trung bình {self.tb_som:.2f}",
            f"{len(self.muon)} run muộn nhất: trung bình {self.tb_muon:.2f}",
            f"hiệu số sớm trừ muộn = {self.tb_som - self.tb_muon:+.2f}, "
            f"p hoán vị một phía = {self.p:.5f}",
            "",
        ]
        if self.gop_duoc:
            d.append(
                "Mức nền gộp qua tập run này **an toàn**: một vân tay prompt, một vân tay code, "
                "và không thấy chiều trôi nào ở p < 0,05."
            )
            return "\n".join(d)
        ly: list[str] = []
        if self.so_prompt_sha > 1:
            ly.append(
                f"{self.so_prompt_sha} `prompt_sha256` khác nhau, tức đo nhiều prompt khác nhau"
            )
        if self.so_code_sha > 1:
            ly.append(
                f"{self.so_code_sha} `code_sha256` khác nhau, tức harness sinh ra số đo đã đổi "
                f"giữa các run"
            )
        if self.p < 0.05:
            chieu = "xuống" if self.tb_som > self.tb_muon else "lên"
            ly.append(f"số đo trôi {chieu} với p = {self.p:.5f}")
        d.append(
            "**CẢNH BÁO: KHÔNG gộp tập run này thành một mức nền.** "
            + "; ".join(ly).replace(";", ",")
            + ". Một ngưỡng tuyệt đối rút từ đây là con số của một thời điểm, "
            "không phải của nhánh. Mục 349, 350, 356 và 361 đều chết đúng chỗ này. "
            "Cách đọc còn hợp lệ là **so cặp trong cùng một ma trận**."
        )
        return "\n".join(d)


def chia_doi(runs: Sequence[MotRun], thuoc: str) -> KetQuaTroi:
    """Chia tập run thành nửa sớm và nửa muộn theo thời gian.

    Số lẻ thì **bỏ run ở giữa** chứ xếp nó vào một bên, để hai nửa cân và phép hoán vị không bị
    một run kéo lệch. Với n=1 thì không chia được và hai nửa rỗng.
    """
    h = len(runs) // 2
    som = tuple(r.gia_tri for r in runs[:h])
    muon = tuple(r.gia_tri for r in runs[len(runs) - h :])
    return KetQuaTroi(thuoc=thuoc, runs=tuple(runs), som=som, muon=muon)


def bang_van_tay(runs: Sequence[MotRun]) -> str:
    """Bảng nhóm theo cặp vân tay, sắp theo lần chạy sớm nhất của nhóm."""
    import collections
    import datetime

    g: dict[tuple[str, str], list[MotRun]] = collections.defaultdict(list)
    for r in runs:
        g[(r.prompt_sha, r.code_sha)].append(r)
    d = [
        f"| {'prompt':8s} | {'code':8s} | {'n':>3s} | {'trung bình':>10s} | khoảng ngày |",
        "|---|---|---|---|---|",
    ]
    for (p, c), v in sorted(g.items(), key=lambda kv: min(x.luc for x in kv[1])):
        d0 = datetime.datetime.fromtimestamp(min(x.luc for x in v)).strftime("%d/%m")
        d1 = datetime.datetime.fromtimestamp(max(x.luc for x in v)).strftime("%d/%m")
        tb = sum(x.gia_tri for x in v) / len(v)
        ngay = d0 if d0 == d1 else f"{d0}-{d1}"
        d.append(
            f"| `{p or 'thiếu':8s}` | `{c or 'thiếu':8s}` | {len(v):3d} | {tb:10.2f} | {ngay} |"
        )
    return "\n".join(d)


def _main(argv: list[str]) -> int:
    import argparse

    p = argparse.ArgumentParser(
        description="Nhanh moc co tu troi khong, muc nen gop co an toan khong"
    )
    p.add_argument("--cau-hinh", default="full", help="cau hinh can soi, mac dinh nhanh moc `full`")
    p.add_argument("--app", default="vampi", choices=sorted(DANH_SACH_SPEC))
    p.add_argument("--ban", default="co_lo_hong", choices=[b.value for b in Ban])
    p.add_argument(
        "--thuoc",
        default="tu_choi_bang_chung",
        help="ten thuoc, hoac dong:<id dap an>. Goi duoc: " + ", ".join(ten_thuoc()),
    )
    p.add_argument(
        "--prompt-sha",
        default=None,
        help="chi lay run co prompt_sha256 bat dau bang chuoi nay, de hoi trong rieng giai doan "
        "prompt dung yen",
    )
    p.add_argument("--bang", action="store_true", help="in bang nhom theo van tay")
    p.add_argument("--run", action="store_true", help="in tung run")
    a = p.parse_args(argv)

    if a.thuoc not in THUOC_RUN and a.thuoc not in THUOC_CHAM and not a.thuoc.startswith("dong:"):
        p.error(f"thuoc khong goi duoc: {a.thuoc}. Goi duoc: {', '.join(ten_thuoc())}")

    runs = quet(cau_hinh=a.cau_hinh, app=a.app, thuoc=a.thuoc, ban=a.ban, prompt_sha=a.prompt_sha)
    if not runs:
        print("khong co run nao khop")
        return 1
    print(f"=== `{a.cau_hinh}` tren {a.app}, thuoc `{a.thuoc}` ===\n")
    if a.bang:
        print(bang_van_tay(runs), "\n")
    if a.run:
        import datetime

        for r in runs:
            print(
                f"  {datetime.datetime.fromtimestamp(r.luc).strftime('%d/%m %H:%M')} "
                f"{r.ma_tran:16s} {r.prompt_sha:9s} {r.code_sha:9s} {r.gia_tri:8.2f}"
            )
        print()
    print(chia_doi(runs, a.thuoc).bao_cao())
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
