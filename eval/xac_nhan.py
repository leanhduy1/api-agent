r"""Tầng hiện vật và CLI của bộ xác nhận, mục 420 `DECISIONS.md` mức 2.

Luật nằm ở `tools/xac_nhan.py`.

Chạy hậu kỳ trên `evidence.sqlite` của run cũ, mở chỉ đọc bằng URI `mode=ro`, không gửi request nào.
Ghi `xac_nhan.json` khi có `--ghi`. `eval/ma_tran.py` gọi `xac_nhan_run` sau mỗi lần chạy.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from proxy.store import EvidenceStore
from tools.spec import Spec
from tools.xac_nhan import (  # noqa: F401  (tái xuất cho người gọi cũ)
    CHI_MO_HINH,
    MAY_XAC_NHAN,
    MAY_XAC_NHAN_SU_KIEN,
    NGUONG_GIA_TRI_DO,
    BoiCanh,
    DanhTinh,
    KetQua,
    xac_nhan,
)


# --- tầng hiện vật -----------------------------------------------------------------------------
def mo_kho_chi_doc(path: str | Path) -> EvidenceStore:
    conn = sqlite3.connect(
        f"file:{Path(path).resolve()}?mode=ro", uri=True, check_same_thread=False
    )
    return EvidenceStore(conn)


def boi_canh_tu_run(run: Path, goc: Path) -> BoiCanh:
    import yaml

    meta = json.loads((run / "run.json").read_text(encoding="utf-8")).get("meta") or {}
    app = str(meta.get("app") or "")
    sp = Path(str(meta.get("spec_path") or ""))
    if not sp.is_absolute():
        sp = goc / sp
    spec = Spec.from_file(sp) if sp.is_file() else None
    danh_tinh: list[DanhTinh] = []
    login = None
    cfg = goc / "configs" / f"{app}.yaml"
    if cfg.exists():
        c = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        ids = c.get("identities") or {}
        login = (ids.get("login") or {}).get("path")
        for ten, v in (ids.get("identities") or {}).items():
            danh_tinh.append(
                DanhTinh(
                    str(ten), str(v.get("username", "")), str(v.get("password", "")), v.get("vai")
                )
            )
    # Nhật ký bộ thu SSRF mà `agent/bo_thu.py` chép vào thư mục run lúc đóng, nếu run có bật nó.
    nhat_ky: list[dict[str, Any]] = []
    if (run / "bo_thu.jsonl").exists():
        for dong in (run / "bo_thu.jsonl").read_text(encoding="utf-8").splitlines():
            if dong.strip():
                nhat_ky.append(json.loads(dong))
    loai: frozenset[str] = frozenset()
    if (run / "bo_thu_meta.json").exists():
        meta_bt = json.loads((run / "bo_thu_meta.json").read_text(encoding="utf-8"))
        loai = frozenset(str(x) for x in meta_bt.get("ip_loai_tru", []))
        da_cap = {str(x) for x in meta_bt.get("token_da_cap", [])}
        nhat_ky = [o for o in nhat_ky if any(t in str(o.get("path")) for t in da_cap)]
    return BoiCanh(
        kho=mo_kho_chi_doc(run / "evidence.sqlite"),
        spec=spec,
        danh_tinh=tuple(danh_tinh),
        login_path=login,
        bo_thu=(lambda t: [o for o in nhat_ky if t in str(o.get("path"))]) if nhat_ky else None,
        ip_loai_tru=loai,
    )


def xac_nhan_run(run: Path, goc: Path) -> list[dict[str, Any]]:
    from eval.cham import doc_findings

    bc = boi_canh_tu_run(run, goc)
    out = []
    for f in doc_findings(run / "findings.json"):
        kq = xac_nhan(f, bc)
        out.append(
            {
                "finding_id": f.get("id"),
                "vuln_class": f.get("vuln_class"),
                "operation_key": f.get("operation_key"),
                "verdict": f.get("verdict"),
                **asdict(kq),
            }
        )
    return out


def _main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bộ xác nhận hậu kỳ, mục 420. Chỉ đọc kho.")
    ap.add_argument(
        "runs", nargs="+", type=Path, help="thư mục run (có findings.json, evidence.sqlite)"
    )
    ap.add_argument("--ghi", action="store_true", help="ghi xac_nhan.json vào từng thư mục run")
    a = ap.parse_args(argv)
    goc = Path(__file__).resolve().parent.parent
    tong: Counter[str] = Counter()
    for run in a.runs:
        if not (run / "findings.json").exists():
            continue
        kq = xac_nhan_run(run, goc)
        if a.ghi:
            (run / "xac_nhan.json").write_text(
                json.dumps(kq, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        c = Counter(x["muc"] for x in kq)
        tong.update(c)
        print(
            f"{run}: "
            + ", ".join(f"{k} {c[k]}" for k in (MAY_XAC_NHAN, MAY_XAC_NHAN_SU_KIEN, CHI_MO_HINH))
        )
    print(
        "tổng: "
        + ", ".join(f"{k} {tong[k]}" for k in (MAY_XAC_NHAN, MAY_XAC_NHAN_SU_KIEN, CHI_MO_HINH))
    )
    return 0


def nhom_theo(it: Iterable[dict[str, Any]], khoa: str) -> dict[str, list[dict[str, Any]]]:
    d: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for x in it:
        d[str(x.get(khoa))].append(x)
    return d


if __name__ == "__main__":
    sys.exit(_main())
