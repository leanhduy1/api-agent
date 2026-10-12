#!/usr/bin/env python3
"""Chạy một phép kiểm cần Docker, và chỉ khi nó xanh thì ghi chứng nhận.

Vì sao file này tồn tại, ghi ngày 01/10/2026. Ba phép kiểm `check-proxy`, `check-sandbox` và
`check-run` cần Docker nên `make check` cố ý không gọi chúng, mà `make check` là thứ duy nhất chạy
mỗi commit. Hệ quả: `docs/CONFORMANCE.md` viện dẫn chúng để tuyên bố **Qua**, nhưng không có gì đối
chiếu tuyên bố đó với lần chạy gần nhất. Khoảng cách này đã mở ra thật một lần,
`scripts/check_proxy_e2e.sh` đỏ từ 29/09 tới 30/09/2026 trong khi `test_conformance.py` xanh suốt,
vì thứ nó khoá là "file phép kiểm có thật" chứ không phải "phép kiểm đã chạy và xanh".

Tra Strix trước khi viết: `vendor/strix/strix/skills/custom/dependency_cve_scanning.md:34` giải đúng
bài toán này, nguyên văn "Record the vuln DB age so a stale DB is a visible signal, not a silent
clean scan", và dòng 53-55 nói vì sao, "its age is the only staleness signal". Lấy ý ghi tuổi của
Strix. **Không** lấy phần Strix để model tự xét trong văn xuôi, vì đầu ra ở đây là chữ "Qua" mở một
cổng chặng chứ không phải một báo cáo cho người đọc. Xem mục `[ĐỀ XUẤT]` ngày 01/10/2026 trong
`DECISIONS.md` và mục 33 `docs/DIVERGENCE.md`.

Tuổi đo bằng **vân tay nội dung** của tập file mà kết luận của phép kiểm phụ thuộc, không đo bằng
mốc commit. Lý do: một thay đổi code và chứng nhận làm mới của nó nằm trong cùng một commit, nên so
theo commit sinh ra cảnh con gà quả trứng.

`docs/chung_nhan_docker.json` giữ danh sách file theo dõi, nhưng từ 04/10/2026 nó **không còn là
danh sách gõ tay hoàn toàn**: `theo_doi` là các **điểm vào**, và `dong_bao_phu` mở rộng chúng thành
bao đóng theo import trước khi tính vân tay.

Vì sao đổi, đo được cùng ngày bằng một lượt review context sạch: ba module mới của hôm đó,
`tools/do_thi.py`, `eval/do_phu.py` và `agent/judge.py`, **đều** nằm trên đường chạy của
`check-run` mà **không** cái nào có trong `theo_doi`. Đếm bằng máy thì `check-run` thiếu 6 file,
`check-9b` thiếu 12, `check-proxy` thiếu 1. Hệ quả: sửa một dòng trong `eval/do_phu.py` thì
`make check` vẫn xanh, vân tay không đổi, và dòng "Qua" của mục kiểm chứng 4 vẫn đứng dù nó dựa
vào một lần chạy nói về cây cũ. Đúng chiều nguy hiểm, và đúng hình dạng "file dựng để chống trôi
cũng trôi" mà repo đã ghi một lần.

Bao đóng **ước lượng thừa**: nó gom cả module mà một phép kiểm cụ thể không chạm tới, ví dụ
`backends/agent_sdk.py` với `check-run` vốn chạy bằng `scripted`. Chấp nhận, vì chiều thừa chỉ làm
phải chạy lại một phép kiểm Docker sớm hơn cần, còn chiều thiếu làm một dòng "Qua" nói dối.

Dùng: `python scripts/chay_va_ghi.py check-sandbox`. Makefile gọi qua đây.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.bao_phu_import import dong_bao_phu

ROOT = Path(__file__).resolve().parent.parent
CHUNG_NHAN = ROOT / "docs" / "chung_nhan_docker.json"

# Chỉ dòng lệnh. Danh sách file theo dõi nằm trong JSON, xem docstring.
LENH: dict[str, list[str]] = {
    "check-proxy": ["./scripts/check_proxy_e2e.sh"],
    "check-sandbox": [sys.executable, "scripts/check_sandbox_isolation.py"],
    "check-run": ["./scripts/check_run_e2e.sh"],
    # Khác ba mục trên: nó không dựng gì cả, nó **chấm** một run thật đã chạy xong. Đường dẫn run
    # lấy từ biến môi trường `RUN`, vì `chay_va_ghi.py` chỉ nhận một tham số là tên phép kiểm.
}

# Biến môi trường mà **mỗi** phép kiểm đọc. Một nguồn, dùng cho cả `LENH` ở trên lẫn trường `lenh`
# của chứng nhận ở dưới.
#
# **Vì sao nó tồn tại, 11/10/2026.** Trường `lenh` trước hôm nay gõ cứng `ten == "check-9b"`, nên
# chỉ `check-9b` được ghi kèm `RUN=`. Bốn mục mức 3 thêm cùng ngày 06/10/2026 đọc **cùng** biến đó
# mà không được ghi, nên `lenh` của chúng là `make check-muc4`, một lệnh **không chạy được**: đích
# Makefile đòi `RUN=` và trả mã thoát 2 khi thiếu. Đo được tối 11/10/2026: chạy lại 8 chứng nhận
# bằng đúng trường `lenh` thì 4 trong 8 trả mã 2.
#
# Chuyện đó nặng hơn một lệnh thiếu tham số: chú thích ngay dưới đã nêu đúng nguyên tắc, nguyên văn
# *"nó ghi QUA mà không ghi nó qua trên dữ liệu nào, nên dòng Qua dựa vào nó không kiểm lại được"*,
# và bốn mục kia vi phạm đúng câu ấy. Một bản vá cho riêng `check-9b` chữa được triệu chứng chứ họ
# lỗi, nên bảng này thay chỗ gõ cứng, và `tests/test_chay_va_ghi.py` đọc AST của chính file này để
# đòi hai bên không lệch.
BIEN_MOI_TRUONG: dict[str, tuple[str, ...]] = {
    "check-9b": ("RUN",),
    "check-muc3": ("RUN", "RUN_KHONG_TOOL"),
    "check-muc4": ("RUN",),
    "check-muc5": ("RUN",),
    "check-muc7": ("RUN",),
}


def doc_chung_nhan() -> dict[str, Any]:
    noi_dung: dict[str, Any] = json.loads(CHUNG_NHAN.read_text(encoding="utf-8"))
    return noi_dung


def van_tay(theo_doi: list[str]) -> str:
    """Vân tay sha256 của nội dung các file theo dõi, kèm chính đường dẫn của chúng.

    Đường dẫn vào vân tay để việc bớt một file khỏi danh sách cũng làm vân tay lệch, chứ không
    lặng lẽ thu hẹp phạm vi.
    """
    h = hashlib.sha256()
    for duong_dan in sorted(theo_doi):
        f = ROOT / duong_dan
        if not f.exists():
            raise SystemExit(f"file theo doi khong ton tai: {duong_dan}")
        h.update(duong_dan.encode())
        h.update(b"\0")
        h.update(f.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in LENH:
        print(f"dung: {argv[0]} <{'|'.join(LENH)}>", file=sys.stderr)
        return 2
    ten = argv[1]

    so = doc_chung_nhan()
    if ten not in so:
        raise SystemExit(f"{CHUNG_NHAN.name} chua co muc {ten!r}, them truoc khi chay")
    diem_vao: list[str] = so[ten]["theo_doi"]
    # Mở rộng điểm vào thành bao đóng theo import **trước** khi tính vân tay. Xem docstring và
    # `tools/bao_phu_import.py`.
    theo_doi = dong_bao_phu(diem_vao)

    # Vân tay tính **trước** khi chạy. Nếu ai đó sửa file trong lúc phép kiểm chạy thì chứng nhận
    # phải khai cây mà phép kiểm thật sự đã đo, không khai cây lúc nó kết thúc.
    dau_tay = van_tay(theo_doi)

    tien_trinh = subprocess.run(LENH[ten], cwd=ROOT, capture_output=True, text=True, check=False)
    sys.stdout.write(tien_trinh.stdout)
    sys.stderr.write(tien_trinh.stderr)

    if tien_trinh.returncode != 0:
        print(f"\n{ten} DO (ma thoat {tien_trinh.returncode}), khong ghi chung nhan")
        return tien_trinh.returncode

    dong = [d for d in tien_trinh.stdout.splitlines() if d.strip()]
    so[ten] = {
        "chay_luc": datetime.now().astimezone().isoformat(timespec="seconds"),
        "ket_qua": dong[-1][:200] if dong else "(khong co output)",
        "van_tay": dau_tay,
        # Giữ **điểm vào** trong JSON, không giữ bao đóng: bao đóng tính lại được và nó dài gấp
        # đôi, còn điểm vào là thứ người ta sửa bằng tay khi thêm một đầu vào không phải mã.
        "theo_doi": diem_vao,
        # **Lệnh sinh ra kết quả này**, thêm 06/10/2026.
        #
        # Vì sao nó cần thiết, và đây là một chỗ hỏng đo được chứ một ý tưởng: `check-9b` không
        # dựng gì cả, nó **chấm một thư mục run** mà đường dẫn lấy từ biến môi trường `RUN`. Nên
        # cùng một cây code cho hai kết quả khác nhau: `RUN=runs/muc9b-da-sua` ra **7 trên 8**
        # và đỏ, còn `RUN=runs/20261006-crapi-o1` ra **8 trên 8** và xanh. Chứng nhận cũ chỉ ghi
        # `ket_qua` là dòng cuối của output, tức nó ghi "QUA" mà **không ghi nó qua trên dữ liệu
        # nào**, nên dòng Qua dựa vào nó không kiểm lại được. Đúng luật thứ ba của "kỷ luật đo"
        # trong `SESSION.md`: mỗi con số vào tài liệu phải kèm lệnh sinh ra nó.
        #
        # **Sửa 11/10/2026:** chỗ này từng gõ cứng `ten == "check-9b"`, nên bốn mục mức 3 thêm
        # ngày 06/10/2026 ghi ra một lệnh không chạy được. Giờ nó đọc `BIEN_MOI_TRUONG`.
        "lenh": " ".join(
            [f"{b}={os.environ[b]}" for b in BIEN_MOI_TRUONG.get(ten, ()) if os.environ.get(b)]
            + ["make", ten]
        ),
    }
    CHUNG_NHAN.write_text(
        json.dumps(so, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"\n{ten} XANH, da ghi chung nhan vao {CHUNG_NHAN.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
