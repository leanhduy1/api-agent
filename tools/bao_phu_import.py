"""Bao đóng theo import trong các gói nội bộ của repo.

Tách ra `tools/` vì **ba** chỗ cần đúng cùng một thuật toán: `scripts/chay_va_ghi.py` tính vân
tay chứng nhận Docker, `tests/test_chung_nhan.py` kiểm lại vân tay đó, và một phép kiểm chống
trôi đòi danh sách điểm vào phải phủ hết. Ba bản sao thì chúng sẽ lệch, và lúc lệch thì chứng
nhận nói về một tập file khác với tập mà phép kiểm xét.

`tools/` là chỗ đúng theo `CLAUDE.md`: module Python thuần, không biết gì về LLM. Và nó nằm
trong `files` của mypy, khác `scripts/`, nên `tests/` import được mà không cần override.

**Vì sao thuật toán này tồn tại**, đo được 04/10/2026 bằng một lượt review context sạch. Danh
sách `theo_doi` của `docs/chung_nhan_docker.json` được gõ tay, và ba module mới trong ngày đều
nằm trên đường chạy của `check-run` mà không cái nào có trong danh sách. Đếm bằng máy:
`check-run` thiếu 6 file, `check-9b` thiếu 12, `check-proxy` thiếu 1. Hệ quả: sửa một dòng
trong `eval/do_phu.py` thì `make check` vẫn xanh, vân tay không đổi, và một dòng "Qua" dựa vào
`check-run` vẫn đứng dù nó nói về cây cũ.

**Ước lượng thừa, và đó là chiều đúng.** Bao đóng gom cả module mà một phép kiểm cụ thể không
chạm tới, ví dụ `backends/agent_sdk.py` với `check-run` vốn chạy bằng `scripted`. Chiều thừa
chỉ làm phải chạy lại một phép kiểm Docker sớm hơn cần, còn chiều thiếu làm một dòng "Qua" nói
dối.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Các gói nguồn của repo. Import ra ngoài danh sách này là thư viện bên thứ ba, và phiên bản
# của chúng không đổi giữa hai lần chạy trong cùng một cây.
GOI_NOI_BO = ("agent", "backends", "eval", "proxy", "sandbox", "tools")

# Đường dẫn `.py` nhắc trong một file shell. Một điểm vào `.sh` gọi script Python bằng
# **subprocess**, và subprocess không phải `import`, nên bao đóng theo cú pháp Python không
# thấy gì.
#
# Đo được 05/10/2026: `scripts/check_run_e2e.sh` thêm một lời gọi `scripts/check_tai_hien.py`
# cho mục kiểm chứng 11, và cả nó lẫn `eval/tai_hien.py` đều không vào vân tay, nên sửa bộ đối
# chiếu của mục 11 thì `make check` vẫn xanh. Đúng hình dạng mà module này tồn tại để chặn, chỉ
# khác ở chỗ sợi nối là một lời gọi shell thay vì một câu `import`.
#
# **Quét thô rồi lọc theo tồn tại.** Chú thích trong `.sh` nhắc cả `api_views/users.py` của
# VAmPI, một đường dẫn không có ở gốc repo, nên không lọc thì vân tay mang file ảo.
_DUONG_DAN_PY = re.compile(r"[\w./-]+\.py\b")


def _duong_dan_that(tho: str) -> str | None:
    """Đường dẫn tương đối ROOT của một chuỗi `.py` bắt được trong file shell, hoặc `None`.

    Gọt dần từng đoạn đầu rồi thử tồn tại. Cần vì shell viết `"$ROOT/scripts/x.py"` và khuôn
    regex không nhận `$`, nên chuỗi bắt được là `ROOT/scripts/x.py`. Gọt một đoạn thì nó thành
    `scripts/x.py`, và đó là đường dẫn thật.

    Trả `None` cho mọi chuỗi không trỏ tới file có thật, ví dụ `api_views/users.py` mà một chú
    thích nhắc tới như đường dẫn **trong** cây nguồn của VAmPI.
    """
    phan = tho.lstrip("/").split("/")
    for i in range(len(phan)):
        ung_vien = "/".join(phan[i:])
        # Chỉ nhận mã **của repo này**: `scripts/` cộng các gói nội bộ. Không nhận `targets/`.
        #
        # Đo được 05/10/2026: không siết thì một chú thích trong `check_run_e2e.sh` nhắc
        # `targets/vampi-src/api_views/users.py` làm cả file đó vào vân tay. Nó có thật, nên
        # phép lọc theo tồn tại không chặn được. Hai lý do siết: chú thích không phải một phụ
        # thuộc, kịch bản không chạy file đó bao giờ; và mã nguồn VAmPI có chuỗi escape mà
        # `ast.parse` cảnh báo, nên nó làm `make check` in warning cho một chuyện vô can.
        #
        # Phụ thuộc vào **ảnh** VAmPI thì có thật, nhưng vân tay theo nội dung file nguồn không
        # phải cách đo nó: ảnh dựng bằng `docker compose build` và nó có tag riêng.
        if phan[i] != "scripts" and phan[i] not in GOI_NOI_BO:
            continue
        if (ROOT / ung_vien).is_file():
            return ung_vien
    return None


def dong_bao_phu(theo_doi: list[str]) -> list[str]:
    """Mở rộng danh sách điểm vào thành bao đóng theo import, trong các gói nội bộ.

    Chỉ đi theo `import` và `from ... import` ở **mọi** độ sâu của cây cú pháp, nên nó bắt cả
    import nằm trong thân hàm, thứ repo này dùng khá nhiều để tránh vòng import.

    File không phải `.py` giữ nguyên, ví dụ `configs/vampi.yaml` và `targets/vampi/openapi3.yml`:
    chúng là đầu vào của phép kiểm chứ mã, nên không có gì để đi tiếp.

    **Một ngoại lệ: file `.sh`.** Điểm vào `.sh` gọi script Python bằng subprocess, nên nó phải
    được quét để tìm đường dẫn `.py` trước khi bao đóng import bắt đầu. Xem `_DUONG_DAN_PY`.
    """
    ra = set(theo_doi)
    # **Mở rộng điểm vào là THƯ MỤC thành các file trong nó**, thêm 18/10/2026.
    #
    # Vì sao cần: `check-muc5` phép 1 render lại `system_prompt.txt` rồi so từng byte, nên đầu vào
    # thật của nó gồm cả `prompts/blocks/*.md` và `skills/**/*.md`. Trước hôm nay `theo_doi` của nó
    # khai 5 điểm vào Python và bao đóng mở ra 19 file, **không file `.md` nào**. Hệ quả đo được:
    # một lô chỉ sửa một skill vẫn để chứng nhận đó được tính là **còn hiệu lực**, trong khi phép 1
    # của nó đã không thể qua. Nó lệch được hôm nay chỉ vì một file Python trong bao đóng cũng đổi,
    # tức nó bắt được **do may**. Xem mục `[VỠ]` ngày 18/10/2026.
    #
    # Liệt từng file `.md` thay vì thư mục thì cũng chữa được hôm nay, nhưng một skill **mới** sẽ
    # không được theo dõi và cái mù quay lại im lặng. Thư mục thì không có chỗ hở đó.
    for muc in sorted(x for x in theo_doi if (ROOT / x).is_dir()):
        ra.discard(muc)
        for f in sorted((ROOT / muc).rglob("*")):
            if f.is_file() and f.suffix in (".md", ".json", ".yaml", ".yml"):
                ra.add(str(f.relative_to(ROOT)))
    # Mở rộng điểm vào `.sh` trước, để các `.py` nó gọi cũng vào hàng đợi của bao đóng import.
    for sh in [x for x in theo_doi if x.endswith(".sh")]:
        f = ROOT / sh
        if not f.exists():
            continue
        for tho in _DUONG_DAN_PY.findall(f.read_text(encoding="utf-8")):
            duong_dan = _duong_dan_that(tho)
            if duong_dan:
                ra.add(duong_dan)
    hang = [x for x in ra if x.endswith(".py")]
    da_xet = set(hang)
    while hang:
        f = ROOT / hang.pop()
        if not f.exists():
            continue
        try:
            cay = ast.parse(f.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for n in ast.walk(cay):
            ten: list[str] = []
            if isinstance(n, ast.Import):
                ten = [a.name for a in n.names]
            elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
                ten = [n.module]
            for mod in ten:
                if mod.split(".")[0] not in GOI_NOI_BO:
                    continue
                for ung_vien in (
                    Path(mod.replace(".", "/") + ".py"),
                    Path(mod.replace(".", "/")) / "__init__.py",
                ):
                    if (ROOT / ung_vien).exists():
                        s = str(ung_vien)
                        ra.add(s)
                        if s not in da_xet:
                            da_xet.add(s)
                            hang.append(s)
                        break
    return sorted(ra)
