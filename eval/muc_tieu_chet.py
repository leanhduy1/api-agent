r"""Mục tiêu thôi trả lời giữa một run, và phần lượt chạy đã mất vì nó. Offline, 0 hạn mức.

**Vì sao file này tồn tại, 01/11/2026.** Một phép thử `RESOURCE_CONSUMPTION` thành công trên một
máy chủ một tiến trình không chỉ treo request của nó, nó treo cả những request sau. Đo trên 9 run
ngày 18-19/10/2026: **7 run** kết thúc trên một mục tiêu không còn đáp, phần chết chiếm **26 tới 83
phần trăm** thời gian của run, và cả 7 ghi `stop_reason="done"` với **130 tới 189** request chưa
dùng trên trần 300.

**Vì sao nó phải là một phép tính trên hiện vật.** Không trường nào của `run.json` nói ra chuyện
này, và ba chỗ đã ghi chẩn đoán sai vì không có nó:

1. `eval/vi_sao_truot.py` dán `cham_khong_nop` cho dòng trượt trong cửa sổ chết, mà nhãn đó nói
   *"Chỗ sửa: THIẾU TRI THỨC, tức skill hoặc khối prompt"*. Agent không thiếu tri thức ở đó, nó
   không có mục tiêu nào để gửi tới
2. `docs/DIVERGENCE.md` mục 59 đọc "dùng 106 tới 187 request trên trần 300" thành "agent dừng sớm",
   rồi suy ra chỗ nghẽn là tầng chữ. Khối `v4/ben_bi` vá tầng chữ và ra null với `t = 0,80`. Phép
   đo này cho một nguyên nhân khác cho 7 trên 9 run, và nó cũng nói vì sao thêm lời đẩy bền bỉ
   không đổi được gì: lời đẩy không làm mục tiêu sống lại
3. `docs/PLAN.md` chặng 3 gạch 2 là "chặn thao tác phá huỷ" và nó có 0 dòng mã. Đây là một ca thật
   của nó, nhưng khác chỗ plan dự tính: thứ bị phá không phải dữ liệu của mục tiêu, mà là **phần
   còn lại của phép đo**

**Hai chiều phải phân biệt, và đây là chỗ dễ sai.** Treo **một** endpoint là chuyện bình thường và
mong đợi, vì nó chính là bằng chứng của lớp `RESOURCE_CONSUMPTION`, và `tools/finding.py` có nhánh
bằng chứng treo cho đúng việc đó. Nên điều kiện đòi **từ hai đường dẫn trở lên** cùng treo ở đuôi.
Thiếu điều kiện đó thì phép đo này biến mọi finding ReDoS thành một cờ đỏ, tức nó tự chặn đúng thứ
nó đo.

**Hồi phục thì không tính.** Một run treo giữa đường rồi đáp lại không mất gì, nên chỉ cái **đuôi
liên tục tính từ request cuối** mới vào `so_request_duoi` và `giay_chet`.

Tra Strix, 01/11/2026: `grep -rniE "health|alive|unreachable|target.*down" vendor/strix/strix/` ra
toàn bộ là sức khoẻ **kết nối MCP** và khả năng với tới **agent khác**, `core/agents.py:287`
`_unreachable_locked`, cộng một phép dò sẵn sàng **lúc khởi động** ở
`runtime/caido_bootstrap.py:41-42`. Không có chỗ nào theo dõi mục tiêu còn sống trong lúc quét, và
`report/` của nó chỉ gom thứ đã tìm ra. Nên Strix **không có** thứ tương ứng.

Phản biện chỗ đó, vì "Strix không có" chưa phải lý do để tự viết: Strix quét mục tiêu của khách
hàng, không có trần request cố định, và nếu mục tiêu chết thì đó là sự cố của khách chứ một phép đo
bị hỏng. Ở đây mục tiêu **là thiết bị đo**, và một ô ma trận mất 83 phần trăm thời gian là một ô
không so được với ô khác. Nên bài toán này có ở đây và không có ở đó, và đó là lý do đi khác.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

# Số đường dẫn khác nhau tối thiểu trong đuôi treo để gọi là "mục tiêu chết".
#
# Hai, không một. Xem docstring module: một là hình dạng của một finding ReDoS hợp lệ.
TOI_THIEU_DUONG_DAN = 2

# Một dòng `requests` đã đọc: id, mốc thời gian, đường dẫn, và có response hay không.
DongRequest = tuple[int, float, str, bool]


@dataclass(frozen=True, slots=True)
class KetQuaMucTieuChet:
    """Phần lượt chạy đã mất vì mục tiêu thôi trả lời."""

    chet: bool
    so_request: int
    # Mọi request không có response, kể cả loạt đã hồi phục. Đếm riêng vì nó là số đo của
    # "bao nhiêu lần treo", khác hẳn "run có chết hay không".
    so_request_chet: int
    # Chỉ cái đuôi liên tục tính từ request cuối.
    so_request_duoi: int
    so_duong_dan_chet: int
    giay_chet: float
    giay_run: float

    @property
    def ty_le_giay_chet(self) -> float:
        return self.giay_chet / self.giay_run if self.giay_run else 0.0

    def to_dict(self) -> dict[str, object]:
        return {
            "chet": self.chet,
            "so_request": self.so_request,
            "so_request_chet": self.so_request_chet,
            "so_request_duoi": self.so_request_duoi,
            "so_duong_dan_chet": self.so_duong_dan_chet,
            "giay_chet": round(self.giay_chet, 3),
            "giay_run": round(self.giay_run, 3),
            "ty_le_giay_chet": round(self.ty_le_giay_chet, 4),
        }

    def mot_dong(self) -> str:
        if not self.chet:
            if self.so_request_chet == 0:
                return f"muc tieu SONG het run. {self.so_request} request, 0 lan treo"
            # **Không nói "rồi hồi phục"** khi chưa kiểm được là có hồi phục. Bản đầu nói vậy cho
            # mọi ca `chet=False`, và nó sai theo chiều LẠC QUAN ở đúng một hình dạng: đuôi treo
            # trên **một** đường dẫn thì `chet` là False theo thiết kế, `so_request_duoi` bị ép 0,
            # mà thực tế không request nào hồi phục. Một lượt review context sạch dựng ca 51
            # request với 50 lần treo ở đuôi và đọc được câu "50 lan treo roi hoi phuc".
            return (
                f"muc tieu KHONG chet theo tieu chi {TOI_THIEU_DUONG_DAN} duong dan, nhung co "
                f"{self.so_request_chet} lan treo tren {self.so_request} request. Mo hien vat ra "
                f"doc: mot endpoint treo la hinh dang cua mot finding RESOURCE_CONSUMPTION hop le"
            )
        return (
            f"MUC TIEU CHET tu request thu {self.so_request - self.so_request_duoi + 1}: "
            f"{self.so_request_duoi} request cuoi treo tren {self.so_duong_dan_chet} duong dan, "
            f"{self.giay_chet:.0f} giay tuc {100 * self.ty_le_giay_chet:.0f}% thoi gian run"
        )


def do_muc_tieu_chet(dong: Sequence[DongRequest]) -> KetQuaMucTieuChet:
    """Đọc danh sách request đã sắp theo id, trả về phần đã mất.

    Nhận một `Sequence` chứ một thư mục, để phần luật tách khỏi phần đọc đĩa. Phần luật là chỗ
    phép kiểm cần chạm được mà không dựng một `evidence.sqlite`.
    """
    if not dong:
        return KetQuaMucTieuChet(False, 0, 0, 0, 0, 0.0, 0.0)

    so_chet = sum(1 for _, _, _, co_response in dong if not co_response)
    giay_run = dong[-1][1] - dong[0][1]

    duoi: list[DongRequest] = []
    for d in reversed(dong):
        co_response = d[3]
        if co_response:
            break
        duoi.append(d)

    duong_dan = {d[2] for d in duoi}
    chet = len(duong_dan) >= TOI_THIEU_DUONG_DAN
    return KetQuaMucTieuChet(
        chet=chet,
        so_request=len(dong),
        so_request_chet=so_chet,
        so_request_duoi=len(duoi) if chet else 0,
        so_duong_dan_chet=len(duong_dan) if chet else 0,
        giay_chet=(dong[-1][1] - duoi[-1][1]) if chet else 0.0,
        giay_run=giay_run,
    )


def doc_tu_run(thu_muc: Path) -> list[DongRequest]:
    """Đọc `evidence.sqlite` của một run **trên một bản chép**, không chạm hiện vật.

    Lý do chép, nguyên văn `scripts/theo_doi_run.py:43`: `EvidenceStore.open` *"chạy
    `executescript(SCHEMA)` rồi `wal_checkpoint(TRUNCATE)`, tức nó sửa file"*. Ở đây còn một lý do
    thứ hai: `mode=ro` trên một file còn `-wal` nóng sinh thêm sidecar, xem `docs/DIVERGENCE.md`
    mục 62. Chép cả `-wal` và `-shm`, nếu thiếu thì bảng trông như không tồn tại.

    `blocked=0`: request bị proxy chặn **không** nói gì về mục tiêu còn sống hay không, nó không
    bao giờ ra tới đó. Gộp chúng vào sẽ làm một run bị chặn nhiều trông như một run có mục tiêu
    chết, và hai chuyện đó có hai chỗ sửa khác nhau.
    """
    kho = thu_muc / "evidence.sqlite"
    if not kho.exists():
        return []
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for p in thu_muc.glob("evidence.sqlite*"):
            shutil.copy(p, tmp / p.name)
        con = sqlite3.connect(tmp / "evidence.sqlite")
        try:
            return [
                (int(i), float(ts), str(path), bool(co))
                for i, ts, path, co in con.execute(
                    # `r.path` của `proxy/addon.py` mang **cả query**, nên hai lần gửi tới cùng
                    # endpoint với tham số khác nhau sẽ đếm là hai đường dẫn. Cắt query ở đây để
                    # tiêu chí "từ hai đường dẫn trở lên" gần với "hai endpoint" hơn. Chỗ **vẫn
                    # hở**, khai rõ: giá trị biến đường dẫn thì không cắt được mà không có đặc tả,
                    # nên `GET /users/v1/aaa` và `GET /users/v1/bbb` vẫn đếm là hai. Trên 9 run
                    # ngày 18-19/10/2026 nó chưa nổ, cả 7 run `chet` đều có từ 2 operation thật
                    # trở lên, kiểm từng đuôi. Dấu hiệu sai ở `docs/DIVERGENCE.md` mục 67.
                    "select r.id, r.ts, substr(r.path, 1, "
                    "  case when instr(r.path, '?') > 0 then instr(r.path, '?') - 1 "
                    "       else length(r.path) end), "
                    "(p.id is not null) "
                    "from requests r left join responses p on p.request_id = r.id "
                    "where r.blocked = 0 order by r.id"
                )
            ]
        finally:
            con.close()


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", nargs="+")
    p.add_argument("--json", action="store_true", help="in JSON chứ một dòng")
    a = p.parse_args(argv)
    chet = 0
    for r in a.run:
        kq = do_muc_tieu_chet(doc_tu_run(Path(r)))
        chet += int(kq.chet)
        if a.json:
            print(json.dumps({"run": r, **kq.to_dict()}, ensure_ascii=False))
        else:
            print(f"{r}: {kq.mot_dong()}")
    # Mã thoát nói ra kết quả, để dùng được trong một kịch bản cổng.
    return 1 if chet else 0


if __name__ == "__main__":
    raise SystemExit(main())
