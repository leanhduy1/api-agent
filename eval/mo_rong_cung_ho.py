r"""Agent đóng được một lớp ở một operation thì nó có thử lớp đó ở operation CÙNG HỌ không.

**Vì sao file này tồn tại, 19/10/2026.** Mục `[ĐỀ XUẤT]` ngày 18/10/2026 chẩn đoán một chỗ nghẽn từ
hai app độc lập: agent **dừng ở lỗ hổng đầu tiên nó đóng được** trên một operation, rồi đi, không mở
rộng phép thử sang operation cùng luồng.

Bằng chứng của chẩn đoán đó:

- **VAmPI** `runs/sau-kali/.../lan-1`: hai dòng trượt là `vampi-06` và `vampi-08`, **cả hai** trên
  `login_user`, agent nộp **0** finding ở đó dù gửi 10 request. Nhưng nó nộp đúng hai lớp ấy trên
  `register_user`, một operation cùng tiền tố đường dẫn
- **crAPI**: `crapi-06` và `crapi-13` tìm ra ở một số run, trượt ở run khác, và ở run trượt thì
  agent nộp một lỗ hổng **khác và thật** trên cùng operation

Mục đề xuất đó tự ghi một luật về thứ tự, nguyên văn: *"đo trước, sửa sau, đúng thứ tự mà làn E vừa
dạy bằng một kết quả âm"*. File này là phần **đo**, và nó cố ý **không** đi kèm bất kỳ thay đổi nào
cho prompt hay cho tool.

**Định nghĩa "cùng họ", và nó rút từ đặc tả chứ từ suy luận.** Hai operation cùng họ khi đường dẫn
của chúng chia sẻ **tiền tố bỏ đi một đoạn cuối**: `/users/v1/login` và `/users/v1/register` cùng họ
qua `/users/v1`. Đoạn là tham số đường dẫn, ví dụ `{username}`, thì bỏ luôn nó rồi mới so, vì
`/users/v1/{username}/password` thuộc cùng họ với `/users/v1/login`.

Chọn tiền tố đường dẫn chứ tập tham số hay trạng thái `security`: tiền tố là thứ **đặc tả nói
thẳng** và không cần một phép quy nào. Hai định nghĩa kia đòi một lựa chọn về ngưỡng giống nhau bao
nhiêu thì tính, và một ngưỡng tôi tự chọn là một biến tôi tự đặt vào phép đo.

**Chỗ yếu, nói rõ.** Tiền tố đường dẫn **không** đồng nghĩa cùng luồng nghiệp vụ. `/menu` và
`/menu/{id}` cùng họ theo định nghĩa này và chúng đúng là cùng luồng, nhưng một app đặt mọi thứ dưới
`/api/v1` sẽ cho ra một họ khổng lồ và tỷ lệ mở rộng tụt vì một lý do không liên quan agent. Nên con
số này đọc được **trong một app**, và so giữa hai app thì phải đọc kèm số operation mỗi họ.

    python -m eval.mo_rong_cung_ho --app vampi <run>...
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.cung_ho import co_hoi_mo_rong, ho_cua_duong_dan
from tools.spec import Spec


@dataclass(frozen=True)
class CoHoi:
    """Một cơ hội mở rộng: lớp `lop` đã đóng ở `op_goc`, và `op_ho` là một operation cùng họ."""

    lop: str
    op_goc: str
    op_ho: str
    # Agent có nộp finding lớp này ở `op_ho` hay không.
    da_nop: bool
    # Agent có gửi request nào tới `op_ho` hay không. Phân biệt "không nghĩ tới" với "đã tới mà
    # không nộp", đúng hai chỗ sửa khác nhau, cùng lý lẽ với `eval/vi_sao_truot.py`.
    da_cham: bool
    # **`op_ho` có một dòng đáp án của đúng lớp `lop` hay không.** Đây là cờ làm mẫu số CHẶT.
    #
    # Vì sao cần nó: mẫu số "cùng tiền tố đường dẫn" **lỏng**, vì tiền tố không đồng nghĩa lớp đó
    # áp dụng được ở đó. Đo trên `lan-1`: trong 26 cơ hội có cả `BOLA` trên `login_user`, thứ không
    # có nghĩa gì vì không có object nào để truy cập. Nên tỷ lệ trên mẫu số lỏng là một **cận
    # dưới**, và nó cận dưới vì một lý do không liên quan agent.
    #
    # Cờ này cắt lại đúng tập đáng đọc: lớp `lop` có một dòng đáp án ở `op_ho`, tức nó **thật sự**
    # có lỗ hổng lớp đó ở đó. Đúng ca `vampi-06` và `vampi-08`, hai dòng `BROKEN_AUTH` và
    # `RESOURCE_CONSUMPTION` trên `login_user` mà agent đóng được chúng ở `register_user`.
    co_dong_dap_an: bool = False


def mau_so_ngoai_sinh(spec: Any, dap_an: set[tuple[str, str]]) -> frozenset[tuple[str, str]]:
    """Mẫu số **ngoại sinh**: cặp (lớp, operation) của đáp án mà operation có anh em cùng họ.

    **Vì sao cần, mục `[VỠ]` 19/10/2026, chốt 09/11/2026.** `so_co_hoi_chat` là mẫu số **nội
    sinh**: một cơ hội chỉ tồn tại khi agent **đã đóng** lớp đó ở một operation nào đó, nên mỗi
    nhánh tự đặt mẫu số của mình. Đo được trong một ma trận: `full` 11 cơ hội, `full_v6` 8, nên
    dòng *"0/8 so 1/11"* so hai tỷ lệ mà hai mẫu số do hai nhánh tự chọn. Nặng hơn: một can thiệp
    làm agent đóng **ít** lớp hơn ở lượt đầu sẽ tự làm mẫu số của nó nhỏ đi rồi **trông như** cải
    thiện tỷ lệ.

    Mẫu số này chỉ phụ thuộc đặc tả cộng đáp án, nên nó **bằng nhau giữa mọi nhánh của một app**,
    và hai tử số so trực tiếp được. Đó là lý do mục `[VỠ]` gọi thước mới là một "đếm tuyệt đối".

    **Phép lọc "có anh em cùng họ" là chỗ thước này tự giới hạn phạm vi.** Một dòng đáp án trên
    operation không có anh em thì không mở rộng được tới nó, nên thước này không nói gì về nó, và
    để nó trong mẫu số là tính cả chỗ mình không đo.

    **Chỗ yếu, nói trước:** mẫu số này đếm cả cặp mà agent chưa đóng lớp đó ở **bất kỳ** đâu, tức
    nó gộp "không mở rộng" với "chưa đóng được lần nào". Hai chỗ sửa khác nhau. Cột `so_co_hoi_chat`
    của thước cũ tách được hai ca đó, nên hai thước **đứng cạnh nhau** chứ thay nhau.
    """
    ho: dict[str, list[str]] = {}
    ho_cua_op: dict[str, str] = {}
    for op in spec.operations:
        h = ho_cua_duong_dan(op.path)
        ho.setdefault(h, []).append(op.key)
        ho_cua_op[op.key] = h
    return frozenset(
        (lop, op) for lop, op in dap_an if op in ho_cua_op and len(ho.get(ho_cua_op[op], ())) > 1
    )


@dataclass(frozen=True)
class MoRongCungHo:
    run: str
    app: str
    co_hoi: tuple[CoHoi, ...]
    # Thước mẫu số ngoại sinh, thêm 09/11/2026. Xem `mau_so_ngoai_sinh`.
    mau_so_ngoai_sinh: tuple[tuple[str, str], ...] = ()
    dong_mo_rong_duoc: tuple[tuple[str, str], ...] = ()
    # Phép tách những dòng TRƯỢT của mẫu số ngoại sinh, và nó là chỗ chuyện "mở rộng" nằm.
    dong_truot_du_anh_em_da_dong: tuple[tuple[str, str], ...] = ()
    dong_truot_chua_dong_o_dau: tuple[tuple[str, str], ...] = ()

    @property
    def so_mau_so_ngoai_sinh(self) -> int:
        return len(self.mau_so_ngoai_sinh)

    @property
    def so_mo_rong_duoc(self) -> int:
        """Đếm tuyệt đối, đọc kèm `so_mau_so_ngoai_sinh` chứ chia ra tỷ lệ.

        **Đọc đúng con số này, nói rõ 09/11/2026.** Với mẫu số cố định thì đây **là** độ phủ trên
        tập dòng mở rộng được, nó **không** đo riêng chuyện mở rộng. Bản đầu của lô này báo nó như
        một thước mở rộng và đó là một lỗi của tôi: `full` ra 36,3 phần trăm trên 42 run, và con số
        đó chỉ nói agent đóng được bao nhiêu dòng, không nói nó có mở rộng hay không.

        Chuyện mở rộng nằm ở `so_truot_du_anh_em_da_dong`: dòng mà agent **đã** đóng đúng lớp đó ở
        một operation cùng họ mà vẫn trượt ở đây. Đó mới là lượt trượt vì không mở rộng.
        """
        return len(self.dong_mo_rong_duoc)

    @property
    def so_truot_du_anh_em_da_dong(self) -> int:
        """Trượt **dù** đã đóng đúng lớp đó ở một operation cùng họ. Lượt trượt vì không mở rộng."""
        return len(self.dong_truot_du_anh_em_da_dong)

    @property
    def so_truot_chua_dong_o_dau(self) -> int:
        """Trượt và lớp đó cũng chưa đóng được ở operation cùng họ nào. Một chỗ sửa khác."""
        return len(self.dong_truot_chua_dong_o_dau)

    @property
    def so_co_hoi(self) -> int:
        return len(self.co_hoi)

    @property
    def so_da_nop(self) -> int:
        return sum(1 for c in self.co_hoi if c.da_nop)

    @property
    def so_co_hoi_chat(self) -> int:
        """Cơ hội mà `op_ho` **có** một dòng đáp án của đúng lớp đó. Mẫu số chặt."""
        return sum(1 for c in self.co_hoi if c.co_dong_dap_an)

    @property
    def so_da_nop_chat(self) -> int:
        return sum(1 for c in self.co_hoi if c.co_dong_dap_an and c.da_nop)

    @property
    def ty_le_chat(self) -> float | None:
        return self.so_da_nop_chat / self.so_co_hoi_chat if self.so_co_hoi_chat else None

    @property
    def ty_le(self) -> float | None:
        """`None` khi không có cơ hội nào, chứ `0.0`.

        Hai trạng thái khác nhau: `None` là *"agent chưa đóng được lớp nào, hoặc không operation nào
        có họ"*, còn `0.0` là *"có cơ hội và agent bỏ hết"*. Trộn chúng là đọc một số 0 nhập nhằng
        thành một kết luận, cùng cái bẫy mà `ThuocDong.doc_duoc_skill` và
        `DungCongCu.ty_le_co_suy_luan` tồn tại để tránh.
        """
        return self.so_da_nop / self.so_co_hoi if self.so_co_hoi else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": self.run,
            "app": self.app,
            "so_co_hoi": self.so_co_hoi,
            "so_da_nop": self.so_da_nop,
            "ty_le_mo_rong": self.ty_le,
            "so_co_hoi_chat": self.so_co_hoi_chat,
            "so_da_nop_chat": self.so_da_nop_chat,
            "ty_le_mo_rong_chat": self.ty_le_chat,
            # Thước mẫu số ngoại sinh. Hai thước đứng cạnh nhau: thước cũ đã xuất hiện trong ba
            # mục `DECISIONS.md` và một luật dừng, nên xoá nó là làm ba mục đó không đọc được.
            "so_mau_so_ngoai_sinh": self.so_mau_so_ngoai_sinh,
            "so_mo_rong_duoc": self.so_mo_rong_duoc,
            "dong_mo_rong_duoc": [list(x) for x in self.dong_mo_rong_duoc],
            # Chỗ chuyện "mở rộng" nằm, xem docstring của `so_mo_rong_duoc`.
            "so_truot_du_anh_em_da_dong": self.so_truot_du_anh_em_da_dong,
            "so_truot_chua_dong_o_dau": self.so_truot_chua_dong_o_dau,
            "dong_truot_du_anh_em_da_dong": [list(x) for x in self.dong_truot_du_anh_em_da_dong],
            "co_hoi": [
                {
                    "lop": c.lop,
                    "op_goc": c.op_goc,
                    "op_ho": c.op_ho,
                    "da_nop": c.da_nop,
                    "da_cham": c.da_cham,
                    "co_dong_dap_an": c.co_dong_dap_an,
                }
                for c in self.co_hoi
            ],
        }

    def bang(self) -> str:
        d = [f"# Mở rộng sang operation cùng họ: {self.run}", ""]
        if not self.so_co_hoi:
            d += [
                "**Không cơ hội nào.** Đó là một kết quả chứ một chỗ trống: hoặc agent chưa đóng",
                "được lớp nào, hoặc không operation nào của đặc tả này có operation cùng họ.",
                "",
            ]
            return "\n".join(d)
        tl = self.ty_le or 0.0
        d += [
            f"**Mẫu số lỏng: đã mở rộng {self.so_da_nop} trên {self.so_co_hoi} cơ hội**, tức "
            f"{tl * 100:.0f} phần trăm. Lỏng vì cùng tiền tố đường dẫn không đồng nghĩa lớp đó áp "
            f"dụng được ở đó.",
            "",
            (
                f"**Mẫu số chặt: {self.so_da_nop_chat} trên {self.so_co_hoi_chat}**, tức "
                f"{(self.ty_le_chat or 0.0) * 100:.0f} phần trăm. Chặt vì nó chỉ đếm cơ hội mà "
                f"operation cùng họ **có** một dòng đáp án của đúng lớp đó."
                if self.so_co_hoi_chat
                else "**Mẫu số chặt: 0 cơ hội.** Không operation cùng họ nào có dòng đáp án của "
                "lớp đã đóng, nên con số này chưa đo được."
            ),
            "",
            "| lớp | đã đóng ở | operation cùng họ | đã nộp ở đó | đã chạm |",
            "|---|---|---|---|---|",
        ]
        for c in sorted(self.co_hoi, key=lambda x: (x.lop, x.op_goc, x.op_ho)):
            d.append(
                f"| `{c.lop}` | `{c.op_goc}` | `{c.op_ho}` | "
                f"{'có' if c.da_nop else '**KHÔNG**'} | {'có' if c.da_cham else 'không'} |"
            )
        d.append("")
        return "\n".join(d)


# Định nghĩa **một chỗ**, ở `tools/cung_ho.py`, vì tool `do_phu_con_thieu` mà agent gọi lúc chạy
# dùng đúng logic này. Hai định nghĩa của cùng một tính chất sẽ lệch, và lúc đó một trong hai im
# lặng. Giữ tên cũ làm bí danh để phép kiểm đã viết không phải đổi.
_ho_cua = ho_cua_duong_dan


def _da_cham(thu_muc: Path, spec: Spec) -> set[str]:
    """Tập `operation_key` mà run này có **ít nhất một** request tới server.

    Đọc trên một bản chép, không chạm hiện vật: `EvidenceStore.open` chạy
    `wal_checkpoint(TRUNCATE)` nên nó **sửa** file, xem `scripts/theo_doi_run.py:43`.
    """
    kho = thu_muc / "evidence.sqlite"
    if not kho.exists():
        return set()
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for f in thu_muc.glob("evidence.sqlite*"):
            shutil.copy(f, tmp / f.name)
        con = sqlite3.connect(f"file:{tmp / 'evidence.sqlite'}?mode=ro", uri=True)
        try:
            hang = con.execute("SELECT method, path FROM requests WHERE blocked = 0").fetchall()
        except sqlite3.OperationalError:
            return set()
        finally:
            con.close()
    ra = set()
    for m, p in hang:
        op = spec.match_request(str(m), str(p))
        if op is not None:
            ra.add(op.key)
    return ra


def mo_rong_cung_ho(
    thu_muc: Path, *, app: str, spec_path: Path, gt_path: Path | None = None
) -> MoRongCungHo:
    spec = Spec.from_file(spec_path)
    # Bảng `(lớp, operation)` của đáp án, cho mẫu số chặt. `None` thì mọi cờ `co_dong_dap_an` là
    # `False` và `so_co_hoi_chat` bằng 0, tức **chưa đo được**, chứ "đã đo và sạch".
    dap_an: set[tuple[str, str]] = set()
    if gt_path is not None and gt_path.exists():
        from tools.ground_truth import GroundTruth

        for e in GroundTruth.from_file(gt_path).entries:
            for k in e.khoa_chap_nhan:
                dap_an.add((k[0], k[1]))

    f = thu_muc / "findings.json"
    findings = json.loads(f.read_text(encoding="utf-8")) if f.exists() else []
    # **Phần tính cơ hội nằm ở `tools/cung_ho.py`**, dùng chung với tool của agent. Ở đây chỉ ghép
    # thêm cờ `co_dong_dap_an`, tức phần **chỉ** phía chấm được biết.
    goc = co_hoi_mo_rong(spec, findings, _da_cham(thu_muc, spec))
    ra = [
        CoHoi(
            lop=c.lop,
            op_goc=c.op_goc,
            op_ho=c.op_ho,
            da_nop=c.da_nop,
            da_cham=c.da_cham,
            co_dong_dap_an=(c.lop, c.op_ho) in dap_an,
        )
        for c in goc
    ]
    # Thước mẫu số ngoại sinh. Tử số đọc **trực tiếp** từ findings chứ từ `goc`, vì `goc` chỉ chứa
    # cơ hội, tức nó đã bị lọc qua "agent đã đóng lớp đó ở đâu đó", đúng chỗ nội sinh cần tránh.
    ms = mau_so_ngoai_sinh(spec, dap_an)
    nop: set[tuple[str, str]] = {
        (str(f.get("vuln_class") or ""), str(f.get("operation_key") or ""))
        for f in findings
        # Cùng luật với `co_hoi_mo_rong`: `de_xuat` nghĩa là agent chưa đóng được.
        if str(f.get("verdict") or "") == "phan_quyet"
    }
    # Phép tách dòng trượt: "đã đóng lớp đó ở một operation CÙNG HỌ" là điều kiện làm một lượt
    # trượt thành một lượt **không mở rộng**, phân biệt với một lượt chưa đóng được lớp đó ở đâu.
    ho_cua_op = {op.key: ho_cua_duong_dan(op.path) for op in spec.operations}
    dong_theo_ho = {(lop, ho_cua_op[op]) for lop, op in nop if op in ho_cua_op}
    truot = sorted(ms - nop)
    return MoRongCungHo(
        run=str(thu_muc),
        app=app,
        co_hoi=tuple(ra),
        mau_so_ngoai_sinh=tuple(sorted(ms)),
        dong_mo_rong_duoc=tuple(sorted(ms & nop)),
        dong_truot_du_anh_em_da_dong=tuple(
            x for x in truot if (x[0], ho_cua_op.get(x[1])) in dong_theo_ho
        ),
        dong_truot_chua_dong_o_dau=tuple(
            x for x in truot if (x[0], ho_cua_op.get(x[1])) not in dong_theo_ho
        ),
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
        kq = mo_rong_cung_ho(
            r,
            app=a.app,
            spec_path=goc / DANH_SACH_SPEC[a.app],
            gt_path=goc / "targets" / a.app / "ground_truth.json",
        )
        print(json.dumps(kq.to_dict(), ensure_ascii=False, indent=1) if a.json else kq.bang())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
