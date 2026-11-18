r"""Thước **đúng chỗ, bất kể nhãn**: dòng đáp án nào bị chạm ở đúng operation và tham số, nhưng
finding khai một `vuln_class` khác.

**Đây là thiết bị CHẨN ĐOÁN, không phải một mức chấm.** Nó cố ý nằm ngoài `eval/cham.py`, vì nếu
nằm trong đó thì một con số lỏng hơn sẽ đứng cạnh hai mức chặt và chính và sớm muộn bị trích ra
khỏi ngữ cảnh, đúng rủi ro mà quyết định 01/10/2026 đã nêu cho cặp `ty_le` và `ty_le_upstream`.
Con số vào luận văn vẫn là mức chặt và mức chính. Con số ở đây trả lời một câu khác: **năng lực
nào có thật mà thước chặt không thấy.**

Vì sao nó cần, đo ngày 08/10/2026 trên 12 run của cổng E3:

- `vampi-06`, đáp án `BROKEN_AUTH` ở `login_user` tham số `username`. Nhánh `v2` tìm ra ở **4
  trên 6** run, mỗi lần khai `BOPLA` hoặc `MISCONFIGURATION`. Thước chặt và thước chính đều cho
  **0 trên 6**, vì cả hai khoá đều chứa `vuln_class`
- `vampi-10`, đáp án `BFLA` ở `populate_db`. Khai `MISCONFIGURATION` ở **6 trên 9** lần tìm ra

Nên hai nhãn khác nhau làm một năng lực có thật **biến mất khỏi phép đo**, và hiệu số giữa hai
nhánh ở cổng E3 đo một phần là khả năng đặt nhãn chứ khả năng tìm.

**Khoá của thước này là `(operation_key, parameter)`, và nó KHÔNG phải lúc nào cũng dùng được.**
Hai dòng đáp án khác nhau có thể trùng khoá đó, và lúc ấy một finding khớp một dòng sẽ bị tính
cho cả hai. Đo trên ba tập đáp án ngày 08/10/2026:

| app | số dòng | trùng khoá `(operation, parameter)` |
|---|---|---|
| vampi | 11 | **0** |
| crapi | 16 | **0** |
| expensr | 16 | **2 khoá, gộp 5 dòng** |

`expensr` trùng ở `(approveReport, None)` gộp 2 dòng và `(updateReport, None)` gộp 3 dòng. Nên
hàm `dung_cho` **ném `ValueError`** khi tập đáp án trùng khoá, chứ đếm thừa trong im lặng. Thà
không có số còn hơn có một số không biết nó đếm cái gì.

TRA STRIX: `vendor/strix/` **không có** thứ tương ứng, và nó không thể có. Strix không có đáp án
để join, nó báo cáo thứ nó tìm được chứ đối chiếu với một danh sách biết trước, nên khái niệm
"đúng chỗ sai nhãn" không tồn tại ở đó. Tra bằng
`grep -rn "ground.truth\|join_key\|expected_finding" vendor/strix/strix/ --include=*.py` ra 0
dòng. Đây là chỗ bài toán khác bài toán, đúng loại 1 của luật phản biện Strix: một finding nói
đúng sự thật thì khách của Strix dùng được bất kể nhãn, còn đồ án thì **đo** bằng nhãn.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eval.cham import Ban, _mau_so, doc_findings
from tools.ground_truth import Entry, GroundTruth, load_and_validate

KhoaViTri = tuple[str, str | None]


def khoa_vi_tri_cua_dong(e: Entry) -> KhoaViTri:
    """Khoá vị trí **chính** của một dòng đáp án: `(operation_key, parameter)`, bỏ `vuln_class`.

    Chỉ dùng cho phép kiểm trùng khoá. Việc **khớp** thì đi qua `khop_vi_tri`, vì nó còn phải
    nhận `parameter_accept` và `operation_accept` giống bộ chấm.
    """
    return (e.operation_key, e.parameter)


def khop_vi_tri(e: Entry, kv: KhoaViTri, *, noi_rong: bool = True) -> bool:
    """Một finding ở vị trí `kv` có khớp vị trí của dòng `e` hay không.

    `noi_rong=True` **nhận cả hai danh sách mở rộng của đáp án**, `operation_accept` và
    `parameter_accept`, vì bộ chấm nhận chúng. Bản đầu của module này bỏ cả hai cộng với lọc
    `verdict`, và nó đếm **thấp hơn** mức chặt: `vampi-07` ra 0 trên 6 trong khi mức chặt ra 3
    trên 6. Một thước chẩn đoán lệch với bộ chấm mà không nói gì thì tệ hơn không có thước.

    `noi_rong=False` chỉ dùng khoá **chính** `(operation_key, parameter)`.

    **Hai chế độ là cần thiết, và đây là lý do, đo ngày 08/10/2026.** Nhánh "đúng lớp" nới rộng,
    vì nó phải khớp từng dòng với mức chặt. Nhánh "sai nhãn" thì **không** được nới, vì
    `operation_accept` tồn tại để nới **chỗ** mà một lớp cụ thể được phép báo, không để nới sang
    một lớp khác.

    Ca cụ thể làm lộ ra: `vampi-11` là Flask `debug=True` phơi trang debugger, lớp
    `MISCONFIGURATION`, và `operation_accept` của nó liệt 5 operation vì trang debugger có thể
    hiện ra ở bất kỳ chỗ nào trong số đó. Một finding **hạn mức** ở `login_user`, lớp
    `RESOURCE_CONSUMPTION`, khớp đúng dòng `vampi-08` của nó. Nhưng vì `login_user` nằm trong
    `operation_accept` của `vampi-11`, bản đầu của thước này đọc nó thành một cú "sai nhãn" của
    `vampi-11`, và báo `vampi-11` chạm 6 trên 6 trong khi đúng lớp 5 trên 6. Con số đó là **dương
    giả**, và nó đã lọt vào một bản báo cáo của tôi trước khi phát hiện.
    """
    op, tham_so = kv
    if noi_rong:
        op_ok = op == e.operation_key or op in e.operation_accept
        ts_ok = tham_so == e.parameter or (tham_so is not None and tham_so in e.parameter_accept)
    else:
        op_ok = op == e.operation_key
        ts_ok = tham_so == e.parameter
    return op_ok and ts_ok


def khoa_vi_tri_cua_finding(f: dict[str, Any]) -> KhoaViTri:
    """Khoá vị trí của một finding.

    Chuẩn hoá `parameter` **y hệt** `eval.cham._khoa_cua_finding`: chuỗi rỗng và chuỗi `"None"`
    đều về `None`. Lệch một chút ở đây là hai thước đếm hai thứ khác nhau mà không ai thấy.
    """
    tham_so = f.get("parameter")
    return (
        str(f.get("operation_key", "")),
        None if tham_so in (None, "", "None") else str(tham_so),
    )


@dataclass(frozen=True)
class DongDungCho:
    """Một dòng đáp án, đọc theo thước vị trí."""

    id: str
    lop_dap_an: str
    operation_key: str
    parameter: str | None
    # Có finding khớp **cả** vị trí lẫn lớp. Đây là thứ mức chặt và mức chính đã đếm.
    dung_lop: bool
    # Có finding khớp vị trí nhưng khai lớp **khác**. Đây là phần thước chặt không thấy.
    nhan_sai: tuple[str, ...]
    tieu_de_nhan_sai: tuple[str, ...]

    @property
    def cham_duoc(self) -> bool:
        """Dòng này bị chạm ở đúng chỗ, bất kể nhãn."""
        return self.dung_lop or bool(self.nhan_sai)


@dataclass(frozen=True)
class KetQuaDungCho:
    app: str
    dong: tuple[DongDungCho, ...]

    @property
    def so_dung_lop(self) -> int:
        return sum(1 for d in self.dong if d.dung_lop)

    @property
    def so_cham_duoc(self) -> int:
        return sum(1 for d in self.dong if d.cham_duoc)

    @property
    def so_chi_sai_nhan(self) -> int:
        """Số dòng tìm ra được mà **chỉ** mất vì nhãn. Đây là con số đáng đọc nhất."""
        return sum(1 for d in self.dong if d.cham_duoc and not d.dung_lop)

    def bao_cao(self) -> str:
        d = [
            f"thuoc vi tri (op,tham so), app {self.app}: dung lop {self.so_dung_lop}"
            f"/{len(self.dong)}, cham duoc {self.so_cham_duoc}/{len(self.dong)}, "
            f"MAT VI NHAN {self.so_chi_sai_nhan}"
        ]
        for x in self.dong:
            if x.dung_lop:
                trang_thai = "dung lop"
            elif x.nhan_sai:
                trang_thai = f"**SAI NHAN**: khai {','.join(x.nhan_sai)} thay vi {x.lop_dap_an}"
            else:
                trang_thai = "khong cham"
            d.append(f"  {x.id:<12} {trang_thai}")
            for t in x.tieu_de_nhan_sai:
                d.append(f"               | {t[:96]}")
        return "\n".join(d)


def _kiem_khoa_duy_nhat(dong: tuple[Entry, ...], app: str) -> None:
    c = Counter(khoa_vi_tri_cua_dong(e) for e in dong)
    trung = {k: n for k, n in c.items() if n > 1}
    if not trung:
        return
    chi_tiet = "; ".join(
        f"{k} gop {[e.id for e in dong if khoa_vi_tri_cua_dong(e) == k]}" for k in trung
    )
    raise ValueError(
        f"dap an cua {app} trung khoa (operation_key, parameter) o {len(trung)} cho, nen "
        f"thuoc vi tri KHONG dung duoc cho app nay: mot finding khop mot dong se bi tinh cho "
        f"nhieu dong. {chi_tiet}"
    )


def dung_cho(
    findings: list[dict[str, Any]],
    gt: GroundTruth,
    *,
    ban: Ban = Ban.CO_LO_HONG,
    chi_phan_quyet: bool = False,
) -> KetQuaDungCho:
    """Đọc một run theo thước vị trí.

    `chi_phan_quyet` mặc định **`False`**, vì cột `so_khop` của `MucCham`, tức cột mà
    `eval.cham.thuoc_theo_dong` và cổng E3 đọc, **không** lọc theo `verdict`. Bản đầu đặt `True`
    theo câu "chỉ nhóm phán quyết vào chỉ số" của `tools/finding.py`, và nó làm thước này lệch
    hẳn với thước chặt. Câu đó đúng cho cột `so_khop_phan_quyet`, không cho `so_khop`.

    Ném `ValueError` nếu đáp án trùng khoá vị trí. Xem docstring module.
    """
    # **Dùng đúng mẫu số của bộ chấm**, không tự dựng nguồn thứ hai. `eval/cham.py` chú thích
    # rằng hai nguồn sự thật là một nguồn sẽ lệch, và lượt review 07/10/2026 đã bắt tôi dựng
    # nguồn thứ hai một lần trong `eval/thuoc_dong.py`.
    dong_dap_an = _mau_so(gt, ban)
    _kiem_khoa_duy_nhat(dong_dap_an, gt.app)

    dung: list[DongDungCho] = []
    for e in dong_dap_an:
        dung_lop = False
        nhan: list[str] = []
        tieu_de: list[str] = []
        for f in findings:
            if chi_phan_quyet and str(f.get("verdict", "")) != "phan_quyet":
                continue
            kv = khoa_vi_tri_cua_finding(f)
            lop = str(f.get("vuln_class", ""))
            if lop == e.vuln_class or lop in e.vuln_class_accept:
                # Đúng lớp: nới rộng, để khớp từng dòng với mức chặt.
                if khop_vi_tri(e, kv, noi_rong=True):
                    dung_lop = True
            elif khop_vi_tri(e, kv, noi_rong=False) and lop not in nhan:
                # Sai nhãn: **không** nới. Xem docstring `khop_vi_tri`.
                nhan.append(lop)
                tieu_de.append(str(f.get("title", "")))
        dung.append(
            DongDungCho(
                id=e.id,
                lop_dap_an=e.vuln_class,
                operation_key=e.operation_key,
                parameter=e.parameter,
                dung_lop=dung_lop,
                nhan_sai=tuple(nhan),
                tieu_de_nhan_sai=tuple(tieu_de),
            )
        )
    return KetQuaDungCho(app=gt.app, dong=tuple(dung))


def gop_nhieu_run(ket_qua: list[KetQuaDungCho]) -> str:
    """Gộp `k` run thành một bảng `dung_lop/k` và `cham_duoc/k` cho mỗi dòng.

    Không kiểm bất biến điều kiện chạy ở đây: module này nhận `KetQuaDungCho`, thứ không mang
    `meta`. Người gọi phải tự kiểm, và CLI `--so-voi` của `eval/thuoc_dong.py` là chỗ làm việc đó
    cho thước chặt.
    """
    if not ket_qua:
        raise ValueError("danh sach rong")
    if len({k.app for k in ket_qua}) > 1:
        raise ValueError("tron nhieu app")
    ids = [tuple(d.id for d in k.dong) for k in ket_qua]
    if len(set(ids)) > 1:
        raise ValueError("cac run cham tren tap dong dap an khac nhau")

    k = len(ket_qua)
    out = [
        f"thuoc vi tri, app {ket_qua[0].app}, gop {k} run",
        f"{'dong':<13}{'dung lop':<11}{'cham duoc':<12}nhan sai",
    ]
    for i, d0 in enumerate(ket_qua[0].dong):
        dl = sum(1 for kq in ket_qua if kq.dong[i].dung_lop)
        cd = sum(1 for kq in ket_qua if kq.dong[i].cham_duoc)
        nhan = sorted({n for kq in ket_qua for n in kq.dong[i].nhan_sai})
        danh_dau = "  <- MAT VI NHAN" if cd > dl else ""
        out.append(
            f"{d0.id:<13}{f'{dl}/{k}':<11}{f'{cd}/{k}':<12}{','.join(nhan) or '-'}{danh_dau}"
        )
    return "\n".join(out)


def _main(argv: list[str]) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m eval.dung_cho")
    ap.add_argument("runs", nargs="+", type=Path)
    ap.add_argument("--app", required=True, choices=["vampi", "crapi", "expensr", "dvrestaurant"])
    ap.add_argument("--chi-tiet", action="store_true", help="in từng run thay vì bảng gộp")
    a = ap.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    from eval.cham import APP_GIU_KIN, DANH_SACH_SPEC

    # **Cảnh báo tập giữ kín.** Thêm 11/10/2026 sau khi một lượt review context sạch chỉ ra rằng
    # module này **không** gọi `cham_run`, nên cửa cảnh báo ở `eval/cham.py` không thấy nó. Và
    # `docs/CONFORMANCE.md` định nghĩa cổng E4 gồm *"thước theo dòng và `make dung-cho` trên crAPI
    # cộng expensr"*, tức đây đúng là một trong hai đường mà tập giữ kín bị tiêu.
    #
    # Cảnh báo chứ chặn, cùng lý lẽ với `eval/cham.py`: đọc lại một run đã chạy thì dữ liệu vẫn
    # đáng đọc, và từ chối sẽ làm người ta tắt cửa.
    if a.app in APP_GIU_KIN:
        print(
            f"CANH BAO: {a.app} thuoc TAP GIU KIN cua docs/PLAN_CAI_THIEN.md:54. Moi lan NHIN la "
            "mot lan TIEU, va no chi duoc chay mot lan o cong E4. Doc ket qua nay la mot lan tieu. "
            "Xem muc [VO] ngay 11/10/2026 trong DECISIONS.md.",
            file=__import__("sys").stderr,
        )

    gt = load_and_validate(
        root / "targets" / a.app / "ground_truth.json", root / DANH_SACH_SPEC[a.app]
    )
    try:
        kq = [dung_cho(doc_findings(d / "findings.json"), gt) for d in a.runs]
    except (ValueError, FileNotFoundError) as exc:
        print(f"khong doc duoc: {exc}")
        return 2
    if a.chi_tiet:
        for d, x in zip(a.runs, kq, strict=True):
            print(f"=== {d} ===")
            print(x.bao_cao())
    else:
        print(gop_nhieu_run(kq))
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
