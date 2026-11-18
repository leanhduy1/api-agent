r"""Dòng đáp án mà run **đã tìm ra lỗ hổng** nhưng khoá ghép đọc thành trượt.

**Đây là một CHẨN ĐOÁN, không phải một điểm.** Module này không sinh ra tỷ lệ nào, không vào
`MucCham`, không đổi mẫu số nào, và không được dùng để tuyên một cấu hình tốt hơn cấu hình khác.
Nó trả về một **danh sách có tên dòng và tên finding**, để một người mở finding ấy ra đọc. Mọi con
số của `eval/cham.py` giữ nguyên từng chữ.

**Vì sao nó tồn tại, 16/11/2026, mục 391 `DECISIONS.md`.** Ba lượt đo độc lập cho cùng một kết
luận: ba dòng bị đọc thành "tool không tìm ra" thì **không** phải vậy.

| dòng | tìm ra | chỗ lệch | mục |
|---|---|---|---|
| `vampi-10` | 21/21 run | `vuln_class`, `BFLA` so `MISCONFIGURATION` | 376 |
| `vampi-11` | 18/18 run | `operation_key`, hai đường 500 ngoài tập accept | 386 |

Khoá ghép là `(vuln_class, operation_key, parameter)`, nên nó đo **ba** câu hỏi bằng **một** con
số: agent có tìm ra lỗ hổng không, có gọi đúng tên lớp không, và có gán đúng operation không. Ba
câu khác nhau, và chương 5 cần đọc được câu thứ nhất riêng.

**Ba thứ module này cố ý KHÔNG làm, mỗi thứ vì một lý do đã trả giá:**

1. **Không nới tập accept của đáp án.** Mục 344 điểm 4 nêu đúng vì sao: nới tập nhận theo *chỗ
   agent đã nộp* là để dữ liệu của bên bị chấm quyết định thước đo. Và mục 386 đo được giá của nó:
   nới hai operation cho `vampi-11` đẩy nó từ 13 trên 18 lên **18 trên 18**.
2. **Không thêm một bậc khoá thứ ba.** `eval/cham.py:256` đã thử và loại, nguyên văn: nới khoá cho
   lỗ hổng mức app thì tập operation đúng là **mọi** operation nên *"khoá ba phần suy biến thành
   khoá một phần và một finding về 'Werkzeug lộ phiên bản header' sẽ khớp `vampi-11`. Một bậc khoá
   thứ ba vỡ y hệt."* Một luật "khớp 2 trên 3 thành phần" là đúng cái bậc thứ ba ấy, nên nó vỡ y
   hệt, và module này **không** cài nó thành điểm. Nó dùng tiêu chí ấy làm **bộ lọc để con người
   đọc**, và đó là chỗ một âm tính giả hay dương tính giả đều vô hại vì bước sau là mở ra đọc.
3. **Không chuyển dòng nào giữa hai mẫu số đang có.** `eval/cham.py:259` cảnh báo đúng chuyện này:
   lấy một dòng ra khỏi mẫu số *"đổi con số **theo chiều có lợi**... và tôi không tin một phép sửa
   nào của mình đi đúng chiều đó."* `vampi-11` đã ở ngoài mẫu số hẹp từ 11/10 vì `khoa_bieu_dien_
   duoc` trả `False`, còn `vampi-10` thì `True`. Module này **không** đổi điều đó, vì `full` trượt
   `vampi-10` ở 12 trên 21 run nên bỏ nó ra là tự nâng điểm mình.

**Độ chính xác ĐO ĐƯỢC, 18 run ma trận C, và nó là lý do module này không được thành điểm.** Chạy
bộ lọc ra **21** cặp `(run, dòng)`, mở tiêu đề từng cặp ra đọc:

| dòng | cặp | đúng lỗ hổng của dòng | dương tính giả |
|---|---|---|---|
| `vampi-10` | 15 | **12** | **3** |
| `vampi-11` | 5 | **5** | 0 |
| `vampi-07` | 1 | 0 | **1** |
| tổng | 21 | 17 | **4** |

Độ chính xác khoảng **0,81**. Ba dương tính giả của `vampi-10` là một finding `INVENTORY` về
`GET /console` và hai finding `BFLA` về `DELETE /users/v1/{username}`, cả ba trùng `operation_key`
cùng `parameter` rỗng nên đạt 2 trên 3, mà chúng nói về **lỗ hổng khác**. Cái của `vampi-07` là một
finding `RESOURCE_CONSUMPTION` ở `register_user` trong khi dòng ở `update_email`.

**Đó đúng là chuyện `eval/cham.py:256` dự đoán**, và nó xảy ra ngay lượt chạy đầu. Nếu con số 15 kia
được đọc thành điểm thì `vampi-10` sẽ được khai cao hơn sự thật 3 cặp. Con số đúng của `vampi-10` là
**12**, và nó khớp đúng phép đo tay của mục 376.

**Nên cách dùng đúng:** chạy nó trên một ma trận, đọc danh sách, rồi báo ở chương 5 **ba** con số
cạnh nhau có nhãn: mức chặt, mức khoá biểu diễn được, và số dòng bất đồng khoá kèm bằng chứng.
Không gộp ba con số ấy thành một.

**Tra `vendor/strix/` trước khi viết: Strix không có gì tương ứng, và không thể có.** Nó không có
khái niệm đáp án nên không có khoá ghép nào để bất đồng. Lệnh tra tái lập được:

    grep -rniE "ground_?truth|join_key|expected_finding" --include="*.py" vendor/strix/strix/

Ra 0 dòng. Đây là loại 1 mục "Phản biện Strix" của `CLAUDE.md`: Strix giải bài toán "tìm được
nhiều lỗ hổng", đồ án giải bài toán "đo được chính xác", nên khoá ghép là vấn đề của riêng đồ án.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Số thành phần của khoá ba phần phải trùng để một finding được đưa ra cho người đọc. Hai, vì một
# nghĩa là gần như mọi finding cùng lớp sẽ vào danh sách và danh sách mất tác dụng lọc.
#
# **Đây là ngưỡng của một BỘ LỌC, không phải của một phép chấm.** Nói lại vì đúng con số này, dùng
# làm ngưỡng chấm, là thứ `eval/cham.py:256` đã loại.
TRUNG_TOI_THIEU = 2


@dataclass(frozen=True)
class BatDong:
    """Một cặp (run, dòng đáp án) mà khoá ghép đọc thành trượt trong khi finding có vẻ đúng dòng."""

    run: str
    dong: str
    lop_dap_an: str
    op_dap_an: str
    lop_finding: str
    op_finding: str
    thanh_phan_lech: tuple[str, ...]
    tieu_de: str

    @property
    def chi_lech_lop(self) -> bool:
        return self.thanh_phan_lech == ("vuln_class",)

    @property
    def chi_lech_op(self) -> bool:
        return self.thanh_phan_lech == ("operation_key",)


def _hop_lop(e: Any) -> set[str]:
    return {e.vuln_class, *getattr(e, "vuln_class_accept", ())}


def _hop_op(e: Any) -> set[str]:
    return {e.operation_key, *getattr(e, "operation_accept", ())}


def _hop_tham_so(e: Any) -> set[str | None]:
    return {e.parameter, *getattr(e, "parameter_accept", ())}


def so_khop_thanh_phan(
    e: Any, lop: str, op: str, tham_so: str | None
) -> tuple[int, tuple[str, ...]]:
    """Bao nhiêu thành phần của khoá trùng, và tên những thành phần **lệch**.

    Áp cả ba tập accept của dòng, vì chúng là phần đáp án **đã chốt trước** khi chạy ma trận. Module
    này không thêm gì vào chúng.
    """
    lech: list[str] = []
    trung = 0
    if lop in _hop_lop(e):
        trung += 1
    else:
        lech.append("vuln_class")
    if op in _hop_op(e):
        trung += 1
    else:
        lech.append("operation_key")
    if tham_so in _hop_tham_so(e):
        trung += 1
    else:
        lech.append("parameter")
    return trung, tuple(lech)


def quet_mot_run(
    *,
    run: str,
    findings: list[dict[str, Any]],
    entries: list[Any],
    id_khop: set[str],
) -> list[BatDong]:
    """Dòng **trượt** của run này mà có một finding trùng ít nhất `TRUNG_TOI_THIEU` thành phần.

    `id_khop` là tập id đã trúng ở mức chặt, lấy từ `eval.cham.cham_run`. Dòng đã trúng thì bỏ qua,
    vì chẩn đoán này chỉ nói về chỗ thước đọc thành trượt.
    """
    ra: list[BatDong] = []
    for e in entries:
        if e.id in id_khop:
            continue
        tot: BatDong | None = None
        for f in findings:
            lop = str(f.get("vuln_class") or "")
            op = str(f.get("operation_key") or "")
            ts = f.get("parameter")
            ts = ts if ts is None or isinstance(ts, str) else str(ts)
            trung, lech = so_khop_thanh_phan(e, lop, op, ts)
            if trung < TRUNG_TOI_THIEU:
                continue
            ung = BatDong(
                run=run,
                dong=e.id,
                lop_dap_an=e.vuln_class,
                op_dap_an=e.operation_key,
                lop_finding=lop,
                op_finding=op,
                thanh_phan_lech=lech,
                tieu_de=str(f.get("title") or "")[:120],
            )
            # Giữ ứng viên lệch ÍT nhất, để danh sách cho người đọc nêu ca mạnh nhất trước.
            if tot is None or len(ung.thanh_phan_lech) < len(tot.thanh_phan_lech):
                tot = ung
        if tot is not None:
            ra.append(tot)
    return ra


def gop_theo_dong(cap: list[BatDong]) -> dict[str, int]:
    """Mỗi dòng đáp án: bao nhiêu run có bất đồng khoá ở dòng ấy."""
    ra: dict[str, int] = {}
    for c in cap:
        ra[c.dong] = ra.get(c.dong, 0) + 1
    return dict(sorted(ra.items()))


def bao_cao(cap: list[BatDong], *, so_run: int) -> str:
    """Báo cáo chữ, và nó **nói thẳng rằng đây không phải một điểm**."""
    if not cap:
        return (
            f"BAT DONG KHOA GHEP: 0 cap tren {so_run} run.\n"
            "Day la mot chan doan, khong phai mot diem. Khong co gi phai doc tay."
        )
    gop = gop_theo_dong(cap)
    dong_ra = [
        f"BAT DONG KHOA GHEP: {len(cap)} cap (run, dong) tren {so_run} run.",
        "Day la mot CHAN DOAN de mo finding ra doc, KHONG phai mot diem va KHONG",
        "duoc gop vao bat ky ty le nao. Dap an khong doi mot byte.",
        "",
    ]
    for dong, n in sorted(gop.items(), key=lambda t: -t[1]):
        mau = [c for c in cap if c.dong == dong]
        chi_lop = sum(1 for c in mau if c.chi_lech_lop)
        chi_op = sum(1 for c in mau if c.chi_lech_op)
        dong_ra.append(
            f"  {dong}: {n}/{so_run} run, trong do chi lech `vuln_class` {chi_lop}, "
            f"chi lech `operation_key` {chi_op}"
        )
        dong_ra.append(f"      vi du: {mau[0].tieu_de}")
    return "\n".join(dong_ra)
