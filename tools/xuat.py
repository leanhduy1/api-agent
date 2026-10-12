"""Hai file xuất ra cho người đọc: `findings.csv` và `report.md`.

Ô làn A tuần 6. `docs/PLAN.md` mục "Bộ file xuất ra" liệt bảy file, và tới 04/10/2026 có bốn.
File này làm hai trong ba file còn thiếu, `poc/<id>.http` nằm ở `tools/finding.poc_http`.

**Luật quan trọng nhất của module này, lấy nguyên từ plan:**

> **Không để model viết executive summary.** Strix cho model viết trọn bốn mục rồi dán vào,
> docstring ghi là giữ "VERBATIM", nên nó bịa số được. Ở đây mọi con số trong `report.md` lấy
> từ `run.json` và `findings.json` qua template.

Nên `bao_cao_md` **không có** tham số nào nhận văn xuôi tổng hợp, và có một phép kiểm khoá
đúng chữ ký của nó. Thứ model viết là `Finding.description`, tức diễn giải **từng** finding,
và nó đi vào báo cáo trong một **khối code** chứ như lời của nhóm.

**Ba hàm an toàn lấy từ Strix**, đúng câu plan dặn: `atomic_write_text`, `safe_fence` và
`csv_safe`, xem `tools/report_safety.py`. Lý do chúng cần thiết ở đây chứ chỉ là cẩn thận
thừa: tiêu đề finding, `differential` và `description` đều trích nội dung từ **mục tiêu đang
bị kiểm thử**, tức đúng loại đầu vào không tin được.

Tra Strix, 04/10/2026, lệnh tra tái lập được:

    sed -n '1,40p' vendor/strix/strix/report/writer.py
    grep -n "VERBATIM" vendor/strix/strix/report/writer.py

Strix xuất bảy thứ và một trong số đó là `penetration_test_report.md` do model viết văn xuôi.
Ta lấy **ba hàm an toàn** của nó và **không lấy** cách sinh báo cáo, vì chỗ đó Strix tối ưu cho
"báo cáo đọc hay" còn đồ án cần "con số không bịa được". Đúng loại 2 mục "Phản biện Strix" của
`CLAUDE.md`: chỗ nào một con số đến từ lời khai của model thì nó không phải số đo.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from typing import Any

from tools.finding import Finding
from tools.report_safety import csv_safe, safe_fence

COT = (
    "id",
    "vuln_class",
    "operation_key",
    "parameter",
    "join_key",
    "severity",
    "verdict",
    "control_state",
    "duplicate_of",
    "title",
    # `differential_model_ke` chứ `differential`: bảng chương 5 dựng từ file này, và một cột tên
    # `differential` đứng cạnh các cột do code tính thì nó đọc như một số đo. Nó không phải.
    "differential_model_ke",
    # Nhãn căn cứ của dòng `T-01`. Nó có trong `findings.json` từ 05/10/2026 mà **không** có ở
    # đây lẫn ở `report.md`, tức hai file người đọc luận văn thực sự đọc là hai file duy nhất
    # thiếu nó. Thiếu nó thì một `phan_quyet` có cửa gác và một `phan_quyet` chỉ có một response
    # trông giống nhau trong bảng.
    "co_so_phan_quyet",
    # Ba cột do **code** đo, từ `Evidence.observed`. Đặt cạnh nhau và sau cột văn xuôi, để một
    # người đọc bảng thấy ngay đâu là lời kể và đâu là số đo.
    "status_do_duoc",
    "control_status_do_duoc",
    "request_id",
    "response_id",
    "control_request_id",
)


def bang_csv(findings: Sequence[Finding]) -> str:
    """`findings.csv`, một dòng một finding.

    `docs/PLAN.md` nói file này dùng "để dựng bảng trong luận văn". Bảng đó đối chiếu với đáp
    án, nên `join_key` phải có sẵn thành một cột chứ để người ta tự ghép lại từ ba cột khác
    rồi ghép sai một cách khác với bộ chấm.

    Mọi ô đi qua `csv_safe`. Tiêu đề và `differential` trích nội dung từ mục tiêu, và một ô
    bắt đầu bằng `=` là một công thức khi mở bằng Excel.
    """
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(COT)
    for f in findings:
        w.writerow(
            [
                csv_safe(x)
                for x in (
                    f.id,
                    f.vuln_class,
                    f.operation_key,
                    f.parameter or "",
                    "|".join("" if x is None else str(x) for x in f.join_key),
                    f.severity,
                    f.verdict,
                    f.control_state,
                    f.duplicate_of or "",
                    f.title,
                    f.evidence.differential,
                    f.co_so_phan_quyet,
                    "" if f.evidence.observed is None else f.evidence.observed.status,
                    ""
                    if f.evidence.observed is None or f.evidence.observed.control_status is None
                    else f.evidence.observed.control_status,
                    f.evidence.request_id,
                    f.evidence.response_id,
                    f.evidence.control_request_id
                    if f.evidence.control_request_id is not None
                    else "",
                )
            ]
        )
    return buf.getvalue()


def _nhan_chi_phi(meta: dict[str, Any], usage: dict[str, Any]) -> str:
    """Con số chi phí kèm **nhãn nói nó là gì**, dòng `M-08`.

    Hai thứ phải đi cùng con số, và thiếu cái nào thì nó bị đọc sai:

    1. **Đường tính tiền.** `meta.tinh_tien` là `subscription` hoặc `api_key`, và nghĩa của
       `cost_usd` đổi theo nó: trên gói Max nó là **ước lượng phía client**, tức một đơn vị đo mức
       tiêu hạn mức chứ tiền phải trả. `docs/PLAN.md` đã đòi ghi rõ điều đó vào luận văn, và mục
       `[VỠ]` ngày 01/10/2026 phải viết một đoạn riêng vì nó vẫn bị đọc sai một lần
    2. **`cost_reliable`.** `runs/20261005-crapi-p4` từng khai `cost_usd=0.0` kèm cờ nói con số đó
       tin được, trong khi nó gọi 356 lần tool

    Làm tròn 2 chữ số: bản trước in `26.746657250000002`, và 13 chữ số thập phân của một con số
    **ước lượng** là một lời khai về độ chính xác mà nó không có.
    """
    so = usage.get("cost_usd", 0) or 0
    tin = usage.get("cost_reliable")
    duong = str(meta.get("tinh_tien") or "khong_ro")
    nghia = (
        "giá **quy đổi** theo đơn giá API, không phải tiền đã tiêu"
        if duong == "subscription"
        else "tiền thật trên tín dụng API"
    )
    canh = "" if tin is not False else " **KHONG TIN DUOC**, chưa đi qua một ResultMessage nào"
    return f"{so:.2f} usd, tính tiền `{duong}` nên đây là {nghia}{canh}"


def _khac_biet_do_duoc(f: Finding) -> str:
    """Khác biệt **do code đo**, lấy từ `Evidence.observed`.

    `observed` là `Observed | None`, và `None` nghĩa là **không đo được**, không phải "không có
    khác biệt". Nên in ra chữ đó thay vì để ô trống: một ô trống trong bảng chương 5 đọc như
    "bằng nhau", mà nó không phải. Cùng lý lẽ với `Usage.han_muc` dùng `{}` cho "không đo được"
    và với `do_lech_chuan=None` khi n=1.
    """
    if f.evidence.observed is None:
        return "**không đo được**, kho bằng chứng không có cả hai response"
    return f.evidence.observed.summary()


def bao_cao_md(
    meta: dict[str, Any],
    usage: dict[str, Any],
    findings: Sequence[Finding],
    do_phu: dict[str, Any] | None,
) -> str:
    """`report.md`, bản cho người đọc.

    **Chữ ký của hàm này là một phần của hợp đồng**, và `tests/test_xuat.py` khoá nó. Bốn
    tham số, không có tham số nào nhận một đoạn văn xuôi tổng hợp do model viết. Thêm một
    tham số như vậy là mở lại đúng cửa mà plan đóng.
    """
    so_trung = sum(1 for f in findings if f.duplicate_of)
    that = [f for f in findings if not f.duplicate_of]

    d: list[str] = [
        f"# Báo cáo run `{meta.get('run_id', '?')}`",
        "",
        "Mọi con số dưới đây **do code điền** từ `run.json` và `findings.json`. Phần duy nhất",
        "do model viết là diễn giải từng finding, và nó nằm trong khối code có nhãn.",
        "",
        "## Cấu hình",
        "",
        "| Trường | Giá trị |",
        "|---|---|",
        f"| app | {meta.get('app', '?')} |",
        f"| cấu hình prompt | {meta.get('config_name', '?')} |",
        f"| model | {meta.get('model', '?')} |",
        f"| backend | {meta.get('backend', '?')} |",
        f"| hash prompt | `{str(meta.get('prompt_sha256', '?'))[:16]}` |",
        f"| hash câu giao việc | `{str(meta.get('task_sha256', '?'))[:16]}` |",
        "",
        "## Số đo",
        "",
        "| Chỉ số | Giá trị |",
        "|---|---|",
        f"| số lượt | {usage.get('turns', 0)} |",
        f"| số request | {usage.get('requests', 0)} |",
        f"| số tool call | {usage.get('tool_calls', 0)} |",
        f"| số lần model từ chối | {usage.get('refusals', 0)} |",
        # Nhãn chứ một con số trần trụi, dòng `M-08`. Bản trước in
        # "chi phí usd 26.746657250000002" cạnh `tinh_tien="subscription"`, nên một con số **quy
        # đổi theo giá API** bị đọc thành tiền đã tiêu. Trên gói Max nó là ước lượng phía client,
        # tức một đơn vị đo mức tiêu hạn mức. Cộng `cost_reliable`, vì `runs/20261005-crapi-p4`
        # từng khai 0,0 kèm cờ nói con số đó tin được.
        f"| chi phí | {_nhan_chi_phi(meta, usage)} |",
        f"| finding nộp | {len(findings)} |",
        f"| finding sau khử trùng lặp | {len(that)} |",
        f"| finding đánh dấu trùng | {so_trung} |",
        "",
    ]

    if do_phu is not None:
        nguon = do_phu.get("nguon", {})
        d += [
            "## Độ phủ",
            "",
            f"- độ phủ thao tác: {do_phu.get('do_phu_thao_tac', 0) * 100:.1f} phần trăm",
            f"- độ phủ tham số: {do_phu.get('do_phu_tham_so', 0) * 100:.1f} phần trăm",
            f"- request ngoài đặc tả: {do_phu.get('ngoai_dac_ta', 0)}",
            "",
            # Nhãn nguồn in ra **trong báo cáo**, không chỉ trong JSON. Một bảng bị cắt khỏi
            # ngữ cảnh thì cột lời khai trông y hệt cột số đo, xem `eval/do_phu.py`.
            "Nguồn từng cột: " + ", ".join(f"`{k}` = {v}" for k, v in sorted(nguon.items())) + ".",
            "",
        ]

    d += ["## Finding", ""]
    if not findings:
        d += [
            "Không có finding nào. Với một run trên **bản đã vá** thì đó là kết quả mong đợi,",
            "với một run trên bản có lỗ hổng thì đó là một chuyện phải giải thích.",
            "",
        ]
    for f in findings:
        nhan = f" (đánh dấu **trùng** với `{f.duplicate_of}`)" if f.duplicate_of else ""
        rao = safe_fence(f.description)
        d += [
            f"### `{f.id}` {f.vuln_class} trên `{f.operation_key}`{nhan}",
            "",
            "| Trường | Giá trị |",
            "|---|---|",
            f"| tham số | {f.parameter or 'không nêu'} |",
            f"| mức nghiêm trọng | {f.severity} |",
            f"| phán quyết | {f.verdict} |",
            f"| đối chứng | {f.control_state} |",
            f"| request chứng minh | `{f.evidence.request_id}` |",
            f"| request đối chứng | `{f.evidence.control_request_id}` |",
            # Hai dòng dưới đây là chỗ **nhãn xuất xứ** của báo cáo, và bản trước dán sai, xem
            # `tests/test_nhan_xuat_xu_bao_cao.py`. `Observed` là thứ code đo từ kho bằng chứng,
            # `differential` là văn xuôi model gõ. Trước 06/10/2026 chỉ có dòng thứ hai và nó
            # mang nhãn của dòng thứ nhất, 243 lần trên 17 báo cáo.
            f"| khác biệt do **code đo** | {_khac_biet_do_duoc(f)} |",
            f"| căn cứ phán quyết | `{f.co_so_phan_quyet}` |",
            "",
            f"Khác biệt do **model kể**: {f.evidence.differential}",
            "",
            "Diễn giải **do model viết**:",
            "",
            rao,
            f.description,
            rao,
            "",
        ]
    return "\n".join(d) + "\n"
