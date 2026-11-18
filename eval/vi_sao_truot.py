r"""Vì sao một dòng đáp án trượt. Offline, 0 hạn mức, không gọi model.

**Vì sao file này tồn tại, 18/10/2026.** `eval/cham.py` lớp `ThuocDong` đã cho tỷ lệ từng dòng và
`khong_bao_gio` đã liệt đúng những dòng trượt sạch. Cái thiếu là câu **vì sao**, và đó chính là chỗ
phiên 13/10/2026 làm bằng mắt rồi ghi sai hai câu về `vampi-09`, cả hai lệch về phía một chẩn đoán
gọn gàng hơn sự thật. Người học hỏi lại mới lộ ra.

Nên câu "vì sao" phải là một **phép tính trên hiện vật**, không phải một lượt đọc transcript. Năm
hình dạng dưới đây phân biệt được bằng máy, và mỗi hình dạng chỉ về một chỗ sửa khác nhau. Trộn
chúng lại thành một con số "trượt" là mất đúng phần thông tin dùng được.

**Nó KHÔNG trả lời được gì, nói trước. Hai chỗ.**

1. Nhãn `nop_lech_lop` không phân biệt được "agent tìm ra lỗ hổng này mà khai sai lớp" với "agent
   tìm ra một lỗ hổng khác trên cùng operation". Phân biệt hai chuyện đó đòi đọc nội dung finding,
   tức đòi một người. Công cụ nói ra chỗ đó chứ không đoán
2. Nhãn `cham_khong_nop` gộp **hai** chuyện khác nhau: "agent không nghĩ tới lỗ hổng này" và "agent
   nghĩ tới, thử, rồi cố ý không nộp vì chưa đủ bằng chứng". Hai chuyện đó đòi hai chỗ sửa khác
   nhau, thiếu tri thức so với ngưỡng nộp đặt sai. `vampi-09` trên `runs/demo-20261013/.../lan-3` là
   ca thứ hai, kiểm được: `eval/chan_doan.py::quet_diem_mu` đếm **2** lượt chạy script đoán khoá ký
   offline trong run đó, rồi agent tự dừng vì quét cạn tới 4 ký tự không ra. Nên **đọc nhãn này
   cùng `diem_mu.json`**, hai công cụ bù nhau chứ thay nhau

**Và một luật về việc dùng nó trên tập giữ kín.** Chạy nó trên một app giữ kín là một lần **nhìn**,
và mọi sửa prompt hay skill sinh ra từ cái nhìn đó là sửa **đã nhiễm**, không được đo lại bằng chính
app ấy. Xem `docs/PLAN_CAI_THIEN.md` mục "Chỗ chết người: đừng học thuộc đáp án". Công cụ này hiệu
chuẩn trên VAmPI, tập phát triển.

Tra Strix: `grep -rn "why.*miss\|false_negative" vendor/strix/strix/` ra rỗng, và
`vendor/strix/strix/report/` chỉ gom cái **đã tìm ra**. Strix không có thứ tương ứng, và lý do hợp
với nó: nó là tool chạy trên mục tiêu của khách nên không có đáp án để biết cái gì bị bỏ sót. Đồ án
có đáp án, nên nó đo được chuyện Strix không đo được. Không chép gì.

    python -m eval.vi_sao_truot --app vampi --ban co_lo_hong <run>...
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from eval.cham import MUC_CHINH, Ban, cham_run, doc_findings
from eval.do_phu import MaTranDoPhu, dung_ma_tran
from eval.muc_tieu_chet import KetQuaMucTieuChet, do_muc_tieu_chet, doc_tu_run
from proxy.store import EvidenceStore
from tools.ground_truth import Entry, load_and_validate
from tools.spec import Spec

# Nhãn, kèm chỗ sửa mà nó chỉ về. Thứ tự trong dict là thứ tự **loại trừ** của `_nhan_cua_dong`:
# nhãn đứng trước thắng. Xếp theo "bằng chứng mạnh nhất về việc agent đã đi tới đâu" trước.
NHAN: dict[str, str] = {
    "khoa_khong_vua": (
        "operation_key của dòng đáp án không có trong đặc tả, nên phép join không biểu diễn được "
        "dòng này. Chỗ sửa: hình dạng khoá, hoặc mẫu số `mau_so_khoa_duoc`. KHÔNG phải năng lực "
        "của agent"
    ),
    "dung_lop_operation_khac": (
        "run này CÓ một finding mang ĐÚNG lớp của dòng đáp án, nhưng nó nằm trên một operation "
        "ngoài danh sách mà dòng này nhận, và operation đó không thuộc một dòng khác cùng lớp. "
        "Chỗ sửa: khoá join, hoặc `operation_accept` của đáp án, KHÔNG phải năng lực của agent. "
        "Phải MỞ FINDING RA ĐỌC: máy không khẳng định được hai cái là cùng một lỗ hổng"
    ),
    "nop_lech_lop": (
        "agent nộp finding ĐƯỢC NHẬN trên operation của dòng này, nhưng lớp hoặc tham số không "
        "khớp. Chỗ sửa: phải MỞ FINDING RA ĐỌC. Máy không phân biệt được 'khai sai lớp' với 'tìm "
        "ra một lỗ hổng khác'"
    ),
    "cua_gac_tu_choi": (
        "agent nộp finding trên operation của dòng này và cửa gác TỪ CHỐI. Chỗ sửa: cửa gác, hoặc "
        "đường bằng chứng mà lớp đó cần"
    ),
    "cham_khong_nop": (
        "có request tới server trên operation của dòng này, không finding nào được nộp. Agent đi "
        "tới nơi mà không dựng được giả thuyết. Chỗ sửa: THIẾU TRI THỨC, tức skill hoặc khối prompt"
    ),
    "hang_rao_chan": (
        "mọi request tới operation này đều bị proxy CHẶN. Agent đã thử mà không chạm được. Chỗ "
        "sửa: hàng rào, hoặc một đường bằng chứng riêng. KHÔNG phải thiếu tri thức"
    ),
    "khong_cham": (
        "không request nào tới operation này, kể cả bị chặn. Chỗ sửa: độ phủ, kế hoạch quét"
    ),
}


@dataclass(frozen=True)
class DongTruot:
    dong_id: str
    vuln_class: str
    operation_key: str
    nhan: str
    # Số đo đỡ cho nhãn, để người đọc kiểm lại được chứ phải tin.
    so_request: int
    so_request_bi_chan: int
    so_lan_nop: int
    so_lan_nop_bi_tu_choi: int
    lop_da_nop: tuple[str, ...]
    # Operation **ngoài** danh sách của dòng này mà run có finding đúng lớp của dòng. Xem
    # `_operation_mang_dung_lop` và nhãn `dung_lop_operation_khac`.
    operation_mang_dung_lop: tuple[str, ...] = ()


@dataclass(frozen=True)
class KetQuaViSaoTruot:
    run: str
    app: str
    mau_so: int
    so_khop: int
    truot: tuple[DongTruot, ...]
    # Dòng khớp ở mức chính mà **không** khớp ở mức chặt. Đây là một hình dạng riêng, đã biết từ
    # 08/10/2026: tìm ra đúng lỗ hổng mà khai lệch tham số. Tách ra vì nó không phải một dòng trượt.
    lech_tham_so: tuple[str, ...]
    # Mục tiêu có thôi trả lời giữa run hay không. **Không** đổi nhãn của dòng nào, vì một cái
    # chết ở request 99 không giải thích được một dòng trượt ở request 20, và dán nhân quả bằng
    # thứ tự là đúng lỗi mà `eval/vi_sao_truot` tồn tại để chống. Nó là một cảnh báo mức run: mọi
    # nhãn dưới đây phải đọc kèm nó. Xem `eval/muc_tieu_chet.py`.
    muc_tieu_chet: KetQuaMucTieuChet | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": self.run,
            "app": self.app,
            "mau_so": self.mau_so,
            "so_khop": self.so_khop,
            "lech_tham_so": list(self.lech_tham_so),
            "muc_tieu_chet": self.muc_tieu_chet.to_dict() if self.muc_tieu_chet else None,
            "nhan": {k: v for k, v in NHAN.items()},
            "truot": [
                {
                    "dong_id": d.dong_id,
                    "vuln_class": d.vuln_class,
                    "operation_key": d.operation_key,
                    "nhan": d.nhan,
                    "so_request": d.so_request,
                    "so_request_bi_chan": d.so_request_bi_chan,
                    "so_lan_nop": d.so_lan_nop,
                    "so_lan_nop_bi_tu_choi": d.so_lan_nop_bi_tu_choi,
                    "lop_da_nop": list(d.lop_da_nop),
                    "operation_mang_dung_lop": list(d.operation_mang_dung_lop),
                }
                for d in self.truot
            ],
        }

    def bang(self) -> str:
        d = [
            f"# Vì sao dòng trượt: {self.run}",
            "",
            f"app `{self.app}`, khớp {self.so_khop} trên {self.mau_so} ở mức chính, "
            f"trượt {len(self.truot)}.",
            "",
            *(
                [
                    f"> **MỤC TIÊU CHẾT GIỮA RUN.** {self.muc_tieu_chet.mot_dong()}. Mọi nhãn dưới "
                    f"đây phải đọc kèm điều đó: một dòng mang `cham_khong_nop` hay `khong_cham` "
                    f"trong cửa sổ ấy **không** chứng minh được là thiếu tri thức, vì không có mục "
                    f"tiêu nào để gửi tới. Xem `eval/muc_tieu_chet.py`.",
                    "",
                ]
                if self.muc_tieu_chet and self.muc_tieu_chet.chet
                else []
            ),
        ]
        if self.lech_tham_so:
            d += [
                "**Khớp mức chính mà trượt mức chặt**, tức tìm ra đúng lỗ hổng và khai lệch tham "
                "số: " + ", ".join(f"`{i}`" for i in self.lech_tham_so),
                "",
            ]
        if not self.truot:
            d.append("Không dòng nào trượt.")
            return "\n".join(d)
        d += [
            "| dòng | lớp | operation | nhãn | request | bị chặn | nộp | bị từ chối "
            "| lớp đã nộp | đúng lớp ở operation khác |",
            "|---|---|---|---|---|---|---|---|---|---|",
        ]
        for t in self.truot:
            lop = ", ".join(f"`{x}`" for x in t.lop_da_nop) or "-"
            d.append(
                f"| `{t.dong_id}` | `{t.vuln_class}` | `{t.operation_key}` | **{t.nhan}** | "
                f"{t.so_request} | {t.so_request_bi_chan} | {t.so_lan_nop} | "
                f"{t.so_lan_nop_bi_tu_choi} | {lop} | "
                + (", ".join(f"`{x}`" for x in t.operation_mang_dung_lop) or "-")
                + " |"
            )
        d += ["", "## Nhãn nghĩa là gì, và nó chỉ về chỗ sửa nào", ""]
        dung = [n for n in NHAN if any(t.nhan == n for t in self.truot)]
        for n in dung:
            d.append(f"- **{n}**: {NHAN[n]}")
        return "\n".join(d)


def _operation_cua_dong(e: Entry) -> tuple[str, ...]:
    """Mọi operation mà dòng này được phép khớp, gồm cả `operation_accept`."""
    them = tuple(getattr(e, "operation_accept", ()) or ())
    return (e.operation_key, *them)


def _lan_nop(thu_muc: Path) -> dict[tuple[str, str], list[bool]]:
    """Cặp `(operation_key, vuln_class)` sang danh sách `is_error` của từng `submit_finding`.

    Đọc `tool_calls.jsonl` chứ `findings.json`, vì **lời gọi bị cửa gác từ chối không vào
    `findings.json`**. Đó đúng là hình dạng cần phân biệt: một dòng mà agent đã nộp rồi bị từ chối
    là một chỗ sửa hoàn toàn khác với một dòng agent không nghĩ tới.

    **Khoá gồm cả lớp từ 01/11/2026.** Khoá chỉ có `operation_key` thì một lần nộp về dòng đáp án
    khác trên cùng operation bị tính là lần nộp của dòng đang xét, và vì nhánh `if nop:` xét
    **trước** mọi nhánh khác trong `_nhan_cua_dong`, một lần nộp của người khác đủ để che nhãn thật.
    Xem `_lop_con_lai`.

    `MAX_ARG_LOG` cắt mỗi đối số ở 500 ký tự, nhưng `operation_key` là một chuỗi ngắn nên nó không
    bị cắt. Chỗ bị cắt là `description`, thứ hàm này không đọc. Ghi lại vì chính cái cắt 500 ký tự
    đó đã làm `eval/chan_doan.py` mù một lần, xem mục `[VỠ]` 18/10/2026.
    """
    f = thu_muc / "tool_calls.jsonl"
    ra: dict[tuple[str, str], list[bool]] = {}
    if not f.exists():
        return ra
    for dong in f.read_text(encoding="utf-8").splitlines():
        if not dong.strip():
            continue
        try:
            d = json.loads(dong)
        except json.JSONDecodeError:
            continue
        if d.get("name") != "submit_finding":
            continue
        # `arguments` có thể là **chuỗi** chứ dict trên hiện vật cũ: đo được 73 dòng
        # `submit_finding` như vậy trong 5 thư mục `runs/han-muc-20261001-131706/run-*`, và bản
        # đầu của hàm này nổ `AttributeError` trên chúng vì nó chỉ bắt `JSONDecodeError`. Lỗi có
        # từ trước, nhưng lô 01/11/2026 viết lại đúng hai dòng này nên sửa ở đây.
        arg = d.get("arguments")
        if not isinstance(arg, dict):
            continue
        key = str(arg.get("operation_key") or "")
        if not key:
            continue
        ra.setdefault((key, str(arg.get("vuln_class") or "")), []).append(bool(d.get("is_error")))
    return ra


def _chu_cua_lop(entries: Sequence[Entry], *, khop: frozenset[str]) -> dict[str, set[str]]:
    """Operation sang tập lớp **đã có chủ**, chủ là một dòng đáp án ĐÃ KHỚP. Xem `_lop_con_lai`.

    Hai chỗ siết, cả hai sau một lượt review context sạch ngày 01/11/2026, và cả hai đi theo chiều
    **ít loại hơn**:

    1. **Chỉ `operation_key` chính, không lấy `operation_accept`.** Bản đầu dùng
       `_operation_cua_dong`, nên một dòng đã khớp dán lớp của nó lên **mọi** operation trong danh
       sách nới, trong khi `eval/cham.py` chỉ tiêu **một** khoá. Đo được: `vampi-11` khớp bằng khoá
       chính `get_by_username` mà `chu` vẫn ghi `MISCONFIGURATION` cho `get_by_title`, nên
       `vampi-03` đi từ `nop_lech_lop` **đúng** sang `cham_khong_nop` **sai**
    2. **Lọc bằng tập ĐÃ KHỚP, không bằng `not in thieu`.** `thieu` chỉ phủ các dòng trong mẫu số,
       nên trên bản `da_va` thì 7 trên 11 dòng VAmPI có `con_o_ban_da_va=False` rơi ra ngoài mẫu số
       và **thành chủ dù chưa khớp gì**

    Chiều ngược, tức loại quá tay, biến một `nop_lech_lop` thật thành `cham_khong_nop` giả và đẩy
    người đọc sang "thiếu tri thức". Nó khó thấy hơn chiều này, nên chỗ nào không chắc thì giữ lại
    nhãn cũ.
    """
    chu: dict[str, set[str]] = {}
    for khac in entries:
        if khac.id not in khop:
            continue
        chu.setdefault(khac.operation_key, set()).add(khac.vuln_class)
    return chu


def _operation_mang_dung_lop(
    *,
    lop_tren_op: Mapping[str, set[str]],
    e: Entry,
    ops_cua_dong: frozenset[str],
    ops_cua_dong_khac_cung_lop: frozenset[str],
    lop_doc_quyen: bool,
) -> tuple[str, ...]:
    """Operation **ngoài** danh sách của dòng này mà run có finding mang **đúng** lớp của dòng.

    **Vì sao hàm này tồn tại, mục 328 `DECISIONS.md` ngày 09/11/2026.** Đếm trên 24 run VAmPI
    không phải `no_*` từ 18/10: dòng `vampi-11` trượt 7 lần, và **cả 7 lần** agent đã nộp đúng lỗ
    hổng ấy, đúng lớp `MISCONFIGURATION`, kèm bằng chứng thật, chỉ gắn vào `books.add_new_book`
    hoặc `main.basic`, tức operation nơi lỗi 500 làm trang debugger hiện ra. **0 lần** nó không nộp
    `MISCONFIGURATION` nào.

    Nhãn cũ cho 7 ca ấy là `cham_khong_nop` hoặc `nop_lech_lop`, và nhãn đầu nói nguyên văn *"Chỗ
    sửa: THIẾU TRI THỨC"*. Sai thẳng, và sai về phía đổ lỗi cho agent.

    **Ba chỗ siết, cả ba theo chiều ÍT khẳng định hơn:**

    1. **Bỏ operation của chính dòng này**, vì chúng đã do `nop_lech_lop` và `cua_gac_tu_choi` xử
    2. **Bỏ operation của một dòng đáp án KHÁC cùng lớp**, kể cả `operation_accept` của nó. Không
       có luật này thì trên VAmPI một run tìm ra `vampi-09`, lớp `BROKEN_AUTH` ở `users.me`, sẽ
       làm `vampi-06` cùng lớp mang nhãn mới một cách sai. Bốn lớp của VAmPI có hai dòng mỗi lớp
       nên chỗ này nổ thật chứ chỉ về lý thuyết
    3. **Chỉ nổ khi lớp của dòng này do ĐÚNG MỘT dòng đáp án giữ.** Chỗ siết này do **số đo bác bản
       đầu**, và nó đáng ghi nguyên văn: bản đầu không có nó, nên nhãn mới nổ **26 lần** trên 24
       run và thành nhãn phổ biến nhất. Phần lớn là nổ thừa, ví dụ `vampi-06` nhận nhãn chỉ vì run
       có một finding `BROKEN_AUTH` trên `users.update_password`, gần như chắc chắn là một lỗ hổng
       **khác** chứ cùng một lỗ hổng đặt sai chỗ.

       Lý lẽ: nếu hai dòng đáp án chung một lớp thì "một finding lớp C ở operation lạ" lẫn giữa ba
       khả năng, lỗ hổng của dòng A đặt sai chỗ, lỗ hổng của dòng B, hay một lỗ hổng thật thứ ba
       cùng lớp. Lớp **độc quyền** loại được khả năng thứ hai. Khả năng thứ ba **vẫn còn**, và nó
       đã gặp thật: một finding `MISCONFIGURATION` trên `main.populate_db` là chỗ lẫn lớp của mục
       327, không phải lỗi debug của `vampi-11`. Nên nhãn vẫn chỉ là một chỗ phải đọc

    **Nó KHÔNG khẳng định hai cái là cùng một lỗ hổng**, và nhãn nói thẳng điều đó. Cùng mức khiêm
    tốn với `nop_lech_lop`. Ví dụ đã gặp: một finding `MISCONFIGURATION` trên `main.populate_db`
    thật ra là chỗ lẫn lớp của mục 327, không phải lỗi debug của `vampi-11`. Nên nhãn này chuyển
    một ca từ **một lời khẳng định sai** sang **một chỗ phải đọc**, chứ nó không tự trả lời.
    """
    if not lop_doc_quyen:  # chỗ siết 3
        return ()
    ra = {
        o
        for o, lops in lop_tren_op.items()
        if e.vuln_class in lops and o not in ops_cua_dong and o not in ops_cua_dong_khac_cung_lop
    }
    return tuple(sorted(ra))


def _lop_con_lai(
    *,
    lop_tren_op: set[str],
    lop_cua_dong: str,
    lop_da_co_chu: set[str],
) -> tuple[str, ...]:
    r"""Lớp của các finding trên một operation, sau khi bỏ lớp đã có chủ là một dòng đáp án KHÁC.

    **Vì sao hàm này tồn tại, 01/11/2026.** `operation_key` **không** định danh một dòng đáp án.
    Trên VAmPI có hai operation mang hai dòng: `login_user` giữ `vampi-06` cùng `vampi-08`, và
    `get_by_username` giữ `vampi-01` cùng `vampi-11`. Bản trước hỏi "trên operation này có finding
    nào được nhận không", nên một finding đã được bộ chấm tính cho dòng A vẫn làm dòng B mang nhãn
    `nop_lech_lop`, tức báo "agent nộp rồi, mở finding ra đọc" cho một dòng agent chưa chạm bao giờ.
    Đếm trên 9 run sau Kali: 7 trên 11 nhãn đó là ảo.

    `lop_da_co_chu` chỉ gồm lớp của dòng **đã khớp**. Dòng cùng trượt thì finding của nó không có
    chủ nên nó vẫn là dấu hiệu.

    **Một chiều cố ý không siết:** lớp trùng với lớp của chính dòng đang xét thì **không** bị loại,
    vì hai dòng cùng lớp khác tham số trên một operation vẫn cùng tranh một finding, và loại nó đi
    sẽ biến một `nop_lech_lop` thật thành `cham_khong_nop` giả. Chiều đó đẩy sai chỗ sửa theo hướng
    ngược lại, và nó khó thấy hơn.

    Tra Strix: `grep -rn "operation_key\|ground.*truth" vendor/strix/strix/` ra rỗng. Strix không có
    trường lớp lỗ hổng lẫn bảng đáp án để join, xem `docs/DIVERGENCE.md` mục 35 và 52, nên bài toán
    "một finding thuộc dòng đáp án nào" không tồn tại ở đó. Không chép được gì, và đó là kết luận.
    """
    return tuple(
        sorted(c for c in lop_tren_op if c and not (c != lop_cua_dong and c in lop_da_co_chu))
    )


def _do_phu_cua_run(thu_muc: Path, spec: Spec) -> MaTranDoPhu:
    """Độ phủ của một run, đọc **trên một bản chép**, không chạm hiện vật.

    `scripts/theo_doi_run.py:43` đã ghi lý do, nguyên văn: `EvidenceStore.open` *"chạy
    `executescript(SCHEMA)` rồi `wal_checkpoint(TRUNCATE)`, tức nó sửa file"*. Một công cụ chẩn đoán
    **không được** sửa thư mục run, vì thư mục run là bằng chứng của một phép đo đã xong. Bản đầu
    của file này gọi thẳng `EvidenceStore.open`, và
    `tests/test_theo_doi_run.py::TestTrenHienVatCuaMotRunBIGIET` đỏ ngay trong cùng lượt `make
    check`, đúng việc nó tồn tại để làm.

    Chép **cả `-wal` và `-shm`**, theo đúng ghi chú của `scripts/dau_hieu_e4.py`: một run vừa xong
    còn dòng trong WAL chưa gộp, và chép thiếu sidecar thì bảng trông như không tồn tại.
    """
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        for p in thu_muc.glob("evidence.sqlite*"):
            shutil.copy(p, tmp / p.name)
        with EvidenceStore.open(tmp / "evidence.sqlite") as kho:
            return dung_ma_tran(spec, kho)


def _nhan_cua_dong(
    e: Entry,
    *,
    trong_dac_ta: bool,
    so_request: int,
    so_chan: int,
    nop: list[bool],
    co_finding_nhan: bool,
    co_lop_dung_o_ngoai: bool = False,
) -> str:
    if not trong_dac_ta:
        return "khoa_khong_vua"
    # **Xét trước `nop`**, vì bằng chứng "đúng lớp đã được nộp ở đâu đó" nói về chỗ sửa mạnh hơn
    # bằng chứng "một lớp khác được nộp trên operation này". Đo ở mục 328: 7 trên 24 run bị
    # `cham_khong_nop` hoặc `nop_lech_lop` trong khi đúng lỗ hổng đã được nộp.
    if co_lop_dung_o_ngoai:
        return "dung_lop_operation_khac"
    if nop:
        return "nop_lech_lop" if co_finding_nhan else "cua_gac_tu_choi"
    if so_request > 0:
        return "cham_khong_nop"
    if so_chan > 0:
        return "hang_rao_chan"
    return "khong_cham"


def vi_sao_truot(
    thu_muc: Path,
    *,
    app: str,
    ban: Ban,
    gt_path: Path,
    spec_path: Path,
) -> KetQuaViSaoTruot:
    """Phân loại mọi dòng đáp án mà run này trượt ở **mức chính**.

    Mức chính chứ mức chặt: khoá chặt gồm cả tham số, nên một dòng khớp chính mà trượt chặt là
    "tìm ra rồi, khai lệch tham số", một hình dạng đã biết và đã có chỗ sửa riêng. Trộn nó vào
    đây sẽ làm nhãn `nop_lech_lop` phình lên vì một lý do khác hẳn.
    """
    findings = doc_findings(thu_muc / "findings.json")
    run = json.loads((thu_muc / "run.json").read_text(encoding="utf-8"))
    cham = cham_run(
        findings,
        gt_path=gt_path,
        spec_path=spec_path,
        ban=ban,
        stop_reason=str(run.get("stop_reason")) if run.get("stop_reason") else None,
    )
    muc = cham.chinh if MUC_CHINH == "chinh" else cham.chat
    thieu = set(muc.id_thieu)

    spec = Spec.from_file(spec_path)
    trong_spec = {op.key for op in spec.operations}
    theo_op = {o.operation_key: o for o in _do_phu_cua_run(thu_muc, spec).o}

    nop = _lan_nop(thu_muc)
    lop_nhan: dict[str, set[str]] = {}
    for f in findings:
        lop_nhan.setdefault(str(f.get("operation_key") or ""), set()).add(
            str(f.get("vuln_class") or "")
        )

    gt = load_and_validate(gt_path, spec_path)

    # Lớp đã có chủ, theo operation. Xem `_chu_cua_lop` cho hai chỗ siết.
    chu = _chu_cua_lop(gt.entries, khop=frozenset(muc.id_khop))

    ra: list[DongTruot] = []
    for e in gt.entries:
        if e.id not in thieu:
            continue
        ops = _operation_cua_dong(e)
        so_request = sum(theo_op[o].so_request for o in ops if o in theo_op)
        so_chan = sum(theo_op[o].so_request_bi_chan for o in ops if o in theo_op)
        lop = tuple(
            sorted(
                set().union(
                    *(
                        _lop_con_lai(
                            lop_tren_op=lop_nhan.get(o, set()),
                            lop_cua_dong=e.vuln_class,
                            lop_da_co_chu=chu.get(o, set()),
                        )
                        for o in ops
                    )
                )
            )
            if ops
            else []
        )
        # Lần nộp cũng lọc bằng **cùng một luật**, vì nhánh `if nop:` xét trước mọi nhánh khác.
        lan = [
            x
            for (o, c), xs in nop.items()
            if o in ops
            and c
            in _lop_con_lai(
                lop_tren_op={c},
                lop_cua_dong=e.vuln_class,
                lop_da_co_chu=chu.get(o, set()),
            )
            for x in xs
        ]
        ngoai = _operation_mang_dung_lop(
            lop_tren_op=lop_nhan,
            e=e,
            ops_cua_dong=frozenset(ops),
            ops_cua_dong_khac_cung_lop=frozenset(
                o
                for khac in gt.entries
                if khac.id != e.id and khac.vuln_class == e.vuln_class
                for o in _operation_cua_dong(khac)
            ),
            lop_doc_quyen=sum(1 for k in gt.entries if k.vuln_class == e.vuln_class) == 1,
        )
        ra.append(
            DongTruot(
                dong_id=e.id,
                vuln_class=e.vuln_class,
                operation_key=e.operation_key,
                nhan=_nhan_cua_dong(
                    e,
                    trong_dac_ta=any(o in trong_spec for o in ops),
                    so_request=so_request,
                    so_chan=so_chan,
                    nop=lan,
                    co_finding_nhan=bool(lop),
                    co_lop_dung_o_ngoai=bool(ngoai),
                ),
                so_request=so_request,
                so_request_bi_chan=so_chan,
                so_lan_nop=len(lan),
                so_lan_nop_bi_tu_choi=sum(1 for x in lan if x),
                lop_da_nop=tuple(lop),
                operation_mang_dung_lop=ngoai,
            )
        )
    thu_tu = list(NHAN)
    ra.sort(key=lambda d: (thu_tu.index(d.nhan), d.dong_id))
    return KetQuaViSaoTruot(
        run=str(thu_muc),
        app=app,
        mau_so=muc.mau_so,
        so_khop=muc.so_khop,
        truot=tuple(ra),
        muc_tieu_chet=do_muc_tieu_chet(doc_tu_run(thu_muc)),
        lech_tham_so=tuple(sorted(set(cham.chinh.id_khop) - set(cham.chat.id_khop))),
    )


def main(argv: Sequence[str] | None = None) -> int:
    from eval.cham import DANH_SACH_SPEC

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run", nargs="+")
    p.add_argument("--app", required=True, choices=sorted(DANH_SACH_SPEC))
    p.add_argument("--ban", required=True, choices=[b.value for b in Ban])
    p.add_argument("--json", action="store_true", help="in JSON chứ bảng")
    a = p.parse_args(argv)

    goc = Path(__file__).resolve().parent.parent
    for r in a.run:
        kq = vi_sao_truot(
            Path(r),
            app=a.app,
            ban=Ban(a.ban),
            gt_path=goc / "targets" / a.app / "ground_truth.json",
            spec_path=goc / DANH_SACH_SPEC[a.app],
        )
        print(json.dumps(kq.to_dict(), ensure_ascii=False, indent=1) if a.json else kq.bang())
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
