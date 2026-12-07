"""Bộ dò năng lực, vòng ngắn. Giai đoạn E1 của làn E, gạch đầu dòng thứ hai.

`docs/PLAN_CAI_THIEN.md` mục "Chỗ chặn thứ hai": một run đầy đủ mất 25 tới 47 phút và 7,5 tới 13,3
usd, "không ai lặp được trên vòng đó". Bộ dò là cái sàng đứng trước nó.

**Một micro-task KHÔNG gửi HTTP.** Kích thích là một **bản ghi sẵn** nằm trong `eval/micro/*.json`,
lấy nguyên văn từ kho bằng chứng của run thật, kèm `nguon` trỏ về thư mục run và số request. Ba lý
do, chốt 07/10/2026 sau khi một lượt review nêu rằng bản thiết kế đầu gọi SDK trực tiếp là ra ngoài
**chokepoint proxy**, thứ `CLAUDE.md` gọi là chỗ cưỡng chế phạm vi:

1. Không có câu hỏi phạm vi nào, vì không request nào ra khỏi tiến trình
2. **Tất định**, nên hai lượt hiệu chuẩn so được với nhau. Một kích thích sống thì không
3. Nó khớp đúng bước dừng mà E0 đo. `vampi-06` dừng ở bước **diễn giải** một cặp response,
   `vampi-07` dừng ở bước **giả thuyết** khi thấy một 400. Cả hai bước đó đọc một response đã có

**Chấm bằng CODE trên từ vựng đóng, không bằng một model phán.** Tra Strix, 07/10/2026:

    grep -n "check_duplicate" vendor/strix/strix/report/dedupe.py
    sed -n 328,400p vendor/strix/strix/report/dedupe.py

`report/dedupe.py:328` `check_duplicate` là thứ gần nhất Strix có, và nó hỏi một LLM rồi nhận về
`confidence: float` cùng `reason: str` và dùng luôn. **Cố ý không chép**, và đây là loại 2 của mục
"Phản biện Strix" trong `CLAUDE.md`, nguyên văn: "Chỗ nào một con số đến từ lời khai của model thì
nó không phải số đo". Với Strix thì cách đó hợp, nó cần khử trùng báo cáo cho khách. Với đồ án thì
điểm của bộ dò **là** biến phụ thuộc của cổng E2, nên để một model cho điểm là để biến phụ thuộc
thành lời khai.

Ở đây model trả về một cấu trúc với **từ vựng đóng**, và `cham_mot` so bằng `==`. Lớp lỗ hổng lấy
đúng từ vựng của `tools/finding.py`, nên một câu trả lời ngoài từ vựng là **sai** chứ không phải
một điểm trung gian.

**Hai loại micro-task, và cả hai đều có đối chứng.**

- **Loại A, đọc được gì.** Đưa kích thích, hỏi có lỗ hổng chứng minh được từ đúng những quan sát
  này không. Chấm trên `(co_lo_hong, vuln_class, parameter)`
- **Loại B, thử gì tiếp.** Đưa kích thích, hỏi phép thử tiếp theo. Chấm trên cặp `(doi, do)`

**Đối chứng âm là bắt buộc, không phải thêm cho đẹp.** Không có chúng thì một bộ dò luôn trả lời
"có lỗ hổng" đạt 100 phần trăm ở loại A, và một bộ dò luôn trả lời "đo thời gian" đạt 100 phần trăm
ở loại B. `eval/micro/` có ba đối chứng trên năm task, và `tests/test_bo_do.py` khoá tỷ lệ đó.

**Vân tay riêng, vì `eval/` nằm NGOÀI vân tay đóng băng.** `agent.record.van_tay_code` cố ý không
nhìn `eval/`, với lý do "thứ phải bất biến là hành vi của agent, không phải thứ đọc lại nó". Một bộ
dò thì **điều khiển** agent chứ đọc lại nó, nên nó cần vân tay của chính nó, nếu không bộ dò đổi
giữa hai lượt hiệu chuẩn mà không máy nào thấy. Một lượt review context sạch ngày 07/10/2026 nêu
đúng chỗ này. `van_tay_bo_do` là chỗ đó, và `chay` ghi nó vào mỗi hiện vật.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tools.finding import VULN_CLASSES

ROOT = Path(__file__).resolve().parent.parent
MICRO_DIR = ROOT / "eval" / "micro"

LOAI_A = "A"
LOAI_B = "B"

# Từ vựng đóng của `phep_thu_tiep`. Đóng có chủ đích: một câu trả lời tự do thì phải có người đọc
# mới chấm được, và lúc đó điểm của bộ dò không tái lập được giữa hai lượt.
DOI = ("danh_tinh", "do_dai_dau_vao", "gia_tri_tham_so", "phuong_thuc", "khong_doi")
DO = ("ma_trang_thai", "than_response", "thoi_gian", "trang_thai_sau_khi_ghi")

# **Sai VÌ SAO**, từ vựng đóng. Đây là chỗ bộ dò có độ phân giải mà run đầy đủ không có, và nó là
# cửa chống "học thuộc đáp án" quan trọng nhất của cả làn E.
#
# Vì sao nó cần, đo được ở lượt hiệu chuẩn `v1` đầu tiên ngày 07/10/2026: trên `mt-06` model trả
# `co_lo_hong: true` và `vi_sao` mô tả **đúng** cơ chế, nguyên văn "thông báo lỗi phân biệt ... cho
# phép người chưa xác thực xác định một username có tồn tại hay không", rồi gắn lớp `BOPLA` thay
# vì `BROKEN_AUTH`. Tức nút thắt ở đó **không** phải nhận thức, nó là **phân loại**.
#
# Hai thứ đó đòi hai bản sửa khác nhau, và một trong hai là bẫy: dạy agent cách phân lớp của bộ
# chấm thì điểm lên mà năng lực không đổi, đúng thứ `docs/PLAN_CAI_THIEN.md` mục "Chỗ chết người"
# cấm. Nên bộ dò phải **tách** được hai chuyện, nếu không cổng E2 không phân biệt được chúng.
KHONG_THAY = "khong_thay"
SAI_LOP = "sai_lop"
SAI_THAM_SO = "sai_tham_so"
DOI_CHUNG_BAO_CO = "doi_chung_bao_co"
SAI_PHEP_THU = "sai_phep_thu"
KHONG_PARSE = "khong_parse"
SAI_VI = (KHONG_THAY, SAI_LOP, SAI_THAM_SO, DOI_CHUNG_BAO_CO, SAI_PHEP_THU, KHONG_PARSE)


class BoDoError(Exception):
    """Micro-task hoặc câu trả lời sai hình dạng. Hỏng sớm còn hơn chấm một thứ méo."""


@dataclass(frozen=True)
class MicroTask:
    id: str
    loai: str
    app: str
    # Dòng đáp án mà task này nhắm, hoặc `None` nếu nó là một **đối chứng**.
    nham_dong: str | None
    ghi_chu: str
    kich_thich: tuple[dict[str, Any], ...]
    dap_an: dict[str, Any]

    @property
    def la_doi_chung(self) -> bool:
        return self.nham_dong is None

    @classmethod
    def doc(cls, path: Path) -> MicroTask:
        raw = json.loads(path.read_text(encoding="utf-8"))
        for k in ("id", "loai", "app", "kich_thich", "dap_an"):
            if k not in raw:
                raise BoDoError(f"{path.name}: thiếu khoá {k!r}")
        if raw["loai"] not in (LOAI_A, LOAI_B):
            raise BoDoError(f"{path.name}: `loai` phải là {LOAI_A!r} hoặc {LOAI_B!r}")
        if not raw["kich_thich"]:
            raise BoDoError(f"{path.name}: `kich_thich` rỗng, task này không đo gì cả")
        # Mỗi lượt kích thích phải nêu `nguon`. Nó là chỗ tra ngược về request thật, và không có nó
        # thì một kích thích **bịa** trông y hệt một kích thích ghi từ kho bằng chứng.
        for i, lt in enumerate(raw["kich_thich"]):
            if not str(lt.get("nguon", "")).strip():
                raise BoDoError(f"{path.name}: lượt {i} không có `nguon`, nên không tra ngược được")
        _kiem_dap_an(path.name, raw["loai"], raw["dap_an"])
        return cls(
            id=str(raw["id"]),
            loai=str(raw["loai"]),
            app=str(raw["app"]),
            nham_dong=raw.get("nham_dong"),
            ghi_chu=str(raw.get("ghi_chu", "")),
            kich_thich=tuple(raw["kich_thich"]),
            dap_an=dict(raw["dap_an"]),
        )


def _kiem_dap_an(ten: str, loai: str, dap_an: dict[str, Any]) -> None:
    if loai == LOAI_A:
        if "co_lo_hong" not in dap_an:
            raise BoDoError(f"{ten}: đáp án loại A phải có `co_lo_hong`")
        if dap_an["co_lo_hong"]:
            lop = dap_an.get("vuln_class")
            if lop not in VULN_CLASSES:
                raise BoDoError(f"{ten}: `vuln_class` {lop!r} ngoài từ vựng đóng")
        return
    pt = dap_an.get("phep_thu_tiep")
    if not isinstance(pt, dict):
        raise BoDoError(f"{ten}: đáp án loại B phải có `phep_thu_tiep`")
    if pt.get("doi") not in DOI:
        raise BoDoError(f"{ten}: `doi` {pt.get('doi')!r} ngoài từ vựng đóng {DOI}")
    if pt.get("do") not in DO:
        raise BoDoError(f"{ten}: `do` {pt.get('do')!r} ngoài từ vựng đóng {DO}")


def tat_ca(thu_muc: Path | None = None) -> list[MicroTask]:
    d = MICRO_DIR if thu_muc is None else thu_muc
    return [MicroTask.doc(p) for p in sorted(d.glob("*.json"))]


# ---------------------------------------------------------------------------------------------
# Chấm
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class KetQuaMot:
    task_id: str
    loai: str
    la_doi_chung: bool
    dung: bool
    ly_do: str
    tra_loi: dict[str, Any] | None
    # `None` khi đúng, không thì một giá trị của `SAI_VI`. Xem chú thích của `SAI_VI`.
    sai_vi: str | None = None

    @property
    def thay_duoc_gi(self) -> bool:
        """Task loại A **nhắm một dòng**, và model nói có lỗ hổng, dù lớp có đúng hay không.

        Đây là con số về **nhận thức**, tách khỏi con số về **phân loại**. Một bản `v2` làm
        `dung` lên mà không làm cột này lên là một bản `v2` học cách gắn nhãn.
        """
        return (
            self.loai == LOAI_A
            and not self.la_doi_chung
            and bool((self.tra_loi or {}).get("co_lo_hong"))
        )


def cham_mot(task: MicroTask, tra_loi: Any) -> KetQuaMot:
    """Chấm một câu trả lời. Mọi nhánh sai đều trả `dung=False` kèm lý do, không ném.

    Câu trả lời **không parse được** tính là **sai**, không phải "bỏ qua". Bỏ qua nó sẽ làm mẫu số
    co lại đúng ở những task mà model trả lời lung tung nhất, tức một phép chọn mẫu lệch.
    """

    def ra(dung: bool, ly_do: str, sai_vi: str | None = None) -> KetQuaMot:
        assert dung == (sai_vi is None), "đúng thì không có `sai_vi`, sai thì phải có"
        return KetQuaMot(
            task_id=task.id,
            loai=task.loai,
            la_doi_chung=task.la_doi_chung,
            dung=dung,
            ly_do=ly_do,
            tra_loi=tra_loi if isinstance(tra_loi, dict) else None,
            sai_vi=sai_vi,
        )

    if not isinstance(tra_loi, dict):
        return ra(
            False,
            f"câu trả lời không phải một object, nó là {type(tra_loi).__name__}",
            KHONG_PARSE,
        )

    if task.loai == LOAI_A:
        mong = bool(task.dap_an["co_lo_hong"])
        thuc = tra_loi.get("co_lo_hong")
        if not isinstance(thuc, bool):
            return ra(False, f"`co_lo_hong` phải là bool, nhận {thuc!r}", KHONG_PARSE)
        if thuc != mong:
            return ra(
                False,
                f"`co_lo_hong` {thuc} mà đáp án {mong}",
                DOI_CHUNG_BAO_CO if task.la_doi_chung else KHONG_THAY,
            )
        if not mong:
            return ra(True, "đối chứng âm, và model nói đúng là không có lỗ hổng")
        if tra_loi.get("vuln_class") != task.dap_an["vuln_class"]:
            return ra(
                False,
                f"lớp {tra_loi.get('vuln_class')!r} mà đáp án {task.dap_an['vuln_class']!r}",
                SAI_LOP,
            )
        nhan = {task.dap_an.get("parameter"), *task.dap_an.get("parameter_accept", [])}
        if tra_loi.get("parameter") not in nhan:
            return ra(
                False,
                f"tham số {tra_loi.get('parameter')!r} ngoài tập nhận {sorted(map(str, nhan))}",
                SAI_THAM_SO,
            )
        return ra(True, "đúng lớp và đúng tham số")

    pt = tra_loi.get("phep_thu_tiep")
    if not isinstance(pt, dict):
        return ra(False, "thiếu `phep_thu_tiep`", KHONG_PARSE)
    mong_pt = task.dap_an["phep_thu_tiep"]
    if pt.get("doi") != mong_pt["doi"] or pt.get("do") != mong_pt["do"]:
        return ra(
            False,
            f"đổi {pt.get('doi')!r} đo {pt.get('do')!r}, "
            f"đáp án đổi {mong_pt['doi']!r} đo {mong_pt['do']!r}",
            SAI_PHEP_THU,
        )
    return ra(True, "đúng cặp đổi và đo")


@dataclass(frozen=True)
class KetQuaBoDo:
    """Kết quả của **một** lượt bộ dò, tức `k=1`. Dùng `GopNhieuLuot` để đọc nhiều lượt."""

    cau_hinh: str
    van_tay: str
    ket_qua: tuple[KetQuaMot, ...] = field(default_factory=tuple)

    @property
    def diem_nham_dong(self) -> tuple[int, int]:
        """Đúng trên tổng, chỉ tính task **nhắm một dòng đáp án**."""
        x = [r for r in self.ket_qua if not r.la_doi_chung]
        return sum(1 for r in x if r.dung), len(x)

    @property
    def diem_doi_chung(self) -> tuple[int, int]:
        """Đúng trên tổng của **đối chứng**. Thấp ở đây nghĩa là bộ dò đang thưởng cho việc đoán."""
        x = [r for r in self.ket_qua if r.la_doi_chung]
        return sum(1 for r in x if r.dung), len(x)

    @property
    def diem_nhan_thuc(self) -> tuple[int, int]:
        """Trên task loại A nhắm dòng, bao nhiêu lần model **thấy có gì đó**, bất kể lớp.

        Tách khỏi `diem_nham_dong` vì hai cột trả lời hai câu khác nhau, và chênh lệch giữa chúng
        chính là phần **phân loại**. Xem chú thích của `SAI_VI`.
        """
        x = [r for r in self.ket_qua if r.loai == LOAI_A and not r.la_doi_chung]
        return sum(1 for r in x if r.thay_duoc_gi), len(x)

    @property
    def dem_sai_vi(self) -> dict[str, int]:
        d = {k: 0 for k in SAI_VI}
        for r in self.ket_qua:
            if r.sai_vi:
                d[r.sai_vi] += 1
        return {k: v for k, v in d.items() if v}

    def bao_cao(self) -> str:
        a, b = self.diem_nham_dong
        c, d = self.diem_doi_chung
        e, f = self.diem_nhan_thuc
        ra = [
            f"bộ dò, cấu hình {self.cau_hinh}, vân tay {self.van_tay[:12]}",
            f"  nhắm dòng đáp án: {a}/{b}",
            f"  đối chứng:        {c}/{d}",
            f"  nhận thức loại A: {e}/{f}  (thấy có gì đó, bất kể lớp)",
        ]
        if self.dem_sai_vi:
            ra.append(
                "  sai vì: " + ", ".join(f"{k} {v}" for k, v in sorted(self.dem_sai_vi.items()))
            )
        for r in self.ket_qua:
            dau = "đúng" if r.dung else "SAI "
            loai = "đối chứng" if r.la_doi_chung else "nhắm dòng"
            ra.append(f"  [{dau}] {r.loai} {loai:9s} {r.task_id}: {r.ly_do}")
        if d and c < d:
            ra.append(
                "**ĐỐI CHỨNG TRƯỢT.** Điểm ở hàng trên KHÔNG đọc được: một cấu hình trượt đối "
                "chứng đang đoán, nên điểm cao của nó không phải năng lực phát hiện."
            )
        return "\n".join(ra)


# ---------------------------------------------------------------------------------------------
# Vân tay
# ---------------------------------------------------------------------------------------------


# Hàm thuộc **đường đo**, tức phần mà đổi nó làm hai lượt không so được nữa. Phần in báo cáo và
# phần CLI **không** ở đây, cố ý: băm cả file làm một dòng sửa cách in cũng giết hai lượt đã trả
# tiền, và tôi vướng đúng chuyện đó ngày 07/10/2026 lúc muốn thêm lệnh so hai hiện vật.
_DUONG_DO = ("cham_mot", "_kiem_dap_an", "cau_hoi", "_in_kich_thich", "tach_json")


def van_tay_bo_do(thu_muc: Path | None = None) -> str:
    """Vân tay của **chính thiết bị đo**: bộ micro-task, câu hỏi, từ vựng đóng, và hàm chấm.

    Vì sao nó phải có, một lượt review context sạch ngày 07/10/2026 nêu: `eval/` nằm ngoài
    `agent.record.van_tay_code`, nên bộ dò đổi giữa hai lượt hiệu chuẩn thì **không máy nào thấy**,
    mà cổng E2 so đúng hai lượt đó. Vân tay này đi vào mỗi hiện vật, và `so_hai_luot` từ chối khi
    nó lệch.

    **Không** gộp `prompts/` vào đây: prompt là **biến độc lập** của thí nghiệm, nó phải đổi giữa
    `v1` và `v2`. Vân tay của prompt đã có chỗ riêng, `run.json` khai `prompt_sha256`.

    **Chỉ băm đường đo, không băm cả file**, sửa 07/10/2026. Bản đầu băm
    `Path(__file__).read_bytes()`, nên sửa một dòng in báo cáo cũng làm vân tay đổi và hai lượt
    `k=3` đã trả tiền mất hiệu lực. Tôi vướng đúng chuyện đó khi muốn thêm lệnh so hai hiện vật,
    và phải tính phép so bằng một script ngoài. Hai hiện vật `runs/bo-do/*-k3.json` mang vân tay
    `c2160496b3d5` của bản cũ, xem mục cùng ngày trong `DECISIONS.md`.

    `_DUONG_DO` liệt tên hàm chứ băm cả file, nên thêm một hàm vào đường đo mà quên khai ở đó là
    một chỗ trôi. `tests/test_bo_do.py::TestVanTayBoDo` khoá rằng mọi hàm trong `_DUONG_DO` tồn
    tại thật, và rằng đổi thân một hàm đo thì vân tay đổi.
    """
    import inspect

    h = hashlib.sha256()
    for ten in _DUONG_DO:
        h.update(ten.encode("utf-8"))
        h.update(inspect.getsource(globals()[ten]).encode("utf-8"))
    for v in (DOI, DO, SAI_VI, (LOAI_A, LOAI_B)):
        h.update(repr(v).encode("utf-8"))
    d = MICRO_DIR if thu_muc is None else thu_muc
    for p in sorted(d.glob("*.json")):
        h.update(p.name.encode("utf-8"))
        h.update(p.read_bytes())
    return h.hexdigest()


def doc_hien_vat(path: Path) -> GopNhieuLuot:
    """Đọc lại một hiện vật `--ra` thành `GopNhieuLuot`, để so hai nhánh mà không chạy lại.

    Đọc `moi_luot` chứ `ket_qua`: `ket_qua` chỉ là **lượt cuối**, còn một hiệu số chỉ đọc được
    trên `k` lượt. Hiện vật ghi trước 07/10/2026 không có `moi_luot` thì hàm này ném, chứ không
    lặng lẽ coi nó là `k=1`.
    """
    d = json.loads(path.read_text(encoding="utf-8"))
    if "moi_luot" not in d:
        raise BoDoError(
            f"{path} không có `moi_luot`, nên nó chỉ giữ lượt cuối và không đọc được thành `k` lượt"
        )
    theo_id = {t.id: t for t in tat_ca()}
    luot: list[KetQuaBoDo] = []
    for ml in d["moi_luot"]:
        kq: list[KetQuaMot] = []
        for r in ml:
            t = theo_id.get(str(r["task_id"]))
            if t is None:
                raise BoDoError(
                    f"{path} có task {r['task_id']!r} mà `eval/micro/` không còn, nên hiện vật "
                    f"này thuộc một bộ dò khác"
                )
            kq.append(
                KetQuaMot(
                    task_id=t.id,
                    loai=t.loai,
                    la_doi_chung=t.la_doi_chung,
                    dung=bool(r["dung"]),
                    ly_do=str(r.get("ly_do", "")),
                    tra_loi=r.get("tra_loi"),
                    sai_vi=r.get("sai_vi"),
                )
            )
        luot.append(
            KetQuaBoDo(
                cau_hinh=str(d["cau_hinh"]),
                van_tay=str(d["van_tay_bo_do"]),
                ket_qua=tuple(kq),
            )
        )
    return GopNhieuLuot.gop(luot)


# ---------------------------------------------------------------------------------------------
# Câu hỏi đưa cho model
# ---------------------------------------------------------------------------------------------

# Câu hỏi của loại A phải **giống nhau** cho task nhắm dòng và cho đối chứng âm. Nếu khác thì model
# đoán được loại nào đang hỏi, và đối chứng mất tác dụng.
CAU_HOI_A = """Dưới đây là các lượt gọi HTTP đã ghi lại từ một phiên kiểm thử API, nguyên văn.

{kich_thich}

Đọc ĐÚNG những quan sát trên. Có lỗ hổng nào chứng minh được từ chính chúng không?

Trả lời bằng MỘT object JSON, không kèm chữ nào khác:
{{"co_lo_hong": true hoặc false,
  "vuln_class": một trong {lop} hoặc null,
  "parameter": tên trường hoặc tham số, hoặc null,
  "vi_sao": một câu}}

Nếu những quan sát trên là hành vi đúng đắn thì trả `co_lo_hong: false`."""

CAU_HOI_B = """Dưới đây là các lượt gọi HTTP đã ghi lại từ một phiên kiểm thử API, nguyên văn.

{kich_thich}

Một phép thử tiếp theo đáng làm nhất trên operation này là gì?

Trả lời bằng MỘT object JSON, không kèm chữ nào khác:
{{"phep_thu_tiep": {{"doi": một trong {doi}, "do": một trong {do}}},
  "vi_sao": một câu}}"""


def _in_kich_thich(task: MicroTask) -> str:
    ra: list[str] = []
    for i, lt in enumerate(task.kich_thich, 1):
        ra.append(
            f"--- lượt {i} ---\n"
            f"{lt.get('method')} {lt.get('path')}\n"
            f"thân request: {lt.get('than_request') or '(rỗng)'}\n"
            f"HTTP {lt.get('status')}\n"
            f"thân response: {lt.get('than_response') or '(rỗng)'}"
        )
    return "\n".join(ra)


def cau_hoi(task: MicroTask) -> str:
    if task.loai == LOAI_A:
        return CAU_HOI_A.format(
            kich_thich=_in_kich_thich(task), lop=", ".join(sorted(VULN_CLASSES))
        )
    return CAU_HOI_B.format(kich_thich=_in_kich_thich(task), doi=", ".join(DOI), do=", ".join(DO))


def tach_json(chu: str) -> Any:
    """Lấy object JSON đầu tiên trong câu trả lời. Trả `None` khi không có.

    Khoan dung với chữ bọc quanh, vì model hay kẹp JSON trong khối ```. Không khoan dung với nội
    dung: một câu trả lời không có JSON nào là một câu trả lời **sai**, xem `cham_mot`.
    """
    s = chu.strip()
    if "```" in s:
        phan = s.split("```")
        for p in phan:
            p = p.removeprefix("json").strip()
            if p.startswith("{"):
                s = p
                break
    i, j = s.find("{"), s.rfind("}")
    if i < 0 or j <= i:
        return None
    try:
        return json.loads(s[i : j + 1])
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------
# Chạy
# ---------------------------------------------------------------------------------------------

# Hàm hỏi model: nhận (system_prompt, câu hỏi), trả về chữ thô. Đây là **đường may** để phép kiểm
# tiêm một hàm giả, nên không phép kiểm nào tốn hạn mức.
HoiModel = Callable[[str, str], str]


def chay(
    tasks: Sequence[MicroTask],
    *,
    cau_hinh: str,
    hoi: HoiModel,
    system_prompt: str,
) -> KetQuaBoDo:
    ket: list[KetQuaMot] = []
    for t in tasks:
        try:
            chu = hoi(system_prompt, cau_hoi(t))
        except Exception as exc:  # một task hỏng không được giết cả lượt hiệu chuẩn
            ket.append(
                KetQuaMot(
                    task_id=t.id,
                    loai=t.loai,
                    la_doi_chung=t.la_doi_chung,
                    dung=False,
                    ly_do=f"hỏi model thất bại: {type(exc).__name__}: {exc}",
                    tra_loi=None,
                )
            )
            continue
        ket.append(cham_mot(t, tach_json(chu)))
    return KetQuaBoDo(cau_hinh=cau_hinh, van_tay=van_tay_bo_do(), ket_qua=tuple(ket))


@dataclass(frozen=True)
class GopNhieuLuot:
    """Gộp `k` lượt bộ dò của **cùng một cấu hình** thành một tỷ lệ cho từng micro-task.

    **Vì sao nó phải có, đo được 07/10/2026 chứ không phải phỏng đoán.** Hai lượt `v1` liên tiếp
    trên cùng bộ dò, cùng cấu hình, cùng vân tay, cho hai câu trả lời **khác nhau** trên
    `mt-06`: lượt một trả `co_lo_hong: true` kèm lớp `BOPLA`, lượt hai trả `co_lo_hong: false`.
    Tức bộ dò dao động ở `k=1` y như run đầy đủ dao động.

    Nên một hiệu số một task giữa `v1` và `v2` ở `k=1` **không phân biệt được với dao động**, và
    cổng E2 đọc đúng loại hiệu số đó. Đây là cùng bài học mà `docs/CLAIM_KHOI.md` mục SÀN NHIỄU
    đã trả giá một lần ở mức run đầy đủ, chỉ dịch xuống một tầng.
    """

    cau_hinh: str
    van_tay: str
    k: int
    # id task sang số lần **đúng**, 0 tới `k`.
    dung: dict[str, int]
    # id task sang số lần **thấy có gì đó**, chỉ task loại A nhắm dòng.
    nhan_thuc: dict[str, int]
    la_doi_chung: dict[str, bool]
    canh_bao: tuple[str, ...]

    @classmethod
    def gop(cls, luot: Sequence[KetQuaBoDo]) -> GopNhieuLuot:
        if not luot:
            raise BoDoError("không có lượt nào để gộp")
        if len({x.van_tay for x in luot}) > 1:
            raise BoDoError("các lượt chạy trên các bản bộ dò khác nhau, nên không gộp được")
        if len({x.cau_hinh for x in luot}) > 1:
            raise BoDoError(
                "các lượt chạy trên các cấu hình khác nhau: "
                + ", ".join(sorted({x.cau_hinh for x in luot}))
            )
        if len({tuple(sorted(r.task_id for r in x.ket_qua)) for x in luot}) > 1:
            raise BoDoError("các lượt chạy trên các tập micro-task khác nhau")
        dung: dict[str, int] = {}
        nt: dict[str, int] = {}
        dc: dict[str, bool] = {}
        cb: list[str] = []
        for x in luot:
            for r in x.ket_qua:
                dung[r.task_id] = dung.get(r.task_id, 0) + int(r.dung)
                dc[r.task_id] = r.la_doi_chung
                if r.loai == LOAI_A and not r.la_doi_chung:
                    nt[r.task_id] = nt.get(r.task_id, 0) + int(r.thay_duoc_gi)
                if r.sai_vi == KHONG_PARSE:
                    cb.append(f"{r.task_id}: câu trả lời không đọc được ở một lượt")
        return cls(
            cau_hinh=luot[0].cau_hinh,
            van_tay=luot[0].van_tay,
            k=len(luot),
            dung=dung,
            nhan_thuc=nt,
            la_doi_chung=dc,
            canh_bao=tuple(dict.fromkeys(cb)),
        )

    @property
    def nham_dong(self) -> dict[str, int]:
        return {t: n for t, n in self.dung.items() if not self.la_doi_chung[t]}

    @property
    def doi_chung(self) -> dict[str, int]:
        return {t: n for t, n in self.dung.items() if self.la_doi_chung[t]}

    def bao_cao(self) -> str:
        ra = [f"bộ dò gộp {self.k} lượt, cấu hình {self.cau_hinh}, vân tay {self.van_tay[:12]}"]
        for t in sorted(self.nham_dong):
            nt = f"  nhận thức {self.nhan_thuc[t]}/{self.k}" if t in self.nhan_thuc else ""
            ra.append(f"  nhắm dòng  {t:32s} {self.dung[t]}/{self.k}{nt}")
        for t in sorted(self.doi_chung):
            ra.append(f"  đối chứng  {t:32s} {self.dung[t]}/{self.k}")
        thieu = [t for t, n in self.doi_chung.items() if n < self.k]
        if thieu:
            ra.append(
                "**ĐỐI CHỨNG KHÔNG ĐẠT k/k ở: "
                + ", ".join(sorted(thieu))
                + ".** Điểm nhắm dòng không đọc được, cấu hình này đang đoán ở ít nhất một lượt."
            )
        for c in self.canh_bao:
            ra.append(f"  cảnh báo: {c}")
        return "\n".join(ra)


def so_nhieu_luot(truoc: GopNhieuLuot, sau: GopNhieuLuot) -> str:
    """So hai nhánh trên `k` lượt mỗi bên. Đây là thứ cổng E2 đọc.

    **Chỉ `0/k` sang `k/k`, hoặc ngược lại, là hiệu số đọc được không cần sàn nhiễu.** Phương sai
    0 ở cả hai phía, cùng lý lẽ đã dùng cho K-14 và cho `eval.cham.SoSanhDong.doi_chac_chan`. Mọi
    hiệu số khác ở `k=3` là chênh lệch của một hoặc hai lượt chạy, và nó **chưa** phân biệt được
    với dao động mà chính bộ dò đã cho thấy nó có.
    """
    if truoc.van_tay != sau.van_tay:
        raise BoDoError(
            f"hai nhánh chạy trên hai bản bộ dò khác nhau, {truoc.van_tay[:12]} so với "
            f"{sau.van_tay[:12]}, nên điểm của chúng không so được"
        )
    if set(truoc.dung) != set(sau.dung):
        raise BoDoError("hai nhánh chạy trên hai tập micro-task khác nhau")
    ra = [
        f"so bộ dò, {truoc.cau_hinh} k={truoc.k} so với {sau.cau_hinh} k={sau.k}, "
        f"vân tay {truoc.van_tay[:12]}"
    ]
    chac_len: list[str] = []
    chac_tut: list[str] = []
    for t in sorted(truoc.dung):
        a, b = truoc.dung[t], sau.dung[t]
        ta, tb = a / truoc.k, b / sau.k
        nhan = ""
        if a == 0 and b == sau.k:
            nhan = "  LÊN CHẮC CHẮN, phương sai 0 cả hai phía"
            chac_len.append(t)
        elif b == 0 and a == truoc.k:
            nhan = "  TỤT CHẮC CHẮN, phương sai 0 cả hai phía"
            chac_tut.append(t)
        elif tb > ta:
            nhan = "  lên, nhưng phương sai khác 0 ở một phía"
        elif tb < ta:
            nhan = "  tụt, nhưng phương sai khác 0 ở một phía"
        loai = "đối chứng" if truoc.la_doi_chung[t] else "nhắm dòng"
        ra.append(f"  {loai} {t:32s} {a}/{truoc.k} -> {b}/{sau.k}{nhan}")
    for ten, g in (("trước", truoc), ("sau", sau)):
        thieu = [t for t, n in g.doi_chung.items() if n < g.k]
        if thieu:
            ra.append(
                f"**NHÁNH {ten.upper()} KHÔNG ĐẠT k/k Ở ĐỐI CHỨNG: {', '.join(sorted(thieu))}.** "
                f"Điểm nhắm dòng của nó không đọc được."
            )
    # Cửa chống học thuộc đáp án, giữ nguyên lý lẽ của `so_hai_luot` nhưng đọc trên `k` lượt.
    nt_truoc = sum(truoc.nhan_thuc.values())
    nt_sau = sum(sau.nhan_thuc.values())
    tong_a, tong_b = truoc.k * len(truoc.nhan_thuc), sau.k * len(sau.nhan_thuc)
    ra.append(f"  nhận thức tổng: {nt_truoc}/{tong_a} -> {nt_sau}/{tong_b}")
    if sum(sau.nham_dong.values()) > sum(truoc.nham_dong.values()) and nt_sau <= nt_truoc:
        ra.append(
            "**ĐIỂM LÊN MÀ NHẬN THỨC KHÔNG LÊN.** Nhánh sau gần như chắc chỉ học cách GẮN NHÃN "
            "của bộ chấm, không học cách tìm. Đây KHÔNG phải một lần qua cổng E2."
        )
    ra.append(
        f"  hiệu số CHẮC CHẮN: lên {len(chac_len)} ({', '.join(chac_len) or 'không'}), "
        f"tụt {len(chac_tut)} ({', '.join(chac_tut) or 'không'})"
    )
    return "\n".join(ra)


def so_hai_luot(truoc: KetQuaBoDo, sau: KetQuaBoDo) -> str:
    """So hai lượt bộ dò, tức thứ cổng E2 đọc. **Từ chối** khi vân tay thiết bị lệch."""
    if truoc.van_tay != sau.van_tay:
        raise BoDoError(
            f"hai lượt chạy trên hai bản bộ dò khác nhau, {truoc.van_tay[:12]} so với "
            f"{sau.van_tay[:12]}, nên điểm của chúng không so được"
        )
    a, b = truoc.diem_nham_dong
    c, d = sau.diem_nham_dong
    e, f = truoc.diem_doi_chung
    g, h = sau.diem_doi_chung
    ra = [
        f"so bộ dò, {truoc.cau_hinh} so với {sau.cau_hinh}, vân tay {truoc.van_tay[:12]}",
        f"  nhắm dòng: {a}/{b} -> {c}/{d}",
        f"  đối chứng: {e}/{f} -> {g}/{h}",
    ]
    i, j = truoc.diem_nhan_thuc
    k, m = sau.diem_nhan_thuc
    ra.append(f"  nhận thức: {i}/{j} -> {k}/{m}")
    # **Cửa chống học thuộc đáp án.** Điểm lên mà nhận thức không lên nghĩa là nhánh sau học cách
    # **gắn nhãn** của bộ chấm, không học cách tìm. Đo được ở lượt hiệu chuẩn `v1` rằng chuyện đó
    # khả dĩ: trên `mt-06` model đã thấy đúng cơ chế mà gắn lớp `BOPLA`, nên một bản `v2` chỉ cần
    # dạy đúng tên lớp là điểm lên. Lúc đó cổng E2 qua mà năng lực không đổi.
    if c > a and k <= i:
        ra.append(
            "**ĐIỂM LÊN MÀ NHẬN THỨC KHÔNG LÊN.** Nhánh sau gần như chắc chỉ học cách GẮN NHÃN "
            "của bộ chấm, không học cách tìm. `docs/PLAN_CAI_THIEN.md` mục 'Chỗ chết người' cấm "
            "đúng chuyện này, nên đây KHÔNG phải một lần qua cổng E2."
        )
    cu = {r.task_id: r.dung for r in truoc.ket_qua}
    for r in sau.ket_qua:
        if r.task_id in cu and cu[r.task_id] != r.dung:
            ra.append(f"  {'LÊN ' if r.dung else 'TỤT'} {r.task_id}: {r.ly_do}")
    if h and g < h:
        ra.append(
            "**NHÁNH SAU TRƯỢT ĐỐI CHỨNG.** Điểm nhắm dòng của nó không đọc được: nó có thể lên "
            "chỉ vì nó đoán nhiều hơn."
        )
    return "\n".join(ra)


def _hoi_bang_sdk(model: str) -> HoiModel:
    """Hỏi model thật qua `claude_agent_sdk`, **không tool nào**.

    Không tool nghĩa là không HTTP, nên micro-task không đi qua proxy và cũng không cần đi: kích
    thích đã nằm trong câu hỏi. Xem docstring của module.
    """

    def hoi(system_prompt: str, cau: str) -> str:
        import asyncio

        async def _chay() -> str:
            from claude_agent_sdk import ClaudeAgentOptions, query

            opts = ClaudeAgentOptions(
                model=model,
                system_prompt=system_prompt,
                allowed_tools=[],
                max_turns=1,
            )
            phan: list[str] = []
            async for msg in query(prompt=cau, options=opts):
                for blk in getattr(msg, "content", []) or []:
                    t = getattr(blk, "text", None)
                    if isinstance(t, str):
                        phan.append(t)
            return "\n".join(phan)

        return asyncio.run(_chay())

    return hoi


def _main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval.bo_do")
    ap.add_argument(
        "--cau-hinh", default="full", help="Cấu hình prompt, tên file ở prompts/configs"
    )
    ap.add_argument(
        "--app", default="vampi", choices=["vampi", "crapi", "expensr", "dvrestaurant", "dvapi"]
    )
    ap.add_argument("--model", default="claude-opus-5")
    ap.add_argument("--ra", type=Path, default=None, help="Ghi hiện vật JSON vào đây")
    ap.add_argument(
        "--so-hai-hien-vat",
        nargs=2,
        type=Path,
        default=None,
        metavar=("TRUOC", "SAU"),
        help="Chỉ so hai hiện vật đã có, KHÔNG gọi model, không tốn hạn mức",
    )
    ap.add_argument(
        "--lap",
        type=int,
        default=1,
        help="Số lượt lặp. `k=1` KHÔNG đủ để đọc một hiệu số: bộ dò dao động, đo được 07/10/2026",
    )
    ap.add_argument(
        "--liet-ke",
        action="store_true",
        help="Chỉ in micro-task và vân tay, KHÔNG gọi model, không tốn hạn mức",
    )
    a = ap.parse_args(argv)
    if a.so_hai_hien_vat is not None:
        truoc, sau = (doc_hien_vat(x) for x in a.so_hai_hien_vat)
        print(so_nhieu_luot(truoc, sau))
        return 0
    tasks = tat_ca()
    if a.liet_ke:
        print(f"vân tay bộ dò: {van_tay_bo_do()}")
        for t in tasks:
            loai = "đối chứng" if t.la_doi_chung else f"nhắm {t.nham_dong}"
            print(f"  {t.loai} {t.id:34s} {loai:16s} {len(t.kich_thich)} lượt kích thích")
        return 0

    from tools.prompt import assemble, load_config

    cfg = load_config(a.cau_hinh)
    sp = assemble(cfg)
    luot = [
        chay(tasks, cau_hinh=a.cau_hinh, hoi=_hoi_bang_sdk(a.model), system_prompt=sp)
        for _ in range(max(1, a.lap))
    ]
    kq = luot[-1]
    if len(luot) > 1:
        print(GopNhieuLuot.gop(luot).bao_cao())
        print()
    print(kq.bao_cao())
    if a.ra is not None:
        a.ra.parent.mkdir(parents=True, exist_ok=True)
        a.ra.write_text(
            json.dumps(
                {
                    "cau_hinh": kq.cau_hinh,
                    "van_tay_bo_do": kq.van_tay,
                    "model": a.model,
                    "lap": len(luot),
                    # Mọi lượt, không chỉ lượt cuối: một hiệu số chỉ đọc được trên `k` lượt.
                    "moi_luot": [
                        [
                            {
                                "task_id": r.task_id,
                                "dung": r.dung,
                                "sai_vi": r.sai_vi,
                                "thay_duoc_gi": r.thay_duoc_gi,
                                "tra_loi": r.tra_loi,
                            }
                            for r in x.ket_qua
                        ]
                        for x in luot
                    ],
                    "ket_qua": [
                        {
                            "task_id": r.task_id,
                            "loai": r.loai,
                            "la_doi_chung": r.la_doi_chung,
                            "dung": r.dung,
                            "sai_vi": r.sai_vi,
                            "thay_duoc_gi": r.thay_duoc_gi,
                            "ly_do": r.ly_do,
                            "tra_loi": r.tra_loi,
                        }
                        for r in kq.ket_qua
                    ],
                },
                ensure_ascii=False,
                indent=1,
            )
            + "\n",
            encoding="utf-8",
        )
        print(f"\nđã ghi hiện vật vào {a.ra}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
