"""Nhóm skill nào của một run KHÔNG tới một chuyên gia nào được bung. Offline, 0 hạn mức.

**Vì sao file này tồn tại, mục 319 `DECISIONS.md` ngày 09/11/2026.**

`KetQuaCham.lop_khong_day` ở `eval/cham.py:799` đọc danh sách skill của **cấu hình**, nên nó trả
lời *"cấu hình có khai dạy lớp này không"*. Câu thật sự cần là *"lớp này có tới một agent có việc
đi dò trong chính run này không"*, và hai câu đó đã lệch nhau một lần, theo chiều làm người đọc
kết luận sai:

- `full_v8` khai đủ `resource_consumption`, nên `lop_khong_day` **rỗng**
- nhưng ở lần 2 và lần 3, agent gốc bung **đúng 2** chuyên gia và **không** bung `be_mat`, tức
  chuyên gia duy nhất giữ skill ấy theo `prompts/experts.json`
- hành vi đo được: chuỗi email dài nhất của ba run `full_v8` là **30, 30, 27** ký tự, so với
  **1012, 1880, 322** của `full`. Tức nó về đúng mức mà chính `skills/resource_consumption.md` ghi
  là lý do skill đó tồn tại, nguyên văn *"chuỗi dài nhất từng gửi vào trường email là 32 ký tự"*
- đếm trên 21 run VAmPI: tỷ lệ trượt của ba lớp `be_mat` giữ là **25,9** phần trăm khi nó được bung
  và **44,4** phần trăm khi không. `be_mat` được bung 18 trên 21 run, `tiem_nhiem` 16 trên 21

Nên thiếu thước này thì câu *"đã dạy mà agent vẫn trượt"* được nói ra trong khi sự thật là **không
chuyên gia nào mang tri thức đó được giao việc**.

**Một chỗ phải nói đúng, vì bản đầu của lượt chẩn đoán này gần như nói sai nó.** Agent **gốc** mang
**cả 14 skill** ở mọi run, kiểm được bằng cách so nội dung từng file `skills/*.md` với
`system_prompt.txt` sau khi chuẩn hoá khoảng trắng: cả 14 đều có mặt. Nên thước này **không** khẳng
định "không ai được nạp skill". Nó khẳng định hẹp hơn và đúng: *"không chuyên gia nào mang skill đó
được bung"*, mà chuyên gia mới là bên đi dò sâu.

**Vì sao đặt ở `eval/` chứ `agent/`:** nó là một **phép đo**, nên nó phải nằm ngoài vân tay
`code_sha256`, để thêm nó không làm các run đã có mất tính so sánh. Cùng lý lẽ với
`_ghi_vi_sao_truot`.

**Đã tra `vendor/strix/`:** `tools/finish/tool.py:86` `_coverage_summary` trả `coverage_gaps` tính
theo **bề mặt đã quét**, không theo **tri thức đã tới agent nào**, và Strix không chia skill theo
nhóm chuyên gia kiểu `prompts/experts.json` nên nó không có bài toán này. Kiểm bằng
`grep -rn "skills" vendor/strix/strix/tools/finish/tool.py`. Khác vì mục tiêu khác, đúng loại lệch
mà mục "Strix giải một bài toán khác" của `CLAUDE.md` nói tới.

**Chỗ yếu, nói trước:** thước này đếm chuyên gia **được bung và chạy ít nhất một lượt**, không đếm
*"chuyên gia đó có được giao đúng operation của dòng đáp án hay không"*. Một chuyên gia được bung mà
nhận một lời giao việc hẹp vẫn làm skill của nó không tới nơi cần, và thước này sẽ nói "đủ". Đó là
chỗ đo tiếp, không phải chỗ thước này khẳng định.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.prompt import _experts_raw as _experts
from tools.prompt import load_config as _load_config
from tools.prompt import lop_cua_skill


def nhom_skill_cua_chuyen_gia(cau_hinh: str | None = None) -> dict[str, frozenset[str]]:
    """Ánh xạ chuyên gia sang tập skill của nó, đọc từ `prompts/experts.json`.

    Đọc từ file chứ một bảng gõ tay, cùng lý lẽ với `tools.prompt.lop_cua_skill`: một bảng ở đây là
    nguồn thứ hai, và hai nguồn thì lệch được khi `experts.json` đổi.

    `cau_hinh` là tên cấu hình của run, để áp `chuyen_gia_ghi_de` của nó, mục 346 `DECISIONS.md`.
    Thiếu nó thì thước này đọc một run có bảng chuyên gia tách bằng bảng gốc, và sẽ khai một chuyên
    gia **có thật** là "không được bung" cùng một chuyên gia **không tồn tại** là có. Tên không nạp
    được, ví dụ một cấu hình đã xoá, thì lùi về bảng gốc chứ ném: cùng lý lẽ với `doc_tu_run`.
    """
    cfg = None
    if cau_hinh:
        try:
            cfg = _load_config(cau_hinh)
        except Exception:
            cfg = None
    return {k: frozenset(v.get("skills") or ()) for k, v in _experts(cfg).items()}


@dataclass(frozen=True)
class SkillToiChuyenGia:
    chuyen_gia_bung: tuple[str, ...]
    chuyen_gia_khong_bung: tuple[str, ...]
    skill_khong_toi: tuple[str, ...]
    lop_khong_toi: tuple[str, ...]

    def canh_bao(self) -> str | None:
        """Câu cảnh báo cho bảng chấm, hoặc `None` khi không thiếu gì.

        Nêu **cả ba** thứ: chuyên gia, skill, và lớp. Thiếu lớp thì không nối được vào bảng chấm,
        vì bảng chấm nói bằng `vuln_class`.
        """
        if not self.skill_khong_toi:
            return None
        return (
            f"CANH BAO: {len(self.chuyen_gia_khong_bung)} chuyen gia khong duoc bung trong "
            f"run nay: "
            f"{', '.join(self.chuyen_gia_khong_bung)}. Nen {len(self.skill_khong_toi)} skill khong "
            f"toi mot chuyen gia nao: {', '.join(self.skill_khong_toi)}, tuc cac lop "
            f"{', '.join(self.lop_khong_toi)}. Dong thieu thuoc nhung lop do KHONG doc duoc la "
            f"'agent khong tim ra', vi tri thuc cua chung chi nam o prompt agent goc. Xem muc 319 "
            f"DECISIONS.md"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "chuyen_gia_bung": list(self.chuyen_gia_bung),
            "chuyen_gia_khong_bung": list(self.chuyen_gia_khong_bung),
            "skill_khong_toi": list(self.skill_khong_toi),
            "lop_khong_toi": list(self.lop_khong_toi),
        }


def doc_tu_run(thu_muc: Path) -> SkillToiChuyenGia | None:
    """Đọc một thư mục run. `None` nghĩa là **không đo được**, chứ "đã đo và sạch".

    Không ném: một `subagents.json` méo hoặc thiếu là một run cũ hoặc một run hỏng, và cả hai không
    phải lý do để bộ chấm ném. Cùng lý lẽ với `_co_doi_chung` của bộ chấm và với
    `eval/ma_tran._do_muc_tieu_chet`, nơi một ngoại lệ từng làm `doc_lai_neu_xong` chạy lại một run
    đã xong.
    """
    d = Path(thu_muc)
    try:
        sa = json.loads((d / "subagents.json").read_text(encoding="utf-8"))
        if not isinstance(sa, list):
            return None
    except Exception:
        return None
    try:
        meta = (json.loads((d / "run.json").read_text(encoding="utf-8")) or {}).get("meta") or {}
    except Exception:
        meta = {}

    nhom = nhom_skill_cua_chuyen_gia(meta.get("config_name"))
    # **Đòi chạy ít nhất một lượt.** SDK ghi một dòng cho chuyên gia ngay khi nó được tạo, kể cả
    # khi nó hỏng trước lượt đầu, nên chỉ đếm số dòng sẽ tính một chuyên gia chết là "đã tới".
    bung = {
        str(s.get("subagent_type"))
        for s in sa
        if isinstance(s, dict) and s.get("subagent_type") and (s.get("luot") or 0)
    }
    khong = sorted(set(nhom) - bung)

    # Chỉ xét skill mà **cấu hình có khai**. Cấu hình `no_skills` khai 0 skill, và ở đó "không tới"
    # là vô nghĩa: trộn hai chuyện đó là đọc một ô ablation cố ý không có tri thức thành một lỗi
    # dispatch. Thiếu `meta.skills`, tức run cũ, thì không khẳng định hẹp hơn sự thật: lấy cả kho.
    lop = lop_cua_skill()
    khai = set(meta["skills"]) if isinstance(meta.get("skills"), list) else set(lop)

    thieu = sorted({s for cg in khong for s in nhom[cg]} & khai & set(lop))
    return SkillToiChuyenGia(
        chuyen_gia_bung=tuple(sorted(bung)),
        chuyen_gia_khong_bung=tuple(khong),
        skill_khong_toi=tuple(thieu),
        lop_khong_toi=tuple(sorted({lop[s] for s in thieu})),
    )
