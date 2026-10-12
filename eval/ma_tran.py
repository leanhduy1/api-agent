"""Harness ma trận: chạy cấu hình nhân app nhân lần lặp, chấm, gộp, xuất bảng.

`docs/PLAN.md:279`: "**Harness đo đạc**: chạy cấu hình nhân app nhân lần lặp, chấm với ground truth
bằng phép join trên khoá, xuất bảng". Ô tuần 5 làn C: "Harness chạy lặp, bộ chấm join trên khoá".

**Đây là ô trên đường găng thứ hai của plan.** `docs/PLAN.md:503`: "Tuần 5 phải có harness chạy ma
trận cùng ground truth của cả ba app, vì tuần 7 và 8 chỉ còn là bấm nút chạy."

**Chỗ thiết kế quan trọng nhất: `chay_mot_lan` được tiêm vào, không gọi thẳng.** Nhờ nó, toàn bộ
phần lái, tức thứ tự ô, số lần lặp, xử lý một run hỏng, và ghi ra đĩa, test được trong `make check`
mà không tốn một token nào. Thứ nó gọi thì không cần test ở đây: `agent/runner.py` đã có phép kiểm
riêng, và `make check-run` chạy nó thật trên Docker.

**Và một chỗ cố ý từ chối báo cáo: `do_lech_chuan` là `None` khi chỉ có một lần chạy.** Trả `0,0`
thì một ô chạy một lần trông như một ô hoàn toàn ổn định, tức con số **đẹp nhất có thể** cho một
chỉ số mà đề cương đòi giữ nhỏ. `docs/PLAN.md:491` nói thẳng "một lần lặp không đủ để viết vào luận
văn", và `None` là cách nói đúng chuyện đó bằng dữ liệu.

Tra Strix, 04/10/2026: **không có gì tương ứng, và kết quả âm này tái lập được.**

    grep -rn "^import statistics\\|^from statistics" vendor/strix/strix/ | wc -l     # 0
    grep -rnE "\\b(stdev|pstdev|variance|statistics)\\b" vendor/strix/strix/ | wc -l  # 4

Bốn dòng đó là tên một endpoint API và hai câu văn trong skill dùng chữ "variance" nghĩa khác.
Strix **không bao giờ** `import statistics`. `report/usage.py` gộp chi phí và token **trong một**
scan, `report/coverage.py` dựng tài liệu độ phủ **cho một** scan, không có khái niệm chạy lặp.

Lý do hợp với mục 1 "Phản biện Strix" của `CLAUDE.md`, và nó là một ví dụ sạch của loại đó: Strix
tối ưu cho "tìm được nhiều lỗ hổng trên mục tiêu này", nên nó **không có lý do** để dựng phần lặp
và phần dao động. Đồ án cần "đo được chính xác và lặp lại được". Chỗ Strix không có chính là chỗ
đồ án phải tự làm, và nhận ra điều đó cũng là một kết quả của việc tra.
"""

from __future__ import annotations

import hashlib
import json
import statistics
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from eval.cham import APP_GIU_KIN, Ban, KetQuaCham, cham_run, doc_findings


@dataclass(frozen=True, slots=True)
class ThongKe:
    """Thống kê một cột của một ô.

    `do_lech_chuan` là `None` khi `n < 2`, **không** phải `0.0`. Xem docstring của module.
    """

    n: int
    trung_binh: float | None
    do_lech_chuan: float | None
    nho_nhat: float | None
    lon_nhat: float | None

    def ra_chu(self) -> str:
        if self.n == 0:
            return "khong co"
        tb = f"{self.trung_binh:.2f}"
        if self.do_lech_chuan is None:
            return f"{tb} (n=1, chưa đủ để nói dao động)"
        return f"{tb} ± {self.do_lech_chuan:.2f}"


def thong_ke(gia_tri: Sequence[float]) -> ThongKe:
    """Trung bình, độ lệch chuẩn **mẫu**, nhỏ nhất, lớn nhất.

    Dùng `statistics.stdev`, tức chia `n-1`, không dùng `pstdev`. Ba lần lặp là một **mẫu** của
    phân phối kết quả của cấu hình đó, không phải toàn bộ tổng thể, và chia `n` cho ra con số nhỏ
    hơn thật đúng ở `n` bé, tức ở đúng chỗ đồ án đang chạy.
    """
    v = [float(x) for x in gia_tri]
    if not v:
        return ThongKe(n=0, trung_binh=None, do_lech_chuan=None, nho_nhat=None, lon_nhat=None)
    return ThongKe(
        n=len(v),
        trung_binh=statistics.fmean(v),
        do_lech_chuan=statistics.stdev(v) if len(v) > 1 else None,
        nho_nhat=min(v),
        lon_nhat=max(v),
    )


@dataclass(frozen=True, slots=True)
class OMaTran:
    """Một ô của ma trận: một app, một cấu hình, một bản mục tiêu."""

    app: str
    cau_hinh: str
    ban: Ban

    @property
    def ten(self) -> str:
        return f"{self.app}/{self.cau_hinh}/{self.ban.value}"


@dataclass(frozen=True, slots=True)
class MotLan:
    """Một lần chạy của một ô: kết quả chấm, cộng những con số đọc từ `run.json`."""

    cham: KetQuaCham
    run: dict[str, Any] = field(default_factory=dict)
    # Vân tay code của lần chạy này, đọc từ `run.json["meta"]["code_sha256"]`.
    #
    # **Một trường riêng chứ một khoá của `run`**, và bản đầu đã sai đúng chỗ đó: `run` được lọc
    # chỉ giữ giá trị **số** (xem `lam_chay_mot_lan`), còn vân tay là chuỗi, nên nó không bao
    # giờ tới được `tong_hop_o`. Hệ quả là cảnh báo "không cùng một bản code" bật trên **mọi** ô,
    # kèm câu tự mâu thuẫn "0 vân tay khác nhau", và một cảnh báo luôn bật là cảnh báo không ai
    # đọc. Một lượt review context sạch ngày 05/10/2026 tìm ra.
    code_sha256: str | None = None
    # Những trường của `run.json["meta"]` mà phép so giữa các ô cần, cả trục lẫn bất biến. Xem
    # `TRUC_ABLATION` và `lech_giua_cac_o`.
    meta_bat_bien: dict[str, Any] = field(default_factory=dict)
    # Vân tay nội dung của **file đáp án** lúc lần này được chấm. Thêm 12/10/2026.
    #
    # **Vì sao nó không đi qua `run.json`, và chỗ này là nội dung chính:** `agent/record.py` nằm
    # trên **đường sản phẩm**, và `tests/test_ground_truth.py::TestHuongDuLieuMotChieu` khoá
    # chuyện đường đó không được import đáp án. Nên một trường `gt_sha256` trong `RunMeta` sẽ phá
    # đúng luật một chiều mà repo này dựng để phép đo có nghĩa. Bộ chấm thì **phải** đọc đáp án,
    # nên vân tay sinh ra ở đây, tại `cham_tu_thu_muc`, là chỗ duy nhất vừa biết đường dẫn đáp án
    # vừa nằm ngoài đường sản phẩm.
    #
    # **Vì sao cần:** `so_khop` của một ô là phép đếm trên một mẫu số, và mẫu số nằm trong file
    # đáp án. Nếu nó đổi giữa lần 2 và lần 5 của cùng một ô thì trung bình của ô là trung bình
    # của hai thước khác nhau, mà không dòng nào trong bảng nói ra. Chuyện đó **đã xảy ra**:
    # `vampi-11` được nhận ngày 06/10/2026 làm mẫu số VAmPI đi từ 10 lên 11.
    gt_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class KetQuaO:
    o: OMaTran
    so_lan: int
    chat_so_khop: ThongKe
    # Tử số **có căn cứ code đọc được**, tức `MucCham.so_khop_phan_quyet_co_can_cu`, ở mức chặt.
    #
    # Vì sao nó phải lên tới đây, một lượt review context sạch ngày 05/10/2026 bắt: cột đó chỉ
    # xuất hiện trong `MucCham.bao_cao()`, mà `bang()` không gọi hàm đó và `_ra_json` không dump
    # nó. Nên một cột dựng ra để làm tử số trung thực hơn **không bao giờ tới bảng chương 5**, tức
    # đúng chỗ hỏng mà `lop_khong_day` vừa mắc cùng phiên.
    chat_can_cu: ThongKe
    # Tử số **có một cặp đối chứng thật**, tức `MucCham.so_khop_phan_quyet_co_doi_chung`, ở mức
    # chặt. Khác `chat_can_cu`: căn cứ `hieu_ung_doc_lai` và `lap_lai_dem_duoc` không cần cặp đối
    # chứng. Dòng `S-27`, thêm 06/10/2026 sau khi một lượt review chỉ ra rằng cột này tính đúng mà
    # không đi tới đầu ra nào.
    chat_doi_chung: ThongKe
    chinh_so_khop: ThongKe
    chat_ty_le: ThongKe
    chinh_ty_le: ThongKe
    so_finding: ThongKe
    ngoai_dap_an: ThongKe
    # Thống kê cho từng khoá số của `run.json`, ví dụ `requests`, `subagents`, `tool_sends`.
    so_run: dict[str, ThongKe] = field(default_factory=dict)
    # Lần chạy nào ném, và ném vì gì. Giữ lại chứ không ném ra ngoài: xem `chay_ma_tran`.
    hong: tuple[str, ...] = ()
    # Ô này có chạy với cờ "dựng lại một lần mỗi ô" hay không. Ghi vào bảng và vào JSON, vì một
    # bảng chạy với cờ đó không được đọc lẫn với một bảng chạy đúng.
    dung_mot_lan_moi_o: bool = False
    # Mẫu số của ô này. `0` nghĩa là tỷ lệ **không định nghĩa được**, và bảng phải nói thế thay vì
    # in `0,0%`. Một lượt review ngày 04/10/2026 đo được trên expensr bản `da_va`, nơi không dòng
    # nào mang `con_o_ban_da_va` nên mẫu số là 0: bảng in `0.0%` trông như "agent tìm được 0".
    mau_so: int = 0
    # Cảnh báo của bộ chấm, ví dụ "không dòng nào có `parameter_accept`". Bản đầu bỏ rơi chúng ở
    # `MotLan`, nên một tỷ lệ 0/0 đi vào bảng mà không mang theo câu giải thích đã có sẵn.
    canh_bao: tuple[str, ...] = ()
    # Bản code mà **mọi** lần chạy của ô này dùng, đọc từ `RunMeta.code_sha256`. `None` nghĩa là
    # các lần chạy **không** cùng một bản, hoặc có lần không khai trường đó, và lúc đó một cảnh báo
    # đi kèm. Xem `tests/test_ma_tran.TestMotBanCodeChoCaMaTran` cho lý do.
    code_sha256: str | None = None
    # Trường meta của ô, lấy từ lần chạy đầu. Dùng cho `lech_giua_cac_o`, tức phép kiểm "hai ô
    # khác nhau đúng một biến". Trong một ô thì chúng đã được `code_sha256` canh một phần, và
    # phần còn lại là chuyện giữa các ô.
    meta_bat_bien: dict[str, Any] = field(default_factory=dict)
    # Các lần chạy của ô này có khai `co_so_phan_quyet` hay không. `False` nghĩa là `chat_can_cu`
    # bằng 0 vì **không đo được**, không vì agent không chứng minh được gì, và bảng phải nói thế.
    do_duoc_can_cu: bool = True
    # Trong `chat_doi_chung`, bao nhiêu dòng mà cặp đối chứng **có ghi xen giữa**, tức
    # `MucCham.so_khop_phan_quyet_nhieu_doi_chung`. Dòng `M-05`, thêm 06/10/2026 tối.
    #
    # **Vì sao nó phải có mặt ở đây, và nó là lần thứ hai cùng một chuyện.** Cột
    # `so_khop_phan_quyet_co_doi_chung` từng tính đúng mà **không đi tới đầu ra nào**, đó là dòng
    # `S-27`, và một lượt review context sạch bắt được. Cột nhiễu vừa thêm vào `eval/cham.py` cùng
    # ngày lặp lại đúng hình dạng đó: nó in trong `MucCham.bao_cao()`, mà `bang()` ở đây **không
    # gọi** hàm ấy, nên bảng chương 5 không thấy nó. Một lượt review context sạch thứ hai bắt được.
    #
    # `chat_nhieu` là **trần trên** của nhiễu đối chứng, không phải một cửa gác: xem docstring của
    # `MucCham.so_khop_phan_quyet_nhieu_doi_chung` cho hai nghĩa chồng nhau của chữ "trần trên".
    #
    # Có **mặc định** chứ không bắt buộc, cố ý: `KetQuaO` được dựng ở một chỗ trong đường sản phẩm
    # nhưng
    # cũng ở vài chỗ trong phép kiểm, và một trường bắt buộc mới làm 6 phép kiểm **không liên quan**
    # đỏ bằng `TypeError`. Mặc định `n=0` đọc ra là "không có lần chạy nào", đúng thứ nó là.
    chat_nhieu: ThongKe = field(default_factory=lambda: thong_ke([]))
    # Các lần chạy của ô này có khai `ghi_xen_giua` hay không. `False` nghĩa là `chat_nhieu` bằng 0
    # vì **không đo được**, tức run chạy trước 06/10/2026, không vì cặp đối chứng nào cũng sạch.
    # Cùng lý lẽ với `do_duoc_can_cu`.
    do_duoc_nhieu: bool = True


# Trường được phép khác nhau giữa hai ô **cùng app**, tức đúng trục ablation của mục 5.3.
#
# `with_tools` và `with_shell` ở đây vì cấu hình `no_tools` đổi đúng chúng, `skills` ở đây vì
# `no_skills` đổi đúng nó. Kiểm chúng như bất biến thì mọi ma trận đều cảnh báo, và một cảnh báo
# luôn bật là cảnh báo không ai đọc.
TRUC_ABLATION = frozenset({"config_name", "prompt_sha256", "skills", "with_tools", "with_shell"})

# Trường **phải trùng** giữa hai ô cùng app. Danh sách **kể tên**, không phải "mọi khoá trừ trục".
#
# **Vì sao kể tên, bản sửa sau một lượt review context sạch ngày 05/10/2026.** Bản đầu so mọi khoá
# của `run.json["meta"]` trừ `TRUC_ABLATION`, nên nó kéo cả `run_id` và `started_at` vào phép so.
# Hai trường đó **bắt buộc khác nhau** giữa hai lần chạy, nên cảnh báo "hai ô khác nhau nhiều hơn
# một biến" sẽ nổ ở **mọi** bảng. Lượt review chạy đúng hàm này trên hiện vật thật và nó in hai
# dòng lệch `run_id` cùng `started_at`.
#
# Đó đúng hình dạng mà commit `8cda638` của **cùng phiên** vừa sửa cho phép quét đáp án, nổ ở 11
# trên 11 run với 0 dương tính thật, và chính docstring của `TRUC_ABLATION` đã viết ra bài học:
# một cảnh báo luôn bật là cảnh báo không ai đọc. Danh sách kể tên thì một trường mới của `RunMeta`
# không tự động thành một cảnh báo sai.
#
# Đổi lại: một trường mới đáng canh thì phải thêm tay vào đây.
# `tests/test_bien_giua_cac_o.py` khoá chiều còn lại, tức mọi tên ở đây phải là trường thật của
# `RunMeta`.
#
# `app` không có mặt vì phép so nhóm theo app rồi. `max_concurrent_subagents` **có** mặt: với trục
# của mục 5.3 thì nó là bất biến, còn mục kiểm chứng 8 so đúng nó nên phép so của mục 8 nằm ở
# `eval/muc8.py` với danh sách riêng.
BAT_BIEN_GIUA_O = (
    "task_sha256",
    "code_sha256",
    "model",
    "max_turns",
    "max_requests",
    "max_tool_calls",
    "max_concurrent_subagents",
    "verifier_replay",
    "tai_hien",
    "validator_judge",
    "refresh_on",
    "tinh_tien",
    # Ba trường thêm 06/10/2026, cùng một hình dạng: một biến đổi được hành vi mà sổ không ghi
    # nên phép so im lặng. Xem `tests/test_bien_doc_lap_vao_so.py`.
    #
    # `claude_agent_sdk_version` là `Q-05` của `docs/SOAT_STRIX.md`: vòng lặp agent nằm trong thư
    # viện đó, `pyproject.toml` ghim mở `>=0.2`.
    "claude_agent_sdk_version",
    # `reserve` chưa bật ở run nào, nên nó chưa gây lỗi. Nó ở đây vì ngày nó được bật cho một ô
    # thì `max_requests` vẫn in cùng một số ở cả hai ô, do nó tác dụng ở `explore_limit`.
    "reserve",
    # `van_tay_chuyen_gia` là ca đã **kiểm bằng máy mà vẫn lọt**: `prompts/` ngoài `van_tay_code`,
    # và `prompt_sha256` chỉ băm prompt agent gốc chứ không băm prompt chuyên gia.
    "van_tay_chuyen_gia",
)


def lech_giua_cac_o(ket_qua: Sequence[KetQuaO]) -> list[str]:
    """Trường nào lệch giữa hai ô **cùng app** mà không thuộc trục ablation. Rỗng là so được.

    **Vì sao cần, và nó không phải lo xa.** `eval/muc8.khac_cau_hinh` đã làm đúng việc này cho
    một cặp run của mục kiểm chứng 8, và nó không được gọi ở đây, nơi bảng chương 5 sinh ra. Hai
    dữ kiện làm chỗ thiếu đó thành cấp bách:

    1. Mục `[VỠ]` ngày 05/10/2026: câu giao việc `_task` đã đổi giữa hai phiên, nên 6 run thật cũ
       không còn so được. `task_sha256` đã trôi **thật** một lần
    2. Quyết định hạn mức cùng ngày đẩy 36 run giãn ra nhiều phiên theo ngày, nên các ô sẽ chạy ở
       những thời điểm khác nhau. Giữa hai thời điểm thì `code_sha256` và `task_sha256` đổi được

    **Chỉ so trong cùng một app.** Giữa hai app thì `max_requests` tính từ số operation của đặc tả
    nên crAPI 880 còn VAmPI 280, `skills` có skill framework riêng, `refresh_on` khác theo
    `configs/<app>.yaml`. Nên một phép so chéo app sẽ cảnh báo trên mọi ma trận ba app.

    Trường mà **một bên thiếu** tính là lệch, và nó phải lệch: run cũ không khai `code_sha256` thì
    câu "cùng một bản code" là một khẳng định chứ một số đo, cùng lý lẽ với `eval/muc8.py`.
    """
    theo_app: dict[str, list[KetQuaO]] = {}
    for r in ket_qua:
        theo_app.setdefault(r.o.app, []).append(r)
    ra: list[str] = []
    for app, nhom in sorted(theo_app.items()):
        if len(nhom) < 2:
            continue
        for ten in BAT_BIEN_GIUA_O:
            gia_tri = {_bam(r.meta_bat_bien.get(ten)) for r in nhom}
            if len(gia_tri) > 1:
                ra.append(
                    f"{app}: cac o khong cung `{ten}`, "
                    + ", ".join(f"{r.o.cau_hinh}={_bam(r.meta_bat_bien.get(ten))!r}" for r in nhom)
                )
    return ra


def _bam(v: Any) -> Any:
    """Giá trị so được, tức hash được.

    `list` thành `tuple` vì `skills` là list, và `dict` thành tuple các cặp đã sắp vì
    `RunMeta.ra` là một `dict[str, Any]`. Thiếu nhánh `dict` thì `lech_giua_cac_o` ném
    `TypeError: unhashable type: 'dict'` và **cả `bang()` chết**, tức một bảng kết quả mất hẳn vì
    một trường phụ. Hiện không `run.json` nào trên đĩa ghi `ra` nên lỗi đó đang ngủ, và một lượt
    review context sạch ngày 05/10/2026 tìm ra nó trước khi nó thức.
    """
    if isinstance(v, list):
        return tuple(_bam(x) for x in v)
    if isinstance(v, dict):
        return tuple(sorted((str(k), _bam(x)) for k, x in v.items()))
    return v


def tong_hop_o(
    o: OMaTran,
    lan: Sequence[MotLan],
    hong: Sequence[str] = (),
    *,
    dung_mot_lan_moi_o: bool = False,
) -> KetQuaO:
    """Gộp các lần chạy của một ô thành một dòng bảng."""
    khoa_run: set[str] = set()
    for x in lan:
        # `bool` **không** phải một số đo, và `isinstance(True, int)` là `True` ở Python nên nó
        # lọt vào nếu không loại riêng. Đo được: cột `cost_reliable` của ma trận đầu tiên in
        # `1.00 ± 0.00`, tức một cờ đúng sai bị báo cáo như một đại lượng liên tục.
        khoa_run.update(
            k for k, v in x.run.items() if isinstance(v, int | float) and not isinstance(v, bool)
        )
    # Một run cũ thiếu một trường thì cột đó gộp trên số lần **có** trường, và `n` nói ra. Bỏ cả ô
    # thì một trường mới thêm làm mọi ô cũ biến mất, mà `tool_sends` vừa thêm ngày 04/10/2026 nên
    # chuyện đó sẽ xảy ra thật.
    so_run = {
        k: thong_ke(
            [
                float(x.run[k])
                for x in lan
                if isinstance(x.run.get(k), int | float) and not isinstance(x.run.get(k), bool)
            ]
        )
        for k in sorted(khoa_run)
    }
    # **Một ô phải chạy trên một bản code.** `RunMeta.code_sha256` ghim bản code của từng run, và
    # đây là chỗ con số đó được **dùng**: một trường không ai đọc là trang trí, và
    # `notes/STRIX_RUNDATA.md` R-055 có đúng ví dụ đó ở phía Strix, `todos.json` với 9 trên 9 việc
    # đứng nguyên `pending` tới hết run.
    #
    # Khai vào bảng chứ **không chặn**, cùng đường với cờ `dung_mot_lan_moi_o`: một ma trận đã
    # chạy 20 giờ thì chặn ở ô 30 là phá cả lượt đo, còn một dòng khai trong bảng thì người đọc
    # quyết được. Và một run thiếu trường này cũng vào nhánh cảnh báo, vì im lặng ở đây nghĩa là
    # "không biết bản nào" đi vào bảng dưới dạng "cùng một bản".
    ma = {x.code_sha256 for x in lan}
    canh_code: list[str] = []
    ma_chung: str | None = None
    if lan:
        if len(ma) > 1 or None in ma:
            thieu = sum(1 for x in lan if x.code_sha256 is None)
            canh_code.append(
                f"các lần chạy của ô này KHÔNG cùng một bản code: "
                f"{len(ma - {None})} vân tay khác nhau, {thieu} lần không khai `code_sha256`. "
                f"Hiệu số của ô này lẫn cấu hình với bản code."
            )
        else:
            mot = ma.pop()
            ma_chung = str(mot) if mot is not None else None

    # **Một ô phải chấm trên một file đáp án.** Thêm 12/10/2026, cùng hình dạng với phép canh
    # `code_sha256` ngay trên và cùng lý lẽ "khai vào bảng chứ không chặn": một ma trận đã chạy
    # hàng giờ thì chặn ở ô cuối là phá cả lượt đo.
    #
    # Chiều lệch nếu thiếu phép canh này: `so_khop` là một phép đếm trên mẫu số của file đáp án,
    # nên hai lần chạy trên hai bản đáp án cho hai thước khác nhau mà trung bình của ô vẫn ra một
    # con số trông bình thường. Và nó đã xảy ra một lần, `vampi-11` được nhận ngày 06/10/2026 đưa
    # mẫu số VAmPI từ 10 lên 11.
    gt = {x.gt_sha256 for x in lan}
    if lan and (len(gt) > 1 or None in gt):
        thieu_gt = sum(1 for x in lan if x.gt_sha256 is None)
        canh_code.append(
            f"các lần chạy của ô này KHÔNG chấm trên cùng một file đáp án: "
            f"{len(gt - {None})} vân tay khác nhau, {thieu_gt} lần không đọc được "
            f"`targets/{o.app}/ground_truth.json`. Mẫu số của `so_khop` đổi giữa các lần, nên "
            f"trung bình của ô này là trung bình của hai thước khác nhau."
        )

    return KetQuaO(
        o=o,
        so_lan=len(lan),
        chat_so_khop=thong_ke([x.cham.chat.so_khop for x in lan]),
        chat_can_cu=thong_ke([x.cham.chat.so_khop_phan_quyet_co_can_cu for x in lan]),
        chat_doi_chung=thong_ke([x.cham.chat.so_khop_phan_quyet_co_doi_chung for x in lan]),
        chat_nhieu=thong_ke([x.cham.chat.so_khop_phan_quyet_nhieu_doi_chung for x in lan]),
        chinh_so_khop=thong_ke([x.cham.chinh.so_khop for x in lan]),
        chat_ty_le=thong_ke([x.cham.chat.ty_le for x in lan]),
        chinh_ty_le=thong_ke([x.cham.chinh.ty_le for x in lan]),
        so_finding=thong_ke([x.cham.so_finding for x in lan]),
        ngoai_dap_an=thong_ke([x.cham.chat.ngoai_dap_an for x in lan]),
        so_run=so_run,
        hong=tuple(hong),
        dung_mot_lan_moi_o=dung_mot_lan_moi_o,
        meta_bat_bien=dict(lan[0].meta_bat_bien) if lan else {},
        do_duoc_can_cu=all(x.cham.chat.co_truong_can_cu for x in lan) if lan else True,
        do_duoc_nhieu=all(x.cham.chat.co_truong_ghi_xen_giua for x in lan) if lan else True,
        mau_so=lan[0].cham.mau_so_mo_rong if lan else 0,
        canh_bao=tuple(
            dict.fromkeys(
                [
                    *(c for x in lan for c in x.cham.canh_bao),
                    # Lớp không được dạy phải vào cảnh báo của **ô**, không chỉ nằm trong
                    # `KetQuaCham.bao_cao()`: `bang()` không gọi hàm đó, nên trước bản sửa
                    # 05/10/2026 cảnh báo không bao giờ tới bảng chương 5. Một lượt review context
                    # sạch bắt được.
                    *(
                        f"lop khong duoc day trong cau hinh nay: "
                        f"{', '.join(x.cham.lop_khong_day)}. Dong thieu thuoc nhung lop do la "
                        f"**khong do duoc**, khong phai 'agent khong tim ra'"
                        for x in lan
                        if x.cham.lop_khong_day
                    ),
                    *canh_code,
                ]
            )
        ),
        code_sha256=ma_chung,
    )


def bang(ket_qua: Sequence[KetQuaO]) -> str:
    """Bảng markdown, một dòng một ô. Đây là thứ `docs/PLAN.md:279` gọi là "xuất bảng"."""
    d = [
        "| Ô | n | Mức chặt | Có căn cứ | Có đối chứng | Nhiễu đối chứng | Mức chính | "
        "Tỷ lệ chặt | Tỷ lệ chính | Ngoài đáp án | ghi chú |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in ket_qua:
        canh = f"{len(r.hong)} lần hỏng" if r.hong else ""

        # Mẫu số 0 thì tỷ lệ **không định nghĩa được**, và in `0,0%` là nói "agent tìm được 0".
        # Cùng lý lẽ với `do_lech_chuan=None` khi n=1, xem docstring của module.
        def _ty(t: ThongKe, mau: int) -> str:
            if mau == 0:
                return "mẫu số 0, không định nghĩa được"
            return "" if t.trung_binh is None else f"{t.trung_binh:.1%}"

        d.append(
            f"| {r.o.ten} | n={r.so_lan} | {r.chat_so_khop.ra_chu()} | "
            + (r.chat_can_cu.ra_chu() if r.do_duoc_can_cu else "khong do duoc")
            + " | "
            + r.chat_doi_chung.ra_chu()
            + " | "
            + (r.chat_nhieu.ra_chu() if r.do_duoc_nhieu else "khong do duoc")
            + " | "
            + f"{r.chinh_so_khop.ra_chu()} | "
            f"{_ty(r.chat_ty_le, r.mau_so)} | {_ty(r.chinh_ty_le, r.mau_so)} | "
            f"{r.ngoai_dap_an.ra_chu()} | {canh} |"
        )
    d.append("")
    d.append("Hai cột `Mức chặt` và `Mức chính` ghi `trung bình ± dao động`, dao động là độ lệch")
    d.append("chuẩn **mẫu**, chia `n-1`. Ô nào `n=1` thì nó ghi rõ là chưa đủ để nói dao động.")
    co_mot_lan = [r.o.ten for r in ket_qua if r.so_lan == 1]
    if co_mot_lan:
        d.append("")
        d.append(
            f"**Ô chạy đúng một lần, chưa đủ để nói dao động:** {', '.join(co_mot_lan)}. "
            f"`docs/PLAN.md:491` nói một lần lặp không đủ để viết vào luận văn."
        )
    if any(r.dung_mot_lan_moi_o for r in ket_qua):
        d.append("")
        d.append(
            "**Chạy với cờ dựng lại mục tiêu MỘT LẦN MỖI Ô**, không phải mỗi lần lặp. Nên các lần "
            "lặp của một ô **không độc lập**, và dao động in ở trên **nhỏ hơn thật**. Đừng đọc nó "
            "lẫn với một bảng chạy đúng."
        )
    # Bất biến chéo ô. In **trước** cảnh báo của bộ chấm, vì nó nói về tính so được của cả bảng
    # chứ về một ô: một bảng mà hai ô khác nhau hai biến thì mọi hiệu số dưới đây không đọc được.
    lech = lech_giua_cac_o(ket_qua)
    if lech:
        d.append("")
        d.append(
            "**CẢNH BÁO: hai ô khác nhau nhiều hơn một biến, nên hiệu số giữa chúng KHÔNG đọc "
            "được.** Trục ablation là cấu hình prompt, mọi thứ còn lại phải trùng."
        )
        for x in lech:
            d.append(f"- {x}")
    moi_canh_bao = sorted({c for r in ket_qua for c in r.canh_bao})
    if moi_canh_bao:
        d.append("")
        d.append("**Cảnh báo của bộ chấm, áp cho mọi ô ở trên:**")
        for c in moi_canh_bao:
            d.append(f"- {c}")
    khoa = sorted({k for r in ket_qua for k in r.so_run})
    if khoa:
        d.append("")
        d.append("| Ô | " + " | ".join(khoa) + " |")
        d.append("|---" * (len(khoa) + 1) + "|")
        for r in ket_qua:
            d.append(
                f"| {r.o.ten} | "
                + " | ".join(r.so_run[k].ra_chu() if k in r.so_run else "" for k in khoa)
                + " |"
            )
    return "\n".join(d)


def _co_tool(ten_cau_hinh: str) -> bool:
    """Cấu hình prompt này có cho agent dùng tool hay không. Đọc từ `prompts/configs/*.json`."""
    from tools.prompt import load_config

    return bool(load_config(ten_cau_hinh).use_tools)


# Tiền tố thư mục khối của một **nhánh cải thiện** làn E. Giữ bản sao ở đây chứ import
# `tests.goldens`: `eval/` là đường sản phẩm và nó không được phụ thuộc `tests/`.
# `tests/test_bac_ablation.py` khoá chuyện hai bản không lệch nhau.
_TIEN_TO_NHANH_CAI_THIEN = ("v2/", "v3/", "v4/")


def bac_ablation(ten_cau_hinh: str) -> str:
    """Bậc của một ô, suy ra bằng máy từ `prompts/configs/*.json`. Ba giá trị.

    - `nang_luc`: cấu hình **không có tool**. Hiệu số so với mốc nghĩa là agent không gửi được
      request nào, tức mục kiểm chứng 3, một phép thử **sàn**
    - `tham_do`: tập khối là của `full` **cộng** đúng một phần tử. Nó lệch mốc theo chiều **cộng**
      nên hiệu số của nó không cùng nghĩa với hiệu số của một ô ablation
    - `chu`: mọi cấu hình còn lại, tức chỉ đổi **chữ** của prompt theo chiều gỡ bớt

    **Bậc `tham_do` thêm ngày 07/10/2026**, sau khi một lượt review context sạch nêu đúng chỗ
    này: `full_tra_cuu` ra `chu` giống 11 ô ablation, nên trong `ma_tran.json` nó **trông như**
    một ô ablation. `eval/ma_tran.py` nhận tên cấu hình từ dòng lệnh nên không gì chặn một người
    gõ `--cau-hinh full_tra_cuu` vào ma trận chương 5, và lúc đó bảng có một dòng đọc ngược.

    Suy ra ở đây chứ import `tests.goldens.probe_configs`: `eval/` là đường sản phẩm và nó không
    được phụ thuộc `tests/`. Hai chỗ dùng cùng một công thức, và
    `tests/test_bac_ablation.py::test_hai_cho_suy_bac_tham_do_cho_cung_ket_qua` khoá chuyện chúng
    không lệch nhau.
    """
    from tools.prompt import load_config

    if not _co_tool(ten_cau_hinh):
        return "nang_luc"
    if ten_cau_hinh != "full":
        goc = load_config("full")
        cfg = load_config(ten_cau_hinh)
        khoi_full = set(goc.blocks)
        khoi = set(cfg.blocks)
        # Kiểm **cả `skills` và `use_frameworks`**, đúng cùng bộ điều kiện với
        # `tests/goldens.probe_configs`. Bản đầu của hàm này chỉ kiểm tập khối, và một phép đột
        # biến ngày 07/10/2026 phơi ra chỗ đó: một cấu hình có khối của `full` cộng một, mà đổi
        # cả tập skill, sẽ được hàm này gọi là `tham_do` trong khi `probe_configs` từ chối nó.
        # Hai bên lệch nghĩa là `ma_tran.json` dán một nhãn mà phép kiểm không khoá.
        # **Khối thêm vào mang tiền tố nhánh cải thiện thì KHÔNG phải ô thăm dò.** Thêm
        # 08/10/2026 cùng lý do với `tests/goldens.probe_configs`: `full_v4` của cần 1 cộng
        # **đúng một** khối, `v4/ben_bi`, nên theo điều kiện cũ nó ra `tham_do`, và trong
        # `ma_tran.json` nó trông như một ô lệch mốc chạy một lần thay vì một nhánh đem so ở
        # một cổng. Bất biến là **tiền tố**, không phải số khối.
        them = khoi - khoi_full
        if (
            len(them) == 1
            and not next(iter(them)).startswith(_TIEN_TO_NHANH_CAI_THIEN)
            and not (khoi_full - khoi)
            and cfg.skills == goc.skills
            and cfg.use_frameworks == goc.use_frameworks
        ):
            return "tham_do"
    return "chu"


def _ra_json(ket_qua: Sequence[KetQuaO]) -> dict[str, Any]:
    return {
        "o": [
            {
                "ten": r.o.ten,
                "app": r.o.app,
                "cau_hinh": r.o.cau_hinh,
                # **Bậc ablation là loại gì**, suy ra bằng máy từ `prompts/configs/*.json`.
                #
                # Vì sao nó phải có mặt trong JSON kết quả, 05/10/2026. Bốn trong năm cấu hình
                # chỉ đổi **chữ** của prompt, còn `no_tools` đổi **năng lực**: nó là cấu hình
                # duy nhất có `use_tools=False`, đo được bằng `tools.prompt.load_config`. Hai
                # loại bậc đó không so được với nhau theo cùng một nghĩa:
                #
                # - `full` so với `no_differential` hay `no_skills`: hiệu số nghĩa là **model
                #   phản ứng khác với hai đoạn văn bản**. Đó là mục 5.3 của đề cương
                # - `full` so với `no_tools`: hiệu số nghĩa là **agent không gửi được request
                #   nào**, đo được 0 finding 0 request ngày 01/10/2026. Đó là mục kiểm chứng 3,
                #   một phép thử **sàn**, không phải một phép ablation về phương pháp luận
                #
                # `lessons/strix-03.html` mục "Skill preload cứng" nêu đúng chuyện này cho
                # Strix, nguyên văn: cờ `--scan-mode` "chọn một trong bốn file markdown để nhét
                # vào prompt... nếu hai chế độ cho kết quả khác nhau, nguyên nhân là model phản
                # ứng khác với hai đoạn văn, chứ không phải tool chạy hai quy trình khác nhau".
                # Với Strix thì cả bốn chế độ cùng loại nên cảnh báo đó đều tay. Ở đây bốn cấu
                # hình cùng loại và **một cấu hình thì không**, nên gộp cả năm vào một cột tỷ lệ
                # phát hiện mời người đọc hiểu sai đúng một dòng.
                #
                # Ghi bằng máy chứ để người nhớ, vì đây là loại chú thích dễ rơi khi một cấu
                # hình thứ sáu được thêm vào.
                "bac_ablation": bac_ablation(r.o.cau_hinh),
                "ban": r.o.ban.value,
                "so_lan": r.so_lan,
                "chat_so_khop": asdict(r.chat_so_khop),
                "chat_can_cu": asdict(r.chat_can_cu),
                "chat_doi_chung": asdict(r.chat_doi_chung),
                "chat_nhieu": asdict(r.chat_nhieu),
                "do_duoc_nhieu": r.do_duoc_nhieu,
                # `False` nghĩa là các lần chạy của ô này không khai `co_so_phan_quyet`, nên
                # `chat_can_cu` bằng 0 vì **không đo được**, không vì agent không chứng minh được
                # gì. Đọc nó mà không đọc cờ này là đọc sai.
                "do_duoc_can_cu": r.do_duoc_can_cu,
                "chinh_so_khop": asdict(r.chinh_so_khop),
                "chat_ty_le": asdict(r.chat_ty_le),
                "chinh_ty_le": asdict(r.chinh_ty_le),
                "so_finding": asdict(r.so_finding),
                "ngoai_dap_an": asdict(r.ngoai_dap_an),
                "so_run": {k: asdict(v) for k, v in r.so_run.items()},
                "dung_mot_lan_moi_o": r.dung_mot_lan_moi_o,
                "mau_so": r.mau_so,
                # Vân tay code của ô. `None` nghĩa là các lần chạy không cùng một bản, và lúc đó
                # `canh_bao` mang câu giải thích. Phải có trong JSON chứ chỉ trong bảng markdown,
                # vì một con số chỉ nằm ở bản cho người đọc là một con số bị bỏ qua.
                "code_sha256": r.code_sha256,
                "canh_bao": list(r.canh_bao),
                "hong": list(r.hong),
            }
            for r in ket_qua
        ]
    }


# Dừng cả ma trận sau bao nhiêu lần hỏng **liên tiếp**. `0` tắt hẳn.
#
# **Vì sao nó bật sẵn, và vì sao 3.** Vòng lặp dưới bắt mọi ngoại lệ rồi chạy tiếp, đúng theo tính
# chất 1 của `chay_ma_tran`, và tính chất đó đúng cho một lần hỏng lẻ. Nhưng khi **hạn mức cạn** thì
# mọi ô còn lại đều hỏng và chúng hỏng **nhanh**: run `minimal` ngày 06/10/2026 chết sau **1 lượt**.
# Một ma trận 34 ô cạn hạn mức ở ô thứ 10 sẽ chạy nốt 24 ô, ghi 24 ô rỗng, và người đọc thức dậy với
# một bảng vô dụng cùng một cửa sổ hạn mức đã mất. Chạy tiếp trong trạng thái đó **không tạo thêm
# dữ liệu nào**, nên chiều an toàn là dừng.
#
# Ba lần **liên tiếp** là bệnh hệ thống chứ không phải một run xui, và bộ đếm **về 0** sau mỗi lần
# xong. Thiếu chỗ reset đó thì ba lần hỏng rải rác trong 34 ô cũng làm dừng, và lúc ấy cơ chế chống
# cạn hạn mức biến thành một cơ chế bỏ dở ma trận.
DUNG_SAU_HONG_LIEN_TIEP = 3


# Tên các file kho bằng chứng mà một lượt chạy hỏng có thể để lại. `-wal` và `-shm` là file phụ
# của SQLite ở chế độ WAL: xoá mỗi file chính mà bỏ hai file kia thì lần mở sau có thể hồi lại
# các dòng cũ từ WAL, tức dọn một nửa.
KHO_BANG_CHUNG = ("evidence.sqlite", "evidence.sqlite-wal", "evidence.sqlite-shm")
# Hai file **ghi nối** của một lượt, dời đi chứ xoá. Thêm 07/10/2026: `agent/record.py:369` mở sổ
# tool call bằng `"a"` và không chỗ nào xoá nó lúc mở run, nên chạy lại vào thư mục cũ là sổ trộn
# hai lượt. `transcript.jsonl` được ghi đè nguyên tử ở cuối run, nhưng lượt bị giết thì không tới
# được bước đó, và lúc đó nó cũng trộn.
LUOT_TRUOC = ("tool_calls.jsonl", "transcript.jsonl")


def don_kho_cu(thu_muc: Path) -> list[str]:
    """Dọn hiện vật của lượt hỏng trước khi chạy lại một ô: xoá kho bằng chứng, dời sổ tool call
    và transcript. Trả tên các file đã dọn.

    **Vì sao tồn tại, 07/10/2026.** `--tiep-tuc` chạy lại một ô **chưa xong** vào **đúng** thư mục
    cũ. Một lượt chết giữa chừng vì hạn mức đã kịp ghi request vào `evidence.sqlite`, và lượt sau
    ghi tiếp vào cùng kho đó, nên `requests`, `request_lap`, `giay_lang`, `reference_requests` của
    ô đó gộp hai lượt. Đo được trên hai ô thật cùng ngày: `dong_truoc_run` ra **73** và **3**.

    **Không mất gì.** Hàm chỉ được gọi ở nhánh **chạy lại**, tức `doc_lai` đã từ chối thư mục này,
    tức `run.json` của nó không mang một mã kết cục hợp lệ. Một ô như vậy không có số đo nào vào
    bảng, nên kho của nó cũng không ai đọc.

    **Sổ tool call và transcript thì DỜI chứ xoá, sửa 07/10/2026.** Bản đầu của docstring này viết
    rằng hai file đó "vốn **đã** bị ghi đè từ trước", và câu đó **sai**: sổ ghi nối, nên chạy lại là
    sổ trộn hai lượt. Đo được trên `runs/n3-va-kho-sach/vampi-no_finding_granularity-co_lo_hong/
    lan-1`: 99 dòng sổ cũ, `request_lap` khai 53 trong khi lượt thật là 24. Dời sang
    `<tên>.luot-truoc-<n>.jsonl` thay vì xoá, vì khác kho bằng chứng, hai file này **là** bản khám
    nghiệm của lượt hỏng, và một lượt hỏng vì hạn mức là thứ đáng đọc lại. `n` tăng dần để lượt
    hỏng thứ hai không đè bản của lượt thứ nhất. Xem mục `[VỠ]` ngày 07/10/2026 trong
    `DECISIONS.md`.

    Bên phát hiện là `eval/doc_claim.py:488`, nó vẫn giữ nguyên: một cửa phát hiện và một cửa ngăn
    không thay nhau được, vì kho vẫn bẩn được bằng thao tác tay ngoài `chay_ma_tran`.

    Đã tra `vendor/strix/`: Strix có `report/state.py:239` `hydrate_from_run_dir` để **tiếp tục**
    một scan, tức nó cố ý giữ trạng thái cũ, ngược hẳn hàm này. Khác vì mục tiêu khác: Strix muốn
    quét xong, đồ án muốn mỗi ô là một phép đo độc lập. Kiểm bằng
    `grep -rn "hydrate_from_run_dir\\|evidence" vendor/strix/strix/report/state.py`.
    """
    da_xoa: list[str] = []
    for ten in KHO_BANG_CHUNG:
        f = thu_muc / ten
        if f.exists():
            f.unlink()
            da_xoa.append(ten)
    for ten in LUOT_TRUOC:
        f = thu_muc / ten
        if not f.exists():
            continue
        goc, duoi = ten.rsplit(".", 1)
        n = 1
        dich = thu_muc / f"{goc}.luot-truoc-{n}.{duoi}"
        while dich.exists():
            n += 1
            dich = thu_muc / f"{goc}.luot-truoc-{n}.{duoi}"
        f.rename(dich)
        da_xoa.append(ten)
    return da_xoa


def chay_ma_tran(
    o_list: Sequence[OMaTran],
    *,
    so_lan: int,
    chay_mot_lan: Callable[[OMaTran, int, Path], MotLan],
    thu_muc: str | Path,
    dung_mot_lan_moi_o: bool = False,
    tiep_tuc: bool = False,
    doc_lai: Callable[[OMaTran, Path], MotLan | None] | None = None,
    dung_sau_hong_lien_tiep: int = DUNG_SAU_HONG_LIEN_TIEP,
) -> list[KetQuaO]:
    """Chạy cả ma trận, gộp, và ghi ra đĩa **sau mỗi lần**.

    Hai tính chất là chuyện của phép đo, không của tiện lợi:

    1. **Một lần chạy ném thì ghi lại rồi chạy tiếp**, không ném ra ngoài. 36 run của tuần 6-8
       chạy hàng giờ, và `docs/PLAN.md` đã xếp "gói Max bị khoá hạn mức giữa chừng" là một rủi ro
       đã biết. Ném ra ngoài ở run thứ 30 là mất 29 run đã trả tiền
    2. **Ghi ra đĩa sau mỗi lần**, không đợi hết ma trận. Cùng lý lẽ với
       `agent.record.RunRecord.add_finding`

    Lặp xong một ô mới sang ô sau, chứ không xoay vòng giữa các ô. Lý do là chuyện của phép đo:
    `scripts/dung_lai_moi_truong.sh` dựng lại môi trường giữa các lần chạy, và một ô là một cấu
    hình trên một bản mục tiêu, nên lặp liền nhau giữ số lần dựng lại ở mức nhỏ nhất.

    **`tiep_tuc` cộng `doc_lai`, thêm 06/10/2026 tối.** Chạy lại một ma trận đã dở thì bỏ qua những
    lần `doc_lai` đọc được kết quả. Vì sao cần: một lượt đầy đủ tính ra **10,4 giờ** và **0,50 hạn
    mức tuần**, nên tiến trình chết ở giờ thứ 8 mà không có nó là **đốt lại từ ô số 1**.

    **Mặc định TẮT**, và đó là chiều an toàn cho phép đo chứ không cho tiện lợi: tự động đọc lại một
    thư mục cũ là cách im lặng trộn kết quả của hai lượt chạy vào một bảng.

    **`dung_sau_hong_lien_tiep`** dừng cả ma trận khi hỏng liên tiếp, xem hằng cùng tên.
    """
    d = Path(thu_muc)
    d.mkdir(parents=True, exist_ok=True)
    ra: list[KetQuaO] = []
    hong_lien_tiep = 0
    dung_som = False
    for o in o_list:
        lan: list[MotLan] = []
        hong: list[str] = []
        for i in range(1, so_lan + 1):
            if dung_som:
                break
            duong = d / o.ten.replace("/", "-") / f"lan-{i}"
            cu = doc_lai(o, duong) if (tiep_tuc and doc_lai is not None) else None
            if cu is not None:
                lan.append(cu)
                hong_lien_tiep = 0
            else:
                # Chạy lại một ô mà `doc_lai` đã từ chối. Kho bằng chứng còn sót của lượt hỏng
                # phải đi trước khi lượt mới ghi dòng đầu tiên, xem `don_kho_cu`.
                if duong.exists():
                    don_kho_cu(duong)
                try:
                    lan.append(chay_mot_lan(o, i, duong))
                    hong_lien_tiep = 0
                except Exception as exc:
                    hong.append(f"{o.ten} lần {i}: {type(exc).__name__}: {exc}")
                    hong_lien_tiep += 1
                    if dung_sau_hong_lien_tiep and hong_lien_tiep >= dung_sau_hong_lien_tiep:
                        hong.append(
                            f"DUNG SOM: {hong_lien_tiep} lần hỏng liên tiếp, bỏ các ô còn lại. "
                            f"Hỏng liên tiếp gần như luôn là hạn mức cạn hoặc mục tiêu chết, và "
                            f"chạy tiếp không tạo thêm dữ liệu nào. Chạy lại bằng `--tiep-tuc` để "
                            f"giữ những lần đã xong"
                        )
                        dung_som = True
            # Ghi sau **mỗi** lần, kể cả lần hỏng.
            tam = [*ra, tong_hop_o(o, lan, hong, dung_mot_lan_moi_o=dung_mot_lan_moi_o)]
            (d / "ma_tran.json").write_text(
                json.dumps(_ra_json(tam), ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
            )
        ra.append(tong_hop_o(o, lan, hong, dung_mot_lan_moi_o=dung_mot_lan_moi_o))
        if dung_som:
            break
    (d / "ma_tran.json").write_text(
        json.dumps(_ra_json(ra), ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    (d / "ma_tran.md").write_text(bang(ra) + "\n", encoding="utf-8")
    return ra


# phần lái thật, nằm dưới phần thuần ở trên


DANH_SACH_SPEC = {
    "vampi": "targets/vampi/openapi3.yml",
    "crapi": "targets/crapi/crapi-openapi-spec.json",
    "expensr": "targets/expensr/openapi3.json",
}


def can_dung_muc_tieu(bat: bool, mot_lan_moi_o: bool, lan: int) -> bool:
    """Lần lặp này có phải dựng lại mục tiêu hay không.

    Tách thành một hàm thuần để test được **chính luật**, không phải test qua một tiến trình con.

    `mot_lan_moi_o` là một **đánh đổi phải khai**, không phải một tối ưu: dựng lại mỗi lần lặp là
    chiều đúng vì một run làm đổi dữ liệu mục tiêu, và chạy lần 2 trên dữ liệu lần 1 để lại làm độ
    lệch chuẩn **nhỏ hơn thật**. Lý do cờ này tồn tại là đo được: `dung_lai_moi_truong.sh crapi`
    dựng lại bảy container cộng hai cơ sở dữ liệu, mỗi lần vài phút, nên ma trận 36 run của tuần
    6-8 mất hàng giờ chỉ để dựng lại.
    """
    if not bat:
        return False
    return lan == 1 if mot_lan_moi_o else True


# Ba trạng thái của một lượt hạ mục tiêu. `KHONG_THUOC_QUYEN` là trạng thái mà bản đầu của
# `ha_muc_tieu` **không có**, và chính chỗ thiếu đó làm nó khai đã hạ `crapi`.
DA_HA = "da_ha"
KHONG_THUOC_QUYEN = "khong_thuoc_quyen"
HONG = "hong"

# App mà ma trận dựng bằng **container riêng** của nó, tức app mà `--ha` thật sự hạ được.
#
# **Nguồn sự thật là `scripts/dung_muc_tieu.sh`**, nhánh `case` của `dung_mot_app`: chỉ `vampi` đi
# qua `dung_vampi` và mang tên `api-agent-matran-vampi`, còn `crapi` cùng `expensr` được giao cho
# `scripts/dung_lai_moi_truong.sh`, tức `docker compose` của làn B. Và `ha()` của kịch bản ấy cố ý
# chỉ chạm tiền tố `api-agent-matran-`, nguyên văn chú thích *"để `--ha` không bao giờ chạm
# container của làn B"*. Nên `--ha crapi` xoá một container chưa từng tồn tại, nuốt mã lỗi, rồi
# thoát 0.
#
# `tests/test_ma_tran.py` đọc chính kịch bản đó để đòi tập này không trôi.
APP_CO_CONTAINER_RIENG = frozenset({"vampi"})


def ha_muc_tieu(app_list: Sequence[str], *, goc: Path, bat: bool) -> dict[str, str]:
    r"""Hạ container mục tiêu của ma trận. Trả về trạng thái **từng app**, để gọi được từ phép kiểm.

    Giá trị trả về là một trong `DA_HA`, `KHONG_THUOC_QUYEN`, `HONG` cho mỗi app. Bản đầu trả một
    danh sách "đã hạ" và nó **khai sai** cho `crapi` cùng `expensr`, xem `APP_CO_CONTAINER_RIENG`.

    **Vì sao nó tồn tại, 11/10/2026.** `grep -n '--ha\|finally' eval/ma_tran.py` trả **0 dòng**
    trước hôm nay: `scripts/dung_muc_tieu.sh` có chế độ `--ha` và ma trận **không gọi** nó, nên
    container của lần lặp cuối sống tiếp vô hạn. Đo được: `api-agent-matran-vampi` còn `Up 2 hours`
    lúc 20:01 ngày 11/10/2026, dựng từ 18:15 tức đúng lượt bị hạn mức cắt.

    **Thiệt hại thật thì nhỏ, và phải nói rõ chứ phóng to.** `dung_muc_tieu.sh` mở đầu bằng một
    `docker rm -f` và nó chạy trước **mỗi** lần lặp, nên lượt sau dọn giúp và **không** có nguy cơ
    lần 4 chạy trên dữ liệu lần 3 để lại. Cái còn lại là một **rò tài nguyên**: một container cùng
    phần mạng của nó sống tới lượt chạy sau, có thể nhiều ngày. Cùng họ với bẫy `timeout` mà
    `CLAUDE.md` ghi ngày 06/10/2026, nơi một container sandbox sống 47 phút.

    Và nó có hậu quả đo được ngay hôm đó: container còn sống giữ **cổng 5000**, mà
    `scripts/check_run_e2e.sh:38` từ chối chạy khi cổng ấy bị giữ, nên chứng nhận `check-run` không
    chạy được cho tới khi dọn tay.

    **Trong `finally` chứ sau lời gọi**, vì chính lượt **bị cắt** là lượt để lại container, và một
    lượt bị cắt thì không đi tới dòng sau.
    """
    if not bat:
        return {}
    import subprocess

    ra: dict[str, str] = {}
    for app in app_list:
        if app not in APP_CO_CONTAINER_RIENG:
            # **Nói ra chứ khai đã hạ.** Bản đầu của hàm này gọi `--ha` cho mọi app rồi thêm vào
            # danh sách "đã hạ" khi mã thoát là 0, và với `crapi` cùng `expensr` thì mã thoát
            # **luôn** 0 trong khi không gì bị hạ. Một lượt review context sạch bắt được.
            ra[app] = KHONG_THUOC_QUYEN
            print(
                f"LUU Y: `{app}` dung bang `docker compose` cua lan B, nen ma tran KHONG ha no. "
                "Ha bang tay neu can, va biet rang no la moi truong do hanh vi dung chung."
            )
            continue
        try:
            r = subprocess.run(
                [str(goc / "scripts/dung_muc_tieu.sh"), "--ha", app],
                cwd=goc,
                capture_output=True,
                text=True,
            )
        except Exception as exc:
            # **Bắt cả exception chứ chỉ mã thoát.** Hàm này chạy trong `finally`, nên một
            # `FileNotFoundError` hay `PermissionError` ở đây sẽ **thay thế** exception đang bay,
            # tức nó che mất lý do thật mà ma trận hỏng. Bản đầu chỉ chặn `returncode`, và
            # docstring của phép kiểm rộng hơn thứ nó kiểm. Một lượt review context sạch bắt được.
            print(f"CANH BAO: khong goi duoc lenh ha cho `{app}`: {exc!r}")
            ra[app] = HONG
            continue
        if r.returncode != 0:
            print(f"CANH BAO: khong ha duoc container mục tiêu của `{app}`: {r.stderr.strip()}")
            ra[app] = HONG
        else:
            ra[app] = DA_HA
    return ra


def _dac_ta(app: str, goc: Path) -> Path:
    return goc / DANH_SACH_SPEC[app]


def chay_bang_cli(
    o: OMaTran,
    lan: int,
    thu_muc: Path,
    *,
    goc: Path,
    backend: str,
    script_theo_app: dict[str, str],
    dung_muc_tieu: bool = False,
    dung_mot_lan_moi_o: bool = False,
    tieu_tap_giu_kin: bool = False,
) -> MotLan:
    """Chạy một lần bằng `python -m agent run`, rồi chấm thư mục kết quả.

    Gọi qua tiến trình con chứ không `import agent.runner`: một run thật dựng proxy, container, và
    một kho SQLite, và gọi trong cùng tiến trình thì một run hỏng có thể để lại trạng thái cho run
    sau. Ma trận tuần 6-8 chạy 36 lần nên chuyện đó phải không xảy ra được.
    """
    import subprocess

    thu_muc.mkdir(parents=True, exist_ok=True)
    if can_dung_muc_tieu(dung_muc_tieu, dung_mot_lan_moi_o, lan):
        # Dựng **đúng bản** ở **đúng `base_url`** trước mỗi lần lặp, và dựng lại dữ liệu sạch.
        #
        # Vì sao trước **mỗi lần** chứ không một lần cho cả ô: `scripts/dung_lai_moi_truong.sh`
        # mở đầu bằng ba lý do đo được rằng một run **làm đổi dữ liệu của mục tiêu**, ví dụ sau
        # một run VAmPI thì `name1` thành `admin@mail.com`. Chạy lần 2 trên dữ liệu lần 1 để lại
        # thì ba lần lặp không còn là ba phép đo độc lập, và **độ lệch chuẩn tính ra nhỏ hơn
        # thật** vì một lý do không liên quan tới agent. Mà độ lệch chuẩn là đúng cột mà ô này
        # tồn tại để sinh ra.
        r0 = subprocess.run(
            [str(goc / "scripts/dung_muc_tieu.sh"), o.app, o.ban.value],
            cwd=goc,
            capture_output=True,
            text=True,
        )
        if r0.returncode != 0:
            raise RuntimeError(f"khong dung duoc muc tieu: {r0.stdout.strip()} {r0.stderr.strip()}")
    lenh = [
        str(goc / ".venv/bin/python"),
        "-m",
        "agent",
        "run",
        "--spec",
        str(_dac_ta(o.app, goc)),
        "--config",
        str(goc / "configs" / f"{o.app}.yaml"),
        "--backend",
        backend,
        "--prompt-config",
        o.cau_hinh,
        "--out",
        str(thu_muc),
    ]
    # **Gỡ cổng tập giữ kín ở TẦNG DƯỚI nữa.** Thêm 12/10/2026 sau khi chính cổng mới ở
    # `agent/cli.py` làm cổng E4 dừng ngay lần lặp đầu, 3 lần hỏng liên tiếp, 0 hiện vật, 0 hạn
    # mức. Hai tầng cổng mà chỉ một tầng được gỡ thì tầng dưới chặn đúng lượt chạy hợp lệ.
    #
    # Đây đúng hình dạng mà docstring của `lam_chay_mot_lan` đã kể một lần: cả hai đầu dây đúng,
    # chỉ chỗ nối thiếu. Và nó là lần **thứ ba** repo này sập cùng một bẫy "cổng chặn chính đường
    # mà harness dạy", sau cửa `parameter` ngày 06/10 và `_must_be_a_control` ngày 05/10.
    if tieu_tap_giu_kin:
        lenh.append("--tieu-tap-giu-kin")
    script = script_theo_app.get(o.app)
    if script:
        lenh += ["--script", str(goc / script)]
    r = subprocess.run(lenh, cwd=goc, capture_output=True, text=True)
    # Mã thoát khác 0 **không** đồng nghĩa run hỏng. `agent/cli.py` khai
    # `MA_THOAT = {"done": 0, "budget": 2, "max_turns": 4, "refusal": 3}`, và `budget` là một kết
    # cục **được thiết kế**: `docs/PLAN.md` nói đề cương mục 5.2 đo "số phát hiện đạt được dưới
    # **cùng một ngân sách request**", nên một run dùng hết ngân sách là một phép đo hoàn tất.
    #
    # Bản đầu coi mọi mã khác 0 là hỏng rồi **bỏ hẳn** lần đó, kể cả khi `findings.json` đã ghi ra
    # đĩa. Một lượt review context sạch ngày 04/10/2026 chỉ ra hệ quả: ở ma trận 36 run thì chỉ
    # những lần agent **tự** cho là xong mới vào trung bình và vào độ lệch chuẩn, còn những lần
    # dùng hết ngân sách bị loại. Đó là một phép **chọn mẫu lệch**, không phải một mất mát ngẫu
    # nhiên, và nó lệch đúng ở cột mà cả ô tuần 5 làn C tồn tại để sinh ra.
    #
    # `refusal` cũng giữ: tỷ lệ từ chối là một chỉ số của mục 5.2 và một run bị từ chối vẫn là dữ
    # liệu. Chỉ mã 1, tức `error` thật, mới là hỏng.
    MA_KET_CUC_HOP_LE = (0, 2, 3, 4)
    if r.returncode not in MA_KET_CUC_HOP_LE or not (thu_muc / "findings.json").exists():
        raise RuntimeError(f"ma thoat {r.returncode}: {r.stderr.strip()[-400:]}")

    return cham_tu_thu_muc(o, thu_muc, goc=goc)


def doc_lai_neu_xong(goc: Path) -> Callable[[OMaTran, Path], MotLan | None]:
    """Dựng hàm `doc_lai` cho `chay_ma_tran`: đọc lại một lần chạy **đã xong** thay vì chạy lại.

    Trả `None` khi thư mục chưa có đủ hiện vật, hoặc khi run đó kết thúc theo một cách **không**
    dùng được. Lúc đó `chay_ma_tran` chạy lại nó.

    **Nhận gì là xong.** Đúng tập mã kết cục mà `chay_bang_cli` nhận, đọc từ `run.json` chứ từ mã
    thoát vì tiến trình đã kết thúc từ lượt trước: `done`, `budget`, `max_turns`, `refusal`. Lý do
    `budget` và `refusal` tính là xong nằm ở chú thích của `MA_KET_CUC_HOP_LE`, và nhận hẹp hơn ở
    đây sẽ **chạy lại** đúng những lần mà lượt trước đã tính là hợp lệ, tức hai lượt dùng hai định
    nghĩa khác nhau cho cùng một chữ.

    **`error` thì KHÔNG nhận**, nên một lần chết vì hạn mức sẽ được chạy lại, và đó chính là việc
    mà `--tiep-tuc` tồn tại để làm.

    Không ném: một `run.json` méo thì trả `None`, tức chạy lại, cùng lý lẽ với `_co_doi_chung` của
    bộ chấm. Chạy lại một lần đã xong tốn hạn mức, còn **nhận nhầm** một lần hỏng thành xong thì
    đưa một ô rỗng vào bảng chương 5, và vế sau tệ hơn.
    """
    HOP_LE = {"done", "budget", "max_turns", "refusal"}

    def doc_lai(o: OMaTran, thu_muc: Path) -> MotLan | None:
        try:
            if not (thu_muc / "findings.json").exists():
                return None
            run = json.loads((thu_muc / "run.json").read_text(encoding="utf-8"))
            if str(run.get("stop_reason")) not in HOP_LE:
                return None
            return cham_tu_thu_muc(o, thu_muc, goc=goc)
        except Exception:
            return None

    return doc_lai


def cham_tu_thu_muc(o: OMaTran, thu_muc: Path, *, goc: Path) -> MotLan:
    """Đọc một thư mục run đã chạy rồi chấm nó thành một `MotLan`.

    **Tách ra khỏi `chay_bang_cli` ngày 05/10/2026, và lý do là một phép kiểm không tồn tại.** Phần
    này trước đó nằm inline sau một lời gọi `subprocess`, nên không phép kiểm nào chạm được nó mà
    không chạy một CLI thật. Hệ quả: bản đầu **quên truyền `skills=`** xuống `cham_run`, nên cảnh
    báo "lớp không được dạy" không bao giờ tới bảng ma trận, và chỉ một lượt review context sạch
    đọc bằng mắt mới tìm ra.

    Cùng lý do và cùng cách chữa với `mot_lan_tu_run_json`, tách ngày 05/10/2026 vài giờ trước đó.
    """
    run = json.loads((thu_muc / "run.json").read_text(encoding="utf-8"))
    gt_path = goc / "targets" / o.app / "ground_truth.json"
    cham = cham_run(
        doc_findings(thu_muc / "findings.json"),
        gt_path=gt_path,
        spec_path=_dac_ta(o.app, goc),
        ban=o.ban,
        # Skill mà run này **thật sự** nạp. Thiếu nó thì `cham_run` trả `lop_khong_day=()` và bảng
        # đọc hai ô `no_skills` cùng `minimal` thành "agent kém" trong khi sự thật là không ai dạy.
        skills=_skills_cua_meta(run),
        # Lý do dừng, để một ô ma trận gộp một lần chạy bị cắt vẫn mang cảnh báo của nó.
        stop_reason=str(run.get("stop_reason")) if run.get("stop_reason") else None,
    )
    return mot_lan_tu_run_json(run, cham, gt_sha256=_van_tay_dap_an(gt_path))


def _van_tay_dap_an(gt_path: Path) -> str | None:
    """Sha256 **16 ký tự đầu** của file đáp án. `None` khi không đọc được.

    `None` chứ một chuỗi rỗng hay một lần ném: hàm này chạy trong vòng lặp ma trận, và một ma trận
    đã chạy mười mấy giờ thì không được chết vì phép đo phụ của chính nó. Phía đọc coi `None` là
    "không biết" và cảnh báo, giống hệt đường của `code_sha256`.
    """
    try:
        return hashlib.sha256(gt_path.read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def _skills_cua_meta(run: dict[str, Any]) -> tuple[str, ...] | None:
    """Skill của một run, đọc từ `run.json["meta"]`. `None` khi run không khai trường đó.

    `None` chứ `()`: một run cũ không khai `skills` thì coi nó là "nạp 0 skill" sẽ làm bộ chấm báo
    **mọi** lớp là không được dạy, tức sai theo chiều ngược. Cùng lý lẽ với
    `eval.cham._skills_cua_run`.
    """
    raw = (run.get("meta") or {}).get("skills")
    if not isinstance(raw, list):
        return None
    return tuple(str(x) for x in raw if not str(x).startswith("frameworks/"))


def mot_lan_tu_run_json(
    run: dict[str, Any], cham: KetQuaCham, *, gt_sha256: str | None = None
) -> MotLan:
    """Ánh xạ `run.json` đã đọc thành một `MotLan`.

    **Tách ra khỏi `lam_chay_mot_lan` ngày 05/10/2026, và lý do là một phép kiểm xanh giả.** Phần
    ánh xạ này trước đó nằm inline sau một lời gọi `subprocess`, nên phép kiểm duy nhất chạm tới
    nó phải dựng `MotLan` **bằng tay**. Bản đầu của `TestMotBanCodeChoCaMaTran` làm đúng thế và
    nhồi `code_sha256` vào `MotLan.run`, một hình dạng mà hàm này **không bao giờ** sinh ra vì nó
    lọc `run` chỉ giữ số. Phép kiểm xanh trong khi tính chất thì vỡ, và một lượt review context
    sạch mới tìm ra. Tách hàm làm cách đúng rẻ hơn cách sai.
    """
    # Phẳng hoá `usage` để `tong_hop_o` gộp được, cộng `turns` và `stop_reason` ở mức ngoài.
    so: dict[str, Any] = {k: v for k, v in (run.get("usage") or {}).items()}
    so["tool_calls_ghi_so"] = run.get("tool_calls_ghi_so")
    # `complete` nói một lần chạy có thoát bình thường hay không, tức `stop_reason == "done"`.
    # **Không** phải "dừng vì cạn tài nguyên", và bản trước của chú thích này viết thế: đo trên 15
    # run ngày 05/10/2026 thì chưa run nào chạm trần nào, cao nhất 75 phần trăm ngân sách request
    # và 44 phần trăm trần lượt, còn lần duy nhất `complete=false` thì chết vì **hạn mức phiên của
    # tài khoản**, một thứ ngoài run. Độ phủ thì đọc `do_phu_thao_tac` của cùng bảng này. Giữ
    # nó dưới dạng số để `tong_hop_o` gộp được, và tên nói rõ nó là một tỷ lệ chứ một cờ: một ô
    # `ty_le_hoan_tat` bằng 0,67 nghĩa là một trong ba lần dùng hết ngân sách, và chuyện đó phải
    # đọc được từ bảng chứ phải mở từng `run.json`.
    so["ty_le_hoan_tat"] = 1 if run.get("complete") else 0
    ma_code = (run.get("meta") or {}).get("code_sha256")
    return MotLan(
        cham=cham,
        run={k: v for k, v in so.items() if isinstance(v, int | float) and not isinstance(v, bool)},
        # Đi bằng **trường riêng**, không qua `run`: dòng ngay trên lọc `run` chỉ giữ số, nên một
        # chuỗi đi qua đó sẽ bị bỏ im lặng. Đó đúng là bug của bản đầu.
        code_sha256=str(ma_code) if isinstance(ma_code, str) and ma_code else None,
        # Giữ **nguyên** meta chứ lọc theo kiểu: `lech_giua_cac_o` so cả chuỗi, cả số và cả list,
        # và đúng cái bug của `code_sha256` ngày 05/10/2026 là một chuỗi bị một bộ lọc số bỏ im
        # lặng. Không lặp lại chỗ đó.
        meta_bat_bien=dict(run.get("meta") or {}),
        gt_sha256=gt_sha256,
    )


def lam_chay_mot_lan(
    *,
    goc: Path,
    backend: str,
    script_theo_app: dict[str, str],
    dung_muc_tieu: bool,
    dung_mot_lan_moi_o: bool = False,
    tieu_tap_giu_kin: bool = False,
) -> Any:
    """Dựng lời gọi một lần chạy, đã gắn sẵn tham số.

    Tách thành một hàm riêng **chỉ để test được việc nối dây**. Lý do, 04/10/2026: bản đầu dựng
    `functools.partial` ngay trong `_main` và tôi quên truyền `dung_muc_tieu`, nên cờ dòng lệnh
    được nhận mà không làm gì, và ma trận chạy trên bản sai với **0 lần hỏng**. Một cờ bị bỏ qua
    lặng lẽ là loại hỏng không phép kiểm nào đang có bắt được, vì cả hai đầu dây đều đúng, chỉ
    chỗ nối là thiếu. Xem `tests/test_ma_tran.py::TestNoiDayCoDongLenh`.
    """
    import functools

    return functools.partial(
        chay_bang_cli,
        goc=goc,
        backend=backend,
        script_theo_app=script_theo_app,
        dung_muc_tieu=dung_muc_tieu,
        dung_mot_lan_moi_o=dung_mot_lan_moi_o,
        tieu_tap_giu_kin=tieu_tap_giu_kin,
    )


def _main(argv: list[str]) -> int:
    """Chạy ma trận từ dòng lệnh.

        python -m eval.ma_tran --app vampi --cau-hinh full --cau-hinh no_tools \\
            --so-lan 3 --backend scripted --script eval/scripts/vampi_bola_password.json \\
            --ra runs/ma-tran-thu

    **Mặc định `--backend scripted`**, đúng luật "Không chạy run thật nếu không được bảo" của
    `CLAUDE.md`. Với `scripted` thì cả ma trận không tốn một token nào, và nó vẫn chứng minh được
    phần mà ô tuần 5 làn C đòi: harness chạy lặp được, chấm được, và xuất bảng được.
    """
    import argparse

    p = argparse.ArgumentParser(description="Chay ma tran do dac: app nhan cau hinh nhan lan lap")
    p.add_argument("--app", action="append", required=True, choices=sorted(DANH_SACH_SPEC))
    p.add_argument("--cau-hinh", action="append", required=True, dest="cau_hinh")
    p.add_argument("--ban", default=Ban.CO_LO_HONG.value, choices=[b.value for b in Ban])
    p.add_argument("--so-lan", type=int, default=3, dest="so_lan")
    p.add_argument("--backend", default="scripted", choices=["scripted", "agent_sdk"])
    # Mỗi app một kịch bản, nên cờ này nhận `app=duong_dan` và lặp được. Một kịch bản dùng chung
    # cho ba app là không thể: nó gọi `operation_key` và đường dẫn của một app cụ thể.
    p.add_argument(
        "--script",
        action="append",
        default=None,
        help="Kich ban cho backend scripted, dang app=duong/dan.json, lap lai cho tung app",
    )
    # **Mặc định LÀ dựng mục tiêu**, phải khai tường minh để tắt. Đổi chiều ngày 04/10/2026 sau
    # một bug của chính tôi: bản đầu có cờ dạng bật và tôi quên truyền nó vào `functools.partial`,
    # nên cờ **được nhận và không làm gì**. Ma trận chạy trên bản `da_va` còn bộ chấm chấm theo
    # `co_lo_hong`, và nó báo **0 lần hỏng**. Một ma trận không dựng mục tiêu là một ma trận đo
    # một bản **không biết là bản nào**, nên mặc định phải là chiều an toàn.
    p.add_argument(
        "--tiep-tuc",
        action="store_true",
        dest="tiep_tuc",
        help="Bo qua nhung lan da chay xong trong --ra. Dung khi chay lai mot ma tran da do: mot "
        "luot day du ton 10,4 gio va 0,50 han muc tuan, nen chay lai tu dau la dot lai tat ca",
    )
    p.add_argument(
        "--khong-dung-som",
        action="store_true",
        dest="khong_dung_som",
        help="KHONG dung ca ma tran sau 3 lan hong lien tiep. Mac dinh LA dung, vi hong lien tiep "
        "gan nhu luon la han muc can hoac muc tieu chet, va chay tiep khong tao them du lieu nao",
    )
    p.add_argument(
        "--khong-dung-muc-tieu",
        action="store_true",
        dest="khong_dung_muc_tieu",
        help="KHONG dung muc tieu truoc moi lan lap. Chi dung khi da tu dung dung ban o dung "
        "base_url, vi mot ma tran khong dung muc tieu do mot ban khong biet la ban nao",
    )
    p.add_argument(
        "--dung-mot-lan-moi-o",
        action="store_true",
        dest="dung_mot_lan_moi_o",
        help="Dung lai muc tieu MOT LAN moi o thay vi moi lan lap. **Danh doi phai khai**: cac "
        "lan lap cua mot o khong con doc lap nen dao dong nho hon that. Ly do no ton tai: dung lai "
        "crAPI mat vai phut moi lan, va ma tran 36 run mat hang gio chi de dung lai",
    )
    p.add_argument("--ra", required=True)
    # **Cổng tập giữ kín.** Thêm 11/10/2026 sau khi tôi tiêu một phần tập giữ kín, xem mục `[VỠ]`
    # cùng ngày trong `DECISIONS.md`.
    #
    # Đặt ở đây chứ ở `scripts/truoc_khi_chay.py`, và chỗ chọn này là nội dung chính: script kia chỉ
    # chạy khi ai đó gõ `make truoc-khi-chay`, nên một cổng ở đó là cổng không ai đi qua. Mọi ma
    # trận thì **bắt buộc** đi qua đây, và cổng E4 theo định nghĩa là một lượt chạy ma trận.
    p.add_argument(
        "--tieu-tap-giu-kin",
        action="store_true",
        dest="tieu_tap_giu_kin",
        help="Cho phep chay tren app thuoc TAP GIU KIN. Luat o docs/PLAN_CAI_THIEN.md:54: moi lan "
        "NHIN la mot lan TIEU, va no chi duoc chay MOT lan o cong E4. Phai go co nay tuong minh",
    )
    a = p.parse_args(argv)

    # Cổng này đứng **trước** mọi phép kiểm tham số khác, vì một lời nhắc về tập giữ kín đến sau
    # một thông báo "thieu --script" thì người gõ đã sửa cờ và chạy lại trước khi đọc nó.
    # **Chỉ chặn `agent_sdk`, không chặn `scripted`.** Sửa 11/10/2026 sau khi một lượt review
    # context sạch chỉ ra rằng cổng bản đầu làm chết `make check-matran-3app`, một đích **0 usd**
    # dùng `--backend scripted --khong-dung-muc-tieu`, có trong `README.md` và có trong bản giao.
    #
    # Ranh giới đúng: luật giữ kín nói về việc **chạy agent** trên tập giữ kín. Một lượt `scripted`
    # phát lại một kịch bản mà chính repo viết, nên `so_khop` của nó do kịch bản quyết chứ do model,
    # và nó không nói gì về năng lực agent. Chặn nó là chặn một thứ không rò gì, và một cổng chặn
    # oan là một cổng sẽ bị người sau dán cờ vượt vào Makefile cho xong.
    giu_kin = sorted(set(a.app) & APP_GIU_KIN) if a.backend == "agent_sdk" else []
    if giu_kin and not a.tieu_tap_giu_kin:
        print(
            "DUNG: " + ", ".join(giu_kin) + " thuoc TAP GIU KIN cua docs/PLAN_CAI_THIEN.md:54.\n"
            "Luat: 'KHONG duoc chay, khong duoc nhin' cho toi cong E4, va moi lan nhin la mot lan "
            "TIEU no.\n"
            "Chay som roi sua tiep la bien no thanh tap phat trien thu hai, va luc do khong con "
            "tap nao tra loi duoc cau 'co tong quat hoa khong'.\n"
            "Neu day dung la cong E4: go --tieu-tap-giu-kin, va ghi mot muc DECISIONS.md TRUOC khi "
            "chay.",
            file=__import__("sys").stderr,
        )
        return 2

    script_theo_app: dict[str, str] = {}
    for x in a.script or []:
        if "=" not in x:
            print(
                f"--script phai dang app=duong/dan.json, nhan {x!r}", file=__import__("sys").stderr
            )
            return 2
        k, v = x.split("=", 1)
        script_theo_app[k] = v
    if a.backend == "scripted":
        thieu = [app for app in a.app if app not in script_theo_app]
        if thieu:
            print(
                f"backend scripted can --script cho tung app, thieu: {thieu}",
                file=__import__("sys").stderr,
            )
            return 2
    if a.backend == "agent_sdk":
        # Một ma trận `agent_sdk` tiêu hạn mức thật. Không chặn, nhưng nói ra, vì `CLAUDE.md` đòi
        # run thật phải được yêu cầu rõ ràng và một cờ gõ nhầm không phải một yêu cầu rõ ràng.
        print(
            f"CANH BAO: backend agent_sdk nghia la {len(a.app) * len(a.cau_hinh) * a.so_lan} "
            f"run THAT, moi run ton han muc. Ctrl-C trong 5 giay de dung.",
            file=__import__("sys").stderr,
        )
        import time

        time.sleep(5)

    goc = Path(__file__).resolve().parent.parent
    o_list = [OMaTran(app=app, cau_hinh=ch, ban=Ban(a.ban)) for app in a.app for ch in a.cau_hinh]
    dung_muc_tieu = not a.khong_dung_muc_tieu
    try:
        ra = chay_ma_tran(
            o_list,
            so_lan=a.so_lan,
            chay_mot_lan=lam_chay_mot_lan(
                goc=goc,
                backend=a.backend,
                script_theo_app=script_theo_app,
                dung_muc_tieu=dung_muc_tieu,
                dung_mot_lan_moi_o=a.dung_mot_lan_moi_o,
                tieu_tap_giu_kin=a.tieu_tap_giu_kin,
            ),
            dung_mot_lan_moi_o=a.dung_mot_lan_moi_o,
            thu_muc=a.ra,
            tiep_tuc=a.tiep_tuc,
            doc_lai=doc_lai_neu_xong(goc),
            dung_sau_hong_lien_tiep=0 if a.khong_dung_som else DUNG_SAU_HONG_LIEN_TIEP,
        )
    finally:
        ha_muc_tieu(a.app, goc=goc, bat=dung_muc_tieu)
    print(bang(ra))
    hong = [x for r in ra for x in r.hong]
    if hong:
        print("\nLAN HONG:")
        for h in hong:
            print("  " + h)
    return 1 if hong else 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))


# App nào **có** bản đã vá. crAPI không có, chốt 30/09/2026: vá nó đòi sửa mã của upstream ở nhiều
# chỗ và nhóm chốt không làm. Đây là lý do mọi phép nhân "3 app nhân 2 bản" ra một con số **sai**.
CO_BAN_DA_VA = {"vampi": True, "expensr": True, "crapi": False}


def kich_co_ma_tran(
    cau_hinh: Sequence[str],
    app: Sequence[str] = tuple(sorted(DANH_SACH_SPEC)),
    ban: Sequence[Ban] = (Ban.CO_LO_HONG, Ban.DA_VA),
    so_lan: int = 3,
) -> tuple[int, str]:
    r"""Số ô của một ma trận, cộng **công thức** sinh ra nó. Dòng `S-21` của `docs/SOAT_STRIX.md`.

    **Vì sao hàm này tồn tại.** Con số "36 run" xuất hiện ở **51 chỗ** trong `*.md` của repo, đếm
    bằng

        grep -rc "36 run\|36 ô\|ma trận 36\|36 lần\|so 36\|đúng 36" --include='*.md' . \
            | grep -v vendor | grep -v ":0" | awk -F: '{s+=$2} END {print s}'

    Con số **49** ở bản trước của docstring này không kèm lệnh, và một lượt review context sạch đếm
    lại ra 52 bằng một lệnh khác. Hai con số khác nhau cho cùng một đại lượng vì **định nghĩa khác
    nhau**, đúng chuyện mà mục ngày 06/10/2026 trong `DECISIONS.md` nói về luật "mỗi con số kèm lệnh
    sinh ra nó": lệnh **là** định nghĩa. Nay con số đi kèm lệnh của nó. Gồm
    `CLAUDE.md`, `PROGRESS.md`, ba mục `docs/DIVERGENCE.md`, và phép tính hạn mức của hai phiên. Mà
    `docs/PLAN.md:228` cùng `:300` nói ma trận ablation sinh ra con số 36 **đã bị cắt**, và bảng
    lịch `:473` chỉ giao 18 run. Ba cách phân rã 36 cùng tồn tại trong repo và **không cái nào**
    khớp thực tế ba app.

    **Chỗ thật sự hỏng là dạng của con số, không phải giá trị của nó.** `main` của module này nhận
    `--app`, `--cau-hinh`, `--ban`, `--so-lan`, nên kích cỡ ma trận do **lúc gọi** quyết định, trong
    khi tài liệu nói một hằng. Một hằng trong văn xuôi ở 49 chỗ là 49 chỗ phải sửa tay mỗi lần trục
    nào đổi, và `docs/CONFORMANCE.md` đã dạy rằng ghi nhận bằng tay trôi về phía lạc quan.

    **Và phép nhân thẳng ra con số sai**, vì `Ban.DA_VA` không tồn tại cho crAPI. Hàm này trừ đúng
    những ô đó ra và nói nó đã trừ bao nhiêu.

    **Tôi KHÔNG chốt con số**, và lý do nằm trong chính plan: `docs/PLAN.md:310` nói mục 5.3 nằm
    trong đề cương đã nộp và "phải báo giảng viên trước khi cắt". Nên chọn 18, 30 hay 36 là chuyện
    của người học cộng giảng viên. Hàm này làm cho mọi lựa chọn đó thành **một lời gọi** thay vì 49
    lượt sửa tay. Xem mục `[ĐỀ XUẤT]` ngày 06/10/2026 trong `DECISIONS.md`.

    Trả về `(số ô, công thức đọc được)`. Công thức là thứ phải dán vào tài liệu, không phải con số.
    """
    co_ban = [b for b in ban]
    o = 0
    bo = 0
    for a in app:
        for b in co_ban:
            if b is Ban.DA_VA and not CO_BAN_DA_VA.get(a, True):
                bo += len(cau_hinh) * so_lan
                continue
            o += len(cau_hinh) * so_lan
    cong_thuc = (
        f"{len(cau_hinh)} cấu hình nhân {len(app)} app nhân {len(co_ban)} bản nhân {so_lan} lần = "
        f"{len(cau_hinh) * len(app) * len(co_ban) * so_lan}"
    )
    if bo:
        khong_va = sorted(a for a in app if not CO_BAN_DA_VA.get(a, True))
        cong_thuc += f", trừ {bo} ô bản `da_va` không tồn tại của {', '.join(khong_va)}, còn {o}"
    return o, cong_thuc


# **Ma trận đã chốt cho tuần 6-8, chốt 06/10/2026 theo uỷ quyền của người học.** Dòng `S-21`.
#
# Hai ma trận, không một. Lý do ở mục ngày 06/10/2026 trong `DECISIONS.md`, và tóm một dòng:
# cách này
# **không cắt** mục 5.3 của đề cương, nó hạ mục đó xuống `n=1`, nên nó không cần chuyện báo giảng
# viên mà `docs/PLAN.md:310` đòi khi cắt.
#
# Dùng nó thay cho một hằng "36" gõ tay ở 51 chỗ trong `*.md`. Đổi một trục là đổi một dòng
# ở đây, và
# `kich_co_ma_tran` in ra công thức để dán vào tài liệu.
CHINH_CAU_HINH: tuple[str, ...] = ("full", "no_tools")
CHINH_SO_LAN = 3
# Hai bản, trừ crAPI không có bản đã vá. `kich_co_ma_tran` tự trừ, xem `CO_BAN_DA_VA`.
CHINH_BAN: tuple[Ban, ...] = (Ban.CO_LO_HONG, Ban.DA_VA)

# Ma trận ablation prompt, **`n=1` và chỉ trên VAmPI**. Đây là chỗ giữ mục 5.3 sống.
#
# `n=1` nghĩa là **không có độ lệch chuẩn**, và module này đã trả `do_lech_chuan=None` chứ `0.0` cho
# trường hợp đó, nên bảng chương 5 nói đúng là chưa đo được độ phân tán. Đó là một hạn chế **khai
# được**, khác hẳn một trục bị cắt mà vẫn còn trong đề cương đã nộp.
#
# Chỉ VAmPI vì nó là app nhỏ nhất và rẻ nhất, và vì trục đang đo là trục **prompt** chứ trục app.
ABLATION_CAU_HINH: tuple[str, ...] = ("full", "no_differential", "no_skills", "minimal")
ABLATION_APP: tuple[str, ...] = ("vampi",)
ABLATION_SO_LAN = 1
ABLATION_BAN: tuple[Ban, ...] = (Ban.CO_LO_HONG,)


def kich_co_da_chot() -> tuple[int, str]:
    """Tổng số ô của ma trận **chương 5** đã chốt, cộng công thức đọc được. Dán vào tài liệu.

    **Con số này KHÔNG đếm ma trận ablation khối, chốt 07/10/2026, người học uỷ quyền.** Repo có
    hai ma trận khác mục đích, và lẫn chúng vào nhau đã làm một lượt review báo sai một lần:

    1. **Ma trận chương 5**, đúng cái hàm này đếm: 30 ô chính ở `n=3` cộng 4 ô ablation ở `n=1`,
       tổng 34. Nó phục vụ mục kiểm chứng 2 và 3 của `docs/PLAN.md`
    2. **Ma trận ablation khối**, `runs/ablation-khoi` và `runs/n3-va-kho-sach`: 1 mốc `full` cộng
       11 ô gỡ một khối. Nó phục vụ `docs/CLAIM_KHOI.md`, tức kiểm 11 claim mà các khối prompt tự
       nói về mình. Nó **không** vào bảng chương 5 và không được đếm ở đây

    Giữ hai cái tách nhau vì gộp lại là đổi lịch: trục ablation của chương 5 tăng gấp ba thì phép
    tính hạn mức trong `PROGRESS.md` phải làm lại. Xem mục `[ĐỀ XUẤT]` ngày 07/10/2026 "Ma trận
    chốt 34 ô với 4 ô ablation, phiên này chạy 12" trong `DECISIONS.md`.
    """
    n1, ct1 = kich_co_ma_tran(CHINH_CAU_HINH, ban=CHINH_BAN, so_lan=CHINH_SO_LAN)
    n2, ct2 = kich_co_ma_tran(
        ABLATION_CAU_HINH, app=ABLATION_APP, ban=ABLATION_BAN, so_lan=ABLATION_SO_LAN
    )
    return n1 + n2, f"chính: {ct1}. Ablation n=1: {ct2}. Tổng **{n1 + n2}** ô"
