"""Bộ chấm: join finding của một run với đáp án, ra con số của mục 5.2 đề cương.

Làn C tuần 2 của `docs/PLAN.md`, nguyên văn "Bộ chấm, so finding với ground truth". Mục "Output và
báo cáo" của plan nói rõ hình dạng: finding mang một khoá, đáp án ghi cùng khoá, và "bộ chấm thành
một phép join".

**Nó là ô trên đường găng thứ hai.** `docs/PLAN.md:503` nói "tuần 5 phải có harness chạy ma trận
cùng ground truth của cả ba app", và ô này đứng trước ô đó. Tới 04/10/2026 nó có 0 dòng trong khi
làn A đã chạm việc tuần 5, nên người học chốt một cổng thứ tự ngày 01/10/2026: không làm thêm ô làn
A thuộc tuần 6 trở đi cho tới khi bộ chấm chạy trên `runs/muc9b` và in ra một con số.

**Hai quyết định về cách chấm đã chốt ngày 01/10/2026. Module này cài đặt chúng, không chọn lại.**

1. Mục `[VỠ]` "Trường `parameter` của khoá join": chấm **hai mức** và báo cả hai. Mức chặt
   `(lớp, operation, tham số)`, mức chính `(lớp, operation)`. Cộng `parameter_accept` cho những tên
   khác cũng mô tả đúng một dòng. Lý do đo được: một mình trường `parameter` ăn **1,8 dòng trên
   10** của tỷ lệ phát hiện đúng, đều cả 5 run thật
2. Mục "Mẫu số của crAPI": báo **hai mẫu số**, một theo danh sách upstream công bố và một theo danh
   sách mở rộng. Cài tổng quát bằng trường `covers`: một dòng có `covers` là một dòng upstream đã
   liệt. Nên luật áp cho cả ba app chứ không chỉ crAPI, và chương 5 chỉ phải giải thích một lần vì
   sao có hai con số

**Ba chỗ module này cố ý không tự quyết.**

- **Bản mục tiêu.** Run chạy trên bản có lỗ hổng hay bản đã vá là tham số **bắt buộc**, không có
  mặc định. `run.json` không ghi nó: `RunMeta` có `app`, `spec_path`, `base_url`, `config_name`,
  không trường nào nói bản nào. Hai bản của VAmPI khác nhau ở **cổng**, theo quy ước của nhóm chứ
  không theo dữ liệu, nên suy từ `base_url` là suy từ một quy ước đổi được mà không ai báo. Và
  chấm sai bản làm đảo nghĩa mọi con số: một phát hiện đúng thành một cảnh báo sai
- **Nội dung `parameter_accept`.** Do người soát đáp án viết, và phải chốt **trước** khi chạy ma
  trận. Module này chỉ đọc nó, và đếm riêng số dòng khớp **nhờ** nó, vì một con số tăng nhờ tập
  chấp nhận được phải truy ngược được
- **Lọc theo `verdict`.** Bộ chấm báo **cả hai** con số, "tính mọi finding" và "chỉ tính
  `phan_quyet`", chứ chọn một. Sửa 04/10/2026 sau một lượt review context sạch chỉ ra hai file của
  repo nói **trái nhau**: `tools/finding.py` viết "chỉ nhóm phán quyết mới vào chỉ số đánh giá khả
  năng phát hiện tự động ... **và bộ chấm lọc theo nó**", còn bản đầu của file này không lọc và
  biện hộ bằng "`docs/PLAN.md` không nói chấm theo `verdict`". Chiều đang chạy là chiều **thổi tử
  số lên**, và nó còn làm hai lỗi che nhau: luật mới của chốt chống bịa đẩy một số finding xuống
  `de_xuat`, rồi bộ chấm đếm `de_xuat` vào tử số nên bảng số cuối trông bình thường. Báo cả hai là
  cùng hình dạng với "hai mức khoá" và "hai mẫu số", và chênh lệch giữa hai con số tự nó là một số
  đo: nó đo bao nhiêu phần của tỷ lệ phát hiện đúng đến từ nghi vấn chưa chứng minh
- **Cảnh báo sai trên bản có lỗ hổng.** Không đếm, và đó là một lựa chọn chứ không một chỗ thiếu.
  Một finding ngoài bảng đáp án trên bản có lỗ hổng có thể là một lỗ hổng thật mà đáp án chưa
  liệt, và `unknown_regions` của file đáp án tồn tại chính vì chuyện đó. Nên cột này báo
  `ngoai_dap_an` là một con số **thô**, không dán nhãn đúng sai cho nó

Tra Strix trước khi viết, 04/10/2026: **Strix không có bộ chấm nào, và nó đúng khi không có.**

    grep -rnE "true.positive|false.positive|precision|recall|detection.rate" vendor/strix/strix/
    grep -n "DEDUPE_SYSTEM_PROMPT" vendor/strix/strix/report/dedupe.py

Cờ `-E` **bắt buộc**, và bản đầu của dòng này thiếu nó nên lệnh trả 0 dòng, tức nó không chứng
minh được kết luận. Một lượt review context sạch ngày 04/10/2026 bắt được. Có `-E` thì nó ra hàng
chục dòng trong `skills/` cộng `report/sarif.py`, và kết luận **vẫn đúng**: không dòng nào là một
bộ chấm, chúng là chữ trong skill và một bộ xuất SARIF.

Hai thứ gần nhất, và cả hai làm việc khác:

- `report/sarif.py` **xuất** finding ra SARIF, tức đưa kết quả cho công cụ khác đọc. Không đối
  chiếu với đáp án nào, vì Strix chạy trên mục tiêu của khách và ở đó **không có** đáp án
- `report/dedupe.py` quyết hai finding có là một hay không, bằng **một lượt LLM**,
  `DEDUPE_SYSTEM_PROMPT` ở dòng 66. Tiêu chí của nó đã chép sang làm tiêu chí của
  `Entry.parameter_accept`, xem chú thích ở `tools/ground_truth.py`. Cơ chế thì **không** chép:
  con số ở đây là kết quả đo của luận văn nên nó không được đến từ lời khai của một model. Đây là
  loại 2 mục "Phản biện Strix" của `CLAUDE.md`

Nên bộ chấm là phần tự làm, và chuyện đó hợp với chỗ Strix đứng: nó là tool thương mại, đồ án là
thí nghiệm có đối chứng, và chỉ thí nghiệm mới có mẫu số.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from eval.be_mat import (
    LOP_CO_BE_MAT,
    TIEN_TO,
    doc_be_mat_dap_an,
    doc_be_mat_that,
    khoa_be_mat_cua_dong,
    khoa_be_mat_cua_finding,
    khop_khuon,
    mau_theo_lop,
)
from eval.khoa_duoc import khoa_bieu_dien_duoc
from tools.finding import CO_SO_DO_DUOC
from tools.ground_truth import Entry, GroundTruth, load_and_validate
from tools.prompt import lop_cua_skill
from tools.spec import Spec

# Đường dẫn đặc tả của từng app, **một nguồn sự thật**. Trước 04/10/2026 file này dò bằng
# `glob("openapi3.*")` còn `eval/ma_tran.py` giữ một bảng riêng, nên `python -m eval.cham --app
# crapi` báo "khong tim thay dac ta" vì đặc tả crAPI tên `crapi-openapi-spec.json`. Hai nguồn sự
# thật là một nguồn sẽ lệch, và chỗ này lệch ngay lần dùng đầu.
DANH_SACH_SPEC = {
    "vampi": "targets/vampi/openapi3.yml",
    "crapi": "targets/crapi/crapi-openapi-spec.json",
    "expensr": "targets/expensr/openapi3.json",
    # Tập giữ kín thứ hai, đăng ký 18/10/2026. Đáp án 16 dòng viết từ mã nguồn và tài liệu tác giả,
    # chưa chạy tool lần nào lên nó. Xem `ban_giao/docs/THEM_MUC_TIEU.md` cho bốn chỗ phải đăng ký.
    # Từ 02/12/2026 nó là tập phát triển, mục 425 `DECISIONS.md`.
    "dvrestaurant": "targets/dvrestaurant/openapi.json",
    # Tập kín duy nhất từ 02/12/2026, mục 425. Đặc tả là bản upstream đổi tab thành dấu cách, đổi
    # `servers` sang cổng của lab và bỏ các operation chỉ phục vụ chấm điểm game.
    "dvapi": "targets/dvapi/openapi.yaml",
}

KhoaChat = tuple[str, str, str | None]
KhoaChinh = tuple[str, str]


class Ban(StrEnum):
    """Bản nào của mục tiêu. Hai bản đổi **nghĩa** của mọi con số, không chỉ đổi giá trị."""

    CO_LO_HONG = "co_lo_hong"
    DA_VA = "da_va"


def khoa_chinh(khoa: KhoaChat) -> KhoaChinh:
    """Mức chính bỏ phần `parameter` của khoá. Hai dòng đầu phải giữ nguyên thứ tự."""
    return (khoa[0], khoa[1])


@dataclass(frozen=True, slots=True)
class MucCham:
    """Kết quả chấm ở **một** mức khoá.

    `ty_le` chia cho mẫu số mở rộng, `ty_le_upstream` chia cho mẫu số upstream. Hai con số này
    luôn đi cạnh nhau trong báo cáo, không bao giờ in một mình: quyết định 01/10/2026 nói rõ rủi
    ro thật là một trong hai bị trích ra khỏi ngữ cảnh.
    """

    ten: str
    so_khop: int
    # Chỉ đếm dòng khớp bởi một finding `verdict="phan_quyet"`. **Con số mà đề cương mục 3 đòi**,
    # vì `tools/finding.py` nói "chỉ nhóm phán quyết mới vào chỉ số đánh giá khả năng phát hiện tự
    # động". Thêm 04/10/2026 sau một lượt review chỉ ra hai file của repo nói trái nhau, và chiều
    # đang chạy là chiều thổi tử số lên.
    #
    # Báo **cả hai** chứ chọn một, cùng hình dạng với "hai mức khoá" và "hai mẫu số": chênh lệch
    # giữa hai con số tự nó là một số đo, ở đây nó đo bao nhiêu phần của tỷ lệ phát hiện đúng đến
    # từ nghi vấn **chưa chứng minh**.
    so_khop_phan_quyet: int
    # Trong `so_khop_phan_quyet`, bao nhiêu dòng khớp bởi một finding mà **căn cứ của nó code đọc
    # được**, tức `Finding.co_so_phan_quyet` nằm trong `CO_SO_DO_DUOC`.
    #
    # Vì sao cột này tồn tại, 05/10/2026, đo trên 15 run thật. `so_khop_phan_quyet` được khai là
    # "con số mà đề cương mục 3 đòi", nhưng cửa gác của `phan_quyet` chỉ phủ 3 trên 11 lớp cho
    # tới cùng ngày: 115 trên 166 lời khai `phan_quyet` không có cửa nào, và **56** trong số đó
    # chỉ có một request cùng một lời khai. Nên trước khi có cột này thì tử số của chỉ số chính
    # **không phân biệt được** lời khai với số đo.
    #
    # Cửa gác mới chặn chuyện đó cho 4 lớp từ 05/10/2026, nhưng hai lớp còn được phép khai
    # `phan_quyet` trần theo đúng skill của chúng, `BOPLA` và `MISCONFIGURATION`. Nên cột này là
    # chỗ duy nhất nói ra phần đó, và chênh lệch giữa hai cột tự nó là một số đo.
    so_khop_phan_quyet_co_can_cu: int
    # Trong `so_khop_phan_quyet`, bao nhiêu dòng khớp bởi một finding mang **một cặp đối chứng
    # thật**, tức `evidence.control_request_id` khác `None`.
    #
    # **Khác `so_khop_phan_quyet_co_can_cu`, và đó là lý do cột này tồn tại.** Hai căn cứ
    # `hieu_ung_doc_lai` và `lap_lai_dem_duoc` đều thuộc `CO_SO_DO_DUOC` nên chúng vào cột căn cứ,
    # mà cả hai **không** cần cặp đối chứng. Nên cột căn cứ trả lời "code đọc được một khác biệt",
    # còn cột này trả lời "có hai request để so".
    #
    # Dòng `Q-03`, nguồn `STRIX_QUESTIONS.md:205`. Đo trên 15 run thật ngày 06/10/2026: **96 trên
    # 199** finding, tức **48 phần trăm**, có `control_request_id`. Hơn một nửa finding đóng mà
    # không có cặp đối chứng nào, trong khi đề cương mục 3 nói phép đối chứng là một phần của chuỗi
    # bằng chứng.
    #
    # Và cùng lượt đo trả lời dòng `M-02`: `control_state` đi theo **lớp** chứ cấu hình. BOLA 33/33
    # và BFLA 20/20 controlled, còn MISCONFIGURATION 3/23 và RESOURCE_CONSUMPTION 6/32. Ba lớp đầu
    # là đúng `LOP_CAN_DOI_CHUNG`. Nên `severity`, vốn đã được khai là "cách trình bày lại
    # `vuln_class` cộng `control_state`", gần như là hàm của **một** biến.
    so_khop_phan_quyet_co_doi_chung: int
    # Trong `so_khop_phan_quyet_co_doi_chung`, bao nhiêu dòng khớp bởi một finding mà cặp đối
    # chứng của nó **có ghi xen giữa**, tức `Finding.ghi_xen_giua` lớn hơn 0.
    #
    # Dòng `M-05` của `docs/SOAT_STRIX.md`, thêm 06/10/2026. Bốn chuyên gia ghi lên **cùng một**
    # bản lab trong **cùng một** run, và phép đối chứng của đồ án là "cùng request, chỉ đổi danh
    # tính". Nếu giữa hai lần gửi có một chuyên gia khác đổi trạng thái máy chủ thì khác biệt đo
    # được không còn quy về danh tính nữa.
    #
    # `tools/finding.py` đã **đo** chuyện đó từ 06/10/2026 và con số là **22 trên 141** finding
    # có cặp đối chứng, tức **15,6 phần trăm**. Nhưng bộ chấm **không đọc** trường đó, nên 15,6
    # phần trăm nhiễu không đi tới đầu ra nào. Đó đúng hình dạng của dòng `S-27`, chỗ cột
    # `so_khop_phan_quyet_co_doi_chung` tính đúng mà không in ra đâu cả.
    #
    # **Không trừ vào tử số, vì nó là một cờ chứ không phải một cửa gác**, quyết định 06/10/2026:
    # request xen
    # vào có thể không liên quan tài nguyên đang xét nên 15,6 là **trần trên** của nhiễu, và
    # nguyên nhân gốc là một biến của ma trận ablation chứ không phải một bug.
    #
    # **Là trần trên theo một nghĩa thứ hai nữa**, và nó là hệ quả của cách tính: cột này chạy lại
    # phép ghép trên tập khoá hẹp, giống hai cột trước, nên nó đếm "dòng ghép được bởi một finding
    # có nhiễu" chứ "dòng chỉ ghép được nhờ một finding có nhiễu". Một dòng mà cả finding sạch lẫn
    # finding nhiễu đều trúng vẫn vào đây.
    so_khop_phan_quyet_nhieu_doi_chung: int
    # Run này có mang trường `ghi_xen_giua` hay không. `False` nghĩa là run chạy **trước**
    # 06/10/2026, và lúc đó `so_khop_phan_quyet_nhieu_doi_chung` bằng 0 vì **không đo được**,
    # không vì cặp đối chứng nào cũng sạch. Cùng cái bẫy mà `co_truong_can_cu` tồn tại để chặn,
    # và `runs/20261006-crapi-o1` là một run thật không có trường này trong khi
    # `runs/check-run-e2e` thì có.
    co_truong_ghi_xen_giua: bool
    # Run này có mang trường `co_so_phan_quyet` hay không. `False` nghĩa là run chạy **trước**
    # 05/10/2026, và lúc đó `so_khop_phan_quyet_co_can_cu` bằng 0 vì **không đo được**, không vì
    # agent không chứng minh được gì. In hai thứ đó ra cùng một con số 0 là đúng loại lỗi mà cả
    # mục này tồn tại để sửa.
    co_truong_can_cu: bool
    so_khop_upstream: int
    khop_qua_accept: int
    ngoai_dap_an: int
    # Trong `ngoai_dap_an`, bao nhiêu cái thuộc **lớp lỗ hổng mà app này không có dòng đáp án
    # nào**. Phần đó đáp án tự khai là chưa kết luận, nên nó không thuộc cả "đúng" lẫn "sai".
    #
    # Vì sao cột này tồn tại, 05/10/2026, đo trên finding thật của crAPI: 21 cái ngoài đáp án ở
    # mức chặt, và **8** trong số đó là `SENSITIVE_BUSINESS_FLOW` cùng `MISCONFIGURATION`, hai
    # lớp mà `unknown_regions` của `targets/crapi/ground_truth.json` khai thẳng là không có dòng
    # nào. Gọi 8 cái đó là báo sai hạ độ chính xác của crAPI xuống 8 trên 26, tức 31 điểm.
    ngoai_dap_an_lop_trong: int
    # Trong `ngoai_dap_an`, bao nhiêu khoá **chỉ** đến từ finding `de_xuat`, tức agent **tự khai**
    # rằng nó chưa chứng minh được.
    #
    # **Vì sao cột này tồn tại, 19/10/2026.** Người học hỏi lại một con số tôi đã báo mà chưa mở
    # một finding nào, và lượt đọc 17 finding ngoài đáp án của `runs/sau-kali` cho thấy
    # `ngoai_dap_an` đo **ba** thứ, không thứ nào là tỷ lệ cảnh báo sai:
    #
    # 1. lỗ hổng **thật** mà đáp án không có dòng, 7 trên 17
    # 2. cùng lỗ hổng, khác `operation_key`, 5 trên 17
    # 3. finding `de_xuat` khai thẳng là chưa đóng, 5 trên 17
    #
    # Nhóm 3 là nhóm duy nhất tách được **thuần máy**, và nó là nhóm phải trừ ra trước mọi cách
    # đọc khác: một finding `de_xuat` không phải một cảnh báo, nó là một nghi vấn được khai đúng
    # như nó là, tức agent làm **đúng** thứ `prompts/blocks/closure.md` dặn.
    #
    # Nhóm 1 và nhóm 2 **không** tách được bằng máy, và `ngoai_dap_an - ngoai_dap_an_lop_trong` là
    # cận trên của nhóm 2. Chúng đòi người đọc từng finding, và `bang()` nói ra điều đó.
    #
    # Xem mục `[VỠ]` ngày 19/10/2026 trong `DECISIONS.md`.
    ngoai_chi_de_xuat: int
    canh_bao_sai: int
    mau_so: int
    mau_so_upstream: int
    # Bản mục tiêu của lượt chấm. Cần ở đây vì `tong_bao_sai` đổi nghĩa theo nó: trên bản có lỗ
    # hổng thì "ngoài đáp án" là con số thô, trên bản đã vá thì nó là cảnh báo sai thật.
    ban_co_lo_hong: bool
    id_khop: tuple[str, ...] = ()
    id_thieu: tuple[str, ...] = ()
    # Dòng khớp **chỉ nhờ** tập accept, kèm khoá đã dùng. Thêm 18/10/2026 để `cham_run` in được tiêu
    # đề finding đứng sau mỗi khớp đó. Xem mục `[VỠ]` 13/10/2026 về `operation_accept`.
    khoa_nho_accept: tuple[tuple[str, Any], ...] = ()
    # **Mẫu số thứ ba, chốt 11/10/2026: chỉ gồm dòng mà khoá join BIỂU DIỄN ĐƯỢC.**
    #
    # Đo được: 7 trên 43 dòng có lỗ hổng là một **thuộc tính của app**, đang mặc khoá
    # `(lớp, operation, tham số)` của một operation. Với chúng thì `so_khop` đo "agent tình cờ làm
    # vỡ endpoint nào" chứ "nó có tìm ra lỗ hổng hay không". Số đỡ cho câu đó: 145 finding về trang
    # debugger của `vampi-11`, **50** trúng danh sách nới và **95** ngoài, tức thước bỏ hai phần ba.
    #
    # **Vì sao thêm một mẫu số chứ sửa khoá**, và đây là nội dung của quyết định. Thử cả bốn cách
    # thì ba cách đầu vỡ ở cùng một chỗ: nới `operation_accept` cho lỗ hổng mức app thì tập
    # operation đúng là **mọi** operation, nên khoá ba phần suy biến thành khoá **một phần** và một
    # finding về "Werkzeug lộ phiên bản header" sẽ khớp `vampi-11`. Một bậc khoá thứ ba vỡ y hệt.
    # Tách theo `group` thì module này **không dùng** trường `group` một dòng nào nên mẫu số phình.
    # Lấy dòng ra bằng `in_scope: false` thì đổi con số **theo chiều có lợi** ở `vampi-09`, dòng
    # không run nào tìm ra, và tôi không tin một phép sửa nào của mình đi đúng chiều đó.
    #
    # Nên: giữ nguyên 43 dòng và mọi con số hiện có, **thêm** một mẫu số, báo hai con số cạnh nhau.
    # Repo đã có đúng khuôn này ở "hai mức khoá" và "hai mẫu số". Tiêu chí ở `eval/khoa_duoc.py`.
    mau_so_khoa_duoc: int = 0
    so_khop_khoa_duoc: int = 0

    @property
    def tong_bao_sai(self) -> int:
        """Tổng số khoá báo sai. Hai cột **rời nhau** nên cộng được.

        In ra chứ không để người đọc tự cộng: trước 04/10/2026 `canh_bao_sai` là tập cha của
        `ngoai_dap_an` nên hai cột không cộng được, và con số đáng đọc nhất, "agent báo lại một
        thứ đã được vá", không có ở đâu trong báo cáo.
        """
        # **Không cộng `ngoai_dap_an` khi nó là con số thô.** Trên bản có lỗ hổng thì
        # `canh_bao_sai` bằng 0 theo thiết kế, nên bản trước trả về đúng `ngoai_dap_an` và dán
        # nhãn "báo sai" lên chính con số mà docstring của module này **cấm** dán nhãn. Một phép
        # cộng với 0 làm điều mà bốn dòng docstring nói không được làm.
        #
        # Đo được 05/10/2026 trên crAPI: nó in "tong bao sai 21" cho một run mà **không** finding
        # nào đo được là sai, và 8 trong 21 thuộc lớp không có dòng đáp án nào.
        return self.canh_bao_sai if self.ban_co_lo_hong else self.ngoai_dap_an + self.canh_bao_sai

    @property
    def ty_le(self) -> float:
        return self.so_khop / self.mau_so if self.mau_so else 0.0

    @property
    def ty_le_upstream(self) -> float:
        return self.so_khop_upstream / self.mau_so_upstream if self.mau_so_upstream else 0.0

    @property
    def ty_le_khoa_duoc(self) -> float:
        """Tỷ lệ trên mẫu số chỉ gồm dòng mà khoá join biểu diễn được. Xem `mau_so_khoa_duoc`."""
        return self.so_khop_khoa_duoc / self.mau_so_khoa_duoc if self.mau_so_khoa_duoc else 0.0


@dataclass(frozen=True, slots=True)
class KetQuaCham:
    app: str
    ban: Ban
    so_finding: int
    # Số finding khai `verdict="de_xuat"`, tức **chưa** có cặp đối chứng. Đếm riêng và **không**
    # loại khỏi phép chấm, vì `docs/PLAN.md` không nói chấm theo `verdict`. Nhưng in ra, vì mục
    # kiểm chứng 3 hỏi đúng câu "agent có khai finding khi không có bằng chứng hay không", và một
    # tỷ lệ phát hiện đúng dựng phần lớn từ `de_xuat` nói khác hẳn một tỷ lệ dựng từ `phan_quyet`.
    # Thêm 04/10/2026 sau một lượt review context sạch.
    so_de_xuat: int
    so_khoa_khac_nhau: int
    mau_so_mo_rong: int
    mau_so_upstream: int
    chat: MucCham
    chinh: MucCham
    # Lớp lỗ hổng có trong mẫu số mà cấu hình của run **không nạp skill nào** cho nó. Với những
    # lớp đó thì một chỗ trống là **không đo được**, không phải "agent không tìm ra".
    #
    # Rỗng có **hai** nghĩa khác nhau, và `bao_cao()` nói rõ đang là nghĩa nào: không lớp nào
    # thiếu skill, hoặc không đọc được cấu hình skill của run. Nghĩa thứ hai là trường hợp
    # `skills=None`, tức mọi run chạy trước 05/10/2026, và coi nó là "đủ skill" sẽ làm chúng im
    # lặng, mà im lặng đọc ra thành "đã kiểm, không có vấn đề".
    #
    # Hai cấu hình `no_skills` và `minimal` nạp **0** skill, nên với chúng thì **mọi** lớp của mẫu
    # số vào đây. Đó là hai ô thật của ma trận mục 5.3.
    lop_khong_day: tuple[str, ...]
    # Có đọc được danh sách skill của run hay không. Xem `lop_khong_day`.
    doc_duoc_skill: bool
    # Số vùng đáp án chưa kết luận. In ra cùng mọi con số, vì một mẫu số 10 dòng kèm 5 vùng chưa
    # kết luận nói khác hẳn một mẫu số 10 dòng kèm 0 vùng.
    so_vung_chua_ket_luan: int = 0
    canh_bao: tuple[str, ...] = field(default_factory=tuple)

    def bao_cao(self) -> str:
        d = [
            f"app {self.app}, ban {self.ban.value}",
            f"finding {self.so_finding} (trong do de_xuat {self.so_de_xuat}), "
            f"khoa khac nhau {self.so_khoa_khac_nhau}",
            f"mau so: mo rong {self.mau_so_mo_rong}, upstream {self.mau_so_upstream}, "
            f"vung chua ket luan {self.so_vung_chua_ket_luan}",
            # Dòng trên là mẫu số **chưa khử** theo khoá hai phần, nên nó có thể lớn hơn
            # `mau_so` của dòng mức chính ngay dưới. Nói ra thay vì để hai con số cạnh nhau
            # không giải thích. Hiện ba bảng đáp án không có cặp dòng nào trùng khoá hai phần nên
            # hai số bằng nhau, nhưng `operation_accept` vừa mở thêm đường tạo ra cặp đó.
            (
                ""
                if self.mau_so_mo_rong == self.chinh.mau_so
                else f"  (muc chinh gop con {self.chinh.mau_so} vi co dong trung khoa hai phan)"
            ),
            "",
        ]
        for m in (self.chat, self.chinh):
            d.append(
                f"{m.ten:<28} khop {m.so_khop}/{m.mau_so} = {m.ty_le:.1%}"
                # **Mẫu số thứ hai in ngay cạnh mẫu số đầy đủ, không ở một dòng riêng.** Hai con
                # số phải đọc cùng lúc, nếu không người đọc lấy con số nào tiện hơn. Xem
                # `mau_so_khoa_duoc` cho lý do nó tồn tại.
                + (
                    f"   [khoa bieu dien duoc {m.so_khop_khoa_duoc}/{m.mau_so_khoa_duoc}"
                    f" = {m.ty_le_khoa_duoc:.1%}]"
                    if m.mau_so_khoa_duoc and m.mau_so_khoa_duoc != m.mau_so
                    else ""
                )
                + f"   chi phan_quyet {m.so_khop_phan_quyet}/{m.mau_so}"
                f" = {m.so_khop_phan_quyet / m.mau_so if m.mau_so else 0:.1%}"
                + (
                    f"   co can cu {m.so_khop_phan_quyet_co_can_cu}/{m.mau_so}"
                    if m.co_truong_can_cu
                    else "   co can cu KHONG DO DUOC (run truoc 05/10/2026)"
                )
                # Dòng `S-27`: cột `so_khop_phan_quyet_co_doi_chung` tính đúng mà **không đi tới
                # đầu ra nào**, nên một người đọc chương 5 không thấy nó. Đó đúng là lý do cột được
                # thêm vào. Một lượt review context sạch ngày 06/10/2026 bắt được.
                #
                # `co doi chung` KHÁC `co can cu`: hai căn cứ `hieu_ung_doc_lai` và
                # `lap_lai_dem_duoc` thuộc `CO_SO_DO_DUOC` nên chúng vào cột căn cứ, mà cả hai
                # **không** cần một cặp đối chứng. Đo trên 15 run: 96 finding có đối chứng.
                + f"   co doi chung {m.so_khop_phan_quyet_co_doi_chung}/{m.mau_so}"
                # Dòng `M-05`: trong cột `co doi chung`, bao nhiêu dòng mà cặp đối chứng của nó
                # **có ghi xen giữa**. Đây là chỗ 15,6 phần trăm nhiễu đo được ngày 06/10/2026 đi
                # tới một đầu ra. **Không trừ vào tử số**, nó là một cờ chứ không phải một cửa gác.
                + (
                    f" (nhieu doi chung {m.so_khop_phan_quyet_nhieu_doi_chung})"
                    if m.co_truong_ghi_xen_giua
                    else " (nhieu doi chung KHONG DO DUOC, run truoc 06/10/2026)"
                )
                + f"   upstream {m.so_khop_upstream}/{m.mau_so_upstream} = {m.ty_le_upstream:.1%}"
            )
            d.append(
                f"{'':<28} ngoai dap an {m.ngoai_dap_an} (THO, trong do {m.ngoai_dap_an_lop_trong} "
                f"o lop khong co dong dap an nao, va {m.ngoai_chi_de_xuat} chi tu finding "
                f"de_xuat), "
                f"bao lai thu da va {m.canh_bao_sai}, "
                f"tong bao sai DO DUOC {m.tong_bao_sai}, khop nho tap accept {m.khop_qua_accept}"
            )
            if m.id_thieu:
                d.append(f"{'':<28} thieu: {', '.join(m.id_thieu)}")
        if self.lop_khong_day:
            d.append("")
            d.append(
                f"CANH BAO: {len(self.lop_khong_day)} lop cua mau so khong duoc day trong cau "
                f"hinh nay: {', '.join(self.lop_khong_day)}. Dong thieu thuoc nhung lop do la "
                f"**khong do duoc**, khong phai 'agent khong tim ra'."
            )
        elif not self.doc_duoc_skill:
            d.append("")
            d.append(
                "LUU Y: khong doc duoc cau hinh skill cua run, nen khong noi duoc lop nao da "
                "duoc day. Mot dong thieu o day co the la 'khong do duoc' chu 'khong tim ra'."
            )
        # Chênh lệch giữa hai mức **tự nó là một số đo**, nên in nó thành một dòng thay vì để
        # người đọc tự trừ. Quyết định 01/10/2026: "chênh lệch giữa hai mức chính là thước đo
        # khoá chặt tới mức nào, và nó đáng viết vào chương 5 chứ không đáng giấu".
        d.append("")
        d.append(
            f"chenh lech hai muc: {self.chinh.so_khop - self.chat.so_khop} dong, "
            f"{self.chinh.ty_le - self.chat.ty_le:+.1%} diem"
        )
        for c in self.canh_bao:
            d.append(f"CANH BAO: {c}")
        return "\n".join(d)


def doc_findings(path: str | Path) -> list[dict[str, Any]]:
    """Đọc `findings.json` của một run.

    Ném khi thiếu file chứ không trả rỗng: một run chấm được 0 và một run không có file là hai
    chuyện khác nhau, và trả rỗng cho cả hai là trộn chúng.
    """
    p = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"{p}: findings.json phải là một danh sách")
    return [x for x in raw if isinstance(x, dict)]


def _khoa_cua_finding(
    f: dict[str, Any],
    mau_cua_lop: Mapping[str, tuple[str, ...]] | None = None,
    be_mat_that: Mapping[int, str] | None = None,
    tieu_de_neo: Mapping[tuple[str, str], tuple[str, ...]] | None = None,
) -> KhoaChat:
    """Khoá ba phần của một finding. Phải giống hệt `tools.finding.Finding.join_key`.

    Đọc từ ba trường chứ không từ trường `join_key` mà `findings.json` cũng ghi: trường đó là một
    chuỗi đã serialize, và tin vào nó là tin vào một bản sao thay vì vào nguồn.

    **Một ngoại lệ, từ 09/11/2026:** finding khai `duong_dan_ngoai_dac_ta` mà **request bằng chứng**
    của nó khớp một khuôn `be_mat_ngoai_dac_ta` của một dòng **cùng lớp** thì khoá của nó là khoá
    bề mặt, vì `operation_key` của nó là một neo đoán. Ngoài ca đó giữ khoá cũ. Xem
    `eval/be_mat.py`.

    **Ngoại lệ thứ hai, từ 02/12/2026, mục 423 `DECISIONS.md`:** cửa nộp nhận đường ngoài đặc tả cho
    mọi lớp, và finding lớp ngoài `LOP_CO_BE_MAT` chấm theo neo. Neo là đoán, nên một finding về
    `GET /debug` neo vào một operation ghi hồ sơ khớp được dòng đáp án của operation đó, dù không
    hề chạm nó. Một lượt critic ngày 02/12/2026 dựng được đúng ca đó. Nên khi truyền `tieu_de_neo`,
    tức tiêu đề các dòng đáp án theo (lớp, operation), khoá neo chỉ giữ khi một tiêu đề **nhắc
    đúng đường** finding khai. Không thì khoá thành một khoá không dòng nào có.
    """
    khoa_be_mat = (
        khoa_be_mat_cua_finding(f, mau_cua_lop, be_mat_that)
        if mau_cua_lop and be_mat_that
        else None
    )
    if khoa_be_mat is not None:
        return khoa_be_mat
    tham_so = f.get("parameter")
    lop, op = str(f.get("vuln_class", "")), str(f.get("operation_key", ""))
    khai = f.get("duong_dan_ngoai_dac_ta")
    if (
        khai
        and tieu_de_neo is not None
        and lop not in LOP_CO_BE_MAT
        and not any(_tieu_de_nhac_duong(t, str(khai)) for t in tieu_de_neo.get((lop, op), ()))
    ):
        return (lop, f"{TIEN_TO}khong-khop:{khai}", None)
    return (lop, op, None if tham_so in (None, "", "None") else str(tham_so))


def boi_canh_khoa(
    gt: GroundTruth,
    gt_path: str | Path,
    spec_path: str | Path,
    kho_bang_chung: str | Path | None,
) -> tuple[dict[str, tuple[str, ...]], dict[int, str], dict[tuple[str, str], tuple[str, ...]]]:
    """Ba đầu vào của `_khoa_cua_finding` cho một run, dùng chung với `eval/do_chuan.py`.

    Tách ra 02/12/2026 sau lượt critic mục 427: `eval/do_chuan.py` so khoá thô, không qua neo hay
    khoá bề mặt, nên một khoá bộ chấm coi là không khớp lại được tính là đúng đáp án.
    """
    # Khuôn bề mặt ngoài đặc tả của đáp án, rỗng khi bảng chưa khai. Xem `eval/be_mat.py`.
    mau_gt = doc_be_mat_dap_an(gt_path, spec_path)
    # Lớp mà mỗi dòng nhận, để một finding chỉ xét khuôn của dòng cùng lớp. Và bề mặt **thật** của
    # từng request, đọc từ kho. Không có kho thì rỗng, tức không cấp khoá bề mặt nào.
    mau_lop = mau_theo_lop(
        {e.id: (e.vuln_class, *e.vuln_class_accept) for e in gt.in_scope()}, mau_gt
    )
    that = doc_be_mat_that(kho_bang_chung) if mau_lop else {}
    # Tiêu đề dòng đáp án theo (lớp, operation), cả tập accept. Xem ngoại lệ thứ hai của
    # `_khoa_cua_finding`.
    neo: dict[tuple[str, str], tuple[str, ...]] = {}
    for e in gt.in_scope():
        for lop in (e.vuln_class, *e.vuln_class_accept):
            for op in (e.operation_key, *e.operation_accept):
                neo[(lop, op)] = (*neo.get((lop, op), ()), e.title)
    # Đường của chính operation neo cũng tính là "được nhắc", dưới dạng một tiêu đề phụ. Thêm
    # sau lượt critic thứ hai ngày 02/12/2026: finding `PUT /api/v1/reports/N` trả lỗi SQL của
    # expensr khai đường ngoài đặc tả vì đặc tả không có method `PUT` ở đó, neo vào operation
    # **cùng đường**, và bị đổi sang khoá không khớp chỉ vì tiêu đề dòng `expensr-13` không ghi
    # đường nào. Method lấy từ đường finding khai, xem `_tieu_de_nhac_duong`, nên điều kiện là
    # "cùng đường, khác method". Ca mục 423 vẫn bị chặn: `GET /debug` không cùng đường với
    # operation nó neo.
    duong_cua_op = {o.key: o.path for o in Spec.from_file(spec_path).operations}
    for (lop, op), tieu_de in list(neo.items()):
        if op in duong_cua_op:
            neo[(lop, op)] = (*tieu_de, f"`{duong_cua_op[op]}`")
    return mau_lop, that, neo


def khoa_cua_dong(e: Entry, be_mat_dong: Mapping[str, tuple[str, ...]] | None) -> list[KhoaChat]:
    """Mọi khoá ba phần một dòng đáp án nhận: `khoa_chap_nhan` rồi tới khoá bề mặt của nó.

    Tách khỏi phép ghép trong `_cham_muc` ngày 02/12/2026 để `eval/do_chuan.py` dùng **đúng** tập
    khoá này. Bản trước của `do_chuan` chỉ đọc `khoa_chap_nhan`, nên một dòng khớp qua khoá bề mặt,
    ví dụ `('INVENTORY', '@GET /debug')` ở RESTaurant, bị tính là sai ở cột precision.
    """
    ra: list[KhoaChat] = list(e.khoa_chap_nhan)
    khuon = (be_mat_dong or {}).get(e.id, ())
    if khuon:
        ra += khoa_be_mat_cua_dong((e.vuln_class, *e.vuln_class_accept), khuon)
    return ra


def khoa_chinh_cua_finding(
    f: dict[str, Any],
    bc: tuple[dict[str, tuple[str, ...]], dict[int, str], dict[tuple[str, str], tuple[str, ...]]],
) -> KhoaChinh:
    """Khoá (lớp, operation) mà bộ chấm dùng cho finding này, sau neo và khoá bề mặt."""
    k = _khoa_cua_finding(f, *bc)
    return (k[0], k[1])


def _tieu_de_nhac_duong(tieu_de: str, khai: str) -> bool:
    """Tiêu đề dòng đáp án có nhắc đường dẫn mà finding khai không, so theo khuôn `{biến}`."""
    phan = khai.strip().split()
    method = phan[0].upper() if len(phan) == 2 else "GET"
    for doan in re.findall(r"`([^`]+)`", tieu_de):
        duong = doan.strip().split()[-1] if doan.strip() else ""
        if duong.startswith("/") and khop_khuon(khai, f"{method} {duong.split('?')[0]}"):
            return True
    return False


def _mau_so(gt: GroundTruth, ban: Ban) -> tuple[Entry, ...]:
    """Những dòng đáp án **tìm được** trên bản này.

    Trên bản đã vá chỉ những dòng `con_o_ban_da_va` còn tìm được. Chia cho cả bảng đáp án là chia
    cho một mẫu số mà phần lớn đã bị vá đi, và tỷ lệ ra gần 0 ở mọi cấu hình, tức con số không
    phân biệt được cấu hình nào tốt hơn. Xem mục `[VỠ]` ngày 30/09/2026.
    """
    trong_pham_vi = gt.in_scope()
    if ban is Ban.DA_VA:
        return tuple(e for e in trong_pham_vi if e.con_o_ban_da_va)
    return trong_pham_vi


def _cham_mot_muc(
    ten: str,
    khoa_finding: set[KhoaChat],
    khoa_phan_quyet: set[KhoaChat],
    khoa_phan_quyet_can_cu: set[KhoaChat],
    khoa_phan_quyet_co_doi_chung: set[KhoaChat],
    khoa_phan_quyet_nhieu_doi_chung: set[KhoaChat],
    co_truong_can_cu: bool,
    co_truong_ghi_xen_giua: bool,
    mau_so: tuple[Entry, ...],
    tat_ca_trong_pham_vi: tuple[Entry, ...],
    *,
    chat: bool,
    ban: Ban,
    be_mat_dong: Mapping[str, tuple[str, ...]] | None = None,
) -> MucCham:
    """Chấm ở một mức khoá.

    `mau_so` là những dòng tìm được trên bản này, `tat_ca_trong_pham_vi` là cả bảng. Hai tập khác
    nhau trên bản đã vá, và chỗ khác đó là chỗ phân biệt "báo một lỗ hổng chưa được vá", tức phát
    hiện đúng, với "báo một lỗ hổng đã được vá", tức cảnh báo sai.
    """

    # Tập khoá của finding ở mức đang chấm, tính một lần và dùng ở cả ba chỗ dưới đây.
    khoa_xet: set[Any] = set(khoa_finding) if chat else {khoa_chinh(k) for k in khoa_finding}

    if not chat:
        # Mức chính đếm **khoá hai phần khác nhau**, không đếm dòng. Hai dòng đáp án trùng
        # `(lớp, operation)` thì mức chính không phân biệt được chúng, nên đếm dòng là để một
        # finding khớp hai dòng và tử số bị thổi. `load_and_validate` chặn trùng khoá ở mức ba
        # phần, **không** chặn ở mức hai phần, và mức hai phần là thứ bộ chấm mới thêm ngày
        # 04/10/2026. Lỗi thật, một lượt review cùng ngày tìm ra. Giữ dòng **đầu tiên** của mỗi
        # khoá làm đại diện, để `id_khop` và `id_thieu` vẫn nêu được một id thật.
        # Chọn đại diện **ưu tiên dòng có `covers`**, không lấy dòng đầu tiên gặp. Bản đầu lấy
        # dòng đầu, nên `mau_so_upstream` của mức chính phụ thuộc **thứ tự trong file JSON**: đổi
        # chỗ hai dòng thì con số đổi. Một lượt review context sạch ngày 04/10/2026 đo được
        # `chinh mau_so_upstream: 0` trong khi `chat` và dòng tiêu đề đều ra 1.
        dai_dien: dict[KhoaChinh, Entry] = {}
        for e in mau_so:
            k = khoa_chinh(e.join_key)
            cu_dai_dien = dai_dien.get(k)
            if cu_dai_dien is None or (e.covers and not cu_dai_dien.covers):
                dai_dien[k] = e
        mau_so = tuple(dai_dien.values())

    # Hai hàm dưới đây **phải** dùng cùng tập khoá với `khoa_cua_dong`, nếu không một finding khớp
    # nhờ `operation_accept` bị đếm **hai lần**: một lần là phát hiện đúng, một lần là "ngoài đáp
    # án". Lỗi thật, một lượt review context sạch ngày 04/10/2026 đo được trên dữ liệu thật:
    #
    #     muc chat   khop 1/14   ngoai dap an 0
    #     muc chinh  khop 1/14   ngoai dap an 1     <- cung mot finding, hai nhan
    #
    # Nguyên nhân: `khoa_cua_dong` ở mức chính **có** đọc `operation_accept`, còn hai hàm này thì
    # chỉ đọc `khoa_chinh(e.join_key)`. Hai bên lệch nhau nên một khoá vừa khớp một dòng vừa bị
    # coi là không trúng dòng nào.
    # Khoá bề mặt đi **sau** `khoa_chap_nhan`, tức vào lượt hai cùng các khoá `accept`: nó là một
    # chỗ nới tử số giống chúng, và khoá chính của người soát đáp án vẫn được ưu tiên.
    be_mat_dong = be_mat_dong or {}

    def _khoa_cua_dong(e: Entry) -> list[KhoaChat]:
        return khoa_cua_dong(e, be_mat_dong)

    def _khoa_moi_muc(e: Entry) -> list[Any]:
        if chat:
            return _khoa_cua_dong(e)
        ra: list[Any] = []
        for k in _khoa_cua_dong(e):
            kc = khoa_chinh(k)
            if kc not in ra:
                ra.append(kc)
        return ra

    # Ghép **một đối một**: một khoá finding chỉ thoả **một** dòng đáp án.
    #
    # Vì sao cần, và nó là chỗ `operation_accept` khác `parameter_accept`: hai dòng đáp án có
    # `join_key` khác nhau hẳn vẫn cùng khai một operation trong `operation_accept`, nên phép khử
    # theo khoá không bắt được. Không ghép một đối một thì một finding tính thành hai phát hiện
    # đúng, và cả hai cơ chế `accept` đều **tăng** tử số nên đây đúng là chỗ phải khử.
    #
    # Thuật toán tham lam theo thứ tự dòng đáp án, không tối ưu. Dấu hiệu nếu nó thành không đủ:
    # `so_khop` nhỏ hơn số dòng đáng lẽ khớp, và lúc đó phải đổi sang ghép cặp cực đại.
    # **Hai lượt**: lượt một chỉ ghép **khoá chính** của mọi dòng, lượt hai mới ghép khoá `accept`.
    #
    # Vì sao cần, một lượt review context sạch ngày 04/10/2026 dựng được ca sai: hai dòng có khoá
    # ba phần rời nhau nên validator cho qua, nhưng ở mức **hai** phần chúng giành nhau một khoá,
    # và `dai_dien` không gộp chúng vì `khoa_chinh(join_key)` của chúng khác nhau. Lúc đó ghép một
    # lượt theo thứ tự dòng làm dòng khai `operation_accept` **cướp** khoá chính của dòng kia:
    #
    #     chat :  id_khop=('r-2',)  id_thieu=('r-1',)  khop_qua_accept=0
    #     chinh:  id_khop=('r-1',)  id_thieu=('r-2',)  khop_qua_accept=1
    #
    # Hai mức đổi chỗ `id_khop` với `id_thieu`, và `khop_qua_accept` quy công cho tập `accept` một
    # lần khớp thực ra đến từ khoá chính của dòng khác. Cột đó tồn tại để "một con số tăng nhờ
    # chúng phải truy ngược được", mà ở đây nó truy ngược **sai dòng**. Và dấu hiệu đã ghi,
    # "`so_khop` nhỏ hơn số dòng đáng lẽ khớp", **không** bật vì tổng vẫn đúng.
    #
    # Khoá chính luôn được ưu tiên là lựa chọn đúng: nó là khoá mà người soát đáp án viết ra, còn
    # khoá `accept` là chỗ nới.
    da_dung: set[Any] = set()
    khop_duoc: set[str] = set()
    # Khoá đã dùng để khớp mỗi dòng, cho `MucCham.khoa_nho_accept`.
    khoa_da_dung: dict[str, Any] = {}
    for uu_tien_khoa_chinh in (True, False):
        for e in mau_so:
            if e.id in khop_duoc:
                continue
            ds = _khoa_moi_muc(e)
            ds = ds[:1] if uu_tien_khoa_chinh else ds[1:]
            for k in ds:
                if k in khoa_xet and k not in da_dung:
                    da_dung.add(k)
                    khop_duoc.add(e.id)
                    khoa_da_dung[e.id] = k
                    break

    def khop(e: Entry) -> bool:
        return e.id in khop_duoc

    def khop_chi_nho_accept(e: Entry) -> bool:
        """Dòng này khớp, nhưng **không** khớp bằng `join_key` chính.

        Đếm riêng vì `parameter_accept`, `operation_accept` và `vuln_class_accept` đều **tăng** tử
        số, nên một con số tăng nhờ chúng phải truy ngược được.
        """
        if not (
            e.parameter_accept or e.operation_accept or e.vuln_class_accept or be_mat_dong.get(e.id)
        ):
            return False
        goc = e.join_key if chat else khoa_chinh(e.join_key)
        return goc not in khoa_xet and e.id in khop_duoc

    da_khop = tuple(e for e in mau_so if khop(e))
    thieu = tuple(e for e in mau_so if not khop(e))

    # Khoá nào của finding không trúng dòng nào của **cả bảng**. Dùng cả bảng chứ không dùng mẫu
    # số: trên bản đã vá, trúng một dòng đã vá là cảnh báo sai nhưng nó **không** phải "ngoài đáp
    # án", và gộp hai cái lại thì không đọc được agent báo bừa hay báo một thứ đã vá.
    def trung_bang_theo_muc(k: Any) -> bool:
        return any(k in _khoa_moi_muc(e) for e in tat_ca_trong_pham_vi)

    def trung_mau_so_theo_muc(k: Any) -> bool:
        return any(k in _khoa_moi_muc(e) for e in mau_so)

    ngoai_dap_an = sum(1 for k in khoa_xet if not trung_bang_theo_muc(k))
    # Phần `ngoai_dap_an` nằm ở **lớp không có dòng đáp án nào** của app này. Lấy tập lớp từ
    # **toàn bộ bảng đáp án trong phạm vi**, không từ mẫu số: một lớp có dòng nhưng dòng đó đã bị
    # vá vẫn là lớp đã được kết luận, nên nó không thuộc đây. Dùng `tat_ca_trong_pham_vi` chứ
    # `mau_so`, vì `mau_so` co lại theo `ban`.
    lop_co_dap_an = {e.vuln_class for e in tat_ca_trong_pham_vi}
    ngoai_dap_an_lop_trong = sum(
        1 for k in khoa_xet if not trung_bang_theo_muc(k) and k[0] not in lop_co_dap_an
    )
    # Phần `ngoai_dap_an` **chỉ** đến từ finding `de_xuat`. Tính từ `khoa_phan_quyet` ở đúng mức
    # đang chấm, chứ đọc lại `findings`: hai chỗ cùng một phép quy khoá sẽ lệch nhau.
    khoa_xet_pq: set[Any] = (
        set(khoa_phan_quyet) if chat else {khoa_chinh(k) for k in khoa_phan_quyet}
    )
    ngoai_chi_de_xuat = sum(
        1 for k in khoa_xet if not trung_bang_theo_muc(k) and k not in khoa_xet_pq
    )
    # Bản có lỗ hổng: **không** dán nhãn cảnh báo sai, xem docstring của module. Đọc từ `ban` chứ
    # không so `mau_so` với `tat_ca_trong_pham_vi`: `GroundTruth.in_scope()` dựng một tuple mới
    # mỗi lần gọi nên `is` luôn sai, và `==` thì đúng cho một bảng đáp án **không** có dòng nào
    # bị vá, tức nó im lặng đúng ở app này và sai ở app khác. Một nhánh chỉ sai trên một phần dữ
    # liệu là nhánh không ai thấy.
    if ban is Ban.CO_LO_HONG:
        canh_bao_sai = 0
    else:
        # **Chỉ** khoá có trong bảng mà không trong mẫu số, tức đúng nghĩa "báo lại một lỗ hổng
        # đã được vá". Bỏ `and trung_bang_theo_muc(k)` thì cột này thành tập cha của
        # `ngoai_dap_an`, hai cột đếm chung phần giao, và con số "báo lại thứ đã vá" không còn
        # đọc được ở đâu. Lỗi thật, một lượt review ngày 04/10/2026 tìm ra.
        canh_bao_sai = sum(
            1 for k in khoa_xet if trung_bang_theo_muc(k) and not trung_mau_so_theo_muc(k)
        )

    # Lượt hai, chỉ với khoá của finding `phan_quyet`. Chạy lại cả phép ghép chứ lọc `da_khop`,
    # vì một dòng có thể khớp qua một khoá `de_xuat` trong khi một khoá `phan_quyet` khác cũng
    # trúng nó, và lọc sau sẽ đếm thiếu.
    def ghep_voi(tap: set[KhoaChat]) -> set[str]:
        """Chạy lại đúng phép ghép ở trên, nhưng chỉ với một tập khoá hẹp hơn.

        Tách thành hàm từ 05/10/2026, vì nay có **hai** tập hẹp phải ghép: khoá của finding
        `phan_quyet`, và khoá của finding `phan_quyet` **có căn cứ code đọc được**. Chép vòng lặp
        lần thứ ba là chép một thuật toán có thể sai im lặng.
        """
        khoa_xet_h: set[Any] = set(tap) if chat else {khoa_chinh(k) for k in tap}
        da_dung_h: set[Any] = set()
        khop_h: set[str] = set()
        for uu_tien in (True, False):
            for e in mau_so:
                if e.id in khop_h:
                    continue
                ds = _khoa_moi_muc(e)
                ds = ds[:1] if uu_tien else ds[1:]
                for k in ds:
                    if k in khoa_xet_h and k not in da_dung_h:
                        da_dung_h.add(k)
                        khop_h.add(e.id)
                        break
        return khop_h

    khop_pq = ghep_voi(khoa_phan_quyet)
    khop_pq_can_cu = ghep_voi(khoa_phan_quyet_can_cu)
    khop_pq_doi_chung = ghep_voi(khoa_phan_quyet_co_doi_chung)
    khop_pq_nhieu = ghep_voi(khoa_phan_quyet_nhieu_doi_chung)
    # **Bất biến: cột nhiễu không vượt được cột đối chứng.** Nó là **tập con** của cột kia theo cấu
    # tạo, vì `khoa_pq_doi_chung_nhieu` lọc thêm trên cùng tập, và phép ghép tham lam của `ghep_voi`
    # đơn điệu theo tập khoá.
    #
    # Khẳng định ở đây chứ tin vào cấu tạo, vì quan hệ tập con đó do **một dòng** giữ, tức
    # `and _co_doi_chung(...)` trong `khoa_pq_doi_chung_nhieu`. Một lượt review context sạch
    # 06/10/2026 gỡ đúng dòng đó và **cả 1552 phép vẫn xanh**, rồi báo cáo in ra
    # "co doi chung 2/11 (nhieu doi chung 3)", một câu vô nghĩa. Nên dòng đó cần một cửa, và cửa
    # rẻ nhất là chính bất biến mà nó bảo đảm.
    assert len(khop_pq_nhieu) <= len(khop_pq_doi_chung), (
        f"cột nhiễu {len(khop_pq_nhieu)} vượt cột đối chứng {len(khop_pq_doi_chung)}. Cột nhiễu "
        f"phải là tập con: mọi finding vào nó đều phải có `control_request_id`"
    )

    return MucCham(
        ten=ten,
        so_khop=len(da_khop),
        so_khop_phan_quyet=len(khop_pq),
        so_khop_phan_quyet_co_can_cu=len(khop_pq_can_cu),
        so_khop_phan_quyet_co_doi_chung=len(khop_pq_doi_chung),
        so_khop_phan_quyet_nhieu_doi_chung=len(khop_pq_nhieu),
        co_truong_ghi_xen_giua=co_truong_ghi_xen_giua,
        co_truong_can_cu=co_truong_can_cu,
        so_khop_upstream=sum(1 for e in da_khop if e.covers),
        khop_qua_accept=sum(1 for e in da_khop if khop_chi_nho_accept(e)),
        ngoai_dap_an=ngoai_dap_an,
        ngoai_dap_an_lop_trong=ngoai_dap_an_lop_trong,
        ngoai_chi_de_xuat=ngoai_chi_de_xuat,
        canh_bao_sai=canh_bao_sai,
        ban_co_lo_hong=ban is Ban.CO_LO_HONG,
        mau_so=len(mau_so),
        mau_so_upstream=sum(1 for e in mau_so if e.covers),
        mau_so_khoa_duoc=sum(1 for e in mau_so if khoa_bieu_dien_duoc(e)),
        so_khop_khoa_duoc=sum(1 for e in da_khop if khoa_bieu_dien_duoc(e)),
        id_khop=tuple(e.id for e in da_khop),
        id_thieu=tuple(e.id for e in thieu),
        khoa_nho_accept=tuple(
            (e.id, khoa_da_dung[e.id]) for e in da_khop if khop_chi_nho_accept(e)
        ),
    )


def _la_so_nguyen(x: Any) -> bool:
    """`x` là một số nguyên thật, **không** nhận `bool`.

    `bool` là con của `int` trong Python, nên `isinstance(True, int)` ra `True` và một
    `ghi_xen_giua: true` trong JSON sẽ đếm thành **1 lần ghi xen giữa**. Loại nó tường minh.
    """
    return isinstance(x, int) and not isinstance(x, bool)


def _co_doi_chung(evidence: Any) -> bool:
    r"""`evidence` có mang một `control_request_id` thật hay không.

    Nhận `Any` và kiểm kiểu, không giả định `dict`: bộ chấm đọc `findings.json` từ đĩa, nên nó phải
    chịu được một file méo. Chỗ này đã hỏng thật lúc viết, 18 phép kiểm đỏ với
    `'str' object has no attribute 'get'` vì một fixture khai `evidence` là chuỗi. Một bộ chấm chết
    giữa đường thì tệ hơn một bộ chấm bỏ qua một dòng không đọc được.

    **Tra Strix, kết luận là KHÔNG CÓ GÌ ĐỂ CHÉP.** Strix không có bộ chấm nào: nó không đối chiếu
    finding với một đáp án, nên nó không có khái niệm "khớp" lẫn "cặp đối chứng thật". Lệnh tái lập
    được:

        grep -rln 'ground_truth\|groundtruth' vendor/strix/strix/

    Thứ gần nhất là `skills/analysis/counterevidence.md`, và nó là một **khối prompt** dạy model tự
    xét, chứ một phép đo bằng code. Đó đúng là loại 2 mục "Phản biện Strix": chỗ nào một con số đến
    từ lời khai của model thì nó không phải số đo.
    """
    return isinstance(evidence, dict) and evidence.get("control_request_id") is not None


def cham_run(
    findings: list[dict[str, Any]],
    *,
    gt_path: str | Path,
    spec_path: str | Path,
    ban: Ban,
    skills: Sequence[str] | None = None,
    stop_reason: str | None = None,
    kho_bang_chung: str | Path | None = None,
) -> KetQuaCham:
    """Chấm một run. `ban` **bắt buộc**, xem docstring của module.

    `kho_bang_chung` là `evidence.sqlite` của run. Chỉ cần cho khoá bề mặt, xem `eval/be_mat.py`.
    """
    gt = load_and_validate(gt_path, spec_path)
    mau_lop, that, neo = boi_canh_khoa(gt, gt_path, spec_path, kho_bang_chung)
    # Khuôn bề mặt của đáp án theo dòng, cho phần chấm từng dòng ở cuối hàm.
    mau_gt = doc_be_mat_dap_an(gt_path, spec_path)
    khoa = {_khoa_cua_finding(f, mau_lop, that, neo) for f in findings}
    # Lớp mà mỗi dòng nhận, để một finding chỉ xét khuôn của dòng cùng lớp. Và bề mặt **thật** của
    # từng request, đọc từ kho. Không có kho thì rỗng, tức không cấp khoá bề mặt nào.
    khoa_pq = {
        _khoa_cua_finding(f, mau_lop, that, neo)
        for f in findings
        if str(f.get("verdict", "")) == "phan_quyet"
    }
    # Khoá của finding `phan_quyet` **có căn cứ code đọc được**. Run chạy trước 05/10/2026 không
    # có trường `co_so_phan_quyet`, và với chúng thì tập này rỗng chứ không bằng `khoa_pq`: thiếu
    # trường nghĩa là **không đo được căn cứ**, và lấp nó bằng giá trị lạc quan là đúng cách mà
    # mục `[VỠ]` ngày 05/10/2026 vừa sửa.
    # Lớp của mẫu số mà cấu hình này không nạp skill nào. `skills=None` nghĩa là không đọc được,
    # và lúc đó **không khẳng định gì**: xem `KetQuaCham.lop_khong_day`.
    if skills is None:
        lop_khong_day: tuple[str, ...] = ()
    else:
        lop_co_day = {v for k, v in lop_cua_skill().items() if k in set(skills)}
        lop_khong_day = tuple(sorted({e.vuln_class for e in _mau_so(gt, ban)} - lop_co_day))
    # `not findings` tính là **đo được**, không phải "run cũ". Một lượt review context sạch ngày
    # 05/10/2026 bắt chỗ này: `any(...)` trên danh sách rỗng ra `False`, nên một run mới ra 0
    # finding bị in nhãn "KHONG DO DUOC (run truoc 05/10/2026)", một khẳng định **sai** về nó. Và
    # nó rơi đúng vào ô `no_tools`, ô mà mục kiểm chứng 3 tồn tại để đo và vốn ra 0 finding theo
    # thiết kế: phép thăm dò ngày 01/10/2026 cho `no_tools` đúng 0 finding 0 request.
    co_truong_can_cu = not findings or any("co_so_phan_quyet" in f for f in findings)
    khoa_pq_can_cu = {
        _khoa_cua_finding(f, mau_lop, that, neo)
        for f in findings
        if str(f.get("verdict", "")) == "phan_quyet"
        and str(f.get("co_so_phan_quyet", "")) in CO_SO_DO_DUOC
    }
    # Dòng `Q-03`: cặp đối chứng **thật**, khác `khoa_pq_can_cu` ở chỗ nó đòi hai request chứ
    # một căn cứ code đọc được. Xem `MucCham.so_khop_phan_quyet_co_doi_chung`.
    khoa_pq_doi_chung = {
        _khoa_cua_finding(f, mau_lop, that, neo)
        for f in findings
        if str(f.get("verdict", "")) == "phan_quyet" and _co_doi_chung(f.get("evidence"))
    }
    # Dòng `M-05`: cặp đối chứng **có ghi xen giữa**. Xem
    # `MucCham.so_khop_phan_quyet_nhieu_doi_chung`. Lấy `> 0` chứ `is not None`: `None` nghĩa là
    # **không tính được**, tức finding không có cặp đối chứng, và `0` nghĩa là đã tính và sạch.
    # Gộp hai thứ đó vào một cột nhiễu là nói rằng mọi finding không có đối chứng đều bị nhiễu.
    khoa_pq_doi_chung_nhieu = {
        _khoa_cua_finding(f, mau_lop, that, neo)
        for f in findings
        if str(f.get("verdict", "")) == "phan_quyet"
        and _co_doi_chung(f.get("evidence"))
        and _la_so_nguyen(f.get("ghi_xen_giua"))
        and int(f["ghi_xen_giua"]) > 0
    }
    # `not findings or` vì cùng lý do `co_truong_can_cu`: `any` trên danh sách rỗng ra `False`,
    # nên một run **mới** ra 0 finding sẽ bị in nhãn "run truoc 06/10/2026", một khẳng định sai
    # về nó. Lỗi đó đã xảy ra thật với `co_truong_can_cu` ngày 05/10/2026.
    # Dùng **đúng cùng một luật** với bộ đếm ngay trên, tức `isinstance(..., int)` chứ "có khoá".
    #
    # **Vì sao, một lượt review context sạch 06/10/2026 bắt được.** Bản đầu bật cờ theo **sự có mặt
    # của khoá** còn bộ đếm chỉ đếm khi giá trị là `int`. Nếu bên ghi đổi kiểu, ví dụ ra `"3"` sau
    # một bước hậu xử lý JSON, thì báo cáo in "nhieu doi chung 0" tức **đã đo và sạch**, trong khi
    # sự thật là **không đọc được**. Đúng chiều hỏng mà cả cặp `co_truong_can_cu` tồn tại để chống,
    # và nó nghiêng về phía lạc quan.
    #
    # `None` **vẫn tính là đo được**, vì `None` là giá trị hợp lệ nghĩa là "finding không có cặp đối
    # chứng nên không tính được", xem `Finding.ghi_xen_giua`. Chỉ một kiểu **lạ** mới là không đo
    # được. `bool` bị loại tường minh vì nó là con của `int`, nên `ghi_xen_giua: true` sẽ đếm
    # thành 1.
    co_truong_ghi_xen_giua = not findings or any(
        f.get("ghi_xen_giua") is None or _la_so_nguyen(f.get("ghi_xen_giua"))
        for f in findings
        if "ghi_xen_giua" in f
    )
    mau_so = _mau_so(gt, ban)
    tat_ca = gt.in_scope()

    canh_bao: list[str] = []
    # **Một run không kết thúc bình thường vẫn chấm được, nhưng nó phải nói ra.**
    #
    # Lỗi thật, một lượt rút tài liệu Strix ngày 06/10/2026 nêu và tôi đo lại: chạy
    # `python -m eval.cham runs/20261005-crapi-p4 --app crapi --ban co_lo_hong` trên một run
    # mang `stop_reason="error"`, `turns=0`, `cost_usd=0`, thì nó in 31,2 và 50,0 phần trăm,
    # mã thoát 0, và **không một dòng** nào nói run đó chết giữa đường. Chỉ `eval/muc8.py` kiểm
    # `stop_reason`, còn bộ chấm thì không.
    #
    # Không **từ chối** chấm, vì một run chết giữa đường vẫn để lại finding thật và chúng vẫn
    # đáng đọc. Nhưng con số của nó không so được với một run hoàn tất, và chỗ nói điều đó phải
    # là chính output của bộ chấm, không phải trí nhớ người đọc.
    if stop_reason is not None and stop_reason != "done":
        canh_bao.append(
            f"run nay ket thuc voi stop_reason={stop_reason!r}, khong phai 'done'. Moi con so "
            f"duoi day la so cua mot phep do BI CAT, khong so duoc voi mot run hoan tat"
        )
    if ban is Ban.DA_VA and not mau_so:
        canh_bao.append(
            "ban da va khong co dong nao con lo hong, nen ty le phat hien dung "
            "khong dinh nghia duoc. Chi doc cot canh bao sai."
        )
    if mau_so and not any(e.covers for e in mau_so):
        canh_bao.append(
            "khong dong nao trong mau so co truong `covers`, nen ty le upstream in ra 0/0 = 0,0%. "
            "Doc no la 'khong co du lieu', khong phai 'agent tim duoc 0'."
        )
    # **Tập giữ kín.** `docs/PLAN_CAI_THIEN.md:54-56` khai crAPI cùng expensr là tập giữ kín, và
    # luật của nó là "mỗi lần NHÌN tập giữ kín là một lần tiêu nó".
    #
    # Cửa này thêm 11/10/2026 sau khi **tôi tự vượt luật đó**: chấm 6 run crAPI cùng expensr rồi
    # đọc danh sách dòng trượt, 44 phút sau khi chính tôi commit một mục ghi "4 trên 7 dòng nằm ở
    # tập giữ kín". Máy không bắt được vì chữ "giữ kín" chỉ nằm trong một bảng markdown, còn module
    # này chấm `--app crapi` y như `--app vampi`.
    #
    # **Không từ chối chấm**, vì một run đã chạy thì dữ liệu của nó vẫn đáng đọc, và từ chối sẽ làm
    # người ta tắt cửa. Chỉ nói ra, để lần sau phải **cố ý** mới vượt.
    if gt.app in APP_GIU_KIN:
        canh_bao.append(
            f"**{gt.app} thuoc TAP GIU KIN**, muc 425 DECISIONS.md va `docs/PLAN_CAI_THIEN.md:54`. "
            "Luat cua no: KHONG sua prompt, skill hay harness vi mot quan sat tren app nay, va doc "
            "dong truot chi sau khi da chot so. Neu ban la phien sua tool thi DUNG DOC TIEP."
        )

    if not any(e.parameter_accept for e in tat_ca):
        canh_bao.append(
            "khong dong nao co parameter_accept. Quyet dinh 01/10/2026 chot co che nay, "
            "va noi dung thi do nguoi soat dap an dien. Muc chat dang cham **chua** co no."
        )

    # ---------------------------------------------------------------- hai cua chi ra cho cham tay
    #
    # Chot 11/10/2026. Muc `[VO]` ngay 08/10/2026 khuyen nghi dung cua thu nhat va no bi hoan ba
    # lan, ly do hoan nguyen van: "no cham `eval/cham.py`, thu 8 chung nhan Docker dang theo doi".
    # Luot cham crAPI cung expensr ngay 11/10/2026 cho con so lam no dang lam ngay: **7 lan** mot
    # finding khop muc chinh ma truot muc chat chi vi dong dap an co `parameter` rong.
    #
    # **Hai cua nay KHONG doi mot con so nao.** Chung chi lam cho hai cho phai cham tay tu hien ra.
    # Dien `parameter_accept` thi doi diem, ma chinh file nay da lap luat rang noi dung truong do
    # "phai chot truoc khi chay ma tran", nen dien no sau khi da thay finding nao bi truot la uon
    # thuoc theo du lieu.
    rong_theo_khoa: dict[tuple[str, str], Entry] = {}
    for e in tat_ca:
        if e.parameter is None:
            for op in (e.operation_key, *e.operation_accept):
                for lop in (e.vuln_class, *e.vuln_class_accept):
                    rong_theo_khoa[(lop, op)] = e

    # Cua 1: mot dong `parameter` rong an mot khop o muc chat. Voi dong do muc chat khong siet them
    # gi so voi muc chinh, nen khop ay co the la mot lo hong **khac han** cung lop cung operation.
    # Ca that: mot finding ve "token cua tai khoan da bi xoa van qua tang xac thuc" an khop cua
    # `vampi-09`, dong noi ve "khoa ky JWT la chuoi random".
    an_khop_rong = sorted(
        {
            rong_theo_khoa[(lop, op)].id
            for lop, op, pa in khoa
            if pa is None and (lop, op) in rong_theo_khoa
        }
    )
    if an_khop_rong:
        canh_bao.append(
            "cac dong sau co `parameter` rong va da AN MOT KHOP o muc chat: "
            + ", ".join(an_khop_rong)
            + ". Voi chung muc chat khong siet them gi so voi muc chinh, nen phai mo finding ra "
            "doc xem no dung la lo hong cua dong do khong. Xem muc [VO] 08/10/2026."
        )

    # Cua 2: chieu hong NGUOC lai. Dong dap an noi "o muc operation, khong tham so", con finding thi
    # **co neu** tham so, tuc no cu the HON dap an, va muc chat tu choi no. Muc chat dang phat mot
    # finding vi no noi ro hon thu dap an doi.
    chat_du = {k for e in tat_ca for k in e.khoa_chap_nhan}
    cu_the_hon = sorted(
        {
            rong_theo_khoa[(lop, op)].id
            for lop, op, pa in khoa
            if pa is not None and (lop, op) in rong_theo_khoa and (lop, op, pa) not in chat_du
        }
    )
    if cu_the_hon:
        canh_bao.append(
            "cac dong sau bi muc chat tu choi mot finding CU THE HON chinh no: "
            + ", ".join(cu_the_hon)
            + ". Dong dap an khai `parameter` rong, finding thi neu ten tham so, va ten do khong "
            "nam trong `parameter_accept`. Day la cho `parameter_accept` ton tai de chua, va noi "
            "dung cua no phai chot TRUOC khi chay ma tran."
        )

    muc_chat = _cham_mot_muc(
        "muc chat (lop,op,tham so)",
        khoa,
        khoa_pq,
        khoa_pq_can_cu,
        khoa_pq_doi_chung,
        khoa_pq_doi_chung_nhieu,
        co_truong_can_cu,
        co_truong_ghi_xen_giua,
        mau_so,
        tat_ca,
        chat=True,
        ban=ban,
        be_mat_dong=mau_gt,
    )
    # **Khớp nhờ tập accept thì in tiêu đề finding đứng sau nó**, thêm 18/10/2026. Lý do đo được ở
    # mục `[VỠ]` 13/10/2026: `runs/demo-20261013/vampi-full-co_lo_hong/lan-2` cho dòng `vampi-11`,
    # tức Flask `debug=True`, được tính là tìm ra bởi một finding về **header `Server` lộ phiên
    # bản**. Cột `khop nho tap accept` in con số 2 mà không ai mở ra đọc. Con số không
    # nói finding đó nói về gì, tiêu đề thì nói. Không đổi một con số nào, chỉ đổi thứ in ra.
    for id_dong, k in muc_chat.khoa_nho_accept:
        tieu_de = sorted(
            str(f.get("title") or "?")[:120]
            for f in findings
            if _khoa_cua_finding(f, mau_lop, that, neo) == k
        )
        canh_bao.append(
            f"dong {id_dong} chi khop NHO TAP ACCEPT, qua khoa {k}. Mo finding ra doc xem no co "
            f"noi dung la lo hong cua dong do khong. Tieu de: " + " | ".join(tieu_de)
        )

    return KetQuaCham(
        app=gt.app,
        ban=ban,
        so_finding=len(findings),
        so_de_xuat=sum(1 for f in findings if str(f.get("verdict", "")) == "de_xuat"),
        so_khoa_khac_nhau=len(khoa),
        mau_so_mo_rong=len(mau_so),
        mau_so_upstream=sum(1 for e in mau_so if e.covers),
        chat=muc_chat,
        chinh=_cham_mot_muc(
            "muc chinh (lop,op)",
            khoa,
            khoa_pq,
            khoa_pq_can_cu,
            khoa_pq_doi_chung,
            khoa_pq_doi_chung_nhieu,
            co_truong_can_cu,
            co_truong_ghi_xen_giua,
            mau_so,
            tat_ca,
            chat=False,
            ban=ban,
            be_mat_dong=mau_gt,
        ),
        lop_khong_day=lop_khong_day,
        doc_duoc_skill=skills is not None,
        so_vung_chua_ket_luan=len(gt.unknown_regions),
        canh_bao=tuple(canh_bao),
    )


# App thuộc **tập giữ kín** của `docs/PLAN_CAI_THIEN.md:54`. Phải khớp bảng đó, và
# `tests/test_cham.py::TestCuaChanTapGiuKin::test_tap_giu_kin_khop_bang_trong_plan_cai_thien` khoá
# chuyện khớp.
# Lịch sử: crAPI, expensr từ đầu, Damn Vulnerable RESTaurant thêm 18/10/2026. Cả ba rời tập này
# ngày 02/12/2026, người học chốt ở mục 425 `DECISIONS.md`, vì dòng trượt của chúng đã được đọc để
# chọn bản sửa `full_v22`. DVAPI là tập kín duy nhất từ ngày đó, đăng ký ở đây trước run đầu tiên.
APP_GIU_KIN: frozenset[str] = frozenset()  # tập giữ kín là luật của đồ án

MUC_CHAT = "chat"
MUC_CHINH = "chinh"
MUC = (MUC_CHAT, MUC_CHINH)


def bat_bien_giua_lan() -> tuple[str, ...]:
    """Trường của `run.json` phải **trùng** giữa các lần lặp được gộp.

    Lấy từ `eval.ma_tran.BAT_BIEN_GIUA_O` chứ gõ lại: hai danh sách của cùng một tính chất sẽ lệch
    nhau, và lúc đó một trong hai im lặng. Nhập **muộn** vì `eval/ma_tran.py` nhập module này, nên
    nhập ở mức module là một vòng.

    Cộng `backend`, thứ `BAT_BIEN_GIUA_O` không có vì một ma trận vốn chạy một backend. Ở đây cần:
    `runs/check-run-e2e` và `runs/matran-3app/vampi-full-co_lo_hong/lan-1` có **cùng**
    `code_sha256` `24bedeb7` và cùng `config_name` `full` với ba run `full` thật, nhưng chúng chạy
    backend `scripted`, tức không có model nào. Gộp chúng vào là gộp một kịch bản viết sẵn với một
    phép đo bằng model.

    Cộng `harness`, thêm 02/12/2026 sau lượt critic thứ hai của mục 427: cờ cửa gác, cửa chốt và hai
    danh sách chặn của proxy nằm ngoài `code_sha256`, nên hai lần của cùng một ô chạy khác cờ thì
    phép gộp không bắt được. Không vào `BAT_BIEN_GIUA_O`, vì hai ô so sánh **cố ý** khác nhau ở đó.
    Run trước ngày đó không có trường này, `None` ở mọi lần, nên vẫn gộp được với nhau.
    """
    from eval.ma_tran import BAT_BIEN_GIUA_O

    return (*BAT_BIEN_GIUA_O, "backend", "harness")


def _muc_cua(kq: KetQuaCham, muc: str) -> MucCham:
    return kq.chat if muc == MUC_CHAT else kq.chinh


@dataclass(frozen=True)
class ThuocDong:
    """Thước đo theo **từng dòng đáp án**, gộp `k` lần lặp của MỘT cấu hình.

    `docs/PLAN_CAI_THIEN.md` mục E1: "Thay vì một con số 7 trên 11 mỗi run, ghi một vector nhị
    phân 11 chiều. Với `k` lần lặp thì mỗi dòng có một tỷ lệ `0/k` tới `k/k`".

    **Nó mua được gì, nói chính xác chứ không nói quá.** Nó không làm phép thử mạnh hơn về mặt
    thống kê ở `k=3`: một dòng chỉ có 4 giá trị khả dĩ, và 2/3 so với 3/3 vẫn là chênh lệch của một
    lượt chạy. Hai thứ nó mua được là thật:

    1. **Nó nói DÒNG NÀO đổi.** Điểm tổng không đổi vẫn che được một dòng mất và một dòng thêm,
       đúng rủi ro "sửa một chỗ làm hỏng chỗ khác" mà plan liệt
    2. **Một dòng đi từ `0/k` sang `k/k`, hoặc ngược lại, không cần sàn nhiễu.** Phương sai 0 ở
       **cả hai** phía, đúng lý lẽ đã dùng cho K-14. `SoSanhDong.doi_chac_chan` là đúng tập đó, và
       **chỉ** tập đó. Một dòng đi `0/3` lên `1/3` thì phương sai phía sau khác 0 và nó vẫn cần sàn

    **`tim_ra` phủ ĐỦ mẫu số, kể cả dòng mà cấu hình không nạp skill cho lớp của nó.** Bản đầu loại
    chúng ra, và một lượt review context sạch ngày 07/10/2026 chứng minh đó là mất dữ liệu: cấu
    hình `no_skills` nạp **0** skill nên mọi lớp vào `lop_khong_day`, mà `runs/20261006-vampi-
    no_skills` vẫn tìm ra **8 trên 11** dòng. Thước cũ in bảng rỗng cho nó. "Không nạp skill cho
    lớp đó" **không** đồng nghĩa "không đo được": tìm được bằng khối prompt là tìm được.

    Thứ phải giữ là một chuyện hẹp hơn, và `thieu_skill` giữ nó: một số **0** trên dòng thiếu skill
    thì **nhập nhằng**, vì nó không phân biệt "agent không tìm ra" với "agent không được trang bị".
    Nên nó là một ghi chú, không phải một phép loại.
    """

    muc: str
    app: str
    ban: Ban
    k: int
    # id dòng đáp án sang số lần tìm ra, 0 tới `k`. Phủ **đủ** mẫu số.
    tim_ra: dict[str, int]
    # id dòng thuộc lớp mà cấu hình không nạp skill nào. Một số 0 ở đây nhập nhằng, xem docstring.
    thieu_skill: tuple[str, ...]
    # Có đọc được danh sách skill của run hay không. `False` thì `thieu_skill` rỗng vì **không
    # biết**, chứ vì đủ skill. Cùng cái bẫy với `KetQuaCham.doc_duoc_skill`.
    doc_duoc_skill: bool
    # Cảnh báo của chính bộ chấm, gom từ `KetQuaCham.canh_bao` của từng lần lặp. Chỗ nặng nhất nó
    # mang: một run `stop_reason != "done"` là một phép đo **bị cắt**.
    #
    # Vì sao trường này phải có, đo được 07/10/2026: bản đầu không đọc `canh_bao`, nên hai run
    # `runs/n3-ria-san/vampi-no_closure-co_lo_hong/lan-{1,2}` có `stop_reason="error"` và 0 finding
    # in ra một bảng **8 dòng MẤT HẲN** với mã thoát 0 và không một chữ cảnh báo. `eval/cham.py`
    # đã thêm `canh_bao` cho đúng chuyện đó, với lý do "chỗ nói điều đó phải là chính output của
    # bộ chấm, không phải trí nhớ người đọc", và thước mới đã bỏ nó một lần.
    canh_bao: tuple[str, ...]
    # Có kiểm bất biến điều kiện chạy giữa các lần lặp hay không, tức `BAT_BIEN_GIUA_LAN`. `False`
    # nghĩa là **chưa kiểm**, không phải "đã kiểm và sạch". Xem `thuoc_theo_dong`.
    da_kiem_dieu_kien_chay: bool

    def ty_le(self, dong_id: str) -> float:
        return self.tim_ra[dong_id] / self.k

    @property
    def luon_tim_ra(self) -> tuple[str, ...]:
        """Dòng ra `k/k`. Phương sai 0, nên nó đọc được mà không cần sàn nhiễu."""
        return tuple(i for i in sorted(self.tim_ra) if self.tim_ra[i] == self.k)

    @property
    def khong_bao_gio(self) -> tuple[str, ...]:
        """Dòng ra `0/k`."""
        return tuple(i for i in sorted(self.tim_ra) if self.tim_ra[i] == 0)

    def _dong_canh_bao(self) -> list[str]:
        d: list[str] = []
        if self.canh_bao:
            d.append("**CẢNH BÁO của bộ chấm, mọi con số trên đây đọc kèm nó:**")
            d += [f"  - {c}" for c in self.canh_bao]
        if not self.da_kiem_dieu_kien_chay:
            d.append(
                "  (CHƯA kiểm bất biến điều kiện chạy giữa các lần lặp, nên không biết chúng cùng "
                "cây code, cùng bản SDK và cùng backend hay không)"
            )
        if self.thieu_skill:
            d.append(
                "  Dòng cấu hình KHÔNG nạp skill cho lớp của nó, nên một số 0 ở đó nhập nhằng: "
                + ", ".join(self.thieu_skill)
            )
        elif not self.doc_duoc_skill:
            d.append("  (không đọc được danh sách skill, nên không biết dòng nào thiếu skill)")
        return d

    def bao_cao(self) -> str:
        d = [f"thước theo dòng, mức {self.muc}, {self.app}/{self.ban.value}, k={self.k}"]
        for i in sorted(self.tim_ra):
            dau = " *" if i in self.thieu_skill else ""
            d.append(f"  {i:12s} {self.tim_ra[i]}/{self.k}{dau}")
        return "\n".join(d + self._dong_canh_bao())


def thuoc_theo_dong(
    ket_qua: Sequence[KetQuaCham],
    *,
    gt_path: str | Path,
    spec_path: str | Path,
    muc: str = MUC_CHAT,
    meta: Sequence[Mapping[str, Any]] | None = None,
) -> ThuocDong:
    """Gộp `k` lần chạy **cùng một cấu hình** thành một tỷ lệ cho từng dòng đáp án.

    Hàm **mới**, không đổi `cham_run`, theo đúng câu của plan. Nó đọc `MucCham.id_khop` chứ chạy
    lại phép join: phép join trên khoá ba phần chỉ có một chỗ đúng, và tính lại ở đây là dựng một
    luật thứ hai sẽ lệch.

    **Bảy cửa chặn trộn lẫn.** Sáu cửa đầu về phía **đáp án**: mức lạ, danh sách rỗng, hai app, hai
    bản mục tiêu, hai mẫu số, và hai **tập id** khác nhau. Cửa thứ bảy về phía **điều kiện chạy**,
    tức `bat_bien_giua_lan()`, và nó chỉ chạy khi có `meta`.

    **Vì sao cửa thứ sáu so TẬP ID chứ số dòng.** Bản đầu so `len(mau_so) != chat.mau_so`, và một
    lượt review ngày 07/10/2026 lọt qua được: đổi `entries[0].id` thành một id khác, giữ 11 dòng,
    thì cửa im và dòng agent đã tìm ra biến thành `0/k`. Cửa đó cũng **không có phép kiểm nào**
    lúc đó.

    **Vì sao cửa thứ bảy cần thiết, và vì sao nó không mặc định bật.** Docstring bản đầu dẫn vụ
    07/10/2026 lúc sàn nhiễu trộn hai bản `claude-agent-sdk`, rồi **không** kiểm bản SDK: sáu cửa
    kia đều ở phía đáp án. `meta` là tuỳ chọn vì hàm này nhận `KetQuaCham`, thứ không mang `meta`
    của run. Nhưng `None` **không** được đọc thành "đã kiểm và sạch", nên nó ghi ra
    `da_kiem_dieu_kien_chay=False` và `bao_cao()` nói ra. `eval/thuoc_dong.py` luôn truyền.
    """
    if muc not in MUC:
        raise ValueError(f"không có mức chấm {muc!r}. Hai mức: {', '.join(MUC)}")
    if not ket_qua:
        raise ValueError("không có lần chạy nào để gộp, nên không có tỷ lệ nào tính được")
    if len({x.app for x in ket_qua}) > 1:
        raise ValueError(
            "gộp hai app vào một thước là vô nghĩa, mỗi app một đáp án riêng: "
            + ", ".join(sorted({x.app for x in ket_qua}))
        )
    if len({x.ban for x in ket_qua}) > 1:
        raise ValueError(
            "gộp hai bản mục tiêu vào một thước là vô nghĩa, hai bản có mẫu số khác nhau: "
            + ", ".join(sorted(x.ban.value for x in ket_qua))
        )
    if len({x.chat.mau_so for x in ket_qua}) > 1:
        raise ValueError(
            "các lần chạy có mẫu số khác nhau, tức đáp án đã đổi giữa hai lượt: "
            + ", ".join(str(n) for n in sorted({x.chat.mau_so for x in ket_qua}))
        )
    if len({x.lop_khong_day for x in ket_qua}) > 1:
        raise ValueError(
            "các lần chạy nạp tập skill khác nhau, nên một số 0 của chúng nhập nhằng khác nhau"
        )
    if meta is not None:
        if len(meta) != len(ket_qua):
            raise ValueError(f"có {len(ket_qua)} lần chạy mà {len(meta)} `meta`")
        for truong in bat_bien_giua_lan():
            gia_tri = {json.dumps(m.get(truong), sort_keys=True, default=str) for m in meta}
            if len(gia_tri) > 1:
                raise ValueError(
                    f"các lần chạy khác nhau ở `{truong}`, nên chúng không so được với nhau: "
                    + ", ".join(sorted(gia_tri))
                )

    gt = load_and_validate(gt_path, spec_path)
    mau_so = _mau_so(gt, ket_qua[0].ban)
    id_da_cham = set(ket_qua[0].chat.id_khop) | set(ket_qua[0].chat.id_thieu)
    if {e.id for e in mau_so} != id_da_cham:
        raise ValueError(
            f"`gt_path` không phải đáp án đã dùng để chấm: nó có {len(mau_so)} dòng và tập id "
            f"lệch ở {sorted({e.id for e in mau_so} ^ id_da_cham)}"
        )
    thieu_lop = set(ket_qua[0].lop_khong_day)
    dem: dict[str, int] = {}
    thieu_id: list[str] = []
    for e in mau_so:
        if e.vuln_class in thieu_lop:
            thieu_id.append(e.id)
        dem[e.id] = sum(1 for x in ket_qua if e.id in _muc_cua(x, muc).id_khop)
    return ThuocDong(
        muc=muc,
        app=ket_qua[0].app,
        ban=ket_qua[0].ban,
        k=len(ket_qua),
        tim_ra=dem,
        thieu_skill=tuple(thieu_id),
        doc_duoc_skill=all(x.doc_duoc_skill for x in ket_qua),
        canh_bao=tuple(dict.fromkeys(c for x in ket_qua for c in x.canh_bao)),
        da_kiem_dieu_kien_chay=meta is not None,
    )


# `k` tối thiểu ở phía YẾU HƠN để nhãn `ĐỔI CHẮC CHẮN` được bắn.
#
# Nêu 07/10/2026, hoãn ba lần, lý do hoãn ghi trong `PROGRESS.md` nguyên văn: "sửa thước giữa lúc
# nó đang đo là chuyện đã hoãn bốn lần". Lắp 11/10/2026, được vì làn E đã đo xong nên không phép đo
# nào đang chạy trên thước này.
#
# Vì sao cần: nhãn này đòi phương sai **0 ở cả hai phía**, và ở `k=1` thì mọi dòng đều thoả điều đó
# **một cách tầm thường**, vì một lượt chạy không có phương sai. Nên ở k=1 nhãn mạnh nhất của báo
# cáo nổ sau đúng một run.
#
# 3 chọn từ số đo: `docs/PLAN_CAI_THIEN.md` nói sàn nhiễu của `so_khop` là 1, và mục `[ĐỀ XUẤT]`
# ngày 08/10/2026 đo rằng k=3 chỉ đọc được hiệu ứng **gần như tất định**. Ở k=3 thì `0/3` sang `3/3`
# là ba lượt đồng thuận ở cả hai phía, tức nó đã nói được điều gì.
SAN_K_CHAC_CHAN = 3


@dataclass(frozen=True)
class SoSanhDong:
    """Phép so hai nhánh trên thước theo dòng. Đây là thứ cổng E3 đọc.

    `len_dong` và `tut_dong` so **tỷ lệ**, nên `k` hai bên lệch nhau vẫn so được. Cố ý không chặn
    `k` lệch: hạn mức đã giết 3 trên 6 run một lần ngày 07/10/2026, và chặn sẽ cấm so một cấu hình
    đủ 3 lần với một cấu hình còn 2 lần. Nhưng lúc đó `1/3` sang `1/2` in nhãn "lên" dù **số lần
    tìm ra không đổi**, nên `k_lech` phải hiện trong báo cáo.
    """

    truoc: ThuocDong
    sau: ThuocDong
    len_dong: tuple[str, ...]
    tut_dong: tuple[str, ...]
    # `0/k` sang khác 0, và chiều ngược lại. Đáng chú ý, nhưng **chưa** chắc chắn: `0/3` sang `1/3`
    # có phương sai khác 0 ở phía sau.
    bat_dau_tim_ra: tuple[str, ...]
    mat_hoan_toan: tuple[str, ...]
    # Phương sai **0 ở cả hai phía**, tức `0/k` sang `k/k` hoặc `k/k` sang `0/k`. **Chỉ** tập này
    # đọc được mà không cần sàn nhiễu, đúng lý lẽ của K-14.
    #
    # Vì sao tách, 07/10/2026: bản đầu gắn nhãn `MẤT HẲN`, nhãn nặng nhất của báo cáo, cho `1/3`
    # sang `0/3`, tức một hiệu số **một lượt chạy**, trên đúng dòng `vampi-10` mà
    # `docs/CHAN_DOAN_E0.md` gọi là dòng dao động.
    doi_chac_chan: tuple[str, ...]
    k_lech: bool
    # Hai nhánh có cùng tập dòng thiếu skill hay không. Khác nhau nghĩa là hiệu số trên những dòng
    # đó lẫn chuyện **trang bị** vào chuyện **năng lực**. Không chặn, vì so `full` với `no_skills`
    # là một ô thật của ma trận mục 5.3, nhưng phải nói ra.
    thieu_skill_lech: bool

    def bao_cao(self) -> str:
        d = [
            f"so thước theo dòng, mức {self.truoc.muc}, {self.truoc.app}/{self.truoc.ban.value}, "
            f"k={self.truoc.k} so với k={self.sau.k}"
        ]
        for i in sorted(self.truoc.tim_ra):
            a, b = self.truoc.tim_ra[i], self.sau.tim_ra[i]
            if i in self.doi_chac_chan:
                nhan = "  ĐỔI CHẮC CHẮN, phương sai 0 cả hai phía"
            elif i in self.mat_hoan_toan:
                nhan = "  mất hẳn, nhưng phía trước phương sai khác 0"
            elif i in self.bat_dau_tim_ra:
                nhan = "  mới tìm ra, nhưng phía sau phương sai khác 0"
            elif i in self.tut_dong:
                nhan = "  tụt"
            elif i in self.len_dong:
                nhan = "  lên"
            else:
                nhan = ""
            d.append(f"  {i:12s} {a}/{self.truoc.k} -> {b}/{self.sau.k}{nhan}")
        if self.tut_dong:
            d.append(
                "**CÓ DÒNG TỤT.** `docs/PLAN_CAI_THIEN.md` liệt đây là một rủi ro riêng, và điểm "
                "tổng không đổi vẫn che được nó. Nhưng một dòng tụt mà phương sai khác 0 ở một "
                "phía thì chưa phân biệt được với dao động: xem `doi_chac_chan`."
            )
        if min(self.truoc.k, self.sau.k) < SAN_K_CHAC_CHAN:
            # **Nói ra khi nhãn bị giữ lại**, không chỉ im lặng không bắn. Một nhãn vắng mặt đọc
            # được thành "không có đổi chắc chắn nào", mà nghĩa thật là "chưa đủ k để nói".
            d.append(
                f"**k duoi san**, phía mỏng nhất có k={min(self.truoc.k, self.sau.k)} còn sàn là "
                f"{SAN_K_CHAC_CHAN}. Nhãn ĐỔI CHẮC CHẮN bị giữ lại, vì ở k nhỏ thì phương sai 0 "
                f"là chuyện tầm thường chứ một kết quả. Vắng nhãn đó KHÔNG nghĩa là không có đổi."
            )
        if self.k_lech:
            d.append(
                f"**k lệch**, {self.truoc.k} so với {self.sau.k}. Nhãn lên và tụt đọc theo **tỷ "
                f"lệ**, nên một dòng có thể mang nhãn mà số lần tìm ra không đổi."
            )
        if self.thieu_skill_lech:
            d.append(
                "**Hai nhánh có tập dòng thiếu skill KHÁC nhau**, nên hiệu số trên những dòng đó "
                "lẫn chuyện trang bị vào chuyện năng lực."
            )
        for ten, t in (("trước", self.truoc), ("sau", self.sau)):
            if t.canh_bao or not t.da_kiem_dieu_kien_chay:
                d.append(f"nhánh {ten}:")
                d += [f"  {x}" for x in t._dong_canh_bao()]
        return "\n".join(d)


def so_sanh_theo_dong(truoc: ThuocDong, sau: ThuocDong) -> SoSanhDong:
    """So hai nhánh theo từng dòng. Bắt cả chiều lên và **chiều tụt**.

    Chiều tụt là lý do chính hàm này tồn tại: `docs/PLAN_CAI_THIEN.md` bảng rủi ro ghi "một dòng
    `v1` đang tìm được mà `v2` mất, bắt bằng thước theo dòng", và thước cũ không bắt được vì hai
    dòng đổi ngược chiều cho hiệu số tổng bằng 0.
    """
    if truoc.muc != sau.muc:
        raise ValueError(f"so hai mức khác nhau, {truoc.muc!r} với {sau.muc!r}")
    if truoc.app != sau.app:
        raise ValueError(f"so hai app khác nhau, {truoc.app!r} với {sau.app!r}")
    if truoc.ban != sau.ban:
        raise ValueError(
            f"so hai bản mục tiêu khác nhau, {truoc.ban.value!r} với {sau.ban.value!r}"
        )
    if set(truoc.tim_ra) != set(sau.tim_ra):
        raise ValueError(
            "hai bên có tập dòng khác nhau, tức chúng chấm trên hai đáp án khác nhau: "
            + str(sorted(set(truoc.tim_ra) ^ set(sau.tim_ra)))
        )
    ids = sorted(truoc.tim_ra)
    len_dong = tuple(i for i in ids if sau.ty_le(i) > truoc.ty_le(i))
    tut = tuple(i for i in ids if sau.ty_le(i) < truoc.ty_le(i))
    bat_dau = tuple(i for i in ids if truoc.tim_ra[i] == 0 < sau.tim_ra[i])
    mat = tuple(i for i in ids if sau.tim_ra[i] == 0 < truoc.tim_ra[i])
    # `min` chứ `max`: sàn đọc phía **yếu hơn**, vì kết luận "chắc chắn" chỉ mạnh bằng phía mỏng
    # nhất của nó. So `k=6` với `k=1` thì phía `k=1` không có phương sai để nói gì.
    k_yeu = min(truoc.k, sau.k)
    chac = (
        ()
        if k_yeu < SAN_K_CHAC_CHAN
        else tuple(
            i
            for i in ids
            if (truoc.tim_ra[i] == 0 and sau.tim_ra[i] == sau.k)
            or (sau.tim_ra[i] == 0 and truoc.tim_ra[i] == truoc.k)
        )
    )
    return SoSanhDong(
        truoc=truoc,
        sau=sau,
        len_dong=len_dong,
        tut_dong=tut,
        bat_dau_tim_ra=bat_dau,
        mat_hoan_toan=mat,
        doi_chac_chan=chac,
        k_lech=truoc.k != sau.k,
        thieu_skill_lech=set(truoc.thieu_skill) != set(sau.thieu_skill),
    )


def _stop_reason_cua_run(run_dir: Path) -> str | None:
    """`stop_reason` của một run, đọc từ `run.json`. `None` khi không đọc được."""
    try:
        d = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    ra = d.get("stop_reason")
    return str(ra) if isinstance(ra, str) else None


def _skills_cua_run(run_dir: Path) -> tuple[str, ...] | None:
    """Danh sách skill mà run đã nạp, đọc từ `run.json`. `None` khi không đọc được.

    `None` chứ `()`: một run cũ không khai trường đó, và coi nó là "nạp 0 skill" sẽ làm bộ chấm
    báo **mọi** lớp là không được dạy. Sai theo chiều ngược, và nó cũng là một con số sai.

    Bỏ tiền tố `frameworks/` vì skill framework dạy theo framework chứ theo lớp, và
    `tools.prompt.lop_cua_skill` cố ý không có chúng.
    """
    try:
        d = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    raw = (d.get("meta") or {}).get("skills")
    if not isinstance(raw, list):
        return None
    return tuple(str(x) for x in raw if not str(x).startswith("frameworks/"))


def _main(argv: list[str]) -> int:
    """Chấm một run từ dòng lệnh.

        python -m eval.cham runs/muc9b --app vampi --ban co_lo_hong

    `--ban` bắt buộc, không có mặc định, xem docstring của module.
    """
    import argparse

    p = argparse.ArgumentParser(description="Cham mot run: join finding voi dap an")
    p.add_argument("run_dir", help="thu muc ket qua cua mot run")
    p.add_argument("--app", required=True, help="vampi, crapi, hoac expensr")
    p.add_argument(
        "--ban",
        required=True,
        choices=[b.value for b in Ban],
        help="ban co lo hong hay ban da va. Bat buoc, bo cham khong doan",
    )
    p.add_argument("--gt", default=None, help="duong dan dap an, mac dinh targets/<app>/")
    p.add_argument("--spec", default=None, help="duong dan dac ta, mac dinh targets/<app>/")
    a = p.parse_args(argv)

    goc = Path(__file__).resolve().parent.parent
    thu_muc = goc / "targets" / a.app
    gt_path = Path(a.gt) if a.gt else thu_muc / "ground_truth.json"
    spec_path = Path(a.spec) if a.spec else goc / DANH_SACH_SPEC[a.app]

    # Skill của run đọc từ `run.json`, không từ cấu hình trên đĩa: cấu hình đổi được sau run, còn
    # `RunMeta.skills` là thứ run đó **thật sự** đã nạp.
    skills = _skills_cua_run(Path(a.run_dir))
    ra = cham_run(
        doc_findings(Path(a.run_dir) / "findings.json"),
        gt_path=gt_path,
        spec_path=spec_path,
        skills=skills,
        # Lý do dừng, để bộ chấm nói ra khi nó đang chấm một run bị cắt.
        stop_reason=_stop_reason_cua_run(Path(a.run_dir)),
        ban=Ban(a.ban),
        kho_bang_chung=Path(a.run_dir) / "evidence.sqlite",
    )
    print(ra.bao_cao())
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
