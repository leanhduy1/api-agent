"""Nộp finding. Trường `evidence` là object có kiểu, không phải chuỗi tự do.

Đây là một trong hai thứ `docs/PLAN.md` ghi là không được cắt. Lý do không phải để đo tỷ
lệ cảnh báo sai, cái đó đo được từ đáp án của lab. Lý do thật là **chống thổi phồng tỷ lệ
phát hiện đúng**: nếu `evidence` là văn xuôi do model tự viết thì một model đọc đặc tả rồi
phán "endpoint `GET /users/v1/{username}` nhiều khả năng có BOLA" sẽ được chấm là phát
hiện đúng dù chưa gửi request nào. Lúc đó hiệu số giữa cấu hình đầy đủ và cấu hình "không
dùng công cụ" không đo được cái nó định đo.

Bốn phép kiểm mà code làm thay, model không lách được:

1. Mọi id trong `evidence` phải tra ra được trong SQLite của proxy
2. `response_id` phải đúng là response của `request_id` đó, không phải của request khác
3. `operation_key` phải có thật trong đặc tả
4. `vuln_class` phải nằm trong từ vựng đóng, để bộ chấm join được với ground truth

Và một thứ model không được tự khai: `confidence`. Nó do code tính từ chỗ có hay không có
cặp đối chứng, vì "hai mức phán quyết phải là một trường" chứ không phải một lời khẳng định.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal

from proxy.policy import TIER_TARGET, UNKNOWN
from proxy.store import EvidenceStore, Headers, RequestRow
from tools.goi_y_lop import goi_y
from tools.spec import Spec
from tools.xac_nhan import (
    CHI_MO_HINH,
    MAY_XAC_NHAN,
    MAY_XAC_NHAN_SU_KIEN,
    BoiCanh,
    KetQua,
    xac_nhan,
)

# Từ vựng đóng, bám OWASP API Security Top 10 2023 cộng injection. Đóng là có chủ ý: bộ
# chấm join finding với ground truth trên khoá (vuln_class, operation_key), mà join thì
# không chịu được việc mỗi run model đặt một tên khác cho cùng một lỗ hổng.
VULN_CLASSES = (
    "BOLA",  # API1, phân quyền mức đối tượng
    "BROKEN_AUTH",  # API2
    "BOPLA",  # API3, gồm lộ dữ liệu thừa và mass assignment
    "RESOURCE_CONSUMPTION",  # API4
    "BFLA",  # API5, phân quyền mức chức năng
    "SENSITIVE_BUSINESS_FLOW",  # API6
    "SSRF",  # API7
    "MISCONFIGURATION",  # API8
    "INVENTORY",  # API9
    "UNSAFE_CONSUMPTION",  # API10
    "INJECTION",
)

# Cùng tập, khai lần thứ hai dưới dạng `Literal`, để `tools/registry.build_schema` sinh được
# `enum` cho tham số của tool. `tests/test_tu_vung_dong_trong_schema.py` buộc hai chỗ khớp nhau.
#
# **Vì sao phải có bản thứ hai này, 06/10/2026.** Trước đây `agent/tools.py` khai
# `vuln_class: str`, nên schema không có `enum` và model học tập đóng **chỉ từ prompt**. Đo được:
# prompt render ra gọi tên 10 lớp ở `full`, `no_differential`, `no_skills`, nhưng **0** lớp ở
# `minimal` và `no_tools`. Tức một từ vựng mà bộ chấm dùng làm **khoá join** lại là hàm của cấu
# hình prompt đang được đem ra so sánh. Thứ bộ chấm cần thì thuộc hợp đồng tool, thứ đang được đo
# thì thuộc khối prompt.
#
# Chưa gây lỗi thật: 0 trên 418 lần nộp có `vuln_class` ngoài tập, 418 trên 418 đúng chính tả.
# Nên đây là bản sửa phòng trước, không phải bản sửa một chỗ đã hỏng.
#
# Tra Strix: `vendor/strix/strix/tools/reporting/tool.py:156-170` **không có trường lớp lỗ hổng
# nào**, nó phân loại bằng `severity` suy từ CVSS cộng `cwe` tự do. Nên không có gì để chép, và
# từ vựng đóng ở đây là yêu cầu riêng của đồ án. Xem `docs/DIVERGENCE.md`.
VulnClassName = Literal[
    "BOLA",
    "BROKEN_AUTH",
    "BOPLA",
    "RESOURCE_CONSUMPTION",
    "BFLA",
    "SENSITIVE_BUSINESS_FLOW",
    "SSRF",
    "MISCONFIGURATION",
    "INVENTORY",
    "UNSAFE_CONSUMPTION",
    "INJECTION",
]

# `severity` **không** phải tham số của tool. Nó là hàm thuần của lớp lỗ hổng cộng việc có
# hay không có cặp đối chứng, nên nó tái lập được và kiểm tra lại được.
#
# Strix giải bài này bằng CVSS: model nộp 8 metric enum, `cvss` tính ra điểm và nhãn, xem
# `vendor/strix/strix/tools/reporting/tool.py:134-147`. Ta không chép vì CVSS không trả lời
# câu hỏi nghiên cứu nào của đồ án, và 8 metric tự khai chỉ đẩy chỗ bịa xuống một tầng.
#
# Hệ quả phải ghi vào luận văn: `severity` ở đây **không phải một số đo độc lập**, nó là
# cách trình bày lại `vuln_class` cộng `control_state`. Không được dùng nó làm biến so sánh
# giữa các cấu hình.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")

SEVERITY_BASE = {
    "BOLA": "high",
    "BFLA": "high",
    "BROKEN_AUTH": "critical",
    "BOPLA": "medium",
    "INJECTION": "critical",
    "SSRF": "high",
    "RESOURCE_CONSUMPTION": "medium",
    "SENSITIVE_BUSINESS_FLOW": "medium",
    "MISCONFIGURATION": "low",
    "INVENTORY": "low",
    "UNSAFE_CONSUMPTION": "medium",
}

SEVERITIES = ("low", "medium", "high", "critical")

# Lớp lỗ hổng mà phép chứng minh **là** một khác biệt giữa hai danh tính. Với chúng,
# `verdict="phan_quyet"` đòi phải có cặp đối chứng, vì không có đối chứng thì không có gì
# để nói là đã chứng minh. Đề cương mục 3 nói chỉ nhóm phán quyết vào chỉ số phát hiện, nên
# để model tự khai trường này là mở đường thổi phồng tử số.
LOP_CAN_DOI_CHUNG = frozenset({"BOLA", "BFLA", "BROKEN_AUTH"})

# Ba lớp mà lời khai của chúng là "thao tác này **đã xảy ra** trên tài nguyên của người khác".
# Với ba lớp đó, một response 404 chứng minh điều ngược lại. Xem cửa gác 404 trong `submit`.
#
# `BROKEN_AUTH` **không** ở đây dù nó ở `LOP_CAN_DOI_CHUNG`: lớp ấy nói về đường xác thực, và một
# 404 trên một endpoint xác thực vẫn có thể là một oracle hợp lệ, ví dụ phân biệt tài khoản tồn
# tại với không tồn tại. Đó đúng là một dòng đáp án của expensr.
LOP_DOI_THAO_TAC_XAY_RA = frozenset({"BOLA", "BFLA", "BOPLA"})

# Nhãn **căn cứ** của một `verdict`, do code tính từ kho bằng chứng. Model không khai được.
#
# Vì sao nó tồn tại, đo trên 15 run thật ngày 05/10/2026: trong 166 finding `phan_quyet` thì
# **115 (69 phần trăm)** thuộc lớp ngoài `LOP_CAN_DOI_CHUNG`, tức không cửa code nào gác, và
# **56** trong số đó chỉ có **một** request cùng một lời khai. Mà `eval/cham.py` khai
# `so_khop_phan_quyet` là "con số mà đề cương mục 3 đòi". Nên tử số của chỉ số chính có 34 phần
# trăm đến từ lời khai thuần, và không có chỗ nào trong `runs/` nói ra chuyện đó.
#
# Năm nhãn, xếp từ mạnh xuống yếu. Thứ tự này là thứ tự ưu tiên lúc gán.
CO_SO_DOI_CHUNG_KHAC = "doi_chung_khac_biet"
CO_SO_HIEU_UNG = "hieu_ung_doc_lai"
CO_SO_LAP_LAI = "lap_lai_dem_duoc"
CO_SO_DOI_CHUNG_GIONG = "doi_chung_giong_nhau"
CO_SO_CHI_MOT_RESPONSE = "chi_mot_response"

# Cặp đối chứng **không đổi chiều nào** mà hai response vẫn khác nhau. Khác biệt lúc đó quy về
# **trạng thái máy chủ**, không về request.
#
# Vì sao nó là một nhãn riêng chứ gộp vào `doi_chung_khac_biet`, đo bởi một lượt review context
# sạch ngày 05/10/2026: trong **248** nhóm request giống hệt nhau từng byte của 15 kho bằng chứng
# thật, có **117 nhóm, 47 phần trăm, cho response khác nhau**, vì thân mang `ts` hay một id tự
# tăng. Nên "hai response khác nhau" một mình **không** chứng minh gì, nó phải quy được về một
# chiều đã đổi. Gộp hai ca lại là mở một đường lách: gửi lại y nguyên request chính rồi trỏ
# `control_*` vào bản thứ hai.
#
# Nhưng nó **là** bằng chứng cho hai hình dạng thật, nên nó được một nhãn thay vì bị chặn:
# `RESOURCE_CONSUMPTION` nơi lần thứ 11 bị 429 trong khi lần đầu thì không, và
# `SENSITIVE_BUSINESS_FLOW` nơi khác biệt nằm ở trình tự đã gửi trước đó.
CO_SO_TRANG_THAI_DOI = "trang_thai_doi"

# Căn cứ **mạnh nhất có thể** cho `RESOURCE_CONSUMPTION`, thêm 11/10/2026: request chính **treo**,
# tức không có response trong trần thời gian, còn đối chứng **cùng operation** với đầu vào bình
# thường thì **có** response. Đó là một cặp đổi đúng một biến, và cả hai vế đọc được từ kho.
#
# Vì sao nó phải tồn tại, xem mục `[VỠ]` ngày 11/10/2026 trong `DECISIONS.md`: trước hôm nay
# `Evidence.response_id` là `int` bắt buộc, nên một lần treo **không nộp được**, và cả ba lần nhánh
# `v2` tìm ra `vampi-07` đều phải nộp `de_xuat`. Agent hành xử đúng, lược đồ của harness thì sai.
CO_SO_TREO_DOI_CHUNG = "treo_doi_chung"

# **Bằng chứng của lỗ hổng ĐỌC mức đối tượng là sự GIỐNG NHAU, không phải khác biệt.** Thêm
# 12/10/2026. Với lỗ hổng **ghi** thì bằng chứng là một khác biệt: trạng thái đổi. Với lỗ hổng
# **đọc** thì lỗ hổng là *sự vắng mặt của một phép kiểm quyền*, và sự vắng mặt hiện ra thành người
# ngoài thấy **y như** chủ sở hữu. Bảng dưới đây trước hôm nay xếp `doi_chung_giong_nhau` gần đáy,
# nên nó xếp bằng chứng mạnh nhất của lớp này vào ô yếu thứ hai.
#
# Đo được trên 84 run VAmPI: dòng `vampi-03` khớp 74, phán quyết 74, có căn cứ **0**, và **77 trên
# 77** finding của nó mang cùng nhãn `doi_chung_giong_nhau`.
#
# Tra Strix, `vendor/strix/strix/skills/vulnerabilities/idor.md`: mục `Validation` điểm 1 và 5 định
# nghĩa bằng chứng IDOR theo **quan hệ sở hữu**, "access to an object not owned by the caller" cộng
# "requests/responses for owner vs non-owner", và **không** đòi hai response khác nhau. Mục
# `False Positives` cho hai điều kiện chống đường lách, xem `_doc_duoc_cua_nguoi_khac`.
CO_SO_DOC_NGUOI_KHAC = "doc_duoc_cua_nguoi_khac"

# Căn cứ mà code **đọc được**, dùng cho tử số tách của `eval/cham.py`.
CO_SO_DO_DUOC = frozenset(
    {
        CO_SO_DOI_CHUNG_KHAC,
        CO_SO_HIEU_UNG,
        CO_SO_LAP_LAI,
        CO_SO_TRANG_THAI_DOI,
        CO_SO_TREO_DOI_CHUNG,
        CO_SO_DOC_NGUOI_KHAC,
    }
)

# Căn cứ nào **đủ** cho `verdict="phan_quyet"`, **theo từng lớp**. Chỉ bốn lớp bị gác có mặt.
#
# **Vì sao phải theo lớp chứ một tập dùng chung, và đây là bản sửa sau một lượt review context
# sạch ngày 05/10/2026.** Bản đầu áp `CO_SO_DO_DUOC` đồng loạt, nên `lap_lai_dem_duoc` thành căn
# cứ cho cả `INJECTION` và `SSRF`. Mà với hai lớp đó thì "gửi 5 lần tới cùng chỗ" là hành vi fuzz
# bình thường, không phải bằng chứng gì. Đo lại trên 15 run: cửa gác chỉ chặn **5 trên 64** finding
# `phan_quyet` của bốn lớp, và **cả 3** SSRF `phan_quyet` đi qua bằng đúng phép đếm đó.
#
# Ngưỡng `NGUONG_LAP_LAI` cũng chỉ được hiệu chỉnh trên `RESOURCE_CONSUMPTION`, nên dùng nó cho lớp
# khác là dùng một con số ngoài phạm vi nó được đo.
CO_SO_DO_DUOC_THEO_LOP: dict[str, frozenset[str]] = {
    # Tiêm nhiễm và SSRF: phép chứng minh là khác biệt theo **tải**, hoặc một lần đọc lại cho thấy
    # hiệu ứng. Phép lặp và khác biệt do trạng thái đều không nói gì về chúng.
    "INJECTION": frozenset({CO_SO_DOI_CHUNG_KHAC, CO_SO_HIEU_UNG}),
    "SSRF": frozenset({CO_SO_DOI_CHUNG_KHAC, CO_SO_HIEU_UNG}),
    # Cạn tài nguyên: phép lặp **là** bằng chứng của nó, cộng ca lần thứ N bị chặn mà lần đầu thì
    # không, tức `trang_thai_doi`.
    "RESOURCE_CONSUMPTION": frozenset(
        {
            CO_SO_DOI_CHUNG_KHAC,
            CO_SO_HIEU_UNG,
            CO_SO_LAP_LAI,
            CO_SO_TRANG_THAI_DOI,
            CO_SO_TREO_DOI_CHUNG,
        }
    ),
    # Luồng nghiệp vụ: khác biệt nằm ở trình tự đã gửi trước đó, tức đúng `trang_thai_doi`.
    "SENSITIVE_BUSINESS_FLOW": frozenset(
        {CO_SO_DOI_CHUNG_KHAC, CO_SO_HIEU_UNG, CO_SO_TRANG_THAI_DOI}
    ),
}

# Lớp mà skill của **chính nó** đòi một khác biệt đo được, không nêu ngoại lệ nào. Với chúng,
# `verdict="phan_quyet"` mà căn cứ là `chi_mot_response` thì bị từ chối.
#
# Bốn lớp này không phải tôi chọn, chúng đọc từ tài liệu của đồ án:
#
#     skills/sql_injection.md:14        "phép đối chứng payload lành tính, thứ
#                                        `tools/finding.py` cần"
#     skills/ssrf.md:105                "lần gửi một URL khác, cùng danh tính"
#     skills/resource_consumption.md:100 "lần gửi giá trị bình thường, cùng danh tính"
#     skills/business_flow.md:82        "lần gửi đúng trình tự, cùng danh tính"
#
# **Hai lớp cố ý KHÔNG có trong tập này**, vì skill của chúng nêu ngoại lệ tường minh:
# `BOPLA` ở `skills/data_exposure.md:94-98` ("không có đối chứng nào có nghĩa... bỏ trống cặp đối
# chứng, nộp `verdict: phan_quyet`") và `MISCONFIGURATION` ở `skills/misconfiguration.md:94`
# ("thường không cần"). Gác chúng là đi ngược tài liệu của chính đồ án. Chúng được **dán nhãn**
# thay vì bị gác, và `eval/cham.py` báo tử số tách theo nhãn.
LOP_CAN_BANG_CHUNG_DO_DUOC = frozenset(
    {"INJECTION", "SSRF", "RESOURCE_CONSUMPTION", "SENSITIVE_BUSINESS_FLOW"}
)

# Bao nhiêu lần gửi tới cùng một chỗ thì tính là một căn cứ `lap_lai_dem_duoc`.
#
# Nó **không** phải tiêu chí lỗ hổng, nó là ngưỡng "có một con số để đọc hay không". Lớp
# `RESOURCE_CONSUMPTION` chứng minh bằng số lần gọi không bị chặn, và số đó nằm trong kho bằng
# chứng chứ trong văn xuôi, nên code đọc được nó.
#
# Con số 5 lấy từ dữ liệu, `runs/20261005-crapi-full`: bốn finding `phan_quyet` không đối chứng của
# lớp này có 27, 31, 34 và 10 request cùng (method, đường dẫn, danh tính), còn finding `de_xuat`
# duy nhất của lớp đó có **1**. Một ngưỡng ở 5 tách được hai nhóm đó trên dữ liệu đang có.
#
# **Chỗ yếu, nói ra:** ngưỡng này hiệu chỉnh trên đúng tập dữ liệu dùng để kiểm nó, nên nó chưa
# được kiểm độc lập. Nó chỉ quyết nhãn chứ không quyết đúng sai của finding, và bộ chấm vẫn so với
# đáp án, nên hậu quả của một ngưỡng sai là một nhãn sai chứ không phải một con số sai.
#
# Dấu hiệu sai: một run cho `lap_lai_dem_duoc` trên một finding mà `differential` của nó không có
# chữ số nào. Lúc đó ngưỡng đang nhận một thứ không phải phép lặp.
NGUONG_LAP_LAI = 5
# Mã của một bộ giới hạn, cho `_cho_co_gioi_han`. 503 vì một phiên bản endpoint có giới hạn trả
# đúng mã đó khi vượt số lần thử, đo ở `runs/v22d-do` lần 2 của một lab, mục 418.
MA_GIOI_HAN = frozenset({429, 503})

# Nhãn `source` của request hạ tầng, tức đăng nhập và làm mới token do chính harness gửi.
#
# Chép hằng chứ import `agent.runner.INFRA`: `tools/` là tầng dưới và nó không biết gì về
# `agent/`. Máy khoá chuyện hai hằng bằng nhau ở
# `tests/test_duong_lach_cua_gac.py::test_hang_infra_khop_voi_runner`, cùng cách
# `agent/doi_chieu.TEN_SERVER` làm.
NGUON_HA_TANG = "infra"

# Phương thức **ghi**. Luật "cặp đối chứng phải khác biệt đo được" chỉ áp cho chúng, xem chỗ dùng
# ở `FindingStore.submit`.
PHUONG_THUC_GHI = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Lớp mà một trường **đặc tả không khai** là chuyện bình thường, tức shadow parameter. API3 gộp
# mass assignment và lộ dữ liệu thừa, và nửa mass assignment đúng định nghĩa là gửi một trường
# máy chủ đáng lẽ không đọc. Chặn hẳn nó là chặn đúng lớp mà đề cương mục 3 đã sửa để cho phép
# thử, nguyên văn "được phép thử method và trường dữ liệu mà đặc tả không mô tả". Xem mục `[VỠ]`
# ngày 30/09/2026 trong `DECISIONS.md`.
LOP_SHADOW_PARAM = frozenset({"BOPLA"})

# Đề cương mục 3 tách "mức phán quyết" khỏi "mức đề xuất" và nói rõ **chỉ nhóm phán quyết
# mới vào chỉ số đánh giá khả năng phát hiện tự động**. Nên đây là một trường bắt buộc,
# không phải một đoạn văn, và bộ chấm lọc theo nó.
VERDICTS = ("phan_quyet", "de_xuat")


# Giá trị đóng của `ly_do_de_xuat`, nhánh `full_v23`, mục 421 ý 2b. Bốn trường hợp được phép để
# `de_xuat` của ý 1a, cộng `bo_kiem_khong_do_duoc`: model tin đã có bằng chứng mà cửa gác không đỡ
# hình dạng đó, mỗi lần xuất hiện là một việc cần làm cho bộ xác nhận.
LY_DO_DE_XUAT = (
    "thieu_hieu_ung",
    "khong_quan_sat_duoc",
    "nguyen_nhan_mo_ho",
    "phan_doan_ngu_nghia",
    "bo_kiem_khong_do_duoc",
)

# Độ dài tối thiểu của `tien_de`. Một câu nói vai hay trạng thái nào thì ngắn nhất cỡ này.
DO_DAI_TIEN_DE = 20

# Phép xác nhận mức 1 thay được cặp đối chứng hai danh tính, mục 421 ý 3c. Hai hình dạng không dựng
# được cặp: thao tác chỉ chạy được một lần (xoá, đọc trước 2xx rồi đọc sau 404), và chiếm tài khoản
# chạy trọn dưới ẩn danh (đặt mật khẩu không cần mật khẩu cũ, rồi đăng nhập bằng mật khẩu mới).
PHEP_THAY_CAP = frozenset(
    {"xoa_doi_tuong_nguoi_khac", "xoa_doi_tuong_khac_vai", "xoa_qua_chuc_nang", "chiem_tai_khoan"}
)
VerdictName = Literal["phan_quyet", "de_xuat"]
LyDoDeXuat = Literal[
    "thieu_hieu_ung",
    "khong_quan_sat_duoc",
    "nguyen_nhan_mo_ho",
    "phan_doan_ngu_nghia",
    "bo_kiem_khong_do_duoc",
]


class FindingRejected(Exception):
    """Finding không hợp lệ. Nội dung viết cho model đọc và tự sửa."""


def _van_tay(than: bytes) -> str:
    """Vân tay nội dung một thân response. Cắt ngắn vì nó đi vào `findings.json`."""
    return hashlib.sha256(than).hexdigest()[:16]


@dataclass(frozen=True, slots=True)
class Observed:
    """Khác biệt **do code đo**, không do model kể.

    `differential` là văn xuôi của model, và văn xuôi thì không join được, không kiểm lại
    được, và không chống được thổi phồng. Kho bằng chứng đã có `status` và độ dài thân của
    cả hai response, nên câu "403 thành 200" tính được bằng code thay vì tin lời kể.

    Giữ **cả hai**: văn xuôi nói *vì sao* khác biệt đó quan trọng, còn object này nói khác
    biệt đó *là gì*. Bộ chấm của làn C đọc object, người đọc báo cáo đọc văn xuôi.
    """

    status: int
    body_bytes: int
    control_status: int | None = None
    control_body_bytes: int | None = None
    # Vân tay **nội dung** thân, không phải độ dài. `body_bytes` là thứ in ra cho người đọc, vân
    # tay là thứ để **so**.
    #
    # Vì sao cần, một lượt review context sạch ngày 04/10/2026 nêu: so bằng `body_bytes` thì hai
    # thân **khác nội dung mà cùng độ dài** đếm là "không có khác biệt", và với JSON thì cùng độ
    # dài khác nội dung không hiếm, ví dụ hai email cùng số ký tự. Lệch về phía **bi quan**: một
    # lỗ hổng thật bị từ chối. Kho bằng chứng đã giữ nguyên thân nên không phải đo thêm gì.
    van_tay_than: str = ""
    control_van_tay_than: str | None = None

    @property
    def status_changed(self) -> bool | None:
        if self.control_status is None:
            return None
        return self.status != self.control_status

    def summary(self) -> str:
        if self.control_status is None:
            return f"{self.status}, {self.body_bytes} byte, không có đối chứng"
        doi = "khác" if self.status_changed else "giống"
        return (
            f"chính {self.status} ({self.body_bytes} byte) so với đối chứng "
            f"{self.control_status} ({self.control_body_bytes} byte), mã {doi} nhau"
        )


@dataclass(frozen=True, slots=True)
class Evidence:
    request_id: int
    # `None` nghĩa là request chính **treo**, không có response trong trần thời gian. Chỉ nhận
    # `None` cho `RESOURCE_CONSUMPTION` và chỉ khi kho có một dòng `ket_cuc` loại `timeout` cho
    # request đó, xem `_check_evidence`. Thêm 11/10/2026.
    response_id: int | None
    differential: str
    control_request_id: int | None = None
    control_response_id: int | None = None
    # Lần **đọc lại** cho thấy trạng thái đã đổi. Chỗ chứng minh một lỗ hổng **ghi**, thứ mà
    # response của chính lần ghi không nói được.
    #
    # Thêm 04/10/2026. `vampi-02` là BOLA trên `update_password` và là lỗ hổng chủ lực của VAmPI,
    # nhưng hai response của nó **giống hệt nhau**, cùng 204 thân rỗng. Đo được:
    #
    #     name1 -> PUT /users/v1/name2/password {"password":"BIDOI"} -> 204
    #     doc lai _debug: mat khau name2 pass2 -> BIDOI
    #
    # Nên với lớp này thì bằng chứng nằm ở lần đọc sau, không ở lần ghi. Thiếu chỗ cho lần đọc đó
    # thì luật "cặp đối chứng phải khác biệt đo được" chặn luôn lỗ hổng thật.
    hieu_ung_request_id: int | None = None
    hieu_ung_response_id: int | None = None
    # Lần **đọc trước** thao tác, nhánh `full_v23`, mục 421 ý 3c. Cùng luật hình thức với cặp hiệu
    # ứng nhưng ngược chiều: phải gửi TRƯỚC request chứng minh.
    doc_truoc_request_id: int | None = None
    doc_truoc_response_id: int | None = None
    # Điền bằng code lúc `submit`, model không khai được.
    observed: Observed | None = None

    @property
    def has_control(self) -> bool:
        return self.control_request_id is not None and self.control_response_id is not None

    @property
    def co_hieu_ung(self) -> bool:
        return self.hieu_ung_request_id is not None and self.hieu_ung_response_id is not None

    @property
    def co_khac_biet_do_duoc(self) -> bool:
        """Khác biệt mà **code đo được** giữa hai response, không phải lời kể của model.

        `False` khi chưa có đối chứng, hoặc khi cả `status` lẫn độ dài thân đều bằng nhau. Chỗ
        thứ hai là chỗ quan trọng: một cặp đối chứng hợp lệ về hình thức mà giống hệt nhau về nội
        dung thì nó **không chứng minh gì**, và trước 04/10/2026 chốt vẫn nhận nó.
        """
        o = self.observed
        if o is None or o.control_status is None:
            return False
        return (
            o.status != o.control_status
            or o.body_bytes != o.control_body_bytes
            or o.van_tay_than != o.control_van_tay_than
        )


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    title: str
    vuln_class: str
    operation_key: str
    parameter: str | None
    severity: str
    verdict: str
    description: str
    evidence: Evidence
    control_state: str
    duplicate_of: str | None = None
    # Đường dẫn **ngoài đặc tả** mà finding này nói về. Chỉ lớp `INVENTORY` tới 02/12/2026, từ đó
    # mọi lớp, mục 423 `DECISIONS.md`.
    #
    # Vì sao trường này tồn tại, 05/10/2026, tìm ra bằng pha rà trên 17 run thật. `operation_key`
    # **phải** nằm trong đặc tả, nhưng bằng chứng chính của lớp `INVENTORY` theo
    # `skills/inventory.md` là "một cặp method và đường dẫn **chạy được** mà đặc tả không khai".
    # Hai câu đó không đứng cạnh nhau được.
    #
    # Đếm được: `INVENTORY` ra **1** finding trên 162 qua 17 run, so với 25 và 23 của hai skill
    # tự viết còn lại. Và **0** lần bị từ chối vì `operation_key`, tức agent không đụng vách mà
    # tự lách: finding duy nhất đó nói về `GET /ui` nhưng gắn vào `api_views.main.basic` tức
    # `GET /` của VAmPI, một operation không liên quan. Khoá join vì thế vô nghĩa.
    #
    # **Không nới `operation_key`**, vì mọi dòng đáp án dùng khoá operation của đặc tả, kể cả
    # `expensr-03` vốn là một dòng `INVENTORY` thật và nó dùng `updateReport`, một operation có
    # khai. Quy ước đã tồn tại trong đáp án, nó chỉ chưa được viết ở chỗ agent đọc được.
    duong_dan_ngoai_dac_ta: str | None = None
    # Header HTTP mà finding nói về, ví dụ `Server` hoặc `Authorization`. **Không** vào khoá join.
    #
    # **Vì sao trường này tồn tại, 06/10/2026.** `_check_parameter` đòi `parameter` thuộc bề mặt
    # request hoặc response của đặc tả, mà hai skill của chính đồ án dạy model đọc header:
    # `skills/misconfiguration.md` gọi tên 7 header gồm `Server` và `X-Powered-By`,
    # `skills/broken_auth_jwt.md` gọi tên `Authorization`. Header không bao giờ thuộc
    # `parameter_surface()`, nên mọi finding nêu tên header bị từ chối.
    #
    # Cùng hình dạng với lỗi đã sửa ngày 05/10/2026, "luật đối chứng của harness ngược với 6 skill
    # của chính đồ án", chỉ khác trục. Và cùng hình dạng với `duong_dan_ngoai_dac_ta` của dòng
    # `T-09`: bằng chứng chính của một lớp không có chỗ khai nên nó bị nhét vào một trường sai.
    #
    # **Số đo, và nó nhẹ hơn thứ một lượt rút đoán:** trên hai run sau bản sửa 05/10 có đúng 4 lần
    # bị từ chối vì chỗ này, và cả 4 nộp lại thành công trong **một** lượt. Nên nó không làm mất
    # finding nào. Nhưng **một** trong bốn lần nộp lại đổi `parameter` từ `current_password` sang
    # `password`, tức nó **đổi khoá join** sang một giá trị sai mà hợp lệ, và bộ chấm không báo gì.
    # Đó là chỗ hỏng thật, không phải bốn lượt kia.
    #
    # **Không nhận header vào `parameter`**, đã cân nhắc và bỏ: không dòng đáp án nào của ba app
    # dùng header làm `parameter`, nên nhận nó vào khoá chặt sẽ làm finding **không khớp** dòng
    # đáp án mức operation, tức điểm xấu đi. Đổi đáp án là việc làn B, `docs/PLAN.md:446` giao cho
    # người.
    header_lien_quan: str | None = None
    # Số request **ghi** của một danh tính **khác** đi qua chokepoint trong khoảng thời gian giữa
    # hai bên của cặp đối chứng. `None` nghĩa là finding không có cặp đối chứng, nên không tính
    # được. `0` nghĩa là đã tính và không có gì xen vào.
    #
    # **Vì sao trường này tồn tại, dòng `M-05` của `docs/SOAT_STRIX.md`.** Bốn chuyên gia ghi lên
    # **cùng một** bản lab trong **cùng một** run, và phép đối chứng của đồ án là "cùng request,
    # chỉ đổi danh tính". Nếu giữa hai lần gửi có một chuyên gia khác đổi trạng thái máy chủ, thì
    # khác biệt đo được không còn quy về danh tính nữa, và không ai loại trừ được chuyện đó.
    #
    # **Số đo 06/10/2026, lệnh ở mục ngày 06/10 trong `DECISIONS.md`:** trên **141** finding có cặp
    # đối chứng của các run đã commit, **22** có ít nhất một request ghi của danh tính khác xen
    # giữa, tức **15,6 phần trăm**. Cao nhất là `F-88d220da` của `runs/20261006-crapi-o1` với
    # **16** lần xen.
    #
    # **Nó là một cờ, không phải một cửa gác.** Không từ chối finding vì chuyện này, hai lý do.
    # Một là request xen vào có thể không liên quan gì tới tài nguyên đang xét, nên từ chối sẽ giết
    # finding đúng, và con số 15,6 phần trăm là **trần trên** của nhiễu chứ không phải lượng nhiễu
    # thật. Hai là nguyên nhân gốc là **chạy song song bốn chuyên gia trên một lab**, mà đó là một
    # biến của ma trận ablation chứ một bug, nên chỗ sửa là bảng chương 5 phải khai nó.
    #
    # Hệ quả phải biết: `eval/cham.py` chưa đọc trường này, nên nó chưa thành một cột điểm.
    ghi_xen_giua: int | None = None
    # Căn cứ của `verdict`, **code tính**, một trong năm hằng `CO_SO_*`. Xem chúng cho lý do.
    co_so_phan_quyet: str = CO_SO_CHI_MOT_RESPONSE
    # Sáu trường của nhánh `full_v23`, mục 420 và 421. `None` hoặc rỗng ở mọi nhánh khác.
    # `muc_xac_nhan`, `phep_xac_nhan` do code tính bằng `tools/xac_nhan.py`, model không khai được.
    muc_xac_nhan: str | None = None
    phep_xac_nhan: str | None = None
    tien_de: str | None = None
    khoa_ky: str | None = None
    bo_thu_token: str | None = None
    ly_do_de_xuat: str | None = None
    # Nhãn do code gắn, mục 421 ý 2c: `ha_sau_tu_choi`, `doi_lop_sau_tu_choi`, `can_cu_du`.
    nhan: tuple[str, ...] = ()
    # Câu code nói thêm với model lúc nhận, mục 421 ý 3a và 3b.
    ghi_chu: str | None = None

    @property
    def join_key(self) -> tuple[str, str, str | None]:
        """Khoá để join với ground truth và để khử trùng lặp.

        Ba phần theo đúng `docs/PLAN.md`: operation, tham số bị lợi dụng, và lớp lỗ hổng.
        Thiếu `parameter` thì hai finding khác tham số trên cùng một operation bị gộp làm
        một, và ma trận độ phủ theo tham số không nối được với finding.
        """
        return (self.vuln_class, self.operation_key, self.parameter)


class FindingStore:
    def __init__(
        self,
        evidence: EvidenceStore,
        spec: Spec | None = None,
        danh_tinh: dict[str, str] | None = None,
        xac_nhan_b: bool = False,
        boi_canh: BoiCanh | None = None,
        cua_gac: bool = True,
    ) -> None:
        self._evidence = evidence
        # Ô "AI trần" của mục 424 ý 3b. `False` thì năm cửa nhận thức của `phan_quyet` không chặn,
        # xem `PromptConfig.cua_gac`. Phần kiểm cấu trúc vẫn chạy, vì thiếu nó thì bộ chấm không
        # join được finding vào đáp án và con số của ô so sánh không đọc được.
        self._cua_gac = cua_gac
        # Luật B của mục 420, chỉ bật ở nhánh `full_v23`. Tắt thì mọi đường của file này chạy y như
        # trước, để `full`, 12 ô gỡ bỏ và các nhánh cũ chạy lại vẫn ra đúng hành vi cũ.
        self._xac_nhan_b = xac_nhan_b
        self._boi_canh = boi_canh
        # Lịch sử lượt bị từ chối, `(lớp, operation, verdict)`, cho nhãn của mục 421 ý 2c. Trước đó
        # `submit` chỉ `raise` rồi quên, lịch sử chỉ còn trong `tool_calls.jsonl`.
        # Phần tử thứ tư là `request_id` bằng chứng chính của lượt bị từ chối, để nhãn
        # `doi_lop_sau_tu_choi` xét **cùng bằng chứng** chứ chỉ cùng operation, siết 02/12/2026.
        self._tu_choi: list[tuple[str, str, str, int | None]] = []
        self._spec = spec
        # `{tên danh tính: username}`, cho `_doc_duoc_cua_nguoi_khac`. `None` nghĩa là không biết,
        # và lúc đó luật ấy không bắn: chiều an toàn là **không** khen một thứ mình không đo được.
        self._danh_tinh = dict(danh_tinh or {})
        self._findings: list[Finding] = []
        self._by_key: dict[tuple[str, str, str | None], str] = {}
        # Bề mặt ngoài đặc tả đã nộp, sang id finding đầu tiên. **Khoá theo bề mặt, KHÔNG theo
        # operation**, và đó là chỗ sửa một lỗ hổng của chính cửa mở cùng ngày 01/11/2026: nhánh
        # bề mặt ngoài đặc tả không ràng `operation_key`, nên một cặp id duy nhất nộp được một lần
        # cho **mỗi** operation của đặc tả. Tái lập trên `mini_spec.json` 5 operation: 5 finding
        # được nhận, cả 5 cùng `(request_id, response_id)`. Trên spec expensr 16 operation thì 16
        # finding, bộ chấm khớp 1 và đếm 15 vào `ngoai_dap_an`.
        #
        # Khoá theo bề mặt là khoá **đúng nghĩa**: một bề mặt không khai trong đặc tả mà chạy được
        # **chính là** lỗ hổng, nên finding thứ hai về cùng bề mặt là trùng lặp bất kể agent khai
        # `operation_key` nào. Nó giữ ca hợp lệ (đoán một operation để neo, nộp một lần) và chặn
        # đúng lượt dò cạn. Xem `tests/test_finding.py::TestMotBeMatNgoaiDacTa_MotFINDING`.
        self._be_mat_da_nop: dict[str, str] = {}
        # Khoá cho `submit`. **Cần thật, không phải phòng xa:** `backends/agent_sdk._wrap_one`
        # chạy thân tool qua `anyio.to_thread.run_sync`, tức nhiều luồng, và `CLAUDE.md` chốt
        # `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=4`. Mà `submit` đọc `_by_key.get` rồi `setdefault`
        # cách nhau cả một đoạn dựng `Finding`, nên hai chuyên gia nộp cùng khoá cùng lúc đều thấy
        # khoá chưa có và `findings_duplicate` đếm thiếu.
        #
        # Đo trước khi sửa: `findings_duplicate` bằng 0 ở mọi run thật, nên đây là hàng rào chứ
        # một chỗ đã mất dữ liệu. Xem `tests/test_nop_dong_thoi.py`.
        self._khoa = threading.RLock()

    def all(self) -> list[Finding]:
        return list(self._findings)

    @property
    def xac_nhan_b(self) -> bool:
        return self._xac_nhan_b

    def submit(self, payload: dict[str, Any]) -> Finding:
        with self._khoa:
            try:
                return self._submit(payload)
            except FindingRejected:
                self._tu_choi.append(
                    (
                        str(payload.get("vuln_class") or ""),
                        str(payload.get("operation_key") or ""),
                        str(payload.get("verdict") or ""),
                        _rid_cua(payload),
                    )
                )
                raise

    def _submit(self, payload: dict[str, Any]) -> Finding:
        title = _clean_text(payload, "title")
        description = _clean_text(payload, "description")
        vuln_class = _one_of(payload, "vuln_class", VULN_CLASSES)
        operation_key = _clean_text(payload, "operation_key")
        verdict = _one_of(payload, "verdict", VERDICTS)

        if self._spec is not None and operation_key not in self._spec:
            raise FindingRejected(
                f"operation_key {operation_key!r} không có trong đặc tả. "
                f"Dùng đúng khoá operation mà tool spec trả về. "
                f"Nếu lỗ hổng nằm trên một đường dẫn **không khai trong đặc tả**, ở bất kỳ lớp "
                f"nào: đặt `operation_key` là operation **đã khai** gần nhất, ví dụ cùng đường "
                f"dẫn khác method, rồi khai đường dẫn thật vào `duong_dan_ngoai_dac_ta`"
            )

        # Đường dẫn ngoài đặc tả, **mọi lớp** được khai, mục 423 `DECISIONS.md`. Bản trước chỉ nhận
        # `INVENTORY` với lý do "lớp khác dùng nó là dấu hiệu khai sai lớp", và `runs/v22d-do`
        # Damn Vulnerable RESTaurant cho thấy lý do đó sai: "đường không khai trả biến môi trường"
        # nộp dưới `BOPLA`, "đường không khai liệt kê đơn của mọi người" nộp dưới `BFLA`, cả hai bị
        # ép về `INVENTORY`. Lớp do thứ kẻ tấn công thu được, không do chuyện đường đó có khai hay
        # không. Hai dòng đáp án trượt ở cả 7 lần v21, v22 vì chỗ này.
        duong_dan_ngoai = payload.get("duong_dan_ngoai_dac_ta")
        duong_dan_ngoai = (
            _clean_text({"x": duong_dan_ngoai}, "x") if duong_dan_ngoai is not None else None
        )

        header_lien_quan = payload.get("header_lien_quan")
        if header_lien_quan is not None:
            header_lien_quan = _clean_text({"x": header_lien_quan}, "x")

        # Đọc `evidence` **trước** `parameter`, vì luật nới cho tham số đặc tả không khai cần
        # biết finding có cặp đối chứng hay không. Xem `_check_parameter`.
        evidence = self._check_evidence(
            payload.get("evidence"),
            operation_key,
            vuln_class,
            payload.get("parameter"),
            duong_dan_ngoai=duong_dan_ngoai,
        )
        if duong_dan_ngoai:
            self._be_mat_da_nop_kiem(duong_dan_ngoai, evidence, vuln_class)
        chinh_row = self._evidence.get_request(evidence.request_id)

        # Header phải **có thật** trong lượt trao đổi đã ghi, không phải một tên model gõ ra. Cùng
        # kỷ luật với `_ten_co_trong_response`: kho bằng chứng giữ cột `headers` cho cả `requests`
        # lẫn `responses`, nên đây là thứ code đo được.
        if header_lien_quan is not None and not self._header_co_that(header_lien_quan, evidence):
            raise FindingRejected(
                f"`header_lien_quan` {header_lien_quan!r} không có trong header của request "
                f"{evidence.request_id} lẫn response {evidence.response_id} đã ghi. Trường này "
                f"chỉ nhận một header **có thật** trong lượt trao đổi bạn vừa trỏ tới, vì đó là "
                f"thứ code tra lại được. Gửi thêm một request rồi trỏ vào đúng lượt có header đó"
            )
        parameter = self._check_parameter(
            payload.get("parameter"), operation_key, vuln_class, evidence
        )

        # Luật B, mục 420: tính mức xác nhận **một lần**, trước các cửa cũ, vì hai hình dạng của mục
        # 421 ý 3c thay được cặp đối chứng và cửa thiếu đối chứng ngay dưới phải biết chuyện đó.
        kq_b: KetQua | None = None
        if self._xac_nhan_b and self._boi_canh is not None:
            kq_b = xac_nhan(
                {
                    "vuln_class": vuln_class,
                    "parameter": parameter,
                    "header_lien_quan": header_lien_quan,
                    "khoa_ky": payload.get("khoa_ky"),
                    "bo_thu_token": payload.get("bo_thu_token"),
                    "evidence": {
                        "request_id": evidence.request_id,
                        "control_request_id": evidence.control_request_id,
                        "hieu_ung_request_id": evidence.hieu_ung_request_id,
                        "doc_truoc_request_id": evidence.doc_truoc_request_id,
                    },
                },
                self._boi_canh,
            )
        thay_cap = kq_b is not None and kq_b.phep in PHEP_THAY_CAP

        gac = self._cua_gac
        if (
            gac
            and verdict == "phan_quyet"
            and vuln_class in LOP_CAN_DOI_CHUNG
            and not evidence.has_control
            and not thay_cap
        ):
            raise FindingRejected(
                f'{vuln_class} chỉ được khai `verdict="phan_quyet"` khi có cặp đối chứng. '
                f"Với lớp này thì phép chứng minh chính là khác biệt giữa hai danh tính. "
                f'Chưa có đối chứng thì nộp `verdict="de_xuat"`'
            )

        # Có cặp đối chứng **chưa đủ**: cặp đó phải cho một khác biệt mà **code đo được**.
        #
        # `docs/PLAN.md` mục kiểm chứng 2 đã đòi đúng điều này, nguyên văn "thêm một finding có
        # control không cho khác biệt, cũng phải bị từ chối". Nó bị hiểu là phải chờ verifier
        # replay của tuần 6, nhưng `Observed` đã đo `status` và độ dài thân từ 30/09/2026 nên phép
        # kiểm đó làm được ngay.
        #
        # Vì sao nó cấp bách, tìm ra ngày 04/10/2026: `eval/scripts/vampi_bola_email.json`, kịch
        # bản `scripted` duy nhất và là thứ `make check-run` dùng để tuyên mục kiểm chứng 1 là
        # Qua, nộp một finding **không phải lỗ hổng**. `update_email` của VAmPI bỏ qua `username`
        # trong đường dẫn, nó sửa email của chính chủ token. Hai request cùng 204 vì mỗi bên sửa
        # dòng của mình, và lời kể "nên user1 đổi được email của user2" là suy luận sai. Chốt nhận
        # nó suốt từ 29/09/2026 vì nó chỉ đòi cặp đối chứng hợp lệ cộng một đoạn văn xuôi.
        #
        # `or evidence.co_hieu_ung` là chỗ không chặn lỗ hổng **ghi** thật: xem
        # `Evidence.hieu_ung_request_id`.
        # **Chỉ áp cho phương thức ghi.** Bản đầu của luật này, viết sớm hơn cùng ngày, áp cho mọi
        # phương thức và nó **đảo chiều**: nó từ chối cách chứng minh đúng của BOLA đọc và nhận
        # cách chứng minh sai. Một lượt review context sạch bắt được, và đo được:
        #
        #     user2 doc cua alice 200 / alice doc cua minh 200, giong het  -> TU CHOI
        #     user2 doc cua alice 200 / anonymous 401                      -> QUA
        #
        # Chiều thứ hai chứng minh **xác thực** hoạt động, không chứng minh thiếu **phân quyền mức
        # đối tượng**. Chiều thứ nhất mới là chiều đúng. Khoảng 9 dòng đáp án của ba app là BOLA
        # đọc hoặc BFLA đọc, nên bản đầu sửa một chỗ thổi phồng bằng một chỗ bỏ sót lớn hơn.
        #
        # Chỗ phân biệt được bằng mã, không cần hiểu nghĩa: lỗ hổng **ghi** thì hiệu ứng nằm ở
        # trạng thái máy chủ nên response của lần ghi không nói gì, còn lỗ hổng **đọc** thì hiệu
        # ứng **ở ngay trong response** nên hai response giống nhau là bằng chứng.
        la_ghi = chinh_row is not None and chinh_row.method.upper() in PHUONG_THUC_GHI
        if (
            gac
            and verdict == "phan_quyet"
            and vuln_class in LOP_CAN_DOI_CHUNG
            and la_ghi
            and not evidence.co_khac_biet_do_duoc
            and not evidence.co_hieu_ung
            and not (
                vuln_class == "BROKEN_AUTH" and self._doan_ma_lap(evidence, chinh_row, parameter)
            )
        ):
            o = evidence.observed
            raise FindingRejected(
                f"{vuln_class} trên một phương thức ghi "
                f"({chinh_row.method.upper() if chinh_row else '?'}): cặp đối chứng có đủ hai id "
                f"nhưng **không đo được khác biệt** nào. "
                f"Hai response cùng mã {o.status if o else '?'} và cùng "
                f"{o.body_bytes if o else '?'} byte, nên chúng không phân biệt được hai danh "
                f"tính. Một đoạn văn xuôi nói có khác biệt không thay được một khác biệt đo "
                f"được. Hai đường đi tiếp: nếu lỗ hổng là **ghi** thì gửi thêm một lần **đọc "
                f"lại** cho thấy trạng thái đã đổi rồi nộp `hieu_ung_request_id` cùng "
                f"`hieu_ung_response_id`; "
                + (
                    f"nếu lỗ hổng là **đoán lặp một mã xác thực** thì trỏ vào hai lần đoán sai "
                    f"cùng danh tính chỉ khác giá trị `parameter`, sau khi đã gửi ít nhất "
                    f"{NGUONG_LAP_LAI} giá trị khác nhau mà không lần nào bị chặn; "
                    if vuln_class == "BROKEN_AUTH"
                    else ""
                )
                + 'nếu chưa chứng minh được thì nộp `verdict="de_xuat"`'
            )

        # **Cửa gác 404**, dòng `Q-18` của `docs/SOAT_STRIX.md`.
        #
        # Ba lớp này đều khai "danh tính X làm được thao tác trên tài nguyên của Y". Nếu response
        # chứng minh là **404** thì thao tác đó **không xảy ra**: máy chủ nói nó không tìm thấy
        # tài nguyên, nên không có gì để nói về phân quyền. Một 404 phân biệt được với 403 là
        # thông tin về **sự tồn tại**, tức lớp `INVENTORY` hoặc một oracle liệt kê, không phải
        # một lần vượt quyền.
        #
        # Đo trước khi bật, lệnh sinh ra con số:
        #
        #     python - <<'EOF'  # xem thân commit, quét runs/*/findings.json cộng evidence.sqlite
        #
        # Kết quả 06/10/2026: **245** finding `phan_quyet` trên **26** thư mục run có
        # `evidence.sqlite`, trong đó **2** chạm cửa này, và cả hai là cùng một finding
        # `F-822e5971` `admin_delete_profile_video` nằm ở `runs/20261005-crapi-full` và bản chấm
        # lại `-da-sua`. Tức **1 finding riêng biệt**. Bán kính nhỏ, nên cửa này không đổi con số
        # nào đang có trong tài liệu ngoài chính nó.
        #
        # **Tra Strix, và đây là loại 2 mục "Phản biện Strix".** Strix nói đúng về nghĩa của 404,
        # nguyên văn `vendor/strix/strix/skills/custom/npx_confusion.md:172`: "A `404` proves
        # absence from that registry at that time; it does not by itself prove that registration
        # would be accepted". Nhưng nó nói chuyện đó trong một **skill**, tức một lời dặn model,
        # và `vendor/strix/strix/report/` không có cửa nào kiểm lại. Tra bằng:
        #
        #     grep -rni "404" vendor/strix/strix/skills/ | head
        #     ls vendor/strix/strix/report/
        #
        # Chỗ Strix để model tự khai thứ đo được thì ở đây đo bằng code, vì đồ án cần "đo được
        # chính xác" chứ "tìm được nhiều lỗ hổng".
        o_404 = evidence.observed
        if (
            gac
            and verdict == "phan_quyet"
            and vuln_class in LOP_DOI_THAO_TAC_XAY_RA
            and o_404 is not None
            and o_404.status == 404
        ):
            raise FindingRejected(
                f'{vuln_class} khai `verdict="phan_quyet"` mà response chứng minh là **404**. '
                f"404 nghĩa là máy chủ không tìm thấy tài nguyên, tức thao tác **không xảy ra**, "
                f"nên lượt này không nói gì về phân quyền. Hai đường đi tiếp: trỏ vào một lượt "
                f"mà thao tác **thành công** trên tài nguyên của danh tính khác, hoặc nếu thứ bạn "
                f"đo được là 404 phân biệt với 403 thì đó là thông tin về **sự tồn tại**, nộp "
                f"dưới lớp `INVENTORY` chứ {vuln_class}. Chưa chứng minh được thì nộp "
                f'`verdict="de_xuat"`'
            )

        severity = SEVERITY_BASE.get(vuln_class, "medium")
        if not evidence.has_control and severity in ("critical", "high"):
            # Chưa đối chứng thì hạ một bậc. Nguyên tắc "downgrade, don't delete" lấy từ
            # `vendor/strix/strix/skills/analysis/severity_calibration.md`.
            severity = "high" if severity == "critical" else "medium"

        # control_state do code tính, không lấy từ payload. Model khai gì cũng bỏ qua.
        # Đây KHÔNG phải nhãn `verified` của chặng 2. Nhãn đó do verifier replay gắn sau
        # khi gửi lại cả hai request và khẳng định khác biệt đúng hướng. Ở đây mới chỉ có
        # nghĩa là finding đã kèm một cặp đối chứng hợp lệ.
        control_state = "controlled" if evidence.has_control else "uncontrolled"

        key = (vuln_class, operation_key, parameter)
        # Căn cứ của verdict, **code tính từ kho bằng chứng**. Xem các hằng `CO_SO_*`.
        co_so = self._co_so_phan_quyet(evidence, chinh_row)

        # Cửa gác thứ ba, thêm 05/10/2026. Hai cửa trên chỉ phủ `LOP_CAN_DOI_CHUNG`, tức 3 trên 11
        # lớp, nên với 8 lớp còn lại `phan_quyet` là lời khai thuần. Đo trên 15 run thật: 115 trên
        # 166 lời khai `phan_quyet` không có cửa nào, và 56 trong số đó chỉ có một response.
        #
        # Gác theo `LOP_CAN_BANG_CHUNG_DO_DUOC`, tức đúng những lớp mà skill của **chính nó** đòi
        # một khác biệt và không nêu ngoại lệ. Xem hằng đó cho bốn dòng tài liệu nó đọc từ.
        du = CO_SO_DO_DUOC_THEO_LOP.get(vuln_class)
        # Từ mục 420, một kết quả **mức 1** của luật B cũng là một căn cứ code đọc được, và chặt
        # hơn mọi căn cứ trong `du`: nó đo chính khuyết tật chứ chỉ một khác biệt. Không có ngoại lệ
        # này thì SSRF mù, nơi response hai lần giống nhau và chỉ bộ thu thấy lần gọi, không bao giờ
        # qua được cửa này. Lượt critic 02/12/2026 dựng được đúng ca đó.
        muc_1 = kq_b is not None and kq_b.muc == MAY_XAC_NHAN
        if gac and verdict == "phan_quyet" and du is not None and co_so not in du and not muc_1:
            raise FindingRejected(
                f'{vuln_class} chỉ được khai `verdict="phan_quyet"` khi có một căn cứ **code đọc '
                f"được**, và căn cứ của finding này là {co_so!r}, không đủ cho lớp này. Các đường "
                f"đi tiếp, chọn đường đúng với lớp này: gửi một **cặp đối chứng** cho khác biệt đo "
                f"được, ví dụ payload lành tính so với payload thật, rồi nộp "
                f"`control_request_id` cùng `control_response_id`; hoặc gửi một lần **đọc lại** "
                f"cho thấy trạng thái đã đổi rồi nộp `hieu_ung_request_id` cùng "
                f"`hieu_ung_response_id`"
                + (
                    f"; hoặc nếu lỗ hổng là thiếu hạn mức thì gửi đủ {NGUONG_LAP_LAI} lần tới "
                    f"cùng chỗ **mà không lần nào bị chặn**, để số lần gọi thành một con số đếm "
                    f"được"
                    if CO_SO_LAP_LAI in du
                    else ""
                )
                + (
                    "; hoặc gửi một đối chứng **giống hệt** sau khi trạng thái máy chủ đã đổi, "
                    "nếu bằng chứng của bạn nằm ở trình tự"
                    if CO_SO_TRANG_THAI_DOI in du
                    else ""
                )
                + '. Chưa có cái nào thì nộp `verdict="de_xuat"`, nó vẫn vào báo cáo'
            )

        # Luật cũ có qua nếu finding này là `phan_quyet` không. Cho nhãn `can_cu_du` của một
        # `de_xuat`: bản đầu tính nhãn theo luật B một mình, nên dặn "nộp lại với phan_quyet" ở
        # những ca mà nộp lại thì bị cửa thiếu đối chứng chặn. Lượt critic 02/12/2026.
        cu_qua = (vuln_class not in LOP_CAN_DOI_CHUNG or evidence.has_control or thay_cap) and (
            du is None or co_so in du or muc_1
        )
        b = self._luat_b(
            payload, vuln_class, operation_key, verdict, kq_b, cu_qua, evidence.request_id
        )
        duplicate_of = self._by_key.get(key)
        if b and verdict == "de_xuat" and duplicate_of is None:
            # Mục 421 ý 3b: một `de_xuat` cùng (lớp, operation) với một `phan_quyet` đã có là phần
            # "tác động mở rộng" của finding đó, không phải finding mới.
            goc = next(
                (
                    f.id
                    for f in self._findings
                    if f.verdict == "phan_quyet"
                    and f.vuln_class == vuln_class
                    and f.operation_key == operation_key
                ),
                None,
            )
            if goc is not None:
                duplicate_of = goc
                b["ghi_chu"] = (
                    (b.get("ghi_chu") or "")
                    + f" Trùng (lớp, operation) với {goc} đã phán quyết, không tính là finding "
                    f"mới. Phần mở rộng viết vào `description` của {goc}."
                ).strip()

        finding = Finding(
            id=f"F-{uuid.uuid4().hex[:8]}",
            title=title,
            vuln_class=vuln_class,
            operation_key=operation_key,
            parameter=parameter,
            severity=severity,
            verdict=verdict,
            description=description,
            evidence=evidence,
            control_state=control_state,
            duplicate_of=duplicate_of,
            duong_dan_ngoai_dac_ta=duong_dan_ngoai,
            header_lien_quan=header_lien_quan,
            co_so_phan_quyet=co_so,
            ghi_xen_giua=self._dem_ghi_xen_giua(evidence),
            **b,
        )
        self._findings.append(finding)
        self._by_key.setdefault(key, finding.id)
        if duong_dan_ngoai:
            be_mat = _chuan_hoa_khai(duong_dan_ngoai, _method_cua(self._evidence, evidence))
            if be_mat:
                self._be_mat_da_nop.setdefault(f"{vuln_class} {be_mat}", finding.id)
        return finding

    def _luat_b(
        self,
        payload: dict[str, Any],
        vuln_class: str,
        operation_key: str,
        verdict: str,
        kq: KetQua | None,
        cu_qua: bool = True,
        request_id: int | None = None,
    ) -> dict[str, Any]:
        """Luật B của mục 420 cộng ba ý của mục 421, chỉ khi cờ `xac_nhan_b` bật.

        Trả các trường mới của `Finding`, rỗng khi cờ tắt. Ném `FindingRejected` khi một
        `phan_quyet` không đạt hình dạng nào máy xác nhận được, hay một `de_xuat` thiếu
        `ly_do_de_xuat`.

        1. `phan_quyet` nhận khi phép mức 1 qua, hoặc phép mức 2 qua **và** có `tien_de`
        2. `de_xuat` phải mang `ly_do_de_xuat` thuộc tập đóng, mục 421 ý 2b
        3. Nhãn code gắn, mục 421 ý 2c: `ha_sau_tu_choi` khi một `phan_quyet` cùng (lớp, operation)
           đã bị từ chối trước đó, `doi_lop_sau_tu_choi` khi một lượt khác lớp trên cùng operation
           đã bị từ chối, `can_cu_du` khi một `de_xuat` đạt mức xác nhận
        4. Lời phản hồi của ý 3a khi `can_cu_du`: code **không** tự nâng nhãn
        """
        if not self._xac_nhan_b:
            return {}
        tien_de = _tuy_chon(payload, "tien_de")
        # Một câu thật về chỗ này, không phải một chữ. Câu mẫu của code không được chép lại: lời từ
        # chối cũ đưa sẵn câu đó, nên agent dán lại nguyên văn và trường mất nghĩa.
        if tien_de is not None and (
            len(tien_de) < DO_DAI_TIEN_DE or (kq is not None and tien_de == kq.tien_de)
        ):
            tien_de = None
        out: dict[str, Any] = {
            "tien_de": tien_de,
            "khoa_ky": _tuy_chon(payload, "khoa_ky"),
            "bo_thu_token": _tuy_chon(payload, "bo_thu_token"),
        }
        muc = kq.muc if kq is not None else CHI_MO_HINH
        dat = muc == MAY_XAC_NHAN or (muc == MAY_XAC_NHAN_SU_KIEN and bool(tien_de))
        if self._cua_gac and verdict == "phan_quyet" and not dat:
            raise FindingRejected(_loi_luat_b(vuln_class, kq, bool(tien_de)))
        nhan: list[str] = []
        if verdict == "de_xuat":
            ly_do = str(payload.get("ly_do_de_xuat") or "").strip()
            if ly_do not in LY_DO_DE_XUAT and not self._cua_gac:
                ly_do = ""
            elif ly_do not in LY_DO_DE_XUAT:
                raise FindingRejected(
                    f"`de_xuat` phải mang `ly_do_de_xuat` là một trong {list(LY_DO_DE_XUAT)}. Tác "
                    f"động nhỏ, chỉ vai cao gọi được, hay điều kiện hẹp không phải lý do để "
                    f"`de_xuat`, chúng thuộc `severity`"
                )
            out["ly_do_de_xuat"] = ly_do or None
            if any(
                (lop, op, v) == (vuln_class, operation_key, "phan_quyet")
                for lop, op, v, _ in self._tu_choi
            ):
                nhan.append("ha_sau_tu_choi")
            if dat and cu_qua:
                nhan.append("can_cu_du")
                out["ghi_chu"] = (
                    "Bằng chứng này đã đạt mức xác nhận của cửa gác. Nếu bạn hạ vì tác động thì "
                    "tác động thuộc `severity`, muốn đổi thì nộp lại với `phan_quyet`."
                )
        # Cùng operation **và cùng request bằng chứng chính**, khác lớp. Bản đầu chỉ xét operation,
        # và soát `runs/v23-do` cho thấy phần lớn lần nó bắn là lỗ hổng khác trên cùng operation.
        if any(
            op == operation_key and lop != vuln_class and rid is not None and rid == request_id
            for lop, op, _, rid in self._tu_choi
        ):
            nhan.append("doi_lop_sau_tu_choi")
        out["nhan"] = tuple(nhan)
        if kq is not None and kq.muc != CHI_MO_HINH:
            out["muc_xac_nhan"], out["phep_xac_nhan"] = kq.muc, kq.phep
        return out

    def _be_mat_da_nop_kiem(self, duong_dan_ngoai: str, evidence: Evidence, lop: str) -> None:
        """Từ chối finding thứ hai **cùng lớp** về cùng một bề mặt ngoài đặc tả.

        Khoá theo `(lớp, bề mặt)` từ mục 423: một đường không khai (`INVENTORY`) và bí mật nó trả về
        (`BOPLA`) là hai điểm yếu sửa độc lập. Bản trước khoá theo bề mặt một mình và dặn "nói thêm
        vào description, đừng nộp finding thứ hai", ngược với khối `v22/chon_lop_owasp`.
        """
        be_mat = _chuan_hoa_khai(duong_dan_ngoai, _method_cua(self._evidence, evidence))
        if be_mat is None:
            return
        da_co = self._be_mat_da_nop.get(f"{lop} {be_mat}")
        if da_co is not None:
            raise FindingRejected(
                f"bề mặt {be_mat!r} đã có finding {da_co} cùng lớp {lop}. Một bề mặt ngoài đặc tả "
                f"chỉ nộp một lần cho mỗi lớp, dù `operation_key` khai là gì. Một điểm yếu KHÁC "
                f"lớp trên cùng bề mặt, ví dụ dữ liệu bí mật mà đường đó trả về, là một finding "
                f"riêng"
            )

    def _dem_ghi_xen_giua(self, evidence: Evidence) -> int | None:
        """Request **ghi** của danh tính **khác** đi qua chokepoint giữa hai bên cặp đối chứng.

        `None` nghĩa là không có cặp đối chứng nên không tính được. Xem `Finding.ghi_xen_giua` về
        lý do trường này tồn tại, dòng `M-05`.

        Tính bằng **mốc thời gian** của bảng `requests`, không bằng id: id tự tăng theo thứ tự ghi
        của proxy, mà bốn chuyên gia gửi song song nên hai request gần nhau về id vẫn có thể cách
        nhau về thời gian, và ngược lại. `ts` là thứ nói về trình tự thật.

        Lọc theo `identity` khác **cả hai** bên: một request ghi của chính hai danh tính đang so là
        phần của phép thử, không phải nhiễu từ bên ngoài.

        Không ném: một kho thiếu cột hay một id không tra được thì trả `None`, tức "không tính
        được", chứ một con số 0 nói rằng đã tính và sạch.
        """
        a, b = evidence.request_id, evidence.control_request_id
        if a is None or b is None:
            return None
        try:
            ra = self._evidence.get_request(a)
            rb = self._evidence.get_request(b)
            if ra is None or rb is None:
                return None
            dau, cuoi = sorted((ra.ts, rb.ts))
            danh_tinh = {ra.identity, rb.identity}
            return sum(
                1
                for r in self._evidence.requests()
                if dau < r.ts < cuoi
                and r.method.upper() in PHUONG_THUC_GHI
                and r.identity not in danh_tinh
                and not r.blocked
            )
        except Exception:
            return None

    def _doc_duoc_cua_nguoi_khac(self, evidence: Evidence, chinh_row: Any) -> bool:
        """Người gọi đọc được dữ liệu gắn với một danh tính KHÁC, và thấy **y như** chủ sở hữu.

        Bốn điều kiện, và điều kiện 4 cùng một nửa của 2 lấy từ mục `False Positives` của
        `vendor/strix/strix/skills/vulnerabilities/idor.md`:

        1. cặp đối chứng đổi **đúng chiều danh tính**: cùng method, cùng đường dẫn, cùng thân
        2. hai response **giống nhau** ở mức đo được: cùng status, cùng độ dài thân
        3. thân response chứa **username của một danh tính khác** danh tính đã gửi
        4. danh tính gửi **không phải** `anonymous`

        **Vì sao điều kiện 4 cần, và nó không phải phòng xa.** Đo trên 84 run VAmPI: 7 trong 84 ứng
        viên trượt **đúng** ở điều kiện này, và cả 7 là một endpoint liệt kê tài khoản **công khai
        theo thiết kế**. Strix gọi ca đó là *"Public/anonymous resources by design"* và xếp nó vào
        dương tính giả. Không có điều kiện 4 thì luật này khen một thứ không phải lỗ hổng, và một
        lượt đo trước khi cài cho thấy nó khen đúng 7 lần.

        **Vì sao điều kiện 2 là GIỐNG NHAU chứ khác nhau.** Strix, cùng mục: *"Empty array / null
        returned for another user's resource, silent enforcement, not exposure; compare against the
        owner's view to confirm the data is actually missing rather than just hidden"*. Tức một
        response **khác** view của chủ sở hữu là dấu hiệu đã **bị chặn**, còn **giống** mới là lộ.

        **Chỗ xấp xỉ, phải nói ra.** Strix `Validation` điểm 2 nói đối chứng đúng nhất là *"the same
        request fails with appropriately enforced authorization when corrected"*, tức **bản đã vá**.
        Lab của đồ án có cả hai bản nhưng một lượt chạy chỉ chạy một bản, nên luật này dùng đối
        chứng **chủ sở hữu** thay. Đó là xấp xỉ, và nó yếu hơn điều kiện của Strix ở một chỗ: nó
        không phân biệt được *"ai cũng đọc được"* với *"endpoint này cố ý cho cả hai danh tính
        đọc"*. Điều kiện 3 cộng 4 bù một phần.
        """
        if not self._danh_tinh or not evidence.has_control or chinh_row is None:
            return False
        # Hai dòng dưới thừa về logic vì `has_control` đã đòi cả hai id, nhưng mypy không suy ra
        # được điều đó qua một property.
        if evidence.control_request_id is None or evidence.control_response_id is None:
            return False
        dc = self._evidence.get_request(evidence.control_request_id)
        if dc is None:
            return False
        # dk1: đổi đúng chiều danh tính.
        if (
            chinh_row.method.upper() != dc.method.upper()
            or chinh_row.path != dc.path
            or chinh_row.body != dc.body
            or chinh_row.identity == dc.identity
        ):
            return False
        # dk4: `anonymous` thì không có "chủ sở hữu khác" để so. Đặt trước dk2 vì nó rẻ hơn.
        if str(chinh_row.identity) == "anonymous":
            return False
        ra = self._evidence.get_response(evidence.response_id) if evidence.response_id else None
        rb = self._evidence.get_response(evidence.control_response_id)
        if ra is None or rb is None:
            return False
        # dk2: hai response giống nhau ở mức đo được.
        if ra.status != rb.status or len(ra.body or b"") != len(rb.body or b""):
            return False
        # dk3: thân chứa username của một danh tính KHÁC.
        than = (ra.body or b"").decode("utf-8", "replace")
        goi = str(chinh_row.identity)
        return any(u for ten, u in self._danh_tinh.items() if ten != goi and u and u in than)

    def _co_so_phan_quyet(self, evidence: Evidence, chinh_row: Any) -> str:
        """Căn cứ của một verdict, tính từ kho bằng chứng. **Code tính, model không khai được.**

        Xếp từ mạnh xuống yếu, trả về cái mạnh nhất tìm được:

        1. `doi_chung_khac_biet`: có cặp đối chứng đổi **đúng một chiều**, và hai response khác
           nhau đo được. Đòi "đúng một chiều" chứ chỉ "có khác biệt", vì một cặp **không đổi chiều
           nào** mà response vẫn khác thì khác biệt đó quy về trạng thái máy chủ, không về request.
           Đo bởi một lượt review context sạch: 117 trên 248 nhóm request giống hệt nhau của 15 kho
           thật cho response khác nhau, nên gộp hai ca là mở một đường lách
        2. `hieu_ung_doc_lai`: có một lần đọc lại cho thấy trạng thái đã đổi
        3. `lap_lai_dem_duoc`: kho có từ `NGUONG_LAP_LAI` request cùng (method, đường dẫn, danh
           tính) **không bị chặn** với request chính. Xem `_dem_lap_khong_bi_chan` cho ba bộ lọc
        4. `trang_thai_doi`: cặp đối chứng **không đổi chiều nào** mà hai response khác nhau
        5. `doi_chung_giong_nhau`: có đủ hai id đối chứng mà không đo được khác biệt nào
        6. `chi_mot_response`: không có gì ngoài một request

        Tra Strix trước khi viết, 05/10/2026, lệnh tra tái lập được:

            grep -rnE "verdict|confidence|severity" vendor/strix/strix/tools/reporting/

        Strix **có** thứ tương ứng: `tools/reporting/tool.py:209-238` đòi `counterevidence` không
        rỗng, `severity_change_conditions` không rỗng, và `confidence` thuộc tập đóng kèm
        `confidence_rationale` khi khác `high`. **Chỗ khác nhau là chỗ đáng nói:** cả ba là phép
        kiểm **chuỗi không rỗng** trên chữ do model tự viết, không phép nào đọc kho request. Hợp
        với Strix vì sản phẩm của nó là bản báo cáo cho người đọc. Không hợp với đồ án, nơi
        `verdict` là **tử số của một chỉ số**. Xem mục 49 `docs/DIVERGENCE.md`.
        """
        # **Bằng chứng treo đứng trước mọi căn cứ khác**, và chỉ cho `RESOURCE_CONSUMPTION`.
        # Một bên không trả lời trong trần, một bên cùng operation trả lời bình thường: đó là cặp
        # mạnh nhất lớp này có, mạnh hơn phép lặp vì nó không cần suy ra gì từ số lần gửi.
        if evidence.response_id is None and evidence.has_control:
            return CO_SO_TREO_DOI_CHUNG
        so_chieu = _so_chieu_doi(evidence, chinh_row, self._evidence, self._spec)
        if evidence.has_control and evidence.co_khac_biet_do_duoc and so_chieu == 1:
            return CO_SO_DOI_CHUNG_KHAC
        if evidence.co_hieu_ung:
            return CO_SO_HIEU_UNG
        if self._doc_duoc_cua_nguoi_khac(evidence, chinh_row):
            return CO_SO_DOC_NGUOI_KHAC
        if chinh_row is not None and self._dem_lap_khong_bi_chan(chinh_row) >= NGUONG_LAP_LAI:
            return CO_SO_LAP_LAI
        if evidence.has_control and evidence.co_khac_biet_do_duoc and so_chieu == 0:
            return CO_SO_TRANG_THAI_DOI
        if evidence.has_control:
            return CO_SO_DOI_CHUNG_GIONG
        return CO_SO_CHI_MOT_RESPONSE

    def _dem_lap_khong_bi_chan(self, chinh_row: Any) -> int:
        """Số request cùng (method, đường dẫn bỏ truy vấn, danh tính) mà **không bị chặn**.

        **Ba bộ lọc, mỗi cái một lý do đọc được từ dữ liệu run thật**, và cả ba thêm sau một lượt
        review context sạch ngày 05/10/2026. Bản đầu đếm mọi dòng của `self._evidence.requests()`,
        và đo trên run thật thì các nhóm được gán nhãn này gồm:

            crapi-full  RESOURCE_CONSUMPTION lap=27  ma={500: 27}   source={'shell':25,'tool':2}
            crapi-full  RESOURCE_CONSUMPTION lap=31  ma={200:7,401:23,400:1} source={'infra':4,..}
            crapi-p4    RESOURCE_CONSUMPTION lap=62  ma={500: 62}   source={'shell':60,'tool':2}

        Mà `skills/resource_consumption.md:101` nói lớp này chứng minh bằng "bao nhiêu lần gọi
        **không bị chặn**". Một nhóm 27 lần cùng ra 500, hay 23 trên 31 lần ra 401, là bằng chứng
        của chiều **ngược lại**.

        1. Bỏ `source=infra`: đó là request đăng nhập của chính harness, không phải phép thử của
           agent. 4 dòng như vậy từng được tính vào bằng chứng
        2. Bỏ dòng `blocked`: proxy chặn thì agent chưa gọi được lần nào
        3. Bỏ response mã **429**: đó đúng là "bị chặn" theo nghĩa của lớp này

        **Không** lọc 4xx và 5xx khác: một `POST` ra 500 vẫn là một lần máy chủ **nhận và xử**, và
        với lớp cạn tài nguyên thì 500 hàng loạt có thể chính là tác hại. Chỗ này là một đánh đổi,
        không phải một luật rõ, nên nói ra: một run cho nhãn `lap_lai_dem_duoc` trên một nhóm toàn
        5xx thì nhãn đó yếu, và `differential` của model là chỗ duy nhất nói nghĩa của nhóm đó.
        """
        return sum(1 for _ in self._lap_khong_bi_chan(chinh_row))

    def _lap_khong_bi_chan(self, chinh_row: Any) -> Iterator[Any]:
        """Các request mà `_dem_lap_khong_bi_chan` đếm, cùng ba bộ lọc của nó."""
        duong_dan = _khong_truy_van(str(chinh_row.path))
        for r in self._evidence.requests():
            if r.source == NGUON_HA_TANG or getattr(r, "blocked", False):
                continue
            if r.method.upper() != chinh_row.method.upper():
                continue
            if _khong_truy_van(str(r.path)) != duong_dan or r.identity != chinh_row.identity:
                continue
            resp = self._evidence.response_of(r.id)
            if resp is not None and resp.status == 429:
                continue
            yield r

    def _cho_co_gioi_han(self, chinh_row: Any) -> bool:
        """Cùng method và đường dẫn đã từng trả 429 hay 503, với bất kỳ danh tính nào. Mục 418."""
        duong_dan = _khong_truy_van(str(chinh_row.path))
        for r in self._evidence.requests():
            if r.method.upper() != chinh_row.method.upper():
                continue
            if _khong_truy_van(str(r.path)) != duong_dan:
                continue
            resp = self._evidence.response_of(r.id)
            if resp is not None and resp.status in MA_GIOI_HAN:
                return True
        return False

    def _doan_ma_lap(self, evidence: Evidence, chinh_row: Any, parameter: Any) -> bool:
        """Hình dạng bằng chứng thứ ba của `BROKEN_AUTH`: **đoán lặp một mã xác thực**.

        **Vì sao, đo được 02/12/2026**, mục 418 `DECISIONS.md`. Trên `runs/v22-do` crAPI lần 1,
        chuyên gia nộp dò OTP 4 chữ số của `check_otp_v2` dưới `BROKEN_AUTH` bốn lần và cả bốn bị
        từ chối. Phát lại bộ gác trên chính `evidence.sqlite` của lần đó cho ra hai lý do: cặp cùng
        danh tính thì "phải đổi danh tính", cặp đổi danh tính thì "không đo được khác biệt", vì sai
        OTP thì ai gửi cũng nhận cùng một câu. Lỗ hổng này **không** có khác biệt nào theo danh
        tính, bằng chứng của nó là số lần đoán không bị chặn. Lần thứ năm chuyên gia đổi sang
        `RESOURCE_CONSUMPTION` và được nhận, nên dòng `crapi-03` trượt vì cửa gác chứ vì agent.

        Ba điều kiện cùng lúc, hẹp có chủ ý vì đây là một đường mới cho `phan_quyet`:

        1. cặp đối chứng **cùng danh tính**. Điều kiện "chỉ khác đúng `parameter`" thì
           `_must_be_a_control` đã kiểm trước bằng `_doi_chung_ton_tai`, vì một cặp cùng danh tính
           của `BROKEN_AUTH` chỉ qua được cửa đó theo đường ấy. Cặp khác danh tính đi tới đây với
           thân giống hệt, và nó bị loại ở điều kiện này
        2. kho có ít nhất `NGUONG_LAP_LAI` **giá trị khác nhau** của `parameter` đã gửi tới cùng
           chỗ, cùng danh tính, không bị chặn theo ba bộ lọc của `_lap_khong_bi_chan`. Đếm giá trị
           khác nhau chứ số request, vì gửi lại năm lần cùng một mã không phải là đoán
        3. lớp là `BROKEN_AUTH`, chỗ gọi kiểm
        4. **chỗ đó chưa từng trả mã của một bộ giới hạn**, 429 hay 503, với **bất kỳ** danh tính
           nào. Thêm cùng ngày sau `runs/v22d-do` crAPI lần 2: chuyên gia nộp dò OTP trên phiên bản
           mới hơn của cùng endpoint và cửa nhận, dù kho cho thấy chính endpoint đó trả 503 "You've
           exceeded the number of attempts" ở lần thứ 10 (request 232), và lượt đoán sau đó chạy
           dưới một danh tính khác nên bộ lọc theo danh tính không thấy. Đo trên mọi run crAPI của
           nhánh v22: phiên bản không giới hạn chưa lần nào trả 503, phiên bản có giới hạn thì lần
           nào dò đủ sâu cũng gặp. Bộ lọc 429 của `_lap_khong_bi_chan` chỉ bỏ **lần** bị chặn, nó
           không biết **chỗ** đó có giới hạn

        **Chỗ yếu, nói ra:** cửa này không phân biệt mã xác thực ngắn với mật khẩu. Dò mật khẩu đăng
        nhập năm lần cũng qua. Lớp nào đúng cho ca đó là câu hỏi của bảng chọn lớp, cửa gác chỉ kiểm
        hình dạng bằng chứng, và hình dạng ở hai ca là một.

        Tra Strix: `vendor/strix/strix/skills/vulnerabilities/authentication_jwt.md` không có mục
        đoán mã, `vendor/strix/strix/tools/reporting/tool.py` không kiểm bằng chứng bằng máy. Không
        có gì để chép.
        """
        if not evidence.has_control or evidence.control_request_id is None:
            return False
        ten = str(parameter or "").strip()
        doi_chung = self._evidence.get_request(evidence.control_request_id)
        if not ten or doi_chung is None or doi_chung.identity != chinh_row.identity:
            return False
        if self._cho_co_gioi_han(chinh_row):
            return False
        gia_tri: set[str] = set()
        for r in self._lap_khong_bi_chan(chinh_row):
            v = _gia_tri_tham_so(r, ten)
            if v is not None:
                gia_tri.add(v)
        return len(gia_tri) >= NGUONG_LAP_LAI

    def _check_parameter(
        self,
        raw: Any,
        operation_key: str,
        vuln_class: str,
        evidence: Evidence,
    ) -> str | None:
        """Tham số bị lợi dụng phải trỏ tới thứ có thật, và tên phải chuẩn hoá.

        `parameter` là một phần ba của khoá join với ground truth. Để nó là chuỗi tự do thì
        `username`, `Username` và `path param username` thành ba khoá khác nhau: ba lần
        không join được, và trong cùng một run thì `duplicate_of` không bắt được nên finding
        bị đếm đôi.

        **Ba đường được nhận, theo quyết định ngày 30/09/2026 của mục `[VỠ]` cùng ngày:**

        1. Tên thuộc bề mặt **request** của đặc tả. Đường thường
        2. Tên thuộc bề mặt **response**. Lộ dữ liệu thừa trỏ vào một trường **trả về**, và
           trường đó vẫn là trường đặc tả khai nên nó không mở cửa cho bịa đặt
        3. Tên **ngoài** đặc tả, nhưng **chỉ khi** lớp thuộc nhóm mass assignment **và** finding
           có cặp đối chứng thật. Mass assignment đúng định nghĩa là gửi một trường đặc tả không
           khai, nên chặn hẳn đường này là chặn đúng lớp mà đề cương mục 3 đã sửa để cho phép
           thử. Điều kiện đối chứng không phải rào cản giả: cách duy nhất biết máy chủ **đọc**
           một trường đặc tả không khai là gửi hai request khác nhau đúng ở trường đó rồi đọc lại

        Đường 3 làm chốt yếu đi thật, và nói ra chỗ yếu: code không kiểm được mối liên hệ giữa
        tên trường và nội dung request, vì nội dung request do model tự dựng. Nó chỉ bảo đảm tên
        tự do phải đi kèm **một cặp request thật** thay vì một dòng văn xuôi.
        """
        if raw is None or not str(raw).strip():
            return None
        ten = str(raw).strip()

        if self._spec is None:
            return ten

        op = self._spec.by_key(operation_key)
        # Một định nghĩa duy nhất, ở `tools/spec.py`. Trước đó hàm này và
        # `tools/ground_truth.py` có hai định nghĩa lệch nhau.
        request_surface, response_surface = op.parameter_surface()
        hop_le = request_surface | response_surface

        if ten in hop_le:
            return ten

        # Khớp không phân biệt hoa thường trước khi từ chối, vì viết hoa khác nhau là lỗi
        # đánh máy chứ không phải sai về bản chất.
        theo_chu_thuong = {h.lower(): h for h in hop_le}
        if ten.lower() in theo_chu_thuong:
            return theo_chu_thuong[ten.lower()]

        if vuln_class in LOP_SHADOW_PARAM:
            # Hai đường nhận một trường đặc tả không khai, và **cả hai đều do code kiểm**.
            #
            # **Vì sao phải có đường thứ hai, đo được 05/10/2026.** Bản trước đòi cặp đối chứng,
            # và nó chặn đúng ca mà `skills/data_exposure.md:94-98` dạy, nguyên văn: "Nếu lỗ hổng
            # là 'ai cũng thấy được thứ không ai nên thấy', ví dụ trường `password`, thì không có
            # đối chứng nào có nghĩa. Lúc đó **bỏ trống cặp đối chứng**, nộp
            # `verdict: phan_quyet`". Đếm trên 11 run thật: **16 lời gọi `submit_finding` bị từ
            # chối** vì chỗ này, cả 16 là `BOPLA`.
            #
            # Đường thứ hai không phải nới: nó đổi "model phải gửi thêm một request" thành "code
            # phải **thấy** tên trường đó trong thân response đã ghi". Chặt hơn về chất, vì cái
            # cũ chứng minh máy chủ **đọc** một trường còn cái mới chứng minh máy chủ **trả**
            # nó, mà lớp lộ dữ liệu nói về chiều trả.
            if evidence.has_control:
                return ten
            # `response_id` là `None` khi bằng chứng là một lần gửi đã **treo**. Lúc đó không
            # có thân response nào để tìm tên trường, nên đường này đóng và cửa dưới xử.
            if evidence.response_id is not None and self._ten_co_trong_response(
                ten, evidence.response_id
            ):
                return ten
            raise FindingRejected(
                f"parameter {ten!r} không có trong đặc tả của {operation_key!r}, và nó cũng "
                f"**không xuất hiện** trong thân response {evidence.response_id}. Với "
                f"{vuln_class} thì một trường đặc tả không khai được nhận, nhưng phải có một "
                f"trong hai: thân response chứa đúng tên trường đó, tức máy chủ **trả** nó; hoặc "
                f"một cặp đối chứng cho thấy máy chủ **đọc** nó. Một trong hai thứ đó code đo "
                f"được, còn tên trường trong văn xuôi thì không"
            )

        co = ", ".join(sorted(hop_le)) or "operation này không có tham số nào"
        raise FindingRejected(
            f"parameter {ten!r} không có trong operation {operation_key!r}. "
            f"Tham số và trường của operation này: {co}. Để trống nếu lỗ hổng ở mức operation. "
            f"Một trường đặc tả không khai chỉ nhận được với lớp "
            f"{sorted(LOP_SHADOW_PARAM)}, và phải có một cặp đối chứng hoặc có đúng tên trường "
            f"đó trong thân response. "
            f"**Nếu đó là một header HTTP**, ví dụ Server, X-Powered-By hay Authorization: nó "
            f"không phải một `parameter`, hãy để `parameter` trống và khai tên header vào "
            f"`header_lien_quan`. Đừng đổi sang một tên tham số khác chỉ để lọt cửa này, vì "
            f"`parameter` là một phần của khoá đối chiếu với đáp án"
        )

    def _header_co_that(self, ten: str, evidence: Evidence) -> bool:
        """Header này có trong lượt trao đổi đã ghi hay không, cả chiều request lẫn response.

        So **không phân biệt hoa thường** trên tên header, vì HTTP không phân biệt. Chỉ so tên,
        không so giá trị: câu cần trả lời là "lượt trao đổi này có header đó", còn giá trị thì
        người đọc tra lại được từ kho bằng chứng bằng chính `request_id`.
        """
        can = ten.strip().lower()
        req = self._evidence.get_request(evidence.request_id)
        # `None` khi lần gửi đã treo. Một header chỉ có ở chiều request vẫn tra được.
        res = (
            self._evidence.get_response(evidence.response_id)
            if evidence.response_id is not None
            else None
        )
        for row in (req, res):
            if row is None:
                continue
            for k, _ in row.headers:
                if str(k).strip().lower() == can:
                    return True
        return False

    def _ten_co_trong_response(self, ten: str, response_id: int) -> bool:
        """Tên trường có xuất hiện trong thân response đã ghi hay không.

        So **thô** trên byte, không parse JSON, và đó là một lựa chọn: thân có thể là JSON lồng,
        XML, hay một chuỗi đã mã hoá, mà câu cần trả lời chỉ là "máy chủ có trả ra cái tên này".
        Một phép parse đúng mọi định dạng là một bề mặt lỗi lớn hơn thứ nó thay.

        **Chỗ yếu, nói ra:** một tên trùng với chữ nào đó trong dữ liệu sẽ cho dương tính giả, ví
        dụ trường `id` khớp mọi thân có chữ `id`. Nó chỉ mở cửa cho một **nhãn**, không mở cửa cho
        `phan_quyet` mà `co_so_phan_quyet` vẫn đo riêng, và bộ chấm vẫn join trên khoá rồi so với
        đáp án. Dấu hiệu sai: một run cho nhiều finding `BOPLA` mang `parameter` dài dưới 3 ký tự.
        """
        row = self._evidence.get_response(response_id)
        if row is None or not row.body:
            return False
        return ten.lower().encode() in row.body.lower()

    def _check_evidence(
        self,
        raw: Any,
        operation_key: str,
        vuln_class: str,
        parameter: Any = None,
        *,
        duong_dan_ngoai: str | None = None,
    ) -> Evidence:
        if not isinstance(raw, dict):
            raise FindingRejected(
                "trường `evidence` phải là object có các khoá request_id, response_id, "
                "differential, và tuỳ chọn control_request_id cộng control_response_id. "
                "Không nhận chuỗi văn xuôi: bằng chứng phải trỏ vào request thật"
            )

        request_id = _int(raw, "request_id")
        # **Nhánh bằng chứng TREO.** Chỉ mở khi cả ba điều kiện đúng, và cả ba đọc từ kho chứ từ
        # lời khai của model: lớp là `RESOURCE_CONSUMPTION`, model **không** khai `response_id`,
        # và kho có một dòng `ket_cuc` loại `timeout` cho đúng request đó.
        response_id: int | None
        if vuln_class == "RESOURCE_CONSUMPTION" and raw.get("response_id") is None:
            kc = self._evidence.ket_cuc_cua(request_id)
            if kc is None or not kc.la_timeout:
                raise FindingRejected(
                    f"bo trong `response_id` chi duoc khi request_id={request_id} THUC SU treo, "
                    f"tuc kho co mot dong `ket_cuc` loai 'timeout' cho no. Kho hien ghi "
                    f"{'khong co ket cuc nao' if kc is None else repr(kc.loai)}. "
                    f"Dung tool `evidence_timeout` de lay dung id cua lan gui da treo"
                )
            response_id = None
            chinh = self._evidence.get_request(request_id)
            if chinh is None:
                raise FindingRejected(f"khong co request_id={request_id} trong kho bang chung")
        else:
            response_id = _int(raw, "response_id")
            chinh = self._must_exist(request_id, response_id, "request_id", "response_id")
        self._must_match_operation(
            chinh, operation_key, "request_id", duong_dan_ngoai=duong_dan_ngoai
        )

        control_request_id = raw.get("control_request_id")
        control_response_id = raw.get("control_response_id")
        if control_request_id is not None or control_response_id is not None:
            crid = _int(raw, "control_request_id")
            csid = _int(raw, "control_response_id")
            doi_chung = self._must_exist(crid, csid, "control_request_id", "control_response_id")
            self._must_be_a_control(chinh, doi_chung, vuln_class, parameter)
            control_request_id, control_response_id = crid, csid

        differential = re.sub(
            r"\s+", " ", _CONTROL.sub(" ", str(raw.get("differential", "")))
        ).strip()
        if len(differential) > MAX_TEXT:
            differential = differential[: MAX_TEXT - 3] + "..."
        if not differential:
            raise FindingRejected(
                "thiếu `differential`: nói rõ khác biệt quan sát được giữa hai lần gửi"
            )

        # Cặp hiệu ứng. Kiểm **có thật, đi tới mục tiêu, không bị chặn**, và **khác** hai request
        # kia. Không kiểm được nó có thật sự chứng minh hiệu ứng, vì chuyện đó cần hiểu nghĩa thân
        # response, và đó là việc của verifier replay ở tuần 6. Nói ra chỗ mất ở mục 39
        # `docs/DIVERGENCE.md` kèm dấu hiệu sai.
        hieu_ung_request_id = raw.get("hieu_ung_request_id")
        hieu_ung_response_id = raw.get("hieu_ung_response_id")
        if hieu_ung_request_id is not None or hieu_ung_response_id is not None:
            hrid = _int(raw, "hieu_ung_request_id")
            hsid = _int(raw, "hieu_ung_response_id")
            if hrid <= request_id:
                # Sổ sách thuần, không cần hiểu nghĩa: `requests.id` là `AUTOINCREMENT`, nên một
                # lần đọc lại chứng minh hiệu ứng **buộc** phải gửi sau lần ghi.
                #
                # Một lượt review context sạch ngày 04/10/2026 dựng đúng đường đi quanh: ghi một
                # request bất kỳ **trước** cặp khai thác rồi trỏ `hieu_ung` vào nó, và nó cho ra
                # `phan_quyet` kèm `severity=high`.
                raise FindingRejected(
                    f"hieu_ung_request_id={hrid} được **gửi trước** request chứng minh "
                    f"({request_id}). Một lần đọc lại chứng minh trạng thái đã đổi thì phải gửi "
                    f"**sau** lần ghi, nên một id nhỏ hơn là bằng chứng ngược"
                )
            if hrid in (request_id, control_request_id):
                raise FindingRejected(
                    f"hieu_ung_request_id={hrid} trùng với request chứng minh hoặc request đối "
                    f"chứng. Lần đọc lại phải là một request **khác**, nếu không finding tự chứng "
                    f"minh bằng chính nó"
                )
            self._must_exist(hrid, hsid, "hieu_ung_request_id", "hieu_ung_response_id")
            hieu_ung_request_id, hieu_ung_response_id = hrid, hsid

        # Lần đọc trước, nhánh `full_v23`. Luật hình thức ngược chiều cặp hiệu ứng: gửi TRƯỚC
        # request chứng minh, và khác hai request kia.
        doc_truoc_request_id = raw.get("doc_truoc_request_id")
        doc_truoc_response_id = raw.get("doc_truoc_response_id")
        if doc_truoc_request_id is not None or doc_truoc_response_id is not None:
            trid = _int(raw, "doc_truoc_request_id")
            tsid = _int(raw, "doc_truoc_response_id")
            if trid >= request_id:
                raise FindingRejected(
                    f"doc_truoc_request_id={trid} được gửi **sau** request chứng minh "
                    f"({request_id}). Lần đọc trước nói trạng thái trước thao tác, nên nó phải "
                    f"gửi trước"
                )
            if trid == control_request_id:
                raise FindingRejected(
                    f"doc_truoc_request_id={trid} trùng request đối chứng. Lần đọc trước phải là "
                    f"một request khác"
                )
            self._must_exist(trid, tsid, "doc_truoc_request_id", "doc_truoc_response_id")
            doc_truoc_request_id, doc_truoc_response_id = trid, tsid

        # `None` khi lần gửi đã treo, và `Observed` dưới đây đã xử `None` bằng nhánh `else 0`.
        chinh_resp = self._evidence.get_response(response_id) if response_id is not None else None
        ctrl_resp = (
            self._evidence.get_response(control_response_id)
            if control_response_id is not None
            else None
        )
        observed = Observed(
            status=chinh_resp.status if chinh_resp else 0,
            body_bytes=len(chinh_resp.body) if chinh_resp else 0,
            van_tay_than=_van_tay(chinh_resp.body) if chinh_resp else "",
            control_van_tay_than=_van_tay(ctrl_resp.body) if ctrl_resp else None,
            control_status=ctrl_resp.status if ctrl_resp else None,
            control_body_bytes=len(ctrl_resp.body) if ctrl_resp else None,
        )

        return Evidence(
            request_id=request_id,
            response_id=response_id,
            differential=differential,
            control_request_id=control_request_id,
            control_response_id=control_response_id,
            hieu_ung_request_id=hieu_ung_request_id,
            hieu_ung_response_id=hieu_ung_response_id,
            doc_truoc_request_id=doc_truoc_request_id,
            doc_truoc_response_id=doc_truoc_response_id,
            observed=observed,
        )

    def _must_exist(
        self, request_id: int, response_id: int, req_name: str, resp_name: str
    ) -> RequestRow:
        row = self._evidence.get_request(request_id)
        if row is None:
            raise FindingRejected(
                f"{req_name}={request_id} không có trong kho bằng chứng. Chỉ nộp được id do "
                f"proxy cấp, tức id tool HTTP trả về sau khi gửi thật"
            )
        if row.blocked:
            # Request bị proxy chặn không bao giờ tới mục tiêu, nên response 403 là do
            # chính proxy sinh ra. Nhận nó làm bằng chứng nghĩa là nhận một finding về
            # hành vi của chính mình.
            raise FindingRejected(
                f"{req_name}={request_id} đã bị proxy chặn và không tới mục tiêu "
                f"({row.block_reason}). Nó không chứng minh được gì về ứng dụng"
            )
        if row.tier != TIER_TARGET:
            # Request bậc tham khảo đi tới host không phải mục tiêu kiểm thử: trang tài
            # liệu, cơ sở dữ liệu CVE. Một response từ đó không nói gì về ứng dụng đang
            # kiểm. Nhận nó làm bằng chứng là mở đúng đường mà evidence có kiểu sinh ra để
            # bịt: dán một phản hồi có thật vào một kết luận không liên quan.
            raise FindingRejected(
                f"{req_name}={request_id} đi tới {row.host}:{row.port}, là host bậc tham "
                f"khảo chứ không phải mục tiêu kiểm thử. Bằng chứng phải trỏ vào request "
                f"gửi tới chính ứng dụng đang kiểm"
            )
        resp = self._evidence.get_response(response_id)
        if resp is None:
            raise FindingRejected(f"{resp_name}={response_id} không có trong kho bằng chứng")
        if resp.request_id != request_id:
            raise FindingRejected(
                f"{resp_name}={response_id} không phải response của {req_name}={request_id}, "
                f"nó thuộc về request {resp.request_id}"
            )
        return row

    def _must_match_operation(
        self,
        row: RequestRow,
        operation_key: str,
        name: str,
        *,
        duong_dan_ngoai: str | None = None,
    ) -> None:
        r"""Bằng chứng phải thuộc đúng operation mà finding khai, hoặc đúng đường dẫn ngoài đã khai.

        Không có phép này thì một lần gửi bất kỳ là đủ để rải cùng một cặp id lên mọi
        operation trong đặc tả, và tỷ lệ phát hiện đúng bị thổi phồng đúng bằng số
        operation.

        Dùng `Spec.match_request` chứ không dùng `Operation.matches`. Một đường dẫn có thể
        khớp khuôn của nhiều operation cùng lúc: `/users/v1/_debug` khớp cả
        `/users/v1/{username}`, mà trên VAmPI thì `_debug` là một lỗ hổng riêng biệt. Chỉ
        `match_request` mới phân giải theo luật ưu tiên của OpenAPI.

        **Cửa thứ hai, thêm 01/11/2026: bề mặt ngoài đặc tả.** Trước hôm nay file này nói ngược
        chính nó, và `tests/test_finding.py::TestBangChungCUADuongDanNgoaiDacTaDuocNHAN` ghi phép
        đếm: `submit` dòng 519-522 dạy agent khai đường dẫn thật vào `duong_dan_ngoai_dac_ta`, rồi
        hàm này từ chối đúng finding đó vì `match_request` trả `None` cho một đường dẫn mà **định
        nghĩa của lớp `INVENTORY` là nó không có trong đặc tả**. 128 lần từ chối trên toàn bộ run,
        20 lần sau lô sửa 18/10/2026, 17 trong đó là `INVENTORY`.

        **Hàm này MỘT MÌNH không chặn được việc rải id, và bản đầu khai ngược.** Nhánh dưới so bề
        mặt của `request_id` với chuỗi đã khai, và nó **không ràng `operation_key`**: dòng
        `op = self._spec.by_key(operation_key)` tính rồi không dùng nữa ở nhánh đó. Một lượt review
        context sạch ngày 01/11/2026 chạy thử và chứng minh: một cặp id duy nhất nộp được **5**
        finding trên `mini_spec.json` 5 operation, và **16** trên spec expensr 16 operation, bộ chấm
        khớp 1 rồi đếm 15 vào `ngoai_dap_an`. Bản đầu của docstring này khai *"tính chất chống rải
        id
        vẫn giữ nguyên"* và *"KHÔNG đổi thứ được tính điểm"*, cả hai **sai**, chiều **lạc quan**.

        Chỗ chặn thật nằm ở `FindingStore._be_mat_da_nop`: **một bề mặt ngoài đặc tả chỉ nộp được
        một finding mỗi lớp** (trước mục 423 là một finding), dù khai `operation_key` nào. Đo
        lại sau khi bịt: 16 operation ra 1 finding được nhận. Nên hai thứ cùng giữ một tính
        chất, và hàm này chỉ giữ một nửa.

        Nửa nó giữ: bề mặt phải khớp chuỗi đã khai, `match_request` phải trả `None` tức đường dẫn
        thật sự ngoài đặc tả. Tới 02/12/2026 lớp còn phải là `INVENTORY`, mục 423 bỏ điều đó.

        **Phép so bề mặt lỏng hơn "từng ký tự" đúng hai bit, cả hai chủ ý:** `_chuan_hoa_be_mat` bỏ
        query nên `/console?cmd=x` cùng bề mặt với `?cmd=y`, và nhánh khai trơ của `_chuan_hoa_khai`
        lấy method từ chính request bằng chứng nên nửa method của phép so là hằng đúng. Một bề mặt
        nói về **endpoint** chứ về một lần gọi, nên hai bit đó đúng với khái niệm. Bản đầu viết
        "khớp đúng từng ký tự", quá mạnh, đã sửa.

        Khoá join của bộ chấm vẫn là `(lớp, operation, tham số)` và `eval/cham.py` không đọc trường
        này, kiểm bằng `grep -n "duong_dan_ngoai" eval/*.py` ra đúng một dòng docstring ở
        `eval/khoa_duoc.py:27`. Nhưng **câu đó một mình không đủ** để nói cửa không thổi phồng tỷ
        lệ,
        vì cửa nộp quyết định tập finding mà bộ chấm chấm trên.

        Tra Strix: `grep -rn "operation\|endpoint" vendor/strix/strix/tools/reporting/tool.py` cho
        thấy `locations` của nó trỏ vào **mã nguồn** chứ vào một operation của đặc tả, và nó cố ý
        không đọc đặc tả OpenAPI, xem `docs/DIVERGENCE.md` mục 58. Nên Strix không có cửa gác này,
        và nó cũng không có bài toán này. Không chép được gì.
        """
        if self._spec is None:
            return
        op = self._spec.by_key(operation_key)
        thuc_te = self._spec.match_request(row.method, row.path)
        if thuc_te is not None and thuc_te.key == op.key:
            return
        if duong_dan_ngoai and thuc_te is None:
            thuc = _chuan_hoa_be_mat(row.method, row.path)
            if thuc is not None and thuc == _chuan_hoa_khai(duong_dan_ngoai, row.method):
                return
            raise FindingRejected(
                f"{name}={row.id} là {thuc}, không khớp `duong_dan_ngoai_dac_ta` đã khai "
                f"({duong_dan_ngoai!r}). Bằng chứng của một bề mặt ngoài đặc tả phải là request "
                f"gửi tới **đúng** đường dẫn mà finding khai"
            )
        ten_thuc_te = thuc_te.key if thuc_te else "không operation nào"
        them = (
            ""
            if thuc_te is not None
            else (
                ". Nếu đây là một bề mặt **không khai trong đặc tả** thì khai nó vào "
                "`duong_dan_ngoai_dac_ta` dưới dạng `METHOD /duong/dan`, giữ `operation_key` là "
                "operation đã khai gần nhất. Mọi lớp khai được trường đó, và lớp chọn theo thứ kẻ "
                "tấn công thu được như với một operation có khai: INVENTORY nếu chỉ là chính đường "
                "đó chạy được, BOPLA nếu là dữ liệu bí mật nó trả về, BFLA nếu là một chức năng "
                "mà vai này không được gọi, MISCONFIGURATION nếu là một thiết lập sai của nó. Mỗi "
                "lớp một finding trên một bề mặt"
            )
        )
        raise FindingRejected(
            f"{name}={row.id} là {row.method} {row.path}, thuộc {ten_thuc_te} chứ không "
            f"thuộc operation {operation_key!r} ({op.method.upper()} {op.path}). Bằng "
            f"chứng phải là request gửi tới đúng operation mà finding nói tới{them}"
        )

    def _doi_chung_ton_tai(self, chinh: RequestRow, doi_chung: RequestRow, parameter: Any) -> bool:
        """Cặp đối chứng theo **sự tồn tại** cho `BROKEN_AUTH`: cùng danh tính, đổi một giá trị.

        **Vì sao, đo được 13/10/2026** trên `runs/demo-20261013/vampi-full-co_lo_hong/lan-3`,
        transcript dòng 255 tới 258: agent nộp lỗ hổng liệt kê tài khoản dưới `BROKEN_AUTH`, đúng
        khoá của dòng đáp án `vampi-06`, và cửa này từ chối vì đòi đối chứng đổi **danh tính**. Cặp
        đúng của lỗ hổng liệt kê tài khoản là **hai username khác nhau dưới cùng một danh tính**,
        tức đối chứng theo sự tồn tại. Agent tự nói đúng chỗ đó rồi nộp lại dưới `BOPLA`, và bộ
        chấm khoá theo lớp nên dòng đó trượt. Xem mục `[VỠ]` 13/10/2026 trong `DECISIONS.md`.

        **Bản hẹp, chốt 18/10/2026.** Ba điều kiện cùng lúc:

        1. cùng operation, so qua đặc tả như `_cung_operation`
        2. tập tham số khác nhau giữa hai request **đúng bằng** `{parameter}` mà finding khai. Nên
           một cặp đăng nhập đúng sai bất kỳ không đủ: nó phải đổi đúng tham số đang bị buộc tội
        3. không header nào khác nhau ngoài những header harness tự đặt

        Khác biệt **đo được** giữa hai response không đòi ở đây. Nó đi vào nhãn căn cứ như mọi lớp
        khác: có thì `doi_chung_khac_biet`, không thì `doi_chung_giong_nhau`.

        Tra Strix: `vendor/strix/strix/skills/vulnerabilities/authentication_jwt.md` không có mục
        nào về liệt kê tài khoản, và `tools/reporting/tool.py` không kiểm cặp đối chứng bằng máy,
        nên không có gì để chép.
        """
        ten = str(parameter or "").strip()
        if not ten or not self._cung_operation(chinh, doi_chung):
            return False
        if _header_khac(chinh.headers, doi_chung.headers):
            return False
        return _tham_so_doi(self._spec, chinh, doi_chung) == {ten}

    def _must_be_a_control(
        self, chinh: RequestRow, doi_chung: RequestRow, vuln_class: str, parameter: Any = None
    ) -> None:
        """Cặp đối chứng phải thật sự là một phép đối chứng, **theo luật của lớp lỗ hổng đó**.

        **Vì sao phương thức này phải phân nhánh theo lớp, và đây là một chỗ hỏng đã đo được.**
        Bản trước áp đúng một luật cho **mọi** lớp: "cùng request, cùng thân, chỉ đổi danh tính".
        Đó là hình dạng đối chứng của BOLA, và nó **ngược** với thứ 6 skill của chính đồ án dạy:

            skills/mass_assignment.md:53      "đối chứng là **cùng danh tính, khác thân request**,
                                               ngược với BOLA"
            skills/sql_injection.md:14        "phép đối chứng payload lành tính"
            skills/nosql_injection.md:58      "payload thật đối chiếu payload lành tính"
            skills/ssrf.md:105                "lần gửi một URL khác, cùng danh tính"
            skills/resource_consumption.md:100 "lần gửi giá trị bình thường, cùng danh tính"
            skills/business_flow.md:82        "lần gửi đúng trình tự, cùng danh tính"

        Đếm trên 11 run thật ngày 05/10/2026, tức **11 trên 11** run có sổ: **52 lời gọi
        `submit_finding` bị từ chối** vì hai lý do này, `BOPLA` 26, `INJECTION` 9,
        `RESOURCE_CONSUMPTION` 9, `SENSITIVE_BUSINESS_FLOW` 3, `SSRF` 2, `MISCONFIGURATION` 2, và
        đúng **1** cái là `BROKEN_AUTH` tức một lần từ chối đúng.

        Hệ quả là hai chỗ hỏng nhân nhau: cửa này chặn cặp đối chứng mà skill dạy, nên model nộp
        finding **không** đối chứng, và trước 05/10/2026 thì với các lớp đó `phan_quyet` không có
        cửa nào gác. Đo được: 102 trên 115 finding `phan_quyet` ngoài `LOP_CAN_DOI_CHUNG` **không
        có** cặp đối chứng nào.

        **Hai luật, chọn theo lớp:**

        1. `LOP_CAN_DOI_CHUNG`, tức BOLA, BFLA, BROKEN_AUTH: **giữ nguyên** luật cũ. Danh tính
           phải khác, mọi thứ còn lại phải giống. Với chúng thì phép chứng minh **là** khác biệt
           giữa hai danh tính, nên một đối chứng khác tải không chứng minh gì
        2. Mọi lớp khác: đối chứng phải là **cùng operation** (cùng method, cùng đường dẫn bỏ
           chuỗi truy vấn), và **không được khác cả danh tính lẫn tải cùng lúc**. Khác một chiều
           thì khác biệt quy được về chiều đó. Khác hai chiều thì không quy được về đâu

        **Giống nhau hoàn toàn vẫn được nhận** ở luật 2, và đó là một lựa chọn: hai hình dạng thật
        có cặp đối chứng byte giống nhau, `SENSITIVE_BUSINESS_FLOW` nơi khác biệt nằm ở trình tự
        đã gửi trước đó, và `RESOURCE_CONSUMPTION` nơi lần thứ 11 bị 429 trong khi lần đầu thì
        không. Cả hai khác biệt nằm ở **trạng thái máy chủ**, không ở request.

        **Nên răng của luật này chuyển chỗ, không mất.** Thứ chặn lời khai rỗng không còn là hình
        dạng của request, nó là `Evidence.co_khac_biet_do_duoc` cộng cửa gác
        `LOP_CAN_BANG_CHUNG_DO_DUOC`, tức **khác biệt đo được giữa hai response**. Đó là chỗ đúng
        để đặt răng: nó đo kết quả chứ kiểm hình thức.

        Điều kiện giữ cho mọi lớp: khác request. Trỏ vào chính nó thì không so được gì, và đó là
        đường lách rẻ nhất.
        """
        if doi_chung.id == chinh.id:
            raise FindingRejected(
                "control_request_id trùng với request_id. Đối chứng phải là một request "
                "khác, gửi cùng nội dung dưới danh tính khác"
            )
        # Vách `unknown` áp cho **mọi lớp**, nên nó đứng **trước** nhánh rẽ theo lớp.
        #
        # Bản đầu của nhánh rẽ, viết sớm hơn cùng ngày 05/10/2026, đặt `return` trước khối này nên
        # vách chỉ còn sống cho ba lớp cũ. Một lượt review context sạch chứng minh bằng probe: cặp
        # `user1` 200 so với `unknown` 403 thành căn cứ **mạnh nhất** cho INJECTION, SSRF,
        # RESOURCE_CONSUMPTION. Mà nó chỉ chứng minh **xác thực** hoạt động, đúng chiều sai mà mục
        # `[VỠ]` ngày 04/10/2026 đã sửa một lần cho BOLA ghi.
        #
        # Chỉ chặn khi hai danh tính **khác nhau**: lúc đó phép so cần biết ai là ai. Hai bên cùng
        # `unknown` thì không có chiều danh tính nào trong phép so, và bằng chứng nằm ở chiều khác.
        if chinh.identity != doi_chung.identity and UNKNOWN in (
            chinh.identity,
            doi_chung.identity,
        ):
            # Proxy ghi `unknown` khi request mang credential mà nó không nhận ra chủ, ví
            # dụ một session cookie do shell tự lấy. Không biết ai gửi thì không chứng minh
            # được là đã đổi danh tính.
            raise FindingRejected(
                "một trong hai request được proxy ghi là danh tính `unknown`, tức nó mang "
                "credential mà proxy không nhận ra chủ. Gửi lại bằng tool HTTP với tham số "
                "as_identity thì mới dùng được làm đối chứng"
            )

        if vuln_class not in LOP_CAN_DOI_CHUNG:
            self._doi_chung_cung_operation(chinh, doi_chung, vuln_class)
            return
        if (
            vuln_class == "BROKEN_AUTH"
            and doi_chung.identity == chinh.identity
            and self._doi_chung_ton_tai(chinh, doi_chung, parameter)
        ):
            return
        if doi_chung.identity == chinh.identity:
            # Câu cuối của thông báo cho `BROKEN_AUTH` **không** gợi ý đổi lớp. Bản trước có, và
            # nó đẩy một finding đúng lớp sang lớp khác: `runs/v22-do` crAPI lần 1, transcript dòng
            # 618, chuyên gia đọc thông báo này rồi nộp lại dò OTP dưới `RESOURCE_CONSUMPTION`.
            # Xem `_doan_ma_lap` và mục 418 `DECISIONS.md`.
            raise FindingRejected(
                f"{vuln_class} chứng minh bằng khác biệt giữa **hai danh tính**, mà hai request "
                f"của cặp này cùng gửi dưới {chinh.identity!r}. Với lớp này thì đối chứng phải là "
                f"cùng request, cùng thân, chỉ đổi danh tính. "
                + (
                    f"Hai ngoại lệ cùng danh tính của BROKEN_AUTH: liệt kê tài khoản, và đoán lặp "
                    f"một mã xác thực. Cả hai đòi cặp chỉ khác đúng giá trị của `parameter` đã "
                    f"khai, và với đoán lặp thì cần thêm ít nhất {NGUONG_LAP_LAI} giá trị khác "
                    f"nhau đã gửi mà không lần nào bị chặn"
                    if vuln_class == "BROKEN_AUTH"
                    else (
                        goi_y(vuln_class).strip()
                        if self._xac_nhan_b
                        else "Nếu bằng chứng của bạn là khác biệt theo **tải** chứ theo danh tính "
                        "thì lớp lỗ hổng đang khai có thể sai"
                    )
                )
            )
        if doi_chung.method.upper() != chinh.method.upper() or doi_chung.path != chinh.path:
            # Đường lách thứ ba: nộp một request bất kỳ khác danh tính làm đối chứng. Lúc
            # đó nhãn có đối chứng tự khai được, và `poc/<id>.sh` in ra hai lệnh curl
            # không so sánh được gì với nhau.
            raise FindingRejected(
                f"đối chứng phải là cùng một request, chỉ đổi danh tính. Request chứng minh "
                f"là {chinh.method} {chinh.path}, đối chứng lại là "
                f"{doi_chung.method} {doi_chung.path}"
            )
        if doi_chung.body != chinh.body:
            raise FindingRejected(
                "đối chứng phải mang cùng một thân request, chỉ đổi danh tính. Hai thân "
                "khác nhau thì khác biệt quan sát được không quy về danh tính nữa"
            )
        lech = _header_khac(chinh.headers, doi_chung.headers)
        if lech:
            # Lỗ cuối của phép đối chứng: trước đó chỉ so method, đường dẫn và thân. Đổi
            # `Accept`, `X-Forwarded-For`, hay một header tuỳ ý giữa hai lần gửi thì cặp
            # vẫn được nhãn `controlled`, trong khi khác biệt quan sát được có thể do chính
            # header đó chứ không do danh tính.
            #
            # Bỏ qua header mà **harness** tự đặt hoặc mà việc đổi danh tính tất yếu làm
            # đổi: `Authorization`, `Cookie`, header nội bộ, và các header vận chuyển mà
            # client tự sinh lại mỗi lần.
            raise FindingRejected(
                f"đối chứng khác request chứng minh ở header {', '.join(sorted(lech))}. "
                f"Đối chứng chỉ có nghĩa khi **đúng một thứ** đổi, và thứ đó là danh tính"
            )

    def _cung_operation(self, a: RequestRow, b: RequestRow) -> bool:
        """Hai request có thuộc **cùng một operation của đặc tả** hay không. Xem `_cung_op`."""
        return _cung_op(self._spec, a, b)

    def _doi_chung_cung_operation(
        self, chinh: RequestRow, doi_chung: RequestRow, vuln_class: str
    ) -> None:
        """Luật đối chứng cho lớp **không** chứng minh bằng danh tính.

        Một điều kiện duy nhất: **đổi nhiều nhất một trong ba chiều**. Ba chiều là danh tính, tải
        (thân cộng chuỗi truy vấn), và operation (method cộng đường dẫn bỏ truy vấn). Đổi một
        chiều thì khác biệt quan sát được quy về chiều đó. Đổi hai chiều thì nó là một phép so hai
        biến và không kết luận được gì.

        **Chiều operation phải được phép đổi, và chỗ đó là một bản sửa đo trên run thật.** Bản đầu
        của phương thức này, viết sớm hơn cùng ngày 05/10/2026, đòi **cùng operation**. Nó hỏng
        ngay **lượt nộp đầu tiên** của `runs/20261005-vampi-gatemoi`, trên một **dòng đáp án**:

            lop BOPLA, operation api_views.users.debug, verdict phan_quyet
            tu choi: "doi chung phai gui toi cung duong dan. Request chung minh la
                      /users/v1/_debug, doi chung lai la /users/v1"

        Đó là `vampi-05`, và cặp đối chứng của nó **đúng**: `GET /users/v1` đã khai trong đặc tả
        và không trả mật khẩu, còn `GET /users/v1/_debug` trả cả mật khẩu. Cùng danh tính, cùng
        thân, khác đúng **operation**, và đó chính là phép chứng minh của lớp lộ dữ liệu: chỗ đáng
        lẽ dùng thì không lộ, chỗ này thì lộ. `skills/inventory.md:134` cũng dạy một đối chứng
        khác operation cho lớp của nó.

        Nên bản đầu sửa một chỗ thổi phồng bằng một chỗ **chặn hụt**, đúng hình dạng mà mục `[VỠ]`
        ngày 04/10/2026 về luật phương thức ghi đã mắc một lần.

        **Giống nhau hoàn toàn vẫn được nhận**, và đó là một lựa chọn: hai hình dạng thật có cặp
        đối chứng byte giống nhau, `SENSITIVE_BUSINESS_FLOW` nơi khác biệt nằm ở trình tự đã gửi
        trước đó, và `RESOURCE_CONSUMPTION` nơi lần thứ 11 bị 429 trong khi lần đầu thì không.

        **Nên răng của luật này nằm ở chỗ khác, không mất.** Thứ chặn lời khai rỗng là
        `Evidence.co_khac_biet_do_duoc` cộng cửa gác `LOP_CAN_BANG_CHUNG_DO_DUOC`, tức khác biệt
        **đo được giữa hai response**. Đó là chỗ đúng để đặt răng: nó đo kết quả chứ kiểm hình
        thức.
        """
        # **Lớp bị gác đòi đối chứng cùng operation**, và chỗ này là một đường lách mà một lượt
        # review context sạch ngày 05/10/2026 chứng minh bằng probe: `_must_match_operation` chỉ
        # áp cho `request_id`, không áp cho `control_request_id`, nên với tám lớp ngoài
        # `LOP_CAN_DOI_CHUNG` thì một đối chứng trỏ vào `GET /health`, một endpoint finding không
        # nói tới, vẫn ra `phan_quyet` kèm nhãn **mạnh nhất** và `severity=critical`.
        #
        # Siết đúng bốn lớp của `CO_SO_DO_DUOC_THEO_LOP`, vì skill của chúng dạy đối chứng cùng
        # operation: payload lành tính, giá trị bình thường, trình tự đúng. **Không** siết `BOPLA`
        # và `INVENTORY`: phép chứng minh của chúng **là** so hai operation, ví dụ `vampi-05` lấy
        # `GET /users/v1` làm đối chứng cho `GET /users/v1/_debug`. Hai lớp đó không bị gác nên một
        # đối chứng vớ vẩn ở đó chỉ đổi **nhãn**, không đổi chuyện nhận hay không.
        # **So khoá operation, không so đường dẫn thô.** Sửa 12/10/2026. Bản trước so
        # `_khong_truy_van(path)`, nên với một phép tiêm ở **tham số đường dẫn** thì cặp đối
        # chứng đúng luôn bị từ chối: payload nằm trong chính đường dẫn. Agent tự chẩn đúng chỗ
        # này, xem `differential` của `runs/moc-20261011/.../lan-2`. Kiểm được: cả
        # `/users/v1/name1` lẫn `/users/v1/zzz' UNION SELECT ...` map vào cùng operation
        # `api_views.users.get_by_username`.
        if vuln_class in CO_SO_DO_DUOC_THEO_LOP and not self._cung_operation(chinh, doi_chung):
            raise FindingRejected(
                f"với {vuln_class} thì đối chứng phải gửi tới **cùng operation** với request "
                f"chứng minh. Request chứng minh là {chinh.method} "
                f"{_khong_truy_van(chinh.path)}, đối chứng lại là {doi_chung.method} "
                f"{_khong_truy_van(doi_chung.path)}. Với lớp này thì phép chứng minh là khác biệt "
                f"theo **tải** trên cùng một operation, nên một đối chứng ở operation khác không "
                f"nói gì về nó"
            )

        khac = _chieu_doi(self._spec, chinh, doi_chung)
        if len(khac) > 1:
            raise FindingRejected(
                f"đối chứng khác request chứng minh ở **{len(khac)}** chiều cùng lúc: "
                f"{', và '.join(khac)}. Đổi nhiều hơn một chiều thì khác biệt quan sát được không "
                f"quy về chiều nào. Đổi đúng một chiều: **danh tính** nếu bằng chứng là về phân "
                f"quyền, **tải** nếu nó là về cách máy chủ xử một giá trị, hoặc **operation** nếu "
                f"nó là về chỗ này trả ra thứ chỗ kia không trả"
            )


def _cung_op(spec: Any, a: Any, b: Any) -> bool:
    """Hai request có cùng **operation của đặc tả** hay không.

    So **khoá operation** chứ chuỗi đường dẫn. Sửa 12/10/2026, và chỗ sai cũ đo được trên dữ liệu
    thật: `/users/v1/khong_ton_tai_xyz'%20OR%20'1'='1` và `...'1'='2` là hai đường dẫn khác nhau
    mà **cùng** operation `api_views.users.get_by_username`, nên phép so cũ gọi một cặp đối chứng
    đúng nghĩa là "hai operation khác nhau".

    Khi đặc tả không khớp được một bên thì lùi về so đường dẫn thô, tức giữ hành vi cũ cho đường
    dẫn ngoài đặc tả. Chiều an toàn: không khớp được thì không nới.
    """
    if a.method.upper() != b.method.upper():
        return False
    try:
        oa = spec.match_request(a.method, a.path) if spec else None
        ob = spec.match_request(b.method, b.path) if spec else None
    except Exception:
        oa = ob = None
    if oa is None or ob is None:
        return _khong_truy_van(a.path) == _khong_truy_van(b.path)
    return bool(oa.operation_id == ob.operation_id and oa.path == ob.path)


def _chieu_doi(spec: Any, chinh: Any, doi_chung: Any) -> list[str]:
    """Cặp đối chứng đổi những **chiều** nào: danh tính, tải, operation. Rỗng khi giống hệt nhau.

    **Một nguồn cho hai bên.** `_doi_chung_cung_operation` dùng nó để từ chối một cặp đổi nhiều
    hơn một chiều, `_so_chieu_doi` dùng nó để quyết nhãn `doi_chung_khac_biet`. Trước 12/10/2026
    hai bên có hai bản sao của cùng phép đếm, và cả hai bản đều mang cùng một chỗ sai.

    **Chỗ sai đó, và vì sao nó là lỗi chứ chi tiết:** chiều `tải` trước đây chỉ gồm thân request
    cộng chuỗi truy vấn, còn mọi khác biệt trong **đường dẫn** đều quy về chiều `operation`. Nhưng
    một `parameter` của đặc tả nằm **trong đường dẫn** là chuyện thường, `/users/v1/{username}` là
    ví dụ, và payload của một phép tiêm vào tham số ấy nằm trong chính đường dẫn. Nên bản cũ gọi
    một phép đối chứng theo tải là một phép đối chứng theo operation.

    Hệ quả đo được, chứ suy ra: một cặp đổi payload ở **cả** tham số đường dẫn **lẫn** thân request
    đếm ra **2** chiều, tức bị từ chối, dù nó đổi đúng một chiều là tải.

    Nên luật ở đây: hai request **cùng operation** thì mọi khác biệt của đường dẫn thuộc chiều
    `tải`, vì phần khác nhau đó chính là giá trị của một tham số. Khác operation thì nó thuộc
    chiều `operation`, như cũ.
    """
    ra: list[str] = []
    if doi_chung.identity != chinh.identity:
        ra.append(f"danh tính ({chinh.identity!r} so với {doi_chung.identity!r})")
    cung = _cung_op(spec, chinh, doi_chung)
    tai_khac = (
        doi_chung.body != chinh.body
        or _truy_van(doi_chung.path) != _truy_van(chinh.path)
        or (cung and _khong_truy_van(doi_chung.path) != _khong_truy_van(chinh.path))
    )
    if tai_khac:
        ra.append("tải, tức thân request, chuỗi truy vấn, hoặc tham số trong đường dẫn")
    if not cung:
        ra.append(
            f"operation ({chinh.method} {_khong_truy_van(chinh.path)} so với "
            f"{doi_chung.method} {_khong_truy_van(doi_chung.path)})"
        )
    return ra


def _so_chieu_doi(evidence: Evidence, chinh_row: Any, kho: Any, spec: Any = None) -> int:
    """Cặp đối chứng đổi **mấy chiều**: danh tính, tải, operation. `0` khi giống hệt nhau.

    Trả `-1` khi không đọc lại được một trong hai dòng, tức "không biết", và chỗ gọi coi nó là
    khác 1 nên nó **không** cho nhãn mạnh nhất. Chiều an toàn: không biết thì không khen.

    Dùng cho `_co_so_phan_quyet`. Đòi **đúng một** chiều đổi mới cho nhãn `doi_chung_khac_biet`,
    vì một cặp không đổi chiều nào mà response vẫn khác thì khác biệt quy về trạng thái máy chủ.
    Đo bởi một lượt review context sạch ngày 05/10/2026: 117 trên 248 nhóm request giống hệt nhau
    của 15 kho bằng chứng thật cho response khác nhau.
    """
    if not evidence.has_control or chinh_row is None:
        return -1
    dc = kho.get_request(evidence.control_request_id)
    if dc is None:
        return -1
    return len(_chieu_doi(spec, chinh_row, dc))


def _khong_truy_van(path: str) -> str:
    """Đường dẫn bỏ chuỗi truy vấn. Dùng để tách chiều **operation** khỏi chiều **tải**."""
    return str(path).split("?", 1)[0]


def _truy_van(path: str) -> str:
    """Chuỗi truy vấn, rỗng khi không có. Nó thuộc chiều **tải**, cùng nhóm với thân request.

    Vì sao cùng nhóm với thân: `limit=10` so với `limit=100000` là một phép đối chứng tải đúng
    nghĩa, và `skills/resource_consumption.md:43` dạy đúng cách đó.
    """
    p = str(path).split("?", 1)
    return p[1] if len(p) > 1 else ""


def _gia_tri_tham_so(row: Any, ten: str) -> str | None:
    """Giá trị của tham số `ten` trong một request, ở chuỗi truy vấn hoặc khoá đầu của thân JSON.

    Dùng cho `FindingStore._doan_ma_lap`, để đếm số giá trị **khác nhau** đã đoán. Trả `None` khi
    request không mang tham số đó hoặc thân không đọc được.
    """
    import json
    from urllib.parse import parse_qs

    q = parse_qs(_truy_van(str(row.path))).get(ten)
    if q:
        return q[0]
    try:
        j = json.loads(row.body or b"{}")
    except ValueError:
        return None
    if isinstance(j, dict) and ten in j:
        return json.dumps(j[ten], sort_keys=True)
    return None


def _tham_so_doi(spec: Any, a: Any, b: Any) -> set[str] | None:
    """Tên các tham số mang giá trị khác nhau giữa hai request **cùng operation**.

    Ba vị trí: tham số đường dẫn theo khuôn của operation, chuỗi truy vấn, và khoá mức đầu của
    thân JSON. Trả `None` khi không đọc được, ví dụ thân không phải JSON object, và chỗ gọi coi
    `None` là khác mọi tập nên nó không nhận. Chiều an toàn: không biết thì không nhận.
    """
    import json
    from urllib.parse import parse_qs

    ra: set[str] = set()
    op = spec.match_request(a.method, _khong_truy_van(a.path)) if spec is not None else None
    if op is not None:
        khuon = [x for x in op.path.split("/") if x]
        pa = [x for x in _khong_truy_van(a.path).split("/") if x]
        pb = [x for x in _khong_truy_van(b.path).split("/") if x]
        if len(khuon) != len(pa) or len(pa) != len(pb):
            return None
        for k, x, y in zip(khuon, pa, pb, strict=True):
            if k.startswith("{") and k.endswith("}"):
                if x != y:
                    ra.add(k[1:-1])
            elif x != y:
                return None
    elif _khong_truy_van(a.path) != _khong_truy_van(b.path):
        return None
    qa, qb = parse_qs(_truy_van(a.path)), parse_qs(_truy_van(b.path))
    ra |= {k for k in set(qa) | set(qb) if qa.get(k) != qb.get(k)}
    if (a.body or b"") != (b.body or b""):
        try:
            ja = json.loads(a.body or b"{}")
            jb = json.loads(b.body or b"{}")
        except ValueError:
            return None
        if not isinstance(ja, dict) or not isinstance(jb, dict):
            return None
        ra |= {k for k in set(ja) | set(jb) if ja.get(k) != jb.get(k)}
    return ra


_HEADER_BO_QUA = frozenset(
    {
        "authorization",
        "cookie",
        "content-length",
        "host",
        "connection",
        "user-agent",
        "accept-encoding",
    }
)


def _header_khac(a: Headers, b: Headers) -> set[str]:
    """Tên các header khác nhau giữa hai request, sau khi bỏ những header không tính."""

    def gom(h: Headers) -> dict[str, list[str]]:
        ra: dict[str, list[str]] = {}
        for ten, gia_tri in h:
            thap = ten.lower()
            if thap.startswith("x-api-agent-") or thap in _HEADER_BO_QUA:
                continue
            ra.setdefault(thap, []).append(gia_tri)
        # Header trùng tên gửi theo thứ tự khác nhau vẫn là cùng một request.
        return {k: sorted(v) for k, v in ra.items()}

    ga, gb = gom(a), gom(b)
    return {k for k in set(ga) | set(gb) if ga.get(k) != gb.get(k)}


# Khoá nghe như credential trong thân một request ghi. Dùng cho `_pha_danh_tinh`.
#
# Danh sách **hẹp có chủ ý**: nó chỉ cần bắt ca "PoC đổi credential của một danh tính đang quản
# lý". Một danh sách rộng sẽ cảnh báo trên mọi PoC có chữ `token` trong thân, và một cảnh báo luôn
# bật là cảnh báo không ai đọc.
_KHOA_CREDENTIAL = ("password", "passwd", "pwd", "secret", "credential", "mat_khau")


def _pha_danh_tinh(req: RequestRow, danh_tinh: dict[str, str]) -> str | None:
    r"""Request này có ghi lên credential của một danh tính đang quản lý hay không.

    Trả về tên danh tính bị ảnh hưởng, hoặc `None`.

    **Vì sao cần, đo 06/10/2026 trên `runs/muc9b-da-sua/poc/F-f3c087ca.sh`.** Script đó gửi
    `PUT /users/v1/name1/password` với thân `{"password":"pwnedByUser2"}`, mà `name1 / pass1`
    chính là danh tính `user1` của `configs/vampi.yaml`. Chạy nó **một lần** là `user1` không
    đăng nhập được nữa trên lab đó, nên mọi PoC sau nó và mọi **run** sau trên cùng lab hỏng ở
    bước đăng nhập, cho tới khi database được dựng lại. Và mục kiểm chứng 11 chạy đúng loại script
    này, tức cái bẫy nằm ngay trên đường đo.

    `scripts/check_tai_hien.py` đã liệt hai ca gây nhiễu cùng loại, register trùng tên và
    `GET /createdb`, mà thiếu ca này, và ca này nặng hơn vì hai ca kia tự hồi phục còn nó thì không.

    Ba điều kiện cùng lúc, để nó không thành một cảnh báo luôn bật: method có ghi, tên của một
    danh tính đang quản lý nằm trong **đường dẫn**, và thân mang một khoá nghe như credential.

    **Tra Strix, kết luận là KHÔNG CÓ GÌ ĐỂ CHÉP.** Lệnh tái lập được:

        grep -rn 'destructive\|irreversible\|data_loss' vendor/strix/strix/tools/reporting/tool.py

    ra **0 dòng**. Strix không có khái niệm "PoC này phá môi trường", và nó không cần: bank dẫn
    chứng `E-045` ghi rằng PoC Strix sinh ra **không bao giờ được chạy**, nên nó không thể phá gì.

    Ở đây mục kiểm chứng 11 **chạy** PoC, nên cùng một artifact mang một rủi ro mà bản của Strix
    không mang. Đó là chỗ đi khác Strix sinh ra một yêu cầu mới chứ một chỗ chép được.
    """
    if req.method.upper() not in ("PUT", "POST", "PATCH", "DELETE"):
        return None
    than = (req.body or b"").lower()
    if not any(k.encode() in than for k in _KHOA_CREDENTIAL):
        return None
    doan = [x for x in req.path.split("/") if x]
    for ten, username in danh_tinh.items():
        if username and username in doan:
            return ten
    return None


def poc_script(
    finding: Finding, evidence: EvidenceStore, danh_tinh: dict[str, str] | None = None
) -> str:
    """Sinh PoC từ request đã ghi, không từ văn của model.

    `docs/PLAN.md`: "PoC do code sinh, không do model viết". Mục kiểm chứng 11 lấy một
    finding bất kỳ, chạy `poc/<finding_id>.sh`, và đòi ra cùng kết quả. Điều đó chỉ đúng
    khi script dựng lại từ đúng byte đã gửi.

    `danh_tinh` là bảng từ **tên danh tính** sang **username** của nó, dùng để cảnh báo khi PoC
    này phá credential của một danh tính đang quản lý. Xem `_pha_danh_tinh`. Để trống thì không
    cảnh báo, vì nhiều chỗ gọi hàm này không có bảng đó trong tay.
    """
    lines = [
        "#!/usr/bin/env bash",
        f"# PoC cho {finding.id}: {finding.title}",
        f"# Lớp: {finding.vuln_class}, operation: {finding.operation_key}",
        f"# Khác biệt quan sát được: {finding.evidence.differential}",
        "# Sinh bằng code từ kho bằng chứng, không do model viết.",
        "set -euo pipefail",
        "",
    ]

    req = evidence.get_request(finding.evidence.request_id)
    if req is None:
        # Sinh ra một script rỗng thoát 0 là tệ nhất: mục kiểm chứng 11 sẽ báo qua trong
        # khi thật ra không có gì được chạy lại.
        raise FindingRejected(
            f"không dựng được PoC cho {finding.id}: request_id="
            f"{finding.evidence.request_id} không còn trong kho bằng chứng"
        )
    # Cảnh báo chứ cửa chặn: chặn thì mục kiểm chứng 11 mất đúng lớp lỗ hổng nó đáng chứng minh
    # nhất, lỗ hổng **ghi**, mà `hieu_ung_request_id` đã phải thêm một khe riêng cho lớp đó.
    bi_pha = _pha_danh_tinh(req, danh_tinh) if danh_tinh else None
    if bi_pha is not None and danh_tinh is not None:
        lines[6:6] = [
            "",
            "# =============================================================================",
            f"# CANH BAO: PHA DANH TINH. Script nay ghi len credential cua danh tinh"
            f" {bi_pha!r}, username {danh_tinh[bi_pha]!r}.",
            "# Chay no mot lan la danh tinh do KHONG dang nhap duoc nua tren lab nay, nen moi",
            "# PoC sau no va moi RUN sau tren cung lab se hong o buoc dang nhap.",
            "# Truoc khi chay: dung lai moi truong bang scripts/dung_muc_tieu.sh, va dung lai",
            "# mot lan nua ngay sau khi chay.",
            "# =============================================================================",
        ]
    lines += [f"echo '--- request chứng minh, danh tính {req.identity} ---'", _curl(req), ""]

    if finding.evidence.control_request_id is not None:
        control = evidence.get_request(finding.evidence.control_request_id)
        if control is None:
            raise FindingRejected(
                f"không dựng được PoC cho {finding.id}: control_request_id="
                f"{finding.evidence.control_request_id} không còn trong kho bằng chứng"
            )
        lines += [
            f"echo '--- request đối chứng, danh tính {control.identity} ---'",
            _curl(control),
            "",
        ]

    # Lần đọc lại, và nó **bắt buộc** có mặt khi finding mang nó. Với lỗ hổng **ghi** thì hiệu
    # ứng nằm ở trạng thái máy chủ, nên hai lệnh curl ở trên trả cùng một mã và người chạy
    # script không thấy gì. Đo được với `vampi-02`, BOLA trên `update_password`: cả hai lượt
    # cùng 204 thân rỗng, bằng chứng nằm nguyên trong lần đọc `_debug` sau đó.
    #
    # `poc_http` in lần này từ lúc nó được viết, `poc_script` thì bỏ sót, và mục kiểm chứng 11
    # gọi tên đúng bản `.sh`. Tức artifact mà plan chỉ định là artifact yếu hơn trong hai bản.
    if finding.evidence.hieu_ung_request_id is not None:
        doc_lai = evidence.get_request(finding.evidence.hieu_ung_request_id)
        if doc_lai is None:
            raise FindingRejected(
                f"không dựng được PoC cho {finding.id}: hieu_ung_request_id="
                f"{finding.evidence.hieu_ung_request_id} không còn trong kho bằng chứng"
            )
        lines += [
            f"echo '--- đọc lại cho thấy hiệu ứng, danh tính {doc_lai.identity} ---'",
            _curl(doc_lai),
            "",
        ]

    return "\n".join(lines)


def _curl(row: RequestRow) -> str:
    """Dựng lệnh curl từ một dòng trong kho bằng chứng.

    Giá trị `Authorization` bị thay bằng một biến môi trường. `poc/<id>.sh` là artifact
    của luận văn, dễ được đính kèm hoặc commit, nên không mang token thật đi xa. Script
    vẫn chạy lại được, chỉ cần đặt biến trước khi chạy.

    Thân nhị phân không nhét vào dòng lệnh mà ghi ra file kèm, vì decode có thay thế sẽ
    đổi byte và mục kiểm chứng 11 đòi chạy lại ra cùng kết quả.
    """
    parts = ["curl", "-sS", "-i", "-X", row.method]
    dat_cho: dict[str, str] = {}
    for name, value in row.headers:
        if name.lower() == "authorization":
            bien = _env_name(row.identity)
            moc = f"__API_AGENT_TOKEN_{len(dat_cho)}__"
            dat_cho[moc] = f'"{name}: {_scheme_cua(value)} ${{{bien}}}"'
            parts += ["-H", moc]
            continue
        if name.lower() in _HEADER_KHONG_CHEP_VAO_POC:
            # **`Accept-Encoding` không được chép, và đây là một lỗi đã đo được.**
            #
            # `proxy/addon.py` lưu `resp.content`, tức thân **đã giải nén**, và nó gỡ luôn
            # `content-encoding` khỏi header đã ghi. Còn `curl -sS -i` **không** có
            # `--compressed`, nên nếu mục tiêu nén thì curl in byte nén ra stdout.
            #
            # Hai hệ quả, một lượt review context sạch ngày 05/10/2026 đo được cả hai:
            # `subprocess.run(..., text=True)` của `scripts/check_tai_hien.py` decode strict nên
            # byte nén ném `UnicodeDecodeError` và **mọi** finding ra `khong_chay_duoc`; hoặc nếu
            # decode được thì `body_bytes` là độ dài **nén** so với độ dài **giải nén** đã lưu,
            # tức `lech` cho mọi finding.
            #
            # VAmPI chạy Flask dev nên nó không nén, và đó là lý do mục kiểm chứng 11 xanh ngày
            # 05/10/2026 trong khi lỗi này vẫn còn. nginx của crAPI thì nén, mà
            # `docs/PLAN.md:503` đòi "cả ba app".
            #
            # Bỏ header thay vì thêm `--compressed`: ít can thiệp hơn, và nó làm PoC gửi đúng
            # thứ mà kho bằng chứng đã lưu. Mất gì: PoC không còn giống **từng byte** request
            # mà run đã gửi, và chỗ đó ghi ở `docs/DIVERGENCE.md` mục 44.
            continue
        if name.lower().startswith("x-api-agent-"):
            # Nonce của run là bí mật duy nhất chống việc shell tự khai mình là tool. Chép
            # nó vào `poc/<id>.sh` thì nó đi cùng artifact của luận văn ra ngoài, và ai có
            # nó thì tự khai được `infra`, thứ không ăn vào trần ngân sách. Header này cũng
            # không cần cho việc chạy lại, nó là chuyện nội bộ giữa harness và proxy.
            continue
        parts += ["-H", f"{name}: {value}"]
    if row.body:
        parts += ["--data-binary", f"@body-{row.id}.bin"]
    parts.append(row.url)

    # Quote xong rồi mới thay mốc bằng đoạn đã tự quote. Không bao giờ sửa chuỗi đã quote
    # bằng replace trên cả dòng: một header kết thúc bằng `}` sẽ bị đổi nháy và script vỡ
    # cú pháp. Cách này lấy nguyên tắc từ `vendor/strix/strix/report/writer.py:56`, tính
    # delimiter an toàn trước rồi mới bọc.
    lenh = " ".join(shlex.quote(p) for p in parts)
    for moc, that in dat_cho.items():
        lenh = lenh.replace(shlex.quote(moc), that)
    return lenh


# Header **không** chép vào `poc/<id>.sh`. Xem chú thích trong `_curl`.
_HEADER_KHONG_CHEP_VAO_POC = frozenset({"accept-encoding"})


def _scheme_cua(gia_tri: str) -> str:
    """Tên scheme của một header `Authorization`, lấy từ **chính giá trị đã ghi**.

    Bản đầu ghim cứng `Bearer`. Cả ba app của đồ án dùng `Bearer {token}` trong
    `configs/*.yaml`, nên đó là một chỗ hở **chưa nổ**, không phải một lỗi đang gây hại. Nhưng
    `tools/identity.LoginFlow.header` nhận một khuôn tuỳ ý, nên một app khai `Token {token}` sẽ
    sinh ra `poc/<id>.sh` gửi sai scheme, và triệu chứng là 401 trông y hệt token hết hạn.

    Chỉ trả về phần scheme, **không bao giờ** phần bí mật: `poc/` là artifact của luận văn.
    Giá trị một từ, tức không có khoảng trắng, thì không có scheme nào tách ra được, và lúc đó
    `Bearer` là mặc định đúng cho mọi app hiện có.
    """
    phan = gia_tri.strip().split(None, 1)
    return phan[0] if len(phan) > 1 else "Bearer"


def _env_name(identity: str | None) -> str:
    sach = "".join(c if c.isalnum() else "_" for c in (identity or "anonymous")).upper()
    return f"API_AGENT_TOKEN_{sach}"


def poc_http(finding: Finding, evidence: EvidenceStore) -> str:
    """Sinh PoC dạng `.http`, định dạng REST client của VS Code và JetBrains.

    `docs/PLAN.md` mục "Bộ file xuất ra" liệt `poc/<finding_id>.sh` **và** `.http`. Bản `.sh`
    chạy được từ dòng lệnh, bản này đọc được và sửa được trong IDE, tức nó phục vụ lúc bảo vệ
    chứ lúc chạy lại tự động.

    Cùng hai luật với `poc_script`, và cả hai đều không nới:

    1. **Token thật không vào file.** Giá trị `Authorization` thay bằng một biến môi trường,
       vì `poc/` là artifact của luận văn và nó dễ được đính kèm hoặc commit
    2. **Nonce của run không vào file.** Nó là bí mật duy nhất chống việc shell tự khai mình
       là tool, xem `_curl`

    Khác `poc_script` ở một chỗ: thân request nhúng **thẳng** vào file thay vì trỏ sang
    `body-<id>.bin`. REST client không có cú pháp `--data-binary @file` tương đương, và thân
    của đồ án này là JSON nên nhúng được. Thân không decode được UTF-8 thì ghi một dòng chú
    thích trỏ sang file nhị phân, chứ không ghi byte đã thay thế: mục kiểm chứng 11 đòi chạy
    lại ra **cùng** kết quả, và một byte đổi thì nó không còn là cùng request.
    """
    phan: list[str] = [
        f"# PoC cho {finding.id}: {finding.title}",
        f"# Lớp: {finding.vuln_class}, operation: {finding.operation_key}",
        f"# Khác biệt quan sát được: {finding.evidence.differential}",
        "# Sinh bằng code từ kho bằng chứng, không do model viết.",
        "# Đặt biến môi trường API_AGENT_TOKEN_<DANH_TINH> trước khi chạy.",
        "",
    ]
    cap = [("request chứng minh", finding.evidence.request_id)]
    if finding.evidence.control_request_id is not None:
        cap.append(("request đối chứng", finding.evidence.control_request_id))
    if finding.evidence.hieu_ung_request_id is not None:
        cap.append(("lần đọc lại cho thấy hiệu ứng", finding.evidence.hieu_ung_request_id))

    for nhan, rid in cap:
        row = evidence.get_request(rid)
        if row is None:
            raise FindingRejected(
                f"không dựng được PoC http cho {finding.id}: request_id={rid} "
                "không còn trong kho bằng chứng"
            )
        phan.append(f"### {nhan}, danh tính {row.identity or 'khuyết danh'}")
        phan.append(f"{row.method} {row.url}")
        for ten, gt in row.headers:
            if ten.lower() == "authorization":
                phan.append(f"{ten}: Bearer {{{{${_env_name(row.identity)}}}}}")
                continue
            if ten.lower().startswith("x-api-agent-"):
                continue
            phan.append(f"{ten}: {gt}")
        if row.body:
            phan.append("")
            try:
                phan.append(row.body.decode("utf-8"))
            except UnicodeDecodeError:
                phan.append(f"# thân nhị phân {len(row.body)} byte, xem body-{row.id}.bin")
        phan.append("")
    return "\n".join(phan)


def poc_bodies(finding: Finding, evidence: EvidenceStore) -> dict[str, bytes]:
    """Các file thân request mà script PoC tham chiếu tới, theo tên file.

    **Phải đi đúng cùng tập request với `poc_script`.** Lệch một request là script trỏ
    `--data-binary @body-<id>.bin` sang một file không tồn tại, và curl thoát mã 26 kèm
    "error encountered when reading a file".

    Chuyện đó đã xảy ra thật, cùng ngày 05/10/2026: lần đọc lại được thêm vào `poc_script` mà
    hàm này không được sửa theo, nên **2 trên 10** finding của `runs/20261005-full-p4` ra
    `khong_chay_duoc`. Chỉ lộ ra khi chạy mục kiểm chứng 11 trên một run thật có lỗ hổng **ghi**:
    `make check-run` không bắt được vì finding của nó không có thân request nào.

    Nên ba id ở đây là một **bất biến dùng chung** với `poc_script`, và
    `tests/test_finding.py::TestPocSinhBangCode` khoá nó bằng một phép kiểm đối chiếu hai bên.
    """
    ra: dict[str, bytes] = {}
    for rid in (
        finding.evidence.request_id,
        finding.evidence.control_request_id,
        finding.evidence.hieu_ung_request_id,
    ):
        if rid is None:
            continue
        row = evidence.get_request(rid)
        if row is not None and row.body:
            ra[f"body-{row.id}.bin"] = row.body
    return ra


MAX_TEXT = 4_000


def _chuan_hoa_be_mat(method: str, path: str) -> str | None:
    """Một bề mặt HTTP thành khoá so sánh: `"GET /ui/"`.

    Tách thành hàm riêng để hai chiều của phép so đi qua **cùng một** phép chuẩn hoá. Chép hai
    chuỗi rồi so bằng `==` tại chỗ là cách một phép so lệch nhau ở khoảng trắng mà không ai thấy.

    Query string bị **bỏ**: `duong_dan_ngoai_dac_ta` nói về một bề mặt, không về một lần gọi, và
    `?id=1` thì cùng bề mặt với `?id=2`.
    """
    p = (path or "").split("?", 1)[0].split("#", 1)[0].strip()
    if not p.startswith("/"):
        return None
    return f"{method.strip().upper()} {p}"


def _method_cua(kho: EvidenceStore, evidence: Evidence) -> str:
    """Method của request bằng chứng, hoặc chuỗi rỗng nếu không đọc được.

    Tách ra vì hai chỗ cần đúng cùng một giá trị: cửa chặn bề mặt trùng và sổ ghi sau đó. Lệch nhau
    thì cửa chặn một khoá còn sổ ghi một khoá khác, và lúc đó cửa không chặn gì.
    """
    row = kho.get_request(evidence.request_id)
    return row.method if row is not None else ""


def _chuan_hoa_khai(khai: str, method_bang_chung: str) -> str | None:
    """Chuỗi `duong_dan_ngoai_dac_ta` do agent khai thành cùng khoá so sánh.

    Nhận `"GET /ui/"`, `"get  /ui/"`, `"GET /ui/?x=1"`, và từ 01/11/2026 nhận cả **đường dẫn trơ**
    `"/ui/"`, lúc đó method lấy từ chính request bằng chứng.

    **Vì sao nhận đường dẫn trơ, và nó nới đúng một bit.** Bản đầu đòi đủ hai phần, với lý do: thiếu
    method thì phép so đúng cho mọi method và cái neo lỏng đi một bậc. Lý do ấy không sai, nhưng
    phát
    lại payload thật đo được nó chặn **2 trên 17** finding mà cửa này vừa mở ra cho, và cả hai trượt
    vì đúng chuyện đó, agent khai `'/openapi.json'` và `'/ui/'`. `agent/tools.py:400` đã dặn khuôn
    *"Method cộng đường dẫn thật mà bạn gọi"*, nên agent sai khuôn dù được dặn. Một luật **hình
    thức**
    chặn một finding thật thì chính nó là rào cản, đúng loại mà lô 01/11/2026 tồn tại để gỡ.

    Cái nới là một bit: một finding khai `/ui/` neo được vào một request `POST /ui/`. Không mất
    thông
    tin, vì `findings.json` giữ `request_id` và method đọc lại được từ kho. **Đường dẫn thì vẫn phải
    khớp đúng từng ký tự**, nên tính chất chống rải id còn nguyên.
    """
    phan = khai.strip().split()
    if len(phan) == 1:
        return _chuan_hoa_be_mat(method_bang_chung, phan[0])
    if len(phan) != 2:
        return None
    return _chuan_hoa_be_mat(phan[0], phan[1])


def _tuy_chon(payload: dict[str, Any], name: str) -> str | None:
    """Một trường chữ tuỳ chọn, đã khử ký tự điều khiển, `None` khi trống."""
    v = payload.get(name)
    if v is None:
        return None
    t = re.sub(r"\s+", " ", _CONTROL.sub(" ", str(v))).strip()
    return t[:MAX_TEXT] or None


# Hình dạng bằng chứng mà luật B nhận, theo lớp, để lời từ chối nói thiếu gì. Chép từ
# `prompts/blocks/v23/hinh_dang_bang_chung.md`, hai nơi phải nói cùng một điều.
HINH_DANG_B: dict[str, str] = {
    "INJECTION": "chữ ký lỗi của cơ sở dữ liệu sau một dấu nháy, cặp đúng sai chung phần phá cú "
    "pháp, một bí mật bạn không gửi, toán tử NoSQL, đầu ra lệnh, hay trễ theo `sleep` hai lần",
    "MISCONFIGURATION": "trang gỡ lỗi, traceback, câu SQL trong thân lỗi mà request không chứa, "
    "hay header có phiên bản khi `header_lien_quan` khai đúng header đó",
    "INVENTORY": "đường ngoài đặc tả trả 2xx với GET, POST, PUT, PATCH hay DELETE, cộng một đường "
    "ngoài đặc tả khác trả 404 hay 405",
    "BOPLA": "ghi thừa có trạng thái trước (đọc trước hay đối chứng) không có trường đó, lần đọc "
    "sau có nó trên đúng đối tượng, nhận ra qua trường định danh bạn gửi hay một object đơn cùng "
    "đường, hoặc response lộ mật khẩu hay biến môi trường",
    "BOLA": "luôn kèm cặp đối chứng hai danh tính. Đọc: quan hệ sở hữu đo được (thân có định danh "
    "của chủ, chủ tạo đối tượng trong run, hay id có trong danh sách của chủ mà không có trong "
    "của bạn), và đối tượng ẩn danh không đọc được. Ghi: đọc trước không có giá trị, đọc sau có, "
    "trên đúng đối tượng, và không danh tính nào khác gửi giá trị đó. Xoá, không cần cặp: đọc "
    "trước 2xx bởi chủ, xoá 2xx, đọc sau 404 hay danh sách không còn id",
    "BFLA": "luôn kèm cặp đối chứng hai danh tính. Sự kiện như BOLA, hay đọc trước và đọc sau "
    "cùng chỗ khác nhau với thao tác không có thân, cộng `tien_de` nói vai được phép",
    "BROKEN_AUTH": "token `tu_ky:` máy chủ chưa từng cấp được nhận, đặt mật khẩu không cần mật "
    "khẩu cũ rồi đăng nhập bằng mật khẩu mới, cặp liệt kê tài khoản có thật và không có, dò mã "
    "ít nhất 5 giá trị không bị 429 hay 503 cộng `tien_de`, hay ẩn danh 2xx",
    "RESOURCE_CONSUMPTION": "request chính treo với đối chứng có response, một request vào cho "
    "nhiều lần gọi ra bộ thu, hay mười lần trở lên không bị chặn cộng `tien_de`",
    "SENSITIVE_BUSINESS_FLOW": "đọc trước, bước chính 2xx, đọc sau khác đọc trước, cộng `tien_de`",
    "SSRF": "URL của tool `bo_thu_url` trong tham số, khai `bo_thu_token`, bộ thu thấy lần gọi",
}


def _loi_luat_b(vuln_class: str, kq: KetQua | None, co_tien_de: bool) -> str:
    """Lời từ chối của luật B: thiếu gì, hình dạng nào nhận, gợi ý lớp, rồi `de_xuat`."""
    if kq is not None and kq.muc == MAY_XAC_NHAN_SU_KIEN and not co_tien_de:
        dau = (
            f"{vuln_class}: máy đo được sự kiện ({kq.phep}: {kq.chi_tiet}), nhưng nó chỉ là lỗ "
            f"hổng nếu đúng một hành vi mong muốn mà máy không biết. Khai hành vi đó trong "
            f"`tien_de`: một câu của riêng chỗ này, ít nhất {DO_DAI_TIEN_DE} ký tự, nói vai nào "
            f"được gọi, trạng thái nào thì thao tác bị cấm, hay ngưỡng nào là chấp nhận được, và "
            f"nói vì sao bạn biết, ví dụ tên chức năng hay tài liệu của chính API. Rồi nộp lại."
        )
        return dau
    hinh = HINH_DANG_B.get(vuln_class, "chưa có hình dạng nào máy xác nhận được cho lớp này")
    return (
        f'{vuln_class} khai `verdict="phan_quyet"` mà bằng chứng không đạt hình dạng nào máy xác '
        f"nhận được. Hình dạng lớp này nhận: {hinh}.{goi_y(vuln_class)} Không đường nào làm được "
        f'thì nộp `verdict="de_xuat"` với `ly_do_de_xuat`, nó vẫn vào báo cáo.'
    )


def _rid_cua(payload: dict[str, Any]) -> int | None:
    """`request_id` bằng chứng chính của một lượt nộp, `None` nếu thiếu hay sai kiểu."""
    ev = payload.get("evidence")
    rid = ev.get("request_id") if isinstance(ev, dict) else None
    return rid if isinstance(rid, int) and not isinstance(rid, bool) else None


def _clean_text(payload: dict[str, Any], name: str) -> str:
    """Lọc ký tự điều khiển và cắt độ dài.

    Hai trường này trích văn bản từ mục tiêu, nên chúng mang được `\n`, tab, `\x00`, escape
    ANSI. Những thứ đó phá mọi chỗ render một dòng: heading của `report.md`, ô của
    `findings.csv`. Cách lọc lấy từ `vendor/strix/strix/report/state.py:97-105`.

    Cap độ dài vì không cap thì một response 2MB dán vào đây làm `findings.json` phình và
    làm lượt khử trùng lặp bằng model vượt context.
    """
    raw = str(payload.get(name, ""))
    sach = _CONTROL.sub(" ", raw)
    sach = re.sub(r"\s+", " ", sach).strip()
    if not sach:
        raise FindingRejected(f"thiếu trường `{name}`")
    if len(sach) > MAX_TEXT:
        sach = sach[: MAX_TEXT - 3] + "..."
    return sach


def _one_of(payload: dict[str, Any], name: str, allowed: tuple[str, ...]) -> str:
    value = str(payload.get(name, "")).strip().upper()
    lookup = {a.upper(): a for a in allowed}
    if value not in lookup:
        raise FindingRejected(
            f"`{name}` phải là một trong: {', '.join(allowed)}. Nhận được {payload.get(name)!r}"
        )
    return lookup[value]


def _int(raw: dict[str, Any], name: str) -> int:
    value = raw.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise FindingRejected(f"`{name}` phải là số nguyên do proxy cấp, nhận được {value!r}")
    return value
