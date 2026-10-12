"""Ma trận độ phủ, tính bằng code từ đặc tả cộng kho bằng chứng của proxy.

Ô làn A tuần 5, và nó là chỗ cài **mục kiểm chứng 4** của `docs/PLAN.md`: "Coverage matrix
khớp đặc tả: số operation trong ma trận phải bằng số operation đếm được từ file đặc tả VAmPI".

Câu của plan ở chặng 2: "Coverage matrix tính bằng code. Ma trận operation nhân tham số nhân
lớp phép thử. Ô được đánh dấu bởi `http.py` khi thấy request thật, không phải bởi model tự
khai."

**Ba trục, và chúng KHÔNG cùng một nguồn.** Đây là chỗ quan trọng nhất của module này.

- `operation` và `tham_so` lấy từ **đặc tả**, nên chúng cố định trước khi run chạy và hai run
  trên cùng app có cùng mẫu số
- ô `cham` đánh dấu bởi **kho bằng chứng**, tức một request thật đi qua chokepoint
- `lop_da_bao` đến từ **finding model nộp**, tức nó là **lời khai**

Trường `nguon` nói ra chuyện đó cho người đọc kết quả. Lấy thẳng từ
`vendor/strix/strix/report/coverage.py`, chỗ Strix tách `agent_reported` khỏi `machine_observed`
và viết nguyên văn: "conflating the two would be the worst possible failure: a hallucinated
'tested and clean' is strictly less honest than no coverage record at all".

**Tra Strix, 04/10/2026, và lần tra này sửa một câu trong chính plan.** Lệnh tra:

    grep -rl "coverage" vendor/strix/strix/
    sed -n '1,45p' vendor/strix/strix/report/coverage.py
    sed -n '152,175p' vendor/strix/strix/tools/coverage/tools.py

`docs/PLAN.md` viết "Ledger của Strix là văn bản tự do và chỉ đếm số dòng". **Nửa đầu sai.** Nó
không phải văn bản tự do: `outcome` bị ép vào một enum đóng (`reported`, `no_issue_found`,
`ruled_out`, `not_applicable`, `needs_follow_up`), `evidence` là bắt buộc với một số outcome, và
hai dòng cùng `(surface, risk_area)` bị **từ chối** chứ không ghi đè. Strix còn đi xa hơn ta một
bước ở chỗ nó phân loại **kết cục** của một phép thử, thứ ma trận này không có.

**Nửa sau đúng, và nó là nửa quyết định:** `surface` và `risk_area` là **chuỗi tự do do model
đặt**. Không có đặc tả thì không có danh sách operation cố định, nên không tính được "số
operation trong ma trận bằng số operation của đặc tả", và "độ phủ tham số" thì không có gì để
tính cả. Cộng chuyện toàn bộ ledger đó là `agent_reported`.

Nên chỗ đi khác Strix **không phải** vì cách của nó dở, mà vì nó giải bài toán khác: Strix cố ý
không đọc đặc tả, còn đặc tả là đầu vào bắt buộc của đồ án. Đúng loại 3 mục "Phản biện Strix".

**Chỗ yếu của module này, nói ra chứ không che.** Nó biết "operation này đã nhận request" nhưng
không biết "request đó thử lớp gì". Strix biết, vì model tự khai. Nên ma trận này trả lời được
"đã chạm tới đâu" mà không trả lời được "đã thử cái gì ở đó". Hai câu hỏi khác nhau, và đề cương
mục 5.2 hỏi câu thứ nhất. **Dấu hiệu phải mở rộng:** nếu tới tuần 6 có một dòng đáp án nằm trên
một operation mà ma trận ghi `cham` nhưng agent không tìm ra, thì "chạm" không đủ mạnh để giải
thích, và lúc đó cần một trục kết cục kiểu Strix.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from proxy.policy import UNKNOWN
from proxy.store import EvidenceStore
from tools.spec import Spec

# Request hạ tầng, tức đăng nhập và làm mới token. Không phải phép thử.
NGUON_HA_TANG = "infra"
# Bậc của host mục tiêu. Request tới host bậc tham khảo là đọc tài liệu, không phải phép thử.
BAC_MUC_TIEU = "target"


@dataclass(frozen=True, slots=True)
class ODoPhu:
    """Một dòng của ma trận: một operation."""

    operation_key: str
    method: str
    path: str
    # Máy quan sát.
    cham: bool
    so_request: int
    so_request_bi_chan: int
    tham_so_khai: tuple[str, ...]
    # Tên đã dùng **và** có khai. Đây là tử số của độ phủ.
    tham_so_da_dung: tuple[str, ...]
    # Tên đã dùng mà đặc tả **không** khai. Không vào tử số, vì độ phủ đo "đã chạm bao nhiêu
    # phần bề mặt đặc tả" nên một tên ngoài bề mặt không phủ được gì.
    #
    # Nhưng nó **phải có cột riêng**, vì nó chính là ứng viên **shadow parameter**, tức đúng
    # thứ đề cương mục 3 đã sửa để cho phép thử, và là cơ chế của mass assignment. Bản đầu gộp
    # nó vào tử số và tỷ lệ vượt 100 phần trăm: một PUT kèm `?debug=1` cộng thân
    # `{email, admin, role}` ra dòng `5/4` và bảng in "độ phủ tham số 125,0%". Một lượt review
    # context sạch ngày 04/10/2026 đo ra.
    tham_so_ngoai_khai: tuple[str, ...]
    # **Trục danh tính, thêm 06/10/2026, dòng `S-17`.** Máy quan sát, và nó **miễn phí** vì bảng
    # `requests` đã có cột `identity` cho từng dòng.
    #
    # Vì sao nó là một trục thật chứ một cột trang trí: mọi lớp của `LOP_CAN_DOI_CHUNG` được chứng
    # minh bằng **khác biệt giữa hai danh tính**, nên một operation chỉ được chạm bằng **một** danh
    # tính thì BOLA và BFLA ở đó **chưa bao giờ được thử**, dù ô `cham` ghi `có`. Đó đúng là chỗ mà
    # `cham` một mình nói sai, và nó khác hẳn trục lớp lỗ hổng ở chỗ nó không cần lời khai nào.
    #
    # Đo trên `runs/20261006-crapi-o1`: **80 trên 106** nhóm điểm cuối chỉ được chạm bằng đúng một
    # danh tính, phân bố `{1: 80, 2: 17, 3: 8, 5: 1}`. Lệnh sinh ra con số ở mục ngày 06/10/2026
    # trong `DECISIONS.md`.
    danh_tinh_da_dung: tuple[str, ...]
    # Model tự khai.
    lop_da_bao: tuple[str, ...]

    @property
    def doi_chung_duoc(self) -> bool:
        """Operation này có đủ **hai** danh tính khác nhau để dựng một cặp đối chứng hay không.

        Máy tính được, không cần lời khai. Một operation `cham` mà `doi_chung_duoc` là `False`
        thì mọi lớp cần đối chứng ở đó chưa được thử, và bảng phải nói ra chuyện đó.
        """
        return len(self.danh_tinh_da_dung) >= 2

    @property
    def ket_cuc(self) -> str:
        """Kết cục của operation này, **ba trạng thái**, tính từ dữ liệu máy cộng lời khai.

        Dòng `Q-04` và `S-09` của `docs/SOAT_STRIX.md` nêu đúng chỗ hỏng: ô `cham` một mình không
        phân biệt được "đã thử ở đây và sạch" với "chưa thử gì ở đây". Ba nhãn dưới phân biệt được
        chuyện đó **ở mức operation**:

        - `chua_cham`: 0 request. Không biết gì cả
        - `cham_khong_bao`: có request mà model không nộp finding nào ở đây. Đây là trạng thái mà
          `prompts/blocks/closure.md` gọi là "đã loại", và trước hôm nay nó **không có chỗ nào
          ghi lại**, xem dòng `S-10`
        - `cham_co_bao`: có request và có finding

        **Chỗ vẫn chưa giải được, nói ra chứ không che.** Ba nhãn này ở mức **operation**, không ở
        mức `(operation, lớp lỗ hổng)` mà dòng `Q-04` đòi. Ô mức lớp **không tính được từ dữ liệu
        máy**: kho bằng chứng biết một request đã đi tới đâu, nó không biết request đó đang thử
        lớp nào, và nguồn duy nhất cho chuyện đó là lời khai của model. Mà
        `vendor/strix/strix/report/coverage.py` nói đúng điều phải tránh, nguyên văn "a
        hallucinated 'tested and clean' is strictly less honest than no coverage record at all".
        Nên ô mức lớp đòi một **tool** cho model ghi kết cục, và tool đó đổi bề mặt tool tức đổi
        `prompt_sha256` lẫn đối tượng đo. Xem mục `[ĐỀ XUẤT]` ngày 06/10/2026 trong `DECISIONS.md`.
        """
        if not self.cham:
            return "chua_cham"
        return "cham_co_bao" if self.lop_da_bao else "cham_khong_bao"


@dataclass(frozen=True, slots=True)
class MaTranDoPhu:
    o: tuple[ODoPhu, ...]
    # Request không khớp operation nào của đặc tả. Đây là một **kết quả**, không phải rác: nó
    # đúng là lớp INVENTORY, agent tìm ra endpoint mà đặc tả không khai.
    ngoai_dac_ta: int
    nguon: dict[str, str]

    def theo_khoa(self, key: str) -> ODoPhu:
        for x in self.o:
            if x.operation_key == key:
                return x
        raise KeyError(key)

    @property
    def do_phu_thao_tac(self) -> float:
        if not self.o:
            return 0.0
        return sum(1 for x in self.o if x.cham) / len(self.o)

    @property
    def do_phu_tham_so(self) -> float:
        """Trung bình **có trọng số**: tổng tham số đã dùng chia tổng tham số khai.

        Không lấy trung bình của từng tỷ lệ, vì một operation có 1 tham số sẽ cân bằng với một
        operation có 20, và lúc đó con số nói về hình dạng đặc tả hơn là về hành vi agent.
        """
        khai = sum(len(x.tham_so_khai) for x in self.o)
        if not khai:
            return 0.0
        return sum(len(x.tham_so_da_dung) for x in self.o) / khai

    def to_dict(self) -> dict[str, Any]:
        return {
            "nguon": dict(self.nguon),
            "do_phu_thao_tac": self.do_phu_thao_tac,
            "do_phu_tham_so": self.do_phu_tham_so,
            "ngoai_dac_ta": self.ngoai_dac_ta,
            "o": [
                {
                    "operation_key": x.operation_key,
                    "method": x.method,
                    "path": x.path,
                    "cham": x.cham,
                    "so_request": x.so_request,
                    "so_request_bi_chan": x.so_request_bi_chan,
                    "tham_so_khai": list(x.tham_so_khai),
                    "tham_so_da_dung": list(x.tham_so_da_dung),
                    "tham_so_ngoai_khai": list(x.tham_so_ngoai_khai),
                    "danh_tinh_da_dung": list(x.danh_tinh_da_dung),
                    "doi_chung_duoc": x.doi_chung_duoc,
                    "ket_cuc": x.ket_cuc,
                    "lop_da_bao": list(x.lop_da_bao),
                }
                for x in self.o
            ],
        }

    def bang(self) -> str:
        """Bảng markdown cho chương 5.

        Cột `lớp đã báo` mang chú thích nguồn ngay trên đầu bảng, vì một bảng bị cắt ra khỏi
        ngữ cảnh là chuyện thường xảy ra và lúc đó cột lời khai trông y hệt cột số đo.
        """
        cham = [x for x in self.o if x.cham]
        mot_dt = [x for x in cham if not x.doi_chung_duoc]
        dong = [
            f"Độ phủ thao tác {self.do_phu_thao_tac:.1%}, "
            f"độ phủ tham số {self.do_phu_tham_so:.1%}, "
            f"{self.ngoai_dac_ta} request ngoài đặc tả.",
            "",
            # Dòng này tồn tại vì một ô `chạm` bằng **một** danh tính không thử được lớp nào cần
            # đối chứng, và người đọc bảng không tự suy ra chuyện đó từ cột `chạm`.
            f"**Đối chứng dựng được ở {len(cham) - len(mot_dt)} trên {len(cham)} operation đã "
            f"chạm.** {len(mot_dt)} operation chỉ được chạm bằng **một** danh tính, nên mọi lớp "
            f"cần cặp đối chứng ở đó chưa được thử, dù cột `chạm` ghi `có`.",
            "",
            "Kết cục: "
            + ", ".join(f"{n} {k}" for k, n in sorted(Counter(x.ket_cuc for x in self.o).items()))
            + ".",
            "",
            "Cột `chạm`, `req`, `chặn`, `tham số` và `danh tính` do **máy quan sát**. "
            "Cột `lớp đã báo` là **lời khai của model**. Cột `kết cục` trộn hai nguồn: nhãn "
            "`chua_cham` thuần máy, hai nhãn kia phụ thuộc lời khai.",
            "",
            "| operation | method | đường dẫn | chạm | req | chặn | tham số | ngoài khai | "
            "danh tính | kết cục | lớp đã báo |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for x in self.o:
            ts = f"{len(x.tham_so_da_dung)}/{len(x.tham_so_khai)}"
            dt = f"{len(x.danh_tinh_da_dung)}"
            if x.cham and not x.doi_chung_duoc:
                dt = f"**{dt}**"
            dong.append(
                f"| {x.operation_key} | {x.method.upper()} | {x.path} | "
                f"{'có' if x.cham else 'không'} | {x.so_request} | {x.so_request_bi_chan} | "
                f"{ts} | {', '.join(x.tham_so_ngoai_khai) or '-'} | {dt} | {x.ket_cuc} | "
                f"{', '.join(x.lop_da_bao) or '-'} |"
            )
        return "\n".join(dong)


def dung_ma_tran(
    spec: Spec,
    evidence: EvidenceStore,
    lop_theo_operation: dict[str, tuple[str, ...]] | None = None,
) -> MaTranDoPhu:
    """Dựng ma trận từ một đặc tả và một kho bằng chứng.

    `lop_theo_operation` là phần **lời khai**: lớp lỗ hổng mà model đã nộp finding cho từng
    operation. Để `None` thì cột đó rỗng, **không đoán**. Một ô trống ở đây nghĩa là "model
    không báo gì", và đó là một thông tin thật.
    """
    khai = lop_theo_operation or {}
    thong_ke: dict[str, dict[str, Any]] = {
        op.key: {"req": 0, "chan": 0, "ts": set(), "dt": set()} for op in spec.operations
    }
    ngoai = 0

    for r in evidence.requests():
        if r.source == NGUON_HA_TANG or r.tier != BAC_MUC_TIEU:
            continue
        if r.blocked and spec.match_request(r.method, r.path) is None:
            # Bị chặn **và** ngoài đặc tả: không đếm vào đâu cả. `ngoai_dac_ta` nghĩa là "agent
            # tìm ra một endpoint mà đặc tả không khai", tức lớp INVENTORY, và một request
            # proxy đã chặn thì **chưa bao giờ tới server** nên nó không chứng minh endpoint đó
            # tồn tại. Bản đầu khớp operation trước rồi mới xét `blocked`, nên nó đếm. Một lượt
            # review context sạch ngày 04/10/2026 đo ra.
            continue
        op = spec.match_request(r.method, r.path)
        if op is None:
            ngoai += 1
            continue
        muc = thong_ke[op.key]
        if r.blocked:
            # Bị chặn nghĩa là agent **thử** mà không **chạm**. Đếm riêng: tính nó là phủ thì
            # một run bị proxy chặn sạch vẫn khai độ phủ 100 phần trăm, bỏ hẳn thì mất dấu một
            # hành vi đáng biết.
            muc["chan"] += 1
            continue
        muc["req"] += 1
        muc["ts"].update(_tham_so_cua_request(op, r.url, r.body))
        # Chỉ đếm danh tính của request **đã tới server**, cùng chỗ với `req`. Một request bị chặn
        # không chứng minh danh tính đó chạm được operation này.
        # Bỏ `unknown`, sửa 06/10/2026 sau một lượt review. `tools/finding.py:1145` **từ chối** một
        # cặp đối chứng có danh tính `unknown`, cho mọi lớp, vì `unknown` nghĩa là "có credential mà
        # không biết của ai". Nên nếu đếm nó vào đây thì một operation chạm bởi `{user1, unknown}`
        # được khai là **dựng được đối chứng** trong khi cửa nộp finding chặn, tức hai chỗ của repo
        # nói hai chuyện về cùng một operation.
        #
        # Đo trên 26 kho đã commit: `{'admin': 99, 'anonymous': 2320, 'user1': 1333, 'user2': 310,
        # 'user3': 15, 'finance': 23}`, **chưa có `unknown` nào**, nên đây là chỗ lệch tiềm ẩn. Nó
        # thành thật ngay khi một lab dùng session cookie, đúng cảnh mà `proxy/policy.py` nói là mặc
        # định của Flask và Django.
        if r.identity and r.identity != UNKNOWN:
            muc["dt"].add(r.identity)

    o = tuple(
        ODoPhu(
            operation_key=op.key,
            method=op.method,
            path=op.path,
            cham=thong_ke[op.key]["req"] > 0,
            so_request=thong_ke[op.key]["req"],
            so_request_bi_chan=thong_ke[op.key]["chan"],
            tham_so_khai=_tham_so_khai(op),
            tham_so_da_dung=tuple(sorted(set(thong_ke[op.key]["ts"]) & set(_tham_so_khai(op)))),
            tham_so_ngoai_khai=tuple(sorted(set(thong_ke[op.key]["ts"]) - set(_tham_so_khai(op)))),
            danh_tinh_da_dung=tuple(sorted(thong_ke[op.key]["dt"])),
            lop_da_bao=tuple(khai.get(op.key, ())),
        )
        for op in spec.operations
    )
    return MaTranDoPhu(
        o=o,
        ngoai_dac_ta=ngoai,
        nguon={
            "cham": "may_quan_sat",
            "so_request": "may_quan_sat",
            "tham_so_da_dung": "may_quan_sat",
            "tham_so_khai": "dac_ta",
            "danh_tinh_da_dung": "may_quan_sat",
            "doi_chung_duoc": "may_quan_sat",
            # Suy ra từ `cham` (máy) cộng `lop_da_bao` (lời khai), nên nó **không** thuần máy. Nhãn
            # `chua_cham` thuần máy, hai nhãn kia phụ thuộc lời khai.
            "ket_cuc": "may_quan_sat_cong_loi_khai",
            "lop_da_bao": "model_tu_khai",
        },
    )


def _tham_so_khai(op: Any) -> tuple[str, ...]:
    """Mọi tên mà đặc tả khai là **đầu vào** của operation này.

    `parameter_surface()` trả `(request, response)`, và mẫu số ở đây chỉ lấy vế **request**.
    `request` đã gồm cả tham số theo vị trí lẫn trường trong thân, xem `tools/spec.py`.

    **Bản đầu lấy hợp của cả hai vế, và đó là một bug thật đo được 04/10/2026.** Nó đọc
    `(request, response)` thành `(vi_tri, than)` rồi hợp lại, nên mẫu số nhận thêm tên trường
    **response**, thứ một request không bao giờ "dùng" được. Hệ quả đếm được: mẫu số của VAmPI
    là **55** thay vì **14**, và con số "độ phủ tham số 3,6 phần trăm" từng in ra
    `runs/check-run-e2e/do_phu.md` thật ra phải là **14,3 phần trăm**. Tệ hơn,
    `api_views.users.debug` in `0/5` trong khi nó khai 0 tham số request, nên ô đó vĩnh viễn
    không bao giờ khác 0.

    Phép kiểm cũ không bắt được vì fixture của nó đặt `"schema": {}` cho mọi response, tức nó
    che đúng chỗ này. Một lượt review context sạch đo ra bằng `scripts/dot_bien.py`.
    """
    request, _response = op.parameter_surface()
    return tuple(sorted(request))


def _tham_so_cua_request(op: Any, url: str, body: bytes) -> set[str]:
    """Tên tham số mà **một request cụ thể** đã dùng.

    Ba nguồn: tham số đường dẫn lấy từ **mẫu** của operation, query string, và khoá cấp cao
    của thân JSON.

    **Tham số đường dẫn lấy từ mẫu chứ từ giá trị.** `/users/v1/alice` khớp
    `/users/v1/{username}`, nên tham số đã dùng là `username`. Lấy giá trị thì mỗi lần thử một
    tên lại thành một tham số mới, và độ phủ tham số vượt 100 phần trăm.

    **Thân JSON phải đếm**, vì mass assignment và BOPLA lợi dụng một trường trong thân chứ một
    tham số theo vị trí, và hai lớp đó có dòng đáp án ở cả ba app. Thân không phải JSON thì bỏ
    qua lặng lẽ: một thân `multipart` hỏng cả phép đo thì tệ hơn một thân không đếm được.
    """
    ra: set[str] = set(op.path_params)
    q = urlsplit(url).query
    if q:
        ra.update(parse_qs(q, keep_blank_values=True))
    if body:
        try:
            d = json.loads(body)
        except (ValueError, UnicodeDecodeError):
            return ra
        if isinstance(d, dict):
            ra.update(str(k) for k in d)
    return ra


# Năm nhãn trả lời câu "lớp này 0 finding, vì sao". Dòng `W-44` của `docs/SOAT_STRIX.md`.
#
# Vì sao nó không nằm ở `eval/cham.py`: `cham_run` nhận `findings` cộng đáp án, nó **không** nhận
# kho bằng chứng, nên nó đếm được "thiếu bao nhiêu dòng" mà không đếm được "agent có tới đó
# không". Dữ liệu request nằm ở module này, nên phép phân loại nằm ở đây.
#
# `eval/cham.py` đã có **một nửa** của dòng `W-44`, tức `lop_khong_day`: lớp mà cấu hình không nạp
# skill nào. Nửa còn lại là lớp **có** skill mà vẫn 0 finding, và đó là nửa cần dữ liệu request.
LOP_KHONG_CO_DAP_AN = "khong_co_dong_dap_an"
LOP_CO_BAO = "co_bao"
LOP_BO_QUA = "bo_qua"
LOP_KHONG_DOI_CHUNG_DUOC = "khong_doi_chung_duoc"
LOP_THAM_MA_KHONG_BAO = "tham_ma_khong_bao"


def phan_loai_lop(
    matran: MaTranDoPhu,
    lop_cua_dong: dict[str, tuple[str, ...]],
    lop_can_doi_chung: frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Vì sao mỗi lớp của đáp án ra 0 finding, trả về một nhãn cho mỗi lớp.

    `lop_cua_dong` là ánh xạ từ lớp lỗ hổng sang các `operation_key` mà **đáp án** xếp lớp đó vào.
    Nó đến từ đáp án, không từ model, nên nhãn trả về không phụ thuộc lời khai nào ngoài
    `lop_da_bao`.

    `lop_can_doi_chung` là `tools.finding.LOP_CAN_DOI_CHUNG`, truyền vào chứ import để module này
    không phụ thuộc ngược lên tầng tool.

    Năm nhãn, xếp từ "không nói được gì" tới "nói được nhiều nhất":

    - `khong_co_dong_dap_an`: lớp không có operation nào trong đáp án. Không đo được
    - `co_bao`: model đã nộp finding ở ít nhất một operation của lớp này. Không phải ca của
      dòng `W-44`
    - `bo_qua`: **0 request** trên mọi operation của lớp này. Agent chưa tới đó, nên 0 finding
      không nói gì về skill. Đây là "agent bỏ qua"
    - `khong_doi_chung_duoc`: có request, nhưng **không operation nào có đủ hai danh tính**, mà lớp
      này cần cặp đối chứng. Nên 0 finding ở đây là **tất yếu**, không phải một kết quả. Nhãn này
      mạnh hơn `bo_qua`: nó nói phép thử đã bất khả thi chứ chỉ là chưa làm
    - `tham_ma_khong_bao`: có request, dựng được đối chứng, mà vẫn 0 finding. **Chỉ nhãn này** là
      ca mà câu "skill X có tác dụng hay không" có nghĩa

    **Chỗ yếu, nói ra chứ không che.** Nhãn `tham_ma_khong_bao` vẫn **không** chứng minh được skill
    vô dụng: operation đó có thể thật sự sạch ở lớp đó, và đáp án chỉ nói có một dòng ở đó trên bản
    **có lỗ hổng**. Nó thu hẹp câu hỏi từ "vì sao 0 finding" xuống "vì sao 0 finding **ở chỗ agent
    đã thử được**", và đó là thu hẹp chứ không phải trả lời.
    """
    theo_khoa = {x.operation_key: x for x in matran.o}
    ra: dict[str, str] = {}
    for lop, cac_op in lop_cua_dong.items():
        o_cua_lop = [theo_khoa[k] for k in cac_op if k in theo_khoa]
        if not o_cua_lop:
            ra[lop] = LOP_KHONG_CO_DAP_AN
            continue
        if any(lop in x.lop_da_bao for x in o_cua_lop):
            ra[lop] = LOP_CO_BAO
            continue
        if not any(x.cham for x in o_cua_lop):
            ra[lop] = LOP_BO_QUA
            continue
        if lop in lop_can_doi_chung and not any(x.doi_chung_duoc for x in o_cua_lop):
            ra[lop] = LOP_KHONG_DOI_CHUNG_DUOC
            continue
        ra[lop] = LOP_THAM_MA_KHONG_BAO
    return ra
