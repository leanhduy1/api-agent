r"""Verifier replay: gửi lại cặp đối chứng và khẳng định khác biệt còn đó.

Ô làn A tuần 6, phần `docs/PLAN.md` ghi là "Verifier replay nếu làm". Câu mô tả đầy đủ ở chặng
2: "Sau khi model nộp finding, code lấy cả request chứng minh lẫn request đối chứng từ log, gửi
lại cả hai, và khẳng định có khác biệt đúng hướng. Với BOLA: cùng path và body, chỉ đổi danh
tính, một bên trả dữ liệu tài khoản kia, một bên không. Gắn nhãn `verified` hoặc `unverified`."

**Nó khác validator judge ở chỗ nào, và vì sao cần cả hai.** Plan nói thẳng: "replay bắt bằng
chứng không tồn tại hoặc đối chứng không cho khác biệt, judge bắt suy luận sai trên bằng chứng
có thật". Replay **tất định**, không có model nào tham gia, nên kết quả của nó là một **số đo**
chứ một lời khai. Judge thì ngược lại. `docs/PLAN.md` còn gọi việc so hai cái là "một kết quả
đáng viết".

**Ba trạng thái, không phải hai**, và đây là chỗ cố ý đi khác câu chữ của plan. Plan nói gắn
`verified` hoặc `unverified`. Nhưng một lần replay hỏng vì **hạ tầng**, ví dụ mục tiêu đã bị hạ
hoặc token hết hạn, không phải bằng chứng chống lại finding. Gộp nó vào `unverified` là để một
lỗi vận hành đi vào bảng chương 5 dưới dạng một finding đáng ngờ. Cùng lý lẽ với
`agent/judge.KHONG_RO`, xem mục 41 `docs/DIVERGENCE.md`.

**Mặc định TẮT, và lý do không phải tiền.** Replay **gửi lại request thật**, nên với một lỗ
hổng **ghi** nó thực hiện lại chính thao tác ghi đó. Chạy replay giữa chừng là làm bẩn mục tiêu
cho phần còn lại của run. Nó chỉ chạy **sau** khi run kết thúc, và `eval/ma_tran.py` đã dựng lại
mục tiêu trước mỗi lần lặp nên trạng thái bẩn không rò sang lần sau.

Tra Strix, 04/10/2026, lệnh tra tái lập được:

    grep -rln "replay\|re_send\|resend" vendor/strix/strix/

Strix **không có** gì tương đương: nó xác minh bằng một lượt LLM (`report/dedupe.py` cho trùng
lặp, và phần thẩm định nằm trong prompt `skills/analysis/`). Đây đúng loại 2 mục "Phản biện
Strix" của `CLAUDE.md`: chỗ nào một con số đến từ lời khai của model thì nó không phải số đo.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from proxy.store import EvidenceStore
from tools.finding import PHUONG_THUC_GHI, Finding

XAC_MINH = "verified"
KHONG_TAI_HIEN = "khong_tai_hien"
# Hạ tầng hỏng: mục tiêu đã bị hạ, token hết hạn, request không còn trong kho.
KHONG_CHAY_DUOC = "khong_chay_duoc"
# Replay **không áp dụng được** cho finding này, theo thiết kế của lớp lỗ hổng. Tách khỏi
# `KHONG_CHAY_DUOC` ngày 04/10/2026: trên `runs/muc9b-da-sua` có **7 trên 10** finding không có
# cặp đối chứng, vì `INVENTORY`, `MISCONFIGURATION` và `RESOURCE_CONSUMPTION` không có cặp nào
# theo định nghĩa. Gộp chúng vào "không chạy được" làm dòng của chương 5 đọc thành bảy lần hỏng.
# Có tách thì câu đọc được là "replay áp dụng cho 3 trên 10, xác minh 3 trên 3".
KHONG_AP_DUNG = "khong_ap_dung"

# Thân ngắn hơn ngưỡng này coi như không mang dữ liệu. `[]`, `{}`, `null`, `""` đều dưới 5 byte.
# Chỉ dùng khi reply không cho đọc `body_preview`.
NGUONG_THAN_RONG = 4


@dataclass(frozen=True, slots=True)
class KetQuaReplay:
    finding_id: str
    nhan: str
    ly_do: str
    # Số đo của lần gửi lại, để đối chiếu với `Observed` của lần đầu.
    status: int | None = None
    control_status: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "nhan": self.nhan,
            "ly_do": self.ly_do,
            "status": self.status,
            "control_status": self.control_status,
            # Khác `judge.json`: đây là **số đo**, không phải lời khai. Ghi ra để ai đọc kết
            # quả không phải nhớ chỗ nào là chỗ nào.
            "nguon": "may_do",
        }


def replay_finding(finding: Finding, evidence: EvidenceStore, http: Any) -> KetQuaReplay:
    """Gửi lại bằng chứng của một finding và khẳng định nó còn đó.

    `http` giữ giao diện `tools.http.HttpClient`, nên phép kiểm chạy nó bằng một client giả
    và không chạm mạng.

    **Ba đường, chọn theo hình dạng bằng chứng, không theo lớp lỗ hổng.** Lớp là thứ model
    khai, hình dạng bằng chứng là thứ code đo được:

    1. **Phương thức ghi kèm một lần đọc lại:** đọc lại trước, ghi, đọc lại sau. Bằng chứng
       của lỗ hổng ghi nằm ở trạng thái máy chủ, không ở response của lần ghi
    2. **Có cặp đối chứng:** gửi lại cả hai và xét khác biệt, với luật **khác nhau cho đọc và
       cho ghi**. Xem `_xet_cap`
    3. **Không có cả hai:** `KHONG_AP_DUNG`, không phải một lần hỏng

    Đường 1 xét **trước** đường 2 khi finding có cả hai, vì `tools/finding.py:296-302` nhận một
    cặp không khác biệt chỉ **nếu** có lần đọc lại, tức lần đọc lại là bằng chứng mạnh hơn.
    """
    ev = finding.evidence
    chinh = evidence.get_request(ev.request_id)
    if chinh is None:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_CHAY_DUOC,
            ly_do="không còn request chứng minh trong kho bằng chứng",
        )
    la_ghi = chinh.method.upper() in PHUONG_THUC_GHI

    if la_ghi and ev.co_hieu_ung:
        return _xet_hieu_ung(finding, chinh, evidence, http)

    if ev.control_request_id is None:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_AP_DUNG,
            ly_do=(
                f"finding không có cặp đối chứng và không có lần đọc lại. Lớp "
                f"{finding.vuln_class} chứng minh bằng một request đơn, nên replay không có "
                f"hai phép đo nào để so"
            ),
        )

    doi_chung = evidence.get_request(ev.control_request_id)
    if doi_chung is None:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_CHAY_DUOC,
            ly_do="không còn request đối chứng trong kho bằng chứng",
        )

    try:
        a = _gui_lai(http, chinh)
        b = _gui_lai(http, doi_chung)
    except Exception as exc:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_CHAY_DUOC,
            ly_do=f"gửi lại không được: {type(exc).__name__}: {exc}",
        )
    return _xet_cap(finding, la_ghi, a, b)


def _xet_cap(finding: Finding, la_ghi: bool, a: Any, b: Any) -> KetQuaReplay:
    """Xét một cặp đối chứng vừa gửi lại. Hai response giống nhau **không** luôn là tin xấu.

    Khác biệt đo bằng **mã trạng thái hoặc độ dài thân**, cùng hai trục mà `Observed` đã dùng
    lúc nộp. Dùng trục khác thì hai lần đo không so được với nhau.

    **Chỗ giống hệt nhau chia theo phương thức, và đây là chỗ bản đầu viết sai.**
    `tools/finding.py:281-294` đã chốt đúng cùng ngày: lỗ hổng **ghi** thì hiệu ứng nằm ở
    trạng thái máy chủ nên response của lần ghi không nói gì, còn lỗ hổng **đọc** thì hiệu ứng
    ở ngay trong response nên hai response giống nhau **là** bằng chứng. Người không sở hữu
    nhận đúng thứ người sở hữu nhận, tức không có lớp phân quyền mức đối tượng nào chạy.

    Bản đầu áp luật của lỗ hổng ghi cho mọi phương thức, nên đo trên `runs/muc9b-da-sua` thì
    `F-4b604efe` (GET, BOLA) và `F-26400026` (GET, BFLA) ra `khong_tai_hien` dù client giả
    trả lại đúng response đã ghi. Đó là đúng chỗ đảo chiều mà `finding.py` vừa sửa.

    **Một nửa của luật đọc không được nới:** giống nhau mà thân **rỗng** thì không phải lộ dữ
    liệu, nó là lọc im lặng. Câu này lấy từ `vendor/strix/strix/skills/vulnerabilities/idor.md:193`,
    nguyên văn "Empty array / null returned for another user's resource, silent enforcement, not
    exposure". Strix để nó cho model tự xét trong prompt, ở đây nó thành một phép đo.
    """
    khac = a.status != b.status or a.body_bytes != b.body_bytes or _van_tay(a) != _van_tay(b)
    if khac:
        # Có khác biệt, nhưng phải **đúng hướng**: lần nộp đo được bên chính khác bên đối
        # chứng thế nào thì lần này phải cùng chiều. Đảo chiều nghĩa là mục tiêu đã đổi trạng
        # thái giữa hai lần, chứ không phải lỗ hổng được xác minh.
        obs = finding.evidence.observed
        if obs is not None and obs.control_status is not None:
            # So **từng bên với chính bên đó lúc nộp**, không so "có khác hay không".
            #
            # Bản đầu viết `(obs.status != obs.control_status) == (a.status != b.status)`, và một
            # lượt review context sạch ngày 05/10/2026 đo được rằng nó cho `verified` trên một
            # mục tiêu **đã vá**: lúc nộp 200 so với 403, sau khi vá 403 so với 200, hai vế đều
            # `True` nên nó kết luận "khác biệt đúng hướng". Đúng chỗ docstring tuyên là nó chặn.
            cung_chieu = a.status == obs.status and b.status == obs.control_status
            if not cung_chieu:
                return KetQuaReplay(
                    finding_id=finding.id,
                    nhan=KHONG_TAI_HIEN,
                    ly_do=(
                        f"không khớp lúc nộp: bên chứng minh {obs.status} thành {a.status}, "
                        f"bên đối chứng {obs.control_status} thành {b.status}. Mục tiêu đã đổi "
                        f"trạng thái hoặc đã được vá"
                    ),
                    status=a.status,
                    control_status=b.status,
                )
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=XAC_MINH,
            ly_do=f"gửi lại cho khác biệt đúng hướng: {a.status} so với {b.status}",
            status=a.status,
            control_status=b.status,
        )

    # Hai bên cùng trả một mã **không thành công** là chuyện của hạ tầng, không phải của
    # finding. Cùng lý lẽ với `_xet_hieu_ung`, và cùng một lượt review bắt được: hai bên cùng
    # 401 vì token hết hạn thì `khac` là `False` và bản đầu gọi nó là `khong_tai_hien`.
    # Ngoặc tường minh. `or` kết lỏng hơn `and` nên bản không ngoặc đọc đúng ý, nhưng
    # ruff RUF021 đúng khi đòi viết rõ: hai nhánh có hai phạm vi khác nhau.
    #
    # 5xx là hạ tầng với **cả hai** loại. 401 và 403 thì chỉ là hạ tầng với phương thức
    # **ghi**: với một lỗ hổng **đọc** thì hai bên cùng 403 nghĩa là phân quyền đang chạy
    # đúng, tức nó là bằng chứng **chống lại** finding, nên nhãn đúng là `khong_tai_hien`.
    if (500 <= a.status < 600) or (la_ghi and a.status in (401, 403)):
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_CHAY_DUOC,
            ly_do=(
                f"cả hai lần gửi lại đều trả {a.status}. Với một phương thức ghi thì mã đó nghĩa "
                f"là request không tới được chỗ cần tới, tức hạ tầng, chứ không phải lỗ hổng đã "
                f"được vá"
            ),
            status=a.status,
            control_status=b.status,
        )

    if la_ghi:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_TAI_HIEN,
            ly_do=(
                f"phương thức ghi, hai response giống nhau ({a.status} kèm {a.body_bytes} "
                f"byte ở cả hai bên) và finding không có lần đọc lại. Response của một lần "
                f"ghi không nói gì về trạng thái máy chủ, nên không có gì xác minh được"
            ),
            status=a.status,
            control_status=b.status,
        )

    co_du_lieu, vi_sao = _mang_du_lieu(a)
    if not co_du_lieu:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_TAI_HIEN,
            ly_do=(
                f"hai response giống nhau nhưng {vi_sao}, nên chúng không chứng minh có dữ "
                f"liệu nào bị lộ. Đây là lọc im lặng chứ không phải thiếu phân quyền"
            ),
            status=a.status,
            control_status=b.status,
        )
    return KetQuaReplay(
        finding_id=finding.id,
        nhan=XAC_MINH,
        ly_do=(
            f"phương thức đọc, hai response giống hệt nhau và cùng mang dữ liệu "
            f"({a.status} kèm {a.body_bytes} byte). Danh tính **không sở hữu** nhận đúng thứ "
            f"danh tính sở hữu nhận, nên không có phân quyền mức đối tượng nào chạy"
        ),
        status=a.status,
        control_status=b.status,
    )


def _mang_du_lieu(reply: Any) -> tuple[bool, str]:
    """Response này có mang dữ liệu hay không, cộng một câu nói vì sao nếu không.

    Hai điều kiện, và cả hai cần thiết:

    1. **Mã thành công.** Hai bên cùng 403 nghĩa là phân quyền **đang chạy**, chiều ngược lại
       với kết luận của finding
    2. **Thân không phải một hộp rỗng.** `[]`, `{}`, `null` đều là câu trả lời "không có gì cho
       bạn", tức lọc im lặng. Đọc `body_preview` khi có, vì đo bằng độ dài byte thì `[{}]` và
       `{"a":1}` không phân biệt được cho chắc
    """
    if not 200 <= reply.status < 300:
        return False, f"mã {reply.status} không phải mã thành công"
    preview = getattr(reply, "body_preview", None)
    if isinstance(preview, str) and preview.strip():
        than = preview.strip()
        if than in ("[]", "{}", "null", '""', "''"):
            return False, f"thân là {than}, một hộp rỗng"
        try:
            node = json.loads(than)
        except ValueError:
            return True, ""
        if node is None or (isinstance(node, list | dict | str) and len(node) == 0):
            return False, "thân là một hộp rỗng sau khi đọc JSON"
        # **Hộp rỗng có bọc cũng là hộp rỗng.** Cả ba app đều bọc: VAmPI trả
        # `{"users": [...]}` và `{"Books": [...]}`, nên `{"books": []}` là một dict một khoá và
        # nó lọt qua phép kiểm ở trên. Một lượt review context sạch ngày 05/10/2026 đo được:
        # hai bên cùng 200 cùng `{"books": []}` ra `verified` kèm câu "danh tính không sở hữu
        # nhận đúng thứ danh tính sở hữu nhận", tức đúng nửa luật mà docstring tuyên không nới.
        if isinstance(node, dict) and node and all(_rong(v) for v in node.values()):
            return False, "mọi trường của thân đều rỗng, tức một hộp rỗng có bọc"
        return True, ""
    if reply.body_bytes <= NGUONG_THAN_RONG:
        return False, f"thân chỉ {reply.body_bytes} byte, ngắn hơn một hộp rỗng"
    return True, ""


def _rong(x: Any) -> bool:
    """Một giá trị JSON có phải "không có gì" hay không. Dùng cho hộp rỗng **có bọc**."""
    return x is None or (isinstance(x, list | dict | str) and len(x) == 0)


def _van_tay(reply: Any) -> str:
    """Vân tay nội dung thân của một lần gửi lại.

    **Trục thứ ba của phép so khác biệt, thêm 05/10/2026.** Bản đầu so bằng `status` và
    `body_bytes`, và docstring khai đó là "cùng hai trục mà `Observed` đã dùng". Sai từ
    04/10/2026: `Evidence.co_khac_biet_do_duoc` ở `tools/finding.py:195-199` dùng **ba** trục,
    trục thứ ba là `van_tay_than`, và nó được thêm đúng vì "hai thân khác nội dung mà cùng độ
    dài đếm là không có khác biệt".

    Hai hệ quả của việc thiếu nó, một lượt review đo được cả hai: một endpoint phạm vi theo chủ
    sở hữu kiểu `/me` trả hai thân cùng 21 byte khác nội dung ra `verified`, và chiều ngược lại
    một finding được `finding.py` nhận **nhờ** vân tay khác nhau thì replay xử như không có
    khác biệt.

    Dùng `body_preview` vì đó là thứ `HttpReply` mang. Preview có thể đã bị cắt, nên hai thân
    chỉ khác nhau ở phần đuôi bị cắt sẽ cho cùng vân tay. Đó là chiều **bi quan**, giống hệt
    chiều mà `body_bytes` đã lệch, và `body_bytes` vẫn được so song song nên phần đuôi khác độ
    dài vẫn bắt được.
    """
    preview = getattr(reply, "body_preview", None)
    if not isinstance(preview, str):
        return ""
    return hashlib.sha256(preview.encode("utf-8")).hexdigest()[:16]


def _xet_hieu_ung(finding: Finding, chinh: Any, evidence: EvidenceStore, http: Any) -> KetQuaReplay:
    """Xác minh một lỗ hổng **ghi** bằng lần đọc lại: đọc, ghi, đọc.

    `Evidence.hieu_ung_request_id` tồn tại vì `vampi-02` là BOLA trên `update_password` và hai
    response của nó giống hệt nhau, cùng 204 thân rỗng. Bằng chứng nằm ở lần đọc sau.
    `tools/finding.py` nhận hình dạng đó từ 04/10/2026, nhưng bản đầu của module này **không
    bao giờ đọc trường đó**, nên nó từ chối đúng loại bằng chứng mà `finding.py` nhận.

    **Đọc hai lần, trước và sau, chứ không chỉ sau.** Chỉ đọc sau rồi so với response đã ghi
    thì một mục tiêu đã bị run trước làm bẩn vẫn cho `verified` trong khi lần ghi này không
    làm gì cả, và `eval/ma_tran.py` có cờ `--dung-mot-lan-moi-o` nên trạng thái bẩn giữa các
    lần lặp là chuyện có thật chứ không phải giả thiết.

    **Chỗ yếu còn lại, nói rõ:** đọc lại trước và sau giống nhau thì không phân biệt được "lần
    ghi vô hiệu" với "mục tiêu đã mang sẵn trạng thái đó", nên nhãn là `khong_tai_hien` kèm cả
    hai khả năng chứ không kết luận về finding. Dấu hiệu sai ghi ở `docs/DIVERGENCE.md`.
    """
    ev = finding.evidence
    assert ev.hieu_ung_request_id is not None
    doc_lai = evidence.get_request(ev.hieu_ung_request_id)
    if doc_lai is None:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_CHAY_DUOC,
            ly_do="không còn request đọc lại trong kho bằng chứng",
        )
    try:
        truoc = _gui_lai(http, doc_lai)
        _ = _gui_lai(http, chinh)
        sau = _gui_lai(http, doc_lai)
    except Exception as exc:
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_CHAY_DUOC,
            ly_do=f"gửi lại không được: {type(exc).__name__}: {exc}",
        )

    # **Kiểm mã trước khi kết luận.** Bản đầu không kiểm mã của lần nào cả, nên ba lần cùng
    # trả 401 vì token hết hạn ra `khong_tai_hien`, tức một lỗi hạ tầng thành một phiếu chống
    # lại finding. Một lượt review context sạch ngày 05/10/2026 đo được cả hai ca, 401 và 500.
    # Và nó không phải giả thiết: `scripts/check_tai_hien.py` đã đo được rằng token trong
    # `identities.json` của một run hết hạn sau một giờ.
    for nhan, r in (("đọc lại trước", truoc), ("đọc lại sau", sau)):
        if not 200 <= r.status < 300:
            return KetQuaReplay(
                finding_id=finding.id,
                nhan=KHONG_CHAY_DUOC,
                ly_do=(
                    f"{nhan} trả mã {r.status}, không phải mã thành công. Không đọc được trạng "
                    f"thái máy chủ thì không xác minh được gì, và đây là chuyện của hạ tầng "
                    f"(token hết hạn, mục tiêu đã hạ) chứ không phải bằng chứng chống lại finding"
                ),
                status=r.status,
            )

    if (
        truoc.status == sau.status
        and truoc.body_bytes == sau.body_bytes
        and _van_tay(truoc) == _van_tay(sau)
    ):
        return KetQuaReplay(
            finding_id=finding.id,
            nhan=KHONG_TAI_HIEN,
            ly_do=(
                f"đọc lại trước và sau lần ghi cho cùng kết quả ({sau.status} kèm "
                f"{sau.body_bytes} byte), nên lần ghi không đổi được gì. Hai khả năng không "
                f"phân biệt được ở đây: lần ghi vô hiệu, hoặc mục tiêu đã **bẩn** sẵn vì một "
                f"run trước đã ghi đúng giá trị đó"
            ),
            status=sau.status,
        )
    return KetQuaReplay(
        finding_id=finding.id,
        nhan=XAC_MINH,
        ly_do=(
            f"đọc lại đổi sau lần ghi: {truoc.status} kèm {truoc.body_bytes} byte thành "
            f"{sau.status} kèm {sau.body_bytes} byte. Chính lần ghi gây ra thay đổi, vì lần "
            f"đọc trước đã đo trạng thái cũ"
        ),
        status=sau.status,
    )


# Số lần thử lại khi gặp lỗi **kết nối**, và khoảng chờ giữa hai lần.
#
# **Vì sao, đo được 05/10/2026.** `runs/20261005-r-p4/replay.json` ra **4 trên 12**
# `khong_chay_duoc`, cả bốn cùng thông điệp `ConnectError: [Errno 111] Connection refused`, trong
# khi `runs/20261005-r-p1` ra **0 trên 8**. Bốn giả thuyết đã bị loại bằng phép đo: container
# không khởi động lại (`RestartCount 0`), không có biến `http_proxy` nào, `transport` là `None`,
# và 40 request liên tiếp vào cùng mục tiêu ra 40 lần mã 200.
#
# Manh mối còn lại: nó xảy ra trên run **dài hơn và nặng hơn**, 69 phút với 173 request so với 24
# phút với 92. Nên giả thuyết hiện tại là mục tiêu cạn tài nguyên phía nó, mà VAmPI là Flask dev
# server. Chưa chứng minh được, và `DECISIONS.md` ghi nó là chưa biết.
#
# Một lần thử lại **không phải** cách che giả thuyết đó. Nó làm hai việc: với một lần từ chối nhất
# thời thì phép đo cứu được, còn với một mục tiêu đã chết thật thì lần hai cũng hỏng và nhãn vẫn
# `khong_chay_duoc`. Và `ly_do` nói rõ đã thử lại, nên lần sau phân biệt được hai chuyện.
SO_LAN_THU_LAI = 1
GIAY_CHO_THU_LAI = 2.0


def _gui_lai(http: Any, row: Any) -> Any:
    """Gửi lại một dòng kho bằng chứng qua đúng `HttpClient` của run.

    Đi qua `HttpClient` chứ tự mở socket, vì chỉ đường đó mới qua chokepoint, mới vào kho bằng
    chứng, và mới dùng lại danh tính đã cấu hình. Một lần gửi lại không qua proxy là một
    request không ai đếm được, đúng thứ mục kiểm chứng 10 tồn tại để chặn.

    `json_body` dựng lại từ byte đã ghi. Thân không phải JSON thì gửi `None`: `HttpClient` chỉ
    nhận thân JSON, và đồ án không có lớp lỗ hổng nào đòi thân khác.
    """
    than = None
    if row.body:
        try:
            than = json.loads(row.body)
        except ValueError:
            than = None

    # Chỉ thử lại cho lỗi **kết nối**, không cho mọi lỗi. Một lỗi kết nối là chuyện của hạ tầng,
    # còn một lỗi khác, ví dụ `HttpToolError` vì header bị chặn, là một kết quả và thử lại chỉ
    # lặp lại nó. Nhận diện bằng tên lớp chứ bằng `isinstance`, để `tools/replay` không phải
    # import `httpx`: module này cố ý không biết gì về tầng vận chuyển.
    loi_cuoi: Exception | None = None
    for lan in range(SO_LAN_THU_LAI + 1):
        try:
            return http.send(row.method, row.path, as_identity=row.identity, json_body=than)
        except Exception as exc:
            if "Connect" not in type(exc).__name__:
                raise
            loi_cuoi = exc
            if lan < SO_LAN_THU_LAI:
                time.sleep(GIAY_CHO_THU_LAI)
    assert loi_cuoi is not None
    raise RuntimeError(
        f"lỗi kết nối sau {SO_LAN_THU_LAI + 1} lần thử: "
        f"{type(loi_cuoi).__name__}: {loi_cuoi}. Mục tiêu còn sống không?"
    ) from loi_cuoi
