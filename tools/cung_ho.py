r"""Operation **cùng họ**, và cơ hội mở rộng một lớp lỗ hổng sang chúng. Thuần hàm, không I/O.

**Vì sao module này tồn tại, 19/10/2026.** Logic "cùng họ" có **hai** chỗ dùng: tool
`do_phu_con_thieu` mà agent gọi lúc chạy, và thước `eval/mo_rong_cung_ho.py` mà bộ chấm gọi lúc
đọc kết quả. Hai định nghĩa của cùng một tính chất **sẽ lệch**, và lúc đó một trong hai im lặng.
Repo này đã hỏng đúng hình dạng đó nhiều lần, ví dụ mục `[VỠ]` 06/10/2026 về `CAU_HINH` gõ tay 5
tên trong khi repo có 15 cấu hình.

Nên định nghĩa nằm **ở đây**, một lần, và hai bên nhập nó.

**Và một ranh giới cứng: module này KHÔNG được biết gì về đáp án.** Nó nhận đặc tả, danh sách
finding agent đã nộp, và tập operation đã chạm. Phần đáp án chỉ được ghép ở `eval/`, tức phía chấm.
`tests/test_ground_truth.py::TestHuongDuLieuMotChieu` cưỡng chế chuyện đó cho cả đường sản phẩm.

Lý do ranh giới ấy quan trọng hơn nó trông: tool mà agent gọi phải nói cho nó biết **nó đã làm gì
và chưa làm gì**, chứ **chỗ nào có lỗ hổng**. Cái thứ nhất là sổ sách, cái thứ hai là đưa đáp án.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any


def ho_cua_duong_dan(path: str) -> str:
    """Tiền tố họ của một đường dẫn: bỏ đoạn cuối, và bỏ mọi đoạn là tham số đường dẫn.

    `/users/v1/login` ra `/users/v1`. `/users/v1/{username}/password` **cũng** ra `/users/v1`, vì
    `{username}` bị bỏ trước khi bỏ đoạn cuối. Không có thế thì hai operation của cùng một luồng
    rơi vào hai họ chỉ vì một đoạn là tham số.

    **Chọn tiền tố đường dẫn chứ tập tham số hay trạng thái `security`.** Tiền tố là thứ đặc tả nói
    thẳng và không cần một phép quy nào. Hai định nghĩa kia đòi một lựa chọn về ngưỡng *giống nhau
    bao nhiêu thì tính*, và một ngưỡng tôi tự chọn là một biến tôi tự đặt vào phép đo.

    **Chỗ yếu, nói rõ.** Tiền tố **không** đồng nghĩa cùng luồng nghiệp vụ. Một app đặt mọi thứ dưới
    `/api/v1` cho ra một họ khổng lồ, và lúc đó mọi tỷ lệ tính trên nó tụt vì một lý do không liên
    quan agent. Nên con số đọc được **trong một app**, và so giữa hai app thì phải đọc kèm số
    operation mỗi họ.
    """
    doan = [d for d in path.strip("/").split("/") if d and not d.startswith("{")]
    return "/" + "/".join(doan[:-1]) if len(doan) > 1 else "/"


@dataclass(frozen=True)
class CoHoi:
    """Một cơ hội mở rộng: lớp `lop` đã **đóng** ở `op_goc`, và `op_ho` cùng họ với `op_goc`."""

    lop: str
    op_goc: str
    op_ho: str
    # Agent có nộp finding lớp này ở `op_ho` hay chưa, bất kể `verdict`.
    da_nop: bool
    # Agent có gửi request nào tới `op_ho` hay chưa. Phân biệt "không nghĩ tới" với "đã tới mà
    # không nộp", hai chỗ sửa khác nhau, cùng lý lẽ với `eval/vi_sao_truot.py`.
    da_cham: bool


def co_hoi_mo_rong(
    spec: Any,
    findings: Iterable[dict[str, Any]],
    da_cham: set[str],
) -> list[CoHoi]:
    """Mọi cơ hội mở rộng, tính từ đặc tả cộng finding cộng tập operation đã chạm.

    Một lớp tính là **đã đóng** ở một operation khi có một finding `verdict="phan_quyet"` ở đó.
    Dùng `phan_quyet` chứ mọi finding: một `de_xuat` nghĩa là agent chưa đóng được, nên nó không
    phải một cơ hội đã mở.
    """
    ho: dict[str, list[str]] = defaultdict(list)
    ho_cua_op: dict[str, str] = {}
    for op in spec.operations:
        h = ho_cua_duong_dan(op.path)
        ho[h].append(op.key)
        ho_cua_op[op.key] = h

    dong: dict[str, set[str]] = defaultdict(set)
    da_nop: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        lop = str(f.get("vuln_class") or "")
        khoa_op = str(f.get("operation_key") or "")
        if not lop or not khoa_op:
            continue
        da_nop[lop].add(khoa_op)
        if str(f.get("verdict") or "") == "phan_quyet":
            dong[lop].add(khoa_op)

    ra: list[CoHoi] = []
    for lop, ops in dong.items():
        for op_goc in sorted(ops):
            # `op_goc` có thể là một `operation_key` agent gõ sai, tức không có trong đặc tả. Lúc
            # đó nó không có họ và vòng này bỏ qua nó. Không ném: một `operation_key` sai đã bị cửa
            # nộp finding chặn từ trước, nên tới đây là một chuyện không xảy ra, và ném ở một chỗ
            # không xảy ra chỉ thêm một đường chết.
            if op_goc not in ho_cua_op:
                continue
            for op_ho in sorted(ho.get(ho_cua_op[op_goc], ())):
                if op_ho == op_goc or op_ho in ops:
                    continue
                ra.append(
                    CoHoi(
                        lop=lop,
                        op_goc=op_goc,
                        op_ho=op_ho,
                        da_nop=op_ho in da_nop.get(lop, set()),
                        da_cham=op_ho in da_cham,
                    )
                )
    return ra
