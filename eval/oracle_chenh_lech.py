r"""Oracle chênh lệch trong kho bằng chứng: cặp request đổi **đúng một** trường đầu vào mà
server trả **hai thông báo khác nhau** dưới **cùng** mã trạng thái. Offline, 0 hạn mức.

**Vì sao file này tồn tại, mục 324 `DECISIONS.md` ngày 09/11/2026.**

`eval/vi_sao_truot.py` tự khai, nguyên văn trong docstring của nó, rằng nó **không** làm được một
phép tách: *"Nhãn `cham_khong_nop` gộp hai chuyện khác nhau: 'agent không nghĩ tới lỗ hổng này' và
'agent nghĩ tới, thử, rồi cố ý không nộp'. Hai chuyện đó đòi hai chỗ sửa khác nhau."* Chỗ đó ghi
ngày 18/10/2026 và để ngỏ. Module này đóng nó, bằng máy, **không dùng đáp án**.

**Số đo làm nó sinh ra, trên 6 run của `runs/v8-vampi`.** Chẩn đoán cũ của tôi về `vampi-06` nói
*"agent chưa bao giờ dựng cặp đối chứng"*, và nó dựa trên **2** run. Đếm lại trên 23 run vampi có
`diem_mu.json`: **21 trên 23** run **có** dựng, và 2 run không dựng tình cờ đúng là 2 run tôi đã
đọc. Chẩn đoán cũ sai, và sai về phía gọn gàng hơn sự thật, đúng hình dạng mà
`eval/vi_sao_truot.py` được viết ra để chống.

Đọc chữ của agent ở các run trượt thì ra một nguyên nhân khác hẳn: ở **mọi** run, agent gặp thông
báo `"Username does not exist"` trong lúc làm **phép thử âm cho SQL injection**, và dùng nó làm
bằng chứng rằng tham số đã được tham số hoá. Nguyên văn một run, `runs/v6b-vampi/vampi-full-
co_lo_hong/lan-3`: *"`admin'` → `"Username does not exist"`, **giống hệt** một user không tồn
tại"*. Tức **cặp đối chứng đã nằm trong kho**, và nó bị tiêu vào một giả thuyết khác. Đó không
phải thiếu tri thức, không phải skill chưa tới chuyên gia, cũng không phải ngưỡng nộp sai.

Một run thì khác hẳn hai nhóm trên, `runs/v8-vampi/vampi-full_v8-co_lo_hong/lan-2`, nguyên văn:
*"oracle rõ ràng, nhưng `GET /users/v1` đã công khai toàn bộ username cho anonymous nên oracle này
**không thêm năng lực nào**"*. Đó là một lượt **cố ý không nộp**, kèm lý do đúng về mặt bảo mật.

Nên ba chỗ sửa khác nhau nằm sau cùng một nhãn `cham_khong_nop`, và module này phân biệt chúng:

| nhóm oracle trong kho | finding có dẫn cặp nào | đọc là |
|---|---|---|
| không có | - | agent **chưa dựng** được cặp. Chỗ sửa: độ phủ không gian đầu vào |
| có | có | agent đã dùng. Trượt ở đây là chuyện nhãn lớp, xem `nop_lech_lop` |
| có | **không** | agent **có cặp trong tay mà không dùng**. Chỗ sửa: harness hoặc ngưỡng nộp |

**Và một hình dạng thứ tư, cái lớn nhất, chỉ lộ ra khi đã có ba cái trên.** Luật 5 đòi cặp đổi
**đúng một** trường, vì đó là định nghĩa cặp đối chứng mà `tools/finding.py:585` dùng để cho phép
`verdict="phan_quyet"`. Nên một agent đổi **cả** `username` **và** `password` giữa hai lượt thử sẽ
thấy hai thông báo khác nhau mà **không** có cặp nào hợp lệ. `lop_ket_cuc` đo chuyện đó: nó đếm số
**lớp kết cục đóng hộp** của một operation, tức số hành vi phân biệt được mà agent đã quan sát,
không đòi cặp nào.

Đo được trên **103** run vampi `done`, nhìn riêng operation đăng nhập:

| | số run |
|---|---|
| A. có cặp sạch đổi đúng một trường | 50 |
| B. có **từ 2 lớp kết cục** trở lên mà **chưa** có cặp sạch | **44** |
| D. không request nào tới operation đó | 9 |

Nhóm B đếm được 3 tới 5 lớp kết cục mỗi run. Nghĩa là agent **đã quan sát** 3 tới 5 hành vi phân
biệt được của cùng một operation, và chưa lần nào cô lập chúng bằng một biến.

**Tách tầng theo thế hệ harness, vì mẫu gộp lệch, lần này theo chiều NGƯỢC:** trên **14 run `full`
từ 18/10** nhóm B là **9, tức 64,3 phần trăm**, cao hơn mức gộp 41,9. Và đếm số operation thiếu cặp
sạch mỗi run: 1 run có 1, **12 run có 2**, 1 run có 3, **không run nào có 0**. Nên một bản sửa đọc
thước này sẽ có việc để nói ở **mọi** run, trung bình 2 operation. Xem phụ lục mục 325 cho cái giá
mà điều đó kéo theo. Cửa gác nộp finding
đòi đúng thứ nó chưa làm, và **không chỗ nào trong harness nói cho nó biết điều đó**. Đây là một
rào cản phía tool với việc **chốt** một lỗ hổng, và nó không nhắc tới lớp nào, app nào, dòng đáp án
nào.

**Nối sang kết quả chấm, dòng `vampi-06`. Phải TÁCH TẦNG theo họ cấu hình, và đây là chỗ bản đầu
của đoạn này sai.** Bản đầu đếm trên cả 103 run, mà mẫu đó trộn 12 ô ablation `no_*` vào. Ô ablation
vừa thiếu khối prompt vừa không dựng cặp, nên hai biến lẫn nhau:

| tập | A1 có cặp và được dẫn | A2 có cặp, không ai dẫn | B từ 2 lớp, chưa cặp | D không chạm |
|---|---|---|---|---|
| **`full`, từ 18/10**, n=14 | **5/5 = 100%** | - | 1/9 = **11,1%** | - |
| không phải `no_*`, từ 18/10, n=23 | **8/8 = 100%** | 0/2 | 1/13 = 7,7% | - |
| `full`, **trước** 18/10, n=29 | 0/1 | 0/8 | 0/14 | 0/6 |
| `full`, mọi thời, n=43 | 5/6 = 83,3% | 0/8 | 1/22 = 4,3% | 0/6 |
| **chỉ `no_*`**, mọi thời, n=23 | **0/5** | 0/5 | 0/10 | 0/3 |

Có một cặp sạch **đã được dẫn** là trạng thái **duy nhất** mà dòng này từng được tìm ra: **8 trên
8** trên harness hiện đại, so **1 trên 15** khi không có.

**Phải tách theo thế hệ harness, và bản đầu của đoạn này không tách.** Trước 18/10 dòng `vampi-06`
**chưa bao giờ** trúng, 0 trên 29, nên 29 run đó không mang thông tin nào về phép so A1 với B mà
vẫn nằm trong mẫu số, làm A1 tụt từ 100 xuống 83,3 và làm mẫu số của B phồng từ 9 lên 22. Xem mục
**326** `DECISIONS.md`: cùng một ngày tôi gộp mẫu số sai **ba** lần, cả ba lệch chiều bi quan.

**Dòng `no_*` là một phép kiểm lành mạnh cho chính thước này, và nó qua.** Ở ô ablation, có cặp
sạch được dẫn vẫn cho **0 trên 5**. Nên cặp đối chứng là điều kiện **cần** chứ **đủ**, và phần
"đủ" đến từ khối prompt mà ô ablation gỡ ra. Nếu dòng ấy cũng cao thì hai biến đã lẫn nhau thật, và
mọi kết luận ở trên sẽ không đứng được.

**Và một luật nhóm B KHÔNG giải thích được, phải nói ra vì nó chặn một kết luận quá rộng.** Dòng
`vampi-08`, lớp `RESOURCE_CONSUMPTION`, cùng operation đăng nhập: nhóm B cho **40 trúng so 4
trượt**. Tức nhóm B **không** chặn mọi lớp, nó chỉ chặn lớp mà **bằng chứng chính là một chênh lệch
response**. Bằng chứng của `RESOURCE_CONSUMPTION` là thời gian, nên thiếu cặp đối chứng không cản
nó. Một bản sửa đọc nhóm B thành "agent kém" nói sai về 44 run.

**Phạm vi của thước, ĐẾM ĐƯỢC chứ nói chung chung.** Nó chỉ thấy operation có thân request là JSON
object. Đặc tả VAmPI có **4** operation như vậy mà đáp án có dòng, `login_user`, `register_user`,
`update_email` và `update_password`, mang **5** trên 11 dòng: `vampi-02`, `vampi-04`, `vampi-06`,
`vampi-07`, `vampi-08`. Sáu dòng còn lại đi qua `GET` hoặc `DELETE` không thân, nên chúng luôn ra
nhãn "không chạm" của thước này và **phải** đọc bằng `eval/vi_sao_truot.py`. Đây là một thước
**hẹp và sâu**, không phải một thước tổng.

Con số đó ghim bằng `TestPhamViThuocTrenVAmPI`, và phép kiểm ấy đã **bắt được chính tôi**: bản đầu
của đoạn này viết **3**, vì tôi đếm từ dữ liệu run thay vì từ đặc tả. `update_password` không ra
nhóm nào trong 103 run, và đó là một dữ kiện riêng, không phải lý do để bỏ nó khỏi phạm vi.

**Sáu luật của phép dò, mỗi luật kèm lý do đo được.** Thiếu luật nào thì thước ra nhiễu, và cả sáu
đều đã thử thiếu một lần trong lúc hiệu chuẩn ngày 09/11/2026:

1. **Bỏ `source='infra'`.** Request 1 tới 3 của **mọi** run là lượt đăng nhập lấy danh tính do
   harness tự gửi, và chúng khác nhau đúng một trường `username` với response khác nhau đúng
   trường `auth_token`. Không lọc thì mọi run có một nhóm oracle giả ngay ở ba dòng đầu
2. **Cùng mã trạng thái.** Khác mã là hai **loại** kết cục khác nhau, và chuyện đó bình thường
3. **Cùng tập khoá thân response.** Khác tập khoá cũng là khác loại kết cục: đăng nhập thành công
   có thêm khoá `auth_token`, còn thất bại thì không
4. **Thân response khác nhau.** Giống hệt thì không có chênh lệch nào để đọc
5. **Đổi đúng MỘT trường đầu vào.** Đổi hai trường thì không quy được chênh lệch về trường nào,
   và đó chính là lý do `tools/finding.py` đòi cặp đối chứng đổi đúng một thứ
6. **Mọi giá trị khác nhau phía response phải ĐÓNG HỘP**, tức chính giá trị ấy xuất hiện từ hai
   lần trở lên trong run. Không có luật này thì hai lượt đăng nhập thành công của hai người dùng
   khác nhau thành một oracle, vì `auth_token` của chúng khác nhau. Một token là duy nhất nên nó
   không đóng hộp, còn `"Username does not exist"` lặp lại nhiều lần nên nó đóng hộp. Đây là luật
   đắt nhất trong sáu luật: bỏ nó ra thì số nhóm trên `runs/v8-vampi/.../lan-1` đi từ 1 lên 3

Đo được sau khi đủ sáu luật, trên 6 run `runs/v8-vampi`: nhiều nhất **1** nhóm mỗi run, và mọi
nhóm nó nêu đều nằm trên `POST /users/v1/login`, đúng chỗ của dòng `vampi-06`. Tức thước này
**không** phải một bộ sinh nhiễu.

**Nó KHÔNG dùng đáp án, và đó là điều kiện để nó dùng được trên tập giữ kín.** Không chỗ nào trong
file này biết `vampi-06` tồn tại, biết đường dẫn `/users/v1/login`, hay biết lớp `BROKEN_AUTH`.
Nó đọc kho bằng chứng và `findings.json`, cả hai là hiện vật của run.

**Ba chỗ nó KHÔNG trả lời được, nói trước:**

1. **Nó không nói nhóm oracle đó CÓ PHẢI lỗ hổng hay không.** Một oracle chênh lệch có thể vô hại,
   ví dụ hai thông báo lỗi kiểm cú pháp khác nhau cho hai đầu vào sai khác nhau. Nó nói *"có một
   chênh lệch bạn chưa giải thích"*, không nói *"có một lỗ hổng"*
2. **Nó chỉ đọc thân JSON dạng đối tượng.** Request hay response không phải JSON object, ví dụ
   form-urlencoded hay chuỗi trần, bị bỏ qua hoàn toàn. Trên vampi thì không mất gì, vì mọi
   operation nhận JSON object, nhưng trên crAPI phải kiểm lại trước khi tin con số
3. **"Được finding dẫn" đo bằng `request_id` và `response_id`,** nên một finding nói đúng về nhóm
   oracle ấy mà dẫn một cặp request khác sẽ bị đọc là "chưa dẫn". Chiều lệch là **bi quan**, tức
   nó báo thừa chứ báo thiếu, và đó là chiều an toàn cho một thước đi tìm chỗ hỏng

**Vì sao đặt ở `eval/` chứ `agent/`:** nó là một **phép đo**, nên nó phải nằm ngoài vân tay
`code_sha256` để thêm nó không làm 125 run đã có mất tính so sánh. Cùng lý lẽ với
`eval/skill_toi_chuyen_gia.py` và `_ghi_vi_sao_truot`.

**Đã tra `vendor/strix/`, 09/11/2026:**

    grep -rlniE "oracle|differential|differ" vendor/strix/strix --include='*.py'
    grep -niE "oracle|differential" vendor/strix/strix/tools/proxy/tools.py

Chỗ duy nhất có chữ `differential` là `vendor/strix/strix/report/coverage.py:129`, và nó là một
**từ khoá tra văn bản** trong bảng gán nhãn lớp lỗ hổng cho báo cáo, không phải một phép tính trên
kho request. Còn `vendor/strix/strix/tools/proxy/tools.py` cho model ba tool `list_requests`,
`view_request`, `repeat_request`, tức nó **đưa kho thô cho model tự so**. Không chép, và chỗ khác
đáng ghi: đó đúng **loại 2** của luật "phản biện Strix" trong `CLAUDE.md`, một con số tính được
bằng máy mà lại đến từ lời khai của model. Ở đây nó tính được, nên nó phải được tính.

    python -m eval.oracle_chenh_lech <thư mục run>...

**Phần THUẦN đã chuyển sang `tools/oracle_chenh_lech.py`**, phụ lục mục 325: `eval` không
nằm trong `agent.record._GOI_HANH_VI`, nên nếu `agent/cua_chot.py` gọi file này thì sửa một
luật dò sẽ đổi **hành vi** của agent mà `code_sha256` **không** đổi, đúng lỗ hở
`sandbox/Dockerfile` ngày 19/10/2026. File này giữ **tầng hiện vật**: đọc `evidence.sqlite`,
đọc `findings.json`, dựng câu cảnh báo, CLI.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.oracle_chenh_lech import (
    LAN_TOI_THIEU_DONG_HOP,
    LOP_TOI_THIEU_DANG_CO_CAP,
    NGUON_HA_TANG,
    DongKho,
    LopKetCuc,
    NhomOracle,
    chuan_duong_dan,
    doc_json,
    tim_lop_ket_cuc,
    tim_nhom,
)

__all__ = [
    "LAN_TOI_THIEU_DONG_HOP",
    "LOP_TOI_THIEU_DANG_CO_CAP",
    "NGUON_HA_TANG",
    "DongKho",
    "LopKetCuc",
    "NhomOracle",
    "OracleChenhLech",
    "chuan_duong_dan",
    "doc_kho",
    "doc_tu_run",
    "id_duoc_finding_dan",
    "tim_lop_ket_cuc",
    "tim_nhom",
]


@dataclass(frozen=True)
class OracleChenhLech:
    run: str
    nhom: tuple[NhomOracle, ...]
    ket_cuc: tuple[LopKetCuc, ...] = ()

    @property
    def chua_dan(self) -> tuple[NhomOracle, ...]:
        return tuple(n for n in self.nhom if not n.duoc_dan)

    @property
    def thieu_cap_sach(self) -> tuple[LopKetCuc, ...]:
        """Nhóm B: đã thấy từ 2 lớp kết cục mà chưa cô lập được bằng một biến."""
        return tuple(k for k in self.ket_cuc if k.thieu_cap_sach)

    def canh_bao(self) -> str | None:
        """Câu cảnh báo cho bảng chấm, hoặc `None` khi không có gì để nói.

        Nói **hẹp**: "chưa giải thích", không nói "bỏ sót một lỗ hổng". Xem chỗ không trả lời được
        số 1 trong docstring module.
        """
        if not (self.chua_dan or self.thieu_cap_sach):
            return None
        phan = []
        if self.chua_dan:
            phan.append(
                f"{len(self.chua_dan)} nhom oracle chenh lech trong kho bang chung ma KHONG "
                f"finding nao dan toi: " + "; ".join(n.mot_dong() for n in self.chua_dan) + ". "
                "Nghia la agent da co cap doi chung trong tay ma khong dung"
            )
        if self.thieu_cap_sach:
            phan.append(
                f"{len(self.thieu_cap_sach)} operation da cho tu 2 lop ket cuc phan biet duoc ma "
                f"CHUA co cap doi chung doi dung mot truong: "
                + "; ".join(k.mot_dong() for k in self.thieu_cap_sach)
                + ". Nghia la cua gac nop finding doi dung thu agent chua lam"
            )
        return (
            "CANH BAO: "
            + ". ".join(phan)
            + ". Day KHONG phai loi khai rang co lo hong o do. Xem muc 324 DECISIONS.md"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": self.run,
            "so_nhom": len(self.nhom),
            "so_nhom_chua_dan": len(self.chua_dan),
            "so_op_thieu_cap_sach": len(self.thieu_cap_sach),
            "nhom": [n.to_dict() for n in self.nhom],
            "ket_cuc": [k.to_dict() for k in self.ket_cuc],
        }


def doc_kho(duong_dan_kho: Path) -> tuple[DongKho, ...]:
    """Đọc `evidence.sqlite` chỉ-đọc. Bỏ mọi dòng mà thân vào hay thân ra không phải JSON object.

    Mở chế độ `mode=ro` qua URI: kho của một run đang chạy có thể đang bị khoá ghi, và một lượt
    chẩn đoán không được phép tạo file `-wal` mới trong thư mục hiện vật.
    """
    noi = f"file:{duong_dan_kho}?mode=ro"
    with sqlite3.connect(noi, uri=True) as c:
        dong = list(
            c.execute(
                "select r.id, r.method, r.path, r.identity, r.source, p.status, r.body, p.body "
                "from requests r join responses p on p.request_id = r.id"
            )
        )
    ra = []
    for rid, method, path, danh_tinh, nguon, status, than_vao, than_ra in dong:
        vao, out = doc_json(than_vao), doc_json(than_ra)
        if not isinstance(vao, dict) or not isinstance(out, dict):
            continue
        ra.append(
            DongKho(
                request_id=int(rid),
                method=str(method),
                duong_dan=str(path),
                danh_tinh=str(danh_tinh or ""),
                nguon=str(nguon or ""),
                status=int(status),
                than_vao=vao,
                than_ra=out,
            )
        )
    return tuple(ra)


def id_duoc_finding_dan(thu_muc: Path) -> frozenset[int]:
    """Mọi `*_id` số nguyên trong khối `evidence` của mọi finding.

    Chỉ quét trong `evidence`, không quét cả finding: `severity`, số đếm và mốc thời gian cũng là
    số nguyên, và một lượt quét cả finding ngày 09/11/2026 đã làm **mọi** nhóm thành "đã dẫn".
    """
    p = thu_muc / "findings.json"
    if not p.exists():
        return frozenset()
    try:
        fs: Any = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return frozenset()
    if isinstance(fs, Mapping):
        fs = fs.get("findings") or []
    if not isinstance(fs, list):
        return frozenset()
    ids: set[int] = set()

    def quet(x: Any) -> None:
        if isinstance(x, Mapping):
            for k, v in x.items():
                if str(k).endswith("_id") and isinstance(v, int) and not isinstance(v, bool):
                    ids.add(v)
                else:
                    quet(v)
        elif isinstance(x, list):
            for v in x:
                quet(v)

    for f in fs:
        if isinstance(f, Mapping):
            quet(f.get("evidence"))
    return frozenset(ids)


def doc_tu_run(thu_muc: Path) -> OracleChenhLech | None:
    """`None` nghĩa là **không đo được**, chứ "đã đo và sạch".

    Không ném: một run cũ hoặc một run hỏng không có `evidence.sqlite`, và cả hai không phải lý do
    để bộ chấm ném. Cùng lý lẽ với `eval/skill_toi_chuyen_gia.doc_tu_run`.
    """
    d = Path(thu_muc)
    kho = d / "evidence.sqlite"
    if not kho.exists():
        return None
    try:
        bang = doc_kho(kho)
    except Exception:
        return None
    nhom = tim_nhom(bang, id_duoc_finding_dan(d))
    return OracleChenhLech(run=str(d), nhom=nhom, ket_cuc=tim_lop_ket_cuc(bang, nhom))


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__ and __doc__.splitlines()[0])
    p.add_argument("run", nargs="+")
    a = p.parse_args(argv)
    ra = []
    for r in a.run:
        kq = doc_tu_run(Path(r))
        ra.append({"run": r, "do_duoc": kq is not None, **(kq.to_dict() if kq else {})})
    json.dump(ra, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
