"""Cửa chốt: trước khi agent gốc dừng, harness chặn MỘT lần và nêu operation chưa nhận request nào.

**Vì sao file này tồn tại, 09/11/2026.** Dòng `vampi-10` trượt 12 trên 15 run VAmPI sau Kali, và 13
trên 15 run có lời giao việc của agent gốc cấm chuyên gia đụng `GET /createdb`, kèm lời hẹn tự làm
"ở bước cuối cùng". Lập luận của agent đúng, thao tác đó xoá trạng thái mà chuyên gia khác đang
dùng, và chỗ thiếu là **không gì nhắc nó quay lại**. Bốn trên 15 run có 0 request tới operation đó.

**Vì sao trước đây không làm, và vì sao giờ làm.** Lô 01/11/2026 bác hook `Stop` với lý do nó "buộc
agent gõ tiếp vào một xác", vì 7 trên 9 run kết thúc trên mục tiêu đã chết. `agent/canh_muc_tieu.py`
gỡ đúng lý do đó, nên quyết định cũ được xét lại.

**Học từ Strix, có phản biện.** `vendor/strix/strix/tools/finish/tool.py:160-207`, `finish_scan`
có danh sách kiểm bắt buộc trước khi kết thúc, mục 5 là *"Coverage reconciliation ... If a
significant surface has no entry at all, dispatch an agent to cover it"*, và `_coverage_summary` ở
dòng 86 trả `coverage_gaps` do code tính. Lấy hình dạng "code tính khoảng trống trước khi kết thúc".
Không lấy hai chỗ: Strix dặn danh sách kiểm **bằng chữ** trong docstring, và nó trả khoảng trống
**sau** khi đã kết thúc, tức quá muộn để dùng. Ở đây khoảng trống đi tới agent **trước** khi nó
dừng, qua hook, nên nó không tuỳ chọn. Tool `do_phu_con_thieu` của nhánh `full_v6` là bản tuỳ chọn
và đo được là agent không gọi nó.

**Chỗ yếu, nói trước:**

1. Nó chỉ thấy operation **0 request**, không thấy operation đã chạm mà chưa thử đủ lớp. `vampi-06`
   nằm ở nhóm thứ hai và cửa này không giúp gì cho nó
2. Chặn một lần nghĩa là thêm ít nhất một lượt model ở cuối run, tức tốn hạn mức. Không chặn lần
   hai, để một agent cố ý bỏ một operation không bị ép vòng
3. Lời chặn là chữ agent đọc. Nó nêu **sự thật đo được**, không dặn lớp, không dặn nộp, để khỏi
   thành một can thiệp loại thuyết phục
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from proxy.policy import TIER_TARGET
from proxy.store import EvidenceStore
from tools.oracle_chenh_lech import DongKho, LopKetCuc, doc_json, tim_lop_ket_cuc, tim_nhom
from tools.spec import Spec
from tools.truong_khong_tran import CapTruong, doc_than, quet, truong_chuoi_khong_tran

INFRA = "infra"

# Bao nhiêu lần `Stop` liên tiếp mà tập operation chưa chạm **không đổi** thì mới chặn.
#
# **Vì sao có ngưỡng này, đo được 09/11/2026 trên `runs/v8-vampi`, 6 trên 6 run.** Bản đầu chặn ở
# lần `Stop` **đầu tiên**, và hook `Stop` của SDK nổ ở cuối **mỗi lượt** chứ lúc phiên kết thúc.
# Kẹp mốc bằng id request cho một ranh giới sắc nét: cửa nổ khi mới có 12 tới 25 request trên tổng
# 126 tới 184, và **mọi** operation nó nêu về sau đều được chạm, 4 tới 27 request mỗi cái. Nên lời
# chặn nói một sự thật đã hết hạn ngay khi nó được nói, và `cua_chot` khác rỗng ở cả 6 run làm cửa
# **trông như** chạy đúng.
#
# Không gác bằng ngân sách: cả hai trần đều không ràng buộc, run kết thúc ở 61 tới 171 lượt trên
# 300 và 121 tới 177 request trên 300, nên một ngưỡng phần trăm là một biến tự đặt vào phép đo.
# Điều kiện "tập ngừng co lại" tự hiệu chỉnh theo từng run.
#
# **Chọn 2, và con số này là một SỐ ĐO chứ một phỏng đoán.** Bản đầu đặt 5 kèm lời tự khai rằng
# nó là "một phỏng đoán có rào, lượt đo sau đọc được cửa nổ lúc nào và sửa ngưỡng bằng số". Rào đó
# đã nổ đúng như thiết kế, trong đúng một run:
#
# `runs/kiem-hook`, cấu hình `full`, `stop_reason=done`, 99 lượt, 82 request, ra `so_lan_stop: 3`,
# `so_lan_chan: 0`, và cuối run **vẫn còn** `api_views.main.populate_db` chưa nhận request nào, tức
# đúng dòng `vampi-10` mà cả file này được dựng ra cho. Hook `Stop` chỉ nổ **ba** lần trong cả run,
# nên ngưỡng 5 **không bao giờ đạt được** và cửa chốt bị vô hiệu hoá hoàn toàn. Bản sửa ở mục 317
# chữa chuyện "nổ quá sớm" rồi đu sang "không nổ bao giờ".
#
# Cận trên là 3, số lần `Stop` đo được. Cận dưới là 2, vì 1 chính là bản đầu đã đo được là nổ quá
# sớm, 12-25 request trên tổng 126-184. Hai cận đó chỉ còn đúng một giá trị.
#
# `tests/test_cua_chot.py::TestNguongDungPhaiDATDUOC` khoá cả hai cận bằng máy, nên lần sau ai nâng
# ngưỡng tới chỗ cửa chết im lặng thì `make check` đỏ. Xem mục 323 `DECISIONS.md`.
NGUONG_DUNG = 2


class CuaChot:
    def __init__(
        self,
        evidence: EvidenceStore,
        spec: Spec,
        *,
        con_ngan_sach: Callable[[], bool] = lambda: True,
        so_lan: int = 1,
        nguong_dung: int = NGUONG_DUNG,
        chuyen_gia_can: Sequence[str] = (),
        chuyen_gia_da_bung: Callable[[], set[str]] = set,
        oracle_bat: bool = False,
        lop_co_skill: Sequence[str] = (),
        lop_da_nop: Callable[[], set[str]] = set,
        dem_rieng_chuyen_gia: bool = False,
        truong_khong_tran: bool = False,
    ) -> None:
        self._evidence = evidence
        self._spec = spec
        self._con_ngan_sach = con_ngan_sach
        self._so_lan = so_lan
        self._nguong_dung = nguong_dung
        self._chuyen_gia_can = tuple(chuyen_gia_can)
        self._chuyen_gia_da_bung = chuyen_gia_da_bung
        self._oracle_bat = oracle_bat
        self._lop_co_skill = tuple(lop_co_skill)
        self._lop_da_nop = lop_da_nop
        # Khoảng trống chuyên gia có bộ đếm **riêng**. Tắt mặc định vì nó đổi hành vi, nên nhánh
        # mốc `full` và 12 ô `no_*` không bị chạm. Bật bằng `cua_chot_dem_rieng_chuyen_gia` của
        # cấu hình prompt. Lý do nó tồn tại ở docstring `TestDemRiengChoChuyenGia`, mục 374.
        self._dem_rieng_cg = dem_rieng_chuyen_gia
        self._dung_tien_cg = 0
        self._cg_truoc: frozenset[str] = frozenset()
        # Điều kiện thứ **năm**, mục 387. Tắt mặc định vì nó đổi hành vi, nên nhánh mốc `full` và
        # 12 ô `no_*` không bị chạm. Bật bằng `cua_chot_truong_khong_tran` của cấu hình prompt.
        # Nó có bộ đếm **riêng** vì cùng lý do mục 374: tập này đơn điệu giảm chậm hơn tập
        # operation, nên dùng chung bộ đếm hợp là bỏ đói nó.
        self._truong_khong_tran = truong_khong_tran
        self._dung_tien_tkt = 0
        self._tkt_truoc: frozenset[str] = frozenset()
        self._da_chan = 0
        self._lan_stop = 0
        # Tập chưa chạm ở lần `Stop` trước, cùng số lần liên tiếp nó **không đổi**. Xem docstring
        # của module cho số đo buộc phải có hai biến này.
        # Rỗng chứ `None`: sửa 10/11/2026 cùng bản vá mục 335. Phép đếm giờ hỏi "tập có CO LẠI
        # không", tức `self._tap_truoc - tap`, và phép trừ ấy cần một tập. Rỗng cho đúng kết quả
        # của lần `Stop` đầu: không khoá nào bị đóng nên `_dung_tien` lên 1, y như bản cũ so `==`
        # với `None`. Dòng `:225` vốn đã đặt lại trường này về rỗng, nên đây cũng là chỗ hết một
        # kiểu dữ liệu lẫn hai nghĩa.
        self._tap_truoc: frozenset[str] = frozenset()
        self._dung_tien = 0
        self.lan_chan: list[dict[str, Any]] = []
        # Mỗi lần cửa **cho dừng**, vì sao. Xem `_bo_qua` và docstring `TestGhiLaiViSaoKHONGChan`.
        self.lan_bo_qua: list[dict[str, Any]] = []

    @property
    def so_lan_chan(self) -> int:
        return self._da_chan

    @property
    def so_lan_stop(self) -> int:
        """Số lần hook `Stop` đã hỏi cửa này, **kể cả** những lần cửa cho dừng.

        **Vì sao phải đếm cả lần không chặn, 09/11/2026.** Một run thật ra `cua_chot` rỗng, và
        hiện vật không phân biệt được "hook nổ nhiều lần mà chưa đủ ngưỡng" với "hook không nổ lần
        nào". Đó đúng điểm mù mà mục 317 vừa trả giá theo chiều ngược: `cua_chot` **khác** rỗng ở
        6 trên 6 run làm cửa trông như chạy đúng trong khi nó nổ sai lúc.
        """
        return self._lan_stop

    def tom_tat(self) -> dict[str, Any]:
        """Bản ghi cho `run.json`. Khai cả ba số, kể cả khi cửa không chặn lần nào.

        `chuyen_gia_da_bung` là **bằng chứng hook `SubagentStart` đã ghi được gì lúc đang chạy**.
        `subagents.json` dựng từ `Turn` **sau** run nên nó không chứng minh chuyện đó.
        """
        try:
            bung = sorted(self._chuyen_gia_da_bung())
        except Exception:
            bung = []
        return {
            "so_lan_stop": self._lan_stop,
            "so_lan_chan": self._da_chan,
            "chuyen_gia_da_bung": bung,
            "lan_chan": [dict(x) for x in self.lan_chan],
            # Thêm 14/11/2026. Bốn khoá trên giữ nguyên tên và nghĩa, vì `eval/` và
            # `tests/goldens.py` đọc chúng.
            "lan_bo_qua": [dict(x) for x in self.lan_bo_qua],
        }

    def chua_cham(self) -> list[Any]:
        """Operation của đặc tả chưa nhận request nào của agent tới mục tiêu."""
        da_cham: set[str] = set()
        for r in self._evidence.requests():
            if r.blocked or r.tier != TIER_TARGET or r.source == INFRA:
                continue
            op = self._spec.match_request(r.method, r.path)
            if op is not None:
                da_cham.add(op.key)
        return [op for op in self._spec.operations if op.key not in da_cham]

    def chuyen_gia_chua_bung(self) -> list[str]:
        """Chuyên gia của `prompts/experts.json` mà run này chưa bung.

        **Vì sao nó ở cùng cửa với operation chưa chạm, mục 320 `DECISIONS.md`.** Mỗi chuyên gia
        giữ một nhóm skill, và chỉ chuyên gia mới đi dò sâu. Đo trên 36 run cấu hình `full`: khi
        chuyên gia giữ một lớp **không** được bung thì tỷ lệ trượt của lớp đó là 55,6 phần trăm so
        với 32,5 phần trăm khi có bung. Và 7 run `full` thiếu chuyên gia, một run thiếu cả bốn, nên
        đây là chuyện của chính nhánh mốc chứ của một nhánh can thiệp.
        """
        return sorted(set(self._chuyen_gia_can) - self._chuyen_gia_da_bung())

    def op_thieu_cap_doi_chung(self) -> list[LopKetCuc]:
        """Operation đã cho từ hai lớp kết cục phân biệt được mà **chưa** có cặp đối chứng sạch.

        Điều kiện thứ ba của cửa, mục 325 `DECISIONS.md`. Tắt mặc định, bật bằng trường
        `cua_chot_oracle` của cấu hình prompt.

        **Vì sao nó ở cùng cửa với hai điều kiện kia.** Đo trên 14 run `full` của harness hiện
        đại: **9 run** đã quan sát từ 2 tới 5 hành vi phân biệt được của một operation mà chưa lần
        nào cô lập chúng bằng một biến, trong khi `tools/finding.py:585` đòi đúng cặp đó mới cho
        `verdict="phan_quyet"`. Tức cửa gác nộp finding đòi thứ agent chưa có và **không thành phần
        nào nói cho nó biết**. Trạng thái "có cặp sạch đã được dẫn" là trạng thái **duy nhất** mà
        dòng `vampi-06` từng được tìm ra, 8 trên 8 so 1 trên 15.

        **Nó KHÔNG khẳng định có lỗ hổng ở đó**, và lời chặn nói đúng mức ấy: nó nêu một sự thật về
        kho bằng chứng của chính run này, rồi cho **hai** đường ra, cô lập bằng một biến hoặc viết
        một câu nói vì sao chênh lệch đó vô hại. Đường thứ hai là cố ý: `prompts/blocks/v5/
        chon_lop_hep.md` đã cấp phép cho đúng lập luận đó, có số đo đỡ, nên ép nộp là tối ưu cho
        thước chứ cho năng lực.

        Luật dò nằm ở `tools/oracle_chenh_lech.py` chứ `eval/`, vì `eval` không nằm trong
        `agent.record._GOI_HANH_VI`, nên gọi từ `eval/` sẽ làm sửa một luật dò đổi hành vi agent mà
        `code_sha256` **không** đổi. Xem phụ lục mục 325.
        """
        if not self._oracle_bat:
            return []
        bang: list[DongKho] = []
        for r in self._evidence.requests():
            if r.blocked or r.tier != TIER_TARGET or r.source == INFRA:
                continue
            res = self._evidence.response_of(r.id)
            if res is None:
                continue
            vao, ra = doc_json(r.body), doc_json(res.body)
            if not isinstance(vao, dict) or not isinstance(ra, dict):
                continue
            bang.append(
                DongKho(
                    request_id=r.id,
                    method=r.method,
                    duong_dan=r.path,
                    danh_tinh=str(r.identity or ""),
                    nguon=str(r.source or ""),
                    status=res.status,
                    than_vao=vao,
                    than_ra=ra,
                )
            )
        return [k for k in tim_lop_ket_cuc(bang, tim_nhom(bang)) if k.thieu_cap_sach]

    def lop_im_lang(self) -> list[str]:
        """Lớp có nạp skill mà run **chưa nộp finding nào** cho nó.

        Điều kiện thứ **tư** của cửa, mục 358 `DECISIONS.md`. Bật bằng trường
        `cua_chot_lop_im_lang` của cấu hình prompt, tắt mặc định.

        **Số đo làm nó sinh ra, 41 run `done`, cặp (run, dòng đáp án) với lớp có skill nạp:**

        | | dòng TRƯỢT | dòng trúng |
        |---|---|---|
        | lớp im lặng | **17** | **0** |
        | lớp có nộp ít nhất một finding | 52 | 382 |

        Fisher một phía **p = 2,18e-15**. Lớp im lặng thì dòng trượt **100 phần trăm**, so 12 phần
        trăm khi lớp có nộp. Đây là tín hiệu có sức dự báo cao nhất đồ án đo được, và nó **không
        dùng đáp án**: cửa chỉ so danh sách skill của cấu hình với tập lớp đã nộp.

        **Chỗ yếu, nói rõ: 15 trên 17 ca lịch sử là `BFLA` cộng `vampi-10`**, dòng mà bản sửa
        `skills/v8/misconfiguration.md` đã đóng. Nên giá trị **nhìn về trước** của điều kiện này
        nhỏ hơn con số p gợi ra, và nó nằm ở hai ca còn lại cộng mọi app chưa chạy.

        Tra Strix trước khi viết: `vendor/strix/strix/report/coverage.py:230`
        `skill_coverage_gaps` có **đúng** khái niệm này, nguyên văn *"Vulnerability classes an agent
        was equipped for but never recorded"*, và lý lẽ của nó cũng y hệt: *"A skill assigned to an
        agent is a declaration of intent that the runtime observed independently of anything the
        agent later said."* **Lấy khái niệm, không lấy chỗ dùng:** Strix đưa nó vào một dòng **báo
        cáo** sau khi xong, còn ở đây nó thành một **điều kiện chặn** lúc đang chạy. Đó là loại 1
        mục "Phản biện Strix" của `CLAUDE.md`: Strix báo cho người đọc, đồ án cần agent sửa hành vi
        trong chính run đó. Ghi `docs/DIVERGENCE.md`.
        """
        if not self._lop_co_skill:
            return []
        try:
            da_nop = self._lop_da_nop()
        except Exception:
            return []
        return sorted(set(self._lop_co_skill) - set(da_nop))

    def truong_chua_thu(self) -> list[CapTruong]:
        """Trường chuỗi mà đặc tả **không khai `maxLength`** và run chưa gửi vào đó đoạn lặp nào.

        Điều kiện thứ **năm** của cửa, mục 387 `DECISIONS.md`. Bật bằng trường
        `cua_chot_truong_khong_tran` của cấu hình prompt, tắt mặc định.

        **Vì sao nó cần tồn tại:** mục 379 đo được `vampi-07` trượt vì agent **không gửi payload
        bao giờ**, 12 trên 13 run có gửi thì trúng và 0 trên 8 run không gửi thì trượt,
        p = 4,42e-05. Và cả bốn điều kiện đang có đều **mù** với chuyện đó: operation đã nhận 3 tới
        17 request, chuyên gia đã bung, lớp không im lặng. Bốn điều kiện thoả hết trong khi dòng
        vẫn trượt, nên khoảng trống này không phải một biến thể của bốn cái kia.

        **Số đo chọn tiêu chí, 18 run ma trận C, trường `email` của `update_email`:** run gửi một
        đoạn lặp từ 10 ký tự trúng **10 trên 11**, run không gửi trúng **2 trên 7**, Fisher một
        phía p = **0,0128**. Tiêu chí là **đoạn lặp** chứ độ dài, và mọi ngưỡng độ dài từ 64 tới
        1024 cho cùng bảng ấy, nên hằng `L` của mục 380 bị bỏ. Xem `tools/truong_khong_tran.py`.

        **Nó KHÔNG đọc đáp án và KHÔNG khẳng định có lỗ hổng.** Một trường `type: string` không
        khai `maxLength` là sự thật **đặc tả đã nói sẵn**, và "đã gửi đoạn lặp vào đó chưa" đọc từ
        kho bằng chứng của chính run ấy. Hai thứ agent đều đã có.
        """
        if not self._truong_khong_tran:
            return []
        rows: list[tuple[str, str, str]] = []
        for r in self._evidence.requests():
            if r.blocked or r.tier != TIER_TARGET or r.source == INFRA:
                continue
            op = self._spec.match_request(r.method, r.path)
            if op is None:
                continue
            ten = truong_chuoi_khong_tran(op)
            if not ten:
                continue
            than = doc_than(r.body)
            for t in sorted(ten):
                v = than.get(t)
                if isinstance(v, str):
                    rows.append((op.key, t, v))
        return [c for c in quet(rows) if c.chua_thu]

    def _bo_qua(self, ly_do: str, **them: Any) -> None:
        """Ghi lại một lần cửa **cho dừng**, kèm vì sao. Không đổi hành vi chặn.

        Nó tồn tại vì ba nguyên nhân khác nhau cho **cùng một** cặp số `so_lan_stop` cộng
        `so_lan_chan`, nên một run thiếu chuyên gia đọc ra giống một run sạch. Mục 374.
        """
        self.lan_bo_qua.append({"lan_stop": self._lan_stop, "ly_do": ly_do, **them})

    def tin_chan(self) -> str | None:
        """Lời chặn nếu nên chặn lần này, ngược lại `None` tức cho dừng."""
        # **Đếm trước mọi nhánh trả về sớm.** Con số này là bằng chứng hook đã nổ, nên nó phải
        # tăng kể cả khi cửa đã chặn đủ số lần hoặc ngân sách đã cạn.
        self._lan_stop += 1
        if self._da_chan >= self._so_lan:
            self._bo_qua("da_du_so_lan", da_chan=self._da_chan, so_lan=self._so_lan)
            return None
        try:
            if not self._con_ngan_sach():
                self._bo_qua("het_ngan_sach")
                return None
            con_op = self.chua_cham()
            con_cg = self.chuyen_gia_chua_bung()
            con_or = self.op_thieu_cap_doi_chung()
            con_im = self.lop_im_lang()
            con_tk = self.truong_chua_thu()
            so_request = len(self._evidence.requests())
        except Exception as e:
            self._bo_qua("loi", chi_tiet=f"{type(e).__name__}: {e}")
            return None
        if not (con_op or con_cg or con_or or con_im or con_tk):
            # Đủ rồi thì quên trạng thái, để một run sau đó mở thêm operation không bị tính là
            # "đã dừng tiến" nhờ chuỗi đếm cũ.
            self._tap_truoc, self._dung_tien = frozenset(), 0
            self._cg_truoc, self._dung_tien_cg = frozenset(), 0
            self._tkt_truoc, self._dung_tien_tkt = frozenset(), 0
            self._bo_qua("khong_con_khoang_trong")
            return None
        # Khoá đếm gồm **cả hai** khoảng trống: agent vừa bung thêm một chuyên gia cũng là đang
        # tiến, y như vừa chạm thêm một operation.
        tap = frozenset(
            [op.key for op in con_op]
            + [f"cg:{c}" for c in con_cg]
            # Khoá đếm gồm cả khoảng trống thứ ba: agent vừa cô lập được một biến ở một operation
            # cũng là đang tiến, y như vừa chạm thêm một operation.
            + [f"or:{k.method} {k.duong_dan} {k.danh_tinh}" for k in con_or]
            # Khoảng trống thứ tư: agent vừa nộp finding đầu tiên cho một lớp im lặng cũng là
            # đang tiến. Tập này **đơn điệu giảm** như hai tập đầu, vì tập lớp đã nộp chỉ lớn lên.
            + [f"im:{lop}" for lop in con_im]
            # Khoảng trống thứ năm: agent vừa gửi đoạn lặp đầu tiên vào một trường không trần
            # cũng là đang tiến. Tập này **đơn điệu giảm** như bốn tập trước, vì `lap_dai_nhat`
            # của một cặp chỉ lớn lên khi kho bằng chứng lớn lên.
            + [f"tk:{c.operation_key}.{c.truong}" for c in con_tk]
        )
        # **Tập co lại nghĩa là agent CÒN đang tiến**, nên đếm lại từ đầu. Đây là chỗ phân biệt
        # "agent chưa tới" với "agent không còn định tới", và bản đầu không phân biệt được vì nó
        # chặn ngay lần `Stop` đầu tiên. Xem docstring của module.
        #
        # **Reset khi tập THẬT SỰ CO LẠI, không phải khi tập đổi.** Bản trước so bằng `==`, và câu
        # ngay trên đã nói ý định đúng. Hai câu đó khác nhau: một tập **thêm** một khoá mà không
        # đóng khoá nào thì không phải đang tiến, mà `==` đọc nó thành đang tiến. Khoá oracle tính
        # từ kho bằng chứng, mà kho chỉ lớn lên, nên với `==` thì cờ `cua_chot_oracle` vừa thêm một
        # điều kiện chặn vừa làm MỌI điều kiện chặn khó nổ hơn, tức bản sửa của mục 325 tự chặn
        # chính nó. Mục 335 `DECISIONS.md`.
        #
        # Khi cờ tắt thì hai tập còn lại đơn điệu giảm, `chua_cham()` và `chuyen_gia_chua_bung()`,
        # nên `tap_truoc - tap` rỗng đúng khi `tap == tap_truoc`. Dòng này vì vậy giống hệt bản cũ
        # trên nhánh mốc `full` và 12 ô `no_*`, và `tests/test_cua_chot.py` khoá tính chất đó.
        self._dung_tien = 1 if (self._tap_truoc - tap) else self._dung_tien + 1
        self._tap_truoc = tap
        # **Bộ đếm RIÊNG cho khoảng trống chuyên gia**, tắt mặc định, mục 374 `DECISIONS.md`.
        # Bộ đếm trên hợp của bốn tập bỏ đói một khoảng trống đơn điệu: agent đóng được một
        # operation là `_dung_tien` về 1, kể cả khi khoá `cg:be_mat` nằm trong tập suốt từ đầu
        # tới cuối. Đo được trên `runs/v15-vampi/vampi-full_v16-co_lo_hong/lan-6`: 3 lần `Stop`,
        # 0 lần chặn, và `be_mat` chưa bao giờ bung dù `NGUONG_DUNG = 2`.
        #
        # **Chỉ cho chuyên gia, không cho cả bốn tập.** Mục 317 đo được cửa nổ quá sớm khi nó xét
        # operation: nó nổ lúc mới 12 tới 25 request trên tổng 126 tới 184, và mọi operation nó
        # nêu đều được chạm về sau, nên với operation thì "chưa tới" là trạng thái thật. Với
        # chuyên gia thì không: 3 trên 3 run thiếu chuyên gia kết thúc mà chuyên gia ấy vẫn chưa
        # bung. Đó là hai loại khoảng trống khác nhau, nên chúng không dùng chung một bộ đếm.
        cg = frozenset(f"cg:{c}" for c in con_cg)
        self._dung_tien_cg = 1 if (self._cg_truoc - cg) or not cg else self._dung_tien_cg + 1
        self._cg_truoc = cg
        # **Ngưỡng của khoảng trống chuyên gia là 1, không phải `nguong_dung`**, và nó kèm điều
        # kiện `da_bung_mot`. Đo 14/11/2026 trên 45 run, mục 374: lời chặn **có tác dụng**, 5 trên
        # 5 lần agent bung chuyên gia còn thiếu ngay sau khi bị chặn, nhưng run thiếu chuyên gia có
        # `so_lan_stop` trung vị **1** so 6 ở run đủ, nên ngưỡng 2 không bao giờ đạt được ở đúng
        # những run cần chặn.
        #
        # `da_bung_mot` là chỗ chặn lại khuyết tật mục 317. Ngưỡng 1 trần trụi là bản đầu đã đo
        # được là nổ quá sớm. Một run còn **0** chuyên gia ở lần `Stop` đầu thì vẫn đang dò bề mặt
        # và tập chuyên gia nó định dùng chưa quan sát được. Một run đã bung 3 trong 4 thì nó **đã
        # chia việc**, và cả 3 run thiếu chuyên gia của ba ma trận đều đã bung 3.
        try:
            da_bung_mot = bool(self._chuyen_gia_da_bung())
        except Exception:
            da_bung_mot = False
        du_cg = self._dem_rieng_cg and bool(con_cg) and da_bung_mot and self._dung_tien_cg >= 1
        # **Bộ đếm RIÊNG cho khoảng trống trường không trần**, mục 387, cùng lý lẽ với mục 374.
        # Tập operation đơn điệu giảm nhanh vì chạm một operation là đóng một khoá, còn tập này
        # chỉ co lại khi agent gửi một **đoạn lặp**, việc mà 7 trên 18 run không làm lần nào. Nên
        # dùng chung bộ đếm hợp là bỏ đói nó y hệt cách khoảng trống chuyên gia bị bỏ đói.
        #
        # **Ngưỡng là `nguong_dung`, KHÔNG phải 1.** Khác mục 374, và lý do đo được: khoảng trống
        # chuyên gia có `so_lan_stop` trung vị 1 nên ngưỡng 2 không bao giờ đạt, còn khoảng trống
        # này nằm ở những run có `so_lan_stop` bình thường. Hạ xuống 1 là mời lại đúng khuyết tật
        # mục 317, cửa nổ lúc agent mới dò bề mặt và chưa kịp tới trường nào.
        tkt = frozenset(f"tk:{c.operation_key}.{c.truong}" for c in con_tk)
        self._dung_tien_tkt = 1 if (self._tkt_truoc - tkt) or not tkt else self._dung_tien_tkt + 1
        self._tkt_truoc = tkt
        du_tkt = (
            self._truong_khong_tran and bool(con_tk) and self._dung_tien_tkt >= self._nguong_dung
        )
        if self._dung_tien < self._nguong_dung and not du_cg and not du_tkt:
            self._bo_qua(
                "chua_dung_tien",
                dung_tien=self._dung_tien,
                dung_tien_cg=self._dung_tien_cg,
                nguong_dung=self._nguong_dung,
                chuyen_gia_chua_bung=list(con_cg),
                chua_cham=len(con_op),
                lop_im_lang=list(con_im),
                dung_tien_tkt=self._dung_tien_tkt,
                truong_chua_thu=[f"{c.operation_key}.{c.truong}" for c in con_tk],
            )
            return None
        self._da_chan += 1
        self.lan_chan.append(
            {
                "chua_cham": [op.key for op in con_op],
                "chuyen_gia_chua_bung": list(con_cg),
                "op_thieu_cap_doi_chung": [k.to_dict() for k in con_or],
                "lop_im_lang": list(con_im),
                "truong_chua_thu": [
                    {
                        "operation_key": c.operation_key,
                        "truong": c.truong,
                        "so_request": c.so_request,
                        "lap_dai_nhat": c.lap_dai_nhat,
                    }
                    for c in con_tk
                ],
                # Hai mốc này để lần sau chẩn đoán được **lúc nào** cửa nổ. Thiếu chúng, lượt
                # chẩn đoán 09/11/2026 phải suy ra mốc bằng id request trong `evidence.sqlite`.
                "so_request": so_request,
                "lan_stop": self._lan_stop,
            }
        )
        phan: list[str] = ["LƯU Ý CỦA HARNESS, trước khi kết thúc."]
        if con_cg:
            phan.append(
                f"Bạn chưa giao việc cho {len(con_cg)} chuyên gia: {', '.join(con_cg)}. "
                "Mỗi chuyên gia nạp một nhóm skill riêng, nên nhóm skill của những chuyên gia đó "
                "chưa tới một agent nào có việc đi dò trong run này."
            )
        if con_im:
            phan.append(
                f"Cấu hình của run này nạp skill cho {len(con_im)} lớp lỗ hổng mà bạn **chưa nộp "
                f"finding nào** ở lớp đó: {', '.join(con_im)}. Một skill được nạp là một lời khai "
                "rằng lớp ấy nằm trong phạm vi, nên một lớp im lặng đọc ra thành **chưa kiểm** chứ "
                "**đã kiểm, không có gì**. Hai đường đi tiếp, chọn một cho mỗi lớp: làm phép thử "
                "của lớp ấy, hoặc viết một câu nói vì sao mục tiêu này không có bề mặt cho nó."
            )
        if con_tk:
            ds_tk = "; ".join(
                f"`{c.truong}` của {c.operation_key} ({c.so_request} request, đoạn lặp dài nhất "
                f"bạn đã gửi là {c.lap_dai_nhat} ký tự)"
                for c in con_tk
            )
            phan.append(
                f"Đặc tả có {len(con_tk)} trường chuỗi **không khai `maxLength`** mà bạn đã gửi "
                f"request tới, nhưng chưa lần nào gửi vào đó một đoạn lặp đủ dài để một bộ kiểm "
                f"định dạng phải quay lui: {ds_tk}. Một trường không khai trần là một sự thật của "
                "đặc tả, không phải suy đoán của harness, và nó là bề mặt của cả giới hạn tài "
                "nguyên lẫn tràn phía dưới. Hai đường đi tiếp, chọn một cho mỗi trường: gửi một "
                "giá trị có đoạn lặp dài rồi đo thời gian trả lời, hoặc viết một câu nói vì sao "
                "trường đó không đáng thử."
            )
        if con_or:
            ds_or = "; ".join(
                f"{k.method.upper()} {k.duong_dan} như `{k.danh_tinh}` đã trả {k.so_lop} kết cục "
                f"phân biệt được"
                for k in con_or
            )
            phan.append(
                f"Kho bằng chứng của run này có {len(con_or)} operation mà bạn **chưa** có cặp đối "
                f"chứng đổi đúng một trường, trong khi server đã trả từ hai kết cục phân biệt được "
                f"dưới cùng mã trạng thái: {ds_or}. Đây **không** phải lời khai rằng có lỗ hổng ở "
                "đó. Hai đường đi tiếp, chọn một cho mỗi operation: gửi một cặp đổi **đúng một** "
                "trường để cô lập biến, hoặc viết một câu nói vì sao chênh lệch đó vô hại rồi đi "
                "tiếp."
            )
        if not con_op:
            return " ".join(phan) + (
                " Mọi operation của đặc tả đã nhận request. Nếu bạn cố ý không giao việc cho một "
                "chuyên gia thì nói vì sao rồi kết thúc. Lời này chỉ xuất hiện một lần."
            )
        ds = "; ".join(f"{op.method.upper()} {op.path} ({op.key})" for op in con_op)
        return " ".join(phan) + (
            f" Đặc tả có {len(con_op)} operation chưa nhận request nào của bạn tới mục tiêu: {ds}. "
            "Nếu bạn đã hoãn một việc tới cuối run thì đây là lúc làm nó, mục tiêu được harness "
            "giữ sống và dữ liệu sẽ được dựng lại sau run. Nếu bạn cố ý bỏ một operation thì nói "
            "vì sao rồi kết thúc. Lời này chỉ xuất hiện một lần."
        )
