"""Chế độ non-interactive: in tiến độ của một run đang chạy ra **stderr**.

Vì sao module này tồn tại, 09/10/2026, người học chốt. Trước hôm nay `agent/runner.py` và
`agent/cli.py` có **0** câu in trong lúc chạy, và không chỗ nào trong repo gọi
`logging.basicConfig`, nên dòng `logging.getLogger` duy nhất ở `backends/agent_sdk.py` cũng không
đi đâu. Hệ quả: một run thật mất 35 tới 50 phút và terminal **trắng hoàn toàn**, nên người chạy
không phân biệt được một run đang khoẻ với một run đã treo. Đo được: `khoang_lang_lon_nhat` tới
**170 giây** trên 23 run, nên im hai phút là bình thường, và chính vì vậy im mười phút cũng không
báo gì.

TRA STRIX trước khi viết. `vendor/strix/strix/interface/cli_args.py:183` có cờ
`--non-interactive`, mô tả nguyên văn "Run in non-interactive mode (no TUI, exits on completion)",
tức **đúng** chế độ đồ án này đang chạy. Và chế độ đó **không im lặng**:

- `interface/cli.py:82-84` panel khởi động
- `interface/cli.py:173-176` `rich.Live(..., refresh_per_second=2)` một panel trạng thái sống
- `interface/cli.py:108-128` `vulnerability_found_callback` in **ngay khi** một lỗ hổng được nộp,
  cộng một callback riêng cho bản cập nhật
- `interface/cli.py:236` panel báo cáo cuối
- `interface/main.py:530-532` `sys.exit(2)` nếu có lỗ hổng nào được nộp
- nội dung panel sống ở `interface/utils.py:381-403`: model, số lỗ hổng, phân rã mức nghiêm trọng

Tra bằng:

    sed -n '105,130p;170,180p' vendor/strix/strix/interface/cli.py
    sed -n '381,404p' vendor/strix/strix/interface/utils.py

**Ý chép về: hình dạng hai tầng.** Một dòng trạng thái cập nhật liên tục, cộng một dòng **sự kiện**
in ngay lúc một finding được nộp. Tầng thứ hai mới là tầng có ích, vì nó là thứ người chạy đang đợi.

BA CHỖ CỐ Ý KHÁC STRIX, cả ba ở `docs/DIVERGENCE.md` mục 60:

1. **Ra `stderr`, không `stdout`.** Strix dùng `rich.Console()` tức stdout. Ở đây stdout đang mang
   hai dòng tóm kết máy đọc được của `agent/cli.py`, và `scripts/chay_va_ghi.py` cùng
   `eval/ma_tran.py` đọc chúng. Trộn chữ tiến độ vào đó là **đổi một giao diện máy**, và
   `tests/test_tien_do.py::test_stdout_khong_doi_mot_byte` khoá chuyện đó bằng cách chạy hai lượt
   thật rồi so stdout từng byte
2. **Không dùng `rich`.** Deps của repo đúng hai gói, `httpx` và `pyyaml`. Thêm một gói cho một dòng
   tiến độ là tăng bề mặt cài đặt của một hiện vật mà cả nhóm phải dựng lại từ `uv.lock`
3. **KHÔNG chép mã thoát 2.** `agent/cli.MA_THOAT` đã dùng **2 cho `budget`**, tức hết ngân sách
   request, và `eval/ma_tran.py` đọc đúng mã đó. Quy ước của Strix, 2 nghĩa là "có lỗ hổng", sẽ đụng
   từ vựng đang chạy, nên nó bị `tests/test_tien_do.py::test_ma_thoat_KHONG_chep_quy_uoc_cua_strix`
   chặn tường minh

**Chỗ module này KHÔNG được chạm, và đó là lý do nó là một file riêng.** Nó chỉ nhận số và ghi ra
một stream. Nó **không** import gì từ `tools.prompt`, không biết `system_prompt` là gì, không được
truyền vào `build_registry` hay vào backend. Lý do: phạm vi đóng băng code tồn tại để giữ **hành vi
agent** bất biến, và việc đổi vân tay ngày 09/10/2026 chỉ biện minh được khi có phép kiểm chứng minh
chữ in ra không đi vào context model. `tests/test_tien_do.py::TestKhongLotVaoContext` là phép kiểm
đó, ba phần, và nếu một phần đỏ thì việc đổi vân tay **mất biện minh**.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import IO, Any

# Tiền tố của mọi dòng tiến độ. Nó tồn tại để phép kiểm tìm được chữ này trong `system_prompt.txt`
# và `transcript.jsonl`: nếu nó có mặt ở đó thì chữ tiến độ đã lọt vào context model.
DAU = "[tien-do]"

# Mã màu ANSI, chỉ dùng khi `mau=True`. Giữ tối thiểu, không dựng bảng theme.
_XANH = "\x1b[32m"
_VANG = "\x1b[33m"
_XAM = "\x1b[2m"
_HET = "\x1b[0m"


@dataclass
class TienDo:
    """Bộ in tiến độ. `bat=False` làm nó thành một bộ không làm gì.

    `bat=False` chứ không phải ghi vào một stream rỗng: phép kiểm
    `test_stdout_khong_doi_mot_byte` so stdout của hai lượt chạy thật, nên một bộ in "ghi vào chỗ
    khác" vẫn tốn thời gian định dạng và vẫn có thể rò qua một đường khác. Tắt là tắt.
    """

    stream: IO[str]
    model: str = "?"
    mau: bool = False
    bat: bool = True
    json_mode: bool = False

    _t0: float = field(default_factory=time.monotonic)
    _luot: int = 0
    _tool: int = 0
    _request: int = 0
    _finding: int = 0
    _lop: dict[str, int] = field(default_factory=dict)
    _dang_co_dong_trang_thai: bool = False

    # ------------------------------------------------------------------ nền

    def _to_mau(self, s: str, ma: str) -> str:
        if not self.mau:
            return s
        return f"{ma}{s}{_HET}"

    def _in(self, dong: str, *, su_kien: str = "", **truong: Any) -> None:
        if not self.bat:
            return
        if self.json_mode:
            goi = {"su_kien": su_kien or "ghi", "giay": round(self._giay(), 1), **truong}
            self.stream.write(json.dumps(goi, ensure_ascii=False) + "\n")
            self.stream.flush()
            return
        # Xoá dòng trạng thái đang nằm trên cùng dòng trước khi in một dòng thật, nếu không hai
        # thứ dính vào nhau.
        if self._dang_co_dong_trang_thai:
            self.stream.write("\r" + " " * 100 + "\r")
            self._dang_co_dong_trang_thai = False
        self.stream.write(f"{DAU} {dong}\n")
        self.stream.flush()

    def _giay(self) -> float:
        return time.monotonic() - self._t0

    def _phut_giay(self) -> str:
        g = int(self._giay())
        return f"{g // 60}m{g % 60:02d}s"

    # ------------------------------------------------------------------ sự kiện

    def bat_dau(self, *, app: str, cau_hinh: str, backend: str) -> None:
        """Soi panel khởi động của Strix, `interface/cli.py:82-84`."""
        self._in(
            f"bắt đầu  app={app} cấu hình={cau_hinh} backend={backend} model={self.model}",
            su_kien="bat_dau",
            app=app,
            cau_hinh=cau_hinh,
            backend=backend,
            model=self.model,
        )

    def luot(self, n: int) -> None:
        self._luot = n
        self.trang_thai()

    def loi_goi_tool(self, ten: str, tom: str = "") -> None:
        self._tool += 1
        if ten in {"http_request", "mcp__api_abent__http_request"}:
            self._request += 1
        self.trang_thai()

    def finding(self, fid: str, lop: str, tieu_de: str) -> None:
        """Soi `vulnerability_found_callback` của Strix, `interface/cli.py:108-128`.

        Đây là tầng có ích nhất của cả module: nó in **ngay** lúc một finding được nộp, nên người
        chạy thấy tiến triển thật chứ chỉ thấy bộ đếm nhích.
        """
        self._finding += 1
        self._lop[lop] = self._lop.get(lop, 0) + 1
        nhan = self._to_mau(f"FINDING #{self._finding}", _VANG)
        self._in(
            f"{nhan}  {lop}  {tieu_de[:100]}",
            su_kien="finding",
            id=fid,
            lop=lop,
            tieu_de=tieu_de,
            thu_tu=self._finding,
        )

    def ghi_chu(self, s: str) -> None:
        self._in(self._to_mau(s, _XAM), su_kien="ghi_chu", noi_dung=s)

    def trang_thai(self) -> None:
        """Dòng trạng thái, ghi đè bằng `\\r` khi là TTY.

        Khác Strix ở chỗ nó cập nhật **theo sự kiện** chứ theo đồng hồ 2Hz. Lý do: một panel 2Hz
        cần một luồng riêng, và một luồng riêng trong tiến trình run là một thứ nữa có thể làm run
        chết. Theo sự kiện thì không có luồng nào, và nó vẫn nhích mỗi lời gọi tool.
        """
        if not self.bat or self.json_mode:
            return
        s = (
            f"{self._phut_giay()}  lượt {self._luot}  tool {self._tool}  "
            f"request {self._request}  finding {self._finding}"
        )
        if self.mau:
            self.stream.write("\r" + self._to_mau(f"{DAU} {s}", _XAM) + " " * 8)
            self.stream.flush()
            self._dang_co_dong_trang_thai = True
        # Không phải TTY thì **không** in dòng trạng thái: nó sẽ thành vài trăm dòng rác trong
        # file log của `eval/ma_tran.py`. Chỉ các dòng sự kiện đi vào log.

    def ket_thuc(
        self,
        *,
        stop_reason: str,
        so_finding: int,
        out: str,
        luot: int | None = None,
        request: int | None = None,
    ) -> None:
        """Soi panel báo cáo cuối của Strix, `interface/cli.py:236`.

        `luot` và `request` nhận từ **`result.usage`** chứ lấy bộ đếm trong của chính bộ in, và đó
        là một chỗ đã sai một lần. Bộ đếm trong nhích ở `RunRecord.ghi_turn_ngay`, mà hàm đó chỉ
        được gọi trên đường `agent_sdk`: backend `scripted` ghi transcript một lần lúc kết thúc.
        Nên dòng cuối của một run `scripted` in `lượt=0` trong khi stdout in `luot=5`, tức hai con
        số của cùng một run nói khác nhau. Bộ đếm trong chỉ dùng cho **dòng trạng thái sống**, chỗ
        mà "đếm được tới đâu" là đúng nghĩa.
        """
        mau = _XANH if stop_reason == "done" else _VANG
        rã = ", ".join(f"{k} {v}" for k, v in sorted(self._lop.items())) or "không có"
        l_in = self._luot if luot is None else luot
        r_in = self._request if request is None else request
        self._in(
            f"{self._to_mau('xong', mau)}  stop_reason={stop_reason} "
            f"finding={so_finding} ({rã})  lượt={l_in} request={r_in} "
            f"thời gian={self._phut_giay()}  kết quả ở {out}",
            su_kien="ket_thuc",
            stop_reason=stop_reason,
            so_finding=so_finding,
            lop=dict(self._lop),
            luot=l_in,
            request=r_in,
            giay_tong=round(self._giay(), 1),
            out=out,
        )


def im_lang() -> TienDo:
    """Bộ in không làm gì. Dùng cho `--im-lang` và cho mọi lời gọi trong phép kiểm."""
    import io

    return TienDo(stream=io.StringIO(), bat=False)
