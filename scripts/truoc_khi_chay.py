#!/usr/bin/env python3
r"""Tiền kiểm hạn mức **trước** khi chạy một run thật, đọc từ hiện vật của các run đã có.

**Vì sao file này tồn tại, đo được 06/10/2026.** `scripts/soat_run.py` đọc cờ hạn mức **sau** một
run, nên nó nói về một phép đo đã xong. Không gì kiểm **trước**, và hai phép đo đã mất đúng vì chỗ
đó: ngày 06/10/2026 hai ô chạy liên tiếp trong cùng một cửa sổ năm giờ và cả hai ra
`stop_reason=error`.

**Và số đo cho thấy luật đang dùng quá chặt theo một chiều, quá lỏng theo chiều khác.** Luật của
`SESSION.md` là "một ô mỗi cửa sổ năm giờ nếu ô đó là app lớn". Bảng `five_hour` của mọi run đã có:

| run | `dau` | `cuoi` | trạng thái | `stop_reason` |
|---|---|---|---|---|
| `20261006-crapi-o1` | **0,90** | 0,96 | `allowed_warning` | `done` |
| `20261006-vampi-no_differential` | **0,90** | **0,99** | `rejected` | **`error`** |
| `20261006-vampi-minimal` | `None` | `None` | `rejected` | **`error`** |
| `20261006-vampi-minimal-2` | không sự kiện nào | | | `done` |
| `20261006-vampi-full-sdk` | không sự kiện nào | | | `done` |

Đọc bảng này thì **số ô trong một cửa sổ không phải biến quyết định**, mức `five_hour` lúc **bắt
đầu** mới là. Hai run chết đều bắt đầu ở **0,90**, còn hai run bắt đầu trong một cửa sổ mới không
sinh **một** sự kiện `five_hour` nào và cả hai `done`. Nên một cửa sổ sạch chịu được nhiều hơn một
ô, còn một cửa sổ đã ở 0,90 thì **một** ô cũng có thể chết.

**Cái file này KHÔNG làm được, nói rõ để không ai đọc nó mạnh hơn thực tế.** Không có API nào cho
biết mức `five_hour` **hiện tại**: con số đó chỉ đến từ `RateLimitEvent` **trong** một run. Nên đây
là một **suy ra từ lần đo gần nhất** cộng mốc `resets_at`, không phải một phép đo. Hai ca nó nói
đúng chắc chắn:

1. `now >= resets_at` của lần đo gần nhất, tức cửa sổ **đã reset**, nên mức hiện tại là 0
2. chưa có run nào ghi `five_hour`, nên **không biết gì**, và nó nói thế

Ca ở giữa, tức cùng cửa sổ với lần đo gần nhất, là ca nó chỉ **ước lượng**: mức thật **lớn hơn hoặc
bằng** con số cuối đã ghi, vì giữa hai lần có thể có việc khác tiêu hạn mức.

Tra Strix, 06/10/2026: **không có gì tương ứng.** Strix không đọc hạn mức của gói đăng ký, nó chạy
bằng API key trả theo token nên nó không có khái niệm cửa sổ. Lệnh tra tái lập được:

    grep -rn 'rate_limit\|RateLimit\|utilization' vendor/strix/strix/ | grep -v test

Mã thoát: **0** an toàn, **1** nên chờ, **2** gần chắc sẽ bị cắt. Nó là một **cố vấn**, không phải
một cửa gác: nó không chặn `python -m agent run`, vì chặn một phép đo bằng một suy luận là đổi một
rủi ro lấy một rủi ro khác.
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

GOC = Path(__file__).resolve().parent.parent

# **Ngưỡng theo TỪNG loại cửa sổ, vì bằng chứng của hai loại khác nhau hẳn.** Bản đầu dùng một cặp
# ngưỡng cho cả hai và nó báo `NGUY` cho `seven_day` ở 0,93, một kết luận **không có số đo nào đỡ**:
# hai run chạy ở `seven_day` 0,92 và 0,93 và **cả hai `done`**. Áp ngưỡng rút từ bằng chứng
# `five_hour` sang `seven_day` là đúng loại lỗi mà cả repo này chống, nên hai loại có hai bảng.
#
# `five_hour`: lấy 0,80 cảnh báo và 0,90 nguy. Căn cứ là hai run bắt đầu ở đúng **0,90**, một cái
# `done` sát trần (0,96) và một cái `error` (0,99). Nên 0,90 là vùng **đã hỏng**, không phải vùng
# cảnh báo, và ngưỡng cảnh báo phải nằm dưới chỗ đã quan sát thấy hỏng.
#
# Tiền lệ thứ ba cho `five_hour`, 08/10/2026, **xác nhận ngưỡng 0,90 chứ đòi đổi nó**: lượt chạy
# trước của ô `vampi/full_v2/lan-3` trong `runs/e3-v1-v2` leo 0,90 tới 0,93 rồi chết ở
# `session limit`, sau 60 lượt và 128 request. Cùng cửa sổ đó `lan-2` ghi 0,90 và vẫn `done`. Nên
# 0,90 tới 0,93 là vùng **có khi sống có khi chết**, đúng nghĩa "đã hỏng" mà đoạn trên nói.
#
# **Hiện vật của lượt chết đó KHÔNG còn tra được**, và đây là chỗ bản đầu của chú thích này viết
# sai. Nó dẫn thẳng đường dẫn `.../lan-3`, nhưng `--tiep-tuc` đã chạy lại đúng ô đó và ghi đè, nên
# thư mục ấy bây giờ là một run `done` với `utilization` toàn `null`, tức nội dung **mâu thuẫn** với
# câu chú thích khẳng định. `runs/` nằm trong `.gitignore` nên bản cũ mất hẳn. Một lượt review
# context sạch ngày 08/10/2026 bắt được. Giữ con số vì nó đã quan sát thật, bỏ đường dẫn vì nó dẫn
# người đọc sau tới một hiện vật nói ngược lại.
#
# `seven_day`: **chưa run nào bị cắt vì nó**, mức cao nhất quan sát được là 0,93 và run đó `done`.
# Nên không có căn cứ cho một ngưỡng `NGUY`, và đặt một cái là bịa. Ngưỡng cảnh báo 0,95 chỉ nói
# "sắp hết tuần", và dòng báo nói rõ đó là **suy đoán chưa có tiền lệ** chứ không phải một mức đã
# thấy hỏng.
NGUONG = {
    "five_hour": (0.80, 0.90),
    "seven_day": (0.95, 1.00),
}
# Mức `seven_day` cao nhất đã quan sát mà run vẫn `done`. Dùng để nói rõ ranh giới của hiểu biết.
#
# **0,96 từ 06/10/2026 tối**, đo trên `runs/20261006-vampi-no_differential-2`: nó bắt đầu ở 0,95,
# kết thúc ở 0,96, sinh **18** sự kiện `seven_day`, và `stop_reason=done` với 52 lượt cùng 139
# request. Bản trước ghi 0,93, và con số đó lạc hậu ngay trong phiên đặt ra nó.
#
# Hằng này phải đi **lên** theo số đo, không bao giờ đi xuống bằng phỏng đoán: nó là câu trả lời cho
# "mức cao nhất ta BIẾT là còn chạy được", nên hạ nó xuống là tuyên một chỗ hỏng chưa thấy.
#
# **0,98 từ đợt đo n=5 của mục 427, 03/12/2026**: các run cuối của `runs/cuoi` còn `done` ở mức đó.
# `tests/test_truoc_khi_chay.py` đỏ ngày 05/12/2026 vì hằng còn ghi 0,96, nên nâng theo số đo.
SEVEN_DAY_CAO_NHAT_VAN_CHAY = 0.98
# Mức tiêu `seven_day` **mỗi run**, đo 12/11/2026 trên **45** run có sự kiện `seven_day`: trung
# bình 0,0111, trung vị 0,0100, lớn nhất 0,0200.
#
# **Vì sao hằng này cần tồn tại.** Trước ma trận `runs/v14-vampi` file này in `AN TOAN seven_day:
# 0.86`, và nhãn ấy đúng mà vô dụng: thứ quyết định cỡ ma trận là 0,86 chỉ còn đủ khoảng chín run,
# nên một ma trận 15 run không vào nổi một lượt ngồi. Phép chia ấy phải làm bằng tay, và một phép
# chia làm bằng tay là một phép chia sẽ bị bỏ. Xem mục 360 `DECISIONS.md`.
#
# **Cố ý KHÔNG có hằng tương ứng cho `five_hour`**, và đó là một kết luận chứ một chỗ thiếu: nhà
# cung cấp chỉ phát `RateLimitEvent` khi đã gần trần, nên 16 run có sự kiện `five_hour` đều bắt
# đầu ở đúng 0,900. Mức tiêu mỗi run ở **vùng thấp** của cửa sổ ấy chưa ai đo được, và chia bằng
# con số của vùng cao sẽ ra một câu sai theo chiều **lạc quan**, đúng chiều file này tồn tại để
# chống.
#
# Hằng này đi theo số đo cả hai chiều, khác `SEVEN_DAY_CAO_NHAT_VAN_CHAY` chỉ đi lên: nó là một
# mức tiêu trung bình, không phải một ranh giới an toàn. `tests/test_truoc_khi_chay.py` khoá nó
# vào hiện vật.
SEVEN_DAY_MOI_RUN = 0.0111


@dataclass(frozen=True)
class MocHanMuc:
    """Mốc hạn mức gần nhất đọc được, cho **một** loại cửa sổ."""

    loai: str
    utilization: float
    resets_at: int
    run: str
    # Mốc **ghi** bản ghi này, giây epoch. `None` cho mọi `han_muc.jsonl` đã có, vì trường này
    # thêm ngày 11/10/2026. Xem `_tuoi` cho lý do nó cần tồn tại.
    ghi_luc: float | None = None

    @property
    def da_reset(self) -> bool:
        return time.time() >= self.resets_at


def moc_gan_nhat(goc: Path = GOC) -> dict[str, MocHanMuc]:
    """Mốc gần nhất cho mỗi loại cửa sổ, lấy từ `han_muc.jsonl` của mọi run.

    Chọn theo **`resets_at` lớn nhất** rồi tới `utilization` lớn nhất, không theo mốc thời gian của
    file: một thư mục run chép sang máy khác giữ nguyên nội dung mà mất mtime, và `resets_at` là dữ
    liệu của chính nhà cung cấp nên nó không phụ thuộc đồng hồ máy.
    """
    ra: dict[str, MocHanMuc] = {}
    d = goc / "runs"
    if not d.is_dir():
        return ra
    # `rglob` chứ `glob`: `eval/ma_tran.py` ghi vào `runs/<lô>/<ô>/lan-N/`, tức sâu **ba** cấp,
    # còn `glob("*/han_muc.jsonl")` chỉ thấy một cấp. Đếm ngày 08/10/2026: 10 file thấy được,
    # 34 file không, **nhưng chỉ 4 trong 34 file đó mang một bản ghi dùng được**, 30 file còn lại
    # có `utilization` toàn `null` và bị bộ lọc dưới bỏ. Thân commit `768a831` nói "34" và con số
    # đó phóng đại cái thu được, một lượt review ngày 08/10/2026 bắt. Sửa vẫn đổi kết quả thật:
    # `five_hour` giờ lấy từ một run của ma trận. Chiều của cái sai cũ là phía **báo an toàn hơn
    # thực tế**, vì mốc càng cũ thì `five_hour` của nó càng dễ đã reset.
    for f in sorted(d.rglob("han_muc.jsonl")):
        for dong in f.read_text(encoding="utf-8", errors="ignore").splitlines():
            try:
                o = json.loads(dong)
            except Exception:
                continue
            loai = str(o.get("loai") or "")
            u, r = o.get("utilization"), o.get("resets_at")
            if not loai or not isinstance(u, (int, float)) or not isinstance(r, int):
                continue
            # Đường dẫn tương đối tới `runs/`, không `parent.name`: mọi ô của ma trận đều có một
            # thư mục con tên `lan-1`, nên `lan-1` một mình không tra ngược được run nào.
            gl = o.get("ghi_luc")
            moc = MocHanMuc(
                loai,
                float(u),
                r,
                f.parent.relative_to(d).as_posix(),
                float(gl) if isinstance(gl, (int, float)) else None,
            )
            cu = ra.get(loai)
            if cu is None or (moc.resets_at, moc.utilization) > (cu.resets_at, cu.utilization):
                ra[loai] = moc
    return ra


def _tuoi(moc: MocHanMuc) -> str:
    """Bản ghi này cũ bao nhiêu, dưới dạng một cụm chèn được vào câu báo.

    **Vì sao cần, nêu 08/10/2026 và lắp 11/10/2026.** `PROGRESS.md` ghi nguyên văn:
    *"`truoc_khi_chay.py` không biết cửa sổ PHIÊN, và nó in số hai ngày tuổi bằng giọng phép đo.
    Cửa sổ phiên đã giết 4 run của phiên này"*. Hai bản ghi cùng mang `utilization=0.85` mà cách
    nhau ba ngày nói hai chuyện hoàn toàn khác, và bản trước của câu báo không phân biệt được.

    **Không** sửa được chỗ gốc trong file này: không hiện vật nào ghi cửa sổ phiên. Thứ sửa được là
    nói ra tuổi, để người đọc tự biết con số đáng tin tới đâu.

    `None` trả về "KHÔNG BIẾT" chứ im lặng, vì mọi `han_muc.jsonl` đã có đều thiếu trường này và
    im lặng ở đó đọc được thành "bản ghi mới".
    """
    if moc.ghi_luc is None:
        return ", tuổi bản ghi KHÔNG BIẾT (ghi trước 11/10/2026 nên không có mốc ghi)"
    giay = time.time() - moc.ghi_luc
    if giay < -60:
        # **Mốc ở tương lai thì nói ra, chứ kẹp về 0.** Bản đầu dùng `max(0.0, ...)`, nên một
        # `ghi_luc` lệch đồng hồ hoặc một thư mục `runs/` chép từ máy khác in ra "0 phút tuổi",
        # tức **cách đọc lạc quan nhất có thể** cho một bản ghi mà ta không biết tuổi. Đó đúng
        # chiều mà file này tồn tại để chống. Một lượt review context sạch ngày 11/10/2026 nêu.
        return (
            f", mốc ghi Ở TƯƠNG LAI {int(-giay / 60)} phút, nên tuổi KHÔNG đọc được. "
            "Đồng hồ lệch, hoặc `runs/` chép từ máy khác"
        )
    giay = max(0.0, giay)
    if giay < 3600:
        return f", bản ghi {int(giay / 60)} phút tuổi"
    if giay < 48 * 3600:
        return f", bản ghi {int(giay / 3600)}h tuổi"
    return f", bản ghi {int(giay / 86400)} ngày tuổi"


def doan_muc_hien_tai(moc: MocHanMuc) -> tuple[float | None, str]:
    """Mức hiện tại của một cửa sổ, cộng một câu nói rõ nó là **đo** hay **ước lượng**."""
    if moc.da_reset:
        # Cửa sổ đã reset thì mức là 0 **bất kể** bản ghi cũ bao nhiêu, nên tuổi không liên quan
        # và nói nó ra chỉ là rác.
        return 0.0, f"cửa sổ {moc.loai} đã reset, nên mức hiện tại là 0"
    return (
        moc.utilization,
        f"cùng cửa sổ {moc.loai} với `runs/{moc.run}`, mức cuối đo được là "
        f"{moc.utilization:.2f}. Đây là **cận dưới**: mức thật lớn hơn hoặc bằng nó" + _tuoi(moc),
    )


def so_run_sau(m: MocHanMuc, goc: Path = GOC) -> int | None:
    """Số run `done` được ghi **sau** bản ghi hạn mức này. `None` khi không biết được.

    **Vì sao cần, đo ngày 13/11/2026.** `runs/v14-vampi` chạy đủ 15 run và phát **0** sự kiện
    `seven_day`, chỉ `five_hour`, vì nhà cung cấp chỉ phát sự kiện của cửa sổ **đang bó**. Nên mốc
    `seven_day` gần nhất đứng im ở bản ghi 44 giờ tuổi của `runs/v13-vampi`, và `soat` dẫn nó kèm
    một dòng "còn khoảng 9 run" tính từ một mức mà 15 run sau đó đã tiêu vào.

    Chiều của cái sai ấy là **phía báo an toàn hơn thực tế**, tức chiều không ai thấy cho tới lúc
    một ma trận chết giữa đường. Cùng họ với cái sai `rglob` ngày 08/10/2026 ghi ở `moc_gan_nhat`.
    """
    if m.ghi_luc is None:
        return None
    d = goc / "runs"
    if not d.is_dir():
        return 0
    n = 0
    for rj in d.rglob("run.json"):
        try:
            x = json.loads(rj.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if x.get("stop_reason") != "done":
            continue
        t = x.get("updated_at")
        if isinstance(t, (int, float)) and t > m.ghi_luc:
            n += 1
    return n


def soat(goc: Path = GOC) -> tuple[int, list[str]]:
    """Mã thoát cộng các dòng báo. Xem docstring của module cho nghĩa của mã."""
    moc = moc_gan_nhat(goc)
    if not moc:
        return 1, [
            "KHONG BIET: chưa run nào ghi `han_muc.jsonl`, nên không suy được mức hạn mức nào. "
            "Đây là KHÔNG BIẾT, không phải AN TOÀN"
        ]
    dong: list[str] = []
    ma = 0
    for loai in ("five_hour", "seven_day"):
        m = moc.get(loai)
        if m is None:
            dong.append(f"KHONG BIET  {loai}: chưa run nào ghi loại cửa sổ này")
            ma = max(ma, 1)
            continue
        muc, vi_sao = doan_muc_hien_tai(m)
        assert muc is not None
        canh_bao, nguy = NGUONG[loai]
        if muc >= nguy:
            nhan, cuc = "NGUY    ", 2
        elif muc >= canh_bao:
            nhan, cuc = "CHO     ", 1
        else:
            nhan, cuc = "AN TOAN ", 0
        ma = max(ma, cuc)
        dong.append(f"{nhan} {loai}: {muc:.2f}. {vi_sao}")
        if loai == "seven_day" and muc >= canh_bao:
            dong.append(
                f"            nhưng CHƯA run nào bị cắt vì `seven_day`: mức cao nhất đã quan sát "
                f"là {SEVEN_DAY_CAO_NHAT_VAN_CHAY:.2f} và run đó `done`. Nên đây là suy đoán "
                f"chưa có tiền lệ, không phải một mức đã thấy hỏng"
            )
        if loai == "seven_day":
            # Nói ra **còn mấy run**, không chỉ một nhãn. Hai mốc chứ một: 0,96 là mức cao nhất đã
            # quan sát mà run vẫn `done`, còn 1,00 là trần danh nghĩa và khoảng giữa hai mốc là
            # vùng **chưa ai đo**.
            #
            # **Nhưng trước đó phải hỏi bản ghi có còn tươi không.** Xem `so_run_sau`: nhà cung
            # cấp chỉ phát sự kiện của cửa sổ đang bó, nên mốc `seven_day` đứng im qua cả một ma
            # trận và một con số suy từ nó là con số của quá khứ.
            n_sau = so_run_sau(m, goc)
            if n_sau is None:
                dong.append(
                    "            KHONG BIET còn mấy run: bản ghi này không có `ghi_luc`, nên "
                    "không đếm được số run chạy sau nó. Mọi con số suy ra từ đây là của quá khứ"
                )
                ma = max(ma, 1)
            elif n_sau:
                hieu_chinh = muc + n_sau * SEVEN_DAY_MOI_RUN
                if hieu_chinh >= 1.0:
                    dong.append(
                        f"            KHONG BIET mức thật: **{n_sau} run `done` đã chạy sau bản "
                        f"ghi này** mà không run nào phát sự kiện `seven_day`. Cộng "
                        f"{SEVEN_DAY_MOI_RUN:.4f} mỗi run thì mức thành {hieu_chinh:.2f}, tức "
                        f"vượt trần 1,00, **nhưng các run ấy đều `done`**. Nên một trong hai điều "
                        f"là sai: cửa sổ tuần đã reset giữa lúc ấy và bây giờ, hoặc "
                        f"`SEVEN_DAY_MOI_RUN` quá cao. Không suy ra con số nào từ đây"
                    )
                    ma = max(ma, 1)
                else:
                    n_thay = int(
                        max(0.0, SEVEN_DAY_CAO_NHAT_VAN_CHAY - hieu_chinh) / SEVEN_DAY_MOI_RUN
                    )
                    dong.append(
                        f"            {n_sau} run đã chạy sau bản ghi này, nên mức hiệu chỉnh là "
                        f"{hieu_chinh:.2f} chứ {muc:.2f}, và còn khoảng {n_thay} run tới "
                        f"{SEVEN_DAY_CAO_NHAT_VAN_CHAY:.2f}. Đây là suy luận trên suy luận"
                    )
            else:
                n_thay = int(max(0.0, SEVEN_DAY_CAO_NHAT_VAN_CHAY - muc) / SEVEN_DAY_MOI_RUN)
                n_tran = int(max(0.0, 1.0 - muc) / SEVEN_DAY_MOI_RUN)
                dong.append(
                    f"            còn khoảng {n_thay} run tới "
                    f"{SEVEN_DAY_CAO_NHAT_VAN_CHAY:.2f} là mức cao nhất đã thấy còn chạy, và "
                    f"{n_tran} run tới trần 1,00, theo {SEVEN_DAY_MOI_RUN:.4f} mỗi run đo trên "
                    f"45 run. Ma trận lớn hơn thế phải chạy nhiều lượt ngồi, và `--tiep-tuc` "
                    f"chạy nốt mà không đốt lại gì"
                )
        if loai == "five_hour" and not m.da_reset:
            con = max(0, m.resets_at - int(time.time()))
            dong.append(f"            cửa sổ này reset sau {con // 60} phút")
    return ma, dong


def main(argv: list[str]) -> int:
    ma, dong = soat()
    print("=== tiền kiểm hạn mức, ĐỌC KỸ: đây là suy luận, không phải phép đo ===")
    for d in dong:
        print(" ", d)
    if ma == 0:
        print("\nan toàn để chạy một ô.")
    elif ma == 1:
        print("\nnên chờ, hoặc chạy và chấp nhận rủi ro mất một phép đo.")
    else:
        print("\nGẦN CHẮC BỊ CẮT. Một run đã chết ở đúng mức này ngày 06/10/2026.")
    return ma


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
