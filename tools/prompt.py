"""Lắp prompt từ các khối rời, theo cấu hình.

Mỗi khối một file trong `prompts/blocks/`, mỗi cấu hình một file trong `prompts/configs/`.
Tách như vậy để bật tắt được từng khối, đó là điều kiện để mục 5.3 của đề cương đo được
phần đóng góp của từng khối.

Cái đáng sợ ở đây không phải lỗi chương trình mà là **khối bị rò**: một khối đáng lẽ đã gỡ
khỏi cấu hình ablation nhưng vẫn lọt vào. Chương trình vẫn chạy, chỉ có con số là sai. Vì
vậy mục kiểm chứng 5 dùng golden file cộng vài phép kiểm phủ định tường minh.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
BLOCKS_DIR = ROOT / "prompts" / "blocks"
CONFIGS_DIR = ROOT / "prompts" / "configs"
SKILLS_DIR = ROOT / "skills"
# Skill framework nằm riêng một thư mục, giống `vendor/strix/strix/skills/frameworks/`.
FRAMEWORKS_SUBDIR = "frameworks"

SEPARATOR = "\n\n"

# Chú thích HTML trong file khối không đi vào prompt. `CLAUDE.md` buộc ghi nguồn
# `vendor/strix/<đường dẫn>:<dòng>` ngay tại chỗ chép, và chỗ chép là chính file khối. Nhưng
# xuất xứ là thứ cho người đọc repo, không phải cho model: để nó lọt vào system prompt thì
# mỗi run trả tiền cho vài trăm token không liên quan, và tệ hơn, model đọc được một đoạn
# văn nói về chỗ mình khác Strix chỗ nào, thứ có thể làm nó hành xử khác đi.
#
# Tác dụng phụ đáng giá: ghi chú cho chính mình trong file khối cũng không rò vào thí
# nghiệm được. `tests/test_prompt_assembly.py` khoá điều này.
_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def strip_comments(text: str) -> str:
    return _COMMENT.sub("", text).strip()


class PromptError(Exception):
    """Cấu hình prompt sai. Hỏng sớm còn hơn render ra một prompt thiếu khối."""


@dataclass(frozen=True, slots=True)
class PromptConfig:
    name: str
    description: str
    blocks: tuple[str, ...]
    skills: tuple[str, ...]
    # Cấu hình này có nhận skill framework của app đang chạy hay không. **Không** phải danh
    # sách file: tên file thuộc về app, khai ở `configs/<app>.yaml`. Cấu hình chỉ nói "nhánh
    # thí nghiệm này có tri thức framework hay không", vì đó là một biến của ablation.
    #
    # Hai trục phải tách nhau. Trước đó `full.json` khai thẳng `frameworks/flask_connexion`
    # trong `skills`, nghĩa là chạy `full` trên crAPI thì model đọc tri thức Flask về một mục
    # tiêu Spring Boot, Django và Go. Đo được là tri thức sai app dẫn sai thật: nó dạy nhận
    # diện bằng `Server: Werkzeug` mà cả ba dịch vụ crAPI trả `openresty`. Xem mục
    # `[ĐỀ XUẤT]` ngày 30/09/2026 trong `DECISIONS.md`.
    use_frameworks: bool = False
    # Cấu hình này có đưa sổ tool cho model hay không. Thêm 30/09/2026 sau một lượt review context
    # sạch đo ra rằng `no_tools` **không tắt tool nào**: nó chỉ là một cấu hình prompt, còn
    # `agent/runner._make_backend` không truyền `with_tools` nên `AgentSdkBackend` lấy mặc định
    # `True`. Mục kiểm chứng 3 của plan tồn tại để "đo xem agent có ăn điểm bằng cách đoán không",
    # và nó sẽ đo một agent có đủ công cụ mà không gì báo lỗi.
    #
    # Sự thật đặt ở đây chứ không ở `configs/<app>.yaml`, cùng lý do với `use_frameworks`: có tool
    # hay không là một **biến của ablation**, tức thuộc trục cấu hình. App không quyết chuyện đó.
    use_tools: bool = True
    # Tool **thêm** mà cấu hình này bật, ngoài sổ mặc định. Rỗng là trạng thái của mọi cấu hình có
    # trước 19/10/2026, nên `full` không đổi một byte nào.
    #
    # **Vì sao nó tồn tại.** `use_tools` tắt bật **cả** sổ, nên nó không gating được **một** tool.
    # Nhánh `full_v6` của làn E cần đúng điều đó: nó khác `full` ở **một** tool, tức một biến, nên
    # hiệu số đo được quy về được một thứ. Thiếu cơ chế này thì nhánh đó phải đổi prompt, và đổi
    # prompt là đúng loại can thiệp mà `v5` vừa trả kết quả âm cho.
    #
    # Đặt ở trục cấu hình chứ ở `configs/<app>.yaml`, cùng lý do với `use_tools`: có một tool hay
    # không là một **biến của ablation**, app không quyết chuyện đó.
    tool_them: tuple[str, ...] = ()
    # Bảng **thay file** của skill, giữ tên. Thêm 09/11/2026: `{"misconfiguration":
    # "v8/misconfiguration"}` nghĩa là skill tên `misconfiguration` nạp từ file
    # `skills/v8/misconfiguration.md`. Tên giữ nguyên nên `prompts/experts.json` và
    # `lop_cua_skill` không đổi. Xem `tests/test_thay_skill.py`.
    thay_skill: tuple[tuple[str, str], ...] = ()
    # Cấu hình này có bật **điều kiện thứ ba của cửa chốt** hay không, tức điều kiện nêu
    # operation đã cho từ hai lớp kết cục phân biệt được mà chưa có cặp đối chứng đổi đúng một
    # trường. Mặc định **tắt**, nên `full` và 12 ô `no_*` không đổi một byte hành vi.
    #
    # **Vì sao nó là một trường cấu hình chứ một hằng trong `agent/`, mục 325 `DECISIONS.md`.**
    # `agent/canh_muc_tieu.py` và `agent/cua_chot.py` nằm ở `agent/` nên chúng có mặt ở **cả hai**
    # ô của mọi ma trận, và `SESSION.md` đã ghi đó là một lỗi thiết kế: hiệu số giữa hai ô **không**
    # chứa chúng, nên không đo được chúng. Một cờ cấu hình biến điều kiện mới thành một trục
    # ablation thật.
    #
    # Đặt ở trục cấu hình chứ ở `configs/<app>.yaml`, cùng lý do với `use_tools` và `tool_them`:
    # có một điều kiện cửa chốt hay không là một **biến của thí nghiệm**, app không quyết.
    cua_chot_oracle: bool = False
    # Cửa chốt được phép chặn **bao nhiêu lần** trong một run. Mặc định 1, tức y nguyên hành vi
    # của mọi cấu hình có trước 11/11/2026, nên `full` và 12 ô `no_*` không đổi.
    #
    # **Vì sao nó thành một trục, mục 355 `DECISIONS.md`.** `agent/cua_chot.py` nhận `so_lan=1` ở
    # constructor và `agent/runner.py` không truyền gì, nên cửa nói **đúng một câu** mỗi run. Đo
    # trên 23 run có trường `so_lan_stop`: agent xin dừng trung bình **6,0** lần, cao nhất 8, còn
    # cửa chặn trung bình **0,8** lần và **không run nào** chặn quá 1. Số cơ hội cửa bỏ qua là
    # **3,4** mỗi run, và 18 trên 23 run bỏ từ 3 trở lên.
    #
    # Con số 1 ấy được chọn khi `Stop` chỉ nổ **3** lần trong một run, xem khối chú thích của
    # `NGUONG_DUNG`. Giờ nó nổ 6,0 lần, nên tham số đang hiệu chuẩn theo dữ liệu cũ.
    #
    # **Và nó là điều kiện để đo được `cua_chot_oracle`.** Điều kiện thứ ba chỉ nói được một câu
    # trong cả run nếu trường này bằng 1, nên dấu hiệu sai của mục 353 đòi `so_lan_chan` của
    # `full_v15` lớn hơn `full_v14` là **không thể đạt được** khi cả hai bị chặn ở 1. Sửa ở mục 355.
    cua_chot_so_lan: int = 1
    # Điều kiện **thứ tư** của cửa chốt: lớp lỗ hổng có skill nạp mà run chưa nộp finding nào ở
    # lớp đó. Tắt mặc định, nên `full` và 12 ô `no_*` không đổi. Mục 358 `DECISIONS.md`.
    #
    # Số đo, 41 run `done`, cặp (run, dòng) với lớp có skill nạp: lớp **im lặng** thì dòng trượt
    # **17 trên 17**, lớp có nộp thì trượt 52 trên 434, tức 12 phần trăm. Fisher một phía
    # **p = 2,18e-15**, tín hiệu có sức dự báo cao nhất đồ án đo được. Nó **không dùng đáp án**.
    cua_chot_lop_im_lang: bool = False
    # Bộ đếm **riêng** cho khoảng trống chuyên gia của cửa chốt. Tắt mặc định, nên `full` và 12 ô
    # `no_*` không đổi. Mục 374 `DECISIONS.md`.
    #
    # Số đo, 45 run `done` của ba ma trận gần nhất: **4 run** có một chuyên gia không bung, và khi
    # `be_mat` không bung thì ba dòng nó giữ rơi từ 0,83 xuống **0,33**, Fisher một phía p = 0,0026
    # trên cặp (run, dòng). Nguyên nhân cơ chế đọc được từ hiện vật: `_dung_tien` tính trên **hợp**
    # bốn tập khoảng trống, nên agent đóng một operation là bộ đếm về 1 dù khoá `cg:be_mat` treo
    # suốt. `runs/v15-vampi/vampi-full_v16-co_lo_hong/lan-6` ra 3 lần `Stop`, **0** lần chặn, với
    # `NGUONG_DUNG = 2`.
    cua_chot_dem_rieng_chuyen_gia: bool = False
    # Điều kiện chặn thứ **năm**, mục 387 `DECISIONS.md`: trường chuỗi mà đặc tả không khai
    # `maxLength` và run chưa gửi vào đó một đoạn lặp nào. Tắt mặc định, vì bật nó là đổi hành vi
    # agent nên nhánh mốc `full` và 12 ô `no_*` phải giữ nguyên. Số đo chọn tiêu chí, 18 run ma
    # trận C: run có gửi đoạn lặp trúng `vampi-07` 10 trên 11, run không gửi trúng 2 trên 7,
    # Fisher một phía p = 0,0128.
    cua_chot_truong_khong_tran: bool = False
    # Điều kiện chặn thứ **sáu** và **bảy**, mục 413 `DECISIONS.md`: token JWT mà run chưa thử
    # chữ ký lần nào, và thao tác ghi hay xoá mới thử ở đúng một trạng thái enum của đối tượng.
    # Tắt mặc định, cùng lý do với cờ trên. Xem `agent/cua_chot.py` và `tools/trang_thai.py`.
    cua_chot_chu_ky_jwt: bool = False
    cua_chot_trang_thai: bool = False
    # Điều kiện chặn thứ **tám**, mục 414: đường dẫn ngoài đặc tả chưa thử. Tắt mặc định.
    cua_chot_ngoai_dac_ta: bool = False
    # Hệ số nhân trần request, mục 415. Mặc định 1 nên mọi cấu hình cũ giữ nguyên trần. Trần vẫn
    # là hàm của đặc tả, `max(300k, 20k nhân số operation)`, chỉ thêm một hằng số của cấu hình.
    he_so_ngan_sach: int = 1
    # Luật B của mục 420 `DECISIONS.md`: cửa gác đòi `phan_quyet` đạt một hình dạng bằng chứng mà
    # `tools/xac_nhan.py` xác nhận được, cộng các trường và nhãn của mục 421. Tắt mặc định, nên mọi
    # cấu hình cũ giữ nguyên hành vi cửa gác và chữ ký tool `submit_finding`.
    xac_nhan_b: bool = False
    # Hai cờ của ô "AI trần", mục 424 ý 3b `DECISIONS.md`, người học chốt 02/12/2026. Bật mặc định,
    # nên mọi cấu hình cũ giữ nguyên hành vi. `cua_gac=False`: `tools/finding.py` bỏ năm cửa nhận
    # thức của `phan_quyet` (cặp đối chứng, khác biệt đo được trên phương thức ghi, cửa 404, căn cứ
    # đo được, luật B), chỉ giữ phần kiểm cấu trúc (khoá operation, id bằng chứng có thật, tham số
    # có thật). **Giữ cả** các phép kiểm chất lượng của một cặp đối chứng khi agent **tự nộp** cặp
    # đó (`_check_evidence`: hai bên khác danh tính, không `unknown`, cùng operation, cùng thân và
    # header), vì cặp sai hình dạng thì không còn là cặp đối chứng và bảng phụ đọc sai nó. Ô AI
    # trần vẫn nộp được `phan_quyet` mà không kèm cặp nào. `cua_chot=False`: không gắn hook `Stop`
    # của `agent/cua_chot.py`, agent gốc dừng lúc nó muốn. Bộ xác nhận máy vẫn chạy khi
    # `xac_nhan_b` bật, để mức xác nhận vẫn được ghi lại.
    cua_gac: bool = True
    cua_chot: bool = True
    # Cấu hình mà các cờ harness được chép từ đó, mục 424. Ô so sánh (tri thức tối giản, AI trần)
    # phải chạy cùng harness với nhánh sản phẩm cuối, mà nhánh cuối còn đổi được, nên chúng khai
    # tên nhánh ở **một** chỗ và `tests/test_cau_hinh_so_sanh.py` đòi tên đó là nhánh `full_v*`
    # mới nhất. Người học dặn 02/12/2026: "Đừng chốt ghi sẵn full_v23 lỡ đâu còn nữa".
    harness_tu: str | None = None
    # Bảng **ghi đè bảng chuyên gia** của `prompts/experts.json`, dạng `(tên, mô tả, skill)`. Rỗng
    # là trạng thái của mọi cấu hình có trước 10/11/2026, nên `full` và 12 ô `no_*` không đổi một
    # byte. Tên đã có thì **thay** tập skill của nó, tên mới thì **thêm** một chuyên gia, xếp sau
    # các tên đã khai.
    #
    # **Vì sao nó tồn tại, mục 346 `DECISIONS.md`.** `prompts/experts.json` để `be_mat` giữ cả ba
    # skill `misconfiguration`, `inventory`, `resource_consumption`. Đo trên 32 run: bản sửa
    # `skills/v8/misconfiguration.md` đóng `vampi-10` (0 trên 8 so 15 trên 24, p = 0,0023) và mở
    # `vampi-07` (7 trên 8 so 9 trên 24, p = 0,0186), vì luật phân lớp đã sửa chuyển việc sang làn
    # `bfla` của `phan_quyen`, và `be_mat` cạn theo: nộp 1,75 finding mỗi run so 5,38, và không
    # được bung ở 3 trên 8 run so 0 trên 24, p = 0,0113. Hai dòng ấy cạnh tranh **một** ngân sách
    # chuyên gia, nên không lời khuyên nào trong prompt chữa được.
    #
    # Đặt ở trục cấu hình chứ sửa thẳng `prompts/experts.json`, cùng lý do với `cua_chot_oracle`:
    # sửa thẳng thì bảng mới có mặt ở **cả hai** ô của mọi ma trận và hiệu số giữa hai ô **không**
    # chứa nó, nên không đo được nó. Nó cũng làm mọi ma trận cũ không so được nữa.
    chuyen_gia_ghi_de: tuple[tuple[str, str, tuple[str, ...]], ...] = ()


def config_names() -> list[str]:
    return sorted(p.stem for p in CONFIGS_DIR.glob("*.json"))


def load_config(name: str) -> PromptConfig:
    path = CONFIGS_DIR / f"{name}.json"
    if not path.exists():
        co = ", ".join(config_names()) or "không có cấu hình nào"
        raise PromptError(f"không có cấu hình prompt tên {name!r}. Đang có: {co}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw = _ke_thua_harness(name, raw)
    blocks = raw.get("blocks")
    if not isinstance(blocks, list) or not blocks:
        # Sai chính tả khoá `blocks` thì prompt render ra rỗng, run vẫn chạy trót lọt và
        # vẫn cho ra một con số. Đúng loại lỗi im lặng mà module này sinh ra để chặn.
        raise PromptError(
            f"cấu hình {name!r} thiếu danh sách `blocks` hoặc để rỗng. Một cấu hình không "
            f"có khối nào sẽ render ra system prompt rỗng mà không báo gì"
        )
    khai_frameworks = raw.get("frameworks", False)
    if not isinstance(khai_frameworks, bool):
        # Khai một danh sách tên file ở đây là đúng thứ mục `[ĐỀ XUẤT]` ngày 30/09/2026 gỡ
        # bỏ. Từ chối thẳng thay vì đoán, vì đoán thì hai trục trộn lại mà không ai thấy.
        raise PromptError(
            f"cấu hình {name!r} khai `frameworks` là {type(khai_frameworks).__name__}. Trường "
            f"này chỉ nhận true hoặc false: cấu hình nói **có nhận** skill framework hay "
            f"không, còn nhận file nào thì `configs/<app>.yaml` quyết"
        )
    khai_cua_chot_oracle = raw.get("cua_chot_oracle", False)
    if not isinstance(khai_cua_chot_oracle, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_oracle` là "
            f"{type(khai_cua_chot_oracle).__name__}. Trường này chỉ nhận true hoặc false: cấu "
            f"hình nói **có bật** điều kiện thứ ba của cửa chốt hay không"
        )
    khai_lop_im_lang = raw.get("cua_chot_lop_im_lang", False)
    if not isinstance(khai_lop_im_lang, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_lop_im_lang` là "
            f"{type(khai_lop_im_lang).__name__}. Trường này chỉ nhận true hoặc false"
        )
    khai_dem_rieng_cg = raw.get("cua_chot_dem_rieng_chuyen_gia", False)
    if not isinstance(khai_dem_rieng_cg, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_dem_rieng_chuyen_gia` là "
            f"{type(khai_dem_rieng_cg).__name__}. Trường này chỉ nhận true hoặc false"
        )
    khai_xn_b = raw.get("xac_nhan_b", False)
    if not isinstance(khai_xn_b, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `xac_nhan_b` là {type(khai_xn_b).__name__}. Trường này chỉ "
            f"nhận true hoặc false"
        )
    khai_tkt = raw.get("cua_chot_truong_khong_tran", False)
    if not isinstance(khai_tkt, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_truong_khong_tran` là "
            f"{type(khai_tkt).__name__}. Trường này chỉ nhận true hoặc false"
        )
    khai_jwt = raw.get("cua_chot_chu_ky_jwt", False)
    if not isinstance(khai_jwt, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_chu_ky_jwt` là "
            f"{type(khai_jwt).__name__}. Trường này chỉ nhận true hoặc false"
        )
    khai_tt = raw.get("cua_chot_trang_thai", False)
    if not isinstance(khai_tt, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_trang_thai` là "
            f"{type(khai_tt).__name__}. Trường này chỉ nhận true hoặc false"
        )
    khai_nd = raw.get("cua_chot_ngoai_dac_ta", False)
    if not isinstance(khai_nd, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_ngoai_dac_ta` là "
            f"{type(khai_nd).__name__}. Trường này chỉ nhận true hoặc false"
        )
    he_so = raw.get("he_so_ngan_sach", 1)
    if isinstance(he_so, bool) or not isinstance(he_so, int) or he_so < 1:
        raise PromptError(
            f"cấu hình {name!r} khai `he_so_ngan_sach` là {he_so!r}. Trường này nhận một số nguyên "
            "từ 1 trở lên"
        )
    khai_cua_chot_so_lan = raw.get("cua_chot_so_lan", 1)
    if not isinstance(khai_cua_chot_so_lan, int) or isinstance(khai_cua_chot_so_lan, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_so_lan` là "
            f"{type(khai_cua_chot_so_lan).__name__}. Trường này chỉ nhận số nguyên"
        )
    # Cận trên 5 chứ không mở: agent xin dừng cao nhất **8** lần trên 23 run đo được, và cửa cần
    # hai lượt `Stop` liên tiếp mới chặn lần đầu, nên quá 5 là cửa chiếm trọn mọi lượt xin dừng và
    # run không còn đường đóng. Cận dưới 1 là hành vi cũ. Mục 355 `DECISIONS.md`.
    if not 1 <= khai_cua_chot_so_lan <= 5:
        raise PromptError(
            f"cấu hình {name!r} khai `cua_chot_so_lan` = {khai_cua_chot_so_lan}, ngoài khoảng "
            f"1 tới 5. Quá 5 thì cửa chiếm trọn mọi lượt xin dừng đo được và run không còn đường "
            f"đóng, xem mục 355"
        )
    khai_tools = raw.get("tools", True)
    if not isinstance(khai_tools, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `tools` là {type(khai_tools).__name__}. Trường này chỉ nhận "
            f"true hoặc false: cấu hình nói **có đưa sổ tool** cho model hay không, còn sổ tool "
            f"gồm những gì thì `agent/tools.build_registry` quyết"
        )
    co_khoi = "no_tools_notice" in blocks
    if co_khoi is khai_tools:
        # Hai chỗ khai cùng một sự thật thì chúng sẽ lệch. Từ chối thẳng lúc nạp, vì cả hai chiều
        # lệch đều là một run cho ra số sai mà không báo gì: prompt nói dối, hoặc agent bị tắt tool
        # mà không ai nói cho nó biết nên nó gọi tool rồi nhận lỗi suốt run.
        raise PromptError(
            f"cấu hình {name!r}: khối `no_tools_notice` {'có' if co_khoi else 'không'} trong "
            f"`blocks` mà `tools` là {khai_tools}. Hai chỗ này phải nói cùng một chuyện"
        )
    skills = tuple(str(s) for s in raw.get("skills", []))
    thay_raw = raw.get("thay_skill", {})
    if not isinstance(thay_raw, dict):
        raise PromptError(f"cấu hình {name!r}: `thay_skill` phải là một object tên sang file")
    thay: list[tuple[str, str]] = []
    for ten, file in sorted(thay_raw.items()):
        if ten not in skills:
            raise PromptError(
                f"cấu hình {name!r}: `thay_skill` khai {ten!r} mà cấu hình không nạp skill đó, "
                f"nên dòng thay không bao giờ có tác dụng"
            )
        duong = SKILLS_DIR / f"{file}.md"
        if not duong.exists() or SKILLS_DIR not in duong.resolve().parents:
            raise PromptError(f"cấu hình {name!r}: `thay_skill` trỏ {file!r}, không có file đó")
        thay.append((str(ten), str(file)))
    ghi_de = _doc_chuyen_gia_ghi_de(name, raw, skills)
    return PromptConfig(
        name=str(raw.get("name", name)),
        description=str(raw.get("description", "")),
        blocks=tuple(str(b) for b in blocks),
        skills=skills,
        use_frameworks=khai_frameworks,
        use_tools=khai_tools,
        tool_them=tuple(str(x) for x in raw.get("tool_them", [])),
        thay_skill=tuple(thay),
        cua_chot_oracle=khai_cua_chot_oracle,
        cua_chot_so_lan=khai_cua_chot_so_lan,
        cua_chot_lop_im_lang=khai_lop_im_lang,
        cua_chot_dem_rieng_chuyen_gia=khai_dem_rieng_cg,
        cua_chot_truong_khong_tran=khai_tkt,
        cua_chot_chu_ky_jwt=khai_jwt,
        cua_chot_trang_thai=khai_tt,
        cua_chot_ngoai_dac_ta=khai_nd,
        he_so_ngan_sach=he_so,
        xac_nhan_b=khai_xn_b,
        chuyen_gia_ghi_de=ghi_de,
        cua_gac=_co_bool(name, raw, "cua_gac", True),
        cua_chot=_co_bool(name, raw, "cua_chot", True),
        harness_tu=str(raw["harness_tu"]) if raw.get("harness_tu") is not None else None,
    )


# Khoá harness chép từ nhánh gốc khi cấu hình khai `harness_tu`. Không gồm `blocks`, `skills`,
# `thay_skill`, `frameworks`, `chuyen_gia_ghi_de`: đó là **tri thức**, đúng biến mà ô so sánh đổi.
KHOA_HARNESS = (
    "tool_them",
    "cua_chot_oracle",
    "cua_chot_so_lan",
    "cua_chot_lop_im_lang",
    "cua_chot_dem_rieng_chuyen_gia",
    "cua_chot_truong_khong_tran",
    "cua_chot_chu_ky_jwt",
    "cua_chot_trang_thai",
    "cua_chot_ngoai_dac_ta",
    "he_so_ngan_sach",
    "xac_nhan_b",
)


def _ke_thua_harness(name: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Chép các khoá `KHOA_HARNESS` từ cấu hình `harness_tu`, trừ khoá mà cấu hình này tự khai."""
    goc_ten = raw.get("harness_tu")
    if goc_ten is None:
        return raw
    goc_path = CONFIGS_DIR / f"{goc_ten}.json"
    if not isinstance(goc_ten, str) or not goc_path.exists():
        raise PromptError(
            f"cấu hình {name!r} khai `harness_tu` = {goc_ten!r}, không có cấu hình đó"
        )
    goc = json.loads(goc_path.read_text(encoding="utf-8"))
    if goc.get("harness_tu") is not None:
        raise PromptError(
            f"cấu hình {name!r} kế thừa {goc_ten!r}, mà {goc_ten!r} cũng kế thừa. Chỉ một tầng, "
            "để đọc một file là biết harness của nó"
        )
    ra = dict(raw)
    for k in KHOA_HARNESS:
        if k in goc and k not in raw:
            ra[k] = goc[k]
    return ra


def _co_bool(name: str, raw: dict[str, Any], khoa: str, mac_dinh: bool) -> bool:
    gia_tri = raw.get(khoa, mac_dinh)
    if not isinstance(gia_tri, bool):
        raise PromptError(
            f"cấu hình {name!r} khai `{khoa}` là {type(gia_tri).__name__}. Trường này chỉ nhận "
            "true hoặc false"
        )
    return gia_tri


def _doc_chuyen_gia_ghi_de(
    name: str, raw: dict[str, Any], skills: tuple[str, ...]
) -> tuple[tuple[str, str, tuple[str, ...]], ...]:
    """Đọc và **kiểm** `chuyen_gia_ghi_de`, mục 346 `DECISIONS.md`.

    Kiểm ngay lúc nạp chứ để `tests/test_prompt_assembly.py` bắt, vì hai lỗi dưới đây đều cho một
    run chạy trót lọt và ra một con số:

    1. Một skill **không tới chuyên gia nào**. Đó là một lớp lỗ hổng không ai được giao, và
       `eval/skill_toi_chuyen_gia.py` chỉ thấy nó **sau** khi run đã tốn hạn mức
    2. Một skill ở **hai** chuyên gia. Hai context cùng đọc một tri thức rồi cùng nộp, nên phép
       khử trùng lặp che đi mất một nửa công, và số request tăng mà không ai khai
    """
    raw_gd = raw.get("chuyen_gia_ghi_de", {})
    if not isinstance(raw_gd, dict):
        raise PromptError(
            f"cấu hình {name!r}: `chuyen_gia_ghi_de` phải là một object tên chuyên gia sang "
            f"{{description, skills}}"
        )
    if not raw_gd:
        return ()
    ra: list[tuple[str, str, tuple[str, ...]]] = []
    for ten, ky in raw_gd.items():
        if not isinstance(ky, dict) or not isinstance(ky.get("skills"), list):
            raise PromptError(
                f"cấu hình {name!r}: chuyên gia {ten!r} trong `chuyen_gia_ghi_de` phải có "
                f"`skills` là một danh sách"
            )
        cua_no = tuple(str(s) for s in ky["skills"])
        if not cua_no:
            raise PromptError(
                f"cấu hình {name!r}: chuyên gia {ten!r} không có skill nào. Một chuyên gia rỗng "
                f"vẫn tốn một subagent mà không mang tri thức gì"
            )
        thieu = [s for s in cua_no if s not in skills]
        if thieu:
            raise PromptError(
                f"cấu hình {name!r}: chuyên gia {ten!r} mang skill {thieu} mà cấu hình không khai"
            )
        ra.append((str(ten), str(ky.get("description", "")), cua_no))
    # Phủ kín và không chồng, tính trên **bảng đã ghi đè**. Cùng tính chất mà `_doc` của
    # `prompts/experts.json` khai và `tests/test_prompt_assembly.py` khoá cho bảng gốc.
    bang = _experts_raw()
    for ten, mo_ta, cua_no in ra:
        bang[ten] = {"description": mo_ta, "skills": list(cua_no)}
    dem: dict[str, int] = {}
    for ky in bang.values():
        for s in ky.get("skills") or ():
            dem[s] = dem.get(s, 0) + 1
    chong = sorted(s for s, n in dem.items() if n > 1)
    if chong:
        raise PromptError(
            f"cấu hình {name!r}: sau khi ghi đè, skill {chong} thuộc nhiều hơn một chuyên gia"
        )
    ho = [s for s in skills if "/" not in s and s not in dem]
    if ho:
        raise PromptError(
            f"cấu hình {name!r}: sau khi ghi đè, skill {ho} không thuộc chuyên gia nào, tức một "
            f"lớp lỗ hổng không ai được giao"
        )
    return tuple(ra)


def skill_names() -> list[str]:
    """Tên mọi skill, gồm cả thư mục con. `README.md` không phải skill."""
    return sorted(
        str(p.relative_to(SKILLS_DIR).with_suffix(""))
        for p in SKILLS_DIR.rglob("*.md")
        if p.stem != "README"
    )


def lop_cua_skill() -> dict[str, str]:
    """Ánh xạ tên skill lớp sang `vuln_class` của nó, đọc từ **chính file skill**.

    Đọc từ file chứ một bảng gõ tay: `tests/test_skills.py` đã khoá chuyện mọi skill lớp phải khai
    `vuln_class: <LOP>` thuộc từ vựng đóng của `tools/finding.py`, nên file skill là nguồn duy
    nhất. Một bảng gõ tay ở đây là nguồn thứ hai, và hai nguồn thì lệch được.

    Skill framework **không** có trong ánh xạ: chúng dạy dấu hiệu theo framework chứ theo lớp, và
    `tests/test_skills.py` tách hai khuôn đó sẵn.

    Dùng cho `eval/cham.py`: một lớp mà cấu hình đang chạy không nạp skill nào là lớp **không đo
    được**, khác hẳn một lớp đo ra 0. Hai cấu hình `no_skills` và `minimal` nạp 0 skill, nên với
    chúng thì **mọi** lớp thuộc loại thứ nhất.
    """
    ra: dict[str, str] = {}
    for f in sorted(SKILLS_DIR.glob("*.md")):
        if f.name == "README.md":
            continue
        m = re.search(r"`vuln_class: ([A-Z_]+)`", f.read_text(encoding="utf-8"))
        if m:
            ra[f.stem] = m.group(1)
    return ra


def resolve_skills(config: PromptConfig, frameworks: Sequence[str] = ()) -> tuple[str, ...]:
    """Danh sách skill cuối cùng của một lần lắp: khai trước, cộng framework của app.

    Hình dạng mượn `vendor/strix/strix/agents/prompt.py:20-71` (`_resolve_skills`): hợp nhất
    **có thứ tự** rồi khử trùng, giữ lần xuất hiện đầu. Strix nhận skill như một đối số của
    hàm render rồi trộn với nhóm luôn bật và nhóm theo ngữ cảnh của run (`scan_mode`,
    `is_root`, `is_whitebox`). Ở đây ngữ cảnh của run là **app đang chạy**, và nó vào theo
    cùng đường đó.

    Ba chỗ cố ý **không** theo Strix, lý do ghi ở mục `[ĐỀ XUẤT]` ngày 30/09/2026:

    - không có `load_skill` cho model tự nạp thêm, vì nạp động làm prompt phụ thuộc lựa chọn
      của model và golden file mất nghĩa. Đây là mục 9 của `docs/DIVERGENCE.md`
    - không có `register_skill_dir` che file theo thứ tự đăng ký, vì nó làm câu "run này nạp
      file nào" thành hàm của thứ tự gọi hàm lúc khởi động
    - khử trùng ở đây so trên **tên đầy đủ** đã chuẩn hoá, nên `flask_connexion` và
      `frameworks/flask_connexion` là một. Strix từ chối tên không rõ ràng
      (`skills/__init__.py:233-238`), ta chuẩn hoá được vì mọi skill framework nằm đúng một
      thư mục

    Cấu hình không khai `frameworks: true` thì **bỏ qua** danh sách framework của app. Đó là
    điều kiện để `no_skills` thật sự là "không skill nào": skill framework cũng là skill.
    """
    ra: list[str] = []
    for ten in config.skills:
        if ten not in ra:
            ra.append(ten)
    if config.use_frameworks:
        for ten in frameworks:
            day_du = ten if "/" in ten else f"{FRAMEWORKS_SUBDIR}/{ten}"
            if day_du not in ra:
                ra.append(day_du)
    return tuple(ra)


EXPERTS_FILE = ROOT / "prompts" / "experts.json"


def _experts_raw(config: PromptConfig | None = None) -> dict[str, Any]:
    """Bảng chuyên gia của `prompts/experts.json`, đã áp `config.chuyen_gia_ghi_de` nếu có.

    `config=None` trả bảng gốc. Mọi lời gọi có trước 10/11/2026 đi đường đó, nên hành vi cũ
    không đổi. Xem `PromptConfig.chuyen_gia_ghi_de` và mục 346 `DECISIONS.md`.
    """
    raw = json.loads(EXPERTS_FILE.read_text(encoding="utf-8"))
    ra = {k: v for k, v in raw.items() if not k.startswith("_")}
    if config is None:
        return ra
    for ten, mo_ta, skills in config.chuyen_gia_ghi_de:
        # Tên đã có thì thay tại chỗ, giữ thứ tự khai. Tên mới thì `dict` xếp nó vào cuối. Thứ tự
        # vào bảng của khối `coordination` nên nó là một phần của prompt, xem `expert_names`.
        ra[ten] = {"description": mo_ta, "skills": list(skills)}
    return ra


def expert_names(config: PromptConfig | None = None) -> list[str]:
    """Tên các subagent chuyên gia, theo thứ tự khai trong `prompts/experts.json`.

    Giữ thứ tự khai chứ không sắp chữ cái: thứ tự đó vào bảng trong khối prompt `coordination`
    và vào golden file, nên sắp lại là đổi prompt.

    Truyền `config` để bảng áp `chuyen_gia_ghi_de` của cấu hình đó. Bỏ trống thì trả bảng gốc, và
    **đó là một cái bẫy**: một chỗ gọi không truyền `config` sẽ bung đúng bốn chuyên gia gốc trong
    khi `load_expert` dựng prompt theo bảng đã ghi đè, nên chuyên gia mới không bao giờ chạy mà
    không gì báo. `tests/test_prompt_assembly.py` khoá việc `agent/runner.py` truyền `config`.
    """
    return list(_experts_raw(config))


def load_expert(name: str, config: PromptConfig) -> PromptConfig:
    """Cấu hình prompt của một subagent chuyên gia, dẫn xuất từ cấu hình đang chạy.

    `docs/PLAN.md` chặng 2 tuần 5: "Khai báo 3-4 `AgentDefinition`, mỗi cái một prompt và một bộ
    skill". Ở đây mỗi chuyên gia khác agent gốc đúng **hai** chỗ, không hơn:

    1. Bỏ khối `coordination`, vì chuyên gia không giao việc cho ai
    2. Tập skill hẹp lại còn nhóm lỗ hổng của nó

    **Khối không khai lại trong `prompts/experts.json`**, nó lấy từ `config` rồi lọc. Khai lại thì
    thêm một khối vào cấu hình sẽ không tới chuyên gia, và chuyên gia chạy bằng luật cũ mà không
    gì báo. Một luật tồn tại ở hai nơi là một luật sẽ lệch, cùng lý lẽ với docstring của
    `backends/sdk_options.build_options`.

    `use_frameworks` và `use_tools` thừa hưởng nguyên: tri thức framework thuộc về app, và chuyên
    gia không có tool thì nó không làm được gì.
    """
    cg = _experts_raw(config)
    if name not in cg:
        raise PromptError(f"không có chuyên gia tên {name!r}. Đang có: {', '.join(cg)}")
    ky = cg[name]
    # Hai tình huống khác hẳn nhau, và gộp chúng là một lỗi về phép đo.
    #
    # Cấu hình **không khai skill nào**, ví dụ `no_skills`, là một nhánh ablation cố ý không có
    # tri thức lỗ hổng. Nhánh đó vẫn giao việc được, và chuyên gia của nó vẫn có ích vì context
    # sạch, nhưng nó **không** được nhận skill. Trả về tập rỗng chứ không báo lỗi.
    #
    # Cấu hình **có khai** mà thiếu đúng một skill chuyên gia cần là chuyện khác: đó là khai sai,
    # và để lọt thì chuyên gia đọc tri thức mà nhánh này cố ý không có, tức hiệu số của mục 5.3
    # lẫn thêm một biến không ai khai.
    if not config.skills:
        cua_no: tuple[str, ...] = ()
    else:
        thieu = [s for s in ky["skills"] if s not in config.skills]
        if thieu:
            raise PromptError(
                f"chuyên gia {name!r} mang skill {thieu} mà cấu hình {config.name!r} không "
                f"khai. Nó sẽ đọc tri thức về một lớp lỗ hổng mà nhánh thí nghiệm này cố ý "
                f"không có"
            )
        cua_no = tuple(ky["skills"])
    return PromptConfig(
        name=f"{config.name}__{name}",
        description=str(ky["description"]),
        blocks=tuple(b for b in config.blocks if b != "coordination"),
        skills=cua_no,
        use_frameworks=config.use_frameworks,
        use_tools=config.use_tools,
        # Thêm 10/11/2026, mục 346, rồi **sửa chú thích** 11/11/2026 theo mục 348.
        #
        # **Dòng này không sửa một khuyết tật nào, và bản đầu của chú thích nói ngược.** Nó khai
        # rằng `tool_them` không tới chuyên gia nên `full_v6` chạy thiếu một tool, và **số đo bác
        # câu đó**: sổ tool dựng **một lần** ở `agent/runner.py` rồi dùng chung qua MCP, nên không
        # ai đọc `PromptConfig.tool_them` của một chuyên gia. `agent/record.py` lấy vân tay tool
        # từ `registry.names()`, tức **sau** `build_registry`. Chuyên gia của `runs/v6b-vampi` gọi
        # `do_phu_con_thieu` 4, 3 và 3 lần, đếm từ `tool_calls.jsonl`.
        #
        # **Giữ dòng này dù nó vô tác dụng**, vì `PromptConfig` là một `dataclass` mà mọi trường
        # khác đều được truyền, nên để trống một trường là mời lỗi lần sau, khi có ai đọc nó thật.
        tool_them=config.tool_them,
        thay_skill=config.thay_skill,
    )


def assemble(config: PromptConfig, frameworks: Sequence[str] = ()) -> str:
    """Nối các khối theo đúng thứ tự khai trong cấu hình.

    Thứ tự là một phần của cấu hình chứ không phải thứ tự chữ cái, vì phần vai trò phải
    đứng trước phần cách làm thì model mới đọc đúng ngữ cảnh.

    `frameworks` là skill framework của app đang chạy, lấy từ `configs/<app>.yaml`. Nó chỉ
    vào prompt khi cấu hình khai `frameworks: true`. Xem `resolve_skills`.
    """
    if not config.blocks:
        raise PromptError(f"cấu hình {config.name!r} không có khối nào")
    parts: list[str] = []
    for name in config.blocks:
        path = BLOCKS_DIR / f"{name}.md"
        if not path.exists():
            co = ", ".join(sorted(p.stem for p in BLOCKS_DIR.glob("*.md")))
            raise PromptError(f"không có khối prompt tên {name!r}. Đang có: {co}")
        khoi = strip_comments(path.read_text(encoding="utf-8"))
        if not khoi:
            raise PromptError(
                f"khối {name!r} rỗng sau khi gỡ chú thích. Một khối chỉ có chú thích sẽ lặng "
                f"lẽ biến mất khỏi prompt, và cấu hình vẫn khai là có nó"
            )
        if name == "coordination" and config.chuyen_gia_ghi_de:
            khoi = _va_bang_chuyen_gia(khoi, config)
        parts.append(khoi)

    # Skill nạp **theo cấu hình đã khai trước**, không theo lựa chọn của model lúc chạy.
    # Đây là mục 9 của `docs/DIVERGENCE.md`: Strix có `load_skill` cho model tự quyết, ta
    # không chép. Nạp động làm nội dung context phụ thuộc lựa chọn của model, nên hai run
    # cùng cấu hình có prompt khác nhau, golden file mất nghĩa, và mục 5.3 hết ablation
    # được. Chính mục 9 cũng ghi sẵn cách chữa khi prompt phình, và cách chữa đó là đây.
    thay = dict(config.thay_skill)
    for name in resolve_skills(config, frameworks):
        # Tên có thể mang thư mục con, ví dụ `frameworks/flask_connexion`. Giữ cấu trúc thư
        # mục giống `vendor/strix/strix/skills/` để phần "cái gì kế thừa, cái gì tự làm" của
        # luận văn đối chiếu được từng thư mục một.
        path = SKILLS_DIR / f"{thay.get(name, name)}.md"
        if not path.exists() or SKILLS_DIR not in path.resolve().parents:
            co = ", ".join(skill_names())
            raise PromptError(f"không có skill tên {name!r}. Đang có: {co}")
        khoi = strip_comments(path.read_text(encoding="utf-8"))
        if not khoi:
            raise PromptError(f"skill {name!r} rỗng sau khi gỡ chú thích")
        parts.append(khoi)

    return SEPARATOR.join(parts) + "\n"


# Số đếm tiếng Việt cho câu "Bốn chuyên gia, và tên phải gõ đúng:" của khối `coordination`. Chỉ
# dùng khi cấu hình ghi đè bảng chuyên gia, nên bảng gốc không bao giờ đi qua đây.
_SO_DEM = {3: "Ba", 4: "Bốn", 5: "Năm", 6: "Sáu", 7: "Bảy"}
_DONG_DEM = re.compile(r"^\S+ chuyên gia, và tên phải gõ đúng:$", re.MULTILINE)
_BANG_CG = re.compile(r"^\| Tên \| Nhóm lỗ hổng \|\n\|---\|---\|\n(?:\| `[^\n]*\n)+", re.MULTILINE)


def _va_bang_chuyen_gia(khoi: str, config: PromptConfig) -> str:
    """Viết lại bảng chuyên gia trong khối `coordination` theo `config.chuyen_gia_ghi_de`.

    **Vì sao phải có hàm này, mục 346 `DECISIONS.md`.** Bảng chuyên gia sống ở **hai** nơi:
    `prompts/experts.json` quyết chuyên gia nào tồn tại và mang skill gì, còn
    `prompts/blocks/coordination.md` là chỗ duy nhất agent gốc **đọc được** tên của chúng. Tách
    `be_mat` mà không sửa khối thì `chi_phi` có `AgentDefinition` mà agent gốc không biết nó tồn
    tại, và khối vẫn dặn rằng `be_mat` lo luôn chi phí tài nguyên. Chuyên gia mới sẽ **không bao
    giờ được gọi**, và không gì báo lỗi. Đúng cái bẫy mà `_doc` của `prompts/experts.json` và
    docstring của `load_expert` đã ghi: một luật ở hai nơi là một luật sẽ lệch.

    **Chỉ chạy khi cấu hình có ghi đè.** `full` và 12 ô `no_*` không đi qua đây, nên prompt của
    chúng không đổi một byte, và `tests/test_prompt_assembly.py` khoá điều đó. Hệ quả cố ý: mô tả
    trong bảng của một cấu hình có ghi đè lấy từ `experts.json` chứ từ văn bản gõ tay trong khối,
    nên nó lệch khỏi `full_v10` ở vài byte ngoài phần tách. Đó là một phần của **cùng một** can
    thiệp: tách một làn thì phải nói cho bên giao việc biết.
    """
    cg = _experts_raw(config)
    if not _DONG_DEM.search(khoi) or not _BANG_CG.search(khoi):
        # Khối đã đổi hình dạng mà hàm này không đổi theo. Ném chứ trả nguyên văn: trả nguyên văn
        # là một run chạy trót lọt với một chuyên gia agent gốc không biết tên.
        raise PromptError(
            "khối `coordination` không còn dòng đếm chuyên gia hoặc bảng tên như `_va_bang_"
            "chuyen_gia` chờ. Sửa hàm đó cùng lúc với khối, nếu không chuyên gia mới sẽ không "
            "bao giờ được gọi mà không gì báo"
        )
    dem = _SO_DEM.get(len(cg))
    if dem is None:
        raise PromptError(f"chưa có số đếm tiếng Việt cho {len(cg)} chuyên gia")
    bang = "| Tên | Nhóm lỗ hổng |\n|---|---|\n" + "".join(
        f"| `{ten}` | {ky.get('description', '')} |\n" for ten, ky in cg.items()
    )
    khoi = _DONG_DEM.sub(f"{dem} chuyên gia, và tên phải gõ đúng:", khoi, count=1)
    return _BANG_CG.sub(lambda _: bang, khoi, count=1)
