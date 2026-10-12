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


def config_names() -> list[str]:
    return sorted(p.stem for p in CONFIGS_DIR.glob("*.json"))


def load_config(name: str) -> PromptConfig:
    path = CONFIGS_DIR / f"{name}.json"
    if not path.exists():
        co = ", ".join(config_names()) or "không có cấu hình nào"
        raise PromptError(f"không có cấu hình prompt tên {name!r}. Đang có: {co}")
    raw = json.loads(path.read_text(encoding="utf-8"))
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
    return PromptConfig(
        name=str(raw.get("name", name)),
        description=str(raw.get("description", "")),
        blocks=tuple(str(b) for b in blocks),
        skills=tuple(str(s) for s in raw.get("skills", [])),
        use_frameworks=khai_frameworks,
        use_tools=khai_tools,
    )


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


def _experts_raw() -> dict[str, Any]:
    raw = json.loads(EXPERTS_FILE.read_text(encoding="utf-8"))
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def expert_names() -> list[str]:
    """Tên các subagent chuyên gia, theo thứ tự khai trong `prompts/experts.json`.

    Giữ thứ tự khai chứ không sắp chữ cái: thứ tự đó vào bảng trong khối prompt `coordination`
    và vào golden file, nên sắp lại là đổi prompt.
    """
    return list(_experts_raw())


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
    cg = _experts_raw()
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
        parts.append(khoi)

    # Skill nạp **theo cấu hình đã khai trước**, không theo lựa chọn của model lúc chạy.
    # Đây là mục 9 của `docs/DIVERGENCE.md`: Strix có `load_skill` cho model tự quyết, ta
    # không chép. Nạp động làm nội dung context phụ thuộc lựa chọn của model, nên hai run
    # cùng cấu hình có prompt khác nhau, golden file mất nghĩa, và mục 5.3 hết ablation
    # được. Chính mục 9 cũng ghi sẵn cách chữa khi prompt phình, và cách chữa đó là đây.
    for name in resolve_skills(config, frameworks):
        # Tên có thể mang thư mục con, ví dụ `frameworks/flask_connexion`. Giữ cấu trúc thư
        # mục giống `vendor/strix/strix/skills/` để phần "cái gì kế thừa, cái gì tự làm" của
        # luận văn đối chiếu được từng thư mục một.
        path = SKILLS_DIR / f"{name}.md"
        if not path.exists() or SKILLS_DIR not in path.resolve().parents:
            co = ", ".join(skill_names())
            raise PromptError(f"không có skill tên {name!r}. Đang có: {co}")
        khoi = strip_comments(path.read_text(encoding="utf-8"))
        if not khoi:
            raise PromptError(f"skill {name!r} rỗng sau khi gỡ chú thích")
        parts.append(khoi)

    return SEPARATOR.join(parts) + "\n"
