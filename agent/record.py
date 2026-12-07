"""Sổ ghi kết quả một run: `findings.json`, `run.json`, và `poc/`.

Ghi **ngay sau mỗi finding**, không đợi cuối run. Một run đo tốn hạn mức của nhóm và có thể
chạy 40 phút, nên một lần backend timeout hoặc một lần Ctrl-C là mất sạch nếu chỉ ghi ở
cuối. Strix ghi lại toàn bộ artifact sau mỗi lần add, xem
`vendor/strix/strix/report/state.py:414` và `:523-529`.

Mọi lần ghi đều qua file tạm rồi đổi tên. Lấy từ `atomic_write_text` của
`vendor/strix/strix/report/writer.py:201`, và cùng lý do: người đọc không bao giờ được thấy
một file nửa vời khi run bị kill.

`run.json` mang cờ `complete`, và nó nói về **đường thoát**: nó đặt từ `stop_reason == "done"`,
hết. **Nó không nói gì về độ phủ**, và bản trước của đoạn này nói ngược lại, nguyên văn: "Không có
cờ đó thì độ phủ của một run bị cắt giữa đường được đặt cạnh độ phủ của một run hoàn tất". Sai, và
sai về phía lạc quan. Đo trên 15 run ngày 05/10/2026: mọi run `done` đều `complete=true` trong khi
độ phủ thao tác là 93,2 phần trăm, và chưa run nào chạm trần nào. Độ phủ là `do_phu_thao_tac` cùng
`do_phu_tham_so`, và từ 05/10/2026 chúng có mặt trong `run.json` chứ chỉ trong `coverage.json`,
để không ai phải vay cờ `complete` làm việc của chúng.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from agent.doi_chieu import ROOT as ROOT_AGENT
from agent.doi_chieu import ghep_so_voi_transcript
from backends.base import SuKienTask, ToolCall, ToolResult, Turn, Usage
from proxy.store import EvidenceStore
from tools.finding import Finding, poc_bodies, poc_http, poc_script
from tools.registry import MAX_ARG_LOG

ROOT = Path(__file__).resolve().parent.parent

# Các gói mang **hành vi** của agent. Chỉ bốn gói này, cố ý:
#
# - `agent/`, `backends/`, `tools/`, `proxy/` quyết định agent làm gì và kho bằng chứng ghi gì
# - `prompts/` và `skills/` **không** ở đây, vì `prompt_sha256` cộng `task_sha256` đã ghim chúng
#   chính xác hơn: chúng ghim đúng chuỗi đã gửi lên, không phải file trên đĩa
# - `sandbox/` **ở đây từ 05/10/2026**, một lượt review context sạch bắt được chỗ thiếu. Bản đầu
#   bỏ nó, mà `sandbox/supervisor.py` quyết `--cap-drop`, rootfs chỉ đọc, mạng `--internal` và
#   `host_address`, tức nó đổi **agent làm được gì trong run**, đúng tiêu chí mà bốn gói kia được
#   chọn theo. Thiếu nó thì sửa một dòng cách ly mà hai run vẫn khai cùng vân tay
# - `eval/` và `scripts/` không ở đây, vì chúng chạy **sau** run và không đổi hành vi của nó. Một
#   bản sửa bộ chấm không làm run cũ hết so được, nó làm **điểm** của run cũ phải tính lại, và đó
#   là chuyện khác
# - `tests/` không ở đây vì lý do hiển nhiên
_GOI_HANH_VI = ("agent", "backends", "tools", "proxy", "sandbox")

# File **không phải `.py`** nhưng mang hành vi của agent, nên chúng phải vào vân tay.
#
# **Vì sao danh sách này tồn tại, 19/10/2026.** Người học hỏi *"lô kia là chạy bản mới đã đổi
# sandbox chưa"*, và tôi **không trả lời được bằng vân tay**: `van_tay_code` chỉ băm `*.py`, nên
# `sandbox/Dockerfile` không vào `code_sha256` dù `sandbox` nằm trong `_GOI_HANH_VI`. Hai run cùng
# mã Python mà một chạy `python:3.12-slim` và một chạy Kali có **cùng** vân tay.
#
# Đó là lỗ hở nặng, vì ảnh sandbox là một đầu vào hành vi mạnh: lô 18/10/2026 đổi ảnh và thêm
# `john`, `sqlmap`, `nuclei`, `ffuf`, `/usr/share/wordlists/`. Và `eval/ma_tran.BAT_BIEN_GIUA_O`
# so `code_sha256` giữa các ô, nên không có nó thì hai ô chạy hai ảnh trộn được vào một bảng mà cờ
# bất biến **không kêu**. Xem mục `[VỠ]` ngày 19/10/2026 trong `DECISIONS.md`.
#
# Khai tường minh chứ glob mọi file: một glob sẽ hút cả `__pycache__`, cả file tạm, và cả
# `sandbox/certs/` vốn sinh ra khác nhau ở từng máy nên nó làm hai máy cùng cây khai hai vân tay.
_FILE_HANH_VI_KHAC = ("sandbox/Dockerfile",)


def van_tay_code(goc: Path | None = None) -> str:
    """Vân tay sha256 của mã nguồn mang hành vi của agent.

    Vì sao `run.json` cần nó. `prompt_sha256` và `task_sha256` ghim hai đầu vào **chữ** của một
    run, nhưng không trường nào nói **code nào** đã chạy, nên hai run trước và sau một lần sửa
    `tools/finding.py` có `run.json` giống hệt nhau ở mọi trường. Ma trận 36 run của tuần 6-8 chạy
    trong nhiều giờ và nằm cạnh việc sửa harness, nên đó là chỗ hai bản code trộn vào một bảng mà
    không ai thấy.

    Chuyện này đã cháy một lần theo đúng hình dạng đó, `docs/CONFORMANCE.md` mục 1 nguyên văn:
    "Các run đó **không có** `task_sha256` nên không hồi tố được". Cột này là cùng bài học áp cho
    code thay cho chữ, và nó là dạng kiểm được bằng máy của ô "Khoá code" ở `docs/PLAN.md:472`.

    Đã tra Strix trước khi viết: `run.json` của nó ghi `scan_mode`, `user_instruction`,
    `llm_usage` và `status`, **không** ghi phiên bản code nào. Lệnh tra tái lập được, chạy trên
    bank số liệu của người học:

        jq 'keys' <thư-mục-run-cua-strix>/run.json

    Strix không cần nó vì nó là tool thương mại chạy một lần cho một khách, còn đây là thí nghiệm
    có đối chứng với 36 ô phải cùng điều kiện. Đúng loại 1 mục "Phản biện Strix" của `CLAUDE.md`.

    Đường dẫn vào vân tay cùng với nội dung, cùng lý lẽ với `scripts/chay_va_ghi.van_tay`: chỉ hash
    nội dung thì gỡ một file rồi thêm một file khác cùng nội dung sẽ không lệch.
    """
    thu_muc = goc if goc is not None else ROOT
    h = hashlib.sha256()
    duong_dan: list[Path] = []
    for goi in _GOI_HANH_VI:
        d = thu_muc / goi
        if not d.is_dir():
            continue
        # `__pycache__` bị loại. Lý do đo được: mục `[VỠ]` ngày 01/10/2026 về `scripts/dot_bien.py`
        # cho thấy Python nhận lại bytecode của bản đã sửa, nên `__pycache__` lệch mà mã nguồn thì
        # không. Để nó vào vân tay thì hai run cùng code khai hai vân tay khác nhau.
        duong_dan += [p for p in d.rglob("*.py") if "__pycache__" not in p.parts]
    # Cộng các file hành vi không phải `.py`. Thiếu một file trong danh sách thì **ném**, không bỏ
    # qua im lặng: một tên gõ sai làm vân tay thu hẹp phạm vi mà không ai thấy, đúng hình dạng mà
    # `tests/test_chung_nhan.py::test_moi_file_theo_doi_con_ton_tai` tồn tại để chống.
    for ten in _FILE_HANH_VI_KHAC:
        f = thu_muc / ten
        if not f.is_file():
            raise FileNotFoundError(f"file hành vi khai trong `_FILE_HANH_VI_KHAC` không có: {ten}")
        duong_dan.append(f)
    for p in sorted(duong_dan, key=lambda x: x.relative_to(thu_muc).as_posix()):
        h.update(p.relative_to(thu_muc).as_posix().encode())
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def van_tay_chuyen_gia() -> str:
    r"""Vân tay sha256 của `prompts/experts.json`, tức phân hoạch skill giữa bốn chuyên gia.

    **Vì sao `van_tay_code` không phủ được chỗ này, đo 06/10/2026.** `van_tay_code` chỉ hash
    `*.py` trong năm gói hành vi, nên `prompts/` nằm ngoài nó, và chú thích ở đó khai lý do là
    "`prompt_sha256` cộng `task_sha256` đã ghim chúng chính xác hơn". Câu đó **đúng cho agent
    gốc, sai cho chuyên gia**: `prompt_sha256` băm prompt của agent gốc, còn prompt của mỗi
    chuyên gia dựng từ `prompts/experts.json` qua `tools.prompt.load_expert` và không được băm ở
    đâu cả.

    Đo được: chuyển `race_conditions` từ chuyên gia này sang chuyên gia khác thì `prompt_sha256`
    **GIỐNG** và `code_sha256` **GIỐNG**, nên hai ô ma trận ở hai bên lần đổi đó được
    `eval/ma_tran.lech_giua_cac_o` coi là cùng điều kiện.

    Một lớp đỡ đã có và phải nói ra: bốn file `tests/golden/full__*.txt` đỏ trong `make check` nếu
    phân hoạch đổi mà không chạy `make golden`. Nên trôi **trong repo** thì bắt được, còn chỗ lọt
    là ở **mức run**, và đó đúng là chỗ trường này vá.

    Hash nội dung đã chuẩn hoá qua `json.dumps(sort_keys=True)` chứ không hash byte thô, vì đổi
    thứ tự khoá hoặc thêm một dấu cách không đổi phân hoạch, và một vân tay nổ vì khoảng trắng
    thì người ta sẽ bỏ qua nó.

    **Tra Strix, kết luận là KHÔNG CÓ GÌ ĐỂ CHÉP.** Hai lệnh tái lập được:

        grep -rn 'hashlib\|sha256' vendor/strix/strix/ --include='*.py' | grep -v test
        grep -rln 'agent_config\|agents.yaml\|AgentDefinition' vendor/strix/strix/

    Lệnh đầu ra `config/codex.py:169` cho PKCE của OAuth và `interface/cloud/source_scan.py` cho một
    digest phê duyệt, **không chỗ nào** băm cấu hình agent. Lệnh thứ hai ra 0 file.

    Cùng lý do với `van_tay_code`, đã ghi ở đó: Strix là tool thương mại chạy một lần cho một khách,
    còn đây là thí nghiệm có đối chứng mà các ô phải cùng điều kiện. Loại 1 mục "Phản biện Strix".
    """
    from tools.prompt import EXPERTS_FILE

    raw = json.loads(EXPERTS_FILE.read_text(encoding="utf-8"))
    chuan = json.dumps(raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(chuan.encode("utf-8")).hexdigest()


def _phien_ban_sdk() -> str:
    """Phiên bản `claude-agent-sdk` đang cài. `khong_ro` khi không đọc được.

    Dòng `Q-05` của `docs/SOAT_STRIX.md`: `pyproject.toml` ghim mở `>=0.2`, mà vòng lặp agent và
    tầng tool nằm trong thư viện đó chứ trong repo này. Nên hai ô chạy cách nhau một lần
    `uv pip install` có thể chạy hai vòng lặp khác nhau, và `run.json` của chúng giống hệt nhau.
    Đo 06/10/2026: **0** trên 21 run có trường này.

    Trả `khong_ro` thay vì ném, vì backend `scripted` chạy được mà không cần gói đó, và một phép
    kiểm không nên đòi cài SDK thật. Nhưng `khong_ro` **không** lẫn với một phiên bản thật, nên
    `lech_giua_cac_o` vẫn nổ nếu một ô có và một ô không.
    """
    try:
        from importlib.metadata import version

        return version("claude-agent-sdk")
    except Exception:
        return "khong_ro"


@dataclass(frozen=True, slots=True)
class RunMeta:
    """Thứ cần để dựng lại một run. Plan đòi cả hash prompt, vì prompt là biến độc lập."""

    run_id: str
    app: str
    spec_path: str
    config_name: str
    prompt_sha256: str
    # Băm của **câu giao việc**, tức `agent/runner._task`, không phải của system prompt.
    #
    # Vì sao cần, 04/10/2026. `prompt_sha256` chỉ băm `system_prompt`, còn câu giao việc đi
    # thẳng vào `query(prompt=task)` và **không được băm ở đâu cả**. Nó là thứ model đọc, nó
    # đổi theo mã nguồn, và nó là một đầu vào của mọi run. Nên trước hôm nay: sửa một chữ trong
    # `_task` làm hai run không còn so được với nhau, trong khi `run.json` của chúng **giống hệt
    # nhau**. Đúng hình dạng mà `backends/sdk_options.build_options` gọi là "biến độc lập bị đổi
    # mà sổ kết quả không biết", và lần đó plan đã liệt nó vào bốn dòng bắt buộc.
    #
    # Lộ ra khi thêm tool `resource_graph` cùng ngày: để agent biết tool đó tồn tại thì phải sửa
    # `_task`, và lúc định sửa mới thấy không có gì ghi lại chuyện đã sửa.
    task_sha256: str
    # Run này được **tính tiền** theo đường nào: `subscription` hoặc `api_key`.
    #
    # Vì sao nó là một dòng của sổ kết quả, 05/10/2026. `Usage.cost_usd` đọc từ
    # `ResultMessage.total_cost_usd`, và nghĩa của con số đó **đổi theo đường tính tiền**: trên
    # gói Max nó là ước lượng phía client, tức một đơn vị đo mức tiêu hạn mức chứ không phải
    # tiền phải trả; trên tín dụng API thì nó là tiền thật. Mục `[VỠ]` ngày 01/10/2026 đã phải
    # viết một đoạn riêng để giải thích chuyện đó, và nó vẫn bị đọc sai một lần trong phiên
    # 05/10/2026.
    #
    # Và cả hai đường đều **nằm trong plan**: `docs/PLAN.md:521` có đường lùi "xấu nhất là tiêu
    # 50-150 đô tín dụng API ở tuần 8". Nên đây không phải một chỗ cấm, nó là một biến phải khai.
    #
    # Nguồn của luật này: `lessons/strix-02.html` mục "Mười bốn biến môi trường không có cờ",
    # nguyên văn: "Claude Code ưu tiên biến `ANTHROPIC_API_KEY` cao hơn subscription, nên một
    # biến sót lại trong shell profile sẽ âm thầm đổi cách mọi phiên sau được tính tiền". Chữ
    # **âm thầm** là chỗ đáng sợ: không có gì trong `run.json` nói hai run được tính tiền theo
    # hai đường khác nhau, nên hai con số `cost_usd` khác đơn vị sẽ nằm cạnh nhau trong cùng một
    # bảng.
    tinh_tien: str
    model: str
    backend: str
    max_requests: int
    max_concurrent_subagents: int
    # Ba trần của một run. Chúng là biến độc lập của mục 5.2 nên phải nằm trong sổ kết quả,
    # không được để trong thân hàm.
    # Vân tay mã nguồn mang hành vi. Xem `van_tay_code` cho lý do và phạm vi.
    #
    # Mặc định **tính luôn** chứ không để `None`: một trường mặc định rỗng thì một run
    # quên đặt nó sẽ khai "không biết code nào" mà vẫn chạy, và đó đúng là trạng thái mà
    # cột này tồn tại để loại bỏ.
    code_sha256: str = field(default_factory=van_tay_code)
    max_turns: int = 200
    max_tool_calls: int = 600
    with_shell: bool = True
    # Run này có đưa sổ tool cho model hay không. Đọc từ `PromptConfig.use_tools`, tức từ trục cấu
    # hình. Là biến độc lập của mục kiểm chứng 3 nên nó **phải** nằm trong sổ kết quả: thiếu nó thì
    # một run của cấu hình `no_tools` và một run của `full` trông giống nhau trong `run.json`, và
    # không ai phân biệt được "agent đoán" với "agent dò".
    with_tools: bool = True
    # Run này có chạy verifier replay và validator judge sau khi kết thúc hay không.
    #
    # **Cả hai là biến độc lập và cả hai đang thiếu khỏi sổ, phát hiện 05/10/2026.** Mục kiểm
    # chứng 8 đòi "so số finding `verified`", mà nhãn `verified` **chỉ tồn tại** khi replay chạy.
    # Nên hai run khác nhau ở chỗ có replay hay không thì một bên có cột đó và một bên không, và
    # `run.json` trước hôm nay không nói được bên nào là bên nào.
    #
    # `validator_judge` cùng lý lẽ: nó thêm một lượt model mỗi finding, tức nó đổi `cost_usd` và
    # đổi `tokens`, mà cả hai là cột của đề cương mục 5.2.
    verifier_replay: bool = False
    # Run này có chạy lại `poc/<id>.sh` của một finding ngay sau run hay không, tức mục kiểm
    # chứng 11. Cờ đó **gửi lại request thật** nên nó đổi trạng thái mục tiêu, và hai run khác
    # nhau ở nó thì không so được với nhau. Xem `RunConfig.tai_hien`.
    tai_hien: bool = False
    # Run này có giữ bearer token nguyên văn trong `identities.json` hay không. Nó **đổi nội dung
    # một artifact của run**, nên nó phải nằm trong sổ: một thư mục run còn token mà `run.json`
    # không nói thì không ai biết để khử trước khi đưa vào phụ lục.
    giu_token: bool = False
    # Chế độ rào chắn phá huỷ của run, `proxy/pha_huy.py`. Mục 407 `DECISIONS.md`.
    pha_huy: str = "chan"
    # Số chuyên gia mà cấu hình này nạp. `0` khi cấu hình không mang khối `coordination`.
    so_chuyen_gia: int = 0
    validator_judge: bool = False
    # Danh sách skill **thực sự** nạp vào prompt, gồm cả skill framework của app. Không suy
    # lại được từ `config_name` một mình, vì skill framework đến từ `configs/<app>.yaml`. Thiếu
    # trường này thì hai run cùng `config_name` mà khác app không giải thích được vì sao prompt
    # khác hash.
    skills: tuple[str, ...] = ()
    # Mã trạng thái nào kích hoạt làm mới token. Là biến độc lập vì nó đổi **số request** của
    # một run: mỗi lần làm mới tốn một request đăng nhập cộng một lần gửi lại.
    refresh_on: tuple[int, ...] = (401,)
    # Ba trường dưới đây cùng một hình dạng với `Q-05`: một biến đổi được hành vi của run mà sổ
    # kết quả không ghi, nên `eval/ma_tran.BAT_BIEN_GIUA_O` không có gì để so. Xem
    # `tests/test_bien_doc_lap_vao_so.py` cho ba số đo.
    claude_agent_sdk_version: str = field(default_factory=_phien_ban_sdk)
    # Trần dự trữ ngân sách. Mặc định `0.0` ở mọi run nên nó **chưa** gây lỗi, và nói ra điều đó
    # thay vì khai nó là một chỗ đã hỏng. Chỗ hỏng thật là ngày nó được bật cho một ô: `BudgetPlan`
    # dùng nó ở `explore_limit` chứ ở `max_requests`, nên `max_requests` vẫn in cùng một số ở cả
    # hai ô. `agent/runner.py:174` tự xếp nó cùng nhóm với `max_turns` và `model`.
    reserve: float = 0.0
    van_tay_chuyen_gia: str = field(default_factory=van_tay_chuyen_gia)
    started_at: float = field(default_factory=time.time)
    # Cờ harness của cấu hình prompt (cửa gác, cửa chốt, luật B, hệ số ngân sách) cộng hai danh sách
    # chặn của proxy. Thêm 02/12/2026 sau lượt critic mục 427: meta của `ai_tran_cuoi` và
    # `minimal_cuoi` trước đó chỉ khác nhau ở `config_name`, nên đọc `run.json` không biết ô nào
    # chạy với cửa gác tắt. Không vào `eval/ma_tran.BAT_BIEN_GIUA_O`, vì hai ô so sánh **cố ý** khác
    # nhau ở đây.
    harness: dict[str, Any] = field(default_factory=dict)

    @property
    def max_turns_tong_hieu_dung(self) -> int:
        """Trần lượt **thật** của cả run: `max_turns` nhân số vòng lặp agent.

        **Vì sao trường này tồn tại, đo 06/10/2026.** `backends/sdk_options.py:105` truyền
        `maxTurns=max_turns` vào **từng** `AgentDefinition`, và `:228` truyền đúng con số đó cho
        agent gốc. Nên `max_turns=300` với 4 chuyên gia là trần 1500, không phải 300. Đo trên
        `runs/20261005-crapi-full`: 119 lượt agent gốc cộng 714 lượt subagent bằng **833**, dưới
        một trường ghi là 300.

        `max_turns` là một **biến độc lập của đề cương mục 5.2**, nên một người đọc `run.json`
        tưởng 300 là trần của cả run sẽ đọc sai một biến.

        **Không đổi cách truyền trần, và đó là một phản biện có chủ ý.** Trần mỗi agent là cách
        SDK làm việc: mỗi subagent có vòng lặp riêng trong tiến trình CLI nên harness không cưỡng
        chế được một trần dùng chung mà không tự viết lại phần đó. Và đổi nó là **đổi đối tượng
        đo** giữa các run. Cái sai nằm ở chỗ ghi, không ở trần.
        """
        return self.max_turns * (1 + self.so_chuyen_gia)


def prompt_hash(prompt: str) -> str:
    """Hash của prompt đã lắp. Hai run cùng cấu hình phải cho cùng hash.

    Đây là chỗ bắt được khối prompt bị rò: hash đổi mà cấu hình không đổi nghĩa là có gì
    khác, và golden file ở mục kiểm chứng 5 đã lỡ không bắt được.
    """
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


def _doi_so_an_toan(arguments: dict[str, Any]) -> dict[str, Any]:
    """Đối số serialize được, một kiểu lạ chỉ hỏng một trường.

    Cùng lý lẽ với `tools.registry._doi_so_cho_so`.
    """
    ra: dict[str, Any] = {}
    for ten, gia_tri in arguments.items():
        try:
            json.dumps(gia_tri, allow_nan=False)
        except (TypeError, ValueError):
            ra[ten] = repr(gia_tri)
        else:
            ra[ten] = gia_tri
    return ra


class RunRecord:
    def __init__(self, directory: str | Path, meta: RunMeta) -> None:
        self.dir = Path(directory)
        self.poc_dir = self.dir / "poc"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.poc_dir.mkdir(exist_ok=True)
        self._meta = meta
        self._findings: list[Finding] = []
        # Bảng tên danh tính sang username, do `agent/runner.py` đặt sau khi dựng
        # `IdentityManager`. Rỗng thì `poc_script` không cảnh báo, và đó là mặc định an toàn cho
        # mọi phép kiểm gọi `RunRecord` mà không có danh tính.
        self.danh_tinh: dict[str, str] = {}
        self._usage = Usage()
        # "dang_chay" chứ không "error": xem chú thích của `StopReason` ở `backends/base.py`.
        # `runner` đặt lại giá trị thật trong khối `finally`, kể cả khi backend ném.
        self._stop_reason = "dang_chay"
        self._complete = False
        # Độ phủ, điền bởi `luu_do_phu`. `None` tới lúc đó, và `None` nghĩa là **chưa đo**.
        self._do_phu_thao_tac: float | None = None
        self._do_phu_tham_so: float | None = None
        self._notes: list[str] = []
        # Các lần bộ canh khởi động lại mục tiêu giữa run, `None` nghĩa là bộ canh không bật.
        # Phân biệt hai thứ đó vì "0 lần" là đã canh và sạch. Xem `agent/canh_muc_tieu.py`.
        self._hoi_sinh: list[dict[str, Any]] | None = None
        # Các lần cửa chốt chặn agent gốc dừng, `None` nghĩa là cửa không được nối.
        self._cua_chot: dict[str, Any] | None = None
        # Sổ tool call, ghi thành `tool_calls.jsonl` chứ không vào `run.json`. Hai lý do: một run
        # có hàng trăm lượt nên nó làm `run.json` không đọc được bằng mắt, và ghi nối từng dòng thì
        # một lần kill giữa run vẫn giữ được phần đã ghi, khác `run.json` vốn viết lại cả file.
        self.tool_log = self.dir / "tool_calls.jsonl"
        self._so_tool_call = 0
        self._so_luot_da_ghi = 0
        # Để `ghi_loi_goi_ngoai_so` biết dòng nào đã có, và để nó là phép không đổi.
        self._call_id_da_ghi: set[str] = set()
        # Bộ in tiến độ, `agent/tien_do.TienDo` hoặc `None`. `agent/runner.py` đặt nó sau khi dựng.
        # **Chỉ gọi, không đọc gì từ nó**, và nó không được đi tiếp tới `Registry`, backend hay một
        # tool nào: xem docstring `agent/tien_do.py` về vì sao, và
        # `tests/test_tien_do.py::TestKhongLotVaoContext` khoá chuyện đó.
        self.tien_do: Any = None
        self.flush()

    # ghi

    def add_finding(self, finding: Finding, evidence: EvidenceStore) -> None:
        """Thêm một finding, ghi lại findings.json và sinh PoC ngay."""
        self._findings.append(finding)
        self._write_poc(finding, evidence)
        self.flush()
        # Soi `vulnerability_found_callback` của Strix, `interface/cli.py:108-128`: in **ngay** lúc
        # một finding được nộp. Đặt sau `flush()` nên dòng in ra nghĩa là finding đã trên đĩa.
        if self.tien_do is not None:
            self.tien_do.finding(
                str(getattr(finding, "id", "?")),
                str(getattr(finding, "vuln_class", "?")),
                str(getattr(finding, "title", "")),
            )

    def add_tool_call(self, dong: dict[str, Any]) -> None:
        """Ghi một dòng sổ tool call. Nhận đúng thứ `Registry` observer đưa ra.

        Ghi nối ngay, không đợi cuối run. Cùng lý do với `add_finding`: một lần kill hoặc OOM ở phút
        39 là mất sạch một run tốn hạn mức của nhóm.

        **Không** gọi `flush()`, vì `run.json` không đổi theo từng lời gọi tool và viết lại cả file
        vài trăm lần là tốn vô ích. Con số tổng vào `run.json` ở `flush()` kế tiếp.
        """
        self._so_tool_call += 1
        ma = dong.get("call_id")
        if isinstance(ma, str):
            self._call_id_da_ghi.add(ma)
        # **`ts` là lúc GHI DÒNG, không phải lúc gọi tool.** Với lời gọi đi qua `Registry` thì hai
        # mốc đó gần nhau, nhưng với dòng mang `khong_toi_registry` thì không: chúng được
        # `ghi_loi_goi_ngoai_so` ghi một lượt **sau khi run kết thúc**, nên `ts` của chúng bằng
        # `ts` của dòng cuối cùng trước đó.
        #
        # Ghi ra đây vì chỗ này đã đọc sai một lần, 05/10/2026: 5 dòng `Agent` của
        # `runs/20261005-full-p1` nằm ở vị trí 194 tới 198 trên 199 dòng với `ts` bằng nhau tới
        # từng mili giây, và tôi đọc nó thành "agent gốc gọi 5 chuyên gia trong cùng một lượt" rồi
        # dùng chính kết luận đó để loại một giả thuyết. Xem mục `[VỠ]` ngày 05/10/2026 về lời gọi
        # `Agent` hỏng. Sổ **không** giữ được thứ tự của loại dòng này so với các dòng khác.
        dong = {"ts": round(time.time(), 3), **dong}
        with self.tool_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(dong, ensure_ascii=False, allow_nan=False) + "\n")
        if self.tien_do is not None:
            self.tien_do.loi_goi_tool(str(dong.get("ten") or dong.get("name") or "?"))

    def _doc_so(self) -> list[dict[str, Any]]:
        """Đọc sổ tool call từ đĩa, bỏ qua dòng hỏng.

        Đọc từ đĩa chứ không giữ trong bộ nhớ, vì sổ là thứ có thật trên đĩa và hai phép đối
        chiếu dưới đây phải làm việc trên đúng thứ đó.
        """
        if not self.tool_log.exists():
            return []
        ra: list[dict[str, Any]] = []
        for raw in self.tool_log.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            try:
                d = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(d, dict):
                ra.append(d)
        return ra

    def ghi_loi_goi_ngoai_so(self, turns: Sequence[Turn]) -> None:
        """Ghi những lời gọi tool **không đi qua `Registry`**, đọc từ transcript của backend.

        Vì sao cần, đo trên phép thăm dò mục kiểm chứng 3 ngày 01/10/2026: cấu hình `no_tools`
        đặt `allowed_tools=[]`, nên model vẫn thử gọi tool mà SDK từ chối **trước khi** lời gọi
        tới `Registry.call`. Hệ quả là `run.json` khai `tool_calls: 16` trong khi
        `tool_calls.jsonl` không được tạo ra, tức hiện vật tự mâu thuẫn và 16 lần thử đó vô hình.

        Chúng vô hình đúng ở chỗ cần chúng nhất. Mục kiểm chứng 3 hỏi agent **có thử** khai
        finding khi không có bằng chứng hay không, và không có những dòng này thì kết luận "0
        finding" không tách được "model biết là không chứng minh được nên không khai" khỏi "model
        không nghĩ ra gì".

        **Đi qua `agent.doi_chieu` từ 04/10/2026, không còn so bằng `call_id` một mình.** Bản
        trước so `c.id in self._call_id_da_ghi`, mà với backend `agent_sdk` thì hai bên dùng hai
        không gian id khác nhau nên **không id nào trùng**, và nó ghi đôi toàn bộ transcript. Đo
        trên `runs/muc9b`: sổ 332 dòng cho 163 lời gọi thật, mỗi lời gọi hai dòng, một dòng mang
        tên trần của `Registry` và một dòng mang tên đã gắn tiền tố MCP. Xem mục `[VỠ]` ngày
        04/10/2026 trong `DECISIONS.md`.

        Gọi một lần sau khi run kết thúc. Vẫn là phép không đổi: dòng ghi bù mang chính id của
        transcript, nên lượt khớp theo id của lần gọi sau nhận ra nó ngay.

        **Nhận `Sequence` chứ không `Iterable`, siết ngày 04/10/2026.** Thân hàm duyệt `turns`
        **hai lượt**, một lượt trong `ghep_so_voi_transcript` và một lượt dựng bảng kết quả, nên
        một iterator dùng một lần làm lượt hai rỗng. Hệ quả là mọi dòng ghi bù lại mang
        `is_error: True` và `result_len: 0`, tức đúng cái bug mà hàm này vừa sửa sống lại. Hiện
        không nổ vì `RunResult.transcript` là `list`, nhưng chữ ký cũ cho phép nó nổ. Một lượt
        review context sạch cùng ngày tìm ra.
        """
        ghep = ghep_so_voi_transcript(self._doc_so(), turns)
        if not ghep.chua_vao_so:
            return
        # Kết quả thật của lời gọi, nếu transcript có. Bản trước ghi cứng `is_error: True` với lý
        # lẽ "tool không chạy nên nó là lỗi", và lý lẽ đó đúng cho lời gọi bị SDK chặn nhưng sai
        # cho mọi lời gọi khác lọt vào đây. Trên `runs/muc9b` nó ghi `is_error: true` cho ba lời
        # gọi `spec_operations` của subagent **đã chạy xong và thành công**, tức sổ khai sai về
        # một chuyện đo được.
        ket_qua: dict[str, ToolResult] = {}
        for t in turns:
            for r in t.results:
                ket_qua[r.call_id] = r
        for c in ghep.chua_vao_so:
            kq = ket_qua.get(c.id)
            self.add_tool_call(
                {
                    "call_id": c.id,
                    "name": c.name,
                    "arguments": _doi_so_an_toan(c.arguments),
                    "is_error": bool(kq.is_error) if kq is not None else True,
                    "result_len": len(kq.content) if kq is not None else 0,
                    # Lý do hỏng, cùng trần và cùng tên trường với `Registry.call`. Chỉ lưu khi
                    # **có** kết quả và kết quả đó hỏng, vì `kq is None` nghĩa là SDK chặn lời gọi
                    # trước khi nó chạy, và một `error_text` rỗng ở đó đọc thành "đã chạy và trả
                    # về chuỗi rỗng".
                    #
                    # Vì sao nhánh này cần, đo 05/10/2026: `Registry` lưu `error_text` từ
                    # 01/10/2026 nhưng nhánh này thì không, nên sổ có hai hạng dòng lỗi.
                    # `runs/20261005-full-p1` và `runs/20261005-r-p1` mỗi run 9 trên 10 dòng lỗi
                    # có lý do, và dòng thiếu là `Agent` ở cả hai. `Agent` là built-in nên nó
                    # **không bao giờ** qua `Registry`, tức mọi lần nó hỏng thì lý do mất hẳn, và
                    # nó đã hỏng ở đúng hai run song song 1 mà mục kiểm chứng 8 đem so.
                    **(
                        {"error_text": kq.content[:MAX_ARG_LOG]}
                        if kq is not None and kq.is_error
                        else {}
                    ),
                    "ms": 0,
                    # Khác hẳn một dòng chạy rồi hỏng: tool **không chạy**. Đánh dấu rõ, vì
                    # gộp hai loại lại thì số "lời gọi hỏng" nói sai chuyện gì đã xảy ra.
                    "khong_toi_registry": True,
                }
            )

    def _dong_transcript(self, t: Turn) -> str:
        """Một dòng `transcript.jsonl`. Dùng chung cho đường tăng dần và đường cuối run.

        Dòng `S-20` của `docs/SOAT_STRIX.md`: hai đường ghi cùng một file thì chúng phải dùng
        **cùng** một phép tuần tự hoá, không thì một dòng ghi lúc đang chạy và một dòng ghi lúc kết
        thúc có hình dạng khác nhau và không ai đọc nối được.
        """
        return json.dumps(
            {
                "agent_id": t.agent_id,
                "text": t.text,
                "calls": [
                    {"id": c.id, "name": c.name, "arguments": _doi_so_an_toan(c.arguments)}
                    for c in t.calls
                ],
                "results": [
                    {"call_id": r.call_id, "is_error": r.is_error, "len": len(r.content)}
                    for r in t.results
                ],
            },
            ensure_ascii=False,
            allow_nan=False,
        )

    def ghi_turn_ngay(self, turn: Turn) -> None:
        """Nối **một** lượt vào `transcript.jsonl` ngay khi nó tới.

        Đây là chỗ làm cho lý do chọn `jsonl` mà `luu_transcript` nêu thành đúng. Dòng `S-20`:
        trước 06/10/2026 `transcript.jsonl` được ghi **một lần** lúc kết thúc run, bằng
        `_atomic_text`, và lời gọi đó nằm trong khối `finally` của `agent/runner.py`. Nên một tiến
        trình bị **giết** mất trọn transcript, trong khi `tool_calls.jsonl` thì còn. Bẫy `S-38` đã
        gây ra đúng chuyện đó thật: `timeout 600` giết một run ở phút 10.

        **Mở rồi đóng mỗi lần**, không giữ handle. Chậm hơn, và đó là đúng cái đánh đổi muốn có: một
        handle mở với buffer của Python nghĩa là dòng cuối nằm trong bộ nhớ lúc tiến trình bị giết,
        tức mất đúng phần mà hàm này tồn tại để giữ. Một run có vài trăm lượt nên chi phí không đáng
        kể so với một lượt model.

        Không ném: mất đường tăng dần thì `luu_transcript` cuối run vẫn ghi đủ, còn giết một run vì
        một lần ghi hiện vật hỏng thì tốn hạn mức thật.
        """
        try:
            with (self.dir / "transcript.jsonl").open("a", encoding="utf-8") as f:
                f.write(self._dong_transcript(turn) + "\n")
        except OSError as exc:
            self.note(f"không ghi được transcript tăng dần: {exc}")
        self._so_luot_da_ghi += 1
        if self.tien_do is not None:
            self.tien_do.luot(self._so_luot_da_ghi)

    def luu_transcript(self, turns: Iterable[Turn]) -> None:
        """Ghi transcript của backend ra `transcript.jsonl`, một lượt một dòng.

        Vì sao cần, 01/10/2026: mục 9b trượt vì phép đối chiếu `gan_agent_id` khớp sai, và để thử
        một bản sửa thì phải **chạy lại một run 9 usd**, vì đầu vào của phép đối chiếu đó biến mất
        cùng tiến trình. Lưu nó làm cả lớp bug này gỡ được offline.

        `jsonl` chứ không `json`: một file mảng lớn phải ghi trọn vẹn mới đọc được, còn `jsonl` thì
        một run bị kill vẫn để lại phần đã ghi. Cùng lý do với `tool_calls.jsonl`.

        Đối số đi qua `_doi_so_an_toan` nên một kiểu lạ chỉ hỏng một trường chứ không hỏng cả file.
        """
        dong = [self._dong_transcript(t) for t in turns]
        # Ghi đè nguyên file, kể cả khi `ghi_turn_ngay` đã nối sẵn các dòng. Bản cuối là bản
        # **đúng**: nó có `results`, thứ đường tăng dần không có vì kết quả tool về sau lượt.
        _atomic_text(self.dir / "transcript.jsonl", "\n".join(dong) + "\n" if dong else "")

    def luu_replay(self, evidence: EvidenceStore, http: Any) -> None:
        """Gửi lại cặp đối chứng của mọi finding, ghi `replay.json`.

        Khác `luu_judge` ở một chỗ quyết định: kết quả ở đây là **số đo**, không phải lời khai
        của model. Replay tất định, không có model nào tham gia. `docs/PLAN.md` gọi việc so
        hai cái là "một kết quả đáng viết", nên chúng nằm ở hai file riêng mang hai nhãn nguồn
        riêng chứ trộn vào nhau.

        Bỏ qua finding đã đánh dấu trùng lặp, cùng lý do với judge: nó là bản sao theo khoá
        join, nên gửi lại là tốn hai lần request cho cùng một kết luận.
        """
        from tools.replay import replay_finding

        # **Đếm request mà replay thật sự gửi.** Client của replay có `proxy=None` nên request
        # của nó **không** vào `evidence.sqlite`, và `docs/DIVERGENCE.md` mục 44 biện hộ đúng
        # chuyện đó: replay là một phép đo **sau run**, không phải một lượt thử của agent, và
        # thêm dòng vào kho sau khi finding đã nộp làm mọi phép đếm lại từ kho lệch khỏi
        # `run.json`.
        #
        # Nhưng vế **tải thật** thì chưa ai khai. Đo trên `runs/20261005-r3-p1`: `replay.json`
        # ghi 14 finding đã gửi lại, mỗi cái gửi ít nhất một cặp đối chứng tức 2 request, nên
        # khoảng 28 request thật tới lab không có ở đâu cả. Ba chỗ nó làm một con số sai: chỉ số
        # chi phí của mục 5.2, phép gộp của `eval/ma_tran.py`, và mục kiểm chứng 8 vốn so đúng
        # hai run có `--replay`.
        #
        # Ghi **con số** chứ đưa request vào kho: tải thật cộng lại được mà không chạm kho.
        truoc = getattr(http, "so_lan_gui", None)
        kq = [
            replay_finding(f, evidence, http).to_dict()
            for f in self._findings
            if not f.duplicate_of
        ]
        sau = getattr(http, "so_lan_gui", None)
        so_request = (sau - truoc) if isinstance(truoc, int) and isinstance(sau, int) else None
        self.luu_replay_tu_ket_qua(kq, so_request_da_gui=so_request)

    def luu_replay_tu_ket_qua(
        self, kq: list[dict[str, Any]], *, so_request_da_gui: int | None
    ) -> None:
        """Ghi `replay.json` từ kết quả đã có. Tách ra để phép kiểm không phải gửi request thật."""
        _atomic_json(
            self.dir / "replay.json",
            {
                "nguon": "may_do",
                "so_finding_da_gui_lai": len(kq),
                # `None` khi client không đếm được, chứ **không** 0: 0 nghĩa là "đã đo và không
                # gửi gì", và hai chuyện đó không được viết giống nhau.
                "so_request_da_gui": so_request_da_gui,
                "ket_qua": kq,
            },
        )

    def luu_bao_cao(self) -> None:
        """Ghi `findings.csv` và `report.md`, hai file cuối của bảng "Bộ file xuất ra".

        Ghi ở **cuối run** chứ sau mỗi finding, khác `findings.json`. Lý do khác nhau: một
        finding mất đi là mất hẳn, còn hai file này dựng lại được từ `findings.json` và
        `run.json` bất cứ lúc nào, nên chúng không cần chịu giá ghi lại sau mỗi lần nộp.

        Số trong `report.md` lấy từ `self._run_dict()`, tức đúng cái đi vào `run.json`. Không
        có đường nào cho model viết một con số vào đây, xem `tools/xuat.bao_cao_md`.
        """
        from tools.xuat import bang_csv, bao_cao_md

        d = self._run_dict()
        do_phu = None
        f_do_phu = self.dir / "coverage.json"
        if f_do_phu.exists():
            do_phu = json.loads(f_do_phu.read_text(encoding="utf-8"))
        _atomic_text(self.dir / "findings.csv", bang_csv(self._findings))
        _atomic_text(
            self.dir / "report.md",
            bao_cao_md(d.get("meta", {}), d.get("usage", {}), self._findings, do_phu),
        )

    def luu_judge(self, evidence: EvidenceStore, backend: Any) -> None:
        """Chấm **mọi** finding đã nhận bằng validator judge, ghi `judge.json`.

        Mọi finding chứ không phải finding được chọn: `docs/PLAN.md:123` nói rõ "mọi finding
        phải được kiểm, không phải chỉ những finding mà model nhớ ra là nên kiểm".

        Bỏ qua finding đã bị đánh dấu trùng lặp: nó là bản sao của một finding khác theo khoá
        join, nên chấm nó là trả tiền hai lần cho cùng một kết luận.

        **Không** sửa `findings.json`. Phán quyết của judge là một **lời khai của model** và nó
        đi vào một file riêng mang nhãn nguồn, chứ không trộn vào sổ finding. Trộn vào thì một
        người đọc `findings.json` không phân biệt được trường nào do code ép và trường nào do
        một model thứ hai nói.
        """
        from agent.judge import cham_mot_finding

        pq = [
            cham_mot_finding(f, evidence, backend).to_dict()
            for f in self._findings
            if not f.duplicate_of
        ]
        _atomic_json(
            self.dir / "judge.json",
            {
                "nguon": "model_tu_khai",
                "so_finding_da_cham": len(pq),
                "phan_quyet": pq,
            },
        )

    def luu_tac_dung_phu(self, evidence: EvidenceStore) -> None:
        """Ghi `tac_dung_phu.json`: mọi request có thể đã đổi dữ liệu của mục tiêu, kèm bằng chứng.

        Người học chốt 29/11/2026, mục 407 `DECISIONS.md`: không tự dọn tác dụng phụ, chỉ ghi
        nhận thành một danh sách có bằng chứng tương ứng. Mỗi dòng mang `request_id` của kho, nên
        người vận hành tra được nguyên văn request và response bằng `evidence_response` hoặc báo
        cáo HTML. Cột `pha_huy` khác `None` khi request rơi vào rào chắn phá huỷ.
        """
        rows = evidence.tac_dung_phu()
        ra = {
            "ghi_chu": (
                "Danh sach request co the da doi du lieu cua muc tieu. Cong cu khong tu don. "
                "Tra nguyen van bang request_id trong evidence.sqlite."
            ),
            "so_dong": len(rows),
            "pha_huy_bi_chan": [
                {"request_id": r, "ly_do": ld}
                for r, ld, qd in evidence.pha_huy_rows()
                if qd == "chan"
            ],
            "dong": rows,
        }
        (self.dir / "tac_dung_phu.json").write_text(
            json.dumps(ra, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def luu_do_phu(self, spec: Any, evidence: EvidenceStore) -> None:
        """Ghi `do_phu.json` và `do_phu.md`: ma trận độ phủ của run này.

        Ghi **ở cuối run**, khác `findings.json` vốn ghi sau mỗi finding. Lý do khác nhau: một
        finding mất đi là mất hẳn, còn ma trận dựng lại được từ `evidence.sqlite` bất cứ lúc
        nào, kể cả sau khi run đã chết. Nên nó không cần chịu giá ghi lại sau mỗi request.

        Lớp lỗ hổng lấy từ finding **đã nhận**, tức phần lời khai của model, và
        `eval/do_phu.py` đánh dấu rõ cột đó là `model_tu_khai`.
        """
        from eval.do_phu import dung_ma_tran

        lop: dict[str, tuple[str, ...]] = {}
        for f in self._findings:
            key = getattr(f, "operation_key", None)
            if not key:
                continue
            lop[key] = (*lop.get(key, ()), str(f.vuln_class))
        m = dung_ma_tran(spec, evidence, {k: tuple(dict.fromkeys(v)) for k, v in lop.items()})
        # Tên file theo đúng bảng "Bộ file xuất ra" của `docs/PLAN.md`, dòng `coverage.json`.
        # Bản trước đặt `do_phu.json`, và tên đó không sai về nội dung nhưng ai tra theo plan
        # sẽ không tìm thấy gì. Giữ bản markdown tên tiếng Việt vì plan không đặt tên cho nó.
        # **Nhãn `phan_loai_lop` của dòng `W-44` KHÔNG nằm ở đây, và lý do là một luật của repo.**
        #
        # Một lượt review context sạch ngày 06/10/2026 nêu đúng rằng `phan_loai_lop` chưa có người
        # gọi nào trong code sản phẩm, nên năm nhãn của nó không xuất hiện trong hiện vật nào.
        # Tôi thử nối nó vào đây và phép kiểm `test_duong_san_pham_khong_import_dap_an` của
        # `tests/test_ground_truth.py` **bắt ngay**: `phan_loai_lop` cần đáp án, mà `agent/` là
        # đường một run thật đi qua và luật đó cấm nó import `tools.ground_truth`, vì "từ đó tới
        # chỗ đáp án lọt vào prompt là một bước".
        #
        # Luật đó đúng và nó thắng. Nên nhãn được tính ở **một bước sau run**,
        # `scripts/phan_loai_lop.py`, ghi ra `phan_loai_lop.json` trong chính thư mục run. Cùng chỗ
        # cắt với `make cham`: bộ chấm cũng đọc đáp án và cũng chạy ngoài tiến trình run.
        _atomic_json(self.dir / "coverage.json", m.to_dict())
        # Hai con số đi vào `run.json` qua **thuộc tính của record**, không qua `self._usage`.
        # Lý do là thứ tự: `agent/runner.py` gọi `luu_do_phu` **trước** `record.update(usage=...)`,
        # và `update` **thay** cả object `Usage`, nên gán vào `self._usage` ở đây bị ghi đè im
        # lặng. Đã xảy ra đúng thế lúc viết bản đầu, và `run.json` ra `null`.
        self._do_phu_thao_tac = m.do_phu_thao_tac
        self._do_phu_tham_so = m.do_phu_tham_so
        _atomic_text(self.dir / "do_phu.md", m.bang() + "\n")

    def luu_han_muc(self, moc: Sequence[dict[str, Any]]) -> None:
        """Ghi `han_muc.jsonl`: một dòng cho mỗi `RateLimitEvent` theo thứ tự thời gian.

        `Usage.han_muc` trong `run.json` là bản **gộp**, đủ cho câu "ô này ăn bao nhiêu phần
        hạn mức". File này giữ **trục thời gian**, tức câu khác: hạn mức siết dần trong ngày,
        đo được ngày 05/10/2026 qua hai run cùng cấu hình cách nhau vài giờ cho 5,6 so với 1,7
        request mỗi phút. Một bản gộp không trả lời được câu đó.

        Không có mốc nào thì **không ghi file**, chứ không ghi một file rỗng: SDK chỉ phát
        `RateLimitEvent` khi trạng thái đổi, nên vắng file nghĩa là "hạn mức không đổi trạng thái
        trong run này", và một file rỗng đọc thành "đã đo, không có gì".
        """
        if not moc:
            return
        # `ghi_luc` đóng chỗ hở mà `scripts/truoc_khi_chay.py:171` đã chừa sẵn từ 11/10/2026: bên
        # đọc có đủ, bên ghi thì không chỗ nào, nên mọi bản ghi đều rơi vào nhánh "tuổi KHÔNG
        # BIẾT". Một mốc cho cả file, vì `_tuoi` hỏi lúc **ghi** chứ lúc SDK phát sự kiện, và
        # `RateLimitEvent` không mang mốc nào của riêng nó.
        luc = time.time()
        dong = "\n".join(
            json.dumps({**m, "ghi_luc": luc}, ensure_ascii=False, sort_keys=True) for m in moc
        )
        _atomic_text(self.dir / "han_muc.jsonl", dong + "\n")

    def luu_so_vong_doi(self, su_kien: Sequence[SuKienTask]) -> None:
        """Ghi `vong_doi_subagent.json`: dãy sự kiện vòng đời do **SDK** phát ra.

        **Khác `luu_so_subagent` ở nguồn dữ liệu, và chỗ khác đó là cả giá trị của nó.**
        `luu_so_subagent` **suy ra** sổ từ lời gọi tool `Agent` cộng kết quả của chúng, nên nó
        mù đúng trường hợp đang phải chẩn đoán: một chuyên gia chết giữa chừng không viết báo
        cáo nào. File này thì đọc thứ SDK **khai**: `task_id`, `status`, `last_tool_name`,
        `usage` theo từng task.

        **Vì sao nó tồn tại, 05/10/2026.** Mục `[ĐỀ XUẤT]` ngày 04/10/2026 kết luận rằng harness
        không với được vào vòng đời subagent, nguyên văn "vòng đời đó nằm trong tiến trình CLI
        của SDK và harness không gọi được `set_status`". Câu đó **sai**:
        `claude_agent_sdk.types` của bản 0.2.161 khai `TaskStartedMessage`,
        `TaskProgressMessage`, `TaskNotificationMessage`, `TaskUpdatedMessage`, và chúng mang
        đúng các trường trên. `translate` bỏ chúng vì nó chỉ xử ba lớp message trong mười bốn.

        Đường tới phát hiện: `lessons/strix-07.html` mục "Chia việc: bốn đường truyền kết quả"
        nói đường đáng tin nhất của Strix là thông báo **cưỡng bức** khi con chết hoặc treo,
        "đường duy nhất không phụ thuộc việc con có hợp tác hay không". Đi tìm thứ tương đương
        trong SDK thì thấy `TaskNotificationMessage`.

        **Giữ cả hai file, không gộp.** Hai nguồn độc lập cho cùng một câu hỏi, và chúng lệch
        nhau thì chính chỗ lệch là dữ liệu: một task có `status` mà không có báo cáo nghĩa là
        chuyên gia chết, còn có báo cáo mà không có `status` nghĩa là `translate` lại bỏ sót một
        lớp message.
        """
        if not su_kien:
            return
        theo_task: dict[str, list[dict[str, Any]]] = {}
        for sk in su_kien:
            theo_task.setdefault(sk.task_id, []).append(
                {k: v for k, v in asdict(sk).items() if v is not None and v != ""}
            )
        noi_dung = {
            "nguon": "sdk_task_messages",
            "so_task": len(theo_task),
            "task": theo_task,
        }
        _atomic_json(self.dir / "vong_doi_subagent.json", noi_dung)

    def luu_so_subagent(self, turns: Sequence[Turn]) -> None:
        """Ghi `subagents.json`: một bản ghi cho mỗi lời gọi tool `Agent`, ở **bất kỳ tầng nào**.

        **Vì sao cần, 04/10/2026.** `runs/muc9b` tốn 9 usd và vẫn không trả lời được câu
        "vì sao 4 chuyên gia gửi 0 request". `run.json` khai `subagents: 4` và
        `subagent_turns: 302` ở mức tổng, không có chỗ nào nói chuyên gia nào chạy bao nhiêu
        lượt, gọi tool gì, dừng vì sao. Và `luu_transcript` cố ý chỉ giữ **độ dài** của mọi
        kết quả tool, trong khi với tool `Agent` thì nội dung đó chính là báo cáo cuối của
        chuyên gia, tức đúng câu trả lời. Xem mục `[ĐỀ XUẤT]` ngày 04/10/2026 trong
        `DECISIONS.md`.

        **Tra Strix, 04/10/2026.** `vendor/strix/strix/core/agents.py:54` giữ
        `statuses: dict[str, Status]` và `:59` giữ `errors: dict[str, str]`, khoá theo
        `agent_id`, ghi ra đĩa ở `:551` qua file tạm rồi đổi tên. Lấy **ý** đó: một bản ghi
        một agent con, khoá theo id, ghi nguyên tử. Không chép cấu trúc, vì trạng thái của
        Strix do chính nó đặt bằng `set_status` còn vòng đời subagent ở đây nằm trong tiến
        trình CLI của SDK và harness không gọi được vào đó. Chép nguyên sang thì các trường
        rỗng y như `agent_id` của chính Strix, đo được ở `agent/doi_chieu.py:49`.

        **Không lọc theo tầng, và chỗ đó là một giới hạn đã biết.** Vòng lặp quét mọi `Turn`
        chứ không riêng `Turn` của agent gốc, nên nếu một chuyên gia tự đẻ chuyên gia con thì sổ
        ra hai dòng **ngang hàng** và không trường nào nói dòng nào thuộc dòng nào. `CLAUDE.md`
        đặt `CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=2` nên chuyện đó xảy ra được, còn
        `backends/sdk_options.chuyen_gia_definitions` gỡ `Agent` khỏi tool của chuyên gia nên với
        cấu hình hiện tại thì nó **không** xảy ra. Một lượt review context sạch ngày 04/10/2026
        nêu đúng chỗ này. Không sửa bây giờ vì cây cha con cần một trường mới và một run thật để
        biết SDK đặt `parent_tool_use_id` thế nào ở tầng hai, mà run đó chưa chạy. Dấu hiệu phải
        sửa: `subagents.json` của một run có nhiều dòng mà tổng `luot` của chúng nhỏ hơn
        `Usage.subagent_turns`.

        **Bản ghi rỗng vẫn là một bản ghi.** Chuyên gia không để lại message nào thì dòng của
        nó ghi `luot: 0`, và lúc đó biết lỗi nằm ở tầng CLI chứ không ở prompt. Bỏ dòng đó đi
        là bỏ đúng trường hợp đang phải chẩn đoán.

        **Prompt ghi bằng hash chứ không nguyên văn.** Nó là biến độc lập nên phải tra lại
        được, nhưng nó dựng lại được từ `prompts/` và nó dài. Hash cộng độ dài đủ để biết hai
        run có giao cùng một prompt hay không.
        """
        goi_agent: list[ToolCall] = []
        ket_qua: dict[str, ToolResult] = {}
        for t in turns:
            for r in t.results:
                ket_qua[r.call_id] = r
        for t in turns:
            for c in t.calls:
                # Phân biệt hoa thường. Tool built-in tên đúng là `Agent`.
                if c.name == "Agent":
                    goi_agent.append(c)

        # Lượt của subagent gom theo `agent_id`, mà `agent_id` chính là id lời gọi `Agent` cha.
        luot: dict[str, list[Turn]] = {}
        for t in turns:
            if t.agent_id:
                luot.setdefault(t.agent_id, []).append(t)

        so: list[dict[str, Any]] = []
        for c in goi_agent:
            cua_no = luot.get(c.id, [])
            ten_tool: dict[str, int] = {}
            loai_khoi: dict[str, int] = {}
            for t in cua_no:
                for tc in t.calls:
                    ten_tool[tc.name] = ten_tool.get(tc.name, 0) + 1
                for b in t.block_types:
                    loai_khoi[b] = loai_khoi.get(b, 0) + 1
            kq = ket_qua.get(c.id)
            prompt = str(c.arguments.get("prompt", "") or "")
            so.append(
                {
                    "agent_id": c.id,
                    "subagent_type": str(c.arguments.get("subagent_type", "") or ""),
                    "description": str(c.arguments.get("description", "") or ""),
                    "prompt_sha256": prompt_hash(prompt),
                    "prompt_len": len(prompt),
                    "luot": len(cua_no),
                    # Lượt không mang chữ cũng không mang lời gọi tool. Cùng định nghĩa với
                    # `Usage.subagent_turns_rong`, chép lại ở mức từng chuyên gia.
                    "luot_rong": sum(1 for t in cua_no if not t.text and not t.calls),
                    "ten_tool": ten_tool,
                    "loai_khoi": loai_khoi,
                    "loi": bool(kq.is_error) if kq is not None else None,
                    # Kết quả của **lời gọi `Agent`**, không phải báo cáo cuối của chuyên gia.
                    #
                    # **Chú thích cũ ở đây nói sai, sửa 06/10/2026, dòng `Q-08`.** Nó viết rằng
                    # trường này "mang chữ chưa cắt của một chuyên gia" và rằng đó là lý do cả
                    # phương thức tồn tại. Đo lại thì không: tool `Agent` chạy bất đồng bộ, nên
                    # `ToolResult` của nó là chuỗi metadata của SDK, nguyên văn "Async agent
                    # launched successfully. (This tool result is internal metadata...". Đo trên
                    # `runs/20261006-crapi-o1`: cả **4** chuyên gia có `len(ket_qua) == 1089`,
                    # tức bằng nhau từng byte, vì đó là cùng một chuỗi khuôn.
                    #
                    # Giữ trường lại vì nó vẫn nói một chuyện thật, tức lời gọi `Agent` có hỏng
                    # hay không, nhưng tên và chú thích phải đúng.
                    "ket_qua": kq.content if kq is not None else None,
                    # **Báo cáo cuối thật của chuyên gia**, thêm 06/10/2026. Chữ của lượt cuối
                    # cùng mà chuyên gia này có mang chữ.
                    #
                    # Dòng `Q-08` nói đúng chỗ hỏng: "finding của agent con chỉ tồn tại nếu nó gọi
                    # tool nộp, một kết quả giao lại cho cha bằng văn bản không để lại dòng nào".
                    # Đo được một ca thật: ở `runs/20261005-expensr-dava`, chuyên gia `phan_quyen`
                    # chạy **100 lượt** và gọi `submit_finding` **0 lần**. Không có trường này thì
                    # không ai trả lời được nó tìm thấy gì, vì `ket_qua` chỉ có chuỗi khuôn.
                    #
                    # **Nguyên văn**, không cắt, và đây mới đúng là chỗ duy nhất trong `runs/` mang
                    # chữ chưa cắt của một chuyên gia. Hệ quả giữ nguyên: rà file này trước khi
                    # chia sẻ một thư mục run.
                    "chu_cuoi": next((t.text for t in reversed(cua_no) if t.text), None),
                    # Số lần chuyên gia này gọi tool nộp. Rút sẵn ra đây chứ để người đọc tự đếm
                    # trong `ten_tool`, vì nó là con số mà dòng `Q-08` hỏi.
                    "so_lan_nop": sum(
                        n for ten, n in ten_tool.items() if ten.endswith("submit_finding")
                    ),
                }
            )
        _atomic_json(self.dir / "subagents.json", so)

    def luu_tin_nhan_dieu_phoi(self, turns: Iterable[Turn]) -> None:
        """Ghi `tin_nhan_dieu_phoi.jsonl`: tin nhắn gửi cho một chuyên gia **đang chạy**.

        Một dòng cho mỗi lời gọi `SendMessage`, giữ **nguyên văn** `message`. Cùng lý do với
        `ket_qua` của `luu_so_subagent`: đây là chỗ duy nhất trong `runs/` mang chữ chưa cắt của
        kênh này, và không có nó thì lượng chỉ thị một chuyên gia nhận được không đo được. Hệ quả
        giống nhau, rà file này trước khi chia sẻ một thư mục run.

        `tu` là `agent_id` của lượt gửi, tức `root` khi agent gốc gửi. `den` là đối số `to`, và nó
        nằm trong **không gian id của SDK** (`a17ad...`), khác không gian `tool_use_id` mà
        `subagents.json` dùng làm khoá. Nối hai bên qua `vong_doi_subagent.json`, nơi có cả
        `task_id` lẫn `tool_use_id`. Không tự nối ở đây, vì nối sai thì một tin nhắn bị gán cho
        chuyên gia khác và chuyện đó không nhìn ra được về sau.

        Không có tin nào thì **không ghi file**, cùng luật với `luu_han_muc`.
        """
        dong: list[str] = []
        for t in turns:
            for c in t.calls:
                if c.name != "SendMessage":
                    continue
                tin = str(c.arguments.get("message", "") or "")
                dong.append(
                    json.dumps(
                        {
                            "tu": t.agent_id or ROOT_AGENT,
                            "den": str(c.arguments.get("to", "") or ""),
                            "summary": str(c.arguments.get("summary", "") or ""),
                            "message": tin,
                            "message_len": len(tin),
                            "message_sha256": prompt_hash(tin),
                        },
                        ensure_ascii=False,
                    )
                )
        if not dong:
            return
        _atomic_text(self.dir / "tin_nhan_dieu_phoi.jsonl", "\n".join(dong) + "\n")

    def gan_agent_id(self, turns: Iterable[Turn]) -> None:
        """Gắn `agent_id` vào mọi dòng sổ tool call, đối chiếu từ transcript của backend.

        Món nợ mục 32 `docs/DIVERGENCE.md` ghi ngày 30/09/2026, tới hạn khi cổng chặng 1 mở.
        Không có cột này thì câu "agent dùng shell vào việc gì" trả lời được cho toàn run mà
        không trả lời được cho riêng agent gốc, và mục kiểm chứng 9b hỏi đúng câu sau.

        **Vì sao đối chiếu sau run chứ không truyền thẳng vào `Registry`.** `Registry` dùng chung
        cho cả run, và lời gọi tới nó đi qua tầng MCP của SDK, tầng đó không mang theo agent nào
        đang gọi. Thứ **có** mang là `AssistantMessage.parent_tool_use_id`, tức nó nằm ở transcript.

        Ba nhãn, và ba nhãn khác nhau chứ không hai:

        - `"root"` cho lượt không có `parent_tool_use_id`, tức agent gốc
        - id của subagent cho lượt có
        - `"khong_ro"` cho dòng **không khớp được**. Không đoán là `root`: một dòng không khớp
          nghĩa là chỗ đối chiếu đã hụt, và gộp nó vào `root` làm con số của agent gốc lớn hơn
          thật, mà mục kiểm chứng 9b so đúng con số đó

        **Thuật toán khớp nằm ở `agent/doi_chieu.py`, không nằm ở đây.** Từ 04/10/2026 nó khớp
        theo id trước rồi theo cặp (tên tool, thứ tự trong tên đó), vì với backend `agent_sdk`
        thì hai bên dùng hai không gian id không có phần tử chung nào. Lý do kỹ thuật, hai ràng
        buộc chống đoán, và chỗ yếu còn lại đều ghi ở docstring của module đó.

        **Chỗ mất, nói ra chứ không che:** ghi đè cả file sau run, nên một run bị kill giữa chừng
        để lại sổ **không có** cột này. Sổ vẫn còn và vẫn đọc được, chỉ thiếu một cột. Đổi lại là
        giữ được lời hứa "ghi ngay sau mỗi lời gọi" của `add_tool_call`, thứ tồn tại vì một lần
        kill ở phút 39 là mất sạch một run tốn hạn mức.
        """
        if not self.tool_log.exists():
            return
        # Hai lượt đọc file: lượt này lấy **cả** dòng hỏng để giữ nguyên văn, còn `_doc_so` bỏ
        # chúng vì phép khớp không làm gì được với một dòng không parse ra. Nên nhãn trả về song
        # song với danh sách đã lọc, và vòng dưới đây phải tự bước qua dòng hỏng.
        raw_lines = [x for x in self.tool_log.read_text(encoding="utf-8").splitlines() if x.strip()]
        hop_le: list[tuple[int, dict[str, Any]]] = []
        for i, raw in enumerate(raw_lines):
            try:
                d = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(d, dict):
                hop_le.append((i, d))

        ghep = ghep_so_voi_transcript([d for _, d in hop_le], turns)
        ra: list[str] = list(raw_lines)
        for (i, d), nhan in zip(hop_le, ghep.nhan, strict=True):
            d["agent_id"] = nhan
            ra[i] = json.dumps(d, ensure_ascii=False, allow_nan=False)
        _atomic_text(self.tool_log, "\n".join(ra) + "\n")
        if ghep.ten_lech_so_luong or ghep.ten_lech_doi_so:
            # Một phép đối chiếu hụt phải **nói ra trong sổ kết quả**, không chỉ nằm trong nhãn
            # của từng dòng. Người đọc `run.json` phải thấy được là có chỗ hụt mà không phải tự
            # đếm nhãn `khong_ro`.
            self.note(
                "đối chiếu agent_id hụt: lệch số lượng "
                f"{list(ghep.ten_lech_so_luong)}, lệch đối số {list(ghep.ten_lech_doi_so)}"
            )

    def ghi_anh_sandbox(self, anh_id: str | None) -> None:
        """Ghi id ảnh Docker của sandbox vào `run.json`.

        **Vì sao, 19/10/2026.** Trước hôm nay `run.json` không ghi ảnh sandbox: không tag, không
        digest. Nên câu *"run này chạy ảnh nào"* phải chứng minh bằng một chuỗi năm bước đối chiếu
        mốc thời gian, dùng được một lần cho ba run đã biết và không dùng được cho một ma trận.

        Ghi **cạnh** `code_sha256` chứ thay nó: `sandbox/Dockerfile` nay đã vào vân tay, nên vân tay
        nói *"Dockerfile nào"*, còn trường này nói *"ảnh đã dựng từ Dockerfile đó có đúng là ảnh
        đang chạy không"*. Hai câu khác nhau: một `docker build` bị bỏ qua làm hai câu đó lệch.

        `None` là giá trị hợp lệ, nghĩa là **không đọc được**, chứ "không có sandbox". Hai trạng
        thái đó phân biệt bằng `notes`, nơi `_mo_sandbox` ghi thẳng khi run không dựng sandbox.
        """
        self._anh_sandbox = anh_id
        self.flush()

    def ghi_van_tay_tool(self, ten: Iterable[str]) -> None:
        """Ghi vân tay **sổ tool đã dựng thật** vào `run.json`.

        **Vì sao, 19/10/2026, và nó là chỗ đã hỏng thật cùng ngày.** Nhánh `full_v6` chạy trọn 3
        run thật với một registry y hệt `full`, vì `agent/runner.py` không truyền `tool_them` vào
        `build_registry`. Thí nghiệm đã ghi trước **không chạy**, và sáu hiện vật không nói ra điều
        đó: `meta` khai `config_name="full_v6"` cùng `with_tools=True`, hai thứ đều là **lời khai
        theo cấu hình**, không phải số đo của thứ model thật sự nhận.

        Ba vân tay đang có đều không phủ được trục này, kiểm được trên chính 6 run đó:
        `prompt_sha256` **GIỐNG** cả hai nhánh, vì `full_v6` lệch ở `tool_them` chứ ở khối prompt.
        `code_sha256` **GIỐNG**, vì cả hai nhánh chạy cùng cây mã. `van_tay_chuyen_gia` **GIỐNG**.
        Nên thứ duy nhất phân biệt được hai nhánh trong hiện vật là `tool_calls.jsonl`, tức một suy
        luận từ **hành vi của model**: tool không được gọi lần nào thì không phân biệt được "harness
        không nạp" với "model không dùng". Đúng hai trạng thái mà trục này tồn tại để tách.

        Băm **tên đã sắp** chứ danh sách thô: thứ tự đăng ký tool không phải một biến của thí
        nghiệm, và một vân tay nổ vì thứ tự thì người ta sẽ bỏ qua nó. Cùng lý lẽ với
        `van_tay_chuyen_gia`.

        Lấy từ `registry.names()`, tức **sau** `build_registry`, không từ `prompt_cfg.tool_them`.
        Băm thứ đã khai thì nó khai lại chính lời khai vừa sai, và trường này sẽ xanh suốt ngày
        19/10/2026 trong khi thí nghiệm không chạy.

        **Tra Strix, kết luận là KHÔNG CÓ GÌ ĐỂ CHÉP.** Hai lệnh tái lập được:

            grep -rn 'tool_names|available_tools|tool_registry|register_tool' \\
                vendor/strix/strix --include='*.py'
            grep -rn 'metadata' vendor/strix/strix --include='*.py'

        Lệnh đầu ra 0 dòng. Lệnh thứ hai ra `report/usage.py:45-49`, nơi Strix ghi `agent_name` và
        `model` cho mỗi agent, và **không ghi tập tool**. Hợp lý cho nó: tập tool của Strix cố
        định nên không có gì để biến thiên, và nó không có khái niệm ablation theo tool. Loại 1
        mục "Phản biện Strix": Strix giải một bài toán khác.
        """
        self._van_tay_tool = hashlib.sha256("\0".join(sorted(ten)).encode("utf-8")).hexdigest()
        self.flush()

    def ghi_cua_chot(self, tom_tat: dict[str, Any]) -> None:
        """Ghi bản tóm tắt cửa chốt vào `run.json`.

        **Nhận một dict chứ một danh sách, sửa 09/11/2026.** Bản trước nhận `lan_chan` và ghi một
        danh sách trần, nên một run có `cua_chot: []` không phân biệt được "hook nổ mà chưa đủ
        ngưỡng" với "hook không nổ lần nào". Xem `CuaChot.so_lan_stop`.
        """
        self._cua_chot = dict(tom_tat)
        self.flush()

    def ghi_hoi_sinh(self, su_kien: Sequence[dict[str, Any]]) -> None:
        self._hoi_sinh = [dict(x) for x in su_kien]
        self.flush()

    def note(self, text: str) -> None:
        """Ghi một sự kiện đáng nhớ của run, ví dụ context bị nén hay một lần từ chối."""
        self._notes.append(f"{time.time():.0f} {text}")
        self.flush()

    def update(
        self,
        usage: Usage | None = None,
        stop_reason: str | None = None,
        complete: bool | None = None,
    ) -> None:
        if usage is not None:
            self._usage = usage
        if stop_reason is not None:
            self._stop_reason = stop_reason
        if complete is not None:
            self._complete = complete
        self.flush()

    def flush(self) -> None:
        _atomic_json(self.dir / "findings.json", [_finding_dict(f) for f in self._findings])
        _atomic_json(self.dir / "run.json", self._run_dict())

    # đọc lại

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    def _meta_dict(self) -> dict[str, Any]:
        """`meta` của `run.json`, cộng trần lượt **hiệu dụng**.

        `asdict` không lấy `property`, nên `RunMeta.max_turns_tong_hieu_dung` phải được ghép ở
        đây. Nếu không thì con số duy nhất nói ra sự thật về trần lượt **không có trong hiện
        vật**, và cả mục này tồn tại để nó có trong hiện vật. Xem
        `tests/test_tran_luot_moi_agent.py`.
        """
        d = asdict(self._meta)
        d["max_turns_tong_hieu_dung"] = self._meta.max_turns_tong_hieu_dung
        # Ghép ở đây vì `RunMeta` là `frozen`, cùng khuôn với dòng trên.
        d["sandbox_anh_id"] = getattr(self, "_anh_sandbox", None)
        # Cùng khuôn với dòng trên, và cùng lý do: nó chỉ biết được **sau** khi `build_registry`
        # chạy, còn `RunMeta` dựng trước đó vì `RunRecord` là đối số của chính `build_registry`.
        # Xem `ghi_van_tay_tool`. `None` nghĩa là run này chưa dựng sổ tool, và nó phải phân biệt
        # được với một sổ tool rỗng, vì sổ rỗng có vân tay của chuỗi rỗng chứ `None`.
        d["van_tay_tool"] = getattr(self, "_van_tay_tool", None)
        return d

    def _usage_dict(self) -> dict[str, Any]:
        """`usage` của `run.json`, cộng hai con số độ phủ do `luu_do_phu` điền.

        Ghép ở đây chứ trong `Usage`: xem chú thích trong `luu_do_phu` cho thứ tự gọi làm một phép
        gán vào `self._usage` bị ghi đè.
        """
        d = asdict(self._usage)
        if self._do_phu_thao_tac is not None:
            d["do_phu_thao_tac"] = self._do_phu_thao_tac
        if self._do_phu_tham_so is not None:
            d["do_phu_tham_so"] = self._do_phu_tham_so
        return d

    def _run_dict(self) -> dict[str, Any]:
        return {
            "meta": self._meta_dict(),
            "usage": self._usage_dict(),
            "stop_reason": self._stop_reason,
            # `complete` sai nghĩa là run kết thúc dở. Mọi con số của nó không so được với
            # số của một run hoàn tất.
            "complete": self._complete,
            "findings_total": len(self._findings),
            "findings_phan_quyet": sum(1 for f in self._findings if f.verdict == "phan_quyet"),
            "findings_controlled": sum(
                1 for f in self._findings if f.control_state == "controlled"
            ),
            "findings_duplicate": sum(1 for f in self._findings if f.duplicate_of),
            # Số dòng sổ tool call. Khác `usage.tool_calls` của backend: con số này đếm ở
            # `Registry.call` nên nó gồm **cả** lời gọi tới tool không tồn tại, mà đó đúng là thứ
            # dấu hiệu sai của mục 30 `docs/DIVERGENCE.md` cần. Hai con số lệch nhau là một tín
            # hiệu, không phải một lỗi.
            "tool_calls_ghi_so": self._so_tool_call,
            "muc_tieu_hoi_sinh": self._hoi_sinh,
            "cua_chot": self._cua_chot,
            "notes": list(self._notes),
            "updated_at": time.time(),
        }

    def _write_poc(self, finding: Finding, evidence: EvidenceStore) -> None:
        # `danh_tinh` để `poc_script` cảnh báo khi script này ghi lên credential của một danh tính
        # đang quản lý. Xem `tools.finding._pha_danh_tinh` và `tests/test_poc_pha_danh_tinh.py`.
        script = poc_script(finding, evidence, danh_tinh=self.danh_tinh)
        _atomic_text(self.poc_dir / f"{finding.id}.sh", script, mode=0o755)
        # Bản `.http` cho REST client của IDE. `docs/PLAN.md` mục "Bộ file xuất ra" liệt cả
        # hai, và chúng phục vụ hai lúc khác nhau: `.sh` để chạy lại tự động, `.http` để đọc
        # và sửa lúc bảo vệ.
        _atomic_text(self.poc_dir / f"{finding.id}.http", poc_http(finding, evidence))
        for ten, than in poc_bodies(finding, evidence).items():
            (self.poc_dir / ten).write_bytes(than)


def _finding_dict(f: Finding) -> dict[str, Any]:
    ra = asdict(f)
    # `join_key` là thứ bộ chấm dùng, nên xuất thẳng ra chứ không để nó tự dựng lại và tự
    # sai một cách khác.
    ra["join_key"] = list(f.join_key)
    return ra


def _atomic_json(path: Path, payload: Any) -> None:
    # `ensure_ascii=False` với một chuỗi có lone surrogate sẽ ném `UnicodeEncodeError`, và
    # ta decode thân nhị phân từ SQLite nên đường đó có thật. `errors="replace"` ở chỗ ghi
    # là chốt cuối. Strix nuốt đúng exception này và file biến mất im lặng, xem
    # `vendor/strix/strix/report/sarif.py:328-329` cùng `state.py:726-727`.
    _atomic_text(path, json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False))


def _atomic_text(path: Path, text: str, mode: int | None = None) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8", errors="replace")
    if mode is not None:
        tmp.chmod(mode)
    tmp.replace(path)
