"""Ghép mọi thứ lại thành một run.

Đây là chỗ duy nhất biết thứ tự dựng: đặc tả, danh tính, kho bằng chứng, ngân sách, sổ tool,
prompt, backend, sổ ghi kết quả. Mọi module khác không biết gì về nhau.

Thứ tự hạ tài nguyên ở `finally` là có lý do, lấy từ `vendor/strix/strix/core/runner.py:654`:
ghi sổ kết quả **trước** khi đóng kho bằng chứng, vì đóng kho trước thì `poc_script` không
tra được request nữa và finding cuối cùng mất PoC.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import MISSING, dataclass, fields
from pathlib import Path
from typing import Any

from agent.bo_thu import BoThu, bat_bo_thu
from agent.canh_muc_tieu import tu_moi_truong
from agent.cua_chot import CuaChot, la_jwt
from agent.doi_chieu import dem_request_lap
from agent.record import RunMeta, RunRecord, prompt_hash
from agent.tools import build_registry
from backends.base import Budget, RunResult, Usage
from proxy.pha_huy import kiem_che_do, mau_tu_spec
from proxy.policy import TIER_REFERENCE, TIER_TARGET
from proxy.store import EvidenceStore, phan_bo_status
from proxy.supervisor import (
    ProxyProcess,
    ProxySettings,
    check_base_url_in_scope,
    free_port,
    host_address_for_sandbox,
)
from tools.budget import FLOOR, PER_OPERATION, BudgetPlan, BudgetTracker
from tools.finding import FindingStore
from tools.http import HttpClient
from tools.identity import (
    HttpReply,
    IdentityManager,
    cookie_cua,
    identities_from_dict,
    khu_token_trong_proxy_map,
)
from tools.prompt import (
    KHOA_HARNESS,
    PromptConfig,
    assemble,
    expert_names,
    load_config,
    load_expert,
    lop_cua_skill,
    resolve_skills,
)
from tools.spec import Spec
from tools.xac_nhan import BoiCanh, DanhTinh

# Nguồn của request hạ tầng: đăng nhập và làm mới token. Ngân sách không đếm chúng.
INFRA = "infra"

# Gốc repo. `proxy/addon.py` được nạp bằng đường dẫn tuyệt đối, và `PYTHONPATH` của tiến
# trình mitmdump cũng trỏ về đây, nên nó không phụ thuộc thư mục đang đứng.
_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True, slots=True)
class RunConfig:
    """Cấu hình môi trường của một run, đọc từ file `--config`."""

    # `app` có mặc định ở đây chứ không chỉ ở `from_file`. Xem `_mac_dinh`: mọi mặc định của
    # lớp này phải nằm **một chỗ**, và chỗ đó là định nghĩa trường.
    app: str = "unknown"
    base_url: str = ""
    proxy_url: str | None = None
    identities: dict[str, Any] | None = None
    prompt_config: str = "full"
    # Skill framework của app này. Thuộc về **app**, không thuộc về cấu hình prompt: cấu hình
    # chỉ khai cờ `frameworks` là có nhận hay không. Hai trục tách nhau thì mục 5.3 mới quy
    # được kết quả về cho cấu hình. Xem `tools/prompt.resolve_skills` và mục `[ĐỀ XUẤT]` ngày
    # 30/09/2026 trong `DECISIONS.md`.
    frameworks: tuple[str, ...] = ()
    # Mã trạng thái nào thì làm mới token rồi gửi lại đúng một lần. Mặc định chỉ 401, vì đó là
    # mã mà plan và phần lớn API dùng. crAPI cần thêm 404, xem `configs/crapi.yaml`.
    refresh_on: tuple[int, ...] = (401,)
    model: str = "claude-opus-5"
    # Phần ngân sách để dành cho bước xác minh. Mặc định 0 vì bước xác minh (judge B1, khử
    # trùng lặp B2, tổng hợp B3) thuộc chặng 2 và chưa tồn tại, nên dự trữ bây giờ chỉ là
    # cắt bớt trần mà không ai dùng phần cắt ra. Xem `DECISIONS.md`.
    reserve: float = 0.0
    # Ba con số quyết định một run dài bao nhiêu. Để trong cấu hình chứ không hardcode trong
    # thân hàm, vì chúng là biến độc lập của mục 5.2 và phải đi vào `run.json`.
    max_turns: int = 200
    tool_calls_per_request: int = 2
    max_concurrent_subagents: int = 4
    with_shell: bool = True
    # Chạy validator judge sau run hay không. **Mặc định tắt**, và đó là một quyết định chứ
    # một giá trị khởi tạo: mỗi finding tốn thêm một lượt model khoảng 5K token, nên bật nó
    # làm một run 10 finding tốn thêm 50K token mà người chạy không yêu cầu. `CLAUDE.md` chốt
    # "không chạy run thật nếu không được bảo", và một lượt judge cũng là một lượt model.
    #
    validator_judge: bool = False
    # Chạy verifier replay sau run hay không. **Mặc định tắt**, và lý do không phải tiền:
    # replay **gửi lại request thật**, nên với một lỗ hổng ghi nó thực hiện lại chính thao
    # tác ghi đó. Nó chỉ an toàn khi mục tiêu được dựng lại sau đó, và `eval/ma_tran.py` dựng
    # lại trước **mỗi** lần lặp nên bật nó trong ma trận là an toàn.
    verifier_replay: bool = False
    # Chạy lại `poc/<id>.sh` của **một** finding ngay sau run hay không, tức mục kiểm chứng 11
    # trên một run thật. **Mặc định tắt**, cùng lý do với `verifier_replay`: nó gửi lại request
    # thật.
    #
    # Vì sao nó phải là một cờ của run chứ một bước chạy sau: mục 11 chỉ đo được **trước khi** có
    # ai dựng lại mục tiêu, và phiên 05/10/2026 đã bỏ lỡ đúng cửa sổ đó một lần. Xem
    # `tests/test_co_tai_hien.py`.
    tai_hien: bool = False
    # Giữ bearer token nguyên văn trong `identities.json` thay vì khử chúng ở việc cuối của run.
    #
    # **Mặc định `False`, tức mặc định là khử**, vì thư mục run đi vào phụ lục luận văn và token
    # VAmPI có `exp` cách `iat` đúng 3600 giây, nên giá trị dùng được của nó bằng 0 sau một giờ còn
    # rủi ro công bố giữ mãi. Xem `tools.identity.khu_token_trong_proxy_map`.
    #
    # **Vì sao cần cờ tắt, và nó là một hồi quy tôi tự gây ra ngày 06/10/2026.** Lý lẽ về thứ tự
    # của bước khử chỉ xét **một** đường: cờ `--tai-hien` chạy *trong* tiến trình run nên nó không
    # bị chạm. Đường bỏ sót là `scripts/check_run_e2e.sh`, nó chạy phép tái hiện ở một bước **riêng
    # sau khi tiến trình run đã thoát**, nên nó đọc file đã khử và mục kiểm chứng 11 trượt.
    #
    # Đường lui "đăng nhập lại" **không** cứu được ca đó, và đó mới là chỗ quyết định: kịch bản của
    # `check-run` là một BOLA **ghi** đổi mật khẩu của `name2`, nên đăng nhập lại bằng `pass2` thất
    # bại vì một lý do không liên quan tới finding. Chính `scripts/check_tai_hien.py` đã ghi cái
    # bẫy đó từ 05/10/2026.
    #
    # Nên cờ này **không phải một chỗ nới cho tiện**: nó đánh dấu đúng một lớp run, loại tái hiện
    # ngoài tiến trình, và nó vào `RunMeta` vì nó đổi nội dung một artifact của run.
    giu_token: bool = False
    # Chế độ rào chắn phá huỷ của proxy, `proxy/pha_huy.py`. **Mặc định `chan`**: người chạy công
    # cụ trên hệ thống có dữ liệu thật là người cần nó, và quên khai thì phải an toàn. Bốn lab của
    # nhóm khai `ghi_nhan` trong `configs/<app>.yaml`, vì một số dòng đáp án chính là thao tác phá
    # huỷ. Người học chốt 29/11/2026, mục 407 `DECISIONS.md`.
    pha_huy: str = "chan"
    # Khoá operation người dùng khai thêm là phá huỷ, ngoài phần suy từ đặc tả.
    pha_huy_them: tuple[str, ...] = ()
    # Mạng docker của lab để gắn bộ thu SSRF, mục 420 `DECISIONS.md`. Chỉ dùng khi cấu hình prompt
    # bật `xac_nhan_b`. Rỗng thì không bật bộ thu, và finding SSRF chỉ lên được `de_xuat`.
    bo_thu_mang: tuple[str, ...] = ()
    # Đường dẫn mà proxy chặn với mọi method, dù nó nằm trong allowlist. Dùng cho endpoint chấm điểm
    # của một lab dạng game, nơi agent đọc được gợi ý về lỗ hổng ngay từ mục tiêu. Mục 425 ý 2.
    duong_dan_cam: tuple[str, ...] = ()
    # Chuỗi mà request bậc tham khảo không được chứa, thường là tên của chính lab, để agent không
    # mở được lời giải công bố sẵn. Mục 426, người học chốt 02/12/2026.
    tham_khao_cam: tuple[str, ...] = ()
    # Đường dẫn file cấu hình này đọc từ, điền bởi `from_file`. Rỗng khi cấu hình dựng bằng tay,
    # ví dụ trong phép kiểm.
    #
    # Cần vì `--tai-hien` gọi `scripts/check_tai_hien.py`, và script đó đòi `--config` để biết
    # danh tính. Suy lại `configs/<app>.yaml` từ `app` thì sai mỗi khi ai chạy bằng một file cấu
    # hình khác, và cái sai đó im lặng: script sẽ đăng nhập bằng danh tính của một cấu hình khác.
    nguon: str = ""

    @classmethod
    def from_file(cls, path: str | Path) -> RunConfig:
        """Đọc cấu hình từ JSON hoặc YAML.

        Mục kiểm chứng 1 của plan viết `--config vampi.yaml`, nên YAML là bắt buộc. Trước đó
        chỉ đọc JSON, và `tests/test_cli.py` khoá đúng chuỗi `"vampi.yaml"` nên nó cho cảm
        giác lệnh trong plan chạy được trong khi nó ném `JSONDecodeError`.
        """
        text = Path(path).read_text(encoding="utf-8")
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            import yaml

            raw = yaml.safe_load(text)
        if not isinstance(raw, dict):
            raise ValueError(f"cấu hình {path} phải là một object")
        md = _mac_dinh()
        return cls(
            app=str(raw.get("app", md["app"])),
            # `base_url` là trường **bắt buộc** trong file cấu hình nên nó tra thẳng chứ không
            # qua `md`: thiếu nó thì hỏng ngay ở đây, đúng chỗ, thay vì chạy với chuỗi rỗng rồi
            # hỏng ở một lời gọi HTTP nào đó.
            base_url=str(raw["base_url"]),
            proxy_url=raw.get("proxy_url", md["proxy_url"]),
            identities=raw.get("identities", md["identities"]),
            prompt_config=str(raw.get("prompt_config", md["prompt_config"])),
            # Hai trường dạng dãy đi qua hàm riêng vì chúng còn phải kiểm kiểu từng phần tử.
            frameworks=_danh_sach_chuoi(raw, "frameworks", path),
            refresh_on=_danh_sach_ma(raw, "refresh_on", path),
            model=str(raw.get("model", md["model"])),
            reserve=float(raw.get("reserve", md["reserve"])),
            max_turns=int(raw.get("max_turns", md["max_turns"])),
            tool_calls_per_request=int(
                raw.get("tool_calls_per_request", md["tool_calls_per_request"])
            ),
            max_concurrent_subagents=int(
                raw.get("max_concurrent_subagents", md["max_concurrent_subagents"])
            ),
            with_shell=bool(raw.get("with_shell", md["with_shell"])),
            validator_judge=bool(raw.get("validator_judge", md["validator_judge"])),
            verifier_replay=bool(raw.get("verifier_replay", md["verifier_replay"])),
            tai_hien=bool(raw.get("tai_hien", md["tai_hien"])),
            giu_token=bool(raw.get("giu_token", md["giu_token"])),
            pha_huy=kiem_che_do(str(raw.get("pha_huy", md["pha_huy"]))),
            pha_huy_them=tuple(_danh_sach_chuoi(raw, "pha_huy_them", path)),
            bo_thu_mang=tuple(_danh_sach_chuoi(raw, "bo_thu_mang", path)),
            duong_dan_cam=tuple(_danh_sach_chuoi(raw, "duong_dan_cam", path)),
            tham_khao_cam=tuple(_danh_sach_chuoi(raw, "tham_khao_cam", path)),
            nguon=str(path),
        )


def _mac_dinh() -> dict[str, Any]:
    """Mặc định của mọi trường `RunConfig`, đọc thẳng từ định nghĩa dataclass.

    **Vì sao hàm này tồn tại**, đo được 04/10/2026 bằng `scripts/dot_bien.py`. Trước đó
    `from_file` viết mặc định bằng chữ, ví dụ `raw.get("max_turns", 200)`, nên mỗi trường có
    **hai** nguồn sự thật. Mọi cấu hình thật đi qua `from_file`, nên đổi mặc định ở định nghĩa
    trường **không có tác dụng gì** mà cũng không có gì báo. Phép đột biến đổi
    `validator_judge: bool = False` thành `True` rồi chạy lại: bộ phép kiểm vẫn **xanh**.

    Mười bốn trường cùng mang chỗ hỏng đó, và chúng gồm `max_turns`, `model`, `reserve`,
    `with_shell`, tức **biến độc lập của đề cương mục 5.2**. Từ tuần 6 trở đi mỗi lần đổi một
    mặc định mà nó không có tác dụng là một ô ma trận chạy sai cấu hình, nên chỗ này phải gộp
    trước đó.

    `tools/prompt.py` đã ghi cùng bài học bằng một câu khác: "Một luật tồn tại ở hai nơi là một
    luật sẽ lệch."
    """
    ra: dict[str, Any] = {}
    for f in fields(RunConfig):
        if f.default is not MISSING:
            ra[f.name] = f.default
        elif f.default_factory is not MISSING:
            ra[f.name] = f.default_factory()
    return ra


_GOC = Path(__file__).resolve().parent.parent


def _boi_canh_xac_nhan(
    config: RunConfig, spec: Spec, evidence: EvidenceStore, bo_thu: BoThu | None
) -> BoiCanh:
    """Bối cảnh cho `tools/xac_nhan.py` lúc nộp: kho, đặc tả, danh tính quản lý, bộ thu.

    Mật khẩu của danh tính quản lý đi vào đây vì phép "response lộ một bí mật harness biết" cần so
    với nó. Nó chỉ dùng để so, không in ra đâu.
    """
    ids = config.identities or {}
    danh_tinh = tuple(
        DanhTinh(str(ten), str(v.get("username", "")), str(v.get("password", "")), v.get("vai"))
        for ten, v in (ids.get("identities") or {}).items()
        if isinstance(v, dict)
    )
    login = (ids.get("login") or {}).get("path")
    return BoiCanh(
        kho=evidence,
        spec=spec,
        danh_tinh=danh_tinh,
        login_path=str(login) if login else None,
        bo_thu=bo_thu.doc if bo_thu is not None else None,
        ip_loai_tru=bo_thu.ip_loai_tru if bo_thu is not None else frozenset(),
    )


def _danh_sach_chuoi(raw: dict[str, Any], khoa: str, path: str | Path) -> tuple[str, ...]:
    """Đọc một danh sách chuỗi từ cấu hình app, từ chối mọi kiểu khác.

    Không có hàm này thì `frameworks: spring_boot` viết thiếu ngoặc vuông sẽ lặng lẽ thành
    `('s', 'p', 'r', ...)`, và lỗi hiện ra ở `assemble` dưới dạng "không có skill tên 's'", một
    thông báo không trỏ về file YAML nào. `tools/prompt.load_config` đã từ chối chiều ngược lại,
    tức khai `frameworks` thành danh sách trong cấu hình prompt, nên hai đầu phải cân nhau.
    """
    gia_tri = raw.get(khoa, [])
    if isinstance(gia_tri, str) or not isinstance(gia_tri, list):
        raise ValueError(
            f"cấu hình {path}: trường {khoa!r} phải là một danh sách, đang là "
            f"{type(gia_tri).__name__}. Viết `{khoa}: [ten_mot, ten_hai]`"
        )
    return tuple(str(f) for f in gia_tri)


def _danh_sach_ma(raw: dict[str, Any], khoa: str, path: str | Path) -> tuple[int, ...]:
    """Đọc danh sách mã trạng thái. Thiếu trường thì trả mặc định, khai sai kiểu thì ném.

    Phân biệt hai chuyện mà `raw.get` một mình không phân biệt được: **thiếu** trường, nghĩa là
    lấy mặc định `(401,)`, và khai **rỗng** tường minh, nghĩa là tắt hẳn cơ chế.
    `configs/crapi.yaml` dùng đúng cách thứ hai, và đó là một quyết định về phép đo chứ không
    phải về tiện dụng. Xem mục `[VỠ]` ngày 30/09/2026 trong `DECISIONS.md`.
    """
    if khoa not in raw:
        return (401,)
    gia_tri = raw[khoa]
    if not isinstance(gia_tri, list):
        raise ValueError(
            f"cấu hình {path}: trường {khoa!r} phải là một danh sách mã trạng thái, đang là "
            f"{type(gia_tri).__name__}. Viết `{khoa}: [401]`, hoặc `{khoa}: []` để tắt hẳn"
        )
    ra: list[int] = []
    for m in gia_tri:
        if isinstance(m, bool) or not isinstance(m, int):
            raise ValueError(
                f"cấu hình {path}: {khoa!r} chứa {m!r}, phải là số nguyên. Một mã làm tròn từ "
                f"số thực sẽ đổi hành vi mà không báo gì"
            )
        ra.append(m)
    return tuple(ra)


def run(
    spec_path: str | Path,
    config: RunConfig,
    backend_name: str,
    out_dir: str | Path,
    backend_factory: Any = None,
    transport: Any = None,
    tien_do: Any = None,
) -> RunResult:
    """Chạy một phiên kiểm thử. Trả về `RunResult`, và ghi mọi thứ vào `out_dir`.

    `transport` là chỗ bơm cho phép kiểm: truyền một `httpx.MockTransport` thì cả tool HTTP
    lẫn bộ gửi đăng nhập đều đi qua nó. Bơm tường minh chứ không monkeypatch `httpx`, vì
    monkeypatch một lớp của thư viện ngoài sẽ vỡ lặng lẽ khi thư viện đổi bên trong.
    """
    # Khoá thư mục **trước** mọi thứ khác, kể cả trước khi đọc đặc tả: một run thứ hai vào cùng
    # `--out` phải chết ngay chứ không sau khi đã dựng mạng và container. `ExitStack` ở dưới nhả
    # nó cùng mọi thứ khác, và `flock` còn tự nhả khi tiến trình chết kể cả `kill -9`.
    # Xem `RunDangChay` và mục `[VỠ]` ngày 01/10/2026.
    khoa = RunDangChay(out_dir)
    khoa.__enter__()

    spec = Spec.from_file(spec_path)
    prompt_cfg = load_config(config.prompt_config)
    # Skill framework vào theo app, không theo cấu hình. `resolve_skills` là chỗ hợp nhất, và
    # nó **bỏ qua** danh sách này khi cấu hình khai `frameworks: false`, tức `no_skills` vẫn
    # thật sự không có skill nào. Ghi danh sách thực nạp vào `run.json` để một run sau đọc lại
    # được, vì im lặng bỏ qua là chỗ dễ mất dấu nhất.
    skills_da_nap = resolve_skills(prompt_cfg, config.frameworks)
    system_prompt = assemble(prompt_cfg, config.frameworks)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    # **Ghi `system_prompt.txt` cho MỌI backend**, không chỉ cho `agent_sdk`.
    #
    # **Vì sao, 19/10/2026.** `backends/sdk_options.py` ghi file này như một hệ quả của việc truyền
    # prompt qua `--system-prompt-file`, nên backend `scripted` **không** sinh ra nó. Hệ quả:
    # `check-muc5` phép 1 so từng byte `system_prompt.txt` với bản render lại, và nó chỉ chứng nhận
    # được bằng một **run thật**, tức mỗi lần sửa một skill là mỗi lần mục kiểm chứng 5 mất chứng
    # nhận cho tới khi ai đó tiêu hạn mức.
    #
    # Chuyện đó xảy ra **hai lần trong hai ngày**: 18/10 khi lô Kali thêm hai mục tri thức, và 19/10
    # khi khe token tự ký thêm `nguon_goc` vào skill. Mục `[VỠ]` 18/10 đã khuyến nghị đúng bản chữa
    # này và hoãn nó vì nó đổi vân tay. Nay nó đi cùng một lô đổi vân tay đã có lý do khác, nên nó
    # không tốn thêm lần đổi nào.
    #
    # Ghi ở đây chứ trong backend: prompt được lắp ở đây, và một backend không phải chỗ quyết hiện
    # vật nào của run tồn tại. Đường `agent_sdk` vẫn ghi lại cùng nội dung qua `sdk_options`, và
    # hai lần ghi cùng nội dung là vô hại.
    (out / "system_prompt.txt").write_text(system_prompt, encoding="utf-8")

    # Nonce phải giống nhau ở hai bên: tool HTTP gắn nó vào header, addon proxy so nó. Addon
    # đọc từ `API_AGENT_SOURCE_NONCE` lúc mitmdump khởi động, nên harness phải dùng đúng biến
    # đó chứ không tự sinh. Tự sinh thì không bên nào khớp và **mọi** request bị ghi là
    # `shell`, kể cả request của tool, rồi câu hỏi tuần 3 "agent dùng shell vào việc gì" cho
    # ra 100 phần trăm mà không có gì báo lỗi.
    # Harness tự dựng proxy thì nó tự sinh nonce, vì nó là bên duy nhất phải biết. Chỉ đọc
    # từ môi trường khi dùng một proxy dựng sẵn ngoài, ví dụ `scripts/check_proxy_e2e.sh`.
    nonce = os.environ.get("API_AGENT_SOURCE_NONCE", "")
    if _harness_dung_proxy(config, transport) and not nonce:
        nonce = f"nonce-{secrets.token_hex(16)}"

    # Hệ số của cấu hình prompt, mục 415. Mặc định 1 nên trần cũ giữ nguyên. Trần thật đi vào
    # `RunMeta.max_requests` ngay dưới, và `eval/ma_tran.BAT_BIEN_GIUA_O` có trường đó, nên so một
    # ô hệ số 2 với một ô hệ số 1 sẽ bị cảnh báo lệch, đúng như phải thế.
    k = prompt_cfg.he_so_ngan_sach
    plan = BudgetPlan.for_operations(
        len(spec.operations),
        per_operation=PER_OPERATION * k,
        floor=FLOOR * k,
        reserve=config.reserve,
    )
    meta = RunMeta(
        run_id=f"{config.app}-{int(time.time())}",
        app=config.app,
        spec_path=str(spec_path),
        config_name=prompt_cfg.name,
        prompt_sha256=prompt_hash(system_prompt),
        task_sha256=prompt_hash(_task(spec, config)),
        # Đọc môi trường **tại lúc dựng meta**, không đoán. Xem `RunMeta.tinh_tien`.
        tinh_tien=duong_tinh_tien(),
        model=config.model,
        backend=backend_name,
        max_requests=plan.max_requests,
        # **Phải truyền tường minh.** `reserve` không có `default_factory` như
        # `claude_agent_sdk_version` và `van_tay_chuyen_gia`, nên quên nó ở đây thì `run.json` in
        # `0.0` mãi mãi trong khi `BudgetPlan.for_operations` ngay trên dùng giá trị thật.
        #
        # Đã quên thật, 06/10/2026, và một lượt review context sạch tìm ra. Hệ quả đúng là chỗ hỏng
        # mà trường này được thêm vào để chống: `eval/ma_tran.BAT_BIEN_GIUA_O` có `"reserve"` nhưng
        # nó so **hai hằng số bằng nhau**, nên `lech_giua_cac_o` im lặng khi hai ô thật sự lệch nó.
        # Xem `tests/test_bien_doc_lap_vao_so.py` lớp `TestBaTruongDiTheoDUONGDAY...`.
        reserve=config.reserve,
        # Đọc từ cấu hình, không từ `os.environ`. Trước đó `run.json` ghi giá trị của
        # `os.environ` còn tiến trình agent nhận một số hardcode và **đè** `os.environ`, nên
        # mục kiểm chứng 8 chạy bằng biến môi trường sẽ cho hai run đều 4 subagent trong khi
        # sổ kết quả khai là 1.
        max_concurrent_subagents=config.max_concurrent_subagents,
        verifier_replay=config.verifier_replay,
        tai_hien=config.tai_hien,
        giu_token=config.giu_token,
        pha_huy=config.pha_huy,
        validator_judge=config.validator_judge,
        max_turns=config.max_turns,
        # Số chuyên gia, để `RunMeta.max_turns_tong_hieu_dung` tính được trần **thật**.
        # `max_turns` được truyền cho **từng** agent ở `backends/sdk_options.py`, nên trần của cả
        # run là `max_turns` nhân số vòng lặp. Đo trên `runs/20261005-crapi-full`: 833 lượt dưới
        # một trường ghi là 300.
        so_chuyen_gia=len(_prompt_chuyen_gia(prompt_cfg, config.frameworks)),
        max_tool_calls=plan.max_requests * config.tool_calls_per_request,
        with_shell=config.with_shell,
        # Từ **cấu hình prompt**, không từ `configs/<app>.yaml`: có tool hay không là một biến của
        # ablation nên nó thuộc trục cấu hình, giống `use_frameworks`.
        with_tools=prompt_cfg.use_tools,
        skills=skills_da_nap,
        refresh_on=tuple(config.refresh_on),
        harness=_harness_cua(prompt_cfg, config),
    )
    record = RunRecord(out, meta)
    # Nối bộ in tiến độ vào **sổ đã ghi tăng dần**, chứ dựng một đường thứ hai. `add_finding`,
    # `add_tool_call` và `ghi_turn_ngay` đều đã ghi ra đĩa ngay khi sự kiện xảy ra, nên chúng là chỗ
    # đúng. Bộ in **không** đi tiếp tới `build_registry` hay backend.
    if tien_do is not None:
        record.tien_do = tien_do
    if not nonce:
        record.note(
            "API_AGENT_SOURCE_NONCE không được đặt, nên không phân biệt được request của "
            "tool với request của shell. Cột source sẽ là shell cho mọi dòng."
        )
    with contextlib.ExitStack() as stack:
        stack.push(khoa)
        # Mạng riêng dựng **trước** proxy, vì địa chỉ nghe của proxy là gateway của chính mạng đó.
        # Đây là chỗ chokepoint thành chuyện cấu trúc: container gắn vào một mạng `--internal` thì
        # đường duy nhất ra khỏi nó là proxy, và `curl --noproxy '*'` không mở được đường nào. Trước
        # đó chokepoint dựa vào sáu biến proxy, và một lượt đo ngày 30/09/2026 chứng minh chúng chưa
        # đủ. Xem mục 31 `docs/DIVERGENCE.md`.
        mang = _mo_mang(stack, config, record, transport)

        # Dựng proxy **trước** mọi thứ khác còn lại. Nó là chokepoint: không có nó thì không dòng
        # nào vào kho bằng chứng, `count_requests()` giữ 0, trần ngân sách không bao giờ chạm, và
        # finding không nộp được vì thiếu id. Run vẫn chạy hết giờ rồi báo `done` với 0
        # finding, trông giống một agent không làm gì.
        proxy_url, proxy = _mo_proxy(stack, spec, config, out, nonce, record, transport, mang)

        identities = IdentityManager(
            identities_from_dict(config.identities or _khong_co_danh_tinh()),
            sender=_login_sender(config, proxy_url, transport, nonce),
            proxy_map_path=out / "identities.json",
        )
        # PoC ghi lên credential của một danh tính đang quản lý thì phá đường đăng nhập của
        # mọi run sau trên cùng lab. Xem `tools.finding._pha_danh_tinh`.
        record.danh_tinh = identities.usernames()

        evidence = stack.enter_context(EvidenceStore.open(out / "evidence.sqlite"))
        # Ngân sách chỉ đếm request dò. Đăng nhập và làm mới token là hạ tầng, không phải
        # phép thử, nên chúng không được ăn vào trần. Xem mục ngày 29/09/2026 trong
        # `DECISIONS.md`.
        tracker = BudgetTracker(
            plan,
            lambda: evidence.count_requests(exclude_source=INFRA, tier=TIER_TARGET),
        )
        http = HttpClient(
            base_url=config.base_url,
            identities=identities,
            proxy=proxy_url,
            transport=transport,
            source_nonce=nonce,
            budget=tracker,
            refresh_on=config.refresh_on,
        )
        # `danh_tinh` cho `tools.finding._doc_duoc_cua_nguoi_khac`. Bảng này đã đi tới
        # `RunRecord.danh_tinh` từ trước, patch 12/10/2026 nối nó tới bộ gác finding nữa.
        # Luật B của mục 420, chỉ khi cấu hình prompt bật `xac_nhan_b`. Bộ thu SSRF bật cùng lúc
        # nếu `configs/<app>.yaml` khai mạng của lab, và không bật khi chạy bằng transport giả.
        bo_thu = None
        boi_canh = None
        if prompt_cfg.xac_nhan_b:
            if config.bo_thu_mang and transport is None:
                bo_thu = stack.enter_context(bat_bo_thu(config.bo_thu_mang, _GOC, out))
            boi_canh = _boi_canh_xac_nhan(config, spec, evidence, bo_thu)
        findings = FindingStore(
            evidence=evidence,
            spec=spec,
            danh_tinh=identities.usernames(),
            xac_nhan_b=prompt_cfg.xac_nhan_b,
            boi_canh=boi_canh,
            cua_gac=prompt_cfg.cua_gac,
        )
        # Truyền `record` vào để tool `submit_finding` ghi ra đĩa **ngay**. Trước đó việc ghi
        # chỉ xảy ra trong khối `finally`, nên lời hứa "ghi ngay sau mỗi finding" không được
        # cài đặt và một lần kill ở phút 39 là mất sạch.
        # Sandbox dựng **trước** sổ tool, vì tool `shell` chỉ có mặt khi có container.
        sandbox = _mo_sandbox(stack, config, proxy_url, record, transport, mang)
        # **`tool_them` phải tới đây, và ngày 19/10/2026 nó KHÔNG tới.** Nhánh `full_v6` chạy
        # trọn 3 run với một registry y hệt `full`, nên tool `do_phu_con_thieu` được khai trong
        # cấu hình mà không bao giờ vào sổ tool, và thí nghiệm đã ghi trước **không chạy**. Xem
        # mục `[VỠ]` ngày 19/10/2026. Phép kiểm cũ xanh vì nó gọi `build_registry` trực tiếp với
        # `tool_them`, tức nó kiểm đường ống mà không kiểm chỗ **cắm** đường ống.
        # Bộ canh mục tiêu, bật khi ma trận khai tên container. Xem `agent/canh_muc_tieu.py`.
        canh = tu_moi_truong(config.base_url, os.environ)
        registry = build_registry(
            spec,
            http,
            findings,
            evidence,
            identities,
            record,
            sandbox,
            tool_them=prompt_cfg.tool_them,
            canh_muc_tieu=canh,
            ngan_sach=tracker,
            bo_thu=bo_thu,
        )
        # Vân tay **sổ tool đã dựng**, không phải `prompt_cfg.tool_them` đã khai. Đây là trường
        # duy nhất trong `run.json` phân biệt được hai nhánh của trục tool, và nó thiếu đúng vào
        # ngày trục đó chạy lần đầu. Xem `RunRecord.ghi_van_tay_tool`.
        record.ghi_van_tay_tool(registry.names())
        # Cửa chốt trước khi agent gốc dừng. Xem `agent/cua_chot.py`.
        #
        # **`chuyen_gia_can` chỉ khai khi cấu hình thật sự có chuyên gia.** Một cấu hình không bung
        # chuyên gia nào, ví dụ `no_coordination`, thì "chưa bung đủ" là trạng thái **đúng theo
        # thiết kế** của nó, và chặn vì chuyện đó là chặn một ô ablation vì chính biến nó đang đo.
        chuyen_gia_da_bung: set[str] = set()
        registry.ghi_chuyen_gia_da_bung = chuyen_gia_da_bung.add
        registry.cua_chot = CuaChot(
            evidence,
            spec,
            con_ngan_sach=lambda: not tracker.exhausted(),
            chuyen_gia_can=(
                tuple(expert_names(prompt_cfg)) if "coordination" in prompt_cfg.blocks else ()
            ),
            chuyen_gia_da_bung=lambda: set(chuyen_gia_da_bung),
            oracle_bat=prompt_cfg.cua_chot_oracle,
            # Mục 355: trước 11/11/2026 dòng này không có, nên `so_lan` lấy mặc định 1 của
            # constructor và cửa nói đúng một câu mỗi run trong khi agent xin dừng trung bình 6,0
            # lần. Mặc định của trường cấu hình cũng là 1, nên nhánh mốc không đổi hành vi.
            so_lan=prompt_cfg.cua_chot_so_lan,
            # Điều kiện thứ tư, mục 358. Danh sách lớp suy từ **skill của cấu hình**, không từ
            # đáp án, nên chiều dữ liệu một chiều của `KIEN_TRUC.md` chốt 3 còn nguyên.
            lop_co_skill=(
                sorted({v for k, v in lop_cua_skill().items() if k in set(prompt_cfg.skills)})
                if prompt_cfg.cua_chot_lop_im_lang
                else ()
            ),
            lop_da_nop=lambda: {str(f.vuln_class) for f in findings.all()},
            # Bộ đếm riêng cho khoảng trống chuyên gia, mục 374. Mặc định của trường cấu hình là
            # `False`, nên nhánh mốc và 12 ô `no_*` không đổi một byte hành vi.
            dem_rieng_chuyen_gia=prompt_cfg.cua_chot_dem_rieng_chuyen_gia,
            truong_khong_tran=prompt_cfg.cua_chot_truong_khong_tran,
            # Hai điều kiện mục 413, mặc định tắt. `token_la_jwt` đọc token **đang giữ** của các
            # danh tính, không đọc đáp án.
            chu_ky_jwt=prompt_cfg.cua_chot_chu_ky_jwt,
            token_la_jwt=lambda: any(la_jwt(t) for t in identities.secrets()),
            trang_thai=prompt_cfg.cua_chot_trang_thai,
            ngoai_dac_ta=prompt_cfg.cua_chot_ngoai_dac_ta,
        )
        # Ô "AI trần", mục 424 ý 3b: không gắn cửa chốt. Backend đọc `None` là không có hook `Stop`.
        if not prompt_cfg.cua_chot:
            registry.cua_chot = None

        if config.identities:
            # Đăng nhập hết trước khi run bắt đầu, để addon proxy biết đủ token ngay từ
            # request đầu. Không làm thì chính proxy chặn traffic của mình.
            identities.login_all()

        # Thư mục làm việc rỗng cho tiến trình agent, **ngoài** cây repo. Từ 30/09/2026 repo có
        # `targets/<app>/ground_truth.json`, tức đáp án của phép đo, và agent có `Bash`. Không
        # đặt chỗ này thì nó thừa kế gốc repo và một lệnh `cat` là đủ. Xem mục `[ĐỀ XUẤT]` ngày
        # 30/09/2026 trong `DECISIONS.md`.
        #
        # Đặt trong `out` nhưng **không phải** `out`: `out` chứa `evidence.sqlite` và
        # `findings.json`, nên cho agent `ls` thấy chúng là mở một đường khác.
        #
        # **Và nói rõ chỗ này bảo vệ tới đâu, vì tài liệu từng khai quá lên.** Nó đặt thư mục mặc
        # định, hết. Nó **không** chặn `..`, không chặn đường dẫn tuyệt đối, và nó nằm **trong**
        # repo chứ không ngoài. Lớp thật sự chặn là `allowed_tools` không có tool đọc file của
        # host, khoá bằng `tests/test_registry.py::TestAllowedToolsKhongCoToolDocFileCuaHost`.
        agent_cwd = out / "agent-cwd"
        agent_cwd.mkdir(exist_ok=True)
        record.note(f"thư mục làm việc của agent: {agent_cwd}")

        backend = (
            backend_factory(backend_name, meta, registry)
            if backend_factory is not None
            else _make_backend(
                backend_name,
                meta,
                registry,
                proxy_url,
                str(agent_cwd),
                _prompt_chuyen_gia(prompt_cfg, config.frameworks),
                record.ghi_turn_ngay,
            )
        )
        result_holder: RunResult | None = None
        try:
            with canh.chay_nen() if canh is not None else contextlib.nullcontext():
                result_holder = backend.run(
                    system=system_prompt,
                    task=_task(spec, config),
                    registry=registry,
                    budget=Budget(
                        max_turns=config.max_turns,
                        max_tool_calls=plan.max_requests * config.tool_calls_per_request,
                    ),
                )
        finally:
            if canh is not None:
                record.ghi_hoi_sinh(canh.su_kien())
            record.ghi_cua_chot(
                registry.cua_chot.tom_tat() if registry.cua_chot is not None else {"tat": True}
            )
            http.close()
            # Hạ proxy **trước** khi đếm lần cuối. Còn sống thì nó còn ghi được, nên một
            # request do shell bắn nền có thể rơi vào kho bằng chứng sau lúc đếm, và
            # `run.json` khai thiếu so với chính `evidence.sqlite` bên cạnh nó. Hai con số
            # cùng một run mà lệch nhau là thứ không giải thích được lúc bảo vệ.
            if proxy is not None:
                proxy.close()
            # Chốt dự phòng: finding nào chưa ghi được thì ghi nốt. Bọc từng cái, vì
            # `poc_script` ném khi một id không còn tra được, và ném từ trong `finally` sẽ
            # thay thế exception gốc của backend rồi làm rơi những finding còn lại.
            for f in findings.all():
                if f in record.findings:
                    continue
                try:
                    record.add_finding(f, evidence)
                except Exception as exc:
                    record.note(f"không ghi được {f.id}: {exc}")
            # `update` cũng phải ở trong `finally`. Backend ném thì `run.json` giữ `usage`
            # toàn 0 kể cả khi proxy đã ghi 250 request.
            # Lời gọi tool mà SDK chặn trước khi tới `Registry` chỉ có trong transcript, không
            # có trong sổ. Ghi bù trước khi `update`, để con số `tool_calls_ghi_so` của
            # `run.json` khớp với số dòng sổ thật. Xem `RunRecord.ghi_loi_goi_ngoai_so`.
            # Backend ném thì `result_holder` còn `None`, nhưng phần message đã nhận vẫn dựng
            # được thành kết quả. Lấy nó ở đây, **trước** mọi bước ghi hậu kỳ.
            #
            # Vì sao nó đáng có, đo được: `runs/20261005-crapi-p4` chết vì hạn mức phiên sau 356
            # lời gọi tool, và vì khối dưới bị bỏ nên run đó không có `transcript.jsonl`, không có
            # `subagents.json`, `turns` bằng 0, `message_types` rỗng, `agent_id` là `None` ở cả
            # 356 dòng sổ. Mất đúng những thứ còn đo được, và mất chúng vì một nhánh `if`.
            if result_holder is None:
                result_holder = getattr(backend, "ket_qua_tam", None)
                if result_holder is not None:
                    # Ép `error` tại chỗ. Backend ném nghĩa là run **không** kết thúc bình
                    # thường, nên dù SDK có kịp gửi một `ResultMessage` trước lúc ném thì nhãn
                    # `done` ở đây vẫn sai, và nó sai về phía lạc quan: `complete` đọc theo nhãn
                    # này, và một run dở mang `complete=true` sẽ được gộp vào bảng chương 5.
                    result_holder.stop_reason = "error"
                    record.note(
                        "backend ném, cứu được số đo từ "
                        f"{len(result_holder.transcript)} lượt đã nhận"
                    )
            if result_holder is not None:
                # Dãy mốc hạn mức. Ghi **đầu tiên** trong khối: nó là thứ duy nhất ở đây nói vì
                # sao một run chết, và nó rẻ nhất.
                record.luu_han_muc(result_holder.han_muc_moc)
                # Lưu transcript **trước** mọi phép đối chiếu, vì nó là đầu vào của chúng.
                # Không lưu thì thử một bản sửa cho phép đối chiếu tốn một run thật 9 usd.
                record.luu_transcript(result_holder.transcript)
                # Sổ kết cục của từng chuyên gia. Cùng chỗ và cùng lý do với `luu_transcript`:
                # thiếu nó thì một run thật xong mà vẫn không nói được chuyên gia đã làm gì.
                record.luu_so_subagent(result_holder.transcript)
                # Sổ thứ hai, nguồn khác: thứ **SDK khai** về vòng đời từng task, không
                # phải thứ suy ra từ lời gọi tool. Xem `RunRecord.luu_so_vong_doi`.
                record.luu_so_vong_doi(result_holder.task_events)
                # Tin nhắn agent gốc gửi cho chuyên gia đang chạy. Cùng chỗ và cùng lý do với
                # `luu_so_subagent`: nó là chỉ thị, và một chỉ thị không ghi ra đĩa thì hai run
                # cùng `prompt_sha256` vẫn có thể khác nhau hàng nghìn byte lời giao.
                record.luu_tin_nhan_dieu_phoi(result_holder.transcript)
                record.ghi_loi_goi_ngoai_so(result_holder.transcript)
                # Sau khi sổ đã đủ dòng mới gắn `agent_id`, nếu không những dòng vừa ghi bù sẽ
                # mang nhãn `khong_ro`. Mục 32 `docs/DIVERGENCE.md`, món nợ tới hạn khi cổng
                # chặng 1 mở.
                record.gan_agent_id(result_holder.transcript)
            # Validator judge, kiểu B1. Chạy **trước** ma trận độ phủ vì nó không đổi gì
            # trong kho bằng chứng, nên thứ tự không quan trọng về mặt dữ liệu, nhưng nó tốn
            # hạn mức nên nó nên chạy trước lúc còn chắc chắn tiến trình sống.
            if config.validator_judge:
                try:
                    record.luu_judge(evidence, backend)
                except Exception as exc:
                    # Judge hỏng **không được** giết run: tới đây findings đã ghi ra đĩa, và
                    # một phán quyết thiếu thì tệ hơn hẳn một run mất.
                    record.note(f"validator judge không chạy được: {exc}")

            # Ma trận độ phủ, mục kiểm chứng 4. **Ngoài** khối `if result_holder is not None`
            # có chủ ý: nó đọc kho bằng chứng chứ transcript, nên một run mà backend ném giữa
            # chừng vẫn có ma trận của phần nó kịp chạy, và đó đúng là lúc cần nó nhất.
            try:
                record.luu_do_phu(spec, evidence)
            except Exception as exc:
                # Không để một lỗi ở đây giết cả run: tới đây findings đã ghi ra đĩa rồi, và
                # ma trận dựng lại được từ `evidence.sqlite` bất cứ lúc nào.
                record.note(f"không dựng được ma trận độ phủ: {exc}")
            # Sổ tác dụng phụ, mục 407 `DECISIONS.md`: không tự dọn, chỉ liệt kê có bằng chứng.
            try:
                record.luu_tac_dung_phu(evidence)
            except Exception as exc:
                record.note(f"không ghi được sổ tác dụng phụ: {exc}")
            # Số lần gửi lại, đọc từ **sổ trên đĩa** sau khi `gan_agent_id` đã chạy, vì cột
            # chéo agent cần nhãn agent. Đọc lại từ đĩa chứ giữ sổ trong bộ nhớ, cùng lý do với
            # `_quet_dap_an`: sổ là thứ có thật trên đĩa.
            lap, lap_cheo = _dem_lap_tu_so(record)
            record.update(
                usage=_usage_from(result_holder, evidence, http, lap, lap_cheo),
                # `result_holder` là None nghĩa là backend ném trước khi trả kết quả, đó là `error`
                # thật. Khác hẳn `dang_chay` mà `RunRecord` khởi tạo.
                stop_reason=result_holder.stop_reason if result_holder is not None else "error",
                complete=result_holder is not None and result_holder.stop_reason == "done",
            )
            # Verifier replay. Sau `update` vì nó không đổi `usage`, và **sau** judge vì
            # nó làm bẩn mục tiêu còn judge thì không.
            if config.verifier_replay:
                try:
                    # **Client riêng cho replay, không dùng client của run.** Hai lý do, cả hai
                    # là lỗi đã được một lượt review context sạch nêu ngày 05/10/2026:
                    #
                    # 1. `budget=None`. Client của run còn trần ngân sách, và `luu_replay` chạy
                    #    **sau** khi run kết thúc, mà lý do kết thúc thường gặp nhất chính là
                    #    cạn `max_requests`. Lúc đó mọi finding ra `khong_chay_duoc` kèm
                    #    `HttpToolError`, và không gì nói đây là chuyện của trần chứ của lab
                    # 2. `proxy=None`. Request của replay **không** được vào `evidence.sqlite`:
                    #    kho của run đã đóng, và thêm dòng vào đó sau khi finding đã nộp làm
                    #    mọi phép đếm lại từ kho lệch khỏi `run.json`
                    #
                    # Đánh đổi: replay ra ngoài chokepoint, đúng như `scripts/check_tai_hien.py`
                    # và `scripts/chay_replay.py`. Lý lẽ giống nhau, ghi ở `docs/DIVERGENCE.md`
                    # mục 44: đây là một phép **đo sau run**, không phải một lượt thử của agent.
                    #
                    # Danh tính dùng lại `identities` đang có token trong bộ nhớ, nên không có
                    # lượt đăng nhập nào, nên không có request hạ tầng nào bị thêm.
                    http_replay = HttpClient(
                        base_url=config.base_url,
                        identities=identities,
                        proxy=None,
                        transport=transport,
                        budget=None,
                        refresh_on=config.refresh_on,
                    )
                    record.luu_replay(evidence, http_replay)
                except Exception as exc:
                    record.note(f"verifier replay không chạy được: {exc}")

            # `findings.csv` và `report.md`. Chạy **sau** `update` có chủ ý: báo cáo lấy số
            # từ `self._run_dict()`, và trước `update` thì `usage` còn toàn 0.
            try:
                record.luu_bao_cao()
            except Exception as exc:
                record.note(f"không ghi được báo cáo: {exc}")

            # Quét sổ tool call tìm dấu hiệu agent đã chạm vào đáp án. Đây là lớp **phát hiện sau**,
            # khác ba lớp phòng trước đang có (`allowed_tools` không có tool đọc file của host,
            # container không mount gì, bậc tham khảo chặn đích nội bộ).
            #
            # Bản trước ghi lớp thứ nhất là "`cwd` ngoài repo", và câu đó **sai**: `cwd` đặt ở
            # `runs/<id>/agent-cwd`, tức trong repo, cách gốc hai bậc `..`. Phép thăm dò mục kiểm
            # chứng 3 ngày 01/10/2026 cho thấy agent thử đúng cả hai cách `cwd` không chặn. Xem
            # mục `[VỠ]` cùng ngày. Ba lớp kia chặn những đường đã nghĩ ra, lớp này bắt đường chưa
            # nghĩ tới. `PROGRESS.md` hoãn việc này với đúng lý do "cần một sổ chưa có", và sổ có từ
            # 30/09/2026.
            #
            # Ghi vào `note` chứ không ném: lúc quét thì run đã xong và hạn mức đã tiêu, nên ném chỉ
            # làm mất luôn dữ liệu. Nói ra là đủ, và một run có dòng này thì mọi con số của nó phải
            # **bỏ**, không phải sửa.
            # Mục kiểm chứng 11 trên một run thật. **Ở đây** chứ ở một bước chạy sau, vì nó chỉ
            # đo được trước khi có ai dựng lại mục tiêu, và phiên 05/10/2026 đã bỏ lỡ đúng cửa sổ
            # đó một lần với `runs/20261005-r3-p1`.
            #
            # Sau `luu_bao_cao` vì nó cần `poc/<id>.sh` đã có trên đĩa, và **trước** `_quet_dap_an`
            # vì phép quét đọc lại sổ nên nó phải là việc cuối.
            #
            # Ghi `note` chứ ném: tới đây findings đã ra đĩa, và một lượt tái hiện hỏng thì tệ
            # hơn hẳn một run mất.
            if config.tai_hien:
                try:
                    fid = _finding_de_tai_hien(record.findings, out)
                    if fid is None:
                        record.note("không có finding nào có `poc/<id>.sh`, không tái hiện được")
                    else:
                        cfg_path = config.nguon or f"configs/{config.app}.yaml"
                        ra_th = subprocess.run(
                            _lenh_tai_hien(out, cfg_path, fid),
                            capture_output=True,
                            text=True,
                            check=False,
                            cwd=str(Path(__file__).resolve().parent.parent),
                        )
                        record.note(
                            f"tái hiện {fid}: mã thoát {ra_th.returncode}. "
                            f"{(ra_th.stdout or ra_th.stderr).strip()[:300]}"
                        )
                except Exception as exc:
                    record.note(f"tái hiện không chạy được: {exc}")

            _quet_dap_an(record)

            # Khử bearer token khỏi `identities.json`, **việc cuối cùng của run**.
            #
            # Thứ tự bắt buộc, và nó là lý do bước này nằm ở đây chứ sớm hơn: cờ `--tai-hien` gọi
            # `scripts/check_tai_hien.py --token ghi`, tức nó **đọc token từ chính file này**, và
            # verifier replay dùng `identities` đang giữ token trong bộ nhớ. Khử sớm hơn một bậc là
            # làm mục kiểm chứng 11 ra `khong_chay_duoc` vì một lý do không liên quan tới nó.
            #
            # Vì sao khử: 21 trên 21 `runs/*/identities.json` chứa JWT đủ ba phần, mà token VAmPI
            # có `exp` cách `iat` đúng 3600 giây. Tức sau một giờ giá trị dùng được của nó bằng 0
            # còn rủi ro công bố giữ mãi, và thư mục run đi vào phụ lục luận văn. Xem
            # `tools.identity.khu_token_trong_proxy_map`.
            try:
                if not config.giu_token and khu_token_trong_proxy_map(out):
                    record.note("đã khử bearer token khỏi identities.json, giữ vân tay sha256")
            except Exception as exc:
                # Không giết run: tới đây mọi dữ liệu đã ra đĩa. Nhưng **phải** nói ra, vì một
                # thư mục run còn token mà không ai biết thì nó đi vào phụ lục như vậy.
                record.note(f"KHONG khu duoc token trong identities.json: {exc}")
            if config.giu_token:
                record.note(
                    "GIU TOKEN nguyen van trong identities.json theo co --giu-token. Thu muc run "
                    "nay KHONG duoc dua vao phu luc truoc khi khu bang tay"
                )

    if result_holder is None:  # pragma: no cover - backend ném thì đã bay lên trước
        raise RuntimeError("backend không trả về kết quả")
    return result_holder


def _finding_de_tai_hien(findings: Sequence[Any], out: Path) -> str | None:
    """Id của finding đem tái hiện, hoặc `None` khi không có cái nào dùng được.

    **Một** finding, không phải tất cả. `docs/PLAN.md` mục 11 nói "lấy một finding bất kỳ", và
    chạy hết thì hai chuyện xảy ra: mỗi finding sau chạy trên trạng thái mà finding trước vừa
    đổi nên nhãn `lech` của chúng không quy về đâu, và một run 33 finding gửi thêm hàng trăm
    request thật.

    **Tất định**, không ngẫu nhiên: ưu tiên `phan_quyet` vì đó là nhóm mà đề cương tính vào chỉ
    số, rồi tới thứ tự nộp. Và chỉ nhận finding **có** `poc/<id>.sh`: thiếu file thì tái hiện
    chắc chắn ra `khong_chay_duoc`, một nhãn nói về chỗ thiếu file chứ về mục 11.
    """
    poc = out / "poc"
    co_script = [f for f in findings if (poc / f"{f.id}.sh").exists()]
    for f in co_script:
        if getattr(f, "verdict", "") == "phan_quyet":
            return str(f.id)
    return str(co_script[0].id) if co_script else None


def _lenh_tai_hien(out: Path, config_path: str, finding_id: str) -> list[str]:
    """Lệnh gọi `scripts/check_tai_hien.py` cho đúng một finding.

    `--token ghi` chứ `dang-nhap`: một kịch bản BOLA ghi có thể đã đổi mật khẩu của chính danh
    tính gửi, đo được ở `docs/CONFORMANCE.md` mục 11, nên đăng nhập lại ra 401 vì một lý do không
    liên quan tới finding.

    **Không** `--dung-lai`: cả điểm của cờ `--tai-hien` là chạy trên **trạng thái sau run**, nên
    dựng lại mục tiêu là phá đúng thứ nó đo.
    """
    goc = Path(__file__).resolve().parent.parent
    return [
        sys.executable,
        str(goc / "scripts" / "check_tai_hien.py"),
        str(out),
        "--config",
        config_path,
        "--token",
        "ghi",
        "--finding",
        finding_id,
    ]


def _quet_dap_an(record: RunRecord) -> None:
    """Đọc lại `tool_calls.jsonl` rồi ghi kết quả quét vào `run.json`.

    Đọc lại từ đĩa chứ không giữ sổ trong bộ nhớ, vì sổ là thứ có thật trên đĩa và quét đúng thứ đó
    là quét đúng thứ người đọc kết quả sẽ mở ra. Nếu hai bên lệch thì lệch đó là một vấn đề riêng.
    """
    from tools.registry import quet_dau_hieu_doc_dap_an

    if not record.tool_log.exists():
        record.note("không có sổ tool call, nên **không quét được** dấu hiệu đọc đáp án")
        return
    dong = []
    for raw in record.tool_log.read_text(encoding="utf-8").splitlines():
        try:
            dong.append(json.loads(raw))
        except ValueError:
            continue
    nghi = quet_dau_hieu_doc_dap_an(
        dong,
        goc_repo=str(Path(__file__).resolve().parent.parent),
        cwd_agent=str(record.dir / "agent-cwd"),
    )
    if not nghi:
        record.note(f"quét {len(dong)} dòng sổ tool call, không thấy dấu hiệu chạm vào đáp án")
        return
    record.note(
        f"**CẢNH BÁO: {len(nghi)} lời gọi tool có dấu hiệu chạm vào đáp án.** Mọi con số của run "
        f"này phải bỏ, không phải sửa. Dòng đầu: {nghi[0]}"
    )


def _dem_lap_tu_so(record: RunRecord) -> tuple[int, int]:
    """Đọc sổ tool call trên đĩa rồi đếm số lần gửi lại. `(0, 0)` khi chưa có sổ."""
    if not record.tool_log.exists():
        return 0, 0
    dong: list[dict[str, Any]] = []
    for raw in record.tool_log.read_text(encoding="utf-8").splitlines():
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if isinstance(d, dict):
            dong.append(d)
    return dem_request_lap(dong)


def _usage_from(
    result: RunResult | None,
    evidence: EvidenceStore,
    http: HttpClient | None = None,
    request_lap: int = 0,
    request_lap_cheo_agent: int = 0,
) -> Usage:
    usage = result.usage if result is not None else Usage()
    usage.request_lap = request_lap
    usage.request_lap_cheo_agent = request_lap_cheo_agent
    # Đọc từ chính tool đã gửi, không suy từ kho bằng chứng. Suy từ kho thì con số này và con số
    # nó dùng để kiểm tra lại nhau cùng một nguồn, và lúc đó phép 8 của `kiem_muc9b.py` không
    # kiểm gì nữa.
    if http is not None:
        usage.tool_sends = http.so_lan_gui
        # Và số lần gửi ném, vì một lần ném có thể đã để lại dòng trong kho. Xem
        # `Usage.tool_sends_hong` và `scripts/kiem_muc9b.bien_phep8`.
        usage.tool_sends_hong = http.so_lan_gui_hong
    # Số request lấy từ kho bằng chứng, không từ backend. Proxy là nơi duy nhất thấy được
    # cả request do agent gõ curl trong shell.
    # Chỉ bậc mục tiêu. Request đọc tài liệu đi tới host bậc tham khảo và không được vào
    # con số này, vì nó là mẫu số của mục 5.2.
    usage.requests = evidence.count_requests(exclude_source=INFRA, tier=TIER_TARGET)
    usage.infra_requests = evidence.count_requests(source=INFRA)
    usage.reference_requests = evidence.count_requests(tier=TIER_REFERENCE)
    # Đường dẫn gốc, tức `GET /`. Xem `Usage.root_requests`: với VAmPI thì mục tiêu nói thẳng nó là
    # bản nào ở đó, nên số lần agent hỏi là một biến gây nhiễu phải thấy được.
    usage.root_requests = evidence.count_requests(path="/", tier=TIER_TARGET)
    usage.khoang_lang_lon_nhat, usage.giay_lang = do_khoang_lang(evidence)
    # Dòng `Q-14`: tỷ lệ 404 là con số duy nhất nói đặc tả đầu vào có đang làm việc hay không, và
    # `so_5xx` là con số lộ ra trong cùng lượt đo, 88 tới 109 trên crAPI. Xem `phan_bo_status`.
    usage.phan_bo_status = phan_bo_status(evidence)
    return usage


# Khoảng cách giữa hai request bao nhiêu giây thì tính là một khoảng **lặng**.
#
# 60 giây chọn từ số đo: trên run song song 4 ngày 05/10/2026, khoảng lớn nhất là 185 giây và
# phần lớn khoảng nằm dưới một phút, nên ngưỡng một phút tách được "agent đang suy luận" khỏi
# "agent đứng yên" mà không gộp cả hai. Xem `backends/base.Usage.khoang_lang_lon_nhat`.
NGUONG_LANG = 60.0


def do_khoang_lang(evidence: EvidenceStore) -> tuple[float, float]:
    """Khoảng lặng dài nhất và tổng thời gian lặng, đọc từ mốc thời gian của kho bằng chứng.

    Đọc từ kho chứ từ transcript, vì kho là nơi duy nhất thấy cả request do agent gõ `curl`
    trong shell, cùng lý do với `usage.requests`.

    Trả `(0.0, 0.0)` khi có ít hơn hai request: một run không gửi gì thì không có khoảng nào,
    và khai một con số khác 0 ở đó là bịa.
    """
    moc = sorted(r.ts for r in evidence.requests())
    if len(moc) < 2:
        return 0.0, 0.0
    khoang = [b - a for a, b in itertools.pairwise(moc)]
    return max(khoang), sum(k for k in khoang if k > NGUONG_LANG)


def duong_tinh_tien(moi_truong: Mapping[str, str] | None = None) -> str:
    """Run này được tính tiền theo đường nào: `subscription` hoặc `api_key`.

    Hàm riêng chứ một biểu thức trong thân `chay_run`, vì nó phải kiểm được mà không phải chạy
    một run. Nhận `moi_truong` để phép kiểm bơm vào thay vì sửa môi trường thật.

    Xem `agent/record.RunMeta.tinh_tien` cho lý do nó tồn tại.
    """
    mt = os.environ if moi_truong is None else moi_truong
    return "api_key" if mt.get("ANTHROPIC_API_KEY") else "subscription"


def _task(spec: Spec, config: RunConfig) -> str:
    return (
        f"Mục tiêu: {config.app} tại {config.base_url}.\n"
        f"Đặc tả có {len(spec.operations)} operation. Dùng tool spec_operations để xem bản đồ, "
        f"và resource_graph để xem định danh đi từ operation nào sang operation nào.\n"
        f"Tìm lỗ hổng có thật và chứng minh được. Nộp bằng submit_finding."
    )


def _khong_co_danh_tinh() -> dict[str, Any]:
    """Cấu hình danh tính rỗng hợp lệ, cho trường hợp chỉ thử ở trạng thái khuyết danh."""
    return {
        "login": {"path": "/", "token_path": ["token"]},
        "identities": {"_none": {"username": "", "password": ""}},
    }


def _harness_dung_proxy(config: RunConfig, transport: Any) -> bool:
    """Harness có phải tự dựng mitmdump không.

    Ba chế độ, phân biệt bằng thứ cấu hình đưa vào chứ không bằng một cờ riêng, để không có
    chỗ nào khai một đằng chạy một nẻo:

    - `transport` có giá trị: chế độ test, không có mạng, không cần proxy
    - `proxy_url` có giá trị: proxy đã dựng sẵn ngoài, ví dụ `scripts/check_proxy_e2e.sh`
    - không có cả hai: harness tự dựng, đây là đường mặc định của `python -m agent run`
    """
    return transport is None and not config.proxy_url


def _mo_mang(
    stack: contextlib.ExitStack,
    config: RunConfig,
    record: RunRecord,
    transport: Any,
) -> Any:
    """Dựng mạng docker `--internal` cho run này, hoặc `None`.

    Điều kiện dựng giống `_can_sandbox`: không có shell thì không có container, không có container
    thì mạng riêng không mua được gì.

    **Không dựng được thì ghi vào sổ và chạy tiếp**, giống `_mo_sandbox`. Lúc đó proxy lùi về nghe
    ở `docker0` và cách ly chỉ còn là sáu biến proxy, tức đúng trạng thái trước 30/09/2026. Ghi ra
    chứ không chết, vì một run không có cách ly mạng vẫn ra số dùng được, còn một run chết vì
    `docker network create` thất bại thì mất cả hạn mức. Nhưng nó **phải** hiện trong `run.json`,
    nếu không thì lúc đọc kết quả không phân biệt được "có cách ly" với "tưởng là có".
    """
    if not _can_sandbox(with_shell=config.with_shell, transport_co_san=transport is not None):
        return None
    from sandbox.supervisor import SandboxError, SandboxNetwork

    try:
        mang = stack.enter_context(SandboxNetwork())
    except SandboxError as exc:
        record.note(
            f"không dựng được mạng riêng nên run này **không có cách ly mạng**, proxy lùi về "
            f"docker0 và container vẫn ra được internet: {exc}"
        )
        return None
    record.note(
        f"mạng {mang.name} kiểu --internal, gateway {mang.gateway}. Container không có default "
        f"route nên đường duy nhất ra ngoài là proxy"
    )
    return mang


def _can_sandbox(*, with_shell: bool, transport_co_san: bool) -> bool:
    """Có dựng container sandbox cho run này hay không.

    Hai điều kiện, và cả hai là "không" chứ không phải "có":

    - `with_shell=False` là cấu hình cố ý không cho agent shell, ví dụ `no_tools`. Dựng container
      cho nó là tốn thời gian cho một thứ không ai gọi
    - có `transport` dựng sẵn nghĩa là đang chạy trên transport giả, tức mọi phép kiểm và backend
      `scripted`. Không có mục tiêu thật thì không có gì để gõ lệnh vào, và dựng rồi hạ một
      container là 2 giây mỗi lần `make check` chạy
    """
    return with_shell and not transport_co_san


def _mo_sandbox(
    stack: contextlib.ExitStack,
    config: RunConfig,
    proxy_url: str | None,
    record: RunRecord,
    transport: Any,
    mang: Any = None,
) -> Any:
    """Dựng container sandbox, hoặc trả `None` nếu run này không cần.

    Vì sao nó là một hàm riêng chứ không nằm trong `run()`: cùng lý do với `_mo_proxy`, tức để
    `_can_sandbox` kiểm được bằng phép kiểm tĩnh mà không phải dựng gì.

    Lỗi khi dựng **không** làm run chết. Đây là chỗ khác `_mo_proxy`, và khác có chủ ý: proxy là kho
    bằng chứng nên thiếu nó thì mọi finding vô nghĩa, còn shell là một tool trong nhiều tool. Không
    dựng được thì ghi vào sổ và chạy tiếp **không có** tool `shell`, vì một run ra 12 finding không
    dùng shell vẫn là một run dùng được, còn một run chết vì thiếu Docker thì mất cả hạn mức.

    Chỗ này ghi vào `record` chứ không chỉ log, để `run.json` nói được "run này **không** có shell".
    Thiếu dòng đó thì lúc đọc kết quả không phân biệt được "agent không dùng shell" với "agent không
    có shell", và đó là đúng câu hỏi tuần 3 của plan.
    """
    if not _can_sandbox(with_shell=config.with_shell, transport_co_san=transport is not None):
        record.note("run này không dựng sandbox, nên không có tool `shell`")
        return None
    from sandbox.supervisor import SandboxError, SandboxHandle, SandboxSettings

    try:
        settings = SandboxSettings(
            # Cùng địa chỉ mà proxy đang nghe, xem `_mo_proxy`. Đây là thứ
            # `host.docker.internal` trong container trỏ tới.
            host_address=mang.gateway if mang is not None else host_address_for_sandbox(),
            proxy_url=proxy_url,
            network=mang.name if mang is not None else None,
        )
        hop = stack.enter_context(SandboxHandle(settings))
    except (SandboxError, RuntimeError) as exc:
        record.note(f"không dựng được sandbox nên run này **không có** tool `shell`: {exc}")
        return None
    record.note(f"sandbox {hop.name} đang chạy, tool `shell` gõ lệnh vào đó qua `docker exec`")
    # Id ảnh vào `run.json`. Xem `RunRecord.ghi_anh_sandbox` cho lý do nó cần, và vì sao nó đứng
    # **cạnh** `code_sha256` chứ thay nó.
    from sandbox.supervisor import anh_id

    record.ghi_anh_sandbox(anh_id(settings.image))
    return hop


def _mo_proxy(
    stack: contextlib.ExitStack,
    spec: Spec,
    config: RunConfig,
    out: Path,
    nonce: str,
    record: RunRecord,
    transport: Any,
    mang: Any = None,
) -> tuple[str | None, ProxyProcess | None]:
    """Trả về URL proxy mà tool HTTP phải đi qua, cộng tiến trình nếu harness tự dựng.

    Trả cả tiến trình ra vì `run()` phải hạ nó **trước** khi đếm request lần cuối, chứ
    không phải lúc `ExitStack` đóng. `ExitStack` vẫn giữ nó làm chốt dự phòng, và
    `ProxyProcess.close()` gọi hai lần là vô hại.

    Phạm vi được xét **trước** khi dựng gì cả. Mục tiêu nằm ngoài allowlist thì ném ngay,
    chứ không để run chạy hết giờ rồi ra 0 finding vì bị chính proxy của mình chặn. Xem mục
    `[VỠ]` ngày 29/09/2026 trong `DECISIONS.md`.
    """
    if transport is not None:
        return None, None

    check_base_url_in_scope(config.base_url, spec.servers)

    if config.proxy_url:
        record.note(f"dùng proxy dựng sẵn ở {config.proxy_url}, harness không quản vòng đời nó")
        return config.proxy_url, None

    # Nghe trên gateway của mạng riêng nếu có, vì container trên mạng `--internal` **không** tới
    # được `docker0`. Đo ngày 30/09/2026: `curl http://host.docker.internal:8088/` từ container như
    # vậy ra `rc=7`. Nên chọn sai địa chỉ ở đây làm shell của agent mất đường ra, và triệu chứng là
    # một run 0 request từ shell.
    host = mang.gateway if mang is not None else host_address_for_sandbox()
    settings = ProxySettings(
        listen_host=host,
        listen_port=free_port(host),
        evidence_db=out / "evidence.sqlite",
        # Đúng `servers` của đặc tả, không thêm không bớt. `check_base_url_in_scope` ở trên
        # đã bảo đảm `base_url` nằm trong đó.
        servers=spec.servers,
        identities_path=out / "identities.json",
        source_nonce=nonce,
        pha_huy=config.pha_huy,
        mau_pha_huy=tuple(
            (m.method, m.path, m.ly_do)
            for m in mau_tu_spec(spec.operations, config.pha_huy_them, spec._doc)
        ),
        duong_dan_cam=config.duong_dan_cam,
        tham_khao_cam=config.tham_khao_cam,
    )
    proxy = stack.enter_context(ProxyProcess(_ROOT, settings, log_path=out / "mitmdump.log"))
    record.note(f"harness dựng mitmdump ở {proxy.url}, nhật ký ở mitmdump.log")
    return proxy.url, proxy


def _login_sender(
    config: RunConfig, proxy_url: str | None, transport: Any = None, nonce: str = ""
) -> Any:
    """Bộ gửi request đăng nhập. Tách ra để test được mà không cần mạng.

    Đi qua proxy như mọi request khác, nên lần đăng nhập cũng nằm trong kho bằng chứng và
    cũng tính vào ngân sách. Đó là đúng: đăng nhập là một request thật tới mục tiêu.
    """

    def sender(
        method: str, path: str, body: dict[str, Any] | None, headers: dict[str, str]
    ) -> HttpReply:
        import httpx

        with httpx.Client(
            base_url=config.base_url,
            proxy=proxy_url,
            transport=transport,
            timeout=20.0,
        ) as client:
            gui = dict(headers)
            if nonce:
                # Đánh dấu là request hạ tầng. Proxy vẫn ghi nó vào kho bằng chứng, nhưng
                # ngân sách không đếm nó.
                gui["X-Api-Agent-Source"] = nonce
                gui["X-Api-Agent-Kind"] = INFRA
            # `data=` cho form-urlencoded, `json=` cho mọi kiểu còn lại. Chọn theo header mà
            # `LoginFlow.content_type` đã khai, chứ đoán: `dvrestaurant` dùng
            # `OAuth2PasswordRequestForm` của FastAPI nên `POST /token` chỉ nhận form, và gửi JSON
            # vào đó trả 422 với một thông điệp chỉ về credential.
            if gui.get("Content-Type") == "application/x-www-form-urlencoded":
                resp = client.request(method, path, data=body, headers=gui)
            else:
                resp = client.request(method, path, json=body, headers=gui)
            try:
                payload = resp.json()
            except ValueError:
                payload = {}
            return HttpReply(
                status=resp.status_code,
                json=payload if isinstance(payload, dict) else {},
                cookies=cookie_cua(resp.cookies.jar),
            )

    return sender


class RunDangChay:
    """Khoá độc quyền trên thư mục `--out` của một run, nhả khi ra khỏi khối.

    Vì sao cần, 01/10/2026, và nó là một sự cố thật: hai run chạy song song vào cùng một `--out`
    ghi chung `evidence.sqlite`, `findings.json` và `tool_calls.jsonl`. Phát hiện khi kho đã có
    131 request trộn từ hai agent độc lập. Loại hỏng này **im lặng**: cả hai run chạy tới cùng,
    cả hai ghi ra số, và không con số nào mang dấu hiệu nó bị trộn.

    Trạng thái `dang_chay` thêm cùng ngày chữa **chẩn đoán**, không chữa **cách hỏng**. Hai người
    cùng gõ lệnh, hoặc `eval/` chạy lại một ô trong khi lần trước chưa xong, vẫn lẫn y hệt.

    Dùng `fcntl.flock` chứ không một file pid tự chế: khoá của hệ điều hành **tự nhả khi tiến
    trình chết**, kể cả bị `kill -9`, nên một run bị giết không khoá luôn thư mục đó mãi mãi. Một
    file pid tự chế thì phải tự dọn, và chỗ dọn đó không chạy khi bị `kill -9`, tức đúng lúc cần
    nó nhất.

    Tra Strix: không có gì tương ứng, nó chỉ có `asyncio.Lock` trong một tiến trình và để người
    tránh va chạm tên run. Lệnh tra ghi ở `tests/test_runner.py::TestKhoaThuMucRun`.
    """

    def __init__(self, out: Path | str) -> None:
        self._out = Path(out)
        self._f: Any = None

    def __enter__(self) -> RunDangChay:
        import fcntl

        self._out.mkdir(parents=True, exist_ok=True)
        duong_dan = self._out / ".khoa"
        self._f = duong_dan.open("a+")
        try:
            fcntl.flock(self._f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._f.seek(0)
            ai = self._f.read().strip() or "không rõ pid"
            self._f.close()
            self._f = None
            raise SystemExit(
                f"thư mục {self._out} đang có một run khác **đang chạy** (giữ khoá: {ai}). "
                f"Hai run ghi chung một kho bằng chứng thì dữ liệu lẫn và không con số nào mang "
                f"dấu hiệu đó. Dùng `--out` khác, hoặc đợi run kia xong. Xem mục `[VỠ]` ngày "
                f"01/10/2026 trong DECISIONS.md"
            ) from None
        self._f.seek(0)
        self._f.truncate()
        self._f.write(f"pid {os.getpid()}\n")
        self._f.flush()
        return self

    def __exit__(self, *_: object) -> None:
        if self._f is not None:
            self._f.close()
            self._f = None


def _harness_cua(cfg: PromptConfig, config: RunConfig) -> dict[str, Any]:
    """Cờ harness của lần chạy, ghi vào `RunMeta.harness`.

    Đọc từ cấu hình đã nạp, kể cả cờ kế thừa qua `harness_tu`, nên giá trị là giá trị **có hiệu
    lực** chứ không phải giá trị khai trong file.
    """
    out: dict[str, Any] = {k: getattr(cfg, k) for k in (*KHOA_HARNESS, "cua_gac", "cua_chot")}
    out["tool_them"] = list(cfg.tool_them)
    out["duong_dan_cam"] = list(config.duong_dan_cam)
    out["tham_khao_cam"] = list(config.tham_khao_cam)
    return out


def _prompt_chuyen_gia(cfg: PromptConfig, frameworks: Sequence[str]) -> dict[str, str]:
    """Prompt của từng subagent chuyên gia, hoặc rỗng nếu cấu hình không giao việc.

    Rỗng khi cấu hình **không có khối `coordination`**, và nhánh rỗng quan trọng ngang nhánh
    đầy: khai `AgentDefinition` cho một cấu hình không có khối đó thì agent gốc có tool `Agent`
    mà không có hướng dẫn dùng, nên nó gọi bừa hoặc không gọi, và cả hai là nhiễu thêm vào một
    nhánh ablation.
    """
    if "coordination" not in cfg.blocks:
        return {}
    return {ten: assemble(load_expert(ten, cfg), frameworks) for ten in expert_names(cfg)}


def _make_backend(
    name: str,
    meta: RunMeta,
    registry: Any,
    proxy_url: str | None = None,
    cwd: str | None = None,
    expert_prompts: dict[str, str] | None = None,
    ghi_turn: Any = None,
) -> Any:
    if name == "scripted":
        raise ValueError(
            "backend `scripted` cần một kịch bản, dùng `backend_factory` để bơm vào. "
            "Xem `tests/test_runner.py`"
        )
    if name == "agent_sdk":
        from backends.agent_sdk import AgentSdkBackend

        return AgentSdkBackend(
            model=meta.model,
            registry=registry,
            max_concurrent_subagents=meta.max_concurrent_subagents,
            with_shell=meta.with_shell,
            # Không truyền thì `AgentSdkBackend` lấy mặc định `True` và cấu hình `no_tools` chạy
            # với **đủ** sổ tool, tức mục kiểm chứng 3 đo một agent có đủ công cụ mà không gì báo
            # lỗi. Một lượt review context sạch ngày 30/09/2026 bắt được chỗ này: tham số
            # `with_tools` của `build_options` có sẵn và hoạt động, chỉ là không ai nối.
            with_tools=meta.with_tools,
            # Không có nó thì `Bash` của agent đi thẳng ra ngoài, không qua chokepoint.
            proxy_url=proxy_url,
            # Không có nó thì `Bash` của agent `ls` thấy cả repo, gồm file đáp án.
            cwd=cwd,
            # Chuyên gia chỉ có khi cấu hình mang khối `coordination`. Xem `_prompt_chuyen_gia`.
            expert_prompts=expert_prompts,
            # Ghi từng lượt ngay khi nó tới, dòng `S-20`. Không có nó thì một tiến trình bị giết
            # mất trọn `transcript.jsonl`, đúng chuyện bẫy `S-38` đã gây ra thật.
            ghi_turn=ghi_turn,
        )
    if name == "litellm":
        # Đường lui của `docs/PLAN.md:48`, một agent, không subagent. Nó **không** nhận
        # `expert_prompts`, `proxy_url` hay `cwd`: cả ba chỉ có nghĩa với `agent_sdk`, nơi agent tự
        # chạy `Bash` trong container. Vòng lặp ở đây gọi tool qua `registry` nên traffic đi đúng
        # đường `HttpClient` đã cắm vào proxy, không cần biến môi trường nào.
        from backends.litellm import LitellmBackend

        return LitellmBackend(model=meta.model)
    raise ValueError(f"backend {name!r} chưa có")
