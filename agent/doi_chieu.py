"""Khớp sổ tool call với transcript của backend, để biết **agent nào** gọi mỗi lời gọi.

Hàm thuần, không đọc file, không gọi mạng. `agent/record.py` là chỗ đọc ghi, module này chỉ
tính. Tách ra vì nó là một thuật toán có thể sai im lặng, và chỗ chứng minh nó không sai là
`tests/test_doi_chieu.py` chứ không phải một run thật 9 usd.

**Vì sao phải khớp chứ không truyền thẳng id.** `Registry` dùng chung cho cả run, và lời gọi tới
nó đi qua tầng MCP của SDK. Tầng đó **không** đưa `tool_use_id` thật xuống handler: đã kiểm trên
SDK 0.2.161, `claude_agent_sdk/__init__.py:594` định nghĩa `run_tool(tool_name, arguments)` và gọi
`tool_def.handler(arguments)` ở dòng 607, tức handler chỉ nhận đối số. Nên
`backends/agent_sdk._wrap_one` phải tự sinh id, và nó sinh dạng `f"{ten}-{next(dem)}"` với một
`itertools.count()` **riêng cho từng tool**. Hệ quả: sổ mang id `http_request-7`, transcript mang
id `toolu_01Dp...`, và hai không gian id không có một phần tử chung nào.

Đo được chuyện đó tốn gì, trên `runs/muc9b` ngày 04/10/2026: 163 trên 332 dòng sổ mang nhãn
`khong_ro`, và `RunRecord.ghi_loi_goi_ngoai_so` ghi đôi **toàn bộ** 169 lời gọi của transcript vì
không id nào của nó tìm thấy trong sổ. Sổ 332 dòng cho 163 lời gọi thật.

**Khoá khớp.** Chính hình dạng id của `_wrap_one` cho sẵn khoá: cặp (tên tool, thứ tự trong tên
đó). Phía sổ thứ tự nằm ngay trong id, phía transcript thì đếm theo thứ tự dòng. Hai ràng buộc
người học chốt ngày 01/10/2026 chống lại chỗ yếu của cách này, là bốn chuyên gia chạy song song
làm thứ tự lời gọi đan nhau:

1. So thêm `arguments` đã cắt ngắn, không chỉ so tên tool
2. Số lời gọi hai bên không bằng nhau thì **không khớp gì cả** trong nhóm tên đó

Chỗ yếu còn lại, nói ra chứ không che: `Registry.call` ghi dòng sổ **sau khi tool chạy xong**, nên
hai lời gọi cùng tên của hai agent khác nhau chạy song song vào sổ theo thứ tự **kết thúc**, còn
transcript theo thứ tự **gọi**. Khi hai lời gọi đó có đối số khác nhau thì ràng buộc 1 bắt được và
cả nhóm thành `khong_ro`, đúng chiều an toàn. Khi chúng có đối số **giống nhau** thì không phép nào
bắt được, và hai dòng bị đổi chủ cho nhau. Lúc đó tổng theo từng agent vẫn đúng, chỉ dòng nào của
ai là sai. Dấu hiệu sai của chuyện này ghi ở mục 38 `docs/DIVERGENCE.md`.

Tra Strix trước khi viết, 04/10/2026. Strix **có** cơ chế cho bài toán này và nó dùng không được ở
đây, nên đây là một lần đối chiếu đáng giá dù kết luận là không chép:

    grep -rn "ContextVar" vendor/strix/strix/ | grep '\\.py:'
    grep -n "agent_id" vendor/strix/strix/interface/tui/live_view.py

- `vendor/strix/strix/telemetry/logging.py:20` khai `_AGENT_ID: ContextVar`, và `:28` có
  `set_agent_id()` với chú thích "mutations are isolated to the current asyncio task". Đó là cách
  đúng khi **mình** chạy vòng lặp agent: đặt biến ngữ cảnh ở đầu mỗi agent rồi mọi lớp bên dưới
  đọc được mà không phải truyền tay. Ở đây dùng không được vì subagent do tiến trình CLI của
  Claude Code chạy, không do tiến trình Python này chạy, nên không có chỗ nào để đặt biến. Đây là
  khác biệt về **kiến trúc**, không phải về lựa chọn
- `vendor/strix/strix/interface/tui/live_view.py:333` khoá event theo `(agent_id, call_id)` và
  **nhận `agent_id` từ người gọi**, được vì tầng TUI của Strix điều phối theo từng luồng agent nên
  nó biết sẵn. Ở đây không tầng nào biết sẵn
- Và một chỗ đáng ghi về chính Strix: `set_agent_id` **không được gọi ở đâu cả**, kiểm bằng
  `grep -rn "set_agent_id" vendor/strix/strix/` ra đúng một dòng định nghĩa. Tức Strix dựng móc
  rồi để trống, và trường `agent_id` trong log của nó luôn là `-`. Nên không có bản mẫu nào để
  chép cả, kể cả khi kiến trúc có cho phép
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from backends.base import ToolCall, Turn
from tools.registry import MAX_ARG_LOG

# Nhãn của agent gốc. Một chuỗi chứ không `None`: `None` không phân biệt được "của agent gốc" với
# "chưa gán", mà một run cũ không có cột này và một run mới có đều tồn tại cùng lúc trong `runs/`.
ROOT = "root"

# Nhãn của dòng **không khớp được**. Khác hẳn `root`, và đó là cả lý do nó tồn tại: gộp một dòng
# không khớp vào `root` làm con số của agent gốc lớn hơn thật, mà mục kiểm chứng 9b so đúng con số
# đó. Một phép đối chiếu hụt phải nói là hụt.
KHONG_RO = "khong_ro"

# `MAX_ARG_LOG` nhập từ `tools.registry` chứ không gõ lại: bên sổ đã cắt chuỗi ở đó rồi còn bên
# transcript thì chưa, nên hai hằng lệch nhau là vân tay hai bên không bao giờ bằng nhau.
#
# Tool của MCP server phơi cho model dưới dạng `mcp__<server>__<tool>`, còn sổ ghi tên trần vì
# `Registry` không biết gì về MCP. Không gỡ tiền tố thì không tên nào khớp.
# Tên MCP server của harness. Phải bằng `backends.agent_sdk.SERVER_NAME`, và máy kiểm chuyện đó ở
# `tests/test_doi_chieu.py::test_hang_ten_server_khop_voi_backend`. Chép hằng chứ import, để module
# này giữ được tính chất "không import backend nào" mà docstring đầu file khai.
TEN_SERVER = "api_agent"

# Gỡ **đúng** tiền tố của server mình, không gỡ mọi tiền tố dạng `mcp__<gì cũng được>__`.
#
# Bản trước gỡ mọi tiền tố, và nó hỏng theo một cách đo được trên `runs/20261005-crapi-full`:
# cả 4 chuyên gia đều gõ sai tên server đúng một lần (`mcp__api_abent__http_request`,
# `mcp__api_afgent__noop`, `mcp__api_abr__http_request`), ba trong số đó thành `http_request` sau
# khi gỡ, nên transcript đếm 306 còn sổ đếm 303, và ràng buộc "lệch số lượng thì không khớp gì cả"
# bỏ cả nhóm. **303 trên 439 dòng sổ mất danh tính agent vì ba lời gọi SDK đã từ chối.**
#
# Một lời gọi mang tên server khác thì **không bao giờ** tới được `Registry`, nên gộp nó vào nhóm
# tên thật là trộn hai thứ khác loại. Giữ nguyên tên thì nó thành nhóm riêng, không có dòng sổ nào
# ứng với nó, và `chua_vao_so` ghi bù nó dưới tên đầy đủ.
_TIEN_TO_MCP = re.compile(rf"^mcp__{re.escape(TEN_SERVER)}__(?=.)")


def dem_request_lap(dong_so: Iterable[Mapping[str, Any]]) -> tuple[int, int]:
    """Số lần `http_request` gửi **lại y nguyên**, và trong đó bao nhiêu lần là **chéo agent**.

    Khoá so là (method, đường dẫn, danh tính, thân, truy vấn), tức đúng tập làm nên một request.
    Đổi danh tính **không** tính là gửi lại: đó là một cặp đối chứng. Đổi thân cũng không: đó là
    một phép đối chứng tải.

    Trả về `(so_lap, so_lap_cheo_agent)`. `so_lap` là tổng số lần gửi **thừa**, tức `n - 1` cho
    mỗi khoá xuất hiện `n` lần. `so_lap_cheo_agent` là phần của `so_lap` mà khoá đó được **từ hai
    agent khác nhau** gửi, và nó là con số gần nghĩa "việc làm trùng" nhất: một loạt brute force
    của cùng một agent là phép lặp có chủ ý, còn hai agent gửi đúng một request thì không phải
    chủ ý của ai cả.

    `khong_ro` **không** tính là một agent. Nó nghĩa là phép đối chiếu không khớp được dòng đó,
    và gộp nó vào thành chéo sẽ thổi con số lên mỗi lần phép đối chiếu hụt, mà nó vừa hụt 303 trên
    439 dòng ngày 05/10/2026.

    **Chỉ đếm `http_request`**, không đếm `shell`: một dòng `shell` mang một chuỗi lệnh, và hai
    lệnh `curl` khác nhau về hình thức có thể là cùng một request. Nói ra chỗ hẹp này chứ không
    giả vờ con số phủ cả run.

    Vì sao hai con số này đáng có, đo trên 14 run ngày 05/10/2026: phần gửi lại chiếm **10 tới 39
    phần trăm** số request dò, và phần chéo agent chiếm 14 trên 20 lần lặp ở
    `runs/20261005-full-p4`, nơi `GET /users/v1/_debug` được gửi **12 lần** bởi agent gốc cộng ba
    chuyên gia. `usage.requests` là mẫu số của chỉ số chi phí ở mục 5.2, và phần chéo agent là
    biến gây nhiễu của mục kiểm chứng 8.
    """
    theo_khoa: dict[tuple[Any, ...], list[str]] = defaultdict(list)
    for d in dong_so:
        if chuan_hoa_ten(str(d.get("name", ""))) != "http_request":
            continue
        a = d.get("arguments")
        if not isinstance(a, Mapping):
            continue
        khoa = (
            str(a.get("method", "")).upper(),
            str(a.get("path", "")),
            str(a.get("as_identity", "")),
            van_tay_doi_so({"b": a.get("json_body")}),
            van_tay_doi_so({"q": a.get("query")}),
            # `headers` vào khoá, thêm 05/10/2026 sau một lượt review context sạch. `http_request`
            # nhận một tham số `headers`, nên hai lời gọi khác nhau **đúng ở header**, ví dụ một
            # phép thử `X-Forwarded-For` hay đổi `Content-Type`, bị đếm là "gửi lại y nguyên".
            # Theo đúng lý lẽ của docstring này, đổi thân không tính là gửi lại vì nó là một phép
            # đối chứng tải, thì header cũng vậy. Đo lại trên 14 sổ: `request_lap` của
            # `crapi-full` 48 xuống 46, `crapi-p4` 36 xuống 35, các run khác không đổi.
            van_tay_doi_so({"h": a.get("headers")}),
        )
        theo_khoa[khoa].append(str(d.get("agent_id") or ROOT))
    so_lap = 0
    so_cheo = 0
    for agents in theo_khoa.values():
        n = len(agents)
        if n < 2:
            continue
        so_lap += n - 1
        # Phần **chéo agent** đếm trên số dòng **biết chủ**, không trên cả nhóm. Một lượt review
        # context sạch ngày 05/10/2026 bắt chỗ này: nhóm `[root, A, khong_ro]` cho `so_cheo = 2`
        # trong khi chỉ 2 dòng biết chủ, tức phần chéo đúng là 1. Docstring khai "`khong_ro` không
        # tính là một agent", và câu đó đúng ở cửa mở mà sai ở con số.
        #
        # Chưa hiện trên dữ liệu đang có: lượt review so hai cách đếm trên 7 run có `so_cheo > 0`
        # và cả 7 ra bằng nhau, 0 dòng `khong_ro` bị tính. Nó sẽ hiện lần đầu phép đối chiếu
        # `agent_id` hụt một phần, tức đúng ca mà `test_agent_khong_ro_khong_tinh_la_cheo` tồn tại
        # để chống.
        biet = [x for x in agents if x != KHONG_RO]
        if len(set(biet)) > 1:
            so_cheo += len(biet) - 1
    return so_lap, so_cheo


def chuan_hoa_ten(ten: str) -> str:
    """Tên tool như `Registry` biết nó, tức đã gỡ tiền tố MCP của **server mình**."""
    return _TIEN_TO_MCP.sub("", ten)


def van_tay_doi_so(arguments: Mapping[str, Any]) -> str:
    """Vân tay của đối số, **đối xứng** giữa sổ và transcript.

    Phải đối xứng, nếu không ràng buộc "so thêm đối số" quay lại loại đúng những cặp khớp thật.
    Hai bên cắt ngắn khác nhau: `tools.registry._doi_so_cho_so` cắt từng giá trị chuỗi ở
    `MAX_ARG_LOG`, còn `agent.record._doi_so_an_toan` không cắt gì. Nên ở đây cắt lại cả hai bên.

    Giá trị không serialize được thì `repr` riêng giá trị đó, cùng cách hai hàm kia làm, để một
    kiểu lạ chỉ hỏng một trường chứ không hỏng cả phép đối chiếu.
    """
    phan: list[str] = []
    for ten in sorted(arguments):
        gia_tri = arguments[ten]
        if isinstance(gia_tri, str):
            goi = gia_tri[:MAX_ARG_LOG]
        else:
            try:
                goi = json.dumps(gia_tri, sort_keys=True, ensure_ascii=False, allow_nan=False)[
                    :MAX_ARG_LOG
                ]
            except (TypeError, ValueError):
                goi = repr(gia_tri)[:MAX_ARG_LOG]
        phan.append(f"{ten}={goi}")
    return "\x00".join(phan)


@dataclass(frozen=True, slots=True)
class KetQuaGhep:
    """Kết quả một lần khớp.

    `nhan` song song với danh sách dòng sổ đưa vào, **cùng độ dài**, vì người gọi ghi lại cả file
    sổ theo thứ tự đó. Thiếu một nhãn là lệch mọi dòng phía sau.
    """

    nhan: list[str]
    # Lời gọi của transcript **không** có dòng sổ nào ứng với nó, tức SDK đã chặn trước
    # `Registry`. `RunRecord.ghi_loi_goi_ngoai_so` ghi bù đúng danh sách này.
    chua_vao_so: tuple[ToolCall, ...] = ()
    # Tên tool bị bỏ khớp vì hai bên lệch số lượng, và vì đối số không khớp. Hai lý do khác nhau
    # nên tách hai danh sách: lệch số lượng là transcript hụt, lệch đối số là ghép sai cặp.
    ten_lech_so_luong: tuple[str, ...] = ()
    ten_lech_doi_so: tuple[str, ...] = ()
    so_khop_theo_id: int = 0
    so_khop_theo_thu_tu: int = 0


@dataclass(slots=True)
class _MucTranscript:
    call: ToolCall
    nhan: str
    ten: str
    van_tay: str
    da_dung: bool = False


def _muc_transcript(turns: Iterable[Turn]) -> list[_MucTranscript]:
    ra: list[_MucTranscript] = []
    for t in turns:
        nhan = t.agent_id or ROOT
        for c in t.calls:
            ra.append(
                _MucTranscript(
                    call=c,
                    nhan=nhan,
                    ten=chuan_hoa_ten(c.name),
                    van_tay=van_tay_doi_so(c.arguments),
                )
            )
    return ra


@dataclass(slots=True)
class _MucSo:
    vi_tri: int
    ten: str
    van_tay: str
    # Thứ tự lời gọi trong nhóm cùng tên, đọc từ id. `None` khi id không mang hình dạng
    # `"<tên>-<số>"`, và lúc đó dùng vị trí dòng.
    thu_tu: int | None = None


def _thu_tu_tu_id(ma: object, ten: str) -> int | None:
    """Thứ tự lời gọi, đọc từ id dạng `"<tên tool>-<số>"` mà `_wrap_one` sinh ra.

    Vì sao đọc từ id chứ từ vị trí dòng, và đây là chỗ đi xa hơn thứ đã chốt ngày 01/10/2026:
    `backends/agent_sdk._wrap_one` gán số thứ tự lúc tool **được gọi**, còn
    `tools.registry.Registry.call` ghi dòng sổ lúc tool **chạy xong**. Hai thứ tự đó khác nhau
    ngay khi hai lời gọi chạy song song, mà transcript ghi theo thứ tự **gọi**. Nên đọc từ id là
    đọc đúng cái thứ tự mà transcript dùng.

    Đòi tên trong id khớp với tên của dòng: một dòng tên `shell` mang id `http_request-3` là id
    không nhất quán, và tin vào nó thì tệ hơn là bỏ qua nó.
    """
    if not isinstance(ma, str):
        return None
    truoc, dau, sau = ma.rpartition("-")
    if not dau or chuan_hoa_ten(truoc) != ten or not sau.isdigit():
        return None
    return int(sau)


def ghep_so_voi_transcript(
    dong_so: Sequence[Mapping[str, Any]],
    turns: Iterable[Turn],
) -> KetQuaGhep:
    """Gán nhãn agent cho từng dòng sổ, và nói lời gọi nào của transcript chưa vào sổ.

    Hai lượt, và lượt theo id đi trước:

    1. **Theo `call_id`.** Chính xác tuyệt đối khi hai bên cùng một không gian id, và backend
       `scripted` đúng là như vậy vì nó truyền thẳng `ToolCall` của kịch bản vào `Registry`. Lượt
       này còn thắng lượt sau ở một chỗ thật: `Registry` ghi dòng sổ sau khi tool chạy xong, nên
       hai lời gọi song song vào sổ theo thứ tự kết thúc chứ không theo thứ tự gọi, và chỉ id nói
       đúng được ai là ai
    2. **Theo cặp (tên tool, thứ tự trong tên đó)**, trên phần còn lại của cả hai bên
    """
    muc_tr = _muc_transcript(turns)
    nhan: list[str] = [KHONG_RO] * len(dong_so)

    # Lượt 1, theo id.
    theo_id: dict[str, _MucTranscript] = {}
    for m in muc_tr:
        # Id trùng trong transcript là chuyện không nên xảy ra. Giữ muc đầu, vì ghi đè thì lời gọi
        # sau mượn nhãn của lời gọi trước.
        theo_id.setdefault(m.call.id, m)

    con_lai_so: list[_MucSo] = []
    so_khop_id = 0
    for i, d in enumerate(dong_so):
        ma = d.get("call_id")
        ten_dong = chuan_hoa_ten(str(d.get("name", "")))
        theo = theo_id.get(str(ma)) if isinstance(ma, str) else None
        # Đòi **cả tên tool** khớp, không chỉ id. Siết ngày 04/10/2026: lượt 2 kiểm cả tên và đối
        # số còn lượt 1 trước đó chỉ kiểm id, nên một id trùng tình cờ giữa hai không gian id gán
        # sai chủ **mà không cảnh báo gì**, và nó còn làm `chua_vao_so` chứa một lời gọi đã vào
        # sổ. Một lượt review context sạch tìm ra. Tiền đề hiện chưa đạt được, vì `agent_sdk`
        # dùng hai không gian id rời nhau và `scripted` thì id với tên đi cùng một `ToolCall`,
        # nên đây là siết trước chứ không phải sửa một lỗi đang nổ.
        if theo is not None and not theo.da_dung and theo.ten == ten_dong:
            theo.da_dung = True
            nhan[i] = theo.nhan
            so_khop_id += 1
            continue
        con_lai_so.append(
            _MucSo(
                vi_tri=i,
                ten=ten_dong,
                van_tay=van_tay_doi_so(d.get("arguments") or {}),
                thu_tu=_thu_tu_tu_id(ma, ten_dong),
            )
        )

    # Lượt 2, theo (tên, thứ tự). Giữ nguyên thứ tự xuất hiện của cả hai bên.
    so_theo_ten: dict[str, list[_MucSo]] = defaultdict(list)
    for s in con_lai_so:
        so_theo_ten[s.ten].append(s)
    # Sắp lại theo thứ tự đọc từ id, nhưng **chỉ** khi cả nhóm đều đọc được. Một nhóm trộn id hai
    # hình dạng thì không có thứ tự nào đúng cho cả nhóm, và lúc đó giữ nguyên vị trí dòng là lựa
    # chọn không thêm giả định nào.
    # Tên nào có thứ tự trùng nhau trong sổ thì **không khớp gì cả**, cùng luật với lệch số lượng.
    #
    # Siết ngày 04/10/2026 sau một lượt review context sạch, và lần sửa đầu đi sai hướng nên ghi
    # lại: bản đầu chỉ **bỏ việc sắp lại** khi có thứ tự trùng, tức lui về thứ tự dòng. Phép đột
    # biến cho `KHONG BAT DUOC`, và dựng tay một ví dụ thì thấy vì sao: với một nhóm thứ tự trùng
    # **hoàn toàn** thì `sort` ổn định giữ nguyên thứ tự dòng nên hai nhánh cho cùng kết quả, còn
    # với một nhóm trùng **một phần** thì lui về thứ tự dòng cho kết quả **xấu hơn**. Nên cách
    # đúng không phải lui, mà là từ chối khớp: thứ tự trùng nghĩa là id không nói được thứ tự gọi,
    # và một phép đối chiếu không biết thì phải nói là không biết.
    ten_trung_thu_tu: list[str] = []
    for ten, ben in so_theo_ten.items():
        tt = [x.thu_tu for x in ben]
        if any(x is None for x in tt):
            # Không đọc được từ id, ví dụ backend `scripted`. Dùng thứ tự dòng, đó là nhánh lui
            # hợp lệ và có phép kiểm riêng.
            continue
        if len(set(tt)) != len(tt):
            ten_trung_thu_tu.append(ten)
            continue
        ben.sort(key=lambda x: (x.thu_tu is None, x.thu_tu))
    tr_theo_ten: dict[str, list[_MucTranscript]] = defaultdict(list)
    for m in muc_tr:
        if not m.da_dung:
            tr_theo_ten[m.ten].append(m)

    lech_so_luong: list[str] = []
    lech_doi_so: list[str] = []
    so_khop_thu_tu = 0
    for ten, ben_so in so_theo_ten.items():
        ben_tr = tr_theo_ten.get(ten, [])
        if ten in ten_trung_thu_tu:
            lech_so_luong.append(ten)
            continue
        if len(ben_so) != len(ben_tr):
            # Ràng buộc 2: không khớp gì cả. Kể cả cặp đầu trông đúng, vì không biết bên nào hụt ở
            # chỗ nào thì mọi cặp sau chỗ hụt đều lệch một, và lệch một là sai chủ chứ không phải
            # xấp xỉ.
            lech_so_luong.append(ten)
            continue
        if any(s.van_tay != m.van_tay for s, m in zip(ben_so, ben_tr, strict=True)):
            # Ràng buộc 1: đối số lệch nghĩa là ghép sai cặp. Bỏ cả nhóm chứ không bỏ riêng cặp
            # lệch, vì một cặp lệch thường là dấu hiệu cả dãy bị xoay, không phải một chỗ hỏng lẻ.
            lech_doi_so.append(ten)
            continue
        for s, m in zip(ben_so, ben_tr, strict=True):
            m.da_dung = True
            nhan[s.vi_tri] = m.nhan
            so_khop_thu_tu += 1

    # Lời gọi transcript chưa vào sổ. **Chỉ** tính những tên đã khớp xong sạch sẽ: một tên bị bỏ
    # khớp nghĩa là không biết cặp nào ứng cặp nào, và lúc đó coi phần dư là "SDK đã chặn" rồi ghi
    # thêm dòng sổ là tự tạo ra một lời gọi tool chưa từng xảy ra.
    bo_khop = set(lech_so_luong) | set(lech_doi_so)
    chua_vao_so = tuple(m.call for m in muc_tr if not m.da_dung and m.ten not in bo_khop)

    return KetQuaGhep(
        nhan=nhan,
        chua_vao_so=chua_vao_so,
        ten_lech_so_luong=tuple(sorted(lech_so_luong)),
        ten_lech_doi_so=tuple(sorted(lech_doi_so)),
        so_khop_theo_id=so_khop_id,
        so_khop_theo_thu_tu=so_khop_thu_tu,
    )
