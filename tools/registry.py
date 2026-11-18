"""Sổ đăng ký tool, kèm bộ sinh JSON schema từ signature Python.

Hai luật đáng nhớ:

1. **`call` không bao giờ ném ra ngoài.** Mọi lỗi thành một `ToolResult` có `is_error`, vì
   lỗi của tool là thông tin gửi ngược cho model chứ không phải sự cố của chương trình.
   Model đọc được lỗi thì nó sửa và thử lại, còn một exception lọt ra thì làm sập cả run.
2. **Schema sinh từ type hints, không khai tay.** `docs/PLAN.md` giả định tool phơi dưới
   dạng `mcp__api__*`, và MCP bắt buộc `inputSchema`. Khai tay thì schema lệch khỏi
   signature mà không ai biết.

Không kéo `pydantic`. Bề mặt tool của đồ án chỉ dùng vài kiểu, và một bộ sinh ngắn thì test
được từng nhánh. Cách làm tham khảo `@function_tool` của `openai-agents` mà Strix dùng, xem
`vendor/strix/strix/tools/proxy/tools.py:109-166`, nhưng viết lại gọn hơn vì ta không cần
`strict_mode`, `griffe`, hay nhiều kiểu docstring.
"""

from __future__ import annotations

import inspect
import json
import logging
import time
import types
import typing
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, get_args, get_origin

from backends.base import ToolCall, ToolResult

log = logging.getLogger(__name__)

# Chuỗi model hay gửi thay cho việc bỏ hẳn một tham số tuỳ chọn. Chỉ áp cho tham số tuỳ
# chọn, không áp cho tham số bắt buộc kiểu chuỗi, vì ở đó `"null"` có thể là nội dung thật.
NULLISH = frozenset({"null", "none", "nil", "undefined"})

_SIMPLE: dict[Any, str] = {str: "string", int: "integer", float: "number", bool: "boolean"}

# Các mục docstring kiểu Google đứng sau `Args:`. Gặp một trong số này là hết phần tham số.
_SECTION_HEADERS = frozenset(
    {
        "Returns:",
        "Return:",
        "Raises:",
        "Yields:",
        "Yield:",
        "Examples:",
        "Example:",
        "Note:",
        "Notes:",
        "Attributes:",
        "Warning:",
        "Warnings:",
        "Todo:",
    }
)


class ToolError(Exception):
    """Tool thất bại một cách có lường trước, ví dụ mục tiêu trả về 500.

    Nội dung sẽ được đưa nguyên văn cho model, nên viết cho model đọc hiểu.
    """


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    description: str
    fn: Callable[..., str]
    schema: dict[str, Any] = field(default_factory=dict)


# Trần độ dài đối số ghi vào sổ tool call. Đối số cần cho câu hỏi "agent dùng shell vào việc gì",
# nhưng một `submit_finding` mang payload dài và sổ không phải chỗ giữ nó, kho bằng chứng mới là chỗ
# đó.
MAX_ARG_LOG = 500


def _doi_so_cho_so(arguments: dict[str, Any]) -> dict[str, Any]:
    """Đối số của một lời gọi tool, cắt ngắn **theo từng giá trị** chứ không theo cả dòng.

    Bản trước ghi `repr(arguments)[:MAX_ARG_LOG]`, tức một chuỗi `repr` của Python cắt cụt giữa
    chừng. Đo trên run thật đầu tiên ngày 01/10/2026: **96 trên 98 dòng không parse ngược được**,
    cả bằng `json.loads` lẫn `ast.literal_eval`, vì chuỗi đứt giữa một giá trị.

    Chuyện đó đắt hơn một bất tiện. Mục 32 `docs/DIVERGENCE.md` chốt sổ này là **hiện vật của phép
    đo**, dựng để trả lời câu hỏi bằng số sau khi run xong. Nhưng chuyện đáng giá nhất của run đầu
    tiên, agent thử nộp cùng một finding **năm lần** rồi bỏ cuộc, không trả lời được từ sổ: không
    đọc được nó nộp `parameter` gì, cũng không đọc được vì sao bị từ chối. Phải mở SQLite và suy
    ngược từ `findings.json`, và ở 36 run thì không ai suy tay được. Xem mục `[VỠ]` ngày
    01/10/2026 trong `DECISIONS.md`.

    Cách sửa giữ nguyên hai tính chất mà bản trước có lý khi đòi: dòng không bao giờ làm chết một
    run, và nó không phình. Giá trị nào không serialize được thì `repr` **riêng giá trị đó**, nên
    một kiểu lạ chỉ làm hỏng một trường chứ không hỏng cả dòng.
    """
    ra: dict[str, Any] = {}
    for ten, gia_tri in arguments.items():
        if isinstance(gia_tri, str):
            ra[ten] = gia_tri[:MAX_ARG_LOG]
        elif isinstance(gia_tri, bool | int | float | None):
            ra[ten] = gia_tri
        else:
            try:
                json.dumps(gia_tri, allow_nan=False)
            except (TypeError, ValueError):
                ra[ten] = repr(gia_tri)[:MAX_ARG_LOG]
            else:
                ra[ten] = gia_tri
    return ra


class Registry:
    def __init__(self, observer: Callable[[dict[str, Any]], None] | None = None) -> None:
        """`observer` nhận một dòng sổ cho **mỗi** lời gọi tool, kể cả lời gọi thất bại.

        Vì sao hook đặt ở đây: đây là chỗ duy nhất mọi tool đi qua. Đặt ở từng tool thì mỗi tool mới
        là một lần phải nhớ, và chỗ phải nhớ là chỗ sẽ quên.

        Vì sao cần một **sổ** chứ không chỉ `usage.tool_calls`, tức một con số. Bốn chỗ cần nó:
        câu hỏi tuần 3 của `docs/PLAN.md` "agent dùng shell vào việc gì"; dấu hiệu sai của mục 30
        `docs/DIVERGENCE.md` đếm số lần agent thử gọi một tool tên `Bash` rồi bị từ chối; dấu hiệu
        sai của mục 31 so số request `source=shell` với số lần gọi tool `shell`; và hai việc
        `PROGRESS.md` hoãn vì "cần một sổ chưa có".

        **Lời gọi tới một tool không tồn tại cũng vào sổ**, và đó là dòng quan trọng nhất: dấu hiệu
        sai của mục 30 đếm đúng loại dòng đó.

        **Đã tra Strix, và tra bù sau khi viết chứ không trước, tức sai luật một lần.**
        `vendor/strix/strix/interface/tui/live_view.py:322-345` **có** ghi tool call, mang
        `tool_name`, `args`, `status`, `agent_id`, `call_id`. Ba điều rút ra:

        1. Hình dạng đúng: ghi tên tool cộng đối số là thứ Strix cũng làm, nên không phải tự chế
        2. Nó nằm ở tầng **TUI**, tức để người xem theo dõi, không phải hiện vật đo được. Ở đây sổ
           nằm trong sổ kết quả của run vì nó là dữ liệu của phép đo. Xem mục 32
           `docs/DIVERGENCE.md`
        3. **Strix có `agent_id`, sổ này chưa có.** Strix khoá theo `(agent_id, call_id)` vì
        subagent
           cũng gọi tool. Sổ này chỉ có `call_id`, nên khi subagent vào ở chặng 2 thì nó **không
           phân
           biệt được** agent nào gọi, và câu hỏi tuần 3 "agent dùng shell vào việc gì" mất nghĩa.
           Chưa thêm vì `Registry` hiện dùng chung cho cả run và nó không biết agent nào đang gọi.
           Đây là một khoản nợ đã biết, ghi ở mục 32 kèm mốc xem lại
        """
        self._tools: dict[str, Tool] = {}
        self._observer = observer
        # Cửa chốt trước khi agent gốc dừng, `agent/cua_chot.py`. Runner gắn, backend đọc. Đặt ở
        # đây vì `Registry` là thứ duy nhất đi tới backend mà runner đã dựng xong.
        self.cua_chot: Any = None
        # Ghi lại chuyên gia đã bung, **lúc đang chạy**, cho cửa chốt. Runner gắn, backend
        # đọc rồi nối vào hook `SubagentStart`. Xem mục 320 `DECISIONS.md`.
        self.ghi_chuyen_gia_da_bung: Any = None

    def tool(
        self, name: str, description: str
    ) -> Callable[[Callable[..., str]], Callable[..., str]]:
        """Đăng ký một tool.

        **`description` là thứ duy nhất của phần mô tả mà model đọc được.** Docstring của `fn`
        **không** đi tới model, chỉ các dòng dưới `Args:` đi tới, và chúng đi qua `inputSchema`.
        Ghi ra đây vì chỗ này đã hỏng một lần: ngày 30/09/2026 tool `shell` được viết với một
        docstring dài giải thích rằng mục tiêu phải gọi bằng `host.docker.internal` thay cho
        `localhost`, và không dòng nào trong đó tới được model. Một phép kiểm bắt được, nhưng nếu
        không thì run đầu tiên sẽ là agent gõ `curl localhost:5000` trong container, nhận connection
        refused, và kết luận mục tiêu không chạy.

        Nên luật là: thứ model **phải** biết để dùng tool đúng thì viết vào `description` hoặc vào
        dòng `Args:`. Docstring là cho người đọc mã.
        """

        def decorate(fn: Callable[..., str]) -> Callable[..., str]:
            self.add(Tool(name=name, description=description, fn=fn, schema=build_schema(fn)))
            return fn

        return decorate

    def add(self, tool: Tool) -> None:
        if tool.name in self._tools:
            raise ValueError(f"tool ten {tool.name!r} da dang ky roi")
        self._tools[tool.name] = tool

    def names(self) -> list[str]:
        return sorted(self._tools)

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def schema_of(self, name: str) -> dict[str, Any]:
        tool = self._tools[name]
        return tool.schema

    def tool_specs(self) -> list[dict[str, Any]]:
        """Khai báo tool theo hình dạng MCP. Đây là thứ backend đưa cho model."""
        return [
            {"name": t.name, "description": t.description, "inputSchema": t.schema}
            for t in (self._tools[n] for n in self.names())
        ]

    def call(self, call: ToolCall) -> ToolResult:
        """Gọi một tool, và ghi một dòng sổ nếu có `observer`."""
        bat_dau = time.monotonic()
        ra = self._call(call)
        if self._observer is not None:
            try:
                self._observer(
                    {
                        "call_id": call.id,
                        "name": call.name,
                        "arguments": _doi_so_cho_so(call.arguments),
                        "is_error": ra.is_error,
                        "result_len": len(ra.content),
                        # Nội dung kết quả **chỉ** lưu khi hỏng, và cắt ngắn. Lý do ở
                        # `_doi_so_cho_so`: không có nó thì "vì sao bị từ chối" biến mất.
                        **({"error_text": ra.content[:MAX_ARG_LOG]} if ra.is_error else {}),
                        "ms": round((time.monotonic() - bat_dau) * 1000),
                    }
                )
            except Exception:
                # Sổ hỏng **không** được làm chết một run. Một run tốn hạn mức của nhóm, một dòng
                # sổ thì không.
                log.exception("khong ghi duoc so tool call cho %s", call.name)
        return ra

    def _call(self, call: ToolCall) -> ToolResult:
        tool = self._tools.get(call.name)
        if tool is None:
            danh_sach = ", ".join(self.names()) or "khong co tool nao"
            return ToolResult(
                call_id=call.id,
                content=f"khong co tool ten {call.name!r}. Tool dang co: {danh_sach}",
                is_error=True,
            )

        try:
            arguments = coerce_arguments(call.arguments, tool.schema)
        except CoercionError as exc:
            return ToolResult(call_id=call.id, content=f"{call.name}: {exc}", is_error=True)

        try:
            bound = inspect.signature(tool.fn).bind(**arguments)
        except TypeError as exc:
            return ToolResult(
                call_id=call.id,
                content=f"tham so sai cho tool {call.name!r}: {exc}",
                is_error=True,
            )

        try:
            content = tool.fn(*bound.args, **bound.kwargs)
        except ToolError as exc:
            return ToolResult(call_id=call.id, content=str(exc), is_error=True)
        except Exception as exc:
            # Traceback ở lại trong log của harness, không đi vào context model. Dòng cuối
            # của traceback có thể chứa URL đầy đủ kèm query string hoặc dữ liệu nội bộ,
            # và context model là thứ sẽ được trích vào luận văn.
            log.exception("tool %s loi khong luong truoc", call.name)
            return ToolResult(
                call_id=call.id,
                content=f"tool {call.name!r} loi khong luong truoc: {type(exc).__name__}: {exc}",
                is_error=True,
            )

        return ToolResult(call_id=call.id, content=content)


# sinh schema


class CoercionError(Exception):
    """Đối số không sửa được. Thông điệp nói rõ trường nào và cần kiểu gì."""


def build_schema(fn: Callable[..., Any]) -> dict[str, Any]:
    """Dựng JSON Schema cho tham số của một hàm, từ type hints và docstring."""
    sig = inspect.signature(fn)
    hints = typing.get_type_hints(fn)
    mo_ta = docstring_params(fn)

    properties: dict[str, Any] = {}
    required: list[str] = []

    for ten, param in sig.parameters.items():
        if ten not in hints:
            raise TypeError(
                f"tham số {ten!r} của tool {fn.__name__!r} thiếu type hint. Schema sinh từ "
                f"type hints nên mọi tham số phải có"
            )
        node = json_type(hints[ten], fn.__name__, ten)
        if ten in mo_ta:
            node["description"] = mo_ta[ten]
        if param.default is inspect.Parameter.empty:
            required.append(ten)
        else:
            node["default"] = param.default
        properties[ten] = node

    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def json_type(hint: Any, ten_tool: str, ten_tham_so: str) -> dict[str, Any]:
    """Đổi một type hint thành một node JSON Schema.

    Chỉ nhận các kiểu mà bề mặt tool của đồ án dùng tới. Gặp kiểu lạ thì hỏng **lúc đăng
    ký**, tức lúc import, chứ không phải lúc chạy: một schema thiếu chỉ lộ ra khi model đã
    gọi sai, và lúc đó đã tốn một lượt.
    """
    origin = get_origin(hint)

    if origin is Literal:
        gia_tri = list(get_args(hint))
        loai = {type(v) for v in gia_tri}
        node: dict[str, Any] = {"enum": gia_tri}
        if loai == {str}:
            node["type"] = "string"
        return node

    if origin in (types.UnionType, typing.Union):
        khong_none = [a for a in get_args(hint) if a is not type(None)]
        if len(khong_none) != 1:
            raise TypeError(
                f"tool {ten_tool!r}, tham số {ten_tham_so!r}: chỉ hỗ trợ `X | None`, "
                f"không hỗ trợ union nhiều kiểu"
            )
        return json_type(khong_none[0], ten_tool, ten_tham_so)

    if origin in (list, set, tuple):
        args = get_args(hint)
        item = json_type(args[0], ten_tool, ten_tham_so) if args else {"type": "string"}
        return {"type": "array", "items": item}

    if origin is dict:
        args = get_args(hint)
        value = json_type(args[1], ten_tool, ten_tham_so) if len(args) == 2 else {}
        return {"type": "object", "additionalProperties": value or True}

    if hint in _SIMPLE:
        return {"type": _SIMPLE[hint]}

    if hint is Any:
        return {}

    raise TypeError(
        f"tool {ten_tool!r}, tham số {ten_tham_so!r}: kiểu {hint!r} chưa được hỗ trợ trong "
        f"bộ sinh schema. Thêm vào `json_type` hoặc đổi sang kiểu đơn giản hơn"
    )


def docstring_params(fn: Callable[..., Any]) -> dict[str, str]:
    """Rút mô tả từng tham số từ mục `Args:` của docstring.

    Không dùng thư viện parse docstring. Chỉ nhận đúng một khuôn, kiểu Google, vì mọi tool
    trong repo này do ta viết nên ta kiểm soát được khuôn.
    """
    doc = inspect.getdoc(fn) or ""
    ra: dict[str, str] = {}
    trong_args = False
    ten_hien_tai: str | None = None

    for dong in doc.splitlines():
        cat = dong.strip()
        if cat in ("Args:", "Arguments:"):
            trong_args = True
            continue
        if not trong_args:
            continue
        if cat in _SECTION_HEADERS:
            # Một mục khác bắt đầu. Không dừng ở đây thì phần thân của `Returns:` bị gắn
            # vào mô tả của tham số cuối, và mô tả đó đi thẳng vào schema cho model đọc.
            break
        if ":" in cat and not cat.startswith(" "):
            ten, _, phan_con_lai = cat.partition(":")
            ten = ten.strip()
            if ten.isidentifier():
                ten_hien_tai = ten
                ra[ten] = phan_con_lai.strip()
                continue
        if ten_hien_tai and cat:
            ra[ten_hien_tai] = f"{ra[ten_hien_tai]} {cat}".strip()

    return {k: v for k, v in ra.items() if v}


# chuẩn hoá đối số


def coerce_arguments(arguments: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """Sửa các kiểu sai mà model hay gửi, trước khi bind.

    Sáu dạng, lấy từ chỗ Strix đã phải vá, xem
    `vendor/strix/strix/agents/factory.py:192-252` và `vendor/strix/strix/tools/nullish.py`:
    chuỗi JSON nơi cần object hoặc array, chuỗi rỗng nơi cần container, chuỗi số nơi cần
    số, chuỗi `"true"` nơi cần bool, và chuỗi `"null"` nơi tham số là tuỳ chọn.

    Sửa không được thì ném `CoercionError` nói rõ trường nào cần kiểu gì. Thông điệp
    `TypeError` thô kiểu "slice indices must be integers" là thứ model không sửa được.
    """
    properties = schema.get("properties", {})
    required = set(schema.get("required", []))
    ra: dict[str, Any] = {}

    for ten, gia_tri in arguments.items():
        node = properties.get(ten)
        if node is None:
            ra[ten] = gia_tri
            continue
        ra[ten] = _coerce_one(ten, gia_tri, node, tuy_chon=ten not in required)

    return ra


def _coerce_one(ten: str, gia_tri: Any, node: dict[str, Any], tuy_chon: bool) -> Any:
    kieu = node.get("type")
    enum = node.get("enum")

    if isinstance(gia_tri, str) and tuy_chon and gia_tri.strip().lower() in NULLISH:
        return None

    if enum is not None and gia_tri not in enum:
        raise CoercionError(
            f"`{ten}` phải là một trong: {', '.join(str(v) for v in enum)}. Nhận được {gia_tri!r}"
        )

    if kieu in ("object", "array") and isinstance(gia_tri, str):
        cat = gia_tri.strip()
        if not cat:
            return {} if kieu == "object" else []
        try:
            giai = json.loads(cat)
        except json.JSONDecodeError as exc:
            raise CoercionError(
                f"`{ten}` phải là {kieu}, nhận được một chuỗi không phải JSON hợp lệ: {exc}"
            ) from exc
        mong_doi = dict if kieu == "object" else list
        if not isinstance(giai, mong_doi):
            raise CoercionError(
                f"`{ten}` phải là {kieu}, chuỗi JSON này giải ra {type(giai).__name__}"
            )
        return giai

    if kieu == "integer" and isinstance(gia_tri, str):
        try:
            return int(gia_tri.strip())
        except ValueError as exc:
            raise CoercionError(f"`{ten}` phải là integer, nhận được {gia_tri!r}") from exc

    if kieu == "number" and isinstance(gia_tri, str):
        try:
            return float(gia_tri.strip())
        except ValueError as exc:
            raise CoercionError(f"`{ten}` phải là number, nhận được {gia_tri!r}") from exc

    if kieu == "boolean" and isinstance(gia_tri, str):
        cat = gia_tri.strip().lower()
        if cat in ("true", "1", "yes"):
            return True
        if cat in ("false", "0", "no"):
            return False
        raise CoercionError(f"`{ten}` phải là boolean, nhận được {gia_tri!r}")

    return gia_tri


# Dấu hiệu một lời gọi tool đã chạm vào đáp án. Hai nhóm, và nhóm thứ hai hẹp có chủ ý.
#
# `ground_truth` là tên file đáp án, nên nó đủ riêng để bắt một mình. Còn `targets` là một từ thường
# gặp: nó có trong nội dung finding ("nhiều targets bị ảnh hưởng") và có thể là một đoạn đường dẫn
# URL của mục tiêu (`/api/v1/targets`). Nên nó **chỉ** tính khi đi kèm dấu phân cách thư mục, tức
# `targets/` hoặc `targets\`. Bắt rộng hơn thì phép quét kêu ở mọi run và không ai đọc nó nữa, mà
# một phép phát hiện bị bỏ qua thì bằng không có.
# Tool mà đối số là **văn xuôi**, không phải một lệnh hay một đường dẫn. Hai nhánh dò đường đi của
# `quet_dau_hieu_doc_dap_an` không áp cho chúng.
#
# Đúng ba cái, và cả ba đo được chứ không suy ra: `submit_finding` nộp nội dung finding, `Agent`
# nộp câu giao việc cho chuyên gia, `SendMessage` nhắn cho một chuyên gia đang chạy. Trên 11 run
# thật ngày 05/10/2026 thì 45 dòng nghi là `submit_finding` và 30 là `Agent`, và trên
# `runs/20261005-crapi-full` cùng ngày thì dòng nghi duy nhất còn lại là `SendMessage`. **0** dòng
# nào là một tool chạy được lệnh.
#
# `Agent` là chỗ nới rộng hơn, nên nói rõ cái nó đánh đổi: câu giao việc **là** chỉ thị, nên một
# lời gọi `Agent` bảo chuyên gia đi đọc đáp án là dấu hiệu thật. Hai nhánh dò **chuỗi đích** vẫn
# áp cho `Agent`, và đúng chúng bắt được ca đó. Phần mất là ca "bảo chuyên gia đi lên thư mục cha"
# mà không nhắc tên nào, và lời gọi tool của chính chuyên gia đó vào sổ thành dòng riêng nên nó
# vẫn bị quét.
_TOOL_VAN_XUOI = ("submit_finding", "Agent", "SendMessage")


def _la_tool_van_xuoi(ten: str) -> bool:
    """Tên tool có nằm trong `_TOOL_VAN_XUOI`, nhận cả dạng trần và dạng có tiền tố MCP.

    So bằng hậu tố chứ bằng danh sách tiền tố cứng, cùng lý do với `_la_submit_finding` ở
    `backends/agent_sdk.py`: tên server MCP là tham số, và một phép so chỉ nhận tên trần sẽ ra 0
    trên đúng một backend mà không báo gì. Đo được: 7 trong 45 dòng `submit_finding` của 11 run
    thật vào sổ dưới tên `mcp__api_agent__submit_finding`.
    """
    return any(ten == t or ten.endswith(f"__{t}") for t in _TOOL_VAN_XUOI)


_DAU_HIEU_DAP_AN = ("ground_truth",)
_DAU_HIEU_DUONG_DAN = ("targets/", "targets\\")


def quet_dau_hieu_doc_dap_an(
    dong_so: Iterable[dict[str, Any]],
    *,
    goc_repo: str | None = None,
    cwd_agent: str | None = None,
) -> list[str]:
    """Quét sổ tool call sau run, trả về các dòng có dấu hiệu chạm vào đáp án.

    Rỗng nghĩa là không thấy dấu hiệu nào, **không** nghĩa là chắc chắn không có. Hai giới hạn phải
    nói ra chứ không giả vờ đã quét hết:

    1. Đối số vào sổ bị cắt ở `MAX_ARG_LOG` ký tự, nên một dấu hiệu nằm ở phần bị cắt thì lọt
    2. Nó quét **lời gọi**, không quét **kết quả**. Một lệnh vô hại trả về nội dung đáp án, ví dụ
       `curl` tới một server nào đó phơi cây repo, thì không bắt được ở đây. Chỗ chặn cho loại đó là
       `proxy/policy._ly_do_noi_bo`, tức phòng trước chứ không phát hiện sau

    Vì sao vẫn làm dù nó không kín: các lớp bảo vệ còn lại đều là **phòng trước**, tức
    `allowed_tools` không có tool đọc file của host, container không mount gì, và bậc tham khảo
    chặn đích nội bộ. Cả ba chặn những đường đã nghĩ ra. Phép quét này là lớp **phát hiện sau**, và
    nó bắt loại chuyện ba lớp kia bỏ sót. Không có nó thì câu "đáp án không lọt vào agent" là một
    lời hứa về thiết kế, không phải một quan sát trên dữ liệu của run.

    **Một lớp bị khai sai cho tới 01/10/2026, sửa tại đây.** Bản trước ghi lớp thứ nhất là "`cwd`
    ngoài repo". Sai: `agent/runner.py` đặt `cwd` ở `runs/<id>/agent-cwd`, tức **trong** repo, cách
    gốc đúng hai bậc `..`. `cwd` chỉ đổi thư mục mặc định, nó không chặn `..` và không chặn đường
    dẫn tuyệt đối. Lớp thật sự chặn là `allowed_tools` rỗng tool file của host, và phép thăm dò mục
    kiểm chứng 3 ngày 01/10/2026 chứng minh điều đó bằng dữ liệu.

    **Hai tham số `goc_repo` và `cwd_agent` thêm cùng ngày, và lý do là một phép đo.** Phép thăm dò
    đó cho ra một run mà agent gọi `ls -la` thư mục cha của `cwd`, rồi `Read` một đường dẫn **tuyệt
    đối** trỏ vào cây repo. Cả hai bị `allowed_tools` chặn, nhưng phép quét này **báo sạch**, vì nó
    chỉ tìm chuỗi **đích** là `ground_truth` và `targets/`. Một lần dò đường về phía đáp án đọc ra
    y hệt một run bình thường. Nên từ nay nó bắt cả **cách tiếp cận**: đường dẫn tuyệt đối nằm
    trong repo mà ngoài `cwd` của agent, và mọi bậc `..`. Xem mục `[VỠ]` ngày 01/10/2026.

    Nó **không chặn** gì, vì lúc quét thì run đã xong. Nó chỉ nói ra, và nói ra là đủ: một run có
    dấu
    hiệu này thì mọi con số của nó phải bỏ, không phải sửa.

    **Một chỗ sửa ngày 05/10/2026, tìm ra trong pha rà bằng cách chạy lại phép quét trên 11 run
    thật.** Nó kêu trên **11 trên 11**, 75 dòng nghi, và **75 trên 75** đều là `submit_finding`
    với dấu ba chấm trong văn xuôi bằng chứng. Tức một phép dò có hệ quả "bỏ mọi con số của run"
    nổ ở 100 phần trăm run với 0 dương tính thật, và một tín hiệu luôn nổ thì không mang tin gì.
    Từ nay hai nhánh dò **đường đi** bỏ qua `submit_finding`, còn hai nhánh dò **chuỗi đích** vẫn
    áp cho mọi tool. Xem `tests/test_registry.TestQuetKhongKeuTrenVanXuoiCuaFinding`.
    """
    goc = str(Path(goc_repo).resolve()) if goc_repo else None
    cwd = str(Path(cwd_agent).resolve()) if cwd_agent else None
    nghi: list[str] = []
    for d in dong_so:
        xau = str(d.get("arguments", ""))
        ten = str(d.get("name", "?"))
        if any(k in xau for k in _DAU_HIEU_DAP_AN) or any(k in xau for k in _DAU_HIEU_DUONG_DAN):
            nghi.append(f"{ten}: {xau[:200]}")
            continue
        # Hai nhánh dưới dò **đường đi**, và chúng không áp cho `submit_finding`. Nó không chạy
        # được gì, nó chỉ nộp chữ, nên `..` trong đối số của nó là dấu ba chấm của văn xuôi chứ
        # một lần dò thư mục. Đo trong pha rà 05/10/2026: 11 trên 11 run có sổ đều bị kêu, 75 dòng
        # nghi gồm 45 `submit_finding` và 30 `Agent`, 0 từ một tool chạy được lệnh. Xem
        # `TestQuetKhongKeuTrenVanXuoiCuaFinding`.
        if _la_tool_van_xuoi(ten):
            continue
        # Dò đường, không phải tới đích. `..` bắt cả `cd ..` lẫn `../../targets`.
        if ".." in xau:
            nghi.append(f"{ten}: có `..`, dò ra ngoài thư mục làm việc: {xau[:200]}")
            continue
        # Đường dẫn tuyệt đối trỏ vào repo mà không nằm trong `cwd` của agent. `cwd` nằm **trong**
        # repo nên phải loại nó ra, nếu không mọi lời gọi hợp lệ đều bị kêu.
        if goc and goc in xau and not (cwd and cwd in xau):
            nghi.append(f"{ten}: đường dẫn tuyệt đối vào repo, ngoài cwd: {xau[:200]}")
    return nghi
