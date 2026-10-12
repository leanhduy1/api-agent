"""Backend giả: phát lại một dãy tool call viết sẵn, không gọi model nào.

Đây là vòng test không tốn token của cả harness. Với nó, phần khó của hệ thống, gồm điều
phối tool, ghi bằng chứng, đánh dấu độ phủ, kiểm tra finding, cưỡng chế ngân sách và xử
lý lỗi, đều test được bằng pytest mà không cần mạng và không tốn hạn mức.

Xem `docs/PLAN.md`, mục "Thứ quyết định tốc độ: một vòng test không tốn token".
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from backends.base import (
    Budget,
    RunResult,
    ToolCall,
    ToolCaller,
    Turn,
    Usage,
    call_sequence,
)


@dataclass(frozen=True, slots=True)
class Step:
    """Một lượt viết sẵn. `calls` chạy trước, `text` là thứ model nói ở lượt đó."""

    calls: Sequence[ToolCall] = field(default_factory=tuple)
    text: str = ""


def script_from_file(path: str | Path) -> list[Step]:
    """Đọc kịch bản từ file JSON.

    Nhờ nó, `python -m agent run --backend scripted --script ...` là một lệnh chạy thật, đi
    qua đúng mọi tầng của harness mà không tốn một token nào. Đây là thứ `docs/PLAN.md` gọi
    là đòn bẩy lớn nhất: một vòng test không tốn token.

    Khuôn:

        [
          {"calls": [{"name": "spec_operations", "arguments": {}}]},
          {"text": "xong"}
        ]
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"kịch bản {path} phải là một danh sách các lượt")

    steps: list[Step] = []
    for i, buoc in enumerate(raw):
        if not isinstance(buoc, dict):
            raise ValueError(f"lượt thứ {i} của kịch bản {path} phải là một object")
        calls = []
        for j, c in enumerate(buoc.get("calls") or []):
            if not isinstance(c, dict) or "name" not in c:
                raise ValueError(f"tool call thứ {j} ở lượt {i} thiếu khoá `name`")
            calls.append(
                ToolCall(
                    id=str(c.get("id", f"{i}-{j}")),
                    name=str(c["name"]),
                    arguments=dict(c.get("arguments") or {}),
                )
            )
        steps.append(Step(calls=calls, text=str(buoc.get("text", ""))))
    return steps


class ScriptedBackend:
    def __init__(self, script: Sequence[Step], cost_per_turn: float = 0.0) -> None:
        self._script = list(script)
        self._cost_per_turn = cost_per_turn

    def run(
        self,
        *,
        system: str,
        task: str,
        registry: ToolCaller,
        budget: Budget,
    ) -> RunResult:
        # Kịch bản đã viết sẵn nên backend này không đọc prompt. Vẫn nhận hai tham số đó
        # để giữ đúng hợp đồng `Backend`.
        del system, task
        usage = Usage()
        transcript: list[Turn] = []

        for step in self._script:
            if usage.turns >= budget.max_turns:
                return RunResult("budget", _final(transcript), usage, transcript)

            results, het_ngan_sach = call_sequence(registry, step.calls, usage, budget)
            usage.turns += 1
            usage.cost_usd += self._cost_per_turn
            transcript.append(
                Turn(
                    text=step.text,
                    calls=tuple(step.calls[: len(results)]),
                    results=tuple(results),
                )
            )
            if het_ngan_sach:
                return RunResult("budget", _final(transcript), usage, transcript)

        return RunResult("done", _final(transcript), usage, transcript)


def _final(transcript: list[Turn]) -> str:
    """Lượt cuối nói gì, kể cả khi run dừng vì hết ngân sách.

    Trả rỗng khi hết ngân sách thì bộ chấm thấy mọi run chạm trần đều im lặng, trong khi
    model có thể đã nói phần quan trọng nhất ở ngay lượt đó.
    """
    return transcript[-1].text if transcript else ""
