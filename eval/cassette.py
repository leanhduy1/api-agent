"""Cassette: phát lại một lời gọi tool **thật** của model, offline, không tốn hạn mức.

`docs/PLAN.md:375`, ô tuần 3 làn A: "**Cassette cho trace thật.** Ghi lại message trace của một run
thật rồi phát lại. Dùng để test những chỗ mà **model giả quá sạch**, ví dụ model trả JSON hỏng, gọi
tool với kiểu sai, hay bỏ giữa chừng. Ghi 3-5 cassette ở tuần 3 rồi dùng suốt phần còn lại."
`PROGRESS.md` ghi ô tuần 3 là xong nhưng "**còn thiếu 3-5 cassette**" từ 01/10/2026.

**Cassette ở đây hẹp hơn chữ "message trace", và nói rõ chỗ hẹp.** Một cassette đầy đủ phải mang cả
phần chữ model nói, mà `RunRecord.luu_transcript` chỉ có từ 01/10/2026 nên **không run thật nào hiện
có** để lại thứ đó: 5 run đo hạn mức và `runs/muc9b` đều chạy trước. Thứ chúng **có** để lại là
`tool_calls.jsonl` cộng `evidence.sqlite`, và từ hai cái đó dựng lại được **đúng một lời gọi tool
kèm đúng kho bằng chứng mà nó trỏ vào**. Đó là phần đáng nhất của một cassette cho mục đích plan
nêu, vì "model giả quá sạch" đúng nghĩa là nó không nộp những payload mà model thật nộp.

**Vì sao nó không thay được một run thật, và đó là giới hạn chứ không là chỗ thiếu sót.** Cassette
khoá hành vi của **chốt chống bịa** trước một payload đã xảy ra. Nó không khoá chuyện model có nộp
payload đó nữa hay không, và không đo được gì về model.

**Chỗ mất đo được:** `tools.registry._doi_so_cho_so` cắt mọi giá trị chuỗi ở 500 ký tự trước khi ghi
sổ, nên `description` của những payload dài bị cụt. Chốt chống bịa không đọc `description` nên nó
không ảnh hưởng kết quả phát lại, và `ly_do_cat_ngan` của mỗi cassette ghi lại chuyện đó.

Tra Strix trước khi viết, 04/10/2026: **không có gì tương ứng.**

    grep -rniE "cassette|vcr|replay|record.*playback" vendor/strix/strix/ | grep -v node_modules

Strix không có cơ chế ghi lại rồi phát lại lượt model nào. Nó có `report/state.py` ghi artifact để
người đọc, và `tools/mcp/failures.py` xử lỗi lúc đang chạy, cả hai đều không phải phát lại. Lý do
hợp với mục 1 "Phản biện Strix": Strix chạy trên mục tiêu của khách nên nó không có **phép kiểm hồi
quy** nào cần một lượt model đã xảy ra, còn ở đây chốt chống bịa là một thành phần có mã nguồn và nó
cần phép kiểm hồi quy như mọi thành phần khác.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from proxy.store import EvidenceStore
from tools.finding import FindingRejected, FindingStore
from tools.spec import Spec

THU_MUC = Path(__file__).resolve().parent / "cassettes"


@dataclass(frozen=True, slots=True)
class DongBangChung:
    """Một dòng kho bằng chứng mà payload trỏ vào, chép từ `evidence.sqlite` của run thật."""

    request_id: int
    method: str
    path: str
    identity: str | None
    body: str
    source: str
    status: int | None

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> DongBangChung:
        return cls(
            request_id=int(raw["request_id"]),
            method=str(raw["method"]),
            path=str(raw["path"]),
            identity=raw.get("identity"),
            body=str(raw.get("body", "")),
            source=str(raw.get("source", "tool")),
            status=None if raw.get("status") is None else int(raw["status"]),
        )


@dataclass(frozen=True, slots=True)
class Cassette:
    """Một lời gọi `submit_finding` thật, kèm đúng kho bằng chứng mà nó trỏ vào.

    `tu_choi_vi` rỗng nghĩa là lời gọi đó **được nhận** trên run thật. Giữ cả loại đó, vì một
    cassette chỉ toàn trường hợp bị từ chối sẽ xanh cả khi chốt từ chối **mọi** payload.
    """

    ten: str
    nguon: str
    payload: dict[str, Any]
    bang_chung: tuple[DongBangChung, ...]
    tu_choi_vi: str
    app: str
    ly_do_cat_ngan: str = ""
    ghi_chu: str = ""

    @classmethod
    def doc(cls, path: str | Path) -> Cassette:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            ten=str(raw["ten"]),
            nguon=str(raw["nguon"]),
            payload=dict(raw["payload"]),
            bang_chung=tuple(DongBangChung.from_json(x) for x in raw["bang_chung"]),
            # `or ""` chứ `str(...)` trần: `str(None)` ra chuỗi `"None"`, và nó **truthy**, nên
            # một cassette viết `"tu_choi_vi": null` nghĩa là "được nhận" lại được đọc thành "bị
            # từ chối vì lý do None". Gặp thật 05/10/2026 lúc một cassette đổi kết quả.
            tu_choi_vi=str(raw.get("tu_choi_vi") or ""),
            app=str(raw["app"]),
            ly_do_cat_ngan=str(raw.get("ly_do_cat_ngan", "")),
            ghi_chu=str(raw.get("ghi_chu", "")),
        )


def tat_ca(thu_muc: str | Path | None = None) -> list[Cassette]:
    d = Path(thu_muc) if thu_muc is not None else THU_MUC
    return [Cassette.doc(p) for p in sorted(d.glob("*.json"))]


def dung_kho(cassette: Cassette, store: EvidenceStore) -> None:
    """Nạp kho bằng chứng của một cassette vào một `EvidenceStore` rỗng.

    `record_request` sinh id tự tăng, nên muốn id khớp với payload thì phải chèn **dòng đệm** cho
    những id không có trong cassette. Chèn đệm với `identity` là một giá trị không trùng với bất
    kỳ danh tính thật nào, để một phép kiểm đọc nhầm dòng đệm thì nó hỏng **thấy được** chứ không
    lặng lẽ khớp.
    """
    can = {d.request_id: d for d in cassette.bang_chung}
    if not can:
        return
    for i in range(1, max(can) + 1):
        d = can.get(i)
        if d is None:
            ma = store.record_request(
                method="GET",
                url="http://dong-dem.invalid/",
                host="dong-dem.invalid",
                port=80,
                path="/dong-dem",
                identity="__dong_dem__",
                headers=[],
                body=b"",
                source="unknown",
            )
        else:
            ma = store.record_request(
                method=d.method,
                url=f"http://muc-tieu.invalid{d.path}",
                host="muc-tieu.invalid",
                port=80,
                path=d.path,
                identity=d.identity,
                headers=[],
                body=d.body.encode("utf-8"),
                source=d.source,
            )
        if ma != i:
            raise AssertionError(f"id lệch khi nạp kho: muốn {i}, nhận {ma}")
        # `response_id` của payload bằng `request_id` ở mọi run đã có, vì proxy ghi một response
        # cho mỗi request theo đúng thứ tự. Chèn một response cho **mọi** dòng kể cả dòng đệm để
        # giữ đúng tính chất đó.
        store.record_response(
            request_id=ma,
            status=200 if d is None or d.status is None else d.status,
            headers=[],
            body=b"",
        )


def phat_lai(cassette: Cassette, spec: Spec, store: EvidenceStore) -> str:
    """Phát lại một cassette qua chốt chống bịa thật. Trả về lý do từ chối, rỗng nếu được nhận.

    Dùng `FindingStore` thật và `Spec` thật, không mock gì. Đây là cả điểm của cassette: nó khoá
    hành vi của **đường sản phẩm** trước một payload mà model thật đã nộp.
    """
    dung_kho(cassette, store)
    kho = FindingStore(evidence=store, spec=spec)
    try:
        kho.submit(cassette.payload)
    except FindingRejected as exc:
        return str(exc)
    return ""
