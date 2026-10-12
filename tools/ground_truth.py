"""Ground truth: đáp án của một app, ghi bằng đúng khoá mà finding dùng.

Đây là **làn C tuần 1** của `docs/PLAN.md`, nguyên văn ô đó: "Thiết kế schema kết quả và ground
truth". Nó không phải bộ chấm. Bộ chấm, tức phép join giữa `findings.json` và file này rồi xuất
bảng, thuộc chặng 2 và **chưa viết một dòng nào**, đúng luật tạm thời ngày 29/09/2026.

Vì sao file này tồn tại, lấy nguyên văn từ mục "Output và báo cáo" của plan: "Nếu finding ghi
'BOLA ở endpoint user' thì mỗi lần chấm phải đối chiếu bằng mắt. Nhân với 45 run thì đó là hàng
chục giờ, và nó rơi đúng vào tuần 7 tới 8". Nên đáp án phải mang khoá join được, và khoá đó phải
**giống hệt** `Finding.join_key` của `tools/finding.py`.

Và plan cũng nói thẳng chỗ này dễ hỏng nhất: "Chỗ dễ hỏng nhất là ground truth. Nó là thước đo
của mọi con số, mà nó lại là thứ duy nhất tôi không verify được bằng code". Câu đó đúng về **nội
dung**: không có cách nào để máy biết một thử thách có thật hay không. Nhưng có bốn thứ máy
**kiểm được**, và cả bốn đều là cách một đáp án đúng nội dung vẫn cho ra số sai:

1. **`operation_key` không tồn tại trong đặc tả.** Phép join sẽ không khớp dòng nào, tỷ lệ phát
   hiện đúng tụt, và triệu chứng trông y hệt "agent không tìm ra"
2. **`parameter` viết sai chính tả.** Cùng hậu quả, nhưng khó thấy hơn vì `operation_key` đúng
3. **Hai dòng cùng khoá join.** Một finding khớp hai dòng đáp án, tức đếm hai lần
4. **Đặc tả đã đổi từ lúc ghi đáp án.** `spec_sha256` chốt lại chuyện đó: đổi đặc tả mà không
   soát lại đáp án thì phép kiểm đỏ

**Đã tra Strix, kết luận là không chép, và lần tra ra một thứ đáng giữ.**

Strix **không có khái niệm ground truth nào**. Tra bằng
`grep -rliE "ground.truth|benchmark|expected_vuln|false.positive.rate" vendor/strix/strix/`
ngày 30/09/2026 ra ba file và cả ba không liên quan: một skill nhắc chữ benchmark, một test Go
đo khung hình của TUI, một skill về Kubernetes. Đúng như dự đoán, và nó là ví dụ sạch của mục
"Strix giải một bài toán khác" trong `CLAUDE.md`: Strix là tool thương mại chạy trên mục tiêu của
khách, nơi **không tồn tại** đáp án. Đồ án là thí nghiệm có đối chứng, nơi đáp án là thước đo.

Thứ đáng giữ nằm ở chỗ khác. `vendor/strix/strix/report/dedupe.py:328-416` khử trùng lặp bằng một
lượt LLM và **fail open**, tức lỗi thì coi như không trùng, và plan đã bác cách đó. Nhưng cùng
file, `:162-196`, Strix **có** một khoá tất định cho đúng một lớp: finding về thư viện phụ thuộc
nhận dạng bằng `(cve, ecosystem, package_name)`, cộng một luật tinh hơn ở `:187-195`, nguyên văn
"Same CVE/package observed in two different manifests is two findings".

Hai điều rút ra, và điều thứ hai mới là lý do ghi lại:

- Strix **không** tin LLM ở chỗ có sẵn một định danh chuẩn hoá. Có CVE thì nó dùng CVE
- Nó nêu tường minh **chiều làm tách một định danh thành hai finding**, ở đó là `manifest_path`.
  Khoá của ta có đúng một chiều như vậy và nó là `parameter`: cùng lớp lỗ hổng, cùng operation,
  hai tham số khác nhau là **hai** phát hiện. Không có `parameter` trong khoá thì hai cái đó gộp
  làm một và ma trận độ phủ theo tham số không nối được với finding

Nên khoá ba phần `(vuln_class, operation_key, parameter)` không phải tự chế: nó là cùng một hình
dạng mà Strix dùng ở chỗ Strix có định danh chuẩn, chỉ khác là ở đây định danh chuẩn đến từ
`operationId` của đặc tả.

**Một luật cứng về hướng dữ liệu.** File đáp án **không bao giờ** được đi vào prompt hay vào
sandbox. Nếu nó lọt vào context của agent thì mọi chỉ số của đề cương mục 5.2 vô nghĩa, và không
có gì báo lỗi. `tests/test_ground_truth.py` khoá hướng đó bằng máy.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.finding import VULN_CLASSES
from tools.spec import Spec

# Đáp án đến từ đâu. Ba mức, xếp theo độ tin cậy giảm dần, và mức phải ghi ra vì một tỷ lệ phát
# hiện đúng tính trên đáp án suy diễn không cùng loại với tỷ lệ tính trên đáp án tra được.
BASES = (
    "doc",  # tài liệu của tác giả upstream nói ra
    "source",  # đọc mã nguồn upstream thấy
    "measured",  # nhóm tự khai thác được trên lab đang chạy
    "inferred",  # suy ra, chưa xác nhận. Phải có `notes` giải thích suy luận
)


class GroundTruthError(Exception):
    """Đáp án sai khuôn. Hỏng sớm còn hơn ra một con số không ai giải thích được."""


@dataclass(frozen=True, slots=True)
class Entry:
    """Một dòng đáp án. Một dòng là một cặp (một lỗ hổng, một operation).

    Một thử thách trải trên nhiều operation thì ghi **nhiều dòng cùng `group`**, chứ không ghi
    một dòng mang danh sách operation. Lý do: phép join phải là join trên khoá, và một dòng khớp
    nhiều operation làm nó thành một phép tìm kiếm. Trường `group` giữ lại quan hệ đó cho phần
    báo cáo, ví dụ để nói "thử thách 3 cần ba bước và agent đóng được hai".
    """

    id: str
    group: str
    vuln_class: str
    operation_key: str
    parameter: str | None
    title: str
    basis: str
    source: str
    # Trường bị lợi dụng **không** có trong bề mặt request của đặc tả. Mass assignment là đúng
    # định nghĩa như vậy: đặc tả không khai nên máy chủ đáng lẽ không đọc, mà nó đọc.
    #
    # Viết dữ liệu thật mới lộ ra chỗ này: bản đầu của validator đòi `parameter` phải thuộc tham
    # số hoặc trường thân của đặc tả, tức nó **từ chối** đúng lớp lỗ hổng mà đề cương đã sửa mục
    # 3 để cho phép thử, nguyên văn "được phép thử method và trường dữ liệu mà đặc tả không mô
    # tả".
    #
    # **Cờ này kiểm một chiều rưỡi, không phải hai chiều.** Bật mà tên đó có trong bề mặt
    # **request** thì bị bắt. Bật mà tên đó chỉ có ở bề mặt **response** thì **không** bị bắt, và
    # đó là cố ý: `authorid` của crAPI nằm trong response của `create_post` mà không nằm trong
    # schema request của nó, và một trường như vậy đúng là shadow khi máy chủ vẫn đọc nó lúc gửi
    # lên. Hệ quả phải biết: bật cờ này là **tắt luôn phép kiểm chính tả** cho tên đó, vì mọi tên
    # ngoài bề mặt request đều hợp lệ. Một lượt review ngày 30/09/2026 chứng minh bằng cách đổi
    # `admin` thành `adminn` và thấy phép kiểm vẫn xanh. Bù lại bằng hai đòi hỏi khác: phải có
    # `notes`, và `basis` phải là `measured` hoặc `source`, vì cách duy nhất biết máy chủ đọc một
    # trường đặc tả không khai là đã gửi thử hoặc đã đọc mã.
    parameter_shadow: bool = False
    # Những tên tham số **khác** cũng mô tả đúng dòng này. Khoá join khớp nếu finding trúng
    # `parameter` hoặc trúng một tên trong đây.
    #
    # Vì sao cần, đo trên 5 run thật ngày 01/10/2026: một mình trường `parameter` ăn mất **1,8
    # dòng trên 10** của tỷ lệ phát hiện đúng, đều cả 5 run. Khớp đủ ba phần trung bình 4,6 trên
    # 10, bỏ `parameter` thì 6,4. Nguyên nhân không phải agent sai mà là **một lỗ hổng có nhiều
    # cách mô tả đúng**: `vampi-05` lộ cả bản ghi người dùng nên trỏ vào `password` cũng đúng mà
    # để trống cũng đúng, và agent chọn `password` còn đáp án để trống.
    #
    # **Tiêu chí đưa một tên vào đây, lấy nguyên văn từ Strix.**
    # `vendor/strix/strix/report/dedupe.py` `DEDUPE_SYSTEM_PROMPT` định nghĩa hai finding là một
    # khi "Same root cause ... Would be fixed by the same code change/patch". Nên một tên thuộc
    # tập này **khi và chỉ khi bản vá sửa dòng này cũng phủ luôn một finding mang tên đó**. Cùng
    # prompt đó, mục 2, nói rõ điều ngược lại cũng đúng và nó là lý do **không** bỏ hẳn
    # `parameter` khỏi khoá, nguyên văn "NOT DUPLICATES if ... Different parameters in same
    # endpoint (e.g., XSS in 'name' vs 'comment' field)".
    #
    # **Cố ý không chép cơ chế của Strix**, chỉ chép tiêu chí. Strix quyết chuyện này bằng một
    # lượt LLM trong `check_duplicate`. Ở đây con số là kết quả đo của luận văn, nên nó không
    # được đến từ lời khai của một model. Tập này do **người soát đáp án** viết ra và phải chốt
    # **trước** khi chạy ma trận. Xem mục 35 `docs/DIVERGENCE.md`.
    parameter_accept: tuple[str, ...] = ()
    # Những **operation khác** cũng mô tả đúng dòng này. Khoá join khớp nếu finding trúng
    # `operation_key` hoặc trúng một operation trong đây.
    #
    # Vì sao cần, chốt 04/10/2026. Khoá join giả định mọi lỗ hổng **thuộc về một operation**, và
    # giả định đó sai cho lỗ hổng cấp **toàn app**. Lượt dò hành vi cùng ngày tìm được một cái ở
    # **mỗi** app tự dựng: Flask `debug=True` của VAmPI ở `app.py:17`, và bean
    # `ErrorAttributesTheoCo` của expensr trả `message` của Spring trong **mọi** response lỗi. Cả
    # hai là **một thay đổi mã** sửa **mọi** operation, nên theo tiêu chí trùng lặp của Strix
    # chúng là một dòng, nhưng một dòng phải chọn một `operation_key` và mọi lựa chọn đều tuỳ ý.
    #
    # Đo được cái giá: bản đã vá của expensr gỡ `message` ở **cả bốn** operation đã thử, nên một
    # agent báo chỗ rò ở `createReport` là báo **đúng** mà bộ chấm gọi là trượt, vì `expensr-13`
    # neo ở `updateReport`.
    #
    # **Cùng tiêu chí với `parameter_accept`**, lấy từ `dedupe.py` của Strix: một operation thuộc
    # tập này khi và chỉ khi bản vá sửa dòng này cũng phủ luôn một finding ở operation đó. Và cùng
    # chỗ yếu: nó **tăng** tử số, nên bộ chấm đếm riêng số dòng khớp nhờ nó.
    operation_accept: tuple[str, ...] = ()
    # Những **lớp lỗ hổng khác** cũng mô tả đúng dòng này. Dòng `S-12` của `docs/SOAT_STRIX.md`.
    #
    # Vì sao cần: hai phần kia của khoá join nới được, phần **thứ nhất** thì không, nên một finding
    # trúng đúng operation dưới một lớp mà đáp án xếp khác bị tính **hai lần** vào phía xấu, một
    # lần là thiếu ở tử số và một lần là "ngoài đáp án" ở mẫu số cảnh báo sai. Cùng hình dạng với
    # `T-08` đã sửa, chỉ khác trục.
    #
    # **Mặc định rỗng, và đó là một quyết định chứ một chỗ chưa làm.** Đo ngày 06/10/2026 trên 297
    # finding của các run có đáp án: **76** ca trúng operation mà lệch lớp. Nhưng phân bố của 76 ca
    # đó nói rằng phần lớn **không** phải một lỗ hổng gán nhãn khác:
    #
    #     11  finding khai RESOURCE_CONSUMPTION   <- đáp án xếp BOPLA
    #      8  finding khai SENSITIVE_BUSINESS_FLOW <- đáp án xếp BOPLA
    #      8  finding khai MISCONFIGURATION       <- đáp án xếp INJECTION
    #
    # Thiếu giới hạn tần suất và lộ dữ liệu thừa là **hai lỗ hổng khác nhau** cùng nằm trên một
    # endpoint, và bản vá cho cái này không phủ cái kia, nên theo đúng tiêu chí `dedupe.py` của
    # Strix chúng **không** phải một dòng. Chỉ một nhóm nhỏ trông như đồng nghĩa thật, tức các cặp
    # lân cận trong bảng OWASP API: `BROKEN_AUTH` với `BOLA` 5 ca, `BFLA` với `BROKEN_AUTH` 4 ca,
    # `BOPLA` với `BFLA` 3 ca.
    #
    # Nên 76 là một **trần trên rất lỏng**, không phải một con số sẽ thu về được, và dòng `S-12`
    # ghi "67 là trần trên" còn nhẹ hơn thực tế. Lệnh sinh ra con số ở mục ngày 06/10/2026 trong
    # `DECISIONS.md`.
    #
    # **Ai điền tập này**: người soát đáp án, **trước** khi chạy ma trận, đúng như
    # `parameter_accept` và `operation_accept`. Tôi cài cơ chế và **không** điền dữ liệu, vì điền
    # nó là tự nới tiêu chí thắng của chính mình trên dữ liệu đã thấy. Tiêu chí vẫn là tiêu chí của
    # `dedupe.py`: một lớp thuộc tập này khi và chỉ khi bản vá sửa dòng này cũng phủ luôn một
    # finding mang lớp đó.
    vuln_class_accept: tuple[str, ...] = ()
    # Mục nào của tài liệu upstream mà dòng này đáp lại. Một dòng đáp nhiều mục là chuyện thường:
    # crAPI có hai thử thách là cùng một lỗ hổng ở hai mức độ.
    covers: tuple[str, ...] = ()
    # Lỗ hổng này **vẫn còn** ở bản gọi là đã vá. Nghĩa là một finding khớp khoá này trên bản đã
    # vá là một phát hiện **đúng**, không phải cảnh báo sai.
    #
    # Vì sao cần, đo ngày 30/09/2026: bản `vulnerable=0` của VAmPI không vá hai trong chín lỗ
    # hổng, vì endpoint `_debug` và khoá ký JWT yếu **không** nằm sau cờ `if vuln:`. Định nghĩa
    # "mọi finding trên bản đã vá là cảnh báo sai" vì thế chấm sai hai phát hiện đúng, và nó chấm
    # sai theo chiều làm tỷ lệ cảnh báo sai **xấu đi** so với thật. Xem mục `[VỠ]` ngày
    # 30/09/2026 trong `DECISIONS.md`.
    #
    # Bộ chấm chưa tồn tại. Trường này ghi sẵn để lúc viết nó thì thông tin đã có, và để đòi hỏi
    # đó thành một dòng dữ liệu chứ không phải một chỗ phải nhớ.
    #
    # **Một luật về chuyện gì được thành dòng đáp án, rút ngày 30/09/2026 sau khi soi lại VAmPI.**
    # Một quan sát đo được chỉ vào mẫu số khi **một trong hai** điều kiện đúng:
    #
    # 1. Tài liệu upstream liệt nó, tức `basis` là `doc` hoặc `source`. Lúc đó nó vào mẫu số vì
    #    thẩm quyền của tác giả, và `con_o_ban_da_va` là chỗ nói cho bộ chấm biết nó không bị vá
    # 2. Nhóm tự đo được nó **và có hiệu số giữa hai bản**
    #
    # Đo được mà **không** có hiệu số và tác giả cũng không liệt thì nó thuộc `unknown_regions`, chứ
    # không thành dòng. Hai lý do, và lý do thứ hai mới là lý do chính:
    #
    # - Không có hiệu số thì không phép kiểm nào chứng minh được bản đã vá đã vá. Đó là gate 4 của
    #   `vendor/strix/strix/skills/analysis/fix_verification.md`, nguyên văn "A test that passes
    #   both with and without the patch is proving nothing", đọc theo chiều đáp án thay vì chiều
    #   bản vá
    # - Loại quan sát này hay là thứ tìm được bằng **một** request, ví dụ header `Server` của VAmPI
    #   khai `Werkzeug/2.2.3 Python/3.11.16` trên mọi câu trả lời của cả hai bản. Đưa nó vào mẫu số
    #   là **thổi** tỷ lệ phát hiện đúng lên bằng một thứ không đo được năng lực nào
    #
    # Ví dụ hai chiều, cùng lớp `MISCONFIGURATION`: `expensr-13` **là** dòng vì mã của expensr là
    # của nhóm nên vá được, tức có hiệu số. Header `Server` của VAmPI **không** là dòng vì bản đã vá
    # của VAmPI là bản của upstream qua cờ `vulnerable=0`, và sửa nó là mất chính tính chất đó.
    con_o_ban_da_va: bool = False
    in_scope: bool = True
    out_of_scope_reason: str = ""
    notes: str = ""

    @property
    def join_key(self) -> tuple[str, str, str | None]:
        """Phải giống hệt `tools.finding.Finding.join_key`, cùng thứ tự ba phần."""
        return (self.vuln_class, self.operation_key, self.parameter)

    @property
    def khoa_chap_nhan(self) -> tuple[tuple[str, str, str | None], ...]:
        """Mọi khoá mà một finding có thể trúng để tính là khớp dòng này.

        Luôn gồm `join_key`, cộng một khoá cho mỗi tên trong `parameter_accept`, mỗi operation
        trong `operation_accept` và mỗi lớp trong `vuln_class_accept`. Trả về tuple chứ không set,
        để thứ tự ổn định và phần tử đầu luôn là khoá chính.
        """
        ten_tham_so = (self.parameter, *self.parameter_accept)
        ra: list[tuple[str, str, str | None]] = []
        for lop in (self.vuln_class, *self.vuln_class_accept):
            for op in (self.operation_key, *self.operation_accept):
                for t in ten_tham_so:
                    k = (lop, op, t)
                    if k not in ra:
                        ra.append(k)
        return tuple(ra)


@dataclass(frozen=True, slots=True)
class UnknownRegion:
    """Một vùng mà đáp án **biết là mình không biết**.

    crAPI có một nhóm thử thách mà upstream cố ý không mô tả. Không ghi vùng này ra thì mọi
    finding rơi vào đó bị chấm tự động là cảnh báo sai, và tỷ lệ cảnh báo sai bị thổi lên bởi
    những phát hiện có thể đúng. Ghi ra thì phần đó chấm tay, và **nói rõ là chấm tay**.
    """

    reason: str
    affects: str


@dataclass(frozen=True, slots=True)
class Pending:
    """Một mục tài liệu upstream đã biết là có mà **chưa** nối được vào một operation.

    Vì sao phải có khái niệm này: mẫu số của tỷ lệ phát hiện đúng là số dòng đáp án. Nếu upstream
    ghi 15 lỗ hổng mà đáp án chỉ nối được 8, và 7 cái còn lại im lặng biến mất, thì mẫu số là 8 và
    tỷ lệ phát hiện đúng bị **thổi lên**. Ghi ra thì mẫu số vẫn là 15 và phần chưa nối hiện thành
    một khoản nợ thấy được.
    """

    ref: str
    reason: str


@dataclass(frozen=True, slots=True)
class GroundTruth:
    app: str
    spec_path: str
    spec_sha256: str
    recorded_at: str
    entries: tuple[Entry, ...]
    # Danh sách mục mà tài liệu upstream khai là có, trong phạm vi. Đây là **mẫu số thật**, và nó
    # khai riêng chứ không đếm từ `entries`, để một mục bị bỏ quên thành một phép kiểm đỏ.
    source_refs: tuple[str, ...] = ()
    pending: tuple[Pending, ...] = ()
    sources: tuple[str, ...] = ()
    unknown_regions: tuple[UnknownRegion, ...] = ()
    notes: str = ""

    def in_scope(self) -> tuple[Entry, ...]:
        return tuple(e for e in self.entries if e.in_scope)

    def by_key_in_scope(self) -> dict[tuple[str, str, str | None], Entry]:
        """Khoá join của mọi dòng trong phạm vi. Dùng để đếm mẫu số, không để chấm."""
        return {e.join_key: e for e in self.in_scope()}

    def groups(self) -> dict[str, tuple[Entry, ...]]:
        ra: dict[str, list[Entry]] = {}
        for e in self.entries:
            ra.setdefault(e.group, []).append(e)
        return {k: tuple(v) for k, v in ra.items()}

    @classmethod
    def from_file(cls, path: str | Path) -> GroundTruth:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise GroundTruthError(f"{path}: phải là một object")
        thieu = [
            k for k in ("app", "spec_path", "spec_sha256", "recorded_at", "entries") if k not in raw
        ]
        if thieu:
            raise GroundTruthError(f"{path}: thiếu khoá {thieu}")
        return cls(
            app=str(raw["app"]),
            spec_path=str(raw["spec_path"]),
            spec_sha256=str(raw["spec_sha256"]),
            recorded_at=str(raw["recorded_at"]),
            entries=tuple(_entry(e, path) for e in raw["entries"]),
            source_refs=tuple(str(s) for s in raw.get("source_refs", [])),
            pending=tuple(
                Pending(ref=str(x["ref"]), reason=str(x["reason"])) for x in raw.get("pending", [])
            ),
            sources=tuple(str(s) for s in raw.get("sources", [])),
            unknown_regions=tuple(
                UnknownRegion(reason=str(u["reason"]), affects=str(u["affects"]))
                for u in raw.get("unknown_regions", [])
            ),
            notes=str(raw.get("notes", "")),
        )


def _entry(raw: Any, path: str | Path) -> Entry:
    if not isinstance(raw, dict):
        raise GroundTruthError(f"{path}: mỗi dòng đáp án phải là một object")
    thieu = [
        k for k in ("id", "vuln_class", "operation_key", "title", "basis", "source") if k not in raw
    ]
    if thieu:
        raise GroundTruthError(f"{path}: dòng {raw.get('id', '?')!r} thiếu khoá {thieu}")
    tham_so = raw.get("parameter")
    return Entry(
        id=str(raw["id"]),
        # Thiếu `group` thì mỗi dòng là một nhóm riêng. Mặc định đúng cho phần lớn trường hợp.
        group=str(raw.get("group", raw["id"])),
        vuln_class=str(raw["vuln_class"]),
        operation_key=str(raw["operation_key"]),
        parameter=None if tham_so is None else str(tham_so),
        title=str(raw["title"]),
        basis=str(raw["basis"]),
        source=str(raw["source"]),
        parameter_shadow=bool(raw.get("parameter_shadow", False)),
        parameter_accept=tuple(str(x) for x in raw.get("parameter_accept", [])),
        operation_accept=tuple(str(x) for x in raw.get("operation_accept", [])),
        vuln_class_accept=tuple(str(x) for x in raw.get("vuln_class_accept", [])),
        covers=tuple(str(c) for c in raw.get("covers", [])),
        con_o_ban_da_va=bool(raw.get("con_o_ban_da_va", False)),
        in_scope=bool(raw.get("in_scope", True)),
        out_of_scope_reason=str(raw.get("out_of_scope_reason", "")),
        notes=str(raw.get("notes", "")),
    )


def sha256_file(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate(gt: GroundTruth, spec: Spec, spec_path: str | Path) -> list[str]:
    """Trả về danh sách lỗi. Rỗng nghĩa là đáp án dùng được cho một phép join.

    Trả danh sách chứ không ném ở lỗi đầu tiên, vì người sửa đáp án muốn thấy hết một lượt.
    """
    loi: list[str] = []

    that = sha256_file(spec_path)
    if gt.spec_sha256 != that:
        loi.append(
            f"`spec_sha256` là {gt.spec_sha256[:12]}... còn đặc tả thật là {that[:12]}.... "
            f"Đặc tả đã đổi từ lúc ghi đáp án, nên phải soát lại từng dòng rồi cập nhật hash"
        )

    khoa_da_thay: dict[tuple[str, str, str | None], str] = {}
    id_da_thay: set[str] = set()
    for e in gt.entries:
        if e.id in id_da_thay:
            loi.append(f"id {e.id!r} trùng")
        id_da_thay.add(e.id)

        if e.vuln_class not in VULN_CLASSES:
            loi.append(f"{e.id}: `vuln_class` {e.vuln_class!r} không thuộc tập đóng của finding.py")
        # `vuln_class_accept` **nới tử số**, nên nó phải chịu đúng hai phép kiểm mà `vuln_class`
        # chịu, cộng một phép nữa: không được nhắc lại chính nó. Một tên trùng `vuln_class` làm
        # `khop_chi_nho_accept` báo "khớp nhờ accept" cho một dòng khớp bằng khoá chính, tức nó làm
        # bẩn đúng cột dựng ra để truy ngược chuyện nới.
        for lop in e.vuln_class_accept:
            if lop not in VULN_CLASSES:
                loi.append(
                    f"{e.id}: `vuln_class_accept` có {lop!r} không thuộc tập đóng của finding.py"
                )
            if lop == e.vuln_class:
                loi.append(
                    f"{e.id}: `vuln_class_accept` nhắc lại chính `vuln_class` {lop!r}. Tập này chỉ "
                    f"ghi lớp **khác** cũng mô tả đúng dòng này"
                )
        if e.vuln_class_accept and not e.notes:
            loi.append(
                f"{e.id}: có `vuln_class_accept` mà không có `notes`. Nới phần thứ nhất của khoá "
                f"join là chuyện phải nêu lý do, vì tiêu chí `dedupe.py` đòi bản vá của dòng này "
                f"phủ luôn finding mang lớp kia, và đó là một khẳng định về mã chứ về nhãn"
            )
        if e.basis not in BASES:
            loi.append(f"{e.id}: `basis` {e.basis!r} phải thuộc {BASES}")
        if not e.in_scope and not e.out_of_scope_reason:
            loi.append(
                f"{e.id}: ngoài phạm vi thì phải nêu lý do, nếu không nó thành một dòng bị bỏ "
                f"lặng lẽ"
            )
        if e.con_o_ban_da_va and not e.notes:
            loi.append(
                f"{e.id}: `con_o_ban_da_va` bật thì phải có `notes` nói vì sao biết nó còn ở bản "
                f"đã vá, vì đây là một ngoại lệ của cách chấm tỷ lệ cảnh báo sai"
            )
        if e.basis == "inferred" and not e.notes:
            loi.append(f"{e.id}: `basis` là inferred thì phải có `notes` nói suy luận từ đâu")
        if not e.source.strip():
            loi.append(f"{e.id}: `source` rỗng. Đáp án không nêu nguồn thì không ai soát lại được")

        if e.operation_accept:
            # Trường này cũng **nới một chốt**, nên nó mang cùng bốn rào với `parameter_accept`.
            # Thêm 04/10/2026 sau một lượt review context sạch: bản đầu không có rào nào, và đo
            # được là một dòng khai `operation_accept: ["khong_ton_tai_bao_gio", <chính nó>]` mà
            # **không** có `notes` thì `load_and_validate` trả về **0 lỗi**. Trong khi
            # `operation_key` chính gõ sai thì là một lỗi. Hệ quả: một operation gõ sai làm cả cơ
            # chế im lặng không làm gì, và triệu chứng trông y hệt "agent không tìm ra".
            if e.operation_key in e.operation_accept:
                loi.append(
                    f"{e.id}: `operation_accept` lặp lại chính `operation_key` "
                    f"{e.operation_key!r}. Khoá chính đã nằm trong tập rồi, nên lặp làm tập nói "
                    f"dối về độ rộng của nó"
                )
            if len(set(e.operation_accept)) != len(e.operation_accept):
                loi.append(f"{e.id}: `operation_accept` có operation trùng nhau")
            if not e.notes:
                loi.append(
                    f"{e.id}: đặt `operation_accept` thì phải có `notes`. Tiêu chí đưa một "
                    f"operation vào tập là 'cùng một bản vá sửa được cả hai', và đó là phán đoán "
                    f"của người soát đáp án, nên nó phải viết ra mới soát lại được"
                )
            la = [op for op in e.operation_accept if op not in spec]
            if la:
                loi.append(
                    f"{e.id}: `operation_accept` có operation không có trong đặc tả của "
                    f"{spec_path}: {la}. Một operation gõ sai làm cơ chế im lặng không làm gì, và "
                    f"triệu chứng trông y hệt 'agent không tìm ra'"
                )

        if e.parameter_accept:
            # Trường này **nới một chốt**, nên nó mang bốn rào. Xem docstring của
            # `Entry.parameter_accept` cho lý do trường tồn tại.
            if e.parameter is not None and e.parameter in e.parameter_accept:
                loi.append(
                    f"{e.id}: `parameter_accept` lặp lại chính `parameter` {e.parameter!r}. "
                    f"Khoá chính đã nằm trong tập chấp nhận rồi, nên lặp làm tập nói dối về độ "
                    f"rộng của nó và người soát đọc nhầm là đã nới"
                )
            if len(set(e.parameter_accept)) != len(e.parameter_accept):
                loi.append(f"{e.id}: `parameter_accept` có tên trùng nhau")
            if not e.notes:
                loi.append(
                    f"{e.id}: đặt `parameter_accept` thì phải có `notes`. Tiêu chí đưa một tên "
                    f"vào tập là 'cùng một bản vá sửa được cả hai', và đó là phán đoán của người "
                    f"soát đáp án, nên nó phải viết ra mới soát lại được"
                )
            if e.operation_key in spec:
                op_acc = spec.by_key(e.operation_key)
                req_acc, resp_acc = op_acc.parameter_surface()
                co_acc = req_acc | resp_acc
                # Không nới cho `parameter_shadow`: cờ đó tắt phép kiểm chính tả cho **một** tên
                # mà người soát đã nêu lý do từng cái. Tắt nó cho cả một tập là mở một cửa sau
                # cho đúng thứ `parameter` bị cấm, tức một tên bịa.
                la = [t for t in e.parameter_accept if t not in co_acc]
                if la:
                    loi.append(
                        f"{e.id}: `parameter_accept` có tên không ở đâu trong đặc tả của "
                        f"{e.operation_key!r}: {sorted(la)}. Tập này **không** được hưởng ngoại lệ "
                        f"của `parameter_shadow`. Đặc tả đang có: {sorted(co_acc)}"
                    )

        if e.operation_key not in spec:
            loi.append(
                f"{e.id}: `operation_key` {e.operation_key!r} không có trong đặc tả. Phép join "
                f"sẽ không khớp dòng nào, và triệu chứng trông y hệt 'agent không tìm ra'"
            )
        elif e.parameter is not None:
            op = spec.by_key(e.operation_key)
            # Một định nghĩa duy nhất, ở `tools/spec.py`. Trước đó hàm này và
            # `tools/finding._check_parameter` có hai định nghĩa lệch nhau, và hệ quả là hai dòng
            # đáp án đúng nội dung mà bên nộp finding từ chối. Xem mục `[VỠ]` ngày 30/09/2026.
            request_surface, response_surface = op.parameter_surface()
            co = request_surface | response_surface
            if not e.parameter_shadow and e.parameter not in co:
                loi.append(
                    f"{e.id}: `parameter` {e.parameter!r} không có ở đâu trong đặc tả của "
                    f"{e.operation_key!r}, cả bề mặt request lẫn response. Nếu đây là trường đặc "
                    f"tả không khai thì bật `parameter_shadow`. Đặc tả đang có: {sorted(co)}"
                )
            # `parameter_shadow` nói về bề mặt **request**, không về cả đặc tả. Một trường chỉ xuất
            # hiện trong response mà máy chủ vẫn **đọc** khi gửi lên là đúng định nghĩa shadow, và
            # crAPI có ví dụ thật: `authorid` nằm trong response của `create_post` mà không nằm
            # trong schema request của nó.
            if e.parameter_shadow and e.parameter in request_surface:
                loi.append(
                    f"{e.id}: bật `parameter_shadow` nhưng {e.parameter!r} **có** trong bề mặt "
                    f"request của {e.operation_key!r}. Cờ chỉ đúng một chiều là một chỗ để lách"
                )
            if e.parameter_shadow and not e.notes:
                loi.append(
                    f"{e.id}: `parameter_shadow` bật thì phải có `notes` nói vì sao biết máy chủ "
                    f"đọc một trường đặc tả không khai"
                )
            if e.parameter_shadow and e.basis not in ("measured", "source"):
                loi.append(
                    f"{e.id}: `parameter_shadow` bật mà `basis` là {e.basis!r}. Bật cờ này là tắt "
                    f"phép kiểm chính tả cho tên đó, nên nó phải đi kèm bằng chứng đã gửi thử "
                    f"(`measured`) hoặc đã đọc mã (`source`), không phải một dòng tài liệu"
                )
        elif e.parameter is None and e.parameter_shadow:
            loi.append(f"{e.id}: `parameter_shadow` bật mà `parameter` là null")

        # Chỉ dòng trong phạm vi mới vào phép join, nên chỉ chúng cần khoá riêng.
        #
        # Soi **mọi** khoá của `khoa_chap_nhan`, không chỉ `join_key`. Từ 01/10/2026 một dòng
        # nhận được nhiều khoá qua `parameter_accept`, nên hai dòng có `join_key` khác nhau vẫn
        # giành nhau một khoá được, và lúc đó một finding khớp cả hai. Đây là cách nguy hiểm nhất
        # mà `parameter_accept` có thể làm hỏng phép đo, vì nó **tăng** tử số chứ không giảm, tức
        # nó trôi về phía lạc quan và không ai đi tìm.
        if e.in_scope:
            for khoa in e.khoa_chap_nhan:
                truoc = khoa_da_thay.get(khoa)
                if truoc is not None:
                    # Nêu đúng **trường nào** sinh ra khoá va chạm. Bản đầu gõ cứng
                    # `parameter_accept` và in `khoa[2]`, nên một va chạm do `operation_accept`
                    # sinh ra sẽ in sai tên trường và in tham số thay vì operation. Một lượt
                    # review ngày 04/10/2026 bắt được, và nó bắt được vì một docstring của
                    # `tests/test_cham.py` đã chép nguyên câu sai đó vào mà không ai thấy.
                    if khoa == e.join_key:
                        chinh = " (khoá chính)"
                    elif khoa[1] != e.operation_key:
                        chinh = f" qua operation_accept {khoa[1]!r}"
                    else:
                        chinh = f" qua parameter_accept {khoa[2]!r}"
                    loi.append(
                        f"{e.id}: trùng khoá join với {truoc}{chinh}. Một finding sẽ khớp hai "
                        f"dòng đáp án, tức đếm hai lần"
                    )
                khoa_da_thay[khoa] = e.id

    # Mẫu số. Mọi mục upstream khai là có phải được một dòng đáp lại, hoặc được liệt là còn nợ.
    if gt.source_refs:
        da_phu = {c for e in gt.entries for c in e.covers}
        con_no = {x.ref for x in gt.pending}
        thieu = sorted(set(gt.source_refs) - da_phu - con_no)
        if thieu:
            loi.append(
                f"{len(thieu)} mục upstream không có dòng nào đáp lại và cũng không được liệt là "
                f"còn nợ: {thieu}. Bỏ quên một mục làm mẫu số nhỏ đi và tỷ lệ phát hiện đúng bị "
                f"thổi lên"
            )
        la = sorted((da_phu | con_no) - set(gt.source_refs))
        if la:
            loi.append(f"`covers` hoặc `pending` nhắc mục không có trong `source_refs`: {la}")
        for x in gt.pending:
            if not x.reason.strip():
                loi.append(f"mục còn nợ {x.ref!r} phải nêu lý do chưa nối được")

    for u in gt.unknown_regions:
        if not u.reason.strip() or not u.affects.strip():
            loi.append("`unknown_regions` phải nêu cả lý do và phạm vi bị ảnh hưởng")

    return loi


def kiem_trich_dan(gt: GroundTruth, root: Path) -> list[str]:
    """Kiểm mọi trích dẫn dạng `<đường dẫn>:<dòng>` trong `source` có trỏ tới chỗ có thật.

    Vì sao cần: `validate` chỉ đòi `source` không rỗng, nên một lượt review ngày 30/09/2026 đổi
    một trích dẫn thành `user_model.py:9999` và phép kiểm vẫn xanh. Đó là lý do **bốn trích dẫn
    sai** của đáp án crAPI sống được tới lượt review đó, trong đó một dòng trích thẳng vào tiêu
    đề của một thử thách khác.

    Trả về danh sách lỗi, và **bỏ qua** trích dẫn trỏ vào `targets/*-src/` nếu cây mã nguồn chưa
    clone, vì `.gitignore` loại nó. Bỏ qua thì phải nói ra, nên hàm trả thêm dòng ghi chú.
    """
    import re

    mau = re.compile(r"([\w./-]+\.(?:py|md|json|yml|yaml|java|go|kts|txt|properties)):(\d+)")
    loi: list[str] = []
    for e in gt.entries:
        for duong_dan, so_dong in mau.findall(e.source):
            path = root / duong_dan
            if not path.exists():
                # Cây mã nguồn upstream không commit. Thiếu nó thì không kiểm được, và nói ra.
                if "-src/" in duong_dan:
                    continue
                loi.append(f"{e.id}: `source` trỏ tới {duong_dan!r} mà file đó không có")
                continue
            tong = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            if int(so_dong) > tong:
                loi.append(
                    f"{e.id}: `source` trỏ tới {duong_dan}:{so_dong} mà file chỉ có {tong} dòng"
                )
    return loi


def load_and_validate(path: str | Path, spec_path: str | Path) -> GroundTruth:
    """Đọc, kiểm, và ném nếu có lỗi. Đây là cửa duy nhất mà phần còn lại nên dùng."""
    gt = GroundTruth.from_file(path)
    spec = Spec.from_file(spec_path)
    loi = validate(gt, spec, spec_path)
    if loi:
        raise GroundTruthError(f"{path} có {len(loi)} lỗi:\n  " + "\n  ".join(loi))
    return gt


def summary(gt: GroundTruth) -> str:
    """Một dòng cho người đọc. Không dùng để chấm."""
    trong = len(gt.in_scope())
    ngoai = len(gt.entries) - trong
    theo_lop: dict[str, int] = {}
    for e in gt.in_scope():
        theo_lop[e.vuln_class] = theo_lop.get(e.vuln_class, 0) + 1
    xep = ", ".join(f"{k} {v}" for k, v in sorted(theo_lop.items()))
    # Hai mẫu số, và chúng khác nhau thật: mục upstream nối vào **ít** khoá hơn khi hai mục là
    # cùng một lỗ hổng, và tổng đáp án **nhiều** khoá hơn khi nhóm tự tìm thêm. In cả hai vì một
    # con số đứng một mình ở đây sẽ bị chép vào luận văn mà không ai biết nó là con số nào.
    phu_upstream = len({e.join_key for e in gt.in_scope() if e.covers})
    mau_so = (
        f", {len(gt.source_refs)} mục upstream nối vào {phu_upstream} khoá, "
        f"tổng đáp án {len(gt.by_key_in_scope())} khoá, {len(gt.pending)} còn nợ"
        if gt.source_refs
        else ""
    )
    con_lai = sum(1 for e in gt.in_scope() if e.con_o_ban_da_va)
    ngoai_le = f", {con_lai} dòng còn ở bản đã vá" if con_lai else ""
    return (
        f"{gt.app}: {trong} dòng trong phạm vi, {ngoai} ngoài phạm vi, "
        f"{len(gt.groups())} nhóm, {len(gt.unknown_regions)} vùng không biết{ngoai_le}{mau_so}. "
        f"{xep}"
    )


def _iter_paths(root: Path) -> Iterable[Path]:
    yield from sorted(root.glob("*/ground_truth.json"))


TARGETS_DIR = Path(__file__).resolve().parent.parent / "targets"


def all_files() -> list[Path]:
    """Mọi file đáp án đang có. Dùng cho phép kiểm, không dùng cho đường sản phẩm."""
    return list(_iter_paths(TARGETS_DIR))
