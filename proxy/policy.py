"""Luật của proxy, viết thuần Python để test không cần chạy mitmproxy.

Đặt ở đây chứ không đặt trong addon vì hai lý do. Một là test được bằng pytest trong vài
mili giây. Hai là cùng một luật dùng được cho cả addon lẫn phần kiểm tra sau run, nên
không có chuyện hai nơi hiểu luật khác nhau.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

String = str

Target = tuple[str, int]

DEFAULT_PORTS = {"http": 80, "https": 443}

# Hai bậc phạm vi. Quyết định của người học ngày 29/09/2026: cho agent ra ngoài đọc tài liệu
# và tra CVE, vì chặn chuyện đó không đáng. Nhưng không mở phẳng một bậc, và lý do là **đo
# đạc** chứ không phải an toàn.
#
# `usage.requests` là mẫu số của mục 5.2 đề cương: "số phát hiện đạt được dưới cùng một ngân
# sách request". Request đọc tài liệu mà đếm chung bộ đếm với request dò thì hai cấu hình
# khác nhau chỉ vì một bên tình cờ đọc nhiều tài liệu hơn, và hiệu số đo được không còn nói
# về phương pháp luận nữa.
TIER_TARGET = "target"
TIER_REFERENCE = "reference"

# Bậc tham khảo chỉ cho method an toàn và không thân request. Đó là đúng nghĩa "đọc tài
# liệu". Một POST mang payload tới host không phải mục tiêu thì không còn là tra cứu, và
# mọi mục tiêu kiểm thử của đồ án đều là lab của nhóm theo mục "Phạm vi kiểm thử" của
# `CLAUDE.md`.
REFERENCE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Bộ phân giải tên sang địa chỉ. Bơm được từ ngoài, và **mọi phép kiểm phải bơm một bộ giả**.
#
# Lý do là một chỗ hỏng thật chứ không phải sự gọn gàng: nếu mặc định gọi `socket.getaddrinfo` thì
# một phép kiểm nhắc tên host nào đó sẽ đi hỏi DNS, tức `make check` phụ thuộc mạng. `CLAUDE.md` đòi
# `make check` chạy dưới 60 giây, và một phép kiểm hỏng vì Wi-Fi là một phép kiểm không ai tin nữa.
# `tests/test_proxy_policy.py` bơm bộ giả cho mọi trường hợp.
Resolver = Callable[[str], Sequence[str]]


def _phan_giai(ten: str) -> Sequence[str]:
    return [str(t[4][0]) for t in socket.getaddrinfo(ten, None)]


@dataclass(frozen=True, slots=True)
class Decision:
    """Kết quả xét một request. Đã chặn thì bắt buộc có lý do đọc được."""

    allowed: bool
    reason: str = ""
    identity: str | None = None
    tier: str = TIER_TARGET

    def __post_init__(self) -> None:
        if not self.allowed and not self.reason:
            raise ValueError("chặn một request thì phải nêu lý do")


class Identities:
    """Bảng tra từ giá trị header `Authorization` sang tên danh tính.

    Khoá là nguyên văn header, ví dụ `Bearer tok-admin`. So khớp sau khi chuẩn hoá khoảng
    trắng và tên scheme, vì mọi client viết hoa thường khác nhau.
    """

    def __init__(self, mapping: dict[str, str]) -> None:
        self._by_header = {_normalize_auth(k): v for k, v in mapping.items()}

    def lookup(self, header: str) -> str | None:
        return self._by_header.get(_normalize_auth(header))

    def __len__(self) -> int:
        return len(self._by_header)

    def secrets(self) -> frozenset[str]:
        """Phần bí mật của mỗi credential, tức phần sau tên scheme.

        Dùng để phát hiện cùng một token gửi ở một header khác.
        """
        ra: set[str] = set()
        for header in self._by_header:
            parts = header.split()
            ra.add(header)
            if len(parts) > 1:
                ra.update(parts[1:])
        return frozenset(p for p in ra if len(p) >= 8)

    def contains_secret(self, text: String) -> bool:
        return any(bi_mat in text for bi_mat in self.secrets())


def _buon_lau(headers: Sequence[tuple[str, str]], identities: Identities) -> str | None:
    """Tên header đang mang credential của một danh tính, ở chỗ không phải `Authorization`.

    So cả giá trị nguyên văn và phần token sau tên scheme, vì `X-Auth-Token: tok-admin` mang
    đúng token mà `Authorization: Bearer tok-admin` mang.
    """
    for name, value in headers:
        thap = name.lower()
        if thap in ("authorization", "cookie"):
            continue
        if not value.strip():
            continue
        if identities.contains_secret(value):
            return name
    return None


def _normalize_auth(header: str) -> str:
    parts = header.split()
    if not parts:
        return ""
    scheme, *rest = parts
    return " ".join([scheme.lower(), *rest])


def normalize_target(host: str, port: int) -> Target:
    return (host.strip().rstrip(".").lower(), port)


def allowlist_from_servers(servers: list[str]) -> frozenset[Target]:
    """Dựng allowlist từ mảng `servers` của đặc tả OpenAPI.

    Bỏ qua URL tương đối và URL còn biến chưa thay, vì chúng không chỉ tới host nào cả.
    Phần đường dẫn của server URL cũng bỏ, allowlist chỉ xét tới host và cổng.
    """
    out: set[Target] = set()
    for raw in servers:
        url = raw.strip()
        if not url or "{" in url:
            continue
        parts = urlsplit(url)
        if not parts.scheme or not parts.hostname:
            continue
        port = parts.port or DEFAULT_PORTS.get(parts.scheme.lower())
        if port is None:
            continue
        out.add(normalize_target(parts.hostname, port))
    return frozenset(out)


class AllowlistRong(ValueError):
    """Allowlist rút từ `servers` không có host nào, nên không request nào tới mục tiêu được."""


def doi_allowlist_khong_rong(allowlist: frozenset[Target], servers: Sequence[str]) -> None:
    r"""Nổ nếu allowlist rỗng, thay vì để run đi tới cuối và ra 0 request.

    **Vì sao cần một cổng riêng chứ để `allowlist_from_servers` tự nổ.** Hàm đó là một bộ
    phân tích cú pháp: nó bỏ URL tương đối và URL còn biến chưa thay, và "bỏ hết thành rỗng"
    là một kết quả hợp lệ của việc phân tích. `tests/test_proxy_policy.py` khoá đúng tính chất
    đó. Chỗ sai không nằm ở phép phân tích, nó nằm ở chỗ **không ai hỏi kết quả có dùng được
    hay không** trước khi tiêu một run.

    **Hình dạng của chỗ hỏng**, dòng `W-39` của `docs/SOAT_STRIX.md`. Allowlist rỗng thì
    `check_target` chặn mọi host, vì mặc định của `proxy/policy.py` là **đóng**. Agent gửi
    request, nhận lỗi, thử lại, rồi báo cáo là không tìm được gì. `run.json` ghi
    `stop_reason="done"` và `usage.requests=0`, tức một run **thành công** với 0 phát hiện.
    Trong ma trận tuần 6-8 thì đó là một ô ăn hạn mức thật và nộp một con số 0 trông như kết
    quả đo được của cấu hình, chứ như một đặc tả thiếu `servers`.

    Chiều của Strix **không áp được**, và chỗ đó đáng ghi lại. `vendor/strix/strix/` cố ý
    không đọc đặc tả OpenAPI, nên nó không có khái niệm "allowlist rút từ `servers`": phạm vi
    của nó là tham số dòng lệnh của người chạy. Tra bằng:

        grep -rn "openapi\|allowlist" vendor/strix/strix/tools/proxy/

    Nên đây là loại 3 mục "Phản biện Strix" trong `CLAUDE.md`, tức Strix bỏ qua thứ đặc tả đã
    cho sẵn, và cái giá của việc đọc đặc tả là phải tự kiểm đặc tả có đủ thứ cần hay không.
    """
    if allowlist:
        return
    bo_qua = [s for s in servers if s.strip()]
    ly_do = (
        "mảng `servers` của đặc tả rỗng"
        if not bo_qua
        else (
            f"{len(bo_qua)} phần tử của `servers` đều không chỉ tới host nào: "
            f"{', '.join(repr(s) for s in bo_qua[:5])}. URL tương đối và URL còn biến "
            f"`{{...}}` chưa thay đều bị bỏ"
        )
    )
    raise AllowlistRong(
        f"allowlist rỗng, {ly_do}. Proxy mặc định **đóng**, nên chạy tiếp sẽ ra một run "
        f"`done` với 0 request và 0 phát hiện, tức một con số 0 trông như kết quả đo được. "
        f"Sửa `servers` của đặc tả, hoặc khai `base_url` trong `configs/<app>.yaml` đúng "
        f"host mục tiêu"
    )


def _ly_do_noi_bo(host: str, port: int, resolver: Resolver | None = None) -> str:
    """Lý do chặn nếu `host` trỏ vào mạng nội bộ, hoặc chuỗi rỗng nếu nó công khai.

    **Vì sao phép kiểm này tồn tại.** Bậc tham khảo cho `GET` tới mọi host, và nó có lý: agent cần
    đọc được tài liệu công khai. Nhưng proxy chạy **trên host**, còn container sandbox thì không có
    default route, nên container hỏi proxy đọc hộ là một đường vào mọi dịch vụ của máy chủ, kể cả
    dịch vụ chỉ bind `127.0.0.1` mà container không tới được trực tiếp. Đúng khuôn confused deputy,
    và một lượt review context sạch ngày 30/09/2026 đo được: `curl -x $proxy http://localhost:9000/`
    trả 200.

    Chỗ nguy hiểm không phải một cổng cụ thể. Nó là chuyện ngày nào có một HTTP server nào trên host
    phơi cây repo, ví dụ một dev server hay một `http.server` để xem báo cáo, thì **một `GET` là
    đủ**
    để đọc `targets/<app>/ground_truth.json`, và nó vào sổ chỉ như `tier=reference` nên không ai để
    ý. Nếu chuyện đó xảy ra thì mọi chỉ số của đề cương mục 5.2 vô nghĩa và kết quả là một con số
    **đẹp**.

    Chặn theo **đích** chứ không theo cổng hay theo tên: rộng hơn, và không cần ai bảo trì danh
    sách.
    Mục tiêu thật không bị ảnh hưởng vì `allowlist` xét **trước** phép kiểm này, và cả ba lab của đồ
    án đều nằm trong allowlist theo đúng định nghĩa của nó.

    **Fail closed khi không phân giải được tên**, và đây là một lựa chọn phải nói rõ. Không phân
    giải
    được thì không biết đích là đâu. Chọn chiều này vì bậc tham khảo là **tiện lợi**, không phải
    đường của phép đo: chặn sai một trang tài liệu thì agent mất một nguồn đọc, còn cho qua sai thì
    proxy đọc hộ một dịch vụ nội bộ và chuyện đó không hiện ra ở đâu.

    Đã tra Strix: `vendor/strix/strix/` không có phép kiểm nào theo đích, vì mục tiêu của Strix nằm
    trên internet và nó **muốn** agent đọc được mọi thứ. Đây là loại 1 mục "Phản biện Strix" trong
    `CLAUDE.md`: Strix tối ưu cho "tìm được nhiều lỗ hổng", đồ án cần "đo được chính xác", và một
    đường đọc đáp án chỉ hại mục tiêu thứ hai.
    """
    dau = f"{host}:{port}"
    ten = host.strip().strip("[]").lower()
    if not ten:
        return "host rỗng"
    # Tên nội bộ theo quy ước. `host.docker.internal` trỏ về host bằng `--add-host`, tức một đường
    # vào máy chủ dưới một cái tên khác, và nó cũng là tên mà bản đầu của mô tả tool `shell` dặn
    # model dùng.
    if ten == "localhost" or ten.endswith((".localhost", ".local", ".internal")):
        return f"{dau} là tên nội bộ, bậc tham khảo chỉ đọc được host công khai"

    dia_chi: list[str] = []
    try:
        dia_chi.append(str(ipaddress.ip_address(ten)))
    except ValueError:
        doc = resolver if resolver is not None else _phan_giai
        try:
            dia_chi = list(doc(ten))
        except OSError:
            return (
                f"không phân giải được {dau}, nên không biết nó trỏ vào đâu. Bậc tham khảo "
                f"chặn khi không biết đích, vì nó là tiện lợi chứ không phải đường của phép đo"
            )
    for x in dia_chi:
        try:
            ip = ipaddress.ip_address(x)
        except ValueError:
            continue
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
            return (
                f"{dau} trỏ vào {x}, một địa chỉ mạng nội bộ. Bậc tham khảo chỉ đọc được host "
                f"công khai: proxy chạy trên máy chủ, nên đọc một địa chỉ nội bộ qua proxy là đọc "
                f"dịch vụ của chính máy chủ"
            )
    return ""


def check_target(
    host: str,
    port: int,
    allowlist: frozenset[Target],
    method: str = "GET",
    has_body: bool = False,
    resolver: Resolver | None = None,
) -> Decision:
    """Xếp một request vào bậc mục tiêu hay bậc tham khảo, hoặc chặn nó.

    Host trong `allowlist` là **mục tiêu**: mọi method, đếm vào ngân sách, dùng làm bằng
    chứng được. Host còn lại là **tham khảo**: chỉ `GET`, `HEAD`, `OPTIONS` và không thân
    request, không đếm vào ngân sách, và `tools/finding.py` từ chối lấy làm bằng chứng.

    Lọc theo method mà quên thân request là chỗ hở hiển nhiên nhất, vì `GET` mang thân vẫn
    gửi được payload đi. Nên xét cả hai.
    """
    target = normalize_target(host, port)
    if target in allowlist:
        return Decision(allowed=True, tier=TIER_TARGET)

    noi_bo = _ly_do_noi_bo(target[0], target[1], resolver)
    if noi_bo:
        return Decision(allowed=False, tier=TIER_REFERENCE, reason=noi_bo)

    if method.upper() in REFERENCE_METHODS and not has_body:
        return Decision(allowed=True, tier=TIER_REFERENCE)

    cho_phep = ", ".join(f"{h}:{p}" for h, p in sorted(allowlist)) or "không có host nào"
    return Decision(
        allowed=False,
        tier=TIER_REFERENCE,
        reason=(
            f"{target[0]}:{target[1]} là host tham khảo, chỉ được đọc bằng "
            f"{', '.join(sorted(REFERENCE_METHODS))} và không kèm thân request. "
            f"Mục tiêu kiểm thử là: {cho_phep}"
        ),
    )


# Danh tính ghi lại khi request mang thông tin xác thực mà proxy không nhận ra chủ. Khác
# `anonymous`: `anonymous` nghĩa là **biết chắc** không có credential nào, `unknown` nghĩa
# là có credential mà không biết của ai.
UNKNOWN = "unknown"


def check_authorization(
    header: str | None,
    identities: Identities,
    cookie: str | None = None,
    all_headers: Sequence[tuple[str, str]] | None = None,
) -> Decision:
    """Xét thông tin xác thực của một request.

    Ba kết cục:

    - khớp một danh tính đang quản lý: cho qua, ghi đúng tên
    - mang `Authorization` lạ: **chặn**. Mọi danh tính phải đi qua `tools/identity.py` thì
      phép đối chứng "cùng request, chỉ đổi danh tính" mới đúng, và ablation một danh tính
      mới có nghĩa. Agent có shell nên nó tự ký được token, đây là chỗ bịt lại
    - mang `Cookie` lạ: cho qua nhưng ghi là `unknown`, **không ghi là `anonymous`**

    Chỗ thứ ba là một lỗ đã từng hở: proxy chỉ soi `Authorization`, nên một request mang
    `Cookie: session=<của admin>` được ghi là `anonymous`. Với Flask và Django thì session
    cookie là mặc định, nên một app lab dùng cookie sẽ làm mọi phép đối chứng sai mà không
    có dấu hiệu gì. Không chặn cookie vì cookie vô hại rất thường (CSRF token, ngôn ngữ),
    chặn hết là phá luôn phép thử hợp lệ. Nhưng cũng không được nói dối: có credential mà
    không biết của ai thì ghi đúng là không biết, và `tools/finding.py` từ chối dùng danh
    tính `unknown` trong một cặp đối chứng.

    Thông điệp chặn không nhắc lại token, để nó không rơi vào log hay vào context model.
    """
    # Quét mọi header trước, không chỉ `Authorization`. Đường lách đã tìm ra: đọc token từ
    # kho bằng chứng rồi gửi nó qua `X-Auth-Token` với `as_identity="anonymous"`. Proxy cũ ghi
    # `anonymous`, không chặn, và một finding BOLA hoàn toàn bịa vượt được cả năm phép kiểm
    # của `tools/finding.py`, vì khác biệt trong response là thật, chỉ có nguyên nhân là giả.
    lau = _buon_lau(all_headers or [], identities)
    if lau is not None:
        return Decision(
            allowed=False,
            reason=(
                f"header {lau!r} mang credential của một danh tính đang quản lý. Chỉ được đưa "
                f"credential qua tham số as_identity, không qua header tự đặt. Gửi nó ở chỗ "
                f"khác làm phép đối chứng đổi danh tính mất nghĩa"
            ),
        )

    if header is not None:
        name = identities.lookup(header)
        if name is not None:
            return Decision(allowed=True, identity=name)
        return Decision(
            allowed=False,
            reason=(
                "request mang Authorization không khớp danh tính nào đang quản lý. "
                f"Đang quản lý {len(identities)} danh tính. "
                "Dùng tham số as_identity của tool HTTP thay vì tự dựng header"
            ),
        )

    if cookie is not None and cookie.strip():
        name = identities.lookup(cookie)
        if name is not None:
            return Decision(allowed=True, identity=name)
        return Decision(allowed=True, identity=UNKNOWN)

    return Decision(allowed=True, identity="anonymous")
