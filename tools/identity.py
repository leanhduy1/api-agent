"""Danh tính: credential, luồng đăng nhập, token, và làm mới khi mục tiêu từ chối token.

Đây là nền của phép đối chứng "cùng request, cùng thân, chỉ đổi danh tính". Nếu token của
hai danh tính lẫn vào nhau thì mọi finding BOLA đều sai mà không có gì báo lỗi, nên module
này giữ mỗi danh tính trong một ô riêng và không bao giờ chia sẻ trạng thái giữa chúng.

Hai chỗ nối ra ngoài:

- `tools/http.py` gọi `auth_header(name)` để lấy header, và gọi `refresh(name)` khi nhận một
  mã trong `refresh_on` của app. Mặc định là 401, nhưng **không phải API nào cũng dùng 401**:
  dịch vụ `identity` của crAPI trả 404 cho token thiếu hoặc sai. Tool HTTP nhận tham số
  `as_identity` chứ không nhận header thô
- `proxy_map()` sinh ra bảng mà addon proxy dùng để từ chối request mang `Authorization`
  không khớp danh tính nào đang quản lý

Module không tự gửi request. Nó nhận một `sender` từ bên ngoài, nên test được mà không cần
mạng và cũng không phụ thuộc `tools/http.py`.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Tên dành riêng cho việc gửi request khi chưa đăng nhập. Thử một endpoint ở trạng thái
# khuyết danh là một phép thử thật, không phải lỗi, nên nó có tên đàng hoàng.
ANONYMOUS = "anonymous"


class IdentityError(Exception):
    """Cấu hình sai hoặc đăng nhập hỏng. Thông điệp không bao giờ chứa credential."""


@dataclass(frozen=True, slots=True)
class HttpReply:
    """Phần response mà luồng đăng nhập cần. Cố ý hẹp để `sender` dễ thay."""

    status: int
    json: dict[str, Any] = field(default_factory=dict)


Sender = Callable[[str, str, dict[str, Any] | None, dict[str, str]], HttpReply]


@dataclass(frozen=True, slots=True)
class LoginFlow:
    method: str
    path: str
    body: dict[str, Any]
    token_path: tuple[str, ...]
    header: str

    def render_body(self, username: str, password: str) -> dict[str, Any]:
        rendered = _render(self.body, {"username": username, "password": password})
        return rendered if isinstance(rendered, dict) else {}

    def extract_token(self, payload: dict[str, Any]) -> str | None:
        node: Any = payload
        for key in self.token_path:
            if not isinstance(node, dict) or key not in node:
                return None
            node = node[key]
        return str(node) if isinstance(node, str | int) else None


@dataclass(frozen=True, slots=True)
class Credential:
    name: str
    username: str
    password: str


@dataclass(frozen=True, slots=True)
class IdentityConfig:
    login: LoginFlow
    credentials: dict[str, Credential]


class IdentityManager:
    def __init__(
        self,
        config: IdentityConfig,
        sender: Sender,
        proxy_map_path: str | Path | None = None,
    ) -> None:
        self._config = config
        self._sender = sender
        self._tokens: dict[str, str] = {}
        # Đường dẫn file mà addon proxy đọc. Mỗi lần token đổi là ghi lại ngay. Không có
        # chỗ này thì sau một lần làm mới token, chính proxy của mình chặn agent bằng 403
        # với lý do "không khớp danh tính nào đang quản lý", và triệu chứng trông y hệt
        # một lỗi phân quyền của target.
        self._proxy_map_path = Path(proxy_map_path) if proxy_map_path else None

    def names(self) -> list[str]:
        return sorted(self._config.credentials)

    def usernames(self) -> dict[str, str]:
        """Bảng từ **tên danh tính** sang **username** của nó, không có mật khẩu.

        Dùng cho `tools.finding._pha_danh_tinh`, tức để cảnh báo khi một PoC ghi lên credential
        của một danh tính đang quản lý. Chỉ trả username chứ không trả mật khẩu: cái cần là nhận
        **ra** danh tính trong một đường dẫn, không phải đăng nhập lại.
        """
        return {ten: c.username for ten, c in self._config.credentials.items()}

    def auth_header(self, name: str) -> str | None:
        """Header `Authorization` của một danh tính, đăng nhập lười nếu chưa có token.

        Trả về None cho `anonymous`, và đó là giá trị hợp lệ chứ không phải lỗi.
        """
        if name == ANONYMOUS:
            return None
        cred = self._credential(name)
        token = self._tokens.get(name)
        if token is None:
            token = self._login(cred)
            self._tokens[name] = token
            self._publish()
        return self._config.login.header.format(token=token)

    def refresh(self, name: str) -> str | None:
        """Bỏ token cũ và đăng nhập lại. Gọi khi mục tiêu từ chối token, mã nào thì do app khai.

        Chỉ thử lại một lần. Nếu lần này cũng hỏng thì ném lỗi, vì vòng lặp đăng nhập vô
        hạn vừa đốt hạn mức vừa làm số đo request sai.
        """
        if name == ANONYMOUS:
            return None
        self._tokens.pop(name, None)
        self._publish()
        return self.auth_header(name)

    def login_all(self) -> None:
        """Đăng nhập hết mọi danh tính trước khi run bắt đầu.

        Cần cho `proxy_map()`: addon phải biết đủ token ngay từ request đầu tiên, nếu
        không nó chặn nhầm chính traffic của mình.
        """
        for name in self.names():
            self.auth_header(name)

    def secrets(self) -> frozenset[str]:
        """Mọi token đang giữ, để phát hiện chúng bị gửi ở chỗ không phải `as_identity`."""
        return frozenset(t for t in self._tokens.values() if len(t) >= 8)

    def contains_secret(self, text: str) -> bool:
        return any(bi_mat in text for bi_mat in self.secrets())

    def redact(self, text: str) -> str:
        """Thay mọi token đang giữ bằng một dấu, trước khi đưa văn bản cho model."""
        for bi_mat in self.secrets():
            text = text.replace(bi_mat, "<token đã che>")
        return text

    def proxy_map(self) -> dict[str, str]:
        """Bảng từ giá trị header `Authorization` sang tên danh tính, cho addon proxy."""
        header = self._config.login.header
        return {header.format(token=tok): name for name, tok in self._tokens.items()}

    def write_proxy_map(self, path: str | Path) -> None:
        _atomic_write(Path(path), json.dumps(self.proxy_map(), ensure_ascii=False, indent=2))

    def _publish(self) -> None:
        if self._proxy_map_path is not None:
            self.write_proxy_map(self._proxy_map_path)

    # nội bộ

    def _credential(self, name: str) -> Credential:
        cred = self._config.credentials.get(name)
        if cred is None:
            co = ", ".join(self.names()) or "không có danh tính nào"
            raise IdentityError(f"không có danh tính tên {name!r}. Đang có: {co}")
        return cred

    def _login(self, cred: Credential) -> str:
        flow = self._config.login
        reply = self._sender(
            flow.method,
            flow.path,
            flow.render_body(cred.username, cred.password),
            {"Content-Type": "application/json"},
        )
        if reply.status >= 400:
            raise IdentityError(
                f"đăng nhập danh tính {cred.name!r} thất bại, mục tiêu trả {reply.status}. "
                f"Kiểm lại credential trong cấu hình"
            )
        token = flow.extract_token(reply.json)
        if not token:
            raise IdentityError(
                f"đăng nhập danh tính {cred.name!r} trả {reply.status} nhưng không tìm thấy "
                f"token ở {'.'.join(flow.token_path)}. Kiểm lại `token_path` trong cấu hình"
            )
        return token


class DanhTinhTuRun:
    """`IdentityManager` nhưng token lấy từ `identities.json` của một run đã xong.

    **Vì sao cần, 05/10/2026.** Một run có lỗ hổng **ghi** đổi mật khẩu của chính danh tính nó
    dùng, nên mọi bước đo **sau** run mà đăng nhập lại bằng mật khẩu trong `configs/<app>.yaml`
    sẽ nhận 401. Đo được trên `runs/check-run-e2e`: kịch bản pha một là BOLA trên
    `update_password`, nó đổi mật khẩu của `name2` thành `doi-boi-name1`, nên `pass2` không còn
    dùng được.

    Một người tái hiện bằng tay thì có **cả thư mục run**, trong đó có `identities.json`, nên
    token đã ghi cũng là thứ họ sẽ dùng. Nó còn hiệu lực nếu đo ngay sau run:
    `configs/vampi.yaml` dựng container với `tokentimetolive=3600`.

    Rơi về đăng nhập thật khi `identities.json` không có danh tính đó, ví dụ `anonymous` vốn
    không bao giờ có token.

    Ở `tools/` chứ `scripts/` vì hai lý do: `scripts/` không nằm trong `files` của mypy nên một
    lớp có logic đặt ở đó thì không ai kiểm kiểu nó, và hai bước đo khác nhau cùng cần nó,
    `scripts/chay_replay.py` và về sau có thể cả `scripts/check_tai_hien.py`.
    """

    def __init__(self, that: IdentityManager, da_ghi: dict[str, str], khuon: str) -> None:
        self._that = that
        self._da_ghi = da_ghi
        self._khuon = khuon

    def auth_header(self, name: str) -> str | None:
        if name in self._da_ghi:
            # Khuôn lấy từ cấu hình, không ghim `Bearer`. Cùng lý do với
            # `tools/finding._scheme_cua`: `LoginFlow.header` nhận một khuôn tuỳ ý.
            return self._khuon.format(token=self._da_ghi[name])
        return self._that.auth_header(name)

    def refresh(self, name: str) -> str | None:
        """Làm mới là **không làm gì** cho danh tính có token đã ghi, và đó là lựa chọn đúng.

        **Vì sao, đo được 05/10/2026.** `HttpClient.send` gặp mã trong `refresh_on` thì gọi
        `refresh` rồi gửi lại một lần. Không có nhánh này thì `__getattr__` chuyển `refresh`
        sang bản thật, và bản thật **đăng nhập lại** bằng mật khẩu trong `configs/<app>.yaml`.
        Với một run có lỗ hổng ghi trên `update_password` thì mật khẩu đó đã bị chính run đổi,
        nên lượt đăng nhập trả 200 mà không có token, và replay báo
        `IdentityError: đăng nhập danh tính 'user2' trả 200 nhưng không tìm thấy token`.

        Thông điệp đó **đổ lỗi sai chỗ**: nguyên nhân không phải đăng nhập hỏng, mà là token của
        run đã bị mục tiêu từ chối vì chính run làm mất hiệu lực của nó. Trả lại token cũ thì
        lần gửi lại cũng 401, và lúc đó `tools/replay` gọi đúng tên: "trả mã 401, không phải mã
        thành công... đây là chuyện của hạ tầng".

        Nhãn không đổi, vẫn là `khong_chay_duoc`. Thứ đổi là **câu trả lời cho vì sao**, và với
        một phép đo thì đó là phần dùng được.
        """
        if name in self._da_ghi:
            return self.auth_header(name)
        return self._that.refresh(name)

    def __getattr__(self, ten: str) -> Any:
        """Chuyển tiếp mọi thứ khác. `HttpClient` còn gọi `redact` và `contains_secret`."""
        return getattr(self._that, ten)


def khu_token_trong_proxy_map(run: Path) -> bool:
    r"""Thay bearer token trong `<run>/identities.json` bằng vân tay. Trả về True khi có đổi.

    **Vì sao, số đo 06/10/2026.** 21 trên 21 thư mục `runs/*/identities.json` chứa JWT đủ ba phần,
    3 tới 4 cái mỗi file, và chúng là **khoá** của dict vì addon proxy tra theo header. Thư mục run
    là thứ đi vào phụ lục luận văn.

    **Lập luận là về thời hạn, không phải về bí mật nói chung.** Token VAmPI mang `exp` cách `iat`
    đúng **3600 giây**, đọc được từ payload trong `runs/20261005-r3-p1/identities.json`. Trong run
    thì file đó **bắt buộc** có token thật, vì luật danh tính của `proxy/addon.py` từ chối mọi
    request mang `Authorization` không khớp một danh tính đang quản lý. Sau một giờ thì giá trị
    dùng được của nó bằng 0 còn rủi ro công bố giữ mãi. `scripts/check_tai_hien.py` đã ghi đúng
    điều đó và có sẵn chế độ `dang-nhap` để đăng nhập lại, nên bước khử không làm mất khả năng nào
    đang dùng được. Mục kiểm chứng 11 chạy qua cờ `--tai-hien`, tức **trong** tiến trình run.

    **Vân tay chứ chuỗi rỗng**, cùng kỷ luật với `Observed.van_tay_than`: một ô rỗng mất luôn khả
    năng trả lời "hai dòng kho bằng chứng này cùng một danh tính hay không", mà đó đúng là việc
    file này tồn tại để làm.

    Idempotent: chạy lại trên file đã khử không băm lại vân tay thành vân tay.

    **Tra Strix, kết luận là KHÔNG CÓ GÌ ĐỂ CHÉP.** Lệnh tái lập được:

        grep -rn 'def redact\|def _redact\|def scrub\|sanitize_token' vendor/strix/strix/

    ra đúng **một** kết quả, `core/sessions.py:202` `scrub_images_from_items`, và nó khử **ảnh khỏi
    context** để tiết kiệm token chứ khử bí mật khỏi artifact. Strix không có bước khử nào cho thư
    mục kết quả.

    Lý do hợp với loại 1 mục "Phản biện Strix": thư mục kết quả của Strix là báo cáo giao cho khách,
    còn ở đây nó là **phụ lục của một luận văn công khai**, nên hai bài toán khác nhau về đối tượng
    đọc.
    """
    p = run / "identities.json"
    if not p.exists():
        return False
    try:
        cu = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(cu, dict):
        return False

    def _che(header: str) -> str:
        if "<da khu sha256:" in header:
            return header
        phan = header.split(None, 1)
        if len(phan) < 2:
            v = hashlib.sha256(header.encode()).hexdigest()[:12]
            return f"<da khu sha256:{v}>"
        v = hashlib.sha256(phan[1].encode()).hexdigest()[:12]
        return f"{phan[0]} <da khu sha256:{v}>"

    ra: dict[str, str] = {}
    for header, ten in cu.items():
        ra[_che(str(header))] = ten
    if ra == cu:
        return False
    _atomic_write(p, json.dumps(ra, ensure_ascii=False, indent=2))
    return True


def token_tu_run(run: Path) -> dict[str, str]:
    """Bảng từ tên danh tính sang **phần bí mật** của credential, đọc từ `identities.json`.

    File đó ghi theo chiều `header -> tên`, vì addon proxy tra theo header. Ở đây cần chiều
    ngược, và chỉ cần phần sau tên scheme.
    """
    p = run / "identities.json"
    if not p.exists():
        return {}
    ra: dict[str, str] = {}
    for header, ten in json.loads(p.read_text(encoding="utf-8")).items():
        phan = header.split(None, 1)
        phan_bi_mat = phan[1] if len(phan) > 1 else header
        # **Bỏ qua token đã khử**, để bên gọi rơi về đường đăng nhập lại thay vì gửi một chuỗi vô
        # nghĩa và nhận 401.
        #
        # Vì sao dòng này tồn tại, 06/10/2026: `khu_token_trong_proxy_map` chạy ở việc cuối của mỗi
        # run, và `scripts/check_run_e2e.sh` chạy phép tái hiện ở một bước **riêng sau khi tiến
        # trình run đã thoát**, nên nó đọc file đã khử. Hậu quả đo được: `make check-run` trượt với
        # "lần gửi thứ 1 ra mã 401, lúc nộp nó là 204", và lý do hiển thị là "mục tiêu đã đổi trạng
        # thái", một câu **sai** về nguyên nhân.
        #
        # Và dòng này đúng cho một ca thường gặp hơn: token của một run cũ hết hạn sau 3600 giây,
        # nên trả về một token chết cũng cho 401 y hệt. Xem `scripts/check_tai_hien.py`.
        if "<da khu sha256:" in phan_bi_mat:
            continue
        ra[str(ten)] = phan_bi_mat
    return ra


def identities_from_dict(raw: dict[str, Any]) -> IdentityConfig:
    login = raw.get("login")
    if not isinstance(login, dict):
        raise IdentityError("cấu hình thiếu mục `login`")

    identities = raw.get("identities")
    if not isinstance(identities, dict) or not identities:
        raise IdentityError("cấu hình thiếu mục `identities`, cần ít nhất một danh tính")

    flow = LoginFlow(
        method=str(login.get("method", "POST")).upper(),
        path=str(login["path"]),
        body=dict(login.get("body") or {}),
        token_path=tuple(str(k) for k in login.get("token_path") or ["token"]),
        header=str(login.get("header", "Bearer {token}")),
    )

    creds: dict[str, Credential] = {}
    for name, entry in identities.items():
        if not isinstance(entry, dict) or "username" not in entry or "password" not in entry:
            raise IdentityError(f"danh tính {name!r} phải có cả `username` và `password`")
        creds[str(name)] = Credential(
            name=str(name), username=str(entry["username"]), password=str(entry["password"])
        )

    return IdentityConfig(login=flow, credentials=creds)


def identities_from_file(path: str | Path) -> IdentityConfig:
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise IdentityError(f"không đọc được cấu hình danh tính {p}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise IdentityError(f"cấu hình danh tính {p} không phải JSON hợp lệ: {exc}") from exc
    if not isinstance(raw, dict):
        raise IdentityError(f"cấu hình danh tính {p} phải là một object")
    return identities_from_dict(raw)


def _render(node: Any, values: dict[str, str]) -> Any:
    """Thay `{username}` và `{password}` vào thân request đăng nhập, ở mọi độ sâu."""
    if isinstance(node, str):
        return node.format(**values)
    if isinstance(node, dict):
        return {k: _render(v, values) for k, v in node.items()}
    if isinstance(node, Sequence) and not isinstance(node, str | bytes):
        return [_render(v, values) for v in node]
    return node


def _atomic_write(path: Path, text: str) -> None:
    """Ghi qua file tạm rồi đổi tên.

    Addon proxy đọc file này bất cứ lúc nào. Ghi thẳng thì nó có thể đọc trúng lúc file
    mới có một nửa và coi như không có danh tính nào, rồi chặn mọi request.
    """
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
