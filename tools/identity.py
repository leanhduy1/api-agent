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
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Tên dành riêng cho việc gửi request khi chưa đăng nhập. Thử một endpoint ở trạng thái
# khuyết danh là một phép thử thật, không phải lỗi, nên nó có tên đàng hoàng.
ANONYMOUS = "anonymous"

# Tiền tố của danh tính mà **agent tự dựng token**, khai qua `khai_tu_ky`. Tách bằng tiền tố chứ
# bằng một trường riêng, vì tên danh tính là thứ đi vào `evidence.sqlite` cột `identity`, nên tiền
# tố làm cho mọi phép đọc về sau phân biệt được hai loại mà không cần tra bảng nào.
#
# **Vì sao cơ chế này tồn tại, 18/10/2026.** `proxy/policy.py` từ chối mọi `Authorization` không
# khớp danh tính đang quản lý, và hàng rào đó đúng: nó chặn ca agent nhặt token thật của người khác
# từ kho bằng chứng rồi gửi dưới `as_identity="anonymous"`, tức một khác biệt thật với nguyên nhân
# giả. Nhưng nó cũng chặn một lớp lỗ hổng **thật và đo được**: khoá ký yếu. Dòng `vampi-09` và
# `expensr-15` đều cần gửi một token **tự ký** mới chứng minh được, và `expensr-15` đã được nhóm đo
# bằng tay ngoài agent, tức năng lực thiếu đúng ở chỗ agent không làm được việc người làm được.
#
# Tra Strix: `vendor/strix/strix/skills/vulnerabilities/authentication_jwt.md:161` nói thẳng *"Use
# `jwt_tool` to mint a token under a key you control"*, tức Strix cho tự ký thoải mái. **Không chép
# nguyên**: Strix không có chokepoint ghi bằng chứng nên nó không mất gì, còn ở đây proxy **là** bộ
# ghi. Nên bản này mở đúng một khe: tự ký được, nhưng phải **khai trước**, và khe đó đóng lại với
# token của bất kỳ danh tính đang quản lý. Xem `docs/DIVERGENCE.md`.
TIEN_TO_TU_KY = "tu_ky:"

# Tiền tố cho danh tính mà **mục tiêu tự cấp token**, cho một tài khoản agent tự đăng ký.
#
# **Vì sao nó tồn tại, 19/10/2026, và nó là một chỗ vỡ đo được.** Ba run `runs/sau-kali` dùng
# `khai_token_tu_ky` 2, 4 và 7 lần. Đọc `ly_do` từng lần: trong 7 lần của `lan-3` thì **hai** là
# token tự ký thật bằng khoá đã crack, còn **năm** là token do **chính mục tiêu cấp** cho các tài
# khoản mà agent tự đăng ký qua `POST /users/v1/register`.
#
# Năm lần kia là một cách dùng hợp lý mà tôi không lường: bảng danh tính chốt lúc cấu hình, nên một
# agent đăng ký tài khoản mới **không có đường nào** gửi request dưới tài khoản đó, trừ khe này.
#
# Nhưng cả hai loại được ghi vào `evidence.sqlite` dưới **cùng** tiền tố `tu_ky:`, tức một token
# lấy hợp lệ **đọc thành** "agent tự ký". Hai nguồn gốc rất khác nhau bị gộp một nhãn, mà tiền tố
# được dựng ra **chính để** phân biệt nguồn gốc. Xem mục `[VỠ]` ngày 18/10/2026.
TIEN_TO_DAT = "dat:"

# Từ vựng **đóng** cho nguồn gốc của một token khai. Đóng chứ tự do: một chuỗi tự do ở đây làm
# chính cái phân biệt này thành lời khai không kiểm được, đúng loại 2 mục "Phản biện Strix".
NGUON_GOC: dict[str, str] = {
    "tu_ky": TIEN_TO_TU_KY,
    "muc_tieu_cap": TIEN_TO_DAT,
}

_TEN_TU_KY_HOP_LE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


class IdentityError(Exception):
    """Cấu hình sai hoặc đăng nhập hỏng. Thông điệp không bao giờ chứa credential."""


@dataclass(frozen=True, slots=True)
class HttpReply:
    """Phần response mà luồng đăng nhập cần. Cố ý hẹp để `sender` dễ thay."""

    status: int
    json: dict[str, Any] = field(default_factory=dict)
    # Cookie mà response đặt qua `Set-Cookie`, tên sang giá trị. Chỉ `LoginFlow.token_cookie` đọc.
    cookies: dict[str, str] = field(default_factory=dict)


def cookie_cua(jar: Iterable[Any]) -> dict[str, str]:
    """Tên sang giá trị của mọi cookie trong một hũ cookie của httpx, cái sau thắng khi trùng tên.

    Không dùng `httpx.Cookies.items()`: nó ném `CookieConflict` khi server đặt hai cookie cùng tên
    với hai `Path` khác nhau, và lỗi đó làm hỏng cả lượt đăng nhập. Lượt critic 02/12/2026 bắt được.
    """
    return {str(c.name): str(c.value) for c in jar if c.value is not None}


Sender = Callable[[str, str, dict[str, Any] | None, dict[str, str]], HttpReply]


@dataclass(frozen=True, slots=True)
class LoginFlow:
    method: str
    path: str
    body: dict[str, Any]
    token_path: tuple[str, ...]
    header: str
    # Kiểu nội dung của thân request đăng nhập. Mặc định JSON, vì ba app đầu đều nhận JSON.
    #
    # **Vì sao nó phải khai được, 18/10/2026.** `dvrestaurant` dùng FastAPI với
    # `OAuth2PasswordRequestForm`, nên `POST /token` của nó **chỉ** nhận
    # `application/x-www-form-urlencoded`, kiểm được trong `targets/dvrestaurant/openapi.json`. Gửi
    # JSON vào đó trả 422, và triệu chứng là `đăng nhập danh tính 'user1' thất bại, mục tiêu trả
    # 422`, một thông điệp chỉ về credential chứ về kiểu nội dung, tức nó đẩy người đọc đi sai chỗ.
    #
    # Khai ở đây chứ dò theo đặc tả: đặc tả có khai `content` của `requestBody`, nhưng đọc nó ra để
    # tự chọn là thêm một đường suy luận ngầm vào chỗ mà một cấu hình sai phải **nói ra**. Cùng lý
    # lẽ với `base_url` phải khai dù `servers` đã có.
    content_type: str = "application/json"
    # Tên cookie chứa token, khi app trả token qua `Set-Cookie` chứ không trong thân response.
    #
    # **Vì sao, 02/12/2026.** DVAPI (mục 425 `DECISIONS.md`) trả token đăng nhập qua
    # `Set-Cookie: auth=...`, thân response không có token, nhưng lại đòi token đó trong header
    # `Authorization: Bearer`. Gửi lại bằng cookie thì 401. Đo bằng phép thử hộp đen cùng ngày.
    # Không có trường này thì mọi danh tính đăng nhập hỏng và run chết trước lượt model đầu.
    #
    # Loại trừ với `token_path`: `identities_from_dict` từ chối cấu hình khai cả hai, vì khai cả hai
    # thì không ai biết token thật đến từ đâu.
    token_cookie: str | None = None

    def render_body(self, username: str, password: str) -> dict[str, Any]:
        rendered = _render(self.body, {"username": username, "password": password})
        return rendered if isinstance(rendered, dict) else {}

    def extract_token(
        self, payload: dict[str, Any], cookies: dict[str, str] | None = None
    ) -> str | None:
        if self.token_cookie is not None:
            gia_tri = (cookies or {}).get(self.token_cookie)
            return gia_tri or None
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
        # Danh tính agent tự dựng token, tên đầy đủ (có tiền tố) sang token. Tách khỏi `_tokens`
        # để `proxy_map` xếp danh tính đang quản lý **sau**, tức một khai báo không bao giờ che
        # được một danh tính thật kể cả nếu các cửa kiểm ở `khai_tu_ky` có lỗ.
        self._tu_ky: dict[str, str] = {}

    def names(self) -> list[str]:
        return sorted(self._config.credentials)

    def names_tu_ky(self) -> list[str]:
        """Tên đầy đủ của các danh tính tự ký đã khai, kèm tiền tố."""
        return sorted(self._tu_ky)

    def khai_tu_ky(self, ten: str, token: str, nguon_goc: str = "tu_ky") -> str:
        """Khai một token agent cầm được. Trả về tên danh tính đầy đủ, kèm tiền tố.

        `nguon_goc` là `"tu_ky"` khi agent **tự ký** token, hoặc `"muc_tieu_cap"` khi token do
        **mục tiêu cấp** cho một tài khoản agent tự đăng ký. Tiền tố của tên đi theo nó, `tu_ky:`
        so `dat:`, nên kho bằng chứng phân biệt được hai nguồn gốc.

        **Mặc định là `"tu_ky"`** để giữ nguyên nghĩa của mọi lời gọi viết trước 19/10/2026, lúc
        khe này chỉ có một nguồn gốc. Tool `khai_token_tu_ky` thì **đòi** tham số này tường minh,
        vì chỗ duy nhất biết nguồn gốc là agent.

        Năm cửa kiểm, và hai cửa cuối là phần an toàn của cả cơ chế:

        1. Tên theo khuôn hẹp, vì nó đi vào cột `identity` của kho bằng chứng
        2. Tên không trùng một danh tính đang quản lý, và chưa khai lần nào. **Không cho khai
           lại**: một tên mang hai token trong cùng một run làm mọi cặp đối chứng dùng tên đó mất
           nghĩa, mà kho bằng chứng chỉ ghi tên
        3. Token không rỗng và không chứa ký tự xuống dòng hay khoảng trắng đầu cuối, tức không
           tiêm được header
        4. **Token không phải token của một danh tính đang quản lý.** Đây là ca mà hàng rào cũ
           tồn tại để chặn, nguyên văn ở `proxy/policy.py`: nhặt token thật của người khác rồi gửi
           dưới một nhãn khác, cho ra một khác biệt thật với nguyên nhân giả
        5. **Header dựng ra không được trùng một khoá đã có trong `proxy_map`.** Cửa 4 kiểm giá
           trị token, cửa này kiểm chuỗi header sau khi render, nên nó phủ cả ca hai dạng token
           khác nhau render ra cùng một header
        """
        if nguon_goc not in NGUON_GOC:
            raise IdentityError(f"nguon_goc phải thuộc {sorted(NGUON_GOC)}, nhận {nguon_goc!r}")
        tien_to = NGUON_GOC[nguon_goc]
        ten = (ten or "").strip()
        if not _TEN_TU_KY_HOP_LE.match(ten):
            raise IdentityError(
                "tên danh tính tự ký phải là chữ thường, số, gạch ngang hoặc gạch dưới, "
                "bắt đầu bằng chữ hoặc số, dài tối đa 32 ký tự"
            )
        day_du = f"{tien_to}{ten}"
        if ten in self._config.credentials or ten == ANONYMOUS:
            raise IdentityError(
                f"{ten!r} là tên của một danh tính đang quản lý, chọn tên khác cho token tự ký"
            )
        if day_du in self._tu_ky:
            raise IdentityError(
                f"{day_du!r} đã khai trong run này. Một tên mang hai token làm mọi cặp đối "
                f"chứng dùng tên đó mất nghĩa, vì kho bằng chứng chỉ ghi tên"
            )
        if not token or token != token.strip() or any(c.isspace() for c in token):
            raise IdentityError("token tự ký không được rỗng hay chứa khoảng trắng")
        if token in set(self._tokens.values()):
            raise IdentityError(
                "token này là token của một danh tính đang quản lý. Gửi nó dưới một tên khác "
                "làm phép đối chứng đổi danh tính mất nghĩa, dùng as_identity của danh tính đó"
            )
        header = self._config.login.header.format(token=token)
        if header in self.proxy_map():
            raise IdentityError(
                "header dựng từ token này trùng một danh tính đang quản lý, xem lý do ở cửa trên"
            )
        self._tu_ky[day_du] = token
        self._publish()
        return day_du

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
        if name.startswith(tuple(NGUON_GOC.values())):
            tok = self._tu_ky.get(name)
            if tok is None:
                raise IdentityError(f"chưa khai danh tính tự ký {name!r}, gọi khai_tu_ky trước")
            return self._config.login.header.format(token=tok)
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
        # Tự ký trước, đang quản lý **sau**: dict giữ giá trị ghi sau, nên một khai báo không bao
        # giờ che được một danh tính thật, kể cả khi các cửa kiểm của `khai_tu_ky` có lỗ.
        ra = {header.format(token=tok): name for name, tok in self._tu_ky.items()}
        ra.update({header.format(token=tok): name for name, tok in self._tokens.items()})
        return ra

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
            {"Content-Type": flow.content_type},
        )
        if reply.status >= 400:
            raise IdentityError(
                f"đăng nhập danh tính {cred.name!r} thất bại, mục tiêu trả {reply.status}. "
                f"Kiểm lại credential trong cấu hình"
            )
        token = flow.extract_token(reply.json, reply.cookies)
        if not token:
            cho = (
                f"cookie {flow.token_cookie!r}. Kiểm lại `token_cookie`"
                if flow.token_cookie is not None
                else f"{'.'.join(flow.token_path)}. Kiểm lại `token_path`"
            )
            raise IdentityError(
                f"đăng nhập danh tính {cred.name!r} trả {reply.status} nhưng không tìm thấy "
                f"token ở {cho} trong cấu hình"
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

    if login.get("token_cookie") is not None and login.get("token_path") is not None:
        raise IdentityError(
            "mục `login` khai cả `token_cookie` lẫn `token_path`. Token chỉ đến từ một chỗ, "
            "bỏ một trong hai"
        )
    flow = LoginFlow(
        method=str(login.get("method", "POST")).upper(),
        path=str(login["path"]),
        body=dict(login.get("body") or {}),
        token_path=tuple(str(k) for k in login.get("token_path") or ["token"]),
        header=str(login.get("header", "Bearer {token}")),
        content_type=str(login.get("content_type", "application/json")),
        token_cookie=(
            str(login["token_cookie"]) if login.get("token_cookie") is not None else None
        ),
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
