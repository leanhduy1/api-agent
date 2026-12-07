"""Dựng và hạ mitmdump cho một run. Chỗ nối giữa harness và proxy.

Trước file này chỉ `scripts/check_proxy_e2e.sh` biết cách chạy mitmdump, và nó làm bằng tay
trong bash. Nghĩa là `python -m agent run` không có đường nào dùng được proxy, tức không ghi
được dòng nào vào kho bằng chứng, tức mục kiểm chứng 1 không thể qua. `runner.run()` đã có
chốt chặn từ chối chạy khi thiếu `proxy_url`, nhưng chốt đó chỉ nói thiếu, không dựng hộ.

Chia làm hai tầng có chủ ý, giống `proxy/policy.py` tách khỏi `proxy/addon.py`:

- phần thuần: dựng dòng lệnh, dựng biến môi trường, xét phạm vi, ghi bảng danh tính. Test
  bằng pytest trong vài mili giây, không cần mitmproxy
- phần chạy thật: `ProxyProcess`. Mỏng, chỉ `Popen` và chờ cổng mở

Phần chạy thật được kiểm ở `scripts/check_proxy_e2e.sh` chứ không ở `make check`, vì
`make check` phải dưới 60 giây.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

from proxy.policy import DEFAULT_PORTS, Target, normalize_target

# Cầu docker mặc định. Địa chỉ này là thứ container nhìn thấy host, nên cả proxy lẫn target
# chạy trên host đều phải nghe ở đây chứ không ở `127.0.0.1`.
DOCKER_BRIDGE = "docker0"

# Chờ cổng mở bao lâu trước khi bỏ cuộc. mitmdump lạnh mất khoảng một giây.
START_TIMEOUT = 20.0

# Số lần thử cổng khác khi cổng bị chiếm giữa lúc `free_port` nhả ra và mitmdump bind vào.
_SO_LAN_THU_CONG = 3


class _CongBiChiem(Exception):
    """Cổng đã bị tiến trình khác chiếm. Nội bộ, chỉ để `__enter__` biết là nên thử lại."""


class ScopeError(Exception):
    """Mục tiêu trong cấu hình nằm ngoài allowlist mà đặc tả khai."""


@dataclass(frozen=True, slots=True)
class ProxySettings:
    """Mọi thứ mitmdump cần biết cho một run."""

    listen_host: str
    listen_port: int
    evidence_db: Path
    servers: tuple[str, ...]
    identities_path: Path
    source_nonce: str
    # Rào chắn phá huỷ, `proxy/pha_huy.py`. Mặc định `chan`, tức an toàn khi ai đó dựng proxy mà
    # quên khai. Lab của nhóm khai `ghi_nhan` trong `configs/<app>.yaml`, mục 407 `DECISIONS.md`.
    pha_huy: str = "chan"
    mau_pha_huy: tuple[tuple[str, str, str], ...] = ()
    # Đường dẫn chặn với mọi method, khoá `duong_dan_cam` của `configs/<app>.yaml`, mục 425.
    duong_dan_cam: tuple[str, ...] = ()
    # Chuỗi cấm ở bậc tham khảo, khoá `tham_khao_cam` của `configs/<app>.yaml`, mục 426.
    tham_khao_cam: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Nổ ngay ở **phía harness** nếu allowlist rút từ `servers` rỗng. Dòng `W-39`.

        **Vì sao kiểm ở đây nữa, dù `EvidenceAddon.__init__` đã kiểm.** Một lượt review context
        sạch ngày 06/10/2026 chỉ ra: addon chạy **trong tiến trình mitmdump con**, nên
        `AllowlistRong` của nó đi vào log của proxy, còn phía cha chỉ thấy tiến trình con thoát
        khác 0 và nâng một `RuntimeError` nói "không tìm thấy mitmdump... Cài extra proxy chưa?".
        Tức dấu hiệu bề mặt **chỉ sai nguyên nhân**, trỏ vào một phụ thuộc thiếu.

        Kiểm hai chỗ chứ dời: addon vẫn phải tự kiểm, vì nó dựng được từ ngoài `ProxySettings`,
        ví dụ trong một phép kiểm. Hai chỗ cùng gọi **một** hàm nên luật không lệch được.
        """
        from proxy.policy import allowlist_from_servers, doi_allowlist_khong_rong

        doi_allowlist_khong_rong(allowlist_from_servers(list(self.servers)), self.servers)


def build_command(root: Path, settings: ProxySettings, mitmdump: str) -> list[str]:
    """Dòng lệnh chạy mitmdump với addon của mình.

    Nghe ở `listen_host` chứ không ở `0.0.0.0`. Đây là một mục trong "Ghi chú treo" của
    `PROGRESS.md`: nghe mọi giao diện thì traffic của tiến trình khác trên máy rơi vào cùng
    kho bằng chứng, và số request của run bị cộng thêm thứ không phải của nó. Mà số request
    là một chỉ số của mục 5.2.

    `block_global=false` là bắt buộc: mitmproxy mặc định chặn địa chỉ không phải loopback,
    còn target lab nằm ở địa chỉ cầu docker, nên không tắt thì nó bị chặn trước khi addon
    kịp xét và lý do chặn sẽ là của mitmproxy chứ không phải của mình.
    """
    return [
        mitmdump,
        "-q",
        "-s",
        str(root / "proxy" / "addon.py"),
        "--listen-host",
        settings.listen_host,
        "--listen-port",
        str(settings.listen_port),
        "--set",
        "block_global=false",
    ]


def build_env(
    root: Path, settings: ProxySettings, base: Mapping[str, str] | None = None
) -> dict[str, str]:
    """Biến môi trường cho tiến trình mitmdump.

    `mitmdump` không nhận tham số truyền vào script addon, nên đây là đường duy nhất cấu
    hình addon. Sáu biến `API_AGENT_*` là đúng sáu biến mà docstring của `proxy/addon.py`
    liệt kê.

    Thừa kế `base` thay vì dựng môi trường rỗng, vì mitmdump cần `PATH` và `HOME`. Môi
    trường rỗng làm nó chạy khác hẳn lúc gõ tay và lỗi trở nên khó đọc.

    `API_AGENT_SOURCE_NONCE` luôn được đặt, kể cả khi rỗng. Không đặt thì tiến trình con
    thừa kế nonce còn sót của một run trước, và request của run này bị ghi nhầm nguồn.
    """
    env = dict(base if base is not None else os.environ)
    cu = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{root}{os.pathsep}{cu}" if cu else str(root)
    env["API_AGENT_EVIDENCE_DB"] = str(settings.evidence_db)
    env["API_AGENT_SERVERS"] = ",".join(settings.servers)
    env["API_AGENT_IDENTITIES"] = str(settings.identities_path)
    env["API_AGENT_SOURCE_NONCE"] = settings.source_nonce
    env["API_AGENT_PHA_HUY"] = settings.pha_huy
    env["API_AGENT_PHA_HUY_MAU"] = json.dumps([list(m) for m in settings.mau_pha_huy])
    env["API_AGENT_DUONG_DAN_CAM"] = json.dumps(list(settings.duong_dan_cam))
    env["API_AGENT_THAM_KHAO_CAM"] = json.dumps(list(settings.tham_khao_cam))
    return env


def _target_of(url: str) -> Target | None:
    parts = urlsplit(url.strip())
    if not parts.scheme or not parts.hostname:
        return None
    port = parts.port or DEFAULT_PORTS.get(parts.scheme.lower())
    if port is None:
        return None
    return normalize_target(parts.hostname, port)


def check_base_url_in_scope(base_url: str, servers: Sequence[str]) -> None:
    """Từ chối chạy khi `base_url` của cấu hình nằm ngoài allowlist của đặc tả.

    Lý do tồn tại, xem mục `[VỠ]` ngày 29/09/2026 trong `DECISIONS.md`. `servers` của đặc tả
    VAmPI ghi `http://localhost:5000`, là cổng **bên trong** container, còn mục tiêu thật ở
    một host:port khác. Allowlist rút từ `servers` như `docs/PLAN.md` mô tả sẽ chặn sạch mọi
    request.

    Chỗ nguy hiểm không phải việc bị chặn, mà là **triệu chứng**: run vẫn chạy hết giờ, vẫn
    báo `done`, ra 0 finding. Nó trông giống một agent kém. Hàm này biến chuyện đó thành một
    lỗi ném ra trước khi tốn đồng nào.

    Hàm **không** tự nới allowlist. Nới hay không là quyết định của người học, và mục `[VỠ]`
    kia chưa có dòng `**Quyết định:**` nên plan hiện hành vẫn là allowlist rút từ `servers`.
    """
    muc_tieu = _target_of(base_url)
    if muc_tieu is None:
        raise ScopeError(f"base_url {base_url!r} không phân tích được thành host và cổng")

    cho_phep = {t for t in (_target_of(s) for s in servers) if t is not None}
    if muc_tieu in cho_phep:
        return

    danh_sach = ", ".join(f"{h}:{p}" for h, p in sorted(cho_phep)) or "không có host nào"
    raise ScopeError(
        f"mục tiêu {muc_tieu[0]}:{muc_tieu[1]} trong cấu hình nằm ngoài allowlist rút từ "
        f"`servers` của đặc tả, tức {danh_sach}. Chạy tiếp thì proxy chặn 100 phần trăm "
        f"request và run kết thúc với 0 finding mà không báo lỗi gì. "
        f"Xem mục [VỠ] ngày 29/09/2026 trong DECISIONS.md, mục đó chưa chốt"
    )


def write_identity_map(path: Path, mapping: Mapping[str, str]) -> None:
    """Ghi bảng tra `Authorization` sang tên danh tính cho addon đọc.

    Ghi nguyên tử. Addon đọc lại file này theo `mtime` mỗi khi token đổi, nên một lần đọc
    trúng lúc đang ghi dở sẽ nhận JSON hỏng, mất bảng danh tính, rồi chặn chính agent bằng
    403. Triệu chứng giống hệt một lỗi phân quyền của target, và đó là một trong bốn lỗi
    nghiêm trọng mà lượt review ngày 29/09/2026 tìm ra.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tam = path.with_name(f".{path.name}.tmp")
    tam.write_text(json.dumps(mapping, ensure_ascii=False), encoding="utf-8")
    os.replace(tam, path)


def host_address_for_sandbox(reader: Callable[[str], str | None] | None = None) -> str:
    """Địa chỉ mà container nhìn thấy host.

    Sandbox đi ra ngoài bằng biến `http_proxy`, và cả proxy lẫn target lab đều chạy trên
    host. `127.0.0.1` bên trong container là chính container, nên phải dùng địa chỉ cầu
    docker.
    """
    doc = reader if reader is not None else _read_interface_address
    dia_chi = doc(DOCKER_BRIDGE)
    if not dia_chi:
        raise RuntimeError(
            f"không đọc được địa chỉ của giao diện {DOCKER_BRIDGE}. Docker đã chạy chưa? "
            f"Kiểm bằng `ip -4 -o addr show {DOCKER_BRIDGE}`"
        )
    return dia_chi


def _read_interface_address(name: str) -> str | None:
    try:
        ra = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", name],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if ra.returncode != 0:
        return None
    for dong in ra.stdout.splitlines():
        phan = dong.split()
        if "inet" in phan:
            return phan[phan.index("inet") + 1].split("/")[0]
    return None


def wait_until_listening(
    host: str,
    port: int,
    timeout: float = START_TIMEOUT,
    still_alive: Callable[[], bool] | None = None,
) -> bool:
    """Chờ tới khi `host:port` nhận kết nối, và tiến trình của mình vẫn còn sống.

    `still_alive` là chốt quan trọng chứ không phải tiện nghi. `free_port` có một cửa sổ
    đua: nó bind thử rồi đóng, rồi mitmdump mới bind lại. Tiến trình khác chiếm cổng trong
    khoảng đó thì mitmdump chết vì EADDRINUSE, nhưng `create_connection` vẫn nối được **tới
    tiến trình kia**, và harness tưởng proxy của mình đã lên. Run sau đó gửi toàn bộ traffic
    vào một proxy lạ, kho bằng chứng không có dòng nào, và run kết thúc `done` với 0 finding.

    Nó cũng làm trường hợp mitmdump chết ngay, ví dụ thiếu extra proxy hay addon lỗi import,
    báo ra trong một nhịp thay vì chờ hết 20 giây.

    **Vì sao không dò bằng một request thật như Strix.**
    `vendor/strix/strix/runtime/caido_bootstrap.py:30-43` chờ Caido sẵn sàng bằng cách gửi
    một request thật, và nói rõ vòng lặp đó kiêm luôn phép dò nên không cần healthcheck TCP
    riêng. Cách đó **không chuyển sang được**: phép dò của Strix gọi API riêng của Caido,
    còn proxy ở đây **chính là** bộ ghi bằng chứng. Đã thử và đo được hậu quả: request dò
    thành dòng số 1 của `evidence.sqlite`, đẩy lệch mọi `request_id` và làm `make check-run`
    đỏ. Một phép dò làm bẩn artifact quan trọng nhất của đồ án thì tệ hơn thứ nó chữa.

    Cửa sổ đua của `free_port` được đóng ở `ProxyProcess.__enter__` bằng cách **thử lại với
    cổng khác**, không bằng cách dò kỹ hơn.
    """
    han = time.monotonic() + timeout
    while time.monotonic() < han:
        if still_alive is not None and not still_alive():
            return False
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.2)
    return False


class ProxyProcess:
    """mitmdump chạy suốt một run, dựng lúc vào và hạ lúc ra.

    Dùng làm context manager. Ra khỏi khối thì tiến trình bị hạ kể cả khi thân khối ném, vì
    một mitmdump sống sót sẽ giữ cổng và làm run sau hỏng vì một lý do trông không liên quan.
    """

    def __init__(
        self,
        root: Path,
        settings: ProxySettings,
        mitmdump: str | None = None,
        log_path: Path | None = None,
    ) -> None:
        self._root = root
        self._settings = settings
        # Cùng venv với tiến trình này. Lấy từ PATH thì dễ vớ phải một mitmdump khác bản,
        # và addon sẽ nạp bằng một Python không có thư viện của dự án.
        self._mitmdump = mitmdump or str(Path(sys.executable).parent / "mitmdump")
        self._log_path = log_path
        self._proc: subprocess.Popen[bytes] | None = None

    @property
    def url(self) -> str:
        return f"http://{self._settings.listen_host}:{self._settings.listen_port}"

    def __enter__(self) -> ProxyProcess:
        # Bảng danh tính phải có trước khi mitmdump khởi động. Thiếu file thì addon coi như
        # không quản lý danh tính nào, và **chặn** mọi request mang `Authorization`, tức
        # chặn chính agent ngay từ request đầu.
        if not self._settings.identities_path.exists():
            write_identity_map(self._settings.identities_path, {})

        # Thử lại với cổng khác nếu mitmdump chết trong lúc khởi động. Đây là chỗ đóng cửa
        # sổ đua của `free_port`: nó bind thử rồi đóng, rồi mitmdump mới bind lại, nên một
        # tiến trình khác có thể chen vào giữa và mitmdump chết vì EADDRINUSE.
        #
        # Đóng bằng cách thử lại chứ không bằng cách dò kỹ hơn, xem `wait_until_listening`.
        loi_cuoi: RuntimeError | None = None
        for _ in range(_SO_LAN_THU_CONG):
            try:
                return self._thu_mot_lan()
            except _CongBiChiem as exc:
                loi_cuoi = RuntimeError(str(exc))
                self.close()
                self._settings = replace(
                    self._settings, listen_port=free_port(self._settings.listen_host)
                )
        raise loi_cuoi or RuntimeError("không dựng được mitmdump")

    def _thu_mot_lan(self) -> ProxyProcess:
        lenh = build_command(self._root, self._settings, self._mitmdump)
        # Mở tường minh và đóng trong `finally`. Bản trước dựa vào refcount của CPython đóng
        # hộ, mà tiến trình con đã dup fd nên thực tế không rò. Nhưng tính đúng đắn không
        # nên dựa vào chi tiết cài đặt của một bản Python.
        with contextlib.ExitStack() as stack:
            log: Any = subprocess.DEVNULL
            if self._log_path is not None:
                log = stack.enter_context(self._log_path.open("wb"))
            try:
                # `Popen` dup fd của `log`, nên đóng nó khi ra khỏi `with` là an toàn.
                self._proc = subprocess.Popen(
                    lenh,
                    env=build_env(self._root, self._settings),
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            except FileNotFoundError as exc:
                raise RuntimeError(
                    f"không tìm thấy mitmdump ở {self._mitmdump!r}. "
                    f"Cài extra proxy chưa? `uv pip install -e '.[proxy]'`"
                ) from exc

        proc = self._proc
        if not wait_until_listening(
            self._settings.listen_host,
            self._settings.listen_port,
            still_alive=lambda: proc.poll() is None,
        ):
            ma = proc.poll()
            nhat_ky = f", xem {self._log_path}" if self._log_path else ""
            if ma is not None and self._cong_bi_chiem():
                # Chết ngay và nhật ký nói cổng bận: thử lại với cổng khác.
                raise _CongBiChiem(f"cổng {self._settings.listen_port} đã bị chiếm")
            self.close()
            ly_do = (
                f"mitmdump thoát với mã {ma}"
                if ma is not None
                else f"mitmdump không nghe ở {self.url} sau {START_TIMEOUT} giây"
            )
            raise RuntimeError(
                f"{ly_do}{nhat_ky}. Cài extra proxy chưa? `uv pip install -e '.[proxy]'`"
            )
        return self

    def _cong_bi_chiem(self) -> bool:
        if self._log_path is None or not self._log_path.exists():
            return False
        noi_dung = self._log_path.read_text(encoding="utf-8", errors="replace").lower()
        return "address already in use" in noi_dung or "eaddrinuse" in noi_dung

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None or proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def free_port(host: str) -> int:
    """Một cổng đang rảnh trên `host`.

    Mỗi run lấy cổng riêng thay vì dùng chung một số cố định. Hai run chạy song song, chuyện
    mà làn C sẽ làm từ tuần 5, mà đụng cùng một cổng thì run thứ hai gửi hết traffic vào
    proxy của run thứ nhất, và hai kho bằng chứng lẫn vào nhau.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])
