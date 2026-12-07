"""Dựng và hạ container sandbox, và chạy lệnh shell của agent **bên trong** nó.

Đây là bước hai của mục `[ĐỀ XUẤT]` ngày 29/09/2026 "Shell của agent chạy ở đâu". Bước một đặt tám
biến proxy cho tiến trình agent và đã làm. Bước hai là cách ly thật, và nó là phần còn thiếu của
chặng 1 theo `PROGRESS.md`.

**Vấn đề đang chữa:** `Bash` của SDK là tool built-in của Claude Code, nó chạy trong môi trường của
tiến trình gọi SDK, tức **trên máy người học**. `docs/PLAN.md` chặng 1 thì mô tả một sandbox
`python:3.12-slim` cộng curl, jq, `NET_ADMIN`. Hai câu đó ghép lại ngầm giả định `Bash` chạy trong
sandbox, và nó không.

**Đã tra Strix trước khi viết, và lần này chép hình dạng chứ không chép code.**
`vendor/strix/strix/runtime/backends.py:18-48` chạy agent trong container Docker, cấp NET_ADMIN cộng
NET_RAW cùng `host.docker.internal` host-gateway, và shell của agent đi qua `session.exec()`. Đúng
hình dạng cần ở đây, nên hai thứ lấy về:

1. **Shell là một lệnh `exec` vào container**, không phải một shell của host. Đó là lựa chọn 2 của
   mục `[ĐỀ XUẤT]` kia, và Strix là bằng chứng nó chạy được thật
2. **`host.docker.internal` trỏ về host bằng `--add-host`**, vì cả ba lab đều nghe trên
   `127.0.0.1` của host và `127.0.0.1` trong container là chính container

Hai chỗ **không** chép, và cả hai đã ghi vào `docs/DIVERGENCE.md`:

- **Không cấp NET_ADMIN và NET_RAW.** Strix cần chúng cho nmap và gói thô. Ở đây proxy **là** kho
  bằng chứng, nên một đường ra ngoài không qua proxy là một finding không có `evidence_id`, và
  NET_RAW đúng là đường đó
- **Không dùng SDK thay vì `docker` trực tiếp.** Strix đi qua `agents.sandbox`, một lớp bọc thêm một
  phụ thuộc. Ở đây một lệnh `docker run` là đủ và đọc được bằng mắt

**Còn một hướng nữa đã xét và bỏ, không cần tốn run thật để biết.** Bản ghi ngày 29/09/2026 định thử
`ClaudeAgentOptions.sandbox` của SDK trước. Đọc SDK 0.2.161 ngày 30/09/2026 thì docstring của
`SandboxSettings` nói nguyên văn "This controls how Claude Code sandboxes bash commands for
filesystem
and network isolation", tức một sandbox **ở mức hệ điều hành trên host**, không phải một container.
Nó cho hai thứ thật là `allowUnsandboxedCommands=False` và `network.allowedDomains`, nhưng nó
**không** dựng được kiến trúc mà chương 3 sẽ mô tả, và `network.allowLocalBinding` thì tài liệu ghi
rõ là **macOS only** trong khi cả ba lab nghe trên localhost của một máy Linux. Nên nó là công cụ
cho
chặng 3, không phải cho chỗ này. Xem mục `[ĐỀ XUẤT]` ngày 30/09/2026 trong `DECISIONS.md`.
"""

from __future__ import annotations

import logging
import subprocess
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from types import TracebackType

from tools.noi_dung_ngoai import boc_ket_qua

# Ảnh dựng bằng `make sandbox`. Tên trùng với thứ `scripts/check_proxy_e2e.sh` đã dùng, nên hai
# đường không dựng hai ảnh khác nhau.
DEFAULT_IMAGE = "api-agent-sandbox:dev"

# Trần kết quả một lệnh trả cho model. Cùng lý do với `MAX_RESULT` của `agent/tools.py`: một
# `cat` vào file lớn đủ để phá context trong một lời gọi.
MAX_OUTPUT = 6_000

# Trần thời gian một lệnh, áp **bên trong** container bằng `timeout` của coreutils. Agent gõ được
# `sleep 3600` hoặc một vòng lặp, và một run treo là một run mất hạn mức mà không ra số nào.
#
# **60 lên 300 ngày 18/10/2026, cùng lô đổi ảnh sang Kali.** Trần 60 giây vừa với `curl` và một
# đoạn Python, nhưng không vừa với công cụ quét: đo được một lượt `sqlmap --level=1` trên một tham
# số bắn khoảng 90 request, và `nuclei -im openapi` trên một đặc tả hai mươi operation thì lâu hơn
# thế. Để 60 là cài công cụ vào rồi chặn không cho dùng, tức đúng hình dạng "harness chặn" mà lô
# này tồn tại để gỡ.
#
# **Cái mất, nói rõ:** một lệnh treo giờ đốt 5 phút thay vì 1 phút, và trần này là thứ duy nhất
# chặn `sleep 3600`. Bù lại bằng hai chỗ khác: mô tả tool nói thẳng con số và dặn đặt `-rate`,
# `-t`, `--threads`, `-timeout` cho vừa, còn ngân sách request thì vẫn đếm mọi request kể cả của
# công cụ quét nên một lệnh dài không mua thêm được ngân sách nào.
EXEC_TIMEOUT = 300.0

# Client chờ lâu hơn trần bên trong bấy nhiêu giây. Bằng nhau cũng không đủ: `docker exec` mất một
# ít thời gian khởi động, nên client sẽ hết giờ trong khi `timeout` bên trong chưa tới hạn, và mã
# trả về lại là 124 của client chứ không của container. Chênh lệch này để container **luôn** là bên
# hạ trước.
THEM_GIO_CHO_CLIENT = 10.0

# Thời gian chờ giữa SIGTERM và SIGKILL của `timeout -k`. Cho lệnh một nhịp để đóng file và ghi nốt
# output, vì output là thứ đi vào context của model.
GIAY_CHO_TRUOC_KILL = 3

START_TIMEOUT = 30.0

# Trần tài nguyên của container. Thêm 05/10/2026.
#
# **Vì sao, và nguồn.** `lessons/strix-02.html` mục "Mười bốn biến môi trường không có cờ" liệt
# `STRIX_SANDBOX_MEM_LIMIT`, `STRIX_SANDBOX_CPUS`, `STRIX_SANDBOX_PIDS_LIMIT`, và mặc định của
# cả ba là **không đặt**. Grep ở đây ra cùng kết quả: `grep -c "memory\|cpus\|pids"
# sandbox/supervisor.py` ra **0** trước hôm nay. Nên ta đang chia đúng chỗ hở đó.
#
# Ba lý do nó đáng siết, và lý do thứ ba mới là lý do chính:
#
# 1. `--tmpfs /work:rw,size=64m` đã bao đĩa, nhưng **bộ nhớ và số tiến trình thì không**
# 2. `build_exec_command` đã ghi rõ một chỗ chưa đóng: "một lệnh nền kiểu
#    `while true; do curl ...; done &` thì `sh` thoát ngay và `timeout` không có gì để hạ".
#    Không có `--pids-limit` thì chuỗi đó là một fork bomb, và pid của container dùng chung
#    kernel với máy chủ
# 3. **Nó là chuyện của phép đo, không chỉ của an toàn.** Một run chết vì máy chủ hết bộ nhớ
#    trông y hệt một bug của backend, và `PROGRESS.md` đã có tiền lệ mất hai lần chạy vì một
#    triệu chứng gây hiểu nhầm. Trần làm cho lỗi đó **nổ trong container** chứ ngoài nó
#
# Con số: 2 GiB và 2 CPU đủ rộng cho `curl`, `jq`, `python3`, tức mọi công cụ trong ảnh. 256
# tiến trình thì cao hơn hẳn nhu cầu thật của một lệnh shell và vẫn chặn được fork bomb.
GIOI_HAN_BO_NHO = "2g"
GIOI_HAN_CPU = "2"
GIOI_HAN_PID = "256"

Runner = Callable[..., tuple[int, str, str]]

log = logging.getLogger(__name__)

# Số lần thử xoá mạng. `docker rm -f` trả về **trước** khi endpoint của container được giải phóng
# hẳn, nên lần `network rm` đầu có thể gặp "network has active endpoints". Một lượt review ngày
# 30/09/2026 chỉ ra chỗ này im lặng, và một mạng bị bỏ lại ăn một dải /16 của pool Docker.
SO_LAN_XOA_MANG = 3


class SandboxError(RuntimeError):
    """Sandbox không dựng được, hoặc lệnh không chạy được. Hỏng sớm còn hơn chạy trên host."""


@dataclass(frozen=True, slots=True)
class SandboxSettings:
    """Mọi thứ quyết định container này là gì. Không đọc biến môi trường ở đây, nhận từ ngoài."""

    host_address: str
    image: str = DEFAULT_IMAGE
    name: str = field(default_factory=lambda: f"api-agent-sandbox-{uuid.uuid4().hex[:8]}")
    proxy_url: str | None = None
    workdir: str = "/work"
    # Mạng docker `--internal` mà container gắn vào, hoặc `None` để dùng mạng mặc định. Có nó thì
    # `host_address` phải là **gateway của mạng đó**, không phải địa chỉ `docker0`. Xem
    # `SandboxNetwork` và mục 31 `docs/DIVERGENCE.md`.
    network: str | None = None


def build_run_command(settings: SandboxSettings) -> list[str]:
    """Câu lệnh dựng container. Tách ra khỏi việc chạy nó để phép kiểm đọc được từng cờ.

    Bốn nhóm cờ, và mỗi nhóm có một lý do đo được hoặc một lý do về phép đo:

    1. `-d --rm --name` để hạ đúng container của run này kể cả khi hai run chạy song song
    2. `--add-host host.docker.internal:<địa chỉ cầu>` để container gọi được lab trên host.
    **Không**
       `--network host`, vì lúc đó `127.0.0.1` trong container là host và cách ly chỉ còn là cách ly
       file, tức xoá sạch lý do tồn tại của container
    3. `--read-only` cộng `--tmpfs /work` để container không giữ trạng thái giữa các lệnh ngoài một
       thư mục làm việc. **Không `-v` nào**, và đây là thứ container mua được mà `cwd` ngoài repo
       không mua được: cây file chứa `targets/<app>/ground_truth.json` **không tồn tại** trong
       container, nên không có đường dẫn tuyệt đối nào tới đáp án
    4. Ba trần tài nguyên, `--memory`, `--cpus`, `--pids-limit`. Xem `GIOI_HAN_BO_NHO`
    5. Sáu biến proxy cộng hai biến `NO_PROXY` rỗng, cùng danh sách với `proxy/supervisor.build_env`
       và cùng lý do: công cụ khác nhau đọc biến khác nhau, thiếu một biến là thiếu một đường vòng
    """
    # `host` và `none` đều phá container theo hai chiều ngược nhau, nên từ chối thẳng ở đây thay vì
    # kiểm câu lệnh bằng một phép kiểm: một danh sách chuỗi cấm là thứ luôn thiếu một dạng viết, và
    # `--net=host` đã lách được bản đầu của phép kiểm đó. Với `host` thì `127.0.0.1` trong container
    # **là** host nên cách ly chỉ còn là cách ly file. Với `none` thì container không tới được cả
    # proxy, tức shell im lặng không làm gì được và triệu chứng là một run 0 request từ shell.
    if settings.network in ("host", "none"):
        raise SandboxError(
            f"network {settings.network!r} phá lý do tồn tại của container. `host` cho container "
            f"thấy mọi dịch vụ của máy chủ, `none` cắt luôn đường tới proxy. Dùng một mạng "
            f"`--internal` riêng, xem `SandboxNetwork`"
        )
    lenh = [
        "docker",
        "run",
        "--rm",
        "-d",
        "--name",
        settings.name,
    ]
    if settings.network:
        lenh += ["--network", settings.network]
    lenh += [
        "--add-host",
        f"host.docker.internal:{settings.host_address}",
        # Bỏ **hết** capability. Vắng `--cap-add` không có nghĩa vắng NET_RAW: nó nằm trong bộ
        # mặc định của Docker, đo được `CapEff: 00000000a80425fb` và `socket(AF_INET, SOCK_RAW)`
        # tạo được. Với NET_RAW thì agent dựng được gói thô không qua proxy, tức một request không
        # có `evidence_id`. Đo với `--cap-drop=ALL`: `CapEff: 0` và socket RAW ra
        # `PermissionError`, còn `curl` vẫn 200 nên không mất gì. Một lượt review ngày 30/09/2026
        # bắt được chỗ này, và bản trước của `docs/DIVERGENCE.md` mục 30 tuyên bố ngược.
        "--cap-drop",
        "ALL",
        # Trần tài nguyên. Xem `GIOI_HAN_BO_NHO`.
        "--memory",
        GIOI_HAN_BO_NHO,
        "--cpus",
        GIOI_HAN_CPU,
        "--pids-limit",
        GIOI_HAN_PID,
        "--read-only",
        "--tmpfs",
        f"{settings.workdir}:rw,size=64m",
        "-w",
        settings.workdir,
    ]
    if settings.proxy_url:
        for ten in (
            "http_proxy",
            "HTTP_PROXY",
            "https_proxy",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "all_proxy",
        ):
            lenh += ["-e", f"{ten}={settings.proxy_url}"]
        for ten in ("NO_PROXY", "no_proxy"):
            lenh += ["-e", f"{ten}="]
    lenh.append(settings.image)
    return lenh


def anh_id(image: str = DEFAULT_IMAGE, runner: Runner | None = None) -> str | None:
    """Id của ảnh Docker đang mang tag `image`, hoặc `None` khi không đọc được.

    **Vì sao cần, 19/10/2026.** `run.json` trước hôm nay **không ghi** ảnh sandbox: không tag, không
    digest. Nên câu *"run này chạy ảnh nào"* phải chứng minh bằng một chuỗi năm bước đối chiếu mốc
    thời gian, xem mục `[VỠ]` ngày 19/10/2026 trong `DECISIONS.md`. Chuỗi đó dùng được một lần cho
    ba run đã biết, và không dùng được cho một ma trận nơi không ai ngồi tra từng mốc.

    Dùng `.Id` chứ `.RepoDigests`: ảnh này dựng tại máy nên nó **không có** repo digest, và
    `{{index .RepoDigests 0}}` ném trên một ảnh như vậy. `.Id` là băm nội dung của ảnh đã dựng, tức
    đúng thứ cần.

    Trả `None` chứ ném: đây là một trường ghi chép, và một run **không** được chết vì không đọc được
    nó. Cùng lý lẽ với `_van_tay_dap_an` của `eval/ma_tran.py`.
    """
    chay = runner or _chay
    try:
        ma, out, _ = chay(["docker", "image", "inspect", image, "--format", "{{.Id}}"], 15.0)
    except Exception:
        return None
    s = out.strip()
    return s if ma == 0 and s else None


# Dải mà mạng sandbox lấy /24 từ đó, mục 427 `DECISIONS.md`, đo 03/12/2026.
#
# Docker tự cấp dải theo bể mặc định: 172.17 tới 172.31 mỗi mạng một /16, hết thì sang
# 192.168.0.0/16 chia /20. Máy này có 15 mạng của các việc khác chiếm đủ 172.17 tới 172.31, và từ
# khi `dvapi_default` lấy 172.31 lúc 20 giờ 52 ngày 02/12/2026, mạng sandbox mới rơi vào
# 192.168.0.0/20. `ufw` của máy (mục `[VỠ]` 01/11/2026) chỉ mở TCP vào host cho dải 172, nên
# container không với tới proxy trên gateway: `make check-sandbox` đỏ 5 phép, curl qua proxy
# `rc=28`. Đo cùng giờ: listener trên gateway của một mạng `--internal` dải 192.168.16.0/20 và dải
# 10.213.7.0/24 đều timeout, dải 172.16.211.0/24 ra **200**. Và 172.16.0.0/16 là dải mà bể mặc
# định của Docker không bao giờ cấp, nên nó luôn trống.
DAI_MANG_SANDBOX = "172.16.0.0/16"


def chon_dai_trong(da_dung: Sequence[str], dai: str = DAI_MANG_SANDBOX) -> str | None:
    """Dải /24 đầu tiên trong `dai` không chồng lên dải nào trong `da_dung`, `None` nếu hết."""
    import ipaddress

    dung = []
    for x in da_dung:
        try:
            dung.append(ipaddress.ip_network(x.strip(), strict=False))
        except ValueError:
            continue
    for con in ipaddress.ip_network(dai).subnets(new_prefix=24):
        if con.network_address.packed[-2] == 0:
            continue
        if not any(con.overlaps(d) for d in dung):
            return str(con)
    return None


def build_network_create_command(name: str, subnet: str | None = None) -> list[str]:
    """Câu lệnh dựng mạng riêng cho một run.

    `--internal` là cả lý do tồn tại của hàm này. Đo ngày 30/09/2026 trên một container gắn vào
    mạng như vậy: bảng route chỉ còn dải của chính mạng đó, không có default route, nên
    `curl --noproxy '*' http://example.com/` ra `rc=6` tức không phân giải được tên. Đường duy nhất
    ra khỏi container là proxy nghe trên gateway của mạng, và `--noproxy` không mở được đường nào.

    Trước đó chokepoint dựa vào sáu biến proxy, và một lượt đo cùng ngày chứng minh chúng chưa đủ:
    `--noproxy '*'` ra internet được và **không** vào kho bằng chứng. Biến môi trường là lời khuyên,
    mạng là hàng rào.

    `subnet` khai dải tường minh, xem `DAI_MANG_SANDBOX`. `None` thì để Docker tự cấp như trước.
    """
    lenh = ["docker", "network", "create", "--internal"]
    if subnet:
        lenh += ["--subnet", subnet]
    return [*lenh, name]


class SandboxNetwork:
    """Mạng docker riêng cho một run, và địa chỉ gateway của nó.

    Dùng như context manager vì một mạng docker bị bỏ lại thì lần sau `docker network create` trùng
    tên sẽ hỏng, và `docker network prune` là việc người phải nhớ. Cùng lý lẽ với `SandboxHandle`.

    Gateway đọc bằng `docker network inspect` chứ không đoán theo dải địa chỉ, vì Docker tự chọn dải
    còn rảnh và nó khác nhau giữa các máy.
    """

    def __init__(self, name: str | None = None, runner: Runner | None = None) -> None:
        self.name = name or f"api-agent-sandbox-net-{uuid.uuid4().hex[:8]}"
        self._chay: Runner = runner if runner is not None else _chay
        self._gateway: str | None = None
        self._da_tao = False

    @property
    def gateway(self) -> str:
        if self._gateway is None:
            raise SandboxError("mạng chưa dựng. Dùng nó trong khối `with`")
        return self._gateway

    def _dai_da_dung(self) -> list[str]:
        """Mọi dải của mọi mạng docker đang có. Đọc hỏng thì rỗng, và lúc đó `__enter__` vẫn thử."""
        ma, out, _ = self._chay(["docker", "network", "ls", "-q"], timeout=START_TIMEOUT)
        ids = out.split() if ma == 0 else []
        if not ids:
            return []
        ma, out, _ = self._chay(
            [
                "docker",
                "network",
                "inspect",
                *ids,
                "--format",
                "{{range .IPAM.Config}}{{.Subnet}} {{end}}",
            ],
            timeout=START_TIMEOUT,
        )
        return out.split() if ma == 0 else []

    def __enter__(self) -> SandboxNetwork:
        # Thử tối đa ba dải: hai run dựng mạng cùng lúc có thể chọn trùng một dải trống.
        ma, out, err = 1, "", ""
        da_dung = self._dai_da_dung()
        for _ in range(3):
            dai = chon_dai_trong(da_dung)
            ma, out, err = self._chay(
                build_network_create_command(self.name, dai), timeout=START_TIMEOUT
            )
            if ma == 0 or dai is None:
                break
            da_dung.append(dai)
        if ma != 0:
            # Đường lùi: để Docker tự cấp, đúng hành vi trước 03/12/2026.
            ma, out, err = self._chay(
                build_network_create_command(self.name), timeout=START_TIMEOUT
            )
        if ma != 0:
            raise SandboxError(f"không dựng được mạng {self.name!r}: {(err or out).strip()[:300]}")
        self._da_tao = True
        ma, out, err = self._chay(
            [
                "docker",
                "network",
                "inspect",
                self.name,
                "--format",
                "{{(index .IPAM.Config 0).Gateway}}",
            ],
            timeout=START_TIMEOUT,
        )
        gw = out.strip()
        if ma != 0 or not gw:
            self.close()
            raise SandboxError(
                f"không đọc được gateway của mạng {self.name!r}: {(err or out).strip()[:300]}"
            )
        self._gateway = gw
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if not self._da_tao:
            return
        self._da_tao = False
        # Mạng chỉ xoá được sau khi container rời khỏi nó. `SandboxHandle` đóng trước vì
        # `ExitStack` đóng theo thứ tự ngược, và mạng vào stack **trước** container.
        #
        # Thử nhiều lần và **đọc mã trả về**. `docker rm -f` trả về trước khi endpoint được giải
        # phóng hẳn, nên lần đầu có thể gặp "network has active endpoints". Bản đầu gọi một lần và
        # bỏ mã trả về, nên một mạng bị bỏ lại là chuyện không ai thấy cho tới lúc pool địa chỉ cạn,
        # và lúc đó triệu chứng là run mất cách ly mạng **im lặng**, không phải một lỗi.
        for lan in range(SO_LAN_XOA_MANG):
            ma, out, err = self._chay(["docker", "network", "rm", self.name], timeout=START_TIMEOUT)
            if ma == 0:
                return
            if lan + 1 < SO_LAN_XOA_MANG:
                time.sleep(0.5)
        log.warning(
            "không xoá được mạng %s sau %d lần: %s. Dọn tay bằng `docker network rm %s`, và kiểm "
            "`docker network ls` xem còn mạng `api-agent-sandbox-net-*` nào bị bỏ lại",
            self.name,
            SO_LAN_XOA_MANG,
            (err or out).strip()[:200],
            self.name,
        )


def build_exec_command(name: str, command: str, timeout: float = EXEC_TIMEOUT) -> list[str]:
    """Câu lệnh chạy một lệnh shell của model bên trong container.

    Lệnh của model là **một chuỗi**, nên nó phải đi vào `sh -c` ở bên trong. Ghép nó vào một lệnh
    của host là mở đúng đường mà cả module này tồn tại để đóng.

    Không `-t`: tty làm output lẫn ký tự điều khiển, và output này đi thẳng vào context.

    **Trần thời gian áp bằng `timeout` bên trong container, không bằng `subprocess.run(timeout=)`.**
    Một lượt review context sạch ngày 30/09/2026 đo ra rằng timeout phía client chỉ giết **client**
    `docker exec`: hạ client sau 3 giây thì 2 giây sau một vòng lặp trong container vẫn ghi thêm 17
    dòng và tiến trình vẫn sống. Mà mô tả tool lúc đó nói với model "mã 124 nghĩa là lệnh vượt thời
    gian cho phép rồi **bị hạ**", tức nó nói dối. `/usr/bin/timeout` có sẵn trong ảnh, đo được
    `timeout 1 sleep 5` trả đúng 124.

    **Một chỗ nó vẫn không đóng, nói rõ ra:** `timeout` gửi tín hiệu cho tiến trình con của nó, nên
    một lệnh nền kiểu `while true; do curl ...; done &` thì `sh` thoát ngay và `timeout` không có gì
    để hạ. Chỗ đó chưa đóng, và dấu hiệu sai của nó ghi ở mục 31 `docs/DIVERGENCE.md`: số request
    trong `evidence.sqlite` với `source=shell` nhiều hơn số lần agent gọi tool `shell` nhân trần hợp
    lý. Cách đóng là mỗi lệnh một container dùng một lần, và nó đổi ngữ nghĩa vì `/work` không còn
    giữ trạng thái giữa các lệnh.
    """
    if not command.strip():
        raise SandboxError("lệnh rỗng, không có gì để chạy")
    trong = f"timeout -k {GIAY_CHO_TRUOC_KILL} {int(timeout)} {command}"
    return ["docker", "exec", name, "sh", "-c", trong]


def _chay(lenh: list[str], timeout: float) -> tuple[int, str, str]:
    try:
        ra = subprocess.run(lenh, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return 124, "", f"lệnh vượt {timeout:g} giây và đã bị hạ"
    except OSError as exc:
        raise SandboxError(
            f"không chạy được `docker`: {exc}. Docker đã cài và đang chạy chưa?"
        ) from exc
    return ra.returncode, ra.stdout, ra.stderr


class SandboxHandle:
    """Container đang chạy, cộng một cách gửi lệnh vào nó.

    Dùng như context manager để container luôn được hạ, kể cả khi backend ném. Cùng khuôn với
    `proxy/supervisor.ProxyProcess`, và cùng lý do: một container `sleep infinity` bị bỏ lại là một
    chỗ rò tài nguyên mà không ai thấy cho tới lúc ổ đĩa chật.
    """

    def __init__(self, settings: SandboxSettings, runner: Runner | None = None) -> None:
        self.settings = settings
        self._chay: Runner = runner if runner is not None else _chay
        self._dang_chay = False

    @property
    def name(self) -> str:
        return self.settings.name

    def __enter__(self) -> SandboxHandle:
        ma, out, err = self._chay(build_run_command(self.settings), timeout=START_TIMEOUT)
        if ma != 0:
            # Dọn trước khi ném. `docker run -d` thất bại **phía client**, ví dụ timeout, vẫn có thể
            # để lại container: daemon đã nhận lệnh và tạo nó. Container chạy `sleep infinity` nên
            # `--rm` không bao giờ kích hoạt, tức nó rò vĩnh viễn. Đo ngày 30/09/2026:
            # `timeout=0.15` cho `TimeoutExpired` mà 2,5 giây sau `docker ps -a` vẫn thấy container.
            #
            # Hậu quả dây, và nó nặng hơn chuyện rò một container: mạng `--internal` của cùng run
            # không xoá được vì còn endpoint, nên mỗi lần rò ăn một dải /16 của pool Docker.
            #
            # `rm -f` trên một tên không tồn tại chỉ trả mã khác 0, vô hại. Bọc lỗi lại vì lỗi gốc
            # là "không dựng được" và nó phải tới tay người chạy, không bị lỗi của bước dọn đè lên.
            try:
                self._chay(["docker", "rm", "-f", self.settings.name], timeout=START_TIMEOUT)
            except Exception as loi_don:
                log.warning("không dọn được container %s: %s", self.settings.name, loi_don)
            raise SandboxError(
                f"không dựng được sandbox từ ảnh {self.settings.image!r}: "
                f"{(err or out).strip()[:400]}. Ảnh chưa có thì chạy `make sandbox`"
            )
        self._dang_chay = True
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if not self._dang_chay:
            return
        self._dang_chay = False
        # `docker rm -f` chứ không `stop`: container chỉ chạy `sleep infinity` nên không có gì để
        # dọn, và `stop` chờ 10 giây mặc định cho mỗi run.
        self._chay(["docker", "rm", "-f", self.settings.name], timeout=START_TIMEOUT)

    def exec(self, command: str, timeout: float = EXEC_TIMEOUT) -> str:
        """Chạy một lệnh, trả về chuỗi cho model đọc.

        Kết quả **luôn** mang mã thoát. Thiếu nó thì một stdout rỗng đọc thành "chạy xong, không có
        gì" trong khi nó có thể là "lệnh không tồn tại", và đó đúng là loại lỗi mà khối prompt
        `response_misreading.md` tồn tại để chặn.
        """
        if not self._dang_chay:
            raise SandboxError("sandbox chưa dựng. Dùng nó trong khối `with`")
        ma, out, err = self._chay(
            build_exec_command(self.settings.name, command, timeout),
            # Client chờ lâu hơn, để container luôn là bên hạ trước. Xem `THEM_GIO_CHO_CLIENT`.
            timeout=timeout + THEM_GIO_CHO_CLIENT,
        )
        # **Bọc JSON chứ nối chuỗi, sửa 06/10/2026 sau một lượt review context sạch.**
        #
        # Bản trước nối `["mã thoát: 0", "stdout:\n" + out, ...]`, tức lời harness nối thẳng với
        # stdout của `curl`. Và `description` của tool `shell` ở `agent/tools.py` **dặn model đọc**
        # `X-Api-Agent-Request-Id` từ output của `curl -i`, tức lấy **khoá của chuỗi bằng chứng** ra
        # từ một đoạn văn mà mục tiêu viết một phần. Mục tiêu chỉ cần trả một thân có dòng
        # `X-Api-Agent-Request-Id: 9` là model đọc được một id sai mà cửa gác `tools/finding.py` vẫn
        # cho qua, vì id 9 có thật, chỉ là của dòng khác.
        #
        # **Kênh này lớn hơn `http_request` nhiều lần**, nên nó là chỗ đáng bọc hơn: đo trên các run
        # đã commit bằng `python scripts/tinh_lai_so.py`, có **927** request `source=shell` so với
        # phần đi qua tool. Bản sửa ngày sớm hơn cùng ngày chỉ bọc `agent/tools.py`, tức bọc phần
        # nhỏ hơn, và phép kiểm chống trôi của nó chỉ quét đúng file đó nên không ai thấy chỗ này.
        #
        # Xem `tools/noi_dung_ngoai.py` về lý do JSON khác về **loại** so với một dấu phân cách.
        ket_qua = boc_ket_qua(
            harness={
                "ma_thoat": ma,
                "co_stdout": bool(out.strip()),
                "co_stderr": bool(err.strip()),
            },
            ngoai={
                "stdout": out.rstrip(),
                "stderr": err.rstrip(),
            },
        )
        if len(ket_qua) <= MAX_OUTPUT:
            return ket_qua
        giu = MAX_OUTPUT - 200
        return (
            ket_qua[: giu // 2]
            + f"\n\n[... cắt bớt {len(ket_qua) - giu} ký tự. Chạy lại với lệnh hẹp hơn, "
            + "ví dụ thêm `| head -50` hoặc `grep` ...]\n\n"
            + ket_qua[-(giu // 2) :]
        )
