"""Kiểm trước khi chạy, `api-agent check`. Không tốn một lượt model nào.

**Vì sao có bước này.** Trước lô này sai một mật khẩu thì người dùng biết **sau** khi run đã khởi
động: proxy dựng, sandbox dựng, agent nhận việc, rồi harness đăng nhập hỏng. Mỗi lần như vậy tốn
vài phút và có thể tốn hạn mức. Mọi thứ dưới đây kiểm được trong vài giây trước khi gọi model.

**Mỗi dòng hỏng nói cách sửa.** Một lỗi chỉ nói "hỏng" bắt người dùng đi đọc mã. Đó là lý do mỗi
`KetQuaKiem` có trường `cach_sua`.

**Đăng nhập thử dùng đúng `tools.identity.LoginFlow`**, chính lớp mà harness dùng lúc run, nên dòng
"đăng nhập được" ở đây có cùng nghĩa với lúc run thật. Request đăng nhập thử đi thẳng tới mục tiêu,
không qua proxy, nên nó không vào kho bằng chứng của run nào.

**Tra Strix:** `vendor/strix/strix/interface/main.py` kiểm Docker và khoá API trước khi quét, và
`interface/scan_setup.py` dò mục tiêu có trả lời không. Chép ý "hỏng sớm, nói cách sửa". Phần đăng
nhập từng tài khoản là riêng của đồ án, vì Strix không có danh tính.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from giao_dien import ho_so as hs

DAT = "dat"
CANH_BAO = "canh_bao"
HONG = "hong"


@dataclass(frozen=True)
class KetQuaKiem:
    ten: str
    trang_thai: str
    chi_tiet: str
    cach_sua: str = ""


def _chay(lenh: list[str], timeout: float = 15.0) -> tuple[int, str]:
    try:
        r = subprocess.run(lenh, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        return (1, str(e))
    return (r.returncode, (r.stdout + r.stderr).strip())


Gui = Callable[[str, str, dict[str, Any] | None, dict[str, str]], tuple[int, Any]]


def _gui_httpx(
    method: str, url: str, body: dict[str, Any] | None, headers: dict[str, str]
) -> tuple[int, Any]:
    import httpx

    # Cùng luật với `agent/runner.py:1110-1117`: `data=` cho form, `json=` cho mọi kiểu còn lại.
    # Bản đầu luôn gửi JSON, nên với dvrestaurant, vốn đăng nhập bằng form ở `POST /token`, bước
    # kiểm báo hỏng một hồ sơ mà run thật đăng nhập được. Một lượt review context sạch bắt chỗ này.
    with httpx.Client(timeout=8.0, follow_redirects=False) as c:
        if headers.get("Content-Type") == "application/x-www-form-urlencoded":
            r = c.request(method, url, data=body, headers=headers)
        else:
            r = c.request(method, url, json=body, headers=headers)
    try:
        return (r.status_code, r.json())
    except ValueError:
        return (r.status_code, None)


def kiem(
    ho_so_path: str | Path,
    *,
    backend: str = "agent_sdk",
    env: Mapping[str, str] | None = None,
    gui: Gui = _gui_httpx,
    chay: Callable[[list[str]], tuple[int, str]] = _chay,
) -> list[KetQuaKiem]:
    """Chạy mọi phép kiểm, không dừng ở cái hỏng đầu tiên, để người dùng sửa một lượt."""
    from proxy.supervisor import ScopeError, check_base_url_in_scope
    from tools.spec import Spec

    env = os.environ if env is None else env
    ra: list[KetQuaKiem] = []

    try:
        ho_so = hs.doc(ho_so_path)
    except hs.LoiHoSo as e:
        return [KetQuaKiem("Hồ sơ", HONG, str(e), "chạy `api-agent init`")]
    ra.append(KetQuaKiem("Hồ sơ", DAT, str(ho_so_path)))

    spec = None
    try:
        spec = Spec.from_file(str(ho_so["spec"]))
        ra.append(
            KetQuaKiem(
                "Đặc tả",
                DAT,
                f"{spec.title} {spec.version}, {len(spec.operations)} operation".strip(),
            )
        )
    except Exception as e:
        ra.append(
            KetQuaKiem("Đặc tả", HONG, f"không đọc được {ho_so['spec']}: {e}", "sửa khoá `spec`")
        )

    base_url = str(ho_so["base_url"]).rstrip("/")
    if spec is not None:
        try:
            check_base_url_in_scope(base_url, spec.servers)
            ra.append(KetQuaKiem("Phạm vi", DAT, f"{base_url} nằm trong `servers` của đặc tả"))
        except ScopeError as e:
            ra.append(
                KetQuaKiem("Phạm vi", HONG, str(e), "đặt `base_url` trùng một mục của `servers`")
            )

    # Tập giữ kín của đồ án, `docs/PLAN_CAI_THIEN.md:54`. Lõi chặn `agent_sdk` trên các app này trừ
    # khi có cờ `--tieu-tap-giu-kin`, `agent/cli.py:209`. Bản đầu của lớp này không biết chuyện đó,
    # nên trên crAPI mọi dòng kiểm xanh rồi `scan` hỏng một giây sau khi người dùng đã xác nhận.
    # Đo được ngày 18/11/2026 lúc quay video demo, mục 402 `DECISIONS.md`.
    from eval.cham import APP_GIU_KIN

    app = str(ho_so.get("app") or "")
    if backend == "agent_sdk" and app in APP_GIU_KIN:
        ra.append(
            KetQuaKiem(
                "Tập giữ kín",
                CANH_BAO,
                f"{app} thuộc tập giữ kín của đồ án, docs/PLAN_CAI_THIEN.md:54",
                "lệnh scan cần thêm --allow-holdout, và một mục DECISIONS.md ghi trước khi chạy",
            )
        )

    thieu = sorted(b for b in hs.bien_can(ho_so) if b not in env)
    if thieu:
        ra.append(
            KetQuaKiem(
                "Biến môi trường",
                HONG,
                f"thiếu {', '.join(thieu)}",
                " ".join(f"export {b}=..." for b in thieu),
            )
        )
    else:
        ra.append(KetQuaKiem("Biến môi trường", DAT, "đủ"))

    try:
        status, _ = gui("GET", base_url + "/", None, {})
        ra.append(KetQuaKiem("Mục tiêu", DAT, f"{base_url} trả lời HTTP {status}"))
        song = True
    except Exception as e:
        ra.append(
            KetQuaKiem(
                "Mục tiêu",
                HONG,
                f"không tới được {base_url}: {type(e).__name__}",
                "dựng lab trước, ví dụ `bash scripts/dung_muc_tieu.sh vampi co_lo_hong`",
            )
        )
        song = False

    ra += _kiem_dang_nhap(ho_so, env, base_url, gui, song=song, thieu_bien=bool(thieu))

    if shutil.which("docker") is None:
        ra.append(KetQuaKiem("Docker", HONG, "không thấy lệnh `docker`", "cài Docker"))
    else:
        ma, out = chay(
            ["docker", "image", "inspect", "api-agent-sandbox:dev", "--format", "{{.Id}}"]
        )
        if ma == 0:
            ra.append(KetQuaKiem("Docker", DAT, f"ảnh sandbox {out[:19]}"))
        else:
            ra.append(
                KetQuaKiem(
                    "Docker", HONG, "chưa có ảnh `api-agent-sandbox:dev`", "chạy `make sandbox`"
                )
            )

    if backend == "agent_sdk":
        if shutil.which("claude") is None:
            ra.append(
                KetQuaKiem(
                    "Model",
                    HONG,
                    "không thấy lệnh `claude`",
                    "cài Claude Code rồi đăng nhập bằng `claude`",
                )
            )
        else:
            ra.append(KetQuaKiem("Model", DAT, "có lệnh `claude`, backend `agent_sdk`"))
    return ra


def _kiem_dang_nhap(
    ho_so: dict[str, Any],
    env: Mapping[str, str],
    base_url: str,
    gui: Gui,
    *,
    song: bool,
    thieu_bien: bool,
) -> list[KetQuaKiem]:
    from tools.identity import IdentityError, identities_from_dict

    raw = ho_so.get("identities")
    if not isinstance(raw, dict):
        return [
            KetQuaKiem(
                "Tài khoản",
                CANH_BAO,
                "hồ sơ không khai tài khoản nào, agent chỉ thử được dưới danh tính khuyết danh",
                "chạy lại `api-agent init`",
            )
        ]
    if thieu_bien or not song:
        return [KetQuaKiem("Tài khoản", CANH_BAO, "bỏ qua đăng nhập thử vì một bước trên đã hỏng")]
    try:
        cfg = identities_from_dict(hs.mo_rong(raw, env))
    except (IdentityError, hs.LoiHoSo) as e:
        return [KetQuaKiem("Tài khoản", HONG, str(e), "sửa khối `identities` của hồ sơ")]

    ra: list[KetQuaKiem] = []
    flow = cfg.login
    url = base_url + flow.path
    dat = 0
    for ten, cred in sorted(cfg.credentials.items()):
        try:
            status, payload = gui(
                flow.method,
                url,
                flow.render_body(cred.username, cred.password),
                {"Content-Type": flow.content_type},
            )
        except Exception as e:
            ra.append(KetQuaKiem(f"Đăng nhập `{ten}`", HONG, f"lỗi mạng: {type(e).__name__}"))
            continue
        token = flow.extract_token(payload) if isinstance(payload, dict) else None
        if status < 400 and token:
            dat += 1
            ra.append(KetQuaKiem(f"Đăng nhập `{ten}`", DAT, f"HTTP {status}, nhận được token"))
        else:
            ra.append(
                KetQuaKiem(
                    f"Đăng nhập `{ten}`",
                    HONG,
                    f"HTTP {status}, không có token ở `{'.'.join(flow.token_path)}`",
                    "kiểm lại username, mật khẩu, hoặc `token_path` trong hồ sơ",
                )
            )
    if dat < 2:
        ra.append(
            KetQuaKiem(
                "Số tài khoản dùng được",
                CANH_BAO,
                f"{dat} tài khoản, cần ít nhất 2 cùng vai để chứng minh lỗ hổng phân quyền",
                "thêm tài khoản thử nghiệm",
            )
        )
    return ra


def co_hong(kq: list[KetQuaKiem]) -> bool:
    return any(k.trang_thai == HONG for k in kq)
