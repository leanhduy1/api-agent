"""Hồ sơ quét: một file YAML nói đủ mọi thứ để chạy một đợt kiểm thử trên một mục tiêu.

**Hình dạng là `configs/<app>.yaml` cộng đúng một khoá `spec`.** Không đặt ra định dạng mới, vì
`agent.runner.RunConfig.from_file` đã đọc định dạng đó và bỏ qua khoá lạ. Nên một hồ sơ cũng là một
cấu hình hợp lệ, trừ khi nó dùng `${BIEN}`.

**`${BIEN}` cho bí mật.** `CLAUDE.md` mục "Thông tin cá nhân" nói trường nào cần bí mật mà chưa
được cung cấp thì đọc từ biến môi trường. Hồ sơ ghi `password: ${API_AGENT_USER1_PASSWORD}`, và
`vat_lieu_hoa` thay giá trị thật vào một file **tạm** quyền 0600, đưa file đó cho
`python -m agent run`, rồi xoá ngay sau run. Bí mật không bao giờ nằm trong hồ sơ hay trong thư mục
run.

**Chỗ yếu, ghi ở mục 401 `DECISIONS.md`:** đường `${BIEN}` chỉ chạy qua `giao_dien`. Gọi thẳng
`python -m agent run --config <hồ sơ>` sẽ gửi nguyên chuỗi `${...}` làm mật khẩu và đăng nhập thất
bại. Sửa tận gốc phải chạm `agent/runner.py`, tức đổi `code_sha256`, nên hoãn tới sau ma trận E.

**Tra Strix:** `vendor/strix/strix/interface/cli_args.py` có `--config` đọc một file JSON ở
`~/.strix/cli-config.json`, chứa khoá API của nhà cung cấp model, và Strix ghi khoá nguyên văn vào
file ấy. Không chép cách ghi nguyên văn.
"""

from __future__ import annotations

import os
import re
import stat
import tempfile
from collections.abc import Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml

_BIEN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

# Khoá chỉ hồ sơ có, cấu hình của agent không cần. Bị gỡ khi vật liệu hoá.
KHOA_RIENG_HO_SO = ("spec",)

THU_MUC_MAC_DINH = Path("profiles")


class LoiHoSo(Exception):
    """Hồ sơ hỏng hoặc thiếu biến môi trường. Câu lỗi phải nói cách sửa."""


def doc(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    try:
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except OSError as e:
        raise LoiHoSo(f"không đọc được hồ sơ {p}: {e}") from e
    except yaml.YAMLError as e:
        raise LoiHoSo(f"hồ sơ {p} không phải YAML hợp lệ: {e}") from e
    if not isinstance(raw, dict):
        raise LoiHoSo(f"hồ sơ {p} phải là một object YAML")
    for khoa in ("base_url", "spec"):
        if not raw.get(khoa):
            raise LoiHoSo(f"hồ sơ {p} thiếu `{khoa}`. Chạy lại `api-agent init`")
    return raw


def ghi(ho_so: Mapping[str, Any], path: str | Path) -> Path:
    """Ghi hồ sơ, kèm một dòng chú thích đầu file nói cách dùng."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    dau = (
        "# Hồ sơ quét do `api-agent init` sinh ra.\n"
        "# Mật khẩu ghi dạng ${TEN_BIEN} và đọc từ biến môi trường lúc chạy, không ghi rõ ở đây.\n"
        f"# Chạy:  api-agent scan --profile {p}\n"
    )
    p.write_text(dau + yaml.safe_dump(dict(ho_so), allow_unicode=True, sort_keys=False), "utf-8")
    return p


def bien_can(x: Any) -> set[str]:
    """Mọi tên biến `${...}` xuất hiện trong hồ sơ, ở mọi độ sâu."""
    ra: set[str] = set()
    if isinstance(x, str):
        ra.update(_BIEN.findall(x))
    elif isinstance(x, dict):
        for v in x.values():
            ra |= bien_can(v)
    elif isinstance(x, list):
        for v in x:
            ra |= bien_can(v)
    return ra


def mo_rong(x: Any, env: Mapping[str, str]) -> Any:
    """Thay mọi `${BIEN}` bằng giá trị trong `env`. Thiếu biến nào thì ném, nêu đủ tên."""
    thieu = sorted(b for b in bien_can(x) if b not in env)
    if thieu:
        lenh = " ".join(f"{b}=..." for b in thieu)
        raise LoiHoSo(
            f"thiếu biến môi trường: {', '.join(thieu)}. Đặt chúng trước khi chạy, ví dụ "
            f"`export {lenh}`, hoặc ghi vào file `.env` rồi `set -a; source .env; set +a`"
        )
    return _thay(x, env)


def _thay(x: Any, env: Mapping[str, str]) -> Any:
    if isinstance(x, str):
        return _BIEN.sub(lambda m: env[m.group(1)], x)
    if isinstance(x, dict):
        return {k: _thay(v, env) for k, v in x.items()}
    if isinstance(x, list):
        return [_thay(v, env) for v in x]
    return x


@contextmanager
def vat_lieu_hoa(ho_so: Mapping[str, Any], env: Mapping[str, str] | None = None) -> Any:
    """File cấu hình tạm, quyền 0600, đã thay biến môi trường. Xoá khi ra khỏi khối.

    Thư mục tạm của hệ thống chứ thư mục run: thư mục run đi vào phụ lục luận văn, còn file này
    mang mật khẩu thật.
    """
    that = mo_rong({k: v for k, v in ho_so.items() if k not in KHOA_RIENG_HO_SO}, env or os.environ)
    fd, ten = tempfile.mkstemp(prefix="api-agent-", suffix=".yaml")
    p = Path(ten)
    try:
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(that, f, allow_unicode=True, sort_keys=False)
        yield p
    finally:
        p.unlink(missing_ok=True)


def ten_bien_mat_khau(ten_danh_tinh: str) -> str:
    """Tên biến môi trường gợi ý cho mật khẩu của một danh tính.

    Ví dụ `user1` cho `API_AGENT_USER1_PASSWORD`.
    """
    goc = re.sub(r"[^A-Za-z0-9]+", "_", ten_danh_tinh).strip("_").upper() or "TAI_KHOAN"
    return f"API_AGENT_{goc}_PASSWORD"
