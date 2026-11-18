"""Màn hình theo dõi một run đang chạy, và vòng chạy của `api-agent scan`.

**Mọi con số trên màn hình đọc từ thư mục run, không từ bộ đếm riêng.** Đây là chỗ khác với
`agent/tien_do.py`, vốn tự đếm trong tiến trình run. Nguồn từng số:

| số trên màn hình | nguồn |
|---|---|
| lượt | dòng `agent_id` rỗng của `transcript.jsonl`, khớp `usage.turns` của `run.json` |
| lời gọi tool, agent con | `tool_calls.jsonl`, tên chuyên gia lấy từ lời gọi `Agent` |
| request, request bị chặn | `evidence.sqlite`, bỏ nguồn `infra` |
| độ phủ operation | `(method, path)` trong `evidence.sqlite` qua `tools.spec.Spec.match_request` |
| lỗ hổng | `findings.json` |
| việc agent đang nghĩ | dòng `text` mới nhất của `transcript.jsonl`, đã che bí mật |

Lý do: con số do máy quan sát thì đúng cả khi bộ in tiến độ có lỗi, và chính `tien_do.py` đã có một
lần hai con số của cùng một run nói khác nhau, xem docstring `TienDo.ket_thuc`.

**Tra Strix:** `vendor/strix/strix/interface/cli.py:145-220` dựng một `rich.Live` 2Hz đọc
`ReportState` trong bộ nhớ, và `interface/utils.py:381-403` cho nội dung: model, số lỗ hổng, phân
rã theo mức. Chép **nội dung** đó, cộng ba thứ Strix không có vì nó không có đặc tả: độ phủ
operation, danh tính, và lượt so với trần. Không chép cơ chế đọc bộ nhớ, vì ở đây trình theo dõi là
một tiến trình **khác** tiến trình run, và đó là thứ giữ `code_sha256` đứng yên, mục 401.
"""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import MutableSequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from giao_dien import man_hinh as mh
from giao_dien.du_lieu import KhoBangChung, la_dict, la_list
from giao_dien.tri_thuc import NHAN_MUC

# Hoạt động "gần đây" là trong khoảng này. Một agent con không gọi tool nào quá lâu thì coi là đã
# xong việc hoặc đang chờ model.
GIAY_DANG_CHAY = 90.0

TOOL_HTTP = {"http_request", "mcp__api_agent__http_request"}
TOOL_AN = {"ToolSearch", "ListAgents", "evidence_timeout"}

NHAN_TOOL: dict[str, str] = {
    "spec_operations": "đọc danh sách operation",
    "spec_operation": "đọc chi tiết operation",
    "resource_graph": "dựng đồ thị tài nguyên",
    "identities": "xem danh tính",
    "submit_finding": "nộp lỗ hổng",
    "shell": "chạy lệnh trong sandbox",
    "evidence_response": "đọc lại response",
    "khai_token_tu_ky": "khai token tự ký",
    "load_skill": "nạp tri thức",
    "Agent": "giao việc cho chuyên gia",
    "SendMessage": "nhắn chuyên gia",
}


@dataclass(frozen=True)
class DongHoatDong:
    ts: float
    agent: str
    noi_dung: str


@dataclass(frozen=True)
class LoHongSong:
    id: str
    muc: str
    lop: str
    tieu_de: str
    phan_quyet: str


@dataclass
class AnhChup:
    """Trạng thái của run ở một thời điểm, đọc hết từ thư mục run."""

    luot: int = 0
    tool_calls: int = 0
    request: int = 0
    request_chan: int = 0
    op_cham: int = 0
    op_tong: int = 0
    agent_con: dict[str, str] = field(default_factory=dict)
    agent_dang_chay: set[str] = field(default_factory=set)
    loi_kho: str = ""
    danh_tinh: set[str] = field(default_factory=set)
    lo_hong: list[LoHongSong] = field(default_factory=list)
    hoat_dong: list[DongHoatDong] = field(default_factory=list)
    suy_nghi: str = ""


def _doc_jsonl(p: Path) -> list[dict[str, Any]]:
    try:
        dong = p.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    ra = []
    for d in dong:
        try:
            x = json.loads(d)
        except json.JSONDecodeError:
            # Dòng cuối có thể đang ghi dở. Bỏ qua, lần đọc sau sẽ có đủ.
            continue
        if isinstance(x, dict):
            ra.append(x)
    return ra


def _ten_tool(ten: str) -> str:
    return ten.removeprefix("mcp__api_agent__")


def _mo_ta_tool(d: dict[str, Any]) -> str:
    ten = _ten_tool(str(d.get("name") or "?"))
    a = la_dict(d.get("arguments"))
    nhan = NHAN_TOOL.get(ten, ten)
    if ten == "spec_operation" and a.get("operation_key"):
        return f"{nhan} {a['operation_key']}"
    if ten == "submit_finding" and a.get("title"):
        return f"{nhan}: {a['title']}"
    if ten == "Agent" and a.get("subagent_type"):
        return f"{nhan} `{a['subagent_type']}`"
    if ten == "SendMessage" and a.get("to"):
        return f"{nhan} `{a['to']}`"
    if ten == "shell":
        lenh = str(a.get("command") or "").strip().splitlines()
        return f"{nhan}: {lenh[-1] if lenh else ''}"
    return nhan


def doc_anh_chup(
    thu_muc: Path,
    *,
    spec: Any = None,
    bay_gio: float | None = None,
) -> AnhChup:
    """Đọc một ảnh chụp. Không file nào là bắt buộc: run vừa khởi động thì mọi thứ bằng không."""
    bay_gio = time.time() if bay_gio is None else bay_gio
    a = AnhChup()
    # Kho mở **trước** mọi thứ khác, vì bộ che của nó, tức tập bí mật rút từ chính kho, phải áp lên
    # mọi chữ hiện ra màn hình. Bản đầu chỉ che JWT và để mật khẩu lab lọt qua dòng "suy nghĩ" của
    # agent, đúng lỗi mà báo cáo đã gặp và đã sửa.
    kho = KhoBangChung(thu_muc / "evidence.sqlite")

    # Tên chuyên gia đọc từ **transcript**, không từ `tool_calls.jsonl`. Đo trên
    # `runs/v18-vampi/vampi-full_v19-co_lo_hong/lan-3`: bốn lời gọi `Agent` trong `tool_calls.jsonl`
    # cùng mang một mốc giờ ở cuối run với `ms` bằng 0, tức chúng được ghi bù lúc kết thúc. Còn
    # `transcript.jsonl` được nối từng lượt ngay khi tới, xem `agent/record.py` `ghi_turn_ngay`, nên
    # chỉ nó cho biết tên chuyên gia trong lúc run đang chạy.
    for d in _doc_jsonl(thu_muc / "transcript.jsonl"):
        if d.get("agent_id") is None:
            a.luot += 1
        for c in la_list(d.get("calls")):
            c = la_dict(c)
            if _ten_tool(str(c.get("name") or "")) == "Agent":
                args = la_dict(c.get("arguments"))
                a.agent_con[str(c.get("id") or "")] = str(args.get("subagent_type") or "chuyên gia")
        t = str(d.get("text") or "").strip()
        if t:
            a.suy_nghi = t

    calls = _doc_jsonl(thu_muc / "tool_calls.jsonl")
    a.tool_calls = len(calls)
    for d in calls:
        aid = str(d.get("agent_id") or "root")
        if aid != "root":
            a.agent_con.setdefault(aid, "chuyên gia")
            if bay_gio - float(d.get("ts") or 0) <= GIAY_DANG_CHAY:
                a.agent_dang_chay.add(aid)
        ten = _ten_tool(str(d.get("name") or ""))
        # `Agent` bị bỏ khỏi dòng hoạt động vì mốc giờ của nó là lúc ghi bù cuối run, xem trên.
        if ten in TOOL_HTTP or ten in TOOL_AN or ten == "Agent":
            continue
        a.hoat_dong.append(
            DongHoatDong(
                float(d.get("ts") or 0),
                "điều phối" if aid == "root" else a.agent_con.get(aid, "chuyên gia"),
                _mo_ta_tool(d),
            )
        )

    try:
        a.request, a.request_chan = kho.dem_request()
        a.danh_tinh = set(kho.danh_tinh_da_dung())
        for ts, method, path, dt, status in kho.request_gan_nhat(12):
            a.hoat_dong.append(
                DongHoatDong(ts, dt, f"{method} {path} → {status if status is not None else '…'}")
            )
        if spec is not None:
            a.op_tong = len(spec.operations)
            cham: set[str] = set()
            for method, path in kho.cap_method_path():
                op = spec.match_request(method, path)
                if op is not None:
                    cham.add(op.key)
            a.op_cham = len(cham)
    except Exception:
        kho.dong()
        raise

    try:
        raw = json.loads((thu_muc / "findings.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        raw = []
    for f in raw if isinstance(raw, list) else []:
        if not isinstance(f, dict) or f.get("duplicate_of"):
            continue
        a.lo_hong.append(
            LoHongSong(
                str(f.get("id") or ""),
                str(f.get("severity") or ""),
                str(f.get("vuln_class") or ""),
                kho.che(str(f.get("title") or "")),
                str(f.get("verdict") or ""),
            )
        )

    a.hoat_dong.sort(key=lambda h: h.ts)
    a.hoat_dong = [DongHoatDong(h.ts, h.agent, kho.che(h.noi_dung)) for h in a.hoat_dong[-8:]]
    # Kho hỏng thì tập bí mật rỗng, nên lời kể của agent không che theo giá trị được. Ẩn hẳn, cùng
    # luật với báo cáo, xem `bao_cao.AN_KHI_KHO_HONG`.
    a.loi_kho = kho.loi
    a.suy_nghi = "" if kho.hong else kho.che(a.suy_nghi)
    kho.dong()
    return a


# --------------------------------------------------------------------------------------- vẽ


def _hien(p: Path) -> str:
    """Đường dẫn tương đối để hiện, vì đường tuyệt đối mang tên tài khoản máy."""
    try:
        return str(p.resolve().relative_to(Path.cwd()))
    except ValueError:
        return p.name


@dataclass
class ThongTinQuet:
    muc_tieu: str
    base_url: str
    model: str
    cau_hinh: str
    backend: str
    max_turns: int
    thu_muc: Path


def ve(
    a: AnhChup, tt: ThongTinQuet, giay: float, but: mh.But, rong: int, *, dang_dung: bool = False
) -> list[str]:
    """Các dòng của màn hình, mỗi dòng **chắc chắn** không quá `rong` cột.

    Lưới cắt ở đây là lớp phòng thủ cuối. Bố cục thật nằm ở `ve_tho`, và phép kiểm bề ngang kiểm
    `ve_tho` chứ hàm này: kiểm hàm này thì phép kiểm chỉ đang kiểm `mh.cat`, xanh với mọi bố cục.
    Một lượt review context sạch chạy phép đột biến nhân dòng đầu lên 40 lần và nó vẫn xanh.
    """
    return [
        x if mh.rong(x) <= rong else mh.cat(x, rong)
        for x in ve_tho(a, tt, giay, but, rong, dang_dung=dang_dung)
    ]


def ve_tho(
    a: AnhChup, tt: ThongTinQuet, giay: float, but: mh.But, rong: int, *, dang_dung: bool = False
) -> list[str]:
    """Bố cục màn hình, chưa qua lưới cắt."""
    from giao_dien.tri_thuc import MUC, NHAN_MUC, hang_muc

    w = rong
    d: list[str] = []
    trai = but.mau(" API-AGENT ", "\x1b[7m" + mh.DAM) + "  kiểm thử bảo mật REST API"
    phai = but.mau(mh.phut_giay(giay), mh.DAM)
    d.append(trai + " " * max(1, w - mh.rong(trai) - mh.rong(phai)) + phai)
    d.append(
        f" Mục tiêu  {but.mau(mh.cat(tt.base_url, 40), mh.DAM)}  {mh.cat(tt.muc_tieu, w - 56)}"
    )
    d.append(
        " Model     "
        + mh.cat(f"{tt.model} · cấu hình {tt.cau_hinh} · backend {tt.backend}", w - 11)
    )
    d.append(mh.dong_ke(w, but, "Tiến độ"))
    bar_w = max(10, min(30, w - 60))
    ti_le_luot = a.luot / tt.max_turns if tt.max_turns else 0
    d.append(
        f" Lượt      {mh.thanh(ti_le_luot, bar_w, but)} {a.luot}/{tt.max_turns}"
        f"   request {but.mau(str(a.request), mh.DAM)}"
        + (but.mau(f" (chặn {a.request_chan})", mh.VANG) if a.request_chan else "")
        + f"   tool {a.tool_calls}"
    )
    if a.op_tong:
        d.append(
            f" Độ phủ    {mh.thanh(a.op_cham / a.op_tong, bar_w, but, mh.LAM)} "
            f"{a.op_cham}/{a.op_tong} operation"
        )
    chay = [a.agent_con.get(x, "?") for x in sorted(a.agent_dang_chay)]
    d.append(
        f" Agent     điều phối + {len(a.agent_con)} chuyên gia"
        + (f", đang chạy: {mh.cat(', '.join(chay), w - 40)}" if chay else "")
    )
    if a.danh_tinh:
        d.append(f" Danh tính {mh.cat(', '.join(sorted(a.danh_tinh)), w - 12)}")

    dem = {m: 0 for m in MUC}
    for lh in a.lo_hong:
        if lh.muc in dem:
            dem[lh.muc] += 1
    tom = "  ".join(
        but.mau(f"{NHAN_MUC[m]} {dem[m]}", mh.MAU_MUC[m] if dem[m] else mh.MO) for m in MUC
    )
    d.append(mh.dong_ke(w, but, f"Lỗ hổng {len(a.lo_hong)}"))
    d.append(" " + tom)
    for lh in sorted(a.lo_hong, key=lambda x: (hang_muc(x.muc), x.id))[:8]:
        nhan = but.mau(f"{NHAN_MUC.get(lh.muc, lh.muc):<12}", mh.MAU_MUC.get(lh.muc, ""))
        nghi = "" if lh.phan_quyet == "phan_quyet" else but.mau(" nghi vấn", mh.MO)
        d.append(f"  {nhan} {lh.lop:<12} {mh.cat(lh.tieu_de, w - 32)}{nghi}")
    if len(a.lo_hong) > 8:
        d.append(but.mau(f"  … và {len(a.lo_hong) - 8} lỗ hổng nữa", mh.MO))

    d.append(mh.dong_ke(w, but, "Hoạt động gần đây"))
    if a.loi_kho:
        d.append(" " + but.mau(mh.cat(a.loi_kho, w - 2), mh.DO))
    if a.suy_nghi:
        d.append(" Agent: " + but.mau(mh.cat(" ".join(a.suy_nghi.split()), w - 9), mh.LAM))
    for h in a.hoat_dong:
        gio = time.strftime("%H:%M:%S", time.localtime(h.ts)) if h.ts else "--:--:--"
        d.append(
            f" {but.mau(gio, mh.MO)} {but.mau(mh.cat(h.agent, 14).ljust(14), mh.TIM)} "
            f"{mh.cat(h.noi_dung, w - 26)}"
        )
    d.append(mh.dong_ke(w, but))
    if dang_dung:
        d.append(but.mau(" Đang dừng an toàn, chờ agent ghi nốt kết quả.", mh.VANG))
        d.append(but.mau(" Ctrl-C lần nữa để dừng ngay.", mh.VANG))
    else:
        d.append(but.mau(" Ctrl-C để dừng an toàn, kết quả đã có vẫn được giữ.", mh.MO))
        d.append(but.mau(f" Thư mục: {_hien(tt.thu_muc)}", mh.MO))
    return d


# ----------------------------------------------------------------------------------- chạy


@dataclass
class KetQuaChay:
    ma_thoat: int
    stop_reason: str
    su_kien: list[dict[str, Any]]
    loi: list[str]


def _doc_stderr(luong: IO[str], su_kien: MutableSequence[dict[str, Any]], loi: deque[str]) -> None:
    for dong in luong:
        dong = dong.rstrip("\n")
        if not dong:
            continue
        try:
            x = json.loads(dong)
        except json.JSONDecodeError:
            loi.append(dong)
            continue
        if isinstance(x, dict) and "su_kien" in x:
            su_kien.append(x)
        else:
            loi.append(dong)


def _cho_het(p: subprocess.Popen[str]) -> None:
    """Chờ tiến trình con thoát. Ctrl-C trong lúc chờ thì gửi `SIGTERM` rồi chờ tiếp.

    Bản đầu gọi thẳng `p.wait()` trong `finally`, nên một Ctrl-C rơi đúng lúc đó làm ngoại lệ thoát
    ra ngoài mà `SIGTERM` không được gửi, và tiến trình con thành con mồ côi vẫn chạy.
    """
    while p.poll() is None:
        try:
            p.wait()
        except KeyboardInterrupt:
            p.send_signal(signal.SIGTERM)


def chay_va_theo_doi(
    lenh: list[str],
    tt: ThongTinQuet,
    *,
    cwd: Path,
    spec: Any = None,
    luong_ra: IO[str] | None = None,
    nhip: float = 1.0,
) -> KetQuaChay:
    """Chạy `python -m agent run` như một tiến trình con và vẽ màn hình theo dõi tới khi nó thoát.

    Ctrl-C lần đầu chuyển `SIGINT` cho tiến trình con và **chờ**, để khối `finally` của
    `agent/runner.py` ghi xong `run.json`. Đây đúng là bẫy `S-38` trong `CLAUDE.md`: giết run giữa
    chừng thì `run.json` đứng ở `dang_chay` mãi mãi. Ctrl-C lần hai mới gửi `SIGTERM`, mà
    `agent/cli.bat_sigterm` cũng đổi thành một lần dừng có `finally`.
    """
    ra = luong_ra or sys.stdout
    tty = ra.isatty()
    but = mh.But(tty)
    su_kien: list[dict[str, Any]] = []
    loi: deque[str] = deque(maxlen=40)
    t0 = time.monotonic()

    p = subprocess.Popen(
        lenh,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        # Nhóm tiến trình riêng: Ctrl-C ở terminal **không** tự rơi xuống tiến trình con, mà đi qua
        # trình theo dõi, để lần đầu là dừng có kiểm soát chứ hai tiến trình cùng chết.
        start_new_session=True,
    )
    assert p.stderr is not None and p.stdout is not None
    t = threading.Thread(target=_doc_stderr, args=(p.stderr, su_kien, loi), daemon=True)
    t.start()
    # stdout cũng phải đọc **trong lúc** chạy. Bản đầu chỉ đọc sau khi tiến trình con thoát, nên một
    # tiến trình con ghi quá bộ đệm ống, khoảng 64 KB, sẽ nghẽn ở `write` và trình theo dõi chờ nó
    # mãi. Hôm nay lõi chỉ in hai dòng ra stdout nên lỗi còn ngủ, nhưng một dòng `print` lọt vào lõi
    # là đủ làm một run treo. Một lượt review context sạch tái lập bằng 300 KB.
    ra_stdout: list[str] = []
    t2 = threading.Thread(target=lambda: ra_stdout.extend(p.stdout or []), daemon=True)
    t2.start()
    loi_ve = ""

    so_lan_ctrl_c = 0
    da_in_lo_hong: set[str] = set()
    if tty:
        ra.write(mh.VAO_MAN_PHU)
    try:
        while True:
            try:
                xong = p.poll() is not None
                try:
                    a = doc_anh_chup(tt.thu_muc, spec=spec)
                    loi_ve = ""
                except Exception as e:
                    # Một lần đọc hỏng không được làm trình theo dõi bỏ đi: lúc đó nó rơi xuống
                    # `finally`, chờ im lặng tới hết run, rồi không ra báo cáo nào.
                    a = AnhChup()
                    loi_ve = f"không đọc được thư mục run: {type(e).__name__}: {e}"
                    a.loi_kho = loi_ve
                if tty:
                    dong = ve(
                        a,
                        tt,
                        time.monotonic() - t0,
                        but,
                        mh.do_rong_man(),
                        dang_dung=so_lan_ctrl_c > 0,
                    )
                    ra.write(
                        mh.VE_DAU + "".join(x + mh.XOA_CUOI_DONG + "\n" for x in dong) + mh.XOA_DUOI
                    )
                    ra.flush()
                else:
                    # Không phải TTY: chỉ in sự kiện mới, mỗi lỗ hổng một dòng, để log đọc được.
                    for lh in a.lo_hong:
                        if lh.id not in da_in_lo_hong:
                            da_in_lo_hong.add(lh.id)
                            muc = NHAN_MUC.get(lh.muc, lh.muc)
                            ra.write(f"[lỗ hổng] {muc} {lh.lop} {lh.tieu_de}\n")
                            ra.flush()
                if xong:
                    break
                time.sleep(nhip)
            except KeyboardInterrupt:
                so_lan_ctrl_c += 1
                if so_lan_ctrl_c == 1:
                    p.send_signal(signal.SIGINT)
                else:
                    p.send_signal(signal.SIGTERM)
    finally:
        if tty:
            ra.write(mh.RA_MAN_PHU)
            ra.flush()
        _cho_het(p)
    t.join(timeout=2.0)
    t2.join(timeout=2.0)
    out = "".join(ra_stdout)
    stop = ""
    for x in su_kien:
        if x.get("su_kien") == "ket_thuc":
            stop = str(x.get("stop_reason") or "")
    if not stop:
        for dong_ra in out.splitlines():
            if dong_ra.startswith("stop_reason="):
                stop = dong_ra.split()[0].split("=", 1)[1]
    return KetQuaChay(p.returncode or 0, stop, su_kien, list(loi))
