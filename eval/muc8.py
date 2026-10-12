r"""Mục kiểm chứng 8: song song không làm hỏng đối chứng.

`docs/PLAN.md:520`, nguyên văn: "**Song song không làm hỏng đối chứng**: chạy hai lần cùng cấu
hình, một lần `CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=1`, một lần bằng 4. So số finding
`verified`. Nếu bản song song có nhiều finding không verify được hơn rõ rệt thì agent đang giẫm
chân nhau, phải hạ số song song xuống".

**Vì sao nó cần một module riêng chứ một lần nhìn số bằng mắt.** Câu trên chứa ba thứ phải quyết
mà plan không nói: "rõ rệt" là bao nhiêu, so trên mẫu số nào, và làm gì khi nhãn `verified`
không tồn tại. Nhìn bằng mắt thì ba thứ đó được quyết lại mỗi lần đọc, và nó sẽ được quyết theo
hướng có lợi.

**Hai chế độ, và module tự khai nó đang ở chế độ nào.**

1. **Theo nguyên văn**, khi **cả hai** run có `replay.json`: so tỷ lệ `verified` trên số finding
   mà replay **áp dụng được**, tức bỏ `khong_ap_dung` khỏi mẫu số. Lý do bỏ: lớp
   `MISCONFIGURATION` và `RESOURCE_CONSUMPTION` không có cặp đối chứng theo thiết kế, nên để
   chúng trong mẫu số làm tỷ lệ nói về **thành phần lớp lỗ hổng** của run chứ về tính toàn vẹn
   của cặp đối chứng
2. **Theo tinh thần**, khi thiếu `replay.json`: so **tính toàn vẹn của cặp đối chứng** đọc từ
   `findings.json`, tức tỷ lệ finding có đối chứng và có khác biệt đo được. Đây là thứ mà song
   song **làm hỏng** nếu nó làm hỏng: agent A ghi dữ liệu làm đổi thứ agent B thấy giữa request
   chứng minh và request đối chứng

Chế độ 2 **không** đủ để tick mục 8, và hàm `so_hai_run` trả về cờ `theo_nguyen_van` để chỗ gọi
không nhầm. `docs/PLAN.md` nói `verified`, và `verified` chỉ tồn tại khi replay chạy.

**Ngưỡng "rõ rệt": 15 điểm phần trăm.** Chọn con số này vì nó lớn hơn hẳn dao động đã đo của
chính phép đo: loạt 5 run ngày 01/10/2026 cho độ lệch chuẩn 0,8 trên trung bình 8,8 finding, tức
khoảng 9 phần trăm. Một ngưỡng nhỏ hơn dao động của chính nó thì nó báo động vì nhiễu. Ngưỡng
này là một **lựa chọn**, nên nó có dấu hiệu sai riêng ở `docs/DIVERGENCE.md`.

**Chỗ yếu phải nói ra: hai run là n=1 mỗi bên.** Plan viết "chạy hai lần", tức đúng hai run, nên
module này thi hành đúng câu đó. Nhưng một hiệu số 15 điểm trên n=1 không phân biệt được "song
song làm hỏng đối chứng" với "LLM không tất định", và `docs/PLAN.md:536` đã ghi "số subagent
model đẻ ra mỗi lần một khác". Nên kết luận đúng của mục 8 là một **cờ cảnh báo**, không phải
một phép đo: vượt ngưỡng thì phải chạy thêm lần lặp, không phải kết luận ngay là giẫm chân nhau.

Tra Strix, 05/10/2026, lệnh tra tái lập được:

    grep -rn "concurren\|parallel\|semaphore" vendor/strix/strix/core/ --include="*.py"

Strix **không có** phép đo nào cho chuyện này. Nó có hạ tầng chia việc cho nhiều agent, và
`lessons/strix-07.html` mục "Nhiều agent: chia việc, đụng nhau, và nhớ được gì" đo được rằng
kênh `todo` của nó có 9 trên 9 việc đứng nguyên `pending` tới hết run, tức nó **không** theo dõi
được agent nào làm xong gì. Đây là loại 2 mục "Phản biện Strix": chỗ nào một con số đến từ lời
khai của model thì nó không phải số đo, và ở đây Strix thậm chí không có con số.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from proxy.store import EvidenceStore
from tools.finding import PHUONG_THUC_GHI

# Hiệu số bao nhiêu điểm phần trăm thì gọi là "rõ rệt". Xem docstring của module.
NGUONG_DIEM = 15.0


class Muc8Error(Exception):
    """Dữ liệu đưa vào phép so của mục 8 không dùng được.

    Là một exception chứ một cờ trong kết quả: một run dở đi vào phép so sẽ cho ra một con số,
    và một con số thì được đọc. Chặn ở chỗ đọc dữ liệu là chỗ duy nhất không ai bỏ qua được.
    """


@dataclass(frozen=True, slots=True)
class SoDoMotRun:
    """Số đo của một run, cho mục kiểm chứng 8."""

    ten: str
    song_song: int
    so_finding: int
    # Theo nguyên văn: đọc từ `replay.json`.
    verified: int | None
    ap_dung_duoc: int | None
    # Số finding replay **không chạy được**, tức hạ tầng hỏng. Không vào mẫu số của
    # `ty_le_verified`, nhưng nó phải có mặt vì nó quyết định phép so có đứng được hay không.
    # Xem `ty_le_khong_chay_duoc`.
    khong_chay_duoc: int | None
    # Theo tinh thần: đọc từ `findings.json`.
    co_doi_chung: int
    co_khac_biet: int
    # Vân tay bản code của run, `None` với run chạy trước 05/10/2026.
    code_sha256: str | None = None
    # Mọi trường cấu hình mà hai run đem so **phải** trùng. Xem `khac_cau_hinh`.
    cau_hinh: dict[str, Any] = field(default_factory=dict)

    @property
    def ty_le_verified(self) -> float | None:
        """Tỷ lệ `verified` trên số finding replay **đo được**, tức `verified` cộng
        `khong_tai_hien`.

        Hai nhãn bị loại khỏi mẫu số, và cả hai vì cùng một lý do: chúng nói "replay không đo
        được finding này". `khong_ap_dung` vì lớp lỗ hổng không có cặp đối chứng theo thiết kế,
        `khong_chay_duoc` vì hạ tầng. Giữ nhãn thứ hai trong mẫu số làm một mục tiêu chập chờn
        hạ tỷ lệ xuống, tức mục 8 đọc một sự cố hạ tầng thành "song song làm hỏng đối chứng".
        """
        if self.verified is None or not self.ap_dung_duoc:
            return None
        return 100.0 * self.verified / self.ap_dung_duoc

    @property
    def ty_le_khong_chay_duoc(self) -> float | None:
        """Tỷ lệ finding mà replay **không chạy được**, trên tổng số finding.

        Mẫu số là **tổng**, khác `ty_le_verified`: câu hỏi ở đây là "bao nhiêu phần của run này
        không đo được", nên mọi finding đều phải trong mẫu số.
        """
        if self.khong_chay_duoc is None or not self.so_finding:
            return None
        return 100.0 * self.khong_chay_duoc / self.so_finding

    @property
    def ty_le_toan_ven(self) -> float:
        """Tỷ lệ cặp đối chứng **có khác biệt đo được** trên số cặp có đối chứng.

        Mẫu số là `co_doi_chung`, không phải `so_finding`: một finding lớp `INVENTORY` không có
        đối chứng theo thiết kế, nên để nó trong mẫu số làm tỷ lệ nói về thành phần lớp lỗ hổng
        của run chứ về chuyện song song.
        """
        if not self.co_doi_chung:
            return 0.0
        return 100.0 * self.co_khac_biet / self.co_doi_chung

    def to_dict(self) -> dict[str, Any]:
        return {
            "ten": self.ten,
            "song_song": self.song_song,
            "so_finding": self.so_finding,
            "verified": self.verified,
            "ap_dung_duoc": self.ap_dung_duoc,
            "khong_chay_duoc": self.khong_chay_duoc,
            "ty_le_verified": self.ty_le_verified,
            "ty_le_khong_chay_duoc": self.ty_le_khong_chay_duoc,
            "co_doi_chung": self.co_doi_chung,
            "co_khac_biet": self.co_khac_biet,
            "ty_le_toan_ven": self.ty_le_toan_ven,
        }


@dataclass(frozen=True, slots=True)
class KetQuaMuc8:
    song_song_1: SoDoMotRun
    song_song_n: SoDoMotRun
    # `True` khi cả hai run có `replay.json`, tức so được theo đúng câu chữ của plan.
    theo_nguyen_van: bool
    # `True` khi bản song song **tệ hơn** quá ngưỡng, tức cờ cảnh báo bật.
    canh_bao: bool
    # `False` khi tỷ lệ `khong_chay_duoc` của hai bên lệch quá ngưỡng, tức một bên có nhiều
    # finding không đo được hơn bên kia hẳn. Lúc đó hiệu số `verified` nói về sự cố hạ tầng
    # chứ về song song, và mục 8 **không tick được** dù cờ cảnh báo tắt.
    #
    # Tiêu chí này được viết ra **trước** khi thấy dữ liệu, trong mục `DECISIONS.md` ngày
    # 05/10/2026 về bốn chỗ `Connection refused`, nguyên văn: "nếu tỷ lệ `khong_chay_duoc` của
    # hai bên lệch nhau quá 15 điểm, thì nó không ảnh hưởng đều và phép so của mục 8 không đứng
    # được". Rồi dữ liệu thật vi phạm đúng nó: song song 4 ra 4 trên 12 bằng 33 phần trăm, song
    # song 1 ra 0 trên 8. Nên nó vào code thay vì nằm trong trí nhớ của tôi.
    so_sanh_dung_duoc: bool
    ly_do: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "song_song_1": self.song_song_1.to_dict(),
            "song_song_n": self.song_song_n.to_dict(),
            "theo_nguyen_van": self.theo_nguyen_van,
            "so_sanh_dung_duoc": self.so_sanh_dung_duoc,
            "nguong_diem": NGUONG_DIEM,
            "canh_bao": self.canh_bao,
            "ly_do": self.ly_do,
            "nguon": "may_do",
        }


# Trường của `meta` mà hai run đem so **phải** trùng. `docs/PLAN.md:520` nguyên văn đòi "chạy hai
# lần **cùng cấu hình**", và bản trước của `check_muc8.py` chỉ kiểm `max_concurrent_subagents`,
# tức nó kiểm **biến đang đo** mà không kiểm những thứ phải giữ nguyên.
#
# `max_concurrent_subagents` cố ý **không** ở đây: nó là biến duy nhất được phép khác.
TRUONG_PHAI_TRUNG = (
    "app",
    "config_name",
    "prompt_sha256",
    "task_sha256",
    "code_sha256",
    "max_turns",
    "max_requests",
    "max_tool_calls",
    "model",
    "skills",
    "verifier_replay",
    "tai_hien",
)


def khac_cau_hinh(mot: SoDoMotRun, nhieu: SoDoMotRun) -> list[str]:
    """Những trường cấu hình mà hai run **không** trùng. Rỗng nghĩa là so được.

    Vì sao bằng máy chứ bằng mắt: với ma trận 36 run thì không ai so tay 11 trường cho 18 cặp, và
    một cặp lệch một trường sẽ cho ra một hiệu số trông bình thường. Một lượt review context sạch
    ngày 05/10/2026 nêu chỗ thiếu này, và chính lượt đó so tay hai run của mục 8 rồi báo là khớp,
    tức công cụ thiếu đúng việc mà con người vừa phải làm thay.

    Hai `None` ở `code_sha256` tính là **trùng**: sáu run ngày 05/10/2026 chạy trước khi trường đó
    tồn tại, nên từ chối chúng là từ chối chính dữ liệu đã có. Nhưng lúc đó "cùng bản code" là một
    **khẳng định** chứ một số đo, và `check_muc8.py` nói ra điều đó.
    """
    lech: list[str] = []
    for ten in TRUONG_PHAI_TRUNG:
        a, b = mot.cau_hinh.get(ten), nhieu.cau_hinh.get(ten)
        if isinstance(a, list):
            a = tuple(a)
        if isinstance(b, list):
            b = tuple(b)
        if a != b:
            lech.append(f"{ten}: {a!r} so với {b!r}")
    return lech


def doc_so_do(run: Path) -> SoDoMotRun:
    """Đọc số đo của một run từ `run.json`, `findings.json` và `replay.json` nếu có.

    Ném `Muc8Error` khi run chưa kết thúc bình thường. Xem
    `tests/test_muc8.TestTuChoiRunDoDang` cho lý do, nó tốn một run để học.
    """
    meta = json.loads((run / "run.json").read_text(encoding="utf-8"))
    # **Chốt đầu tiên: run phải đã kết thúc bình thường.** Một run bị giết giữa đường để lại
    # `findings.json` có finding và `tool_calls.jsonl` có hàng trăm dòng, nên nó trông dùng được,
    # trong khi `stop_reason` đóng băng ở `dang_chay`. Đo trên `runs/20261005-r2-p1`: 10 finding,
    # 169 dòng sổ, `complete=false`.
    #
    # Và một run cạn trần cũng không so được: nó đã thấy ít hơn phần bề mặt nó đáng thấy, nên số
    # `verified` của nó không cùng loại với số của một run chạy hết.
    stop_reason = meta.get("stop_reason")
    if stop_reason != "done":
        raise Muc8Error(
            f"{run.name}: stop_reason={stop_reason!r}, khong phai 'done'. Mot run chua ket thuc "
            f"binh thuong khong la du lieu cua muc 8: so verified cua no la cua mot run bi cat "
            f"giua duong. Phai chay lai run nay truoc khi so."
        )
    findings = json.loads((run / "findings.json").read_text(encoding="utf-8"))

    # Method của từng `request_id`, đọc từ kho bằng chứng của chính run. Cần nó để biết một
    # finding là lớp **ghi** hay lớp **đọc**, và `findings.json` không mang method.
    #
    # **Thiếu kho thì không đoán**, xem `TestToanVenKhongNguocDauChoLopDoc`: finding trong
    # `findings.json` đã qua chốt chống bịa lúc nộp, nên mặc định đúng là tin chốt đó chứ dựng
    # lại một phép kiểm yếu hơn trên ít dữ liệu hơn.
    method_theo_id: dict[int, str] = {}
    p_evidence = run / "evidence.sqlite"
    if p_evidence.exists():
        with EvidenceStore.open(p_evidence) as kho:
            method_theo_id = {r.id: r.method.upper() for r in kho.requests()}

    co_doi_chung = 0
    co_khac_biet = 0
    for f in findings:
        ev = f.get("evidence") or {}
        if ev.get("control_request_id") is None:
            continue
        co_doi_chung += 1
        o = ev.get("observed") or {}
        # Ba trục, đúng ba trục của `Evidence.co_khac_biet_do_duoc`. Hai trục thì hai thân khác
        # nội dung mà cùng độ dài đếm là "không có khác biệt", xem `tools/finding.py:195-199`.
        khac_do_duoc = (
            o.get("status") != o.get("control_status")
            or o.get("body_bytes") != o.get("control_body_bytes")
            or o.get("van_tay_than") != o.get("control_van_tay_than")
        )
        # **Nửa thứ hai của luật, và bản đầu bỏ nó.** `tools/finding.py:295` nguyên văn: "lỗ hổng
        # **ghi** thì hiệu ứng nằm ở trạng thái máy chủ nên response của lần ghi không nói gì, còn
        # lỗ hổng **đọc** thì hiệu ứng **ở ngay trong response** nên hai response giống nhau là
        # bằng chứng". Bỏ nửa đó làm `ty_le_toan_ven` **ngược dấu** cho mọi lớp đọc, và đo được
        # trên `runs/20261005-r2-p4`: cả 4 cặp đối chứng là lớp đọc, cả 4 giống hệt nhau, nên bộ
        # so in `toan_ven=0.0%` trong khi `replay.json` gắn `verified` cho hai trong số đó.
        #
        # `PHUONG_THUC_GHI` **import** chứ chép lại, vì đây là lần thứ hai cùng một luật bị chép
        # rồi chép thiếu. Lần đầu ở `tools/finding.py` ngày 04/10/2026.
        rid = ev.get("request_id")
        method = method_theo_id.get(rid) if isinstance(rid, int) else None
        la_ghi = method is not None and method in PHUONG_THUC_GHI
        # Khe thứ ba, cũng của `tools/finding.py`: lần **đọc lại** chứng minh một lỗ hổng ghi.
        co_hieu_ung = ev.get("hieu_ung_request_id") is not None
        if khac_do_duoc or co_hieu_ung or not la_ghi:
            co_khac_biet += 1

    verified = ap_dung = khong_chay = None
    p_replay = run / "replay.json"
    if p_replay.exists():
        raw = json.loads(p_replay.read_text(encoding="utf-8"))
        # **Hai hình dạng, và bản đầu chỉ đọc một.** `agent/record.luu_replay` ghi một object
        # `{"nguon", "so_finding_da_gui_lai", "ket_qua": [...]}`, còn `scripts/chay_replay.py`
        # ghi thẳng một mảng. Bản đầu của hàm này giả định mảng, nên nó **ném** trên đúng file
        # mà đường chính sinh ra. Đo được 05/10/2026 trên `runs/20261005-r-p4`.
        rows = raw.get("ket_qua", []) if isinstance(raw, dict) else raw
        verified = sum(1 for r in rows if r.get("nhan") == "verified")
        khong_chay = sum(1 for r in rows if r.get("nhan") == "khong_chay_duoc")
        # **Mẫu số chỉ gồm `verified` cộng `khong_tai_hien`.** Bản đầu bỏ `khong_ap_dung` mà
        # giữ `khong_chay_duoc`, và đó là sai cùng một kiểu: cả hai nhãn đó nói "replay không
        # đo được finding này", một vì thiết kế của lớp lỗ hổng, một vì hạ tầng. Giữ
        # `khong_chay_duoc` trong mẫu số làm một mục tiêu chập chờn hạ tỷ lệ `verified` xuống,
        # tức mục 8 đọc một sự cố hạ tầng thành "song song làm hỏng đối chứng".
        #
        # Đo được trên `runs/20261005-r-p4`: 3 verified, 4 khong_chay_duoc, 5 khong_ap_dung.
        # Mẫu số cũ cho 3 trên 7 bằng 43 phần trăm, mẫu số đúng cho 3 trên 3 bằng 100.
        ap_dung = sum(1 for r in rows if r.get("nhan") in ("verified", "khong_tai_hien"))

    return SoDoMotRun(
        ten=run.name,
        song_song=int((meta.get("meta") or {}).get("max_concurrent_subagents", 0)),
        so_finding=len(findings),
        verified=verified,
        ap_dung_duoc=ap_dung,
        khong_chay_duoc=khong_chay,
        co_doi_chung=co_doi_chung,
        co_khac_biet=co_khac_biet,
        code_sha256=(meta.get("meta") or {}).get("code_sha256"),
        cau_hinh={k: (meta.get("meta") or {}).get(k) for k in TRUONG_PHAI_TRUNG},
    )


def so_hai_run(mot: SoDoMotRun, nhieu: SoDoMotRun) -> KetQuaMuc8:
    """So run song song 1 với run song song nhiều hơn 1.

    Chiều của phép so là một chiều: mục 8 hỏi bản **song song** có tệ hơn hay không. Bản song
    song **tốt hơn** không phải một cảnh báo, nó là nhiễu hoặc một kết quả dễ chịu, và gộp hai
    chiều vào một trị tuyệt đối làm cờ bật vì chuyện không ai lo.
    """
    theo_nguyen_van = mot.ty_le_verified is not None and nhieu.ty_le_verified is not None

    if theo_nguyen_van:
        a, b = mot.ty_le_verified, nhieu.ty_le_verified
        assert a is not None and b is not None
        hieu = a - b
        nhan = "verified"
    else:
        a, b = mot.ty_le_toan_ven, nhieu.ty_le_toan_ven
        hieu = a - b
        nhan = "toàn vẹn cặp đối chứng"

    # Phép so chỉ đứng được khi hai bên có **cùng mức đo được**. Xem
    # `KetQuaMuc8.so_sanh_dung_duoc`.
    kcd_mot, kcd_nhieu = mot.ty_le_khong_chay_duoc, nhieu.ty_le_khong_chay_duoc
    lech_kcd = abs(kcd_mot - kcd_nhieu) if kcd_mot is not None and kcd_nhieu is not None else 0.0
    so_sanh_dung_duoc = lech_kcd <= NGUONG_DIEM

    canh_bao = hieu > NGUONG_DIEM
    if canh_bao:
        ly_do = (
            f"bản song song {nhieu.song_song} có tỷ lệ {nhan} thấp hơn bản song song "
            f"{mot.song_song} tới {hieu:.1f} điểm ({b:.1f}% so với {a:.1f}%), vượt ngưỡng "
            f"{NGUONG_DIEM:.0f} điểm. Agent có thể đang giẫm chân nhau. **Chưa kết luận được từ "
            f"n=1 mỗi bên**: chạy thêm lần lặp trước khi hạ số song song"
        )
    elif hieu < -NGUONG_DIEM:
        # Bản song song **tốt hơn** quá ngưỡng. Không phải cảnh báo, nhưng cũng không được nói
        # là "trong ngưỡng": bản đầu in đúng câu đó cho một hiệu số -33,3 điểm, và nó đọc thành
        # hai bên gần nhau trong khi chúng cách nhau xa.
        ly_do = (
            f"bản song song {nhieu.song_song} có tỷ lệ {nhan} **cao hơn** bản song song "
            f"{mot.song_song} tới {-hieu:.1f} điểm ({b:.1f}% so với {a:.1f}%). Không phải một "
            f"cảnh báo, vì mục 8 hỏi bản song song có **tệ hơn** hay không"
        )
    else:
        ly_do = (
            f"tỷ lệ {nhan} của hai bên lệch {hieu:+.1f} điểm ({b:.1f}% ở song song "
            f"{nhieu.song_song}, {a:.1f}% ở song song {mot.song_song}), trong ngưỡng "
            f"{NGUONG_DIEM:.0f} điểm. Không có dấu hiệu song song làm hỏng đối chứng"
        )
    if not so_sanh_dung_duoc:
        ly_do += (
            f". **Nhưng phép so KHÔNG đứng được**: tỷ lệ `khong_chay_duoc` của hai bên lệch "
            f"{lech_kcd:.1f} điểm ({kcd_nhieu:.1f}% ở song song {nhieu.song_song}, "
            f"{kcd_mot:.1f}% ở song song {mot.song_song}), vượt ngưỡng {NGUONG_DIEM:.0f}. Một "
            f"bên có nhiều finding không đo được hơn bên kia hẳn, nên hiệu số ở trên nói về sự "
            f"cố hạ tầng chứ về song song. Mục 8 **chưa tick được**: truy nguyên nhân rồi chạy "
            f"lại cả hai bên"
        )
    if not theo_nguyen_van:
        ly_do += (
            ". **Đo theo tinh thần, không theo nguyên văn**: thiếu `replay.json` nên không có "
            "nhãn `verified` để so. Chạy lại cả hai run với cờ `--replay` để tick mục 8"
        )
    return KetQuaMuc8(
        song_song_1=mot,
        song_song_n=nhieu,
        theo_nguyen_van=theo_nguyen_van,
        canh_bao=canh_bao,
        so_sanh_dung_duoc=so_sanh_dung_duoc,
        ly_do=ly_do,
    )
