"""Kho bằng chứng, một file SQLite cho mỗi run.

Đặt ở proxy chứ không đặt ở tool là một quyết định của `docs/PLAN.md` chặng 1: agent gửi
bằng tool hay gửi bằng `curl` trong shell đều rơi vào cùng một log với cùng một dãy id,
nên câu hỏi "request này đi đường nào" biến mất.

Request và response có id riêng, đúng hình dạng mà trường `evidence` của finding đòi:
`{request_id, response_id, control_request_id, control_response_id, differential}`.
Code tra ngược được từng id, và đó là thứ chặn việc model bịa bằng chứng.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

from proxy.policy import TIER_TARGET

Headers = list[tuple[str, str]]

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL    NOT NULL,
    method       TEXT    NOT NULL,
    url          TEXT    NOT NULL,
    host         TEXT    NOT NULL,
    port         INTEGER NOT NULL,
    path         TEXT    NOT NULL,
    identity     TEXT,
    headers      TEXT    NOT NULL,
    body         BLOB,
    source       TEXT    NOT NULL DEFAULT 'unknown',
    -- Bậc phạm vi: 'target' là host kiểm thử, 'reference' là host chỉ đọc tài liệu.
    -- Ngân sách chỉ đếm bậc target, và `tools/finding.py` chỉ nhận bằng chứng từ bậc
    -- target. Xem mục 27 của docs/DIVERGENCE.md.
    tier         TEXT    NOT NULL DEFAULT 'target',
    blocked      INTEGER NOT NULL DEFAULT 0,
    block_reason TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS responses (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    ts         REAL    NOT NULL,
    status     INTEGER NOT NULL,
    headers    TEXT    NOT NULL,
    body       BLOB
);

-- **Kết cục của một lần gửi KHÔNG có response.** Thêm 11/10/2026.
--
-- Vì sao nó phải tồn tại, đo được: một email 298 ký tự làm VAmPI ngừng trả lời, trần của
-- `tools/http.py` là 20 giây, nên kho ghi một dòng `requests` mà **không** có dòng `responses`.
-- Trước bảng này, "thiếu dòng response" đọc được thành ba chuyện khác nhau: mục tiêu treo, proxy
-- chết, hay tiến trình bị giết. Và `tools/finding.py` đòi `response_id` bắt buộc, nên quan sát
-- trực tiếp nhất của một lỗ hổng cạn tài nguyên **không nộp được**.
--
-- Bảng riêng chứ một cột của `requests`: `executescript(SCHEMA)` chạy mỗi lần `open()` nên
-- `CREATE TABLE IF NOT EXISTS` cộng thêm được vào kho cũ, còn một cột mới thì không.
CREATE TABLE IF NOT EXISTS ket_cuc (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    ts         REAL    NOT NULL,
    -- 'timeout' là mục tiêu không trả lời trong trần, 'loi' là mọi kết cục khác.
    loai       TEXT    NOT NULL,
    chi_tiet   TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_ket_cuc_request ON ket_cuc(request_id);

-- **Request rơi vào rào chắn phá huỷ.** Thêm 29/11/2026, `proxy/pha_huy.py`. Bảng riêng vì cùng
-- lý do với `ket_cuc`: `CREATE TABLE IF NOT EXISTS` cộng được vào kho cũ. `quyet_dinh` là
-- `ghi_nhan`, `chan`, hoặc `cho_qua_tu_tao`.
CREATE TABLE IF NOT EXISTS pha_huy (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id INTEGER NOT NULL REFERENCES requests(id),
    ly_do      TEXT    NOT NULL,
    quyet_dinh TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_responses_request ON responses(request_id);
CREATE INDEX IF NOT EXISTS idx_requests_source   ON requests(source);
CREATE INDEX IF NOT EXISTS idx_requests_tier     ON requests(tier);
"""


@dataclass(frozen=True, slots=True)
class RequestRow:
    id: int
    ts: float
    method: str
    url: str
    host: str
    port: int
    path: str
    identity: str | None
    headers: Headers
    body: bytes
    source: str
    tier: str
    blocked: bool
    block_reason: str


@dataclass(frozen=True, slots=True)
class KetCucRow:
    """Một lần gửi kết thúc **không có response**. Xem bảng `ket_cuc` trong `SCHEMA`."""

    id: int
    request_id: int
    ts: float
    loai: str
    chi_tiet: str

    @property
    def la_timeout(self) -> bool:
        return self.loai == "timeout"


@dataclass(frozen=True, slots=True)
class ResponseRow:
    id: int
    request_id: int
    ts: float
    status: int
    headers: Headers
    body: bytes


class EvidenceStore:
    """Kho bằng chứng của một run. **Dùng được từ nhiều thread.**

    Vì sao cần, ghi ngày 01/10/2026: run thật đầu tiên bằng backend `agent_sdk` chết ngay lời gọi
    tool đầu với `ProgrammingError: SQLite objects created in a thread can only be used in that
    same thread`. SDK chạy vòng lặp của nó trên thread khác thread đã mở kho, còn backend
    `scripted` thì gọi tool trên chính thread đó, nên `make check-run` xanh suốt mà không bắt
    được. Xem mục `[VỠ]` ngày 01/10/2026 trong `DECISIONS.md`.

    Hai nửa của cách sửa, cần cả hai:

    - `check_same_thread=False` lúc `connect`, để `sqlite3` thôi từ chối
    - một `RLock` quanh mọi lời gọi tới `self._conn`, vì bỏ rào của `sqlite3` thì phải tự dựng
      rào. `RLock` chứ không `Lock`, để một phương thức gọi phương thức khác không tự khoá mình
    """

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._khoa = threading.RLock()

    @classmethod
    @contextmanager
    def open(cls, path: str | Path) -> Iterator[Self]:
        conn = sqlite3.connect(str(path), check_same_thread=False)
        try:
            # Khoá ngoại phải bật tường minh, SQLite mặc định tắt. Không bật thì response
            # trỏ tới request không tồn tại vẫn ghi được, và bằng chứng mất giá trị.
            conn.execute("PRAGMA foreign_keys = ON")
            # WAL cho phép tiến trình agent đọc trong khi mitmdump đang ghi. Không có nó,
            # model nộp finding đúng lúc proxy commit sẽ nhận "database is locked" và một
            # finding hợp lệ bị đánh trượt.
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA busy_timeout = 5000")
            # Mỗi dòng là một commit trên event loop của mitmproxy. NORMAL bỏ fsync mỗi
            # commit, đổi lại có thể mất vài dòng cuối nếu máy mất điện. Với kho bằng
            # chứng của một run thì đánh đổi đó đúng chiều.
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript(SCHEMA)
            conn.commit()
            yield cls(conn)
            conn.commit()
        finally:
            # **Gộp WAL vào file chính trước khi đóng.** Thiếu bước này thì một thư mục run chép
            # đi mà bỏ `evidence.sqlite-wal` **mất dòng im lặng**, và nó không báo lỗi gì: đọc file
            # chính một mình chỉ cho phần đã gộp.
            #
            # Đo được 06/10/2026, một lượt rút tài liệu Strix nêu cơ chế và tôi đo trên hiện vật:
            # WAL của một run **đang chạy** là **1,6 MB**, tức một run bị chép hoặc lưu trữ giữa
            # lúc chạy sẽ thiếu đúng phần đó. Các run đã xong trước đó thì 0 byte, nên chỗ này là
            # một hàng rào chứ một chỗ đã mất dữ liệu.
            #
            # `TRUNCATE` chứ `PASSIVE`: nó đưa file `-wal` về 0 byte nên thư mục run **tự chứa**,
            # và nếu có người chép thiếu thì không còn gì để thiếu. Bọc `try` vì một kho chỉ đọc
            # hoặc đang bị tiến trình khác giữ thì không gộp được, và lúc đó mất một lần gộp vẫn
            # tốt hơn ném từ trong `finally`.
            with contextlib.suppress(sqlite3.Error):
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.close()

    def record_request(
        self,
        *,
        method: str,
        url: str,
        host: str,
        port: int,
        path: str,
        identity: str | None,
        headers: Sequence[tuple[str, str]],
        body: bytes,
        source: str = "unknown",
        tier: str = "target",
        blocked: bool = False,
        block_reason: str = "",
    ) -> int:
        with self._khoa:
            cur = self._conn.execute(
                "INSERT INTO requests"
                " (ts, method, url, host, port, path, identity, headers, body,"
                "  source, tier, blocked, block_reason)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    time.time(),
                    _safe(method),
                    _safe(url),
                    _safe(host),
                    port,
                    _safe(path),
                    identity,
                    _dump(headers),
                    body,
                    source,
                    tier,
                    int(blocked),
                    block_reason,
                ),
            )
            self._conn.commit()
            return _row_id(cur.lastrowid, "request")

    def record_response(
        self,
        *,
        request_id: int,
        status: int,
        headers: Sequence[tuple[str, str]],
        body: bytes,
    ) -> int:
        with self._khoa:
            cur = self._conn.execute(
                "INSERT INTO responses (request_id, ts, status, headers, body) VALUES (?,?,?,?,?)",
                (request_id, time.time(), status, _dump(headers), body),
            )
            self._conn.commit()
            return _row_id(cur.lastrowid, "response")

    def record_ket_cuc(self, *, request_id: int, loai: str, chi_tiet: str = "") -> int:
        """Ghi kết cục của một lần gửi **không có response**.

        Gọi từ hook `error` của addon. Không ném khi `request_id` không tồn tại: khoá ngoại đã
        bật nên SQLite tự từ chối, và addon bọc `try` quanh mọi lời gọi ghi.
        """
        with self._khoa:
            cur = self._conn.execute(
                "INSERT INTO ket_cuc (request_id, ts, loai, chi_tiet) VALUES (?,?,?,?)",
                (request_id, time.time(), loai, chi_tiet),
            )
            self._conn.commit()
            return _row_id(cur.lastrowid, "ket_cuc")

    # tra cứu

    def record_pha_huy(self, *, request_id: int, ly_do: str, quyet_dinh: str) -> int:
        """Ghi một request đã rơi vào rào chắn phá huỷ, kèm quyết định của rào chắn."""
        with self._khoa:
            cur = self._conn.execute(
                "INSERT INTO pha_huy (request_id, ly_do, quyet_dinh) VALUES (?,?,?)",
                (request_id, ly_do, quyet_dinh),
            )
            self._conn.commit()
            return _row_id(cur.lastrowid, "pha_huy")

    def pha_huy_rows(self) -> list[tuple[int, str, str]]:
        """`(request_id, ly_do, quyet_dinh)` theo thứ tự ghi."""
        with self._khoa:
            rows = self._conn.execute(
                "SELECT request_id, ly_do, quyet_dinh FROM pha_huy ORDER BY id"
            ).fetchall()
        return [(int(a), str(b), str(c)) for a, b, c in rows]

    def than_ghi_thanh_cong(self) -> list[bytes | None]:
        """Thân request và response của mọi lần ghi thành công tới mục tiêu.

        Nguồn của ngoại lệ "đối tượng do chính lần chạy tạo" trong `proxy/pha_huy.py`. Bỏ nguồn
        `infra`, vì đăng nhập của harness không tạo đối tượng nào.
        """
        with self._khoa:
            rows = self._conn.execute(
                "SELECT r.body, s.body FROM requests r JOIN responses s ON s.request_id = r.id "
                "WHERE r.method IN ('POST', 'PUT', 'PATCH') AND r.blocked = 0 "
                "AND r.tier = 'target' AND r.source != 'infra' "
                "AND s.status BETWEEN 200 AND 299"
            ).fetchall()
        ra: list[bytes | None] = []
        for a, b in rows:
            ra += [a, b]
        return ra

    def tac_dung_phu(self) -> list[dict[str, Any]]:
        """Sổ tác dụng phụ: mỗi request có thể đã đổi dữ liệu của mục tiêu, kèm số thứ tự.

        Gồm (1) mọi request ghi `POST`, `PUT`, `PATCH`, `DELETE` tới mục tiêu được nhận với mã 2xx,
        và (2) mọi request rơi vào rào chắn phá huỷ mà không bị chặn, kể cả `GET`, ví dụ
        `GET /createdb` của VAmPI. Bỏ nguồn `infra`. Người học chốt 29/11/2026, mục 407: không tự
        dọn, chỉ ghi nhận thành danh sách có bằng chứng tương ứng.
        """
        with self._khoa:
            rows = self._conn.execute(
                "SELECT r.id, r.method, r.path, s.status, COALESCE(r.identity, 'anonymous'), "
                "r.source, p.ly_do FROM requests r "
                "JOIN responses s ON s.request_id = r.id "
                "LEFT JOIN pha_huy p ON p.request_id = r.id "
                "WHERE r.tier = 'target' AND r.source != 'infra' AND r.blocked = 0 AND ("
                "  (r.method IN ('POST', 'PUT', 'PATCH', 'DELETE') "
                "   AND s.status BETWEEN 200 AND 299) "
                "  OR p.request_id IS NOT NULL) "
                "ORDER BY r.id"
            ).fetchall()
        return [
            {
                "request_id": int(rid),
                "method": str(m),
                "path": str(pth),
                "status": int(st),
                "identity": str(dt),
                "source": str(src),
                "pha_huy": (str(ld) if ld is not None else None),
            }
            for rid, m, pth, st, dt, src, ld in rows
        ]

    def ket_cuc_cua(self, request_id: int) -> KetCucRow | None:
        """Kết cục đã ghi của một request, `None` khi request đó có response bình thường."""
        with self._khoa:
            row = self._conn.execute(
                "SELECT id, request_id, ts, loai, chi_tiet FROM ket_cuc "
                "WHERE request_id = ? ORDER BY id DESC LIMIT 1",
                (request_id,),
            ).fetchone()
        return None if row is None else KetCucRow(*row)

    def request_timeout(self, *, gioi_han: int = 20) -> list[tuple[int, str, str, float]]:
        """Các request mang kết cục `timeout`, mới nhất trước, kèm (id, method, path, ts).

        Đây là đường **duy nhất** để agent lấy được `request_id` của một lần gửi đã treo: id đó
        về qua header của response, mà một lần treo thì không có response. Xem
        `agent/tools.py` tool `evidence_timeout`.
        """
        with self._khoa:
            rows = self._conn.execute(
                "SELECT r.id, r.method, r.path, k.ts FROM ket_cuc k "
                "JOIN requests r ON r.id = k.request_id "
                "WHERE k.loai = 'timeout' ORDER BY k.id DESC LIMIT ?",
                (max(1, gioi_han),),
            ).fetchall()
        return [(int(a), str(b), str(c), float(d)) for a, b, c, d in rows]

    def has_request(self, request_id: int) -> bool:
        with self._khoa:
            row = self._conn.execute(
                "SELECT 1 FROM requests WHERE id = ?", (request_id,)
            ).fetchone()
        return row is not None

    # Danh sách cột của bảng `requests`, dùng chung cho `get_request` và `requests()`.
    #
    # Một chỗ chứ hai: hai bản sao của cùng 14 cột nghĩa là thêm một cột thì phải sửa hai nơi,
    # và nơi quên sẽ đọc lệch chỉ số. Một lượt review context sạch ngày 04/10/2026 nêu đúng
    # chỗ này ngay khi `requests()` vừa ra đời.
    _COT_REQUEST = (
        "id, ts, method, url, host, port, path, identity, headers, body,"
        " source, tier, blocked, block_reason"
    )

    @staticmethod
    def _request_row(row: tuple[Any, ...]) -> RequestRow:
        return RequestRow(
            id=row[0],
            ts=row[1],
            method=row[2],
            url=row[3],
            host=row[4],
            port=row[5],
            path=row[6],
            identity=row[7],
            headers=_load(row[8]),
            body=bytes(row[9] or b""),
            source=row[10],
            tier=row[11],
            blocked=bool(row[12]),
            block_reason=row[13],
        )

    def get_request(self, request_id: int) -> RequestRow | None:
        with self._khoa:
            row = self._conn.execute(
                f"SELECT {self._COT_REQUEST} FROM requests WHERE id = ?",
                (request_id,),
            ).fetchone()
        return None if row is None else self._request_row(row)

    def requests(self) -> list[RequestRow]:
        """Mọi request trong kho, theo thứ tự ghi.

        Thêm 04/10/2026 cho `eval/do_phu.py`: ma trận độ phủ phải duyệt từng request để khớp
        nó với một operation của đặc tả, mà `count_requests` chỉ đếm theo điều kiện có sẵn và
        không có điều kiện nào là "khớp mẫu đường dẫn".

        Trả về **list chứ generator**, và đó là một lựa chọn chứ sơ suất: con trỏ sqlite giữ
        khoá đọc trong suốt vòng lặp, nên một generator để người gọi dừng giữa chừng sẽ giữ
        khoá đó vô hạn định. Một run đo lớn nhất tới nay có **166** dòng trong bảng `requests`,
        nên nạp hết vào bộ nhớ không phải chuyện phải cân nhắc. Con số 162 mà bản đầu của
        docstring này ghi là số request **không phải `infra`**, tức một con số khác, và
        `requests()` nạp cả 166. Nếu về sau có run hàng chục nghìn request thì chỗ
        này đổi sang phân trang theo `id`, chứ **không** đổi sang generator.
        """
        with self._khoa:
            rows = self._conn.execute(
                f"SELECT {self._COT_REQUEST} FROM requests ORDER BY id"
            ).fetchall()
        return [self._request_row(r) for r in rows]

    def get_response(self, response_id: int) -> ResponseRow | None:
        with self._khoa:
            row = self._conn.execute(
                "SELECT id, request_id, ts, status, headers, body FROM responses WHERE id = ?",
                (response_id,),
            ).fetchone()
        return _response_row(row)

    def response_of(self, request_id: int) -> ResponseRow | None:
        """Response đầu tiên của một request, hoặc None nếu request chưa có response."""
        with self._khoa:
            row = self._conn.execute(
                "SELECT id, request_id, ts, status, headers, body FROM responses"
                " WHERE request_id = ? ORDER BY id LIMIT 1",
                (request_id,),
            ).fetchone()
        return _response_row(row)

    # đếm

    def dem_status_bac_muc_tieu(self, exclude_source: str, tier: str) -> list[tuple[int, int]]:
        """Số response theo mã trạng thái, chỉ bậc mục tiêu, bỏ hạ tầng.

        Tách thành một phương thức chứ một truy vấn ngoài lớp, vì mọi lời gọi tới `self._conn` phải
        đi qua `self._khoa`: `check_same_thread=False` đã bỏ rào của `sqlite3` nên lớp này tự dựng
        rào. Xem docstring của lớp.
        """
        with self._khoa:
            return [
                (int(ma), int(n))
                for ma, n in self._conn.execute(
                    "SELECT res.status, COUNT(*) FROM responses res "
                    "JOIN requests req ON req.id = res.request_id "
                    # `req.blocked = 0`: 403 do **chính proxy** sinh ra không phải response của
                    # mục tiêu, nên nó không được vào mẫu số. Dòng `S-31`, một lượt review context
                    # sạch ngày 06/10/2026 tìm ra: `proxy/addon.py` gán `flow.response = 403` khi
                    # chặn một request ở bậc mục tiêu, và hook `response` ghi nó như mọi response
                    # khác. Nên nó pha loãng `ty_le_404`, tức đúng con số mà hàm này tồn tại để đo.
                    #
                    # Chưa nổ: đo được **2** dòng `blocked=1` trong toàn bộ `runs/`, cả hai ở
                    # `tier=reference` nên đã bị lọc sẵn. Nhưng đường này **đã xảy ra thật** một
                    # lần, `proxy/addon.py` tự ghi "proxy chặn chính agent của mình bằng 403" sau
                    # một vòng làm mới token.
                    "WHERE req.source != ? AND req.tier = ? AND req.blocked = 0 GROUP BY 1",
                    (exclude_source, tier),
                ).fetchall()
            ]

    def count_requests(
        self,
        source: str | None = None,
        exclude_source: str | None = None,
        tier: str | None = None,
        path: str | None = None,
    ) -> int:
        """Đếm mọi lần agent thử gửi, kể cả lần bị chặn. Bị chặn cũng là một hành vi.

        `path` lọc theo đúng một đường dẫn. Thêm 30/09/2026 cho đúng một câu hỏi mà `PROGRESS.md`
        hoãn: **agent có gọi `GET /` của VAmPI để biết mình đang ở bản nào hay không.** VAmPI trả
        `{"vulnerable": 1}` hoặc `0` ở đường dẫn gốc, tức nó **nói thẳng** nó là bản nào, xem mục
        `[VỠ]` ngày 30/09/2026 trong `DECISIONS.md`.

        Vì sao con số đó đáng đo chứ không chỉ đáng biết: nếu agent đọc cờ đó rồi đổi cách làm, ví
        dụ
        thấy `0` thì báo ít finding hơn, thì **tỷ lệ cảnh báo sai trên bản đã vá không còn đo được
        gì**, vì nó lẫn "agent không tìm ra" với "agent biết không nên tìm". Đó là một biến gây
        nhiễu
        nằm ngay trong mục tiêu, và chỉ đếm được bằng cách này.

        `exclude_source` dùng cho ngân sách: trần tính theo request **dò**, nên request hạ
        tầng (đăng nhập, làm mới token) không được tính vào. Không loại trừ thì cấu hình có
        nhiều danh tính bắt đầu run với ít ngân sách hơn cấu hình khuyết danh, và hiệu số
        giữa hai cấu hình lẫn cả chênh lệch ngân sách vào trong.

        `tier` cũng dùng cho ngân sách, và cùng một lý do. Request đọc tài liệu hay tra CVE
        đi tới host bậc `reference`, và chúng không được ăn vào trần, nếu không thì hai cấu
        hình khác nhau chỉ vì một bên tình cờ đọc nhiều tài liệu hơn. Xem mục 27 của
        `docs/DIVERGENCE.md`.
        """
        dieu_kien: list[str] = []
        tham_so: list[object] = []
        if source is not None:
            dieu_kien.append("source = ?")
            tham_so.append(source)
        if exclude_source is not None:
            dieu_kien.append("source != ?")
            tham_so.append(exclude_source)
        if tier is not None:
            dieu_kien.append("tier = ?")
            tham_so.append(tier)
        if path is not None:
            dieu_kien.append("path = ?")
            tham_so.append(path)
        cau = "SELECT COUNT(*) FROM requests"
        if dieu_kien:
            cau += " WHERE " + " AND ".join(dieu_kien)
        with self._khoa:
            row = self._conn.execute(cau, tuple(tham_so)).fetchone()
        return int(row[0])

    def count_blocked(self) -> int:
        with self._khoa:
            row = self._conn.execute("SELECT COUNT(*) FROM requests WHERE blocked = 1").fetchone()
        return int(row[0])


def _response_row(row: tuple[Any, ...] | None) -> ResponseRow | None:
    if row is None:
        return None
    return ResponseRow(
        id=int(row[0]),
        request_id=int(row[1]),
        ts=float(row[2]),
        status=int(row[3]),
        headers=_load(str(row[4])),
        body=bytes(row[5] or b""),
    )


def _row_id(lastrowid: int | None, cai_gi: str) -> int:
    """Không bao giờ trả id 0.

    Id 0 đi tiếp được qua mọi phép kiểm `is None` rồi vỡ ở chỗ khác, xa chỗ gây ra nó.
    """
    if not lastrowid:
        raise sqlite3.DatabaseError(f"SQLite không cấp id cho dòng {cai_gi} vừa ghi")
    return int(lastrowid)


def _safe(text: str) -> str:
    """Bỏ các ký tự surrogate lẻ trước khi đưa vào SQLite.

    mitmproxy giải header bằng `surrogateescape`, nên một byte header không phải UTF-8 cho
    ra ký tự surrogate lẻ. SQLite bind chuỗi đó thì ném `UnicodeEncodeError`, mà exception
    ném ra từ trong hook của addon bị mitmproxy nuốt, ghi log rồi đi tiếp. Hậu quả kép:
    dòng bằng chứng biến mất, **và** lệnh chặn ở ngay sau đó không bao giờ chạy, nên một
    request đáng lẽ bị chặn lại đi thẳng ra ngoài. Một header rác là đủ để mở đường.
    """
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def _dump(headers: Sequence[tuple[str, str]]) -> str:
    """Ghi header thành danh sách cặp chứ không thành dict.

    HTTP cho phép trùng tên header, ví dụ nhiều dòng `Set-Cookie`. Dùng dict là mất bớt,
    mà mất bớt ở kho bằng chứng thì không sửa lại được.
    """
    return json.dumps([[_safe(k), _safe(v)] for k, v in headers], ensure_ascii=False)


def _load(raw: str) -> Headers:
    return [(k, v) for k, v in json.loads(raw)]


def phan_bo_status(
    kho: EvidenceStore, exclude_source: str = "infra", tier: str = TIER_TARGET
) -> dict[str, Any]:
    r"""Phân bố mã trạng thái của traffic tới **mục tiêu**, bỏ hạ tầng và bỏ bậc tham khảo.

    Dòng `Q-14` của `docs/SOAT_STRIX.md`, nguồn `STRIX_EXTERNAL.md:164`: tỷ lệ 404 là con số **duy
    nhất** nói đặc tả đầu vào có đang làm việc hay không. Đầu vào bắt buộc của đồ án là OpenAPI
    3.x, nên nếu agent dò ra toàn 404 thì nó đang đoán đường dẫn chứ đọc đặc tả, và mọi con số độ
    phủ sau đó nói về một thứ khác.

    Đo trên 16 run thật ngày 06/10/2026: tỷ lệ 404 chạy từ **2,0 tới 10,1 phần trăm**, tức đặc tả
    **đang** làm việc. Nhưng cùng lượt đo lộ ra một con số không ai nhìn: trên crAPI có **88 tới
    109** response 5xx trên khoảng 360 tới 412 request, tức khoảng một phần tư, còn VAmPI và
    expensr thì 1 tới 7. Con số 5xx đi hai chiều và bộ chấm không phân biệt được: `Q-02` đã đo rằng
    11 trên 16 finding dựng trên 5xx là **đúng**, nhưng một phần tư traffic ra 5xx cũng có thể là
    mục tiêu **đang hỏng**, và lúc đó mọi phép thử đo một app đã sập chứ một app có lỗ hổng.

    `ty_le_404` là `None` khi không có response nào, không phải `0.0`: "đo được và bằng 0" khác
    "không đo được". Cùng kỷ luật với `do_lech_chuan=None` khi n=1 và `Usage.han_muc={}`.

    Loại hạ tầng và bậc tham khảo vì chúng không thuộc mẫu số của mục 5.2, đúng như
    `Usage.requests` đã làm.

    **Tra Strix trước khi viết, kết luận là KHÔNG CÓ GÌ ĐỂ CHÉP.** Lệnh tái lập được:

        grep -rln 'status.*count\|status_code.*group\|by_status' vendor/strix/strix/report/

    ra **0 file**. Strix không tổng hợp phân bố mã trạng thái ở đâu, và lý do hợp với loại 1 mục
    "Phản biện Strix" của `CLAUDE.md`: nó là tool chạy trên mục tiêu của khách nên nó không có đặc
    tả đầu vào để đối chiếu, mà tỷ lệ 404 chỉ có nghĩa khi **có** một đặc tả nói đường dẫn nào tồn
    tại. Đây là một con số mà đồ án cần và Strix không cần.
    """
    rows = kho.dem_status_bac_muc_tieu(exclude_source, tier)
    theo_ma = {str(int(ma)): int(n) for ma, n in rows}
    tong = sum(theo_ma.values())
    so_404 = theo_ma.get("404", 0)
    return {
        "theo_ma": theo_ma,
        "tong": tong,
        "ty_le_404": (so_404 / tong) if tong else None,
        "so_5xx": sum(n for ma, n in theo_ma.items() if ma.isdigit() and int(ma) >= 500),
    }
