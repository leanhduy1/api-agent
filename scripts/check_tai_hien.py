#!/usr/bin/env python3
"""Mục kiểm chứng 11 chạy thật: `poc/<id>.sh` của một run, trên lab đang lên.

    python scripts/check_tai_hien.py runs/muc9b-da-sua --config configs/vampi.yaml

`make check` **không** chạy file này: nó cần một lab đang chạy và nó gửi request thật. Chạy
bằng `make check-tai-hien`. Output là hiện vật, dán vào `docs/DIVERGENCE.md`.

**Nó gửi request thật, và một phần trong đó là request ghi.** `poc/<id>.sh` của một lỗ hổng ghi
thực hiện lại chính thao tác ghi đó, nên chạy file này **làm bẩn lab**. Dựng lại bằng
`./scripts/dung_lai_moi_truong.sh <app>` sau khi chạy. Không tốn hạn mức model: không có lượt
model nào ở đây, chỉ `bash` và `curl`.

**Ba chỗ nó khác `tools/replay.py`**, và cả ba là lý do nó tồn tại:

1. Nó chạy đúng **artifact** mà `docs/PLAN.md:513` gọi tên, tức file `.sh`, không phải một
   đường gửi lại khác đi qua `HttpClient`
2. Nó đi **ngoài** chokepoint. Request của nó **không** vào `evidence.sqlite` và **không** đếm
   vào `usage.requests`, và đó là cố ý: mục 11 mô tả một người tái hiện bằng tay sau khi run
   đã xong. Nói ra ở đây để sau này không ai đọc chênh lệch giữa hai con số thành một bug
3. Nó lấy **token mới** bằng cách đăng nhập lại, vì `poc/<id>.sh` cố ý không nhúng token. Token
   của run cũ trong `identities.json` đã hết hạn, đo được: `runs/muc9b-da-sua/identities.json`
   mang `exp` của 01/10/2026

**Chạy nhiều finding trên MỘT trạng thái lab là sai, và `--dung-lai` là chỗ chữa.** Một lượt
review context sạch ngày 05/10/2026 đo được hai ca trong `runs/muc9b-da-sua`:

- `F-77cf3716` và `F-c6002cb9` đều trên `api_views.users.register_user`. Gửi lại POST register
  với cùng username thì lab trả "already exists" chứ không trả 200 như lúc nộp, tức `lech` vì
  một chuyện không nói gì về finding
- `F-26400026` là `GET /createdb`, và nó **xoá sạch rồi dựng lại** database. Nó đang nằm cuối
  `findings.json` nên chưa nổ, nhưng thứ tự đó không có gì bảo đảm

Nên PoC **không idempotent** là chuyện bình thường, không phải ngoại lệ: một lỗ hổng ghi thì PoC
của nó ghi. Có `--dung-lai` thì mỗi finding chạy trên một trạng thái sạch. Không có nó thì file
này chỉ nên chạy với `--finding`, và `check_run_e2e.sh` đúng là ca đó, nó có 1 finding.

**Đăng nhập không qua proxy.** `tools/identity.IdentityManager` nhận `sender` từ ngoài, nên ở
đây nó dùng một `sender` gọi thẳng. Đi qua proxy thì lượt đăng nhập vào kho bằng chứng của run
cũ và đẩy lệch mọi `request_id`, đúng cái bẫy mà `CLAUDE.md` đã ghi về phép dò sẵn sàng của
Strix.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.runner import RunConfig  # noqa: E402
from eval.tai_hien import (  # noqa: E402
    KHONG_CHAY_DUOC,
    KHOP,
    LECH,
    tai_hien_finding,
    ten_bien_token,
)
from proxy.store import EvidenceStore  # noqa: E402
from tools.finding import Evidence, Finding, Observed  # noqa: E402
from tools.identity import (  # noqa: E402
    HttpReply,
    IdentityManager,
    cookie_cua,
    identities_from_dict,
    token_tu_run,
)

TRAN_GIAY = 60

# Nguồn token, và mặc định **không** phải đăng nhập lại.
#
# Lý do đo được ngày 05/10/2026 khi lần đầu chạy file này trên `runs/check-run-e2e`: kịch bản
# của pha một là một BOLA **ghi**, nó đổi mật khẩu của `name2` thành `doi-boi-name1`. Nên sau
# run, đăng nhập `name2` bằng `pass2` ra `Connection refused`, không, ra 401, và nhãn thành
# `khong_chay_duoc` cho một finding hoàn toàn tái hiện được.
#
# Một người tái hiện bằng tay thì có **cả thư mục run**, trong đó có `identities.json`. Đó là
# đúng thứ họ sẽ dùng, và nó còn hiệu lực nếu tái hiện ngay sau run: `configs/vampi.yaml` dựng
# container với `tokentimetolive=3600`. Nên thứ tự đúng là token đã ghi trước, đăng nhập sau.
TU_DONG = "tu-dong"
TU_RUN = "ghi"
DANG_NHAP_LAI = "dang-nhap"


def _finding_tu_dict(d: dict[str, Any]) -> Finding:
    """Dựng lại `Finding` từ `findings.json`.

    Chỉ dựng những trường mà mục 11 cần. `Finding` là `frozen` nên không có đường nào sửa nó
    sau đó, và một trường thiếu sẽ hỏng ngay ở đây chứ không hỏng ở giữa phép so.
    """
    e = d["evidence"]
    o = e.get("observed") or None
    return Finding(
        id=d["id"],
        title=d["title"],
        vuln_class=d["vuln_class"],
        operation_key=d["operation_key"],
        parameter=d.get("parameter"),
        severity=d["severity"],
        verdict=d["verdict"],
        description=d["description"],
        evidence=Evidence(
            request_id=e["request_id"],
            response_id=e["response_id"],
            differential=e["differential"],
            control_request_id=e.get("control_request_id"),
            control_response_id=e.get("control_response_id"),
            hieu_ung_request_id=e.get("hieu_ung_request_id"),
            hieu_ung_response_id=e.get("hieu_ung_response_id"),
            observed=(
                Observed(
                    status=o["status"],
                    body_bytes=o["body_bytes"],
                    control_status=o.get("control_status"),
                    control_body_bytes=o.get("control_body_bytes"),
                    # Dựng lại cả hai vân tay. Thiếu chúng thì `Evidence.co_khac_biet_do_duoc`
                    # của một `Finding` dựng lại luôn `True`, vì `"" != None`, dù run gốc ghi
                    # hai thân giống hệt từng byte. Hiện không caller nào đọc trường đó ở đây,
                    # nhưng nó là một khẩu súng đã nạp. Một lượt review ngày 05/10/2026 nêu.
                    van_tay_than=o.get("van_tay_than", ""),
                    control_van_tay_than=o.get("control_van_tay_than"),
                )
                if o
                else None
            ),
        ),
        control_state=d["control_state"],
    )


def _sender_truc_tiep(base_url: str) -> Any:
    """`Sender` cho `IdentityManager`, gọi thẳng không qua proxy. Xem docstring của module."""
    import httpx

    def gui(
        method: str, path: str, body: dict[str, Any] | None, headers: dict[str, str]
    ) -> HttpReply:
        with httpx.Client(timeout=15.0, trust_env=False) as c:
            r = c.request(method, f"{base_url.rstrip('/')}{path}", json=body, headers=headers)
        try:
            data = r.json()
        except ValueError:
            data = {}
        return HttpReply(
            status=r.status_code,
            json=data if isinstance(data, dict) else {},
            cookies=cookie_cua(r.cookies.jar),
        )

    return gui


def _chay_bash(duong_dan: str, moi_truong: dict[str, str]) -> tuple[int, str, str]:
    """Chạy script bằng `bash`, **cwd là thư mục `poc/`**.

    `cwd` quan trọng: `poc_script` trỏ thân nhị phân bằng `--data-binary @body-<id>.bin`, một
    đường dẫn **tương đối**. Chạy từ chỗ khác thì curl không tìm thấy file và script thoát khác
    0, tức nó báo `khong_chay_duoc` cho một script hoàn toàn đúng.

    `env` chỉ mang những gì cần: `PATH` để tìm `curl`, cộng các biến token. Không chuyển tiếp
    cả môi trường của phiên, vì `http_proxy` của phiên sẽ đẩy lượt tái hiện qua proxy và phá
    đúng tính chất mà mục 11 muốn, xem docstring của module.
    """
    p = Path(duong_dan)
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), **moi_truong}
    try:
        ra = subprocess.run(
            ["bash", p.name],
            cwd=p.parent,
            capture_output=True,
            text=True,
            timeout=TRAN_GIAY,
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"script vượt {TRAN_GIAY} giây"
    return ra.returncode, ra.stdout, ra.stderr


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run", help="thư mục run, ví dụ runs/muc9b-da-sua")
    ap.add_argument("--config", required=True, help="configs/<app>.yaml, để đăng nhập lại")
    ap.add_argument("--finding", default="", help="chỉ một finding, mặc định là tất cả")
    ap.add_argument(
        "--dung-lai",
        default="",
        metavar="LENH",
        help=(
            "lệnh dựng lại trạng thái mục tiêu, chạy **trước mỗi** finding. Ví dụ "
            "`./scripts/dung_muc_tieu.sh vampi`. Bỏ trống thì mọi finding chạy trên cùng một "
            "trạng thái, và lúc đó chỉ nên chạy với `--finding`. Xem docstring của module"
        ),
    )
    ap.add_argument(
        "--token",
        choices=[TU_DONG, TU_RUN, DANG_NHAP_LAI],
        default=TU_DONG,
        help=(
            "nguồn token. `ghi` lấy từ identities.json của run, `dang-nhap` đăng nhập lại, "
            "`tu-dong` ưu tiên cái đã ghi rồi mới đăng nhập. Xem docstring của module"
        ),
    )
    a = ap.parse_args(argv)

    run = Path(a.run)
    fs_path = run / "findings.json"
    db = run / "evidence.sqlite"
    for p in (fs_path, db):
        if not p.exists():
            print(f"HONG: thieu {p}")
            return 1

    cfg = RunConfig.from_file(a.config)
    da_ghi = {} if a.token == DANG_NHAP_LAI else token_tu_run(run)
    dt = None
    # Bộ đăng nhập dựng **cả trong chế độ `ghi`**, làm đường lui khi một danh tính không có token
    # đã ghi. Trước 06/10/2026 nó chỉ dựng khi `a.token != TU_RUN`, nên thiếu một token là **lỗi
    # cứng** `khong_chay_duoc` kèm câu "identities.json cua run khong co danh tinh".
    #
    # Hai ca cùng rơi vào đó, và cả hai đều không phải chuyện của finding:
    #
    # 1. Từ 06/10/2026, `tools.identity.khu_token_trong_proxy_map` khử token ở việc cuối của mỗi
    #    run, nên `check_run_e2e.sh` chạy phép tái hiện ở một bước **sau khi tiến trình run đã
    #    thoát** sẽ không còn token nào. Chính chỗ này đã làm `make check-run` trượt một lần
    # 2. Ca thường gặp hơn và đã ghi ở đầu file: token của một run cũ **hết hạn sau 3600 giây**
    #
    # Thứ tự vẫn là **token đã ghi trước**, đăng nhập lại chỉ khi vắng, nên lý do chọn `ghi` vẫn
    # được tôn trọng: một BOLA ghi có thể đã đổi mật khẩu của danh tính gửi, và lúc đó đăng nhập
    # lại ra 401 vì một lý do không liên quan tới finding.
    if cfg.identities:
        dt = IdentityManager(identities_from_dict(cfg.identities), _sender_truc_tiep(cfg.base_url))
    elif a.token != TU_RUN:
        print(f"HONG: {a.config} khong khai identities, khong dang nhap lai duoc")
        return 1

    findings = [_finding_tu_dict(d) for d in json.loads(fs_path.read_text(encoding="utf-8"))]
    if a.finding:
        findings = [f for f in findings if f.id == a.finding]
        if not findings:
            print(f"HONG: khong co finding {a.finding}")
            return 1

    nguon = f"token: {a.token}"
    if da_ghi:
        nguon += f", co {len(da_ghi)} danh tinh trong identities.json cua run"
    print(f"run {run}, {len(findings)} finding, lab {cfg.base_url}, {nguon}")
    print(
        "Luu y: script gui request THAT, va mot phan la request ghi. Dung lai lab sau khi chay.\n"
    )

    dem = {KHOP: 0, LECH: 0, KHONG_CHAY_DUOC: 0}
    ket_qua: list[dict[str, Any]] = []
    with EvidenceStore.open(db) as kho:
        for f in findings:
            script = run / "poc" / f"{f.id}.sh"
            if not script.exists():
                print(f"  {KHONG_CHAY_DUOC:16} {f.id}  thieu {script}")
                dem[KHONG_CHAY_DUOC] += 1
                # Ghi cả ca này vào `tai_hien.json`. Bản trước chỉ `append` cho finding đã chạy
                # thật, nên bộ đếm in ra một con số mà file không có dòng tương ứng.
                ket_qua.append(
                    {
                        "finding_id": f.id,
                        "nhan": KHONG_CHAY_DUOC,
                        "ly_do": f"thiếu {script}",
                        "nguon": "may_do",
                    }
                )
                continue

            # Token lấy **mới**, mỗi biến script cần một lượt đăng nhập. Tên biến rút từ chính
            # script chứ không suy từ finding, xem `ten_bien_token`.
            env: dict[str, str] = {}
            loi = ""
            # Dòng `S-29`: ghi lại **nguồn token của từng danh tính**, vì từ 06/10/2026 chế độ
            # `ghi` có thể âm thầm rơi sang đăng nhập lại khi một token vắng mặt.
            #
            # Vì sao nó là chuyện của bằng chứng chứ của tiện lợi: `docs/CONFORMANCE.md` mục 11
            # tuyên nguyên văn "nó dùng token từ `identities.json` của run, **không đăng nhập
            # lại**", và câu đó nay không còn được bảo đảm. Một `khop` đạt bằng token của run và
            # một `khop` đạt bằng tài khoản vừa đăng nhập mới là **hai chuỗi bằng chứng khác
            # nhau**, vì lượt đăng nhập lại đi qua trạng thái mục tiêu **sau** run.
            nguon_token: dict[str, str] = {}
            for bien in sorted(ten_bien_token(script.read_text(encoding="utf-8"))):
                ten = bien.removeprefix("API_AGENT_TOKEN_").lower()
                if ten in da_ghi:
                    env[bien] = da_ghi[ten]
                    nguon_token[ten] = "da_ghi"
                    continue
                if dt is None:
                    loi = f"identities.json cua run khong co danh tinh {ten!r}"
                    break
                try:
                    header = dt.auth_header(ten)
                except Exception as exc:
                    loi = f"khong dang nhap duoc danh tinh {ten!r}: {exc}"
                    break
                if header is None:
                    loi = f"danh tinh {ten!r} khong co token"
                    break
                # Script dựng header là `<scheme> ${BIEN}`, nên biến chỉ mang phần bí mật.
                phan = header.split(None, 1)
                env[bien] = phan[1] if len(phan) > 1 else header
                nguon_token[ten] = "dang_nhap_lai"
            if loi:
                print(f"  {KHONG_CHAY_DUOC:16} {f.id}  {loi}")
                dem[KHONG_CHAY_DUOC] += 1
                ket_qua.append(
                    {
                        "finding_id": f.id,
                        "nhan": KHONG_CHAY_DUOC,
                        "ly_do": loi,
                        "nguon": "may_do",
                        "nguon_token": dict(nguon_token),
                    }
                )
                continue

            if a.dung_lai:
                ma_dl = subprocess.run(
                    a.dung_lai, shell=True, capture_output=True, text=True, check=False
                ).returncode
                if ma_dl != 0:
                    print(f"  {KHONG_CHAY_DUOC:16} {f.id}  dung lai that bai, ma {ma_dl}")
                    dem[KHONG_CHAY_DUOC] += 1
                    ket_qua.append(
                        {
                            "finding_id": f.id,
                            "nhan": KHONG_CHAY_DUOC,
                            "ly_do": f"lenh --dung-lai tra ma {ma_dl}",
                            "nguon": "may_do",
                        }
                    )
                    continue

            # `muc_tieu_da_dung_lai` nói từ **đây** chứ để `tai_hien_finding` đoán: chỉ chỗ này
            # biết lệnh `--dung-lai` đã chạy hay chưa. Dòng `S-18`: không có trường này thì một
            # dòng `lech` không phân biệt được "bản vá đã chặn" với "dữ liệu mẫu đổi tên".
            kq = tai_hien_finding(
                f, kho, str(script), _chay_bash, env, muc_tieu_da_dung_lai=bool(a.dung_lai)
            )
            dem[kq.nhan] = dem.get(kq.nhan, 0) + 1
            if kq.lech_giai_thich_duoc:
                # `lech_giai_thich_duoc` ở `eval/tai_hien.py:168-172` đã đòi trường này khác
                # `None`, nhưng mypy không thu hẹp kiểu qua một property. Nói ra bất biến.
                assert kq.ngau_nhien_biet_truoc is not None
                print(f"  {'':16} ^ lech nay GIAI THICH DUOC: {kq.ngau_nhien_biet_truoc[:100]}")
            # `nguon_token` đi cùng **từng** mục, không phải một dòng tổng ở đầu output: hai finding
            # trong cùng một lượt có thể dùng hai bộ danh tính khác nhau. Dòng `S-29`.
            ket_qua.append({**kq.to_dict(), "nguon_token": dict(nguon_token)})
            print(f"  {kq.nhan:16} {f.id}  {kq.ly_do[:110]}")

    print(f"\nkhop {dem[KHOP]}, lech {dem[LECH]}, khong chay duoc {dem[KHONG_CHAY_DUOC]}")
    out = run / "tai_hien.json"
    out.write_text(json.dumps(ket_qua, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"ghi {out}")

    # **Mã thoát 0 chỉ khi không có `lech` nào.** `khong_chay_duoc` không làm file này đỏ, vì
    # nó nói về lab chứ về finding, và gộp hai thứ thì một lab chưa lên đọc thành mục 11 trượt.
    # Nhưng nó cũng không được im lặng: `khop == 0` thì không có gì được chứng minh.
    if dem[LECH]:
        print("HONG: co finding khong tai hien duoc. Muc kiem chung 11 chua qua.")
        return 1
    if dem[KHOP] == 0:
        print("HONG: khong finding nao chay duoc, nen muc 11 khong do duoc gi. Lab da len chua?")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
