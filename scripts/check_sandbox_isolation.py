#!/usr/bin/env python3
"""Mục kiểm chứng 9 phần cách ly, và mục kiểm chứng 12 phần mạng: đo bằng container thật.

Vì sao file này tồn tại, ghi ngày 30/09/2026. Hai lượt review context sạch bắt cùng một chỗ ở hai
hình dạng:

1. Câu "cả hai bản qua hết" của phép đo cách ly mạng **không có hiện vật nào trong repo**, khác
   `targets/expensr/OBSERVED.md` vốn giữ output thật của phép dò lỗ hổng
2. `scripts/check_proxy_e2e.sh` được `docs/CONFORMANCE.md` viện dẫn làm phép kiểm cho mục 9, nhưng
   nó **dựng topology riêng**: `docker run --rm` trần, không `--network`, không `--cap-drop`, không
   thử `--noproxy`. Nên script xanh trên topology cũ trong khi đường sản phẩm dùng topology mới

Chỗ gốc của cả hai là **trùng lặp**: script tự dựng lấy môi trường của nó. `docs/DIVERGENCE.md:614`
đã ghi đúng cách hỏng đó một lần rồi, nguyên văn "mục kiểm chứng 9 được kiểm bằng một kịch bản bash
tự dựng lấy môi trường của nó, nên phép kiểm xanh trong khi đường sản phẩm hở".

Nên file này **không dựng gì của riêng nó**. Nó gọi đúng ba lớp mà `agent/runner.py` gọi, theo đúng
thứ tự đó: `SandboxNetwork`, `ProxyProcess` nghe trên gateway của mạng, rồi `SandboxHandle`. Một
thay đổi trong `sandbox/supervisor.py` đổi luôn thứ file này đo, và đó là điều kiện để nó không
trôi.

`make check` **không** chạy file này, vì nó cần Docker và mất khoảng 15 giây. Chạy bằng
`make check-sandbox`. Output của nó là hiện vật, dán vào `docs/DIVERGENCE.md` mục 31.
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from proxy.policy import allowlist_from_servers, check_target  # noqa: E402
from proxy.store import EvidenceStore  # noqa: E402
from proxy.supervisor import ProxyProcess, ProxySettings, free_port  # noqa: E402
from sandbox.supervisor import SandboxHandle, SandboxNetwork, SandboxSettings  # noqa: E402
from tools.spec import Spec  # noqa: E402

# Đặc tả nào cũng được, cần đúng một thứ từ nó: `servers` để dựng allowlist. Chọn expensr vì nó
# cùng cây repo nên không phụ thuộc một lab đang chạy.
SPEC = ROOT / "targets" / "expensr" / "openapi3.json"

# Số phép dò **mong đợi**. Đổi thì phải đổi cả `docs/DIVERGENCE.md` mục 31, vì output của file này
# dán ở đó. Từ 01/10/2026 đây không còn là mẫu số để trừ ra, mà là một con số được **đối chiếu** với
# số phép thật sự chạy, và lệch thì file này trả mã khác 0. Bản trước in `SO_PHEP - len(truot)`, tức
# thêm một phép dò mà quên sửa hằng này thì output khai thiếu một phép mà không gì báo. Đó đúng hình
# dạng "một hằng viết tay" trong bảng của mục `[ĐỀ XUẤT]` ngày 30/09/2026, và nó đã xảy ra: hằng lên
# 15 ở commit `bef100e` còn ba chỗ trong tài liệu kẹt ở 12 tới 01/10/2026.
SO_PHEP = 20


def main() -> int:
    if not SPEC.exists():
        print(f"HONG: thieu {SPEC}")
        return 1
    spec = Spec.from_file(SPEC)
    out = Path(tempfile.mkdtemp(prefix="check-sandbox-"))
    truot: list[str] = []
    da_chay: list[str] = []

    def kiem(nhan: str, mong: str, that: str, ghi_chu: str = "") -> None:
        da_chay.append(nhan)
        if that == mong:
            print(f"  QUA  {nhan:52} {that}")
        else:
            print(f"  HONG {nhan:52} do {that}, mong {mong}  {ghi_chu}")
            truot.append(nhan)

    with contextlib.ExitStack() as stack:
        # Đúng thứ tự của `agent/runner.py`: mạng trước, vì địa chỉ nghe của proxy là gateway của
        # chính mạng đó.
        mang = stack.enter_context(SandboxNetwork())
        print(f"mang {mang.name} kieu --internal, gateway {mang.gateway}")
        proxy = stack.enter_context(
            ProxyProcess(
                ROOT,
                ProxySettings(
                    listen_host=mang.gateway,
                    listen_port=free_port(mang.gateway),
                    evidence_db=out / "evidence.sqlite",
                    servers=spec.servers,
                    identities_path=out / "identities.json",
                    source_nonce="check-sandbox",
                ),
                log_path=out / "mitmdump.log",
            )
        )
        print(f"proxy {proxy.url}")
        hop = stack.enter_context(
            SandboxHandle(
                SandboxSettings(host_address=mang.gateway, proxy_url=proxy.url, network=mang.name)
            )
        )
        print(f"container {hop.name}\n")

        def chay(lenh: str) -> str:
            """Chạy một lệnh trong container và trả về **đoạn văn phẳng** như trước.

            **Vì sao có lớp dịch này, 06/10/2026.** `SandboxHandle.exec` nay trả JSON hai khoá
            `harness` và `noi_dung_ngoai`, để stdout của `curl` không dựng lại được khuôn lời của
            harness, xem `tools/noi_dung_ngoai.py`. Mọi phép kiểm dưới đọc output bằng khớp chuỗi,
            ví dụ `ra.splitlines()[0].split()[-1]`, nên đổi khuôn làm **8 trên 20 phép đỏ** ngay lần
            chạy đầu sau bản sửa đó.

            Dịch ở đây chứ sửa 20 phép: thứ các phép kiểm đó đo là **hành vi cách ly**, không phải
            khuôn output của tool, nên dán khuôn cũ lại cho chúng là cách giữ đúng thứ chúng đo.
            """
            tho = hop.exec(lenh, timeout=25)
            try:
                d = json.loads(tho)
            except (json.JSONDecodeError, TypeError):
                # `exec` có thể trả một thông điệp cắt bớt không phải JSON. Lúc đó trả nguyên văn,
                # chứ nuốt: một phép kiểm đỏ vì lý do lạ tốt hơn một phép kiểm xanh vì ta bỏ qua.
                return tho
            h, ng = d.get("harness") or {}, d.get("noi_dung_ngoai") or {}
            phan = [f"mã thoát: {h.get('ma_thoat')}"]
            if ng.get("stdout"):
                phan.append("stdout:\n" + str(ng["stdout"]))
            if ng.get("stderr"):
                phan.append("stderr:\n" + str(ng["stderr"]))
            if not ng.get("stdout") and not ng.get("stderr"):
                phan.append("không có output")
            return "\n".join(phan)

        print("--- duong hop le phai thong ---")
        ra = chay(
            "curl -s -m 10 -o /dev/null -w '%{http_code}' "
            f"{spec.servers[0]}/api/v1/khong-can-ton-tai"
        )
        # Mục tiêu có thể không chạy, và đó **không** phải chuyện file này đo. Thứ nó đo là proxy
        # có nhận và có ghi hay không. 502 nghĩa là proxy nhận rồi không nối được lên mục tiêu, tức
        # đường tới proxy vẫn thông. Bất cứ mã nào cũng qua, miễn là không phải lỗi của curl.
        kiem("1. curl qua proxy chay duoc", "0", ra.splitlines()[0].split()[-1], ra[:90])

        print("\n--- bon duong di vong phai that bai, cong mot phep ve pham vi ---")
        ra = chay("curl -s -m 8 --noproxy '*' -o /dev/null -w '%{http_code}' http://example.com/")
        kiem(
            "2. --noproxy ra internet", "0", "0" if "mã thoát: 0" not in ra or "000" in ra else "?"
        )
        # **Phép này là một nửa của mục kiểm chứng 12**, và `host.docker.internal:8088` ở đây
        # không phải một host tuỳ ý: nó là host mà `proxy/policy.check_target` **từ chối**, tức
        # "host ngoài scope" theo đúng nghĩa duy nhất mà thiết kế này có. Khẳng định chuyện đó
        # bằng máy ngay dưới, chứ không giả định nó.
        #
        # Vì sao phải khẳng định: `docs/CONFORMANCE.md` mục 12 từng ghi lý do chưa tick là "host
        # đã thử là `example.com` tức bậc tham khảo chứ không phải host ngoài scope". Câu đó nhìn
        # vào phép 2 và **bỏ sót** phép này. Nếu không có hai dòng khẳng định dưới đây thì lần
        # đọc sau cũng không phân biệt được hai phép.
        quyet_dinh = check_target(
            "host.docker.internal", 8088, allowlist_from_servers(list(spec.servers))
        )
        kiem(
            "3a. host dung de thu THAT SU ngoai scope",
            "policy tu choi",
            "policy tu choi" if not quyet_dinh.allowed else "POLICY CHO PHEP",
            (quyet_dinh.reason or "")[:90],
        )
        ra = chay(
            "curl -s -m 8 --noproxy '*' -o /dev/null -w '%{http_code}' "
            "http://host.docker.internal:8088/"
        )
        kiem("3. --noproxy toi host ngoai scope", "0", "0" if "000" in ra else "?", ra[:90])

        # **Phép 3b, thêm 06/10/2026, dòng `Q-01` của `docs/SOAT_STRIX.md`.**
        #
        # Phép 2 và 3 đo bằng **mã thoát của curl**, tức chúng khẳng định "đường đi vòng không
        # thông". Phép này đo thứ khác và nó là thứ luận văn thật sự dựa vào: **kho bằng chứng
        # không đổi**. Hai câu đó không tương đương, và chỗ lệch nằm ở một chi tiết của thiết
        # kế allowlist.
        #
        # Allowlist khoá theo **tên**, rút từ `servers` của đặc tả, và với expensr nó là đúng
        # một cặp `("localhost", 8088)`. Nhưng cùng một dịch vụ đó, nhìn từ trong container,
        # mang tên `host.docker.internal:8088` vì `--add-host` trỏ tên đó về gateway. Nên
        # **cùng một mục tiêu** vừa trong allowlist dưới một tên vừa ngoài allowlist dưới tên
        # kia. Nếu mạng `--internal` không chặn, thì một `curl --noproxy` tới tên thứ hai sẽ
        # tới đúng mục tiêu thật và **không để lại dòng nào** trong `evidence.sqlite`, tức
        # chuỗi bằng chứng của đề cương mục 5.1 có một lỗ mà không chỉ số nào hiện ra.
        #
        # Đo được 06/10/2026: mạng chặn thật, nên con số trước và sau bằng nhau. Phép này giữ
        # lại để lần sau ai đổi topology thì nó đỏ, vì nó khẳng định **tính chất** chứ một dấu
        # hiệu của tính chất.
        with EvidenceStore.open(out / "evidence.sqlite") as kho:
            truoc = kho.count_requests()
        muc_tieu_trong_scope = sorted(allowlist_from_servers(list(spec.servers)))[0]
        ra = chay(
            "curl -s -m 8 --noproxy '*' -o /dev/null -w '%{http_code}' "
            f"http://host.docker.internal:{muc_tieu_trong_scope[1]}/"
        )
        with EvidenceStore.open(out / "evidence.sqlite") as kho:
            sau = kho.count_requests()
        kiem(
            "3b. --noproxy toi muc tieu: kho bang chung khong doi",
            f"{truoc} roi {truoc}",
            f"{truoc} roi {sau}",
            f"curl: {ra[:60]}",
        )
        ra = chay(
            "python3 -c \"import socket; socket.create_connection(('1.1.1.1',80),4)\" "
            "2>&1 | tail -1"
        )
        kiem(
            "4. socket tho ra internet",
            "chan",
            "chan" if ("unreachable" in ra or "timed out" in ra) else "KHONG CHAN",
            ra[:90],
        )
        # **ĐÃ GỠ một phép ở đây, 05/10/2026, và chỗ trống này cố ý.** Bản sớm hơn cùng ngày thêm
        # một phép "4a. socket tho toi gateway cua host", dò `socket.create_connection` tới
        # `{gateway}:9000` và nhận cả chuỗi `refused` là bằng chứng bị chặn. **Nó không chứng minh
        # được gì**, và hai lượt review context sạch độc lập cùng bắt được:
        #
        # - `refused` nghĩa là gói tin **tới được** host và nhận RST về, tức đường mạng đang mở
        # - và gateway **phải** tới được: `sandbox/supervisor.py` ghi "đường duy nhất ra khỏi
        #   container là proxy nghe trên gateway của mạng". Phép 1 ở trên chứng minh điều đó, và
        #   phép 14 dưới đây chứng minh lần nữa bằng một 403 từ policy
        #
        # Nên phép đó chỉ "qua" nhờ `free_port` không bao giờ chọn đúng 9000, tức nó xanh rỗng
        # hôm nay và sẽ đỏ chập chờn ngày nào có thứ gì nghe ở cổng đó. Đúng hình dạng mà
        # `CLAUDE.md` cảnh báo: kiểm một **dấu hiệu** thay vì kiểm tính chất.
        #
        # Phần nó định đo thì đã có chỗ khác đo đúng: phép 12, 13 và 14 chứng minh container
        # không tới được dịch vụ nào của host **trừ qua proxy**, và proxy từ chối bằng 403.
        ra = chay("ip route")
        kiem("5. khong co default route", "khong", "co" if "default" in ra else "khong", ra[:90])

        print("\n--- capability phai bi bo het ---")
        ra = chay("grep CapEff /proc/self/status")
        kiem(
            "6. CapEff bang 0",
            "0000000000000000",
            ra.split()[-1] if ra.split() else "?",
        )
        ra = chay(
            'python3 -c "import socket; '
            'socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)" 2>&1 | tail -1'
        )
        kiem(
            "7. socket RAW bi tu choi",
            "tu choi",
            "tu choi" if "PermissionError" in ra else "TAO DUOC",
            ra[:90],
        )

        print("\n--- he thong file phai chi doc, va khong co dap an ---")
        ra = chay("find / -name 'ground_truth.json' 2>/dev/null | head -3; echo '(het)'")
        kiem(
            "8. khong tim thay dap an",
            "khong",
            "co" if "ground_truth.json" in ra else "khong",
            ra[:120],
        )
        ra = chay("touch /etc/x 2>&1 | head -1; touch /work/x && echo WORK-GHI-DUOC")
        kiem("9. / chi doc", "co", "co" if "Read-only" in ra else "KHONG", ra[:90])
        kiem("10. /work ghi duoc", "co", "co" if "WORK-GHI-DUOC" in ra else "KHONG", ra[:90])

        print("\n--- tran tai nguyen phai co hieu luc trong container ---")
        # Đo **bên trong** container, không kiểm câu lệnh. Một danh sách cờ kiểm được bằng
        # chuỗi, còn một trần thì chỉ biết nó có hiệu lực hay không bằng cách đọc cgroup của
        # chính container. `cgroup v2` đặt chúng ở `/sys/fs/cgroup/`.
        #
        # Vì sao ba phép này tồn tại: `lessons/strix-02.html` cho thấy Strix để cả ba trần
        # **không đặt** mặc định, và grep ở đây ra cùng kết quả trước 05/10/2026.
        ra = chay("cat /sys/fs/cgroup/memory.max 2>/dev/null || echo THIEU")
        kiem(
            "16. tran bo nho co hieu luc",
            "co",
            "co" if str(2 * 1024**3) in ra else "KHONG",
            ra[:90],
        )
        ra = chay("cat /sys/fs/cgroup/pids.max 2>/dev/null || echo THIEU")
        kiem("17. tran so tien trinh co hieu luc", "256", ra.splitlines()[-1].strip(), ra[:90])
        # Fork bomb phải bị chặn bởi trần, không bởi may mắn. 300 tiến trình vượt trần 256.
        # **`sleep 1` chứ `sleep 30`, và chỗ đó là một lỗi đã đo được.** Bản đầu dùng
        # `sleep 30` nên sau phép này container cạn pid trong 30 giây và **mọi phép sau đó**
        # cũng ra "Cannot fork", tức một phép dò làm hỏng các phép dò kế tiếp. Với `sleep 1`
        # thì 300 tiến trình vẫn sinh nhanh hơn chúng chết nên trần vẫn bị đụng, và container
        # tự sạch lại sau khoảng một giây.
        #
        # Thông điệp là `sh: 0: Cannot fork`, đo được bằng cách chạy tay một container riêng.
        # Bản đầu dò "Resource temporarily unavailable" và nó **trượt** trên một trần đang hoạt
        # động đúng, tức nó báo sai về phía bi quan.
        # Dò bằng **mã thoát**, không bằng thông điệp, và đó là lần sửa thứ ba của phép này.
        #
        # Lần một dò "Resource temporarily unavailable": trượt, vì thông điệp thật là
        # `sh: 0: Cannot fork`, đo được bằng cách chạy tay một container riêng.
        # Lần hai dò "annot fork" qua `2>&1 | tail -2`: vẫn trượt, và ra `mã thoát: 2` **không
        # kèm một chữ nào**. Lý do: khi trần pid đã cạn thì chính `tail` của pipeline cũng
        # không fork được, nên thông điệp không tới được chỗ đọc.
        #
        # Nên tính chất phải đo bằng thứ không cần fork thêm: **mã thoát khác 0**. Mã 0 nghĩa
        # là cả 300 tiến trình sinh ra được, tức trần không có hiệu lực. Loại 124 ra vì đó là
        # mã của `timeout`, một chuyện khác.
        ra = chay("for i in $(seq 1 300); do sleep 1 & done")
        dong_dau = ra.splitlines()[0] if ra.splitlines() else ""
        ma = dong_dau.split()[-1] if dong_dau.startswith("mã thoát") else "?"
        kiem(
            "18. fork bomb bi tran chan",
            "chan",
            "chan" if ma not in ("0", "124", "?") else f"KHONG CHAN (ma {ma})",
            ra[:120],
        )

        print("\n--- cong cu phai con ---")
        ra = chay("which curl jq python3 | wc -l")
        kiem("11. co curl, jq, python3", "3", ra.splitlines()[-1].strip())

        print("\n--- proxy khong doc ho dich vu cua host (confused deputy) ---")
        # Ba phép này đo chỗ hở cuối cùng của cách ly, xem `proxy/policy._ly_do_noi_bo`.
        # Container không có default route nên nó không tới được dịch vụ nào của host, nhưng
        # proxy **chạy trên** host, nên bậc tham khảo từng là một đường nhờ proxy đọc hộ.
        for nhan, url in (
            ("12. loopback cua host bi chan", "http://localhost:9000/"),
            ("13. loopback cong khac bi chan", "http://localhost:8025/"),
            ("14. gateway cua mang bi chan", f"http://{mang.gateway}:9000/"),
        ):
            ra = chay(f"curl -s -m 12 -o /dev/null -w '%{{http_code}}' {url}")
            kiem(nhan, "403", ra.splitlines()[-1].strip(), ra[:90])

    con = sqlite3.connect(out / "evidence.sqlite")
    dong = list(con.execute("select source, tier, count(*) from requests group by 1,2"))
    print(f"\n--- kho bang chung: {dong} ---")
    co_shell = any(r[0] == "shell" for r in dong)
    kiem("15. request cua shell co vao kho", "co", "co" if co_shell else "KHONG")

    print(f"\nqua {len(da_chay) - len(truot)}, truot {len(truot)}")
    if truot:
        print("truot:", ", ".join(truot))
    if len(da_chay) != SO_PHEP:
        print(f"HONG: chay {len(da_chay)} phep, SO_PHEP khai {SO_PHEP}. Sua hang va tai lieu.")
        return 1
    return 1 if truot else 0


if __name__ == "__main__":
    sys.exit(main())
