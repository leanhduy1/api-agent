"""Dòng lệnh. Hình dạng lệnh lấy từ mục kiểm chứng 1 của `docs/PLAN.md`:

python -m agent run --spec vampi/openapi.json --config vampi.yaml
"""

from __future__ import annotations

import argparse
import contextlib
import signal
import sys
from collections.abc import Iterator, Sequence
from dataclasses import replace
from typing import Any

# Mã thoát theo kết cục của run. Để ở mức module chứ không viết thẳng trong `main`, vì
# `tests/test_cli.py` phải đọc **chính bảng này**. Bản đầu của phép kiểm chép lại bảng vào thân
# phép kiểm, và phép đột biến ngày 01/10/2026 cho thấy nó không bắt được gì: gỡ `max_turns` khỏi
# bảng thật thì phép kiểm vẫn xanh. Đó đúng hình dạng "kiểm một dấu hiệu thay vì kiểm chính nó"
# mà `CLAUDE.md` mục "Vòng kiểm" nói tới.
# `dang_chay` cố ý **không** có mã: thấy nó ở cuối `main` nghĩa là `runner` quên đặt lại trạng
# thái, và lúc đó rơi về mã 1 là đúng, vì đó là một lỗi của chương trình.
MA_THOAT: dict[str, int] = {"done": 0, "budget": 2, "max_turns": 4, "refusal": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m agent",
        description="Agent kiểm thử bảo mật REST API từ đặc tả OpenAPI 3.x",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Chạy một phiên kiểm thử lên một mục tiêu")
    run.add_argument("--spec", required=True, help="Đường dẫn tới đặc tả OpenAPI 3.x")
    # **Cổng tập giữ kín, nhánh một run lẻ.** Thêm 12/10/2026. `eval/ma_tran.py:1149` đã có cổng
    # tương đương từ 11/10, và chú thích của nó nói *"mọi ma trận thì bắt buộc đi qua đây"*. Câu đó
    # đúng và **hẹp hơn** chỗ cần gác: `python -m agent run --config targets/expensr/...` không đi
    # qua `eval/ma_tran.py` một dòng nào. Và chính một run lẻ là cách tập giữ kín đã bị tiêu 8 chỗ
    # trước 11/10, chứ bằng một lượt ma trận.
    run.add_argument(
        "--tieu-tap-giu-kin",
        action="store_true",
        dest="tieu_tap_giu_kin",
        help="Cho phep chay tren app thuoc TAP GIU KIN. Luat o docs/PLAN_CAI_THIEN.md:54: moi lan "
        "NHIN la mot lan TIEU. Phai go co nay tuong minh",
    )
    run.add_argument("--config", required=True, help="Đường dẫn tới cấu hình môi trường")
    run.add_argument(
        "--backend",
        default="scripted",
        # `litellm_coord` thêm 30/11/2026: litellm điều phối động qua tool `giao_viec`, hai tầng
        # agent-gốc/chuyên-gia như `agent_sdk`. Xem docstring `backends/litellm.py`.
        choices=["scripted", "agent_sdk", "litellm", "litellm_coord"],
        help="Mặc định là scripted vì nó không tốn hạn mức",
    )
    run.add_argument(
        "--script",
        help=(
            "Kịch bản JSON cho backend scripted. Bắt buộc khi dùng backend đó, "
            "vì scripted không gọi model nào"
        ),
    )
    # Ghi đè `prompt_config` của file `--config`. Không bắt buộc, vì mục kiểm chứng 1 của plan
    # viết lệnh chỉ có `--spec` và `--config`.
    #
    # Vì sao cần, ghi 01/10/2026: cấu hình prompt là **trục ablation** của mục 5.3, còn
    # `configs/<app>.yaml` mô tả **môi trường**. Hai trục khác nhau nằm chung một file thì ma trận
    # tuần 6-8 cần 15 file mô tả cùng ba môi trường, và một lần sửa `base_url` có thể vô tình đổi
    # trục ablation. Tra Strix: `vendor/strix/strix/interface/cli_args.py:188-199` chọn biến thể
    # prompt bằng đúng một cờ `--scan-mode` kèm `choices`, không nhét vào cấu hình mục tiêu. Chép
    # cách đó, kèm `choices` để gõ sai tên thì chết ngay chứ không sau một run tốn hạn mức.
    from tools.prompt import config_names

    run.add_argument(
        "--prompt-config",
        default=None,
        choices=sorted(config_names()),
        help=(
            "Ghi đè cấu hình prompt của file --config. Đây là trục ablation của mục 5.3. "
            "Thiếu cờ này thì lấy giá trị trong file --config, mặc định `full`"
        ),
    )
    run.add_argument(
        "--max-concurrent",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Ghi đè `max_concurrent_subagents` của file --config. Mục kiểm chứng 8 đòi hai run "
            "cùng cấu hình với N bằng 1 và bằng 4, nên nó là một cờ chứ một file cấu hình thứ "
            "hai: hai file khác nhau đúng một dòng thì chúng sẽ lệch nhau ở dòng khác"
        ),
    )
    run.add_argument(
        "--giu-token",
        action="store_true",
        dest="giu_token",
        help=(
            "Giữ bearer token nguyên văn trong `identities.json` thay vì khử chúng ở việc cuối "
            "của run. **Mặc định là khử**, vì thư mục run đi vào phụ lục luận văn và token hết "
            "hạn sau một giờ nên giá trị dùng được của nó bằng 0 còn rủi ro công bố giữ mãi. "
            "Chỉ bật cho một lớp run: loại chạy phép tái hiện ở một bước **ngoài** tiến trình "
            "run, ví dụ `scripts/check_run_e2e.sh`. Cờ này đi vào `run.json`"
        ),
    )
    run.add_argument(
        "--tai-hien",
        action="store_true",
        dest="tai_hien",
        help=(
            "Mục kiểm chứng 11: chạy lại `poc/<id>.sh` của **một** finding ngay sau run, lúc "
            "mục tiêu còn nguyên trạng. Mặc định tắt vì nó **gửi lại request thật**. Cờ này "
            "đi vào `run.json`, nên hai run khác nhau ở nó không bị đem so với nhau"
        ),
    )
    run.add_argument(
        "--replay",
        action="store_true",
        help=(
            "Chạy verifier replay sau run. Mặc định tắt vì replay **gửi lại request thật**, nên "
            "với một lỗ hổng ghi nó thực hiện lại chính thao tác ghi đó. Mục kiểm chứng 8 cần nó "
            "bật ở **cả hai** run, vì nhãn `verified` mà mục đó đem so chỉ tồn tại khi replay chạy"
        ),
    )
    run.add_argument(
        "--out",
        default="runs/latest",
        help="Thư mục ghi findings.json, run.json, evidence.sqlite và poc/",
    )

    run.add_argument(
        "--im-lang",
        action="store_true",
        help=(
            "Tắt dòng tiến độ. **Mặc định là BẬT**, soi `--non-interactive` của Strix: "
            "`vendor/strix/strix/interface/cli_args.py:183` cho chế độ không TUI mà vẫn in panel "
            "trạng thái 2Hz cộng một callback mỗi lỗ hổng. Tiến độ ra **stderr**, nên stdout giữ "
            "nguyên byte và kịch bản đo đọc nó không đổi, xem `docs/DIVERGENCE.md` mục 60"
        ),
    )
    run.add_argument(
        "--tien-do-json",
        action="store_true",
        help=(
            "In tiến độ thành một dòng JSON mỗi sự kiện thay vì chữ cho người đọc. Dùng khi "
            "một kịch bản ngoài theo dõi run, hoặc khi stderr được dẫn vào một file log rồi "
            "phân tích sau"
        ),
    )

    return parser


@contextlib.contextmanager
def bat_sigterm() -> Iterator[None]:
    """Đổi `SIGTERM` thành `KeyboardInterrupt` để khối `finally` của run kịp chạy.

    **Vì sao, bẫy `S-38` ngày 06/10/2026.** Một run bị bọc trong `timeout 600` và `timeout` gửi
    `SIGTERM` ở phút 10, lúc đó run đang chạy tốt với **6 finding và 54 lời gọi tool**. Hành vi mặc
    định của `SIGTERM` là **kết thúc tiến trình ngay**, không nâng exception, nên khối `finally` của
    `agent/runner.py` không chạy. Hậu quả đếm được:

    1. `run.json` đứng ở `stop_reason="dang_chay"` với `turns=0` và `cost_usd=0` **mãi mãi**, tức
       một hiện vật hỏng **trông giống một run chết sớm**. `eval/doi_chieu_so.py` đo được kho bằng
       chứng của nó có **41 request thật**
    2. **Rò tài nguyên:** một container sandbox sống **47 phút** cộng **hai mạng docker mồ côi**,
       phải dọn tay. Phát hiện cuối phiên khi người học hỏi lại

    Nâng `KeyboardInterrupt` chứ `SystemExit`: `KeyboardInterrupt` thừa kế `BaseException` nên nó
    đi qua mọi `except Exception` của đường chạy mà không bị nuốt, và `finally` vẫn chạy. Cùng hình
    dạng mà `vendor/strix/strix/core/runner.py:648-667` dùng, tức bắt `BaseException` rồi `raise`
    lại sau khi chốt trạng thái.

    **Nó không cứu được `SIGKILL`**, và không gì cứu được. Bẫy trong `CLAUDE.md` vẫn đứng: đừng bọc
    một run thật trong `timeout`. Handler này là lưới thứ hai, không phải lý do bỏ lưới thứ nhất.

    Khôi phục handler cũ khi ra khỏi khối, để một tiến trình gọi `main` như thư viện không bị đổi
    hành vi tín hiệu vĩnh viễn. Và bỏ qua nếu không ở luồng chính, vì `signal.signal` chỉ gọi được
    ở đó, đúng cảnh một phép kiểm chạy song song.
    """

    def _nang(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"nhận tín hiệu {signum}, dừng để khối finally kịp chạy")

    try:
        cu = signal.signal(signal.SIGTERM, _nang)
    except ValueError:
        yield
        return
    try:
        yield
    finally:
        with contextlib.suppress(ValueError):
            signal.signal(signal.SIGTERM, cu)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command != "run":
        raise SystemExit(f"lệnh {args.command!r} chưa cài đặt")

    # Import muộn để `--help` không phải nạp cả httpx và yaml.
    from agent.runner import RunConfig, run

    config = RunConfig.from_file(args.config)

    # **Cùng ranh giới với `eval/ma_tran.py:1168`, và cùng lý do**: chỉ chặn `agent_sdk`, vì một
    # lượt `scripted` phát lại kịch bản do chính repo viết nên nó không nói gì về năng lực agent.
    from eval.cham import APP_GIU_KIN

    if args.backend == "agent_sdk" and config.app in APP_GIU_KIN and not args.tieu_tap_giu_kin:
        raise SystemExit(
            f"DUNG: {config.app} thuoc TAP GIU KIN cua docs/PLAN_CAI_THIEN.md:54.\n"
            "Luat: 'KHONG duoc chay, khong duoc nhin' cho toi cong E4, va moi lan nhin la mot lan "
            "TIEU no.\n"
            "Neu day dung la cong E4: go --tieu-tap-giu-kin, va ghi mot muc DECISIONS.md TRUOC khi "
            "chay."
        )

    if args.prompt_config is not None:
        config = replace(config, prompt_config=args.prompt_config)
    if args.replay:
        config = replace(config, verifier_replay=True)
    if args.tai_hien:
        config = replace(config, tai_hien=True)
    if args.giu_token:
        config = replace(config, giu_token=True)
    if args.max_concurrent is not None:
        # Mục kiểm chứng 8. Giá trị đi vào `RunMeta.max_concurrent_subagents` nên nó hiện ra
        # trong `run.json`, đúng luật "biến độc lập phải nằm trong sổ kết quả".
        if args.max_concurrent < 1:
            raise SystemExit("--max-concurrent phải từ 1 trở lên")
        config = replace(config, max_concurrent_subagents=args.max_concurrent)

    factory = None
    if args.backend == "scripted":
        if not args.script:
            raise SystemExit(
                "backend `scripted` cần `--script <file.json>`. Nó không gọi model nào nên "
                "phải có một kịch bản viết sẵn. Muốn chạy bằng model thật thì "
                "`--backend agent_sdk`, và đó là một run thật tốn hạn mức."
            )
        from backends.scripted import ScriptedBackend, script_from_file

        steps = script_from_file(args.script)
        factory = lambda name, meta, registry: ScriptedBackend(steps)  # noqa: E731

    # Bộ in tiến độ. `stream=sys.stderr` chứ `stdout`, và đó là một chỗ cố ý khác Strix:
    # `interface/cli.py:42` của nó dùng `rich.Console()` tức stdout, còn ở đây stdout đang mang hai
    # dòng tóm kết máy đọc được ở cuối hàm này, và
    # `tests/test_tien_do.py::test_stdout_khong_doi_mot_byte`
    # chạy hai lượt thật rồi so stdout từng byte để khoá chuyện đó.
    from agent.tien_do import TienDo

    tien_do = TienDo(
        stream=sys.stderr,
        model=config.model,
        mau=sys.stderr.isatty() and not args.tien_do_json,
        bat=not args.im_lang,
        json_mode=args.tien_do_json,
    )
    tien_do.bat_dau(app=config.app, cau_hinh=config.prompt_config, backend=args.backend)

    with bat_sigterm():
        result = run(
            spec_path=args.spec,
            config=config,
            backend_name=args.backend,
            out_dir=args.out,
            backend_factory=factory,
            tien_do=tien_do,
        )

    # Số lấy từ `result.usage`, nguồn có thẩm quyền, chứ từ bộ đếm trong của bộ in: xem docstring
    # `TienDo.ket_thuc` về chỗ hai con số từng nói khác nhau trên một run `scripted`.
    tien_do.ket_thuc(
        stop_reason=result.stop_reason,
        so_finding=tien_do._finding,
        out=args.out,
        luot=result.usage.turns,
        request=result.usage.requests,
    )

    # `tu_choi_model` chứ `tu_choi`, đổi tên 05/10/2026. Nhãn cũ đọc thành "chốt chống bịa từ chối
    # mấy lần", mà nó đếm **model** từ chối, và hai con số lệch hẳn: trên sáu run thật ngày
    # 05/10/2026 nhãn cũ in 0 trong khi validator từ chối 5 tới 10 lần mỗi run. Pha hai của
    # `make check-run` in đúng cảnh đó, `tu_choi=0` ngay trên bốn dòng QUA của mục kiểm chứng 2.
    print(
        f"stop_reason={result.stop_reason} luot={result.usage.turns} "
        f"tool_call={result.usage.tool_calls} request={result.usage.requests} "
        f"tu_choi_model={result.usage.refusals} "
        f"tu_choi_bang_chung={result.usage.tu_choi_bang_chung}"
    )
    print(f"kết quả ở {args.out}")
    # 0 khi run kết thúc bình thường. Cạn tài nguyên không phải lỗi của chương trình nhưng
    # cũng không phải một run hoàn tất, nên mỗi cách cạn có một mã riêng để kịch bản đo phân
    # biệt được: 2 là hết ngân sách request, 4 là hết trần lượt, 3 là bị từ chối.
    return MA_THOAT.get(result.stop_reason, 1)
