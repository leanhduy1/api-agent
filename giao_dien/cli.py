"""Dòng lệnh `api-agent`.

Gõ `api-agent` không kèm gì là mở giao diện web, nơi làm mọi bước bên dưới, mục 403 `DECISIONS.md`.
Bốn lệnh con vẫn dùng được cho script, theo đúng thứ tự người dùng đi qua:

    api-agent init   --spec targets/vampi/openapi3.yml      # hỏi, ghi hồ sơ quét
    api-agent check  --profile profiles/vampi.yaml          # kiểm trước, 0 lượt model
    api-agent scan   --profile profiles/vampi.yaml          # chạy, có màn hình theo dõi
    api-agent report runs/scan/vampi-20261117-2300          # báo cáo cho một run bất kỳ

`scan` tự gọi `check` trước và tự dựng báo cáo sau, nên người dùng thường chỉ cần `init` một lần
rồi `scan` mỗi lần chạy. Xem mục 401 `DECISIONS.md`.

**Tên lệnh, lệnh con và cờ đều bằng tiếng Anh**, theo yêu cầu của người học ngày 17/11/2026. Bản
đầu dùng `python -m giao_dien quet --ho-so`, tức người dùng phải gõ tiếng Việt không dấu. Tên gói
Python bên trong vẫn theo quy ước tiếng Việt của repo, vì người dùng không gõ nó. `python -m
giao_dien` vẫn chạy được, cùng một hàm `main`.

**`scan` mặc định là backend `agent_sdk`**, khác `python -m agent run` vốn mặc định `scripted`.
`agent/cli.py` mặc định `scripted` vì nó là công cụ của **người làm đồ án**, và mặc định đó chặn
một run tốn hạn mức lỡ tay. Lệnh này là công cụ của **người dùng**, người gõ `scan` là muốn quét
thật. Cái chặn lỡ tay chuyển sang một câu xác nhận có nói rõ chi phí, bỏ qua được bằng `--yes`.
Chỗ này chờ người học chốt, phụ chú mục 401 điểm 2.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from giao_dien import ho_so as hs
from giao_dien import man_hinh as mh
from giao_dien.bao_cao import CAU_HINH_MAC_DINH

GOC = Path(__file__).resolve().parents[1]
TEN_LENH = "api-agent"

KY_HIEU = {"dat": ("✓", mh.XANH_LA), "canh_bao": ("!", mh.VANG), "hong": ("✗", mh.DO)}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TEN_LENH,
        description="Kiểm thử bảo mật REST API từ đặc tả OpenAPI: hướng dẫn, theo dõi, báo cáo",
    )
    # Không kèm lệnh con thì mở giao diện web, mục 403 `DECISIONS.md`.
    sub = p.add_subparsers(dest="lenh")

    w = sub.add_parser("web", help="Mở giao diện web, mặc định khi không kèm lệnh con")
    w.add_argument("--port", type=int, default=8765, help="Cổng trên 127.0.0.1, mặc định 8765")
    w.add_argument(
        "--no-browser", action="store_true", dest="khong_mo", help="Không tự mở trình duyệt"
    )

    i = sub.add_parser("init", help="Đọc đặc tả, hỏi tài khoản thử nghiệm, ghi hồ sơ quét")
    i.add_argument(
        "--spec", required=True, metavar="FILE", help="Đặc tả OpenAPI 3.x, JSON hoặc YAML"
    )
    i.add_argument(
        "--out", dest="ra", metavar="FILE", help="Nơi ghi hồ sơ. Mặc định profiles/<mục tiêu>.yaml"
    )

    k = sub.add_parser("check", help="Kiểm trước khi chạy: đặc tả, phạm vi, mục tiêu, đăng nhập")
    k.add_argument(
        "--profile", required=True, dest="ho_so", metavar="FILE", help="Hồ sơ quét do `init` ghi ra"
    )
    k.add_argument("--backend", default="agent_sdk", choices=["agent_sdk", "scripted"])

    q = sub.add_parser("scan", help="Chạy một đợt kiểm thử, theo dõi trực tiếp, rồi ra báo cáo")
    q.add_argument(
        "--profile", required=True, dest="ho_so", metavar="FILE", help="Hồ sơ quét do `init` ghi ra"
    )
    q.add_argument("--backend", default="agent_sdk", choices=["agent_sdk", "scripted"])
    q.add_argument(
        "--script",
        metavar="FILE",
        help="Kịch bản cho backend scripted, để chạy thử không tốn model",
    )
    q.add_argument(
        "--prompt-config",
        dest="prompt_config",
        metavar="NAME",
        help=f"Cấu hình prompt, mặc định {CAU_HINH_MAC_DINH}",
    )
    q.add_argument(
        "--out",
        dest="ra",
        metavar="DIR",
        help="Thư mục kết quả. Mặc định runs/scan/<mục tiêu>-<giờ>",
    )
    q.add_argument("--yes", "-y", action="store_true", help="Không hỏi xác nhận trước khi chạy")
    q.add_argument(
        "--allow-holdout",
        action="store_true",
        dest="giu_kin",
        help="Cho phép chạy trên mục tiêu thuộc tập giữ kín của đồ án. Cần một mục DECISIONS.md "
        "ghi trước khi chạy",
    )
    q.add_argument(
        "--skip-checks",
        action="store_true",
        dest="bo_qua_kiem",
        help="Chạy kể cả khi bước kiểm trước có dòng hỏng",
    )

    b = sub.add_parser("report", help="Dựng báo cáo HTML và Markdown cho một thư mục run")
    b.add_argument("run", metavar="RUN_DIR", help="Thư mục run, chứa run.json và findings.json")
    return p


# ------------------------------------------------------------------------------- in ra


def _but() -> mh.But:
    return mh.But(sys.stdout.isatty())


def in_kiem(kq: list) -> None:  # type: ignore[type-arg]
    but = _but()
    print(but.mau("Kiểm trước khi chạy", mh.DAM))
    for k in kq:
        kh, ma = KY_HIEU.get(k.trang_thai, ("?", ""))
        print(f"  {but.mau(kh, ma)} {k.ten:<24} {k.chi_tiet}")
        if k.cach_sua and k.trang_thai != "dat":
            print(f"    {but.mau('cách sửa:', mh.MO)} {k.cach_sua}")


def _o(dong: list[str], but: mh.But) -> str:
    """Khung kết thúc. Dòng nào dài hơn bề ngang terminal thì bỏ khung, in thẳng.

    Bản đầu ép khung về bề ngang terminal, nên khi đường dẫn tới báo cáo dài hơn thì dòng ấy tràn
    viền phải và khung vỡ. Cắt đường dẫn thì người dùng không mở được báo cáo, nên bỏ khung.
    """
    w = max(mh.rong(x) for x in dong) + 4
    if w > mh.do_rong_man():
        return "\n".join([but.mau("API-AGENT", mh.DAM + mh.XANH_LA), *dong])
    ra = [but.mau("╭─ API-AGENT " + "─" * max(0, w - 13) + "╮", mh.XANH_LA)]
    for x in dong:
        pad = " " * max(0, w - 2 - mh.rong(x))
        ra.append(but.mau("│", mh.XANH_LA) + " " + x + pad + but.mau("│", mh.XANH_LA))
    ra.append(but.mau("╰" + "─" * (w - 1) + "╯", mh.XANH_LA))
    return "\n".join(ra)


def in_ket_thuc(run_dir: Path) -> int:
    """Dựng báo cáo rồi in khung kết thúc, soi panel cuối của Strix `interface/cli.py:224`."""
    from giao_dien.bao_cao import _cau_chi_phi, _cau_dung, ghi_bao_cao, nhan_muc_cao_nhat
    from giao_dien.tri_thuc import MUC, NHAN_MUC

    but = _but()
    if not (run_dir / "run.json").exists():
        print(f"Không thấy {run_dir / 'run.json'}, không dựng được báo cáo.", file=sys.stderr)
        return 1
    p_html, p_md, bc = ghi_bao_cao(run_dir, goc_repo=GOC)
    dem = bc.dem()
    xn = sum(bc.dem(phan_quyet="phan_quyet").values())
    tom = " · ".join(
        but.mau(f"{NHAN_MUC[m]} {dem[m]}", mh.MAU_MUC[m] if dem[m] else mh.MO) for m in MUC
    )
    dau = "Kiểm thử hoàn tất" if bc.hoan_tat else f"Kết thúc sớm: {_cau_dung(bc)}"
    dong = [
        but.mau(dau, mh.DAM + (mh.XANH_LA if bc.hoan_tat else mh.VANG)),
        "",
        f"Mục tiêu   {bc.base_url}  {bc.muc_tieu}",
        f"Nặng nhất  {but.mau(nhan_muc_cao_nhat(bc), mh.MAU_MUC.get(bc.muc_rui_ro, mh.DAM))}",
        f"Lỗ hổng    {tom}",
        f"           tổng {len(bc.phat_hien)}, {xn} đã xác nhận",
        f"Đợt chạy   {bc.thoi_luong} · {bc.so_request} request · {bc.luot} lượt",
        f"Chi phí    {_cau_chi_phi(bc)}",
        "",
        f"Báo cáo    {_tuong_doi(p_html)}",
        f"           {_tuong_doi(p_md)}",
        f"Bằng chứng {_tuong_doi(run_dir / 'evidence.sqlite')}",
        f"Tái hiện   {_tuong_doi(run_dir / 'poc')}/",
        "",
        f"Mở báo cáo xdg-open {_tuong_doi(p_html)}",
    ]
    print(_o(dong, but))
    return 0


def _tuong_doi(p: Path) -> str:
    try:
        return str(p.resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(p)


# ------------------------------------------------------------------------------- các lệnh


def lenh_init(args: argparse.Namespace) -> int:
    from giao_dien.khoi_tao import chay_hoi

    try:
        chay_hoi(args.spec, ra=args.ra)
    except hs.LoiHoSo as e:
        print(f"Dừng: {e}", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        print("\nĐã huỷ, không ghi hồ sơ.", file=sys.stderr)
        return 1
    return 0


def lenh_kiem(args: argparse.Namespace) -> int:
    from giao_dien.kiem_truoc import co_hong, kiem

    kq = kiem(args.ho_so, backend=args.backend)
    in_kiem(kq)
    return 1 if co_hong(kq) else 0


def lenh_agent_run(
    *,
    spec_path: Path,
    cfg: Path,
    backend: str,
    out: Path,
    script: str | None = None,
    prompt_config: str | None = None,
    giu_kin: bool = False,
) -> list[str]:
    """Lệnh `python -m agent run` cho một đợt quét. Dùng chung cho `scan` và giao diện web."""
    lenh = [
        sys.executable,
        "-m",
        "agent",
        "run",
        "--spec",
        str(spec_path),
        "--config",
        str(cfg),
        "--backend",
        backend,
        "--out",
        str(out),
        "--tien-do-json",
    ]
    if script:
        lenh += ["--script", script]
    # Không chọn thì dùng cấu hình mặc định của công cụ, chứ mặc định của `agent run` là nhánh mốc
    # `full` của phép đo. Mục 405 `DECISIONS.md`.
    lenh += ["--prompt-config", prompt_config or CAU_HINH_MAC_DINH]
    if giu_kin:
        lenh.append("--tieu-tap-giu-kin")
    return lenh


def lenh_web(args: argparse.Namespace) -> int:
    from giao_dien.web import chay_web

    return chay_web(args.port, mo_trinh_duyet=not args.khong_mo)


def lenh_quet(args: argparse.Namespace) -> int:
    from giao_dien.kiem_truoc import co_hong, kiem
    from giao_dien.theo_doi import ThongTinQuet, chay_va_theo_doi
    from tools.spec import Spec

    but = _but()
    if args.backend == "scripted" and not args.script:
        print("backend scripted cần --script, vì nó không gọi model nào.", file=sys.stderr)
        return 2
    try:
        ho_so = hs.doc(args.ho_so)
    except hs.LoiHoSo as e:
        print(f"Dừng: {e}", file=sys.stderr)
        return 1

    kq = kiem(args.ho_so, backend=args.backend)
    in_kiem(kq)
    if co_hong(kq) and not args.bo_qua_kiem:
        print(but.mau("\nCó bước kiểm hỏng, chưa chạy. Sửa theo gợi ý ở trên rồi chạy lại.", mh.DO))
        return 1

    spec_path = Path(str(ho_so["spec"])).resolve()
    try:
        spec = Spec.from_file(spec_path)
    except Exception as e:
        print(f"Dừng: không đọc được đặc tả {spec_path.name}: {e}", file=sys.stderr)
        return 1
    app = str(ho_so.get("app") or "muc_tieu")
    from eval.cham import APP_GIU_KIN

    # Chặn ở đây, **trước** câu xác nhận. Lõi cũng chặn, `agent/cli.py:209`, nhưng chặn ở đó thì
    # người dùng đã gõ xác nhận và màn hình theo dõi đã mở rồi mới thấy lỗi.
    giu_kin = args.backend == "agent_sdk" and app in APP_GIU_KIN
    if giu_kin and not args.giu_kin:
        print(
            but.mau(
                f"\nDừng: {app} thuộc tập giữ kín của đồ án, docs/PLAN_CAI_THIEN.md:54. Thêm "
                "--allow-holdout nếu đã ghi một mục DECISIONS.md cho lần chạy này.",
                mh.DO,
            )
        )
        return 1
    out = Path(args.ra or f"runs/scan/{app}-{time.strftime('%Y%m%d-%H%M%S')}").resolve()
    max_turns = int(ho_so.get("max_turns") or 300)
    tk = (
        ho_so.get("identities", {}).get("identities", {})
        if isinstance(ho_so.get("identities"), dict)
        else {}
    )
    model = str(ho_so.get("model") or "claude-opus-5")
    cau_hinh = args.prompt_config or str(ho_so.get("prompt_config") or CAU_HINH_MAC_DINH)

    print()
    print(but.mau("Kế hoạch", mh.DAM))
    print(
        f"  Mục tiêu    {ho_so['base_url']}  "
        f"({spec.title} {spec.version}, {len(spec.operations)} operation)"
    )
    print(f"  Tài khoản   {', '.join(sorted(tk)) or 'không có, chỉ khuyết danh'}")
    print(f"  Model       {model}, cấu hình {cau_hinh}, backend {args.backend}")
    print(f"  Ngân sách   tối đa {max_turns} lượt")
    print(f"  Kết quả     {_tuong_doi(out)}")
    if giu_kin:
        print(but.mau(f"  Tập giữ kín {app}, đã xác nhận bằng --allow-holdout", mh.VANG))
    if args.backend == "agent_sdk":
        # Số đo trên 30 run `done` của `runs/v18-vampi`, xem `khoi_tao.py` bước 4.
        print(
            but.mau(
                "  Đây là một đợt chạy THẬT bằng model, tốn hạn mức.\n"
                "  Đo trên 30 đợt VAmPI: trung vị\n"
                "  31 phút và 13,3 usd quy đổi theo đơn giá API.",
                mh.VANG,
            )
        )
        print(but.mau("  Nó gửi request tấn công thật tới mục tiêu ở trên.", mh.VANG))
    if not args.yes:
        try:
            tl = input("\nBắt đầu? (c/k) [k]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            tl = ""
        if not tl.startswith("c"):
            print("Đã huỷ.")
            return 1

    tt = ThongTinQuet(
        muc_tieu=f"{spec.title} {spec.version}".strip(),
        base_url=str(ho_so["base_url"]),
        model=model,
        cau_hinh=cau_hinh,
        backend=args.backend,
        max_turns=max_turns,
        thu_muc=out,
    )
    try:
        hs.mo_rong(ho_so, os.environ)
    except hs.LoiHoSo as e:
        # Với `--bo-qua-kiem` thì bước kiểm không chặn được hồ sơ thiếu biến, nên chặn ở đây.
        print(f"Dừng: {e}", file=sys.stderr)
        return 1
    with hs.vat_lieu_hoa(ho_so) as cfg:
        lenh = lenh_agent_run(
            spec_path=spec_path,
            cfg=cfg,
            backend=args.backend,
            out=out,
            script=str(Path(args.script).resolve()) if args.script else None,
            # `cau_hinh` chứ `args.prompt_config`: bản trước bỏ qua `prompt_config` của hồ sơ dù
            # dòng "Kế hoạch" in nó ra: màn hình nói một cấu hình mà lệnh chạy một cấu hình khác.
            prompt_config=cau_hinh,
            giu_kin=giu_kin,
        )
        kq_chay = chay_va_theo_doi(lenh, tt, cwd=GOC, spec=spec)

    if kq_chay.loi and not (out / "run.json").exists():
        print(
            but.mau("Đợt chạy hỏng trước khi kịp ghi kết quả. Dòng lỗi cuối:", mh.DO),
            file=sys.stderr,
        )
        for d in kq_chay.loi[-12:]:
            print("  " + d, file=sys.stderr)
        return kq_chay.ma_thoat or 1
    print()
    in_ket_thuc(out)
    return kq_chay.ma_thoat


def lenh_bao_cao(args: argparse.Namespace) -> int:
    return in_ket_thuc(Path(args.run))


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.lenh is None:
        args = build_parser().parse_args(["web"])
    lenh = {
        "web": lenh_web,
        "init": lenh_init,
        "check": lenh_kiem,
        "scan": lenh_quet,
        "report": lenh_bao_cao,
    }
    return lenh[args.lenh](args)
