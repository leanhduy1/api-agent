"""Dựng phần phân tích kỹ thuật của một lỗ hổng từ trường `description` do agent viết.

**Vì sao có module này, 18/11/2026.** Người học nhờ một subagent đánh giá phần nào của phân tích
thật sự đáng giữ, phần nào lan man. Lượt đánh giá ấy phân loại 267 câu trên 15 lỗ hổng của hai run
`runs/v18-vampi`, và cho ba kết luận, cả ba đo được:

1. **Khoảng 75 phần trăm ký tự đáng giữ.** Nhóm lớn nhất, 29,8 phần trăm, là các câu loại trừ giả
   thuyết có căn cứ, đúng thứ người kiểm lại cần. Nên không viết lại văn gốc, chỉ cắt có chọn lọc.
2. **Bộ tách cũ làm mất nội dung**, nặng hơn chuyện dài dòng: 12 trên 27 lỗ hổng mất hẳn khối "điều
   làm đổi mức" và 7 mất hẳn khối "giả thuyết đã loại trừ", vì danh sách dấu hiệu thiếu những cách
   nói agent thật sự dùng, như "Cái sẽ làm mức nghiêm trọng đổi" hay "Lập luận ngược đã chạy". Một
   chỗ còn **đảo nghĩa**: câu "điều tôi khẳng định chỉ gồm hai phần đã đo: (1)... (2)..." bị dựng
   thành hai gạch đầu dòng dưới tiêu đề "giả thuyết đã loại trừ".
3. **Khoảng 25 phần trăm cắt hoặc chuyển được**, theo bảy luật xếp theo lợi ích trên rủi ro. Module
   này cài năm luật rủi ro thấp, và **không** cài luật cắt theo từ vựng harness, vì luật ấy
   cắt trúng phần chứng minh của ba lỗ hổng. Từ vựng nội bộ được **dịch** chứ không cắt.

**Mỗi luật, đúng như lượt đánh giá đề xuất:**

- **L1, bỏ:** câu mở đầu bằng số request và chỉ nhắc lại request đã in nguyên văn ở bước tái hiện
- **L3, bỏ:** câu rào đón không mang dữ kiện, theo một danh sách đóng
- **L4, chuyển vào khối gập:** câu kể quy trình nội bộ của công cụ, như lý do chọn lớp hay chỗ neo,
  tính từ câu khớp tới hết đoạn, vì một đoạn chọn lớp thường dài nhiều câu
- **L5, bỏ:** câu mở đầu bằng "Tôi không chép giá trị", vì báo cáo đã che và đã in số request
- **L6, gắn nhãn:** tác động suy diễn về hạ tầng ngoài phạm vi đo, như WAF hay SIEM, vào một mục
  riêng "suy luận, chưa đo" chứ không cắt, vì có lỗ hổng mà chính câu ấy là lý do đáng nộp
- **L7, chuyển:** câu điều kiện đổi mức nằm lẫn trong một giả thuyết, khi lỗ hổng chưa có khối đổi
  mức riêng

**Đây vẫn là cắt chữ theo dấu hiệu, không hiểu nghĩa.** Cách chắc là bắt agent nộp các trường riêng,
cơ chế, giả thuyết đã loại, đổi mức, ghi chú quy trình. Việc ấy phải sửa `tools/`, tức đổi
`code_sha256` giữa lúc ma trận E của mục 400 đang dở, nên để sau.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Ranh câu. Không cắt ngay sau một số thứ tự kiểu `1.`, vì đó là đầu một danh sách chứ hết câu. Bản
# đầu cắt ở đó nên số `1.` trôi ra cuối đoạn, thấy ở ba chỗ trong báo cáo `full_v19/lan-3`.
_HET_CAU = re.compile(r"(?<![\s(:]\d\.)(?<![\s(:]\d\d\.)(?<=[.!?])\s+(?=[A-ZÀ-Ỹ`\"(*])")

# Đầu khối giả thuyết. "Lập luận ngược" là cách `full_v19` ưa dùng, 6 lần trong một run, và bản đầu
# thiếu nó nên 7 lỗ hổng mất hẳn khối này.
_GIA_THUYET = re.compile(
    r"(?i)(lượt cãi ngược|tự cãi ngược|cãi ngược lại|lập luận ngược|tự phản biện)"
)

# Đầu khối đổi mức. Gồm mọi cách nói lượt đánh giá đếm được: "Điều sẽ làm đổi mức", "Điều sẽ đổi
# mức nghiêm trọng", "Cái sẽ làm mức nghiêm trọng đổi", "Mẩu bằng chứng sẽ làm mức nghiêm trọng
# đổi", "Thứ sẽ hạ mức nếu có", "ĐIỀU GÌ LÀM MỨC NGHIÊM TRỌNG ĐỔI". Cố ý **không** gồm "Điều đó
# hạ mức nhưng", vì cụm ấy nằm giữa một lập luận chứ mở một khối.
_DOI_MUC = re.compile(
    r"(?i)(điều|cái|thứ|mẩu bằng chứng)(\s+gì)?(\s+sẽ)?"
    r"(\s+làm(\s+cho)?)?\s+(đổi|hạ|nâng|thay đổi|làm đổi)\s+mức"
    r"|(điều|cái|thứ|mẩu bằng chứng)(\s+gì)?(\s+sẽ)?\s+làm\s+mức(\s+nghiêm\s+trọng)?"
    r"\s+(đổi|thay đổi|hạ|lên)"
)

# Câu điều kiện đổi mức nằm trong một giả thuyết, luật L7.
_CAU_DOI_MUC = re.compile(r"(?i)mức(\s+nghiêm\s+trọng)?\s+(sẽ\s+)?(hạ|lên|tụt|tăng)(\s+xuống)?")

# Số thứ tự đầu một mục danh sách.
_DAU_MUC = re.compile(r"^\s*(\(\d+\)|\([a-z]\)|\d+\.)\s+")

# L1: câu mở đầu bằng số request, và mọi số request nó nhắc tới.
_DAU_ID = re.compile(r"(?i)^\**\(?(req|request|response)[\s_]*(id)?\s*[=#\s]?\s*\d{1,4}\b")
_ID = re.compile(r"(?i)\b(?:req|request|response)[\s_]*(?:id)?\s*[=#\s]?\s*(\d{1,4})\b")
# Dấu hiệu một câu đang phản biện. Câu như vậy không bị L1 bỏ dù nó mở bằng số request.
_PHAN_BIEN = re.compile(r"(?i)(đã loại|loại trừ|không phải|cãi ngược|lập luận ngược|giả thuyết)")

# L3: câu rào đón, danh sách đóng.
_RAO_DON = (
    re.compile(r"(?i)^\**(chuỗi suy luận|phân tích|tóm lại|kết luận)\.?\**$"),
    re.compile(r"(?i)^tôi loại nó bằng \w+ quan sát đo được\.?$"),
    re.compile(r"(?i)^con số \d+ là con số tôi đo"),
)
_CUM_RAO_DON = re.compile(r"(?i)^điều này giúp làm gì tiếp(,\s*cụ thể)?:\s*")

# L4: dấu hiệu quy trình nội bộ, danh sách đóng, ở đầu câu.
_QUY_TRINH = re.compile(
    r"(?i)(theo chỉ dẫn|theo luật \"|nằm ngoài phần việc được giao|nếu bộ chấm|phình tử số"
    r"|chốt nộp từ chối|ghi chú về phân loại|vì sao tôi chọn lớp|làm chỗ neo|tôi nộp một finding"
    r"|không tách thành finding|vì sao lớp này không cần đối chứng|phá phép thử của"
    r"|agent khác đang chạy|kho tri thức đòi|nộp thành dòng riêng"
    r"|gộp (cả hai nửa )?vào (đây|đúng một dòng))"
)
_DAU_QUY_TRINH = 60

# L5: câu chỉ nói lại chính sách che giá trị.
_KHONG_CHEP = re.compile(r"(?i)^\**(tôi không chép giá trị|theo luật \"đừng chép giá trị)")

# L6: tác động suy diễn về hạ tầng ngoài phạm vi đo.
_SUY_LUAN = re.compile(
    r"(?i)(reverse proxy|fail2ban|\bsiem\b|\bwaf\b|crawler|từ một xss|từ lịch sử trình duyệt)"
)

# Từ vựng nội bộ, **dịch** chứ cắt. Lượt đánh giá đo được luật cắt theo từ vựng cắt trúng phần
# chứng minh của ba lỗ hổng, ví dụ "harness không đăng nhập lại được danh tính user1 nữa" là tác
# động đã đo mạnh nhất của một lỗ hổng BOLA.
TU_NOI_BO: tuple[tuple[str, str], ...] = (
    ("as_identity=", "danh tính "),
    ("as_identity", "danh tính"),
    ("request_id", "request số"),
    ("response_id", "response số"),
    ("khai_token_tu_ky", "khai báo token tự ký"),
    ("nguon_goc=tu_ky", "nguồn gốc tự ký"),
    ("duong_dan_ngoai_dac_ta", "trường đường dẫn ngoài đặc tả"),
    ("IdentityError", "lỗi đăng nhập"),
    ("harness", "công cụ kiểm thử"),
    ("Harness", "Công cụ kiểm thử"),
)


def dich(s: str) -> str:
    for cu, moi in TU_NOI_BO:
        s = s.replace(cu, moi)
    return s


@dataclass(frozen=True)
class Khoi:
    """Một khối văn: một đoạn dẫn, cộng các mục danh sách nếu có."""

    dan: str
    muc: tuple[str, ...] = ()


@dataclass(frozen=True)
class PhanTich:
    phan_tich: tuple[Khoi, ...] = ()
    gia_thuyet: tuple[Khoi, ...] = ()
    doi_muc: tuple[str, ...] = ()
    suy_luan: tuple[str, ...] = ()
    quy_trinh: tuple[str, ...] = ()
    da_bo: tuple[str, ...] = field(default=(), compare=False)


# ------------------------------------------------------------------------------- tiện ích


def _cau(s: str) -> list[str]:
    return [x for x in _HET_CAU.split(s) if x.strip()]


DOAN_TOI_DA = 600


def _doan(s: str) -> list[str]:
    """Chia một khối văn thành đoạn. Giữ chỗ xuống đoạn của agent, nếu không có thì gom câu.

    Một câu mở bằng số thứ tự kiểu `(2)` luôn dính vào đoạn đang gom, để một danh sách không bị
    chẻ đôi giữa hai đoạn.
    """
    s = s.strip()
    if not s:
        return []
    if "\n\n" in s:
        return [x.strip() for x in s.split("\n\n") if x.strip()]
    ra: list[str] = []
    cur = ""
    for cau in _cau(" ".join(s.split())):
        if cur and len(cur) + len(cau) > DOAN_TOI_DA and not _DAU_MUC.match(cau):
            ra.append(cur)
            cur = cau
        else:
            cur = f"{cur} {cau}".strip()
    if cur:
        ra.append(cur)
    return ra


def _doan_tac_gia(s: str) -> list[str]:
    """Chia theo chỗ xuống đoạn của agent. Không có thì cả khối là một đoạn, gộp khoảng trắng."""
    s = s.strip()
    if not s:
        return []
    if "\n\n" in s:
        return [x.strip() for x in s.split("\n\n") if x.strip()]
    return [" ".join(s.split())]


def _dau_cau_khop(s: str, mau: re.Pattern[str], tu: int = 0) -> int:
    """Chỉ số đầu câu của **câu đầu tiên mở bằng** dấu hiệu `mau`, tính từ `tu`. `-1` nếu không có.

    Chỉ nhận dấu hiệu ở đầu câu, bỏ qua dấu sao của chữ đậm. Bản đầu nhận dấu hiệu ở bất cứ đâu, nên
    một cụm "cãi ngược lại" giữa câu cũng mở khối mới.
    """
    for m in mau.finditer(s, tu):
        dau = max(s.rfind(". ", 0, m.start()), s.rfind("\n", 0, m.start()))
        dau = 0 if dau < 0 else dau + (2 if s[dau] == "." else 1)
        if s[dau : m.start()].strip(" *\n") == "":
            return dau
    return -1


def _hoa(s: str) -> str:
    return s[:1].upper() + s[1:]


# Ứng viên đầu một mục danh sách: `1.`, `(1)` hoặc `(a)` đứng sau một dấu kết câu hay dấu hai chấm.
_UNG_VIEN = re.compile(r"(?<=[.:;!?\"”*])\s+(?:\((\d{1,2})\)|\(([a-h])\)|(\d{1,2})\.)\s")
_DAN_GIA_THUYET = re.compile(r"(?i)cãi ngược|lập luận|phản biện|giả thuyết|điểm|quan sát")


def _so_muc(m: re.Match[str]) -> tuple[str, int]:
    """Kiểu và số thứ tự của một ứng viên, `a` tính là 1."""
    if m.group(1):
        return "()", int(m.group(1))
    if m.group(2):
        return "(a)", ord(m.group(2)) - ord("a") + 1
    return ".", int(m.group(3))


def _cau_truc(doan: str, can_dau_hieu: bool) -> list[tuple[str, tuple[str, ...]]]:
    """Một đoạn thành các khối `(lời dẫn, các mục)`, dựng danh sách khi gặp `dẫn: 1. ... 2. ...`.

    Tìm danh sách **trước** khi gom câu thành đoạn 600 ký tự. Bản đầu gom trước, nên một danh sách
    dài bị chẻ ngang giữa hai đoạn và mục 2 mở đầu đoạn sau. Chỉ nhận các số liền nhau bắt đầu từ
    1, nên một số `(1)` lạc trong mục 3 không mở danh sách mới.

    Với khối giả thuyết, `can_dau_hieu` bắt câu dẫn phải mang dấu hiệu phản biện. Đó là chỗ sửa ca
    đảo nghĩa: "điều tôi khẳng định chỉ gồm hai phần đã đo: (1)... (2)..." không bị dựng thành danh
    sách giả thuyết.
    """
    ung_vien = list(_UNG_VIEN.finditer(doan))
    for k, m in enumerate(ung_vien):
        kieu, so = _so_muc(m)
        # Câu dẫn kết bằng dấu hai chấm. Khối giả thuyết nhận cả dấu chấm, vì agent hay viết một
        # tiêu đề đậm kiểu "**Lập luận ngược mà tôi đã xét.** 1. ...", và câu dẫn ấy vẫn phải mang
        # dấu hiệu phản biện ở bước dưới.
        ket = doan[: m.start()].rstrip(" *")[-1:]
        if so != 1 or not (ket == ":" or (can_dau_hieu and ket == ".")):
            continue
        dau_dan = _dau_cau_khop_vi_tri(doan, m.start())
        dan = doan[dau_dan : m.start()].strip()
        if can_dau_hieu and not _DAN_GIA_THUYET.search(dan):
            continue
        moc = [m]
        for m2 in ung_vien[k + 1 :]:
            if _so_muc(m2) == (kieu, len(moc) + 1):
                moc.append(m2)
        if len(moc) < 2:
            continue
        muc = [
            doan[a.end() : (moc[n + 1].start() if n + 1 < len(moc) else len(doan))].strip()
            for n, a in enumerate(moc)
        ]
        truoc = [(x, ()) for x in _doan(doan[:dau_dan])]
        return [*truoc, (dan, tuple(_hoa(x) for x in muc))]
    return [(x, ()) for x in _doan(doan)]


def _dau_cau_khop_vi_tri(s: str, i: int) -> int:
    """Chỉ số đầu câu chứa vị trí `i`."""
    cau = 0
    for m in _HET_CAU.finditer(s, 0, i):
        cau = m.end()
    return cau


# ------------------------------------------------------------------------------- dựng


def phan_tich_agent(s: str, id_da_in: set[int] | None = None) -> PhanTich:
    """Tách và lọc mô tả của agent. `id_da_in` là số các request đã in ở bước tái hiện."""
    id_da_in = id_da_in or set()
    s = s.strip()
    if not s:
        return PhanTich()

    # Khối đổi mức ưu tiên chỗ nằm sau khối giả thuyết, vì agent thường viết theo thứ tự phân
    # tích, cãi ngược, đổi mức. Không có thì nhận chỗ đầu tiên ở bất cứ đâu.
    i_gt = _dau_cau_khop(s, _GIA_THUYET)
    i_dm = _dau_cau_khop(s, _DOI_MUC, i_gt + 1) if i_gt >= 0 else -1
    if i_dm < 0:
        i_dm = _dau_cau_khop(s, _DOI_MUC)
    moc = sorted(x for x in (i_gt, i_dm) if x >= 0)
    pt_tho = s[: moc[0]] if moc else s

    def doan_tu(i: int) -> str:
        sau = [x for x in moc if x > i]
        return s[i : sau[0]] if sau else s[i:]

    gt_tho = doan_tu(i_gt) if i_gt >= 0 else ""
    dm_tho = doan_tu(i_dm) if i_dm >= 0 else ""

    bo: list[str] = []
    quy_trinh: list[str] = []
    suy_luan: list[str] = []

    def la_quy_trinh(c: str) -> bool:
        m = _QUY_TRINH.search(c)
        return m is not None and m.start() <= _DAU_QUY_TRINH

    def loc(doan: str, la_pt: bool) -> str:
        """Lọc các câu của một đoạn theo L1, L3, L4, L5, L6. Trả đoạn đã lọc.

        L4 chuyển cả dải từ câu quy trình đầu tới câu quy trình cuối của đoạn, vì một đoạn chọn lớp
        thường dài nhiều câu mà chỉ câu đầu và câu cuối mang dấu hiệu. Bản đề xuất chuyển tới hết
        đoạn, và trên đoạn gom 600 ký tự thì "hết đoạn" là một ranh tuỳ tiện.
        """
        cau = [c.strip() for c in _cau(doan)]
        qt = [k for k, c in enumerate(cau) if la_quy_trinh(c)]
        if qt:
            quy_trinh.append(" ".join(cau[qt[0] : qt[-1] + 1]))
            cau = cau[: qt[0]] + cau[qt[-1] + 1 :]
        giu: list[str] = []
        for c in cau:
            if (
                la_pt
                and _DAU_ID.match(c)
                and not _PHAN_BIEN.search(c)
                and {int(x) for x in _ID.findall(c)} <= id_da_in
            ):
                bo.append(c)
                continue
            if any(p.search(c) for p in _RAO_DON) or _KHONG_CHEP.match(c):
                bo.append(c)
                continue
            c = _hoa(_CUM_RAO_DON.sub("", c))
            if la_pt and _SUY_LUAN.search(c):
                suy_luan.append(c)
                continue
            giu.append(c)
        return " ".join(giu)

    def dung(tho: str, can_dau_hieu: bool, la_pt: bool) -> list[Khoi]:
        ra: list[Khoi] = []
        for d in _doan_tac_gia(tho):
            for dan, muc in _cau_truc(d, can_dau_hieu):
                dan_loc = loc(dan, la_pt)
                muc_loc = tuple(x for x in (loc(m, la_pt) for m in muc) if x)
                if dan_loc or muc_loc:
                    ra.append(Khoi(dan_loc, muc_loc))
        return ra

    phan_tich = dung(pt_tho, can_dau_hieu=False, la_pt=True)
    doi_muc: list[str] = [k.dan for k in dung(dm_tho, False, False) if k.dan]
    doi_muc += [m for k in dung(dm_tho, False, False) for m in k.muc]
    gia_thuyet_ds: list[Khoi] = []
    for k in dung(gt_tho, can_dau_hieu=True, la_pt=False):
        # L7: giả thuyết mang câu đổi mức, khi lỗ hổng chưa có khối đổi mức. Mục mở đầu bằng câu
        # đổi mức thì chuyển cả mục, còn câu đổi mức ở cuối mục thì chuyển riêng câu ấy.
        if not dm_tho and k.muc:
            muc_moi: list[str] = []
            for m in k.muc:
                cau = _cau(m)
                if cau and _CAU_DOI_MUC.search(cau[0]):
                    doi_muc.append(m)
                    continue
                if len(cau) > 1 and _CAU_DOI_MUC.search(cau[-1]):
                    doi_muc.append(cau[-1].strip())
                    m = " ".join(cau[:-1])
                muc_moi.append(m)
            k = Khoi(k.dan, tuple(muc_moi))
        if k.dan or k.muc:
            gia_thuyet_ds.append(k)

    def dich_khoi(k: Khoi) -> Khoi:
        return Khoi(dich(k.dan), tuple(dich(x) for x in k.muc))

    return PhanTich(
        phan_tich=tuple(dich_khoi(k) for k in phan_tich),
        gia_thuyet=tuple(dich_khoi(k) for k in gia_thuyet_ds),
        doi_muc=tuple(dich(x) for x in doi_muc),
        suy_luan=tuple(dich(x) for x in suy_luan),
        quy_trinh=tuple(dich(x) for x in quy_trinh),
        da_bo=tuple(bo),
    )
