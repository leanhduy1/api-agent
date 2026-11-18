"""Tri thức tĩnh theo lớp lỗ hổng cho báo cáo: OWASP API Top 10 2023, CWE, tác động, khắc phục.

**Bảng này chỉ còn dùng cho Phụ lục A của báo cáo**, hướng dẫn khắc phục gom theo lớp. Bản đầu dán
một đoạn "tác động" và bốn gạch đầu dòng "khắc phục" theo lớp vào **từng** lỗ hổng, và một lượt phản
biện theo chuẩn YesWeHack bắt được đúng hậu quả: lỗi khoá ký JWT được khuyên "giới hạn số lần đăng
nhập sai", lỗi `/createdb` được khuyên "đặt header bảo mật và CORS". Chuẩn YesWeHack nói thẳng
"generic mitigations add zero value". Nên phần tác động của từng lỗ hổng giờ do code rút từ bằng
chứng, và trường `tac_dong` chung theo lớp đã bỏ.

**Vì sao bảng tĩnh mà không để model viết.** `docs/PLAN.md:359` chốt mọi con số và mọi khung của
báo cáo do code điền. Strix để model viết `remediation_steps` cho từng lỗ hổng, xem
`vendor/strix/strix/tools/reporting/tool.py:156-238`, và văn đó may đo hơn. Nhưng nó là **lời khai
của model**, nên hai run cùng một lỗ hổng cho hai hướng khắc phục khác nhau, và không ai kiểm được
câu nào bịa. Ở đây phần khắc phục là hàm thuần của `vuln_class`, có trích nguồn, nên nó tái lập
được. Phân tích riêng của agent cho từng finding vẫn có mặt trong báo cáo, cạnh bảng này, có nhãn.

**Chỗ yếu, nói thẳng:** hướng khắc phục theo lớp là chung cho cả lớp. Nó đúng, không cụ thể tới
từng dòng code. Xem mục 401 `DECISIONS.md`.

**Nguồn:** OWASP API Security Top 10 2023, `https://owasp.org/API-Security/editions/2023/en/0x11-t10/`.
Ánh xạ CWE lấy theo mục "References" của từng trang rủi ro. `INJECTION` không còn là một hạng mục
riêng ở bản 2023, nên nó trỏ về bản 2019 và nói rõ là vậy.

**Tra `vendor/strix/` trước khi viết:** Strix không có bảng ánh xạ lớp sang OWASP nào, vì nó không
có trường lớp lỗ hổng. `cwe` là chuỗi tự do do model nộp. Lệnh tra tái lập được:

    grep -rniE "API1:2023|owasp.org/API-Security" --include="*.py" vendor/strix/strix/

ra 0 dòng.
"""

from __future__ import annotations

from dataclasses import dataclass

_GOC_OWASP = "https://owasp.org/API-Security/editions/2023/en/"


@dataclass(frozen=True)
class TriThucLop:
    """Mọi thứ báo cáo cần nói về một lớp lỗ hổng mà không phụ thuộc run nào."""

    ma: str
    ten: str
    # Tên ngắn dùng trong tiêu đề do code đặt, theo khuôn YesWeHack `<lớp> ở <vị trí>`.
    ngan: str
    owasp: str
    owasp_ten: str
    owasp_url: str
    cwe: tuple[str, ...]
    khac_phuc: tuple[str, ...]


TRI_THUC: dict[str, TriThucLop] = {
    "BOLA": TriThucLop(
        ma="BOLA",
        ten="Phân quyền mức đối tượng bị hỏng",
        ngan="BOLA",
        owasp="API1:2023",
        owasp_ten="Broken Object Level Authorization",
        owasp_url=_GOC_OWASP + "0xa1-broken-object-level-authorization/",
        cwe=("CWE-639", "CWE-285"),
        khac_phuc=(
            "Kiểm quyền sở hữu ở phía máy chủ cho mọi operation nhận định danh đối tượng từ "
            "client, bằng cách so chủ của đối tượng với danh tính trong token.",
            "Lấy danh tính người gọi từ token đã xác thực, không lấy từ tham số đường dẫn hay "
            "thân request.",
            "Dùng định danh khó đoán như UUID để giảm bề mặt dò, nhưng không coi đó là cơ chế "
            "phân quyền.",
            "Viết phép kiểm tự động dùng hai tài khoản cùng vai để khoá hành vi đúng.",
        ),
    ),
    "BROKEN_AUTH": TriThucLop(
        ma="BROKEN_AUTH",
        ten="Xác thực bị hỏng",
        ngan="Xác thực hỏng",
        owasp="API2:2023",
        owasp_ten="Broken Authentication",
        owasp_url=_GOC_OWASP + "0xa2-broken-authentication/",
        cwe=("CWE-287", "CWE-307"),
        khac_phuc=(
            "Ký token bằng khoá bí mật đủ dài, sinh ngẫu nhiên lúc triển khai và lưu ngoài mã "
            "nguồn. Xoay khoá ngay nếu khoá hiện tại đã lộ.",
            "Cố định thuật toán ký ở phía máy chủ và từ chối `alg: none` cùng mọi thuật toán "
            "không mong đợi.",
            "Giới hạn số lần đăng nhập sai theo tài khoản và theo nguồn.",
            "Đặt hạn dùng ngắn cho token truy cập và có cơ chế thu hồi.",
        ),
    ),
    "BOPLA": TriThucLop(
        ma="BOPLA",
        ten="Phân quyền mức thuộc tính đối tượng bị hỏng",
        ngan="BOPLA",
        owasp="API3:2023",
        owasp_ten="Broken Object Property Level Authorization",
        owasp_url=_GOC_OWASP + "0xa3-broken-object-property-level-authorization/",
        cwe=("CWE-213", "CWE-915"),
        khac_phuc=(
            "Trả về theo một danh sách trường cho phép, định nghĩa riêng cho từng vai, thay vì "
            "tuần tự hoá nguyên đối tượng trong cơ sở dữ liệu.",
            "Chỉ nhận ghi vào các trường khai tường minh. Đặt `additionalProperties: false` trong "
            "schema và kiểm nó ở phía máy chủ.",
            "Không bao giờ để trường đặc quyền như vai, cờ quản trị hay số dư được gán từ thân "
            "request của người dùng.",
            "Gỡ các endpoint gỡ lỗi khỏi bản triển khai thật.",
        ),
    ),
    "RESOURCE_CONSUMPTION": TriThucLop(
        ma="RESOURCE_CONSUMPTION",
        ten="Tiêu thụ tài nguyên không giới hạn",
        ngan="Không giới hạn tài nguyên",
        owasp="API4:2023",
        owasp_ten="Unrestricted Resource Consumption",
        owasp_url=_GOC_OWASP + "0xa4-unrestricted-resource-consumption/",
        cwe=("CWE-770", "CWE-400", "CWE-1333"),
        khac_phuc=(
            "Đặt giới hạn tần suất request theo người dùng và theo nguồn, kèm phản hồi 429.",
            "Khai và cưỡng chế `maxLength`, `maxItems` cho mọi trường đầu vào.",
            "Tránh biểu thức chính quy có quay lui luỹ thừa khi kiểm định dạng đầu vào, hoặc đặt "
            "thời hạn cho bước so khớp.",
            "Giới hạn kích thước trang và kích thước thân request.",
        ),
    ),
    "BFLA": TriThucLop(
        ma="BFLA",
        ten="Phân quyền mức chức năng bị hỏng",
        ngan="BFLA",
        owasp="API5:2023",
        owasp_ten="Broken Function Level Authorization",
        owasp_url=_GOC_OWASP + "0xa5-broken-function-level-authorization/",
        cwe=("CWE-285",),
        khac_phuc=(
            "Mặc định từ chối mọi chức năng, rồi cấp quyền tường minh theo vai.",
            "Kiểm vai ở phía máy chủ cho từng operation quản trị, không dựa vào việc giao diện "
            "ẩn nút.",
            "Tách các chức năng quản trị ra một nhóm đường dẫn riêng, có lớp kiểm quyền chung.",
        ),
    ),
    "SENSITIVE_BUSINESS_FLOW": TriThucLop(
        ma="SENSITIVE_BUSINESS_FLOW",
        ten="Truy cập không giới hạn vào luồng nghiệp vụ nhạy cảm",
        ngan="Luồng nghiệp vụ không giới hạn",
        owasp="API6:2023",
        owasp_ten="Unrestricted Access to Sensitive Business Flows",
        owasp_url=_GOC_OWASP + "0xa6-unrestricted-access-to-sensitive-business-flows/",
        cwe=("CWE-799", "CWE-841"),
        khac_phuc=(
            "Xác định các luồng nghiệp vụ nhạy cảm và đặt giới hạn riêng cho chúng.",
            "Cưỡng chế thứ tự các bước của luồng ở phía máy chủ.",
            "Thêm bước chống tự động hoá cho luồng có giá trị cao.",
        ),
    ),
    "SSRF": TriThucLop(
        ma="SSRF",
        ten="Giả mạo request phía máy chủ",
        ngan="SSRF",
        owasp="API7:2023",
        owasp_ten="Server Side Request Forgery",
        owasp_url=_GOC_OWASP + "0xa7-server-side-request-forgery/",
        cwe=("CWE-918",),
        khac_phuc=(
            "Chỉ cho phép tải từ một danh sách host và giao thức được duyệt.",
            "Chặn dải địa chỉ loopback, link-local và mạng nội bộ, sau khi đã phân giải DNS.",
            "Không trả nguyên văn response của request phía máy chủ cho người gọi.",
        ),
    ),
    "MISCONFIGURATION": TriThucLop(
        ma="MISCONFIGURATION",
        ten="Cấu hình bảo mật sai",
        ngan="Cấu hình sai",
        owasp="API8:2023",
        owasp_ten="Security Misconfiguration",
        owasp_url=_GOC_OWASP + "0xa8-security-misconfiguration/",
        cwe=("CWE-16", "CWE-209"),
        khac_phuc=(
            "Tắt chế độ gỡ lỗi và thông báo lỗi chi tiết ở bản triển khai thật.",
            "Rà và gỡ các endpoint quản trị, khởi tạo dữ liệu hay gỡ lỗi khỏi bề mặt công khai.",
            "Đặt các header bảo mật chuẩn và một chính sách CORS chặt.",
            "Đưa cấu hình bảo mật vào quy trình kiểm trước khi triển khai.",
        ),
    ),
    "INVENTORY": TriThucLop(
        ma="INVENTORY",
        ten="Quản lý danh mục API kém",
        ngan="Lệch danh mục API",
        owasp="API9:2023",
        owasp_ten="Improper Inventory Management",
        owasp_url=_GOC_OWASP + "0xa9-improper-inventory-management/",
        cwe=("CWE-1059",),
        khac_phuc=(
            "Giữ đặc tả OpenAPI là nguồn sự thật và kiểm hành vi thật khớp với nó trong CI.",
            "Liệt kê và gỡ mọi endpoint, phiên bản không còn dùng.",
            "Trả đúng mã trạng thái đặc tả khai cho từng kết cục.",
        ),
    ),
    "UNSAFE_CONSUMPTION": TriThucLop(
        ma="UNSAFE_CONSUMPTION",
        ten="Sử dụng API bên thứ ba thiếu an toàn",
        ngan="Dùng API ngoài thiếu an toàn",
        owasp="API10:2023",
        owasp_ten="Unsafe Consumption of APIs",
        owasp_url=_GOC_OWASP + "0xaa-unsafe-consumption-of-apis/",
        cwe=("CWE-20", "CWE-319"),
        khac_phuc=(
            "Kiểm và làm sạch dữ liệu nhận từ API bên ngoài như với đầu vào của người dùng.",
            "Chỉ gọi dịch vụ ngoài qua kênh mã hoá và giới hạn chuyển hướng.",
            "Đặt thời hạn và giới hạn kích thước cho response từ dịch vụ ngoài.",
        ),
    ),
    "INJECTION": TriThucLop(
        ma="INJECTION",
        ten="Chèn mã",
        ngan="Injection",
        owasp="API8:2019",
        owasp_ten="Injection (bản 2019, bản 2023 không còn hạng mục riêng)",
        owasp_url="https://owasp.org/API-Security/editions/2019/en/0xa8-injection/",
        cwe=("CWE-74", "CWE-89"),
        khac_phuc=(
            "Dùng truy vấn tham số hoá hoặc bộ dựng truy vấn của ORM, không ghép chuỗi.",
            "Kiểm đầu vào theo danh sách cho phép trên kiểu và định dạng.",
            "Chạy tiến trình truy cập dữ liệu với quyền tối thiểu.",
        ),
    ),
}

# Thứ tự xếp và nhãn tiếng Việt của bốn mức. Mức là hàm của lớp cộng trạng thái đối chứng, xem
# `tools/finding.SEVERITY_BASE`, nên báo cáo nói rõ nó không phải một điểm CVSS.
MUC: tuple[str, ...] = ("critical", "high", "medium", "low")
NHAN_MUC: dict[str, str] = {
    "critical": "Nghiêm trọng",
    "high": "Cao",
    "medium": "Trung bình",
    "low": "Thấp",
}

NHAN_PHAN_QUYET: dict[str, str] = {
    "phan_quyet": "Đã xác nhận",
    "de_xuat": "Nghi vấn, chưa xác nhận",
}

# Căn cứ mà code đã đo để chấp nhận một phán quyết. Từ vựng ở `tools/finding.CO_SO_*`.
NHAN_CO_SO: dict[str, str] = {
    "doi_chung_khac_biet": "Request đối chứng cho kết quả khác",
    "hieu_ung_doc_lai": "Đọc lại thấy hiệu ứng của thao tác ghi",
    "lap_lai_dem_duoc": "Lặp lại và đếm được",
    "doi_chung_giong_nhau": "Đối chứng cho kết quả giống hệt",
    "chi_mot_response": "Một response duy nhất",
    "trang_thai_doi": "Trạng thái đối tượng đổi",
    "treo_doi_chung": "Đối chứng còn treo",
    "doc_duoc_cua_nguoi_khac": "Đọc được dữ liệu của người khác",
}


def tri_thuc(lop: str) -> TriThucLop:
    """Tri thức của một lớp. Lớp lạ cho một bản ghi trung tính chứ không nổ."""
    if lop in TRI_THUC:
        return TRI_THUC[lop]
    return TriThucLop(
        ma=lop,
        ten=lop,
        ngan=lop,
        owasp="",
        owasp_ten="",
        owasp_url="",
        cwe=(),
        khac_phuc=(),
    )


def hang_muc(muc: str) -> int:
    """Chỉ số để xếp, nghiêm trọng trước. Mức lạ xuống cuối."""
    return MUC.index(muc) if muc in MUC else len(MUC)
