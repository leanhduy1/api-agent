"""Bảng gợi ý xem lại lớp khi cửa gác từ chối, mục 421 ý 1b, lựa chọn A2 người học chốt 02/12/2026.

**Vì sao.** Câu cũ "lớp lỗ hổng đang khai có thể sai" ở nhánh BOLA, BFLA của `tools/finding.py`
không nói sai sang lớp nào, và mục 418 đo được hậu quả của một gợi ý mơ hồ: chuyên gia đổi dò
OTP từ `BROKEN_AUTH` sang `RESOURCE_CONSUMPTION`, lớp có cửa dễ qua hơn, và mất dòng đáp án ba
lần trên bảy run. Người học muốn **giữ** gợi ý đổi lớp để giảm false negative, nhưng theo **cơ
chế của lỗi**, không theo cửa nào dễ qua.

**Hình dạng.** Mỗi lớp có tối đa một lớp thay thế. Câu gợi ý nêu điều kiện của **cả hai** lớp
theo câu hỏi "kẻ tấn công thu được gì", rồi dặn chọn theo cơ chế. Lớp nào không có lớp thay thế
hợp lý thì không gợi ý.

**Nguồn từng ô:** định nghĩa của OWASP API Security Top 10 2023 (API1 BOLA, API2 Broken
Authentication, API3 BOPLA, API4 Unrestricted Resource Consumption, API5 BFLA, API6 Unrestricted
Access to Sensitive Business Flows, API8 Security Misconfiguration, API9 Improper Inventory
Management), và bảng của `prompts/blocks/v22/chon_lop_owasp.md` mục "Hai cặp hay lẫn nhất".
**Không dựng từ dòng đáp án nào**, vì dựng từ đáp án là chỉnh theo lab, cùng rủi ro mục 420 đã
ghi cho chữ ký. Khoá bằng `tests/test_goi_y_lop.py`.

Tra Strix: Strix không có cửa gác finding nên không có lời từ chối nào để gợi ý, xem đầu
`eval/ho_tu_choi.py`. Không có gì để chép.
"""

from __future__ import annotations

GOI_Y_LOP: dict[str, tuple[str, str]] = {
    # lớp đang khai: (lớp thay thế, câu gợi ý)
    "BROKEN_AUTH": (
        "RESOURCE_CONSUMPTION",
        "Nếu kẻ tấn công thử được một mã hay mật khẩu xác thực không giới hạn để vào tài "
        "khoản người khác thì vẫn là BROKEN_AUTH, theo dạng đoán lặp, cần ít nhất 5 giá trị "
        "khác nhau không bị chặn. Nếu chỉ là một endpoint gọi được không giới hạn mà không "
        "dính bí mật xác thực nào thì là RESOURCE_CONSUMPTION",
    ),
    "RESOURCE_CONSUMPTION": (
        "BROKEN_AUTH",
        "Nếu kẻ tấn công làm cạn tài nguyên bằng đầu vào hợp lệ về cú pháp thì vẫn là "
        "RESOURCE_CONSUMPTION. Nếu các lần thử không giới hạn nhắm vào một mã hay mật khẩu "
        "xác thực, và đoán trúng thì vào được tài khoản, thì là BROKEN_AUTH",
    ),
    "BOLA": (
        "BFLA",
        "Nếu kẻ tấn công chạm được một đối tượng của người khác bằng cách đổi một định danh "
        "trong request thì vẫn là BOLA, và cần quan hệ sở hữu đo được. Nếu không có định danh"
        " nào để đổi mà chính chức năng không được gọi với vai này thì là BFLA",
    ),
    "BFLA": (
        "BOLA",
        "Nếu kẻ tấn công gọi được một chức năng mà vai của nó không được gọi, kể cả khi chưa "
        "đăng nhập, thì vẫn là BFLA. Nếu chức năng đó vốn dành cho vai này và thứ vượt quyền "
        "là đối tượng của người khác qua một định danh trong request thì là BOLA",
    ),
    "BOPLA": (
        "SENSITIVE_BUSINESS_FLOW",
        "Nếu client ghi được một trường mà server lẽ ra tự quyết, hoặc đọc được một trường "
        "đáng lẽ không đọc được, thì vẫn là BOPLA. Nếu không trường nào bị gán trái phép mà "
        "một bước của luồng chạy được khi chưa tới lượt hoặc lặp vượt giới hạn thì là "
        "SENSITIVE_BUSINESS_FLOW",
    ),
    "SENSITIVE_BUSINESS_FLOW": (
        "BOPLA",
        "Nếu một bước hợp lệ của luồng chạy được sai thứ tự, ở trạng thái không cho phép, hay"
        " lặp vượt giới hạn thì vẫn là SENSITIVE_BUSINESS_FLOW. Nếu thứ bị vượt là giá trị "
        "của một trường mà client gán được trong khi server lẽ ra tự quyết thì là BOPLA",
    ),
    "MISCONFIGURATION": (
        "INVENTORY",
        "Nếu thứ quan sát được là một thiết lập, như chế độ gỡ lỗi bật, header lộ phiên bản, "
        "CORS mở, thì vẫn là MISCONFIGURATION. Nếu nó là một đường dẫn hay phiên bản đáng lẽ "
        "không còn phục vụ, không khai trong đặc tả, thì là INVENTORY, và dữ liệu bí mật "
        "đường đó trả về là một finding BOPLA riêng",
    ),
    "INVENTORY": (
        "MISCONFIGURATION",
        "Nếu thứ quan sát được là một đường dẫn hay phiên bản không khai trong đặc tả mà vẫn "
        "chạy thì vẫn là INVENTORY. Nếu đường đó có khai và thứ sai là một thiết lập của nó "
        "thì là MISCONFIGURATION",
    ),
}


def goi_y(lop: str) -> str:
    """Câu gợi ý xem lại lớp cho một lời từ chối, rỗng khi lớp đó không có lớp thay thế hợp lý."""
    o = GOI_Y_LOP.get(lop)
    if o is None:
        return ""
    return f" Xem lại lớp theo cơ chế của lỗi, không theo cửa nào dễ qua: {o[1]}."
