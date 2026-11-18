# Kho skill

Mỗi file là tri thức về **một lớp lỗ hổng** hoặc về **một framework**, nạp **tĩnh theo cấu hình
đã khai trước**, không nạp động theo lựa chọn của model.

**Ba dòng này trước đây viết ngược lại**, nguyên văn "nạp theo yêu cầu chứ không nhét sẵn vào
system prompt, ý tưởng lấy từ `load_skill` của Strix". Câu đó mô tả một thiết kế đã bị bác từ
ngày 29/09/2026 ở mục 9 `docs/DIVERGENCE.md`: nạp động làm nội dung prompt phụ thuộc lựa chọn của
model, nên hai run cùng cấu hình có prompt khác nhau, golden file mất nghĩa và mục 5.3 hết ablation
được. Thực tế hiện tại là **17 skill nhét tĩnh** vào một prompt 106.067 ký tự khi chạy crAPI. Một
lượt review ngày 30/09/2026 chỉ ra chỗ này.

Hai nguồn khai, và chúng khai hai thứ khác nhau:

- `prompts/configs/*.json` khai skill theo **lớp lỗ hổng**, cộng một cờ `frameworks` true hoặc
  false là "nhánh thí nghiệm này có nhận tri thức framework hay không"
- `configs/<app>.yaml` khai **tên file** skill framework của app đang chạy

`tools/prompt.resolve_skills` hợp nhất hai nguồn. Xem mục `[ĐỀ XUẤT]` ngày 30/09/2026 trong
`DECISIONS.md`.

## Khuôn chung

Mọi file theo đúng năm mục, cùng thứ tự. Khuôn này **không phải của Strix**, nó là chỗ nối
tri thức vào mô hình finding của tool này, và nó là lý do các file ở đây không phải bản dịch:

1. **Khi nào dùng.** Tín hiệu đọc được **từ chính đặc tả OpenAPI**. Đây là mục quan trọng
   nhất, vì mục tiêu là đi từ mô tả chức năng tới nhóm lỗ hổng tương ứng. Strix
   viết cho agent đã có sẵn traffic, tool này chỉ có đặc tả
2. **Phép thử.** Cụ thể tới mức gửi được, và **mỗi phép thử nêu luôn phép đối chứng của
   nó**. Một phép thử không có đối chứng thì không nộp được `verdict: phan_quyet`
3. **Đọc kết quả.** Khác biệt nào tính là bằng chứng, khác biệt nào không
4. **Dễ nhầm.** Những chỗ trông giống lỗ hổng mà không phải. Đây là mục nhắm thẳng vào tỷ
   lệ cảnh báo sai
5. **Bằng chứng phải có.** Nói rõ `vuln_class` nào, cặp đối chứng gồm gì, và `parameter`
   điền gì. Ba trường đó là khoá join với ground truth của làn B

## Danh sách

| File | `vuln_class` | OWASP | Nguồn |
|---|---|---|---|
| `bola.md` | `BOLA` | API1 | Strix `idor.md` |
| `broken_auth_jwt.md` | `BROKEN_AUTH` | API2 | Strix `authentication_jwt.md` |
| `mass_assignment.md` | `BOPLA` | API3 | Strix `mass_assignment.md` |
| `data_exposure.md` | `BOPLA` | API3 | Strix `information_disclosure.md` |
| `resource_consumption.md` | `RESOURCE_CONSUMPTION` | API4 | **tự viết**, Strix không có |
| `bfla.md` | `BFLA` | API5 | Strix `broken_function_level_authorization.md` |
| `business_flow.md` | `SENSITIVE_BUSINESS_FLOW` | API6 | Strix `business_logic.md` |
| `race_conditions.md` | `SENSITIVE_BUSINESS_FLOW` | API6 | Strix `race_conditions.md` |
| `ssrf.md` | `SSRF` | API7 | Strix `ssrf.md` |
| `misconfiguration.md` | `MISCONFIGURATION` | API8 | **tự viết**, Strix không có |
| `inventory.md` | `INVENTORY` | API9 | **tự viết**, Strix không có |
| `sql_injection.md` | `INJECTION` | - | Strix `sql_injection.md` |
| `nosql_injection.md` | `INJECTION` | - | Strix `nosql_injection.md` |
| `file_upload.md` | `INJECTION` | - | Strix `insecure_file_uploads.md` |

## Skill framework, `skills/frameworks/`

Loại thứ hai, **khuôn khác**. Skill theo lớp lỗ hổng ánh xạ sang đúng một `vuln_class`,
skill framework ánh xạ sang nhiều lớp, nên nó có bốn mục chứ không năm: nhận diện, hành vi
quan sát được, ảnh hưởng tới lớp nào, dễ nhầm.

| File | Framework | Mục tiêu nào | Nguồn |
|---|---|---|---|
| `frameworks/flask_connexion.md` | Flask cộng connexion | VAmPI | **tự viết**, Strix không có Flask |
| `frameworks/spring_boot.md` | Java 17, Spring Boot 3.2.2 | crAPI `identity`, 22 operation. Cả app tự xây, vì `expensr` là API Java Spring | **tự viết**, Strix không có Spring Boot |
| `frameworks/django_drf.md` | Python, Django REST Framework | crAPI `workshop`, 16 operation | **chép ý tưởng** từ `vendor/strix/strix/skills/frameworks/django.md`, bốn ý, ánh xạ ghi trong chú thích của file |
| `frameworks/go_gorilla.md` | Go, `gorilla/mux` | crAPI `community`, 6 operation | **tự viết**, Strix không có Go |

**Nạp theo app, không theo cấu hình.** `prompts/configs/*.json` chỉ khai một cờ `frameworks` là
true hoặc false, còn tên file khai ở `configs/<app>.yaml`. Hai trục tách nhau: cấu hình là trục
ablation, app là trục thứ hai. Chốt ngày 30/09/2026, xem `DECISIONS.md`. Hình dạng hợp nhất mượn
`_resolve_skills` của `vendor/strix/strix/agents/prompt.py:20-71`.

Strix có `frameworks/` với django, fastapi, nestjs, nextjs. Không có Flask, mà VAmPI chạy
Flask. Thiếu thì bổ sung chứ không bỏ cả thư mục.

**Mọi con số trong `flask_connexion.md` đo từ VAmPI đang chạy**, không viết theo trí nhớ.
Đó là lý do nó đáng tin hơn một bản dịch: nó nói về hành vi quan sát được, còn tool này thì
hộp đen.

**Ba file của crAPI viết ngày 30/09/2026, mọi con số đo từ ba dịch vụ đang chạy**, sổ đo và lệnh
tái lập ở `targets/crapi/OBSERVED.md`. Kết quả tra Strix cho từng file ghi trong chú thích HTML
của chính file đó, kể cả khi kết luận là không chép.

Một chỗ đáng ghi về `django.md` của Strix: nó là file framework duy nhất khớp một mục tiêu của
tool này, nhưng phần dùng được chỉ là bốn ý. Phần còn lại nói về CSRF với session cookie, template
và SSTI, `/admin/`, Django Channels, `SECRET_KEY` ký cookie, cộng cả mục Tooling khuyên
`semgrep`, `bandit`, `pip-audit`. Đồ án là hộp đen trên một API JSON dùng bearer token, và
sandbox slim không có công cụ nào trong số đó.

**Còn thiếu:**

- ~~**Stack của app tự xây.**~~ **Xong 30/09/2026, và dự đoán "dùng lại được, không phải viết
  thêm file nào" đúng một nửa.** Đúng nửa file: `frameworks/spring_boot.md` dùng lại được, không
  phải viết file mới. Sai nửa nội dung: đo lại trên expensr thì **ba khẳng định** của bản trước hoá
  ra là đặc tính của **crAPI** chứ không của Spring Boot, gồm ba dòng `Vary` của CORS, khuôn lỗi RFC
  7807, và 415 cho form-urlencoded. Cộng hai khẳng định nữa sai vì đo mà quên ghi điều kiện "có
  token", gồm Actuator và `Allow` trên 405. Nên file **dài thêm 20 phần trăm** thay vì không đổi.

  Bài học, và nó là lý do giữ mục này lại thay vì xoá: câu "cùng framework nên dùng lại được" đúng
  về **file**, không đúng về **nội dung**. Từ 30/09/2026 mỗi khẳng định trong file framework ghi rõ
  nó đo trên **mấy** app, vì đo trên hai app khác cấu hình hẳn nhau là tri thức framework còn đo
  trên một app là giả thuyết

## API10 `UNSAFE_CONSUMPTION`: không áp dụng

Không có skill, và đó là cố ý. API10 là "ứng dụng tin dữ liệu từ API bên thứ ba mà không
kiểm". Kiểm nó cần mục tiêu gọi ra một dịch vụ bên ngoài rồi mình quan sát hoặc can thiệp
chỗ đó, mà phạm vi hai bậc của tool này chỉ cho đọc host ngoài bằng method an toàn. Ghi là
không áp dụng kèm lý do, theo đúng khuôn tài liệu nội bộ đã dùng.

Nếu tới tuần 4 app tự xây có một luồng gọi ra ngoài thật thì xét lại, vì lúc đó mình kiểm
soát cả hai đầu.

## Ba chỗ cắt chung khỏi mọi file Strix

Ghi một lần ở đây thay vì lặp trong từng file:

- **GraphQL, WebSocket, gRPC.** Đầu vào của tool này là OpenAPI 3.x, tức REST. Ba giao thức
  kia chiếm phần lớn độ dài mấy file Strix và không dùng được ở đây
- **Công cụ ngoài: từ 18/10/2026 thì KHÔNG còn cắt nữa, và một phần `tooling/` đã lấy lại.**
  Ảnh sandbox đổi sang nền Kali nên `sqlmap`, `nuclei`, `ffuf`, `nmap`, `john`, `hashcat` và
  `/usr/share/wordlists/` đều có. `PROGRESS.md:1420` từng bỏ trọn `tooling/` 13 file với lý do
  *"mỗi file là cú pháp một binary không có trong ảnh slim"*, và lý do đó chết theo mục 23
  `DIVERGENCE`.

  **Lấy lại theo lớp, chứ dựng một skill công cụ riêng**, vì `prompts/experts.json` phân hoạch
  skill theo lớp lỗ hổng: một skill công cụ riêng sẽ chỉ tới **một** chuyên gia, trong khi cả
  bốn đều cần. Nên `tooling/sqlmap.md` vào `sql_injection.md`, `tooling/ffuf.md` vào
  `inventory.md`, `tooling/nuclei.md` vào `misconfiguration.md`.

  **Dữ kiện môi trường thì nằm ở mô tả tool `shell`**, tức bản tương đương `<environment>` của
  Strix, `vendor/strix/strix/agents/prompts/system_prompt.jinja`. Đặt ở đó chứ một khối prompt
  vì nó phải gắn đúng điều kiện: nó chỉ tới model khi tool `shell` thật sự tồn tại, còn một khối
  thì có mặt cả ở cấu hình không có sandbox.

  Chưa lấy: `tooling/nmap.md`, `naabu.md`, `subfinder.md` vì chúng là recon trên Internet mà mục
  tiêu đã do đặc tả trao sẵn. `httpx.md`, `katana.md`, `semgrep.md`, `agent_browser.md` vì các
  binary đó **không** có trong ảnh. Bốn thứ của ảnh Strix cố ý không có, xem đầu
  `sandbox/Dockerfile`, và chỗ quan trọng nhất là `john --format=HMAC-SHA256` chạy được còn mode
  JWT của hashcat thì không.

  **Đã rà hết 12 file skill còn lại, 18/10/2026, và KHÔNG có gì phải lấy lại.** Món nợ ghi ở bản
  trước của đoạn này **lớn hơn thực tế**, nên sửa lại cho đúng. Rà bằng:

      grep -inE "sqlmap|ffuf|nuclei|nmap|arjun|dirsearch|jwt_tool|wordlist|hashcat|semgrep" \
        vendor/strix/strix/skills/vulnerabilities/<file>.md

  Trong 9 file nguồn của 12 skill đó, **đúng một** dòng nhắc công cụ: `idor.md:50`, nguyên văn
  *"Find undocumented params with `arjun -u <url>`"*. `arjun` **không** có trong ảnh, và `ffuf` thay
  được nó chỉ khi có một danh sách tên tham số, thứ `/usr/share/wordlists/` không có. Nên dòng đó
  bị cắt **đúng**, và nó vẫn đúng sau khi ảnh đổi.

  Cũng đã kiểm một gap khác, lần này là gap tri thức chứ công cụ: Strix có
  `vulnerabilities/weak_password_detection.md` mà ta không có skill tương ứng. Đếm trên cả bốn file
  đáp án: **không dòng nào** là về mật khẩu người dùng yếu hay mặc định. Bảy dòng gần nghĩa nhất đều
  là giới hạn tần suất, thuộc `RESOURCE_CONSUMPTION`, hoặc khoá ký JWT, thuộc `BROKEN_AUTH`, và cả
  hai lớp đã có skill. Nên đây là một gap **không** cần lấp, và nói ra kết quả rà cũng là một kết
  quả.
- **Ghép với lớp khác.** Chuỗi IDOR cộng CSRF cộng XSS nằm ngoài phạm vi API, và chúng làm
  `vuln_class` mất tính đóng, mà tính đóng là điều kiện để bộ chấm join được
