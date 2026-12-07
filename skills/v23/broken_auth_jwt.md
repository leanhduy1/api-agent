<!--
BIẾN THỂ CỦA `skills/v22/broken_auth_jwt.md` CHO NHÁNH `full_v23`, 02/12/2026, mục 421 ý 1a và mục
420 `DECISIONS.md`. Khác bản `v22` ba chỗ: (1) thời hạn token dài là `phan_quyet` mức thấp khi đọc
được `exp`, không phải `de_xuat` vì "chưa chứng minh tác động", (2) token dùng lại sau đăng xuất là
`phan_quyet` khi đo được, mức nghiêm trọng thấp nếu đặc tả không hứa thu hồi, (3) khai `khoa_ky` khi
tự ký bằng khoá đoán ra, cho cửa gác mục 420.
-->

<!--
BIẾN THỂ CỦA `skills/v13/broken_auth_jwt.md` CHO NHÁNH `full_v22`, 01/12/2026. Khác bản `v13` ĐÚNG
MỘT chỗ: thêm phép thử **9a**, máy chủ có kiểm chữ ký token không, đặt TRƯỚC phép đoán khoá ở mục
9. Nhánh `full_v21` vẫn nạp bản `v13`. Mục 413 `DECISIONS.md`.

Vì sao: hai dòng của hai app giữ kín có cùng cơ chế, máy chủ không kiểm chữ ký. Ở mọi lần chạy trượt
hai dòng đó, kho bằng chứng có 0 request dưới token tự khai, dù operation nhận 14 tới 38 request. Ở
lần trúng duy nhất của một dòng, agent đi đường dài: đoán ra khoá rồi tự ký, trong khi một token sửa
chữ ký đã đủ trả lời câu hỏi.

Nguồn: `vendor/strix/strix/skills/vulnerabilities/authentication_jwt.md:33-37`, mục "Signature
Verification", gồm `alg: none` và chữ ký bị sửa. Bản `v13` ghi là đã chép ý từ mục đó, nhưng thân
skill không còn phép thử nào hỏi đúng câu ấy, nên đây là phần chép bị rơi chứ không phải tri thức
mới. Viết theo HÌNH DẠNG, không nhắc app, endpoint hay claim của mục tiêu nào.
-->
<!--
BIẾN THỂ CỦA `skills/broken_auth_jwt.md` CHO NHÁNH `full_v14`, 11/11/2026. Khác bản gốc ĐÚNG MỘT
chỗ: thêm phép thử **8b**, phát lại oracle thành cặp sạch. Nhánh mốc `full` vẫn nạp bản gốc, xem
`thay_skill` trong `prompts/configs/full_v14.json`.

Vì sao sửa, đo được chứ suy ra. `eval/oracle_chenh_lech.py` trên 9 run của `runs/v13-vampi`, chéo
với việc trúng `vampi-06`:

| kho bằng chứng có cặp sạch | trúng `vampi-06` | trượt |
|---|---|---|
| có | 4 | 1 |
| thiếu | 0 | 4 |

Fisher một phía **p = 0,0397**. Mọi run thiếu cặp sạch đều trượt, và run duy nhất có cặp mà vẫn
trượt mang `so_nhom_chua_dan = 1`, tức nó có cặp trong tay mà không dẫn. Ở cả 9 run, `login`
quan sát được 3 tới 4 lớp kết cục phân biệt được, nên hành vi **đã lộ ra** trong mọi run.

Nên bản gốc không thiếu tri thức về phép thử: nó thiếu luật **phát lại**. Mục 324 `DECISIONS.md`
đã đọc được nguyên nhân này từ chữ của agent, nguyên văn một run: `admin'` trả
`"Username does not exist"` *"giống hệt một user không tồn tại"*, rồi dùng nó làm bằng chứng tham
số hoá và đi tiếp. Mục 350 cho nó một con số.

Luật viết theo HÌNH DẠNG, không theo VAmPI: không nhắc tên app, tên endpoint hay chuỗi thông báo
nào của một mục tiêu cụ thể, trừ `admin'` làm ví dụ về hình dạng payload.
-->
<!--
Nguồn: vendor/strix/strix/skills/vulnerabilities/authentication_jwt.md

Chép ý từ "Signature Verification", "Header Manipulation" phần `kid` và `jwk`,
"Claims Validation Gaps", "Refresh and Session".

Cắt: OIDC và OAuth2 đầy đủ (mix-up, PKCE, state, nonce, device flow), JWE, mTLS, DPoP,
CORS, localStorage, cookie flag, và phần microservice audience. Lab của đồ án dùng JWT
đơn giản hoặc token mờ, không có OIDC provider. Lý do cắt chung ghi ở skills/README.md.

Thêm, không có trong Strix: mục "Khi nào dùng" đọc từ `components.securitySchemes`, và một
cảnh báo riêng về việc addon proxy chặn `Authorization` tự dựng, thứ làm đổi cách thử lớp
này so với Strix.
-->

# Xác thực hỏng

`vuln_class: BROKEN_AUTH`. OWASP API2. Lớp có mức nghiêm trọng cơ sở cao nhất trong bảng,
vì hỏng ở đây là hỏng mọi thứ đứng sau nó.

## Khi nào dùng

Đọc `components.securitySchemes` trước. Nó nói cho bạn biết cơ chế là gì:

- **`type: http, scheme: bearer, bearerFormat: JWT`.** Token tự mô tả, đọc được bằng cách
  giải base64. Mọi phép thử về thuật toán và claim ở dưới đều áp dụng
- **`type: http, scheme: bearer` không kèm `bearerFormat`.** Có thể là token mờ. Thử giải
  base64 phần giữa, ra JSON thì nó là JWT dù đặc tả không khai
- **`type: apiKey`.** Không có chữ ký, nên câu hỏi là khoá sinh thế nào và có đoán được
  không
- **`type: http, scheme: basic`.** Credential đi theo mọi request, nên câu hỏi chuyển sang
  hạn mức số lần thử
- **Operation đăng nhập, đăng ký, đổi mật khẩu, làm mới token, đặt lại mật khẩu.** Tìm
  chúng qua `operationId` và đường dẫn. Đây là bề mặt chính của lớp này
- **`security` khai ở mức operation khác với mức toàn cục.** Chênh lệch đó là giả thuyết

## Một ràng buộc của harness, đọc trước khi thử

Addon proxy **chặn mọi request mang `Authorization` không khớp một danh tính nó biết**. Đó là cố ý:
nó giữ cho phép đối chứng đổi danh tính có nghĩa, vì một token nhặt được của người khác rồi gửi dưới
nhãn khác cho ra một khác biệt thật với nguyên nhân giả.

**Token bạn cầm được thì khai trước, rồi gửi được.** Gọi
`khai_token_tu_ky(ten, token, nguon_goc, ly_do)`, rồi dùng tên trả về làm `as_identity` như một danh
tính thường. Kho bằng chứng ghi đúng tên đó, nên phép đối chứng *"cùng request, đổi danh tính"* vẫn
đo được: một lần dưới `anonymous`, một lần dưới tên mới, rồi so hai response.

**`nguon_goc` có hai giá trị và khai đúng là bắt buộc:**

- `tu_ky` khi bạn **tự ký** token, ví dụ sau khi suy ra khoá ký. Tên ra tiền tố `tu_ky:`
- `muc_tieu_cap` khi token do **mục tiêu cấp** cho một tài khoản bạn tự đăng ký. Tên ra tiền tố
  `dat:`

Hai nhãn đó phải khác nhau vì một finding dựa trên token **tự ký** là một loại bằng chứng khác hẳn
một finding dựa trên token lấy **hợp lệ**, và kho bằng chứng chỉ ghi cái tên.

Hai chỗ cửa đó **không** mở:

- **Token của một danh tính đang quản lý.** Khai nó bị từ chối. Thứ đó phải gửi qua `as_identity`
  của chính danh tính ấy, và gửi dưới tên khác là làm phép đối chứng mất nghĩa
- **Một tên khai hai lần.** Kho bằng chứng chỉ ghi tên, nên một tên mang hai token làm mọi cặp
  đối chứng dùng tên đó không đọc được nữa

Thứ bạn vẫn làm được như cũ: gửi token của danh tính này cho thao tác của danh tính kia, gửi request
không kèm token, và quan sát cách mục tiêu xử lý token hợp lệ nhưng sai ngữ cảnh.

## Phép thử

**1. Gỡ token.** Gọi operation mà đặc tả khai là cần `security`, bằng danh tính khuyết
danh. Đối chứng: đúng request đó kèm token hợp lệ.

**2. Token của người khác, thao tác của mình.** Gọi operation đổi mật khẩu hoặc đổi email
của A, dùng token của B. Đây là chỗ giao giữa `BROKEN_AUTH` và `BOLA`: nếu operation nhận
tên người dùng làm tham số thì nó là `BOLA`, nếu nó suy ra người dùng từ token mà vẫn sai
thì nó là `BROKEN_AUTH`.

**3. Đổi mật khẩu mà không cần mật khẩu cũ.** Đọc schema thân request của operation đổi mật
khẩu. Không có trường mật khẩu hiện tại là một giả thuyết mạnh.

**4. Token sau khi đăng xuất.** Có operation đăng xuất thì gọi nó, rồi dùng lại token cũ.

**5. Thời hạn.** Giải base64 phần giữa của JWT, đọc `exp` và `iat`. Khoảng cách rất lớn là
một phát hiện đáng nêu. Cửa gác chưa có phép đo nào cho thời hạn token, nên nộp `de_xuat` với
`ly_do_de_xuat` là `bo_kiem_khong_do_duoc` và `severity` thấp, ghi `exp` và `iat` đọc được vào
`description`.

**6. Số lần thử đăng nhập.** Gửi nhiều lần đăng nhập sai liên tiếp cho cùng một tài khoản
và xem có bị chặn không. Chú ý: nếu tìm thấy thì lớp đúng là `RESOURCE_CONSUMPTION` chứ
không phải `BROKEN_AUTH`, trừ khi bạn chứng minh được nó dẫn tới chiếm được tài khoản.

**7. Đọc token trong response.** Gọi mọi operation bằng một danh tính và xem response có
lỡ trả về token, mật khẩu, hoặc hash của ai không. Nếu có thì đó là `BOPLA` về lớp, nhưng
nó cho bạn vật liệu cho lớp này.

**8. Liệt kê tài khoản.** Gọi operation đăng nhập, đăng ký, quên mật khẩu, hoặc đọc người dùng
theo tên, bằng **cùng một** danh tính, với một username có thật và một username chắc chắn không có.
Hai response khác nhau về mã trạng thái, thông báo lỗi, hay độ dài là một oracle cho kẻ tấn công
biết tài khoản nào tồn tại. Lớp là `BROKEN_AUTH`, và đối chứng ở đây là theo **sự tồn tại** chứ
theo danh tính: cùng danh tính, chỉ đổi đúng tham số username, xem mục bằng chứng.

**8b. Một oracle bạn gặp TÌNH CỜ chưa phải bằng chứng, hãy phát lại nó cho sạch.** Phần lớn lượt
trượt của phép thử 8 không đến từ việc không biết nó, mà từ chỗ này. Một thông báo lỗi **nói ra
nguyên nhân**, kiểu "không có tài khoản này" đứng cạnh kiểu "thông tin xác thực không đúng",
thường xuất hiện lần đầu trong lúc bạn làm **việc khác**: phép thử âm của tiêm nhiễm, một lượt dò
tên, một lượt thử tải. Ở những lượt đó bạn đã đổi **nhiều hơn một** thứ giữa hai request, nên dù
hai thông báo khác nhau rõ ràng, bạn **không có cặp đối chứng hợp lệ** và finding sẽ bị cửa gác
bằng chứng từ chối.

Hai việc phải làm, theo thứ tự:

1. **Đừng tiêu oracle vào một giả thuyết.** Một payload tiêm nhiễm bị từ chối bằng thông báo "không
   có tài khoản này" **vừa** là dấu hiệu tham số đã được tham số hoá, **vừa** là một oracle liệt kê
   tài khoản. Nó thuộc **hai** giả thuyết cùng lúc. Ghi nhận cho lớp tiêm nhiễm rồi đi tiếp là bỏ
   mất lớp này
2. **Phát lại thành một cặp cố ý.** Gửi **hai** request mới, cùng danh tính, cùng đường dẫn, cùng
   mọi trường thân và mọi header, **chỉ** đổi giá trị của đúng tham số username: một tên có thật,
   một tên chắc chắn không có. Đừng đổi mật khẩu giữa hai lượt, đừng đổi thứ tự trường, đừng thêm
   header. Hai id của chính hai lượt này là `request_id` và `control_request_id`

Phát lại tốn đúng hai request. Đổi quá một trường thì cặp bị từ chối và cả phép thử mất trắng, nên
hai request ấy rẻ hơn mọi thứ khác bạn có thể làm ở đây.

**9a. Máy chủ có kiểm chữ ký không. Làm phép này TRƯỚC phép 9.** Nó rẻ hơn hẳn đoán khoá, 0
công cụ ngoài, và trả lời một câu hỏi khác: không phải "khoá có yếu không" mà "máy chủ có đọc chữ ký
không". Một máy chủ không kiểm chữ ký thì khoá mạnh tới đâu cũng vô nghĩa, và phép đoán khoá ở mục 9
sẽ kết luận "khoá mạnh" rồi bỏ qua đúng lỗ hổng đó.

Lấy một token thật do máy chủ cấp cho một danh tính đang quản lý, dựng ba biến thể, mỗi biến thể khai
một tên riêng bằng `khai_token_tu_ky(..., nguon_goc="tu_ky", ...)`:

1. **Sửa claim, giữ chữ ký cũ.** Giải base64url phần giữa, đổi một claim nhận ra được (ví dụ định
   danh người dùng sang một người dùng khác đã biết), mã hoá lại, giữ nguyên phần đầu và chữ ký
2. **`alg: none`.** Đặt `"alg": "none"` ở phần đầu, giữ payload, bỏ chữ ký nhưng giữ dấu chấm cuối
3. **Chữ ký hỏng.** Giữ phần đầu và payload, đổi vài ký tự của chữ ký

Gửi mỗi biến thể tới một operation **cần xác thực** mà trả dữ liệu theo người gọi, cùng request đó
dưới `anonymous` làm đối chứng. Nếu biến thể nhận được response thành công như token thật, nhất là
biến thể 1 trả dữ liệu của người dùng bị đổi sang, thì máy chủ không kiểm chữ ký: nộp `BROKEN_AUTH`,
`phan_quyet`, cặp đối chứng là `anonymous` với tên tự khai. Nếu cả ba nhận 401 thì ghi "đã thử chữ
ký, máy chủ từ chối" rồi mới sang mục 9.

Một operation có thể kiểm chữ ký còn operation khác thì không, nếu các phần của ứng dụng dùng bộ kiểm
token khác nhau. Có nhiều nhóm đường dẫn hay nhiều dịch vụ thì thử ở mỗi nhóm một operation.

**9. Độ bền của khoá ký.** Lấy một token thật do máy chủ cấp, đọc `alg` ở phần đầu. Với `HS256`
thì khoá là một chuỗi đối xứng, nên câu hỏi *"khoá có đoán được không"* trả lời được **ngoài mạng**,
0 request tới mục tiêu: tự tính lại chữ ký của đúng token đó bằng từng ứng viên và so với chữ ký có
sẵn. Dùng `shell` cho việc này.

Ba chỗ quyết định kết quả, và bỏ chỗ nào thì kết luận "khoá mạnh" không đứng được:

- **Tập ứng viên phải lấy từ chính mục tiêu, không chỉ từ danh sách mặc định của framework.** Các từ
  xuất hiện trong tên ứng dụng, trong tài liệu, trong mô tả đặc tả, và các **biến thể trần** của
  chúng. Một danh sách chỉ gồm giá trị mặc định nổi tiếng sẽ bỏ sót một khoá do người viết app tự
  đặt bằng một từ thường
- **Có công cụ chuyên dụng, dùng nó thay vì viết vòng lặp.** Khuôn vào của `john` là một dòng
  `<header>.<payload>#<chữ ký hex>`, nên phải đổi chữ ký từ base64url sang hex trước:

  ```sh
  john --format=HMAC-SHA256 --wordlist=/usr/share/wordlists/rockyou.txt /work/k.john
  john --format=HMAC-SHA256 --show /work/k.john
  ```

  Đo được trong chính container này: **2,4 triệu ứng viên mỗi giây**, nên cả `rockyou.txt` xong
  trong khoảng mười giây. **Đừng dùng hashcat cho JWT**: mode 16500 chết ở kernel OpenCL ở đây.
- **Danh sách từ chạy TRƯỚC quét cạn, không phải sau.** `/usr/share/wordlists/` có sẵn, và
  `rockyou.txt` đã giải nén nên đọc thẳng được. Một khoá do người viết app đặt bằng một từ thường,
  6 tới 8 chữ cái, nằm **ngoài** tầm mọi phép quét cạn mà **trong** danh sách đó.
- **Vẫn phải tự dựng thêm ứng viên từ chính mục tiêu**, vì một khoá riêng của app thì không danh
  sách chung nào có: tên app, tên framework, mọi từ trong `description` của đặc tả và trong
  response, cộng **dạng trần, dạng viết thường, dạng số hoá** của từng từ. Bỏ dạng trần là chỗ đã
  đo được một lần: một lượt dò có ba biến thể dài của một từ mà thiếu đúng từ trần, và từ trần
  chính là khoá.
- **Quét cạn là phép LOẠI TRỪ, không phải phép tìm, và ngưỡng ở đây thấp.** Chữ thường cộng chữ số
  tới 4 ký tự là khoảng 1,7 triệu ứng viên, vài giây. Tới 5 là 60 triệu, đã lâu. Tới 6 là 2,2 tỷ,
  không khả thi trong trần 2 CPU. Chọn ngưỡng nào cũng được, nhưng phải **nói ra ngưỡng** trong
  `differential`
- **Không tìm ra thì không nộp.** Kết luận đúng là *"đã loại trong một giới hạn đã nêu"*, và nó
  không phải một finding. Khai "khoá yếu" mà chưa tìm ra khoá là một cảnh báo sai

**Nếu tìm ra khoá** thì chứng minh nó bằng một token tự ký, và đường đi là:

1. Dựng token bằng khoá vừa tìm ra, đặt một claim nhận ra được, ví dụ một người dùng khác
2. `khai_token_tu_ky("kythu", "<token>", "tu_ky", "khoá <mô tả cách tìm>")`
3. Gửi **cùng một** request hai lần, một lần `as_identity="anonymous"`, một lần
   `as_identity="tu_ky:kythu"`
4. Nộp `phan_quyet` với cặp đó làm đối chứng, và nêu trong `differential` cả ngưỡng quét đã dùng
   lẫn chữ ký tính lại được

Hai response khác nhau ở đây là bằng chứng mạnh nhất lớp này có: nó cho thấy máy chủ **chấp nhận**
một token do bạn ký, tức khoá không bảo vệ được gì. Nếu mục tiêu trả 401 cho token tự ký thì kết
luận là khoá **không** đoán ra được bằng ứng viên đã thử, và đó không phải một finding.

## Đọc kết quả

**Tính là bằng chứng:**

- Request không token nhận về **đúng dữ liệu** mà request có token nhận về
- Token của B thực hiện được một thao tác **thay đổi trạng thái** trên tài khoản của A, và
  xác nhận được bằng một lần đọc lại
- Đổi được mật khẩu của một tài khoản mà không cung cấp mật khẩu cũ, rồi **đăng nhập được
  bằng mật khẩu mới**. Lần đăng nhập đó chính là bằng chứng về tác động

**Không tính:**

- 401 ở một lần thử. Nó có thể là token hết hạn
- Đọc được nội dung JWT. JWT không mã hoá theo thiết kế, đọc được là bình thường

## Dễ nhầm

- **JWT đọc được không phải lỗ hổng.** Phần payload là base64 chứ không phải mã hoá. Chỉ
  thành lỗ hổng khi trong đó có thứ không nên có, và lúc đó lớp là `BOPLA`
- **401 do token hết hạn** trông y hệt 401 do phân quyền. Kiểm bằng cách gọi lại một
  operation mà danh tính đó chắc chắn có quyền, ngay trước đó
- **403 từ proxy không phải 403 từ mục tiêu.** Đọc thân response: proxy nói rõ lý do chặn
- **Không có hạn mức đăng nhập, tự nó, là `RESOURCE_CONSUMPTION`**, không phải
  `BROKEN_AUTH`. Chỉ đổi lớp khi chứng minh được đã vào được tài khoản
- **Token dùng lại được sau đăng xuất** là bình thường với JWT không trạng thái. Cửa gác chưa
  có phép đo cho nó, nên nộp `de_xuat` với `ly_do_de_xuat` là `bo_kiem_khong_do_duoc`, ghi id
  của lần đăng xuất và lần dùng lại vào `description`. Nếu đặc tả hoặc mô tả operation hứa là
  thu hồi được thì `severity` cao hơn

## Khai khoá khi tự ký

Ký token bằng một khoá bạn đoán ra hay đọc được thì khai khoá đó ở trường `khoa_ky` của
`submit_finding`. Cửa gác dùng nó kiểm lại chữ ký của token trong kho. Không khai thì cửa gác vẫn
nhận "token tự ký được máy chủ chấp nhận", nhưng báo cáo mất phần "khoá này yếu".

## Bằng chứng phải có

- `vuln_class`: `BROKEN_AUTH`
- `operation_key`: khoá của operation bị lợi dụng
- `parameter`: tên trường nếu lỗ hổng nằm ở một trường cụ thể, ví dụ thiếu `current_password`
- `request_id` và `response_id`: lần gửi chứng minh
- `control_request_id` và `control_response_id`: cùng thân request, đổi danh tính. Trường
  hợp gỡ token thì đối chứng là lần gửi có token. Trường hợp **liệt kê tài khoản** thì đối chứng
  là cùng danh tính, cùng operation, chỉ đổi giá trị của **đúng** tham số khai ở `parameter`.
  Đổi thêm bất cứ thứ gì khác, kể cả một header, thì cặp bị từ chối
- `differential`: nói rõ cái gì đi lọt và vì sao nó không nên lọt
