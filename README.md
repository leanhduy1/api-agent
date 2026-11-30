# api-agent

Agent kiểm thử bảo mật REST API từ đặc tả OpenAPI 3.x. Đầu vào là đặc tả, một file cấu hình môi
trường, và hai tới ba tài khoản khác vai. Agent tự quyết trình tự phép thử, và mỗi phát hiện kèm
một chuỗi bằng chứng gồm request, response và một phép đối chứng tra ngược được.

Điểm khác so với một bộ quét: finding **không** đến từ lời khai của model. Code tra từng id bằng
chứng trong kho, từ chối finding nào không tra ra, và tự tính nhãn `verified` khi có cặp đối chứng.
Model không đặt được nhãn đó.

> **Đọc trước nếu bạn đến từ ngoài nhóm.** Đây là bản phát hành của một **đồ án tốt nghiệp**, không
> phải một sản phẩm. Nó dựng để chạy trên **lab do chính bạn vận hành**, và ràng buộc đó được cưỡng
> chế bằng code chứ không phải bằng lời dặn, xem mục "Phạm vi" ngay dưới. Đừng trỏ nó vào hệ thống của người
> khác.
>
> Ba thứ bản phát hành **không** kèm, và tài liệu nào dẫn tới chúng thì nói rõ ngay tại chỗ: thư
> mục `tests/` cùng đích `check` của `Makefile`, 22 script đo đạc của đồ án, và bản chép mã nguồn
> VAmPI. Xem mục cuối README.
>
> **Giấy phép chưa chốt.** Repo giữ `LICENSE-STRIX-APACHE-2.0.txt` và `NOTICE` cho phần kế thừa từ
> Strix 1.6.2, đúng nghĩa vụ của Apache-2.0. Phần mã **tự viết** thì chưa có tuyên bố giấy phép,
> nên theo mặc định nó là "bản quyền thuộc tác giả, mọi quyền được giữ". Nếu bạn muốn người khác
> dùng lại thì thêm một file `LICENSE`, và Apache-2.0 là lựa chọn tương thích sẵn với phần kế thừa.

## Tài liệu

`README.md` này đủ để **cài** và **chạy** tool. Các tài liệu trong `docs/` dành cho việc đi xa hơn:

| đọc khi | tài liệu |
|---|---|
| bạn muốn **quét một API và nhận báo cáo** | **`docs/HUONG_DAN_SU_DUNG.md`**. Giao diện web từng bước, dòng lệnh, đọc báo cáo, sự cố thường gặp |
| bạn có `findings.json` và cần biết tin cái nào | **`docs/DOC_KET_QUA.md`**. Hai mức phán quyết, **bảy mức căn cứ**, ba tầng thước, cách tra ngược một id bằng chứng |
| một thứ hỏng và triệu chứng dẫn bạn đi sai đường | **`docs/XU_LY_SU_CO.md`**. Mỗi mục là một bẫy đã sập thật, kèm triệu chứng gây hiểu nhầm của nó |
| bạn sắp **sửa** tool | **`docs/KIEN_TRUC.md`**. Mười gói, đường đi của một request và của một finding, ba chốt thiết kế không được làm vỡ |
| bạn muốn chạy trên một app khác | **`docs/THEM_MUC_TIEU.md`**. Năm bước, và bước dựng lab lại được là bước hay bị bỏ |
| bạn muốn agent tìm được thêm thứ khác | **`docs/MO_RONG_SKILL.md`**. Skill, khối prompt, lớp lỗ hổng là ba tầng khác nhau |
| bạn **nhận một khối kiến trúc** để cải thiện | **`docs/khoi/`**, năm file. Mỗi khối: cách tiếp cận hiện tại, bất biến, chỗ đã sập thật, chỗ còn hở, cách kiểm |

Đọc `docs/DOC_KET_QUA.md` **trước** khi đếm bất cứ con số nào từ một lượt chạy. Lý do: cùng một
`findings.json` cho ba con số khác nhau tuỳ tầng thước, và hai finding cạnh nhau trong đó có thể
mang hai mức bằng chứng rất khác nhau.

## Phạm vi, đọc trước khi chạy

Tool này dựng cho **lab tự vận hành**: VAmPI, crAPI, và expensr. Cả ba là ứng dụng cố tình cài lỗ
hổng, chạy trong môi trường của bạn. Nó **không** dùng để quét hệ thống của bên thứ ba.

Ràng buộc đó được cưỡng chế bằng code chứ không phải bằng lời dặn:

- addon mitmproxy dựng allowlist từ mảng `servers` của **chính đặc tả** được nạp
- container của agent gắn vào một mạng docker `--internal`, nên nó không có default route
- mọi request đi qua proxy, và proxy là nơi duy nhất ghi bằng chứng
- host ngoài allowlist chỉ đọc được bằng `GET`, `HEAD`, `OPTIONS` và không kèm thân request
- `tools/finding.py` từ chối lấy response của host ngoài allowlist làm bằng chứng

Muốn chạy trên một mục tiêu khác thì sửa `configs/` và đặc tả, đừng nới allowlist.

## Cài một lần

Cần **ba** thứ trên máy, và chỉ ba:

| Cần | Vì sao |
|---|---|
| **Python 3.12** | mã của tool |
| **[uv](https://docs.astral.sh/uv/)** | `make setup` dùng nó để cài theo `uv.lock` |
| **Docker** | dựng mục tiêu, cộng container cách ly cho tool `shell` |

```bash
make setup          # tạo .venv theo uv.lock, đủ cả backend mặc định và mitmproxy
```

`make setup` đọc `uv.lock`, nên mọi máy cài ra **đúng cùng một bộ version**. Đừng cài bằng
`uv pip install` hay `pip install -e .`: `pyproject.toml` chỉ ghi cận dưới, và một bản cài không
khoá version sẽ kéo về một bộ khác với bộ đã kiểm.

### KHÔNG cần cài Claude Code riêng

`claude-agent-sdk==0.2.161` **kèm sẵn** binary Claude Code trong chính wheel của nó, ở
`claude_agent_sdk/_bundled/claude`, và SDK tìm bản kèm đó **trước** mọi chỗ khác. Kiểm được:

```bash
.venv/lib/python3.12/site-packages/claude_agent_sdk/_bundled/claude --version
```

Nên **không** phải chạy `npm install -g @anthropic-ai/claude-code`, và không cần Node.js.

### Thứ duy nhất `make setup` KHÔNG làm được: đăng nhập

Có binary rồi vẫn phải đăng nhập, và **mỗi người tự đăng nhập bằng tài khoản của mình**. Đặt
đường dẫn binary kèm vào một biến cho gọn:

```bash
CLAUDE=.venv/lib/python3.12/site-packages/claude_agent_sdk/_bundled/claude

$CLAUDE auth status            # xem đã đăng nhập chưa, in JSON
$CLAUDE auth login             # dùng subscription Claude, đây là mặc định
$CLAUDE auth login --console   # hoặc dùng Anthropic Console, tính tiền theo API
```

`auth status` in `"loggedIn": true` là xong. Thông tin đăng nhập nằm ở
`~/.claude/.credentials.json`, nên **nếu máy đã có Claude Code và đã đăng nhập thì không phải làm
gì thêm**: binary kèm đọc đúng chỗ đó.

Đường thứ hai, không cần đăng nhập tương tác: đặt biến môi trường `ANTHROPIC_API_KEY`.

Không có bước này thì run chết ngay lượt đầu, và thông báo sẽ nói về **xác thực** chứ không phải về cài đặt,
nên đừng đi tìm lỗi cài. Chạy `auth status` trước là cách rẻ nhất để loại khả năng đó.

Nếu chạy bằng subscription thì `total_cost_usd` trong `run.json` là **con số quy đổi, không phải
tiền thật**, và `run.json` khai `tinh_tien: "subscription"` để không ai đọc nhầm cột đó.

**Kiểm cài đặt đã đủ chưa, 0 usd, không gọi model nào:**

```bash
make setup
# Lấy mã nguồn VAmPI. Bản phát hành KHÔNG kèm nó, xem targets/vampi/README.md
./scripts/dung_muc_tieu.sh vampi co_lo_hong
make check-run
```

**Bước giữa cần một việc làm trước, và bản trước của mục này bỏ sót nó.** Lệnh
`dung_muc_tieu.sh vampi` dựng ảnh docker từ `targets/vampi-src/`, một thư mục **không đi kèm bản
phát hành** vì nó là bản chép upstream. Cách lấy ghi ở **`targets/vampi/README.md`**, gồm lệnh clone
và đúng commit đã đối chiếu. Làm bước đó trước, nếu không lệnh giữa hỏng ở chỗ dựng ảnh.

`make check-run` chạy end-to-end bằng backend `scripted`, nên nó đi qua đủ Docker, proxy, sandbox
và bộ chấm mà không tốn hạn mức. Qua được nó là cài đúng.

## Dựng mục tiêu

```bash
./scripts/dung_muc_tieu.sh vampi co_lo_hong    # VAmPI bản có lỗ hổng, cổng 5000
./scripts/dung_muc_tieu.sh vampi da_va         # bản đã vá, cùng cổng
./scripts/dung_muc_tieu.sh --ha vampi          # hạ xuống
```

Cổng **5000** là cổng mà `configs/vampi.yaml` và `make check-run` cùng dùng, nên hai bên tranh nhau
theo thiết kế: một lúc chỉ chạy một thứ. Kiểm bằng `docker ps`.

Dựng lại môi trường **sạch** giữa các lần chạy, cho cả ba app:

```bash
./scripts/dung_lai_moi_truong.sh vampi                       # hoặc expensr, crapi, tat_ca
VULNERABLE=false ./scripts/dung_lai_moi_truong.sh expensr    # bản đã vá
```

Việc này không bỏ được khi chạy nhiều lần: một run **làm đổi dữ liệu của mục tiêu**, nên không
dựng lại thì hai lần chạy không độc lập.

## Chạy

**Cách nhanh nhất là giao diện web:**

```bash
.venv/bin/api-agent
```

Lệnh này mở trình duyệt. Mọi bước còn lại làm trên web: nhập đường dẫn đặc tả, mục tiêu, cách đăng
nhập, tài khoản thử nghiệm, kiểm trước, quét, theo dõi trực tiếp, và xem báo cáo ngay trong trang.
Từng bước ở **`docs/HUONG_DAN_SU_DUNG.md`**. Cùng tài liệu đó có bốn lệnh `api-agent init`, `check`,
`scan`, `report` làm đúng các bước ấy trên terminal.

Phần dưới đây là lệnh tầng thấp `python -m agent run`, dùng khi cần chỉnh từng tham số của một lượt
chạy. Mặc định là backend `scripted`, nó **không gọi model nào**:

```bash
.venv/bin/python -m agent run \
  --spec targets/vampi/openapi3.yml \
  --config configs/vampi.yaml \
  --backend scripted \
  --script eval/scripts/vampi_bola_password.json \
  --out runs/thu-nghiem
```

**Backend `litellm` là đường lui**, dùng khi `agent_sdk` không dùng được. Nó chạy một agent,
không subagent, và nó cần một extra riêng vì gói `litellm` nặng:

```bash
uv sync --python 3.12 --extra dev --extra sdk --extra proxy --extra litellm

.venv/bin/python -m agent run \
  --spec targets/vampi/openapi3.yml \
  --config configs/vampi.yaml \
  --backend litellm \
  --out runs/thu-litellm
```

Model lấy từ `configs/<app>.yaml`, và litellm tự hiểu prefix nhà cung cấp, ví dụ `gpt-4o-mini` hay
`deepseek/deepseek-chat`. Xác thực theo cách của litellm, tức biến môi trường của nhà cung cấp đó.

**Hai chỗ phải biết trước khi dùng nó:**

- Nó **không so sánh được** với `agent_sdk`: khác model, khác cách đếm lượt, không subagent, và
  `cost_usd` đến từ litellm chứ không phải từ SDK. `run.json` ghi `backend` nên một bảng trộn hai backend sẽ
  tự lộ ra
- **Đường tích hợp thật chưa chạy lần nào.** Vòng lặp tool, luật ngân sách và cách quy mã dừng đều
  có phép kiểm, nhưng chúng chạy bằng một hàm giả. Run thật đầu tiên bằng backend này là lần đầu
  hình dạng response thật của litellm được thử

**`--backend litellm_coord`** là cùng vòng lặp litellm nhưng có điều phối: agent gốc tự giao việc
cho bốn chuyên gia qua một tool tự dựng tên `giao_viec`, hai tầng agent-gốc/chuyên-gia như
`agent_sdk`. Khác `agent_sdk` ở ba chỗ: chạy **tuần tự không song song**, lượt chuyên gia đếm vào
cột riêng (`subagent_turns`), và chuyên gia không giao việc tiếp được. Dùng với cấu hình prompt
`full_coord_litellm` (khối `coordination_litellm` thay cho `coordination`, vì khối đó nói "chạy
song song" — sai cho đường litellm):

```bash
.venv/bin/python -m agent run \
  --spec targets/vampi/openapi3.yml \
  --config configs/vampi.yaml \
  --backend litellm_coord \
  --prompt-config full_coord_litellm \
  --out runs/thu-litellm-coord
```

Không có mục `--prompt-config` thì cấu hình `full` của `--config` sẽ nạp khối `coordination` (tool
`Agent`), và agent gốc gọi một tool không tồn tại trên đường này. Xem docstring
`backends/litellm.py` cho chi tiết cơ chế.

Chạy bằng model thật:

```bash
.venv/bin/python -m agent run \
  --spec targets/vampi/openapi3.yml \
  --config configs/vampi.yaml \
  --backend agent_sdk \
  --prompt-config full \
  --max-concurrent 4 \
  --out runs/$(date +%Y%m%d)-thu
```

Một run trên VAmPI mất khoảng 25 tới 80 phút. **Đừng bọc nó trong `timeout`, đừng `nohup` hay
`setsid`.** Cả ba đều giết tiến trình theo cách làm khối `finally` không chạy, và triệu chứng gây
hiểu nhầm là `run.json` đóng băng ở `stop_reason="dang_chay"` với `turns=0`, trông hệt một run chết
sớm. Nó còn để lại container sandbox và mạng docker mồ côi, phải dọn bằng `make don-sandbox`.

### Trong lúc chạy nó hiện gì

Tiến độ in ra **stderr** và nó **bật mặc định**, không cần cờ nào:

```
[tien-do] bắt đầu  app=vampi cấu hình=full backend=agent_sdk model=claude-opus-5
[tien-do] 2m14s  lượt 7  tool 23  request 18  finding 0
[tien-do] FINDING #1  BOLA  user1 đổi được email của user2
[tien-do] FINDING #2  BOPLA  Đăng ký nhận trường ngoài schema `admin`
[tien-do] xong  stop_reason=done finding=7 (BFLA 1, BOLA 2, BOPLA 3, INJECTION 1)  lượt=93 request=151 thời gian=41m18s
```

Dòng `FINDING` in **ngay lúc** một finding được nộp, nên bạn thấy tiến triển thật chứ không chỉ thấy bộ
đếm nhích. Dòng trạng thái ghi đè chính nó khi terminal là TTY, và **không** in ra khi stderr được
dẫn vào file, để file log không thành vài trăm dòng rác.

Tiến độ ra stderr chứ không phải stdout, nên **stdout giữ nguyên từng byte** và mọi kịch bản đang đọc nó không
đổi gì.

**Cách phân biệt run đang chạy với run đã treo:** xem `tool_calls.jsonl` có dòng mới hay không.
Agent có khoảng lặng thật, đo được tới **170 giây**, nên im hai phút là bình thường còn im mười phút
thì đáng xem lại.

```bash
stat -c '%y' runs/<id>/tool_calls.jsonl     # lần cuối có dòng mới
tail -f runs/<id>/tool_calls.jsonl          # theo từng lời gọi tool
```

Tám cờ đáng biết:

| Cờ | Ý nghĩa |
|---|---|
| `--prompt-config` | Chọn bộ khối prompt. **20 cấu hình**, xem bảng ngay dưới |
| `--max-concurrent` | Trần subagent chạy song song. Mặc định 4 |
| `--im-lang` | **Tắt** tiến độ. Mặc định là bật |
| `--tien-do-json` | Tiến độ thành một dòng JSON mỗi sự kiện thay vì chữ cho người đọc |
| `--replay` | Bật verifier replay sau run. **Mặc định tắt vì nó gửi lại request thật**, nên với lỗ hổng ghi thì nó làm bẩn mục tiêu. Quy trình ba bước: dựng lại, chạy với `--replay`, dựng lại |
| `--tai-hien` | Chạy lại `poc/<id>.sh` bằng máy sau run rồi đối chiếu với thứ đã ghi |
| `--giu-token` | Giữ token giữa các lần làm mới thay vì xin lại |
| `--tieu-tap-giu-kin` | Cho phép chạy trên app thuộc tập giữ kín của đồ án. **Vô hiệu trên bản phát hành**, vì tập đó rỗng ở đây |

*(Ba cờ cuối thêm vào bảng 12/10/2026. Bản trước khai "năm cờ" trong khi `python -m agent run
--help` liệt tám.)*

### Hai mươi cấu hình prompt

Liệt kê bằng máy, đừng gõ tay:

```bash
.venv/bin/python -c "from tools.prompt import config_names; print(' '.join(config_names()))"
```

| lớp | gồm | dùng để |
|---|---|---|
| đầy đủ | `full` | 16 khối, **đây là cấu hình nên dùng để chạy thật** |
| gỡ một khối | 11 cấu hình `no_<khối>` | mỗi cái gỡ **đúng một** khối khỏi `full`, giữ nguyên phần còn lại |
| gỡ skill | `no_skills` | giữ cả 16 khối, bỏ toàn bộ kho skill |
| thêm một khối | `full_tra_cuu` | giống `full` **cộng** một khối cho phép tra cứu CVE ngoài |
| sàn | `minimal`, `no_tools` | `minimal` còn 3 khối, `no_tools` còn 3 khối **và** tắt tool |
| **nhánh thí nghiệm, ĐỪNG dùng để chạy thật** | `full_v2`, `full_v3`, `full_v4` | ba nhánh của một vòng cải thiện prompt. Chúng ở đây vì chúng là phần của không gian cấu hình, không vì chúng nên dùng. **`full_v3` có một chỗ hỏng đã biết:** khối `v3/chon_lop` của nó mang sẵn lớp lỗ hổng của hai mục tiêu trong lab VAmPI, nên điểm đo trên VAmPI bị thổi và **không** so sánh được. `full_v4` là một kết quả âm tính: nó làm agent tiêu thêm 30 phần trăm ngân sách request mà số phát hiện không đổi |

Mười một cấu hình `no_<khối>` **suy ra bằng máy**, không khai trong một danh sách gõ tay: một cấu
hình vào họ khi tập khối của nó bằng tập khối của `full` thiếu đúng một phần tử, còn skill và tool
y nguyên.

## Một run để lại gì

Thư mục `runs/<id>/`:

| File | Nội dung |
|---|---|
| `run.json` | Cấu hình, `stop_reason`, và mọi cột số đo. **Đọc `stop_reason` trước mọi thứ khác**: khác `done` nghĩa là run bị cắt giữa đường |
| `findings.json`, `findings.csv` | Finding, mỗi cái kèm `evidence.request_id` tra ngược được trong `evidence.sqlite` |
| `evidence.sqlite` | Kho bằng chứng, mọi request và response đi qua proxy, kèm `source` và `tier` |
| `poc/<id>.sh`, `poc/<id>.http` | PoC **sinh bằng code** từ kho bằng chứng, không do model viết. Token thật không vào đây |
| `report.md` | Báo cáo, cũng sinh bằng code |
| `coverage.json`, `do_phu.md` | Ma trận độ phủ, **tính từ** `evidence.sqlite` đối chiếu đặc tả, không do model tự khai |
| `tool_calls.jsonl` | Sổ mọi lời gọi tool kèm đối số, kể cả lời gọi tới tool không tồn tại. Lời gọi hỏng mang thêm `error_text` |
| `transcript.jsonl` | Transcript của backend, một lượt một dòng |
| `subagents.json`, `vong_doi_subagent.json` | Từng chuyên gia gọi tool gì, và trạng thái cuối của nó |
| `replay.json` | Chỉ có khi chạy `--replay`. Nhãn nguồn của nó là `may_do` |
| `judge.json` | Chỉ có khi bật validator judge. Nhãn nguồn là **`model_tu_khai`**, khác `replay.json`, nên **đừng trộn hai con số**. Thêm vào bảng 12/10/2026, bản trước bỏ sót |

`identities.json` chứa **token thật của lab**. Nó cần cho việc chạy lại PoC, và nó là lý do đừng
chia sẻ cả thư mục `runs/` ra ngoài.

## Kiểm setup đã đúng chưa

```bash
make check-sandbox  # cách ly container, 20 phép. Cần Docker
make check-proxy    # chokepoint và phép đếm request, 14 phép. Cần Docker
make check-run      # end-to-end trên VAmPI bằng backend scripted, hai pha. Cần Docker
```

Ba cái này là cách duy nhất biết Docker, mạng và proxy đã dựng đúng. Chúng ghi kết quả vào
`docs/chung_nhan_docker.json`, và file đó **không gõ tay được**: nó chỉ sinh ra khi lượt chạy có mã
thoát 0.

Trước một lượt chạy bằng model, `make truoc-khi-chay` ước lượng hạn mức còn lại. Con số nó in là
**suy luận và là cận dưới**, không phải phép đo.

Dọn tài nguyên sau khi chạy:

```bash
make don-sandbox
```

## Giới hạn đã biết

Đây là lựa chọn có chủ đích, không phải việc chưa làm.

- **Host ngoài allowlist vẫn đọc được bằng `GET`.** Nó mở đường cho DNS rebinding. Đổi lại agent
  tra cứu được tài liệu công khai, và mọi request loại này bị đánh dấu `tier` riêng nên chúng
  không lẫn vào bằng chứng
- **Cách ly bằng mạng `--internal`, không bằng iptables REDIRECT.** Mạnh hơn ở chỗ giữ được
  `--cap-drop=ALL`, kém hơn ở chỗ một lần lách hỏng **im lặng** và không vào `evidence.sqlite`, nên
  bạn biết agent không lách được mà không biết nó có thử
- **Thân response của mục tiêu vào context của model ở dạng trần**, không bọc, không gắn dấu nguồn
- **Không có cơ chế cắt khi agent đứng yên**, chỉ có thiết bị **đo** nó, `Usage.khoang_lang_lon_nhat`
- **Không giới hạn tổng số agent**, chỉ giới hạn song song và độ sâu

## Kế thừa từ Strix

Dự án kế thừa một phần từ **Strix 1.6.2** (strix-agent, upstream `ff5c8cc`, tag `v1.6.2`,
Apache-2.0). `NOTICE` có bảng **từng file một**: chép gì, từ dòng nào, và chỗ nào cố ý làm khác.
Mỗi chỗ chép trong mã nguồn cũng mang một chú thích ghi nguồn tới từng dòng.

Tóm tắt ranh giới:

- **Vòng lặp agent không lấy từ Strix.** Strix chạy trên `openai-agents[litellm]`, đây chạy trên
  `claude-agent-sdk`
- **Lấy từ Strix:** một phần kho prompt và skill, kỷ luật báo cáo, mẫu sandbox cộng proxy
- **Tự viết:** mô hình đặc tả cùng đồ thị quan hệ tài nguyên, quản lý danh tính, proxy chính sách
  làm chokepoint và kho bằng chứng, ma trận độ phủ tính bằng code, verifier đối chứng, và năm khối
  prompt phương pháp luận

Bản chép Strix **không nằm trong bản phát hành này**. Lấy đúng bản đã đối chiếu bằng tag ở trên.

## Một chỗ phải nói ra

Docstring trong mã nguồn có trích một số tài liệu thiết kế nội bộ, ví dụ `docs/PLAN.md` hay
`docs/DIVERGENCE.md`. Chúng là bản ghi **vì sao** một đoạn code được viết như vậy, giữ lại vì phần
lý lẽ vẫn đọc được mà không cần mở file được trích.

**Hai file đó CÓ mặt trong `docs/`, nhưng dưới dạng chỗ giữ tên trống.** Tám file như vậy, mỗi cái
vài trăm byte, và `docs/README.md` phân loại chúng. Chúng tồn tại để một đường dẫn trong chú thích
không chết. *(Sửa 12/10/2026: bản trước viết chúng "không đi kèm bản phát hành này", và câu đó đúng
về nội dung mà sai về chữ, nên nó làm người đọc mất một lượt đi tìm.)*

**Ba thứ khác thì KHÔNG đi kèm thật**, và tài liệu nào dẫn tới chúng thì nói rõ ngay tại chỗ:

- **thư mục `tests/`** cùng đích `check` của `Makefile`. 83 trên 115 file phép kiểm phụ thuộc hiện vật đo đạc
  của đồ án, nên đưa vào sẽ cho một bộ kiểm đỏ phần lớn
- **22 script đo đạc** trong `scripts/`, gồm script đóng băng cây mã. Bản phát hành giữ 10 script
  cần cho việc dựng lab, kiểm setup, và tiền kiểm hạn mức
- **`targets/vampi-src/`**, bản chép upstream của VAmPI. Cách lấy ở `targets/vampi/README.md`
